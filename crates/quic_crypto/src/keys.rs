// The keys of QUIC's packets (RFC 9001, section 5): each comes from a secret of TLS, or
// for Initial packets from the client's first connection id, through HKDF-Expand-Label.

use tls_aes_core::{AES_KEY, AES_encrypt, AES_set_encrypt_key};
use tls_aes_gcm::{AES_GCM_KEY, AES_GCM_open, AES_GCM_seal};
use tls_chacha::chacha20_block;
use tls_chacha20_poly1305::{ChaCha20_Poly1305_open, ChaCha20_Poly1305_seal};
use tls_hkdf::{HKDF_SHA256_Expand, HKDF_SHA256_Extract, HKDF_SHA384_Expand};

/// The salt of Initial packets in QUIC version 1.
const INITIAL_SALT: [u8; 20] = [
    0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d, 0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad,
    0xcc, 0xbb, 0x7f, 0x0a,
];

/// The cipher suites of TLS 1.3 that QUIC can use.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Suite {
    /// TLS_AES_128_GCM_SHA256, 0x1301.
    Aes128Gcm,
    /// TLS_AES_256_GCM_SHA384, 0x1302.
    Aes256Gcm,
    /// TLS_CHACHA20_POLY1305_SHA256, 0x1303.
    ChaCha20,
}

impl Suite {
    /// The suite of a code of TLS.
    pub fn from_code(code: u16) -> Option<Suite> {
        match code {
            0x1301 => Some(Suite::Aes128Gcm),
            0x1302 => Some(Suite::Aes256Gcm),
            0x1303 => Some(Suite::ChaCha20),
            _ => None,
        }
    }

    /// How long its hash and its secrets are.
    pub fn hash_length(self) -> usize {
        match self {
            Suite::Aes256Gcm => 48,
            _ => 32,
        }
    }

    pub fn key_length(self) -> usize {
        match self {
            Suite::Aes128Gcm => 16,
            _ => 32,
        }
    }

    /// How many packets one key may protect (RFC 9001, section 6.6). The limit of
    /// ChaCha20-Poly1305 is higher than any count of packets.
    pub fn confidentiality_limit(self) -> u64 {
        match self {
            Suite::ChaCha20 => u64::MAX,
            _ => 1 << 23,
        }
    }

    /// How many packets that fail to open one key may take.
    pub fn integrity_limit(self) -> u64 {
        match self {
            Suite::ChaCha20 => 1 << 36,
            _ => 1 << 52,
        }
    }
}

/// HKDF-Expand-Label of TLS 1.3 (RFC 8446, section 7.1), with no context.
pub fn expand_label(suite: Suite, secret: &[u8], label: &[u8], length: usize) -> Vec<u8> {
    let mut info = Vec::new();
    info.extend_from_slice(&(length as u16).to_be_bytes());
    let full = 6usize.saturating_add(label.len());
    info.push(full as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(0);
    let mut out = vec![0; length];
    match suite {
        Suite::Aes256Gcm => {
            HKDF_SHA384_Expand(secret, &info, &mut out);
        }
        _ => {
            HKDF_SHA256_Expand(secret, &info, &mut out);
        }
    }
    out
}

#[derive(Clone, Copy)]
enum PacketKey {
    Aes(AES_GCM_KEY),
    ChaCha([u8; 32]),
}

#[derive(Clone, Copy)]
enum HeaderKey {
    Aes(AES_KEY),
    ChaCha([u8; 32]),
}

fn array_32(bytes: &[u8]) -> [u8; 32] {
    let mut out = [0; 32];
    for (place, byte) in out.iter_mut().zip(bytes) {
        *place = *byte;
    }
    out
}

/// The keys of one direction at one encryption level.
#[derive(Clone)]
pub struct Keys {
    pub suite: Suite,
    packet: PacketKey,
    iv: [u8; 12],
    header: HeaderKey,
    /// The secret that these keys come from, for the next ones after a key update.
    secret: Vec<u8>,
}

/// A packet whose header protection is gone, and whose payload is still encrypted.
pub struct Unprotected {
    /// The first byte, with its own bits again.
    pub first: u8,
    /// The bytes of the packet, with the header in the clear.
    pub bytes: Vec<u8>,
    /// Where the payload begins, after the packet number.
    pub payload_at: usize,
    pub number_length: usize,
    /// The lowest bytes of the packet number.
    pub truncated: u64,
}

impl Keys {
    /// The keys for a secret of TLS.
    pub fn new(suite: Suite, secret: &[u8]) -> Option<Keys> {
        let length = suite.key_length();
        let key = expand_label(suite, secret, b"quic key", length);
        let iv_bytes = expand_label(suite, secret, b"quic iv", 12);
        let hp = expand_label(suite, secret, b"quic hp", length);
        let packet = match suite {
            Suite::ChaCha20 => PacketKey::ChaCha(array_32(&key)),
            _ => PacketKey::Aes(AES_GCM_KEY::new(&key)?),
        };
        let header = match suite {
            Suite::ChaCha20 => HeaderKey::ChaCha(array_32(&hp)),
            _ => {
                let mut aes = AES_KEY::new();
                let bits = if hp.len() == 32 { 256 } else { 128 };
                if AES_set_encrypt_key(&hp, bits, &mut aes) != 0 {
                    return None;
                }
                HeaderKey::Aes(aes)
            }
        };
        let mut iv = [0; 12];
        for (place, byte) in iv.iter_mut().zip(&iv_bytes) {
            *place = *byte;
        }
        Some(Keys {
            suite,
            packet,
            iv,
            header,
            secret: secret.to_vec(),
        })
    }

    /// The keys after a key update (RFC 9001, section 6). Header protection stays.
    pub fn next(&self) -> Option<Keys> {
        let suite = self.suite;
        let secret = expand_label(suite, &self.secret, b"quic ku", suite.hash_length());
        let mut keys = Keys::new(suite, &secret)?;
        keys.header = self.header;
        Some(keys)
    }

    fn nonce(&self, number: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        let bytes = number.to_be_bytes();
        for (place, byte) in nonce.iter_mut().skip(4).zip(bytes) {
            *place ^= byte;
        }
        nonce
    }

    /// The five bytes that hide the header, from a sample of the encrypted payload.
    pub fn mask(&self, sample: &[u8; 16]) -> [u8; 5] {
        let mut out = [0; 5];
        match &self.header {
            HeaderKey::Aes(key) => {
                let block = AES_encrypt(sample, key);
                for (place, byte) in out.iter_mut().zip(block) {
                    *place = byte;
                }
            }
            HeaderKey::ChaCha(key) => {
                let counter = u32::from_le_bytes([sample[0], sample[1], sample[2], sample[3]]);
                let mut iv = [0; 12];
                for (place, byte) in iv.iter_mut().zip(sample.iter().skip(4)) {
                    *place = *byte;
                }
                let block = chacha20_block(key, counter, &iv);
                for (place, byte) in out.iter_mut().zip(block) {
                    *place = byte;
                }
            }
        }
        out
    }

    /// Encrypts a packet. `bytes` has the header up to and with the packet number, which
    /// begins at `number_at` and has `number_length` bytes, and then the payload. The
    /// payload and the packet number together need four bytes at least. It gives nothing
    /// if they don't have them.
    pub fn seal(
        &self,
        mut bytes: Vec<u8>,
        number_at: usize,
        number_length: usize,
        number: u64,
    ) -> Option<Vec<u8>> {
        let payload_at = number_at.checked_add(number_length)?;
        if payload_at > bytes.len() || bytes.len() < number_at.checked_add(4)? {
            return None;
        }
        let mut payload = bytes.split_off(payload_at);
        let nonce = self.nonce(number);
        let tag = match &self.packet {
            PacketKey::Aes(key) => match AES_GCM_seal(key, &nonce, &bytes, &mut payload) {
                Ok(tag) => tag,
                Err(_) => return None,
            },
            PacketKey::ChaCha(key) => {
                match ChaCha20_Poly1305_seal(key, &nonce, &bytes, &mut payload) {
                    Ok(tag) => tag,
                    Err(_) => return None,
                }
            }
        };
        bytes.extend_from_slice(&payload);
        bytes.extend_from_slice(&tag);
        let mask = self.mask(&sample(&bytes, number_at)?);
        let bits = if bytes.first()? & 0x80 != 0 {
            0x0f
        } else {
            0x1f
        };
        let first = bytes.get_mut(0)?;
        *first ^= mask[0] & bits;
        for i in 0..number_length.min(4) {
            let at = number_at.checked_add(i)?;
            let byte = bytes.get_mut(at)?;
            *byte ^= *mask.get(i.checked_add(1)?)?;
        }
        Some(bytes)
    }

    /// Takes the header protection off a packet whose packet number begins at
    /// `number_at`. It gives nothing if the packet is too short for that.
    pub fn unprotect(&self, packet: &[u8], number_at: usize) -> Option<Unprotected> {
        let mut bytes = packet.to_vec();
        let mask = self.mask(&sample(&bytes, number_at)?);
        let bits = if bytes.first()? & 0x80 != 0 {
            0x0f
        } else {
            0x1f
        };
        let first = bytes.get_mut(0)?;
        *first ^= mask[0] & bits;
        let first = *first;
        let number_length = (first & 3) as usize + 1;
        let mut truncated = 0u64;
        for i in 0..number_length {
            let at = number_at.checked_add(i)?;
            let byte = bytes.get_mut(at)?;
            *byte ^= *mask.get(i.checked_add(1)?)?;
            truncated = (truncated << 8) | *byte as u64;
        }
        Some(Unprotected {
            first,
            bytes,
            payload_at: number_at.checked_add(number_length)?,
            number_length,
            truncated,
        })
    }

    /// Decrypts the payload of a packet whose header is in the clear. It gives nothing if
    /// the payload wasn't made with these keys.
    pub fn open(&self, packet: &Unprotected, number: u64) -> Option<Vec<u8>> {
        let (header, rest) = packet.bytes.split_at_checked(packet.payload_at)?;
        let text_length = rest.len().checked_sub(16)?;
        let (text, tag_bytes) = rest.split_at_checked(text_length)?;
        let mut tag = [0; 16];
        for (place, byte) in tag.iter_mut().zip(tag_bytes) {
            *place = *byte;
        }
        let mut payload = text.to_vec();
        let nonce = self.nonce(number);
        let good = match &self.packet {
            PacketKey::Aes(key) => AES_GCM_open(key, &nonce, header, &mut payload, &tag).is_ok(),
            PacketKey::ChaCha(key) => {
                ChaCha20_Poly1305_open(key, &nonce, header, &mut payload, &tag).is_ok()
            }
        };
        if good { Some(payload) } else { None }
    }
}

/// The 16 bytes that header protection takes from a packet: those from four bytes after
/// the start of the packet number on.
fn sample(bytes: &[u8], number_at: usize) -> Option<[u8; 16]> {
    let start = number_at.checked_add(4)?;
    let end = start.checked_add(16)?;
    let part = bytes.get(start..end)?;
    let mut out = [0; 16];
    for (place, byte) in out.iter_mut().zip(part) {
        *place = *byte;
    }
    Some(out)
}

/// The keys of Initial packets, for the client's packets and for the server's, from the
/// first connection id that the client chose (RFC 9001, section 5.2).
pub fn initial_keys(dcid: &[u8]) -> Option<(Keys, Keys)> {
    let secret = HKDF_SHA256_Extract(&INITIAL_SALT, dcid);
    let suite = Suite::Aes128Gcm;
    let client = expand_label(suite, &secret, b"client in", 32);
    let server = expand_label(suite, &secret, b"server in", 32);
    Some((Keys::new(suite, &client)?, Keys::new(suite, &server)?))
}

const RETRY_KEY: [u8; 16] = [
    0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a, 0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
];
const RETRY_NONCE: [u8; 12] = [
    0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2, 0x23, 0x98, 0x25, 0xbb,
];

/// The integrity tag of a Retry packet (RFC 9001, section 5.8). `original` is the
/// connection id of the client's first Initial packet, and `body` the Retry packet
/// without its tag.
pub fn retry_tag(original: &[u8], body: &[u8]) -> [u8; 16] {
    let mut pseudo = Vec::new();
    pseudo.push(original.len() as u8);
    pseudo.extend_from_slice(original);
    pseudo.extend_from_slice(body);
    let Some(key) = AES_GCM_KEY::new(&RETRY_KEY) else {
        return [0; 16];
    };
    match AES_GCM_seal(&key, &RETRY_NONCE, &pseudo, &mut []) {
        Ok(tag) => tag,
        Err(_) => [0; 16],
    }
}
