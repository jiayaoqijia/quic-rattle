// The AEAD ChaCha20-Poly1305 of RFC 8439, for Cargo's builds only.
//
// The builds with proofs take `lib.rt` instead, which stable rustc can't read. This has
// the same functions and passes the same vectors, but nothing is proved about it.

#![allow(non_snake_case, non_camel_case_types)]

/// Why a message was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CHACHA20_POLY1305_ERROR {
    /// The text is too long.
    Length,
    /// The tag is not the one of this message.
    Tag,
}

/// The most bytes that a text may have, nearly 256 GiB
pub const CHACHA20_POLY1305_MAX: usize = 64 * 0xffffffff;

fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn word(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
}

fn block(key: &[u8; 32], number: u32, iv: &[u8; 12]) -> [u8; 64] {
    let mut start = [0u32; 16];
    start[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 {
        start[4 + i] = word(key, 4 * i);
    }
    start[12] = number;
    for i in 0..3 {
        start[13 + i] = word(iv, 4 * i);
    }
    let mut s = start;
    for _ in 0..10 {
        for i in 0..4 {
            quarter(&mut s, i, 4 + i, 8 + i, 12 + i);
        }
        for i in 0..4 {
            quarter(
                &mut s,
                i,
                4 + (i + 1) % 4,
                8 + (i + 2) % 4,
                12 + (i + 3) % 4,
            );
        }
    }
    let mut out = [0; 64];
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&s[i].wrapping_add(start[i]).to_le_bytes());
    }
    out
}

fn encrypt(key: &[u8; 32], iv: &[u8; 12], text: &mut [u8]) {
    let mut number = 1u32;
    for piece in text.chunks_mut(64) {
        let pad = block(key, number, iv);
        for (byte, pad) in piece.iter_mut().zip(pad) {
            *byte ^= pad;
        }
        number = number.wrapping_add(1);
    }
}

/// `h * r` modulo 2^130 - 5, in limbs of 26 bits.
fn times(h: &[u64; 5], r: &[u64; 5]) -> [u64; 5] {
    let mut wide = [0u64; 5];
    for i in 0..5 {
        for j in 0..5 {
            let term = h[i] * r[j];
            if i + j < 5 {
                wide[i + j] += term;
            } else {
                wide[i + j - 5] += 5 * term;
            }
        }
    }
    let mut carry = 0;
    for limb in wide.iter_mut() {
        *limb += carry;
        carry = *limb >> 26;
        *limb &= 0x3ff_ffff;
    }
    wide[0] += 5 * carry;
    wide[1] += wide[0] >> 26;
    wide[0] &= 0x3ff_ffff;
    wide
}

/// Splits 16 bytes and a bit above them into limbs.
fn limbs(number: u128, top: u64) -> [u64; 5] {
    let mut out = [0; 5];
    for (i, limb) in out.iter_mut().enumerate() {
        *limb = (number >> (26 * i)) as u64 & 0x3ff_ffff;
    }
    out[4] |= top << 24;
    out
}

struct Poly {
    h: [u64; 5],
    r: [u64; 5],
}

impl Poly {
    /// Takes in a text that is filled up with zeros.
    fn update(&mut self, text: &[u8]) {
        for piece in text.chunks(16) {
            let mut bytes = [0; 16];
            bytes[..piece.len()].copy_from_slice(piece);
            let part = limbs(u128::from_le_bytes(bytes), 1);
            for i in 0..5 {
                self.h[i] += part[i];
            }
            self.h = times(&self.h, &self.r);
        }
    }

    fn finish(mut self, nonce: u128) -> [u8; 16] {
        for _ in 0..2 {
            let mut carry = 0;
            for limb in self.h.iter_mut() {
                *limb += carry;
                carry = *limb >> 26;
                *limb &= 0x3ff_ffff;
            }
            self.h[0] += 5 * carry;
        }
        // Minus the modulus, if it isn't less.
        let mut less = self.h;
        less[0] += 5;
        let mut carry = 0;
        for limb in less.iter_mut() {
            *limb += carry;
            carry = *limb >> 26;
            *limb &= 0x3ff_ffff;
        }
        let h = if carry > 0 { less } else { self.h };
        let mut number = 0u128;
        for (i, limb) in h.iter().enumerate() {
            number = number.wrapping_add((*limb as u128) << (26 * i));
        }
        number.wrapping_add(nonce).to_le_bytes()
    }
}

fn mac(key: &[u8; 32], iv: &[u8; 12], aad: &[u8], text: &[u8]) -> [u8; 16] {
    let once = block(key, 0, iv);
    let mut r = [0; 16];
    r.copy_from_slice(&once[..16]);
    let mut nonce = [0; 16];
    nonce.copy_from_slice(&once[16..32]);
    let r = u128::from_le_bytes(r) & 0x0ffffffc_0ffffffc_0ffffffc_0fffffff;
    let mut poly = Poly {
        h: [0; 5],
        r: limbs(r, 0),
    };
    poly.update(aad);
    poly.update(text);
    let mut lengths = [0; 16];
    lengths[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    lengths[8..].copy_from_slice(&(text.len() as u64).to_le_bytes());
    poly.update(&lengths);
    poly.finish(u128::from_le_bytes(nonce))
}

/// Encrypts `text` in place, and returns the tag for it and for `aad`.
pub fn ChaCha20_Poly1305_seal(
    key: &[u8; 32],
    iv: &[u8; 12],
    aad: &[u8],
    text: &mut [u8],
) -> Result<[u8; 16], CHACHA20_POLY1305_ERROR> {
    if text.len() > CHACHA20_POLY1305_MAX {
        return Err(CHACHA20_POLY1305_ERROR::Length);
    }
    encrypt(key, iv, text);
    Ok(mac(key, iv, aad, text))
}

/// Checks `tag`, and then decrypts `text` in place. On an error the text stays as it was.
pub fn ChaCha20_Poly1305_open(
    key: &[u8; 32],
    iv: &[u8; 12],
    aad: &[u8],
    text: &mut [u8],
    tag: &[u8; 16],
) -> Result<(), CHACHA20_POLY1305_ERROR> {
    if text.len() > CHACHA20_POLY1305_MAX {
        return Err(CHACHA20_POLY1305_ERROR::Length);
    }
    if mac(key, iv, aad, text) != *tag {
        return Err(CHACHA20_POLY1305_ERROR::Tag);
    }
    encrypt(key, iv, text);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bytes(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    /// RFC 8439, section 2.8.2.
    #[test]
    fn the_example_of_the_rfc() {
        let mut key = [0; 32];
        for (i, byte) in key.iter_mut().enumerate() {
            *byte = 0x80 + i as u8;
        }
        let iv: [u8; 12] = bytes("070000004041424344454647").try_into().unwrap();
        let aad = bytes("50515253c0c1c2c3c4c5c6c7");
        let message: &[u8] = b"Ladies and Gentlemen of the class of '99: \
            If I could offer you only one tip for the future, sunscreen would be it.";
        let mut text = message.to_vec();
        let tag = ChaCha20_Poly1305_seal(&key, &iv, &aad, &mut text).unwrap();
        assert_eq!(tag.to_vec(), bytes("1ae10b594f09e26a7e902ecbd0600691"));
        assert_eq!(text[..16], bytes("d31a8d34648e60db7b86afbc53ef7ec2")[..]);
        let mut wrong = tag;
        wrong[0] ^= 1;
        let sealed = text.clone();
        let refused = ChaCha20_Poly1305_open(&key, &iv, &aad, &mut text, &wrong);
        assert_eq!(refused, Err(CHACHA20_POLY1305_ERROR::Tag));
        assert_eq!(text, sealed);
        ChaCha20_Poly1305_open(&key, &iv, &aad, &mut text, &tag).unwrap();
        assert_eq!(text, message);
    }

    /// RFC 8439, appendix A.3, cases 7 to 9: sums around the modulus.
    #[test]
    fn sums_around_the_modulus() {
        let run = |r: u128, text: &str, out: &str| {
            let mut poly = Poly {
                h: [0; 5],
                r: limbs(r, 0),
            };
            poly.update(&bytes(text));
            assert_eq!(poly.finish(0).to_vec(), bytes(out));
        };
        let ones = "ffffffffffffffffffffffffffffffff";
        run(
            1,
            &format!("{ones}f0ffffffffffffffffffffffffffffff11000000000000000000000000000000"),
            "05000000000000000000000000000000",
        );
        run(
            1,
            &format!("{ones}fbfefefefefefefefefefefefefefefe01010101010101010101010101010101"),
            "00000000000000000000000000000000",
        );
        run(
            2,
            "fdffffffffffffffffffffffffffffff",
            "faffffffffffffffffffffffffffffff",
        );
    }
}
