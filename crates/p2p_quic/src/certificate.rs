// libp2p's certificates (the libp2p specs, tls/tls.md): each side shows one self-signed
// certificate, whose key is only for this TLS, with an extension where the node's own key
// signs that key. So the peer's id comes from the extension, not from a chain of issuers.

use p2p_address::{PublicKey as HostKey, SecretKey};
use tls::{Identity, PublicKey, SigningKey};
use tls_x509::{Certificate, Extension, Params, Writer, check_self_signed, self_signed};

/// The extension's OID, 1.3.6.1.4.1.53594.1.1, as the bytes of its DER value.
pub const EXTENSION: &[u8] = &[0x2b, 0x06, 0x01, 0x04, 0x01, 0x83, 0xa2, 0x5a, 0x01, 0x01];

/// What the node's key signs, before the certificate key's SubjectPublicKeyInfo.
pub const PREFIX: &[u8] = b"libp2p-tls-handshake:";

/// The protocol of ALPN.
pub const ALPN: &[u8] = b"libp2p";

/// The certificate holds from 1975 to 4096, as rust-libp2p's does, since a node's clock
/// is no reason to refuse it.
pub const NOT_BEFORE: u64 = 157_766_400;
pub const NOT_AFTER: u64 = 67_090_118_400;

const SEQUENCE: u8 = 0x30;
const OCTET_STRING: u8 = 0x04;
const BIT_STRING: u8 = 0x03;
const OID: u8 = 0x06;
const EC_PUBLIC_KEY: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01];
const P256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07];
const ED25519: &[u8] = &[0x2b, 0x65, 0x70];

/// Critical extensions of the standard that may come beside libp2p's: key usage, subject
/// alternative names, basic constraints and extended key usage. Others refuse the
/// certificate (tls.md: an unknown critical extension aborts).
const KNOWN: [&[u8]; 4] = [
    &[0x55, 0x1d, 0x0f],
    &[0x55, 0x1d, 0x11],
    &[0x55, 0x1d, 0x13],
    &[0x55, 0x1d, 0x25],
];

/// Why a peer's certificate was refused.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Refusal {
    /// Not exactly one certificate came.
    Count,
    /// It isn't a certificate, or it doesn't hold now, or its own signature doesn't.
    Certificate,
    /// libp2p's extension is missing or malformed, or a critical one isn't known.
    Extension,
    /// The node's key isn't one of secp256k1, which Ethereum's nodes have.
    Key,
    /// The node's key didn't sign the certificate's key.
    Signature,
    /// The node isn't the one that was dialed.
    WrongPeer,
}

/// A SubjectPublicKeyInfo in DER, of a P-256 or Ed25519 key, as certificates have it.
pub fn key_info(key: &PublicKey) -> Option<Vec<u8>> {
    let mut algorithm = Writer::new();
    let mut bits = vec![0u8];
    match key {
        PublicKey::P256(point) => {
            algorithm.element(OID, EC_PUBLIC_KEY);
            algorithm.element(OID, P256);
            bits.extend_from_slice(point);
        }
        PublicKey::Ed25519(point) => {
            algorithm.element(OID, ED25519);
            bits.extend_from_slice(point);
        }
        _ => return None,
    }
    let mut fields = Writer::new();
    fields.element(SEQUENCE, &algorithm.bytes);
    fields.element(BIT_STRING, &bits);
    let mut info = Writer::new();
    info.element(SEQUENCE, &fields.bytes);
    Some(info.bytes)
}

/// The value of libp2p's extension: SignedKey ::= SEQUENCE { publicKey OCTET STRING,
/// signature OCTET STRING }, with the node's key in libp2p's protobuf form.
fn signed_key(host: &HostKey, signature: &[u8]) -> Vec<u8> {
    let mut fields = Writer::new();
    fields.element(OCTET_STRING, &host.message());
    fields.element(OCTET_STRING, signature);
    let mut value = Writer::new();
    value.element(SEQUENCE, &fields.bytes);
    value.bytes
}

/// Reads libp2p's extension: the node's key in protobuf form, and its signature.
fn read_signed_key(value: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    let mut outer = tls_x509::Reader::new(value);
    let fields = outer.expect(SEQUENCE).ok()?;
    outer.finish().ok()?;
    let mut inner = tls_x509::Reader::new(fields);
    let key = inner.expect(OCTET_STRING).ok()?;
    let signature = inner.expect(OCTET_STRING).ok()?;
    inner.finish().ok()?;
    Some((key.to_vec(), signature.to_vec()))
}

/// The certificate and key of this node for TLS. `secret` becomes the P-256 key of the
/// certificate, and fails about once in 2^32 times; the other two are for the nonces of
/// the signatures. One identity can serve every connection.
pub fn identity(
    host: &SecretKey,
    secret: &[u8; 32],
    entropy: &[u8; 32],
    random: &[u8; 32],
) -> Option<Identity> {
    let key = SigningKey::p256(secret)?;
    let info = key_info(&key.public_key())?;
    let mut text = PREFIX.to_vec();
    text.extend_from_slice(&info);
    let signature = host.sign(&text, random)?;
    let params = Params {
        serial: vec![1],
        not_before: NOT_BEFORE,
        not_after: NOT_AFTER,
        common_name: String::new(),
        dns_names: Vec::new(),
        extensions: vec![Extension {
            oid: EXTENSION.to_vec(),
            critical: true,
            value: signed_key(host.public(), &signature),
        }],
    };
    let der = self_signed(&key, &params, entropy);
    Some(Identity {
        chain: vec![der],
        key,
    })
}

/// Checks the peer's certificates as libp2p asks, and gives the node's key.
pub fn check(chain: &[Vec<u8>], now: u64) -> Result<HostKey, Refusal> {
    if chain.len() != 1 {
        return Err(Refusal::Count);
    }
    let Some(der) = chain.first() else {
        return Err(Refusal::Count);
    };
    let Ok(certificate) = Certificate::parse(der) else {
        return Err(Refusal::Certificate);
    };
    if check_self_signed(&certificate, now).is_err() {
        return Err(Refusal::Certificate);
    }
    let mut found: Option<&Extension> = None;
    for extension in &certificate.extensions {
        if extension.oid.as_slice() == EXTENSION {
            if found.is_some() {
                return Err(Refusal::Extension);
            }
            found = Some(extension);
        } else if extension.critical {
            let mut known = false;
            for oid in KNOWN {
                if extension.oid.as_slice() == oid {
                    known = true;
                }
            }
            if !known {
                return Err(Refusal::Extension);
            }
        }
    }
    let Some(extension) = found else {
        return Err(Refusal::Extension);
    };
    let Some((message, signature)) = read_signed_key(&extension.value) else {
        return Err(Refusal::Extension);
    };
    let Some(host) = HostKey::from_message(&message) else {
        return Err(Refusal::Key);
    };
    let Some(info) = key_info(&certificate.key) else {
        return Err(Refusal::Certificate);
    };
    let mut text = PREFIX.to_vec();
    text.extend_from_slice(&info);
    if !host.verifies(&text, &signature) {
        return Err(Refusal::Signature);
    }
    Ok(host)
}
