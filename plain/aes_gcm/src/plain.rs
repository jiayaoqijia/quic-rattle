// AES-GCM (NIST SP 800-38D) for a whole message in place, with tags of 16 bytes, for
// Cargo's builds only.
//
// The builds with proofs take `aes_gcm` of openssl-rattle instead, which stable rustc
// can't read. This has the same functions and passes the same vectors, but nothing is
// proved about it.

#![allow(non_snake_case, non_camel_case_types)]

use aes_core::{AES_KEY, AES_encrypt, AES_set_encrypt_key};

/// An AES key, ready for use.
#[derive(Clone, Copy)]
pub struct AES_GCM_KEY {
    aes: AES_KEY,
    h: u128,
}

/// Why a message was refused.
#[derive(Clone, Copy, Debug)]
pub enum AES_GCM_ERROR {
    Length,
    Tag,
}

impl AES_GCM_KEY {
    /// Prepares `key`, or returns `None` if it doesn't have 16, 24 or 32 bytes.
    pub fn new(key: &[u8]) -> Option<AES_GCM_KEY> {
        if key.len() != 16 && key.len() != 24 && key.len() != 32 {
            return None;
        }
        let mut aes = AES_KEY::new();
        AES_set_encrypt_key(key, 8 * key.len(), &mut aes);
        let h = u128::from_be_bytes(AES_encrypt(&[0; 16], &aes));
        Some(AES_GCM_KEY { aes, h })
    }
}

fn times(x: u128, y: u128) -> u128 {
    let mut z = 0u128;
    let mut v = y;
    for i in 0..128 {
        if (x >> (127 - i)) & 1 != 0 {
            z ^= v;
        }
        let low = v & 1;
        v >>= 1;
        if low != 0 {
            v ^= 0xe1 << 120;
        }
    }
    z
}

fn ghash(h: u128, aad: &[u8], text: &[u8]) -> u128 {
    let mut y = 0u128;
    for part in [aad, text] {
        for chunk in part.chunks(16) {
            let mut block = [0u8; 16];
            block[..chunk.len()].copy_from_slice(chunk);
            y = times(y ^ u128::from_be_bytes(block), h);
        }
    }
    let lengths = ((aad.len() as u128 * 8) << 64) | (text.len() as u128 * 8);
    times(y ^ lengths, h)
}

fn first_block(key: &AES_GCM_KEY, iv: &[u8]) -> [u8; 16] {
    if iv.len() == 12 {
        let mut block = [0u8; 16];
        block[..12].copy_from_slice(iv);
        block[15] = 1;
        block
    } else {
        ghash(key.h, &[], iv).to_be_bytes()
    }
}

fn ctr(key: &AES_GCM_KEY, first: &[u8; 16], text: &mut [u8]) {
    let mut counter = *first;
    for chunk in text.chunks_mut(16) {
        let word = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]])
            .wrapping_add(1);
        counter[12..].copy_from_slice(&word.to_be_bytes());
        let stream = AES_encrypt(&counter, &key.aes);
        for (byte, mask) in chunk.iter_mut().zip(stream) {
            *byte ^= mask;
        }
    }
}

fn supported(iv: &[u8], text: &[u8], aad: &[u8]) -> bool {
    !iv.is_empty() && (text.len() as u64) <= 0xfffffffe0 && (aad.len() as u64) < 0x2000000000000000
}

fn tag(key: &AES_GCM_KEY, first: &[u8; 16], aad: &[u8], text: &[u8]) -> [u8; 16] {
    let s = ghash(key.h, aad, text);
    let mask = u128::from_be_bytes(AES_encrypt(first, &key.aes));
    (s ^ mask).to_be_bytes()
}

/// Encrypts `text` in place, and returns the tag.
pub fn AES_GCM_seal(
    key: &AES_GCM_KEY,
    iv: &[u8],
    aad: &[u8],
    text: &mut [u8],
) -> Result<[u8; 16], AES_GCM_ERROR> {
    if !supported(iv, text, aad) {
        return Err(AES_GCM_ERROR::Length);
    }
    let first = first_block(key, iv);
    ctr(key, &first, text);
    Ok(tag(key, &first, aad, text))
}

/// Checks `tag`, and then decrypts `text` in place.
pub fn AES_GCM_open(
    key: &AES_GCM_KEY,
    iv: &[u8],
    aad: &[u8],
    text: &mut [u8],
    tag_bytes: &[u8; 16],
) -> Result<(), AES_GCM_ERROR> {
    if !supported(iv, text, aad) {
        return Err(AES_GCM_ERROR::Length);
    }
    let first = first_block(key, iv);
    let expected = tag(key, &first, aad, text);
    let mut difference = 0u8;
    for (a, b) in expected.iter().zip(tag_bytes) {
        difference |= a ^ b;
    }
    if difference != 0 {
        return Err(AES_GCM_ERROR::Tag);
    }
    ctr(key, &first, text);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex(text: &str) -> Vec<u8> {
        (0..text.len() / 2)
            .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }

    // Test case 4 of the GCM specification (McGrew and Viega).
    #[test]
    fn test_case_4() {
        let key = AES_GCM_KEY::new(&hex("feffe9928665731c6d6a8f9467308308")).unwrap();
        let iv = hex("cafebabefacedbaddecaf888");
        let aad = hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let mut text = hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let plain = text.clone();
        let tag = AES_GCM_seal(&key, &iv, &aad, &mut text).unwrap();
        assert_eq!(
            text,
            hex(
                "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091"
            )
        );
        assert_eq!(tag.to_vec(), hex("5bc94fbc3221a5db94fae95ae7121a47"));
        AES_GCM_open(&key, &iv, &aad, &mut text, &tag).unwrap();
        assert_eq!(text, plain);
        let mut bad = tag;
        bad[0] ^= 1;
        assert!(AES_GCM_open(&key, &iv, &aad, &mut text, &bad).is_err());
    }
}
