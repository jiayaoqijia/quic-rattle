// HKDF with SHA-256 and SHA-384 (RFC 5869), for Cargo's builds only.
//
// The builds with proofs take `hkdf_sha2` of openssl-rattle instead, which stable rustc
// can't read. This has the same functions and passes the same vectors, but nothing is
// proved about it.

#![allow(non_snake_case, non_camel_case_types)]

use hmac_sha2::{HMAC_SHA256, HMAC_SHA384};

pub fn HKDF_SHA256_Extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    HMAC_SHA256(salt, ikm)
}

pub fn HKDF_SHA384_Extract(salt: &[u8], ikm: &[u8]) -> [u8; 48] {
    HMAC_SHA384(salt, ikm)
}

fn expand(
    prk: &[u8],
    info: &[u8],
    okm: &mut [u8],
    size: usize,
    mac: &dyn Fn(&[u8], &[u8]) -> Vec<u8>,
) -> i32 {
    if okm.len() > 255 * size {
        return 0;
    }
    let mut previous: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    for chunk in okm.chunks_mut(size) {
        let mut input = previous.clone();
        input.extend_from_slice(info);
        input.push(counter);
        previous = mac(prk, &input);
        chunk.copy_from_slice(&previous[..chunk.len()]);
        counter = counter.wrapping_add(1);
    }
    1
}

/// Gives 1, or 0 if `okm` is longer than 255 hashes.
pub fn HKDF_SHA256_Expand(prk: &[u8], info: &[u8], okm: &mut [u8]) -> i32 {
    expand(prk, info, okm, 32, &|k, d| HMAC_SHA256(k, d).to_vec())
}

pub fn HKDF_SHA384_Expand(prk: &[u8], info: &[u8], okm: &mut [u8]) -> i32 {
    expand(prk, info, okm, 48, &|k, d| HMAC_SHA384(k, d).to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 5869, test case 1.
    #[test]
    fn case_1() {
        let ikm = [0x0b; 22];
        let salt: Vec<u8> = (0..13).collect();
        let info: Vec<u8> = (0xf0..0xfa).collect();
        let prk = HKDF_SHA256_Extract(&salt, &ikm);
        assert_eq!(prk[..4], [0x07, 0x77, 0x09, 0x36]);
        let mut okm = [0; 42];
        assert_eq!(HKDF_SHA256_Expand(&prk, &info, &mut okm), 1);
        assert_eq!(okm[..4], [0x3c, 0xb2, 0x5f, 0x25]);
        assert_eq!(okm[38..], [0x87, 0x18, 0x58, 0x65]);
    }
}
