// What a server signs for itself, so that it can check it later without keeping state:
// tokens for addresses, and the tokens of stateless resets.

use hmac_sha2::HMAC_SHA256;

/// HMAC-SHA-256 of `data` under `key`.
pub fn mac(key: &[u8; 32], data: &[u8]) -> [u8; 32] {
    HMAC_SHA256(key, data)
}

/// Whether two byte strings are the same, in a time that depends only on their lengths.
pub fn same(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut difference = 0u8;
    for (x, y) in a.iter().zip(b) {
        difference |= x ^ y;
    }
    difference == 0
}

/// The token that lets the other side tell that this one has lost a connection, for one of
/// its connection ids (RFC 9000, section 10.3.2).
pub fn reset_token(key: &[u8; 32], cid: &[u8]) -> [u8; 16] {
    let full = mac(key, cid);
    let mut token = [0; 16];
    for (place, byte) in token.iter_mut().zip(full) {
        *place = byte;
    }
    token
}
