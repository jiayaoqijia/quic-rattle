// The ChaCha20 block function and stream (RFC 8439), for Cargo's builds only.
//
// The builds with proofs take `chacha` of openssl-rattle instead, which stable rustc can't
// read. This has the same functions and passes the same vectors, but nothing is proved
// about it.

#![allow(non_snake_case, non_camel_case_types)]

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

/// One block of the key stream.
pub fn chacha20_block(key: &[u8; 32], counter: u32, iv: &[u8; 12]) -> [u8; 64] {
    let mut start = [0u32; 16];
    start[..4].copy_from_slice(&[0x61707865, 0x3320646e, 0x79622d32, 0x6b206574]);
    for i in 0..8 {
        start[4 + i] = word(key, 4 * i);
    }
    start[12] = counter;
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

/// XORs `text` with the key stream from block `counter` on.
pub fn ChaCha20_ctr32(text: &mut [u8], key: &[u8; 32], counter: u32, iv: &[u8; 12]) {
    for (number, chunk) in text.chunks_mut(64).enumerate() {
        let block = chacha20_block(key, counter.wrapping_add(number as u32), iv);
        for (byte, mask) in chunk.iter_mut().zip(block) {
            *byte ^= mask;
        }
    }
}
