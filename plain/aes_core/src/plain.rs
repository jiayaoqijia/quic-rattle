// AES on one block (FIPS 197), for Cargo's builds only.
//
// The builds with proofs take `aes_core` of openssl-rattle instead, which stable rustc
// can't read. This has the same functions and passes the same vectors, but nothing is
// proved about it, and its table lookups depend on the key.

#![allow(non_snake_case, non_camel_case_types)]

pub const AES_MAXNR: usize = 14;
pub const AES_BLOCK_SIZE: usize = 16;

/// The round keys.
#[derive(Clone, Copy)]
pub struct AES_KEY {
    words: [u32; 60],
    pub rounds: usize,
}

impl AES_KEY {
    pub fn new() -> AES_KEY {
        AES_KEY {
            words: [0; 60],
            rounds: 0,
        }
    }
}

fn times_two(x: u8) -> u8 {
    (x << 1) ^ if x & 0x80 != 0 { 0x1b } else { 0 }
}

fn multiply(mut a: u8, mut b: u8) -> u8 {
    let mut product = 0;
    while b != 0 {
        if b & 1 != 0 {
            product ^= a;
        }
        a = times_two(a);
        b >>= 1;
    }
    product
}

fn sbox() -> [u8; 256] {
    let mut table = [0u8; 256];
    for (x, entry) in table.iter_mut().enumerate() {
        // The inverse in GF(2^8), by brute force, then the affine map.
        let mut inverse = 0u8;
        if x != 0 {
            for y in 1..=255u8 {
                if multiply(x as u8, y) == 1 {
                    inverse = y;
                }
            }
        }
        let b = inverse;
        *entry =
            b ^ b.rotate_left(1) ^ b.rotate_left(2) ^ b.rotate_left(3) ^ b.rotate_left(4) ^ 0x63;
    }
    table
}

fn table() -> &'static [u8; 256] {
    static TABLE: std::sync::OnceLock<[u8; 256]> = std::sync::OnceLock::new();
    TABLE.get_or_init(sbox)
}

fn sub_word(word: u32) -> u32 {
    let s = table();
    let b = word.to_be_bytes();
    u32::from_be_bytes([
        s[b[0] as usize],
        s[b[1] as usize],
        s[b[2] as usize],
        s[b[3] as usize],
    ])
}

/// Gives 0, or -2 if `bits` is no size of AES. The key has `bits / 8` bytes.
pub fn AES_set_encrypt_key(userKey: &[u8], bits: usize, key: &mut AES_KEY) -> i32 {
    let nk = match bits {
        128 => 4,
        192 => 6,
        256 => 8,
        _ => return -2,
    };
    if userKey.len() != 4 * nk {
        return -1;
    }
    let rounds = nk + 6;
    let total = 4 * (rounds + 1);
    let mut words = [0u32; 60];
    for i in 0..nk {
        words[i] = u32::from_be_bytes([
            userKey[4 * i],
            userKey[4 * i + 1],
            userKey[4 * i + 2],
            userKey[4 * i + 3],
        ]);
    }
    let mut rcon = 1u8;
    for i in nk..total {
        let mut temp = words[i - 1];
        if i % nk == 0 {
            temp = sub_word(temp.rotate_left(8)) ^ ((rcon as u32) << 24);
            rcon = times_two(rcon);
        } else if nk > 6 && i % nk == 4 {
            temp = sub_word(temp);
        }
        words[i] = words[i - nk] ^ temp;
    }
    key.words = words;
    key.rounds = rounds;
    0
}

/// Encrypts one block.
pub fn AES_encrypt(inp: &[u8; 16], key: &AES_KEY) -> [u8; 16] {
    let s = table();
    let mut state = *inp;
    let add = |state: &mut [u8; 16], round: usize| {
        for column in 0..4 {
            let word = key.words[4 * round + column].to_be_bytes();
            for row in 0..4 {
                state[4 * column + row] ^= word[row];
            }
        }
    };
    add(&mut state, 0);
    for round in 1..=key.rounds {
        for byte in state.iter_mut() {
            *byte = s[*byte as usize];
        }
        let old = state;
        for column in 0..4 {
            for row in 0..4 {
                state[4 * column + row] = old[4 * ((column + row) % 4) + row];
            }
        }
        if round != key.rounds {
            for column in 0..4 {
                let a = [
                    state[4 * column],
                    state[4 * column + 1],
                    state[4 * column + 2],
                    state[4 * column + 3],
                ];
                for row in 0..4 {
                    state[4 * column + row] = times_two(a[row])
                        ^ (times_two(a[(row + 1) % 4]) ^ a[(row + 1) % 4])
                        ^ a[(row + 2) % 4]
                        ^ a[(row + 3) % 4];
                }
            }
        }
        add(&mut state, round);
    }
    state
}

#[cfg(test)]
mod tests {
    use super::*;

    // FIPS 197, appendix C.1 and C.3.
    #[test]
    fn vectors_of_fips_197() {
        let plain: [u8; 16] = core::array::from_fn(|i| (i as u8) * 0x11);
        let mut key = AES_KEY::new();
        let bytes: Vec<u8> = (0..16).collect();
        assert_eq!(AES_set_encrypt_key(&bytes, 128, &mut key), 0);
        let out = AES_encrypt(&plain, &key);
        assert_eq!(out[..4], [0x69, 0xc4, 0xe0, 0xd8]);
        assert_eq!(out[12..], [0x70, 0xb4, 0xc5, 0x5a]);
        let bytes: Vec<u8> = (0..32).collect();
        assert_eq!(AES_set_encrypt_key(&bytes, 256, &mut key), 0);
        let out = AES_encrypt(&plain, &key);
        assert_eq!(out[..4], [0x8e, 0xa2, 0xb7, 0xca]);
        assert_eq!(out[12..], [0x4b, 0x49, 0x60, 0x89]);
    }
}
