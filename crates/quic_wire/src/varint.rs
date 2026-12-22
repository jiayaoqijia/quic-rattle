// QUIC's variable-length integers (RFC 9000, section 16): the two highest bits of the
// first byte say whether the number takes 1, 2, 4 or 8 bytes, and the rest is the number
// in network byte order.

/// The largest number that fits, 2^62 - 1.
pub const MAX_VARINT: u64 = (1 << 62) - 1;

/// How many bytes `value` takes. Numbers above `MAX_VARINT` are written as that.
pub fn varint_size(value: u64) -> usize {
    if value < 64 {
        1
    } else if value < 16384 {
        2
    } else if value < 1 << 30 {
        4
    } else {
        8
    }
}

/// Appends `value`, or `MAX_VARINT` if it is larger.
pub fn put_varint(out: &mut Vec<u8>, value: u64) {
    let value = if value > MAX_VARINT {
        MAX_VARINT
    } else {
        value
    };
    if value < 64 {
        out.push(value as u8);
    } else if value < 16384 {
        out.push(0x40 | (value >> 8) as u8);
        out.push(value as u8);
    } else if value < 1 << 30 {
        let bytes = (value as u32).to_be_bytes();
        out.push(0x80 | bytes[0]);
        out.push(bytes[1]);
        out.push(bytes[2]);
        out.push(bytes[3]);
    } else {
        let bytes = value.to_be_bytes();
        out.push(0xc0 | bytes[0]);
        for byte in bytes.iter().skip(1) {
            out.push(*byte);
        }
    }
}

/// Reads the number at the start of `bytes`, and gives it with what follows. It gives
/// nothing if the bytes end too early. A number may take more bytes than it needs.
pub fn read_varint(bytes: &[u8]) -> Option<(u64, &[u8])> {
    let first = *bytes.first()?;
    let size = 1usize << (first >> 6);
    let (number, rest) = bytes.split_at_checked(size)?;
    let mut value = (first & 0x3f) as u64;
    for byte in number.iter().skip(1) {
        value = (value << 8) | *byte as u64;
    }
    Some((value, rest))
}

/// Reads `count` bytes, and gives them with what follows.
pub fn read_bytes(bytes: &[u8], count: u64) -> Option<(&[u8], &[u8])> {
    if count > bytes.len() as u64 {
        return None;
    }
    bytes.split_at_checked(count as usize)
}

/// Reads a number of bytes and then as many bytes.
pub fn read_framed(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    let (count, rest) = read_varint(bytes)?;
    read_bytes(rest, count)
}

/// Reads one byte.
pub fn read_u8(bytes: &[u8]) -> Option<(u8, &[u8])> {
    let (first, rest) = bytes.split_first()?;
    Some((*first, rest))
}

/// Reads a number of four bytes in network byte order.
pub fn read_u32(bytes: &[u8]) -> Option<(u32, &[u8])> {
    let (number, rest) = bytes.split_at_checked(4)?;
    let mut value = 0u32;
    for byte in number {
        value = (value << 8) | *byte as u32;
    }
    Some((value, rest))
}
