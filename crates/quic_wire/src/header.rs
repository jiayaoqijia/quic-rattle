// The headers of QUIC's packets (RFC 9000, section 17), up to the packet number, which
// header protection hides. A datagram may hold several packets with long headers one after
// the other, and then at most one with a short header, which goes to its end.

use crate::cid::{ConnectionId, MAX_CID};
use crate::varint::{put_varint, read_bytes, read_framed, read_u8, read_u32, read_varint};

/// The only version that this library speaks.
pub const VERSION_1: u32 = 1;

/// The kinds of packets that are protected and carry frames.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Initial,
    ZeroRtt,
    Handshake,
    /// A short header, protected with the keys of 1-RTT.
    Short,
}

/// A protected packet, as far as it can be read without keys.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Protected<'a> {
    pub kind: Kind,
    pub dcid: ConnectionId,
    /// Empty in a short header.
    pub scid: ConnectionId,
    /// The token of an Initial packet. It is empty in all others.
    pub token: &'a [u8],
    /// The whole packet, from its first byte to the end of its payload.
    pub bytes: &'a [u8],
    /// Where the packet number begins in `bytes`.
    pub number_at: usize,
}

/// What a datagram starts with.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Packet<'a> {
    Protected(Protected<'a>),
    /// A server asks the client to send its Initial packet again with a token.
    Retry {
        dcid: ConnectionId,
        scid: ConnectionId,
        token: &'a [u8],
        /// The packet without its integrity tag, and the tag.
        body: &'a [u8],
        tag: [u8; 16],
    },
    /// The other side speaks none of the versions of this one, and lists its own.
    Negotiation {
        dcid: ConnectionId,
        scid: ConnectionId,
        versions: Vec<u32>,
    },
    /// A long header of a version that this library doesn't speak.
    Unknown {
        version: u32,
        dcid: ConnectionId,
        scid: ConnectionId,
    },
}

fn read_cid(bytes: &[u8]) -> Option<(ConnectionId, &[u8])> {
    let (length, rest) = read_u8(bytes)?;
    if length as usize > MAX_CID {
        return None;
    }
    let (id, rest) = read_bytes(rest, length as u64)?;
    Some((ConnectionId::new(id)?, rest))
}

/// Reads the first packet of `datagram`, and gives it with the packets that follow it.
/// `cid_length` is the length of this side's connection ids, which short headers don't
/// say. It gives nothing if the packet can't be read, and then the rest of the datagram
/// has to be dropped too.
pub fn read_packet(datagram: &[u8], cid_length: usize) -> Option<(Packet<'_>, &[u8])> {
    let (first, after_first) = read_u8(datagram)?;
    if first & 0x80 == 0 {
        // A short header has the fixed bit set.
        if first & 0x40 == 0 || cid_length > MAX_CID {
            return None;
        }
        let (dcid, _) = read_bytes(after_first, cid_length as u64)?;
        let packet = Protected {
            kind: Kind::Short,
            dcid: ConnectionId::new(dcid)?,
            scid: ConnectionId::EMPTY,
            token: &[],
            bytes: datagram,
            number_at: cid_length.checked_add(1)?,
        };
        return Some((Packet::Protected(packet), &[]));
    }
    let (version, rest) = read_u32(after_first)?;
    let (dcid, rest) = read_cid(rest)?;
    let (scid, rest) = read_cid(rest)?;
    if version == 0 {
        let mut versions = Vec::new();
        let mut left = rest;
        for _ in 0..rest.len() / 4 {
            match read_u32(left) {
                Some((one, after)) => {
                    versions.push(one);
                    left = after;
                }
                None => break,
            }
        }
        let packet = Packet::Negotiation {
            dcid,
            scid,
            versions,
        };
        return Some((packet, &[]));
    }
    if version != VERSION_1 {
        let packet = Packet::Unknown {
            version,
            dcid,
            scid,
        };
        return Some((packet, &[]));
    }
    if first & 0x40 == 0 {
        return None;
    }
    let kind = match (first >> 4) & 3 {
        0 => Kind::Initial,
        1 => Kind::ZeroRtt,
        2 => Kind::Handshake,
        _ => {
            let length = rest.len().checked_sub(16)?;
            let (token, tag_bytes) = rest.split_at_checked(length)?;
            let body_length = datagram.len().checked_sub(16)?;
            let (body, _) = datagram.split_at_checked(body_length)?;
            let mut tag = [0; 16];
            for (place, byte) in tag.iter_mut().zip(tag_bytes) {
                *place = *byte;
            }
            let packet = Packet::Retry {
                dcid,
                scid,
                token,
                body,
                tag,
            };
            return Some((packet, &[]));
        }
    };
    let (token, rest) = if kind == Kind::Initial {
        read_framed(rest)?
    } else {
        (&[][..], rest)
    };
    let (length, rest) = read_varint(rest)?;
    if length > rest.len() as u64 {
        return None;
    }
    let number_at = datagram.len().checked_sub(rest.len())?;
    let end = number_at.checked_add(length as usize)?;
    let (bytes, after) = datagram.split_at_checked(end)?;
    let packet = Protected {
        kind,
        dcid,
        scid,
        token,
        bytes,
        number_at,
    };
    Some((Packet::Protected(packet), after))
}

/// Appends the header of a packet with a long header, up to and with its packet number.
/// `rest` is how many bytes follow the packet number: the payload and the tag.
pub fn put_long_header(
    out: &mut Vec<u8>,
    kind: Kind,
    dcid: &ConnectionId,
    scid: &ConnectionId,
    token: &[u8],
    number: u64,
    number_length: usize,
    rest: usize,
) {
    let kind_bits = match kind {
        Kind::Initial => 0u8,
        Kind::ZeroRtt => 1,
        _ => 2,
    };
    let length_bits = (number_length.clamp(1, 4) - 1) as u8;
    out.push(0xc0 | (kind_bits << 4) | length_bits);
    out.extend_from_slice(&VERSION_1.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid.as_slice());
    out.push(scid.len() as u8);
    out.extend_from_slice(scid.as_slice());
    if kind == Kind::Initial {
        put_varint(out, token.len() as u64);
        out.extend_from_slice(token);
    }
    let length = (number_length.clamp(1, 4) as u64).saturating_add(rest as u64);
    put_varint(out, length);
    put_number(out, number, number_length);
}

/// Appends a short header, up to and with its packet number.
pub fn put_short_header(
    out: &mut Vec<u8>,
    key_phase: bool,
    dcid: &ConnectionId,
    number: u64,
    number_length: usize,
) {
    let length_bits = (number_length.clamp(1, 4) - 1) as u8;
    let phase_bit = if key_phase { 0x04 } else { 0 };
    out.push(0x40 | phase_bit | length_bits);
    out.extend_from_slice(dcid.as_slice());
    put_number(out, number, number_length);
}

/// The lowest `length` bytes of a packet number.
fn put_number(out: &mut Vec<u8>, number: u64, length: usize) {
    let bytes = number.to_be_bytes();
    let skip = 8 - length.clamp(1, 4);
    for byte in bytes.iter().skip(skip) {
        out.push(*byte);
    }
}

/// A packet that lists the versions of this side, for a client that asked for another
/// (RFC 9000, section 17.2.1). `dcid` and `scid` are those of the client's packet, which
/// this one swaps. `unused` fills the bits that have no meaning.
pub fn version_negotiation(dcid: &ConnectionId, scid: &ConnectionId, unused: u8) -> Vec<u8> {
    let mut out = vec![0x80 | (unused & 0x7f)];
    out.extend_from_slice(&0u32.to_be_bytes());
    out.push(scid.len() as u8);
    out.extend_from_slice(scid.as_slice());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid.as_slice());
    out.extend_from_slice(&VERSION_1.to_be_bytes());
    out
}

/// A Retry packet without its integrity tag (RFC 9000, section 17.2.5).
pub fn retry_body(dcid: &ConnectionId, scid: &ConnectionId, token: &[u8], unused: u8) -> Vec<u8> {
    let mut out = vec![0xf0 | (unused & 0x0f)];
    out.extend_from_slice(&VERSION_1.to_be_bytes());
    out.push(dcid.len() as u8);
    out.extend_from_slice(dcid.as_slice());
    out.push(scid.len() as u8);
    out.extend_from_slice(scid.as_slice());
    out.extend_from_slice(token);
    out
}

/// How many bytes of a packet number to send, when the other side has acknowledged up to
/// `largest_acked` (RFC 9000, appendix A.2). They have to cover twice the numbers that may
/// not have come.
pub fn number_length(number: u64, largest_acked: Option<u64>) -> usize {
    let unacked = match largest_acked {
        Some(largest) => number.saturating_sub(largest),
        None => number.saturating_add(1),
    };
    if unacked < 1 << 7 {
        1
    } else if unacked < 1 << 15 {
        2
    } else if unacked < 1 << 23 {
        3
    } else {
        4
    }
}

/// The whole packet number whose lowest `length` bytes are `truncated`, when the largest
/// that came so far is `largest` (RFC 9000, appendix A.3).
pub fn decode_number(largest: Option<u64>, truncated: u64, length: usize) -> u64 {
    let bits = 8 * length.clamp(1, 4) as u32;
    let expected = match largest {
        Some(largest) => largest.saturating_add(1),
        None => 0,
    };
    let window = 1u64 << bits;
    let half = window / 2;
    let mask = window - 1;
    let candidate = (expected & !mask) | (truncated & mask);
    if candidate.saturating_add(half) <= expected && candidate < (1u64 << 62) - window {
        candidate + window
    } else if candidate > expected.saturating_add(half) && candidate >= window {
        candidate - window
    } else {
        candidate
    }
}
