// The frames that the payload of a packet is made of (RFC 9000, sections 12.4 and 19).

use crate::cid::ConnectionId;
use crate::varint::{MAX_VARINT, put_varint, read_bytes, read_framed, read_u8, read_varint};

/// The most ranges of an ACK frame that are kept. Later ones are read and left out, which
/// only means that those packets look lost until another ACK says otherwise.
pub const MOST_ACK_RANGES: usize = 64;

pub const PADDING: u64 = 0x00;
pub const PING: u64 = 0x01;
pub const ACK: u64 = 0x02;
pub const ACK_ECN: u64 = 0x03;
pub const RESET_STREAM: u64 = 0x04;
pub const STOP_SENDING: u64 = 0x05;
pub const CRYPTO: u64 = 0x06;
pub const NEW_TOKEN: u64 = 0x07;
pub const STREAM: u64 = 0x08;
pub const MAX_DATA: u64 = 0x10;
pub const MAX_STREAM_DATA: u64 = 0x11;
pub const MAX_STREAMS_BIDI: u64 = 0x12;
pub const MAX_STREAMS_UNI: u64 = 0x13;
pub const DATA_BLOCKED: u64 = 0x14;
pub const STREAM_DATA_BLOCKED: u64 = 0x15;
pub const STREAMS_BLOCKED_BIDI: u64 = 0x16;
pub const STREAMS_BLOCKED_UNI: u64 = 0x17;
pub const NEW_CONNECTION_ID: u64 = 0x18;
pub const RETIRE_CONNECTION_ID: u64 = 0x19;
pub const PATH_CHALLENGE: u64 = 0x1a;
pub const PATH_RESPONSE: u64 = 0x1b;
pub const CONNECTION_CLOSE: u64 = 0x1c;
pub const APPLICATION_CLOSE: u64 = 0x1d;
pub const HANDSHAKE_DONE: u64 = 0x1e;

/// The packet numbers that an ACK frame acknowledges, as ranges from the smallest number
/// to the largest of each. The largest range comes first.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ack {
    pub ranges: Vec<(u64, u64)>,
    /// How long the other side waited before it sent this, in its units.
    pub delay: u64,
    /// The counts of ECN marks, if it sends them.
    pub ecn: Option<(u64, u64, u64)>,
}

impl Ack {
    /// The largest packet number that it acknowledges.
    pub fn largest(&self) -> u64 {
        match self.ranges.first() {
            Some((_, largest)) => *largest,
            None => 0,
        }
    }
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Frame {
    /// One or more bytes of padding.
    Padding,
    Ping,
    Ack(Ack),
    ResetStream {
        id: u64,
        code: u64,
        final_size: u64,
    },
    StopSending {
        id: u64,
        code: u64,
    },
    Crypto {
        offset: u64,
        data: Vec<u8>,
    },
    NewToken(Vec<u8>),
    Stream {
        id: u64,
        offset: u64,
        data: Vec<u8>,
        fin: bool,
    },
    MaxData(u64),
    MaxStreamData {
        id: u64,
        most: u64,
    },
    MaxStreams {
        bidi: bool,
        most: u64,
    },
    DataBlocked(u64),
    StreamDataBlocked {
        id: u64,
        limit: u64,
    },
    StreamsBlocked {
        bidi: bool,
        limit: u64,
    },
    NewConnectionId {
        sequence: u64,
        retire_prior_to: u64,
        id: ConnectionId,
        reset_token: [u8; 16],
    },
    RetireConnectionId(u64),
    PathChallenge([u8; 8]),
    PathResponse([u8; 8]),
    /// `frame` is the type of the frame that caused the error, and nothing when the
    /// application closed the connection.
    Close {
        code: u64,
        frame: Option<u64>,
        reason: Vec<u8>,
    },
    HandshakeDone,
}

impl Frame {
    /// Whether the other side has to acknowledge a packet with this frame (RFC 9002,
    /// section 2).
    pub fn is_ack_eliciting(&self) -> bool {
        !matches!(self, Frame::Padding | Frame::Ack(_) | Frame::Close { .. })
    }

    /// Whether the frame may come in an Initial or a Handshake packet (RFC 9000, section
    /// 12.4). The others come only in 1-RTT packets.
    pub fn is_for_handshake(&self) -> bool {
        match self {
            Frame::Padding | Frame::Ping | Frame::Ack(_) | Frame::Crypto { .. } => true,
            Frame::Close { frame, .. } => frame.is_some(),
            _ => false,
        }
    }
}

/// A frame that breaks the rules of its encoding, with the type that it has if that much
/// could be read.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct BadFrame(pub u64);

fn read_ack(bytes: &[u8], with_ecn: bool) -> Option<(Ack, &[u8])> {
    let (largest, rest) = read_varint(bytes)?;
    let (delay, rest) = read_varint(rest)?;
    let (count, rest) = read_varint(rest)?;
    let (first, rest) = read_varint(rest)?;
    let mut smallest = largest.checked_sub(first)?;
    let mut ranges = vec![(smallest, largest)];
    let mut left = rest;
    // Each range takes two bytes at least, so there are no more than this.
    if count > left.len() as u64 {
        return None;
    }
    for _ in 0..count {
        let (gap, rest) = read_varint(left)?;
        let (length, rest) = read_varint(rest)?;
        left = rest;
        let top = smallest.checked_sub(gap)?.checked_sub(2)?;
        smallest = top.checked_sub(length)?;
        if ranges.len() < MOST_ACK_RANGES {
            ranges.push((smallest, top));
        }
    }
    let ecn = if with_ecn {
        let (zero, rest) = read_varint(left)?;
        let (one, rest) = read_varint(rest)?;
        let (marked, rest) = read_varint(rest)?;
        left = rest;
        Some((zero, one, marked))
    } else {
        None
    };
    Some((Ack { ranges, delay, ecn }, left))
}

fn read_cid_frame(bytes: &[u8]) -> Option<(Frame, &[u8])> {
    let (sequence, rest) = read_varint(bytes)?;
    let (retire_prior_to, rest) = read_varint(rest)?;
    let (length, rest) = read_u8(rest)?;
    if length == 0 || retire_prior_to > sequence {
        return None;
    }
    let (id, rest) = read_bytes(rest, length as u64)?;
    let id = ConnectionId::new(id)?;
    let (token, rest) = read_bytes(rest, 16)?;
    let mut reset_token = [0; 16];
    for (place, byte) in reset_token.iter_mut().zip(token) {
        *place = *byte;
    }
    let frame = Frame::NewConnectionId {
        sequence,
        retire_prior_to,
        id,
        reset_token,
    };
    Some((frame, rest))
}

fn read_eight(bytes: &[u8]) -> Option<([u8; 8], &[u8])> {
    let (data, rest) = read_bytes(bytes, 8)?;
    let mut out = [0; 8];
    for (place, byte) in out.iter_mut().zip(data) {
        *place = *byte;
    }
    Some((out, rest))
}

/// Reads one frame of the given type, whose type is already read.
fn read_body(kind: u64, bytes: &[u8]) -> Option<(Frame, &[u8])> {
    match kind {
        PADDING => {
            // Many bytes of padding make one frame.
            let mut count = 0usize;
            for byte in bytes {
                if *byte != 0 {
                    break;
                }
                count = count.saturating_add(1);
            }
            let (_, rest) = bytes.split_at_checked(count)?;
            Some((Frame::Padding, rest))
        }
        PING => Some((Frame::Ping, bytes)),
        ACK | ACK_ECN => {
            let (ack, rest) = read_ack(bytes, kind == ACK_ECN)?;
            Some((Frame::Ack(ack), rest))
        }
        RESET_STREAM => {
            let (id, rest) = read_varint(bytes)?;
            let (code, rest) = read_varint(rest)?;
            let (final_size, rest) = read_varint(rest)?;
            let frame = Frame::ResetStream {
                id,
                code,
                final_size,
            };
            Some((frame, rest))
        }
        STOP_SENDING => {
            let (id, rest) = read_varint(bytes)?;
            let (code, rest) = read_varint(rest)?;
            Some((Frame::StopSending { id, code }, rest))
        }
        CRYPTO => {
            let (offset, rest) = read_varint(bytes)?;
            let (data, rest) = read_framed(rest)?;
            if offset.checked_add(data.len() as u64)? > MAX_VARINT {
                return None;
            }
            let frame = Frame::Crypto {
                offset,
                data: data.to_vec(),
            };
            Some((frame, rest))
        }
        NEW_TOKEN => {
            let (token, rest) = read_framed(bytes)?;
            if token.is_empty() {
                return None;
            }
            Some((Frame::NewToken(token.to_vec()), rest))
        }
        0x08..=0x0f => {
            let (id, rest) = read_varint(bytes)?;
            let (offset, rest) = if kind & 0x04 != 0 {
                read_varint(rest)?
            } else {
                (0, rest)
            };
            let (data, rest) = if kind & 0x02 != 0 {
                read_framed(rest)?
            } else {
                (rest, &[][..])
            };
            if offset.checked_add(data.len() as u64)? > MAX_VARINT {
                return None;
            }
            let frame = Frame::Stream {
                id,
                offset,
                data: data.to_vec(),
                fin: kind & 0x01 != 0,
            };
            Some((frame, rest))
        }
        MAX_DATA => {
            let (most, rest) = read_varint(bytes)?;
            Some((Frame::MaxData(most), rest))
        }
        MAX_STREAM_DATA => {
            let (id, rest) = read_varint(bytes)?;
            let (most, rest) = read_varint(rest)?;
            Some((Frame::MaxStreamData { id, most }, rest))
        }
        MAX_STREAMS_BIDI | MAX_STREAMS_UNI => {
            let (most, rest) = read_varint(bytes)?;
            if most > 1 << 60 {
                return None;
            }
            let bidi = kind == MAX_STREAMS_BIDI;
            Some((Frame::MaxStreams { bidi, most }, rest))
        }
        DATA_BLOCKED => {
            let (limit, rest) = read_varint(bytes)?;
            Some((Frame::DataBlocked(limit), rest))
        }
        STREAM_DATA_BLOCKED => {
            let (id, rest) = read_varint(bytes)?;
            let (limit, rest) = read_varint(rest)?;
            Some((Frame::StreamDataBlocked { id, limit }, rest))
        }
        STREAMS_BLOCKED_BIDI | STREAMS_BLOCKED_UNI => {
            let (limit, rest) = read_varint(bytes)?;
            if limit > 1 << 60 {
                return None;
            }
            let bidi = kind == STREAMS_BLOCKED_BIDI;
            Some((Frame::StreamsBlocked { bidi, limit }, rest))
        }
        NEW_CONNECTION_ID => read_cid_frame(bytes),
        RETIRE_CONNECTION_ID => {
            let (sequence, rest) = read_varint(bytes)?;
            Some((Frame::RetireConnectionId(sequence), rest))
        }
        PATH_CHALLENGE => {
            let (data, rest) = read_eight(bytes)?;
            Some((Frame::PathChallenge(data), rest))
        }
        PATH_RESPONSE => {
            let (data, rest) = read_eight(bytes)?;
            Some((Frame::PathResponse(data), rest))
        }
        CONNECTION_CLOSE | APPLICATION_CLOSE => {
            let (code, rest) = read_varint(bytes)?;
            let (frame, rest) = if kind == CONNECTION_CLOSE {
                let (frame, rest) = read_varint(rest)?;
                (Some(frame), rest)
            } else {
                (None, rest)
            };
            let (reason, rest) = read_framed(rest)?;
            let frame = Frame::Close {
                code,
                frame,
                reason: reason.to_vec(),
            };
            Some((frame, rest))
        }
        HANDSHAKE_DONE => Some((Frame::HandshakeDone, bytes)),
        _ => None,
    }
}

/// Reads all frames of a payload. A payload without frames is wrong too.
pub fn read_frames(payload: &[u8]) -> Result<Vec<Frame>, BadFrame> {
    let mut frames = Vec::new();
    let mut left = payload;
    if left.is_empty() {
        return Err(BadFrame(PADDING));
    }
    // Each frame takes one byte at least.
    for _ in 0..payload.len() {
        if left.is_empty() {
            break;
        }
        let Some((kind, rest)) = read_varint(left) else {
            return Err(BadFrame(PADDING));
        };
        // A frame's type is written in as few bytes as it can be.
        let size = left.len().saturating_sub(rest.len());
        if size != crate::varint::varint_size(kind) {
            return Err(BadFrame(kind));
        }
        match read_body(kind, rest) {
            Some((frame, after)) => {
                frames.push(frame);
                left = after;
            }
            None => return Err(BadFrame(kind)),
        }
    }
    Ok(frames)
}

/// Appends a frame.
pub fn put_frame(out: &mut Vec<u8>, frame: &Frame) {
    match frame {
        Frame::Padding => out.push(0),
        Frame::Ping => put_varint(out, PING),
        Frame::Ack(ack) => put_ack(out, ack),
        Frame::ResetStream {
            id,
            code,
            final_size,
        } => {
            put_varint(out, RESET_STREAM);
            put_varint(out, *id);
            put_varint(out, *code);
            put_varint(out, *final_size);
        }
        Frame::StopSending { id, code } => {
            put_varint(out, STOP_SENDING);
            put_varint(out, *id);
            put_varint(out, *code);
        }
        Frame::Crypto { offset, data } => {
            put_varint(out, CRYPTO);
            put_varint(out, *offset);
            put_varint(out, data.len() as u64);
            out.extend_from_slice(data);
        }
        Frame::NewToken(token) => {
            put_varint(out, NEW_TOKEN);
            put_varint(out, token.len() as u64);
            out.extend_from_slice(token);
        }
        Frame::Stream {
            id,
            offset,
            data,
            fin,
        } => {
            let fin_bit = if *fin { 0x01 } else { 0 };
            put_varint(out, STREAM | 0x04 | 0x02 | fin_bit);
            put_varint(out, *id);
            put_varint(out, *offset);
            put_varint(out, data.len() as u64);
            out.extend_from_slice(data);
        }
        Frame::MaxData(most) => {
            put_varint(out, MAX_DATA);
            put_varint(out, *most);
        }
        Frame::MaxStreamData { id, most } => {
            put_varint(out, MAX_STREAM_DATA);
            put_varint(out, *id);
            put_varint(out, *most);
        }
        Frame::MaxStreams { bidi, most } => {
            put_varint(
                out,
                if *bidi {
                    MAX_STREAMS_BIDI
                } else {
                    MAX_STREAMS_UNI
                },
            );
            put_varint(out, *most);
        }
        Frame::DataBlocked(limit) => {
            put_varint(out, DATA_BLOCKED);
            put_varint(out, *limit);
        }
        Frame::StreamDataBlocked { id, limit } => {
            put_varint(out, STREAM_DATA_BLOCKED);
            put_varint(out, *id);
            put_varint(out, *limit);
        }
        Frame::StreamsBlocked { bidi, limit } => {
            let kind = if *bidi {
                STREAMS_BLOCKED_BIDI
            } else {
                STREAMS_BLOCKED_UNI
            };
            put_varint(out, kind);
            put_varint(out, *limit);
        }
        Frame::NewConnectionId {
            sequence,
            retire_prior_to,
            id,
            reset_token,
        } => {
            put_varint(out, NEW_CONNECTION_ID);
            put_varint(out, *sequence);
            put_varint(out, *retire_prior_to);
            out.push(id.len() as u8);
            out.extend_from_slice(id.as_slice());
            out.extend_from_slice(reset_token);
        }
        Frame::RetireConnectionId(sequence) => {
            put_varint(out, RETIRE_CONNECTION_ID);
            put_varint(out, *sequence);
        }
        Frame::PathChallenge(data) => {
            put_varint(out, PATH_CHALLENGE);
            out.extend_from_slice(data);
        }
        Frame::PathResponse(data) => {
            put_varint(out, PATH_RESPONSE);
            out.extend_from_slice(data);
        }
        Frame::Close {
            code,
            frame,
            reason,
        } => {
            match frame {
                Some(kind) => {
                    put_varint(out, CONNECTION_CLOSE);
                    put_varint(out, *code);
                    put_varint(out, *kind);
                }
                None => {
                    put_varint(out, APPLICATION_CLOSE);
                    put_varint(out, *code);
                }
            }
            put_varint(out, reason.len() as u64);
            out.extend_from_slice(reason);
        }
        Frame::HandshakeDone => put_varint(out, HANDSHAKE_DONE),
    }
}

/// Appends an ACK frame. Its ranges have to come from the largest down, apart from each
/// other; a range that isn't is left out with all that follow.
pub fn put_ack(out: &mut Vec<u8>, ack: &Ack) {
    let Some(&(first_low, first_high)) = ack.ranges.first() else {
        return;
    };
    let mut good = 1usize;
    let mut low = first_low;
    for &(next_low, next_high) in ack.ranges.iter().skip(1) {
        if next_high.saturating_add(2) > low || next_low > next_high {
            break;
        }
        low = next_low;
        good = good.saturating_add(1);
    }
    put_varint(out, if ack.ecn.is_some() { ACK_ECN } else { ACK });
    put_varint(out, first_high);
    put_varint(out, ack.delay);
    put_varint(out, good.saturating_sub(1) as u64);
    put_varint(out, first_high.saturating_sub(first_low));
    let mut smallest = first_low;
    for &(next_low, next_high) in ack.ranges.iter().skip(1).take(good.saturating_sub(1)) {
        put_varint(out, smallest.saturating_sub(next_high).saturating_sub(2));
        put_varint(out, next_high.saturating_sub(next_low));
        smallest = next_low;
    }
    if let Some((zero, one, marked)) = ack.ecn {
        put_varint(out, zero);
        put_varint(out, one);
        put_varint(out, marked);
    }
}
