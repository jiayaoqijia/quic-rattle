// How QUIC version 1 writes things down: variable-length integers, connection ids, the
// headers of packets, frames and transport parameters (RFC 9000). Nothing here keeps
// state.

mod cid;
pub mod codes;
mod frame;
mod header;
mod params;
mod varint;

pub use cid::{ConnectionId, MAX_CID};
pub use frame::{Ack, BadFrame, Frame, MOST_ACK_RANGES, put_ack, put_frame, read_frames};
pub use header::{
    Kind, Packet, Protected, VERSION_1, decode_number, number_length, put_long_header,
    put_short_header, read_packet, retry_body, version_negotiation,
};
pub use params::Params;
pub use varint::{
    MAX_VARINT, put_varint, read_bytes, read_framed, read_u8, read_u32, read_varint, varint_size,
};

#[cfg(test)]
mod tests;
