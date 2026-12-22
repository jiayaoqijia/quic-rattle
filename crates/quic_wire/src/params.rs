// Transport parameters (RFC 9000, section 18): what each side tells the other in the TLS
// handshake about its limits.

use crate::cid::ConnectionId;
use crate::varint::{MAX_VARINT, put_varint, read_bytes, read_framed, read_varint};

const ORIGINAL_DESTINATION_CONNECTION_ID: u64 = 0x00;
const MAX_IDLE_TIMEOUT: u64 = 0x01;
const STATELESS_RESET_TOKEN: u64 = 0x02;
const MAX_UDP_PAYLOAD_SIZE: u64 = 0x03;
const INITIAL_MAX_DATA: u64 = 0x04;
const INITIAL_MAX_STREAM_DATA_BIDI_LOCAL: u64 = 0x05;
const INITIAL_MAX_STREAM_DATA_BIDI_REMOTE: u64 = 0x06;
const INITIAL_MAX_STREAM_DATA_UNI: u64 = 0x07;
const INITIAL_MAX_STREAMS_BIDI: u64 = 0x08;
const INITIAL_MAX_STREAMS_UNI: u64 = 0x09;
const ACK_DELAY_EXPONENT: u64 = 0x0a;
const MAX_ACK_DELAY: u64 = 0x0b;
const DISABLE_ACTIVE_MIGRATION: u64 = 0x0c;
const PREFERRED_ADDRESS: u64 = 0x0d;
const ACTIVE_CONNECTION_ID_LIMIT: u64 = 0x0e;
const INITIAL_SOURCE_CONNECTION_ID: u64 = 0x0f;
const RETRY_SOURCE_CONNECTION_ID: u64 = 0x10;

/// The most parameters that are read. Each takes two bytes at least, and one side sends
/// fewer than twenty that this library knows, so many more only waste time.
const MOST_PARAMETERS: usize = 256;

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Params {
    /// Only from a server: the connection id of the client's first Initial packet.
    pub original_dcid: Option<ConnectionId>,
    /// In milliseconds. Zero means none.
    pub max_idle_timeout: u64,
    /// Only from a server.
    pub stateless_reset_token: Option<[u8; 16]>,
    pub max_udp_payload_size: u64,
    pub initial_max_data: u64,
    pub initial_max_stream_data_bidi_local: u64,
    pub initial_max_stream_data_bidi_remote: u64,
    pub initial_max_stream_data_uni: u64,
    pub initial_max_streams_bidi: u64,
    pub initial_max_streams_uni: u64,
    pub ack_delay_exponent: u64,
    /// In milliseconds.
    pub max_ack_delay: u64,
    pub disable_active_migration: bool,
    pub active_connection_id_limit: u64,
    pub initial_scid: Option<ConnectionId>,
    /// Only from a server that sent a Retry.
    pub retry_scid: Option<ConnectionId>,
}

impl Params {
    /// The values that hold when a parameter isn't sent.
    pub fn new() -> Params {
        Params {
            original_dcid: None,
            max_idle_timeout: 0,
            stateless_reset_token: None,
            max_udp_payload_size: 65527,
            initial_max_data: 0,
            initial_max_stream_data_bidi_local: 0,
            initial_max_stream_data_bidi_remote: 0,
            initial_max_stream_data_uni: 0,
            initial_max_streams_bidi: 0,
            initial_max_streams_uni: 0,
            ack_delay_exponent: 3,
            max_ack_delay: 25,
            disable_active_migration: false,
            active_connection_id_limit: 2,
            initial_scid: None,
            retry_scid: None,
        }
    }

    /// The bytes for the TLS extension `quic_transport_parameters`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if let Some(id) = &self.original_dcid {
            put_id(&mut out, ORIGINAL_DESTINATION_CONNECTION_ID, id);
        }
        if self.max_idle_timeout != 0 {
            put_number(&mut out, MAX_IDLE_TIMEOUT, self.max_idle_timeout);
        }
        if let Some(token) = &self.stateless_reset_token {
            put_varint(&mut out, STATELESS_RESET_TOKEN);
            put_varint(&mut out, 16);
            out.extend_from_slice(token);
        }
        if self.max_udp_payload_size != 65527 {
            put_number(&mut out, MAX_UDP_PAYLOAD_SIZE, self.max_udp_payload_size);
        }
        put_number(&mut out, INITIAL_MAX_DATA, self.initial_max_data);
        put_number(
            &mut out,
            INITIAL_MAX_STREAM_DATA_BIDI_LOCAL,
            self.initial_max_stream_data_bidi_local,
        );
        put_number(
            &mut out,
            INITIAL_MAX_STREAM_DATA_BIDI_REMOTE,
            self.initial_max_stream_data_bidi_remote,
        );
        put_number(
            &mut out,
            INITIAL_MAX_STREAM_DATA_UNI,
            self.initial_max_stream_data_uni,
        );
        put_number(
            &mut out,
            INITIAL_MAX_STREAMS_BIDI,
            self.initial_max_streams_bidi,
        );
        put_number(
            &mut out,
            INITIAL_MAX_STREAMS_UNI,
            self.initial_max_streams_uni,
        );
        if self.ack_delay_exponent != 3 {
            put_number(&mut out, ACK_DELAY_EXPONENT, self.ack_delay_exponent);
        }
        if self.max_ack_delay != 25 {
            put_number(&mut out, MAX_ACK_DELAY, self.max_ack_delay);
        }
        if self.disable_active_migration {
            put_varint(&mut out, DISABLE_ACTIVE_MIGRATION);
            put_varint(&mut out, 0);
        }
        if self.active_connection_id_limit != 2 {
            put_number(
                &mut out,
                ACTIVE_CONNECTION_ID_LIMIT,
                self.active_connection_id_limit,
            );
        }
        if let Some(id) = &self.initial_scid {
            put_id(&mut out, INITIAL_SOURCE_CONNECTION_ID, id);
        }
        if let Some(id) = &self.retry_scid {
            put_id(&mut out, RETRY_SOURCE_CONNECTION_ID, id);
        }
        out
    }

    /// Reads the parameters of the other side, which is a server if `from_server`. It gives
    /// nothing if they break the rules, which is a TRANSPORT_PARAMETER_ERROR.
    pub fn decode(bytes: &[u8], from_server: bool) -> Option<Params> {
        let mut params = Params::new();
        let mut seen: Vec<u64> = Vec::new();
        let mut left = bytes;
        for _ in 0..MOST_PARAMETERS {
            if left.is_empty() {
                break;
            }
            let (id, rest) = read_varint(left)?;
            let (value, rest) = read_framed(rest)?;
            left = rest;
            if id <= RETRY_SOURCE_CONNECTION_ID {
                if seen.contains(&id) {
                    return None;
                }
                seen.push(id);
            }
            if !from_server
                && (id == ORIGINAL_DESTINATION_CONNECTION_ID
                    || id == STATELESS_RESET_TOKEN
                    || id == PREFERRED_ADDRESS
                    || id == RETRY_SOURCE_CONNECTION_ID)
            {
                return None;
            }
            params.take(id, value)?;
        }
        if !left.is_empty() {
            return None;
        }
        if params.max_udp_payload_size < 1200
            || params.ack_delay_exponent > 20
            || params.max_ack_delay >= 1 << 14
            || params.active_connection_id_limit < 2
            || params.initial_max_streams_bidi > 1 << 60
            || params.initial_max_streams_uni > 1 << 60
        {
            return None;
        }
        Some(params)
    }

    fn take(&mut self, id: u64, value: &[u8]) -> Option<()> {
        match id {
            ORIGINAL_DESTINATION_CONNECTION_ID => self.original_dcid = Some(read_id(value)?),
            MAX_IDLE_TIMEOUT => self.max_idle_timeout = read_number(value)?,
            STATELESS_RESET_TOKEN => {
                if value.len() != 16 {
                    return None;
                }
                let mut token = [0; 16];
                for (place, byte) in token.iter_mut().zip(value) {
                    *place = *byte;
                }
                self.stateless_reset_token = Some(token);
            }
            MAX_UDP_PAYLOAD_SIZE => self.max_udp_payload_size = read_number(value)?,
            INITIAL_MAX_DATA => self.initial_max_data = read_number(value)?,
            INITIAL_MAX_STREAM_DATA_BIDI_LOCAL => {
                self.initial_max_stream_data_bidi_local = read_number(value)?
            }
            INITIAL_MAX_STREAM_DATA_BIDI_REMOTE => {
                self.initial_max_stream_data_bidi_remote = read_number(value)?
            }
            INITIAL_MAX_STREAM_DATA_UNI => self.initial_max_stream_data_uni = read_number(value)?,
            INITIAL_MAX_STREAMS_BIDI => self.initial_max_streams_bidi = read_number(value)?,
            INITIAL_MAX_STREAMS_UNI => self.initial_max_streams_uni = read_number(value)?,
            ACK_DELAY_EXPONENT => self.ack_delay_exponent = read_number(value)?,
            MAX_ACK_DELAY => self.max_ack_delay = read_number(value)?,
            DISABLE_ACTIVE_MIGRATION => {
                if !value.is_empty() {
                    return None;
                }
                self.disable_active_migration = true;
            }
            ACTIVE_CONNECTION_ID_LIMIT => self.active_connection_id_limit = read_number(value)?,
            INITIAL_SOURCE_CONNECTION_ID => self.initial_scid = Some(read_id(value)?),
            RETRY_SOURCE_CONNECTION_ID => self.retry_scid = Some(read_id(value)?),
            // A preferred address is for a client to move to. This library never moves,
            // so it only checks that one could be read.
            PREFERRED_ADDRESS => {
                if value.len() < 41 {
                    return None;
                }
            }
            // Unknown parameters are ignored.
            _ => {}
        }
        Some(())
    }
}

fn read_number(value: &[u8]) -> Option<u64> {
    let (number, rest) = read_varint(value)?;
    if !rest.is_empty() {
        return None;
    }
    Some(number)
}

fn read_id(value: &[u8]) -> Option<ConnectionId> {
    let (id, _) = read_bytes(value, value.len() as u64)?;
    ConnectionId::new(id)
}

fn put_number(out: &mut Vec<u8>, id: u64, value: u64) {
    let value = value.min(MAX_VARINT);
    put_varint(out, id);
    put_varint(out, crate::varint::varint_size(value) as u64);
    put_varint(out, value);
}

fn put_id(out: &mut Vec<u8>, id: u64, cid: &ConnectionId) {
    put_varint(out, id);
    put_varint(out, cid.len() as u64);
    out.extend_from_slice(cid.as_slice());
}
