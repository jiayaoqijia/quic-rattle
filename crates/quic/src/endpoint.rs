// What a UDP socket with many connections needs besides them (RFC 9000, sections 5.2, 6,
// 8.1 and 10.3): which connection a datagram is for, whether a new client may come in, and
// the answers that need no connection: Version Negotiation, Retry and stateless resets.

use crate::connection::Accepted;
use quic_crypto::{mac, reset_token, retry_tag, same};
use quic_wire::{ConnectionId, Kind, Packet, read_packet, retry_body, version_negotiation};

/// The length of this side's connection ids.
pub const CID_LENGTH: usize = 8;

/// How long a token from a Retry is good for, in microseconds.
const TOKEN_LIFE: u64 = 10_000_000;

/// The most connection ids that are routed.
pub const MOST_ROUTES: usize = 8192;

/// What to do with a datagram.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Route {
    /// It is for the connection with this number.
    To(u64),
    /// A client wants a new connection: make one with `Connection::accept`, and give it the
    /// datagram.
    New(Accepted),
    /// Send this back to where the datagram came from.
    Answer(Vec<u8>),
    Drop,
}

pub struct Endpoint {
    /// For the tokens of stateless resets, which should stay the same when the node starts
    /// again, and for the tokens of Retry packets.
    reset_key: [u8; 32],
    token_key: [u8; 32],
    routes: Vec<(ConnectionId, u64)>,
}

impl Endpoint {
    pub fn new(reset_key: [u8; 32], token_key: [u8; 32]) -> Endpoint {
        Endpoint {
            reset_key,
            token_key,
            routes: Vec::new(),
        }
    }

    /// Sends the datagrams with this connection id to the connection with this number. It
    /// gives false if there are too many routes.
    pub fn add(&mut self, cid: ConnectionId, number: u64) -> bool {
        if self.routes.len() >= MOST_ROUTES {
            return false;
        }
        self.routes.push((cid, number));
        true
    }

    /// Forgets the routes of a connection.
    pub fn remove(&mut self, number: u64) {
        self.routes.retain(|(_, other)| *other != number);
    }

    pub fn find(&self, cid: &ConnectionId) -> Option<u64> {
        for (known, number) in &self.routes {
            if known == cid {
                return Some(*number);
            }
        }
        None
    }

    /// The token of a stateless reset for a connection id of this side.
    pub fn reset_token(&self, cid: &ConnectionId) -> [u8; 16] {
        reset_token(&self.reset_key, cid.as_slice())
    }

    fn token(&self, address: &[u8], original: &ConnectionId, now: u64) -> Vec<u8> {
        let mut body = Vec::new();
        body.extend_from_slice(&now.to_be_bytes());
        body.push(original.len() as u8);
        body.extend_from_slice(original.as_slice());
        let mut signed = address.to_vec();
        signed.extend_from_slice(&body);
        let tag = mac(&self.token_key, &signed);
        body.extend_from_slice(tag.get(..16).unwrap_or(&[]));
        body
    }

    /// The original connection id in a token of this side, if the token is good.
    fn check_token(&self, address: &[u8], token: &[u8], now: u64) -> Option<ConnectionId> {
        let length = token.len().checked_sub(16)?;
        let (body, tag) = token.split_at_checked(length)?;
        let mut signed = address.to_vec();
        signed.extend_from_slice(body);
        let expected = mac(&self.token_key, &signed);
        if !same(expected.get(..16)?, tag) {
            return None;
        }
        let (time, rest) = body.split_at_checked(8)?;
        let mut bytes = [0; 8];
        for (place, byte) in bytes.iter_mut().zip(time) {
            *place = *byte;
        }
        let made = u64::from_be_bytes(bytes);
        if made > now || now.saturating_sub(made) > TOKEN_LIFE {
            return None;
        }
        let (length, id) = rest.split_first()?;
        if *length as usize != id.len() {
            return None;
        }
        ConnectionId::new(id)
    }

    /// Decides about a datagram from `address`. `random` has to be new for each call. A new
    /// client is let in only if `accepts`, and has to come back with a token first if
    /// `retries`.
    pub fn route(
        &self,
        datagram: &[u8],
        address: &[u8],
        now: u64,
        random: &[u8; 32],
        accepts: bool,
        retries: bool,
    ) -> Route {
        let Some(first) = datagram.first() else {
            return Route::Drop;
        };
        if first & 0x80 == 0 {
            let Some(dcid) = datagram.get(1..1 + CID_LENGTH) else {
                return Route::Drop;
            };
            let Some(dcid) = ConnectionId::new(dcid) else {
                return Route::Drop;
            };
            if let Some(number) = self.find(&dcid) {
                return Route::To(number);
            }
            return self.reset(datagram, &dcid, random);
        }
        let Some((packet, _)) = read_packet(datagram, CID_LENGTH) else {
            return Route::Drop;
        };
        let (dcid, scid) = match &packet {
            Packet::Protected(packet) => (packet.dcid, packet.scid),
            Packet::Retry { dcid, scid, .. } => (*dcid, *scid),
            Packet::Negotiation { dcid, scid, .. } => (*dcid, *scid),
            Packet::Unknown { dcid, scid, .. } => (*dcid, *scid),
        };
        if let Some(number) = self.find(&dcid) {
            return Route::To(number);
        }
        if !accepts || datagram.len() < 1200 {
            return Route::Drop;
        }
        let packet = match packet {
            Packet::Unknown { .. } => {
                return Route::Answer(version_negotiation(&dcid, &scid, random[0]));
            }
            Packet::Protected(packet) => packet,
            _ => return Route::Drop,
        };
        if packet.kind != Kind::Initial || dcid.len() < 8 {
            return Route::Drop;
        }
        if !packet.token.is_empty() {
            return match self.check_token(address, packet.token, now) {
                Some(original) => Route::New(Accepted {
                    dcid,
                    scid,
                    original_dcid: original,
                    retry_scid: Some(dcid),
                    validated: true,
                }),
                None => Route::Drop,
            };
        }
        if retries {
            let Some(fresh) = ConnectionId::new(random.get(1..1 + CID_LENGTH).unwrap_or(&[]))
            else {
                return Route::Drop;
            };
            let token = self.token(address, &dcid, now);
            let mut retry = retry_body(&scid, &fresh, &token, random[9]);
            let tag = retry_tag(dcid.as_slice(), &retry);
            retry.extend_from_slice(&tag);
            return Route::Answer(retry);
        }
        Route::New(Accepted {
            dcid,
            scid,
            original_dcid: dcid,
            retry_scid: None,
            validated: false,
        })
    }

    /// A stateless reset for a short header of a connection that this side doesn't know. It
    /// is shorter than what came, so that two sides can't keep sending them to each other.
    fn reset(&self, datagram: &[u8], dcid: &ConnectionId, random: &[u8; 32]) -> Route {
        if datagram.len() < 22 {
            return Route::Drop;
        }
        let size = (datagram.len() - 1).min(43);
        let mut out = Vec::new();
        out.push(0x40 | (random[0] & 0x3f));
        for i in 1..size.saturating_sub(16) {
            out.push(random[i % 32]);
        }
        out.extend_from_slice(&self.reset_token(dcid));
        Route::Answer(out)
    }
}
