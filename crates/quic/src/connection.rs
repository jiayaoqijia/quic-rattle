// A QUIC connection (RFC 9000 and 9002), of a client or of a server. It opens no socket,
// reads no clock and draws no random numbers: datagrams, the time in microseconds and
// connection ids come from the caller, and so does TLS, which gets the CRYPTO data of each
// level and gives back secrets.

use crate::recovery::{Congestion, GRANULARITY, PACKET_THRESHOLD, Rtt};
use crate::space::{Level, MOST_SENT, Record, Sent, Space};
use crate::stream::Stream;
use quic_crypto::{Keys, Suite, initial_keys, retry_tag, same};
use quic_wire::codes::*;
use quic_wire::{
    Ack, ConnectionId, Frame, Kind, Packet, Params, Protected, read_frames, read_packet,
};

/// The most CRYPTO data of one level that may wait to be read, beyond what was read.
pub const MOST_CRYPTO: u64 = 64 * 1024;
/// The smallest datagram that may carry an Initial packet.
pub const MIN_DATAGRAM: usize = 1200;
/// The most connection ids of the other side that are kept.
pub const MOST_PEER_CIDS: usize = 4;
/// The most packets of one datagram that are read.
const MOST_PACKETS: usize = 8;
/// This side's ack delay exponent and longest ack delay.
const ACK_DELAY_EXPONENT: u64 = 3;
const MAX_ACK_DELAY: u64 = 25_000;
/// How many packets that ask for one may come before an ACK is sent.
const ACK_EVERY: u64 = 2;
/// How many packets of ACK frames alone may wait for an acknowledgement before the next
/// one asks for it with a PING.
const ACKS_ALONE: usize = 16;

/// What the user of a connection decides.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Config {
    /// How long a connection may go without a packet, in microseconds.
    pub idle_timeout: u64,
    /// After how long without sending to send a PING, or zero for never.
    pub keep_alive: u64,
    /// How many bytes of a stream, and of all streams, may wait to be used.
    pub stream_window: u64,
    pub connection_window: u64,
    /// How many streams the other side may have open at a time.
    pub most_streams: u64,
    /// The size of the datagrams that are sent, at least 1200.
    pub datagram_size: usize,
}

/// Why a connection ended.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Ending {
    /// This side closed it, with a code of the transport or of the application.
    Local { code: u64, application: bool },
    /// The other side did.
    Peer {
        code: u64,
        application: bool,
        reason: Vec<u8>,
    },
    /// Nothing came for too long.
    Idle,
    /// The other side said with a stateless reset that it lost the connection.
    Reset,
    /// The other side speaks no version that this one does.
    Version,
}

#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Event {
    /// The handshake is over, and streams can be opened.
    Connected,
    /// The other side opened a stream.
    Opened(u64),
    /// Bytes came on a stream, in order. Call `consumed` once they are used.
    Data(u64, Vec<u8>),
    /// The other side won't send more on a stream.
    Finished(u64),
    /// The other side cut off its half of a stream, with this code.
    Reset(u64, u64),
    /// The other side wants nothing more on a stream, which this side then resets.
    Stopped(u64, u64),
    Closed(Ending),
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum State {
    Open,
    /// This side closed the connection, and answers with its CONNECTION_CLOSE until then.
    Closing(u64),
    /// The other side closed it, and nothing is sent until then.
    Draining(u64),
    Closed,
}

/// A transport error that closes the connection.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Fault {
    pub code: u64,
    pub frame: u64,
}

fn fault(code: u64) -> Fault {
    Fault { code, frame: 0 }
}

/// The 1-RTT keys, with those for key updates (RFC 9001, section 6).
struct Phases {
    read: Keys,
    read_next: Keys,
    read_previous: Option<Keys>,
    write: Keys,
    read_phase: bool,
    write_phase: bool,
    /// The lowest packet number that came with the current read keys.
    first_of_phase: Option<u64>,
    /// How many packets were sealed with the current write keys, the first of them, and
    /// whether one of them was acknowledged.
    sealed: u64,
    first_sealed: Option<u64>,
    acked_in_phase: bool,
    /// How many packets failed to open.
    failures: u64,
}

/// What a server knows of a client from its first Initial packet.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Accepted {
    /// The connection ids in that packet: the client's choice for this side, and its own.
    pub dcid: ConnectionId,
    pub scid: ConnectionId,
    /// The connection id of the client's very first Initial, which is `dcid` unless the
    /// client came back after a Retry.
    pub original_dcid: ConnectionId,
    /// The connection id of the Retry, if there was one.
    pub retry_scid: Option<ConnectionId>,
    /// Whether a token proves that the client is at its address.
    pub validated: bool,
}

pub struct Connection {
    config: Config,
    is_client: bool,
    state: State,
    ending: Option<Ending>,
    local_cid: ConnectionId,
    remote_cid: ConnectionId,
    remote_sequence: u64,
    /// Other connection ids of the other side: number, id and reset token.
    peer_cids: Vec<(u64, ConnectionId, [u8; 16])>,
    retire_prior_to: u64,
    retire_wanted: Vec<u64>,
    original_dcid: ConnectionId,
    retry_scid: Option<ConnectionId>,
    /// The token for Initial packets, from a Retry.
    token: Vec<u8>,
    peer_reset_tokens: Vec<[u8; 16]>,
    initial: Space,
    handshake: Space,
    data: Space,
    phases: Option<Phases>,
    rtt: Rtt,
    congestion: Congestion,
    pto_count: u32,
    local_params: Params,
    peer_params: Option<Params>,
    handshake_complete: bool,
    handshake_confirmed: bool,
    handshake_done_wanted: bool,
    address_validated: bool,
    bytes_received: u64,
    bytes_sent: u64,
    got_server_packet: bool,
    last_activity: u64,
    /// Whether a packet that asks for an acknowledgement went out since the last packet came.
    eliciting_since_activity: bool,
    last_sent: u64,
    last_eliciting_sent: u64,
    ping_wanted: bool,
    streams: Vec<Stream>,
    next_local_index: u64,
    next_peer_index: u64,
    /// How many streams each side may open in all: this side's limit for the other, and the
    /// other's for this one.
    peer_stream_limit: u64,
    local_stream_limit: u64,
    peer_streams_closed: u64,
    max_streams_wanted: bool,
    /// Flow control of the whole connection.
    data_sent: u64,
    data_limit: u64,
    received_total: u64,
    received_limit: u64,
    consumed_total: u64,
    max_data_wanted: bool,
    path_responses: Vec<[u8; 8]>,
    /// The frame and the levels to close with, and whether it has to be sent.
    close_frame: Option<Frame>,
    close_wanted: bool,
    /// How many datagrams came while closing, and whether a CONNECTION_CLOSE was made to
    /// be sent, or had a time of its own to be.
    closing_received: u64,
    close_tried: bool,
    events: Vec<Event>,
    told_closed: bool,
}

fn level_of(kind: Kind) -> Option<Level> {
    match kind {
        Kind::Initial => Some(Level::Initial),
        Kind::Handshake => Some(Level::Handshake),
        Kind::Short => Some(Level::Application),
        Kind::ZeroRtt => None,
    }
}

/// Whether some range of an ACK frame has this number.
fn acks(ack: &Ack, number: u64) -> bool {
    for &(low, high) in &ack.ranges {
        if low <= number && number <= high {
            return true;
        }
    }
    false
}

impl Connection {
    fn new(
        config: Config,
        is_client: bool,
        local_cid: ConnectionId,
        remote_cid: ConnectionId,
        now: u64,
    ) -> Connection {
        let mut params = Params::new();
        params.max_idle_timeout = config.idle_timeout / 1000;
        params.max_udp_payload_size = config.datagram_size.max(MIN_DATAGRAM) as u64;
        params.initial_max_data = config.connection_window;
        params.initial_max_stream_data_bidi_local = config.stream_window;
        params.initial_max_stream_data_bidi_remote = config.stream_window;
        params.initial_max_stream_data_uni = 0;
        params.initial_max_streams_bidi = config.most_streams;
        params.initial_max_streams_uni = 0;
        params.ack_delay_exponent = ACK_DELAY_EXPONENT;
        params.max_ack_delay = MAX_ACK_DELAY / 1000;
        params.disable_active_migration = true;
        params.active_connection_id_limit = MOST_PEER_CIDS as u64;
        params.initial_scid = Some(local_cid);
        Connection {
            config,
            is_client,
            state: State::Open,
            ending: None,
            local_cid,
            remote_cid,
            remote_sequence: 0,
            peer_cids: Vec::new(),
            retire_prior_to: 0,
            retire_wanted: Vec::new(),
            original_dcid: remote_cid,
            retry_scid: None,
            token: Vec::new(),
            peer_reset_tokens: Vec::new(),
            initial: Space::new(),
            handshake: Space::new(),
            data: Space::new(),
            phases: None,
            rtt: Rtt::new(),
            congestion: Congestion::new(config.datagram_size.max(MIN_DATAGRAM) as u64),
            pto_count: 0,
            local_params: params,
            peer_params: None,
            handshake_complete: false,
            handshake_confirmed: false,
            handshake_done_wanted: false,
            address_validated: is_client,
            bytes_received: 0,
            bytes_sent: 0,
            got_server_packet: false,
            last_activity: now,
            eliciting_since_activity: false,
            last_sent: now,
            last_eliciting_sent: now,
            ping_wanted: false,
            streams: Vec::new(),
            next_local_index: 0,
            next_peer_index: 0,
            peer_stream_limit: config.most_streams,
            local_stream_limit: 0,
            peer_streams_closed: 0,
            max_streams_wanted: false,
            data_sent: 0,
            data_limit: 0,
            received_total: 0,
            received_limit: config.connection_window,
            consumed_total: 0,
            max_data_wanted: false,
            path_responses: Vec::new(),
            close_frame: None,
            close_wanted: false,
            closing_received: 0,
            close_tried: false,
            events: Vec::new(),
            told_closed: false,
        }
    }

    /// A client's connection. `local_cid` is how the server will name it, and `remote_cid`
    /// is the first connection id of the server, which has to have 8 bytes at least and be
    /// random. TLS's first CRYPTO data goes in with `send_crypto`.
    pub fn connect(
        config: Config,
        local_cid: ConnectionId,
        remote_cid: ConnectionId,
        now: u64,
    ) -> Option<Connection> {
        if remote_cid.len() < 8 {
            return None;
        }
        let mut connection = Connection::new(config, true, local_cid, remote_cid, now);
        let (client, server) = initial_keys(remote_cid.as_slice())?;
        connection.initial.write = Some(client);
        connection.initial.read = Some(server);
        Some(connection)
    }

    /// A server's connection for a client whose first Initial packet was `accepted`, which
    /// has to be given to `receive` next. `reset_token` is the token of a stateless reset
    /// for `local_cid`.
    pub fn accept(
        config: Config,
        accepted: &Accepted,
        local_cid: ConnectionId,
        reset_token: [u8; 16],
        now: u64,
    ) -> Option<Connection> {
        let mut connection = Connection::new(config, false, local_cid, accepted.scid, now);
        let (client, server) = initial_keys(accepted.dcid.as_slice())?;
        connection.initial.write = Some(server);
        connection.initial.read = Some(client);
        connection.original_dcid = accepted.original_dcid;
        connection.retry_scid = accepted.retry_scid;
        connection.address_validated = accepted.validated;
        connection.local_params.original_dcid = Some(accepted.original_dcid);
        connection.local_params.retry_scid = accepted.retry_scid;
        connection.local_params.stateless_reset_token = Some(reset_token);
        Some(connection)
    }

    pub fn is_client(&self) -> bool {
        self.is_client
    }

    pub fn local_cid(&self) -> ConnectionId {
        self.local_cid
    }

    /// The connection id that the client chose first, by which a server also finds it.
    pub fn original_dcid(&self) -> ConnectionId {
        self.original_dcid
    }

    /// The transport parameters for TLS's extension.
    pub fn local_params(&self) -> Vec<u8> {
        self.local_params.encode()
    }

    pub fn peer_params(&self) -> Option<&Params> {
        self.peer_params.as_ref()
    }

    pub fn is_established(&self) -> bool {
        self.handshake_complete && self.state == State::Open
    }

    /// Whether nothing more will happen on it.
    pub fn is_closed(&self) -> bool {
        self.state == State::Closed
    }

    /// Counts packets as if they had failed to open, since a test can't send 2^52.
    #[cfg(test)]
    pub(crate) fn add_failures(&mut self, count: u64) {
        if let Some(phases) = self.phases.as_mut() {
            phases.failures = phases.failures.saturating_add(count);
        }
    }

    /// Whether it is closing or closed.
    pub fn is_closing(&self) -> bool {
        self.state != State::Open
    }

    pub fn ending(&self) -> Option<&Ending> {
        self.ending.as_ref()
    }

    /// The smoothed round-trip time, in microseconds.
    pub fn rtt(&self) -> u64 {
        self.rtt.smoothed
    }

    pub fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }

    fn space(&self, level: Level) -> &Space {
        match level {
            Level::Initial => &self.initial,
            Level::Handshake => &self.handshake,
            Level::Application => &self.data,
        }
    }

    fn space_mut(&mut self, level: Level) -> &mut Space {
        match level {
            Level::Initial => &mut self.initial,
            Level::Handshake => &mut self.handshake,
            Level::Application => &mut self.data,
        }
    }

    // ---------------------------------------------------------------- TLS's side

    /// The CRYPTO data of a level that came in order, for TLS.
    pub fn take_crypto(&mut self, level: Level) -> Vec<u8> {
        self.space_mut(level).crypto_in.take()
    }

    /// CRYPTO data of TLS to send at a level.
    pub fn send_crypto(&mut self, level: Level, bytes: &[u8]) {
        if !bytes.is_empty() {
            self.space_mut(level).crypto_out.push(bytes);
        }
    }

    /// The secrets of a level from TLS. Initial keys come from the connection ids. It
    /// gives false if they are of no use.
    pub fn set_keys(&mut self, level: Level, suite: Suite, read: &[u8], write: &[u8]) -> bool {
        let (Some(read_keys), Some(write_keys)) = (Keys::new(suite, read), Keys::new(suite, write))
        else {
            return false;
        };
        match level {
            Level::Initial => false,
            Level::Handshake => {
                self.handshake.read = Some(read_keys);
                self.handshake.write = Some(write_keys);
                true
            }
            Level::Application => {
                let Some(read_next) = read_keys.next() else {
                    return false;
                };
                self.phases = Some(Phases {
                    read: read_keys,
                    read_next,
                    read_previous: None,
                    write: write_keys,
                    read_phase: false,
                    write_phase: false,
                    first_of_phase: None,
                    sealed: 0,
                    first_sealed: None,
                    acked_in_phase: false,
                    failures: 0,
                });
                true
            }
        }
    }

    /// The other side's transport parameters, from TLS. A client gets them from the
    /// server's EncryptedExtensions, and a server from the ClientHello. It closes the
    /// connection if they break the rules.
    pub fn set_peer_params(&mut self, bytes: &[u8], now: u64) -> bool {
        let Some(params) = Params::decode(bytes, self.is_client) else {
            self.fail(fault(TRANSPORT_PARAMETER_ERROR), now);
            return false;
        };
        let good = if self.is_client {
            params.original_dcid == Some(self.original_dcid)
                && params.initial_scid == Some(self.remote_cid)
                && params.retry_scid == self.retry_scid
        } else {
            params.initial_scid == Some(self.remote_cid)
        };
        if !good {
            self.fail(fault(TRANSPORT_PARAMETER_ERROR), now);
            return false;
        }
        if let Some(token) = params.stateless_reset_token {
            self.peer_reset_tokens.push(token);
        }
        self.data_limit = params.initial_max_data;
        self.local_stream_limit = params.initial_max_streams_bidi;
        let datagram = self.config.datagram_size.max(MIN_DATAGRAM) as u64;
        if params.max_udp_payload_size < datagram {
            self.config.datagram_size = params.max_udp_payload_size as usize;
        }
        self.peer_params = Some(params);
        true
    }

    /// TLS's handshake is over. A server confirms it now and tells the client so.
    pub fn handshake_done(&mut self, now: u64) {
        if self.handshake_complete || self.phases.is_none() {
            return;
        }
        self.handshake_complete = true;
        self.events.push(Event::Connected);
        if !self.is_client {
            self.handshake_done_wanted = true;
            self.confirm(now);
        }
    }

    fn confirm(&mut self, _now: u64) {
        if self.handshake_confirmed {
            return;
        }
        self.handshake_confirmed = true;
        let bytes = self.handshake.discard();
        self.congestion.on_dropped(bytes);
        if !self.initial.discarded {
            let bytes = self.initial.discard();
            self.congestion.on_dropped(bytes);
        }
        self.pto_count = 0;
    }

    fn drop_initial(&mut self) {
        if !self.initial.discarded {
            let bytes = self.initial.discard();
            self.congestion.on_dropped(bytes);
            self.pto_count = 0;
        }
    }

    // ---------------------------------------------------------------- Closing

    /// Closes the connection, with a code of the application or of the transport.
    pub fn close(&mut self, code: u64, application: bool, reason: &[u8], now: u64) {
        if self.state != State::Open {
            return;
        }
        let frame = if application {
            Frame::Close {
                code,
                frame: None,
                reason: reason.to_vec(),
            }
        } else {
            Frame::Close {
                code,
                frame: Some(0),
                reason: reason.to_vec(),
            }
        };
        self.close_frame = Some(frame);
        self.close_wanted = true;
        self.end(Ending::Local { code, application });
        let until = now.saturating_add(self.three_probes());
        self.state = State::Closing(until);
    }

    fn fail(&mut self, error: Fault, now: u64) {
        if self.state != State::Open {
            return;
        }
        self.close_frame = Some(Frame::Close {
            code: error.code,
            frame: Some(error.frame),
            reason: Vec::new(),
        });
        self.close_wanted = true;
        self.end(Ending::Local {
            code: error.code,
            application: false,
        });
        let until = now.saturating_add(self.three_probes());
        self.state = State::Closing(until);
    }

    fn end(&mut self, ending: Ending) {
        if self.ending.is_none() {
            self.ending = Some(ending.clone());
        }
        if !self.told_closed {
            self.told_closed = true;
            self.events.push(Event::Closed(ending));
        }
    }

    fn three_probes(&self) -> u64 {
        self.rtt
            .probe_time()
            .saturating_add(MAX_ACK_DELAY)
            .saturating_mul(3)
    }

    // ---------------------------------------------------------------- Receiving

    /// Takes in a datagram that came for this connection.
    pub fn receive(&mut self, datagram: &[u8], now: u64) {
        match self.state {
            State::Closed | State::Draining(_) => return,
            State::Closing(_) => {
                // It only answers with its CONNECTION_CLOSE again, and only to the first,
                // second, fourth, eighth... datagram, as RFC 9000, 10.2.1 asks to limit
                // them, and a datagram of a few bytes can bring one of a hundred.
                self.bytes_received = self.bytes_received.saturating_add(datagram.len() as u64);
                self.closing_received = self.closing_received.saturating_add(1);
                let count = self.closing_received;
                if count & count.saturating_sub(1) == 0 {
                    self.close_wanted = true;
                }
                return;
            }
            State::Open => {}
        }
        self.bytes_received = self.bytes_received.saturating_add(datagram.len() as u64);
        let mut left = datagram;
        let mut opened_any = false;
        let mut failed_any = false;
        for _ in 0..MOST_PACKETS {
            if left.is_empty() || self.state != State::Open {
                break;
            }
            let Some((packet, rest)) = read_packet(left, self.local_cid.len()) else {
                failed_any = true;
                break;
            };
            left = rest;
            match packet {
                Packet::Protected(packet) => match self.receive_packet(&packet, now) {
                    Ok(true) => opened_any = true,
                    Ok(false) => failed_any = true,
                    Err(error) => {
                        self.fail(error, now);
                        return;
                    }
                },
                Packet::Retry {
                    scid,
                    token,
                    body,
                    tag,
                    ..
                } => {
                    self.on_retry(scid, token, body, &tag);
                    break;
                }
                Packet::Negotiation { versions, .. } => {
                    if self.is_client
                        && !self.got_server_packet
                        && !versions.contains(&quic_wire::VERSION_1)
                    {
                        self.end(Ending::Version);
                        self.state = State::Closed;
                    }
                    break;
                }
                Packet::Unknown { .. } => break,
            }
        }
        if failed_any && !opened_any {
            self.check_reset(datagram);
        }
    }

    /// Whether a datagram is a stateless reset of the other side (RFC 9000, 10.3.1).
    fn check_reset(&mut self, datagram: &[u8]) {
        if datagram.len() < 21 {
            return;
        }
        let Some(tail) = datagram.get(datagram.len() - 16..) else {
            return;
        };
        let mut found = false;
        for token in &self.peer_reset_tokens {
            if same(token, tail) {
                found = true;
            }
        }
        for (_, _, token) in &self.peer_cids {
            if same(token, tail) {
                found = true;
            }
        }
        if found {
            self.end(Ending::Reset);
            self.state = State::Closed;
        }
    }

    fn on_retry(&mut self, scid: ConnectionId, token: &[u8], body: &[u8], tag: &[u8; 16]) {
        // Also one from the id that the Initial went to (RFC 9000, 17.2.5.2).
        if !self.is_client
            || self.retry_scid.is_some()
            || self.got_server_packet
            || token.is_empty()
            || scid == self.original_dcid
        {
            return;
        }
        let expected = retry_tag(self.original_dcid.as_slice(), body);
        if !same(&expected, tag) {
            return;
        }
        let Some((client, server)) = initial_keys(scid.as_slice()) else {
            return;
        };
        self.retry_scid = Some(scid);
        self.remote_cid = scid;
        self.token = token.to_vec();
        self.initial.write = Some(client);
        self.initial.read = Some(server);
        let mut bytes = 0u64;
        for sent in &self.initial.sent {
            if sent.in_flight {
                bytes = bytes.saturating_add(sent.size);
            }
        }
        self.congestion.on_dropped(bytes);
        self.initial.sent = Vec::new();
        self.initial.loss_time = None;
        self.initial.crypto_out.resend_all();
    }

    /// Takes in one packet. It gives whether the packet could be opened.
    fn receive_packet(&mut self, packet: &Protected, now: u64) -> Result<bool, Fault> {
        let Some(level) = level_of(packet.kind) else {
            return Ok(false);
        };
        if packet.dcid != self.local_cid
            && !(level == Level::Initial && !self.is_client && packet.dcid.len() >= 8)
        {
            return Ok(false);
        }
        // A server reads no 1-RTT packet before the handshake is over (RFC 9001, 5.7).
        if level == Level::Application && !self.is_client && !self.handshake_complete {
            return Ok(false);
        }
        let Some(payload_and_number) = self.unprotect(level, packet) else {
            // Past the integrity limit, forgeries could get through (RFC 9001, 6.6).
            if let Some(phases) = &self.phases {
                if phases.failures > phases.read.suite.integrity_limit() {
                    return Err(fault(AEAD_LIMIT_REACHED));
                }
            }
            return Ok(false);
        };
        let (first, number, payload) = payload_and_number;
        let reserved = if packet.kind == Kind::Short {
            first & 0x18
        } else {
            first & 0x0c
        };
        if reserved != 0 {
            return Err(fault(PROTOCOL_VIOLATION));
        }
        if self.space(level).is_duplicate(number) {
            return Ok(true);
        }
        if self.is_client && !self.got_server_packet && level != Level::Application {
            self.got_server_packet = true;
            self.remote_cid = packet.scid;
        }
        if !self.is_client && level == Level::Handshake {
            self.address_validated = true;
            self.drop_initial();
        }
        let frames = match read_frames(&payload) {
            Ok(frames) => frames,
            Err(bad) => {
                return Err(Fault {
                    code: FRAME_ENCODING_ERROR,
                    frame: bad.0,
                });
            }
        };
        self.last_activity = now;
        self.eliciting_since_activity = false;
        let mut eliciting = false;
        for frame in frames {
            if frame.is_ack_eliciting() {
                eliciting = true;
            }
            if level != Level::Application && !frame.is_for_handshake() {
                return Err(fault(PROTOCOL_VIOLATION));
            }
            self.take_frame(level, frame, now)?;
            if self.state != State::Open {
                return Ok(true);
            }
        }
        let space = self.space_mut(level);
        space.on_received(number, now);
        if eliciting {
            space.eliciting_since_ack = space.eliciting_since_ack.saturating_add(1);
            if level != Level::Application || space.eliciting_since_ack >= ACK_EVERY {
                space.ack_wanted = true;
            } else if space.ack_deadline.is_none() {
                space.ack_deadline = Some(now.saturating_add(MAX_ACK_DELAY));
            }
        }
        Ok(true)
    }

    /// Takes off the protection of a packet, and gives its first byte, its number and its
    /// payload.
    fn unprotect(&mut self, level: Level, packet: &Protected) -> Option<(u8, u64, Vec<u8>)> {
        let largest = self.space(level).largest_received.map(|(number, _)| number);
        if level != Level::Application {
            let keys = self.space(level).read.as_ref()?;
            let clear = keys.unprotect(packet.bytes, packet.number_at)?;
            let number = quic_wire::decode_number(largest, clear.truncated, clear.number_length);
            let payload = keys.open(&clear, number)?;
            return Some((clear.first, number, payload));
        }
        let phases = self.phases.as_mut()?;
        let clear = phases.read.unprotect(packet.bytes, packet.number_at)?;
        let number = quic_wire::decode_number(largest, clear.truncated, clear.number_length);
        let phase = clear.first & 0x04 != 0;
        if phase == phases.read_phase {
            match phases.read.open(&clear, number) {
                Some(payload) => {
                    if phases.first_of_phase.is_none() {
                        phases.first_of_phase = Some(number);
                    }
                    return Some((clear.first, number, payload));
                }
                None => {
                    phases.failures = phases.failures.saturating_add(1);
                    return None;
                }
            }
        }
        // An older packet with the keys before the last update.
        let older = match phases.first_of_phase {
            Some(first) => number < first,
            None => false,
        };
        if older {
            let previous = phases.read_previous.as_ref()?;
            return match previous.open(&clear, number) {
                Some(payload) => Some((clear.first, number, payload)),
                None => {
                    phases.failures = phases.failures.saturating_add(1);
                    None
                }
            };
        }
        // A key update.
        let Some(payload) = phases.read_next.open(&clear, number) else {
            phases.failures = phases.failures.saturating_add(1);
            return None;
        };
        let next = phases.read_next.next()?;
        let current = std::mem::replace(&mut phases.read, phases.read_next.clone());
        phases.read_previous = Some(current);
        phases.read_next = next;
        phases.first_of_phase = Some(number);
        let initiated_by_peer = phases.write_phase == phases.read_phase;
        phases.read_phase = phase;
        if initiated_by_peer {
            phases.write = phases.write.next()?;
            phases.write_phase = phase;
            phases.sealed = 0;
            phases.first_sealed = None;
            phases.acked_in_phase = false;
        }
        Some((clear.first, number, payload))
    }

    fn take_frame(&mut self, level: Level, frame: Frame, now: u64) -> Result<(), Fault> {
        match frame {
            Frame::Padding | Frame::Ping => Ok(()),
            Frame::Ack(ack) => self.on_ack(level, &ack, now),
            Frame::Crypto { offset, data } => {
                let space = self.space_mut(level);
                let limit = space.crypto_in.read().saturating_add(MOST_CRYPTO);
                match space.crypto_in.insert(offset, &data, false, limit) {
                    Ok(()) => Ok(()),
                    Err(_) => Err(fault(CRYPTO_BUFFER_EXCEEDED)),
                }
            }
            Frame::NewToken(_) => {
                if self.is_client {
                    Ok(())
                } else {
                    Err(fault(PROTOCOL_VIOLATION))
                }
            }
            Frame::Stream {
                id,
                offset,
                data,
                fin,
            } => self.on_stream(id, offset, &data, fin),
            Frame::ResetStream {
                id,
                code,
                final_size,
            } => self.on_reset(id, code, final_size),
            Frame::StopSending { id, code } => {
                let Some(place) = self.find_stream(id, true)? else {
                    return Ok(());
                };
                if let Some(stream) = self.streams.get_mut(place) {
                    if stream.reset_code.is_none() {
                        stream.reset_code = Some(code);
                        stream.reset_wanted = true;
                        self.events.push(Event::Stopped(id, code));
                    }
                }
                Ok(())
            }
            Frame::MaxData(most) => {
                self.data_limit = self.data_limit.max(most);
                Ok(())
            }
            Frame::MaxStreamData { id, most } => {
                let Some(place) = self.find_stream(id, true)? else {
                    return Ok(());
                };
                if let Some(stream) = self.streams.get_mut(place) {
                    stream.send_max = stream.send_max.max(most);
                }
                Ok(())
            }
            Frame::MaxStreams { bidi, most } => {
                if bidi {
                    self.local_stream_limit = self.local_stream_limit.max(most);
                }
                Ok(())
            }
            Frame::DataBlocked(_)
            | Frame::StreamDataBlocked { .. }
            | Frame::StreamsBlocked { .. } => Ok(()),
            Frame::NewConnectionId {
                sequence,
                retire_prior_to,
                id,
                reset_token,
            } => self.on_new_cid(sequence, retire_prior_to, id, reset_token),
            // This side gives out only its first connection id: a higher number was never
            // given, and the first is the one this packet came to (RFC 9000, 19.16).
            Frame::RetireConnectionId(_) => Err(fault(PROTOCOL_VIOLATION)),
            Frame::PathChallenge(data) => {
                if self.path_responses.len() < 4 {
                    self.path_responses.push(data);
                }
                Ok(())
            }
            Frame::PathResponse(_) => Ok(()),
            Frame::Close {
                code,
                frame,
                reason,
            } => {
                let mut reason = reason;
                reason.truncate(256);
                self.end(Ending::Peer {
                    code,
                    application: frame.is_none(),
                    reason,
                });
                let until = now.saturating_add(self.three_probes());
                self.state = State::Draining(until);
                Ok(())
            }
            Frame::HandshakeDone => {
                if !self.is_client {
                    return Err(fault(PROTOCOL_VIOLATION));
                }
                self.confirm(now);
                Ok(())
            }
        }
    }

    fn on_new_cid(
        &mut self,
        sequence: u64,
        retire_prior_to: u64,
        id: ConnectionId,
        token: [u8; 16],
    ) -> Result<(), Fault> {
        if self.remote_cid.is_empty() {
            return Err(fault(PROTOCOL_VIOLATION));
        }
        let mut known = sequence == self.remote_sequence;
        for (number, _, _) in &self.peer_cids {
            if *number == sequence {
                known = true;
            }
        }
        if !known && sequence >= self.retire_prior_to {
            self.peer_cids.push((sequence, id, token));
        }
        if retire_prior_to > self.retire_prior_to {
            self.retire_prior_to = retire_prior_to;
            let all = std::mem::take(&mut self.peer_cids);
            for entry in all {
                if entry.0 < retire_prior_to {
                    if self.retire_wanted.len() < 16 {
                        self.retire_wanted.push(entry.0);
                    }
                } else {
                    self.peer_cids.push(entry);
                }
            }
            if self.remote_sequence < retire_prior_to {
                if self.retire_wanted.len() < 16 {
                    self.retire_wanted.push(self.remote_sequence);
                }
                // The next connection id takes its place.
                let Some((number, next, token)) = self.take_lowest_peer_cid() else {
                    return Err(fault(PROTOCOL_VIOLATION));
                };
                self.remote_sequence = number;
                self.remote_cid = next;
                self.peer_reset_tokens.push(token);
                if self.peer_reset_tokens.len() > MOST_PEER_CIDS {
                    self.peer_reset_tokens.remove(0);
                }
            }
        }
        if self.peer_cids.len() >= MOST_PEER_CIDS {
            return Err(fault(CONNECTION_ID_LIMIT_ERROR));
        }
        Ok(())
    }

    /// Takes out the other side's connection id with the lowest number.
    fn take_lowest_peer_cid(&mut self) -> Option<(u64, ConnectionId, [u8; 16])> {
        let mut lowest: Option<u64> = None;
        for (number, _, _) in &self.peer_cids {
            let better = match lowest {
                Some(before) => *number < before,
                None => true,
            };
            if better {
                lowest = Some(*number);
            }
        }
        let lowest = lowest?;
        let mut taken = None;
        let all = std::mem::take(&mut self.peer_cids);
        for entry in all {
            if entry.0 == lowest && taken.is_none() {
                taken = Some(entry);
            } else {
                self.peer_cids.push(entry);
            }
        }
        taken
    }

    // ---------------------------------------------------------------- Streams

    fn our_type(&self) -> u64 {
        if self.is_client { 0 } else { 1 }
    }

    /// Finds a stream for a frame, and opens the other side's streams up to it. It gives
    /// nothing if the stream is over. `sends` says whether the frame is about this side's
    /// sending half.
    fn find_stream(&mut self, id: u64, _sends: bool) -> Result<Option<usize>, Fault> {
        let theirs = id & 1 != self.our_type();
        if id & 2 != 0 {
            // No unidirectional streams are allowed.
            return Err(fault(if theirs {
                STREAM_LIMIT_ERROR
            } else {
                STREAM_STATE_ERROR
            }));
        }
        let index = id >> 2;
        if theirs {
            if index >= self.peer_stream_limit {
                return Err(fault(STREAM_LIMIT_ERROR));
            }
            if index >= self.next_peer_index {
                let (recv_max, send_max) = self.peer_stream_windows();
                let count = index.saturating_sub(self.next_peer_index).saturating_add(1);
                for step in 0..count.min(self.config.most_streams.saturating_add(1)) {
                    let next = self.next_peer_index.saturating_add(step);
                    let stream_id = next.saturating_mul(4) | (id & 3);
                    self.streams
                        .push(Stream::new(stream_id, recv_max, send_max));
                    self.events.push(Event::Opened(stream_id));
                }
                self.next_peer_index = index.saturating_add(1);
            }
        } else if index >= self.next_local_index {
            return Err(fault(STREAM_STATE_ERROR));
        }
        Ok(self.streams.iter().position(|stream| stream.id == id))
    }

    /// The windows of a stream that the other side opens: this side's, and the other's.
    fn peer_stream_windows(&self) -> (u64, u64) {
        let send_max = match &self.peer_params {
            Some(params) => params.initial_max_stream_data_bidi_local,
            None => 0,
        };
        (self.config.stream_window, send_max)
    }

    fn on_stream(&mut self, id: u64, offset: u64, data: &[u8], fin: bool) -> Result<(), Fault> {
        let Some(place) = self.find_stream(id, false)? else {
            return Ok(());
        };
        let Some(stream) = self.streams.get_mut(place) else {
            return Ok(());
        };
        if stream.reset_received {
            return Ok(());
        }
        let before = stream.recv.highest();
        let limit = stream.recv_max;
        let result = if stream.given_up {
            let counted = stream.recv.count(offset, data.len(), fin, limit);
            counted.map(|_| ())
        } else {
            stream.recv.insert(offset, data, fin, limit)
        };
        if let Err(code) = result {
            return Err(fault(code));
        }
        let grown = stream.recv.highest().saturating_sub(before);
        let unwanted = if stream.given_up { stream.use_up() } else { 0 };
        let bytes = stream.recv.take();
        if !bytes.is_empty() {
            self.events.push(Event::Data(id, bytes));
        }
        if stream.recv.is_done() && !stream.told_end {
            stream.told_end = true;
            self.events.push(Event::Finished(id));
        }
        self.received_total = self.received_total.saturating_add(grown);
        if self.received_total > self.received_limit {
            return Err(fault(FLOW_CONTROL_ERROR));
        }
        self.free(unwanted);
        self.forget(place);
        Ok(())
    }

    fn on_reset(&mut self, id: u64, code: u64, final_size: u64) -> Result<(), Fault> {
        let Some(place) = self.find_stream(id, false)? else {
            return Ok(());
        };
        let Some(stream) = self.streams.get_mut(place) else {
            return Ok(());
        };
        if let Some(known) = stream.recv.final_size() {
            if known != final_size {
                return Err(fault(FINAL_SIZE_ERROR));
            }
        }
        if final_size < stream.recv.highest() {
            return Err(fault(FINAL_SIZE_ERROR));
        }
        if final_size > stream.recv_max {
            return Err(fault(FLOW_CONTROL_ERROR));
        }
        let grown = final_size.saturating_sub(stream.recv.highest());
        stream.recv.end_at(final_size);
        if !stream.reset_received {
            stream.reset_received = true;
            stream.recv.clear();
            if !stream.told_end {
                stream.told_end = true;
                self.events.push(Event::Reset(id, code));
            }
        }
        let unwanted = stream.use_up();
        self.received_total = self.received_total.saturating_add(grown);
        if self.received_total > self.received_limit {
            return Err(fault(FLOW_CONTROL_ERROR));
        }
        self.free(unwanted);
        self.forget(place);
        Ok(())
    }

    /// Forgets a stream that is over, and lets the other side open another. The user may
    /// still have its last bytes, and can't say later that they are used, so they count now.
    fn forget(&mut self, place: usize) {
        let Some(stream) = self.streams.get_mut(place) else {
            return;
        };
        if !stream.is_over() {
            return;
        }
        let last = stream.use_up();
        let theirs = stream.id & 1 != self.our_type();
        self.streams.remove(place);
        self.free(last);
        if theirs {
            self.peer_streams_closed = self.peer_streams_closed.saturating_add(1);
            self.peer_stream_limit = self
                .peer_streams_closed
                .saturating_add(self.config.most_streams);
            self.max_streams_wanted = true;
        }
    }

    fn forget_by_id(&mut self, id: u64) {
        if let Some(place) = self.streams.iter().position(|stream| stream.id == id) {
            self.forget(place);
        }
    }

    /// Opens a stream, if the other side allows one more.
    pub fn open(&mut self) -> Option<u64> {
        if !self.is_established() || self.next_local_index >= self.local_stream_limit {
            return None;
        }
        let id = self.next_local_index.checked_mul(4)? | self.our_type();
        self.next_local_index = self.next_local_index.saturating_add(1);
        let send_max = match &self.peer_params {
            Some(params) => params.initial_max_stream_data_bidi_remote,
            None => 0,
        };
        self.streams
            .push(Stream::new(id, self.config.stream_window, send_max));
        Some(id)
    }

    /// Queues bytes on a stream. It gives false if the stream can't take them.
    pub fn send(&mut self, id: u64, bytes: &[u8]) -> bool {
        if self.state != State::Open {
            return false;
        }
        match self.streams.iter_mut().find(|stream| stream.id == id) {
            Some(stream) if stream.is_writable() => {
                stream.send.push(bytes);
                true
            }
            _ => false,
        }
    }

    /// How many bytes of a stream wait to be sent or acknowledged.
    pub fn waiting(&self, id: u64) -> usize {
        match self.streams.iter().find(|stream| stream.id == id) {
            Some(stream) => stream.send.waiting(),
            None => 0,
        }
    }

    /// Ends this side's half of a stream after what was queued.
    pub fn finish(&mut self, id: u64) {
        if let Some(stream) = self.streams.iter_mut().find(|stream| stream.id == id) {
            stream.send.finish();
        }
    }

    /// Cuts off this side's half of a stream, and asks the other side to stop sending.
    pub fn reset(&mut self, id: u64, code: u64) {
        let mut unwanted = 0;
        if let Some(stream) = self.streams.iter_mut().find(|stream| stream.id == id) {
            if stream.reset_code.is_none() && !stream.send.is_done() {
                stream.reset_code = Some(code);
                stream.reset_wanted = true;
            }
            unwanted = stream.give_up(code);
        }
        self.free(unwanted);
        self.forget_by_id(id);
    }

    /// Asks the other side to stop sending on a stream, and drops what still comes on it.
    /// This side's own half goes on (RFC 9000, section 3.5).
    pub fn stop(&mut self, id: u64, code: u64) {
        let mut unwanted = 0;
        if let Some(stream) = self.streams.iter_mut().find(|stream| stream.id == id) {
            unwanted = stream.give_up(code);
        }
        self.free(unwanted);
        self.forget_by_id(id);
    }

    /// The user is done with `count` bytes of a stream, which lets more come. The last bytes
    /// of a stream that is over on both sides, and all bytes of one that was given up, count
    /// as used without this.
    pub fn consumed(&mut self, id: u64, count: usize) {
        let window = self.config.stream_window;
        let mut used = 0;
        if let Some(stream) = self.streams.iter_mut().find(|stream| stream.id == id) {
            used = (count as u64).min(stream.recv.read().saturating_sub(stream.consumed));
            stream.consumed = stream.consumed.saturating_add(used);
            let left = stream.recv_max.saturating_sub(stream.consumed);
            if left < window / 2 && stream.recv.final_size().is_none() && !stream.given_up {
                stream.recv_max = stream.consumed.saturating_add(window);
                stream.max_wanted = true;
            }
        }
        self.free(used);
    }

    /// So many bytes of any stream are used, which lets more come on the connection.
    fn free(&mut self, count: u64) {
        self.consumed_total = self.consumed_total.saturating_add(count);
        let left = self.received_limit.saturating_sub(self.consumed_total);
        if left < self.config.connection_window / 2 {
            self.received_limit = self
                .consumed_total
                .saturating_add(self.config.connection_window);
            self.max_data_wanted = true;
        }
    }

    // ---------------------------------------------------------------- Acknowledgements and loss

    fn on_ack(&mut self, level: Level, ack: &Ack, now: u64) -> Result<(), Fault> {
        let largest = ack.largest();
        if largest >= self.space(level).next_number {
            return Err(fault(PROTOCOL_VIOLATION));
        }
        let exponent = match &self.peer_params {
            Some(params) => params.ack_delay_exponent,
            None => 3,
        };
        let peer_max_delay = match &self.peer_params {
            Some(params) => params.max_ack_delay.saturating_mul(1000),
            None => MAX_ACK_DELAY,
        };
        let confirmed = self.handshake_confirmed;
        let space = self.space_mut(level);
        let all = std::mem::take(&mut space.sent);
        let mut acked = Vec::new();
        for sent in all {
            if acks(ack, sent.number) {
                acked.push(sent);
            } else {
                space.sent.push(sent);
            }
        }
        if acked.is_empty() {
            return Ok(());
        }
        space.largest_acked = Some(match space.largest_acked {
            Some(before) => before.max(largest),
            None => largest,
        });
        let mut sample = None;
        let mut any_eliciting = false;
        for sent in &acked {
            if sent.eliciting {
                any_eliciting = true;
            }
            if sent.number == largest {
                sample = Some(now.saturating_sub(sent.time));
            }
        }
        if let Some(sample) = sample {
            let shift = exponent.min(20) as u32;
            let mut delay = ack.delay.checked_shl(shift).unwrap_or(u64::MAX);
            // An ACK that the peer says it held for much longer than it may is one that it
            // sent again, in a probe, after the first was lost. Its sample would measure
            // the loss, not the path, and could put the RTT at seconds. This choice goes
            // beyond RFC 9002, 5.1, and changes nothing on the wire.
            let resent = delay > peer_max_delay.saturating_mul(2).saturating_add(GRANULARITY);
            if any_eliciting && !resent {
                if level != Level::Application {
                    delay = 0;
                } else if confirmed {
                    delay = delay.min(peer_max_delay);
                }
                self.rtt.update(sample, delay);
            }
        }
        for sent in acked {
            if sent.in_flight {
                self.congestion.on_acked(sent.size, sent.time);
            }
            for record in &sent.records {
                self.on_record_acked(level, record);
            }
            if level == Level::Application {
                if let Some(phases) = self.phases.as_mut() {
                    if let Some(first) = phases.first_sealed {
                        if sent.number >= first {
                            phases.acked_in_phase = true;
                        }
                    }
                }
            }
        }
        // A client may take an acknowledgement of its 1-RTT packet as confirmation (RFC
        // 9001, 4.1.2): the server's HANDSHAKE_DONE may be lost, and the server threw its
        // Handshake keys away, so that probes there would go unanswered.
        if level == Level::Application && self.is_client && self.handshake_complete {
            self.confirm(now);
        }
        self.detect_lost(level, now);
        if self.is_client && !self.handshake_confirmed && level == Level::Initial {
            // A client keeps backing off until the server has its address.
        } else {
            self.pto_count = 0;
        }
        Ok(())
    }

    fn on_record_acked(&mut self, level: Level, record: &Record) {
        match *record {
            Record::Crypto { offset, length } => {
                self.space_mut(level)
                    .crypto_out
                    .on_ack(offset, length, false);
            }
            Record::Stream {
                id,
                offset,
                length,
                fin,
            } => {
                if let Some(stream) = self.streams.iter_mut().find(|stream| stream.id == id) {
                    stream.send.on_ack(offset, length, fin);
                }
                self.forget_by_id(id);
            }
            Record::Ack(lowest) => {
                let space = self.space_mut(level);
                space.received.remove_below(lowest);
                space.floor = space.floor.max(lowest);
            }
            Record::Reset(id) => {
                if let Some(stream) = self.streams.iter_mut().find(|stream| stream.id == id) {
                    stream.reset_acked = true;
                }
                self.forget_by_id(id);
            }
            _ => {}
        }
    }

    fn on_record_lost(&mut self, level: Level, record: &Record) {
        match *record {
            Record::Crypto { offset, length } => {
                self.space_mut(level)
                    .crypto_out
                    .on_lost(offset, length, false);
            }
            Record::Stream {
                id,
                offset,
                length,
                fin,
            } => {
                if let Some(stream) = self.streams.iter_mut().find(|stream| stream.id == id) {
                    if stream.reset_code.is_none() {
                        stream.send.on_lost(offset, length, fin);
                    }
                }
            }
            Record::Ack(_) => {}
            Record::Reset(id) => {
                if let Some(stream) = self.streams.iter_mut().find(|stream| stream.id == id) {
                    stream.reset_wanted = true;
                }
            }
            Record::Stop(id) => {
                if let Some(stream) = self.streams.iter_mut().find(|stream| stream.id == id) {
                    if !stream.recv.is_done() {
                        stream.stop_wanted = true;
                    }
                }
            }
            Record::MaxData => self.max_data_wanted = true,
            Record::MaxStreamData(id) => {
                if let Some(stream) = self.streams.iter_mut().find(|stream| stream.id == id) {
                    stream.max_wanted = true;
                }
            }
            Record::MaxStreams => self.max_streams_wanted = true,
            Record::HandshakeDone => self.handshake_done_wanted = true,
            Record::Retire(sequence) => {
                if self.retire_wanted.len() < 16 {
                    self.retire_wanted.push(sequence);
                }
            }
        }
    }

    fn detect_lost(&mut self, level: Level, now: u64) {
        let delay = self.rtt.loss_delay();
        let persistent_time = self
            .rtt
            .probe_time()
            .saturating_add(MAX_ACK_DELAY)
            .saturating_mul(3);
        let measured = self.rtt.measured;
        let space = self.space_mut(level);
        space.loss_time = None;
        let Some(largest) = space.largest_acked else {
            return;
        };
        let all = std::mem::take(&mut space.sent);
        let mut lost = Vec::new();
        let mut loss_time: Option<u64> = None;
        for sent in all {
            if sent.number > largest {
                space.sent.push(sent);
                continue;
            }
            let old = sent.time.saturating_add(delay) <= now;
            let behind = largest >= sent.number.saturating_add(PACKET_THRESHOLD);
            if old || behind {
                lost.push(sent);
            } else {
                let when = sent.time.saturating_add(delay);
                loss_time = Some(match loss_time {
                    Some(earlier) => earlier.min(when),
                    None => when,
                });
                space.sent.push(sent);
            }
        }
        space.loss_time = loss_time;
        if lost.is_empty() {
            return;
        }
        let mut bytes = 0u64;
        let mut latest = 0u64;
        let mut earliest_eliciting: Option<u64> = None;
        let mut latest_eliciting = 0u64;
        for sent in &lost {
            if sent.in_flight {
                bytes = bytes.saturating_add(sent.size);
            }
            latest = latest.max(sent.time);
            if sent.eliciting {
                latest_eliciting = latest_eliciting.max(sent.time);
                if earliest_eliciting.is_none() {
                    earliest_eliciting = Some(sent.time);
                }
            }
        }
        self.congestion.on_lost(bytes, latest, now);
        if let Some(earliest) = earliest_eliciting {
            if measured && latest_eliciting.saturating_sub(earliest) > persistent_time {
                self.congestion.on_persistent_congestion();
            }
        }
        for sent in lost {
            for record in &sent.records {
                self.on_record_lost(level, record);
            }
        }
    }

    // ---------------------------------------------------------------- Timers

    fn probe_timeout(&self, level: Level) -> u64 {
        let mut time = self.rtt.probe_time();
        if level == Level::Application {
            let delay = match &self.peer_params {
                Some(params) => params.max_ack_delay.saturating_mul(1000),
                None => MAX_ACK_DELAY,
            };
            time = time.saturating_add(delay);
        }
        let shift = self.pto_count.min(16);
        time.saturating_mul(1u64 << shift)
    }

    fn is_blocked_by_amplification(&self) -> bool {
        !self.address_validated && self.bytes_sent >= self.bytes_received.saturating_mul(3)
    }

    /// When loss detection is due, and for which level, and whether it is a probe.
    fn loss_timer(&self) -> Option<(u64, Level, bool)> {
        let mut best: Option<(u64, Level, bool)> = None;
        for level in [Level::Initial, Level::Handshake, Level::Application] {
            if let Some(time) = self.space(level).loss_time {
                let better = match best {
                    Some((earlier, _, _)) => time < earlier,
                    None => true,
                };
                if better {
                    best = Some((time, level, false));
                }
            }
        }
        if best.is_some() {
            return best;
        }
        if self.is_blocked_by_amplification() {
            return None;
        }
        // Each space's packets are looked at once.
        let initial = self.initial.has_eliciting_in_flight();
        let handshake = self.handshake.has_eliciting_in_flight();
        let data = self.data.has_eliciting_in_flight();
        if !initial && !handshake && !data {
            // A client probes until the handshake is confirmed, so that the server isn't
            // stuck at the limit for its address (RFC 9002, 6.2.2.1).
            if self.is_client && !self.handshake_confirmed {
                let level = if self.handshake.write.is_some() {
                    Level::Handshake
                } else {
                    Level::Initial
                };
                let time = self.last_sent.saturating_add(self.probe_timeout(level));
                return Some((time, level, true));
            }
            return None;
        }
        for (level, has_in_flight) in [
            (Level::Initial, initial),
            (Level::Handshake, handshake),
            (Level::Application, data),
        ] {
            if level == Level::Application && !self.handshake_confirmed {
                continue;
            }
            if !has_in_flight {
                continue;
            }
            let space = self.space(level);
            let Some(last) = space.last_eliciting else {
                continue;
            };
            let time = last.saturating_add(self.probe_timeout(level));
            let better = match best {
                Some((earlier, _, _)) => time < earlier,
                None => true,
            };
            if better {
                best = Some((time, level, true));
            }
        }
        best
    }

    fn idle_timeout(&self) -> u64 {
        let mut timeout = self.config.idle_timeout;
        if let Some(params) = &self.peer_params {
            let theirs = params.max_idle_timeout.saturating_mul(1000);
            if theirs != 0 && (timeout == 0 || theirs < timeout) {
                timeout = theirs;
            }
        }
        if timeout == 0 {
            return u64::MAX;
        }
        timeout.max(self.three_probes())
    }

    /// When `tick` has to be called next, if ever.
    pub fn deadline(&self) -> Option<u64> {
        match self.state {
            State::Closed => return None,
            State::Closing(until) | State::Draining(until) => return Some(until),
            State::Open => {}
        }
        let mut earliest = self.last_activity.saturating_add(self.idle_timeout());
        if let Some((time, _, _)) = self.loss_timer() {
            earliest = earliest.min(time);
        }
        if let Some(time) = self.data.ack_deadline {
            earliest = earliest.min(time);
        }
        if let Some(time) = self.keep_alive_time() {
            earliest = earliest.min(time);
        }
        Some(earliest)
    }

    /// When a PING is due to keep the connection open. While packets that ask for an
    /// acknowledgement are in flight, the probe timeout looks after it instead, and a PING
    /// would wait for room in the congestion window anyway.
    fn keep_alive_time(&self) -> Option<u64> {
        if self.config.keep_alive == 0 || !self.handshake_complete || self.ping_wanted {
            return None;
        }
        if self.data.has_eliciting_in_flight() {
            return None;
        }
        Some(
            self.last_eliciting_sent
                .saturating_add(self.config.keep_alive),
        )
    }

    /// Does what is due at `now`.
    pub fn tick(&mut self, now: u64) {
        match self.state {
            State::Closed => return,
            // A close whose time is over before `transmit` could send it gets a time of its
            // own: the time that `close` was given may be older than this one.
            State::Closing(until) if now >= until && !self.close_tried => {
                self.close_tried = true;
                self.state = State::Closing(now.saturating_add(self.three_probes()));
                return;
            }
            State::Closing(until) | State::Draining(until) => {
                if now >= until {
                    self.state = State::Closed;
                }
                return;
            }
            State::Open => {}
        }
        if now >= self.last_activity.saturating_add(self.idle_timeout()) {
            self.end(Ending::Idle);
            self.state = State::Closed;
            return;
        }
        if let Some(time) = self.data.ack_deadline {
            if now >= time {
                self.data.ack_wanted = true;
                self.data.ack_deadline = None;
            }
        }
        if let Some(time) = self.keep_alive_time() {
            if now >= time {
                self.ping_wanted = true;
            }
        }
        if let Some((time, level, probe)) = self.loss_timer() {
            if now >= time {
                if probe {
                    self.pto_count = self.pto_count.saturating_add(1);
                    let space = self.space_mut(level);
                    space.probes = 2;
                    space.crypto_out.resend_all();
                    // The probes carry again what the oldest two packets in flight carried
                    // (RFC 9002, 6.2.4), such as a HANDSHAKE_DONE, and not only a PING.
                    let mut again: Vec<Record> = Vec::new();
                    let mut packets = 0;
                    for sent in &space.sent {
                        if sent.eliciting && packets < 2 {
                            packets += 1;
                            again.extend_from_slice(&sent.records);
                        }
                    }
                    for record in &again {
                        self.on_record_lost(level, record);
                    }
                    // Handshake data that isn't acknowledged yet goes out with the probe, in
                    // each space, beside congestion control (RFC 9002, 6.2.4): else a lost
                    // Initial can wait behind Handshake packets that the peer can't read.
                    for other in [Level::Initial, Level::Handshake] {
                        let space = self.space_mut(other);
                        if other != level
                            && space.write.is_some()
                            && !space.discarded
                            && space.crypto_out.waiting() > 0
                        {
                            space.probes = space.probes.max(1);
                            space.crypto_out.resend_all();
                        }
                    }
                    if self.is_client
                        && !self.handshake_confirmed
                        && !self.initial.discarded
                        && level == Level::Handshake
                    {
                        self.initial.probes = self.initial.probes.max(1);
                        self.initial.crypto_out.resend_all();
                    }
                } else {
                    self.detect_lost(level, now);
                }
            }
        }
    }

    // ---------------------------------------------------------------- Sending

    /// The next datagram to send, if there is one now.
    pub fn transmit(&mut self, now: u64) -> Option<Vec<u8>> {
        match self.state {
            State::Closed | State::Draining(_) => return None,
            State::Closing(_) => {
                if !self.close_wanted {
                    return None;
                }
                self.close_wanted = false;
                self.close_tried = true;
                let datagram = self.close_datagram(now)?;
                // Before the address is validated, also the close keeps to three times what
                // came (RFC 9000, 8.1).
                let size = datagram.len() as u64;
                if !self.address_validated
                    && self.bytes_sent.saturating_add(size) > self.bytes_received.saturating_mul(3)
                {
                    return None;
                }
                self.bytes_sent = self.bytes_sent.saturating_add(size);
                return Some(datagram);
            }
            State::Open => {}
        }
        let mut budget = self.config.datagram_size.max(MIN_DATAGRAM);
        if !self.address_validated {
            let allowed = self
                .bytes_received
                .saturating_mul(3)
                .saturating_sub(self.bytes_sent);
            budget = budget.min(allowed as usize);
        }
        let mut datagram = Vec::new();
        let mut drafts: Vec<Draft> = Vec::new();
        let mut room = budget;
        for level in [Level::Initial, Level::Handshake, Level::Application] {
            if let Some(draft) = self.draft(level, room, now) {
                room = room.saturating_sub(draft.size_estimate());
                drafts.push(draft);
            }
            // A short header goes to the end of the datagram.
            if room < 64 {
                break;
            }
        }
        if drafts.is_empty() {
            return None;
        }
        let has_initial = drafts.iter().any(|draft| draft.level == Level::Initial);
        let initial_eliciting = drafts
            .iter()
            .any(|draft| draft.level == Level::Initial && draft.eliciting);
        if has_initial && (self.is_client || initial_eliciting) {
            if budget < MIN_DATAGRAM {
                // An Initial packet that can't be padded can't be sent yet.
                for draft in drafts {
                    self.undo(draft);
                }
                return None;
            }
            // The Length field may grow by a byte as padding goes in, so measure twice.
            for _ in 0..2 {
                let mut total = 0usize;
                for draft in &drafts {
                    total = total.saturating_add(draft.exact_size());
                }
                if let Some(last) = drafts.last_mut() {
                    let missing = MIN_DATAGRAM.saturating_sub(total);
                    last.payload
                        .resize(last.payload.len().saturating_add(missing), 0);
                    last.padded = true;
                }
            }
        }
        let mut sent_handshake = false;
        for draft in drafts {
            if draft.level == Level::Handshake {
                sent_handshake = true;
            }
            match self.seal(draft, now) {
                Some(bytes) => datagram.extend_from_slice(&bytes),
                None => return None,
            }
        }
        if sent_handshake && self.is_client {
            self.drop_initial();
        }
        self.bytes_sent = self.bytes_sent.saturating_add(datagram.len() as u64);
        self.last_sent = now;
        Some(datagram)
    }

    /// What a packet of a level would carry, within `room` bytes of a datagram.
    fn draft(&mut self, level: Level, room: usize, now: u64) -> Option<Draft> {
        let keys_present = match level {
            Level::Application => {
                self.phases.is_some() && (self.handshake_complete || !self.is_client)
            }
            _ => self.space(level).write.is_some(),
        };
        if !keys_present {
            return None;
        }
        let number = self.space(level).next_number;
        let largest_acked = self.space(level).largest_acked;
        let number_length = quic_wire::number_length(number, largest_acked);
        let overhead = self.header_size(level, number_length).saturating_add(16);
        if room <= overhead.saturating_add(8) {
            return None;
        }
        let mut space_left = room.saturating_sub(overhead);
        let mut draft = Draft {
            level,
            number,
            number_length,
            payload: Vec::new(),
            records: Vec::new(),
            eliciting: false,
            padded: false,
            overhead,
        };
        // Acknowledgements need no room in the congestion window.
        let wants_ack = {
            let space = self.space(level);
            space.ack_wanted || (space.largest_received.is_some() && space.probes > 0)
        };
        if wants_ack {
            if let Some(ack) = self.space(level).ack(now, ACK_DELAY_EXPONENT) {
                let mut bytes = Vec::new();
                quic_wire::put_ack(&mut bytes, &ack);
                if bytes.len() <= space_left {
                    space_left = space_left.saturating_sub(bytes.len());
                    draft.payload.extend_from_slice(&bytes);
                    let lowest = match ack.ranges.last() {
                        Some((low, _)) => *low,
                        None => 0,
                    };
                    draft.records.push(Record::Ack(lowest));
                    let space = self.space_mut(level);
                    space.ack_wanted = false;
                    space.eliciting_since_ack = 0;
                    space.ack_deadline = None;
                }
            }
        }
        let probing = self.space(level).probes > 0;
        let congested = self.congestion.room() < room as u64 && !probing;
        let too_many = self.space(level).sent.len() >= MOST_SENT;
        if !congested && !too_many {
            self.fill(level, &mut draft, &mut space_left);
        }
        if probing && !draft.eliciting {
            draft.payload.push(0x01);
            draft.eliciting = true;
        }
        if probing {
            let space = self.space_mut(level);
            space.probes = space.probes.saturating_sub(1);
        }
        let alone = !draft.eliciting && !draft.payload.is_empty();
        if alone && !congested && space_left > 1 && self.asks_for_acks(level, now) {
            draft.payload.push(0x01);
            draft.eliciting = true;
        }
        if draft.payload.is_empty() {
            return None;
        }
        // Header protection needs four bytes of packet number and payload.
        let short = 4usize.saturating_sub(number_length.saturating_add(draft.payload.len()));
        draft
            .payload
            .resize(draft.payload.len().saturating_add(short), 0);
        Some(draft)
    }

    /// Whether a packet of ACK frames alone should ask for an acknowledgement too. Such
    /// packets ask for none, so a side that only receives would get none for them: they
    /// would stay in `sent` until MOST_SENT of them stop all that asks for one, and the
    /// connection could send nothing more. So once ACKS_ALONE of them wait, a round trip after
    /// the last packet that asked for one, the next carries a PING (RFC 9000, 13.2.4). Two
    /// sides that only answer each other's PINGs don't go on for ever, as it takes ACKS_ALONE
    /// of those for one more.
    fn asks_for_acks(&self, level: Level, now: u64) -> bool {
        if level != Level::Application {
            return false;
        }
        let space = self.space(level);
        if space.sent.len() < ACKS_ALONE || space.has_eliciting_in_flight() {
            return false;
        }
        now >= self.last_eliciting_sent.saturating_add(self.rtt.smoothed)
    }

    fn header_size(&self, level: Level, number_length: usize) -> usize {
        match level {
            Level::Application => 1usize
                .saturating_add(self.remote_cid.len())
                .saturating_add(number_length),
            _ => {
                let token = if level == Level::Initial {
                    self.token
                        .len()
                        .saturating_add(quic_wire::varint_size(self.token.len() as u64))
                } else {
                    0
                };
                7usize
                    .saturating_add(self.remote_cid.len())
                    .saturating_add(self.local_cid.len())
                    .saturating_add(token)
                    .saturating_add(4)
                    .saturating_add(number_length)
            }
        }
    }

    /// Adds the frames that ask for acknowledgements.
    fn fill(&mut self, level: Level, draft: &mut Draft, left: &mut usize) {
        // CRYPTO data first.
        for _ in 0..16 {
            if *left <= 24 {
                break;
            }
            let room = left.saturating_sub(24);
            let space = self.space_mut(level);
            let Some(piece) = space.crypto_out.next(room, u64::MAX) else {
                break;
            };
            let length = piece.data.len() as u64;
            let frame = Frame::Crypto {
                offset: piece.offset,
                data: piece.data,
            };
            push_frame(draft, left, &frame);
            draft.records.push(Record::Crypto {
                offset: piece.offset,
                length,
            });
            draft.eliciting = true;
        }
        if level != Level::Application {
            return;
        }
        if self.handshake_done_wanted && *left > 1 {
            self.handshake_done_wanted = false;
            push_frame(draft, left, &Frame::HandshakeDone);
            draft.records.push(Record::HandshakeDone);
            draft.eliciting = true;
        }
        if !self.handshake_complete {
            return;
        }
        if self.max_data_wanted && *left > 9 {
            self.max_data_wanted = false;
            push_frame(draft, left, &Frame::MaxData(self.received_limit));
            draft.records.push(Record::MaxData);
            draft.eliciting = true;
        }
        if self.max_streams_wanted && *left > 9 {
            self.max_streams_wanted = false;
            let frame = Frame::MaxStreams {
                bidi: true,
                most: self.peer_stream_limit,
            };
            push_frame(draft, left, &frame);
            draft.records.push(Record::MaxStreams);
            draft.eliciting = true;
        }
        for _ in 0..16 {
            if *left <= 9 {
                break;
            }
            let Some(sequence) = self.retire_wanted.pop() else {
                break;
            };
            push_frame(draft, left, &Frame::RetireConnectionId(sequence));
            draft.records.push(Record::Retire(sequence));
            draft.eliciting = true;
        }
        for _ in 0..4 {
            if *left <= 9 {
                break;
            }
            let Some(data) = self.path_responses.pop() else {
                break;
            };
            push_frame(draft, left, &Frame::PathResponse(data));
            draft.eliciting = true;
        }
        // The control frames of streams.
        for stream in self.streams.iter_mut() {
            if *left <= 30 {
                break;
            }
            if !stream.has_control() {
                continue;
            }
            if stream.reset_wanted {
                if let Some(code) = stream.reset_code {
                    stream.reset_wanted = false;
                    let frame = Frame::ResetStream {
                        id: stream.id,
                        code,
                        final_size: stream.send.sent(),
                    };
                    push_frame(draft, left, &frame);
                    draft.records.push(Record::Reset(stream.id));
                    draft.eliciting = true;
                }
            }
            if stream.stop_wanted && *left > 20 {
                if let Some(code) = stream.stop_code {
                    stream.stop_wanted = false;
                    let frame = Frame::StopSending {
                        id: stream.id,
                        code,
                    };
                    push_frame(draft, left, &frame);
                    draft.records.push(Record::Stop(stream.id));
                    draft.eliciting = true;
                }
            }
            if stream.max_wanted && *left > 20 {
                stream.max_wanted = false;
                let frame = Frame::MaxStreamData {
                    id: stream.id,
                    most: stream.recv_max,
                };
                push_frame(draft, left, &frame);
                draft.records.push(Record::MaxStreamData(stream.id));
                draft.eliciting = true;
            }
        }
        // Then the data of streams, each in turn, starting after the one that went last.
        let count = self.streams.len();
        if count > 0 {
            let start = (draft.number as usize) % count;
            for step in 0..count {
                if *left <= 32 {
                    break;
                }
                let place = (start + step) % count;
                let allowance = self.data_limit.saturating_sub(self.data_sent);
                let Some(stream) = self.streams.get_mut(place) else {
                    continue;
                };
                if stream.reset_code.is_some() {
                    continue;
                }
                let limit = stream
                    .send_max
                    .min(stream.send.sent().saturating_add(allowance));
                if !stream.send.has_work(limit) {
                    continue;
                }
                let before = stream.send.sent();
                let room = left.saturating_sub(24);
                let Some(piece) = stream.send.next(room, limit) else {
                    continue;
                };
                let grown = stream.send.sent().saturating_sub(before);
                let length = piece.data.len() as u64;
                let id = stream.id;
                let frame = Frame::Stream {
                    id,
                    offset: piece.offset,
                    data: piece.data,
                    fin: piece.fin,
                };
                push_frame(draft, left, &frame);
                draft.records.push(Record::Stream {
                    id,
                    offset: piece.offset,
                    length,
                    fin: piece.fin,
                });
                draft.eliciting = true;
                self.data_sent = self.data_sent.saturating_add(grown);
            }
        }
        if self.ping_wanted && !draft.eliciting && *left > 1 {
            draft.payload.push(0x01);
            draft.eliciting = true;
        }
        if draft.eliciting {
            self.ping_wanted = false;
        }
    }

    /// Puts back what a draft took, when it can't be sent.
    fn undo(&mut self, draft: Draft) {
        for record in &draft.records {
            self.on_record_lost(draft.level, record);
        }
        if draft
            .records
            .iter()
            .any(|record| matches!(record, Record::Ack(_)))
        {
            self.space_mut(draft.level).ack_wanted = true;
        }
    }

    /// Writes the header of a draft, and protects the packet.
    fn seal(&mut self, draft: Draft, now: u64) -> Option<Vec<u8>> {
        let mut bytes = Vec::new();
        let rest = draft.payload.len().saturating_add(16);
        let (key_phase, keys) = match draft.level {
            Level::Application => {
                let phases = self.phases.as_ref()?;
                (phases.write_phase, phases.write.clone())
            }
            level => (false, self.space(level).write.clone()?),
        };
        match draft.level {
            Level::Application => {
                quic_wire::put_short_header(
                    &mut bytes,
                    key_phase,
                    &self.remote_cid,
                    draft.number,
                    draft.number_length,
                );
            }
            level => {
                let kind = if level == Level::Initial {
                    Kind::Initial
                } else {
                    Kind::Handshake
                };
                let token: &[u8] = if level == Level::Initial && self.is_client {
                    &self.token
                } else {
                    &[]
                };
                quic_wire::put_long_header(
                    &mut bytes,
                    kind,
                    &self.remote_cid,
                    &self.local_cid,
                    token,
                    draft.number,
                    draft.number_length,
                    rest,
                );
            }
        }
        let number_at = bytes.len().saturating_sub(draft.number_length);
        bytes.extend_from_slice(&draft.payload);
        let sealed = keys.seal(bytes, number_at, draft.number_length, draft.number)?;
        let size = sealed.len() as u64;
        let in_flight = draft.eliciting || draft.padded;
        if draft.level == Level::Application {
            if let Some(phases) = self.phases.as_mut() {
                phases.sealed = phases.sealed.saturating_add(1);
                if phases.first_sealed.is_none() {
                    phases.first_sealed = Some(draft.number);
                }
            }
        }
        let space = self.space_mut(draft.level);
        space.next_number = space.next_number.saturating_add(1);
        if draft.eliciting {
            space.last_eliciting = Some(now);
        }
        space.sent.push(Sent {
            number: draft.number,
            time: now,
            size,
            eliciting: draft.eliciting,
            in_flight,
            records: draft.records,
        });
        if in_flight {
            self.congestion.on_sent(size);
        }
        if draft.eliciting {
            self.last_eliciting_sent = now;
            // The idle timer starts again with the first such packet after one came (RFC
            // 9000, 10.1).
            if !self.eliciting_since_activity {
                self.eliciting_since_activity = true;
                self.last_activity = now;
            }
        }
        self.update_keys_if_due();
        Some(sealed)
    }

    /// Starts a key update before the keys reach their limit (RFC 9001, 6.6).
    fn update_keys_if_due(&mut self) {
        let due = match &self.phases {
            Some(phases) => phases.sealed >= phases.write.suite.confidentiality_limit() / 2,
            None => false,
        };
        if due {
            self.update_keys();
        }
    }

    /// Starts a key update now, if one may start: after the handshake is confirmed, once a
    /// packet with the current keys was acknowledged and the peer took up the last update
    /// (RFC 9001, 6.1 and 6.5).
    pub fn update_keys(&mut self) -> bool {
        if !self.handshake_confirmed {
            return false;
        }
        let Some(phases) = self.phases.as_mut() else {
            return false;
        };
        if !phases.acked_in_phase || phases.write_phase != phases.read_phase {
            return false;
        }
        let Some(next) = phases.write.next() else {
            return false;
        };
        phases.write = next;
        phases.write_phase = !phases.write_phase;
        phases.sealed = 0;
        phases.first_sealed = None;
        phases.acked_in_phase = false;
        true
    }

    /// A datagram with the CONNECTION_CLOSE, at each level whose keys this side has.
    fn close_datagram(&mut self, now: u64) -> Option<Vec<u8>> {
        let frame = self.close_frame.clone()?;
        let mut datagram = Vec::new();
        for level in [Level::Initial, Level::Handshake, Level::Application] {
            let usable = match level {
                Level::Application => self.phases.is_some() && self.handshake_complete,
                _ => self.space(level).write.is_some(),
            };
            if !usable {
                continue;
            }
            // Before 1-RTT, an application's close is sent as one of the transport.
            let frame = match (&frame, level) {
                (Frame::Close { frame: None, .. }, Level::Initial | Level::Handshake) => {
                    Frame::Close {
                        code: APPLICATION_ERROR,
                        frame: Some(0),
                        reason: Vec::new(),
                    }
                }
                (other, _) => other.clone(),
            };
            let number = self.space(level).next_number;
            let number_length = quic_wire::number_length(number, self.space(level).largest_acked);
            let mut payload = Vec::new();
            quic_wire::put_frame(&mut payload, &frame);
            let draft = Draft {
                level,
                number,
                number_length,
                payload,
                records: Vec::new(),
                eliciting: false,
                padded: false,
                overhead: self.header_size(level, number_length).saturating_add(16),
            };
            let mut draft = draft;
            if level == Level::Initial && self.is_client {
                for _ in 0..2 {
                    let missing = MIN_DATAGRAM.saturating_sub(draft.exact_size());
                    draft
                        .payload
                        .resize(draft.payload.len().saturating_add(missing), 0);
                }
            }
            let short = 4usize.saturating_sub(number_length.saturating_add(draft.payload.len()));
            draft
                .payload
                .resize(draft.payload.len().saturating_add(short), 0);
            if let Some(bytes) = self.seal(draft, now) {
                datagram.extend_from_slice(&bytes);
            }
        }
        if datagram.is_empty() {
            return None;
        }
        // The close needs no acknowledgement, and nothing else is sent.
        self.initial.sent = Vec::new();
        self.handshake.sent = Vec::new();
        self.data.sent = Vec::new();
        Some(datagram)
    }
}

/// A packet before its header is written.
struct Draft {
    level: Level,
    number: u64,
    number_length: usize,
    payload: Vec<u8>,
    records: Vec<Record>,
    eliciting: bool,
    padded: bool,
    /// The bytes of the header and the tag, at most.
    overhead: usize,
}

impl Draft {
    /// The size at most, with four bytes for a long header's Length.
    fn size_estimate(&self) -> usize {
        self.overhead.saturating_add(self.payload.len())
    }

    /// The size of the sealed packet.
    fn exact_size(&self) -> usize {
        let size = self.size_estimate();
        if self.level == Level::Application {
            return size;
        }
        let length = self
            .number_length
            .saturating_add(self.payload.len())
            .saturating_add(16);
        size.saturating_sub(4)
            .saturating_add(quic_wire::varint_size(length as u64))
    }
}

fn push_frame(draft: &mut Draft, left: &mut usize, frame: &Frame) {
    let before = draft.payload.len();
    quic_wire::put_frame(&mut draft.payload, frame);
    let used = draft.payload.len().saturating_sub(before);
    *left = left.saturating_sub(used);
}
