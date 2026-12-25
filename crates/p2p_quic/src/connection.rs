// A libp2p connection over QUIC (the libp2p specs, quic/README.md): QUIC brings
// encryption and streams, its TLS handshake proves who each node is with libp2p's
// certificates, and each stream agrees on a protocol with multistream-select. So there is
// no Noise and no yamux, and the events are those of a connection over TCP.
//
// Datagrams come in and go out, with the time; the caller has the socket and the clock.

use crate::certificate::{ALPN, Refusal, check};
use multistream::{Negotiation, Outcome};
use p2p_address::{PeerId, PublicKey as HostKey};
use p2p_connection::Event;
use quic::{Accepted, Config, ConnectionId, Ending, Level, Suite, codes};
use tls::{Alert, ClientConfig, Entropy, Handshake, Identity, ServerConfig, ServerName, Verify};

/// Why a connection can't go on.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Error {
    /// TLS's handshake failed, with this alert.
    Tls(u8),
    /// The other node's certificate was refused.
    Refused(Refusal),
    /// The QUIC connection ended.
    Closed(Ending),
}

struct Stream {
    /// QUIC's number of the stream, and the one that the events give.
    id: u64,
    number: u32,
    ours: bool,
    /// Until both sides agree on a protocol.
    negotiation: Option<Negotiation>,
    /// What this side proposed.
    protocols: Vec<Vec<u8>>,
    finished: bool,
    remote_finished: bool,
}

/// The number that the events give a stream: QUIC's bidirectional streams are 4k for
/// the client and 4k + 1 for the server, which become 2k and 2k + 1, as yamux's numbers
/// fit in 32 bits.
fn number_of(id: u64) -> Option<u32> {
    let number = (id >> 2).checked_mul(2)?.checked_add(id & 1)?;
    if number > u32::MAX as u64 {
        return None;
    }
    Some(number as u32)
}

pub(crate) fn id_of(number: u32) -> u64 {
    let number = number as u64;
    (number >> 1) * 4 + (number & 1)
}

/// ChaCha20-Poly1305 first, since tls-rattle seals and opens with it about 75 times as fast
/// as with AES-GCM, and a node takes in megabytes of blobs in a slot.
pub(crate) fn suites() -> Vec<tls::Suite> {
    vec![
        tls::Suite::ChaCha20Poly1305,
        tls::Suite::Aes128Gcm,
        tls::Suite::Aes256Gcm,
    ]
}

fn tls_level(level: Level) -> tls::Level {
    match level {
        Level::Initial => tls::Level::Initial,
        Level::Handshake => tls::Level::Handshake,
        Level::Application => tls::Level::Application,
    }
}

fn quic_level(level: tls::Level) -> Level {
    match level {
        tls::Level::Initial => Level::Initial,
        tls::Level::Handshake => Level::Handshake,
        tls::Level::Application => Level::Application,
    }
}

const LEVELS: [Level; 3] = [Level::Initial, Level::Handshake, Level::Application];

pub struct Connection {
    pub(crate) quic: quic::Connection,
    tls: Handshake,
    dialed: bool,
    expected: Option<PeerId>,
    /// What the other side may open streams for.
    accepts: Vec<Vec<u8>>,
    streams: Vec<Stream>,
    peer: Option<HostKey>,
    params_set: bool,
    ready: bool,
    error: Option<Error>,
    /// What QUIC told before the handshake was over, which waits for it (tls.md: a server
    /// drops what a client sent if the client's certificate is refused).
    held: Vec<quic::Event>,
    events: Vec<Event>,
    /// The time of the last call, in microseconds since 1970.
    now: u64,
    /// Whether there was nothing to send, and nothing has happened since that could change it.
    pub(crate) is_quiet: bool,
}

impl Connection {
    fn new(
        quic: quic::Connection,
        tls: Handshake,
        dialed: bool,
        expected: Option<PeerId>,
        accepts: Vec<Vec<u8>>,
        now: u64,
    ) -> Connection {
        let mut connection = Connection {
            quic,
            tls,
            dialed,
            expected,
            accepts,
            streams: Vec::new(),
            peer: None,
            params_set: false,
            ready: false,
            error: None,
            held: Vec::new(),
            events: Vec::new(),
            now,
            is_quiet: false,
        };
        connection.pump();
        connection
    }

    /// Starts a connection to a node, whose id is checked if it is known. `now` is in
    /// microseconds since 1970; `entropy` has to be new and unpredictable.
    #[allow(clippy::too_many_arguments)]
    pub fn dial(
        identity: &Identity,
        expected: Option<PeerId>,
        entropy: &Entropy,
        accepts: Vec<Vec<u8>>,
        config: Config,
        local_cid: ConnectionId,
        remote_cid: ConnectionId,
        now: u64,
    ) -> Option<Connection> {
        let quic = quic::Connection::connect(config, local_cid, remote_cid, now)?;
        let tls_config = ClientConfig {
            suites: suites(),
            alpn: vec![ALPN.to_vec()],
            verify: Verify::Caller,
            identity: Some(identity.clone()),
            quic: Some(quic.local_params()),
        };
        // An address as the name sends no SNI, which libp2p asks for (tls.md).
        let name = ServerName::Ip(vec![0, 0, 0, 0]);
        let tls = Handshake::client(&tls_config, &name, entropy, now / 1_000_000);
        Some(Connection::new(quic, tls, true, expected, accepts, now))
    }

    /// A connection that a node opened, from what the endpoint found in its first
    /// datagram, which then goes to `receive`.
    #[allow(clippy::too_many_arguments)]
    pub fn accept(
        identity: &Identity,
        entropy: &Entropy,
        accepts: Vec<Vec<u8>>,
        config: Config,
        accepted: &Accepted,
        local_cid: ConnectionId,
        reset_token: [u8; 16],
        now: u64,
    ) -> Option<Connection> {
        let quic = quic::Connection::accept(config, accepted, local_cid, reset_token, now)?;
        let tls_config = ServerConfig {
            suites: suites(),
            alpn: vec![ALPN.to_vec()],
            identity: identity.clone(),
            client_auth: Some(Verify::Caller),
            quic: Some(quic.local_params()),
        };
        let tls = Handshake::server(&tls_config, entropy, now / 1_000_000);
        Some(Connection::new(quic, tls, false, None, accepts, now))
    }

    /// Whether streams can be opened.
    pub fn is_ready(&self) -> bool {
        self.ready && self.error.is_none()
    }

    /// The cipher suite that TLS agreed on, once it has.
    pub fn suite(&self) -> Option<tls::Suite> {
        self.tls.suite()
    }

    /// Why the connection ended, if it did.
    pub fn error(&self) -> Option<&Error> {
        self.error.as_ref()
    }

    /// Whether nothing more is sent or received, so that it can be forgotten.
    pub fn is_closed(&self) -> bool {
        self.quic.is_closed()
    }

    /// The other node's key, once it proved it.
    pub fn peer(&self) -> Option<&HostKey> {
        self.peer.as_ref()
    }

    /// The connection id that datagrams of the other side come to.
    pub fn local_cid(&self) -> ConnectionId {
        self.quic.local_cid()
    }

    /// The smoothed round-trip time, in microseconds.
    pub fn rtt(&self) -> u64 {
        self.quic.rtt()
    }

    /// Takes in a datagram, and gives what it leads to.
    pub fn receive(&mut self, datagram: &[u8], now: u64) -> Result<Vec<Event>, Error> {
        self.now = now;
        self.is_quiet = false;
        self.quic.receive(datagram, now);
        self.after()
    }

    /// Does what is due at `now`: when, `deadline` says.
    pub fn tick(&mut self, now: u64) -> Result<Vec<Event>, Error> {
        self.now = now;
        self.is_quiet = false;
        self.quic.tick(now);
        self.after()
    }

    /// When `tick` is due next.
    pub fn deadline(&self) -> Option<u64> {
        self.quic.deadline()
    }

    /// The next datagram to send now, if there is one. Call it until it gives none. Then it
    /// costs next to nothing until something else is called, since time alone gives no more
    /// to send: a timer does, and those run in `tick`.
    pub fn transmit(&mut self, now: u64) -> Option<Vec<u8>> {
        self.now = now;
        if self.is_quiet {
            return None;
        }
        let datagram = self.quic.transmit(now);
        self.is_quiet = datagram.is_none();
        datagram
    }

    fn after(&mut self) -> Result<Vec<Event>, Error> {
        self.pump();
        if let Some(error) = &self.error {
            return Err(error.clone());
        }
        Ok(std::mem::take(&mut self.events))
    }

    fn fail(&mut self, error: Error) {
        if self.error.is_none() {
            self.error = Some(error);
        }
    }

    /// Ends the handshake with TLS's alert, which QUIC sends as CRYPTO_ERROR (RFC 9001,
    /// 4.8).
    fn fail_tls(&mut self, alert: u8, error: Error) {
        let code = codes::CRYPTO_ERROR.saturating_add(alert as u64);
        self.quic.close(code, false, b"", self.now);
        self.fail(error);
    }

    /// Moves handshake bytes between QUIC and TLS, then passes on QUIC's events.
    fn pump(&mut self) {
        // Each turn takes a step of the handshake; four are more than one flight needs.
        for _ in 0..4 {
            if self.error.is_some() {
                break;
            }
            let mut moved = false;
            for level in LEVELS {
                let bytes = self.quic.take_crypto(level);
                if bytes.is_empty() {
                    continue;
                }
                moved = true;
                if let Err(error) = self.tls.receive(tls_level(level), &bytes) {
                    let alert = match error.alert() {
                        Some(alert) => alert.0,
                        None => Alert::INTERNAL_ERROR.0,
                    };
                    self.fail_tls(alert, Error::Tls(alert));
                    return;
                }
            }
            for event in self.tls.take_events() {
                moved = true;
                self.on_tls(event);
                if self.error.is_some() {
                    return;
                }
            }
            if !self.params_set {
                if let Some(params) = self.tls.peer_transport_parameters() {
                    let params = params.to_vec();
                    self.params_set = true;
                    if !self.quic.set_peer_params(&params, self.now) {
                        self.fail(Error::Closed(Ending::Local {
                            code: codes::TRANSPORT_PARAMETER_ERROR,
                            application: false,
                        }));
                        return;
                    }
                }
            }
            for (level, bytes) in self.tls.take_output() {
                moved = true;
                self.quic.send_crypto(quic_level(level), &bytes);
            }
            if !moved {
                break;
            }
        }
        let happened = self.quic.take_events();
        for event in happened {
            let was_ready = self.ready;
            if was_ready || matches!(event, quic::Event::Connected | quic::Event::Closed(_)) {
                self.on_quic(event);
            } else if self.held.len() < 4096 {
                self.held.push(event);
            }
            if self.ready && !was_ready {
                for event in std::mem::take(&mut self.held) {
                    self.on_quic(event);
                }
            }
        }
    }

    fn on_tls(&mut self, event: tls::Event) {
        match event {
            tls::Event::Secrets(secrets) => {
                let Some(suite) = Suite::from_code(secrets.suite.code()) else {
                    self.fail_tls(Alert::INTERNAL_ERROR.0, Error::Tls(Alert::INTERNAL_ERROR.0));
                    return;
                };
                let (read, write) = if self.dialed {
                    (&secrets.server, &secrets.client)
                } else {
                    (&secrets.client, &secrets.server)
                };
                let level = quic_level(secrets.level);
                if !self.quic.set_keys(level, suite, read, write) {
                    self.fail_tls(Alert::INTERNAL_ERROR.0, Error::Tls(Alert::INTERNAL_ERROR.0));
                }
            }
            tls::Event::PeerCertificates => {
                let checked = check(self.tls.peer_certificates(), self.now / 1_000_000);
                let checked = match (checked, self.expected) {
                    (Ok(key), Some(expected)) if key.peer_id() != expected => {
                        Err(Refusal::WrongPeer)
                    }
                    (other, _) => other,
                };
                match checked {
                    Ok(key) => {
                        self.peer = Some(key);
                        if self.tls.accept_peer().is_err() {
                            self.fail_tls(
                                Alert::INTERNAL_ERROR.0,
                                Error::Tls(Alert::INTERNAL_ERROR.0),
                            );
                        }
                    }
                    Err(refusal) => {
                        self.tls.refuse_peer(Alert::BAD_CERTIFICATE);
                        self.fail_tls(Alert::BAD_CERTIFICATE.0, Error::Refused(refusal));
                    }
                }
            }
            tls::Event::Done => self.quic.handshake_done(self.now),
            tls::Event::KeyUpdate { .. } => {}
        }
    }

    fn on_quic(&mut self, event: quic::Event) {
        match event {
            quic::Event::Connected => {
                let Some(peer) = self.peer else {
                    // TLS ended without a checked certificate.
                    self.fail_tls(
                        Alert::CERTIFICATE_REQUIRED.0,
                        Error::Tls(Alert::CERTIFICATE_REQUIRED.0),
                    );
                    return;
                };
                self.ready = true;
                self.events.push(Event::Secured(peer));
                self.events.push(Event::Ready);
            }
            quic::Event::Opened(id) => {
                let Some(number) = number_of(id) else {
                    self.quic.reset(id, 0);
                    return;
                };
                let accepts = self.accepts.clone();
                self.streams.push(Stream {
                    id,
                    number,
                    ours: false,
                    negotiation: Some(Negotiation::listen(accepts)),
                    protocols: Vec::new(),
                    finished: false,
                    remote_finished: false,
                });
            }
            quic::Event::Data(id, data) => self.pass_data(id, data),
            quic::Event::Finished(id) => {
                let state = match self.stream_of(id) {
                    Some(stream) => {
                        stream.remote_finished = true;
                        Some((stream.number, stream.negotiation.is_none()))
                    }
                    None => None,
                };
                match state {
                    Some((number, true)) => {
                        self.events.push(Event::Finished(number));
                        self.remove_if_over(number);
                    }
                    // It ended before both agreed on a protocol.
                    Some((number, false)) => self.refuse(number),
                    None => {}
                }
            }
            // The other side reads no more, but may still send: go-libp2p does so at the
            // end of each answer. Before both sides agree on a protocol, that is a refusal.
            quic::Event::Stopped(id, _) => {
                let state = match self.stream_of(id) {
                    Some(stream) if stream.negotiation.is_none() => {
                        stream.finished = true;
                        Some((stream.number, true))
                    }
                    Some(stream) => Some((stream.number, false)),
                    None => None,
                };
                match state {
                    Some((number, true)) => self.remove_if_over(number),
                    Some((number, false)) => {
                        let ours = self
                            .stream(number)
                            .map(|stream| stream.ours)
                            .unwrap_or(false);
                        self.remove(number);
                        self.quic.reset(id, 0);
                        if ours {
                            self.events.push(Event::Reset(number));
                        }
                    }
                    None => {}
                }
            }
            quic::Event::Reset(id, _) => {
                let known = match self.stream_of(id) {
                    Some(stream) => {
                        Some((stream.number, stream.negotiation.is_none() || stream.ours))
                    }
                    None => None,
                };
                if let Some((number, was_known)) = known {
                    self.remove(number);
                    self.quic.reset(id, 0);
                    if was_known {
                        self.events.push(Event::Reset(number));
                    }
                }
            }
            quic::Event::Closed(ending) => self.fail(Error::Closed(ending)),
        }
    }

    fn stream_of(&mut self, id: u64) -> Option<&mut Stream> {
        self.streams.iter_mut().find(|stream| stream.id == id)
    }

    fn stream(&mut self, number: u32) -> Option<&mut Stream> {
        self.streams
            .iter_mut()
            .find(|stream| stream.number == number)
    }

    fn remove(&mut self, number: u32) {
        let streams = std::mem::take(&mut self.streams);
        for stream in streams {
            if stream.number != number {
                self.streams.push(stream);
            }
        }
    }

    fn remove_if_over(&mut self, number: u32) {
        let is_over = match self.stream(number) {
            Some(stream) => stream.finished && stream.remote_finished,
            None => false,
        };
        if is_over {
            self.remove(number);
        }
    }

    fn pass_data(&mut self, id: u64, data: Vec<u8>) {
        let Some(stream) = self.stream_of(id) else {
            return;
        };
        let number = stream.number;
        let Some(mut negotiation) = stream.negotiation.take() else {
            self.events.push(Event::Data(number, data));
            return;
        };
        let ours = stream.ours;
        let mut answer = Vec::new();
        match negotiation.receive(&data, &mut answer) {
            Outcome::Waiting => {
                stream.negotiation = Some(negotiation);
                self.quic.consumed(id, data.len());
                self.quic.send(id, &answer);
            }
            Outcome::Agreed(place, rest) => {
                let proposed = std::mem::take(&mut stream.protocols);
                let known = if ours { &proposed } else { &self.accepts };
                let protocol = match known.get(place) {
                    Some(protocol) => protocol.clone(),
                    None => Vec::new(),
                };
                self.quic
                    .consumed(id, data.len().saturating_sub(rest.len()));
                self.quic.send(id, &answer);
                self.events.push(Event::Opened {
                    stream: number,
                    protocol,
                    ours,
                });
                if !rest.is_empty() {
                    self.events.push(Event::Data(number, rest));
                }
            }
            Outcome::Failed => self.refuse(number),
        }
    }

    /// Gives up on a stream without a protocol.
    fn refuse(&mut self, number: u32) {
        let ours = match self.stream(number) {
            Some(stream) => stream.ours,
            None => false,
        };
        self.remove(number);
        self.quic.reset(id_of(number), 0);
        if ours {
            self.events.push(Event::Refused(number));
        }
    }

    // Streams, as `p2p_connection::Connection` has them.

    /// Opens a stream for one of these protocols, the best one first. `Opened` or `Refused`
    /// tells how it went.
    pub fn open(&mut self, protocols: Vec<Vec<u8>>) -> Option<u32> {
        if !self.is_ready() {
            return None;
        }
        self.is_quiet = false;
        let id = self.quic.open()?;
        let Some(number) = number_of(id) else {
            self.quic.reset(id, 0);
            return None;
        };
        let mut proposal = Vec::new();
        let negotiation = Negotiation::dial(protocols.clone(), &mut proposal);
        self.quic.send(id, &proposal);
        self.streams.push(Stream {
            id,
            number,
            ours: true,
            negotiation: Some(negotiation),
            protocols,
            finished: false,
            remote_finished: false,
        });
        Some(number)
    }

    /// Sends bytes on a stream. It gives whether the stream takes them, which it does once
    /// both agree on a protocol, or before if this side has proposed only one.
    pub fn send(&mut self, number: u32, bytes: &[u8]) -> bool {
        let takes = match self.stream(number) {
            Some(stream) => {
                stream.negotiation.is_none() || (stream.ours && stream.protocols.len() == 1)
            }
            None => false,
        };
        self.is_quiet = false;
        takes && self.quic.send(id_of(number), bytes)
    }

    /// How many bytes of a stream wait to be sent or acknowledged.
    pub fn waiting(&mut self, number: u32) -> usize {
        self.quic.waiting(id_of(number))
    }

    /// Says that so many bytes of a stream were used, so that more may come.
    pub fn consumed(&mut self, number: u32, size: usize) {
        self.is_quiet = false;
        self.quic.consumed(id_of(number), size);
    }

    /// How many streams are kept.
    #[cfg(test)]
    pub(crate) fn stream_count(&self) -> usize {
        self.streams.len()
    }

    /// Ends this side's half of a stream.
    pub fn finish(&mut self, number: u32) {
        if let Some(stream) = self.stream(number) {
            stream.finished = true;
        }
        self.is_quiet = false;
        self.quic.finish(id_of(number));
        self.remove_if_over(number);
    }

    /// Cuts a stream off.
    pub fn reset(&mut self, number: u32) {
        self.remove(number);
        self.is_quiet = false;
        self.quic.reset(id_of(number), 0);
    }

    /// Closes the connection, with a code of the application that is 0 if all is well.
    pub fn go_away(&mut self, reason: u32) {
        self.is_quiet = false;
        self.quic.close(reason as u64, true, b"", self.now);
    }
}
