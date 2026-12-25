use crate::connection::id_of;
use crate::*;
use p2p_address::SecretKey;
use p2p_connection::Event;
use quic::{CID_LENGTH, Config, ConnectionId, Endpoint, Route};
use tls::{Entropy, Identity};

fn refused(result: Result<p2p_address::PublicKey, Refusal>) -> Option<Refusal> {
    result.err()
}

const NOW: u64 = 1_766_000_000_000_000;

fn config() -> Config {
    Config {
        idle_timeout: 10_000_000,
        keep_alive: 0,
        stream_window: 1024 * 1024,
        connection_window: 4 * 1024 * 1024,
        most_streams: 128,
        datagram_size: 1350,
    }
}

fn bytes(seed: u8) -> [u8; 32] {
    let mut out = [0u8; 32];
    for (i, place) in out.iter_mut().enumerate() {
        *place = seed
            .wrapping_mul(37)
            .wrapping_add((i as u8).wrapping_mul(11))
            .wrapping_add(1);
    }
    out
}

fn host(seed: u8) -> SecretKey {
    SecretKey::new(&bytes(seed), &bytes(seed + 100)).unwrap()
}

fn node_identity(key: &SecretKey, seed: u8) -> Identity {
    identity(key, &bytes(seed + 1), &bytes(seed + 2), &bytes(seed + 3)).unwrap()
}

fn entropy(seed: u8) -> Entropy {
    Entropy {
        random: bytes(seed + 10),
        share: bytes(seed + 11),
        signing: bytes(seed + 12),
    }
}

const PING: &[u8] = b"/test/ping/1";
const OTHER: &[u8] = b"/test/other/1";

fn accepts() -> Vec<Vec<u8>> {
    vec![PING.to_vec()]
}

struct Pair {
    client: Connection,
    server: Option<Connection>,
    endpoint: Endpoint,
    server_key: SecretKey,
    server_identity: Identity,
    client_events: Vec<Event>,
    server_events: Vec<Event>,
    client_error: Option<Error>,
    server_error: Option<Error>,
    now: u64,
}

/// A connection that counts as quiet has to have nothing to send, whatever the time is.
fn check_quiet(connection: &mut Connection, now: u64) {
    if connection.is_quiet {
        assert!(connection.quic.transmit(now).is_none());
    }
}

/// Lets the timers run, if they are due.
fn tick(connection: &mut Connection, now: u64) -> Result<Vec<Event>, Error> {
    match connection.deadline() {
        Some(deadline) if deadline <= now => connection.tick(now),
        _ => Ok(Vec::new()),
    }
}

impl Pair {
    fn new(expected: Option<p2p_address::PeerId>) -> Pair {
        let client_key = host(1);
        let server_key = host(2);
        let client = Connection::dial(
            &node_identity(&client_key, 20),
            expected,
            &entropy(30),
            accepts(),
            config(),
            ConnectionId::new(&bytes(40)[..CID_LENGTH]).unwrap(),
            ConnectionId::new(&bytes(41)[..CID_LENGTH]).unwrap(),
            NOW,
        )
        .unwrap();
        Pair {
            client,
            server: None,
            endpoint: Endpoint::new(bytes(50), bytes(51)),
            server_identity: node_identity(&server_key, 60),
            server_key,
            client_events: Vec::new(),
            server_events: Vec::new(),
            client_error: None,
            server_error: None,
            now: NOW,
        }
    }

    /// Sends what each side has until neither has more, or until a time.
    fn run(&mut self, steps: usize) {
        for _ in 0..steps {
            self.now += 5_000;
            check_quiet(&mut self.client, self.now);
            if let Some(server) = self.server.as_mut() {
                check_quiet(server, self.now);
            }
            let mut moved = false;
            while let Some(datagram) = self.client.transmit(self.now) {
                moved = true;
                self.send_to_server(&datagram);
            }
            let mut back = Vec::new();
            if let Some(server) = self.server.as_mut() {
                while let Some(datagram) = server.transmit(self.now) {
                    back.push(datagram);
                }
            }
            for datagram in back {
                moved = true;
                match self.client.receive(&datagram, self.now) {
                    Ok(events) => self.client_events.extend(events),
                    Err(error) => self.client_error = Some(error),
                }
            }
            match tick(&mut self.client, self.now) {
                Ok(events) => self.client_events.extend(events),
                Err(error) => self.client_error = Some(error),
            }
            if let Some(server) = self.server.as_mut() {
                match tick(server, self.now) {
                    Ok(events) => self.server_events.extend(events),
                    Err(error) => self.server_error = Some(error),
                }
            }
            if !moved && self.client.deadline().is_none() {
                return;
            }
        }
    }

    fn send_to_server(&mut self, datagram: &[u8]) {
        match self.endpoint.route(
            datagram,
            b"here",
            self.now,
            &bytes(70),
            self.server.is_none(),
            false,
        ) {
            Route::New(accepted) => {
                let local = ConnectionId::new(&bytes(71)[..CID_LENGTH]).unwrap();
                let token = self.endpoint.reset_token(&local);
                self.endpoint.add(local, 1);
                self.endpoint.add(accepted.dcid, 1);
                self.server = Connection::accept(
                    &self.server_identity,
                    &entropy(80),
                    accepts(),
                    config(),
                    &accepted,
                    local,
                    token,
                    self.now,
                );
                self.deliver(datagram);
            }
            Route::To(_) => self.deliver(datagram),
            _ => {}
        }
    }

    fn deliver(&mut self, datagram: &[u8]) {
        if let Some(server) = self.server.as_mut() {
            match server.receive(datagram, self.now) {
                Ok(events) => self.server_events.extend(events),
                Err(error) => self.server_error = Some(error),
            }
        }
    }

    fn server(&mut self) -> &mut Connection {
        self.server.as_mut().unwrap()
    }
}

#[test]
fn a_certificate_of_ones_own_is_accepted() {
    let key = host(3);
    let identity = node_identity(&key, 4);
    assert_eq!(identity.chain.len(), 1);
    let found = check(&identity.chain, NOW / 1_000_000).unwrap();
    assert!(found.peer_id() == key.public().peer_id());
    // It holds until 4096.
    assert!(check(&identity.chain, NOT_AFTER - 1).is_ok());
    assert_eq!(
        refused(check(&identity.chain, NOT_AFTER + 1)),
        Some(Refusal::Certificate)
    );
}

#[test]
fn bad_certificates_are_refused() {
    let key = host(5);
    let identity = node_identity(&key, 6);
    let der = identity.chain[0].clone();
    // No certificate, or two.
    assert_eq!(refused(check(&[], 0)), Some(Refusal::Count));
    assert_eq!(
        refused(check(&[der.clone(), der.clone()], NOW / 1_000_000)),
        Some(Refusal::Count)
    );
    // A changed byte anywhere breaks it.
    for at in 0..der.len() {
        let mut changed = der.clone();
        changed[at] ^= 0x01;
        assert!(check(&[changed], NOW / 1_000_000).is_err(), "byte {at}");
    }
    // A certificate without libp2p's extension, though signed right.
    let plain_key = tls::SigningKey::p256(&bytes(7)).unwrap();
    let params = tls_x509::Params {
        serial: vec![1],
        not_before: NOT_BEFORE,
        not_after: NOT_AFTER,
        common_name: String::new(),
        dns_names: Vec::new(),
        extensions: Vec::new(),
    };
    let plain = tls_x509::self_signed(&plain_key, &params, &bytes(8));
    assert_eq!(
        refused(check(&[plain], NOW / 1_000_000)),
        Some(Refusal::Extension)
    );
    // An extension that another node's key signed, for this certificate key: the
    // signature covers the certificate's key, so it fails.
    let other = node_identity(&host(9), 10);
    let other_certificate = tls_x509::Certificate::parse(&other.chain[0]).unwrap();
    let stolen = other_certificate.extension(EXTENSION).unwrap().clone();
    let mut params = params;
    params.extensions = vec![stolen];
    let forged = tls_x509::self_signed(&plain_key, &params, &bytes(11));
    assert_eq!(
        refused(check(&[forged], NOW / 1_000_000)),
        Some(Refusal::Signature)
    );
    // A critical extension that isn't known.
    let mut params2 = tls_x509::Params {
        serial: vec![1],
        not_before: NOT_BEFORE,
        not_after: NOT_AFTER,
        common_name: String::new(),
        dns_names: Vec::new(),
        extensions: tls_x509::Certificate::parse(&identity.chain[0])
            .unwrap()
            .extensions,
    };
    params2.extensions.push(tls_x509::Extension {
        oid: vec![0x2a, 0x03, 0x04],
        critical: true,
        value: vec![0x05, 0x00],
    });
    let unknown = tls_x509::self_signed(&plain_key, &params2, &bytes(12));
    assert_eq!(
        refused(check(&[unknown], NOW / 1_000_000)),
        Some(Refusal::Extension)
    );
}

#[test]
fn two_nodes_prove_who_they_are() {
    let expected = host(2).public().peer_id();
    let mut pair = Pair::new(Some(expected));
    pair.run(100);
    assert!(pair.client_error.is_none(), "{:?}", pair.client_error);
    assert!(pair.server_error.is_none(), "{:?}", pair.server_error);
    assert!(pair.client.is_ready());
    assert!(pair.server().is_ready());
    assert!(pair.client.peer().unwrap().peer_id() == expected);
    assert!(pair.server().peer().unwrap().peer_id() == host(1).public().peer_id());
    assert!(pair.client_events.contains(&Event::Ready));
    assert!(pair.server_events.contains(&Event::Ready));
    let _ = &pair.server_key;
}

#[test]
fn both_sides_prefer_the_fast_cipher() {
    // The client's offer and the server's choice each have to put it first, since the other
    // node may be of another kind.
    assert!(super::connection::suites().first() == Some(&tls::Suite::ChaCha20Poly1305));
    let mut pair = Pair::new(None);
    pair.run(100);
    assert!(pair.client.is_ready() && pair.server().is_ready());
    assert!(pair.client.suite() == Some(tls::Suite::ChaCha20Poly1305));
    assert!(pair.server().suite() == Some(tls::Suite::ChaCha20Poly1305));
}

#[test]
fn a_stream_agrees_on_a_protocol_and_carries_bytes() {
    let mut pair = Pair::new(None);
    pair.run(100);
    let number = pair.client.open(vec![PING.to_vec()]).unwrap();
    // With one protocol proposed, bytes may go at once.
    assert!(pair.client.send(number, b"ping"));
    pair.client.finish(number);
    pair.run(100);
    let opened = pair.server_events.iter().any(|event| {
        matches!(event, Event::Opened { stream, protocol, ours: false } if *stream == number && protocol == PING)
    });
    assert!(opened, "{}", pair.server_events.len());
    let mut got = Vec::new();
    for event in &pair.server_events {
        if let Event::Data(stream, data) = event {
            if *stream == number {
                got.extend_from_slice(data);
            }
        }
    }
    assert_eq!(got, b"ping");
    assert!(pair.server_events.contains(&Event::Finished(number)));
    // The answer comes back on the same stream.
    assert!(pair.server().send(number, b"pong"));
    pair.server().finish(number);
    pair.run(100);
    assert!(
        pair.client_events
            .iter()
            .any(|event| matches!(event, Event::Opened { ours: true, .. }))
    );
    assert!(
        pair.client_events
            .contains(&Event::Data(number, b"pong".to_vec()))
    );
    assert!(pair.client_events.contains(&Event::Finished(number)));
}

#[test]
fn an_answer_comes_whole_when_the_other_side_stops_reading() {
    // As go-libp2p ends an answer: its data, its end, and STOP_SENDING for the request.
    let mut pair = Pair::new(None);
    pair.run(100);
    let number = pair.client.open(vec![PING.to_vec()]).unwrap();
    assert!(pair.client.send(number, b"ping"));
    pair.run(100);
    assert!(pair.server().send(number, b"pong"));
    pair.server().finish(number);
    pair.server().quic.stop(id_of(number), 0);
    pair.run(100);
    assert!(
        pair.client_events
            .contains(&Event::Data(number, b"pong".to_vec()))
    );
    assert!(pair.client_events.contains(&Event::Finished(number)));
    assert!(!pair.client_events.contains(&Event::Reset(number)));
    // Nothing more can be sent on it, and the stream is gone on both sides.
    assert!(!pair.client.send(number, b"more"));
    assert_eq!(pair.client.stream_count(), 0);
}

#[test]
fn a_protocol_that_the_other_side_lacks_is_refused() {
    let mut pair = Pair::new(None);
    pair.run(100);
    let number = pair.client.open(vec![OTHER.to_vec()]).unwrap();
    pair.run(100);
    assert!(pair.client_events.contains(&Event::Refused(number)));
    // The connection goes on.
    let next = pair
        .client
        .open(vec![OTHER.to_vec(), PING.to_vec()])
        .unwrap();
    // With two proposed, nothing is sent before the answer.
    assert!(!pair.client.send(next, b"early"));
    pair.run(100);
    assert!(pair.client_events.iter().any(|event| {
        matches!(event, Event::Opened { stream, protocol, ours: true } if *stream == next && protocol == PING)
    }));
}

#[test]
fn the_wrong_node_is_refused() {
    let mut pair = Pair::new(Some(host(99).public().peer_id()));
    pair.run(100);
    assert_eq!(pair.client_error, Some(Error::Refused(Refusal::WrongPeer)));
    assert!(!pair.client.is_ready());
    // The server hears TLS's alert bad_certificate, as CRYPTO_ERROR 0x100 + 42.
    let ended = match &pair.server_error {
        Some(Error::Closed(quic::Ending::Peer { code, .. })) => *code,
        other => panic!("{other:?}"),
    };
    assert_eq!(ended, 0x100 + 42);
    assert!(!pair.server_events.contains(&Event::Ready));
}

#[test]
fn many_streams_one_after_another() {
    let mut pair = Pair::new(None);
    pair.run(100);
    for round in 0..300u32 {
        let number = pair
            .client
            .open(vec![PING.to_vec()])
            .unwrap_or_else(|| panic!("round {round}"));
        let message = vec![round as u8; 3000 + round as usize];
        assert!(pair.client.send(number, &message));
        pair.client.finish(number);
        pair.run(20);
        let mut got = Vec::new();
        let mut finished = false;
        for event in std::mem::take(&mut pair.server_events) {
            match event {
                Event::Data(stream, data) if stream == number => {
                    pair.server().consumed(number, data.len());
                    got.extend_from_slice(&data);
                }
                Event::Finished(stream) if stream == number => finished = true,
                _ => {}
            }
        }
        assert_eq!(got, message, "round {round}");
        assert!(finished);
        pair.server().finish(number);
        pair.run(5);
    }
}

/// Whatever gives a quiet connection something to send wakes it.
#[test]
fn a_quiet_connection_wakes() {
    let mut pair = Pair::new(None);
    pair.run(100);
    let now = pair.now;
    let client = &mut pair.client;
    assert!(client.is_quiet && client.transmit(now).is_none());
    let number = client.open(vec![PING.to_vec()]).unwrap();
    assert!(client.transmit(now).is_some());
    pair.run(100);
    // More than half of the window, so that the other side gives more once it is used.
    let size = config().stream_window as usize / 4 * 3;
    assert!(pair.client.is_quiet && pair.client.send(number, &vec![1; size]));
    assert!(pair.client.transmit(pair.now).is_some());
    pair.run(100);
    assert_eq!(pair.client.waiting(number), 0);
    let now = pair.now;
    let server = pair.server();
    assert!(server.is_quiet);
    server.consumed(number, size);
    assert!(server.transmit(now).is_some());
    pair.run(100);
    assert!(pair.client.is_quiet);
    pair.client.finish(number);
    assert!(pair.client.transmit(pair.now).is_some());
    pair.run(100);
    let now = pair.now;
    let server = pair.server();
    assert!(server.is_quiet);
    server.reset(number);
    assert!(server.transmit(now).is_some());
    pair.run(100);
    assert!(pair.client.is_quiet);
    pair.client.go_away(0);
    assert!(pair.client.transmit(pair.now).is_some());
}

#[test]
fn going_away_closes_both() {
    let mut pair = Pair::new(None);
    pair.run(100);
    pair.client.go_away(0);
    pair.run(100);
    assert!(matches!(
        pair.server_error,
        Some(Error::Closed(quic::Ending::Peer {
            code: 0,
            application: true,
            ..
        }))
    ));
}
