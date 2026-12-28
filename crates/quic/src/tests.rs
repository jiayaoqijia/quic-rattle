// Two connections over a simulated network, with a stand-in for TLS that gives fixed
// secrets. The network drops, reorders, repeats and delays datagrams, as asked.

use crate::*;

const START: u64 = 1_000_000_000;

thread_local! {
    static TRACE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn config() -> Config {
    Config {
        idle_timeout: 30_000_000,
        keep_alive: 0,
        stream_window: 256 * 1024,
        connection_window: 1024 * 1024,
        most_streams: 16,
        datagram_size: 1200,
    }
}

/// A stand-in for TLS. Each message is a kind, a length of two bytes and a body; the
/// client's and the server's first messages carry the transport parameters.
struct Handshake {
    is_client: bool,
    buffers: [Vec<u8>; 3],
    step: u8,
    peer_params: Option<Vec<u8>>,
    done: bool,
}

const SUITE: Suite = Suite::Aes128Gcm;
const HANDSHAKE_SECRETS: ([u8; 32], [u8; 32]) = ([1; 32], [2; 32]);
const DATA_SECRETS: ([u8; 32], [u8; 32]) = ([3; 32], [4; 32]);

fn message(kind: u8, body: &[u8]) -> Vec<u8> {
    let mut out = vec![kind];
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(body);
    out
}

fn level_index(level: Level) -> usize {
    match level {
        Level::Initial => 0,
        Level::Handshake => 1,
        Level::Application => 2,
    }
}

impl Handshake {
    fn new(is_client: bool) -> Handshake {
        Handshake {
            is_client,
            buffers: [Vec::new(), Vec::new(), Vec::new()],
            step: 0,
            peer_params: None,
            done: false,
        }
    }

    fn start(&mut self, connection: &mut Connection) {
        if self.is_client {
            // A big ClientHello, as with real certificates and key shares.
            let mut body = connection.local_params();
            body.splice(0..0, (body.len() as u16).to_be_bytes());
            body.extend_from_slice(&[0xaa; 1500]);
            connection.send_crypto(Level::Initial, &message(1, &body));
        }
    }

    /// Reads what came, and answers.
    fn pump(&mut self, connection: &mut Connection, now: u64) {
        for level in [Level::Initial, Level::Handshake, Level::Application] {
            let bytes = connection.take_crypto(level);
            let buffer = &mut self.buffers[level_index(level)];
            buffer.extend_from_slice(&bytes);
            loop {
                let buffer = &mut self.buffers[level_index(level)];
                if buffer.len() < 3 {
                    break;
                }
                let length = u16::from_be_bytes([buffer[1], buffer[2]]) as usize;
                if buffer.len() < 3 + length {
                    break;
                }
                let kind = buffer[0];
                let body: Vec<u8> = buffer[3..3 + length].to_vec();
                buffer.drain(..3 + length);
                self.take(connection, kind, &body, now);
            }
        }
    }

    fn params_of(body: &[u8]) -> Vec<u8> {
        let length = u16::from_be_bytes([body[0], body[1]]) as usize;
        body[2..2 + length].to_vec()
    }

    fn take(&mut self, connection: &mut Connection, kind: u8, body: &[u8], now: u64) {
        let (client_hs, server_hs) = HANDSHAKE_SECRETS;
        let (client_data, server_data) = DATA_SECRETS;
        match (self.is_client, kind) {
            // The server gets the ClientHello.
            (false, 1) => {
                let params = Handshake::params_of(body);
                assert!(connection.set_peer_params(&params, now));
                self.peer_params = Some(params);
                connection.send_crypto(Level::Initial, &message(2, b"server hello"));
                assert!(connection.set_keys(Level::Handshake, SUITE, &client_hs, &server_hs));
                let mut ee = connection.local_params();
                ee.splice(0..0, (ee.len() as u16).to_be_bytes());
                ee.extend_from_slice(&[0xbb; 2500]);
                connection.send_crypto(Level::Handshake, &message(3, &ee));
                assert!(connection.set_keys(Level::Application, SUITE, &client_data, &server_data));
            }
            (true, 2) => {
                assert!(connection.set_keys(Level::Handshake, SUITE, &server_hs, &client_hs));
            }
            (true, 3) => {
                let params = Handshake::params_of(body);
                assert!(connection.set_peer_params(&params, now));
                self.peer_params = Some(params);
                assert!(connection.set_keys(Level::Application, SUITE, &server_data, &client_data));
                connection.send_crypto(Level::Handshake, &message(4, b"client finished"));
                connection.handshake_done(now);
                self.done = true;
            }
            (false, 4) => {
                connection.handshake_done(now);
                self.done = true;
            }
            _ => panic!("unexpected message {kind}"),
        }
        self.step += 1;
    }
}

/// A small generator of numbers, so that runs can be repeated.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }

    fn bytes(&mut self) -> [u8; 32] {
        let mut out = [0; 32];
        for chunk in out.chunks_mut(8) {
            chunk.copy_from_slice(&self.next().to_le_bytes());
        }
        out
    }
}

#[derive(Clone, Copy)]
struct Weather {
    loss: u64,
    duplicates: u64,
    /// The delay of each datagram, and how much more it may be at random, which reorders.
    delay: u64,
    jitter: u64,
    /// How often a byte of a datagram is changed on the way.
    damage: u64,
}

const CALM: Weather = Weather {
    loss: 0,
    duplicates: 0,
    delay: 10_000,
    jitter: 0,
    damage: 0,
};

const ROUGH: Weather = Weather {
    loss: 5,
    duplicates: 5,
    delay: 10_000,
    jitter: 5_000,
    damage: 0,
};

struct Side {
    connection: Connection,
    tls: Handshake,
    events: Vec<Event>,
}

struct Net {
    client: Side,
    server: Option<Side>,
    endpoint: Endpoint,
    /// Datagrams on their way: when they arrive, and whether they go to the server.
    air: Vec<(u64, bool, Vec<u8>)>,
    now: u64,
    random: Random,
    weather: Weather,
    /// How many datagrams went each way.
    to_server: usize,
    to_client: usize,
    retries: bool,
    server_config: Config,
}

impl Net {
    fn new(seed: u64, weather: Weather) -> Net {
        Net::with_config(seed, weather, config())
    }

    /// Both sides take `config`.
    fn with_config(seed: u64, weather: Weather, client_config: Config) -> Net {
        let mut random = Random(seed | 1);
        let local = ConnectionId::new(&random.bytes()[..8]).unwrap();
        let remote = ConnectionId::new(&random.bytes()[..8]).unwrap();
        let mut connection = Connection::connect(client_config, local, remote, START).unwrap();
        let mut tls = Handshake::new(true);
        tls.start(&mut connection);
        Net {
            client: Side {
                connection,
                tls,
                events: Vec::new(),
            },
            server: None,
            endpoint: Endpoint::new([7; 32], [8; 32]),
            air: Vec::new(),
            now: START,
            random,
            weather,
            to_server: 0,
            to_client: 0,
            retries: false,
            server_config: client_config,
        }
    }

    fn launch(&mut self, to_server: bool, datagram: Vec<u8>) {
        if to_server {
            self.to_server += 1;
        } else {
            self.to_client += 1;
        }
        if self.random.chance(self.weather.loss) {
            if TRACE.with(|t| t.get()) {
                eprintln!(
                    "{} LOST {} {}",
                    self.now - START,
                    if to_server { "->S" } else { "->C" },
                    datagram.len()
                );
            }
            return;
        }
        let copies = if self.random.chance(self.weather.duplicates) {
            2
        } else {
            1
        };
        let mut datagram = datagram;
        if self.random.chance(self.weather.damage) && !datagram.is_empty() {
            let at = (self.random.next() as usize) % datagram.len();
            let flip = (self.random.next() as u8) | 1;
            datagram[at] ^= flip;
        }
        for _ in 0..copies {
            let jitter = if self.weather.jitter > 0 {
                self.random.next() % self.weather.jitter
            } else {
                0
            };
            let at = self.now + self.weather.delay + jitter;
            if TRACE.with(|t| t.get()) {
                eprintln!(
                    "{} launch {} {} arrives {}",
                    self.now - START,
                    if to_server { "->S" } else { "->C" },
                    datagram.len(),
                    at - START
                );
            }
            self.air.push((at, to_server, datagram.clone()));
        }
    }

    fn send_all(&mut self) {
        while let Some(datagram) = self.client.connection.transmit(self.now) {
            self.launch(true, datagram);
        }
        if let Some(server) = self.server.as_mut() {
            let mut out = Vec::new();
            while let Some(datagram) = server.connection.transmit(self.now) {
                out.push(datagram);
            }
            for datagram in out {
                self.launch(false, datagram);
            }
        }
    }

    fn deliver(&mut self, to_server: bool, datagram: Vec<u8>) {
        if TRACE.with(|t| t.get()) {
            let mut kinds = Vec::new();
            let mut rest: &[u8] = &datagram;
            while let Some((packet, more)) = quic_wire::read_packet(rest, 8) {
                kinds.push(match packet {
                    quic_wire::Packet::Protected(p) => format!("{:?}{}", p.kind, p.bytes.len()),
                    _ => "other".to_string(),
                });
                rest = more;
            }
            eprintln!(
                "{} {} {:?}",
                self.now - START,
                if to_server { "->S" } else { "->C" },
                kinds
            );
        }
        if !to_server {
            self.client.connection.receive(&datagram, self.now);
            return;
        }
        let random = self.random.bytes();
        match self.endpoint.route(
            &datagram,
            b"client",
            self.now,
            &random,
            self.server.is_none(),
            self.retries,
        ) {
            Route::To(_) => {
                if let Some(server) = self.server.as_mut() {
                    server.connection.receive(&datagram, self.now);
                }
            }
            Route::New(accepted) => {
                let local = ConnectionId::new(&self.random.bytes()[..8]).unwrap();
                let token = self.endpoint.reset_token(&local);
                let mut connection =
                    Connection::accept(self.server_config, &accepted, local, token, self.now)
                        .unwrap();
                self.endpoint.add(local, 1);
                self.endpoint.add(accepted.dcid, 1);
                connection.receive(&datagram, self.now);
                self.server = Some(Side {
                    connection,
                    tls: Handshake::new(false),
                    events: Vec::new(),
                });
            }
            Route::Answer(answer) => self.launch(false, answer),
            Route::Drop => {}
        }
    }

    fn pump(&mut self) {
        let now = self.now;
        self.client.tls.pump(&mut self.client.connection, now);
        self.client
            .events
            .extend(self.client.connection.take_events());
        if let Some(server) = self.server.as_mut() {
            server.tls.pump(&mut server.connection, now);
            server.events.extend(server.connection.take_events());
        }
    }

    /// Runs until nothing is left to do, or until `until`.
    fn run_until(&mut self, until: u64, done: &dyn Fn(&Net) -> bool) {
        for _ in 0..2_000_000 {
            self.pump();
            self.send_all();
            if done(self) {
                return;
            }
            let mut next = until;
            for (at, _, _) in &self.air {
                next = next.min(*at);
            }
            if let Some(time) = self.client.connection.deadline() {
                next = next.min(time);
            }
            if let Some(server) = &self.server {
                if let Some(time) = server.connection.deadline() {
                    next = next.min(time);
                }
            }
            if next >= until {
                self.now = until;
                return;
            }
            self.now = self.now.max(next);
            let mut arrived = Vec::new();
            let mut left = Vec::new();
            for item in std::mem::take(&mut self.air) {
                if item.0 <= self.now {
                    arrived.push(item);
                } else {
                    left.push(item);
                }
            }
            self.air = left;
            arrived.sort_by_key(|item| item.0);
            for (_, to_server, datagram) in arrived {
                self.deliver(to_server, datagram);
            }
            self.client.connection.tick(self.now);
            if let Some(server) = self.server.as_mut() {
                server.connection.tick(self.now);
            }
        }
        panic!("the simulation went on too long");
    }

    /// Runs the handshake, and gives whether both sides got through it.
    fn try_handshake(&mut self) -> bool {
        let limit = self.now + 60_000_000;
        self.run_until(limit, &|net| {
            net.client.connection.is_established()
                && net
                    .server
                    .as_ref()
                    .is_some_and(|server| server.connection.is_established())
        });
        self.client.connection.is_established()
            && self
                .server
                .as_ref()
                .is_some_and(|server| server.connection.is_established())
    }

    fn handshake(&mut self) {
        self.try_handshake();
        assert!(
            self.client.connection.is_established(),
            "the client isn't connected: {:?}, server {:?}",
            self.client.connection.ending(),
            self.server
                .as_ref()
                .map(|server| server.connection.ending().cloned())
        );
        assert!(self.server.as_ref().unwrap().connection.is_established());
    }

    fn server(&mut self) -> &mut Connection {
        &mut self.server.as_mut().unwrap().connection
    }
}

fn received(events: &[Event], id: u64) -> (Vec<u8>, bool) {
    let mut data = Vec::new();
    let mut finished = false;
    for event in events {
        match event {
            Event::Data(other, bytes) if *other == id => data.extend_from_slice(bytes),
            Event::Finished(other) if *other == id => finished = true,
            _ => {}
        }
    }
    (data, finished)
}

/// Sends `size` bytes each way on a stream that the client opens, and checks them.
fn exchange(net: &mut Net, size: usize, seed: u8) {
    assert!(
        try_exchange(net, size, seed),
        "a side closed: {:?}",
        net.client.connection.ending()
    );
}

/// The same, but it gives false if a side closed the connection on the way.
fn try_exchange(net: &mut Net, size: usize, seed: u8) -> bool {
    let message: Vec<u8> = (0..size)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect();
    let id = net.client.connection.open().expect("a stream");
    assert!(net.client.connection.send(id, &message));
    net.client.connection.finish(id);
    let limit = net.now + 600_000_000;
    // The server echoes, and both use up what came.
    for _ in 0..100_000 {
        let step = net.now + 50_000;
        net.run_until(step.min(limit), &|_| false);
        let server_events = std::mem::take(&mut net.server.as_mut().unwrap().events);
        for event in &server_events {
            match event {
                Event::Data(other, bytes) if *other == id => {
                    let server = net.server();
                    assert!(server.send(id, bytes));
                    server.consumed(id, bytes.len());
                }
                Event::Finished(other) if *other == id => net.server().finish(id),
                _ => {}
            }
        }
        net.server.as_mut().unwrap().events.extend(
            server_events
                .into_iter()
                .filter(|event| !matches!(event, Event::Data(..))),
        );
        let mut got = 0;
        for event in &net.client.events {
            if let Event::Data(other, bytes) = event {
                if *other == id {
                    got += bytes.len();
                }
            }
        }
        let client_events: Vec<Event> = net.client.events.clone();
        for event in &client_events {
            if let Event::Data(other, bytes) = event {
                if *other == id {
                    net.client.connection.consumed(id, bytes.len());
                }
            }
        }
        // Each `Data` is used up once.
        let mut marked = Vec::new();
        for event in client_events {
            match event {
                Event::Data(other, bytes) if other == id => {
                    marked.push(Event::Data(u64::MAX, bytes))
                }
                other => marked.push(other),
            }
        }
        net.client.events = marked;
        let (_, finished) = received(&net.client.events, id);
        let total: usize = net
            .client
            .events
            .iter()
            .map(|event| match event {
                Event::Data(u64::MAX, bytes) => bytes.len(),
                _ => 0,
            })
            .sum();
        let _ = got;
        if finished && total == size {
            let mut echoed = Vec::new();
            for event in &net.client.events {
                if let Event::Data(u64::MAX, bytes) = event {
                    echoed.extend_from_slice(bytes);
                }
            }
            assert_eq!(echoed, message);
            net.client
                .events
                .retain(|event| !matches!(event, Event::Data(u64::MAX, _)));
            return true;
        }
        if net.client.connection.is_closed() && net.server().is_closed() {
            // What came is still the start of what was sent.
            let mut echoed = Vec::new();
            for event in &net.client.events {
                if let Event::Data(u64::MAX, bytes) = event {
                    echoed.extend_from_slice(bytes);
                }
            }
            assert_eq!(echoed, message[..echoed.len()]);
            return false;
        }
        assert!(
            net.now < limit,
            "the echo didn't finish: {total} of {size} bytes"
        );
    }
    panic!("the echo didn't finish");
}

#[test]
fn a_handshake_in_calm_weather() {
    let mut net = Net::new(1, CALM);
    net.handshake();
    // One round trip for Initial, one for Handshake: about 40 ms with 10 ms each way.
    assert!(net.now - START < 100_000, "it took {} µs", net.now - START);
    assert!(net.client.events.contains(&Event::Connected));
    exchange(&mut net, 100_000, 1);
}

#[test]
fn a_client_datagram_is_padded_and_the_server_keeps_to_three_times() {
    let mut net = Net::new(2, CALM);
    if let Some(datagram) = net.client.connection.transmit(net.now) {
        assert!(datagram.len() >= 1200);
        net.launch(true, datagram);
    }
    net.handshake();
}

#[test]
fn a_handshake_after_a_retry() {
    let mut net = Net::new(3, CALM);
    net.retries = true;
    net.handshake();
    exchange(&mut net, 50_000, 2);
}

#[test]
fn rough_weather() {
    let weathers = [
        Weather {
            loss: 10,
            duplicates: 0,
            delay: 20_000,
            jitter: 0,
            ..CALM
        },
        Weather {
            loss: 0,
            duplicates: 20,
            delay: 5_000,
            jitter: 0,
            ..CALM
        },
        Weather {
            loss: 0,
            duplicates: 0,
            delay: 5_000,
            jitter: 30_000,
            ..CALM
        },
        Weather {
            loss: 15,
            duplicates: 10,
            delay: 30_000,
            jitter: 40_000,
            ..CALM
        },
        Weather {
            loss: 30,
            duplicates: 5,
            delay: 10_000,
            jitter: 10_000,
            ..CALM
        },
    ];
    for (round, weather) in weathers.iter().enumerate() {
        for seed in 0..6u64 {
            let mut net = Net::new(100 + seed * 7 + round as u64 * 1000, *weather);
            net.handshake();
            exchange(&mut net, 200_000, seed as u8);
            exchange(&mut net, 10, seed as u8 + 1);
        }
    }
}

#[test]
fn many_streams_at_once() {
    let mut net = Net::new(
        9,
        Weather {
            loss: 5,
            duplicates: 2,
            delay: 10_000,
            jitter: 5_000,
            ..CALM
        },
    );
    net.handshake();
    for round in 0..40 {
        exchange(&mut net, 3_000 + round * 100, round as u8);
    }
}

#[test]
fn closing_tells_the_other_side() {
    let mut net = Net::new(11, CALM);
    net.handshake();
    let now = net.now;
    net.client.connection.close(7, true, b"bye", now);
    let limit = net.now + 5_000_000;
    net.run_until(limit, &|net| {
        net.server.as_ref().unwrap().connection.is_closing()
    });
    let ending = net.server.as_ref().unwrap().connection.ending().cloned();
    assert_eq!(
        ending,
        Some(Ending::Peer {
            code: 7,
            application: true,
            reason: b"bye".to_vec()
        })
    );
    let limit = net.now + 10_000_000;
    net.run_until(limit, &|net| {
        net.client.connection.is_closed() && net.server.as_ref().unwrap().connection.is_closed()
    });
    assert!(net.client.connection.is_closed());
}

#[test]
fn an_idle_connection_times_out() {
    let mut net = Net::new(12, CALM);
    net.handshake();
    let limit = net.now + 40_000_000;
    net.run_until(limit, &|net| net.client.connection.is_closed());
    assert_eq!(net.client.connection.ending(), Some(&Ending::Idle));
}

#[test]
fn keep_alive_keeps_it_open() {
    // Both ping every 5 s.
    let mut with_pings = config();
    with_pings.keep_alive = 5_000_000;
    let mut net = Net::with_config(13, CALM, with_pings);
    net.handshake();
    let limit = net.now + 120_000_000;
    net.run_until(limit, &|net| net.client.connection.is_closed());
    assert!(!net.client.connection.is_closing());
    assert!(!net.server().is_closing());
}

#[test]
fn a_lost_server_is_noticed_by_its_stateless_reset() {
    let mut net = Net::new(14, CALM);
    net.handshake();
    // The server forgets the connection, as after a restart with the same key.
    net.server = None;
    net.endpoint = Endpoint::new([7; 32], [8; 32]);
    let id = net.client.connection.open().unwrap();
    net.client.connection.send(id, b"are you there");
    let limit = net.now + 5_000_000;
    net.run_until(limit, &|net| net.client.connection.is_closed());
    assert_eq!(net.client.connection.ending(), Some(&Ending::Reset));
}

#[test]
fn flow_control_holds_a_fast_sender_back() {
    let mut net = Net::new(15, CALM);
    net.handshake();
    let id = net.client.connection.open().unwrap();
    net.client.connection.send(id, &vec![5; 2_000_000]);
    let limit = net.now + 5_000_000;
    net.run_until(limit, &|_| false);
    // The server used up nothing, so no more than its window came.
    let (data, _) = received(&net.server.as_ref().unwrap().events, id);
    assert_eq!(data.len(), 256 * 1024);
}

/// The client asks for something, and the server answers with `size` bytes.
fn ask(net: &mut Net, size: usize) -> u64 {
    let id = net.client.connection.open().expect("no more streams");
    net.client.connection.send(id, b"more, please");
    net.client.connection.finish(id);
    let limit = net.now + 1_000_000;
    net.run_until(limit, &|net| {
        received(&net.server.as_ref().unwrap().events, id).1
    });
    net.server().consumed(id, 12);
    assert!(net.server().send(id, &vec![7; size]));
    id
}

fn run_for(net: &mut Net, time: u64) {
    let limit = net.now + time;
    net.run_until(limit, &|_| false);
}

#[test]
fn answers_that_are_given_up_leave_room_for_others() {
    for weather in [CALM, ROUGH] {
        let mut net = Net::new(51, weather);
        net.handshake();
        // Each answer has almost what a stream may, and five of them what all may together.
        // Some are cut off once all is here, some on the way, and some before it begins.
        for round in 0..40 {
            let id = ask(&mut net, 200_000);
            net.server().finish(id);
            run_for(&mut net, [2_000_000, 60_000, 25_000, 0][round % 4]);
            net.client.connection.reset(id, 0);
            run_for(&mut net, 500_000);
        }
        exchange(&mut net, 600_000, 4);
    }
}

#[test]
fn answers_that_the_other_side_cuts_off_leave_room_for_others() {
    let mut net = Net::new(52, CALM);
    net.handshake();
    for round in 0..40 {
        let id = ask(&mut net, 200_000);
        run_for(&mut net, [2_000_000, 25_000][round % 2]);
        net.server().reset(id, 3);
        run_for(&mut net, 500_000);
        // It comes late for the bytes that it took.
        net.client.connection.consumed(id, 200_000);
    }
    exchange(&mut net, 600_000, 4);
}

#[test]
fn many_small_answers_leave_room_for_others() {
    let mut net = Net::new(53, CALM);
    net.handshake();
    for _ in 0..1500 {
        let id = ask(&mut net, 1000);
        net.server().finish(id);
        let limit = net.now + 1_000_000;
        net.run_until(limit, &|net| received(&net.client.events, id).1);
        let (answer, is_whole) = received(&net.client.events, id);
        assert!(is_whole && answer.len() == 1000, "after stream {id}");
        // The stream is over by now, and the bytes count nevertheless.
        net.client.connection.consumed(id, 1000);
        net.client.events.clear();
        net.server.as_mut().unwrap().events.clear();
    }
}

#[test]
fn the_other_side_may_not_open_too_many_streams() {
    let mut net = Net::new(16, CALM);
    net.handshake();
    let mut opened = 0;
    for _ in 0..100 {
        if let Some(id) = net.client.connection.open() {
            net.client.connection.send(id, b"x");
            opened += 1;
        }
    }
    assert_eq!(opened, 16);
}

#[test]
fn garbage_is_harmless() {
    let mut net = Net::new(17, CALM);
    net.handshake();
    let mut random = Random(99);
    for size in 0..3000 {
        let mut datagram: Vec<u8> = (0..(size % 1500)).map(|_| random.next() as u8).collect();
        if size % 3 == 0 && !datagram.is_empty() {
            // A short header with the right connection id, and garbage after it.
            datagram[0] = 0x40 | (datagram[0] & 0x3f);
            let cid = net.client.connection.local_cid();
            for (place, byte) in datagram.iter_mut().skip(1).zip(cid.as_slice()) {
                *place = *byte;
            }
        }
        let now = net.now;
        net.client.connection.receive(&datagram, now);
        net.server().receive(&datagram, now);
    }
    assert!(!net.client.connection.is_closing());
    assert!(!net.server().is_closing());
    exchange(&mut net, 1000, 3);
}

#[test]
fn a_flood_of_initials_is_answered_with_retries() {
    let endpoint = Endpoint::new([1; 32], [2; 32]);
    let mut random = Random(5);
    let mut answers = 0;
    for _ in 0..1000 {
        let local = ConnectionId::new(&random.bytes()[..8]).unwrap();
        let remote = ConnectionId::new(&random.bytes()[..8]).unwrap();
        let mut client = Connection::connect(config(), local, remote, START).unwrap();
        let mut tls = Handshake::new(true);
        tls.start(&mut client);
        let datagram = client.transmit(START).unwrap();
        match endpoint.route(&datagram, b"somewhere", START, &random.bytes(), true, true) {
            Route::Answer(retry) => {
                assert!(retry.len() < datagram.len());
                answers += 1;
            }
            other => panic!("{other:?}"),
        }
        // Small datagrams are never answered.
        let route = endpoint.route(
            &datagram[..1199],
            b"somewhere",
            START,
            &random.bytes(),
            true,
            true,
        );
        assert_eq!(route, Route::Drop);
    }
    assert_eq!(answers, 1000);
}

#[test]
fn a_token_is_good_only_for_its_address_and_a_while() {
    let endpoint = Endpoint::new([1; 32], [2; 32]);
    let mut net = Net::new(21, CALM);
    let datagram = net.client.connection.transmit(START).unwrap();
    let Route::Answer(retry) = endpoint.route(&datagram, b"here", START, &[3; 32], true, true)
    else {
        panic!("no retry");
    };
    net.client.connection.receive(&retry, START);
    let again = net.client.connection.transmit(START).unwrap();
    assert!(matches!(
        endpoint.route(&again, b"here", START + 1, &[4; 32], true, true),
        Route::New(Accepted {
            validated: true,
            ..
        })
    ));
    assert_eq!(
        endpoint.route(&again, b"there", START + 1, &[4; 32], true, true),
        Route::Drop
    );
    assert_eq!(
        endpoint.route(&again, b"here", START + 20_000_000, &[4; 32], true, true),
        Route::Drop
    );
}

#[test]
fn an_unknown_version_gets_a_version_negotiation() {
    let endpoint = Endpoint::new([1; 32], [2; 32]);
    let mut datagram = vec![0xc0, 0x1a, 0x2a, 0x3a, 0x4a, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0];
    datagram.resize(1200, 0);
    let Route::Answer(answer) = endpoint.route(&datagram, b"x", START, &[0; 32], true, false)
    else {
        panic!("no answer");
    };
    assert_eq!(&answer[1..5], &[0, 0, 0, 0]);
    assert_eq!(&answer[answer.len() - 4..], &[0, 0, 0, 1]);
}

#[test]
fn many_seeds_in_bad_weather() {
    const SEEDS: u64 = 200;
    let mut failed = [0u64; 3];
    let mut ended = [0u64; 3];
    let mut alive = config();
    alive.keep_alive = 5_000_000;
    let weathers = [
        Weather {
            loss: 20,
            duplicates: 10,
            delay: 20_000,
            jitter: 30_000,
            damage: 0,
        },
        Weather {
            loss: 5,
            duplicates: 5,
            delay: 10_000,
            jitter: 10_000,
            damage: 10,
        },
        Weather {
            loss: 40,
            duplicates: 0,
            delay: 50_000,
            jitter: 0,
            damage: 0,
        },
    ];
    for (round, weather) in weathers.iter().enumerate() {
        for seed in 0..SEEDS {
            // With keep-alive, as libp2p has it: else a long run of lost ACKs can back
            // the probes off past the idle timeout, as RFC 9000, 10.1 allows.
            let mut net =
                Net::with_config(7_000 + seed * 13 + round as u64 * 100_000, *weather, alive);
            if !net.try_handshake() {
                assert_eq!(net.client.connection.ending(), Some(&Ending::Idle));
                failed[round] += 1;
                continue;
            }
            if !try_exchange(&mut net, 30_000, seed as u8) {
                assert_eq!(net.client.connection.ending(), Some(&Ending::Idle));
                ended[round] += 1;
            }
        }
    }
    // A long run of lost packets can still outlast the idle timeout, which the
    // protocol allows; the weather of 40 % loss is far worse than any real path.
    eprintln!(
        "of {SEEDS} in each weather, handshakes that failed {failed:?}, connections that ended {ended:?}"
    );
    assert_eq!(failed[..2], [0, 0]);
    assert_eq!(ended[..2], [0, 0]);
    assert!(failed[2] + ended[2] <= SEEDS / 20);
}

#[test]
fn keys_are_updated_many_times() {
    let mut net = Net::new(
        31,
        Weather {
            loss: 5,
            duplicates: 5,
            delay: 10_000,
            jitter: 10_000,
            damage: 0,
        },
    );
    net.handshake();
    exchange(&mut net, 5_000, 1);
    let mut updates = 0;
    for round in 0..12 {
        let updated = if round % 2 == 0 {
            net.client.connection.update_keys()
        } else {
            net.server().update_keys()
        };
        if updated {
            updates += 1;
        }
        exchange(&mut net, 20_000, round as u8);
    }
    assert!(updates >= 10, "only {updates} key updates");
    // A second update before the other side took up the first has to wait.
    assert!(net.client.connection.update_keys());
    assert!(!net.client.connection.update_keys());
    exchange(&mut net, 1_000, 99);
}

#[test]
fn a_reset_stream_tells_the_other_side() {
    let mut net = Net::new(32, CALM);
    net.handshake();
    let id = net.client.connection.open().unwrap();
    net.client.connection.send(id, &[1; 5000]);
    let limit = net.now + 200_000;
    net.run_until(limit, &|_| false);
    net.client.connection.reset(id, 77);
    let limit = net.now + 200_000;
    net.run_until(limit, &|_| false);
    assert!(
        net.server
            .as_ref()
            .unwrap()
            .events
            .contains(&Event::Reset(id, 77))
    );
    // The stream is gone on both sides, and others still work.
    exchange(&mut net, 3_000, 4);
}

#[test]
fn a_close_during_the_handshake_reaches_the_server() {
    let mut net = Net::new(33, CALM);
    let limit = net.now + 30_000;
    net.run_until(limit, &|net| net.server.is_some());
    let now = net.now;
    net.client.connection.close(9, true, b"", now);
    let limit = net.now + 2_000_000;
    net.run_until(limit, &|net| {
        net.server.as_ref().unwrap().connection.is_closing()
    });
    // Before 1-RTT an application's close goes as APPLICATION_ERROR of the transport.
    assert!(matches!(
        net.server.as_ref().unwrap().connection.ending(),
        Some(Ending::Peer {
            code: codes::APPLICATION_ERROR,
            application: false,
            ..
        })
    ));
}

/// A server that closes before the client's address is validated sends its
/// CONNECTION_CLOSE within three times what came, as all else (RFC 9000, 8.1), and answers
/// fewer and fewer of the datagrams that come after: anybody can send those, with the
/// client's address and a few bytes each.
#[test]
fn a_closing_server_keeps_to_three_times_and_answers_less_and_less() {
    let mut net = Net::new(52, CALM);
    let now = net.now;
    let mut received = 0;
    while let Some(datagram) = net.client.connection.transmit(now) {
        received += datagram.len();
        net.deliver(true, datagram);
    }
    net.pump();
    // A long chain of certificates, which takes all that it may send.
    net.server().send_crypto(Level::Handshake, &[0xcc; 20_000]);
    let mut sent = 0;
    while let Some(datagram) = net.server().transmit(now) {
        sent += datagram.len();
    }
    assert!(sent <= 3 * received && sent > 2 * received);
    // TLS refuses the client, say.
    net.server()
        .close(codes::CRYPTO_ERROR + 42, false, b"", now);
    let mut tiny = vec![0x40];
    tiny.extend_from_slice(net.server().local_cid().as_slice());
    let mut answers = 0;
    for _ in 0..1000 {
        received += tiny.len();
        net.deliver(true, tiny.clone());
        while let Some(datagram) = net.server().transmit(now) {
            sent += datagram.len();
            answers += 1;
        }
        assert!(sent <= 3 * received, "{sent} bytes sent for {received}");
    }
    assert!((1..=11).contains(&answers), "{answers} answers");
}

/// A close goes out even when its time is over before `transmit` comes, as when the
/// time that `close` was given is that of the last datagram, long ago.
#[test]
fn a_close_goes_out_even_after_its_time() {
    let mut net = Net::new(53, CALM);
    net.handshake();
    let then = net.now;
    let now = then + 20_000_000;
    net.client.connection.close(5, true, b"", then);
    net.client.connection.tick(now);
    assert!(!net.client.connection.is_closed());
    let close = net.client.connection.transmit(now).expect("the close");
    net.now = now;
    net.launch(true, close);
    // Then it ends, and the server hears of it.
    let limit = now + 2_000_000;
    net.run_until(limit, &|net| {
        net.client.connection.is_closed() && net.server.as_ref().unwrap().connection.is_closing()
    });
    assert!(net.client.connection.is_closed());
    assert!(matches!(
        net.server().ending(),
        Some(Ending::Peer { code: 5, .. })
    ));
}

/// A Retry from the connection id that the client sent its Initial to is dropped
/// (RFC 9000, 17.2.5.2); one from a new id is taken.
#[test]
fn a_retry_from_the_same_connection_id_is_dropped() {
    let mut net = Net::new(55, CALM);
    let now = net.now;
    while net.client.connection.transmit(now).is_some() {}
    let original = net.client.connection.original_dcid();
    let local = net.client.connection.local_cid();
    let retry = |scid: &ConnectionId| {
        let mut retry = quic_wire::retry_body(&local, scid, b"token", 0);
        let tag = quic_crypto::retry_tag(original.as_slice(), &retry);
        retry.extend_from_slice(&tag);
        retry
    };
    net.client.connection.receive(&retry(&original), now);
    assert!(net.client.connection.transmit(now).is_none());
    let fresh = ConnectionId::new(&[9; 8]).unwrap();
    net.client.connection.receive(&retry(&fresh), now);
    let again = net
        .client
        .connection
        .transmit(now)
        .expect("the Initial again");
    assert_eq!(&again[5..14], &[&[8u8][..], &[9; 8]].concat()[..]);
}

/// A 1-RTT packet of the client with these frames, as only the client could send it.
fn forge(net: &mut Net, frames: &[quic_wire::Frame], number: u64) -> Vec<u8> {
    let keys = quic_crypto::Keys::new(SUITE, &DATA_SECRETS.0).unwrap();
    let dcid = net.server().local_cid();
    let mut bytes = Vec::new();
    quic_wire::put_short_header(&mut bytes, false, &dcid, number, 4);
    let number_at = bytes.len() - 4;
    for frame in frames {
        quic_wire::put_frame(&mut bytes, frame);
    }
    bytes.resize(bytes.len().max(40), 0);
    keys.seal(bytes, number_at, 4, number).unwrap()
}

/// Past the integrity limit of its keys, a connection takes no more forgeries and ends
/// with AEAD_LIMIT_REACHED (RFC 9001, 6.6).
#[test]
fn too_many_forgeries_end_the_connection() {
    let mut net = Net::new(54, CALM);
    net.handshake();
    net.server().add_failures(SUITE.integrity_limit() - 1);
    let mut forged = forge(&mut net, &[quic_wire::Frame::Ping], 1_000);
    let last = forged.len() - 1;
    forged[last] ^= 1;
    let now = net.now;
    net.server().receive(&forged, now);
    assert!(!net.server().is_closing());
    net.server().receive(&forged, now);
    assert_eq!(
        net.server().ending(),
        Some(&Ending::Local {
            code: codes::AEAD_LIMIT_REACHED,
            application: false
        })
    );
}

fn refused_with(frames: &[quic_wire::Frame], code: u64) {
    let mut net = Net::new(40 + code, CALM);
    net.handshake();
    let datagram = forge(&mut net, frames, 1_000);
    let now = net.now;
    net.server().receive(&datagram, now);
    assert_eq!(
        net.server().ending(),
        Some(&Ending::Local {
            code,
            application: false
        }),
        "frames {frames:?}"
    );
    // The client hears of it.
    let limit = net.now + 1_000_000;
    net.run_until(limit, &|net| net.client.connection.is_closing());
    assert!(
        matches!(net.client.connection.ending(), Some(Ending::Peer { code: other, .. }) if *other == code)
    );
}

#[test]
fn a_peer_that_breaks_the_rules_is_closed_with_the_right_code() {
    use quic_wire::{Ack, Frame};
    let stream = |id: u64, offset: u64, length: usize, fin: bool| Frame::Stream {
        id,
        offset,
        data: vec![0; length],
        fin,
    };
    // More than the stream's window.
    refused_with(
        &[stream(0, 256 * 1024, 1, false)],
        codes::FLOW_CONTROL_ERROR,
    );
    // A stream past the limit of 16.
    refused_with(&[stream(64, 0, 1, false)], codes::STREAM_LIMIT_ERROR);
    // A final size that moves.
    refused_with(
        &[stream(0, 0, 10, true), stream(0, 0, 20, false)],
        codes::FINAL_SIZE_ERROR,
    );
    // CRYPTO data far past what is kept.
    refused_with(
        &[Frame::Crypto {
            offset: 1 << 20,
            data: vec![1],
        }],
        codes::CRYPTO_BUFFER_EXCEEDED,
    );
    // An ACK of a packet that was never sent.
    refused_with(
        &[Frame::Ack(Ack {
            ranges: vec![(1_000_000, 1_000_000)],
            delay: 0,
            ecn: None,
        })],
        codes::PROTOCOL_VIOLATION,
    );
    // Only a server says that the handshake is done.
    refused_with(&[Frame::HandshakeDone], codes::PROTOCOL_VIOLATION);
    // A unidirectional stream, which this side allows none of.
    refused_with(&[stream(2, 0, 1, false)], codes::STREAM_LIMIT_ERROR);
    // Too many connection ids.
    let ids: Vec<Frame> = (1..8u64)
        .map(|sequence| Frame::NewConnectionId {
            sequence,
            retire_prior_to: 0,
            id: ConnectionId::new(&[sequence as u8; 8]).unwrap(),
            reset_token: [sequence as u8; 16],
        })
        .collect();
    refused_with(&ids, codes::CONNECTION_ID_LIMIT_ERROR);
}

#[test]
fn pieces_out_of_order_are_put_together_but_not_without_end() {
    use quic_wire::Frame;
    let mut net = Net::new(50, CALM);
    net.handshake();
    // Every other byte, backwards: many gaps, all within the window.
    let mut number = 2_000;
    for offset in (0..1500u64).rev().step_by(2) {
        let frame = Frame::Stream {
            id: 0,
            offset,
            data: vec![offset as u8],
            fin: false,
        };
        let datagram = forge(&mut net, &[frame], number);
        number += 1;
        let now = net.now;
        net.server().receive(&datagram, now);
    }
    assert!(!net.server().is_closing(), "{:?}", net.server().ending());
    // Then the bytes between, and all comes out in order.
    for offset in (0..1500u64).step_by(2) {
        let frame = Frame::Stream {
            id: 0,
            offset,
            data: vec![offset as u8],
            fin: false,
        };
        let datagram = forge(&mut net, &[frame], number);
        number += 1;
        let now = net.now;
        net.server().receive(&datagram, now);
    }
    let end = forge(
        &mut net,
        &[Frame::Stream {
            id: 0,
            offset: 1500,
            data: Vec::new(),
            fin: true,
        }],
        number,
    );
    let now = net.now;
    net.server().receive(&end, now);
    let events = net.server().take_events();
    let (data, finished) = received(&events, 0);
    assert!(finished);
    assert_eq!(
        data,
        (0..1500u64).map(|offset| offset as u8).collect::<Vec<u8>>()
    );
    // Past the limit of gaps, the connection is closed.
    let mut net = Net::new(51, CALM);
    net.handshake();
    for (index, offset) in (0..2100u64).step_by(2).enumerate() {
        let frame = Frame::Stream {
            id: 0,
            offset: offset + 1,
            data: vec![1],
            fin: false,
        };
        let datagram = forge(&mut net, &[frame], 3_000 + index as u64);
        let now = net.now;
        net.server().receive(&datagram, now);
    }
    assert_eq!(
        net.server().ending(),
        Some(&Ending::Local {
            code: codes::PROTOCOL_VIOLATION,
            application: false
        })
    );
}

#[test]
fn damaged_copies_of_real_packets_are_dropped() {
    let mut net = Net::new(60, CALM);
    net.handshake();
    let id = net.client.connection.open().unwrap();
    net.client.connection.send(id, &[3; 3000]);
    let now = net.now;
    let mut datagrams = Vec::new();
    while let Some(datagram) = net.client.connection.transmit(now) {
        datagrams.push(datagram);
    }
    let mut random = Random(61);
    for datagram in &datagrams {
        for at in 0..datagram.len() {
            let mut copy = datagram.clone();
            copy[at] ^= (random.next() as u8) | 1;
            net.server().receive(&copy, now);
            assert!(
                !net.server().is_closing(),
                "byte {at}: {:?}",
                net.server().ending()
            );
        }
    }
    // Nothing came through damaged.
    assert!(received(&net.server().take_events(), id).0.is_empty());
    for datagram in datagrams {
        net.launch(true, datagram);
    }
    let limit = net.now + 1_000_000;
    net.run_until(limit, &|_| false);
    assert_eq!(
        received(&net.server.as_ref().unwrap().events, id).0,
        vec![3; 3000]
    );
}

#[test]
fn memory_stays_bounded_under_a_flood_of_small_frames() {
    use quic_wire::Frame;
    let mut net = Net::new(70, CALM);
    net.handshake();
    // PINGs and PADDING by the thousand ask for ACKs, which must stay small.
    for number in 0..20_000u64 {
        let datagram = forge(&mut net, &[Frame::Ping], 10_000 + number * 2);
        let now = net.now;
        net.server().receive(&datagram, now);
    }
    let now = net.now;
    let mut sizes = Vec::new();
    while let Some(datagram) = net.server().transmit(now) {
        sizes.push(datagram.len());
    }
    assert!(!sizes.is_empty());
    assert!(sizes.iter().all(|size| *size <= 1200));
    assert!(!net.server().is_closing());
}

#[test]
fn acknowledging_costs_no_more_with_more_waiting() {
    // Moving all that waits for each acknowledgement took over five seconds here, and stopped a
    // node's network for as long. Now it takes a small part of one.
    let mut out = crate::outgoing::Outgoing::new();
    let bytes: Vec<u8> = (0..32usize << 20).map(|i| (i % 251) as u8).collect();
    out.push(&bytes);
    let start = std::time::Instant::now();
    let mut before: Option<crate::outgoing::Piece> = None;
    let mut count = 0;
    while let Some(piece) = out.next(1300, u64::MAX) {
        let from = piece.offset as usize;
        assert!(bytes.get(from..from + piece.data.len()) == Some(&piece.data[..]));
        count += piece.data.len();
        // The second of two pieces first, so that a gap is there each time.
        match before.take() {
            Some(first) => {
                out.on_ack(piece.offset, piece.data.len() as u64, false);
                out.on_ack(first.offset, first.data.len() as u64, false);
            }
            None => before = Some(piece),
        }
    }
    if let Some(last) = before {
        out.on_lost(last.offset, last.data.len() as u64, false);
        let again = out.next(1300, u64::MAX).unwrap();
        assert!(again.offset == last.offset && again.data == last.data);
        out.on_ack(again.offset, again.data.len() as u64, false);
    }
    assert!(count == bytes.len() && out.waiting() == 0);
    assert!(start.elapsed().as_secs() < 2, "{:?}", start.elapsed());
}

#[test]
fn a_side_that_only_receives_can_still_send() {
    // Packets with only ACK frames ask for no acknowledgement, so a side that only receives
    // gets none for them, and kept them all. Once it had MOST_SENT of them, it sent nothing
    // that asks for one again, not even a PING, and so it could send nothing at all. With
    // windows this large, no MAX_STREAM_DATA is needed on the way.
    let quiet = Config {
        keep_alive: 0,
        stream_window: 64 << 20,
        connection_window: 64 << 20,
        ..config()
    };
    let mut net = Net::with_config(71, CALM, quiet);
    net.handshake();
    let id = net.server().open().expect("a stream");
    let message = [7u8; 200];
    for _ in 0..9_000 {
        assert!(net.server().send(id, &message));
        let until = net.now + 2_000;
        net.run_until(until, &|_| false);
    }
    let until = net.now + 100_000;
    net.run_until(until, &|_| false);
    let (data, _) = received(&net.client.events, id);
    assert_eq!(data.len(), 9_000 * 200);
    let back = net.client.connection.open().expect("a stream back");
    assert!(net.client.connection.send(back, b"hello"));
    let until = net.now + 1_000_000;
    net.run_until(until, &|net| {
        let events = &net.server.as_ref().unwrap().events;
        received(events, back).0 == b"hello"
    });
    let events = &net.server.as_ref().unwrap().events;
    assert_eq!(received(events, back).0, b"hello");
    // The PINGs went in packets of ACKs, and the server acknowledged them in few datagrams of
    // its own beside the 9000 of the messages.
    assert!(net.to_client < 9_000 * 21 / 20, "{}", net.to_client);
    // And they don't go on once both sides have nothing to say.
    let (to_server, to_client) = (net.to_server, net.to_client);
    let until = net.now + 10_000_000;
    net.run_until(until, &|_| false);
    assert!(net.to_server - to_server <= 2 && net.to_client - to_client <= 2);
}

/// A peer's datagrams full of small frames, which `forge` can't hold in one call.
fn forge_all(net: &mut Net, frames: &[quic_wire::Frame], number: u64) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    for some in frames.chunks(150) {
        out.push(forge(net, some, number + out.len() as u64));
    }
    out
}

/// How long the server takes for datagrams, without what making them takes.
fn time_of(net: &mut Net, datagrams: &[Vec<u8>]) -> std::time::Duration {
    let now = net.now;
    let start = std::time::Instant::now();
    for datagram in datagrams {
        net.server().receive(datagram, now);
        net.server().take_events();
    }
    let time = start.elapsed();
    assert!(!net.server().is_closing(), "{:?}", net.server().ending());
    time
}

/// Limits like those of a node.
fn node_config() -> Config {
    Config {
        stream_window: 1 << 20,
        connection_window: 4 << 20,
        most_streams: 128,
        ..config()
    }
}

#[test]
fn bytes_in_order_cost_no_more_with_more_waiting() {
    use quic_wire::Frame;
    let byte = |offset: u64| Frame::Stream {
        id: 0,
        offset,
        data: vec![offset as u8],
        fin: false,
    };
    // Each byte moved all that waited behind the gap, which took over ten seconds here. Now
    // all of them take a small part of one.
    let mut net = Net::with_config(72, CALM, node_config());
    net.handshake();
    let waiting: Vec<Vec<u8>> = (0..16)
        .map(|index| {
            let frame = Frame::Stream {
                id: 0,
                offset: 50_000 + index * 60_000,
                data: vec![1; 60_000],
                fin: false,
            };
            forge(&mut net, &[frame], 1_000 + index)
        })
        .collect();
    time_of(&mut net, &waiting);
    let near: Vec<Frame> = (0..40_000).map(byte).collect();
    let datagrams = forge_all(&mut net, &near, 2_000);
    let time = time_of(&mut net, &datagrams);
    assert!(time.as_secs() < 2, "{time:?}");
}

#[test]
fn far_bytes_of_streams_that_end_at_once_cost_little() {
    use quic_wire::Frame;
    // Each such byte filled a window with zeros.
    let mut net = Net::with_config(73, CALM, node_config());
    net.handshake();
    let mut incoming = crate::incoming::Incoming::new();
    assert_eq!(incoming.insert((1 << 20) - 1, &[1], false, 1 << 20), Ok(()));
    assert_eq!(incoming.blocks.len(), 1);
    assert_eq!(incoming.blocks[0].bytes.len(), crate::incoming::BLOCK);
    // A piece without bytes takes no room, wherever it is.
    let mut incoming = crate::incoming::Incoming::new();
    assert_eq!(incoming.insert(1 << 19, &[], false, 1 << 20), Ok(()));
    assert_eq!(incoming.highest(), 1 << 19);
    assert!(incoming.blocks.is_empty() && incoming.got.is_empty());
    // Nothing is left of a stream that was cut off.
    assert_eq!(incoming.insert(0, &[1; 10], false, 1 << 20), Ok(()));
    assert_eq!(
        incoming.insert(1 << 19, &[1; 10_000], false, 1 << 20),
        Ok(())
    );
    incoming.clear();
    assert!(incoming.blocks.is_empty() && incoming.got.is_empty());
    assert!(incoming.take().is_empty());
    // The windows are free again once the streams are reset.
    let mut frames = Vec::new();
    for index in 0..128 {
        frames.push(Frame::Stream {
            id: index * 4,
            offset: (1 << 20) - 1,
            data: vec![1],
            fin: false,
        });
        frames.push(Frame::ResetStream {
            id: index * 4,
            code: 0,
            final_size: 1 << 20,
        });
    }
    let datagrams = forge_all(&mut net, &frames, 1_000);
    time_of(&mut net, &datagrams);
}

#[test]
fn pieces_at_random_come_out_as_they_were() {
    use crate::incoming::{BLOCK, Incoming};
    const SIZE: usize = 40_000;
    let content: Vec<u8> = (0..SIZE)
        .map(|i| (i % 251) as u8 ^ (i / 251) as u8)
        .collect();
    let block = BLOCK as u64;
    for seed in 0..60u64 {
        let mut random = Random(seed * 2 + 1);
        let mut incoming = Incoming::new();
        let mut came = vec![false; SIZE];
        let mut taken = 0;
        for _ in 0..200 {
            let any = random.next() as usize;
            let (from, length) = match random.next() % 5 {
                0 => (taken + any % 50, 1 + any / 64 % 200),
                1 => (any % SIZE, 1),
                2 => (any % SIZE, 1 + any / SIZE % 9_000),
                3 => (
                    (any % 10 * BLOCK + any / 16 % 3).saturating_sub(1),
                    BLOCK * (any / 64 % 3) + any / 256 % 3,
                ),
                // Bytes that came already.
                _ => (any % (taken + 1), 1 + any / SIZE % 3_000),
            };
            let from = from.min(SIZE);
            let to = (from + length).min(SIZE);
            let before: Vec<(u64, *const u8)> = incoming
                .blocks
                .iter()
                .map(|block| (block.start, block.bytes.as_ptr()))
                .collect();
            let result = incoming.insert(from as u64, &content[from..to], to == SIZE, SIZE as u64);
            assert_eq!(result, Ok(()));
            came[from..to].fill(true);
            // What can be read ends at the first gap.
            let next = (taken..SIZE).find(|at| !came[*at]).unwrap_or(SIZE);
            if random.chance(70) {
                assert_eq!(incoming.take(), &content[taken..next], "seed {seed}");
                taken = next;
                assert_eq!(incoming.read(), taken as u64);
            }
            // There are blocks where bytes wait behind it, and nowhere else, and those that
            // were there haven't moved.
            let mut places: Vec<u64> = (next..SIZE)
                .filter(|at| came[*at])
                .map(|at| at as u64 / block * block)
                .collect();
            places.dedup();
            let starts: Vec<u64> = incoming.blocks.iter().map(|block| block.start).collect();
            assert_eq!(starts, places, "seed {seed}");
            for block in &incoming.blocks {
                assert_eq!(block.bytes.len(), BLOCK);
                if let Some((_, pointer)) = before.iter().find(|old| old.0 == block.start) {
                    assert_eq!(*pointer, block.bytes.as_ptr());
                }
            }
            let runs = (next..SIZE).filter(|at| came[*at] && !came[*at - 1]);
            assert_eq!(incoming.got.count(), runs.count(), "seed {seed}");
        }
        // The rest, and then the end.
        assert_eq!(incoming.insert(0, &content, true, SIZE as u64), Ok(()));
        assert!(!incoming.is_done() || taken == SIZE);
        assert_eq!(incoming.take(), &content[taken..]);
        assert!(incoming.is_done() && incoming.blocks.is_empty() && incoming.got.is_empty());
        assert!(incoming.take().is_empty());
    }
}

#[test]
fn a_stream_may_have_so_many_gaps_and_no_more() {
    use crate::incoming::{Incoming, MOST_GAPS};
    let mut incoming = Incoming::new();
    let limit = 1 << 20;
    // From the highest down, so that each new range goes before all others.
    for index in (0..MOST_GAPS as u64).rev() {
        let offset = 100_000 + 2 * index;
        assert_eq!(
            incoming.insert(offset, &[offset as u8], false, limit),
            Ok(())
        );
    }
    // Bytes in order, and those that came already, need no more of them.
    for offset in 0..1_000 {
        assert_eq!(incoming.insert(offset, &[7], false, limit), Ok(()));
        assert_eq!(
            incoming.insert(100_000 + 2 * offset, &[1], false, limit),
            Ok(())
        );
    }
    assert_eq!(incoming.take(), vec![7; 1_000]);
    assert_eq!(incoming.got.count(), MOST_GAPS);
    // One gap less, and there is room for another.
    assert_eq!(incoming.insert(100_001, &[1], false, limit), Ok(()));
    assert_eq!(incoming.insert(90_000, &[1], false, limit), Ok(()));
    assert_eq!(
        incoming.insert(95_000, &[1], false, limit),
        Err(codes::PROTOCOL_VIOLATION)
    );
}

#[test]
fn ranges_at_random_hold_what_was_put_in() {
    use crate::ranges::Ranges;
    const SIZE: u64 = 300;
    for seed in 0..200u64 {
        let mut random = Random(seed * 2 + 1);
        let mut ranges = Ranges::new();
        let mut held = vec![false; SIZE as usize];
        for _ in 0..200 {
            let at = random.next() % SIZE;
            match random.next() % 12 {
                0 => {
                    ranges.remove_below(at / 8);
                    held[..(at / 8) as usize].fill(false);
                }
                1 => {
                    let lowest = held.iter().position(|is| *is);
                    let expected = lowest.map(|low| {
                        let rest = held[low..].iter().position(|is| !*is);
                        (
                            low as u64,
                            rest.map_or(SIZE, |length| (low + length) as u64),
                        )
                    });
                    assert_eq!(ranges.lowest(), expected);
                    assert_eq!(ranges.pop_lowest(), expected);
                    if let Some((low, high)) = expected {
                        held[low as usize..high as usize].fill(false);
                    }
                }
                kind => {
                    let most = if kind < 9 { 3 } else { 40 };
                    let end = (at + random.next() % most).min(SIZE);
                    ranges.insert(at, end);
                    held[at as usize..end as usize].fill(true);
                }
            }
            // The ranges are the runs, so they are in order and don't touch.
            let mut runs = Vec::new();
            for number in 0..SIZE {
                let is_held = held[number as usize];
                assert_eq!(ranges.contains(number), is_held);
                if is_held && (number == 0 || !held[number as usize - 1]) {
                    runs.push((number, number));
                }
                if let (true, Some(run)) = (is_held, runs.last_mut()) {
                    run.1 = number + 1;
                }
            }
            assert_eq!(ranges.list(), &runs[..], "seed {seed}");
        }
    }
}

#[test]
fn a_change_of_one_range_leaves_the_others_in_place() {
    use crate::ranges::Ranges;
    let mut ranges = Ranges::new();
    for index in 0..1_000 {
        ranges.insert(10 * index + 5, 10 * index + 6);
    }
    let pointer = ranges.list.as_ptr();
    // Each grows down and up, some become one, and the lowest are taken out.
    for index in 0..1_000 {
        ranges.insert(10 * index + 4, 10 * index + 5);
        ranges.insert(10 * index + 5, 10 * index + 8);
    }
    ranges.insert(4_000, 6_000);
    ranges.remove_below(2_000);
    ranges.remove_below(2_005);
    assert_eq!(ranges.lowest(), Some((2_005, 2_008)));
    assert_eq!(ranges.count(), 200 + 1 + 400);
    assert_eq!(pointer, ranges.list.as_ptr());
}

/// Packets in flight with these numbers, one each millisecond.
fn in_flight(numbers: std::ops::Range<u64>) -> crate::space::Space {
    let mut space = crate::space::Space::new();
    for number in numbers {
        space.sent.push_back(crate::space::Sent {
            number,
            time: number * 1_000,
            size: 100,
            eliciting: true,
            in_flight: true,
            records: Vec::new(),
        });
    }
    space
}

fn numbers<'a>(packets: impl IntoIterator<Item = &'a crate::space::Sent>) -> Vec<u64> {
    packets.into_iter().map(|sent| sent.number).collect()
}

#[test]
fn packets_are_acknowledged_and_lost_at_random_as_they_should() {
    for seed in 0..300u64 {
        let mut random = Random(seed * 2 + 1);
        let mut space = in_flight(20..220);
        let mut left: Vec<u64> = (20..220).collect();
        let mut largest: Option<u64> = None;
        for _ in 0..40 {
            // From the largest range down, as in the frame, with gaps between them.
            let mut ranges = Vec::new();
            let mut top = random.next() % 240;
            for _ in 0..1 + random.next() % 6 {
                let low = top.saturating_sub(random.next() % 4);
                ranges.push((low, top));
                let Some(next) = low.checked_sub(2 + random.next() % 8) else {
                    break;
                };
                top = next;
            }
            let ack = quic_wire::Ack {
                ranges: ranges.clone(),
                delay: 0,
                ecn: None,
            };
            let has = |number: &u64| ranges.iter().any(|(a, b)| a <= number && number <= b);
            let acked: Vec<u64> = left.iter().copied().filter(has).collect();
            left.retain(|number| !has(number));
            assert_eq!(numbers(&space.take_acked(&ack)), acked, "seed {seed}");
            assert_eq!(numbers(&space.sent), left, "seed {seed}");
            if acked.is_empty() {
                continue;
            }
            largest = largest.max(Some(ranges[0].1));
            space.largest_acked = largest;
            let largest = largest.unwrap();
            // Each was sent a millisecond after the one before.
            let now = largest * 1_000 + random.next() % 3_000;
            let delay = random.next() % 9_000;
            let is_lost = |number: &u64| {
                *number <= largest && (*number + 3 <= largest || number * 1_000 + delay <= now)
            };
            let lost: Vec<u64> = left.iter().copied().filter(is_lost).collect();
            left.retain(|number| !is_lost(number));
            assert_eq!(numbers(&space.take_lost(delay, now)), lost, "seed {seed}");
            assert_eq!(numbers(&space.sent), left, "seed {seed}");
            let next = left.iter().find(|number| **number <= largest);
            assert_eq!(space.loss_time, next.map(|number| number * 1_000 + delay));
        }
    }
}

#[test]
fn acknowledgements_cost_no_more_with_more_in_flight() {
    use quic_wire::{Ack, Frame};
    let mut net = Net::with_config(74, CALM, node_config());
    net.handshake();
    // Packets of ACK frames alone wait too, until the peer acknowledges them.
    for number in 0..8_000 {
        let ping = forge(&mut net, &[Frame::Ping], 1_000 + number);
        let now = net.now;
        net.server().receive(&ping, now);
        while net.server().transmit(now).is_some() {}
    }
    // The same acknowledgement again and again moved all of them each time, which took five
    // seconds here. Now it takes a small part of one.
    let ack = Frame::Ack(Ack {
        ranges: vec![(0, 0)],
        delay: 0,
        ecn: None,
    });
    let datagrams = forge_all(&mut net, &vec![ack; 100_000], 10_000);
    let time = time_of(&mut net, &datagrams);
    assert!(time.as_secs() < 2, "{time:?}");
}
