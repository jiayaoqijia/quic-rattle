// Dials a libp2p node over QUIC, asks it who it is with identify and pings it, to check
// that this crate speaks with other implementations. It prints what came, and exits with
// 1 if something failed.
//
//     probe HOST:PORT [PEER_ID]

use identify::{IDENTIFY, Info};
use p2p_address::{PeerId, SecretKey};
use p2p_connection::Event;
use p2p_quic::{Connection, identity};
use quic::{CID_LENGTH, Config, ConnectionId};
use std::io::Read;
use std::net::{ToSocketAddrs, UdpSocket};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const PING: &[u8] = b"/ipfs/ping/1.0.0";

fn random() -> [u8; 32] {
    let mut out = [0u8; 32];
    std::fs::File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut out))
        .expect("randomness");
    out
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|time| time.as_micros() as u64)
        .unwrap_or(0)
}

/// Strips the varint length before a message.
fn unframe(bytes: &[u8]) -> Option<&[u8]> {
    let mut length = 0usize;
    for (place, byte) in bytes.iter().enumerate().take(4) {
        length |= ((byte & 0x7f) as usize) << (7 * place);
        if byte & 0x80 == 0 {
            return bytes.get(place + 1..place + 1 + length);
        }
    }
    None
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let Some(target) = args.get(1) else {
        eprintln!("usage: probe HOST:PORT [PEER_ID]");
        std::process::exit(2);
    };
    let expected = args.get(2).and_then(|text| PeerId::from_text(text));
    let address = target
        .to_socket_addrs()
        .expect("an address")
        .next()
        .expect("an address");
    let socket = UdpSocket::bind(if address.is_ipv4() {
        "0.0.0.0:0"
    } else {
        "[::]:0"
    })
    .expect("a socket");
    socket
        .set_read_timeout(Some(Duration::from_millis(5)))
        .expect("a timeout");

    let key = SecretKey::new(&random(), &random()).expect("a key");
    let tls_identity = identity(&key, &random(), &random(), &random()).expect("a certificate");
    let entropy = tls::Entropy {
        random: random(),
        share: random(),
        signing: random(),
    };
    let config = Config {
        idle_timeout: 10_000_000,
        keep_alive: 5_000_000,
        stream_window: 1024 * 1024,
        connection_window: 4 * 1024 * 1024,
        most_streams: 128,
        datagram_size: 1350,
    };
    println!("this probe is {}", key.public().peer_id().text());
    let started = Instant::now();
    let mut connection = Connection::dial(
        &tls_identity,
        expected,
        &entropy,
        vec![IDENTIFY.to_vec(), PING.to_vec()],
        config,
        ConnectionId::new(&random()[..CID_LENGTH]).expect("an id"),
        ConnectionId::new(&random()[..CID_LENGTH]).expect("an id"),
        now(),
    )
    .expect("a connection");

    let mut identify_stream = None;
    let mut ping_stream = None;
    let mut identify_bytes = Vec::new();
    let ping_payload = random();
    let mut ping_sent = None;
    let mut ping_back = Vec::new();
    let mut identified = false;
    let mut pinged = false;
    let mut buffer = [0u8; 65536];
    while started.elapsed() < Duration::from_secs(20) && !(identified && pinged) {
        while let Some(datagram) = connection.transmit(now()) {
            let _ = socket.send_to(&datagram, address);
        }
        let mut events = Vec::new();
        match socket.recv_from(&mut buffer) {
            Ok((size, from)) if from == address => match connection.receive(&buffer[..size], now())
            {
                Ok(more) => events.extend(more),
                Err(error) => {
                    println!("{} ms: failed: {error:?}", started.elapsed().as_millis());
                    std::process::exit(1);
                }
            },
            _ => {}
        }
        match connection.tick(now()) {
            Ok(more) => events.extend(more),
            Err(error) => {
                println!("{} ms: failed: {error:?}", started.elapsed().as_millis());
                std::process::exit(1);
            }
        }
        for event in events {
            match event {
                Event::Secured(peer) => {
                    println!(
                        "secured after {} ms: {}",
                        started.elapsed().as_millis(),
                        peer.peer_id().text()
                    );
                }
                Event::Ready => {
                    identify_stream = connection.open(vec![IDENTIFY.to_vec()]);
                    ping_stream = connection.open(vec![PING.to_vec()]);
                    if let Some(stream) = ping_stream {
                        connection.send(stream, &ping_payload);
                        ping_sent = Some(Instant::now());
                    }
                }
                Event::Opened {
                    stream,
                    protocol,
                    ours,
                } => {
                    println!(
                        "stream {stream}: {} (ours {ours})",
                        String::from_utf8_lossy(&protocol)
                    );
                }
                Event::Data(stream, data) => {
                    connection.consumed(stream, data.len());
                    if Some(stream) == identify_stream {
                        identify_bytes.extend_from_slice(&data);
                    } else if Some(stream) == ping_stream {
                        ping_back.extend_from_slice(&data);
                        if ping_back.len() >= 32 && !pinged {
                            pinged = ping_back[..32] == ping_payload;
                            let time = ping_sent
                                .map(|sent| sent.elapsed().as_micros())
                                .unwrap_or(0);
                            println!(
                                "ping: {} in {time} µs, rtt {} µs",
                                if pinged { "same bytes" } else { "other bytes" },
                                connection.rtt()
                            );
                            connection.finish(stream);
                        }
                    } else {
                        // Its own identify or ping: answer pings, ignore the rest.
                        connection.send(stream, &data);
                    }
                }
                Event::Finished(stream) if Some(stream) == identify_stream => {
                    match unframe(&identify_bytes).and_then(Info::read) {
                        Some(info) => {
                            identified = true;
                            println!("agent: {}", String::from_utf8_lossy(&info.agent));
                            println!(
                                "protocol version: {}",
                                String::from_utf8_lossy(&info.protocol_version)
                            );
                            println!("protocols: {}", info.protocols.len());
                            for protocol in &info.protocols {
                                println!("  {}", String::from_utf8_lossy(protocol));
                            }
                        }
                        None => {
                            println!("identify: {} bytes that don't read", identify_bytes.len())
                        }
                    }
                }
                Event::Refused(stream) => println!(
                    "{} ms: stream {stream} refused",
                    started.elapsed().as_millis()
                ),
                Event::Reset(stream) => println!(
                    "{} ms: stream {stream} reset",
                    started.elapsed().as_millis()
                ),
                other => {
                    let _ = other;
                }
            }
        }
    }
    connection.go_away(0);
    while let Some(datagram) = connection.transmit(now()) {
        let _ = socket.send_to(&datagram, address);
    }
    if identified && pinged {
        println!("ok");
    } else {
        println!("incomplete: identified {identified}, pinged {pinged}");
        std::process::exit(1);
    }
}
