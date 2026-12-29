# quic-rattle

QUIC version 1 ([RFC 9000](https://www.rfc-editor.org/rfc/rfc9000),
[9001](https://www.rfc-editor.org/rfc/rfc9001) and
[9002](https://www.rfc-editor.org/rfc/rfc9002)), and
[libp2p over it](https://github.com/libp2p/specs/tree/master/quic), as an Ethereum consensus
client needs them, written in [Rattle](https://github.com/anthropics/rattle). No input from the
network can make them panic or cause undefined behavior, and every function ends: that is
proved, not only tested. That they follow the protocols is tested, also with real clients.
[SOUNDNESS.md](SOUNDNESS.md) says where the line is.

It is new, nobody has audited it, and it is not ready for a node with something to lose.

| Crate | What it does |
|---|---|
| [`p2p_quic`](crates/p2p_quic) | A libp2p connection over QUIC: the certificate with the node's key, the check of the other's peer id, and multistream-select on each stream. Start here. |
| [`quic`](crates/quic) | A connection with its handshake, recovery, congestion control, flow control and streams, and an endpoint that sends each datagram to its connection |
| [`quic_crypto`](crates/quic_crypto) | Initial keys, the protection of headers and packets, and Retry |
| [`quic_wire`](crates/quic_wire) | Variable-length integers, headers, frames and transport parameters |

TLS 1.3 comes from [tls-rattle](https://github.com/jiayaoqijia/tls-rattle), and multistream-select,
keys and peer ids from [libp2p-rattle](https://github.com/jiayaoqijia/libp2p-rattle), which have
the same kind of proofs. [THIRD_PARTY.md](THIRD_PARTY.md) says what else went in.

What it does: QUIC version 1, as client and server, with bidirectional streams, Retry,
version negotiation, key updates, stateless resets, ACKs with ranges, loss detection, NewReno,
PING to keep a connection open and to have ACKs acknowledged when only they are sent, and an
idle timeout. What it doesn't: 0-RTT, unidirectional streams, migration to another address, ECN
and datagrams (RFC 9221).

## How to use it

None of the crates opens a socket, reads a clock or makes a random number. You give them the
datagrams that came, the time in microseconds and the randomness. They give you datagrams to
send, and events. So the same code works with threads, an event loop or a test.

```rust
let identity = p2p_quic::identity(&key, &secret, &nonces, &more_nonces).ok_or("no certificate")?;
let mut connection = Connection::dial(&identity, Some(peer), &entropy, protocols, config,
    local_cid, remote_cid, now).ok_or("no connection")?;
loop {
    while let Some(datagram) = connection.transmit(now) {
        socket.send_to(&datagram, address)?;
    }
    let size = socket.recv(&mut buffer)?;
    for event in connection.receive(&buffer[..size], now)? {
        // `Ready`, `Opened`, `Data`, `Finished` .., as libp2p-rattle's `p2p_connection` has them
    }
    // and `connection.tick(now)` when `connection.deadline()` has come
}
```

`Endpoint::route` takes each datagram on a server's socket, and says to which connection it
belongs, whether it begins a new one, or what to answer at once (a Retry, a version
negotiation or a stateless reset). [eth-cl-rattle](https://github.com/alt-research/eth-cl-rattle)'s
`bin/beacon/src/network` shows it with many connections on one socket, beside TCP.

## Tests

```sh
cargo test --release
```

| | What | Where |
|---|---|---|
| ✅ | The vectors of RFC 9000 (integers, packet numbers) and RFC 9001 (Initial keys, the client's and server's Initials, Retry, ChaCha20-Poly1305) | `quic_wire`, `quic_crypto` |
| ✅ | Handshakes and streams in a simulated network that drops up to 40% of the datagrams, repeats and reorders them, delays them by up to 70 ms and damages some, with 600 seeds and more | `quic` |
| ✅ | Damaged copies of real packets, made-up datagrams, a flood of Initials (answered with Retries), unknown versions, tokens for another address | `quic` |
| ✅ | Memory under floods of small frames and of pieces out of order, flow control, the most streams a peer may open, a peer that breaks the rules | `quic` |
| ✅ | A small frame costs no more with a whole window waiting behind a gap, or with thousands of packets in flight. Pieces, ranges and acknowledgements at random against simple models | `quic` |
| ✅ | Certificates of libp2p, also wrong ones and those of the wrong node, protocols on streams, and a side that stops reading | `p2p_quic` |
| ✅ | Lighthouse, Prysm, Teku, Nimbus, Lodestar and Grandine in a private network: each handshake was done, identify was answered by Prysm, Teku, Nimbus and Lodestar, and Teku answered pings | `crates/p2p_quic/examples/probe.rs` |

Lighthouse and Grandine close a connection at once when the other side speaks no gossipsub, as
the probe doesn't. They talk to eth-cl-rattle's node, which does.

## Proofs

These need Rattle, which runs on x86-64 Linux. With Rattle checked out next to this folder, at
the commit that [MODULE.bazel](MODULE.bazel) names:

```sh
bazel build //...
```

The build fails unless every proof holds. `tools/break_proofs.py` breaks the code in many
places, and shows that the build refuses it.

## License

GPL-3.0-only. See [LICENSE](LICENSE).
