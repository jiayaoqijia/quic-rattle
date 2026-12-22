# Third-party sources

The code and documents here are under the GNU General Public License, version 3 (see
[LICENSE](LICENSE)). This page lists what else went into them.

## Code

All crates here (`quic_wire`, `quic_crypto`, `quic`, `p2p_quic`) are written anew. They
learn from RFCs 9000, 9001 and 9002, from libp2p's specs of
[QUIC](https://github.com/libp2p/specs/tree/master/quic) and
[TLS](https://github.com/libp2p/specs/blob/master/tls/tls.md), and from the shape of
quinn-proto, quic-go, picoquic and s2n-quic: how they split the wire format, the
connection and the endpoint, and how they keep a connection's memory in bounds. The span of
time in which libp2p's certificates are good, 1975 to 4096, is the one that rust-libp2p
gives them. No code was taken from any of them.

## Libraries

| Library | Used for | License |
|---|---|---|
| [tls-rattle](https://github.com/jiayaoqijia/tls-rattle) | TLS 1.3 for QUIC (`tls`), certificates (`tls_x509`), and AES-128-GCM, AES-256-GCM, ChaCha20-Poly1305, HMAC and HKDF (`tls_aes_core`, `tls_aes_gcm`, `tls_chacha`, `tls_chacha20_poly1305`, `tls_hmac`, `tls_hkdf`), which come from openssl-rattle and libp2p-rattle as its THIRD_PARTY.md says | GPL-3.0-only |
| [libp2p-rattle](https://github.com/jiayaoqijia/libp2p-rattle) | multistream-select (`multistream`), keys and peer ids (`p2p_address`), and the events of a connection (`p2p_connection`), so that a node handles both transports alike | GPL-3.0-only |
| [Rattle](https://github.com/anthropics/rattle), with its standard library | The language, and what ends up in the programs that are built | Apache-2.0 |

The probe in `crates/p2p_quic/examples` uses libp2p-rattle's `identify` too.

## Test vectors

| Where | From | License |
|---|---|---|
| `crates/quic_wire/src/tests.rs`: variable-length integers, packet numbers | RFC 9000, appendices A.1 to A.3 | The [IETF Trust's terms](https://trustee.ietf.org/license-info/) |
| `crates/quic_crypto/src/tests.rs`, and the headers and payloads in `crates/quic_wire/src/tests.rs`: Initial keys, the client's and server's Initial packets, Retry, and a short header with ChaCha20-Poly1305 | RFC 9001, appendices A.1 to A.5 | The IETF Trust's terms |
