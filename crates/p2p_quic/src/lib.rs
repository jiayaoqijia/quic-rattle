// libp2p over QUIC (the libp2p specs, quic/README.md and tls/tls.md): libp2p's
// certificates in QUIC's TLS handshake, and multistream-select on each stream, with the
// events of `p2p_connection`, so that what runs over TCP runs over QUIC the same way.

mod certificate;
mod connection;

pub use certificate::{
    ALPN, EXTENSION, NOT_AFTER, NOT_BEFORE, PREFIX, Refusal, check, identity, key_info,
};
pub use connection::{Connection, Error};

#[cfg(test)]
mod tests;
