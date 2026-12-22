// QUIC version 1 (RFC 9000 and 9002): connections of clients and servers, with streams,
// flow control, acknowledgements, loss detection and congestion control, and what a
// socket with many connections needs. TLS comes from the caller.

mod connection;
mod endpoint;
mod incoming;
mod outgoing;
mod ranges;
mod recovery;
mod space;
mod stream;

pub use connection::{
    Accepted, Config, Connection, Ending, Event, Fault, MIN_DATAGRAM, MOST_CRYPTO,
};
pub use endpoint::{CID_LENGTH, Endpoint, MOST_ROUTES, Route};
pub use quic_crypto::Suite;
pub use quic_wire::{ConnectionId, codes};
pub use space::Level;

#[cfg(test)]
mod tests;
