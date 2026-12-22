// The protection of QUIC's packets (RFC 9001): keys from the secrets of TLS, AEAD for
// the payload, header protection for the packet number, and the tags of Retry packets.

mod keys;
mod mac;

pub use keys::{Keys, Suite, Unprotected, expand_label, initial_keys, retry_tag};
pub use mac::{mac, reset_token, same};

#[cfg(test)]
mod tests;
#[cfg(test)]
mod vectors;
