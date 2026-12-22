// Connection ids (RFC 9000, section 5.1): up to 20 bytes that name a connection, so that
// its packets find it whatever address they come from.

/// The longest connection id of QUIC version 1.
pub const MAX_CID: usize = 20;

/// A connection id. It is kept in place, so that it can be copied freely.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct ConnectionId {
    bytes: [u8; MAX_CID],
    length: u8,
}

impl ConnectionId {
    /// The empty connection id.
    pub const EMPTY: ConnectionId = ConnectionId {
        bytes: [0; MAX_CID],
        length: 0,
    };

    /// Gives nothing if `bytes` is longer than 20 bytes.
    pub fn new(bytes: &[u8]) -> Option<ConnectionId> {
        if bytes.len() > MAX_CID {
            return None;
        }
        let mut id = ConnectionId::EMPTY;
        for (place, byte) in id.bytes.iter_mut().zip(bytes) {
            *place = *byte;
        }
        id.length = bytes.len() as u8;
        Some(id)
    }

    pub fn as_slice(&self) -> &[u8] {
        let length = self.length as usize;
        self.bytes.get(..length).unwrap_or(&[])
    }

    pub fn len(&self) -> usize {
        self.as_slice().len()
    }

    pub fn is_empty(&self) -> bool {
        self.length == 0
    }
}
