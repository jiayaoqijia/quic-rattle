// A bidirectional stream (RFC 9000, sections 2 and 3), with its flow control.

use crate::incoming::Incoming;
use crate::outgoing::Outgoing;

pub struct Stream {
    pub id: u64,
    pub send: Outgoing,
    pub recv: Incoming,
    /// How far the other side may send, as this side told it, and how far it may itself.
    pub recv_max: u64,
    pub send_max: u64,
    /// How many bytes the user has used up.
    pub consumed: u64,
    /// A RESET_STREAM to send with this code, whether one was sent, and whether it was
    /// acknowledged.
    pub reset_code: Option<u64>,
    pub reset_wanted: bool,
    pub reset_acked: bool,
    /// A STOP_SENDING to send with this code.
    pub stop_code: Option<u64>,
    pub stop_wanted: bool,
    /// Whether a MAX_STREAM_DATA is due.
    pub max_wanted: bool,
    /// Whether the other side has reset its half, and whether the user was told of the end.
    pub reset_received: bool,
    pub told_end: bool,
}

impl Stream {
    pub fn new(id: u64, recv_max: u64, send_max: u64) -> Stream {
        Stream {
            id,
            send: Outgoing::new(),
            recv: Incoming::new(),
            recv_max,
            send_max,
            consumed: 0,
            reset_code: None,
            reset_wanted: false,
            reset_acked: false,
            stop_code: None,
            stop_wanted: false,
            max_wanted: false,
            reset_received: false,
            told_end: false,
        }
    }

    /// Whether this side may still send on it.
    pub fn is_writable(&self) -> bool {
        self.reset_code.is_none() && !self.send.is_finished()
    }

    /// Whether both halves are over, so that it can be forgotten.
    pub fn is_over(&self) -> bool {
        let sent = self.send.is_done() || self.reset_acked;
        let received = self.told_end && (self.reset_received || self.recv.is_done());
        sent && received
    }

    /// Whether there are frames of this stream to send, other than its data.
    pub fn has_control(&self) -> bool {
        self.reset_wanted || self.stop_wanted || self.max_wanted
    }
}
