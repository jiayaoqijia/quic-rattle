// A packet number space (RFC 9000, section 12.3): the packets of one encryption level, with
// their own numbers, acknowledgements and CRYPTO data.

use crate::incoming::Incoming;
use crate::outgoing::Outgoing;
use crate::ranges::Ranges;
use quic_crypto::Keys;
use quic_wire::{Ack, MOST_ACK_RANGES};

/// The most packets of one space that wait for an acknowledgement. No more are sent until
/// some are acknowledged or lost.
pub const MOST_SENT: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Level {
    Initial,
    Handshake,
    Application,
}

/// What a packet carried, to act on when it is acknowledged or lost.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Record {
    Crypto {
        offset: u64,
        length: u64,
    },
    Stream {
        id: u64,
        offset: u64,
        length: u64,
        fin: bool,
    },
    /// An ACK frame whose lowest number was this.
    Ack(u64),
    Reset(u64),
    Stop(u64),
    MaxData,
    MaxStreamData(u64),
    MaxStreams,
    HandshakeDone,
    Retire(u64),
}

/// A packet that was sent and is neither acknowledged nor lost yet.
pub struct Sent {
    pub number: u64,
    pub time: u64,
    pub size: u64,
    pub eliciting: bool,
    /// Whether it counts for congestion control: if it asks for an acknowledgement, or
    /// has padding.
    pub in_flight: bool,
    pub records: Vec<Record>,
}

pub struct Space {
    pub read: Option<Keys>,
    pub write: Option<Keys>,
    pub next_number: u64,
    pub largest_acked: Option<u64>,
    pub sent: Vec<Sent>,
    pub loss_time: Option<u64>,
    /// When the last packet that asks for an acknowledgement was sent.
    pub last_eliciting: Option<u64>,
    /// The packet numbers that came. Numbers below `floor` count as having come.
    pub received: Ranges,
    pub floor: u64,
    /// The largest number that came, and when.
    pub largest_received: Option<(u64, u64)>,
    /// Whether an ACK frame is due, how many packets that ask for one came since the last,
    /// and by when it has to be sent.
    pub ack_wanted: bool,
    pub eliciting_since_ack: u64,
    pub ack_deadline: Option<u64>,
    pub crypto_in: Incoming,
    pub crypto_out: Outgoing,
    /// How many probes a probe timeout asks for.
    pub probes: u64,
    /// Whether its keys were thrown away for good.
    pub discarded: bool,
}

impl Space {
    pub fn new() -> Space {
        Space {
            read: None,
            write: None,
            next_number: 0,
            largest_acked: None,
            sent: Vec::new(),
            loss_time: None,
            last_eliciting: None,
            received: Ranges::new(),
            floor: 0,
            largest_received: None,
            ack_wanted: false,
            eliciting_since_ack: 0,
            ack_deadline: None,
            crypto_in: Incoming::new(),
            crypto_out: Outgoing::new(),
            probes: 0,
            discarded: false,
        }
    }

    /// Whether a packet with this number came already.
    pub fn is_duplicate(&self, number: u64) -> bool {
        number < self.floor || self.received.contains(number)
    }

    /// Notes that a packet came.
    pub fn on_received(&mut self, number: u64, now: u64) {
        self.received.insert(number, number.saturating_add(1));
        // The oldest numbers are forgotten first, and then count as duplicates.
        if self.received.count() > MOST_ACK_RANGES {
            if let Some((_, high)) = self.received.pop_lowest() {
                self.floor = self.floor.max(high);
            }
        }
        let newer = match self.largest_received {
            Some((largest, _)) => number > largest,
            None => true,
        };
        if newer {
            self.largest_received = Some((number, now));
        }
    }

    /// The ACK frame for what came, with a delay in units of 2^`exponent` microseconds.
    pub fn ack(&self, now: u64, exponent: u64) -> Option<Ack> {
        let (_, at) = self.largest_received?;
        let mut ranges = Vec::new();
        for &(low, high) in self.received.list().iter().rev() {
            if ranges.len() >= MOST_ACK_RANGES {
                break;
            }
            ranges.push((low, high.saturating_sub(1)));
        }
        if ranges.is_empty() {
            return None;
        }
        let shift = exponent.min(20) as u32;
        let delay = now.saturating_sub(at) >> shift;
        Some(Ack {
            ranges,
            delay,
            ecn: None,
        })
    }

    /// The bytes of packets in flight that ask for an acknowledgement.
    pub fn has_eliciting_in_flight(&self) -> bool {
        for sent in &self.sent {
            if sent.eliciting {
                return true;
            }
        }
        false
    }

    /// Throws its keys away, and gives how many bytes were in flight.
    pub fn discard(&mut self) -> u64 {
        let mut bytes = 0u64;
        for sent in &self.sent {
            if sent.in_flight {
                bytes = bytes.saturating_add(sent.size);
            }
        }
        self.read = None;
        self.write = None;
        self.sent = Vec::new();
        self.loss_time = None;
        self.last_eliciting = None;
        self.ack_wanted = false;
        self.ack_deadline = None;
        self.probes = 0;
        self.discarded = true;
        self.crypto_in = Incoming::new();
        self.crypto_out = Outgoing::new();
        bytes
    }
}
