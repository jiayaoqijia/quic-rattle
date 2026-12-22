// Round-trip times, loss detection and congestion control (RFC 9002), in microseconds.
// Congestion control is NewReno, as in RFC 9002's appendix B.

/// The round-trip time before one is measured, and the least time between two losses.
pub const INITIAL_RTT: u64 = 333_000;
pub const GRANULARITY: u64 = 1_000;
/// How many later packets have to be acknowledged before one counts as lost.
pub const PACKET_THRESHOLD: u64 = 3;

#[derive(Clone, Copy)]
pub struct Rtt {
    pub latest: u64,
    pub smoothed: u64,
    pub variation: u64,
    pub min: u64,
    pub measured: bool,
}

impl Rtt {
    pub fn new() -> Rtt {
        Rtt {
            latest: INITIAL_RTT,
            smoothed: INITIAL_RTT,
            variation: INITIAL_RTT / 2,
            min: 0,
            measured: false,
        }
    }

    /// Takes in a sample. `ack_delay` is what the other side says it waited, already
    /// limited by its `max_ack_delay` once the handshake is confirmed (RFC 9002, 5.3).
    pub fn update(&mut self, sample: u64, ack_delay: u64) {
        self.latest = sample.max(1);
        if !self.measured {
            self.measured = true;
            self.min = self.latest;
            self.smoothed = self.latest;
            self.variation = self.latest / 2;
            return;
        }
        self.min = self.min.min(self.latest);
        let mut adjusted = self.latest;
        if self.latest >= self.min.saturating_add(ack_delay) {
            adjusted = self.latest.saturating_sub(ack_delay);
        }
        let difference = if self.smoothed > adjusted {
            self.smoothed - adjusted
        } else {
            adjusted - self.smoothed
        };
        self.variation = (self.variation.saturating_mul(3).saturating_add(difference)) / 4;
        self.smoothed = (self.smoothed.saturating_mul(7).saturating_add(adjusted)) / 8;
    }

    /// How long to wait before a probe, without the other side's delay and before backoff.
    pub fn probe_time(&self) -> u64 {
        self.smoothed
            .saturating_add(self.variation.saturating_mul(4).max(GRANULARITY))
    }

    /// How old a packet has to be to count as lost (RFC 9002, 6.1.2).
    pub fn loss_delay(&self) -> u64 {
        let longer = self.latest.max(self.smoothed);
        (longer.saturating_mul(9) / 8).max(GRANULARITY)
    }
}

/// NewReno, counting bytes.
pub struct Congestion {
    pub window: u64,
    pub in_flight: u64,
    /// Above this the window grows slowly.
    pub threshold: u64,
    /// Packets sent before this time don't shrink the window again.
    pub recovery_start: Option<u64>,
    /// The size of datagrams.
    pub size: u64,
    /// What acknowledged bytes add up to in congestion avoidance.
    acked: u64,
}

impl Congestion {
    pub fn new(size: u64) -> Congestion {
        let size = size.max(1200);
        Congestion {
            window: size
                .saturating_mul(10)
                .min(14_720.max(size.saturating_mul(2))),
            in_flight: 0,
            threshold: u64::MAX,
            recovery_start: None,
            size,
            acked: 0,
        }
    }

    fn minimum(&self) -> u64 {
        self.size.saturating_mul(2)
    }

    fn in_recovery(&self, sent_at: u64) -> bool {
        match self.recovery_start {
            Some(start) => sent_at <= start,
            None => false,
        }
    }

    /// How many more bytes may be in flight.
    pub fn room(&self) -> u64 {
        self.window.saturating_sub(self.in_flight)
    }

    pub fn on_sent(&mut self, bytes: u64) {
        self.in_flight = self.in_flight.saturating_add(bytes);
    }

    /// A packet is out of flight without being acknowledged or lost, as when its keys go.
    pub fn on_dropped(&mut self, bytes: u64) {
        self.in_flight = self.in_flight.saturating_sub(bytes);
    }

    pub fn on_acked(&mut self, bytes: u64, sent_at: u64) {
        self.in_flight = self.in_flight.saturating_sub(bytes);
        if self.in_recovery(sent_at) {
            return;
        }
        if self.window < self.threshold {
            self.window = self.window.saturating_add(bytes);
        } else {
            self.acked = self.acked.saturating_add(bytes);
            if self.acked >= self.window {
                self.acked = self.acked.saturating_sub(self.window);
                self.window = self.window.saturating_add(self.size);
            }
        }
    }

    /// Packets were lost, the latest of them sent at `sent_at`.
    pub fn on_lost(&mut self, bytes: u64, sent_at: u64, now: u64) {
        self.in_flight = self.in_flight.saturating_sub(bytes);
        if self.in_recovery(sent_at) {
            return;
        }
        self.recovery_start = Some(now);
        self.window = (self.window / 2).max(self.minimum());
        self.threshold = self.window;
        self.acked = 0;
    }

    /// All packets over a long time were lost (RFC 9002, 7.6).
    pub fn on_persistent_congestion(&mut self) {
        self.window = self.minimum();
        self.recovery_start = None;
        self.acked = 0;
    }
}
