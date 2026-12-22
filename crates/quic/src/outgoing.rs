// The sending half of a stream, or of the CRYPTO data of one level. Bytes are kept until
// the other side has acknowledged them, and those in lost packets are sent again first.

use crate::ranges::Ranges;

pub struct Outgoing {
    /// The bytes from `base` on that weren't all acknowledged yet, after `gone` bytes that
    /// were. Those are dropped only once they are more than half of the vector: dropping
    /// them moves all the others, and with megabytes waiting, doing that for each
    /// acknowledgement takes seconds.
    data: Vec<u8>,
    gone: usize,
    base: u64,
    /// Up to where bytes were sent at least once.
    sent: u64,
    /// Bytes from `base` on that were acknowledged, and those to send again.
    acked: Ranges,
    lost: Ranges,
    /// Whether the stream ends after its data, whether the end was sent in a packet that
    /// isn't known to be lost, and whether it was acknowledged.
    fin: bool,
    fin_sent: bool,
    fin_acked: bool,
}

/// A piece of data to send: its offset, its bytes, and whether the stream ends with it.
pub struct Piece {
    pub offset: u64,
    pub data: Vec<u8>,
    pub fin: bool,
}

impl Outgoing {
    pub fn new() -> Outgoing {
        Outgoing {
            data: Vec::new(),
            gone: 0,
            base: 0,
            sent: 0,
            acked: Ranges::new(),
            lost: Ranges::new(),
            fin: false,
            fin_sent: false,
            fin_acked: false,
        }
    }

    /// The offset after the last byte that was given.
    pub fn end(&self) -> u64 {
        self.base.saturating_add(self.waiting() as u64)
    }

    pub fn sent(&self) -> u64 {
        self.sent
    }

    /// How many bytes wait to be acknowledged, sent or not.
    pub fn waiting(&self) -> usize {
        self.data.len().saturating_sub(self.gone)
    }

    /// The bytes that wait between two offsets.
    fn copy(&self, low: u64, high: u64) -> Option<Vec<u8>> {
        let from = low.saturating_sub(self.base) as usize;
        let to = high.saturating_sub(self.base) as usize;
        let data = self.data.get(self.gone..)?.get(from..to)?;
        Some(data.to_vec())
    }

    pub fn push(&mut self, bytes: &[u8]) {
        if !self.fin {
            self.data.extend_from_slice(bytes);
        }
    }

    pub fn finish(&mut self) {
        self.fin = true;
    }

    pub fn is_finished(&self) -> bool {
        self.fin
    }

    /// Whether all bytes and the end were acknowledged.
    pub fn is_done(&self) -> bool {
        self.fin && self.fin_acked && self.waiting() == 0
    }

    /// Whether there is something to send: bytes to send again, new bytes up to `limit`,
    /// or the end.
    pub fn has_work(&self, limit: u64) -> bool {
        if !self.lost.is_empty() {
            return true;
        }
        if self.sent < self.end() && self.sent < limit {
            return true;
        }
        self.fin && !self.fin_sent && self.sent == self.end()
    }

    /// The next piece to send, of at most `room` bytes. New bytes may not go past `limit`.
    pub fn next(&mut self, room: usize, limit: u64) -> Option<Piece> {
        if room == 0 {
            return None;
        }
        if let Some((low, high)) = self.lost.lowest() {
            let low = low.max(self.base);
            let high = high.min(low.saturating_add(room as u64)).min(self.sent);
            if high <= low {
                self.lost.remove_below(low.saturating_add(1).max(self.base));
                return self.next_new(room, limit);
            }
            self.lost.remove_below(high);
            let data = self.copy(low, high)?;
            let fin = self.fin && high == self.end();
            if fin {
                self.fin_sent = true;
            }
            return Some(Piece {
                offset: low,
                data,
                fin,
            });
        }
        self.next_new(room, limit)
    }

    fn next_new(&mut self, room: usize, limit: u64) -> Option<Piece> {
        let end = self.end();
        let high = end.min(limit).min(self.sent.saturating_add(room as u64));
        if high > self.sent {
            let data = self.copy(self.sent, high)?;
            let offset = self.sent;
            self.sent = high;
            let fin = self.fin && high == end;
            if fin {
                self.fin_sent = true;
            }
            return Some(Piece { offset, data, fin });
        }
        if self.fin && !self.fin_sent && self.sent == end {
            self.fin_sent = true;
            return Some(Piece {
                offset: end,
                data: Vec::new(),
                fin: true,
            });
        }
        None
    }

    /// The other side has these bytes.
    pub fn on_ack(&mut self, offset: u64, length: u64, fin: bool) {
        let end = offset.saturating_add(length);
        if fin {
            self.fin_acked = true;
        }
        self.acked.insert(offset.max(self.base), end);
        if let Some((low, high)) = self.acked.lowest() {
            if low <= self.base && high > self.base {
                let count = high.saturating_sub(self.base) as usize;
                let count = count.min(self.waiting());
                self.gone = self.gone.saturating_add(count);
                if self.gone > self.data.len() / 2 {
                    let gone = self.gone.min(self.data.len());
                    self.data = self.data.split_off(gone);
                    self.gone = 0;
                }
                self.base = self.base.saturating_add(count as u64);
                self.acked.remove_below(self.base);
                self.lost.remove_below(self.base);
            }
        }
    }

    /// A packet with these bytes was lost.
    pub fn on_lost(&mut self, offset: u64, length: u64, fin: bool) {
        let end = offset.saturating_add(length);
        let start = offset.max(self.base);
        if start < end {
            self.lost.insert(start, end);
        }
        if fin && !self.fin_acked {
            self.fin_sent = false;
        }
    }

    /// Everything that is sent again, after a Retry.
    pub fn resend_all(&mut self) {
        let end = self.sent;
        if self.base < end {
            self.lost.insert(self.base, end);
        }
        if !self.fin_acked {
            self.fin_sent = false;
        }
    }
}
