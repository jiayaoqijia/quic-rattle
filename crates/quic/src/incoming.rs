// The receiving half of a stream, or of the CRYPTO data of one level: bytes come in any
// order and more than once, and leave in order. Only the bytes from the first one not yet
// read up to the highest one that came are kept, and the caller says how far that may
// reach, so a stream never takes more memory than its window.

use crate::ranges::Ranges;
use quic_wire::codes::{FINAL_SIZE_ERROR, FLOW_CONTROL_ERROR, PROTOCOL_VIOLATION};

/// The most gaps that a stream may have. A sender leaves at most one gap for each packet
/// in flight, which is under 1000 with windows of a mebibyte and packets of 1200 bytes; a
/// side that sends more pieces out of order only wants to waste memory. A piece can't be
/// dropped instead, since its packet is acknowledged and wouldn't be sent again.
pub const MOST_GAPS: usize = 1024;

pub struct Incoming {
    /// The bytes from `read` on. Those that haven't come are zero.
    data: Vec<u8>,
    /// How many bytes were taken out.
    read: u64,
    /// Which bytes from `read` on came.
    got: Ranges,
    /// The end of the stream, once the other side says where it is.
    final_size: Option<u64>,
    /// The highest offset that came, which counts for flow control.
    highest: u64,
}

impl Incoming {
    pub fn new() -> Incoming {
        Incoming {
            data: Vec::new(),
            read: 0,
            got: Ranges::new(),
            final_size: None,
            highest: 0,
        }
    }

    pub fn highest(&self) -> u64 {
        self.highest
    }

    pub fn read(&self) -> u64 {
        self.read
    }

    pub fn final_size(&self) -> Option<u64> {
        self.final_size
    }

    /// Whether all bytes up to the end were read.
    pub fn is_done(&self) -> bool {
        self.final_size == Some(self.read)
    }

    /// Counts bytes from `offset` on that came, without keeping them, and gives where they
    /// end. Bytes may not reach past `limit`. It gives the code of the error if the other
    /// side broke a rule.
    pub fn count(&mut self, offset: u64, size: usize, fin: bool, limit: u64) -> Result<u64, u64> {
        let Some(end) = offset.checked_add(size as u64) else {
            return Err(FLOW_CONTROL_ERROR);
        };
        if let Some(final_size) = self.final_size {
            if end > final_size || (fin && end != final_size) {
                return Err(FINAL_SIZE_ERROR);
            }
        }
        if fin {
            if self.highest > end {
                return Err(FINAL_SIZE_ERROR);
            }
            self.final_size = Some(end);
        }
        if end > limit {
            return Err(FLOW_CONTROL_ERROR);
        }
        self.highest = self.highest.max(end);
        Ok(end)
    }

    /// Takes in bytes from `offset` on, under the same rules.
    pub fn insert(&mut self, offset: u64, bytes: &[u8], fin: bool, limit: u64) -> Result<(), u64> {
        let end = self.count(offset, bytes.len(), fin, limit)?;
        if end <= self.read {
            return Ok(());
        }
        // From here, `read < end <= limit`.
        let start = offset.max(self.read);
        let skip = start.saturating_sub(offset) as usize;
        let at = start.saturating_sub(self.read) as usize;
        let needed = end.saturating_sub(self.read) as usize;
        if self.data.len() < needed {
            self.data.resize(needed, 0);
        }
        let Some(source) = bytes.get(skip..) else {
            return Ok(());
        };
        let Some(target) = self.data.get_mut(at..needed) else {
            return Ok(());
        };
        for (place, byte) in target.iter_mut().zip(source) {
            *place = *byte;
        }
        self.got.insert(start, end);
        if self.got.count() > MOST_GAPS {
            return Err(PROTOCOL_VIOLATION);
        }
        Ok(())
    }

    /// Takes the bytes that can be read in order now.
    pub fn take(&mut self) -> Vec<u8> {
        let Some((low, high)) = self.got.lowest() else {
            return Vec::new();
        };
        if low > self.read {
            return Vec::new();
        }
        let count = high.saturating_sub(self.read) as usize;
        let count = count.min(self.data.len());
        let rest = self.data.split_off(count);
        let out = std::mem::replace(&mut self.data, rest);
        self.read = self.read.saturating_add(count as u64);
        self.got.remove_below(self.read);
        out
    }

    /// The other side has cut the stream off after so many bytes, which it counts as sent
    /// even if they never come.
    pub fn end_at(&mut self, final_size: u64) {
        self.final_size = Some(final_size);
        self.highest = self.highest.max(final_size);
    }

    /// Forgets what came, after a reset.
    pub fn clear(&mut self) {
        self.data = Vec::new();
        self.got = Ranges::new();
    }
}
