// The receiving half of a stream, or of the CRYPTO data of one level: bytes come in any
// order and more than once, and leave in order. Only the bytes from the first one not yet
// read up to the highest one that came are kept, and the caller says how far that may
// reach, so a stream never takes much more memory than its window.
//
// A datagram can carry a few hundred pieces of one byte, while a whole window waits behind a
// gap. So what a piece costs depends on its own size: bytes that come in order go straight
// to what is read next, and the others into small blocks, where they stay until the gap
// before them is filled.

use crate::ranges::Ranges;
use quic_wire::codes::{FINAL_SIZE_ERROR, FLOW_CONTROL_ERROR, PROTOCOL_VIOLATION};

/// The most gaps that a stream may have. A sender leaves at most one gap for each packet
/// in flight, which is under 1000 with windows of a mebibyte and packets of 1200 bytes; a
/// side that sends more pieces out of order only wants to waste memory. A piece can't be
/// dropped instead, since its packet is acknowledged and wouldn't be sent again.
pub const MOST_GAPS: usize = 1024;

/// How many bytes a block has: few enough that one costs little for a single byte, and
/// enough that a window has only some hundred of them.
pub const BLOCK: usize = 4096;

/// Bytes that wait behind a gap.
pub(crate) struct Block {
    /// The offset of its first byte, a multiple of `BLOCK`.
    pub(crate) start: u64,
    /// `BLOCK` bytes. Those that haven't come are zero.
    pub(crate) bytes: Vec<u8>,
}

pub struct Incoming {
    /// The bytes that can be read in order and that nobody took yet.
    ready: Vec<u8>,
    /// How many bytes were taken out.
    read: u64,
    /// Which bytes came behind the first gap, and the blocks that they are in, the lowest
    /// first. There is a block only where some of them are.
    pub(crate) got: Ranges,
    pub(crate) blocks: Vec<Block>,
    /// The end of the stream, once the other side says where it is.
    final_size: Option<u64>,
    /// The highest offset that came, which counts for flow control.
    highest: u64,
}

impl Incoming {
    pub fn new() -> Incoming {
        Incoming {
            ready: Vec::new(),
            read: 0,
            got: Ranges::new(),
            blocks: Vec::new(),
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
        // Where the first gap begins.
        let next = self.read.saturating_add(self.ready.len() as u64);
        let start = offset.max(next);
        if start >= end {
            return Ok(());
        }
        // From here, `next <= start < end <= limit`.
        let skip = start.saturating_sub(offset) as usize;
        let Some(source) = bytes.get(skip..) else {
            return Ok(());
        };
        if start == next {
            self.ready.extend_from_slice(source);
            self.close_gap(end);
            return Ok(());
        }
        self.got.insert(start, end);
        if self.got.count() > MOST_GAPS {
            return Err(PROTOCOL_VIOLATION);
        }
        self.keep(start, source);
        Ok(())
    }

    /// Puts bytes from `start` on into their blocks.
    fn keep(&mut self, start: u64, source: &[u8]) {
        let room = BLOCK.saturating_sub((start % BLOCK as u64) as usize);
        let (first, rest) = source.split_at_checked(room).unwrap_or((source, &[]));
        self.keep_in_block(start, first);
        let mut at = start.saturating_add(first.len() as u64);
        for part in rest.chunks(BLOCK) {
            self.keep_in_block(at, part);
            at = at.saturating_add(part.len() as u64);
        }
    }

    /// Puts bytes from `at` on that lie in one block there.
    fn keep_in_block(&mut self, at: u64, source: &[u8]) {
        let within = at % BLOCK as u64;
        let start = at.saturating_sub(within);
        let place = self.blocks.partition_point(|block| block.start < start);
        let is_there = match self.blocks.get(place) {
            Some(block) => block.start == start,
            None => false,
        };
        if !is_there {
            let place = place.min(self.blocks.len());
            let bytes = vec![0; BLOCK];
            self.blocks.insert(place, Block { start, bytes });
        }
        let Some(block) = self.blocks.get_mut(place) else {
            return;
        };
        let Some(target) = block.bytes.get_mut(within as usize..) else {
            return;
        };
        for (place, byte) in target.iter_mut().zip(source) {
            *place = *byte;
        }
    }

    /// All bytes before `next` can be read now, and so can those that came before and follow
    /// without a gap. Then the blocks go that none of the others that wait are in.
    fn close_gap(&mut self, next: u64) {
        self.got.remove_below(next);
        if let Some((low, high)) = self.got.lowest() {
            if low <= next {
                for block in &self.blocks {
                    if block.start >= high {
                        break;
                    }
                    let from = next.saturating_sub(block.start) as usize;
                    let to = high.saturating_sub(block.start).min(BLOCK as u64) as usize;
                    if let Some(part) = block.bytes.get(from..to) {
                        self.ready.extend_from_slice(part);
                    }
                }
                self.got.remove_below(high);
            }
        }
        let size = BLOCK as u64;
        let waiting = match self.got.lowest() {
            Some((low, _)) => low,
            None => u64::MAX,
        };
        let gone = self
            .blocks
            .partition_point(|block| block.start.saturating_add(size) <= waiting);
        let gone = gone.min(self.blocks.len());
        if gone > 0 {
            self.blocks.drain(..gone);
        }
    }

    /// Takes the bytes that can be read in order now.
    pub fn take(&mut self) -> Vec<u8> {
        let out = std::mem::take(&mut self.ready);
        self.read = self.read.saturating_add(out.len() as u64);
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
        self.ready = Vec::new();
        self.got = Ranges::new();
        self.blocks = Vec::new();
    }
}
