// Sets of numbers kept as ranges that don't touch, from the lowest up: the packet numbers
// that came, and the bytes of a stream that came or were acknowledged. There can be a
// thousand of them, and a datagram can change them a few hundred times. So each change
// looks its place up by halves and leaves the ranges before it alone, and those behind it
// move only when a range comes or goes.

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ranges {
    /// Half-open ranges `[start, end)`, the lowest first, with gaps between them.
    pub(crate) list: Vec<(u64, u64)>,
}

impl Ranges {
    pub fn new() -> Ranges {
        Ranges { list: Vec::new() }
    }

    /// Adds the numbers from `start` up to `end`, without `end`.
    pub fn insert(&mut self, start: u64, end: u64) {
        if start >= end {
            return;
        }
        // The ranges from `first` on and before `after` touch the new one, and become one
        // with it.
        let first = self.list.partition_point(|range| range.1 < start);
        let after = self.list.partition_point(|range| range.0 <= end);
        if after <= first {
            let place = first.min(self.list.len());
            self.list.insert(place, (start, end));
            return;
        }
        let high = match self.list.get(after.saturating_sub(1)) {
            Some(last) => last.1.max(end),
            None => end,
        };
        if let Some(range) = self.list.get_mut(first) {
            range.0 = range.0.min(start);
            range.1 = high;
        }
        let rest = first.saturating_add(1);
        let after = after.min(self.list.len());
        if rest < after {
            self.list.drain(rest..after);
        }
    }

    pub fn contains(&self, number: u64) -> bool {
        for &(a, b) in &self.list {
            if a <= number && number < b {
                return true;
            }
        }
        false
    }

    /// Takes out all numbers below `number`.
    pub fn remove_below(&mut self, number: u64) {
        let gone = self.list.partition_point(|range| range.1 <= number);
        let gone = gone.min(self.list.len());
        if gone > 0 {
            self.list.drain(..gone);
        }
        if let Some(range) = self.list.get_mut(0) {
            range.0 = range.0.max(number);
        }
    }

    /// Takes out the lowest range.
    pub fn pop_lowest(&mut self) -> Option<(u64, u64)> {
        if self.list.is_empty() {
            return None;
        }
        Some(self.list.remove(0))
    }

    pub fn lowest(&self) -> Option<(u64, u64)> {
        self.list.first().copied()
    }

    pub fn count(&self) -> usize {
        self.list.len()
    }

    pub fn is_empty(&self) -> bool {
        self.list.is_empty()
    }

    pub fn list(&self) -> &[(u64, u64)] {
        &self.list
    }
}
