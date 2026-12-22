// Sets of numbers kept as ranges that don't touch, from the lowest up: the packet numbers
// that came, and the bytes of a stream that came or were acknowledged.

#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Ranges {
    /// Half-open ranges `[start, end)`, the lowest first, with gaps between them.
    list: Vec<(u64, u64)>,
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
        let mut out = Vec::new();
        let mut low = start;
        let mut high = end;
        let mut placed = false;
        for &(a, b) in &self.list {
            if b < low {
                out.push((a, b));
            } else if a > high {
                if !placed {
                    out.push((low, high));
                    placed = true;
                }
                out.push((a, b));
            } else {
                low = low.min(a);
                high = high.max(b);
            }
        }
        if !placed {
            out.push((low, high));
        }
        self.list = out;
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
        let mut out = Vec::new();
        for &(a, b) in &self.list {
            if b > number {
                out.push((a.max(number), b));
            }
        }
        self.list = out;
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
