//! Limited TCP reassembly for one direction of a connection: in-order bytes
//! accumulate for a parser up to a cap, a few out-of-order segments wait for
//! the gap to fill, and a parser can skip a body without buffering it. A gap
//! that does not fill marks the stream broken and its parser stops.

/// Out-of-order segments held at most, and their bytes.
const MAX_OOO: usize = 8;
const MAX_OOO_BYTES: usize = 64 * 1024;

#[derive(Debug, Default)]
pub struct Stream {
    next: Option<u32>,
    /// In-order bytes the parser has not consumed yet.
    pub pending: Vec<u8>,
    /// Bytes still to drop before buffering again (a body being skipped).
    skip: u64,
    ooo: Vec<(u32, Vec<u8>)>,
    pub broken: bool,
    cap: usize,
}

impl Stream {
    pub fn new(cap: usize) -> Self {
        Stream {
            cap,
            ..Stream::default()
        }
    }

    /// The sequence number of the first data byte, known from a SYN.
    pub fn start(&mut self, isn_plus_one: u32) {
        if self.next.is_none() {
            self.next = Some(isn_plus_one);
        }
    }

    /// Adds a segment; returns true when new in-order bytes became pending.
    pub fn push(&mut self, seq: u32, data: &[u8]) -> bool {
        if self.broken || data.is_empty() {
            return false;
        }
        let next = *self.next.get_or_insert(seq);
        let rel = seq.wrapping_sub(next) as i32;
        if rel > 0 {
            let held: usize = self.ooo.iter().map(|s| s.1.len()).sum();
            if self.ooo.len() >= MAX_OOO || held + data.len() > MAX_OOO_BYTES {
                self.broken = true;
            } else if !self.ooo.iter().any(|s| s.0 == seq) {
                self.ooo.push((seq, data.to_vec()));
            }
            return false;
        }
        // A retransmission overlaps what we have; keep only the new tail.
        let overlap = (-(rel as i64)) as usize;
        if overlap >= data.len() {
            return false;
        }
        self.append(&data[overlap..]);
        // Segments that waited for this gap may now be in order.
        while let Some(i) = self.ooo.iter().position(|s| {
            let r = s.0.wrapping_sub(self.next.unwrap_or(0)) as i32;
            r <= 0
        }) {
            let (seq, bytes) = self.ooo.swap_remove(i);
            let overlap = (-(seq.wrapping_sub(self.next.unwrap_or(0)) as i32) as i64) as usize;
            if overlap < bytes.len() {
                self.append(&bytes[overlap..]);
            }
        }
        !self.pending.is_empty()
    }

    fn append(&mut self, mut data: &[u8]) {
        self.next = Some(self.next.unwrap_or(0).wrapping_add(data.len() as u32));
        if self.skip > 0 {
            let n = (self.skip.min(data.len() as u64)) as usize;
            self.skip -= n as u64;
            data = &data[n..];
        }
        if self.pending.len() + data.len() > self.cap {
            self.broken = true;
            self.pending.clear();
            return;
        }
        self.pending.extend_from_slice(data);
    }

    /// Drops `n` pending bytes, and the rest of `n` from bytes still to come.
    pub fn consume(&mut self, n: u64) {
        let here = (n.min(self.pending.len() as u64)) as usize;
        self.pending.drain(..here);
        self.skip += n - here as u64;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn in_order_out_of_order_and_retransmits() {
        let mut s = Stream::new(1024);
        s.start(101);
        assert!(!s.push(106, b"world"));
        assert!(s.push(101, b"hello"));
        assert_eq!(s.pending, b"helloworld");
        assert!(!s.push(101, b"hello"), "a full retransmit adds nothing");
        assert!(s.push(109, b"ld!!"));
        assert_eq!(s.pending, b"helloworld!!");
    }

    #[test]
    fn consume_skips_bodies_that_have_not_arrived() {
        let mut s = Stream::new(1024);
        s.push(0, b"abc");
        s.consume(10);
        assert!(s.pending.is_empty());
        s.push(3, b"1234567XYZ");
        assert_eq!(s.pending, b"XYZ");
    }

    #[test]
    fn cap_and_unfilled_gaps_break_the_stream() {
        let mut s = Stream::new(4);
        s.push(0, b"12345");
        assert!(s.broken);
        let mut s = Stream::new(1 << 20);
        for i in 0..10u32 {
            s.push(1000 + i * 10, b"x");
        }
        assert!(s.broken);
    }

    #[test]
    fn sequence_numbers_wrap() {
        let mut s = Stream::new(64);
        s.push(u32::MAX - 1, b"ab");
        s.push(0, b"cd");
        assert_eq!(s.pending, b"abcd");
    }
}
