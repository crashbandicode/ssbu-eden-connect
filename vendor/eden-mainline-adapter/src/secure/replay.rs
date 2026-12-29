/// A sliding replay window for authenticated datagrams with no retransmission.
#[derive(Default)]
pub(super) struct Replay {
    high: u64,
    seen: u64,
}

impl Replay {
    pub(super) fn used(&self) -> bool {
        self.seen != 0
    }

    pub(super) fn might_accept(&self, seq: u64) -> bool {
        self.high.checked_sub(seq).is_none_or(|back| back < 64 && self.seen & (1 << back) == 0)
    }

    /// Count the portion that the next authenticated high watermark will
    /// move beyond the receive window. A late in-window datagram still
    /// turns a gap into a receive before this point.
    pub(super) fn retiring(&self, next: u64, since: u64) -> (u64, u64) {
        let start = self.high.saturating_sub(63).max(since);
        let end = next.saturating_sub(63);
        let expected = end.saturating_sub(start);
        let seen_end = end.min(self.high.saturating_add(1));
        let received = if seen_end > start {
            let shift = self.high + 1 - seen_end;
            let len = seen_end - start;
            let mask = u64::MAX >> (64 - len);
            u64::from(((self.seen >> shift) & mask).count_ones())
        } else {
            0
        };
        (expected, received)
    }

    pub(super) fn commit(&mut self, seq: u64) {
        if let Some(back) = self.high.checked_sub(seq) {
            self.seen |= 1 << back;
        } else {
            self.seen = self.seen.checked_shl((seq - self.high).min(64) as u32).unwrap_or(0) | 1;
            self.high = seq;
        }
    }
}
