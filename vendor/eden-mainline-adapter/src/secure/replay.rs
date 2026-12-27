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

    pub(super) fn commit(&mut self, seq: u64) {
        if let Some(back) = self.high.checked_sub(seq) {
            self.seen |= 1 << back;
        } else {
            self.seen = self.seen.checked_shl((seq - self.high).min(64) as u32).unwrap_or(0) | 1;
            self.high = seq;
        }
    }
}
