//! Game packets of a pair whose introduction is still on its way. The host introduces two members
//! on ENet channel 1, and their frames come through it on channel 0: when loss delays the one,
//! the other goes on. The first packets of the pair are kept here, sealed, until the introduction
//! is there, and are then opened in their order like fresh ones (`Pairs::direct`).
//!
//! Nothing here opens, answers or believes a frame: only the pair's session can. Kept is one pair
//! for each member, from its first packet on and without a gap, because the session takes nothing
//! after one. So a frame with an invented pair number costs its own sender's place and no more.

use eden_mainline_adapter::secure::wire_view::PairFrame;

use super::{Id, LINKS};

/// The most that one player sent another in the recorded rooms was 304 packets a second, over four
/// seconds; otherwise it was up to 106. An introduction that is lost comes again after about
/// 50 ms, lost twice after 150, four times after 750: 512 packets are 1.6 seconds at the most.
pub(super) const FRAMES: usize = 512;
/// One member's packets: 256 bytes each when all 512 are there. The largest has 1,080.
pub(super) const BYTES: usize = 128 * 1024;
/// All members' together, whatever they send.
pub(super) const ROOM_BYTES: usize = 256 * 1024;
/// An introduction that takes longer than this is not waited for.
pub(super) const KEEP_MS: u64 = 3_000;
/// The memory for one member grows by this much at a time, so at most about nine times.
const STEP: usize = 16 * 1024;

struct Kept {
    member: Id,
    pair: [u8; 16],
    since: u64,
    sizes: Vec<u16>,
    bytes: Vec<u8>,
    /// How many of them were read, and their bytes.
    read: (usize, usize),
}

#[derive(Default)]
pub(super) struct Early(Vec<Kept>);

impl Early {
    pub(super) fn is_empty(&self) -> bool { self.0.is_empty() }

    /// Whether packets of exactly this pair wait here: a newer one must not pass them.
    pub(super) fn holds(&self, member: &Id, pair: &[u8; 16]) -> bool {
        self.0.iter().any(|kept| kept.member == *member && kept.pair == *pair)
    }

    /// `sealed`, a packet of `member` whose public header is `view`, is kept when it is the next
    /// one of its pair and fits. Whether it was.
    pub(super) fn keep(&mut self, member: &Id, view: &PairFrame<'_>, sealed: &[u8], now: u64) -> bool {
        self.expire(now);
        let Ok(size) = u16::try_from(sealed.len()) else { return false };
        let room: usize = self.0.iter().map(|kept| kept.bytes.len()).sum();
        let at = match self.0.iter().position(|kept| kept.member == *member) {
            Some(at) if self.0[at].pair == *view.pair => at,
            // The member was introduced anew: what it sent on a pair before that is of no use.
            Some(at) if view.sequence == 1 => {
                self.0.remove(at);
                return self.keep(member, view, sealed, now);
            }
            None if view.sequence == 1 && self.0.len() < LINKS => {
                let mut sizes = Vec::new();
                if sizes.try_reserve_exact(FRAMES).is_err() || self.0.try_reserve(1).is_err() { return false; }
                self.0.push(Kept { member: *member, pair: *view.pair, since: now, sizes, bytes: Vec::new(), read: (0, 0) });
                self.0.len() - 1
            }
            _ => return false,
        };
        let kept = &mut self.0[at];
        let fits = kept.sizes.len() < FRAMES && kept.bytes.len() + sealed.len() <= BYTES && room + sealed.len() <= ROOM_BYTES
            && view.sequence == kept.sizes.len() as u64 + 1;
        let room = kept.bytes.capacity() - kept.bytes.len();
        if !fits || room < sealed.len() && kept.bytes.try_reserve_exact(STEP.max(sealed.len())).is_err() {
            if kept.sizes.is_empty() { self.0.remove(at); }
            return false;
        }
        kept.sizes.push(size);
        kept.bytes.extend_from_slice(sealed);
        true
    }

    /// The next packet of a pair that `known` says this guest has now, and whose it is. A pair
    /// that was read to its end is gone on the next call.
    pub(super) fn next(&mut self, known: impl Fn(&Id, &[u8; 16]) -> bool) -> Option<(Id, &[u8])> {
        self.0.retain(|kept| kept.read.0 < kept.sizes.len());
        let kept = self.0.iter_mut().find(|kept| known(&kept.member, &kept.pair))?;
        let (at, size) = (kept.read.1, usize::from(kept.sizes[kept.read.0]));
        kept.read = (kept.read.0 + 1, at + size);
        Some((kept.member, &kept.bytes[at..at + size]))
    }

    /// What waited too long goes, the whole pair with it: nothing can follow a gap.
    pub(super) fn expire(&mut self, now: u64) { self.0.retain(|kept| now.saturating_sub(kept.since) <= KEEP_MS); }

    pub(super) fn left(&mut self, member: &Id) { self.0.retain(|kept| kept.member != *member); }

    pub(super) fn clear(&mut self) { self.0 = Vec::new(); }

    /// How many packets wait, and the bytes that they take.
    #[cfg(test)]
    pub(super) fn waiting(&self) -> (usize, usize) {
        (self.0.iter().map(|kept| kept.sizes.len()).sum(), self.0.iter().map(|kept| kept.bytes.capacity()).sum())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eden_mainline_adapter::secure::wire_view::{classify, FrameView, PAIR_OVERHEAD};

    fn frame(pair: u8, sequence: u64, payload: usize) -> Vec<u8> {
        let mut wire = vec![pair; PAIR_OVERHEAD + payload];
        wire[..8].copy_from_slice(b"EDMT\x02\x01\x00\x00");
        wire[24..32].copy_from_slice(&sequence.to_be_bytes());
        wire[32..40].copy_from_slice(&1u64.to_be_bytes());
        wire
    }

    fn keep(early: &mut Early, member: u8, wire: &[u8], now: u64) -> bool {
        let Some(FrameView::Pair(view)) = classify(wire) else { panic!("a pair frame") };
        early.keep(&[member; 16], &view, wire, now)
    }

    #[test]
    fn a_pair_is_kept_from_its_first_packet_on_and_read_in_order_once() {
        let mut early = Early::default();
        assert!(!keep(&mut early, 1, &frame(7, 2, 100), 0) && early.is_empty(), "not from the middle");
        for n in 1..=3 { assert!(keep(&mut early, 1, &frame(7, n, 100 + n as usize), 0)); }
        assert!(!keep(&mut early, 1, &frame(7, 3, 103), 0) && !keep(&mut early, 1, &frame(7, 5, 100), 0), "neither twice nor after a gap");
        assert!(early.next(|_, _| false).is_none());
        for n in 1..=3 { assert_eq!(early.next(|member, pair| *member == [1; 16] && *pair == [7; 16]), Some(([1; 16], &frame(7, n, 100 + n as usize)[..]))); }
        assert!(early.next(|_, _| true).is_none() && early.is_empty());
    }

    #[test]
    fn a_new_introduction_takes_the_place_of_the_one_before() {
        let mut early = Early::default();
        for n in 1..=9 { assert!(keep(&mut early, 1, &frame(7, n, 100), 0)); }
        assert!(!keep(&mut early, 1, &frame(8, 2, 100), 0) && early.holds(&[1; 16], &[7; 16]));
        assert!(keep(&mut early, 1, &frame(8, 1, 100), 0));
        assert!(!early.holds(&[1; 16], &[7; 16]) && early.holds(&[1; 16], &[8; 16]) && early.waiting().0 == 1);
    }

    #[test]
    fn a_flood_stays_within_the_bounds_and_within_its_senders_place() {
        let mut early = Early::default();
        assert!(keep(&mut early, 0, &frame(1, 1, 100), 0));
        for n in 1..10_000 { keep(&mut early, 1, &frame(7, n, 100), 0); }
        assert_eq!(early.waiting().0, 1 + FRAMES);
        for n in 1..10_000 { keep(&mut early, 2, &frame(7, n, 1_024), 0); }
        assert!(early.waiting().1 <= 3 * BYTES);
        // Pair numbers as they come, each the first packet: one place for each member.
        for n in 0..10_000 { keep(&mut early, (n % 250) as u8 + 1, &frame((n % 251) as u8, 1, 1_024), 0); }
        for member in 1..=250 { for n in 1..200 { keep(&mut early, member, &frame(member, n, 1_024), 0); } }
        assert!(early.0.len() <= LINKS && early.0.iter().map(|kept| kept.bytes.len()).sum::<usize>() <= ROOM_BYTES);
        assert!(early.waiting().1 <= ROOM_BYTES + LINKS * STEP);
        assert!(early.holds(&[0; 16], &[1; 16]), "another member's packet is still there");
    }

    #[test]
    fn what_waits_too_long_and_what_a_member_that_left_sent_goes() {
        let mut early = Early::default();
        assert!(keep(&mut early, 1, &frame(7, 1, 100), 1_000) && keep(&mut early, 2, &frame(8, 1, 100), 2_000));
        assert!(keep(&mut early, 1, &frame(7, 2, 100), 1_000 + KEEP_MS));
        early.expire(1_001 + KEEP_MS);
        assert!(!early.holds(&[1; 16], &[7; 16]) && early.holds(&[2; 16], &[8; 16]));
        early.left(&[2; 16]);
        assert!(early.is_empty());
        assert!(keep(&mut early, 1, &frame(7, 1, 100), 0));
        early.clear();
        assert!(early.is_empty());
    }
}
