//! Cancel for a guest that looks for a room by code while its Local Wireless parent is held.
//! The game frame samples B for the armed visit only and latches one request; the room worker
//! reads it and does the cleanup. Atomics only: no wait, no lock, nothing to free.
use core::sync::atomic::{AtomicU64, Ordering::{AcqRel, Acquire, Release}};

// State 0: off.
/// B has not been seen up yet: a B held since the form is not a request.
const HELD: u64 = 1;
const READY: u64 = 2;
const SENT: u64 = 3;

/// One instance, `CANCEL`. `word` is the arming count times four plus the state, so a frame
/// that read an older arming cannot change a newer one.
pub struct Cancel { visit: AtomicU64, word: AtomicU64 }

pub static CANCEL: Cancel = Cancel::new();

impl Cancel {
    pub const fn new() -> Self { Self { visit: AtomicU64::new(0), word: AtomicU64::new(0) } }

    /// Worker: a guest starts its search in this visit.
    pub fn arm(&self, visit: u64) {
        self.visit.store(0, Release);
        let count = (self.word.load(Acquire) >> 2).wrapping_add(1) & (u64::MAX >> 2);
        self.word.store(count << 2 | HELD, Release);
        self.visit.store(visit, Release);
    }

    /// Game frame: is this visit's held parent waiting on a search?
    pub fn armed(&self, visit: u64) -> bool { visit != 0 && self.visit.load(Acquire) == visit }

    /// Game frame, once a frame while that parent is held: B up, then B down, is one request.
    pub fn poll(&self, visit: u64, read_b: impl FnOnce() -> bool) {
        // Snapshot before checking the visit and reading the pad. A re-arm in either
        // interval invalidates this exact sample even if the visit number repeats.
        let word = self.word.load(Acquire);
        if !matches!(word & 3, HELD | READY) || !self.armed(visit) { return; }
        let next = match (word & 3, read_b()) {
            (HELD, false) => READY,
            (READY, true) => SENT,
            _ => return,
        };
        let _ = self.word.compare_exchange(word, word & !3 | next, AcqRel, Acquire);
    }

    #[cfg(test)]
    fn sample(&self, visit: u64, down: bool) { self.poll(visit, || down); }

    /// Worker: the armed search was asked to stop.
    pub fn requested(&self) -> bool { self.visit.load(Acquire) != 0 && self.word.load(Acquire) & 3 == SENT }

    /// Worker: close the input window before publishing admission. The same atomic
    /// operation consumes a request that beat it and rejects a later frame's CAS.
    pub fn finish(&self) -> bool {
        self.visit.store(0, Release);
        self.word.fetch_and(!3, AcqRel) & 3 == SENT
    }

    /// A form close only needs to stop sampling. The next arm replaces the whole word.
    pub fn disarm(&self) { self.visit.store(0, Release); }
}

impl Default for Cancel {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_b_held_since_the_form_is_ignored_until_it_is_released_and_pressed_again() {
        let cancel = Cancel::new();
        cancel.arm(7);
        for _ in 0..120 { cancel.sample(7, true); }
        assert!(!cancel.requested());
        cancel.sample(7, false);
        assert!(!cancel.requested());
        cancel.sample(7, true);
        assert!(cancel.requested());
        // The request stays latched while B is held or let go.
        cancel.sample(7, true);
        cancel.sample(7, false);
        assert!(cancel.requested());
    }

    #[test]
    fn a_fresh_tap_during_the_search_is_one_request() {
        let cancel = Cancel::new();
        cancel.arm(7);
        cancel.sample(7, false);
        assert!(!cancel.requested());
        cancel.sample(7, true);
        assert!(cancel.requested());
    }

    #[test]
    fn nothing_is_sampled_unarmed_or_for_another_visit() {
        // The one instance starts unarmed, like any other.
        assert!(!CANCEL.armed(7) && !CANCEL.requested());
        let cancel = Cancel::new();
        assert!(!cancel.armed(7) && !cancel.armed(0));
        cancel.sample(7, false);
        cancel.sample(7, true);
        assert!(!cancel.requested());
        cancel.arm(7);
        assert!(cancel.armed(7) && !cancel.armed(8));
        cancel.sample(8, false);
        cancel.sample(8, true);
        cancel.sample(0, false);
        cancel.sample(0, true);
        assert!(!cancel.requested());
        // Visit 7 itself still needs its own release first.
        cancel.sample(7, true);
        assert!(!cancel.requested());
    }

    #[test]
    fn a_request_does_not_outlive_its_search_or_reach_the_next_one() {
        let cancel = Cancel::new();
        cancel.arm(7);
        cancel.sample(7, false);
        cancel.sample(7, true);
        assert!(cancel.requested());
        // The room was found first, or the search ended: the request is gone.
        cancel.disarm();
        assert!(!cancel.requested() && !cancel.armed(7));
        cancel.sample(7, false);
        cancel.sample(7, true);
        assert!(!cancel.requested());
        // The same visit searches again with B still down from the last request.
        cancel.arm(7);
        cancel.sample(7, true);
        assert!(!cancel.requested());
        cancel.sample(7, false);
        cancel.sample(7, true);
        assert!(cancel.requested());
        // Another arming starts clean as well.
        cancel.arm(9);
        assert!(!cancel.requested());
    }

    #[test]
    fn a_tap_during_the_admitting_tick_wins_before_the_room_is_published() {
        let c = Cancel::new();
        c.arm(7);
        c.poll(7, || false);
        assert!(!c.requested()); // Last worker check before client.tick_room.
        c.poll(7, || true);
        assert!(c.finish()); // Joined returned, but the request already won.
        assert!(!c.requested());
        c.arm(8);
        c.poll(8, || false);
        assert!(!c.finish()); // Admission won.
        c.poll(8, || panic!("the admitted guest no longer reads B"));
        assert!(!c.requested());
    }

    #[test]
    fn rearming_during_the_pad_read_cannot_cancel_the_next_search() {
        let c = Cancel::new();
        c.arm(7);
        c.poll(7, || false);
        c.poll(7, || {
            assert!(!c.finish());
            c.arm(7);
            c.sample(7, false);
            true
        });
        assert!(!c.requested());
    }

    #[test]
    fn a_frame_that_read_an_older_arming_cannot_change_a_newer_one() {
        let cancel = Cancel::new();
        cancel.arm(7);
        cancel.sample(7, false);
        let stale = cancel.word.load(Acquire);
        cancel.disarm();
        cancel.arm(7);
        // What the late frame would do with the word it read before.
        assert!(cancel.word.compare_exchange(stale, stale & !3 | SENT, AcqRel, Acquire).is_err());
        assert!(!cancel.requested());
        assert_eq!(cancel.word.load(Acquire) & 3, HELD);
    }
}
