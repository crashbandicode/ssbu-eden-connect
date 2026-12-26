//! The control that starts a planned hand-over, as the game's native waiting room samples
//! it: which pad button, how long it is held, and the frame-to-worker hand-off of a hold.
//! What a hand-over then does, and every text it shows, is `p2p::handover`'s.
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// The Left Stick button in a pad's button word.
pub const BUTTON: u64 = 1 << 4;
/// How long the creator holds it in the native waiting room.
pub const HOLD_MS: u64 = 1_000;
/// Samples further apart than this are not one hold: the waiting room was left between them.
const GAP_MS: u64 = 250;

/// The creator's hold of the control. The game's frame samples the pad while the native
/// waiting room is drawn and the room worker takes the request: atomics only, no lock, so
/// neither waits for the other. A hold asks once; the button has to come up before it
/// can ask again.
pub struct Hold {
    /// When the button went down, on the worker's clock; 0 while it is up, `ASKED` once
    /// this hold has asked.
    since: AtomicU64,
    /// When the frame last sampled.
    last: AtomicU64,
    /// When a hold asked and the worker has not taken it; 0 for none.
    asked: AtomicU64,
}

const ASKED: u64 = u64::MAX;

impl Hold {
    pub const fn new() -> Self {
        Self { since: AtomicU64::new(0), last: AtomicU64::new(0), asked: AtomicU64::new(0) }
    }

    /// One frame of the native waiting room: whether the button is down at `now`.
    pub fn sample(&self, down: bool, now: u64) {
        let fresh = now.saturating_sub(self.last.swap(now, Relaxed)) > GAP_MS;
        if !down { return self.since.store(0, Relaxed); }
        match self.since.load(Relaxed) {
            ASKED if !fresh => (),
            since if since == 0 || fresh => self.since.store(now.max(1), Relaxed),
            since if now.saturating_sub(since) >= HOLD_MS => {
                self.since.store(ASKED, Relaxed);
                self.asked.store(now.max(1), Relaxed);
            }
            _ => (),
        }
    }

    /// The room worker of a hosted room by code, once per pass at `now`: whether a hold
    /// asked just now. A request nobody took when it was made is not kept for a later room.
    /// The worker remembers when this creator first had a guest. A press
    /// sampled while alone or on another visit cannot start a transfer.
    pub fn request(&self, eligible: bool, since: &mut Option<u64>, now: u64) -> bool {
        if !eligible { *since = None; }
        let asked = self.asked.swap(0, Relaxed);
        eligible && asked >= since.get_or_insert(now).saturating_add(HOLD_MS)
            && now.saturating_sub(asked) <= 2 * GAP_MS
    }

    #[cfg(test)]
    pub fn take(&self, now: u64) -> bool {
        let asked = self.asked.swap(0, Relaxed);
        asked != 0 && now.saturating_sub(asked) <= 2 * GAP_MS
    }
}

impl Default for Hold {
    fn default() -> Self { Self::new() }
}

pub static HOLD: Hold = Hold::new();

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_press_cannot_move_between_rooms_or_across_the_first_guests_arrival() {
        let (hold, mut since) = (Hold::new(), None);
        for now in (100..1_200).step_by(10) { hold.sample(true, now); }
        assert!(!hold.request(true, &mut since, 1_200));
        hold.sample(false, 1_250);
        for now in (1_300..2_400).step_by(10) { hold.sample(true, now); }
        assert!(hold.request(true, &mut since, 2_400));
        assert!(!hold.request(true, &mut since, 2_401));
        assert!(!hold.request(false, &mut since, 2_402));
        assert!(since.is_none());
    }

    #[test]
    fn a_hold_of_one_second_in_the_waiting_room_asks_once_and_a_shorter_or_broken_one_does_not() {
        let hold = Hold::new();
        // Down for less than a second, then up: nothing.
        for now in (1_000..1_990).step_by(16) { hold.sample(true, now); }
        hold.sample(false, 1_990);
        assert!(!hold.take(1_990));
        // Down for a second: once, however long it stays down after.
        for now in (2_000..5_000).step_by(16) { hold.sample(true, now); }
        assert!(hold.take(3_100));
        assert!(!hold.take(3_100));
        for now in (5_000..7_000).step_by(16) { hold.sample(true, now); }
        assert!(!hold.take(7_000), "the same hold asks once");
        // Up and down again: a second time.
        hold.sample(false, 7_000);
        for now in (7_016..8_100).step_by(16) { hold.sample(true, now); }
        assert!(hold.take(8_100));
        // The waiting room was left with the button down and entered again later with it
        // down: the time between is not a hold.
        hold.sample(false, 8_200);
        hold.sample(true, 8_216);
        hold.sample(true, 60_000);
        assert!(!hold.take(60_000));
        for now in (60_016..60_900).step_by(16) { hold.sample(true, now); }
        assert!(!hold.take(60_900));
        for now in (60_900..61_100).step_by(16) { hold.sample(true, now); }
        assert!(hold.take(61_100));
        // A hold that asked, then the room was left and entered with the button still down.
        hold.sample(true, 90_000);
        assert!(!hold.take(90_000));
        // A hold that no hosted room took when it asked is not kept for a later room.
        hold.sample(false, 100_000);
        for now in (100_016..101_100).step_by(16) { hold.sample(true, now); }
        assert!(!hold.take(105_000));
        assert!(!hold.take(105_000));
        // The one the frame and the worker share starts with nothing asked.
        HOLD.sample(false, 0);
        assert!(!HOLD.take(0));
        assert_eq!((BUTTON, HOLD_MS), (0x10, 1_000));
    }
}
