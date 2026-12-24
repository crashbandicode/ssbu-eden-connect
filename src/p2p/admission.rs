//! When the host of a room by code takes new players.
//!
//! Taking a player costs memory and worker time: the key derivation needs a workspace of
//! 4 MiB, and discovery sends and receives on the room socket. None of that may run beside a
//! match. The host therefore admits only while one of the screens that show the room's code
//! is on screen: the plugin's own menu, the Local Wireless room list and the waiting room.
//! Fighter and stage selection, the match and its results show no code and admit nobody.
//!
//! The frame that draws the code stamps the system tick. The room worker compares that stamp
//! with the current tick, so a screen that stopped drawing reads as gone without anybody
//! having to notice the screen that replaced it.

/// One second in system ticks.
pub const SECOND: u64 = 19_200_000;

/// How long after its last frame a code screen still counts as on screen. A scene change
/// can drop frames for longer than one frame time; a match cannot start within this span.
pub const LINGER: u64 = 2 * SECOND;

/// Whether a code screen is on screen at `now`, from the tick `drawn` of its last frame.
/// Zero means no such frame was ever drawn.
pub fn on_screen(drawn: u64, now: u64) -> bool {
    drawn != 0 && now >= drawn && now - drawn <= LINGER
}

/// What the worker has to tell the room's admission after a pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Order {
    /// Stop taking players and free what taking them needs.
    Pause,
    /// Take players again.
    Resume,
}

/// Whether admission runs, as last ordered. A new room admits: it is created from a screen
/// that shows its code.
#[derive(Default)]
pub struct Admission {
    paused: bool,
}

impl Admission {
    /// The order for this pass, if the screen changed what admission should do.
    pub fn step(&mut self, on_screen: bool) -> Option<Order> {
        if self.paused != on_screen { return None; }
        self.paused = !on_screen;
        Some(if on_screen { Order::Resume } else { Order::Pause })
    }

    pub fn paused(&self) -> bool { self.paused }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_is_allowed_only_while_a_code_screen_was_drawn_in_the_last_two_seconds() {
        let drawn = 1_000 * SECOND;
        assert!(on_screen(drawn, drawn));
        assert!(on_screen(drawn, drawn + SECOND / 60));
        assert!(on_screen(drawn, drawn + LINGER));
        assert!(!on_screen(drawn, drawn + LINGER + 1));
        assert!(!on_screen(0, drawn), "no code screen was ever drawn");
        assert!(!on_screen(0, 0));
        assert!(!on_screen(drawn, drawn - 1), "a stamp from after the sample decides nothing");
        assert_eq!(LINGER, 38_400_000);
    }

    #[test]
    fn a_match_never_reads_as_waiting_from_a_stale_stamp() {
        // The waiting room's last frame, then fighter selection, a match of seven minutes
        // and its results: no frame stamps, and every sample in between reads as gone.
        let last = 500 * SECOND;
        for seconds in [3, 10, 60, 7 * 60, 3600] {
            assert!(!on_screen(last, last + seconds * SECOND), "{seconds} s after the last frame");
        }
        // Back in the waiting room the next frame stamps again.
        let back = last + 8 * 60 * SECOND;
        assert!(on_screen(back, back + SECOND / 30));
    }

    #[test]
    fn a_pause_and_a_resume_are_each_ordered_once_per_change() {
        let mut admission = Admission::default();
        assert!(!admission.paused());
        assert_eq!(admission.step(true), None, "a new room already admits");
        assert_eq!(admission.step(false), Some(Order::Pause));
        assert!(admission.paused());
        assert_eq!(admission.step(false), None);
        assert_eq!(admission.step(false), None);
        assert_eq!(admission.step(true), Some(Order::Resume));
        assert!(!admission.paused());
        assert_eq!(admission.step(true), None);
        assert_eq!(admission.step(false), Some(Order::Pause));
    }
}
