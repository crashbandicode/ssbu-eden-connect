//! Consume an L3 edge once, including presses made while another UI owns input.
//! A GameCube controller has no stick click: holding X and Y alone does the same
//! (coordinator Order R589). Not the triggers: ZR alone opens the game's own side menu.
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};

pub(crate) const ONLINE_TILE: i32 = 4;
const A: u64 = 1;
const L3: u64 = 1 << 4;
const X: u64 = 1 << 2;
const Y: u64 = 1 << 3;
const CHORD: u64 = X | Y;
/// Eligible samples in a row with X and Y and nothing else down: half a second.
pub(crate) const HOLD_SAMPLES: u32 = 30;
/// The hold has fired or was spoiled: X and Y must both be released first.
const SPENT: u32 = u32::MAX;

#[derive(Clone, Copy)]
pub(crate) struct TopInput {
    pub(crate) focused: bool,
    pub(crate) enabled: bool,
    pub(crate) tile: i32,
    pub(crate) dashboard_closed: bool,
    pub(crate) popup_idle: bool,
    pub(crate) decision: i32,
}

impl TopInput {
    pub(crate) fn settled_main(self, settled: impl FnOnce() -> bool) -> bool {
        self.focused && self.enabled && self.dashboard_closed && self.popup_idle && self.decision == -1 && settled()
    }

    pub(crate) fn accepts_switch(self, settled: impl FnOnce() -> bool) -> bool {
        self.tile == ONLINE_TILE && self.settled_main(settled)
    }
}

pub(crate) struct ServiceButton {
    l3: AtomicBool,
    hold: AtomicU32,
}

impl ServiceButton {
    // A held button that brought the user into Main must first be released.
    pub(crate) const fn new() -> Self { Self { l3: AtomicBool::new(true), hold: AtomicU32::new(SPENT) } }

    pub(crate) fn consume(&self, held: u64) {
        self.l3.store(held & L3 != 0, Ordering::Relaxed);
        self.hold.store(if held & CHORD != 0 { SPENT } else { 0 }, Ordering::Relaxed);
    }

    pub(crate) fn retire(&self) {
        self.l3.store(true, Ordering::Relaxed);
        self.hold.store(SPENT, Ordering::Relaxed);
    }

    // Only the owning native input thread calls this, including ineligible top
    // samples. A held button never becomes a fresh edge when a dialog closes.
    // `chord` is the card file's switch for the X and Y hold.
    pub(crate) fn pressed(&self, held: u64, chord: bool, eligible: impl FnOnce() -> bool) -> bool {
        let down = held & L3 != 0;
        let was_down = self.l3.swap(down, Ordering::Relaxed);
        let count = self.hold.load(Ordering::Relaxed);
        if held == CHORD && chord && count != SPENT {
            // L3 is up in this sample, so the one eligibility check belongs to the hold.
            let eligible = eligible();
            let reached = eligible && count + 1 >= HOLD_SAMPLES;
            // An ineligible sample spoils the hold as another button does.
            self.hold.store(if reached || !eligible { SPENT } else { count + 1 }, Ordering::Relaxed);
            return reached;
        }
        // Neither down arms the hold. Two thumbs never land on one sample: X or Y alone, for
        // any number of samples, neither counts nor spoils, and the count starts at the first
        // sample with both. Anything else beside X or Y spoils it.
        let next = if held & CHORD == 0 || (held & !CHORD == 0 && chord && count != SPENT) { 0 } else { SPENT };
        self.hold.store(next, Ordering::Relaxed);
        if !down || was_down || held & A != 0 { return false; }
        eligible()
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    fn online() -> TopInput {
        TopInput { focused: true, enabled: true, tile: 4,
            dashboard_closed: true, popup_idle: true, decision: -1 }
    }

    #[test]
    fn one_new_press_per_switch_including_after_scene_return() {
        let button = ServiceButton::new();
        let top = online();
        assert!(!button.pressed(L3, true, || top.accepts_switch(|| true)));
        assert!(!button.pressed(0, true, || top.accepts_switch(|| true)));
        assert!(button.pressed(L3, true, || top.accepts_switch(|| true)));
        assert!(!button.pressed(L3, true, || top.accepts_switch(|| true)));
        button.retire();
        assert!(!button.pressed(L3, true, || top.accepts_switch(|| true)));
        assert!(!button.pressed(0, true, || top.accepts_switch(|| true)));
        assert!(button.pressed(L3, true, || top.accepts_switch(|| true)));
    }

    #[test]
    fn rejected_edges_do_not_follow_focus_or_dialogs() {
        for inactive in [
            TopInput { focused: false, ..online() },
            TopInput { enabled: false, ..online() }, TopInput { tile: 5, ..online() },
            TopInput { dashboard_closed: false, ..online() },
            TopInput { popup_idle: false, ..online() }, TopInput { decision: 4, ..online() },
        ] {
            let button = ServiceButton::new();
            assert!(!button.pressed(0, true, || online().accepts_switch(|| true)));
            assert!(!button.pressed(L3, true, || inactive.accepts_switch(|| true)));
            assert!(!button.pressed(L3, true, || online().accepts_switch(|| true)));
        }
    }

    #[test]
    fn held_through_dismissal_requires_a_new_press() {
        let button = ServiceButton::new();
        assert!(!button.pressed(0, true, || true));
        // The getter never ran while the popup was onscreen.
        button.consume(L3);
        assert!(!button.pressed(L3, true, || true));
        assert!(!button.pressed(0, true, || true));
        assert!(button.pressed(L3, true, || true));
        button.consume(0);
        assert!(button.pressed(L3, true, || true));
    }

    #[test]
    fn pending_entry_discards_the_edge() {
        let button = ServiceButton::new();
        assert!(!button.pressed(0, true, || true));
        assert!(!button.pressed(L3, true, || online().accepts_switch(|| false)));
        assert!(!button.pressed(L3, true, || online().accepts_switch(|| true)));
    }

    #[test]
    fn native_confirm_has_priority_even_before_a_decision_is_written() {
        let button = ServiceButton::new();
        assert!(!button.pressed(0, true, || online().accepts_switch(|| true)));
        assert!(!button.pressed(A | L3, true, || online().accepts_switch(|| true)));
        assert!(!button.pressed(L3, true, || online().accepts_switch(|| true)));
    }

    /// Samples of one input in a row; the answers of each.
    fn hold(button: &ServiceButton, held: u64, samples: u32, top: TopInput) -> Vec<bool> {
        (0..samples).map(|_| button.pressed(held, true, || top.accepts_switch(|| true))).collect()
    }

    fn armed() -> ServiceButton {
        let button = ServiceButton::new();
        assert!(!button.pressed(0, true, || true));
        button
    }

    #[test]
    fn x_and_y_held_alone_switch_once_at_half_a_second() {
        let button = armed();
        let fired = hold(&button, CHORD, HOLD_SAMPLES + 90, online());
        assert_eq!(fired.iter().position(|fired| *fired), Some(HOLD_SAMPLES as usize - 1));
        assert_eq!(fired.iter().filter(|fired| **fired).count(), 1, "held on: one switch");
        // Letting one of the two go is not a release; both up is.
        assert!(hold(&button, X, 5, online()).iter().all(|fired| !fired));
        assert!(hold(&button, CHORD, HOLD_SAMPLES + 5, online()).iter().all(|fired| !fired));
        assert!(!button.pressed(0, true, || true));
        assert_eq!(hold(&button, CHORD, HOLD_SAMPLES, online()).iter().filter(|fired| **fired).count(), 1);
    }

    #[test]
    fn a_shorter_hold_starts_over_and_a_staggered_press_counts_from_both_down() {
        let button = armed();
        assert!(hold(&button, CHORD, HOLD_SAMPLES - 1, online()).iter().all(|fired| !fired));
        // One of the two let go and pressed again: the half second starts over.
        assert!(hold(&button, Y, 1, online()).iter().all(|fired| !fired));
        let fired = hold(&button, CHORD, HOLD_SAMPLES, online());
        assert_eq!(fired.iter().position(|fired| *fired), Some(HOLD_SAMPLES as usize - 1));
        // Two thumbs never go down in the same sample. Either order, a few samples or many
        // apart: the half second is counted from the first sample with both down.
        for (first, apart) in [(X, 1), (Y, 1), (X, 4), (Y, 4), (X, 3 * HOLD_SAMPLES), (Y, 3 * HOLD_SAMPLES)] {
            let button = armed();
            assert!(hold(&button, first, apart, online()).iter().all(|fired| !fired));
            let fired = hold(&button, CHORD, HOLD_SAMPLES, online());
            assert_eq!(fired.iter().position(|fired| *fired), Some(HOLD_SAMPLES as usize - 1), "{first:#x} {apart}");
            // Let go one after the other: no second request.
            assert!(hold(&button, first, 4, online()).iter().all(|fired| !fired));
            assert!(!button.pressed(0, true, || true));
        }
        // The one pressed first is not checked for eligibility; the samples with both are.
        let button = armed();
        assert!(!button.pressed(X, true, || false));
        assert_eq!(hold(&button, CHORD, HOLD_SAMPLES, online()).iter().filter(|fired| **fired).count(), 1);
    }

    #[test]
    fn any_other_button_or_direction_spoils_the_hold_until_x_and_y_are_up() {
        const DOWN: u64 = 1 << 15;
        const STICK_UP: u64 = 1 << 17;
        const R: u64 = 1 << 7;
        for other in [A, 2, 1 << 5, 1 << 6, R, 1 << 8, 1 << 9, 1 << 8 | 1 << 9, 1 << 10, DOWN, STICK_UP, 1 << 21] {
            // Beside X and Y from the start.
            let button = armed();
            assert!(hold(&button, CHORD | other, 2 * HOLD_SAMPLES, online()).iter().all(|fired| !fired), "{other:#x}");
            assert!(hold(&button, CHORD, 2 * HOLD_SAMPLES, online()).iter().all(|fired| !fired), "{other:#x}");
            // Pressed during the hold.
            let button = armed();
            assert!(hold(&button, CHORD, HOLD_SAMPLES - 2, online()).iter().all(|fired| !fired));
            assert!(!button.pressed(CHORD | other, true, || online().accepts_switch(|| true)), "{other:#x}");
            assert!(hold(&button, CHORD, 2 * HOLD_SAMPLES, online()).iter().all(|fired| !fired), "{other:#x}");
            // Held first, X and Y added, the other let go: still spoiled.
            let button = armed();
            assert!(!button.pressed(other, true, || true));
            assert!(!button.pressed(other | X, true, || true));
            assert!(hold(&button, CHORD, 2 * HOLD_SAMPLES, online()).iter().all(|fired| !fired), "{other:#x}");
        }
    }

    #[test]
    fn a_hold_never_switches_where_l3_would_not() {
        for inactive in [
            TopInput { focused: false, ..online() },
            TopInput { enabled: false, ..online() }, TopInput { tile: 5, ..online() },
            TopInput { dashboard_closed: false, ..online() },
            TopInput { popup_idle: false, ..online() }, TopInput { decision: 4, ..online() },
        ] {
            let button = armed();
            assert!(hold(&button, CHORD, 2 * HOLD_SAMPLES, inactive).iter().all(|fired| !fired));
            // The same hold going on after Main is eligible again: nothing.
            assert!(hold(&button, CHORD, 2 * HOLD_SAMPLES, online()).iter().all(|fired| !fired));
            // One ineligible sample in the middle spoils it too.
            let button = armed();
            assert!(hold(&button, CHORD, 10, online()).iter().all(|fired| !fired));
            assert!(hold(&button, CHORD, 1, inactive).iter().all(|fired| !fired));
            assert!(hold(&button, CHORD, 2 * HOLD_SAMPLES, online()).iter().all(|fired| !fired));
        }
        // Main not yet settled, as for an L3 edge.
        let button = armed();
        assert!((0..2 * HOLD_SAMPLES).all(|_| !button.pressed(CHORD, true, || online().accepts_switch(|| false))));
    }

    #[test]
    fn x_and_y_held_into_main_or_through_a_dismissal_need_a_release() {
        // New: nothing has been seen up yet.
        let button = ServiceButton::new();
        assert!(hold(&button, CHORD, 2 * HOLD_SAMPLES, online()).iter().all(|fired| !fired));
        // The getter never ran while a popup was onscreen.
        let button = armed();
        assert!(hold(&button, CHORD, 10, online()).iter().all(|fired| !fired));
        button.consume(CHORD);
        assert!(hold(&button, CHORD, 2 * HOLD_SAMPLES, online()).iter().all(|fired| !fired));
        button.consume(0);
        assert_eq!(hold(&button, CHORD, HOLD_SAMPLES, online()).iter().filter(|fired| **fired).count(), 1);
        button.retire();
        assert!(hold(&button, CHORD, 2 * HOLD_SAMPLES, online()).iter().all(|fired| !fired));
    }

    #[test]
    fn the_card_file_can_switch_the_hold_off_and_l3_stays() {
        let button = armed();
        assert!((0..3 * HOLD_SAMPLES).all(|_| !button.pressed(CHORD, false, || true)));
        assert!(!button.pressed(0, false, || true));
        assert!(button.pressed(L3, false, || online().accepts_switch(|| true)));
    }

    #[test]
    fn l3_is_as_before_beside_the_hold_and_one_sample_makes_one_request() {
        let button = armed();
        // L3 during a hold spoils the hold and is its own single press.
        assert!(hold(&button, CHORD, HOLD_SAMPLES - 1, online()).iter().all(|fired| !fired));
        assert!(button.pressed(CHORD | L3, true, || online().accepts_switch(|| true)));
        assert!(hold(&button, CHORD | L3, 2 * HOLD_SAMPLES, online()).iter().all(|fired| !fired));
        assert!(hold(&button, CHORD, 2 * HOLD_SAMPLES, online()).iter().all(|fired| !fired));
        // X held does not stop L3.
        let button = armed();
        assert!(button.pressed(X | L3, true, || online().accepts_switch(|| true)));
    }
}