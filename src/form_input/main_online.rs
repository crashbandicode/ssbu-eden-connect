//! Consume an L3 edge once, including presses made while another UI owns input.
use std::sync::atomic::{AtomicBool, Ordering};

pub(crate) const ONLINE_TILE: i32 = 4;
const A: u64 = 1;
const L3: u64 = 1 << 4;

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

pub(crate) struct ServiceButton(AtomicBool);

impl ServiceButton {
    // A held button that brought the user into Main must first be released.
    pub(crate) const fn new() -> Self { Self(AtomicBool::new(true)) }

    pub(crate) fn consume(&self, held: u64) {
        self.0.store(held & L3 != 0, Ordering::Relaxed);
    }

    pub(crate) fn retire(&self) { self.0.store(true, Ordering::Relaxed); }

    // Only the owning native input thread calls this, including ineligible top
    // samples. A held button never becomes a fresh edge when a dialog closes.
    pub(crate) fn pressed(&self, held: u64, eligible: impl FnOnce() -> bool) -> bool {
        let down = held & L3 != 0;
        let was_down = self.0.swap(down, Ordering::Relaxed);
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
        assert!(!button.pressed(L3, || top.accepts_switch(|| true)));
        assert!(!button.pressed(0, || top.accepts_switch(|| true)));
        assert!(button.pressed(L3, || top.accepts_switch(|| true)));
        assert!(!button.pressed(L3, || top.accepts_switch(|| true)));
        button.retire();
        assert!(!button.pressed(L3, || top.accepts_switch(|| true)));
        assert!(!button.pressed(0, || top.accepts_switch(|| true)));
        assert!(button.pressed(L3, || top.accepts_switch(|| true)));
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
            assert!(!button.pressed(0, || online().accepts_switch(|| true)));
            assert!(!button.pressed(L3, || inactive.accepts_switch(|| true)));
            assert!(!button.pressed(L3, || online().accepts_switch(|| true)));
        }
    }

    #[test]
    fn held_through_dismissal_requires_a_new_press() {
        let button = ServiceButton::new();
        assert!(!button.pressed(0, || true));
        // The getter never ran while the popup was onscreen.
        button.consume(L3);
        assert!(!button.pressed(L3, || true));
        assert!(!button.pressed(0, || true));
        assert!(button.pressed(L3, || true));
        button.consume(0);
        assert!(button.pressed(L3, || true));
    }

    #[test]
    fn pending_entry_discards_the_edge() {
        let button = ServiceButton::new();
        assert!(!button.pressed(0, || true));
        assert!(!button.pressed(L3, || online().accepts_switch(|| false)));
        assert!(!button.pressed(L3, || online().accepts_switch(|| true)));
    }

    #[test]
    fn native_confirm_has_priority_even_before_a_decision_is_written() {
        let button = ServiceButton::new();
        assert!(!button.pressed(0, || online().accepts_switch(|| true)));
        assert!(!button.pressed(A | L3, || online().accepts_switch(|| true)));
        assert!(!button.pressed(L3, || online().accepts_switch(|| true)));
    }
}
