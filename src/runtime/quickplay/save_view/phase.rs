pub(super) const IDLE: u8 = 0;
pub(super) const PREPARED: u8 = 1;
pub(super) const ATTACHED: u8 = 2;
pub(super) const RETURNING: u8 = 3;
pub(super) const RESTORED: u8 = 4;
pub(super) const UNCERTAIN: u8 = 5;
pub(super) const REFUSED: u8 = 6;

// A writer failure keeps input held but cannot authorize another PARK.
pub(super) fn returning_with_native(phase: u8, native_owned: bool) -> bool {
    phase == RETURNING && native_owned
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::form_input::{Action, FormRequests};

    #[test]
    fn an_uncertain_save_keeps_l3_queued_even_with_native_at_main() {
        let q = FormRequests::new();
        assert!(q.post(7, Action::NextService));
        // The editor still holds input after a write fails during RETURNING.
        assert_eq!(q.take_next(true, returning_with_native(UNCERTAIN, true), true), None);
        assert_eq!(q.take(), Some((7, Action::NextService as u8)));
        for phase in [IDLE, PREPARED, ATTACHED, RESTORED, UNCERTAIN, REFUSED] {
            assert!(!returning_with_native(phase, true));
        }
        assert!(!returning_with_native(RETURNING, false));
        assert!(returning_with_native(RETURNING, true));
    }
}
