pub(super) const IDLE: u8 = 0;
pub(super) const PREPARED: u8 = 1;
pub(super) const ATTACHED: u8 = 2;
pub(super) const RETURNING: u8 = 3;
pub(super) const RESTORED: u8 = 4;
pub(super) const UNCERTAIN: u8 = 5;
pub(super) const REFUSED: u8 = 6;
// The first image of a key waits for a copy of the ordinary image, then for its commit.
pub(super) const SEEDING: u8 = 7;
pub(super) const SEED_TAKEN: u8 = 8;

pub(super) fn reservation_ready(phase: u8) -> bool {
    phase == ATTACHED
}

pub(super) fn wants_attach(phase: u8, _owner: u64, _decision: u64) -> bool {
    phase == PREPARED
}

// The working image is the ordinary one until ATTACHED, so SEEDING does not own it.
pub(super) fn owns_image_in(phase: u8) -> bool {
    matches!(phase, ATTACHED | RETURNING | UNCERTAIN)
}

pub(super) fn needs_frame_in(phase: u8) -> bool {
    matches!(phase, PREPARED | SEEDING | RETURNING)
}

// A failed seed has never owned native memory or submitted a private job. A pending
// journal still prevents private re-entry until cold recovery. Keep the existing
// fail-closed phase for a settlement error after an image could have been attached.
pub(super) fn settlement_phase(awaiting_seed: bool, settled: bool) -> u8 {
    if settled || awaiting_seed { IDLE } else { UNCERTAIN }
}

// A writer failure keeps input held but cannot authorize another PARK.
pub(super) fn returning_with_native(phase: u8, native_owned: bool) -> bool {
    phase == RETURNING && native_owned
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::form_input::{Action, FormRequests};

    #[test]
    fn offline_save_preparation_admits_only_the_service_worker() {
        for phase in [IDLE, REFUSED, SEEDING, SEED_TAKEN, RETURNING, RESTORED, UNCERTAIN] {
            assert!(!reservation_ready(phase));
            assert!(!wants_attach(phase, 7, 7));
        }
        assert!(reservation_ready(PREPARED));
        assert!(reservation_ready(ATTACHED));
        assert!(!owns_image_in(PREPARED));
        assert!(!wants_attach(PREPARED, 0, 0));
        assert!(!wants_attach(PREPARED, 7, 8));
        assert!(!wants_attach(PREPARED, 7, (1 << 32) | 7));
        assert!(wants_attach(PREPARED, 7, 7));
        assert!(!wants_attach(ATTACHED, 7, 7));
    }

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

    #[test]
    fn only_an_uncommitted_seed_can_release_the_view_after_settlement_failure() {
        assert_eq!(settlement_phase(true, false), IDLE);
        assert_eq!(settlement_phase(false, false), UNCERTAIN);
        assert!(owns_image_in(settlement_phase(false, false)));
        assert_eq!(settlement_phase(false, true), IDLE);
    }

    #[test]
    fn seeding_needs_a_frame_but_does_not_own_the_image() {
        assert!(needs_frame_in(SEEDING));
        assert!(!owns_image_in(SEEDING));
        assert!(!needs_frame_in(SEED_TAKEN));
        assert!(!owns_image_in(SEED_TAKEN));
        assert!(needs_frame_in(PREPARED) && needs_frame_in(RETURNING));
        assert!(owns_image_in(ATTACHED) && !owns_image_in(PREPARED));
    }
}
