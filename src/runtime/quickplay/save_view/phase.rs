use crate::relay::quickplay::service::switching::Deadline;
use std::sync::atomic::{AtomicU64, Ordering::{AcqRel, Acquire, Release}};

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
    matches!(phase, PREPARED | ATTACHED)
}

pub(super) fn wants_attach(phase: u8, owner: u64, decision: u64) -> bool {
    phase == PREPARED && owner != 0 && owner == decision
}

/// One real Online decision, held until the save callback can borrow both native buffers.
pub(super) struct Decision {
    owner: AtomicU64,
    deadline: Deadline,
}

impl Decision {
    pub(super) const fn new() -> Self {
        Self { owner: AtomicU64::new(0), deadline: Deadline::new() }
    }

    pub(super) fn owner(&self) -> u64 { self.owner.load(Acquire) }

    pub(super) fn request(&self, owner: u64, now: u64) {
        self.deadline.start(now);
        self.owner.store(owner, Release);
    }

    pub(super) fn cancel(&self) { self.owner.store(0, Release); }

    /// None: the idle frame is still needed. Only the same, still focused visit may enter.
    pub(super) fn resume(&self, live: Option<u64>, phase: u8, now: u64) -> Option<bool> {
        let owner = self.owner();
        if owner == 0 { return Some(false); }
        let current = live == Some(owner)
            && matches!(self.deadline.banner(now), Some(crate::dashboard_layout::BannerMode::Pending));
        if current && phase == PREPARED { return None; }
        let consumed = self.owner.compare_exchange(owner, 0, AcqRel, Acquire).is_ok();
        Some(consumed && current && phase == ATTACHED)
    }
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
    fn offline_save_only_the_same_live_decision_enters_once_after_attach() {
        let press = Decision::new();
        press.request(7, 10);
        assert_eq!(press.resume(Some(7), PREPARED, 11), None);
        assert!(wants_attach(PREPARED, 7, press.owner()));
        assert_eq!(press.resume(Some(7), ATTACHED, 12), Some(true));
        assert_eq!(press.resume(Some(7), ATTACHED, 13), Some(false));
        for (live, phase, now) in [(None, ATTACHED, 13), (Some(8), ATTACHED, 14),
            (Some(7), RETURNING, 15), (Some(7), REFUSED, 16), (Some(7), PREPARED, 300_000_000)] {
            press.request(7, 10);
            assert_eq!(press.resume(live, phase, now), Some(false));
            assert_eq!(press.owner(), 0);
        }
        press.request(7, 20);
        press.cancel();
        assert!(!wants_attach(PREPARED, 7, press.owner()));
        assert_eq!(press.resume(Some(7), ATTACHED, 21), Some(false));
    }

    #[test]
    fn offline_save_native_callbacks_do_not_take_worker_readiness_for_attachment() {
        let entry = include_str!("../../quickplay.rs");
        let scope = entry.split_once("fn service_scope()").unwrap().1.split_once("fn native_scope()").unwrap().0;
        assert!(scope.contains("NATIVE.load(") && scope.contains("&& storage_permits(key)"));
        let storage = entry.split_once("fn storage_permits(").unwrap().1.split_once("fn worker_permitted(").unwrap().0;
        assert!(storage.contains("is_some_and(save_view::attached)") && !storage.contains("save_view::prepared"));
        let decision = entry.split_once("fn take_native_for(").unwrap().1.split_once("fn resume_online_decision(").unwrap().0;
        assert!(decision.find("!storage_permits(key)").unwrap() < decision.find("park::take_native(key)").unwrap());
        assert_eq!(entry.matches("save_view::request_entry(").count(), 1);
        assert!(decision.contains("save_view::request_entry(bound)"));
        let view = include_str!("../save_view.rs");
        assert_eq!(view.matches(".attach(").count(), 1);
        assert!(view.find("if wants_attach(phase, view.binding.service().key(), DECISION.owner())").unwrap()
            < view.find(".attach(").unwrap());
    }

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
