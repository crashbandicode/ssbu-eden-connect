//! Only the old OpenSmash generation may move a developer teardown forward.
//! Its route remains usable for native logout until the existing forwarder drains.
use std::sync::atomic::{AtomicU64, Ordering::{Acquire, AcqRel}};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Phase { Requested = 1, Running, Drained, Leave, Left, Failed }

pub(super) fn same_job(old_manager: usize, callback_manager: usize, stage: u32, published: u32, reported: u32) -> bool {
    old_manager != 0 && callback_manager == old_manager && stage == 6 && published != 0 && reported == published
}

pub(crate) struct Transition(AtomicU64);

impl Transition {
    pub(super) const fn new() -> Self { Self(AtomicU64::new(0)) }

    fn word(key: u32, phase: Phase) -> u64 { (phase as u64) << 32 | u64::from(key) }

    pub(super) fn busy(&self) -> bool { self.0.load(Acquire) != 0 }

    // A command awaiting the game's UI decision has no effect on existing I/O.
    pub(super) fn draining(&self) -> bool { self.0.load(Acquire) >> 32 > Phase::Requested as u64 }

    pub(super) fn owner(&self, phase: Phase) -> Option<u32> {
        let word = self.0.load(Acquire);
        (word >> 32 == phase as u64).then_some(word as u32)
    }

    fn request(&self, key: u32, at_main: bool) -> bool {
        key != 0 && at_main && self.0.compare_exchange(0, Self::word(key, Phase::Requested), AcqRel, Acquire).is_ok()
    }

    pub(super) fn advance(&self, key: u32, from: Phase, to: Phase) -> bool {
        self.0.compare_exchange(Self::word(key, from), Self::word(key, to), AcqRel, Acquire).is_ok()
    }

    fn reset(&self, key: u32, from: Phase) -> bool {
        self.0.compare_exchange(Self::word(key, from), 0, AcqRel, Acquire).is_ok()
    }

    pub(super) fn fail(&self, key: u64) {
        let Ok(key) = u32::try_from(key) else { return };
        let _ = self.0.fetch_update(AcqRel, Acquire, |old| {
            (old != 0 && old as u32 == key && old != Self::word(key, Phase::Left))
                .then_some(Self::word(key, Phase::Failed))
        });
    }
}

#[cfg(target_os = "switch")]
mod active {
    use super::{Phase::*, Transition};
    use crate::runtime::{editor, local_scene, quickplay::{teardown_native, NATIVE, READY, SELECTED}};
    use std::sync::atomic::Ordering::{Acquire, AcqRel};

    pub(in crate::runtime) static STATE: Transition = Transition::new();

    fn old_at_main(key: u32) -> bool {
        let owner = u64::from(key);
        local_scene::main_menu() && NATIVE.load(Acquire) == owner && READY.load(Acquire) == owner
            && SELECTED.load(Acquire) == owner
    }

    pub(in crate::runtime) fn request() {
        let Ok(key) = u32::try_from(NATIVE.load(Acquire)) else { return };
        if !old_at_main(key) { return; }
        if !STATE.request(key, true) && running() == Some(key) {
            teardown_native::duplicate(key);
        }
    }

    pub(in crate::runtime) fn requested() -> Option<u32> { STATE.owner(Requested) }
    pub(in crate::runtime) fn running() -> Option<u32> { STATE.owner(Running) }

    pub(in crate::runtime) fn reject(key: u32) { STATE.reset(key, Requested); }

    pub(in crate::runtime) fn start(key: u32) -> bool {
        if !old_at_main(key) {
            STATE.reset(key, Requested);
            return false;
        }
        STATE.advance(key, Requested, Running)
    }

    pub(in crate::runtime) fn complete(key: u32, success: bool) {
        if STATE.advance(key, Running, if success { Drained } else { Failed }) && !success {
            // The normal account and socket adapters already fail closed when
            // their selection no longer owns the native generation.
            let _ = SELECTED.compare_exchange(u64::from(key), 0, AcqRel, Acquire);
        }
    }

    // The editor calls this after dropping the entry, closing all forwarders,
    // joining the lease thread and withdrawing the visit's account.
    pub(in crate::runtime) fn retired(owner: u64) {
        let Ok(key) = u32::try_from(owner) else { return };
        if STATE.owner(Left) == Some(key) {
            let _ = NATIVE.compare_exchange(owner, 0, AcqRel, Acquire);
            editor::close();
            STATE.reset(key, Left);
        }
    }
}

#[cfg(target_os = "switch")]
pub(in crate::runtime) use active::*;

#[cfg(test)]
mod tests {
    use super::{same_job, Phase::*, Transition};

    #[test]
    fn untied_logout_callbacks_cannot_acknowledge_the_current_job() {
        assert!(same_job(10, 10, 6, 12, 12));
        for (manager, callback, stage, published, reported) in [
            (0, 0, 6, 12, 12), (10, 8, 6, 12, 12), (10, 10, 6, 12, 11),
            (10, 10, 6, 0, 0), (10, 10, 9, 12, 12),
        ] {
            assert!(!same_job(manager, callback, stage, published, reported));
        }
    }

    #[test]
    fn open_and_duplicate_requests_do_not_start_work() {
        let change = Transition::new();
        assert!(!change.request(0, true));
        assert!(!change.request(7, false));
        assert!(!change.busy());
        assert!(change.request(7, true));
        assert!(!change.draining());
        assert!(change.reset(7, Requested)); // A command rejected on native Online is consumed.
        assert!(!change.advance(7, Requested, Running));
        assert!(change.request(7, true));
        assert!(!change.request(7, true));
        assert!(change.advance(7, Requested, Running));
        assert!(!change.request(7, true));
        assert!(change.draining());
        assert_eq!(change.owner(Running), Some(7));
        assert!(!change.advance(7, Requested, Running));
    }

    #[test]
    fn healthy_retirement_is_generation_scoped() {
        let change = Transition::new();
        assert!(change.request(8, true));
        for (from, to) in [(Requested, Running), (Running, Drained), (Drained, Leave), (Leave, Left)] {
            assert!(!change.advance(7, from, to));
            assert!(change.advance(8, from, to));
            assert!(!change.request(9, true));
        }
        change.fail(8);
        assert!(!change.reset(7, Left));
        assert!(change.reset(8, Left));
        assert!(change.request(9, true));
        change.fail(8);
        assert_eq!(change.owner(Requested), Some(9));
    }

    #[test]
    fn failure_seals_both_paths_against_late_completion() {
        for failed_at in [Requested, Running, Drained, Leave] {
            let change = Transition::new();
            assert!(change.request(11, true));
            for (from, to) in [(Requested, Running), (Running, Drained), (Drained, Leave)] {
                if from == failed_at { break; }
                assert!(change.advance(11, from, to));
            }
            change.fail(11);
            assert_eq!(change.owner(Failed), Some(11));
            assert!(!change.request(12, true));
            assert!(!change.advance(11, Running, Drained));
            assert!(!change.reset(11, Left));
        }
    }
}
