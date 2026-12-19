//! Login provenance remains tied to the native job across return to Stock.
use super::AccountScope;
use std::sync::{
    atomic::{AtomicPtr, AtomicU64, AtomicUsize, Ordering},
    Mutex,
};

pub(super) fn dispatch<T>(
    selected: bool,
    original: impl FnOnce() -> T,
    adapter: impl FnOnce() -> T,
) -> T {
    if selected { adapter() } else { original() }
}

pub(super) const CAPACITY: usize = 16;

struct Job {
    address: usize,
    scope: AccountScope,
    revision: u64,
}

// Keep the full-refusal counter at LOGINS + 0 for exact-release receipts.
#[repr(C)]
pub(super) struct LoginOrigins {
    refused_full: AtomicU64,
    jobs: Mutex<Vec<Option<Job>>>,
    revision: AtomicU64,
}

impl LoginOrigins {
    pub(super) const fn new() -> Self {
        Self {
            jobs: Mutex::new(Vec::new()),
            revision: AtomicU64::new(0),
            refused_full: AtomicU64::new(0),
        }
    }

    pub(super) fn warm(&self) -> bool {
        let Ok(mut jobs) = self.jobs.lock() else { return false };
        if jobs.len() == CAPACITY { return true; }
        if jobs.try_reserve_exact(CAPACITY).is_err() { return false; }
        jobs.resize_with(CAPACITY, || None);
        true
    }

    pub(super) fn publish(&self, address: usize, scope: AccountScope) {
        let Ok(mut jobs) = self.jobs.try_lock() else {
            // An unrecorded constructor can reuse an older job address.
            self.revision.fetch_add(1, Ordering::AcqRel);
            return;
        };
        let revision = self.revision.load(Ordering::Acquire);
        let entry = Job { address, scope, revision };
        let existing = jobs.iter().position(|slot| {
            slot.as_ref().is_some_and(|job| job.address == address)
        });
        let slot = existing.or_else(|| {
            jobs.iter().position(|slot| slot.as_ref().is_none_or(|job| job.revision != revision))
        });
        if let Some(index) = slot {
            jobs[index] = Some(entry);
        } else if jobs.len() == CAPACITY {
            self.refused_full.fetch_add(1, Ordering::Relaxed);
        }
    }

    pub(super) fn forget(&self, address: usize) {
        if let Ok(mut jobs) = self.jobs.try_lock() {
            if let Some(slot) = jobs.iter_mut().find(|slot| {
                slot.as_ref().is_some_and(|job| job.address == address)
            }) {
                *slot = None;
            }
        } else {
            self.revision.fetch_add(1, Ordering::AcqRel);
        }
    }

    pub(super) fn find(&self, address: usize) -> Option<(usize, AccountScope)> {
        let jobs = self.jobs.try_lock().ok()?;
        let revision = self.revision.load(Ordering::Acquire);
        jobs.iter().enumerate().find_map(|(index, slot)| {
            let job = slot.as_ref()?;
            (job.address == address && job.revision == revision).then_some((index, job.scope))
        })
    }
}

// Indexed by the already-reserved native job slot. Only the synchronous
// invoking game thread may read its borrowed pointer. Destructors do not clear
// it; the borrowing call clears it atomically before dropping its scratch.
pub(super) struct Scratch<T> {
    thread: AtomicUsize,
    value: AtomicPtr<T>,
}

impl<T> Scratch<T> {
    pub(super) const fn new() -> Self {
        Self {
            thread: AtomicUsize::new(0),
            value: AtomicPtr::new(std::ptr::null_mut()),
        }
    }

    pub(super) fn hold<'a>(&'a self, thread: usize, value: &'a T) -> Option<ScratchHold<'a, T>> {
        if thread == 0 || self.thread.compare_exchange(0, thread, Ordering::AcqRel, Ordering::Acquire).is_err() {
            return None;
        }
        self.value.store(std::ptr::from_ref(value).cast_mut(), Ordering::Release);
        Some(ScratchHold { slot: self, value })
    }

    pub(super) fn pointer(&self, thread: usize) -> Option<*const T> {
        if thread == 0 || self.thread.load(Ordering::Acquire) != thread {
            return None;
        }
        let value = self.value.load(Ordering::Acquire);
        (!value.is_null()).then_some(value.cast_const())
    }
}

pub(super) struct ScratchHold<'a, T> {
    slot: &'a Scratch<T>,
    value: &'a T,
}

impl<T> Drop for ScratchHold<'_, T> {
    fn drop(&mut self) {
        let _ = self.slot.value.compare_exchange(
            std::ptr::from_ref(self.value).cast_mut(),
            std::ptr::null_mut(),
            Ordering::AcqRel,
            Ordering::Acquire,
        );
        self.slot.thread.store(0, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cold_adapter_returns_the_native_result_without_selecting_private_work() {
        let native = |arg| {
            assert_eq!(arg, 13);
            -107
        };
        assert_eq!(dispatch(false, || native(13), || panic!("cold adapter called")), -107);
        assert_eq!(dispatch(true, || panic!("native bypassed selected adapter"), || 3), 3);
    }

    #[test]
    fn pre_selection_job_is_unbound_after_activation() {
        let origins = LoginOrigins::new();
        assert!(origins.warm());
        dispatch(false, || (), || origins.publish(13, AccountScope::Stock));
        assert!(origins.find(13).is_none());
        origins.publish(29, AccountScope::Stock);
        assert!(matches!(origins.find(29), Some((_, AccountScope::Stock))));
    }

    #[test]
    fn a_contended_reused_login_address_cannot_fall_through_to_stock() {
        let origins = LoginOrigins::new();
        assert!(origins.warm());
        origins.publish(13, AccountScope::Stock);
        let locked = origins.jobs.lock().unwrap();
        assert!(origins.find(13).is_none());
        origins.publish(13, AccountScope::Closed);
        drop(locked);
        assert!(origins.find(13).is_none());
        origins.publish(13, AccountScope::Closed);
        assert!(matches!(origins.find(13), Some((_, AccountScope::Closed))));
        let locked = origins.jobs.lock().unwrap();
        origins.forget(13);
        drop(locked);
        assert!(origins.find(13).is_none());
        origins.publish(13, AccountScope::Stock);
        assert!(matches!(origins.find(13), Some((_, AccountScope::Stock))));
        origins.forget(13);
        assert!(origins.find(13).is_none());
    }

    #[test]
    fn capacity_refuses_the_seventeenth_job_without_rebinding_any_owner() {
        let origins = LoginOrigins::new();
        origins.publish(99, AccountScope::Closed);
        assert!(origins.find(99).is_none());
        assert!(origins.warm());
        for address in 1..=CAPACITY {
            origins.publish(address, AccountScope::Stock);
        }
        origins.publish(CAPACITY + 1, AccountScope::Closed);
        assert!(origins.find(CAPACITY + 1).is_none());
        assert_eq!(origins.refused_full.load(Ordering::Relaxed), 1);
        for address in 1..=CAPACITY {
            assert!(matches!(origins.find(address), Some((_, AccountScope::Stock))));
        }
        origins.forget(3);
        origins.publish(CAPACITY + 1, AccountScope::Closed);
        assert!(matches!(origins.find(CAPACITY + 1), Some((2, AccountScope::Closed))));
    }

    #[test]
    fn scratch_is_available_only_to_the_live_call_thread() {
        let slot = Scratch::new();
        let stack_value = 41u64;
        {
            let _hold = slot.hold(3, &stack_value).unwrap();
            assert!(slot.hold(7, &stack_value).is_none());
            assert!(slot.pointer(7).is_none());
            assert_eq!(slot.pointer(3), Some(std::ptr::from_ref(&stack_value)));
        }
        assert!(slot.pointer(3).is_none());
        assert!(slot.hold(7, &stack_value).is_some());
    }
}
