//! Private WebSocket work from native scheduling through return of its original runnable.
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::{Acquire, AcqRel, Relaxed, Release}};

struct Slot {
    // Zero is free. Retail's naturally aligned object pointer is pending;
    // its low bit is set once the runnable has claimed it.
    object: AtomicUsize,
    key: AtomicU64,
    thread: AtomicUsize,
    client: AtomicUsize,
}

pub(super) struct WebSockets([Slot; 4]);

impl WebSockets {
    pub(super) const fn new() -> Self {
        Self([const { Slot {
            object: AtomicUsize::new(0), key: AtomicU64::new(0),
            thread: AtomicUsize::new(0), client: AtomicUsize::new(0),
        } }; 4])
    }

    // The native scheduler holds this object's guard across the callback store
    // and start result (+224070..+22444c). Different objects can reserve in parallel.
    pub(super) fn schedule(&self, object: usize, key: u64) -> bool {
        if object == 0 || self.0.iter().any(|s| s.object.load(Acquire) & !1 == object) {
            return false;
        }
        for slot in &self.0 {
            if slot.object.compare_exchange(0, object, AcqRel, Relaxed).is_ok() {
                slot.key.store(key, Release);
                return true;
            }
        }
        false
    }

    pub(super) fn failed_start(&self, object: usize) {
        if object != 0 {
            for slot in &self.0 {
                if slot.object.compare_exchange(object, 0, AcqRel, Relaxed).is_ok() {
                    break;
                }
            }
        }
    }

    pub(super) fn run(&self, object: usize, thread: usize, client: usize,
        admitted: impl FnOnce(u64) -> bool, original: impl FnOnce()) -> bool
    {
        if object == 0 { return false; }
        let Some(slot) = self.0.iter().find(|s|
            s.object.compare_exchange(object, object | 1, AcqRel, Relaxed).is_ok()
        ) else { return false };
        let valid = thread != 0 && client != 0 && admitted(slot.key.load(Acquire));
        if valid {
            slot.client.store(client, Relaxed);
            slot.thread.store(thread, Release);
            original();
            slot.thread.store(0, Relaxed);
        }
        slot.object.store(0, Release);
        valid
    }

    // Only the running title thread looks up its own identity. It cannot finish
    // the original callback (and release the slot) during this synchronous call.
    pub(super) fn current(&self, thread: usize) -> Option<(u64, usize)> {
        if thread == 0 { return None; }
        let slot = self.0.iter().find(|s| s.thread.load(Acquire) == thread)?;
        Some((slot.key.load(Relaxed), slot.client.load(Relaxed)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn old_visit_belongs_to_running_thread_until_its_original_returns() {
        let jobs = WebSockets::new();
        let admitted = AtomicU64::new(7);
        assert!(jobs.schedule(0x20, 7));
        assert!(jobs.run(0x20, 10, 80, |key| key == admitted.load(Acquire), || {
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    admitted.store(8, Release);
                    jobs.failed_start(0x20);
                    assert!(!jobs.schedule(0x20, 8));
                    assert_eq!(jobs.current(11), None);
                });
            });
            assert_eq!(jobs.current(10), Some((7, 80)));
            assert_ne!(jobs.current(10).unwrap().0, admitted.load(Acquire));
        }));
        assert_eq!(jobs.current(10), None);
        assert!(jobs.schedule(0x20, 8));
        assert!(jobs.run(0x20, 10, 81, |key| key == 8,
            || assert_eq!(jobs.current(10), Some((8, 81)))));
    }

    #[test]
    fn four_pending_jobs_reject_overflow_and_only_matching_failed_or_stale_start_retires() {
        let jobs = WebSockets::new();
        assert!(!jobs.schedule(0, 1));
        for object in [8, 16, 24, 32] { assert!(jobs.schedule(object, 1)); }
        assert!(!jobs.schedule(40, 1));
        jobs.failed_start(16);
        assert!(!jobs.schedule(24, 2));
        assert!(jobs.schedule(40, 2));
        assert!(!jobs.run(16, 10, 80, |_| true, || panic!("failed start ran")));
        assert!(!jobs.run(8, 10, 80, |key| key == 2, || panic!("stale job ran")));
        assert!(jobs.schedule(8, 2));
        for object in [8, 24, 32, 40] {
            let expected = if object == 8 || object == 40 { 2 } else { 1 };
            assert!(jobs.run(object, 10, 80, |key| key == expected,
                || assert_eq!(jobs.current(10), Some((expected, 80)))));
        }
    }
}
