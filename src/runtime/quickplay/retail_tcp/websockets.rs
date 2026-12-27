//! NEX WebSocket work from native scheduling through return of its original runnable.
use crate::relay::quickplay::service::{BoundService, ServiceId, ServiceScope};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::{Acquire, AcqRel, Relaxed, Release}};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct ServiceKey(u64);

impl ServiceKey {
    pub(super) fn new(bound: BoundService) -> Self {
        Self(bound.key())
    }

    pub(super) fn fixed(self) -> bool {
        self.0 >> 32 == crate::relay::quickplay::service::ServiceId::EdenNso as u64
    }

    /// The work belongs to a Pando visit.
    pub(super) fn pando(self) -> bool {
        self.0 >> 32 == ServiceId::Pando as u64
    }

    /// The work belongs to a visit whose streams go only to its own routes.
    pub(super) fn routed(self) -> bool {
        self.fixed() || self.pando()
    }

    pub(super) fn matches(self, scope: ServiceScope) -> bool {
        matches!(scope, ServiceScope::Private(bound) if self == Self::new(bound))
    }

    pub(super) fn live(self, scope: ServiceScope, owner: Option<BoundService>) -> bool {
        let Some(owner) = owner else { return false };
        self == Self::new(owner) && match scope {
            ServiceScope::Stock => owner.service == ServiceId::Nintendo,
            ServiceScope::Private(bound) => owner == bound,
            ServiceScope::Closed => false,
        }
    }
}

struct Slot {
    // Zero is free. Retail's naturally aligned object pointer is pending;
    // its low bit is set once the runnable has claimed it.
    object: AtomicUsize,
    key: AtomicU64,
    thread: AtomicUsize,
    client: AtomicUsize,
    context: AtomicUsize,
    connection: AtomicUsize,
    // A running Pando work's pinned stream station + 1; zero is none.
    station: AtomicU64,
}

pub(super) struct WebSockets([Slot; 4]);

impl WebSockets {
    pub(super) const fn new() -> Self {
        Self([const { Slot {
            object: AtomicUsize::new(0), key: AtomicU64::new(0),
            thread: AtomicUsize::new(0), client: AtomicUsize::new(0),
            context: AtomicUsize::new(0), connection: AtomicUsize::new(0),
            station: AtomicU64::new(0),
        } }; 4])
    }

    // The native scheduler holds this object's guard across the callback store
    // and start result (+224070..+22444c). Different objects can reserve in parallel.
    pub(super) fn schedule(&self, object: usize, bound: BoundService, client: usize) -> bool {
        if object == 0 || client == 0 || self.0.iter().any(|s| s.object.load(Acquire) & !1 == object) {
            return false;
        }
        for slot in &self.0 {
            if slot.object.compare_exchange(0, object, AcqRel, Relaxed).is_ok() {
                slot.client.store(client, Relaxed);
                slot.key.store(ServiceKey::new(bound).0, Release);
                return true;
            }
        }
        false
    }

    pub(super) fn drained(&self, bound: BoundService) -> bool {
        self.0.iter().all(|slot| slot.object.load(Acquire) == 0 || slot.key.load(Acquire) != bound.key())
    }

    pub(super) fn failed_start(&self, object: usize) -> Option<usize> {
        if object == 0 { return None; }
        for slot in &self.0 {
            if slot.object.compare_exchange(object, object | 1, AcqRel, Relaxed).is_ok() {
                let client = slot.client.load(Acquire);
                slot.object.store(0, Release);
                return Some(client);
            }
        }
        None
    }

    #[cfg(test)]
    fn run(&self, object: usize, thread: usize, client: usize,
        live: impl FnOnce(ServiceKey) -> bool, original: impl FnOnce()) -> bool
    {
        self.run_and_finish(object, thread, client, live, original, |_| ())
    }

    pub(super) fn run_and_finish(&self, object: usize, thread: usize, client: usize,
        live: impl FnOnce(ServiceKey) -> bool, original: impl FnOnce(), finished: impl FnOnce(usize)) -> bool
    {
        if object == 0 { return false; }
        let Some(slot) = self.0.iter().find(|s|
            s.object.compare_exchange(object, object | 1, AcqRel, Relaxed).is_ok()
        ) else { return false };
        let captured = slot.client.load(Acquire);
        let valid = thread != 0 && client == captured && live(ServiceKey(slot.key.load(Acquire)));
        if valid {
            slot.station.store(0, Relaxed);
            slot.thread.store(thread, Release);
            original();
            slot.thread.store(0, Relaxed);
            slot.station.store(0, Relaxed);
            slot.connection.store(0, Relaxed);
            slot.context.store(0, Relaxed);
        }
        finished(captured);
        slot.object.store(0, Release);
        valid
    }

    // A running native worker holds its runnable object through WS_RUN's return.
    pub(super) fn object(&self, thread: usize) -> Option<usize> {
        let slot = self.0.iter().find(|s| thread != 0 && s.thread.load(Acquire) == thread)?;
        let value = slot.object.load(Acquire);
        (value & 1 != 0).then_some(value & !1)
    }

    pub(super) fn imported_context(&self, thread: usize, context: usize) -> bool {
        let Some(slot) = self.0.iter().find(|s| thread != 0 && s.thread.load(Acquire) == thread)
            else { return false };
        slot.connection.store(0, Relaxed);
        slot.context.store(context, Release);
        context != 0
    }

    pub(super) fn create_connection(&self, thread: usize, context: usize, connection: usize) {
        if let Some(slot) = self.0.iter().find(|s| thread != 0 && s.thread.load(Acquire) == thread) {
            let matches = context != 0 && slot.context.load(Acquire) == context;
            slot.connection.store(if matches { connection } else { 0 }, Release);
        }
    }

    pub(super) fn owns_connection(&self, thread: usize, connection: usize) -> bool {
        thread != 0 && connection != 0 && self.0.iter().any(|s|
            s.thread.load(Acquire) == thread && s.connection.load(Acquire) == connection)
    }

    /// The running work on `thread` pins the stream station its URL named at start.
    pub(super) fn pin_station(&self, thread: usize, station: u32) -> bool {
        let Some(slot) = self.0.iter().find(|s| thread != 0 && s.thread.load(Acquire) == thread) else { return false };
        slot.station.store(u64::from(station) + 1, Release);
        true
    }

    /// The station the running work on `thread` pinned, if any.
    pub(super) fn pinned_station(&self, thread: usize) -> Option<u32> {
        let slot = self.0.iter().find(|s| thread != 0 && s.thread.load(Acquire) == thread)?;
        slot.station.load(Acquire).checked_sub(1).map(|station| station as u32)
    }

    // Only the running title thread looks up its own identity. It cannot finish
    // the original callback (and release the slot) during this synchronous call.
    pub(super) fn current(&self, thread: usize) -> Option<(ServiceKey, usize)> {
        if thread == 0 { return None; }
        let slot = self.0.iter().find(|s| s.thread.load(Acquire) == thread)?;
        Some((ServiceKey(slot.key.load(Relaxed)), slot.client.load(Relaxed)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::num::NonZeroU32;

    fn bound(service: ServiceId, generation: u32) -> BoundService {
        BoundService { service, generation: NonZeroU32::new(generation).unwrap() }
    }

    #[test]
    fn old_visit_belongs_to_running_thread_until_its_original_returns() {
        let jobs = WebSockets::new();
        let old = bound(ServiceId::Internal, 7);
        let next = bound(ServiceId::Internal, 8);
        assert!(jobs.schedule(0x20, old, 80));
        assert!(jobs.run(0x20, 10, 80, |key| key.matches(ServiceScope::Private(old)), || {
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    assert_eq!(jobs.failed_start(0x20), None);
                    assert!(!jobs.schedule(0x20, next, 80));
                    assert_eq!(jobs.current(11), None);
                });
            });
            assert_eq!(jobs.current(10), Some((ServiceKey::new(old), 80)));
            assert!(!jobs.current(10).unwrap().0.matches(ServiceScope::Private(next)));
        }));
        assert_eq!(jobs.current(10), None);
        assert!(jobs.schedule(0x20, next, 81));
        assert!(jobs.run(0x20, 10, 81, |key| key.matches(ServiceScope::Private(next)),
            || assert_eq!(jobs.current(10), Some((ServiceKey::new(next), 81)))));
    }

    #[test]
    fn same_generation_cannot_start_or_connect_work_for_another_service() {
        let jobs = WebSockets::new();
        let old = bound(ServiceId::Internal, 7);
        let other = ServiceScope::Private(bound(ServiceId::OpenSmash, 7));
        assert!(jobs.schedule(8, old, 80));
        assert!(!jobs.run(8, 10, 80, |key| key.matches(other), || panic!("stale runnable started")));
        assert!(jobs.schedule(8, old, 80));
        assert!(jobs.run(8, 10, 80, |key| key.matches(ServiceScope::Private(old)), || {
            let (owner, _) = jobs.current(10).unwrap();
            assert!(owner.matches(ServiceScope::Private(old)));
            assert!(!owner.matches(other));
            assert!(!owner.matches(ServiceScope::Stock));
        }));
    }

    #[test]
    fn tls_connection_belongs_to_the_context_and_running_client() {
        let jobs = WebSockets::new();
        let visit = bound(ServiceId::EdenNso, 3);
        assert!(ServiceKey::new(visit).fixed());
        assert!(jobs.schedule(8, visit, 80));
        assert!(!jobs.drained(visit));
        assert!(jobs.run(8, 10, 80, |key| key.matches(ServiceScope::Private(visit)), || {
            assert_eq!(jobs.object(10), Some(8));
            jobs.create_connection(10, 32, 40);
            assert!(!jobs.owns_connection(10, 40));
            assert!(jobs.imported_context(10, 32));
            jobs.create_connection(10, 32, 40);
            assert!(jobs.owns_connection(10, 40));
            assert!(!jobs.owns_connection(11, 40));
            jobs.create_connection(10, 64, 48);
            assert!(!jobs.owns_connection(10, 40) && !jobs.owns_connection(10, 48));
        }));
        assert!(!jobs.owns_connection(10, 40));
        assert!(jobs.drained(visit));
    }

    #[test]
    fn four_pending_jobs_reject_overflow_and_only_matching_failed_or_stale_start_retires() {
        let jobs = WebSockets::new();
        let first = bound(ServiceId::Internal, 1);
        let second = bound(ServiceId::Internal, 2);
        assert!(!jobs.schedule(0, first, 80));
        for object in [8, 16, 24, 32] { assert!(jobs.schedule(object, first, 80)); }
        assert!(!jobs.schedule(40, first, 80));
        assert_eq!(jobs.failed_start(16), Some(80));
        assert!(!jobs.schedule(24, second, 80));
        assert!(jobs.schedule(40, second, 80));
        assert!(!jobs.run(16, 10, 80, |key| key.matches(ServiceScope::Private(first)), || panic!("failed start ran")));
        assert!(!jobs.run(8, 10, 80, |key| key.matches(ServiceScope::Private(second)), || panic!("stale job ran")));
        assert!(jobs.schedule(8, second, 80));
        for object in [8, 24, 32, 40] {
            let expected = if object == 8 || object == 40 { second } else { first };
            assert!(jobs.run(object, 10, 80, |key| key.matches(ServiceScope::Private(expected)),
                || assert_eq!(jobs.current(10), Some((ServiceKey::new(expected), 80)))));
        }
    }

    #[test]
    fn stock_websocket_keeps_old_generation_across_a_replacement() {
        let jobs = WebSockets::new();
        let old = bound(ServiceId::Nintendo, 1);
        let new = bound(ServiceId::Nintendo, 2);
        assert!(jobs.schedule(8, old, 80));
        assert!(!jobs.drained(old));
        assert!(!jobs.run(8, 10, 80, |key| key.live(ServiceScope::Stock, Some(new)),
            || panic!("old stock work ran for a new generation")));
        assert!(jobs.drained(old));
        assert!(jobs.schedule(8, new, 80));
        assert!(jobs.run(8, 10, 80, |key| key.live(ServiceScope::Stock, Some(new)), || {
            let (key, _) = jobs.current(10).unwrap();
            assert!(!jobs.drained(new));
            assert!(!key.live(ServiceScope::Closed, Some(new)));
            assert!(!key.live(ServiceScope::Stock, Some(old)));
        }));
        assert!(jobs.drained(new));
    }
    #[test]
    fn missing_owner_cannot_rebind_a_scheduled_stock_worker() {
        let jobs = WebSockets::new();
        let old = bound(ServiceId::Nintendo, 1);
        let next = bound(ServiceId::Nintendo, 2);
        assert!(jobs.schedule(8, old, 80));
        assert!(!jobs.drained(old));
        assert!(!jobs.run(8, 10, 80, |key| key.live(ServiceScope::Stock, None),
            || panic!("worker ran while the registry had no owner")));
        assert!(jobs.drained(old));
        assert!(jobs.schedule(8, next, 80));
        assert!(!jobs.run(8, 10, 80, |key| key.live(ServiceScope::Stock, Some(old)),
            || panic!("worker ran with a stale owner")));
    }

    #[test]
    fn a_pinned_station_belongs_to_one_run_of_its_thread() {
        let jobs = WebSockets::new();
        let visit = bound(ServiceId::Pando, 3);
        assert!(!jobs.pin_station(10, 1), "no running work");
        assert!(jobs.schedule(8, visit, 80));
        assert!(jobs.run(8, 10, 80, |key| key.matches(ServiceScope::Private(visit)), || {
            assert_eq!(jobs.pinned_station(10), None);
            assert!(jobs.pin_station(10, 0));
            assert_eq!(jobs.pinned_station(10), Some(0));
            assert!(jobs.pin_station(10, 7));
            assert_eq!(jobs.pinned_station(10), Some(7));
            assert_eq!(jobs.pinned_station(11), None);
            assert!(!jobs.pin_station(0, 1));
        }));
        assert_eq!(jobs.pinned_station(10), None);
        // The next run of the same slot starts unpinned.
        assert!(jobs.schedule(8, visit, 80));
        assert!(jobs.run(8, 10, 80, |key| key.matches(ServiceScope::Private(visit)),
            || assert_eq!(jobs.pinned_station(10), None)));
    }

    #[test]
    fn a_pando_key_is_neither_fixed_nor_any_other_service() {
        let visit = bound(ServiceId::Pando, 3);
        let key = ServiceKey::new(visit);
        assert!(key.pando() && !key.fixed() && key.routed());
        assert!(ServiceKey::new(bound(ServiceId::EdenNso, 3)).routed());
        assert!(key.matches(ServiceScope::Private(visit)));
        assert!(!key.matches(ServiceScope::Private(bound(ServiceId::Pando, 4))));
        for other in [ServiceId::Nintendo, ServiceId::EdenNso, ServiceId::OpenSmash, ServiceId::Internal] {
            assert!(!ServiceKey::new(bound(other, 3)).pando(), "{other:?}");
            assert_eq!(ServiceKey::new(bound(other, 3)).routed(), other == ServiceId::EdenNso, "{other:?}");
            assert!(!key.matches(ServiceScope::Private(bound(other, 3))), "{other:?}");
        }
    }

}
