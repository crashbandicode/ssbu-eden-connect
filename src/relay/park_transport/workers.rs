//! Terminal callbacks publish into their already-reserved native worker slots.
use super::{ParkOwner, Ticket};
use std::sync::{atomic::{AtomicUsize, Ordering::SeqCst}, Mutex};

pub(crate) const WORKERS: usize = 4;
const RUNNING: usize = 1;
const RETURNED: usize = 2;
const HAS_EASY: usize = 4;
const CLEANED: usize = 1;
const FLAGS: usize = 7;

// Native objects have pointer alignment. The owning table serializes slot
// assignment; each terminal callback only updates its own live incarnation.
pub(crate) struct Completion(AtomicUsize);

impl Completion {
    pub(crate) const fn new() -> Self { Self(AtomicUsize::new(0)) }

    pub(crate) fn reserve(&self, object: usize) -> bool {
        if object == 0 || object & FLAGS != 0 { return false; }
        self.0.store(object, SeqCst);
        true
    }

    fn mark(&self, object: usize, flag: usize) -> bool {
        object != 0 && self.0.fetch_update(SeqCst, SeqCst, |word| {
            (word & !FLAGS == object && (flag != CLEANED || word & HAS_EASY != 0))
                .then_some(word | flag)
        }).is_ok()
    }

    pub(crate) fn connected(&self, object: usize) { self.mark(object, HAS_EASY); }
    pub(crate) fn returned(&self, object: usize) -> bool { self.mark(object, RETURNED) }
    pub(crate) fn cleaned(&self, object: usize) -> bool { self.mark(object, CLEANED) }

    pub(crate) fn finished_client(&self) -> bool {
        let state = self.0.load(SeqCst);
        state & RETURNED != 0 && (state & HAS_EASY == 0 || state & CLEANED != 0)
    }

    pub(crate) fn clear(&self) { self.0.store(0, SeqCst); }
}

pub(crate) struct ConnectWorkers {
    tickets: Mutex<[Option<Ticket>; WORKERS]>,
    slots: [Completion; WORKERS],
}

pub(crate) struct RunningConnect<'a> {
    pub(crate) ticket: Ticket,
    slot: &'a Completion,
}
impl Drop for RunningConnect<'_> {
    fn drop(&mut self) { self.slot.clear(); }
}

impl ConnectWorkers {
    pub(crate) const fn new() -> Self {
        Self { tickets: Mutex::new([None; WORKERS]), slots: [const { Completion::new() }; WORKERS] }
    }

    pub(crate) fn schedule(&self, device: usize, ticket: Ticket) -> bool {
        let Ok(mut tickets) = self.tickets.try_lock() else { return false };
        if device == 0 || device & FLAGS != 0
            || self.slots.iter().any(|s| s.0.load(SeqCst) & !FLAGS == device) {
            return false;
        }
        let Some(i) = self.slots.iter().position(|s| s.0.load(SeqCst) == 0) else { return false };
        tickets[i] = Some(ticket);
        self.slots[i].reserve(device)
    }

    pub(crate) fn failed_start(&self, device: usize) {
        if device == 0 { return; }
        for slot in &self.slots {
            if slot.0.compare_exchange(device, 0, SeqCst, SeqCst).is_ok() { return; }
        }
    }

    pub(crate) fn claim(&self, device: usize) -> Option<RunningConnect<'_>> {
        if device == 0 { return None; }
        let (i, slot) = self.slots.iter().enumerate().find(|(_, s)| {
            s.0.compare_exchange(device, device | RUNNING, SeqCst, SeqCst).is_ok()
        })?;
        if let Some(ticket) = self.tickets.try_lock().ok().and_then(|tickets| tickets[i]) {
            Some(RunningConnect { ticket, slot })
        } else {
            // This invocation will reject the native connect and never be called again.
            slot.clear();
            None
        }
    }

    pub(crate) fn drained(&self, owner: ParkOwner) -> bool {
        self.tickets.try_lock().is_ok_and(|tickets| tickets.iter().zip(&self.slots).all(|(t, s)| {
            s.0.load(SeqCst) == 0 || t.is_some_and(|t| t.owner() != owner)
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::{park_transport::{Error, Handle, Registry}, quickplay::service::ServiceId};
    use std::num::NonZeroU32;

    #[test]
    fn terminal_native_worker_events_survive_a_held_table_lock() {
        let registry = Registry::new();
        let owner = ParkOwner { service: ServiceId::Nintendo, generation: NonZeroU32::MIN };
        registry.activate(owner).unwrap();
        let fd = registry.register(owner, Handle::Fd(12)).unwrap();
        let jobs = ConnectWorkers::new();
        assert!(jobs.schedule(16, fd));
        let held = jobs.tickets.lock().unwrap();
        jobs.failed_start(16);
        drop(held);
        assert!(jobs.drained(owner));
        assert!(jobs.schedule(16, fd));
        let held = jobs.tickets.lock().unwrap();
        assert!(jobs.claim(16).is_none());
        drop(held);
        assert!(jobs.drained(owner));
        assert!(jobs.schedule(16, fd));
        let running = jobs.claim(16).unwrap();
        assert_eq!(running.ticket, fd);
        jobs.failed_start(16); // Cannot release a running job.
        assert!(!jobs.drained(owner));
        let held = jobs.tickets.lock().unwrap();
        drop(running);
        drop(held);
        assert!(jobs.drained(owner));
    }

    #[test]
    fn easy_cleanup_and_worker_return_each_release_only_the_reserved_client() {
        for easy_first in [false, true] {
            let end = Completion::new();
            assert!(end.reserve(16));
            assert!(!end.cleaned(16)); // No transported easy yet.
            end.connected(16);
            assert!(!end.returned(24));
            if easy_first {
                assert!(end.cleaned(16));
                assert!(!end.finished_client());
                assert!(end.returned(16));
            } else {
                assert!(end.returned(16));
                assert!(!end.finished_client());
                assert!(end.cleaned(16));
            }
            assert!(end.finished_client());
            end.clear();
            assert!(end.reserve(24));
            assert!(!end.cleaned(16));
            assert!(end.returned(24)); // Failed start has no easy to await.
            assert!(end.finished_client());
        }
    }

    #[test]
    fn terminal_ticket_survives_registry_contention_refs_and_address_reuse() {
        let registry = Registry::new();
        let owner = ParkOwner { service: ServiceId::Nintendo, generation: NonZeroU32::MIN };
        registry.activate(owner).unwrap();
        let handle = Handle::Client(24);
        let old = registry.register(owner, handle).unwrap();
        let io = registry.io(old).unwrap();
        let held = registry.state.lock().unwrap();
        registry.finished(old);
        drop(held);
        assert_eq!(registry.inventory(owner), Err(Error::Busy));
        assert_eq!(registry.lookup(handle).unwrap(), Some(old));
        drop(io);
        assert_eq!(registry.lookup(handle).unwrap(), None);
        let new = registry.register(owner, handle).unwrap();
        registry.finished(old);
        assert_eq!(registry.lookup(handle).unwrap(), Some(new));
        registry.finished(new);
        registry.finished(old);
        assert_eq!(registry.lookup(handle).unwrap(), None);
    }
}
