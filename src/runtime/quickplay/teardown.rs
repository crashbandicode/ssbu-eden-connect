//! Only the old OpenSmash generation may move a developer teardown forward.
//! Its route remains usable for native logout until the existing forwarder drains.
use std::sync::atomic::{AtomicU64, Ordering::{Acquire, AcqRel}};

pub(super) const SAMPLE_IDLE: u64 = 1 << 5;
pub(super) const OLD_IDLE: u64 = 1 << 6;

// A live secure menu has only a nonzero low-half generation. Once logout
// begins, the high half holds its generation and the low half holds evidence.
// Lease withdrawal can no longer match that word, even before its first sample.
pub(super) struct VisitObservation(AtomicU64);

impl VisitObservation {
    pub(super) const fn new() -> Self { Self(AtomicU64::new(0)) }
    pub(super) fn word(&self) -> u64 { self.0.load(Acquire) }

    pub(super) fn attach_secure(&self, key: u32) {
        let _ = self.0.compare_exchange(0, u64::from(key), AcqRel, Acquire);
    }

    pub(super) fn owns_secure(&self, owner: u64) -> bool {
        owner != 0 && u32::try_from(owner).is_ok() && self.word() == owner
    }

    pub(super) fn withdraw_secure(&self, owner: u64) {
        if u32::try_from(owner).is_ok() {
            let _ = self.0.compare_exchange(owner, 0, AcqRel, Acquire);
        }
    }

    pub(super) fn begin_logout(&self, key: u32) {
        self.0.store(u64::from(key) << 32, std::sync::atomic::Ordering::Release);
    }

    pub(super) fn update(&self, key: u32, change: impl Fn(u64) -> Option<u64>) -> bool {
        self.0.fetch_update(AcqRel, Acquire, |old| {
            if key != 0 && (old >> 32) as u32 == key { change(old) } else { None }
        }).is_ok()
    }

    pub(super) fn stage_changed(&self, key: u32, idle: bool) {
        let sample = if idle { SAMPLE_IDLE } else { 0 };
        self.update(key, |v| Some(v & !(OLD_IDLE | SAMPLE_IDLE) | sample));
    }

    pub(super) fn take_idle_sample(&self, key: u32) -> bool {
        self.update(key, |v| (v & SAMPLE_IDLE != 0).then_some(v & !SAMPLE_IDLE))
    }

    pub(super) fn mark_idle(&self, key: u32) {
        self.update(key, |v| Some(v | OLD_IDLE));
    }

    pub(super) fn old_idle(&self, key: u32) -> bool {
        let word = self.word();
        key != 0 && (word >> 32) as u32 == key && word & OLD_IDLE != 0
    }
}

/// Pointer values are observed together on a live publication and only compared
/// by value thereafter. No retained game pointer is ever dereferenced.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct StockEndpoint(pub(super) usize, pub(super) usize, pub(super) u32);

pub(super) struct StockHistory {
    endpoint: std::sync::Mutex<Option<StockEndpoint>>,
    phase: std::sync::atomic::AtomicU8,
}

impl StockHistory {
    const COLLECTING: u8 = 0;
    const FROZEN: u8 = 1;
    const REFUSED: u8 = 2;

    pub(super) const fn new() -> Self {
        Self { endpoint: std::sync::Mutex::new(None), phase: std::sync::atomic::AtomicU8::new(Self::COLLECTING) }
    }
    #[cfg(target_os = "switch")]
    pub(super) fn warm(&self) {
        drop(self.endpoint.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    }
    pub(super) fn collecting(&self) -> bool { self.phase.load(Acquire) == Self::COLLECTING }
    pub(super) fn opened(&self) { self.phase.store(Self::REFUSED, std::sync::atomic::Ordering::Release); }
    pub(super) fn online_activity(&self, activity: u8) {
        if activity != 0 { self.opened(); }
    }
    pub(super) fn unopened(&self) -> bool { self.phase.load(Acquire) == Self::FROZEN }

    pub(super) fn publication(&self, current: Option<StockEndpoint>) {
        let Some(current) = current else { self.opened(); return };
        let Ok(mut reference) = self.endpoint.try_lock() else { self.opened(); return };
        match self.phase.load(Acquire) {
            Self::COLLECTING if reference.is_none() => *reference = Some(current),
            Self::COLLECTING | Self::FROZEN if *reference != Some(current) => self.opened(),
            _ => (),
        }
    }

    pub(super) fn freeze(&self) {
        // Freeze absence or the single observed tuple in the same order as publication.
        let Ok(_reference) = self.endpoint.try_lock() else { self.opened(); return };
        let _ = self.phase.compare_exchange(Self::COLLECTING, Self::FROZEN, AcqRel, Acquire);
    }
}

pub(super) const IDLE_HANDLER: usize = 0x1681080;
pub(super) const QUEUE: usize = 0x1c8;
pub(super) const INDEX: usize = 0x214;
pub(super) const STAGE: usize = 0x218;
pub(super) const JOB: usize = 0x228;
pub(super) const CONNECTED: usize = 0x244;

// Callers get their object from the qualified native update or callback. No
// object address recorded by a callback is dereferenced later on its own.
pub(super) unsafe fn field<T: Copy>(object: usize, offset: usize) -> T {
    unsafe { ((object + offset) as *const T).read_volatile() }
}

pub(super) unsafe fn idle(manager: usize, base: usize) -> bool {
    unsafe {
        field::<u32>(manager, STAGE) == 0
            && field::<u32>(manager, INDEX) == 0
            && field::<u32>(manager, QUEUE) == 0
            && field::<u32>(manager, JOB) == 0
            && field::<u8>(manager, 0x224) == 0
            && field::<usize>(manager, 0x18) == base + IDLE_HANDLER
            && field::<usize>(manager, 0x20) == 0
            && field::<usize>(manager, 0x28) == 0
            && field::<usize>(manager, 0x30) == 0
    }
}

pub(super) unsafe fn lower_idle(lower: usize) -> bool {
    unsafe {
        field::<usize>(lower, 0x30) == 0
            && field::<usize>(lower, 0x60) == 0
            && field::<u32>(lower, 0x70) == 0
            && field::<u32>(lower, 0x74) == 0
    }
}

pub(super) unsafe fn owners_cleared(lower: usize, system: usize, mesh: usize) -> bool {
    unsafe {
        mesh == 0 && field::<u8>(system, 1) == 0
            && field::<usize>(system, 0x30) == 0 && lower_idle(lower)
    }
}

pub(super) unsafe fn retired_native(manager: usize, base: usize, lower: usize, system: usize, mesh: usize) -> bool {
    unsafe {
        idle(manager, base) && field::<u8>(manager, CONNECTED) == 0
            && owners_cleared(lower, system, mesh)
    }
}

// The real native owner tick supplies the logout continuation; unrelated
// work stays untouched on the title's list until its own dispatcher runs.
pub(super) unsafe fn start_if_idle(manager: usize, base: usize, dispatch: impl FnOnce()) {
    if unsafe { field::<u8>(manager, CONNECTED) == 1 && idle(manager, base) } {
        dispatch();
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Phase { Requested = 1, Running, Drained, Leave, Left, Failed, Recovering }

pub(super) fn same_job(old_manager: usize, callback_manager: usize, stage: u32, published: u32, reported: u32) -> bool {
    old_manager != 0 && callback_manager == old_manager && stage == 6 && published != 0 && reported == published
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(super) struct SecureRoute {
    pub(super) transport: usize,
    pub(super) socket: usize,
    pub(super) peer: u64,
}

// Only the endpoint attached by the native secure-login job may start the
// witness. The endpoint can be unlinked before its ACK is decoded, so receive
// matches the original socket, transport, peer and outgoing sequence.
#[derive(Default)]
pub(super) struct SecureDisconnect {
    generation: u32,
    endpoint: usize,
    sent: Option<(SecureRoute, u16)>,
}

impl SecureDisconnect {
    pub(super) const fn new() -> Self {
        Self { generation: 0, endpoint: 0, sent: None }
    }

    pub(super) fn bind(&mut self, generation: u32, endpoint: usize) {
        if generation != 0 && endpoint != 0 {
            if self.generation != generation {
                *self = Self { generation, endpoint, sent: None };
            } else if self.endpoint != endpoint {
                // Two distinct secure endpoints in one visit cannot attest to
                // the same old session. Keep that generation unqualified.
                self.endpoint = 0;
                self.sent = None;
            }
        }
    }

    pub(super) fn submit(&mut self, generation: u32, endpoint: usize, route: SecureRoute, sequence: u16) {
        if generation == self.generation && endpoint != 0 && endpoint == self.endpoint
            && route.transport != 0 && route.socket != 0 && self.sent.is_none()
        {
            self.sent = Some((route, sequence));
        }
    }

    pub(super) fn acknowledge(&self, generation: u32, route: SecureRoute, sequence: u16) -> bool {
        generation != 0 && generation == self.generation && self.sent == Some((route, sequence))
    }

    pub(super) fn retire(&mut self, owner: u64) {
        if u64::from(self.generation) == owner {
            *self = Self::new();
        }
    }
}

pub(super) fn graceful_logout(job_success: bool, secure_ack: bool) -> bool {
    job_success && secure_ack
}

// Only a stock predecessor that never entered Online may use native idle
// without a wire witness. The caller separately checks the genuine logout
// submission, connected clear and the same manager and lower owners.
pub(super) fn transport_retired(stock: Option<&StockHistory>, job_success: bool, secure_ack: bool) -> bool {
    match stock {
        Some(history) => history.unopened(),
        None => graceful_logout(job_success, secure_ack),
    }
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

    /// An admitted relay with no native Online entry has no retail secure
    /// session. Hand it to the existing LEAVE sender before replacing it.
    pub(super) fn leave_unentered(&self, key: u32) -> bool {
        key != 0 && self.0.compare_exchange(0, Self::word(key, Phase::Leave), AcqRel, Acquire).is_ok()
    }

    pub(super) fn advance(&self, key: u32, from: Phase, to: Phase) -> bool {
        self.0.compare_exchange(Self::word(key, from), Self::word(key, to), AcqRel, Acquire).is_ok()
    }

    // One explicit dashboard press may claim this Failed generation. Each
    // witness belongs to the same key; no late callback may claim it alone.
    fn claim_recovery(&self, key: u32, main_closed: bool, native_idle: bool, fd_closed: bool, lease_expired: bool) -> bool {
        key != 0 && main_closed && native_idle && fd_closed && lease_expired
            && self.advance(key, Phase::Failed, Phase::Recovering)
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

pub(super) fn left_online(before: u8, after: u8) -> bool {
    before == 1 && after == 0
}

#[cfg(target_os = "switch")]
mod active {
    use super::{Phase::*, Transition};
    use crate::runtime::{editor, local_scene, quickplay::{recovery_lease, retail_tcp::recovery_fd, teardown_native, NATIVE, READY, SELECTED}};
    use std::sync::atomic::Ordering::{Acquire, AcqRel};

    pub(in crate::runtime) static STATE: Transition = Transition::new();

    // The existing private fence consumes STATE.busy(). Keep stock logout
    // separate: an old Nintendo request must retain its retail route while
    // the native dispatcher logs it out.
    static STOCK_EXIT: Transition = Transition::new();

    pub(in crate::runtime::quickplay) fn request_stock(key: u32) -> bool {
        !STATE.busy() && STOCK_EXIT.request(key, local_scene::main_menu())
    }

    pub(in crate::runtime::quickplay) fn stock_requested(key: u32) -> bool {
        STOCK_EXIT.owner(Requested) == Some(key)
    }

    pub(in crate::runtime::quickplay) fn stock_running(key: u32) -> bool {
        STOCK_EXIT.owner(Running) == Some(key)
    }

    /// Only a positively idle native owner can complete without a logout job.
    pub(in crate::runtime::quickplay) fn already_disconnected(key: u32) {
        STOCK_EXIT.advance(key, Requested, Drained);
    }

    /// An expired unsubmitted request can no longer start a native logout.
    /// A running logout must produce its genuine terminal result.
    pub(in crate::runtime::quickplay) fn abandon_stock(key: u32) {
        STOCK_EXIT.advance(key, Requested, Failed);
    }

    pub(in crate::runtime::quickplay) fn take_stock_result(key: u32) -> Option<bool> {
        if STOCK_EXIT.reset(key, Drained) { Some(true) }
        else if STOCK_EXIT.reset(key, Failed) { Some(false) }
        else { None }
    }


    fn old_at_main(key: u32) -> bool {
        let owner = u64::from(key);
        local_scene::main_menu() && NATIVE.load(Acquire) == owner && READY.load(Acquire) == owner
            && SELECTED.load(Acquire) == owner
    }

    pub(in crate::runtime) fn on_menu_change(owner: u64, before: u8, after: u8) {
        if let Ok(key) = u32::try_from(owner) {
            STATE.request(key, super::left_online(before, after) && old_at_main(key));
        }
    }

    pub(in crate::runtime) fn requested() -> Option<u32> { STATE.owner(Requested).or_else(|| STOCK_EXIT.owner(Requested)) }
    pub(in crate::runtime) fn running() -> Option<u32> { STATE.owner(Running).or_else(|| STOCK_EXIT.owner(Running)) }

    pub(in crate::runtime) fn reject(key: u32) {
        if !STOCK_EXIT.advance(key, Requested, Failed) { STATE.reset(key, Requested); }
    }

    pub(in crate::runtime) fn start(key: u32) -> bool {
        if stock_requested(key) {
            return local_scene::main_menu() && crate::runtime::quickplay::switch::start_stock(
                key, || STOCK_EXIT.advance(key, Requested, Running),
            );
        }
        if !old_at_main(key) {
            STATE.reset(key, Requested);
            return false;
        }
        STATE.advance(key, Requested, Running)
    }

    pub(in crate::runtime) fn complete(key: u32, success: bool) {
        if STOCK_EXIT.advance(key, Running, if success { Drained } else { Failed }) { return; }
        if STATE.advance(key, Running, if success { Drained } else { Failed }) && !success {
            // The normal account and socket adapters already fail closed when
            // their selection no longer owns the native generation.
            let _ = SELECTED.compare_exchange(u64::from(key), 0, AcqRel, Acquire);
        }
    }

    pub(in crate::runtime) fn recover_on_selection() -> bool {
        let Some(key) = STATE.owner(Failed) else { return false };
        let owner = u64::from(key);
        let main_closed = local_scene::main_menu() && NATIVE.load(Acquire) == owner
            && READY.load(Acquire) == 0 && SELECTED.load(Acquire) == 0
            && teardown_native::at_main();
        let released = recovery_lease::consume(key, || {
            if !STATE.claim_recovery(key, main_closed, teardown_native::old_idle(key),
                                     recovery_fd::closed(owner), true) {
                return false;
            }
            if NATIVE.compare_exchange(owner, 0, AcqRel, Acquire).is_err() {
                STATE.advance(key, Recovering, Failed);
                return false;
            }
            true
        });
        if !released { return false; }
        recovery_fd::forget(owner);
        teardown_native::forget(key);
        if editor::form_generation() == key {
            editor::close();
        }
        STATE.reset(key, Recovering)
    }

    // The editor calls this after dropping the entry, closing all forwarders,
    // joining the lease thread and withdrawing the visit's account.
    pub(in crate::runtime) fn retired(owner: u64) {
        let Ok(key) = u32::try_from(owner) else { return };
        if STATE.owner(Left) == Some(key) {
            let _ = NATIVE.compare_exchange(owner, 0, AcqRel, Acquire);
            editor::close();
            recovery_fd::forget(owner);
            STATE.reset(key, Left);
        } else if STATE.owner(Failed) == Some(key) && NATIVE.load(Acquire) == owner {
            recovery_lease::withdrawn(key);
        }
    }
}

#[cfg(target_os = "switch")]
pub(in crate::runtime) use active::*;

#[cfg(test)]
mod tests {
    use super::{same_job, Phase::*, Transition};

    fn failed_visit() -> (Transition, super::VisitObservation) {
        let change = Transition::new();
        let observation = super::VisitObservation::new();
        observation.attach_secure(7);
        observation.withdraw_secure(8);
        assert!(observation.owns_secure(7));
        assert!(change.request(7, true));
        assert!(change.advance(7, Requested, Running));
        observation.begin_logout(7);
        change.fail(7);
        assert!(!observation.owns_secure(7));
        assert!(!change.claim_recovery(7, true, observation.old_idle(7), true, true));
        (change, observation)
    }

    fn sample_failed_owner(observation: &super::VisitObservation) {
        observation.stage_changed(7, true);
        assert!(!observation.take_idle_sample(8));
        assert!(observation.take_idle_sample(7));
        observation.mark_idle(7);
    }

    fn recover_failed_owner(change: &Transition, observation: &super::VisitObservation) {
        assert!(!observation.old_idle(8));
        assert!(!observation.owns_secure(7));
        assert!(change.claim_recovery(7, true, observation.old_idle(7), true, true));
        assert!(!change.claim_recovery(7, true, observation.old_idle(7), true, true));
        assert!(observation.update(7, |_| Some(0)));
        assert!(!observation.old_idle(7));
        observation.attach_secure(8);
        observation.withdraw_secure(7);
        assert!(observation.owns_secure(8));
        observation.withdraw_secure(8);
        assert!(!observation.owns_secure(8));
    }

    #[test]
    fn withdrawal_before_idle_sample_preserves_failed_owner() {
        let (change, observation) = failed_visit();
        observation.withdraw_secure(7);
        sample_failed_owner(&observation);
        recover_failed_owner(&change, &observation);
    }

    #[test]
    fn withdrawal_after_idle_sample_preserves_failed_owner() {
        let (change, observation) = failed_visit();
        sample_failed_owner(&observation);
        observation.withdraw_secure(7);
        recover_failed_owner(&change, &observation);
    }

    #[test]
    fn leaving_an_unentered_binding_cannot_replace_an_active_logout() {
        let old = Transition::new();
        assert!(!old.leave_unentered(0));
        assert!(old.request(12, true));
        assert!(!old.leave_unentered(12));
        assert!(!old.leave_unentered(13));
        assert!(old.advance(12, Requested, Running));
        assert!(!old.leave_unentered(13));
        let prepared = Transition::new();
        assert!(prepared.leave_unentered(13));
        assert_eq!(prepared.owner(Leave), Some(13));
        assert!(!prepared.advance(12, Leave, Left));
        assert!(prepared.advance(13, Leave, Left));
    }

    #[test]
    fn only_the_native_online_to_main_edge_requests_logout() {
        let change = Transition::new();
        for (before, after) in [(0, 0), (0, 1), (1, 1)] {
            assert!(!change.request(7, super::left_online(before, after)));
        }
        assert!(change.request(7, super::left_online(1, 0)));
        assert!(!change.advance(8, Requested, Running));
        assert!(!change.request(7, super::left_online(1, 0)));
    }

    #[test]
    fn native_work_runs_before_the_requested_teardown() {
        use super::{start_if_idle, CONNECTED, IDLE_HANDLER, JOB, QUEUE};
        use std::cell::Cell;

        #[repr(align(8))]
        struct Owner([u8; 0x248]);

        let mut owner = Owner([0; 0x248]);
        let base = 0x1000;
        owner.0[0x18..0x20].copy_from_slice(&(base + IDLE_HANDLER).to_ne_bytes());
        owner.0[CONNECTED] = 1;
        owner.0[QUEUE..QUEUE + 4].copy_from_slice(&3u32.to_ne_bytes());

        let change = Transition::new();
        assert!(change.request(7, true));
        let submissions = Cell::new(0);
        let tick = |owner: &Owner| unsafe {
            start_if_idle(owner.0.as_ptr() as usize, base, || {
                assert!(change.advance(7, Requested, Running));
                submissions.set(submissions.get() + 1);
            });
        };

        // A queued unrelated operation must survive the actual dispatch gate.
        let queued = owner.0;
        tick(&owner);
        assert_eq!(owner.0, queued);
        assert_eq!(change.owner(Requested), Some(7));
        assert_eq!(submissions.get(), 0);

        // The fixture's native consumer takes the original item, then owns a job.
        assert_eq!(u32::from_ne_bytes(owner.0[QUEUE..QUEUE + 4].try_into().unwrap()), 3);
        owner.0[QUEUE..QUEUE + 4].fill(0);
        owner.0[JOB..JOB + 4].copy_from_slice(&17u32.to_ne_bytes());
        let executing = owner.0;
        tick(&owner);
        assert_eq!(owner.0, executing);
        assert_eq!(change.owner(Requested), Some(7));
        assert_eq!(submissions.get(), 0);

        owner.0[JOB..JOB + 4].fill(0);
        tick(&owner);
        assert_eq!(change.owner(Running), Some(7));
        assert_eq!(submissions.get(), 1);
    }

    #[test]
    fn retired_native_requires_idle_manager_and_empty_job_worker_and_pia_owners() {
        use super::{retired_native, CONNECTED, IDLE_HANDLER, INDEX, JOB, QUEUE, STAGE};
        #[repr(align(8))]
        struct Object([u8; 0x248]);
        let base = 0x1000;
        let mut manager = Object([0; 0x248]);
        let mut system = Object([0; 0x248]);
        let mut lower = Object([0; 0x248]);
        manager.0[0x18..0x20].copy_from_slice(&(base + IDLE_HANDLER).to_ne_bytes());
        let check = |m: &Object, l: &Object, s: &Object, mesh| unsafe {
            retired_native(m.0.as_ptr() as usize, base, l.0.as_ptr() as usize, s.0.as_ptr() as usize, mesh)
        };
        assert!(check(&manager, &lower, &system, 0));
        assert!(!check(&manager, &lower, &system, 1));
        for at in [STAGE, INDEX, JOB, QUEUE, CONNECTED, 0x224, 0x28] {
            manager.0[at] = 1;
            assert!(!check(&manager, &lower, &system, 0));
            manager.0[at] = 0;
        }
        for at in [1, 0x30] {
            system.0[at] = 1;
            assert!(!check(&manager, &lower, &system, 0));
            system.0[at] = 0;
        }
        for at in [0x30, 0x60, 0x70, 0x74] {
            lower.0[at] = 1;
            assert!(!check(&manager, &lower, &system, 0));
            lower.0[at] = 0;
        }
    }

    const MAIN_ENDPOINT: super::StockEndpoint = super::StockEndpoint(16, 32, 7);

    #[test]
    fn boot_publication_is_only_the_settled_main_reference() {
        let history = super::StockHistory::new();
        history.publication(Some(MAIN_ENDPOINT));
        assert!(history.collecting());
        assert!(!history.unopened());
        history.freeze();
        assert!(!history.collecting());
        history.publication(Some(MAIN_ENDPOINT));
        assert!(super::transport_retired(Some(&history), false, false));
        assert!(!super::transport_retired(None, true, false));
        assert!(super::transport_retired(None, true, true));
    }

    #[test]
    fn changed_publication_refuses_even_after_back() {
        for other in [super::StockEndpoint(64, 32, 7), super::StockEndpoint(16, 64, 7),
                      super::StockEndpoint(16, 32, 8)] {
            let history = super::StockHistory::new();
            history.publication(Some(MAIN_ENDPOINT));
            history.freeze();
            history.publication(Some(other));
            history.publication(Some(MAIN_ENDPOINT));
            history.freeze();
            assert!(!history.unopened());
        }
    }

    #[test]
    fn accepted_stock_input_refuses_with_unchanged_tuple() {
        let history = super::StockHistory::new();
        history.publication(Some(MAIN_ENDPOINT));
        history.freeze();
        history.opened();
        history.publication(Some(MAIN_ENDPOINT));
        history.freeze();
        assert!(!super::transport_retired(Some(&history), true, true));
    }

    #[test]
    fn native_online_activity_refuses_with_unchanged_tuple() {
        let history = super::StockHistory::new();
        history.publication(Some(MAIN_ENDPOINT));
        history.online_activity(0);
        history.freeze();
        assert!(history.unopened());
        history.online_activity(1);
        history.online_activity(0);
        history.publication(Some(MAIN_ENDPOINT));
        history.freeze();
        assert!(!history.unopened());
    }

    #[test]
    fn no_stock_publication_is_an_unopened_reference() {
        let history = super::StockHistory::new();
        history.freeze();
        assert!(super::transport_retired(Some(&history), false, false));
        history.publication(Some(MAIN_ENDPOINT));
        history.freeze();
        assert!(!super::transport_retired(Some(&history), true, true));
    }

    #[test]
    fn sticky_markers_refuse_even_with_no_reference_tuple() {
        let markers: [fn(&super::StockHistory); 2] = [super::StockHistory::opened, |h| h.online_activity(1)];
        for mark in markers {
            let history = super::StockHistory::new();
            history.freeze();
            mark(&history);
            history.freeze();
            assert!(!history.unopened());
        }
    }

    #[test]
    fn ambiguous_stock_publications_refuse() {
        for other in [None, Some(super::StockEndpoint(16, 32, 8))] {
            let history = super::StockHistory::new();
            history.publication(Some(MAIN_ENDPOINT));
            history.publication(other);
            history.publication(Some(MAIN_ENDPOINT));
            history.freeze();
            assert!(!history.unopened());
        }
    }

    #[test]
    fn only_an_ack_to_the_old_secure_disconnect_completes_logout() {
        use super::{graceful_logout, SecureDisconnect, SecureRoute};
        let mut close = SecureDisconnect::new();
        let route = SecureRoute { transport: 20, socket: 21, peer: 22 };
        close.bind(4, 9);
        close.submit(4, 8, route, 0); // Other native endpoint.
        assert!(!close.acknowledge(4, route, 0));
        close.submit(4, 9, route, 0); // Zero is a valid native sequence.
        assert!(!graceful_logout(true, false)); // W2=1 and empty forwarding slots.
        for other in [SecureRoute { transport: 1, ..route }, SecureRoute { socket: 2, ..route },
                      SecureRoute { peer: 3, ..route }] {
            assert!(!close.acknowledge(4, other, 0));
        }
        assert!(!close.acknowledge(4, route, 1));
        assert!(!close.acknowledge(3, route, 0));
        assert!(!graceful_logout(false, close.acknowledge(4, route, 0)));
        assert!(graceful_logout(true, close.acknowledge(4, route, 0)));
        close.retire(3);
        assert!(close.acknowledge(4, route, 0));
        close.retire(4);
        close.bind(5, 9);
        assert!(!close.acknowledge(5, route, 0));
        close.submit(5, 9, route, u16::MAX);
        close.bind(5, 10);
        assert!(!close.acknowledge(5, route, u16::MAX));
    }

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
    fn recovery_needs_the_same_failed_owner_and_all_retirement_witnesses() {
        let change = Transition::new();
        assert!(change.request(8, true));
        assert!(!change.claim_recovery(8, true, true, true, true));
        change.fail(8);
        for mask in 0u8..15 {
            assert!(!change.claim_recovery(8, mask & 1 != 0, mask & 2 != 0, mask & 4 != 0, mask & 8 != 0));
            assert_eq!(change.owner(Failed), Some(8));
        }
        assert!(!change.claim_recovery(9, true, true, true, true));
        assert!(change.claim_recovery(8, true, true, true, true));
        assert!(!change.claim_recovery(8, true, true, true, true));
        assert!(change.reset(8, Recovering));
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
