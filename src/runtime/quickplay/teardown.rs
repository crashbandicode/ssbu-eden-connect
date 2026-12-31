//! A park request captures its old native owner before the editor cuts transports.
//! Private Back and failed-visit recovery retain their own generation evidence.
use std::sync::atomic::{AtomicU64, Ordering::{Acquire, AcqRel}};

pub(super) const SAMPLE_IDLE: u64 = 1 << 5;
pub(super) const OLD_IDLE: u64 = 1 << 6;

// A live secure menu has only a nonzero low-half generation. Once retirement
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

    pub(super) fn begin_retirement(&self, key: u32) {
        self.0.store(u64::from(key) << 32, std::sync::atomic::Ordering::Release);
    }

    /// The visit whose retirement was being observed enters Online again: it holds
    /// its secure association as before its Back. Another key's word is untouched.
    pub(super) fn resume_secure(&self, key: u32) {
        use std::sync::atomic::Ordering::Relaxed;
        // REGISTRY.enter_native pins the owner through the decision. After the
        // single CAS in STATE.readmit, only this key's retired sample bits can
        // change. Re-entry discards them all. No other data is published here.
        // Withdrawal matches only the attached form.
        if key != 0 && (self.0.load(Relaxed) >> 32) as u32 == key {
            self.0.store(u64::from(key), Relaxed);
        }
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

    pub(super) fn frozen_none(&self) -> bool {
        self.endpoint.try_lock().is_ok_and(|endpoint| endpoint.is_none() && self.unopened())
    }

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

/// Each sample belongs to one L3 request. A successful park may leave a sample,
/// and the next request can time out before a qualified owner tick runs.
pub(super) struct ParkSample(AtomicU64);

impl ParkSample {
    pub(super) const fn new() -> Self { Self(AtomicU64::new(0)) }

    pub(super) fn record(&self, id: u32, value: u32) {
        self.0.store((u64::from(id) << 32) | u64::from(value), std::sync::atomic::Ordering::Relaxed);
    }

    pub(super) fn get(&self, id: u32) -> Option<u32> {
        let word = self.0.load(std::sync::atomic::Ordering::Relaxed);
        (id != 0 && (word >> 32) as u32 == id).then_some(word as u32)
    }
}

/// One bit per park witness that does not hold, as the owner tick last read them.
/// `park_timeout` in events.log prints the word, so a park that ran out of time
/// names what it was waiting for.
pub(super) mod witness {
    pub(in super::super) const STAGE: u32 = 1 << 0;
    pub(in super::super) const INDEX: u32 = 1 << 1;
    pub(in super::super) const QUEUE: u32 = 1 << 2;
    pub(in super::super) const JOB: u32 = 1 << 3;
    pub(in super::super) const PENDING: u32 = 1 << 4;
    pub(in super::super) const HANDLER: u32 = 1 << 5;
    pub(in super::super) const CALLBACK: u32 = 1 << 6;
    pub(in super::super) const CONNECTED: u32 = 1 << 7;
    pub(in super::super) const LOWER: u32 = 1 << 8;
    pub(in super::super) const MESH: u32 = 1 << 9;
    /// Not failures by themselves: the NetSystem ready byte and worker pointer.
    pub(in super::super) const WORKER_READY: u32 = 1 << 10;
    pub(in super::super) const WORKER: u32 = 1 << 11;
    /// The tick saw another manager, lower layer or NetSystem than the captured one.
    pub(in super::super) const OTHER_OBJECTS: u32 = 1 << 12;
    /// A park sample was taken at all.
    pub(in super::super) const SAMPLED: u32 = 1 << 31;
    /// What the game must have finished by itself: a manager that is mid-request, a
    /// busy lower layer, a mesh. The cut cannot make these hold; a request cut off
    /// half-way never completes. The connected flag is not among them. After Back from
    /// the Online menu the game keeps its session, so the flag stays set for as long as
    /// the transport lives; the cut is what makes the game notice and clear it itself,
    /// and the park's finish check still requires it clear.
    pub(in super::super) const QUIET: u32 =
        STAGE | INDEX | QUEUE | JOB | PENDING | HANDLER | CALLBACK | LOWER | MESH;
}

pub(super) unsafe fn witness_bits(manager: usize, base: usize, lower: usize, system: usize, mesh: usize) -> u32 {
    use witness as w;
    let bit = |set: bool, bit: u32| if set { bit } else { 0 };
    unsafe {
        w::SAMPLED
            | bit(field::<u32>(manager, STAGE) != 0, w::STAGE)
            | bit(field::<u32>(manager, INDEX) != 0, w::INDEX)
            | bit(field::<u32>(manager, QUEUE) != 0, w::QUEUE)
            | bit(field::<u32>(manager, JOB) != 0, w::JOB)
            | bit(field::<u8>(manager, 0x224) != 0, w::PENDING)
            | bit(field::<usize>(manager, 0x18) != base + IDLE_HANDLER, w::HANDLER)
            | bit(field::<usize>(manager, 0x20) != 0 || field::<usize>(manager, 0x28) != 0
                || field::<usize>(manager, 0x30) != 0, w::CALLBACK)
            | bit(field::<u8>(manager, CONNECTED) != 0, w::CONNECTED)
            | bit(!lower_idle(lower), w::LOWER)
            | bit(mesh != 0, w::MESH)
            | bit(field::<u8>(system, 1) != 0, w::WORKER_READY)
            | bit(field::<usize>(system, 0x30) != 0, w::WORKER)
    }
}

/// The part of the park check that does not depend on the transport cut.
pub(super) fn quiet_before_cut(bits: u32) -> bool {
    bits & witness::SAMPLED != 0 && bits & witness::QUIET == 0
}

// The SDK ledger supplies a positive same-generation seal and drain. Only a
// generation with positive unopened history can retain its idle Main worker.
pub(super) unsafe fn parked_native(manager: usize, base: usize, lower: usize, system: usize,
                                  mesh: usize, sealed_empty: bool, native_unopened: bool) -> bool {
    if !sealed_empty || manager == 0 || lower == 0 || system == 0 || mesh != 0 {
        return false;
    }
    unsafe {
        if !idle(manager, base) || field::<u8>(manager, CONNECTED) != 0 || !lower_idle(lower) {
            return false;
        }
        match (field::<u8>(system, 1), field::<usize>(system, 0x30)) {
            (0, 0) => true,
            (1, worker) => worker != 0 && native_unopened,
            _ => false,
        }
    }
}

// A visit that entered Online and came back leaves the game's job worker and
// its thread alive at Main. The game removes them itself at the end of its
// logout step, under these conditions: no job, connected clear, lower layer
// idle. True only when every park check holds and the one thing left is that
// worker, so the same removal can run without a logout. An unopened visit
// keeps its worker under `parked_native` and is never removable here.
pub(super) unsafe fn removable_worker(manager: usize, base: usize, lower: usize, system: usize,
                                      mesh: usize, sealed_empty: bool, native_entered: bool) -> bool {
    if !sealed_empty || !native_entered || manager == 0 || lower == 0 || system == 0 || mesh != 0 {
        return false;
    }
    unsafe {
        idle(manager, base) && field::<u8>(manager, CONNECTED) == 0 && lower_idle(lower)
            && field::<u8>(system, 1) == 1 && field::<usize>(system, 0x30) != 0
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub(crate) enum Phase { Requested = 1, Running, Drained, Left = 5, Failed, Recovering, TransportEmpty, DrainedWithWorker }

impl Phase {
    /// The phase as `ssc.net/1` reports the park. The transport being empty is a
    /// park still running; a drained manager that keeps its worker is drained.
    pub(crate) fn park(self) -> crate::net_state::Park {
        use crate::net_state::Park;
        match self {
            Phase::Requested => Park::Requested,
            Phase::Running | Phase::TransportEmpty => Park::Running,
            Phase::Drained | Phase::DrainedWithWorker => Park::Drained,
            Phase::Left => Park::Left,
            Phase::Failed => Park::Failed,
            Phase::Recovering => Park::Recovering,
        }
    }
}

pub(crate) struct Transition(AtomicU64);

impl Transition {
    pub(super) const fn new() -> Self { Self(AtomicU64::new(0)) }

    fn word(key: u32, phase: Phase) -> u64 { (phase as u64) << 32 | u64::from(key) }

    pub(super) fn busy(&self) -> bool { self.0.load(Acquire) != 0 }

    /// The phase now held, if any.
    pub(super) fn phase(&self) -> Option<Phase> {
        Some(match self.0.load(Acquire) >> 32 {
            1 => Phase::Requested,
            2 => Phase::Running,
            3 => Phase::Drained,
            5 => Phase::Left,
            6 => Phase::Failed,
            7 => Phase::Recovering,
            8 => Phase::TransportEmpty,
            9 => Phase::DrainedWithWorker,
            _ => return None,
        })
    }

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

    fn cut_captured(&self, id: u32, cut: impl FnOnce() -> Result<bool, &'static str>) -> Result<(), &'static str> {
        if self.owner(Phase::Running) == Some(id) && cut()? {
            self.advance(id, Phase::Running, Phase::TransportEmpty);
        }
        Ok(())
    }

    fn claim_park_idle(&self, id: u32, untouched: impl FnOnce() -> bool) -> bool {
        if self.advance(id, Phase::Drained, Phase::Left) { return true; }
        if !self.advance(id, Phase::DrainedWithWorker, Phase::Left) { return false; }
        // A late entry or stock endpoint publication invalidates the active-worker
        // exception even when the native manager never changed dispatch stages.
        if untouched() { return true; }
        self.advance(id, Phase::Left, Phase::TransportEmpty);
        false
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

    // An absent owner, a recorded Back or a Failed lease may switch. The title's
    // own loss cleanup can return a visit to settled Main without the setter's
    // Online-to-Main edge; `returned` checks the same Back witnesses from the
    // settled state and records the same Requested owner for PARK to drain.
    fn switchable(&self, owner: u64, returned: impl FnOnce(u32) -> bool) -> bool {
        if owner == 0 { return true; }
        let Ok(key) = u32::try_from(owner) else { return false };
        if self.owner(Phase::Failed) == Some(key) { return true; }
        if !self.busy() { self.request(key, returned(key)); }
        self.owner(Phase::Requested) == Some(key)
    }

    // The same visit opens Online again from Main. Its own Back record is the only
    // thing consumed; every later phase is a retirement that must finish first.
    fn readmit(&self, key: u32) -> bool {
        key != 0 && (!self.busy() || self.reset(key, Phase::Requested))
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

// The old visit still owns native, readiness and selection at Main.
pub(super) fn owner_at_main(key: u32, main_menu: bool, native: u64, ready: u64, selected: u64) -> bool {
    let owner = u64::from(key);
    main_menu && native == owner && ready == owner && selected == owner
}

// A Back without the setter edge: the native Online byte is already clear at
// Main and the old visit still holds its Secure observation.
pub(super) fn returned_to_main(online_clear: bool, secure: bool, at_main: bool) -> bool {
    online_clear && secure && at_main
}

// The visit's entry ended by itself while it held native (its lease was lost inside
// Online and the title came back to Main on its own error). No Back was recorded and
// the secure observation went with the lease, so neither earlier witness can hold;
// what is left is native ownership with nothing selected and a save waiting to return.
pub(super) fn ended_at_main(key: u32, online_clear: bool, main_menu: bool, native: u64, ready: u64,
                            selected: u64, save_waits: bool) -> bool {
    online_clear && main_menu && native == u64::from(key) && ready == 0 && selected == 0 && save_waits
}

// Only a returned applet can witness a failure. Never credit a new owner with
// an older entry's error, even when the owner was absent on the way in.
pub(super) fn completed_entry_error(current: impl Fn() -> u32, show: impl FnOnce()) -> Option<u32> {
    let key = current();
    show();
    (key != 0 && current() == key).then_some(key)
}

// The visit's entry ended on the title's own error before any Secure session of it existed
// (P2 C15: the Online press raised the error applet, its OK brought the title back to Main).
// No Back can be recorded (the setter edge needs the Secure observation) and the lease was
// never lost, so neither witness above holds and L3 was dropped without a word. The visit
// is whole at settled Main (native, readiness and selection are still its own); the error
// was raised while it held native with nothing attached. The same Requested owner is
// recorded, so L3 starts the park it would after a Back. Every private service alike.
pub(super) fn entry_failed_at_main(key: u32, online_clear: bool, owner_at_main: bool, secure: bool,
                                   entry_error: u32) -> bool {
    key != 0 && online_clear && owner_at_main && !secure && entry_error == key
}

#[cfg(target_os = "switch")]
mod active {
    use super::{Phase::*, Transition};
    use crate::runtime::{editor, local_scene, quickplay::{recovery_lease, retail_tcp::recovery_fd, teardown_native, NATIVE, READY, SELECTED}};
    use std::sync::atomic::Ordering::{Acquire, AcqRel};

    pub(in crate::runtime) static STATE: Transition = Transition::new();

    // Keyed by the L3 request. The editor owns the separately captured
    // BoundService. Only the owner tick may capture or release its native manager.
    static PARK: Transition = Transition::new();

    pub(in crate::runtime::quickplay) fn request_park(id: u32) -> bool {
        PARK.request(id, local_scene::main_menu())
    }
    pub(in crate::runtime::quickplay) fn park_requested() -> Option<u32> { PARK.owner(Requested) }
    pub(in crate::runtime::quickplay) fn manager_captured(id: u32) { PARK.advance(id, Requested, Running); }
    pub(in crate::runtime::quickplay) fn cut_captured(id: u32, cut: impl FnOnce() -> Result<bool, &'static str>) -> Result<(), &'static str> {
        PARK.cut_captured(id, cut)
    }
    pub(in crate::runtime::quickplay) fn park_transport_empty() -> Option<u32> { PARK.owner(TransportEmpty) }
    pub(in crate::runtime::quickplay) fn stage_changed_during_park() {
        for phase in [Drained, DrainedWithWorker] {
            if let Some(id) = PARK.owner(phase) { PARK.advance(id, phase, TransportEmpty); }
        }
    }
    pub(in crate::runtime::quickplay) fn manager_parked(id: u32, allowed_worker: bool) {
        if PARK.advance(id, TransportEmpty, if allowed_worker { DrainedWithWorker } else { Drained }) {
            crate::net_state::TAPS.visit(crate::net_state::Visit::Parked);
        }
    }
    /// The park phase now, else the visit retirement phase (failed, recovering).
    pub(in crate::runtime) fn park_state() -> crate::net_state::Park {
        PARK.phase().or_else(|| STATE.phase()).map_or(crate::net_state::Park::None, super::Phase::park)
    }
    pub(in crate::runtime::quickplay) fn park_complete(id: u32) -> bool {
        PARK.owner(Drained) == Some(id) || PARK.owner(DrainedWithWorker) == Some(id)
    }
    /// The park of `id` was drained and then claimed idle (`claim_idle`): the old native
    /// manager is gone and no visit's transport is left.
    pub(in crate::runtime::quickplay) fn park_left(id: u32) -> bool {
        PARK.owner(Left) == Some(id)
    }
    pub(in crate::runtime::quickplay) fn claim_idle(id: u32) -> bool {
        PARK.claim_park_idle(id, super::super::park::unopened_native)
    }
    pub(in crate::runtime::quickplay) fn resample_idle(id: u32) { PARK.advance(id, Left, TransportEmpty); }
    /// The park phase number now (0: none), for the `park_timeout` line.
    pub(in crate::runtime::quickplay) fn park_phase_number() -> u32 { (PARK.0.load(Acquire) >> 32) as u32 }
    pub(in crate::runtime::quickplay) fn abandon_park(id: u32) {
        let _ = PARK.0.fetch_update(AcqRel, Acquire, |w| (w != 0 && w as u32 == id).then_some(0));
    }

    pub(in crate::runtime) fn back_owner() -> Option<u32> { STATE.owner(Requested) }

    // Called from the qualified top-level Main decision, and by the editor for Online Settings.
    pub(in crate::runtime::quickplay) fn switchable_at_main() -> bool {
        use crate::runtime::quickplay::save_view;
        STATE.switchable(NATIVE.load(Acquire), |key| super::returned_to_main(
            teardown_native::at_main(), teardown_native::owns_secure_session(u64::from(key)),
            old_at_main(key))
            // The banner then names the switch keys ("Closing: L3 / GC X+Y"). Record the same owner, so that
            // L3 starts the park it names; the park keeps every one of its own witnesses.
            || super::ended_at_main(key, teardown_native::at_main(), local_scene::main_menu(),
                NATIVE.load(Acquire), READY.load(Acquire), SELECTED.load(Acquire),
                save_view::returning() && save_view::can_resume_park())
            || super::entry_failed_at_main(key, teardown_native::at_main(), old_at_main(key),
                teardown_native::owns_secure_session(u64::from(key)), teardown_native::entry_error()))
    }

    /// The player came back from Online and that visit is whole at Main: Online would take it
    /// again and a switch would park it. Only reads.
    pub(in crate::runtime::quickplay) fn whole_at_main() -> bool {
        u32::try_from(NATIVE.load(Acquire)).is_ok_and(|key| key != 0 && teardown_native::at_main() && old_at_main(key))
    }

    // Retire only this private visit. A newer admission or a Failed owner
    // requires its own retirement proof.
    pub(in crate::runtime::quickplay) fn release_parked_visit(key: u32) -> bool {
        let native = NATIVE.load(Acquire);
        if native != 0 && native != u64::from(key) { return false; }
        if STATE.busy() && !STATE.reset(key, Requested) { return false; }
        if native != 0 && NATIVE.compare_exchange(native, 0, AcqRel, Acquire).is_err() { return false; }
        teardown_native::forget(key);
        true
    }

    fn old_at_main(key: u32) -> bool {
        super::owner_at_main(key, local_scene::main_menu(), NATIVE.load(Acquire), READY.load(Acquire),
                             SELECTED.load(Acquire))
    }

    // Native admission was one-shot: after a Back, or after the title's own return to
    // Main, the visit still owned native and the Online decision was refused without a
    // word until a park. The visit is whole at that point (lease, save, selection), so
    // the same key may enter again. Called only from the qualified Online decision.
    pub(in crate::runtime::quickplay) fn readmit_at_main(key: u32) -> bool {
        if PARK.busy() || !teardown_native::at_main() || !old_at_main(key) || !STATE.readmit(key) {
            return false;
        }
        // A recorded Back began the retirement observation. Give the visit its secure
        // observation back: the next Back is then recorded as the first one was, and an
        // entry the title drops again still leaves a visit that L3 can park.
        teardown_native::resume_secure(key);
        true
    }

    pub(in crate::runtime) fn on_menu_change(owner: u64, before: u8, after: u8) {
        if let Ok(key) = u32::try_from(owner) {
            STATE.request(key, super::left_online(before, after) && old_at_main(key));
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
        if STATE.owner(Failed) == Some(key) && NATIVE.load(Acquire) == owner {
            recovery_lease::withdrawn(key);
        }
    }
}

#[cfg(target_os = "switch")]
pub(in crate::runtime) use active::*;

#[cfg(test)]
mod tests {
    use super::{Phase::*, Transition};

    fn failed_visit() -> (Transition, super::VisitObservation) {
        let change = Transition::new();
        let observation = super::VisitObservation::new();
        observation.attach_secure(7);
        observation.withdraw_secure(8);
        assert!(observation.owns_secure(7));
        assert!(change.request(7, true));
        assert!(change.advance(7, Requested, Running));
        observation.begin_retirement(7);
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
    fn only_the_native_online_to_main_edge_records_back() {
        let change = Transition::new();
        for (before, after) in [(0, 0), (0, 1), (1, 1)] {
            assert!(!change.request(7, super::left_online(before, after)));
        }
        assert!(change.request(7, super::left_online(1, 0)));
        assert!(!change.advance(8, Requested, Running));
        assert!(!change.request(7, super::left_online(1, 0)));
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

    #[test]
    fn the_worker_is_removable_only_when_it_is_the_one_thing_the_park_still_waits_for() {
        use super::{parked_native, removable_worker, CONNECTED, IDLE_HANDLER, INDEX, JOB, QUEUE, STAGE};
        #[repr(align(8))]
        struct Object([u8; 0x248]);
        let base = 0x1000;
        let mut manager = Object([0; 0x248]);
        let mut system = Object([0; 0x248]);
        let mut lower = Object([0; 0x248]);
        manager.0[0x18..0x20].copy_from_slice(&(base + IDLE_HANDLER).to_ne_bytes());
        system.0[1] = 1;
        system.0[0x30] = 8;
        let args = |m: &Object, l: &Object, s: &Object| (m.0.as_ptr() as usize, l.0.as_ptr() as usize, s.0.as_ptr() as usize);
        let removable = |m: &Object, l: &Object, s: &Object, mesh, sealed, entered| unsafe {
            let (m, l, s) = args(m, l, s);
            removable_worker(m, base, l, s, mesh, sealed, entered)
        };
        let parked = |m: &Object, l: &Object, s: &Object, unopened| unsafe {
            let (m, l, s) = args(m, l, s);
            parked_native(m, base, l, s, 0, true, unopened)
        };
        // An entered visit, sealed and drained, everything idle, worker present.
        assert!(removable(&manager, &lower, &system, 0, true, true));
        assert!(!parked(&manager, &lower, &system, false));
        // Not before the transport is sealed empty, not with a mesh, not for an unopened visit
        // (that one parks with its worker, as before).
        assert!(!removable(&manager, &lower, &system, 0, false, true));
        assert!(!removable(&manager, &lower, &system, 1, true, true));
        assert!(!removable(&manager, &lower, &system, 0, true, false));
        assert!(parked(&manager, &lower, &system, true));
        // Any manager activity, the connected flag, or a busy lower layer forbids it.
        for at in [STAGE, INDEX, JOB, QUEUE, CONNECTED, 0x224, 0x20, 0x28, 0x30] {
            manager.0[at] = 1;
            assert!(!removable(&manager, &lower, &system, 0, true, true), "manager {at:#x}");
            manager.0[at] = 0;
        }
        manager.0[0x18] ^= 1;
        assert!(!removable(&manager, &lower, &system, 0, true, true));
        manager.0[0x18] ^= 1;
        for at in [0x30, 0x60, 0x70, 0x74] {
            lower.0[at] = 1;
            assert!(!removable(&manager, &lower, &system, 0, true, true), "lower {at:#x}");
            lower.0[at] = 0;
        }
        // Worker already gone, not marked ready, or an unknown ready value: nothing to remove.
        for (ready, worker) in [(0u8, 0u8), (0, 8), (1, 0), (2, 8)] {
            system.0[1] = ready;
            system.0[0x30] = worker;
            assert!(!removable(&manager, &lower, &system, 0, true, true), "{ready} {worker}");
        }
        // After the removal the fields read "no worker" and the unchanged park rule passes.
        system.0[1] = 0;
        system.0[0x30] = 0;
        assert!(parked(&manager, &lower, &system, false));
        for null in 0..3 {
            let (m, l, s) = args(&manager, &lower, &system);
            let (m, l, s) = (if null == 0 { 0 } else { m }, if null == 1 { 0 } else { l }, if null == 2 { 0 } else { s });
            assert!(!unsafe { removable_worker(m, base, l, s, 0, true, true) });
        }
    }

    #[test]
    fn park_timeout_ignores_samples_from_another_request() {
        use super::{ParkSample, witness};
        let sample = ParkSample::new();
        assert_eq!(sample.get(3), None);
        sample.record(3, witness::SAMPLED | witness::WORKER_READY);
        assert_eq!(sample.get(3), Some(witness::SAMPLED | witness::WORKER_READY));
        // The first park succeeded. The next one never got a qualified owner tick.
        assert_eq!(sample.get(4), None);
        sample.record(4, witness::SAMPLED | witness::CONNECTED);
        assert_eq!(sample.get(4), Some(witness::SAMPLED | witness::CONNECTED));
        assert_eq!(sample.get(3), None);
        // Zero is also a valid phase captured at expiry, distinct from no expiry.
        sample.record(4, 0);
        assert_eq!(sample.get(4), Some(0));
    }

    #[test]
    fn the_cut_waits_for_a_busy_manager_and_not_for_an_idle_one_that_is_still_connected() {
        use super::{parked_native, quiet_before_cut, removable_worker, witness, witness_bits, IDLE_HANDLER};
        #[repr(align(8))]
        struct Object([u8; 0x248]);
        let base = 0x1000;
        let mut manager = Object([0; 0x248]);
        let mut system = Object([0; 0x248]);
        let mut lower = Object([0; 0x248]);
        manager.0[0x18..0x20].copy_from_slice(&(base + IDLE_HANDLER).to_ne_bytes());
        let bits = |m: &Object, l: &Object, s: &Object, mesh| unsafe {
            witness_bits(m.0.as_ptr() as usize, base, l.0.as_ptr() as usize, s.0.as_ptr() as usize, mesh)
        };
        let parks = |m: &Object, l: &Object, s: &Object, mesh| unsafe {
            let (m, l, s) = (m.0.as_ptr() as usize, l.0.as_ptr() as usize, s.0.as_ptr() as usize);
            parked_native(m, base, l, s, mesh, true, true) || removable_worker(m, base, l, s, mesh, true, true)
        };
        // Quiet with and without the worker an entered visit leaves at Main.
        assert_eq!(bits(&manager, &lower, &system, 0), witness::SAMPLED);
        assert!(quiet_before_cut(bits(&manager, &lower, &system, 0)) && parks(&manager, &lower, &system, 0));
        system.0[1] = 1;
        system.0[0x30] = 8;
        let worker = witness::SAMPLED | witness::WORKER_READY | witness::WORKER;
        assert_eq!(bits(&manager, &lower, &system, 0), worker);
        assert!(quiet_before_cut(worker) && parks(&manager, &lower, &system, 0));
        // Each field the park later needs refuses before the cut too, under its own bit.
        let manager_fields = [
            (super::STAGE, witness::STAGE), (super::INDEX, witness::INDEX), (super::QUEUE, witness::QUEUE),
            (super::JOB, witness::JOB), (0x224, witness::PENDING), (0x18, witness::HANDLER),
            (0x20, witness::CALLBACK), (0x28, witness::CALLBACK), (0x30, witness::CALLBACK),
        ];
        // An idle manager that still holds its session (Eden row ssc-r274-yg-01, bits
        // 0x80000c80): nothing clears the flag while the transport lives, so the cut
        // goes ahead; the park itself still waits for the game to clear it.
        manager.0[super::CONNECTED] = 1;
        let held = bits(&manager, &lower, &system, 0);
        assert_eq!(held, 0x8000_0c80);
        assert_eq!(held, worker | witness::CONNECTED);
        assert!(quiet_before_cut(held) && !parks(&manager, &lower, &system, 0));
        // A busy manager waits whether or not it is connected.
        manager.0[super::JOB] = 1;
        assert!(!quiet_before_cut(bits(&manager, &lower, &system, 0)));
        manager.0[super::JOB] = 0;
        manager.0[super::CONNECTED] = 0;
        for (at, bit) in manager_fields {
            manager.0[at] ^= 1;
            let read = bits(&manager, &lower, &system, 0);
            assert_eq!(read, worker | bit, "manager {at:#x}");
            assert!(!quiet_before_cut(read) && !parks(&manager, &lower, &system, 0));
            manager.0[at] ^= 1;
        }
        for at in [0x30, 0x60, 0x70, 0x74] {
            lower.0[at] = 1;
            let read = bits(&manager, &lower, &system, 0);
            assert_eq!(read, worker | witness::LOWER, "lower {at:#x}");
            assert!(!quiet_before_cut(read) && !parks(&manager, &lower, &system, 0));
            lower.0[at] = 0;
        }
        let read = bits(&manager, &lower, &system, 1);
        assert_eq!(read, worker | witness::MESH);
        assert!(!quiet_before_cut(read) && !parks(&manager, &lower, &system, 1));
        // No sample is never quiet.
        assert!(!quiet_before_cut(0));
        assert!(!quiet_before_cut(witness::SAMPLED | witness::OTHER_OBJECTS | witness::STAGE));
    }

    #[test]
    fn a_stock_boot_endpoint_is_not_an_entered_visit_and_entry_cannot_cross_generations() {
        use crate::relay::{park_transport::Registry, quickplay::service::{BoundService, ServiceId}};
        let history = super::StockHistory::new();
        history.publication(Some(MAIN_ENDPOINT));
        history.freeze();
        assert!(history.unopened());
        assert!(!history.frozen_none()); // the old removal test treated this as entry
        let r = Registry::new();
        let stock = |n: u32| BoundService { service: ServiceId::Nintendo, generation: n.try_into().unwrap() };
        let boot = stock(1);
        r.activate(boot).unwrap();
        r.stock_activity(Some(boot), 0);
        r.seal(boot).unwrap();
        assert_eq!(r.sealed_native_entry(boot), Some(false));
        r.retire(boot).unwrap();

        let entered = stock(2);
        r.activate(entered).unwrap();
        r.stock_activity(Some(entered), 1);
        r.stock_activity(Some(entered), 0);
        assert_eq!(r.sealed_native_entry(entered), None);
        r.seal(entered).unwrap();
        assert_eq!(r.sealed_native_entry(entered), Some(true));
        assert_eq!(r.sealed_native_entry(boot), None);
        r.retire(entered).unwrap();

        let next = stock(3);
        r.activate(next).unwrap();
        r.stock_activity(Some(entered), 1);
        r.seal(next).unwrap();
        assert_eq!(r.sealed_native_entry(next), Some(false));
        r.uncertain(next);
        assert_eq!(r.sealed_native_entry(next), None);
    }

    #[test]
    fn park_needs_the_same_request_for_capture_transport_drain_and_native_idle() {
        let park = Transition::new();
        assert!(park.request(12, true));
        assert!(!park.advance(12, TransportEmpty, Drained));
        park.cut_captured(12, || panic!("seal before capture")).unwrap();
        assert!(park.advance(12, Requested, Running));
        park.cut_captured(11, || panic!("seal for stale request")).unwrap();
        park.cut_captured(12, || Ok(false)).unwrap();
        assert_eq!(park.owner(Running), Some(12));
        assert!(!park.advance(11, Running, TransportEmpty));
        assert!(!park.advance(12, TransportEmpty, Drained));
        park.cut_captured(12, || Ok(true)).unwrap();
        assert!(!park.advance(11, TransportEmpty, Drained));
        assert!(park.advance(12, TransportEmpty, Drained));
        // A retail stage publication invalidates an earlier idle sample.
        assert!(park.advance(12, Drained, TransportEmpty));
        assert!(!park.advance(12, Drained, Left));
        assert!(park.advance(12, TransportEmpty, Drained));
        assert!(park.advance(12, Drained, Left));
        assert!(park.reset(12, Left));
        assert!(park.request(13, true));
        assert!(!park.advance(12, TransportEmpty, Drained));
    }

    #[test]
    fn stock_publication_invalidates_a_sample_with_a_surviving_worker() {
        let history = super::StockHistory::new();
        history.freeze();
        assert!(history.frozen_none());
        let park = Transition::new();
        assert!(park.request(12, true));
        assert!(park.advance(12, Requested, Running));
        park.cut_captured(12, || Ok(true)).unwrap();
        assert!(park.advance(12, TransportEmpty, DrainedWithWorker));
        history.publication(Some(super::StockEndpoint(1, 2, 3)));
        assert!(!park.claim_park_idle(12, || history.frozen_none()));
        assert_eq!(park.owner(TransportEmpty), Some(12));
    }

    #[test]
    fn park_requires_native_and_transport_evidence() {
        #[repr(align(8))]
        struct Object([u8; 0x248]);
        let base = 0x1000;
        let mut manager = Object([0; 0x248]);
        manager.0[0x18..0x20].copy_from_slice(&(base + super::IDLE_HANDLER).to_ne_bytes());
        let mut lower = Object([0; 0x248]);
        let mut system = Object([0; 0x248]);
        let check = |m: &Object, l: &Object, s: &Object, mesh, proof, untouched| unsafe {
            super::parked_native(m.0.as_ptr() as usize, base, l.0.as_ptr() as usize,
                                 s.0.as_ptr() as usize, mesh, proof, untouched)
        };
        assert!(check(&manager, &lower, &system, 0, true, false));
        system.0[1] = 1;
        assert!(!check(&manager, &lower, &system, 0, true, true));
        system.0[0x30] = 7;
        assert!(check(&manager, &lower, &system, 0, true, true));
        assert!(!check(&manager, &lower, &system, 0, false, true));
        assert!(!check(&manager, &lower, &system, 0, true, false));
        assert!(!check(&manager, &lower, &system, 1, true, true));
        for offset in [super::CONNECTED, super::JOB, super::QUEUE, super::STAGE, 0x224] {
            manager.0[offset] = 1;
            assert!(!check(&manager, &lower, &system, 0, true, true));
            manager.0[offset] = 0;
        }
        lower.0[0x60] = 1;
        assert!(!check(&manager, &lower, &system, 0, true, true));
    }

    #[test]
    fn frozen_none_excludes_publication_and_sticky_activity() {
        let history = super::StockHistory::new();
        assert!(!history.frozen_none());
        history.freeze();
        assert!(history.frozen_none());
        history.publication(Some(MAIN_ENDPOINT));
        assert!(!history.frozen_none());
        let marks: [fn(&super::StockHistory); 2] = [super::StockHistory::opened, |h| h.online_activity(1)];
        for mark in marks {
            let history = super::StockHistory::new();
            history.freeze();
            mark(&history);
            assert!(!history.frozen_none());
        }
        let boot = super::StockHistory::new();
        boot.publication(Some(MAIN_ENDPOINT));
        boot.freeze();
        assert!(!boot.frozen_none());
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
        assert!(history.unopened());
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
        assert!(!history.unopened());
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
        assert!(history.unopened());
        history.publication(Some(MAIN_ENDPOINT));
        history.freeze();
        assert!(!history.unopened());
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





    // 2618-0201: the player's own Back crossed the setter edge first.
    #[test]
    fn return_l3_after_recorded_back_switches_without_rederiving() {
        let change = Transition::new();
        assert!(change.request(7, super::left_online(1, 0) && super::owner_at_main(7, true, 7, 7, 7)));
        assert!(change.switchable(7, |_| panic!("a recorded Back needs no settled witness")));
        assert_eq!(change.owner(Requested), Some(7));
        // A lease lost after that Back keeps the same owner switchable.
        change.fail(7);
        assert!(change.switchable(7, |_| panic!("Failed needs no settled witness")));
        assert_eq!(change.owner(Failed), Some(7));
    }

    // 2618-0006: the title's cleanup returned to Main without the setter edge.
    #[test]
    fn return_l3_after_title_cleanup_records_the_same_back_owner() {
        let change = Transition::new();
        let settled = |key| super::returned_to_main(true, true, super::owner_at_main(key, true, 7, 7, 7));
        assert!(change.switchable(7, settled));
        assert_eq!(change.owner(Requested), Some(7));
        assert!(!change.draining());
        // PARK drains it exactly as after an ordinary Back.
        assert!(change.reset(7, Requested));
        assert!(!change.busy());
    }

    #[test]
    fn return_l3_refuses_without_every_back_witness() {
        for mask in 0u8..7 {
            let change = Transition::new();
            let witness = |key| super::returned_to_main(mask & 1 != 0, mask & 2 != 0,
                                                       super::owner_at_main(key, mask & 4 != 0, 7, 7, 7));
            assert!(!change.switchable(7, witness));
            assert!(!change.busy());
        }
        for (native, ready, selected) in [(8, 7, 7), (7, 0, 7), (7, 7, 0)] {
            let change = Transition::new();
            let witness = |key| super::returned_to_main(true, true,
                                                       super::owner_at_main(key, true, native, ready, selected));
            assert!(!change.switchable(7, witness));
            assert!(!change.busy());
        }
    }

    // The lease was lost inside Online: no Back record, no secure observation, no entry.
    #[test]
    fn return_l3_after_the_visit_ended_by_itself_records_the_owner_for_the_park() {
        let ended = |key| super::ended_at_main(key, true, true, 7, 0, 0, true);
        let change = Transition::new();
        assert!(change.switchable(7, |key| super::returned_to_main(true, false, false) || ended(key)));
        assert_eq!(change.owner(Requested), Some(7));
        assert!(!change.draining());
        // Each witness is needed, and a live entry or another owner is not this case.
        let cases = [
            (false, true, 7, 0, 0, true), (true, false, 7, 0, 0, true), (true, true, 8, 0, 0, true),
            (true, true, 0, 0, 0, true), (true, true, 7, 7, 0, true), (true, true, 7, 0, 7, true),
            (true, true, 7, 0, 0, false),
        ];
        for (online_clear, main_menu, native, ready, selected, save_waits) in cases {
            let change = Transition::new();
            assert!(!change.switchable(7, |key| super::ended_at_main(
                key, online_clear, main_menu, native, ready, selected, save_waits)));
            assert!(!change.busy());
        }
    }

    // P2 C15: the Online press raised the error applet before any Secure session (Eden row
    // online-applet: 2056-2306, OK, back at Main); native, readiness and selection still the visit's.
    #[test]
    fn return_l3_after_an_entry_error_before_any_secure_session_records_the_owner_for_the_park() {
        let at_main = super::owner_at_main(7, true, 7, 7, 7);
        // Before C15 neither witness held here, and L3 was dropped without a word.
        let before = |key| super::returned_to_main(true, false, at_main)
            || super::ended_at_main(key, true, true, 7, 7, 7, true);
        assert!(!Transition::new().switchable(7, before));
        let change = Transition::new();
        assert!(change.switchable(7, |key| before(key) || super::entry_failed_at_main(key, true, at_main, false, 7)));
        assert_eq!(change.owner(Requested), Some(7));
        assert!(!change.draining());
        // Each witness is needed: still in Online, not the owner at Main, a Secure session
        // (the Back path covers that), no error, or another visit's error.
        let cases = [(false, true, false, 7), (true, false, false, 7), (true, true, true, 7), (true, true, false, 0),
                     (true, true, false, 8)];
        for (online_clear, owner_at_main, secure, error) in cases {
            let change = Transition::new();
            assert!(!change.switchable(7, |key| super::entry_failed_at_main(key, online_clear, owner_at_main, secure, error)));
            assert!(!change.busy());
        }
        assert!(!super::entry_failed_at_main(0, true, true, false, 0), "no visit");
        // A readiness or selection already withdrawn is the ended case, not this one.
        assert!(!super::owner_at_main(7, true, 7, 0, 0));
        // The gate and the hooks read the same witnesses (source scan; none of them runs on the host).
        let gate = include_str!("teardown.rs");
        assert!(gate.contains("|| super::entry_failed_at_main(key, teardown_native::at_main(), old_at_main(key),\n                teardown_native::owns_secure_session(u64::from(key)), teardown_native::entry_error()))"));
        let native = include_str!("teardown_native.rs");
        let note = &native[native.find("fn show_entry_error(").unwrap()..native.find("fn entry_error()").unwrap()];
        assert!(note.contains("owns_secure_session(owner)") && !note.contains("lock") && !note.contains("event("));
        let resume = &native[native.find("fn forget(").unwrap()..native.find("static ENTRY_ERROR").unwrap()];
        assert_eq!(resume.matches("ENTRY_ERROR.compare_exchange(key, 0").count(), 2, "forget and re-entry clear it");
        let view = include_str!("game_view.rs");
        assert_eq!(view.matches("super::teardown_native::show_entry_error(||").count(), 2, "both error applet imports");
    }

    #[test]
    fn the_applet_must_return_to_the_same_pre_secure_entry() {
        use std::cell::Cell;
        for (before, after, expected) in [
            (7, 7, Some(7)), (0, 7, None), (7, 0, None), (7, 8, None), (0, 0, None),
        ] {
            let current = Cell::new(before);
            let calls = Cell::new(0);
            let result = super::completed_entry_error(|| current.get(), || {
                calls.set(calls.get() + 1);
                current.set(after);
            });
            assert_eq!(calls.get(), 1);
            assert_eq!(result, expected);
        }
    }

    #[test]
    fn return_l3_never_replaces_another_transition() {
        for phase in [Running, TransportEmpty, Drained, Left, Recovering] {
            let change = Transition::new();
            change.0.store(Transition::word(7, phase), std::sync::atomic::Ordering::Release);
            assert!(!change.switchable(7, |_| panic!("an existing transition is not re-derived")));
            assert_eq!(change.owner(phase), Some(7));
        }
        let change = Transition::new();
        assert!(change.request(8, true));
        assert!(!change.switchable(7, |_| panic!("another owner's Back is not re-derived")));
        assert_eq!(change.owner(Requested), Some(8));
        assert!(change.switchable(0, |_| panic!("no owner needs no witness")));
        assert!(!Transition::new().switchable(u64::from(u32::MAX) + 1, |_| true));
    }

    #[test]
    fn the_same_visit_reenters_online_after_its_back_but_never_during_a_retirement() {
        // No record: the title returned to Main by itself.
        let change = Transition::new();
        assert!(change.readmit(7));
        assert!(!change.busy());
        assert!(!change.readmit(0));
        // The visit's own Back record is consumed; another visit's is not.
        assert!(change.request(7, super::left_online(1, 0)));
        assert!(!change.readmit(8));
        assert_eq!(change.owner(Requested), Some(7));
        assert!(change.readmit(7));
        assert!(!change.busy());
        // A second Back is recorded as the first was.
        assert!(change.request(7, super::left_online(1, 0)));
        assert_eq!(change.owner(Requested), Some(7));
        // The observation returns from retirement to the attached form, for its own key only.
        let observation = super::VisitObservation::new();
        observation.attach_secure(7);
        observation.begin_retirement(7);
        observation.mark_idle(7);
        assert!(!observation.owns_secure(7));
        observation.resume_secure(8);
        assert!(!observation.owns_secure(7) && observation.old_idle(7));
        observation.resume_secure(7);
        assert!(observation.owns_secure(7) && !observation.old_idle(7));
        // A late stage update for the old Back cannot set a bit on the re-entered key.
        observation.stage_changed(7, true);
        observation.mark_idle(7);
        assert!(observation.owns_secure(7));
        // An attached or empty word is left as it is.
        observation.resume_secure(7);
        assert!(observation.owns_secure(7));
        let empty = super::VisitObservation::new();
        empty.resume_secure(7);
        assert_eq!(empty.word(), 0);
        for phase in [Running, TransportEmpty, Drained, DrainedWithWorker, Left, Failed, Recovering] {
            let change = Transition::new();
            change.0.store(Transition::word(7, phase), std::sync::atomic::Ordering::Release);
            assert!(!change.readmit(7));
            assert_eq!(change.owner(phase), Some(7));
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
        for (from, to) in [(Requested, Running), (Running, TransportEmpty), (TransportEmpty, Drained), (Drained, Left)] {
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
        for failed_at in [Requested, Running, TransportEmpty, Drained] {
            let change = Transition::new();
            assert!(change.request(11, true));
            for (from, to) in [(Requested, Running), (Running, TransportEmpty), (TransportEmpty, Drained)] {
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

    #[test]
    fn every_phase_is_read_back_and_maps_to_a_park_name() {
        use crate::net_state::Park;
        assert!(Transition::new().phase().is_none());
        let all = [
            (Requested, Park::Requested), (Running, Park::Running), (Drained, Park::Drained),
            (Left, Park::Left), (Failed, Park::Failed), (Recovering, Park::Recovering),
            (TransportEmpty, Park::Running), (DrainedWithWorker, Park::Drained),
        ];
        for (phase, park) in all {
            let held = Transition(std::sync::atomic::AtomicU64::new(Transition::word(7, phase)));
            assert!(held.phase() == Some(phase));
            assert_eq!(phase.park(), park);
        }
    }
}
