//! Only the native owner tick can retire a connected session. The UI can refuse a
//! timed-out request without the editor, including one still queued behind an applet.
use super::{
    warm_preinstalled, destination, editor, local_scene, save_view, teardown, ServiceId, NATIVE,
    PRIVATE_BOOT, PRIVATE_ROUTE, READY, SELECTED, TEARDOWN,
};
use crate::{
    dashboard_layout::BannerMode,
    relay::quickplay::service::switching::{Cause, Deadline, Phase, Request, Restored, Step},
};
use std::{
    io,
    sync::{
        atomic::{AtomicU32, AtomicU8, Ordering::{Acquire, Release}},
        Mutex, MutexGuard, TryLockError,
    },
};

pub(super) static CLOCK: Deadline = Deadline::new();
// Only the not-yet-admitted replacement consults the switch deadline. An admitted
// predecessor is independently sealed at its final submission boundaries.
static OPENING: AtomicU32 = AtomicU32::new(0);
// The park phase the switch limit found, kept for the editor's `park_timeout` line.
static EXPIRED_PARK: teardown::ParkSample = teardown::ParkSample::new();

pub(super) fn opening_permitted(generation: u32) -> bool {
    CLOCK.allows_opening(OPENING.load(Acquire), generation, super::super::dashboard::tick)
}

static SWITCH: Mutex<Request> = Mutex::new(Request::new());
// Why the last switch or open did not finish, for the banner. 0 is unknown.
// Cleared by the next L3, an admission, and entering Nintendo Online.
// The same byte also holds the file-defined row it happened on (`Cause::pack`),
// so the text can name that service after the route has gone back to Nintendo.
static CAUSE: AtomicU8 = AtomicU8::new(0);
// Once Nintendo is back in charge the banner shows that cause for three
// seconds only. The byte itself stays, for the next L3 and for `ssc.net/1`.
static RESTORED: Restored = Restored::new();

/// UI pass: the banner while Nintendo is in charge and no switch is pending or latched.
pub(in crate::runtime) fn restored_banner() -> BannerMode {
    Cause::restored_banner(cause(), cause_name(), &RESTORED, super::super::dashboard::tick())
}

pub(in crate::runtime) fn cause() -> Option<Cause> {
    Cause::unpack(CAUSE.load(Acquire)).0
}
/// The token of the file-defined service the cause happened on, if any.
pub(in crate::runtime) fn cause_name() -> Option<&'static str> {
    use crate::relay::quickplay::service::{BUILT_IN_ROWS, SERVICES};
    let row = Cause::unpack(CAUSE.load(Acquire)).1?;
    SERVICES.get(BUILT_IN_ROWS + row).map(|entry| entry.id.token())
}
fn file_row(service: Option<ServiceId>) -> Option<usize> {
    (service? as usize).checked_sub(crate::relay::quickplay::service::BUILT_IN_ROWS)
}
/// A row recorded earlier in the same attempt is kept: by then the route may
/// be back on Nintendo. Otherwise the route names the service that failed.
pub(in crate::runtime) fn set_cause(cause: Cause) {
    let route = file_row(destination());
    RESTORED.reset();
    let _ = CAUSE.fetch_update(Release, Acquire, |old| Some(cause.pack(Cause::unpack(old).1.or(route))));
    crate::net_state::TAPS.cause(Some(cause));
}
pub(in crate::runtime) fn clear_cause() {
    RESTORED.reset();
    CAUSE.store(0, Release);
}
/// Record the cause behind a status text; an unlisted text changes nothing.
pub(in crate::runtime) fn note(status: &str) {
    match Cause::of(status) {
        Some(cause) => set_cause(cause),
        // A failure whose status text has no listed cause: the banner says "Switch failed".
        // A cause the switch limit already recorded for this attempt stays reported.
        None => if cause().is_none() { crate::net_state::TAPS.cause(None) },
    }
}
const CLOSED: &str = "Online switch closed";
pub(super) const SERVICE_LIST: &str = "sd:/ultimate/smash-switch-connect/online-services.txt";

// Only local state and generation-checked atomic operations under this lock.
// No worker I/O, native calls, teardown work or potentially blocking waits.
fn observe(s: &mut Request) {
    if let Some((id, old)) = s.expire(super::super::dashboard::tick(), &CLOCK) {
        if let Some(cause) = Cause::of_expiry(old) { set_cause(cause); }
        match old {
            Phase::Queued => editor::REQUEST.withdraw(id, editor::Action::NextService),
            Phase::Working => {
                EXPIRED_PARK.record(id, teardown::park_phase_number());
                teardown::abandon_park(id);
            }
            Phase::Opening(generation) => {
                super::rejected(generation);
                OPENING.store(0, Release);
            }
            _ => (),
        }
    }
}

fn ui_state() -> Option<MutexGuard<'static, Request>> {
    match SWITCH.try_lock() {
        Ok(s) => Some(s),
        Err(TryLockError::WouldBlock) => None,
        Err(TryLockError::Poisoned(e)) => Some(e.into_inner()),
    }
}

fn worker() -> MutexGuard<'static, Request> {
    let mut s = SWITCH.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    observe(&mut s);
    s
}

pub(super) fn warm() {
    drop(worker());
}

pub(in crate::runtime) fn banner() -> Option<BannerMode> {
    let mode = CLOCK.banner(super::super::dashboard::tick());
    if matches!(mode, Some(BannerMode::Refused)) {
        if let Some(mut state) = ui_state() {
            observe(&mut state);
        }
    }
    mode
}

pub(in crate::runtime) fn request() -> bool { start(false) }

/// UI pass: after a passed-through row's notice was shown for `CAUSE_SHOWN`, the cycle moves
/// on by itself, as if L3 was pressed. try_lock only; never waits.
pub(in crate::runtime) fn auto_request() -> bool {
    ui_state().is_some_and(|s| s.auto_due(super::super::dashboard::tick())) && start(true)
}

fn start(auto: bool) -> bool {
    if super::interrupted_boot()
        || !local_scene::main_menu()
        || editor::pending_transition()
        || !teardown::switchable_at_main()
    {
        return false;
    }
    let Some(mut s) = ui_state() else { return false };
    observe(&mut s);
    let (form, tick) = (editor::form_generation(), super::super::dashboard::tick());
    let started = if auto { s.start_auto(form, tick, &CLOCK) } else { s.start(form, tick, &CLOCK) };
    let Some(id) = started else {
        return false;
    };
    if !editor::REQUEST.post(id, editor::Action::NextService) {
        s.refuse(id, &CLOCK);
        return false;
    }
    crate::net_state::TAPS.visit(crate::net_state::Visit::Requested);
    // Entering Nintendo Online dismisses the fallback and starts a fresh cycle.
    if cause().is_none() { s.after_fallback = None; }
    clear_cause();
    true
}

pub(in crate::runtime) fn reject(id: u32) -> bool {
    worker().refuse(id, &CLOCK)
}
pub(in crate::runtime) fn failed_open(generation: u32, direct: bool) -> bool {
    let mut state = worker();
    if !state.failed_open(generation, direct && editor::form_generation() == generation, &CLOCK) {
        return false;
    }
    let _ = OPENING.compare_exchange(generation, 0, std::sync::atomic::Ordering::AcqRel, Acquire);
    true
}

pub(super) fn publish_ready(key: u64) -> io::Result<()> {
    let mut state = worker();
    if SELECTED.load(Acquire) != key || !state.admit(key as u32, super::super::dashboard::tick(), &CLOCK) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    READY.store(key, Release);
    crate::net_state::TAPS.visit(crate::net_state::Visit::Admitted);
    OPENING.store(0, Release);
    clear_cause();
    Ok(())
}

pub(in crate::runtime) struct Change {
    pub(in crate::runtime) id: u32,
    target: ServiceId,
    old: super::BoundService,
    retired: bool,
}

// Once the failed open has been claimed the editor must still publish its
// status, even if the return itself could not be armed.
pub(in crate::runtime) enum Fallback {
    Started(Change),
    Refused,
}

impl Change {
    /// `opensmash_session`: the editor's OpenSmash account holds a session. Without one the
    /// OpenSmash row is passed through: its usual notice, then the cycle moves on by itself.
    /// `pando_session`: the same for the Pando account, read only when Pando is the target.
    pub(in crate::runtime) fn begin(id: u32, opensmash_session: impl FnOnce() -> bool,
                                    pando_session: impl FnOnce() -> bool) -> Result<Option<Self>, &'static str> {
        if !worker().claim(id, editor::form_generation())
            || !local_scene::main_menu()
            || editor::pending_transition()
        {
            return Err(CLOSED);
        }
        if TEARDOWN.busy() && teardown::back_owner().is_none() && !teardown::recover_on_selection() {
            return Err("Previous Online visit has not retired");
        }
        let route = destination().ok_or("Previous private save has not retired")?;
        // The Pando row runs on Nintendo's route; the cycle continues from the row itself.
        let from = super::selected_row().unwrap_or(route);
        // Neutral list I/O runs outside the state lock, on the editor only.
        let enabled = crate::relay::quickplay::service::EnabledServices::load(SERVICE_LIST.as_ref());
        let target = {
            let mut s = worker();
            if !s.working(id) { return Err(CLOSED); }
            s.next_service(from, enabled)
        };
        // This can load and recover a saved account. Each row reads only its own store,
        // only when it is the target, and the switch guard has already been dropped.
        let session = match target {
            ServiceId::OpenSmash => opensmash_session(),
            ServiceId::Pando => pando_session(),
            _ => true,
        };
        if !session {
            // Nothing is armed or parked: Online never opens on a row passed through. Its
            // usual notice, then the cycle moves on by itself (R769), ending on Nintendo.
            let mut s = worker();
            if !s.working(id) { return Err(CLOSED); }
            s.pass_through(target, super::super::dashboard::tick());
            // The notice names the row passed through: "No Pando account" or "No OpenSmash account".
            return Err(if target == ServiceId::Pando { crate::relay::quickplay::pando::text::SIGN_IN_FIRST }
                       else { "Sign in from Account first" });
        }
        if route == ServiceId::Nintendo && matches!(target, ServiceId::Pando | ServiceId::Nintendo) {
            return Self::select_on_retail_route(id, target);
        }
        if target != from && target != ServiceId::Nintendo && !warm_preinstalled() {
            // The route has not moved yet, so name the service that was asked for.
            CAUSE.store(Cause::row_bits(file_row(Some(target))), Release);
            // restriction: INTERNAL-ONLINE
            return Err("Private Online unavailable");
        }
        let mut s = worker();
        if !s.working(id) {
            return Err(CLOSED);
        }
        if target == from {
            if !CLOCK.finish(super::super::dashboard::tick()) {
                return Err(CLOSED);
            }
            s.phase = Phase::Idle;
            return Ok(None);
        }
        let old = super::park::owner().filter(|old| old.service == route)
            .ok_or("Online transport ownership unknown")?;
        s.arm(id, super::super::dashboard::tick(), &CLOCK, target, &PRIVATE_BOOT,
            || teardown::request_park(id))?;
        if !s.commit(id, Step::Park, super::super::dashboard::tick(), &CLOCK) {
            teardown::abandon_park(id);
            return Err(CLOSED);
        }
        Ok(Some(Self { id, target, old, retired: false }))
    }

    /// Between the two rows that run on Nintendo's route (Pando stage P1): no park, and the
    /// route stays. Pando is selected only when a fresh check made for this press sees the
    /// emulator's redirect; otherwise the next press continues past it. Editor thread only.
    #[inline(never)]
    fn select_on_retail_route(id: u32, target: ServiceId) -> Result<Option<Self>, &'static str> {
        use super::pando;
        // Outside the state lock: the check waits for its lookups. Its routes go to the open.
        let routes = if target == ServiceId::Pando {
            pando::select(pando::SELECT_LIMIT, super::super::dashboard::tick())
        } else { None };
        let admitted = target != ServiceId::Pando || routes.is_some();
        let outcome = {
            let mut s = worker();
            if !s.working(id) {
                Err(CLOSED)
            } else if !admitted {
                // Not set up, or an inconclusive check: cannot open. Its notice, then on by itself.
                s.pass_through(ServiceId::Pando, super::super::dashboard::tick());
                Err(crate::relay::quickplay::pando::text::NOT_ACTIVE)
            } else if !CLOCK.finish(super::super::dashboard::tick()) {
                Err(CLOSED)
            } else {
                let tick = super::super::dashboard::tick();
                match routes { Some(routes) => pando::choose(routes, tick), None => pando::deselect() }
                s.phase = Phase::Idle;
                Ok(None)
            }
        };
        if outcome.is_ok() && target == ServiceId::Pando {
            super::super::event("Pando Online selected: redirect verified");
        }
        outcome
    }

    /// The open of `generation` failed after the route moved to a private
    /// service. Start the return to Nintendo: the same park as an L3 from
    /// that service, with the target fixed. None leaves the caller on the
    /// existing failed-open path. Editor thread only.
    pub(in crate::runtime) fn fall_back(generation: u32, cause: Cause) -> Option<Fallback> {
        if !local_scene::main_menu() || editor::pending_transition() || TEARDOWN.busy() {
            return None;
        }
        let from = destination().filter(|service| *service != ServiceId::Nintendo)?;
        let old = super::park::owner().filter(|old| old.service == from)?;
        let mut s = worker();
        let tick = super::super::dashboard::tick();
        let id = s.fall_back(generation, cause, tick, &CLOCK)?;
        let _ = OPENING.compare_exchange(generation, 0, std::sync::atomic::Ordering::AcqRel, Acquire);
        set_cause(cause);
        let armed = s.arm(id, tick, &CLOCK, ServiceId::Nintendo, &PRIVATE_BOOT, || teardown::request_park(id));
        if armed.is_err() || !s.commit(id, Step::Park, tick, &CLOCK) {
            teardown::abandon_park(id);
            s.refuse(id, &CLOCK);
            if let Err(reason) = armed { note(reason); }
            return Some(Fallback::Refused);
        }
        s.after_fallback = Some(from);
        Some(Fallback::Started(Self { id, target: ServiceId::Nintendo, old, retired: false }))
    }

    /// `depart` runs once the old manager is captured and before its sockets are
    /// sealed: the last moment the old visit can still write to its relay.
    pub(in crate::runtime) fn advance(&mut self, depart: impl FnOnce(super::BoundService)) -> Result<Option<ServiceId>, &'static str> {
        if !worker().working(self.id) { return Err(CLOSED); }
        // Sealing also revokes the editor's private Entry. Wait for the old
        // manager to be captured before either sealing or aborting its sockets.
        teardown::cut_captured(self.id, || {
            depart(self.old);
            if !super::park::seal(self.old)? { return Ok(false); }
            super::park::abort(self.old)?;
            Ok(super::park::drained(self.old))
        })?;
        if !teardown::park_complete(self.id) { return Ok(None); }
        if self.old.service != ServiceId::Nintendo &&
            !teardown::release_parked_visit(self.old.generation.get()) {
            return Err("Previous Online visit is still open");
        }
        let mut s = worker();
        if !s.working(self.id) {
            return Err(CLOSED);
        }
        if NATIVE.load(Acquire) != 0
            || READY.load(Acquire) != 0
            || SELECTED.load(Acquire) != 0
            || TEARDOWN.busy()
            || save_view::busy()
        {
            return Ok(None);
        }
        if !local_scene::main_menu() || editor::pending_transition() {
            return Err("Online menu changed");
        }
        // No allocation or I/O here. Request ownership and route publication
        // remain one decision with respect to expiry on the UI.
        if !teardown::claim_idle(self.id) { return Ok(None); }
        if !super::park::retire(self.old) {
            teardown::resample_idle(self.id);
            return Ok(None);
        }
        // The old owner is gone for good. A failure below leaves the route on
        // its service; the editor then gives that service a new owner.
        self.retired = true;
        if self.target == ServiceId::Nintendo {
            if !CLOCK.finish(super::super::dashboard::tick()) { return Err(CLOSED); }
            let generation = self.id.checked_add(1).and_then(std::num::NonZeroU32::new).ok_or(CLOSED)?;
            if !super::park::activate(super::BoundService { service: self.target, generation }) {
                return Err(CLOSED);
            }
            editor::close();
            super::pando::deselect();
            PRIVATE_ROUTE.store(self.target as u8, Release);
            s.phase = Phase::Idle;
        } else {
            if !s.commit(self.id, Step::Open, super::super::dashboard::tick(), &CLOCK) {
                return Err(CLOSED);
            }
            editor::close();
            let generation = editor::form_generation();
            OPENING.store(generation, Release);
            // The route leaves Nintendo's: the Pando row, which runs on it, is no longer selected.
            super::pando::deselect();
            let previous = PRIVATE_ROUTE.swap(self.target as u8, std::sync::atomic::Ordering::AcqRel);
            if !super::reserve_selection(crate::relay::quickplay::profile::NativeProfile::OpenSmash, generation) {
                PRIVATE_ROUTE.store(previous, Release);
                OPENING.store(0, Release);
                s.refuse(self.id, &CLOCK);
                return Err(CLOSED);
            }
            s.phase = Phase::Opening(generation);
            observe(&mut s);
            if s.phase != Phase::Opening(generation) {
                // The reservation activated the target's owner. Keep the route
                // on it, as an expiry one pass later does.
                return Err(CLOSED);
            }
        }
        Ok(Some(self.target))
    }

    /// After this change was rejected: the events.log line saying what its park
    /// still waited for, when the switch limit is what ended it. Editor thread only.
    pub(in crate::runtime) fn park_timeout_line(&self) -> Option<String> {
        // The next L3 may already have cleared the banner cause.
        let phase = EXPIRED_PARK.get(self.id)?;
        let census = super::park::inventory(self.old)
            .map(|i| (i.sends_sealed, i.sockets, i.tls, i.clients));
        Some(super::super::event_log::park_timeout(
            phase, census,
            super::retail_tcp::transport_workers_drained(self.old),
            super::teardown_native::park_sample(self.id),
        ))
    }

    /// The owner retired by a switch that then failed, with its request id.
    pub(in crate::runtime) fn stranded(&self) -> Option<(u32, super::BoundService)> {
        self.retired.then_some((self.id, self.old))
    }
}

/// Give the route's service an owner again after a switch failed past the
/// retirement of `old`. Returns false while the registry is busy; the editor
/// calls again on its next pass. Editor thread only.
pub(in crate::runtime) fn restore_owner(id: u32, old: super::BoundService) -> bool {
    use crate::relay::quickplay::service::switching::successor;
    // An owner is present when the target was activated before the failure.
    if super::park::owner().is_some() || super::destination() != Some(old.service) { return true; }
    if successor(id, editor::form_generation(), old).is_none() {
        // The successful paths close the old form at this point too.
        editor::close();
    }
    match successor(id, editor::form_generation(), old) {
        Some(next) => super::park::activate(next),
        None => {
            super::super::event("Online transport owner could not be restored");
            true
        }
    }
}

impl Drop for Change {
    fn drop(&mut self) {
        teardown::abandon_park(self.id);
        // The park's own closes come after the visit's forward has reported.
        super::retail_tcp::report_unclosed();
    }
}
