//! Only the native owner tick can retire a connected session. The UI can refuse a
//! timed-out request without the editor, including one still queued behind an applet.
use super::{
    activate_preinstalled, destination, editor, local_scene, save_view, teardown, ServiceId, NATIVE,
    PRIVATE_ROUTE, READY, SELECTED, TEARDOWN,
};
use crate::{
    dashboard_layout::BannerMode,
    relay::quickplay::service::switching::{Deadline, Phase, Request},
};
use std::{
    io,
    sync::{
        atomic::Ordering::{Acquire, Release},
        Mutex, MutexGuard, TryLockError,
    },
};

static CLOCK: Deadline = Deadline::new();
static SWITCH: Mutex<Request> = Mutex::new(Request::new());
const CLOSED: &str = "Online switch closed";
const SERVICE_LIST: &str = "sd:/ultimate/smash-switch-connect/online-services.txt";

// Only local state and generation-checked atomic operations under this lock.
// No worker I/O, native calls, teardown work or potentially blocking waits.
fn observe(s: &mut Request) {
    if let Some((id, old)) = s.expire(super::super::dashboard::tick(), &CLOCK) {
        match old {
            Phase::Queued => editor::REQUEST.withdraw(id, editor::Action::NextService),
            Phase::Working => teardown::abandon_stock(id),
            Phase::Opening(generation) => super::rejected(generation),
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

pub(in crate::runtime) fn request() -> bool {
    if super::interrupted_boot()
        || !local_scene::main_menu()
        || editor::pending_transition()
        || NATIVE.load(Acquire) != 0 && TEARDOWN.owner(super::Phase::Failed).is_none()
    {
        return false;
    }
    let Some(mut s) = ui_state() else { return false };
    observe(&mut s);
    let Some(id) = s.start(editor::form_generation(), super::super::dashboard::tick(), &CLOCK) else {
        return false;
    };
    if !editor::REQUEST.post(id, editor::Action::NextService) {
        s.refuse(id, &CLOCK);
        return false;
    }
    true
}

pub(in crate::runtime) fn reject(id: u32) -> bool {
    worker().refuse(id, &CLOCK)
}
pub(in crate::runtime) fn failed_open(generation: u32, direct: bool) -> bool {
    worker().failed_open(generation, direct && editor::form_generation() == generation, &CLOCK)
}

pub(super) fn publish_ready(key: u64) -> io::Result<()> {
    let mut state = worker();
    if SELECTED.load(Acquire) != key || !state.admit(key as u32, super::super::dashboard::tick(), &CLOCK) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    READY.store(key, Release);
    Ok(())
}

pub(in crate::runtime) struct Change {
    pub(in crate::runtime) id: u32,
    target: ServiceId,
    stock_exit: bool,
}

impl Change {
    pub(in crate::runtime) fn begin(id: u32) -> Result<Option<Self>, &'static str> {
        if !worker().claim(id, editor::form_generation())
            || !local_scene::main_menu()
            || editor::pending_transition()
        {
            return Err(CLOSED);
        }
        if TEARDOWN.busy() && !teardown::recover_on_selection() {
            return Err("Previous Online visit has not retired");
        }
        let from = destination().ok_or("Previous private save has not retired")?;
        // Neutral list I/O runs outside the state lock, on the editor only.
        let target = crate::relay::quickplay::service::EnabledServices::load(SERVICE_LIST.as_ref()).next(from);
        if !worker().working(id) {
            return Err(CLOSED);
        }
        if target != from && target != ServiceId::Nintendo && !activate_preinstalled() {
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
        let stock_exit = from == ServiceId::Nintendo;
        // A distinct request ID keeps a late native result separate from a retry
        // even when both L3 presses came from the same Main form generation.
        // restriction: INTERNAL-ONLINE
        if stock_exit && !teardown::request_stock(id) {
            return Err("Native Online retirement unavailable");
        }
        Ok(Some(Self { id, target, stock_exit }))
    }

    pub(in crate::runtime) fn working(&self) -> bool {
        worker().working(self.id)
    }

    pub(in crate::runtime) fn advance(&mut self) -> Result<Option<ServiceId>, &'static str> {
        if self.stock_exit {
            // Even after UI timeout consume the genuine old terminal result.
            // Without it the old native retirement continues to own this path.
            let Some(ok) = teardown::take_stock_result(self.id) else { return Ok(None) };
            self.stock_exit = false;
            if !ok {
                return Err("Native Online logout did not complete");
            }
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
        if self.target == ServiceId::Nintendo && !CLOCK.finish(super::super::dashboard::tick()) {
            return Err(CLOSED);
        }
        editor::close();
        PRIVATE_ROUTE.store(self.target as u8, Release);
        s.phase = if self.target == ServiceId::Nintendo {
            Phase::Idle
        } else {
            let generation = editor::form_generation();
            if !super::reserve_selection(crate::relay::quickplay::profile::NativeProfile::OpenSmash, generation) {
                s.refuse(self.id, &CLOCK);
                return Err(CLOSED);
            }
            Phase::Opening(generation)
        };
        Ok(Some(self.target))
    }
}
