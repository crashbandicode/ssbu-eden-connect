//! The editor owns the switch. Only the native owner tick can retire a connected session.
use super::{destination, editor, install_adapters, local_scene, save_view, teardown,
            teardown_native, ServiceId, NATIVE, PRIVATE_ROUTE, READY, SELECTED, TEARDOWN};
use std::sync::atomic::{AtomicU8, Ordering::{Acquire, AcqRel, Release}};

const IDLE: u8 = 0;
const PENDING: u8 = 1;
const REFUSED: u8 = 2;
static STATUS: AtomicU8 = AtomicU8::new(IDLE);

pub(in crate::runtime) fn pending() -> bool { STATUS.load(Acquire) == PENDING }
pub(super) fn refused() -> bool { STATUS.load(Acquire) == REFUSED }

/// Admission requires an authenticated fixed LAN companion bound to this
/// visit. A provisioning file alone cannot admit the pending adapter.
pub(in crate::runtime) fn eden_nso_available() -> bool { false }

/// The top-level menu owner calls this on the single eligible L3 edge.
pub(in crate::runtime) fn request() -> bool {
    if super::interrupted_boot() || !local_scene::main_menu() || editor::pending_transition()
        || NATIVE.load(Acquire) != 0 && TEARDOWN.owner(super::Phase::Failed).is_none() {
        return false;
    }
    if STATUS.fetch_update(AcqRel, Acquire, |old| (old != PENDING).then_some(PENDING)).is_err() {
        return false;
    }
    if !editor::request(editor::Action::NextService) {
        STATUS.store(REFUSED, Release);
        return false;
    }
    true
}

pub(in crate::runtime) fn reject() { STATUS.store(REFUSED, Release); }
pub(super) fn admitted() { STATUS.store(IDLE, Release); }

pub(in crate::runtime) struct Change {
    from: ServiceId,
    generation: u32,
    stock_exit: bool,
}

impl Change {
    pub(in crate::runtime) fn begin(generation: u32)
        -> Result<Self, &'static str>
    {
        if !pending() || !local_scene::main_menu() || editor::pending_transition()
            || editor::form_generation() != generation {
            return Err("Online menu changed");
        }
        if TEARDOWN.busy() && !teardown::recover_on_selection() {
            return Err("Previous Online visit has not retired");
        }
        let from = destination().ok_or("Previous private save has not retired")?;
        let stock_exit = from == ServiceId::Nintendo;
        if stock_exit && (!teardown_native::install() || !teardown::request_stock(generation)) {
            // restriction: INTERNAL-ONLINE
            return Err("Native Online retirement unavailable");
        }
        Ok(Self { from, generation, stock_exit })
    }

    /// Runs only while a single explicit switch is outstanding. The native
    /// writer/lease owners finish their normal retirement before publication.
    pub(in crate::runtime) fn advance(&mut self, available: impl FnMut(ServiceId) -> std::io::Result<bool>) -> Result<Option<ServiceId>, &'static str> {
        if self.stock_exit {
            let Some(ok) = teardown::take_stock_result(self.generation) else { return Ok(None) };
            self.stock_exit = false;
            if !ok { return Err("Native Online logout did not complete"); }
        }
        if NATIVE.load(Acquire) != 0 || READY.load(Acquire) != 0 || SELECTED.load(Acquire) != 0
            || TEARDOWN.busy() || save_view::busy() { return Ok(None); }
        if !local_scene::main_menu() || editor::pending_transition() {
            return Err("Online menu changed");
        }
        // Availability can query a provider's provisioning metadata. Do not
        // inspect another service's store until the old binding is settled.
        let target = self.from.next_native(available)
            // restriction: INTERNAL-ONLINE
            .map_err(|_| "Cannot verify Online service configuration")?;
        if target == self.from {
            admitted();
            return Ok(Some(target));
        }
        // Use a new generation even if no title scene changed during the switch.
        editor::close();
        if target != ServiceId::Nintendo { install_adapters(); }
        PRIVATE_ROUTE.store(target as u8, Release);
        if target == ServiceId::Nintendo { admitted(); }
        Ok(Some(target))
    }
}
