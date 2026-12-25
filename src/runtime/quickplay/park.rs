//! Service switch transport cut. The editor runs SDK shutdown; game callbacks
//! only acquire nonblocking permits or report their original close result.
use super::{BoundService, ServiceId};
use crate::relay::park_transport::{Error, Handle, IoPermit, ManagedSocket, REGISTRY};
use std::{io, num::NonZeroU32};

pub(in crate::runtime) fn boot() -> bool {
    activate(BoundService {
        service: ServiceId::Nintendo,
        generation: NonZeroU32::MIN,
    })
}

pub(in crate::runtime) fn owner() -> Option<BoundService> {
    REGISTRY.owner()
}

pub(super) fn activate(next: BoundService) -> bool {
    REGISTRY.activate(next).is_ok()
}

pub(in crate::runtime) fn permit(bound: BoundService) -> io::Result<IoPermit<'static>> {
    REGISTRY
        .io_owner(bound)
        .map_err(|_| io::ErrorKind::Interrupted.into())
}

/// The Phase A account worker uses the upper admission bit only for Quickplay (the
/// OpenSmash regional visit, or the Pando visit's account jobs).
pub(in crate::runtime) fn account_owner(
    visit: crate::https::Visit,
) -> io::Result<Option<BoundService>> {
    if visit.admission.get() >> 63 == 0 {
        return Ok(None);
    }
    let bound = owner()
        .filter(|b| matches!(b.service, ServiceId::OpenSmash | ServiceId::Pando))
        .ok_or(io::ErrorKind::Interrupted)?;
    let current = match bound.service {
        ServiceId::Pando => super::pando_account_visit(),
        _ => super::regional_account_visit(),
    };
    if current != Some(visit) || !allows(bound) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(Some(bound))
}

/// A private SSC socket stays in the same census as retail descriptors. Its
/// existing RAII owner closes it. A failed allocation never published an fd.
pub(in crate::runtime) fn open_socket(
    bound: Option<BoundService>,
    open: impl FnOnce() -> i32,
) -> io::Result<(i32, Option<ManagedSocket<'static>>)> {
    let permit = bound.map(permit).transpose()?;
    let managed = permit
        .as_ref()
        .map(|p| REGISTRY.hold_managed_socket(p))
        .transpose()
        .map_err(|_| io::ErrorKind::Interrupted)?;
    let fd = open();
    if fd < 0 {
        let error = super::super::errno();
        if let Some(m) = managed {
            m.closed(true);
        }
        return Err(error);
    }
    Ok((fd, managed))
}

// restriction: SERVICE-PARK
pub(in crate::runtime) fn seal(old: BoundService) -> Result<bool, &'static str> {
    if super::HOOKS.get() != Some(&true) {
        return Err("Online transport ownership unknown");
    }
    match REGISTRY.seal(old) {
        Ok(()) => Ok(true),
        Err(Error::Busy) => Ok(false),
        Err(_) => Err("Online transport ownership unknown"),
    }
}

pub(super) fn take_native(key: u64) -> bool {
    let Some(bound) = owner().filter(|b| b.service != ServiceId::Nintendo
        && u64::from(b.generation.get()) == key && super::destination() == Some(b.service))
    else { return false };
    use std::sync::atomic::Ordering::{AcqRel, Acquire};
    let entered = REGISTRY.enter_native(bound, || {
        if super::NATIVE.load(Acquire) == key {
            // This visit already entered once and is back at Main.
            return u32::try_from(key).is_ok_and(super::teardown::readmit_at_main);
        }
        !super::TEARDOWN.busy() && super::NATIVE.compare_exchange(0, key, AcqRel, Acquire).is_ok()
    });
    if entered { crate::net_state::TAPS.visit(crate::net_state::Visit::Entered); }
    entered
}

pub(super) fn entered_native() -> bool {
    let Some(bound) = owner().filter(|b| super::destination() == Some(b.service)) else { return false };
    REGISTRY.sealed_native_entry(bound) == Some(true)
}

pub(super) fn unopened_native() -> bool {
    let Some(bound) = owner().filter(|b| super::destination() == Some(b.service)) else { return false };
    if bound.service == ServiceId::Nintendo {
        super::teardown_native::STOCK_HISTORY.frozen_none()
    } else {
        REGISTRY.sealed_without_native_entry(bound)
    }
}

pub(super) fn allows(bound: BoundService) -> bool {
    REGISTRY.allows(bound)
}

/// Shut down only the reserved open descriptor. The native owner retains its
/// descriptor number until its own Close succeeds. It cannot close or replace
/// that incarnation during this SDK call.
pub(in crate::runtime) fn abort(old: BoundService) -> Result<(), &'static str> {
    loop {
        let operation = match REGISTRY.next_abort(old) {
            Ok(Some(operation)) => operation,
            Ok(None) | Err(Error::Busy) => return Ok(()),
            Err(_) => return Err("Online transport ownership unknown"),
        };
        let Handle::Fd(fd) = operation.ticket().handle() else {
            return Err("Online socket ownership unknown");
        };
        let stopped =
            unsafe { super::super::libc::shutdown(fd, super::super::libc::SHUT_RDWR) } == 0;
        if stopped {
            operation.finish(true);
        } else {
            // An unconnected Pia datagram can reject shutdown. Keep every
            // alias fenced until its native Close succeeds, and cut the next
            // independent transport in this same editor turn.
            operation.await_native_close();
        }
    }
}

/// None means the census for this generation could not be established.
pub(in crate::runtime) fn inventory(
    old: BoundService,
) -> Option<crate::relay::park_transport::Inventory> {
    if super::HOOKS.get() != Some(&true) {
        return None;
    }
    super::retail_tcp::reap_clients();
    REGISTRY.inventory(old).ok()
}

pub(in crate::runtime) fn drained(old: BoundService) -> bool {
    inventory(old).is_some_and(|i| i.sends_sealed && i.sockets == 0 && i.tls == 0 && i.clients == 0)
        && super::retail_tcp::transport_workers_drained(old)
        && (!matches!(old.service, ServiceId::EdenNso | ServiceId::Pando)
            || super::retail_tcp::fixed_drained(old) && super::retail_udp::fixed_drained(old))
}

pub(in crate::runtime) fn retire(old: BoundService) -> bool {
    drained(old) && REGISTRY.retire(old).is_ok()
}
