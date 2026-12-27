//! F1 (Ruling 949 B): at a change of service, the game's kept NAT server pair is cleared so the
//! next NAT step asks both names again (`relay::quickplay::nat_pair`). Editor thread only, called
//! once from `Change::advance` after the old owner is retired and before the new route opens.
//! Main's addresses are those `teardown_native` checked at install; without that check nothing
//! is written. No hook.
use crate::relay::quickplay::nat_pair::{self, Memory, Reset};
use super::ServiceId;

struct Main;

impl Memory for Main {
    fn pointer(&self, address: usize) -> usize {
        // A Main static or a live heap object of the game; `nat_pair` reads it once.
        unsafe { std::ptr::read_volatile(address as *const usize) }
    }

    fn zero(&mut self, address: usize, len: usize) {
        for i in 0..len {
            unsafe { std::ptr::write_volatile((address + i) as *mut u8, 0) };
        }
    }
}

/// False only when the reset was held (not quiet): nothing was written, and the caller must end
/// the change so the route stays on the old service.
pub(super) fn after_retire(old: ServiceId, target: ServiceId, quiet: bool) -> bool {
    if old == target { return true; }
    let Some(base) = super::teardown_native::verified_base() else {
        super::super::event("NAT pair reset skipped: Main not verified");
        return true;
    };
    let reset = nat_pair::on_change(&mut Main, base, old, target, quiet);
    super::super::event(match reset {
        Reset::Unchanged => return true,
        Reset::Queue => "NAT pair reset: kept pair and queue",
        Reset::NoQueue => "NAT pair reset: kept pair, no queue",
        Reset::Held => "NAT pair reset held (not quiet): nothing written, change ended",
    });
    reset != Reset::Held
}
