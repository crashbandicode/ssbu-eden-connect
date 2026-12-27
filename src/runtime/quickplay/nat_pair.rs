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

pub(super) fn after_retire(old: ServiceId, target: ServiceId, quiet: bool) {
    if old == target { return; }
    let Some(base) = super::teardown_native::verified_base() else {
        super::super::event("NAT pair reset skipped: Main not verified");
        return;
    };
    super::super::event(match nat_pair::on_change(&mut Main, base, old, target, quiet) {
        Reset::Unchanged => return,
        Reset::Queue => "NAT pair reset: kept pair and queue",
        Reset::NoQueue => "NAT pair reset: kept pair, no queue",
        Reset::Held => "NAT pair reset: kept pair, queue held (not quiet)",
    });
}
