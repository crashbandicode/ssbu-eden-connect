//! F1 (Ruling 949 B): the game keeps the two NAT server addresses for the whole boot.
//!
//! Main 13.0.5: 0xc4e70 (the NAT step of the matchmaking job, its only caller 0xd2e5c) fills an
//! entry queue from two static address objects, 0x52ace30 and 0x52ace50. It asks the game's
//! lookup (0xba850) only for an object whose 16 address bytes are still zero (0xb1f20 at 0xc4f5c
//! and 0xc4f94), and it reuses the queue untouched while the queue holds 4 entries (0xc4ea8). The
//! queue lives in the NAT checker singleton `*0x52acd90`, member +0x90, queue +0x38, count +0x8;
//! the two static objects live for the whole process. So the first lookup of the boot would fix
//! the pair for every later service: Nintendo first sends Pando's NAT check to Nintendo, Pando
//! first sends Nintendo's third probe to the alias.
//!
//! At a change of service, after the old one is parked, drained and retired and before the new
//! route opens, SSC zeroes the address bytes and the port of both static objects, so the next NAT
//! step asks both names again through the new service's own answer. The queue count is zeroed
//! too while the checker and its member both exist. Both writes happen only while every
//! condition that excludes a running NAT step holds at that very place (`quiet`). Otherwise
//! nothing is written and the change ends there: a cleared pair beside a full queue would give
//! the new service's first NAT step the old service's servers. A boot that never changes
//! service never writes there. No hook.
use super::service::ServiceId;

/// The two kept NAT server address objects (Main offsets).
pub const KEPT: [usize; 2] = [0x52ace30, 0x52ace50];
/// Their GOT slots, checked against `KEPT` with the other fixed Main addresses.
pub const KEPT_GOT: [usize; 2] = [0x52a4dd8, 0x52a4de0];
/// The NAT checker singleton pointer (Main offset) and its GOT slot.
pub const CHECKER: usize = 0x52acd90;
pub const CHECKER_GOT: usize = 0x52a4d88;
/// Checker member +0x90 (0xc2ce4), its entry queue +0x38 (0xc74c0), the queue count +0x8.
const ENTRIES: usize = 0x90;
const QUEUE_COUNT: usize = 0x38 + 0x8;
/// An address object: vtable, 16 address bytes at +0x8, the u16 port at +0x18.
const ADDRESS: usize = 0x8;
const ADDRESS_LEN: usize = 16;
const PORT: usize = 0x18;

/// The memory the reset reads and writes: Main on the console, a fake in the tests.
pub trait Memory {
    fn pointer(&self, address: usize) -> usize;
    fn zero(&mut self, address: usize, len: usize);
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reset {
    /// The same service: nothing is written.
    Unchanged,
    /// Both static objects and the queue count were zeroed.
    Queue,
    /// Both static objects were zeroed; the checker or its member does not exist.
    NoQueue,
    /// A condition of `quiet` did not hold: nothing was written, and the caller ends the change
    /// (the route stays on the old service, whose pair and queue still agree).
    Held,
}

/// Editor thread, right after the old owner was retired. `quiet`: the park is complete, teardown
/// is not busy, no native entry, ready or selected visit, and the scene is the main menu.
pub fn on_change(memory: &mut impl Memory, base: usize, old: ServiceId, target: ServiceId, quiet: bool) -> Reset {
    if old == target { return Reset::Unchanged; }
    // Not quiet: a NAT step could run, and a cleared pair beside a full queue would hand the new
    // service the old service's servers. Nothing is written; the caller ends the change.
    if !quiet { return Reset::Held; }
    for kept in KEPT {
        memory.zero(base + kept + ADDRESS, ADDRESS_LEN);
        memory.zero(base + kept + PORT, 2);
    }
    let checker = memory.pointer(base + CHECKER);
    let entries = if checker == 0 { 0 } else { memory.pointer(checker + ENTRIES) };
    if entries == 0 { return Reset::NoQueue; }
    memory.zero(entries + QUEUE_COUNT, 4);
    Reset::Queue
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    const BASE: usize = 0x8000_0000;
    const CHECKER_AT: usize = 0x1_0000_0000;
    const ENTRIES_AT: usize = 0x1_0001_0000;

    #[derive(Clone, Default, PartialEq, Debug)]
    struct Fake(BTreeMap<usize, u8>);

    impl Fake {
        fn put(&mut self, address: usize, bytes: &[u8]) {
            for (i, b) in bytes.iter().enumerate() { self.0.insert(address + i, *b); }
        }
        fn byte(&self, address: usize) -> u8 { self.0.get(&address).copied().unwrap_or(0) }
        fn bytes(&self, address: usize, len: usize) -> Vec<u8> { (0..len).map(|i| self.byte(address + i)).collect() }
        /// A boot after a first NAT step: both objects set, the checker's queue full.
        fn after_a_search(checker: bool) -> Self {
            let mut fake = Self::default();
            for kept in KEPT {
                fake.put(BASE + kept, &0x4000_0000_0000_0010u64.to_le_bytes());
                fake.put(BASE + kept + ADDRESS, &[0x02, 0, 0, 0, 203, 0, 113, 7, 0, 0, 0, 0, 0, 0, 0, 0]);
                fake.put(BASE + kept + PORT, &10125u16.to_le_bytes());
            }
            if checker {
                fake.put(BASE + CHECKER, &CHECKER_AT.to_le_bytes());
                fake.put(CHECKER_AT + ENTRIES, &ENTRIES_AT.to_le_bytes());
            }
            fake.put(ENTRIES_AT + QUEUE_COUNT, &4u32.to_le_bytes());
            fake
        }
        fn asks_again(&self) -> bool {
            KEPT.iter().all(|kept| self.bytes(BASE + kept + ADDRESS, ADDRESS_LEN).iter().all(|b| *b == 0)
                && self.bytes(BASE + kept + PORT, 2) == [0, 0]
                // The object itself (its vtable) stays.
                && self.bytes(BASE + kept, 8) == 0x4000_0000_0000_0010u64.to_le_bytes())
        }
        fn count(&self) -> u32 { u32::from_le_bytes(self.bytes(ENTRIES_AT + QUEUE_COUNT, 4).try_into().unwrap()) }
    }

    impl Memory for Fake {
        fn pointer(&self, address: usize) -> usize {
            usize::from_le_bytes(self.bytes(address, 8).try_into().unwrap())
        }
        fn zero(&mut self, address: usize, len: usize) {
            for i in 0..len { self.0.insert(address + i, 0); }
        }
    }

    #[test]
    fn every_change_of_service_makes_the_next_nat_step_ask_both_names_again() {
        use ServiceId::{Nintendo, OpenSmash, Pando, EdenNso};
        for (old, target) in [(Nintendo, Pando), (Pando, Nintendo), (OpenSmash, Pando), (Pando, OpenSmash), (Pando, EdenNso)] {
            let mut fake = Fake::after_a_search(true);
            assert_eq!(on_change(&mut fake, BASE, old, target, true), Reset::Queue, "{old:?} -> {target:?}");
            assert!(fake.asks_again(), "{old:?} -> {target:?}");
            assert_eq!(fake.count(), 0, "{old:?} -> {target:?}: the full queue would skip the lookups");
        }
    }

    #[test]
    fn no_write_without_a_change_of_service() {
        for service in [ServiceId::Nintendo, ServiceId::Pando, ServiceId::OpenSmash] {
            let mut fake = Fake::after_a_search(true);
            let before = fake.clone();
            assert_eq!(on_change(&mut fake, BASE, service, service, true), Reset::Unchanged);
            assert_eq!(fake, before);
        }
    }

    #[test]
    fn without_the_checker_only_the_kept_pair_is_cleared() {
        let mut fake = Fake::after_a_search(false);
        assert_eq!(on_change(&mut fake, BASE, ServiceId::Nintendo, ServiceId::Pando, true), Reset::NoQueue);
        assert!(fake.asks_again());
    }

    /// A full queue beside a cleared pair would give the new service's first NAT step the old
    /// service's servers. So outside a quiet moment nothing at all is written, and the caller
    /// ends the change: the route stays on the old service, whose pair and queue still agree.
    #[test]
    fn outside_a_quiet_moment_nothing_is_written_and_the_change_ends() {
        for checker in [true, false] {
            let mut fake = Fake::after_a_search(checker);
            let before = fake.clone();
            assert_eq!(on_change(&mut fake, BASE, ServiceId::Nintendo, ServiceId::Pando, false), Reset::Held);
            assert_eq!(fake, before, "no write while a NAT step could run");
        }
        let switch = include_str!("../../runtime/quickplay/switch.rs");
        let advance = &switch[switch.find("pub(in crate::runtime) fn advance(").unwrap()..switch.find("fn park_timeout_line(").unwrap()];
        let held = advance.find("if !super::nat_pair::after_retire(self.old.service, self.target, quiet) {")
            .expect("a held reset ends the change");
        let ended = &advance[held..];
        let ended = &ended[..ended.find('}').unwrap()];
        assert!(ended.contains("return Err("), "the route stays on the old service");
        for later in ["super::park::activate(", "PRIVATE_ROUTE.swap(", "reserve_selection("] {
            assert!(held < advance.find(later).unwrap(), "{later}");
        }
    }

    /// Ruling 959: a Nintendo NAT-name lookup still blocked in DNS when the player leaves Online
    /// would store its answer (0xba8c8 writes into a zero address) after the reset. Every retail
    /// lookup of the NAT names therefore holds Nintendo's registry permit across the call, so the
    /// park cannot seal, and the reset cannot run, until it returned. A sealed owner refuses.
    #[test]
    fn a_retail_nat_lookup_holds_nintendos_permit_across_the_call() {
        let udp = include_str!("../../runtime/quickplay/retail_udp.rs");
        let body = &udp[udp.find("unsafe extern \"C\" fn sdk_resolve(").unwrap()..];
        let body = &body[..body.find("\n}\n").unwrap()];
        // The title's own name goes to DNS here; the third call resolves a numeric answer only
        // (AI_NUMERICHOST) and never blocks.
        let calls: Vec<_> = body.match_indices("(retail.resolve)(node, service, hints, result)").map(|(at, _)| at).collect();
        assert_eq!(calls.len(), 2, "one unselected-boot call and one Stock call");
        assert!(body.contains("flags.write(flags.read() | AI_NUMERICHOST);"));
        let unselected = body.find("let _stock = match super::park::owner() {").expect("the unselected boot pins its owner");
        assert!(body[unselected..calls[0]].contains("Err(_) => return 8"), "a sealed owner refuses");
        let stock = body.find("if let Some(_stock) = crate::relay::park_transport::REGISTRY.stock_resolver(super::service_scope) {")
            .expect("the Stock lookup holds Nintendo's permit");
        assert!(unselected < calls[0] && stock < calls[1] && calls[0] < stock);
    }

    #[test]
    fn the_reset_runs_once_the_old_owner_is_retired_and_before_the_new_route() {
        let switch = include_str!("../../runtime/quickplay/switch.rs");
        let advance = &switch[switch.find("pub(in crate::runtime) fn advance(").unwrap()..switch.find("fn park_timeout_line(").unwrap()];
        let retire = advance.find("super::park::retire(self.old)").unwrap();
        let reset = advance.find("super::nat_pair::after_retire(").expect("the reset sits in advance");
        assert!(retire < reset);
        for later in ["super::park::activate(", "PRIVATE_ROUTE.swap(", "reserve_selection("] {
            assert!(reset < advance.find(later).unwrap(), "{later}");
        }
        // Every condition of `quiet` is evaluated at that very place.
        let call = &advance[advance[..reset].rfind("let quiet").expect("quiet is computed at the call")..reset];
        for check in ["teardown::park_left(self.id)","NATIVE.load(Acquire) == 0", "READY.load(Acquire) == 0",
                      "SELECTED.load(Acquire) == 0", "!TEARDOWN.busy()", "local_scene::main_menu()"] {
            assert!(call.contains(check), "{check}");
        }
        let runtime = include_str!("../../runtime/quickplay/nat_pair.rs");
        assert!(!runtime.contains("install_hooks") && !runtime.contains("#[skyline::hook"), "no hook");
        let windows = include_str!("../../runtime/quickplay/teardown_native.rs");
        for window in ["0xc4e70", "0xc4f40", "0xc5bac", "0xc2bc4", "0xc2cc8", "0xc74c0"] {
            assert!(windows.contains(&format!("({window}, 0x")), "version window {window}");
        }
    }
}
