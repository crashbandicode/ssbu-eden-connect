//! Keep platform Friends data out of a private mesh station and its history queue.

// Both retail source branches use X8 only as a presence test. Their absence
// arms continue normal mesh setup without making a Friends request or job.
pub(super) fn source_operand(value: u64, private_owner: bool) -> u64 {
    // restriction: INTERNAL-ONLINE
    if private_owner { 0 } else { value }
}

pub(super) const PLAYER_SLOTS: usize = 4;

// The title copies its previous station before updating active slots. Remove
// retained keys and optional account nicknames, including those in unused slots.
// The independent title display descriptors start at +0x120 and are preserved.
pub(super) unsafe fn prepare_station(station: *mut u8, private_owner: bool, mut clear_nickname: impl FnMut(*mut u8)) {
    // restriction: INTERNAL-ONLINE
    if private_owner {
        unsafe { station.add(0x20).write_bytes(0, PLAYER_SLOTS * 0x40) };
        for slot in 0..PLAYER_SLOTS {
            clear_nickname(unsafe { station.add(0x2e0 + slot * 0x48) });
        }
    }
}

#[cfg(target_os = "switch")]
mod hooks {
    use super::{prepare_station, source_operand};
    // R1321 b: also while a private service is chosen but not in charge yet.
    use crate::runtime::quickplay::{nintendo_fenced, save_native};
    use skyline::hooks::InlineCtx;

    // CBZ takes the no-local-user continuation. The earlier display-name copy
    // has completed. Neither GetUserExistence, GetNickname nor 10700 runs.
    #[skyline::hook(offset = 0x19388c, inline)]
    unsafe fn ssc_local_history_user(ctx: &mut InlineCtx) {
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        let operand = source_operand(ctx.registers[8].x(), nintendo_fenced());
        ctx.registers[8].set_x(operand);
    }

    // X1 is the local station snapshot just before publication. Its four
    // fixed strings have the constructor-bound vtable with clear at +0x18
    // (Main+0x11c0e0), which empties their inline bytes and length in place.
    #[skyline::hook(offset = 0x19391c, inline)]
    unsafe fn ssc_publish_history_fields(ctx: &InlineCtx) {
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        type Clear = unsafe extern "C" fn(*mut u8);
        unsafe {
            prepare_station(ctx.registers[1].x() as *mut u8, nintendo_fenced(), |slot| {
                let vtable = slot.cast::<*const Clear>().read();
                (*vtable.add(3))(slot);
            });
        }
    }

    // CBZ skips this peer's history enqueue. An earlier unrelated queued job
    // retains its original ownership and follows the ordinary consumer.
    #[skyline::hook(offset = 0x14abb0, inline)]
    unsafe fn ssc_peer_history_source(ctx: &mut InlineCtx) {
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        let operand = source_operand(ctx.registers[8].x(), nintendo_fenced());
        ctx.registers[8].set_x(operand);
    }

    pub(super) fn install() -> bool {
        if !save_native::windows_match(&[
            (0x11bd10, 0xa1553783), // fixed-string constructor
            (0x11c0e0, 0x751b0d38), // native empty operation
            (0x14abac, 0xdeae144d), // peer present/skip and history enqueue
            (0x193870, 0xc97c1c0f), // no-user branch before both account calls
            (0x1938e0, 0x6d56a1d6), // key request, result check, no-key continuation
            (0x19390c, 0x4be40016), // local station publication
        ]) {
            return false;
        }
        skyline::install_hooks!(ssc_local_history_user, ssc_publish_history_fields, ssc_peer_history_source);
        true
    }
}

#[cfg(target_os = "switch")]
pub(super) fn install() -> bool { hooks::install() }
