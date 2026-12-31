//! Observe the retiring native manager on its own tick. Only the editor cuts transports.
use super::teardown::{self, field, parked_native, removable_worker, retired_native, IDLE_HANDLER, STAGE};
use skyline::hooks::{getRegionAddress, InlineCtx, Region};
use std::sync::atomic::{AtomicUsize, Ordering::*};

// Written by the private Online menu's own set_sequence_online binding.
const SET_SEQUENCE_ONLINE: usize = 0x1bef7c0;
const ONLINE: usize = 0x5307788;
const OWNER_TICK: usize = 0x22d2db8;
const STAGE_PUBLISHED: usize = 0x22d2e20;
const SECURE_ATTACH: usize = 0x2449b4;
const SECURE_ENDPOINT: usize = 0x4f5bb90;
const PRUDP_ENDPOINT: usize = 0x4f57c68;
const OWNER_VTABLE: usize = 0x5083000;
const LOGOUT_HANDLER: usize = 0x16818c0;
const NET_SYSTEM: usize = 0x533a0a0;
// Stops and joins the "NetSystem" thread, frees the worker and clears both
// NetSystem fields. x0 is the Online owner. Retail calls it from this tick.
const REMOVE_WORKER: usize = 0x1680ef0;
const MESH_GOT: usize = 0x52a4df0;
const MESH_SLOT: usize = 0x52adfc0;

use teardown::VisitObservation;
static BASE: AtomicUsize = AtomicUsize::new(0);
static OBSERVATION: VisitObservation = VisitObservation::new();
pub(super) static STOCK_HISTORY: teardown::StockHistory = teardown::StockHistory::new();
static MANAGER: AtomicUsize = AtomicUsize::new(0);
static LOWER: AtomicUsize = AtomicUsize::new(0);
static SYSTEM: AtomicUsize = AtomicUsize::new(0);
// `teardown::witness` bits of the last park sample; 0 when the tick took none.
static PARK_SAMPLE: teardown::ParkSample = teardown::ParkSample::new();

pub(super) fn park_sample(id: u32) -> u32 {
    PARK_SAMPLE.get(id).unwrap_or(0)
}

/// Main's text base once `install` checked every fixed window, including the kept NAT pair's.
pub(super) fn verified_base() -> Option<usize> {
    Some(BASE.load(Acquire)).filter(|base| *base != 0)
}

pub(super) fn at_main() -> bool {
    let base = BASE.load(Acquire);
    base != 0 && unsafe { field::<u8>(base, ONLINE) == 0 }
}

pub(super) fn online_active() -> bool {
    verified_base().is_some_and(|base| unsafe { field::<u8>(base, ONLINE) != 0 })
}

pub(super) fn old_idle(key: u32) -> bool {
    OBSERVATION.old_idle(key)
}

pub(super) fn forget(key: u32) {
    OBSERVATION.update(key, |_| Some(0));
    let _ = ENTRY_ERROR.compare_exchange(key, 0, AcqRel, Acquire);
}

pub(super) fn resume_secure(key: u32) {
    OBSERVATION.resume_secure(key);
    // The same visit enters Online again: an earlier entry's error no longer stands.
    let _ = ENTRY_ERROR.compare_exchange(key, 0, AcqRel, Acquire);
}

// The visit that held native when the title raised its error applet before any Secure
// session of it existed (P2 C15): its entry ended on the title's own error, e.g. a login
// that never started. Written by the two error applet imports; read by the L3 gate.
static ENTRY_ERROR: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

/// Call the original once. Publish only after it returns to the same private owner.
pub(super) fn show_entry_error(show: impl FnOnce()) {
    let current = || {
        let owner = super::NATIVE.load(Acquire);
        if owner == 0 || owns_secure_session(owner) || !super::private_selected_this_boot() { return 0; }
        u32::try_from(owner).unwrap_or(0)
    };
    if let Some(key) = teardown::completed_entry_error(current, show) {
        ENTRY_ERROR.store(key, Release);
        super::save_view::away(u64::from(key));
    }
}

pub(super) fn entry_error() -> u32 {
    ENTRY_ERROR.load(Acquire)
}

fn observed_generation(observation: u64) -> u32 {
    (observation >> 32) as u32
}

pub(super) fn owns_secure_session(owner: u64) -> bool {
    OBSERVATION.owns_secure(owner)
}

// Retail's Lua binding writes the Online menu activity byte. Run the real
// setter first so the network manager sees the completed Back transition.
#[skyline::hook(offset = SET_SEQUENCE_ONLINE)]
unsafe fn ssc_set_sequence_online(lua: usize) -> i32 {
    if super::destination() == Some(super::ServiceId::Nintendo) {
        let bound = super::park::owner();
        let result = original!()(lua);
        let activity = unsafe { field::<u8>(BASE.load(Acquire), ONLINE) };
        STOCK_HISTORY.online_activity(activity);
        crate::relay::park_transport::REGISTRY.stock_activity(bound, activity);
        return result;
    }
    if !super::private_selected_this_boot() { return original!()(lua); }
    let owner = super::NATIVE.load(Acquire);
    let base = BASE.load(Acquire);
    if !owns_secure_session(owner) {
        let result = original!()(lua);
        if owner != 0 && unsafe { field::<u8>(base, ONLINE) } != 0 { super::save_view::away(owner); }
        return result;
    }
    let before = unsafe { field::<u8>(base, ONLINE) };
    let result = original!()(lua);
    let after = unsafe { field::<u8>(base, ONLINE) };
    if after != 0 { super::save_view::away(owner); }
    teardown::on_menu_change(owner, before, after);
    result
}

// The retail branch to this instruction publishes a *changed* dispatch stage.
// Request one sample on the ensuing old owner tick, after retail finishes
// callback replacement and clears its pending bit. Subsequent stage changes
// invalidate the result. No timer or recurring recovery check is needed.
#[skyline::hook(offset = STAGE_PUBLISHED, inline)]
unsafe fn ssc_retirement_stage_changed(ctx: &mut InlineCtx) {
    if !super::private_selected_this_boot() { return; }
    // Retail can change stages at Main while the editor is restoring the image.
    // Invalidate the idle sample before retail publishes the next callable.
    teardown::stage_changed_during_park();
    let old = OBSERVATION.word();
    let key = observed_generation(old);
    let manager = ctx.registers[20].x() as usize;
    if key == 0 || manager == 0 || MANAGER.load(Relaxed) != manager {
        return;
    }
    OBSERVATION.stage_changed(key, unsafe { field::<u32>(manager, STAGE) } == 0);
}

#[skyline::hook(offset = OWNER_TICK, inline)]
unsafe fn ssc_teardown_owner_tick(ctx: &mut InlineCtx) {
    if !super::private_selected_this_boot() { return; }
    let requested = teardown::park_requested();
    let pending = teardown::park_transport_empty();
    let old_key = observed_generation(OBSERVATION.word());
    let sample = old_key != 0 && OBSERVATION.take_idle_sample(old_key);
    let back = teardown::back_owner();
    if requested.is_none() && pending.is_none() && !sample && (back.is_none() || old_key != 0) {
        return;
    }
    let base = BASE.load(Acquire);
    if unsafe { field::<u8>(base, ONLINE) } != 0 { return; }

    // This is after retail loads the singleton's +0x80 member, before it
    // selects or invokes the next task. Lua Network.connect uses that member.
    let owner = ctx.registers[19].x() as usize;
    let manager = ctx.registers[20].x() as usize;
    if owner == 0 || manager == 0 {
        return;
    }
    unsafe {
        if field::<usize>(manager, 0) != base + OWNER_VTABLE
            || field::<usize>(manager, 0x10) != manager
            || field::<usize>(manager, 0x98) != base + LOGOUT_HANDLER
            || field::<usize>(manager, 0xa0) != 0
        {
            return;
        }
        let holder = field::<usize>(manager, 8);
        if holder == 0 || field::<usize>(holder, 8) != owner {
            return;
        }
        let lower = field::<usize>(owner, 0x88);
        let system = field::<usize>(base, NET_SYSTEM);
        if lower == 0 || system == 0 {
            return;
        }

        let mesh = field::<usize>(base, MESH_SLOT);
        let same = || MANAGER.load(Relaxed) == manager && LOWER.load(Relaxed) == lower
            && SYSTEM.load(Relaxed) == system;
        if sample && same() && retired_native(manager, base, lower, system, mesh) {
            OBSERVATION.mark_idle(old_key);
        }

        // Capture the genuine Back owner for the existing lease-failure recovery.
        // Back itself neither seals the service nor submits a native logout.
        if let Some(key) = back.filter(|_| old_key == 0) {
            MANAGER.store(manager, Relaxed);
            LOWER.store(lower, Relaxed);
            SYSTEM.store(system, Relaxed);
            OBSERVATION.begin_retirement(key);
            if retired_native(manager, base, lower, system, mesh) { OBSERVATION.mark_idle(key); }
        }
        if let Some(id) = requested {
            if back.is_some_and(|key| observed_generation(OBSERVATION.word()) != key || !same()) {
                PARK_SAMPLE.record(id, teardown::witness::SAMPLED | teardown::witness::OTHER_OBJECTS);
                return;
            }
            let bits = teardown::witness_bits(manager, base, lower, system, mesh);
            PARK_SAMPLE.record(id, bits);
            // NATIVE only tracks private entry. A stock session can also need its
            // transports to finish. Require the same quiet sample before either cut.
            if !teardown::quiet_before_cut(bits) { return; }
            MANAGER.store(manager, Relaxed);
            LOWER.store(lower, Relaxed);
            SYSTEM.store(system, Relaxed);
            teardown::manager_captured(id);
        } else if let Some(id) = pending {
            // The editor advances to this phase only after the captured generation
            // is sealed and positively drained. It rechecks ownership before attach.
            let untouched = super::park::unopened_native();
            let sealed_empty = teardown::park_transport_empty() == Some(id);
            PARK_SAMPLE.record(id, teardown::witness_bits(manager, base, lower, system, mesh)
                | if same() { 0 } else { teardown::witness::OTHER_OBJECTS });
            // An entered visit leaves the game's job worker behind at Main. Remove it
            // with the game's own routine, on this same tick thread and under the
            // conditions the game calls it with. No logout is submitted. The routine
            // returns at once if the worker is gone; the park check below then reads
            // the fields again.
            if same() && !untouched && removable_worker(manager, base, lower, system, mesh,
                                                       sealed_empty, super::park::entered_native()) {
                let remove: unsafe extern "C" fn(usize) = std::mem::transmute(base + REMOVE_WORKER);
                remove(owner);
                crate::net_state::TAPS.worker_removed();
            }
            if same() && parked_native(manager, base, lower, system, mesh, sealed_empty, untouched) {
                // Keep the history witness live through the claim whenever the
                // sample allowed a worker, including if that worker exited meanwhile.
                teardown::manager_parked(id, untouched);
            }
        }
    }
}

// The successful native secure-connect job has just published both sides of
// the association. Auth and other visits must not provide this endpoint.
#[skyline::hook(offset = SECURE_ATTACH, inline)]
unsafe fn ssc_secure_attach(ctx: &mut InlineCtx) {
    let wrapper = ctx.registers[8].x() as usize;
    let endpoint = ctx.registers[9].x() as usize;
    let typed_pair = || unsafe {
        let base = BASE.load(Acquire);
        wrapper != 0 && endpoint != 0
            && field::<usize>(wrapper, 0) == base + SECURE_ENDPOINT
            && field::<usize>(endpoint, 0) == base + PRUDP_ENDPOINT
            && field::<usize>(wrapper, 0xc0) == endpoint
            && field::<usize>(endpoint, 0xb8) == wrapper
    };
    if super::destination() == Some(super::ServiceId::Nintendo) {
        let linked = typed_pair() && unsafe { field::<usize>(endpoint, 0x88) } == wrapper;
        STOCK_HISTORY.publication(linked.then(|| teardown::StockEndpoint(
            wrapper, endpoint, unsafe { field::<u32>(endpoint, 0x90) },
        )));
        // R1321 f: Nintendo's own Secure session is up: signed in (one atomic store).
        if linked { super::selection::nintendo_seen(true); }
        return;
    }
    if !super::private_selected_this_boot() { return; }
    let super::account::Scope::Internal(visit) = super::native_scope() else { return };
    let Ok(key) = u32::try_from(visit.admission.get()) else { return };
    if !teardown::STATE.draining() && typed_pair() {
        OBSERVATION.attach_secure(key);
    }
}

pub(super) fn withdraw(key: u64) {
    OBSERVATION.withdraw_secure(key);
}

pub(super) fn install() -> bool {
    static INSTALLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *INSTALLED.get_or_init(install_once)
}

fn install_once() -> bool {
    let base = unsafe { getRegionAddress(Region::Text) } as usize;
    let rodata = unsafe { getRegionAddress(Region::Rodata) } as usize;
    let Some(bss) = crate::runtime::main_image::image_end() else {
        return false;
    };
    if base == 0 || base >= rodata || !(rodata..bss).contains(&(base + MESH_GOT)) {
        return false;
    }
    let text = unsafe { std::slice::from_raw_parts(base as *const u8, rodata - base) };
    if !WINDOWS.iter().all(|&(offset, expected)| {
        let offset = offset as usize;
        text.get(offset..offset + 64).is_some_and(|bytes| {
            bytes.iter().fold(2166136261u32, |hash, byte| {
                (hash ^ u32::from(*byte)).wrapping_mul(16777619)
            }) == expected
        })
    }) || unsafe { field::<usize>(base, MESH_GOT) } != base + MESH_SLOT
        || !nat_pair_slots(base)
    {
        return false;
    }
    STOCK_HISTORY.warm();
    BASE.store(base, Release);
    skyline::install_hooks!(
        ssc_set_sequence_online, ssc_teardown_owner_tick, ssc_retirement_stage_changed,
        ssc_secure_attach
    );
    true
}

/// F1: the GOT slots of the kept NAT server pair and of the NAT checker name the objects that
/// `nat_pair` clears at a change of service.
fn nat_pair_slots(base: usize) -> bool {
    use crate::relay::quickplay::nat_pair::{CHECKER, CHECKER_GOT, KEPT, KEPT_GOT};
    let checker = unsafe { field::<usize>(base, CHECKER_GOT) };
    checker == base + CHECKER
        && KEPT_GOT.iter().zip(KEPT).all(|(&got, kept)| unsafe { field::<usize>(base, got) } == base + kept)
}

const WINDOWS: &[(u32, u32)] = &[
    (SET_SEQUENCE_ONLINE as u32, 0x3a18eaec), // Lua native activity setter

    (0x244994, 0x5dffb282), // Successful secure-login job and reciprocal endpoint stores
    (SECURE_ATTACH as u32, 0x8cbb83c2), // Secure attach publication
    (0x1bef868, 0x8f2c6974), // Native Online byte setter
    (0x2364038, 0xe7002d12), // Native MainMenuScene return
    (0x2363a40, 0xd8477ed4), // Initial Main zero
    (0x22d2d94, 0x53fb09c0), // Singleton and owner update
    (OWNER_TICK as u32, 0x1a63ee65),
    (0x22d2de0, 0x97f7ad6f), // Changed native stage and replacement handler
    (STAGE_PUBLISHED as u32, 0xf17e9daf), // Retail completes the change before the next owner tick
    (0x22d2e5c, 0xec3f1e83), // Stage callback dispatch
    (IDLE_HANDLER as u32, 0xa3b8324e),
    (0x16818d8, 0xc719e72d), // Native connected clear
    // The game's worker removal, entry through its two clears.
    (REMOVE_WORKER as u32, 0x4daa0f07),
    (0x1680f30, 0xe7c2a0ae),
    (0x1680f70, 0x26e75b30),
    (0x1680fb0, 0xa190634a),
    (0x1680fd0, 0x9d878308), // NetSystem worker and active clear
    (0x190270, 0x33b15888),
    // F1, the kept NAT server pair (`nat_pair`): the NAT step's queue test and its fill, the
    // lookups that skip a set address, the two static objects, the checker and its queue member.
    (0xc4e70, 0xc5ffeba8),
    (0xc4f40, 0x38973652),
    (0xc5bac, 0xb0d26e2a),
    (0xc2bc4, 0x714bb04e),
    (0xc2cc8, 0x335e0274),
    (0xc74c0, 0xeb758990),
];
