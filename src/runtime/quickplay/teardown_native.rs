//! Drive a single old generation from the retail NetSystem update, and observe
//! the same native logout job, worker and mesh until the original owner is idle.
use super::teardown::{self, field, idle, lower_idle, owners_cleared, retired_native, start_if_idle, CONNECTED, IDLE_HANDLER, INDEX, JOB, QUEUE, STAGE};
use skyline::hooks::{getRegionAddress, InlineCtx, Region};
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering::*};

// Written by the private Online menu's own set_sequence_online binding.
const SET_SEQUENCE_ONLINE: usize = 0x1bef7c0;
const ONLINE: usize = 0x5307788;
const OWNER_TICK: usize = 0x22d2db8;
const LOGOUT: usize = 0x1685410;
const LOGOUT_COMPLETION: usize = 0x16850a0;
const STAGE_PUBLISHED: usize = 0x22d2e20;
const SECURE_ATTACH: usize = 0x2449b4;
const PACKET_SUBMIT: usize = 0x1fc788;
const PACKET_RECEIVE: usize = 0x1fc20c;
const SOCKET_READ_RETURN: usize = 0x1fca4c;
const SECURE_ENDPOINT: usize = 0x4f5bb90;
const PRUDP_ENDPOINT: usize = 0x4f57c68;
const PACKET_OUT: usize = 0x4f582b0;
const PACKET_IN: usize = 0x4f58270;

const OWNER_VTABLE: usize = 0x5083000;
const LOGOUT_HANDLER: usize = 0x16818c0;
const NET_SYSTEM: usize = 0x533a0a0;
const THREAD_VTABLE: usize = 0x522f9f0;
const THREAD_JOIN: usize = 0x37cd060;
const MESH_GOT: usize = 0x52a4df0;
const MESH_SLOT: usize = 0x52adfc0;

const JOB_SUCCESS: u64 = 1 << 0;
const ERROR: u64 = 1 << 1;
use teardown::{VisitObservation, SAMPLE_IDLE, OLD_IDLE};
const GENERATION: u64 = 0xffff_ffff_0000_0000;
const SECURE_ACK: u64 = 1 << 4;

static SECURE: Mutex<teardown::SecureDisconnect> = Mutex::new(teardown::SecureDisconnect::new());
static BASE: AtomicUsize = AtomicUsize::new(0);
static OBSERVATION: VisitObservation = VisitObservation::new();
pub(super) static STOCK_HISTORY: teardown::StockHistory = teardown::StockHistory::new();
static MANAGER: AtomicUsize = AtomicUsize::new(0);
static LOWER: AtomicUsize = AtomicUsize::new(0);
static SYSTEM: AtomicUsize = AtomicUsize::new(0);

pub(super) fn at_main() -> bool {
    let base = BASE.load(Acquire);
    base != 0 && unsafe { field::<u8>(base, ONLINE) == 0 }
}

pub(super) fn old_idle(key: u32) -> bool {
    OBSERVATION.old_idle(key)
}

pub(super) fn forget(key: u32) {
    OBSERVATION.update(key, |_| Some(0));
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
        let result = original!()(lua);
        if unsafe { field::<u8>(BASE.load(Acquire), ONLINE) } != 0 {
            STOCK_HISTORY.opened();
        }
        return result;
    }
    if !super::private_selected_this_boot() { return original!()(lua); }
    let owner = super::NATIVE.load(Acquire);
    if !owns_secure_session(owner) {
        return original!()(lua);
    }
    let base = BASE.load(Acquire);
    let before = unsafe { field::<u8>(base, ONLINE) };
    let result = original!()(lua);
    let after = unsafe { field::<u8>(base, ONLINE) };
    teardown::on_menu_change(owner, before, after);
    result
}

unsafe fn logout(base: usize, manager: usize) -> u32 {
    let call =
        unsafe { std::mem::transmute::<usize, unsafe extern "C" fn(usize) -> u32>(base + LOGOUT) };
    unsafe { call(manager) }
}

unsafe fn submitted(manager: usize, lower_active: bool) -> bool {
    unsafe {
        field::<u32>(manager, STAGE) == u32::MAX
            && field::<u32>(manager, INDEX) == if lower_active { 4 } else { 2 }
            && field::<u32>(manager, QUEUE) == 1
            && field::<u32>(manager, QUEUE + 4) == 9
            && field::<u32>(manager, QUEUE + 8) == 6
            && (!lower_active
                || (field::<u32>(manager, QUEUE + 12) == 8
                    && field::<u32>(manager, QUEUE + 16) == 7))
    }
}

#[inline(never)]
fn finish(generation: u32, success: bool) {
    if OBSERVATION.update(generation, |old| Some(if success { 0 } else { old & (GENERATION | SAMPLE_IDLE | OLD_IDLE) })) {
        teardown::complete(generation, success);
    }
}

// The retail branch to this instruction publishes a *changed* dispatch stage.
// Request one sample on the ensuing old owner tick, after retail finishes
// callback replacement and clears its pending bit. Subsequent stage changes
// invalidate the result. No timer or recurring recovery check is needed.
#[skyline::hook(offset = STAGE_PUBLISHED, inline)]
unsafe fn ssc_retirement_stage_changed(ctx: &mut InlineCtx) {
    if !super::private_selected_this_boot() { return; }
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
    let running = teardown::running();
    let observation = OBSERVATION.word();
    let old_key = observed_generation(observation);
    let sample = observation & SAMPLE_IDLE != 0 && OBSERVATION.take_idle_sample(old_key);
    let requested = teardown::requested();
    let Some(generation) = running.or(requested).or_else(|| sample.then_some(old_key)) else { return };

    let base = BASE.load(Acquire);
    if requested.is_some() && unsafe { field::<u8>(base, ONLINE) } != 0 {
        teardown::reject(generation);
        return;
    }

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

        if sample && generation == old_key {
            let retired = manager == MANAGER.load(Relaxed) && lower == LOWER.load(Relaxed)
                && system == SYSTEM.load(Relaxed) && retired_native(manager, base, lower, system, field::<usize>(base, MESH_SLOT));
            if retired {
                OBSERVATION.mark_idle(generation);
            }
        }
        if running.is_none() {
            if teardown::stock_requested(generation) {
                // This build has no generation-qualified proof for a previously
                // connected stock endpoint. Even a later idle sample cannot supply it.
                if !STOCK_HISTORY.unopened() {
                    teardown::reject(generation);
                    return;
                }
                if retired_native(manager, base, lower, system, field(base, MESH_SLOT)) {
                    teardown::already_disconnected(generation);
                    return;
                }
            }
            if requested != Some(generation) || field::<usize>(owner, 0xa8) == 0 {
                return;
            }
            start_if_idle(manager, base, || start(base, generation, manager, lower, system));
        } else {
            observe(base, generation, manager, lower, system);
        }
    }
}

unsafe fn start(base: usize, generation: u32, manager: usize, lower: usize, system: usize) {
    unsafe {
        let lower_active = field::<u32>(lower, 0x74) == 2;
        if !lower_active && !lower_idle(lower) {
            return;
        }
        let worker = field::<usize>(system, 0x30);
        let active = field::<u8>(system, 1);
        if worker == 0 {
            if active != 0 {
                return;
            }
        } else {
            // The wrapper published by +353d5b0 owns the thread. Its active
            // bit makes +37cd060 take WaitThread and DestroyThread.
            let thread = field::<usize>(worker, 0x2118);
            if active != 1
                || thread == 0
                || field::<usize>(thread, 0) != base + THREAD_VTABLE
                || field::<u8>(thread, 0x44) != 1
            {
                return;
            }
        }

        // This consumes the request only while the parent still owns the
        // healthy old route and the private Online activity byte is clear.
        if !teardown::start(generation) {
            return;
        }
        MANAGER.store(manager, Relaxed);
        LOWER.store(lower, Relaxed);
        SYSTEM.store(system, Relaxed);
        OBSERVATION.begin_logout(generation);

        if logout(base, manager) != 0 || !submitted(manager, lower_active) {
            finish(generation, false);
        }
    }
}

unsafe fn observe(base: usize, generation: u32, manager: usize, lower: usize, system: usize) {
    let observation = OBSERVATION.word();
    if observed_generation(observation) != generation {
        return;
    }
    let stock = teardown::stock_running(generation);
    if manager != MANAGER.load(Relaxed)
        || lower != LOWER.load(Relaxed)
        || system != SYSTEM.load(Relaxed)
        || (!stock && observation & ERROR != 0)
    {
        finish(generation, false);
        return;
    }
    unsafe {
        if !idle(manager, base) {
            return;
        }
        if field::<u8>(manager, CONNECTED) != 0
            || !teardown::transport_retired(stock.then_some(&STOCK_HISTORY),
                observation & JOB_SUCCESS != 0, observation & SECURE_ACK != 0)
        {
            finish(generation, false);
            return;
        }
        // The native mesh slot is cleared after release at +190298.
        // +1680fd0/+1680fd4 clear the same NetSystem after the join.
        if owners_cleared(lower, system, field::<usize>(base, MESH_SLOT)) {
            finish(generation, true);
        }
    }
}

#[skyline::hook(offset = LOGOUT_COMPLETION, inline)]
unsafe fn ssc_teardown_logout_completion(ctx: &mut InlineCtx) {
    if !super::private_selected_this_boot() { return; }
    let Some(generation) = teardown::running() else {
        return;
    };
    let observation = OBSERVATION.word();
    if observed_generation(observation) != generation {
        return;
    }
    let manager = ctx.registers[19].x() as usize;
    let old_manager = MANAGER.load(Relaxed);
    if manager == 0
        || manager != old_manager
        || !teardown::same_job(
            old_manager,
            manager,
            unsafe { field::<u32>(manager, STAGE) },
            unsafe { field::<u32>(manager, JOB) },
            ctx.registers[1].x() as u32,
        )
    {
        return;
    }
    // The native member thunk preserves the asynchronous job ID in w1. Its
    // completion distinguishes success (w2=1) from error before clearing +228.
    let bit = if ctx.registers[2].x() as u32 == 1 {
        JOB_SUCCESS
    } else {
        ERROR
    };
    OBSERVATION.update(generation, |old| Some(old | bit));
}

// The successful native secure-connect job has just published both sides of
// the association. Auth and other visits must not provide this endpoint.
#[skyline::hook(offset = SECURE_ATTACH, inline)]
unsafe fn ssc_secure_attach(ctx: &mut InlineCtx) {
    // The native successful Secure association also counts without a menu decision.
    if super::destination() == Some(super::ServiceId::Nintendo) {
        STOCK_HISTORY.opened();
        return;
    }
    if !super::private_selected_this_boot() { return; }
    let Ok(mut secure) = SECURE.try_lock() else { return };
    let super::account::Scope::Internal(visit) = super::native_scope() else { return };
    let Ok(key) = u32::try_from(visit.admission.get()) else { return };
    if teardown::STATE.draining() {
        return;
    }
    let base = BASE.load(Acquire);
    let wrapper = ctx.registers[8].x() as usize;
    let endpoint = ctx.registers[9].x() as usize;
    unsafe {
        if wrapper != 0 && endpoint != 0
            && field::<usize>(wrapper, 0) == base + SECURE_ENDPOINT
            && field::<usize>(endpoint, 0) == base + PRUDP_ENDPOINT
            && field::<usize>(wrapper, 0xc0) == endpoint
            && field::<usize>(endpoint, 0xb8) == wrapper
        {
            secure.bind(key, endpoint);
            // The established secure job belongs to this visit even when the
            // title opens Online Options for first-use Smash Tag setup.
            OBSERVATION.attach_secure(key);
        }
    }
}

unsafe fn route(transport: usize, socket: usize, packet: usize) -> teardown::SecureRoute {
    // Both directions carry the native peer InetAddress at packet+0x140.
    // Preserve its IPv4/port for equality only, for this visit's lifetime.
    let port = unsafe { field::<u16>(packet, 0x14a) };
    let address = unsafe { field::<u32>(packet, 0x14c) };
    teardown::SecureRoute {
        socket,
        transport,
        peer: u64::from(address) << 16 | u64::from(port),
    }
}

#[skyline::hook(offset = PACKET_SUBMIT, inline)]
unsafe fn ssc_secure_disconnect_submit(ctx: &mut InlineCtx) {
    if !super::private_selected_this_boot() { return; }
    let Some(key) = teardown::running() else { return };
    let socket = ctx.registers[0].x() as usize;
    let packet = ctx.registers[23].x() as usize;
    let base = BASE.load(Acquire);
    unsafe {
        if socket == 0 || packet == 0 || field::<usize>(packet, 0) != base + PACKET_OUT
            || field::<u8>(packet, 0x149) != 2
            || field::<u16>(packet, 0x60) & 0x1f != 3
        {
            return;
        }
        if let Ok(mut secure) = SECURE.try_lock() {
            secure.submit(key, field(packet, 0x1f8),
                route(ctx.registers[19].x() as usize, socket, packet), field(packet, 0x70));
        }
    }
}

#[skyline::hook(offset = PACKET_RECEIVE, inline)]
unsafe fn ssc_secure_disconnect_received(ctx: &mut InlineCtx) {
    if !super::private_selected_this_boot() { return; }
    let Some(key) = teardown::running() else { return };
    let packet = ctx.registers[0].x() as usize;
    let frame = ctx.registers[29].x() as usize;
    let base = BASE.load(Acquire);
    unsafe {
        // This parser also serves locally injected buffers. Only the native
        // socket-read caller can attest to a received DISCONNECT/ACK.
        if packet == 0 || field::<usize>(frame, 8) != base + SOCKET_READ_RETURN
            || field::<usize>(packet, 0) != base + PACKET_IN
            || field::<u8>(packet, 0x40) != 0x80
            || field::<u8>(packet, 0x149) != 2
            || field::<u16>(packet, 0x60) & 0x1f != 0x13
        {
            return;
        }
        let source = route(ctx.registers[22].x() as usize, ctx.registers[20].x() as usize, packet);
        if SECURE.try_lock().is_ok_and(|secure| secure.acknowledge(key, source, field(packet, 0x70))) {
            OBSERVATION.update(key, |old| (old & SECURE_ACK == 0).then_some(old | SECURE_ACK));
        }
    }
}

// The existing lease worker owns withdrawal. Game hooks only try_lock once.
pub(super) fn withdraw(key: u64) {
    if BASE.load(Acquire) != 0 {
        let mut secure = SECURE.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        secure.retire(key);
        OBSERVATION.withdraw_secure(key);
    }
}

pub(super) fn install() -> bool {
    static INSTALLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *INSTALLED.get_or_init(install_once)
}

fn install_once() -> bool {
    let base = unsafe { getRegionAddress(Region::Text) } as usize;
    let rodata = unsafe { getRegionAddress(Region::Rodata) } as usize;
    let bss = unsafe { getRegionAddress(Region::Bss) } as usize;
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
        || unsafe { field::<usize>(base, THREAD_VTABLE + 0x18) } != base + THREAD_JOIN
    {
        return false;
    }
    // Switch std initializes this mutex lazily. Initialize on the installing
    // thread before the first native callback attempts a nonblocking borrow.
    drop(SECURE.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
    BASE.store(base, Release);
    skyline::install_hooks!(
        ssc_set_sequence_online, ssc_teardown_owner_tick, ssc_retirement_stage_changed,
        ssc_teardown_logout_completion, ssc_secure_attach,
        ssc_secure_disconnect_submit, ssc_secure_disconnect_received
    );
    true
}

const WINDOWS: &[(u32, u32)] = &[
    (SET_SEQUENCE_ONLINE as u32, 0x3a18eaec), // Lua native activity setter

    (0x244994, 0x5dffb282), // Successful secure-login job and reciprocal endpoint stores
    (SECURE_ATTACH as u32, 0x8cbb83c2), // Secure attach publication
    (0x206548, 0x8e9b2b15), // Disconnect packet type and native endpoint
    (0x203a14, 0x52a07c94), // Outgoing peer InetAddress
    (PACKET_SUBMIT as u32, 0x760ac2f8), // Worker chose the actual outgoing socket
    (0x1fc170, 0x4e062b60), // Receive frame pointer and saved caller
    (0x218600, 0x2e8a67d4), // Received peer address and socket index
    (PACKET_RECEIVE as u32, 0x9dd5d207), // Full native decode returned a PacketIn
    (0x1fca28, 0x807ac89b), // Actual socket read and dispatch, excluding injected buffers
    (0x1bef868, 0x8f2c6974), // Native Online byte setter
    (0x2364038, 0xe7002d12), // Native MainMenuScene return
    (0x2363a40, 0xd8477ed4), // Initial Main zero
    (0x22d2d94, 0x53fb09c0), // Singleton and owner update
    (OWNER_TICK as u32, 0x1a63ee65),
    (0x22d2de0, 0x97f7ad6f), // Changed native stage and replacement handler
    (STAGE_PUBLISHED as u32, 0xf17e9daf), // Retail completes the change before the next owner tick
    (0x22d2e5c, 0xec3f1e83), // Stage callback dispatch
    (IDLE_HANDLER as u32, 0xa3b8324e),
    (LOGOUT as u32, 0xe0ad0b42),
    (0x16854b4, 0x6d7d047b), // Teardown queue and lower-worker selection
    (0x1685500, 0xed5683de), // No-op exit
    (0x16818d8, 0xc719e72d), // Job/connected clear
    (0x1681998, 0xc6959b4d), // Completion member binding
    (0x1681c0c, 0x2893dfbe), // Native ID publication
    (0x22de420, 0x592836a0), // Scheduler forwards the same ID and W2
    (0x1685070, 0x31cfd438), // Member completion thunk
    (LOGOUT_COMPLETION as u32, 0xd851cc83),
    (0x1681c60, 0xab4f44d5), // Lower drain
    (0x1681ca0, 0xf25fdcb7), // Lower shutdown and drain
    (0x1681dc0, 0x3292b216), // Stage-9 queue pop
    (0x1680f08, 0x03a2d2cf), // Native system worker owner and join dispatch
    (0x1680f3c, 0x3c49d1e8),
    (0x37cd060, 0x83b18000),
    (0x1680fd0, 0x9d878308), // Cleared system worker
    (0x190270, 0x33b15888),
];
