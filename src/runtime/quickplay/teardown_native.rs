//! Drive a single old generation from the retail NetSystem update, and observe
//! the same native logout job, worker and mesh until the original owner is idle.
use super::teardown;
use skyline::hooks::{getRegionAddress, InlineCtx, Region};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::*};

// Written by the private Online menu's own set_sequence_online binding.
const ONLINE: usize = 0x5307788;
const OWNER_TICK: usize = 0x22d2db8;
const LOGOUT: usize = 0x1685410;
const LOGOUT_COMPLETION: usize = 0x16850a0;

const OWNER_VTABLE: usize = 0x5083000;
const IDLE_HANDLER: usize = 0x1681080;
const LOGOUT_HANDLER: usize = 0x16818c0;
const NET_SYSTEM: usize = 0x533a0a0;
const THREAD_VTABLE: usize = 0x522f9f0;
const THREAD_JOIN: usize = 0x37cd060;
const MESH_GOT: usize = 0x52a4df0;
const MESH_SLOT: usize = 0x52adfc0;

const QUEUE: usize = 0x1c8;
const INDEX: usize = 0x214;
const STAGE: usize = 0x218;
const JOB: usize = 0x228;
const CONNECTED: usize = 0x244;

const ACK: u64 = 1 << 0;
const ERROR: u64 = 1 << 1;
const DUPLICATE_PENDING: u64 = 1 << 2;
const DUPLICATE_USED: u64 = 1 << 3;

static BASE: AtomicUsize = AtomicUsize::new(0);
static OBSERVATION: AtomicU64 = AtomicU64::new(0);
static MANAGER: AtomicUsize = AtomicUsize::new(0);
static LOWER: AtomicUsize = AtomicUsize::new(0);
static SYSTEM: AtomicUsize = AtomicUsize::new(0);

fn observed_generation(observation: u64) -> u32 {
    (observation >> 32) as u32
}

// The generation and all event bits travel together. A delayed notification
// must never update a new generation even if a native object address recurs.
fn update(generation: u32, change: impl Fn(u64) -> Option<u64>) -> bool {
    OBSERVATION
        .fetch_update(AcqRel, Acquire, |old| {
            if generation != 0 && observed_generation(old) == generation {
                change(old)
            } else {
                None
            }
        })
        .is_ok()
}

pub(super) fn duplicate(generation: u32) {
    if teardown::running() == Some(generation) {
        update(generation, |old| {
            (old & (DUPLICATE_PENDING | DUPLICATE_USED) == 0).then_some(old | DUPLICATE_PENDING)
        });
    }
}

unsafe fn logout(base: usize, manager: usize) -> u32 {
    let call =
        unsafe { std::mem::transmute::<usize, unsafe extern "C" fn(usize) -> u32>(base + LOGOUT) };
    unsafe { call(manager) }
}

// Callers get their object from the qualified native update or callback. No
// object address recorded by a callback is dereferenced later on its own.
unsafe fn field<T: Copy>(object: usize, offset: usize) -> T {
    unsafe { ((object + offset) as *const T).read_volatile() }
}

unsafe fn idle(manager: usize, base: usize) -> bool {
    unsafe {
        field::<u32>(manager, STAGE) == 0
            && field::<u32>(manager, INDEX) == 0
            && field::<u32>(manager, QUEUE) == 0
            && field::<u32>(manager, JOB) == 0
            && field::<u8>(manager, 0x224) == 0
            && field::<usize>(manager, 0x18) == base + IDLE_HANDLER
            && field::<usize>(manager, 0x20) == 0
            && field::<usize>(manager, 0x28) == 0
            && field::<usize>(manager, 0x30) == 0
    }
}

unsafe fn lower_idle(lower: usize) -> bool {
    unsafe {
        field::<usize>(lower, 0x30) == 0
            && field::<usize>(lower, 0x60) == 0
            && field::<u32>(lower, 0x70) == 0
            && field::<u32>(lower, 0x74) == 0
    }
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

// Retail +1685438 uses unsigned (stage - 1) < 9 and bit mask 0x1e1.
// Its handled stages return zero without touching the work list.
const fn already_handled(stage: u32) -> bool {
    matches!(stage, 1 | 6 | 7 | 8 | 9)
}

fn finish(generation: u32, success: bool) {
    if update(generation, |_| Some(0)) {
        teardown::complete(generation, success);
    }
}

#[skyline::hook(offset = OWNER_TICK, inline)]
unsafe fn ssc_teardown_owner_tick(ctx: &mut InlineCtx) {
    let running = teardown::running();
    let Some(generation) = running.or_else(teardown::requested) else {
        return;
    };
    let base = BASE.load(Acquire);
    if running.is_none() && unsafe { field::<u8>(base, ONLINE) } != 0 {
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

        if running.is_none() {
            if field::<usize>(owner, 0xa8) == 0 {
                return;
            }
            start(base, generation, manager, lower, system);
        } else {
            observe(base, generation, manager, lower, system);
        }
    }
}

unsafe fn start(base: usize, generation: u32, manager: usize, lower: usize, system: usize) {
    unsafe {
        if field::<u8>(manager, CONNECTED) != 1 || !idle(manager, base) {
            return;
        }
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
        // healthy old route and the game is at genuine Main.
        if !teardown::start(generation) {
            return;
        }
        MANAGER.store(manager, Relaxed);
        LOWER.store(lower, Relaxed);
        SYSTEM.store(system, Relaxed);
        OBSERVATION.store(u64::from(generation) << 32, Release);

        if logout(base, manager) != 0 || !submitted(manager, lower_active) {
            finish(generation, false);
        }
    }
}

unsafe fn observe(base: usize, generation: u32, manager: usize, lower: usize, system: usize) {
    let observation = OBSERVATION.load(Acquire);
    if observed_generation(observation) != generation {
        return;
    }
    if manager != MANAGER.load(Relaxed)
        || lower != LOWER.load(Relaxed)
        || system != SYSTEM.load(Relaxed)
        || observation & ERROR != 0
    {
        finish(generation, false);
        return;
    }
    unsafe {
        let stage = field::<u32>(manager, STAGE);
        let index = field::<u32>(manager, INDEX);
        if observation & DUPLICATE_PENDING != 0
            && already_handled(stage)
            && (index <= 4 && field::<u32>(manager, QUEUE + 4 * index as usize) == stage)
            && update(generation, |old| {
                (old & DUPLICATE_PENDING != 0)
                    .then_some((old & !DUPLICATE_PENDING) | DUPLICATE_USED)
            })
            && teardown::running() == Some(generation)
        {
            // Called on the same native owner tick, with its current stage
            // and queue unchanged. The native no-op gives no acknowledgment.
            if field::<u8>(base, ONLINE) == 0 {
                let _ = logout(base, manager);
            }
        }

        if !idle(manager, base) {
            return;
        }
        if observation & ACK == 0 || field::<u8>(manager, CONNECTED) != 0 {
            finish(generation, false);
            return;
        }
        // The native mesh slot is cleared after release at +190298.
        // +1680fd0/+1680fd4 clear the same NetSystem after the join.
        if field::<usize>(base, MESH_SLOT) == 0
            && field::<u8>(system, 1) == 0
            && field::<usize>(system, 0x30) == 0
            && lower_idle(lower)
        {
            finish(generation, true);
        }
    }
}

#[skyline::hook(offset = LOGOUT_COMPLETION, inline)]
unsafe fn ssc_teardown_logout_completion(ctx: &mut InlineCtx) {
    let Some(generation) = teardown::running() else {
        return;
    };
    let observation = OBSERVATION.load(Acquire);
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
        ACK
    } else {
        ERROR
    };
    update(generation, |old| Some(old | bit));
}

pub(super) fn install() -> bool {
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
    BASE.store(base, Release);
    skyline::install_hooks!(ssc_teardown_owner_tick, ssc_teardown_logout_completion);
    true
}

const WINDOWS: &[(u32, u32)] = &[
    (0x1bef868, 0x8f2c6974), // Native Online byte setter
    (0x2364038, 0xe7002d12), // Native MainMenuScene return
    (0x2363a40, 0xd8477ed4), // Initial Main zero
    (0x22d2d94, 0x53fb09c0), // Singleton and owner update
    (OWNER_TICK as u32, 0x1a63ee65),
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
