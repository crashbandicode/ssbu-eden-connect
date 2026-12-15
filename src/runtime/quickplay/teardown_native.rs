//! Drive a single old generation from the retail NetSystem update, and observe
//! the same native logout job, worker and mesh until the original owner is idle.
use super::teardown;
use skyline::hooks::{getRegionAddress, InlineCtx, Region};
use std::sync::{
    atomic::{AtomicU64, AtomicUsize, Ordering::*},
    OnceLock,
};

const OWNER_TICK: usize = 0x22d2db8;
const LOGOUT: usize = 0x1685410;
const LOGOUT_COMPLETION: usize = 0x16850a0;
const MESH_CLEAR: usize = 0x190298;
const WORKER_DONE: usize = 0x370e388;

const OWNER_VTABLE: usize = 0x5083000;
const IDLE_HANDLER: usize = 0x1681080;
const LOGOUT_HANDLER: usize = 0x16818c0;
const NET_SYSTEM: usize = 0x533a0a0;
const MESH_GOT: usize = 0x52a4df0;
const MESH_SLOT: usize = 0x52adfc0;

const QUEUE: usize = 0x1c8;
const INDEX: usize = 0x214;
const STAGE: usize = 0x218;
const JOB: usize = 0x228;
const CONNECTED: usize = 0x244;

const ACK: u64 = 1 << 0;
const ERROR: u64 = 1 << 1;
const CLEARED_MESH: u64 = 1 << 2;
const FINISHED_WORKER: u64 = 1 << 3;
const DUPLICATE_PENDING: u64 = 1 << 4;
const DUPLICATE_USED: u64 = 1 << 5;

static RETAIL: OnceLock<Option<Retail>> = OnceLock::new();
static OBSERVATION: AtomicU64 = AtomicU64::new(0);
static MANAGER: AtomicUsize = AtomicUsize::new(0);
static LOWER: AtomicUsize = AtomicUsize::new(0);
static SYSTEM: AtomicUsize = AtomicUsize::new(0);
static MESH: AtomicUsize = AtomicUsize::new(0);
static WORKER: AtomicUsize = AtomicUsize::new(0);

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

struct Retail {
    base: usize,
    logout: unsafe extern "C" fn(usize) -> u32,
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
    let Some(retail) = RETAIL.get().and_then(Option::as_ref) else {
        return;
    };

    // This is after retail loads the singleton's +0x80 member, before it
    // selects or invokes the next task. Lua Network.connect uses that member.
    let owner = ctx.registers[19].x() as usize;
    let manager = ctx.registers[20].x() as usize;
    if owner == 0 || manager == 0 {
        return;
    }
    unsafe {
        if field::<usize>(manager, 0) != retail.base + OWNER_VTABLE
            || field::<usize>(manager, 0x10) != manager
            || field::<usize>(manager, 0x98) != retail.base + LOGOUT_HANDLER
            || field::<usize>(manager, 0xa0) != 0
        {
            return;
        }
        let holder = field::<usize>(manager, 8);
        if holder == 0 || field::<usize>(holder, 8) != owner {
            return;
        }
        let lower = field::<usize>(owner, 0x88);
        let system = field::<usize>(retail.base, NET_SYSTEM);
        if lower == 0 || system == 0 {
            return;
        }

        if running.is_none() {
            if field::<usize>(owner, 0xa8) == 0 {
                return;
            }
            start(retail, generation, manager, lower, system);
        } else {
            observe(retail, generation, manager, lower, system);
        }
    }
}

unsafe fn start(retail: &Retail, generation: u32, manager: usize, lower: usize, system: usize) {
    unsafe {
        if field::<u8>(manager, CONNECTED) != 1 || !idle(manager, retail.base) {
            return;
        }
        let lower_active = field::<u32>(lower, 0x74) == 2;
        if !lower_active && !lower_idle(lower) {
            return;
        }
        let worker = field::<usize>(system, 0x30);
        let active = field::<u8>(system, 1);
        if (worker != 0 && active != 1) || (worker == 0 && active != 0) {
            return;
        }
        let mesh = field::<usize>(retail.base, MESH_SLOT);

        // This consumes the request only while the parent still owns the
        // healthy old route and the game is at genuine Main.
        if !teardown::start(generation) {
            return;
        }
        MANAGER.store(manager, Relaxed);
        LOWER.store(lower, Relaxed);
        SYSTEM.store(system, Relaxed);
        WORKER.store(worker, Relaxed);
        MESH.store(mesh, Relaxed);
        let mut initial = u64::from(generation) << 32;
        if worker == 0 {
            initial |= FINISHED_WORKER;
        }
        if mesh == 0 {
            initial |= CLEARED_MESH;
        }
        OBSERVATION.store(initial, Release);

        if (retail.logout)(manager) != 0 || !submitted(manager, lower_active) {
            finish(generation, false);
        }
    }
}

unsafe fn observe(retail: &Retail, generation: u32, manager: usize, lower: usize, system: usize) {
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
            let _ = (retail.logout)(manager);
        }

        if !idle(manager, retail.base) {
            return;
        }
        if observation & ACK == 0 || field::<u8>(manager, CONNECTED) != 0 {
            finish(generation, false);
            return;
        }
        if observation & (CLEARED_MESH | FINISHED_WORKER) == CLEARED_MESH | FINISHED_WORKER
            && field::<usize>(retail.base, MESH_SLOT) == 0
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
    let job = ctx.registers[1].x() as u32;
    if manager != MANAGER.load(Relaxed)
        || job == 0
        || unsafe { field::<u32>(manager, STAGE) } != 6
        || unsafe { field::<u32>(manager, JOB) } != job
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

#[skyline::hook(offset = MESH_CLEAR, inline)]
unsafe fn ssc_teardown_mesh_clear(ctx: &mut InlineCtx) {
    let Some(generation) = teardown::running() else {
        return;
    };
    if observed_generation(OBSERVATION.load(Acquire)) != generation {
        return;
    }
    let Some(retail) = RETAIL.get().and_then(Option::as_ref) else {
        return;
    };
    let slot = ctx.registers[19].x() as usize;
    let old_mesh = MESH.load(Relaxed);
    if slot == retail.base + MESH_SLOT
        && old_mesh != 0
        && unsafe { field::<usize>(slot, 0) } == old_mesh
    {
        update(generation, |old| Some(old | CLEARED_MESH));
    }
}

#[skyline::hook(offset = WORKER_DONE, inline)]
unsafe fn ssc_teardown_worker_done(ctx: &mut InlineCtx) {
    let Some(generation) = teardown::running() else {
        return;
    };
    if observed_generation(OBSERVATION.load(Acquire)) == generation
        && ctx.registers[28].x() as usize == WORKER.load(Relaxed)
    {
        // The native continuation sets its completion byte after cleanup.
        // Owner polling also requires the worker pointer to be discarded.
        update(generation, |old| Some(old | FINISHED_WORKER));
    }
}

pub(super) fn install() -> bool {
    RETAIL
        .get_or_init(|| {
            let mut version = skyline::nn::oe::DisplayVersion { name: [0; 16] };
            unsafe { skyline::nn::oe::GetDisplayVersion(&mut version) };
            let parsed = version.name.split(|&byte| byte == 0).next()?;
            if parsed != crate::model::SUPPORTED_VERSION.as_bytes() {
                return None;
            }
            let base = unsafe { getRegionAddress(Region::Text) } as usize;
            let rodata = unsafe { getRegionAddress(Region::Rodata) } as usize;
            let bss = unsafe { getRegionAddress(Region::Bss) } as usize;
            if base == 0 || !(rodata..bss).contains(&base.checked_add(MESH_GOT)?) {
                return None;
            }
            let text =
                unsafe { std::slice::from_raw_parts(base as *const u8, rodata.checked_sub(base)?) };
            for &(offset, expected) in WINDOWS {
                let window = text.get(offset..offset + 64)?;
                let found = window.iter().fold(2166136261u32, |hash, byte| {
                    (hash ^ u32::from(*byte)).wrapping_mul(16777619)
                });
                if found != expected {
                    super::super::event(&format!("native_teardown guard={offset:#x}"));
                    return None;
                }
            }
            if unsafe { field::<usize>(base, MESH_GOT) } != base + MESH_SLOT {
                return None;
            }
            let logout = unsafe {
                std::mem::transmute::<usize, unsafe extern "C" fn(usize) -> u32>(base + LOGOUT)
            };
            skyline::install_hooks!(
                ssc_teardown_owner_tick,
                ssc_teardown_logout_completion,
                ssc_teardown_mesh_clear,
                ssc_teardown_worker_done
            );
            Some(Retail { base, logout })
        })
        .is_some()
}

const WINDOWS: &[(usize, u32)] = &[
    (0x22d2d94, 0x53fb09c0), // Singleton and owner update
    (OWNER_TICK, 0x1a63ee65),
    (0x22d2e5c, 0xec3f1e83), // Stage callback dispatch
    (0x22b8748, 0xcd216d69), // Manager owner fields
    (0x22b8880, 0x5d2edab0), // Stage-6 table publication
    (0x22b8970, 0x6fa7063d), // Manager singleton publication
    (IDLE_HANDLER, 0xa3b8324e),
    (LOGOUT, 0xe0ad0b42),
    (0x16854b4, 0x6d7d047b), // Teardown queue and lower-worker selection
    (0x1685500, 0xed5683de), // No-op exit
    (0x16818d8, 0xc719e72d), // Job/connected clear
    (0x1681998, 0xc6959b4d), // Completion member binding
    (0x1681c0c, 0x2893dfbe), // Native ID publication
    (0x1685070, 0x31cfd438), // Member completion thunk
    (LOGOUT_COMPLETION, 0xd851cc83),
    (0x3710bcc, 0x0903ff24), // NEX accepts logout before scheduling poll
    (0x3710c80, 0x3dc8f1d9), // Logout result polling
    (0x1681c60, 0xab4f44d5), // Lower drain
    (0x1681ca0, 0xf25fdcb7), // Lower shutdown and drain
    (0x1681dc0, 0x3292b216), // Stage-9 queue pop
    (0x1680f08, 0x03a2d2cf), // Native system worker owner
    (0x1680fd0, 0x9d878308), // Cleared system worker
    (0x190270, 0x33b15888),
    (MESH_CLEAR, 0xba236501),
    (WORKER_DONE, 0x56644655),
];
