use super::*;
use crate::relay::quickplay::service::{BoundService, ServiceScope};
use skyline::hooks::{getRegionAddress, InlineCtx, Region};
use std::sync::OnceLock;

static JOBS: Jobs = Jobs::new();
static BIRTH: AtomicUsize = AtomicUsize::new(0);
static ORIGINAL_UPDATE: AtomicUsize = AtomicUsize::new(0);

fn base() -> usize {
    unsafe { getRegionAddress(Region::Text) as usize }
}

fn stamp(bound: BoundService) -> u64 {
    ((1 + bound.service as u64) << 32) | u64::from(bound.generation.get())
}

// Both operations run on the settled Main frame under the save owner.
pub(in crate::runtime::quickplay) fn claim(
    key: u64,
    ordinary: &mut OrdinaryRatings,
) -> io::Result<u64> {
    let bound = super::super::selected_service(key).ok_or(io::ErrorKind::PermissionDenied)?;
    let visit = stamp(bound);
    JOBS.claim(visit, || {
        let owner = unsafe { ordinary.claim(base(), visit, BIRTH.load(Acquire)) }?;
        BIRTH.store(owner, Release);
        Ok(())
    })?;
    Ok(visit)
}

pub(in crate::runtime::quickplay) fn retire(
    key: u64,
    ordinary: &mut OrdinaryRatings,
) -> io::Result<()> {
    JOBS.retire(key, || unsafe { ordinary.retire(base(), key) })
}

#[skyline::hook(offset = 0x1703304, inline)]
unsafe fn ssc_rating_birth(ctx: &InlineCtx) {
    let owner = ctx.registers[20].x() as usize;
    if owner == 0 {
        JOBS.fault.store(true, Release);
        return;
    }
    // An ordinary owner can be constructed again after a clean retirement.
    // A replacement while its predecessor is lent must close the visit.
    match JOBS.visit.try_lock() {
        Ok(visit) if visit.key == 0 => BIRTH.store(owner, Release),
        _ if BIRTH.load(Acquire) == owner => (),
        _ => JOBS.fault.store(true, Release),
    }
}

enum Producer {
    Stock,
    Private(u64),
}

fn start(owner: usize) -> Option<Producer> {
    match super::super::service_scope() {
        ServiceScope::Stock
            if owner != 0
                && owner == unsafe { load(load(load(base(), 0x52c4c58), 8), 0xa8) }
                && JOBS.start_stock(|| {
                    matches!(super::super::service_scope(), ServiceScope::Stock)
                }) =>
        {
            Some(Producer::Stock)
        }
        ServiceScope::Private(bound) if owner != 0 && owner == BIRTH.load(Acquire) => {
            let visit = stamp(bound);
            JOBS.start(visit).then_some(Producer::Private(visit))
        }
        _ => None,
    }
}

#[skyline::hook(offset = 0x1703b70)]
unsafe fn ssc_rating_read(owner: usize) -> u32 {
    match start(owner) {
        Some(Producer::Private(_)) => (),
        Some(Producer::Stock) => {
            let result = original!()(owner);
            JOBS.callbacks.fetch_sub(1, AcqRel);
            return result;
        }
        None => return 0,
    }
    let result = if unsafe { empty_reply_map(load(base(), 0x533a0b8)) } {
        original!()(owner)
    } else {
        0
    };
    JOBS.producer.store(false, Release);
    result
}

#[skyline::hook(offset = 0x1704114, inline)]
unsafe fn ssc_rating_destination(ctx: &InlineCtx) {
    // STR X9,[X8,#118] publishes this owner's roster to the JobRating state.
    if !JOBS.producer.load(Acquire) {
        return;
    }
    if ctx.registers[9].x() as usize != BIRTH.load(Acquire) + 0xc0 {
        JOBS.fault.store(true, Release);
    }
    JOBS.register(ctx.registers[8].x() as usize, &JOBS.destination);
}

#[skyline::hook(offset = 0x16ff294, inline)]
unsafe fn ssc_rating_unbind(ctx: &InlineCtx) {
    // Native STR XZR,[X8,#118] executes before its callback returns.
    let _ = JOBS
        .destination
        .compare_exchange(ctx.registers[8].x() as usize, 0, AcqRel, Acquire);
}

#[skyline::hook(offset = 0x1703454, inline)]
unsafe fn ssc_rating_shutdown_unbind(ctx: &InlineCtx) {
    // The registry teardown has just cleared this same +118 destination.
    let _ = JOBS
        .destination
        .compare_exchange(ctx.registers[10].x() as usize, 0, AcqRel, Acquire);
}

// The native closure stores its callback alongside the owning rating manager.
// Stock closures retain the retail target. A private closure stays private even
// if invoked after a later service selection.
fn publish_callback(ctx: &mut InlineCtx, closure: usize) {
    if !JOBS.producer.load(Acquire) {
        return;
    }
    if ctx.registers[8].x() as usize != base() + 0x16ff100 {
        JOBS.fault.store(true, Release);
    }
    ctx.registers[8].set_x(private_completion as *const () as u64);
    JOBS.register(closure, &JOBS.closure);
}

#[skyline::hook(offset = 0x17042d8, inline)]
unsafe fn ssc_rating_read_closure(ctx: &mut InlineCtx) {
    let closure = ctx.registers[21].x() as usize;
    publish_callback(ctx, closure);
}

#[skyline::hook(offset = 0x170475c, inline)]
unsafe fn ssc_rating_update_closure(ctx: &mut InlineCtx) {
    let closure = ctx.registers[22].x() as usize;
    publish_callback(ctx, closure);
}

unsafe extern "C" fn private_completion(
    owner: usize,
    job: u32,
    status: u32,
    output: usize,
) -> usize {
    let text = base();
    let scheduler = unsafe { load(load(text, 0x533a0a0), 0x30) };
    let head = unsafe { load(scheduler, 0x30) };
    if !unsafe {
        active_private_job(
            head,
            Completion {
                output,
                owner,
                job,
                status,
            },
            JOBS.closure.load(Acquire),
            BIRTH.load(Acquire),
            text + 0x509e018,
        )
    } {
        return 0;
    }
    JOBS.callbacks.fetch_add(1, AcqRel);
    let original: unsafe extern "C" fn(usize, u32, u32) -> usize =
        unsafe { std::mem::transmute(text + 0x16ff100) };
    let result = unsafe { original(owner, job, status) };
    JOBS.callbacks.fetch_sub(1, AcqRel);
    result
}

#[skyline::hook(offset = 0x16ff2d0)]
unsafe fn ssc_rating_delete(closure: usize) {
    let matches = JOBS.begin_delete(closure);
    original!()(closure);
    if matches {
        JOBS.end_delete();
    }
}

/// Only the scored placement call supplies these live calculator outputs. Its
/// predictive sibling and the independent slot-copy caller use the same writer.
struct ScoredFrame {
    fighter: u64,
    words: [u8; 12],
}

unsafe fn scored_frame(
    text: usize,
    candidate: *const [u8; RECORD_SIZE],
    apply: u32,
    caller: usize,
    frame: usize,
    fighter: u64,
) -> Option<ScoredFrame> {
    if apply != 1
        || caller != text + 0x16aa5d0
        || (candidate as usize).checked_add(0xb0) != Some(frame)
        || unsafe { load(frame, 8) } != text + 0x16ac3d4
    {
        return None;
    }
    let mut words = [0; 12];
    for (out, offset) in words
        .as_chunks_mut::<4>()
        .0
        .iter_mut()
        .zip([0x44, 0x48, 0x54])
    {
        *out = unsafe { ((frame - offset) as *const u32).read() }.to_le_bytes();
    }
    Some(ScoredFrame { fighter, words })
}

unsafe fn private_record(
    visit: u64,
    owner: usize,
    record: &[u8; RECORD_SIZE],
    scored: Option<ScoredFrame>,
) -> Option<[u8; RECORD_SIZE]> {
    let fighter = u64::from_le_bytes(record[..8].try_into().ok()?);
    let catalog = unsafe { load(load(load(base(), 0x532f730), 8), 0x168) };
    if catalog == 0 {
        return None;
    }
    let index_of: unsafe extern "C" fn(usize, u64) -> i32 =
        unsafe { std::mem::transmute(base() + 0x3264270) };
    let raw = unsafe { index_of(catalog, fighter) };
    if raw < 0 {
        return None;
    }
    let index = usize::from(raw as u8);
    if index >= ROSTER {
        return None;
    }
    let slot = unsafe { &*((owner + 0xc0 + index * RECORD_SIZE) as *const [u8; RECORD_SIZE]) };
    // The scored stack proves the calculation, but cannot identify who supplied the peer lane.
    let _scored_output = scored.filter(|out| out.fighter == fighter && out.words == record[8..20]);
    super::from_private_record(visit, slot, record, None)
}

#[unsafe(no_mangle)]
#[unsafe(naked)]
unsafe extern "C" fn ssc_rating_update(
    owner: usize,
    record: *const [u8; RECORD_SIZE],
    apply: u32,
) -> u32 {
    unsafe extern "C" fn dispatch(
        owner: usize,
        record: *const [u8; RECORD_SIZE],
        apply: u32,
        caller: usize,
        frame: usize,
        fighter: u64,
    ) -> u32 {
        let address = ORIGINAL_UPDATE.load(Acquire);
        if address == 0 {
            return 0;
        }
        let original: extern "C" fn(usize, *const [u8; RECORD_SIZE], u32) -> u32 =
            unsafe { std::mem::transmute(address) };
        let visit = match start(owner) {
            Some(Producer::Private(visit)) => visit,
            Some(Producer::Stock) => {
                let result = original(owner, record, apply);
                JOBS.callbacks.fetch_sub(1, AcqRel);
                return result;
            }
            None => return 0,
        };
        let result = match unsafe {
            record.as_ref().and_then(|candidate| {
                private_record(
                    visit,
                    owner,
                    candidate,
                    scored_frame(base(), record, apply, caller, frame, fighter),
                )
            })
        } {
            Some(private) => {
                #[repr(align(8))]
                struct Aligned([u8; RECORD_SIZE]);
                let private = Aligned(private);
                original(owner, &private.0, apply)
            }
            None => 0,
        };
        JOBS.producer.store(false, Release);
        result
    }
    core::arch::naked_asm!("mov x3, x30", "mov x4, x29", "mov x5, x20", "b {dispatch}", dispatch=sym dispatch);
}

pub(in crate::runtime::quickplay) fn install() -> bool {
    static INSTALLED: OnceLock<bool> = OnceLock::new();
    *INSTALLED.get_or_init(|| {
        if !super::super::PRIVATE_BOOT.load(Acquire)
            || !super::super::save_native::windows_match(WINDOWS)
        {
            return false;
        }
        // Initialize the Switch mutex handle before a frame or rating hook can use it.
        drop(
            JOBS.visit
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        );
        // This entry must save the caller's LR, FP and X20 before a Rust prologue.
        let mut original = std::ptr::null_mut();
        unsafe {
            skyline::hooks::A64HookFunction(
                (base() + 0x1704460) as *const _,
                ssc_rating_update as *const () as *const _,
                &mut original,
            );
        }
        if original.is_null() {
            return false;
        }
        ORIGINAL_UPDATE.store(original as usize, Release);
        super::live::install();
        skyline::install_hooks!(
            ssc_rating_birth,
            ssc_rating_read,
            ssc_rating_destination,
            ssc_rating_unbind,
            ssc_rating_shutdown_unbind,
            ssc_rating_read_closure,
            ssc_rating_update_closure,
            ssc_rating_delete
        );
        true
    })
}

const WINDOWS: &[(usize, u32)] = &[
    (0x172d1ec, 0xb7f0a227),
    (0x170d580, 0x27e5f641),
    (0x170405c, 0xe42e85ae),
    (0x1703454, 0x8d4e3e6f),
    (0x1703304, 0x36bd49f4),
    (0x1703b70, 0x8f800119),
    (0x1704114, 0x0ecd7ce9),
    (0x17042d8, 0x23fcb3b7),
    (0x1704460, 0x3e608a3f),
    (0x170475c, 0xdb122d99),
    (0x16ff294, 0x0e81418c),
    (0x16ff2d0, 0x1dce7c5d),
    (0x16ff100, 0x7b6f63fe),
    (0x170d5ac, 0x7164fdd2),
    (0x22de408, 0x45e55eea),
    (0x22de438, 0xb8ccc1c4),
    (0x16ff330, 0x04517709),
    (0x16aa370, 0x7d08e758),
    (0x16aa590, 0xdfd31206),
    (0x16aa5ac, 0x58eccf3f),
    (0x16ac3a8, 0x4b6b68de),
    (0x16ac684, 0xd97d414d),
    (0x172ce18, 0x5046f0ec),
    (0x3264270, 0x76800f5f),
    (0x1703210, 0x75246036),
    (0x168227c, 0xf9de3e33),
    (0x16ff1c4, 0x5376a04c),
];
