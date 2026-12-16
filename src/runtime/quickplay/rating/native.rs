use super::*;
use skyline::hooks::{getRegionAddress, InlineCtx, Region};
use std::{slice, sync::OnceLock};

static JOBS: Jobs = Jobs::new();
static BIRTH: AtomicUsize = AtomicUsize::new(0);

fn base() -> usize {
    unsafe { getRegionAddress(Region::Text) as usize }
}

fn current_owner() -> usize {
    unsafe { load(load(load(base(), 0x52c4c58), 8), 0xa8) }
}

// The settled Main frame is the only caller allowed to change ownership.
pub(in crate::runtime::quickplay) fn claim(key: u64) -> io::Result<()> {
    let owner = current_owner();
    JOBS.claim(key, || {
        owner != 0
            && owner == BIRTH.load(Acquire)
            && unsafe { ((owner + 0x10) as *const u32).read_volatile() } == 0
            && cold(unsafe { slice::from_raw_parts((owner + 0xc0) as *const u8, TABLE_SIZE) })
    })
}

pub(in crate::runtime::quickplay) fn retire(key: u64) -> io::Result<()> {
    JOBS.retire(key, || {
        let owner = current_owner();
        if owner == 0 || owner != BIRTH.load(Acquire) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        if unsafe { ((owner + 0x10) as *const u32).read_volatile() } != 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        // Registration, final use and the native pointer clear all completed.
        // Claim proved this exact byte pattern before any private use.
        restore_cold(unsafe { slice::from_raw_parts_mut((owner + 0xc0) as *mut u8, TABLE_SIZE) });
        Ok(())
    })
}

#[skyline::hook(offset = 0x1703304, inline)]
unsafe fn ssc_rating_birth(ctx: &InlineCtx) {
    let owner = ctx.registers[20].x() as usize;
    if owner == 0 || BIRTH.compare_exchange(0, owner, AcqRel, Acquire).is_err() {
        JOBS.fault.store(true, Release);
    }
}

fn start(owner: usize) -> bool {
    let key = super::super::NATIVE.load(Acquire);
    owner != 0
        && owner == BIRTH.load(Acquire)
        && key == super::super::SELECTED.load(Acquire)
        && JOBS.start(key)
}

#[skyline::hook(offset = 0x1703b70)]
unsafe fn ssc_rating_read(owner: usize) -> u32 {
    if !start(owner) {
        return 0;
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

#[skyline::hook(offset = 0x17042d8, inline)]
unsafe fn ssc_rating_read_closure(ctx: &InlineCtx) {
    JOBS.register(ctx.registers[21].x() as usize, &JOBS.closure);
}

#[skyline::hook(offset = 0x170475c, inline)]
unsafe fn ssc_rating_update_closure(ctx: &InlineCtx) {
    JOBS.register(ctx.registers[22].x() as usize, &JOBS.closure);
}

#[skyline::hook(offset = 0x16ff100)]
unsafe fn ssc_rating_completion(owner: usize, job: u32, status: u32) -> usize {
    // The native callback clears the CURRENT context. Retain the visit across
    // its real return, even if the worker releases the closure concurrently.
    JOBS.callbacks.fetch_add(1, AcqRel);
    let result = original!()(owner, job, status);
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

// Both native producers pass a 32-byte candidate to this operation. Only emit
// the selected private fighter's values while independent match inputs are unbound.
unsafe fn private_record(owner: usize, record: &[u8; RECORD_SIZE]) -> Option<[u8; RECORD_SIZE]> {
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
    super::from_private_record(slot, record)
}

#[skyline::hook(offset = 0x1704460)]
unsafe fn ssc_rating_update(owner: usize, record: *const [u8; RECORD_SIZE], apply: u32) -> u32 {
    if !start(owner) {
        return 0;
    }
    let result = match unsafe {
        record
            .as_ref()
            .and_then(|candidate| private_record(owner, candidate))
    } {
        Some(private) => {
            #[repr(align(8))]
            struct Aligned([u8; RECORD_SIZE]);
            let private = Aligned(private);
            original!()(owner, &private.0, apply)
        }
        None => 0, // normal native "job not submitted"; no table mutation or service write
    };
    JOBS.producer.store(false, Release);
    result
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
        drop(JOBS.visit.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        skyline::install_hooks!(
            ssc_rating_birth,
            ssc_rating_read,
            ssc_rating_update,
            ssc_rating_destination,
            ssc_rating_unbind,
            ssc_rating_shutdown_unbind,
            ssc_rating_read_closure,
            ssc_rating_update_closure,
            ssc_rating_completion,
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
    (0x16ff330, 0x04517709),
    (0x16aa590, 0xdfd31206),
    (0x16ac684, 0xd97d414d),
    (0x172ce18, 0x5046f0ec),
    (0x3264270, 0x76800f5f),
    (0x1703210, 0x75246036),
    (0x168227c, 0xf9de3e33),
    (0x16ff1c4, 0x5376a04c),
];
