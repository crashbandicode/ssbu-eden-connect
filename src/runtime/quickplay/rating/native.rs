use super::*;
use crate::relay::quickplay::service::{private_writer, BoundService, PrivateWriter, ServiceScope};
use skyline::hooks::{getRegionAddress, InlineCtx, Region};
use std::sync::OnceLock;

static JOBS: Jobs = Jobs::new();
static BIRTH: AtomicUsize = AtomicUsize::new(0);
static ORIGINAL_UPDATE: AtomicUsize = AtomicUsize::new(0);
static WRITES: WriteOutcome = WriteOutcome::new();

/// SSC worker only: one events.log line for a rating write outcome not logged yet.
pub(in crate::runtime::quickplay) fn write_line(seen: &mut u64) -> Option<String> {
    WRITES.line(seen)
}

fn base() -> usize {
    unsafe { getRegionAddress(Region::Text) as usize }
}

fn stamp(bound: BoundService) -> u64 {
    ((1 + bound.service as u64) << 32) | u64::from(bound.generation.get())
}

// Both operations run on the settled Main frame under the save owner.
static KEPT: HistoryKeep = HistoryKeep::new();

/// The lent visit, its service and account scope, and whether its history block is to be
/// kept at its return: it started from a kept block, or SSC added a kind-0 record in it.
struct LentHistory {
    visit: u64,
    service: u64,
    scope: [u8; 32],
    keep: bool,
}

static LENT: std::sync::Mutex<Option<LentHistory>> = std::sync::Mutex::new(None);

fn lent() -> std::sync::MutexGuard<'static, Option<LentHistory>> {
    LENT.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

// Both operations run on the settled Main frame under the save owner.
pub(in crate::runtime::quickplay) fn claim(
    bound: BoundService,
    scope: [u8; 32],
    ordinary: &mut OrdinaryRatings,
) -> io::Result<u64> {
    if super::super::preparing_service(u64::from(bound.generation.get())) != Some(bound) {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let visit = stamp(bound);
    let service = bound.service as u64;
    let kept = KEPT.find(service, &scope);
    JOBS.claim(visit, || {
        let owner = unsafe { ordinary.claim(base(), visit, BIRTH.load(Acquire), kept.as_deref()) }?;
        BIRTH.store(owner, Release);
        Ok(())
    })?;
    *lent() = Some(LentHistory { visit, service, scope, keep: kept.is_some() });
    Ok(visit)
}

pub(in crate::runtime::quickplay) fn retire(
    key: u64,
    ordinary: &mut OrdinaryRatings,
) -> io::Result<()> {
    let mut slot = lent();
    let keep_it = slot.as_ref().is_some_and(|l| l.visit == key && l.keep);
    let mut block = keep_it.then(|| Box::new([0u8; super::live::HISTORY_SIZE]));
    JOBS.retire(key, || unsafe { ordinary.retire(base(), key, block.as_deref_mut()) })?;
    if let Some(l) = slot.take_if(|l| l.visit == key) {
        if let Some(block) = block {
            KEPT.keep(l.service, l.scope, block);
        }
    }
    Ok(())
}

/// The worker added a kind-0 record in visit `visit`: keep its block at the return.
fn mark_added(visit: u64) {
    if let Some(l) = lent().as_mut().filter(|l| l.visit == visit) {
        l.keep = true;
    }
}

#[skyline::hook(offset = 0x1703304, inline)]
unsafe fn ssc_rating_birth(ctx: &InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { WRITES.skip(SKIPPED_BIRTH); return; }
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

fn start(owner: usize) -> Result<Producer, (Writer, Refusal)> {
    let scope = match super::super::service_scope() {
        ServiceScope::Stock => Scope::Stock,
        ServiceScope::Private(bound) => Scope::Private {
            visit: stamp(bound),
            writer: match private_writer(bound.service) {
                Some(PrivateWriter::OpenSmash) => Writer::Private,
                Some(PrivateWriter::Companion) => Writer::Companion,
                None => Writer::None,
            },
        },
        ServiceScope::Closed => Scope::Closed,
    };
    JOBS.route(
        scope,
        owner,
        BIRTH.load(Acquire),
        || unsafe { load(load(load(base(), 0x52c4c58), 8), 0xa8) },
        || matches!(super::super::service_scope(), ServiceScope::Stock),
    )
}

#[skyline::hook(offset = 0x1703b70)]
unsafe fn ssc_rating_read(owner: usize) -> u32 {
    if !crate::runtime::quickplay::private_selected_this_boot() { return original!()(owner); }
    match start(owner) {
        Ok(Producer::Private | Producer::Companion) => (),
        Ok(Producer::Stock) => {
            let result = original!()(owner);
            JOBS.callbacks.fetch_sub(1, AcqRel);
            return result;
        }
        Err(_) => return 0,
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
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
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
    if !crate::runtime::quickplay::private_selected_this_boot() { WRITES.skip(SKIPPED_UNBIND); return; }
    // Native STR XZR,[X8,#118] executes before its callback returns.
    let _ = JOBS
        .destination
        .compare_exchange(ctx.registers[8].x() as usize, 0, AcqRel, Acquire);
}

#[skyline::hook(offset = 0x1703454, inline)]
unsafe fn ssc_rating_shutdown_unbind(ctx: &InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { WRITES.skip(SKIPPED_UNBIND); return; }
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
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    let closure = ctx.registers[21].x() as usize;
    publish_callback(ctx, closure);
}

#[skyline::hook(offset = 0x170475c, inline)]
unsafe fn ssc_rating_update_closure(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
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
    if !crate::runtime::quickplay::private_selected_this_boot() {
        WRITES.skip(SKIPPED_DELETE);
        return original!()(closure);
    }
    let matches = JOBS.begin_delete(closure);
    original!()(closure);
    if matches {
        JOBS.end_delete();
    }
}

// The record is the game's own on every route. On a private visit the claim,
// the lent table and the private completion keep the write on that visit's
// service; nothing here judges the numbers or where they came from.
unsafe extern "C" fn ssc_rating_update(
    owner: usize,
    record: *const [u8; RECORD_SIZE],
    apply: u32,
) -> u32 {
    let address = ORIGINAL_UPDATE.load(Acquire);
    if address == 0 {
        return 0;
    }
    let original: extern "C" fn(usize, *const [u8; RECORD_SIZE], u32) -> u32 =
        unsafe { std::mem::transmute(address) };
    if !crate::runtime::quickplay::private_selected_this_boot() { return original(owner, record, apply); }
    let scored = apply == 1;
    let writer = match start(owner) {
        Ok(Producer::Private) => Writer::Private,
        Ok(Producer::Companion) => Writer::Companion,
        Ok(Producer::Stock) => {
            let result = original(owner, record, apply);
            JOBS.callbacks.fetch_sub(1, AcqRel);
            WRITES.record(scored, Writer::Stock, Refusal::Sent, result != 0);
            return result;
        }
        Err((writer, why)) => {
            WRITES.record(scored, writer, why, false);
            return 0;
        }
    };
    // The native callback still holds the private table reservation until the
    // job and closure retire.
    let result = original(owner, record, apply);
    JOBS.producer.store(false, Release);
    WRITES.record(scored, writer, Refusal::Sent, result != 0);
    result
}

pub(in crate::runtime::quickplay) fn warm() {
    drop(JOBS.visit.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
}

unsafe extern "C" {
    #[link_name = "_ZN2nn4time26StandardNetworkSystemClock14GetCurrentTimeEPNS0_9PosixTimeE"]
    fn network_clock_now(time: *mut skyline::nn::time::PosixTime) -> u32;
}

static NOTICE_GATE: std::sync::Mutex<Option<NoticeGate>> = std::sync::Mutex::new(None);

/// Editor worker, every pass. A disconnect notice handed over by the error-queue hook, during a
/// private visit whose tables are lent: if the network clock call fails, add the kind-0 record
/// the game's own state 15 could not (one per notice and visit). Never on Nintendo: Nintendo's
/// visits lend nothing, and the home copy kept for them is never written here.
pub(in crate::runtime::quickplay) fn repeat_notice() {
    let notice = NOTICE.take_notice();
    let Ok(mut slot) = NOTICE_GATE.try_lock() else { return };
    let gate = slot.get_or_insert_with(NoticeGate::default);
    if !notice && gate.pending.is_none() {
        return;
    }
    let visit = match super::super::service_scope() {
        ServiceScope::Private(bound) => Some(stamp(bound)),
        _ => None,
    };
    let owner = BIRTH.load(Acquire);
    let base = base();
    let step = gate.step(
        notice,
        visit,
        || {
            let mut time = skyline::nn::time::PosixTime::default();
            unsafe { network_clock_now(&mut time) }
        },
        || {
            let mut time = skyline::nn::time::PosixTime::default();
            (skyline::nn::time::StandardUserSystemClock::GetCurrentTime(&mut time) == 0).then_some(time.time)
        },
        || unsafe { super::live::newest_kind_of(base, owner) },
        |user| {
            let visit = visit.ok_or(io::ErrorKind::PermissionDenied)?;
            JOBS.with_lent(visit, || unsafe { super::live::add_clean_record_idle(base, owner, user) })
        },
        &mut |line| crate::runtime::event(line),
    );
    if let (NoticeStep::Added, Some(visit)) = (step, visit) {
        mark_added(visit);
    }
}

pub(in crate::runtime::quickplay) fn install() -> bool {
    fn report_guard(offset: usize) {
        crate::runtime::event(&format!("Private rating guard mismatch at Main+{offset:#x}"));
    }

    static INSTALLED: OnceLock<bool> = OnceLock::new();
    *INSTALLED.get_or_init(|| {
        use super::super::save_native::windows_match_or_report;

        if !windows_match_or_report(WINDOWS, report_guard) {
            return false;
        }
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
    (0x16aa420, 0x07bc7004),
    (0x16f6340, 0x4e7119ff),
    (0x169dcf4, 0x899b7a96),
    (0x17a567c, 0x75e24e30),
    (0x17a56c8, 0x805d09ad),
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
