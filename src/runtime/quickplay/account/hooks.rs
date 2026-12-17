//! The retail scheduler keeps ownership of both native task objects.
use crate::relay::quickplay::eden_nso::{Admitted, seat::Seat};
use super::{
    AccountScope as Scope, CACHE_CAPACITY, Owner, Provider, Route, Worker, utility_route,
    login::{CAPACITY, LoginOrigins, Scratch, dispatch},
    stock::{
        APP_PREFLIGHT_STORE, ARENA_DESCRIPTOR_ACCOUNT_ID, CACHE_LOADED, ENSURE_WITH_ACCOUNT, INFO_WITH_ACCOUNT, LOAD_WITH_PENDING_CONTEXT,
        LOGIN_ACCOUNT, LOGIN_ARGUMENTS, LOGIN_JOB_DELETE, LOGIN_JOB_DROP, LOGIN_JOB_STORE,
        NEX_SCHEDULE, NEX_WORKER_SLOT, REQUEST_WITH_ACCOUNT, REQUEST_WITH_PENDING_CONTEXT,
        RetailAccount, SAVE_PROFILE_CHECK, UTILITY_COUNTRY_READY, UTILITY_COUNTRY_WORK,
    },
};
#[cfg(test)]
use crate::relay::quickplay::service::BoundService;
use skyline::hooks::{InlineCtx, Region, getRegionAddress};
use std::{
    io,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

fn account_scope() -> Scope { super::super::service_scope().into() }

static RETAIL: OnceLock<RetailAccount> = OnceLock::new();
static BOUNDARY: OnceLock<bool> = OnceLock::new();
static PROVIDER: Provider = Provider::new();
static WORKERS: [Worker; 8] = [const { Worker::new() }; 8];

// The callback table can be built before Main. Substitute only the known
// member and choose its route each time the application dispatches it.
#[skyline::hook(offset = APP_PREFLIGHT_STORE, inline)]
unsafe fn preflight_slot(ctx: &mut InlineCtx) {
    let Some(retail) = RETAIL.get() else { return };
    if ctx.registers[9].x() as usize == retail.original_preflight() as usize {
        ctx.registers[9].set_x(app_preflight as *const () as u64);
    }
}

unsafe extern "C" fn app_preflight(task: *mut u8) {
    let Some(retail) = RETAIL.get() else { return };
    dispatch(crate::runtime::quickplay::private_selected_this_boot(),
        || unsafe { (retail.original_preflight())(task) },
        || {
            let scope = account_scope();
            if matches!(scope, Scope::Stock) {
                unsafe { (retail.original_preflight())(task) };
            } else {
                unsafe { retail.preflight(&PROVIDER, scope, task) };
            }
        },
    );
}

// The title copies x9 into the local Arena member descriptor at +0x10.
#[skyline::hook(offset = ARENA_DESCRIPTOR_ACCOUNT_ID, inline)]
unsafe fn arena_descriptor_account_id(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    let native_id = ctx.registers[9].x();
    ctx.registers[9].set_x(PROVIDER.arena_descriptor_id(super::super::service_scope(), native_id));
}

// A missing network account already branches around the SDK probe and its
// account-cache update. Use that continuation for this savedata caller.
#[skyline::hook(offset = SAVE_PROFILE_CHECK, inline)]
unsafe fn save_profile_check(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if private_account_route() {
        let end = ctx.registers[9].x();
        ctx.registers[8].set_x(end);
    }
}

fn private_account_route() -> bool {
    !matches!(account_scope(), Scope::Stock)
}

// The separate connection task can run the stock account helpers outside app
// preflight. Use their native no-context and no-account continuations.
#[skyline::hook(offset = REQUEST_WITH_PENDING_CONTEXT, inline)]
unsafe fn request_without_pending_context(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if private_account_route() {
        ctx.registers[8].set_x(0);
    }
}

#[skyline::hook(offset = REQUEST_WITH_ACCOUNT, inline)]
unsafe fn request_without_account(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if private_account_route() {
        let end = ctx.registers[8].x();
        ctx.registers[23].set_x(end);
    }
}

#[skyline::hook(offset = LOAD_WITH_PENDING_CONTEXT, inline)]
unsafe fn load_without_pending_context(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if private_account_route() {
        ctx.registers[8].set_x(0);
    }
}

#[skyline::hook(offset = ENSURE_WITH_ACCOUNT, inline)]
unsafe fn ensure_without_account(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if private_account_route() {
        let end = ctx.registers[10].x();
        ctx.registers[21].set_x(end);
    }
}

#[skyline::hook(offset = INFO_WITH_ACCOUNT, inline)]
unsafe fn info_without_account(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if private_account_route() {
        let end = ctx.registers[10].x();
        ctx.registers[8].set_x(end);
    }
}

unsafe extern "C" {
    #[link_name = "_ZNK2nn7account25CachedNintendoAccountInfo11GetBirthdayEPm"]
    fn get_birthday(info: *const u8, length: *mut usize) -> *const u8;
}

/// Set by the hook below once it wrote the neutral birthday; the worker logs it once per boot.
static BIRTHDAY_FILLED: AtomicBool = AtomicBool::new(false);
static BIRTHDAY_LOGGED: AtomicBool = AtomicBool::new(false);

/// True the first time the worker asks after a fill (one events.log line per boot).
pub(in crate::runtime::quickplay) fn birthday_filled_once() -> bool {
    BIRTHDAY_FILLED.load(Ordering::Acquire) && !BIRTHDAY_LOGGED.swap(true, Ordering::AcqRel)
}

// Ruling 1308 A: on an emulator, an empty birthday in a cache the SDK just loaded becomes
// 2000-01-01, before any title reader can split it. On the loading thread, in the loader's own
// sequence: one relaxed load, the SDK's pure getter, at most 11 bytes written. No lock, no
// allocation, no log; a console (or an unknown host) returns at the first load.
#[skyline::hook(offset = CACHE_LOADED, inline)]
unsafe fn ssc_birthday_after_load(ctx: &InlineCtx) {
    if !super::super::platform_facts::emulator() { return; }
    let result = ctx.registers[0].x() as u32;
    let record = ctx.registers[21].x() as usize;
    if result != 0 || record == 0 { return; }
    let Some(object) = record.checked_add(crate::account_birthday::OBJECT_AT) else { return };
    let mut length = 0usize;
    let pointer = unsafe { get_birthday(object as *const u8, &mut length) } as usize;
    let Some(at) = crate::account_birthday::offset(object, pointer) else { return };
    let bytes = unsafe { std::slice::from_raw_parts_mut(object as *mut u8, crate::account_birthday::OBJECT) };
    if crate::account_birthday::fill(bytes, Some(at), result, true) {
        BIRTHDAY_FILLED.store(true, Ordering::Release);
    }
}

#[skyline::hook(offset = NEX_SCHEDULE, inline)]
unsafe fn schedule_worker(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    let Some(retail) = RETAIL.get() else { return };
    let scope = account_scope();
    if matches!(scope, Scope::Stock) {
        return;
    }
    let worker = ctx.registers[19].x() as usize;
    let expected = ctx.registers[8].x() as usize == retail.original_worker();
    // Every internal visit, a live Pando visit included, goes to the fixture worker; for
    // Pando, nex_worker copies the envelope published for that visit's generation.
    let callback: unsafe extern "C" fn(*mut u8) = match scope {
        Scope::Internal(visit)
            if expected && WORKERS.iter().any(|slot| slot.bind(worker, visit)) =>
        {
            fixture_worker
        }
        _ => reject_worker,
    };
    ctx.registers[8].set_x(callback as *const () as u64);
}

unsafe extern "C" fn fixture_worker(worker: *mut u8) {
    let Some(retail) = RETAIL.get() else { return };
    let scope = WORKERS.iter().find_map(|slot| slot.take(worker as usize, account_scope)).unwrap_or(Scope::Closed);
    unsafe { retail.nex_worker(&PROVIDER, scope, worker) };
}

unsafe extern "C" fn reject_worker(worker: *mut u8) {
    if let Some(retail) = RETAIL.get() {
        unsafe { retail.nex_worker(&PROVIDER, Scope::Closed, worker) };
    }
}

// The login arguments remain live until the native synchronous copy returns.
struct LoginInputs {
    job: usize,
    owner: Owner,
    id: u64,
    cache: [u8; CACHE_CAPACITY],
    companion: Option<std::sync::Arc<Seat>>,
    /// PROVIDER is static. Only this synchronous call holds the slot pinned.
    envelope: Option<crate::https::pando::live::Login<'static>>,
}

impl Drop for LoginInputs {
    fn drop(&mut self) {
        crate::https::wipe(&mut self.cache);
        unsafe { std::ptr::write_volatile(&mut self.id, 0) };
    }
}

static LOGINS: LoginOrigins = LoginOrigins::new();
static EMPTY_LOGIN_ID: u64 = 0;
static EMPTY_LOGIN_CACHE: [u8; 1] = [0];

// The original successor consumes these values synchronously on its scheduler
// thread. Each call borrows one already-reserved provenance slot until return.
static LOGIN_INPUTS: [Scratch<LoginInputs>; CAPACITY] = [const { Scratch::new() }; CAPACITY];

fn current_thread() -> usize {
    (unsafe { skyline::nn::os::GetCurrentThread() }) as usize
}

pub(in crate::runtime::quickplay) fn warm() -> bool {
    LOGINS.warm() && UTILITY_JOB.lock().is_ok()
}

#[skyline::hook(offset = LOGIN_JOB_STORE, inline)]
unsafe fn login_job_store(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    let Some(retail) = RETAIL.get() else { return };
    if retail.is_login_vtable(ctx.registers[8].x() as usize) {
        LOGINS.publish(ctx.registers[24].x() as usize + 0x10, account_scope());
    }
}

#[skyline::hook(offset = LOGIN_JOB_DROP, inline)]
unsafe fn login_job_drop(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    LOGINS.forget(ctx.registers[0].x() as usize);
}

#[skyline::hook(offset = LOGIN_JOB_DELETE, inline)]
unsafe fn login_job_delete(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    LOGINS.forget(ctx.registers[0].x() as usize);
}

#[skyline::hook(offset = LOGIN_ACCOUNT)]
unsafe fn login_account(job: *mut u8) -> u32 {
    // R1321 f: on Nintendo's own route the stock step's result is Nintendo's last status (an
    // atomic store; 2 and 3 are its failure and no-account ends, 0 only moves the job on).
    if !crate::runtime::quickplay::private_selected_this_boot() {
        let result = unsafe { original!()(job) };
        crate::runtime::quickplay::selection::stock_login(result);
        return result;
    }
    const LOGIN_FAILED: u32 = 2;
    let live = account_scope();
    let job_key = job as usize;
    let Some((slot, binding)) = LOGINS.find(job_key) else { return LOGIN_FAILED };
    if matches!((binding, live), (Scope::Stock, Scope::Stock)) {
        let result = unsafe { original!()(job) };
        crate::runtime::quickplay::selection::stock_login(result);
        return result;
    }
    let (Scope::Internal(visit), Scope::Internal(current)) = (binding, live) else {
        return LOGIN_FAILED;
    };
    let Some(retail) = RETAIL.get() else {
        return LOGIN_FAILED;
    };
    if visit != current {
        return LOGIN_FAILED;
    }

    let mut inputs = LoginInputs {
        job: job_key,
        owner: current,
        id: 0,
        cache: [0; CACHE_CAPACITY],
        companion: PROVIDER.companion_seat(live),
        envelope: None,
    };
    let mut length = 0;
    inputs.id = if let (Some(seat), Owner::Service(bound)) = (&inputs.companion, current) {
        let Some((id, _)) = seat.native_login(bound) else {
            return LOGIN_FAILED;
        };
        id
    } else if matches!(current, Owner::Service(bound) if bound.service == crate::relay::quickplay::service::ServiceId::Pando) {
        let now = super::now_seconds();
        inputs.envelope = PROVIDER.pando_login(live, now);
        let Some((id, _)) = inputs.envelope.as_ref().and_then(|login| login.credentials(now)) else {
            return LOGIN_FAILED;
        };
        id
    } else {
        let Route::Fixture(id) = PROVIDER.load_outputs(live, &mut inputs.cache, &mut length) else {
            return LOGIN_FAILED;
        };
        id
    };
    let Some(scratch) = LOGIN_INPUTS.get(slot) else { return LOGIN_FAILED };
    let Some(_hold) = scratch.hold(current_thread(), &inputs) else { return LOGIN_FAILED };
    unsafe { (retail.login_nex())(job) }
}

#[skyline::hook(offset = LOGIN_ARGUMENTS, inline)]
unsafe fn login_arguments(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    let live = account_scope();
    let job = ctx.registers[19].x() as usize;
    match (LOGINS.find(job), live) {
        (Some((_, Scope::Stock)), Scope::Stock) => return,
        (Some((slot, Scope::Internal(visit))), Scope::Internal(current)) if visit == current => {
            let inputs = LOGIN_INPUTS.get(slot)
                .and_then(|scratch| scratch.pointer(current_thread()))
                .map(|inputs| unsafe { &*inputs })
                .filter(|inputs| inputs.job == job && inputs.owner == current);
            if let Some(inputs) = inputs {
                let token = match (&inputs.companion, current) {
                    (Some(seat), Owner::Service(bound)) => seat.native_login(bound)
                        .map(|(_, token)| token.as_ptr().cast::<u8>()),
                    (None, Owner::Service(bound)) if bound.service == crate::relay::quickplay::service::ServiceId::Pando =>
                        inputs.envelope.as_ref().and_then(|login| login.credentials(super::now_seconds()))
                            .filter(|(id, _)| *id == inputs.id).map(|(_, bytes)| bytes.as_ptr()),
                    (None, _) => Some(inputs.cache.as_ptr()),
                    _ => None,
                };
                if let Some(token) = token {
                    ctx.registers[4].set_x((&raw const inputs.id) as u64);
                    ctx.registers[5].set_x(token as u64);
                    return;
                }
            }
        }
        _ => {}
    }
    // Retail reads x4 first, then rejects a null x1 before dispatching.
    ctx.registers[4].set_x((&raw const EMPTY_LOGIN_ID) as u64);
    ctx.registers[5].set_x(EMPTY_LOGIN_CACHE.as_ptr() as u64);
    ctx.registers[1].set_x(0);
}

const UTILITY_FAILED: u32 = 2;

struct UtilityJob {
    task: usize,
    serial: u32,
    visit: Owner,
}

static UTILITY_JOB: Mutex<Option<UtilityJob>> = Mutex::new(None);
static UTILITY_BOUND: AtomicBool = AtomicBool::new(false);

// The variant-0 queue node embeds TaskUtility at +0x10. Bind the worker just
// before the native mutex-protected runnable store on this connection path.
#[skyline::hook(offset = UTILITY_COUNTRY_READY, inline)]
unsafe fn utility_country_ready(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    let Scope::Internal(visit) = account_scope() else {
        return;
    };
    let node = ctx.registers[21].x() as *const u8;
    let task = unsafe { node.add(0x10) };
    let serial = unsafe { task.add(0x18).cast::<u32>().read() };
    if let Ok(mut binding) = UTILITY_JOB.try_lock() {
        *binding = Some(UtilityJob {
            task: task as usize,
            serial,
            visit,
        });
        UTILITY_BOUND.store(true, Ordering::Release);
    }
}

fn take_utility_visit(task: usize, serial: u32) -> Result<Option<Owner>, ()> {
    let mut binding = UTILITY_JOB.try_lock().map_err(|_| ())?;
    if binding
        .as_ref()
        .is_some_and(|job| job.task == task && job.serial == serial)
    {
        let visit = binding.take().map(|job| job.visit);
        UTILITY_BOUND.store(false, Ordering::Release);
        Ok(visit)
    } else {
        Ok(None)
    }
}

#[skyline::hook(offset = UTILITY_COUNTRY_WORK)]
unsafe fn utility_country(task: *mut u8, utility: *const u8) -> u32 {
    let original = original!();
    dispatch(crate::runtime::quickplay::private_selected_this_boot(),
        || unsafe { original(task, utility) },
        || unsafe { private_utility_country(task, utility, original) },
    )
}

unsafe fn private_utility_country(
    task: *mut u8, utility: *const u8, original: unsafe extern "C" fn(*mut u8, *const u8) -> u32,
) -> u32 {
    let scope = account_scope();
    if matches!(scope, Scope::Stock) && !UTILITY_BOUND.load(Ordering::Acquire) {
        return unsafe { original(task, utility) };
    }
    let serial = unsafe { task.add(0x18).cast::<u32>().read() };
    let visit = match utility_route(take_utility_visit(task as usize, serial), scope) {
        Route::Stock => return unsafe { original(task, utility) },
        Route::Fixture(visit) => visit,
        Route::Closed => return UTILITY_FAILED,
    };
    let Some(retail) = RETAIL.get() else {
        return UTILITY_FAILED;
    };
    let Route::Fixture(country) = PROVIDER.utility_country(visit) else {
        return UTILITY_FAILED;
    };
    if !matches!(account_scope(), Scope::Internal(current) if current == visit) {
        return UTILITY_FAILED;
    }

    // The retail continuation copies the local country before submitting
    // Utility method 9 and handles the request result in its own worker.
    unsafe {
        utility_with_country(
            task,
            utility,
            country.as_ptr(),
            retail.utility_country_request(),
        )
    }
}

#[unsafe(naked)]
unsafe extern "C" fn utility_with_country(
    _task: *mut u8,
    _utility: *const u8,
    _country: *const u8,
    _request: usize,
) -> u32 {
    // Reproduce the frame of the qualified variant-0 worker. The request
    // continuation expects the job in x19, the holder in x20 and country in x0.
    core::arch::naked_asm!(
        "sub sp, sp, #0xf0",
        "str x27, [sp, #0x90]",
        "stp x26, x25, [sp, #0xa0]",
        "stp x24, x23, [sp, #0xb0]",
        "stp x22, x21, [sp, #0xc0]",
        "stp x20, x19, [sp, #0xd0]",
        "stp x29, x30, [sp, #0xe0]",
        "add x29, sp, #0xe0",
        "mov x19, x0",
        "mov x20, x1",
        "mov x0, x2",
        "br x3",
    );
}

pub(in crate::runtime::quickplay) fn install() -> bool {
    *BOUNDARY.get_or_init(|| {
        let mut version = skyline::nn::oe::DisplayVersion { name: [0; 16] };
        unsafe { skyline::nn::oe::GetDisplayVersion(&mut version) };
        let observed = version.name.split(|&ch| ch == 0).next().unwrap_or_default();
        let Ok(version) = std::str::from_utf8(observed) else {
            return false;
        };
        if version != crate::model::SUPPORTED_VERSION {
            return false;
        }

        let base = unsafe { getRegionAddress(Region::Text) } as usize;
        let rodata = unsafe { getRegionAddress(Region::Rodata) } as usize;
        let Some(bss) = crate::runtime::main_image::image_end() else {
            return false;
        };
        let Some(text_len) = rodata.checked_sub(base) else {
            return false;
        };
        let Some(slot) = base.checked_add(NEX_WORKER_SLOT) else {
            return false;
        };
        if base == 0 || slot < rodata || slot > bss.saturating_sub(std::mem::size_of::<usize>()) {
            return false;
        }

        let text = unsafe { std::slice::from_raw_parts(base as *const u8, text_len) };
        let callback = unsafe { (slot as *const usize).read_volatile() };
        let Some(retail) = RetailAccount::qualify(version, text, callback) else {
            return false;
        };
        if RETAIL.set(retail).is_err() {
            return false;
        }
        skyline::install_hooks!(
            preflight_slot,
            save_profile_check,
            arena_descriptor_account_id,
            request_without_pending_context,
            request_without_account,
            load_without_pending_context,
            ensure_without_account,
            info_without_account,
            ssc_birthday_after_load,
            schedule_worker,
            login_job_store,
            login_job_drop,
            login_job_delete,
            login_account,
            login_arguments,
            utility_country_ready,
            utility_country
        );
        true
    })
}

pub(in crate::runtime::quickplay) fn publish(
    owner: impl Into<Owner>,
    country: Option<[u8; 4]>,
    fill: impl FnOnce(&mut [u8], &mut usize, &mut [u8; 8]) -> io::Result<()>,
) -> io::Result<()> {
    let owner = owner.into();
    let current = || match owner {
        Owner::Service(bound) => super::super::preparing_service(u64::from(bound.generation.get())) == Some(bound),
        Owner::Arena(_) => true, // Arena admission is checked by its existing provider.
    };
    PROVIDER.publish(owner, country, |cache, length, id| {
        if !current() { return Err(io::ErrorKind::Interrupted.into()); }
        fill(cache, length, id)?;
        if !current() { return Err(io::ErrorKind::Interrupted.into()); }
        Ok(())
    })
}

/// Renew the live envelope with the time left on this proof. Plugin threads only.
pub(in crate::runtime::quickplay) fn publish_pando(
    bound: crate::relay::quickplay::service::BoundService, fresh: &crate::https::pando::live::Fresh,
) -> io::Result<(u64, u64)> {
    let (renew_at, expires_at) = fresh.deadlines_at(super::now_seconds())?;
    PROVIDER.publish_pando(bound, fresh.account, fresh.country, fresh.envelope.bytes(), expires_at,
        || super::super::preparing_service(u64::from(bound.generation.get())) == Some(bound))?;
    Ok((renew_at, expires_at))
}

/// Editor pass only, after the service signed out or barred this visit.
pub(in crate::runtime::quickplay) fn revoke_pando_login(bound: crate::relay::quickplay::service::BoundService) {
    PROVIDER.revoke_pando_login(bound);
}

/// The attempt can outlive an expired or withdrawn login. Check the current
/// publication without reading credentials or taking the fixture mutex.
pub(in crate::runtime::quickplay) fn pando_login_live(
    bound: crate::relay::quickplay::service::BoundService,
) -> bool {
    PROVIDER.pando_login(Scope::Internal(Owner::Service(bound)), super::now_seconds()).is_some()
}

/// The live Pando visit's Secure station, once its auth stream handed it over. Lock-free.
pub(in crate::runtime::quickplay) fn pando_secure(
    bound: crate::relay::quickplay::service::BoundService,
) -> Option<crate::relay::quickplay::pando::routes::Secure> {
    PROVIDER.routes.secure(bound.key())
}

/// `secure_station` hook: record this visit's next Secure station. Lock-free, no allocation.
pub(in crate::runtime::quickplay) fn pando_record_secure(
    bound: crate::relay::quickplay::service::BoundService, ip: std::net::Ipv4Addr, port: u16,
) -> Result<u32, crate::relay::quickplay::pando::routes::HandoffMiss> {
    PROVIDER.routes.record_handoff_checked(bound.key(), ip, port)
}

/// `secure_station` hook, P2 C18: a local Secure literal; the table maps its streams to this
/// visit's own auth route address. Lock-free, no allocation.
pub(in crate::runtime::quickplay) fn pando_record_mapped_secure(
    bound: crate::relay::quickplay::service::BoundService, guest: std::net::Ipv4Addr, port: u16,
) -> Result<u32, crate::relay::quickplay::pando::routes::HandoffMiss> {
    PROVIDER.routes.record_mapped_handoff_checked(bound.key(), guest, port)
}

/// A late loss of login can undo only this callback's own publication.
pub(in crate::runtime::quickplay) fn pando_revoke_handoff(
    bound: crate::relay::quickplay::service::BoundService, generation: u32,
) {
    PROVIDER.routes.revoke_handoff(bound.key(), generation);
}

/// The native TCP connect's class (P2 C18): the Secure station's literal and port. Lock-free.
pub(in crate::runtime::quickplay) fn pando_secure_target(
    bound: crate::relay::quickplay::service::BoundService, target: std::net::SocketAddrV4,
) -> bool {
    PROVIDER.routes.secure_target(bound.key(), target)
}

/// `station_ip` hook: a converted literal routes only through this visit's table. Lock-free.
pub(in crate::runtime::quickplay) fn pando_convert(
    bound: crate::relay::quickplay::service::BoundService, literal: std::net::Ipv4Addr,
) -> crate::relay::quickplay::eden_nso::Conversion {
    PROVIDER.routes.convert(bound.key(), literal)
}

/// Map a Nintendo station name to the owning visit's pinned host without a DNS lookup.
pub(in crate::runtime::quickplay) fn pando_station_name(
    bound: crate::relay::quickplay::service::BoundService, host: &[u8],
) -> Option<std::net::Ipv4Addr> {
    PROVIDER.routes.station_name(bound.key(), host)
}

/// Fixed UDP send/recv (P2 C21): the game's own datagram, unchanged, or the class that keeps a
/// service's data at its own service. Lock-free.
pub(in crate::runtime::quickplay) fn pando_datagram(
    bound: crate::relay::quickplay::service::BoundService, address: std::net::SocketAddrV4,
) -> Result<std::net::SocketAddrV4, crate::relay::quickplay::pando::routes::DatagramMiss> {
    PROVIDER.routes.datagram_check(bound.key(), address)
}

/// Fixed UDP send (Ruling 946 B): as `pando_datagram`, and a datagram to the visit's made-up
/// secondary NAT address goes to its primary NAT server on the same port. Lock-free.
pub(in crate::runtime::quickplay) fn pando_outbound(
    bound: crate::relay::quickplay::service::BoundService, address: std::net::SocketAddrV4,
) -> Result<std::net::SocketAddrV4, crate::relay::quickplay::pando::routes::DatagramMiss> {
    PROVIDER.routes.outbound_check(bound.key(), address)
}

/// P2 C22: Pia's NAT-check reply from a NAT address of this visit names the external address
/// and the external port of `local`. Lock-free.
pub(in crate::runtime::quickplay) fn pando_observe_nat(
    bound: crate::relay::quickplay::service::BoundService, from: std::net::Ipv4Addr, local: u16,
    external: std::net::SocketAddrV4,
) -> bool {
    PROVIDER.routes.observe_nat(bound.key(), from, local, external)
}

/// P2 C22: the observed external address of this visit, for the outgoing station rewrite.
pub(in crate::runtime::quickplay) fn pando_external(
    bound: crate::relay::quickplay::service::BoundService,
) -> Option<std::net::Ipv4Addr> {
    PROVIDER.routes.external(bound.key())
}

/// P2 C22: the observed external port of a local port of this visit.
pub(in crate::runtime::quickplay) fn pando_external_port(
    bound: crate::relay::quickplay::service::BoundService, local: u16,
) -> Option<u16> {
    PROVIDER.routes.external_port(bound.key(), local)
}

/// The address this visit pinned for Pando's account origin at its selection. Lock-free.
pub(in crate::runtime::quickplay) fn pando_auth(
    bound: crate::relay::quickplay::service::BoundService,
) -> Option<std::net::Ipv4Addr> {
    PROVIDER.routes.auth(bound.key())
}

/// Pia's NAT name lookup: NAT address `index` (0 primary, 1 secondary); unknown is None. Lock-free.
pub(in crate::runtime::quickplay) fn pando_nat(
    bound: crate::relay::quickplay::service::BoundService, index: usize,
) -> Option<std::net::Ipv4Addr> {
    PROVIDER.routes.nat(bound.key(), index)
}

/// curl numeric parser on the visit's own WebSocket: the auth name or the current Secure
/// literal on its recorded port, with its station. Lock-free.
pub(in crate::runtime::quickplay) fn pando_stream(
    bound: crate::relay::quickplay::service::BoundService, host: &str, port: u16,
) -> Option<crate::relay::quickplay::pando::routes::Stream> {
    PROVIDER.routes.stream(bound.key(), host, port)
}

/// The visit's WebSocket URL: the auth route or the current Secure station, else the class of
/// the miss for the `pando stream` line. Lock-free.
pub(in crate::runtime::quickplay) fn pando_stream_check(
    bound: crate::relay::quickplay::service::BoundService, url: &str,
) -> Result<crate::relay::quickplay::pando::routes::Stream, crate::relay::quickplay::pando::visit::StreamNote> {
    PROVIDER.routes.stream_check(bound.key(), url)
}

/// TLS setup on the running WebSocket: clear verification only for the selected Pando
/// visit's own work while its pinned station is current. Lock-free.
pub(in crate::runtime::quickplay) fn pando_clears_verification(
    selected: Option<u64>, worker: Option<u64>, pinned: Option<u32>,
) -> bool {
    PROVIDER.routes.clears_verification(selected, worker, pinned)
}

/// A Pando visit's entry publication: datagram scratch, routes, then envelope. A failure
/// unwinds all three and is not retried. Returns when to renew and when the envelope
/// expires (`now_seconds`). Editor thread only.
pub(in crate::runtime::quickplay) fn publish_pando_visit(
    bound: crate::relay::quickplay::service::BoundService, fresh: &crate::https::pando::live::Fresh,
    routes: crate::relay::quickplay::pando::RouteSet,
) -> io::Result<(u64, u64)> {
    let (renew_at, expires_at) = fresh.deadlines_at(super::now_seconds())?;
    super::super::retail_udp::prepare_fixed(bound)?;
    let result = PROVIDER.publish_pando_visit(bound, routes, fresh, expires_at,
        &super::super::PANDO_ATTEMPT,
        || super::super::preparing_service(u64::from(bound.generation.get())) == Some(bound));
    if result.is_err() { super::super::retail_udp::retire_fixed(bound); }
    result.map(|()| (renew_at, expires_at))
}

pub(in crate::runtime::quickplay) fn publish_companion(verified: Admitted, seat: Seat) -> io::Result<()> {
    let bound = verified.owner();
    super::super::retail_udp::prepare_fixed(bound)?;
    let result = PROVIDER.publish_companion(verified, seat, || super::super::preparing_service(u64::from(bound.generation.get())));
    if result.is_err() { super::super::retail_udp::retire_fixed(bound); }
    result
}

pub(in crate::runtime::quickplay) fn convert_station(
    bound: crate::relay::quickplay::service::BoundService,
    text: Option<&str>,
    native: Option<std::net::Ipv4Addr>,
) -> crate::relay::quickplay::eden_nso::Conversion {
    PROVIDER.convert_station(bound, text, native)
}

pub(in crate::runtime::quickplay) fn with_companion<T>(
    bound: crate::relay::quickplay::service::BoundService,
    read: impl FnOnce(&Admitted) -> Option<T>,
) -> Option<T> {
    PROVIDER.with_companion(bound, read)
}

pub(in crate::runtime::quickplay) fn withdraw(owner: impl Into<Owner>) {
    let owner = owner.into();
    PROVIDER.withdraw(owner);
    if let Owner::Service(bound) = owner {
        use crate::relay::quickplay::service::ServiceId;
        if matches!(bound.service, ServiceId::EdenNso | ServiceId::Pando) {
            super::super::retail_udp::retire_fixed(bound);
        }
    }
}

#[cfg(test)]
mod utility_tests {
    use super::*;

    #[test]
    fn utility_uses_its_bound_visit_before_stock_dispatch() {
        let visit = |generation| Owner::Service(BoundService {
            service: crate::relay::quickplay::service::ServiceId::Internal,
            generation: std::num::NonZeroU32::new(generation).unwrap(),
        });
        let first = visit(7);
        assert_eq!(
            utility_route(Ok(Some(first)), Scope::Internal(first)),
            Route::Fixture(first)
        );
        for scope in [Scope::Stock, Scope::Closed, Scope::Internal(visit(8))] {
            assert_eq!(utility_route(Ok(Some(first)), scope), Route::Closed);
        }
        assert_eq!(utility_route(Err(()), Scope::Stock), Route::Closed);
        assert_eq!(utility_route(Ok(None), Scope::Stock), Route::Stock);
    }

    #[test]
    fn utility_serial_prevents_reused_task_from_consuming_private_binding() {
        let visit = Owner::Service(BoundService {
            service: crate::relay::quickplay::service::ServiceId::Internal,
            generation: std::num::NonZeroU32::new(7).unwrap(),
        });
        *UTILITY_JOB.lock().unwrap() = Some(UtilityJob {
            task: 0x1000,
            serial: 9,
            visit,
        });
        UTILITY_BOUND.store(true, Ordering::Release);
        assert_eq!(take_utility_visit(0x1000, 10), Ok(None));
        assert!(UTILITY_BOUND.load(Ordering::Acquire));
        assert_eq!(
            utility_route(take_utility_visit(0x1000, 9), Scope::Stock),
            Route::Closed,
        );
        assert!(!UTILITY_BOUND.load(Ordering::Acquire));
    }
}
