//! The retail scheduler keeps ownership of both native task objects.
use super::{
    CACHE_CAPACITY, Provider, Route, Scope,
    stock::{
        APP_PREFLIGHT_STORE, ENSURE_WITH_ACCOUNT, INFO_WITH_ACCOUNT, LOAD_WITH_PENDING_CONTEXT,
        LOGIN_ACCOUNT, LOGIN_ARGUMENTS, LOGIN_JOB_DELETE, LOGIN_JOB_DROP, LOGIN_JOB_STORE,
        NEX_SCHEDULE, NEX_WORKER_SLOT, REQUEST_WITH_ACCOUNT, REQUEST_WITH_PENDING_CONTEXT,
        RetailAccount, SAVE_PROFILE_CHECK,
    },
};
use crate::{https::Visit, relay::quickplay::NativeRelay};
use skyline::hooks::{InlineCtx, Region, getRegionAddress};
use std::{
    io,
    num::NonZeroU64,
    sync::{
        Mutex, MutexGuard, OnceLock,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
};

static RETAIL: OnceLock<RetailAccount> = OnceLock::new();
static BOUNDARY: OnceLock<bool> = OnceLock::new();
static PROVIDER: Provider = Provider::new();
static WORKERS: [Worker; 8] = [const { Worker::new() }; 8];

const FREE: usize = 0;
const RESERVED: usize = 1;

struct Worker {
    owner: AtomicUsize,
    scene: AtomicU64,
    admission: AtomicU64,
}

impl Worker {
    const fn new() -> Self {
        Self {
            owner: AtomicUsize::new(FREE),
            scene: AtomicU64::new(0),
            admission: AtomicU64::new(0),
        }
    }

    fn bind(&self, worker: usize, visit: Visit) -> bool {
        if worker <= RESERVED
            || self
                .owner
                .compare_exchange(FREE, RESERVED, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
        {
            return false;
        }
        self.scene.store(visit.scene.get(), Ordering::Relaxed);
        self.admission
            .store(visit.admission.get(), Ordering::Relaxed);
        self.owner.store(worker, Ordering::Release);
        true
    }

    fn take(&self, worker: usize) -> Option<Visit> {
        if worker <= RESERVED
            || self
                .owner
                .compare_exchange(worker, RESERVED, Ordering::Acquire, Ordering::Relaxed)
                .is_err()
        {
            return None;
        }
        let scene = self.scene.load(Ordering::Relaxed);
        let admission = self.admission.load(Ordering::Relaxed);
        self.owner.store(FREE, Ordering::Release);
        Some(Visit {
            scene: NonZeroU64::new(scene)?,
            admission: NonZeroU64::new(admission)?,
        })
    }
}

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
    let scope = super::super::native_scope();
    if matches!(scope, Scope::Stock) {
        unsafe { (retail.original_preflight())(task) };
    } else {
        unsafe { retail.preflight(&PROVIDER, scope, task) };
    }
}

// A missing network account already branches around the SDK probe and its
// account-cache update. Use that continuation for this savedata caller.
#[skyline::hook(offset = SAVE_PROFILE_CHECK, inline)]
unsafe fn save_profile_check(ctx: &mut InlineCtx) {
    if private_account_route() {
        let end = ctx.registers[9].x();
        ctx.registers[8].set_x(end);
    }
}

fn private_account_route() -> bool {
    !matches!(super::super::native_scope(), Scope::Stock)
}

// The separate connection task can run the stock account helpers outside app
// preflight. Use their native no-context and no-account continuations.
#[skyline::hook(offset = REQUEST_WITH_PENDING_CONTEXT, inline)]
unsafe fn request_without_pending_context(ctx: &mut InlineCtx) {
    if private_account_route() {
        ctx.registers[8].set_x(0);
    }
}

#[skyline::hook(offset = REQUEST_WITH_ACCOUNT, inline)]
unsafe fn request_without_account(ctx: &mut InlineCtx) {
    if private_account_route() {
        let end = ctx.registers[8].x();
        ctx.registers[23].set_x(end);
    }
}

#[skyline::hook(offset = LOAD_WITH_PENDING_CONTEXT, inline)]
unsafe fn load_without_pending_context(ctx: &mut InlineCtx) {
    if private_account_route() {
        ctx.registers[8].set_x(0);
    }
}

#[skyline::hook(offset = ENSURE_WITH_ACCOUNT, inline)]
unsafe fn ensure_without_account(ctx: &mut InlineCtx) {
    if private_account_route() {
        let end = ctx.registers[10].x();
        ctx.registers[21].set_x(end);
    }
}

#[skyline::hook(offset = INFO_WITH_ACCOUNT, inline)]
unsafe fn info_without_account(ctx: &mut InlineCtx) {
    if private_account_route() {
        let end = ctx.registers[10].x();
        ctx.registers[8].set_x(end);
    }
}

#[skyline::hook(offset = NEX_SCHEDULE, inline)]
unsafe fn schedule_worker(ctx: &mut InlineCtx) {
    let Some(retail) = RETAIL.get() else { return };
    let scope = super::super::native_scope();
    if matches!(scope, Scope::Stock) {
        return;
    }
    let worker = ctx.registers[19].x() as usize;
    let expected = ctx.registers[8].x() as usize == retail.original_worker();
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
    let captured = WORKERS.iter().find_map(|slot| slot.take(worker as usize));
    let scope = match (captured, super::super::native_scope()) {
        (Some(visit), Scope::Internal(current)) if visit == current => Scope::Internal(visit),
        _ => Scope::Closed,
    };
    unsafe { retail.nex_worker(&PROVIDER, scope, worker) };
}

unsafe extern "C" fn reject_worker(worker: *mut u8) {
    if let Some(retail) = RETAIL.get() {
        unsafe { retail.nex_worker(&PROVIDER, Scope::Closed, worker) };
    }
}

// Retail owns the Login object and can destroy it without ever running its
// account continuation. Keep the visit until either retail destructor runs.
#[derive(Clone, Copy)]
struct LoginBinding {
    job: usize,
    scope: Scope,
    inputs: usize,
}

struct LoginInputs {
    id: u64,
    cache: [u8; CACHE_CAPACITY],
}

impl Drop for LoginInputs {
    fn drop(&mut self) {
        crate::https::wipe(&mut self.cache);
        unsafe { std::ptr::write_volatile(&mut self.id, 0) };
    }
}

static LOGINS: Mutex<Vec<LoginBinding>> = Mutex::new(Vec::new());
static EMPTY_LOGIN_ID: u64 = 0;
static EMPTY_LOGIN_CACHE: [u8; 1] = [0];

fn logins() -> MutexGuard<'static, Vec<LoginBinding>> {
    LOGINS
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

#[skyline::hook(offset = LOGIN_JOB_STORE, inline)]
unsafe fn login_job_store(ctx: &mut InlineCtx) {
    let Some(retail) = RETAIL.get() else { return };
    let scope = super::super::native_scope();
    if matches!(scope, Scope::Stock) || !retail.is_login_vtable(ctx.registers[8].x() as usize) {
        return;
    }
    let job = ctx.registers[24].x() as usize + 0x10;
    logins().push(LoginBinding {
        job,
        scope,
        inputs: 0,
    });
}

fn forget_login(job: usize) {
    logins().retain(|entry| entry.job != job);
}

#[skyline::hook(offset = LOGIN_JOB_DROP, inline)]
unsafe fn login_job_drop(ctx: &mut InlineCtx) {
    forget_login(ctx.registers[0].x() as usize);
}

#[skyline::hook(offset = LOGIN_JOB_DELETE, inline)]
unsafe fn login_job_delete(ctx: &mut InlineCtx) {
    forget_login(ctx.registers[0].x() as usize);
}

fn login_binding(job: usize) -> Option<LoginBinding> {
    logins().iter().find(|entry| entry.job == job).copied()
}

#[skyline::hook(offset = LOGIN_ACCOUNT)]
unsafe fn login_account(job: *mut u8) -> u32 {
    const LOGIN_FAILED: u32 = 2;
    let live = super::super::native_scope();
    let job_key = job as usize;
    let Some(binding) = login_binding(job_key) else {
        return if matches!(live, Scope::Stock) {
            unsafe { original!()(job) }
        } else {
            LOGIN_FAILED
        };
    };
    let (Scope::Internal(visit), Scope::Internal(current)) = (binding.scope, live) else {
        return LOGIN_FAILED;
    };
    let Some(retail) = RETAIL.get() else {
        return LOGIN_FAILED;
    };
    if visit != current {
        return LOGIN_FAILED;
    }

    let mut inputs = LoginInputs {
        id: 0,
        cache: [0; CACHE_CAPACITY],
    };
    let mut length = 0;
    let Route::Fixture(id) = PROVIDER.load_outputs(live, &mut inputs.cache, &mut length) else {
        return LOGIN_FAILED;
    };
    inputs.id = id;
    {
        let mut jobs = logins();
        let Some(entry) = jobs.iter_mut().find(|entry| entry.job == job_key) else {
            return LOGIN_FAILED;
        };
        entry.inputs = (&raw const inputs) as usize;
    }
    // The retail successor synchronously copies these arguments into its NEX
    // job. It then installs its usual native asynchronous result continuation.
    let disposition = unsafe { (retail.login_nex())(job) };
    if let Some(entry) = logins().iter_mut().find(|entry| entry.job == job_key) {
        entry.inputs = 0;
    }
    disposition
}

#[skyline::hook(offset = LOGIN_ARGUMENTS, inline)]
unsafe fn login_arguments(ctx: &mut InlineCtx) {
    let live = super::super::native_scope();
    let binding = login_binding(ctx.registers[19].x() as usize);
    match (binding, live) {
        (None, Scope::Stock) => {}
        (Some(entry), Scope::Internal(current))
            if entry.inputs != 0
                && matches!(entry.scope, Scope::Internal(visit) if visit == current) =>
        {
            // This BL is inside the synchronous successor invoked above for
            // this job. The caller's scratch stays live through its return.
            let inputs = entry.inputs as *const LoginInputs;
            ctx.registers[4].set_x(unsafe { (&raw const (*inputs).id) as u64 });
            ctx.registers[5].set_x(unsafe { (&raw const (*inputs).cache) as u64 });
        }
        _ => {
            // The callee reads x4 first, then rejects a null x1 before
            // allocating or dispatching a NEX job.
            ctx.registers[4].set_x((&raw const EMPTY_LOGIN_ID) as u64);
            ctx.registers[5].set_x(EMPTY_LOGIN_CACHE.as_ptr() as u64);
            ctx.registers[1].set_x(0);
        }
    }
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
        let bss = unsafe { getRegionAddress(Region::Bss) } as usize;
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
            request_without_pending_context,
            request_without_account,
            load_without_pending_context,
            ensure_without_account,
            info_without_account,
            schedule_worker,
            login_job_store,
            login_job_drop,
            login_job_delete,
            login_account,
            login_arguments
        );
        true
    })
}

pub(in crate::runtime::quickplay) fn publish<S>(
    relay: &mut NativeRelay<S>,
    visit: Visit,
    now_ms: u64,
) -> io::Result<()> {
    PROVIDER.publish(relay, visit, now_ms)
}

pub(in crate::runtime::quickplay) fn withdraw(visit: Visit) -> bool {
    // In-flight callbacks keep their original visit until the scheduler calls
    // them. Revocation changes native_scope before clearing the provider.
    PROVIDER.withdraw(visit)
}
