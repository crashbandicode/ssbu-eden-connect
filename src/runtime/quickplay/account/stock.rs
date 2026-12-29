//! Static guards and caller adapters for retail 13.0.5 system account work.
use super::{AccountScope as Scope, CACHE_CAPACITY, Owner, Provider, Route};
use std::{
    ffi::{c_char, c_void},
    mem,
};

const APP_PREFLIGHT: usize = 0x1681180;
pub(in crate::runtime::quickplay) const APP_PREFLIGHT_STORE: usize = 0x22b887c;
pub(in crate::runtime::quickplay) const NEX_SCHEDULE: usize = 0x249a20;
pub(super) const ARENA_DESCRIPTOR_ACCOUNT_ID: usize = 0x168c138;
pub(in crate::runtime::quickplay) const SAVE_PROFILE_CHECK: usize = 0x1976294;
pub(in crate::runtime::quickplay) const REQUEST_WITH_PENDING_CONTEXT: usize = 0x3755a38;
pub(in crate::runtime::quickplay) const REQUEST_WITH_ACCOUNT: usize = 0x3755ac0;
pub(in crate::runtime::quickplay) const LOAD_WITH_PENDING_CONTEXT: usize = 0x3755c6c;
pub(in crate::runtime::quickplay) const ENSURE_WITH_ACCOUNT: usize = 0x3755ebc;
pub(in crate::runtime::quickplay) const INFO_WITH_ACCOUNT: usize = 0x37560b8;
/// Right after LoadCachedNintendoAccountInfo returns (w0) into the record in x21 (Ruling 1308 A).
pub(in crate::runtime::quickplay) const CACHE_LOADED: usize = 0x3756154;
pub(super) const LOGIN_JOB_STORE: usize = 0x1681728;
pub(super) const LOGIN_JOB_DROP: usize = 0x370fa20;
pub(super) const LOGIN_JOB_DELETE: usize = 0x370fac0;
pub(super) const LOGIN_ACCOUNT: usize = 0x370ff20;
pub(super) const LOGIN_ARGUMENTS: usize = 0x37105d4;
pub(super) const UTILITY_COUNTRY_READY: usize = 0x170ba0c;
pub(super) const UTILITY_COUNTRY_WORK: usize = 0x17382a0;
const UTILITY_COUNTRY_REQUEST: usize = 0x1738408;
const LOGIN_JOB_VTABLE: usize = 0x523c238;
const LOGIN_NEX: usize = 0x3710260;
const NEX_WORKER: usize = 0x249cd0;
pub(in crate::runtime::quickplay) const NEX_WORKER_SLOT: usize = 0x52a7a68;
const NEX_STRING_ASSIGN: usize = 0x1b3cb0;
const NEX_RESULT_INIT: usize = 0x1b4200;
const NEX_COMPLETE: usize = 0x249e20;
const NEX_RELEASE: usize = 0x1cd870;
const NEX_LOOKUP: usize = 0x1cd7d0;
const NEX_USE_THREAD_CONTEXT: usize = 0x52af1d8;
const NEX_DEFAULT_CONTEXT: usize = 0x52af110;

const NEX_SUCCESS: u32 = 0x0001_0001;
const NEX_LOCAL_FAILURE: u32 = 0x8001_0004;

// FNV-1a over 64 bytes at each retail text site, as in the Main dashboard.
const WINDOWS: &[(usize, u32)] = &[
    (APP_PREFLIGHT, 0x3d1108b0),
    (ARENA_DESCRIPTOR_ACCOUNT_ID, 0x14d0df36),
    (0x16811c4, 0x1a1e3fb2),
    (0x16811d4, 0xb1dabea9),
    (0x16812bc, 0x05df0aab),
    (0x16812d4, 0xe77ec4ee),
    (0x16812e0, 0xba7b12e4),
    (0x16812ec, 0xac370c52),
    (SAVE_PROFILE_CHECK, 0x69dd081e),
    (0x19762a8, 0x55107d48),
    (0x22b8818, 0xe77ca334),
    (APP_PREFLIGHT_STORE, 0xf7c4fd4b),
    (REQUEST_WITH_PENDING_CONTEXT, 0xfad1570d),
    (REQUEST_WITH_ACCOUNT, 0xd8baa899),
    (LOAD_WITH_PENDING_CONTEXT, 0x3ed61c87),
    (ENSURE_WITH_ACCOUNT, 0xd549a962),
    (INFO_WITH_ACCOUNT, 0x6536962b),
    (0x3755f54, 0x425d6afa),
    (0x3755f74, 0x23eb1198),
    (0x3756150, 0x518542be),
    // Ruling 1308 A: the load's object is the record's +0xc54 (x21), and the title's birthday
    // reader takes GetBirthday from that same object after the same loader.
    (0x3756140, 0xc2a8b15b),
    (0x172a3fc, 0xbc06fb4d),
    (0x3755b50, 0x535200e6),
    (0x3755d18, 0x48b7ddd1),
    (0x3755ddc, 0x847161b2),
    (0x2490a8, 0x77dd68f7),
    (0x249a30, 0x2a0a446e),
    (LOGIN_JOB_STORE, 0x32f970ee),
    (LOGIN_JOB_DROP, 0xc3347c70),
    (LOGIN_JOB_DELETE, 0xc3347c70),
    (LOGIN_ACCOUNT, 0x61957c5b),
    (LOGIN_NEX, 0x76d9a98a),
    (LOGIN_ARGUMENTS, 0xc9d1b822),
    (0x170b854, 0xe6684645),
    (UTILITY_COUNTRY_READY, 0x2599196a),
    (0x17380d0, 0xa6a2dd80),
    (UTILITY_COUNTRY_WORK, 0xaec493c1),
    (UTILITY_COUNTRY_REQUEST, 0xad7c5177),
    (0x173844c, 0xd0c151f3),
    (0x17384cc, 0x81781cb9),
    (0x1738540, 0xf878c7b6),
    (0x247fb0, 0xae6b95d3),
    (0x2479b4, 0x3fe3c0cc),
    (0x247e44, 0xca4ce59b),
    (NEX_WORKER, 0x9e101a37),
    (0x249d74, 0x3404710c),
    (0x249ff4, 0x8bb64065),
    (0x24a024, 0xfd9408b3),
    (0x24a044, 0x72f6df7a),
    (0x24a0bc, 0x34db42e7),
    (NEX_STRING_ASSIGN, 0x4cddeb48),
    (NEX_RESULT_INIT, 0xc23d1773),
    (NEX_COMPLETE, 0x54cb051f),
    (0x249190, 0x9729d5b6),
    (0x249d10, 0xc44f933b),
    (0x249d4c, 0xbf6044b2),
    (NEX_LOOKUP, 0x8ad8b57a),
    (0x2494a0, 0x51cfd70f),
    (0x249920, 0x5b881328),
    (0x3755f34, 0x57cef534),
    (0x24950c, 0xf8dfb197),
    (0x249554, 0x09521c78),
    (0x249c10, 0x2681b8c8),
    (0x249c28, 0x9a6ba4cd),
    (0x249c3c, 0x0b989a04),
    (0x249c50, 0x9c044c44),
    (NEX_SCHEDULE, 0xcdaa3d31),
    (0x249f24, 0xb6fe0799),
    (NEX_RELEASE, 0xf6a8f038),
];

pub(in crate::runtime::quickplay) struct RetailAccount {
    base: usize,
}

impl RetailAccount {
    /// Qualify all paths before the owner installs the two scoped workers.
    /// `text` starts at the retail main text base. `slot` is the relocated
    /// callback currently stored in the producer's worker slot.
    pub(in crate::runtime::quickplay) fn qualify(
        version: &str,
        text: &[u8],
        slot: usize,
    ) -> Option<Self> {
        let base = text.as_ptr() as usize;
        if version != "13.0.5" || base.checked_add(NEX_WORKER)? != slot {
            return None;
        }
        for &(offset, expected) in WINDOWS {
            let window = text.get(offset..offset + 64)?;
            let observed = window.iter().fold(2166136261u32, |hash, byte| {
                (hash ^ u32::from(*byte)).wrapping_mul(16777619)
            });
            if observed != expected {
                return None;
            }
        }
        Some(Self { base })
    }

    /// The caller receives this for an explicit ordinary Online route only.
    pub(in crate::runtime::quickplay) fn original_preflight(
        &self,
    ) -> unsafe extern "C" fn(*mut u8) {
        unsafe { mem::transmute(self.base + APP_PREFLIGHT) }
    }

    pub(in crate::runtime::quickplay) fn original_worker(&self) -> usize {
        self.base + NEX_WORKER
    }

    pub(super) fn is_login_vtable(&self, pointer: usize) -> bool {
        pointer == self.base + LOGIN_JOB_VTABLE
    }

    pub(super) fn login_nex(&self) -> unsafe extern "C" fn(*mut u8) -> u32 {
        unsafe { mem::transmute(self.base + LOGIN_NEX) }
    }

    pub(super) fn utility_country_request(&self) -> usize {
        self.base + UTILITY_COUNTRY_REQUEST
    }

    /// Replace the account task stored from x9 at APP_PREFLIGHT_STORE. The
    /// caller binds the task to its selected visit for the whole task lifetime.
    ///
    /// # Safety
    /// task is the live retail task pointer that the original callback receives.
    pub(in crate::runtime::quickplay) unsafe fn preflight(
        &self,
        provider: &Provider,
        scope: Scope,
        task: *mut u8,
    ) -> Route<()> {
        if matches!(scope, Scope::Stock) { return Route::Stock; }
        if task.is_null() { return Route::Closed; }
        let counter = unsafe { task.add(0x214).cast::<i32>() };
        let current = unsafe { counter.read() };
        let mut available = false;
        let route = match scope {
            Scope::Internal(Owner::Service(bound))
                if bound.service == crate::relay::quickplay::service::ServiceId::EdenNso => {
                    let first = unsafe { task.add(0x21c).cast::<u32>().read() } == 0;
                    match provider.companion_seat(scope).and_then(|seat| {
                        seat.poll_preflight(bound, task as usize, first)
                            .ok().map(|result| result.is_some())
                    }) {
                        // The native dispatcher advances its own tick after Ensure.
                        Some(false) => return Route::Fixture(()),
                        Some(true) => { available = true; Route::Fixture(()) }
                        None => Route::Closed,
                    }
                }
            _ => provider.availability(scope, &mut available),
        };
        match route {
            Route::Fixture(()) if available && (1..19).contains(&current) => unsafe {
                counter.write(current - 1);
            },
            Route::Closed if (0..19).contains(&current) => unsafe {
                task.add(0x1c8 + current as usize * 4)
                    .cast::<u32>()
                    .write(1);
            },
            _ => {}
        }
        route
    }

    /// Mirrors the default scheduler lookup before Nintendo's async request.
    /// The alternate per-thread selector can allocate and stays closed here.
    ///
    /// # Safety
    /// worker is the live retail callback object in its native scheduling phase.
    unsafe fn default_worker_live(&self, worker: *const u8) -> bool {
        if worker.is_null() {
            return false;
        }
        let flag = (self.base + NEX_USE_THREAD_CONTEXT) as *const u8;
        if unsafe { flag.read_volatile() } != 0 {
            return false;
        }
        let slot = (self.base + NEX_DEFAULT_CONTEXT + 0x28) as *const *const u8;
        let instance = unsafe { slot.read() };
        if instance.is_null() {
            return false;
        }
        let state = unsafe { instance.add(0x10).cast::<*const u8>().read() };
        if state.is_null() {
            return false;
        }
        let scheduler = unsafe { state.add(0x18).cast::<*const c_void>().read() };
        if scheduler.is_null() {
            return false;
        }
        let lookup: unsafe extern "C" fn(*const c_void, u32) -> *const c_void =
            unsafe { mem::transmute(self.base + NEX_LOOKUP) };
        let work_id = unsafe { worker.add(0xa0).cast::<u32>().read() };
        !unsafe { lookup(scheduler, work_id) }.is_null()
    }

    /// Complete a private worker through the original scheduler. The successful
    /// path fills the token and account ID before publishing SDK completion.
    ///
    /// # Safety
    /// worker is the live object passed to the callback by the retail scheduler.
    pub(in crate::runtime::quickplay) unsafe fn nex_worker(
        &self,
        provider: &Provider,
        scope: Scope,
        worker: *mut u8,
    ) {
        if worker.is_null() {
            return;
        }
        let sdk_result = unsafe { worker.add(0xf8).cast::<*mut u32>().read() };
        if sdk_result.is_null() {
            let release: unsafe extern "C" fn(*mut u8) =
                unsafe { mem::transmute(self.base + NEX_RELEASE) };
            unsafe { release(worker) };
            return;
        }

        let mut result = NEX_LOCAL_FAILURE;
        if matches!(scope, Scope::Internal(_)) && unsafe { self.default_worker_live(worker) } {
            let mut cache = [0; CACHE_CAPACITY];
            let mut length = 0;
            let string = unsafe { worker.add(0xe8).cast::<*mut c_void>().read() };
            let id = unsafe { worker.add(0xf0).cast::<*mut u64>().read() };
            if !string.is_null() && !id.is_null() {
                let shared = provider.companion_seat(scope);
                // Keep this pin through assign(). No allocation or free on this thread.
                let envelope;
                let inputs = match (&shared, scope) {
                    (Some(seat), Scope::Internal(Owner::Service(bound))) => seat
                        .native_login(bound)
                        .map(|(id, text)| (id, text.as_ptr())),
                    (None, Scope::Internal(Owner::Service(bound)))
                        if bound.service == crate::relay::quickplay::service::ServiceId::Pando =>
                    {
                        let now = super::now_seconds();
                        envelope = provider.pando_login(scope, now);
                        envelope.as_ref().and_then(|login| login.credentials(now))
                            .map(|(id, bytes)| (id, bytes.as_ptr().cast::<c_char>()))
                    }
                    _ => match provider.load_outputs(scope, &mut cache, &mut length) {
                        Route::Fixture(id) => Some((id, cache.as_ptr().cast::<c_char>())),
                        _ => None,
                    },
                };
                if let Some((account_id, token)) = inputs {
                    let assign: unsafe extern "C" fn(*mut c_void, *const c_char) =
                        unsafe { mem::transmute(self.base + NEX_STRING_ASSIGN) };
                    unsafe {
                        assign(string, token);
                        id.write(account_id);
                        worker.add(0xa8).cast::<u32>().write(0);
                    }
                    result = NEX_SUCCESS;
                }
            }
            crate::https::wipe(&mut cache);
        }

        let mut descriptor = [0u64; 3];
        let init: unsafe extern "C" fn(*mut [u64; 3], *const u32) =
            unsafe { mem::transmute(self.base + NEX_RESULT_INIT) };
        let complete: unsafe extern "C" fn(*mut u8, *const [u64; 3]) =
            unsafe { mem::transmute(self.base + NEX_COMPLETE) };
        unsafe {
            init(&mut descriptor, &result);
            complete(worker, &descriptor);
        }
    }
}
