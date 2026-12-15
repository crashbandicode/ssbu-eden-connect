//! Retail NEX selects its authentication station before issuing its first TCP connect.
//! The SDK retains its descriptor, polling, stream framing and ticket handling.
use super::{account::Scope, native_scope, tcp_boundary};
use crate::{https::Visit, imports, relay::quickplay::GAME_SERVICE};
use skyline::{
    hooks::{getRegionAddress, InlineCtx, Region},
    libc, nn,
    patching::Patch,
};
use std::{
    ffi::{c_void, CString},
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU32,
    sync::{Mutex, OnceLock},
};

const CONNECT: imports::Import = imports::Import {
    plt: 0x39c1270, slot: 0x529f818, symbol: c"_ZN2nn6socket7ConnectEiPK8sockaddrj",
};
const RESOLVER: imports::Import = imports::Import {
    plt: 0x39c1300, slot: 0x529f860, symbol: c"_ZN2nn6socket11GetAddrInfoEPKcS2_PK8addrinfoPPS3_",
};
const CURL_CONNECT: imports::Import = imports::Import {
    plt: 0x39c01d0, slot: 0x529efc8, symbol: c"nnsocketConnect",
};
const CURL_RESOLVER: imports::Import = imports::Import {
    plt: 0x39c0590, slot: 0x529f1a8, symbol: c"nnsocketGetHostByNameWithOptions",
};
const CURL_ERRNO: imports::Import = imports::Import {
    plt: 0x39c0120, slot: 0x529ef70, symbol: c"nnsocketGetLastErrno",
};
const BLOCKED_HOST: &std::ffi::CStr = c"127.0.0.1";
const WS_RUN: usize = 0x2246b0;

type Connect = unsafe extern "C" fn(i32, *const libc::sockaddr_in, u32) -> i32;
type Errno = unsafe extern "C" fn() -> i32;
type Resolve = unsafe extern "C" fn(*const i8, *const i8, *const c_void, *mut *mut c_void) -> i32;
type CurlResolve = unsafe extern "C" fn(*const i8, *mut c_void, *mut c_void) -> *mut c_void;
type WsRun = unsafe extern "C" fn(*mut u8);

struct Retail {
    connect: Connect,
    resolve: Resolve,
    curl_connect: Connect,
    curl_resolve: CurlResolve,
    curl_errno: Errno,
    base: usize,
    auth_host: CString,
    auth_station: CString,
}

static RETAIL: OnceLock<Retail> = OnceLock::new();

#[derive(Clone, Copy)]
struct Running {
    thread: usize,
    client: usize,
}

#[derive(Clone, Copy)]
struct WebSocket {
    object: usize,
    visit: Visit,
    running: Option<Running>,
}

static WEBSOCKETS: Mutex<[Option<WebSocket>; 4]> = Mutex::new([None; 4]);

unsafe extern "C" {
    #[link_name="_ZN2nn6socket4BindEiPK8sockaddrj"]
    fn bind_guest(fd: i32, address: *const libc::sockaddr_in, length: u32) -> i32;
    #[link_name="_ZN2nn6socket11GetSockNameEiP8sockaddrPj"]
    fn local_name(fd: i32, address: *mut libc::sockaddr_in, length: *mut u32) -> i32;
    #[link_name="_ZN2nn6socket12GetLastErrnoEv"]
    fn get_errno() -> i32;
    #[link_name="_ZN2nn6socket12SetLastErrnoEi"]
    fn set_errno(error: i32);
}

// The auth job copies this hostname into its resolver before starting the worker.
#[skyline::hook(offset=0x23d408, inline)]
unsafe fn auth_host(ctx: &mut InlineCtx) {
    if !matches!(native_scope(), Scope::Internal(_)) { return; }
    if let Some(retail) = RETAIL.get() {
        ctx.registers[1].set_x(retail.auth_host.as_ptr() as u64);
    }
}

#[skyline::hook(offset=0x23df3c, inline)]
unsafe fn auth_station(ctx: &mut InlineCtx) {
    if matches!(native_scope(), Scope::Stock) { return; }
    if let Some(retail) = RETAIL.get() {
        ctx.registers[1].set_x(retail.auth_station.as_ptr() as u64);
    }
}

// Peer StationURLs also pass this parser. Keep their assigned virtual addresses.
// Route nonnumeric/foreign input to a numeric local address which Connect rejects
// before any OS connection or DNS request.
#[skyline::hook(offset=0x1f3450, inline)]
unsafe fn station_address(ctx: &mut InlineCtx) {
    if matches!(native_scope(), Scope::Stock) { return; }
    let ptr = ctx.registers[1].x() as *const u8;
    let mut field = [0u8; 15];
    let mut count = 0;
    let valid = !ptr.is_null() && loop {
        let byte = unsafe { *ptr.add(count) };
        if byte == 0 {
            break std::str::from_utf8(&field[..count]).ok()
                .and_then(|text| text.parse::<Ipv4Addr>().ok())
                .is_some_and(crate::relay::relay_address);
        }
        if count == field.len() || !(byte.is_ascii_digit() || byte == b'.') { break false; }
        field[count] = byte;
        count += 1;
    };
    if !valid {
        ctx.registers[1].set_x(BLOCKED_HOST.as_ptr() as u64);
    }
}

// The native runnable receives this WebSocket object as x0. Capture its visit
// when its scheduler stores the callback, before any thread can consume it.
#[skyline::hook(offset=0x224430, inline)]
unsafe fn schedule_websocket(ctx: &mut InlineCtx) {
    let scope = native_scope();
    if matches!(scope, Scope::Stock) { return; }

    ctx.registers[8].set_x(reject_websocket as *const () as u64);
    let Scope::Internal(visit) = scope else { return };
    let object = ctx.registers[20].x() as usize;
    let mut owners = WEBSOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if object == 0 || owners.iter().flatten().any(|entry| entry.object == object) { return; }
    if let Some(slot) = owners.iter_mut().find(|entry| entry.is_none()) {
        *slot = Some(WebSocket { object, visit, running: None });
        ctx.registers[8].set_x(run_websocket as *const () as u64);
    }
}

// The stock start result is false if it could not launch the runnable.
#[skyline::hook(offset=0x22443c, inline)]
unsafe fn websocket_started(ctx: &mut InlineCtx) {
    if ctx.registers[0].x() as u32 == 0 {
        let object = ctx.registers[20].x() as usize;
        let mut owners = WEBSOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(slot) = owners.iter_mut().find(|slot| {
            slot.is_some_and(|entry| entry.object == object && entry.running.is_none())
        }) {
            *slot = None;
        }
    }
}

unsafe extern "C" fn reject_websocket(object: *mut u8) {
    // The retail failure epilogue at +0x224a2c publishes these two fields.
    unsafe {
        object.add(0xd9).write_volatile(1);
        object.cast::<u32>().write_volatile(3);
    }
}

unsafe extern "C" fn run_websocket(object: *mut u8) {
    let Some(retail) = RETAIL.get() else {
        unsafe { reject_websocket(object) };
        return;
    };
    let client = unsafe { object.add(0x58).cast::<usize>().read() };
    let thread = unsafe { nn::os::GetCurrentThread() } as usize;
    let mut owners = WEBSOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(slot) = owners.iter().position(|slot| {
        slot.is_some_and(|entry| entry.object == object as usize && entry.running.is_none())
    }) else {
        drop(owners);
        unsafe { reject_websocket(object) };
        return;
    };
    let Some(owner) = owners[slot].as_mut() else { unreachable!() };
    if thread == 0 || client == 0
        || !matches!(native_scope(), Scope::Internal(current) if current == owner.visit) {
        owners[slot] = None;
        drop(owners);
        unsafe { reject_websocket(object) };
        return;
    }
    owner.running = Some(Running { thread, client });
    drop(owners);

    let original = unsafe { std::mem::transmute::<usize, WsRun>(retail.base + WS_RUN) };
    unsafe { original(object) };

    WEBSOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner)[slot] = None;
}

fn current_websocket() -> Option<(Visit, usize)> {
    let thread = unsafe { nn::os::GetCurrentThread() } as usize;
    let owners = WEBSOCKETS.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    owners.iter().flatten().find_map(|entry| {
        entry.running.filter(|running| running.thread == thread)
            .map(|running| (entry.visit, running.client))
    })
}

#[unsafe(naked)]
unsafe extern "C" fn curl_connect_entry() {
    core::arch::naked_asm!("mov x3, x30", "b {dispatch}", dispatch=sym curl_connect);
}

#[unsafe(naked)]
unsafe extern "C" fn connect_entry() {
    core::arch::naked_asm!("mov x3, x30", "b {dispatch}", dispatch=sym connect);
}

// The numeric fixture station bypasses DNS. A fallback, including one
// scheduled by the game at title startup, must not resolve a retail host.
unsafe extern "C" fn resolve(node: *const i8, service: *const i8, hints: *const std::ffi::c_void,
    result: *mut *mut std::ffi::c_void) -> i32 {
    if matches!(native_scope(), Scope::Stock) && current_websocket().is_none() {
        if let Some(retail) = RETAIL.get() {
            return unsafe { (retail.resolve)(node, service, hints, result) };
        }
    }
    if !result.is_null() { unsafe { result.write(std::ptr::null_mut()) }; }
    8 // EAI_NONAME in the SDK resolver ABI.
}

// cURL parses numeric IPv4 at +0x6570 and builds its own addrinfo at +0x658c.
// This fallback at +0x65a0 is synchronous and returns a hostent pointer.
unsafe extern "C" fn curl_resolve(
    node: *const i8, options: *mut c_void, result: *mut c_void,
) -> *mut c_void {
    if matches!(native_scope(), Scope::Stock) && current_websocket().is_none() {
        if let Some(retail) = RETAIL.get() {
            return unsafe { (retail.curl_resolve)(node, options, result) };
        }
    }
    std::ptr::null_mut()
}

fn fail(code: i32) -> i32 {
    unsafe { set_errno(code); }
    -1
}

fn guest_source(fd: i32) -> Option<u16> {
    let mut address = super::super::native(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
    let capacity = size_of_val(&address) as u32;
    let mut length = capacity;
    if unsafe { local_name(fd, &mut address, &mut length) } < 0 || length != capacity {
        return None;
    }
    if address.sin_port == 0 {
        address = super::super::native(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        if unsafe { bind_guest(fd, &address, capacity) } < 0
            || unsafe { local_name(fd, &mut address, &mut length) } < 0 || length != capacity {
            return None;
        }
    }
    std::num::NonZeroU16::new(u16::from_be(address.sin_port)).map(|port| port.get())
}

unsafe extern "C" fn connect(fd: i32, address: *const libc::sockaddr_in, length: u32, caller: usize) -> i32 {
    let Some(retail) = RETAIL.get() else { return fail(107) };
    let scope = native_scope();
    if matches!(scope, Scope::Stock) && current_websocket().is_none() {
        return unsafe { (retail.connect)(fd, address, length) };
    }
    let Scope::Internal(visit) = scope else { return fail(107) };
    if !matches!(caller.checked_sub(retail.base), Some(0x1bdbcc | 0x1bdd08)) {
        return fail(13);
    }
    unsafe { redirect(retail.connect, get_errno, visit, fd, address, length) }
}

unsafe extern "C" fn curl_connect(fd: i32, address: *const libc::sockaddr_in, length: u32, caller: usize) -> i32 {
    let Some(retail) = RETAIL.get() else { return fail(107) };
    let owner = current_websocket();
    let scope = native_scope();
    if owner.is_none() && matches!(scope, Scope::Stock) {
        return unsafe { (retail.curl_connect)(fd, address, length) };
    }
    let (Some((visit, client)), Scope::Internal(current)) = (owner, scope) else { return fail(107) };
    if current != visit || caller.checked_sub(retail.base) != Some(0x3f18) || fd < 0 {
        return fail(13);
    }
    // The stock per-client SOCKOPTFUNCTION records the real descriptor at
    // +0x225d20, synchronously before cURL issues nnsocketConnect at +0x3f14.
    if unsafe { ((client + 8) as *const i32).read() } != fd {
        return fail(13);
    }
    unsafe { redirect(retail.curl_connect, retail.curl_errno, visit, fd, address, length) }
}

unsafe fn redirect(
    original: Connect, errno: Errno, visit: Visit, fd: i32,
    address: *const libc::sockaddr_in, length: u32,
) -> i32 {
    if address.is_null() || length as usize != size_of::<libc::sockaddr_in>() { return fail(13); }
    let dest = unsafe { address.read_unaligned() };
    if i32::from(dest.sin_family) != libc::AF_INET || dest.sin_addr.s_addr.to_ne_bytes() != GAME_SERVICE.octets() {
        return fail(13);
    }
    let Some(service) = tcp_boundary::Service::from_native_port(u16::from_be(dest.sin_port)) else { return fail(13) };
    let Some(generation) = u32::try_from(visit.admission.get()).ok().and_then(NonZeroU32::new) else { return fail(107) };
    let Some(source) = guest_source(fd) else { return fail(107) };
    let Some(loopback) = tcp_boundary::authorize(generation, service, source) else { return fail(107) };
    if !matches!(native_scope(), Scope::Internal(current) if current == visit) {
        tcp_boundary::cancel(generation, service, source);
        return fail(107);
    }
    let local = super::super::native(loopback);
    let result = unsafe { original(fd, &local, length) };
    if result < 0 {
        let error = unsafe { errno() };
        if !matches!(error, 11 | 114 | 115) {
            tcp_boundary::cancel(generation, service, source);
        }
        unsafe { set_errno(error); }
    }
    result
}

pub(super) fn install() -> bool {
    let base = unsafe { getRegionAddress(Region::Text) } as usize;
    if !WINDOWS.iter().all(|&(offset, expected)| {
        let bytes = unsafe { std::slice::from_raw_parts((base + offset) as *const u8, 64) };
        bytes.iter().fold(2166136261u32, |hash, byte| (hash ^ u32::from(*byte)).wrapping_mul(16777619)) == expected
    }) { return false; }
    let Ok((sdk, previous)) = imports::qualify(&CONNECT) else { return false };
    let Ok((resolver, previous_resolver)) = imports::qualify(&RESOLVER) else { return false };
    let Ok((curl_sdk, previous_curl)) = imports::qualify(&CURL_CONNECT) else { return false };
    let Ok((curl_resolver, previous_curl_resolver)) = imports::qualify(&CURL_RESOLVER) else { return false };
    let Ok((curl_errno, _)) = imports::qualify(&CURL_ERRNO) else { return false };
    let Ok(fixture_hostname) = CString::new(GAME_SERVICE.to_string()) else { return false };
    // The retail auth StationURL carries a separate URI for its WebSocket transport.
    let auth_port = tcp_boundary::Service::Auth.port();
    let Ok(fixture_station) = CString::new(format!(
        "prudp:/address={GAME_SERVICE};port={auth_port};stream=10;sid=1;type=2;Uri=ws://{GAME_SERVICE}:{auth_port}/"
    )) else { return false };
    let retail = Retail {
        base,
        auth_host: fixture_hostname,
        auth_station: fixture_station,
        resolve: unsafe { std::mem::transmute::<usize, Resolve>(resolver) },
        connect: unsafe { std::mem::transmute::<usize, Connect>(sdk) },
        curl_resolve: unsafe { std::mem::transmute::<usize, CurlResolve>(curl_resolver) },
        curl_connect: unsafe { std::mem::transmute::<usize, Connect>(curl_sdk) },
        curl_errno: unsafe { std::mem::transmute::<usize, Errno>(curl_errno) },
    };
    if RETAIL.set(retail).is_err() { return false; }

    let patches = [
        (&CONNECT, previous, connect_entry as *const () as usize),
        (&RESOLVER, previous_resolver, resolve as *const () as usize),
        (&CURL_CONNECT, previous_curl, curl_connect_entry as *const () as usize),
        (&CURL_RESOLVER, previous_curl_resolver, curl_resolve as *const () as usize),
    ];
    let slot_target = |slot| unsafe { ((base + slot) as *const usize).read_volatile() };
    for (index, &(site, saved, replacement)) in patches.iter().enumerate() {
        if slot_target(site.slot) == saved && Patch::in_text(site.slot).data(replacement).is_ok() {
            continue;
        }
        for &(site, saved, replacement) in patches[..=index].iter().rev() {
            if slot_target(site.slot) == replacement {
                let _ = Patch::in_text(site.slot).data(saved);
            }
        }
        return false;
    }
    skyline::install_hooks!(auth_host, auth_station, station_address, schedule_websocket, websocket_started);
    true
}

const WINDOWS: &[(usize, u32)] = &[
    (0x23d408, 0xeaa0fac2),
    (0x23df3c, 0x8a6c49a2),
    (0x1f3450, 0x0f675dfd),
    (0x1bdbc8, 0x7c138006),
    (0x1bdd04, 0xf2bf4bbf),
    (0x1bed30, 0x7f2229b8),
    (0x23ef04, 0x11065f3e),
    (0x224430, 0x3f7bb1ef),
    (0x22443c, 0x2dbade0c),
    (WS_RUN, 0x9ed0647e),
    (0x224a2c, 0x088e9051),
    (0x224668, 0x11ea74e4),
    (0x225d20, 0x4e13d4f9),
    (0x3adc, 0x83b91dad),
    (0x3f14, 0x38104275),
    (0x65a0, 0x6e09874c),
];
