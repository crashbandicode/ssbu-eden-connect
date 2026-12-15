//! Retail NEX selects its authentication station before issuing its first TCP connect.
//! The SDK retains its descriptor, polling, stream framing and ticket handling.
use super::{account::Scope, native_scope, tcp_boundary};
use crate::{imports, relay::quickplay::GAME_SERVICE};
use skyline::{hooks::{getRegionAddress, InlineCtx, Region}, libc, patching::Patch};
use std::{ffi::CString, net::{Ipv4Addr, SocketAddrV4}, num::NonZeroU32, sync::OnceLock};

const CONNECT: imports::Import = imports::Import {
    plt: 0x39c1270, slot: 0x529f818, symbol: c"_ZN2nn6socket7ConnectEiPK8sockaddrj",
};
const RESOLVER: imports::Import = imports::Import {
    plt: 0x39c1300, slot: 0x529f860, symbol: c"_ZN2nn6socket11GetAddrInfoEPKcS2_PK8addrinfoPPS3_",
};
const BLOCKED_HOST: &std::ffi::CStr = c"127.0.0.1";
type Connect = unsafe extern "C" fn(i32, *const libc::sockaddr_in, u32) -> i32;
type Resolve = unsafe extern "C" fn(*const i8, *const i8, *const std::ffi::c_void, *mut *mut std::ffi::c_void) -> i32;
struct Retail { connect: Connect, resolve: Resolve, base: usize, auth_host: CString, auth_station: CString }
static RETAIL: OnceLock<Retail> = OnceLock::new();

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

#[unsafe(naked)]
unsafe extern "C" fn connect_entry() {
    core::arch::naked_asm!("mov x3, x30", "b {dispatch}", dispatch=sym connect);
}

// The numeric fixture station bypasses DNS. A fallback, including one
// scheduled by the game at title startup, must not resolve a retail host.
unsafe extern "C" fn resolve(node: *const i8, service: *const i8, hints: *const std::ffi::c_void,
    result: *mut *mut std::ffi::c_void) -> i32 {
    if matches!(native_scope(), Scope::Stock) {
        if let Some(retail) = RETAIL.get() {
            return unsafe { (retail.resolve)(node, service, hints, result) };
        }
    }
    if !result.is_null() { unsafe { result.write(std::ptr::null_mut()) }; }
    8 // EAI_NONAME in the SDK resolver ABI.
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
    if matches!(scope, Scope::Stock) {
        return unsafe { (retail.connect)(fd, address, length) };
    }
    let Scope::Internal(visit) = scope else { return fail(107) };
    if !matches!(caller.checked_sub(retail.base), Some(0x1bdbcc | 0x1bdd08))
        || address.is_null() || length as usize != size_of::<libc::sockaddr_in>() {
        return fail(13);
    }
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
    let result = unsafe { (retail.connect)(fd, &local, length) };
    if result < 0 {
        let errno = unsafe { get_errno() };
        if !matches!(errno, 114 | 115) {
            tcp_boundary::cancel(generation, service, source);
        }
        unsafe { set_errno(errno); }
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
    let Ok(fixture_hostname) = CString::new(GAME_SERVICE.to_string()) else { return false };
    // The retail auth StationURL carries a separate URI for its WebSocket transport.
    let auth_port = tcp_boundary::Service::Auth.port();
    let Ok(fixture_station) = CString::new(format!(
        "prudp:/address={GAME_SERVICE};port={auth_port};stream=10;sid=1;type=2;Uri=ws://{GAME_SERVICE}:{auth_port}/"
    )) else { return false };
    if RETAIL.set(Retail { auth_host: fixture_hostname, auth_station: fixture_station, resolve: unsafe { std::mem::transmute::<usize, Resolve>(resolver) }, connect: unsafe { std::mem::transmute::<usize, Connect>(sdk) }, base }).is_err() {
        return false;
    }
    if unsafe { ((base + CONNECT.slot) as *const usize).read_volatile() } != previous
        || Patch::in_text(CONNECT.slot).data(connect_entry as *const () as usize).is_err() {
        return false;
    }
    if unsafe { ((base + RESOLVER.slot) as *const usize).read_volatile() } != previous_resolver
        || Patch::in_text(RESOLVER.slot).data(resolve as *const () as usize).is_err() {
        if unsafe { ((base + CONNECT.slot) as *const usize).read_volatile() } == connect_entry as *const () as usize {
            let _ = Patch::in_text(CONNECT.slot).data(previous);
        }
        return false;
    }
    skyline::install_hooks!(auth_host, auth_station, station_address);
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
];
