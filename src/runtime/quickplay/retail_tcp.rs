//! Retail NEX selects its authentication station before issuing its first TCP connect.
//! The SDK retains its descriptor, polling, stream framing and ticket handling.
pub(super) mod recovery_fd;
pub(super) mod fixed_names;
mod fixed_tls;
mod park_io;
use fixed_tls::Resource;
use crate::relay::quickplay::pando::visit::StreamNote;

pub(super) fn fixed_drained(bound: BoundService) -> bool {
    WEBSOCKETS.drained(bound) && fixed_tls::drained(bound)
}

pub(super) fn reap_clients() { park_io::reap_clients(); }
/// Print and clear the refused native closes. Editor thread only.
pub(super) fn report_unclosed() { park_io::report_unclosed(); }

pub(super) fn transport_workers_drained(bound: BoundService) -> bool {
    WEBSOCKETS.drained(bound) && park_io::native_connects_drained(bound)
}
mod websockets;

use super::{park, retail_udp, service_scope, tcp_boundary, BoundService, ServiceScope};
use crate::{imports, relay::{park_transport::{Handle, Ticket, REGISTRY}, quickplay::GAME_SERVICE}};
use skyline::{
    hooks::{getRegionAddress, InlineCtx, Region},
    libc, nn,
    patching::Patch,
};
use std::{
    ffi::{c_void, CString},
    net::{Ipv4Addr, SocketAddrV4},
    sync::OnceLock,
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
const CURL_CLOSE: imports::Import = imports::Import {
    plt: 0x39c0160, slot: 0x529ef90, symbol: c"nnsocketClose",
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
type Close = unsafe extern "C" fn(i32) -> i32;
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
    curl_close: Option<Close>,
    base: usize,
}

static RETAIL: OnceLock<Retail> = OnceLock::new();

static WEBSOCKETS: websockets::WebSockets = websockets::WebSockets::new();

unsafe extern "C" {
    #[link_name="_ZN2nn6socket4BindEiPK8sockaddrj"]
    fn bind_guest(fd: i32, address: *const libc::sockaddr_in, length: u32) -> i32;
    #[link_name="_ZN2nn6socket12GetLastErrnoEv"]
    fn get_errno() -> i32;
    #[link_name="_ZN2nn6socket12SetLastErrnoEi"]
    fn set_errno(error: i32);
}

// The alternate facade overload passes a host and port with no URL. Use
// the full URL overload for a selected private visit so retail can derive
// both WebSocket URIs from the same scheme.
#[skyline::hook(offset=0x2492c8, inline)]
unsafe fn use_auth_url(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    // A Pando visit too (P2 C15): its WebSocket routes accept only the https URL of the auth
    // name, which the fixed visit's form gives; x4 stays the game's own URL (no mock URL).
    if mock_service() || fixed_names::selected().is_some() || fixed_names::pando_login().is_some() {
        ctx.registers[5].set_x(0);
    }
}

/// The class of SSC's answer to the game's WebSocket under a Pando visit; one relaxed add.
fn pando_note(note: crate::relay::quickplay::pando::visit::StreamNote) {
    crate::relay::quickplay::pando::visit::STREAM_NOTES.note(note);
}

// The facade copies x4 into the login work object's native URL string at
// +0x23cda0. Secure setup reuses that scheme with its issued station address
// and port at +0x23ed98.
#[skyline::hook(offset=0x249424, inline)]
unsafe fn auth_url(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if !mock_service() { return; }
    if let Some(url) = AUTH_URL.get() { ctx.registers[4].set_x(url.as_ptr() as u64); }
}

// Peer StationURLs also pass this parser. Keep every dotted IPv4 literal, any range: the
// private relay may hand over a peer outside its virtual net (operator order 2026-12-20,
// coordinator Ruling 502). A host name is the Nintendo fence: it goes to a numeric local
// address which Connect rejects before any OS connection or DNS request.
#[skyline::hook(offset=0x1f3450, inline)]
unsafe fn station_address(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    // A fixed or Pando visit fences station literals in `station_ip` instead.
    if matches!(service_scope(), ServiceScope::Stock) || fixed_names::selected().is_some()
        || fixed_names::pando_selected().is_some() { return; }
    let ptr = ctx.registers[1].x() as *const u8;
    let mut field = [0u8; 15];
    let mut count = 0;
    let host = if ptr.is_null() { None } else { loop {
        let byte = unsafe { *ptr.add(count) };
        if byte == 0 {
            break std::str::from_utf8(&field[..count]).ok()
                .and_then(|text| text.parse::<Ipv4Addr>().ok());
        }
        if count == field.len() || !(byte.is_ascii_digit() || byte == b'.') { break None; }
        field[count] = byte;
        count += 1;
    } };
    match host {
        None => { ctx.registers[1].set_x(BLOCKED_HOST.as_ptr() as u64); }
        Some(ip) if !crate::relay::relay_address(ip) => {
            crate::net_state::widened(crate::net_state::Wide::Station);
        }
        Some(_) => {}
    }
}

// The native runnable receives this WebSocket object as x0. Capture its visit
// when its scheduler stores the callback, before any thread can consume it.
#[skyline::hook(offset=0x224430, inline)]
unsafe fn schedule_websocket(ctx: &mut InlineCtx) {
    ctx.registers[8].set_x(reject_websocket as *const () as u64);
    if !unsafe { schedule_owned(ctx) } && fixed_names::pando_selected().is_some() {
        pando_note(crate::relay::quickplay::pando::visit::StreamNote::Owner);
    }
}

unsafe fn schedule_owned(ctx: &mut InlineCtx) -> bool {
    let Some(bound) = live_owner() else { return false };
    let Ok(_permit) = park::permit(bound) else { return false };
    let object = ctx.registers[20].x() as usize;
    if object == 0 { return false; }
    let client = unsafe { ((object + 0x58) as *const usize).read() };
    if !park_io::prepare_client(client, bound) { return false; }
    if !WEBSOCKETS.schedule(object, bound, client) {
        park_io::finish_run(client);
        return false;
    }
    ctx.registers[8].set_x(run_websocket as *const () as u64);
    true
}

// The stock start result is false if it could not launch the runnable.
#[skyline::hook(offset=0x22443c, inline)]
unsafe fn websocket_started(ctx: &mut InlineCtx) {
    if ctx.registers[0].x() as u32 == 0 {
        let object = ctx.registers[20].x() as usize;
        if let Some(client) = WEBSOCKETS.failed_start(object) {
            park_io::finish_run(client);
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
    let ran = WEBSOCKETS.run_and_finish(object as usize, thread, client,
        |key| {
            let Ok(Some(ticket)) = REGISTRY.lookup(Handle::Client(client)) else { return false };
            key == websockets::ServiceKey::new(ticket.owner()) && live_owner().is_some_and(|owner| {
                key.live(service_scope(), Some(owner)) && REGISTRY.allows(owner)
            })
        },
        || {
            if let Some((owner, _)) = current_websocket().filter(|(key, _)| key.routed()) {
                let allowed = fixed_names::selected().or_else(fixed_names::pando_selected).is_some_and(|bound| {
                    if !owner.matches(ServiceScope::Private(bound)) {
                        if bound.service == super::ServiceId::Pando { pando_note(StreamNote::Owner); }
                        return false;
                    }
                    unsafe { fixed_stream(bound, object, None) }.is_some()
                });
                if !allowed { unsafe { reject_websocket(object) }; return; }
            }
            let original = unsafe { std::mem::transmute::<usize, WsRun>(retail.base + WS_RUN) };
            unsafe { original(object) };
        }, park_io::finish_run);
    if !ran {
        if fixed_names::pando_selected().is_some() { pando_note(StreamNote::Owner); }
        unsafe { reject_websocket(object) };
    }
}

// WS_RUN reads this exact CURLOPT_URL immediately before perform. For the
// cURL socket callback, require both that authority and its actual guest tuple.
unsafe fn fixed_stream(
    bound: BoundService, object: *mut u8, target: Option<SocketAddrV4>,
) -> Option<SocketAddrV4> {
    let pando = bound.service == super::ServiceId::Pando;
    if !pando && !fixed_names::current_station(bound) { return None; }
    let url = unsafe { object.add(0x20).cast::<*const std::ffi::c_char>().read() };
    let text = if url.is_null() { None } else { unsafe { std::ffi::CStr::from_ptr(url) }.to_str().ok() };
    if pando {
        // Each answer is counted by class for the editor's `pando stream` line (P2 C15).
        let answer = unsafe { pando_stream(bound, text, target) };
        pando_note(match answer {
            Ok((_, station)) if station == crate::relay::quickplay::pando::routes::AUTH_STREAM => StreamNote::Auth,
            Ok(_) => StreamNote::Secure,
            Err(note) => note,
        });
        return answer.ok().map(|(address, _)| address);
    }
    let text = text?;
    super::account::with_companion(bound, |visit| {
        let guest = visit.stream_url(bound, text)?;
        if target.is_some_and(|requested| requested != guest) { return None; }
        visit.station_listener(bound, guest)
    })
}

/// The Pando arm of `fixed_stream`: the destination and the station generation, or the class
/// of the miss. Only this visit's own scheduled Pando work, and only the auth route or the
/// current Secure station, read lock-free; the route address is the destination.
unsafe fn pando_stream(
    bound: BoundService, text: Option<&str>, target: Option<SocketAddrV4>,
) -> Result<(SocketAddrV4, u32), StreamNote> {
    let thread = unsafe { nn::os::GetCurrentThread() } as usize;
    let owned = WEBSOCKETS.current(thread)
        .is_some_and(|(key, _)| key.pando() && key.matches(ServiceScope::Private(bound)));
    if !owned { return Err(StreamNote::Owner); }
    let stream = super::account::pando_stream_check(bound, text.ok_or(StreamNote::Url)?)?;
    // Run start pins the station; the connect needs the same station generation (a
    // repeated handoff to the same tuple is a new one) and the URL's exact endpoint.
    match target {
        None => WEBSOCKETS.pin_station(thread, stream.station).then_some((stream.address, stream.station))
            .ok_or(StreamNote::Station),
        Some(requested) => stream.pinned(WEBSOCKETS.pinned_station(thread)).filter(|address| *address == requested)
            .map(|address| (address, stream.station)).ok_or(StreamNote::Connect),
    }
}

fn current_websocket() -> Option<(websockets::ServiceKey, usize)> {
    let thread = unsafe { nn::os::GetCurrentThread() } as usize;
    WEBSOCKETS.current(thread)
}

/// The stream station the running Pando work on this thread pinned at its start.
fn pinned_station() -> Option<u32> {
    let thread = unsafe { nn::os::GetCurrentThread() } as usize;
    WEBSOCKETS.pinned_station(thread)
}

fn live_owner() -> Option<BoundService> {
    let owner = park::owner()?;
    websockets::ServiceKey::new(owner).live(service_scope(), Some(owner)).then_some(owner)
}

fn captured_client() -> Option<Ticket> {
    let (key, client) = current_websocket()?;
    let ticket = REGISTRY.lookup(Handle::Client(client)).ok()??;
    (key == websockets::ServiceKey::new(ticket.owner())).then_some(ticket)
}

fn websocket_client() -> Result<Option<Ticket>, ()> {
    if current_websocket().is_none() { return Ok(None); }
    let ticket = captured_client().ok_or(())?;
    if live_owner() != Some(ticket.owner()) { return Err(()); }
    Ok(Some(ticket))
}

#[unsafe(naked)]
unsafe extern "C" fn curl_connect_entry() {
    core::arch::naked_asm!("mov x3, x30", "mov x4, x19", "b {dispatch}", dispatch=sym curl_connect);
}

#[unsafe(naked)]
unsafe extern "C" fn connect_entry() {
    core::arch::naked_asm!("mov x3, x30", "mov x4, x19", "b {dispatch}", dispatch=sym connect);
}

// The numeric fixture station bypasses DNS. A fallback, including one
// scheduled by the game at title startup, must not resolve a retail host.
unsafe extern "C" fn resolve(node: *const i8, service: *const i8, hints: *const std::ffi::c_void,
    result: *mut *mut std::ffi::c_void) -> i32 {
    if let Some(_stock) = REGISTRY.stock_resolver(service_scope) {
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
    if let Some(_stock) = REGISTRY.stock_resolver(service_scope) {
        if let Some(retail) = RETAIL.get() {
            match websocket_client() {
                Ok(None) => return unsafe { (retail.curl_resolve)(node, options, result) },
                Ok(Some(client)) => {
                    if let Ok(_permit) = REGISTRY.io(client) {
                        return unsafe { (retail.curl_resolve)(node, options, result) };
                    }
                }
                Err(()) => {}
            }
        }
    }
    std::ptr::null_mut()
}

fn mock_service() -> bool {
    matches!(service_scope(), ServiceScope::Private(bound) if bound.service.opensmash_compatible())
}

fn fail(code: i32) -> i32 {
    unsafe { set_errno(code); }
    -1
}

fn guest_source(fd: i32) -> Option<u16> {
    let mut source = crate::runtime::https_probe::sdk::local_addr(fd).ok()?;
    if source.port() == 0 {
        let local = super::super::native(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0));
        if unsafe { bind_guest(fd, &local, size_of_val(&local) as u32) } < 0 {
            return None;
        }
        source = crate::runtime::https_probe::sdk::local_addr(fd).ok()?;
    }
    std::num::NonZeroU16::new(source.port()).map(|port| port.get())
}

unsafe extern "C" fn connect(fd: i32, address: *const libc::sockaddr_in, length: u32, caller: usize, device: usize) -> i32 {
    let Some(retail) = RETAIL.get() else { return fail(107) };
    let Some(site) = caller.checked_sub(retail.base) else { return fail(13) };
    let scope = service_scope();
    let device = match site {
        0x1bdbcc => device,
        // Any deferred call must enter through the installed worker carrying
        // the ticket captured at publication, even if native memory was reused.
        0x1bdd08 => return fail(107),
        _ if matches!(scope, ServiceScope::Stock) => {
            if !matches!(REGISTRY.lookup(Handle::Fd(fd)), Ok(None)) { return fail(107); }
            return unsafe { (retail.connect)(fd, address, length) };
        }
        _ => {
            // Ruling 1062 C4: a Nintendo connection turned away by an inconclusive check.
            super::pando::note_refused(scope);
            return fail(13);
        }
    };
    let Some(ticket) = retail_udp::device_ticket(fd, device) else { return fail(107) };
    unsafe { connect_owned(retail, scope, ticket, fd, address, length) }
}

unsafe fn connect_owned(retail: &Retail, scope: ServiceScope, ticket: Ticket, fd: i32,
    address: *const libc::sockaddr_in, length: u32) -> i32 {
    if live_owner() != Some(ticket.owner()) || ticket.handle() != Handle::Fd(fd) {
        return fail(107);
    }
    let Ok(_permit) = REGISTRY.io(ticket) else { return fail(107) };
    match scope {
        ServiceScope::Stock => unsafe { (retail.connect)(fd, address, length) },
        // P2 C18: a Pando visit has no native PRUDP-TCP route (its streams are WebSockets, as
        // OpenSmash's Secure stream is); the stop is counted by class and nothing is opened.
        // P2 C21: kept because this call site is NEX's own service transport, never the game's
        // peer traffic (Pia is UDP): a native connect would carry Pando's login/session data
        // outside the pinned WebSocket (C19), e.g. to a mapped station's local literal.
        ServiceScope::Private(bound) if bound.service == super::ServiceId::Pando => {
            let target = (!address.is_null() && length as usize == size_of::<libc::sockaddr_in>())
                .then(|| unsafe { address.read_unaligned() })
                .filter(|a| i32::from(a.sin_family) == libc::AF_INET)
                .map(|a| SocketAddrV4::new(a.sin_addr.s_addr.to_ne_bytes().into(), u16::from_be(a.sin_port)));
            pando_note(if target.is_some_and(|t| super::account::pando_secure_target(bound, t)) {
                StreamNote::TcpSecure
            } else { StreamNote::TcpOther });
            fail(13)
        }
        ServiceScope::Private(bound) => unsafe { redirect(retail.connect, get_errno, bound, fd, address, length, None) },
        ServiceScope::Closed => fail(107),
    }
}

unsafe extern "C" fn curl_connect(
    fd: i32, address: *const libc::sockaddr_in, length: u32, caller: usize, connection: usize,
) -> i32 {
    let Some(retail) = RETAIL.get() else { return fail(107) };
    let scope = service_scope();
    let parent = match websocket_client() {
        Ok(None) if matches!(scope, ServiceScope::Stock) && park_io::unowned_connection(connection, fd) =>
            return unsafe { (retail.curl_connect)(fd, address, length) },
        Ok(Some(parent)) => parent,
        _ => {
            // Ruling 1062 C4: a Nintendo connection turned away by an inconclusive check.
            super::pando::note_refused(scope);
            return fail(107);
        }
    };
    let Handle::Client(client) = parent.handle() else { return fail(107) };
    if caller.checked_sub(retail.base) != Some(0x3f18) || fd < 0 {
        return fail(13);
    }
    // The stock per-client SOCKOPTFUNCTION records the real descriptor at
    // +0x225d20, synchronously before cURL issues nnsocketConnect at +0x3f14.
    if connection == 0 || unsafe {
        ((client + 8) as *const i32).read() != fd
            || (connection as *const usize).read() != (client as *const usize).read()
    } {
        return fail(13);
    }
    let Ok(_permit) = park_io::connect_fd(parent, connection, fd) else { return fail(107) };
    let bound = parent.owner();
    if matches!(scope, ServiceScope::Stock) {
        return unsafe { (retail.curl_connect)(fd, address, length) };
    }
    // A Pando visit connects only to its own routes, as the fixed visit does to its listeners.
    if matches!(bound.service, super::ServiceId::EdenNso | super::ServiceId::Pando) {
        // Under Pando every stop here is counted for the `pando stream ended` line (P2 C16);
        // `fixed_stream` counts its own class.
        let stop = |code| {
            if bound.service == super::ServiceId::Pando { pando_note(StreamNote::Connect); }
            fail(code)
        };
        if address.is_null() || length as usize != size_of::<libc::sockaddr_in>() {
            return stop(13);
        }
        let requested = unsafe { address.read_unaligned() };
        if i32::from(requested.sin_family) != libc::AF_INET { return stop(13); }
        let target = SocketAddrV4::new(requested.sin_addr.s_addr.to_ne_bytes().into(),
            u16::from_be(requested.sin_port));
        let thread = unsafe { nn::os::GetCurrentThread() } as usize;
        let Some(object) = WEBSOCKETS.object(thread) else { return stop(107) };
        let Some(dest) = (unsafe { fixed_stream(bound, object as *mut u8, Some(target)) }) else { return fail(13) };
        if super::TEARDOWN.draining() || service_scope() != ServiceScope::Private(bound) { return stop(107); }
        if !fixed_tls::track(bound, client, Resource::Socket(fd)) { return stop(107); }
        let native = super::super::native(dest);
        return unsafe { (retail.curl_connect)(fd, &native, length) };
    }
    let witness = retail.curl_close.is_some().then_some((client, connection));
    unsafe { redirect(retail.curl_connect, retail.curl_errno, bound, fd, address, length, witness) }
}

unsafe fn redirect(
    original: Connect, errno: Errno, bound: BoundService, fd: i32,
    address: *const libc::sockaddr_in, length: u32, witness: Option<(usize, usize)>,
) -> i32 {
    if !bound.service.opensmash_compatible()
        || address.is_null() || length as usize != size_of::<libc::sockaddr_in>()
    { return fail(13); }
    let dest = unsafe { address.read_unaligned() };
    if i32::from(dest.sin_family) != libc::AF_INET || dest.sin_addr.s_addr.to_ne_bytes() != GAME_SERVICE.octets() {
        return fail(13);
    }
    let Some(service) = tcp_boundary::Service::from_native_port(u16::from_be(dest.sin_port)) else { return fail(13) };
    let Some(source) = guest_source(fd) else { return fail(107) };
    if super::TEARDOWN.draining() { return fail(107); }
    let visit = super::NativeProfile::visit(u64::from(bound.generation.get())).unwrap();
    let Some(loopback) = tcp_boundary::authorize(visit, service, source) else { return fail(107) };
    if service_scope() != ServiceScope::Private(bound) {
        tcp_boundary::cancel(visit, service, source);
        return fail(107);
    }
    let local = super::super::native(loopback);
    let recovery = witness.filter(|_| matches!(service, tcp_boundary::Service::Secure));
    let key = visit.admission.get();
    let tracked = recovery.is_some_and(|(client, connection)| {
        recovery_fd::remember(key, client, connection, fd)
    });
    let result = unsafe { original(fd, &local, length) };
    if result < 0 {
        let error = unsafe { errno() };
        let accepted = matches!(error, 11 | 114 | 115);
        if !accepted {
            tcp_boundary::cancel(visit, service, source);
        }
        if tracked { recovery_fd::connect_returned(key, accepted); }
        unsafe { set_errno(error); }
    } else if tracked {
        recovery_fd::connect_returned(key, result == 0);
    }
    result
}

static AUTH_URL: OnceLock<CString> = OnceLock::new();

pub(super) fn warm() -> bool {
    if AUTH_URL.get().is_some() { return true; }
    let port = tcp_boundary::Service::Auth.port();
    let Ok(url) = CString::new(format!("http://{GAME_SERVICE}:{port}/")) else { return false };
    AUTH_URL.set(url).is_ok() || AUTH_URL.get().is_some()
}

pub(super) fn install() -> bool {
    let base = unsafe { getRegionAddress(Region::Text) } as usize;
    let rodata = unsafe { getRegionAddress(Region::Rodata) } as usize;
    let Some(text_len) = rodata.checked_sub(base) else { return false };
    if !WINDOWS.iter().chain(RECOVERY_WINDOWS).all(|&(offset, expected)| {
        if !offset.checked_add(64).is_some_and(|end| end <= text_len) { return false; }
        let bytes = unsafe { std::slice::from_raw_parts((base + offset) as *const u8, 64) };
        bytes.iter().fold(2166136261u32, |hash, byte| (hash ^ u32::from(*byte)).wrapping_mul(16777619)) == expected
    }) { return false; }
    let Ok((sdk, previous)) = imports::qualify(&CONNECT) else { return false };
    let Ok((resolver, previous_resolver)) = imports::qualify(&RESOLVER) else { return false };
    let Ok((curl_sdk, previous_curl)) = imports::qualify(&CURL_CONNECT) else { return false };
    let Ok((curl_resolver, previous_curl_resolver)) = imports::qualify(&CURL_RESOLVER) else { return false };
    let Ok((curl_errno, _)) = imports::qualify(&CURL_ERRNO) else { return false };
    let Ok((close, previous_close)) = imports::qualify(&CURL_CLOSE) else { return false };
    let retail = Retail {
        base,
        resolve: unsafe { std::mem::transmute::<usize, Resolve>(resolver) },
        connect: unsafe { std::mem::transmute::<usize, Connect>(sdk) },
        curl_resolve: unsafe { std::mem::transmute::<usize, CurlResolve>(curl_resolver) },
        curl_connect: unsafe { std::mem::transmute::<usize, Connect>(curl_sdk) },
        curl_errno: unsafe { std::mem::transmute::<usize, Errno>(curl_errno) },
        curl_close: Some(unsafe { std::mem::transmute::<usize, Close>(close) }),
    };
    if RETAIL.set(retail).is_err() { return false; }

    let patches = [
        (&CONNECT, previous, connect_entry as *const () as usize),
        (&RESOLVER, previous_resolver, resolve as *const () as usize),
        (&CURL_CONNECT, previous_curl, curl_connect_entry as *const () as usize),
        (&CURL_RESOLVER, previous_curl_resolver, curl_resolve as *const () as usize),
        (&CURL_CLOSE, previous_close, recovery_fd::close_entry as *const () as usize),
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
    if !park_io::install(base) {
        for &(site, saved, replacement) in patches.iter().rev() {
            if slot_target(site.slot) == replacement {
                let _ = Patch::in_text(site.slot).data(saved);
            }
        }
        return false;
    }
    skyline::install_hooks!(use_auth_url, auth_url, station_address, schedule_websocket, websocket_started);
    recovery_fd::install();
    // The companion has its own qualification. Its worker reads readiness
    // without installing anything, and other private services are independent.
    let _ = fixed_names::install();
    true
}

const WINDOWS: &[(usize, u32)] = &[
    (0x2492c8, 0x135567e2),
    (0x249424, 0xfb5da103),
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
    (0x1be01c, 0x759190af),
    (0x1bdccc, 0xa463a915),
    (0x225d30, 0xb04e03dc),
    (0x2666c, 0x1ee2014a),
    (0x26700, 0xa5547a44),
    (0x26728, 0x9634f4ad),
    (0x26774, 0x85b66f93),
    (0x26f14, 0x9b555850),
    (0x26fd4, 0x521a2036),
    (0x26c54, 0xf6fb179d),
    (0x26d9c, 0xa6168dba),
    (0x26cd0, 0xccd62658),
    (0x26e0c, 0xf3688518),
    (0x26970, 0xa69e696b),
    (0x16214, 0xb0cfd443),
    (0x162d4, 0x8fd39fd1),
    (0x13744, 0x6b82f150),
    (0x26748, 0x2994b670),
    (0x3214, 0xf706b3b5),
    (0x33b4, 0x50720880),
    (0x34e4, 0x9ea274fa),
    (0x3558, 0x8cd38227),
    (0x3a34, 0xf5ec53e8),
    (0x3ca0, 0xee70b731),
    (0x3ef4, 0x75d63ed3),
    (0x4110, 0x61fa6571),
];

const RECOVERY_WINDOWS: &[(usize, u32)] = &[
    (0x225c60, 0x61913bf5),
    (0x3660, 0x61dc7c2f),
    (0x36a8, 0x3ed7a192),
];
