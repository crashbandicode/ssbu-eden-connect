//! Final native TCP and SSL boundaries for the same service generation as the runnable.
use super::{
    connect_owned, fail, fixed_tls, get_errno, live_owner, retail_udp, service_scope,
    websocket_client, BoundService, Resource, RETAIL, WEBSOCKETS,
};
use crate::{
    imports,
    relay::park_transport::{workers::{Completion, ConnectWorkers, WORKERS}, Error, Handle, IoPermit, Ticket, REGISTRY},
};
use skyline::{hooks::InlineCtx, libc, nn, patching::Patch};
use std::{
    ffi::c_void,
    sync::{atomic::{AtomicU32, Ordering}, Mutex, OnceLock},
};

const SSL_ERROR: u32 = 0xbca7b;

enum Site {
    Send,
    CurlSend,
    CurlFcntl,
    Context,
    Connection,
    Bind,
    Handshake,
    Read,
    Write,
    DestroyContext,
    DestroyConnection,
}
const COUNT: usize = Site::DestroyConnection as usize + 1;
static ORIGINALS: OnceLock<[usize; COUNT]> = OnceLock::new();

macro_rules! import {
    ($plt:literal, $slot:literal, $symbol:literal, $hook:ident) => {
        (
            imports::Import {
                plt: $plt,
                slot: $slot,
                symbol: $symbol,
            },
            $hook as *const () as usize,
        )
    };
}

pub(super) fn install(base: usize) -> bool {
    let sites = [
        import!(
            0x39c12b0,
            0x529f838,
            c"_ZN2nn6socket4SendEiPKvmi",
            main_send_entry
        ),
        import!(0x39c0320, 0x529f070, c"nnsocketSend", curl_send_entry),
        import!(0x39c02e0, 0x529f050, c"nnsocketFcntl", curl_fcntl),
        import!(
            0x39c13d0,
            0x529f8c8,
            c"_ZN2nn3ssl7Context6CreateENS1_10SslVersionE",
            context_create
        ),
        import!(
            0x39c0420,
            0x529f0f0,
            c"nnsslConnectionCreate",
            connection_create
        ),
        import!(
            0x39c0440,
            0x529f100,
            c"nnsslConnectionSetSocketDescriptor",
            connection_bind
        ),
        import!(
            0x39c0400,
            0x529f0e0,
            c"nnsslConnectionDoHandshakeWithCertBuffer",
            handshake_entry
        ),
        import!(0x39c0500, 0x529f160, c"nnsslConnectionRead", ssl_read_entry),
        import!(
            0x39c0510,
            0x529f168,
            c"nnsslConnectionWrite",
            ssl_write_entry
        ),
        import!(
            0x39c0480,
            0x529f120,
            c"nnsslContextDestroy",
            destroy_context_entry
        ),
        import!(
            0x39c04b0,
            0x529f138,
            c"nnsslConnectionDestroy",
            destroy_connection_entry
        ),
    ];
    let mut originals = [0; COUNT];
    let mut previous = [0; COUNT];
    for (i, (site, _)) in sites.iter().enumerate() {
        let Ok((target, old)) = imports::qualify(site) else {
            return false;
        };
        originals[i] = target;
        previous[i] = old;
    }
    if ORIGINALS.set(originals).is_err() {
        return false;
    }
    let slot = |offset| unsafe { ((base + offset) as *const usize).read_volatile() };
    for (i, (site, hook)) in sites.iter().enumerate() {
        if slot(site.slot) == previous[i] && Patch::in_text(site.slot).data(*hook).is_ok() {
            continue;
        }
        for (j, (site, hook)) in sites[..=i].iter().enumerate().rev() {
            if slot(site.slot) == *hook {
                let _ = Patch::in_text(site.slot).data(previous[j]);
            }
        }
        return false;
    }
    skyline::install_hooks!(
        ssc_park_main_send_device,
        ssc_park_native_connect_schedule,
        ssc_park_native_connect_started,
    );
    true
}

static NATIVE_CONNECTS: ConnectWorkers = ConnectWorkers::new();

pub(super) fn native_connects_drained(bound: BoundService) -> bool {
    NATIVE_CONNECTS.drained(bound)
}

#[skyline::hook(offset = 0x1bdccc, inline)]
unsafe fn ssc_park_native_connect_schedule(ctx: &mut InlineCtx) {
    ctx.registers[8].set_x(reject_native_connect as *const () as u64);
    let device = ctx.registers[19].x() as usize;
    if device == 0 {
        return;
    }
    let fd = unsafe { ((device + 0xc) as *const i32).read() };
    let Some(ticket) = retail_udp::device_ticket(fd, device) else {
        return;
    };
    if live_owner() != Some(ticket.owner()) {
        return;
    }
    let Ok(_permit) = REGISTRY.io(ticket) else {
        return;
    };
    if NATIVE_CONNECTS.schedule(device, ticket) {
        ctx.registers[8].set_x(run_native_connect as *const () as u64);
    }
}

#[skyline::hook(offset = 0x1bdcd8, inline)]
unsafe fn ssc_park_native_connect_started(ctx: &mut InlineCtx) {
    if ctx.registers[0].x() as u32 != 0 {
        return;
    }
    let device = ctx.registers[19].x() as usize;
    NATIVE_CONNECTS.failed_start(device);
}

unsafe extern "C" fn reject_native_connect(_: usize, _: usize) -> i32 {
    107
}

unsafe extern "C" fn run_native_connect(_: usize, device: usize) -> i32 {
    let Some(retail) = RETAIL.get() else {
        return 107;
    };
    let Some(job) = NATIVE_CONNECTS.claim(device) else { return 107 };
    let ticket = job.ticket;
    match ticket.handle() {
        Handle::Fd(fd) if retail_udp::device_ticket(fd, device) == Some(ticket) => {
            let address = (device + 0x18) as *const libc::sockaddr_in;
            let result = unsafe { connect_owned(retail, service_scope(), ticket, fd, address, 16) };
            if result < 0 {
                unsafe { get_errno() }
            } else {
                result
            }
        }
        _ => 107,
    }
}

fn original(site: Site) -> usize {
    ORIGINALS.get().expect("qualified park imports")[site as usize]
}

// Reserve the client before starting its runnable. Its row outlives the
// runnable when cURL has a transport, until native easy cleanup also returns.
#[derive(Clone, Copy)]
struct Curl {
    client: Ticket,
    connection: usize,
    fd: Option<Ticket>,
    closing: Option<(Ticket, usize, usize)>,
}

static CURLS: Mutex<[Option<Curl>; WORKERS]> = Mutex::new([None; WORKERS]);
static CLIENT_ENDS: [Completion; WORKERS] = [const { Completion::new() }; WORKERS];

fn reap(curls: &mut [Option<Curl>; WORKERS]) {
    for (row, end) in curls.iter_mut().zip(&CLIENT_ENDS) {
        if end.finished_client() {
            if let Some(curl) = row.take() { REGISTRY.finished(curl.client); }
            end.clear();
        }
    }
}

pub(super) fn prepare_client(client: usize, owner: BoundService) -> bool {
    let Ok(mut curls) = CURLS.try_lock() else { return false };
    reap(&mut curls);
    if curls.iter().flatten().any(|c| c.client.handle() == Handle::Client(client)) { return false; }
    let Some(i) = curls.iter().position(Option::is_none) else { return false };
    if !CLIENT_ENDS[i].reserve(client) { return false; }
    let Ok(ticket) = REGISTRY.register(owner, Handle::Client(client)) else {
        CLIENT_ENDS[i].clear();
        return false;
    };
    curls[i] = Some(Curl { client: ticket, connection: 0, fd: None, closing: None });
    true
}

pub(super) fn reap_clients() {
    if let Ok(mut curls) = CURLS.try_lock() { reap(&mut curls); }
}

pub(super) fn finish_run(client: usize) {
    for end in &CLIENT_ENDS { if end.returned(client) { break; } }
    reap_clients();
}

pub(super) fn finish_easy(client: usize) {
    for end in &CLIENT_ENDS { if end.cleaned(client) { break; } }
    reap_clients();
}

pub(super) fn connect_fd(
    parent: Ticket,
    connection: usize,
    fd: i32,
) -> Result<IoPermit<'static>, ()> {
    if connection == 0 {
        return Err(());
    }
    let mut curls = CURLS.try_lock().map_err(|_| ())?;
    if curls.iter().flatten().any(|c| c.client != parent && c.connection == connection) {
        return Err(());
    }
    let (i, curl) = curls.iter_mut().enumerate()
        .find_map(|(i, row)| row.as_mut().filter(|c| c.client == parent).map(|c| (i, c)))
        .ok_or(())?;
    if curl.connection != 0 && curl.connection != connection { return Err(()); }
    let Handle::Client(client) = parent.handle() else { return Err(()) };
    let parent_permit = REGISTRY.io(parent).map_err(|_| ())?;
    let ticket = match REGISTRY.lookup(Handle::Fd(fd)).map_err(|_| ())? {
        Some(ticket) => ticket,
        None if curl.fd.is_none() => REGISTRY.derive(&parent_permit, Handle::Fd(fd)).map_err(|_| ())?,
        None => return Err(()),
    };
    if curl.fd.is_some_and(|old| old != ticket) { return Err(()); }
    CLIENT_ENDS[i].connected(client);
    curl.connection = connection;
    curl.fd = Some(ticket);
    REGISTRY.io_child(ticket, parent).map_err(|_| ())
}

fn curl_connection(connection: usize) -> Result<Option<Curl>, Error> {
    let curls = CURLS.try_lock().map_err(Error::from_lock)?;
    Ok(curls
        .iter()
        .flatten()
        .copied()
        .find(|c| connection != 0 && c.connection == connection))
}

pub(super) fn unowned_connection(connection: usize, fd: i32) -> bool {
    matches!(curl_connection(connection), Ok(None))
        && matches!(REGISTRY.lookup(Handle::Fd(fd)), Ok(None))
}

fn sdk_site(caller: usize) -> Option<usize> {
    caller.checked_sub(RETAIL.get()?.base)
}

fn unowned(ticket: Option<Ticket>) -> bool {
    ticket.is_none() && super::current_websocket().is_none()
}

fn curl_io(fd: i32, connection: usize, caller: usize) -> Result<Option<IoPermit<'static>>, Error> {
    let ticket = REGISTRY.lookup(Handle::Fd(fd))?;
    if matches!(sdk_site(caller), Some(0x16234 | 0x16300)) {
        if let Some(curl) = curl_connection(connection)? {
            return REGISTRY
                .io_child(ticket.ok_or(Error::WrongOwner)?, curl.client)
                .map(Some);
        }
    }
    if unowned(ticket) {
        Ok(None)
    } else {
        Err(Error::WrongOwner)
    }
}

fn tls_connection(connection: usize) -> Result<Option<Curl>, Error> {
    let curls = CURLS.try_lock().map_err(Error::from_lock)?;
    Ok(curls
        .iter()
        .flatten()
        .copied()
        .find(|c| c.connection != 0 && matches!(connection.checked_sub(c.connection), Some(0x2a0 | 0x3c0))))
}

fn tls_io(
    connection: usize,
    caller: usize,
    sites: &[usize],
) -> Result<Option<IoPermit<'static>>, Error> {
    let ticket = REGISTRY.lookup(Handle::TlsConnection(connection))?;
    if sdk_site(caller).is_some_and(|site| sites.contains(&site)) {
        if let Some(curl) = tls_connection(connection)? {
            let tls = ticket.ok_or(Error::WrongOwner)?;
            if tls.owner() != curl.client.owner() {
                return Err(Error::WrongOwner);
            }
            // io_child pins the exact fd incarnation successfully bound by
            // the SDK, including when that fd was derived by F_DUPFD.
            return REGISTRY.io_child(tls, curl.client).map(Some);
        }
    }
    if unowned(ticket) {
        Ok(None)
    } else {
        Err(Error::WrongOwner)
    }
}

type Send = unsafe extern "C" fn(i32, *const c_void, usize, i32) -> isize;

// +1be01c still has the actual native device in X0; no intervening instruction
// consumes X4 before the only Main nn::socket::Send call.
#[skyline::hook(offset = 0x1be01c, inline)]
unsafe fn ssc_park_main_send_device(ctx: &mut InlineCtx) {
    let device = ctx.registers[0].x();
    ctx.registers[4].set_x(device);
}

#[unsafe(naked)]
unsafe extern "C" fn main_send_entry() {
    core::arch::naked_asm!("mov x5, x30", "b {dispatch}", dispatch = sym main_send);
}

unsafe extern "C" fn main_send(
    fd: i32,
    buf: *const c_void,
    len: usize,
    flags: i32,
    device: usize,
    caller: usize,
) -> isize {
    let call: Send = unsafe { std::mem::transmute(original(Site::Send)) };
    if RETAIL
        .get()
        .is_some_and(|retail| caller == retail.base + 0x1be034)
    {
        let ticket = match retail_udp::try_device_ticket(fd, device) {
            Ok(ticket) => ticket,
            Err(refused) => return fail(refused.native_errno()) as isize,
        };
        let _permit = match REGISTRY.io(ticket) {
            Ok(permit) => permit,
            Err(refused) => return fail(refused.native_errno()) as isize,
        };
        return unsafe { call(fd, buf, len, flags) };
    }
    let ticket = match REGISTRY.lookup(Handle::Fd(fd)) {
        Ok(ticket) => ticket,
        Err(refused) => return fail(refused.native_errno()) as isize,
    };
    if ticket.is_some() {
        return fail(107) as isize;
    }
    unsafe { call(fd, buf, len, flags) }
}

#[unsafe(naked)]
unsafe extern "C" fn curl_send_entry() {
    core::arch::naked_asm!("mov x4, x20", "mov x5, x30", "b {dispatch}", dispatch=sym curl_send);
}

unsafe extern "C" fn curl_send(
    fd: i32,
    buf: *const c_void,
    len: usize,
    flags: i32,
    connection: usize,
    caller: usize,
) -> isize {
    let call: Send = unsafe { std::mem::transmute(original(Site::CurlSend)) };
    let _permit = match curl_io(fd, connection, caller) {
        Ok(permit) => permit,
        Err(refused) => return fail(refused.native_errno()) as isize,
    };
    unsafe { call(fd, buf, len, flags) }
}

unsafe extern "C" fn curl_fcntl(fd: i32, cmd: i32, arg: usize) -> i32 {
    let call: unsafe extern "C" fn(i32, i32, usize) -> i32 =
        unsafe { std::mem::transmute(original(Site::CurlFcntl)) };
    let Ok(ticket) = REGISTRY.lookup(Handle::Fd(fd)) else {
        return fail(107);
    };
    if unowned(ticket) {
        return unsafe { call(fd, cmd, arg) };
    }
    let Ok(Some(parent)) = websocket_client() else {
        return fail(107);
    };
    let duplicate = cmd == libc::F_DUPFD;
    let permit = match ticket {
        Some(ticket) if duplicate || matches!(cmd, 3 | 4) => REGISTRY.io_child(ticket, parent),
        None if matches!(cmd, 3 | 4) => REGISTRY.io(parent),
        _ => return fail(13),
    };
    let Ok(permit) = permit else { return fail(107) };
    let result = unsafe { call(fd, cmd, arg) };
    if !duplicate || result < 0 {
        return result;
    }
    if REGISTRY.alias(&permit, result).is_ok() {
        return result;
    }

    let closed = RETAIL
        .get()
        .and_then(|r| r.curl_close)
        .is_some_and(|close| unsafe { close(result) } == 0);
    if !closed {
        REGISTRY.uncertain(parent.owner());
    }
    fail(107)
}

fn thread() -> usize {
    (unsafe { nn::os::GetCurrentThread() }) as usize
}

unsafe extern "C" fn context_create(context: *mut c_void, version: u32) -> u32 {
    let call: unsafe extern "C" fn(*mut c_void, u32) -> u32 =
        unsafe { std::mem::transmute(original(Site::Context)) };
    let Ok(parent) = websocket_client() else {
        return SSL_ERROR;
    };
    let Some(parent) = parent else {
        return unsafe { call(context, version) };
    };
    let Ok(permit) = REGISTRY.io(parent) else {
        return SSL_ERROR;
    };
    let Ok(ticket) = REGISTRY.derive(&permit, Handle::TlsContext(context as usize)) else {
        return SSL_ERROR;
    };
    let result = unsafe { call(context, version) };
    if result == 0 {
        WEBSOCKETS.imported_context(thread(), context as usize);
    } else {
        REGISTRY.finished(ticket);
    }
    result
}

unsafe extern "C" fn connection_create(connection: *mut c_void, context: *mut c_void) -> u32 {
    let call: unsafe extern "C" fn(*mut c_void, *mut c_void) -> u32 =
        unsafe { std::mem::transmute(original(Site::Connection)) };
    let Ok(parent) = websocket_client() else {
        return SSL_ERROR;
    };
    let Some(parent) = parent else {
        return unsafe { call(connection, context) };
    };
    let Ok(Some(context_ticket)) = REGISTRY.lookup(Handle::TlsContext(context as usize)) else {
        return SSL_ERROR;
    };
    let Ok(_context) = REGISTRY.io_child(context_ticket, parent) else {
        return SSL_ERROR;
    };
    let Ok(permit) = REGISTRY.io(parent) else {
        return SSL_ERROR;
    };
    let Ok(ticket) = REGISTRY.derive(&permit, Handle::TlsConnection(connection as usize)) else {
        return SSL_ERROR;
    };
    let result = unsafe { call(connection, context) };
    if result == 0 {
        WEBSOCKETS.create_connection(thread(), context as usize, connection as usize);
    } else {
        REGISTRY.finished(ticket);
    }
    result
}

unsafe extern "C" fn connection_bind(connection: *mut c_void, fd: i32) -> u32 {
    let call: unsafe extern "C" fn(*mut c_void, i32) -> u32 =
        unsafe { std::mem::transmute(original(Site::Bind)) };
    let Ok(ticket) = REGISTRY.lookup(Handle::TlsConnection(connection as usize)) else {
        return SSL_ERROR;
    };
    let Ok(parent) = websocket_client() else {
        return SSL_ERROR;
    };
    let (Some(ticket), Some(parent)) = (ticket, parent) else {
        if parent.is_none() && REGISTRY.unowned_tls_bind(connection as usize, fd) {
            return unsafe { call(connection, fd) };
        }
        return SSL_ERROR;
    };
    if !WEBSOCKETS.owns_connection(thread(), connection as usize) {
        return SSL_ERROR;
    }
    let Ok(Some(curl)) = tls_connection(connection as usize) else {
        return SSL_ERROR;
    };
    if curl.client != parent {
        return SSL_ERROR;
    }
    let Ok(Some(fd)) = REGISTRY.lookup(Handle::Fd(fd)) else {
        return SSL_ERROR;
    };
    let Ok(conn_permit) = REGISTRY.setup(ticket) else {
        return SSL_ERROR;
    };
    let Ok(fd_permit) = REGISTRY.io_child(fd, parent) else {
        return SSL_ERROR;
    };
    let Handle::Fd(raw) = fd.handle() else {
        return SSL_ERROR;
    };
    let result = unsafe { call(connection, raw) };
    if result == 0 && REGISTRY.bind_tls(&conn_permit, &fd_permit).is_err() {
        REGISTRY.uncertain(ticket.owner());
        return SSL_ERROR;
    }
    result
}

type Handshake = unsafe extern "C" fn(*mut c_void, *mut u32, *mut u32) -> u32;

macro_rules! with_caller {
    ($entry:ident, $dispatch:ident, $register:literal) => {
        #[unsafe(naked)]
        unsafe extern "C" fn $entry() {
            core::arch::naked_asm!($register, "b {dispatch}", dispatch = sym $dispatch);
        }
    };
}

with_caller!(handshake_entry, handshake, "mov x3, x30");
with_caller!(ssl_read_entry, ssl_read, "mov x4, x30");
with_caller!(ssl_write_entry, ssl_write, "mov x4, x30");
#[unsafe(naked)]
unsafe extern "C" fn destroy_context_entry() {
    core::arch::naked_asm!("mov x1, x30", "mov x2, x19", "b {dispatch}", dispatch=sym destroy_context);
}
with_caller!(destroy_connection_entry, destroy_connection, "mov x1, x30");

unsafe extern "C" fn handshake(
    conn: *mut c_void,
    size: *mut u32,
    count: *mut u32,
    caller: usize,
) -> u32 {
    let call: Handshake = unsafe { std::mem::transmute(original(Site::Handshake)) };
    let permit = match tls_io(conn as usize, caller, &[0x26670]) {
        Ok(permit) => permit,
        Err(refused) => return refused.native_tls_result(),
    };
    let certificate = permit.as_ref().and_then(|p| p.tls_certificate(conn as usize));
    unsafe { fixed_tls::handshake(call, conn, size, count, certificate) }
}

unsafe extern "C" fn ssl_read(
    conn: *mut c_void,
    out: *mut c_void,
    count: *mut u32,
    len: u32,
    caller: usize,
) -> u32 {
    let call: unsafe extern "C" fn(*mut c_void, *mut c_void, *mut u32, u32) -> u32 =
        unsafe { std::mem::transmute(original(Site::Read)) };
    let _permit = match tls_io(conn as usize, caller, &[0x26f38]) {
        Ok(permit) => permit,
        Err(refused) => return refused.native_tls_result(),
    };
    unsafe { call(conn, out, count, len) }
}

unsafe extern "C" fn ssl_write(
    conn: *mut c_void,
    data: *const c_void,
    count: *mut u32,
    len: u32,
    caller: usize,
) -> u32 {
    let call: unsafe extern "C" fn(*mut c_void, *const c_void, *mut u32, u32) -> u32 =
        unsafe { std::mem::transmute(original(Site::Write)) };
    let permit = match tls_io(conn as usize, caller, &[0x2700c]) {
        Ok(permit) => permit,
        Err(refused) => return refused.native_tls_result(),
    };
    // The connection's owner decides the station rewrite: data frames leave on whichever NEX
    // thread sends (Main+0x223d90 → curl_easy_send), not inside the WebSocket run.
    let owner = permit.as_ref().map(|permit| permit.owner());
    if let Some(rc) = unsafe { fixed_tls::pando_write(call, conn, data, count, len, owner) } { return rc; }
    unsafe { call(conn, data, count, len) }
}

pub(super) fn note_close(fd: i32, connection: usize, frame: usize) {
    let Ok(Some(ticket)) = REGISTRY.lookup(Handle::Fd(fd)) else {
        return;
    };
    let Ok(mut curls) = CURLS.try_lock() else {
        return;
    };
    if let Some(curl) = curls
        .iter_mut()
        .flatten()
        .find(|c| connection != 0 && c.connection == connection)
    {
        curl.closing = Some((ticket, thread(), frame));
    }
}

/// Native closes and TLS destroys this plugin refused without making the
/// native call, so the object stays open: [close, destroy] x [busy, unowned,
/// registry]. Hooks only add; the editor thread prints and clears.
static UNCLOSED: [AtomicU32; 6] = [const { AtomicU32::new(0) }; 6];
const BUSY: usize = 0;
const UNOWNED: usize = 1;
const REGISTRY_REFUSED: usize = 2;

fn unclosed(destroy: bool, reason: usize) {
    UNCLOSED[usize::from(destroy) * 3 + reason].fetch_add(1, Ordering::Relaxed);
}

fn unclosed_by(destroy: bool, refused: Error) {
    unclosed(destroy, if refused == Error::Busy { BUSY } else { REGISTRY_REFUSED });
}

pub(super) fn report_unclosed() {
    let n = UNCLOSED.each_ref().map(|count| count.swap(0, Ordering::Relaxed));
    super::super::super::event(&format!(
        "Online close skipped: close busy {} unowned {} registry {}; destroy busy {} unowned {} registry {}",
        n[0], n[1], n[2], n[3], n[4], n[5]
    ));
}

pub(super) fn close_fd(fd: i32, caller: usize, frame: usize, call: impl FnOnce() -> i32) -> i32 {
    let ticket = match REGISTRY.lookup(Handle::Fd(fd)) {
        Ok(None) => return call(),
        Ok(Some(ticket)) => ticket,
        Err(refused) => {
            unclosed_by(false, refused);
            return fail(107);
        }
    };
    let parent = match sdk_site(caller) {
        Some(0x36ac) => {
            let Ok(mut curls) = CURLS.try_lock() else {
                unclosed(false, BUSY);
                return fail(107);
            };
            let current = Some((ticket, thread(), frame));
            let Some(curl) = curls.iter_mut().flatten().find(|c| c.closing == current) else {
                unclosed(false, UNOWNED);
                return fail(107);
            };
            curl.closing = None;
            Some(curl.client)
        }
        // Retry/error branches may close under the original synchronous
        // worker. A call on an unrelated thread has no such authority.
        Some(0x3220 | 0x33c0 | 0x34f0 | 0x3564 | 0x3a40 | 0x3cac | 0x3f00 | 0x411c) => {
            super::captured_client()
        }
        _ => None,
    };
    let Some(parent) = parent else {
        unclosed(false, UNOWNED);
        return fail(107);
    };
    // Another thread's I/O or a held table never keeps the close from being made.
    let close = match REGISTRY.close_by_game(ticket, Some(parent)) {
        Ok(close) => close,
        Err(refused) => {
            unclosed_by(false, refused);
            return fail(107);
        }
    };
    let result = call();
    close.finish(result == 0);
    result
}

fn destroy(
    site: Site,
    ptr: *mut c_void,
    handle: Handle,
    resource: Resource,
    caller: usize,
    native_owner: usize,
) -> u32 {
    let call: unsafe extern "C" fn(*mut c_void) -> u32 =
        unsafe { std::mem::transmute(original(site)) };
    let reservation = match REGISTRY.lookup(handle) {
        Ok(None) => None,
        Ok(Some(ticket)) => {
            let curl = match tls_connection(ptr as usize) {
                Ok(curl) => curl,
                Err(refused) => {
                    unclosed_by(true, refused);
                    return SSL_ERROR;
                }
            };
            let parent = match (handle, sdk_site(caller)) {
                (Handle::TlsConnection(_), Some(0x26c5c | 0x26da4)) => curl.map(|c| c.client),
                (Handle::TlsContext(_), Some(0x26978 | 0x26cd8 | 0x26e14)) => {
                    super::captured_client().or_else(|| context_cleanup_owner(native_owner))
                }
                _ => None,
            };
            let Some(parent) = parent else {
                unclosed(true, UNOWNED);
                return SSL_ERROR;
            };
            match REGISTRY.close_by_game(ticket, Some(parent)) {
                Ok(close) => Some(close),
                Err(refused) => {
                    unclosed_by(true, refused);
                    return SSL_ERROR;
                }
            }
        }
        Err(refused) => {
            unclosed_by(true, refused);
            return SSL_ERROR;
        }
    };
    let result = unsafe { fixed_tls::destroy(call, ptr, resource) };
    if let Some(close) = reservation {
        close.finish(result == 0);
    }
    result
}

fn context_cleanup_owner(row: usize) -> Option<Ticket> {
    let curls = CURLS.try_lock().ok()?;
    curls
        .iter()
        .flatten()
        .find(|c| c.connection != 0 && matches!(row.checked_sub(c.connection), Some(0 | 0x120)))
        .map(|c| c.client)
}

unsafe extern "C" fn destroy_context(ptr: *mut c_void, caller: usize, native_owner: usize) -> u32 {
    destroy(
        Site::DestroyContext,
        ptr,
        Handle::TlsContext(ptr as usize),
        Resource::Context(ptr as usize),
        caller,
        native_owner,
    )
}

unsafe extern "C" fn destroy_connection(ptr: *mut c_void, caller: usize) -> u32 {
    destroy(
        Site::DestroyConnection,
        ptr,
        Handle::TlsConnection(ptr as usize),
        Resource::Connection(ptr as usize),
        caller,
        0,
    )
}
