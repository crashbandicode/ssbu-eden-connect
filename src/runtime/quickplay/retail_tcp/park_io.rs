//! Final native TCP and SSL boundaries for the same service generation as the runnable.
use super::{
    connect_owned, fail, fixed_tls, get_errno, live_owner, retail_udp, service_scope,
    websocket_client, BoundService, Resource, RETAIL, WEBSOCKETS,
};
use crate::{
    imports,
    relay::park_transport::{Handle, IoPermit, Ticket, REGISTRY},
};
use skyline::{hooks::InlineCtx, libc, nn, patching::Patch};
use std::{
    ffi::c_void,
    sync::{Mutex, OnceLock},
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

#[derive(Clone, Copy)]
struct NativeConnect {
    device: usize,
    fd: Ticket,
    running: bool,
}

static NATIVE_CONNECTS: Mutex<[Option<NativeConnect>; 4]> = Mutex::new([None; 4]);

pub(super) fn native_connects_drained(bound: BoundService) -> bool {
    NATIVE_CONNECTS
        .try_lock()
        .is_ok_and(|jobs| jobs.iter().flatten().all(|job| job.fd.owner() != bound))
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
    let Ok(mut jobs) = NATIVE_CONNECTS.try_lock() else {
        return;
    };
    if jobs.iter().flatten().any(|job| job.device == device) {
        return;
    }
    let Some(slot) = jobs.iter_mut().find(|slot| slot.is_none()) else {
        return;
    };
    *slot = Some(NativeConnect {
        device,
        fd: ticket,
        running: false,
    });
    ctx.registers[8].set_x(run_native_connect as *const () as u64);
}

#[skyline::hook(offset = 0x1bdcd8, inline)]
unsafe fn ssc_park_native_connect_started(ctx: &mut InlineCtx) {
    if ctx.registers[0].x() as u32 != 0 {
        return;
    }
    let device = ctx.registers[19].x() as usize;
    if let Ok(mut jobs) = NATIVE_CONNECTS.try_lock() {
        if let Some(slot) = jobs
            .iter_mut()
            .find(|slot| slot.is_some_and(|job| job.device == device && !job.running))
        {
            *slot = None;
        }
    }
}

unsafe extern "C" fn reject_native_connect(_: usize, _: usize) -> i32 {
    107
}

unsafe extern "C" fn run_native_connect(_: usize, device: usize) -> i32 {
    let Some(retail) = RETAIL.get() else {
        return 107;
    };
    let ticket = {
        let Ok(mut jobs) = NATIVE_CONNECTS.try_lock() else {
            return 107;
        };
        let Some(job) = jobs
            .iter_mut()
            .flatten()
            .find(|job| job.device == device && !job.running)
        else {
            return 107;
        };
        job.running = true;
        job.fd
    };
    let result = match ticket.handle() {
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
    };
    if let Ok(mut jobs) = NATIVE_CONNECTS.try_lock() {
        if let Some(slot) = jobs.iter_mut().find(|slot| {
            slot.is_some_and(|job| job.device == device && job.fd == ticket && job.running)
        }) {
            *slot = None;
        }
    }
    result
}

fn original(site: Site) -> usize {
    ORIGINALS.get().expect("qualified park imports")[site as usize]
}

pub(super) fn retire(ticket: Ticket) {
    if let Ok(close) = REGISTRY.begin_close(ticket) {
        close.finish(true);
    }
}

// A WebSocket may publish a live cURL transport and return before a later
// native send or destructor. Keep its concrete connectdata and exact tickets
// until native easy cleanup. The original cURL calls are synchronous.
#[derive(Clone, Copy)]
struct Curl {
    client: Ticket,
    connection: usize,
    fd: Ticket,
    closing: Option<(Ticket, usize, usize)>,
}

static CURLS: Mutex<[Option<Curl>; 4]> = Mutex::new([None; 4]);

pub(super) fn finish_unstarted(client: usize, key: super::websockets::ServiceKey) {
    if let Ok(Some(ticket)) = REGISTRY.lookup(Handle::Client(client)) {
        if key == super::websockets::ServiceKey::new(ticket.owner()) {
            retire(ticket);
        }
    }
}

pub(super) fn finish_run(client: Ticket) {
    if CURLS
        .try_lock()
        .is_ok_and(|curls| !curls.iter().flatten().any(|c| c.client == client))
    {
        retire(client);
    }
}

pub(super) fn finish_easy(client: usize) {
    let Ok(mut curls) = CURLS.try_lock() else {
        return;
    };
    let Some(index) = curls
        .iter()
        .position(|entry| entry.is_some_and(|c| c.client.handle() == Handle::Client(client)))
    else {
        return;
    };
    if let Some(curl) = curls[index].take() {
        retire(curl.client);
    }
}

pub(super) fn connect_fd(
    parent: Ticket,
    connection: usize,
    fd: i32,
) -> Result<IoPermit<'static>, ()> {
    if connection == 0 {
        return Err(());
    }
    let parent_permit = REGISTRY.io(parent).map_err(|_| ())?;
    let ticket = match REGISTRY.lookup(Handle::Fd(fd)).map_err(|_| ())? {
        Some(ticket) => ticket,
        None => REGISTRY
            .derive(&parent_permit, Handle::Fd(fd))
            .map_err(|_| ())?,
    };
    let permit = REGISTRY.io_child(ticket, parent).map_err(|_| ())?;
    let mut curls = CURLS.try_lock().map_err(|_| ())?;
    if !curls
        .iter()
        .flatten()
        .any(|c| c.client == parent && c.connection == connection && c.fd == ticket)
    {
        // A native alias cannot borrow a different parent's ticket.
        if curls
            .iter()
            .flatten()
            .any(|c| c.client == parent || c.connection == connection)
        {
            return Err(());
        }
        let slot = curls.iter_mut().find(|entry| entry.is_none()).ok_or(())?;
        *slot = Some(Curl {
            client: parent,
            connection,
            fd: ticket,
            closing: None,
        });
    }
    Ok(permit)
}

fn curl_connection(connection: usize) -> Result<Option<Curl>, ()> {
    let curls = CURLS.try_lock().map_err(|_| ())?;
    Ok(curls
        .iter()
        .flatten()
        .copied()
        .find(|c| c.connection == connection))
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

fn curl_io(fd: i32, connection: usize, caller: usize) -> Result<Option<IoPermit<'static>>, ()> {
    let ticket = REGISTRY.lookup(Handle::Fd(fd)).map_err(|_| ())?;
    if matches!(sdk_site(caller), Some(0x16234 | 0x16300)) {
        if let Some(curl) = curl_connection(connection)? {
            return REGISTRY
                .io_child(ticket.ok_or(())?, curl.client)
                .map(Some)
                .map_err(|_| ());
        }
    }
    if unowned(ticket) {
        Ok(None)
    } else {
        Err(())
    }
}

fn tls_connection(connection: usize) -> Result<Option<Curl>, ()> {
    let curls = CURLS.try_lock().map_err(|_| ())?;
    Ok(curls
        .iter()
        .flatten()
        .copied()
        .find(|c| matches!(connection.checked_sub(c.connection), Some(0x2a0 | 0x3c0))))
}

fn tls_io(
    connection: usize,
    caller: usize,
    sites: &[usize],
) -> Result<Option<IoPermit<'static>>, ()> {
    let ticket = REGISTRY
        .lookup(Handle::TlsConnection(connection))
        .map_err(|_| ())?;
    if sdk_site(caller).is_some_and(|site| sites.contains(&site)) {
        if let Some(curl) = tls_connection(connection)? {
            let tls = ticket.ok_or(())?;
            if tls.owner() != curl.client.owner() {
                return Err(());
            }
            // io_child pins the exact fd incarnation successfully bound by
            // the SDK, including when that fd was derived by F_DUPFD.
            return REGISTRY
                .io_child(tls, curl.client)
                .map(Some)
                .map_err(|_| ());
        }
    }
    if unowned(ticket) {
        Ok(None)
    } else {
        Err(())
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
        let Some(ticket) = retail_udp::device_ticket(fd, device) else {
            return fail(107) as isize;
        };
        let Ok(_permit) = REGISTRY.io(ticket) else {
            return fail(107) as isize;
        };
        return unsafe { call(fd, buf, len, flags) };
    }
    let Ok(ticket) = REGISTRY.lookup(Handle::Fd(fd)) else {
        return fail(107) as isize;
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
    let Ok(_permit) = curl_io(fd, connection, caller) else {
        return fail(107) as isize;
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
        retire(ticket);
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
        retire(ticket);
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
        if ticket.is_none() && parent.is_none() {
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
    let Ok(_permit) = tls_io(conn as usize, caller, &[0x26670]) else {
        return SSL_ERROR;
    };
    unsafe { fixed_tls::handshake(call, conn, size, count) }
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
    let Ok(_permit) = tls_io(conn as usize, caller, &[0x26f38]) else {
        return SSL_ERROR;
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
    let Ok(_permit) = tls_io(conn as usize, caller, &[0x2700c]) else {
        return SSL_ERROR;
    };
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
        .find(|c| c.connection == connection)
    {
        curl.closing = Some((ticket, thread(), frame));
    }
}

pub(super) fn close_fd(fd: i32, caller: usize, frame: usize, call: impl FnOnce() -> i32) -> i32 {
    let ticket = match REGISTRY.lookup(Handle::Fd(fd)) {
        Ok(None) => return call(),
        Ok(Some(ticket)) => ticket,
        Err(_) => return fail(107),
    };
    let parent = match sdk_site(caller) {
        Some(0x36ac) => {
            let Ok(mut curls) = CURLS.try_lock() else {
                return fail(107);
            };
            let current = Some((ticket, thread(), frame));
            let Some(curl) = curls.iter_mut().flatten().find(|c| c.closing == current) else {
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
        return fail(107);
    };
    let Ok(close) = REGISTRY.begin_close_child(ticket, parent) else {
        return fail(107);
    };
    let result = call();
    close.finish(result == 0);
    if result != 0 {
        REGISTRY.uncertain(ticket.owner());
    }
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
            let Ok(curl) = tls_connection(ptr as usize) else {
                return SSL_ERROR;
            };
            let parent = match (handle, sdk_site(caller)) {
                (Handle::TlsConnection(_), Some(0x26c5c | 0x26da4)) => curl.map(|c| c.client),
                (Handle::TlsContext(_), Some(0x26978 | 0x26cd8 | 0x26e14)) => {
                    super::captured_client().or_else(|| context_cleanup_owner(native_owner))
                }
                _ => None,
            };
            let Some(parent) = parent else {
                return SSL_ERROR;
            };
            let Ok(close) = REGISTRY.begin_close_child(ticket, parent) else {
                return SSL_ERROR;
            };
            Some((ticket, close))
        }
        Err(_) => return SSL_ERROR,
    };
    let result = unsafe { fixed_tls::destroy(call, ptr, resource) };
    if let Some((ticket, close)) = reservation {
        close.finish(result == 0);
        if result != 0 {
            REGISTRY.uncertain(ticket.owner());
        }
    }
    result
}

fn context_cleanup_owner(row: usize) -> Option<Ticket> {
    let curls = CURLS.try_lock().ok()?;
    curls
        .iter()
        .flatten()
        .find(|c| matches!(row.checked_sub(c.connection), Some(0 | 0x120)))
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
