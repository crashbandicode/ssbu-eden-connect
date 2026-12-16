//! The retail SSL backend keeps ownership of its C++ context and connection.
//! Only a running fixed-service WebSocket may import the visit CA or use its
//! certificate name. Stock and mock requests keep their original SDK calls.
use super::{
    current_websocket, fixed_names, BoundService, InlineCtx, ServiceScope, RETAIL, WEBSOCKETS,
};
use crate::{
    imports,
    runtime::{https_probe::sdk, quickplay::account},
};
use skyline::{nn, patching::Patch};
use std::{
    ffi::{c_char, c_void},
    net::SocketAddrV4,
    sync::OnceLock,
};

const HOST: imports::Import = imports::Import {
    plt: 0x39c0450,
    slot: 0x529f108,
    symbol: c"nnsslConnectionSetHostName",
};
const HANDSHAKE: imports::Import = imports::Import {
    plt: 0x39c0400,
    slot: 0x529f0e0,
    symbol: c"nnsslConnectionDoHandshakeWithCertBuffer",
};
const DESTROY_CTX: imports::Import = imports::Import {
    plt: 0x39c0480, slot: 0x529f120, symbol: c"nnsslContextDestroy",
};
const DESTROY_CONN: imports::Import = imports::Import {
    plt: 0x39c04b0, slot: 0x529f138, symbol: c"nnsslConnectionDestroy",
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Resource { Socket(i32), Context(usize), Connection(usize) }

// The runnable may return before native curl cleans up its socket and TLS
// objects. Only success from the original close/destroy removes that object.
// Four native WebSocket runnables each use a socket, context and connection.
const RESOURCE_SLOTS: usize = 4 * 3;
const FREE: u8 = 0;
const LIVE: u8 = 1;
const CLOSING: u8 = 2;
use std::sync::atomic::{AtomicU8, Ordering::{Acquire, Release}};
static STATES: [AtomicU8; RESOURCE_SLOTS] = [const { AtomicU8::new(FREE) }; RESOURCE_SLOTS];
type ResourceOwner = (BoundService, usize, Resource);
static OWNERS: std::sync::Mutex<[Option<ResourceOwner>; RESOURCE_SLOTS]> =
    std::sync::Mutex::new([None; RESOURCE_SLOTS]);

pub(super) fn track(bound: BoundService, client: usize, resource: Resource) -> bool {
    let Ok(mut owners) = OWNERS.try_lock() else { return false };
    let mut empty = None;
    for (i, owner) in owners.iter().enumerate() {
        let state = STATES[i].load(Acquire);
        if state == FREE {
            empty.get_or_insert(i);
        } else if let Some((old, job, id)) = owner {
            if *id == resource { return state == LIVE && (*old, *job) == (bound, client); }
        }
    }
    let Some(i) = empty else { return false };
    owners[i] = Some((bound, client, resource));
    STATES[i].store(LIVE, Release);
    true
}

// Reserve through the SDK call. Completion needs only the stable slot index.
pub(super) fn begin_close(resource: Resource) -> Result<Option<usize>, ()> {
    if STATES.iter().all(|state| state.load(Acquire) == FREE) { return Ok(None); }
    let owners = OWNERS.try_lock().map_err(|_| ())?;
    for (i, owner) in owners.iter().enumerate() {
        let state = STATES[i].load(Acquire);
        if state == FREE || !owner.is_some_and(|(_, _, id)| id == resource) { continue; }
        if state != LIVE { return Err(()); }
        STATES[i].store(CLOSING, Release);
        return Ok(Some(i));
    }
    Ok(None)
}

pub(super) fn finish_close(slot: Option<usize>, success: bool) {
    if let Some(i) = slot { STATES[i].store(if success { FREE } else { LIVE }, Release); }
}

pub(super) fn drained(bound: BoundService) -> bool {
    OWNERS.try_lock().is_ok_and(|owners| owners.iter().enumerate().all(|(i, owner)|
        STATES[i].load(Acquire) == FREE || !owner.is_some_and(|(b, _, _)| b == bound)))
}

type Destroy = unsafe extern "C" fn(*mut c_void) -> u32;
static ORIGINAL_DESTROY_CONTEXT: OnceLock<Destroy> = OnceLock::new();
static ORIGINAL_DESTROY_CONNECTION: OnceLock<Destroy> = OnceLock::new();

unsafe fn destroy(original: &OnceLock<Destroy>, pointer: *mut c_void, resource: Resource) -> u32 {
    let Some(call) = original.get() else { return SSL_ERROR };
    if !crate::runtime::quickplay::private_selected_this_boot() { return unsafe { call(pointer) }; }
    let Ok(ticket) = begin_close(resource) else { return SSL_ERROR };
    let result = unsafe { call(pointer) };
    finish_close(ticket, result == 0);
    result
}
unsafe extern "C" fn destroy_context(ctx: *mut c_void) -> u32 {
    unsafe { destroy(&ORIGINAL_DESTROY_CONTEXT, ctx, Resource::Context(ctx as usize)) }
}
unsafe extern "C" fn destroy_connection(conn: *mut c_void) -> u32 {
    unsafe { destroy(&ORIGINAL_DESTROY_CONNECTION, conn, Resource::Connection(conn as usize)) }
}

const STOCK_CONTEXT: usize = 0x225d30;
const CURL_CERT_ERROR: u32 = 58;
// An SSL failure handled by the guarded retail error path at Main+0x26b58.
const SSL_ERROR: u32 = 0xbca7b;
type ContextCallback = unsafe extern "C" fn(usize, *mut c_void, usize) -> u32;
type SetName = unsafe extern "C" fn(*mut c_void, *const c_char, u32) -> u32;
type Handshake = unsafe extern "C" fn(*mut c_void, *mut u32, *mut u32) -> u32;
static ORIGINAL_HANDSHAKE: OnceLock<Handshake> = OnceLock::new();
static ORIGINAL_NAME: OnceLock<SetName> = OnceLock::new();

fn thread() -> usize {
    (unsafe { nn::os::GetCurrentThread() }) as usize
}

struct Client {
    bound: BoundService,
    userdata: usize,
    fd: i32,
    peer: SocketAddrV4,
}

fn client() -> Option<Client> {
    let bound = fixed_names::selected()?;
    let (key, userdata) = current_websocket()?;
    if !key.matches(ServiceScope::Private(bound)) {
        return None;
    }
    // Title SOCKOPTFUNCTION records the SDK descriptor at userdata+8.
    let fd = unsafe { ((userdata + 8) as *const i32).read() };
    let peer = sdk::peer_addr(fd).ok()?;
    Some(Client {
        bound,
        userdata,
        fd,
        peer,
    })
}

fn fixed_worker() -> bool {
    current_websocket().is_some_and(|(key, _)| key.fixed())
}

unsafe extern "C" fn reject_context(_: usize, _: *mut c_void, _: usize) -> u32 {
    CURL_CERT_ERROR
}

#[skyline::hook(offset = 0x224604, inline)]
unsafe fn context_option(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if fixed_names::selected().is_none() {
        return;
    }
    let expected = RETAIL.get().map(|r| r.base + STOCK_CONTEXT);
    let callback: ContextCallback = if Some(ctx.registers[2].x() as usize) == expected {
        private_context
    } else {
        reject_context
    };
    ctx.registers[2].set_x(callback as *const () as u64);
}

unsafe extern "C" fn private_context(easy: usize, ctx: *mut c_void, userdata: usize) -> u32 {
    WEBSOCKETS.imported_context(thread(), 0);
    let Some(client) = client() else {
        return CURL_CERT_ERROR;
    };
    if userdata != client.userdata
        || ctx.is_null()
        || easy == 0
        || unsafe { (userdata as *const usize).read() } != easy
    {
        return CURL_CERT_ERROR;
    }
    let ca_span = (userdata + 0x120) as *const usize;
    if unsafe { ca_span.read() != ca_span.add(1).read() } {
        return CURL_CERT_ERROR;
    }
    let Some(anchor) =
        account::with_companion(client.bound, |v| v.stream_anchor(client.bound, client.peer))
    else {
        return CURL_CERT_ERROR;
    };
    let Some(retail) = RETAIL.get() else {
        return CURL_CERT_ERROR;
    };
    let create: ContextCallback = unsafe { std::mem::transmute(retail.base + STOCK_CONTEXT) };
    let rc = unsafe { create(easy, ctx, userdata) };
    if rc != 0 {
        return rc;
    }
    if !track(client.bound, client.userdata, Resource::Context(ctx as usize))
        || unsafe { sdk::import_retail_ca(ctx, &anchor) }.is_err()
        || fixed_names::selected() != Some(client.bound)
        || !WEBSOCKETS.imported_context(thread(), ctx as usize)
    {
        return CURL_CERT_ERROR;
    }
    0
}

#[skyline::hook(offset = 0x26728, inline)]
unsafe fn create_connection(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if fixed_worker() {
        WEBSOCKETS.create_connection(
            thread(),
            ctx.registers[1].x() as usize,
            ctx.registers[0].x() as usize,
        );
    }
}

#[skyline::hook(offset = 0x26774, inline)]
unsafe fn bind_socket(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if fixed_worker() && !client().is_some_and(|c| c.fd == ctx.registers[1].x() as i32) {
        WEBSOCKETS.imported_context(thread(), 0);
    }
}

unsafe extern "C" fn set_name(conn: *mut c_void, name: *const c_char, len: u32) -> u32 {
    let Some(original) = ORIGINAL_NAME.get() else {
        return SSL_ERROR;
    };
    if !crate::runtime::quickplay::private_selected_this_boot() || !fixed_worker() && fixed_names::selected().is_none() {
        return unsafe { original(conn, name, len) };
    }
    let Some(client) = client() else {
        return SSL_ERROR;
    };
    if name.is_null()
        || len == 0
        || len > 254
        || !WEBSOCKETS.owns_connection(thread(), conn as usize)
    {
        return SSL_ERROR;
    }
    if !track(client.bound, client.userdata, Resource::Connection(conn as usize)) { return SSL_ERROR; }
    let bytes = unsafe { std::slice::from_raw_parts(name.cast::<u8>(), len as usize) };
    let Ok(host) = std::str::from_utf8(bytes) else {
        return SSL_ERROR;
    };
    // The SDK copies the name synchronously. Keep a bounded stack copy alive
    // through that call, even if withdrawal releases the route in the meantime.
    let mut local_name = [0u8; 255];
    let Some(size) = account::with_companion(client.bound, |v| {
        let cert_name = v
            .verification_name(client.bound, client.peer, host)?
            .to_bytes_with_nul();
        local_name
            .get_mut(..cert_name.len())?
            .copy_from_slice(cert_name);
        Some((cert_name.len() - 1) as u32)
    }) else {
        return SSL_ERROR;
    };
    unsafe { original(conn, local_name.as_ptr().cast(), size) }
}

#[skyline::hook(offset = 0x267bc, inline)]
unsafe fn default_verify(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if fixed_worker() {
        ctx.registers[2].set_x(0);
    }
}

#[skyline::hook(offset = 0x267f8, inline)]
unsafe fn verify_mask(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if fixed_worker() {
        ctx.registers[1].set_x(7);
    }
}

#[skyline::hook(offset = 0x26814, inline)]
unsafe fn resumption(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if fixed_worker() {
        ctx.registers[1].set_x(0);
    }
}

unsafe extern "C" fn handshake(conn: *mut c_void, size: *mut u32, count: *mut u32) -> u32 {
    if !crate::runtime::quickplay::private_selected_this_boot() || !fixed_worker() && fixed_names::selected().is_none() {
        return ORIGINAL_HANDSHAKE.get().map_or(SSL_ERROR, |original| unsafe { original(conn, size, count) });
    }
    let Some(client) = client() else { return SSL_ERROR };
    if !WEBSOCKETS.owns_connection(thread(), conn as usize) { return SSL_ERROR; }
    let Some(pin) = account::with_companion(client.bound, |v| v.leaf_digest(client.bound, client.peer))
        else { return SSL_ERROR };
    unsafe { sdk::retail_pinned_handshake(conn, size, count, &pin) }
}

#[skyline::hook(offset = 0x26670, inline)]
unsafe fn handshake_result(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if !fixed_worker() || ctx.registers[0].x() as u32 != 0 {
        return;
    }
    let live = WEBSOCKETS.owns_connection(thread(), ctx.registers[22].x() as usize)
        && client().is_some_and(|c| {
            account::with_companion(c.bound, |v| v.stream_anchor(c.bound, c.peer).map(|_| ()))
                .is_some()
        });
    if !live {
        ctx.registers[0].set_x(u64::from(SSL_ERROR));
    }
}

pub(super) fn install(base: usize) -> bool {
    if OWNERS.lock().is_err() { return false; }
    for (import, original, hook) in [
        (&DESTROY_CTX, &ORIGINAL_DESTROY_CONTEXT, destroy_context as Destroy),
        (&DESTROY_CONN, &ORIGINAL_DESTROY_CONNECTION, destroy_connection as Destroy),
    ] {
        let Ok((sdk, previous)) = imports::qualify(import) else { return false };
        if original.set(unsafe { std::mem::transmute::<usize, Destroy>(sdk) }).is_err()
            || unsafe { ((base + import.slot) as *const usize).read_volatile() } != previous
            || Patch::in_text(import.slot).data(hook as usize).is_err() { return false; }
    }
    let Ok((sdk, previous)) = imports::qualify(&HOST) else {
        return false;
    };
    let Ok((handshake_sdk, previous_handshake)) = imports::qualify(&HANDSHAKE) else { return false };
    if ORIGINAL_HANDSHAKE.set(unsafe { std::mem::transmute::<usize, Handshake>(handshake_sdk) }).is_err()
        || unsafe { ((base + HANDSHAKE.slot) as *const usize).read_volatile() } != previous_handshake
        || Patch::in_text(HANDSHAKE.slot).data(handshake as *const () as usize).is_err()
    { return false; }
    if ORIGINAL_NAME
        .set(unsafe { std::mem::transmute::<usize, SetName>(sdk) })
        .is_err()
        || unsafe { ((base + HOST.slot) as *const usize).read_volatile() } != previous
        || Patch::in_text(HOST.slot)
            .data(set_name as *const () as usize)
            .is_err()
    {
        return false;
    }
    skyline::install_hooks!(
        context_option,
        create_connection,
        bind_socket,
        default_verify,
        verify_mask,
        resumption,
        handshake_result
    );
    true
}
