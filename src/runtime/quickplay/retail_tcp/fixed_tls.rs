//! The retail SSL backend keeps ownership of its C++ context and connection.
//! Only a running fixed-service WebSocket may import the visit CA or use its
//! certificate name. Stock and mock requests keep their original SDK calls.
//! A Pando visit's WebSocket (`pando_worker`) gets the OpenSmash shape (H1/Pando-HW): Pando's
//! root imported into its stock context, the auth name, PeerCa|HostName|DateCheck, then the key
//! pin (`console_tls::PANDO_TLS`); its socket is tracked at connect.
use super::{
    current_websocket, fixed_names, BoundService, InlineCtx, ServiceScope, RETAIL, WEBSOCKETS,
};
use crate::{
    imports,
    relay::quickplay::pando::console_tls::{Name, PANDO_TLS},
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
pub(super) unsafe fn destroy(call: Destroy, pointer: *mut c_void, resource: Resource) -> u32 {
    let Ok(ticket) = begin_close(resource) else { return SSL_ERROR };
    let result = unsafe { call(pointer) };
    finish_close(ticket, result == 0);
    result
}

const STOCK_CONTEXT: usize = 0x225d30;
const CURL_CERT_ERROR: u32 = 58;
// An SSL failure handled by the guarded retail error path at Main+0x26b58.
const SSL_ERROR: u32 = 0xbca7b;
type ContextCallback = unsafe extern "C" fn(usize, *mut c_void, usize) -> u32;
type SetName = unsafe extern "C" fn(*mut c_void, *const c_char, u32) -> u32;
type Handshake = unsafe extern "C" fn(*mut c_void, *mut u32, *mut u32) -> u32;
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

/// The running WebSocket of the live Pando visit, on the station it pinned at start. Its
/// connect reached only that station (`curl_connect`), so this TLS setup is that
/// socket's. R774 / H1: these sockets only get the Pando TLS setup (`PANDO_TLS`); every
/// other TLS setup keeps the title's own options. Atomic reads only.
fn pando_worker() -> bool {
    let thread = thread();
    let bound = fixed_names::pando_selected();
    // The running work's key, when it is that visit's (a key holds service and generation).
    let worker = WEBSOCKETS.current(thread).and_then(|(key, _)| {
        bound.filter(|b| key.pando() && key.matches(ServiceScope::Private(*b)))
    });
    account::pando_clears_verification(bound.map(|b| b.key()), worker.map(|b| b.key()),
        WEBSOCKETS.pinned_station(thread))
}

/// Any running Pando WebSocket on this thread, current station or not: its TLS may have had
/// verification cleared at setup, so its handshake is always key-pinned (P2 C22).
fn pando_websocket() -> bool {
    WEBSOCKETS.current(thread()).is_some_and(|(key, _)| key.pando())
}

/// P2 C22: the same native handshake (the title's own call, with its certificate buffer when it
/// supplied one); then the server certificate's public key must be the Pando host's pinned key,
/// else the handshake fails as a pin mismatch and curl closes the connection. Counted by class
/// (one relaxed add); no lock, no log text. P2 C23: the certificate may arrive on an earlier
/// non-blocking call than the one that succeeds; the verdict is the connection's, written once
/// when the handshake ends. A handshake that never delivered a certificate also fails (no line).
unsafe fn pando_handshake(conn: *mut c_void, size: *mut u32, count: *mut u32, state: &AtomicU8) -> u32 {
    use crate::relay::quickplay::pando::{key_pin::{self, Verdict}, visit::{StreamNote, STREAM_NOTES}};
    let (rc, verdict) = unsafe {
        sdk::retail_checked_handshake(conn, size, count, state, &|der| key_pin::key_pinned(der, crate::https::store::digest))
    };
    // H1/Pando-HW: every ending of the handshake has its own class.
    match verdict {
        Verdict::Pinned => STREAM_NOTES.note(StreamNote::TlsKey),
        Verdict::Mismatch => STREAM_NOTES.note(StreamNote::TlsKeyMismatch),
        Verdict::NoCertificate => STREAM_NOTES.note(StreamNote::TlsNoCertificate),
        Verdict::Failed => STREAM_NOTES.note(StreamNote::TlsHandshake),
        Verdict::Pending => {}
    }
    rc
}

pub(super) type Write = unsafe extern "C" fn(*mut c_void, *const c_void, *mut u32, u32) -> u32;

/// The station rewrite's frame buffers (Ruling 949 C), off every sender's stack.
static STATION_POOL: crate::relay::quickplay::pando::station_rewrite::Pool =
    crate::relay::quickplay::pando::station_rewrite::Pool::new();

/// P2 C22, reference row 8 (eden-nx `ssl/online_nat_rewrite.cpp`): on a connection owned by the
/// selected Pando visit, once the visit's NAT check observed the external address, an outgoing
/// frame whose private `natf` station needs it is sent rewritten (`station_rewrite`); success
/// reports the title's own length, as the reference does. Anything else is None: the caller sends
/// the title's bytes unchanged. Each outcome of a station-carrying frame is counted by class.
/// Buffers from the static `STATION_POOL` only; no lock, no log text.
///
/// ADDENDUM 16:59Z: data frames leave through the WebSocket object's send (Main+0x223d90 →
/// curl_easy_send 0x223e3c / 0x223ecc) on whichever NEX thread sends, after the WebSocket run
/// returned. So the decision is `owner`, the connection owner from the write's own registry
/// permit, never the thread. A partial or merged buffer (after a would-block) is sent unchanged,
/// as in the reference.
pub(super) unsafe fn pando_write(call: Write, conn: *mut c_void, data: *const c_void, count: *mut u32, len: u32,
    owner: Option<crate::relay::quickplay::service::BoundService>) -> Option<u32> {
    use crate::relay::quickplay::pando::{station_rewrite::{self, Skip}, visit::{StreamNote, STREAM_NOTES}};
    if !crate::runtime::quickplay::private_selected_this_boot() || data.is_null() || count.is_null() { return None; }
    let bound = fixed_names::pando_selected()?;
    if owner != Some(bound) { return None; }
    let external = account::pando_external(bound);
    let input = unsafe { std::slice::from_raw_parts(data.cast::<u8>(), len as usize) };
    // Ruling 949 C: the frame buffers come from the static pool, never this thread's stack.
    if !station_rewrite::binary_frame(input) { return None; }
    let Some(mut claim) = STATION_POOL.claim() else {
        STREAM_NOTES.note(StreamNote::NatStationBusy);
        return None;
    };
    let buffers = claim.buffers();
    let written = match station_rewrite::rewrite(input, external, &|local| account::pando_external_port(bound, local), buffers) {
        Ok(written) => written,
        Err(skip) => {
            if let Some(note) = match skip {
                Skip::Other => None,
                Skip::NotOneFrame => Some(StreamNote::NatStationFrame),
                Skip::NoExternal => Some(StreamNote::NatStationExternal),
                Skip::NoStation => Some(StreamNote::NatStationNone),
            } { STREAM_NOTES.note(note); }
            return None;
        }
    };
    let rc = unsafe { call(conn, buffers.out.as_ptr().cast(), count, written as u32) };
    if rc != 0 { return Some(rc); }
    // A prefix of the rebuilt frame has no corresponding offset in the title's input.
    if unsafe { count.read() } != written as u32 {
        unsafe { count.write(0) };
        return Some(SSL_ERROR);
    }
    unsafe { count.write(len) };
    STREAM_NOTES.note(StreamNote::NatStation);
    Some(0)
}

unsafe extern "C" fn reject_context(_: usize, _: *mut c_void, _: usize) -> u32 {
    CURL_CERT_ERROR
}

#[skyline::hook(offset = 0x224604, inline)]
unsafe fn context_option(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    let expected = RETAIL.get().map(|r| r.base + STOCK_CONTEXT);
    if fixed_names::selected().is_none() {
        // H1/Pando-HW: under a Pando visit only the stock callback is swapped, to one that runs
        // the stock callback unchanged and then imports Pando's root, for that visit's own
        // WebSocket only (`pando_context`). Any other callback stays as it is.
        if PANDO_TLS.import_root && fixed_names::pando_selected().is_some()
            && Some(ctx.registers[2].x() as usize) == expected {
            ctx.registers[2].set_x(pando_context as *const () as u64);
        }
        return;
    }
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

/// H1/Pando-HW: the stock context callback, then, only for the live Pando visit's own WebSocket
/// on its pinned station (`pando_worker`), Pando's root imported into that freshly created
/// context. A console verifies the leaf against it (PeerCa|HostName|DateCheck, `PANDO_TLS`).
/// Any other context keeps the stock result unchanged. A failed import closes the connection
/// (curl's certificate error); the root is imported only while its bytes hash to the pin.
unsafe extern "C" fn pando_context(easy: usize, ctx: *mut c_void, userdata: usize) -> u32 {
    use crate::relay::quickplay::pando::{console_tls::{PANDO_ROOT_PEM, PANDO_ROOT_SHA256}, visit::{StreamNote, STREAM_NOTES}};
    let Some(retail) = RETAIL.get() else { return CURL_CERT_ERROR };
    let create: ContextCallback = unsafe { std::mem::transmute(retail.base + STOCK_CONTEXT) };
    let rc = unsafe { create(easy, ctx, userdata) };
    if rc != 0 || !pando_worker() { return rc; }
    // PEM through the import OpenSmash's visit uses: the one form proven on a real Switch.
    if crate::https::store::digest(PANDO_ROOT_PEM) != PANDO_ROOT_SHA256
        || unsafe { sdk::import_retail_ca(ctx, PANDO_ROOT_PEM) }.is_err() {
        STREAM_NOTES.note(StreamNote::TlsRootFailed);
        return CURL_CERT_ERROR;
    }
    STREAM_NOTES.note(StreamNote::TlsRoot);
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
    // H1/Pando-HW: the live Pando visit's own WebSocket on its pinned station sends and verifies
    // the auth name (the name of the CA-chained leaf), whatever the title's URL carried (an
    // IPv4 literal for a Secure stream). Its destination is still only that station.
    if crate::runtime::quickplay::private_selected_this_boot() && PANDO_TLS.name == Name::Auth && pando_worker() {
        use crate::relay::quickplay::pando::{visit::{StreamNote, STREAM_NOTES}, AUTH_NAME};
        let name = AUTH_NAME.to_bytes();
        let rc = unsafe { original(conn, name.as_ptr().cast(), name.len() as u32) };
        if rc != 0 { STREAM_NOTES.note(StreamNote::TlsName); }
        return rc;
    }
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
    } else if pando_worker() {
        ctx.registers[2].set_x(u64::from(PANDO_TLS.skip_default_verify));
    }
}

// The title's SetVerifyOption caller for all of its curl TLS. The fixed visit verifies
// against its imported CA (mask 7); a live Pando visit's own WebSocket verifies against Pando's
// imported root (`PANDO_TLS`, mask 7). Every other connection keeps the title's mask.
#[skyline::hook(offset = 0x267f8, inline)]
unsafe fn verify_mask(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if fixed_worker() {
        ctx.registers[1].set_x(7);
    } else if pando_worker() {
        ctx.registers[1].set_x(u64::from(PANDO_TLS.verify_mask));
        use crate::relay::quickplay::pando::visit::{StreamNote, STREAM_NOTES};
        STREAM_NOTES.note(StreamNote::TlsVerifyAsked);
    }
}

// The title reaches this call only when its SetVerifyOption succeeded (Main+0x26800 → 0x26824
// otherwise), so for a Pando WebSocket it also counts the accepted verify option.
#[skyline::hook(offset = 0x26814, inline)]
unsafe fn resumption(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if fixed_worker() {
        ctx.registers[1].set_x(0);
    } else if pando_worker() {
        ctx.registers[1].set_x(0);
        use crate::relay::quickplay::pando::visit::{StreamNote, STREAM_NOTES};
        STREAM_NOTES.note(StreamNote::TlsVerifySet);
    }
}

pub(super) unsafe fn handshake(original: Handshake, conn: *mut c_void, size: *mut u32, count: *mut u32,
    certificate: Option<&AtomicU8>) -> u32 {
    if crate::runtime::quickplay::private_selected_this_boot() && pando_websocket() {
        let Some(state) = certificate else { return SSL_ERROR };
        return unsafe { pando_handshake(conn, size, count, state) };
    }
    if !crate::runtime::quickplay::private_selected_this_boot() || !fixed_worker() && fixed_names::selected().is_none() {
        return unsafe { original(conn, size, count) };
    }
    let Some(client) = client() else { return SSL_ERROR };
    if !WEBSOCKETS.owns_connection(thread(), conn as usize) { return SSL_ERROR; }
    let Some(pin) = account::with_companion(client.bound, |v| v.leaf_digest(client.bound, client.peer))
        else { return SSL_ERROR };
    let Some(state) = certificate else { return SSL_ERROR };
    unsafe { sdk::retail_pinned_handshake(conn, size, count, state, &pin) }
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
    let Ok((sdk, previous)) = imports::qualify(&HOST) else {
        return false;
    };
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
