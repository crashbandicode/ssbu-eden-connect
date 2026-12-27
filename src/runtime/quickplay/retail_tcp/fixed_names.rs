//! Resolve only the fixed visit's names in the native numeric parsers. curl
//! and NEX keep ownership of their normal result objects and free paths.
use super::{current_websocket, pinned_station, service_scope, BoundService, InlineCtx, ServiceScope};
use crate::runtime::quickplay::{account, ServiceId};
use skyline::hooks::{getRegionAddress, Region};
use crate::relay::quickplay::eden_nso::{nsd_miss, Conversion, NSD_MISS};
use std::{ffi::CStr, net::Ipv4Addr, sync::OnceLock};

const NSD: crate::imports::Import = crate::imports::Import {
    plt: 0x39c0540, slot: 0x529f180, symbol: c"_ZN2nn3nsd9ResolveExEPNS0_4FqdnERKS1_",
};
type ResolveFqdn = unsafe extern "C" fn(*mut u8, *const u8) -> u32;
static ORIGINAL_NSD: OnceLock<ResolveFqdn> = OnceLock::new();

unsafe extern "C" fn nsd(out: *mut u8, input: *const u8) -> u32 {
    let original = || ORIGINAL_NSD.get().map_or(NSD_MISS, |original| unsafe { original(out, input) });
    if !crate::runtime::quickplay::private_selected_this_boot() { return original(); }
    match super::super::destination() {
        Some(ServiceId::EdenNso) => {}
        // A live Pando visit: its auth name's environment pattern gets the auth name, as the
        // console's nsd answers it (P2 C15). Every other name goes to nsd unchanged.
        Some(ServiceId::Pando) if !out.is_null() && !input.is_null() => {
            let Some(bound) = pando_login() else { return original() };
            let mut mapped = [0u8; 256];
            let query = unsafe { std::slice::from_raw_parts(input, 256) };
            if !crate::relay::quickplay::pando::auth_fqdn(query, &mut mapped)
                || pando_login() != Some(bound)
            {
                return original();
            }
            unsafe { std::ptr::copy_nonoverlapping(mapped.as_ptr(), out, mapped.len()) };
            crate::relay::quickplay::pando::visit::STREAM_NOTES.note(crate::relay::quickplay::pando::visit::StreamNote::NameMapped);
            return 0;
        }
        _ => return original(),
    }
    if out.is_null() { return NSD_MISS; }
    if input.is_null() { return nsd_miss(unsafe { &mut *out.cast::<[u8; 256]>() }); }
    // Fqdn is the SDK's 256-byte input/output. Copy through a local array so
    // the input and output may alias without invalidating the caller's query.
    let mut mapped = [0u8; 256];
    let input = unsafe { std::slice::from_raw_parts(input, 256) };
    let found = CStr::from_bytes_until_nul(input).ok().and_then(|c| c.to_str().ok())
        .and_then(|query| {
            let bound = selected()?;
            account::with_companion(bound, |visit| visit.resolve_fqdn(bound, query, &mut mapped).then_some(()))
        }).is_some();
    // The curl wrapper restores its separate input on a nonzero description.
    // Other stock callers read this output even on failure.
    if !found { return nsd_miss(unsafe { &mut *out.cast::<[u8; 256]>() }); }
    unsafe { std::ptr::copy_nonoverlapping(mapped.as_ptr(), out, mapped.len()) };
    0
}

pub(super) fn selected() -> Option<BoundService> {
    match service_scope() {
        ServiceScope::Private(bound) if bound.service == ServiceId::EdenNso => Some(bound),
        _ => None,
    }
}

/// The live Pando visit. Its arms read only `PandoRoutes` atomics: no lock, no allocation.
pub(super) fn pando_selected() -> Option<BoundService> {
    match service_scope() {
        ServiceScope::Private(bound) if bound.service == ServiceId::Pando => Some(bound),
        _ => None,
    }
}

/// The attempt ends before withdrawal clears the routes and readiness.
/// The login hooks must stand down as soon as retirement starts.
pub(super) fn pando_login() -> Option<BoundService> {
    let bound = pando_selected()?;
    (super::super::PANDO_ATTEMPT.is(u64::from(bound.generation.get()))
        && account::pando_login_live(bound)).then_some(bound)
}

/// The longest StationURL text the Pando Secure arm reads; a longer one is not parsed.
const STATION_TEXT_MAX: usize = 512;

/// The StationURL's numeric cache (+8: address +12, big-endian port +10), when it exists.
unsafe fn station_cache(station: *const u8) -> Option<(Ipv4Addr, u16)> {
    let addr = unsafe { station.add(8).cast::<*const u8>().read() };
    if addr.is_null() { return None; }
    let ip = unsafe { addr.add(12).cast::<[u8; 4]>().read_unaligned() };
    let port = unsafe { addr.add(10).cast::<[u8; 2]>().read_unaligned() };
    Some((ip.into(), u16::from_be_bytes(port)))
}

/// The StationURL's text (+0x60, as the Auth role reads it), read in place up to its NUL or
/// the bound; past the bound it is empty, so it never parses. No copy, lock or allocation.
unsafe fn station_text<'a>(station: *const u8) -> Option<&'a [u8]> {
    let text = unsafe { station.add(0x60).cast::<*const u8>().read() };
    if text.is_null() { return None; }
    let len = (0..STATION_TEXT_MAX).find(|&at| unsafe { text.add(at).read() } == 0);
    Some(len.map_or(&[][..], |len| unsafe { std::slice::from_raw_parts(text, len) }))
}

/// The Pando arm of `secure_station`: the handed-over endpoint becomes the visit's next
/// station generation. P2 C17: the numeric cache when it is filled, else the StationURL text
/// (the game's numeric cache can still be empty here, as at the Auth handoff), only while this
/// visit's login is live (checked before the read and after the record), and only a
/// global-unicast IPv4 literal on a non-zero port; a name is never looked up. Each outcome is
/// counted by class (one relaxed add); the editor pass writes the lines.
unsafe fn pando_secure_station(ctx: &InlineCtx, bound: BoundService) {
    use crate::relay::quickplay::pando::visit::StreamNote;
    let station = ctx.registers[2].x() as *const u8;
    let found = if pando_login() != Some(bound) { Err(StreamNote::SecureOwner) }
        else if station.is_null() { Err(StreamNote::SecureMissing) }
        else {
            use crate::relay::quickplay::pando;
            let cache = unsafe { station_cache(station) };
            let text = if pando::filled_cache(cache).is_some() { None } else { unsafe { station_text(station) } };
            pando::secure_endpoint(cache, text)
        };
    // The text scan may have straddled expiry or retirement. Reject before publication.
    let found = if pando_login() != Some(bound) { Err(StreamNote::SecureOwner) } else { found };
    // A failed handoff is a handoff too: it revokes the old Secure endpoint and its peer
    // admissions without touching auth or NAT.
    let (ip, port) = found.map_or((Ipv4Addr::UNSPECIFIED, 0), |(address, _, _)| (*address.ip(), address.port()));
    // P2 C18: a local literal keeps the game's literal and port; the table sends its streams to
    // the auth route address it already holds for this visit (never an address from the reply).
    let mapped = matches!(found, Ok((_, _, crate::relay::quickplay::pando::Handoff::Mapped)));
    let recorded = if mapped { account::pando_record_mapped_secure(bound, ip, port) }
        else { account::pando_record_secure(bound, ip, port) };
    // P2 C20b: every table check that closes the handoff has its own counted class.
    let note = match (found, recorded) {
        (Ok((_, form, _)), Ok(_)) if pando_login() == Some(bound) => form,
        (Ok(_), recorded) => {
            // A late login loss revokes what was recorded; a miss revokes again (a no-op unless
            // the table was busy). The class names the check, or the lost login.
            let _ = account::pando_record_secure(bound, Ipv4Addr::UNSPECIFIED, 0);
            match recorded {
                Err(miss) if pando_login() == Some(bound) => StreamNote::handoff_miss(miss),
                _ => StreamNote::SecureOwner,
            }
        }
        (Err(note), _) => note,
    };
    // Only a recorded form is a taken station; every other note is a close.
    let taken = matches!(note, StreamNote::SecureCache | StreamNote::SecureText);
    pando_station_note(note);
    if mapped && taken { pando_station_note(StreamNote::SecureMapped); }
    // P2 C19: the table took the reply's own port (pinned host only). Counted, never logged.
    if taken && port != crate::relay::quickplay::pando::routes::SECURE_PORT {
        pando_station_note(StreamNote::SecurePortReply);
    }
}

static STATION_GENERATION: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

pub(super) fn current_station(bound: BoundService) -> bool {
    STATION_GENERATION.load(std::sync::atomic::Ordering::Acquire) == bound.generation.get()
}

unsafe fn station_handoff(ctx: &InlineCtx, role: crate::relay::quickplay::eden_nso::Role) {
    let Some(bound) = selected() else { return };
    // Lock contention or an unqualified handoff must not leave the previous
    // station available to a later fixed WebSocket.
    STATION_GENERATION.store(0, std::sync::atomic::Ordering::Release);
    let station = ctx.registers[2].x() as *const u8;
    account::with_companion(bound, |visit| {
        let guest = if station.is_null() { None } else if role == crate::relay::quickplay::eden_nso::Role::Auth {
            // Main+23df3c constructs this StationURL with a deep copy of the
            // title-formatted C string. Its numeric cache is still empty here.
            let text = unsafe { station.add(0x60).cast::<*const std::ffi::c_char>().read() };
            if text.is_null() { None } else {
                unsafe { CStr::from_ptr(text) }.to_str().ok().and_then(|s| visit.auth_station_guest(bound, s))
            }
        } else {
            let addr = unsafe { station.add(8).cast::<*const u8>().read() };
            if addr.is_null() { None } else {
                let ip = unsafe { addr.add(12).cast::<[u8; 4]>().read_unaligned() };
                let port = unsafe { addr.add(10).cast::<[u8; 2]>().read_unaligned() };
                Some(std::net::SocketAddrV4::new(ip.into(), u16::from_be_bytes(port)))
            }
        };
        visit.station_handoff(bound, role, guest);
        if guest.is_some_and(|g| visit.station_listener(bound, g).is_some()) {
            STATION_GENERATION.store(bound.generation.get(), std::sync::atomic::Ordering::Release);
        }
        Some(())
    });
}

#[skyline::hook(offset = 0x23e088, inline)]
unsafe fn auth_station(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    unsafe { station_handoff(ctx, crate::relay::quickplay::eden_nso::Role::Auth) };
}

#[skyline::hook(offset = 0x23ef04, inline)]
unsafe fn secure_station(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if let Some(bound) = pando_selected() { return unsafe { pando_secure_station(ctx, bound) }; }
    unsafe { station_handoff(ctx, crate::relay::quickplay::eden_nso::Role::Secure) };
}

fn pando_station_note(note: crate::relay::quickplay::pando::visit::StreamNote) {
    crate::relay::quickplay::pando::visit::STREAM_NOTES.note(note);
}

/// The longest host the Pando station arm compares; the auth name is shorter.
const STATION_NAME_MAX: usize = 64;

/// `station_ip`'s Pando name arm: the visit's auth route address for the exact auth name,
/// while this visit's login is live (the same check as the nsd arm, before and after the
/// read, so retirement, a park, L3 or a new generation in between hands out nothing).
/// Reads the caller's live C string byte by byte up to its NUL or the bound, onto the
/// stack: no lock, allocation or wait.
unsafe fn pando_auth_station(visit: BoundService, host: usize) -> Option<Ipv4Addr> {
    if host == 0 || pando_login() != Some(visit) { return None; }
    let mut name = [0u8; STATION_NAME_MAX];
    let mut len = 0;
    loop {
        let byte = unsafe { (host as *const u8).add(len).read() };
        if byte == 0 { break; }
        if len == name.len() { return None; }
        name[len] = byte;
        len += 1;
    }
    let ip = account::pando_station_name(visit, &name[..len])?;
    (pando_login() == Some(visit)).then_some(ip)
}

#[skyline::hook(offset = 0x1bed38, inline)]
unsafe fn station_ip(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    let pando = pando_selected();
    let Some(bound) = selected().or(pando) else { return };
    // The original stored its conversion result in w8 and tests w0 here.
    // The existing GetAddrInfo fence also rejects an unsuccessful conversion.
    // Main+1f4c78 passes this image literal directly for its internal station
    // object. Keep the successful native conversion there, outside the route map.
    let host = ctx.registers[20].x() as usize;
    let main = unsafe { getRegionAddress(Region::Text) } as usize;
    if host == main + 0x429114d && ctx.registers[0].x() as u32 == 1
        && u32::from_be(ctx.registers[8].x() as u32) == 1
    {
        return;
    }
    // Main+1bed34 loads the native output into w8. It is the converted
    // address only when the native conversion returned 1.
    let native = (ctx.registers[0].x() as u32 == 1)
        .then(|| Ipv4Addr::from((ctx.registers[8].x() as u32).to_ne_bytes()));
    if let Some(visit) = pando {
        // The table only recognizes admitted routes. Keeping another literal
        // for native parsing below cannot enroll it as a peer.
        if let Some(ip) = native {
            if !matches!(account::pando_convert(visit, ip), Conversion::Route(_)) {
                // P2 C17: the login's own StationURLs (the Secure station before its handoff
                // records it) are parsed here too. A global-unicast literal during this visit's
                // live login keeps the native conversion, as EdenNso keeps every literal; it is
                // not a route: the WebSocket, curl and datagram gates still admit only what the
                // table holds. Anything else stops the parser.
                // P2 C18: a local unicast literal is kept the same way (counted apart). The
                // Secure Register reply carries the seat's own local station; EdenNso stopped
                // with 2618-0201 when its parser was stopped there (72872e8, operator decision
                // 2026-12-18). A kept literal opens nothing.
                // P2 C20 (operator 2026-12-27): a kept literal is an address the game itself
                // obtained during the live, authenticated visit; it becomes a peer of the
                // current Secure station generation (bounded table, class counted only).
                if crate::relay::quickplay::pando::global_unicast(ip) && pando_login() == Some(visit) {
                    pando_station_note(crate::relay::quickplay::pando::visit::StreamNote::StationKept);
                    pando_station_note(account::pando_admit_peer(visit, ip));
                } else if crate::relay::quickplay::pando::routes::local(ip) && pando_login() == Some(visit) {
                    pando_station_note(crate::relay::quickplay::pando::visit::StreamNote::StationKeptLocal);
                    pando_station_note(account::pando_admit_peer(visit, ip));
                } else {
                    ctx.registers[0].set_x(0);
                    pando_station_note(crate::relay::quickplay::pando::visit::StreamNote::StationLiteral);
                }
            }
            return;
        }
        // A name (P2 C16). The NEX DNS check passes the auth name nsd gave this login; as
        // EdenNso does here, it becomes the visit's own auth route, so the game never
        // falls back to GetAddrInfo (whose fence answers 8 -> 2306-0520). Only that exact
        // name, only while this login is live, and only from this visit's routes; any
        // other name keeps the declined conversion and the resolver fence.
        match unsafe { pando_auth_station(visit, host) } {
            Some(ip) => {
                ctx.registers[8].set_x(u64::from(u32::from_ne_bytes(ip.octets())));
                ctx.registers[0].set_x(1);
                pando_station_note(crate::relay::quickplay::pando::visit::StreamNote::StationAuth);
            }
            None => {
                ctx.registers[0].set_x(0);
                pando_station_note(crate::relay::quickplay::pando::visit::StreamNote::StationName);
            }
        }
        return;
    }
    // The caller has already passed this live native C string to its numeric
    // parser. The lookup never retains its storage.
    let text = if host == 0 { None } else { unsafe { CStr::from_ptr(host as *const _) }.to_str().ok() };
    // StationURLs of this seat and of its peers carry literals that are not
    // routes. Refusing them stops the title's StationURL parser. A peer's
    // station reaches this visit only here, so the same read of the visit
    // records a kept literal that is one of its provisioned peers.
    match account::convert_station(bound, text, native) {
        Conversion::Route(ip) => {
            ctx.registers[8].set_x(u64::from(u32::from_ne_bytes(ip.octets())));
            ctx.registers[0].set_x(1);
        }
        Conversion::Native => {}
        Conversion::Refused => ctx.registers[0].set_x(0),
    }
}

// Both callers of the numeric parser Main+0x6690 hold the host in x20 and the
// requested port in w19 across the call, and test w0 next. A refusal leaves
// w0 = 0. Only the validated WebSocket thread resolves, and only the exact
// published station tuple of its current visit generation.
unsafe fn curl_owner_ip(ctx: &mut InlineCtx, output_below_fp: usize) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    let pando = pando_selected();
    let Some(bound) = pando.or_else(selected) else { return };
    ctx.registers[0].set_x(0);
    let owner = current_websocket().is_some_and(|(key, _)| {
        (if pando.is_some() { key.pando() } else { key.fixed() }) && key.matches(ServiceScope::Private(bound))
    });
    if !owner { return; }
    // Under Pando a stop on the visit's own WebSocket is counted for the `pando stream ended`
    // line (P2 C16). Other curl work is not this visit's stream and is not counted.
    let stop = |note| if pando.is_some() { pando_station_note(note) };
    use crate::relay::quickplay::pando::visit::StreamNote;
    let Ok(port) = u16::try_from(ctx.registers[19].x() as u32) else { return stop(StreamNote::Station) };
    let host = ctx.registers[20].x() as usize;
    if host == 0 { return stop(StreamNote::Station); }
    // The caller has already passed this live native C string to the parser.
    let Some(text) = unsafe { CStr::from_ptr(host as *const _) }.to_str().ok() else {
        return stop(StreamNote::Station);
    };
    // A Pando visit maps only its auth name, or its Secure literal on the recorded port
    // while that is still the station this WebSocket pinned at its start; lock-free.
    // P2 C17: the current station under a stale or other pin is its own class (`Pin`).
    let ip = if pando.is_some() {
        match account::pando_stream(bound, text, port) {
            Some(stream) => match stream.pinned(pinned_station()) {
                Some(address) => Some(*address.ip()),
                None => return stop(StreamNote::Pin),
            },
            None => None,
        }
    } else {
        account::with_companion(bound, |visit| visit.curl_owner_ip(bound, owner, current_station(bound), text, port))
    };
    let Some(ip) = ip else { return stop(StreamNote::Station) };
    let target = (ctx.registers[29].x() as *mut u8).wrapping_sub(output_below_fp);
    unsafe { target.cast::<[u8; 4]>().write_unaligned(ip.octets()) };
    ctx.registers[0].set_x(1);
}

// The threaded resolver's parent, on the thread that called curl perform.
// Main+0x4b98 sets fp=sp+0x50; +0x4ba8 passes sp+8 for the IPv4. Resolving here
// keeps the request off the unowned worker queued at +0x4bdc.
#[skyline::hook(offset = 0x4bbc, inline)]
unsafe fn curl_parent_ip(ctx: &mut InlineCtx) {
    unsafe { curl_owner_ip(ctx, 0x48) };
}

// The resolver worker (+0x4e50), or the parent's synchronous fallback (+0x4d8c).
// Main+0x6550 sets fp=sp+0x30. +0x6564 passes sp+8 for the IPv4.
#[skyline::hook(offset = 0x6574, inline)]
unsafe fn curl_ip(ctx: &mut InlineCtx) {
    unsafe { curl_owner_ip(ctx, 0x28) };
}

static READY: OnceLock<bool> = OnceLock::new();

pub(in crate::runtime::quickplay) fn available() -> bool {
    READY.get().copied().unwrap_or(false)
}

pub(super) fn install() -> bool {
    *READY.get_or_init(|| {
        let base = unsafe { getRegionAddress(Region::Text) } as usize;
        let end = unsafe { getRegionAddress(Region::Rodata) } as usize;
        let Some(len) = end.checked_sub(base) else {
            return false;
        };
        if base == 0 {
            return false;
        }
        let text = unsafe { std::slice::from_raw_parts(base as *const u8, len) };
        for (offset, expected) in [
            (0x23e088, 0x51baa7ef),
            (0x23ef04, 0x11065f3e),
            (0x1bed38, 0x7d2d6922),
            (0x6574, 0x6e90acad),
            (0x4bbc, 0x3c68e41c),
            (0x224604, 0xc4dbcb54),
            (0x224614, 0x10fcbb63),
            (0x225d30, 0xb04e03dc),
            (0x225d50, 0x9efffb70),
            (0x225d90, 0xa88459dc),
            (0x26728, 0x9634f4ad),
            (0x26774, 0x85b66f93),
            (0x2679c, 0x434f236e),
            (0x267bc, 0xbea5db9b),
            (0x267f8, 0x7c0bc0c6),
            (0x26814, 0x4c50414d),
            (0x2666c, 0x1ee2014a),
            (0x26670, 0x15e968de),
        ] {
            let Some(bytes) = text.get(offset..offset + 64) else {
                return false;
            };
            let hash = bytes.iter().fold(2166136261u32, |h, b| {
                (h ^ u32::from(*b)).wrapping_mul(16777619)
            });
            if hash != expected {
                return false;
            }
        }
        let Ok((sdk, previous)) = crate::imports::qualify(&NSD) else { return false };
        if ORIGINAL_NSD.set(unsafe { std::mem::transmute::<usize, ResolveFqdn>(sdk) }).is_err()
            || unsafe { ((base + NSD.slot) as *const usize).read_volatile() } != previous
            || skyline::patching::Patch::in_text(NSD.slot).data(nsd as *const () as usize).is_err()
        { return false; }
        if !super::fixed_tls::install(base) {
            return false;
        }
        skyline::install_hooks!(station_ip, curl_ip, curl_parent_ip, auth_station, secure_station);
        true
    })
}
