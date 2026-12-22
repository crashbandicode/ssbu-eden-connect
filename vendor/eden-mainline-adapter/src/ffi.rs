use mainline::Id;
use crate::room::{Room, MAX_CONTACTS};
use std::ffi::c_void;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

const OK: u32 = 0;
const INVALID: u32 = 1;
const IO_ERROR: u32 = 2;
const FULL: u32 = 3;
const SHORT: u32 = 4;
const PANIC: u32 = 5;
const ABI: u32 = 1;

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct Endpoint {
    pub ip: [u8; 4],
    pub port_be: [u8; 2],
    pub reserved: [u8; 2],
}

impl From<SocketAddrV4> for Endpoint {
    fn from(value: SocketAddrV4) -> Self {
        Self { ip: value.ip().octets(), port_be: value.port().to_be_bytes(), reserved: [0; 2] }
    }
}

impl From<Endpoint> for SocketAddrV4 {
    fn from(value: Endpoint) -> Self {
        Self::new(Ipv4Addr::from(value.ip), u16::from_be_bytes(value.port_be))
    }
}

#[repr(C)]
pub struct Config {
    pub version: u32,
    pub size: u32,
    pub bind: Endpoint,
    pub lan: u32,
    pub reserved: u32,
}

#[repr(C)]
#[derive(Default)]
pub struct Event {
    pub kind: u32,
    pub flags: u32,
    pub sequence: u64,
    pub time_ms: u64,
    pub socket_epoch: u64,
    pub generation: u64,
    pub transaction: u32,
    pub value_offset: u32,
    pub value_count: u32,
    pub raw_offset: u32,
    pub raw_count: u32,
    pub detail: u32,
    pub issuer: Endpoint,
    pub observed: Endpoint,
    pub node_id: [u8; 20],
    pub target: [u8; 20],
}

#[repr(C)]
#[derive(Default)]
pub struct Poll {
    pub event_count: u32,
    pub value_count: u32,
    pub raw_count: u32,
    pub need_values: u32,
    pub need_raw: u32,
    pub dropped_events: u32,
    pub dropped_raw: u32,
    pub send_failures: u32,
}

#[repr(C)]
#[derive(Default)]
pub struct PollV2 {
    pub base: Poll,
    pub traversal_refusals: u32,
}

#[repr(C)]
#[derive(Default)]
pub struct PublicationCounts {
    pub acks: u32,
    pub published: u32,
}

const _: () = assert!(std::mem::size_of::<PollV2>() == 36);
const _: () = assert!(std::mem::size_of::<PublicationCounts>() == 8);
const _: () = assert!(std::mem::size_of::<Endpoint>() == 8);
const _: () = assert!(std::mem::size_of::<Config>() == 24);
const _: () = assert!(std::mem::size_of::<Event>() == 120);
const _: () = assert!(std::mem::offset_of!(Event, issuer) == 64);
const _: () = assert!(std::mem::offset_of!(Event, target) == 100);
const _: () = assert!(std::mem::size_of::<Poll>() == 32);

struct Handle {
    room: Room,
    poisoned: bool,
}

fn status(handle: *mut c_void, run: impl FnOnce(&mut Room) -> u32) -> u32 {
    let Some(handle) = (unsafe { handle.cast::<Handle>().as_mut() }) else { return INVALID; };
    if handle.poisoned { return PANIC; }
    match catch_unwind(AssertUnwindSafe(|| run(&mut handle.room))) {
        Ok(value) => value,
        Err(_) => {
            handle.poisoned = true;
            PANIC
        }
    }
}

fn endpoints(source: *const Endpoint, count: u32) -> Option<Vec<SocketAddrV4>> {
    if count as usize > MAX_CONTACTS || (count != 0 && source.is_null()) { return None; }
    Some((0..count as usize).map(|i| unsafe { source.add(i).read() }.into()).collect())
}

fn target(pointer: *const u8) -> Option<Id> {
    if pointer.is_null() { return None; }
    Some(Id::from(unsafe { pointer.cast::<[u8; 20]>().read() }))
}

/// # Safety
/// Config and output point to valid entries. Seed array holds count readable endpoints.
#[no_mangle]
pub unsafe extern "C" fn eden_dht_start(
    config: *const Config, seeds: *const Endpoint, count: u32, output: *mut *mut c_void,
) -> u32 {
    if output.is_null() { return INVALID; }
    unsafe { output.write(ptr::null_mut()); }
    catch_unwind(AssertUnwindSafe(|| {
        let Some(config) = (unsafe { config.as_ref() }) else { return INVALID; };
        if config.version != ABI || config.size as usize != std::mem::size_of::<Config>()
            || config.lan > 1 || config.reserved != 0 { return INVALID; }
        let Some(seeds) = endpoints(seeds, count) else { return INVALID; };
        let Ok(room) = Room::new(config.bind.into(), &seeds, config.lan == 1) else { return IO_ERROR; };
        let handle = Box::new(Handle { room, poisoned: false });
        unsafe { output.write(Box::into_raw(handle).cast()); }
        OK
    })).unwrap_or(PANIC)
}

/// # Safety
/// Handle is live and owned by this thread. Output points to writable endpoint storage.
#[no_mangle]
pub unsafe extern "C" fn eden_dht_bound(handle: *mut c_void, output: *mut Endpoint) -> u32 {
    if output.is_null() { return INVALID; }
    status(handle, |room| {
        unsafe { output.write(room.bound().into()); }
        OK
    })
}

/// # Safety
/// Handle is live and owned by this thread. Seed array holds count readable endpoints.
#[no_mangle]
pub unsafe extern "C" fn eden_dht_seed(handle: *mut c_void, seeds: *const Endpoint, count: u32) -> u32 {
    status(handle, |room| {
        let Some(seeds) = endpoints(seeds, count) else { return INVALID; };
        room.bootstrap(&seeds);
        OK
    })
}

/// # Safety
/// Handle is live and owned by this thread. Key points to 20 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn eden_dht_lookup(handle: *mut c_void, key: *const u8, generation: u64) -> u32 {
    status(handle, |room| {
        let Some(key) = target(key) else { return INVALID; };
        if room.start(key, generation, None) { OK } else { FULL }
    })
}

/// # Safety
/// Handle is live and owned by this thread. Key points to 20 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn eden_dht_set_lookup_usable(
    handle: *mut c_void, key: *const u8, generation: u64, usable: u32,
) -> u32 {
    if usable > 1 { return INVALID; }
    status(handle, |room| {
        let Some(key) = target(key) else { return INVALID; };
        if room.set_usable_route(key, generation, usable == 1) { OK } else { INVALID }
    })
}

/// # Safety
/// Handle is live and owned by this thread. Key points to 20 readable bytes.
#[no_mangle]
pub unsafe extern "C" fn eden_dht_announce(
    handle: *mut c_void, key: *const u8, generation: u64, port: u16, implied: u32,
) -> u32 {
    if implied > 1 || (implied == 0 && port == 0) { return INVALID; }
    status(handle, |room| {
        let Some(key) = target(key) else { return INVALID; };
        if room.start(key, generation, Some((implied == 0).then_some(port))) { OK } else { FULL }
    })
}

/// # Safety
/// Handle is live and owned by this thread.
#[no_mangle]
pub unsafe extern "C" fn eden_dht_cancel(handle: *mut c_void, generation: u64) -> u32 {
    status(handle, |room| { room.cancel(generation); OK })
}

/// # Safety
/// Handle is live and owned by this thread. Data points to length readable bytes.
#[no_mangle]
pub unsafe extern "C" fn eden_dht_send_raw(
    handle: *mut c_void, destination: Endpoint, data: *const u8, length: u32,
) -> u32 {
    if data.is_null() || !matches!(length, 40 | 56) { return INVALID; }
    status(handle, |room| {
        let packet = unsafe { std::slice::from_raw_parts(data, length as usize) };
        if room.send_raw(destination.into(), packet).is_ok() { OK } else { IO_ERROR }
    })
}

/// # Safety
/// Handle is live and owned by this thread. Nonempty output arrays and result are valid,
/// aligned, writable for their stated lengths, and do not overlap.
#[no_mangle]
pub unsafe extern "C" fn eden_dht_poll(
    handle: *mut c_void, events: *mut Event, event_cap: u32, values: *mut Endpoint, value_cap: u32,
    raw: *mut u8, raw_cap: u32, result: *mut Poll,
) -> u32 {
    if result.is_null() { return INVALID; }
    unsafe { poll_with_outputs(handle, events, event_cap, values, value_cap, raw, raw_cap,
        |counts, _| result.write(counts)) }
}

/// # Safety
/// Handle is live and owned by this thread. Nonempty output arrays and result are valid,
/// aligned, writable for their stated lengths, and do not overlap.
#[no_mangle]
pub unsafe extern "C" fn eden_dht_poll_v2(
    handle: *mut c_void, events: *mut Event, event_cap: u32, values: *mut Endpoint, value_cap: u32,
    raw: *mut u8, raw_cap: u32, result: *mut PollV2,
) -> u32 {
    if result.is_null() { return INVALID; }
    unsafe { poll_with_outputs(handle, events, event_cap, values, value_cap, raw, raw_cap,
        |base, traversal_refusals| result.write(PollV2 { base, traversal_refusals })) }
}

/// # Safety
/// Handle is live and owned by this thread. Key and result are valid for reads and writes.
#[no_mangle]
pub unsafe extern "C" fn eden_dht_publication_stats(
    handle: *mut c_void, key: *const u8, generation: u64, result: *mut PublicationCounts,
) -> u32 {
    if result.is_null() { return INVALID; }
    status(handle, |room| {
        let Some(key) = target(key) else { return INVALID; };
        let counts = room.publication_stats(key, generation);
        unsafe { result.write(PublicationCounts { acks: counts.acks, published: counts.published }); }
        OK
    })
}

#[allow(clippy::too_many_arguments)]
unsafe fn poll_with_outputs(
    handle: *mut c_void, events: *mut Event, event_cap: u32, values: *mut Endpoint, value_cap: u32,
    raw: *mut u8, raw_cap: u32, finish: impl FnOnce(Poll, u32),
) -> u32 {
    if (event_cap != 0 && events.is_null())
        || (value_cap != 0 && values.is_null()) || (raw_cap != 0 && raw.is_null()) { return INVALID; }
    status(handle, |room| {
        let mut counts = Poll::default();
        room.tick();
        counts.send_failures = room.deferred;
        while counts.event_count < event_cap {
            let Some(front) = room.events.front() else { break; };
            let value_count = front.values.len() as u32;
            let raw_count = front.bytes.len() as u32;
            if value_cap - counts.value_count < value_count || raw_cap - counts.raw_count < raw_count {
                counts.need_values = value_count;
                counts.need_raw = raw_count;
                break;
            }
            let Some(event) = room.events.pop_front() else { break; };
            let output = Event {
                kind: event.kind, sequence: event.sequence, time_ms: event.time_ms,
                socket_epoch: 1, generation: event.generation, transaction: event.transaction,
                value_offset: counts.value_count, value_count,
                raw_offset: counts.raw_count, raw_count, detail: event.detail,
                issuer: event.address.map_or_else(Endpoint::default, Into::into),
                observed: event.observed.map_or_else(Endpoint::default, Into::into),
                node_id: event.issuer.map_or([0; 20], |id| *id.as_bytes()),
                target: event.target.map_or([0; 20], |id| *id.as_bytes()),
                ..Event::default()
            };
            unsafe {
                for value in event.values {
                    values.add(counts.value_count as usize).write(value.into());
                    counts.value_count += 1;
                }
                if raw_count != 0 {
                    ptr::copy_nonoverlapping(event.bytes.as_ptr(), raw.add(counts.raw_count as usize), raw_count as usize);
                    counts.raw_count += raw_count;
                }
                events.add(counts.event_count as usize).write(output);
            }
            counts.event_count += 1;
        }
        let short = counts.need_values != 0 || counts.need_raw != 0;
        finish(counts, room.traversal_refusals());
        if short { SHORT } else { OK }
    })
}

/// # Safety
/// Handle is live and owned by this thread. Output array and count pointer are valid,
/// writable, and nonoverlapping. A zero-capacity call queries the needed size.
#[no_mangle]
pub unsafe extern "C" fn eden_dht_export(
    handle: *mut c_void, output: *mut Endpoint, capacity: u32, count: *mut u32,
) -> u32 {
    if count.is_null() || (capacity != 0 && output.is_null()) { return INVALID; }
    status(handle, |room| {
        let contacts = room.contacts();
        unsafe { count.write(contacts.len() as u32); }
        if (capacity as usize) < contacts.len() { return SHORT; }
        for (i, endpoint) in contacts.into_iter().enumerate() {
            unsafe { output.add(i).write(endpoint.into()); }
        }
        OK
    })
}

/// # Safety
/// Output points to a live handle slot owned by this thread, or holds null.
#[no_mangle]
pub unsafe extern "C" fn eden_dht_stop(output: *mut *mut c_void) -> u32 {
    if output.is_null() { return INVALID; }
    let handle = unsafe { output.replace(ptr::null_mut()) };
    if handle.is_null() { return OK; }
    match catch_unwind(AssertUnwindSafe(|| unsafe { drop(Box::from_raw(handle.cast::<Handle>())); })) {
        Ok(()) => OK,
        Err(_) => PANIC,
    }
}
