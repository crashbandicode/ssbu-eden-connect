mod certification;
pub(crate) mod multi_authority;
mod multi_authority_control;

#[cfg(test)]
pub(crate) use multi_authority::{check_collection_graph, check_direct_leave_qualifier, check_planned_survivors_roster};
pub(crate) mod multi_pair;
mod local_pair;
mod multi_relay;
mod private_transfer;
mod wire_view;
#[path = "secure_ffi_admission.rs"]
pub(crate) mod admission;
#[path = "secure_ffi_volunteer.rs"]
mod volunteer;
#[path = "secure_ffi_session.rs"]
pub(crate) mod session;
mod timing;

use std::{
    ffi::c_void,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    panic::{catch_unwind, AssertUnwindSafe},
    ptr, slice,
};

use zeroize::Zeroize;

use crate::{
    ffi::Endpoint,
    room::{Room, MAX_CONTACTS},
    secure::{
        Authenticated, Availability, CodeDisplay, ConfirmationReplay, HostDerivation, HostDerived, HostReopen, LanConfig, RoomCode, RoutingStart,
        SecureRendezvous, SeatId, Side, JOIN_FIELDS_MAX, PACKET_LEN, ROUTING_CACHE_MAX,
        roster_limits::{MAX_ROOM_CAPACITY, MIN_ROOM_CAPACITY},
    },
    DatagramSocket, IngressQueue, Rendezvous,
};

const OK: u32 = 0;
const INVALID: u32 = 1;
const IO_ERROR: u32 = 2;
const PANIC: u32 = 5;
const NO_RESULT: u32 = 6;
const VERSION: u32 = 3;
type RandomFill = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> u32;

#[repr(C)]
pub struct SecureConfig {
    pub version: u32,
    pub size: u32,
    pub bind: Endpoint,
    pub host: u32,
    pub use_lan: u32,
    pub lan_ipv4: [u8; 4],
    pub lan_mask: [u8; 4],
    pub entropy: Option<RandomFill>,
    pub entropy_context: *mut c_void,
}

#[repr(C)]
#[derive(Default)]
pub struct SecurePoll {
    pub availability: u32,
    pub acks: u32,
    pub published: u32,
    pub traversal_refusals: u32,
    pub incompatible_frames: u32,
    pub progress_flags: u32,
    pub first_ack_ms: u64,
    pub first_close_ack_ms: u64,
}

#[repr(C)]
#[derive(Default)]
pub struct SecureDisplay {
    pub state: u32,
    pub remaining_seconds: u32,
    pub code: [u8; 8],
}

#[repr(C)]
pub struct SecureHandoff {
    pub binding: Endpoint,
    pub peer: Endpoint,
    pub key: [u8; 32],
    pub can_replay: u32,
}

#[repr(C)]
#[derive(Default)]
pub struct SecureRoomFull {
    pub dropped: u32,
    pub counts: crate::secure::RoomFullCounts,
    pub reserved_padding: [u8; 3],
}

struct Handle {
    retired_observer: crate::secure::Observer,
    room: Option<Box<SecureRendezvous>>,
    replay: Option<ConfirmationReplay>,
    entropy: RandomFill,
    entropy_context: *mut c_void,
    poisoned: bool,
    ingress: Option<IngressQueue>,
    guest: Option<Authenticated>,
}

fn random(callback: RandomFill, context: *mut c_void) -> impl FnMut(&mut [u8]) -> io::Result<()> {
    move |out| {
        if unsafe { callback(context, out.as_mut_ptr(), out.len()) } == 0 {
            Ok(())
        } else {
            Err(io::Error::other("OS entropy provider failed"))
        }
    }
}

fn call(pointer: *mut c_void, f: impl FnOnce(&mut Handle) -> u32) -> u32 {
    let Some(handle) = (unsafe { pointer.cast::<Handle>().as_mut() }) else {
        return INVALID;
    };
    if handle.poisoned {
        return PANIC;
    }
    match catch_unwind(AssertUnwindSafe(|| f(handle))) {
        Ok(result) => result,
        Err(_) => {
            handle.poisoned = true;
            PANIC
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_code_canonicalize(
    input: *const u8,
    len: usize,
    out: *mut [u8; 8],
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    let code = if input.is_null() || len > isize::MAX as usize {
        None
    } else {
        RoomCode::canonicalize(unsafe { slice::from_raw_parts(input, len) }).ok()
    };
    let Some(code) = code else {
        unsafe { out.write([0; 8]) };
        return INVALID;
    };
    unsafe { out.write(*code.as_bytes()) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_code_display(
    input: *const [u8; 8],
    out: *mut [u8; 9],
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    let Some(code) = (unsafe { input.as_ref() })
        .and_then(|bytes| RoomCode::canonicalize(bytes).ok())
    else {
        unsafe { out.write([0; 9]) };
        return INVALID;
    };
    unsafe { out.write(*code.display()) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_code_generate(
    entropy: Option<RandomFill>,
    context: *mut c_void,
    out: *mut [u8; 8],
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write([0; 8]) };
    let Some(entropy) = entropy else {
        return INVALID;
    };
    match RoomCode::generate(random(entropy, context)) {
        Ok(code) => {
            unsafe { out.write(*code.as_bytes()) };
            OK
        }
        Err(_) => IO_ERROR,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_open(
    config: *const SecureConfig,
    seeds: *const Endpoint,
    seed_count: u32,
    code_in: *const [u8; 8],
    code_out: *mut [u8; 8],
    utc_seconds: u64,
    now_ms: u64,
    out: *mut *mut c_void,
) -> u32 {
    if out.is_null()
        || config.is_null()
        || seed_count as usize > MAX_CONTACTS
        || (seed_count != 0 && seeds.is_null())
    {
        return INVALID;
    }
    unsafe { out.write(ptr::null_mut()) };
    if !code_out.is_null() {
        unsafe { code_out.write([0; 8]) };
    }
    let config = unsafe { &*config };
    let Some(entropy) = config.entropy else {
        return INVALID;
    };
    if config.version != VERSION
        || config.size as usize != std::mem::size_of::<SecureConfig>()
        || config.host > 1
        || config.use_lan > 2
    {
        return INVALID;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let clock = crate::secure::clock::WorkerClock::new(now_ms);
        let mut random_fill = random(entropy, config.entropy_context);
        let side = if config.host == 1 {
            Side::Host
        } else {
            Side::Guest
        };
        let code = match side {
            Side::Host if code_in.is_null() => match RoomCode::generate(&mut random_fill) {
                Ok(code) => code,
                Err(_) => return IO_ERROR,
            },
            Side::Guest if !code_in.is_null() => match RoomCode::canonicalize(unsafe { &*code_in }) {
                Ok(code) => code,
                Err(_) => return INVALID,
            },
            _ => return INVALID,
        };
        let lan = if config.use_lan != 0 {
            let Some(lan) = LanConfig::new(
                Ipv4Addr::from(config.lan_ipv4),
                Ipv4Addr::from(config.lan_mask),
            ) else {
                return INVALID;
            };
            Some(if config.use_lan == 2 { lan.without_broadcast() } else { lan })
        } else {
            None
        };
        let seed_list: Vec<_> = if seed_count == 0 {
            Vec::new()
        } else {
            unsafe { slice::from_raw_parts(seeds, seed_count as usize) }
                .iter()
                .copied()
                .map(Into::into)
                .collect()
        };
        let Ok(dht) = Room::new(config.bind.into(), &seed_list, lan.is_some()) else {
            return IO_ERROR;
        };
        let Ok(mut room) = SecureRendezvous::new_timed(
            Rendezvous(dht),
            side,
            code,
            lan,
            utc_seconds,
            clock,
            &mut random_fill,
        ) else {
            return IO_ERROR;
        };
        if config.host == 0 {
            room.require_grant();
        }
        let handle = Box::new(Handle {
            retired_observer: crate::secure::Observer::default(),
            room: Some(room),
            replay: None,
            entropy,
            entropy_context: config.entropy_context,
            poisoned: false,
            ingress: None,
            guest: None,
        });
        unsafe { out.write(Box::into_raw(handle).cast()) };
        OK
    }))
    .unwrap_or(PANIC)
}

type RoomSend = unsafe extern "C" fn(*mut c_void, Endpoint, *const u8, usize) -> u32;

#[repr(C)]
pub struct MultiHostConfig {
    pub version: u32,
    pub size: u32,
    pub common: SecureConfig,
    pub capacity: u32,
    pub send: Option<RoomSend>,
    pub send_context: *mut c_void,
}

#[repr(C)]
pub struct MultiAttachment {
    pub seat: u64,
    pub peer: Endpoint,
    pub until_ms: u64,
}

#[repr(C)]
pub struct MultiOccupancy {
    pub capacity: u32,
    pub reserved: u32,
    pub attaching: u32,
    pub members: u32,
}

#[repr(C)]
pub struct MultiGuest {
    pub binding: Endpoint,
    pub peer: Endpoint,
    pub capacity: u32,
}

/// co11 (FFI-CHANGES-paths R6): `MultiGuest` plus, beside `peer`, the creator's room endpoints for
/// a carried seat's pair with the creator (the record's order; all zero = none, today's behaviour).
#[repr(C)]
pub struct MultiGuestV2 {
    pub binding: Endpoint,
    pub peer: Endpoint,
    pub creator_room: [Endpoint; crate::secure::member_control::PAIR_CANDIDATES_MAX],
    pub capacity: u32,
}

#[derive(Debug)]
struct SendSocket {
    bound: SocketAddrV4,
    send: RoomSend,
    // The callback and its context are borrowed for the handle's lifetime.
    // Rust never dereferences it or calls it concurrently.
    context: usize,
}

impl DatagramSocket for SendSocket {
    fn local_addr(&self) -> io::Result<SocketAddrV4> {
        Ok(self.bound)
    }

    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
        match unsafe { (self.send)(self.context as *mut c_void, to.into(), bytes.as_ptr(), bytes.len()) } {
            0 => Ok(()),
            1 => Err(io::ErrorKind::WouldBlock.into()),
            _ => Err(io::ErrorKind::Other.into()),
        }
    }

    fn recv_from(&mut self, _: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

struct MultiHostTransport {
    dht: Rendezvous,
    ingress: IngressQueue,
    lan: Option<LanConfig>,
    entropy: RandomFill,
}

fn multi_host_transport(
    config: &MultiHostConfig, seeds: &[Endpoint],
) -> Result<MultiHostTransport, u32> {
    let common = &config.common;
    if config.version != 1 || config.size as usize != std::mem::size_of::<MultiHostConfig>()
        || common.version != VERSION || common.size as usize != std::mem::size_of::<SecureConfig>()
        || common.host != 1 || common.use_lan > 2
        || !(u32::from(MIN_ROOM_CAPACITY)..=u32::from(MAX_ROOM_CAPACITY)).contains(&config.capacity)
    {
        return Err(INVALID);
    }
    let (Some(entropy), Some(send)) = (common.entropy, config.send) else { return Err(INVALID); };
    let bound: SocketAddrV4 = common.bind.into();
    if bound.port() == 0 {
        return Err(INVALID);
    }
    let lan = if common.use_lan != 0 {
        Some(LanConfig::new(Ipv4Addr::from(common.lan_ipv4), Ipv4Addr::from(common.lan_mask))
            .map(|lan| if common.use_lan == 2 { lan.without_broadcast() } else { lan })
            .ok_or(INVALID)?)
    } else {
        None
    };
    let seeds: Vec<_> = seeds.iter().copied().map(Into::into).collect();
    let socket = SendSocket { bound, send, context: config.send_context as usize };
    let (dht, ingress) = Rendezvous::with_ingress(socket, &seeds, lan.is_some()).map_err(|_| IO_ERROR)?;
    Ok(MultiHostTransport { dht, ingress, lan, entropy })
}

fn multi_host_handle(
    room: Box<SecureRendezvous>, ingress: IngressQueue, entropy: RandomFill,
    config: &MultiHostConfig,
) -> *mut c_void {
    Box::into_raw(Box::new(Handle {
        retired_observer: crate::secure::Observer::default(),
        room: Some(room),
        replay: None,
        entropy,
        entropy_context: config.common.entropy_context,
        poisoned: false,
        ingress: Some(ingress),
        guest: None,
    })).cast()
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m1_open_host(
    config: *const MultiHostConfig, seeds: *const Endpoint, count: u32, utc: u64, now: u64,
    out: *mut *mut c_void,
) -> u32 {
    unsafe { eden_room_m3b_open_host(config, seeds, count, utc, now, 0, out) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_open_host(
    config: *const MultiHostConfig, seeds: *const Endpoint, count: u32, utc: u64, now: u64,
    transfer_policy: u32, out: *mut *mut c_void,
) -> u32 {
    let (Some(config), Some(out)) = (unsafe { config.as_ref() }, unsafe { out.as_mut() })
    else { return INVALID; };
    *out = ptr::null_mut();
    let Some(policy) = u8::try_from(transfer_policy).ok().and_then(crate::secure::TransferPolicy::decode)
    else { return INVALID; };
    if count as usize > MAX_CONTACTS || (count != 0 && seeds.is_null()) {
        return INVALID;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let seeds = if count == 0 { &[] } else { unsafe { slice::from_raw_parts(seeds, count as usize) } };
        let MultiHostTransport { dht, ingress, lan, entropy } = match multi_host_transport(config, seeds) {
            Ok(transport) => transport,
            Err(status) => return status,
        };
        let mut fill = random(entropy, config.common.entropy_context);
        let Ok(code) = RoomCode::generate(&mut fill) else { return IO_ERROR; };
        let Ok(room) = SecureRendezvous::new_host_with_policy(
            dht, (config.capacity as u8, policy), code, lan, utc, now, &mut fill,
        )
        else { return IO_ERROR; };
        *out = multi_host_handle(room, ingress, entropy, config);
        OK
    })).unwrap_or(PANIC)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m1_ingest(
    handle: *mut c_void, from: Endpoint, bytes: *const u8, len: usize, outcome: *mut u32,
) -> u32 {
    if bytes.is_null() || outcome.is_null() || len > 65_535 {
        return INVALID;
    }
    call(handle, |handle| {
        let Some(ingress) = &handle.ingress else { return INVALID; };
        let data = unsafe { slice::from_raw_parts(bytes, len) };
        unsafe { outcome.write(ingress.ingest(from.into(), data) as u32); }
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m1_ingress_drops(
    handle: *mut c_void, out: *mut crate::IngressDrops,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    call(handle, |handle| {
        let Some(queue) = &handle.ingress else { return INVALID; };
        unsafe { out.write(queue.drops()); }
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m1_next_attachment(
    handle: *mut c_void, out: *mut MultiAttachment,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    call(handle, |handle| {
        let Some(attachment) = handle.room.as_mut().and_then(|room| room.next_attachment())
        else { return NO_RESULT; };
        unsafe { out.write(MultiAttachment {
            seat: attachment.seat.get(), peer: attachment.peer.into(), until_ms: attachment.until_ms,
        }); }
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m1_occupancy(
    handle: *mut c_void, now: u64, out: *mut MultiOccupancy,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    call(handle, |handle| {
        let Some(counts) = handle.room.as_mut().and_then(|room| room.occupancy(now))
        else { return NO_RESULT; };
        unsafe { out.write(MultiOccupancy {
            capacity: counts.capacity.into(), reserved: counts.reserved.into(),
            attaching: counts.attaching.into(), members: counts.members.into(),
        }); }
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m1_seat(
    handle: *mut c_void, seat: u64, action: u32, now: u64,
) -> u32 {
    let Some(seat) = SeatId::from_raw(seat) else { return INVALID; };
    call(handle, |handle| {
        let Some(room) = &mut handle.room else { return NO_RESULT; };
        let applied = match action {
            0 => room.seat_live(seat, now),
            1 => room.attached(seat, now),
            2 => room.release(seat),
            _ => return INVALID,
        };
        if applied { OK } else { NO_RESULT }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m1_verify_attach(
    handle: *mut c_void, seat: u64, from: Endpoint, now: u64, challenge: *const [u8; 16],
    join: *const u8, len: usize, proof: *const [u8; 32],
) -> u32 {
    let Some(seat) = SeatId::from_raw(seat) else { return INVALID; };
    if join.is_null() || !(1..=JOIN_FIELDS_MAX).contains(&len) || challenge.is_null() || proof.is_null() {
        return INVALID;
    }
    call(handle, |handle| {
        let data = unsafe { slice::from_raw_parts(join, len) };
        let valid = handle.room.as_mut().is_some_and(|room| {
            room.verify_attach(seat, from.into(), now, unsafe { &*challenge }, data, unsafe { &*proof })
        });
        if valid { OK } else { NO_RESULT }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m1_take_guest(
    handle: *mut c_void, out: *mut MultiGuest, out_socket: *mut usize,
) -> u32 {
    if out.is_null() || out_socket.is_null() {
        return INVALID;
    }
    call(handle, |handle| {
        if handle.ingress.is_some() {
            return INVALID;
        }
        let Some(room) = &mut handle.room else { return NO_RESULT; };
        let Some(handoff) = room.take_handoff() else { return NO_RESULT; };
        let Some(grant) = handoff.authenticated.grant() else { return NO_RESULT; };
        let info = MultiGuest { binding: room.bound().into(), peer: handoff.authenticated.peer.into(),
            capacity: grant.capacity.into() };
        handle.retired_observer = std::mem::take(&mut room.observer);
        let Some(socket) = handle.room.take().and_then(|room| room.into_native_socket()) else {
            return IO_ERROR;
        };
        #[cfg(unix)]
        let native = std::os::fd::IntoRawFd::into_raw_fd(socket) as usize;
        #[cfg(windows)]
        let native = std::os::windows::io::IntoRawSocket::into_raw_socket(socket) as usize;
        handle.guest = Some(handoff.authenticated);
        unsafe { out.write(info); out_socket.write(native); }
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m1_attach_proof(
    handle: *mut c_void, challenge: *const [u8; 16], join: *const u8, len: usize, out: *mut [u8; 32],
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write([0; 32]); }
    if join.is_null() || challenge.is_null() || !(1..=JOIN_FIELDS_MAX).contains(&len) {
        return INVALID;
    }
    call(handle, |handle| {
        let proof = handle.guest.as_ref().and_then(|guest| guest.attach_proof(
            unsafe { &*challenge }, unsafe { slice::from_raw_parts(join, len) },
        ));
        let Some(proof) = proof else { return NO_RESULT; };
        unsafe { out.write(proof); }
        OK
    })
}

enum HostWork {
    Rotation(Box<HostDerivation>),
    Reopen(HostReopen),
}

struct CompletedHostWork {
    reopened: bool,
    result: HostDerived,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m1_host_work(
    handle: *mut c_void, reopen: u32, utc: u64, now: u64, out: *mut *mut c_void,
) -> u32 {
    let Some(out) = (unsafe { out.as_mut() }) else { return INVALID; };
    *out = ptr::null_mut();
    if reopen > 1 {
        return INVALID;
    }
    call(handle, |handle| {
        let Some(room) = &mut handle.room else { return NO_RESULT; };
        let work = if reopen == 0 {
            room.take_host_derivation().map(HostWork::Rotation)
        } else {
            match room.begin_reopen(utc, now, &mut random(handle.entropy, handle.entropy_context)) {
                Ok(work) => work.map(HostWork::Reopen),
                Err(_) => return IO_ERROR,
            }
        };
        let Some(work) = work else { return NO_RESULT; };
        *out = Box::into_raw(Box::new(work)).cast();
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m1_run_host_work(
    work: *mut c_void, out: *mut *mut c_void,
) -> u32 {
    let Some(out) = (unsafe { out.as_mut() }) else { return INVALID; };
    *out = ptr::null_mut();
    if work.is_null() {
        return INVALID;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let work = unsafe { Box::from_raw(work.cast::<HostWork>()) };
        let (reopened, result) = match *work {
            HostWork::Rotation(work) => (false, work.run()),
            HostWork::Reopen(work) => (true, work.run()),
        };
        *out = Box::into_raw(Box::new(CompletedHostWork { reopened, result })).cast();
        OK
    })).unwrap_or(PANIC)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m1_finish_host_work(
    handle: *mut c_void, work: *mut c_void, utc: u64, now: u64,
) -> u32 {
    if work.is_null() {
        return INVALID;
    }
    let work = unsafe { Box::from_raw(work.cast::<CompletedHostWork>()) };
    call(handle, |handle| {
        let Some(room) = &mut handle.room else { return NO_RESULT; };
        let applied = if work.reopened {
            room.finish_reopen(work.result, utc, now, &mut random(handle.entropy, handle.entropy_context))
        } else {
            room.complete_host_derivation(work.result)
        };
        match applied {
            Ok(true) => OK,
            Ok(false) => NO_RESULT,
            Err(_) => IO_ERROR,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m1_drop_host_work(work: *mut c_void, complete: u32) {
    if !work.is_null() {
        match complete {
            0 => drop(unsafe { Box::from_raw(work.cast::<HostWork>()) }),
            1 => drop(unsafe { Box::from_raw(work.cast::<CompletedHostWork>()) }),
            _ => {}
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_display(
    pointer: *mut c_void,
    out: *mut SecureDisplay,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    call(pointer, |handle| {
        let mut snapshot = SecureDisplay::default();
        match handle.room.as_ref().map(|room| room.code_display()) {
            None | Some(CodeDisplay::Inactive) => {}
            Some(CodeDisplay::Refreshing) => snapshot.state = 1,
            Some(CodeDisplay::Current { code, remaining_seconds }) => {
                snapshot.state = 2;
                snapshot.code = *code;
                snapshot.remaining_seconds = remaining_seconds;
            }
        }
        unsafe { ptr::copy_nonoverlapping(&snapshot, out, 1) };
        snapshot.code.zeroize();
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_request_new_code(handle: *mut c_void) -> u32 {
    call(handle, |handle| {
        if handle.room.as_mut().is_some_and(|room| room.request_new_code()) { OK } else { NO_RESULT }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_tick(
    handle: *mut c_void,
    utc_seconds: u64,
    now_ms: u64,
    out: *mut SecurePoll,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    call(handle, |handle| {
        let Some(room) = handle.room.as_mut() else {
            return NO_RESULT;
        };
        if room
            .tick(
                utc_seconds,
                now_ms,
                &mut random(handle.entropy, handle.entropy_context),
            )
            .is_err()
        {
            room.close();
            return IO_ERROR;
        }
        let publication = room.publications();
        let progress = room.progress();
        let progress_flags = [
            progress.peer_record_seen,
            progress.symmetric_peer_seen,
            progress.handoff_ready,
            progress.final_send_pending,
            progress.first_ack_ms.is_some(),
            progress.first_close_ack_ms.is_some(),
            progress.cache_bootstrap_active,
        ]
        .into_iter()
        .enumerate()
        .fold(0, |flags, (bit, set)| flags | u32::from(set) << bit) | (u32::from(room.guest_full()) << 7)
            // Ruling 1407: bit 8, the volunteer search runs ("Looking for a volunteer…").
            | (u32::from(progress.volunteer_search) << 8);
        let availability = match room.availability(now_ms) {
            Availability::Open => 0,
            Availability::Full => 1,
            Availability::Expired => 2,
            Availability::Closed => 3,
            Availability::Paused => 4,
        };
        unsafe {
            out.write(SecurePoll {
                availability,
                acks: publication.acks,
                published: publication.published,
                traversal_refusals: room.stats().traversal_refusals,
                incompatible_frames: room.incompatible_frames(),
                progress_flags,
                first_ack_ms: progress.first_ack_ms.unwrap_or_default(),
                first_close_ack_ms: progress.first_close_ack_ms.unwrap_or_default(),
            })
        };
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_local_state(
    handle: *mut c_void,
    action: u32,
    now_ms: u64,
) -> u32 {
    call(handle, |handle| {
        let Some(room) = handle.room.as_mut() else {
            return NO_RESULT;
        };
        match action {
            0 => room.activity(now_ms),
            1 => room.mark_full(now_ms),
            2 => room.close(),
            _ => return INVALID,
        }
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_next_mark(
    handle: *mut c_void,
    out: *mut crate::secure::StepMark,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    call(handle, |handle| {
        let mark = match handle.room.as_mut() {
            Some(room) => room.next_mark(),
            None => handle.retired_observer.pop(),
        };
        let Some(mark) = mark else { return NO_RESULT; };
        unsafe { out.write(mark) };
        OK
    })
}

/// # Safety
/// A non-null output must point to writable storage. The handle must be null or
/// live and accessed exclusively by its owning worker.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_next_room_full(
    handle: *mut c_void,
    out: *mut SecureRoomFull,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write(SecureRoomFull::default()) };
    call(handle, |handle| {
        let observation = match handle.room.as_mut() {
            Some(room) => room.next_room_full(),
            None => handle.retired_observer.pop_room_full(),
        };
        let record = match observation {
            Some(crate::secure::RoomFullObservation::Counts(counts)) => {
                SecureRoomFull { counts, ..Default::default() }
            },
            Some(crate::secure::RoomFullObservation::Overflow(dropped)) => {
                SecureRoomFull { dropped, ..Default::default() }
            },
            None => return NO_RESULT,
        };
        unsafe { out.write(record) };
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_take_socket(
    handle: *mut c_void,
    out: *mut SecureHandoff,
    out_socket: *mut usize,
) -> u32 {
    if out.is_null() || out_socket.is_null() {
        return INVALID;
    }
    call(handle, |handle| {
        let Some(room) = handle.room.as_mut() else {
            return NO_RESULT;
        };
        let Some(handoff) = room.take_handoff() else {
            return NO_RESULT;
        };
        let binding = room.bound().into();
        let peer = handoff.authenticated.peer.into();
        handle.replay = handoff.final_reply;
        handle.retired_observer = std::mem::take(&mut room.observer);
        let socket = handle.room.take()
            .expect("live room just supplied its handoff")
            .into_native_socket()
            .expect("the C ABI creates only native sockets");
        #[cfg(unix)]
        let native = std::os::fd::IntoRawFd::into_raw_fd(socket) as usize;
        #[cfg(windows)]
        let native = std::os::windows::io::IntoRawSocket::into_raw_socket(socket) as usize;
        unsafe {
            out.write(SecureHandoff {
                binding,
                peer,
                key: *handoff.authenticated.session_key(),
                can_replay: u32::from(handle.replay.is_some()),
            });
            out_socket.write(native);
        }
        OK
    })
}

/// Write the application password from a successful handoff.
///
/// # Safety
/// Non-null arguments must point to a readable handoff and a writable 32-byte
/// output buffer. The caller owns and must wipe both secret buffers after use.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_room_password(
    handoff: *const SecureHandoff,
    out: *mut [u8; 32],
) -> u32 {
    if handoff.is_null() || out.is_null() {
        return INVALID;
    }
    let password = crate::secure::room_password(unsafe { &(*handoff).key });
    unsafe { out.write(*password) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_replay(
    handle: *mut c_void,
    peer: Endpoint,
    data: *const [u8; PACKET_LEN],
    now_ms: u64,
    out: *mut [u8; PACKET_LEN],
) -> u32 {
    if data.is_null() || out.is_null() {
        return INVALID;
    }
    call(handle, |handle| {
        let Some(replay) = handle.replay.as_mut() else {
            return NO_RESULT;
        };
        let Some(reply) = replay.reply(peer.into(), unsafe { &*data }, now_ms) else {
            return NO_RESULT;
        };
        unsafe { out.write(*reply) };
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_stop(handle: *mut *mut c_void) -> u32 {
    if handle.is_null() {
        return INVALID;
    }
    let pointer = unsafe { handle.replace(ptr::null_mut()) };
    if pointer.is_null() {
        return OK;
    }
    catch_unwind(AssertUnwindSafe(|| unsafe {
        drop(Box::from_raw(pointer.cast::<Handle>()))
    }))
    .map_or(PANIC, |_| OK)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_seed(
    handle: *mut c_void,
    seeds: *const Endpoint,
    count: u32,
) -> u32 {
    if count as usize > MAX_CONTACTS || (count != 0 && seeds.is_null()) {
        return INVALID;
    }
    call(handle, |handle| {
        let Some(room) = handle.room.as_mut() else {
            return NO_RESULT;
        };
        if count == 0 {
            return OK;
        }
        let contacts: Vec<_> = unsafe { slice::from_raw_parts(seeds, count as usize) }
            .iter()
            .copied()
            .map(Into::into)
            .collect();
        room.seed(&contacts).map_or(IO_ERROR, |_| OK)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_routing_start(
    handle: *mut c_void, flags: u32, cache: *const u8, cache_len: usize, utc_seconds: u64,
) -> u32 {
    let mode = match flags {
        0 => RoutingStart::UseCache,
        1 => RoutingStart::Cold,
        _ => return INVALID,
    };
    if cache_len != 0 && cache.is_null() {
        return INVALID;
    }
    call(handle, |handle| {
        let Some(room) = handle.room.as_mut() else { return INVALID; };
        let bytes: &[u8] = if mode == RoutingStart::Cold || cache_len == 0 {
            &[]
        } else if cache_len > ROUTING_CACHE_MAX {
            // Reject the whole prior blob without reading it.
            &[0]
        } else {
            unsafe { slice::from_raw_parts(cache, cache_len) }
        };
        room.routing_start(mode, bytes, utc_seconds).map_or(INVALID, |_| OK)
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_routing_export(
    handle: *mut c_void, out: *mut u8, capacity: usize, utc_seconds: u64, out_len: *mut usize,
) -> u32 {
    if out_len.is_null() || (capacity != 0 && out.is_null()) {
        return INVALID;
    }
    call(handle, |handle| {
        unsafe { out_len.write(0); }
        let Some(room) = handle.room.as_ref() else { return NO_RESULT; };
        let mut buffer = vec![0u8; capacity.min(ROUTING_CACHE_MAX)];
        match room.routing_export(&mut buffer, utc_seconds) {
            Ok(Some(size)) => {
                // The caller's writable buffer may be uninitialized.
                unsafe {
                    ptr::copy_nonoverlapping(buffer.as_ptr(), out, size);
                    out_len.write(size);
                }
                OK
            }
            Ok(None) => NO_RESULT,
            Err(_) => INVALID,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_contacts(
    handle: *mut c_void,
    out: *mut Endpoint,
    capacity: u32,
    count: *mut u32,
) -> u32 {
    if count.is_null() || (capacity != 0 && out.is_null()) {
        return INVALID;
    }
    call(handle, |handle| {
        let Some(room) = handle.room.as_mut() else {
            return NO_RESULT;
        };
        let contacts = room.contacts();
        unsafe { count.write(contacts.len() as u32) };
        if (capacity as usize) < contacts.len() {
            return 4;
        }
        for (index, endpoint) in contacts.into_iter().enumerate() {
            unsafe { out.add(index).write(endpoint.into()) };
        }
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_bound(handle: *mut c_void, out: *mut Endpoint) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    call(handle, |handle| {
        let Some(room) = handle.room.as_ref() else {
            return NO_RESULT;
        };
        unsafe { out.write(room.bound().into()) };
        OK
    })
}

/// A guest lets the host speak first and opens only its own router meanwhile. NO_RESULT: today's order stays.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_host_first(handle: *mut c_void, wait_ms: u32, hops: u32) -> u32 {
    if !(1..=10_000).contains(&wait_ms) || !(1..=32).contains(&hops) { return INVALID; }
    call(handle, |handle| {
        let Some(room) = handle.room.as_mut() else { return NO_RESULT; };
        if room.can_open_own_router(hops) && room.let_host_go_first(u64::from(wait_ms), Some(hops)) { OK } else { NO_RESULT }
    })
}

/// The local address the socket uses now. OK: a change, NO_RESULT: nothing new.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_v3_lan_now(
    handle: *mut c_void, ipv4: *const [u8; 4], mask: *const [u8; 4],
) -> u32 {
    let (Some(ipv4), Some(mask)) = (unsafe { ipv4.as_ref() }, unsafe { mask.as_ref() }) else { return INVALID; };
    let Some(lan) = LanConfig::new(Ipv4Addr::from(*ipv4), Ipv4Addr::from(*mask)) else { return INVALID; };
    call(handle, |handle| {
        if handle.room.as_mut().is_some_and(|room| room.lan_now(lan)) { OK } else { NO_RESULT }
    })
}

/// Tests only: a room handle around a fixture's rendezvous (and its taken guest), so a test drives the C calls on
/// the same objects the fixture ticks.
#[cfg(test)]
pub(crate) mod test_handle {
    use super::*;

    unsafe extern "C" fn counter_entropy(_: *mut c_void, out: *mut u8, len: usize) -> u32 {
        static NEXT: std::sync::atomic::AtomicU8 = std::sync::atomic::AtomicU8::new(1);
        for index in 0..len {
            unsafe { out.add(index).write(NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)) };
        }
        0
    }

    pub(crate) fn wrap(room: Box<SecureRendezvous>, guest: Option<Authenticated>) -> *mut c_void {
        Box::into_raw(Box::new(Handle {
            retired_observer: crate::secure::Observer::default(),
            room: Some(room),
            replay: None,
            entropy: counter_entropy,
            entropy_context: ptr::null_mut(),
            poisoned: false,
            ingress: None,
            guest,
        }))
        .cast()
    }

    /// The handle's rendezvous, for the fixture's own ticking.
    pub(crate) fn room<'a>(handle: *mut c_void) -> &'a mut Box<SecureRendezvous> {
        unsafe { handle.cast::<Handle>().as_mut() }.and_then(|handle| handle.room.as_mut()).expect("a wrapped room")
    }

    pub(crate) fn free(handle: *mut c_void) {
        drop(unsafe { Box::from_raw(handle.cast::<Handle>()) });
    }
}

#[cfg(test)]
mod code_tests {
    use super::*;

    unsafe extern "C" fn fixed_entropy(context: *mut c_void, out: *mut u8, len: usize) -> u32 {
        if len != 5 || context.is_null() {
            return 1;
        }
        unsafe { out.copy_from_nonoverlapping(context.cast::<u8>(), len) };
        0
    }

    #[test]
    fn room_code_abi_formats_and_reports_invalid_and_entropy_errors() {
        let mut input = *b"abcd efgh";
        let input_ptr = input.as_mut_ptr();
        assert_eq!(unsafe { eden_room_code_canonicalize(input_ptr, input.len(), input_ptr.cast()) }, OK);
        assert!(input[..8] == *b"ABCDEFGH");
        assert_eq!(unsafe { eden_room_code_display(input_ptr.cast(), input_ptr.cast()) }, OK);
        assert!(input == *b"ABCD-EFGH");

        let mut canon = [255; 8];
        assert_eq!(unsafe { eden_room_code_canonicalize(ptr::null(), 0, &mut canon) }, INVALID);
        assert!(canon == [0; 8]);
        let mut display = [255; 9];
        assert_eq!(unsafe { eden_room_code_display(&[b'U'; 8], &mut display) }, INVALID);
        assert!(display == [0; 9]);

        let mut fixed = [255u8; 5];
        assert_eq!(unsafe { eden_room_code_generate(Some(fixed_entropy), fixed.as_mut_ptr().cast(), &mut canon) }, OK);
        assert!(canon == [b'Z'; 8]);
        assert_eq!(unsafe { eden_room_code_generate(Some(fixed_entropy), ptr::null_mut(), &mut canon) }, IO_ERROR);
        assert!(canon == [0; 8]);
        assert_eq!(unsafe { eden_room_code_generate(None, ptr::null_mut(), &mut canon) }, INVALID);
        assert!(canon == [0; 8]);
    }

    #[test]
    fn invalid_guest_code_clears_outputs_before_room_creation() {
        let config = SecureConfig {
            version: VERSION,
            size: std::mem::size_of::<SecureConfig>() as u32,
            bind: std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
            host: 0,
            use_lan: 0,
            lan_ipv4: [0; 4],
            lan_mask: [0; 4],
            entropy: Some(fixed_entropy),
            entropy_context: ptr::null_mut(),
        };
        let mut handle = ptr::dangling_mut::<c_void>();
        let mut reserved = [255; 8];
        assert_eq!(unsafe {
            eden_room_v3_open(&config, ptr::null(), 0, &[b'U'; 8], &mut reserved, 0, 0, &mut handle)
        }, INVALID);
        assert!(handle.is_null() && reserved == [0; 8]);
    }

    unsafe extern "C" fn counting_entropy(_: *mut c_void, out: *mut u8, len: usize) -> u32 {
        for at in 0..len { unsafe { out.add(at).write(at as u8 + 1) }; }
        0
    }

    #[test]
    fn a_joiner_on_a_socket_of_this_system_lets_the_host_go_first_once() {
        for host in [0, 1] {
            let config = SecureConfig {
                version: VERSION,
                size: std::mem::size_of::<SecureConfig>() as u32,
                bind: std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
                host,
                use_lan: 2,
                lan_ipv4: [192, 168, 12, 10],
                lan_mask: [255, 255, 255, 0],
                entropy: Some(counting_entropy),
                entropy_context: ptr::null_mut(),
            };
            let (mut handle, code) = (ptr::null_mut::<c_void>(), *b"12345678");
            assert_eq!(unsafe {
                eden_room_v3_open(&config, ptr::null(), 0, if host == 1 { ptr::null() } else { &code }, ptr::null_mut(), 37_800, 0, &mut handle)
            }, OK);
            let first = |wait, hops| unsafe { eden_room_v3_host_first(handle, wait, hops) };
            for (wait, hops) in [(0, 4), (10_001, 4), (6_000, 0), (6_000, 33)] { assert_eq!(first(wait, hops), INVALID); }
            assert_eq!(first(6_000, 4), if host == 1 { NO_RESULT } else { OK });
            let mut polled = SecurePoll::default();
            assert_eq!(unsafe { eden_room_v3_tick(handle, 37_800, 1, &mut polled) }, OK);
            assert_eq!(first(6_000, 4), NO_RESULT, "too late once it ran");
            assert_eq!(unsafe { eden_room_v3_stop(&mut handle) }, OK);
        }
        assert_eq!(unsafe { eden_room_v3_host_first(ptr::null_mut(), 6_000, 4) }, INVALID);
    }

    #[test]
    fn the_address_of_now_is_taken_once_and_only_a_private_one() {
        for use_lan in [0, 1, 2] {
            let config = SecureConfig {
                version: VERSION,
                size: std::mem::size_of::<SecureConfig>() as u32,
                bind: std::net::SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
                host: 1,
                use_lan,
                lan_ipv4: [192, 168, 12, 10],
                lan_mask: [255, 255, 255, 0],
                entropy: Some(counting_entropy),
                entropy_context: ptr::null_mut(),
            };
            let mut handle = ptr::null_mut::<c_void>();
            assert_eq!(unsafe {
                eden_room_v3_open(&config, ptr::null(), 0, ptr::null(), ptr::null_mut(), 37_800, 0, &mut handle)
            }, OK);
            let now = |ip: [u8; 4], mask: [u8; 4]| unsafe { eden_room_v3_lan_now(handle, &ip, &mask) };
            let mask = [255, 255, 255, 0];
            assert_eq!(now(config.lan_ipv4, mask), if use_lan == 0 { OK } else { NO_RESULT });
            assert_eq!(now([192, 168, 12, 11], mask), OK);
            assert_eq!(now([192, 168, 12, 11], mask), NO_RESULT);
            for (ip, mask) in [([0; 4], mask), ([23, 1, 1, 1], mask), ([169, 254, 3, 4], mask), ([192, 168, 12, 12], [0; 4])] {
                assert_eq!(now(ip, mask), INVALID);
            }
            assert_eq!(now([192, 168, 12, 11], mask), NO_RESULT, "a refused address changes nothing");
            assert_eq!(unsafe { eden_room_v3_lan_now(handle, ptr::null(), &mask) }, INVALID);
            assert_eq!(unsafe { eden_room_v3_lan_now(ptr::null_mut(), &mask, &mask) }, INVALID);
            assert_eq!(unsafe { eden_room_v3_stop(&mut handle) }, OK);
        }
    }
}