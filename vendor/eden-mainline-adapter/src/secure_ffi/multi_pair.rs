//! C bridge for the stage-two room worker.

use std::{ffi::c_void, net::Ipv4Addr, ptr, slice};
use zeroize::Zeroizing;

use super::{call, random, Endpoint, INVALID, NO_RESULT, OK, RandomFill};

const RELAY_REQUIRED: u32 = 7;
const HANDOVER_PENDING: u32 = 8;
use crate::secure::{
    roster_limits::MAX_ROOM_MEMBERS,
    member_control::{
        Introduction, MemberControl, Roster, RosterAddresses, ROSTER_ADDRESSES_FRAME_LEN,
    },
    pair_handover::RetainedPairs,
    pair_session::{
        PairPacket, PairSession, AUTHORITY_PAYLOAD_MAX, PAIR_OVERHEAD, PAIR_PAYLOAD_MAX,
        STREAM_OVERHEAD, STREAM_PAYLOAD_MAX,
    },
    pairs::{Cutover, PairIdentity, Transport, PROBE_LEN},
    recovery::{RecoverySends, is_direct_recovery},
    reachability::HandoverAsk,
    SeatId,
};

#[repr(C)]
pub struct MemberInfo {
    room: [u8; 16],
    member: [u8; 16],
    coordinator_generation: u64,
    roster_generation: u64,
    capacity: u32,
}

#[repr(C)]
pub struct RosterInfo {
    generation: u64,
    coordinator: [u8; 16],
    members: [[u8; 16]; MAX_ROOM_MEMBERS],
}

impl RosterInfo {
    pub(super) fn roster(&self) -> Option<Roster> {
        Roster::new(self.generation, self.coordinator, self.members)
    }
}

impl From<Roster> for RosterInfo {
    fn from(roster: Roster) -> Self {
        let mut members = [[0; 16]; MAX_ROOM_MEMBERS];
        members[..roster.members().len()].copy_from_slice(roster.members());
        Self {
            generation: roster.generation(),
            coordinator: roster.coordinator(),
            members,
        }
    }
}

#[repr(C)]
pub struct RosterAddressesInfo {
    generation: u64,
    addrs: [[u8; 4]; MAX_ROOM_MEMBERS],
}

#[repr(C)]
pub struct IntroInfo {
    room: [u8; 16],
    pair: [u8; 16],
    coordinator_generation: u64,
    roster_generation: u64,
    members: [[u8; 16]; 2],
    candidates: [Endpoint; 4],
    lifetime_ms: u32,
}

impl IntroInfo {
    fn identity(&self) -> PairIdentity {
        PairIdentity {
            room: self.room,
            pair: self.pair,
            coordinator_generation: self.coordinator_generation,
            roster_generation: self.roster_generation,
            members: self.members,
        }
    }
}

#[repr(C)]
#[derive(Default)]
pub struct PairResult {
    kind: u32,
    bytes: u32,
    first_sequence: u64,
    incarnation: u64,
    endpoint: Endpoint,
}

impl PairResult {
    pub(super) fn stream(authenticated: &[u8], bytes: usize) -> Self {
        Self {
            kind: 7,
            bytes: bytes as u32,
            first_sequence: u64::from_be_bytes(authenticated[24..32].try_into().expect("authenticated header")),
            incarnation: u64::from_be_bytes(authenticated[32..40].try_into().expect("authenticated header")),
            endpoint: Endpoint::default(),
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_take_control(
    pointer: *mut c_void,
    seat_id: u64,
    now: u64,
    out: *mut *mut MemberControl,
    info: *mut MemberInfo,
) -> u32 {
    if out.is_null() || info.is_null() {
        return INVALID;
    }
    unsafe {
        out.write(ptr::null_mut());
    }
    call(pointer, |handle| {
        let control = if seat_id == 0 {
            handle
                .guest
                .as_mut()
                .and_then(|guest| guest.take_member_control())
        } else {
            SeatId::from_raw(seat_id)
                .and_then(|seat| handle.room.as_mut()?.take_seat_control(seat, now))
        };
        let Some(control) = control else {
            return NO_RESULT;
        };
        let grant = control.grant();
        unsafe {
            info.write(MemberInfo {
                room: grant.room,
                member: grant.member,
                coordinator_generation: grant.coordinator_generation,
                roster_generation: grant.roster_generation,
                capacity: grant.capacity.into(),
            });
            out.write(Box::into_raw(control));
        }
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_control_stop(pointer: *mut MemberControl) {
    if !pointer.is_null() {
        drop(unsafe { Box::from_raw(pointer) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_seal_roster(
    pointer: *mut MemberControl,
    roster: *const RosterInfo,
    out: *mut u8,
    capacity: usize,
) -> usize {
    if out.is_null() || !(1..=512).contains(&capacity) {
        return 0;
    }
    let (Some(control), Some(roster)) = (unsafe { (pointer.as_mut(), roster.as_ref()) }) else {
        return 0;
    };
    let Some(roster) = roster.roster() else {
        return 0;
    };
    control
        .seal_roster(roster, unsafe { slice::from_raw_parts_mut(out, capacity) })
        .unwrap_or(0)
}

/// DESIGN-paths §4a (Ruling b'): the creator's roster frame again, carrying its changed volunteer lane list. The
/// products call it for each member control on every pass and send what it writes; 0 when nothing changed.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_reseal_lanes(
    pointer: *mut MemberControl,
    out: *mut u8,
    capacity: usize,
) -> usize {
    if out.is_null() || !(1..=512).contains(&capacity) {
        return 0;
    }
    let Some(control) = (unsafe { pointer.as_mut() }) else {
        return 0;
    };
    control
        .reseal_lanes(unsafe { slice::from_raw_parts_mut(out, capacity) })
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_open_roster(
    pointer: *mut MemberControl,
    input: *const u8,
    len: usize,
    out: *mut RosterInfo,
) -> u32 {
    if input.is_null() || out.is_null() || !(1..=512).contains(&len) {
        return INVALID;
    }
    let Some(control) = (unsafe { pointer.as_mut() }) else {
        return INVALID;
    };
    let Some(roster) = control.open_roster(unsafe { slice::from_raw_parts(input, len) }) else {
        return NO_RESULT;
    };
    unsafe {
        out.write(roster.into());
    }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_roster_generation(
    pointer: *mut c_void, out: *mut u64,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    call(pointer, |handle| {
        let Some(generation) = handle.room.as_ref().and_then(|room| room.roster_generation())
        else {
            return NO_RESULT;
        };
        unsafe { out.write(generation) };
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_seal_addresses(
    pointer: *mut MemberControl,
    map: *const RosterAddressesInfo,
    out: *mut u8,
    capacity: usize,
) -> usize {
    if out.is_null() || capacity < ROSTER_ADDRESSES_FRAME_LEN {
        return 0;
    }
    let (Some(control), Some(map)) = (unsafe { (pointer.as_mut(), map.as_ref()) }) else {
        return 0;
    };
    let addresses = RosterAddresses {
        generation: map.generation,
        addresses: map.addrs.map(Ipv4Addr::from),
    };
    control
        .seal_addresses(addresses, unsafe {
            slice::from_raw_parts_mut(out, ROSTER_ADDRESSES_FRAME_LEN)
        })
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_open_addresses(
    pointer: *mut MemberControl,
    input: *const u8,
    len: usize,
    out: *mut RosterAddressesInfo,
) -> u32 {
    if input.is_null() || out.is_null() || len != ROSTER_ADDRESSES_FRAME_LEN {
        return INVALID;
    }
    let Some(control) = (unsafe { pointer.as_mut() }) else {
        return INVALID;
    };
    let Some(map) = control.open_addresses(unsafe { slice::from_raw_parts(input, len) }) else {
        return NO_RESULT;
    };
    unsafe {
        out.write(RosterAddressesInfo {
            generation: map.generation,
            addrs: map.addresses.map(|address| address.octets()),
        });
    }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_seal_intro(
    pointer: *mut MemberControl,
    intro: *const IntroInfo,
    secret: *const [u8; 32],
    out: *mut u8,
    capacity: usize,
) -> usize {
    if out.is_null() || !(1..=512).contains(&capacity) {
        return 0;
    }
    let (Some(control), Some(intro), Some(secret)) =
        (unsafe { (pointer.as_mut(), intro.as_ref(), secret.as_ref()) })
    else {
        return 0;
    };
    let candidates = intro.candidates.map(|ep| {
        let addr: std::net::SocketAddrV4 = ep.into();
        if addr.port() == 0 {
            None
        } else {
            Some(addr)
        }
    });
    let Some(intro) = Introduction::new(
        intro.identity(),
        Zeroizing::new(*secret),
        intro.lifetime_ms,
        candidates,
    ) else {
        return 0;
    };
    control
        .seal_introduction(&intro, unsafe { slice::from_raw_parts_mut(out, capacity) })
        .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_seal_own_intro(
    control: *mut MemberControl, intro: *const IntroInfo, secret: *const [u8; 32],
    now: u64, challenge: *const [u8; 16], out: *mut u8, capacity: usize, pair_out: *mut *mut PairSession,
) -> usize {
    if pair_out.is_null() { return 0; }
    unsafe { pair_out.write(ptr::null_mut()) };
    if out.is_null() || !(1..=512).contains(&capacity) { return 0; }
    let (Some(control), Some(info), Some(secret), Some(challenge)) =
        (unsafe { control.as_mut() }, unsafe { intro.as_ref() }, unsafe { secret.as_ref() },
            unsafe { challenge.as_ref() })
    else { return 0; };
    if info.candidates.iter().any(|&candidate| {
        std::net::SocketAddrV4::from(candidate) != std::net::SocketAddrV4::from(Endpoint::default())
    }) { return 0; }
    let Some(intro) = Introduction::new(info.identity(), Zeroizing::new(*secret), info.lifetime_ms, [None; 4])
        else { return 0; };
    let Some((size, pair)) = control.seal_own_introduction(
        &intro, now, *challenge, unsafe { slice::from_raw_parts_mut(out, capacity) },
    ) else { return 0; };
    unsafe { pair_out.write(Box::into_raw(Box::new(pair))) };
    size
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_open_intro(
    pointer: *mut MemberControl,
    input: *const u8,
    len: usize,
    now_ms: u64,
    challenge: *const [u8; 16],
    info: *mut IntroInfo,
    out: *mut *mut PairSession,
) -> u32 {
    if input.is_null() || info.is_null() || out.is_null() || !(1..=512).contains(&len) {
        return INVALID;
    }
    unsafe {
        out.write(ptr::null_mut());
    }
    let (Some(control), Some(challenge)) = (unsafe { (pointer.as_mut(), challenge.as_ref()) })
    else {
        return INVALID;
    };
    if *challenge == [0; 16] {
        return INVALID;
    }
    let Some(intro) =
        control.open_introduction(unsafe { slice::from_raw_parts(input, len) }, now_ms)
    else {
        return NO_RESULT;
    };
    let id = intro.identity();
    let candidates = intro
        .candidates()
        .map(|value| value.map(Endpoint::from).unwrap_or_default());
    let duration = intro.until_ms() - now_ms;
    let Some(pair) = intro.into_session(now_ms, *challenge) else {
        return NO_RESULT;
    };
    unsafe {
        info.write(IntroInfo {
            room: id.room,
            pair: id.pair,
            coordinator_generation: id.coordinator_generation,
            roster_generation: id.roster_generation,
            members: id.members,
            candidates,
            lifetime_ms: duration as u32,
        });
        out.write(Box::into_raw(Box::new(pair)));
    }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_pair_stop(pointer: *mut PairSession) {
    if !pointer.is_null() {
        drop(unsafe { Box::from_raw(pointer) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_probe(
    pointer: *mut PairSession,
    now: u64,
    out: *mut [u8; PROBE_LEN],
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    let Some(pair) = (unsafe { pointer.as_mut() }) else {
        return INVALID;
    };
    let Some(packet) = pair.probe(now) else {
        return NO_RESULT;
    };
    unsafe {
        out.write(packet);
    }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_receive_probe(
    pointer: *mut PairSession,
    from: Endpoint,
    input: *const [u8; PROBE_LEN],
    now: u64,
    out: *mut [u8; PROBE_LEN],
    result: *mut PairResult,
) -> u32 {
    if out.is_null() || result.is_null() {
        return INVALID;
    }
    let (Some(pair), Some(input)) = (unsafe { (pointer.as_mut(), input.as_ref()) }) else {
        return INVALID;
    };
    let Some(action) = pair.receive_probe(from.into(), input, now) else {
        return NO_RESULT;
    };
    let bytes = if let Some(reply) = action.reply {
        unsafe {
            out.write(reply);
        }
        PROBE_LEN as u32
    } else {
        0
    };
    unsafe {
        result.write(PairResult {
            kind: u32::from(action.established.is_some()),
            bytes,
            first_sequence: 0,
            incarnation: 0,
            endpoint: action.established.map(Endpoint::from).unwrap_or_default(),
        });
    }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_switch(
    pointer: *mut PairSession,
    action: u32,
    incarnation: u64,
    first_sequence: u64,
    out: *mut u8,
    capacity: usize,
) -> usize {
    if out.is_null() || !(1..=512).contains(&capacity) {
        return 0;
    }
    let Some(pair) = (unsafe { pointer.as_mut() }) else {
        return 0;
    };
    let out = unsafe { slice::from_raw_parts_mut(out, capacity) };
    match action {
        0 => pair.offer_direct(out),
        1 => pair.acknowledge_direct(
            Cutover {
                incarnation,
                first_sequence,
            },
            out,
        ),
        2 => pair.fallback(out),
        _ => None,
    }
    .unwrap_or(0)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_seal_data(
    pointer: *mut PairSession,
    input: *const u8,
    len: usize,
    out: *mut u8,
    capacity: usize,
    result: *mut PairResult,
) -> u32 {
    if input.is_null()
        || out.is_null()
        || result.is_null()
        || !(1..=PAIR_PAYLOAD_MAX).contains(&len)
        || !(len + PAIR_OVERHEAD..=PAIR_PAYLOAD_MAX + PAIR_OVERHEAD).contains(&capacity)
    {
        return INVALID;
    }
    let Some(pair) = (unsafe { pointer.as_mut() }) else {
        return INVALID;
    };
    if pair.handover_pending() {
        return HANDOVER_PENDING;
    }
    if pair.send_blocked() {
        return RELAY_REQUIRED;
    }
    let Some((route, bytes)) = pair
        .seal_data(unsafe { slice::from_raw_parts(input, len) }, unsafe {
            slice::from_raw_parts_mut(out, capacity)
        })
    else {
        return NO_RESULT;
    };
    let endpoint = match route {
        Transport::Hub => None,
        Transport::Direct(endpoint) => Some(endpoint),
    };
    unsafe {
        result.write(PairResult {
            kind: u32::from(endpoint.is_some()),
            bytes: bytes as u32,
            first_sequence: 0,
            incarnation: 0,
            endpoint: endpoint.map(Endpoint::from).unwrap_or_default(),
        });
    }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_delivery_ack(
    pointer: *mut PairSession,
    output: *mut u8,
    result: *mut PairResult,
) -> u32 {
    let Some(pair) = (unsafe { pointer.as_mut() }) else { return INVALID; };
    if output.is_null() || result.is_null() {
        return INVALID;
    }
    let buffer = unsafe { slice::from_raw_parts_mut(output, PAIR_OVERHEAD + 8) };
    let Some((path, bytes)) = pair.delivery_ack(buffer) else { return NO_RESULT; };
    let endpoint = match path {
        Transport::Hub => None,
        Transport::Direct(endpoint) => Some(endpoint.into()),
    };
    unsafe {
        result.write(PairResult {
            kind: u32::from(endpoint.is_some()),
            bytes: bytes as u32,
            first_sequence: 0,
            incarnation: 0,
            endpoint: endpoint.unwrap_or_default(),
        });
    }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_awaiting_delivery(pointer: *const PairSession) -> u32 {
    u32::from(unsafe { pointer.as_ref() }.is_some_and(PairSession::awaiting_delivery))
}

/// 1 exactly once after an opened direct stream frame completed this pair's
/// return to direct; the caller then acts as on open kind 3. 0 otherwise.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_direct_active_take(pointer: *mut PairSession) -> u32 {
    u32::from(unsafe { pointer.as_mut() }.is_some_and(PairSession::take_direct_active))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_relay_peek(
    pointer: *const PairSession,
    output: *mut u8,
    capacity: usize,
    result: *mut PairResult,
) -> u32 {
    let Some(pair) = (unsafe { pointer.as_ref() }) else { return INVALID; };
    if output.is_null() || result.is_null() || capacity > PAIR_PAYLOAD_MAX + PAIR_OVERHEAD {
        return INVALID;
    }
    let Some((sequence, frame)) = pair.next_relay() else { return NO_RESULT; };
    if capacity < frame.len() {
        return INVALID;
    }
    unsafe {
        slice::from_raw_parts_mut(output, frame.len()).copy_from_slice(frame);
        result.write(PairResult {
            kind: 0,
            bytes: frame.len() as u32,
            first_sequence: sequence,
            incarnation: 0,
            endpoint: Endpoint::default(),
        });
    }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_relay_queued(pointer: *mut PairSession, sequence: u64) -> u32 {
    let Some(pair) = (unsafe { pointer.as_mut() }) else { return INVALID; };
    if pair.relay_queued(sequence) { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_pair_seal(
    pointer: *mut PairSession,
    input: *const u8,
    len: usize,
    output: *mut u8,
    capacity: usize,
    result: *mut PairResult,
) -> u32 {
    if input.is_null() || output.is_null() || result.is_null()
        || !(1..=AUTHORITY_PAYLOAD_MAX).contains(&len)
        || !(PAIR_OVERHEAD + len..=PAIR_OVERHEAD + AUTHORITY_PAYLOAD_MAX).contains(&capacity)
    {
        return INVALID;
    }
    let Some(pair) = (unsafe { pointer.as_mut() }) else { return INVALID; };
    let Some((path, bytes)) = pair.seal_authority(
        unsafe { slice::from_raw_parts(input, len) },
        unsafe { slice::from_raw_parts_mut(output, capacity) },
    ) else { return NO_RESULT; };
    let endpoint = match path {
        Transport::Hub => None,
        Transport::Direct(peer) => Some(peer.into()),
    };
    unsafe {
        result.write(PairResult {
            kind: u32::from(endpoint.is_some()),
            bytes: bytes as u32,
            first_sequence: 0,
            incarnation: 0,
            endpoint: endpoint.unwrap_or_default(),
        });
    }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_pair_stream_seal(
    pointer: *mut PairSession, input: *const u8, len: usize, output: *mut u8,
    capacity: usize, result: *mut PairResult, now_ms: u64,
) -> u32 {
    if input.is_null() || !(1..=STREAM_PAYLOAD_MAX).contains(&len) {
        return INVALID;
    }
    unsafe { stream_send(pointer, output, capacity, result, Some(slice::from_raw_parts(input, len)), now_ms) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_pair_stream_ack(
    pointer: *mut PairSession, output: *mut u8, capacity: usize, result: *mut PairResult, now_ms: u64,
) -> u32 {
    unsafe { stream_send(pointer, output, capacity, result, None, now_ms) }
}

unsafe fn stream_send(
    pointer: *mut PairSession, output: *mut u8, capacity: usize, result: *mut PairResult,
    input: Option<&[u8]>, now_ms: u64,
) -> u32 {
    let minimum = STREAM_OVERHEAD + input.map_or(0, <[u8]>::len);
    if output.is_null() || result.is_null()
        || !(minimum..=PAIR_OVERHEAD + PAIR_PAYLOAD_MAX).contains(&capacity)
    {
        return INVALID;
    }
    let Some(pair) = (unsafe { pointer.as_mut() }) else { return INVALID; };
    let out = unsafe { slice::from_raw_parts_mut(output, capacity) };
    let sent = match input {
        Some(packet) => pair.seal_stream(packet, out, now_ms),
        None => pair.stream_ack(out, now_ms),
    };
    let Some((endpoint, bytes)) = sent else { return NO_RESULT; };
    unsafe {
        result.write(PairResult {
            kind: 1,
            bytes: bytes as u32,
            first_sequence: 0,
            incarnation: 0,
            endpoint: endpoint.into(),
        });
    }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_pair_stream_stalled(pointer: *const PairSession, now_ms: u64) -> u32 {
    u32::from(unsafe { pointer.as_ref() }.is_some_and(|pair| pair.stream_stalled(now_ms)))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_pair_stream_last_progress(
    pointer: *const PairSession, output: *mut u64,
) -> u32 {
    let Some(pair) = (unsafe { pointer.as_ref() }) else { return INVALID; };
    if output.is_null() {
        return INVALID;
    }
    let Some(at) = pair.stream_last_progress() else { return NO_RESULT; };
    unsafe { output.write(at) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_pair_stream_holds(pointer: *const PairSession) -> u64 {
    unsafe { pointer.as_ref() }.map_or(0, PairSession::stream_holds)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m2_open_packet(
    pointer: *mut PairSession,
    direct: *const Endpoint,
    input: *const u8,
    len: usize,
    out: *mut u8,
    capacity: usize,
    result: *mut PairResult,
) -> u32 {
    unsafe { open_pair_packet(pointer, direct, input, len, out, capacity, result, PairReceive::Current(None)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_leg_rtt_ms(pair: *const PairSession) -> u16 {
    unsafe { pair.as_ref() }.map_or(0, PairSession::relay_leg_rtt_ms)
}

/* Use the authenticated packet's worker clock for reachability evidence. */
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_open_pair_packet(
    pointer: *mut PairSession, direct: *const Endpoint, input: *const u8, len: usize,
    out: *mut u8, capacity: usize, result: *mut PairResult, now_ms: u64,
) -> u32 {
    unsafe { open_pair_packet(pointer, direct, input, len, out, capacity, result, PairReceive::Current(Some(now_ms))) }
}

/// Use only for new-term frames on the proved replacement carrier.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_open_replacement_packet(
    pointer: *mut PairSession, owner: *const RetainedPairs, direct: *const Endpoint,
    input: *const u8, len: usize, out: *mut u8, capacity: usize, result: *mut PairResult,
) -> u32 {
    let Some(owner) = (unsafe { owner.as_ref() }) else {
        return INVALID;
    };
    unsafe {
        open_pair_packet(pointer, direct, input, len, out, capacity, result, PairReceive::Replacing(owner))
    }
}

enum PairReceive<'a> {
    Current(Option<u64>),
    Replacing(&'a RetainedPairs),
}

#[allow(clippy::too_many_arguments)]
unsafe fn open_pair_packet(
    pointer: *mut PairSession, direct: *const Endpoint, input: *const u8, len: usize,
    out: *mut u8, capacity: usize, result: *mut PairResult, receive: PairReceive<'_>,
) -> u32 {
    if input.is_null()
        || out.is_null()
        || result.is_null()
        || capacity > PAIR_PAYLOAD_MAX
        || !(1..=PAIR_PAYLOAD_MAX + PAIR_OVERHEAD).contains(&len)
    {
        return INVALID;
    }
    let Some(pair) = (unsafe { pointer.as_mut() }) else {
        return INVALID;
    };
    let src =
        unsafe { direct.as_ref() }.map_or(Transport::Hub, |from| Transport::Direct((*from).into()));
    let input = unsafe { slice::from_raw_parts(input, len) };
    let out = unsafe { slice::from_raw_parts_mut(out, capacity) };
    let Some(packet) = (match receive {
        PairReceive::Current(Some(now)) => pair.open_at(src, input, out, now),
        PairReceive::Current(None) => pair.open(src, input, out),
        PairReceive::Replacing(owner) => pair.open_handover_data(owner, src, input, out),
    }) else {
        return NO_RESULT;
    };
    let (kind, bytes, sequence, incarnation) = match packet {
        PairPacket::Data(len) => (1, len as u32, 0, 0),
        PairPacket::AcceptedOffer(offer) => (2, 0, offer.first_sequence, offer.incarnation),
        PairPacket::DirectActive => (3, 0, 0, 0),
        PairPacket::Fallback => (4, 0, 0, 0),
        PairPacket::DeliveryAcknowledged(delivered) => (5, 0, delivered, 0),
        PairPacket::Authority(len) => (6, len as u32, 0, 0),
        PairPacket::Stream(len) => {
            unsafe { result.write(PairResult::stream(input, len)); }
            return OK;
        }
    };
    unsafe {
        result.write(PairResult {
            kind,
            bytes,
            first_sequence: sequence,
            incarnation,
            endpoint: Endpoint::default(),
        });
    }
    OK
}

/* Epoch markers go over the selected reliable replacement path. */
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_pair_begin(
    pair: *mut PairSession,
    owner: *const RetainedPairs,
) -> u32 {
    let (Some(pair), Some(owner)) = (unsafe { (pair.as_mut(), owner.as_ref()) }) else {
        return INVALID;
    };
    if pair.begin_handover(owner) { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_pair_marker(
    pair: *const PairSession,
    out: *mut [u8; PAIR_OVERHEAD + 8],
) -> u32 {
    let (Some(pair), Some(out)) = (unsafe { (pair.as_ref(), out.as_mut()) }) else {
        return INVALID;
    };
    if pair.handover_frame(out).is_some() { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_pair_marker_queued(
    pair: *mut PairSession,
    sent: *const [u8; PAIR_OVERHEAD + 8],
) -> u32 {
    let (Some(pair), Some(sent)) = (unsafe { (pair.as_mut(), sent.as_ref()) }) else {
        return INVALID;
    };
    let mut expected = [0; PAIR_OVERHEAD + 8];
    let Some((frame, _)) = pair.handover_frame(&mut expected) else {
        return NO_RESULT;
    };
    if *sent == expected && pair.handover_queued(frame) { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_pair_receive_marker(
    pair: *mut PairSession,
    frame: *const [u8; PAIR_OVERHEAD + 8],
) -> u32 {
    let (Some(pair), Some(frame)) = (unsafe { (pair.as_mut(), frame.as_ref()) }) else {
        return INVALID;
    };
    if pair.receive_handover(frame) { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_pair_drained(pair: *const PairSession) -> u32 {
    let Some(pair) = (unsafe { pair.as_ref() }) else {
        return INVALID;
    };
    if pair.handover_drained() { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_shadow_boundary(
    owner: *const RetainedPairs,
    pairs: *const *const PairSession,
    len: usize,
    out: *mut [u8; 32],
) -> u32 {
    use crate::secure::pair_handover::MAX_SHADOW_PAIRS;

    let Some(out) = (unsafe { out.as_mut() }) else { return INVALID; };
    *out = [0; 32];
    let Some(owner) = (unsafe { owner.as_ref() }) else { return INVALID; };
    if len > MAX_SHADOW_PAIRS || (len != 0 && pairs.is_null()) {
        return INVALID;
    }
    let boundary = if len == 0 {
        owner.shadow_boundary(&[])
    } else {
        let pairs = unsafe { slice::from_raw_parts(pairs, len) };
        let Some(first) = (unsafe { pairs[0].as_ref() }) else { return INVALID; };
        let mut sessions = [first; MAX_SHADOW_PAIRS];
        for (slot, pointer) in sessions.iter_mut().zip(pairs) {
            let Some(pair) = (unsafe { pointer.as_ref() }) else { return INVALID; };
            *slot = pair;
        }
        owner.shadow_boundary(&sessions[..len])
    };
    let Some(boundary) = boundary else { return NO_RESULT; };
    *out = boundary;
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_pair_cancel(
    pair: *mut PairSession,
    owner: *const RetainedPairs,
) -> u32 {
    let (Some(pair), Some(owner)) = (unsafe { (pair.as_mut(), owner.as_ref()) }) else {
        return INVALID;
    };
    if pair.cancel_handover(owner) { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_pair_install(
    pair: *mut PairSession,
    owner: *mut RetainedPairs,
) -> u32 {
    let (Some(pair), Some(owner)) = (unsafe { (pair.as_mut(), owner.as_mut()) }) else {
        return INVALID;
    };
    if pair.install_handover(owner) { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_recovery_open(out: *mut *mut RecoverySends) -> u32 {
    let Some(out) = (unsafe { out.as_mut() }) else { return INVALID; };
    *out = Box::into_raw(Box::new(RecoverySends::new()));
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_recovery_stop(room: *mut RecoverySends) {
    if !room.is_null() {
        drop(unsafe { Box::from_raw(room) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_recovery_frame(frame: *const u8, len: usize) -> u32 {
    if frame.is_null() || len != PROBE_LEN {
        return 0;
    }
    u32::from(is_direct_recovery(unsafe { slice::from_raw_parts(frame, len) }))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_recovery_poll(
    pair: *mut PairSession, room: *mut RecoverySends, candidate: *const Endpoint,
    now: u64, entropy: Option<RandomFill>, context: *mut c_void,
    endpoint: *mut Endpoint, out: *mut [u8; PROBE_LEN],
) -> u32 {
    let (Some(pair), Some(room), Some(entropy), Some(endpoint), Some(out)) = (
        unsafe { pair.as_mut() }, unsafe { room.as_mut() }, entropy,
        unsafe { endpoint.as_mut() }, unsafe { out.as_mut() },
    ) else { return INVALID; };
    let candidate = unsafe { candidate.as_ref() }.copied().map(Into::into);
    let Some(send) = pair.poll_direct_recovery(room, candidate, now, &mut random(entropy, context))
    else { return NO_RESULT; };
    *endpoint = send.peer.into();
    *out = send.packet;
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_recovery_receive(
    pair: *mut PairSession, from: Endpoint, frame: *const [u8; PROBE_LEN],
    now: u64, entropy: Option<RandomFill>, context: *mut c_void,
) -> u32 {
    let (Some(pair), Some(frame), Some(entropy)) =
        (unsafe { pair.as_mut() }, unsafe { frame.as_ref() }, entropy) else { return INVALID; };
    if pair.receive_direct_recovery(from.into(), frame, now, &mut random(entropy, context)) {
        OK
    } else {
        NO_RESULT
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_handover_check_arm(
    pair: *mut PairSession, ask: *const HandoverAsk,
    now: u64, entropy: Option<RandomFill>, context: *mut c_void,
) -> u32 {
    let (Some(pair), Some(ask), Some(entropy)) = (
        unsafe { pair.as_mut() }, unsafe { ask.as_ref() }, entropy,
    ) else { return INVALID };
    if pair.arm_handover_reachability(ask, now, &mut random(entropy, context)) { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_handover_check_poll(
    pair: *mut PairSession, room: *mut RecoverySends, now: u64,
    endpoint: *mut Endpoint, out: *mut [u8; PROBE_LEN],
) -> u32 {
    let (Some(pair), Some(room)) = (unsafe { pair.as_mut() }, unsafe { room.as_mut() }) else { return INVALID };
    if endpoint.is_null() || out.is_null() { return INVALID; }
    let Some(send) = pair.poll_handover_reachability(room, now) else { return NO_RESULT };
    unsafe {
        endpoint.write(send.peer.into());
        out.write(send.packet);
    }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_handover_check_receive(
    pair: *mut PairSession, from: Endpoint, wire: *const u8, len: usize, now: u64,
) -> u32 {
    let Some(pair) = (unsafe { pair.as_mut() }) else { return INVALID };
    if wire.is_null() || len != PROBE_LEN { return INVALID; }
    if pair.receive_handover_reachability(from.into(), unsafe { slice::from_raw_parts(wire, len) }, now) {
        OK
    } else {
        NO_RESULT
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_handover_check_pending(
    pair: *const PairSession, ask: *const HandoverAsk, now: u64,
) -> u32 {
    let (Some(pair), Some(ask)) = (unsafe { pair.as_ref() }, unsafe { ask.as_ref() }) else { return INVALID };
    if pair.handover_reachability_pending(ask, now) { OK } else { NO_RESULT }
}
