//! C bridge for authenticated admission carried by an admitted room member.

use std::{ffi::c_void, ptr, slice};

use crate::secure::{
    member_control::MemberControl, relay::RelayForwarder, AdmissionEndpoint, SeatId,
    ADMISSION_CONTROL_MAX, ADMISSION_DATAGRAM_MAX, ADMISSION_WIRE_MAX, JOIN_FIELDS_MAX,
};

use super::{
    call, random, Endpoint, MultiGuest, MultiGuestV2, RandomFill, RoomSend, INVALID, IO_ERROR, NO_RESULT, OK,
};

const OVERHEAD: usize = ADMISSION_WIRE_MAX - ADMISSION_DATAGRAM_MAX;

fn result(value: bool) -> u32 {
    if value {
        OK
    } else {
        NO_RESULT
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_member_admission_enable(
    handle: *mut c_void,
    enabled: u32,
) -> u32 {
    if enabled > 1 {
        return INVALID;
    }
    call(handle, |handle| {
        result(
            handle
                .room
                .as_mut()
                .is_some_and(|room| room.enable_member_admission(enabled != 0)),
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_member_admission_capable(
    control: *const MemberControl,
) -> u32 {
    u32::from(unsafe { control.as_ref() }.is_some_and(MemberControl::member_admission))
}
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_guest_admission_take(
    handle: *mut c_void,
    out: *mut *mut AdmissionEndpoint,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write(ptr::null_mut()) };
    call(handle, |handle| {
        let Some(endpoint) = handle
            .guest
            .as_mut()
            .and_then(|guest| guest.take_admission_endpoint())
        else {
            return NO_RESULT;
        };
        unsafe { out.write(Box::into_raw(endpoint)) };
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_endpoint_stop(endpoint: *mut AdmissionEndpoint) {
    if !endpoint.is_null() {
        drop(unsafe { Box::from_raw(endpoint) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_endpoint_attached(
    endpoint: *mut AdmissionEndpoint,
    now: u64,
) -> u32 {
    let Some(endpoint) = (unsafe { endpoint.as_mut() }) else {
        return INVALID;
    };
    result(endpoint.attached(now))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_endpoint_seal(
    endpoint: *mut AdmissionEndpoint,
    now: u64,
    plain: *const u8,
    length: usize,
    out: *mut u8,
    capacity: usize,
    target: *mut Endpoint,
    written: *mut usize,
) -> u32 {
    if target.is_null() || written.is_null() {
        return INVALID;
    }
    unsafe {
        target.write(Endpoint::default());
        written.write(0);
    }
    let Some(endpoint) = (unsafe { endpoint.as_mut() }) else {
        return INVALID;
    };
    if plain.is_null()
        || out.is_null()
        || !(1..=ADMISSION_DATAGRAM_MAX).contains(&length)
        || capacity < length + OVERHEAD
    {
        return INVALID;
    }
    let plain = unsafe { slice::from_raw_parts(plain, length) };
    // The caller's storage may be uninitialized. Do not form a reference
    // before writing it, and touch only the span needed for this datagram.
    let bytes = unsafe {
        out.write_bytes(0, length + OVERHEAD);
        slice::from_raw_parts_mut(out, length + OVERHEAD)
    };
    let Some((destination, len)) = endpoint.seal(now, plain, bytes) else {
        return NO_RESULT;
    };
    unsafe {
        target.write(destination.into());
        written.write(len);
    }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_endpoint_open(
    endpoint: *mut AdmissionEndpoint,
    now: u64,
    source: Endpoint,
    frame: *const u8,
    length: usize,
    out: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> u32 {
    if written.is_null() {
        return INVALID;
    }
    unsafe { written.write(0) };
    let Some(endpoint) = (unsafe { endpoint.as_mut() }) else {
        return INVALID;
    };
    if frame.is_null()
        || out.is_null()
        || !(OVERHEAD + 1..=ADMISSION_WIRE_MAX).contains(&length)
        || capacity < length - OVERHEAD
    {
        return INVALID;
    }
    let wire = unsafe { slice::from_raw_parts(frame, length) };
    let plain = unsafe {
        out.write_bytes(0, length - OVERHEAD);
        slice::from_raw_parts_mut(out, length - OVERHEAD)
    };
    let Some(len) = endpoint.open(now, source.into(), wire, plain) else {
        return NO_RESULT;
    };
    unsafe { written.write(len) };
    OK
}

type ControlSubmit = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> u32;

const NOMINATION_BYTES: usize = 84;
const CONTROL_MIN: usize = 32;

#[derive(Default)]
#[repr(C)]
pub struct AdmissionAttachment {
    pub(super) seat: u64,
    pub(super) until_ms: u64,
    pub(super) observed: Endpoint,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_nominate(
    handle: *mut c_void,
    carrier: u64,
    control: *mut MemberControl,
    utc: u64,
    now: u64,
    out: *mut [u8; NOMINATION_BYTES],
) -> u32 {
    let (Some(carrier), Some(control)) = (SeatId::from_raw(carrier), unsafe { control.as_mut() })
    else {
        return INVALID;
    };
    if out.is_null() {
        return INVALID;
    }
    call(handle, |handle| {
        let Some(room) = handle.room.as_mut() else {
            return NO_RESULT;
        };
        let mut output = [0; NOMINATION_BYTES];
        if room.admission_nominate(carrier, control, (utc, now), &mut output)
            != Some(NOMINATION_BYTES)
        {
            return NO_RESULT;
        }
        unsafe { out.write(output) };
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_control(
    handle: *mut c_void,
    carrier: u64,
    control: *mut MemberControl,
    frame: *const u8,
    length: usize,
    utc: u64,
    now: u64,
    submit: Option<ControlSubmit>,
    context: *mut c_void,
) -> u32 {
    let (Some(carrier), Some(control), Some(submit)) = (
        SeatId::from_raw(carrier),
        unsafe { control.as_mut() },
        submit,
    ) else {
        return INVALID;
    };
    if frame.is_null() || !(CONTROL_MIN..=ADMISSION_CONTROL_MAX).contains(&length) {
        return INVALID;
    }
    let wire = unsafe { slice::from_raw_parts(frame, length) };
    call(handle, |handle| {
        let Some(room) = handle.room.as_mut() else {
            return NO_RESULT;
        };
        let mut entropy = random(handle.entropy, handle.entropy_context);
        match room.admission_control(
            (carrier, control),
            wire,
            (utc, now),
            &mut entropy,
            |reply| (unsafe { submit(context, reply.as_ptr(), reply.len()) }) == 0,
        ) {
            Ok(handled) => result(handled),
            Err(_) => IO_ERROR,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_service(
    handle: *mut c_void,
    carrier: u64,
    control: *mut MemberControl,
    now: u64,
    submit: Option<ControlSubmit>,
    context: *mut c_void,
) -> u32 {
    let (Some(carrier), Some(control), Some(submit)) = (
        SeatId::from_raw(carrier),
        unsafe { control.as_mut() },
        submit,
    ) else {
        return INVALID;
    };
    call(handle, |handle| {
        let Some(room) = handle.room.as_mut() else {
            return NO_RESULT;
        };
        room.admission_service((carrier, control), now, |reply| {
            (unsafe { submit(context, reply.as_ptr(), reply.len()) }) == 0
        });
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_next_carried_attachment(
    handle: *mut c_void,
    now: u64,
    out: *mut AdmissionAttachment,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write(AdmissionAttachment::default()) };
    call(handle, |handle| {
        let Some(attachment) = handle
            .room
            .as_mut()
            .and_then(|room| room.next_carried_attachment(now))
        else {
            return NO_RESULT;
        };
        unsafe {
            out.write(AdmissionAttachment {
                seat: attachment.seat.get(),
                until_ms: attachment.until_ms,
                observed: attachment.observed.map(Endpoint::from).unwrap_or_default(),
            });
        }
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_verify_carried_attach(
    handle: *mut c_void,
    seat: u64,
    now: u64,
    challenge: *const [u8; 16],
    fields: *const u8,
    length: usize,
    proof: *const [u8; 32],
) -> u32 {
    let (Some(seat), Some(challenge), Some(proof)) = (
        SeatId::from_raw(seat),
        unsafe { challenge.as_ref() },
        unsafe { proof.as_ref() },
    ) else {
        return INVALID;
    };
    if fields.is_null() || !(1..=JOIN_FIELDS_MAX).contains(&length) {
        return INVALID;
    }
    let fields = unsafe { slice::from_raw_parts(fields, length) };
    call(handle, |handle| {
        result(
            handle.room.as_mut().is_some_and(|room| {
                room.verify_carried_attach(seat, now, (challenge, fields, proof))
            }),
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_commit_carried(
    handle: *mut c_void,
    seat: u64,
    now: u64,
) -> u32 {
    let Some(seat) = SeatId::from_raw(seat) else {
        return INVALID;
    };
    call(handle, |handle| {
        result(
            handle
                .room
                .as_mut()
                .is_some_and(|room| room.commit_carried(seat, now)),
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_seal_carried(
    handle: *mut c_void,
    seat: u64,
    now: u64,
    plain: *const u8,
    length: usize,
    out: *mut u8,
    capacity: usize,
    target: *mut Endpoint,
    written: *mut usize,
) -> u32 {
    if target.is_null() || written.is_null() {
        return INVALID;
    }
    unsafe {
        target.write(Endpoint::default());
        written.write(0);
    }
    let Some(seat) = SeatId::from_raw(seat) else {
        return INVALID;
    };
    if plain.is_null()
        || out.is_null()
        || !(1..=ADMISSION_DATAGRAM_MAX).contains(&length)
        || capacity < length + OVERHEAD
    {
        return INVALID;
    }
    let plain = unsafe { slice::from_raw_parts(plain, length) };
    let bytes = unsafe {
        out.write_bytes(0, length + OVERHEAD);
        slice::from_raw_parts_mut(out, length + OVERHEAD)
    };
    call(handle, |handle| {
        let Some((destination, len)) = handle
            .room
            .as_mut()
            .and_then(|room| room.seal_carried(seat, now, plain, bytes))
        else {
            return NO_RESULT;
        };
        unsafe {
            target.write(destination.into());
            written.write(len);
        }
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_open_carried(
    handle: *mut c_void,
    source: Endpoint,
    now: u64,
    frame: *const u8,
    length: usize,
    out: *mut u8,
    capacity: usize,
    seat: *mut u64,
    written: *mut usize,
) -> u32 {
    if seat.is_null() || written.is_null() {
        return INVALID;
    }
    unsafe {
        seat.write(0);
        written.write(0);
    }
    if frame.is_null() || out.is_null() || !(1..=ADMISSION_WIRE_MAX).contains(&length) {
        return INVALID;
    }
    let wire = unsafe { slice::from_raw_parts(frame, length) };
    // §12 (R1/R5, co11): a seat's own-path frame (SEA1/SEC1/SEH1) is shorter than a tunnel's overhead. The core
    // writes its opened payload or its answer (never larger than what came in) into out, so it gets the frame's
    // length; a tunnel frame keeps its opened size.
    // Only the seat-path lengths (vendor/mainline seat_path_shape): a data frame 53 B to 1,133 B, a cookie 28 B, a
    // challenge 36 B.
    let seat_path = match wire.get(..4) {
        Some(b"SEA1") => (53..=1_133).contains(&length),
        Some(b"SEC1") => length == 28,
        Some(b"SEH1") => length == 36,
        _ => false,
    };
    if !seat_path && matches!(wire.get(..4), Some(b"SEA1" | b"SEC1" | b"SEH1")) {
        return INVALID;
    }
    let needed = if seat_path {
        length
    } else if length > OVERHEAD {
        length - OVERHEAD
    } else {
        return INVALID;
    };
    if capacity < needed {
        return INVALID;
    }
    let plain = unsafe {
        out.write_bytes(0, needed);
        slice::from_raw_parts_mut(out, needed)
    };
    call(handle, |handle| {
        let mut scratch = [0; ADMISSION_WIRE_MAX];
        let Some((received_seat, len)) = handle
            .room
            .as_mut()
            .and_then(|room| room.open_carried(source.into(), now, wire, &mut scratch, plain))
        else {
            return NO_RESULT;
        };
        unsafe {
            seat.write(received_seat.get());
            written.write(len);
        }
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_take_guest_with_admission(
    handle: *mut c_void,
    out: *mut MultiGuest,
    out_socket: *mut usize,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe {
        take_guest_with_admission(handle, out_socket, |info| {
            out.write(MultiGuest { binding: info.binding, peer: info.peer, capacity: info.capacity });
        })
    }
}

/// co11 (R6): as `eden_room_m3b_take_guest_with_admission`, with the carried seat's creator room
/// endpoints beside `peer`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_take_guest_with_admission_v2(
    handle: *mut c_void,
    out: *mut MultiGuestV2,
    out_socket: *mut usize,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { take_guest_with_admission(handle, out_socket, |info| out.write(info)) }
}

unsafe fn take_guest_with_admission(
    handle: *mut c_void,
    out_socket: *mut usize,
    write: impl FnOnce(MultiGuestV2),
) -> u32 {
    if out_socket.is_null() {
        return INVALID;
    }
    call(handle, |handle| {
        if handle.ingress.is_some() || handle.guest.is_some() {
            return INVALID;
        }
        let Some(room) = handle.room.as_mut() else {
            return NO_RESULT;
        };
        if !room.progress().handoff_ready {
            return NO_RESULT;
        }
        let Ok((socket, ingress)) = room.admission_native_handoff() else {
            return IO_ERROR;
        };
        let Some(handoff) = room.take_handoff() else {
            return IO_ERROR;
        };
        let Some(grant) = handoff.authenticated.grant() else {
            return IO_ERROR;
        };
        let info = MultiGuestV2 {
            binding: room.bound().into(),
            peer: handoff.authenticated.peer.into(),
            creator_room: handoff.authenticated.creator_room().map(|endpoint| endpoint.map_or_else(Endpoint::default, Into::into)),
            capacity: grant.capacity.into(),
        };
        #[cfg(unix)]
        let native = std::os::fd::IntoRawFd::into_raw_fd(socket) as usize;
        #[cfg(windows)]
        let native = std::os::windows::io::IntoRawSocket::into_raw_socket(socket) as usize;
        handle.guest = Some(handoff.authenticated);
        handle.ingress = Some(ingress);
        write(info);
        unsafe {
            out_socket.write(native);
        }
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_member_begin(
    relay: *mut RelayForwarder,
    control: *mut MemberControl,
    now: u64,
    entropy: Option<RandomFill>,
    context: *mut c_void,
) -> u32 {
    let (Some(relay), Some(control), Some(entropy)) = (
        unsafe { relay.as_mut() },
        unsafe { control.as_mut() },
        entropy,
    ) else {
        return INVALID;
    };
    match relay.admission_begin(control, now, &mut random(entropy, context)) {
        Ok(started) => result(started),
        Err(_) => IO_ERROR,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_member_control(
    relay: *mut RelayForwarder,
    control: *mut MemberControl,
    now: u64,
    frame: *const u8,
    length: usize,
    send_udp: Option<RoomSend>,
    context: *mut c_void,
) -> u32 {
    let (Some(relay), Some(control), Some(send_udp)) = (
        unsafe { relay.as_mut() },
        unsafe { control.as_mut() },
        send_udp,
    ) else {
        return INVALID;
    };
    if frame.is_null() || !(CONTROL_MIN..=ADMISSION_CONTROL_MAX).contains(&length) {
        return INVALID;
    }
    let wire = unsafe { slice::from_raw_parts(frame, length) };
    result(
        relay.admission_control(control, now, wire, |endpoint, reply| {
            (unsafe { send_udp(context, endpoint.into(), reply.as_ptr(), reply.len()) }) == 0
        }),
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_member_receive(
    relay: *mut RelayForwarder,
    control: *mut MemberControl,
    now: u64,
    source: Endpoint,
    frame: *const u8,
    length: usize,
    send_udp: Option<RoomSend>,
    send_control: Option<ControlSubmit>,
    context: *mut c_void,
) -> u32 {
    let (Some(relay), Some(control), Some(send_udp), Some(send_control)) = (
        unsafe { relay.as_mut() },
        unsafe { control.as_mut() },
        send_udp,
        send_control,
    ) else {
        return INVALID;
    };
    if frame.is_null() || length > ADMISSION_WIRE_MAX {
        return INVALID;
    }
    let wire = unsafe { slice::from_raw_parts(frame, length) };
    result(relay.admission_receive(
        control,
        now,
        (source.into(), wire),
        |endpoint, reply| {
            (unsafe { send_udp(context, endpoint.into(), reply.as_ptr(), reply.len()) }) == 0
        },
        |reply| (unsafe { send_control(context, reply.as_ptr(), reply.len()) }) == 0,
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_member_forward(
    relay: *mut RelayForwarder,
    control: *mut MemberControl,
    now: u64,
    source: Endpoint,
    frame: *const u8,
    length: usize,
    send_udp: Option<RoomSend>,
    context: *mut c_void,
) -> u32 {
    let (Some(relay), Some(control), Some(send_udp)) = (
        unsafe { relay.as_mut() },
        unsafe { control.as_mut() },
        send_udp,
    ) else {
        return INVALID;
    };
    if frame.is_null() || !(OVERHEAD + 1..=ADMISSION_WIRE_MAX).contains(&length) {
        return INVALID;
    }
    let wire = unsafe { slice::from_raw_parts(frame, length) };
    let mut output = [0; ADMISSION_WIRE_MAX];
    result(
        relay
            .admission_forward(
                control,
                now,
                (source.into(), wire),
                &mut output,
                |endpoint, reply| {
                    (unsafe { send_udp(context, endpoint.into(), reply.as_ptr(), reply.len()) })
                        == 0
                },
            )
            .is_some(),
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_member_clear(
    handle: *mut c_void,
    relay: *mut RelayForwarder,
) {
    if let Some(relay) = unsafe { relay.as_mut() } {
        relay.clear_member_admission();
    }
    call(handle, |handle| {
        if let Some(room) = handle.room.as_mut() {
            room.withdraw_admission_publications();
        }
        OK
    });
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_publishing(handle: *const c_void) -> u32 {
    let Some(handle) = (unsafe { handle.cast::<super::Handle>().as_ref() }) else {
        return 0;
    };
    u32::from(
        !handle.poisoned
            && handle
                .room
                .as_ref()
                .is_some_and(|room| room.admission_publishing()),
    )
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_sync_publications(
    handle: *mut c_void,
    relay: *mut RelayForwarder,
    control: *mut MemberControl,
    now: u64,
) -> u32 {
    let (Some(relay), Some(control)) = (unsafe { relay.as_mut() }, unsafe { control.as_mut() })
    else {
        return INVALID;
    };
    call(handle, |handle| {
        result(
            handle
                .room
                .as_mut()
                .is_some_and(|room| room.sync_admission_publications(relay, control, now)),
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_route_step(
    handle: *mut c_void, pool: *mut crate::secure::relay::AllocationPool,
    evidence: *const crate::secure::relay::RelayRouteEvidence, worker_now: u64, pool_now: u64,
    out: *mut crate::secure::relay::RelayRouteDecision,
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write(crate::secure::relay::RelayRouteDecision::default()) };
    let (Some(pool), Some(evidence)) = (unsafe { pool.as_mut() }, unsafe { evidence.as_ref() })
    else { return INVALID; };
    if !pool.relay_route_evidence_valid(evidence) { return INVALID; }
    call(handle, |handle| {
        let Some(choice) = handle.room.as_mut().and_then(|room| room.admission_route_step(pool, evidence, worker_now, pool_now))
        else { return NO_RESULT; };
        unsafe { out.write(choice) };
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_allocate_route(
    handle: *mut c_void, pool: *mut crate::secure::relay::AllocationPool,
    evidence: *const crate::secure::relay::RelayRouteEvidence,
    decision: *const crate::secure::relay::RelayRouteDecision,
    worker_now: u64, pool_now: u64, entropy: Option<RandomFill>, context: *mut c_void,
    out: *mut super::multi_relay::RelayChoice,
) -> u32 {
    use super::multi_relay::RelayChoice;
    if out.is_null() { return INVALID; }
    unsafe { out.write(RelayChoice { slot: 0, serial: 0 }) };
    let (Some(pool), Some(evidence), Some(decision), Some(entropy)) = (
        unsafe { pool.as_mut() }, unsafe { evidence.as_ref() }, unsafe { decision.as_ref() }, entropy,
    ) else { return INVALID; };
    if !pool.relay_route_evidence_valid(evidence) { return INVALID; }
    call(handle, |handle| {
        let Some(slot) = handle.room.as_mut().and_then(|room| {
            room.admission_allocate_route(pool, evidence, *decision, worker_now, pool_now, &mut random(entropy, context))
        }) else { return NO_RESULT; };
        let Some(serial) = pool.allocation_serial(slot) else { return NO_RESULT; };
        unsafe { out.write(RelayChoice { slot: u32::from(slot), serial }) };
        OK
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::MaybeUninit;

    #[test]
    fn invalid_guest_handle_clears_uninitialized_endpoint_output() {
        let mut endpoint = MaybeUninit::uninit();
        assert_eq!(
            unsafe { eden_room_m3b_guest_admission_take(ptr::null_mut(), endpoint.as_mut_ptr()) },
            INVALID
        );
        assert!(unsafe { endpoint.assume_init() }.is_null());
    }
}
