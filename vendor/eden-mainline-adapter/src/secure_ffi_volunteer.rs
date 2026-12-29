//! C bridge for opt-in outside forwarding and volunteer-carried admission.

use std::{
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
};

use crate::secure::{
    ADMISSION_DATAGRAM_MAX, ADMISSION_WIRE_MAX, AdmissionEndpoint, JOIN_FIELDS_MAX, RENEW_WIRE, SeatId,
    SecureRendezvous, VolunteerActivity, relay::RelayForwarder,
};

use super::{
    Endpoint, Handle, INVALID, IO_ERROR, MAX_CONTACTS, NO_RESULT, OK, PANIC, RoomSend,
    SecureConfig, SendSocket, VERSION, admission::AdmissionAttachment, call, random,
};

const OVERHEAD: usize = ADMISSION_WIRE_MAX - ADMISSION_DATAGRAM_MAX;
const _: () = assert!(RENEW_WIRE == 73); // EDEN_ROOM_M3B_VOLUNTEER_RENEWAL_WIRE
const OPTED_IN: u32 = 1;
const ALLOW_NEW: u32 = 2;
const RECLAIM: u32 = 4;
const REFRESH: u32 = 8;
const ACTIVITY_MASK: u32 = OPTED_IN | ALLOW_NEW | RECLAIM | REFRESH;

fn result(value: bool) -> u32 {
    if value { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_volunteer_open(
    config: *const SecureConfig,
    seeds: *const Endpoint,
    count: u32,
    send: Option<RoomSend>,
    send_context: *mut c_void,
    utc: u64,
    now: u64,
    out: *mut *mut c_void,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write(ptr::null_mut()) };
    if config.is_null() || count as usize > MAX_CONTACTS || count != 0 && seeds.is_null() {
        return INVALID;
    }
    let config = unsafe { &*config };
    let bound: std::net::SocketAddrV4 = config.bind.into();
    let (Some(entropy), Some(send)) = (config.entropy, send) else {
        return INVALID;
    };
    if config.version != VERSION
        || config.size as usize != std::mem::size_of::<SecureConfig>()
        || config.host != 0
        || config.use_lan != 0
        || bound.port() == 0
        || utc == 0
    {
        return INVALID;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let seeds = if count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(seeds, count as usize) }
        };
        let seeds: Vec<_> = seeds.iter().copied().map(Into::into).collect();
        let socket = SendSocket {
            bound,
            send,
            context: send_context as usize,
        };
        let Ok((dht, ingress)) = crate::Rendezvous::with_ingress(socket, &seeds, false) else {
            return IO_ERROR;
        };
        let Ok(room) = SecureRendezvous::new_volunteer(
            dht,
            utc,
            now,
            &mut random(entropy, config.entropy_context),
        ) else {
            return IO_ERROR;
        };
        let handle = Box::new(Handle {
            retired_observer: crate::secure::Observer::default(),
            room: Some(room),
            replay: None,
            entropy,
            entropy_context: config.entropy_context,
            poisoned: false,
            ingress: Some(ingress),
            guest: None,
        });
        unsafe { out.write(Box::into_raw(handle).cast()) };
        OK
    }))
    .unwrap_or(PANIC)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_volunteer_admission_enable(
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
                .is_some_and(|room| room.enable_volunteer_admission(enabled != 0)),
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_volunteer_service(
    handle: *mut c_void,
    now: u64,
    flags: u32,
) -> u32 {
    if flags & !ACTIVITY_MASK != 0 {
        return INVALID;
    }
    let activity = VolunteerActivity {
        opted_in: flags & OPTED_IN != 0,
        allow_new: flags & ALLOW_NEW != 0,
        reclaim: flags & RECLAIM != 0,
        refresh: flags & REFRESH != 0,
    };
    call(handle, |handle| {
        let Some(room) = handle.room.as_mut() else {
            return NO_RESULT;
        };
        let mut entropy = random(handle.entropy, handle.entropy_context);
        match room.volunteer_service(now, activity, &mut entropy) {
            Ok(()) => OK,
            Err(_) => IO_ERROR,
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_volunteer_counts(
    handle: *mut c_void,
    busy: *mut u64,
    unused: *mut u64,
) -> u32 {
    if busy.is_null() || unused.is_null() {
        return INVALID;
    }
    unsafe {
        busy.write(0);
        unused.write(0);
    }
    call(handle, |handle| {
        let Some(room) = handle.room.as_ref() else {
            return NO_RESULT;
        };
        let (busy_count, unused_count) = room.volunteer_counts();
        unsafe {
            busy.write(busy_count);
            unused.write(unused_count);
        }
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_volunteer_forward(
    handle: *mut c_void,
    relay: *mut RelayForwarder,
    now: u64,
    source: Endpoint,
    frame: *const u8,
    length: usize,
    send_udp: Option<RoomSend>,
    context: *mut c_void,
) -> u32 {
    let (Some(relay), Some(send_udp)) = (unsafe { relay.as_mut() }, send_udp) else {
        return INVALID;
    };
    if frame.is_null()
        || (length != RENEW_WIRE && !(OVERHEAD + 1..=ADMISSION_WIRE_MAX).contains(&length))
    {
        return INVALID;
    }
    let wire = unsafe { slice::from_raw_parts(frame, length) };
    call(handle, |handle| {
        let Some(room) = handle.room.as_mut() else {
            return NO_RESULT;
        };
        let mut output = [0; ADMISSION_WIRE_MAX];
        result(
            room.volunteer_forward(
                relay,
                now,
                (source.into(), wire),
                &mut output,
                |target, reply| {
                    (unsafe { send_udp(context, target.into(), reply.as_ptr(), reply.len()) }) == 0
                },
            )
            .is_some(),
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_next_outside_attachment(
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
            .and_then(|room| room.next_outside_attachment(now))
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
pub unsafe extern "C" fn eden_room_m3b_verify_outside_attach(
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
                room.verify_outside_attach(seat, now, (challenge, fields, proof))
            }),
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_commit_outside(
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
                .is_some_and(|room| room.commit_outside(seat, now)),
        )
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_seal_outside(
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
            .and_then(|room| room.seal_outside(seat, now, plain, bytes))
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
pub unsafe extern "C" fn eden_room_m3b_open_outside(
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
    call(handle, |handle| {
        let mut scratch = [0; ADMISSION_WIRE_MAX];
        let Some((received_seat, len)) = handle
            .room
            .as_mut()
            .and_then(|room| room.open_outside(source.into(), now, wire, &mut scratch, plain))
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
pub unsafe extern "C" fn eden_room_m3b_admission_endpoint_seal_volunteer_renewal(
    endpoint: *mut AdmissionEndpoint,
    now: u64,
    opportunity: u32,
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
    if out.is_null() || capacity < RENEW_WIRE || opportunity > 1 {
        return INVALID;
    }
    let bytes = unsafe {
        out.write_bytes(0, RENEW_WIRE);
        slice::from_raw_parts_mut(out, RENEW_WIRE)
    };
    let Some((destination, len)) = endpoint.seal_volunteer_renewal(now, opportunity != 0, bytes)
    else {
        return NO_RESULT;
    };
    unsafe {
        target.write(destination.into());
        written.write(len);
    }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_admission_endpoint_open_volunteer_renewal(
    endpoint: *mut AdmissionEndpoint,
    now: u64,
    source: Endpoint,
    frame: *const u8,
    length: usize,
) -> u32 {
    let Some(endpoint) = (unsafe { endpoint.as_mut() }) else {
        return INVALID;
    };
    if frame.is_null() || length != RENEW_WIRE {
        return INVALID;
    }
    let wire = unsafe { slice::from_raw_parts(frame, length) };
    result(endpoint.open_volunteer_renewal(now, source.into(), wire))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_seal_outside_renewal(
    handle: *mut c_void,
    seat: u64,
    now: u64,
    opportunity: u32,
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
    if out.is_null() || capacity < RENEW_WIRE || opportunity > 1 {
        return INVALID;
    }
    let bytes = unsafe {
        out.write_bytes(0, RENEW_WIRE);
        slice::from_raw_parts_mut(out, RENEW_WIRE)
    };
    call(handle, |handle| {
        let Some((destination, len)) = handle
            .room
            .as_mut()
            .and_then(|room| room.seal_outside_renewal(seat, now, opportunity != 0, bytes))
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
pub unsafe extern "C" fn eden_room_m3b_open_outside_renewal(
    handle: *mut c_void,
    source: Endpoint,
    now: u64,
    frame: *const u8,
    length: usize,
) -> u32 {
    if frame.is_null() || length != RENEW_WIRE {
        return INVALID;
    }
    let wire = unsafe { slice::from_raw_parts(frame, length) };
    call(handle, |handle| {
        result(
            handle
                .room
                .as_mut()
                .is_some_and(|room| room.open_outside_renewal(source.into(), now, wire)),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{mem::MaybeUninit, ptr};

    #[test]
    fn volunteer_outputs_are_initialized_before_invalid_handle_or_seat() {
        let mut busy = MaybeUninit::uninit();
        let mut unused = MaybeUninit::uninit();
        assert_eq!(
            unsafe {
                eden_room_m3b_volunteer_counts(
                    ptr::null_mut(),
                    busy.as_mut_ptr(),
                    unused.as_mut_ptr(),
                )
            },
            INVALID
        );
        assert_eq!(unsafe { busy.assume_init() }, 0);
        assert_eq!(unsafe { unused.assume_init() }, 0);

        let mut attachment = MaybeUninit::uninit();
        assert_eq!(
            unsafe {
                eden_room_m3b_next_outside_attachment(ptr::null_mut(), 0, attachment.as_mut_ptr())
            },
            INVALID
        );
        assert_eq!(unsafe { attachment.assume_init() }.seat, 0);

        let mut target = MaybeUninit::uninit();
        let mut written = MaybeUninit::uninit();
        assert_eq!(
            unsafe {
                eden_room_m3b_seal_outside_renewal(
                    ptr::null_mut(),
                    0,
                    0,
                    1,
                    ptr::null_mut(),
                    0,
                    target.as_mut_ptr(),
                    written.as_mut_ptr(),
                )
            },
            INVALID
        );
        assert_eq!(unsafe { written.assume_init() }, 0);
    }
}
