//! C bridge for the one path system (DESIGN-paths batch 2 and §4a/§12): the creator's session-path calls, the
//! seat's session handle and the seat's resume through a volunteer or a member. Thin: every entry checks its
//! pointers and sizes, calls the Rust side once and never lets a panic cross the boundary. Result structs carry
//! `version` and `size` like the `_v2` calls.

use std::{
    ffi::c_void,
    net::SocketAddrV4,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
};

use crate::secure::{
    ADMISSION_DATAGRAM_MAX, ADMISSION_WIRE_MAX, AdmissionEndpoint, MemberResume, MemberResumeStep, ResumeStep, SeatId,
    SeatInbound, SeatSession, member_control::MemberControl,
};

use super::{Endpoint, INVALID, NO_RESULT, OK, PANIC, call, random};

/// A seat-path datagram's overhead around its payload: header, kind byte and tag (seat_path.rs).
const SEAT_OVERHEAD: usize = 4 + 16 + 8 + 8 + 1 + 16;
/// The longest reply a seat writes: an echo (seat_path::ECHO_LEN), or a member-lane proof datagram.
const SEAT_REPLY_MAX: usize = SEAT_OVERHEAD + 16;
const LANE_WIRE_MAX: usize = 48 + 52 + 16;
const PASS_VERSION: u32 = 1;
const _: () = assert!(size_of::<SeatPass>() == 40); // eden_room_m3c_seat_pass_result

/// Step results of the resume calls.
const STEP_WAITING: u32 = 0;
const STEP_SENT: u32 = 1;
const STEP_REBOUND: u32 = 2;
const STEP_NEW_ENDPOINT: u32 = 3;
const STEP_REPLY: u32 = 4;

fn guarded(f: impl FnOnce() -> u32) -> u32 {
    catch_unwind(AssertUnwindSafe(f)).unwrap_or(PANIC)
}

fn out_span<'a>(out: *mut u8, capacity: usize, needed: usize) -> Option<&'a mut [u8]> {
    if out.is_null() || capacity < needed {
        return None;
    }
    // The caller's storage may be uninitialized: write it before forming a reference.
    unsafe {
        out.write_bytes(0, needed);
        Some(slice::from_raw_parts_mut(out, needed))
    }
}

fn in_span<'a>(data: *const u8, length: usize, range: std::ops::RangeInclusive<usize>) -> Option<&'a [u8]> {
    (!data.is_null() && range.contains(&length)).then(|| unsafe { slice::from_raw_parts(data, length) })
}

// --- the creator (rows 1, 3, 8; rows 2 and R1/R2 ride the existing seal_carried/open_carried) -------------

/// Row 1: offer session paths (creator and guest alike), before the first tick.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_session_paths_enable(handle: *mut c_void, enabled: u32) -> u32 {
    if enabled > 1 {
        return INVALID;
    }
    call(handle, |handle| {
        if handle.room.as_mut().is_some_and(|room| room.enable_session_paths(enabled != 0)) { OK } else { NO_RESULT }
    })
}

/// Row 3: the product's transport ended `seat` (not a Leave). OK: the seat ended now; NO_RESULT: it is held
/// and ends only when its hold allows it.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_seat_transport_ended(handle: *mut c_void, seat: u64, now: u64) -> u32 {
    let Some(seat) = SeatId::from_raw(seat) else {
        return INVALID;
    };
    call(handle, |handle| {
        if handle.room.as_mut().is_some_and(|room| room.seat_transport_ended(seat, now)) { OK } else { NO_RESULT }
    })
}

/// Row 8: one seat whose path came back since the last call (its transport resends at once); drain each pass.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_take_path_restored(handle: *mut c_void, seat: *mut u64) -> u32 {
    if seat.is_null() {
        return INVALID;
    }
    unsafe { seat.write(0) };
    call(handle, |handle| match handle.room.as_mut().and_then(|room| room.take_path_restored()) {
        Some(restored) => {
            unsafe { seat.write(restored.get()) };
            OK
        }
        None => NO_RESULT,
    })
}

// --- the seat's session handle (R3, R5) ------------------------------------------------------------------

/// R3: the seat's session, once, after the guest was taken (`take_guest_with_admission*`).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_seat_take(handle: *mut c_void, out: *mut *mut SeatSession) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write(ptr::null_mut()) };
    call(handle, |handle| match handle.guest.as_mut().and_then(|guest| guest.take_seat_session()) {
        Some(session) => {
            unsafe { out.write(Box::into_raw(session)) };
            OK
        }
        None => NO_RESULT,
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_seat_stop(session: *mut SeatSession) {
    if !session.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| drop(unsafe { Box::from_raw(session) })));
    }
}

/// R5: seal room traffic for the creator on the seat's own path (after `Moved`); send it to the direct path.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_seat_seal(
    session: *mut SeatSession, now: u64, plain: *const u8, length: usize, out: *mut u8, capacity: usize,
    written: *mut usize,
) -> u32 {
    if written.is_null() {
        return INVALID;
    }
    unsafe { written.write(0) };
    let Some(session) = (unsafe { session.as_mut() }) else {
        return INVALID;
    };
    // The length first: the output's size is formed only from a length inside the bound, so the sum
    // cannot overflow here, outside the panic guard.
    let Some(plain) = in_span(plain, length, 1..=ADMISSION_DATAGRAM_MAX) else {
        return INVALID;
    };
    let Some(out) = out_span(out, capacity, length + SEAT_OVERHEAD) else {
        return INVALID;
    };
    guarded(|| match session.seal(now, plain, out) {
        Some(len) => {
            unsafe { written.write(len) };
            OK
        }
        None => NO_RESULT,
    })
}

/// R5: a datagram from `source` on the seat's own socket. `kind`: 0 nothing, 1 reply (send `out` back to
/// `source`), 2 room traffic, 3 room traffic and the room connection moved to `source` (seal there from now on,
/// drop the tunnel endpoint).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_seat_inbound(
    session: *mut SeatSession, source: Endpoint, now: u64, frame: *const u8, length: usize, out: *mut u8,
    capacity: usize, kind: *mut u32, written: *mut usize,
) -> u32 {
    if kind.is_null() || written.is_null() {
        return INVALID;
    }
    unsafe {
        kind.write(0);
        written.write(0);
    }
    let Some(session) = (unsafe { session.as_mut() }) else {
        return INVALID;
    };
    let (Some(wire), Some(out)) =
        (in_span(frame, length, 1..=ADMISSION_WIRE_MAX), out_span(out, capacity, length.max(SEAT_REPLY_MAX)))
    else {
        return INVALID;
    };
    guarded(|| {
        let (value, len) = match session.open_from(source.into(), now, wire, out) {
            SeatInbound::Nothing => return NO_RESULT,
            SeatInbound::Reply(len) => (1, len),
            SeatInbound::Data(len) => (2, len),
            SeatInbound::Moved(len) => (3, len),
        };
        unsafe {
            kind.write(value);
            written.write(len);
        }
        OK
    })
}

/// R5: the seat's pair with the creator completed its direct cutover on `to`: the proof's first datagram, to
/// send to `to`. NO_RESULT while a proof is under way or the room connection already rides `to`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_seat_start_direct_proof(
    session: *mut SeatSession, to: Endpoint, now: u64, out: *mut u8, capacity: usize, written: *mut usize,
) -> u32 {
    if written.is_null() {
        return INVALID;
    }
    unsafe { written.write(0) };
    let Some(session) = (unsafe { session.as_mut() }) else {
        return INVALID;
    };
    let Some(out) = out_span(out, capacity, SEAT_REPLY_MAX) else {
        return INVALID;
    };
    guarded(|| match session.start_direct_proof(to.into(), now, out) {
        Some(len) => {
            unsafe { written.write(len) };
            OK
        }
        None => NO_RESULT,
    })
}

/// R3/R5: what one product pass tells a seat and asks of it.
#[repr(C)]
pub struct SeatPass {
    pub version: u32,
    pub size: u32,
    /// The proof's step again: send `send_len` bytes of `out` to `send_to` (0: nothing to send).
    pub send_to: Endpoint,
    pub send_len: u64,
    /// The creator's tuple the room connection rides after a completed proof (zero: none).
    pub direct: Endpoint,
    /// 1: start the resume now (volunteer and member lanes).
    pub resume_due: u32,
    pub reserved: u32,
}

/// R3/R5: once per product pass. `unacked_since`: the oldest time the seat's transport holds data the creator
/// has not acknowledged, or null when all is acknowledged.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_seat_pass(
    session: *mut SeatSession, now: u64, unacked_since: *const u64, out: *mut u8, capacity: usize,
    result: *mut SeatPass,
) -> u32 {
    if result.is_null() {
        return INVALID;
    }
    let mut pass = SeatPass {
        version: PASS_VERSION,
        size: size_of::<SeatPass>() as u32,
        send_to: Endpoint::default(),
        send_len: 0,
        direct: Endpoint::default(),
        resume_due: 0,
        reserved: 0,
    };
    unsafe { result.write(SeatPass { ..pass }) };
    let Some(session) = (unsafe { session.as_mut() }) else {
        return INVALID;
    };
    let Some(out) = out_span(out, capacity, SEAT_REPLY_MAX) else {
        return INVALID;
    };
    let since = unsafe { unacked_since.as_ref() }.copied();
    guarded(|| {
        session.transport_unacked(since);
        if let Some((to, len)) = session.proof_resend(now, out) {
            pass.send_to = to.into();
            pass.send_len = len as u64;
        }
        pass.direct = session.direct_path().map_or_else(Endpoint::default, Into::into);
        pass.resume_due = u32::from(session.resume_due(now));
        unsafe { result.write(pass) };
        OK
    })
}

// --- the seat's resume (§4a volunteer lanes, §12 member lanes) --------------------------------------------

fn grant_scope(control: &MemberControl) -> ([u8; 16], u64) {
    let grant = control.grant();
    (grant.room, grant.coordinator_generation)
}

fn write_step(step: ResumeStep, kind: *mut u32, endpoint: *mut *mut AdmissionEndpoint) {
    let value = match step {
        ResumeStep::Waiting => STEP_WAITING,
        ResumeStep::Sent => STEP_SENT,
        ResumeStep::Switched(None) => STEP_REBOUND,
        ResumeStep::Switched(Some(new)) => {
            unsafe { endpoint.write(Box::into_raw(new)) };
            STEP_NEW_ENDPOINT
        }
    };
    unsafe { kind.write(value) };
}

/// §4a: each pass while the seat's resume is due. The volunteer lanes, room and term come from `control` (the
/// seat's member control); `generation` is the roster generation the seat last knew. `endpoint` is the seat's
/// lane endpoint (rebound: step 2) or null for a direct seat (a new one in `*new_endpoint`: step 3; stop it with
/// `eden_room_m3b_admission_endpoint_stop`). Steps 0 waiting, 1 proof out.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_volunteer_resume(
    handle: *mut c_void, session: *mut SeatSession, endpoint: *mut AdmissionEndpoint, control: *const MemberControl,
    generation: u64, now: u64, step: *mut u32, new_endpoint: *mut *mut AdmissionEndpoint,
) -> u32 {
    if step.is_null() || new_endpoint.is_null() {
        return INVALID;
    }
    unsafe {
        step.write(STEP_WAITING);
        new_endpoint.write(ptr::null_mut());
    }
    let (Some(session), Some(control)) = (unsafe { session.as_mut() }, unsafe { control.as_ref() }) else {
        return INVALID;
    };
    let endpoint = unsafe { endpoint.as_mut() };
    call(handle, |handle| {
        let Some(room) = handle.room.as_mut() else {
            return NO_RESULT;
        };
        let (room_id, term) = grant_scope(control);
        let mut entropy = random(handle.entropy, handle.entropy_context);
        match room.volunteer_resume(session, endpoint, control.resume_lanes(), (room_id, term, generation), now, &mut entropy) {
            Ok(result) => {
                write_step(result, step, new_endpoint);
                OK
            }
            Err(_) => NO_RESULT,
        }
    })
}

/// §4a: the seat's path is back, or the seat ended: the volunteer resume's state goes.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_volunteer_resume_end(handle: *mut c_void) -> u32 {
    call(handle, |handle| {
        if let Some(room) = handle.room.as_mut() {
            room.end_volunteer_resume();
        }
        OK
    })
}

/// §12: start a lane through the member at `member`: the ask, to send there. The route nonce comes from the
/// room handle's entropy. Stop the lane with `eden_room_m3c_member_resume_stop`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_member_resume_start(
    handle: *mut c_void, member: Endpoint, now: u64, out: *mut u8, capacity: usize, written: *mut usize,
    lane: *mut *mut MemberResume,
) -> u32 {
    if written.is_null() || lane.is_null() {
        return INVALID;
    }
    unsafe {
        written.write(0);
        lane.write(ptr::null_mut());
    }
    let Some(out) = out_span(out, capacity, LANE_WIRE_MAX) else {
        return INVALID;
    };
    let member = SocketAddrV4::from(member);
    call(handle, |handle| {
        let mut route = [0; 16];
        if random(handle.entropy, handle.entropy_context)(&mut route).is_err() {
            return NO_RESULT;
        }
        match MemberResume::start(member, route, now, out) {
            Some((started, len)) => {
                unsafe {
                    written.write(len);
                    lane.write(Box::into_raw(Box::new(started)));
                }
                OK
            }
            None => NO_RESULT,
        }
    })
}

/// §12: once per pass for a live lane: the current step again when due (send `written` bytes to `to`), and
/// whether the lane is given up (`given_up` 1: stop it; the old path stays).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_member_resume_pass(
    lane: *mut MemberResume, now: u64, out: *mut u8, capacity: usize, to: *mut Endpoint, written: *mut usize,
    given_up: *mut u32,
) -> u32 {
    if to.is_null() || written.is_null() || given_up.is_null() {
        return INVALID;
    }
    unsafe {
        to.write(Endpoint::default());
        written.write(0);
        given_up.write(0);
    }
    let Some(lane) = (unsafe { lane.as_mut() }) else {
        return INVALID;
    };
    let Some(out) = out_span(out, capacity, LANE_WIRE_MAX) else {
        return INVALID;
    };
    guarded(|| {
        if lane.given_up(now) {
            unsafe { given_up.write(1) };
            return OK;
        }
        if let Some((member, len)) = lane.resend(now, out) {
            unsafe {
                to.write(member.into());
                written.write(len);
            }
        }
        OK
    })
}

/// §12: a datagram from `source` for this lane. Step 4: send `written` bytes of `out` back to the member; step 2:
/// `endpoint` was rebound onto this lane; step 3: a direct seat's new endpoint in `*new_endpoint`. NO_RESULT:
/// not for this lane.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_member_resume_receive(
    lane: *mut MemberResume, session: *mut SeatSession, endpoint: *mut AdmissionEndpoint,
    control: *const MemberControl, generation: u64, source: Endpoint, now: u64, frame: *const u8, length: usize,
    out: *mut u8, capacity: usize, written: *mut usize, step: *mut u32, new_endpoint: *mut *mut AdmissionEndpoint,
) -> u32 {
    if written.is_null() || step.is_null() || new_endpoint.is_null() {
        return INVALID;
    }
    unsafe {
        written.write(0);
        step.write(STEP_WAITING);
        new_endpoint.write(ptr::null_mut());
    }
    let (Some(lane), Some(session), Some(control)) =
        (unsafe { lane.as_mut() }, unsafe { session.as_mut() }, unsafe { control.as_ref() })
    else {
        return INVALID;
    };
    let (Some(wire), Some(out)) = (in_span(frame, length, 1..=ADMISSION_WIRE_MAX), out_span(out, capacity, LANE_WIRE_MAX))
    else {
        return INVALID;
    };
    let endpoint = unsafe { endpoint.as_mut() };
    guarded(|| {
        let (room, _) = grant_scope(control);
        match lane.receive(session, endpoint, (source.into(), wire), (room, generation), now, out) {
            MemberResumeStep::Nothing => NO_RESULT,
            MemberResumeStep::Reply(len) => {
                unsafe {
                    written.write(len);
                    step.write(STEP_REPLY);
                }
                OK
            }
            MemberResumeStep::Moved(moved) => {
                write_step(moved, step, new_endpoint);
                OK
            }
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_member_resume_stop(lane: *mut MemberResume) {
    if !lane.is_null() {
        let _ = catch_unwind(AssertUnwindSafe(|| drop(unsafe { Box::from_raw(lane) })));
    }
}

#[cfg(test)]
mod tests {
    use std::mem::MaybeUninit;

    use super::*;

    fn session() -> *mut SeatSession {
        Box::into_raw(SeatSession::for_test(&[7; 32], &[1; 16], &[2; 16]))
    }

    fn to() -> Endpoint {
        SocketAddrV4::new([203, 0, 113, 9].into(), 4000).into()
    }

    /// Every entry: a null where a pointer is needed gives INVALID and clears what it writes; nothing panics.
    #[test]
    fn every_entry_refuses_nulls_and_clears_its_outputs() {
        let null = ptr::null_mut();
        let (mut seat, mut written, mut kind, mut step) = (9u64, 9usize, 9u32, 9u32);
        let mut out = [0u8; 256];
        unsafe {
            assert_eq!(eden_room_m3c_session_paths_enable(null, 1), INVALID);
            assert_eq!(eden_room_m3c_seat_transport_ended(null, 1, 0), INVALID);
            assert_eq!(eden_room_m3c_take_path_restored(null, &mut seat), INVALID);
            assert_eq!(seat, 0);
            assert_eq!(eden_room_m3c_take_path_restored(null, ptr::null_mut()), INVALID);
            let mut taken = ptr::NonNull::<SeatSession>::dangling().as_ptr();
            assert_eq!(eden_room_m3c_seat_take(null, &mut taken), INVALID);
            assert!(taken.is_null());
            eden_room_m3c_seat_stop(ptr::null_mut());
            assert_eq!(eden_room_m3c_seat_seal(null.cast(), 0, out.as_ptr(), 8, out.as_mut_ptr(), 256, &mut written), INVALID);
            assert_eq!(written, 0);
            assert_eq!(
                eden_room_m3c_seat_inbound(null.cast(), to(), 0, out.as_ptr(), 8, out.as_mut_ptr(), 256, &mut kind, &mut written),
                INVALID
            );
            assert_eq!((kind, written), (0, 0));
            assert_eq!(eden_room_m3c_seat_start_direct_proof(null.cast(), to(), 0, out.as_mut_ptr(), 256, &mut written), INVALID);
            let mut pass = MaybeUninit::<SeatPass>::uninit();
            assert_eq!(eden_room_m3c_seat_pass(null.cast(), 0, ptr::null(), out.as_mut_ptr(), 256, pass.as_mut_ptr()), INVALID);
            assert_eq!(pass.assume_init().version, PASS_VERSION, "the result is written even when refused");
            let mut fresh = ptr::NonNull::<AdmissionEndpoint>::dangling().as_ptr();
            assert_eq!(
                eden_room_m3c_volunteer_resume(null, null.cast(), null.cast(), ptr::null(), 0, 0, &mut step, &mut fresh),
                INVALID
            );
            assert!(fresh.is_null() && step == STEP_WAITING);
            assert_eq!(eden_room_m3c_volunteer_resume_end(null), INVALID);
            let mut lane = ptr::NonNull::<MemberResume>::dangling().as_ptr();
            assert_eq!(eden_room_m3c_member_resume_start(null, to(), 0, out.as_mut_ptr(), 256, &mut written, &mut lane), INVALID);
            assert!(lane.is_null());
            let (mut target, mut given_up) = (to(), 9u32);
            assert_eq!(
                eden_room_m3c_member_resume_pass(null.cast(), 0, out.as_mut_ptr(), 256, &mut target, &mut written, &mut given_up),
                INVALID
            );
            assert_eq!(given_up, 0);
            assert_eq!(
                eden_room_m3c_member_resume_receive(
                    null.cast(), null.cast(), null.cast(), ptr::null(), 0, to(), 0, out.as_ptr(), 8, out.as_mut_ptr(), 256,
                    &mut written, &mut step, &mut fresh,
                ),
                INVALID
            );
            eden_room_m3c_member_resume_stop(ptr::null_mut());
        }
    }

    /// The seat handle's entries on a real session: a wrong length or a short buffer gives INVALID, the right
    /// call does its one thing.
    #[test]
    fn the_seat_handle_checks_lengths_and_calls_through() {
        let session = session();
        let (mut written, mut kind) = (0usize, 0u32);
        let mut out = [0u8; 2048];
        let plain = [5u8; 32];
        unsafe {
            assert_eq!(eden_room_m3c_seat_seal(session, 1, plain.as_ptr(), 0, out.as_mut_ptr(), 2048, &mut written), INVALID);
            assert_eq!(
                eden_room_m3c_seat_seal(session, 1, plain.as_ptr(), ADMISSION_DATAGRAM_MAX + 1, out.as_mut_ptr(), 2048, &mut written),
                INVALID
            );
            // A length near the top of the address space is turned away like any other wrong length: the
            // size sum is never formed for it (it would overflow outside the panic guard).
            assert_eq!(
                eden_room_m3c_seat_seal(session, 1, plain.as_ptr(), usize::MAX, out.as_mut_ptr(), 2048, &mut written),
                INVALID
            );
            assert_eq!(eden_room_m3c_seat_seal(session, 1, plain.as_ptr(), 32, out.as_mut_ptr(), 32, &mut written), INVALID);
            assert_eq!(eden_room_m3c_seat_seal(session, 1, plain.as_ptr(), 32, out.as_mut_ptr(), 2048, &mut written), OK);
            assert_eq!(written, 32 + SEAT_OVERHEAD);

            assert_eq!(
                eden_room_m3c_seat_inbound(session, to(), 1, out.as_ptr(), 0, out.as_mut_ptr(), 2048, &mut kind, &mut written),
                INVALID
            );
            assert_eq!(
                eden_room_m3c_seat_inbound(session, to(), 1, out.as_ptr(), 40, out.as_mut_ptr(), 8, &mut kind, &mut written),
                INVALID
            );
            let junk = [0u8; 40];
            assert_eq!(
                eden_room_m3c_seat_inbound(session, to(), 1, junk.as_ptr(), 40, out.as_mut_ptr(), 2048, &mut kind, &mut written),
                NO_RESULT
            );

            assert_eq!(eden_room_m3c_seat_start_direct_proof(session, to(), 1, out.as_mut_ptr(), 8, &mut written), INVALID);
            assert_eq!(eden_room_m3c_seat_start_direct_proof(session, to(), 1, out.as_mut_ptr(), 2048, &mut written), OK);
            assert_eq!(written, SEAT_OVERHEAD);
            assert_eq!(
                eden_room_m3c_seat_start_direct_proof(session, to(), 2, out.as_mut_ptr(), 2048, &mut written),
                NO_RESULT,
                "one proof at a time"
            );

            let mut pass = MaybeUninit::<SeatPass>::uninit();
            assert_eq!(eden_room_m3c_seat_pass(session, 1, ptr::null(), out.as_mut_ptr(), 8, pass.as_mut_ptr()), INVALID);
            let since = 1;
            assert_eq!(eden_room_m3c_seat_pass(session, 600, &since, out.as_mut_ptr(), 2048, pass.as_mut_ptr()), OK);
            let pass = pass.assume_init();
            assert_eq!((pass.version, pass.size as usize), (PASS_VERSION, size_of::<SeatPass>()));
            assert_eq!(pass.resume_due, 1, "unacknowledged for 599 ms");
            assert_eq!(SocketAddrV4::from(pass.send_to), SocketAddrV4::from(to()), "the proof's step again");
            eden_room_m3c_seat_stop(session);
        }
    }

    /// A member lane's entries: start needs a room handle's entropy; pass and receive check their buffers.
    #[test]
    fn a_member_lane_checks_lengths_and_stops() {
        let session = session();
        let (mut written, mut step, mut given_up) = (0usize, 0u32, 0u32);
        let (mut target, mut fresh) = (Endpoint::default(), ptr::null_mut());
        let mut out = [0u8; 256];
        let route = [3u8; 16];
        let (lane, len) = MemberResume::start(to().into(), route, 1, &mut out).unwrap();
        assert!(len <= LANE_WIRE_MAX);
        let lane = Box::into_raw(Box::new(lane));
        let control = MemberControl::new(
            crate::secure::Grant {
                room: [1; 16], member: [2; 16], coordinator_generation: 1, roster_generation: 2, capacity: 4,
                transfer_policy: Default::default(),
            },
            &[6; 32],
            crate::secure::member_control::MemberSide::Member,
        );
        unsafe {
            assert_eq!(eden_room_m3c_member_resume_pass(lane, 2, out.as_mut_ptr(), 8, &mut target, &mut written, &mut given_up), INVALID);
            assert_eq!(eden_room_m3c_member_resume_pass(lane, 300, out.as_mut_ptr(), 256, &mut target, &mut written, &mut given_up), OK);
            assert_eq!((SocketAddrV4::from(target), given_up), (SocketAddrV4::from(to()), 0), "the ask again");
            assert_eq!(eden_room_m3c_member_resume_pass(lane, 2_000, out.as_mut_ptr(), 256, &mut target, &mut written, &mut given_up), OK);
            assert_eq!(given_up, 1);
            assert_eq!(
                eden_room_m3c_member_resume_receive(
                    lane, session, ptr::null_mut(), &control, 2, to(), 3, out.as_ptr(), 0, out.as_mut_ptr(), 256,
                    &mut written, &mut step, &mut fresh,
                ),
                INVALID
            );
            assert_eq!(
                eden_room_m3c_member_resume_receive(
                    lane, session, ptr::null_mut(), &control, 2, to(), 3, out.as_ptr(), 64, out.as_mut_ptr(), 256,
                    &mut written, &mut step, &mut fresh,
                ),
                NO_RESULT
            );
            eden_room_m3c_member_resume_stop(lane);
            eden_room_m3c_seat_stop(session);
        }
    }
}
