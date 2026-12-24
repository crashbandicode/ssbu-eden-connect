//! C ownership and reliable-queue boundary for proactive electorate certification.

use std::{ffi::c_void, ptr, slice};

use super::{call, Handle, INVALID, NO_RESULT, OK, PANIC};
use crate::secure::{
    SeatId, SecureRendezvous,
    authority::{AuthorityRoster, Voter},
    authority_control::PAYLOAD_MAX,
    certification::{CertificationMember, DepartureVote},
    member_control::{CONTROL_OVERHEAD, MemberControl},
};

const FRAME_MAX: usize = PAYLOAD_MAX + CONTROL_OVERHEAD;
type Submit = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> u32;

#[repr(C)]
pub struct CertificationBuffers {
    wire: [u8; FRAME_MAX],
    plain: [u8; PAYLOAD_MAX],
    scratch: [u8; PAYLOAD_MAX],
}

const _: () = assert!(std::mem::size_of::<CertificationBuffers>() == 1_568);

fn status(ok: bool) -> u32 {
    if ok { OK } else { NO_RESULT }
}

fn with_room(handle: *mut c_void, f: impl FnOnce(&mut SecureRendezvous) -> u32) -> u32 {
    call(handle, |handle| handle.room.as_deref_mut().map_or(NO_RESULT, f))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_certify_genesis_room(
    room: *mut c_void, output: *mut [u8; 16],
) -> u32 {
    let Some(output) = (unsafe { output.as_mut() }) else { return INVALID; };
    *output = [0; 16];
    with_room(room, |room| {
        let Some(id) = room.certification_genesis_room() else { return NO_RESULT; };
        *output = id;
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_certify_enable(
    room: *mut c_void,
    chair: *mut Voter,
    certified: *const AuthorityRoster,
) -> u32 {
    let (Some(chair), Some(certified)) = (
        unsafe { chair.as_mut() },
        unsafe { certified.as_ref() },
    ) else {
        return INVALID;
    };
    with_room(room, |room| {
        status(room.enable_certification(chair, certified.clone()))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_certify_poll(
    room: *mut c_void,
    chair: *mut Voter,
    now_ms: u64,
) -> u32 {
    let Some(chair) = (unsafe { chair.as_mut() }) else {
        return INVALID;
    };
    with_room(room, |room| {
        status(room.poll_certification(chair, now_ms))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_certify_current(
    room: *const c_void,
    output: *mut *mut AuthorityRoster,
) -> u32 {
    let Some(output) = (unsafe { output.as_mut() }) else {
        return INVALID;
    };
    *output = ptr::null_mut();
    let Some(handle) = (unsafe { room.cast::<Handle>().as_ref() }) else {
        return INVALID;
    };
    if handle.poisoned {
        return PANIC;
    }
    let Some(roster) = handle.room.as_deref().and_then(SecureRendezvous::current_certification) else {
        return NO_RESULT;
    };
    *output = Box::into_raw(Box::new(roster.clone()));
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_certify_depart(
    room: *mut c_void,
    control: *const MemberControl,
    seat: u64,
    now_ms: u64,
    token: *mut *mut DepartureVote,
) -> u32 {
    let Some(token) = (unsafe { token.as_mut() }) else {
        return INVALID;
    };
    *token = ptr::null_mut();
    let (Some(control), Some(seat)) = (
        unsafe { control.as_ref() },
        SeatId::from_raw(seat),
    ) else {
        return INVALID;
    };
    with_room(room, |room| {
        let Some(departure) = room.release_for_certification(seat, control, now_ms) else {
            return NO_RESULT;
        };
        *token = Box::into_raw(Box::new(departure));
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_certify_depart_stop(token: *mut DepartureVote) {
    if !token.is_null() {
        drop(unsafe { Box::from_raw(token) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_certify_host_send(
    room: *mut c_void,
    control: *mut MemberControl,
    departure: *mut DepartureVote,
    now_ms: u64,
    work: *mut CertificationBuffers,
    submit: Option<Submit>,
    context: *mut c_void,
) -> u32 {
    let (Some(control), Some(work), Some(submit)) = (
        unsafe { control.as_mut() },
        unsafe { work.as_mut() },
        submit,
    ) else {
        return INVALID;
    };
    with_room(room, |room| {
        status(room.send_certification(
            control,
            unsafe { departure.as_mut() },
            now_ms,
            &mut work.wire,
            &mut work.plain,
            &mut work.scratch,
            |frame| {
                let submitted = unsafe { submit(context, frame.as_ptr(), frame.len()) };
                submitted == OK
            },
        ))
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_certify_host_receive(
    room: *mut c_void,
    control: *mut MemberControl,
    departure: *const DepartureVote,
    now_ms: u64,
    frame: *const u8,
    len: usize,
    work: *mut CertificationBuffers,
) -> u32 {
    let (Some(control), Some(work)) = (
        unsafe { control.as_mut() },
        unsafe { work.as_mut() },
    ) else {
        return INVALID;
    };
    if frame.is_null() || !(CONTROL_OVERHEAD..=FRAME_MAX).contains(&len) {
        return INVALID;
    }
    with_room(room, |room| {
        status(room.receive_certification(
            control,
            unsafe { departure.as_ref() },
            now_ms,
            unsafe { slice::from_raw_parts(frame, len) },
            &mut work.scratch,
        ))
    })
}

#[unsafe(no_mangle)]
pub extern "C" fn eden_room_m3b_certify_member_open() -> *mut CertificationMember {
    Box::into_raw(Box::default())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_certify_member_stop(member: *mut CertificationMember) {
    if !member.is_null() {
        drop(unsafe { Box::from_raw(member) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_certify_member_send(
    control: *mut MemberControl,
    member: *mut CertificationMember,
    work: *mut CertificationBuffers,
    submit: Option<Submit>,
    context: *mut c_void,
) -> u32 {
    let (Some(control), Some(member), Some(work), Some(submit)) = (
        unsafe { control.as_mut() },
        unsafe { member.as_mut() },
        unsafe { work.as_mut() },
        submit,
    ) else {
        return INVALID;
    };
    status(control.send_certification(
        member,
        &mut work.wire,
        &mut work.plain,
        &mut work.scratch,
        |frame| {
            let submitted = unsafe { submit(context, frame.as_ptr(), frame.len()) };
            submitted == OK
        },
    ))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_certify_member_receive(
    control: *mut MemberControl,
    member: *mut CertificationMember,
    voter: *mut Voter,
    leaving: u32,
    now_ms: u64,
    frame: *const u8,
    len: usize,
    work: *mut CertificationBuffers,
) -> u32 {
    let (Some(control), Some(member), Some(voter), Some(work)) = (
        unsafe { control.as_mut() },
        unsafe { member.as_mut() },
        unsafe { voter.as_mut() },
        unsafe { work.as_mut() },
    ) else {
        return INVALID;
    };
    if leaving > 1 || frame.is_null() || !(CONTROL_OVERHEAD..=FRAME_MAX).contains(&len) {
        return INVALID;
    }
    status(control.receive_certification(
        member,
        voter,
        leaving != 0,
        now_ms,
        unsafe { slice::from_raw_parts(frame, len) },
        &mut work.scratch,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn certification_uses_the_public_host_handle_before_first_attachment() {
        use crate::secure_ffi::{
            Endpoint, MultiHostConfig, SecureConfig, VERSION, eden_room_m1_open_host,
            eden_room_v3_stop, multi_authority::eden_room_m3_roster_stop,
        };
        unsafe extern "C" fn fill(_: *mut c_void, bytes: *mut u8, len: usize) -> u32 {
            unsafe { bytes.write_bytes(9, len) };
            OK
        }
        unsafe extern "C" fn discard(_: *mut c_void, _: Endpoint, _: *const u8, _: usize) -> u32 {
            OK
        }
        let config = MultiHostConfig {
            version: 1, size: std::mem::size_of::<MultiHostConfig>() as u32,
            common: SecureConfig {
                version: VERSION, size: std::mem::size_of::<SecureConfig>() as u32,
                bind: Endpoint { ip: std::net::Ipv4Addr::LOCALHOST.octets(),
                    port_be: 1u16.to_be_bytes(), reserved: [0; 2] },
                host: 1, use_lan: 0, lan_ipv4: [0; 4], lan_mask: [0; 4],
                entropy: Some(fill), entropy_context: ptr::null_mut(),
            },
            capacity: 4, send: Some(discard), send_context: ptr::null_mut(),
        };
        let mut handle = ptr::null_mut();
        let mut result = ptr::null_mut();
        let mut id = [0; 16];
        unsafe {
            assert_eq!(eden_room_m1_open_host(&config, ptr::null(), 0, 1_800_000_000_000, 0, &mut handle), OK);
            assert_eq!(eden_room_m3b_certify_current(handle, &mut result), NO_RESULT);
            assert_eq!(eden_room_m3b_certify_genesis_room(handle, &mut id), OK);
            let mut chair = Voter::new(id, [2; 16], &mut |bytes: &mut [u8]| {
                bytes.fill(2);
                Ok(())
            }).unwrap();
            let initial = AuthorityRoster::new(id, 1, &[chair.identity()]).unwrap();
            assert_eq!(eden_room_m3b_certify_enable(handle, &mut chair, &initial), OK);
            assert_eq!(eden_room_m3b_certify_genesis_room(handle, &mut id), NO_RESULT);
            assert_eq!(eden_room_m3b_certify_poll(handle, &mut chair, 1), NO_RESULT);
            assert_eq!(eden_room_m3b_certify_current(handle, &mut result), OK);
            assert!((*result).scope() == initial.scope());
            assert!((*result).voters().eq(initial.voters()));
            eden_room_m3_roster_stop(result);
            assert_eq!(eden_room_v3_stop(&mut handle), OK);
        }
    }

    #[test]
    fn certification_ffi_owned_handles_and_null_arguments() {
        let member = eden_room_m3b_certify_member_open();
        assert!(!member.is_null());
        let mut work = CertificationBuffers {
            wire: [0; FRAME_MAX],
            plain: [0; PAYLOAD_MAX],
            scratch: [0; PAYLOAD_MAX],
        };
        let status = unsafe {
            eden_room_m3b_certify_member_send(
                ptr::null_mut(),
                member,
                &mut work,
                None,
                ptr::null_mut(),
            )
        };
        assert_eq!(status, INVALID);
        let mut output = ptr::dangling_mut();
        assert_eq!(
            unsafe { eden_room_m3b_certify_current(ptr::null(), &mut output) },
            INVALID
        );
        assert!(output.is_null());
        unsafe {
            eden_room_m3b_certify_member_stop(member);
            eden_room_m3b_certify_depart_stop(ptr::null_mut());
        }
    }
}
