//! C framing for the signed messages carried inside EDMT or EDMI.

use std::{ffi::c_void, slice};

use super::{INVALID, NO_RESULT, OK, call};
use crate::secure::{
    authority::{AuthorityRoster, LEASE_REQUEST_BYTES, LeaseRequest, RosterTransition},
    authority_control::{Message, PAYLOAD_MAX, lease_reference},
    member_control::{CONTROL_OVERHEAD, MemberControl},
};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_authority_encode(
    kind: u8,
    body: *const u8,
    body_len: usize,
    output: *mut [u8; PAYLOAD_MAX],
    written: *mut usize,
) -> u32 {
    let (Some(output), Some(written)) = (unsafe { output.as_mut() }, unsafe { written.as_mut() })
    else {
        return INVALID;
    };
    *written = 0;
    if body.is_null() || body_len > PAYLOAD_MAX {
        return INVALID;
    }
    let body = unsafe { slice::from_raw_parts(body, body_len) };
    let Some(len) = Message::encode(kind, body, output) else {
        return INVALID;
    };
    *written = len;
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_authority_kind(frame: *const u8, len: usize) -> u8 {
    if frame.is_null() || len > PAYLOAD_MAX {
        return 0;
    }
    Message::decode(unsafe { slice::from_raw_parts(frame, len) })
        .map_or(0, |message| message.kind())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_lease_reference(
    request: *const [u8; LEASE_REQUEST_BYTES],
    digest: *mut [u8; 32],
) -> u32 {
    let Some(digest) = (unsafe { digest.as_mut() }) else {
        return INVALID;
    };
    *digest = [0; 32];
    let Some(request) = (unsafe { request.as_ref() }).and_then(|bytes| LeaseRequest::decode(bytes))
    else {
        return INVALID;
    };
    *digest = lease_reference(&request);
    OK
}

const CONTROL_FRAME_MAX: usize = PAYLOAD_MAX + CONTROL_OVERHEAD;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_control_seal(
    control: *mut MemberControl,
    payload: *const u8,
    len: usize,
    output: *mut [u8; CONTROL_FRAME_MAX],
    written: *mut usize,
) -> u32 {
    let (Some(control), Some(output), Some(written)) = (
        unsafe { control.as_mut() },
        unsafe { output.as_mut() },
        unsafe { written.as_mut() },
    ) else {
        return INVALID;
    };
    *written = 0;
    if payload.is_null() || len > PAYLOAD_MAX {
        return INVALID;
    }
    let input = unsafe { slice::from_raw_parts(payload, len) };
    let Some(len) = control.seal_authority_message(input, output) else {
        return NO_RESULT;
    };
    *written = len;
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_control_open(
    control: *mut MemberControl,
    frame: *const u8,
    len: usize,
    output: *mut [u8; PAYLOAD_MAX],
    written: *mut usize,
) -> u32 {
    let (Some(control), Some(output), Some(written)) = (
        unsafe { control.as_mut() },
        unsafe { output.as_mut() },
        unsafe { written.as_mut() },
    ) else {
        return INVALID;
    };
    *written = 0;
    if frame.is_null() || len > CONTROL_FRAME_MAX {
        return INVALID;
    }
    let frame = unsafe { slice::from_raw_parts(frame, len) };
    let Some(len) = control.open_authority_message(frame, output) else {
        return NO_RESULT;
    };
    *written = len;
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_transition_reference(
    old: *const AuthorityRoster,
    next: *const AuthorityRoster,
    digest: *mut [u8; 32],
) -> u32 {
    let Some(digest) = (unsafe { digest.as_mut() }) else {
        return INVALID;
    };
    *digest = [0; 32];
    let (Some(old), Some(next)) = (unsafe { old.as_ref() }, unsafe { next.as_ref() }) else {
        return INVALID;
    };
    let Some(transition) = RosterTransition::new(old, next) else {
        return INVALID;
    };
    *digest = transition.reference();
    OK
}

/// Fence an old coordinator without releasing the room socket or active seats.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_retire(
    host: *mut c_void,
    expected_term: u64,
    now_ms: u64,
) -> u32 {
    call(host, |handle| {
        if handle
            .room
            .as_mut()
            .is_some_and(|room| room.retire_coordinator(expected_term, now_ms))
        {
            OK
        } else {
            NO_RESULT
        }
    })
}
