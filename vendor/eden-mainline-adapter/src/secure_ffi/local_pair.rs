use super::{call, Endpoint, INVALID, JOIN_FIELDS_MAX, NO_RESULT, OK};
use crate::secure::{SeatId, local_pair::{self, LOCAL_ENDPOINT_REPORT_BYTES}};
use std::{ffi::c_void, net::Ipv4Addr, slice};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_enable_local_reports(handle: *mut c_void) -> u32 {
    call(handle, |handle| {
        if handle.room.as_mut().is_some_and(|room| room.enable_local_endpoint_reports()) {
            OK
        } else {
            NO_RESULT
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_enable_room_routing(handle: *mut c_void) -> u32 {
    call(handle, |handle| {
        if handle.room.as_mut().is_some_and(|room| room.enable_room_routing()) {
            OK
        } else {
            NO_RESULT
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_enable_creator_links(handle: *mut c_void, on: u32) -> u32 {
    if on > 1 { return INVALID; }
    call(handle, |handle| {
        if handle.room.as_mut().is_some_and(|room| room.enable_creator_links(on == 1)) { OK }
        else { NO_RESULT }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_local_report_seal(
    guest: *mut c_void, endpoint: Endpoint, out: *mut [u8; LOCAL_ENDPOINT_REPORT_BYTES],
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write([0; LOCAL_ENDPOINT_REPORT_BYTES]) };
    call(guest, |handle| {
        let Some(auth) = handle.guest.as_mut() else { return INVALID; };
        if !auth.expects_local_endpoint_report() {
            return NO_RESULT;
        }
        let Some(report) = auth.seal_local_endpoint(endpoint.into()) else { return INVALID; };
        unsafe { out.write(report) };
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_verify_attach_with_local_report(
    handle: *mut c_void, seat: u64, from: Endpoint, now: u64, challenge: *const [u8; 16],
    join: *const u8, len: usize, trailer_len: usize, proof: *const [u8; 32], out: *mut Endpoint,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    unsafe { out.write(Endpoint { ip: [0; 4], port_be: [0; 2], reserved: [0; 2] }) };
    let Some(seat) = SeatId::from_raw(seat) else { return INVALID; };
    if join.is_null() || !(1..=JOIN_FIELDS_MAX).contains(&len) || challenge.is_null() || proof.is_null()
        || !matches!(trailer_len, 0 | LOCAL_ENDPOINT_REPORT_BYTES) || len <= trailer_len
    {
        return INVALID;
    }
    call(handle, |handle| {
        let Some(room) = handle.room.as_mut() else { return NO_RESULT; };
        let fields = unsafe { slice::from_raw_parts(join, len) };
        let Some(local) = room.verify_attach_with_local_endpoint(
            seat, from.into(), now, unsafe { &*challenge }, (fields, trailer_len), unsafe { &*proof },
        ) else { return NO_RESULT; };
        if let Some(local) = local {
            unsafe { out.write(local.into()) };
        }
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_local_pair_candidate(
    own_observed: Endpoint, other_observed: Endpoint, own_local: Endpoint, other_local: Endpoint,
    out: *mut Endpoint,
) -> u32 {
    if out.is_null() {
        return INVALID;
    }
    let candidate = local_pair::candidate(
        own_observed.into(), other_observed.into(), own_local.into(), other_local.into(),
    );
    unsafe { out.write(candidate.map_or(Endpoint { ip: [0; 4], port_be: [0; 2], reserved: [0; 2] }, Into::into)) };
    if candidate.is_some() { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_local_pair_candidate_allowed(
    own: Endpoint, mask: *const [u8; 4], gateway: *const [u8; 4], candidate: Endpoint,
) -> u32 {
    if mask.is_null() || gateway.is_null() {
        return INVALID;
    }
    if local_pair::allows(
        Ipv4Addr::from(own.ip), Ipv4Addr::from(unsafe { *mask }), Ipv4Addr::from(unsafe { *gateway }),
        candidate.into(),
    ) { OK } else { NO_RESULT }
}