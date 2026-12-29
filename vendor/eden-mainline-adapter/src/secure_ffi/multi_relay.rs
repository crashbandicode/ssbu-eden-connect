//! C bridge for optional participant relay on the room worker.

use std::{ffi::c_void, ptr, slice};

use super::{Endpoint, INVALID, NO_RESULT, OK, RandomFill, random};
use super::multi_pair::{PairResult, RosterInfo};
use crate::secure::{
    authority::AuthorityRoster,
    member_control::{MemberControl, RELAY_CONSENT_BYTES, RELAY_GRANT_BYTES, RELAY_INTENT_BYTES},
    reachability::Reports,
    roster_limits::MAX_ROOM_MEMBERS,
    pair_session::{ChairStream, PairSession, PAIR_PAYLOAD_MAX, STREAM_PAYLOAD_MAX},
    relay::{self, AllocationPool, Consent, EndpointPath, FrameClass, MAX_FRAME, MAX_INNER,
        RelayForwarder, RouteOption, Standby, StandbyAssignment, FeedbackStats,
        RELAY_RELEASE_BYTES, ROUTE_REPORT_BYTES, ROUTE_REPORT_V2_BYTES,
        RelayHubRtt, RelayLegSample, RelayRouteDecision, RelayRouteEvidence, RelayStreamSample, ReleaseReceipt, StreamForwardStats},
};

fn result(value: bool) -> u32 {
    if value { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_control_capable(control: *const MemberControl) -> u32 {
    u32::from(unsafe { control.as_ref() }.is_some_and(MemberControl::room_routing))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_creator_links_capable(control: *const MemberControl) -> u32 {
    u32::from(unsafe { control.as_ref() }.is_some_and(MemberControl::creator_links))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_observe_creator_pairs(
    pool: *mut AllocationPool, legs: *const [RelayLegSample; MAX_ROOM_MEMBERS],
    mean_delay: u16, sampled_at: u64, now: u64,
) -> u32 {
    let (Some(pool), Some(legs)) = (unsafe { pool.as_mut() }, unsafe { legs.as_ref() })
        else { return INVALID; };
    result(pool.observe_creator_pair_report(*legs, mean_delay, sampled_at, now))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_route_step(
    pool: *mut AllocationPool, evidence: *const RelayRouteEvidence, now: u64, out: *mut RelayRouteDecision,
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write(RelayRouteDecision::default()) };
    let (Some(pool), Some(evidence)) = (unsafe { pool.as_mut() }, unsafe { evidence.as_ref() })
        else { return INVALID; };
    if !pool.relay_route_evidence_valid(evidence) { return INVALID; }
    let Some(choice) = pool.relay_route_step(evidence, now) else { return NO_RESULT; };
    unsafe { out.write(choice) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_note_stream_dispatch(
    pair: *mut PairSession, frame: *const u8, bytes: usize, now: u64,
) -> u32 {
    let Some(pair) = (unsafe { pair.as_mut() }) else { return INVALID; };
    if frame.is_null() || bytes > MAX_FRAME { return INVALID; }
    result(pair.note_route_stream_dispatch(unsafe { slice::from_raw_parts(frame, bytes) }, now))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_stream_sample(
    pair: *const PairSession, now: u64, out: *mut RelayStreamSample,
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write(RelayStreamSample {
        leg: RelayLegSample::default(), mean_ack_delay_ms: relay::UNKNOWN_ACK_DELAY_MS, sampled_at_ms: 0,
    }) };
    let Some(pair) = (unsafe { pair.as_ref() }) else { return INVALID; };
    let Some(sample) = pair.relay_stream_sample(now) else { return NO_RESULT; };
    unsafe { out.write(sample) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_report_v2_seal(
    control: *mut MemberControl, consent: *const Consent, forwarder: *const RelayForwarder,
    legs: *const [RelayLegSample; MAX_ROOM_MEMBERS],
    spare: u16, mean_ack_delay_ms: u16, sampled_at: u64, now: u64, out: *mut [u8; ROUTE_REPORT_V2_BYTES],
) -> u32 {
    let (Some(control), Some(consent), Some(legs)) = (
        unsafe { control.as_mut() }, unsafe { consent.as_ref() }, unsafe { legs.as_ref() },
    ) else { return INVALID; };
    if out.is_null() { return INVALID; }
    let spare = measured_spare(control, unsafe { forwarder.as_ref() }, spare, now);
    let mut frame = [0; ROUTE_REPORT_V2_BYTES];
    if control.seal_route_report_v2(*consent, *legs, spare, mean_ack_delay_ms, sampled_at, now, &mut frame).is_none() {
        return NO_RESULT;
    }
    unsafe { out.write(frame) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_observe_local(
    pool: *mut AllocationPool, legs: *const [RelayLegSample; MAX_ROOM_MEMBERS], spare: u16,
    mean_ack_delay_ms: u16, sampled_at: u64, now: u64,
) -> u32 {
    let (Some(pool), Some(legs)) = (unsafe { pool.as_mut() }, unsafe { legs.as_ref() })
        else { return INVALID; };
    result(pool.observe_local_route_report(*legs, spare, mean_ack_delay_ms, sampled_at, now))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_report_v2_accept(
    pool: *mut AllocationPool, control: *mut MemberControl, frame: *const u8, length: usize, now: u64,
) -> u32 {
    let (Some(pool), Some(control)) = (unsafe { pool.as_mut() }, unsafe { control.as_mut() })
        else { return INVALID; };
    if frame.is_null() || length != ROUTE_REPORT_V2_BYTES { return INVALID; }
    result(pool.accept_route_report_v2(control, unsafe { slice::from_raw_parts(frame, length) }, now))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_frame(frame: *const u8, bytes: usize) -> u32 {
    if frame.is_null() || bytes > MAX_FRAME {
        return 0;
    }
    u32::from(relay::is_frame(unsafe { slice::from_raw_parts(frame, bytes) }))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_pool_new(
    roster: *const RosterInfo, room: *const [u8; 16], term: u64, capacity: u8,
) -> *mut AllocationPool {
    let (Some(roster), Some(room)) = (
        unsafe { roster.as_ref() }.and_then(RosterInfo::roster), unsafe { room.as_ref() },
    ) else { return ptr::null_mut(); };
    AllocationPool::new(roster, *room, term, capacity)
        .map_or(ptr::null_mut(), |pool| Box::into_raw(Box::new(pool)))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_pool_stop(pool: *mut AllocationPool) {
    if !pool.is_null() { drop(unsafe { Box::from_raw(pool) }); }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_intent(
    control: *mut MemberControl, permit: u32, out: *mut [u8; RELAY_INTENT_BYTES],
) -> u32 {
    let (Some(control), Some(out)) = (unsafe { control.as_mut() }, unsafe { out.as_mut() })
        else { return INVALID; };
    if permit > 1 { return INVALID; }
    result(control.seal_relay_intent(permit != 0, out).is_some())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_pool_receive(
    pool: *mut AllocationPool, control: *mut MemberControl, frame: *const [u8; RELAY_INTENT_BYTES],
    changed: *mut u32,
) -> u32 {
    let (Some(pool), Some(control), Some(frame), Some(changed)) = (
        unsafe { pool.as_mut() }, unsafe { control.as_mut() }, unsafe { frame.as_ref() },
        unsafe { changed.as_mut() },
    ) else { return INVALID; };
    *changed = 0;
    let Some(accepted) = control.open_relay_intent(frame).and_then(|intent| pool.record_intent(intent))
        else { return NO_RESULT; };
    *changed = u32::from(accepted);
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_seal_consent(
    pool: *const AllocationPool, control: *mut MemberControl, out: *mut [u8; RELAY_CONSENT_BYTES],
) -> u32 {
    let (Some(pool), Some(control), Some(out)) = (
        unsafe { pool.as_ref() }, unsafe { control.as_mut() }, unsafe { out.as_mut() },
    ) else { return INVALID; };
    result(control.seal_relay_consent(pool.consent(), out).is_some())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_open_consent(
    control: *mut MemberControl, frame: *const [u8; RELAY_CONSENT_BYTES],
) -> *mut Consent {
    let (Some(control), Some(frame)) = (unsafe { control.as_mut() }, unsafe { frame.as_ref() })
        else { return ptr::null_mut(); };
    control.open_relay_consent(frame).map_or(ptr::null_mut(), |value| Box::into_raw(Box::new(value)))
}

/// Owned copy of the snapshot a live pool uses for all its member grants.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_pool_consent(pool: *const AllocationPool) -> *mut Consent {
    unsafe { pool.as_ref() }.map_or(ptr::null_mut(), |pool| Box::into_raw(Box::new(pool.consent())))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_consent_stop(consent: *mut Consent) {
    if !consent.is_null() { drop(unsafe { Box::from_raw(consent) }); }
}

#[repr(C)]
pub struct RelayChoice {
    pub(super) slot: u32,
    pub(super) serial: u64,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_allocate(
    pool: *mut AllocationPool, members: *const [[u8; 16]; 2],
    options: *const RouteOption, count: usize, standby: *const Standby,
    entropy: Option<RandomFill>, context: *mut c_void, out: *mut RelayChoice,
) -> u32 {
    let (Some(pool), Some(members), Some(entropy), Some(out)) = (
        unsafe { pool.as_mut() }, unsafe { members.as_ref() }, entropy, unsafe { out.as_mut() },
    ) else { return INVALID; };
    if count == 0 || count > MAX_ROOM_MEMBERS || options.is_null() { return INVALID; }
    let options = unsafe { slice::from_raw_parts(options, count) };
    let mut entropy = random(entropy, context);
    let slot = if let Some(standby) = unsafe { standby.as_ref() } {
        pool.allocate_standby(*members, options, standby, &mut entropy)
    } else {
        pool.allocate(*members, options, &mut entropy)
    };
    let Some(slot) = slot else { return NO_RESULT; };
    let serial = if standby.is_null() {
        pool.allocation_serial(slot)
    } else {
        pool.standby_serial(slot)
    };
    let Some(serial) = serial else { return NO_RESULT; };
    *out = RelayChoice { slot: u32::from(slot), serial };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_allocate_room_route(
    pool: *mut AllocationPool, evidence: *const RelayRouteEvidence, decision: *const RelayRouteDecision,
    now: u64, entropy: Option<RandomFill>, context: *mut c_void, out: *mut RelayChoice,
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write(RelayChoice { slot: 0, serial: 0 }) };
    let (Some(pool), Some(evidence), Some(decision), Some(entropy)) = (
        unsafe { pool.as_mut() }, unsafe { evidence.as_ref() }, unsafe { decision.as_ref() }, entropy,
    ) else { return INVALID; };
    if !pool.relay_route_evidence_valid(evidence) { return INVALID; }
    let Some(slot) = pool.allocate_room_route(evidence, *decision, now, &mut random(entropy, context))
        else { return NO_RESULT; };
    let Some(serial) = pool.allocation_serial(slot) else { return NO_RESULT; };
    unsafe { out.write(RelayChoice { slot: u32::from(slot), serial }) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_preflight_leave(
    pool: *const AllocationPool, reports: *const Reports, survivors: *const AuthorityRoster,
    eligible: u8, now: u64, out: *mut StandbyAssignment,
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write(StandbyAssignment::default()) };
    let (Some(pool), Some(reports), Some(survivors)) = (
        unsafe { pool.as_ref() }, unsafe { reports.as_ref() }, unsafe { survivors.as_ref() },
    ) else { return INVALID; };
    let Some(assignment) = pool.preflight_leave_standby(reports, survivors, eligible, now) else {
        return NO_RESULT;
    };
    unsafe { out.write(assignment) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_allocate_reported(
    pool: *mut AllocationPool, members: *const [[u8; 16]; 2],
    options: *const RouteOption, count: usize, standby: *const Standby, now: u64,
    entropy: Option<RandomFill>, context: *mut c_void, out: *mut RelayChoice,
) -> u32 {
    unsafe {
        allocate_reported(pool, members, options, count, standby, now, entropy, context,
            &mut RelayHubRtt::default(), out)
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_allocate_reported_with_hub_rtt(
    pool: *mut AllocationPool, members: *const [[u8; 16]; 2],
    options: *const RouteOption, count: usize, standby: *const Standby, now: u64,
    entropy: Option<RandomFill>, context: *mut c_void, rtt: *mut RelayHubRtt, out: *mut RelayChoice,
) -> u32 {
    if !out.is_null() {
        unsafe { out.write(RelayChoice { slot: 0, serial: 0 }) };
    }
    if rtt.is_null() {
        return INVALID;
    }
    // Callers initialize only the input legs. Write the result fields
    // through raw pointers before any validation can fail.
    let mut measured = RelayHubRtt {
        hub_rtt_ms: unsafe { ptr::addr_of!((*rtt).hub_rtt_ms).read() },
        ..RelayHubRtt::default()
    };
    unsafe {
        ptr::addr_of_mut!((*rtt).rejected_sum_ms).write(0);
        ptr::addr_of_mut!((*rtt).selected_sum_ms).write(0);
    }
    let status = unsafe {
        allocate_reported(pool, members, options, count, standby, now, entropy, context, &mut measured, out)
    };
    unsafe {
        ptr::addr_of_mut!((*rtt).rejected_sum_ms).write(measured.rejected_sum_ms);
        ptr::addr_of_mut!((*rtt).selected_sum_ms).write(measured.selected_sum_ms);
    }
    status
}

#[cfg(test)]
#[test]
fn relay_hub_rtt_ffi_clears_uninitialized_outputs_on_invalid_arguments() {
    use std::mem::MaybeUninit;

    let mut rtt = MaybeUninit::<RelayHubRtt>::uninit();
    let rtt_ptr = rtt.as_mut_ptr();
    let mut choice = MaybeUninit::<RelayChoice>::uninit();
    let result = unsafe {
        ptr::addr_of_mut!((*rtt_ptr).hub_rtt_ms).write([22, 16]);
        eden_room_m3b_relay_allocate_reported_with_hub_rtt(
            ptr::null_mut(), ptr::null(), ptr::null(), 0, ptr::null(), 0, None,
            ptr::null_mut(), rtt_ptr, choice.as_mut_ptr(),
        )
    };
    assert_eq!(result, INVALID);
    let rtt = unsafe { rtt.assume_init() };
    let choice = unsafe { choice.assume_init() };
    assert_eq!(rtt.hub_rtt_ms, [22, 16]);
    assert_eq!((rtt.rejected_sum_ms, rtt.selected_sum_ms), (0, 0));
    assert_eq!((choice.slot, choice.serial), (0, 0));
}

#[allow(clippy::too_many_arguments)]
unsafe fn allocate_reported(
    pool: *mut AllocationPool, members: *const [[u8; 16]; 2],
    options: *const RouteOption, count: usize, standby: *const Standby, now: u64,
    entropy: Option<RandomFill>, context: *mut c_void, rtt: &mut RelayHubRtt, out: *mut RelayChoice,
) -> u32 {
    let (Some(pool), Some(members), Some(entropy)) = (
        unsafe { pool.as_mut() }, unsafe { members.as_ref() }, entropy,
    ) else { return INVALID; };
    if count == 0 || count > MAX_ROOM_MEMBERS || options.is_null() || out.is_null() { return INVALID; }
    let options = unsafe { slice::from_raw_parts(options, count) };
    let standby = unsafe { standby.as_ref() };
    let Some(slot) = pool.allocate_reported_with_hub_rtt(
        *members, options, standby, now, rtt, &mut random(entropy, context),
    ) else { return NO_RESULT; };
    let serial = if standby.is_some() { pool.standby_serial(slot) } else { pool.allocation_serial(slot) };
    let Some(serial) = serial else { return NO_RESULT; };
    unsafe { out.write(RelayChoice { slot: u32::from(slot), serial }) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_report_seal(
    control: *mut MemberControl, consent: *const Consent, forwarder: *const RelayForwarder,
    rtt_ms: *const [u16; MAX_ROOM_MEMBERS], spare: u16, now: u64, out: *mut [u8; ROUTE_REPORT_BYTES],
) -> u32 {
    let (Some(control), Some(consent), Some(rtt)) = (
        unsafe { control.as_mut() }, unsafe { consent.as_ref() }, unsafe { rtt_ms.as_ref() },
    ) else { return INVALID; };
    if out.is_null() { return INVALID; }
    let spare = measured_spare(control, unsafe { forwarder.as_ref() }, spare, now);
    let mut frame = [0; ROUTE_REPORT_BYTES];
    if control.seal_route_report(*consent, *rtt, spare, now, &mut frame).is_none() { return NO_RESULT; }
    unsafe { out.write(frame) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_report_accept(
    pool: *mut AllocationPool, control: *mut MemberControl, frame: *const [u8; ROUTE_REPORT_BYTES], now: u64,
) -> u32 {
    let (Some(pool), Some(control), Some(frame)) = (
        unsafe { pool.as_mut() }, unsafe { control.as_mut() }, unsafe { frame.as_ref() },
    ) else { return INVALID; };
    result(pool.accept_route_report(control, frame, now))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_path_release_seal(
    path: *const EndpointPath, control: *mut MemberControl, now: u64, out: *mut [u8; RELAY_RELEASE_BYTES],
) -> u32 {
    let (Some(path), Some(control)) = (unsafe { path.as_ref() }, unsafe { control.as_mut() })
        else { return INVALID; };
    if out.is_null() { return INVALID; }
    let mut frame = [0; RELAY_RELEASE_BYTES];
    if path.seal_release(control, now, &mut frame).is_none() { return NO_RESULT; }
    unsafe { out.write(frame) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_release_seal(
    relay: *const RelayForwarder, control: *mut MemberControl, standby: u32, now: u64,
    out: *mut [u8; RELAY_RELEASE_BYTES],
) -> u32 {
    let (Some(relay), Some(control)) = (unsafe { relay.as_ref() }, unsafe { control.as_mut() })
        else { return INVALID; };
    if out.is_null() || standby > 1 { return INVALID; }
    let mut frame = [0; RELAY_RELEASE_BYTES];
    if relay.seal_release(control, standby == 1, now, &mut frame).is_none() { return NO_RESULT; }
    unsafe { out.write(frame) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_release_accept(
    pool: *mut AllocationPool, control: *mut MemberControl, frame: *const [u8; RELAY_RELEASE_BYTES],
    now: u64, out: *mut *mut ReleaseReceipt,
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write(ptr::null_mut()) };
    let (Some(pool), Some(control), Some(frame)) = (
        unsafe { pool.as_mut() }, unsafe { control.as_mut() }, unsafe { frame.as_ref() },
    ) else { return INVALID; };
    let Some(receipt) = pool.accept_release(control, frame, now) else { return NO_RESULT; };
    unsafe { out.write(Box::into_raw(Box::new(receipt))) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_release_with_notice(
    pool: *mut AllocationPool, room: *const [u8; 16], term: u64, roster_generation: u64,
    serial: u64, out: *mut *mut ReleaseReceipt,
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write(ptr::null_mut()) };
    let (Some(pool), Some(room)) = (unsafe { pool.as_mut() }, unsafe { room.as_ref() }) else {
        return INVALID;
    };
    let Some(receipt) = pool.release_with_notice(*room, term, roster_generation, serial) else {
        return NO_RESULT;
    };
    unsafe { out.write(Box::into_raw(Box::new(receipt))) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_return_room_route(
    pool: *mut AllocationPool, room: *const [u8; 16], term: u64, roster_generation: u64,
    serial: u64, now: u64, out: *mut *mut ReleaseReceipt,
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write(ptr::null_mut()) };
    let (Some(pool), Some(room)) = (unsafe { pool.as_mut() }, unsafe { room.as_ref() }) else {
        return INVALID;
    };
    let Some(receipt) = pool.return_room_route(*room, term, roster_generation, serial, now) else {
        return NO_RESULT;
    };
    unsafe { out.write(Box::into_raw(Box::new(receipt))) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_release_own(
    pool: *mut AllocationPool, serial: u64, failed: u32, now: u64, out: *mut *mut ReleaseReceipt,
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write(ptr::null_mut()) };
    let Some(pool) = (unsafe { pool.as_mut() }) else { return INVALID; };
    if failed > 1 { return INVALID; }
    let Some(receipt) = pool.release_own(serial, failed != 0, now) else { return NO_RESULT; };
    unsafe { out.write(Box::into_raw(Box::new(receipt))) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_return_own(
    receipt: *const ReleaseReceipt, path: *mut EndpointPath, drain_until: *mut u64,
) -> u32 {
    if drain_until.is_null() { return INVALID; }
    unsafe { drain_until.write(0) };
    let (Some(receipt), Some(path)) = (unsafe { receipt.as_ref() }, unsafe { path.as_mut() })
        else { return INVALID; };
    let Some(until) = path.begin_own_return_drain(receipt) else { return NO_RESULT; };
    unsafe { drain_until.write(until) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_return_notice_open(
    control: *mut MemberControl, frame: *const [u8; RELAY_RELEASE_BYTES], now: u64,
    paths: *const *mut EndpointPath, path_count: usize,
    chair_paths: *const *mut ChairStream, chair_count: usize, room_relay: *mut RelayForwarder,
    nonce: *mut [u8; 16], drain_until: *mut u64,
) -> u32 {
    unsafe {
        if !nonce.is_null() { nonce.write([0; 16]); }
        if !drain_until.is_null() { drain_until.write(0); }
    }
    if nonce.is_null() || drain_until.is_null() || path_count > MAX_ROOM_MEMBERS || chair_count > MAX_ROOM_MEMBERS
        || (path_count != 0 && paths.is_null()) || (chair_count != 0 && chair_paths.is_null())
    {
        return INVALID;
    }
    let (Some(control), Some(frame)) = (unsafe { control.as_mut() }, unsafe { frame.as_ref() })
        else { return INVALID; };
    let Some(notice) = control.open_relay_return_notice(frame, now) else { return NO_RESULT; };
    let paths = if path_count == 0 { &[] } else { unsafe { slice::from_raw_parts(paths, path_count) } };
    let chairs = if chair_count == 0 { &[] } else { unsafe { slice::from_raw_parts(chair_paths, chair_count) } };
    for &path in paths {
        if let Some(path) = unsafe { path.as_mut() } { path.begin_return_drain(notice); }
    }
    for &path in chairs {
        if let Some(path) = unsafe { path.as_mut() } { path.begin_return_drain(notice); }
    }
    if let Some(relay) = unsafe { room_relay.as_mut() } { relay.begin_return_drain(notice); }
    unsafe { nonce.write(notice.nonce()); drain_until.write(notice.deadline_ms()); }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_release_notice_seal(
    receipt: *mut ReleaseReceipt, control: *mut MemberControl, out: *mut [u8; RELAY_RELEASE_BYTES],
) -> u32 {
    let (Some(receipt), Some(control)) = (unsafe { receipt.as_mut() }, unsafe { control.as_mut() })
        else { return INVALID; };
    if out.is_null() { return INVALID; }
    let mut frame = [0; RELAY_RELEASE_BYTES];
    if receipt.seal_notice(control, &mut frame).is_none() { return NO_RESULT; }
    unsafe { out.write(frame) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_release_notice_open(
    control: *mut MemberControl, frame: *const [u8; RELAY_RELEASE_BYTES],
    paths: *const *const EndpointPath, count: usize, relay: *mut RelayForwarder, matched_paths: *mut u32,
) -> u32 {
    unsafe { open_release_notice(control, frame, paths, count, [relay, ptr::null_mut()], matched_paths, ptr::null_mut()) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_release_notice_open_v2(
    control: *mut MemberControl, frame: *const [u8; RELAY_RELEASE_BYTES],
    paths: *const *const EndpointPath, count: usize, relay: *mut RelayForwarder, room_relay: *mut RelayForwarder,
    matched_paths: *mut u32, nonce: *mut [u8; 16],
) -> u32 {
    if nonce.is_null() { return INVALID; }
    unsafe { open_release_notice(control, frame, paths, count, [relay, room_relay], matched_paths, nonce) }
}

unsafe fn open_release_notice(
    control: *mut MemberControl, frame: *const [u8; RELAY_RELEASE_BYTES],
    paths: *const *const EndpointPath, count: usize, relays: [*mut RelayForwarder; 2],
    matched_paths: *mut u32, nonce: *mut [u8; 16],
) -> u32 {
    if !nonce.is_null() { unsafe { nonce.write([0; 16]); } }
    if matched_paths.is_null() { return INVALID; }
    unsafe { matched_paths.write(0) };
    if count > 6 || (count != 0 && paths.is_null()) { return INVALID; }
    let (Some(control), Some(frame)) = (unsafe { control.as_mut() }, unsafe { frame.as_ref() })
        else { return INVALID; };
    let Some(released) = control.open_relay_release_notice(frame) else { return NO_RESULT; };
    let paths = if count == 0 { &[] } else { unsafe { slice::from_raw_parts(paths, count) } };
    let mut matched = 0;
    for (index, &path) in paths.iter().enumerate() {
        if unsafe { path.as_ref() }.is_some_and(|path| path.matches_release(released)) {
            matched |= 1 << index;
        }
    }
    for (index, relay) in relays.into_iter().enumerate() {
        if unsafe { relay.as_mut() }.is_some_and(|relay| relay.apply_release(released)) {
            matched |= 1 << (8 + index);
        }
    }
    if !nonce.is_null() { unsafe { nonce.write(released.nonce()); } }
    unsafe { matched_paths.write(matched) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_release_receipt_stop(receipt: *mut ReleaseReceipt) {
    if !receipt.is_null() { drop(unsafe { Box::from_raw(receipt) }); }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_feedback_stats(
    pool: *const AllocationPool, out: *mut FeedbackStats,
) -> u32 {
    let Some(pool) = (unsafe { pool.as_ref() }) else { return INVALID; };
    if out.is_null() { return INVALID; }
    unsafe { out.write(pool.feedback_stats()) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_release(pool: *mut AllocationPool, serial: u64) -> u32 {
    let Some(pool) = (unsafe { pool.as_mut() }) else { return INVALID; };
    result(pool.release(serial))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_grant(
    pool: *const AllocationPool, control: *mut MemberControl, slot: u8, standby: u32,
    out: *mut [u8; RELAY_GRANT_BYTES],
) -> u32 {
    let (Some(pool), Some(control), Some(out)) = (
        unsafe { pool.as_ref() }, unsafe { control.as_mut() }, unsafe { out.as_mut() },
    ) else { return INVALID; };
    if standby > 1 { return INVALID; }
    result(if standby == 0 { pool.seal_grant(slot, control, out) }
        else { pool.seal_standby(slot, control, out) }.is_some())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_path_new(
    pair: *mut PairSession, control: *mut MemberControl, consent: *const Consent,
    frame: *const [u8; RELAY_GRANT_BYTES], standby: *const Standby,
    now: u64, entropy: Option<RandomFill>, context: *mut c_void,
) -> *mut EndpointPath {
    let (Some(pair), Some(control), Some(consent), Some(frame), Some(entropy)) = (
        unsafe { pair.as_mut() }, unsafe { control.as_mut() }, unsafe { consent.as_ref() },
        unsafe { frame.as_ref() }, entropy,
    ) else { return ptr::null_mut(); };
    let mut entropy = random(entropy, context);
    let path = if let Some(standby) = unsafe { standby.as_ref() } {
        pair.open_standby_relay(control, *consent, frame, standby, now, &mut entropy)
    } else {
        pair.open_relay_grant(control, *consent, frame, now, &mut entropy)
    };
    path.map_or(ptr::null_mut(), |value| Box::into_raw(Box::new(value)))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_path_own(
    pool: *mut AllocationPool, slot: u8, pair: *mut PairSession, now: u64,
    entropy: Option<RandomFill>, context: *mut c_void,
) -> *mut EndpointPath {
    let (Some(pool), Some(pair), Some(entropy)) = (unsafe { pool.as_mut() }, unsafe { pair.as_mut() }, entropy)
        else { return ptr::null_mut(); };
    pool.own_endpoint_path(slot, pair, now, &mut random(entropy, context))
        .map_or(ptr::null_mut(), |path| Box::into_raw(Box::new(path)))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_path_stop(path: *mut EndpointPath) {
    if !path.is_null() { drop(unsafe { Box::from_raw(path) }); }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_path_nonce(
    path: *const EndpointPath, out: *mut [u8; 16],
) -> u32 {
    if out.is_null() { return INVALID; }
    let path = unsafe { path.as_ref() };
    let nonce = path.map_or([0; 16], EndpointPath::grant_nonce);
    unsafe { out.write(nonce) };
    if path.is_some() { OK } else { INVALID }
}

#[repr(C)]
pub struct RelayState {
    roster: *const RosterInfo,
    consent: *const Consent,
}

impl RelayState {
    unsafe fn open(&self) -> Option<(crate::secure::member_control::Roster, Consent)> {
        Some((unsafe { self.roster.as_ref() }?.roster()?, *unsafe { self.consent.as_ref() }?))
    }
}

#[repr(C)]
#[derive(Default)]
pub struct RelayOutput {
    endpoint: Endpoint,
    size: u32,
    class: u32,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_prove(
    path: *mut EndpointPath, leg: *mut PairSession, state: *const RelayState,
    now: u64, frame: *mut [u8; MAX_FRAME], out: *mut RelayOutput,
) -> u32 {
    let (Some(path), Some(leg), Some(state), Some(frame), Some(out)) = (
        unsafe { path.as_mut() }, unsafe { leg.as_mut() },
        unsafe { state.as_ref().and_then(|state| state.open()) },
        unsafe { frame.as_mut() }, unsafe { out.as_mut() },
    ) else { return INVALID; };
    out.size = 0;
    let Some((endpoint, bytes)) = leg.relay_leg().and_then(|leg| path.prove((&state.0, state.1), leg, now, frame))
        else { return NO_RESULT; };
    *out = RelayOutput { endpoint: endpoint.into(), size: bytes as u32, class: FrameClass::Proof as u32 };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_receive_proof(
    path: *mut EndpointPath, leg: *mut PairSession, state: *const RelayState,
    source: Endpoint, input: *const u8, count: usize, now: u64,
    frame: *mut [u8; MAX_FRAME], out: *mut RelayOutput,
) -> u32 {
    let (Some(path), Some(leg), Some(state), Some(frame), Some(out)) = (
        unsafe { path.as_mut() }, unsafe { leg.as_mut() },
        unsafe { state.as_ref().and_then(|state| state.open()) },
        unsafe { frame.as_mut() }, unsafe { out.as_mut() },
    ) else { return INVALID; };
    out.size = 0;
    if input.is_null() || count > MAX_FRAME { return INVALID; }
    let input = unsafe { slice::from_raw_parts(input, count) };
    let Some(reply) = leg.relay_leg().and_then(|leg| {
        path.open_proof((&state.0, state.1), leg, (source.into(), input), now, frame)
    }) else { return NO_RESULT; };
    *out = RelayOutput { endpoint: source, size: reply.unwrap_or(0) as u32, class: FrameClass::Proof as u32 };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_proved(path: *const EndpointPath) -> u32 {
    u32::from(unsafe { path.as_ref() }.is_some_and(EndpointPath::proved))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_room_route_failed(path: *const EndpointPath, now: u64) -> u32 {
    u32::from(unsafe { path.as_ref() }.is_some_and(|path| path.room_route_failed(now)))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_wrap(
    path: *mut EndpointPath, pair: *const PairSession, leg: *mut PairSession,
    state: *const RelayState, class: u32, input: *const u8, count: usize,
    frame: *mut [u8; MAX_FRAME], out: *mut RelayOutput,
) -> u32 {
    if ptr::eq(pair, leg) || input.is_null() || count > MAX_INNER { return INVALID; }
    let class = match class { 2 => FrameClass::Control, 3 => FrameClass::Data, _ => return INVALID };
    let (Some(path), Some(pair), Some(leg), Some(state), Some(frame), Some(out)) = (
        unsafe { path.as_mut() }, unsafe { pair.as_ref() }, unsafe { leg.as_mut() },
        unsafe { state.as_ref().and_then(|state| state.open()) },
        unsafe { frame.as_mut() }, unsafe { out.as_mut() },
    ) else { return INVALID; };
    out.size = 0;
    let inner = unsafe { slice::from_raw_parts(input, count) };
    let Some((endpoint, size)) = leg.relay_leg().and_then(|leg| {
        path.wrap_frame(pair, (&state.0, state.1), leg, class, inner, frame)
    }) else { return NO_RESULT; };
    *out = RelayOutput { endpoint: endpoint.into(), size: size as u32, class: class as u32 };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_open(
    path: *mut EndpointPath, pair: *const PairSession, leg: *mut PairSession,
    state: *const RelayState, source: Endpoint, input: *const u8, count: usize,
    frame: *mut [u8; MAX_INNER], out: *mut RelayOutput,
) -> u32 {
    if ptr::eq(pair, leg) || input.is_null() || count > MAX_FRAME { return INVALID; }
    let (Some(path), Some(pair), Some(leg), Some(state), Some(frame), Some(out)) = (
        unsafe { path.as_mut() }, unsafe { pair.as_ref() }, unsafe { leg.as_mut() },
        unsafe { state.as_ref().and_then(|state| state.open()) },
        unsafe { frame.as_mut() }, unsafe { out.as_mut() },
    ) else { return INVALID; };
    out.size = 0;
    let outer = unsafe { slice::from_raw_parts(input, count) };
    let Some((class, size)) = leg.relay_leg().and_then(|leg| {
        path.open_frame(pair, (&state.0, state.1), leg, source.into(), outer, frame)
    }) else { return NO_RESULT; };
    *out = RelayOutput { endpoint: source, size: size as u32, class: class as u32 };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_stream_seal(
    path: *mut EndpointPath, pair: *mut PairSession, leg: *mut PairSession,
    state: *const RelayState, input: *const u8, count: usize, now: u64,
    frame: *mut [u8; MAX_FRAME], out: *mut RelayOutput,
) -> u32 {
    if input.is_null() || !(1..=STREAM_PAYLOAD_MAX).contains(&count) {
        if !out.is_null() { unsafe { out.write(RelayOutput::default()); } }
        return INVALID;
    }
    let packet = unsafe { slice::from_raw_parts(input, count) };
    unsafe { relay_stream_send(path, pair, leg, state, Some(packet), now, frame, out) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_stream_ack(
    path: *mut EndpointPath, pair: *mut PairSession, leg: *mut PairSession,
    state: *const RelayState, now: u64, frame: *mut [u8; MAX_FRAME], out: *mut RelayOutput,
) -> u32 {
    unsafe { relay_stream_send(path, pair, leg, state, None, now, frame, out) }
}

#[allow(clippy::too_many_arguments)]
unsafe fn relay_stream_send(
    path: *mut EndpointPath, pair: *mut PairSession, leg: *mut PairSession,
    state: *const RelayState, packet: Option<&[u8]>, now: u64, frame: *mut [u8; MAX_FRAME],
    out: *mut RelayOutput,
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write(RelayOutput::default()); }
    if pair == leg { return INVALID; }
    let (Some(path), Some(pair), Some(leg), Some(state), Some(frame)) = (
        unsafe { path.as_mut() }, unsafe { pair.as_mut() }, unsafe { leg.as_mut() },
        unsafe { state.as_ref().and_then(|state| state.open()) }, unsafe { frame.as_mut() },
    ) else { return INVALID; };
    let Some(leg) = leg.relay_leg() else { return NO_RESULT; };
    let state = (&state.0, state.1);
    let sealed = match packet {
        Some(packet) => path.seal_stream(pair, state, leg, packet, now, frame),
        None => path.stream_ack(pair, state, leg, now, frame),
    };
    let Some((endpoint, size)) = sealed else { return NO_RESULT; };
    unsafe { out.write(RelayOutput { endpoint: endpoint.into(), size: size as u32, class: FrameClass::Stream as u32 }); }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_stream_open(
    path: *mut EndpointPath, pair: *mut PairSession, leg: *mut PairSession,
    state: *const RelayState, source: Endpoint, input: *const u8, count: usize, now: u64,
    inner: *mut [u8; MAX_INNER], plaintext: *mut u8, capacity: usize, out: *mut PairResult,
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write(PairResult::default()); }
    if pair == leg || input.is_null() || count > MAX_FRAME || plaintext.is_null()
        || capacity > PAIR_PAYLOAD_MAX
    {
        return INVALID;
    }
    let (Some(path), Some(pair), Some(leg), Some(state), Some(inner)) = (
        unsafe { path.as_mut() }, unsafe { pair.as_mut() }, unsafe { leg.as_mut() },
        unsafe { state.as_ref().and_then(|state| state.open()) }, unsafe { inner.as_mut() },
    ) else { return INVALID; };
    let Some(leg) = leg.relay_leg() else { return NO_RESULT; };
    let wire = unsafe { slice::from_raw_parts(input, count) };
    let plaintext = unsafe { slice::from_raw_parts_mut(plaintext, capacity) };
    let Some(size) = path.open_stream(pair, (&state.0, state.1), leg, (source.into(), wire, now), (inner, plaintext))
        else { return NO_RESULT; };
    unsafe { out.write(PairResult::stream(inner, size)); }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_chair_grant_open(
    pair: *mut PairSession, control: *mut MemberControl, consent: *const Consent,
    frame: *const [u8; RELAY_GRANT_BYTES],
) -> *mut ChairStream {
    let (Some(pair), Some(control), Some(consent), Some(frame)) = (
        unsafe { pair.as_mut() }, unsafe { control.as_mut() },
        unsafe { consent.as_ref() }, unsafe { frame.as_ref() },
    ) else { return ptr::null_mut(); };
    pair.open_chair_grant(control, *consent, frame).map_or(ptr::null_mut(), Box::into_raw)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_chair_stream_stop(path: *mut ChairStream) {
    if !path.is_null() { drop(unsafe { Box::from_raw(path) }); }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_chair_stream_nonce(path: *const ChairStream, out: *mut [u8; 16]) -> u32 {
    if out.is_null() { return INVALID; }
    let path = unsafe { path.as_ref() };
    unsafe { out.write(path.map_or([0; 16], ChairStream::grant_nonce)); }
    if path.is_some() { OK } else { INVALID }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_chair_stream_stalled(path: *const ChairStream, now: u64) -> u32 {
    u32::from(unsafe { path.as_ref() }.is_some_and(|path| path.stalled(now)))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_chair_stream_seal(
    path: *mut ChairStream, pair: *mut PairSession, control: *const MemberControl,
    packet: *const u8, size: usize, now: u64, frame: *mut [u8; MAX_INNER], written: *mut usize,
) -> u32 {
    if written.is_null() { return INVALID; }
    unsafe { written.write(0); }
    if size > STREAM_PAYLOAD_MAX || packet.is_null() && size != 0 { return INVALID; }
    let (Some(path), Some(pair), Some(control), Some(frame)) = (
        unsafe { path.as_mut() }, unsafe { pair.as_mut() },
        unsafe { control.as_ref() }, unsafe { frame.as_mut() },
    ) else { return INVALID; };
    let packet = if size == 0 { &[] } else { unsafe { slice::from_raw_parts(packet, size) } };
    let Some(wire_size) = path.seal(pair, control, packet, now, frame) else { return NO_RESULT; };
    unsafe { written.write(wire_size); }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_chair_stream_open(
    path: *mut ChairStream, pair: *mut PairSession, control: *const MemberControl,
    frame: *const u8, size: usize, now: u64, plain: *mut [u8; PAIR_PAYLOAD_MAX], written: *mut usize,
) -> u32 {
    if written.is_null() { return INVALID; }
    unsafe { written.write(0); }
    if frame.is_null() || size > MAX_INNER { return INVALID; }
    let (Some(path), Some(pair), Some(control), Some(plain)) = (
        unsafe { path.as_mut() }, unsafe { pair.as_mut() },
        unsafe { control.as_ref() }, unsafe { plain.as_mut() },
    ) else { return INVALID; };
    let frame = unsafe { slice::from_raw_parts(frame, size) };
    let Some(payload) = path.open(pair, control, frame, now, plain) else { return NO_RESULT; };
    unsafe { written.write(payload); }
    OK
}

type ChairSubmit = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> u32;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_chair_stream_forward(
    pool: *mut AllocationPool, sender: *const MemberControl, recipient: *const MemberControl,
    frame: *const u8, size: usize, now: u64, submit: Option<ChairSubmit>, context: *mut c_void,
) -> u32 {
    if frame.is_null() || size > MAX_INNER { return INVALID; }
    let (Some(pool), Some(sender), Some(recipient), Some(submit)) = (
        unsafe { pool.as_mut() }, unsafe { sender.as_ref() }, unsafe { recipient.as_ref() }, submit,
    ) else { return INVALID; };
    let frame = unsafe { slice::from_raw_parts(frame, size) };
    result(pool.forward_chair_stream(sender, recipient, frame, now, |sealed| {
        (unsafe { submit(context, sealed.as_ptr(), sealed.len()) }) == 1
    }))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_chair_stream_release_seal(
    path: *const ChairStream, control: *mut MemberControl, now: u64, out: *mut [u8; RELAY_RELEASE_BYTES],
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write([0; RELAY_RELEASE_BYTES]); }
    let (Some(path), Some(control)) = (unsafe { path.as_ref() }, unsafe { control.as_mut() })
        else { return INVALID; };
    let mut frame = [0; RELAY_RELEASE_BYTES];
    if path.seal_release(control, now, &mut frame).is_none() { return NO_RESULT; }
    unsafe { out.write(frame); }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_stream_budget_dropped(path: *const EndpointPath) -> u64 {
    unsafe { path.as_ref() }.map_or(0, EndpointPath::stream_budget_dropped)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_stage(
    pair: *mut PairSession, input: *const u8, count: usize, sequence: *mut u64,
) -> u32 {
    if input.is_null() || count > crate::secure::pair_session::PAIR_PAYLOAD_MAX { return INVALID; }
    let (Some(pair), Some(sequence)) = (unsafe { pair.as_mut() }, unsafe { sequence.as_mut() })
        else { return INVALID; };
    let input = unsafe { slice::from_raw_parts(input, count) };
    let Some(next) = pair.stage_relay_data(input) else { return NO_RESULT; };
    *sequence = next;
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_lost(pair: *mut PairSession) {
    if let Some(pair) = unsafe { pair.as_mut() } { pair.relay_lost(); }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_new(member: *const [u8; 16]) -> *mut RelayForwarder {
    unsafe { member.as_ref() }.filter(|member| **member != [0; 16])
        .map_or(ptr::null_mut(), |member| Box::into_raw(RelayForwarder::new(*member)))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_stop(relay: *mut RelayForwarder) {
    if !relay.is_null() { drop(unsafe { Box::from_raw(relay) }); }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_nonce(
    relay: *const RelayForwarder, standby: u32, out: *mut [u8; 16],
) -> u32 {
    if out.is_null() { return INVALID; }
    let Some(relay) = (unsafe { relay.as_ref() }).filter(|_| standby <= 1) else {
        unsafe { out.write([0; 16]) };
        return INVALID;
    };
    let nonce = relay.grant_nonce(standby != 0);
    unsafe { out.write(nonce.unwrap_or([0; 16])) };
    result(nonce.is_some())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_consent(relay: *mut RelayForwarder, permit: u32) {
    if let Some(relay) = unsafe { relay.as_mut() } { relay.set_consent(permit == 1); }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_install(
    relay: *mut RelayForwarder, control: *mut MemberControl, consent: *const Consent,
    frame: *const [u8; RELAY_GRANT_BYTES], standby: *const Standby,
    members: *mut [[u8; 16]; 2],
) -> u32 {
    let (Some(relay), Some(control), Some(consent), Some(frame), Some(members)) = (
        unsafe { relay.as_mut() }, unsafe { control.as_mut() }, unsafe { consent.as_ref() },
        unsafe { frame.as_ref() }, unsafe { members.as_mut() },
    ) else { return INVALID; };
    let standby = unsafe { standby.as_ref() };
    let install = if let Some(standby) = standby {
        relay.install_standby(control, *consent, frame, standby)
    } else { relay.install(control, *consent, frame) };
    if install.is_none() { return NO_RESULT; }
    let Some(selected) = relay.forwarding_members(standby.is_some()) else { return NO_RESULT; };
    *members = selected;
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_receive(
    relay: *mut RelayForwarder, leg_a: *mut PairSession, leg_b: *mut PairSession, state: *const RelayState,
    source: Endpoint, frame: *const u8, bytes: usize, standby: u32,
) -> u32 {
    if frame.is_null() || bytes > MAX_FRAME || leg_a == leg_b || standby > 1 { return INVALID; }
    let (Some(relay), Some(leg_a), Some(leg_b), Some(state)) = (
        unsafe { relay.as_mut() }, unsafe { leg_a.as_mut() }, unsafe { leg_b.as_mut() },
        unsafe { state.as_ref().and_then(|state| state.open()) },
    ) else { return INVALID; };
    let (Some(a), Some(b)) = (leg_a.relay_leg(), leg_b.relay_leg()) else { return NO_RESULT; };
    let frame = unsafe { slice::from_raw_parts(frame, bytes) };
    result(relay.receive((&state.0, state.1), [a, b], source.into(), frame, standby != 0))
}

type RelaySubmit = unsafe extern "C" fn(*mut c_void, Endpoint, *const u8, usize) -> u32;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_stream(
    relay: *mut RelayForwarder, leg_a: *mut PairSession, leg_b: *mut PairSession, state: *const RelayState,
    source: Endpoint, wire: *const u8, bytes: usize, now: u64, frame: *mut [u8; MAX_FRAME],
    submit: Option<RelaySubmit>, context: *mut c_void,
) -> u32 {
    if wire.is_null() || bytes > MAX_FRAME || leg_a == leg_b { return INVALID; }
    let (Some(relay), Some(leg_a), Some(leg_b), Some(state), Some(frame), Some(submit)) = (
        unsafe { relay.as_mut() }, unsafe { leg_a.as_mut() }, unsafe { leg_b.as_mut() },
        unsafe { state.as_ref().and_then(|state| state.open()) }, unsafe { frame.as_mut() }, submit,
    ) else { return INVALID; };
    let (Some(a), Some(b)) = (leg_a.relay_leg(), leg_b.relay_leg()) else { return NO_RESULT; };
    let wire = unsafe { slice::from_raw_parts(wire, bytes) };
    result(relay.forward_stream((&state.0, state.1), [a, b], (source.into(), wire), now, frame, |endpoint, frame| {
        (unsafe { submit(context, endpoint.into(), frame.as_ptr(), frame.len()) }) == 1
    }).is_some())
}

#[repr(C)]
#[derive(Default)]
pub struct RoomRelayGrant {
    nonce: [u8; 16],
    members: [[u8; 16]; 2],
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_install_room(
    relay: *mut RelayForwarder, control: *mut MemberControl, consent: *const Consent,
    frame: *const [u8; RELAY_GRANT_BYTES], out: *mut RoomRelayGrant,
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write(RoomRelayGrant::default()) };
    let (Some(relay), Some(control), Some(consent), Some(frame)) = (
        unsafe { relay.as_mut() }, unsafe { control.as_mut() }, unsafe { consent.as_ref() },
        unsafe { frame.as_ref() },
    ) else { return INVALID; };
    let Some(nonce) = relay.install_room_grant(control, *consent, frame) else { return NO_RESULT; };
    let Some(members) = relay.room_grant_members(nonce) else { return NO_RESULT; };
    unsafe { out.write(RoomRelayGrant { nonce, members }) };
    OK
}

/// The existing release (EDMI 16) for a grant naming this member as relay that
/// it did not install. NO_RESULT for a forged, replayed, held or foreign grant.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_refusal_seal(
    relay: *mut RelayForwarder, control: *mut MemberControl, consent: *const Consent,
    frame: *const [u8; RELAY_GRANT_BYTES], now: u64, out: *mut [u8; RELAY_RELEASE_BYTES],
) -> u32 {
    let (Some(relay), Some(control), Some(consent), Some(frame)) = (
        unsafe { relay.as_mut() }, unsafe { control.as_mut() }, unsafe { consent.as_ref() },
        unsafe { frame.as_ref() },
    ) else { return INVALID; };
    if out.is_null() { return INVALID; }
    let mut sealed = [0; RELAY_RELEASE_BYTES];
    if relay.seal_refusal(control, *consent, frame, now, &mut sealed).is_none() { return NO_RESULT; }
    unsafe { out.write(sealed) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_has_room(
    relay: *const RelayForwarder, nonce: *const [u8; 16],
) -> u32 {
    let (Some(relay), Some(nonce)) = (unsafe { relay.as_ref() }, unsafe { nonce.as_ref() })
        else { return INVALID; };
    result(relay.room_grant_members(*nonce).is_some())
}

/// Ruling 1366 (A): the product's spare is its willing flag; with the forwarder the core reports the
/// measured headroom instead. Zero stays zero; without a forwarder the product's value is passed as before.
fn measured_spare(control: &MemberControl, forwarder: Option<&RelayForwarder>, spare: u16, now: u64) -> u16 {
    match forwarder {
        Some(forwarder) if spare != 0 => {
            let members = control.relay_members().unwrap_or(MAX_ROOM_MEMBERS);
            forwarder.spare_units(members, now)
        }
        _ => spare,
    }
}

/// Ruling 1366: the application's expected busiest-window bytes per 1.071 s window, both directions, of one
/// routed pair and of a join tunnel per other member. 0 = unknown (byte budget and drop order alone).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_set_peaks(
    relay: *mut RelayForwarder, pair: u32, tunnel_per_member: u32,
) -> u32 {
    let Some(relay) = (unsafe { relay.as_mut() }) else { return INVALID; };
    relay.set_peaks(pair, tunnel_per_member);
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_pool_set_peaks(
    pool: *mut AllocationPool, pair: u32, tunnel_per_member: u32,
) -> u32 {
    let Some(pool) = (unsafe { pool.as_mut() }) else { return INVALID; };
    pool.set_peaks(pair, tunnel_per_member);
    OK
}

/// Stream copies this helper dropped because it holds no route for them (refused, released, never granted).
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_stream_unrouted(relay: *const RelayForwarder) -> u64 {
    unsafe { relay.as_ref() }.map_or(0, RelayForwarder::stream_unrouted)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_join_reclaims_outside(
    relay: *const RelayForwarder, now: u64,
) -> u32 {
    let Some(relay) = (unsafe { relay.as_ref() }) else { return INVALID; };
    result(relay.admission_reclaims_outside(now))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_room_reclaims(
    relay: *const RelayForwarder, control: *const MemberControl, consent: *const Consent, nonce: *const [u8; 16],
) -> u32 {
    let (Some(relay), Some(control), Some(consent), Some(nonce)) = (
        unsafe { relay.as_ref() }, unsafe { control.as_ref() }, unsafe { consent.as_ref() }, unsafe { nonce.as_ref() },
    ) else { return INVALID; };
    result(relay.room_grant_reclaims(control, *consent, *nonce))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_path_is_room_route(path: *const EndpointPath) -> u32 {
    let Some(path) = (unsafe { path.as_ref() }) else { return INVALID; };
    result(path.is_room_route())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_clear_room(
    relay: *mut RelayForwarder, nonce: *const [u8; 16],
) -> u32 {
    let (Some(relay), Some(nonce)) = (unsafe { relay.as_mut() }, unsafe { nonce.as_ref() })
        else { return INVALID; };
    result(relay.clear_room_grant(*nonce))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_receive_room(
    relay: *mut RelayForwarder, leg_a: *mut PairSession, leg_b: *mut PairSession, state: *const RelayState,
    source: Endpoint, frame: *const u8, bytes: usize,
) -> u32 {
    if frame.is_null() || bytes > MAX_FRAME || leg_a == leg_b { return INVALID; }
    let (Some(relay), Some(leg_a), Some(leg_b), Some(state)) = (
        unsafe { relay.as_mut() }, unsafe { leg_a.as_mut() }, unsafe { leg_b.as_mut() },
        unsafe { state.as_ref().and_then(|state| state.open()) },
    ) else { return INVALID; };
    let (Some(a), Some(b)) = (leg_a.relay_leg(), leg_b.relay_leg()) else { return NO_RESULT; };
    result(relay.receive_room((&state.0, state.1), [a, b], source.into(), unsafe { slice::from_raw_parts(frame, bytes) }))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_stream_room(
    relay: *mut RelayForwarder, leg_a: *mut PairSession, leg_b: *mut PairSession, state: *const RelayState,
    source: Endpoint, wire: *const u8, bytes: usize, now: u64, frame: *mut [u8; MAX_FRAME],
    submit: Option<RelaySubmit>, context: *mut c_void,
) -> u32 {
    if wire.is_null() || bytes > MAX_FRAME || leg_a == leg_b { return INVALID; }
    let (Some(relay), Some(leg_a), Some(leg_b), Some(state), Some(frame), Some(submit)) = (
        unsafe { relay.as_mut() }, unsafe { leg_a.as_mut() }, unsafe { leg_b.as_mut() },
        unsafe { state.as_ref().and_then(|state| state.open()) }, unsafe { frame.as_mut() }, submit,
    ) else { return INVALID; };
    let (Some(a), Some(b)) = (leg_a.relay_leg(), leg_b.relay_leg()) else { return NO_RESULT; };
    let wire = unsafe { slice::from_raw_parts(wire, bytes) };
    result(relay.forward_room_stream((&state.0, state.1), [a, b], (source.into(), wire), now, frame, |endpoint, frame| {
        (unsafe { submit(context, endpoint.into(), frame.as_ptr(), frame.len()) }) == 1
    }).is_some())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_dispatch_room(
    relay: *mut RelayForwarder, leg_a: *mut PairSession, leg_b: *mut PairSession, state: *const RelayState,
    nonce: *const [u8; 16], now: u64, frame: *mut [u8; MAX_FRAME], submit: Option<RelaySubmit>, context: *mut c_void,
) -> u32 {
    if leg_a == leg_b { return INVALID; }
    let (Some(relay), Some(leg_a), Some(leg_b), Some(state), Some(nonce), Some(frame), Some(submit)) = (
        unsafe { relay.as_mut() }, unsafe { leg_a.as_mut() }, unsafe { leg_b.as_mut() },
        unsafe { state.as_ref().and_then(|state| state.open()) }, unsafe { nonce.as_ref() },
        unsafe { frame.as_mut() }, submit,
    ) else { return INVALID; };
    let (Some(a), Some(b)) = (leg_a.relay_leg(), leg_b.relay_leg()) else { return NO_RESULT; };
    result(relay.dispatch_room(*nonce, (&state.0, state.1), [a, b], now, frame, |endpoint, frame| {
        (unsafe { submit(context, endpoint.into(), frame.as_ptr(), frame.len()) }) == 1
    }).is_some())
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_stream_stats(
    relay: *const RelayForwarder, out: *mut StreamForwardStats,
) -> u32 {
    if out.is_null() { return INVALID; }
    let Some(relay) = (unsafe { relay.as_ref() }) else { return INVALID; };
    unsafe { out.write(relay.stream_stats()); }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_forwarder_dispatch(
    relay: *mut RelayForwarder, leg_a: *mut PairSession, leg_b: *mut PairSession, state: *const RelayState,
    now: u64, frame: *mut [u8; MAX_FRAME], standby: u32, submit: Option<RelaySubmit>, context: *mut c_void,
) -> u32 {
    if leg_a == leg_b || standby > 1 { return INVALID; }
    let (Some(relay), Some(leg_a), Some(leg_b), Some(state), Some(frame), Some(submit)) = (
        unsafe { relay.as_mut() }, unsafe { leg_a.as_mut() }, unsafe { leg_b.as_mut() },
        unsafe { state.as_ref().and_then(|state| state.open()) }, unsafe { frame.as_mut() }, submit,
    ) else { return INVALID; };
    let (Some(a), Some(b)) = (leg_a.relay_leg(), leg_b.relay_leg()) else { return NO_RESULT; };
    result(relay.dispatch((&state.0, state.1), [a, b], now, frame, standby != 0, |endpoint, frame| {
        (unsafe { submit(context, endpoint.into(), frame.as_ptr(), frame.len()) }) == 1
    }).is_some())
}

use super::{call, multi_authority::{PlannedInput, decode_ballots}};
use crate::secure::{
    authority::{BALLOT_BYTES, LEASE_REQUEST_BYTES, LeaseRequest, Voter},
    member_control::MemberSide,
    migration::MigrationState,
    planned_handover::{PREPARATION_BYTES, RETIREMENT_BYTES, Preparation, Retirement},
    relay::Promotion,
    shadow_control::ShadowControl,
};

/// Already frozen hosts provide their worker. Recipients provide their
/// authenticated snapshot. The caller owns the returned standby.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_standby_new(
    host: *mut c_void, snapshot: *const MigrationState, plan: *const PlannedInput,
    prepared: *const [u8; PREPARATION_BYTES], now: u64, out: *mut *mut Standby,
) -> u32 {
    let (Some(plan), Some(prepared), Some(out)) = (
        unsafe { plan.as_ref().and_then(|plan| plan.plan()) },
        unsafe { prepared.as_ref() }, unsafe { out.as_mut() },
    ) else { return INVALID; };
    *out = ptr::null_mut();
    let prepared = Preparation::from_bytes(*prepared);
    match (host.is_null(), unsafe { snapshot.as_ref() }) {
        (false, None) => call(host, |handle| {
            let Some(value) = handle.room.as_mut().and_then(|room| room.plan_relay_standby(&plan, &prepared, now))
                else { return NO_RESULT; };
            *out = Box::into_raw(Box::new(value));
            OK
        }),
        (true, Some(snapshot)) => {
            let Some(value) = Standby::verify(snapshot, &plan, &prepared) else { return NO_RESULT; };
            *out = Box::into_raw(Box::new(value));
            OK
        }
        _ => INVALID,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_standby_stop(standby: *mut Standby) {
    if !standby.is_null() { drop(unsafe { Box::from_raw(standby) }); }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_clear_standby(
    pool: *mut AllocationPool, relay: *mut RelayForwarder,
) {
    if let Some(pool) = unsafe { pool.as_mut() } { pool.clear_standby(); }
    if let Some(relay) = unsafe { relay.as_mut() } { relay.clear_standby(); }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_shadow_prepare(
    snapshot: *const MigrationState, plan: *const PlannedInput,
    prepared: *const [u8; PREPARATION_BYTES], member: *const [u8; 16], side: u32,
    pair: *mut PairSession, leg: *mut PairSession, path: *const EndpointPath,
    state: *const RelayState, now: u64, out: *mut *mut ShadowControl,
) -> u32 {
    if pair == leg { return INVALID; }
    let (Some(snapshot), Some(plan), Some(prepared), Some(member), Some(pair), Some(leg),
        Some(path), Some(state), Some(out)) = (
        unsafe { snapshot.as_ref() }, unsafe { plan.as_ref().and_then(|plan| plan.plan()) },
        unsafe { prepared.as_ref() }, unsafe { member.as_ref() }, unsafe { pair.as_mut() },
        unsafe { leg.as_mut() }, unsafe { path.as_ref() },
        unsafe { state.as_ref().and_then(|state| state.open()) }, unsafe { out.as_mut() },
    ) else { return INVALID; };
    *out = ptr::null_mut();
    let side = match side {
        1 => MemberSide::Coordinator, 2 => MemberSide::Member, _ => return INVALID,
    };
    let prepared = Preparation::from_bytes(*prepared);
    let Some(shadow) = leg.relay_leg().and_then(|leg| {
        let route = pair.standby_relay_route(path, (&state.0, state.1), leg, now)?;
        snapshot.prepare_shadow(&plan, &prepared, *member, side, route)
    }) else { return NO_RESULT; };
    *out = Box::into_raw(Box::new(shadow));
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_shadow_binding(
    shadow: *const ShadowControl, member: *mut [u8; 16], nonce: *mut [u8; 16],
) -> u32 {
    let (Some(shadow), Some(member), Some(nonce)) = (
        unsafe { shadow.as_ref() }, unsafe { member.as_mut() }, unsafe { nonce.as_mut() },
    ) else { return INVALID; };
    let Some(binding) = shadow.relay_binding() else { return NO_RESULT; };
    *member = binding.member;
    *nonce = binding.nonce;
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_promotion_new(
    snapshot: *const MigrationState, plan: *const PlannedInput,
    prepared: *const [u8; PREPARATION_BYTES], retired: *const [u8; RETIREMENT_BYTES],
    voter: *mut Voter, lease: *const [u8; LEASE_REQUEST_BYTES],
    ballots: *const [u8; BALLOT_BYTES], count: usize, now: u64,
) -> *mut Promotion {
    let (Some(snapshot), Some(plan), Some(prepared), Some(retired), Some(voter),
        Some(lease), Some(ballots)) = (
        unsafe { snapshot.as_ref() }, unsafe { plan.as_ref().and_then(|plan| plan.plan()) },
        unsafe { prepared.as_ref() }, unsafe { retired.as_ref() }, unsafe { voter.as_mut() },
        unsafe { lease.as_ref() }.and_then(|frame| LeaseRequest::decode(frame)),
        unsafe { decode_ballots(ballots, count) },
    ) else { return ptr::null_mut(); };
    let receipts = (&Preparation::from_bytes(*prepared), &Retirement::from_bytes(*retired));
    Promotion::verify(snapshot, &plan, receipts, voter, (lease, &ballots), now)
        .map_or(ptr::null_mut(), |value| Box::into_raw(Box::new(value)))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_promotion_stop(promotion: *mut Promotion) {
    if !promotion.is_null() { drop(unsafe { Box::from_raw(promotion) }); }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_promote_path(
    promotion: *const Promotion, path: *mut EndpointPath, now: u64,
) -> u32 {
    let (Some(promotion), Some(path)) = (unsafe { promotion.as_ref() }, unsafe { path.as_mut() })
        else { return INVALID; };
    result(path.promote(promotion, now))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_promote_forwarder(
    promotion: *const Promotion, relay: *mut RelayForwarder, now: u64,
) -> u32 {
    let (Some(promotion), Some(relay)) = (unsafe { promotion.as_ref() }, unsafe { relay.as_mut() })
        else { return INVALID; };
    result(relay.promote(promotion, now))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_carry_consent(
    promotion: *const Promotion, previous: *const RelayState, next: *const RosterInfo, now: u64,
) -> *mut Consent {
    let (Some(promotion), Some(previous), Some(next)) = (
        unsafe { promotion.as_ref() }, unsafe { previous.as_ref().and_then(|state| state.open()) },
        unsafe { next.as_ref() }.and_then(RosterInfo::roster),
    ) else { return ptr::null_mut(); };
    promotion.carry_consent((&previous.0, previous.1), &next, now)
        .map_or(ptr::null_mut(), |value| Box::into_raw(Box::new(value)))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_promote_pool(
    pool: *mut AllocationPool, promotion: *const Promotion, consent: *const Consent, now: u64,
) -> u32 {
    let (Some(pool), Some(promotion), Some(consent)) = (
        unsafe { pool.as_mut() }, unsafe { promotion.as_ref() }, unsafe { consent.as_ref() },
    ) else { return INVALID; };
    result(pool.install_promoted_consent(*consent, promotion, now))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_relay_reserve_promoted(
    pool: *mut AllocationPool, promotion: *const Promotion, path: *const EndpointPath, now: u64,
) -> u32 {
    let (Some(pool), Some(promotion), Some(path)) = (
        unsafe { pool.as_mut() }, unsafe { promotion.as_ref() }, unsafe { path.as_ref() },
    ) else { return INVALID; };
    result(pool.reserve_promoted(path, promotion, now))
}
