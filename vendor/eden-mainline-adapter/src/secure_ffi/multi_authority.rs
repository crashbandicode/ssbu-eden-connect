//! Voter enrollment, lease collection and roster transition for the C bridge.

use std::{
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
};

use super::{
    Endpoint, INVALID, IO_ERROR, MAX_CONTACTS, MultiHostConfig, MultiHostTransport, NO_RESULT, OK,
    PANIC, RandomFill, call, multi_host_handle, multi_host_transport, random,
};
use crate::secure::{
    SecureRendezvous,
    authority::{
        AuthorityRoster, BALLOT_BYTES, Ballot, LEASE_REQUEST_BYTES, Lease, LeaseAttempt,
        LeaseRequest, RosterTransition, Voter, VoterIdentity,
    },
    member_control::{
        CONTROL_OVERHEAD, MemberControl, VOTER_KEY_FRAME_LEN, VOTER_ROSTER_FRAME_LEN,
    },
    migration::{MigrationState, SNAPSHOT_BYTES},
    pair_session::PairSession,
    planned_handover::{PlannedHandover, Preparation, Retirement, PREPARATION_BYTES, RETIREMENT_BYTES},
};

const SNAPSHOT_FRAME_LEN: usize = SNAPSHOT_BYTES + CONTROL_OVERHEAD;

#[repr(C)]
#[derive(Clone, Copy)]
pub struct VoterInfo {
    member: [u8; 16],
    verification_key: [u8; 32],
}

impl From<VoterIdentity> for VoterInfo {
    fn from(identity: VoterIdentity) -> Self {
        Self {
            member: identity.member,
            verification_key: identity.verification_key,
        }
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_voter_open(
    room: *const [u8; 16],
    member: *const [u8; 16],
    entropy: Option<RandomFill>,
    context: *mut std::ffi::c_void,
    result: *mut *mut Voter,
    info: *mut VoterInfo,
) -> u32 {
    let (Some(room), Some(member), Some(result), Some(info), Some(entropy)) = (
        unsafe { room.as_ref() },
        unsafe { member.as_ref() },
        unsafe { result.as_mut() },
        unsafe { info.as_mut() },
        entropy,
    ) else {
        return INVALID;
    };
    *result = ptr::null_mut();
    if *room == [0; 16] || *member == [0; 16] {
        return INVALID;
    }
    let Ok(voter) = Voter::new(*room, *member, &mut random(entropy, context)) else {
        return IO_ERROR;
    };
    *info = voter.identity().into();
    *result = Box::into_raw(Box::new(voter));
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_voter_stop(voter: *mut Voter) {
    if !voter.is_null() {
        drop(unsafe { Box::from_raw(voter) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_voter_suspend(voter: *mut Voter) {
    if let Some(voter) = unsafe { voter.as_mut() } {
        voter.suspend();
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_seal_voter_key(
    control: *mut MemberControl,
    voter: *const Voter,
    output: *mut [u8; VOTER_KEY_FRAME_LEN],
) -> u32 {
    let (Some(control), Some(voter), Some(output)) = (
        unsafe { control.as_mut() },
        unsafe { voter.as_ref() },
        unsafe { output.as_mut() },
    ) else {
        return INVALID;
    };
    if control.seal_voter_key(voter, output).is_some() {
        OK
    } else {
        NO_RESULT
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_open_voter_key(
    control: *mut MemberControl,
    frame: *const [u8; VOTER_KEY_FRAME_LEN],
    output: *mut VoterInfo,
) -> u32 {
    let (Some(control), Some(frame), Some(output)) = (
        unsafe { control.as_mut() },
        unsafe { frame.as_ref() },
        unsafe { output.as_mut() },
    ) else {
        return INVALID;
    };
    let Some(info) = control.open_voter_key(frame) else {
        return NO_RESULT;
    };
    *output = info.into();
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_roster_open(
    room: *const [u8; 16],
    generation: u64,
    ordered: *const VoterInfo,
    count: usize,
    output: *mut *mut AuthorityRoster,
) -> u32 {
    let (Some(room), Some(output)) = (unsafe { room.as_ref() }, unsafe { output.as_mut() }) else {
        return INVALID;
    };
    *output = ptr::null_mut();
    if ordered.is_null() || !(1..=8).contains(&count) {
        return INVALID;
    }
    let ordered = unsafe { slice::from_raw_parts(ordered, count) };
    let identities: Vec<_> = ordered
        .iter()
        .map(|entry| VoterIdentity {
            member: entry.member,
            verification_key: entry.verification_key,
        })
        .collect();
    let Some(roster) = AuthorityRoster::new(*room, generation, &identities) else {
        return INVALID;
    };
    *output = Box::into_raw(Box::new(roster));
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_roster_stop(roster: *mut AuthorityRoster) {
    if !roster.is_null() {
        drop(unsafe { Box::from_raw(roster) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_seal_voter_roster(
    control: *mut MemberControl,
    roster: *const AuthorityRoster,
    coordinator: *const Voter,
    output: *mut [u8; VOTER_ROSTER_FRAME_LEN],
) -> u32 {
    let (Some(control), Some(roster), Some(coordinator), Some(output)) = (
        unsafe { control.as_mut() },
        unsafe { roster.as_ref() },
        unsafe { coordinator.as_ref() },
        unsafe { output.as_mut() },
    ) else {
        return INVALID;
    };
    if control
        .seal_voter_roster(roster, coordinator, output)
        .is_some()
    {
        OK
    } else {
        NO_RESULT
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_open_voter_roster(
    control: *mut MemberControl,
    voter: *const Voter,
    frame: *const [u8; VOTER_ROSTER_FRAME_LEN],
    output: *mut *mut AuthorityRoster,
) -> u32 {
    let (Some(control), Some(voter), Some(frame), Some(output)) = (
        unsafe { control.as_mut() },
        unsafe { voter.as_ref() },
        unsafe { frame.as_ref() },
        unsafe { output.as_mut() },
    ) else {
        return INVALID;
    };
    *output = ptr::null_mut();
    let Some(roster) = control.open_voter_roster(voter, frame) else {
        return NO_RESULT;
    };
    *output = Box::into_raw(Box::new(roster));
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_voter_register(
    voter: *mut Voter,
    roster: *const AuthorityRoster,
) -> u32 {
    let (Some(voter), Some(roster)) = (unsafe { voter.as_mut() }, unsafe { roster.as_ref() })
    else {
        return INVALID;
    };
    if voter.register(roster) {
        OK
    } else {
        NO_RESULT
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_lease_begin(
    voter: *const Voter,
    roster: *const AuthorityRoster,
    term: u64,
    sequence: u64,
    now_ms: u64,
    entropy: Option<RandomFill>,
    context: *mut std::ffi::c_void,
    output: *mut *mut LeaseAttempt,
    packet: *mut [u8; LEASE_REQUEST_BYTES],
) -> u32 {
    let (Some(voter), Some(roster), Some(entropy), Some(output), Some(packet)) = (
        unsafe { voter.as_ref() },
        unsafe { roster.as_ref() },
        entropy,
        unsafe { output.as_mut() },
        unsafe { packet.as_mut() },
    ) else {
        return INVALID;
    };
    *output = ptr::null_mut();
    let Some(attempt) = LeaseAttempt::begin(
        roster,
        voter,
        term,
        sequence,
        now_ms,
        &mut random(entropy, context),
    ) else {
        return NO_RESULT;
    };
    *packet = attempt.request().encode();
    *output = Box::into_raw(Box::new(attempt));
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_lease_vote(
    voter: *mut Voter,
    roster: *const AuthorityRoster,
    now_ms: u64,
    request: *const [u8; LEASE_REQUEST_BYTES],
    output: *mut [u8; BALLOT_BYTES],
) -> u32 {
    let (Some(voter), Some(roster), Some(request), Some(output)) = (
        unsafe { voter.as_mut() },
        unsafe { roster.as_ref() },
        unsafe { request.as_ref() },
        unsafe { output.as_mut() },
    ) else {
        return INVALID;
    };
    let Some(request) = LeaseRequest::decode(request) else {
        return INVALID;
    };
    let Some(ballot) = voter.vote(roster, request, now_ms) else {
        return NO_RESULT;
    };
    *output = ballot.encode();
    OK
}

unsafe fn decode_ballots(input: *const [u8; BALLOT_BYTES], count: usize) -> Option<Vec<Ballot>> {
    if input.is_null() || !(1..=8).contains(&count) {
        return None;
    }
    unsafe { slice::from_raw_parts(input, count) }
        .iter()
        .map(|bytes| Ballot::decode(bytes))
        .collect()
}

#[repr(C)]
pub struct AuthorityInfo {
    member: [u8; 16],
    term: u64,
    sequence: u64,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_accept_certificate(
    voter: *mut Voter,
    roster: *const AuthorityRoster,
    now_ms: u64,
    request: *const [u8; LEASE_REQUEST_BYTES],
    ballots: *const [u8; BALLOT_BYTES],
    count: usize,
    output: *mut AuthorityInfo,
) -> u32 {
    let (Some(voter), Some(roster), Some(request), Some(ballots), Some(output)) = (
        unsafe { voter.as_mut() },
        unsafe { roster.as_ref() },
        unsafe { request.as_ref() },
        unsafe { decode_ballots(ballots, count) },
        unsafe { output.as_mut() },
    ) else {
        return INVALID;
    };
    let Some(request) = LeaseRequest::decode(request) else {
        return INVALID;
    };
    let Some((member, term, sequence)) =
        voter.accept_certificate(roster, request, &ballots, now_ms)
    else {
        return NO_RESULT;
    };
    *output = AuthorityInfo {
        member,
        term,
        sequence,
    };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_lease_finish(
    attempt: *mut *mut LeaseAttempt,
    roster: *const AuthorityRoster,
    now_ms: u64,
    ballots: *const [u8; BALLOT_BYTES],
    count: usize,
    output: *mut *mut Lease,
) -> u32 {
    let (Some(attempt), Some(roster), Some(output)) = (
        unsafe { attempt.as_mut() },
        unsafe { roster.as_ref() },
        unsafe { output.as_mut() },
    ) else {
        return INVALID;
    };
    *output = ptr::null_mut();
    let Some(ballots) = (unsafe { decode_ballots(ballots, count) }) else {
        return INVALID;
    };
    if attempt.is_null() {
        return INVALID;
    }
    let attempt = unsafe { Box::from_raw(std::mem::replace(attempt, ptr::null_mut())) };
    let Some(lease) = attempt.finish(roster, &ballots, now_ms) else {
        return NO_RESULT;
    };
    *output = Box::into_raw(Box::new(lease));
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_lease_attempt_stop(attempt: *mut LeaseAttempt) {
    if !attempt.is_null() {
        drop(unsafe { Box::from_raw(attempt) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_lease_stop(lease: *mut Lease) {
    if !lease.is_null() {
        drop(unsafe { Box::from_raw(lease) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_transition_vote(
    voter: *mut Voter,
    old_roster: *const AuthorityRoster,
    new_roster: *const AuthorityRoster,
    now_ms: u64,
    output: *mut [u8; BALLOT_BYTES],
) -> u32 {
    let (Some(voter), Some(old), Some(next), Some(output)) = (
        unsafe { voter.as_mut() },
        unsafe { old_roster.as_ref() },
        unsafe { new_roster.as_ref() },
        unsafe { output.as_mut() },
    ) else {
        return INVALID;
    };
    let Some(draft) = RosterTransition::new(old, next) else {
        return INVALID;
    };
    let Some(ballot) = voter.vote_transition(&draft, now_ms) else {
        return NO_RESULT;
    };
    *output = ballot.encode();
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_transition_commit(
    voter: *mut Voter,
    old_roster: *const AuthorityRoster,
    new_roster: *const AuthorityRoster,
    old_ballots: *const [u8; BALLOT_BYTES],
    old_count: usize,
    new_ballots: *const [u8; BALLOT_BYTES],
    new_count: usize,
) -> u32 {
    let (Some(voter), Some(old), Some(next), Some(old_ballots), Some(new_ballots)) = (
        unsafe { voter.as_mut() },
        unsafe { old_roster.as_ref() },
        unsafe { new_roster.as_ref() },
        unsafe { decode_ballots(old_ballots, old_count) },
        unsafe { decode_ballots(new_ballots, new_count) },
    ) else {
        return INVALID;
    };
    let Some(draft) = RosterTransition::new(old, next) else {
        return INVALID;
    };
    let Some(proof) = draft.commit(&old_ballots, &new_ballots) else {
        return NO_RESULT;
    };
    if voter.install_transition(proof) {
        OK
    } else {
        NO_RESULT
    }
}

/// The caller installs every returned route before driving the new coordinator.
#[repr(C)]
#[derive(Default)]
pub struct RestoredRouteInfo {
    seat: u64,
    member: [u8; 16],
    virtual_ip: [u8; 4],
    peer: Endpoint,
    control: *mut MemberControl,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_follow(
    snapshot: *const MigrationState,
    voter: *mut Voter,
    roster: *const AuthorityRoster,
    pair: *mut PairSession,
    now_ms: u64,
    request: *const [u8; LEASE_REQUEST_BYTES],
    ballots: *const [u8; BALLOT_BYTES],
    count: usize,
    output: *mut *mut MemberControl,
) -> u32 {
    let (Some(snapshot), Some(voter), Some(roster), Some(pair), Some(request), Some(ballots), Some(output)) = (
        unsafe { snapshot.as_ref() }, unsafe { voter.as_mut() }, unsafe { roster.as_ref() },
        unsafe { pair.as_mut() }, unsafe { request.as_ref() },
        unsafe { decode_ballots(ballots, count) }, unsafe { output.as_mut() },
    ) else { return INVALID; };
    *output = ptr::null_mut();
    let Some(request) = LeaseRequest::decode(request) else { return INVALID; };
    let Some(control) = snapshot.follow(voter, roster, (request, &ballots), pair, now_ms)
    else { return NO_RESULT; };
    *output = Box::into_raw(control);
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_seal_snapshot(
    host: *mut c_void,
    control: *mut MemberControl,
    utc_ms: u64,
    now_ms: u64,
    output: *mut [u8; SNAPSHOT_FRAME_LEN],
) -> u32 {
    let (Some(control), Some(output)) = (unsafe { control.as_mut() }, unsafe { output.as_mut() })
    else {
        return INVALID;
    };
    call(host, |handle| {
        if handle
            .room
            .as_mut()
            .and_then(|room| room.seal_live_migration(control, utc_ms, now_ms, output))
            .is_some()
        {
            OK
        } else {
            NO_RESULT
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_open_snapshot(
    control: *mut MemberControl,
    frame: *const [u8; SNAPSHOT_FRAME_LEN],
    output: *mut *mut MigrationState,
) -> u32 {
    let (Some(control), Some(frame), Some(output)) = (
        unsafe { control.as_mut() },
        unsafe { frame.as_ref() },
        unsafe { output.as_mut() },
    ) else {
        return INVALID;
    };
    *output = ptr::null_mut();
    let Some(snapshot) = control.open_migration(frame) else {
        return NO_RESULT;
    };
    *output = Box::into_raw(Box::new(snapshot));
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_snapshot_stop(snapshot: *mut MigrationState) {
    if !snapshot.is_null() {
        drop(unsafe { Box::from_raw(snapshot) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_room_lease(
    host: *mut c_void,
    lease: *mut *mut Lease,
    now_ms: u64,
) -> u32 {
    let Some(lease) = (unsafe { lease.as_mut() }) else {
        return INVALID;
    };
    if lease.is_null() {
        return INVALID;
    }
    call(host, |handle| {
        let Some(room) = &mut handle.room else {
            return NO_RESULT;
        };
        let lease = unsafe { Box::from_raw(std::mem::replace(lease, ptr::null_mut())) };
        if room.install_authority(*lease, now_ms) {
            OK
        } else {
            NO_RESULT
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_suspend(host: *mut c_void, now_ms: u64) -> u32 {
    call(host, |handle| {
        let Some(room) = &mut handle.room else {
            return NO_RESULT;
        };
        room.suspend_authority(now_ms);
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3_open_successor(
    config: *const MultiHostConfig,
    seeds: *const Endpoint,
    seed_count: usize,
    snapshot: *const MigrationState,
    voter: *const Voter,
    roster: *const AuthorityRoster,
    lease: *mut *mut Lease,
    term: u64,
    utc_ms: u64,
    now_ms: u64,
    pairs: *const *mut PairSession,
    count: usize,
    routes: *mut [RestoredRouteInfo; 7],
    output: *mut *mut c_void,
) -> u32 {
    unsafe { open_successor(config, seeds, seed_count, snapshot, voter, roster, lease, term, utc_ms, now_ms, pairs, count, routes, output, None) }
}

#[repr(C)]
pub struct PlannedInput {
    predecessor: *const AuthorityRoster,
    survivors: *const AuthorityRoster,
    candidate: [u8; 16],
    manifest: [u8; 32],
}

impl PlannedInput {
    unsafe fn plan(&self) -> Option<PlannedHandover<'_>> {
        Some(PlannedHandover {
            predecessor: unsafe { self.predecessor.as_ref() }?,
            survivors: unsafe { self.survivors.as_ref() }?,
            candidate: self.candidate,
            manifest: self.manifest,
        })
    }
}

struct PlannedProofs<'a> {
    plan: PlannedHandover<'a>,
    prepared: Preparation,
    retired: Retirement,
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_open_successor(
    config: *const MultiHostConfig,
    seeds: *const Endpoint,
    seed_count: usize,
    snapshot: *const MigrationState,
    voter: *const Voter,
    plan: *const PlannedInput,
    prepared: *const [u8; PREPARATION_BYTES],
    retired: *const [u8; RETIREMENT_BYTES],
    lease: *mut *mut Lease,
    term: u64,
    utc_ms: u64,
    now_ms: u64,
    pairs: *const *mut PairSession,
    count: usize,
    routes: *mut [RestoredRouteInfo; 7],
    output: *mut *mut c_void,
) -> u32 {
    let (Some(plan), Some(prepared), Some(retired)) = (
        unsafe { plan.as_ref() }.and_then(|input| unsafe { input.plan() }),
        unsafe { prepared.as_ref() },
        unsafe { retired.as_ref() },
    ) else { return INVALID; };
    let roster = plan.survivors as *const AuthorityRoster;
    let planned = PlannedProofs {
        plan, prepared: Preparation::from_bytes(*prepared), retired: Retirement::from_bytes(*retired),
    };
    unsafe { open_successor(config, seeds, seed_count, snapshot, voter, roster, lease, term, utc_ms, now_ms, pairs, count, routes, output, Some(planned)) }
}

#[allow(clippy::too_many_arguments)]
unsafe fn open_successor(
    config: *const MultiHostConfig,
    seeds: *const Endpoint,
    seed_count: usize,
    snapshot: *const MigrationState,
    voter: *const Voter,
    roster: *const AuthorityRoster,
    lease: *mut *mut Lease,
    term: u64,
    utc_ms: u64,
    now_ms: u64,
    pairs: *const *mut PairSession,
    count: usize,
    routes: *mut [RestoredRouteInfo; 7],
    output: *mut *mut c_void,
    planned: Option<PlannedProofs<'_>>,
) -> u32 {
    let (
        Some(config),
        Some(snapshot),
        Some(voter),
        Some(roster),
        Some(lease),
        Some(routes),
        Some(output),
    ) = (
        unsafe { config.as_ref() },
        unsafe { snapshot.as_ref() },
        unsafe { voter.as_ref() },
        unsafe { roster.as_ref() },
        unsafe { lease.as_mut() },
        unsafe { routes.as_mut() },
        unsafe { output.as_mut() },
    )
    else {
        return INVALID;
    };
    *output = ptr::null_mut();
    if config.capacity != u32::from(snapshot.capacity())
        || seed_count > MAX_CONTACTS
        || seed_count != 0 && seeds.is_null()
        || count > 7
        || count != 0 && pairs.is_null()
        || lease.is_null()
    {
        return INVALID;
    }
    catch_unwind(AssertUnwindSafe(|| {
        let seeds = if seed_count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(seeds, seed_count) }
        };
        let pairs = if count == 0 {
            &[]
        } else {
            unsafe { slice::from_raw_parts(pairs, count) }
        };
        let mut verified = Vec::with_capacity(count);
        for &pair in pairs {
            let Some(proof) = (unsafe { pair.as_mut() }).and_then(PairSession::successor_route)
            else {
                return NO_RESULT;
            };
            verified.push(proof);
        }
        let MultiHostTransport {
            dht,
            ingress,
            lan,
            entropy,
        } = match multi_host_transport(config, seeds) {
            Ok(transport) => transport,
            Err(status) => return status,
        };
        let lease = unsafe { Box::from_raw(std::mem::replace(lease, ptr::null_mut())) };
        if !lease.owned_by(voter) {
            return NO_RESULT;
        }
        let next = match planned {
            Some(planned) if snapshot.scope().1.checked_add(1) == Some(term) => snapshot.authorize_planned(
                *lease, voter, &planned.plan, (&planned.prepared, &planned.retired),
                (now_ms, utc_ms), &verified,
            ),
            Some(_) => None,
            None => snapshot.authorize(
                *lease, roster, voter.identity().member, term, (now_ms, utc_ms), &verified,
            ),
        };
        let Some(next) = next else { return NO_RESULT; };
        let mut fill = random(entropy, config.common.entropy_context);
        let Ok(restored) =
            SecureRendezvous::new_successor(dht, next, lan, (now_ms, utc_ms), &mut fill)
        else {
            return IO_ERROR;
        };
        for (out, seat) in routes.iter_mut().zip(restored.seats) {
            *out = seat
                .map(|seat| RestoredRouteInfo {
                    seat: seat.seat.get(),
                    member: seat.route.member.member,
                    virtual_ip: seat.route.member.virtual_ip.octets(),
                    peer: seat.route.endpoint.into(),
                    control: Box::into_raw(seat.route.control),
                })
                .unwrap_or_default();
        }
        *output = multi_host_handle(restored.driver, ingress, entropy, config);
        OK
    }))
    .unwrap_or(PANIC)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_freeze(
    host: *mut c_void, manifest: *const [u8; 32], now_ms: u64,
) -> u32 {
    let Some(&manifest) = (unsafe { manifest.as_ref() }) else { return INVALID; };
    call(host, |handle| {
        if handle.room.as_mut().is_some_and(|room| room.freeze_planned(manifest, now_ms)) {
            OK
        } else {
            NO_RESULT
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_cancel(
    host: *mut c_void, manifest: *const [u8; 32],
) -> u32 {
    let Some(&manifest) = (unsafe { manifest.as_ref() }) else { return INVALID; };
    call(host, |handle| {
        if handle.room.as_mut().is_some_and(|room| room.cancel_planned(manifest)) {
            OK
        } else {
            NO_RESULT
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_prepare(
    host: *mut c_void, plan: *const PlannedInput, voter: *const Voter,
    now_ms: u64, output: *mut [u8; PREPARATION_BYTES],
) -> u32 {
    let (Some(plan), Some(voter), Some(output)) = (
        unsafe { plan.as_ref() }.and_then(|input| unsafe { input.plan() }),
        unsafe { voter.as_ref() }, unsafe { output.as_mut() },
    ) else { return INVALID; };
    *output = [0; PREPARATION_BYTES];
    call(host, |handle| {
        let Some(receipt) = handle.room.as_mut().and_then(|room| room.prepare_planned(&plan, voter, now_ms))
        else { return NO_RESULT; };
        *output = *receipt.as_bytes();
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_retire(
    host: *mut c_void, plan: *const PlannedInput, voter: *const Voter,
    now_ms: u64, output: *mut [u8; RETIREMENT_BYTES],
) -> u32 {
    let (Some(plan), Some(voter), Some(output)) = (
        unsafe { plan.as_ref() }.and_then(|input| unsafe { input.plan() }),
        unsafe { voter.as_ref() }, unsafe { output.as_mut() },
    ) else { return INVALID; };
    *output = [0; RETIREMENT_BYTES];
    call(host, |handle| {
        let Some(receipt) = handle.room.as_mut().and_then(|room| room.retire_planned(&plan, voter, now_ms))
        else { return NO_RESULT; };
        *output = *receipt.as_bytes();
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_activate(
    host: *mut c_void, manifest: *const [u8; 32], installed: *const u64, count: usize, now_ms: u64,
) -> u32 {
    let Some(&manifest) = (unsafe { manifest.as_ref() }) else { return INVALID; };
    if count > 7 || (count != 0 && installed.is_null()) {
        return INVALID;
    }
    let installed = if count == 0 { &[] } else { unsafe { slice::from_raw_parts(installed, count) } };
    let Some(installed) = installed.iter().copied().map(crate::secure::SeatId::from_raw)
        .collect::<Option<Vec<_>>>()
    else { return INVALID; };
    call(host, |handle| {
        if handle.room.as_mut().is_some_and(|room| room.activate_planned(manifest, &installed, now_ms)) {
            OK
        } else {
            NO_RESULT
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_waiting(
    host: *mut c_void, waiting: u32, now_ms: u64,
) -> u32 {
    if waiting > 1 { return INVALID; }
    call(host, |handle| {
        if handle.room.as_mut().is_some_and(|room| room.set_waiting_eligible(waiting != 0, now_ms)) {
            OK
        } else {
            NO_RESULT
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_reopen_due(host: *mut c_void, now_ms: u64) -> u32 {
    call(host, |handle| {
        if handle.room.as_mut().is_some_and(|room| room.automatic_reopen_due(now_ms)) {
            OK
        } else {
            NO_RESULT
        }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_verify_receipts(
    snapshot: *const MigrationState, plan: *const PlannedInput,
    prepared: *const [u8; PREPARATION_BYTES], retired: *const [u8; RETIREMENT_BYTES],
) -> u32 {
    let (Some(snapshot), Some(plan), Some(prepared)) = (
        unsafe { snapshot.as_ref() },
        unsafe { plan.as_ref() }.and_then(|input| unsafe { input.plan() }),
        unsafe { prepared.as_ref() },
    ) else { return INVALID; };
    catch_unwind(AssertUnwindSafe(|| {
        if snapshot.verifies_preparation(&plan, &Preparation::from_bytes(*prepared))
            && unsafe { retired.as_ref() }.is_none_or(|bytes| {
                snapshot.verifies_planned(&plan, &Retirement::from_bytes(*bytes))
            })
        {
            OK
        } else {
            NO_RESULT
        }
    })).unwrap_or(PANIC)
}
