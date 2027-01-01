//! Voter enrollment, lease collection and roster transition for the C bridge.

use std::{
    ffi::c_void,
    panic::{AssertUnwindSafe, catch_unwind},
    ptr, slice,
};

use super::multi_pair::RosterInfo;
use super::{
    Endpoint, INVALID, IO_ERROR, MAX_CONTACTS, MultiHostConfig, MultiHostTransport, NO_RESULT, OK,
    PANIC, RandomFill, call, multi_host_handle, multi_host_transport, random,
};
use crate::secure::{
    SecureRendezvous,
    former_chair::FormerChairProbe,
    roster_limits::{MAX_ROOM_MEMBERS, MAX_ROOM_PEERS},
    pairs::PROBE_LEN,
    authority::{
        AuthorityRoster, BALLOT_BYTES, Ballot, LEASE_REQUEST_BYTES, Lease, LeaseAttempt,
        LeaseRequest, RosterTransition, Voter, VoterIdentity,
    },
    member_control::{
        CONTROL_OVERHEAD, MemberControl, MemberSide, PLANNED_VOTER_ROSTER_FRAME_LEN,
        VOTER_KEY_FRAME_LEN, VOTER_ROSTER_FRAME_LEN,
    },
    migration::{MigrationState, SNAPSHOT_BYTES},
    authority_control::HEADER_BYTES as AUTHORITY_HEADER_BYTES,
    pair_handover::RetainedPairs,
    pair_session::PairSession,
    shadow_control::{InstalledSurvivors, SHADOW_FRAME_BYTES, SHADOW_PAYLOAD_BYTES, ShadowControl, ShadowPhase},
    planned_handover::{Disposition, Manifest, PlannedHandover, Preparation, Retirement, MANIFEST_BYTES, PREPARATION_BYTES, PREPARE_MESSAGE_BYTES, RETIREMENT_BYTES},
    reachability::{Collection, HandoverAsk, Reports, CONTEXT_BYTES, REPORT_BYTES},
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
    if ordered.is_null() || !(1..=MAX_ROOM_MEMBERS).contains(&count) {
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
pub unsafe extern "C" fn eden_room_m3b_seal_planned_voter_roster(
    host: *mut c_void,
    control: *mut MemberControl,
    roster: *const AuthorityRoster,
    coordinator: *const Voter,
    now_ms: u64,
    output: *mut [u8; PLANNED_VOTER_ROSTER_FRAME_LEN],
) -> u32 {
    let (Some(control), Some(roster), Some(coordinator), Some(output)) = (
        unsafe { control.as_mut() },
        unsafe { roster.as_ref() },
        unsafe { coordinator.as_ref() },
        unsafe { output.as_mut() },
    ) else {
        return INVALID;
    };
    call(host, |handle| {
        if handle.room.as_mut().and_then(|room| {
            room.seal_planned_voter_roster(control, roster, coordinator, now_ms, output)
        }).is_some() {
            OK
        } else {
            NO_RESULT
        }
    })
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
pub unsafe extern "C" fn eden_room_m3b_open_planned_voter_roster(
    control: *mut MemberControl,
    voter: *const Voter,
    frame: *const [u8; PLANNED_VOTER_ROSTER_FRAME_LEN],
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
pub unsafe extern "C" fn eden_room_m3b_voter_register_planned(
    voter: *mut Voter,
    roster: *const AuthorityRoster,
) -> u32 {
    let (Some(voter), Some(roster)) = (unsafe { voter.as_mut() }, unsafe { roster.as_ref() })
    else {
        return INVALID;
    };
    if voter.register_planned(roster) {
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

pub(super) unsafe fn decode_ballots(input: *const [u8; BALLOT_BYTES], count: usize) -> Option<Vec<Ballot>> {
    if input.is_null() || !(1..=MAX_ROOM_MEMBERS).contains(&count) {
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
    routes: *mut [RestoredRouteInfo; MAX_ROOM_PEERS],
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
    pub(super) unsafe fn plan(&self) -> Option<PlannedHandover<'_>> {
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
    staged: Option<&'a [&'a ShadowControl]>,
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
    routes: *mut [RestoredRouteInfo; MAX_ROOM_PEERS],
    output: *mut *mut c_void,
) -> u32 {
    let (Some(plan), Some(prepared), Some(retired)) = (
        unsafe { plan.as_ref() }.and_then(|input| unsafe { input.plan() }),
        unsafe { prepared.as_ref() },
        unsafe { retired.as_ref() },
    ) else { return INVALID; };
    let roster = plan.survivors as *const AuthorityRoster;
    let planned = PlannedProofs {
        plan, prepared: Preparation::from_bytes(*prepared), retired: Retirement::from_bytes(*retired), staged: None,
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
    routes: *mut [RestoredRouteInfo; MAX_ROOM_PEERS],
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
        || count > MAX_ROOM_PEERS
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
            Some(planned) if snapshot.scope().1.checked_add(1) == Some(term) => {
                let receipts = (&planned.prepared, &planned.retired);
                if let Some(staged) = planned.staged {
                    snapshot.authorize_staged(*lease, voter, &planned.plan, receipts, (now_ms, utc_ms), staged)
                } else {
                    snapshot.authorize_planned(*lease, voter, &planned.plan, receipts, (now_ms, utc_ms), &verified)
                }
            }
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
    if count > MAX_ROOM_PEERS || (count != 0 && installed.is_null()) {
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
pub unsafe extern "C" fn eden_room_m3c_hosts_eight_enable(guest: *mut c_void, enabled: u32) -> u32 {
    if enabled > 1 { return INVALID; }
    call(guest, |handle| {
        if handle.room.as_mut().is_some_and(|room| room.enable_hosts_eight(enabled == 1)) { OK } else { NO_RESULT }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_moves_again_enable(guest: *mut c_void, enabled: u32) -> u32 {
    if enabled > 1 { return INVALID; }
    call(guest, |handle| {
        if handle.room.as_mut().is_some_and(|room| room.enable_moves_again(enabled == 1)) { OK } else { NO_RESULT }
    })
}

/// One bit per place of `roster`: who said the claim that `mask` reads.
unsafe fn claim_mask(
    host: *mut c_void, roster: *const RosterInfo, out: *mut u8,
    mask: impl FnOnce(&SecureRendezvous, &crate::secure::member_control::Roster) -> u8,
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write(0) };
    let Some(roster) = (unsafe { roster.as_ref() }).and_then(RosterInfo::roster) else { return INVALID; };
    call(host, |handle| {
        let Some(room) = handle.room.as_ref() else { return NO_RESULT; };
        unsafe { out.write(mask(room, &roster)) };
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_hosts_eight_mask(
    host: *mut c_void, roster: *const RosterInfo, out: *mut u8,
) -> u32 {
    unsafe { claim_mask(host, roster, out, SecureRendezvous::hosts_eight_mask) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3c_moves_again_mask(
    host: *mut c_void, roster: *const RosterInfo, out: *mut u8,
) -> u32 {
    unsafe { claim_mask(host, roster, out, SecureRendezvous::moves_again_mask) }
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

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_pairs_prepare(
    snapshot: *const MigrationState,
    plan: *const PlannedInput,
    prepared: *const [u8; PREPARATION_BYTES],
    out: *mut *mut RetainedPairs,
) -> u32 {
    let (Some(snapshot), Some(plan), Some(prepared), Some(out)) = (
        unsafe { snapshot.as_ref() },
        unsafe { plan.as_ref().and_then(|input| input.plan()) },
        unsafe { prepared.as_ref() },
        unsafe { out.as_mut() },
    ) else {
        return INVALID;
    };
    *out = ptr::null_mut();
    let Some(owner) = RetainedPairs::prepare(snapshot, &plan, &Preparation::from_bytes(*prepared)) else {
        return NO_RESULT;
    };
    *out = Box::into_raw(Box::new(owner));
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_pairs_retire(
    owner: *mut RetainedPairs,
    snapshot: *const MigrationState,
    plan: *const PlannedInput,
    retired: *const [u8; RETIREMENT_BYTES],
) -> u32 {
    let (Some(owner), Some(snapshot), Some(plan), Some(retired)) = (
        unsafe { owner.as_mut() },
        unsafe { snapshot.as_ref() },
        unsafe { plan.as_ref().and_then(|input| input.plan()) },
        unsafe { retired.as_ref() },
    ) else {
        return INVALID;
    };
    if owner.accept_retirement(snapshot, &plan, &Retirement::from_bytes(*retired)) { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_pairs_remove(
    owner: *mut RetainedPairs,
    member: *const [u8; 16],
) -> u32 {
    let (Some(owner), Some(member)) = (unsafe { (owner.as_mut(), member.as_ref()) }) else {
        return INVALID;
    };
    owner.remove(*member);
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_pairs_stop(owner: *mut RetainedPairs) {
    if !owner.is_null() {
        drop(unsafe { Box::from_raw(owner) });
    }
}

// The outgoing coordinator seals snapshots, but only members can open one.
// Start its collector against the actual frozen driver, never a loopback copy.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_planned_survivors(
    host: *mut c_void, plan: *const PlannedInput, voter: *const Voter, now: u64,
    out: *mut *mut InstalledSurvivors,
) -> u32 {
    let Some(out) = (unsafe { out.as_mut() }) else { return INVALID; };
    *out = ptr::null_mut();
    let (Some(plan), Some(voter)) = (
        unsafe { plan.as_ref().and_then(|input| input.plan()) },
        unsafe { voter.as_ref() },
    ) else { return INVALID; };
    call(host, |handle| {
        let Some(installed) = handle.room.as_mut()
            .and_then(|room| room.planned_survivors(&plan, voter, now))
        else { return NO_RESULT; };
        *out = Box::into_raw(Box::new(installed));
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_finish_retired_control(host: *mut c_void) -> u32 {
    call(host, |handle| {
        let Some(room) = handle.room.as_mut() else { return NO_RESULT; };
        if room.retired_control_until().is_none() {
            return NO_RESULT;
        }
        room.finish_retired_control();
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_installed_start(
    snapshot: *const MigrationState,
    plan: *const PlannedInput,
    prepared: *const [u8; PREPARATION_BYTES],
    out: *mut *mut InstalledSurvivors,
) -> u32 {
    let (Some(snapshot), Some(plan), Some(prepared), Some(out)) = (
        unsafe { snapshot.as_ref() },
        unsafe { plan.as_ref().and_then(|input| input.plan()) },
        unsafe { prepared.as_ref() },
        unsafe { out.as_mut() },
    ) else {
        return INVALID;
    };
    *out = ptr::null_mut();
    let Some(installed) = InstalledSurvivors::new(snapshot, &plan, &Preparation::from_bytes(*prepared)) else {
        return NO_RESULT;
    };
    *out = Box::into_raw(Box::new(installed));
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_installed_accept(
    installed: *mut InstalledSurvivors,
    old_control: *mut MemberControl,
    input: *const u8,
    len: usize,
) -> u32 {
    const INSTALLED_BYTES: usize = CONTROL_OVERHEAD + AUTHORITY_HEADER_BYTES + SHADOW_PAYLOAD_BYTES;
    if input.is_null() || len != INSTALLED_BYTES {
        return INVALID;
    }
    let (Some(installed), Some(control)) = (unsafe { (installed.as_mut(), old_control.as_mut()) }) else {
        return INVALID;
    };
    let mut workspace = [0; AUTHORITY_HEADER_BYTES + SHADOW_PAYLOAD_BYTES];
    let input = unsafe { slice::from_raw_parts(input, len) };
    if control.accept_installed_survivor(input, installed, &mut workspace) { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_installed_stop(installed: *mut InstalledSurvivors) {
    if !installed.is_null() {
        drop(unsafe { Box::from_raw(installed) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_retire_ready(
    host: *mut c_void,
    plan: *const PlannedInput,
    voter: *const Voter,
    installed: *const InstalledSurvivors,
    now: u64,
    out: *mut [u8; RETIREMENT_BYTES],
) -> u32 {
    let (Some(plan), Some(voter), Some(installed), Some(out)) = (
        unsafe { plan.as_ref().and_then(|input| input.plan()) },
        unsafe { voter.as_ref() },
        unsafe { installed.as_ref() },
        unsafe { out.as_mut() },
    ) else {
        return INVALID;
    };
    call(host, |handle| {
        let Some(receipt) = handle.room.as_mut().and_then(|room| {
            room.retire_planned_ready(&plan, voter, now, installed)
        }) else {
            return NO_RESULT;
        };
        *out = *receipt.as_bytes();
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_shadow_prepare(
    snapshot: *const MigrationState,
    plan: *const PlannedInput,
    prepared: *const [u8; PREPARATION_BYTES],
    member: *const [u8; 16],
    side: u32,
    pair: *mut PairSession,
    out: *mut *mut ShadowControl,
) -> u32 {
    let (Some(snapshot), Some(plan), Some(prepared), Some(member), Some(pair), Some(out)) = (
        unsafe { snapshot.as_ref() },
        unsafe { plan.as_ref().and_then(|input| input.plan()) },
        unsafe { prepared.as_ref() },
        unsafe { member.as_ref() },
        unsafe { pair.as_mut() },
        unsafe { out.as_mut() },
    ) else {
        return INVALID;
    };
    *out = ptr::null_mut();
    let side = match side {
        1 => MemberSide::Coordinator,
        2 => MemberSide::Member,
        _ => return INVALID,
    };
    let control = pair.successor_route().and_then(|route| {
        snapshot.prepare_shadow(&plan, &Preparation::from_bytes(*prepared), *member, side, route)
    });
    let Some(control) = control else { return NO_RESULT; };
    *out = Box::into_raw(Box::new(control));
    OK
}

fn shadow_phase(phase: u32) -> Option<ShadowPhase> {
    match phase {
        1 => Some(ShadowPhase::Ready),
        2 => Some(ShadowPhase::Installed),
        _ => None,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_shadow_seal(
    shadow: *mut ShadowControl,
    phase: u32,
    boundary: *const [u8; 32],
    out: *mut [u8; SHADOW_FRAME_BYTES],
) -> u32 {
    let (Some(shadow), Some(phase), Some(boundary), Some(out)) = (
        unsafe { shadow.as_mut() },
        shadow_phase(phase),
        unsafe { boundary.as_ref() },
        unsafe { out.as_mut() },
    ) else {
        return INVALID;
    };
    if shadow.seal(phase, *boundary, out).is_some() { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_shadow_queued(shadow: *mut ShadowControl, phase: u32) -> u32 {
    let (Some(shadow), Some(phase)) = (unsafe { shadow.as_mut() }, shadow_phase(phase)) else {
        return INVALID;
    };
    if shadow.queued(phase) { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_shadow_open(
    shadow: *mut ShadowControl,
    phase: u32,
    boundary: *const [u8; 32],
    input: *const [u8; SHADOW_FRAME_BYTES],
) -> u32 {
    let (Some(shadow), Some(phase), Some(boundary), Some(input)) = (
        unsafe { shadow.as_mut() },
        shadow_phase(phase),
        unsafe { boundary.as_ref() },
        unsafe { input.as_ref() },
    ) else {
        return INVALID;
    };
    if shadow.open(phase, *boundary, input) { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_shadow_confirmed(shadow: *const ShadowControl, phase: u32) -> u32 {
    let (Some(shadow), Some(phase)) = (unsafe { shadow.as_ref() }, shadow_phase(phase)) else {
        return INVALID;
    };
    if shadow.confirmed(phase) { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_shadow_stop(shadow: *mut ShadowControl) {
    if !shadow.is_null() {
        drop(unsafe { Box::from_raw(shadow) });
    }
}

const HANDOVER_ASK_BYTES: usize = CONTROL_OVERHEAD + AUTHORITY_HEADER_BYTES + CONTEXT_BYTES;

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_handover_ask_seal(
    host: *mut c_void, control: *mut MemberControl, collection: *const [u8; CONTEXT_BYTES],
    now: u64, out: *mut [u8; HANDOVER_ASK_BYTES],
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write([0; HANDOVER_ASK_BYTES]) };
    let (Some(control), Some(collection)) = (
        unsafe { control.as_mut() },
        unsafe { collection.as_ref().and_then(|wire| Collection::decode(wire)) },
    ) else { return INVALID };
    call(host, |handle| {
        if handle.room.as_mut().and_then(|room| room.seal_handover_reachability(
            control, collection, now, unsafe { &mut *out },
        )).is_some() { OK } else { NO_RESULT }
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_handover_ask_open(
    control: *mut MemberControl, wire: *const u8, len: usize, now: u64,
    collection: *mut [u8; CONTEXT_BYTES], out: *mut *mut HandoverAsk,
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write(ptr::null_mut()) };
    if collection.is_null() { return INVALID; }
    unsafe { collection.write([0; CONTEXT_BYTES]) };
    let Some(control) = (unsafe { control.as_mut() }) else { return INVALID };
    if wire.is_null() || len != HANDOVER_ASK_BYTES { return INVALID; }
    let wire = unsafe { slice::from_raw_parts(wire, len) };
    let Some(ask) = control.open_handover_reachability(wire, now) else { return NO_RESULT };
    unsafe {
        collection.write(ask.collection().encode());
        out.write(Box::into_raw(Box::new(ask)));
    }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_handover_ask_stop(ask: *mut HandoverAsk) {
    if !ask.is_null() {
        drop(unsafe { Box::from_raw(ask) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_collect_report(
    collection: *const [u8; CONTEXT_BYTES],
    roster: *const RosterInfo,
    member: *const [u8; 16],
    pairs: *const *const PairSession,
    count: usize,
    now: u64,
    out: *mut [u8; REPORT_BYTES],
) -> u32 {
    if count > MAX_ROOM_PEERS || count != 0 && pairs.is_null() {
        return INVALID;
    }
    let (Some(collection), Some(roster), Some(member), Some(out)) = (
        unsafe { collection.as_ref().and_then(|input| Collection::decode(input)) },
        unsafe { roster.as_ref().and_then(RosterInfo::roster) },
        unsafe { member.as_ref() },
        unsafe { out.as_mut() },
    ) else {
        return INVALID;
    };
    let pairs = if count == 0 { &[] } else { unsafe { slice::from_raw_parts(pairs, count) } };
    let pairs = pairs.iter().filter_map(|&pair| unsafe { pair.as_ref() });
    if collection.report_from_pairs(&roster, *member, now, pairs).and_then(|report| report.encode(out)).is_some() {
        OK
    } else {
        NO_RESULT
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_collection_start(
    collection: *const [u8; CONTEXT_BYTES],
    roster: *const RosterInfo,
    out: *mut *mut Reports,
) -> u32 {
    let (Some(collection), Some(roster), Some(out)) = (
        unsafe { collection.as_ref().and_then(|input| Collection::decode(input)) },
        unsafe { roster.as_ref().and_then(RosterInfo::roster) },
        unsafe { out.as_mut() },
    ) else {
        return INVALID;
    };
    *out = ptr::null_mut();
    let Some(reports) = Reports::new(collection, roster) else { return NO_RESULT; };
    *out = Box::into_raw(Box::new(reports));
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_collection_accept(
    reports: *mut Reports,
    control: *mut MemberControl,
    input: *const u8,
    len: usize,
) -> u32 {
    const FRAME_BYTES: usize = CONTROL_OVERHEAD + REPORT_BYTES + AUTHORITY_HEADER_BYTES;
    if input.is_null() || len != FRAME_BYTES {
        return INVALID;
    }
    let (Some(reports), Some(control)) = (unsafe { (reports.as_mut(), control.as_mut()) }) else {
        return INVALID;
    };
    let mut workspace = [0; REPORT_BYTES + AUTHORITY_HEADER_BYTES];
    let frame = unsafe { slice::from_raw_parts(input, len) };
    if control.accept_reachability_report(frame, reports, &mut workspace) { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_collection_graph(
    reports: *const Reports, eligible: u8, out: *mut [u8; MAX_ROOM_MEMBERS],
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write([0; MAX_ROOM_MEMBERS]) };
    let Some(reports) = (unsafe { reports.as_ref() }) else { return INVALID; };
    let Some(graph) = reports.graph(eligible) else { return NO_RESULT; };
    unsafe { out.write(graph.fields().0) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_direct_leave_qualifier(
    reports: *const Reports, survivors: *const AuthorityRoster, eligible: u8, out: *mut [u8; 16],
) -> u32 {
    if out.is_null() { return INVALID; }
    unsafe { out.write([0; 16]) };
    let (Some(reports), Some(survivors)) = (unsafe { (reports.as_ref(), survivors.as_ref()) }) else {
        return INVALID;
    };
    let Some(candidate) = reports.direct_leave_qualifier(survivors, eligible) else { return NO_RESULT; };
    unsafe { out.write(candidate) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_collection_stop(reports: *mut Reports) {
    if !reports.is_null() {
        drop(unsafe { Box::from_raw(reports) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_freeze_collection(
    host: *mut c_void,
    nonce: *const [u8; 16],
    now: u64,
) -> u32 {
    let Some(nonce) = (unsafe { nonce.as_ref() }).filter(|nonce| **nonce != [0; 16]) else {
        return INVALID;
    };
    unsafe { eden_room_m3b_freeze(host, &Manifest::freeze_anchor(*nonce), now) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_cancel_collection(
    host: *mut c_void, nonce: *const [u8; 16],
) -> u32 {
    let Some(nonce) = (unsafe { nonce.as_ref() }).filter(|nonce| **nonce != [0; 16]) else {
        return INVALID;
    };
    unsafe { eden_room_m3b_cancel(host, &Manifest::freeze_anchor(*nonce)) }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_manifest_seal(
    host: *mut c_void,
    reports: *const Reports,
    prior: *const AuthorityRoster,
    live: *const AuthorityRoster,
    survivors: *const AuthorityRoster,
    eligible: u8,
    turn: usize,
    out: *mut [u8; MANIFEST_BYTES],
    plan: *mut PlannedInput,
) -> u32 {
    let (Some(reports), Some(prior), Some(live_roster), Some(survivor_roster), Some(out), Some(plan)) = (
        unsafe { reports.as_ref() },
        unsafe { prior.as_ref() },
        unsafe { live.as_ref() },
        unsafe { survivors.as_ref() },
        unsafe { out.as_mut() },
        unsafe { plan.as_mut() },
    ) else {
        return INVALID;
    };
    let Some(graph) = reports.graph(eligible) else { return NO_RESULT; };
    call(host, |handle| {
        let Some(manifest) = handle.room.as_mut().and_then(|room| {
            room.seal_frozen_manifest(reports.collection(),
                [prior, live_roster, survivor_roster], reports.roster(), graph, turn)
        }) else {
            return NO_RESULT;
        };
        let Some(verified) = manifest.plan(live_roster, survivor_roster) else { return NO_RESULT; };
        *out = *manifest.as_bytes();
        *plan = PlannedInput { predecessor: live, survivors, candidate: verified.candidate, manifest: verified.manifest };
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_planned_survivors_roster(
    live: *const AuthorityRoster,
    chair: *const [u8; 16],
    disposition: u8,
    out: *mut *mut AuthorityRoster,
) -> u32 {
    if out.is_null() { return INVALID; }
    // C callers may pass an uninitialized pointer slot. Initialize it before any failure
    // without first making a reference to an uninitialized pointer.
    unsafe { out.write(ptr::null_mut()) };
    let (Some(live), Some(chair)) = (unsafe { live.as_ref() }, unsafe { chair.as_ref() }) else {
        return INVALID;
    };
    let disposition = match disposition {
        0 => Disposition::Leave,
        1 => Disposition::Stay,
        _ => return INVALID,
    };
    let Some(survivors) = disposition.survivor_roster(live, *chair) else { return NO_RESULT };
    unsafe { out.write(Box::into_raw(Box::new(survivors))) };
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_manifest_open(
    input: *const [u8; PREPARE_MESSAGE_BYTES],
    snapshot: *const MigrationState,
    roster: *const RosterInfo,
    prior: *const AuthorityRoster,
    live: *const AuthorityRoster,
    survivors: *const AuthorityRoster,
    turn: usize,
    out_plan: *mut PlannedInput,
    out_prepared: *mut [u8; PREPARATION_BYTES],
) -> u32 {
    let (Some(input), Some(snapshot), Some(roster), Some(prior), Some(live_roster), Some(survivor_roster), Some(out_plan), Some(out_prepared)) = (
        unsafe { input.as_ref() },
        unsafe { snapshot.as_ref() },
        unsafe { roster.as_ref().and_then(RosterInfo::roster) },
        unsafe { prior.as_ref() },
        unsafe { live.as_ref() },
        unsafe { survivors.as_ref() },
        unsafe { out_plan.as_mut() },
        unsafe { out_prepared.as_mut() },
    ) else {
        return INVALID;
    };
    let Some((manifest, prepared)) = Manifest::verify(input, snapshot,
        [prior, live_roster, survivor_roster], &roster, turn)
    else {
        return NO_RESULT;
    };
    let Some(verified) = manifest.plan(live_roster, survivor_roster) else { return NO_RESULT; };
    *out_plan = PlannedInput { predecessor: live, survivors, candidate: verified.candidate, manifest: verified.manifest };
    *out_prepared = *prepared.as_bytes();
    OK
}

#[cfg(test)]
pub(crate) fn check_collection_graph(reports: &Reports, eligible: u8, expected: Option<[u8; 8]>) {
    let mut out = std::mem::MaybeUninit::uninit();
    let rc = unsafe { eden_room_m3b_collection_graph(reports, eligible, out.as_mut_ptr()) };
    assert_eq!(rc, if expected.is_some() { OK } else { NO_RESULT });
    assert_eq!(unsafe { out.assume_init() }, expected.unwrap_or([0; 8]));
}

#[cfg(test)]
pub(crate) fn check_direct_leave_qualifier(
    reports: &Reports, survivors: &AuthorityRoster, eligible: u8, expected: Option<[u8; 16]>,
) {
    let mut out = std::mem::MaybeUninit::uninit();
    let rc = unsafe { eden_room_m3b_direct_leave_qualifier(reports, survivors, eligible, out.as_mut_ptr()) };
    assert_eq!(rc, if expected.is_some() { OK } else { NO_RESULT });
    assert_eq!(unsafe { out.assume_init() }, expected.unwrap_or([0; 16]));

    let mut out = [0xff; 16];
    assert_eq!(unsafe { eden_room_m3b_direct_leave_qualifier(ptr::null(), survivors, eligible, &mut out) }, INVALID);
    assert_eq!(out, [0; 16]);
}

#[cfg(test)]
pub(crate) fn check_planned_survivors_roster(
    frame: &[u8; PREPARE_MESSAGE_BYTES],
    snapshot: &MigrationState,
    roster: crate::secure::member_control::Roster,
    prior: &AuthorityRoster,
    live: &AuthorityRoster,
    expected: &AuthorityRoster,
) {
    let chair = roster.coordinator();
    let roster = RosterInfo::from(roster);
    let (_, generation) = live.scope();
    let disposition = u8::from(expected.voters().any(|voter| voter.member == chair));
    let open = |prior: &AuthorityRoster, survivors: *const AuthorityRoster| {
        let mut plan = PlannedInput {
            predecessor: ptr::null(), survivors: ptr::null(), candidate: [0; 16], manifest: [0; 32],
        };
        let mut prepared = [0; PREPARATION_BYTES];
        unsafe {
            eden_room_m3b_manifest_open(
                frame, snapshot, &roster, prior, live, survivors, 0, &mut plan, &mut prepared,
            )
        }
    };

    let mut output = ptr::null_mut();
    assert_eq!(
        unsafe { eden_room_m3b_planned_survivors_roster(live, &chair, disposition, &mut output) }, OK,
    );
    let survivors = unsafe { output.as_ref() }.unwrap();
    assert_eq!(survivors.scope(), (live.scope().0, generation + 1));
    assert!(survivors.voters().eq(expected.voters()));
    assert_eq!(open(prior, output), OK);
    assert_eq!(open(live, output), NO_RESULT);
    unsafe { eden_room_m3_roster_stop(output) };

    assert_eq!(
        unsafe { eden_room_m3b_planned_survivors_roster(live, &chair, 1 - disposition, &mut output) }, OK,
    );
    assert_eq!(open(prior, output), NO_RESULT);
    unsafe { eden_room_m3_roster_stop(output) };

    let missing_chair = prior.voters()
        .find(|voter| !live.voters().any(|current| current.member == voter.member))
        .unwrap().member;
    output = ptr::from_ref(live).cast_mut();
    assert_eq!(
        unsafe { eden_room_m3b_planned_survivors_roster(live, &missing_chair, disposition, &mut output) },
        NO_RESULT,
    );
    assert!(output.is_null());
    assert_eq!(open(prior, output), INVALID);

    output = ptr::from_ref(live).cast_mut();
    assert_eq!(
        unsafe { eden_room_m3b_planned_survivors_roster(live, &chair, 2, &mut output) }, INVALID,
    );
    assert!(output.is_null());
    assert_eq!(open(prior, output), INVALID);
}

#[cfg(test)]
#[test]
fn planned_survivors_rejects_empty_result_and_generation_overflow() {
    let room = [3; 16];
    let chair = [1; 16];
    let voter = Voter::new(room, chair, &mut |bytes: &mut [u8]| {
        bytes.fill(7);
        Ok(())
    }).unwrap();
    let only_chair = AuthorityRoster::new(room, 1, &[voter.identity()]).unwrap();
    let overflow = AuthorityRoster::new(room, u64::MAX, &[voter.identity()]).unwrap();
    let mut slot = std::mem::MaybeUninit::<*mut AuthorityRoster>::uninit();
    assert_eq!(
        unsafe { eden_room_m3b_planned_survivors_roster(ptr::null(), &chair, 1, slot.as_mut_ptr()) },
        INVALID,
    );
    assert!(unsafe { slot.assume_init() }.is_null());
    let mut out = ptr::from_ref(&only_chair).cast_mut();
    assert_eq!(
        unsafe { eden_room_m3b_planned_survivors_roster(&only_chair, ptr::null(), 1, &mut out) },
        INVALID,
    );
    assert!(out.is_null());
    assert_eq!(
        unsafe { eden_room_m3b_planned_survivors_roster(&only_chair, &chair, 1, ptr::null_mut()) },
        INVALID,
    );
    for (live, disposition) in [(&only_chair, 0), (&overflow, 1)] {
        let mut out = ptr::from_ref(live).cast_mut();
        assert_eq!(
            unsafe { eden_room_m3b_planned_survivors_roster(live, &chair, disposition, &mut out) },
            NO_RESULT,
        );
        assert!(out.is_null());
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_open_staged_successor(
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
    shadows: *const *const ShadowControl,
    count: usize,
    routes: *mut [RestoredRouteInfo; MAX_ROOM_PEERS],
    output: *mut *mut c_void,
) -> u32 {
    if count > MAX_ROOM_PEERS || count != 0 && shadows.is_null() {
        return INVALID;
    }
    let (Some(plan), Some(prepared), Some(retired)) = (
        unsafe { plan.as_ref().and_then(|input| input.plan()) },
        unsafe { prepared.as_ref() },
        unsafe { retired.as_ref() },
    ) else {
        return INVALID;
    };
    let shadows = if count == 0 { &[] } else { unsafe { slice::from_raw_parts(shadows, count) } };
    let Some(staged) = shadows.iter().map(|&shadow| unsafe { shadow.as_ref() }).collect::<Option<Vec<_>>>() else {
        return INVALID;
    };
    let roster = plan.survivors as *const AuthorityRoster;
    let planned = PlannedProofs {
        plan,
        prepared: Preparation::from_bytes(*prepared),
        retired: Retirement::from_bytes(*retired),
        staged: Some(&staged),
    };
    unsafe {
        open_successor(config, seeds, seed_count, snapshot, voter, roster, lease, term, utc_ms,
            now_ms, ptr::null(), 0, routes, output, Some(planned))
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_follow_staged(
    snapshot: *const MigrationState,
    voter: *mut Voter,
    pair: *mut PairSession,
    plan: *const PlannedInput,
    prepared: *const [u8; PREPARATION_BYTES],
    retired: *const [u8; RETIREMENT_BYTES],
    shadow: *const ShadowControl,
    now_ms: u64,
    request: *const [u8; LEASE_REQUEST_BYTES],
    ballots: *const [u8; BALLOT_BYTES],
    count: usize,
    output: *mut *mut MemberControl,
) -> u32 {
    if output.is_null() {
        return INVALID;
    }
    unsafe { output.write(ptr::null_mut()) };
    let (Some(snapshot), Some(voter), Some(pair), Some(plan), Some(prepared), Some(retired), Some(shadow), Some(request), Some(ballots)) = (
        unsafe { snapshot.as_ref() },
        unsafe { voter.as_mut() },
        unsafe { pair.as_mut() },
        unsafe { plan.as_ref().and_then(|input| input.plan()) },
        unsafe { prepared.as_ref() },
        unsafe { retired.as_ref() },
        unsafe { shadow.as_ref() },
        unsafe { request.as_ref().and_then(|wire| LeaseRequest::decode(wire)) },
        unsafe { decode_ballots(ballots, count) },
    ) else {
        return INVALID;
    };
    let receipts = (&Preparation::from_bytes(*prepared), &Retirement::from_bytes(*retired));
    let Some(control) = snapshot.follow_staged((voter, pair), &plan, receipts, (request, &ballots), now_ms, shadow)
    else {
        return NO_RESULT;
    };
    unsafe { output.write(Box::into_raw(control)) };
    OK
}

/// Exactly one of host (retiring chair) or snapshot (named successor) is set.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_former_begin(
    host: *mut c_void,
    snapshot: *const MigrationState,
    control: *mut MemberControl,
    plan: *const PlannedInput,
    prepared: *const [u8; PREPARATION_BYTES],
    now: u64,
    entropy: Option<RandomFill>,
    context: *mut c_void,
    out: *mut *mut FormerChairProbe,
) -> u32 {
    let Some(out) = (unsafe { out.as_mut() }) else { return INVALID; };
    *out = ptr::null_mut();
    let (Some(control), Some(plan), Some(prepared), Some(entropy)) = (
        unsafe { control.as_mut() },
        unsafe { plan.as_ref().and_then(|input| input.plan()) },
        unsafe { prepared.as_ref() },
        entropy,
    ) else {
        return INVALID;
    };
    let prepared = Preparation::from_bytes(*prepared);
    let mut entropy = random(entropy, context);
    let (host_set, snapshot_set) = (!host.is_null(), !snapshot.is_null());
    match (host_set, snapshot_set) {
        (true, false) => call(host, |handle| {
            let probe = handle.room.as_mut().and_then(|room| {
                room.begin_former_chair(control, &plan, &prepared, now, &mut entropy)
            });
            let Some(probe) = probe else { return NO_RESULT; };
            *out = Box::into_raw(probe);
            OK
        }),
        (false, true) => {
            let snapshot = unsafe { &*snapshot };
            let Some(probe) = snapshot.begin_former_chair(control, &plan, &prepared, now, &mut entropy)
            else { return NO_RESULT; };
            *out = Box::into_raw(probe);
            OK
        }
        _ => INVALID,
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_former_probe(
    probe: *mut FormerChairProbe, now: u64, out: *mut [u8; PROBE_LEN],
) -> u32 {
    let (Some(probe), Some(out)) = (unsafe { probe.as_mut() }, unsafe { out.as_mut() }) else {
        return INVALID;
    };
    let Some(frame) = probe.probe(now) else { return NO_RESULT; };
    *out = frame;
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_former_receive(
    probe: *mut FormerChairProbe, from: Endpoint, frame: *const [u8; PROBE_LEN],
    now: u64, out: *mut [u8; PROBE_LEN], reply: *mut u32,
) -> u32 {
    let (Some(probe), Some(frame), Some(out), Some(reply)) = (
        unsafe { probe.as_mut() }, unsafe { frame.as_ref() }, unsafe { out.as_mut() },
        unsafe { reply.as_mut() },
    ) else { return INVALID; };
    *reply = 0;
    let Some(action) = probe.receive(from.into(), frame, now) else { return NO_RESULT; };
    if let Some(frame) = action.reply {
        *out = frame;
        *reply = 1;
    }
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_former_shadow(
    probe: *mut FormerChairProbe, now: u64, endpoint: *mut Endpoint, out: *mut *mut ShadowControl,
) -> u32 {
    let (Some(probe), Some(endpoint), Some(out)) = (
        unsafe { probe.as_mut() }, unsafe { endpoint.as_mut() }, unsafe { out.as_mut() },
    ) else { return INVALID; };
    *out = ptr::null_mut();
    let Some(peer) = probe.endpoint(now) else { return NO_RESULT; };
    let Some(shadow) = probe.shadow(now) else { return NO_RESULT; };
    *endpoint = peer.into();
    *out = Box::into_raw(shadow);
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_former_stop(probe: *mut FormerChairProbe) {
    if !probe.is_null() {
        drop(unsafe { Box::from_raw(probe) });
    }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_retire_staying(
    host: *mut c_void, plan: *const PlannedInput, voter: *const Voter,
    installed: *const InstalledSurvivors, former: *const ShadowControl, now: u64,
    out: *mut [u8; RETIREMENT_BYTES],
) -> u32 {
    let (Some(plan), Some(voter), Some(installed), Some(former), Some(out)) = (
        unsafe { plan.as_ref().and_then(|input| input.plan()) },
        unsafe { voter.as_ref() },
        unsafe { installed.as_ref() },
        unsafe { former.as_ref() },
        unsafe { out.as_mut() },
    ) else {
        return INVALID;
    };
    call(host, |handle| {
        let Some(receipt) = handle.room.as_mut().and_then(|room| {
            room.retire_planned_staying(&plan, voter, now, installed, former)
        }) else { return NO_RESULT; };
        *out = *receipt.as_bytes();
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_follow_former(
    host: *mut c_void, plan: *const PlannedInput, voter: *mut Voter, former: *const ShadowControl,
    now: u64, request: *const [u8; LEASE_REQUEST_BYTES], ballots: *const [u8; BALLOT_BYTES],
    count: usize, out: *mut *mut MemberControl,
) -> u32 {
    let Some(out) = (unsafe { out.as_mut() }) else { return INVALID; };
    *out = ptr::null_mut();
    let (Some(plan), Some(voter), Some(former), Some(request), Some(ballots)) = (
        unsafe { plan.as_ref().and_then(|input| input.plan()) },
        unsafe { voter.as_mut() },
        unsafe { former.as_ref() },
        unsafe { request.as_ref().and_then(|wire| LeaseRequest::decode(wire)) },
        unsafe { decode_ballots(ballots, count) },
    ) else {
        return INVALID;
    };
    call(host, |handle| {
        let Some(control) = handle.room.as_mut().and_then(|room| {
            room.follow_former_chair(voter, &plan, (request, &ballots), now, former)
        }) else { return NO_RESULT; };
        *out = Box::into_raw(control);
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_staying_pairs_prepare(
    host: *mut c_void, plan: *const PlannedInput, now: u64, out: *mut *mut RetainedPairs,
) -> u32 {
    let Some(out) = (unsafe { out.as_mut() }) else { return INVALID; };
    *out = ptr::null_mut();
    let Some(plan) = (unsafe { plan.as_ref().and_then(|input| input.plan()) }) else {
        return INVALID;
    };
    call(host, |handle| {
        let Some(pairs) = handle.room.as_mut().and_then(|room| room.prepare_staying_pairs(&plan, now))
        else { return NO_RESULT; };
        *out = Box::into_raw(Box::new(pairs));
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_staying_pairs_commit(
    host: *mut c_void, pairs: *mut RetainedPairs, now: u64,
) -> u32 {
    let Some(pairs) = (unsafe { pairs.as_mut() }) else { return INVALID; };
    call(host, |handle| {
        if handle.room.as_mut().is_some_and(|room| room.commit_staying_pairs(pairs, now)) {
            OK
        } else {
            NO_RESULT
        }
    })
}
