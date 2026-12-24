//! Private voluntary transfer on the admitted control and the existing fence.

use std::{ffi::c_void, ptr};

use super::{INVALID, NO_RESULT, OK, call, random};
use super::multi_authority::{PlannedInput, decode_ballots};
use crate::secure::{
    authority::{AuthorityRoster, BALLOT_BYTES, Voter},
    member_control::{CONTROL_OVERHEAD, MemberControl},
    migration::{MigrationState, SNAPSHOT_BYTES},
    planned_handover::{PREPARATION_BYTES, RETIREMENT_BYTES, Preparation, Retirement},
    shadow_control::{InstalledSurvivors, ShadowControl},
};

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_private_freeze(
    host: *mut c_void, chair: *const Voter, now: u64, out: *mut [u8; 16],
) -> u32 {
    let (Some(chair), Some(out)) = (unsafe { chair.as_ref() }, unsafe { out.as_mut() }) else {
        return INVALID;
    };
    *out = [0; 16];
    call(host, |handle| {
        let mut entropy = random(handle.entropy, handle.entropy_context);
        let Some(nonce) = handle.room.as_mut().and_then(|room| {
            room.freeze_private_transfer(chair, now, &mut entropy)
        }) else { return NO_RESULT; };
        *out = nonce;
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_certified_predecessor(
    host: *mut c_void, out: *mut *mut AuthorityRoster,
) -> u32 {
    let Some(out) = (unsafe { out.as_mut() }) else { return INVALID; };
    *out = ptr::null_mut();
    call(host, |handle| {
        let Some(known) = handle.room.as_ref().and_then(|room| room.certified_predecessor()) else {
            return NO_RESULT;
        };
        *out = Box::into_raw(Box::new(known.clone()));
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_open_snapshot_at(
    control: *mut MemberControl, frame: *const [u8; SNAPSHOT_BYTES + CONTROL_OVERHEAD],
    now: u64, out: *mut *mut MigrationState,
) -> u32 {
    let Some(out) = (unsafe { out.as_mut() }) else { return INVALID; };
    *out = ptr::null_mut();
    let (Some(control), Some(frame)) = (unsafe { control.as_mut() }, unsafe { frame.as_ref() }) else {
        return INVALID;
    };
    let Some(snapshot) = control.open_migration_at(frame, now) else { return NO_RESULT; };
    *out = Box::into_raw(Box::new(snapshot));
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_snapshot_is_private(snapshot: *const MigrationState) -> u32 {
    u32::from(unsafe { snapshot.as_ref() }.is_some_and(MigrationState::private_transfer))
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_private_reference(
    prepared: *const [u8; PREPARATION_BYTES], out: *mut [u8; 32],
) -> u32 {
    let (Some(prepared), Some(out)) = (unsafe { prepared.as_ref() }, unsafe { out.as_mut() }) else {
        return INVALID;
    };
    *out = Preparation::from_bytes(*prepared).private_transfer_reference();
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_private_vote(
    snapshot: *const MigrationState, voter: *const Voter, plan: *const PlannedInput,
    prepared: *const [u8; PREPARATION_BYTES], now: u64, out: *mut [u8; BALLOT_BYTES],
) -> u32 {
    let (Some(snapshot), Some(voter), Some(plan), Some(prepared), Some(out)) = (
        unsafe { snapshot.as_ref() }, unsafe { voter.as_ref() },
        unsafe { plan.as_ref().and_then(|input| input.plan()) },
        unsafe { prepared.as_ref() }, unsafe { out.as_mut() },
    ) else { return INVALID; };
    let prepared = Preparation::from_bytes(*prepared);
    let Some(vote) = snapshot.vote_private_transfer(voter, &plan, &prepared, now) else {
        return NO_RESULT;
    };
    *out = vote.encode();
    OK
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_private_vote_staying(
    host: *mut c_void, voter: *const Voter, plan: *const PlannedInput,
    now: u64, out: *mut [u8; BALLOT_BYTES],
) -> u32 {
    let (Some(voter), Some(plan), Some(out)) = (
        unsafe { voter.as_ref() }, unsafe { plan.as_ref().and_then(|input| input.plan()) },
        unsafe { out.as_mut() },
    ) else { return INVALID; };
    call(host, |handle| {
        let Some(vote) = handle.room.as_mut().and_then(|room| room.vote_private_staying(voter, &plan, now))
        else { return NO_RESULT; };
        *out = vote.encode();
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_private_retire(
    host: *mut c_void, voter: *const Voter, plan: *const PlannedInput,
    installed: *const InstalledSurvivors, former: *const ShadowControl,
    ballots: *const [u8; BALLOT_BYTES], count: usize, now: u64, out: *mut [u8; RETIREMENT_BYTES],
) -> u32 {
    let (Some(voter), Some(plan), Some(installed), Some(votes), Some(out)) = (
        unsafe { voter.as_ref() }, unsafe { plan.as_ref().and_then(|input| input.plan()) },
        unsafe { installed.as_ref() }, unsafe { decode_ballots(ballots, count) }, unsafe { out.as_mut() },
    ) else { return INVALID; };
    call(host, |handle| {
        let Some(retired) = handle.room.as_mut().and_then(|room| {
            room.retire_private_transfer(&plan, voter, now, installed, unsafe { former.as_ref() }, &votes)
        }) else { return NO_RESULT; };
        *out = *retired.as_bytes();
        OK
    })
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_private_install(
    snapshot: *const MigrationState, voter: *mut Voter, plan: *const PlannedInput,
    prepared: *const [u8; PREPARATION_BYTES], retired: *const [u8; RETIREMENT_BYTES],
    ballots: *const [u8; BALLOT_BYTES], count: usize, now: u64,
) -> u32 {
    let (Some(snapshot), Some(voter), Some(plan), Some(prepared), Some(retired), Some(votes)) = (
        unsafe { snapshot.as_ref() }, unsafe { voter.as_mut() },
        unsafe { plan.as_ref().and_then(|input| input.plan()) }, unsafe { prepared.as_ref() },
        unsafe { retired.as_ref() }, unsafe { decode_ballots(ballots, count) },
    ) else { return INVALID; };
    let prepared = Preparation::from_bytes(*prepared);
    let retired = Retirement::from_bytes(*retired);
    if snapshot.install_private_transfer(voter, &plan, (&prepared, &retired), &votes, now) { OK } else { NO_RESULT }
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn eden_room_m3b_private_install_former(
    host: *mut c_void, voter: *mut Voter, plan: *const PlannedInput,
    staged: *const ShadowControl, now: u64,
) -> u32 {
    let (Some(voter), Some(plan), Some(staged)) = (
        unsafe { voter.as_mut() }, unsafe { plan.as_ref().and_then(|input| input.plan()) },
        unsafe { staged.as_ref() },
    ) else { return INVALID; };
    call(host, |handle| {
        if handle.room.as_mut().is_some_and(|room| room.install_private_former_chair(voter, &plan, now, staged)) {
            OK
        } else {
            NO_RESULT
        }
    })
}
