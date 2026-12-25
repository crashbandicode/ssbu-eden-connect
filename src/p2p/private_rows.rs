//! SSC's member seam (`pairs::Adapter`, the Witness every member uses) and the worker's
//! freeze policy (`transfer_policy::after_freeze`) on a real adapter room: the adapter's
//! private-transfer fixture admits three real guests over loopback and certifies the
//! four-voter roster. The console chair (`runtime::p2p::Leaving`) is built for the Switch
//! only; `freeze` and `retire` below make exactly its two private calls.

use eden_mainline_adapter::secure::{
    authority::{Ballot, LeaseAttempt},
    member_control::Roster,
    planned_handover::{PlannedHandover, PREPARE_MESSAGE_BYTES, RETIREMENT_BYTES},
    private_transfer_fixture::{admission_dispatch_allowed, open_successor, PrivateRoom, PrivateVisit, FIXTURE_UTC_MS},
    recertification_fixture::AdmittedVoter,
    shadow_control::InstalledSurvivors,
    TransferPolicy,
};

use crate::p2p::pairs::{copy_of, Adapter, Plan, Witness};

/// `Leaving::freeze_private`: the adapter's private freeze at `now`.
fn freeze(room: &mut PrivateRoom, now: u64) -> Option<[u8; 16]> {
    room.set_time(now);
    let mut fill = |bytes: &mut [u8]| {
        bytes.fill(19);
        Ok(())
    };
    room.worker.freeze_private_transfer(&room.voter, now, &mut fill)
}

/// `Leaving::retire_private`: the private retirement on the survivors' ballots.
fn retire(room: &mut PrivateRoom, plan: &PlannedHandover<'_>, now: u64, installed: &InstalledSurvivors, votes: &[Ballot]) -> Option<[u8; RETIREMENT_BYTES]> {
    room.set_time(now);
    room.worker.retire_private_transfer(plan, &room.voter, now, installed, None, votes).map(|retired| *retired.as_bytes())
}

/// A room of four with both other guests gone: only the creator and `guest` remain of
/// the certified four, so the certified majority is unavailable.
fn majority_gone(policy: TransferPolicy) -> (PrivateRoom, [AdmittedVoter; 3]) {
    let mut room = PrivateRoom::new(4, policy);
    let voters = room.admit_and_certify(0, 3);
    assert!(room.worker.release(voters[1].seat));
    assert!(room.worker.release(voters[2].seat));
    (room, voters)
}

/// The member's side of the Prepare: the plan SSC's Witness verifies from the creator's
/// signed body, against the prior electorate and the live cohort the freeze bound.
fn member_plan(room: &PrivateRoom, visit: &PrivateVisit) -> Box<Plan> {
    let mut body = [0; PREPARE_MESSAGE_BYTES];
    assert_eq!(visit.manifest.encode(&visit.prepared, &mut body), Some(body.len()));
    let (_, _, generation) = visit.snapshot.scope();
    let mut members = [[0; 16]; 8];
    for (slot, member) in members.iter_mut().zip(visit.live.voters().map(|voter| voter.member)) {
        *slot = member;
    }
    let roster = Roster::new(generation, room.voter.identity().member, members).unwrap();
    let plan = Adapter.prepare(&visit.snapshot, &body, [&visit.prior, &visit.live], copy_of(&visit.next).unwrap(), &roster).unwrap();
    assert_eq!(plan.candidate, visit.guest.voter.identity().member);
    plan
}

/// The chair's private freeze, then the worker's `after_freeze`, and the
/// adapter's sealing of the roster, state and Prepare on the survivor's admitted control.
fn frozen(room: &mut PrivateRoom, mut guest: AdmittedVoter, now: u64) -> PrivateVisit {
    let live = PrivateVisit::bind_survivor(room, &mut guest);
    let nonce = freeze(room, now).unwrap();
    let mut paused = None;
    crate::p2p::transfer_policy::after_freeze(&mut room.worker, true, now, &mut paused);
    // A private freeze is not an ordinary pause: the worker keeps it frozen, not paused.
    assert!(paused.is_none());
    PrivateVisit::prepare_frozen(room, guest, live, nonce, false, now)
}

#[test]
fn a_private_transfer_installs_the_successor_on_the_real_lineage_and_retires_the_creator() {
    let (mut room, [guest, mut former, _]) = majority_gone(TransferPolicy::PrivateVoluntary);
    let now = PrivateRoom::AFTER_LAST_ADMISSION + 20;
    let mut visit = frozen(&mut room, guest, now);
    // Lineage: four certified, two live at the freeze, the survivor alone next.
    assert_eq!(visit.prior.voters().count(), 4);
    assert_eq!(visit.live.voters().count(), 2);
    assert_eq!(visit.next.voters().count(), 1);
    assert_eq!(visit.next.scope().1, visit.live.scope().1 + 1);
    let plan = member_plan(&room, &visit);
    assert!(plan.predecessor.voters().map(|voter| voter.member).eq(visit.live.voters().map(|voter| voter.member)));
    let ballot = Adapter.vote_private(&visit.snapshot, &visit.guest.voter, &plan, now).unwrap();
    // A returning former voter of the certified four has no ballot and no install.
    assert!(Adapter.vote_private(&visit.snapshot, &former.voter, &plan, now).is_none());

    // No retirement before the survivor's Installed report.
    let handover = plan.handover();
    assert!(retire(&mut room, &handover, now, &visit.installed, &[ballot]).is_none());
    visit.report_installed();
    let retirement: [u8; RETIREMENT_BYTES] = retire(&mut room, &handover, now + 1, &visit.installed, &[ballot]).unwrap();
    // Retired: the creator admits nobody from here.
    assert!(!admission_dispatch_allowed(&mut room.worker, now + 1));
    assert!(Adapter.retired(&visit.snapshot, &plan, &retirement));

    assert!(!Adapter.install_private(&visit.snapshot, &mut former.voter, &plan, &retirement, &[ballot], now + 2));
    assert!(Adapter.install_private(&visit.snapshot, &mut visit.guest.voter, &plan, &retirement, &[ballot], now + 2));

    let term = visit.snapshot.scope().1 + 1;
    let mut entropy = |bytes: &mut [u8]| {
        bytes.fill(61);
        Ok(())
    };
    let election = LeaseAttempt::begin(&visit.next, &visit.guest.voter, term, 1, now + 3, &mut entropy).unwrap();
    let vote = visit.guest.voter.vote(&visit.next, election.request(), now + 4).unwrap();
    let lease = election.finish(&visit.next, &[vote], now + 5).unwrap();
    let at = now + 6;
    let successor = Adapter.authorize(&visit.snapshot, lease, &visit.guest.voter, (&plan, &retirement), (at, FIXTURE_UTC_MS + at), &[]).unwrap();
    let mut successor = open_successor(successor, at);
    assert!(!admission_dispatch_allowed(&mut successor, at));
    assert!(successor.activate_planned(plan.manifest, &[], at));
    assert!(successor.set_waiting_eligible(true, at));
    assert!(admission_dispatch_allowed(&mut successor, at));
    // Never two coordinators: the retired creator cannot reopen.
    assert!(!room.worker.set_waiting_eligible(true, at));
    assert!(!admission_dispatch_allowed(&mut room.worker, at));
}

#[test]
fn a_second_transfer_after_a_cancelled_first_takes_only_its_own_fresh_ballot() {
    let (mut room, [guest, _, _]) = majority_gone(TransferPolicy::PrivateVoluntary);
    let now = PrivateRoom::AFTER_LAST_ADMISSION + 20;
    let first = frozen(&mut room, guest, now);
    let first_plan = member_plan(&room, &first);
    let stale: Ballot = Adapter.vote_private(&first.snapshot, &first.guest.voter, &first_plan, now).unwrap();
    // SSC's may_admit suspension: the private attempt is invalidated, the room serves on.
    assert!(room.worker.set_waiting_eligible(false, now + 1));
    assert!(room.worker.set_waiting_eligible(true, now + 2));
    assert!(admission_dispatch_allowed(&mut room.worker, now + 2));

    let now = now + 3;
    let mut second = frozen(&mut room, first.guest, now);
    let plan = member_plan(&room, &second);
    assert_ne!(plan.manifest, first_plan.manifest);
    second.report_installed();
    let handover = plan.handover();
    assert!(retire(&mut room, &handover, now, &second.installed, &[stale]).is_none());
    let ballot = Adapter.vote_private(&second.snapshot, &second.guest.voter, &plan, now).unwrap();
    let retirement = retire(&mut room, &handover, now + 1, &second.installed, &[ballot]).unwrap();
    assert!(Adapter.retired(&second.snapshot, &plan, &retirement));
    assert!(!Adapter.install_private(&second.snapshot, &mut second.guest.voter, &plan, &retirement, &[stale], now + 2));
    assert!(Adapter.install_private(&second.snapshot, &mut second.guest.voter, &plan, &retirement, &[ballot], now + 2));
}

#[test]
fn a_strict_room_never_freezes_privately_and_keeps_admitting() {
    for capacity in [4, 8] {
        let mut room = PrivateRoom::new(capacity, TransferPolicy::Strict);
        let [mut guest, former, departed] = room.admit_and_certify(0, 3);
        assert!(room.worker.release(former.seat));
        assert!(room.worker.release(departed.seat));
        PrivateVisit::bind_survivor(&room, &mut guest);
        let now = PrivateRoom::AFTER_LAST_ADMISSION + 20;
        assert!(freeze(&mut room, now).is_none());
        assert!(admission_dispatch_allowed(&mut room.worker, now));
    }
}

#[test]
fn with_the_certified_majority_reachable_a_private_room_takes_the_ordinary_path() {
    let mut room = PrivateRoom::new(4, TransferPolicy::PrivateVoluntary);
    let [_, former, _] = room.admit_and_certify(0, 3);
    let now = PrivateRoom::AFTER_LAST_ADMISSION + 20;
    assert!(freeze(&mut room, now).is_none());
    assert!(room.worker.release(former.seat));
    // Three of four certified voters remain: still a majority, still no private freeze.
    assert!(freeze(&mut room, now + 1).is_none());
    assert!(admission_dispatch_allowed(&mut room.worker, now + 1));
    // The ordinary planned freeze is what the worker takes instead.
    assert!({ room.set_time(now + 2); room.worker.freeze_planned([5; 32], now + 2) });
}

/// The rollback rows use the same admitted controls and verified Prepare as the installation row.
pub(super) fn abort_fixture() -> (PrivateRoom, PrivateVisit, Box<Plan>, u64) {
    let (mut room, [guest, _, _]) = majority_gone(TransferPolicy::PrivateVoluntary);
    let now = PrivateRoom::AFTER_LAST_ADMISSION + 20;
    let visit = frozen(&mut room, guest, now);
    let plan = member_plan(&room, &visit);
    (room, visit, plan, now)
}
