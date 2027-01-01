use std::net::UdpSocket;
use std::sync::Arc;

use super::*;
use crate::secure::{
    authority::{AuthorityRoster, Lease, LeaseAttempt, RosterTransition, Voter},
    member_control::{MemberControl, MemberSide, Roster},
    migration::{MemberRoute, MigrationState},
    planned_handover::{PlannedHandover, Retirement},
    Grant,
};

const ROOM: [u8; 16] = [1; 16];
const GENERATION: u64 = 3;
const TERM: u64 = 4;
const UTC: u64 = 38_000_000;
const MANIFEST: [u8; 32] = [40; 32];

fn entropy(seed: u8) -> impl Entropy {
    move |bytes: &mut [u8]| {
        bytes.fill(seed);
        Ok(())
    }
}

fn dht() -> Rendezvous {
    let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    Rendezvous(crate::room::Room::new(bind, &[], false).unwrap())
}

fn fixture_addr(index: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 0, index)
}

fn routes() -> [Option<MemberRoute>; 8] {
    let mut members = [None; 8];
    for (slot, index) in members.iter_mut().zip(2..=3) {
        *slot = Some(MemberRoute { member: [index; 16], virtual_ip: fixture_addr(index) });
    }
    members
}

fn lease(cohort: &AuthorityRoster, voters: &mut [&mut Voter], term: u64, sequence: u64, now: u64) -> Lease {
    let attempt = LeaseAttempt::begin(cohort, voters[0], term, sequence, now, &mut entropy(8)).unwrap();
    let ballots: Vec<_> = voters.iter_mut()
        .map(|voter| voter.vote(cohort, attempt.request(), now + 1).unwrap())
        .collect();
    attempt.finish(cohort, &ballots, now + 2).unwrap()
}

fn persistent() -> Box<SecureRendezvous> {
    persistent_with_capacity(4)
}

fn persistent_with_capacity(capacity: u8) -> Box<SecureRendezvous> {
    let mut clock = WorkerClock::new(0);
    clock.fixed = Some(0);
    let code = RoomCode::parse([b'1'; 8]).unwrap();
    SecureRendezvous::open(
        dht(), (Side::Host, Some(capacity)), Some(code), None, UTC / 1_000, clock, &mut entropy(11),
    ).unwrap()
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum PlannedFault {
    WithdrawBeforeRetire,
    SceneRevokedBeforeRetire,
    InstallReportMissing,
    LoseSuccessorAfterRetire,
    CompletionAckMissing,
}

#[test]
fn unarmed_frozen_chair_retires_before_successor_without_an_extra_vote_hold() {
    let _still = crate::secure::clock::StillTime::new();
    unarmed_boundary(PlannedFault::CompletionAckMissing);
}

#[test]
fn no_direct_qualifier_cancels_the_collection_and_preserves_live_seats() {
    let _still = crate::secure::clock::StillTime::new();
    use crate::secure::{
        authority_control::{Message, REACHABILITY_REPORT},
        planned_handover::{Disposition, Manifest},
        reachability::{Collection, REPORT_BYTES, Reports},
    };
    let mut room = PrivateRoom::new(super::super::TransferPolicy::Strict);
    let [mut a, mut b, mut c] = room.admit_and_certify(0, 3);
    let live = room.worker.current_certification().unwrap().clone();
    let chair = room.voter.identity().member;
    let (roster, _) = a.member.migration_binding().unwrap();
    let (id, generation) = live.scope();
    let term = a.member.grant().coordinator_generation;
    let survivors = Disposition::Leave.survivor_roster(&live, chair).unwrap();
    let collection = Collection { room: id, term, roster_generation: generation, nonce: [9; 16] };
    let mut reports = Reports::new(collection, roster).unwrap();
    for guest in [&mut a, &mut b, &mut c] {
        let member = guest.voter.identity().member;
        let report = collection.report(&roster, member, PrivateRoom::AFTER_LAST_ADMISSION, []).unwrap();
        let mut payload = [0; REPORT_BYTES];
        report.encode(&mut payload).unwrap();
        let mut message = [0; 256];
        let len = Message::encode(REACHABILITY_REPORT, &payload, &mut message).unwrap();
        let mut sealed = [0; 256];
        let len = guest.member.seal_authority_message(&message[..len], &mut sealed).unwrap();
        assert!(guest.host.accept_reachability_report(&sealed[..len], &mut reports, &mut message));
    }
    let now = PrivateRoom::AFTER_LAST_ADMISSION + 1;
    let before = room.worker.occupancy(now).unwrap();
    let anchor = Manifest::freeze_anchor(collection.nonce);
    assert!(room.worker.freeze_planned(anchor, now));
    assert!(!room.worker.admission_dispatch_allowed(now));
    let eligible = roster.members().iter().enumerate().fold(0, |mask, (index, &member)| {
        mask | if member == chair { 0 } else { 1 << index }
    });
    assert_eq!(reports.direct_leave_qualifier(&survivors, eligible), None);
    assert!(room.worker.cancel_planned(anchor));
    assert!(room.worker.set_waiting_eligible(true, now));
    assert!(room.worker.admission_dispatch_allowed(now));
    assert_eq!(room.worker.occupancy(now).unwrap().members, before.members);
    assert_eq!(room.worker.current_certification().unwrap().fingerprint(), live.fingerprint());
    assert!(!room.worker.cancel_planned(anchor));
}

#[test]
fn only_the_live_frozen_collection_can_authorize_direct_proof() {
    let _still = crate::secure::clock::StillTime::new();
    use crate::secure::{planned_handover::Manifest, reachability::Collection};

    let mut room = PrivateRoom::new(super::super::TransferPolicy::Strict);
    let [mut guest, _other, _third] = room.admit_and_certify(0, 3);
    let (room_id, roster_generation) = room.worker.current_certification().unwrap().scope();
    let scope = Collection {
        room: room_id,
        term: guest.member.grant().coordinator_generation,
        roster_generation,
        nonce: [9; 16],
    };
    let now = PrivateRoom::AFTER_LAST_ADMISSION + 1;
    let mut frame = [0; 88];
    assert!(room.worker.seal_handover_reachability(&mut guest.host, scope, now, &mut frame).is_none());

    let anchor = Manifest::freeze_anchor(scope.nonce);
    assert!(room.worker.freeze_planned(anchor, now));
    assert!(room.worker.seal_handover_reachability(&mut guest.host, scope, now, &mut frame).is_none());
    let live = room.worker.current_certification().unwrap().clone();
    let mut cohort_wire = [0; 544];
    let len = room.worker.seal_planned_voter_roster(
        &mut guest.host, &live, &room.voter, now, &mut cohort_wire,
    ).unwrap();
    guest.member.open_voter_roster(&guest.voter, &cohort_wire[..len]).unwrap();
    let wrong = Collection { nonce: [1; 16], ..scope };
    assert!(room.worker.seal_handover_reachability(&mut guest.host, wrong, now, &mut frame).is_none());
    let len = room.worker.seal_handover_reachability(&mut guest.host, scope, now, &mut frame).unwrap();
    assert_eq!(guest.member.open_handover_reachability(&frame[..len], now).unwrap().collection(), scope);

    assert!(room.worker.cancel_planned(anchor));
    assert!(room.worker.seal_handover_reachability(&mut guest.host, scope, now, &mut frame).is_none());
    let next = Manifest::freeze_anchor(wrong.nonce);
    assert!(room.worker.freeze_planned(next, now));
    assert!(room.worker.seal_handover_reachability(
        &mut guest.host, wrong, now + PLANNED_TRANSFER_MS, &mut frame,
    ).is_none());
}

#[test]
fn planned_retirement_faults_leave_at_most_one_admitting_coordinator() {
    let _still = crate::secure::clock::StillTime::new();
    for fault in [
        PlannedFault::WithdrawBeforeRetire,
        PlannedFault::SceneRevokedBeforeRetire,
        PlannedFault::InstallReportMissing,
        PlannedFault::LoseSuccessorAfterRetire,
    ] {
        unarmed_boundary(fault);
    }
}

fn unarmed_boundary(fault: PlannedFault) {
    use crate::secure::member_control::RosterAddresses;

    let mut source = persistent();
    let mut chair = Voter::new(ROOM, [2; 16], &mut entropy(2)).unwrap();
    let mut next = Voter::new(ROOM, [3; 16], &mut entropy(3)).unwrap();
    let cohort = AuthorityRoster::new(ROOM, GENERATION, &[chair.identity(), next.identity()]).unwrap();
    let survivors = AuthorityRoster::new(ROOM, GENERATION + 1, &[next.identity()]).unwrap();
    let plan = PlannedHandover {
        predecessor: &cohort, survivors: &survivors, candidate: next.identity().member, manifest: MANIFEST,
    };
    let grant = Grant {
        room: ROOM, member: next.identity().member, coordinator_generation: TERM,
        roster_generation: GENERATION - 1, capacity: 4,
        transfer_policy: Default::default(),
    };
    let mut host_control = MemberControl::new(grant, &[7; 32], MemberSide::Coordinator);
    let mut follower = MemberControl::new(grant, &[7; 32], MemberSide::Member);
    let host = source.host.as_mut().unwrap();
    host.restore(ROOM, chair.identity().member, GENERATION, 0, 40_000);
    assert!(host.set_coordinator_generation(TERM));
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let std::net::SocketAddr::V4(peer) = socket.local_addr().unwrap() else { unreachable!() };
    let seat = host.restore_active(peer, grant.member, &mut host_control).unwrap();

    let mut names = [[0; 16]; 8];
    names[0] = chair.identity().member;
    names[1] = next.identity().member;
    let roster = Roster::new(GENERATION, names[0], names).unwrap();
    let mut ips = [Ipv4Addr::UNSPECIFIED; 8];
    ips[0] = fixture_addr(2);
    ips[1] = fixture_addr(3);
    let map = RosterAddresses { generation: GENERATION, addresses: ips };
    let mut frame = [0; 544];
    let len = host_control.seal_roster(roster, &mut frame).unwrap();
    assert!(follower.open_roster(&frame[..len]).is_some());
    let len = host_control.seal_addresses(map, &mut frame).unwrap();
    assert!(follower.open_addresses(&frame[..len]).is_some());
    let len = follower.seal_voter_key(&next, &mut frame).unwrap();
    assert!(host_control.open_voter_key(&frame[..len]) == Some(next.identity()));
    assert!(source.seal_planned_voter_roster(&mut host_control, &cohort, &chair, 1, &mut frame).is_none());

    let abandoned = [90; 32];
    assert!(source.freeze_planned(abandoned, 0));
    let len = source.seal_planned_voter_roster(&mut host_control, &cohort, &chair, 0, &mut frame).unwrap();
    let first_roster = frame;
    let first_roster_len = len;
    let opened = follower.open_voter_roster(&next, &frame[..len]).unwrap();
    assert!(chair.register_planned(&cohort) && next.register_planned(&opened));
    assert!(source.seal_planned_voter_roster(&mut host_control, &cohort, &chair, 0, &mut frame).is_none());
    let len = source.seal_live_migration(&mut host_control, UTC, 0, &mut frame).unwrap();
    let first_snapshot = frame;
    let first_snapshot_len = len;
    let old_snapshot = follower.open_migration(&frame[..len]).unwrap();
    let old_plan = PlannedHandover { manifest: abandoned, ..plan };
    let old_prepare = crate::secure::planned_handover::Preparation::from_bytes(
        *source.prepare_planned(&old_plan, &chair, 0).unwrap().as_bytes(),
    );
    assert!(old_snapshot.verifies_preparation(&old_plan, &old_prepare));
    let empty_leg = crate::secure::pair_handover::RetainedPairs::prepare(
        &old_snapshot, &old_plan, &old_prepare,
    ).unwrap();
    assert_eq!(empty_leg.shadow_boundary(&[]).unwrap().as_slice(), &old_prepare.as_bytes()[32..64]);
    assert!(source.cancel_planned(abandoned));
    assert!(source.set_waiting_eligible(true, 0) && source.admission_dispatch_allowed(0));
    let second_freeze = 1;
    let retirement_deadline = second_freeze + PLANNED_TRANSFER_MS;
    assert!(source.freeze_planned(MANIFEST, second_freeze));
    assert!(source.seal_live_migration(&mut host_control, UTC + 1, 1, &mut frame).is_none());
    let len = source.seal_planned_voter_roster(&mut host_control, &cohort, &chair, 2, &mut frame).unwrap();
    let opened = follower.open_voter_roster(&next, &frame[..len]).unwrap();
    assert!(opened.fingerprint() == cohort.fingerprint());
    assert!(chair.register_planned(&cohort) && next.register_planned(&opened));
    assert!(!chair.register(&cohort) && !next.register(&opened));
    let wrong_cohort = AuthorityRoster::new(ROOM, GENERATION + 1, &[chair.identity(), next.identity()]).unwrap();
    assert!(!chair.register_planned(&wrong_cohort) && !next.register_planned(&wrong_cohort));
    assert!(!old_snapshot.verifies_preparation(&old_plan, &old_prepare));
    assert!(empty_leg.shadow_boundary(&[]).is_none());
    assert!(follower.open_voter_roster(&next, &first_roster[..first_roster_len]).is_none());
    assert!(follower.open_migration(&first_snapshot[..first_snapshot_len]).is_none());
    let len = source.seal_live_migration(&mut host_control, UTC + 3, 3, &mut frame).unwrap();
    let snapshot = follower.open_migration(&frame[..len]).unwrap();
    assert!(source.authority_lease.is_none() && snapshot.planned_only());
    assert!(source.retire_planned(&plan, &chair, 3).is_none());
    let prepared = crate::secure::planned_handover::Preparation::from_bytes(
        *source.prepare_planned(&plan, &chair, 3).unwrap().as_bytes(),
    );
    assert!(snapshot.verifies_preparation(&plan, &prepared));
    let mut installed = source.planned_survivors(&plan, &chair, 4).unwrap();
    assert!(source.retire_planned(&plan, &chair, 4).is_none());
    assert!(source.retire_planned_ready(&plan, &chair, 4, &installed).is_none());
    if fault == PlannedFault::InstallReportMissing {
        assert!(source.retire_planned_ready(&plan, &chair, retirement_deadline, &installed).is_none());
        assert!(source.cancel_planned(MANIFEST));
        assert!(source.set_waiting_eligible(true, retirement_deadline));
        assert!(source.admission_dispatch_allowed(retirement_deadline));
        return;
    }
    let mut report = [0; 72];
    let mut payload = [0; 72];
    let transfer = prepared.as_bytes()[32..64].try_into().unwrap();
    let len = crate::secure::shadow_control::installed_report(transfer, [42; 32], &mut report).unwrap();
    let len = follower.seal_authority_message(&report[..len], &mut frame).unwrap();
    assert!(host_control.accept_installed_survivor(&frame[..len], &mut installed, &mut payload));
    assert!(!host_control.accept_installed_survivor(&frame[..len], &mut installed, &mut payload));
    if matches!(fault, PlannedFault::WithdrawBeforeRetire | PlannedFault::SceneRevokedBeforeRetire) {
        if fault == PlannedFault::WithdrawBeforeRetire {
            assert!(source.release(seat));
            assert!(source.retire_planned_ready(&plan, &chair, 4, &installed).is_none());
        }
        // The product maps an observed loss of the target's waiting-scene
        // eligibility to an abort before the irreversible dispatch.
        assert!(source.cancel_planned(MANIFEST));
        assert!(source.retire_planned_ready(&plan, &chair, 4, &installed).is_none());
        assert!(source.set_waiting_eligible(true, 4) && source.admission_dispatch_allowed(4));
        return;
    }
    let retired = Retirement::from_bytes(
        *source.retire_planned_ready(&plan, &chair, 4, &installed).unwrap().as_bytes(),
    );
    assert!(source.authority_retired && source.seat_live(seat, 4));
    assert!(!source.admission_dispatch_allowed(4) && !source.cancel_planned(MANIFEST));
    assert!(!source.set_waiting_eligible(true, 4));
    // Losing the retirement datagram does not create an alternate proof.
    assert!(!snapshot.verifies_planned(&plan, &Retirement::from_bytes(*prepared.as_bytes())));
    let retry = source.retire_planned(&plan, &chair, 5).unwrap();
    assert!(retry.as_bytes() == retired.as_bytes());
    if fault == PlannedFault::LoseSuccessorAfterRetire {
        assert!(source.release(seat));
        drop(follower);
        assert!(!snapshot.verifies_planned(&plan, &retired));
        source.finish_retired_control();
        assert!(!source.set_waiting_eligible(true, 6) && !source.admission_dispatch_allowed(6));
        return;
    }

    let change = RosterTransition::new(&cohort, &survivors).unwrap();
    let a = chair.vote_transition(&change, 5).unwrap();
    let b = next.vote_transition(&change, 5).unwrap();
    assert!(next.install_transition(change.commit(&[a, b], &[b]).unwrap()));
    let adopted = lease(&survivors, &mut [&mut next], TERM + 1, 1, 6);
    let adopted = snapshot.authorize_planned(
        adopted, &next, &plan, (&prepared, &retired), (8, UTC + 8), &[],
    ).unwrap();
    let mut restored = SecureRendezvous::new_successor(
        dht(), adopted, None, (8, UTC + 8), &mut entropy(13),
    ).unwrap();
    let target = &mut restored.driver;
    assert!(!target.admission_dispatch_allowed(8));
    assert!(target.activate_planned(MANIFEST, &[], 8));
    assert!(!target.activate_planned(MANIFEST, &[], 8));
    assert!(!target.admission_dispatch_allowed(8));
    assert!(target.set_waiting_eligible(true, 8) && target.admission_dispatch_allowed(8));
    // No completion ACK reaches the old worker. It remains fenced even
    // after its receipt replay window expires.
    assert!(source.retire_planned(&plan, &chair, retirement_deadline - 1).is_some());
    assert!(source.retire_planned(&plan, &chair, retirement_deadline).is_none());
    assert!(!source.admission_dispatch_allowed(retirement_deadline));
}

/// A host asks for a new code, leaves, and the next host leaves within that minute too (Eden's four players, the fourth
/// change): the code from before the first change must not hold the room back. The room's state has no place for it.
#[test]
fn a_code_from_before_the_last_change_does_not_stop_the_next_one() {
    let _still = crate::secure::clock::StillTime::new();
    let mut source = persistent();
    let host = source.host.as_mut().unwrap();
    host.restore(ROOM, [2; 16], GENERATION, 0, 400_000);
    host.disarm_planned_successor(0, false);
    let mut rotation = source.rotation.take().unwrap();
    let mut arena = source.workspace.take().unwrap();
    let code = RoomCode::parse([b'2'; 8]).unwrap();
    let keys = arena.derive(&code, EpochWindow::at(UTC / 1_000).current).unwrap();
    let primary = source.stage_epoch(&mut rotation, keys, true).unwrap();
    source.workspace = Some(arena);
    rotation.inherited_grace = Some(Box::new(Grace { code, serial: 2, until: 60_000, primary, edge: None }));
    source.rotation = Some(rotation);
    assert!(source.freeze_planned(MANIFEST, 10));
    assert!(source.rotation.as_ref().unwrap().inherited_grace.is_none());
}

#[test]
fn planned_two_to_one_is_single_use_and_no_longer_needs_a_lease() {
    let _still = crate::secure::clock::StillTime::new();
    let mut first = Voter::new(ROOM, [2; 16], &mut entropy(2)).unwrap();
    let mut next = Voter::new(ROOM, [3; 16], &mut entropy(3)).unwrap();
    let old = AuthorityRoster::new(ROOM, GENERATION, &[first.identity(), next.identity()]).unwrap();
    let survivors = AuthorityRoster::new(ROOM, GENERATION + 1, &[next.identity()]).unwrap();
    let plan = PlannedHandover { predecessor: &old, survivors: &survivors, candidate: [3; 16], manifest: MANIFEST };
    let unrelated = PlannedHandover { manifest: [91; 32], ..plan };
    assert!(first.register(&old) && next.register(&old));

    let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    peer.set_nonblocking(true).unwrap();
    let std::net::SocketAddr::V4(peer_addr) = peer.local_addr().unwrap() else { unreachable!() };
    let mut source = persistent();
    let host = source.host.as_mut().unwrap();
    host.restore(ROOM, [2; 16], GENERATION, 0, 40_000);
    let grant = Grant {
        room: ROOM, member: [3; 16], coordinator_generation: TERM, roster_generation: GENERATION - 1, capacity: 4,
        transfer_policy: Default::default(),
    };
    let mut control = MemberControl::new(grant, &[7; 32], MemberSide::Coordinator);
    let seat = host.restore_active(peer_addr, grant.member, &mut control).unwrap();
    host.seed_cohort(old.fingerprint(), first.identity().verification_key);
    host.disarm_planned_successor(0, false);
    source.rotation.as_mut().unwrap().display_until = Some(30_000);
    let mut rotation = source.rotation.take().unwrap();
    let mut arena = source.workspace.take().unwrap();
    let previous_code = RoomCode::parse([b'2'; 8]).unwrap();
    let previous_keys = arena.derive(&previous_code, EpochWindow::at(UTC / 1_000).current).unwrap();
    let previous_epoch = source.stage_epoch(&mut rotation, previous_keys, true).unwrap();
    source.workspace = Some(arena);
    rotation.grace = Some(Grace { code: previous_code, serial: 2, until: 15_000, primary: previous_epoch, edge: None });
    source.rotation = Some(rotation);

    // A cancelled attempt revokes its callbacks and leaves the ordinary host.
    assert!(source.freeze_planned([90; 32], 0));
    assert!(!source.admission_dispatch_allowed(0));
    assert!(source.cancel_planned([90; 32]));
    assert!(!source.admission_dispatch_allowed(0));
    assert!(source.set_waiting_eligible(true, 0));
    assert!(source.admission_dispatch_allowed(0));
    assert!(source.freeze_planned(MANIFEST, 0));
    assert!(!source.cancel_planned([90; 32]));

    let old_lease = lease(&old, &mut [&mut first, &mut next], TERM, 1, 0);
    assert!(source.install_authority(old_lease, 2));
    let mut ids = [[0; 16]; 8];
    ids[0] = [2; 16];
    ids[1] = [3; 16];
    let roster = Roster::new(GENERATION, [2; 16], ids).unwrap();
    let snapshot = source.migration_snapshot(&roster, routes(), UTC + 2, 2).unwrap();
    let PlannedAdmission::Frozen(frozen) = &mut source.planned_admission else { unreachable!() };
    frozen.snapshot = Some(Box::new(snapshot));

    assert!(source.retire_planned(&plan, &first, 3).is_none());
    let prepared = *source.prepare_planned(&plan, &first, 3).unwrap().as_bytes();
    assert!(source.prepare_planned(&unrelated, &first, 3).is_none());
    assert_eq!(*source.prepare_planned(&plan, &first, 3).unwrap().as_bytes(), prepared);
    let window = EpochWindow::at(UTC / 1_000);
    let hello = Context::fresh(window.current, [4; 16]).packet(Message::Hello, &source.current.room_tag());
    let mut installed = source.planned_survivors(&plan, &first, 4).unwrap();
    assert!(source.retire_planned_ready(&plan, &first, 4, &installed).is_none());
    assert!(source.retire_planned(&plan, &first, 4).is_none());
    assert!(!source.retire_coordinator(TERM, 4));
    assert!(source.seat_live(seat, 4));

    let mut follower = MemberControl::new(grant, &[7; 32], MemberSide::Member);
    let mut wire = [0; 544];
    let len = control.seal_roster(roster, &mut wire).unwrap();
    assert!(follower.open_roster(&wire[..len]).is_some());
    let mut report = [0; 72];
    let mut workspace = [0; 72];
    let transfer: [u8; 32] = prepared[32..64].try_into().unwrap();
    let len = crate::secure::shadow_control::installed_report(transfer, [42; 32], &mut report).unwrap();
    let len = follower.seal_authority_message(&report[..len], &mut wire).unwrap();
    assert!(control.accept_installed_survivor(&wire[..len], &mut installed, &mut workspace));
    assert!(!control.accept_installed_survivor(&wire[..len], &mut installed, &mut workspace));
    let retired = *source.retire_planned_ready(&plan, &first, 4, &installed).unwrap().as_bytes();
    assert!(source.retire_planned(&unrelated, &first, 4).is_none());
    assert_eq!(*source.retire_planned(&plan, &first, 5).unwrap().as_bytes(), retired);
    assert!(!source.cancel_planned(MANIFEST) && !source.freeze_planned([91; 32], 5));
    assert!(!source.admission_dispatch_allowed(5));
    assert_eq!(source.retired_control_until(), Some(PLANNED_TRANSFER_MS));
    assert!(source.retire_planned(&plan, &first, PLANNED_TRANSFER_MS).is_none());
    assert!(source.retired_control_until().is_none());
    assert!(source.retire_planned(&plan, &first, 5).is_none());
    source.finish_retired_control();
    assert!(source.retired_control_until().is_none());
    assert!(source.retire_planned(&plan, &first, 5).is_none());
    assert!(!source.attached(seat, 5));
    source.incoming(peer_addr, &hello, window, 5, &mut entropy(2)).unwrap();
    assert_eq!(peer.recv(&mut [0; PACKET_LEN]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
    assert!(source.seat_live(seat, 5));

    let change = RosterTransition::new(&old, &survivors).unwrap();
    let a = first.vote_transition(&change, 5_002).unwrap();
    let b = next.vote_transition(&change, 5_002).unwrap();
    assert!(change.commit(&[b], &[b]).is_none());
    assert!(next.install_transition(change.commit(&[a, b], &[b]).unwrap()));
    let new_lease = lease(&survivors, &mut [&mut next], TERM + 1, 1, 5_003);

    // The separate control tests cover opening/binding the authenticated
    // snapshot. Here an adapter-owned lifetime stands in for that live control.
    let live_control = Arc::new(());
    assert!(source.migration_snapshot(&roster, routes(), UTC + 2, 2).is_none());
    let field_snapshot = MigrationState::new((ROOM, TERM, GENERATION), 4,
        Some(crate::secure::migration::MigrationInvite {
            deadline_ms: UTC + 40_000, display_until_ms: UTC + 30_000,
            current: RoomCode::parse([b'1'; 8]).unwrap(),
            previous: Some((RoomCode::parse([b'2'; 8]).unwrap(), UTC + 15_000)),
        }), routes()).unwrap();
    assert!(field_snapshot.live_invite(UTC + 30_000, 0).is_none());
    assert!(field_snapshot.live_invite(UTC + 30_000, GRACE_MS).is_some());
    assert!(field_snapshot.live_invite(UTC + 39_999, GRACE_MS).is_some());
    assert!(field_snapshot.live_invite(UTC + 40_000, GRACE_MS).is_none());
    let mut snapshot = MigrationState::decode(&field_snapshot.encode()).unwrap();
    snapshot.bind_cohort(old.fingerprint(), Arc::downgrade(&live_control));
    snapshot.planned_chair = Some([2; 16]);
    let prepared = crate::secure::planned_handover::Preparation::from_bytes(prepared);
    let retired = Retirement::from_bytes(retired);
    assert!(snapshot.verifies_preparation(&plan, &prepared));
    assert!(snapshot.verifies_planned(&plan, &retired));
    assert!(!snapshot.verifies_planned(&plan, &Retirement::from_bytes([0; crate::secure::planned_handover::RETIREMENT_BYTES])));
    assert!(!snapshot.verifies_preparation(&unrelated, &prepared));
    assert!(!snapshot.verifies_planned(&plan, &Retirement::from_bytes(*prepared.as_bytes())));

    let graph = crate::secure::reachability::Reachability::new(&roster, [0; 8], 1 << 1).unwrap();
    let cohorts = [&old, &old, &survivors];
    let sealed = crate::secure::planned_handover::Manifest::build(
        &snapshot, cohorts, &roster, graph, 0, [43; 16],
    ).unwrap();
    let scoped = sealed.plan(&old, &survivors).unwrap();
    let attestation = crate::secure::planned_handover::Preparation::sign(
        scoped.retirement_body(&snapshot, &first).unwrap(), &first,
    );
    let mut frame = [0; crate::secure::planned_handover::PREPARE_MESSAGE_BYTES];
    sealed.encode(&attestation, &mut frame).unwrap();
    assert!(crate::secure::planned_handover::Manifest::verify(&frame, &snapshot, cohorts, &roster, 0).is_some());
    assert!(crate::secure::planned_handover::Manifest::verify(&frame, &snapshot, cohorts, &roster, 1).is_none());
    frame[216] ^= 1 << 1;
    assert!(crate::secure::planned_handover::Manifest::verify(&frame, &snapshot, cohorts, &roster, 0).is_none());
    let authorized = snapshot.authorize_planned(
        new_lease, &next, &plan, (&prepared, &retired), (5_005, UTC + 5_005), &[],
    ).unwrap();
    let mut target = SecureRendezvous::new_successor(
        dht(), authorized, None, (5_005, UTC + 5_005), &mut entropy(19),
    ).unwrap().driver;
    assert!(matches!(target.code_display(), CodeDisplay::Inactive));
    // A standby occupancy read must not erase the live cookie before activation.
    assert_eq!(target.host.as_mut().unwrap().tick(5_006), Availability::Open);
    assert!(!target.admission_dispatch_allowed(5_006));
    assert!(!target.activate_planned([90; 32], &[], 5_006));
    assert!(target.activate_planned(MANIFEST, &[], 5_006));
    assert!(!target.activate_planned(MANIFEST, &[], 5_006));
    assert!(!target.admission_dispatch_allowed(5_006));
    assert!(target.set_waiting_eligible(true, 5_006));
    let rotation = target.rotation.as_deref().unwrap();
    let invites = |at| SecureRendezvous::host_invites(
        Some(rotation), &target.current, window.current, window, at,
    );
    assert_eq!(invites(14_999).iter().flatten().count(), 2);
    assert_eq!(invites(15_000).iter().flatten().count(), 1);
    assert_eq!(invites(40_000).iter().flatten().count(), 0);
    assert!(target.admission_dispatch_allowed(20_000));
    assert!(target.authority_lease.is_none());
    // Keep inherited grace intact until the first fresh publication is ready.
    assert!(!target.freeze_planned([92; 32], 20_000));
    assert!(target.admission_dispatch_allowed(20_001));

    // Run a second transfer after ordinary expiry and reopening. Model a
    // committed replacement seat through the same restore binding, then
    // advance the prior single-voter certificate to the new live cohort.
    let later = 610_000;
    let utc = UTC + later;
    target.tick(utc / 1_000, later, &mut entropy(20)).unwrap();
    assert!(target.automatic_reopen_due(later));
    let work = target.begin_reopen(utc / 1_000, later, &mut entropy(21)).unwrap().unwrap();
    assert!(target.finish_reopen(work.run(), utc / 1_000, later + 1, &mut entropy(22)).unwrap());
    let mut last = Voter::new(ROOM, [4; 16], &mut entropy(4)).unwrap();
    let membership = AuthorityRoster::new(
        ROOM, GENERATION + 2, &[next.identity(), last.identity()],
    ).unwrap();
    let advance = RosterTransition::new(&survivors, &membership).unwrap();
    let a = next.vote_transition(&advance, later + 1).unwrap();
    let b = last.vote_transition(&advance, later + 1).unwrap();
    assert!(advance.commit(&[b], &[a, b]).is_none());
    let certified = advance.commit(&[a], &[a, b]).unwrap();
    assert!(next.install_transition(certified) && last.install_transition(certified));
    let host = target.host.as_mut().unwrap();
    host.restore(ROOM, [3; 16], GENERATION + 2, later + 1, later + 60_000);
    let replacement = Grant {
        member: [4; 16], coordinator_generation: TERM + 1, roster_generation: GENERATION + 1, ..grant
    };
    let mut newcomer = MemberControl::new(replacement, &[8; 32], MemberSide::Coordinator);
    let returned = host.restore_active(peer_addr, [4; 16], &mut newcomer).unwrap();
    host.seed_cohort(membership.fingerprint(), next.identity().verification_key);
    host.disarm_planned_successor(0, false);
    let mut ids = [[0; 16]; 8];
    ids[0] = [3; 16];
    ids[1] = [4; 16];
    let roster = Roster::new(GENERATION + 2, [3; 16], ids).unwrap();
    let mut map = [None; 8];
    for (slot, index) in map.iter_mut().zip(3..=4) {
        *slot = Some(MemberRoute { member: [index; 16], virtual_ip: fixture_addr(index) });
    }
    let last_cohort = AuthorityRoster::new(ROOM, GENERATION + 3, &[last.identity()]).unwrap();
    let final_plan = PlannedHandover {
        predecessor: &membership, survivors: &last_cohort, candidate: [4; 16], manifest: [92; 32],
    };
    assert!(target.freeze_planned(final_plan.manifest, later + 2));
    let second_lease = lease(&membership, &mut [&mut next, &mut last], TERM + 1, 2, later + 2);
    assert!(target.install_authority(second_lease, later + 4));
    let mut second_snapshot = target.migration_snapshot(&roster, map, utc + 4, later + 4).unwrap();
    second_snapshot.bind_cohort(membership.fingerprint(), Arc::downgrade(&live_control));
    second_snapshot.planned_chair = Some([3; 16]);
    let PlannedAdmission::Frozen(frozen) = &mut target.planned_admission else { unreachable!() };
    frozen.snapshot = Some(Box::new(MigrationState::decode(&second_snapshot.encode()).unwrap()));
    let prepared = crate::secure::planned_handover::Preparation::from_bytes(
        *target.prepare_planned(&final_plan, &next, later + 4).unwrap().as_bytes(),
    );
    assert!(target.retire_planned(&final_plan, &next, later + 5).is_none());
    assert!(target.retire_planned_ready(&final_plan, &next, later + 5, &installed).is_none());
    let mut second = target.planned_survivors(&final_plan, &next, later + 5).unwrap();
    let mut replacement_control = MemberControl::new(replacement, &[8; 32], MemberSide::Member);
    let len = newcomer.seal_roster(roster, &mut wire).unwrap();
    assert!(replacement_control.open_roster(&wire[..len]).is_some());
    let digest = prepared.as_bytes()[32..64].try_into().unwrap();
    let len = crate::secure::shadow_control::installed_report(digest, [43; 32], &mut report).unwrap();
    let len = replacement_control.seal_authority_message(&report[..len], &mut wire).unwrap();
    assert!(newcomer.accept_installed_survivor(&wire[..len], &mut second, &mut workspace));
    let retired = Retirement::from_bytes(
        *target.retire_planned_ready(&final_plan, &next, later + 5, &second).unwrap().as_bytes(),
    );
    assert!(target.seat_live(returned, later + 5));
    target.finish_retired_control();
    assert!(target.retire_planned(&final_plan, &next, later + 6).is_none());
    let remove = RosterTransition::new(&membership, &last_cohort).unwrap();
    let vote_at = later + 5_003;
    let a = next.vote_transition(&remove, vote_at).unwrap();
    let b = last.vote_transition(&remove, vote_at).unwrap();
    assert!(last.install_transition(remove.commit(&[a, b], &[b]).unwrap()));
    let final_lease = lease(&last_cohort, &mut [&mut last], TERM + 2, 1, vote_at);
    let final_host = second_snapshot.authorize_planned(
        final_lease, &last, &final_plan, (&prepared, &retired), (vote_at + 2, utc + 5_005), &[],
    ).unwrap();
    let mut final_host = SecureRendezvous::new_successor(
        dht(), final_host, None, (vote_at + 2, utc + 5_005), &mut entropy(23),
    ).unwrap().driver;
    assert_eq!(final_host.host.as_ref().unwrap().coordinator_generation(), TERM + 2);
    assert!(final_host.activate_planned(final_plan.manifest, &[], vote_at + 2));
    assert!(final_host.set_waiting_eligible(true, vote_at + 2));
    assert!(final_host.automatic_reopen_due(vote_at + 2));
}

#[test]
fn expired_admission_reopen_is_coalesced_and_checks_scene_at_dispatch() {
    let _still = crate::secure::clock::StillTime::new();
    let mut worker = persistent();
    assert!(worker.set_waiting_eligible(false, 1));
    assert!(!worker.automatic_reopen_due(600_001));
    assert!(worker.set_waiting_eligible(true, 600_001));
    assert!(worker.automatic_reopen_due(600_001));
    let job = worker.begin_reopen(UTC / 1_000, 600_001, &mut entropy(13)).unwrap().unwrap();
    assert!(!worker.automatic_reopen_due(600_001));
    assert!(worker.set_waiting_eligible(false, 600_002));
    assert!(worker.begin_reopen(UTC / 1_000, 600_002, &mut entropy(13)).unwrap().is_none());
    let result = job.run();
    assert!(!worker.finish_reopen(result, UTC / 1_000, 600_003, &mut entropy(13)).unwrap());
    assert!(worker.set_waiting_eligible(true, 600_004));
    assert!(worker.automatic_reopen_due(600_004));
    let job = worker.begin_reopen(UTC / 1_000, 600_004, &mut entropy(14)).unwrap().unwrap();
    assert!(worker.finish_reopen(job.run(), UTC / 1_000, 600_005, &mut entropy(14)).unwrap());
    assert!(!worker.automatic_reopen_due(600_005));
    assert_eq!(worker.availability(600_005), Availability::Open);
    assert!(!worker.automatic_reopen_due(1_200_006));
    assert!(!worker.automatic_reopen_due(1_800_007));
}

#[test]
fn waiting_check_keeps_live_publication_and_consumes_the_entry_edge() {
    let _still = crate::secure::clock::StillTime::new();
    let mut worker = persistent();
    assert!(worker.set_waiting_eligible(false, 1));
    assert!(!worker.admission_dispatch_allowed(2));
    assert!(worker.set_waiting_eligible(true, 3));
    assert!(!worker.automatic_reopen_due(3));
    assert!(worker.advertised && worker.workspace.is_some() && worker.code.is_some());
    assert_eq!(worker.availability(3), Availability::Open);
    worker.update_admission(600_001);
    assert!(!worker.automatic_reopen_due(600_001));
}

#[test]
fn returning_work_cannot_cross_between_room_workers() {
    let _still = crate::secure::clock::StillTime::new();
    let mut retired = persistent();
    let mut current = persistent();
    let now = 600_001;
    let utc = UTC / 1_000;
    let late = retired.begin_reopen(utc, now, &mut entropy(10)).unwrap().unwrap();
    let active = current.begin_reopen(utc, now, &mut entropy(11)).unwrap().unwrap();
    assert_eq!(late.revision, active.revision);
    assert_eq!(late.room, active.room);
    drop(retired);
    assert!(!current.finish_reopen(late.run(), utc, now, &mut entropy(12)).unwrap());
    assert!(current.finish_reopen(active.run(), utc, now, &mut entropy(13)).unwrap());
}

#[test]
fn planned_stay_reproves_former_chair_before_fencing_and_preserves_its_seat() {
    let _still = crate::secure::clock::StillTime::new();
    use crate::secure::{
        member_control::RosterAddresses,
        planned_handover::{Disposition, Manifest, Preparation, PREPARE_MESSAGE_BYTES},
        reachability::{Collection, Reachability},
        shadow_control::{SHADOW_FRAME_BYTES, ShadowPhase, installed_report},
    };

    let mut source = persistent();
    let mut chair = Voter::new(ROOM, [2; 16], &mut entropy(2)).unwrap();
    let mut next = Voter::new(ROOM, [3; 16], &mut entropy(3)).unwrap();
    let voters = [chair.identity(), next.identity()];
    let old = AuthorityRoster::new(ROOM, GENERATION, &voters).unwrap();
    let survivors = AuthorityRoster::new(ROOM, GENERATION + 1, &voters).unwrap();
    let grant = Grant {
        room: ROOM, member: voters[1].member, coordinator_generation: TERM,
        roster_generation: GENERATION - 1, capacity: 4,
        transfer_policy: Default::default(),
    };
    let mut hub = MemberControl::new(grant, &[7; 32], MemberSide::Coordinator);
    let mut guest = MemberControl::new(grant, &[7; 32], MemberSide::Member);
    let host = source.host.as_mut().unwrap();
    host.restore(ROOM, voters[0].member, GENERATION, 0, 40_000);
    assert!(host.set_coordinator_generation(TERM));
    let chair_endpoint = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 20_002);
    let next_endpoint = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 20_003);
    let old_seat = host.restore_active(next_endpoint, voters[1].member, &mut hub).unwrap();

    let mut names = [[0; 16]; 8];
    let mut addresses = [Ipv4Addr::UNSPECIFIED; 8];
    for (index, voter) in voters.iter().enumerate() {
        names[index] = voter.member;
        addresses[index] = fixture_addr(2 + index as u8);
    }
    let roster = Roster::new(GENERATION, voters[0].member, names).unwrap();
    let map = RosterAddresses { generation: GENERATION, addresses };
    let mut wire = [0; 544];
    let len = hub.seal_roster(roster, &mut wire).unwrap();
    assert!(guest.open_roster(&wire[..len]).is_some());
    let len = hub.seal_addresses(map, &mut wire).unwrap();
    assert!(guest.open_addresses(&wire[..len]).is_some());
    let len = guest.seal_voter_key(&next, &mut wire).unwrap();
    assert!(hub.open_voter_key(&wire[..len]) == Some(voters[1]));

    // Same connection, different frozen attempt. The abandoned proof cannot
    // emit a probe or fulfill an installation in the later attempt.
    let mut abandoned = None;
    let graph = Reachability::new(&roster, [0; 8], 1 << 1).unwrap();
    let cohorts = [&old, &old, &survivors];
    for index in 0u8..2 {
        let now = u64::from(index) * 10;
        let nonce = [11 + index; 16];
        let anchor = Manifest::freeze_anchor(nonce);
        assert!(source.freeze_planned(anchor, now));
        let len = source.seal_planned_voter_roster(&mut hub, &old, &chair, now, &mut wire).unwrap();
        let opened = guest.open_voter_roster(&next, &wire[..len]).unwrap();
        assert!(chair.register_planned(&old) && next.register_planned(&opened));
        let len = source.seal_live_migration(&mut hub, UTC + now, now, &mut wire).unwrap();
        let snapshot = guest.open_migration(&wire[..len]).unwrap();
        let collection = Collection { room: ROOM, term: TERM, roster_generation: GENERATION, nonce };
        let manifest = source.seal_frozen_manifest(collection, cohorts, &roster, graph, 0).unwrap();
        assert_eq!(manifest.as_bytes()[257], Disposition::Stay as u8);
        let plan = manifest.plan(&old, &survivors).unwrap();
        let prepared = Preparation::from_bytes(
            *source.prepare_planned(&plan, &chair, now).unwrap().as_bytes(),
        );
        let mut public = [0; PREPARE_MESSAGE_BYTES];
        manifest.encode(&prepared, &mut public).unwrap();
        assert!(Manifest::verify(&public, &snapshot, cohorts, &roster, 0).is_some());
        public[257] = Disposition::Leave as u8;
        assert!(Manifest::verify(&public, &snapshot, cohorts, &roster, 0).is_none());
        let mut a = source.begin_former_chair(&mut hub, &plan, &prepared, now, &mut entropy(8)).unwrap();
        let mut b = snapshot.begin_former_chair(&mut guest, &plan, &prepared, now, &mut entropy(9)).unwrap();
        assert!(source.begin_former_chair(&mut hub, &plan, &prepared, now, &mut entropy(8)).is_none());
        assert!(a.shadow(now).is_none() && b.shadow(now).is_none());
        let probe = a.probe(now + 1).unwrap();
        if index == 0 {
            assert!(source.cancel_planned(plan.manifest));
            assert!(a.probe(now + 1).is_none());
            assert!(source.set_waiting_eligible(true, now + 1));
            assert!(source.admission_dispatch_allowed(now + 1));
            abandoned = Some(probe);
            continue;
        }
        assert!(b.receive(chair_endpoint, &abandoned.unwrap(), now + 1).is_none());
        let answer = b.receive(chair_endpoint, &probe, now + 1).unwrap().reply.unwrap();
        let confirm = a.receive(next_endpoint, &answer, now + 2).unwrap().reply.unwrap();
        let finish = b.receive(chair_endpoint, &confirm, now + 3).unwrap().reply.unwrap();
        a.receive(next_endpoint, &finish, now + 4).unwrap();
        assert_eq!(a.endpoint(now + 4), Some(next_endpoint));
        assert_eq!(b.endpoint(now + 4), Some(chair_endpoint));

        let mut a_leg = a.shadow(now + 4).unwrap();
        let mut b_leg = b.shadow(now + 4).unwrap();
        assert!(a.shadow(now + 4).is_none() && b.shadow(now + 4).is_none());
        let mut retained = source.prepare_staying_pairs(&plan, now + 4).unwrap();
        assert!(!source.commit_staying_pairs(&mut retained, now + 4));
        let mut installed = source.planned_survivors(&plan, &chair, now + 4).unwrap();
        let mut report = [0; 72];
        let mut workspace = [0; 72];
        let len = installed_report(prepared.as_bytes()[32..64].try_into().unwrap(), [4; 32], &mut report).unwrap();
        let len = guest.seal_authority_message(&report[..len], &mut wire).unwrap();
        assert!(hub.accept_installed_survivor(&wire[..len], &mut installed, &mut workspace));
        assert!(source.retire_planned_staying(&plan, &chair, now + 4, &installed, &a_leg).is_none());
        for (phase, boundary) in [(ShadowPhase::Ready, [0; 32]), (ShadowPhase::Installed, [4; 32])] {
            let mut a_frame = [0; SHADOW_FRAME_BYTES];
            let mut b_frame = [0; SHADOW_FRAME_BYTES];
            a_leg.seal(phase, boundary, &mut a_frame).unwrap();
            b_leg.seal(phase, boundary, &mut b_frame).unwrap();
            assert!(a_leg.queued(phase) && b_leg.queued(phase));
            assert!(a_leg.open(phase, boundary, &b_frame));
            assert!(b_leg.open(phase, boundary, &a_frame));
        }
        assert!(source.retire_planned_ready(&plan, &chair, now + 4, &installed).is_none());
        let retired = Retirement::from_bytes(
            *source.retire_planned_staying(&plan, &chair, now + 4, &installed, &a_leg)
                .unwrap().as_bytes(),
        );
        assert!(source.authority_retired && source.seat_live(old_seat, now + 4));
        assert!(!source.admission_dispatch_allowed(now + 4) && !source.cancel_planned(plan.manifest));
        assert!(source.commit_staying_pairs(&mut retained, now + 4));
        assert!(!source.commit_staying_pairs(&mut retained, now + 4));

        let transition = RosterTransition::new(&old, &survivors).unwrap();
        let joint = [
            chair.vote_transition(&transition, now + 5).unwrap(),
            next.vote_transition(&transition, now + 5).unwrap(),
        ];
        let joint = transition.commit(&joint, &joint).unwrap();
        assert!(chair.install_transition(joint) && next.install_transition(joint));
        let attempt = LeaseAttempt::begin(&survivors, &next, TERM + 1, 1, now + 6, &mut entropy(16)).unwrap();
        let request = attempt.request();
        let votes = [
            chair.vote(&survivors, request, now + 7).unwrap(),
            next.vote(&survivors, request, now + 7).unwrap(),
        ];
        let lease = attempt.finish(&survivors, &votes, now + 8).unwrap();
        let ready = snapshot.authorize_staged(lease, &next, &plan, (&prepared, &retired),
            (now + 9, UTC + now + 9), &[&b_leg]).unwrap();
        let mut restored = SecureRendezvous::new_successor(
            dht(), ready, None, (now + 9, UTC + now + 9), &mut entropy(14),
        ).unwrap();
        let seat = restored.seats[0].as_mut().unwrap();
        assert_eq!(seat.route.member.member, voters[0].member);
        assert_eq!(seat.route.member.virtual_ip, addresses[0]);
        assert_eq!(seat.route.endpoint, chair_endpoint);
        assert!(!restored.driver.admission_dispatch_allowed(now + 9));
        assert!(source.follow_former_chair(&mut chair, &plan, (request, &votes[..1]), now + 9, &a_leg).is_none());
        let mut regular = source.follow_former_chair(&mut chair, &plan, (request, &votes), now + 9, &a_leg).unwrap();
        assert!(source.follow_former_chair(&mut chair, &plan, (request, &votes), now + 9, &a_leg).is_none());
        assert_eq!(regular.grant(), seat.route.control.grant());
        assert!(restored.driver.activate_planned(plan.manifest, &[seat.seat], now + 9));
        assert!(restored.driver.set_waiting_eligible(true, now + 9));
        assert!(restored.driver.admission_dispatch_allowed(now + 9));
        source.finish_retired_control();
        assert!(!source.admission_dispatch_allowed(now + 9));
        let restored_roster = Roster::new(GENERATION + 1, voters[1].member, names).unwrap();
        let len = seat.route.control.seal_roster(restored_roster, &mut wire).unwrap();
        assert!(regular.open_roster(&wire[..len]).is_some());
    }
}


#[test]
fn staying_chair_uses_a_proved_participant_relay_or_keeps_the_room() {
    let _still = crate::secure::clock::StillTime::new();
    for failure in [None, Some(StayRelayFailure::LegLost), Some(StayRelayFailure::ConsentRevoked), Some(StayRelayFailure::Expired)] {
        staying_chair_relay_fixture(failure);
    }
}

enum StayRelayFailure {
    LegLost,
    ConsentRevoked,
    Expired,
}

fn staying_chair_relay_fixture(failure: Option<StayRelayFailure>) {
    use crate::secure::{
        member_control::RosterAddresses,
        pair_session::{PairPacket, PairSession},
        pairs::{PairIdentity, Transport},
        planned_handover::{Manifest, Preparation},
        reachability::{Collection, Reachability},
        relay::{AllocationPool, FrameClass, MAX_FRAME, MAX_INNER, Promotion, RelayForwarder, RouteOption, Standby},
        shadow_control::{SHADOW_FRAME_BYTES, ShadowPhase, installed_report},
    };
    use std::sync::Arc;

    let mut source = persistent();
    let mut chair = Voter::new(ROOM, [2; 16], &mut entropy(2)).unwrap();
    let mut next = Voter::new(ROOM, [3; 16], &mut entropy(3)).unwrap();
    let mut helper = Voter::new(ROOM, [4; 16], &mut entropy(4)).unwrap();
    let [a, b, c] = [&chair, &next, &helper].map(|v| v.identity().member);
    let voters = [chair.identity(), next.identity(), helper.identity()];
    let old = AuthorityRoster::new(ROOM, GENERATION, &voters).unwrap();
    let survivors = AuthorityRoster::new(ROOM, GENERATION + 1, &voters).unwrap();
    let names = [a, b, c, [0; 16], [0; 16], [0; 16], [0; 16], [0; 16]];
    let roster = Roster::new(GENERATION, a, names).unwrap();
    let addresses = RosterAddresses { generation: GENERATION, addresses: [
        fixture_addr(2), fixture_addr(3), fixture_addr(4), Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED, Ipv4Addr::UNSPECIFIED,
    ] };
    let [a_ep, b_ep, c_ep] = [2, 3, 4].map(|port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
    let host = source.host.as_mut().unwrap();
    host.restore(ROOM, a, GENERATION, 0, 40_000);
    assert!(host.set_coordinator_generation(TERM));
    let mut wire = [0; 544];
    let mut attach = |voter: &Voter, endpoint| {
        let grant = Grant { room: ROOM, member: voter.identity().member, coordinator_generation: TERM,
            roster_generation: GENERATION - 1, capacity: 4, transfer_policy: Default::default() };
        let key = [grant.member[0]; 32];
        let mut hub = MemberControl::new(grant, &key, MemberSide::Coordinator);
        let member = MemberControl::new(grant, &key, MemberSide::Member);
        host.restore_active(endpoint, grant.member, &mut hub).unwrap();
        (hub, member)
    };
    let (mut b_hub, mut b_member) = attach(&next, b_ep);
    let (mut c_hub, mut c_member) = attach(&helper, c_ep);
    let seats: Vec<_> = host.active_seats();
    for seat in seats {
        host.say(seat, crate::secure::wire::MOVES_AGAIN | crate::secure::wire::HOSTS_EIGHT);
    }
    for (hub, member, voter) in [(&mut b_hub, &mut b_member, &next), (&mut c_hub, &mut c_member, &helper)] {
        let size = hub.seal_roster(roster, &mut wire).unwrap();
        assert_eq!(member.open_roster(&wire[..size]), Some(roster));
        let size = hub.seal_addresses(addresses, &mut wire).unwrap();
        assert_eq!(member.open_addresses(&wire[..size]), Some(addresses));
        let size = member.seal_voter_key(voter, &mut wire).unwrap();
        assert!(hub.open_voter_key(&wire[..size]) == Some(voter.identity()));
    }
    let mut pool = AllocationPool::new(roster, ROOM, TERM, 4).unwrap();
    let size = c_member.seal_relay_intent(true, &mut wire).unwrap();
    assert_eq!(pool.record_intent(c_hub.open_relay_intent(&wire[..size]).unwrap()), Some(true));
    let mut distribute = |hub: &mut MemberControl, member: &mut MemberControl| {
        let size = hub.seal_relay_consent(pool.consent(), &mut wire).unwrap();
        member.open_relay_consent(&wire[..size]).unwrap()
    };
    let b_consent = distribute(&mut b_hub, &mut b_member);
    let c_consent = distribute(&mut c_hub, &mut c_member);
    let a_consent = pool.consent();

    let nonce = [21; 16];
    assert!(source.freeze_planned(Manifest::freeze_anchor(nonce), 10));
    for (hub, member, voter) in [(&mut b_hub, &mut b_member, &mut next), (&mut c_hub, &mut c_member, &mut helper)] {
        let size = source.seal_planned_voter_roster(hub, &old, &chair, 10, &mut wire).unwrap();
        let opened = member.open_voter_roster(voter, &wire[..size]).unwrap();
        assert!(voter.register_planned(&opened));
    }
    let mut snapshot_for = |hub: &mut MemberControl, member: &mut MemberControl| {
        let size = source.seal_live_migration(hub, UTC + 10, 10, &mut wire).unwrap();
        member.open_migration(&wire[..size]).unwrap()
    };
    let b_snapshot = snapshot_for(&mut b_hub, &mut b_member);
    let c_snapshot = snapshot_for(&mut c_hub, &mut c_member);
    assert!(chair.register_planned(&old));
    let manifest = source.seal_frozen_manifest(
        Collection { room: ROOM, term: TERM, roster_generation: GENERATION, nonce },
        [&old, &old, &survivors], &roster, Reachability::new(&roster, [0; 8], 1 << 1).unwrap(), 0,
    ).unwrap();
    let plan = manifest.plan(&old, &survivors).unwrap();
    let prepared = Preparation::from_bytes(*source.prepare_planned(&plan, &chair, 11).unwrap().as_bytes());
    let a_standby = source.plan_relay_standby(&plan, &prepared, 11).unwrap();
    let b_standby = Standby::verify(&b_snapshot, &plan, &prepared).unwrap();
    let c_standby = Standby::verify(&c_snapshot, &plan, &prepared).unwrap();

    let pair_life = Arc::new(());
    let identity = PairIdentity { room: ROOM, pair: [8; 16], coordinator_generation: TERM,
        roster_generation: GENERATION, members: [b, c] };
    let [mut b_c, mut c_b] = [b, c].map(|member| PairSession::new(
        identity, member, &[9; 32], member, 100, 100, Arc::downgrade(&pair_life),
    ).unwrap());
    let probe = b_c.probe(12).unwrap();
    let reply = c_b.receive_probe(b_ep, &probe, 12).unwrap().reply.unwrap();
    let confirmation = b_c.receive_probe(c_ep, &reply, 12).unwrap().reply.unwrap();
    let finish = c_b.receive_probe(b_ep, &confirmation, 12).unwrap().reply.unwrap();
    b_c.receive_probe(c_ep, &finish, 12).unwrap();
    let mut switch = |send: &mut PairSession, recv: &mut PairSession| {
        let mut data = [0; 64];
        let size = send.offer_direct(&mut wire).unwrap();
        let PairPacket::AcceptedOffer(offer) = recv.open(Transport::Hub, &wire[..size], &mut data).unwrap()
            else { panic!("switch was not offered") };
        let size = recv.acknowledge_direct(offer, &mut wire).unwrap();
        assert_eq!(send.open(Transport::Hub, &wire[..size], &mut data), Some(PairPacket::DirectActive));
    };
    switch(&mut b_c, &mut c_b);
    switch(&mut c_b, &mut b_c);

    let mut a_proof = source.begin_former_chair(&mut b_hub, &plan, &prepared, 13, &mut entropy(61)).unwrap();
    let mut b_proof = b_snapshot.begin_former_chair(&mut b_member, &plan, &prepared, 13, &mut entropy(62)).unwrap();
    // The chair and the successor never see a packet directly from each other.
    assert!(a_proof.shadow(13).is_none() && b_proof.shadow(13).is_none());
    let options = [RouteOption { relay: c, leg_rtt_ms: [2, 3], spare_bytes_per_second: 16_000 }];
    let slot = pool.allocate_standby([a, b], &options, &a_standby, &mut entropy(63)).unwrap();
    let serial = pool.standby_serial(slot).unwrap();
    let (mut a_path, mut a_c) = pool.begin_staying_chair(
        serial, &a_standby, &mut a_proof, &c_hub, 14, &mut entropy(64),
    ).unwrap();
    assert!(pool.begin_staying_chair(serial, &a_standby, &mut a_proof, &c_hub, 14, &mut entropy(64)).is_none());
    let size = pool.seal_standby(slot, &mut b_hub, &mut wire).unwrap();
    let mut b_path = b_proof.open_relay(&mut b_member, b_consent, &wire[..size], &b_standby, 14, &mut entropy(65)).unwrap();
    let size = pool.seal_standby(slot, &mut c_hub, &mut wire).unwrap();
    let mut forwarder = RelayForwarder::new(c);
    forwarder.set_consent(true);
    forwarder.install_standby(&mut c_member, c_consent, &wire[..size], &c_standby).unwrap();
    let mut c_a = forwarder.begin_admitted_leg(&c_member, &c_standby, 14, &mut entropy(66)).unwrap();
    assert!(a_c.direct_leg(14).is_none() && c_a.direct_leg(14).is_none());
    let probe = a_c.probe(15).unwrap();
    let mut tampered = probe;
    tampered[0] ^= 1;
    assert!(c_a.receive(a_ep, &tampered, 15).is_none());
    let reply = c_a.receive(a_ep, &probe, 15).unwrap().reply.unwrap();
    let confirmation = a_c.receive(c_ep, &reply, 15).unwrap().reply.unwrap();
    let finish = c_a.receive(a_ep, &confirmation, 15).unwrap().reply.unwrap();
    a_c.receive(c_ep, &finish, 15).unwrap();

    let mut outbound = [0; MAX_FRAME];
    let mut forwarded = [0; MAX_FRAME];
    let mut inner = [0; MAX_INNER];
    fn forward(
        forwarder: &mut RelayForwarder, legs: [crate::secure::relay::DirectLeg<'_>; 2],
        (from, to): (SocketAddrV4, SocketAddrV4), (bytes, output): (&[u8], &mut [u8]),
        room: (&Roster, crate::secure::relay::Consent), (shadow, now): (bool, u64),
    ) -> usize {
        let mut scratch = [0; MAX_FRAME];
        assert!(forwarder.receive(room, legs, from, bytes, shadow));
        forwarder.dispatch(room, legs, now, &mut scratch, shadow, |endpoint, frame| {
            assert_eq!(endpoint, to);
            output[..frame.len()].copy_from_slice(frame);
            true
        }).unwrap()
    }
    // Borrow the current witnesses again for each send. The old hub tuple
    // itself has never been accepted as a physical relay leg.
    let c_b_leg = c_b.relay_leg().unwrap();
    let mut size = a_path.prove((&roster, a_consent), a_c.direct_leg(16).unwrap(), 16, &mut outbound).unwrap().1;
    for step in 0..4 {
        let (from, to) = if step % 2 == 0 { (a_ep, b_ep) } else { (b_ep, a_ep) };
        let (path, consent, local) = if to == a_ep {
            (&mut a_path, a_consent, a_c.direct_leg(16).unwrap())
        } else {
            (&mut b_path, b_consent, b_c.relay_leg().unwrap())
        };
        let len = forward(&mut forwarder, [c_a.direct_leg(16).unwrap(), c_b_leg],
            (from, to), (&outbound[..size], &mut forwarded), (&roster, c_consent), (true, 16));
        let response = path.open_proof((&roster, consent), local, (c_ep, &forwarded[..len]), 16, &mut outbound).unwrap();
        if step < 3 { size = response.unwrap(); } else { assert!(response.is_none()); }
    }
    let mut a_shadow = a_proof.shadow_relay(&mut a_path, &roster, a_consent, a_c.direct_leg(17).unwrap(), 17).unwrap();
    let mut b_shadow = b_proof.shadow_relay(&mut b_path, &roster, b_consent, b_c.relay_leg().unwrap(), 17).unwrap();
    assert_eq!(a_shadow.relay_binding(), b_shadow.relay_binding());
    let b_c_route = b_c.successor_route().unwrap();
    let mut b_direct = b_snapshot.prepare_shadow(&plan, &prepared, c, MemberSide::Coordinator, b_c_route).unwrap();
    // The surviving C–B pair is already direct. It uses the ordinary
    // replacement transport; the A–C–B exchange below goes only via EDMR.
    let c_b_route = c_b.successor_route().unwrap();
    let mut c_direct = c_snapshot.prepare_shadow(&plan, &prepared, c, MemberSide::Member, c_b_route).unwrap();
    let boundary = [23; 32];
    for phase in [ShadowPhase::Ready, ShadowPhase::Installed] {
        let mut exchange = |sender: &mut crate::secure::shadow_control::ShadowControl,
                            receiver: &mut crate::secure::shadow_control::ShadowControl| {
            let size = sender.seal(phase, boundary, &mut wire).unwrap();
            assert!(sender.queued(phase) && receiver.open(phase, boundary, &wire[..size]));
        };
        exchange(&mut b_direct, &mut c_direct);
        exchange(&mut c_direct, &mut b_direct);
        for (from, to) in [(a_ep, b_ep), (b_ep, a_ep)] {
            let (send, recv, s_path, r_path, s_leg, r_leg, s_consent, r_consent) = if from == a_ep {
                (&mut a_shadow, &mut b_shadow, &mut a_path, &mut b_path, a_c.direct_leg(17).unwrap(),
                    b_c.relay_leg().unwrap(), a_consent, b_consent)
            } else {
                (&mut b_shadow, &mut a_shadow, &mut b_path, &mut a_path, b_c.relay_leg().unwrap(),
                    a_c.direct_leg(17).unwrap(), b_consent, a_consent)
            };
            let size = send.seal(phase, boundary, &mut wire).unwrap();
            let (_, size) = s_path.wrap_former_control((&roster, s_consent), s_leg, &wire[..size], &mut outbound).unwrap();
            let len = forward(&mut forwarder, [c_a.direct_leg(17).unwrap(), c_b.relay_leg().unwrap()],
                (from, to), (&outbound[..size], &mut forwarded), (&roster, c_consent), (true, 17));
            assert!(send.queued(phase));
            let size = r_path.open_former_control((&roster, r_consent), r_leg, c_ep, &forwarded[..len], &mut inner).unwrap();
            assert!(recv.open(phase, boundary, &inner[..size]));
        }
    }
    let mut installed = source.planned_survivors(&plan, &chair, 18).unwrap();
    let mut report = [0; SHADOW_FRAME_BYTES];
    let mut scratch = [0; SHADOW_FRAME_BYTES];
    for (hub, member) in [(&mut b_hub, &mut b_member), (&mut c_hub, &mut c_member)] {
        let len = installed_report(prepared.as_bytes()[32..64].try_into().unwrap(), boundary, &mut report).unwrap();
        let len = member.seal_authority_message(&report[..len], &mut wire).unwrap();
        assert!(hub.accept_installed_survivor(&wire[..len], &mut installed, &mut scratch));
    }
    if let Some(failure) = failure {
        let mut now = 18;
        match failure {
            StayRelayFailure::Expired => {
                now = 14 + crate::secure::recovery::PROOF_WINDOW_MS;
                assert!(a_c.direct_leg(now - 1).is_some());
                assert!(a_c.direct_leg(now).is_none());
            }
            StayRelayFailure::LegLost => drop(a_c),
            StayRelayFailure::ConsentRevoked => {
                let len = c_member.seal_relay_intent(false, &mut wire).unwrap();
                assert_eq!(pool.record_intent(c_hub.open_relay_intent(&wire[..len]).unwrap()), Some(true));
            }
        }
        assert!(source.retire_planned_staying(&plan, &chair, now, &installed, &a_shadow).is_none());
        assert!(source.cancel_planned(plan.manifest));
        assert!(source.set_waiting_eligible(true, now + 1));
        assert!(source.admission_dispatch_allowed(now + 1));
        return;
    }
    let retired = Retirement::from_bytes(*source.retire_planned_staying(&plan, &chair, 18, &installed, &a_shadow)
        .unwrap().as_bytes());
    assert!(!source.admission_dispatch_allowed(18));
    drop((b_hub, c_hub));
    let transition = RosterTransition::new(&old, &survivors).unwrap();
    let votes = [&mut chair, &mut next, &mut helper].map(|voter| voter.vote_transition(&transition, 19).unwrap());
    for voter in [&mut chair, &mut next, &mut helper] {
        assert!(voter.install_transition(transition.commit(&votes, &votes).unwrap()));
    }
    let attempt = LeaseAttempt::begin(&survivors, &next, TERM + 1, 1, 20, &mut entropy(72)).unwrap();
    let request = attempt.request();
    let votes = [&mut chair, &mut next, &mut helper].map(|voter| voter.vote(&survivors, request, 21).unwrap());
    let cert = (request, votes.as_slice());
    let b_promotion = Promotion::verify(&b_snapshot, &plan, (&prepared, &retired), &mut next, cert, 22).unwrap();
    let c_promotion = Promotion::verify(&c_snapshot, &plan, (&prepared, &retired), &mut helper, cert, 22).unwrap();
    let new_roster = Roster::new(GENERATION + 1, b, names).unwrap();
    let consent = b_promotion.carry_consent((&roster, b_consent), &new_roster, 22).unwrap();
    assert!(b_path.promote(&b_promotion, 22) && forwarder.promote(&c_promotion, 22) && c_a.promote(&c_promotion, 22));
    assert!(source.follow_former_chair(&mut chair, &plan, cert, 22, &a_shadow).is_none());
    let mut a_active = source.follow_former_chair_relay(&mut chair, &plan, cert, 22, &a_shadow, (&mut a_path, &mut a_c)).unwrap();
    source.finish_retired_control();
    let lease = attempt.finish(&survivors, &votes, 22).unwrap();
    let successor = b_snapshot.authorize_staged(
        lease, &next, &plan, (&prepared, &retired), (22, UTC + 22), &[&b_shadow, &b_direct],
    ).unwrap();
    let mut target = SecureRendezvous::new_successor(dht(), successor, None, (22, UTC + 22), &mut entropy(74)).unwrap();
    // What the players said in their joins came over with the room: C said it, the chair that stays never did.
    let next_roster = Roster::new(GENERATION + 1, b, names).unwrap();
    assert_eq!(target.driver.moves_again_mask(&next_roster), 0b100);
    assert_eq!(target.driver.hosts_eight_mask(&next_roster), 0b100);
    let seats = target.seats.iter().flatten().map(|seat| seat.seat).collect::<Vec<_>>();
    assert!(target.driver.activate_planned(plan.manifest, &seats, 22));
    let returned = target.seats.iter_mut().flatten().find(|seat| seat.route.member.member == a).unwrap();
    assert_eq!(returned.route.relay.map(|binding| binding.member), Some(c));
    assert_eq!(returned.route.control.grant(), a_active.grant());
    let mut a_pair = a_path.former_pair(&mut a_active, 22, &mut entropy(75)).unwrap();
    let mut b_pair = b_path.former_pair(&mut returned.route.control, 22, &mut entropy(76)).unwrap();
    assert!(a_path.former_pair(&mut a_active, 22, &mut entropy(75)).is_none());

    let payload = b"connected former chair";
    a_pair.stage_relay_data(payload).unwrap();
    let (_, encrypted) = a_pair.next_relay().unwrap();
    let (_, len) = a_path.wrap_frame(&a_pair, (&new_roster, consent), a_c.direct_leg(23).unwrap(),
        FrameClass::Data, encrypted, &mut outbound).unwrap();
    drop((b_member, c_member));
    let len = forward(&mut forwarder, [c_a.direct_leg(23).unwrap(), c_b.relay_leg().unwrap()],
        (a_ep, b_ep), (&outbound[..len], &mut forwarded), (&new_roster, consent), (false, 23));
    let (class, len) = b_path.open_frame(&b_pair, (&new_roster, consent), b_c.relay_leg().unwrap(),
        c_ep, &forwarded[..len], &mut inner).unwrap();
    assert_eq!(class, FrameClass::Data);
    assert_ne!(&inner[..len], payload);
    assert_eq!(b_pair.open(Transport::Hub, &inner[..len], &mut wire), Some(PairPacket::Data(payload.len())));
    assert_eq!(&wire[..payload.len()], payload);
    drop(a_active);
    assert!(a_pair.stage_relay_data(payload).is_none());
}

struct AdmittedVoter {
    _socket: UdpSocket,
    seat: super::super::SeatId,
    host: Box<MemberControl>,
    member: Box<MemberControl>,
    voter: Voter,
    certification: crate::secure::certification::CertificationMember,
}

fn publish_for_cohort_fixture(room: &mut SecureRendezvous, now: u64) {
    let utc = (UTC + now) / 1_000;
    room.clock.fixed = Some(now);
    room.tick(utc, now, &mut entropy(50)).unwrap();
    if room.automatic_reopen_due(now) {
        let reopen = room.begin_reopen(utc, now, &mut entropy(51)).unwrap().unwrap();
        assert!(room.finish_reopen(reopen.run(), utc, now, &mut entropy(52)).unwrap());
    }
    room.dht.0.fixture_ack(room.routes.main.into(), room.generation);
    room.tick(utc, now, &mut entropy(53)).unwrap();
    assert!(room.admission_dispatch_allowed(now));
    assert!(!room.paused);
    assert!(room.authority_lease.is_none());
}

fn admit_voter(room: &mut SecureRendezvous, now: u64, label: u8) -> AdmittedVoter {
    let source = if cfg!(target_os = "linux") {
        // Separate loopback sources exercise the room-wide burst without
        // intentionally exhausting one source's admission credit.
        let mut octets = Ipv4Addr::LOCALHOST.octets();
        octets[3] = label;
        Ipv4Addr::from(octets)
    } else {
        Ipv4Addr::LOCALHOST
    };
    let socket = UdpSocket::bind((source, 0)).unwrap();
    socket.set_read_timeout(Some(std::time::Duration::from_secs(1))).unwrap();
    let std::net::SocketAddr::V4(peer) = socket.local_addr().unwrap() else { unreachable!() };
    let route = room.bound();
    let window = EpochWindow::at((UTC + now) / 1_000);
    let mut guest = Guest::new(route, &room.current, now, &mut entropy(label + 64)).unwrap();
    let mut wire = [0; 256];
    for _ in 0..2 {
        let sent = *guest.outbound(now).unwrap();
        room.incoming(peer, &sent, window, now, &mut entropy(label)).unwrap();
        let len = socket.recv(&mut wire).unwrap();
        guest.receive(route, &wire[..len], &room.current, now, &mut entropy(label + 64)).unwrap();
    }
    let proof = *guest.outbound(now).unwrap();
    guest.note_sent();
    room.incoming(peer, &proof, window, now, &mut entropy(label)).unwrap();
    for flight in 0..2 {
        let len = socket.recv(&mut wire).unwrap_or_else(|error| {
            panic!("guest fixture label {label}, time {now}, confirm flight {flight}: {error}")
        });
        guest.receive(route, &wire[..len], &room.current, now, &mut entropy(label + 64)).unwrap();
    }
    let mut admitted = guest.take_admitted().unwrap();
    let attach = room.next_attachment().unwrap();
    let challenge = [7; 16];
    let fields = b"cohort fixture attach";
    let proof = admitted.attach_proof(&challenge, fields).unwrap();
    assert!(room.verify_attach(attach.seat, peer, now, &challenge, fields, &proof));
    assert!(room.attached(attach.seat, now));
    let member = admitted.take_member_control().unwrap();
    let grant = member.grant();
    let voter = Voter::new(grant.room, grant.member, &mut entropy(label + 96)).unwrap();
    let host = room.take_seat_control(attach.seat, now).unwrap();
    AdmittedVoter { _socket: socket, seat: attach.seat, host, member, voter, certification: Default::default() }
}

fn sync_live_cohort(
    room: &SecureRendezvous, chair: &Voter, guests: &mut [&mut AdmittedVoter],
) -> AuthorityRoster {
    use crate::secure::member_control::RosterAddresses;
    let mut keys = vec![chair.identity()];
    keys.extend(guests.iter().map(|guest| guest.voter.identity()));
    keys.sort_by_key(|key| key.member);
    let generation = room.roster_generation().unwrap();
    let room_id = room.host.as_ref().unwrap().room_id();
    if guests.is_empty() {
        return AuthorityRoster::new(room_id, generation.max(1), &keys).unwrap();
    }
    let mut members = [[0; 16]; 8];
    let mut addresses = [Ipv4Addr::UNSPECIFIED; 8];
    for (index, ((member, ip), key)) in members.iter_mut().zip(&mut addresses).zip(&keys).enumerate() {
        *member = key.member;
        *ip = fixture_addr(index as u8 + 1);
    }
    let roster = Roster::new(generation, chair.identity().member, members).unwrap();
    let map = RosterAddresses { generation, addresses };
    let mut wire = [0; 544];
    for guest in guests {
        let len = guest.host.seal_roster(roster, &mut wire).unwrap();
        assert_eq!(guest.member.open_roster(&wire[..len]), Some(roster));
        let len = guest.host.seal_addresses(map, &mut wire).unwrap();
        assert_eq!(guest.member.open_addresses(&wire[..len]), Some(map));
        if let Some(len) = guest.member.seal_voter_key(&guest.voter, &mut wire) {
            assert!(guest.host.open_voter_key(&wire[..len]) == Some(guest.voter.identity()));
        }
    }
    AuthorityRoster::new(room_id, generation, &keys).unwrap()
}

fn deliver_prior_cohort(guest: &mut AdmittedVoter, prior: &AuthorityRoster) {
    use crate::secure::authority_control::{Message, PAYLOAD_MAX, PRIOR_COHORT};
    let mut body = prior.scope().1.to_be_bytes().to_vec();
    body.push(prior.voters().count() as u8);
    for key in prior.voters() {
        body.extend_from_slice(&key.member);
        body.extend_from_slice(&key.verification_key);
    }
    let mut message = [0; PAYLOAD_MAX];
    let len = Message::encode(PRIOR_COHORT, &body, &mut message).unwrap();
    let mut wire = [0; 544];
    let sealed = guest.host.seal_authority_message(&message[..len], &mut wire).unwrap();
    let mut decoded = [0; PAYLOAD_MAX];
    assert_eq!(guest.member.open_authority_message(&wire[..sealed], &mut decoded), Some(len));
    let opened = Message::decode(&decoded[..len]).unwrap();
    assert_eq!(opened.kind(), PRIOR_COHORT);
    assert_eq!(opened.body(), &body);
}

fn certify_live_cohort(
    room: &mut SecureRendezvous, chair: &mut Voter, guests: &mut [&mut AdmittedVoter],
    prior: Option<&AuthorityRoster>, manifest: [u8; 32], now: u64,
) -> AuthorityRoster {
    let live = sync_live_cohort(room, chair, guests);
    assert!(room.freeze_planned(manifest, now));
    let mut wire = [0; 544];
    for guest in guests.iter_mut() {
        if let Some(old) = prior {
            deliver_prior_cohort(guest, old);
        }
        let len = room.seal_planned_voter_roster(&mut guest.host, &live, chair, now, &mut wire).unwrap();
        let opened = guest.member.open_voter_roster(&guest.voter, &wire[..len]).unwrap();
        assert_eq!(opened.fingerprint(), live.fingerprint());
    }
    if let Some(old) = prior {
        assert!(!chair.register_planned(&live));
        let transition = RosterTransition::new(old, &live).unwrap();
        let chair_vote = chair.vote_transition(&transition, now).unwrap();
        let mut old_votes = vec![chair_vote];
        let mut new_votes = vec![chair_vote];
        for guest in guests.iter_mut() {
            let vote = guest.voter.vote_transition(&transition, now).unwrap();
            if old.find(guest.voter.identity().member).is_some() {
                old_votes.push(vote);
            }
            new_votes.push(vote);
        }
        let joint = transition.commit(&old_votes, &new_votes).unwrap();
        assert!(chair.install_transition(joint));
        for guest in guests {
            assert!(guest.voter.install_transition(joint));
        }
    } else {
        assert!(chair.register_planned(&live));
        for guest in guests {
            assert!(guest.voter.register_planned(&live));
        }
    }
    live
}


#[derive(Default)]
struct CertificationReceipt {
    frames: usize,
    bytes: usize,
    peak_frame: usize,
}

impl CertificationReceipt {
    fn count(&mut self, frame: &[u8]) {
        self.frames += 1;
        self.bytes += frame.len();
        self.peak_frame = self.peak_frame.max(frame.len());
    }
}

fn exchange_certification(
    room: &mut SecureRendezvous, chair: &mut Voter, guests: &mut [&mut AdmittedVoter],
    mut leaving: Option<(&mut AdmittedVoter, super::super::certification::DepartureVote)>,
    now: u64,
) -> CertificationReceipt {
    let mut receipt = CertificationReceipt::default();
    let mut blocked = false;
    for step in 0..12 {
        if room.current_certification().is_some() {
            assert!(blocked);
            return receipt;
        }
        room.poll_certification(chair, now + step);
        for (guest, mut departure) in guests.iter_mut().map(|g| (&mut **g, None))
            .chain(leaving.iter_mut().map(|(g, d)| (&mut **g, Some(d))))
        {
            let mut wire = [0; 544];
            let mut plain = [0; 504];
            let mut scratch = [0; 504];
            let mut accepted = 0;
            let sent = room.send_certification(
                &mut guest.host, departure.as_deref_mut(), now + step, &mut wire, &mut plain,
                &mut scratch, |frame| {
                    if !blocked {
                        blocked = true;
                        return false;
                    }
                    receipt.count(frame);
                    accepted = frame.len();
                    true
                },
            );
            if sent {
                // Planned authority and proactive certification share the
                // channel but trying the other parser cannot spend sequence.
                assert!(guest.member.open_authority_message(&wire[..accepted], &mut scratch).is_none());
                assert!(guest.member.receive_certification(
                    &mut guest.certification, &mut guest.voter, departure.is_some(), now + step,
                    &wire[..accepted], &mut scratch,
                ));
                assert!(!guest.member.receive_certification(
                    &mut guest.certification, &mut guest.voter, departure.is_some(), now + step,
                    &wire[..accepted], &mut scratch,
                ));
            }
            let sent = guest.member.send_certification(
                &mut guest.certification, &mut wire, &mut plain, &mut scratch,
                |frame| {
                    receipt.count(frame);
                    accepted = frame.len();
                    true
                },
            );
            if sent {
                assert!(guest.host.open_authority_message(&wire[..accepted], &mut scratch).is_none());
                // A late response from a non-quorum voter can arrive
                // after the chair already installed the exact certificate.
                // The required votes and installs are checked by convergence
                // to the expected roster, while no response may replay.
                room.receive_certification(
                    &mut guest.host, departure.as_deref(), now + step, &wire[..accepted], &mut scratch,
                );
                assert!(!room.receive_certification(
                    &mut guest.host, departure.as_deref(), now + step, &wire[..accepted], &mut scratch,
                ));
            }
        }
    }
    panic!("cohort did not converge after all reliable controls were serviced")
}

#[test]
fn cancelled_unarmed_proposal_is_not_a_restored_certificate() {
    let _still = crate::secure::clock::StillTime::new();
    let mut room = persistent();
    publish_for_cohort_fixture(&mut room, 0);
    let id = room.certification_genesis_room().unwrap();
    let mut creator = Voter::new(id, [2; 16], &mut entropy(2)).unwrap();
    let mut guest = admit_voter(&mut room, 0, 3);
    assert!(room.certification_genesis_room().is_none());
    let live = sync_live_cohort(&room, &creator, &mut [&mut guest]);
    let anchor = [73; 32];
    assert!(room.freeze_planned(anchor, 1));
    let mut wire = [0; 544];
    assert!(room.seal_planned_voter_roster(&mut guest.host, &live, &creator, 1, &mut wire).is_some());
    assert!(room.cancel_planned(anchor));
    assert!(room.host.as_ref().unwrap().unarmed_cohort().is_some());
    assert!(!room.enable_certification(&mut creator, live));
}

#[test]
fn proactive_certification_does_not_gate_real_admissions_at_capacity() {
    let _still = crate::secure::clock::StillTime::new();
    for capacity in [4, 8] {
        for enabled in [false, true] {
            let mut room = persistent_with_capacity(capacity);
            publish_for_cohort_fixture(&mut room, 0);
            let room_id = room.host.as_ref().unwrap().room_id();
            let mut chair = Voter::new(room_id, [2; 16], &mut entropy(2)).unwrap();
            if enabled {
                let singleton = sync_live_cohort(&room, &chair, &mut []);
                assert!(room.enable_certification(&mut chair, singleton));
            }
            let mut admitted = Vec::new();
            let mut attach_us = Vec::new();
            let mut initial = CertificationReceipt::default();
            let spacing = if cfg!(target_os = "linux") { 20 } else { 10_000 };
            for i in 0..capacity - 1 {
                let now = 100 + u64::from(i) * spacing;
                assert!(room.admission_dispatch_allowed(now));
                let start = std::time::Instant::now();
                admitted.push(admit_voter(&mut room, now, 10 + i));
                attach_us.push(start.elapsed().as_micros());
                if i == 1 && enabled {
                    let first = sync_live_cohort(&room, &chair, &mut admitted.iter_mut().collect::<Vec<_>>());
                    assert!(room.poll_certification(&mut chair, now));
                    assert!(room.current_certification().is_none());
                    assert_eq!(first.voters().count(), 3);
                    // Queue the proposal, but withhold its reply until the
                    // later admissions have delivered the newer live roster.
                    let guest = &mut admitted[0];
                    let mut wire = [0; 544];
                    let mut plain = [0; 504];
                    let mut scratch = [0; 504];
                    for _ in 0..2 {
                        let mut len = 0;
                        assert!(room.send_certification(&mut guest.host, None, now, &mut wire,
                            &mut plain, &mut scratch, |frame| { initial.count(frame); len = frame.len(); true }));
                        assert!(guest.member.receive_certification(&mut guest.certification, &mut guest.voter,
                            false, now, &wire[..len], &mut scratch));
                    }
                }
            }
            let settled = 1_000 + u64::from(capacity - 2) * spacing;
            let departing = settled + 100;
            assert_eq!(room.occupancy(settled).unwrap().members, capacity);
            attach_us.sort_unstable();
            if enabled {
                // The ordinary roster overtakes the first pending certification.
                // No admission waited for its old or new ballot.
                let mut guests: Vec<_> = admitted.iter_mut().collect();
                let target = sync_live_cohort(&room, &chair, &mut guests);
                let joined = exchange_certification(&mut room, &mut chair, &mut guests, None, settled);
                assert_eq!(room.current_certification().unwrap().fingerprint(), target.fingerprint());
                let outgoing = guests.pop().unwrap();
                let previous = room.roster_generation().unwrap();
                let token = room.release_for_certification(outgoing.seat, &outgoing.host, departing).unwrap();
                assert!(room.roster_generation().unwrap() > previous);
                assert!(!room.seat_live(outgoing.seat, departing));
                let remainder = sync_live_cohort(&room, &chair, &mut guests);
                let left = exchange_certification(&mut room, &mut chair, &mut guests,
                    Some((outgoing, token)), departing);
                assert_eq!(room.current_certification().unwrap().fingerprint(), remainder.fingerprint());
                assert!(joined.peak_frame <= 545 && left.peak_frame <= 545);
                println!("R746 cap={capacity} join_frames={} join_bytes={} leave_frames={} leave_bytes={} max_frame={} queued=1",
                    initial.frames + joined.frames, initial.bytes + joined.bytes, left.frames, left.bytes,
                    initial.peak_frame.max(joined.peak_frame).max(left.peak_frame));
            }
            if !enabled {
                let mut guests: Vec<_> = admitted.iter_mut().collect();
                let late = sync_live_cohort(&room, &chair, &mut guests);
                assert!(!room.enable_certification(&mut chair, late));
            }
            println!("R746 cap={capacity} certification={enabled} admissions={} join_attach_median_us={} join_attach_max_us={}",
                attach_us.len(), attach_us[attach_us.len() / 2], attach_us[attach_us.len() - 1]);
        }
    }
}

fn handover_one_guest(
    old: &mut SecureRendezvous, chair: &mut Voter, mut guest: AdmittedVoter,
    prior: Option<&AuthorityRoster>, manifest: [u8; 32], now: u64,
) -> (Box<SecureRendezvous>, Voter, AuthorityRoster) {
    let live = if let Some(installed) = old.current_certification() {
        let (room, generation) = installed.scope();
        let live = AuthorityRoster::new(room, generation, &installed.voters().collect::<Vec<_>>()).unwrap();
        assert!(old.freeze_planned(manifest, now));
        let mut wire = [0; 544];
        let len = old.seal_planned_voter_roster(&mut guest.host, &live, chair, now, &mut wire).unwrap();
        let opened = guest.member.open_voter_roster(&guest.voter, &wire[..len]).unwrap();
        assert_eq!(opened.fingerprint(), live.fingerprint());
        live
    } else {
        certify_live_cohort(old, chair, &mut [&mut guest], prior, manifest, now)
    };
    let successors = AuthorityRoster::new(live.scope().0, live.generation() + 1, &[guest.voter.identity()]).unwrap();
    let plan = PlannedHandover {
        predecessor: &live, survivors: &successors, candidate: guest.voter.identity().member, manifest,
    };
    let mut wire = [0; 544];
    let len = old.seal_live_migration(&mut guest.host, UTC + now, now, &mut wire).unwrap();
    let snapshot = guest.member.open_migration(&wire[..len]).unwrap();
    let prepared = crate::secure::planned_handover::Preparation::from_bytes(
        *old.prepare_planned(&plan, chair, now).unwrap().as_bytes(),
    );
    let mut installed = old.planned_survivors(&plan, chair, now).unwrap();
    let mut report = [0; 72];
    let boundary = prepared.as_bytes()[32..64].try_into().unwrap();
    let len = crate::secure::shadow_control::installed_report(boundary, boundary, &mut report).unwrap();
    let len = guest.member.seal_authority_message(&report[..len], &mut wire).unwrap();
    assert!(guest.host.accept_installed_survivor(&wire[..len], &mut installed, &mut [0; 72]));
    let retirement = Retirement::from_bytes(
        *old.retire_planned_ready(&plan, chair, now, &installed).unwrap().as_bytes(),
    );
    assert!(!old.admission_dispatch_allowed(now));
    let transfer = RosterTransition::new(&live, &successors).unwrap();
    let old_chair = chair.vote_transition(&transfer, now + 1).unwrap();
    let new_chair = guest.voter.vote_transition(&transfer, now + 1).unwrap();
    assert!(guest.voter.install_transition(transfer.commit(&[old_chair, new_chair], &[new_chair]).unwrap()));
    let next_lease = lease(&successors, &mut [&mut guest.voter], snapshot.scope().1 + 1, 1, now + 2);
    let ready = snapshot.authorize_planned(
        next_lease, &guest.voter, &plan, (&prepared, &retirement), (now + 4, UTC + now + 4), &[],
    ).unwrap();
    let mut successor = SecureRendezvous::new_successor(
        dht(), ready, None, (now + 4, UTC + now + 4), &mut entropy(55),
    ).unwrap().driver;
    successor.clock.fixed = Some(now + 4);
    assert!(successor.activate_planned(manifest, &[], now + 4));
    assert!(successor.set_waiting_eligible(true, now + 4));
    assert!(successor.authority_lease.is_none());
    assert!(!old.admission_dispatch_allowed(now + 4));
    (successor, guest.voter, successors)
}

#[test]
fn planned_successor_admits_then_transfers_again_after_certified_churn() {
    let _still = crate::secure::clock::StillTime::new();
    for leave in [false, true] {
        let mut first = persistent();
        publish_for_cohort_fixture(&mut first, 0);
        let room = first.host.as_ref().unwrap().room_id();
        let mut creator = Voter::new(room, [2; 16], &mut entropy(2)).unwrap();
        let b = admit_voter(&mut first, 0, 3);
        let (mut second, mut successor, singleton) = handover_one_guest(
            &mut first, &mut creator, b, None, [41; 32], 1,
        );
        let now = 610_000;
        publish_for_cohort_fixture(&mut second, now);
        let mut c = admit_voter(&mut second, now, 4);
        let expanded = if leave {
            let mut outgoing = admit_voter(&mut second, now + 1, 6);
            let current = certify_live_cohort(
                &mut second, &mut successor, &mut [&mut c, &mut outgoing],
                Some(&singleton), [42; 32], now + 2,
            );
            assert!(second.cancel_planned([42; 32]));
            assert!(second.release(outgoing.seat));
            assert!(second.set_waiting_eligible(true, now + 3));
            assert!(second.admission_dispatch_allowed(now + 3));
            current
        } else {
            singleton
        };
        let (mut third, next_coordinator, final_cohort) = handover_one_guest(
            &mut second, &mut successor, c, Some(&expanded), [43; 32], now + 4,
        );
        assert_eq!(final_cohort.voters().count(), 1);
        assert_eq!(third.host.as_ref().unwrap().coordinator_member(), Some(next_coordinator.identity().member));
        let again = 1_220_000;
        publish_for_cohort_fixture(&mut third, again);
        let d = admit_voter(&mut third, again, 5);
        assert!(third.seat_live(d.seat, again));
        assert_eq!(third.occupancy(again).unwrap().members, 2);
        assert!(!first.admission_dispatch_allowed(again));
        assert!(!second.admission_dispatch_allowed(again));
        assert!(third.admission_dispatch_allowed(again));
    }
}


#[test]
fn proactive_certification_survives_repeat_planned_transfer_through_real_admission() {
    let _still = crate::secure::clock::StillTime::new();
    let mut first = persistent();
    publish_for_cohort_fixture(&mut first, 0);
    let room = first.host.as_ref().unwrap().room_id();
    let mut creator = Voter::new(room, [2; 16], &mut entropy(2)).unwrap();
    let b = admit_voter(&mut first, 0, 3);
    let (mut second, mut successor, singleton) = handover_one_guest(
        &mut first, &mut creator, b, None, [51; 32], 1,
    );
    assert!(second.enable_certification(&mut successor, singleton));
    let now = 610_000;
    publish_for_cohort_fixture(&mut second, now);
    let mut c = admit_voter(&mut second, now, 4);
    let target = sync_live_cohort(&second, &successor, &mut [&mut c]);
    exchange_certification(&mut second, &mut successor, &mut [&mut c], None, now + 1);
    assert_eq!(second.current_certification().unwrap().fingerprint(), target.fingerprint());
    let (mut third, mut successor, singleton) = handover_one_guest(
        &mut second, &mut successor, c, None, [52; 32], now + 20,
    );
    assert!(third.enable_certification(&mut successor, singleton));
    let now = 1_220_000;
    publish_for_cohort_fixture(&mut third, now);
    let mut d = admit_voter(&mut third, now, 5);
    let target = sync_live_cohort(&third, &successor, &mut [&mut d]);
    exchange_certification(&mut third, &mut successor, &mut [&mut d], None, now + 1);
    assert_eq!(third.current_certification().unwrap().fingerprint(), target.fingerprint());
    assert!(!first.admission_dispatch_allowed(now));
    assert!(!second.admission_dispatch_allowed(now));
    assert!(third.admission_dispatch_allowed(now));
}

struct PrivateRoom {
    worker: Box<SecureRendezvous>,
    voter: Voter,
}

impl PrivateRoom {
    fn new(policy: super::super::TransferPolicy) -> Self {
        let code = RoomCode::parse([b'1'; 8]).unwrap();
        let mut worker = SecureRendezvous::new_host_with_policy(
            dht(), (4, policy), code, None, UTC / 1_000, 0, &mut entropy(11),
        ).unwrap();
        worker.clock.fixed = Some(0);
        let room = worker.certification_genesis_room().unwrap();
        let mut voter = Voter::new(room, [2; 16], &mut entropy(2)).unwrap();
        let genesis = AuthorityRoster::new(room, 1, &[voter.identity()]).unwrap();
        assert!(worker.enable_certification(&mut voter, genesis));
        Self { worker, voter }
    }

    const AFTER_LAST_ADMISSION: u64 = if cfg!(target_os = "linux") { 160 } else { 20_120 };

    fn admit_and_certify(&mut self, now: u64, label: u8) -> [AdmittedVoter; 3] {
        publish_for_cohort_fixture(&mut self.worker, now);
        let spacing = if cfg!(target_os = "linux") { 20 } else { 10_000 };
        let mut a = admit_voter(&mut self.worker, now + 100, label);
        let mut b = admit_voter(&mut self.worker, now + 100 + spacing, label + 1);
        let mut c = admit_voter(&mut self.worker, now + 100 + 2 * spacing, label + 2);
        sync_live_cohort(&self.worker, &self.voter, &mut [&mut a, &mut b, &mut c]);
        exchange_certification(&mut self.worker, &mut self.voter, &mut [&mut a, &mut b, &mut c], None, now + 101 + 2 * spacing);
        assert_eq!(self.worker.current_certification().unwrap().voters().count(), 4);
        [a, b, c]
    }

    fn freeze(&mut self, now: u64) -> Option<[u8; 16]> {
        self.worker.clock.fixed = Some(now);
        self.worker.freeze_private_transfer(&self.voter, now, &mut entropy(19))
    }
}

struct PrivateVisit {
    guest: AdmittedVoter,
    snapshot: MigrationState,
    live: AuthorityRoster,
    next: AuthorityRoster,
    manifest: super::super::planned_handover::Manifest,
    prepared: super::super::planned_handover::Preparation,
    installed: super::super::shadow_control::InstalledSurvivors,
    ballot: super::super::authority::Ballot,
}

impl PrivateVisit {
    fn prepare(source: &mut PrivateRoom, mut guest: AdmittedVoter, stay: bool, now: u64) -> Self {
        use super::super::planned_handover::{Manifest, Preparation, PREPARE_MESSAGE_BYTES};
        use super::super::reachability::{Collection, Reachability};
        let live = if guest.member.migration_binding().is_some_and(|(roster, _)| {
            source.worker.roster_generation() == Some(roster.generation())
        }) {
            source.worker.host.as_ref().unwrap().certification_roster(&source.voter).unwrap()
        } else {
            sync_live_cohort(&source.worker, &source.voter, &mut [&mut guest])
        };
        let prior = source.worker.certified_predecessor().unwrap().clone();
        assert_eq!(prior.voters().count(), 4);
        deliver_prior_cohort(&mut guest, &prior);
        let nonce = source.freeze(now).unwrap();
        let mut wire = [0; 544];
        let len = source.worker.seal_planned_voter_roster(
            &mut guest.host, &live, &source.voter, now, &mut wire,
        ).unwrap();
        assert_eq!(guest.member.open_voter_roster(&guest.voter, &wire[..len]).unwrap().fingerprint(), live.fingerprint());
        let len = source.worker.seal_live_migration(&mut guest.host, UTC + now, now, &mut wire).unwrap();
        assert!(guest.member.open_migration(&wire[..len]).is_none());
        let snapshot = guest.member.open_migration_at(&wire[..len], now).unwrap();
        assert!(snapshot.private_transfer());
        assert!(guest.member.open_migration_at(&wire[..len], now + 1).is_none());
        let (room, term, roster_generation) = snapshot.scope();
        let survivors = live.voters().filter(|voter| stay || voter.member != source.voter.identity().member);
        let next = AuthorityRoster::new(room, roster_generation + 1, &survivors.collect::<Vec<_>>()).unwrap();
        let mut members = [[0; 16]; 8];
        for (slot, member) in members.iter_mut().zip(live.members()) {
            *slot = member;
        }
        let candidate = members.iter().position(|member| *member == guest.voter.identity().member).unwrap();
        let roster = Roster::new(roster_generation, source.voter.identity().member, members).unwrap();
        let graph = Reachability::new(&roster, [0; 8], 1 << candidate).unwrap();
        let collection = Collection { room, term, roster_generation, nonce };
        let cohorts = [&prior, &live, &next];
        let manifest = source.worker.seal_frozen_manifest(collection, cohorts, &roster, graph, 0).unwrap();
        let plan = manifest.plan(&live, &next).unwrap();
        let prepared = Preparation::from_bytes(*source.worker.prepare_planned(&plan, &source.voter, now).unwrap().as_bytes());
        let mut payload = [0; PREPARE_MESSAGE_BYTES];
        assert_eq!(manifest.encode(&prepared, &mut payload), Some(payload.len()));
        assert!(Manifest::verify(&payload, &snapshot, cohorts, &roster, 0).is_some());
        crate::secure_ffi::check_planned_survivors_roster(&payload, &snapshot, roster, &prior, &live, &next);
        let installed = source.worker.planned_survivors(&plan, &source.voter, now).unwrap();
        let ballot = snapshot.vote_private_transfer(&guest.voter, &plan, &prepared, now).unwrap();
        Self { guest, snapshot, live, next, manifest, prepared, installed, ballot }
    }

    fn report_installed(&mut self) {
        let mut report = [0; 72];
        let boundary = self.prepared.as_bytes()[32..64].try_into().unwrap();
        let len = super::super::shadow_control::installed_report(boundary, boundary, &mut report).unwrap();
        let mut frame = [0; 544];
        let len = self.guest.member.seal_authority_message(&report[..len], &mut frame).unwrap();
        assert!(self.guest.host.accept_installed_survivor(&frame[..len], &mut self.installed, &mut [0; 72]));
        assert!(!self.guest.host.accept_installed_survivor(&frame[..len], &mut self.installed, &mut [0; 72]));
    }

    fn retire(&self, source: &mut PrivateRoom, now: u64) -> Option<Retirement> {
        let plan = self.manifest.plan(&self.live, &self.next).unwrap();
        source.worker.retire_private_transfer(&plan, &source.voter, now, &self.installed, None, &[self.ballot])
            .map(|receipt| Retirement::from_bytes(*receipt.as_bytes()))
    }

    fn take_over(&mut self, retired: &Retirement, now: u64) -> Box<SecureRendezvous> {
        let plan = self.manifest.plan(&self.live, &self.next).unwrap();
        let proof = (&self.prepared, retired);
        assert!(self.snapshot.install_private_transfer(&mut self.guest.voter, &plan, proof, &[self.ballot], now));
        let next_lease = lease(&self.next, &mut [&mut self.guest.voter], self.snapshot.scope().1 + 1, 1, now + 1);
        let ready = self.snapshot.authorize_planned(
            next_lease, &self.guest.voter, &plan, proof, (now + 3, UTC + now + 3), &[],
        ).unwrap();
        let mut target = SecureRendezvous::new_successor(dht(), ready, None, (now + 3, UTC + now + 3), &mut entropy(55)).unwrap().driver;
        target.clock.fixed = Some(now + 3);
        assert!(!target.admission_dispatch_allowed(now + 3));
        target
    }
}

#[test]
fn private_transfer_declines_for_strict_policy_and_available_certified_majority() {
    let _still = crate::secure::clock::StillTime::new();
    use super::super::TransferPolicy::{PrivateVoluntary, Strict};
    for policy in [Strict, PrivateVoluntary] {
        let mut source = PrivateRoom::new(policy);
        let [mut guest, graceful, abrupt] = source.admit_and_certify(0, 3);
        let old = source.worker.current_certification().unwrap().clone();
        let now = PrivateRoom::AFTER_LAST_ADMISSION;
        assert!(source.freeze(now).is_none());
        assert!(source.worker.release_for_certification(graceful.seat, &graceful.host, now).is_some());
        assert!(source.worker.release(abrupt.seat));
        assert!(source.freeze(now + 4_999).is_none());
        let live = sync_live_cohort(&source.worker, &source.voter, &mut [&mut guest]);
        assert_ne!(live.fingerprint(), old.fingerprint());
        assert_eq!(source.freeze(now + 5_000).is_some(), policy == PrivateVoluntary);
    }
}

#[test]
fn private_transfer_repeats_a_to_b_to_c_to_rejoining_a_after_real_admissions() {
    let _still = crate::secure::clock::StillTime::new();
    use super::super::TransferPolicy::PrivateVoluntary;
    let mut host = PrivateRoom::new(PrivateVoluntary);
    let original_chair = host.voter.identity().member;
    let mut retired_workers = Vec::new();
    // Each stage starts when the code handed over in the one before has run out: ten minutes after its last admission.
    for (stage, (now, label)) in [(0, 3), (640_000, 6), (1_280_000, 9)].into_iter().enumerate() {
        let [guest, lost_one, lost_two] = host.admit_and_certify(now, label);
        let now = now + PrivateRoom::AFTER_LAST_ADMISSION;
        assert!(host.worker.release(lost_one.seat));
        assert!(host.worker.release(lost_two.seat));
        let mut visit = PrivateVisit::prepare(&mut host, guest, false, now + 20);
        let plan = visit.manifest.plan(&visit.live, &visit.next).unwrap();
        let forged = Retirement::from_bytes(*visit.prepared.as_bytes());
        assert!(!visit.snapshot.install_private_transfer(
            &mut visit.guest.voter, &plan, (&visit.prepared, &forged), &[visit.ballot], now + 20,
        ));
        assert!(visit.retire(&mut host, now + 20).is_none());
        visit.report_installed();
        let plan = visit.manifest.plan(&visit.live, &visit.next).unwrap();
        assert!(host.worker.retire_planned_ready(&plan, &host.voter, now + 20, &visit.installed).is_none());
        assert!(host.worker.retire_private_transfer(&plan, &host.voter, now + 20, &visit.installed, None, &[]).is_none());
        let retired = visit.retire(&mut host, now + 21).unwrap();
        assert!(!host.worker.admission_dispatch_allowed(now + 21));
        assert_eq!(visit.retire(&mut host, now + 22).unwrap().as_bytes(), retired.as_bytes());
        let mut successor = visit.take_over(&retired, now + 23);
        let manifest = visit.manifest.plan(&visit.live, &visit.next).unwrap().manifest;
        assert!(successor.activate_planned(manifest, &[], now + 26));
        assert!(successor.set_waiting_eligible(true, now + 26));
        assert!(successor.admission_dispatch_allowed(now + 26));
        assert!(!successor.activate_planned(manifest, &[], now + 26));
        // A suspend callback alone must revoke the current scene permit.
        successor.suspend_authority(now + 28);
        assert!(!successor.admission_dispatch_allowed(now + 28));
        assert!(successor.set_waiting_eligible(true, now + 29));
        assert!(successor.admission_dispatch_allowed(now + 29));
        assert!(!host.worker.set_waiting_eligible(true, now + 29));
        if stage == 2 {
            // The original player returns by the current code as a new
            // authenticated incarnation. Its old worker cannot resume.
            assert_ne!(visit.guest.voter.identity().member, original_chair);
        }
        assert!(successor.enable_certification(&mut visit.guest.voter, visit.next));
        retired_workers.push(host.worker);
        host = PrivateRoom { worker: successor, voter: visit.guest.voter };
    }
    let now = 1_310_000;
    for mut retired in retired_workers {
        retired.suspend_authority(now);
        assert!(!retired.set_waiting_eligible(true, now + 1));
        assert!(!retired.admission_dispatch_allowed(now + 1));
    }
    assert!(host.worker.admission_dispatch_allowed(now));
}

#[test]
fn private_transfer_faults_respect_the_retirement_fence_and_attempt_lifetime() {
    let _still = crate::secure::clock::StillTime::new();
    use super::super::TransferPolicy::PrivateVoluntary;
    enum Fault { SceneBefore, EdgeBefore, SuspendBefore, LoseControl, LateReceipt, SceneAfter, EdgeAfter, SuspendAfter, Restart }
    for fault in [Fault::SceneBefore, Fault::EdgeBefore, Fault::SuspendBefore, Fault::LoseControl, Fault::LateReceipt,
        Fault::SceneAfter, Fault::EdgeAfter, Fault::SuspendAfter, Fault::Restart] {
        let mut host = PrivateRoom::new(PrivateVoluntary);
        let [guest, first, second] = host.admit_and_certify(0, 3);
        let now = PrivateRoom::AFTER_LAST_ADMISSION;
        assert!(host.worker.release(first.seat) && host.worker.release(second.seat));
        let mut visit = PrivateVisit::prepare(&mut host, guest, false, now + 20);
        visit.report_installed();
        if matches!(fault, Fault::SceneBefore | Fault::EdgeBefore | Fault::SuspendBefore) {
            if matches!(fault, Fault::SceneBefore) {
                assert!(host.worker.pause_admission(now + 21).is_some());
            } else if matches!(fault, Fault::EdgeBefore) {
                assert!(host.worker.set_waiting_eligible(false, now + 21));
            } else {
                host.worker.suspend_authority(now + 21);
            }
            assert!(visit.retire(&mut host, now + 22).is_none());
            assert!(!host.worker.authority_retired);
            assert!(host.worker.set_waiting_eligible(true, now + 22));
            assert!(host.worker.admission_dispatch_allowed(now + 22));
            let retry = PrivateVisit::prepare(&mut host, visit.guest, false, now + 23);
            let old = visit.manifest.plan(&visit.live, &visit.next).unwrap();
            assert!(!visit.snapshot.verifies_preparation(&old, &visit.prepared));
            assert!(!retry.snapshot.verifies_preparation(&old, &visit.prepared));
            continue;
        }
        let receipt = visit.retire(&mut host, now + 21).unwrap();
        match fault {
            Fault::LoseControl => {
                drop(visit.guest.member);
                let plan = visit.manifest.plan(&visit.live, &visit.next).unwrap();
                assert!(!visit.snapshot.install_private_transfer(
                    &mut visit.guest.voter, &plan, (&visit.prepared, &receipt), &[visit.ballot], now + 22,
                ));
            }
            Fault::LateReceipt => {
                let plan = visit.manifest.plan(&visit.live, &visit.next).unwrap();
                assert!(!visit.snapshot.install_private_transfer(
                    &mut visit.guest.voter, &plan, (&visit.prepared, &receipt), &[visit.ballot], now + 20 + PLANNED_TRANSFER_MS,
                ));
                assert!(visit.retire(&mut host, now + 20 + PLANNED_TRANSFER_MS).is_none());
            }
            Fault::SceneAfter | Fault::EdgeAfter | Fault::SuspendAfter | Fault::Restart => {
                let mut target = visit.take_over(&receipt, now + 22);
                let plan = visit.manifest.plan(&visit.live, &visit.next).unwrap();
                if matches!(fault, Fault::Restart) {
                    drop(target);
                    assert!(!visit.snapshot.install_private_transfer(
                        &mut visit.guest.voter, &plan, (&visit.prepared, &receipt), &[visit.ballot], now + 26,
                    ));
                    let code = RoomCode::parse([b'1'; 8]).unwrap();
                    let restarted_host = SecureRendezvous::new_host_with_policy(
                        dht(), (4, PrivateVoluntary), code, None, UTC / 1_000, now + 26, &mut entropy(101),
                    ).unwrap();
                    assert_ne!(restarted_host.certification_genesis_room().unwrap(), visit.guest.voter.room());
                } else {
                    if matches!(fault, Fault::SceneAfter) {
                        assert!(target.pause_admission(now + 26).is_some());
                    } else if matches!(fault, Fault::EdgeAfter) {
                        assert!(target.set_waiting_eligible(false, now + 26));
                    } else {
                        target.suspend_authority(now + 26);
                    }
                    assert!(!target.activate_planned(plan.manifest, &[], now + 27));
                    assert!(!target.admission_dispatch_allowed(now + 27));
                }
            }
            Fault::SceneBefore | Fault::EdgeBefore | Fault::SuspendBefore => unreachable!(),
        }
        host.worker.suspend_authority(now + 28);
        assert!(!host.worker.set_waiting_eligible(true, now + 29));
        assert!(!host.worker.admission_dispatch_allowed(now + 29));
    }
}

#[test]
fn private_staying_requires_both_votes_and_the_reproved_chair_route() {
    let _still = crate::secure::clock::StillTime::new();
    use super::super::{TransferPolicy::PrivateVoluntary, shadow_control::{SHADOW_FRAME_BYTES, ShadowPhase}};
    let mut source = PrivateRoom::new(PrivateVoluntary);
    let [guest, lost_one, lost_two] = source.admit_and_certify(0, 3);
    assert!(source.worker.release(lost_one.seat) && source.worker.release(lost_two.seat));
    let now = PrivateRoom::AFTER_LAST_ADMISSION;
    let mut visit = PrivateVisit::prepare(&mut source, guest, true, now);
    visit.report_installed();
    let plan = visit.manifest.plan(&visit.live, &visit.next).unwrap();
    let ballots = [visit.ballot, source.worker.vote_private_staying(&source.voter, &plan, now).unwrap()];
    assert!(source.worker.retire_private_transfer(
        &plan, &source.voter, now, &visit.installed, None, &ballots,
    ).is_none());
    let mut outgoing = source.worker.begin_former_chair(
        &mut visit.guest.host, &plan, &visit.prepared, now, &mut entropy(202),
    ).unwrap();
    let mut incoming = visit.snapshot.begin_former_chair(
        &mut visit.guest.member, &plan, &visit.prepared, now, &mut entropy(203),
    ).unwrap();
    let a = source.worker.bound();
    let b = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
    let probe = outgoing.probe(now + 1).unwrap();
    let answer = incoming.receive(a, &probe, now + 1).unwrap().reply.unwrap();
    let confirmation = outgoing.receive(b, &answer, now + 2).unwrap().reply.unwrap();
    let finish = incoming.receive(a, &confirmation, now + 3).unwrap().reply.unwrap();
    outgoing.receive(b, &finish, now + 4).unwrap();
    let mut old_leg = outgoing.shadow(now + 4).unwrap();
    let mut new_leg = incoming.shadow(now + 4).unwrap();
    // This former-chair leg uses the admitted control, with no old pair.
    let empty = crate::secure::pair_handover::RetainedPairs::prepare(
        &visit.snapshot, &plan, &visit.prepared,
    ).unwrap();
    let boundary = empty.shadow_boundary(&[]).unwrap();
    assert_eq!(boundary.as_slice(), &visit.prepared.as_bytes()[32..64]);
    for (phase, digest) in [(ShadowPhase::Ready, [0; 32]), (ShadowPhase::Installed, boundary)] {
        let mut outgoing = [0; SHADOW_FRAME_BYTES];
        let mut incoming = [0; SHADOW_FRAME_BYTES];
        old_leg.seal(phase, digest, &mut outgoing).unwrap();
        new_leg.seal(phase, digest, &mut incoming).unwrap();
        assert!(old_leg.queued(phase) && new_leg.queued(phase));
        assert!(old_leg.open(phase, digest, &incoming) && new_leg.open(phase, digest, &outgoing));
    }
    assert!(source.worker.retire_private_transfer(
        &plan, &source.voter, now + 4, &visit.installed, Some(&old_leg), &ballots[..1],
    ).is_none());
    let retired = Retirement::from_bytes(*source.worker.retire_private_transfer(
        &plan, &source.voter, now + 4, &visit.installed, Some(&old_leg), &ballots,
    ).unwrap().as_bytes());
    assert!(!source.worker.admission_dispatch_allowed(now + 4));
    assert!(source.worker.install_private_former_chair(&mut source.voter, &plan, now + 5, &old_leg));
    assert!(visit.snapshot.install_private_transfer(
        &mut visit.guest.voter, &plan, (&visit.prepared, &retired), &ballots, now + 5,
    ));
    let term = visit.snapshot.scope().1 + 1;
    let attempt = LeaseAttempt::begin(&visit.next, &visit.guest.voter, term, 1, now + 6, &mut entropy(16)).unwrap();
    let request = attempt.request();
    let votes = [
        source.voter.vote(&visit.next, request, now + 7).unwrap(),
        visit.guest.voter.vote(&visit.next, request, now + 7).unwrap(),
    ];
    let lease = attempt.finish(&visit.next, &votes, now + 8).unwrap();
    let successor = visit.snapshot.authorize_staged(
        lease, &visit.guest.voter, &plan, (&visit.prepared, &retired), (now + 9, UTC + now + 9), &[&new_leg],
    ).unwrap();
    let mut target = SecureRendezvous::new_successor(
        dht(), successor, None, (now + 9, UTC + now + 9), &mut entropy(14),
    ).unwrap();
    let seat = target.seats[0].as_ref().unwrap();
    let follower = source.worker.follow_former_chair(
        &mut source.voter, &plan, (request, &votes), now + 9, &old_leg,
    ).unwrap();
    assert_eq!(follower.grant(), seat.route.control.grant());
    assert_eq!(follower.grant().transfer_policy, PrivateVoluntary);
    assert!(target.driver.activate_planned(plan.manifest, &[seat.seat], now + 9));
    assert!(target.driver.set_waiting_eligible(true, now + 9));
    assert!(target.driver.admission_dispatch_allowed(now + 9));
    assert!(!source.worker.set_waiting_eligible(true, now + 9));
}
