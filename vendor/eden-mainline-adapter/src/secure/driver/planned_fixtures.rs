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
    let mut clock = WorkerClock::new(0);
    clock.fixed = Some(0);
    let code = RoomCode::parse([b'1'; 8]).unwrap();
    SecureRendezvous::open(
        dht(), (Side::Host, Some(4)), Some(code), None, UTC / 1_000, clock, &mut entropy(11),
    ).unwrap()
}

#[test]
fn planned_two_to_one_is_single_use_and_no_longer_needs_a_lease() {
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
