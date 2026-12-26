#![cfg(all(
    feature = "host-test-fixtures",
    debug_assertions,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]

use eden_mainline_adapter::secure::{
    authority::{Ballot, LeaseAttempt, BALLOT_BYTES},
    authority_control::{
        Message, PAYLOAD_MAX, PLANNED_RETIRE, PRIVATE_TRANSFER_CERTIFICATE, PRIVATE_TRANSFER_VOTE,
    },
    member_control::MemberControl,
    planned_handover::Retirement,
    private_transfer_fixture::{
        admission_dispatch_allowed, open_successor, PrivateRoom, PrivateVisit, FIXTURE_UTC_MS,
    },
    TransferPolicy,
};

#[test]
fn private_room_declines_strict_policy_or_a_reachable_certified_majority() {
    for capacity in [4, 8] {
        for policy in [TransferPolicy::Strict, TransferPolicy::PrivateVoluntary] {
            let mut room = PrivateRoom::new(capacity, policy);
            let [mut guest, former, departed] = room.admit_and_certify(0, 3);
            let now = PrivateRoom::AFTER_LAST_ADMISSION + 20;
            assert!(room.freeze(now).is_none());
            assert!(admission_dispatch_allowed(&mut room.worker, now));

            assert!(room.worker.release(former.seat));
            assert!(room.freeze(now + 1).is_none());
            assert!(admission_dispatch_allowed(&mut room.worker, now + 1));

            assert!(room.worker.release(departed.seat));
            PrivateVisit::bind_survivor(&room, &mut guest);
            assert_eq!(
                room.freeze(now + 2).is_some(),
                policy == TransferPolicy::PrivateVoluntary
            );
        }
    }
}

#[test]
fn real_private_transfer_requires_fresh_ballot_retirement_install_and_election() {
    let mut room = PrivateRoom::new(4, TransferPolicy::PrivateVoluntary);
    let [mut guest, mut former, departed] = room.admit_and_certify(0, 3);
    assert!(room.worker.release(former.seat));
    assert!(room.worker.release(departed.seat));

    let now = PrivateRoom::AFTER_LAST_ADMISSION + 20;
    let live = PrivateVisit::bind_survivor(&room, &mut guest);
    let nonce = room.freeze(now).unwrap();
    let previous = PrivateVisit::prepare_frozen(&mut room, guest, live, nonce, false, now);
    let stale_ballot = previous.ballot;
    assert!(room.worker.set_waiting_eligible(false, now + 1));
    assert!(room.worker.set_waiting_eligible(true, now + 2));
    let mut guest = previous.guest;

    let now = now + 3;
    let live = PrivateVisit::bind_survivor(&room, &mut guest);
    let nonce = room.freeze(now).unwrap();
    let mut visit = PrivateVisit::prepare_frozen(&mut room, guest, live, nonce, false, now);
    assert_eq!(visit.prior.voters().count(), 4);
    assert_eq!(visit.live.voters().count(), 2);
    assert_eq!(visit.next.voters().count(), 1);
    assert!(visit.retire(&mut room, now).is_none());

    visit.report_installed();
    let plan = visit.manifest.plan(&visit.live, &visit.next).unwrap();
    assert!(visit
        .snapshot
        .vote_private_transfer(&former.voter, &plan, &visit.prepared, now,)
        .is_none());
    assert!(room
        .worker
        .retire_private_transfer(
            &plan,
            &room.voter,
            now,
            &visit.installed,
            None,
            &[stale_ballot],
        )
        .is_none());

    let reference = visit.prepared.private_transfer_reference();
    let mut vote_body = [0; 32 + BALLOT_BYTES];
    vote_body[..32].copy_from_slice(&reference);
    vote_body[32..].copy_from_slice(&visit.ballot.encode());
    pass_control(
        &mut visit.guest.member,
        &mut visit.guest.host,
        PRIVATE_TRANSFER_VOTE,
        &mut vote_body,
    );
    assert_eq!(vote_body[..32], reference);
    let ballot = Ballot::decode(&vote_body[32..]).unwrap();
    let invalid_retirement = Retirement::from_bytes(*visit.prepared.as_bytes());
    assert!(!visit.snapshot.install_private_transfer(
        &mut visit.guest.voter,
        &plan,
        (&visit.prepared, &invalid_retirement),
        &[ballot],
        now,
    ));

    let term = visit.snapshot.scope().1 + 1;
    let mut entropy = |bytes: &mut [u8]| {
        bytes.fill(61);
        Ok(())
    };
    assert!(
        LeaseAttempt::begin(&visit.next, &visit.guest.voter, term, 1, now, &mut entropy).is_none()
    );

    let mut retirement = *room
        .worker
        .retire_private_transfer(
            &plan,
            &room.voter,
            now + 1,
            &visit.installed,
            None,
            &[ballot],
        )
        .unwrap()
        .as_bytes();
    assert!(!admission_dispatch_allowed(&mut room.worker, now + 1));
    pass_control(
        &mut visit.guest.host,
        &mut visit.guest.member,
        PLANNED_RETIRE,
        &mut retirement,
    );
    let retirement = Retirement::from_bytes(retirement);

    let mut certificate = [0; 33 + BALLOT_BYTES];
    certificate[..32].copy_from_slice(&reference);
    certificate[32] = 1;
    certificate[33..].copy_from_slice(&ballot.encode());
    pass_control(
        &mut visit.guest.host,
        &mut visit.guest.member,
        PRIVATE_TRANSFER_CERTIFICATE,
        &mut certificate,
    );
    assert_eq!(certificate[..32], reference);
    assert_eq!(certificate[32], 1);
    let ballots = [Ballot::decode(&certificate[33..]).unwrap()];
    let proof = (&visit.prepared, &retirement);
    assert!(!visit.snapshot.install_private_transfer(
        &mut visit.guest.voter,
        &plan,
        proof,
        &[stale_ballot],
        now + 2,
    ));
    assert!(!visit.snapshot.install_private_transfer(
        &mut former.voter,
        &plan,
        proof,
        &ballots,
        now + 2,
    ));
    assert!(visit.snapshot.install_private_transfer(
        &mut visit.guest.voter,
        &plan,
        proof,
        &ballots,
        now + 2,
    ));

    let election = LeaseAttempt::begin(
        &visit.next,
        &visit.guest.voter,
        term,
        1,
        now + 3,
        &mut entropy,
    )
    .unwrap();
    let vote = visit
        .guest
        .voter
        .vote(&visit.next, election.request(), now + 4)
        .unwrap();
    let lease = election.finish(&visit.next, &[vote], now + 5).unwrap();
    let activated_at = now + 6;
    let authorized = visit
        .snapshot
        .authorize_planned(
            lease,
            &visit.guest.voter,
            &plan,
            proof,
            (activated_at, FIXTURE_UTC_MS + activated_at),
            &[],
        )
        .unwrap();
    assert!(!visit.snapshot.install_private_transfer(
        &mut visit.guest.voter,
        &plan,
        proof,
        &ballots,
        activated_at,
    ));

    let mut successor = open_successor(authorized, activated_at);
    assert!(!admission_dispatch_allowed(&mut successor, activated_at));
    assert!(successor.activate_planned(plan.manifest, &[], activated_at));
    assert!(successor.set_waiting_eligible(true, activated_at));
    assert!(admission_dispatch_allowed(&mut successor, activated_at));
    assert!(!room.worker.set_waiting_eligible(true, activated_at));
    assert!(!admission_dispatch_allowed(&mut room.worker, activated_at));
}

// Cross the real admitted control in either direction and check that a byte
// for byte replay cannot reach a caller's message handler a second time.
fn pass_control(
    sender: &mut MemberControl,
    receiver: &mut MemberControl,
    kind: u8,
    body: &mut [u8],
) {
    let mut plain = [0; PAYLOAD_MAX];
    let len = Message::encode(kind, body, &mut plain).unwrap();
    let mut frame = [0; 544];
    let sealed = sender
        .seal_authority_message(&plain[..len], &mut frame)
        .unwrap();
    body.fill(0);
    assert_eq!(
        receiver.open_authority_message(&frame[..sealed], &mut plain),
        Some(len)
    );
    let decoded = Message::decode(&plain[..len]).unwrap();
    assert_eq!(decoded.kind(), kind);
    body.copy_from_slice(decoded.body());
    assert!(receiver
        .open_authority_message(&frame[..sealed], &mut plain)
        .is_none());
}
