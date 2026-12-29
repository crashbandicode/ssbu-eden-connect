//! 0.3.2 volunteering on a member's side of the room: the pass's places an outside route may
//! take (Ruling 1295 C), the creator's nominations after a full room (Ruling 1295 B), and the
//! reclaim of the forwarding place for a blocked pair (Ruling 1292).

use super::*;
use super::secure_room::UTC;
use eden_mainline_adapter::secure::relay::RelayForwarder;

/// Ruling 1295 C: an outside burst that comes first in a pass takes at most half of the pass's
/// places, and the member's own pair frames of that same pass are all still kept. When the
/// pass's own datagrams are used up, the next pass starts with all its places again.
#[test]
fn an_outside_burst_leaves_the_rooms_own_frames_of_the_pass_their_places() {
    let mut room = Room::secure_admission(3, (1 << B) | (1 << C) | (1 << D), 1 << B);
    room.settle();
    room.members[B].pairs.relay_consent(true);
    let inbox = room.members[B].pairs.inbox();
    // A burst of outside datagrams, each the only thing the forwarder is asked to send.
    let (mut taken, mut closed) = (0, 0);
    for _ in 0..HELD {
        let sent = room.members[B].pairs.outside_forward(&mut |_: &mut RelayForwarder, allow| { if allow { taken += 1; } else { closed += 1; } allow });
        assert!(sent.is_some(), "a live member with a forwarder shares it");
    }
    assert_eq!((taken, closed), (HELD / 2, HELD / 2), "the outside burst took half of the pass");
    // The member's own pair frames of the same pass: every one is kept.
    let peer = room.members[C].socket;
    let pair = room.members[B].pairs.links.iter().find(|link| link.member == room.members[C].id).unwrap().session.identity().pair;
    let mut frame = vec![0u8; PAIR_OVERHEAD + 8];
    frame[..5].copy_from_slice(b"EDMT\x02");
    frame[8..24].copy_from_slice(&pair);
    room.members[B].pairs.watch();
    let full = inbox.drops().1;
    for _ in 0..HELD - HELD / 2 { assert!(inbox.offer(peer, &frame)); }
    assert_eq!(inbox.drops().1, full, "no own frame of the pass found its place taken");
    let mut kept = 0;
    while inbox.take().is_some() { kept += 1; }
    assert_eq!(kept, HELD - HELD / 2);
    // The pass is over: an outside datagram finds a place again.
    let mut allowed = false;
    assert_eq!(room.members[B].pairs.outside_forward(&mut |_: &mut RelayForwarder, allow| { allowed = allow; allow }), Some(true));
    assert!(allowed);
    // A member that leaves shares nothing: the volunteer uses its own forwarder.
    let _ = room.members[B].pairs.leave();
    assert_eq!(room.members[B].pairs.outside_forward(&mut |_: &mut RelayForwarder, _| panic!("no share after leaving")), None);
}

/// One pass of the creator's admission turn (`Hub::admission_pass`) at `now`: what it sent.
fn admission_pass(room: &mut Room, now: u64) -> Vec<(Id, Vec<u8>)> {
    let mut sent = Vec::new();
    let worker = &mut room.secure.as_deref_mut().unwrap().worker;
    room.hub.admission_pass(worker, (Some(UTC), now), &|_| true, &mut |member, message| { sent.push((*member, message.to_vec())); true });
    sent
}

/// The member at `at` takes a creator control; whether its admission place took it.
fn take(room: &mut Room, at: usize, message: &[u8]) -> bool {
    let (now, before) = (room.now, room.members[at].pairs.admission_counts().controls);
    let (seed, member) = (&mut room.seed, &mut room.members[at]);
    member.pairs.control(&message[1..], member.room, now, &mut |bytes| { fill(seed, bytes); true }, &mut |_, _| true).unwrap();
    room.members[at].pairs.admission_counts().controls == before + 1
}

/// Ruling 1295 B (a11f's 622f23d68e in Eden): SSC's creator remembers no nomination; it asks
/// every capable carrier on every pass, and the core alone decides. While the core holds B's
/// nomination it gives no second one. When the room stops admitting (a full room, a pause or
/// the invite's end: here the pause), the core revokes it on that carrier's service; once the
/// room admits again under the same code, the next pass nominates B again. Every call gets
/// `Room::worker_now`, so the result does not depend on how long the room took to build.
#[test]
fn a_member_whose_nomination_the_core_revoked_is_nominated_again_under_the_same_code() {
    let mut room = Room::secure_admission(2, (1 << B) | (1 << C), 1 << B);
    room.settle();
    room.members[B].pairs.relay_consent(true);
    let b = room.members[B].id;
    // One clock for the test, the members and the worker from here on (Room::worker_now).
    let step = |room: &mut Room, by: u64| room.worker_now(room.now + by);
    let now = step(&mut room, 0);
    let first = admission_pass(&mut room, now);
    assert_eq!(first.len(), 1, "B is nominated");
    assert_eq!((first[0].0, first[0].1[0]), (b, crate::model::CONTROL_MESSAGE));
    assert!(take(&mut room, B, &first[0].1));
    let now = step(&mut room, 20);
    assert!(admission_pass(&mut room, now).is_empty(), "no second nomination while the first is held");
    // The room stops admitting: the core revokes B's nomination on its service.
    let now = step(&mut room, 20);
    let worker = &mut room.secure.as_deref_mut().unwrap().worker;
    let revision = worker.pause_admission(now).expect("admission pauses");
    let now = step(&mut room, 20);
    let revoked = admission_pass(&mut room, now);
    assert_eq!(revoked.len(), 1, "the core's revocation goes to B");
    assert!(take(&mut room, B, &revoked[0].1));
    // Admitting again, same code: the next pass nominates B afresh.
    let now = step(&mut room, 20);
    let worker = &mut room.secure.as_deref_mut().unwrap().worker;
    assert!(worker.resume_admission(revision, eden_mainline_adapter::secure::Workspace::allocate().unwrap(), now));
    let now = step(&mut room, 20);
    let again = admission_pass(&mut room, now);
    assert_eq!(again.len(), 1, "nominated again under the same code");
    assert_eq!(again[0].0, b);
    assert!(take(&mut room, B, &again[0].1));
}

/// The carried join fixture's room: a grant the creator's pool allocates over the carrier for
/// the creator–guest pair, `stranded` (no direct path: a blocked pair) or only slower straight
/// (a latency detour), sealed for the carrier and installed on a carrier's forwarder.
fn installed_grant(stranded: bool) -> Option<bool> {
    use crate::p2p::participant::{allocate::{RouteSelector, WorkerRoutes}, forward::Forward};
    use eden_mainline_adapter::secure::{admission_fixture::carried_join, relay::{AllocationPool, RelayLegSample, RelayRouteEvidence, ROUTE_REPORT_V2_BYTES}};
    let mut join = carried_join();
    let roster = join.roster();
    let now = join.joined_at + 1;
    let index = |id: [u8; 16]| roster.members().binary_search(&id).unwrap();
    let (chair, carrier, guest) = (index(roster.coordinator()), index(join.carrier_control.grant().member), index(join.guest_control.grant().member));
    let grant = join.guest_at_creator.grant();
    let mut pool = AllocationPool::new(roster, grant.room, grant.coordinator_generation, 4).unwrap();
    let mut chair_legs = [RelayLegSample::default(); 8];
    chair_legs[carrier].srtt_ms = 14;
    if !stranded { chair_legs[guest].srtt_ms = 300; }
    assert!(pool.observe_creator_pair_report(chair_legs, 0, now, now));
    for (member, at_creator, peers) in [
        (&mut join.carrier_control, &mut join.carrier_at_creator, vec![(chair, 14), (guest, 14)]),
        (&mut join.guest_control, &mut join.guest_at_creator, if stranded { vec![(carrier, 14)] } else { vec![(carrier, 14), (chair, 300)] }),
    ] {
        let mut legs = [RelayLegSample::default(); 8];
        for (peer, srtt) in peers { legs[peer].srtt_ms = srtt; }
        let mut report = [0; ROUTE_REPORT_V2_BYTES];
        let len = member.seal_route_report_v2(pool.consent(), legs, 2_048, 0, now, now, &mut report).unwrap();
        assert!(pool.accept_route_report_v2(at_creator, &report[..len], now));
    }
    let mut evidence = RelayRouteEvidence { roster_generation: roster.generation(), capable: 0b111, ..Default::default() };
    evidence.proved[chair] = 1 << carrier;
    evidence.proved[carrier] = (1 << chair) | (1 << guest);
    evidence.proved[guest] = 1 << carrier;
    if stranded {
        evidence.stranded[chair] = 1 << guest;
        evidence.stranded[guest] = 1 << chair;
    } else {
        evidence.proved[chair] |= 1 << guest;
        evidence.proved[guest] |= 1 << chair;
    }
    let mut routes = WorkerRoutes { worker: &mut join.creator, worker_now: now };
    let decision = routes.step(&mut pool, &evidence, now)?;
    let mut fill = |bytes: &mut [u8]| -> std::io::Result<()> { bytes.fill(0x5c); Ok(()) };
    let slot = routes.allocate(&mut pool, &evidence, decision, now, &mut fill)?;
    let mut frame = vec![0; eden_mainline_adapter::secure::member_control::RELAY_GRANT_BYTES];
    let n = pool.seal_grant(slot, &mut join.carrier_at_creator, &mut frame)?;
    let mut forward = Forward::new(join.carrier_control.grant().member);
    forward.room_consent(pool.consent());
    assert!(forward.install_room(&mut join.carrier_control, &frame[..n]), "the carrier installs the grant");
    let reclaim = forward.take_reclaim(now);
    assert!(!forward.take_reclaim(now), "read once");
    Some(reclaim)
}

/// Ruling 1292 (Eden e152c9379d): the older consent grant is still how a blocked pair of the
/// own room is carried when the coordinator's consent pool has a candidate; it is allocated only
/// for a stranded pair, so the intermediary's successful install reclaims the place too, once.
/// The pair's endpoints install no forwarder grant and reclaim nothing.
#[test]
fn a_consent_grant_for_a_stranded_pair_reclaims_the_place() {
    let mut room = super::release::relay_through_c(hub_pair());
    let now = room.now;
    assert!(room.members[C].pairs.take_reclaim(now), "the intermediary of the blocked pair reclaims");
    assert!(!room.members[C].pairs.take_reclaim(now), "read once");
    assert!(!room.members[B].pairs.take_reclaim(now) && !room.members[D].pairs.take_reclaim(now));
}

/// Ruling 1292: a room grant for a blocked pair, installed, takes the forwarding place back
/// from an outside route; a latency detour never does.
#[test]
fn only_a_blocked_pairs_installed_grant_reclaims_the_place() {
    assert_eq!(installed_grant(true), Some(true), "a blocked pair reclaims");
    if let Some(reclaim) = installed_grant(false) { assert!(!reclaim, "a latency detour does not reclaim"); }
}
