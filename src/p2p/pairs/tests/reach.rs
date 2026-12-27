//! Step S6c host tests (Ruling 814): proved legs from the core's reachability collection,
//! end to end on real rooms. The hub's own observation strands a pair, the coordinator asks
//! the members on their controls, each answers with the core's report from its own pairs'
//! direct evidence, and the core's graph proves the legs. No seam sets the proved masks.

use super::*;
use crate::p2p::participant::allocate::REACH_FRAME;

fn row(room: &mut Room, at: usize, on: bool) {
    room.members[at].pairs.relay_consent(on);
    let (_, taken) = room.relay_turn(at, true);
    room.deliver(at, taken);
}

fn index(room: &Room, at: usize) -> usize {
    room.members[0].pairs.roster.unwrap().members().binary_search(&room.members[at].id).unwrap()
}

fn proved(room: &Room, a: usize, b: usize) -> bool {
    let rows = room.coordinator().routes().evidence.proved;
    let (i, j) = (index(room, a), index(room, b));
    rows[i] & (1 << j) != 0 && rows[j] & (1 << i) != 0
}

/// Member `from` sends `to` a room packet while no direct datagram arrives: the pair falls
/// back and the hub carries its data after the fallback (a new stranded observation).
fn fall(room: &mut Room, from: usize, to: usize) {
    room.reach = false;
    let packet = room.packet(from, to, b"lost");
    assert!(room.send(from, &packet));
    // Two timeouts (pair-direct-hold): a copy through the host, then back. The
    // hub saw the copy before the fallback, so the resent frame is no new observation: the
    // next packet, through the hub after the fallback, is.
    room.now += ACK_WAIT_MS;
    room.pass();
    // Ruling 1003 B2: the second strike needs a packet that went only straight after the
    // copy round; it is carried by the fall-back's resend, so it is no new observation.
    let straight = room.packet(from, to, b"lost, straight");
    assert!(room.send(from, &straight));
    room.now += ACK_WAIT_MS;
    room.pass();
    let next = room.packet(from, to, b"after");
    assert!(room.send(from, &next));
}

/// (collections opened, members asked, reports the core filed).
fn counts(room: &Room) -> (u32, u32, u32) {
    let routes = room.coordinator().routes();
    (routes.collections, routes.asked, routes.reached)
}

fn granted(room: &Room) -> Vec<crate::p2p::participant::allocate::Granted> { room.coordinator().granted().copied().collect() }

/// Delivers the held control messages of the held member, one at a time, in order; after
/// each, the reports the core filed so far.
fn release_held(room: &mut Room) -> Vec<u32> {
    let (to, held) = room.held.take().unwrap();
    let at = room.members.iter().position(|member| member.id == to).unwrap();
    let mut filed = Vec::new();
    for message in held {
        let (now, member, mut sent) = (room.now, &mut room.members[at], Vec::new());
        member.pairs.control(&message[1..], member.room, now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true }).unwrap();
        room.deliver(at, sent);
        filed.push(room.coordinator().routes().reached);
    }
    filed
}

#[test]
fn a_stranded_pair_with_a_consenting_third_member_proved_both_ways_is_granted() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    fall(&mut room, 1, 2);
    assert_eq!(counts(&room), (0, 0, 0), "nothing before the coordinator's pass");
    // The pass asks every current member once; each answers on its control.
    assert_eq!(room.announce().grants, 0);
    assert_eq!(counts(&room), (1, 3, 3));
    assert!(proved(&room, 0, 1) && proved(&room, 0, 2), "the core's mutual edges");
    assert!(!proved(&room, 1, 2), "the fallen pair's own leg has no direct evidence");
    // Asked once per collection: the next pass sends no collection again.
    assert_eq!(room.announce().grants, 3, "both endpoints and the relay are told");
    assert_eq!(counts(&room), (1, 3, 3));
    let made = granted(&room);
    assert_eq!((made.len(), made[0].relay), (1, Some(room.members[0].id)));
    assert_eq!(room.members[0].pairs.relaying(), 2);
}

#[test]
fn a_member_with_one_leg_not_direct_is_never_chosen() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    // 0's own leg to 2 falls back first, then 1-2.
    fall(&mut room, 0, 2);
    fall(&mut room, 1, 2);
    room.announce();
    assert_eq!(counts(&room).0, 1);
    assert!(proved(&room, 0, 1) && !proved(&room, 0, 2));
    assert_eq!(room.announce().grants, 0);
    assert!(granted(&room).is_empty() && room.coordinator().routes().hub > 0, "1-2 stays on the hub");
}

#[test]
fn no_consenting_candidate_sends_no_collection() {
    // All Off.
    let mut room = Room::of(3);
    room.settle();
    fall(&mut room, 1, 2);
    for _ in 0..3 {
        assert_eq!(room.announce().grants, 0);
        for at in 0..3 { assert!(room.relay_turn(at, true).0.is_empty()); }
        room.now += 2_500;
    }
    assert_eq!(counts(&room), (0, 0, 0));
    assert!(room.coordinator().routes().asking().is_none());
    assert!(room.members.iter().all(|member| member.pairs.outbox.iter().all(|frame| frame.len() != REACH_FRAME)));
    // The only consenting member is an endpoint of the stranded pair: no candidate.
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 1, true);
    fall(&mut room, 1, 2);
    room.announce();
    room.announce();
    assert_eq!(counts(&room), (0, 0, 0));
    assert!(granted(&room).is_empty());
}

#[test]
fn a_second_stranded_pair_replaces_the_open_collection_and_a_stale_report_is_ignored() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    // Member 2's control messages are held: it answers late.
    room.held = Some((room.members[2].id, Vec::new()));
    fall(&mut room, 1, 2);
    room.announce();
    let first = room.coordinator().routes().asking().unwrap();
    assert_eq!(counts(&room), (1, 3, 2));
    // A second new observation: a new collection with a new nonce replaces the first.
    fall(&mut room, 0, 2);
    room.announce();
    let second = room.coordinator().routes().asking().unwrap();
    assert_ne!(first.nonce, second.nonce);
    assert_eq!((first.roster_generation, first.term), (second.roster_generation, second.term));
    assert_eq!(counts(&room), (2, 6, 4));
    // Member 2's report for the first collection is not filed; its report for the second is.
    // Held: the consent snapshot, the first collection, the second.
    assert_eq!(release_held(&mut room), [4, 4, 5], "the stale report is not filed");
}

#[test]
fn a_report_from_an_earlier_roster_is_ignored() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    room.held = Some((room.members[1].id, Vec::new()));
    fall(&mut room, 1, 2);
    room.announce();
    assert_eq!(counts(&room), (1, 3, 2));
    // Member 2 leaves: a new roster, a new pool, no open collection and no proof.
    room.leave(2);
    assert!(room.coordinator().routes().asking().is_none());
    // Member 1 answers the old collection under the old roster first.
    let filed = release_held(&mut room);
    assert!(filed.iter().all(|filed| *filed == 0));
    assert_eq!(room.coordinator().routes().evidence.proved, [0; 8]);
}

#[test]
fn a_proved_leg_that_falls_back_is_dropped_and_releases_the_grant() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    fall(&mut room, 1, 2);
    room.announce();
    assert_eq!(room.announce().grants, 3);
    // The relay's leg to 2 falls back on the hub: that leg's proof ends.
    fall(&mut room, 0, 2);
    assert!(!proved(&room, 0, 2) && proved(&room, 0, 1));
    room.announce();
    assert!(granted(&room).is_empty());
    assert_eq!(room.coordinator().pool().allocation_serial(0), None);
}

#[test]
fn a_consent_change_drops_the_proof_and_closes_the_collection() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    fall(&mut room, 1, 2);
    room.announce();
    assert!(proved(&room, 0, 1));
    row(&mut room, 1, true);
    assert!(room.coordinator().routes().asking().is_none());
    assert_eq!(room.coordinator().routes().evidence.proved, [0; 8]);
}

#[test]
fn a_late_third_report_cannot_reprove_a_leg_lost_during_collection() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    room.held = Some((room.members[2].id, Vec::new()));
    fall(&mut room, 1, 2);
    room.announce();
    assert_eq!(counts(&room), (1, 3, 2));
    assert!(proved(&room, 0, 1));
    fall(&mut room, 0, 1);
    assert!(!proved(&room, 0, 1));
    // Before the next pass replaces the collection, an unrelated reply
    // rebuilds the cumulative graph including the old mutual edge.
    release_held(&mut room);
    assert_eq!(counts(&room), (1, 3, 3));
    assert!(!proved(&room, 0, 1));
    assert!(proved(&room, 0, 2));
    assert_eq!(room.announce().grants, 0);
}

#[test]
fn a_deferred_snapshot_does_not_spend_the_stranded_observation() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    fall(&mut room, 1, 2);
    let budget = crate::reliable::Budget::default();
    let full = budget.packet(&vec![0; 1024 * 1024]).unwrap();
    room.hub.announce(&budget, Some(room.generation), HOST, &mut |_| true,
        &mut |_, _| panic!("nothing fits while full"));
    assert_eq!(counts(&room), (0, 0, 0));
    drop(full);
    room.announce();
    assert_eq!(counts(&room), (1, 3, 3));
    assert_eq!(room.announce().grants, 3);
}

#[test]
fn blocked_members_queue_only_the_latest_collection_answer() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    room.deaf = true;
    fall(&mut room, 1, 2);
    room.announce();
    assert_eq!(counts(&room), (1, 3, 0));
    fall(&mut room, 0, 2);
    room.announce();
    assert_eq!(counts(&room), (2, 6, 0));
    for member in &room.members {
        assert_eq!(member.pairs.outbox.iter().filter(|frame| frame.len() == REACH_FRAME).count(), 1);
    }
    room.deaf = false;
    room.pass();
    assert_eq!(counts(&room), (2, 6, 3));
}

/// Ruling 828 item 6 (idle rooms, no keepalive). The pair falls back while its candidate's
/// legs have been quiet past the core's evidence window, so the collection proves nothing.
/// An idle room asks nothing more. When traffic resumes, the stranded pair's next hub data
/// asks again once the last collection is a steady window old (never sooner), and the pair
/// gets its relay.
#[test]
fn an_idle_stranded_pair_is_collected_again_when_its_traffic_resumes() {
    use crate::p2p::participant::allocate::STEADY_WINDOW_MS;
    use eden_mainline_adapter::secure::reachability::DIRECT_EVIDENCE_MS;
    use super::release::coordinator_mut;
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    coordinator_mut(&mut room).at(0);
    // Every leg idle past the evidence window; then 1-2 loses its direct path both ways.
    room.now += DIRECT_EVIDENCE_MS + 1_000;
    let (one, two) = (room.members[1].socket, room.members[2].socket);
    room.apart.extend([(one, two), (two, one)]);
    let pair = |room: &mut Room, payload: &[u8]| {
        let packet = room.packet(1, 2, payload);
        assert!(room.send(1, &packet));
    };
    pair(&mut room, b"lost");
    room.now += ACK_WAIT_MS;
    room.pass();
    // Ruling 1003 B2: the second strike needs a packet that went only straight.
    pair(&mut room, b"lost, straight");
    room.now += ACK_WAIT_MS;
    room.pass();
    pair(&mut room, b"after");
    room.announce();
    assert_eq!(counts(&room).0, 1);
    assert!(!proved(&room, 0, 1) && !proved(&room, 0, 2), "the candidate's legs were idle");
    assert_eq!(room.announce().grants, 0);
    assert!(granted(&room).is_empty());
    // Traffic on every leg, then the pair's own data on the hub.
    let resume = |room: &mut Room, n: u8| {
        for (from, to) in [(0, 1), (1, 0), (0, 2), (2, 0)] {
            let packet = room.packet(from, to, &[n]);
            assert!(room.send(from, &packet));
        }
        room.pass();
        let packet = room.packet(1, 2, &[n]);
        assert!(room.send(1, &packet));
    };
    // Resumed before the last collection is a steady window old: nothing yet.
    coordinator_mut(&mut room).at(STEADY_WINDOW_MS - 1);
    resume(&mut room, 1);
    room.announce();
    assert_eq!(counts(&room).0, 1, "at most one collection per steady window");
    // Idle again, long past the window: no traffic, no collection.
    room.now += DIRECT_EVIDENCE_MS + 1_000;
    coordinator_mut(&mut room).at(3 * STEADY_WINDOW_MS);
    room.announce();
    room.announce();
    assert_eq!(counts(&room).0, 1, "an idle room asks nothing");
    // Traffic resumes: the pair's next hub data asks again; the candidate is proved.
    resume(&mut room, 2);
    room.announce();
    assert_eq!(counts(&room).0, 2);
    assert!(proved(&room, 0, 1) && proved(&room, 0, 2) && !proved(&room, 1, 2));
    assert_eq!(room.announce().grants, 3);
    let made = granted(&room);
    assert_eq!((made.len(), made[0].relay), (1, Some(room.members[0].id)));
    // A granted pair asks nothing more, whatever its traffic.
    coordinator_mut(&mut room).at(5 * STEADY_WINDOW_MS);
    resume(&mut room, 3);
    room.announce();
    assert_eq!(counts(&room).0, 2);
}
