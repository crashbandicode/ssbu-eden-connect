//! Plan step S6 host tests: route reports, relay selection, allocation and grants on real
//! rooms (real host, member controls, pair sessions and the core's pool).
//!
//! The pool is the room's (capacity 4, so one slot and at most one candidate per pair: the
//! core's own loopbacks cover ranking among several). Which legs are proved and which pairs
//! are stranded is the `Evidence` seam, set here as an approved source would set it.

use super::*;
use crate::p2p::participant::allocate::{Evidence, Granted};
use eden_mainline_adapter::secure::relay::ROUTE_REPORT_BYTES;

fn coordinator_mut(room: &mut Room) -> &mut consent::Coordinator {
    room.hub.participant.as_deref_mut().and_then(|party| party.coordinator.as_deref_mut()).unwrap()
}

/// The member at `at` turns its row `on`, and its intent reaches the coordinator.
fn row(room: &mut Room, at: usize, on: bool) {
    room.members[at].pairs.relay_consent(on);
    let (_, taken) = room.relay_turn(at, true);
    room.deliver(at, taken);
}

/// Roster index of the member at `at`.
fn index(room: &Room, at: usize) -> usize {
    room.members[0].pairs.roster.unwrap().members().binary_search(&room.members[at].id).unwrap()
}

fn evidence(room: &mut Room, proved: &[(usize, usize)], stranded: &[(usize, usize)]) {
    let mut evidence = Evidence::default();
    for (rows, pairs) in [(&mut evidence.proved, proved), (&mut evidence.stranded, stranded)] {
        for &(a, b) in pairs {
            let (i, j) = (index(room, a), index(room, b));
            rows[i] |= 1 << j;
            rows[j] |= 1 << i;
        }
    }
    coordinator_mut(room).evidence(evidence);
}

fn granted(room: &Room) -> Vec<Granted> { room.coordinator().granted().copied().collect() }

/// The endpoint at `at` holds a grant (its carrier's nonce is set from install on).
fn holds(room: &Room, at: usize) -> bool {
    room.members[at].pairs.participant.as_deref().is_some_and(|party| party.nonces()[0] != [0; 16])
}

fn report(wire: &Wire) -> bool {
    matches!(wire, Wire::Host(frame) if frame.len() == ROUTE_REPORT_BYTES && frame.starts_with(b"EDMI\x01\x0f"))
}

/// Guest 0 On; its legs to 1 and 2 proved; the 1–2 pair stranded.
fn relayed() -> Room {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    evidence(&mut room, &[(0, 1), (0, 2)], &[(1, 2)]);
    room
}

#[test]
fn the_consenting_member_with_both_legs_proved_is_granted_to_all_three() {
    let mut room = relayed();
    let done = room.announce();
    assert_eq!(done.grants, 3, "both endpoints and the relay are told");
    let made = granted(&room);
    assert_eq!(made.len(), 1);
    let ends = [room.members[1].id, room.members[2].id];
    let ends = if ends[0] < ends[1] { ends } else { [ends[1], ends[0]] };
    assert_eq!((made[0].endpoints, made[0].relay, made[0].told), (ends, Some(room.members[0].id), 0b111));
    // The serial was read before distribution and is the pool's.
    assert_eq!(room.coordinator().pool().allocation_serial(made[0].slot), Some(made[0].serial));
    assert!(holds(&room, 1) && holds(&room, 2) && !holds(&room, 0));
    assert_eq!(room.members[0].pairs.relaying(), 2, "The guest carries both endpoints");
    // Told once: the next pass sends nothing new.
    assert_eq!(room.announce().grants, 0);
}

#[test]
fn never_an_endpoint_a_non_consenting_or_a_half_proved_member() {
    // Half-proved: the relay's leg to one endpoint only.
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    evidence(&mut room, &[(0, 1)], &[(1, 2)]);
    assert_eq!(room.announce().grants, 0);
    assert!(granted(&room).is_empty() && room.coordinator().routes().hub > 0, "the pair stays on the hub");
    // The only consenting member is an endpoint of the stranded pair.
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 1, true);
    evidence(&mut room, &[(0, 1), (0, 2)], &[(1, 2)]);
    assert_eq!(room.announce().grants, 0, "an endpoint never relays its own pair; 0 is Off");
    assert!(granted(&room).is_empty());
    // Strand (0, 2) instead: now 1 is no endpoint and relays it.
    evidence(&mut room, &[(0, 1), (1, 2)], &[(0, 2)]);
    assert_eq!(room.announce().grants, 3);
    assert_eq!(granted(&room)[0].relay, Some(room.members[1].id));
    // Non-consenting: nobody On, every leg proved.
    let mut room = Room::of(3);
    room.settle();
    evidence(&mut room, &[(0, 1), (0, 2)], &[(1, 2)]);
    assert_eq!(room.announce().grants, 0);
    assert!(granted(&room).is_empty());
}

#[test]
fn an_all_off_room_sends_no_report_and_no_grant() {
    let mut room = Room::of(3);
    room.settle();
    evidence(&mut room, &[(0, 1), (0, 2)], &[(1, 2)]);
    for _ in 0..3 {
        for at in 0..3 { assert!(room.relay_turn(at, true).0.is_empty()); }
        assert_eq!(room.announce().grants, 0);
        room.now += 2_500;
    }
    assert_eq!((room.coordinator().routes().reports, room.coordinator().routes().unreported), (0, 0));
}

#[test]
fn reports_follow_the_core_pacing_and_a_superseded_one_counts() {
    // A snapshot naming a consenting member, and no stranded pair (no grant traffic).
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    room.announce();
    coordinator_mut(&mut room).at(10_000);
    // Each member reports once the room's snapshot names a consenting member.
    for at in 0..2 {
        let (_, taken) = room.relay_turn(at, true);
        assert!(taken.len() == 1 && report(&taken[0]), "one 74-byte kind-15 frame");
        room.deliver(at, taken);
        // Unchanged: the core seals nothing more.
        assert!(room.relay_turn(at, true).0.is_empty());
    }
    // A real cross-channel race: guest 2's first measurement is in flight
    // while guest 0 withdraws. Only the former can legitimately be stale.
    let (_, delayed) = room.relay_turn(2, true);
    assert!(delayed.len() == 1 && report(&delayed[0]));
    assert_eq!(room.coordinator().routes().reports, 2);
    room.now += 2_000;
    room.members[0].pairs.relay_consent(false);
    let (_, taken) = room.relay_turn(0, true);
    assert!(taken.len() == 1 && intent(&taken[0]));
    coordinator_mut(&mut room).at(12_000);
    room.deliver(0, taken);
    // No superseded report was sealed on the withdrawing channel.
    assert_eq!(room.coordinator().routes().unreported, 0);
    room.deliver(2, delayed);
    assert_eq!(room.coordinator().routes().unreported, 1);
}

#[test]
fn a_report_of_the_wrong_length_is_consumed_and_never_opened() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    room.announce();
    let (_, taken) = room.relay_turn(1, true);
    let Wire::Host(frame) = &taken[0] else { panic!("a host frame") };
    let id = room.members[1].id;
    for bad in [&frame[..frame.len() - 1], &[&frame[..], &[0][..]].concat()[..]] {
        assert!(room.hub.heard(&id, bad));
    }
    assert_eq!((room.coordinator().routes().reports, room.coordinator().routes().unreported), (0, 2));
    // The exact one is still good: nothing above spent the control's sequence.
    assert!(room.hub.heard(&id, frame));
    assert_eq!(room.coordinator().routes().reports, 1);
}

#[test]
fn consent_withdrawal_frees_the_slot_and_the_pair_falls_to_the_hub() {
    let mut room = relayed();
    assert_eq!(room.announce().grants, 3);
    row(&mut room, 0, false);
    room.announce();
    assert!(granted(&room).is_empty(), "the core dropped the allocation with the consent change");
    assert_eq!(room.announce().grants, 0);
    // On again: the evidence went with the old consent (S6b), so nothing until it is
    // observed again; then a new grant under the new revision.
    row(&mut room, 0, true);
    assert_eq!(room.coordinator().routes().evidence, Evidence::default());
    assert_eq!(room.announce().grants, 0);
    evidence(&mut room, &[(0, 1), (0, 2)], &[(1, 2)]);
    assert_eq!(room.announce().grants, 3);
}

#[test]
fn a_lost_leg_releases_the_grant_and_a_proved_one_reselects() {
    let mut room = relayed();
    room.announce();
    let first = granted(&room)[0].serial;
    evidence(&mut room, &[(0, 1)], &[(1, 2)]);
    assert_eq!(room.announce().grants, 0);
    assert!(granted(&room).is_empty());
    assert_eq!(room.coordinator().pool().allocation_serial(0), None, "released in the pool");
    evidence(&mut room, &[(0, 1), (0, 2)], &[(1, 2)]);
    assert_eq!(room.announce().grants, 3);
    assert!(granted(&room)[0].serial > first);
}

#[test]
fn a_roster_change_drops_the_grant_and_reselects_on_the_new_pool() {
    let mut room = relayed();
    room.announce();
    room.leave(0);
    // The pool of the new roster holds nothing; with the relay gone, nobody consents.
    assert!(granted(&room).is_empty());
    assert_eq!(room.announce().grants, 0);
}

#[test]
fn a_later_unrelated_join_does_not_stop_relaying_an_older_pair() {
    // Ruling 807: 0–1 were introduced before 2 joined; the grant on the new roster uses that
    // surviving pair, which is never introduced again.
    let mut room = Room::of(2);
    room.settle();
    let introduced = room.hub.introduced.clone();
    room.join(3);
    room.settle();
    assert!(introduced.iter().all(|pair| room.hub.introduced.iter().filter(|held| *held == pair).count() == 1));
    row(&mut room, 2, true);
    evidence(&mut room, &[(2, 0), (2, 1)], &[(0, 1)]);
    assert_eq!(room.announce().grants, 3);
    assert!(holds(&room, 0) && holds(&room, 1));
    assert_eq!(room.members[2].pairs.relaying(), 2);
}

#[test]
fn a_report_refused_by_the_host_queue_keeps_its_exact_bytes_until_accepted() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    room.announce();
    let (offered, taken) = room.relay_turn(1, false);
    assert!(offered.len() == 1 && taken.is_empty());
    assert!(room.relay_turn(1, true).0.is_empty(), "no second seal");
    let mut queued = Vec::new();
    room.members[1].pairs.post(&mut |path, bytes| {
        assert_eq!(bytes, offered[0].as_slice());
        queued.push(wire_of(path, bytes));
        true
    });
    assert!(queued.len() == 1 && report(&queued[0]));
    room.deliver(1, queued);
    assert_eq!(room.coordinator().routes().reports, 1);
    assert!(room.relay_turn(1, true).0.is_empty());
}

#[test]
fn an_unsent_report_does_not_cross_a_consent_revision() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    room.announce();
    assert_eq!(room.relay_turn(1, false).0.len(), 1);
    assert_eq!(room.members[1].pairs.outbox.len(), 1);
    row(&mut room, 0, false);
    room.announce();
    assert!(room.members[1].pairs.outbox.is_empty());
    assert!(room.relay_turn(1, true).0.is_empty());
}

#[test]
fn a_retired_grantee_cannot_keep_a_live_pool_slot() {
    for at in 0..3 {
        let mut room = relayed();
        assert_eq!(room.announce().grants, 3);
        let id = room.members[at].id;
        room.hub.seats.iter_mut().find(|seat| seat.member == id).unwrap().retired = true;
        assert_eq!(room.announce().grants, 0);
        assert!(granted(&room).is_empty());
        assert_eq!(room.coordinator().pool().allocation_serial(0), None);
    }
}

// Step S6b (Ruling 812): "stranded" is the hub's own observation of a pair's game data
// after the pair's fallback, carried through the harness exactly where the room server
// calls `Seats::carried`. "Proved" end to end is in tests/reach.rs (S6c);
// these tests set it through the seam as a collection would.

/// Member `from` sends `to` a room packet while no direct datagram arrives: its wait ends
/// and the pair falls back to the hub, the unacknowledged packet carried after the fallback.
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

fn rows_hold(rows: &[u8; 8], room: &Room, a: usize, b: usize) -> bool {
    let (i, j) = (index(room, a), index(room, b));
    rows[i] & (1 << j) != 0 && rows[j] & (1 << i) != 0
}

fn stranded(room: &Room, a: usize, b: usize) -> bool { rows_hold(&room.coordinator().routes().evidence.stranded, room, a, b) }
fn fallen(room: &Room, a: usize, b: usize) -> bool { rows_hold(&room.coordinator().routes().fallen, room, a, b) }

/// A collection's proved legs through the seam; what the hub observed is kept.
fn prove(room: &mut Room, legs: &[(usize, usize)]) {
    let mut evidence = room.coordinator().routes().evidence;
    for &(a, b) in legs {
        let (i, j) = (index(room, a), index(room, b));
        evidence.proved[i] |= 1 << j;
        evidence.proved[j] |= 1 << i;
    }
    coordinator_mut(room).evidence(evidence);
}

#[test]
fn a_pair_the_hub_carries_after_its_fallback_with_proved_legs_is_granted() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    assert!(!stranded(&room, 1, 2));
    fall(&mut room, 1, 2);
    assert!(fallen(&room, 1, 2) && stranded(&room, 1, 2), "the hub carried 1-2 game data after the fallback");
    assert!(!stranded(&room, 0, 1) && !stranded(&room, 0, 2));
    // Stranded alone grants nothing: no leg is proved.
    assert_eq!(room.announce().grants, 0);
    prove(&mut room, &[(0, 1), (0, 2)]);
    assert_eq!(room.announce().grants, 3);
    assert_eq!(granted(&room)[0].relay, Some(room.members[0].id));
}

#[test]
fn a_direct_pair_with_zero_rtt_rows_gets_no_relay() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    room.announce();
    coordinator_mut(&mut room).at(10_000);
    // Every member reports; nobody has a sampled leg, so every RTT row is zero.
    for at in 0..3 {
        let (_, taken) = room.relay_turn(at, true);
        room.deliver(at, taken);
    }
    assert!(room.coordinator().routes().reports > 0);
    prove(&mut room, &[(0, 1), (0, 2), (1, 2)]);
    let packet = room.packet(1, 2, b"direct");
    let forwarded = room.forwarded;
    assert!(room.send(1, &packet));
    assert_eq!(room.forwarded, forwarded, "the pair is direct");
    assert_eq!(room.coordinator().routes().evidence.stranded, [0; 8]);
    assert_eq!(room.announce().grants, 0);
    assert!(granted(&room).is_empty());
}

#[test]
fn a_member_whose_leg_is_not_in_the_collection_is_never_chosen() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    fall(&mut room, 1, 2);
    prove(&mut room, &[(0, 1)]);
    assert_eq!(room.announce().grants, 0);
    assert!(granted(&room).is_empty() && room.coordinator().routes().hub > 0, "1-2 stays on the hub");
}

#[test]
fn evidence_is_dropped_on_consent_change_and_observed_again() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    fall(&mut room, 1, 2);
    prove(&mut room, &[(0, 1), (0, 2)]);
    // Another member's row: the pool's consent changes.
    row(&mut room, 1, true);
    assert_eq!(room.coordinator().routes().evidence, Evidence::default());
    assert!(fallen(&room, 1, 2), "the pair is still on the hub");
    assert_eq!(room.announce().grants, 0);
    // Its next game data carried on the hub strands it again; the legs need new proof.
    let packet = room.packet(1, 2, b"again");
    assert!(room.send(1, &packet));
    assert!(stranded(&room, 1, 2));
    assert_eq!(room.announce().grants, 0);
}

#[test]
fn evidence_is_dropped_when_the_pair_returns_to_direct() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    fall(&mut room, 1, 2);
    assert!(stranded(&room, 1, 2));
    let at = room.now;
    room.reach = true;
    run_until(&mut room, at + 8_000);
    assert_eq!(room.links()[1], (2, 2), "1-2 direct again");
    assert!(!stranded(&room, 1, 2) && !fallen(&room, 1, 2));
    prove(&mut room, &[(0, 1), (0, 2)]);
    assert_eq!(room.announce().grants, 0);
}

#[test]
fn evidence_is_dropped_on_roster_change() {
    // Two guests, their pair on the hub; a third joins (capacity 4 holds three guests).
    let mut room = Room::of(2);
    room.settle();
    fall(&mut room, 0, 1);
    prove(&mut room, &[(0, 1)]);
    assert!(stranded(&room, 0, 1));
    room.join(3);
    assert_eq!(room.coordinator().routes().evidence, Evidence::default(), "a new roster's pool");
    assert!(fallen(&room, 0, 1), "a pair still on the hub stays fallen");
    let packet = room.packet(0, 1, b"again");
    assert!(room.send(0, &packet));
    assert!(stranded(&room, 0, 1));
}

#[test]
fn a_leg_that_falls_back_is_no_longer_proved_and_its_grant_is_released() {
    let mut room = Room::of(3);
    room.settle();
    row(&mut room, 0, true);
    fall(&mut room, 1, 2);
    prove(&mut room, &[(0, 1), (0, 2)]);
    assert_eq!(room.announce().grants, 3);
    // The relay's leg to 2 is lost: its fallback ends that leg's proof.
    fall(&mut room, 0, 2);
    assert!(!rows_hold(&room.coordinator().routes().evidence.proved, &room, 0, 2));
    room.announce();
    assert!(granted(&room).is_empty());
    assert_eq!(room.coordinator().pool().allocation_serial(0), None);
}

#[test]
fn an_all_off_room_with_a_hub_carried_pair_stays_inert() {
    let mut room = Room::of(3);
    room.settle();
    fall(&mut room, 1, 2);
    prove(&mut room, &[(0, 1), (0, 2)]);
    for at in 0..3 { assert!(room.relay_turn(at, true).0.is_empty()); }
    assert_eq!(room.announce().grants, 0);
    assert!(granted(&room).is_empty());
    assert_eq!((room.coordinator().routes().reports, room.coordinator().routes().grants), (0, 0));
}

#[test]
fn only_fresh_hub_frames_for_this_introduction_change_evidence() {
    let mut room = Room::of(3);
    room.settle();
    let (from, to) = (room.members[1].id, room.members[2].id);
    let link = room.members[1].pairs.links.iter_mut().find(|link| link.member == to).unwrap();
    let mut bytes = [0; PAIR_FRAME];
    let n = link.session.fallback(&mut bytes).unwrap();
    let fallback = bytes[..n].to_vec();
    let (_, n) = link.session.seal_data(b"game", &mut bytes).unwrap();
    let data = &bytes[..n];
    room.hub.carried(&from, &to, &fallback[..6]);
    room.hub.carried(&from, &to, &fallback[..fallback.len() - 1]);
    room.hub.carried(&to, &from, &fallback);
    room.hub.carried(&from, &room.members[0].id, &fallback);
    for index in [6, 7, 8, 32] {
        let mut bad = fallback.clone();
        bad[index] ^= 1;
        room.hub.carried(&from, &to, &bad);
    }
    let mut zero = fallback.clone();
    zero[24..32].fill(0);
    room.hub.carried(&from, &to, &zero);
    assert!(!fallen(&room, 1, 2) && !fallen(&room, 1, 0));
    room.hub.carried(&from, &to, &fallback);
    room.hub.carried(&from, &to, &data[..6]);
    assert!(fallen(&room, 1, 2) && !stranded(&room, 1, 2));
    room.hub.carried(&from, &to, data);
    assert!(stranded(&room, 1, 2));
    coordinator_mut(&mut room).consent_changed();
    prove(&mut room, &[(1, 2)]);
    room.hub.carried(&from, &to, &fallback);
    room.hub.carried(&from, &to, data);
    assert!(rows_hold(&room.coordinator().routes().evidence.proved, &room, 1, 2));
    assert!(!stranded(&room, 1, 2));
}
