//! Plan step S7 host tests on real rooms (real host, member controls, pair sessions, the
//! room's own coordinator pool, the product forwarder on C and the product endpoint
//! carriers on B and D): return to direct with the release (EDMI 16) on both endpoints and
//! the relay, release on the relay's departure and on its row turned Off, no duplicate
//! release, a stale release ignored, and the slot used again after a release.
//!
//! B (0) and D (2) gave their direct route up (`hub_pair`); C (1) relays for them. Which legs
//! are proved and which pair is stranded is the S6 `Evidence` seam, set here as an approved
//! source would set it.

use super::*;
use crate::p2p::participant::allocate::Evidence;

fn coordinator_mut(room: &mut Room) -> &mut consent::Coordinator {
    room.hub.participant.as_deref_mut().and_then(|party| party.coordinator.as_deref_mut()).unwrap()
}

fn index(room: &Room, at: usize) -> usize {
    room.members[0].pairs.roster.unwrap().members().binary_search(&room.members[at].id).unwrap()
}

/// C's legs to B and D proved; the B–D pair stranded when `stranded`.
fn evidence(room: &mut Room, stranded: bool) {
    let mut evidence = Evidence::default();
    let set = |rows: &mut [u8; 8], (a, b): (usize, usize)| { rows[a] |= 1 << b; rows[b] |= 1 << a; };
    let (b, c, d) = (index(room, B), index(room, C), index(room, D));
    set(&mut evidence.proved, (c, b));
    set(&mut evidence.proved, (c, d));
    if stranded { set(&mut evidence.stranded, (b, d)); }
    coordinator_mut(room).evidence(evidence);
}

fn release_frame(wire: &Wire) -> bool {
    matches!(wire, Wire::Host(frame) if frame.len() == RELAY_RELEASE_BYTES && frame.starts_with(participant::RELEASE))
}

/// The grant nonce the member at `at` holds as an endpoint (zero: none).
fn nonce(room: &Room, at: usize) -> Nonce {
    room.members[at].pairs.participant.as_deref().map_or([0; 16], |party| party.nonces()[0])
}

fn released(room: &Room, at: usize) -> u32 { room.members[at].pairs.released() }

/// The member at `at` and the member at `far`: this end's link is direct both ways.
fn direct_both_ways(room: &Room, at: usize, far: usize) -> bool {
    let far = room.members[far].id;
    room.members[at].pairs.links.iter().any(|link| link.member == far && !link.ended && link.direct && link.inbound)
}

/// The endpoints' relay turns and the relay's forwarding turn, a few rounds: everything they
/// send is carried (envelopes to C wait for its forwarding turn). The release frames sent.
fn pump(room: &mut Room) -> Vec<Wire> {
    let mut releases = Vec::new();
    for _ in 0..8 {
        for at in [B, D] {
            let (_, taken) = room.relay_turn(at, true);
            releases.extend(taken.iter().filter(|wire| release_frame(wire)).map(wire_of_copy));
            room.deliver(at, taken);
        }
        let (now, mut sent) = (room.now, Vec::new());
        room.members[C].pairs.forward_transit(now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
        room.deliver(C, sent);
        room.now += 1;
    }
    releases
}

fn wire_of_copy(wire: &Wire) -> Wire {
    match wire {
        Wire::Hub(to, frame) => Wire::Hub(*to, frame.clone()),
        Wire::Direct(to, frame) => Wire::Direct(*to, frame.clone()),
        Wire::Host(frame) => Wire::Host(frame.clone()),
    }
}

/// B–D on the host path; C's row On; the room's coordinator grants B–D through C, and both
/// ends prove the path through the product forwarder.
fn relayed() -> Room {
    let mut room = hub_pair();
    room.members[C].pairs.relay_consent(true);
    let (_, taken) = room.relay_turn(C, true);
    room.deliver(C, taken);
    evidence(&mut room, true);
    assert_eq!(room.announce().grants, 3);
    assert_eq!(room.members[C].pairs.relaying(), 2);
    assert!(nonce(&room, B) != [0; 16] && nonce(&room, B) == nonce(&room, D));
    assert!(pump(&mut room).is_empty(), "no release while the pair is on the host path");
    for at in [B, D] {
        assert!(room.members[at].pairs.participant.as_deref_mut().unwrap().carrier(0).unwrap().proved());
    }
    // A packet each way goes through C, not the host.
    let forwarded = room.forwarded;
    for (from, to) in [(B, D), (D, B)] {
        let packet = room.packet(from, to, b"through C");
        assert!(room.send(from, &packet));
        pump(&mut room);
        assert_eq!(room.members[to].got.last(), Some(&packet));
    }
    assert_eq!(room.forwarded, forwarded, "nothing through the host");
    room
}

/// Worker passes (tick and recovery, never the relay turn) until B–D is direct both ways at
/// both ends, within the frozen schedule's first probes.
fn recover(room: &mut Room) {
    let until = room.now + 40_000;
    while room.now < until {
        room.now += 50;
        room.pass();
        if direct_both_ways(room, B, D) && direct_both_ways(room, D, B) { return; }
    }
    panic!("the direct route did not come back");
}

fn granted(room: &Room) -> usize { room.coordinator().granted().count() }

#[test]
fn return_to_direct_releases_the_grant_on_both_endpoints_and_the_relay() {
    let mut room = relayed();
    let slot = room.coordinator().granted().next().unwrap().slot;
    recover(&mut room);
    // Make before break: the direct path carries before anything is released; the grant is
    // still held.
    let (forwarded, direct) = (room.forwarded, room.direct);
    let packet = room.packet(B, D, b"straight again");
    assert!(room.send(B, &packet));
    assert_eq!(room.members[D].got.last(), Some(&packet));
    assert!(room.direct > direct && room.forwarded == forwarded);
    assert!(nonce(&room, B) != [0; 16] && room.members[C].pairs.relaying() == 2);
    // Then the relay turn releases it (exact 72-byte EDMI 16 on the control), and the pool
    // frees the slot for exactly that grant.
    let releases = pump(&mut room);
    assert!(!releases.is_empty() && releases.len() <= 2, "at most one from each endpoint");
    assert_eq!(room.coordinator().routes().released, 1, "the slot is freed once");
    assert_eq!(room.coordinator().pool().allocation_serial(slot), None);
    assert_eq!(room.coordinator().routes().unreleased as usize, releases.len() - 1, "a second release finds nothing");
    // The other endpoint and the relay are told on their controls.
    evidence(&mut room, false);
    room.announce();
    assert_eq!(granted(&room), 0);
    assert_eq!((nonce(&room, B), nonce(&room, D)), ([0; 16], [0; 16]));
    assert_eq!(room.members[C].pairs.relaying(), 0, "the status line clears");
    assert!(room.members[C].pairs.participant.as_deref().unwrap().forwarded().iter().all(Option::is_none), "the forwarder slot is free");
    assert_eq!([B, C, D].map(|at| released(&room, at)), [1, 1, 1]);
    // No duplicate: nothing more is released on later passes, and the direct path carries.
    assert!(pump(&mut room).is_empty());
    let forwarded = room.forwarded;
    let packet = room.packet(D, B, b"direct, no relay");
    assert!(room.send(D, &packet));
    assert_eq!(room.members[B].got.last(), Some(&packet));
    assert_eq!(room.forwarded, forwarded);
    assert!(room.retired.is_empty() && room.ended.is_empty());
}

#[test]
fn the_relay_leaving_releases_the_route_and_the_pair_falls_back_to_the_host() {
    let mut room = relayed();
    // A packet handed to C that C never forwards.
    let packet = room.packet(B, D, b"left with the relay");
    let got = room.members[D].got.len();
    assert!(room.send(B, &packet));
    assert_eq!(room.members[D].got.len(), got);
    room.leave(C);
    // B and D are now at 0 and 1. The roster drops the route at once; what C held goes
    // through the host, once.
    let (b, d) = (0, 1);
    assert_eq!(room.members[d].got.last(), Some(&packet));
    assert_eq!(room.members[d].got.iter().filter(|got| **got == packet).count(), 1);
    assert!(room.members.iter().all(|member| member.pairs.participant.as_deref().unwrap().nonces() == [[0; 16]; NONCES]));
    let forwarded = room.forwarded;
    let packet = room.packet(b, d, b"on the host");
    assert!(room.send(b, &packet));
    assert_eq!((room.members[d].got.last(), room.forwarded), (Some(&packet), forwarded + 1));
    assert!(room.retired.is_empty() && room.ended.is_empty(), "nobody is sent away");
    assert_eq!(granted(&room), 0);
}

#[test]
fn the_relay_turning_its_row_off_releases_everywhere_and_the_pair_uses_the_host() {
    let mut room = relayed();
    let slot = room.coordinator().granted().next().unwrap().slot;
    room.members[C].pairs.relay_consent(false);
    assert_eq!(room.members[C].pairs.relaying(), 0, "Off clears forwarding at once");
    let (_, taken) = room.relay_turn(C, true);
    room.deliver(C, taken);
    room.announce();
    assert_eq!(room.coordinator().pool().allocation_serial(slot), None);
    assert_eq!(granted(&room), 0);
    assert_eq!((nonce(&room, B), nonce(&room, D)), ([0; 16], [0; 16]), "the new snapshot drops both routes");
    let forwarded = room.forwarded;
    let packet = room.packet(B, D, b"host beneath");
    assert!(room.send(B, &packet));
    assert_eq!((room.members[D].got.last(), room.forwarded), (Some(&packet), forwarded + 1));
    assert!(pump(&mut room).is_empty(), "nothing to release: the core dropped the grant with the consent");
}

#[test]
fn a_stale_release_is_ignored_and_the_slot_is_used_again() {
    let mut room = relayed();
    let first = *room.coordinator().granted().next().unwrap();
    let old = nonce(&room, D);
    // C's control frames are held back, to hand them over by hand.
    room.held = Some((room.members[C].id, Vec::new()));
    // B's end of the pair is direct both ways (as recovery leaves it): B releases.
    let d = room.members[D].id;
    let link = room.members[B].pairs.links.iter_mut().find(|link| link.member == d).unwrap();
    (link.ended, link.direct, link.inbound) = (false, true, true);
    let (_, taken) = room.relay_turn(B, true);
    assert_eq!(taken.iter().filter(|wire| release_frame(wire)).count(), 1);
    room.deliver(B, taken);
    assert_eq!(nonce(&room, B), [0; 16]);
    // The pair is still stranded: the next pass tells D and C, and grants the freed slot again.
    room.announce();
    let second = *room.coordinator().granted().next().unwrap();
    assert!(second.serial > first.serial && second.slot == first.slot, "the slot is used again");
    assert_eq!(room.coordinator().routes().grants, 2);
    // D was told the release first (one grant let go), then took the new grant.
    assert_eq!(released(&room, D), 1);
    assert!(nonce(&room, D) != [0; 16] && nonce(&room, D) != old);
    // C's held frames: the old grant's release, then the new grant. Out of order, the old
    // release comes after the new grant: it is ignored and C keeps relaying.
    let (_, held) = room.held.take().unwrap();
    assert_eq!(held.len(), 2);
    let release = held[0].clone();
    assert!(release[1..].starts_with(participant::RELEASE));
    hand(&mut room, C, &held[1]);
    assert_eq!(room.members[C].pairs.relaying(), 2);
    let forwarding = |room: &Room| room.members[C].pairs.participant.as_deref().unwrap().forwarded()[0].map(|(nonce, _)| nonce);
    assert_eq!(forwarding(&room), Some(nonce(&room, B)), "C forwards the new grant");
    let before = room.members[C].pairs.participant.as_deref().unwrap().forwarded();
    hand(&mut room, C, &release);
    assert_eq!(room.members[C].pairs.participant.as_deref().unwrap().forwarded(), before, "a stale release changes nothing");
    assert_eq!((room.members[C].pairs.relaying(), released(&room, C)), (2, 0));
    // The same release once more: still nothing.
    hand(&mut room, C, &release);
    assert_eq!(released(&room, C), 0);
}

/// A host control message (`CONTROL_MESSAGE` and frame) handed to the member at `at`.
fn hand(room: &mut Room, at: usize, message: &[u8]) {
    assert_eq!(message[0], CONTROL_MESSAGE);
    let (now, mut sent) = (room.now, Vec::new());
    let member = &mut room.members[at];
    member.pairs.control(&message[1..], member.room, now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true }).unwrap();
    room.deliver(at, sent);
}

#[test]
fn a_release_of_the_wrong_length_is_consumed_and_never_opened() {
    let mut room = relayed();
    let id = room.members[B].id;
    let mut frame = vec![0; RELAY_RELEASE_BYTES + 1];
    frame[..6].copy_from_slice(participant::RELEASE);
    assert!(room.hub.heard(&id, &frame));
    assert!(room.hub.heard(&id, &frame[..RELAY_RELEASE_BYTES]), "forged bytes do not open");
    assert_eq!((room.coordinator().routes().released, room.coordinator().routes().unreleased), (0, 2));
    assert_eq!(granted(&room), 1, "the grant holds");
}

#[test]
fn losing_a_leg_behind_an_older_control_stops_now_and_releases_in_order() {
    let mut room = relayed();
    let relay = room.members[C].id;
    let pairs = &mut room.members[B].pairs;
    let leg = pairs.links.iter_mut().find(|link| link.member == relay).unwrap();
    assert!(leg.fall_back(&mut [0; PAIR_FRAME], &mut |_, _| true));
    // Model an occupied head, drained separately before the next worker pass.
    pairs.outbox.push_back(vec![0].into_boxed_slice());
    let (_, taken) = room.relay_turn(B, true);
    assert!(!taken.iter().any(release_frame));
    assert_eq!(nonce(&room, B), [0; 16]);
    assert_eq!(released(&room, B), 0);
    room.members[B].pairs.outbox.pop_front().unwrap();
    let (_, taken) = room.relay_turn(B, true);
    assert_eq!(taken.iter().filter(|wire| release_frame(wire)).count(), 1);
    room.deliver(B, taken);
    assert_eq!(room.coordinator().routes().released, 1);
    assert_eq!(released(&room, B), 1);
    assert!(!room.relay_turn(B, true).1.iter().any(release_frame));
}
