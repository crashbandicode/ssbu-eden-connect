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

pub(super) fn coordinator_mut(room: &mut Room) -> &mut consent::Coordinator {
    room.hub.participant.as_deref_mut().and_then(|party| party.coordinator.as_deref_mut()).unwrap()
}

pub(super) fn index(room: &Room, at: usize) -> usize {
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

/// The members' passes as the product runs them (runtime/p2p.rs: `tick`, then the relay turn),
/// the endpoints' relay turns and the relay's forwarding turn, a few rounds: everything they
/// send is carried (envelopes to C wait for its forwarding turn). The release frames sent.
/// Core a94f31b (R34, Ruling 1345): a route carries game data only once its end has heard the
/// far end; the ends announce themselves from `tick`, so a pass without it never hears.
pub(super) fn pump(room: &mut Room) -> Vec<Wire> {
    let mut releases = Vec::new();
    for _ in 0..8 {
        for at in [B, C, D] {
            let (now, mut sent) = (room.now, Vec::new());
            room.members[at].pairs.tick(now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
            releases.extend(sent.iter().filter(|wire| release_frame(wire)).map(wire_of_copy));
            room.deliver(at, sent);
        }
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
        Wire::Room(packet) => Wire::Room(packet.clone()),
    }
}

/// B–D on the host path; C's row On; the room's coordinator grants B–D through C, and both
/// ends prove the path through the product forwarder.
fn relayed() -> Room { relay_through_c(hub_pair()) }

/// As `relayed`, from a room whose B–D pair is already on the host path.
pub(super) fn relay_through_c(mut room: Room) -> Room {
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

/// C's leg to D is no longer proved; B–D is still stranded (the coordinator's evidence
/// changed under a grant its members hold).
fn lose_leg(room: &mut Room) {
    let mut evidence = Evidence::default();
    let set = |rows: &mut [u8; 8], (a, b): (usize, usize)| { rows[a] |= 1 << b; rows[b] |= 1 << a; };
    let (b, c, d) = (index(room, B), index(room, C), index(room, D));
    set(&mut evidence.proved, (c, b));
    set(&mut evidence.stranded, (b, d));
    coordinator_mut(room).evidence(evidence);
}

/// A coordinator pass under a full reliable budget: nothing may reach a member's queue.
fn announce_full(room: &mut Room) {
    let budget = crate::reliable::Budget::default();
    let full = budget.packet(&vec![0; 1024 * 1024]).unwrap();
    assert!(!budget.fits(1 + RELAY_RELEASE_BYTES));
    let generation = room.generation;
    room.hub.announce(&budget, Some(generation), HOST, &mut |_| true, &mut |_, _| panic!("a full queue must not reach send_member"));
    drop(full);
    assert!(room.hub.seats.iter().all(|seat| !seat.retired));
}

/// A held host control message that is a release notice (EDMI 16, exact 72 bytes).
fn notice(message: &[u8]) -> bool {
    message.len() == 1 + RELAY_RELEASE_BYTES && message[1..].starts_with(participant::RELEASE)
}

#[test]
fn a_coordinator_drop_on_changed_evidence_tells_all_three_and_frees_the_relay() {
    let mut room = relayed();
    let first = *room.coordinator().granted().next().unwrap();
    lose_leg(&mut room);
    room.announce();
    assert_eq!(granted(&room), 0);
    assert_eq!(room.coordinator().pool().allocation_serial(first.slot), None, "the issuing pool freed the slot");
    assert_eq!((room.coordinator().routes().released, room.coordinator().routes().unreleased), (1, 0));
    // Both endpoints and the relay were told: no route, no forwarding grant, slot free.
    assert_eq!((nonce(&room, B), nonce(&room, D)), ([0; 16], [0; 16]));
    assert_eq!(room.members[C].pairs.relaying(), 0);
    assert!(room.members[C].pairs.participant.as_deref().unwrap().forwarded().iter().all(Option::is_none), "the forwarder slot is free");
    assert_eq!([B, C, D].map(|at| released(&room, at)), [1, 1, 1]);
    // Nobody releases it again, and the pair is carried by the host beneath.
    assert!(pump(&mut room).is_empty());
    assert_eq!(room.coordinator().routes().unreleased, 0);
    let forwarded = room.forwarded;
    let packet = room.packet(B, D, b"host after the coordinator's release");
    assert!(room.send(B, &packet));
    assert_eq!((room.members[D].got.last(), room.forwarded), (Some(&packet), forwarded + 1));
    assert!(room.retired.is_empty() && room.ended.is_empty());
}

#[test]
fn the_coordinators_notice_precedes_a_replacement_grant() {
    let mut room = relayed();
    let old = nonce(&room, B);
    lose_leg(&mut room);
    // The release is applied in the pool, but no notice fits: nothing is sealed, every grant waits.
    announce_full(&mut room);
    assert_eq!(granted(&room), 0);
    assert_eq!(nonce(&room, B), old, "B is not told yet");
    // The legs are proved again before the next pass: the freed slot is granted again.
    evidence(&mut room, true);
    room.held = Some((room.members[C].id, Vec::new()));
    room.announce();
    assert_eq!(room.coordinator().routes().grants, 2);
    // B and D: the old grant let go first (it matched), then the new one taken.
    assert_eq!([B, D].map(|at| released(&room, at)), [1, 1]);
    assert!(nonce(&room, B) != [0; 16] && nonce(&room, B) != old && nonce(&room, B) == nonce(&room, D));
    // C's ordered control: the notice, then the new grant.
    let (_, held) = room.held.take().unwrap();
    assert_eq!(held.len(), 2);
    assert!(notice(&held[0]) && held[1].len() == 1 + RELAY_GRANT_BYTES);
    hand(&mut room, C, &held[0]);
    assert_eq!((room.members[C].pairs.relaying(), released(&room, C)), (0, 1));
    hand(&mut room, C, &held[1]);
    assert_eq!(room.members[C].pairs.relaying(), 2);
    let forwarding = room.members[C].pairs.participant.as_deref().unwrap().forwarded()[0].map(|(nonce, _)| nonce);
    assert_eq!(forwarding, Some(nonce(&room, B)), "C forwards the new grant");
}

#[test]
fn a_coordinator_notice_waits_out_a_full_queue_and_is_sealed_once() {
    let mut room = relayed();
    lose_leg(&mut room);
    announce_full(&mut room);
    announce_full(&mut room);
    assert_eq!(room.coordinator().routes().released, 1, "released once in the pool");
    room.held = Some((room.members[C].id, Vec::new()));
    for _ in 0..3 { room.announce(); }
    assert_eq!([B, D].map(|at| released(&room, at)), [1, 1]);
    let (_, held) = room.held.take().unwrap();
    assert_eq!(held.iter().filter(|message| notice(message)).count(), 1, "sealed once, after the queue had room");
    assert_eq!(held.len(), 1);
    hand(&mut room, C, &held[0]);
    assert_eq!((room.members[C].pairs.relaying(), released(&room, C)), (0, 1));
    assert!(room.retired.is_empty() && room.ended.is_empty());
}

#[test]
fn a_release_after_the_coordinators_own_and_a_repeated_notice_change_nothing() {
    let mut room = relayed();
    lose_leg(&mut room);
    // B's notice is held; meanwhile B's end comes back direct both ways and B releases too.
    room.held = Some((room.members[B].id, Vec::new()));
    room.announce();
    assert_eq!(room.coordinator().routes().released, 1);
    let d = room.members[D].id;
    let link = room.members[B].pairs.links.iter_mut().find(|link| link.member == d).unwrap();
    (link.ended, link.direct, link.inbound) = (false, true, true);
    let (_, taken) = room.relay_turn(B, true);
    assert_eq!(taken.iter().filter(|wire| release_frame(wire)).count(), 1);
    room.deliver(B, taken);
    // The stale release frees nothing and tells nobody.
    assert_eq!((room.coordinator().routes().released, room.coordinator().routes().unreleased), (1, 1));
    let (_, held) = room.held.take().unwrap();
    assert_eq!(held.iter().filter(|message| notice(message)).count(), 1);
    room.held = Some((room.members[C].id, Vec::new()));
    room.announce();
    assert!(room.held.take().unwrap().1.is_empty(), "no further notice");
    // B's own release already let the route go: the late notice names nothing B holds.
    assert_eq!(released(&room, B), 1);
    for message in &held { hand(&mut room, B, message); }
    assert_eq!(released(&room, B), 1);
    for message in held.iter().filter(|message| notice(message)) { hand(&mut room, B, message); }
    assert_eq!(released(&room, B), 1, "a repeated notice is not opened again");
}

#[test]
fn a_replaced_pool_drops_its_pending_notices() {
    let mut room = relayed();
    lose_leg(&mut room);
    announce_full(&mut room);
    assert_eq!(room.coordinator().routes().released, 1);
    // B leaves before the notices fit: a new roster, a new pool, nothing pending in it.
    room.held = Some((room.members[C].id, Vec::new()));
    room.leave(B);
    for _ in 0..2 { room.announce(); }
    assert_eq!(room.coordinator().routes().released, 0);
    let (_, held) = room.held.take().unwrap();
    assert!(!held.is_empty() && held.iter().all(|message| !notice(message)), "the old pool's notices are gone");
}

/// Step S8a's promotion exception (`drop_routes`), on the real relayed room. Host tests have
/// no verified `Promotion` (the core's planned fixtures are its own), so the marker the
/// product's `promote` records after the core promoted the grant is set directly.
fn mark(room: &mut Room, at: usize, generation: u64) {
    room.members[at].pairs.participant.as_deref_mut().unwrap().carrier(0).unwrap().mark_promoted(generation);
}

/// `drop_routes` at the member `at` as a roster (`kept`) or a consent change (None) runs it.
fn drop_at(room: &mut Room, at: usize, kept: Option<Roster>) {
    let mut sent = Vec::new();
    let pairs = &mut room.members[at].pairs;
    let party = pairs.participant.as_deref_mut().unwrap();
    drop_routes(party, &mut pairs.links, kept.as_ref(), &mut |path, frame| { sent.push(wire_of(path, frame)); true });
    room.deliver(at, sent);
}

/// A packet each way between B and D; whether every one went through C (none via the host).
pub(super) fn through_c(room: &mut Room, text: &[u8]) -> bool {
    let forwarded = room.forwarded;
    for (from, to) in [(B, D), (D, B)] {
        let packet = room.packet(from, to, text);
        assert!(room.send(from, &packet));
        pump(room);
        assert_eq!(room.members[to].got.last(), Some(&packet), "delivered once, no gap");
    }
    room.forwarded == forwarded
}

#[test]
fn a_route_promoted_into_the_new_roster_carries_on_through_it() {
    let mut room = relayed();
    let roster = room.members[B].pairs.roster.unwrap();
    let before = nonce(&room, B);
    for at in [B, D] {
        mark(&mut room, at, roster.generation());
        drop_at(&mut room, at, Some(roster));
    }
    // The route is the new roster's: same grant, still proved, and gameplay keeps going
    // through C with nothing through the host and nothing released.
    assert_eq!((nonce(&room, B), nonce(&room, D)), (before, before));
    assert!(room.members[B].pairs.participant.as_deref_mut().unwrap().carrier(0).unwrap().proved());
    assert!(through_c(&mut room, b"across the hand-over"));
    assert_eq!((released(&room, B), released(&room, D)), (0, 0));
}

#[test]
fn an_unpromoted_route_or_one_of_another_generation_drops_at_a_roster() {
    let mut room = relayed();
    let roster = room.members[B].pairs.roster.unwrap();
    // B's grant was promoted into another generation, D's was not promoted at all: both go
    // to the host at once (S7's rule), and the pair still gets every packet.
    mark(&mut room, B, roster.generation() + 1);
    for at in [B, D] { drop_at(&mut room, at, Some(roster)); }
    assert_eq!((nonce(&room, B), nonce(&room, D)), ([0; 16], [0; 16]));
    assert!(!through_c(&mut room, b"on the host"));
}

#[test]
fn a_consent_change_drops_even_a_promoted_route() {
    let mut room = relayed();
    let roster = room.members[B].pairs.roster.unwrap();
    for at in [B, D] {
        mark(&mut room, at, roster.generation());
        drop_at(&mut room, at, None);
    }
    assert_eq!((nonce(&room, B), nonce(&room, D)), ([0; 16], [0; 16]));
    assert!(!through_c(&mut room, b"on the host"));
}

/// Step S8a, the adapter giving no standby permission (the host-test driver has no signed
/// freeze; the core's `plan_relay_standby` fixtures are its own): a hand-over of the relayed
/// room grants no standby, its cancel releases nothing, and B-D keeps its active route
/// through C. Members are deaf to the attempt, so nobody reports, and the creator's visit
/// ends: the attempt is cancelled.
#[test]
fn a_hand_over_without_standby_permission_grants_none_and_its_cancel_keeps_the_route() {
    let mut room = relayed();
    let mut driver = Driver::default();
    let deaf = [B, C, D].map(|at| room.members[at].id);
    assert!(room.hand_over(&mut driver));
    assert_eq!(room.lead(&mut driver, &deaf), Some(Handover::Running));
    assert_eq!(room.lead(&mut driver, &deaf), Some(Handover::Running));
    assert!(room.hub.transfer.as_deref().is_some_and(|transfer| transfer.prepared.is_some() && transfer.standby_asked && transfer.standby.is_none()));
    // The creator's visit ends before Retire: the next pass cancels the attempt.
    room.hub.abandon();
    assert_eq!(room.lead(&mut driver, &deaf), Some(Handover::Cancelled));
    assert_eq!((room.coordinator().routes().released, granted(&room)), (0, 1));
    assert!(room.coordinator().pool().standby_serial(0).is_none());
    assert!(through_c(&mut room, b"after the attempt"));
}

/// Core a94f31b (R34, Ruling 1345): a new relay route carries game data only after each end has
/// heard the far end on it, and the ends announce themselves from `tick`. B–D granted through C
/// with relay turns only: no game copy takes the route. One pass of the members' ticks: both
/// ends then seal their copies through C.
#[test]
fn a_new_relay_route_carries_game_data_only_after_one_pass_of_ticks() {
    let mut room = hub_pair();
    room.members[C].pairs.relay_consent(true);
    let (_, taken) = room.relay_turn(C, true);
    room.deliver(C, taken);
    evidence(&mut room, true);
    assert_eq!(room.announce().grants, 3);
    // Relay turns and C's forwarding only, as before the fix of `pump`: nobody ticks.
    for _ in 0..8 {
        for at in [B, D] {
            let (_, taken) = room.relay_turn(at, true);
            room.deliver(at, taken);
        }
        let (now, mut sent) = (room.now, Vec::new());
        room.members[C].pairs.forward_transit(now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
        room.deliver(C, sent);
        room.now += 1;
    }
    let through_c = |room: &mut Room, at: usize| {
        let wire = room.broadcast(at, b"game");
        let (now, mut out) = (room.now, Vec::new());
        room.members[at].pairs.route(&wire, now, &mut |path, frame| { out.push(wire_of(path, frame)); true });
        out.iter().any(|wire| matches!(wire, Wire::Direct(_, frame) if participant::envelope(frame)))
    };
    assert!(!through_c(&mut room, B) && !through_c(&mut room, D), "a copy took the route before its far end was heard");
    // One pass of every member's tick: the announcements cross C and are opened.
    room.now += 50;
    for at in [B, C, D] {
        let (now, mut sent) = (room.now, Vec::new());
        room.members[at].pairs.tick(now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
        room.deliver(at, sent);
    }
    assert!(through_c(&mut room, B) && through_c(&mut room, D), "both ends seal through C after one pass");
}