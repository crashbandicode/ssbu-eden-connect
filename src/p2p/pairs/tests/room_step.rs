//! Ruling 1342 (R25's second fault, found in Eden's st-m4-green) in SSC's creator:
//! 1. a pair of one room whose two ends take room routes gets its route from the room-route step
//!    only, whatever a member's volunteering consent says: the consent path (the pool's
//!    `allocate_reported`) is left for pairs the room step cannot serve (an end that speaks no room
//!    routing). A grant there that a relay cannot install would otherwise hold the pair's slot
//!    with nothing to free it (Ruling 1343: an older member never says so);
//! 3. the collection for a carried seat opens when its leg to a member is live (its first route
//!    report), not only at the next stranded pair or a steady window later.

use super::release::{coordinator_mut, index};
use super::*;
use crate::p2p::participant::allocate::{Evidence, STEADY_WINDOW_MS};

/// The members' consent and the pool's capable set settle, on the product's pass.
fn consented(room: &mut Room) {
    for at in [B, C, D] { room.members[at].pairs.relay_consent(true); }
    for _ in 0..10 { room.now += 50; room.play_pass(); }
}

/// The coordinator's evidence: C's legs to B and D proved, B–D stranded.
fn b_d_stranded_c_proved(room: &mut Room) {
    let mut evidence = Evidence::default();
    let set = |rows: &mut [u8; 8], (a, b): (usize, usize)| { rows[a] |= 1 << b; rows[b] |= 1 << a; };
    let (b, c, d) = (index(room, B), index(room, C), index(room, D));
    set(&mut evidence.proved, (c, b));
    set(&mut evidence.proved, (c, d));
    set(&mut evidence.stranded, (b, d));
    coordinator_mut(room).evidence(evidence);
}

/// Point 1: B, C and D all take room routes and all consent (every SSC guest does). B–D is
/// stranded and C proved to both: no grant the coordinator makes for it is a consent grant.
#[test]
fn a_room_pair_of_room_routing_members_never_takes_the_consent_path() {
    let mut room = Room::secure_with_routing(3, &[(B, D)], (1 << B) | (1 << C) | (1 << D));
    consented(&mut room);
    b_d_stranded_c_proved(&mut room);
    room.announce();
    let grants: Vec<bool> = room.coordinator().granted().map(|grant| grant.room_route()).collect();
    assert!(grants.iter().all(|room_route| *room_route), "a consent grant for a room pair: {grants:?}");
}

/// Point 1 with an older member (0.3.0/0.3.1: no room routing, never answers a grant it cannot
/// install): B and D are new, C is older and consents. B–D's only candidate is C, so the room
/// step cannot serve it and the consent path must not either: no grant, no slot held, nothing
/// to hang. The pair stays on the creator's path.
#[test]
fn a_room_pair_never_takes_an_older_members_consent_place() {
    let mut room = Room::secure_with_routing(3, &[(B, D)], (1 << B) | (1 << D));
    consented(&mut room);
    b_d_stranded_c_proved(&mut room);
    for _ in 0..3 { room.now += 50; room.announce(); }
    assert_eq!(room.coordinator().granted().count(), 0, "a slot held on an older member's consent place");
}

/// Point 3: B joined through a carrier and reaches nobody at first (B–C and B–D lost), so the
/// collection opened at its seat proves no leg of B's. When B–C comes through, B's first route
/// report says it has a live leg: a collection opens then and proves C–B, long before a steady
/// window.
#[test]
fn a_carried_seats_collection_opens_when_its_first_leg_is_live() {
    let all = (1 << B) | (1 << C) | (1 << D);
    let mut room = Room::secure_tunneled_apart(3, &[(B, C), (B, D)], all, all, 1 << B);
    room.settle();
    consented(&mut room);
    let collections = room.coordinator().routes().collections;
    assert!(collections >= 1, "the carried seat's collection at its seat");
    let (b, c) = (index(&room, B), index(&room, C));
    assert_eq!(room.coordinator().routes().evidence.proved[b] & (1 << c), 0);
    // B–C comes through; the members play and recover on the product's pass.
    let (bs, cs) = (room.members[B].socket, room.members[C].socket);
    room.apart.retain(|pair| *pair != (bs, cs) && *pair != (cs, bs));
    let start = room.now;
    let mut proved_at = None;
    while room.now < start + STEADY_WINDOW_MS / 2 {
        room.now += 50;
        for from in [B, C] {
            let to = if from == B { C } else { B };
            let wire = room.packet(from, to, b"play");
            room.stream(from, &wire);
        }
        room.play_pass();
        let routes = room.coordinator().routes();
        if routes.evidence.proved[b] & (1 << c) != 0 && routes.collections > collections { proved_at = Some(room.now - start); break; }
    }
    assert!(proved_at.is_some(), "no collection proved C-B within half a steady window of B-C coming through");
}

/// Ruling 1343, the core reader's note 2: the core bars a refusing relay for room grants only.
/// A consent grant (here for B–D, whose D speaks no room routing, so the room step cannot serve
/// it: every grant in this room is one) that C does not install is released, its slot freed in
/// the same pass, and SSC itself does not give C that pair again until the pool has taken a
/// newer route report from C.
#[test]
fn a_refused_consent_grant_is_not_asked_of_the_same_member_before_its_next_report() {
    let mut room = Room::secure_with_routing(3, &[(B, D)], (1 << B) | (1 << C));
    consented(&mut room);
    room.members[C].pairs.participant.as_deref_mut().expect("C's participant").declines = true;
    let mut passes = Vec::new();
    for _ in 0..200 {
        b_d_stranded_c_proved(&mut room);
        room.now += 50;
        room.play_pass();
        passes.push(super::admission::refusal_pass(&room));
    }
    super::admission::assert_refusals(&passes);
}

/// Ruling 1292 after Ruling 1342 1: a blocked pair of the own room now takes the room way. B, C
/// and D take room routes and can carry joins; B-D is stranded and C proved to both. The grant
/// comes from the room step, C installs it through its `Pairs` as the product does, and C then
/// asks for its outside place back (`take_reclaim`, read by the volunteer turn). The pair's ends
/// install no forwarder grant and ask nothing.
#[test]
fn a_blocked_room_pairs_grant_from_the_room_step_takes_cs_outside_place_back() {
    let all = (1 << B) | (1 << C) | (1 << D);
    let mut room = Room::secure_admission(3, all, all);
    consented(&mut room);
    let (b, c, d) = (room.members[B].id, room.members[C].id, room.members[D].id);
    let (mut granted, mut reclaimed) = (false, false);
    for _ in 0..600 {
        b_d_stranded_c_proved(&mut room);
        room.now += 50;
        // Gameplay on every pair, so the members have legs to report.
        for (from, to) in [(B, C), (C, B), (C, D), (D, C), (B, D), (D, B)] {
            let wire = room.packet(from, to, b"play");
            room.stream(from, &wire);
        }
        room.play_pass();
        granted |= room.coordinator().granted().any(|grant| grant.room_route() && grant.relay == Some(c)
            && grant.endpoints.contains(&b) && grant.endpoints.contains(&d));
        let now = room.now;
        assert!(!room.members[B].pairs.take_reclaim(now) && !room.members[D].pairs.take_reclaim(now), "an end of the pair asked for a place back");
        reclaimed |= room.members[C].pairs.take_reclaim(now);
        if reclaimed { break; }
    }
    assert!(granted, "the room step gave B-D no route through C");
    assert!(reclaimed, "C installed the blocked pair's room grant and did not ask for its outside place back");
}