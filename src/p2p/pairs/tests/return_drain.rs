//! Ruling 1250 Goal B with Ruling 1251 items 2 and 3: a healthy return of a room detour to the
//! direct path loses no stream copy that is already on its way. The coordinator decides the
//! return on its own pool (EDMI 21 to the grant's members); the endpoints stop sending on the
//! route at once and keep receiving, the carrier (a guest's forwarder, or the creator's chair)
//! finishes that one scope until the drain ends; the scope keeps its slot until then and gives
//! no new grant. Real rooms (`relay_stream::room_detour`): B (0) and D (2) detoured through C
//! (1) or through the creator.

use super::relay_stream::{arrived, room_detour, route_sample, route_samples};
use super::release::{coordinator_mut, pump};
use super::*;

/// One report round in which the direct B–D leg is as fast as the detour's legs.
fn healed_round(room: &mut Room, guest_carrier: bool) {
    let now = room.now;
    coordinator_mut(room).at(now);
    if guest_carrier {
        route_samples(room, B, &[(D, 10, 0), (C, 10, 0)]);
        route_samples(room, D, &[(B, 10, 0), (C, 10, 0)]);
        route_samples(room, C, &[(B, 10, 0), (D, 10, 0)]);
    } else {
        route_sample(room, B, D, 10, 0);
        route_sample(room, D, B, 10, 0);
        room.hub.round_trips(&mut |_, _| RelayLegSample { srtt_ms: 20, rttvar_ms: 0, loss_basis_points: 0 });
    }
}

/// B's broadcast, sealed on the detour and held back: on its way when the return is decided.
fn in_flight(room: &mut Room, tag: u8) -> (Vec<u8>, Vec<Wire>) {
    let frame = room.broadcast(B, &[0xb1, tag]);
    let mut held = Vec::new();
    let now = room.now;
    assert_eq!(room.members[B].pairs.route(&frame, now, &mut |path, sealed| { held.push(wire_of(path, sealed)); true }), Some(true));
    (frame, held)
}

fn check_healthy_return(guest_carrier: bool) {
    let mut room = room_detour(guest_carrier);
    room.hear_routes();
    if guest_carrier { pump(&mut room); }
    let slot = room.coordinator().granted().next().unwrap().slot;
    let released = room.coordinator().routes().released;
    let (mut frames, mut flying) = (Vec::new(), Vec::new());
    // Report rounds until the coordinator decides the return; each round's copies are sealed
    // on the detour before it, and those of a round that decides nothing are delivered at once.
    for round in 0..6u8 {
        room.now += 2_000;
        let (frame, held) = in_flight(&mut room, round);
        frames.push(frame);
        healed_round(&mut room, guest_carrier);
        room.announce();
        if room.coordinator().routes().released != released {
            flying = held;
            break;
        }
        room.deliver(B, held);
        if guest_carrier { pump(&mut room); }
    }
    assert!(!flying.is_empty(), "the coordinator decided a return within six rounds");
    // R1251 item 3: the drained scope keeps its slot; no same-pair replacement meanwhile.
    assert!(room.coordinator().pool().allocation_serial(slot).is_some(), "the slot is held through the drain");
    // The endpoint stopped sealing on the route at once: the next copy goes straight to D.
    let (after, straight) = in_flight(&mut room, 0xff);
    let d = room.members[D].socket;
    assert!(straight.iter().any(|wire| matches!(wire, Wire::Direct(to, _) if *to == d)), "straight after the return");
    // What was on its way lands within the drain: the carrier finishes it, D opens each once.
    room.deliver(B, flying);
    room.deliver(B, straight);
    if guest_carrier { pump(&mut room); }
    frames.push(after);
    for frame in &frames {
        assert_eq!(arrived(&room, D, frame), 1, "nothing lost, nothing doubled");
        assert_eq!(arrived(&room, C, frame), 1);
    }
    // After the drain nothing of the scope is left anywhere, and nothing was released twice.
    // The next report round is due no sooner than the core's report interval.
    room.now += 2_000;
    room.pass();
    // The round's reports before the relay pump: with the members' tick (`pump`, R34) the
    // members' own relay turns seal reports of their own, and the core takes one report per
    // member per report interval.
    healed_round(&mut room, guest_carrier);
    if guest_carrier { pump(&mut room); }
    room.announce();
    assert_eq!(room.coordinator().pool().allocation_serial(slot), None, "the slot is free after the drain");
    let (b, d) = (room.members[B].id, room.members[D].id);
    for (at, far) in [(B, d), (D, b)] {
        let pairs = &room.members[at].pairs;
        assert!(pairs.participant.as_deref().is_none_or(|party| party.nonces().iter().all(|nonce| *nonce == [0; 16])), "no endpoint path left");
        assert!(pairs.links.iter().all(|link| link.member != far || link.chair_stream.is_none()), "no chair stream left");
    }
    assert!(room.members[C].pairs.participant.as_deref().is_none_or(|party| party.forwarded().iter().all(Option::is_none)), "no forwarding scope left");
    // A returned route is counted like a release told (a chair stream never was counted).
    for at in [B, C, D] { assert_eq!(room.members[at].pairs.released(), u32::from(guest_carrier), "the return is counted once"); }
    assert!(room.retired.is_empty() && room.ended.is_empty());
}

#[test]
fn a_healthy_return_drops_no_copy_in_flight() {
    check_healthy_return(true);
}

/// The same with the creator as the carrier (its chair forwards the drained scope).
#[test]
fn a_healthy_return_through_the_creator_drops_no_copy_in_flight() {
    check_healthy_return(false);
}
