//! FFI-CHANGES-batch1 row 5, as Eden's case 3 (15c4ef2db9): one place (`Link::direct_again`)
//! for "this end's direction is direct again", reached by the peer's ACCEPT (DirectActive, also
//! a late one) or by the peer's direct stream frame completing this end's return
//! (`take_direct_active` after an opened stream, `Link::stream_completed`). Either entry gives
//! a relay route still waiting for the pair back at once (its prefix goes to the ordered hub
//! again, `relay_lost`), and the link recovers once, not twice.
//!
//! Real rooms: B (0) and D (2) gave their direct route up and C (1) relays for them
//! (`release::relay_through_c`).

use super::release::relay_through_c;
use super::*;
use std::cell::Cell;

/// The link at `at` to the member at `far`, and the participant of `at`.
fn link_and_party(room: &mut Room, at: usize, far: usize) -> (&mut Link, &mut Participant) {
    let far = room.members[far].id;
    let pairs = &mut room.members[at].pairs;
    let link = pairs.links.iter_mut().find(|link| link.member == far).unwrap();
    let party = pairs.participant.as_deref_mut().unwrap();
    (link, party)
}

/// (ended, direct, inbound) of the link at `at` to the member at `far`.
fn state(room: &Room, at: usize, far: usize) -> (bool, bool, bool) {
    let far = room.members[far].id;
    let link = room.members[at].pairs.links.iter().find(|link| link.member == far).unwrap();
    (link.ended, link.direct, link.inbound)
}

/// The waiting interval of the route that carries the pair with `far`.
fn waiting(party: &mut Participant, far: &Id) -> Option<(u64, u64)> {
    let slot = party.carrying(far).expect("the route through C still carries the pair");
    party.carrier(slot).unwrap().waiting
}

#[test]
fn a_late_accept_gives_a_waiting_relay_route_back_at_once_and_recovers_once() {
    let mut room = relay_through_c(hub_pair());
    let d = room.members[D].id;
    // B hands a packet to the route through C, and nothing comes back: the route waits for
    // D's acknowledgement, and the frame is queued on it (not owed to the hub).
    let packet = room.packet(B, D, b"waiting on C");
    let (now, mut held) = (room.now, Vec::new());
    assert_eq!(room.members[B].pairs.route(&packet, now, &mut |path, frame| { held.push(wire_of(path, frame)); true }), Some(true));
    assert!(!held.is_empty());
    let (link, party) = link_and_party(&mut room, B, D);
    assert!(waiting(party, &d).is_some(), "the route waits");
    assert!(link.session.next_relay().is_none(), "the frame is queued on the route");
    assert!(link.ended && !link.direct);
    // B already acknowledged D's offer; D's ACCEPT of B's own offer arrives late.
    link.inbound = true;
    let mut frame = [0; PAIR_FRAME];
    assert_eq!(link.opened(Some(&mut *party), PairPacket::DirectActive, &[], None, now, &mut frame, &mut |_, _| true), None);
    // At once: the route waits no more and the prefix is the hub's again; the link recovered.
    assert_eq!(waiting(party, &d), None, "the waiting route is given back");
    assert!(link.session.next_relay().is_some(), "relay_lost: the queued frame is owed to the hub again");
    assert!(!link.ended && link.direct && link.inbound, "recovered");
    // The hub takes the prefix again (as `flush` would); a second DirectActive then changes
    // nothing: no second give-back, the link stays recovered.
    while let Some(sequence) = link.session.next_relay().map(|(sequence, _)| sequence) {
        assert!(link.session.relay_queued(sequence));
    }
    assert_eq!(link.opened(Some(&mut *party), PairPacket::DirectActive, &[], None, now, &mut frame, &mut |_, _| true), None);
    assert_eq!(waiting(party, &d), None);
    assert!(link.session.next_relay().is_none(), "nothing given back twice");
    assert!(!link.ended && link.direct && link.inbound, "recovered once");
}

/// As `Room::deliver`, but a wire `lose` names is lost on its way (and so is all it would cause).
fn deliver_dropping(room: &mut Room, from: usize, sent: Vec<Wire>, lose: &mut dyn FnMut(usize, &Wire) -> bool) {
    let mut work = VecDeque::from([(from, sent)]);
    while let Some((from, sent)) = work.pop_front() {
        for wire in sent {
            if lose(from, &wire) { continue; }
            work.extend(room.carry(from, vec![wire]));
        }
    }
}

/// As `Room::pass` (each member's tick, then its recovery), with `lose` on every wire.
fn pass_dropping(room: &mut Room, lose: &mut dyn FnMut(usize, &Wire) -> bool) {
    for at in 0..room.members.len() {
        let (now, mut sent) = (room.now, Vec::new());
        room.members[at].pairs.tick(now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
        room.members[at].pairs.recover(now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
        deliver_dropping(room, at, sent, lose);
    }
    room.host_turn();
}

#[test]
fn the_peers_stream_after_a_lost_accept_gives_a_waiting_relay_route_back_at_once_and_recovers_once() {
    let mut room = relay_through_c(hub_pair());
    let (b, d) = (room.members[B].id, room.members[D].id);
    // Recovery as `release::recover`, but the second ACCEPT on the B–D pair (and any after it)
    // is lost on the hub: one end finished both directions, the other committed the peer's
    // direction and still waits for the ACCEPT of its own offer (the core's `one_end_finished`).
    let dropped = Cell::new(0u32);
    let accepts = Cell::new(0u32);
    let mut lose = |from: usize, wire: &Wire| -> bool {
        let Wire::Hub(to, frame) = wire else { return false };
        let pair = (from == B && *to == d) || (from == D && *to == b);
        if !pair || !matches!(wire_view::classify(frame), Some(FrameView::Pair(view)) if view.kind == PairKind::Accept) { return false; }
        accepts.set(accepts.get() + 1);
        if accepts.get() < 2 { return false; }
        dropped.set(dropped.get() + 1);
        true
    };
    let until = room.now + 40_000;
    let finished = (false, true, true);
    let waiting_end = (true, false, true);
    let (x, y) = loop {
        assert!(room.now < until, "no ACCEPT was lost within the recovery");
        room.now += 50;
        pass_dropping(&mut room, &mut lose);
        let (bs, ds) = (state(&room, B, D), state(&room, D, B));
        assert!(bs != finished || ds != finished, "both ends finished: the lost ACCEPT was not the last");
        if dropped.get() == 0 { continue; }
        match (bs, ds) {
            (s, t) if s == finished && t == waiting_end => break (B, D),
            (s, t) if s == waiting_end && t == finished => break (D, B),
            other => panic!("not one end finished after the lost ACCEPT: {other:?}"),
        }
    };
    let far = room.members[x].id;
    // The waiting end's route through C waits for an acknowledgement, as a relay turn that
    // handed a frame on and heard nothing back leaves it.
    let now = room.now;
    {
        let (link, party) = link_and_party(&mut room, y, x);
        let slot = party.carrying(&far).expect("the route through C still carries the pair");
        party.carrier(slot).unwrap().waiting = Some((now, link.delivered));
    }
    // The finished end's game broadcast goes straight to the waiting end: the opened stream
    // frame completes its return (`stream_completed` in `Pairs::direct`).
    let broadcast = room.broadcast(x, &[0x5c, 0x01]);
    room.stream(x, &broadcast);
    let (link, party) = link_and_party(&mut room, y, x);
    assert_eq!(waiting(party, &far), None, "the waiting route is given back at once");
    assert!(!link.ended && link.direct && link.inbound, "recovered");
    assert!(!link.session.take_direct_active(), "the core told it once, and the stream entry took it");
    // A second call changes nothing: the core's word is spent and the link already recovered.
    let slot = party.carrying(&far).unwrap();
    party.carrier(slot).unwrap().waiting = Some((now, link.delivered));
    link.stream_completed(Some(&mut *party));
    assert_eq!(waiting(party, &far), Some((now, link.delivered)), "nothing given back twice");
    assert!(!link.ended && link.direct && link.inbound, "recovered once");
}
