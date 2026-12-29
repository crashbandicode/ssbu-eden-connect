//! Ruling 1006 (G7) with Ruling 1007: a consenting guest carries the gameplay of a pair that
//! cannot go direct. B (0) and D (2) are relayed through C (1) (`relay_through_c`); B–C and
//! C–D are direct. Rows on real rooms: every copy for D through C and none through the host;
//! the hand-over fence; the volunteer leaving mid-stream; B's own allowance spent; the hub
//! round trips reach the coordinator.

use super::release::relay_through_c;
use super::*;
use super::super::ack_trace::StreamCounts;

fn counts(room: &Room, at: usize, to: usize) -> StreamCounts {
    let far = room.members[to].id;
    room.members[at].pairs.links.iter().find(|link| link.member == far).unwrap().stream.counts
}

/// How often the game frame of `sent` reached the member at `at`.
pub(super) fn arrived(room: &Room, at: usize, sent: &[u8]) -> usize {
    let (route, body) = Route::read(sent).unwrap();
    room.members[at].got.iter().filter(|wire| Route::read(wire).is_some_and(|(r, b)| r.from == route.from && b == body)).count()
}

/// B's broadcasts, one a pass every 16 ms.
fn frames(room: &mut Room, tag: u8, count: u8) -> Vec<Vec<u8>> {
    (0..count).map(|n| {
        let frame = room.broadcast(B, &[tag, n]);
        room.stream(B, &frame);
        room.now += 16;
        room.pass();
        frame
    }).collect()
}

#[test]
fn a_relayed_pairs_gameplay_goes_through_the_volunteer_once_and_never_through_the_host() {
    let mut room = relay_through_c(hub_pair());
    let sent = frames(&mut room, 0x71, 40);
    for frame in &sent {
        assert_eq!(arrived(&room, D, frame), 1, "D once");
        assert_eq!(arrived(&room, C, frame), 1, "C once");
    }
    let to_d = counts(&room, B, D);
    assert_eq!((to_d.via_sent, to_d.hub), (40, 0), "{to_d:?}");
    assert_eq!(counts(&room, D, B).via_received, 40);
    // C forwarded the 40 copies and the feedback both ways, each once.
    let feedback = counts(&room, D, B).acks + counts(&room, B, D).acks;
    assert_eq!(room.members[C].pairs.stream_forwarded(), (40 + u64::from(feedback), 0, 0));
    // The relayed pair stays on the host path: its receipt is no direct evidence.
    assert!(room.members[B].pairs.links.iter().any(|link| link.member == room.members[D].id && link.on_host()));
}

#[test]
fn a_hand_over_fences_the_volunteer_and_the_copies_go_through_the_host() {
    let mut room = relay_through_c(hub_pair());
    room.members[B].pairs.succession = Some(Box::new(Succession { since: room.now, ..Default::default() }));
    let sent = frames(&mut room, 0x72, 5);
    for frame in &sent { assert_eq!(arrived(&room, D, frame), 1); }
    let to_d = counts(&room, B, D);
    assert_eq!((to_d.via_sent, to_d.hub), (0, 5));
}

#[test]
fn the_volunteer_leaving_mid_stream_moves_the_copies_to_the_host_and_none_arrives_twice() {
    let mut room = relay_through_c(hub_pair());
    let mut sent = frames(&mut room, 0x73, 10);
    room.leave(C);
    // C was index 1; D is now at index 1.
    let d = 1;
    for n in 0..10u8 {
        let frame = room.broadcast(B, &[0x74, n]);
        room.stream(B, &frame);
        room.now += 16;
        room.pass();
        sent.push(frame);
    }
    for frame in &sent { assert!(arrived(&room, d, frame) <= 1); }
    for frame in &sent[10..] { assert_eq!(arrived(&room, d, frame), 1); }
    // With C gone B has no direct guest pair: the frames are the one hub broadcast (R1002 C2).
    let to_d = counts(&room, B, d);
    assert_eq!((to_d.via_sent, to_d.hub, to_d.single), (10, 0, 10), "{to_d:?}");
}

#[test]
fn a_spent_allowance_sends_the_copy_through_the_host_and_one_to_one_still_flows() {
    let mut room = relay_through_c(hub_pair());
    // Large frames, all in one moment: more of them in one window than the sender's allowance
    // takes (Ruling 1346: 374,850 B, `tunnel_budget::WINDOW` mirrors the core's). Each copy costs
    // more than its frame, so one frame more than the window holds in frame bytes overruns it.
    let size = room.broadcast(B, &[&[0x75, 0, 0][..], &[7; 900][..]].concat()).len();
    let count = crate::p2p::tunnel_budget::WINDOW / size + 1;
    let sent: Vec<_> = (0..count).map(|n| {
        let frame = room.broadcast(B, &[&[0x75][..], &(n as u16).to_be_bytes()[..], &[7; 900][..]].concat());
        room.stream(B, &frame);
        frame
    }).collect();
    room.now += 16;
    room.pass();
    for frame in &sent { assert_eq!(arrived(&room, D, frame), 1); }
    let to_d = counts(&room, B, D);
    assert!(to_d.via_sent > 0 && to_d.hub > 0 && to_d.via_sent + to_d.hub == count as u32, "{to_d:?}");
    assert!(to_d.via_budget > 0, "{to_d:?}");
    let packet = room.packet(B, D, b"one to one");
    assert!(room.send(B, &packet));
    super::release::pump(&mut room);
    assert_eq!(room.members[D].got.last(), Some(&packet));
}

/// Ruling 1007 4: the host's round trip to each seated member is kept on its seat for the
/// relay pass, which hands the endpoints' figures to the core's bound (tested in the core).
#[test]
fn the_hosts_round_trips_reach_the_coordinators_relay_pass() {
    let mut room = hub_pair();
    let sockets: Vec<_> = room.members.iter().map(|member| member.socket).collect();
    room.hub.round_trips(&mut |address, _| RelayLegSample { srtt_ms: if sockets.contains(&address) { 40 } else { 0 }, ..RelayLegSample::default() });
    assert!(room.hub.seats.iter().all(|seat| seat.rtt_ms == 40));
    room.hub.round_trips(&mut |_, _| RelayLegSample::default());
    assert!(room.hub.seats.iter().all(|seat| seat.rtt_ms == 0));
}
/// Ruling 1011 C2: a class Stream envelope on its way opens at its endpoint while a planned
/// hand-over is pending there: `relay_in` has no hand-over fence on the receive path (only a
/// standby slot's envelope is refused). Sending stays fenced: the next copy goes by the host.
#[test]
fn a_relayed_frame_in_flight_opens_while_a_hand_over_is_pending() {
    let mut room = relay_through_c(hub_pair());
    let frame = room.broadcast(B, b"in flight");
    let (now, mut out) = (room.now, Vec::new());
    assert_eq!(room.members[B].pairs.route(&frame, now, &mut |path, sealed| { out.push(wire_of(path, sealed)); true }), Some(true));
    // The hand-over begins at both endpoints before the envelope arrives.
    for at in [B, D] { room.members[at].pairs.succession = Some(Box::new(Succession { since: now, ..Default::default() })); }
    room.deliver(B, out);
    assert_eq!(arrived(&room, D, &frame), 1);
    assert_eq!(counts(&room, D, B).via_received, 1);
    let next = room.broadcast(B, b"after");
    room.stream(B, &next);
    assert_eq!(arrived(&room, D, &next), 1);
    assert_eq!((counts(&room, B, D).via_sent, counts(&room, B, D).hub), (1, 1));
}

/// Ruling 1011 C3: the sums of a pair the round-trip bound left on the creator's path are
/// given to the log once per new pair of sums.
#[test]
fn the_round_trip_bound_reports_each_new_pair_of_sums_once() {
    let mut room = relay_through_c(hub_pair());
    assert_eq!(room.hub.hub_rtt_kept(), None);
    super::release::coordinator_mut(&mut room).routes_mut().rtt_sums = (91, 0);
    assert_eq!(room.hub.hub_rtt_kept(), Some((91, 0)));
    assert_eq!(room.hub.hub_rtt_kept(), None);
    super::release::coordinator_mut(&mut room).routes_mut().rtt_sums = (96, 0);
    assert_eq!(room.hub.hub_rtt_kept(), Some((96, 0)));
}

/// Inject measured costs into the genuine admitted controls. The room's topology and
/// grant/stream/release paths are real; network timing is supplied rather than slept.
pub(super) fn route_sample(room: &mut Room, as_guest: usize, to: usize, rtt: u16, loss: u16) {
    route_samples(room, as_guest, &[(to, rtt, loss)]);
}

pub(super) fn route_samples(room: &mut Room, as_guest: usize, samples: &[(usize, u16, u16)]) {
    let targets: Vec<_> = samples.iter().map(|&(to, rtt, loss)| (room.members[to].id, rtt, loss)).collect();
    route_samples_ids(room, as_guest, &targets);
}

/// As `route_samples`, by member identity (the creator has no member index).
pub(super) fn route_samples_ids(room: &mut Room, as_guest: usize, targets: &[(Id, u16, u16)]) {
    let member = &mut room.members[as_guest];
    let roster = member.pairs.roster.unwrap();
    let mut legs = [RelayLegSample::default(); 8];
    for &(target, rtt, loss) in targets {
        legs[roster.members().binary_search(&target).unwrap()] = RelayLegSample {
            srtt_ms: rtt, rttvar_ms: 0, loss_basis_points: loss,
        };
    }
    let consent = member.pairs.participant.as_ref().unwrap().consent();
    let mut frame = [0; CONTROL_FRAME];
    let n = member.pairs.control.seal_route_report_v2(consent, legs, u16::MAX, 0, room.now, room.now, &mut frame).unwrap();
    room.hub.heard(&member.id, &frame[..n]);
}

#[test]
fn the_chairs_own_route_row_is_one_the_core_stores() {
    let mut room = Room::secure_with_routing(3, &[], (1 << B) | (1 << D));
    room.settle();
    room.announce();
    let legs = [room.members[B].id, room.members[D].id]
        .map(|id| (id, RelayLegSample { srtt_ms: 20, rttvar_ms: 3, loss_basis_points: 10 }));
    // A fresh report slot: nothing the room's own passes stored is within it.
    let now = room.now + 10_000;
    let coordinator = super::release::coordinator_mut(&mut room);
    coordinator.at(now);
    assert!(coordinator.chair_legs(legs.into_iter()), "a row above the core's spare limit is dropped whole");
}

#[test]
fn room_routes_choose_the_chair_only_after_three_reports_and_return_to_direct_when_it_heals() {
    // C is a published-build-style member (no room-routing capability).
    let mut room = Room::secure_with_routing(3, &[], (1 << B) | (1 << D));
    room.settle();
    assert!(!room.members[C].pairs.control.room_routing());
    assert_eq!(room.members[C].pairs.participant.as_ref().unwrap().member.consent(), None);
    assert!(room.members[B].pairs.participant.as_ref().unwrap().member.consent().is_some());
    let (host_legs, ids) = ([room.members[B].socket, room.members[D].socket], [room.members[B].id, room.members[D].id]);
    let start = room.now + 10_000;
    for round in 0..3 {
        room.now = start + 2_000 * round;
        let now = room.now;
        super::release::coordinator_mut(&mut room).at(now);
        route_sample(&mut room, B, D, 100, 0);
        route_sample(&mut room, D, B, 100, 0);
        room.hub.round_trips(&mut |addr, capable| {
            assert_eq!(capable, host_legs.contains(&addr));
            RelayLegSample { srtt_ms: 20, rttvar_ms: 0, loss_basis_points: 0 }
        });
        assert_eq!(room.announce().grants, if round == 2 { 2 } else { 0 });
    }
    for (index, other) in [(B, ids[1]), (D, ids[0])] {
        assert!(room.members[index].pairs.links.iter().any(|link| link.member == other && link.chair_stream.is_some() && link.direct));
    }
    room.hear_routes();
    let frame = room.broadcast(B, b"chair carries one copy");
    room.stream(B, &frame);
    assert_eq!(arrived(&room, D, &frame), 1);
    assert_eq!(counts(&room, B, D).via_sent, 1);
    assert_eq!(arrived(&room, C, &frame), 1);

    // The direct lane heals. Since core ff3c86f (Ruling 1266) the room transport's loss figure
    // decides nothing (it counts late ACKs); a chair detour costed only by the room transport
    // returns when the direct pair is as good as the detour again.
    for round in 1..=6 {
        room.now = start + 4_000 + 2_000 * round;
        let now = room.now;
        super::release::coordinator_mut(&mut room).at(now);
        route_sample(&mut room, B, D, 10, 0);
        route_sample(&mut room, D, B, 10, 0);
        room.hub.round_trips(&mut |_, _| RelayLegSample { srtt_ms: 20, rttvar_ms: 0, loss_basis_points: 0 });
        room.announce();
        // A healthy return drains (Ruling 1250 Goal B): the chair stream stays for the drain.
        if room.members[B].pairs.links.iter().all(|link| link.chair_stream.is_none() || link.chair_drain.is_some()) { break; }
    }
    room.now += 1_000;
    room.pass();
    assert!(room.members[B].pairs.links.iter().all(|link| link.chair_stream.is_none()));
    let frame = room.broadcast(B, b"direct recovered");
    room.stream(B, &frame);
    assert_eq!(arrived(&room, D, &frame), 1);
    assert_eq!(counts(&room, B, D).via_sent, 1);
}

#[test]
fn expired_room_relay_stops_while_its_release_waits_behind_older_control() {
    let mut room = Room::secure_with_routing(3, &[], (1 << B) | (1 << C) | (1 << D));
    room.settle();
    let start = room.now + 10_000;
    for round in 0..3 {
        room.now = start + 2_000 * round;
        let now = room.now;
        super::release::coordinator_mut(&mut room).at(now);
        route_samples(&mut room, B, &[(D, 100, 0), (C, 10, 0)]);
        route_samples(&mut room, D, &[(B, 100, 0), (C, 10, 0)]);
        route_samples(&mut room, C, &[(B, 10, 0), (D, 10, 0)]);
        assert_eq!(room.announce().grants, if round == 2 { 3 } else { 0 });
    }

    let pairs = &mut room.members[B].pairs;
    let party = pairs.participant.as_deref_mut().unwrap();
    let slot = participant::current_slots().find(|&slot| {
        party.carrier(slot).is_some_and(|carrier| carrier.room_route())
    }).unwrap();
    let now = room.now + 10_001;
    assert!(party.carrier(slot).unwrap().room_route_failed(now));
    pairs.outbox.push_back(Box::from(&b"older control"[..]));
    pairs.tick(now, &mut |_, _| false);
    assert!(pairs.participant.as_deref_mut().unwrap().withdrawn(slot).is_some());
    // A consent change meanwhile ends no room grant at the chair: the release is still owed.
    drop_routes(pairs.participant.as_deref_mut().unwrap(), &mut pairs.links, None, &mut |_, _| false);
    assert!(pairs.participant.as_deref_mut().unwrap().withdrawn(slot).is_some());
    let is_release = |frame: &[u8]| frame.starts_with(participant::RELEASE);
    let mut releases = 0;
    let mut send = |_: Path<'_>, frame: &[u8]| { releases += usize::from(is_release(frame)); true };
    pairs.participate(now, &mut send);
    pairs.outbox.pop_front().unwrap();
    pairs.participate(now, &mut send);
    pairs.participate(now, &mut send);
    assert_eq!(releases, 1);
}

/// Ruling 1248: real grants on a direct pair. The report fixture supplies measured legs.
pub(super) fn room_detour(guest_carrier: bool) -> Room {
    let capable = (1 << B) | (1 << D) | if guest_carrier { 1 << C } else { 0 };
    let mut room = Room::secure_with_routing(3, &[], capable);
    room.settle();
    let start = room.now + 10_000;
    for round in 0..3 {
        room.now = start + 2_000 * round;
        let now = room.now;
        super::release::coordinator_mut(&mut room).at(now);
        if guest_carrier {
            route_samples(&mut room, B, &[(D, 100, 0), (C, 10, 0)]);
            route_samples(&mut room, D, &[(B, 100, 0), (C, 10, 0)]);
            route_samples(&mut room, C, &[(B, 10, 0), (D, 10, 0)]);
        } else {
            route_sample(&mut room, B, D, 100, 0);
            route_sample(&mut room, D, B, 100, 0);
            room.hub.round_trips(&mut |_, _| RelayLegSample { srtt_ms: 20, rttvar_ms: 0, loss_basis_points: 0 });
        }
        assert_eq!(room.announce().grants, if round != 2 { 0 } else if guest_carrier { 3 } else { 2 });
    }
    if guest_carrier { super::release::pump(&mut room); }
    room
}

fn captured(room: &mut Room, wire: &[u8]) -> Vec<Wire> {
    let mut sent = Vec::new();
    assert_eq!(room.members[B].pairs.route(wire, room.now, &mut |path, frame| {
        sent.push(wire_of(path, frame));
        true
    }), Some(true));
    sent
}

fn pair_kind(frame: &[u8], kind: PairKind) -> bool {
    matches!(wire_view::classify(frame), Some(FrameView::Pair(view)) if view.kind == kind)
}

fn check_one_to_one_detour(guest_carrier: bool) {
    let mut room = room_detour(guest_carrier);
    // Core a94f31b (R34, Ruling 1345): a route carries game data only once its end has heard
    // the far end. Through a guest carrier B hears D a pass or two after the grant (traced: B's
    // end rejects D's first announcements until its own end has proved). A copy sent before then
    // goes the old way and is not lost; the product's passes then open the route.
    if guest_carrier {
        let first = room.broadcast(B, b"before the route opened");
        assert_eq!(room.stream(B, &first), Some(true));
        assert_eq!(counts(&room, B, D).via_sent, 0, "the first copy goes through the host");
        for _ in 0..4 {
            room.now += 50;
            room.pass();
            super::release::pump(&mut room);
        }
        assert_eq!(arrived(&room, D, &first), 1, "the first copy arrived through the host");
    }
    room.hear_routes();
    if guest_carrier { super::release::pump(&mut room); }
    let broadcast = room.broadcast(B, b"room detour broadcast");
    assert_eq!(room.stream(B, &broadcast), Some(true));
    if guest_carrier { super::release::pump(&mut room); }
    assert_eq!(arrived(&room, D, &broadcast), 1);
    assert_eq!(counts(&room, B, D).via_sent, 1, "the broadcast takes the detour");

    let unicast = room.packet(B, D, b"room detour one to one");
    let sent = captured(&mut room, &unicast);
    assert_eq!(sent.len(), 1);
    let via_room = |wire: &Wire| match wire {
        Wire::Direct(to, _) if guest_carrier => *to == room.members[C].socket,
        Wire::Hub(member, frame) if !guest_carrier => {
            *member == room.members[D].id && pair_kind(frame, PairKind::Stream)
        }
        _ => false,
    };
    assert!(via_room(&sent[0]), "one-to-one must follow the broadcast's room route");
    room.deliver(B, sent);
    if guest_carrier { super::release::pump(&mut room); }
    assert_eq!(arrived(&room, D, &unicast), 1);
    assert_eq!(counts(&room, B, D).via_sent, 2);

    // Blackhole only the detour copies. Direct remains available. Find the first pass
    // which can deliver each kind again, and inspect the restored one-to-one lane.
    let start = room.now;
    let mut recovered = None;
    for elapsed in (0u64..=ACK_WAIT_MS * 2).step_by(10) {
        room.now = start + elapsed;
        let broadcast = room.broadcast(B, &[&[0x89], &elapsed.to_be_bytes()[..]].concat());
        let unicast = room.packet(B, D, &[&[0x8a], &elapsed.to_be_bytes()[..]].concat());
        let mut copies = captured(&mut room, &broadcast);
        let addressed = captured(&mut room, &unicast);
        assert_eq!(addressed.len(), 1);

        let d = room.members[D].socket;
        let straight = |wire: &Wire, kind| matches!(wire, Wire::Direct(to, data)
            if *to == d && pair_kind(data, kind));
        let stream_returned = copies.iter().any(|wire| straight(wire, PairKind::Stream));
        assert_eq!(stream_returned, straight(&addressed[0], PairKind::Data), "unicast and stream return in the same pass");
        if stream_returned {
            copies.extend(addressed);
            room.deliver(B, copies);
            assert_eq!(arrived(&room, D, &broadcast), 1);
            assert_eq!(arrived(&room, D, &unicast), 1);
            recovered = Some(elapsed);
            break;
        }
    }
    assert!(recovered.is_some(), "carrier loss returns both classes within the existing stream bound");
}

#[test]
fn r1248_one_to_one_follows_the_guest_carrier_and_returns_once() {
    check_one_to_one_detour(true);
}

#[test]
fn r1248_one_to_one_follows_the_creator_and_returns_once() {
    check_one_to_one_detour(false);
}

/// Ruling 1356: every route kind carries BOTH directions. Guest carrier, the creator as carrier,
/// and a volunteer, right after the grant, in the product's pass order: B and D each stream a
/// copy to the other on every pass. Every copy arrives exactly once in each direction, and every
/// one but the first copy of a direction goes over the route (R34: a copy sent before the end
/// has heard the far end goes the old way, and is not lost).
#[test]
fn every_route_kind_carries_both_directions_without_loss() {
    for kind in ["guest carrier", "creator carrier", "volunteer"] {
        let mut room = match kind {
            "guest carrier" => room_detour(true),
            "creator carrier" => room_detour(false),
            _ => super::release::relay_through_c(hub_pair()),
        };
        let mut sent: Vec<(usize, usize, Vec<u8>, bool)> = Vec::new();
        for k in 0..8u8 {
            for (from, to) in [(B, D), (D, B)] {
                let frame = room.broadcast(from, &[0xd0, from as u8, k]);
                let before = counts(&room, from, to).via_sent;
                assert_eq!(room.stream(from, &frame), Some(true));
                sent.push((from, to, frame, counts(&room, from, to).via_sent > before));
            }
            room.now += 50;
            room.pass();
            for at in [B, D] {
                let (_, taken) = room.relay_turn(at, true);
                room.deliver(at, taken);
            }
            let (now, mut out) = (room.now, Vec::new());
            room.members[C].pairs.forward_transit(now, &mut |path, frame| { out.push(wire_of(path, frame)); true });
            room.deliver(C, out);
        }
        for _ in 0..4 {
            room.now += 50;
            room.pass();
            let (now, mut out) = (room.now, Vec::new());
            room.members[C].pairs.forward_transit(now, &mut |path, frame| { out.push(wire_of(path, frame)); true });
            room.deliver(C, out);
        }
        for (from, to) in [(B, D), (D, B)] {
            let mine: Vec<_> = sent.iter().filter(|(f, t, ..)| *f == from && *t == to).collect();
            for (k, (_, _, frame, _)) in mine.iter().enumerate() {
                assert_eq!(arrived(&room, to, frame), 1, "{kind}: copy {k} of {from}>{to} arrived once");
            }
            assert!(mine.iter().skip(1).all(|(.., via)| *via), "{kind}: {from}>{to} after the first copy goes over the route");
        }
    }
}