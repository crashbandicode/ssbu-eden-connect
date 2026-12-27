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
fn arrived(room: &Room, at: usize, sent: &[u8]) -> usize {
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
    // Large frames, all in one moment: more than 32 KiB of them in one window.
    let sent: Vec<_> = (0..40u8).map(|n| {
        let frame = room.broadcast(B, &[&[0x75, n][..], &[7; 900][..]].concat());
        room.stream(B, &frame);
        frame
    }).collect();
    room.now += 16;
    room.pass();
    for frame in &sent { assert_eq!(arrived(&room, D, frame), 1); }
    let to_d = counts(&room, B, D);
    assert!(to_d.via_sent > 0 && to_d.hub > 0 && to_d.via_sent + to_d.hub == 40, "{to_d:?}");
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
    room.hub.round_trips(&mut |address| if sockets.contains(&address) { 40 } else { 0 });
    assert!(room.hub.seats.iter().all(|seat| seat.rtt_ms == 40));
    room.hub.round_trips(&mut |_| 0);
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
