//! Ruling 1002 (G2): a guest's own game broadcast goes to every other member exactly once, by
//! exactly one route: on the pair's stream lane to a member whose pair is direct, as an
//! addressed room packet through the host to the creator and to a member whose pair is not,
//! never through a participant relay; the one hub broadcast where C2 keeps it. Rows on real
//! rooms (real host, member controls, pair sessions and the core's stream lane).

use super::release::relay_through_c;
use super::*;
use super::super::ack_trace::StreamCounts;

/// The game frame inside a room packet, and its endpoints.
fn read(wire: &[u8]) -> (Route, Vec<u8>) {
    let (route, frame) = Route::read(wire).unwrap();
    (route, frame.to_vec())
}

/// How often the game frame of `sent` reached the member at `to` (None: the creator), and
/// how each copy came: its destination address and flag.
fn arrivals(room: &Room, to: Option<usize>, sent: &[u8]) -> Vec<(Ipv4Addr, bool)> {
    let (from, frame) = read(sent);
    let got = to.map_or(&room.host_got, |at| &room.members[at].got);
    got.iter().map(|wire| read(wire)).filter(|(route, copy)| route.from == from.from && *copy == frame)
        .map(|(route, _)| (*route.to.ip(), route.broadcast)).collect()
}

/// The links' stream counts of the member at `at`, towards the member at `to`.
fn counts(room: &Room, at: usize, to: usize) -> StreamCounts {
    let far = room.members[to].id;
    room.members[at].pairs.links.iter().find(|link| link.member == far).unwrap().stream.counts
}

/// Each recipient: the member at `at` (or the creator) got the broadcast once, under its own
/// address and unflagged on either route (Ruling 1004 C). The links' counts tell the routes.
fn once(room: &Room, sent: &[u8], to: Option<usize>) {
    let own = to.map_or(HOST, |at| room.members[at].room);
    assert_eq!(arrivals(room, to, sent), [(own, false)], "recipient {to:?}");
}

/// Three guests, every pair direct (B 0, C 1, D 2), the creator at HOST.
fn all_direct() -> Room {
    let mut room = Room::of(3);
    room.settle();
    assert_eq!(room.links(), [(2, 2), (2, 2), (2, 2)]);
    room
}

#[test]
fn a_guests_broadcast_reaches_each_member_once_straight_and_the_creator_once_through_the_host() {
    let mut room = all_direct();
    let forwarded = room.forwarded;
    let sent = room.broadcast(0, b"frame 1");
    // Red on a4d0dc96: the links left the broadcast to the host (None).
    assert_eq!(room.stream(0, &sent), Some(true));
    once(&room, &sent, Some(1));
    once(&room, &sent, Some(2));
    // The creator's copy: an ordinary addressed room packet, its own address, unflagged.
    once(&room, &sent, None);
    assert_eq!(room.forwarded, forwarded, "no pair frame through the host");
    for to in [1, 2] {
        let c = counts(&room, 0, to);
        assert_eq!((c.sent, c.hub, c.single), (1, 0, 0));
        assert_eq!(counts(&room, to, 0).received, 1);
    }
    assert_eq!((room.members[0].pairs.stream.counts.hub, room.members[0].pairs.stream.counts.single), (1, 0));
}

#[test]
fn a_mixed_room_sends_straight_where_the_pair_is_direct_and_through_the_host_elsewhere() {
    // B–D (0–2) never reach each other straight; B–C and C–D do.
    let mut room = Room::of(3);
    let (b, d) = (room.members[0].socket, room.members[2].socket);
    room.apart.extend([(b, d), (d, b)]);
    room.settle();
    let link = |room: &Room, at: usize, to: usize| { let far = room.members[to].id; room.members[at].pairs.links.iter().any(|link| link.member == far && link.direct && !link.ended) };
    assert!(link(&room, 0, 1) && !link(&room, 0, 2));
    for n in 0..5u8 {
        let sent = room.broadcast(0, &[b'f', n]);
        assert_eq!(room.stream(0, &sent), Some(true));
        once(&room, &sent, Some(1));
        once(&room, &sent, Some(2));
        once(&room, &sent, None);
    }
    assert_eq!((counts(&room, 0, 1).sent, counts(&room, 0, 1).hub), (5, 0));
    assert_eq!((counts(&room, 0, 2).sent, counts(&room, 0, 2).hub), (0, 5));
}

#[test]
fn a_granted_relay_carries_the_relayed_pairs_copy_and_the_creator_gets_its_own() {
    // B–D on the host path with a proved relay route through C; B–C direct. Ruling 1006
    // replaced R1002's relay exclusion: D's copy goes by the volunteer, the creator's by the
    // host, C's straight.
    let mut room = relay_through_c(hub_pair());
    let carried = room.forwarded;
    let sent = room.broadcast(B, b"frame");
    let (now, mut out) = (room.now, Vec::new());
    assert_eq!(room.members[B].pairs.route(&sent, now, &mut |path, frame| { out.push(wire_of(path, frame)); true }), Some(true));
    assert_eq!(out.iter().filter(|wire| matches!(wire, Wire::Direct(_, frame) if participant::envelope(frame))).count(), 1, "D's copy by the volunteer");
    assert_eq!(out.iter().filter(|wire| matches!(wire, Wire::Room(_))).count(), 1, "the creator's copy");
    room.deliver(B, out);
    once(&room, &sent, Some(C));
    once(&room, &sent, Some(D));
    once(&room, &sent, None);
    assert_eq!(room.forwarded, carried, "no pair frame through the host either");
}

#[test]
fn the_one_hub_broadcast_stays_where_no_copy_may_go() {
    // No pair direct.
    let mut room = Room::of(3);
    room.reach = false;
    room.settle();
    let sent = room.broadcast(0, b"nobody direct");
    assert_eq!(room.stream(0, &sent), None);
    for to in [Some(1), Some(2), None] { assert_eq!(arrivals(&room, to, &sent), [(Ipv4Addr::BROADCAST, true)]); }
    assert_eq!((room.members[0].pairs.stream.counts.single, counts(&room, 0, 1).single), (1, 1));

    let mut room = all_direct();
    // Too large for the stream lane: the copy would not fit beside the feedback figure.
    let large = room.broadcast(0, &[7; STREAM_PAYLOAD_MAX]);
    assert!(large.len() > STREAM_PAYLOAD_MAX);
    assert_eq!(room.stream(0, &large), None);
    let fits = room.broadcast(0, &[7; STREAM_PAYLOAD_MAX - 40]);
    assert!(fits.len() <= STREAM_PAYLOAD_MAX);
    assert_eq!(room.stream(0, &fits), Some(true));
    // A member whose address the map lacks: all or none.
    let lost = room.members[2].id;
    room.members[0].pairs.map.retain(|(member, _)| *member != lost);
    let sent = room.broadcast(0, b"map short");
    assert_eq!(room.stream(0, &sent), None);
    for to in [Some(1), Some(2), None] { assert_eq!(arrivals(&room, to, &sent).len(), 1); }
}

#[test]
fn a_hand_over_keeps_the_one_broadcast_from_the_retire_until_the_roster_names_the_followed_host() {
    let mut room = all_direct();
    let creator = room.members[0].pairs.roster.unwrap().coordinator();
    // An attempt under way, before any Retire: the creator is still the creator.
    room.members[0].pairs.succession = Some(Box::new(Succession { since: room.now, ..Default::default() }));
    let sent = room.broadcast(0, b"before the retire");
    assert_eq!(room.stream(0, &sent), Some(true));
    // Verified Retire, not yet followed: the one hub broadcast.
    room.members[0].pairs.succession.as_deref_mut().unwrap().retired = true;
    let sent = room.broadcast(0, b"handing over");
    assert_eq!(room.stream(0, &sent), None);
    // Followed, but the roster still names the old creator: still one broadcast. What the
    // real follow leaves (N9): `host` taken, the followed member kept in `following`. The
    // whole path from the Retire to the new host's roster is in `handover_follower.rs`.
    let other = room.members[1].id;
    let s = room.members[0].pairs.succession.as_deref_mut().unwrap();
    (s.settled, s.host, s.following) = (true, None, Some(other));
    let sent = room.broadcast(0, b"stale roster");
    assert_eq!(room.stream(0, &sent), None);
    // The roster names the host this guest followed: copies again.
    room.members[0].pairs.succession.as_deref_mut().unwrap().following = Some(creator);
    let sent = room.broadcast(0, b"followed");
    assert_eq!(room.stream(0, &sent), Some(true));
    for to in [Some(1), Some(2), None] { assert_eq!(arrivals(&room, to, &sent).len(), 1); }
}

#[test]
fn a_pair_that_stalls_in_the_middle_of_the_stream_falls_back_and_no_frame_arrives_twice() {
    let mut room = all_direct();
    let mut frames = Vec::new();
    // Frames every 16 ms; from the fourth the B–C direct path is lost both ways.
    let (b, c) = (room.members[0].socket, room.members[1].socket);
    for n in 0..40u8 {
        if n == 3 { room.apart.extend([(b, c), (c, b)]); }
        let sent = room.broadcast(0, &[b's', n]);
        assert_eq!(room.stream(0, &sent), Some(true));
        frames.push(sent);
        room.now += 16;
        room.pass();
    }
    let link = counts(&room, 0, 1);
    assert_eq!(link.stalls, 1, "the core's stall reading sent B–C back to the host once");
    let fallen = room.members[0].pairs.links.iter().find(|link| link.member == room.members[1].id).unwrap();
    assert!(fallen.on_host());
    // C got every frame at most once; the first three (straight) and the last ten (through
    // the host, once the core held or the pair fell back) exactly once. The creator and D got every frame exactly once.
    for sent in &frames {
        assert!(arrivals(&room, Some(1), sent).len() <= 1);
        once(&room, sent, Some(2));
        once(&room, sent, None);
    }
    for sent in &frames[..3] { once(&room, sent, Some(1)); }
    for sent in &frames[30..] { once(&room, sent, Some(1)); }
    assert_eq!(link.sent + link.hub, 40);
    assert!(link.sent >= 3 && link.hub >= 10, "{link:?}");
}

#[test]
fn a_stream_copy_is_handed_to_the_room_only_from_its_member_and_to_this_guest() {
    let mut room = all_direct();
    let (c_room, d_room, socket) = (room.members[1].room, room.members[2].room, room.members[0].socket);
    let c = room.members[1].id;
    // B seals copies itself: one named to D (not C), one forged as from D, one still flagged.
    let forged = {
        let mut wire = room.broadcast(2, b"as D");
        assert!(RoomAddressing::readdress(&mut wire, c_room, false));
        wire
    };
    let mut to_d = room.broadcast(0, b"for D");
    assert!(RoomAddressing::readdress(&mut to_d, d_room, false));
    let flagged = room.broadcast(0, b"flagged");
    let mut good = room.broadcast(0, b"for C");
    assert!(RoomAddressing::readdress(&mut good, c_room, false));
    let now = room.now;
    for (wire, delivered) in [(&to_d, false), (&forged, false), (&flagged, false), (&good, true)] {
        let link = room.members[0].pairs.links.iter_mut().find(|link| link.member == c).unwrap();
        let mut frame = [0; PAIR_FRAME];
        let (to, n) = link.session.seal_stream(wire, &mut frame, now).unwrap();
        assert_eq!(to, room.members[1].socket);
        let member = &mut room.members[1];
        assert!(member.pairs.inbox().offer(socket, &frame[..n]));
        let got = member.pairs.direct(now, &mut noise, &mut |_, _| true).map(<[u8]>::to_vec);
        assert_eq!(got.is_some(), delivered);
        if let Some(got) = got {
            let (route, _) = read(&got);
            // As sent: addressed to this guest, unflagged (Ruling 1004 C).
            assert_eq!((*route.to.ip(), route.broadcast), (c_room, false));
        }
    }
    assert_eq!(counts(&room, 1, 0).received, 1);
}

/// Ruling 1005 B: the split is decided before any copy, on the host queue's half budget with a
/// hub copy for every other member; without that room the whole frame is the one broadcast.
#[test]
fn a_frame_is_split_only_while_the_host_queue_keeps_half_its_budget() {
    let mut room = all_direct();
    let sent = room.broadcast(0, b"no room");
    let (now, mut out) = (room.now, Vec::new());
    let asked = std::cell::Cell::new(None);
    let full = |count: usize, len: usize| { asked.set(Some((count, len))); false };
    assert_eq!(room.members[0].pairs.route_within(&sent, now, &full, &mut |path, frame| { out.push(wire_of(path, frame)); true }), None);
    assert!(out.is_empty(), "nothing sealed or queued");
    assert_eq!(asked.get(), Some((3, sent.len())));
    assert_eq!(room.members[0].pairs.stream.counts.single, 1);
    room.routed(0, sent.clone());
    for to in [Some(1), Some(2), None] { assert_eq!(arrivals(&room, to, &sent), [(Ipv4Addr::BROADCAST, true)]); }
    // With room, the next frame is split.
    let sent = room.broadcast(0, b"room");
    let (now, mut out) = (room.now, Vec::new());
    let len = sent.len();
    assert_eq!(room.members[0].pairs.route_within(&sent, now, &|count, at| count == 3 && at == len, &mut |path, frame| { out.push(wire_of(path, frame)); true }), Some(true));
    room.deliver(0, out);
    for to in [Some(1), Some(2), None] { once(&room, &sent, to); }
}
