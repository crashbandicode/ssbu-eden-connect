//! Ruling 1250/1251 (CONTRACT-creator-links.md, section 7): the creator is an ordinary pair
//! member with every guest that agreed the creator-links bit (bit 3). Real rooms: the real
//! SecureRendezvous host and guests (`secure_room`), the product Hub on the host's seat
//! controls, the product Pairs on the guests' controls, the room's own coordinator pool.
//!
//! B (0), C (1), D (2) are guests; the creator is the Hub (`CREATOR` as a sender index).
//! In the mixed rows C agreed room routing but not creator links (an older 0.3.1 build).

use super::release::coordinator_mut;
use super::*;
use super::super::ack_trace::StreamCounts;

/// The endpoints' relay turns, the carrier's forwarding turn and the creator's own turn.
fn pump(room: &mut Room) {
    for _ in 0..4 {
        super::release::pump(room);
        room.host_turn();
    }
}

/// Room routing on all three guests; creator links on B and D only (C is the older member).
fn mixed() -> Room {
    let mut room = Room::secure_with_creator_links(3, (1 << B) | (1 << C) | (1 << D), (1 << B) | (1 << D));
    room.settle();
    room
}

fn creator(room: &Room) -> Id { room.hub.creator.unwrap() }

/// The guest at `at`'s link to the creator.
fn guest_link<'r>(room: &'r Room, at: usize) -> Option<&'r Link> {
    let creator = creator(room);
    room.members[at].pairs.links.iter().find(|link| link.member == creator)
}

/// The creator's own link to the guest at `at`.
fn own_link<'r>(room: &'r Room, at: usize) -> Option<&'r Link> {
    let member = room.members[at].id;
    room.hub.own.as_deref().and_then(|own| own.links.iter().find(|link| link.member == member))
}

fn direct_both_ways(link: Option<&Link>) -> bool {
    link.is_some_and(|link| link.direct && link.inbound && !link.ended)
}

/// How often the game frame of `sent` reached the member at `at`.
fn arrived(room: &Room, at: usize, sent: &[u8]) -> usize {
    let (route, body) = Route::read(sent).unwrap();
    room.members[at].got.iter().filter(|wire| Route::read(wire).is_some_and(|(r, b)| r.from == route.from && b == body)).count()
}

/// How often the game frame of `sent` reached the creator's own game.
fn host_arrived(room: &Room, sent: &[u8]) -> usize {
    let (route, body) = Route::read(sent).unwrap();
    room.host_got.iter().filter(|wire| Route::read(wire).is_some_and(|(r, b)| r.from == route.from && b == body)).count()
}

fn own_counts(room: &Room, at: usize) -> StreamCounts { own_link(room, at).unwrap().stream.counts }

/// Chatter both ways between the creator and every guest until the creator links settle.
fn prove(room: &mut Room) {
    for _ in 0..40 {
        room.now += 50;
        room.pass();
        if [B, D].iter().all(|&at| direct_both_ways(guest_link(room, at)) && direct_both_ways(own_link(room, at))) { return; }
    }
    panic!("the creator links did not prove");
}

/// R1251 item 6 and contract section 4 step 2: the frame carries no candidates; the creator
/// probes only the seat's observed room address, the guest only its room connection's remote.
#[test]
fn creator_link_is_introduced_only_with_the_bit() {
    let mut room = mixed();
    // B and D hold a link to the creator; C (no bit) has none and keeps its two guest links.
    assert!(guest_link(&room, B).is_some() && guest_link(&room, D).is_some());
    assert!(guest_link(&room, C).is_none());
    assert_eq!(room.members[C].pairs.links.len(), 2);
    assert_eq!(room.hub.own.as_deref().map_or(0, |own| own.links.len()), 2);
    assert!(own_link(&room, C).is_none(), "the creator sends a member without the bit no introduction naming itself");
    assert!(room.ended.is_empty() && room.retired.is_empty(), "nothing an older member cannot open");
    // Candidates: exactly one each, the already proved room address.
    let host = room.host_socket;
    for at in [B, D] {
        assert_eq!(guest_link(&room, at).unwrap().candidates, { let mut c = [None; PAIR_CANDIDATES_MAX]; c[0] = Some(host); c });
        let seat = room.hub.seats.iter().find(|seat| seat.member == room.members[at].id).unwrap().address;
        assert_eq!(own_link(&room, at).unwrap().candidates, { let mut c = [None; PAIR_CANDIDATES_MAX]; c[0] = Some(seat); c });
        assert!(guest_link(&room, at).unwrap().local.is_none() && own_link(&room, at).unwrap().local.is_none());
    }
    prove(&mut room);
    // Direct at once on the room address: no extra hop against the room connection.
    let direct = room.direct;
    let to_b = room.host_packet(B, b"creator to B");
    assert_eq!(room.host_send(&to_b), Some(true));
    assert_eq!(arrived(&room, B, &to_b), 1);
    assert_eq!(room.direct, direct + 1, "one datagram, straight to B's room address");
    let to_host = room.packet_to_host(B, b"B to creator");
    assert!(room.send(B, &to_host));
    assert_eq!(host_arrived(&room, &to_host), 1);
    // The older member plays with the creator over the room connection exactly as today.
    let to_c = room.host_packet(C, b"creator to C");
    assert_eq!(room.host_send(&to_c), None, "left to the room server as today");
    let from_c = room.packet_to_host(C, b"C to creator");
    let now = room.now;
    assert_eq!(room.members[C].pairs.route(&from_c, now, &mut |_, _| panic!("no link to the creator")), None);
    // Its guest pairs are untouched: C–B and C–D still direct.
    assert_eq!(room.members[C].pairs.links(), (2, 2));
}

/// The creator–B pair is slow straight, C is a fast carrier: the creator's broadcast and
/// one-to-one, and B's one-to-one to the creator, take the detour through C once each, and
/// all return straight once the direct leg heals; no copy is lost or doubled on the way.
#[test]
fn creator_one_to_one_and_broadcast_follow_the_room_detour_and_return_once() {
    let mut room = Room::secure_with_creator_links(3, (1 << B) | (1 << C) | (1 << D), (1 << B) | (1 << C) | (1 << D));
    room.settle();
    prove(&mut room);
    let start = room.now + 10_000;
    // Three report rounds: creator–B 100 ms straight, both legs through C 10 ms.
    for round in 0..3 {
        room.now = start + 2_000 * round;
        report_creator_detour(&mut room, 100);
        let grants = room.announce().grants;
        if round == 2 { assert!(grants >= 2, "B and C are told the creator pair's grant"); }
    }
    let (creator, b) = (creator(&room), room.members[B].id);
    let grant = *room.coordinator().granted().find(|g| g.endpoints.contains(&creator)).expect("a room route for the creator pair");
    assert!(grant.endpoints.contains(&b) && grant.relay == Some(room.members[C].id), "{grant:?}");
    room.host_turn();
    assert!(room.coordinator().granted().any(|g| g.endpoints.contains(&creator) && g.told & 3 == 3), "the creator opened its own end");
    assert!(room.hub.participant.as_deref_mut().unwrap().carrier(0).is_some(), "the creator's carrier holds the route");
    pump(&mut room);
    assert!(room.coordinator().granted().any(|g| g.endpoints.contains(&creator)), "the route is still granted");
    assert!(room.members[C].pairs.participant.as_deref().unwrap().forwarded().iter().any(Option::is_some), "C forwards for the pair");
    let c_socket = room.members[C].socket;
    assert_eq!(room.members[C].pairs.links.iter().find(|link| link.member == creator).and_then(|link| link.route), Some(room.host_socket), "C's leg to the creator");
    assert_eq!(own_link(&room, C).and_then(|link| link.route), Some(c_socket), "the creator's leg to C");
    let rejected = (room.hub.participant.as_deref().unwrap().rejected(), room.members[B].pairs.relay_dropped(), room.members[C].pairs.relay_dropped(), room.hub.own_inbox().unwrap().relay_dropped());
    assert!(room.members[B].pairs.participant.as_deref_mut().unwrap().carrier(0).is_some(), "B holds its end");
    assert!(room.members[B].pairs.participant.as_deref_mut().unwrap().carrier(0).is_some_and(|carrier| carrier.proved()), "B's end proved; rejected/dropped {rejected:?}");
    assert!(room.hub.participant.as_deref_mut().unwrap().carrier(0).is_some(), "the creator's carrier still holds the route");
    assert!(room.hub.own_carrying(&b), "the creator's end proved its own endpoint path");

    let mut sent = Vec::new();
    for n in 0..20u8 {
        let broadcast = room.host_broadcast(&[0x91, n]);
        assert_eq!(room.host_stream(&broadcast), Some(true), "the creator splits like a guest");
        let one = room.host_packet(B, &[0x92, n]);
        assert_eq!(room.host_send(&one), Some(true));
        let back = room.packet_to_host(B, &[0x93, n]);
        assert!(room.send(B, &back));
        pump(&mut room);
        room.now += 16;
        room.pass();
        sent.push((broadcast, one, back));
    }
    for (broadcast, one, back) in &sent {
        for at in [B, C, D] { assert_eq!(arrived(&room, at, broadcast), 1); }
        assert_eq!(arrived(&room, B, one), 1);
        assert_eq!(host_arrived(&room, back), 1);
    }
    let to_b = own_counts(&room, B);
    assert!(to_b.via_sent >= 40 && to_b.hub == 0, "{to_b:?}");
    // C carried it; the chair never carries its own pair.
    assert!(room.members[C].pairs.stream_forwarded().0 >= 60);

    // The direct leg heals: a healthy return (EDMI 21 at B and C; the creator's own drain).
    for round in 0..3 {
        room.now += 2_000;
        let _ = round;
        report_creator_detour(&mut room, 10);
        room.announce();
    }
    let mut after = Vec::new();
    for n in 0..20u8 {
        let broadcast = room.host_broadcast(&[0x94, n]);
        room.host_stream(&broadcast);
        let one = room.host_packet(B, &[0x95, n]);
        room.host_send(&one);
        let back = room.packet_to_host(B, &[0x96, n]);
        room.send(B, &back);
        pump(&mut room);
        room.now += 16;
        room.pass();
        after.push((broadcast, one, back));
    }
    for (broadcast, one, back) in sent.iter().chain(&after) {
        assert_eq!(arrived(&room, B, broadcast), 1, "no duplicate, nothing lost");
        assert_eq!(arrived(&room, B, one), 1);
        assert_eq!(host_arrived(&room, back), 1);
    }
    assert!(!room.hub.own_carrying(&room.members[B].id), "returned straight");
    assert!(direct_both_ways(own_link(&room, B)) && direct_both_ways(guest_link(&room, B)));
    assert!(room.retired.is_empty() && room.ended.is_empty());
}

/// The creator–B direct leg is lost: the pair falls back to the room connection, and B stays
/// a member; every packet still arrives once on the room connection.
#[test]
fn creator_link_loss_keeps_the_member() {
    let mut room = mixed();
    prove(&mut room);
    let (host, b) = (room.host_socket, room.members[B].socket);
    room.apart.extend([(host, b), (b, host)]);
    let mut sent = Vec::new();
    // One packet each way per 100 ms: fewer than the direct window (8) wait before the
    // fall-back, so none is the stream-lane overflow that Ruling 1004 B lets go like UDP.
    for n in 0..30u8 {
        let one = room.host_packet(B, &[0xa1, n]);
        room.host_send(&one);
        let back = room.packet_to_host(B, &[0xa2, n]);
        room.send(B, &back);
        room.now += 100;
        room.pass();
        sent.push((one, back));
    }
    assert!(own_link(&room, B).is_some_and(Link::on_host), "back on the room connection");
    assert!(guest_link(&room, B).is_some_and(Link::on_host));
    for (n, (one, back)) in sent.iter().enumerate() {
        assert_eq!(arrived(&room, B, one), 1, "creator to B, packet {n}");
        assert_eq!(host_arrived(&room, back), 1, "B to the creator, packet {n}");
    }
    // Membership is the room connection's: B keeps its seat; nothing ended or retired.
    assert!(room.hub.seats.iter().any(|seat| seat.member == room.members[B].id && !seat.retired));
    assert!(room.retired.is_empty() && room.ended.is_empty());
    // D's creator link is untouched.
    assert!(direct_both_ways(own_link(&room, D)) && direct_both_ways(guest_link(&room, D)));
}

/// Coordinator 12-29 point 1: the core cannot know the room address, so SSC enforces it. The
/// creator's end answers a probe only from the seat's observed room address; the guest's end
/// only from its room connection's remote address. A probe from any other source is dropped.
#[test]
fn creator_link_answers_only_the_room_addresses() {
    let mut room = Room::secure_with_creator_links(3, (1 << B) | (1 << C) | (1 << D), 1 << B);
    let stranger = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 77), 4_077);
    // Settled with no direct datagram carried: the links exist and nothing is proved yet.
    room.reach = false;
    room.settle();
    room.reach = true;
    assert!(guest_link(&room, B).is_some() && own_link(&room, B).is_some(), "B and the creator hold their link");
    let (host, b_socket) = (room.host_socket, room.members[B].socket);
    // One whole pass of B and of the creator (route probes and, past the first proof's
    // deadline, recovery probes), read and not delivered: what went straight, and where.
    fn passes(room: &mut Room) -> Vec<(SocketAddrV4, Vec<u8>)> {
        let (now, mut out) = (room.now, Vec::new());
        room.members[B].pairs.tick(now, &mut |path, frame| { out.push(wire_of(path, frame)); true });
        room.members[B].pairs.recover(now, &mut noise, &mut |path, frame| { out.push(wire_of(path, frame)); true });
        room.hub.own_tick(now, &mut noise, &mut |path, frame| { out.push(wire_of(path, frame)); true });
        room.hub.own_recover(now, &mut noise, &mut |path, frame| { out.push(wire_of(path, frame)); true });
        out.into_iter().filter_map(|wire| match wire { Wire::Direct(to, frame) if frame.starts_with(b"EDMP") => Some((to, frame)), _ => None }).collect()
    }
    let mut creator_probe = None;
    for _ in 0..80 {
        for (to, frame) in passes(&mut room) {
            assert!(to == host || to == b_socket, "a creator link probes only the room addresses");
            if to == b_socket { creator_probe.get_or_insert(frame); }
        }
        if creator_probe.is_some() { break; }
        room.now += PROBE_EVERY_MS;
    }
    let creator_probe = creator_probe.expect("the creator probes B");
    let now = room.now;
    // The creator's probe from a stranger's address: B answers nothing and proves nothing.
    assert!(room.members[B].pairs.inbox().offer(stranger, &creator_probe));
    let mut sent = Vec::new();
    while room.members[B].pairs.direct(now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true }).is_some() {}
    assert!(sent.is_empty() && passes(&mut room).iter().all(|(to, _)| *to == host), "no answer to another source");
    assert!(guest_link(&room, B).unwrap().route.is_none());
    // From the room connection's address B answers, to that address only.
    assert!(room.members[B].pairs.inbox().offer(host, &creator_probe));
    let mut sent = Vec::new();
    while room.members[B].pairs.direct(now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true }).is_some() {}
    let mut answers: Vec<_> = sent.into_iter().filter_map(|wire| match wire { Wire::Direct(to, frame) if frame.starts_with(b"EDMP") => Some((to, frame)), _ => None }).collect();
    if answers.is_empty() { answers = passes(&mut room).into_iter().filter(|(to, _)| *to == host).collect(); }
    assert!(answers.iter().all(|(to, _)| *to == host));
    let answer = answers.pop().expect("B answers the creator's probe").1;
    // B's answer from a stranger's address: the creator takes nothing from it.
    let inbox = room.hub.own_inbox().expect("the creator's own links have an inbox");
    let mut sent = Vec::new();
    inbox.offer(stranger, &answer);
    while room.hub.own_direct(now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true }).is_some() {}
    assert!(sent.is_empty(), "no answer to another source");
    assert!(own_link(&room, B).unwrap().route.is_none(), "nothing proved from another source");
    // The same answer from B's observed room address is taken: the proof goes on there.
    inbox.offer(b_socket, &answer);
    while room.hub.own_direct(now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true }).is_some() {}
    let taken = own_link(&room, B).unwrap().route == Some(b_socket)
        || sent.iter().any(|wire| matches!(wire, Wire::Direct(to, _) if *to == b_socket))
        || passes(&mut room).iter().any(|(to, _)| *to == b_socket);
    assert!(taken, "the creator takes B's answer from its room address");
}

/// Contract section 4 step 9: a renewed room code changes no key of the creator pair.
#[test]
fn code_renewal_keeps_the_creator_link() {
    let mut room = mixed();
    prove(&mut room);
    let before = own_link(&room, B).unwrap().session.identity();
    assert!(room.renew_code(), "the host renewed its code");
    room.pass();
    let after = own_link(&room, B).unwrap().session.identity();
    assert_eq!(before.pair, after.pair);
    assert!(direct_both_ways(own_link(&room, B)) && direct_both_ways(guest_link(&room, B)));
    let one = room.host_packet(B, b"after renewal");
    assert_eq!(room.host_send(&one), Some(true));
    assert_eq!(arrived(&room, B, &one), 1);
    let back = room.packet_to_host(B, b"and back");
    assert!(room.send(B, &back));
    assert_eq!(host_arrived(&room, &back), 1);
}

/// Report legs that make the creator–B pair `straight` ms one way round and both legs
/// through C 10 ms, from B, C and the creator's own pair sampler.
fn report_creator_detour(room: &mut Room, straight: u16) {
    let now = room.now;
    coordinator_mut(room).at(now);
    let creator = creator(room);
    let (b, c, d) = (room.members[B].id, room.members[C].id, room.members[D].id);
    super::relay_stream::route_samples_ids(room, B, &[(creator, straight, 0), (c, 10, 0), (d, 10, 0)]);
    super::relay_stream::route_samples_ids(room, C, &[(creator, 10, 0), (b, 10, 0), (d, 10, 0)]);
    // D is a slower candidate than C: the detour is C's.
    super::relay_stream::route_samples_ids(room, D, &[(creator, 20, 0), (b, 20, 0), (c, 10, 0)]);
    // The creator's own pair sampler: the separate local observe (not the room RTTs).
    room.hub.observe_creator_pairs(now, &mut |member| RelayLegSample {
        srtt_ms: if *member == b { straight } else if *member == d { 20 } else { 10 }, rttvar_ms: 0, loss_basis_points: 0,
    });
    room.hub.round_trips(&mut |_, _| RelayLegSample { srtt_ms: 10, rttvar_ms: 0, loss_basis_points: 0 });
}
