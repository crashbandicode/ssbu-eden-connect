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
fn guest_link(room: &Room, at: usize) -> Option<&Link> {
    let creator = creator(room);
    room.members[at].pairs.links.iter().find(|link| link.member == creator)
}

/// The creator's own link to the guest at `at`.
fn own_link(room: &Room, at: usize) -> Option<&Link> {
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

/// A member that left keeps its link until the creator's next turn. A packet of the creator's
/// game for it meanwhile is the room server's, as today, and never a failed send (which ends
/// the room).
#[test]
fn a_packet_for_a_member_that_left_is_never_a_failed_send() {
    let mut room = mixed();
    let packet = room.host_packet(B, b"for a member that left");
    let member = room.members[B].id;
    let seat = room.hub.seats.iter().find(|seat| seat.member == member).unwrap().seat;
    room.hub.released(seat);
    assert!(own_link(&room, B).is_some(), "the link goes on the creator's next turn");
    assert_eq!(room.host_send(&packet), None);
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
    // Core a94f31b (R34, Ruling 1345): a route carries game data only once its end has heard
    // the far end. The first pass's two copies for B (its broadcast copy and its one-to-one) go
    // the old way and arrive (above); every later one goes over the route: 2 + 38 = 40.
    let per_pass = 2;
    assert!(to_b.via_sent == 40 - per_pass && to_b.hub == 0, "{to_b:?}");
    let at_b = guest_link(&room, B).map(|link| link.stream.counts).unwrap();
    assert_eq!(at_b.via_received, 40 - per_pass, "B took every copy of the route: {at_b:?}");
    // C carried it; the chair never carries its own pair.
    assert!(room.members[C].pairs.stream_forwarded().0 >= 60);

    // The direct leg heals: a healthy return (EDMI 21 at B and C; the creator's own drain),
    // decided within six report rounds as in `return_drain` (the core's qualification decides
    // how many; core 387e93e counts only past stamps).
    for _ in 0..6 {
        room.now += 2_000;
        report_creator_detour(&mut room, 10);
        room.announce();
        if !room.hub.own_carrying(&b) { break; }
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
    room.settle();
    let (host, b_socket) = (room.host_socket, room.members[B].socket);
    for _ in 0..80 {
        room.now += 50;
        room.pass();
        if direct_both_ways(guest_link(&room, B)) && direct_both_ways(own_link(&room, B)) { break; }
    }
    // Proved on exactly the room addresses, both ends.
    assert_eq!(own_link(&room, B).unwrap().route, Some(b_socket));
    assert_eq!(guest_link(&room, B).unwrap().route, Some(host));
    // Probes and recovery probes: only to and from those addresses, never another source.
    for (link, room_address) in [(own_link(&room, B).unwrap(), b_socket), (guest_link(&room, B).unwrap(), host)] {
        for recovering in [false, true] {
            assert!(link.permits(room_address, recovering));
            assert!(!link.permits(stranger, recovering), "no probe to or from another source");
        }
    }
    // Each end's real direct frame, arriving from a stranger's address: neither opens it.
    let now = room.now;
    let (mut from_creator, mut from_b) = (Vec::new(), Vec::new());
    let one = room.host_packet(B, b"to B");
    room.hub.own_route(&one, now, &|_, _| true, &mut |path, frame| { from_creator.push(wire_of(path, frame)); true });
    let back = room.packet_to_host(B, b"to the creator");
    room.members[B].pairs.route(&back, now, &mut |path, frame| { from_b.push(wire_of(path, frame)); true });
    let straight = |sent: &[Wire], to: SocketAddrV4| sent.iter().find_map(|wire| match wire { Wire::Direct(at, frame) if *at == to => Some(frame.clone()), _ => None });
    let (to_b, to_creator) = (straight(&from_creator, b_socket).expect("straight to B"), straight(&from_b, host).expect("straight to the creator"));
    assert!(room.members[B].pairs.inbox().offer(stranger, &to_b));
    assert_eq!(room.members[B].pairs.direct(now, &mut noise, &mut |_, _| true), None, "B opens nothing from another source");
    room.hub.own_inbox().unwrap().offer(stranger, &to_creator);
    assert_eq!(room.hub.own_direct(now, &mut noise, &mut |_, _| true), None, "the creator opens nothing from another source");
    assert_eq!((own_link(&room, B).unwrap().route, guest_link(&room, B).unwrap().route), (Some(b_socket), Some(host)));
    // From the room addresses the same frames open once.
    room.deliver(CREATOR, from_creator);
    room.deliver(B, from_b);
    assert_eq!(arrived(&room, B, &one), 1);
    assert_eq!(host_arrived(&room, &back), 1);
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

/// One report round of a room whose B–D pair is slow straight (100 ms) while both reach the
/// creator in 12 ms: B's and D's rows, the creator's own pair rows with `pair_loss` on its leg
/// to B, and the room transport's row with `transport_loss` on every seat.
fn report_chair_detour(room: &mut Room, transport_loss: u16, pair_loss: u16) {
    let now = room.now;
    coordinator_mut(room).at(now);
    let creator = creator(room);
    let (b, d) = (room.members[B].id, room.members[D].id);
    super::relay_stream::route_samples_ids(room, B, &[(creator, 12, 0), (d, 100, 0)]);
    super::relay_stream::route_samples_ids(room, D, &[(creator, 12, 0), (b, 100, 0)]);
    room.hub.observe_creator_pairs(now, &mut |member| RelayLegSample {
        srtt_ms: 12, rttvar_ms: 0, loss_basis_points: if *member == b { pair_loss } else { 0 },
    });
    room.hub.round_trips(&mut |_, _| RelayLegSample { srtt_ms: 20, rttvar_ms: 0, loss_basis_points: transport_loss });
}

/// Whether the member at `at` sends its stream for the member at `to` through the chair now.
fn chair_carries(room: &Room, at: usize, to: usize) -> bool {
    let far = room.members[to].id;
    room.members[at].pairs.links.iter().any(|link| link.member == far && link.chair_stream.is_some() && link.chair_drain.is_none())
}

fn pair_counts(room: &Room, at: usize, to: usize) -> StreamCounts {
    let far = room.members[to].id;
    room.members[at].pairs.links.iter().find(|link| link.member == far).unwrap().stream.counts
}

/// Ruling 1266 at SSC's own boundary. The creator carries B–D, costed from the pair rows SSC
/// feeds (`observe_creator_pairs`, the rows `own_tick` gives the pool). (a) The room
/// transport's loss figure (late ACKs of a stalled guest) decides nothing: the detour stays.
/// (b) Datagram loss on a creator leg, read from the creator's pair row, ends it after three
/// reports (or one step later, when the same loss moves another pair first): an immediate
/// release, no drain, and the next broadcast goes straight.
#[test]
fn a_chair_detour_ignores_the_room_transports_loss_and_ends_on_pair_loss() {
    // C has no room routing, so the creator is the only carrier for B–D.
    let mut room = Room::secure_with_creator_links(3, (1 << B) | (1 << D), (1 << B) | (1 << D));
    room.settle();
    prove(&mut room);
    let start = room.now + 10_000;
    for round in 0..3 {
        room.now = start + 2_000 * round;
        report_chair_detour(&mut room, 0, 0);
        assert_eq!(room.announce().grants, if round == 2 { 2 } else { 0 });
    }
    assert!(chair_carries(&room, B, D) && chair_carries(&room, D, B), "the chair detour is granted from the pair rows");

    // (a) Three rounds of 3 % room-transport loss beside clean pair rows.
    for round in 3..6 {
        room.now = start + 2_000 * round;
        report_chair_detour(&mut room, 300, 0);
        room.announce();
        assert!(chair_carries(&room, B, D) && chair_carries(&room, D, B), "round {round}: the room transport's loss ended the detour");
    }
    room.hear_routes();
    let carried = room.broadcast(B, b"still by the chair");
    room.stream(B, &carried);
    assert_eq!(arrived(&room, D, &carried), 1);
    let via = pair_counts(&room, B, D).via_sent;
    assert_eq!(via, 1, "the copy for D went through the chair");

    // (b) 3 % datagram loss on the creator's leg to B. The third report qualifies the return.
    // The core acts on one pair per step, in roster order, and the same loss first moves the
    // creator's own pair with B off its lossy link; the chair route then ends on the next step.
    let mut ended = None;
    for round in 6..10 {
        room.now = start + 2_000 * round;
        report_chair_detour(&mut room, 0, 300);
        room.announce();
        if !chair_carries(&room, B, D) {
            ended = Some(round);
            break;
        }
    }
    assert!(matches!(ended, Some(8 | 9)), "pair loss ends the detour on the third report or the step after it: {ended:?}");
    for at in [B, D] {
        assert!(room.members[at].pairs.links.iter().all(|link| link.chair_stream.is_none() && link.chair_drain.is_none()), "released at once, without a drain");
    }
    let straight = room.broadcast(B, b"straight after the loss");
    room.stream(B, &straight);
    assert_eq!(arrived(&room, D, &straight), 1);
    assert_eq!(pair_counts(&room, B, D).via_sent, via, "nothing more through the chair");
}

/// Owed check (brief item 4): the heap the creator's own links take in a full room (three
/// guests, every link proved and a full direct window to one of them): the links with their
/// sessions and windows, the inbox and the two frame buffers. Measured by what dropping it frees:
/// 14,176 bytes on the host at ac9a60b.
const OWN_HEAP_WITH_THREE: usize = 16 * 1024;

#[test]
fn the_creators_own_links_take_a_bounded_heap_with_three_guests() {
    let mut room = Room::secure_with_creator_links(3, (1 << B) | (1 << C) | (1 << D), (1 << B) | (1 << C) | (1 << D));
    room.settle();
    prove(&mut room);
    room.reach = false;
    for n in 0..8u8 {
        let one = room.host_packet(B, &[0xc1, n]);
        room.host_send(&one);
    }
    let own = room.hub.own.take().expect("the creator holds its links");
    assert_eq!(own.links.len(), 3);
    const BASE: usize = 1 << 40;
    HEAP.with(|heap| heap.set((BASE, BASE, true)));
    drop(own);
    let (live, _, _) = HEAP.with(|heap| heap.replace((0, 0, false)));
    let freed = BASE - live;
    assert!(freed <= OWN_HEAP_WITH_THREE, "the creator's own links with three guests: {freed} bytes");
}

/// a0d9's review note: the host's gate keeps an ordinary game datagram at one prefix compare.
/// Every datagram a creator link or a guest link sends straight (probe, recovery probe, data,
/// stream copy, feedback) and every relay envelope starts with it; nothing else does, and the
/// pair inbox takes nothing without it.
#[test]
fn every_pair_datagram_has_the_gates_prefix_and_game_datagrams_do_not() {
    let mut room = mixed();
    prove(&mut room);
    let (now, mut sent) = (room.now, Vec::new());
    let one = room.host_packet(B, b"one");
    room.hub.own_route(&one, now, &|_, _| true, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
    let all = room.host_broadcast(b"all");
    room.hub.own_route(&all, now, &|_, _| true, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
    let back = room.packet_to_host(B, b"back");
    room.members[B].pairs.route(&back, now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
    for _ in 0..4 {
        room.now += PROBE_EVERY_MS;
        let now = room.now;
        room.hub.own_tick(now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
        room.hub.own_recover(now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
        room.members[B].pairs.tick(now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
    }
    let straight: Vec<Vec<u8>> = sent.into_iter().filter_map(|wire| match wire { Wire::Direct(_, frame) => Some(frame), _ => None }).collect();
    assert!(straight.len() >= 3, "the passes sent datagrams straight");
    assert!(straight.iter().all(|frame| pair_prefix(frame)));
    assert!(pair_prefix(&participant::envelope_with([5; 16], 40)));
    // A room packet, an ENet command and an empty datagram: no prefix, and no inbox takes them.
    let inbox = room.hub.own_inbox().unwrap();
    for game in [one.clone(), vec![0x80, 0x00, 0x12, 0x34, 0x01], Vec::new()] {
        assert!(!pair_prefix(&game));
        assert!(!inbox.offer(room.members[B].socket, &game));
    }
}

/// a0d9 (review of c058e63, Ruling 1295 F): a bare chair feedback frame takes its place in the
/// receiver's trace. Over the creator's chair detour D sends B data, so B owes it feedback;
/// B, with nothing of its own to send, sends that feedback bare (no packet) through the chair on
/// its own turns, then B sends data. D's link to B saw every frame of B's sequence: nothing counted missing.
/// Before c058e63 the bare frame was dropped ahead of the trace: one hole per feedback frame.
#[test]
fn a_bare_chair_feedback_frame_leaves_no_hole_in_the_trace() {
    let mut room = Room::secure_with_creator_links(3, (1 << B) | (1 << D), (1 << B) | (1 << D));
    room.settle();
    prove(&mut room);
    let start = room.now + 10_000;
    for round in 0..3 {
        room.now = start + 2_000 * round;
        report_chair_detour(&mut room, 0, 0);
        room.announce();
    }
    assert!(chair_carries(&room, B, D) && chair_carries(&room, D, B), "the chair detour is up");
    // a0d9: B gets chair data and has nothing of its own to send (no data of B's is waiting
    // to be resent), so its acknowledgement goes as a frame without a packet (n == 0).
    let owed = room.broadcast(D, b"data that B acknowledges");
    room.stream(D, &owed);
    assert_eq!(arrived(&room, B, &owed), 1);
    // B's own turns, with no game data of its own: its feedback for D goes bare.
    // B's stream sequence as D's trace saw it: a bare frame moves it, without game data.
    let top = |room: &Room| room.members[D].pairs.links.iter().find(|link| link.member == room.members[B].id).unwrap().stream.top();
    let before = top(&room);
    let mut bare = false;
    for _ in 0..20 {
        // B's own turn alone: nothing else (no retransmission of data) reaches D meanwhile.
        room.now += 50;
        room.turn(B);
        if top(&room) > before { bare = true; break; }
    }
    assert!(bare, "B sent its feedback bare through the chair and D's trace took its place");
    let second = room.broadcast(B, b"data after the feedback");
    room.stream(B, &second);
    assert_eq!(arrived(&room, D, &second), 1);
    assert!(chair_carries(&room, B, D), "still over the chair");
    assert_eq!(pair_counts(&room, D, B).missing, 0, "the bare feedback frame is in D's trace");
}