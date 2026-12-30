//! 0.3.2: joining through a room member (CONTRACT-admission-through-member.md, Rulings
//! 1259–1261), the SSC parts that need no new core call:
//! - a room connection through a carrier has no direct leg: neither end of the creator link
//!   takes the room transport's address (the carrier's) as a candidate, and without a creator
//!   endpoint from the room record the pair stays on the room connection (R1260 A; co11 in
//!   `carried_creator_direct`);
//! - the creator's control buffer holds an admission flight (R1259 F);
//! - an optional control that the room connection's queue cannot take is not sealed, and the
//!   member keeps its seat and its control order (R1259 E).

use super::secure_room::{TUNNELED_HINT, UTC};
use super::*;

fn creator(room: &Room) -> Id { room.hub.creator.unwrap() }

fn guest_link(room: &Room, at: usize) -> Option<&Link> {
    let creator = creator(room);
    room.members[at].pairs.links.iter().find(|link| link.member == creator)
}

fn own_link(room: &Room, at: usize) -> Option<&Link> {
    let member = room.members[at].id;
    room.hub.own.as_deref().and_then(|own| own.links.iter().find(|link| link.member == member))
}

fn link_to(room: &Room, at: usize, to: usize) -> Option<&Link> {
    let member = room.members[to].id;
    room.members[at].pairs.links.iter().find(|link| link.member == member)
}

/// B joined through a carrier and has no creator endpoint from its room record. The creator link
/// has no candidate on either end, never takes the transport address (the carrier's) and sends
/// nothing straight; B's end starts on the room connection, the creator's falls back there at the
/// first proof's deadline (co11: it is not started blocked). The other members get B's observed hint, never that address. Packets between
/// the creator and B still arrive once, on the room connection.
#[test]
fn a_tunneled_member_has_no_direct_leg_and_never_the_carriers_address() {
    let mut room = Room::secure_tunneled(3, (1 << B) | (1 << C) | (1 << D), (1 << B) | (1 << C) | (1 << D), 1 << B);
    room.settle();
    let (host, b_socket) = (room.host_socket, room.members[B].socket);
    let none = [None; PAIR_CANDIDATES_MAX];
    let (own, guest) = (own_link(&room, B).expect("the creator holds its link to B"), guest_link(&room, B).expect("B holds its link to the creator"));
    assert_eq!(own.candidates, none, "the creator takes no address for B: its transport is the carrier's");
    assert_eq!(guest.candidates, none, "B takes no address for the creator: its room connection is the carrier's");
    assert!(guest.on_host(), "a guest with no creator endpoint from its room record starts on the room connection");
    // co11: the creator's end is not started blocked; with no address it waits for the pair's own
    // proof, which this guest never starts, and falls back at the first proof's deadline.
    assert!(!own.direct && own.route.is_none(), "nothing straight from the creator's end");
    for (link, address) in [(own, b_socket), (guest, host)] {
        for recovering in [false, true] { assert!(!link.permits(address, recovering)); }
    }
    // C and D are introduced to B with B's observed hint, never its transport address.
    for at in [C, D] {
        let link = link_to(&room, at, B).expect("introduced to B");
        assert_eq!(link.candidates[0], Some(TUNNELED_HINT));
        assert!(!link.candidates.contains(&Some(b_socket)));
    }
    // Passes over the proof's lifetime and past it: still nothing straight between them.
    for _ in 0..40 {
        room.now += PROBE_EVERY_MS;
        let (now, mut sent) = (room.now, Vec::new());
        room.hub.own_tick(now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
        room.hub.own_recover(now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
        room.members[B].pairs.tick(now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
        room.members[B].pairs.recover(now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
        assert!(sent.iter().all(|wire| !matches!(wire, Wire::Direct(to, _) if *to == b_socket || *to == host)), "nothing straight between the creator and B");
        room.deliver(B, Vec::new());
    }
    assert!(own_link(&room, B).is_some_and(|link| link.on_host() && link.candidates == none), "past the proof's lifetime the creator's end is on the room connection, with no address");
    let one = room.host_packet(B, b"through the room connection");
    assert_eq!(room.host_send(&one), Some(true));
    assert_eq!(room.members[B].got.iter().filter(|got| **got == one).count(), 1);
    let back = room.packet_to_host(B, b"and back");
    assert!(room.send(B, &back));
    assert_eq!(room.host_got.iter().filter(|got| **got == back).count(), 1);
    assert!(room.retired.is_empty() && room.ended.is_empty());
}

/// The control the creator seals for a carrying member: up to an admission flight, 196 B.
#[test]
fn the_hubs_control_buffer_holds_an_admission_flight() {
    let message = [0u8; 1 + CONTROL_FRAME];
    assert!(message.len() > ADMISSION_FRAME_MAX, "{} B buffer for a {} B flight", message.len(), ADMISSION_FRAME_MAX);
}

/// An optional control that the room connection's reliable queue cannot take is not sealed:
/// nothing is sent, the member is not sent away, and its control order is whole, so the next
/// control it is told still opens. With room it is sealed and sent once.
#[test]
fn an_optional_control_without_room_costs_no_seat_and_no_sequence() {
    let mut room = Room::secure_with_routing(3, &[], (1 << B) | (1 << C) | (1 << D));
    room.settle();
    let member = room.members[B].id;
    let at = room.hub.seats.iter().position(|seat| seat.member == member).unwrap();
    let budget = crate::reliable::Budget::default();
    let full = budget.packet(&vec![0; 1024 * 1024]).expect("the queue fills");
    let mut message = [0; 1 + CONTROL_FRAME];
    message[0] = CONTROL_MESSAGE;
    let (mut sealed, mut sent) = (false, Vec::new());
    let told = Hub::tell_if_room(&mut room.hub.seats[at], &budget, ADMISSION_FRAME_MAX, &mut message, &mut |to, frame| { sent.push((*to, frame.map(<[u8]>::to_vec))); true }, |_, _| { sealed = true; None });
    assert!(!told && !sealed && sent.is_empty(), "nothing sealed or sent without room");
    assert!(!room.hub.seats[at].retired, "the member keeps its seat");
    drop(full);
    // With room the control is offered to the core; one it declines is no refusal either.
    let mut asked = false;
    let told = Hub::tell_if_room(&mut room.hub.seats[at], &budget, ADMISSION_FRAME_MAX, &mut message, &mut |to, frame| { sent.push((*to, frame.map(<[u8]>::to_vec))); true }, |_, _| { asked = true; None });
    assert!(asked && !told && sent.is_empty() && !room.hub.seats[at].retired);
    // The control's order is whole: the next roster B is told (D leaves) opens at B.
    let gone = room.members[D].id;
    let seat = room.hub.seats.iter().find(|seat| seat.member == gone).unwrap().seat;
    let worker = &mut room.secure.as_deref_mut().unwrap().worker;
    assert!(worker.release(SeatId::from_raw(seat).unwrap()));
    room.generation = worker.roster_generation().unwrap();
    room.hub.released(seat);
    room.members.remove(D);
    room.announce();
    assert_eq!(room.members[B].pairs.roster.map(|roster| roster.generation()), Some(room.generation));
    assert!(room.retired.is_empty() && room.ended.is_empty());
}

/// R1263 C2: a route over a member leaves one note when it starts (carried by a member or by
/// the creator) and one when it ends, with its reason; words only, never an address.
#[test]
fn a_route_over_a_member_notes_its_start_and_its_end() {
    use crate::p2p::participant::RouteNote;
    let mut room = super::relay_stream::room_detour(true);
    assert_eq!(room.members[B].pairs.take_route_note(), Some(RouteNote::Installed("member")));
    assert_eq!(room.members[B].pairs.take_route_note(), None);
    // A roster change ends the route (step S7): one note with its reason.
    let pairs = &mut room.members[B].pairs;
    let roster = pairs.roster.unwrap();
    drop_routes(pairs.participant.as_deref_mut().unwrap(), &mut pairs.links, Some(&roster), &mut |_, _| true);
    assert_eq!(room.members[B].pairs.take_route_note(), Some(RouteNote::Ended("roster")));
    let mut room = super::relay_stream::room_detour(false);
    assert_eq!(room.members[B].pairs.take_route_note(), Some(RouteNote::Installed("creator")));
}

/// 0.3.2: the host gate's single prefix compare also takes the admission datagrams (EDRA 1-5),
/// and still no room packet or ENet command.
#[test]
fn the_gate_prefix_takes_admission_datagrams() {
    for kind in 1..=5u8 { assert!(pair_prefix(&[b'E', b'D', b'R', b'A', kind, 0, 0, 0]), "EDRA {kind}"); }
    assert!(!pair_prefix(&[5, 0, 0, 0]) && !pair_prefix(&[0x80, 0, 0x12, 0x34]) && !pair_prefix(b"ED"));
}

/// Ruling 1267: the core's exported carried-join fixture runs from SSC's tests and gives a
/// committed carried seat with its observed address, and a guest endpoint whose datagram the
/// carrier forwards and the creator opens for that seat.
#[test]
fn the_exported_carried_join_fixture_gives_a_working_tunnel() {
    use eden_mainline_adapter::secure::{admission_fixture::{carried_join, Side3}, ADMISSION_DATAGRAM_MAX, ADMISSION_WIRE_MAX};
    let mut join = carried_join();
    // Ruling 1281 C (core 7b9d0c8): the core hands on a carrier's observed address only when it
    // is public; the fixture's loopback address is never one, so the seat has no hint.
    assert!(!join.guest_addr.ip().is_loopback() || join.observed.is_none());
    let now = join.joined_at + 1;
    let (mut wire, mut forwarded, mut scratch, mut plain) = ([0; ADMISSION_WIRE_MAX], [0; ADMISSION_WIRE_MAX], vec![0; ADMISSION_WIRE_MAX], [0; ADMISSION_DATAGRAM_MAX]);
    let (to, n) = join.endpoint.seal(now, &[0x5a; 64], &mut wire).unwrap();
    assert_eq!(to, join.member_addr);
    assert!(join.send_raw(Side3::Guest, to, &wire[..n]));
    let (from, packet) = join.next_raw(Side3::Member).expect("the carrier got the datagram");
    let creator_addr = join.creator_addr;
    let mut out = None;
    let carried = join.forwarder.admission_forward(&mut join.carrier_control, now, (from, &packet), &mut forwarded, |to, wire| { out = Some((to, wire.to_vec())); true });
    assert!(carried.is_some());
    let (to, wire) = out.unwrap();
    assert_eq!(to, creator_addr);
    assert!(join.send_raw(Side3::Member, to, &wire));
    let (from, packet) = join.next_raw(Side3::Creator).expect("the creator got the datagram");
    assert_eq!(join.creator.open_carried(from, now, &packet, &mut scratch, &mut plain), Some((join.seat, 64)));
    assert_eq!(&plain[..64], &[0x5a; 64]);
}

/// 0.3.2: only directly joined members whose control agreed member admission (bit 4) are
/// carriers the creator nominates; an older member and a member that joined through a carrier
/// are not.
#[test]
fn only_direct_members_with_the_admission_bit_are_carriers() {
    let mut room = Room::secure_admission(3, (1 << B) | (1 << C) | (1 << D), (1 << B) | (1 << D));
    room.settle();
    let (b, c, d) = (room.members[B].id, room.members[C].id, room.members[D].id);
    let mut carriers: Vec<Id> = room.hub.admission_carriers().map(|(_, member, _)| member).collect();
    carriers.sort_unstable();
    let mut expected = vec![b, d];
    expected.sort_unstable();
    assert_eq!(carriers, expected);
    assert!(room.hub.admission_carrier(&c).is_none() && room.hub.admission_carrier(&b).is_some());
    // A member that joined through a carrier never carries one itself.
    let at = room.hub.seats.iter().position(|seat| seat.member == d).unwrap();
    room.hub.seats[at].direct = false;
    assert!(room.hub.admission_carrier(&d).is_none());
}

/// The creator's nomination of the member at `at` for its admission place, sealed on that
/// member's control at the creator, asked at the worker's own time (`Room::worker_now`).
fn nominate(room: &mut Room, at: usize) -> Vec<u8> {
    use eden_mainline_adapter::secure::ADMISSION_CONTROL_MAX;
    let (now, member) = (room.worker_now(room.now), room.members[at].id);
    let worker = &mut room.secure.as_deref_mut().unwrap().worker;
    let (seat, _, control) = room.hub.admission_carriers().find(|(_, held, _)| *held == member).expect("a carrier");
    let mut out = [0; ADMISSION_CONTROL_MAX];
    let allowed = eden_mainline_adapter::secure::private_transfer_fixture::admission_dispatch_allowed(worker, now);
    let open = worker.availability(now);
    let n = worker.admission_nominate(SeatId::from_raw(seat).unwrap(), control, (UTC, now), &mut out)
        .unwrap_or_else(|| panic!("the creator nominates: dispatch_allowed={allowed} availability={open:?} now={now}"));
    out[..n].to_vec()
}

/// A creator control told to the member at `at`; what it sent.
fn tell(room: &mut Room, at: usize, frame: &[u8]) -> Vec<Wire> {
    let now = room.now;
    let (seed, member) = (&mut room.seed, &mut room.members[at]);
    let mut sent = Vec::new();
    member.pairs.control(frame, member.room, now, &mut |bytes| { fill(seed, bytes); true }, &mut |path, frame| { sent.push(wire_of(path, frame)); true }).unwrap();
    sent
}

/// One pass of the member at `at` over what its socket kept; what it sent.
fn pass(room: &mut Room, at: usize) -> Vec<Wire> {
    let now = room.now;
    let (seed, member) = (&mut room.seed, &mut room.members[at]);
    let mut sent = Vec::new();
    let _ = member.pairs.direct(now, &mut |bytes| { fill(seed, bytes); true }, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
    sent
}

/// 0.3.2 step 3: a directly joined member whose control agreed member admission (bit 4) takes
/// the creator's nomination into its existing forwarder; from then on, and only then, its
/// socket keeps a joiner's admission datagrams (EDRA) for the place, from any address, and the
/// core judges each on the next pass. A member without the bit takes nothing, and leaving
/// ends the place at once.
#[test]
fn a_nominated_member_holds_one_admission_place_on_its_forwarder() {
    // Two guests: a full room nominates nobody.
    let mut room = Room::secure_admission(2, (1 << B) | (1 << C), 1 << B);
    room.settle();
    for at in [B, C] { room.members[at].pairs.relay_consent(true); }
    let joiner = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 40), 40_040);
    let mut stray = [0; 64];
    stray[..6].copy_from_slice(b"EDRA\x01\x01");
    // Before any nomination: an admission datagram is nobody's, and never the transport's.
    let inbox = room.members[B].pairs.inbox();
    assert!(inbox.offer(joiner, &stray));
    assert!(pass(&mut room, B).is_empty());
    assert_eq!(room.members[B].pairs.admission_counts().received, 0);
    // The nomination opens under B's control and is the forwarder's.
    let nomination = nominate(&mut room, B);
    assert!(tell(&mut room, B, &nomination).is_empty(), "a nomination sends nothing");
    let counts = room.members[B].pairs.admission_counts();
    assert_eq!((counts.controls, counts.declined), (1, 0));
    // C has no admission bit: the same frame finds no place there, and nothing is kept for it.
    assert!(tell(&mut room, C, &nomination).is_empty());
    assert_eq!(room.members[C].pairs.admission_counts(), Default::default());
    let c_inbox = room.members[C].pairs.inbox();
    assert!(c_inbox.offer(joiner, &stray));
    assert!(pass(&mut room, C).is_empty());
    assert_eq!(room.members[C].pairs.admission_counts().received, 0);
    // B keeps a joiner's datagram now; a malformed one gets no answer and is counted.
    assert!(inbox.offer(joiner, &stray));
    assert!(pass(&mut room, B).is_empty());
    let counts = room.members[B].pairs.admission_counts();
    assert_eq!((counts.received, counts.handshakes, counts.forwarded, counts.dropped), (1, 0, 0, 1));
    // An oversized one is not even kept.
    let mut oversized = vec![0; 1145];
    oversized[..6].copy_from_slice(b"EDRA\x01\x01");
    assert!(inbox.offer(joiner, &oversized));
    // Leaving ends the place: nothing more is kept.
    let _ = room.members[B].pairs.leave();
    assert!(inbox.offer(joiner, &stray));
    assert!(pass(&mut room, B).is_empty());
    assert_eq!(room.members[B].pairs.admission_counts().received, 1);
}

/// R1265 D: the trace's byte window mirrors the core's (17 x 63 ms, payload plus 28 B of
/// headers per datagram): 27 maximal tunnel datagrams in one window are 31,644 B, and the
/// window empties as the clock passes it.
#[test]
fn the_admission_trace_counts_charged_bytes_per_direction_and_window() {
    use crate::p2p::participant::forward::AdmissionCounts;
    let mut counts = AdmissionCounts::default();
    let maximal = eden_mainline_adapter::secure::ADMISSION_WIRE_MAX;
    for i in 0..27 { counts.record(true, true, maximal, 10_000 + i * 30); }
    assert_eq!((counts.bytes[1], counts.peak[1]), (31_644, 31_644));
    assert_eq!((counts.bytes[0], counts.peak[0]), (0, 0));
    // A whole window later the earlier datagrams are out of it.
    counts.record(true, true, maximal, 10_000 + 27 * 30 + 17 * 63);
    assert_eq!((counts.bytes[1], counts.peak[1]), (31_644 + 1_172, 31_644));
    // A datagram the socket did not take is counted as such and charges nothing.
    counts.record(false, false, maximal, 20_000);
    assert_eq!((counts.udp_unsent, counts.bytes[0]), (1, 0));
}

/// 0.3.2 step 4: the worker's route selector applies only while a member joined through a
/// carrier; in any other room the pool's own selector runs, as before.
#[test]
fn only_a_room_with_a_carried_member_selects_routes_through_the_worker() {
    let mut carried = Room::secure_tunneled(3, (1 << B) | (1 << C) | (1 << D), 0, 1 << B);
    carried.settle();
    assert!(carried.hub.carried_members());
    let mut direct = Room::secure_admission(3, (1 << B) | (1 << C) | (1 << D), 1 << B);
    direct.settle();
    assert!(!direct.hub.carried_members());
}
/// 0.3.2 step 4 (Ruling 1274): SSC's worker-backed selector routes the creator's blocked pair
/// with a guest that joined through a carrier, over that carrier, while the worker's clock and
/// the pool's clock are six hours apart: seat liveness is judged on the worker's, the pool's
/// reports and grant on the pool's. Built from the core's exported carried join.
#[test]
fn the_worker_selector_routes_a_carried_seat_with_the_clocks_hours_apart() {
    use crate::p2p::participant::allocate::{RouteSelector, WorkerRoutes};
    use eden_mainline_adapter::secure::{admission_fixture::carried_join, relay::{AllocationPool, RelayLegSample, RelayRouteEvidence, ROUTE_REPORT_V2_BYTES, ROUTE_REQUEST_DETOUR}};
    let mut join = carried_join();
    let roster = join.roster();
    let worker_now = join.joined_at + 1;
    let pool_now = 6 * 60 * 60 * 1_000;
    assert!(pool_now > worker_now + 5 * 60 * 60 * 1_000, "hours apart");
    let index = |id: [u8; 16]| roster.members().binary_search(&id).unwrap();
    let (chair, carrier, guest) = (index(roster.coordinator()), index(join.carrier_control.grant().member), index(join.guest_control.grant().member));
    let grant = join.guest_at_creator.grant();
    let mut pool = AllocationPool::new(roster, grant.room, grant.coordinator_generation, 4).unwrap();
    // The creator reaches the carrier only; the carrier reaches both; the guest only the carrier.
    let mut chair_legs = [RelayLegSample::default(); 8];
    chair_legs[carrier].srtt_ms = 14;
    assert!(pool.observe_creator_pair_report(chair_legs, 0, pool_now, pool_now));
    for (member, at_creator, peers) in [
        (&mut join.carrier_control, &mut join.carrier_at_creator, &[chair, guest][..]),
        (&mut join.guest_control, &mut join.guest_at_creator, &[carrier][..]),
    ] {
        let mut legs = [RelayLegSample::default(); 8];
        for &peer in peers { legs[peer].srtt_ms = 14; }
        let mut report = [0; ROUTE_REPORT_V2_BYTES];
        let len = member.seal_route_report_v2(pool.consent(), legs, 2_048, 0, pool_now, pool_now, &mut report).unwrap();
        assert!(pool.accept_route_report_v2(at_creator, &report[..len], pool_now));
    }
    let mut evidence = RelayRouteEvidence { roster_generation: roster.generation(), capable: 0b111, ..Default::default() };
    evidence.proved[chair] = 1 << carrier;
    evidence.proved[carrier] = (1 << chair) | (1 << guest);
    evidence.proved[guest] = 1 << carrier;
    evidence.stranded[chair] = 1 << guest;
    evidence.stranded[guest] = 1 << chair;
    let mut routes = WorkerRoutes { worker: &mut join.creator, worker_now };
    let decision = routes.step(&mut pool, &evidence, pool_now).expect("the carried seat is live on the worker's clock");
    assert_eq!(decision.action, ROUTE_REQUEST_DETOUR);
    let mut fill = |bytes: &mut [u8]| -> std::io::Result<()> { bytes.fill(0x5c); Ok(()) };
    assert!(routes.allocate(&mut pool, &evidence, decision, pool_now, &mut fill).is_some(), "the grant is made on the pool's clock");
}

/// Ruling 1303 B (a0d9): the creator pair of a guest that joined through a carrier gets its
/// evidence from the plugin itself. With B carried and C, D direct: the creator's own legs
/// strand (creator, B) both ways and prove (creator, C) and (creator, D); that stranded creator
/// pair opens a collection, whose reports prove the carrier's leg to B. A first collection
/// that came too early is followed by a second once it is a steady window old and no grant
/// names either end; never sooner.
#[test]
fn a_carried_guests_creator_pair_is_stranded_and_collects_its_carriers_legs() {
    use crate::p2p::participant::allocate::STEADY_WINDOW_MS;
    let all = (1 << B) | (1 << C) | (1 << D);
    let mut room = Room::secure_tunneled(3, all, all, 1 << B);
    room.settle();
    let index = |room: &Room, id: &Id| room.members[0].pairs.roster.unwrap().members().binary_search(id).unwrap();
    let both = |rows: &[u8], a: usize, b: usize| rows[a] & (1 << b) != 0 && rows[b] & (1 << a) != 0;
    let creator = creator(&room);
    let (b, c, d) = (room.members[B].id, room.members[C].id, room.members[D].id);
    // The creator's own links settle: C and D direct, B blocked from the start.
    for _ in 0..40 {
        room.now += 50;
        room.pass();
        if own_link(&room, C).is_some_and(|link| link.direct && !link.ended) && own_link(&room, D).is_some_and(|link| link.direct && !link.ended) { break; }
    }
    let start = room.now;
    super::release::coordinator_mut(&mut room).at(start);
    room.pass();
    let (h, ib, ic, id) = (index(&room, &creator), index(&room, &b), index(&room, &c), index(&room, &d));
    let evidence = room.coordinator().routes().evidence;
    assert!(both(&evidence.stranded[..], h, ib), "(creator, carried guest) stranded both ways");
    assert!(both(&evidence.proved[..], h, ic) && both(&evidence.proved[..], h, id), "the creator's live direct legs are proved");
    assert!(!both(&evidence.proved[..], h, ib));
    // The coordinator's pass opens a collection for it; the members answer with their legs.
    room.announce();
    let routes = room.coordinator().routes();
    assert_eq!(routes.collections, 1, "the stranded creator pair asked for the carriers' legs");
    assert!(routes.reached >= 1);
    let evidence = routes.evidence;
    assert!(both(&evidence.proved[..], ic, ib) || both(&evidence.proved[..], id, ib), "a carrier's leg to the carried guest is proved");
    // Too early is followed by a second collection: not before a steady window, then once.
    super::release::coordinator_mut(&mut room).at(start + STEADY_WINDOW_MS - 1);
    room.pass();
    room.announce();
    assert_eq!(room.coordinator().routes().collections, 1, "never sooner than a steady window");
    super::release::coordinator_mut(&mut room).at(start + STEADY_WINDOW_MS);
    room.pass();
    room.announce();
    assert_eq!(room.coordinator().routes().collections, 2, "asked again under the guest pairs' rule");
    // B's seat goes: its creator pair is neither stranded nor proved any more.
    let seat = room.hub.seats.iter_mut().find(|seat| seat.member == b).unwrap();
    seat.retired = true;
    room.pass();
    let evidence = room.coordinator().routes().evidence;
    assert!(!both(&evidence.stranded[..], h, ib) && !both(&evidence.proved[..], h, ib));
}
/// Ruling 1331 follow-up (Eden's proof rows: a carried joiner's gameplay ~96 % missing). SSC's
/// pair layer with a carried joiner AND two other members over 30 s of play: B joined through
/// C (no direct leg to the creator) and reaches D only through others (B-D lost both ways).
/// Every member and the creator stream a broadcast every 50 ms; every copy of B's reaches C, D
/// and the creator, and every copy of the others' reaches B: direct where a leg is proved,
/// otherwise on the room connection (the hub), which in a real room is B's tunnel through C.
/// What this harness does not model: the tunnel's own byte window and ENet over it.
#[test]
fn a_carried_joiner_plays_30_seconds_with_two_members_and_the_creator() {
    let (room, sent) = carried_room_plays(false, 1, 6);
    assert_eq!(missing(&room, &sent), [0; 6], "missing copies of 600 for B>C, B>D, B>creator, C>B, D>B, creator>B");
}

/// R1332 5 found SSC's answer to the tunnel's limits under the rig's `smash` load: nothing lost,
/// but every room packet through B's tunnel waited in its reliable queue, which grew by about 36
/// a second each way (13 s behind at 31 s), and room control waited behind it (Ruling 1333 C).
/// Since Ruling 1346 (350,000 B/s per helper and direction) the load is above that limit
/// (`OVER_LIMIT`), so the gate still has to drop. The same 30 s, run as the product runs (`play_pass`), with the rig's one-to-one messages (4 a
/// second per ordered pair) beside the broadcasts, and a consent change of D's at 10 s and back
/// at 12 s, so control goes down to B while the tunnel is loaded. Required: B keeps its seat;
/// nothing waits in the tunnel at the end; control crosses on the pass it was sent; the direct
/// pair is whole; every room packet that did not arrive was dropped by its sending end, none is
/// late; and B–D takes its member route through C (room-route step) no later than one pass after the same room without the
/// tunnel (when its 10 s introduction ends unproved: fallback, one-to-one data, collection and
/// grant in one pass, as Eden's guest pair at +14.6 s; HANDOFF-core-032-slots).
#[test]
fn a_carried_joiner_keeps_its_seat_and_its_control_through_30_seconds_of_overload() {
    let (room, sent, granted) = carried_room_overload();
    let counts = missing(&room, &sent);
    let tunnel = room.tunnel();
    let report = format!("missing B>C B>D B>creator C>B D>B creator>B = {counts:?}; queued up/down = {:?}; dropped up/down = {:?}; refused = {:?}; crossed = {:?}; peak = {:?}; longest control wait up/down ms = {:?}; waited passes up/down = {:?}; ended = {:?}; B-D granted via C at ms = {granted:?}",
        tunnel.queued(), tunnel.dropped, tunnel.refused, tunnel.carried, tunnel.peak, tunnel.control_wait_ms, tunnel.waited, tunnel.ended);
    assert!(tunnel.ended.is_none(), "B's seat ended: {report}");
    assert_eq!(tunnel.queued(), [0, 0], "nothing may wait in the tunnel: {report}");
    // Ruling 1346 (core 8d4cc0a): one allowance for both directions; both ends at their game share
    // at once leave the helper nothing to hold back.
    assert_eq!(tunnel.waited, [0, 0], "the helper's allowance held something back: {report}");
    assert!(tunnel.control_wait_ms.iter().all(|ms| *ms <= 50), "control waited behind the game: {report}");
    assert_eq!((counts[0], counts[3]), (0, 0), "the direct pair lost copies: {report}");
    // Nothing is late (the tunnel is empty after the last second, above); every copy that did not
    // arrive through the tunnel is one its sending end dropped, each direction (the creator's
    // one-to-one room packets, also dropped, are no broadcast copy and are not counted).
    let up = dropped_copies(&tunnel.dropped_packets[0], &sent, &[B]);
    let down = dropped_copies(&tunnel.dropped_packets[1], &sent, &[D, CREATOR]);
    assert_eq!([counts[1] + counts[2], counts[4] + counts[5]], [up, down], "a copy was lost or late, not dropped: {report}");
    assert!(down > 0, "over the limit the gate dropped nothing: {report}");
    let (_, _, untunneled) = carried_room_load(false, OVER_LIMIT, &mut |_| (), &mut |_, _| ());
    // Ruling 1342 1: B-D's route now comes from the room-route step only (before, the consent pass
    // took it at 12.3 s). That step reads the members' reports, and a report from B crosses the
    // tunnel on the pass it was sent or the next one (the control bound above): one pass of 50 ms.
    assert!(granted.is_some() && untunneled.is_some_and(|at| granted <= Some(at + 50)), "B-D's member route through C came later than one pass after the untunneled room's ({untunneled:?}): {report}");
}

/// Ruling 1407, topology B: two players that reach the room only through their own volunteer's
/// tunnel (B and D), and reach nobody else directly (B, C and D are all apart), play 30 s at the
/// rig's game load with C and the creator. Everything between B and D goes through the creator
/// (the hub), each through its own tunnel with the tunnel's limits. Required: both seats stay; no
/// copy B>D or D>B is missing, broadcasts and one-to-one; nothing waits in either tunnel at the
/// end and neither sending end dropped a room packet; and when B leaves, D's roster and player
/// count show it.
#[test]
fn two_players_each_only_through_its_own_tunnel_play_through_the_creator_and_see_a_leave() {
    let all = (1 << B) | (1 << C) | (1 << D);
    let mut room = Room::secure_tunneled_apart(3, &[(B, C), (B, D), (C, D)], all, all, (1 << B) | (1 << D));
    room.settle();
    room.tunnel_member(B);
    room.tunnel_member(D);
    let senders = [B, C, D, CREATOR];
    let (mut sent, mut one) = (Vec::new(), Vec::new());
    for step in 0..600u32 {
        room.now += 50;
        for (&from, copy) in senders.iter().flat_map(|from| (0..RIG.0).map(move |copy| (from, copy))) {
            let mut payload = vec![0xa5, from as u8];
            payload.extend_from_slice(&(step * RIG.0 + copy).to_be_bytes());
            payload.resize(RIG.1, 0x5a);
            let wire = if from == CREATOR { room.host_broadcast(&payload) } else { room.broadcast(from, &payload) };
            if from == CREATOR { room.host_send(&wire); } else { room.stream(from, &wire); }
            sent.push((from, wire));
        }
        if step % 5 == 0 {
            for (from, to) in [(B, D), (D, B)] {
                let mut payload = vec![0xb6, from as u8, to as u8];
                payload.extend_from_slice(&step.to_be_bytes());
                payload.resize(190, 0x5b);
                let wire = room.packet(from, to, &payload);
                room.stream(from, &wire);
                one.push((from, to, wire));
            }
        }
        room.play_pass();
    }
    for _ in 0..20 { room.now += 50; room.play_pass(); }
    let (tb, td) = (room.tunnel_of(B), room.tunnel_of(D));
    let report = format!("B: ended {:?} queued {:?} dropped {:?} refused {:?}; D: ended {:?} queued {:?} dropped {:?} refused {:?}",
        tb.ended, tb.queued(), tb.dropped, tb.refused, td.ended, td.queued(), td.dropped, td.refused);
    assert!(tb.ended.is_none() && td.ended.is_none() && room.ended.is_empty(), "a seat ended: {report}; {:?}", room.ended);
    assert_eq!((tb.queued(), td.queued()), ([0, 0], [0, 0]), "something waits in a tunnel: {report}");
    assert_eq!((tb.dropped, td.dropped), ([0, 0], [0, 0]), "a sending end dropped a room packet at the game load: {report}");
    let lost = |from: usize, to: usize| sent.iter().filter(|(by, wire)| *by == from && arrived(&room, to, wire) == 0).count();
    let lost_one = |from: usize, to: usize| one.iter().filter(|(by, at, wire)| (*by, *at) == (from, to) && arrived(&room, to, wire) == 0).count();
    assert_eq!([lost(B, D), lost(D, B), lost_one(B, D), lost_one(D, B)], [0; 4], "broadcasts B>D D>B, one-to-one B>D D>B missing: {report}");
    // B leaves; D (one place lower once B is gone) sees it in its roster and its player count.
    let (b, before) = (room.members[B].id, room.members[D].pairs.roster.map(|roster| roster.members().len()));
    room.leave_tunneled(B);
    for _ in 0..4 { room.now += 50; room.play_pass(); }
    let d = &room.members[D - 1].pairs;
    let after = d.roster.map(|roster| roster.members().len());
    assert_eq!((before, after), (Some(4), Some(3)), "D's player count before and after B left");
    assert!(d.roster.is_some_and(|roster| !roster.members().contains(&b)), "B is still in D's roster");
}

/// Every broadcast sent, with its sender.
type Sent = Vec<(usize, Vec<u8>)>;

/// How many of the room packets `dropped` are copies of a broadcast in `sent` from one of `senders`.
fn dropped_copies(dropped: &[Vec<u8>], sent: &[(usize, Vec<u8>)], senders: &[usize]) -> usize {
    let sent: std::collections::HashSet<(SocketAddrV4, Vec<u8>)> = sent.iter().filter(|(from, _)| senders.contains(from))
        .filter_map(|(_, wire)| Route::read(wire).map(|(route, body)| (route.from, body.to_vec()))).collect();
    dropped.iter().filter(|packet| Route::read(packet).is_some_and(|(route, body)| sent.contains(&(route.from, body.to_vec())))).count()
}

/// The overload case: the room of the 30 s case with B's room connection held to the tunnel's
/// limits, the rig's load both ways, the product's pass. The room, every broadcast sent, and when
/// (ms after the load began) the creator granted B–D a route through C.
fn carried_room_overload() -> (Room, Sent, Option<u64>) { carried_room_load(true, OVER_LIMIT, &mut |_| (), &mut |_, _| ()) }

/// The overload case's room and load; with `tunneled` B's room connection crosses the tunnel's limits.
/// `watch` sees the room after every pass, with the ms since the load began.
/// The rig's `smash` load: 3 broadcasts of 190 B per 50 ms from each player.
const RIG: (u32, usize) = (3, 190);
/// Above Ruling 1346's limit: 5 broadcasts of 900 B per 50 ms from each player. B's two copies
/// through its tunnel are about 230,000 B per window each way, over an end's game share (179,233 B)
/// and, both ways together, over the helper's one allowance (374,850 B). Five a pass stay within
/// what one member's pass takes (`HELD`, 32), and 900 B with the room header stays within a pair's
/// stream payload (`STREAM_PAYLOAD_MAX`, 1,016 B), so broadcasts are split into copies as in play:
/// at 1,000 B they went to the host whole and C's copy for B crossed B's tunnel.
const OVER_LIMIT: (u32, usize) = (5, 900);

fn carried_room_load(tunneled: bool, (per_step, size): (u32, usize), setup: &mut dyn FnMut(&mut Room), watch: &mut dyn FnMut(&mut Room, u64)) -> (Room, Sent, Option<u64>) {
    let all = (1 << B) | (1 << C) | (1 << D);
    let mut room = Room::secure_tunneled_apart(3, &[(B, D)], all, all, 1 << B);
    room.settle();
    for at in [B, C, D] { room.members[at].pairs.relay_consent(true); }
    if tunneled { room.tunnel_member(B); }
    setup(&mut room);
    let (start, senders) = (room.now, [B, C, D, CREATOR]);
    let (b, c, d) = (room.members[B].id, room.members[C].id, room.members[D].id);
    let (mut sent, mut granted) = (Vec::new(), None);
    for step in 0..600u32 {
        room.now += 50;
        if step == 200 || step == 240 { room.members[D].pairs.relay_consent(step == 240); }
        for (&from, copy) in senders.iter().flat_map(|from| (0..per_step).map(move |copy| (from, copy))) {
            let mut payload = vec![0xa5, from as u8];
            payload.extend_from_slice(&(step * per_step + copy).to_be_bytes());
            payload.resize(size, 0x5a);
            let wire = if from == CREATOR { room.host_broadcast(&payload) } else { room.broadcast(from, &payload) };
            if from == CREATOR { room.host_send(&wire); } else { room.stream(from, &wire); }
            sent.push((from, wire));
        }
        if step % 5 == 0 {
            for &from in &senders {
                for &to in senders.iter().filter(|to| **to != from) {
                    let mut payload = vec![0xb6, from as u8, to as u8];
                    payload.extend_from_slice(&step.to_be_bytes());
                    payload.resize(190, 0x5b);
                    if from == CREATOR { let wire = room.host_packet(to, &payload); room.host_send(&wire); }
                    else if to == CREATOR { let wire = room.packet_to_host(from, &payload); room.stream(from, &wire); }
                    else { let wire = room.packet(from, to, &payload); room.stream(from, &wire); }
                }
            }
        }
        room.play_pass();
        let since = room.now - start;
        watch(&mut room, since);
        if granted.is_none() && room.coordinator().granted().any(|g| g.endpoints.contains(&b) && g.endpoints.contains(&d) && g.relay == Some(c)) {
            granted = Some(room.now - start);
        }
    }
    // A second to land what is still on its way.
    for _ in 0..20 { room.now += 50; room.play_pass(); }
    (room, sent, granted)
}
/// The room of the 30 s case, B joined through C (no direct leg to the creator, B-D lost both
/// ways); with `tunneled`, B's room connection crosses the tunnel's limits. Every member and the
/// creator stream `per_step` broadcasts of `size` B every 50 ms for 30 s. The room and every copy sent.
fn carried_room_plays(tunneled: bool, per_step: u32, size: usize) -> (Room, Vec<(usize, Vec<u8>)>) {
    let all = (1 << B) | (1 << C) | (1 << D);
    let mut room = Room::secure_tunneled_apart(3, &[(B, D)], all, all, 1 << B);
    room.settle();
    for at in [B, C, D] { room.members[at].pairs.relay_consent(true); }
    if tunneled { room.tunnel_member(B); }
    let senders = [B, C, D, CREATOR];
    let mut sent: Vec<(usize, Vec<u8>)> = Vec::new();
    for step in 0..600u32 {
        room.now += 50;
        for (&from, copy) in senders.iter().flat_map(|from| (0..per_step).map(move |copy| (from, copy))) {
            let mut payload = vec![0xa5, from as u8];
            payload.extend_from_slice(&(step * per_step + copy).to_be_bytes());
            payload.resize(size.max(payload.len()), 0x5a);
            let wire = if from == CREATOR { room.host_broadcast(&payload) } else { room.broadcast(from, &payload) };
            if from == CREATOR { room.host_send(&wire); } else { room.stream(from, &wire); }
            sent.push((from, wire));
        }
        room.pass();
        if step % 20 == 0 { room.announce(); }
    }
    // A second to land what is still on its way.
    for _ in 0..20 { room.now += 50; room.pass(); }
    (room, sent)
}

/// Copies that never arrived, for B>C, B>D, B>creator, C>B, D>B, creator>B.
fn missing(room: &Room, sent: &[(usize, Vec<u8>)]) -> [usize; 6] {
    let got = |room: &Room, at: usize, wire: &[u8]| if at == CREATOR { host_arrived(room, wire) } else { arrived(room, at, wire) };
    let count = |from: usize, to: usize| sent.iter().filter(|(by, wire)| *by == from && got(room, to, wire) == 0).count();
    [(B, C), (B, D), (B, CREATOR), (C, B), (D, B), (CREATOR, B)].map(|(from, to)| count(from, to))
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

/// Ruling 1343 (R1342 point 2): C, the only way for B–D, does not install the grant the room
/// step gives it (as a carrier whose places are taken). It releases that grant at once, in the
/// same pass, so no grant stays with C past it; and the creator does not give C that pair again
/// before the pool has taken a newer route report from C.
#[test]
fn a_relay_that_does_not_install_a_grant_frees_the_pairs_slot_at_once() {
    let mut passes = Vec::new();
    carried_room_load(true, RIG, &mut |room| {
        room.members[C].pairs.participant.as_deref_mut().expect("C's participant").declines = true;
    }, &mut |room, _| passes.push(refusal_pass(room)));
    assert_refusals(&passes);
}

/// One pass of a refusal case: grants the coordinator made so far, refusals it noted so far,
/// route reports it took from C so far, and whether a grant for B–D is with C now.
pub(super) fn refusal_pass(room: &Room) -> (u32, u32, u32, bool) {
    let (b, c, d) = (room.members[B].id, room.members[C].id, room.members[D].id);
    let coordinator = room.coordinator();
    let with_c = coordinator.granted().any(|grant| grant.endpoints.contains(&b) && grant.endpoints.contains(&d)
        && (grant.relay == Some(c) || grant.relay.is_none() && grant.candidates.contains(&Some(c))));
    (coordinator.routes().grants, coordinator.routes().refusals, coordinator.reported_by(&c), with_c)
}

/// C refused at least once; no grant stayed with C for more than two passes; and every grant
/// after a refusal came only once the pool had taken a newer report from C.
pub(super) fn assert_refusals(passes: &[(u32, u32, u32, bool)]) {
    assert!(passes.last().is_some_and(|last| last.1 >= 1), "C refused no grant: {:?}", passes.last());
    let longest = passes.split(|pass| !pass.3).map(<[_]>::len).max().unwrap_or(0);
    assert!(longest <= 2, "a grant stayed with C for {longest} passes");
    let mut refused_at = None;
    for at in 1..passes.len() {
        let (grants, refusals, reported, _) = passes[at];
        if grants > passes[at - 1].0 {
            if let Some(reported_then) = refused_at { assert!(reported > reported_then, "pass {at}: C asked again before a newer report ({reported} after {reported_then})"); }
        }
        if refusals > passes[at - 1].1 { refused_at = Some(reported); }
    }
}
/// Ruling 1344 (core 6c50557): a pair with a seat that joined through a carrier never gets the
/// creator as its latency detour, on SSC's worker selector. The carrier and the guest reach each
/// other slowly (62 ms) and the creator fast (15 ms each): unmarked (the pool's own selector),
/// these rows take the creator as the detour; with the guest marked carried, never.
#[test]
fn a_carried_seats_pair_never_gets_the_creator_as_its_detour() {
    use crate::p2p::participant::allocate::{RouteSelector, WorkerRoutes};
    use eden_mainline_adapter::secure::{admission_fixture::carried_join, relay::{AllocationPool, RelayLegSample, RelayRouteEvidence, ROUTE_REPORT_V2_BYTES}};
    let mut chosen = [None, None];
    for (case, marked) in [false, true].into_iter().enumerate() {
        let mut join = carried_join();
        let roster = join.roster();
        let worker_now = join.joined_at + 1;
        let index = |id: [u8; 16]| roster.members().binary_search(&id).unwrap();
        let (chair, carrier, guest) = (index(roster.coordinator()), index(join.carrier_control.grant().member), index(join.guest_control.grant().member));
        let grant = join.guest_at_creator.grant();
        let mut pool = AllocationPool::new(roster, grant.room, grant.coordinator_generation, 4).unwrap();
        let mut evidence = RelayRouteEvidence { roster_generation: roster.generation(), capable: 0b111, ..Default::default() };
        evidence.proved[chair] = (1 << carrier) | (1 << guest);
        evidence.proved[carrier] = (1 << chair) | (1 << guest);
        evidence.proved[guest] = (1 << chair) | (1 << carrier);
        let leg = |ms: u16| RelayLegSample { srtt_ms: ms, ..Default::default() };
        for round in 0..8u64 {
            let now = 6 * 60 * 60 * 1_000 + round * 2_000;
            let mut chair_legs = [RelayLegSample::default(); 8];
            (chair_legs[carrier], chair_legs[guest]) = (leg(15), leg(15));
            // The creator's own row, as `chair_legs` gives it (its spare at the core's 16 KiB).
            assert!(pool.observe_local_route_report(chair_legs, 16 * 1024, 0, now, now), "round {round}: the creator's row");
            for (member, at_creator, own) in [
                (&mut join.carrier_control, &mut join.carrier_at_creator, carrier),
                (&mut join.guest_control, &mut join.guest_at_creator, guest),
            ] {
                let mut legs = [RelayLegSample::default(); 8];
                legs[chair] = leg(15);
                legs[if own == carrier { guest } else { carrier }] = leg(62);
                let mut report = [0; ROUTE_REPORT_V2_BYTES];
                let len = member.seal_route_report_v2(pool.consent(), legs, 2_048, 0, now, now, &mut report).expect("a report sealed");
                assert!(pool.accept_route_report_v2(at_creator, &report[..len], now), "round {round}: a member's report taken");
            }
            let decision = if marked {
                WorkerRoutes { worker: &mut join.creator, worker_now }.step(&mut pool, &evidence, now)
            } else {
                pool.relay_route_step(&evidence, now)
            };
            if let Some(decision) = decision { chosen[case] = chosen[case].or(Some(decision.relay == roster.coordinator())); }
            if marked { assert!(decision.is_none_or(|decision| decision.relay != roster.coordinator()), "round {round}: the creator as a carried seat's detour"); }
        }
    }
    assert_eq!(chosen[0], Some(true), "unmarked, the same rows take the creator (the case is real)");
}
/// Ruling 1343, the core reader's note 1: a refusal is sealed once per grant. When the room
/// connection does not take it (every member's control sends fail from the moment B–D is
/// stranded until half a second after the first grant), the sealed release waits in C's own
/// queue and goes on a later pass, unchanged: the grant is held while the sends fail and freed
/// once they pass again.
#[test]
fn a_refusal_the_connection_did_not_take_goes_on_a_later_pass() {
    let (mut held, mut off_at) = (Vec::new(), None);
    carried_room_load(true, RIG, &mut |room| {
        room.members[C].pairs.participant.as_deref_mut().expect("C's participant").declines = true;
    }, &mut |room, ms| {
        let at = |member: usize| room.members[0].pairs.roster.unwrap().members().binary_search(&room.members[member].id).unwrap();
        let (b, d) = (at(B), at(D));
        let stranded = room.coordinator().routes().evidence.stranded[b] & (1 << d) != 0;
        let (grants, refusals, _, with_c) = refusal_pass(room);
        if stranded && off_at.is_none() && grants == 0 { room.deaf = true; }
        if room.deaf && grants > 0 && off_at.is_none() { off_at = Some(ms + 500); }
        if off_at.is_some_and(|until| ms >= until) { room.deaf = false; }
        held.push((ms, with_c, room.deaf, refusals));
    });
    let until = off_at.expect("a grant was made while the sends failed");
    assert!(held.iter().any(|(ms, with_c, deaf, _)| *deaf && *with_c && *ms < until), "the grant was not held while the refusal could not be sent");
    let freed = held.iter().find(|(ms, with_c, ..)| *ms >= until && !*with_c).map(|(ms, ..)| *ms);
    assert!(freed.is_some_and(|ms| ms <= until + 100), "the kept refusal did not free the slot after the sends passed again (from {until} ms): {freed:?}");
    assert!(held.last().is_some_and(|last| last.3 >= 1));
}