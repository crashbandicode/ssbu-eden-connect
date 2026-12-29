//! 0.3.2: joining through a room member (CONTRACT-admission-through-member.md, Rulings
//! 1259–1261), the SSC parts that need no new core call:
//! - a room connection through a carrier has no direct leg: neither end of the creator link
//!   takes the room transport's address (the carrier's) as a candidate, and the pair starts
//!   on the room connection, blocked (R1260 A);
//! - the creator's control buffer holds an admission flight (R1259 F);
//! - an optional control that the room connection's queue cannot take is not sealed, and the
//!   member keeps its seat and its control order (R1259 E).

use super::secure_room::TUNNELED_HINT;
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

/// B joined through a carrier. The creator link has no candidate on either end, never takes
/// the transport address (the carrier's), sends nothing straight and starts on the room
/// connection. The other members get B's observed hint, never that address. Packets between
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
    assert!(own.on_host() && guest.on_host(), "a pair with no direct leg starts on the room connection");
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
    assert_eq!(join.observed, Some(join.guest_addr));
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
