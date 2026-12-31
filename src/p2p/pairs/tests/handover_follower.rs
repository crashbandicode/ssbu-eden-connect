//! N9 (Ruling 1077 B): an SSC guest that follows the member that took the room. Through the
//! real hand-over with members that follow (stage 3b, stand-in seams), the successor's room
//! as the adapter restores it, each follower's return and the new host's roster and map;
//! no field is set by hand. Followers B and C keep their direct pair; A took the room.

use super::*;

/// The room after the hand-over: the followers (their places in `room.members`), the member
/// that took the room, its room address and the new host's control.
struct Followed {
    room: Room,
    taker: Id,
    host_room: Ipv4Addr,
    hub: Hub,
}

/// Three guests, every pair direct; the creator hands the room over, the candidate takes it,
/// the other two follow it and return to the successor's restored room, which tells them its
/// roster and map.
fn followed() -> Followed {
    let (mut room, _kept) = Room::staged(3, true, None);
    let mut driver = Driver::default();
    assert!(room.hand_over(&mut driver));
    room.run(&mut driver, |room| (0..3).any(|index| room.succession(index).lease.is_some()));
    let first = room.members.iter().position(|member| Some(member.id) == driver.candidate).unwrap();
    let (taker, host_room, now) = (room.members[first].id, room.members[first].room, room.now);
    // The candidate takes the room and tells the creator, as the worker does.
    let Some(Role::Host { successor, note, chair, .. }) = room.members[first].pairs.succession(now, 1_000_000) else { panic!("the candidate did not take the room") };
    let mut sent = Vec::new();
    assert!(room.members[first].pairs.report(&mut |path, frame| { sent.push(wire_of(path, frame)); true }));
    room.deliver(first, sent);
    room.run(&mut driver, |room| (0..3).filter(|index| *index != first).all(|index| room.succession(index).host.is_some()));
    let now = room.now;
    for index in (0..3).filter(|index| *index != first) {
        let Some(Role::Guest { host, .. }) = room.members[index].pairs.succession(now, 0) else { panic!("member {index} did not follow") };
        assert_eq!(host, taker);
    }
    // The successor's room as the adapter restores it, and each follower's return to it.
    let mut seed = room.seed;
    let mut crypto = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) };
    let restored = SecureRendezvous::new_successor(Rendezvous::new(Quiet, &[]).unwrap(), *successor, None, (now, 0), &mut crypto).unwrap();
    room.seed = seed;
    drop(room.members.remove(first));
    let mut hub = Hub::taken(taker, note, chair, now);
    let mut seats = Vec::new();
    for seat in restored.seats.into_iter().flatten() {
        let (id, control) = (seat.route.member.member, seat.route.control);
        assert_eq!(hub.kept(seat.seat.get(), seat.route.endpoint, seat.route.member.virtual_ip, control), Some(id));
        seats.push((seat.seat.get(), id));
    }
    assert_eq!(seats.len(), 2);
    let generation = restored.driver.roster_generation();
    for (seat, id) in seats {
        hub.greet(seat, generation, host_room).unwrap();
        let greeting = hub.greet(seat, generation, host_room).unwrap();
        let member = room.members.iter_mut().find(|member| member.id == id).unwrap();
        let mut answers = Vec::new();
        for message in greeting.iter() {
            member.pairs.control(&message[1..], member.room, now, &mut |_| true, &mut |path, frame| { answers.push(wire_of(path, frame)); true }).unwrap();
        }
        let [Wire::Host(key)] = &answers[..] else { panic!("one frame, for the host") };
        assert!(hub.returning(seat, key));
        let join = [&4u32.to_be_bytes()[..], b"Nick", &member.room.octets()[..], &1u32.to_be_bytes()[..]].concat();
        let note = member.pairs.returned().unwrap();
        assert!(hub.returning(seat, &note));
        assert_eq!(hub.rejoins(seat, &join), Some(true));
        assert!(hub.rejoined(seat));
    }
    hub.activated();
    // The new host's roster and map, as it announces them.
    let (mut seed, mut messages) = (room.seed, Vec::new());
    hub.announce(&crate::reliable::Budget::default(), generation, host_room, &mut |bytes| { fill(&mut seed, bytes); true }, &mut |to, message| {
        if let Some(message) = message { messages.push((*to, message.to_vec())); }
        true
    });
    room.seed = seed;
    for (to, message) in messages {
        let Some(from) = room.members.iter().position(|member| member.id == to) else { continue };
        let (now, mut seed, member) = (room.now, room.seed, &mut room.members[from]);
        let mut sent = Vec::new();
        member.pairs.control(&message[1..], member.room, now, &mut |bytes| { fill(&mut seed, bytes); true }, &mut |path, frame| { sent.push(wire_of(path, frame)); true }).unwrap();
        room.seed = seed;
        // What a follower says to its host goes on the new control; nothing here is a pair frame.
        assert!(sent.iter().all(|wire| !matches!(wire, Wire::Hub(..))), "a pair frame through the new host");
    }
    for member in &room.members {
        assert_eq!(member.pairs.roster.unwrap().coordinator(), taker);
        assert!(member.pairs.own().is_some(), "the new host's map");
    }
    // The game's own traffic between the followers after the return: their retained pair
    // carries it and is direct again on the first peer data (`offer_after_install`).
    for _ in 0..20 {
        room.chatter();
        room.now += 50;
    }
    Followed { room, taker, host_room, hub }
}

/// What the follower at `from` does with the room packet `wire`: the links' answer and what
/// they sent.
fn routed(room: &mut Room, from: usize, wire: &[u8]) -> (Option<bool>, Vec<Wire>) {
    let (now, mut sent) = (room.now, Vec::new());
    let routed = room.members[from].pairs.route(wire, now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
    (routed, sent)
}

#[test]
fn a_follower_ends_its_pair_with_the_member_that_took_the_room_and_keeps_the_other() {
    let Followed { room, taker, .. } = followed();
    for member in &room.members {
        let other = room.members.iter().find(|other| other.id != member.id).unwrap().id;
        assert!(member.pairs.links.iter().all(|link| link.member != taker), "no pair with the new host");
        assert!(member.pairs.links.iter().any(|link| link.member == other && link.direct && !link.ended), "the pair with the other follower stays direct");
        assert!(member.pairs.retained.is_none());
        assert!(member.pairs.outbox.is_empty(), "nothing sealed for the old creator or the new host is queued");
    }
}

/// (a) An addressed packet to the new host is an ordinary room packet: the links leave it to
/// the room transport, which carries it once, and no pair frame is sealed for it.
#[test]
fn an_addressed_packet_to_the_new_host_is_a_room_packet_and_never_a_pair_frame() {
    let Followed { mut room, host_room, .. } = followed();
    for from in 0..2 {
        let packet = room.addressed(from, host_room, b"to the new host");
        let (route, sent) = routed(&mut room, from, &packet);
        assert_eq!(route, None, "follower {from}: left to the room transport, once");
        assert!(sent.is_empty(), "follower {from}: {} frames sealed for the new host", sent.len());
    }
    // A pass later nothing for the new host waits or falls back through the hub.
    room.now += 2 * ACK_WAIT_MS;
    for index in 0..2 {
        let (now, mut sent) = (room.now, Vec::new());
        room.members[index].pairs.tick(now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
        assert!(sent.iter().all(|wire| !matches!(wire, Wire::Hub(..))), "a pair frame for the new host through the hub");
    }
}

/// (b) An addressed packet to the other follower stays on their pair and arrives once.
#[test]
fn an_addressed_packet_to_the_other_follower_stays_on_their_pair_and_arrives_once() {
    let Followed { mut room, .. } = followed();
    for (from, to) in [(0, 1), (1, 0)] {
        let packet = room.packet(from, to, b"to the other follower");
        let (route, sent) = routed(&mut room, from, &packet);
        assert_eq!(route, Some(true));
        assert!(sent.iter().all(|wire| matches!(wire, Wire::Direct(..))), "straight on the pair");
        room.deliver(from, sent);
        assert_eq!(room.members[to].got.iter().filter(|got| **got == packet).count(), 1);
    }
}

/// (c) A follower's broadcast: one stream copy for the other follower on their direct pair,
/// one addressed hub copy for the new host; never the one broadcast for the rest of the visit.
#[test]
fn a_followers_broadcast_is_one_stream_copy_per_direct_pair_and_one_hub_copy_for_the_new_host() {
    let Followed { mut room, host_room, .. } = followed();
    for from in 0..2 {
        let wire = room.broadcast(from, b"followed frame");
        let (route, sent) = routed(&mut room, from, &wire);
        assert_eq!(route, Some(true), "follower {from}: copies, not the one broadcast");
        let straight = sent.iter().filter(|wire| matches!(wire, Wire::Direct(..))).count();
        let hub: Vec<_> = sent.iter().filter_map(|wire| match wire { Wire::Room(packet) => Some(packet.clone()), _ => None }).collect();
        assert_eq!(straight, 1, "follower {from}: one stream copy");
        assert_eq!(hub.len(), 1, "follower {from}: one hub copy");
        let route = RoomAddressing::endpoints(&hub[0]).unwrap();
        assert_eq!((*route.to.ip(), route.broadcast), (host_room, false), "the new host's own copy");
        let (to, frame) = (1 - from, Route::read(&wire).unwrap().1.to_vec());
        room.members[to].got.clear();
        room.deliver(from, sent);
        // The other follower's game got it once, under its own address, unflagged.
        let copies: Vec<_> = room.members[to].got.iter().filter_map(|got| Route::read(got)).filter(|(_, copy)| *copy == frame).map(|(route, _)| (*route.to.ip(), route.broadcast)).collect();
        assert_eq!(copies, [(room.members[to].room, false)]);
    }
}

/// (d) The new host's own packets reach both followers: nothing on a follower holds a pair at
/// the new host's address that could take them, and the new host keeps no pair of its own.
#[test]
fn the_new_hosts_own_packets_reach_both_followers_through_the_room() {
    let Followed { room, taker, host_room, hub } = followed();
    for member in &room.members {
        assert!(member.pairs.links.iter().all(|link| link.address != Some(host_room) && link.member != taker));
        assert_eq!(address_of(&member.pairs.map, &taker), Some(host_room), "the follower knows the new host's address");
    }
    // The new host holds a seat for each follower, at the room address it announced and the
    // address its room transport hears it at: its own packets go there through the room.
    for member in &room.members {
        assert!(hub.seats.iter().any(|seat| seat.member == member.id && seat.room == member.room && seat.address == member.socket && !seat.retired), "the new host reaches the follower");
    }
}

// ---- Ruling 1079 B: the same followers through the real client and the new host's real
// server, over loopback: what each sends, what arrives, and what the server turned away.

use crate::client::{Client, Links, State};
use crate::model::{RoomSeats, CHALLENGE, CONTROL_MESSAGE, PAIR_MESSAGE, PROOF};
use crate::server::{Sealed, Seats, Server};
use std::{cell::RefCell, net::{SocketAddr, UdpSocket}, rc::Rc, time::Duration};

/// The new host's admission for the two followers: a seat for each loopback connection, any
/// proof, and the follower's identity, as the restored room's seats give them.
struct Returning(Vec<(SocketAddr, u64, Id)>);

impl Seats<SocketAddr> for Returning {
    fn challenge(&mut self, address: &SocketAddr) -> Option<(u64, [u8; CHALLENGE])> {
        self.0.iter().find(|(held, ..)| held == address).map(|(_, seat, _)| (*seat, [*seat as u8; CHALLENGE]))
    }
    fn verify(&mut self, seat: u64, address: &SocketAddr, _: &[u8; CHALLENGE], _: &[u8], _: &[u8; PROOF]) -> bool {
        self.0.iter().any(|(held, held_seat, _)| held == address && *held_seat == seat)
    }
    fn attached(&mut self, _: u64) -> bool { true }
    fn release(&mut self, _: u64) {}
    // The follower's note was opened by the hub in `followed()`; here only its arrival counts.
    fn returned(&mut self, seat: u64, address: &SocketAddr, _: &[u8]) -> bool {
        self.0.iter().any(|(held, held_seat, _)| held == address && *held_seat == seat)
    }
    fn member(&mut self, seat: u64, _: crate::ldn::Ip) -> Sealed {
        self.0.iter().find(|(_, held, _)| *held == seat).map_or(Sealed::Unused, |(.., id)| Sealed::Member(*id))
    }
}

/// Datagrams a follower's links sent straight to another follower: from, to, frame.
type Straight = Rc<RefCell<Vec<(SocketAddrV4, SocketAddrV4, Vec<u8>)>>>;

/// A follower's real `Pairs` as its client's links, each path mapped as `runtime::p2p`'s
/// carry closure maps it: a pair frame through the host, the host's own channel, a room
/// packet, or a datagram straight to another follower (carried by the test).
struct Follower { pairs: Rc<RefCell<Pairs>>, socket: SocketAddrV4, now: u64, straight: Straight, last: Vec<u8>, noted: bool }

fn carried<'a>(socket: SocketAddrV4, straight: &'a Straight, send: &'a mut dyn FnMut(&[u8]) -> bool) -> impl FnMut(Path<'_>, &[u8]) -> bool + 'a {
    move |path, frame| match path {
        Path::Hub(member) => send(&[&[PAIR_MESSAGE][..], &member[..], frame].concat()),
        Path::Host => send(&[&[CONTROL_MESSAGE][..], frame].concat()),
        Path::Room => send(frame),
        Path::Direct(to) | Path::Via(to) => { straight.borrow_mut().push((socket, to, frame.to_vec())); true }
    }
}

impl Links for Follower {
    fn capacity(&self) -> u8 { self.pairs.borrow().capacity() }
    fn control(&mut self, own: Ipv4Addr, frame: &[u8], send: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), &'static str> {
        let (now, socket, straight) = (self.now, self.socket, self.straight.clone());
        let done = self.pairs.borrow_mut().control(frame, own, now, &mut |_| true, &mut carried(socket, &straight, send));
        done
    }
    fn relayed(&mut self, body: &[u8], send: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> {
        let (now, socket, straight) = (self.now, self.socket, self.straight.clone());
        self.last = self.pairs.borrow_mut().relayed(body, now, &mut carried(socket, &straight, send))?.to_vec();
        Some(&self.last)
    }
    fn route(&mut self, wire: &[u8], room: &dyn Fn(usize, usize) -> bool, send: &mut dyn FnMut(&[u8]) -> bool) -> Option<bool> {
        let (now, socket, straight) = (self.now, self.socket, self.straight.clone());
        let routed = self.pairs.borrow_mut().route_within(wire, now, room, &mut carried(socket, &straight, send));
        routed
    }
    fn service(&mut self, send: &mut dyn FnMut(&[u8]) -> bool) {
        let (now, socket, straight) = (self.now, self.socket, self.straight.clone());
        self.pairs.borrow_mut().tick(now, &mut carried(socket, &straight, send));
    }
    fn direct(&mut self, send: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> {
        let (now, socket, straight) = (self.now, self.socket, self.straight.clone());
        self.last = self.pairs.borrow_mut().direct(now, &mut noise, &mut carried(socket, &straight, send))?.to_vec();
        Some(&self.last)
    }
    // The hub opened the real note in `followed()`; the returning Join carries a stand-in.
    fn returned(&mut self) -> Option<Box<[u8]>> {
        (!std::mem::replace(&mut self.noted, true)).then(|| Box::from(&b"note"[..]))
    }
}

/// A line for `matrix.py`, written straight to stdout so the harness's capture keeps it in
/// the log of a passing run as well (R1084).
fn emit(line: &str) {
    use std::io::Write;
    let _ = writeln!(std::io::stdout().lock(), "{line}");
}

/// One count line for `matrix.py` (topology-matrix's format, R1079): role names only.
fn count(name: &str, from: &str, to: &str, kind: &str, route: &str, sent: usize, arrived: usize) {
    emit(&format!("N9_COUNT name={name} phase=after from={from} to={to} kind={kind} route={route} sent={sent} arrived={arrived}"));
}

/// A room packet from `from` to `to` (the limited broadcast, flagged, when `broadcast`).
fn packet(from: Ipv4Addr, to: Ipv4Addr, broadcast: bool, payload: &[u8]) -> Vec<u8> {
    let to = if broadcast { Ipv4Addr::BROADCAST } else { to };
    let route = Route { from: SocketAddrV4::new(from, 30_000), to: SocketAddrV4::new(to, 30_000), broadcast };
    let mut wire = [0; 2048];
    let n = route.encode(payload, &mut wire).unwrap();
    wire[..n].to_vec()
}

/// The new host's server, the two followers as its clients, and what reached whom.
struct Wired {
    server: Server<UdpSocket>,
    admission: Returning,
    clients: Vec<Client<UdpSocket>>,
    pairs: Vec<Rc<RefCell<Pairs>>>,
    sockets: Vec<SocketAddrV4>,
    straight: Straight,
    now: u64,
    host_got: Vec<Vec<u8>>,
    /// What each follower's game got through the new host's server, and straight on a pair.
    got: [Vec<Vec<u8>>; 2],
    straight_got: [Vec<Vec<u8>>; 2],
}

impl Wired {
    /// One pass of the server and both clients; straight datagrams land at the follower whose
    /// socket they name, read on its pass as the socket's gate would keep them.
    fn pump(&mut self, rounds: usize) {
        for _ in 0..rounds {
            let host_got = &mut self.host_got;
            self.server.tick(|| true, |wire, _| { host_got.push(wire.to_vec()); None }, |_| (), &mut self.admission).unwrap();
            for (at, client) in self.clients.iter_mut().enumerate() {
                let got = &mut self.got[at];
                client.tick_room(|| true, |wire, _| { got.push(wire.to_vec()); None });
            }
            let landing: Vec<_> = self.straight.borrow_mut().drain(..).collect();
            for (from, to, frame) in landing {
                let Some(at) = self.sockets.iter().position(|socket| *socket == to) else { continue };
                let mut pairs = self.pairs[at].borrow_mut();
                assert!(pairs.inbox().offer(from, &frame));
                let (now, socket, straight) = (self.now, self.sockets[at], self.straight.clone());
                let mut answers = Vec::new();
                while let Some(got) = pairs.direct(now, &mut noise, &mut |path, frame| { if let Path::Direct(to) = path { answers.push((socket, to, frame.to_vec())); } true }).map(<[u8]>::to_vec) {
                    self.straight_got[at].push(got);
                }
                straight.borrow_mut().extend(answers);
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}

/// PLAN-034, package C: a member that took the room over while it passes the main menu. The
/// others get their seats back meanwhile; the game's packets wait until it is back.
#[test]
fn a_new_host_at_the_main_menu_takes_its_followers_and_carries_no_game_until_it_is_back() {
    let (mut wired, host_room, joined, rooms) = wired_by(true);
    assert_eq!(joined, rooms);
    let wire = packet(joined[0], host_room, false, &[b'h', 0, 1]);
    assert!(wired.clients[0].send_room(&wire));
    wired.pump(20);
    assert!(wired.host_got.is_empty(), "a kept room handed its host a game packet");
    wired.server.hold_game(false);
    assert!(wired.clients[0].send_room(&wire));
    wired.pump(20);
    assert_eq!(wired.host_got.len(), 1);
}

/// The followers of `followed()` join the new host's real server as its clients.
fn wired() -> (Wired, Ipv4Addr, [Ipv4Addr; 2], [Ipv4Addr; 2]) { wired_by(false) }

/// `kept`: the new host is at the main menu (`kept_room`).
fn wired_by(kept: bool) -> (Wired, Ipv4Addr, [Ipv4Addr; 2], [Ipv4Addr; 2]) {
    let Followed { mut room, host_room, .. } = followed();
    let now = room.now;
    let straight: Straight = Rc::default();
    let mut server = Server::handed_over(UdpSocket::bind("127.0.0.1:0").unwrap(), 24872, "Taker", RoomSeats::new(4).unwrap(), host_room.octets()).unwrap();
    server.hold_game(kept);
    let to = server.socket_mut().local_addr().unwrap();
    let (mut admission, mut clients, mut shared, mut sockets, mut rooms) = (Returning(Vec::new()), Vec::new(), Vec::new(), Vec::new(), Vec::new());
    for (seat, member) in (7..).zip(room.members.drain(..)) {
        let guest = UdpSocket::bind("127.0.0.1:0").unwrap();
        admission.0.push((guest.local_addr().unwrap(), seat, member.id));
        // It returns for the room address it had, as a member of a room handed over does.
        server.reserve(seat, member.room.octets());
        let mut client = Client::returning(guest, to, &format!("Follower{seat}"), member.room).unwrap();
        let pairs = Rc::new(RefCell::new(member.pairs));
        client.links = Some(Box::new(Follower { pairs: pairs.clone(), socket: member.socket, now, straight: straight.clone(), last: Vec::new(), noted: false }));
        clients.push(client);
        shared.push(pairs);
        sockets.push(member.socket);
        rooms.push(member.room);
    }
    let mut wired = Wired { server, admission, clients, pairs: shared, sockets, straight, now, host_got: Vec::new(), got: [Vec::new(), Vec::new()], straight_got: [Vec::new(), Vec::new()] };
    for _ in 0..300 {
        wired.pump(1);
        if wired.clients.iter().all(|client| matches!(client.state, State::Joined(_))) { break; }
    }
    let joined: Vec<Ipv4Addr> = wired.clients.iter().map(|client| match client.state { State::Joined(own) => own, _ => panic!("a follower did not join the new host") }).collect();
    (wired, host_room, [joined[0], joined[1]], [rooms[0], rooms[1]])
}

/// Ruling 1079 B, with (a)-(d) of Ruling 1077 B: two SSC followers of an SSC successor, each a
/// real client of the successor's real server, their real pairs as the links. Every ordered
/// pair sends ten addressed packets and ten broadcasts after the follow.
#[test]
fn n9_ssc_successor_two_ssc_followers_through_the_real_server() {
    row("n9_ssc_successor_two_ssc_followers_through_the_real_server", "ssc", |_| (Ipv4Addr::BROADCAST, true));
}

/// Ruling 1086 E, the second row: an Eden-shaped successor. To an SSC follower an Eden
/// successor is a host and nothing else: its room is restored and served by the host's
/// server, it holds no SSC pairs, and its game broadcasts as Eden's does, to the room's
/// directed subnet broadcast without the flag. (The Eden engine itself cannot run in-process;
/// what differs for the followers is exactly this.)
#[test]
fn n9_eden_successor_two_ssc_followers_through_the_real_server() {
    row("n9_eden_successor_two_ssc_followers_through_the_real_server", "eden", |host| {
        let [a, b, c, _] = host.octets();
        (Ipv4Addr::new(a, b, c, 255), false)
    });
}

/// One row: the followers of `followed()` on the new host's real server; `host_broadcast`:
/// where and how the new host's game sends its broadcast.
fn row(name: &str, successor: &str, host_broadcast: impl Fn(Ipv4Addr) -> (Ipv4Addr, bool)) {
    const N: usize = 10;
    emit(&format!("N9_ROW name={name} successor={successor} followers=f1:ssc,f2:ssc"));
    let (mut wired, host_room, joined, rooms) = wired();
    let rejected_before = wired.server.delivery.rejected;
    // Each game frame sent, by its tag and sender (the room packet's frame is compressed:
    // a copy is known by its frame, whatever its destination and flag).
    let mut frames: Vec<(Vec<u8>, u8, u8)> = Vec::new();
    let frame_of = |wire: &[u8]| Route::read(wire).map(|(_, frame)| frame.to_vec()).unwrap_or_default();
    for (at, own) in joined.into_iter().enumerate() {
        let other = 1 - at;
        for n in 0..N as u8 {
            let tag = at as u8;
            // The other follower is addressed by the room address its pair knows it by.
            for (kind, wire) in [(b'h', packet(own, host_room, false, &[b'h', tag, n])), (b'o', packet(own, rooms[other], false, &[b'o', tag, n])), (b'b', packet(own, host_room, true, &[b'b', tag, n]))] {
                frames.push((frame_of(&wire), kind, tag));
                // A packet the links could not send counts as not arrived (printed, then checked).
                let _sent = wired.clients[at].send_room(&wire);
            }
            wired.pump(3);
        }
    }
    // The new host's own packets: addressed to each follower, and its broadcast.
    for n in 0..N as u8 {
        for (at, to) in joined.iter().enumerate() {
            let wire = packet(host_room, *to, false, &[b's', at as u8, n]);
            frames.push((frame_of(&wire), b's', at as u8));
            assert!(wired.server.send_room(&wire));
        }
        let (to, flagged) = host_broadcast(host_room);
        let wire = packet(host_room, to, flagged, &[b'B', 9, n]);
        frames.push((frame_of(&wire), b'B', 9));
        assert!(wired.server.send_room(&wire));
        wired.pump(3);
    }
    wired.pump(20);
    let tagged = |set: &[Vec<u8>], tag: u8, from: u8| set.iter().filter(|wire| { let frame = frame_of(wire); frames.iter().any(|(sent, t, f)| *sent == frame && *t == tag && *f == from) }).count();
    let roles = ["f1", "f2"];
    // Every count is printed first (R1084), then the server line and the end, then checked.
    let mut checks: Vec<(String, usize)> = Vec::new();
    let mut extra: Vec<(String, usize)> = Vec::new();
    let mut line = |from: &str, to: &str, kind: &str, route: &str, arrived: usize| {
        count(name, from, to, kind, route, N, arrived);
        checks.push((format!("{from}>{to} {kind} {route}"), arrived));
    };
    for (at, role) in roles.into_iter().enumerate() {
        let (other, from) = (1 - at, at as u8);
        // (a) To the new host: room packets through its server, each once.
        line(role, "successor", "addressed", "hub", tagged(&wired.host_got, b'h', from));
        // (b) To the other follower: on their pair, each once.
        line(role, roles[other], "addressed", "pair", tagged(&wired.straight_got[other], b'o', from));
        // (c) Its broadcast: one stream copy to the other follower, one hub copy for the host.
        line(role, roles[other], "broadcast", "stream", tagged(&wired.straight_got[other], b'b', from));
        // Once per recipient: nothing of it reaches the other follower through the host.
        for (kind, tag) in [("addressed", b'o'), ("broadcast", b'b')] {
            let through = tagged(&wired.got[other], tag, from);
            count(name, role, roles[other], kind, "hub", 0, through);
            extra.push((format!("{role}>{} {kind} through the host", roles[other]), through));
        }
        line(role, "successor", "broadcast", "hub", tagged(&wired.host_got, b'b', from));
    }
    // (d) The new host's own packets reach both followers.
    for (at, role) in roles.into_iter().enumerate() {
        line("successor", role, "addressed", "hub", tagged(&wired.got[at], b's', at as u8));
        line("successor", role, "broadcast", "hub", tagged(&wired.got[at], b'B', 9));
    }
    let rejected_after = wired.server.delivery.rejected;
    emit(&format!("N9_SERVER name={name} rejected_before={rejected_before} rejected_after={rejected_after}"));
    emit(&format!("N9_END name={name}"));
    for (what, arrived) in checks { assert_eq!(arrived, N, "{what}"); }
    for (what, arrived) in extra { assert_eq!(arrived, 0, "{what}"); }
    assert_eq!(rejected_after, rejected_before, "the new host turned frames away");
}
