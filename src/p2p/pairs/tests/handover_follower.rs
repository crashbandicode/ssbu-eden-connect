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
    hub.announce(&crate::reliable::Budget::default(), Some(generation), host_room, &mut |bytes| { fill(&mut seed, bytes); true }, &mut |to, message| {
        if let Some(message) = message { messages.push((*to, message.to_vec())); }
        true
    });
    room.seed = seed;
    for (to, message) in messages {
        let Some(from) = room.members.iter().position(|member| member.id == to) else { continue };
        let (now, member) = (room.now, &mut room.members[from]);
        let mut sent = Vec::new();
        member.pairs.control(&message[1..], member.room, now, &mut |_| true, &mut |path, frame| { sent.push(wire_of(path, frame)); true }).unwrap();
        // What a follower says to its host goes on the new control; nothing here is a pair frame.
        assert!(sent.iter().all(|wire| !matches!(wire, Wire::Hub(..))), "a pair frame through the new host");
    }
    for member in &room.members {
        assert_eq!(member.pairs.roster.unwrap().coordinator(), taker);
        assert!(member.pairs.own().is_some(), "the new host's map");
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
        let to = 1 - from;
        room.deliver(from, sent);
        assert_eq!(room.members[to].got.iter().filter(|got| RoomAddressing::endpoints(got).is_some_and(|route| !route.broadcast && *route.to.ip() == room.members[to].room)).count(), 1);
        room.members[to].got.clear();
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
