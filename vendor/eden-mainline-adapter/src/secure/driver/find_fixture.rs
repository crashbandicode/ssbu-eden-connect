//! Finding each other by code: which port a side publishes, which address is tried first, and for how long.
use super::*;
use crate::DatagramSocket;
use std::sync::{Arc, Mutex};

const UTC: u64 = 37_800;

#[derive(Default)]
struct Wire {
    now: u64,
    /// Datagrams pass between the two seats from this time on.
    open_from: u64,
    at: [Option<SocketAddrV4>; 2],
    /// How long a datagram is on its way.
    delay: u64,
    inbox: [VecDeque<(u64, SocketAddrV4, Vec<u8>)>; 2],
    /// (time, seat, destination, kind) of every room datagram.
    sent: Vec<(u64, usize, SocketAddrV4, Option<Message>)>,
}

struct Seat(Arc<Mutex<Wire>>, usize);

impl std::fmt::Debug for Seat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("Seat") }
}

impl DatagramSocket for Seat {
    fn local_addr(&self) -> io::Result<SocketAddrV4> { Ok(self.0.lock().unwrap().at[self.1].expect("bound")) }
    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
        let mut wire = self.0.lock().unwrap();
        let (now, from) = (wire.now, wire.at[self.1].expect("bound"));
        wire.sent.push((now, self.1, to, Frame::parse(bytes).map(|frame| frame.kind)));
        if now >= wire.open_from && wire.at[1 - self.1] == Some(to) {
            let lands = now + wire.delay;
            wire.inbox[1 - self.1].push_back((lands, from, bytes.to_vec()));
        }
        Ok(())
    }
    fn recv_from(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        let mut wire = self.0.lock().unwrap();
        let now = wire.now;
        if wire.inbox[self.1].front().is_none_or(|(lands, ..)| *lands > now) { return Ok(None); }
        let (_, from, packet) = wire.inbox[self.1].pop_front().expect("a datagram that landed");
        bytes[..packet.len()].copy_from_slice(&packet);
        Ok(Some((from, packet.len())))
    }
}

fn entropy() -> impl FnMut(&mut [u8]) -> io::Result<()> {
    let mut next = 1u8;
    move |bytes: &mut [u8]| { bytes.fill(next); next = next.wrapping_add(1).max(1); Ok(()) }
}

fn address(n: u8, port: u16) -> SocketAddrV4 { SocketAddrV4::new(Ipv4Addr::new(127, 4, 0, n), port) }

fn room(wire: &Arc<Mutex<Wire>>, side: Side, entropy: &mut impl Entropy) -> Box<SecureRendezvous> {
    let seat = usize::from(matches!(side, Side::Guest));
    wire.lock().unwrap().at[seat] = Some(address(1 + seat as u8, 4_000));
    let dht = Rendezvous::new(Seat(wire.clone(), seat), &[]).unwrap();
    let mut clock = WorkerClock::new(0);
    clock.fixed = Some(0);
    let mut room = SecureRendezvous::new_timed(dht, side, RoomCode::parse([b'1'; 8]).unwrap(), None, UTC, clock, entropy).unwrap();
    if seat == 0 {
        room.dht.0.fixture_ack(room.routes.main.into(), room.generation);
        room.tick(UTC, 0, entropy).unwrap();
    }
    room
}

fn report(room: &mut SecureRendezvous, issuer: u8, port: u16) {
    room.observe(&RendezvousEvent {
        address: Some(SocketAddrV4::new(Ipv4Addr::new(127, 3, 0, issuer), 1)),
        observed: Some(address(9, port)), ..RendezvousEvent::default()
    }, 1).unwrap();
}

/// Measured on a home router, 2026-12-31: another device at home uses the same UDP port with some DHT nodes. Those and
/// every node spoken to afterwards see another port. Such a router is not symmetric: one port holds for a new peer.
#[test]
fn a_router_that_changed_our_port_once_is_not_symmetric() {
    for side in [Side::Host, Side::Guest] {
        for (ports, holds) in [
            (&[1300, 1300, 1300, 1301, 1301][..], 1301), // the clash came later
            (&[1301, 1300, 1300, 1300], 1300),
            (&[1300, 1301, 1301], 1301),
            (&[1300, 1300, 1301, 1300], 1300), // one node alone says something else
            (&[1301, 1302, 1303, 1300, 1300, 1300], 1300),
        ] {
            let mut room = room(&Arc::default(), side, &mut entropy());
            let normal = room.routes.main;
            for (issuer, port) in ports.iter().enumerate() { report(&mut room, 1 + issuer as u8, *port); }
            // The nodes from before go on seeing the old port. They say nothing about a new peer.
            report(&mut room, 1, ports[0]);
            assert!(!room.symmetric && room.routes.main == normal, "{ports:?}");
            assert_eq!(room.observed, Some(address(9, holds)), "{ports:?}");
        }
        // Another port for every node: symmetric, as before.
        let mut room = room(&Arc::default(), side, &mut entropy());
        for issuer in 1..=4 { report(&mut room, issuer, 1300 + u16::from(issuer)); }
        assert!(room.symmetric && room.routes.main == room.routes.peer_symmetric);
    }
}

/// Our own record from before the change comes back in the lookups. It is not the other player.
#[test]
fn our_own_earlier_port_is_not_a_peer() {
    let mut host = room(&Arc::default(), Side::Host, &mut entropy());
    for (issuer, port) in [1300, 1300, 1301, 1301].into_iter().enumerate() { report(&mut host, 1 + issuer as u8, port); }
    let mut offer = |port| {
        host.offer_values(RendezvousEvent {
            target: Some(host.routes.peer.into()), generation: host.generation, values: vec![address(9, port)], ..RendezvousEvent::default()
        }, 2);
        host.progress.peer_record_seen
    };
    assert!(!offer(1300) && !offer(1301));
    assert!(offer(1302), "another player behind the same address");
}

/// Field, 2026-12-31: the host saw five addresses of one player, tried four of them for three seconds, and only then
/// the one that worked. An address that waits is tried after a second at the latest, at the same packet rate.
#[test]
fn a_fifth_address_waits_a_second_at_most() {
    let wire: Arc<Mutex<Wire>> = Arc::default();
    let mut entropy = entropy();
    let mut host = room(&wire, Side::Host, &mut entropy);
    let epoch = host.current.epoch();
    let right = address(8, 4_000);
    for now in (10..6_000).step_by(10) {
        wire.lock().unwrap().now = now;
        // Every lookup answer names all five again.
        if now % 500 == 10 { for port in 1..=4 { host.offer(address(7, port), epoch, now); } host.offer(right, epoch, now); }
        host.tick(UTC, now, &mut entropy).unwrap();
    }
    let wire = wire.lock().unwrap();
    let first = wire.sent.iter().find(|(_, _, to, _)| *to == right).map(|sent| sent.0);
    assert!(first.is_some_and(|at| at <= 1_010), "first Ready to the right address at {first:?} ms");
    for (at, ..) in &wire.sent {
        let burst = wire.sent.iter().filter(|(other, ..)| (*at..at + READY_MS).contains(other)).count();
        assert!(burst <= CANDIDATES, "{burst} Readys in {READY_MS} ms");
    }
    // Every address keeps its turns for the whole time.
    for port in 1..=4 { assert!(wire.sent.iter().any(|(at, _, to, _)| *at > 3_000 && *to == address(7, port)), "{port}"); }
    assert!(wire.sent.iter().any(|(at, _, to, _)| *at > 3_000 && *to == right));
}

/// Records of players that left stay in the DHT for half an hour. A player that arrives now goes before them.
#[test]
fn a_new_address_goes_before_the_ones_that_never_answered() {
    let wire: Arc<Mutex<Wire>> = Arc::default();
    let mut entropy = entropy();
    let mut host = room(&wire, Side::Host, &mut entropy);
    let epoch = host.current.epoch();
    let arrives = 20_000;
    for now in (10..arrives + 3_000).step_by(10) {
        wire.lock().unwrap().now = now;
        if now % 500 == 10 { for port in 1..=12 { host.offer(address(7, port), epoch, now); } }
        if now >= arrives && now % 500 == 10 { host.offer(address(8, 4_000), epoch, now); }
        host.tick(UTC, now, &mut entropy).unwrap();
    }
    let first = wire.lock().unwrap().sent.iter().find(|(_, _, to, _)| *to == address(8, 4_000)).map(|sent| sent.0);
    assert!(first.is_some_and(|at| at <= arrives + 10 + READY_MS), "first Ready to the new player at {first:?} ms");
}

/// A router that gives every DHT node a port of its own fills the room's record with hundreds of addresses of our own.
/// The other player's comes once in a while and must not drown in them (find rig: one join in fifty failed).
#[test]
fn our_own_many_ports_do_not_hide_the_other_player() {
    for side in [Side::Host, Side::Guest] {
        let wire: Arc<Mutex<Wire>> = Arc::default();
        let mut entropy = entropy();
        let mut room = room(&wire, side, &mut entropy);
        for issuer in 1..=4 { report(&mut room, issuer, 1_300 + u16::from(issuer)); }
        assert!(room.symmetric);
        let (epoch, other, arrives) = (room.current.epoch(), address(8, 4_000), 5_010);
        for now in (10..arrives + 1_500).step_by(10) {
            wire.lock().unwrap().now = now;
            if now % 250 == 10 { for n in 0..30 { room.offer(address(9, 2_000 + ((now / 250 * 30 + n) % 600) as u16), epoch, now); } }
            if now == arrives { room.offer(other, epoch, now); }
            if now % 250 == 10 { for n in 0..30 { room.offer(address(9, 3_000 + ((now / 250 * 30 + n) % 600) as u16), epoch, now); } }
            room.tick(UTC, now, &mut entropy).unwrap();
        }
        let first = wire.lock().unwrap().sent.iter().find(|(_, _, to, _)| *to == other).map(|sent| sent.0);
        assert!(first.is_some_and(|at| at <= arrives + HELLO_TURN_MS + 10), "first datagram to the other player at {first:?} ms");
        // A player behind the same address still gets its turns.
        assert!(wire.lock().unwrap().sent.iter().any(|(_, _, to, _)| *to.ip() == *address(9, 1).ip()));
    }
}

/// A room's record with many addresses: the joiner too goes on to one that waits, and comes back to the others.
#[test]
fn a_joiner_tries_every_address_of_the_room_in_turn() {
    let wire: Arc<Mutex<Wire>> = Arc::default();
    let mut entropy = entropy();
    let mut guest = room(&wire, Side::Guest, &mut entropy);
    let epoch = guest.current.epoch();
    for now in (10..JOIN_WINDOW_MS).step_by(10) {
        wire.lock().unwrap().now = now;
        if now % 500 == 10 { for port in 1..=8 { guest.offer(address(7, port), epoch, now); } }
        guest.tick(UTC, now, &mut entropy).unwrap();
    }
    let wire = wire.lock().unwrap();
    for port in 1..=8 {
        let first = wire.sent.iter().find(|(_, _, to, _)| *to == address(7, port)).map(|sent| sent.0);
        assert!(first.is_some_and(|at| at <= 3_500), "first Hello to address {port} at {first:?} ms");
        assert!(wire.sent.iter().any(|(at, _, to, _)| *at > 6_000 && *to == address(7, port)), "{port}: again later");
    }
}

/// Runs one host and one guest that hear of each other at every lookup; when the guest joined.
fn join(wire: &Arc<Mutex<Wire>>) -> Option<u64> {
    let mut entropy = entropy();
    let mut host = room(wire, Side::Host, &mut entropy);
    let mut guest = room(wire, Side::Guest, &mut entropy);
    assert!(guest.enable_member_admission(true) && guest.enable_volunteer_admission(true));
    let epoch = host.current.epoch();
    for now in (10..JOIN_WINDOW_MS + VOLUNTEER_STAGE_MS).step_by(10) {
        wire.lock().unwrap().now = now;
        if now % 500 == 10 {
            host.offer(guest.bound(), epoch, now);
            guest.offer_values(RendezvousEvent {
                target: Some(guest.routes.peer.into()), generation: guest.generation, values: vec![host.bound()], ..RendezvousEvent::default()
            }, now);
        }
        guest.tick(UTC, now, &mut entropy).unwrap();
        host.tick(UTC, now, &mut entropy).unwrap();
        if guest.progress().handoff_ready {
            assert!(host.take_handoff().unwrap().authenticated.session_key() == guest.take_handoff().unwrap().authenticated.session_key());
            return Some(now);
        }
    }
    None
}

/// Rig, 2026-12-31: the last Hello of a round goes out 0.15 s before the round ends. A host that answered it was
/// dropped in the middle of the handshake, and the join took five seconds more.
#[test]
fn a_host_that_answers_the_last_hello_of_a_round_is_not_dropped() {
    let joined = join(&Arc::new(Mutex::new(Wire { open_from: 4_700, delay: 60, ..Wire::default() })));
    assert!(joined.is_some_and(|at| at < 5_600), "joined at {joined:?} ms");
}

/// The round for the code before this one is short: most rooms do not answer it at all.
#[test]
fn a_path_that_opens_after_the_first_round_is_taken_within_four_seconds() {
    let joined = join(&Arc::new(Mutex::new(Wire { open_from: 5_200, delay: 60, ..Wire::default() })));
    assert!(joined.is_some_and(|at| at < 9_000), "joined at {joined:?} ms");
}

/// The join runs on for the volunteer search; a direct path that opens in that time is taken.
#[test]
fn a_direct_path_that_opens_during_the_volunteer_search_is_taken() {
    let wire = Arc::new(Mutex::new(Wire { open_from: 20_000, delay: 60, ..Wire::default() }));
    let joined = join(&wire);
    assert!(joined.is_some_and(|at| at < 24_000), "joined at {joined:?} ms");
}

/// Runs a guest alone against DHT nodes that answer and hold no record of the room until `found_at`; when it ended, when
/// each search for the room began, and how many datagrams left after `close_at`.
fn search(found_at: Option<u64>, close_at: u64) -> (Option<u64>, Vec<u64>, usize) {
    let wire: Arc<Mutex<Wire>> = Arc::default();
    let mut entropy = entropy();
    let mut guest = room(&wire, Side::Guest, &mut entropy);
    assert!(guest.enable_member_admission(true) && guest.enable_volunteer_admission(true));
    let (mut searches, mut ended, mut late) = (Vec::new(), None, 0);
    for now in (10..60_000).step_by(10) {
        wire.lock().unwrap().now = now;
        if now == close_at { guest.close(); wire.lock().unwrap().sent.clear(); }
        if found_at.is_some_and(|at| now >= at && now % 500 == 0) {
            guest.offer_values(RendezvousEvent {
                target: Some(guest.routes.peer.into()), generation: guest.generation, values: vec![address(8, 4_000)], ..RendezvousEvent::default()
            }, now);
        }
        let _ = guest.tick(UTC, now, &mut entropy);
        if guest.dht.0.fixture_again() { searches.push(now); }
        if now > close_at { late += wire.lock().unwrap().sent.len(); }
        if ended.is_none() && matches!(guest.availability(now), Availability::Closed) { ended = Some(now); }
    }
    (ended, searches, late)
}

/// Operator, 2026-12-31: one automatic second try before the player reads that it failed. A search that found no room
/// goes through the DHT again by itself, after six and after sixteen seconds, and ends after eighteen.
#[test]
fn a_search_that_finds_no_room_looks_a_second_time() {
    let (ended, searches, _) = search(None, u64::MAX);
    assert_eq!(ended, Some(18_000));
    assert_eq!(searches, [6_000, 16_000]);
}

/// A room that was seen needs no second search, and one seen late still gets its whole time to connect.
#[test]
fn a_room_seen_late_is_still_joined() {
    for (found, again) in [(2_000, 0), (15_000, 1)] {
        let (ended, searches, _) = search(Some(found), u64::MAX);
        assert_eq!(searches.len(), again, "found at {found}");
        assert!(ended.is_some_and(|at| (32_000..=40_000).contains(&at)), "found at {found}: ended at {ended:?}");
    }
}

/// B during the second search: nothing leaves the socket any more.
#[test]
fn a_cancelled_search_sends_nothing_more() {
    for close_at in [5_000, 9_000, 15_000] {
        let (ended, _, late) = search(None, close_at);
        assert_eq!((ended, late), (Some(close_at), 0));
    }
}
