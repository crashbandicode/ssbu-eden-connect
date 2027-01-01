//! Rooms by code without fixed ports and without broadcast, and a second try that lets the host go first.
use super::*;
use crate::DatagramSocket;
use std::sync::{Arc, Mutex};

#[path = "ports_fixture/lan_move.rs"]
mod lan_move;
#[path = "ports_fixture/routers.rs"]
mod routers;
#[path = "ports_fixture/two_routers.rs"]
mod two_routers;

const UTC: u64 = 37_800;
const EGRESS: Ipv4Addr = Ipv4Addr::new(23, 1, 1, 1);

#[derive(Debug, Default)]
struct Wire {
    /// Every datagram: the time, the sender's seat, its destination, its kind.
    sent: Vec<(u64, usize, SocketAddrV4, Message)>,
    now: u64,
    /// Where each seat is reached. The key is what the other seat sends to.
    at: [Vec<SocketAddrV4>; 2],
    /// The address each seat's datagrams come from.
    from: [Option<SocketAddrV4>; 2],
    inbox: [VecDeque<(SocketAddrV4, Vec<u8>)>; 2],
    /// The host's router keeps a state for whoever spoke first from outside. A packet from
    /// inside to that peer then leaves from another port (Linux NAT with an open or forwarded
    /// router side, measured in the ports rig).
    outside_first_moves_the_port: bool,
    host_spoke: bool,
    /// A packet of the guest reached the host's router.
    guest_spoke: bool,
    /// The guest's own router is open for the host.
    guest_open: bool,
    openings: Vec<(u64, SocketAddrV4, u32)>,
    /// Routers from the guest to the last one of its own that translates (0: any opening passes it),
    /// and to the host's router (0: too far for every opening).
    own_routers_end: u32,
    host_router_at: u32,
}

#[derive(Debug)]
struct Seat {
    wire: Arc<Mutex<Wire>>,
    seat: usize,
    port: u16,
}

impl DatagramSocket for Seat {
    fn local_addr(&self) -> io::Result<SocketAddrV4> {
        Ok(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, self.port))
    }

    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
        let Some(frame) = Frame::parse(bytes) else { return Ok(()); };
        let mut wire = self.wire.lock().unwrap();
        let (now, seat, other) = (wire.now, self.seat, 1 - self.seat);
        wire.sent.push((now, seat, to, frame.kind));
        if !wire.at[other].contains(&to) { return Ok(()); }
        let mut from = wire.from[seat].expect("a seat's own address");
        if wire.outside_first_moves_the_port {
            if seat == 1 {
                // The host's router lets the guest's packet in only on the host's own opening.
                wire.guest_spoke = true;
                wire.guest_open = true;
                if !wire.host_spoke { return Ok(()); }
            } else if !wire.host_spoke && wire.guest_spoke {
                // The guest was first: another port, which the guest's router does not know.
                return Ok(());
            } else {
                wire.host_spoke = true;
                // The guest's own router lets this in only after the guest has sent here.
                if !wire.guest_open { return Ok(()); }
            }
        } else if to.ip().is_private() {
            from.set_ip(Ipv4Addr::new(192, 168, 12, 10 + seat as u8));
        }
        wire.inbox[other].push_back((from, bytes.to_vec()));
        Ok(())
    }

    fn send_short(&mut self, _: &[u8], to: SocketAddrV4, hops: u32) -> io::Result<()> {
        assert_eq!(self.seat, 1, "only a guest waits");
        let mut wire = self.wire.lock().unwrap();
        let now = wire.now;
        wire.openings.push((now, to, hops));
        wire.guest_open |= hops > wire.own_routers_end;
        wire.guest_spoke |= wire.host_router_at != 0 && hops >= wire.host_router_at;
        Ok(())
    }

    fn recv_from(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        Ok(self.wire.lock().unwrap().inbox[self.seat].pop_front().map(|(from, packet)| {
            bytes[..packet.len()].copy_from_slice(&packet);
            (from, packet.len())
        }))
    }
}

fn entropy() -> impl Entropy {
    let mut next = 0u8;
    move |out: &mut [u8]| {
        next = next.wrapping_add(1);
        out.fill(next);
        Ok(())
    }
}

fn room(wire: &Arc<Mutex<Wire>>, seat: usize, port: u16, lan: Option<LanConfig>, entropy: &mut impl Entropy) -> Box<SecureRendezvous> {
    let socket = Seat { wire: wire.clone(), seat, port };
    let dht = if lan.is_some() { Rendezvous::with_lan(socket, &[]) } else { Rendezvous::new(socket, &[]) }.unwrap();
    let mut clock = WorkerClock::new(0);
    clock.fixed = Some(0);
    let side = if seat == 0 { Side::Host } else { Side::Guest };
    let mut room = SecureRendezvous::new_timed(dht, side, RoomCode::parse([b'1'; 8]).unwrap(), lan, UTC, clock, entropy).unwrap();
    if seat == 0 {
        room.dht.0.fixture_ack(room.routes.main.into(), room.generation);
        room.tick(UTC, 0, entropy).unwrap();
    }
    room
}

fn quiet(seat: usize) -> Option<LanConfig> {
    LanConfig::new(Ipv4Addr::new(192, 168, 12, 10 + seat as u8), Ipv4Addr::new(255, 255, 255, 0)).map(LanConfig::without_broadcast)
}

/// Both see the same public address: a home with two players.
fn observe(room: &mut SecureRendezvous, own: u16) {
    for issuer in [1, 2] {
        room.observe(&RendezvousEvent {
            observed: Some(SocketAddrV4::new(EGRESS, own)),
            address: Some(SocketAddrV4::new(Ipv4Addr::new(51, 22, 1, issuer), 6_881)),
            ..RendezvousEvent::default()
        }, 1).unwrap();
    }
}

/// The host's masked address as the DHT gives it to the guest.
fn words(guest: &mut SecureRendezvous, host: SocketAddrV4, now: u64) {
    let address = u32::from(*host.ip());
    let masks = guest.current.lan_masks(Side::Host);
    for (index, word) in [(address >> 16) as u16, address as u16, host.port()].into_iter().enumerate() {
        guest.offer_values(RendezvousEvent {
            generation: guest.generation,
            target: Some(guest.routes.peer_lan[index].into()),
            values: vec![SocketAddrV4::new(EGRESS, word ^ masks[index])],
            ..RendezvousEvent::default()
        }, now);
    }
}

#[test]
fn a_home_without_broadcast_joins_by_the_masked_address_on_ports_the_system_chose() {
    let private = [SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 10), 41_007), SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 11), 50_913)];
    // The router does not send packets back inside: only the private addresses arrive.
    let wire = Arc::new(Mutex::new(Wire { at: private.map(|at| vec![at]), from: private.map(Some), ..Wire::default() }));
    let mut entropy = entropy();
    let mut host = room(&wire, 0, private[0].port(), quiet(0), &mut entropy);
    let mut guest = room(&wire, 1, private[1].port(), quiet(1), &mut entropy);
    observe(&mut host, private[0].port());
    observe(&mut guest, private[1].port());
    words(&mut guest, private[0], 50);
    for now in (51..JOIN_WINDOW_MS).step_by(10) {
        wire.lock().unwrap().now = now;
        guest.tick(UTC, now, &mut entropy).unwrap();
        host.tick(UTC, now, &mut entropy).unwrap();
        if guest.progress().handoff_ready { break; }
    }
    let wire = wire.lock().unwrap();
    let broadcast = wire.sent.iter().filter(|(_, _, to, _)| to.ip().octets()[3] == 255).count();
    assert_eq!(broadcast, 0, "nothing goes to a broadcast address");
    assert!(wire.sent.iter().all(|(_, _, to, _)| ![HOST_LAN_PORT, GUEST_LAN_PORT].contains(&to.port())), "no fixed port");
    assert_eq!(guest.take_handoff().expect("joined at home").authenticated.peer, private[0]);
    assert_eq!(host.take_handoff().expect("joined at home").authenticated.peer, private[1]);
}

fn public_pair() -> [SocketAddrV4; 2] {
    [SocketAddrV4::new(Ipv4Addr::new(23, 1, 1, 1), 41_007), SocketAddrV4::new(Ipv4Addr::new(23, 1, 1, 2), 50_913)]
}

fn guest_sends(wire: &Arc<Mutex<Wire>>) -> Vec<u64> {
    wire.lock().unwrap().sent.iter().filter(|(_, seat, ..)| *seat == 1).map(|(at, ..)| *at).collect()
}

#[test]
fn a_guest_that_lets_the_host_go_first_waits_for_its_ready_or_the_time() {
    let public = public_pair();
    for ready_at in [None, Some(1_000)] {
        let wire = Arc::new(Mutex::new(Wire { from: public.map(Some), ..Wire::default() }));
        let mut entropy = entropy();
        let mut guest = room(&wire, 1, public[1].port(), None, &mut entropy);
        assert!(guest.let_host_go_first(4_000, None));
        let epoch = guest.current.epoch();
        for now in (0..5_000).step_by(10) {
            wire.lock().unwrap().now = now;
            // The DHT names the host again every two seconds.
            if now % 2_000 == 0 { guest.offer(public[0], epoch, now); }
            if ready_at == Some(now) {
                let ready = Context::fresh(epoch, [0; 16]).packet(Message::Ready, &guest.current.room_tag());
                wire.lock().unwrap().inbox[1].push_back((public[0], ready.to_vec()));
            }
            guest.tick(UTC, now, &mut entropy).unwrap();
        }
        let first = *guest_sends(&wire).first().expect("the guest speaks in the end");
        let expected = ready_at.unwrap_or(4_000);
        assert!((expected..=expected + 20).contains(&first), "ready_at={ready_at:?} first={first}");
        // Too late once it ran.
        assert!(!guest.let_host_go_first(4_000, None));
        assert!(wire.lock().unwrap().openings.is_empty());
    }
}

#[test]
fn an_address_on_this_lan_does_not_wait_for_the_host() {
    let host = SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 10), 41_007);
    let wire = Arc::new(Mutex::new(Wire { from: [Some(host), Some(host)], ..Wire::default() }));
    let mut entropy = entropy();
    let mut guest = room(&wire, 1, 50_913, quiet(1), &mut entropy);
    assert!(guest.let_host_go_first(4_000, Some(4)));
    let epoch = guest.current.epoch();
    guest.offer(public_pair()[0], epoch, 0);
    guest.offer(host, epoch, 0);
    for now in (0..1_000).step_by(10) {
        wire.lock().unwrap().now = now;
        guest.tick(UTC, now, &mut entropy).unwrap();
    }
    let wire = wire.lock().unwrap();
    assert!(!wire.sent.is_empty() && wire.sent.iter().all(|(_, _, to, _)| *to == host), "{:?}", wire.sent);
}

/// The one-sided failure of 2026-12-31: whoever joins speaks first, and a host behind such a
/// router never hears it and is never heard. The same pair joins when the host goes first.
#[test]
fn a_host_whose_router_the_guest_spoke_to_first_is_reached_only_when_it_goes_first() {
    let public = public_pair();
    for (wait, hops) in [(0, None), (4_000, None), (4_000, Some(4))] {
        let wire = Arc::new(Mutex::new(Wire {
            at: public.map(|at| vec![at]), from: public.map(Some), outside_first_moves_the_port: true, ..Wire::default()
        }));
        let mut entropy = entropy();
        let mut host = room(&wire, 0, public[0].port(), None, &mut entropy);
        let mut guest = room(&wire, 1, public[1].port(), None, &mut entropy);
        assert!(guest.let_host_go_first(wait, hops));
        let mut joined = None;
        let epoch = guest.current.epoch();
        for now in (10..JOIN_WINDOW_MS).step_by(10) {
            wire.lock().unwrap().now = now;
            // The guest finds the room at once; the host finds the guest at its next lookup.
            if now % 2_000 == 10 { guest.offer(public[0], epoch, now); }
            if now % 2_000 == 1_510 { host.offer(public[1], epoch, now); }
            guest.tick(UTC, now, &mut entropy).unwrap();
            host.tick(UTC, now, &mut entropy).unwrap();
            if guest.progress().handoff_ready { joined = Some(now); break; }
        }
        // Without the short datagrams the host's Ready is lost at the guest's router and the whole
        // wait passes; with them the Ready gets in and ends it. The host's first lookup is at 1.5 s.
        let expected = match (wait, hops) { (0, _) => None, (_, None) => Some(4_000..4_700), _ => Some(1_500..2_300) };
        assert_eq!(joined.is_some(), expected.is_some(), "wait={wait} hops={hops:?} joined={joined:?}");
        assert!(joined.zip(expected).is_none_or(|(at, range)| range.contains(&at)), "wait={wait} hops={hops:?} joined={joined:?}");
        let openings = std::mem::take(&mut wire.lock().unwrap().openings);
        assert!(openings.iter().all(|&(_, to, hops)| to == public[0] && (4..=5).contains(&hops)));
        assert_eq!(openings.is_empty(), hops.is_none());
        assert!(openings.len() <= 6, "{openings:?}");
    }
}

/// More addresses than places, and the public ones must wait for the host: they take no place from the one at home.
#[test]
fn an_address_at_home_keeps_its_turns_while_the_public_ones_wait_for_the_host() {
    let host = SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 10), 41_007);
    let wire = Arc::new(Mutex::new(Wire { from: [Some(host), Some(host)], ..Wire::default() }));
    let mut entropy = entropy();
    let mut guest = room(&wire, 1, 50_913, quiet(1), &mut entropy);
    assert!(guest.let_host_go_first(4_000, Some(4)));
    let epoch = guest.current.epoch();
    guest.offer(host, epoch, 0);
    for n in 1..=5 { guest.offer(SocketAddrV4::new(Ipv4Addr::new(23, 1, 1, n), 41_007), epoch, 0); }
    for now in (0..4_000).step_by(10) {
        wire.lock().unwrap().now = now;
        guest.tick(UTC, now, &mut entropy).unwrap();
    }
    let sends = guest_sends(&wire);
    // Its Hellos of one try, each after twice the time of the one before.
    assert!(sends.last().is_some_and(|&at| at > 2_000), "{sends:?}");
}
