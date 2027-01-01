//! Direct joins only, through modelled routers: nobody can carry anything here. Mapping and filtering are separate for
//! every router on the way, and a datagram has a number of routers it passes. What must work works, also when the
//! short datagrams of `let_host_go_first` cannot help; that order is never worse than speaking at once.
use super::*;
use std::collections::{HashMap, HashSet};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Map {
    Same,
    /// The same for everybody, and the number the datagram came with.
    Kept,
    PerPeer,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Filter { None, Address, Port }

/// One address translator. `hop`: how many routers from its own player.
#[derive(Clone, Copy, Debug)]
struct Nat { map: Map, filter: Filter, hop: u32, takes_unasked: bool }

const fn nat(map: Map, filter: Filter, hop: u32) -> Nat { Nat { map, filter, hop, takes_unasked: false } }
const FREE: &[Nat] = &[nat(Map::Same, Filter::None, 1)];
const ADDRESS: &[Nat] = &[nat(Map::Same, Filter::Address, 1)];
const STRICT: &[Nat] = &[nat(Map::Same, Filter::Port, 1)];
/// A home router that itself takes what nobody asked for. Its table then holds the sender, and the player's own packets
/// to that sender leave from another port.
const OPEN: &[Nat] = &[Nat { map: Map::Same, filter: Filter::Port, hop: 1, takes_unasked: true }];
/// The player's own router behind a box of the provider that is of that kind. Both keep the port: nothing tells the
/// joiner that there are two.
const OPEN_BOX: &[Nat] = &[nat(Map::Kept, Filter::Port, 1), Nat { map: Map::Kept, filter: Filter::Port, hop: 2, takes_unasked: true }];
const MOVING: &[Nat] = &[nat(Map::PerPeer, Filter::Port, 1)];
const fn carrier(hop: u32) -> [Nat; 2] { [nat(Map::Same, Filter::Port, 1), nat(Map::Same, Filter::Port, hop)] }
const NEAR_CARRIER: &[Nat] = &carrier(3);
const FAR_CARRIER: &[Nat] = &carrier(7);
const VERY_FAR_CARRIER: &[Nat] = &carrier(14);
/// From a player to the other side's outermost router, unless a test says otherwise.
const DISTANCE: u32 = 16;

#[derive(Default)]
struct Table {
    /// By the inner source, and the peer where the router maps per peer.
    out: HashMap<(SocketAddrV4, Option<SocketAddrV4>), u16>,
    sent_to: HashSet<(u16, SocketAddrV4)>,
    unasked: HashSet<SocketAddrV4>,
}

struct Net {
    now: u64,
    next_port: u16,
    sides: [Vec<(Nat, Table)>; 2],
    inbox: [VecDeque<(SocketAddrV4, Vec<u8>)>; 2],
    /// What came back to the joiner's other port, and whether the host's router said that nobody is there.
    aside_inbox: VecDeque<(SocketAddrV4, Vec<u8>)>,
    refused: bool,
    distance: u32,
    /// Routers and providers that drop such reports.
    no_reports: bool,
    /// What the socket does with a hop limit: takes it, or sends the datagram all the way.
    limit_ignored: bool,
    full: [Option<u64>; 2],
}

fn outer(seat: usize) -> Ipv4Addr { Ipv4Addr::new(23, 1, 1, 1 + seat as u8) }

impl Net {
    fn new(layers: [&[Nat]; 2]) -> Self {
        Self {
            now: 0, next_port: 20_000, sides: layers.map(|side| side.iter().map(|&nat| (nat, Table::default())).collect()),
            inbox: Default::default(), aside_inbox: VecDeque::new(), refused: false, distance: DISTANCE, no_reports: false, limit_ignored: false, full: [None; 2],
        }
    }

    /// The public address a datagram of this seat to `to` leaves from, or None when it dies before the last translator.
    fn leave(&mut self, seat: usize, port: u16, to: SocketAddrV4, hops: u32) -> Option<SocketAddrV4> {
        let mut source = SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 10), port);
        for (index, (nat, table)) in self.sides[seat].iter_mut().enumerate() {
            if hops <= nat.hop { return None; }
            let moved = table.unasked.contains(&to) && !table.sent_to.iter().any(|(_, peer)| *peer == to);
            let key = (source, (nat.map == Map::PerPeer || moved || table.out.contains_key(&(source, Some(to)))).then_some(to));
            let next = &mut self.next_port;
            let mapped = *table.out.entry(key).or_insert_with(|| {
                if nat.map == Map::Kept && key.1.is_none() { return source.port(); }
                *next += 1;
                *next
            });
            table.sent_to.insert((mapped, to));
            source = SocketAddrV4::new(if index + 1 == 2 || nat.hop == 1 { outer(seat) } else { *source.ip() }, mapped);
        }
        Some(source)
    }

    /// Through the other side's translators, from the outermost one inwards. True when it arrives.
    fn enter(&mut self, seat: usize, from: SocketAddrV4, to: SocketAddrV4, port: u16) -> bool {
        if *to.ip() != outer(seat) { return false; }
        let mut wanted = to.port();
        for (nat, table) in self.sides[seat].iter_mut().rev() {
            let inner = table.out.iter().find(|((_, peer), mapped)| **mapped == wanted && peer.is_none_or(|peer| peer == from)).map(|((source, _), _)| *source);
            let allowed = match nat.filter {
                Filter::None => true,
                Filter::Address => table.sent_to.iter().any(|(mapped, peer)| *mapped == wanted && peer.ip() == from.ip()),
                Filter::Port => table.sent_to.contains(&(wanted, from)),
            };
            let Some(inner) = inner.filter(|_| allowed) else {
                if nat.takes_unasked { table.unasked.insert(from); }
                return false;
            };
            wanted = inner.port();
        }
        wanted == port
    }

    fn send(&mut self, seat: usize, own: u16, bytes: &[u8], to: SocketAddrV4, hops: u32) {
        let Some(from) = self.leave(seat, own, to, hops) else { return };
        if hops <= self.distance { return; }
        if self.enter(1 - seat, from, to, PORTS[1 - seat]) {
            self.inbox[1 - seat].push_back((from, bytes.to_vec()));
        } else if seat == 0 && self.enter(1, from, to, ASIDE) {
            self.aside_inbox.push_back((from, bytes.to_vec()));
        } else if own == ASIDE && !self.no_reports {
            self.refused |= self.sides[0].iter().any(|(_, table)| table.unasked.contains(&from));
        }
    }
}

const PORTS: [u16; 2] = [41_007, 50_913];
const ASIDE: u16 = 61_000;

#[derive(Clone)]
struct End(Arc<Mutex<Net>>, usize);

impl std::fmt::Debug for End {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("End") }
}

impl DatagramSocket for End {
    fn local_addr(&self) -> io::Result<SocketAddrV4> { Ok(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, PORTS[self.1])) }
    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
        if Frame::parse(bytes).is_none() { return Ok(()); }
        let mut net = self.0.lock().unwrap();
        let now = net.now;
        net.full[self.1].get_or_insert(now);
        net.send(self.1, PORTS[self.1], bytes, to, 64);
        Ok(())
    }
    fn send_short(&mut self, bytes: &[u8], to: SocketAddrV4, hops: u32) -> io::Result<()> {
        let mut net = self.0.lock().unwrap();
        let hops = if net.limit_ignored { 64 } else { hops };
        net.send(self.1, PORTS[self.1], bytes, to, hops);
        Ok(())
    }
    fn send_aside(&mut self, bytes: &[u8], to: SocketAddrV4, hops: Option<u32>) -> io::Result<()> {
        self.0.lock().unwrap().send(self.1, ASIDE, bytes, to, hops.unwrap_or(64));
        Ok(())
    }
    fn recv_aside(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        let mut net = self.0.lock().unwrap();
        if std::mem::take(&mut net.refused) { return Err(io::ErrorKind::ConnectionRefused.into()); }
        Ok(net.aside_inbox.pop_front().map(|(from, packet)| {
            bytes[..packet.len()].copy_from_slice(&packet);
            (from, packet.len())
        }))
    }
    fn recv_from(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        Ok(self.0.lock().unwrap().inbox[self.1].pop_front().map(|(from, packet)| {
            bytes[..packet.len()].copy_from_slice(&packet);
            (from, packet.len())
        }))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Order {
    /// The joiner speaks at once, as until 0.3.3 and wherever a socket takes no hop limit.
    Joiner,
    HostFirst(u32),
    /// The same where no report about an unreachable port gets back.
    NoReports,
    /// The same with the host's router so many routers away.
    Near(u32),
    /// The socket takes the limit and does not keep it.
    LimitIgnored,
}
const SHIPPED: Order = Order::HostFirst(2);

/// When a join of `layers` (host, joiner) is there. `sees`: when the host and the joiner find the other's record.
fn joined(layers: [&[Nat]; 2], sees: [u64; 2], order: Order) -> Option<u64> {
    let net = Arc::new(Mutex::new(Net::new(layers)));
    let mut entropy = entropy();
    let mut rooms = [Side::Host, Side::Guest].map(|side| {
        let seat = usize::from(matches!(side, Side::Guest));
        let mut clock = WorkerClock::new(0);
        clock.fixed = Some(0);
        let dht = Rendezvous::new(End(net.clone(), seat), &[]).unwrap();
        SecureRendezvous::new_timed(dht, side, RoomCode::parse([b'1'; 8]).unwrap(), None, UTC, clock, &mut entropy).unwrap()
    });
    rooms[0].dht.0.fixture_ack(rooms[0].routes.main.into(), rooms[0].generation);
    rooms[0].tick(UTC, 0, &mut entropy).unwrap();
    rooms[1].dht.0.fixture_ack(rooms[1].routes.main.into(), rooms[1].generation);
    // The nodes of the DHT: what each side's record says, and whether its router gives every node another port.
    let records = [0, 1].map(|seat| {
        let mut record = None;
        for issuer in 1..=3u8 {
            let node = SocketAddrV4::new(Ipv4Addr::new(51, 22, 1, issuer), 6_881);
            let seen = net.lock().unwrap().leave(seat, PORTS[seat], node, 64).expect("the DHT is reached");
            record = Some(seen);
            rooms[seat].observe(&RendezvousEvent { observed: Some(seen), address: Some(node), ..RendezvousEvent::default() }, 1).unwrap();
        }
        record.expect("three reports")
    });
    match order {
        Order::Joiner => {}
        Order::HostFirst(hops) => assert!(rooms[1].let_host_go_first(6_000, Some(hops))),
        Order::Near(routers) => {
            net.lock().unwrap().distance = routers;
            assert!(rooms[1].let_host_go_first(6_000, Some(2)));
        }
        Order::NoReports => {
            net.lock().unwrap().no_reports = true;
            assert!(rooms[1].let_host_go_first(6_000, Some(2)));
        }
        Order::LimitIgnored => {
            net.lock().unwrap().limit_ignored = true;
            assert!(rooms[1].let_host_go_first(6_000, Some(2)));
        }
    }
    let epoch = rooms[1].current.epoch();
    for now in (10..30_000).step_by(10) {
        if now >= rooms[1].join_deadline() { break; }
        net.lock().unwrap().now = now;
        for seat in [1, 0] {
            // Every second the DHT names the other side again.
            if now >= sees[seat] && (now - sees[seat]).is_multiple_of(1_000) { rooms[seat].offer(records[1 - seat], epoch, now); }
            rooms[seat].tick(UTC, now, &mut entropy).unwrap();
        }
        if rooms[1].progress().handoff_ready {
            assert!(now < rooms[1].join_deadline());
            return Some(now);
        }
    }
    // However long the host was given: ordinary punching had as long as it had before.
    let first = net.lock().unwrap().full[1].expect("ordinary punching starts by itself");
    assert!(rooms[1].join_deadline() - first >= JOIN_WINDOW_MS - sees[1] - 20, "{order:?} {layers:?}: first at {first}");
    None
}

const LOOKUPS: [[u64; 2]; 4] = [[500, 300], [2_000, 300], [4_000, 300], [1_500, 3_000]];

/// Every router keeps one port for everybody: direct, whatever they let in, also with a provider's router behind the
/// home's on both sides, near or too far for the short datagrams.
#[test]
fn routers_that_keep_one_port_are_joined_directly() {
    let sides = [FREE, ADDRESS, STRICT, NEAR_CARRIER, FAR_CARRIER, VERY_FAR_CARRIER];
    for host in sides {
        for guest in sides {
            for sees in if host.len() == guest.len() { &LOOKUPS[..] } else { &LOOKUPS[2..3] } {
                let at = joined([host, guest], *sees, SHIPPED);
                // With the host's first lookup, or when ordinary punching starts.
                assert!(at.is_some_and(|at| at <= sees.iter().max().unwrap() + 7_000), "{host:?} {guest:?} {sees:?}: {at:?}");
            }
        }
    }
}

/// One router gives every peer a port of its own and the other side lets in by address at the most: the address that
/// is heard counts, not the record's.
#[test]
fn a_router_with_a_port_for_each_peer_is_joined_where_the_other_side_filters_by_address() {
    for other in [FREE, ADDRESS] {
        for pair in [[other, MOVING], [MOVING, other]] {
            for sees in LOOKUPS {
                assert!(joined(pair, sees, SHIPPED).is_some(), "{pair:?} {sees:?}");
            }
        }
    }
    // No datagram of either side can name the port the other one sends from. This is the routers' doing.
    for order in [Order::Joiner, SHIPPED] {
        assert_eq!(joined([STRICT, MOVING], LOOKUPS[0], order), None);
        assert_eq!(joined([MOVING, STRICT], LOOKUPS[0], order), None);
    }
}

/// The reason for the order, with a host that finds the joiner late, as one did in the field after four seconds.
#[test]
fn a_host_whose_router_takes_unasked_packets_is_joined_when_it_finds_the_joiner_late() {
    for guest in [STRICT, NEAR_CARRIER] {
        for host_sees in [500, 2_000, 4_000, 5_500] {
            assert!(joined([OPEN, guest], [host_sees, 300], SHIPPED).is_some(), "{guest:?} {host_sees}");
            assert_eq!(joined([OPEN, guest], [host_sees, 300], Order::Joiner), None, "until 0.3.3");
        }
        // The joiner finds the host late: the time counts from then.
        assert!(joined([OPEN, guest], [7_000, 4_000], SHIPPED).is_some());
    }
}

/// A router that takes what nobody asked for says so when it is asked from another port: the joiner then goes on waiting
/// for a host that is very late. Where no such report gets back, it speaks after six seconds as before.
#[test]
fn a_host_behind_a_router_that_takes_unasked_packets_has_time_to_find_the_joiner() {
    for guest in [STRICT, NEAR_CARRIER] {
        for host_sees in [7_000, 10_000, 16_000] {
            let at = joined([OPEN, guest], [host_sees, 300], SHIPPED);
            assert!(at.is_some_and(|at| at <= host_sees + 700), "{guest:?} {host_sees}: {at:?}");
            let usual = joined([STRICT, guest], [host_sees, 300], SHIPPED);
            assert!(usual.is_some_and(|at| at <= host_sees + 700), "{guest:?} {host_sees}: {usual:?}");
        }
        assert!(joined([OPEN, guest], [4_000, 300], Order::NoReports).is_some());
        assert_eq!(joined([OPEN, guest], [10_000, 300], Order::NoReports), None);
    }
}

/// Such a router near the joiner: its report to a question that goes only as far as the openings keeps them short. The
/// joiner's own router gives it another port, as a provider's would, and that alone would send them far at once.
#[test]
fn a_near_host_behind_a_router_that_takes_unasked_packets_is_not_reached_by_an_opening() {
    for routers in [4, 8, 11] {
        for host_sees in [500, 2_000, 9_000] {
            let at = joined([OPEN, STRICT], [host_sees, 300], Order::Near(routers));
            assert!(at.is_some_and(|at| at <= host_sees + 1_300), "{routers} {host_sees}: {at:?}");
        }
    }
    // Behind a provider's NAT as well: the openings get past it and still not to the host's router.
    for (guest, routers) in [(NEAR_CARRIER, 7), (NEAR_CARRIER, 11), (FAR_CARRIER, 11), (FAR_CARRIER, 15), (VERY_FAR_CARRIER, 22)] {
        let at = joined([OPEN, guest], [2_500, 300], Order::Near(routers));
        assert!(at.is_some_and(|at| at <= 3_800), "{guest:?} {routers}: {at:?}");
    }
}

/// A router that lets strangers in answers the question from the other port: nobody waits for the host to speak.
#[test]
fn a_host_whose_router_lets_everybody_in_is_joined_at_once_however_late_it_finds_the_joiner() {
    for guest in [FREE, ADDRESS, STRICT, NEAR_CARRIER, FAR_CARRIER] {
        let at = joined([FREE, guest], [9_000, 300], SHIPPED);
        assert!(at.is_some_and(|at| at <= 600), "{guest:?}: {at:?}");
    }
}

/// The order never costs a join, whatever the socket makes of the limit and however far it reaches: too few routers for
/// the provider's, so many that the host's router is spoken to first, or a limit that is not kept.
#[test]
fn the_host_first_order_loses_no_join_that_speaking_at_once_makes() {
    let (host_late, usual) = ([9_000, 300], [500, 300]);
    for host in [ADDRESS, STRICT, OPEN, MOVING, VERY_FAR_CARRIER] {
        for guest in [STRICT, OPEN, OPEN_BOX, MOVING, VERY_FAR_CARRIER] {
            if joined([host, guest], usual, Order::Joiner).is_none() { continue; }
            for (sees, order) in [(usual, SHIPPED), (usual, Order::HostFirst(1)), (usual, Order::HostFirst(30)), (usual, Order::LimitIgnored), (usual, Order::NoReports), (host_late, SHIPPED)] {
                // One hop fewer than shipped leaves such a box closed, and the host's first packet does the harm.
                if order == Order::HostFirst(1) && matches!(guest, [_, second] if second.takes_unasked) { continue; }
                assert!(joined([host, guest], sees, order).is_some(), "{order:?} {host:?} {guest:?} {sees:?}");
            }
        }
    }
}
