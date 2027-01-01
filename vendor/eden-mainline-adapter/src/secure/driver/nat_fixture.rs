use super::*;
use crate::DatagramSocket;
use std::sync::{Arc, Mutex};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Filter {
    Public,
    FullCone,
    AddressRestricted,
    PortRestricted,
    Symmetric,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Ingress {
    Admitted,
    NoMapping,
    Address,
    Port,
    Destination,
}

struct Gateway {
    filter: Filter,
    inside: SocketAddrV4,
    address: Ipv4Addr,
    mappings: Vec<(Option<SocketAddrV4>, SocketAddrV4)>,
    outbound: Vec<SocketAddrV4>,
    inbox: VecDeque<(SocketAddrV4, Vec<u8>)>,
}

impl Gateway {
    fn new(filter: Filter, seat: u8) -> Self {
        Self {
            filter,
            inside: SocketAddrV4::new(Ipv4Addr::new(127, 1, 0, seat), 4_000),
            address: Ipv4Addr::new(127, 2, 0, seat),
            mappings: Vec::new(),
            outbound: Vec::new(),
            inbox: VecDeque::new(),
        }
    }

    fn egress(&mut self, to: SocketAddrV4) -> SocketAddrV4 {
        if self.filter == Filter::Public {
            return self.inside;
        }
        if !self.outbound.contains(&to) {
            self.outbound.push(to);
        }
        let key = (self.filter == Filter::Symmetric).then_some(to);
        if let Some((_, endpoint)) = self.mappings.iter().find(|(remote, _)| *remote == key) {
            return *endpoint;
        }
        let endpoint = SocketAddrV4::new(self.address, 5_000 + self.mappings.len() as u16);
        self.mappings.push((key, endpoint));
        endpoint
    }

    fn ingress(&self, to: SocketAddrV4, from: SocketAddrV4) -> Ingress {
        if self.filter == Filter::Public {
            return if to == self.inside { Ingress::Admitted } else { Ingress::NoMapping };
        }
        let Some((remote, _)) = self.mappings.iter().find(|(_, endpoint)| *endpoint == to) else {
            return Ingress::NoMapping;
        };
        match self.filter {
            Filter::Public | Filter::FullCone => Ingress::Admitted,
            Filter::AddressRestricted if !self.outbound.iter().any(|to| to.ip() == from.ip()) => {
                Ingress::Address
            }
            Filter::PortRestricted if !self.outbound.contains(&from) => Ingress::Port,
            Filter::Symmetric if *remote != Some(from) => Ingress::Destination,
            _ => Ingress::Admitted,
        }
    }
}

#[derive(Debug)]
struct Counts {
    sent: [usize; 2],
    admitted: usize,
    address_drops: usize,
    port_drops: usize,
    destination_drops: usize,
    no_mapping_drops: usize,
}

struct Network {
    seats: [Gateway; 2],
    counts: Counts,
}

struct Socket {
    network: Arc<Mutex<Network>>,
    seat: usize,
}

impl std::fmt::Debug for Socket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SyntheticNatSocket").field("seat", &self.seat).finish()
    }
}

impl DatagramSocket for Socket {
    fn local_addr(&self) -> io::Result<SocketAddrV4> {
        Ok(self.network.lock().unwrap().seats[self.seat].inside)
    }

    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
        let mut network = self.network.lock().unwrap();
        let from = network.seats[self.seat].egress(to);
        let other = 1 - self.seat;
        network.counts.sent[self.seat] += 1;
        match network.seats[other].ingress(to, from) {
            Ingress::Admitted => {
                network.counts.admitted += 1;
                network.seats[other].inbox.push_back((from, bytes.to_vec()));
            }
            Ingress::Address => network.counts.address_drops += 1,
            Ingress::Port => network.counts.port_drops += 1,
            Ingress::Destination => network.counts.destination_drops += 1,
            Ingress::NoMapping => network.counts.no_mapping_drops += 1,
        }
        Ok(())
    }

    fn recv_from(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        let mut network = self.network.lock().unwrap();
        let Some((from, packet)) = network.seats[self.seat].inbox.pop_front() else {
            return Ok(None);
        };
        bytes[..packet.len()].copy_from_slice(&packet);
        Ok(Some((from, packet.len())))
    }
}

fn external(number: u8, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(127, 3, 0, number), port)
}

fn assert_gateway(filter: Filter) {
    let mut gateway = Gateway::new(filter, 0);
    let first = external(1, 9_000);
    let second = external(2, 9_000);
    let changed_port = external(1, 9_001);
    // The public seat has no translator or outbound prerequisite.
    let before = gateway.ingress(gateway.inside, second);
    assert_eq!(before == Ingress::Admitted, filter == Filter::Public);
    let endpoint = gateway.egress(first);
    assert_eq!(endpoint == gateway.inside, filter == Filter::Public);
    assert!(gateway.egress(first) == endpoint);
    assert_eq!(gateway.ingress(endpoint, first), Ingress::Admitted);
    assert_eq!(gateway.ingress(endpoint, second), match filter {
        Filter::Public | Filter::FullCone => Ingress::Admitted,
        Filter::AddressRestricted => Ingress::Address,
        Filter::PortRestricted => Ingress::Port,
        Filter::Symmetric => Ingress::Destination,
    });
    assert_eq!(gateway.ingress(endpoint, changed_port), match filter {
        Filter::Public | Filter::FullCone | Filter::AddressRestricted => Ingress::Admitted,
        Filter::PortRestricted => Ingress::Port,
        Filter::Symmetric => Ingress::Destination,
    });
    let second_mapping = gateway.egress(second);
    assert_eq!(gateway.ingress(second_mapping, second), Ingress::Admitted);
    assert_eq!(second_mapping == endpoint, filter != Filter::Symmetric);
    let third_mapping = gateway.egress(changed_port);
    assert_eq!(gateway.ingress(third_mapping, changed_port), Ingress::Admitted);
    assert_eq!(third_mapping == endpoint, filter != Filter::Symmetric);
}

fn matrix_row(filters: [Filter; 2], order: [u8; 2]) {
    let utc = 37_800;
    let expected = !filters.contains(&Filter::PortRestricted)
        && filters != [Filter::Symmetric; 2];
    let mut seats = [Gateway::new(filters[0], order[0]), Gateway::new(filters[1], order[1])];
    let observed = seats.each_mut().map(|seat| seat.egress(external(1, 9_000)));
    let second = seats.each_mut().map(|seat| seat.egress(external(2, 9_000)));
    let third = seats.each_mut().map(|seat| seat.egress(external(3, 9_000)));
    let network = Arc::new(Mutex::new(Network {
        seats,
        counts: Counts {
            sent: [0; 2], admitted: 0, address_drops: 0, port_drops: 0,
            destination_drops: 0, no_mapping_drops: 0,
        },
    }));
    let mut next = 1u8;
    let mut entropy = |bytes: &mut [u8]| {
        bytes.fill(next);
        next = next.wrapping_add(1);
        Ok(())
    };
    let mut rooms = [Side::Host, Side::Guest].map(|side| {
        let seat = usize::from(matches!(side, Side::Guest));
        let socket = Socket { network: network.clone(), seat };
        let dht = Rendezvous::new(socket, &[]).unwrap();
        let code = RoomCode::parse([b'1'; 8]).unwrap();
        let mut clock = WorkerClock::new(0);
        clock.fixed = Some(0);
        SecureRendezvous::new_timed(dht, side, code, None, utc, clock, &mut entropy).unwrap()
    });
    // Inject observations and values at the matched-reply boundary. Let
    // the real driver choose its publication namespace on both seats.
    for (i, room) in rooms.iter_mut().enumerate() {
        for (issuer, value) in [(1, observed[i]), (2, second[i]), (3, third[i])] {
            room.observe(&RendezvousEvent {
                address: Some(external(issuer, 9_000)), observed: Some(value),
                ..RendezvousEvent::default()
            }, 0).unwrap();
        }
        assert_eq!(room.symmetric, filters[i] == Filter::Symmetric);
    }
    let advertised = rooms.each_ref().map(|room| room.routes.main);
    {
        let host = &mut rooms[0];
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(utc, 0, &mut entropy).unwrap();
    }
    for (seat, room) in rooms.iter_mut().enumerate() {
        let peer = 1 - seat;
        let target = advertised[peer];
        assert!(target == if filters[peer] == Filter::Symmetric { room.routes.peer_symmetric } else { room.routes.peer });
        room.offer_values(RendezvousEvent {
            target: Some(target.into()),
            generation: room.generation,
            values: vec![observed[peer]],
            ..RendezvousEvent::default()
        }, 1);
    }

    let mut handoff = None;
    for now in (1..12_000).step_by(10) {
        for room in &mut rooms {
            room.tick(utc, now, &mut entropy).unwrap();
        }
        if rooms.iter().all(|room| room.progress().handoff_ready) {
            handoff = Some(now);
            break;
        }
    }
    let network = network.lock().unwrap();
    assert!(network.counts.sent.iter().all(|count| *count > 0), "{filters:?}");
    assert_eq!(handoff.is_some(), expected, "{filters:?}: {:?}", network.counts);
    assert_eq!(network.counts.no_mapping_drops, 0);
    if handoff.is_some() {
        let [host, guest] = rooms.each_mut().map(|room| room.take_handoff().unwrap());
        assert!(host.authenticated.session_key() == guest.authenticated.session_key());
        for (index, handoff) in [host, guest].iter().enumerate() {
            assert_eq!(handoff.authenticated.peer == observed[1 - index], filters[1 - index] != Filter::Symmetric);
        }
    } else {
        assert_eq!(network.counts.admitted, 0);
        assert!(network.counts.destination_drops > 0);
        if filters.contains(&Filter::PortRestricted) {
            assert!(network.counts.port_drops > 0);
        }
    }
    eprintln!("{filters:?} handoff_ms={handoff:?} wire={:?}", network.counts);
}

#[test]
fn symmetric_mapping_and_filtering_in_both_hosting_directions() {
    for other in [
        Filter::Public, Filter::FullCone, Filter::AddressRestricted, Filter::PortRestricted, Filter::Symmetric,
    ] {
        assert_gateway(other);
        matrix_row([Filter::Symmetric, other], [1, 2]);
        matrix_row([other, Filter::Symmetric], [2, 1]);
    }
}
