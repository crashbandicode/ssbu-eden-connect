use super::*;
use crate::{DatagramSocket, secure::RoutingStart};
use mainline::Id;
use std::{
    collections::{BTreeMap, BTreeSet},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const UTC: u64 = 37_800;
const JOIN: u64 = 200;
const STEP: u64 = 5;
const MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
const DIRECTED: Ipv4Addr = Ipv4Addr::new(192, 168, 12, 255);
const GUEST_OTHER: Ipv4Addr = Ipv4Addr::new(192, 168, 12, 70);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Shape {
    SameNetwork,
    WanLanOff,
    WanLanOn,
    TwoRooms,
    TwoAddressGuest,
}

impl Shape {
    fn wan(self) -> bool {
        matches!(self, Self::WanLanOff | Self::WanLanOn)
    }

    fn lan(self, seat: usize) -> Option<LanConfig> {
        (self != Self::WanLanOff || seat != 1)
            .then(|| LanConfig::new(*private(seat).ip(), MASK))
            .flatten()
    }
}

fn private(seat: usize) -> SocketAddrV4 {
    SocketAddrV4::new(
        Ipv4Addr::new(192, 168, 12, 10 + seat as u8),
        if seat == 1 {
            GUEST_LAN_PORT
        } else {
            HOST_LAN_PORT
        },
    )
}

fn egress(shape: Shape, seat: usize) -> SocketAddrV4 {
    SocketAddrV4::new(
        Ipv4Addr::new(41, 23, 21, 19 + if shape.wan() { seat as u8 } else { 0 }),
        7_000 + seat as u16,
    )
}

fn compact(addr: SocketAddrV4) -> [u8; 6] {
    let [a, b, c, d] = addr.ip().octets();
    let [high, low] = addr.port().to_be_bytes();
    [a, b, c, d, high, low]
}

struct Query {
    seat: usize,
    issuer: SocketAddrV4,
    due: u64,
    target: Option<[u8; 20]>,
    announce: bool,
    transaction: [u8; 4],
}

type Datagram = (u64, SocketAddrV4, Vec<u8>);

struct Network {
    shape: Shape,
    egress_override: [Option<SocketAddrV4>; 3],
    now: u64,
    shared: [u8; 20],
    issuers: BTreeMap<SocketAddrV4, Id>,
    pending: Vec<Query>,
    silent: [BTreeSet<SocketAddrV4>; 3],
    silent_sends: [usize; 3],
    silent_seed_sends: [usize; 3],
    cache_members: [BTreeSet<SocketAddrV4>; 3],
    first_live_cache_send: [Option<u64>; 3],
    cache_replies: [usize; 3],
    issued: BTreeSet<(SocketAddrV4, usize, [u8; 20])>,
    published: BTreeMap<(SocketAddrV4, [u8; 20]), Vec<Replica>>,
    replica_ttl: Option<u64>,
    announces: [u32; 3],
    suppress_values_until: [u64; 3],
    inbox: [VecDeque<Datagram>; 3],
    open: [bool; 3],
    reached: [[bool; 3]; 3],
    sent: [[u32; 2]; 3],
    filtered: u32,
    crossed: u32,
    foreign_challenges: u32,
    foreign_ready: u32,
    foreign_solicits: u32,
    first_member_hello: Option<(usize, SocketAddrV4)>,
}

struct Replica {
    endpoint: SocketAddrV4,
    written: u64,
}

impl Network {
    fn public_endpoint(&self, seat: usize) -> SocketAddrV4 {
        self.egress_override[seat].unwrap_or_else(|| egress(self.shape, seat))
    }

    fn advance(&mut self, now: u64) {
        self.now = now;
        if let Some(ttl) = self.replica_ttl {
            for values in self.published.values_mut() {
                values.retain(|value| now - value.written < ttl);
            }
        }
        let mut waiting = Vec::new();
        for query in std::mem::take(&mut self.pending) {
            if query.due > now {
                waiting.push(query);
                continue;
            }
            let mut reply = b"d2:ip6:".to_vec();
            let observed = self.public_endpoint(query.seat);
            reply.extend(compact(observed));
            reply.extend(b"1:rd2:id20:");
            reply.extend(self.issuers[&query.issuer].as_bytes());
            if let Some(target) = query.target {
                let values = self.published.entry((query.issuer, target)).or_default();
                if query.announce {
                    if let Some(value) = values.iter_mut().find(|value| value.endpoint == observed) {
                        value.written = now;
                    } else {
                        values.push(Replica { endpoint: observed, written: now });
                    }
                } else {
                    self.issued.insert((query.issuer, query.seat, target));
                    let return_values = !values.is_empty() && now >= self.suppress_values_until[query.seat];
                    if !return_values {
                        if target == self.shared && query.issuer.ip().octets()[3] <= 3 {
                            reply.extend(b"5:nodes78:");
                            for (address, id) in self.issuers.iter().skip(3).take(3) {
                                reply.extend(id.as_bytes());
                                reply.extend(compact(*address));
                            }
                        } else {
                            reply.extend(b"5:nodes0:");
                        }
                    }
                    reply.extend(b"5:token3:");
                    reply.extend(token(query.issuer, query.seat, target));
                    if return_values {
                        reply.extend(b"6:valuesl");
                        for value in values {
                            reply.extend(b"6:");
                            reply.extend(compact(value.endpoint));
                        }
                        reply.push(b'e');
                    }
                }
            }
            reply.extend(b"e1:t4:");
            reply.extend(query.transaction);
            reply.extend(b"1:y1:re");
            if self.cache_members[query.seat].contains(&query.issuer) {
                self.cache_replies[query.seat] += 1;
            }
            self.inbox[query.seat].push_back((now, query.issuer, reply));
        }
        self.pending = waiting;
    }

    fn krpc(&mut self, seat: usize, issuer: SocketAddrV4, bytes: &[u8]) {
        if issuer == self.public_endpoint(seat) {
            assert!(bytes.windows(9).any(|part| part == b"1:q4:ping"));
            return; // A NAT that does not loop its own address probe back.
        }
        assert!(
            self.issuers.contains_key(&issuer),
            "unexpected DHT destination in fixture"
        );
        if self.silent[seat].contains(&issuer) {
            self.silent_sends[seat] += 1;
            if self.issuers.keys().take(3).any(|seed| *seed == issuer) {
                self.silent_seed_sends[seat] += 1;
            }
            return; // Socket accepted the packet; this configured participant never replies.
        }
        if self.cache_members[seat].contains(&issuer) {
            self.first_live_cache_send[seat].get_or_insert(self.now);
        }
        let transaction = field(bytes, b"1:t4:").unwrap();
        let target = field(bytes, b"9:info_hash20:");
        let announce = bytes.windows(13).any(|part| part == b"announce_peer");
        if announce {
            self.announces[seat] += 1;
            assert!(
                bytes.windows(16).any(|part| part == b"12:implied_porti"),
                "fixture expects implied-port placement"
            );
            let target = target.unwrap();
            assert!(self.issued.contains(&(issuer, seat, target)));
            assert_eq!(
                field(bytes, b"5:token3:"),
                Some(token(issuer, seat, target))
            );
        }
        let due = self.now + 20;
        self.pending.push(Query {
            seat,
            issuer,
            due,
            target,
            announce,
            transaction,
        });
    }

    fn private(&mut self, seat: usize, to: SocketAddrV4, bytes: &[u8], kind: Message) {
        let broadcast = to.ip().is_broadcast() || *to.ip() == DIRECTED;
        if self.shape.wan() && broadcast {
            return;
        }
        if self.shape == Shape::TwoAddressGuest && kind == Message::Ready {
            return;
        }
        for destination in 0..3 {
            if !self.open[destination] || seat == destination {
                continue;
            }
            let alias = SocketAddrV4::new(GUEST_OTHER, private(1).port());
            let address = if self.shape.wan() {
                self.public_endpoint(destination)
            } else {
                private(destination)
            };
            let matches = if broadcast {
                address.port() == to.port()
            } else {
                address == to || (destination == 1 && to == alias)
            };
            if !matches {
                continue;
            }
            if self.shape.wan() {
                self.reached[seat][destination] = true;
                if !self.reached[destination][seat] {
                    self.filtered += 1;
                    continue;
                }
            }
            let source = if self.shape.wan() {
                self.public_endpoint(seat)
            } else if self.shape == Shape::TwoAddressGuest && seat == 1 && broadcast {
                self.crossed += 1;
                alias
            } else {
                private(seat)
            };
            if seat == 2 && kind == Message::Ready && destination == 1 {
                self.foreign_ready += 1;
            }
            if seat == 2 && kind == Message::Challenge {
                self.foreign_challenges += 1;
            }
            if destination == 2 && broadcast && kind == Message::Hello {
                self.foreign_solicits += 1;
            }
            self.inbox[destination].push_back((self.now + STEP, source, bytes.to_vec()));
        }
    }
}

fn field<const N: usize>(bytes: &[u8], prefix: &[u8]) -> Option<[u8; N]> {
    let from = bytes
        .windows(prefix.len())
        .position(|sequence| sequence == prefix)?
        + prefix.len();
    bytes.get(from..from + N)?.try_into().ok()
}

fn token(issuer: SocketAddrV4, seat: usize, target: [u8; 20]) -> [u8; 3] {
    [issuer.ip().octets()[3], seat as u8, target[0]]
}

struct Socket(Arc<Mutex<Network>>, usize);

impl std::fmt::Debug for Socket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("ColdGateSocket").field(&self.1).finish()
    }
}

impl DatagramSocket for Socket {
    fn local_addr(&self) -> io::Result<SocketAddrV4> {
        Ok(SocketAddrV4::new(
            Ipv4Addr::UNSPECIFIED,
            private(self.1).port(),
        ))
    }

    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
        let mut wire = self.0.lock().unwrap();
        if let Some(frame) = Frame::parse(bytes) {
            wire.sent[self.1][1] += 1;
            wire.private(self.1, to, bytes, frame.kind);
        } else if let Some(frame) = super::super::admission_wire::Datagram::decode(bytes) {
            assert_eq!(frame.header.kind, super::super::admission_wire::Kind::Hello);
            wire.first_member_hello.get_or_insert((self.1, to));
        } else if bytes.starts_with(b"EDMC") {
            assert_eq!(bytes.len(), super::super::GRANT_BYTES);
            wire.sent[self.1][1] += 1;
            wire.private(self.1, to, bytes, Message::HostConfirm);
        } else {
            wire.sent[self.1][0] += 1;
            wire.krpc(self.1, to, bytes);
        }
        Ok(())
    }

    fn recv_from(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        let mut wire = self.0.lock().unwrap();
        let now = wire.now;
        let Some(index) = wire.inbox[self.1].iter().position(|(due, ..)| *due <= now) else {
            return Ok(None);
        };
        let (_, from, packet) = wire.inbox[self.1].remove(index).unwrap();
        bytes[..packet.len()].copy_from_slice(&packet);
        Ok(Some((from, packet.len())))
    }
}

#[derive(Debug)]
struct Sample {
    confirmed_ms: u32,
    sent: [[u32; 2]; 3],
}

impl Sample {
    fn fields(&self) -> [u32; 7] {
        let [
            [host_dht, host_raw],
            [guest_dht, guest_raw],
            [other_dht, other_raw],
        ] = self.sent;
        [
            self.confirmed_ms,
            host_dht,
            host_raw,
            guest_dht,
            guest_raw,
            other_dht,
            other_raw,
        ]
    }
}

struct RestoreClock;

impl Drop for RestoreClock {
    fn drop(&mut self) {
        mainline::eden_set_test_time(None);
    }
}

fn network(shape: Shape, issuer_count: u8) -> (Arc<Mutex<Network>>, Vec<SocketAddrV4>) {
    let issuers: BTreeMap<_, _> = (1..=issuer_count)
        .map(|index| {
            let ip = Ipv4Addr::new(23, 18, 61, index);
            (
                SocketAddrV4::new(ip, 4_100),
                Id::eden_fixture_ipv4(ip, index),
            )
        })
        .collect();
    let seeds: Vec<_> = issuers.keys().copied().take(3).collect();
    let wire = Arc::new(Mutex::new(Network {
        shape,
        egress_override: [None; 3],
        now: 0,
        shared: [0; 20],
        issuers,
        pending: Vec::new(),
        silent: Default::default(),
        silent_sends: [0; 3],
        silent_seed_sends: [0; 3],
        cache_members: Default::default(),
        first_live_cache_send: [None; 3],
        cache_replies: [0; 3],
        issued: BTreeSet::new(),
        published: BTreeMap::new(),
        replica_ttl: None,
        announces: [0; 3],
        suppress_values_until: [0; 3],
        inbox: Default::default(),
        open: [true, false, false],
        reached: [[false; 3]; 3],
        sent: [[0; 2]; 3],
        filtered: 0,
        crossed: 0,
        foreign_challenges: 0,
        foreign_ready: 0,
        foreign_solicits: 0,
        first_member_hello: None,
    }));
    (wire, seeds)
}

#[test]
fn cold_guest_looks_up_current_member_nomination_when_enabled() {
    for enable in [true, false] {
        let began = Instant::now();
        mainline::eden_set_test_time(Some(began));
        let _restore = RestoreClock;
        let (wire, seeds) = network(Shape::WanLanOff, 6);
        let mut entropy = |out: &mut [u8]| {
            out.fill(17);
            Ok(())
        };
        let mut clock = WorkerClock::new(0);
        clock.fixed = Some(0);
        let dht = Rendezvous::with_lan(Socket(wire.clone(), 1), &seeds).unwrap();
        let mut guest = SecureRendezvous::open(
            dht, (Side::Guest, None), Some(RoomCode::parse([b'1'; 8]).unwrap()),
            None, UTC, clock, &mut entropy,
        ).unwrap();
        guest.routing_start(RoutingStart::Cold, &[], UTC).unwrap();
        assert!(guest.enable_member_admission(true));
        if !enable {
            assert!(guest.enable_member_admission(false));
        }

        let target = guest.current.member_admission_id();
        let member = {
            let mut wire = wire.lock().unwrap();
            let member = wire.public_endpoint(2);
            for seed in seeds {
                wire.published.insert((seed, target), vec![Replica { endpoint: member, written: 0 }]);
            }
            member
        };
        for now in (0..JOIN_WINDOW_MS).step_by(STEP as usize) {
            mainline::eden_set_test_time(Some(began + Duration::from_millis(now)));
            wire.lock().unwrap().advance(now);
            guest.clock.fixed = Some(now);
            guest.tick(UTC + now / 1_000, now, &mut entropy).unwrap();
            if wire.lock().unwrap().first_member_hello.is_some() {
                break;
            }
        }
        let wire = wire.lock().unwrap();
        assert_eq!(
            wire.first_member_hello,
            enable.then_some((1, member)),
            "a cold current-epoch DHT value must lead to the member Hello only when enabled",
        );
        assert_eq!(wire.issued.iter().any(|(_, seat, key)| *seat == 1 && *key == target), enable);
    }
}
fn row(shape: Shape, persistent: bool) -> Sample {
    row_with(shape, persistent, None)
}

/// `volunteers`: the guest's member and volunteer admission is on, and this many volunteers are listed.
fn row_with(shape: Shape, persistent: bool, volunteers: Option<u8>) -> Sample {
    let began = Instant::now();
    mainline::eden_set_test_time(Some(began));
    let _clock = RestoreClock;
    let (wire, seeds) = network(shape, 6);
    let mut next = 1u8;
    let mut entropy = |out: &mut [u8]| {
        out.fill(next);
        next = next.wrapping_add(1);
        Ok(())
    };
    let mut start = |seat, time| {
        // Construct this seat's DHT and driver at the same virtual instant.
        // The first tick resets the shared thread clock to host time zero.
        mainline::eden_set_test_time(Some(began + Duration::from_millis(time)));
        let socket = Socket(wire.clone(), seat);
        let (dht, ingress) = if persistent && seat == 0 {
            let (dht, ingress) = Rendezvous::with_ingress(socket, &seeds, true).unwrap();
            (dht, Some(ingress))
        } else {
            (Rendezvous::with_lan(socket, &seeds).unwrap(), None)
        };
        let side = if seat == 1 { Side::Guest } else { Side::Host };
        let code = RoomCode::parse([if seat == 2 { b'2' } else { b'1' }; 8]).unwrap();
        let mut clock = WorkerClock::new(time);
        clock.fixed = Some(time);
        let capacity = ingress.is_some().then_some(4);
        let mut driver = SecureRendezvous::open(
            dht, (side, capacity), Some(code), shape.lan(seat), UTC, clock, &mut entropy,
        ).unwrap();
        driver.routing_start(RoutingStart::Cold, &[], UTC).unwrap();
        (driver, ingress)
    };
    let (mut host, inbound) = start(0, 0);
    let mut host_reader = Socket(wire.clone(), 0);
    wire.lock().unwrap().shared = host.routes.peer;
    let (mut guest, _) = start(1, JOIN);
    if persistent {
        guest.require_grant();
    }
    if let Some(count) = volunteers {
        assert!(guest.enable_member_admission(true) && guest.enable_volunteer_admission(true));
        let mut wire = wire.lock().unwrap();
        for seed in &seeds {
            for ordinal in 0..CANDIDATES as u8 {
                let values = (0..count)
                    .map(|i| Replica { endpoint: SocketAddrV4::new(Ipv4Addr::new(45, 9, 8, i + 1), 4200), written: 0 })
                    .collect::<Vec<_>>();
                if !values.is_empty() {
                    wire.published.insert((*seed, volunteer_discovery::directory(ordinal)), values);
                }
            }
        }
    }
    let mut foreign = (shape == Shape::TwoRooms).then(|| start(2, JOIN).0);
    let mut confirmed = None;
    for now in (0..JOIN + 2_000).step_by(STEP as usize) {
        mainline::eden_set_test_time(Some(began + Duration::from_millis(now)));
        {
            let mut wire = wire.lock().unwrap();
            wire.advance(now);
            if now == JOIN {
                assert!(
                    host.progress().first_close_ack_ms.is_some(),
                    "{shape:?}: host launch missing close ACK; first ACK {:?}; wire counts {:?}, resident copies {}, outstanding {}",
                    host.progress().first_ack_ms,
                    wire.sent[0],
                    wire.published.values().map(Vec::len).sum::<usize>(),
                    wire.pending.len()
                );
                wire.sent = [[0; 2]; 3];
                wire.open = [true, true, foreign.is_some()];
            }
        }
        let utc = UTC + now / 1_000;
        if let Some(inbound) = &inbound {
            // The simulated game transport owns the sole socket reader.
            let mut packet = [0; 2048];
            for _ in 0..32 {
                let Some((source, size)) = host_reader.recv_from(&mut packet).unwrap() else { break; };
                assert_eq!(inbound.ingest(source, &packet[..size]), crate::Ingress::Queued);
            }
        }
        host.tick(utc, now, &mut entropy).unwrap();
        if now >= JOIN {
            if let Some(driver) = &mut foreign {
                driver.tick(utc, now, &mut entropy).unwrap();
            }
            guest.tick(utc, now, &mut entropy).unwrap();
            for entry in std::iter::from_fn(|| guest.next_mark()) {
                assert_ne!(entry.step, mark::OVERFLOW);
                if entry.step == mark::CONFIRMED {
                    confirmed = Some(entry.elapsed_ms);
                }
            }
            if guest.progress().handoff_ready {
                break;
            }
        }
    }
    let confirmed_ms = confirmed.unwrap_or_else(|| panic!("{shape:?}: no confirmed route"));
    let remote = if shape.wan() {
        egress(shape, 1)
    } else {
        private(1)
    };
    let guest = guest.take_handoff().unwrap().authenticated;
    if persistent {
        assert!(host.take_handoff().is_none());
        let attach = host.next_attachment().unwrap();
        assert_eq!(attach.peer, remote);
        assert!(host.next_attachment().is_none());
        assert_eq!(guest.grant().unwrap().capacity, 4);
        let challenge = [1; 16];
        let join = [0, 0, 0, 1, b'A', 0, 0, 0, 0, 0, 0, 0, 4];
        let proof = guest.attach_proof(&challenge, &join).unwrap();
        let now = JOIN + u64::from(confirmed_ms);
        assert!(host.verify_attach(attach.seat, attach.peer, now, &challenge, &join, &proof));
        assert!(host.attached(attach.seat, now));
        assert!(!host.verify_attach(attach.seat, attach.peer, now, &challenge, &join, &proof));
        assert_eq!(host.occupancy(now).unwrap().members, 2);
        assert_eq!(host.availability(now), crate::secure::Availability::Open);
        if shape == Shape::SameNetwork {
            let other_code = RoomCode::parse([b'4'; 8]).unwrap();
            assert!(host.host_keys(other_code, host.current.epoch()).unwrap().is_none());
            let in_flight = host.take_host_derivation().unwrap();
            let paused = host.pause_admission(now).unwrap();
            inbound.as_ref().unwrap().clear();
            assert!(host.workspace.is_none());
            assert_eq!(host.availability(now), crate::secure::Availability::Paused);
            assert!(matches!(host.code_display(), CodeDisplay::Inactive));
            assert!(host.seat_live(attach.seat, now));
            assert!(!host.complete_host_derivation(in_flight.run()).unwrap());
            // Waiting briefly returned and launched a resume, but the
            // scene left again before the workspace was handed back.
            let late = Workspace::allocate().unwrap();
            let second_exit = host.pause_admission(now).unwrap();
            assert!(!host.resume_admission(paused, late, now));
            assert_eq!(host.availability(now), crate::secure::Availability::Paused);
            assert!(host.seat_live(attach.seat, now));
            assert!(host.resume_admission(second_exit, Workspace::allocate().unwrap(), now));

            let later = now + 600_000;
            assert_eq!(host.availability(later), crate::secure::Availability::Expired);
            assert!(host.seat_live(attach.seat, later));
            let later_utc = UTC + later / 1_000;
            // Simulate a previously staged (then cancelled) adjacent target.
            let high = host.generation + 3;
            host.rotation.as_mut().unwrap().generation = high;
            let reopen = host.begin_reopen(later_utc, later, &mut entropy).unwrap().unwrap();
            let superseded = host.pause_admission(later).unwrap();
            assert_ne!(paused, superseded);
            assert!(!host.finish_reopen(reopen.run(), later_utc, later, &mut entropy).unwrap());
            let reopen = host.begin_reopen(later_utc, later, &mut entropy).unwrap().unwrap();
            assert!(host.finish_reopen(reopen.run(), later_utc, later, &mut entropy).unwrap());
            assert!(host.generation > high);
            assert_eq!(host.rotation.as_ref().unwrap().generation, host.generation);
            assert_eq!(host.occupancy(later).unwrap().members, 2);
            assert!(host.release(attach.seat));
            assert_eq!(host.occupancy(later).unwrap().members, 1);
            // Even the creator alone has a live transport to service.
            let preview = RoomCode::parse([b'4'; 8]).unwrap();
            assert!(host.host_keys(preview, host.current.epoch()).unwrap().is_none());
            let task = host.take_host_derivation().unwrap();
            assert!(host.complete_host_derivation(task.run()).unwrap());
        }
    } else {
        let once = host.take_handoff().unwrap().authenticated;
        assert_eq!(once.peer, remote);
        assert!(once.session_key() == guest.session_key());
    }
    let network = wire.lock().unwrap();
    assert_eq!(network.foreign_challenges, 0);
    if shape == Shape::TwoRooms {
        assert!(
            network.foreign_ready > 0 && network.foreign_solicits > 0,
            "fixture did not deliver both kinds of foreign room control"
        );
    }
    if shape.wan() {
        assert!(
            network.filtered > 0,
            "fixture never crossed the ingress filter"
        );
    }
    if shape == Shape::TwoAddressGuest {
        assert!(
            network.crossed > 0,
            "fixture never used the second source address"
        );
    }
    Sample {
        confirmed_ms,
        sent: network.sent,
    }
}

#[test]
fn cold_join_time_and_traffic_stay_within_the_recorded_ceilings() {
    let rows = [
        (Shape::SameNetwork, "same-network"),
        (Shape::WanLanOff, "wan-lan-off"),
        (Shape::WanLanOn, "wan-lan-on"),
        (Shape::TwoRooms, "two-rooms"),
        (Shape::TwoAddressGuest, "two-address-guest"),
    ];
    let mut baseline = include_str!("cold-gate-baseline.tsv")
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty());
    for (shape, label) in rows {
        let mut columns = baseline.next().unwrap().split_whitespace();
        assert_eq!(columns.next(), Some(label));
        let expected: Vec<u32> = columns.map(|number| number.parse().unwrap()).collect();
        let actual = row(shape, false).fields();
        eprintln!("{label} {actual:?}");
        assert_eq!(expected.len(), actual.len());
        assert!(
            actual
                .iter()
                .zip(&expected)
                .all(|(value, max)| value <= max),
            "{label}: [confirmed ms, host DHT/private, guest DHT/private, other DHT/private] {actual:?} exceeds {expected:?}"
        );
    }
    assert!(baseline.next().is_none());
}

/// Ruling 1409: a player in the creator's own network joins exactly as fast with twenty volunteers listed as with none.
#[test]
fn a_same_network_join_takes_the_same_time_with_a_full_volunteer_directory() {
    for shape in [Shape::SameNetwork, Shape::TwoAddressGuest, Shape::WanLanOn] {
        let took = [0, 20].map(|count| row_with(shape, true, Some(count)).confirmed_ms);
        eprintln!("{shape:?}: {took:?} ms without and with a full directory");
        assert_eq!(took[0], took[1], "{shape:?}");
    }
}

#[test]
fn persistent_shared_socket_confirms_and_attaches_in_cold_lan_and_wan_shapes() {
    for (shape, limit_ms) in [(Shape::SameNetwork, 500), (Shape::WanLanOff, 2000),
        (Shape::WanLanOn, 2000), (Shape::TwoAddressGuest, 500)] {
        let old = row(shape, false);
        let multi = row(shape, true);
        eprintln!("{shape:?}: prior {:?}; persistent {:?}", old.fields(), multi.fields());
        assert!(multi.confirmed_ms <= limit_ms);
        assert!(multi.confirmed_ms <= old.confirmed_ms + 2 * STEP as u32);
    }
}

#[path = "cold_gate/degraded_cache.rs"]
mod degraded_cache;
#[path = "cold_gate/rotation_grace.rs"]
mod rotation_grace;
