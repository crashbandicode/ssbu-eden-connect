//! Closed loopback with three real workers. The fabric scripts only
//! reachability and ordinary BEP 5 replies; no wire leaves the process.

use super::*;
use crate::{
    secure::{
        admission_endpoint::{ADMISSION_DATAGRAM_MAX, ADMISSION_WIRE_MAX},
        admission_tunnel::INNER_MAX,
        admission_wire::{Datagram, Kind},
        member_control::Roster,
        relay::RelayForwarder,
        roster_limits::MAX_ROOM_MEMBERS,
        volunteer_ticket::readiness_id,
        wire::join_group,
    },
    DatagramSocket,
};
use mainline::Id;
use std::{
    collections::{BTreeMap, BTreeSet},
    net::SocketAddrV4,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const UTC: u64 = 37_800;
const STEP: u64 = 10;
const HOST: usize = 0;
const GUEST: usize = 1;
const VOLUNTEER: usize = 2;
/// R1366 row 6: a second newcomer and a second volunteer (after the seated member, actor 3).
const GUEST2: usize = 4;
const VOLUNTEER2: usize = 5;


/// Actors that may run a worker; endpoints after them have none behind them:
/// further creator routes, then nominated members.
const SEATED_ACTORS: usize = 6;
const SILENT_ROUTES: usize = 3;
const SILENT_MEMBERS: usize = 6;
const ACTORS: usize = SEATED_ACTORS + SILENT_ROUTES + SILENT_MEMBERS;
const ATTACH_CHALLENGE: [u8; 16] = [7; 16];
const ATTACH_FIELDS: &[u8] = b"volunteer admission fixture";

fn actor(index: usize) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(127, 1, 0, (index + 1) as u8), 4200)
}

fn field<const N: usize>(bytes: &[u8], prefix: &[u8]) -> Option<[u8; N]> {
    let start = bytes
        .windows(prefix.len())
        .position(|value| value == prefix)?
        + prefix.len();
    bytes.get(start..start + N)?.try_into().ok()
}

fn token(seat: usize, target: [u8; 20]) -> [u8; 3] {
    [seat as u8, target[0], target[19]]
}

type Packet = (u64, SocketAddrV4, Vec<u8>);
type Bucket = (SocketAddrV4, [u8; 20]);

#[derive(Default)]
struct Fabric {
    now: u64,
    direct: bool,
    seeds: BTreeMap<SocketAddrV4, Id>,
    queue: [VecDeque<Packet>; ACTORS],
    values: BTreeMap<Bucket, BTreeSet<SocketAddrV4>>,
    tokens: BTreeSet<(Bucket, usize)>,
    readiness: Option<[u8; 20]>,
    readiness_queries: usize,
    first_readiness_query: Option<u64>,
    volunteer_join_packets: usize,
    direct_drops: usize,
    silent_member: Option<usize>,
    member_drops: usize,
    silent: BTreeSet<usize>,
    first_volunteer_hello: Option<u64>,
    /// The creator's seats; 0 means the default of four.
    room_capacity: u8,
    /// Actors the guest cannot reach (they reach everyone else).
    guest_blocked: BTreeSet<usize>,
    /// Pairs of actors that cannot reach each other (either direction), e.g. one newcomer and one volunteer.
    pair_blocked: BTreeSet<(usize, usize)>,
    /// A readiness announcement becomes visible to lookups this long after it was written (a real DHT's
    /// propagation); 0 = at once.
    readiness_delay: u64,
    deferred: Vec<(u64, Bucket, SocketAddrV4)>,
    last_direct_hello: Option<Vec<u8>>,
    hold_outside_confirm: bool,
    outside_confirm: Option<Vec<u8>>,
    last_ticket_to_volunteer: Option<Vec<u8>>,
    /// R1366 row 7: when the guest first sent a direct Hello to each actor (a creator route).
    first_hello_to: BTreeMap<usize, u64>,
    /// ... and its first member-visit Hello (EDRA) to each actor (a nominated member).
    first_visit_hello_to: BTreeMap<usize, u64>,
    /// Extra delay of an actor's Cookie to the guest (a distant member's answer to the Hello).
    answer_delay: BTreeMap<usize, u64>,
    /// When each actor's first Cookie to the guest is due there.
    first_cookie_due: BTreeMap<usize, u64>,
    /// R1366 row 6: actors GUEST2 and VOLUNTEER2 are a second newcomer and volunteer (else ordinary actors).
    second_pair: bool,
    /// Ruling 1385: actor SEATED_MEMBER is a third volunteer, one the creator may not pick.
    third_volunteer: bool,
    /// Datagrams delivered between two actors (after every block), for diagnostics.
    delivered: BTreeMap<(usize, usize), usize>,
    /// When the first datagram between two actors was delivered.
    first_at: BTreeMap<(usize, usize), u64>,
    /// Extra delay of every DHT reply (rig co14n: a real DHT's round trip).
    dht_delay: u64,
}

impl Fabric {
    fn is_guest(&self, seat: usize) -> bool {
        seat == GUEST || self.second_pair && seat == GUEST2
    }

    fn is_volunteer(&self, seat: usize) -> bool {
        seat == VOLUNTEER || self.second_pair && seat == VOLUNTEER2 || self.third_volunteer && seat == SEATED_MEMBER
    }

    fn record_exists(&self, target: [u8; 20], seat: usize) -> bool {
        self.values
            .iter()
            .any(|((_, id), values)| *id == target && values.contains(&actor(seat)))
    }

    fn restore_direct(&mut self) {
        self.direct = true;
        let hello = self
            .last_direct_hello
            .take()
            .expect("a real direct Hello was held");
        self.queue[HOST].push_back((self.now + STEP, actor(GUEST), hello));
    }

    fn send(&mut self, seat: usize, to: SocketAddrV4, bytes: &[u8]) {
        if let Some((destination, _)) = (0..ACTORS)
            .map(|i| (i, actor(i)))
            .find(|(_, endpoint)| *endpoint == to)
        {
            if seat == destination {
                return; // No local mapping-probe hairpin.
            }
            if seat == GUEST && Frame::parse(bytes).is_some_and(|frame| frame.kind == Message::Hello) {
                self.first_hello_to.entry(destination).or_insert(self.now);
            }
            if seat == GUEST && Datagram::decode(bytes).is_some_and(|frame| frame.header.kind == Kind::Hello) {
                self.first_visit_hello_to.entry(destination).or_insert(self.now);
            }
            let seats = (seat.min(destination), seat.max(destination));
            if self.silent.contains(&destination)
                || (self.is_guest(seat) && self.guest_blocked.contains(&destination))
                || self.pair_blocked.contains(&(seat, destination))
                || self.pair_blocked.contains(&(destination, seat))
            {
                return;
            }
            if self.is_guest(seat) && self.is_volunteer(destination) {
                self.first_volunteer_hello.get_or_insert(self.now);
            }
            if self.silent_member == Some(destination) {
                if self.is_guest(seat)
                    && Datagram::decode(bytes).is_some_and(|frame| frame.header.kind == Kind::Hello)
                {
                    self.member_drops += 1;
                }
                return;
            }
            if seats.0 == HOST && self.is_guest(seats.1) && !self.direct {
                self.direct_drops += 1;
                if self.is_guest(seat)
                    && Frame::parse(bytes).is_some_and(|frame| frame.kind == Message::Hello)
                {
                    self.last_direct_hello = Some(bytes.to_vec());
                }
                return;
            }
            if (self.is_guest(seat) && self.is_volunteer(destination)) || (self.is_volunteer(seat) && self.is_guest(destination)) {
                self.volunteer_join_packets += 1;
                if self.is_guest(seat)
                    && self.hold_outside_confirm
                    && Datagram::decode_volunteer(bytes).is_some_and(|datagram| {
                        datagram.header.kind == Kind::Flight
                            && Frame::parse(datagram.body)
                                .is_some_and(|frame| frame.kind == Message::GuestConfirm)
                    })
                {
                    self.outside_confirm.get_or_insert_with(|| bytes.to_vec());
                    return;
                }
            }
            if seat == HOST && self.is_volunteer(destination) && bytes.starts_with(b"EDVT") {
                self.last_ticket_to_volunteer = Some(bytes.to_vec());
            }
            // A distant member: its answer to the newcomer's Hello (the Cookie) comes late; the rest of the
            // handshake runs at the ordinary pace.
            let cookie = destination == GUEST
                && Datagram::decode(bytes).is_some_and(|frame| frame.header.kind == Kind::Cookie);
            let extra = if cookie {
                self.answer_delay.get(&seat).copied().unwrap_or(0)
            } else {
                0
            };
            *self.delivered.entry((seat, destination)).or_insert(0) += 1;
            self.first_at.entry((seat, destination)).or_insert(self.now);
            let due = self.now + STEP + extra;
            if cookie {
                self.first_cookie_due.entry(seat).or_insert(due);
            }
            // In due order, so a delayed actor holds back nothing else.
            let queue = &mut self.queue[destination];
            let at = queue.iter().position(|(other, ..)| *other > due).unwrap_or(queue.len());
            queue.insert(at, (due, actor(seat), bytes.to_vec()));
            return;
        }

        let id = self
            .seeds
            .get(&to)
            .expect("all sends stay in the closed fixture");
        let mut reply = b"d1:rd2:id20:".to_vec();
        reply.extend(id.as_bytes());
        if let Some(target) = field::<20>(bytes, b"9:info_hash20:") {
            let bucket = (to, target);
            let write = bytes.windows(13).any(|window| window == b"announce_peer");
            let values = self.values.entry(bucket).or_default();
            if write {
                assert!(self.tokens.contains(&(bucket, seat)));
                assert_eq!(field::<3>(bytes, b"5:token3:"), Some(token(seat, target)));
                if self.readiness_delay != 0 && self.readiness == Some(target) && !values.contains(&actor(seat)) {
                    self.deferred.push((self.now + self.readiness_delay, bucket, actor(seat)));
                } else {
                    values.insert(actor(seat));
                }
            } else {
                self.tokens.insert((bucket, seat));
                if seat == GUEST && self.readiness == Some(target) {
                    self.readiness_queries += 1;
                    self.first_readiness_query.get_or_insert(self.now);
                }
                if values.is_empty() {
                    reply.extend(b"5:nodes0:");
                }
                reply.extend(b"5:token3:");
                reply.extend(token(seat, target));
                if !values.is_empty() {
                    reply.extend(b"6:valuesl");
                    for value in values.iter() {
                        reply.extend(b"6:");
                        reply.extend(value.ip().octets());
                        reply.extend(value.port().to_be_bytes());
                    }
                    reply.push(b'e');
                }
            }
        }
        reply.extend(b"e1:t4:");
        reply.extend(field::<4>(bytes, b"1:t4:").expect("native transaction"));
        reply.extend(b"1:y1:re");
        // A real DHT answers late (rig co14n); in due order, so it holds back nothing else.
        let due = self.now + STEP + self.dht_delay;
        let queue = &mut self.queue[seat];
        let at = queue.iter().position(|(other, ..)| *other > due).unwrap_or(queue.len());
        queue.insert(at, (due, to, reply));
    }
}

#[derive(Clone)]
struct Socket(Arc<Mutex<Fabric>>, usize);

impl std::fmt::Debug for Socket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("VolunteerLoopbackSocket")
            .field(&self.1)
            .finish()
    }
}

impl DatagramSocket for Socket {
    fn local_addr(&self) -> io::Result<SocketAddrV4> {
        Ok(actor(self.1))
    }

    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
        self.0.lock().unwrap().send(self.1, to, bytes);
        Ok(())
    }

    fn recv_from(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        let mut fabric = self.0.lock().unwrap();
        let now = fabric.now;
        let queue = &mut fabric.queue[self.1];
        if queue.front().is_none_or(|(due, ..)| *due > now) {
            return Ok(None);
        }
        let (_, source, packet) = queue.pop_front().unwrap();
        bytes[..packet.len()].copy_from_slice(&packet);
        Ok(Some((source, packet.len())))
    }
}

struct RestoreClock;

impl Drop for RestoreClock {
    fn drop(&mut self) {
        mainline::eden_set_test_time(None);
    }
}

fn advance(fabric: &Arc<Mutex<Fabric>>, began: Instant, now: u64) {
    mainline::eden_set_test_time(Some(began + Duration::from_millis(now)));
    let mut wire = fabric.lock().unwrap();
    wire.now = now;
    let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut wire.deferred).into_iter().partition(|(at, ..)| *at <= now);
    wire.deferred = later;
    for (_, bucket, value) in due {
        wire.values.entry(bucket).or_default().insert(value);
    }
}

fn entropy(seed: u8) -> impl Entropy {
    let mut next = seed;
    move |out: &mut [u8]| {
        out.fill(next);
        next = next % 251 + 1;
        Ok(())
    }
}

fn worker(
    fabric: &Arc<Mutex<Fabric>>,
    seat: usize,
    now: u64,
    random: &mut impl Entropy,
) -> Box<SecureRendezvous> {
    worker_with_code(fabric, seat, now, RoomCode::parse([b'1'; 8]).unwrap(), random)
}

fn worker_with_code(
    fabric: &Arc<Mutex<Fabric>>,
    seat: usize,
    now: u64,
    code: RoomCode,
    random: &mut impl Entropy,
) -> Box<SecureRendezvous> {
    let seeds = fabric
        .lock()
        .unwrap()
        .seeds
        .keys()
        .copied()
        .collect::<Vec<_>>();
    let dht = Rendezvous::with_lan(Socket(fabric.clone(), seat), &seeds).unwrap();
    let side = if seat == HOST {
        Side::Host
    } else {
        Side::Guest
    };
    let seats = fabric.lock().unwrap().room_capacity;
    let capacity = (seat == HOST).then_some(if seats == 0 { 4 } else { seats });
    let mut clock = WorkerClock::new(now);
    clock.fixed = Some(now);
    if fabric.lock().unwrap().is_volunteer(seat) {
        let mut worker = SecureRendezvous::new_volunteer(dht, UTC, now, random).unwrap();
        worker.clock = clock;
        return worker;
    }
    let mut room =
        SecureRendezvous::open(dht, (side, capacity), Some(code), None, UTC, clock, random)
            .unwrap();
    assert!(room.enable_member_admission(true));
    assert!(room.enable_volunteer_admission(true));
    if seat != HOST {
        room.require_grant();
    }
    room
}

fn turn(room: &mut SecureRendezvous, now: u64, random: &mut impl Entropy) {
    room.clock.fixed = Some(now);
    room.tick(UTC + now / 1_000, now, random).unwrap();
}

#[test]
fn ready_volunteer_sees_no_join_traffic_when_direct_admits() {
    join_with_ready_volunteer(RouteOrder::Direct);
}

#[test]
fn silent_paths_admit_once_through_an_existing_volunteer_ticket() {
    join_with_ready_volunteer(RouteOrder::Outside);
}

#[test]
fn stale_caller_sample_after_a_ticket_tick_keeps_the_volunteer_route() {
    join_with_ready_volunteer(RouteOrder::OutsideWithStaleCaller);
}

#[test]
fn direct_confirmation_wins_after_the_outside_confirm_was_sent() {
    join_with_ready_volunteer(RouteOrder::DirectAfterOutside);
}

#[test]
fn outside_confirmation_wins_against_a_delayed_direct_hello() {
    join_with_ready_volunteer(RouteOrder::OutsideBeforeDirect);
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum RouteOrder {
    Direct,
    Outside,
    OutsideWithStaleCaller,
    DirectAfterOutside,
    OutsideBeforeDirect,
}

fn new_fabric(direct: bool, hold_outside_confirm: bool) -> Arc<Mutex<Fabric>> {
    Arc::new(Mutex::new(Fabric {
        direct,
        hold_outside_confirm,
        seeds: (1..=8)
            .map(|n| {
                let ip = Ipv4Addr::new(127, 2, 0, n);
                (SocketAddrV4::new(ip, 4300), Id::eden_fixture_ipv4(ip, n))
            })
            .collect(),
        ..Fabric::default()
    }))
}

fn ready_room(
    fabric: &Arc<Mutex<Fabric>>,
    began: Instant,
    host_rng: &mut impl Entropy,
    volunteer_rng: &mut impl Entropy,
) -> (Box<SecureRendezvous>, Box<SecureRendezvous>, u64) {
    advance(fabric, began, 0);
    let mut volunteer = worker(fabric, VOLUNTEER, 0, volunteer_rng);
    volunteer
        .volunteer_service(
            0,
            VolunteerActivity {
                opted_in: true,
                allow_new: true,
                ..VolunteerActivity::default()
            },
            volunteer_rng,
        )
        .unwrap();

    let host_start = (0..3_000)
        .step_by(STEP as usize)
        .find(|&now| {
            advance(fabric, began, now);
            turn(&mut volunteer, now, volunteer_rng);
            let wire = fabric.lock().unwrap();
            (0..CANDIDATES as u8).any(|ordinal| {
                wire.record_exists(super::volunteer_discovery::directory(ordinal), VOLUNTEER)
            })
        })
        .expect("the volunteer publishes one directory entry using a real DHT write");
    let mut host = worker(fabric, HOST, host_start, host_rng);
    let readiness = readiness_id(host.current.volunteer_readiness_seed());
    fabric.lock().unwrap().readiness = Some(readiness);
    let join_start = (host_start..host_start + 5_000)
        .step_by(STEP as usize)
        .find_map(|now| {
            advance(fabric, began, now);
            turn(&mut host, now, host_rng);
            turn(&mut volunteer, now, volunteer_rng);
            let wire = fabric.lock().unwrap();
            wire.record_exists(readiness, VOLUNTEER)
                .then_some(now + STEP)
        })
        .expect("the creator registers and the volunteer publishes the ready ticket before Join");
    (host, volunteer, join_start)
}

fn join_with_ready_volunteer(order: RouteOrder) {
    let began = Instant::now();
    let _restore = RestoreClock;
    let fabric = new_fabric(
        order == RouteOrder::Direct,
        order == RouteOrder::DirectAfterOutside,
    );
    let (mut host_rng, mut guest_rng, mut volunteer_rng) = (entropy(11), entropy(81), entropy(151));
    let (mut host, mut volunteer, join_start) =
        ready_room(&fabric, began, &mut host_rng, &mut volunteer_rng);
    let silent_member = (order == RouteOrder::Outside).then_some(3);
    fabric.lock().unwrap().silent_member = silent_member;

    advance(&fabric, began, join_start);
    let mut guest = worker(&fabric, GUEST, join_start, &mut guest_rng);
    if let Some(member) = silent_member {
        // The closed DHT holds a nomination for the silent member. The guest
        // must find it itself and actually send the scheduled Hello.
        let mut wire = fabric.lock().unwrap();
        let target = guest.current.member_admission_id();
        let issuers: Vec<_> = wire.seeds.keys().copied().collect();
        for issuer in issuers {
            wire.values.entry((issuer, target)).or_default().insert(actor(member));
        }
    }
    let (now, mut admitted) = (join_start..join_start + JOIN_WINDOW_MS)
        .step_by(STEP as usize)
        .find_map(|now| {
            advance(&fabric, began, now);
            turn(&mut host, now, &mut host_rng);
            turn(&mut guest, now, &mut guest_rng);
            turn(&mut volunteer, now, &mut volunteer_rng);
            if order == RouteOrder::DirectAfterOutside {
                let mut wire = fabric.lock().unwrap();
                if !wire.direct && wire.outside_confirm.is_some() {
                    wire.restore_direct();
                }
            }
            guest
                .take_handoff()
                .map(|handoff| (now, handoff.authenticated))
        })
        .expect("the original Join window includes a confirmed admission");

    let proof = admitted
        .attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS)
        .unwrap();
    if matches!(order, RouteOrder::Direct | RouteOrder::DirectAfterOutside) {
        assert!(!admitted.admission_tunneled());
        assert!(host.next_outside_attachment(now).is_none());
        let attach = host.next_attachment().expect("ordinary direct admission");
        assert!(host.verify_attach(
            attach.seat,
            attach.peer,
            now,
            &ATTACH_CHALLENGE,
            ATTACH_FIELDS,
            &proof,
        ));
        assert!(host.attached(attach.seat, now));
        let mut wire = fabric.lock().unwrap();
        if order == RouteOrder::Direct {
            assert_eq!(wire.readiness_queries, 0);
            assert_eq!(wire.volunteer_join_packets, 0);
        } else {
            assert!(wire.readiness_queries > 0 && wire.volunteer_join_packets > 0);
            let confirm = wire
                .outside_confirm
                .take()
                .expect("outside reached its confirmation");
            wire.hold_outside_confirm = false;
            wire.queue[VOLUNTEER].push_back((now + STEP, actor(GUEST), confirm));
        }
    } else {
        assert!(admitted.admission_tunneled());
        assert!(host.next_attachment().is_none());
        let attach = host
            .next_outside_attachment(now)
            .expect("typed volunteer attachment");
        assert_eq!(join_group(attach.visit.route), guest.join_group);
        assert_eq!(attach.observed, Some(actor(GUEST)));
        assert!(host.verify_outside_attach(
            attach.seat,
            now,
            (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof),
        ));
        assert!(host.commit_outside(attach.seat, now));
        let mut endpoint = admitted.take_admission_endpoint().unwrap();
        assert!(endpoint.attached(now));

        if order == RouteOrder::OutsideWithStaleCaller {
            // The room loop took its time before ticking the admission worker.
            // A delayed ticket flight reaches the carrier at the newer sample.
            let next = now + 1;
            {
                let mut fabric = fabric.lock().unwrap();
                let ticket = fabric.last_ticket_to_volunteer.take().unwrap();
                fabric.queue[VOLUNTEER].push_front((next, actor(HOST), ticket));
            }
            advance(&fabric, began, next);
            turn(&mut volunteer, next, &mut volunteer_rng);
            assert_eq!(volunteer.monotonic, next);
        }

        let mut relay = RelayForwarder::new([3; 16]);
        let mut wire = [0; ADMISSION_WIRE_MAX];
        let mut egress = [0; ADMISSION_WIRE_MAX];
        let mut scratch = [0; INNER_MAX];
        let payload = [0xA5; ADMISSION_DATAGRAM_MAX];
        let mut plain = [0; ADMISSION_DATAGRAM_MAX];
        let (to, len) = endpoint.seal(now, &payload, &mut wire).unwrap();
        assert!(to == actor(VOLUNTEER));
        let mut delivery = None;
        assert!(volunteer
            .volunteer_forward(
                &mut relay,
                now,
                (actor(GUEST), &wire[..len]),
                &mut egress,
                |to, packet| {
                    assert!(to == actor(HOST) && delivery.is_none());
                    delivery = Some(packet.to_vec());
                    true
                },
            )
            .is_some());
        assert_eq!(
            host.open_outside(
                actor(VOLUNTEER),
                now,
                &delivery.unwrap(),
                &mut scratch,
                &mut plain
            ),
            Some((attach.seat, payload.len())),
        );
        assert_eq!(plain, payload);
        assert_eq!(
            volunteer.volunteer_forward(
                &mut relay,
                now,
                (actor(GUEST), &wire[..len]),
                &mut egress,
                |_, _| panic!("replayed datagram reached an egress"),
            ),
            None
        );

        let (to, len) = host
            .seal_outside(attach.seat, now, &payload, &mut wire)
            .unwrap();
        assert!(to == actor(VOLUNTEER));
        let mut delivery = None;
        assert!(volunteer
            .volunteer_forward(
                &mut relay,
                now,
                (actor(HOST), &wire[..len]),
                &mut egress,
                |to, packet| {
                    assert!(to == actor(GUEST) && delivery.is_none());
                    delivery = Some(packet.to_vec());
                    true
                },
            )
            .is_some());
        assert_eq!(
            endpoint.open(now, actor(VOLUNTEER), &delivery.unwrap(), &mut plain),
            Some(payload.len()),
        );
        assert_eq!(plain, payload);
        let wire = fabric.lock().unwrap();
        assert!(wire.direct_drops != 0);
        if order == RouteOrder::Outside {
            assert!(wire.member_drops != 0);
        }
        assert!(wire.volunteer_join_packets != 0);
        assert!(wire
            .first_readiness_query
            .is_some_and(|at| at <= join_start + 6_000 + STEP));
    }
    if order == RouteOrder::OutsideBeforeDirect {
        fabric.lock().unwrap().restore_direct();
    }
    // Give the delayed leg time to reach the creator, and then let the
    // original Join window expire. A retired guest cannot attach again.
    let closed_at = if matches!(
        order,
        RouteOrder::DirectAfterOutside | RouteOrder::OutsideBeforeDirect
    ) {
        let deadline = join_start + JOIN_WINDOW_MS + STEP;
        for after in (now + STEP..=deadline).step_by(STEP as usize) {
            advance(&fabric, began, after);
            turn(&mut host, after, &mut host_rng);
            turn(&mut guest, after, &mut guest_rng);
            turn(&mut volunteer, after, &mut volunteer_rng);
            assert!(guest.take_handoff().is_none());
            assert!(
                host.next_attachment().is_none() && host.next_outside_attachment(after).is_none()
            );
        }
        deadline
    } else {
        now
    };
    let occupancy = host.occupancy(closed_at).unwrap();
    assert_eq!(
        (occupancy.members, occupancy.attaching, occupancy.reserved),
        (2, 0, 0)
    );
    assert_eq!(guest.outside_slot(), 0);
}

#[test]
fn three_silent_routes_and_six_silent_members_still_reach_the_volunteer() {
    join_past_silent_routes_and_members(3);
}

#[test]
fn one_silent_route_and_six_silent_members_reach_the_volunteer() {
    join_past_silent_routes_and_members(1);
}

/// The shape of the eight-seat volunteer row: the late guest's lookups name
/// four creator endpoints (two on the main record) and six members, none of
/// which it can reach; only the ready volunteer can.
#[test]
fn four_silent_routes_and_six_silent_members_reach_the_volunteer() {
    join_past_silent_routes_and_members(4);
}

/// `routes` creator endpoints, the first the creator's own, and every
/// nominated member stay silent for the whole Join window.
fn join_past_silent_routes_and_members(routes: usize) {
    let began = Instant::now();
    let _restore = RestoreClock;
    let fabric = new_fabric(false, false);
    let (mut host_rng, mut guest_rng, mut volunteer_rng) = (entropy(11), entropy(81), entropy(151));
    let (mut host, mut volunteer, join_start) =
        ready_room(&fabric, began, &mut host_rng, &mut volunteer_rng);
    let extra = (SEATED_ACTORS..SEATED_ACTORS + routes - 1).collect::<Vec<_>>();
    let members =
        (SEATED_ACTORS + SILENT_ROUTES..SEATED_ACTORS + SILENT_ROUTES + SILENT_MEMBERS)
            .collect::<Vec<_>>();
    fabric.lock().unwrap().silent = extra.iter().chain(&members).copied().collect();

    advance(&fabric, began, join_start);
    let mut guest = worker(&fabric, GUEST, join_start, &mut guest_rng);
    {
        let mut wire = fabric.lock().unwrap();
        let route = guest.current.main_id(Side::Host);
        let nomination = guest.current.member_admission_id();
        let issuers: Vec<_> = wire.seeds.keys().copied().collect();
        for issuer in issuers {
            for &seat in &extra {
                wire.values.entry((issuer, route)).or_default().insert(actor(seat));
            }
            for &seat in &members {
                wire.values.entry((issuer, nomination)).or_default().insert(actor(seat));
            }
        }
    }
    let mut most_candidates = 0;
    let mut visit_seen = false;
    let mut held_at_fallback = None;
    let mut hint_held = 0;
    let admitted = (join_start..join_start + JOIN_WINDOW_MS)
        .step_by(STEP as usize)
        .find_map(|now| {
            advance(&fabric, began, now);
            turn(&mut host, now, &mut host_rng);
            turn(&mut guest, now, &mut guest_rng);
            turn(&mut volunteer, now, &mut volunteer_rng);
            most_candidates = most_candidates.max(guest.candidates.len());
            visit_seen |= guest.admission_visit.is_some();
            if now == join_start + 6_000 {
                held_at_fallback = Some((
                    guest.candidates.len(),
                    guest.admission_visit.is_some(),
                ));
            }
            // The volunteer's hint, once found, is visited at the next turn at the latest:
            // attempts that have gone silent hold no place against it.
            if guest.outside_guest.as_ref().is_some_and(|outside| outside.hint_waiting()) {
                hint_held += 1;
            }
            guest.take_handoff().map(|handoff| (now, handoff.authenticated))
        });
    let (first_hello, readiness) = {
        let wire = fabric.lock().unwrap();
        (
            wire.first_volunteer_hello.map(|at| at - join_start),
            wire.first_readiness_query.map(|at| at - join_start),
        )
    };
    let Some((now, mut admitted)) = admitted else {
        panic!(
            "{routes} silent routes: no admission in the Join window; most candidates \
             {most_candidates}, visit {visit_seen}, held at 6 s {held_at_fallback:?}, \
             readiness query at {readiness:?} ms, first Hello to the volunteer at \
             {first_hello:?} ms, hint held {hint_held} turns"
        );
    };
    assert!(admitted.admission_tunneled(), "{routes} silent routes: not through the volunteer");
    assert!(
        hint_held <= 1,
        "{routes} silent routes: the volunteer's hint waited {hint_held} turns for a place; most \
         candidates {most_candidates}, visit {visit_seen}, held at 6 s {held_at_fallback:?}, \
         first Hello to the volunteer at {first_hello:?} ms"
    );
    let attach = host
        .next_outside_attachment(now)
        .expect("typed volunteer attachment");
    let proof = admitted
        .attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS)
        .unwrap();
    assert!(host.verify_outside_attach(
        attach.seat,
        now,
        (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof),
    ));
    assert!(host.commit_outside(attach.seat, now));

    // The volunteer forwards the newcomer's data to the creator and back.
    let mut endpoint = admitted.take_admission_endpoint().unwrap();
    assert!(endpoint.attached(now));
    let mut relay = RelayForwarder::new([3; 16]);
    let (mut sealed, mut egress) = ([0; ADMISSION_WIRE_MAX], [0; ADMISSION_WIRE_MAX]);
    let mut scratch = [0; INNER_MAX];
    let payload = [0x5A; ADMISSION_DATAGRAM_MAX];
    let mut plain = [0; ADMISSION_DATAGRAM_MAX];
    let (to, len) = endpoint.seal(now, &payload, &mut sealed).unwrap();
    assert!(to == actor(VOLUNTEER));
    let mut delivery = None;
    assert!(volunteer
        .volunteer_forward(&mut relay, now, (actor(GUEST), &sealed[..len]), &mut egress, |to, packet| {
            assert!(to == actor(HOST));
            delivery = Some(packet.to_vec());
            true
        })
        .is_some());
    assert_eq!(
        host.open_outside(actor(VOLUNTEER), now, &delivery.unwrap(), &mut scratch, &mut plain),
        Some((attach.seat, payload.len())),
    );
    let (to, len) = host.seal_outside(attach.seat, now, &payload, &mut sealed).unwrap();
    assert!(to == actor(VOLUNTEER));
    let mut delivery = None;
    assert!(volunteer
        .volunteer_forward(&mut relay, now, (actor(HOST), &sealed[..len]), &mut egress, |to, packet| {
            assert!(to == actor(GUEST));
            delivery = Some(packet.to_vec());
            true
        })
        .is_some());
    assert_eq!(
        endpoint.open(now, actor(VOLUNTEER), &delivery.unwrap(), &mut plain),
        Some(payload.len()),
    );

    let wire = fabric.lock().unwrap();
    assert!(wire.direct_drops != 0);
    assert!(readiness.is_some_and(|at| at <= 6_000 + STEP));
}

/// R1366 row 7: the volunteer stage opens as soon as the creator and every nominated member left their first Hello
/// unanswered for the schedule's third step (450 ms), not at the 6 s fallback and not only at the end of the
/// members' Hello schedule. Two nominated members and the creator stay silent.
#[test]
fn the_volunteer_stage_opens_once_every_member_and_the_creator_left_a_hello_unanswered() {
    let began = Instant::now();
    let _restore = RestoreClock;
    let fabric = new_fabric(false, false);
    let (mut host_rng, mut guest_rng, mut volunteer_rng) = (entropy(11), entropy(81), entropy(151));
    let (mut host, mut volunteer, join_start) =
        ready_room(&fabric, began, &mut host_rng, &mut volunteer_rng);
    let members = [SEATED_ACTORS + SILENT_ROUTES, SEATED_ACTORS + SILENT_ROUTES + 1];
    fabric.lock().unwrap().silent = members.iter().copied().collect();

    advance(&fabric, began, join_start);
    let mut guest = worker(&fabric, GUEST, join_start, &mut guest_rng);
    {
        let mut wire = fabric.lock().unwrap();
        let nomination = guest.current.member_admission_id();
        let issuers: Vec<_> = wire.seeds.keys().copied().collect();
        for issuer in issuers {
            for &seat in &members {
                wire.values.entry((issuer, nomination)).or_default().insert(actor(seat));
            }
        }
    }
    let stage_at = (join_start..join_start + JOIN_WINDOW_MS)
        .step_by(STEP as usize)
        .find(|&now| {
            advance(&fabric, began, now);
            turn(&mut host, now, &mut host_rng);
            turn(&mut guest, now, &mut guest_rng);
            turn(&mut volunteer, now, &mut volunteer_rng);
            guest.outside_guest.as_ref().is_some_and(|outside| outside.stage_active())
        })
        .expect("the volunteer stage opens inside the Join window");
    let wire = fabric.lock().unwrap();
    let hellos = [
        wire.first_hello_to.get(&HOST).copied(),
        wire.first_visit_hello_to.get(&members[0]).copied(),
        wire.first_visit_hello_to.get(&members[1]).copied(),
    ];
    let [Some(creator), Some(first), Some(second)] = hellos else {
        panic!("each of the creator and both members had a Hello: {hellos:?}");
    };
    let last = creator.max(first).max(second);
    assert_eq!(
        stage_at - join_start,
        last + crate::secure::guest::UNANSWERED_AFTER_MS - join_start,
        "the stage opens when the last of these Hellos is {} ms old (Hellos at {:?} ms)",
        crate::secure::guest::UNANSWERED_AFTER_MS,
        hellos.map(|at| at.map(|at| at - join_start)),
    );
}

/// R1366 row 7: a member that answers 400 ms after its Hello keeps the join inside the room: no volunteer is asked.
#[test]
fn a_member_answering_at_four_hundred_ms_keeps_the_volunteer_out() {
    let (stage, through, asked_volunteer, timeline) = join_with_a_member_answering_after(400);
    assert_eq!(stage, None, "no volunteer stage while the member can still answer; {timeline}");
    assert!(!asked_volunteer, "no volunteer lookup or visit; {timeline}");
    assert_eq!(through, actor(SEATED_MEMBER), "{timeline}");
}

/// R1366 row 7: a member that answers 700 ms after its Hello, after the volunteer stage began, still wins while the
/// volunteer path is not confirmed (its confirmation is held).
#[test]
fn a_member_answering_at_seven_hundred_ms_still_wins_over_an_unconfirmed_volunteer() {
    let (stage, through, asked_volunteer, timeline) = join_with_a_member_answering_after(700);
    assert_eq!(stage, Some(crate::secure::guest::UNANSWERED_AFTER_MS), "the stage began 450 ms after the Hello; {timeline}");
    assert!(asked_volunteer, "the stage looked for the volunteer; {timeline}");
    assert_eq!(through, actor(SEATED_MEMBER), "{timeline}");
}

/// The seated member that carries in the answer cases.
const SEATED_MEMBER: usize = VOLUNTEER + 1;

/// The next raw datagram on a worker's socket (a carrier's input, as in admission_fixture.rs).
fn next_raw(worker: &mut SecureRendezvous) -> Option<(SocketAddrV4, Vec<u8>)> {
    worker.dht.tick();
    while let Some(event) = worker.dht.next_event() {
        if event.kind == crate::room::RAW {
            return Some((event.address.unwrap(), event.bytes));
        }
    }
    None
}

/// A room with one seated member the newcomer reaches; the creator stays out of reach and the member's answer to
/// the newcomer's Hello (its Cookie) arrives `answer_ms` after that Hello. The volunteer's
/// confirmation is held, so it cannot win. Returns when the volunteer stage began (ms after the member's Hello),
/// the carrier the newcomer joined through, whether the volunteer was looked up or visited, and the timeline.
fn join_with_a_member_answering_after(answer_ms: u64) -> (Option<u64>, SocketAddrV4, bool, String) {
    let began = Instant::now();
    let _restore = RestoreClock;
    let fabric = new_fabric(false, true);
    let (mut host_rng, mut guest_rng, mut volunteer_rng) = (entropy(11), entropy(81), entropy(151));
    let (mut host, mut volunteer, mut start) =
        ready_room(&fabric, began, &mut host_rng, &mut volunteer_rng);
    let mut member_rng = entropy(101);
    advance(&fabric, began, start);
    let mut member = worker(&fabric, SEATED_MEMBER, start, &mut member_rng);
    let (now, mut handoff) = (start..start + JOIN_WINDOW_MS)
        .step_by(STEP as usize)
        .find_map(|now| {
            advance(&fabric, began, now);
            turn(&mut host, now, &mut host_rng);
            turn(&mut volunteer, now, &mut volunteer_rng);
            turn(&mut member, now, &mut member_rng);
            member.take_handoff().map(|handoff| (now, handoff))
        })
        .expect("a real direct join seats the member");
    let proof = handoff.authenticated.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
    let attach = host.next_attachment().expect("authenticated member attachment");
    assert!(host.verify_attach(attach.seat, attach.peer, now, &ATTACH_CHALLENGE, ATTACH_FIELDS, &proof));
    assert!(host.attached(attach.seat, now));
    // The member becomes a carrier as in admission_fixture.rs: both controls, the roster, its forwarder's
    // admission_begin and the creator's nomination.
    let mut at_creator = host.take_seat_control(attach.seat, now).unwrap();
    let mut own = handoff.authenticated.take_member_control().unwrap();
    let creator_id = [1; 16];
    let mut ids = [[0; 16]; MAX_ROOM_MEMBERS];
    ids[0] = creator_id;
    ids[1] = at_creator.grant().member;
    ids[..2].sort_unstable();
    let roster = Roster::new(host.roster_generation().unwrap(), creator_id, ids).unwrap();
    let mut roster_wire = [0; 256];
    let len = at_creator.seal_roster(roster, &mut roster_wire).unwrap();
    assert_eq!(own.open_roster(&roster_wire[..len]), Some(roster));
    let mut carrier_rng = entropy(0x92);
    let mut forwarder = RelayForwarder::new(own.grant().member);
    start = now + STEP;
    assert!(forwarder.admission_begin(&mut own, start, &mut carrier_rng).unwrap());
    let mut nomination = [0; crate::secure::ADMISSION_CONTROL_MAX];
    let len = host
        .admission_nominate(attach.seat, &mut at_creator, (UTC + start / 1_000, start), &mut nomination)
        .unwrap();
    assert!(forwarder.admission_control(&mut own, start, &nomination[..len], |_, _| false));
    // One Hello and one answer: the fabric takes STEP each way.
    fabric
        .lock()
        .unwrap()
        .answer_delay
        .insert(SEATED_MEMBER, answer_ms - 2 * STEP);

    advance(&fabric, began, start);
    let mut guest = worker(&fabric, GUEST, start, &mut guest_rng);
    {
        // The newcomer finds the member by its ordinary nomination lookup.
        let mut wire = fabric.lock().unwrap();
        let nomination = guest.current.member_admission_id();
        let issuers: Vec<_> = wire.seeds.keys().copied().collect();
        for issuer in issuers {
            wire.values.entry((issuer, nomination)).or_default().insert(actor(SEATED_MEMBER));
        }
    }
    let mut stage_at = None;
    let admitted = (start..start + JOIN_WINDOW_MS)
        .step_by(STEP as usize)
        .find_map(|now| {
            advance(&fabric, began, now);
            turn(&mut host, now, &mut host_rng);
            // The carrier's datagrams go through its forwarder, as a product wires them.
            while let Some((source, udp)) = next_raw(&mut member) {
                let mut sealed = None;
                forwarder.admission_receive(
                    &mut own,
                    now,
                    (source, &udp),
                    |to, wire| to == actor(GUEST) && member.dht.send_raw(to, wire).is_ok(),
                    |wire| {
                        sealed = Some(wire.to_vec());
                        true
                    },
                );
                let Some(sealed) = sealed else { continue };
                let mut responses = Vec::new();
                host.admission_control(
                    (attach.seat, &mut at_creator),
                    &sealed,
                    (UTC + now / 1_000, now),
                    &mut carrier_rng,
                    |wire| {
                        responses.push(wire.to_vec());
                        true
                    },
                )
                .unwrap();
                for response in responses {
                    forwarder.admission_control(&mut own, now, &response, |to, wire| {
                        to == actor(GUEST) && member.dht.send_raw(to, wire).is_ok()
                    });
                }
            }
            turn(&mut guest, now, &mut guest_rng);
            turn(&mut volunteer, now, &mut volunteer_rng);
            if guest.outside_guest.as_ref().is_some_and(|outside| outside.stage_active()) {
                stage_at.get_or_insert(now);
            }
            guest.take_handoff().map(|handoff| (now, handoff.authenticated))
        });
    let (hello, cookie, packets) = {
        let wire = fabric.lock().unwrap();
        (
            wire.first_visit_hello_to.get(&SEATED_MEMBER).copied(),
            wire.first_cookie_due.get(&SEATED_MEMBER).copied(),
            wire.first_readiness_query.is_some() || wire.volunteer_join_packets != 0,
        )
    };
    let Some((now, mut admitted)) = admitted else {
        panic!("answer at {answer_ms} ms: no admission (member Hello at {hello:?}, stage at {stage_at:?})");
    };
    let hello = hello.expect("the newcomer sent the member a Hello");
    assert!(admitted.admission_tunneled(), "answer at {answer_ms} ms: not through a carrier");
    assert!(
        !guest.outside_guest.as_ref().is_some_and(|outside| outside.stage_active()),
        "answer at {answer_ms} ms: the member's join ends any volunteer stage"
    );
    let mut endpoint = admitted.take_admission_endpoint().unwrap();
    let (mut sealed, payload) = ([0; ADMISSION_WIRE_MAX], [0x11; 16]);
    let (through, _) = endpoint.seal(now, &payload, &mut sealed).unwrap();
    let after = |at: u64| at.saturating_sub(hello);
    let timeline = format!(
        "after the member's Hello: its Cookie due at {:?} ms, stage at {:?} ms, admitted at {} ms",
        cookie.map(after),
        stage_at.map(after),
        after(now)
    );
    assert_eq!(cookie.map(after), Some(answer_ms), "the member answered its Hello this late; {timeline}");
    (stage_at.map(after), through, packets, timeline)
}

/// R1366 row 6: one outside visit per newcomer, not per room. While one volunteer carries the first newcomer, the
/// creator registers with a second volunteer, and a second newcomer comes in through it. Each volunteer carries one
/// route (row 9); the first route keeps carrying.
#[test]
fn two_newcomers_come_in_through_two_volunteers() {
    let began = Instant::now();
    let _restore = RestoreClock;
    let fabric = new_fabric(false, false);
    fabric.lock().unwrap().second_pair = true;
    let (mut host_rng, mut volunteer_rng, mut volunteer2_rng) = (entropy(11), entropy(151), entropy(171));
    let (mut guest_rng, mut guest2_rng) = (entropy(81), entropy(91));
    advance(&fabric, began, 0);
    let activity = VolunteerActivity {
        opted_in: true,
        allow_new: true,
        ..VolunteerActivity::default()
    };
    let mut volunteers = [
        worker(&fabric, VOLUNTEER, 0, &mut volunteer_rng),
        worker(&fabric, VOLUNTEER2, 0, &mut volunteer2_rng),
    ];
    volunteers[0].volunteer_service(0, activity, &mut volunteer_rng).unwrap();
    volunteers[1].volunteer_service(0, activity, &mut volunteer2_rng).unwrap();
    let both_listed = |wire: &Fabric| {
        [VOLUNTEER, VOLUNTEER2].iter().all(|&seat| {
            (0..CANDIDATES as u8)
                .any(|ordinal| wire.record_exists(super::volunteer_discovery::directory(ordinal), seat))
        })
    };
    let host_start = (0..6_000)
        .step_by(STEP as usize)
        .find(|&now| {
            advance(&fabric, began, now);
            turn(&mut volunteers[0], now, &mut volunteer_rng);
            turn(&mut volunteers[1], now, &mut volunteer2_rng);
            both_listed(&fabric.lock().unwrap())
        })
        .expect("both volunteers publish a directory entry");
    let mut host = worker(&fabric, HOST, host_start, &mut host_rng);
    let readiness = readiness_id(host.current.volunteer_readiness_seed());
    fabric.lock().unwrap().readiness = Some(readiness);
    let mut tick = |now: u64, host: &mut SecureRendezvous, volunteers: &mut [Box<SecureRendezvous>; 2]| {
        advance(&fabric, began, now);
        turn(host, now, &mut host_rng);
        turn(&mut volunteers[0], now, &mut volunteer_rng);
        turn(&mut volunteers[1], now, &mut volunteer2_rng);
    };
    let ready = |wire: &Fabric| {
        [VOLUNTEER, VOLUNTEER2]
            .into_iter()
            .filter(|&seat| wire.record_exists(readiness, seat))
            .collect::<Vec<_>>()
    };
    let first_start = (host_start..host_start + 10_000)
        .step_by(STEP as usize)
        .find(|&now| {
            tick(now, &mut host, &mut volunteers);
            !ready(&fabric.lock().unwrap()).is_empty()
        })
        .expect("the creator registers with one volunteer before the first Join")
        + STEP;

    // The first newcomer reaches nobody but the volunteers.
    advance(&fabric, began, first_start);
    let mut guest = worker(&fabric, GUEST, first_start, &mut guest_rng);
    let (now, mut first) = (first_start..first_start + JOIN_WINDOW_MS)
        .step_by(STEP as usize)
        .find_map(|now| {
            tick(now, &mut host, &mut volunteers);
            turn(&mut guest, now, &mut guest_rng);
            guest.take_handoff().map(|handoff| (now, handoff.authenticated))
        })
        .expect("the first newcomer joins through a volunteer");
    assert!(first.admission_tunneled());
    let attach = host.next_outside_attachment(now).expect("the first outside attachment");
    let proof = first.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
    assert!(host.verify_outside_attach(attach.seat, now, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof)));
    assert!(host.commit_outside(attach.seat, now));
    let mut first_endpoint = first.take_admission_endpoint().unwrap();
    let (mut sealed, payload) = ([0; ADMISSION_WIRE_MAX], [0x21; 16]);
    let (first_through, _) = first_endpoint.seal(now, &payload, &mut sealed).unwrap();
    let carrying = [VOLUNTEER, VOLUNTEER2]
        .into_iter()
        .find(|&seat| actor(seat) == first_through)
        .expect("the first route runs through a volunteer");
    let other = if carrying == VOLUNTEER { VOLUNTEER2 } else { VOLUNTEER };

    // The creator registers with the other volunteer while the first carries.
    let second_start = (now + STEP..now + 15_000)
        .step_by(STEP as usize)
        .find(|&now| {
            tick(now, &mut host, &mut volunteers);
            turn(&mut guest, now, &mut guest_rng);
            fabric.lock().unwrap().record_exists(readiness, other)
        })
        .unwrap_or_else(|| {
            panic!(
                "while one volunteer carries the first newcomer, the creator never published readiness through \
                 the other (ready: {:?})",
                ready(&fabric.lock().unwrap())
            )
        })
        + STEP;

    advance(&fabric, began, second_start);
    let mut guest2 = worker(&fabric, GUEST2, second_start, &mut guest2_rng);
    let (now, mut second) = (second_start..second_start + JOIN_WINDOW_MS)
        .step_by(STEP as usize)
        .find_map(|now| {
            tick(now, &mut host, &mut volunteers);
            turn(&mut guest, now, &mut guest_rng);
            turn(&mut guest2, now, &mut guest2_rng);
            guest2.take_handoff().map(|handoff| (now, handoff.authenticated))
        })
        .expect("the second newcomer joins through the other volunteer");
    assert!(second.admission_tunneled());
    let attach2 = host.next_outside_attachment(now).expect("the second outside attachment");
    assert_ne!(attach2.seat, attach.seat);
    let proof = second.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
    assert!(host.verify_outside_attach(attach2.seat, now, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof)));
    assert!(host.commit_outside(attach2.seat, now));
    let mut second_endpoint = second.take_admission_endpoint().unwrap();
    let (second_through, _) = second_endpoint.seal(now, &payload, &mut sealed).unwrap();
    assert_eq!(second_through, actor(other), "one route per volunteer");
    assert!(first_endpoint.attached(now), "the first route still carries (second join took {} ms after {} ms of waiting; {})", now - second_start, second_start - first_start, guest2.outside_view());
    assert!(host.seal_outside(attach.seat, now, &payload, &mut sealed).is_some());
    assert!(host.seal_outside(attach2.seat, now, &payload, &mut sealed).is_some());
}

/// Rig co13 (R1366 row 6): two newcomers start at once and each reaches a different volunteer only: the first
/// the volunteer the creator registered with before the joins, the second the other one. Both must be in, each
/// through the volunteer it reaches.
#[test]
fn two_newcomers_at_once_each_reaching_a_different_volunteer_both_join() {
    let began = Instant::now();
    let _restore = RestoreClock;
    let fabric = new_fabric(false, false);
    fabric.lock().unwrap().second_pair = true;
    let (mut host_rng, mut volunteer_rng, mut volunteer2_rng) = (entropy(11), entropy(151), entropy(171));
    let (mut guest_rng, mut guest2_rng) = (entropy(81), entropy(91));
    advance(&fabric, began, 0);
    let activity = VolunteerActivity {
        opted_in: true,
        allow_new: true,
        ..VolunteerActivity::default()
    };
    let mut volunteers = [
        worker(&fabric, VOLUNTEER, 0, &mut volunteer_rng),
        worker(&fabric, VOLUNTEER2, 0, &mut volunteer2_rng),
    ];
    volunteers[0].volunteer_service(0, activity, &mut volunteer_rng).unwrap();
    volunteers[1].volunteer_service(0, activity, &mut volunteer2_rng).unwrap();
    let host_start = (0..6_000)
        .step_by(STEP as usize)
        .find(|&now| {
            advance(&fabric, began, now);
            turn(&mut volunteers[0], now, &mut volunteer_rng);
            turn(&mut volunteers[1], now, &mut volunteer2_rng);
            let wire = fabric.lock().unwrap();
            [VOLUNTEER, VOLUNTEER2].iter().all(|&seat| {
                (0..CANDIDATES as u8)
                    .any(|ordinal| wire.record_exists(super::volunteer_discovery::directory(ordinal), seat))
            })
        })
        .expect("both volunteers publish a directory entry");
    let mut host = worker(&fabric, HOST, host_start, &mut host_rng);
    let readiness = readiness_id(host.current.volunteer_readiness_seed());
    fabric.lock().unwrap().readiness = Some(readiness);
    let mut tick = |now: u64, host: &mut SecureRendezvous, volunteers: &mut [Box<SecureRendezvous>; 2]| {
        advance(&fabric, began, now);
        turn(host, now, &mut host_rng);
        turn(&mut volunteers[0], now, &mut volunteer_rng);
        turn(&mut volunteers[1], now, &mut volunteer2_rng);
    };
    let start = (host_start..host_start + 10_000)
        .step_by(STEP as usize)
        .find(|&now| {
            tick(now, &mut host, &mut volunteers);
            let wire = fabric.lock().unwrap();
            wire.record_exists(readiness, VOLUNTEER) || wire.record_exists(readiness, VOLUNTEER2)
        })
        .expect("the creator registers with one volunteer before the joins")
        + STEP;
    let first = if fabric.lock().unwrap().record_exists(readiness, VOLUNTEER) { VOLUNTEER } else { VOLUNTEER2 };
    let other = if first == VOLUNTEER { VOLUNTEER2 } else { VOLUNTEER };
    {
        let mut wire = fabric.lock().unwrap();
        wire.pair_blocked.insert((GUEST, other));
        wire.pair_blocked.insert((GUEST2, first));
        // As in the rig, a new readiness announcement takes time to reach lookups.
        wire.readiness_delay = 2_000;
    }

    advance(&fabric, began, start);
    let mut guests = [
        (worker(&fabric, GUEST, start, &mut guest_rng), first, None),
        (worker(&fabric, GUEST2, start, &mut guest2_rng), other, None),
    ];
    for now in (start..start + JOIN_WINDOW_MS).step_by(STEP as usize) {
        tick(now, &mut host, &mut volunteers);
        turn(&mut guests[0].0, now, &mut guest_rng);
        turn(&mut guests[1].0, now, &mut guest2_rng);
        for (guest, through, joined) in &mut guests {
            if joined.is_some() {
                continue;
            }
            let Some(handoff) = guest.take_handoff() else { continue };
            let mut admitted = handoff.authenticated;
            assert!(admitted.admission_tunneled(), "through a volunteer");
            let attach = host.next_outside_attachment(now).expect("its outside attachment");
            let proof = admitted.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
            assert!(host.verify_outside_attach(attach.seat, now, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof)));
            assert!(host.commit_outside(attach.seat, now));
            let mut endpoint = admitted.take_admission_endpoint().unwrap();
            let (mut sealed, payload) = ([0; ADMISSION_WIRE_MAX], [0x31; 16]);
            let (to, _) = endpoint.seal(now, &payload, &mut sealed).unwrap();
            assert_eq!(to, actor(*through), "each through the volunteer it reaches");
            *joined = Some(now - start);
        }
        if guests.iter().all(|(_, _, joined)| joined.is_some()) {
            break;
        }
    }
    let joined = guests.each_ref().map(|(_, _, joined)| *joined);
    let ready = [VOLUNTEER, VOLUNTEER2].map(|seat| fabric.lock().unwrap().record_exists(readiness, seat));
    assert!(
        joined.iter().all(Option::is_some),
        "both newcomers must be in: joined after {joined:?} ms (first reaches the pre-registered volunteer); \
         readiness published by [V1, V2]: {ready:?}"
    );
}

/// DESIGN-paths §4a, end to end: a player in through V1; V1 goes; the held seat resumes through V2 in the SAME
/// session (its endpoint rebound, not a new admission), and its data reaches the creator again within 2 s of the
/// loss.
#[test]
fn a_held_seat_resumes_through_a_second_volunteer_in_the_same_session() {
    held_seat_resumes_through_v2(false);
}

/// The same, with the seat's resume driven only through the Eden C calls (FFI-CHANGES-paths R3, R7, §4a).
#[test]
fn a_held_seat_resumes_through_a_second_volunteer_through_the_c_calls() {
    held_seat_resumes_through_v2(true);
}

fn held_seat_resumes_through_v2(through_c: bool) {
    let began = Instant::now();
    let _restore = RestoreClock;
    let fabric = new_fabric(false, false);
    fabric.lock().unwrap().second_pair = true;
    let (mut host_rng, mut volunteer_rng, mut volunteer2_rng, mut guest_rng) =
        (entropy(11), entropy(151), entropy(171), entropy(81));
    advance(&fabric, began, 0);
    let activity = VolunteerActivity { opted_in: true, allow_new: true, ..VolunteerActivity::default() };
    let mut volunteers = [
        worker(&fabric, VOLUNTEER, 0, &mut volunteer_rng),
        worker(&fabric, VOLUNTEER2, 0, &mut volunteer2_rng),
    ];
    volunteers[0].volunteer_service(0, activity, &mut volunteer_rng).unwrap();
    volunteers[1].volunteer_service(0, activity, &mut volunteer2_rng).unwrap();
    let host_start = (0..6_000)
        .step_by(STEP as usize)
        .find(|&now| {
            advance(&fabric, began, now);
            turn(&mut volunteers[0], now, &mut volunteer_rng);
            turn(&mut volunteers[1], now, &mut volunteer2_rng);
            let wire = fabric.lock().unwrap();
            [VOLUNTEER, VOLUNTEER2].iter().all(|&seat| {
                (0..CANDIDATES as u8)
                    .any(|ordinal| wire.record_exists(super::volunteer_discovery::directory(ordinal), seat))
            })
        })
        .expect("both volunteers publish a directory entry");
    // A FULL room of three (Ruling b'): a seated member, then the player in through V1 takes the last seat.
    fabric.lock().unwrap().room_capacity = 3;
    let mut host = worker(&fabric, HOST, host_start, &mut host_rng);
    assert!(host.enable_session_paths(true));
    let readiness = readiness_id(host.current.volunteer_readiness_seed());
    fabric.lock().unwrap().readiness = Some(readiness);
    let mut member_rng = entropy(0x93);
    let mut tick = |now: u64, host: &mut SecureRendezvous, volunteers: &mut [Box<SecureRendezvous>; 2]| {
        advance(&fabric, began, now);
        turn(host, now, &mut host_rng);
        turn(&mut volunteers[0], now, &mut volunteer_rng);
        turn(&mut volunteers[1], now, &mut volunteer2_rng);
    };
    advance(&fabric, began, host_start);
    let mut member = worker(&fabric, SEATED_MEMBER, host_start, &mut member_rng);
    let (seated_at, member_handoff) = (host_start..host_start + JOIN_WINDOW_MS)
        .step_by(STEP as usize)
        .find_map(|now| {
            tick(now, &mut host, &mut volunteers);
            turn(&mut member, now, &mut member_rng);
            member.take_handoff().map(|handoff| (now, handoff))
        })
        .expect("a real direct join seats the member");
    let proof = member_handoff.authenticated.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
    let member_attach = host.next_attachment().expect("the member's attachment");
    assert!(host.verify_attach(
        member_attach.seat, member_attach.peer, seated_at, &ATTACH_CHALLENGE, ATTACH_FIELDS, &proof
    ));
    assert!(host.attached(member_attach.seat, seated_at));
    let member_at_creator = host.take_seat_control(member_attach.seat, seated_at).unwrap();
    fabric.lock().unwrap().guest_blocked.insert(SEATED_MEMBER);
    let start = (seated_at + STEP..seated_at + 15_000)
        .step_by(STEP as usize)
        .find(|&now| {
            tick(now, &mut host, &mut volunteers);
            let wire = fabric.lock().unwrap();
            wire.record_exists(readiness, VOLUNTEER) || wire.record_exists(readiness, VOLUNTEER2)
        })
        .expect("the creator registers with one volunteer before the join")
        + STEP;
    let first = if fabric.lock().unwrap().record_exists(readiness, VOLUNTEER) { VOLUNTEER } else { VOLUNTEER2 };
    let other = if first == VOLUNTEER { VOLUNTEER2 } else { VOLUNTEER };
    let other_index = usize::from(other == VOLUNTEER2);
    fabric.lock().unwrap().pair_blocked.insert((GUEST, other));

    // In through V1 (`first`); the room is full.
    advance(&fabric, began, start);
    let mut guest = worker(&fabric, GUEST, start, &mut guest_rng);
    assert!(guest.enable_session_paths(true));
    let (joined_at, mut admitted) = (start..start + JOIN_WINDOW_MS)
        .step_by(STEP as usize)
        .find_map(|now| {
            tick(now, &mut host, &mut volunteers);
            turn(&mut guest, now, &mut guest_rng);
            guest.take_handoff().map(|handoff| (now, handoff.authenticated))
        })
        .expect("the player joins through V1");
    let attach = host.next_outside_attachment(joined_at).expect("its outside attachment");
    let proof = admitted.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
    assert!(host.verify_outside_attach(attach.seat, joined_at, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof)));
    assert!(host.commit_outside(attach.seat, joined_at));
    assert_eq!(host.occupancy(joined_at).unwrap().members, 3, "the room is full");
    // The seat's endpoint, session and member control: through the C calls on a room handle around the guest,
    // or straight from the join.
    let (handle, mut endpoint, mut session, mut control) = if through_c {
        use crate::secure_ffi::{admission::eden_room_m3b_guest_admission_take, multi_pair::eden_room_m2_take_control, session::eden_room_m3c_seat_take};
        let handle = crate::secure_ffi::test_handle::wrap(guest, Some(admitted));
        let (mut endpoint, mut session, mut control) = (std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut());
        let mut info = std::mem::MaybeUninit::uninit();
        unsafe {
            assert_eq!(eden_room_m3b_guest_admission_take(handle, &mut endpoint), 0);
            assert_eq!(eden_room_m3c_seat_take(handle, &mut session), 0);
            assert_eq!(eden_room_m3c_seat_take(handle, &mut std::ptr::null_mut()), 6, "the session is given out once");
            assert_eq!(eden_room_m2_take_control(handle, 0, joined_at, &mut control, info.as_mut_ptr()), 0);
            (handle, Box::from_raw(endpoint), Box::from_raw(session), Box::from_raw(control))
        }
    } else {
        let endpoint = admitted.take_admission_endpoint().expect("the seat's lane endpoint");
        let session = admitted.take_seat_session().expect("the seat's session");
        let control = admitted.take_member_control().expect("the seat's member control");
        (crate::secure_ffi::test_handle::wrap(guest, None), endpoint, session, control)
    };
    let guest = crate::secure_ffi::test_handle::room(handle);
    let (room, term) = (control.grant().room, control.grant().coordinator_generation);

    let published_before = fabric.lock().unwrap().record_exists(readiness, other);
    // The committed roster reaches the player, with the creator's lanes as they are (V1 carries it: none).
    let mut at_creator = host.take_seat_control(attach.seat, joined_at).expect("the creator's control for the seat");
    let mut ids = [[0; 16]; MAX_ROOM_MEMBERS];
    ids[0] = [1; 16];
    ids[1] = member_at_creator.grant().member;
    ids[2] = at_creator.grant().member;
    ids[..3].sort_unstable();
    let roster = Roster::new(host.roster_generation().unwrap(), [1; 16], ids).unwrap();
    let mut frame = [0; 512];
    let len = at_creator.seal_roster(roster, &mut frame).expect("the roster for the player");
    assert_eq!(control.open_roster(&frame[..len]), Some(roster));

    // The creator's next lane registers with V2 in the full room: kept for resumes, not published. The lane list
    // changes with no roster change and reaches the player in a resealed roster frame.
    let ready = (joined_at + STEP..joined_at + 15_000)
        .step_by(STEP as usize)
        .find(|&now| {
            tick(now, &mut host, &mut volunteers);
            turn(guest, now, &mut guest_rng);
            if let Some(len) = at_creator.reseal_lanes(&mut frame) {
                assert_eq!(control.open_roster(&frame[..len]), None, "the same roster: no new roster for the product");
            }
            control.resume_lanes().iter().any(|lane| lane.volunteer == actor(other))
        })
        .expect("the player's list names V2's lane");
    // Rig co14: V2 may already hold the room's second idle lane, published while the room was still open (the fabric
    // keeps every record it was given); the full room publishes nothing new.
    assert!(published_before || !fabric.lock().unwrap().record_exists(readiness, other), "a full room publishes no readiness");
    // Gameplay through V1 up to the loss: the creator hears the seat on its lane.
    {
        let (mut sealed, mut egress, mut scratch, mut plain) =
            ([0; ADMISSION_WIRE_MAX], [0; ADMISSION_WIRE_MAX], [0; INNER_MAX], [0; ADMISSION_DATAGRAM_MAX]);
        let mut relay = RelayForwarder::new([4; 16]);
        let (to, len) = endpoint.seal(ready, &[0x5C; 32], &mut sealed).unwrap();
        assert_eq!(to, actor(first));
        let mut delivery = None;
        volunteers[usize::from(first == VOLUNTEER2)]
            .volunteer_forward(&mut relay, ready, (actor(GUEST), &sealed[..len]), &mut egress, |_, packet| {
                delivery = Some(packet.to_vec());
                true
            })
            .unwrap();
        let (seat, _) = host.open_outside(actor(first), ready, &delivery.unwrap(), &mut scratch, &mut plain).unwrap();
        assert_eq!(seat, attach.seat);
    }
    assert_eq!(control.resume_lanes().iter().count(), 1, "V1 carries the player: only V2's lane");
    // V1 goes. The seat notices from its own transport (unacknowledged data) and resumes through V2.
    let lost = ready + STEP;
    {
        let mut wire = fabric.lock().unwrap();
        wire.silent.insert(first);
        wire.pair_blocked.remove(&(GUEST, other));
    }
    if !through_c {
        session.transport_unacked(Some(lost));
    }
    let generation = host.roster_generation().unwrap();
    let mut relay = RelayForwarder::new([3; 16]);
    let (mut sealed, mut egress, mut scratch) = ([0; ADMISSION_WIRE_MAX], [0; ADMISSION_WIRE_MAX], [0; INNER_MAX]);
    let payload = [0x5D; 64];
    let mut plain = [0; ADMISSION_DATAGRAM_MAX];
    let mut switched = false;
    let delivered = (lost..lost + 4_000).step_by(STEP as usize).find_map(|now| {
        tick(now, &mut host, &mut volunteers);
        turn(guest, now, &mut guest_rng);
        if through_c {
            switched |= c_resume_step(handle, (&mut session, &mut endpoint, &control), (lost, generation, now));
        } else if session.resume_due(now) {
            match guest
                .volunteer_resume(
                    &mut session,
                    Some(&mut endpoint),
                    control.resume_lanes(),
                    (room, term, generation),
                    now,
                    &mut guest_rng,
                )
                .unwrap()
            {
                ResumeStep::Switched(None) => switched = true,
                ResumeStep::Switched(Some(_)) => panic!("a carried seat keeps its own endpoint"),
                _ => {}
            }
        }
        if !switched {
            return None;
        }
        let (to, len) = if through_c {
            c_seal(&mut endpoint, now, &payload, &mut sealed)?
        } else {
            endpoint.seal(now, &payload, &mut sealed)?
        };
        assert_eq!(to, actor(other), "the seat's path points at V2");
        let mut delivery = None;
        volunteers[other_index].volunteer_forward(&mut relay, now, (actor(GUEST), &sealed[..len]), &mut egress, |to, packet| {
            assert_eq!(to, actor(HOST));
            delivery = Some(packet.to_vec());
            true
        })?;
        let (seat, len) = host.open_outside(actor(other), now, &delivery?, &mut scratch, &mut plain)?;
        Some((now, seat, len))
    });
    let Some((now, seat, len)) = delivered else {
        panic!(
            "the held seat never carried on through V2 (switched: {switched}; resume due {}; (passed, stage) {:?})",
            session.resume_due(lost + 4_000),
            guest.resume_view(),
        );
    };
    assert_eq!(seat, attach.seat, "the same seat");
    assert_eq!(&plain[..len], &payload[..], "the same session's data");
    assert!(now - lost < 2_000, "from loss to data again in {} ms", now - lost);
    if through_c {
        // The remaining entries once through the C surface, on these real rooms.
        use crate::secure_ffi::session::*;
        let mut out = [0; 256];
        let (mut written, mut lane) = (0, std::ptr::null_mut());
        unsafe {
            assert_eq!(eden_room_m3c_volunteer_resume_end(handle), 0);
            let member = crate::ffi::Endpoint::from(actor(SEATED_MEMBER));
            assert_eq!(eden_room_m3c_member_resume_start(handle, member, now, out.as_mut_ptr(), out.len(), &mut written, &mut lane), 0);
            assert!(written > 0 && !lane.is_null());
            eden_room_m3c_member_resume_stop(lane);
        }
        let host_handle = crate::secure_ffi::test_handle::wrap(host, None);
        let mut restored = 0;
        unsafe {
            assert_eq!(eden_room_m3c_session_paths_enable(host_handle, 1), 6, "only before the first tick");
            assert!(matches!(eden_room_m3c_take_path_restored(host_handle, &mut restored), 0 | 6));
            assert_eq!(eden_room_m3c_seat_transport_ended(host_handle, attach.seat.get(), now + STEP), 0, "a seat with a path ends at once");
        }
        assert_eq!(crate::secure_ffi::test_handle::room(host_handle).occupancy(now + STEP).unwrap().members, 2);
        crate::secure_ffi::test_handle::free(host_handle);
    }
    crate::secure_ffi::test_handle::free(handle);
}

/// One pass of the seat's resume through the C calls: the pass (unacknowledged since the loss), then the
/// volunteer resume while it is due. True once the seat's endpoint was rebound onto the new lane.
fn c_resume_step(
    handle: *mut std::ffi::c_void,
    (session, endpoint, control): (&mut crate::secure::SeatSession, &mut crate::secure::AdmissionEndpoint, &crate::secure::member_control::MemberControl),
    (lost, generation, now): (u64, u64, u64),
) -> bool {
    use crate::secure_ffi::session::{SeatPass, eden_room_m3c_seat_pass, eden_room_m3c_volunteer_resume};
    let mut out = [0; 256];
    let mut pass = std::mem::MaybeUninit::<SeatPass>::uninit();
    let rc = unsafe { eden_room_m3c_seat_pass(session, now, &lost, out.as_mut_ptr(), out.len(), pass.as_mut_ptr()) };
    assert_eq!(rc, 0);
    let pass = unsafe { pass.assume_init() };
    assert_eq!((pass.version, pass.size as usize), (1, std::mem::size_of::<SeatPass>()));
    if pass.resume_due == 0 {
        return false;
    }
    let (mut step, mut fresh) = (u32::MAX, std::ptr::null_mut());
    let rc = unsafe {
        eden_room_m3c_volunteer_resume(handle, session, endpoint, control, generation, now, &mut step, &mut fresh)
    };
    assert_eq!(rc, 0);
    assert!(fresh.is_null(), "a carried seat keeps its own endpoint");
    step == 2
}

fn c_seal(endpoint: &mut crate::secure::AdmissionEndpoint, now: u64, payload: &[u8], out: &mut [u8]) -> Option<(SocketAddrV4, usize)> {
    let (mut target, mut written) = (crate::ffi::Endpoint::default(), 0);
    let rc = unsafe {
        crate::secure_ffi::admission::eden_room_m3b_admission_endpoint_seal(
            endpoint, now, payload.as_ptr(), payload.len(), out.as_mut_ptr(), out.len(), &mut target, &mut written,
        )
    };
    (rc == 0).then(|| (target.into(), written))
}

/// Rig rc-v8 (Ruling 1363): the newcomer whose join takes the room's LAST free seat comes in through the
/// volunteer. Taking that seat closes the creator's invitation while the join is still completing; the volunteer's
/// ticket must carry the visit to its end all the same.
#[test]
fn a_newcomer_takes_the_last_of_eight_seats_through_the_volunteer() {
    join_through_the_volunteer_with_free_seats(8, 1);
}

#[test]
fn a_newcomer_takes_the_last_of_four_seats_through_the_volunteer() {
    join_through_the_volunteer_with_free_seats(4, 1);
}

#[test]
fn a_newcomer_takes_one_of_two_free_seats_through_the_volunteer() {
    join_through_the_volunteer_with_free_seats(4, 2);
}

fn join_through_the_volunteer_with_free_seats(capacity: u8, free: u8) {
    let began = Instant::now();
    let _restore = RestoreClock;
    let fabric = new_fabric(false, false);
    fabric.lock().unwrap().room_capacity = capacity;
    let (mut host_rng, mut guest_rng, mut volunteer_rng) = (entropy(11), entropy(81), entropy(151));
    let (mut host, mut volunteer, mut start) =
        ready_room(&fabric, began, &mut host_rng, &mut volunteer_rng);

    // Seat members by real direct admission until `free` seats are left. The newcomer reaches none of them.
    let fillers = usize::from(capacity - 1 - free);
    for actor_index in (VOLUNTEER + 1..ACTORS).take(fillers) {
        let mut fill_rng = entropy(101 + actor_index as u8 * 10);
        advance(&fabric, began, start);
        let mut filler = worker(&fabric, actor_index, start, &mut fill_rng);
        let (now, handoff) = (start..start + JOIN_WINDOW_MS)
            .step_by(STEP as usize)
            .find_map(|now| {
                advance(&fabric, began, now);
                turn(&mut host, now, &mut host_rng);
                turn(&mut volunteer, now, &mut volunteer_rng);
                turn(&mut filler, now, &mut fill_rng);
                filler.take_handoff().map(|handoff| (now, handoff))
            })
            .expect("a real direct join fills one seat");
        let proof = handoff.authenticated.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
        let attach = host.next_attachment().expect("authenticated filler attachment");
        assert!(host.verify_attach(attach.seat, attach.peer, now, &ATTACH_CHALLENGE, ATTACH_FIELDS, &proof));
        assert!(host.attached(attach.seat, now));
        fabric.lock().unwrap().guest_blocked.insert(actor_index);
        start = now + STEP;
    }
    assert_eq!(usize::from(host.occupancy(start).unwrap().members), 1 + fillers);

    // The volunteer's readiness for this room is still published before the newcomer starts.
    let readiness_at = (start..start + 30_000)
        .step_by(STEP as usize)
        .find(|&now| {
            advance(&fabric, began, now);
            turn(&mut host, now, &mut host_rng);
            turn(&mut volunteer, now, &mut volunteer_rng);
            let wire = fabric.lock().unwrap();
            wire.record_exists(wire.readiness.unwrap(), VOLUNTEER)
        })
        .expect("the volunteer keeps the room's readiness while seats are free");
    let join_start = readiness_at + STEP;
    advance(&fabric, began, join_start);
    let mut guest = worker(&fabric, GUEST, join_start, &mut guest_rng);
    let admitted = (join_start..join_start + JOIN_WINDOW_MS)
        .step_by(STEP as usize)
        .find_map(|now| {
            advance(&fabric, began, now);
            turn(&mut host, now, &mut host_rng);
            turn(&mut guest, now, &mut guest_rng);
            turn(&mut volunteer, now, &mut volunteer_rng);
            guest.take_handoff().map(|handoff| (now, handoff.authenticated))
        });
    let packets = fabric.lock().unwrap().volunteer_join_packets;
    let Some((now, mut admitted)) = admitted else {
        panic!(
            "{capacity} seats, {free} free: the newcomer never joined through the volunteer \
             ({packets} join packets between them)"
        );
    };
    assert!(admitted.admission_tunneled(), "{capacity} seats, {free} free: not through the volunteer");
    let attach = host.next_outside_attachment(now).expect("typed volunteer attachment");
    let proof = admitted.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
    assert!(host.verify_outside_attach(attach.seat, now, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof)));
    assert!(host.commit_outside(attach.seat, now));
    assert_eq!(usize::from(host.occupancy(now).unwrap().members), usize::from(capacity + 1 - free));

    // The volunteer forwards the newcomer's data to the creator.
    let mut endpoint = admitted.take_admission_endpoint().unwrap();
    assert!(endpoint.attached(now));
    let mut relay = RelayForwarder::new([3; 16]);
    let (mut sealed, mut egress) = ([0; ADMISSION_WIRE_MAX], [0; ADMISSION_WIRE_MAX]);
    let mut scratch = [0; INNER_MAX];
    let payload = [0x3C; ADMISSION_DATAGRAM_MAX];
    let mut plain = [0; ADMISSION_DATAGRAM_MAX];
    let (_, len) = endpoint.seal(now, &payload, &mut sealed).unwrap();
    let mut delivery = None;
    assert!(volunteer
        .volunteer_forward(&mut relay, now, (actor(GUEST), &sealed[..len]), &mut egress, |to, packet| {
            assert!(to == actor(HOST));
            delivery = Some(packet.to_vec());
            true
        })
        .is_some());
    assert_eq!(
        host.open_outside(actor(VOLUNTEER), now, &delivery.unwrap(), &mut scratch, &mut plain),
        Some((attach.seat, payload.len())),
    );
}

#[test]
fn a_well_formed_wrong_code_reaches_no_volunteer() {
    let began = Instant::now();
    let _restore = RestoreClock;
    let fabric = new_fabric(true, false);
    let (mut host_rng, mut guest_rng, mut volunteer_rng) = (entropy(11), entropy(81), entropy(151));
    let (mut host, mut volunteer, start) =
        ready_room(&fabric, began, &mut host_rng, &mut volunteer_rng);
    advance(&fabric, began, start);
    let wrong = RoomCode::parse([b'2'; 8]).unwrap();
    let mut guest = worker_with_code(&fabric, GUEST, start, wrong, &mut guest_rng);
    let wrong_readiness = readiness_id(guest.current.volunteer_readiness_seed());

    for now in (start..=start + JOIN_WINDOW_MS).step_by(STEP as usize) {
        advance(&fabric, began, now);
        turn(&mut host, now, &mut host_rng);
        turn(&mut guest, now, &mut guest_rng);
        turn(&mut volunteer, now, &mut volunteer_rng);
        assert!(!guest.guest_full() && guest.take_handoff().is_none());
        assert!(host.next_outside_attachment(now).is_none());
    }
    let wire = fabric.lock().unwrap();
    assert!(wire.tokens.iter().any(|((_, key), seat)| *seat == GUEST && *key == wrong_readiness));
    assert_eq!(wire.readiness_queries, 0);
    assert_eq!(wire.volunteer_join_packets, 0);
    assert_eq!(guest.outside_slot(), 0);
}
#[test]
fn authenticated_full_from_the_creator_suppresses_outside_join() {
    let began = Instant::now();
    let _restore = RestoreClock;
    let fabric = new_fabric(true, false);
    let (mut host_rng, mut guest_rng, mut volunteer_rng) = (entropy(11), entropy(81), entropy(151));
    let (mut host, mut volunteer, mut start) =
        ready_room(&fabric, began, &mut host_rng, &mut volunteer_rng);

    // Fill actual persistent seats via real direct admission. Forcing the
    // non-persistent Full state would stop the creator's authenticated replies.
    for actor_index in VOLUNTEER + 1..SEATED_ACTORS {
        let mut fill_rng = entropy(101 + actor_index as u8 * 10);
        advance(&fabric, began, start);
        let mut filler = worker(&fabric, actor_index, start, &mut fill_rng);
        let (now, handoff) = (start..start + JOIN_WINDOW_MS)
            .step_by(STEP as usize)
            .find_map(|now| {
                advance(&fabric, began, now);
                turn(&mut host, now, &mut host_rng);
                turn(&mut volunteer, now, &mut volunteer_rng);
                turn(&mut filler, now, &mut fill_rng);
                filler.take_handoff().map(|handoff| (now, handoff))
            })
            .expect("a real direct join fills one remaining seat");
        assert!(!handoff.authenticated.admission_tunneled());
        let proof = handoff
            .authenticated
            .attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS)
            .unwrap();
        let attach = host
            .next_attachment()
            .expect("authenticated filler attachment");
        assert!(host.verify_attach(
            attach.seat,
            attach.peer,
            now,
            &ATTACH_CHALLENGE,
            ATTACH_FIELDS,
            &proof,
        ));
        assert!(host.attached(attach.seat, now));
        start = now + STEP;
    }

    assert_eq!(host.occupancy(start).unwrap().members, 4);
    {
        let wire = fabric.lock().unwrap();
        assert!(wire.record_exists(wire.readiness.unwrap(), VOLUNTEER));
    }
    advance(&fabric, began, start);
    let mut guest = worker(&fabric, GUEST, start, &mut guest_rng);
    let mut full_at = None;
    for now in (start..=start + JOIN_WINDOW_MS).step_by(STEP as usize) {
        advance(&fabric, began, now);
        turn(&mut host, now, &mut host_rng);
        turn(&mut guest, now, &mut guest_rng);
        turn(&mut volunteer, now, &mut volunteer_rng);
        if guest.guest_full() {
            full_at.get_or_insert(now);
        }
        assert!(guest.take_handoff().is_none());
        assert!(host.next_attachment().is_none() && host.next_outside_attachment(now).is_none());
    }
    assert!(full_at.is_some_and(|at| at < start + 6_000));
    assert_eq!(guest.outside_slot(), 0);
    let occupancy = host.occupancy(start + JOIN_WINDOW_MS).unwrap();
    assert_eq!(
        (occupancy.members, occupancy.attaching, occupancy.reserved),
        (4, 0, 0)
    );
    let wire = fabric.lock().unwrap();
    assert_eq!(wire.readiness_queries, 0);
    assert_eq!(wire.volunteer_join_packets, 0);
}

/// DESIGN-paths §12: the closing table, every start to every end in one full room.
mod resume_table;

/// Ruling 1385: a newcomer that reaches no creator-picked volunteer finds its own.
mod own_volunteer;

/// Rig co14 (coordinator, 12-30): two volunteers publish; the newcomer cannot reach the one the readiness lookup
/// names first (its datagrams are dropped, no error) and can reach the other. It must pass on and come in through
/// the reachable one inside its join window.
#[test]
fn a_newcomer_passes_an_unreachable_volunteer_and_joins_through_the_other() {
    let began = Instant::now();
    let _restore = RestoreClock;
    let fabric = new_fabric(false, false);
    fabric.lock().unwrap().second_pair = true;
    let (mut host_rng, mut volunteer_rng, mut volunteer2_rng, mut guest_rng) =
        (entropy(11), entropy(151), entropy(171), entropy(81));
    advance(&fabric, began, 0);
    let activity = VolunteerActivity { opted_in: true, allow_new: true, ..VolunteerActivity::default() };
    let mut volunteers = [worker(&fabric, VOLUNTEER, 0, &mut volunteer_rng), worker(&fabric, VOLUNTEER2, 0, &mut volunteer2_rng)];
    volunteers[0].volunteer_service(0, activity, &mut volunteer_rng).unwrap();
    volunteers[1].volunteer_service(0, activity, &mut volunteer2_rng).unwrap();
    let host_start = (0..6_000)
        .step_by(STEP as usize)
        .find(|&now| {
            advance(&fabric, began, now);
            turn(&mut volunteers[0], now, &mut volunteer_rng);
            turn(&mut volunteers[1], now, &mut volunteer2_rng);
            let wire = fabric.lock().unwrap();
            [VOLUNTEER, VOLUNTEER2].iter().all(|&seat| {
                (0..CANDIDATES as u8).any(|ordinal| wire.record_exists(super::volunteer_discovery::directory(ordinal), seat))
            })
        })
        .expect("both volunteers publish a directory entry");
    let mut host = worker(&fabric, HOST, host_start, &mut host_rng);
    let readiness = readiness_id(host.current.volunteer_readiness_seed());
    fabric.lock().unwrap().readiness = Some(readiness);
    let mut tick = |now: u64, host: &mut SecureRendezvous, volunteers: &mut [Box<SecureRendezvous>; 2]| {
        advance(&fabric, began, now);
        turn(host, now, &mut host_rng);
        turn(&mut volunteers[0], now, &mut volunteer_rng);
        turn(&mut volunteers[1], now, &mut volunteer2_rng);
    };
    // Give the creator time to register; note which volunteers publish this room's readiness.
    let mut published = [false; 2];
    let mut join_start = host_start;
    for now in (host_start..host_start + 20_000).step_by(STEP as usize) {
        tick(now, &mut host, &mut volunteers);
        let wire = fabric.lock().unwrap();
        published = [VOLUNTEER, VOLUNTEER2].map(|seat| wire.record_exists(readiness, seat));
        join_start = now + STEP;
        if published.iter().all(|&p| p) {
            break;
        }
    }
    assert_eq!(published, [true, true], "two idle lanes, each on its own volunteer, both publish the room");
    // The lookup reply lists values in address order: the first published one is the one the newcomer is given.
    let first = if published[0] { VOLUNTEER } else { VOLUNTEER2 };
    fabric.lock().unwrap().pair_blocked.insert((GUEST, first));
    advance(&fabric, began, join_start);
    let mut guest = worker(&fabric, GUEST, join_start, &mut guest_rng);
    let admitted = (join_start..join_start + JOIN_WINDOW_MS)
        .step_by(STEP as usize)
        .find_map(|now| {
            tick(now, &mut host, &mut volunteers);
            turn(&mut guest, now, &mut guest_rng);
            guest.take_handoff().map(|handoff| (now, handoff.authenticated))
        });
    let end = join_start + JOIN_WINDOW_MS;
    let wire = fabric.lock().unwrap();
    let later = [VOLUNTEER, VOLUNTEER2].map(|seat| wire.record_exists(readiness, seat));
    let Some((now, admitted)) = admitted else {
        panic!(
            "the newcomer never joined: readiness by [V1, V2] at its start {published:?}, at its end {later:?}; \
             blocked {}; volunteer join packets {}; first volunteer Hello at {:?} (start {join_start}, end {end})",
            if first == VOLUNTEER { "V1" } else { "V2" },
            wire.volunteer_join_packets,
            wire.first_volunteer_hello,
        );
    };
    assert!(admitted.admission_tunneled(), "through the other volunteer");
    assert!(now < end);
}