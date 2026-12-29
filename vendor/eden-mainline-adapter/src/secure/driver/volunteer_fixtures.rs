//! Closed loopback with three real workers. The fabric scripts only
//! reachability and ordinary BEP 5 replies; no wire leaves the process.

use super::*;
use crate::{
    secure::{
        admission_endpoint::{ADMISSION_DATAGRAM_MAX, ADMISSION_WIRE_MAX},
        admission_tunnel::INNER_MAX,
        admission_wire::{Datagram, Kind},
        relay::RelayForwarder,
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
    last_direct_hello: Option<Vec<u8>>,
    hold_outside_confirm: bool,
    outside_confirm: Option<Vec<u8>>,
    last_ticket_to_volunteer: Option<Vec<u8>>,
}

impl Fabric {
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
            let seats = (seat.min(destination), seat.max(destination));
            if self.silent.contains(&destination)
                || (seat == GUEST && self.guest_blocked.contains(&destination))
            {
                return;
            }
            if seat == GUEST && destination == VOLUNTEER {
                self.first_volunteer_hello.get_or_insert(self.now);
            }
            if self.silent_member == Some(destination) {
                if seat == GUEST
                    && Datagram::decode(bytes).is_some_and(|frame| frame.header.kind == Kind::Hello)
                {
                    self.member_drops += 1;
                }
                return;
            }
            if seats == (HOST, GUEST) && !self.direct {
                self.direct_drops += 1;
                if seat == GUEST
                    && Frame::parse(bytes).is_some_and(|frame| frame.kind == Message::Hello)
                {
                    self.last_direct_hello = Some(bytes.to_vec());
                }
                return;
            }
            if seats == (GUEST, VOLUNTEER) {
                self.volunteer_join_packets += 1;
                if seat == GUEST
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
            if seat == HOST && destination == VOLUNTEER && bytes.starts_with(b"EDVT") {
                self.last_ticket_to_volunteer = Some(bytes.to_vec());
            }
            self.queue[destination].push_back((self.now + STEP, actor(seat), bytes.to_vec()));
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
                values.insert(actor(seat));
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
        self.queue[seat].push_back((self.now + STEP, to, reply));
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
    fabric.lock().unwrap().now = now;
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
    if seat == VOLUNTEER {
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
