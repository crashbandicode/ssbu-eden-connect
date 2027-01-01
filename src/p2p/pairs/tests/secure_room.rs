//! Plan step S8a test room: four seats of a real SecureRendezvous host (the creator and three
//! guests admitted through its own handshake, attached, and certified by its own background
//! certification), the product Hub on the host's seat controls and the product Pairs on the
//! guests' admitted controls. The B–D pair is relayed through C by the room's own coordinator
//! pool (`release::relay_through_c`). A planned hand-over is then frozen and prepared by the
//! same host, so the `Standby` it gives is for exactly the scope of that pool: no fake.
//!
//! Use: `let (mut room, mut attempt) = prepared_room();` then `attempt.standby(&mut room)` for
//! the creator's real `Standby`, `attempt.plan()` / `attempt.preparation` for a member's
//! `Standby::verify`. Every member already holds the attempt's state and plan.

use super::release::{coordinator_mut, index, pump, relay_through_c, through_c};
use super::*;
use eden_mainline_adapter::secure::{
    member_control::RELAY_GRANT_BYTES,
    planned_handover::{Preparation, Retirement, PREPARE_MESSAGE_BYTES},
    reachability::{Collection, Reachability},
    relay::Standby,
    Side,
};

pub(super) type Sent = Arc<Mutex<Vec<(SocketAddrV4, Vec<u8>)>>>;

#[derive(Debug)]
pub(super) struct Capture(pub(super) Sent);

impl DatagramSocket for Capture {
    fn local_addr(&self) -> io::Result<SocketAddrV4> { Quiet.local_addr() }
    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
        self.0.lock().unwrap().push((to, bytes.to_vec()));
        Ok(())
    }
    fn recv_from(&mut self, _: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> { Ok(None) }
}

/// In-memory UDP for a guest that exercises negotiation through the real driver.
#[derive(Debug)]
pub(super) struct GuestSocket(pub(super) SocketAddrV4, pub(super) Sent);

impl DatagramSocket for GuestSocket {
    fn local_addr(&self) -> io::Result<SocketAddrV4> { Ok(self.0) }
    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
        self.1.lock().unwrap().push((to, bytes.to_vec()));
        Ok(())
    }
    fn recv_from(&mut self, _: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> { Ok(None) }
}

pub(super) const UTC: u64 = 24 * 3600 + 900;

/// What a DHT node at `to` answers to `packet`: the seed node names one other node, or, for a player
/// that looks for a room, the address `room`. None for a packet that is no question.
pub(super) fn krpc(to: SocketAddrV4, packet: &[u8], room: Option<SocketAddrV4>) -> Option<Vec<u8>> {
    let has = |what: &[u8]| packet.windows(what.len()).any(|at| at == what);
    if packet.first() != Some(&b'd') || !has(b"1:y1:q") { return None; }
    let at = packet.windows(5).rposition(|at| at == b"1:t4:")? + 5;
    let (seed, other) = (to.ip().octets()[3] == 2, SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 3), 4_003));
    let mut reply = b"d1:rd2:id20:".to_vec();
    reply.extend([if seed { 2 } else { 3 }; 20]);
    let place = |at: SocketAddrV4| [&at.ip().octets()[..], &at.port().to_be_bytes()[..]].concat();
    if has(b"get_peers") {
        match room {
            Some(room) => {
                reply.extend(b"5:token1:x6:valuesl6:");
                reply.extend(place(room));
                reply.push(b'e');
            }
            None => {
                if seed {
                    reply.extend(b"5:nodes26:");
                    reply.extend([3; 20]);
                    reply.extend(place(other));
                } else { reply.extend(b"5:nodes0:"); }
                reply.extend(b"5:token1:x");
            }
        }
    }
    reply.extend(b"e1:t4:");
    reply.extend(&packet[at..at + 4]);
    reply.extend(b"1:y1:re");
    Some(reply)
}

std::thread_local! {
    /// The secure rooms of this test that are still there.
    static ROOMS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The machine stands still for this long in the next join, between two of its steps.
    static STALL: std::cell::Cell<Option<std::time::Duration>> = const { std::cell::Cell::new(None) };
}
fn stall() { if let Some(time) = STALL.take() { std::thread::sleep(time); } }

/// The time of a test with a secure room, for the worker's clock and its DHT: it moves with the test's
/// own steps only. On the machine's clock the key work of a debug build, or a machine that stands still,
/// used up the five seconds of an exchange, and the host gave no answer any more.
pub(super) struct TestTime;

impl TestTime {
    pub(super) fn new() -> Self {
        if ROOMS.replace(ROOMS.get() + 1) == 0 { mainline::eden_set_test_time(Some(std::time::Instant::now())); }
        Self
    }
    pub(super) fn pass(&self, ms: u64) { mainline::eden_set_test_time(Some(mainline::eden_now() + std::time::Duration::from_millis(ms))); }
}

impl Drop for TestTime {
    fn drop(&mut self) { if ROOMS.replace(ROOMS.get() - 1) == 1 { mainline::eden_set_test_time(None); } }
}

/// A busy machine can leave a test for seconds between two steps of a join. The host ends an exchange
/// after five seconds; those of the test must not run out meanwhile.
#[test]
fn the_secure_room_is_built_however_long_the_machine_stands_still() {
    for routing in [0, 1] {
        STALL.set(Some(std::time::Duration::from_millis(5_100)));
        let room = Room::secure_with_routing(1, &[], routing);
        assert!(STALL.get().is_none() && room.members.len() == 1);
    }
}

/// 0.3.2 admission: the observed address a carrier reported for a tunneled guest.
pub(super) const TUNNELED_HINT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 7), 40_007);

/// co11: the carrier's tuple. A carried seat's room transport address on the creator (and the
/// tunneled guest's room connection), never a candidate of the creator pair at either end.
pub(super) const CARRIER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 5_009);

/// co11/R6: the second creator endpoint of the room record, where nothing answers.
pub(super) const RECORD_SECOND: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 20), 4_020);

/// co11: how a room's carried members reach the creator's room tuple.
#[derive(Clone, Copy)]
pub(super) struct CarriedDirect {
    /// The creator's tuple drops the carried members' direct datagrams both ways from the
    /// first introduction on (lift it with `room.apart`).
    pub(super) silent: bool,
}

/// The real host of a `Room::secure` and its creator's voter.
pub(super) struct Secure {
    pub(super) worker: Box<SecureRendezvous>,
    pub(super) chair: Voter,
    /// Taken before the worker was made: the time since then bounds the worker's own clock.
    pub(super) started: std::time::Instant,
    /// The worker's clock and this thread's stand still while the room is there.
    _time: TestTime,
    /// b4: each guest's seat, the tuple it joined from (the core's path tuple for a direct seat)
    /// and its seat session (a routing guest's; none for an old one).
    pub(super) sessions: Vec<(u64, SocketAddrV4, Option<Box<eden_mainline_adapter::secure::SeatSession>>)>,
    /// What the creator's worker wrote on its socket (the core's own seat-path answers among it).
    pub(super) sent: Sent,
}

/// A frozen, prepared hand-over of the room to B, the creator leaving.
pub(super) struct Attempt {
    manifest: Manifest,
    live: AuthorityRoster,
    survivors: AuthorityRoster,
    pub(super) preparation: Preparation,
}

impl Attempt {
    pub(super) fn plan(&self) -> PlannedHandover<'_> { self.manifest.plan(&self.live, &self.survivors).unwrap() }

    /// The creator's permission: the host's own `plan_relay_standby`.
    pub(super) fn standby(&self, room: &mut Room) -> Option<Standby> {
        let now = room.now;
        room.secure.as_deref_mut().unwrap().worker.plan_relay_standby(&self.plan(), &self.preparation, now)
    }
}

impl Room {
    /// The one clock of a test that asks the creator's worker for a nomination: `at_least`, never
    /// before `self.now`, and never before the time since the worker was made. It becomes the room's
    /// clock too, so members and worker share it.
    ///
    /// Why: the worker's own clock is the later of the time it is given and the time since it was made
    /// (clock.rs `observe`), it stamps the code's deadlines with that clock, and the core seals no
    /// nomination that lives longer than DISPLAY_MS + GRACE_MS from the `now` it is asked at
    /// (`Nomination::valid`). Both times are the test's (`TestTime`), however long the room took to build.
    pub(super) fn worker_now(&mut self, at_least: u64) -> u64 {
        let started = self.secure.as_deref().expect("a room with a real creator worker").started;
        let passed = u64::try_from(mainline::eden_now().duration_since(started).as_millis()).unwrap_or(u64::MAX);
        self.now = self.now.max(at_least).max(passed);
        self.now
    }

    /// Three guests admitted, attached and certified by a real SecureRendezvous host.
    fn secure() -> Self { Self::secure_apart(3, &[]) }

    /// `guests` guests (members 0..) as `secure`, with the direct datagrams of each listed
    /// pair of members lost both ways from before the first introduction (Ruling 835 rows).
    pub(super) fn secure_apart(guests: u8, apart: &[(usize, usize)]) -> Self {
        Self::secure_with_routing(guests, apart, 0)
    }

    pub(super) fn secure_with_routing(guests: u8, apart: &[(usize, usize)], routing: u8) -> Self {
        Self::secure_with_links(guests, apart, routing, 0, 0, 0, None)
    }

    /// Ruling 1250 Goal A: as `secure_with_routing`; the host and the guests in `creator` also
    /// enable creator links (bit 3), and every guest knows where its room connection reaches the host.
    pub(super) fn secure_with_creator_links(guests: u8, routing: u8, creator: u8) -> Self {
        Self::secure_with_links(guests, &[], routing, creator, 0, 0, None)
    }

    /// 0.3.2 admission: as `secure_with_routing`; the host and the guests in `admission` also agree
    /// member admission (bit 4), so those guests can carry joins.
    pub(super) fn secure_admission(guests: u8, routing: u8, admission: u8) -> Self {
        Self::secure_with_links(guests, &[], routing, 0, 0, admission, None)
    }

    /// As `secure_tunneled`, with the direct datagrams of each listed pair lost both ways, as
    /// `secure_apart` (a carried joiner that reaches only its carrier).
    pub(super) fn secure_tunneled_apart(guests: u8, apart: &[(usize, usize)], routing: u8, creator: u8, tunneled: u8) -> Self {
        Self::secure_with_links(guests, apart, routing, creator, tunneled, 0, None)
    }

    /// 0.3.2 admission: as `secure_with_creator_links`; the guests in `tunneled` joined through a
    /// carrying member, so their room connection has no direct leg. The creator holds their
    /// observed address `TUNNELED_HINT` as a hint only.
    pub(super) fn secure_tunneled(guests: u8, routing: u8, creator: u8, tunneled: u8) -> Self {
        Self::secure_with_links(guests, &[], routing, creator, tunneled, 0, None)
    }

    /// co11: as `secure_tunneled`, and each guest in `tunneled` knows the creator's room tuple
    /// (`host_socket`) from the room record it searched; the creator holds its seat at the
    /// carrier's tuple `CARRIER`, which is no address of the guest's.
    pub(super) fn secure_carried_direct(guests: u8, routing: u8, creator: u8, tunneled: u8, direct: CarriedDirect) -> Self {
        Self::secure_with_links(guests, &[], routing, creator, tunneled, 0, Some(direct))
    }

    fn secure_with_links(guests: u8, apart: &[(usize, usize)], routing: u8, creator: u8, tunneled: u8, admission: u8, direct: Option<CarriedDirect>) -> Self {
        let time = TestTime::new();
        let started = mainline::eden_now();
        let sent: Sent = Arc::default();
        let seed_addr = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), 4_002);
        let referral = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 3), 4_003);
        let (dht, ingress) = Rendezvous::with_ingress(Capture(sent.clone()), &[seed_addr], true).unwrap();
        let mut seed = 0;
        let mut crypto = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) };
        let code = RoomCode::parse([b'2'; 8]).unwrap();
        let invite = Workspace::allocate().unwrap().derive(&code, 24).unwrap();
        let mut worker = SecureRendezvous::new_host_with_policy(dht, (4, Default::default()), code, None, UTC, 0, &mut crypto).unwrap();
        if routing != 0 { assert!(worker.enable_room_routing()); }
        if creator != 0 { assert!(worker.enable_creator_links(true)); }
        if admission != 0 { assert!(worker.enable_member_admission(true)); }
        let scope = worker.certification_genesis_room().unwrap();
        let mut chair = Voter::new(scope, [1; 16], &mut crypto).unwrap();
        let genesis = AuthorityRoster::new(scope, 1, &[chair.identity()]).unwrap();
        assert!(worker.enable_certification(&mut chair, genesis));
        // In-memory DHT seed and one referred responder, as in `real_exchange`.
        for _ in 0..12 {
            worker.tick(UTC, 0, &mut crypto).unwrap();
            if worker.progress().first_close_ack_ms.is_some() { break; }
            let queries = std::mem::take(&mut *sent.lock().unwrap());
            for (to, packet) in queries {
                let at = packet.windows(5).rposition(|w| w == b"1:t4:").unwrap() + 5;
                let mut reply = b"d1:rd2:id20:".to_vec();
                reply.extend([if to == seed_addr { 2 } else { 3 }; 20]);
                if packet.windows(9).any(|w| w == b"get_peers") {
                    if to == seed_addr {
                        reply.extend(b"5:nodes26:");
                        reply.extend([3; 20]);
                        reply.extend(referral.ip().octets());
                        reply.extend(referral.port().to_be_bytes());
                    } else { reply.extend(b"5:nodes0:"); }
                    reply.extend(b"5:token1:x");
                }
                reply.extend(b"e1:t4:");
                reply.extend(&packet[at..at + 4]);
                reply.extend(b"1:y1:re");
                ingress.ingest(to, &reply);
            }
        }
        assert!(worker.progress().first_close_ack_ms.is_some());
        let mut room = Room::of(0);
        room.hub.creator = Some(chair.identity().member);
        // The guests' sockets as each is seated below.
        let socket = |at: usize| SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1 + at as u8), 4001 + at as u16);
        room.apart.extend(apart.iter().flat_map(|&(a, b)| [(socket(a), socket(b)), (socket(b), socket(a))]));
        let route = worker.bound();
        let mut sessions = Vec::new();
        let mut now = 0;
        for number in 1..=guests {
            // Each guest joins from its own source.
            let peer = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 10 + number), 4_010 + u16::from(number));
            now += 20;
            time.pass(20);
            let modern = routing & (1 << (number - 1)) != 0;
            let mut admitted = if modern {
                let outbound: Sent = Arc::default();
                let socket = GuestSocket(peer, outbound.clone());
                let (dht, input) = Rendezvous::with_ingress(socket, &[seed_addr], true).unwrap();
                let mut guest = SecureRendezvous::new(dht, Side::Guest, RoomCode::parse([b'2'; 8]).unwrap(), None, UTC, now, &mut crypto).unwrap();
                guest.require_grant();
                assert!(guest.enable_room_routing());
                if creator & (1 << (number - 1)) != 0 { assert!(guest.enable_creator_links(true)); }
                if admission & (1 << (number - 1)) != 0 { assert!(guest.enable_member_admission(true)); }
                let mut complete = None;
                for step in 0..100 {
                    if step == 2 { stall(); }
                    guest.tick(UTC, now, &mut crypto).unwrap();
                    for (to, packet) in std::mem::take(&mut *outbound.lock().unwrap()) {
                        if to == route {
                            ingress.ingest(peer, &packet);
                        } else if to == seed_addr {
                            let at = packet.windows(5).rposition(|w| w == b"1:t4:").unwrap() + 5;
                            let mut reply = b"d1:rd2:id20:".to_vec();
                            reply.extend([2; 20]);
                            if packet.windows(9).any(|w| w == b"get_peers") {
                                reply.extend(b"5:token1:x6:valuesl6:");
                                reply.extend(route.ip().octets());
                                reply.extend(route.port().to_be_bytes());
                                reply.push(b'e');
                            }
                            reply.extend(b"e1:t4:");
                            reply.extend(&packet[at..at + 4]);
                            reply.extend(b"1:y1:re");
                            input.ingest(seed_addr, &reply);
                        }
                    }
                    worker.tick(UTC, now, &mut crypto).unwrap();
                    for (to, packet) in std::mem::take(&mut *sent.lock().unwrap()) {
                        if to == peer { input.ingest(route, &packet); }
                    }
                    if let Some(handoff) = guest.take_handoff() {
                        complete = Some(handoff.authenticated);
                        break;
                    }
                    now += 20;
                    time.pass(20);
                }
                complete.expect("a routing-capable guest finished the authenticated join")
            } else {
                let mut guest = Guest::new(route, &invite, now, &mut crypto).unwrap();
                for flight in 0..3 {
                    let packet = *guest.outbound(now).unwrap();
                    if flight == 2 { stall(); guest.note_sent(); }
                    ingress.ingest(peer, &packet);
                    worker.tick(UTC, now, &mut crypto).unwrap();
                    let replies: Vec<_> = {
                        let mut all = sent.lock().unwrap();
                        let mine = all.iter().filter(|(to, _)| *to == peer).map(|(_, bytes)| bytes.clone()).collect();
                        all.retain(|(to, _)| *to != peer);
                        mine
                    };
                    assert!(!replies.is_empty(), "handshake reply");
                    for reply in replies { guest.receive(route, &reply, &invite, now, &mut crypto).unwrap(); }
                }
                guest.take_admitted().unwrap()
            };
            let seat = worker.next_attachment().unwrap().seat;
            let proof = admitted.attach_proof(&[3; 16], b"join").unwrap();
            assert!(worker.verify_attach(seat, peer, now, &[3; 16], b"join", &proof));
            assert!(worker.attached(seat, now));
            room.generation = worker.roster_generation().unwrap();
            room.hub.committed(seat.get());
            let socket = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, number), 4000 + u16::from(number));
            let address = Ipv4Addr::new(10, 0, 0, 1 + number);
            let carried = tunneled & (1 << (number - 1)) != 0;
            let control = worker.take_seat_control(seat, now).unwrap();
            // co11: a carried seat's transport address is the carrier's tuple, not the guest's.
            let transport = if carried && direct.is_some() { CARRIER } else { socket };
            if carried && direct.is_some_and(|direct| direct.silent) {
                room.apart.extend([(socket, room.host_socket), (room.host_socket, socket)]);
            }
            let id = if carried {
                room.hub.seated_tunneled(seat.get(), transport, address, control, Some(TUNNELED_HINT)).unwrap()
            } else {
                room.hub.seated(seat.get(), socket, address, control).unwrap()
            };
            room.seats.push(seat.get());
            sessions.push((seat.get(), peer, admitted.take_seat_session()));
            let mut pairs = Pairs::new(admitted.take_member_control().unwrap());
            if carried { pairs.set_tunneled(); } else { pairs.set_host(room.host_socket); }
            // co11/R6: the creator's room endpoints from the room record this guest searched, in
            // record order: its socket, then a second endpoint that never answers.
            if carried && direct.is_some() { pairs.set_creator_room([Some(room.host_socket), Some(RECORD_SECOND), None, None]); }
            room.members.push(Member { id, socket, room: address, pairs, got: Vec::new() });
            room.announce();
        }
        assert_eq!(room.hub.enrolled(), usize::from(guests));
        for (index, member) in room.members.iter().enumerate() {
            assert_eq!(member.pairs.control.room_routing(), routing & (1 << index) != 0);
        }
        room.now = room.now.max(now);
        // The host's own background certification of the four voters, on each seat's control.
        let (mut wire, mut plain, mut scratch) = (vec![0; AUTHORITY_FRAME], vec![0; AUTHORITY_FRAME], vec![0; AUTHORITY_FRAME]);
        for _ in 0..40 {
            let now = room.now;
            worker.poll_certification(&mut chair, now);
            for at in 0..room.members.len() {
                let id = room.members[at].id;
                let (seed, hub, member) = (&mut room.seed, &mut room.hub, &mut room.members[at]);
                let control = &mut hub.seats.iter_mut().find(|seat| seat.member == id).unwrap().control;
                let mut queued = Vec::new();
                worker.send_certification(control, None, now, &mut wire, &mut plain, &mut scratch, |frame| {
                    queued.push(frame.to_vec());
                    true
                });
                let mut sent = Vec::new();
                for frame in queued {
                    member.pairs.control(&frame, member.room, now, &mut |bytes| { fill(seed, bytes); true }, &mut |path, frame| { sent.push(wire_of(path, frame)); true }).unwrap();
                }
                member.pairs.tick(now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
                let mut rest = Vec::new();
                for wire_frame in sent {
                    match wire_frame {
                        Wire::Host(frame) if frame.starts_with(b"EDMI\x01\x0b") => { worker.receive_certification(control, None, now, &frame, &mut scratch); }
                        other => rest.push(other),
                    }
                }
                room.deliver(at, rest);
            }
            room.now += 1;
            if worker.current_certification().is_some_and(|live| live.voters().count() == usize::from(guests) + 1) { break; }
        }
        assert_eq!(worker.current_certification().map(|live| live.voters().count()), Some(usize::from(guests) + 1));
        room.secure = Some(Box::new(Secure { worker, chair, started, _time: time, sessions, sent }));
        room
    }
}

#[test]
fn persistent_host_reopens_twice_with_the_same_socket_and_seats() {
    use eden_mainline_adapter::secure::{Availability, CodeDisplay};

    for guests in [0, 2] {
        let mut room = Room::secure_apart(guests, &[]);
        let worker = &mut room.secure.as_mut().unwrap().worker;
        let bound = worker.bound();
        let roster = worker.roster_generation();
        assert!(matches!(worker.code_display(), CodeDisplay::Current { .. }));
        let mut seed = 99;
        let mut entropy = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) };
        for now in [600_100, 1_200_200] {
            let utc = UTC + now / 1_000;
            worker.tick(utc, now, &mut entropy).unwrap();
            assert_eq!(worker.availability(now), Availability::Expired);
            assert!(crate::p2p::admission::keep_expired(true, guests > 0, guests > 0));
            assert!(crate::p2p::admission::key_work_due(true, now, 0));
            let work = worker.begin_reopen(utc, now, &mut entropy).unwrap().unwrap();
            assert!(worker.finish_reopen(work.run(), utc, now, &mut entropy).unwrap());
            assert_eq!(worker.availability(now), Availability::Open);
            assert_eq!(worker.occupancy(now).unwrap().members, guests + 1);
            assert_eq!(worker.bound(), bound);
            assert_eq!(worker.roster_generation(), roster);
            assert!(matches!(worker.code_display(), CodeDisplay::Refreshing), "show the code only after its own ACK");
        }
    }
}

/// The secure room with B–D relayed through C and a planned hand-over to B frozen and
/// prepared by the host: every member holds the attempt's voter roster, state and Prepare.
fn prepared_room() -> (Room, Attempt) {
    let mut room = relay_through_c(give_up_direct(Room::secure()));
    let roster = room.members[B].pairs.roster.unwrap();
    let graph = Reachability::new(&roster, [0; 8], 1 << index(&room, B)).unwrap();
    let attempt = prepare_room(&mut room, roster, graph);
    assert_eq!(attempt.plan().candidate, room.members[B].id);
    (room, attempt)
}

fn prepare_room(room: &mut Room, roster: Roster, graph: Reachability) -> Attempt {
    let now = room.now;
    let Secure { worker, chair, .. } = room.secure.as_deref_mut().unwrap();
    let live = copy_of(worker.current_certification().unwrap()).unwrap();
    let creator = chair.identity().member;
    let survivors = crate::p2p::authority::without(&live, &creator).unwrap();
    let nonce = [0x5a; 16];
    assert!(worker.freeze_planned(Manifest::freeze_anchor(nonce), now));
    let mut wire = vec![0; AUTHORITY_FRAME];
    // Every voter roster before any state: the host seals no roster once a state exists.
    let mut frames: Vec<Vec<Vec<u8>>> = vec![Vec::new(); room.members.len()];
    for seal_state in [false, true] {
        for (member, sealed) in room.members.iter().zip(&mut frames) {
            let control = &mut room.hub.seats.iter_mut().find(|seat| seat.member == member.id).unwrap().control;
            let n = if seal_state { worker.seal_live_migration(control, UTC * 1000 + now, now, &mut wire) } else { worker.seal_planned_voter_roster(control, &live, chair, now, &mut wire) };
            sealed.push(wire[..n.unwrap()].to_vec());
        }
    }
    // The chair's own registration of the attempt's cohort; already held is as good.
    let _ = chair.register_planned(&live);
    let grant = room.hub.seats[0].control.grant();
    let collection = Collection { room: grant.room, term: grant.coordinator_generation, roster_generation: roster.generation(), nonce };
    let manifest = worker.seal_frozen_manifest(collection, [&live, &live, &survivors], &roster, graph, 0).unwrap();
    let plan = manifest.plan(&live, &survivors).unwrap();
    let preparation = Preparation::from_bytes(*worker.prepare_planned(&plan, chair, now).unwrap().as_bytes());
    let mut body = vec![0; PREPARE_MESSAGE_BYTES];
    manifest.encode(&preparation, &mut body).unwrap();
    let mut message = vec![0; crate::p2p::authority::MESSAGE_MAX];
    let n = Message::encode(PLANNED_PREPARE, &body, &mut message).unwrap();
    for (at, mut sealed) in frames.into_iter().enumerate() {
        let id = room.members[at].id;
        let control = &mut room.hub.seats.iter_mut().find(|seat| seat.member == id).unwrap().control;
        let size = control.seal_authority_message(&message[..n], &mut wire).unwrap();
        sealed.push(wire[..size].to_vec());
        let (seed, member) = (&mut room.seed, &mut room.members[at]);
        for frame in sealed {
            // What the members answer (Installed and the like) is the hand-over's, not here.
            member.pairs.control(&frame, member.room, now, &mut |bytes| { fill(seed, bytes); true }, &mut |_, _| true).unwrap();
        }
        assert!(member.pairs.succession.as_ref().is_some_and(|succession| succession.plan.is_some()), "member {at} holds the plan");
    }
    Attempt { manifest, live, survivors, preparation }
}

/// Install the retained links of a room of any size: the member at `host` takes the room and
/// every other member follows it, each replacing its old control (Ruling 1088: the pair of
/// two followers is the one that lives on; a follower's pair with `host` ends, N9).
pub(super) fn install_followers(room: &mut Room, host: usize) {
    let roster = room.members[0].pairs.roster.unwrap();
    let graph = Reachability::new(&roster, [0; 8], 1 << index(room, host)).unwrap();
    let attempt = prepare_room(room, roster, graph);
    let plan = attempt.plan();
    assert_eq!(plan.candidate, room.members[host].id);
    let followers: Vec<usize> = (0..room.members.len()).filter(|at| *at != host).collect();
    let everyone: Vec<usize> = std::iter::once(host).chain(followers.iter().copied()).collect();

    let mut plain = vec![0; AUTHORITY_FRAME];
    let mut wire = vec![0; AUTHORITY_FRAME];
    let Secure { worker, chair, .. } = room.secure.as_deref_mut().unwrap();
    let mut installed = worker.planned_survivors(&plan, chair, room.now).unwrap();
    for _ in 0..12 {
        room.standby_pass(None);
        if room.members.iter().all(|member| member.pairs.succession.as_deref().unwrap().stage.as_deref().unwrap().confirmed()) { break; }
        room.now += 1;
    }
    for &at in &everyone {
        let frames = room.succeed(at);
        let id = room.members[at].id;
        let control = &mut room.hub.seats.iter_mut().find(|seat| seat.member == id).unwrap().control;
        assert!(frames.iter().any(|frame| matches!(frame, Wire::Host(frame)
            if control.accept_installed_survivor(frame, &mut installed, &mut plain))));
    }
    let Secure { worker, chair, .. } = room.secure.as_deref_mut().unwrap();
    let retirement = Retirement::from_bytes(*worker.retire_planned_ready(&plan, chair, room.now, &installed).unwrap().as_bytes());
    let n = Message::encode(PLANNED_RETIRE, retirement.as_bytes(), &mut plain).unwrap();
    for &at in &everyone {
        let id = room.members[at].id;
        let control = &mut room.hub.seats.iter_mut().find(|seat| seat.member == id).unwrap().control;
        let size = control.seal_authority_message(&plain[..n], &mut wire).unwrap();
        hand_frame(room, at, &wire[..size]);
        assert!(room.succession(at).retired);
    }
    // The old and new electorates both have a majority in these ballots.
    let transition = RosterTransition::new(&attempt.live, &attempt.survivors).unwrap();
    let votes = room.members.iter_mut().map(|member| {
        member.pairs.elector.as_deref_mut().unwrap().voter_mut().vote_transition(&transition, room.now).unwrap()
    }).collect::<Vec<_>>();
    let joint = transition.commit(&votes, &votes).unwrap();
    for member in &mut room.members {
        let elector = member.pairs.elector.as_deref_mut().unwrap();
        assert!(elector.voter_mut().install_transition(joint));
        elector.adopt(copy_of(&attempt.survivors).unwrap());
        member.pairs.succession.as_deref_mut().unwrap().installed = Some(room.now);
    }
    for &at in everyone.iter().chain([host].iter()) {
        let sent = room.succeed(at);
        room.deliver(at, sent);
    }
    let utc_ms = UTC * 1000 + room.now;
    assert!(matches!(room.members[host].pairs.succession(room.now, utc_ms), Some(Role::Host { .. })));
    let mut sent = Vec::new();
    assert!(room.members[host].pairs.report(&mut |path, frame| { sent.push(wire_of(path, frame)); true }));
    room.deliver(host, sent);
    for &follower in &followers {
        let sent = room.succeed(follower);
        room.deliver(follower, sent);
        let pairs = &mut room.members[follower].pairs;
        let map = pairs.map.clone();
        assert!(matches!(pairs.succession(room.now, utc_ms), Some(Role::Guest { .. })));
        // The test transport keeps the same game addresses.
        pairs.map = map;
    }
}

/// A host control frame for the member at `at`, and everything sent in answer.
fn hand_frame(room: &mut Room, at: usize, frame: &[u8]) {
    let (now, seed, member, mut sent) = (room.now, &mut room.seed, &mut room.members[at], Vec::new());
    member.pairs.control(frame, member.room, now, &mut |bytes| { fill(seed, bytes); true }, &mut |path, frame| { sent.push(wire_of(path, frame)); true }).unwrap();
    room.deliver(at, sent);
}

/// The creator's standby grant for B–D through C (the core's own grant), sealed on the
/// controls of B, D and C in that order; not yet delivered.
fn standby_frames(room: &mut Room, attempt: &Attempt) -> (Box<participant::standby::Held>, Vec<(usize, Vec<u8>)>) {
    let standby = attempt.standby(room).expect("the host's permission");
    let ids: Vec<Id> = room.members.iter().map(|member| member.id).collect();
    let held = coordinator_mut(room).allocate_standby(standby, &ids[B], &ids, &mut noise).expect("a standby grant");
    let mut frames = Vec::new();
    for at in [B, D, C] {
        let mut out = vec![0; RELAY_GRANT_BYTES];
        let control = &mut room.hub.seats.iter_mut().find(|seat| seat.member == ids[at]).unwrap().control;
        let n = room.hub.participant.as_deref().unwrap().coordinator.as_deref().unwrap().seal_standby(&held, control, &mut out).unwrap();
        frames.push((at, out[..n].to_vec()));
    }
    (held, frames)
}

/// The standby nonce the member at `at` holds as an endpoint (slot 1), or as the relay.
fn standby_nonce(room: &Room, at: usize) -> Option<Nonce> {
    let party = room.members[at].pairs.participant.as_deref()?;
    if at == C { return party.forwarded()[1].map(|(nonce, _)| nonce); }
    Some(party.nonces()[1]).filter(|nonce| *nonce != [0; 16])
}

/// The current grant's nonce at `at` (slot 0 as an endpoint, the current slot as the relay).
fn current_nonce(room: &Room, at: usize) -> Option<Nonce> {
    let party = room.members[at].pairs.participant.as_deref()?;
    if at == C { return party.forwarded()[0].map(|(nonce, _)| nonce); }
    Some(party.nonces()[0]).filter(|nonce| *nonce != [0; 16])
}

/// Part B: each member builds the standby from its own state and plan and installs it in
/// slot 1 (B, D) and the forwarder's standby slot (C); slot 0 keeps carrying. The same grant
/// again changes nothing.
#[test]
fn a_standby_grant_is_installed_beside_the_active_route_on_all_three() {
    let (mut room, attempt) = prepared_room();
    let current: Vec<_> = [B, C, D].iter().map(|&at| current_nonce(&room, at)).collect();
    let (_held, frames) = standby_frames(&mut room, &attempt);
    for (at, frame) in &frames { hand_frame(&mut room, *at, frame); }
    let standby = standby_nonce(&room, B).expect("B's standby carrier");
    assert_eq!(standby_nonce(&room, D), Some(standby));
    assert_eq!(standby_nonce(&room, C), Some(standby), "the relay's standby slot");
    assert_eq!([B, C, D].iter().map(|&at| current_nonce(&room, at)).collect::<Vec<_>>(), current, "slot 0 untouched");
    assert!(current[0].is_some_and(|nonce| nonce != standby));
    assert!(through_c(&mut room, b"beside the standby"), "the active grant carries on");
    // The same grant again: nothing changes.
    for (at, frame) in &frames { hand_frame(&mut room, *at, frame); }
    assert!([B, C, D].iter().all(|&at| standby_nonce(&room, at) == Some(standby)));
    assert!(through_c(&mut room, b"after the duplicate"));
    // Once the pair's probe is due, the standby path proves through C on both ends while
    // gameplay each way stays on the active grant. The acknowledgements so far go back first
    // (each member's worker pass, then the relay turns), as they would before that much time.
    room.pass();
    pump(&mut room);
    room.now += PROBE_EVERY_MS;
    assert!(through_c(&mut room, b"while the standby proves"));
    assert!([B, D].iter().all(|&at| standby_proved(&mut room, at)), "slot 1 proved through C");
    assert_eq!([B, C, D].iter().map(|&at| current_nonce(&room, at)).collect::<Vec<_>>(), current);
}

/// Whether the standby carrier (slot 1) of the endpoint at `at` is proved.
fn standby_proved(room: &mut Room, at: usize) -> bool {
    room.members[at].pairs.participant.as_deref_mut().and_then(|party| party.carrier(1)).is_some_and(|carrier| carrier.proved())
}

/// Part B: the relay's row goes Off between the grant and its arrival. While a hand-over is
/// under way a member's consent intent waits (it is said again on the successor's control
/// only once this member followed it, step S8c), so no new snapshot reaches anyone: B and D still hold the current authenticated
/// snapshot, which allows C, and the core opens their standby against it (`Installed::decode`
/// matches the scope to the member's own snapshot). C, its forwarder Off, installs nothing,
/// so the standby path never proves and carries nothing.
#[test]
fn a_standby_through_a_relay_that_stopped_consenting_is_not_installed_on_the_relay_and_never_proves() {
    let (mut room, attempt) = prepared_room();
    let (_held, frames) = standby_frames(&mut room, &attempt);
    let snapshot = room.members[B].pairs.participant.as_deref().unwrap().consent();
    room.members[C].pairs.relay_consent(false);
    let (offered, taken) = room.relay_turn(C, true);
    assert!(offered.is_empty(), "the intent waits for the hand-over");
    room.deliver(C, taken);
    room.announce();
    assert!([B, D].iter().all(|&at| room.members[at].pairs.participant.as_deref().unwrap().consent() == snapshot));
    for (at, frame) in &frames { hand_frame(&mut room, *at, frame); }
    assert_eq!(standby_nonce(&room, C), None, "the relay holds no standby");
    assert!(standby_nonce(&room, B).is_some() && standby_nonce(&room, B) == standby_nonce(&room, D));
    room.now += PROBE_EVERY_MS;
    pump(&mut room);
    assert!([B, D].iter().all(|&at| !standby_proved(&mut room, at)), "no standby path without the relay");
}

/// Part B with part 4: the cancel's release notice reaches all three, slot 1 is cleared on
/// both endpoints and the relay, and the active grant keeps carrying.
#[test]
fn a_cancelled_standby_is_cleared_on_all_three_and_the_active_route_carries_on() {
    let (mut room, attempt) = prepared_room();
    let current: Vec<_> = [B, C, D].iter().map(|&at| current_nonce(&room, at)).collect();
    let (held, frames) = standby_frames(&mut room, &attempt);
    for (at, frame) in &frames { hand_frame(&mut room, *at, frame); }
    let mut held = held;
    for bit in [1, 2, participant::allocate::RELAY_BIT] { held.told(bit); }
    let before: Vec<u32> = room.members.iter().map(|member| member.pairs.released()).collect();
    assert!(coordinator_mut(&mut room).cancel_standby(&held));
    room.announce();
    assert!([B, C, D].iter().all(|&at| standby_nonce(&room, at).is_none()), "slot 1 cleared everywhere");
    let after: Vec<u32> = room.members.iter().map(|member| member.pairs.released()).collect();
    assert!(before.iter().zip(&after).all(|(before, after)| after - before == 1), "one notice each: {before:?} -> {after:?}");
    assert_eq!([B, C, D].iter().map(|&at| current_nonce(&room, at)).collect::<Vec<_>>(), current);
    assert!(through_c(&mut room, b"after the cancel"));
}

/// Part A: the host's real `Standby` is for the scope of the room's own pool. The creator's
/// coordinator grants B–D a standby through C beside the active grant, sealed for all three,
/// and each member verifies the same permission from its own state and plan.
#[test]
fn the_secure_room_grants_a_real_standby_beside_the_active_route() {
    let (mut room, attempt) = prepared_room();
    let standby = attempt.standby(&mut room).expect("the host's permission");
    let ids: Vec<Id> = room.members.iter().map(|member| member.id).collect();
    for member in &room.members {
        let state = member.pairs.state.as_deref().expect("the attempt's state");
        assert!(Standby::verify(state, &attempt.plan(), &attempt.preparation).is_some());
    }
    let held = coordinator_mut(&mut room).allocate_standby(standby, &ids[B], &ids, &mut noise).expect("a standby grant");
    let mut out = vec![0; RELAY_GRANT_BYTES];
    for id in ids {
        let control = &mut room.hub.seats.iter_mut().find(|seat| seat.member == id).unwrap().control;
        assert_eq!(room.hub.participant.as_deref().unwrap().coordinator.as_deref().unwrap().seal_standby(&held, control, &mut out), Some(RELAY_GRANT_BYTES));
    }
    assert!(through_c(&mut room, b"beside the standby"), "the active grant carries on");
}

#[test]
fn expiry_without_a_notice_forgets_only_the_standby_on_all_three() {
    let (mut room, attempt) = prepared_room();
    let current = [B, C, D].map(|at| current_nonce(&room, at));
    let (_held, frames) = standby_frames(&mut room, &attempt);
    for (at, frame) in &frames { hand_frame(&mut room, *at, frame); }
    assert!([B, C, D].iter().all(|&at| standby_nonce(&room, at).is_some()));
    // No Abort or EDMI 16. Expire the local attempts, without advancing
    // the rest of the fixture's network clock past the active ACK window.
    for at in [B, C, D] {
        let pairs = &mut room.members[at].pairs;
        let expiry = pairs.succession.as_ref().unwrap().since + HAND_OVER_MS + 1;
        assert!(pairs.lapsed(expiry).is_none());
        assert!(pairs.succession.is_none());
    }
    assert!([B, C, D].iter().all(|&at| standby_nonce(&room, at).is_none()));
    assert_eq!([B, C, D].map(|at| current_nonce(&room, at)), current);
    assert!(through_c(&mut room, b"current after local expiry"));
}

#[test]
fn a_proved_standby_never_substitutes_for_a_missing_gameplay_carrier() {
    let (mut room, attempt) = prepared_room();
    let (_held, frames) = standby_frames(&mut room, &attempt);
    for (at, frame) in &frames { hand_frame(&mut room, *at, frame); }
    room.pass();
    pump(&mut room);
    room.now += PROBE_EVERY_MS;
    pump(&mut room);
    assert!(standby_proved(&mut room, B));
    let far = room.members[D].id;
    let party = room.members[B].pairs.participant.as_deref_mut().unwrap();
    assert_eq!(party.carrying(&far), Some(0));
    participant::Carrier::invalidate(party.carrier(0).unwrap());
    assert_eq!(party.carrying(&far), None);
    let before = room.forwarded;
    let packet = room.packet(B, D, b"host while awaiting promotion");
    assert!(room.send(B, &packet));
    assert_eq!(room.forwarded, before + 1);
    assert_eq!(room.members[D].got.last(), Some(&packet));
    assert!(standby_proved(&mut room, B));
}

/// Part 3 setup: the standby grant installed on B, D and C and its path proved through C on
/// both ends, gameplay each way on the active grant meanwhile (as in the install test).
fn proved_standby(room: &mut Room, attempt: &Attempt) {
    let (_held, frames) = standby_frames(room, attempt);
    for (at, frame) in &frames { hand_frame(room, *at, frame); }
    room.pass();
    pump(room);
    room.now += PROBE_EVERY_MS;
    assert!(through_c(room, b"while the standby proves"));
    assert!([B, D].iter().all(|&at| standby_proved(room, at)), "slot 1 proved through C");
}

/// The stage of the member at `at`, if it has one.
fn stage_of(room: &Room, at: usize) -> Option<&Stage> {
    room.members[at].pairs.succession.as_deref()?.stage.as_deref()
}

/// The member at `at`: its shadow leg to the member at `far` saw Ready both ways, and their
/// pair drained at this end.
fn ready_and_drained(room: &Room, at: usize, far: usize) -> bool {
    let far = room.members[far].id;
    let leg = stage_of(room, at).and_then(|stage| stage.leg(&far)).is_some_and(|leg| leg.confirmed(ShadowPhase::Ready));
    leg && room.members[at].pairs.links.iter().any(|link| link.member == far && link.session.handover_drained())
}

/// One probe interval: every member's worker pass (acknowledgements back on the active
/// grant), the relay turns and C's forwarding, then the clock.
fn interval(room: &mut Room) {
    room.pass();
    pump(room);
    room.now += PROBE_EVERY_MS;
}

#[test]
fn standby_backpressure_spends_the_turn_but_keeps_the_sealed_drain() {
    let (mut room, attempt) = prepared_room();
    proved_standby(&mut room, &attempt);
    let far = room.members[D].id;
    let now = room.now + PROBE_EVERY_MS;
    let pairs = &mut room.members[B].pairs;
    pairs.restage(now);
    let stage = |pairs: &Pairs| pairs.succession.as_deref().unwrap().stage.as_deref().unwrap().draining(&far);
    assert!(!stage(pairs));
    assert!(!pairs.standby(&far, &[retain::DRAIN]));
    assert!(!staged_heard(&mut pairs.links, &mut pairs.succession, &mut pairs.declined, &far, &[0], true));
    assert!(!stage(pairs), "wrong carrier or invalid length started a drain");

    let mut offers = 0;
    pairs.via_turn(now, &mut |_, _| { offers += 1; false });
    assert_eq!(offers, 1);
    let pending = |pairs: &Pairs| {
        let mut bytes = [0; retain::CARRIED];
        let n = pairs.succession.as_deref().unwrap().stage.as_deref().unwrap().via_next(&far, &mut bytes)?;
        Some(bytes[..n].to_vec())
    };
    let first = pending(pairs).unwrap();
    for at in [now, now + PROBE_EVERY_MS - 1] {
        pairs.via_turn(at, &mut |_, _| panic!("retried before the next probe interval"));
    }
    assert_eq!(pending(pairs), Some(first));
    pairs.via_turn(now + PROBE_EVERY_MS, &mut |_, _| { offers += 1; true });
    assert_eq!(offers, 2);
    assert!(pending(pairs).is_none());
}

/// Part 3: once the B–D standby path has proved, B (the candidate) and D (it follows) make
/// their shadow leg on it, and the leg's Ready and their pair's drain go through C as bare
/// Control frames, one per leg per probe interval. Gameplay sent both ways just before the
/// drain began is delivered through C on the active grant and drained across; nothing goes
/// via the host. (During a drain the core holds the pair's new data by design.)
#[test]
fn the_relayed_pairs_shadow_leg_completes_through_c_with_nothing_via_the_host() {
    let (mut room, attempt) = prepared_room();
    assert!([B, D].iter().all(|&at| stage_of(&room, at).is_none()), "no direct route for the B–D leg at the Prepare");
    let current: Vec<_> = [B, C, D].iter().map(|&at| current_nonce(&room, at)).collect();
    proved_standby(&mut room, &attempt);
    let forwarded = room.forwarded;
    let (to_d, to_b) = (room.packet(B, D, b"in flight to D"), room.packet(D, B, b"in flight to B"));
    assert!(room.send(B, &to_d) && room.send(D, &to_b));
    // Delivered through C, then the acknowledgements come back, before any time passes.
    pump(&mut room);
    room.pass();
    pump(&mut room);
    for _ in 0..16 {
        interval(&mut room);
        if ready_and_drained(&room, B, D) && ready_and_drained(&room, D, B) { break; }
    }
    assert!(ready_and_drained(&room, B, D) && ready_and_drained(&room, D, B), "the shadow exchange completed through C");
    assert_eq!(room.members[D].got.last(), Some(&to_d));
    assert_eq!(room.members[B].got.last(), Some(&to_b));
    assert_eq!(room.forwarded, forwarded, "nothing via the host");
    assert!([B, D].iter().all(|&at| standby_proved(&mut room, at)));
    assert_eq!([B, C, D].iter().map(|&at| current_nonce(&room, at)).collect::<Vec<_>>(), current, "slot 0 untouched");
}

/// Part 3 with the creator's Abort after the relayed leg began: every stage goes back to the
/// old term, the standby is forgotten, and the active grant carries both ways again.
#[test]
fn a_cancelled_hand_over_over_the_standby_path_leaves_the_active_route_carrying() {
    let (mut room, attempt) = prepared_room();
    let current: Vec<_> = [B, C, D].iter().map(|&at| current_nonce(&room, at)).collect();
    proved_standby(&mut room, &attempt);
    for _ in 0..3 { interval(&mut room); }
    let far = room.members[D].id;
    assert!(stage_of(&room, B).is_some_and(|stage| stage.draining(&far)), "the relayed pair began");
    let digest = room.members[B].pairs.succession.as_deref().unwrap().plan.as_deref().unwrap().manifest;
    for at in [B, C, D] {
        let id = room.members[at].id;
        let mut out = vec![0; AUTHORITY_FRAME];
        let control = &mut room.hub.seats.iter_mut().find(|seat| seat.member == id).unwrap().control;
        let n = abort_frame(control, &[0x5a; 16], &digest, &mut out).expect("the creator's Abort");
        hand_frame(&mut room, at, &out[..n]);
    }
    assert!([B, C, D].iter().all(|&at| stage_of(&room, at).is_none()), "every stage cancelled");
    assert!([B, C, D].iter().all(|&at| standby_nonce(&room, at).is_none()), "the standby forgotten");
    assert_eq!([B, C, D].iter().map(|&at| current_nonce(&room, at)).collect::<Vec<_>>(), current);
    room.pass();
    pump(&mut room);
    assert!(through_c(&mut room, b"after the cancel"), "the active grant carries, nothing via the host");
}

/// The open design gap (session 74 item 2), kept safe and not closed by S8c: D reaches the
/// candidate B only through C, so D has no standby host, and its pair with C (two members that
/// follow, drained through the candidate's standby hub) has no carrier. D's relayed leg to B
/// completes, its stage never confirms, so it never reports Installed. At the attempt's end
/// (each member's own expiry here; the creator's deadline cancel is not driven by this
/// fixture) every stage cancels, the standby goes and the active grant carries on: the room
/// is kept, nobody follows and nothing is promoted.
#[test]
fn a_follower_reaching_the_candidate_only_through_the_relay_never_confirms_and_the_room_is_kept() {
    let (mut room, attempt) = prepared_room();
    let current = [B, C, D].map(|at| current_nonce(&room, at));
    proved_standby(&mut room, &attempt);
    for _ in 0..16 {
        interval(&mut room);
        if ready_and_drained(&room, B, D) && ready_and_drained(&room, D, B) { break; }
    }
    assert!(ready_and_drained(&room, B, D) && ready_and_drained(&room, D, B), "the relayed leg completed");
    for _ in 0..8 { interval(&mut room); }
    let c = room.members[C].id;
    let stage = stage_of(&room, D).expect("D's stage");
    assert_eq!(stage.peers().count(), 0, "no standby host for D");
    assert!(!stage.confirmed(), "D never confirms");
    assert!(!room.members[D].pairs.links.iter().any(|link| link.member == c && link.session.handover_drained()), "D–C has no carrier");
    for at in [B, C, D] {
        let pairs = &mut room.members[at].pairs;
        let expiry = pairs.succession.as_ref().unwrap().since + HAND_OVER_MS + 1;
        assert!(pairs.lapsed(expiry).is_none());
        assert!(pairs.succession.is_none());
    }
    assert!([B, C, D].iter().all(|&at| standby_nonce(&room, at).is_none()), "the standby forgotten");
    assert_eq!([B, C, D].map(|at| current_nonce(&room, at)), current);
    room.pass();
    pump(&mut room);
    assert!(through_c(&mut room, b"the room kept"), "the active grant carries, nothing via the host");
}

/// Part 3: a standby path that never proved (its relay's row went Off during the hand-over,
/// session 73) is never used: B and D make no leg on it and send nothing there.
#[test]
fn an_unproved_standby_is_never_used_for_the_shadow_leg() {
    let (mut room, attempt) = prepared_room();
    let (_held, frames) = standby_frames(&mut room, &attempt);
    room.members[C].pairs.relay_consent(false);
    let (_, taken) = room.relay_turn(C, true);
    room.deliver(C, taken);
    room.announce();
    for (at, frame) in &frames { hand_frame(&mut room, *at, frame); }
    assert!(standby_nonce(&room, B).is_some() && standby_nonce(&room, D).is_some());
    for _ in 0..6 { interval(&mut room); }
    assert!([B, D].iter().all(|&at| !standby_proved(&mut room, at)));
    assert!([B, D].iter().all(|&at| stage_of(&room, at).is_none()), "no leg on an unproved path");
    assert!([B, D].iter().all(|&at| !room.members[at].pairs.succession.as_deref().unwrap().restaged));
}
