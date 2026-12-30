use super::super::{
    admission_tunnel::INNER_MAX,
    admission_wire::{FLIGHT_KIND, ROUTE_KIND},
    member_control::{MemberControl, Roster},
    relay::{AllocationPool, RelayForwarder, RelayLegSample, RelayRouteEvidence, ROUTE_REPORT_V2_BYTES},
    SeatId, ADMISSION_DATAGRAM_MAX, ADMISSION_WIRE_MAX,
};
use super::*;

const WALL: u64 = 37_800;
const NEXT_JOIN: u64 = 200;
const ATTACH_CHALLENGE: [u8; 16] = [8; 16];
const ATTACH_FIELDS: &[u8] = b"room admission fixture";

fn worker(side: Side, now: u64, draw: u8, admission: bool) -> Box<SecureRendezvous> {
    worker_with_code(side, now, draw, admission, [b'1'; 8])
}

fn worker_with_code(
    side: Side, now: u64, draw: u8, admission: bool, code: [u8; 8],
) -> Box<SecureRendezvous> {
    let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    let dht = Rendezvous(crate::room::Room::new(bind, &[], false).unwrap());
    let code = RoomCode::parse(code).unwrap();
    let wall = WALL + now / 1_000;
    let mut clock = WorkerClock::new(now);
    clock.fixed = Some(now);
    let mut entropy = |bytes: &mut [u8]| {
        bytes.fill(draw);
        Ok(())
    };
    if matches!(side, Side::Host) {
        let mut creator =
            SecureRendezvous::new_host(dht, 4, code, None, wall, now, &mut entropy).unwrap();
        assert!(creator.enable_room_routing());
        assert!(creator.enable_creator_links(true));
        assert!(creator.enable_local_endpoint_reports());
        assert!(creator.enable_member_admission(admission));
        creator.clock = clock;
        creator
            .dht
            .0
            .fixture_ack(creator.routes.main.into(), creator.generation);
        creator.tick(wall, now, &mut entropy).unwrap();
        creator
    } else {
        let mut guest =
            SecureRendezvous::new_timed(dht, side, code, None, wall, clock, &mut entropy).unwrap();
        assert!(guest.enable_room_routing());
        assert!(guest.enable_creator_links(true));
        assert!(guest.enable_member_admission(admission));
        guest
    }
}

#[test]
fn enabling_member_lookup_reports_a_full_target_table() {
    let mut guest = worker(Side::Guest, 0, 0x53, false);
    let generation = guest.generation;
    let last = (0..=u8::MAX)
        .find(|value| !guest.dht.lookup([*value; 20], generation));
    assert!(last.is_some());
    assert!(!guest.enable_member_admission(true));
    assert!(!guest.member_admission);
}
fn turn(worker: &mut SecureRendezvous, now: u64, draw: u8) {
    worker.clock.fixed = Some(now);
    worker
        .tick(WALL + now / 1_000, now, &mut |bytes: &mut [u8]| {
            bytes.fill(draw);
            Ok(())
        })
        .unwrap();
}

struct Admitted {
    seat: SeatId,
    // Keep both authenticated control owners alive for the duration of the
    // next visit, including the stale-offer case after releasing this seat.
    creator_control: Box<MemberControl>,
    member_control: Box<MemberControl>,
}

fn attach(
    creator: &mut SecureRendezvous,
    joiner: &mut SecureRendezvous,
    now: u64,
) -> Option<Admitted> {
    // A persistent creator exposes an attachment, never a socket handoff.
    // The guest's proof below checks that this seat owns the same session.
    let mut guest = joiner.take_handoff()?.authenticated;
    let attachment = creator.next_attachment().expect("creator issued a seat");
    let proof = guest
        .attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS)
        .unwrap();
    assert!(creator.verify_attach(
        attachment.seat,
        attachment.peer,
        now,
        &ATTACH_CHALLENGE,
        ATTACH_FIELDS,
        &proof,
    ));
    assert!(creator.attached(attachment.seat, now));

    let creator_control = creator.take_seat_control(attachment.seat, now).unwrap();
    let guest_control = guest.take_member_control().unwrap();
    assert_eq!(creator_control.grant().member, guest_control.grant().member);
    Some(Admitted {
        seat: attachment.seat,
        creator_control,
        member_control: guest_control,
    })
}

fn first_member(creator: &mut SecureRendezvous) -> (Box<SecureRendezvous>, Admitted) {
    first_member_at(creator, 0)
}

fn first_member_at(creator: &mut SecureRendezvous, worker_start: u64) -> (Box<SecureRendezvous>, Admitted) {
    let mut member = worker(Side::Guest, worker_start, 0x31, creator.member_admission);
    member.offer(creator.bound(), EpochWindow::at(WALL + worker_start / 1_000).current, worker_start + 1);
    for now in worker_start + 1..worker_start + NEXT_JOIN {
        turn(&mut member, now, 0x31);
        turn(creator, now, 0x91);
        if let Some(admitted) = attach(creator, &mut member, now) {
            assert!(creator.seat_live(admitted.seat, now));
            return (member, admitted);
        }
    }
    panic!("direct control member did not admit");
}

fn visit(
    creator: &mut SecureRendezvous,
    member: &mut SecureRendezvous,
    offered: SocketAddrV4,
) -> Option<Admitted> {
    let mut joiner = worker(Side::Guest, NEXT_JOIN, 0x53, false);
    // Only the offered actor is reachable from the joiner. Use a scripted
    // discovery result; the creator and both workers have no DHT bootstrap.
    joiner.offer(offered, EpochWindow::at(WALL).current, NEXT_JOIN);
    for now in (NEXT_JOIN..NEXT_JOIN + JOIN_WINDOW_MS).step_by(10) {
        turn(&mut joiner, now, 0x53);
        turn(member, now, 0x31);
        // The fixture gives each visit distinct creator entropy for its
        // assigned member identity, as the ordinary worker does.
        turn(creator, now, 0x93);
        if let Some(admitted) = attach(creator, &mut joiner, now) {
            return Some(admitted);
        }
    }
    None
}

#[test]
fn a_second_guest_can_attach_directly_while_a_member_is_present() {
    let mut creator = worker(Side::Host, 0, 0x91, false);
    let (mut member, member_seat) = first_member(&mut creator);
    let direct = creator.bound();
    let guest_seat = visit(&mut creator, &mut member, direct).expect("direct application attach");
    assert!(guest_seat.seat != member_seat.seat);
    assert_eq!(
        creator
            .occupancy(NEXT_JOIN + JOIN_WINDOW_MS)
            .unwrap()
            .members,
        3
    );
}

fn next_raw(worker: &mut SecureRendezvous) -> Option<(SocketAddrV4, Vec<u8>)> {
    worker.dht.tick();
    while let Some(event) = worker.dht.next_event() {
        if event.kind == RAW {
            return Some((event.address.unwrap(), event.bytes));
        }
    }
    None
}

fn synchronize_carrier_roster(
    creator: &SecureRendezvous,
    carrier: &mut Admitted,
    joined: Option<[u8; 16]>,
) -> Roster {
    let creator_id = [1; 16];
    let carrier_id = carrier.creator_control.grant().member;
    let mut ids = [[0; 16]; MAX_ROOM_MEMBERS];
    ids[0] = creator_id;
    ids[1] = carrier_id;
    if let Some(joined) = joined {
        ids[2] = joined;
    }
    let member_count = if joined.is_some() { 3 } else { 2 };
    ids[..member_count].sort_unstable();
    let roster = Roster::new(creator.roster_generation().unwrap(), creator_id, ids).unwrap();
    let mut wire = [0; 256];
    let len = carrier
        .creator_control
        .seal_roster(roster, &mut wire)
        .unwrap();
    assert_eq!(
        carrier.member_control.open_roster(&wire[..len]),
        Some(roster)
    );
    roster
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CarriedCase {
    Join,
    QueueRefusesHostShare,
    BadAttach,
    SeparateRouteClocks,
}

#[test]
fn a_guest_can_attach_through_an_admitted_member_when_the_creator_is_unreachable() {
    carried_visit(CarriedCase::Join);
}

#[test]
fn refused_flight_releases_the_reservation_without_detaching_the_carrier() {
    carried_visit(CarriedCase::QueueRefusesHostShare);
}

#[test]
fn a_bad_attach_proof_closes_only_its_uncommitted_route() {
    carried_visit(CarriedCase::BadAttach);
}

#[test]
fn room_routes_use_pool_time_with_live_carried_seats_on_worker_time() {
    carried_visit(CarriedCase::SeparateRouteClocks);
}

fn carried_visit(case: CarriedCase) {
    let separate_clocks = case == CarriedCase::SeparateRouteClocks;
    let worker_start = if separate_clocks { 6 * 60 * 60 * 1_000 } else { 0 };
    let first_join = worker_start + NEXT_JOIN;
    let wall = WALL + worker_start / 1_000;
    let mut creator = worker(Side::Host, worker_start, 0x91, true);
    let (mut member, mut carrier) = first_member_at(&mut creator, worker_start);
    synchronize_carrier_roster(&creator, &mut carrier, None);

    let mut entropy = |bytes: &mut [u8]| {
        bytes.fill(0x92);
        Ok(())
    };
    let id = carrier.member_control.grant().member;
    let mut forwarder = RelayForwarder::new(id);
    assert!(forwarder
        .admission_begin(&mut carrier.member_control, first_join, &mut entropy)
        .unwrap());
    let mut nomination = [0; 196];
    let len = creator
        .admission_nominate(
            carrier.seat,
            &mut carrier.creator_control,
            (wall, first_join),
            &mut nomination,
        )
        .unwrap();
    assert!(forwarder.admission_control(
        &mut carrier.member_control,
        first_join,
        &nomination[..len],
        |_, _| panic!("nomination sent an unsolicited UDP packet"),
    ));

    // Only discovery is scripted. The guest is offered the carrying member,
    // with no creator address or DHT bootstrap. UDP uses the workers' own
    // rendezvous sockets and the authenticated EDMI records stay ordered.
    let member_addr = member.bound();
    let creator_addr = creator.bound();
    let mut joiner = worker(Side::Guest, first_join, 0x53, true);
    assert!(joiner.enable_local_endpoint_reports());
    let guest_addr = joiner.bound();
    joiner.admission_hints = vec![(member_addr, EpochWindow::at(wall).current)];
    let mut received_kinds = Vec::new();
    let mut refused = false;
    let mut joined = None;
    for now in (first_join..first_join + JOIN_WINDOW_MS).step_by(10) {
        turn(&mut joiner, now, 0x53);
        creator.clock.fixed = Some(now);
        if let Some((source, udp)) = next_raw(&mut member) {
            assert!(source == guest_addr);
            let mut sealed = None;
            assert!(forwarder.admission_receive(
                &mut carrier.member_control,
                now,
                (source, &udp),
                |to, wire| to == guest_addr && member.dht.send_raw(to, wire).is_ok(),
                |wire| {
                    sealed = Some(wire.to_vec());
                    true
                },
            ));
            if let Some(sealed) = sealed {
                let mut responses = Vec::new();
                let accepted = creator.admission_control(
                    (carrier.seat, &mut carrier.creator_control),
                    &sealed,
                    (WALL + now / 1_000, now),
                    &mut entropy,
                    |wire| {
                        if !refused && case == CarriedCase::QueueRefusesHostShare
                            && received_kinds.len() == 1 && wire[5] == FLIGHT_KIND
                        {
                            refused = true;
                            return false;
                        }
                        responses.push(wire.to_vec());
                        true
                    },
                ).unwrap();
                assert_eq!(accepted, !refused);
                for response in responses {
                    received_kinds.push(response[5]);
                    assert!(forwarder.admission_control(
                        &mut carrier.member_control,
                        now,
                        &response,
                        |to, wire| to == guest_addr && member.dht.send_raw(to, wire).is_ok(),
                    ));
                }
            }
        }
        if refused {
            break;
        }
        if let Some(handoff) = joiner.take_handoff() {
            joined = Some((now, handoff.authenticated));
            break;
        }
    }
    if case == CarriedCase::QueueRefusesHostShare {
        assert!(refused);
        assert!(joined.is_none());
        assert_eq!(received_kinds, [FLIGHT_KIND, ROUTE_KIND]);
        assert_carrier_and_vacancy(&mut creator, &mut carrier, first_join + JOIN_WINDOW_MS);
        return;
    }
    let (joined_at, mut guest) =
        joined.expect("reachable admitted member carries the creator's authenticated Join");
    assert!(!guest.expects_local_endpoint_report());
    assert_eq!(
        received_kinds,
        [
            FLIGHT_KIND,
            FLIGHT_KIND,
            ROUTE_KIND,
            FLIGHT_KIND,
            FLIGHT_KIND
        ]
    );

    let attach = creator
        .next_carried_attachment(joined_at)
        .expect("typed carried attachment");
    assert!(attach.seat != carrier.seat);
    assert_eq!(attach.visit.carrier, carrier.seat);
    assert!(attach.observed == Some(guest_addr));
    assert!(creator.next_attachment().is_none());
    assert!(!creator.commit_carried(attach.seat, joined_at));

    let mut proof = guest
        .attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS)
        .unwrap();
    if case == CarriedCase::BadAttach {
        proof[0] ^= 1;
        assert!(!creator.verify_carried_attach(
            attach.seat, joined_at, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof),
        ));
        assert!(!creator.seat_live(attach.seat, joined_at));
        creator.admission_service((carrier.seat, &mut carrier.creator_control), joined_at, |wire| {
            assert!(forwarder.admission_control(&mut carrier.member_control, joined_at, wire, |_, _| {
                panic!("route close should not send a UDP packet")
            }));
            true
        });
        assert_carrier_and_vacancy(&mut creator, &mut carrier, joined_at);
        return;
    }
    assert!(creator.verify_carried_attach(
        attach.seat,
        joined_at,
        (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof)
    ));
    assert!(!creator.verify_carried_attach(
        attach.seat,
        joined_at,
        (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof)
    ));
    assert!(creator.commit_carried(attach.seat, joined_at));
    let mut endpoint = guest.take_admission_endpoint().unwrap();
    assert!(endpoint.attached(joined_at));
    let mut creator_control = creator.take_seat_control(attach.seat, joined_at).unwrap();
    let mut guest_control = guest.take_member_control().unwrap();
    let guest_id = guest_control.grant().member;
    assert_eq!(creator_control.grant().member, guest_id);
    let roster = synchronize_carrier_roster(&creator, &mut carrier, Some(guest_id));

    // Both directions use a whole negotiated-size datagram and retain the
    // established tunnel beyond the provisional attachment deadline.
    let now = joined_at + crate::secure::admission::CONFIRM_MS + 1;
    let mut wire = [0; ADMISSION_WIRE_MAX];
    let len = creator_control.seal_roster(roster, &mut wire).unwrap();
    assert_eq!(guest_control.open_roster(&wire[..len]), Some(roster));

    // The tunnel carrier is the only member with a proved leg to each endpoint.
    // Inject the reports these two direct legs would produce; use real sealed
    // reports and grants. The two paths must coexist in the same forwarder.
    let grant = creator_control.grant();
    let generation = roster.generation();
    let chair_index = roster.members().binary_search(&roster.coordinator()).unwrap();
    let carrier_index = roster.members().binary_search(&carrier.creator_control.grant().member).unwrap();
    let guest_index = roster.members().binary_search(&guest_id).unwrap();
    let mut pool = AllocationPool::new(roster, grant.room, grant.coordinator_generation, 4).unwrap();
    let mut report_routes = |pool: &mut AllocationPool, pool_now: u64, direct_restored: bool| {
        let mut chair_legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
        chair_legs[carrier_index].srtt_ms = 14;
        if direct_restored {
            chair_legs[guest_index].srtt_ms = 14;
        }
        assert!(pool.observe_creator_pair_report(chair_legs, 0, pool_now, pool_now));
        let guest_peers = [carrier_index, chair_index];
        let guest_peers = &guest_peers[..1 + usize::from(direct_restored)];
        for (member_control, chair_control, peers) in [
            (&mut carrier.member_control, &mut carrier.creator_control, &[chair_index, guest_index][..]),
            (&mut guest_control, &mut creator_control, guest_peers),
        ] {
            let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
            for &peer in peers {
                legs[peer].srtt_ms = 14;
            }
            let mut report = [0; ROUTE_REPORT_V2_BYTES];
            let len = member_control.seal_route_report_v2(
                pool.consent(), legs, 2_048, 0, pool_now, pool_now, &mut report,
            ).unwrap();
            assert!(pool.accept_route_report_v2(chair_control, &report[..len], pool_now));
        }
    };
    let pool_now = if separate_clocks { 0 } else { now };
    report_routes(&mut pool, pool_now, false);
    let mut evidence = RelayRouteEvidence {
        roster_generation: generation, capable: 0b111, ..Default::default()
    };
    evidence.proved[chair_index] = 1 << carrier_index;
    evidence.proved[carrier_index] = (1 << chair_index) | (1 << guest_index);
    evidence.proved[guest_index] = 1 << carrier_index;
    evidence.stranded[chair_index] = 1 << guest_index;
    evidence.stranded[guest_index] = 1 << chair_index;
    assert!(creator.seat_live(attach.seat, now));
    // c22521e: the carrier is a direct seat never heard on a sealed path, so it counts as held (it may resume).
    // That is never "stranded": with every pair healthy and direct, the creator's route step offers nothing.
    assert!(creator.seat_held(carrier.seat, now), "a never-heard direct seat may resume");
    let mut healthy = evidence;
    healthy.stranded = [0; MAX_ROOM_MEMBERS];
    healthy.proved[chair_index] |= 1 << guest_index;
    healthy.proved[guest_index] |= 1 << chair_index;
    assert_eq!(creator.admission_route_step(&mut pool, &healthy, now, pool_now), None, "no route for a healthy direct seat");
    let decision = creator.admission_route_step(&mut pool, &evidence, now, pool_now)
        .expect("the worker seat is live and the pool's first report is fresh");
    let slot = creator.admission_allocate_route(&mut pool, &evidence, decision, now, pool_now, &mut entropy)
        .expect("allocation revalidates the same live seat and pool report");
    if separate_clocks {
        use crate::secure::relay::{feedback::MIN_INTERVAL_MS, ROUTE_RETURN_DIRECT};

        let serial = pool.allocation_serial(slot).unwrap();
        evidence.stranded = [0; MAX_ROOM_MEMBERS];
        evidence.proved[chair_index] |= 1 << guest_index;
        evidence.proved[guest_index] |= 1 << chair_index;
        evidence.forwarding[chair_index] = 1 << guest_index;
        evidence.forwarding[guest_index] = 1 << chair_index;
        for round in 1..=3 {
            let elapsed = round * MIN_INTERVAL_MS;
            let worker_now = now + elapsed;
            assert!(creator.seat_live(attach.seat, worker_now));
            report_routes(&mut pool, elapsed, true);
            let choice = creator.admission_route_step(&mut pool, &evidence, worker_now, elapsed);
            if round < 3 {
                assert_eq!(choice, None);
            } else {
                let choice = choice.expect("three fresh reports qualify the return on the pool clock");
                assert_eq!((choice.action, choice.serial), (ROUTE_RETURN_DIRECT, serial));
                assert!(pool.return_room_route(grant.room, grant.coordinator_generation, generation, serial, elapsed).is_some());
                assert_eq!(pool.allocation_serial(slot), Some(serial),
                    "the same pool timestamp arms the healthy return drain");
            }
        }
        return;
    }
    let len = pool.seal_grant(slot, &mut carrier.creator_control, &mut wire).unwrap();
    assert!(forwarder.install_room_grant(
        &mut carrier.member_control, pool.consent(), &wire[..len],
    ).is_some(), "the only reachable member carries the gameplay pair and existing tunnel");

    let mut forwarded = [0; ADMISSION_WIRE_MAX];
    let mut scratch = [0; INNER_MAX];
    let mut plain = [0; ADMISSION_DATAGRAM_MAX];
    for guest_sends in [true, false] {
        let payload = [if guest_sends { 0x73 } else { 0xa1 }; ADMISSION_DATAGRAM_MAX];
        let (to, len) = if guest_sends {
            endpoint.seal(now, &payload, &mut wire).unwrap()
        } else {
            creator
                .seal_carried(attach.seat, now, &payload, &mut wire)
                .unwrap()
        };
        let (sender, source, destination) = if guest_sends {
            (&mut joiner, guest_addr, creator_addr)
        } else {
            (&mut creator, creator_addr, guest_addr)
        };
        assert!(to == member_addr);
        assert_eq!(len, ADMISSION_WIRE_MAX);
        sender.dht.send_raw(to, &wire[..len]).unwrap();
        let (from, packet) = next_raw(&mut member).expect("carrier got one opaque UDP packet");
        assert!(from == source);
        assert_eq!(
            forwarder.admission_forward(
                &mut carrier.member_control,
                now,
                (from, &packet),
                &mut forwarded,
                |to, wire| to == destination && member.dht.send_raw(to, wire).is_ok(),
            ),
            Some(ADMISSION_WIRE_MAX)
        );

        let receiver = if guest_sends {
            &mut creator
        } else {
            &mut joiner
        };
        let (from, packet) = next_raw(receiver).expect("tunnel delivered one UDP packet");
        assert!(from == member_addr);
        if guest_sends {
            assert_eq!(
                creator.open_carried(from, now, &packet, &mut scratch, &mut plain),
                Some((attach.seat, ADMISSION_DATAGRAM_MAX))
            );
        } else {
            assert_eq!(
                endpoint.open(now, from, &packet, &mut plain),
                Some(ADMISSION_DATAGRAM_MAX)
            );
        }
        assert_eq!(plain, payload);
    }
    assert!(endpoint
        .seal(now, &[0; ADMISSION_DATAGRAM_MAX + 1], &mut wire)
        .is_none());
    assert_eq!(creator.occupancy(now).unwrap().members, 3);

    assert!(!member.admission_publishing());
    assert!(member.sync_admission_publications(
        &mut forwarder, &mut carrier.member_control, now,
    ));
    assert!(member.admission_publishing());
    forwarder.clear_member_admission();
    member.withdraw_admission_publications();
    assert!(!member.admission_publishing());
    let (_, len) = endpoint.seal(now, &[0x55; 20], &mut wire).unwrap();
    assert_eq!(forwarder.admission_forward(
        &mut carrier.member_control, now, (guest_addr, &wire[..len]), &mut forwarded,
        |_, _| panic!("no packets after clearing admission"),
    ), None);
}

fn assert_carrier_and_vacancy(creator: &mut SecureRendezvous, carrier: &mut Admitted, now: u64) {
    let occupancy = creator.occupancy(now).unwrap();
    assert_eq!((occupancy.members, occupancy.reserved, occupancy.attaching), (2, 0, 0));
    assert!(creator.seat_live(carrier.seat, now));
    let mut sealed = [0; 64];
    let len = carrier.member_control.seal_relay_intent(true, &mut sealed).unwrap();
    assert!(carrier.creator_control.open_relay_intent(&sealed[..len]).is_some());
}

#[test]
fn admission_enabled_creator_continues_using_the_original_wire_with_a_legacy_guest() {
    let mut creator = worker(Side::Host, 0, 0x91, true);
    let (mut member, first) = first_member(&mut creator);
    let direct = creator.bound();
    let mut legacy = visit(&mut creator, &mut member, direct).expect("legacy direct join");
    synchronize_carrier_roster(&creator, &mut legacy, Some(first.creator_control.grant().member));
    assert!(!legacy.member_control.member_admission());
    assert!(creator.admission_nominate(
        legacy.seat, &mut legacy.creator_control, (WALL, NEXT_JOIN + JOIN_WINDOW_MS), &mut [0; 84],
    ).is_none());
}

#[test]
fn a_stale_member_offer_does_not_attach_or_reserve_a_seat() {
    let mut creator = worker(Side::Host, 0, 0x91, false);
    let (mut member, member_seat) = first_member(&mut creator);
    let stale = member.bound();
    assert!(creator.release(member_seat.seat));
    assert!(visit(&mut creator, &mut member, stale).is_none());
    let occupancy = creator.occupancy(NEXT_JOIN + JOIN_WINDOW_MS).unwrap();
    assert_eq!(
        (occupancy.members, occupancy.reserved, occupancy.attaching),
        (1, 0, 0)
    );
}

struct CarriedFixture {
    creator: Box<SecureRendezvous>,
    member: Box<SecureRendezvous>,
    carrier: Admitted,
    forwarder: Box<RelayForwarder>,
}

impl CarriedFixture {
    fn new() -> Self {
        let mut creator = worker(Side::Host, 0, 0x91, true);
        let (mut member, mut carrier) = first_member(&mut creator);
        while next_raw(&mut member).is_some() {}
        synchronize_carrier_roster(&creator, &mut carrier, None);
        let mut forwarder = RelayForwarder::new(carrier.member_control.grant().member);
        assert!(forwarder.admission_begin(&mut carrier.member_control, NEXT_JOIN, &mut |b: &mut [u8]| {
            b.fill(0x92);
            Ok(())
        }).unwrap());
        let mut fixture = Self { creator, member, carrier, forwarder };
        fixture.nominate(NEXT_JOIN);
        fixture
    }

    fn nominate(&mut self, now: u64) {
        let mut wire = [0; 196];
        let len = self.creator.admission_nominate(
            self.carrier.seat, &mut self.carrier.creator_control,
            (WALL + now / 1_000, now), &mut wire,
        ).expect("current invite nominated");
        assert!(self.forwarder.admission_control(
            &mut self.carrier.member_control, now, &wire[..len],
            |_, _| panic!("nomination must not send a UDP packet"),
        ));
        assert!(self.member.sync_admission_publications(
            &mut self.forwarder, &mut self.carrier.member_control, now,
        ));
    }

    fn guest(&self, now: u64, code: [u8; 8], draw: u8) -> Box<SecureRendezvous> {
        let mut guest = worker_with_code(Side::Guest, now, draw, true, code);
        let epoch = EpochWindow::at(WALL + now / 1_000).current;
        guest.admission_hints = vec![(self.member.bound(), epoch)];
        guest
    }

    fn pump(&mut self, guest: &mut SecureRendezvous, now: u64, draw: u8) -> Option<Vec<u8>> {
        turn(guest, now, draw);
        let (source, udp) = next_raw(&mut self.member)?;
        assert!(source == guest.bound());
        let mut flight = None;
        assert!(self.forwarder.admission_receive(
            &mut self.carrier.member_control, now, (source, &udp),
            |to, wire| to == source && self.member.dht.send_raw(to, wire).is_ok(),
            |wire| { flight = Some(wire.to_vec()); true },
        ));
        let flight = flight?;
        self.creator.clock.fixed = Some(now);
        let mut responses = Vec::new();
        self.creator.admission_control(
            (self.carrier.seat, &mut self.carrier.creator_control), &flight,
            (WALL + now / 1_000, now),
            &mut |b: &mut [u8]| { b.fill(0x94); Ok(()) },
            |wire| { responses.push(wire.to_vec()); true },
        ).unwrap();
        for response in &responses {
            assert!(self.forwarder.admission_control(
                &mut self.carrier.member_control, now, response,
                |to, wire| to == source && self.member.dht.send_raw(to, wire).is_ok(),
            ));
        }
        Some(responses.iter().map(|wire| wire[5]).collect())
    }

    fn finish(&mut self, guest: &mut SecureRendezvous, from: u64, draw: u8) {
        for now in (from..from + JOIN_WINDOW_MS).step_by(10) {
            self.pump(guest, now, draw);
            if let Some(handoff) = guest.take_handoff() {
                let attachment = self.creator.next_carried_attachment(now).unwrap();
                let proof = handoff.authenticated.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
                assert!(self.creator.verify_carried_attach(
                    attachment.seat, now, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof),
                ));
                assert!(self.creator.commit_carried(attachment.seat, now));
                return;
            }
        }
        panic!("no carried attachment within the original Join window");
    }
}

/// R1316 A (rig self test st-m4-green): one DHT answer for the member lookup names two nominated members, one of
/// them unreachable for the newcomer (a bound socket nobody reads). The newcomer must join through the other one,
/// whichever comes first in the answer.
fn two_nominated_members_in_one_answer(reachable_first: bool) {
    let mut fixture = CarriedFixture::new();
    let blocked = std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let std::net::SocketAddr::V4(blocked) = blocked.local_addr().unwrap() else { unreachable!() };
    let mut guest = worker_with_code(Side::Guest, NEXT_JOIN, 0x55, true, [b'1'; 8]);
    turn(&mut guest, NEXT_JOIN, 0x55); // the first tick advertises and registers the member lookup
    let live = fixture.member.bound();
    let values = if reachable_first { vec![live, blocked] } else { vec![blocked, live] };
    guest.offer_values(
        RendezvousEvent {
            target: Some(guest.current.member_admission_id().into()),
            generation: guest.generation,
            values,
            ..RendezvousEvent::default()
        },
        NEXT_JOIN,
    );
    fixture.finish(&mut guest, NEXT_JOIN + 10, 0x55);
}

#[test]
fn a_newcomer_joins_through_the_second_nominated_member_when_the_first_is_unreachable() {
    two_nominated_members_in_one_answer(false);
}

#[test]
fn a_newcomer_joins_through_the_first_nominated_member_when_the_second_is_unreachable() {
    two_nominated_members_in_one_answer(true);
}

/// R1320: at most four distinct members per join. The answer names five, only the fifth reachable; the first four
/// fill the visit, and the fifth takes the place of one that had its try without an answer when the lookup answers
/// again (as its recovery traversal does), so the newcomer still joins within its one visit.
#[test]
fn a_newcomer_with_five_nominated_members_joins_through_the_fifth() {
    let mut fixture = CarriedFixture::new();
    let blocked: Vec<std::net::UdpSocket> = (0..4)
        .map(|_| std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap())
        .collect();
    let mut values: Vec<SocketAddrV4> = blocked
        .iter()
        .map(|socket| match socket.local_addr().unwrap() {
            std::net::SocketAddr::V4(address) => address,
            std::net::SocketAddr::V6(_) => unreachable!(),
        })
        .collect();
    values.push(fixture.member.bound());
    let mut guest = worker_with_code(Side::Guest, NEXT_JOIN, 0x56, true, [b'1'; 8]);
    turn(&mut guest, NEXT_JOIN, 0x56);
    let answer = |guest: &mut SecureRendezvous, now: u64| {
        guest.offer_values(
            RendezvousEvent {
                target: Some(guest.current.member_admission_id().into()),
                generation: guest.generation,
                values: values.clone(),
                ..RendezvousEvent::default()
            },
            now,
        );
    };
    answer(&mut guest, NEXT_JOIN);
    assert_eq!(guest.admission_hints.len(), 5, "every named member is kept (R37); the visit holds four at a time");
    for now in (NEXT_JOIN + 10..NEXT_JOIN + JOIN_WINDOW_MS).step_by(10) {
        if (now - NEXT_JOIN).is_multiple_of(500) {
            answer(&mut guest, now);
        }
        fixture.pump(&mut guest, now, 0x56);
        if let Some(handoff) = guest.take_handoff() {
            let attachment = fixture.creator.next_carried_attachment(now).unwrap();
            let proof = handoff.authenticated.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
            assert!(fixture.creator.verify_carried_attach(
                attachment.seat, now, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof),
            ));
            assert!(fixture.creator.commit_carried(attachment.seat, now));
            return;
        }
    }
    panic!("the fifth nominated member never carried the join");
}

/// R37 (Ruling 1358, rig rc-m8): one answer names six members, only the sixth reachable, and the lookup does not
/// answer again. Every named member gets its try inside the one Join window, four held at a time: each one that had
/// its try makes room for the next named one at once. The newcomer joins through the sixth.
#[test]
fn a_newcomer_with_six_members_in_one_answer_joins_through_the_sixth() {
    let mut fixture = CarriedFixture::new();
    let blocked: Vec<std::net::UdpSocket> = (0..5)
        .map(|_| std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap())
        .collect();
    let mut values: Vec<SocketAddrV4> = blocked
        .iter()
        .map(|socket| match socket.local_addr().unwrap() {
            std::net::SocketAddr::V4(address) => address,
            std::net::SocketAddr::V6(_) => unreachable!(),
        })
        .collect();
    values.push(fixture.member.bound());
    let mut guest = worker_with_code(Side::Guest, NEXT_JOIN, 0x57, true, [b'1'; 8]);
    turn(&mut guest, NEXT_JOIN, 0x57);
    guest.offer_values(
        RendezvousEvent {
            target: Some(guest.current.member_admission_id().into()),
            generation: guest.generation,
            values,
            ..RendezvousEvent::default()
        },
        NEXT_JOIN,
    );
    assert_eq!(guest.admission_hints.len(), 6, "every named member is kept");
    fixture.finish(&mut guest, NEXT_JOIN + 10, 0x57);
}

/// a11f on a555387: four members held, the reachable one first; its Hello goes out, and a fifth value replaces it
/// (it had its try) before its cookie is back. That cookie answers this visit's Hello and must make it the peer.
#[test]
fn a_member_replaced_while_its_cookie_is_on_the_way_still_carries_the_join() {
    let mut fixture = CarriedFixture::new();
    let blocked: Vec<std::net::UdpSocket> = (0..4)
        .map(|_| std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap())
        .collect();
    let blocked: Vec<SocketAddrV4> = blocked
        .iter()
        .map(|socket| match socket.local_addr().unwrap() {
            std::net::SocketAddr::V4(address) => address,
            std::net::SocketAddr::V6(_) => unreachable!(),
        })
        .collect();
    let mut guest = worker_with_code(Side::Guest, NEXT_JOIN, 0x57, true, [b'1'; 8]);
    turn(&mut guest, NEXT_JOIN, 0x57);
    let answer = |guest: &mut SecureRendezvous, values: Vec<SocketAddrV4>, now: u64| {
        guest.offer_values(
            RendezvousEvent {
                target: Some(guest.current.member_admission_id().into()),
                generation: guest.generation,
                values,
                ..RendezvousEvent::default()
            },
            now,
        );
    };
    let live = fixture.member.bound();
    answer(&mut guest, vec![live, blocked[0], blocked[1], blocked[2]], NEXT_JOIN);
    // The visit starts and its first Hello goes to the reachable member, which is then a tried member.
    turn(&mut guest, NEXT_JOIN + 10, 0x57);
    // Before the member has even read that Hello, a fifth value takes the place of the first tried member.
    answer(&mut guest, vec![blocked[3]], NEXT_JOIN + 10);
    fixture.finish(&mut guest, NEXT_JOIN + 20, 0x57);
}

/// Rig rc-m8x2b (Ruling 1363): two newcomers at once. Member R answered the second newcomer's Hello with a cookie,
/// then the first newcomer's visit took R's one place, so R refuses everything else from it. Member B is free and
/// reachable, the others are silent. The second newcomer must still join through B inside its Join window.
#[test]
fn a_newcomer_whose_cookie_member_was_taken_joins_through_a_free_member() {
    use super::super::{
        admission_carrier::encode_datagram,
        admission_wire::{Datagram, Header, Kind, EDRA_TAIL_BYTES},
    };
    let mut fixture = CarriedFixture::new();
    let taken = std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    taken.set_nonblocking(true).unwrap();
    let std::net::SocketAddr::V4(taken_at) = taken.local_addr().unwrap() else { unreachable!() };
    let silent: Vec<std::net::UdpSocket> = (0..3)
        .map(|_| std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap())
        .collect();
    let mut values = vec![taken_at, fixture.member.bound()];
    values.extend(silent.iter().map(|socket| match socket.local_addr().unwrap() {
        std::net::SocketAddr::V4(address) => address,
        std::net::SocketAddr::V6(_) => unreachable!(),
    }));
    let mut guest = worker_with_code(Side::Guest, NEXT_JOIN, 0x58, true, [b'1'; 8]);
    turn(&mut guest, NEXT_JOIN, 0x58);
    guest.offer_values(
        RendezvousEvent {
            target: Some(guest.current.member_admission_id().into()),
            generation: guest.generation,
            values,
            ..RendezvousEvent::default()
        },
        NEXT_JOIN,
    );
    let (mut cookies, mut refused) = (0, 0);
    let mut buffer = [0; 2_048];
    for now in (NEXT_JOIN + 10..NEXT_JOIN + JOIN_WINDOW_MS).step_by(10) {
        fixture.pump(&mut guest, now, 0x58);
        // R: a cookie for the first Hello only; its place is taken before anything returns, so it refuses the rest.
        while let Ok((len, std::net::SocketAddr::V4(from))) = taken.recv_from(&mut buffer) {
            let Some(datagram) = Datagram::decode(&buffer[..len]) else { continue };
            if datagram.header.kind == Kind::Hello && cookies == 0 {
                let header = Header { kind: Kind::Cookie, nomination: 7, cookie: now.to_be_bytes(), ..datagram.header };
                let mut reply = [0; 128];
                let len = encode_datagram(header, &[], &[0x6B; EDRA_TAIL_BYTES], &mut reply).unwrap();
                taken.send_to(&reply[..len], from).unwrap();
                cookies += 1;
            } else {
                refused += 1;
            }
        }
        if let Some(handoff) = guest.take_handoff() {
            let attachment = fixture.creator.next_carried_attachment(now).unwrap();
            let proof = handoff.authenticated.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
            assert!(fixture.creator.verify_carried_attach(
                attachment.seat, now, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof),
            ));
            assert!(fixture.creator.commit_carried(attachment.seat, now));
            assert_eq!(cookies, 1, "the taken member's cookie was in play");
            return;
        }
    }
    panic!("the free member never carried the join; the taken member gave {cookies} cookie and refused {refused}");
}

/// Rig rc-m8x2b on 1221f1a: the newcomer's direct routes to the creator are silent, and the members it can ask
/// are named at once: a full one (no cookie) and a free one. Silent direct attempts are evidence after 450 ms
/// (Ruling 1366 row 7's rule, now between members too): they no longer hold the member visit back, so the
/// newcomer joins through the free member well before its direct attempts expire (about 5 s).
#[test]
fn silent_direct_routes_do_not_hold_back_the_member_visit() {
    let mut fixture = CarriedFixture::new();
    let sockets: Vec<std::net::UdpSocket> = (0..4)
        .map(|_| std::net::UdpSocket::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap())
        .collect();
    let addresses: Vec<SocketAddrV4> = sockets.iter().map(|socket| match socket.local_addr().unwrap() {
        std::net::SocketAddr::V4(address) => address,
        std::net::SocketAddr::V6(_) => unreachable!(),
    }).collect();
    let mut guest = worker_with_code(Side::Guest, NEXT_JOIN, 0x59, true, [b'1'; 8]);
    turn(&mut guest, NEXT_JOIN, 0x59);
    // Three creator endpoints that never answer.
    guest.offer_values(
        RendezvousEvent {
            target: Some(guest.routes.peer.into()),
            generation: guest.generation,
            values: addresses[..3].to_vec(),
            ..RendezvousEvent::default()
        },
        NEXT_JOIN,
    );
    turn(&mut guest, NEXT_JOIN + 10, 0x59);
    assert!(guest.candidates.len() >= 3, "the silent direct routes are being tried");
    // A full member (silent: no cookie when begin would refuse) and a free one.
    guest.offer_values(
        RendezvousEvent {
            target: Some(guest.current.member_admission_id().into()),
            generation: guest.generation,
            values: vec![addresses[3], fixture.member.bound()],
            ..RendezvousEvent::default()
        },
        NEXT_JOIN + 10,
    );
    for now in (NEXT_JOIN + 20..NEXT_JOIN + JOIN_WINDOW_MS).step_by(10) {
        fixture.pump(&mut guest, now, 0x59);
        if let Some(handoff) = guest.take_handoff() {
            assert!(now < NEXT_JOIN + super::AUTH_RECOVERY_MS + 1_000,
                "joined at +{} ms; silent direct attempts must not hold the member visit", now - NEXT_JOIN);
            let attachment = fixture.creator.next_carried_attachment(now).unwrap();
            let proof = handoff.authenticated.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
            assert!(fixture.creator.verify_carried_attach(attachment.seat, now, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof)));
            assert!(fixture.creator.commit_carried(attachment.seat, now));
            return;
        }
    }
    panic!("the free member never carried the join");
}

#[test]
fn carried_wrong_room_tag_closes_only_that_visit() {
    let mut fixture = CarriedFixture::new();
    let mut wrong = fixture.guest(NEXT_JOIN, [b'2'; 8], 0x53);
    let (at, responses) = (NEXT_JOIN..NEXT_JOIN + JOIN_WINDOW_MS).step_by(10)
        .find_map(|now| fixture.pump(&mut wrong, now, 0x53).map(|responses| (now, responses)))
        .expect("carrier verified the guest cookie and submitted its Hello");
    assert_eq!(responses, [ROUTE_KIND], "the creator closes a definite tag mismatch");
    assert!(wrong.take_handoff().is_none());
    assert_carrier_and_vacancy(&mut fixture.creator, &mut fixture.carrier, at);
    let mut right = fixture.guest(at + 1, [b'1'; 8], 0x54);
    fixture.finish(&mut right, at + 1, 0x54);
}

#[test]
fn carried_hello_credit_keeps_trials_for_a_proved_source() {
    use super::super::{
        admission_carrier::encode_datagram,
        admission_wire::{Datagram, Header, Kind, EDRA_TAIL_BYTES},
        wire::MEMBER_ADMISSION,
    };

    let mut fixture = CarriedFixture::new();
    let now = NEXT_JOIN;
    let mut context = Context::fresh(EpochWindow::at(WALL).current, [0x71; 16]);
    context.guest_offer |= MEMBER_ADMISSION;
    let hello = context.packet(Message::Hello, &fixture.creator.current.room_tag());
    let head = Header {
        kind: Kind::Hello, route: [0x72; 16], sequence: 0, nomination: 0, cookie: [0; 8],
    };
    let mut wire = [0; ADMISSION_WIRE_MAX];
    let len = encode_datagram(head, &hello, &[0; EDRA_TAIL_BYTES], &mut wire).unwrap();

    // Feed synthetic receive events to the handler. The callback records the
    // cookies without sending to any of the synthetic tuples.
    let mut cookie = None;
    for index in 1..=32 {
        let source = SocketAddrV4::new(Ipv4Addr::new(127, 0, 1, index), 3100);
        assert!(fixture.forwarder.admission_receive(
            &mut fixture.carrier.member_control, now, (source, &wire[..len]),
            |to, reply| { assert!(to == source); cookie = Some((source, reply.to_vec())); true },
            |_| panic!("a bare Hello must not enqueue admitted control"),
        ), "bare Hello {index} must use the existing Hello burst");
    }
    let (source, reply) = cookie.unwrap();
    assert!(!fixture.forwarder.admission_receive(
        &mut fixture.carrier.member_control, now, (source, &wire[..len]),
        |_, _| panic!("bare Hello burst exhausted"),
        |_| panic!("a bare Hello must not enqueue admitted control"),
    ));
    let accepted = Datagram::decode(&reply).unwrap();
    let len = encode_datagram(
        Header { kind: Kind::ReturnedHello, ..accepted.header }, &hello, accepted.tail, &mut wire,
    ).unwrap();
    assert!(fixture.forwarder.admission_receive(
        &mut fixture.carrier.member_control, now + 1, (source, &wire[..len]),
        |_, _| panic!("verified Hello goes to the creator"),
        |sealed| sealed[5] == FLIGHT_KIND,
    ));
}

#[test]
fn carried_new_code_replaces_publication_and_keeps_an_open_old_visit() {
    for open_old_visit in [false, true] {
        let mut fixture = CarriedFixture::new();
        let old_publications = fixture.member.admission_publications;
        let before_preview = DISPLAY_MS - PREVIEW_MS;
        fixture.creator.activity(before_preview);
        turn(&mut fixture.creator, before_preview, 0x92);
        let derived = fixture.creator.take_host_derivation().unwrap().run();
        assert!(fixture.creator.complete_host_derivation(derived).unwrap());
        turn(&mut fixture.creator, before_preview, 0x92);
        let preview = fixture.creator.rotation.as_ref().unwrap().prepared.as_ref().unwrap();
        fixture.creator.dht.0.fixture_ack(preview.epoch.routes.main.into(), preview.epoch.generation);
        let before = DISPLAY_MS - 800;
        let mut old = open_old_visit.then(|| fixture.guest(before, [b'1'; 8], 0x53));
        if let Some(guest) = &mut old {
            let responses = (before..DISPLAY_MS).step_by(10)
                .find_map(|now| fixture.pump(guest, now, 0x53))
                .expect("old visit starts before the display rolls");
            assert_eq!(responses, [FLIGHT_KIND], "creator sent Challenge");
        }

        turn(&mut fixture.creator, DISPLAY_MS, 0x92);
        assert!(fixture.creator.rotation.as_ref().unwrap().grace.is_some());
        fixture.nominate(DISPLAY_MS);
        let new_publications = fixture.member.admission_publications;
        assert_eq!(new_publications.iter().flatten().count(), 1);
        assert!(old_publications.into_iter().flatten().all(|entry| !new_publications.contains(&Some(entry))));
        if let Some(mut guest) = old {
            fixture.finish(&mut guest, DISPLAY_MS, 0x53);
        } else {
            let code = *fixture.creator.code.as_ref().unwrap().as_bytes();
            assert!(code != [b'1'; 8]);
            let mut guest = fixture.guest(DISPLAY_MS, code, 0x55);
            fixture.finish(&mut guest, DISPLAY_MS, 0x55);
        }
    }
}

/// The seven C entry points that take only a forwarder, control or endpoint handle have no
/// panic catch, like the other relay entry points, and three of them take datagrams from
/// anybody. This pushes seeded datagrams through all seven in every state of a visit. A
/// refusal code is the only acceptable answer: a panic in one of them ends the test binary.
/// The seed is fixed, so a failure repeats; run with `--nocapture` to see the state reached.
mod stranger_datagrams {
    use super::*;
    use crate::ffi::Endpoint;
    use crate::secure::{admission::CONFIRM_MS, AdmissionEndpoint};
    use std::ffi::c_void;

    const SEED: u64 = 0x1267_0d0e_99c0_5eed;
    const OK: u32 = 0;
    const INVALID: u32 = 1;
    const NO_RESULT: u32 = 6;
    /// Longer than any datagram the entry points take.
    const LONGEST: usize = 1_500;

    type Fill = unsafe extern "C" fn(*mut c_void, *mut u8, usize) -> u32;
    type SendUdp = unsafe extern "C" fn(*mut c_void, Endpoint, *const u8, usize) -> u32;
    type Submit = unsafe extern "C" fn(*mut c_void, *const u8, usize) -> u32;

    // The crate's own exported symbols, called as Eden calls them.
    #[allow(improper_ctypes)]
    unsafe extern "C" {
        fn eden_room_m3b_admission_member_begin(
            relay: *mut RelayForwarder, control: *mut MemberControl, now: u64,
            entropy: Option<Fill>, context: *mut c_void,
        ) -> u32;
        fn eden_room_m3b_admission_member_control(
            relay: *mut RelayForwarder, control: *mut MemberControl, now: u64,
            frame: *const u8, length: usize, send_udp: Option<SendUdp>, context: *mut c_void,
        ) -> u32;
        fn eden_room_m3b_admission_member_receive(
            relay: *mut RelayForwarder, control: *mut MemberControl, now: u64, source: Endpoint,
            frame: *const u8, length: usize, send_udp: Option<SendUdp>, send_control: Option<Submit>,
            context: *mut c_void,
        ) -> u32;
        fn eden_room_m3b_admission_member_forward(
            relay: *mut RelayForwarder, control: *mut MemberControl, now: u64, source: Endpoint,
            frame: *const u8, length: usize, send_udp: Option<SendUdp>, context: *mut c_void,
        ) -> u32;
        fn eden_room_m3b_admission_endpoint_attached(endpoint: *mut AdmissionEndpoint, now: u64) -> u32;
        fn eden_room_m3b_admission_endpoint_seal(
            endpoint: *mut AdmissionEndpoint, now: u64, plain: *const u8, length: usize,
            out: *mut u8, capacity: usize, target: *mut Endpoint, written: *mut usize,
        ) -> u32;
        fn eden_room_m3b_admission_endpoint_open(
            endpoint: *mut AdmissionEndpoint, now: u64, source: Endpoint, frame: *const u8,
            length: usize, out: *mut u8, capacity: usize, written: *mut usize,
        ) -> u32;
    }

    /// What the callbacks were given. Both always accept.
    #[derive(Default)]
    struct Sink {
        udp: Vec<(SocketAddrV4, Vec<u8>)>,
        control: Vec<Vec<u8>>,
    }

    unsafe extern "C" fn take_udp(context: *mut c_void, to: Endpoint, bytes: *const u8, len: usize) -> u32 {
        let sink = unsafe { &mut *context.cast::<Sink>() };
        sink.udp.push((to.into(), unsafe { std::slice::from_raw_parts(bytes, len) }.to_vec()));
        0
    }

    unsafe extern "C" fn take_control(context: *mut c_void, bytes: *const u8, len: usize) -> u32 {
        let sink = unsafe { &mut *context.cast::<Sink>() };
        sink.control.push(unsafe { std::slice::from_raw_parts(bytes, len) }.to_vec());
        0
    }

    unsafe extern "C" fn fill(_: *mut c_void, out: *mut u8, len: usize) -> u32 {
        unsafe { out.write_bytes(0x92, len) };
        0
    }

    fn context(sink: &mut Sink) -> *mut c_void { (sink as *mut Sink).cast() }

    fn receive(fixture: &mut CarriedFixture, now: u64, source: SocketAddrV4, bytes: &[u8], sink: &mut Sink) -> u32 {
        unsafe {
            eden_room_m3b_admission_member_receive(
                &mut *fixture.forwarder, &mut *fixture.carrier.member_control, now, source.into(),
                bytes.as_ptr(), bytes.len(), Some(take_udp), Some(take_control), context(sink),
            )
        }
    }

    fn forward(fixture: &mut CarriedFixture, now: u64, source: SocketAddrV4, bytes: &[u8], sink: &mut Sink) -> u32 {
        unsafe {
            eden_room_m3b_admission_member_forward(
                &mut *fixture.forwarder, &mut *fixture.carrier.member_control, now, source.into(),
                bytes.as_ptr(), bytes.len(), Some(take_udp), context(sink),
            )
        }
    }

    fn control(fixture: &mut CarriedFixture, now: u64, bytes: &[u8], sink: &mut Sink) -> u32 {
        unsafe {
            eden_room_m3b_admission_member_control(
                &mut *fixture.forwarder, &mut *fixture.carrier.member_control, now,
                bytes.as_ptr(), bytes.len(), Some(take_udp), context(sink),
            )
        }
    }

    fn begin(fixture: &mut CarriedFixture, now: u64) -> u32 {
        unsafe {
            eden_room_m3b_admission_member_begin(
                &mut *fixture.forwarder, &mut *fixture.carrier.member_control, now, Some(fill), std::ptr::null_mut(),
            )
        }
    }

    fn seal(endpoint: &mut AdmissionEndpoint, now: u64, plain: &[u8]) -> (u32, SocketAddrV4, Vec<u8>) {
        let mut wire = [0; LONGEST + 200];
        let (mut target, mut written) = (Endpoint::default(), usize::MAX);
        let code = unsafe {
            eden_room_m3b_admission_endpoint_seal(
                endpoint, now, plain.as_ptr(), plain.len(), wire.as_mut_ptr(), wire.len(), &mut target, &mut written,
            )
        };
        assert!(written <= wire.len() && (code == OK || written == 0), "seed {SEED:#x}: seal wrote {written} with code {code}");
        (code, target.into(), wire[..written].to_vec())
    }

    fn open(endpoint: &mut AdmissionEndpoint, now: u64, source: SocketAddrV4, wire: &[u8]) -> (u32, Vec<u8>) {
        let mut plain = [0; LONGEST];
        let mut written = usize::MAX;
        let code = unsafe {
            eden_room_m3b_admission_endpoint_open(
                endpoint, now, source.into(), wire.as_ptr(), wire.len(), plain.as_mut_ptr(), plain.len(), &mut written,
            )
        };
        assert!(written <= plain.len() && (code == OK || written == 0), "seed {SEED:#x}: open wrote {written} with code {code}");
        (code, plain[..written].to_vec())
    }

    /// xorshift64*: the same stream for the same seed on every machine.
    struct Draw(u64);

    impl Draw {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 >> 12;
            self.0 ^= self.0 << 25;
            self.0 ^= self.0 >> 27;
            self.0.wrapping_mul(0x2545_f491_4f6c_dd1d)
        }

        fn below(&mut self, bound: usize) -> usize { (self.next() % bound as u64) as usize }

        fn bytes(&mut self, out: &mut [u8]) {
            for chunk in out.chunks_mut(8) {
                let word = self.next().to_le_bytes();
                chunk.copy_from_slice(&word[..chunk.len()]);
            }
        }
    }

    /// Every valid datagram seen so far, and derived forms of each: cut short, made longer, one
    /// bit flipped, every kind byte, another datagram's route and nomination, another sequence.
    /// The first entry of each datagram's forms is the exact replay.
    fn forms(corpus: &[Vec<u8>], draw: &mut Draw) -> Vec<Vec<u8>> {
        let mut out = Vec::new();
        for valid in corpus {
            out.push(valid.clone());
            for cut in [0, 1, 5, 47, 48, 63, 64, valid.len().saturating_sub(17), valid.len().saturating_sub(1)] {
                out.push(valid[..cut.min(valid.len())].to_vec());
            }
            for more in [1, 16, LONGEST.saturating_sub(valid.len())] {
                let mut longer = valid.clone();
                longer.resize(valid.len() + more, 0xa5);
                out.push(longer);
            }
            for _ in 0..16 {
                let mut flipped = valid.clone();
                let bit = draw.below(valid.len() * 8);
                flipped[bit / 8] ^= 1 << (bit % 8);
                out.push(flipped);
            }
            for kind in 0..=6 {
                let mut other = valid.clone();
                other[5] = kind;
                out.push(other);
            }
            // Another datagram's scope on this body, and this scope on another sequence.
            for _ in 0..3 {
                let from = &corpus[draw.below(corpus.len())];
                let mut swapped = valid.clone();
                swapped[8..24].copy_from_slice(&from[8..24]);
                swapped[32..40].copy_from_slice(&from[32..40]);
                out.push(swapped);
            }
            for sequence in [0u64, 1, u64::MAX] {
                let mut renumbered = valid.clone();
                renumbered[24..32].copy_from_slice(&sequence.to_be_bytes());
                out.push(renumbered);
            }
        }
        out
    }

    /// Random bytes at every length, every fourth one dressed as an admission datagram so it
    /// passes the first shape check.
    fn noise<'a>(draw: &mut Draw, len: usize, buffer: &'a mut [u8; LONGEST]) -> &'a [u8] {
        draw.bytes(&mut buffer[..len]);
        if len >= 8 && len.is_multiple_of(4) {
            buffer[..5].copy_from_slice(b"EDRA\x01");
            buffer[5] = 1 + (len / 4 % 5) as u8;
            buffer[6..8].fill(0);
        }
        &buffer[..len]
    }

    fn refused(code: u32, may_succeed: bool, what: &str) {
        assert!(code == INVALID || code == NO_RESULT || (may_succeed && code == OK), "seed {SEED:#x}, {what}: code {code}");
    }

    /// One call's outcome. A refusal reaches no callback. With `bootstrap`, two inputs may
    /// still pass, and only at the receive entry point: a Hello, answered by one cookie to its
    /// sender and nothing else, and a handshake retransmission from one of the joining guests'
    /// own addresses, which becomes flights for the creator and nothing else. Everything else
    /// is refused, sealed transport above all.
    fn settled(
        code: u32, sink: &mut Sink, (source, bytes): (SocketAddrV4, &[u8]),
        bootstrap: Option<&[SocketAddrV4]>, what: &str,
    ) {
        let (udp, control) = (std::mem::take(&mut sink.udp), std::mem::take(&mut sink.control));
        let kind = bytes.get(5).copied().unwrap_or(0);
        let fine = match (code, bootstrap) {
            (INVALID | NO_RESULT, _) => udp.is_empty() && control.is_empty(),
            (OK, Some(_)) if kind == 1 => {
                control.is_empty() && udp.len() == 1 && udp[0].0 == source && udp[0].1[5] == 2
            }
            (OK, Some(guests)) if kind == 3 || kind == 4 => {
                guests.contains(&source) && udp.is_empty() && control.iter().all(|wire| wire[5] == FLIGHT_KIND)
            }
            _ => false,
        };
        assert!(
            fine,
            "seed {SEED:#x}, {what}: code {code} for kind {kind} of {} B, {} datagrams and {} control frames out",
            bytes.len(), udp.len(), control.len(),
        );
    }

    /// Everything at the carrier's three datagram entry points, from each source. `guests`:
    /// the addresses whose own handshake retransmissions are still legitimate in this state.
    fn storm(
        fixture: &mut CarriedFixture, now: u64, state: &str, sources: &[SocketAddrV4],
        (corpus, controls): (&[Vec<u8>], &[Vec<u8>]), guests: &[SocketAddrV4], draw: &mut Draw,
    ) {
        println!("stranger datagrams: seed {SEED:#x}, state {state}");
        let mut sink = Sink::default();
        let mut buffer = [0; LONGEST];
        for len in 0..=LONGEST {
            let source = sources[len % sources.len()];
            let bytes = noise(draw, len, &mut buffer).to_vec();
            settled(receive(fixture, now, source, &bytes, &mut sink), &mut sink, (source, &bytes), None, state);
            settled(forward(fixture, now, source, &bytes, &mut sink), &mut sink, (source, &bytes), None, state);
            settled(control(fixture, now, &bytes, &mut sink), &mut sink, (source, &bytes), None, state);
        }
        let derived = forms(corpus, draw);
        for &source in sources {
            for bytes in &derived {
                settled(receive(fixture, now, source, bytes, &mut sink), &mut sink, (source, bytes), Some(guests), state);
                // No replayed, altered or wrong-scope datagram is carried, on a live visit too.
                settled(forward(fixture, now, source, bytes, &mut sink), &mut sink, (source, bytes), None, state);
            }
        }
        // A control frame the member already opened, and every derived form of it, is refused:
        // its sequence is spent.
        for bytes in forms(controls, draw) {
            settled(control(fixture, now, &bytes, &mut sink), &mut sink, (sources[0], &bytes), None, state);
        }
        refused(begin(fixture, now), true, state);
    }

    /// One pass of a guest's join through the carrier, as `CarriedFixture::pump`, through the
    /// C entry points. Every datagram and control frame that passed goes into the corpora.
    /// How many frames the creator answered with.
    fn pump(
        fixture: &mut CarriedFixture, guest: &mut SecureRendezvous, (now, draw): (u64, u8),
        (corpus, controls): (&mut Vec<Vec<u8>>, &mut Vec<Vec<u8>>),
    ) -> usize {
        turn(guest, now, draw);
        let Some((source, udp)) = next_raw(&mut fixture.member) else { return 0 };
        assert!(source == guest.bound());
        let mut sink = Sink::default();
        assert_eq!(receive(fixture, now, source, &udp, &mut sink), OK, "a guest's own flight at {now}");
        corpus.push(udp);
        let mut answered = 0;
        fixture.creator.clock.fixed = Some(now);
        for flight in std::mem::take(&mut sink.control) {
            let mut responses = Vec::new();
            fixture.creator.admission_control(
                (fixture.carrier.seat, &mut fixture.carrier.creator_control), &flight,
                (WALL + now / 1_000, now),
                &mut |b: &mut [u8]| { b.fill(0x94); Ok(()) },
                |wire| { responses.push(wire.to_vec()); true },
            ).unwrap();
            answered += responses.len();
            for response in responses {
                assert_eq!(control(fixture, now, &response, &mut sink), OK, "the creator's answer at {now}");
                controls.push(response);
            }
        }
        for (to, wire) in sink.udp.drain(..) {
            assert!(to == source && fixture.member.dht.send_raw(to, &wire).is_ok());
            corpus.push(wire);
        }
        answered
    }

    /// The rest of the join, to the committed seat and the guest's tunnel endpoint.
    fn join(
        fixture: &mut CarriedFixture, guest: &mut SecureRendezvous, (from, draw): (u64, u8),
        (corpus, controls): (&mut Vec<Vec<u8>>, &mut Vec<Vec<u8>>),
    ) -> (Box<AdmissionEndpoint>, SeatId, u64) {
        for now in (from..from + JOIN_WINDOW_MS).step_by(10) {
            pump(fixture, guest, (now, draw), (&mut *corpus, &mut *controls));
            if let Some(mut handoff) = guest.take_handoff() {
                let attachment = fixture.creator.next_carried_attachment(now).unwrap();
                let proof = handoff.authenticated.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
                assert!(fixture.creator.verify_carried_attach(
                    attachment.seat, now, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof),
                ));
                assert!(fixture.creator.commit_carried(attachment.seat, now));
                let endpoint = handoff.authenticated.take_admission_endpoint().expect("the guest's tunnel endpoint");
                return (endpoint, attachment.seat, now);
            }
        }
        panic!("seed {SEED:#x}: no carried attachment within the join window from {from}");
    }

    /// One datagram from the guest to the creator through the tunnel: the visit is alive.
    fn up(
        fixture: &mut CarriedFixture, endpoint: &mut AdmissionEndpoint, (guest, seat): (SocketAddrV4, SeatId),
        now: u64, payload: &[u8], corpus: &mut Vec<Vec<u8>>,
    ) {
        let (member, creator) = (fixture.member.bound(), fixture.creator.bound());
        let (code, to, wire) = seal(endpoint, now, payload);
        assert!(code == OK && to == member, "seed {SEED:#x}: the guest's seal gave {code}");
        let mut sink = Sink::default();
        assert_eq!(forward(fixture, now, guest, &wire, &mut sink), OK, "seed {SEED:#x}: the carrier dropped the guest's datagram");
        let (to, forwarded) = sink.udp.pop().unwrap();
        assert!(to == creator);
        let (mut scratch, mut opened) = ([0; INNER_MAX], [0; ADMISSION_DATAGRAM_MAX]);
        assert_eq!(
            fixture.creator.open_carried(member, now, &forwarded, &mut scratch, &mut opened),
            Some((seat, payload.len())),
        );
        assert_eq!(&opened[..payload.len()], payload);
        corpus.extend([wire, forwarded]);
    }

    /// One datagram from the creator to the guest through the tunnel.
    fn down(
        fixture: &mut CarriedFixture, endpoint: &mut AdmissionEndpoint, (guest, seat): (SocketAddrV4, SeatId),
        now: u64, payload: &[u8], corpus: &mut Vec<Vec<u8>>,
    ) {
        let (member, creator) = (fixture.member.bound(), fixture.creator.bound());
        let mut wire = [0; ADMISSION_WIRE_MAX];
        let (to, len) = fixture.creator.seal_carried(seat, now, payload, &mut wire).expect("the creator's end of the tunnel");
        assert!(to == member);
        let mut sink = Sink::default();
        assert_eq!(forward(fixture, now, creator, &wire[..len], &mut sink), OK, "seed {SEED:#x}: the carrier dropped the creator's datagram");
        let (to, forwarded) = sink.udp.pop().unwrap();
        assert!(to == guest);
        let (code, opened) = open(endpoint, now, member, &forwarded);
        assert!(code == OK && opened == payload, "seed {SEED:#x}: the guest's open gave {code}");
        corpus.extend([wire[..len].to_vec(), forwarded]);
    }

    /// The guest endpoint's three entry points: every length, and every derived form of the
    /// sealed datagrams it already took, from the carrier's address and from a stranger's.
    fn endpoint_storm(
        endpoint: &mut AdmissionEndpoint, now: u64, state: &str, sources: &[SocketAddrV4],
        corpus: &[Vec<u8>], alive: bool, draw: &mut Draw,
    ) {
        println!("stranger datagrams: seed {SEED:#x}, endpoint {state}");
        let mut buffer = [0; LONGEST];
        for len in 0..=LONGEST {
            let bytes = noise(draw, len, &mut buffer).to_vec();
            let (code, _) = open(endpoint, now, sources[len % sources.len()], &bytes);
            refused(code, false, state);
            let (code, to, wire) = seal(endpoint, now, &bytes);
            if alive && (1..=ADMISSION_DATAGRAM_MAX).contains(&len) {
                assert!(code == OK && wire.len() == len + ADMISSION_WIRE_MAX - ADMISSION_DATAGRAM_MAX, "seed {SEED:#x}, {state}: seal of {len} gave {code}");
                assert!(to == sources[0]);
            } else {
                refused(code, false, state);
            }
        }
        for &source in sources {
            for bytes in forms(corpus, draw) {
                // Nothing here is new to this endpoint: a replay is refused like a forgery.
                refused(open(endpoint, now, source, &bytes).0, false, state);
            }
        }
        let attached = unsafe { eden_room_m3b_admission_endpoint_attached(endpoint, now) };
        assert_eq!(attached, if alive { OK } else { NO_RESULT }, "seed {SEED:#x}, {state}");
    }

    #[test]
    fn no_datagram_panics_an_admission_entry_point_or_changes_a_live_visit() {
        let mut draw = Draw(SEED);
        let mut fixture = CarriedFixture::new();
        let (member, creator) = (fixture.member.bound(), fixture.creator.bound());
        let strangers = [
            SocketAddrV4::new(Ipv4Addr::new(127, 0, 7, 1), 4_100),
            SocketAddrV4::new(Ipv4Addr::new(127, 0, 7, 2), 4_101),
        ];
        let (mut corpus, mut controls) = (Vec::new(), Vec::new());
        let mut now = NEXT_JOIN + 1;

        // No visit: only a nomination. Nothing here may open one for a stranger's bytes.
        storm(&mut fixture, now, "no visit", &[strangers[0], strangers[1], creator, member], (&corpus, &controls), &[], &mut draw);

        // A visit in its handshake. Strangers, the creator's address and the member's own
        // cannot move it: the guest still completes its join afterwards.
        now += 2_000;
        let mut first = fixture.guest(now, [b'1'; 8], 0x53);
        let first_addr = first.bound();
        let opened = now + JOIN_WINDOW_MS;
        while pump(&mut fixture, &mut first, (now, 0x53), (&mut corpus, &mut controls)) == 0 {
            now += 10;
            assert!(now < opened, "seed {SEED:#x}: the creator never answered the first Hello");
        }
        storm(&mut fixture, now, "handshake open", &[strangers[0], strangers[1], creator, member], (&corpus, &controls), &[], &mut draw);
        let (mut endpoint, seat, joined) = join(&mut fixture, &mut first, (now + 10, 0x53), (&mut corpus, &mut controls));
        now = joined;
        assert_eq!(unsafe { eden_room_m3b_admission_endpoint_attached(&mut *endpoint, now) }, OK);

        // A committed visit. Its tunnel is authenticated on both hops, so every source may
        // send anything, the guest's own address included.
        up(&mut fixture, &mut endpoint, (first_addr, seat), now, b"up before", &mut corpus);
        down(&mut fixture, &mut endpoint, (first_addr, seat), now, b"down before", &mut corpus);
        storm(&mut fixture, now, "committed", &[strangers[0], first_addr, creator, member], (&corpus, &controls), &[first_addr], &mut draw);
        endpoint_storm(&mut endpoint, now, "attached", &[member, strangers[0]], &corpus, true, &mut draw);
        up(&mut fixture, &mut endpoint, (first_addr, seat), now, b"up after", &mut corpus);
        down(&mut fixture, &mut endpoint, (first_addr, seat), now, b"down after", &mut corpus);

        // The creator lets the carried seat go: its Close ends the visit at the carrier. The
        // Close follows the roster without that seat on the same ordered control.
        now += 1_000;
        assert!(fixture.creator.release(seat));
        synchronize_carrier_roster(&fixture.creator, &mut fixture.carrier, None);
        let mut closes = Vec::new();
        fixture.creator.admission_service(
            (fixture.carrier.seat, &mut fixture.carrier.creator_control), now,
            |wire| { closes.push(wire.to_vec()); true },
        );
        assert!(closes.iter().any(|wire| wire[5] == ROUTE_KIND), "the creator closes the released visit");
        let mut sink = Sink::default();
        for close in closes {
            assert_eq!(control(&mut fixture, now, &close, &mut sink), OK);
            controls.push(close);
        }
        storm(&mut fixture, now, "closed", &[strangers[0], first_addr, creator, member], (&corpus, &controls), &[first_addr], &mut draw);
        assert_ne!(forward(&mut fixture, now, first_addr, &corpus[corpus.len() - 4], &mut sink), OK, "a closed visit forwards nothing");
        // The guest's own end outlives the carrier's: it still refuses everything it is sent.
        endpoint_storm(&mut endpoint, now, "after the close", &[member, strangers[0]], &corpus, true, &mut draw);

        // A second guest joins through the same carrier afterwards. Its endpoint is never
        // attached, so it dies with the confirmation window.
        now += 12_000;
        let mut second = fixture.guest(now, [b'1'; 8], 0x55);
        let second_addr = second.bound();
        let (mut unattached, second_seat, joined) = join(&mut fixture, &mut second, (now, 0x55), (&mut corpus, &mut controls));
        now = joined;
        up(&mut fixture, &mut unattached, (second_addr, second_seat), now, b"second visit", &mut corpus);
        now += CONFIRM_MS + 1;
        endpoint_storm(&mut unattached, now, "never attached", &[member, strangers[0]], &corpus, false, &mut draw);

        // The member leaves: nothing is carried, opened or answered any more.
        fixture.forwarder.clear_member_admission();
        let mut sink = Sink::default();
        for bytes in forms(&corpus, &mut draw) {
            for source in [second_addr, creator, strangers[0]] {
                refused(receive(&mut fixture, now, source, &bytes, &mut sink), false, "after leave");
                refused(forward(&mut fixture, now, source, &bytes, &mut sink), false, "after leave");
            }
        }
        for bytes in forms(&controls, &mut draw) {
            refused(control(&mut fixture, now, &bytes, &mut sink), false, "after leave");
        }
        assert!(sink.udp.is_empty() && sink.control.is_empty(), "seed {SEED:#x}: something was sent after the leave");
    }
}