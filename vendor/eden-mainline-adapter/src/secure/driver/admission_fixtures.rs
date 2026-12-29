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
    let mut clock = WorkerClock::new(now);
    clock.fixed = Some(now);
    let mut entropy = |bytes: &mut [u8]| {
        bytes.fill(draw);
        Ok(())
    };
    if matches!(side, Side::Host) {
        let mut creator =
            SecureRendezvous::new_host(dht, 4, code, None, WALL, now, &mut entropy).unwrap();
        assert!(creator.enable_room_routing());
        assert!(creator.enable_creator_links(true));
        assert!(creator.enable_local_endpoint_reports());
        assert!(creator.enable_member_admission(admission));
        creator.clock = clock;
        creator
            .dht
            .0
            .fixture_ack(creator.routes.main.into(), creator.generation);
        creator.tick(WALL, now, &mut entropy).unwrap();
        creator
    } else {
        let mut guest =
            SecureRendezvous::new_timed(dht, side, code, None, WALL + now / 1_000, clock, &mut entropy).unwrap();
        assert!(guest.enable_room_routing());
        assert!(guest.enable_creator_links(true));
        assert!(guest.enable_member_admission(admission));
        guest
    }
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
    let mut member = worker(Side::Guest, 0, 0x31, creator.member_admission);
    member.offer(creator.bound(), EpochWindow::at(WALL).current, 1);
    for now in 1..NEXT_JOIN {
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

fn carried_visit(case: CarriedCase) {
    let mut creator = worker(Side::Host, 0, 0x91, true);
    let (mut member, mut carrier) = first_member(&mut creator);
    synchronize_carrier_roster(&creator, &mut carrier, None);

    let mut entropy = |bytes: &mut [u8]| {
        bytes.fill(0x92);
        Ok(())
    };
    let id = carrier.member_control.grant().member;
    let mut forwarder = RelayForwarder::new(id);
    assert!(forwarder
        .admission_begin(&mut carrier.member_control, NEXT_JOIN, &mut entropy)
        .unwrap());
    let mut nomination = [0; 196];
    let len = creator
        .admission_nominate(
            carrier.seat,
            &mut carrier.creator_control,
            (WALL, NEXT_JOIN),
            &mut nomination,
        )
        .unwrap();
    assert!(forwarder.admission_control(
        &mut carrier.member_control,
        NEXT_JOIN,
        &nomination[..len],
        |_, _| panic!("nomination sent an unsolicited UDP packet"),
    ));

    // Only discovery is scripted. The guest is offered the carrying member,
    // with no creator address or DHT bootstrap. UDP uses the workers' own
    // rendezvous sockets and the authenticated EDMI records stay ordered.
    let member_addr = member.bound();
    let creator_addr = creator.bound();
    let mut joiner = worker(Side::Guest, NEXT_JOIN, 0x53, true);
    assert!(joiner.enable_local_endpoint_reports());
    let guest_addr = joiner.bound();
    joiner.admission_hint = Some((member_addr, EpochWindow::at(WALL).current));
    let mut received_kinds = Vec::new();
    let mut refused = false;
    let mut joined = None;
    for now in (NEXT_JOIN..NEXT_JOIN + JOIN_WINDOW_MS).step_by(10) {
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
                    (WALL, now),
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
        assert_carrier_and_vacancy(&mut creator, &mut carrier, NEXT_JOIN + JOIN_WINDOW_MS);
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
    let mut chair_legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
    chair_legs[carrier_index].srtt_ms = 14;
    assert!(pool.observe_creator_pair_report(chair_legs, 0, now, now));
    for (member_control, chair_control, peers) in [
        (&mut carrier.member_control, &mut carrier.creator_control, &[chair_index, guest_index][..]),
        (&mut guest_control, &mut creator_control, &[carrier_index][..]),
    ] {
        let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
        for &peer in peers {
            legs[peer].srtt_ms = 14;
        }
        let mut report = [0; ROUTE_REPORT_V2_BYTES];
        let len = member_control.seal_route_report_v2(
            pool.consent(), legs, 2_048, 0, now, now, &mut report,
        ).unwrap();
        assert!(pool.accept_route_report_v2(chair_control, &report[..len], now));
    }
    let mut evidence = RelayRouteEvidence {
        roster_generation: generation, capable: 0b111, ..Default::default()
    };
    evidence.proved[chair_index] = 1 << carrier_index;
    evidence.proved[carrier_index] = (1 << chair_index) | (1 << guest_index);
    evidence.proved[guest_index] = 1 << carrier_index;
    evidence.stranded[chair_index] = 1 << guest_index;
    evidence.stranded[guest_index] = 1 << chair_index;
    let decision = creator.admission_route_step(&mut pool, &evidence, now).unwrap();
    let slot = creator.admission_allocate_route(&mut pool, &evidence, decision, now, &mut entropy).unwrap();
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

    assert!(member.sync_admission_publications(
        &mut forwarder, &mut carrier.member_control, now,
    ));
    assert!(member.admission_publications.iter().any(Option::is_some));
    forwarder.clear_member_admission();
    member.withdraw_admission_publications();
    assert!(member.admission_publications.iter().all(Option::is_none));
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
        guest.admission_hint = Some((self.member.bound(), epoch));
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
