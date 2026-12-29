use super::*;

fn repeat(seed: u8) -> impl Entropy {
    move |out: &mut [u8]| {
        out.fill(seed);
        Ok(())
    }
}

fn source(last: u8, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(127, 0, 10, last), port)
}

fn exchange(
    owner: &mut VolunteerTickets,
    now: u64,
    creator: SocketAddrV4,
    volunteer: SocketAddrV4,
    seed: u8,
) -> Ticket {
    let (mut from_creator, mut from_volunteer) = ([0; WIRE_MAX], [0; WIRE_MAX]);
    let (mut registration, probe) =
        Registration::start(now, volunteer, &mut repeat(seed), &mut from_creator)
            .unwrap()
            .unwrap();
    let cookie = owner
        .register(
            now,
            creator,
            &from_creator[..probe],
            true,
            &mut repeat(72),
            &mut from_volunteer,
        )
        .unwrap()
        .unwrap();
    assert!(cookie <= probe && cookie < super::super::wire::PACKET_LEN);
    let RegistrationEvent::Send(proof) = registration
        .receive(
            now,
            volunteer,
            &from_volunteer[..cookie],
            &mut repeat(seed),
            &mut from_creator,
        )
        .unwrap()
    else {
        panic!("creator failed to echo the cookie");
    };
    assert!(owner
        .register(
            now,
            source(*creator.ip().octets().last().unwrap(), creator.port() + 1),
            &from_creator[..proof],
            true,
            &mut repeat(73),
            &mut from_volunteer
        )
        .unwrap()
        .is_none());
    let reply = owner
        .register(
            now,
            creator,
            &from_creator[..proof],
            true,
            &mut repeat(73),
            &mut from_volunteer,
        )
        .unwrap()
        .unwrap();
    let RegistrationEvent::Registered(ticket) = registration
        .receive(
            now,
            volunteer,
            &from_volunteer[..reply],
            &mut repeat(seed),
            &mut from_creator,
        )
        .unwrap()
    else {
        panic!("creator failed to authenticate the ticket");
    };
    ticket
}

fn ready(ticket: &Ticket, seed: u8) -> Nomination {
    Nomination {
        op: NominationOp::Publish,
        serial: ticket.serial(),
        term: ticket.serial(),
        epoch: 191,
        remaining_ms: READINESS_MS as u32,
        discovery: [seed; 20],
    }
}

#[test]
fn registration_seals_readiness_and_refuses_replay_or_the_other_tuple() {
    let mut owner = VolunteerTickets::new(0, &mut repeat(70)).unwrap();
    let (creator, volunteer) = (source(1, 3333), source(2, 4444));
    let mut client = exchange(&mut owner, 40, creator, volunteer, 71);
    let id = client.serial();
    let body = ready(&client, 9).encode().unwrap();
    let (mut wire, mut out) = ([0; WIRE_MAX], [0; CONTROL_BODY_MAX]);
    let written = client.seal(41, Kind::Ready, &body, &mut wire).unwrap();
    {
        let relay = owner.ticket_mut(id, 41).unwrap();
        assert!(relay
            .open(41, source(1, 3334), &wire[..written], &mut out)
            .is_none());
        let opened = relay.open(41, creator, &wire[..written], &mut out).unwrap();
        assert_eq!(opened.kind, Kind::Ready);
        assert_eq!(opened.length, body.len());
        assert_eq!(&out[..opened.length], &body);
        assert!(relay
            .open(41, creator, &wire[..written], &mut out)
            .is_none());
        assert!(relay.seal(41, Kind::Ready, &body, &mut wire).is_none());
    }
    assert!(owner.set_readiness(id, 41, ready(&client, 9)).is_some());
    assert_eq!(owner.readiness(41).count(), 1);
    assert!(owner
        .ticket_for_readiness(readiness_id([9; 20]), 42)
        .is_some());
    client.track_readiness(41, ready(&client, 9)).unwrap();
    owner.tick(41 + READINESS_MS);
    assert_eq!(owner.readiness(41 + READINESS_MS).count(), 0);
    assert_eq!(owner.counts().unused_tickets, 1);
}

#[test]
fn readiness_is_unique_at_the_volunteer_and_opt_out_ends_all_tickets() {
    let mut owner = VolunteerTickets::new(100, &mut repeat(70)).unwrap();
    let volunteer = source(2, 4444);
    let first = exchange(&mut owner, 101, source(1, 3333), volunteer, 71);
    let second = exchange(&mut owner, 102, source(3, 3333), volunteer, 72);
    assert!(owner
        .set_readiness(first.serial(), 103, ready(&first, 9))
        .is_some());
    assert!(owner
        .set_readiness(second.serial(), 103, ready(&second, 9))
        .is_none());
    assert!(owner
        .set_readiness(second.serial(), 103, ready(&second, 10))
        .is_some());
    owner.mark_visited(first.serial(), 104);
    owner.clear();
    assert_eq!(owner.readiness(104).count(), 0);
    assert_eq!(owner.counts().unused_tickets, 1);
}

#[test]
fn four_volunteer_tickets_can_visit_but_only_one_route_wins() {
    use super::super::{
        admission_carrier::encode_volunteer_datagram,
        admission_wire::{Datagram, EDRA_HEADER_BYTES, EDRA_TAIL_BYTES, Flight, FlightDirection,
            Header, Kind as DatagramKind, RouteGrant, RouteNotice},
        volunteer_carrier::VolunteerCarrier,
        wire::{Context, MEMBER_ADMISSION, Message},
    };

    let mut owner = VolunteerTickets::new(0, &mut repeat(70)).unwrap();
    let mut carrier = VolunteerCarrier::new(0, &mut repeat(81)).unwrap();
    let volunteer = source(30, 4444);
    let tickets = std::array::from_fn::<_, PENDING_LIMIT, _>(|index| {
        let id = index as u8 + 1;
        let creator = source(id, 3333);
        let ticket = exchange(&mut owner, 40, creator, volunteer, 71 + id);
        owner.set_readiness(ticket.serial(), 41, ready(&ticket, id)).unwrap();
        (id, ticket.serial(), creator)
    });
    let mut attempts = Vec::new();
    for (id, serial, creator) in tickets {
        let guest = source(id + 10, 5555);
        let route = [id; 16];
        let selector = Header { kind: DatagramKind::Selector, route, nomination: 0, sequence: 0, cookie: [0; 8] };
        let mut wire = [0; WIRE_MAX];
        let len = encode_volunteer_datagram(selector, &readiness_id([id; 20]), &[0; EDRA_TAIL_BYTES], &mut wire).unwrap();
        let mut cookie = Vec::new();
        assert!(carrier.receive(42, (guest, &wire[..len]), &mut owner, true, |to, bytes| {
            assert_eq!(to, guest);
            assert_eq!(bytes.len(), EDRA_HEADER_BYTES + EDRA_TAIL_BYTES);
            cookie.extend_from_slice(bytes);
            true
        }), "another ticket's tentative visit must not block this cookie");
        let cookie = Datagram::decode_volunteer(&cookie).unwrap();
        assert_eq!(cookie.header.nomination, serial);
        let mut context = Context::fresh(191, [id; 16]);
        context.guest_offer |= MEMBER_ADMISSION;
        let hello = context.packet(Message::Hello, &[id; 16]);
        let header = Header { kind: DatagramKind::ReturnedHello, ..cookie.header };
        let len = encode_volunteer_datagram(header, &hello, cookie.tail, &mut wire).unwrap();
        assert!(carrier.receive(42, (guest, &wire[..len]), &mut owner, true, |to, _| to == creator));
        assert_eq!(carrier.live_route(42), None);
        attempts.push((serial, route, creator, guest, context, wire[..len].to_vec()));
    }

    // Carrier-side EDP3 flight ordering. The closed-worker test separately exercises
    // the PAKE and verifies the application seat; this seam takes authenticated ticket bodies.
    for (serial, route, creator, guest, context, _) in &mut attempts {
        context.host_offer = MEMBER_ADMISSION;
        for (host_kind, guest_kind, body) in [
            (Message::Challenge, Message::GuestShare, &[4; 65][..]),
            (Message::HostShare, Message::GuestConfirm, &[7; 32][..]),
        ] {
            let host_body = if host_kind == Message::Challenge { &[3; 16][..] } else { &[4; 65][..] };
            let packet = context.packet(host_kind, host_body);
            let mut flight = [0; FLIGHT_BODY_MAX];
            let len = Flight::encode_volunteer(*serial, *route, FlightDirection::CreatorToGuest, &packet, None, &mut flight).unwrap();
            assert!(carrier.control(44, (*serial, *creator, Kind::Flight, &flight[..len]), || false, |to, _| to == *guest));

            let flight = Header { kind: DatagramKind::Flight, nomination: *serial, route: *route, sequence: 0, cookie: [0; 8] };
            let mut wire = [0; WIRE_MAX];
            let packet = context.packet(guest_kind, body);
            let len = encode_volunteer_datagram(flight, &packet, &[0; EDRA_TAIL_BYTES], &mut wire).unwrap();
            assert!(carrier.receive(44, (*guest, &wire[..len]), &mut owner, true, |to, _| to == *creator));
        }
    }
    let grant = |nomination, route| RouteNotice {
        nomination,
        route,
        grant: Some(RouteGrant {
            attach: [4; 16],
            guest_key: Zeroizing::new([5; 32]),
            creator_key: Zeroizing::new([6; 32]),
        }),
    }.encode().unwrap();
    let winner = &attempts[1];
    assert!(carrier.control(45, (winner.0, winner.2, Kind::Route, &grant(winner.0, winner.1)[..]), || true, |_, _| false));
    assert_eq!(carrier.live_route(45), Some(winner.0));
    let loser = &attempts[0];
    let close = RouteNotice { nomination: loser.0, route: loser.1, grant: None }.encode().unwrap();
    assert!(!carrier.control(46, (loser.0, loser.2, Kind::Route, &close[..]), || false, |_, _| false));
    assert!(!carrier.control(46, (loser.0, loser.2, Kind::Route, &grant(loser.0, loser.1)[..]), || true, |_, _| false));
    assert_eq!(carrier.live_route(46), Some(winner.0));
    carrier.release(winner.0);
    assert!(!carrier.receive(47, (loser.3, &loser.5), &mut owner, true, |_, _| panic!("losing cookie reopened a closed visit")));
}
