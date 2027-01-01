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
    let mut registration = Registration::start(now, volunteer, &mut repeat(seed)).unwrap().unwrap();
    let mut probe = 0;
    assert!(registration.probe(now, |to, wire| {
        assert_eq!(to, volunteer);
        from_creator[..wire.len()].copy_from_slice(wire);
        probe = wire.len();
        true
    }));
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
    *ticket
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

/// Ruling b': both ends know a registration's resume id; a kept (resume-only) registration names it without a
/// published readiness, and a new registration's id is new: the old one finds nothing.
#[test]
fn a_kept_registration_takes_resumes_by_its_id_and_a_new_one_drops_the_old_id() {
    let mut owner = VolunteerTickets::new(0, &mut repeat(70)).unwrap();
    let (creator, volunteer) = (source(1, 3333), source(2, 4444));
    let mut client = exchange(&mut owner, 40, creator, volunteer, 71);
    let old = client.resume_id();
    assert_ne!(old, [0; 20]);
    assert_eq!(owner.ticket_mut(client.serial(), 41).unwrap().resume_id(), old, "both ends derive it");
    assert!(owner.resume_row(client.serial(), 41).is_none(), "neither published nor kept yet");

    // Keep: not published (no readiness row, nothing for a join), but the resume id names the ticket.
    let (mut wire, mut out) = ([0; WIRE_MAX], [0; CONTROL_BODY_MAX]);
    let written = client.seal(41, Kind::Keep, &READINESS_MS.to_be_bytes(), &mut wire).unwrap();
    let relay = owner.ticket_mut(client.serial(), 41).unwrap();
    let opened = relay.open(41, creator, &wire[..written], &mut out).unwrap();
    assert_eq!(opened.kind, Kind::Keep);
    assert!(relay.keep_for_resume(41, READINESS_MS));
    assert!(!relay.keep_for_resume(41, READINESS_MS + 1), "at most a readiness period");
    assert_eq!(owner.readiness(42).count(), 0);
    assert!(owner.ticket_for_resume(old, 42).is_some());
    let row = owner.resume_row(client.serial(), 42).unwrap();
    assert_eq!((row.id, row.until), (old, 41 + READINESS_MS));
    assert!(owner.ticket_for_readiness(old, 42).is_none(), "a resume id is no join's readiness");
    assert!(owner.ticket_for_resume(old, 41 + READINESS_MS).is_none(), "the keep runs out");

    // The creator registers again (a new lane registration): a new id; the old one names nothing.
    owner.revoke(client.serial());
    let again = exchange(&mut owner, 5_000, source(3, 3333), volunteer, 74);
    assert_ne!(again.resume_id(), old);
    let relay = owner.ticket_mut(again.serial(), 5_001).unwrap();
    assert!(relay.keep_for_resume(5_001, READINESS_MS));
    assert!(owner.ticket_for_resume(old, 5_002).is_none());
    assert!(owner.ticket_for_resume(again.resume_id(), 5_002).is_some());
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
        let len = encode_volunteer_datagram(selector, &crate::secure::driver::selector_body(readiness_id([id; 20]), None), &[0; EDRA_TAIL_BYTES], &mut wire).unwrap();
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

/// What the creator takes for the volunteer's answer: this attempt's number, from another port of the address it asked at
/// the most, once. A word from another port has every second Probe and no answer of its own.
#[test]
fn a_registration_moves_only_by_the_cookie_of_its_own_attempt() {
    let (volunteer, creator) = (source(7, 4_200), source(8, 4_200));
    let (moved, stranger) = (source(7, 4_301), source(9, 4_200));
    let mut owner = VolunteerTickets::new(0, &mut repeat(71)).unwrap();
    let mut out = [0; WIRE_MAX];
    let probe = |registration: &mut Registration, now| {
        let mut sent = None;
        registration.probe(now, |to, wire| { sent = Some((to, wire.to_vec())); true });
        sent
    };
    let mut answer = |wire: &[u8], out: &mut [u8]| {
        let len = owner.register(5, creator, wire, true, &mut repeat(72), out).unwrap().unwrap();
        out[..len].to_vec()
    };
    let mut old = Registration::start(0, volunteer, &mut repeat(1)).unwrap().unwrap();
    let replayed = answer(&probe(&mut old, 0).unwrap().1, &mut out);
    let mut registration = Registration::start(0, volunteer, &mut repeat(2)).unwrap().unwrap();
    let (to, first) = probe(&mut registration, 0).unwrap();
    assert_eq!(to, volunteer);
    let cookie = answer(&first, &mut out);
    assert!(!registration.word(stranger) && registration.word(moved));
    assert!(probe(&mut registration, 599).is_none(), "a word brings nothing forward");
    let sent: Vec<_> = (600..5_000).filter_map(|now| probe(&mut registration, now)).collect();
    assert_eq!(sent.iter().map(|(to, _)| *to).collect::<Vec<_>>(), [moved, volunteer, moved], "four Probes in all");
    assert!(sent.iter().all(|(_, wire)| *wire == first));
    for (from, wire) in [(moved, &replayed), (stranger, &cookie)] {
        assert!(matches!(registration.receive(10, from, wire, &mut repeat(3), &mut out).unwrap(), RegistrationEvent::Ignored));
        assert!(registration.unanswered());
    }
    assert!(matches!(registration.receive(10, moved, &cookie, &mut repeat(3), &mut out).unwrap(), RegistrationEvent::Send(_)));
    assert_eq!(registration.peer(), moved);
    assert!(!registration.word(source(7, 4_302)));
    assert!(matches!(registration.receive(11, volunteer, &cookie, &mut repeat(3), &mut out).unwrap(), RegistrationEvent::Ignored));
}
