//! Host test fixture for products (Ruling 1267): one completed join through an admitted
//! member, with every real object handed to the caller. It runs the same steps as
//! `admission_fixtures::carried_visit(Join)` and stops at the committed carried seat.
//! Only discovery is scripted; UDP uses the workers' own rendezvous sockets.
use super::super::{
    member_control::{MemberControl, Roster},
    relay::RelayForwarder,
    AdmissionEndpoint, SeatId,
};
use super::*;

const WALL: u64 = 37_800;
/// The carried join starts at this monotonic time; the direct member joined before it.
pub const NEXT_JOIN: u64 = 200;
const ATTACH_CHALLENGE: [u8; 16] = [8; 16];
const ATTACH_FIELDS: &[u8] = b"room admission fixture";

/// The three workers of one carried join and every object a product wires.
pub struct CarriedJoin {
    /// The creator's worker, with the carried seat committed.
    pub creator: Box<SecureRendezvous>,
    /// The carrying member's worker (its room socket).
    pub member: Box<SecureRendezvous>,
    /// The joining guest's worker (its room socket).
    pub guest: Box<SecureRendezvous>,
    /// The carrier's seat at the creator, the creator's control for it, and its own control.
    pub carrier_seat: SeatId,
    pub carrier_at_creator: Box<MemberControl>,
    pub carrier_control: Box<MemberControl>,
    /// The carrier's forwarder after `admission_begin` and the nomination.
    pub forwarder: Box<RelayForwarder>,
    /// The carried guest's seat at the creator, with its observed address.
    pub seat: SeatId,
    pub observed: Option<SocketAddrV4>,
    /// The guest's tunnel endpoint, attached; the creator's control for the guest; the
    /// guest's own control.
    pub endpoint: Box<AdmissionEndpoint>,
    pub guest_at_creator: Box<MemberControl>,
    pub guest_control: Box<MemberControl>,
    /// Batch 2: the carried guest's session kept for path changes and resume.
    pub guest_session: Option<Box<crate::secure::host::session_paths::SeatSession>>,
    /// co11: the creator's room endpoints the guest's handoff carried (none unless its search gave some).
    pub creator_room: [Option<SocketAddrV4>; super::super::member_control::PAIR_CANDIDATES_MAX],
    /// Where each worker's socket is bound.
    pub creator_addr: SocketAddrV4,
    pub member_addr: SocketAddrV4,
    pub guest_addr: SocketAddrV4,
    /// The monotonic time the join completed.
    pub joined_at: u64,
}

/// Which worker's socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side3 { Creator, Member, Guest }

impl CarriedJoin {
    fn worker(&mut self, side: Side3) -> &mut SecureRendezvous {
        match side { Side3::Creator => &mut self.creator, Side3::Member => &mut self.member, Side3::Guest => &mut self.guest }
    }

    /// Send `bytes` from that worker's socket to `to`.
    pub fn send_raw(&mut self, from: Side3, to: SocketAddrV4, bytes: &[u8]) -> bool {
        self.worker(from).dht.send_raw(to, bytes).is_ok()
    }

    /// The next raw datagram that worker's socket received, with its source.
    pub fn next_raw(&mut self, side: Side3) -> Option<(SocketAddrV4, Vec<u8>)> {
        next_raw(self.worker(side))
    }

    /// The roster of the three, sealed by the creator for the carrier and for the guest.
    pub fn roster(&mut self) -> Roster {
        let guest = self.guest_control.grant().member;
        let roster = synchronize_carrier_roster(&self.creator, &mut self.carrier_at_creator, &mut self.carrier_control, Some(guest));
        let mut wire = [0; 256];
        let len = self.guest_at_creator.seal_roster(roster, &mut wire).unwrap();
        assert_eq!(self.guest_control.open_roster(&wire[..len]), Some(roster));
        roster
    }
}

fn worker(side: Side, now: u64, draw: u8, admission: bool) -> Box<SecureRendezvous> {
    let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    let dht = Rendezvous(crate::room::Room::new(bind, &[], false).unwrap());
    let code = RoomCode::parse([b'1'; 8]).unwrap();
    let mut clock = WorkerClock::new(now);
    clock.fixed = Some(now);
    let mut entropy = |bytes: &mut [u8]| {
        bytes.fill(draw);
        Ok(())
    };
    if matches!(side, Side::Host) {
        let mut creator = SecureRendezvous::new_host(dht, 4, code, None, WALL, now, &mut entropy).unwrap();
        assert!(creator.enable_room_routing());
        assert!(creator.enable_creator_links(true));
        assert!(creator.enable_local_endpoint_reports());
        assert!(creator.enable_member_admission(admission));
        creator.clock = clock;
        creator.dht.0.fixture_ack(creator.routes.main.into(), creator.generation);
        creator.tick(WALL, now, &mut entropy).unwrap();
        creator
    } else {
        let mut guest = SecureRendezvous::new_timed(dht, side, code, None, WALL, clock, &mut entropy).unwrap();
        assert!(guest.enable_room_routing());
        assert!(guest.enable_creator_links(true));
        assert!(guest.enable_member_admission(admission));
        guest
    }
}

fn turn(worker: &mut SecureRendezvous, now: u64, draw: u8) {
    worker.clock.fixed = Some(now);
    worker.tick(WALL + now / 1_000, now, &mut |bytes: &mut [u8]| {
        bytes.fill(draw);
        Ok(())
    }).unwrap();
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
    creator: &SecureRendezvous, at_creator: &mut MemberControl, own: &mut MemberControl, joined: Option<[u8; 16]>,
) -> Roster {
    let creator_id = [1; 16];
    let mut ids = [[0; 16]; MAX_ROOM_MEMBERS];
    ids[0] = creator_id;
    ids[1] = at_creator.grant().member;
    if let Some(joined) = joined { ids[2] = joined; }
    let count = if joined.is_some() { 3 } else { 2 };
    ids[..count].sort_unstable();
    let roster = Roster::new(creator.roster_generation().unwrap(), creator_id, ids).unwrap();
    let mut wire = [0; 256];
    let len = at_creator.seal_roster(roster, &mut wire).unwrap();
    assert_eq!(own.open_roster(&wire[..len]), Some(roster));
    roster
}

/// One completed join through an admitted member: the direct member joins first, is
/// nominated, carries the guest's handshake, and the creator commits the carried seat.
pub fn carried_join() -> CarriedJoin {
    carried_join_with_before_commit(|_, _, _| {})
}

fn carried_join_with_before_commit(
    before_commit: impl FnOnce(&mut SecureRendezvous, &mut SecureRendezvous, u64),
) -> CarriedJoin {
    carried_join_with(|_, _| {}, before_commit)
}

fn carried_join_with(
    before_join: impl FnOnce(&mut SecureRendezvous, u64),
    before_commit: impl FnOnce(&mut SecureRendezvous, &mut SecureRendezvous, u64),
) -> CarriedJoin {
    let mut creator = worker(Side::Host, 0, 0x91, true);
    // The direct member.
    let mut member = worker(Side::Guest, 0, 0x31, true);
    member.offer(creator.bound(), EpochWindow::at(WALL).current, 1);
    let mut direct = None;
    for now in 1..NEXT_JOIN {
        turn(&mut member, now, 0x31);
        turn(&mut creator, now, 0x91);
        let Some(handoff) = member.take_handoff() else { continue };
        let mut guest = handoff.authenticated;
        let attachment = creator.next_attachment().expect("creator issued a seat");
        let proof = guest.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
        assert!(creator.verify_attach(attachment.seat, attachment.peer, now, &ATTACH_CHALLENGE, ATTACH_FIELDS, &proof));
        assert!(creator.attached(attachment.seat, now));
        let at_creator = creator.take_seat_control(attachment.seat, now).unwrap();
        let own = guest.take_member_control().unwrap();
        direct = Some((attachment.seat, at_creator, own));
        break;
    }
    let (carrier_seat, mut carrier_at_creator, mut carrier_control) = direct.expect("direct control member admitted");
    synchronize_carrier_roster(&creator, &mut carrier_at_creator, &mut carrier_control, None);

    let mut entropy = |bytes: &mut [u8]| {
        bytes.fill(0x92);
        Ok(())
    };
    let mut forwarder = RelayForwarder::new(carrier_control.grant().member);
    assert!(forwarder.admission_begin(&mut carrier_control, NEXT_JOIN, &mut entropy).unwrap());
    let mut nomination = [0; super::super::ADMISSION_CONTROL_MAX];
    let len = creator.admission_nominate(carrier_seat, &mut carrier_at_creator, (WALL, NEXT_JOIN), &mut nomination).unwrap();
    assert!(forwarder.admission_control(&mut carrier_control, NEXT_JOIN, &nomination[..len], |_, _| false));

    let (member_addr, creator_addr) = (member.bound(), creator.bound());
    let mut guest = worker(Side::Guest, NEXT_JOIN, 0x53, true);
    assert!(guest.enable_local_endpoint_reports());
    let guest_addr = guest.bound();
    guest.admission_hints = vec![(member_addr, EpochWindow::at(WALL).current)];
    before_join(&mut guest, NEXT_JOIN);
    let mut joined = None;
    for now in (NEXT_JOIN..NEXT_JOIN + JOIN_WINDOW_MS).step_by(10) {
        turn(&mut guest, now, 0x53);
        creator.clock.fixed = Some(now);
        if let Some((source, udp)) = next_raw(&mut member) {
            let mut sealed = None;
            assert!(forwarder.admission_receive(
                &mut carrier_control, now, (source, &udp),
                |to, wire| to == guest_addr && member.dht.send_raw(to, wire).is_ok(),
                |wire| { sealed = Some(wire.to_vec()); true },
            ));
            if let Some(sealed) = sealed {
                let mut responses = Vec::new();
                creator.admission_control((carrier_seat, &mut carrier_at_creator), &sealed, (WALL, now), &mut entropy, |wire| {
                    responses.push(wire.to_vec());
                    true
                }).unwrap();
                for response in responses {
                    assert!(forwarder.admission_control(&mut carrier_control, now, &response,
                        |to, wire| to == guest_addr && member.dht.send_raw(to, wire).is_ok()));
                }
            }
        }
        if let Some(handoff) = guest.take_handoff() {
            joined = Some((now, handoff.authenticated));
            break;
        }
    }
    let (joined_at, mut authenticated) = joined.expect("the admitted member carried the join");
    let attach = creator.next_carried_attachment(joined_at).expect("typed carried attachment");
    let proof = authenticated.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
    assert!(creator.verify_carried_attach(attach.seat, joined_at, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof)));
    before_commit(&mut creator, &mut guest, joined_at);
    assert!(creator.commit_carried(attach.seat, joined_at));
    let mut endpoint = authenticated.take_admission_endpoint().expect("the guest's tunnel endpoint");
    assert!(endpoint.attached(joined_at));
    let guest_at_creator = creator.take_seat_control(attach.seat, joined_at).unwrap();
    let guest_control = authenticated.take_member_control().unwrap();
    let guest_session = authenticated.take_seat_session();
    let creator_room = authenticated.creator_room();
    CarriedJoin {
        creator, member, guest, carrier_seat, carrier_at_creator, carrier_control, forwarder,
        seat: attach.seat, observed: attach.observed, endpoint, guest_at_creator, guest_control, guest_session, creator_room,
        creator_addr, member_addr, guest_addr, joined_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn offer_discovered(creator: &mut SecureRendezvous, endpoint: SocketAddrV4, now: u64) {
        creator.offer_values(
            RendezvousEvent {
                generation: creator.generation,
                target: Some(creator.routes.peer_symmetric.into()),
                values: vec![endpoint],
                ..Default::default()
            },
            now,
        );
    }

    fn received(worker: &mut SecureRendezvous, kind: Message) -> bool {
        std::iter::from_fn(|| next_raw(worker))
            .any(|(_, packet)| Frame::parse(&packet).is_some_and(|frame| frame.kind == kind))
    }

    #[test]
    fn carried_commit_cancels_only_its_speculative_ready_until_release() {
        for active in [false, true] {
            let mut room = carried_join_with_before_commit(|creator, guest, now| {
                offer_discovered(creator, guest.bound(), now);
                assert!(creator.turns.line().iter().any(|(route, _)| route.endpoint == guest.bound()));
                if active {
                    turn(creator, now, 0x91);
                    assert!(creator.candidates.iter().any(|candidate| candidate.route.endpoint == guest.bound()));
                    assert!(received(guest, Message::Ready), "a provisional seat does not suppress Ready");
                }
            });
            let same = room.guest_addr;
            let cancelled = !room.creator.turns.line().iter().any(|(route, _)| route.endpoint == same)
                && !room.creator.candidates.iter().any(|candidate| candidate.route.endpoint == same);

            let epoch = room.creator.current.epoch();
            let mut other_tag = room.creator.current.room_tag();
            other_tag[0] ^= 1;
            let now = room.joined_at + READY_MS;
            room.creator.offer_tagged(same, epoch, other_tag, now);
            assert!(room.creator.turns.line().iter().any(|(route, _)| route.room_tag == other_tag));
            let times = [now, now + READY_TTL_MS, now + JOIN_WINDOW_MS];
            let mut newcomers = times.map(|time| worker(Side::Guest, time, 0x73, true));
            for (now, other) in times.into_iter().zip(&mut newcomers) {
                offer_discovered(&mut room.creator, same, now);
                offer_discovered(&mut room.creator, other.bound(), now);
                turn(&mut room.creator, now, 0x91);
                assert!(!received(&mut room.guest, Message::Ready), "held tuple received Ready (active={active})");
                assert!(received(other, Message::Ready), "another candidate still progresses");
            }

            assert!(cancelled, "carried commit must cancel speculative Ready (active={active})");

            let now = now + JOIN_WINDOW_MS + READY_MS;
            let hello = Context::fresh(epoch, [0x71; 16])
                .packet(Message::Hello, &room.creator.current.room_tag());
            assert!(room.send_raw(Side3::Guest, room.creator_addr, &hello));
            turn(&mut room.creator, now, 0x91);
            assert!(received(&mut room.guest, Message::Challenge), "a valid Hello still gets a Challenge");

            assert!(room.creator.release(room.seat));
            offer_discovered(&mut room.creator, same, now + READY_MS);
            turn(&mut room.creator, now + READY_MS, 0x91);
            assert!(received(&mut room.guest, Message::Ready), "release makes the tuple eligible again");
        }
    }

    /// Ruling 1366, the visit table: after one carried join, another newcomer joins through the same member, so the
    /// creator holds more than one carried visit on that carrier's seat. One carried player leaving ends
    /// its own visit alone; the carrier leaving ends both.
    #[test]
    fn another_join_through_the_same_member_and_one_leaving_alone() {
        let mut room = carried_join();
        // As a product does after each join: the new roster to the carrier and the guest.
        room.roster();
        let mut entropy = |bytes: &mut [u8]| {
            bytes.fill(0x94);
            Ok(())
        };
        let start = room.joined_at + 20;
        let open_at_start = room.creator.availability(start) == Availability::Open;
        let occupancy = room.creator.occupancy(start).map(|counts| (counts.capacity, counts.reserved, counts.attaching, counts.members));
        let mut newcomer = worker(Side::Guest, start, 0x57, true);
        assert!(newcomer.enable_local_endpoint_reports());
        let newcomer_addr = newcomer.bound();
        newcomer.admission_hints = vec![(room.member_addr, EpochWindow::at(WALL).current)];
        let mut joined = None;
        let (mut raw, mut taken, mut sealed_count, mut answered) = (0, 0, 0, 0);
        for now in (start..start + JOIN_WINDOW_MS).step_by(10) {
            turn(&mut newcomer, now, 0x57);
            // The creator's own pass, as a product runs it: it reopens admission after the first carried commit.
            turn(&mut room.creator, now, 0x91);
            if let Some((source, udp)) = next_raw(&mut room.member) {
                raw += 1;
                let mut sealed = None;
                let member = &mut room.member;
                taken += usize::from(room.forwarder.admission_receive(
                    &mut room.carrier_control, now, (source, &udp),
                    |to, wire| to == newcomer_addr && member.dht.send_raw(to, wire).is_ok(),
                    |wire| { sealed = Some(wire.to_vec()); true },
                ));
                if let Some(sealed) = sealed {
                    sealed_count += 1;
                    let mut responses = Vec::new();
                    room.creator.admission_control((room.carrier_seat, &mut room.carrier_at_creator), &sealed, (WALL, now), &mut entropy, |wire| {
                        responses.push(wire.to_vec());
                        true
                    }).unwrap();
                    answered += responses.len();
                    for response in responses {
                        room.forwarder.admission_control(&mut room.carrier_control, now, &response,
                            |to, wire| to == newcomer_addr && member.dht.send_raw(to, wire).is_ok());
                    }
                }
            }
            if let Some(handoff) = newcomer.take_handoff() {
                joined = Some((now, handoff.authenticated));
                break;
            }
        }
        let Some((now, authenticated)) = joined else {
            panic!(
                "the same member carries another join beside the first: raw {raw}, carrier took {taken}, sealed {sealed_count}, \
                 creator answers {answered}; creator open at start {open_at_start}, seats {occupancy:?}"
            );
        };
        let attach = room.creator.next_carried_attachment(now).expect("its carried attachment");
        assert_ne!(attach.seat, room.seat);
        let proof = authenticated.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
        assert!(room.creator.verify_carried_attach(attach.seat, now, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof)));
        assert!(room.creator.commit_carried(attach.seat, now));
        assert_eq!(room.creator.occupancy(now).unwrap().members, 4);

        let payload = b"carried joins";
        let mut wire = [0; super::super::super::ADMISSION_WIRE_MAX];
        assert!(room.creator.seal_carried(room.seat, now, payload, &mut wire).is_some());
        assert!(room.creator.seal_carried(attach.seat, now, payload, &mut wire).is_some());

        // The first carried player leaves: its visit ends, the newcomer's is untouched.
        assert!(room.creator.release(room.seat));
        room.creator.admission_service((room.carrier_seat, &mut room.carrier_at_creator), now + 10, |_| true);
        assert!(room.creator.seal_carried(room.seat, now + 10, payload, &mut wire).is_none());
        assert!(room.creator.seal_carried(attach.seat, now + 10, payload, &mut wire).is_some(), "the newcomer's carried join goes on");

        // The carrier leaves: both of its visits end.
        assert!(room.creator.release(room.carrier_seat));
        assert!(room.creator.seal_carried(attach.seat, now + 20, payload, &mut wire).is_none());
    }

    /// co11: the carried guest's handoff carries the creator's room endpoint its own search found (here
    /// one that never answers, so the join went through the member); without one it is empty.
    #[test]
    fn a_carried_handoff_carries_the_creator_room_from_its_own_search() {
        let silent = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(silent_addr) = silent.local_addr().unwrap() else { panic!("v4") };
        let room = carried_join_with(
            |guest, now| {
                let event = RendezvousEvent {
                    generation: guest.generation,
                    target: Some(guest.routes.peer.into()),
                    values: vec![silent_addr],
                    ..Default::default()
                };
                guest.offer_values(event, now);
            },
            |_, _, _| {},
        );
        assert_eq!(room.creator_room[0], Some(silent_addr), "the record's creator endpoint, beside peer");
        assert!(room.creator_room[1..].iter().all(Option::is_none));
        assert_ne!(Some(room.member_addr), room.creator_room[0], "never the carrier's tuple");
        assert!(carried_join().creator_room.iter().all(Option::is_none), "none found: today's behaviour");
    }

    /// Everybody in the room writes its record. The node that answers first may name the carrier before the creator; the
    /// carried player's direct tries go to the creator all the same (Eden hub case R6: 0 of 8 once the record was
    /// looked for alone).
    #[test]
    fn a_carried_player_tries_the_creator_before_a_member() {
        let mut guest = worker(Side::Guest, 0, 0x61, true);
        let at = |host, port| SocketAddrV4::new(Ipv4Addr::new(23, 1, 1, host), port);
        let (creator, member) = (at(1, 24_488), at(2, 24_001));
        let (main, members, generation) = (guest.routes.peer, guest.current.member_admission_id(), guest.generation);
        for (target, values) in [(main, vec![member, creator]), (members, vec![member])] {
            guest.offer_values(RendezvousEvent { generation, target: Some(target.into()), values, ..Default::default() }, 0);
        }
        assert_eq!(guest.creator_places(), [creator, member]);
    }

    /// co11: a new generation replaces the creator's room endpoints; the record's order is kept, no
    /// duplicates, at most a pair's candidate count.
    #[test]
    fn a_new_generation_replaces_the_creator_room() {
        let mut guest = worker(Side::Guest, 0, 0x61, true);
        let at = |port| SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), port);
        for port in [1, 2, 2, 3, 4, 5] {
            guest.remember_creator_room(1, at(port));
        }
        assert_eq!(guest.creator_room, Some((1, vec![at(1), at(2), at(3), at(4)])));
        guest.remember_creator_room(2, at(9));
        assert_eq!(guest.creator_room, Some((2, vec![at(9)])));
    }

    /// Everybody in the room writes the room's record, not only the creator. A volunteer told of a member opens its
    /// router for that one, and the creator's registration never gets in (mesh rig, a creator behind a symmetric NAT,
    /// whose record is the second one looked up: the one knock went to the member in 4 rows of 4).
    #[test]
    fn a_volunteer_is_told_of_the_creator_and_not_of_a_member_or_this_players_own_ports() {
        let mut guest = worker(Side::Guest, 0, 0x61, true);
        let at = |host, port| SocketAddrV4::new(Ipv4Addr::new(23, 1, 1, host), port);
        let (creator, member, own) = (at(1, 24_488), at(2, 24_001), at(3, 24_165));
        guest.observed = Some(own);
        let (main, symmetric) = (guest.routes.peer, guest.routes.peer_symmetric);
        let (members, generation) = (guest.current.member_admission_id(), guest.generation);
        let mut answer = |target: [u8; 20], values: Vec<SocketAddrV4>| {
            guest.offer_values(RendezvousEvent { generation, target: Some(target.into()), values, ..Default::default() }, 0);
            guest.creator_named()
        };
        assert_eq!(answer(main, vec![member]), Some(member), "no other is known yet");
        // This player's own ports come back from the same record and take no place from the creator.
        answer(symmetric, vec![at(3, 24_246), at(3, 24_434), at(3, 24_703), at(3, 24_704)]);
        answer(symmetric, vec![creator]);
        assert_eq!(answer(members, vec![member]), Some(creator));
    }

    #[test]
    fn exported_carried_join_has_a_live_seat_and_three_worker_sockets() {
        let mut room = carried_join();
        let roster = room.roster();
        let carrier = room.carrier_control.grant().member;
        let guest = room.guest_control.grant().member;
        assert_ne!(room.carrier_seat, room.seat);
        assert_ne!(carrier, guest);
        assert!(roster.members().contains(&carrier));
        assert!(roster.members().contains(&guest));
        assert_eq!(room.observed, Some(room.guest_addr));
        assert!((NEXT_JOIN..NEXT_JOIN + JOIN_WINDOW_MS).contains(&room.joined_at));
        assert_eq!(room.creator.bound(), room.creator_addr);
        assert_eq!(room.member.bound(), room.member_addr);
        assert_eq!(room.guest.bound(), room.guest_addr);
        assert_eq!(room.creator.occupancy(room.joined_at).unwrap().members, 3);

        let now = room.joined_at;
        let payload = b"fixture";
        let mut wire = [0; super::super::super::ADMISSION_WIRE_MAX];
        let (destination, len) = room.endpoint.seal(now, payload, &mut wire).unwrap();
        assert_eq!(destination, room.member_addr);
        assert!(room.send_raw(Side3::Guest, destination, &wire[..len]));
        let (source, packet) = room.next_raw(Side3::Member).unwrap();
        assert_eq!(source, room.guest_addr);
        let mut forwarded = [0; super::super::super::ADMISSION_WIRE_MAX];
        let len = room.forwarder.admission_forward(
            &mut room.carrier_control,
            now,
            (source, &packet),
            &mut forwarded,
            |to, _| to == room.creator_addr,
        ).unwrap();
        assert!(room.send_raw(Side3::Member, room.creator_addr, &forwarded[..len]));
        let (source, packet) = room.next_raw(Side3::Creator).unwrap();
        assert_eq!(source, room.member_addr);
        let mut scratch = [0; super::super::super::admission_tunnel::INNER_MAX];
        let mut opened = [0; super::super::super::ADMISSION_DATAGRAM_MAX];
        assert_eq!(
            room.creator.open_carried(source, now, &packet, &mut scratch, &mut opened),
            Some((room.seat, payload.len()))
        );
        assert_eq!(&opened[..payload.len()], payload);
    }

    /// Batch 2 red cases (DESIGN-paths.md).
    mod session_red;

    /// §12 end to end through the product entries.
    mod resume_e2e;
}
