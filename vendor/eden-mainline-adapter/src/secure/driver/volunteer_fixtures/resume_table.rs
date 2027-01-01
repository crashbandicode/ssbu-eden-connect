//! DESIGN-paths §12, the closing table (coordinator): every start × every end of a seat's room
//! connection, driven by ONE loop over ONE fixture: a FULL room (creator, members R and M, player J;
//! volunteers V1 and V2 outside it). From {direct, member, volunteer} to {direct, member, volunteer
//! other than the lost one}. Each row: the same session (the seat's one SeatSession and the creator's
//! seat id; no second seat), gameplay delivered both ways after the move, at most two seconds from the
//! last delivery before the loss to the first after it, the room full throughout.
//!
//! The fabric gives each actor one address, so "→ direct" is the seat proving its session from a new
//! address (actor `MOVED`), as a player whose old path died does. Lane bytes are passed between the real
//! objects (carrier forwarder, creator driver, seat), as a product's socket gate does; the volunteers and
//! the seat's volunteer lane run on the fabric's sockets. Before the loss a direct seat's creator → seat
//! traffic is plain ENet (no core object), so a direct start checks seat → creator only before the loss.
use super::*;
use crate::secure::{admission_endpoint::AdmissionEndpoint, member_control::MemberControl, MemberResume, MemberResumeStep, SeatId};

/// A second seated member (a creator route slot in other tests, no worker there).
const MEMBER2: usize = SEATED_ACTORS;
/// The seat's new address for the direct end.
const MOVED: usize = SEATED_ACTORS + 1;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Lane {
    Direct,
    Member,
    Volunteer,
}

/// Where the seat's room connection rides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    Direct(usize),
    Member(usize),
    Volunteer(usize),
}

type Rng = Box<dyn FnMut(&mut [u8]) -> io::Result<()>>;

fn rng(seed: u8) -> Rng {
    let mut source = entropy(seed);
    Box::new(move |out: &mut [u8]| source.fill(out))
}

/// A seated member that carries for the room.
struct Carrier {
    actor: usize,
    seat: SeatId,
    at_creator: Box<MemberControl>,
    own: Box<MemberControl>,
    forwarder: Box<RelayForwarder>,
}

struct Room {
    fabric: Arc<Mutex<Fabric>>,
    began: Instant,
    host: Box<SecureRendezvous>,
    volunteers: Vec<Box<SecureRendezvous>>,
    carriers: Vec<Carrier>,
    host_rng: Rng,
    volunteer_rng: [Rng; 2],
    control_rng: Rng,
    relay: Box<RelayForwarder>,
}

impl Room {
    fn tick(&mut self, now: u64) {
        advance(&self.fabric, self.began, now);
        turn(&mut self.host, now, &mut self.host_rng);
        for (volunteer, rng) in self.volunteers.iter_mut().zip(&mut self.volunteer_rng) {
            turn(volunteer, now, rng);
        }
        // The creator's service toward each carrier (nominations, Keep, Close), as a product runs it.
        for carrier in &mut self.carriers {
            let mut sent = Vec::new();
            self.host.admission_service((carrier.seat, &mut carrier.at_creator), now, |wire| {
                sent.push(wire.to_vec());
                true
            });
            for wire in sent {
                carrier.forwarder.admission_control(&mut carrier.own, now, &wire, |_, _| false);
            }
        }
    }

    /// The roster of every active member (the creator, the carriers and, once seated, the player), sealed
    /// by the creator to each.
    fn roster(&mut self, player: Option<(&mut MemberControl, &mut MemberControl)>) {
        let mut ids = [[0; 16]; MAX_ROOM_MEMBERS];
        let mut count = 1;
        ids[0] = [1; 16];
        for carrier in &self.carriers {
            ids[count] = carrier.at_creator.grant().member;
            count += 1;
        }
        if let Some((at, _)) = &player {
            ids[count] = at.grant().member;
            count += 1;
        }
        ids[..count].sort_unstable();
        let roster = Roster::new(self.host.roster_generation().unwrap(), [1; 16], ids).unwrap();
        let mut frame = [0; 512];
        for carrier in &mut self.carriers {
            let len = carrier.at_creator.seal_roster(roster, &mut frame).expect("a member's roster");
            assert_eq!(carrier.own.open_roster(&frame[..len]), Some(roster));
        }
        if let Some((at, own)) = player {
            let len = at.seal_roster(roster, &mut frame).expect("the player's roster");
            assert_eq!(own.open_roster(&frame[..len]), Some(roster));
        }
    }

    /// A carrier takes a datagram from `source`, as its product's socket gate hands it over: a sealed
    /// tunnel datagram is forwarded, anything else is admission (cookie back, flights to and from the
    /// creator). What it sends on, with the destination.
    fn through_carrier(&mut self, carrier_actor: usize, now: u64, (source, wire): (SocketAddrV4, &[u8])) -> Vec<(SocketAddrV4, Vec<u8>)> {
        let mut out = Vec::new();
        let index = self.carriers.iter().position(|carrier| carrier.actor == carrier_actor).expect("a carrier");
        let creator = actor(HOST);
        if Datagram::decode(wire).is_some_and(|datagram| datagram.header.kind == Kind::Sealed) {
            let carrier = &mut self.carriers[index];
            let mut forwarded = [0; ADMISSION_WIRE_MAX];
            let mut to = None;
            if let Some(len) = carrier.forwarder.admission_forward(&mut carrier.own, now, (source, wire), &mut forwarded, |next, _| {
                to = Some(next);
                true
            }) {
                out.push((to.unwrap_or(if source == creator { actor(GUEST) } else { creator }), forwarded[..len].to_vec()));
            }
            return out;
        }
        let mut sealed = Vec::new();
        let carrier = &mut self.carriers[index];
        carrier.forwarder.admission_receive(
            &mut carrier.own,
            now,
            (source, wire),
            |to, bytes| {
                out.push((to, bytes.to_vec()));
                true
            },
            |bytes| {
                sealed.push(bytes.to_vec());
                true
            },
        );
        for control in sealed {
            let mut answers = Vec::new();
            let carrier = &mut self.carriers[index];
            self.host
                .admission_control((carrier.seat, &mut carrier.at_creator), &control, (UTC, now), &mut self.control_rng, |wire| {
                    answers.push(wire.to_vec());
                    true
                })
                .unwrap();
            for answer in answers {
                carrier.forwarder.admission_control(&mut carrier.own, now, &answer, |to, bytes| {
                    out.push((to, bytes.to_vec()));
                    true
                });
            }
        }
        out
    }
}

/// The seat: its worker (joins, the volunteer lane), its session, its lane end, its controls.
struct Seat {
    worker: Box<SecureRendezvous>,
    rng: Rng,
    seat: SeatId,
    session: Box<crate::secure::SeatSession>,
    endpoint: Option<Box<AdmissionEndpoint>>,
    control: Box<MemberControl>,
    at_creator: Box<MemberControl>,
    path: Path,
    moved: Box<SecureRendezvous>,
}

/// A real direct join of a member, its forwarder, and (later) the creator's nomination.
fn seat_member(room: &mut Room, actor: usize, start: u64) -> u64 {
    let mut member_rng = entropy(actor as u8 * 17 + 3);
    advance(&room.fabric, room.began, start);
    let mut member = worker(&room.fabric, actor, start, &mut member_rng);
    let (at, handoff) = (start..start + JOIN_WINDOW_MS)
        .step_by(STEP as usize)
        .find_map(|now| {
            room.tick(now);
            turn(&mut member, now, &mut member_rng);
            member.take_handoff().map(|handoff| (now, handoff))
        })
        .expect("a member joins directly");
    let mut authenticated = handoff.authenticated;
    let proof = authenticated.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
    let attach = room.host.next_attachment().expect("the member's attachment");
    assert!(room.host.verify_attach(attach.seat, attach.peer, at, &ATTACH_CHALLENGE, ATTACH_FIELDS, &proof));
    assert!(room.host.attached(attach.seat, at));
    let at_creator = room.host.take_seat_control(attach.seat, at).unwrap();
    let own = authenticated.take_member_control().unwrap();
    let forwarder = RelayForwarder::new(own.grant().member);
    room.carriers.push(Carrier { actor, seat: attach.seat, at_creator, own, forwarder });
    at
}

/// The shared fixture: two volunteers publishing, the creator, members R and M seated and nominated.
fn open_room() -> (Room, u64) {
    let began = Instant::now();
    let fabric = new_fabric(false, false);
    fabric.lock().unwrap().second_pair = true;
    let mut volunteer_rng = [rng(151), rng(171)];
    advance(&fabric, began, 0);
    let activity = VolunteerActivity { opted_in: true, allow_new: true, ..VolunteerActivity::default() };
    let mut volunteers = vec![
        worker(&fabric, VOLUNTEER, 0, &mut volunteer_rng[0]),
        worker(&fabric, VOLUNTEER2, 0, &mut volunteer_rng[1]),
    ];
    volunteers[0].volunteer_service(0, activity, &mut volunteer_rng[0]).unwrap();
    volunteers[1].volunteer_service(0, activity, &mut volunteer_rng[1]).unwrap();
    let host_start = (0..6_000)
        .step_by(STEP as usize)
        .find(|&now| {
            advance(&fabric, began, now);
            turn(&mut volunteers[0], now, &mut volunteer_rng[0]);
            turn(&mut volunteers[1], now, &mut volunteer_rng[1]);
            let wire = fabric.lock().unwrap();
            [VOLUNTEER, VOLUNTEER2].iter().all(|&seat| {
                (0..CANDIDATES as u8).any(|ordinal| wire.record_exists(super::super::volunteer_discovery::directory(ordinal), seat))
            })
        })
        .expect("both volunteers publish a directory entry");
    fabric.lock().unwrap().room_capacity = 4;
    let mut host_rng = rng(11);
    let mut host = worker(&fabric, HOST, host_start, &mut host_rng);
    assert!(host.enable_session_paths(true));
    let readiness = readiness_id(host.current.volunteer_readiness_seed());
    fabric.lock().unwrap().readiness = Some(readiness);
    let mut room = Room {
        fabric,
        began,
        host,
        volunteers,
        carriers: Vec::new(),
        host_rng,
        volunteer_rng,
        control_rng: rng(0x93),
        relay: RelayForwarder::new([3; 16]),
    };
    let seated = seat_member(&mut room, SEATED_MEMBER, host_start);
    let seated = seat_member(&mut room, MEMBER2, seated + STEP);
    // Both members begin carrying and are nominated (the room has a place: 3 of 4).
    room.roster(None);
    let now = seated + STEP;
    room.tick(now);
    for index in 0..room.carriers.len() {
        let carrier = &mut room.carriers[index];
        assert!(carrier.forwarder.admission_begin(&mut carrier.own, now, &mut room.control_rng).unwrap());
        let mut frame = [0; crate::secure::ADMISSION_CONTROL_MAX];
        let len = room.host.admission_nominate(carrier.seat, &mut carrier.at_creator, (UTC, now), &mut frame).expect("nominated");
        assert!(carrier.forwarder.admission_control(&mut carrier.own, now, &frame[..len], |_, _| false));
    }
    // Ruling 1407: the creator keeps no volunteer; the player picks its own.
    (room, now + STEP)

}

/// J joins over `start`, filling the room (4 of 4).
fn join(room: &mut Room, start: Lane, at: u64) -> (Seat, u64) {
    let mut seat_rng = rng(81);
    let carrier = SEATED_MEMBER;
    let first = VOLUNTEER;
    {
        let mut wire = room.fabric.lock().unwrap();
        wire.direct = start == Lane::Direct;
        // A volunteer start goes through the volunteer the player reaches (V1); no volunteer for the others.
        for volunteer in [VOLUNTEER, VOLUNTEER2] {
            if start != Lane::Volunteer || volunteer != first {
                wire.pair_blocked.insert((GUEST, volunteer));
            }
        }
        if start == Lane::Volunteer {
            // The members do not answer (their products are not run here): the volunteer stage opens.
            wire.guest_blocked.insert(SEATED_MEMBER);
            wire.guest_blocked.insert(MEMBER2);
        }
    }
    advance(&room.fabric, room.began, at);
    let mut guest = worker(&room.fabric, GUEST, at, &mut seat_rng);
    assert!(guest.enable_session_paths(true));
    if start == Lane::Member {
        guest.admission_hints = vec![(actor(carrier), EpochWindow::at(UTC).current)];
    }
    let mut joined = None;
    for now in (at..at + JOIN_WINDOW_MS + VOLUNTEER_STAGE_MS).step_by(STEP as usize) {
        room.tick(now);
        turn(&mut guest, now, &mut seat_rng);
        if start == Lane::Member {
            // R's product hands it what arrives on its socket.
            let member_socket = {
                let mut wire = room.fabric.lock().unwrap();
                let queue = &mut wire.queue[carrier];
                let due = queue.iter().take_while(|(due, ..)| *due <= now).count();
                queue.drain(..due).collect::<Vec<_>>()
            };
            for (_, source, bytes) in member_socket {
                for (to, bytes) in room.through_carrier(carrier, now, (source, &bytes)) {
                    room.fabric.lock().unwrap().send(carrier, to, &bytes);
                }
            }
        }
        if let Some(handoff) = guest.take_handoff() {
            joined = Some((now, handoff.authenticated));
            break;
        }
    }
    let (joined_at, mut admitted) = joined.unwrap_or_else(|| panic!("J joins over {start:?}"));
    let proof = admitted.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
    let seat = match start {
        Lane::Direct => {
            let attach = room.host.next_attachment().expect("the direct attachment");
            assert!(room.host.verify_attach(attach.seat, attach.peer, joined_at, &ATTACH_CHALLENGE, ATTACH_FIELDS, &proof));
            assert!(room.host.attached(attach.seat, joined_at));
            attach.seat
        }
        Lane::Member => {
            let attach = room.host.next_carried_attachment(joined_at).expect("the carried attachment");
            assert!(room.host.verify_carried_attach(attach.seat, joined_at, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof)));
            assert!(room.host.commit_carried(attach.seat, joined_at));
            attach.seat
        }
        Lane::Volunteer => {
            let attach = room.host.next_outside_attachment(joined_at).expect("the outside attachment");
            assert!(room.host.verify_outside_attach(attach.seat, joined_at, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof)));
            assert!(room.host.commit_outside(attach.seat, joined_at));
            attach.seat
        }
    };
    assert_eq!(room.host.occupancy(joined_at).unwrap().members, 4, "the room is full");
    let mut endpoint = admitted.take_admission_endpoint();
    if let Some(endpoint) = endpoint.as_mut() {
        assert!(endpoint.attached(joined_at));
    }
    let session = admitted.take_seat_session().expect("every seat takes its session");
    let control = admitted.take_member_control().expect("the player's control");
    let at_creator = room.host.take_seat_control(seat, joined_at).expect("the creator's control for the player");
    let path = match start {
        Lane::Direct => Path::Direct(GUEST),
        Lane::Member => Path::Member(carrier),
        Lane::Volunteer => Path::Volunteer(first),
    };
    let mut moved_rng = rng(0x71);
    let moved = worker(&room.fabric, MOVED, joined_at, &mut moved_rng);
    let mut seat = Seat { worker: guest, rng: seat_rng, seat, session, endpoint, control, at_creator, path, moved };
    room.roster(Some((&mut seat.at_creator, &mut seat.control)));
    {
        let mut wire = room.fabric.lock().unwrap();
        wire.pair_blocked.remove(&(GUEST, VOLUNTEER2));
        wire.pair_blocked.remove(&(GUEST, VOLUNTEER));
        wire.guest_blocked.clear();
    }
    let ready = joined_at;
    (seat, ready + STEP)
}

/// One datagram of gameplay from the seat to the creator on the seat's path; the creator's seat id.
fn seat_to_creator(room: &mut Room, seat: &mut Seat, now: u64, payload: &[u8]) -> Option<SeatId> {
    let (mut wire, mut scratch, mut plain) = ([0; ADMISSION_WIRE_MAX], [0; INNER_MAX], [0; ADMISSION_DATAGRAM_MAX]);
    let opened = match seat.path {
        Path::Direct(from) => {
            let len = seat.session.seal(now, payload, &mut wire)?;
            room.host.open_carried(actor(from), now, &wire[..len], &mut scratch, &mut plain)?
        }
        Path::Member(member) => {
            let (to, len) = seat.endpoint.as_mut()?.seal(now, payload, &mut wire)?;
            assert_eq!(to, actor(member));
            let (next, bytes) = room.through_carrier(member, now, (actor(GUEST), &wire[..len])).pop()?;
            assert_eq!(next, actor(HOST));
            room.host.open_carried(actor(member), now, &bytes, &mut scratch, &mut plain)?
        }
        Path::Volunteer(volunteer) => {
            let (to, len) = seat.endpoint.as_mut()?.seal(now, payload, &mut wire)?;
            assert_eq!(to, actor(volunteer));
            let mut delivery = None;
            let mut egress = [0; ADMISSION_WIRE_MAX];
            let index = usize::from(volunteer == VOLUNTEER2);
            room.volunteers[index].volunteer_forward(&mut room.relay, now, (actor(GUEST), &wire[..len]), &mut egress, |_, packet| {
                delivery = Some(packet.to_vec());
                true
            })?;
            room.host.open_outside(actor(volunteer), now, &delivery?, &mut scratch, &mut plain)?
        }
    };
    (plain[..opened.1] == *payload).then_some(opened.0)
}

/// One datagram of room traffic from the creator to the seat, on whatever path the creator holds for it.
fn creator_to_seat(room: &mut Room, seat: &mut Seat, now: u64, payload: &[u8]) -> bool {
    let mut wire = [0; ADMISSION_WIRE_MAX];
    let mut plain = [0; ADMISSION_DATAGRAM_MAX];
    let Some((to, len)) = room
        .host
        .seal_carried(seat.seat, now, payload, &mut wire)
        .or_else(|| room.host.seal_outside(seat.seat, now, payload, &mut wire))
    else {
        return false;
    };
    let opened = match seat.path {
        Path::Direct(at) if to == actor(at) => match seat.session.open_from(actor(HOST), now, &wire[..len], &mut plain) {
            crate::secure::SeatInbound::Data(len) | crate::secure::SeatInbound::Moved(len) => Some(len),
            _ => None,
        },
        Path::Member(member) if to == actor(member) => {
            let Some((next, bytes)) = room.through_carrier(member, now, (actor(HOST), &wire[..len])).pop() else { return false };
            assert_eq!(next, actor(GUEST));
            seat.endpoint.as_mut().and_then(|endpoint| endpoint.open(now, actor(member), &bytes, &mut plain))
        }
        Path::Volunteer(volunteer) if to == actor(volunteer) => {
            let mut delivery = None;
            let mut egress = [0; ADMISSION_WIRE_MAX];
            let index = usize::from(volunteer == VOLUNTEER2);
            room.volunteers[index].volunteer_forward(&mut room.relay, now, (actor(HOST), &wire[..len]), &mut egress, |_, packet| {
                delivery = Some(packet.to_vec());
                true
            });
            delivery.and_then(|bytes| seat.endpoint.as_mut().and_then(|endpoint| endpoint.open(now, actor(volunteer), &bytes, &mut plain)))
        }
        _ => None,
    };
    opened.is_some_and(|len| plain[..len] == *payload)
}

/// The move toward `end` at `now`, one step per call (the product's pass). True once the seat's end
/// rides the new path.
fn resume_step(room: &mut Room, seat: &mut Seat, end: Lane, member: &mut Option<MemberResume>, now: u64) -> bool {
    let mut wire = [0; ADMISSION_WIRE_MAX];
    let mut scratch = [0; INNER_MAX];
    let mut plain = [0; ADMISSION_DATAGRAM_MAX];
    match end {
        Lane::Direct => {
            // The seat proves its session from its new address; the creator answers on its own socket.
            let mut out = Vec::new();
            if let Some(len) = seat.session.start_direct_proof(actor(HOST), now, &mut wire) {
                out.push(wire[..len].to_vec());
            } else if let Some((_, len)) = seat.session.proof_resend(now, &mut wire) {
                out.push(wire[..len].to_vec());
            }
            for bytes in out {
                let _ = room.host.open_carried(actor(MOVED), now, &bytes, &mut scratch, &mut plain);
            }
            while let Some((source, answer)) = super::next_raw(&mut seat.moved) {
                if let crate::secure::SeatInbound::Reply(len) = seat.session.open_from(source, now, &answer, &mut wire) {
                    let _ = room.host.open_carried(actor(MOVED), now, &wire[..len], &mut scratch, &mut plain);
                }
            }
            if room.host.host.as_ref().is_some_and(|host| host.seat_moved(seat.seat)) {
                // The creator's first room traffic there completes the seat's side.
                seat.path = Path::Direct(MOVED);
                return true;
            }
            false
        }
        Lane::Member => {
            let target = MEMBER2;
            let generation = room.host.roster_generation().unwrap();
            let room_id = seat.control.grant().room;
            let mut sends = Vec::new();
            match member {
                None => {
                    let (resume, len) = MemberResume::start(actor(target), [0x77; 16], now, &mut wire).unwrap();
                    *member = Some(resume);
                    sends.push(wire[..len].to_vec());
                }
                Some(resume) => {
                    if let Some((_, len)) = resume.resend(now, &mut wire) {
                        sends.push(wire[..len].to_vec());
                    }
                }
            }
            while let Some(bytes) = sends.pop() {
                for (to, answer) in room.through_carrier(target, now, (actor(GUEST), &bytes)) {
                    assert_eq!(to, actor(GUEST));
                    let resume = member.as_mut().unwrap();
                    match resume.receive(&mut seat.session, seat.endpoint.as_deref_mut(), (actor(target), &answer), (room_id, generation), now, &mut wire) {
                        MemberResumeStep::Reply(len) => sends.push(wire[..len].to_vec()),
                        MemberResumeStep::Moved(ResumeStep::Switched(new)) => {
                            if let Some(new) = new {
                                seat.endpoint = Some(new);
                            }
                            seat.path = Path::Member(target);
                            return true;
                        }
                        _ => {}
                    }
                }
            }
            false
        }
        Lane::Volunteer => {
            // Ruling 1407: the creator looks for the seat's own pick while it holds the seat.
            let _ = room.host.seat_held(seat.seat, now);
            let (room_id, term) = (seat.control.grant().room, seat.control.grant().coordinator_generation);
            let generation = room.host.roster_generation().unwrap();
            let step = seat
                .worker
                .volunteer_resume(&mut seat.session, seat.endpoint.as_deref_mut(), seat.control.resume_lanes(), (room_id, term, generation), now, &mut seat.rng)
                .unwrap();
            let told = matches!(step, ResumeStep::Switched(_));
            if let ResumeStep::Switched(Some(new)) = step {
                seat.endpoint = Some(new);
            }
            // As in the products: the lane is where the endpoint's next datagram goes, told or not.
            if let Some(to) = seat.endpoint.as_deref().and_then(AdmissionEndpoint::volunteer_carrier) {
                seat.path = Path::Volunteer(if to == actor(VOLUNTEER2) { VOLUNTEER2 } else { VOLUNTEER });
            }
            told
        }
    }
}

/// The closing table: one loop, every start, every end.
#[test]
fn every_start_to_every_end_in_a_full_room() {
    let _restore = RestoreClock;
    let mut report = Vec::new();
    for start in [Lane::Direct, Lane::Member, Lane::Volunteer] {
        for end in [Lane::Direct, Lane::Member, Lane::Volunteer] {
            let (mut room, at) = open_room();
            let (mut seat, ready) = join(&mut room, start, at);
            let id = seat.seat;
            // Gameplay up to the loss: the creator hears the seat on its path.
            let last = ready;
            room.tick(last);
            assert_eq!(seat_to_creator(&mut room, &mut seat, last, b"before the loss"), Some(id), "{start:?} → {end:?}: before");
            if start != Lane::Direct {
                assert!(creator_to_seat(&mut room, &mut seat, last, b"room before"), "{start:?} → {end:?}: room before");
            }
            // The loss: the old path delivers nothing more. A volunteer start loses V1, so the end is V2.
            let lost = last + STEP;
            if let Path::Volunteer(volunteer) = seat.path {
                room.fabric.lock().unwrap().silent.insert(volunteer);
            }
            room.fabric.lock().unwrap().direct = end == Lane::Direct;
            seat.session.transport_unacked(Some(lost));
            let mut member = None;
            let mut moved_at = None;
            let mut delivered = None;
            for now in (lost..lost + 4_000).step_by(STEP as usize) {
                room.tick(now);
                turn(&mut seat.worker, now, &mut seat.rng);
                if moved_at.is_none() && seat.session.resume_due(now) && resume_step(&mut room, &mut seat, end, &mut member, now) {
                    moved_at = Some(now);
                }
                if moved_at.is_some()
                    && creator_to_seat(&mut room, &mut seat, now, b"room after")
                    && seat_to_creator(&mut room, &mut seat, now, b"game after") == Some(id)
                {
                    delivered = Some(now);
                    break;
                }
            }
            let Some(now) = delivered else {
                panic!("{start:?} → {end:?}: no gameplay both ways after the loss (moved at {moved_at:?}, path {:?})", seat.path);
            };
            // From one volunteer to the next the creator has to find the new one: how long that takes depends on where
            // its search, repeated every two seconds, stands at the loss. At ten phases: 1,480 to 2,440 ms, and the same
            // before 0.3.4's network work (2,380 ms at one phase).
            let limit = if start == Lane::Volunteer && end == Lane::Volunteer { 2_500 } else { 2_000 };
            assert!(now - last <= limit, "{start:?} → {end:?}: {} ms from the last delivery", now - last);
            assert_eq!(room.host.occupancy(now).unwrap().members, 4, "{start:?} → {end:?}: the same seat, the room full");
            assert!(room.host.seat_live(id, now));
            report.push(format!("{start:?} → {end:?}: {} ms", now - last));
        }
    }
    assert_eq!(report.len(), 9, "{report:?}");
}

/// One renewal from `side` (the seat, or the creator for `seat`) through `volunteer`, its acks delivered to both ends.
fn renew_through(volunteer: usize, room: &mut Room, seat: &mut Seat, creator_side: bool, now: u64, opportunity: bool) {
    let mut wire = [0; ADMISSION_WIRE_MAX];
    let sealed = if creator_side {
        room.host.seal_outside_renewal(seat.seat, now, opportunity, &mut wire)
    } else {
        seat.endpoint.as_mut().expect("the seat's lane end").seal_volunteer_renewal(now, opportunity, &mut wire)
    };
    let Some((to, len)) = sealed else { return };
    assert_eq!(to, actor(volunteer));
    let from = if creator_side { actor(HOST) } else { actor(GUEST) };
    let (mut egress, mut acks) = ([0; ADMISSION_WIRE_MAX], Vec::new());
    room.volunteers[usize::from(volunteer == VOLUNTEER2)].volunteer_forward(&mut room.relay, now, (from, &wire[..len]), &mut egress, |target, bytes| {
        acks.push((target, bytes.to_vec()));
        true
    });
    for (target, ack) in acks {
        if target == actor(HOST) {
            room.host.open_outside_renewal(actor(volunteer), now, &ack);
        } else if target == actor(GUEST) {
            seat.endpoint.as_mut().unwrap().open_volunteer_renewal(now, actor(volunteer), &ack);
        }
    }
}

/// Coordinator check on 21c80dc (every SSC match runs with its creator paused): a seat carried by a volunteer
/// keeps its lane for four lease periods while the creator is paused. Game data passes both ways through V1,
/// both ends renew through it, and the seat stays live.
#[test]
fn a_volunteer_lane_carries_its_seat_over_four_leases_while_the_creator_is_paused() {
    // admission_tunnel.rs LEASE_OPPORTUNITY_MS: one renewal per end per period.
    const LEASE_PERIOD_MS: u64 = 28_000;
    const PASS: u64 = 100;
    let _restore = RestoreClock;
    let (mut room, at) = open_room();
    let (mut seat, ready) = join(&mut room, Lane::Volunteer, at);
    let id = seat.seat;
    room.tick(ready);
    assert_eq!(seat_to_creator(&mut room, &mut seat, ready, b"before the pause"), Some(id));
    assert!(room.host.pause_admission(ready).is_some(), "the creator pauses for the match");
    let end = ready + 4 * LEASE_PERIOD_MS + 30_000;
    for now in (ready + PASS..=end).step_by(PASS as usize) {
        room.tick(now);
        turn(&mut seat.worker, now, &mut seat.rng);
        // The product's refresh opportunity, once a second; retries on every other pass.
        let opportunity = (now - ready) % 1_000 == 0;
        renew_through(VOLUNTEER, &mut room, &mut seat, false, now, opportunity);
        renew_through(VOLUNTEER, &mut room, &mut seat, true, now, opportunity);
        if (now - ready) % 1_000 == 0 {
            let at = now - ready;
            assert_eq!(seat_to_creator(&mut room, &mut seat, now, b"game up"), Some(id), "seat → creator {at} ms into the pause");
            assert!(creator_to_seat(&mut room, &mut seat, now, b"game down"), "creator → seat {at} ms into the pause");
            assert!(room.host.seat_live(id, now), "the seat is live {at} ms into the pause");
        }
    }
    assert_eq!(room.host.occupancy(end).unwrap().members, 4, "the room is still full");
}

/// Ruling 1408 (0.3.2): a volunteer that drops = the player drops. The seat is held for its hold, then
/// the creator frees it; the members keep their seats; a new join by code fills the room again.
#[test]
fn a_seat_whose_volunteer_is_gone_ends_after_its_hold_and_the_room_takes_a_new_join() {
    use crate::secure::driver::session_paths::SEAT_HOLD_MS;
    let _restore = RestoreClock;
    let (mut room, at) = open_room();
    let (mut seat, ready) = join(&mut room, Lane::Volunteer, at);
    let id = seat.seat;
    room.tick(ready);
    assert_eq!(seat_to_creator(&mut room, &mut seat, ready, b"before the loss"), Some(id));
    // V1 is gone: nothing reaches it and it sends nothing more.
    let lost = ready + STEP;
    room.fabric.lock().unwrap().silent.insert(VOLUNTEER);
    room.volunteers.remove(0);
    seat.session.transport_unacked(Some(lost));
    let (mut held_from, mut ended) = (None, None);
    for now in (lost..lost + 3 * SEAT_HOLD_MS).step_by(STEP as usize) {
        room.tick(now);
        turn(&mut seat.worker, now, &mut seat.rng);
        assert!(room.host.seat_live(id, now), "held {} ms after the loss", now - lost);
        // The creator sees the path silent and holds the seat; its game transport ends the seat only after
        // that (a transport ends on silence), and the product asks on each pass from then on.
        if held_from.is_none() && room.host.host.as_mut().unwrap().seat_held(id, now) {
            held_from = Some(now);
        }
        if held_from.is_some() && room.host.seat_transport_ended(id, now) {
            ended = Some(now);
            break;
        }
    }
    let held_from = held_from.expect("the creator holds the seat once its path is silent");
    let now = ended.expect("the creator frees the seat after its hold");
    assert!(now - held_from >= SEAT_HOLD_MS - STEP, "not before the hold: {} ms after it began", now - held_from);
    assert!(!room.host.seat_live(id, now));
    assert_eq!(room.host.occupancy(now).unwrap().members, 3, "the seat is free");
    for carrier in &room.carriers {
        assert!(room.host.seat_live(carrier.seat, now), "the members play on");
    }
    drop(seat);
    // `join` asserts the room is full again (4 of 4) with the new seat.
    let (fresh, seated) = join(&mut room, Lane::Direct, now + STEP);
    assert!(room.host.seat_live(fresh.seat, seated));
}

/// 0.3.4 package A, as a room made by a Switch runs a match: its creator has no waiting visit (`set_waiting_eligible`
/// false) and is paused. The spare picked in the waiting room lasts two and a half minutes of the match; V1 goes in
/// the middle of it, the seat carries on through V2 within two seconds of the last delivery, and V2's lane then lasts
/// past its first lease in the same match.
#[test]
fn a_spare_outlasts_a_match_and_takes_over_while_the_creator_admits_nobody() {
    const PASS: u64 = 50;
    const MATCH_MS: u64 = 150_000;
    let _restore = RestoreClock;
    let (mut room, at) = open_room();
    let (mut seat, ready) = join(&mut room, Lane::Volunteer, at);
    let id = seat.seat;
    // One product pass: the ticks, the refresh opportunity once a second, and both ends' renewals through `volunteer`.
    let pass = |room: &mut Room, seat: &mut Seat, volunteer: usize, now: u64| {
        let opportunity = now % 1_000 < PASS;
        let activity = VolunteerActivity { refresh: opportunity, ..VolunteerActivity::default() };
        room.host.volunteer_service(now, activity, &mut room.host_rng).unwrap();
        room.tick(now);
        turn(&mut seat.worker, now, &mut seat.rng);
        renew_through(volunteer, room, seat, false, now, opportunity);
        renew_through(volunteer, room, seat, true, now, opportunity);
    };
    let game = |room: &mut Room, seat: &mut Seat, now: u64| {
        creator_to_seat(room, seat, now, b"game down") && seat_to_creator(room, seat, now, b"game up") == Some(id)
    };
    let started = ready + 8_000;
    let lost = started + MATCH_MS;
    let mut last = 0;
    for now in (ready..lost).step_by(PASS as usize) {
        if now == started {
            assert!(seat.worker.spare_ready(), "V2 is the spare before the match; (passed, stage) {:?}", seat.worker.resume_view());
            assert!(room.host.set_waiting_eligible(false, now));
            assert!(room.host.pause_admission(now).is_some());
        }
        pass(&mut room, &mut seat, VOLUNTEER, now);
        assert!(!resume_step(&mut room, &mut seat, Lane::Volunteer, &mut None, now), "V1 still carries the seat");
        assert!(game(&mut room, &mut seat, now), "play through V1 {} ms after the join", now - ready);
        last = now;
    }
    room.fabric.lock().unwrap().silent.insert(VOLUNTEER);
    seat.session.transport_unacked(Some(lost));
    let mut moved = false;
    let back = (lost..lost + 4_000).step_by(STEP as usize).find(|&now| {
        room.tick(now);
        turn(&mut seat.worker, now, &mut seat.rng);
        moved = moved || seat.session.resume_due(now) && resume_step(&mut room, &mut seat, Lane::Volunteer, &mut None, now);
        moved && game(&mut room, &mut seat, now)
    });
    let back = back.unwrap_or_else(|| {
        panic!("no play after V1 went (moved {moved}; (passed, stage) {:?})", seat.worker.resume_view())
    });
    assert_eq!(seat.path, Path::Volunteer(VOLUNTEER2));
    eprintln!("spare in a match: {} ms without play", back - last);
    assert!(back - last <= 2_000, "{} ms without play", back - last);
    seat.session.transport_unacked(None);
    let next = back.next_multiple_of(PASS);
    for now in (next..next + 90_000).step_by(PASS as usize) {
        pass(&mut room, &mut seat, VOLUNTEER2, now);
        assert!(game(&mut room, &mut seat, now), "play through V2 {} ms after the move", now - back);
    }
    assert!(room.host.seat_live(id, next + 90_000));
    assert_eq!(room.host.occupancy(next + 90_000).unwrap().members, 4, "the same seat, the room full");
}

/// 0.3.4 package B: "I can host eight" reaches the creator over every way into the room (direct, through a member,
/// through a volunteer), stays with the seat, and the C call gives the same mask. A join without the bit (an older
/// version) comes in the same way and has none.
#[test]
fn the_creator_knows_which_members_can_host_eight_whatever_way_they_came() {
    use crate::secure_ffi::{multi_authority::{eden_room_m3c_hosts_eight_enable, eden_room_m3c_hosts_eight_mask, eden_room_m3c_moves_again_enable, eden_room_m3c_moves_again_mask}, multi_pair::RosterInfo, test_handle};
    let _restore = RestoreClock;
    for start in [Lane::Direct, Lane::Member, Lane::Volunteer] {
        for able in [true, false] {
            let (mut room, at) = open_room();
            if able {
                room.fabric.lock().unwrap().hosts_eight.insert(GUEST);
            }
            let (seat, _) = join(&mut room, start, at);
            let player = seat.at_creator.grant().member;
            let mut ids = [[0; 16]; MAX_ROOM_MEMBERS];
            ids[0] = [1; 16];
            ids[1] = player;
            ids[2] = room.carriers[0].at_creator.grant().member;
            ids[3] = room.carriers[1].at_creator.grant().member;
            ids[..4].sort_unstable();
            let roster = Roster::new(room.host.roster_generation().unwrap(), [1; 16], ids).unwrap();
            let expected = if able { 1 << ids.iter().position(|id| *id == player).unwrap() } else { 0 };
            assert_eq!(room.host.hosts_eight_mask(&roster), expected, "{start:?}, able {able}");
            assert_eq!(room.host.moves_again_mask(&roster), expected, "{start:?}, able {able}: moves again");
            // Without the player on it, the same roster has nobody who can.
            let mut others = [[0; 16]; MAX_ROOM_MEMBERS];
            others[..3].copy_from_slice(&ids.iter().copied().filter(|id| *id != player).take(3).collect::<Vec<_>>());
            let others = Roster::new(room.host.roster_generation().unwrap(), [1; 16], others).unwrap();
            assert_eq!(room.host.hosts_eight_mask(&others), 0);
            let id = seat.seat;
            let handle = test_handle::wrap(room.host, None);
            let (info, mut mask) = (RosterInfo::from(roster), 0xFF);
            unsafe {
                assert_eq!(eden_room_m3c_hosts_eight_mask(handle, &info, &mut mask), 0);
                assert_eq!(mask, expected, "{start:?}, able {able}: the C call");
                mask = 0xFF;
                assert_eq!(eden_room_m3c_moves_again_mask(handle, &info, &mut mask), 0);
                assert_eq!(mask, expected, "{start:?}, able {able}: the C call for moves again");
                assert_eq!(eden_room_m3c_moves_again_enable(handle, 2), 1);
                assert_eq!(eden_room_m3c_moves_again_enable(handle, 1), 6, "only before the first tick");
                assert_eq!(eden_room_m3c_hosts_eight_mask(handle, std::ptr::null(), &mut mask), 1);
                assert_eq!(mask, 0);
                assert_eq!(eden_room_m3c_hosts_eight_mask(handle, &info, std::ptr::null_mut()), 1);
                assert_eq!(eden_room_m3c_hosts_eight_enable(handle, 2), 1);
                assert_eq!(eden_room_m3c_hosts_eight_enable(handle, 1), 6, "only before the first tick");
            }
            let host = test_handle::room(handle);
            assert!(host.release(id), "the player leaves");
            assert_eq!(host.hosts_eight_mask(&roster), 0, "its claim goes with its seat");
            test_handle::free(handle);
        }
    }
}

/// A planned Leave of the creator in the full room, as a product runs it: every member votes and reports the prepared
/// state installed, then the creator signs its retirement. The successor is the member that carries J over
/// `Lane::Member`. The room still admits nobody when it returns; the receipt has yet to reach the members.
fn retire_to_a_member(room: &mut Room, seat: &mut Seat, now: u64) -> crate::secure::planned_handover::Retirement {
    use crate::secure::{
        authority::{AuthorityRoster, Voter},
        member_control::RosterAddresses,
        planned_handover::{PlannedHandover, Preparation, Retirement},
    };
    const MANIFEST: [u8; 32] = [40; 32];
    let scope = seat.control.grant().room;
    let generation = room.host.roster_generation().unwrap();
    let candidate = room.carriers[0].at_creator.grant().member;
    let mut chair = Voter::new(scope, [1; 16], &mut entropy(2)).unwrap();
    let Room { host, carriers, .. } = room;
    let mut members = carriers.iter_mut().map(|carrier| (&mut carrier.at_creator, &mut carrier.own)).collect::<Vec<_>>();
    members.push((&mut seat.at_creator, &mut seat.control));
    let mut voters = members.iter().zip(3..)
        .map(|((at, _), seed)| Voter::new(scope, at.grant().member, &mut entropy(seed)).unwrap())
        .collect::<Vec<_>>();
    let mut keys = voters.iter().map(Voter::identity).chain([chair.identity()]).collect::<Vec<_>>();
    keys.sort_by_key(|key| key.member);
    let live = AuthorityRoster::new(scope, generation, &keys).unwrap();
    keys.retain(|key| key.member != chair.identity().member);
    let next = AuthorityRoster::new(scope, generation + 1, &keys).unwrap();
    let plan = PlannedHandover { predecessor: &live, survivors: &next, candidate, manifest: MANIFEST };

    let mut wire = [0; 544];
    let mut addresses = [Ipv4Addr::UNSPECIFIED; MAX_ROOM_MEMBERS];
    for (slot, last) in addresses[..=members.len()].iter_mut().zip(1..) {
        *slot = Ipv4Addr::new(10, 0, 0, last);
    }
    for ((at, own), voter) in members.iter_mut().zip(&voters) {
        let len = at.seal_addresses(RosterAddresses { generation, addresses }, &mut wire).unwrap();
        assert!(own.open_addresses(&wire[..len]).is_some());
        let len = own.seal_voter_key(voter, &mut wire).unwrap();
        assert!(at.open_voter_key(&wire[..len]).is_some());
    }
    assert!(host.freeze_planned(MANIFEST, now));
    assert!(chair.register_planned(&live));
    for ((at, own), voter) in members.iter_mut().zip(&mut voters) {
        let len = host.seal_planned_voter_roster(at, &live, &chair, now, &mut wire).unwrap();
        assert!(own.open_voter_roster(voter, &wire[..len]).is_some());
        assert!(voter.register_planned(&live));
    }
    // The first snapshot closes the roster of voters.
    for (at, own) in &mut members {
        let len = host.seal_live_migration(at, UTC * 1_000 + now, now, &mut wire).unwrap();
        assert!(own.open_migration(&wire[..len]).is_some());
    }
    let prepared = Preparation::from_bytes(*host.prepare_planned(&plan, &chair, now).unwrap().as_bytes());
    let mut installed = host.planned_survivors(&plan, &chair, now).unwrap();
    let boundary = prepared.as_bytes()[32..64].try_into().unwrap();
    for (at, own) in &mut members {
        let mut report = [0; 72];
        let len = crate::secure::shadow_control::installed_report(boundary, boundary, &mut report).unwrap();
        let len = own.seal_authority_message(&report[..len], &mut wire).unwrap();
        assert!(at.accept_installed_survivor(&wire[..len], &mut installed, &mut [0; 72]));
    }
    Retirement::from_bytes(*host.retire_planned_ready(&plan, &chair, now, &installed).unwrap().as_bytes())
}

/// 0.3.4: the creator's signed retirement is made after its authority is gone, and a carried seat can get it only
/// through its tunnel. The tunnel lasts until the hand-over's own deadline, on the worker's clock, and no longer;
/// the retired room takes no new path meanwhile and admits nobody.
fn a_carried_seat_hears_the_retirement(start: Lane) {
    use super::super::PLANNED_TRANSFER_MS;
    for finished_early in [false, true] {
        let _restore = RestoreClock;
        let (mut room, at) = open_room();
        let (mut seat, now) = join(&mut room, start, at);
        let id = seat.seat;
        room.tick(now);
        assert_eq!(seat_to_creator(&mut room, &mut seat, now, b"before"), Some(id), "{start:?}");
        let retirement = retire_to_a_member(&mut room, &mut seat, now);
        let receipt = retirement.as_bytes();
        let until = now + PLANNED_TRANSFER_MS;
        assert_eq!(room.host.retired_control_until(), Some(until));
        for at in [now + STEP, now + 5_000, until - STEP] {
            room.tick(at);
            assert!(creator_to_seat(&mut room, &mut seat, at, receipt), "{start:?}: the retirement at {} ms", at - now);
            assert_eq!(seat_to_creator(&mut room, &mut seat, at, b"its ack"), Some(id), "{start:?}: at {} ms", at - now);
            assert!(!room.host.admission_dispatch_allowed(at) && !room.host.set_waiting_eligible(true, at));
            assert!(room.host.next_carried_attachment(at).is_none() && room.host.next_outside_attachment(at).is_none());
        }
        // A new path of the seat: the retired creator does not answer it.
        let (mut wire, mut scratch, mut plain) = ([0; ADMISSION_WIRE_MAX], [0; INNER_MAX], [0; ADMISSION_DATAGRAM_MAX]);
        let answers = |room: &Room| room.fabric.lock().unwrap().delivered.get(&(HOST, MOVED)).copied().unwrap_or(0);
        let before = answers(&room);
        let len = seat.session.start_direct_proof(actor(HOST), until - STEP, &mut wire).unwrap();
        assert!(room.host.open_carried(actor(MOVED), until - STEP, &wire[..len], &mut scratch, &mut plain).is_none());
        assert_eq!(answers(&room), before, "{start:?}: a new path after the retirement was answered");
        // The end: the deadline, or the product's word that every member is over.
        let mut end = until;
        if finished_early {
            room.host.finish_retired_control();
            end = until - 1;
        }
        room.host.clock.fixed = Some(end);
        // Also for a caller whose time is behind the worker's clock.
        for at in [until - STEP, end] {
            assert!(!creator_to_seat(&mut room, &mut seat, at, receipt), "{start:?}: closed, asked with {at} at {end}");
            assert_eq!(seat_to_creator(&mut room, &mut seat, at, b"late"), None, "{start:?}: closed, asked with {at} at {end}");
        }
        room.tick(end);
        assert_eq!(room.host.outside_lanes(), 0, "{start:?}: no volunteer is held after the end");
    }
}

#[test]
fn a_seat_carried_by_a_member_hears_the_retirement_and_nothing_after_the_deadline() {
    a_carried_seat_hears_the_retirement(Lane::Member);
}

#[test]
fn a_seat_carried_by_a_volunteer_hears_the_retirement_and_nothing_after_the_deadline() {
    a_carried_seat_hears_the_retirement(Lane::Volunteer);
}

/// Review of 0.3.4. V1 stalls for a moment and comes back, as a home router or a phone does. The seat is in reach of its
/// spare V2, which answers every cookie but passes nothing on to the creator (a volunteer is anybody who opted in). The
/// seat must come back through V1, whose lane the creator never left: a volunteer through which the creator said
/// nothing may not take a seat from one that works. Both with a transport that keeps its clock over a switch and with
/// one that starts it again (the products' ENet resends at a switch).
#[test]
fn a_spare_that_swallows_the_proof_never_costs_a_seat_whose_volunteer_only_stalled() {
    let _restore = RestoreClock;
    for (stall, clock_restarts) in [(1_000, false), (1_000, true), (3_000, false), (3_000, true)] {
        let (mut room, at) = open_room();
        let (mut seat, ready) = join(&mut room, Lane::Volunteer, at);
        let id = seat.seat;
        let lost = ready + 8_000;
        for now in (ready..lost).step_by(STEP as usize) {
            room.tick(now);
            turn(&mut seat.worker, now, &mut seat.rng);
            assert!(!resume_step(&mut room, &mut seat, Lane::Volunteer, &mut None, now), "V1 carries the seat");
            assert_eq!(seat_to_creator(&mut room, &mut seat, now, b"game up"), Some(id));
        }
        assert!(seat.worker.spare_ready(), "V2 is the spare");
        room.fabric.lock().unwrap().pair_blocked.insert((HOST, VOLUNTEER2));
        seat.session.transport_unacked(Some(lost));
        let mut moves = Vec::new();
        let back = (lost..lost + 9_000).step_by(STEP as usize).find(|&now| {
            room.tick(now);
            turn(&mut seat.worker, now, &mut seat.rng);
            if resume_step(&mut room, &mut seat, Lane::Volunteer, &mut None, now) {
                moves.push((now - lost, seat.path));
                if clock_restarts {
                    seat.session.transport_unacked(Some(now));
                }
            }
            // V1 passes nothing during the stall; V2 never does.
            now >= lost + stall
                && creator_to_seat(&mut room, &mut seat, now, b"game down")
                && seat_to_creator(&mut room, &mut seat, now, b"game up") == Some(id)
        });
        let Some(back) = back else {
            panic!("stall {stall} ms, clock restarts {clock_restarts}: the seat never came back through V1; moves {moves:?}");
        };
        eprintln!("stall {stall} ms, clock restarts {clock_restarts}: back {} ms after V1 was, moves {moves:?}", back - lost - stall);
        assert_eq!(seat.path, Path::Volunteer(VOLUNTEER));
        assert!(back - lost - stall <= 1_000, "{} ms after V1 was back; moves {moves:?}", back - lost - stall);
        seat.session.transport_unacked(None);
        for now in (back + STEP..back + 20_000).step_by(STEP as usize) {
            room.tick(now);
            turn(&mut seat.worker, now, &mut seat.rng);
            let told = resume_step(&mut room, &mut seat, Lane::Volunteer, &mut None, now);
            assert!(!told || now == back + STEP, "V1 carries the seat again; told {} ms later", now - back);
            assert!(creator_to_seat(&mut room, &mut seat, now, b"game down"), "{} ms later", now - back);
            assert_eq!(seat_to_creator(&mut room, &mut seat, now, b"game up"), Some(id), "{} ms later", now - back);
        }
        assert_eq!(room.host.occupancy(back + 20_000).unwrap().members, 4, "the same seat, the room full");
    }
}

/// Review of 0.3.4. The spare sits behind an address-restricted router, as most volunteers at home do. The creator's
/// registration gets in only after that volunteer sent to the creator first (Ruling 1407: its Knock), so the seat's
/// Selector has to name the creator.
#[test]
fn a_spare_behind_a_restricted_router_is_registered() {
    let _restore = RestoreClock;
    let (mut room, at) = open_room();
    let (mut seat, ready) = join(&mut room, Lane::Volunteer, at);
    let id = seat.seat;
    {
        let mut wire = room.fabric.lock().unwrap();
        wire.restricted.insert(VOLUNTEER2);
        // What it opened towards the player with a knock of its own stays open; it would not knock again so soon.
        wire.opened.retain(|(from, to)| *from != VOLUNTEER2 || *to == actor(GUEST));
    }
    let found = (ready..ready + 20_000).step_by(STEP as usize).find(|&now| {
        room.tick(now);
        turn(&mut seat.worker, now, &mut seat.rng);
        assert!(!resume_step(&mut room, &mut seat, Lane::Volunteer, &mut None, now), "V1 carries the seat");
        assert_eq!(seat_to_creator(&mut room, &mut seat, now, b"game up"), Some(id));
        seat.worker.spare_ready()
    });
    let wire = room.fabric.lock().unwrap();
    assert!(
        found.is_some(),
        "V2 never became the spare; (passed, stage) {:?}, its router dropped {:?}, V2 to the creator {:?}",
        seat.worker.resume_view(), wire.restricted_drops.get(&VOLUNTEER2), wire.delivered.get(&(VOLUNTEER2, HOST)),
    );
}

/// 0.3.4, second reading: the creator is gone (a crash). A product sends its pending data again at a move it is told of,
/// and Eden's transport then starts its timeout clock again. While the lanes take turns with nobody behind either, it
/// hears of the first move only, so the connection still ends in the transport's own 10 to 30 s.
#[test]
fn a_seat_whose_creator_is_gone_hears_of_one_move_only() {
    let _restore = RestoreClock;
    let (mut room, at) = open_room();
    let (mut seat, ready) = join(&mut room, Lane::Volunteer, at);
    let lost = ready + 8_000;
    for now in (ready..lost).step_by(STEP as usize) {
        room.tick(now);
        turn(&mut seat.worker, now, &mut seat.rng);
        assert!(!resume_step(&mut room, &mut seat, Lane::Volunteer, &mut None, now), "V1 carries the seat");
        assert!(seat_to_creator(&mut room, &mut seat, now, b"game up").is_some());
        assert!(creator_to_seat(&mut room, &mut seat, now, b"game down"));
    }
    assert!(seat.worker.spare_ready(), "V2 is the spare");
    room.fabric.lock().unwrap().silent.insert(HOST);
    seat.session.transport_unacked(Some(lost));
    let (mut told, mut lanes) = (Vec::new(), 0);
    for now in (lost..lost + 60_000).step_by(STEP as usize) {
        advance(&room.fabric, room.began, now);
        for (volunteer, rng) in room.volunteers.iter_mut().zip(&mut room.volunteer_rng) {
            turn(volunteer, now, rng);
        }
        turn(&mut seat.worker, now, &mut seat.rng);
        let before = seat.path;
        if resume_step(&mut room, &mut seat, Lane::Volunteer, &mut None, now) {
            told.push(now - lost);
            seat.session.transport_unacked(Some(now));
        }
        lanes += usize::from(seat.path != before);
    }
    assert!(lanes > 2, "the lanes take turns");
    assert_eq!(told.len(), 1, "told of moves at {told:?} ms");
}
