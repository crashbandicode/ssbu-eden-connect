//! DESIGN-paths.md §12, end to end through the product entries (`seal_carried`/`open_carried` on
//! the creator's driver, the seat's own session object, real sockets): the direct rows.
use super::*;
use crate::secure::admission_tunnel::INNER_MAX;
use crate::secure::host::session_paths::SeatInbound;

struct Direct {
    creator: Box<SecureRendezvous>,
    member: Box<SecureRendezvous>,
    authenticated: crate::secure::Authenticated,
    seat: SeatId,
    joined_at: u64,
}

fn direct_join() -> Direct {
    let mut creator = worker(Side::Host, 0, 0x91, true);
    let mut member = worker(Side::Guest, 0, 0x31, true);
    member.offer(creator.bound(), EpochWindow::at(WALL).current, 1);
    for now in 1..NEXT_JOIN {
        turn(&mut member, now, 0x31);
        turn(&mut creator, now, 0x91);
        let Some(handoff) = member.take_handoff() else { continue };
        let authenticated = handoff.authenticated;
        let attachment = creator.next_attachment().expect("creator issued a seat");
        let proof = authenticated.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
        assert!(creator.verify_attach(attachment.seat, attachment.peer, now, &ATTACH_CHALLENGE, ATTACH_FIELDS, &proof));
        assert!(creator.attached(attachment.seat, now));
        return Direct { creator, member, authenticated, seat: attachment.seat, joined_at: now };
    }
    panic!("direct member admitted");
}

/// The seat proves a new tuple to the creator through the product entry: its sealed datagram gets
/// the core's cookie, the next one the challenge, the echo moves the path. Nothing is delivered
/// before.
fn prove(
    creator: &mut SecureRendezvous, seat_socket: &mut SecureRendezvous,
    session: &mut crate::secure::host::session_paths::SeatSession, now: u64,
) {
    let creator_addr = creator.bound();
    let (mut wire, mut out, mut scratch) = ([0; 1_500], [0; 1_500], [0; INNER_MAX]);
    let len = session.seal(now, b"a new path?", &mut wire).unwrap();
    assert!(seat_socket.dht.send_raw(creator_addr, &wire[..len]).is_ok());
    let (source, packet) = next_raw(creator).expect("the creator's socket got it");
    assert_eq!(creator.open_carried(source, now, &packet, &mut scratch, &mut out), None, "nothing delivered before the proof");
    let (from, cookie) = next_raw(seat_socket).expect("the core's cookie");
    assert_eq!(from, creator_addr);
    assert!(session.accept_cookie(&cookie));
    let len = session.seal(now, b"with the cookie", &mut wire).unwrap();
    assert!(seat_socket.dht.send_raw(creator_addr, &wire[..len]).is_ok());
    let (source, packet) = next_raw(creator).unwrap();
    assert_eq!(creator.open_carried(source, now, &packet, &mut scratch, &mut out), None);
    let (_, challenge) = next_raw(seat_socket).expect("the core's challenge");
    let len = session.echo(&challenge, &mut wire).expect("the sealed echo");
    assert!(seat_socket.dht.send_raw(creator_addr, &wire[..len]).is_ok());
    let (source, packet) = next_raw(creator).unwrap();
    assert_eq!(creator.open_carried(source, now, &packet, &mut scratch, &mut out), None, "the echo moves the path, delivers nothing");
}

/// Both directions on the proven path, through the product entries: the creator sends the seat's
/// room traffic there, the seat's gameplay arrives there.
fn both_ways(
    creator: &mut SecureRendezvous, seat_socket: &mut SecureRendezvous,
    session: &mut crate::secure::host::session_paths::SeatSession, seat: SeatId, now: u64,
) {
    let (mut wire, mut out, mut scratch) = ([0; 1_500], [0; 1_500], [0; INNER_MAX]);
    let (to, len) = creator.seal_carried(seat, now, b"room copy", &mut wire).expect("the creator sends on the seat's path");
    assert_eq!(to, seat_socket.bound(), "on the proven tuple");
    assert!(creator.dht.send_raw(to, &wire[..len]).is_ok());
    let (_, packet) = next_raw(seat_socket).unwrap();
    assert_eq!(session.open(&packet, &mut out), Some(9));
    assert_eq!(&out[..9], b"room copy");
    let len = session.seal(now, b"game copy", &mut wire).unwrap();
    assert!(seat_socket.dht.send_raw(creator.bound(), &wire[..len]).is_ok());
    let (source, packet) = next_raw(creator).unwrap();
    assert_eq!(creator.open_carried(source, now, &packet, &mut scratch, &mut out), Some((seat, 9)), "gameplay again, same seat");
    assert_eq!(&out[..9], b"game copy");
}

/// Row assisted → direct: a seat that came in through a member moves to the direct path, same
/// seat, same keys, no new seat.
#[test]
fn assisted_to_direct() {
    let mut room = carried_join();
    let mut session = room.guest_session.take().expect("the carried seat's session");
    let now = room.joined_at + 600;
    let members = room.creator.occupancy(now).unwrap().members;
    prove(&mut room.creator, &mut room.guest, &mut session, now);
    both_ways(&mut room.creator, &mut room.guest, &mut session, room.seat, now + 1);
    assert_eq!(room.creator.occupancy(now + 1).unwrap().members, members, "the seat was rebound, no second seat");
}

/// Row direct → direct with a new address (rig co9): the same session from another port.
#[test]
fn direct_to_direct_with_a_new_address() {
    let mut direct = direct_join();
    let mut session = direct.authenticated.take_seat_session().unwrap();
    let mut moved = worker(Side::Guest, 0, 0x44, true);
    let now = direct.joined_at + 3_000;
    prove(&mut direct.creator, &mut moved, &mut session, now);
    both_ways(&mut direct.creator, &mut moved, &mut session, direct.seat, now + 1);
    assert_eq!(direct.creator.occupancy(now + 1).unwrap().members, 2);
}

/// Row hiccup: 600 ms of silence on the same tuple. The next sealed datagram on that tuple is
/// delivered at once and nothing moves.
#[test]
fn a_600_ms_hiccup_moves_nothing() {
    let mut direct = direct_join();
    let mut session = direct.authenticated.take_seat_session().unwrap();
    let (mut wire, mut out, mut scratch) = ([0; 1_500], [0; 1_500], [0; INNER_MAX]);
    let first = direct.member.bound();
    for at in [direct.joined_at + 1, direct.joined_at + 601] {
        let len = session.seal(at, b"steady", &mut wire).unwrap();
        assert!(direct.member.dht.send_raw(direct.creator.bound(), &wire[..len]).is_ok());
        let (source, packet) = next_raw(&mut direct.creator).unwrap();
        assert_eq!(source, first);
        assert_eq!(direct.creator.open_carried(source, at, &packet, &mut scratch, &mut out), Some((direct.seat, 6)));
    }
    assert!(!direct.creator.host.as_ref().unwrap().seat_moved(direct.seat), "same path, no rebind");
}

/// Row one-way failure (§12 requirement 5): the creator no longer hears the seat, the seat still
/// hears the creator. The seat notices from its transport's acknowledgements stopping, without any
/// message over the dead direction, and moves to a working path within the detection time.
#[test]
fn a_one_way_failure_is_noticed_at_the_seat() {
    let mut direct = direct_join();
    let mut session = direct.authenticated.take_seat_session().unwrap();
    let stalled = direct.joined_at + 10;
    session.transport_unacked(Some(stalled));
    assert!(!session.resume_due(stalled + 499), "not before the detection time");
    assert!(session.resume_due(stalled + 500), "the seat acts on its own");
    let mut other = worker(Side::Guest, 0, 0x45, true);
    let now = stalled + 500;
    prove(&mut direct.creator, &mut other, &mut session, now);
    both_ways(&mut direct.creator, &mut other, &mut session, direct.seat, now + 1);
    session.transport_unacked(None);
    assert!(!session.resume_due(now + 2_000));
}

/// The guest's gameplay through its member's tunnel, as the product sends it: true when the carrier
/// forwarded it and the creator delivered it to `seat`.
pub(super) fn through_the_tunnel(room: &mut CarriedJoin, now: u64) -> bool {
    let (mut wire, mut forwarded) = ([0; crate::secure::ADMISSION_WIRE_MAX], [0; crate::secure::ADMISSION_WIRE_MAX]);
    let (mut out, mut scratch) = ([0; 1_500], [0; INNER_MAX]);
    let Some((to, len)) = room.endpoint.seal(now, b"tunnel", &mut wire) else { return false };
    assert!(room.send_raw(Side3::Guest, to, &wire[..len]));
    let (source, packet) = room.next_raw(Side3::Member).expect("the member's socket got it");
    let creator = room.creator_addr;
    let Some(len) = room.forwarder.admission_forward(&mut room.carrier_control, now, (source, &packet), &mut forwarded, |to, _| to == creator)
    else { return false };
    assert!(room.send_raw(Side3::Member, creator, &forwarded[..len]));
    let (source, packet) = room.next_raw(Side3::Creator).unwrap();
    room.creator.open_carried(source, now, &packet, &mut scratch, &mut out) == Some((room.seat, 6))
}

/// The creator's service toward the carrier, its closes handed to the carrier's control.
fn service_carrier(room: &mut CarriedJoin, now: u64) {
    let mut sent = Vec::new();
    room.creator.admission_service((room.carrier_seat, &mut room.carrier_at_creator), now, |wire| {
        sent.push(wire.to_vec());
        true
    });
    for wire in sent {
        room.forwarder.admission_control(&mut room.carrier_control, now, &wire, |_, _| false);
    }
}

/// co11: the carried seat's pair with the creator completed its direct cutover. That starts ONE proof
/// on the cutover's tuple; gameplay stays on the tunnel until `Moved`; then the room connection rides
/// the direct path and the tunnel is closed at once: the member forwards nothing more for it (its
/// bytes back). Same seat, no second seat.
#[test]
fn the_pairs_direct_cutover_moves_a_carried_seat_and_closes_its_tunnel() {
    let mut room = carried_join();
    room.roster();
    let mut session = room.guest_session.take().expect("the carried seat's session");
    let now = room.joined_at + 10_000;
    let members = room.creator.occupancy(now).unwrap().members;
    let creator_addr = room.creator_addr;
    let (mut wire, mut out, mut scratch) = ([0; 1_500], [0; 1_500], [0; INNER_MAX]);
    let mut len = session.start_direct_proof(creator_addr, now, &mut wire).expect("the cutover starts one proof");
    assert!(session.start_direct_proof(creator_addr, now, &mut wire.clone()).is_none(), "never a second one beside it");
    let mut steps = 0;
    while !room.creator.host.as_ref().unwrap().seat_moved(room.seat) {
        steps += 1;
        assert!(steps <= 3, "cookie, challenge, echo");
        assert!(through_the_tunnel(&mut room, now), "gameplay on the tunnel until Moved");
        assert!(room.send_raw(Side3::Guest, creator_addr, &wire[..len]));
        let (source, packet) = room.next_raw(Side3::Creator).unwrap();
        assert_eq!(room.creator.open_carried(source, now, &packet, &mut scratch, &mut out), None, "nothing delivered before the proof");
        if room.creator.host.as_ref().unwrap().seat_moved(room.seat) {
            break;
        }
        let (from, reply) = room.next_raw(Side3::Guest).expect("the core's answer");
        let SeatInbound::Reply(next) = session.open_from(from, now, &reply, &mut wire) else { panic!("a proof step") };
        len = next;
    }
    assert_eq!(session.direct_path(), None, "the seat has not switched before the creator sent on the path");
    // The creator's room traffic now goes to the proven tuple; its first datagram completes the seat's
    // side, even when it arrives after the give-up time (the echo was out, the creator had moved).
    let (to, len) = room.creator.seal_carried(room.seat, now + 1, b"room copy", &mut wire).unwrap();
    assert_eq!(to, room.guest_addr);
    assert!(room.creator.dht.send_raw(to, &wire[..len]).is_ok());
    let (from, packet) = room.next_raw(Side3::Guest).unwrap();
    assert_eq!(session.open_from(from, now + 1_500, &packet, &mut out), SeatInbound::Moved(9));
    assert_eq!(session.direct_path(), Some(creator_addr));
    // The seat's gameplay on the direct path; the tunnel closes on the creator's next service.
    let len = session.seal(now + 2, b"game copy", &mut wire).unwrap();
    assert!(room.send_raw(Side3::Guest, creator_addr, &wire[..len]));
    let (source, packet) = room.next_raw(Side3::Creator).unwrap();
    assert_eq!(room.creator.open_carried(source, now + 2, &packet, &mut scratch, &mut out), Some((room.seat, 9)));
    service_carrier(&mut room, now + 3);
    assert!(!through_the_tunnel(&mut room, now + 4), "the tunnel is closed: the member forwards nothing more");
    assert_eq!(room.creator.occupancy(now + 4).unwrap().members, members, "the same seat, no second seat");
    assert!(room.creator.seat_live(room.seat, now + 4));
    assert!(session.start_direct_proof(creator_addr, now + 5, &mut wire).is_none(), "already on that path");
}

/// co11 guard: a proof that does not complete changes nothing for the player (gameplay stays on the
/// tunnel, the creator never moves the seat), and nothing starts another but the next cutover.
#[test]
fn a_cutover_proof_that_does_not_complete_changes_nothing() {
    let mut room = carried_join();
    room.roster();
    let mut session = room.guest_session.take().expect("the carried seat's session");
    let now = room.joined_at + 10_000;
    let creator_addr = room.creator_addr;
    let (mut wire, mut out, mut scratch) = ([0; 1_500], [0; 1_500], [0; INNER_MAX]);
    let len = session.start_direct_proof(creator_addr, now, &mut wire).unwrap();
    assert!(room.send_raw(Side3::Guest, creator_addr, &wire[..len]));
    let (source, packet) = room.next_raw(Side3::Creator).unwrap();
    assert_eq!(room.creator.open_carried(source, now, &packet, &mut scratch, &mut out), None);
    // The cookie arrives after the give-up time: the attempt is over and nothing answers it.
    let (from, cookie) = room.next_raw(Side3::Guest).expect("the core's cookie");
    assert_eq!(session.open_from(from, now + 1_000, &cookie, &mut wire), SeatInbound::Nothing);
    assert_eq!(session.direct_path(), None);
    assert!(!room.creator.host.as_ref().unwrap().seat_moved(room.seat));
    assert!(through_the_tunnel(&mut room, now + 1_001), "gameplay on the tunnel as before");
    service_carrier(&mut room, now + 1_002);
    assert!(through_the_tunnel(&mut room, now + 1_003), "the tunnel stays open");
    // Only the pair's next completed cutover starts the next proof.
    assert!(session.start_direct_proof(creator_addr, now + 5_000, &mut wire).is_some());
}

/// Run a cutover proof up to the seat's echo and return it unsent (the caller decides whether it is
/// lost). The cookie and the challenge go through the product entry as in a real room.
fn proof_up_to_the_echo(room: &mut CarriedJoin, session: &mut crate::secure::host::session_paths::SeatSession, now: u64) -> Vec<u8> {
    let creator_addr = room.creator_addr;
    let (mut wire, mut out, mut scratch) = ([0; 1_500], [0; 1_500], [0; INNER_MAX]);
    let mut len = session.start_direct_proof(creator_addr, now, &mut wire).unwrap();
    for _ in 0..2 {
        assert!(room.send_raw(Side3::Guest, creator_addr, &wire[..len]));
        let (source, packet) = room.next_raw(Side3::Creator).unwrap();
        assert_eq!(room.creator.open_carried(source, now, &packet, &mut scratch, &mut out), None);
        let (from, reply) = room.next_raw(Side3::Guest).expect("the core's answer");
        assert!(reply.len() < len, "the core's answer is smaller than what came in");
        let SeatInbound::Reply(next) = session.open_from(from, now, &reply, &mut wire) else { panic!("a proof step") };
        len = next;
    }
    wire[..len].to_vec()
}

fn seat_path_echo_len() -> usize {
    crate::secure::seat_path::ECHO_LEN
}

/// §12 timing table on the direct move: the first echo is lost, the second (250 ms later, sealed
/// afresh) moves the path. Not sooner than the spacing.
#[test]
fn a_lost_echo_is_sent_again_and_the_second_moves_the_path() {
    let mut room = carried_join();
    room.roster();
    let mut session = room.guest_session.take().expect("the carried seat's session");
    let now = room.joined_at + 10_000;
    let (mut wire, mut out, mut scratch) = ([0; 1_500], [0; 1_500], [0; INNER_MAX]);
    let lost = proof_up_to_the_echo(&mut room, &mut session, now);
    assert_eq!(lost.len(), seat_path_echo_len(), "the echo, never sent");
    assert!(session.proof_resend(now + 249, &mut wire).is_none(), "not before the spacing");
    let (to, len) = session.proof_resend(now + 250, &mut wire).expect("the second echo");
    assert_eq!(to, room.creator_addr);
    assert_ne!(&wire[..len], &lost[..], "sealed afresh");
    assert!(room.send_raw(Side3::Guest, to, &wire[..len]));
    let (source, packet) = room.next_raw(Side3::Creator).unwrap();
    assert_eq!(room.creator.open_carried(source, now + 250, &packet, &mut scratch, &mut out), None);
    assert!(room.creator.host.as_ref().unwrap().seat_moved(room.seat), "the second echo moved the path");
    let (to, len) = room.creator.seal_carried(room.seat, now + 251, b"room copy", &mut wire).unwrap();
    assert!(room.creator.dht.send_raw(to, &wire[..len]).is_ok());
    let (from, packet) = room.next_raw(Side3::Guest).unwrap();
    assert_eq!(session.open_from(from, now + 251, &packet, &mut out), SeatInbound::Moved(9));
}

/// §12 timing table: all three echoes lost. Nothing changes for the player: the creator never
/// moves, the seat stays on the tunnel, and no fourth copy goes out.
#[test]
fn three_lost_echoes_change_nothing() {
    let mut room = carried_join();
    room.roster();
    let mut session = room.guest_session.take().expect("the carried seat's session");
    let now = room.joined_at + 10_000;
    let mut wire = [0; 1_500];
    proof_up_to_the_echo(&mut room, &mut session, now);
    assert!(session.proof_resend(now + 250, &mut wire).is_some(), "second copy (lost)");
    assert!(session.proof_resend(now + 500, &mut wire).is_some(), "third copy (lost)");
    assert!(session.proof_resend(now + 750, &mut wire).is_none(), "never a fourth");
    assert!(session.proof_resend(now + 5_000, &mut wire).is_none());
    assert!(!room.creator.host.as_ref().unwrap().seat_moved(room.seat));
    assert_eq!(session.direct_path(), None);
    assert!(through_the_tunnel(&mut room, now + 1_001), "gameplay on the tunnel as before");
    service_carrier(&mut room, now + 1_002);
    assert!(through_the_tunnel(&mut room, now + 1_003), "the tunnel stays open");
}

/// §12 "held" (coordinator): any seat whose current path delivered nothing for the existing ack
/// timing (2 × 250 ms) is held at the creator, carried ones too; heard again, it is not.
#[test]
fn a_silent_path_makes_its_seat_held() {
    let mut room = carried_join();
    let at = room.joined_at + 100;
    let send = |room: &mut CarriedJoin, now| assert!(through_the_tunnel(room, now));
    send(&mut room, at);
    assert!(!room.creator.seat_held(room.seat, at + 499), "not before the detection time");
    assert!(room.creator.seat_held(room.seat, at + 500), "the creator's own detection fired");
    send(&mut room, at + 600);
    assert!(!room.creator.seat_held(room.seat, at + 601), "heard again");
}

/// A direct seat on its plain first path is never heard by the creator (its ENet datagrams are
/// clear), so its path loss can only show at the seat. Its valid resume proof is taken all the same:
/// otherwise a direct seat could never resume (products F3).
#[test]
fn a_direct_seat_never_heard_on_a_sealed_path_may_resume() {
    let mut direct = direct_join();
    let mut session = direct.authenticated.take_seat_session().unwrap();
    let now = direct.joined_at + 2_000;
    let generation = direct.creator.roster_generation().unwrap();
    let mut proof = [0; crate::secure::seat_path::RESUME_LEN];
    session.resume_proof(5, [5; 16], generation, &mut proof).unwrap();
    let host = direct.creator.host.as_mut().unwrap();
    assert!(host.seat_held(direct.seat, now), "held: the creator cannot see its plain path");
    assert_eq!(host.open_resume(&proof, (5, [5; 16]), now), Some(direct.seat), "its own valid proof is taken");
}

/// A direct player gone without a leave: its transport ended, so its seat is held (it may still
/// resume), and the product asks again on each pass. Once the hold time is over the seat ends and
/// its place is free, as for a carried seat.
#[test]
fn a_direct_player_gone_without_leave_frees_its_place_after_the_hold() {
    let mut direct = direct_join();
    let ended = direct.joined_at + 2_000;
    let members = direct.creator.occupancy(ended).unwrap().members;
    assert!(!direct.creator.seat_transport_ended(direct.seat, ended), "held, not ended at once");
    assert!(direct.creator.seat_live(direct.seat, ended + 1));
    let hold = crate::secure::session_state::SEAT_HOLD_MS;
    let mut freed = None;
    for at in (ended + 1_000..=ended + crate::secure::session_state::SEAT_HOLD_CEILING_MS).step_by(1_000) {
        if direct.creator.seat_transport_ended(direct.seat, at) {
            freed = Some(at);
            break;
        }
    }
    let freed = freed.expect("asked again on each pass, the seat ends");
    assert!(freed >= ended + hold, "not before the hold time");
    assert!(!direct.creator.seat_live(direct.seat, freed));
    assert_eq!(direct.creator.occupancy(freed).unwrap().members, members - 1, "its place is free");
}

/// A second direct member M of the carried room (the room is then full: creator, R, J, M).
struct Second {
    worker: Box<SecureRendezvous>,
    seat: SeatId,
    at_creator: Box<crate::secure::member_control::MemberControl>,
    own: Box<crate::secure::member_control::MemberControl>,
    forwarder: Box<crate::secure::relay::RelayForwarder>,
    /// M's own session (a direct seat's, kept for its resume).
    session: Option<Box<crate::secure::SeatSession>>,
}

fn second_member(room: &mut CarriedJoin, from: u64) -> (Second, u64) {
    let mut worker = worker(Side::Guest, from, 0x35, true);
    worker.offer(room.creator.bound(), EpochWindow::at(WALL).current, 1);
    for now in from..from + JOIN_WINDOW_MS {
        turn(&mut worker, now, 0x35);
        // Another draw than R's join: the fixture's entropy is a constant fill, and the member id comes from it.
        turn(&mut room.creator, now, 0x97);
        let Some(handoff) = worker.take_handoff() else { continue };
        let mut guest = handoff.authenticated;
        let attachment = room.creator.next_attachment().expect("creator issued a seat");
        let proof = guest.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
        assert!(room.creator.verify_attach(attachment.seat, attachment.peer, now, &ATTACH_CHALLENGE, ATTACH_FIELDS, &proof));
        assert!(room.creator.attached(attachment.seat, now));
        let mut at_creator = room.creator.take_seat_control(attachment.seat, now).unwrap();
        let mut own = guest.take_member_control().unwrap();
        let session = guest.take_seat_session();
        // The roster of all four active members, to M (its control needs one before it carries).
        let mut ids = [[0; 16]; MAX_ROOM_MEMBERS];
        ids[..4].copy_from_slice(&[[1; 16], room.carrier_control.grant().member, room.guest_control.grant().member, own.grant().member]);
        ids[..4].sort_unstable();
        let roster = Roster::new(room.creator.roster_generation().unwrap(), [1; 16], ids).unwrap();
        let mut wire = [0; 256];
        let len = at_creator.seal_roster(roster, &mut wire).expect("the creator seals M's roster");
        assert_eq!(own.open_roster(&wire[..len]), Some(roster));
        // As a product does after each join: the new roster to every member.
        let len = room.carrier_at_creator.seal_roster(roster, &mut wire).expect("R's roster");
        assert_eq!(room.carrier_control.open_roster(&wire[..len]), Some(roster));
        let len = room.guest_at_creator.seal_roster(roster, &mut wire).expect("J's roster");
        assert_eq!(room.guest_control.open_roster(&wire[..len]), Some(roster));
        let forwarder = crate::secure::relay::RelayForwarder::new(own.grant().member);
        return (Second { worker, seat: attachment.seat, at_creator, own, forwarder, session }, now);
    }
    panic!("the second member joins directly");
}

/// Row direct → member in a FULL room (4 of 4): M joined directly as the last seat; its direct path
/// delivers, then goes silent, so it is held. It resumes through R, whose nomination is resume-only in the
/// full room. M has no lane end: the creator builds the end from M's own keys, as M does. Gameplay both
/// ways through R, the same seat, no second one.
#[test]
fn a_direct_seat_resumes_through_a_member_in_a_full_room() {
    let mut room = carried_join();
    room.roster();
    let from = room.joined_at + 10;
    let (mut m, joined) = second_member(&mut room, from);
    let mut session = m.session.take().expect("the direct seat's session");
    assert_eq!(room.creator.occupancy(joined).unwrap().members, 4, "a full room");
    let (m_addr, r_addr, creator_addr) = (m.worker.bound(), room.member_addr, room.creator_addr);
    let (mut wire, mut out, mut scratch) = ([0; 1_500], [0; 1_500], [0; INNER_MAX]);
    // M's direct path delivers once, then nothing for the detection time.
    let heard = joined + 100;
    let len = session.seal(heard, b"direct", &mut wire).unwrap();
    assert!(m.worker.dht.send_raw(creator_addr, &wire[..len]).is_ok());
    let (source, packet) = room.next_raw(Side3::Creator).unwrap();
    assert_eq!(room.creator.open_carried(source, heard, &packet, &mut scratch, &mut out), Some((m.seat, 6)));
    let now = heard + 500;
    assert!(room.creator.seat_held(m.seat, now), "held: its direct path went silent");
    let members = room.creator.occupancy(now).unwrap().members;
    // The creator's service toward R in the full room: its nomination becomes resume-only.
    let mut sent = Vec::new();
    room.creator.admission_service((room.carrier_seat, &mut room.carrier_at_creator), now, |frame| {
        sent.push(frame.to_vec());
        true
    });
    for frame in sent {
        room.forwarder.admission_control(&mut room.carrier_control, now, &frame, |_, _| false);
    }
    let mut entropy = |bytes: &mut [u8]| {
        bytes.fill(0x96);
        Ok(())
    };
    let room_id = m.own.grant().room;
    let generation = room.creator.roster_generation().unwrap();
    let (mut resume, len) = crate::secure::MemberResume::start(r_addr, [0x78; 16], now, &mut wire).unwrap();
    assert!(m.worker.dht.send_raw(r_addr, &wire[..len]).is_ok());
    let mut endpoint = None;
    for step in 0..4 {
        let (source, udp) = room.next_raw(Side3::Member).expect("R's socket got it");
        let mut sealed = None;
        let member = &mut room.member;
        assert!(room.forwarder.admission_receive(&mut room.carrier_control, now, (source, &udp),
            |to, wire| to == m_addr && member.dht.send_raw(to, wire).is_ok(),
            |wire| { sealed = Some(wire.to_vec()); true }), "R took M's datagram {step}");
        if let Some(sealed) = sealed {
            let mut responses = Vec::new();
            room.creator.admission_control((room.carrier_seat, &mut room.carrier_at_creator), &sealed, (WALL, now), &mut entropy, |frame| {
                responses.push(frame.to_vec());
                true
            }).unwrap();
            assert!(!responses.is_empty(), "the creator answered M's proof (held {})", room.creator.seat_held(m.seat, now));
            assert!(!room.creator.seat_held(m.seat, now), "the creator moved M to R's lane");
            for response in responses {
                let member = &mut room.member;
                assert!(room.forwarder.admission_control(&mut room.carrier_control, now, &response,
                    |to, wire| to == m_addr && member.dht.send_raw(to, wire).is_ok()));
            }
        }
        let (from, packet) = next_raw(&mut m.worker).expect("R answered M");
        match resume.receive(&mut session, None, (from, &packet), (room_id, generation), now, &mut wire) {
            crate::secure::MemberResumeStep::Reply(len) => assert!(m.worker.dht.send_raw(r_addr, &wire[..len]).is_ok()),
            crate::secure::MemberResumeStep::Moved(crate::secure::ResumeStep::Switched(Some(new))) => {
                endpoint = Some(new);
                break;
            }
            _ => panic!("a resume step"),
        }
    }
    let mut endpoint = endpoint.expect("a direct seat gets its lane end");
    // Gameplay both ways through R, through the product entries.
    let mut forwarded = [0; crate::secure::ADMISSION_WIRE_MAX];
    let (to, len) = endpoint.seal(now + 1, b"tunnel", &mut wire).unwrap();
    assert_eq!(to, r_addr);
    assert!(m.worker.dht.send_raw(to, &wire[..len]).is_ok());
    let (source, packet) = room.next_raw(Side3::Member).unwrap();
    let len = room.forwarder.admission_forward(&mut room.carrier_control, now + 1, (source, &packet), &mut forwarded, |to, _| to == creator_addr)
        .expect("R forwards it");
    assert!(room.send_raw(Side3::Member, creator_addr, &forwarded[..len]));
    let (source, packet) = room.next_raw(Side3::Creator).unwrap();
    assert_eq!(room.creator.open_carried(source, now + 1, &packet, &mut scratch, &mut out), Some((m.seat, 6)), "the same seat");
    let (to, len) = room.creator.seal_carried(m.seat, now + 2, b"room copy", &mut wire).expect("the creator sends on R's lane");
    assert_eq!(to, r_addr);
    assert!(room.creator.dht.send_raw(to, &wire[..len]).is_ok());
    let (source, packet) = room.next_raw(Side3::Member).unwrap();
    let len = room.forwarder.admission_forward(&mut room.carrier_control, now + 2, (source, &packet), &mut forwarded, |to, _| to == m_addr)
        .expect("R forwards it back");
    assert!(room.send_raw(Side3::Member, m_addr, &forwarded[..len]));
    let (source, packet) = next_raw(&mut m.worker).unwrap();
    assert_eq!(endpoint.open(now + 2, source, &packet, &mut out), Some(9));
    assert_eq!(&out[..9], b"room copy");
    assert_eq!(room.creator.occupancy(now + 2).unwrap().members, members, "the same seat, no second one");
}

/// The state after a held seat's resume through M: the room, the seat's session, M, the time of the
/// move, the creator's member count, M's and the seat's tuples.
struct ResumedThroughM {
    room: CarriedJoin,
    session: Box<crate::secure::host::session_paths::SeatSession>,
    m: Second,
    now: u64,
    members: u8,
    m_addr: SocketAddrV4,
    guest_addr: SocketAddrV4,
}

/// J joined through R; R leaves, so J's seat is held at the creator. J resumes through M by the
/// product entries: M answers the ask with its cookie, carries the proof to the creator and the
/// creator's sealed grant back; both ends move J's room connection to M's lane.
fn resumed_through_m() -> ResumedThroughM {
    resumed_through_m_when(true)
}

/// As `resumed_through_m`; with `carrier_leaves` false R stays seated and goes silent instead, so the room
/// stays full (4 of 4) and M carries the resume under a resume-only nomination (Keep).
fn resumed_through_m_when(carrier_leaves: bool) -> ResumedThroughM {
    let mut room = carried_join();
    room.roster();
    let mut session = room.guest_session.take().expect("the carried seat's session");
    let from = room.joined_at + 10;
    let (mut m, joined) = second_member(&mut room, from);
    assert_eq!(room.creator.occupancy(joined).unwrap().members, 4, "a full room");
    let mut entropy = |bytes: &mut [u8]| {
        bytes.fill(0x95);
        Ok(())
    };
    let now = if carrier_leaves {
        // R leaves: J's seat is held, its end of the session kept.
        let now = joined + 100;
        assert!(room.creator.release(room.carrier_seat));
        room.creator.admission_service((room.carrier_seat, &mut room.carrier_at_creator), now, |_| true);
        assert!(room.creator.seat_held(room.seat, now), "held: its carrier left");
        // The roster after R left (a new generation), to M, as a product sends it.
        let mut ids = [[0; 16]; MAX_ROOM_MEMBERS];
        ids[..3].copy_from_slice(&[[1; 16], room.guest_control.grant().member, m.own.grant().member]);
        ids[..3].sort_unstable();
        let roster = Roster::new(room.creator.roster_generation().unwrap(), [1; 16], ids).unwrap();
        let mut frame = [0; 256];
        let len = m.at_creator.seal_roster(roster, &mut frame).expect("the roster without R");
        assert_eq!(m.own.open_roster(&frame[..len]), Some(roster));
        now
    } else {
        // R stays seated and goes silent: J's last datagram through R, then 2 x 250 ms of nothing.
        let heard = joined + 100;
        assert!(through_the_tunnel(&mut room, heard));
        let now = heard + 500;
        assert!(room.creator.seat_held(room.seat, now), "held: its path went silent");
        assert_eq!(room.creator.occupancy(now).unwrap().members, 4, "still a full room");
        now
    };
    let members = room.creator.occupancy(now).unwrap().members;
    // M is nominated (an ordinary one with a free place, resume-only in a full room) and begins carrying.
    assert!(m.forwarder.admission_begin(&mut m.own, now, &mut entropy).unwrap());
    let mut nomination = [0; crate::secure::ADMISSION_CONTROL_MAX];
    let len = room.creator.admission_nominate(m.seat, &mut m.at_creator, (WALL, now), &mut nomination).expect("M nominated");
    assert!(m.forwarder.admission_control(&mut m.own, now, &nomination[..len], |_, _| false));

    let (m_addr, guest_addr) = (m.worker.bound(), room.guest_addr);
    let room_id = room.guest_control.grant().room;
    let generation = room.creator.roster_generation().unwrap();
    let mut wire = [0; 1_500];
    let (mut resume, len) = crate::secure::MemberResume::start(m_addr, [0x77; 16], now, &mut wire).unwrap();
    assert!(room.send_raw(Side3::Guest, m_addr, &wire[..len]));
    let mut moved = false;
    for step in 0..4 {
        // M takes the seat's datagram: a cookie back, or the proof as a flight to the creator.
        let (source, udp) = next_raw(&mut m.worker).expect("M's socket got it");
        let mut sealed = None;
        let worker = &mut m.worker;
        assert!(m.forwarder.admission_receive(&mut m.own, now, (source, &udp),
            |to, wire| to == guest_addr && worker.dht.send_raw(to, wire).is_ok(),
            |wire| { sealed = Some(wire.to_vec()); true }), "M took the seat's datagram {step} ({} bytes)", udp.len());
        if let Some(sealed) = sealed {
            let mut responses = Vec::new();
            room.creator.admission_control((m.seat, &mut m.at_creator), &sealed, (WALL, now), &mut entropy, |wire| {
                responses.push(wire.to_vec());
                true
            }).unwrap();
            assert!(!responses.is_empty(), "the creator answered the proof");
            assert!(!room.creator.seat_held(room.seat, now), "the creator moved the seat to M's lane");
            for (index, response) in responses.iter().enumerate() {
                let worker = &mut m.worker;
                let taken = m.forwarder.admission_control(&mut m.own, now, response, |to, wire| to == guest_addr && worker.dht.send_raw(to, wire).is_ok());
                assert!(taken, "M took the creator's answer {index} of {} ({} bytes, kind {:?})", responses.len(), response.len(), response.get(5));
            }
        }
        let (from, packet) = room.next_raw(Side3::Guest).expect("M answered the seat");
        match resume.receive(&mut session, Some(&mut room.endpoint), (from, &packet), (room_id, generation), now, &mut wire) {
            crate::secure::MemberResumeStep::Reply(len) => assert!(room.send_raw(Side3::Guest, m_addr, &wire[..len])),
            crate::secure::MemberResumeStep::Moved(crate::secure::ResumeStep::Switched(None)) => {
                moved = true;
                break;
            }
            _ => panic!("a resume step"),
        }
    }
    assert!(moved, "the seat moved to M's lane");
    assert!(!room.creator.seat_held(room.seat, now + 1), "no longer held");
    ResumedThroughM { room, session, m, now, members, m_addr, guest_addr }
}

/// §12 (coordinator): a lane that is granted but never delivers. The move counts as heard, so the
/// seat is held again after the usual detection time and resumes elsewhere; before that, any other
/// lane's proof is turned away (the first valid proof wins).
#[test]
fn a_granted_lane_that_never_delivers_lets_the_seat_resume_elsewhere() {
    let ResumedThroughM { mut room, mut session, now, .. } = resumed_through_m();
    let generation = room.creator.roster_generation().unwrap();
    let mut proof = [0; crate::secure::seat_path::RESUME_LEN];
    session.resume_proof(9, [9; 16], generation, &mut proof).unwrap();
    let host = room.creator.host.as_mut().unwrap();
    assert!(!host.seat_held(room.seat, now + 499), "not before the detection time");
    assert_eq!(host.open_resume(&proof, (9, [9; 16]), now + 499), None, "the first valid proof's lane still has its time");
    assert!(host.seat_held(room.seat, now + 500), "held again: its new lane delivered nothing");
    assert_eq!(host.open_resume(&proof, (9, [9; 16]), now + 500), Some(room.seat), "and it resumes elsewhere");
}

/// Rows "helper replaced" and full room (§12 requirements 1 and 4): after the resume through M,
/// gameplay both ways through M, the same seat (never a second), the same session (the inner
/// sequence goes on).
#[test]
fn a_held_seat_resumes_through_another_member() {
    gameplay_through_m(resumed_through_m());
}

/// Red row (a), coordinator: a FULL room (4 of 4); J's carrier R stays seated and goes silent. M was
/// nominated resume-only (Keep) in the full room; J resumes through M, gameplay both ways, the same seat.
#[test]
fn a_silent_seated_carrier_in_a_full_room_hands_the_seat_to_another_member() {
    gameplay_through_m(resumed_through_m_when(false));
}

/// Red row (b), coordinator: in a full room a newcomer's Hello to a resume-only member gets no cookie (no
/// join through a Keep).
#[test]
fn a_newcomers_hello_to_a_resume_only_member_gets_no_cookie() {
    let ResumedThroughM { mut room, mut m, now, m_addr, .. } = resumed_through_m_when(false);
    let mut newcomer = worker(Side::Guest, now, 0x5B, true);
    newcomer.admission_hints = vec![(m_addr, EpochWindow::at(WALL).current)];
    let mut answered = 0;
    let mut asked = 0;
    for at in (now..now + 2_000).step_by(10) {
        turn(&mut newcomer, at, 0x5B);
        while let Some((source, udp)) = next_raw(&mut m.worker) {
            asked += 1;
            let worker = &mut m.worker;
            m.forwarder.admission_receive(&mut m.own, at, (source, &udp),
                |to, wire| { answered += 1; worker.dht.send_raw(to, wire).is_ok() },
                |_| true);
        }
    }
    assert!(asked > 0, "the newcomer asked M");
    assert_eq!(answered, 0, "no cookie, nothing back: M carries only resumes in the full room");
    assert_eq!(room.creator.occupancy(now + 2_000).unwrap().members, 4, "still full, no new seat");
}

/// Gameplay through M both ways after a resume, through the product entries; the same seat, no second.
fn gameplay_through_m(resumed: ResumedThroughM) {
    let ResumedThroughM { mut room, mut m, now, members, m_addr, guest_addr, .. } = resumed;
    let mut wire = [0; 1_500];
    // Gameplay through M, both ways, through the product entries.
    let (mut forwarded, mut out, mut scratch) = ([0; crate::secure::ADMISSION_WIRE_MAX], [0; 1_500], [0; INNER_MAX]);
    let (to, len) = room.endpoint.seal(now + 1, b"tunnel", &mut wire).expect("the seat sends on M's lane");
    assert_eq!(to, m_addr);
    assert!(room.send_raw(Side3::Guest, to, &wire[..len]));
    let (source, packet) = next_raw(&mut m.worker).unwrap();
    let creator_addr = room.creator_addr;
    let len = m.forwarder.admission_forward(&mut m.own, now + 1, (source, &packet), &mut forwarded, |to, _| to == creator_addr)
        .expect("M forwards it");
    assert!(m.worker.dht.send_raw(creator_addr, &forwarded[..len]).is_ok());
    let (source, packet) = room.next_raw(Side3::Creator).unwrap();
    assert_eq!(room.creator.open_carried(source, now + 1, &packet, &mut scratch, &mut out), Some((room.seat, 6)), "same seat");
    let (to, len) = room.creator.seal_carried(room.seat, now + 2, b"room copy", &mut wire).expect("the creator sends on M's lane");
    assert_eq!(to, m_addr);
    assert!(room.creator.dht.send_raw(to, &wire[..len]).is_ok());
    let (source, packet) = next_raw(&mut m.worker).unwrap();
    let len = m.forwarder.admission_forward(&mut m.own, now + 2, (source, &packet), &mut forwarded, |to, _| to == guest_addr)
        .expect("M forwards it back");
    assert!(m.worker.dht.send_raw(guest_addr, &forwarded[..len]).is_ok());
    let (source, packet) = room.next_raw(Side3::Guest).unwrap();
    assert_eq!(room.endpoint.open(now + 2, source, &packet, &mut out), Some(9));
    assert_eq!(&out[..9], b"room copy");
    assert_eq!(room.creator.occupancy(now + 2).unwrap().members, members, "the same seat, no second one");
}

/// A seat that moved to its own path no longer depends on the member that carried it in: when that
/// member leaves the room, the seat is neither held nor ended, and its traffic goes on.
#[test]
fn a_moved_seat_outlives_the_member_that_carried_it_in() {
    let mut room = carried_join();
    let mut session = room.guest_session.take().expect("the carried seat's session");
    let now = room.joined_at + 600;
    prove(&mut room.creator, &mut room.guest, &mut session, now);
    assert!(room.creator.release(room.carrier_seat), "the member that carried it in leaves");
    room.creator.admission_service((room.carrier_seat, &mut room.carrier_at_creator), now + 1, |_| true);
    assert!(!room.creator.seat_held(room.seat, now + 2), "its own path is live: not held");
    let late = now + 2 + crate::secure::session_state::SEAT_HOLD_CEILING_MS;
    // 30 s without a datagram is silence the creator detects (held, §12), but the carrier's leaving
    // never ended it: the seat is still there and its traffic goes on.
    let _ = room.creator.seat_held(room.seat, late);
    assert!(room.creator.seat_live(room.seat, late), "and not ended when a hold for its carrier would have run out");
    both_ways(&mut room.creator, &mut room.guest, &mut session, room.seat, late + 1);
}

/// An echo that never reached the creator: the seat stays on its tunnel, and the pair's NEXT cutover
/// can start a new proof. The old one must not stand in its way for ever.
#[test]
fn a_lost_echo_does_not_block_the_next_cutovers_proof() {
    let mut room = carried_join();
    room.roster();
    let mut session = room.guest_session.take().expect("the carried seat's session");
    let now = room.joined_at + 10_000;
    let creator_addr = room.creator_addr;
    let (mut wire, mut out, mut scratch) = ([0; 1_500], [0; 1_500], [0; INNER_MAX]);
    let mut len = session.start_direct_proof(creator_addr, now, &mut wire).expect("the cutover starts one proof");
    // Cookie, then challenge; the echo is sealed but lost on its way.
    for _ in 0..2 {
        assert!(room.send_raw(Side3::Guest, creator_addr, &wire[..len]));
        let (source, packet) = room.next_raw(Side3::Creator).unwrap();
        assert_eq!(room.creator.open_carried(source, now, &packet, &mut scratch, &mut out), None);
        let (from, reply) = room.next_raw(Side3::Guest).expect("the core's answer");
        let SeatInbound::Reply(next) = session.open_from(from, now, &reply, &mut wire) else { panic!("a proof step") };
        len = next;
    }
    assert!(!room.creator.host.as_ref().unwrap().seat_moved(room.seat), "the creator never saw the echo");
    assert!(through_the_tunnel(&mut room, now + 1), "gameplay stays on the tunnel");
    assert!(session.start_direct_proof(creator_addr, now + 999, &mut wire).is_none(), "not beside a proof still inside its time");
    assert!(session.start_direct_proof(creator_addr, now + 1_000, &mut wire).is_some(), "the next cutover starts a new proof");
}

/// The first lane gives its cookie, but the resume never completes there (its volunteer lost the
/// creator, or the creator's lane is taken). Once the proof's copies are spent and the product
/// still asks, the seat goes on to the next lane; it does not stay on the first one for good.
#[test]
fn a_lane_that_never_completes_is_passed_on_once_its_copies_are_spent() {
    use crate::secure::admission_carrier::encode_volunteer_datagram;
    use crate::secure::admission_wire::{Datagram, EDRA_TAIL_BYTES, Header, Kind};
    use crate::secure::guest::{MAX_STEP_SENDS, UNANSWERED_AFTER_MS};
    use crate::secure::member_control::{ResumeLane, ResumeLanes};
    let mut room = carried_join();
    let mut session = room.guest_session.take().expect("the seat's session");
    // Two sockets of the fixture stand in for two volunteers.
    let (first, second) = (room.creator_addr, room.member_addr);
    let lanes = ResumeLanes::new([
        ResumeLane { volunteer: first, id: [1; 20] },
        ResumeLane { volunteer: second, id: [2; 20] },
    ]);
    let scope = (room.guest_control.grant().room, room.guest_control.grant().coordinator_generation, 1);
    let mut seed = 7u8;
    let mut entropy = move |out: &mut [u8]| -> std::io::Result<()> {
        out.fill(seed);
        seed = seed % 251 + 1;
        Ok(())
    };
    let mut now = room.joined_at + 10_000;
    while room.next_raw(Side3::Creator).is_some() {}
    while room.next_raw(Side3::Member).is_some() {}
    room.guest.volunteer_resume(&mut session, None, lanes, scope, now, &mut entropy).unwrap();
    let (_, selector) = room.next_raw(Side3::Creator).expect("the cookie request to the first lane");
    let route = Datagram::decode_volunteer(&selector).expect("a selector").header.route;
    let mut cookie = [0; 128];
    let header = Header { kind: Kind::Cookie, route, sequence: 0, nomination: 9, cookie: [3; 8] };
    let len = encode_volunteer_datagram(header, &[], &[4; EDRA_TAIL_BYTES], &mut cookie).unwrap();
    assert!(room.guest.resume_cookie(first, &cookie[..len]), "the first lane's cookie");
    for _ in 0..MAX_STEP_SENDS {
        room.guest.volunteer_resume(&mut session, None, lanes, scope, now, &mut entropy).unwrap();
        assert!(room.next_raw(Side3::Creator).is_some(), "a copy of the proof to the first lane");
        now += UNANSWERED_AFTER_MS;
    }
    assert!(room.next_raw(Side3::Member).is_none(), "nothing to the second lane while copies are left");
    room.guest.volunteer_resume(&mut session, None, lanes, scope, now, &mut entropy).unwrap();
    let (_, next) = room.next_raw(Side3::Member).expect("the next lane is asked once the copies are spent");
    assert!(Datagram::decode_volunteer(&next).is_some_and(|frame| frame.header.kind == Kind::Selector));
}


/// Security read of fb5f2fb: a stranger that only knows M's tuple gets M's cookie (it needs no room
/// secret) and returns it with bytes shaped like a resume proof. M cannot check a proof and takes a
/// visit for it. The creator knows no seat with that path number, so it closes that visit at once, as
/// it does for a Hello with the wrong room tag: the stranger holds none of M's places or bytes.
#[test]
fn a_strangers_proof_for_no_seat_holds_no_place_at_the_member() {
    use crate::secure::admission_carrier::encode_datagram;
    use crate::secure::admission_wire::{Datagram, Header, Kind};
    let ResumedThroughM { mut room, mut m, now, m_addr, .. } = resumed_through_m();
    let mut entropy = |bytes: &mut [u8]| {
        bytes.fill(0x95);
        Ok(())
    };
    m.forwarder.set_peaks(87_456, 26_238);
    let held = m.forwarder.committed(4);
    assert_ne!(held, 0, "M carries the resumed seat");
    while next_raw(&mut m.worker).is_some() {}
    let mut stranger = worker(Side::Guest, now, 0x5C, true);
    let stranger_addr = stranger.bound();
    let at = now + 10;
    let route = [0x66; 16];
    let mut wire = [0; 1_500];
    let (_, len) = crate::secure::MemberResume::start(m_addr, route, at, &mut wire).unwrap();
    stranger.dht.send_raw(m_addr, &wire[..len]).unwrap();
    let (source, ask) = next_raw(&mut m.worker).expect("M got the ask");
    {
        let worker = &mut m.worker;
        assert!(m.forwarder.admission_receive(&mut m.own, at, (source, &ask),
            |to, wire| to == stranger_addr && worker.dht.send_raw(to, wire).is_ok(), |_| true), "M's cookie");
    }
    let (_, cookie) = next_raw(&mut stranger).expect("the stranger got M's cookie");
    let cookie = Datagram::decode(&cookie).expect("a cookie");
    let mut proof = [0x5A; crate::secure::seat_path::RESUME_LEN];
    proof[..4].copy_from_slice(&crate::secure::seat_path::MAGIC_RESUME);
    let header = Header { kind: Kind::ReturnedResume, route, sequence: 0, nomination: cookie.header.nomination, cookie: cookie.header.cookie };
    let len = encode_datagram(header, &proof, cookie.tail, &mut wire).unwrap();
    stranger.dht.send_raw(m_addr, &wire[..len]).unwrap();
    let (source, returned) = next_raw(&mut m.worker).expect("M got the returned cookie");
    let mut sealed = None;
    assert!(m.forwarder.admission_receive(&mut m.own, at, (source, &returned), |_, _| false,
        |wire| { sealed = Some(wire.to_vec()); true }), "M carries what it cannot check");
    assert!(m.forwarder.committed(4) > held, "and holds a place for it meanwhile");
    let mut responses = Vec::new();
    let _ = room.creator.admission_control((m.seat, &mut m.at_creator), &sealed.expect("M's flight"), (WALL, at), &mut entropy, |wire| {
        responses.push(wire.to_vec());
        true
    });
    for response in &responses {
        m.forwarder.admission_control(&mut m.own, at, response, |_, _| false);
    }
    assert_eq!(m.forwarder.committed(4), held, "the creator closed the stranger's visit: no place, no bytes held");
    assert!(!room.creator.seat_held(room.seat, at), "the resumed seat is untouched");
}
/// Reading c22521e: a direct seat never heard counts as silent for good, so the first question
/// "is it held" started a hold that nothing ever cleared, and the same question 30 s later ended the
/// seat. A proof with a wrong tag asks that question (the held check comes before the tag), so
/// whoever once carried a proof of this seat could end a healthy player with two forged ones. A seat
/// the creator cannot see is resumable, but its hold runs only from its transport's end.
#[test]
fn a_forged_proof_never_ends_a_healthy_direct_seat() {
    use crate::secure::session_state::{SEAT_HOLD_CEILING_MS, SEAT_HOLD_MS};
    let mut direct = direct_join();
    let mut session = direct.authenticated.take_seat_session().unwrap();
    let now = direct.joined_at + 2_000;
    let generation = direct.creator.roster_generation().unwrap();
    let mut forged = [0; crate::secure::seat_path::RESUME_LEN];
    session.resume_proof(5, [5; 16], generation, &mut forged).unwrap();
    forged[20..28].copy_from_slice(&9u64.to_be_bytes()); // a counter never used: the tag no longer fits
    let host = direct.creator.host.as_mut().unwrap();
    assert_eq!(host.open_resume(&forged, (5, [5; 16]), now), None, "a wrong tag moves nothing");
    let later = now + SEAT_HOLD_CEILING_MS;
    assert_eq!(host.open_resume(&forged, (5, [5; 16]), later), None);
    assert!(host.seat_live(direct.seat, later), "the healthy seat is still seated");
    // Its transport's end still ends it through the hold: not at once, and after the minimum.
    let ended = later + 5_000;
    assert!(!host.seat_transport_ended(direct.seat, ended), "held from its transport's end");
    assert!(host.seat_live(direct.seat, ended + SEAT_HOLD_MS - 1));
    host.seat_transport_ended(direct.seat, ended + SEAT_HOLD_MS);
    assert!(!host.seat_live(direct.seat, ended + SEAT_HOLD_MS), "ended once the hold allows it");
}