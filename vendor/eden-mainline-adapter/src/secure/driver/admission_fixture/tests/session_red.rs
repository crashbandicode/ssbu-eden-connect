//! Batch 2 (DESIGN-paths.md rev 3, Ruling 1366): red cases on a real carried join.
use super::*;

use crate::secure::driver::session_paths::SEAT_HOLD_MS;

/// Cases d and f, seat part: a carried seat outlives its carrier's loss for at least the hold, so the
/// recovery rule can move it to another path. GREEN today, kept as a guard: `host.revoke_carried`
/// cancels only unconfirmed visits; an active seat leaves through the application's disconnect path
/// (host.rs `cancel_visits`). Today the seat loses its path and the game transport ends it.
/// The second path is the resume of DESIGN-paths.md §12 (resume_e2e.rs).
#[test]
fn a_carried_seat_is_held_after_its_carrier_leaves() {
    let mut room = carried_join();
    let lost = room.joined_at + 1;
    assert!(room.creator.release(room.carrier_seat), "the carrier leaves");
    room.creator.admission_service((room.carrier_seat, &mut room.carrier_at_creator), lost, |_| true);
    for at in [lost, lost + 5_000, lost + SEAT_HOLD_MS - 1] {
        assert!(room.creator.seat_live(room.seat, at), "the carried seat is held {} ms after its carrier left", at - lost);
    }
}

/// Red case f, second half: an explicit Leave still frees a held seat at once. Green today and kept
/// green: the hold never delays a Leave.
#[test]
fn a_leave_frees_a_carried_seat_at_once() {
    let mut room = carried_join();
    let now = room.joined_at + 1;
    assert!(room.creator.release(room.seat));
    assert!(!room.creator.seat_live(room.seat, now));
}

use crate::secure::driver::session_paths::SeatDatagram;

/// A direct member joined to a creator, with its authenticated session kept by the test.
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

/// Batch 2 step 1 (§8 rows 2d, 3): both ends derive the same seat keys from the join, the root is not
/// what they hold, and the creator wipes and drops them when the seat ends.
#[test]
fn both_ends_hold_the_same_seat_keys_until_the_seat_ends() {
    let mut direct = direct_join();
    let seat_side = direct.authenticated.seat_keys().expect("the seat derives its keys");
    let creator_side = direct.creator.host.as_ref().unwrap().seat_keys(direct.seat).expect("the creator keeps them");
    assert_eq!(seat_side.to_seat(), creator_side.to_seat());
    assert_eq!(seat_side.to_creator(), creator_side.to_creator());
    assert_eq!(seat_side.resume(), creator_side.resume());
    assert_ne!(seat_side.to_seat(), Some(direct.authenticated.session_key()), "not the root");
    assert!(direct.creator.release(direct.seat));
    assert!(direct.creator.host.as_ref().unwrap().seat_keys(direct.seat).is_none(), "dropped with the seat");
}

/// Red case f, transport part: a seat ends only once its transport ended it and its hold is over; the
/// creator learns that through one call, asked again on each pass. A direct seat the creator never
/// heard on a sealed path is held from its transport's end (1a89997), so the report after the hold ends it.
#[test]
fn after_the_hold_a_seat_ends_only_when_its_transport_ended_it() {
    let mut direct = direct_join();
    let at = direct.joined_at + SEAT_HOLD_MS + 1;
    assert!(!direct.creator.seat_transport_ended(direct.seat, at), "the transport's end starts its hold");
    assert!(direct.creator.seat_live(direct.seat, at));
    let over = at + SEAT_HOLD_MS;
    assert!(direct.creator.seat_transport_ended(direct.seat, over), "the transport's end is reported to the core");
    assert!(!direct.creator.seat_live(direct.seat, over));
}

/// Case h: the batch 2 capability bit is set before the first tick, as member admission is, and a
/// worker that never set it keeps today's behaviour.
#[test]
fn the_session_capability_bit_switches_on_before_the_first_tick() {
    let mut fresh = worker(Side::Guest, 0, 0x31, true);
    assert!(!fresh.session_paths(), "off by default: baseline behaviour");
    assert!(fresh.enable_session_paths(true), "a member takes the session bit before its first tick");
    assert!(fresh.session_paths());
    let mut direct = direct_join();
    assert!(!direct.creator.enable_session_paths(true), "not after the first tick");
    assert!(!direct.creator.session_paths());
}

/// Case i (rig co9 on 207511a: two direct members silent for 3 s and back on new ports lost their
/// seats after 5.35 s and never rejoined): a direct seat keeps its session when its address
/// changes. Order (DESIGN rev 5 §11.6): path number, stateless cookie, AEAD, challenge, echo.
#[test]
fn a_direct_seat_keeps_its_session_on_a_new_address() {
    let mut direct = direct_join();
    let now = direct.joined_at + 3_000;
    let mut session = direct.authenticated.take_seat_session()
        .expect("a direct seat keeps a session key for path changes");
    let moved = SocketAddrV4::new(Ipv4Addr::LOCALHOST, direct.member.bound().port().wrapping_add(1));
    let (mut wire, mut out) = ([0; 1_500], [0; 1_500]);

    let len = session.seal(now, b"after a NAT rebind", &mut wire).expect("sealed off the first tuple");
    let Some(SeatDatagram::Cookie { to, len: reply }) = direct.creator.open_seat(moved, now, &wire[..len], &mut out) else {
        panic!("a new tuple first gets the stateless cookie");
    };
    assert_eq!(to, moved);
    assert!(reply <= len, "the cookie reply is no larger than the request");
    assert!(session.accept_cookie(&out[..reply]));

    let len = session.seal(now, b"with the cookie", &mut wire).unwrap();
    let Some(SeatDatagram::Candidate { seat, to, len: challenge }) = direct.creator.open_seat(moved, now, &wire[..len], &mut out) else {
        panic!("a valid datagram from a new tuple is a candidate with a challenge");
    };
    assert_eq!((seat, to), (direct.seat, moved));
    assert!(challenge <= len, "the challenge is no larger than the request");

    let challenge = out[..challenge].to_vec();
    let len = session.echo(&challenge, &mut wire).expect("the seat echoes the challenge sealed");
    assert_eq!(direct.creator.open_seat(moved, now, &wire[..len], &mut out), Some(SeatDatagram::Moved { seat: direct.seat }));

    let len = session.seal(now + 1, b"game copy", &mut wire).unwrap();
    assert_eq!(direct.creator.open_seat(moved, now + 1, &wire[..len], &mut out),
        Some(SeatDatagram::Opened { seat: direct.seat, len: 9 }), "the same session on the new tuple");
    assert_eq!(&out[..9], b"game copy");
    assert!(direct.creator.seat_live(direct.seat, now + 1));
    assert!(!direct.creator.host.as_ref().unwrap().seat_accepts_clear(direct.seat), "latched: no clear datagram any more");
}

/// Case e: datagrams from a new source are checked before any state changes. An unknown path number
/// is dropped (no crypto); without the cookie only the cookie goes back; with it, anything but an
/// echo-sized datagram gets only the challenge and is never opened; a forged echo fails the AEAD; a
/// candidate's sequence is not spent; a replayed datagram is refused.
#[test]
fn a_new_source_is_checked_before_any_state_changes() {
    let mut direct = direct_join();
    let now = direct.joined_at + 1;
    let stranger = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9);
    let (mut wire, mut out) = ([0; 1_500], [0; 1_500]);
    assert_eq!(direct.creator.open_seat(stranger, now, &[0x5a; 96], &mut out), None, "an unknown path number is dropped");
    let mut session = direct.authenticated.take_seat_session().expect("a seat session");
    let len = session.seal(now, b"once", &mut wire).unwrap();
    assert!(matches!(direct.creator.open_seat(stranger, now, &wire[..len], &mut out), Some(SeatDatagram::Cookie { .. })));
    assert!(session.accept_cookie(&out[..28]));
    let len = session.seal(now, b"twice", &mut wire).unwrap();
    let mut forged = wire;
    forged[len - 1] ^= 1;
    // Length rule (reader point 5): anything but an echo-sized datagram is never opened, forged or
    // not; it gets the stateless challenge and changes nothing.
    assert!(matches!(direct.creator.open_seat(stranger, now, &forged[..len], &mut out), Some(SeatDatagram::Candidate { .. })),
        "not opened: only the challenge goes back");
    assert!(matches!(direct.creator.open_seat(stranger, now, &wire[..len], &mut out), Some(SeatDatagram::Candidate { .. })));
    assert!(matches!(direct.creator.open_seat(stranger, now, &wire[..len], &mut out), Some(SeatDatagram::Candidate { .. })),
        "a candidate's sequence is not spent");
    let challenge = out[..36].to_vec();
    let echo = session.echo(&challenge, &mut wire).unwrap();
    let echoed = wire[..echo].to_vec();
    let mut forged = echoed.clone();
    forged[echo - 1] ^= 1;
    assert_eq!(direct.creator.open_seat(stranger, now, &forged, &mut out), None, "the AEAD refuses a forged echo");
    assert!(direct.creator.host.as_ref().unwrap().seat_accepts_clear(direct.seat), "and nothing changed");
    assert!(matches!(direct.creator.open_seat(stranger, now, &echoed, &mut out), Some(SeatDatagram::Moved { .. })));
    assert_eq!(direct.creator.open_seat(stranger, now, &echoed, &mut out), None, "a replayed datagram is refused");
}
/// Red case g: the creator may probe a carried seat's observed tuple directly, never the synthetic
/// address. Fails today: carried creator pairs have no direct candidate.
#[test]
fn a_carried_seat_gets_a_direct_probe_target() {
    let room = carried_join();
    let target = room.creator.carried_direct_target(room.seat).expect("the observed tuple is a direct target");
    assert_eq!(Some(target), room.observed);
    assert_ne!(target.ip().octets()[..2], [198, 18], "never the synthetic range");
}

/// Red case m: after its carrier leaves, the carried seat is HELD (not merely still seated), so the
/// recovery rule may use a volunteer inside the hold. Fails today: no held state.
#[test]
fn a_seat_without_a_path_is_held() {
    let mut room = carried_join();
    let lost = room.joined_at + 1;
    assert!(room.creator.release(room.carrier_seat));
    room.creator.admission_service((room.carrier_seat, &mut room.carrier_at_creator), lost, |_| true);
    assert!(room.creator.seat_held(room.seat, lost + 1), "the seat is held");
    assert!(room.creator.seat_held(room.seat, lost + SEAT_HOLD_MS - 1), "held through the hold");
}

/// Case n (§4a, §8 row 1e): a resume proof a volunteer forwards for a HELD seat is checked under the
/// session's resume key and is never an admission (no new seat). A forged proof, a proof over another
/// ticket or route, a replayed one, and one for a seat that still has its path are refused.
#[test]
fn a_resume_proof_resumes_a_held_seat_and_a_forged_one_does_not() {
    let mut room = carried_join();
    let mut session = room.guest_session.take().expect("the carried seat keeps its session");
    let (ticket, route) = (41, [7; 16]);
    let now = room.joined_at + 1;
    let generation = room.creator.roster_generation().unwrap();
    let mut proof = [0; 128];
    // The creator heard the seat on its path just now (a seat it never heard may resume, 1a89997).
    assert!(super::resume_e2e::through_the_tunnel(&mut room, now));
    let len = session.resume_proof(ticket, route, generation, &mut proof).unwrap();
    assert_eq!(room.creator.open_resume(&proof[..len], ticket, route, now), None, "a seat that still has its path");

    assert!(room.creator.release(room.carrier_seat), "the carrier leaves");
    room.creator.admission_service((room.carrier_seat, &mut room.carrier_at_creator), now, |_| true);
    // The carrier's leaving raised the creator's generation. The seat has no path, so it still holds
    // the value from before and writes its proof with that one.
    assert!(room.creator.roster_generation().unwrap() > generation, "the creator moved on");
    let members = room.creator.occupancy(now).unwrap().members;
    assert_eq!(room.creator.open_resume(&[0x33; 52], ticket, route, now), None, "a forged proof");
    let ahead = room.creator.roster_generation().unwrap() + 1;
    let len = session.resume_proof(ticket, route, ahead, &mut proof).unwrap();
    assert_eq!(room.creator.open_resume(&proof[..len], ticket, route, now), None, "a generation the creator has not reached");
    let len = session.resume_proof(ticket, route, generation, &mut proof).unwrap();
    assert_eq!(room.creator.open_resume(&proof[..len], ticket + 1, route, now), None, "another ticket");
    assert_eq!(room.creator.open_resume(&proof[..len], ticket, [8; 16], now), None, "another route");
    assert_eq!(room.creator.open_resume(&proof[..len], ticket, route, now), Some(room.seat), "the held seat resumes");
    assert_eq!(room.creator.open_resume(&proof[..len], ticket, route, now + 1), None, "a replayed proof");
    assert_eq!(room.creator.occupancy(now + 1).unwrap().members, members, "no new seat");
}
/// Case x, core part (§11.2; co8 traced run 21:51Z: ENet's doubled retransmission timeout held the
/// first copy 2.28-2.39 s after the return): the first end-to-end-sealed datagram after a silence of
/// the existing ack timing raises "path restored" once; steady traffic and clear datagrams do not.
/// The product part (ENet resends at once; first copy within 2 RTT + 100 ms) is the harness row.
#[test]
fn the_first_sealed_datagram_after_a_silence_raises_path_restored_once() {
    let mut direct = direct_join();
    let now = direct.joined_at + 1;
    let mut session = direct.authenticated.take_seat_session().expect("a seat session");
    let first = direct.member.bound();
    let (mut wire, mut out) = ([0; 1_500], [0; 1_500]);
    for at in [now, now + 16, now + 32] {
        let len = session.seal(at, b"steady", &mut wire).unwrap();
        assert!(matches!(direct.creator.open_seat(first, at, &wire[..len], &mut out), Some(SeatDatagram::Opened { .. })));
    }
    assert_eq!(direct.creator.take_path_restored(), None, "steady traffic raises nothing");
    let back = now + 32 + 3_000;
    let len = session.seal(back, b"after 3 s of silence", &mut wire).unwrap();
    assert!(matches!(direct.creator.open_seat(first, back, &wire[..len], &mut out), Some(SeatDatagram::Opened { .. })));
    assert_eq!(direct.creator.take_path_restored(), Some(direct.seat), "raised by the first sealed datagram after the silence");
    assert_eq!(direct.creator.take_path_restored(), None, "once");
}
/// Reader 22:15Z point 1: the seat's session is given out exactly once, so a key and sequence 0 are
/// never used twice.
#[test]
fn the_seat_session_is_given_out_once() {
    let mut direct = direct_join();
    assert!(direct.authenticated.take_seat_session().is_some());
    assert!(direct.authenticated.take_seat_session().is_none(), "never a second session on the same keys");
}

/// A call before the grant gives nothing and spends nothing: the one session is still there once
/// the grant is.
#[test]
fn asking_for_the_seat_session_before_the_grant_does_not_spend_it() {
    let mut direct = direct_join();
    let grant = direct.authenticated.grant.take();
    assert!(direct.authenticated.take_seat_session().is_none(), "no keys before the grant");
    direct.authenticated.grant = grant;
    assert!(direct.authenticated.take_seat_session().is_some(), "the early call spent nothing");
    assert!(direct.authenticated.take_seat_session().is_none(), "and it is still given out once");
}

/// Reader point 2: the path number, cookie and challenge use a key of their own (one key per label,
/// §8 row 2d), never the creator → seat seal key.
#[test]
fn path_numbers_are_not_derived_from_the_seal_key() {
    use hmac::{Hmac, KeyInit, Mac};
    let direct = direct_join();
    let keys = direct.authenticated.seat_keys().unwrap();
    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(keys.to_seat().unwrap()).unwrap();
    mac.update(b"direct path");
    mac.update(&0u32.to_be_bytes());
    let from_seal_key: [u8; 32] = mac.finalize().into_bytes().into();
    assert_ne!(crate::secure::seat_path::path_nonce(&keys, 0).unwrap()[..], from_seal_key[..16]);
}

/// Reader point 3: the latch in both directions. The creator seals toward the seat on the current
/// path; once the seat accepted a sealed datagram it accepts no clear one from the creator.
#[test]
fn the_seat_latches_after_the_creators_first_sealed_datagram() {
    let mut direct = direct_join();
    let now = direct.joined_at + 1;
    let mut session = direct.authenticated.take_seat_session().unwrap();
    let (mut wire, mut out) = ([0; 1_500], [0; 1_500]);
    assert!(session.accepts_clear());
    let (to, len) = direct.creator.seal_seat(direct.seat, now, b"to the seat", &mut wire).expect("the creator seals toward the seat");
    assert_eq!(to, direct.member.bound(), "on the seat's current path");
    assert_eq!(session.open(&wire[..len], &mut out), Some(11));
    assert_eq!(&out[..11], b"to the seat");
    assert!(!session.accepts_clear(), "latched at the seat end too");
    assert_eq!(session.open(&wire[..len], &mut out), None, "a replay is refused at the seat");
}

/// Reader point 5 (22:17Z length rule): from a source that is not the path's current one, only a
/// datagram of exactly the sealed echo's length is opened. 17 proven ports in rotation sending
/// full-size datagrams cause no AEAD open at all.
#[test]
fn proven_ports_with_full_size_datagrams_cause_no_aead_open() {
    use crate::secure::seat_path::OPENS;
    let mut direct = direct_join();
    let now = direct.joined_at + 1;
    let mut session = direct.authenticated.take_seat_session().unwrap();
    let (mut wire, mut out) = ([0; 1_500], [0; 1_500]);
    let before = OPENS.with(std::cell::Cell::get);
    for port in 0..17u16 {
        let source = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 40_000 + port);
        let len = session.seal(now, &[0x55; 1_000], &mut wire).unwrap();
        let Some(SeatDatagram::Cookie { len: reply, .. }) = direct.creator.open_seat(source, now, &wire[..len], &mut out) else {
            panic!("a cookie first");
        };
        assert!(session.accept_cookie(&out[..reply]));
        for _ in 0..4 {
            let len = session.seal(now, &[0x55; 1_000], &mut wire).unwrap();
            assert!(matches!(direct.creator.open_seat(source, now, &wire[..len], &mut out), Some(SeatDatagram::Candidate { .. })),
                "a proven port gets the challenge");
        }
    }
    assert_eq!(OPENS.with(std::cell::Cell::get) - before, 0, "no AEAD open for anything but an echo-sized datagram");
}
/// co11 (rig, 4e9051b): a seat's move proof through the C entry the products call. The seat-path frames are shorter
/// than a tunnel's overhead; the entry must hand each step to the core (cookie, challenge, echo, then the session's
/// data on the new tuple), and the core's answer is never larger than what came in.
#[test]
fn a_seat_moves_its_path_through_the_c_entry() {
    use crate::secure_ffi::admission::eden_room_m3b_open_carried;
    let mut direct = direct_join();
    let now = direct.joined_at + 3_000;
    let mut session = direct.authenticated.take_seat_session().expect("a session for path changes");
    let moved = SocketAddrV4::new(Ipv4Addr::LOCALHOST, direct.member.bound().port().wrapping_add(1));
    let seat_id = direct.seat;
    let handle = crate::secure_ffi::test_handle::wrap(direct.creator, None);
    let open = |wire: &[u8], out: &mut [u8], at: u64| -> (u32, u64, usize) {
        let (mut seat, mut written) = (0, 0);
        let rc = unsafe {
            eden_room_m3b_open_carried(handle, moved.into(), at, wire.as_ptr(), wire.len(), out.as_mut_ptr(), out.len(),
                &mut seat, &mut written)
        };
        (rc, seat, written)
    };
    let (mut wire, mut out) = ([0; 1_500], [0; 1_500]);

    let len = session.seal(now, b"after a NAT rebind", &mut wire).unwrap();
    let (rc, ..) = open(&wire[..len], &mut out, now);
    assert_eq!(rc, 6, "the core answered with its cookie (no payload yet), not a refused size");
    assert_eq!(&out[..4], b"SEC1");
    assert!(session.accept_cookie(&out[..28]), "the core's cookie is in the output");

    let len = session.seal(now, b"with the cookie", &mut wire).unwrap();
    assert_eq!(open(&wire[..len], &mut out, now).0, 6);
    assert_eq!(&out[..4], b"SEH1", "the challenge");
    let challenge = out[..36].to_vec();
    let len = session.echo(&challenge, &mut wire).unwrap();
    assert_eq!(open(&wire[..len], &mut out, now).0, 6, "the echo moves the path");

    let len = session.seal(now + 1, b"game copy", &mut wire).unwrap();
    assert_eq!(open(&wire[..len], &mut out, now + 1), (0, seat_id.get(), 9), "the same session on the new tuple");
    assert_eq!(&out[..9], b"game copy");
    // A data frame longer than a tunnel's overhead (120 B): its whole payload comes out.
    let big = [0x47u8; 100];
    let len = session.seal(now + 2, &big, &mut wire).unwrap();
    assert!(len > 120);
    assert_eq!(open(&wire[..len], &mut out, now + 2), (0, seat_id.get(), 100));
    assert_eq!(&out[..100], &big[..]);

    // Only the seat-path lengths: a cookie or challenge frame of another length is refused at the entry.
    let mut short = [0u8; 27];
    short[..4].copy_from_slice(b"SEC1");
    assert_eq!(open(&short, &mut out, now + 2).0, 1);
    crate::secure_ffi::test_handle::free(handle);
}
