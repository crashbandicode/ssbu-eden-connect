//! DESIGN-paths.md §12: a seat's room connection changes scope by one resume flight. Both ends
//! switch to a new scope behind a new carrier (new hop roots, new carrier tuple) and keep the inner
//! keys, the inner replay window and the inner sequence. Old-scope datagrams no longer open.
use super::*;
use std::net::Ipv4Addr;
use std::sync::Arc;

const NOW: u64 = 1_000;
const UNTIL: u64 = NOW + 60_000;
const SEAT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2_001);
const CREATOR: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2_002);
const OLD_CARRIER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2_003);
const NEW_CARRIER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2_004);

struct Ends {
    life: Arc<()>,
    seat: Endpoint,
    creator: Endpoint,
    carrier: Carrier,
}

fn ends() -> Ends {
    let life = Arc::new(());
    let scope = Scope::new([1; 16], 2, 3, [7; 16], [4; 8]).unwrap();
    let seat_hop = scope.guest_hop_key(&[5; 32]);
    let inner = scope.end_to_end_key(&[5; 32]);
    let seat = Endpoint::new(scope, EndpointRole::Guest, OLD_CARRIER, (&seat_hop, &inner), (NOW, UNTIL), Arc::downgrade(&life)).unwrap();
    let creator = Endpoint::new(scope, EndpointRole::Creator, OLD_CARRIER, (&[6; 32], &inner), (NOW, UNTIL), Arc::downgrade(&life)).unwrap();
    let carrier = Carrier::new(scope, [SEAT, CREATOR], [&seat_hop, &[6; 32]], (NOW, UNTIL), Arc::downgrade(&life)).unwrap();
    Ends { life, seat, creator, carrier }
}

/// One datagram from `from` through `carrier` to the receiver, which sees it from `at`.
fn through(
    sender: &mut Endpoint, carrier: &mut Carrier, receiver: &mut Endpoint,
    (from, at): (SocketAddrV4, SocketAddrV4), payload: &[u8], now: u64,
) -> Option<Vec<u8>> {
    let mut wire = [0; WIRE_MAX];
    let mut forwarded = [0; WIRE_MAX];
    let (_, len) = sender.seal(now, payload, &mut wire)?;
    let mut windows = [Bytes::default(), Bytes::default()];
    let len = carrier.forward(now, (from, &wire[..len]), &mut forwarded, &mut windows, |_, _| true)?;
    let mut scratch = [0; INNER_MAX];
    let mut out = [0; DATAGRAM_MAX];
    let opened = receiver.open(now, at, &forwarded[..len], &mut scratch, &mut out)?;
    Some(out[..opened].to_vec())
}

/// The new scope behind a new carrier, both ends rebound.
fn switch(ends: &mut Ends) -> Carrier {
    let scope = Scope::new([1; 16], 2, 4, [9; 16], [4; 8]).unwrap();
    let seat_root = scope.guest_hop_key(&[0x31; 32]);
    let creator_root = [0x32; 32];
    assert!(ends.seat.rebind(scope, &seat_root, NEW_CARRIER, (NOW + 1, UNTIL), Arc::downgrade(&ends.life)), "the seat switches");
    assert!(ends.creator.rebind(scope, &creator_root, NEW_CARRIER, (NOW + 1, UNTIL), Arc::downgrade(&ends.life)), "the creator switches");
    Carrier::new(scope, [SEAT, CREATOR], [&seat_root, &creator_root], (NOW, UNTIL), Arc::downgrade(&ends.life)).unwrap()
}

/// Cases member → member and volunteer → volunteer at the core: the same session's inner keys
/// open the datagrams through the new carrier in both directions, and the old carrier's
/// datagrams no longer open.
#[test]
fn both_ends_switch_scope_and_keep_the_session() {
    let mut ends = ends();
    let first = through(&mut ends.seat, &mut ends.carrier, &mut ends.creator, (SEAT, OLD_CARRIER), b"before", NOW);
    assert_eq!(first.as_deref(), Some(&b"before"[..]));
    let mut stale = [0; WIRE_MAX];
    let (_, stale_len) = ends.seat.seal(NOW, b"late on the old path", &mut stale).unwrap();
    let mut windows = [Bytes::default(), Bytes::default()];
    let mut old = [0; WIRE_MAX];
    let old_len = ends.carrier.forward(NOW, (SEAT, &stale[..stale_len]), &mut old, &mut windows, |_, _| true).unwrap();

    let mut carrier = switch(&mut ends);
    let after = through(&mut ends.seat, &mut carrier, &mut ends.creator, (SEAT, NEW_CARRIER), b"after", NOW + 2);
    assert_eq!(after.as_deref(), Some(&b"after"[..]), "same session through the new carrier");
    let back = through(&mut ends.creator, &mut carrier, &mut ends.seat, (CREATOR, NEW_CARRIER), b"back", NOW + 2);
    assert_eq!(back.as_deref(), Some(&b"back"[..]));
    let mut scratch = [0; INNER_MAX];
    let mut out = [0; DATAGRAM_MAX];
    assert_eq!(ends.creator.open(NOW + 2, OLD_CARRIER, &old[..old_len], &mut scratch, &mut out), None, "the old scope is gone");
}

/// The inner sequence is never reset, and a rebind needs a valid tuple.
#[test]
fn the_inner_window_survives_the_switch() {
    let mut ends = ends();
    let mut carrier = switch(&mut ends);
    let mut wire = [0; WIRE_MAX];
    let mut forwarded = [0; WIRE_MAX];
    let (_, len) = ends.seat.seal(NOW + 2, b"once", &mut wire).unwrap();
    let mut windows = [Bytes::default(), Bytes::default()];
    let len = carrier.forward(NOW + 2, (SEAT, &wire[..len]), &mut forwarded, &mut windows, |_, _| true).unwrap();
    let mut scratch = [0; INNER_MAX];
    let mut out = [0; DATAGRAM_MAX];
    assert!(ends.creator.open(NOW + 2, NEW_CARRIER, &forwarded[..len], &mut scratch, &mut out).is_some());
    assert_eq!(ends.creator.open(NOW + 2, NEW_CARRIER, &forwarded[..len], &mut scratch, &mut out), None, "a replay is refused");
    let scope = Scope::new([1; 16], 2, 5, [8; 16], [4; 8]).unwrap();
    assert!(!ends.seat.rebind(scope, &[0x33; 32], SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0), (NOW + 3, UNTIL), Arc::downgrade(&ends.life)), "a tuple must be valid");
}

/// eden-volunteer's case: the old lane's owner is gone (the carrier left), so the old path no longer
/// opens, yet the seat's session moves to a new lane with a new owner and lifetime.
#[test]
fn a_seat_moves_after_its_old_carrier_is_gone() {
    let old_life = Arc::new(());
    let scope = Scope::new([1; 16], 2, 3, [7; 16], [4; 8]).unwrap();
    let seat_hop = scope.guest_hop_key(&[5; 32]);
    let inner = scope.end_to_end_key(&[5; 32]);
    let mut seat = Endpoint::new(scope, EndpointRole::Guest, OLD_CARRIER, (&seat_hop, &inner), (NOW, UNTIL), Arc::downgrade(&old_life)).unwrap();
    let mut creator = Endpoint::new(scope, EndpointRole::Creator, OLD_CARRIER, (&[6; 32], &inner), (NOW, UNTIL), Arc::downgrade(&old_life)).unwrap();
    drop(old_life);
    assert!(!seat.live(NOW + 1) && !creator.live(NOW + 1), "the old lane is gone");

    let new_life = Arc::new(());
    let new_scope = Scope::new([1; 16], 2, 4, [9; 16], [4; 8]).unwrap();
    let seat_root = new_scope.guest_hop_key(&[0x31; 32]);
    let creator_root = [0x32; 32];
    assert!(seat.rebind(new_scope, &seat_root, NEW_CARRIER, (NOW + 1, UNTIL), Arc::downgrade(&new_life)));
    assert!(creator.rebind(new_scope, &creator_root, NEW_CARRIER, (NOW + 1, UNTIL), Arc::downgrade(&new_life)));
    let mut carrier = Carrier::new(new_scope, [SEAT, CREATOR], [&seat_root, &creator_root], (NOW, UNTIL), Arc::downgrade(&new_life)).unwrap();
    let moved = through(&mut seat, &mut carrier, &mut creator, (SEAT, NEW_CARRIER), b"moved", NOW + 2);
    assert_eq!(moved.as_deref(), Some(&b"moved"[..]), "the session goes on with the new lane");
}

/// A lane that lapsed stays unusable whatever time is given next (as when its keys were wiped at
/// the lapse); only a rebind, with the new lane's own lifetime, brings the session back.
#[test]
fn a_lapsed_lane_stays_unusable_until_a_rebind() {
    let mut ends = ends();
    assert!(!ends.seat.live(UNTIL), "the lane's deadline passed");
    assert!(!ends.seat.live(UNTIL - 1), "an earlier time does not bring it back");
    let mut wire = [0; WIRE_MAX];
    assert!(ends.seat.seal(UNTIL - 1, b"late", &mut wire).is_none(), "nothing is sealed on it");
    let _carrier = switch(&mut ends);
    assert!(ends.seat.live(NOW + 2), "the new lane has its own lifetime");
}

/// A move without the creator's word: the lane left keeps its keys and counters. Whichever lane the creator is on
/// delivers in its turn, no sequence is used twice, and the word on the new lane ends the way back.
#[test]
fn an_unproven_lane_leaves_the_way_back_until_the_creator_is_heard_on_it() {
    let mut ends = ends();
    assert!(through(&mut ends.seat, &mut ends.carrier, &mut ends.creator, (SEAT, OLD_CARRIER), b"before", NOW).is_some());
    let scope = Scope::new([1; 16], 2, 4, [9; 16], [4; 8]).unwrap();
    let seat_root = scope.guest_hop_key(&[0x31; 32]);
    let owner = Arc::downgrade(&ends.life);
    assert!(ends.seat.turn(NOW + TURN_MS).is_none(), "nothing to turn to");
    assert_eq!(ends.seat.rebind_unproven(scope, &seat_root, NEW_CARRIER, (NOW, UNTIL), owner.clone()), Some(true), "told");
    let mut wire = [0; WIRE_MAX];
    assert_eq!(ends.seat.seal(NOW, b"lost", &mut wire).unwrap().0, NEW_CARRIER);
    assert!(ends.seat.turn(NOW + TURN_MS - 1).is_none(), "the new lane has its time first");
    let back = NOW + TURN_MS;
    assert_eq!(ends.seat.turn(back), Some(false), "a further move is not told");
    assert!(!ends.seat.take_word(), "nor before the creator is heard");
    // The creator never left the old lane: both ways open there, although the seat's inner sequence moved on meanwhile.
    assert!(through(&mut ends.seat, &mut ends.carrier, &mut ends.creator, (SEAT, OLD_CARRIER), b"up", back).is_some());
    assert!(through(&mut ends.creator, &mut ends.carrier, &mut ends.seat, (CREATOR, OLD_CARRIER), b"down", back).is_some());
    assert!(ends.seat.take_word() && !ends.seat.take_word(), "told once, now that the creator is heard");

    // The creator takes the proof late: the new lane gets its next turn and stays.
    assert!(ends.creator.rebind(scope, &[0x32; 32], NEW_CARRIER, (back, UNTIL), owner));
    let mut carrier = Carrier::new(scope, [SEAT, CREATOR], [&seat_root, &[0x32; 32]], (NOW, UNTIL), Arc::downgrade(&ends.life)).unwrap();
    let there = back + TURN_MS;
    assert!(ends.seat.turn(there).is_some());
    assert!(through(&mut ends.creator, &mut carrier, &mut ends.seat, (CREATOR, NEW_CARRIER), b"down", there).is_some());
    assert!(through(&mut ends.seat, &mut carrier, &mut ends.creator, (SEAT, NEW_CARRIER), b"up", there).is_some());
    assert!(ends.seat.turn(there + 2 * TURN_MS).is_none(), "the creator's word on the new lane ends the old one");
}

/// Two volunteers in a row that pass nothing on: the way back stays the lane where the creator was heard, and a lane
/// whose lifetime is over is no way back.
#[test]
fn the_way_back_is_the_lane_where_the_creator_was_heard() {
    let mut ends = ends();
    let to = |port: u16| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
    for (ticket, port) in [(4, 2_010), (5, 2_011)] {
        let scope = Scope::new([1; 16], 2, ticket, [ticket as u8; 16], [4; 8]).unwrap();
        assert!(ends.seat.rebind_unproven(scope, &[0x31; 32], to(port), (NOW, UNTIL + 1_000), Arc::downgrade(&ends.life)).is_some());
    }
    let mut wire = [0; WIRE_MAX];
    assert!(ends.seat.turn(NOW + TURN_MS).is_some());
    assert_eq!(ends.seat.seal(NOW + TURN_MS, b"up", &mut wire).unwrap().0, OLD_CARRIER);
    assert!(ends.seat.turn(NOW + 2 * TURN_MS).is_some());
    assert_eq!(ends.seat.seal(NOW + 2 * TURN_MS, b"up", &mut wire).unwrap().0, to(2_011));
    assert!(ends.seat.turn(UNTIL).is_none(), "the old lane's lifetime is over");
    assert_eq!(ends.seat.seal(UNTIL, b"up", &mut wire).unwrap().0, to(2_011), "the seat stays where it is");
}
