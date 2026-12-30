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
