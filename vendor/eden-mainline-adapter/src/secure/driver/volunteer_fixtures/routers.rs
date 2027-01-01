//! Helpers and creators behind routers of the kinds that matter for who speaks first and for a changed port.
use super::own_volunteer::{join_through, open_room};
use super::*;

/// The newcomer reaches only the volunteer, and every one of them sits behind its own router.
fn joins(host: Router, volunteer: Router, newcomer: Router, hop_limits: bool) -> Option<u64> {
    let (mut room, free, start) = open_room();
    {
        let mut wire = room.fabric.lock().unwrap();
        wire.routers = BTreeMap::from([(HOST, host), (free, volunteer), (GUEST, newcomer)]);
        wire.hop_limits = hop_limits;
    }
    let took = join_through(&mut room, GUEST, free, start, 81);
    let wire = room.fabric.lock().unwrap();
    eprintln!("{host:?} {volunteer:?} {newcomer:?} {hop_limits}: {took:?}, drops {:?}, {:#?}", wire.router_drops.len(), room.views.last());
    if took.is_none() {
        for pair in [[HOST, free], [GUEST, free]] { eprintln!("{:#?}", wire.between(pair)); }
    }
    took
}

/// Find rig: 0 of 200. The volunteer spoke first and the creator's router answered it from another port for good.
#[test]
fn a_strict_volunteer_helps_a_creator_whose_router_takes_unasked_packets() {
    let _restore = RestoreClock;
    for newcomer in [Router::Strict, Router::ByAddress] {
        assert!(joins(Router::Open, Router::Strict, newcomer, true).is_some(), "{newcomer:?}");
    }
}

/// The port the DHT has for this volunteer leads nowhere. The one it speaks from is asked, and its cookie proves it.
#[test]
fn a_volunteer_with_a_port_for_each_peer_helps_where_the_others_filter_by_address() {
    let _restore = RestoreClock;
    for hop_limits in [true, false] {
        assert!(joins(Router::ByAddress, Router::PerPeer, Router::ByAddress, hop_limits).is_some(), "{hop_limits}");
    }
    // Nobody can name the port the other one sends from: this is the routers' doing.
    assert_eq!(joins(Router::Strict, Router::PerPeer, Router::Strict, true), None);
}

fn sender(seed: u8) -> (Arc<Mutex<Fabric>>, Box<SecureRendezvous>, impl Entropy) {
    let fabric = new_fabric(false, false);
    let mut random = entropy(seed);
    let guest = worker(&fabric, GUEST, 0, &mut random);
    fabric.lock().unwrap().sent.clear();
    (fabric, guest, random)
}

fn cookie(route: [u8; 16], nomination: u64, volunteer: bool) -> Vec<u8> {
    use crate::secure::{admission_carrier::{encode_datagram, encode_volunteer_datagram}, admission_wire::{Header, EDRA_TAIL_BYTES}};
    let header = Header { kind: Kind::Cookie, route, sequence: 0, nomination, cookie: [3; 8] };
    let mut wire = [0; 256];
    let encode = if volunteer { encode_volunteer_datagram } else { encode_datagram };
    let len = encode(header, &[], &[9; EDRA_TAIL_BYTES], &mut wire).unwrap();
    wire[..len].to_vec()
}

/// A helper's visit: what a stranger can make of it, and what its own cookie does. `visit` sends at a time, hears a word
/// from an address, and hears a datagram from one.
fn a_visit_moves_only_by_its_own_cookie(
    fabric: &Arc<Mutex<Fabric>>, volunteer: bool, helper: usize,
    mut send: impl FnMut(u64), mut word: impl FnMut(SocketAddrV4, u64), mut hear: impl FnMut(SocketAddrV4, &[u8], u64),
) {
    let (named, elsewhere) = (actor(helper), actor(VOLUNTEER2));
    let port = |port| SocketAddrV4::new(*named.ip(), port);
    let mut at = |now: u64| {
        fabric.lock().unwrap().now = now;
        send(now);
        fabric.lock().unwrap().sent.iter().filter(|(when, ..)| *when == now).map(|(_, _, to, _)| *to).collect::<Vec<_>>()
    };
    assert_eq!(at(0), [named]);
    let first = fabric.lock().unwrap().sent[0].3.clone();
    let frame = if volunteer { Datagram::decode_volunteer(&first) } else { Datagram::decode(&first) };
    let route = frame.unwrap().header.route;
    let count = || fabric.lock().unwrap().sent.len();
    // Forged or replayed from another visit, and the right number from an address nobody asked.
    hear(port(4_999), &cookie([5; 16], 7, volunteer), 10);
    hear(elsewhere, &cookie(route, 7, volunteer), 20);
    assert_eq!(at(150), [named], "nothing moved it");
    // A word is no proof. It gets no answer, and has every second datagram of the same six.
    let before = count();
    word(elsewhere, 160);
    word(port(4_999), 170);
    word(port(4_999), 180);
    assert_eq!(count(), before, "no datagram because of a word from a port that was not named");
    assert_eq!([at(450), at(1_050)].concat(), [port(4_999), named]);
    // The cookie of this visit proves the port it comes from, once.
    hear(port(4_301), &cookie(route, 7, volunteer), 1_060);
    hear(named, &cookie(route, 8, volunteer), 1_070);
    hear(port(4_999), &cookie(route, 9, volunteer), 1_080);
    word(port(4_999), 1_090);
    let after: Vec<_> = (1_100..30_000).step_by(10).flat_map(&mut at).collect();
    assert_eq!(after, [port(4_301); 2], "the rest of the same six");
}

#[test]
fn a_volunteers_visit_moves_only_by_its_own_cookie() {
    let _restore = RestoreClock;
    let (fabric, mut guest, mut random) = sender(81);
    let keys = workspace_keys();
    let visit = super::super::volunteer_guest::Visit::new(actor(VOLUNTEER), &keys, ([7; 20], None), [1; 8], 0, &mut random, 0).unwrap();
    let (visit, random) = (std::cell::RefCell::new(visit), std::cell::RefCell::new(random));
    a_visit_moves_only_by_its_own_cookie(
        &fabric, true, VOLUNTEER,
        |now| visit.borrow_mut().send(&mut guest.dht, now),
        |from, _| { visit.borrow_mut().word(from); },
        |from, wire, now| {
            let mut visit = visit.borrow_mut();
            if visit.matches(from, wire) { visit.receive(from, wire, &keys, now, &mut *random.borrow_mut()); }
        },
    );
}

#[test]
fn a_members_visit_moves_only_by_its_own_cookie() {
    let _restore = RestoreClock;
    let (fabric, mut guest, mut random) = sender(81);
    let keys = workspace_keys();
    let visit = super::super::admission_guest::Visit::new(actor(SEATED_MEMBER), &keys, [1; 8], 0, &mut random, 0).unwrap();
    let (visit, random) = (std::cell::RefCell::new(visit), std::cell::RefCell::new(random));
    // `knocked` sends only to an address that was named, so the socket is not needed twice at a time.
    let dht = std::cell::RefCell::new(&mut guest.dht);
    a_visit_moves_only_by_its_own_cookie(
        &fabric, false, SEATED_MEMBER,
        |now| visit.borrow_mut().send(&mut dht.borrow_mut(), now, false),
        |from, now| { visit.borrow_mut().knocked(&mut dht.borrow_mut(), now, from); },
        |from, wire, now| { visit.borrow_mut().receive(from, wire, &keys, now, &mut *random.borrow_mut()); },
    );
}

fn workspace_keys() -> EpochSecret {
    Workspace::allocate().unwrap().derive(&RoomCode::parse([b'1'; 8]).unwrap(), 10).unwrap()
}
