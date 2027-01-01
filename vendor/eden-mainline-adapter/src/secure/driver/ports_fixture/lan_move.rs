//! A local address that changes while the room is open or the search runs.
use super::*;

const MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
const PORT: u16 = 41_007;

fn lan(ip: [u8; 4]) -> LanConfig {
    LanConfig::new(ip.into(), MASK).unwrap().without_broadcast()
}

/// What this side publishes for players in the same home, or None when a word is missing.
fn published(room: &SecureRendezvous) -> Option<SocketAddrV4> {
    let masks = room.current.lan_masks(room.side);
    let mut words = [0; 3];
    for (index, id) in room.current.lan_ids(room.side).into_iter().enumerate() {
        words[index] = room.dht.0.fixture_publication_port(id.into(), room.generation)?? ^ masks[index];
    }
    Some(SocketAddrV4::new(Ipv4Addr::from((u32::from(words[0]) << 16) | u32::from(words[1])), words[2]))
}

fn open(seat: usize, lan: Option<LanConfig>, entropy: &mut impl Entropy) -> Box<SecureRendezvous> {
    let mut room = room(&Arc::new(Mutex::new(Wire::default())), seat, PORT, lan, entropy);
    room.tick(UTC, 1, entropy).unwrap();
    room
}

#[test]
fn both_sides_publish_the_address_they_have_now() {
    let mut entropy = entropy();
    for seat in [0, 1] {
        let mut room = open(seat, quiet(seat), &mut entropy);
        let old = published(&room).expect("the address of the start");
        assert!(!room.lan_now(lan(old.ip().octets())), "nothing new");
        for (at, next) in [(2_000, [192, 168, 12, 77]), (20_000, [10, 4, 4, 9])] {
            if seat == 1 && at > JOIN_WINDOW_MS { break; }
            assert!(room.lan_now(lan(next)), "a new address");
            room.tick(UTC, at, &mut entropy).unwrap();
            assert_eq!(published(&room), Some(SocketAddrV4::new(next.into(), PORT)), "seat {seat}");
        }
    }
}

#[test]
fn a_room_made_without_a_network_gets_its_address_later() {
    let mut entropy = entropy();
    for seat in [0, 1] {
        let mut room = open(seat, None, &mut entropy);
        assert_eq!(published(&room), None);
        assert!(room.lan_now(lan([192, 168, 12, 77])));
        room.tick(UTC, 2_000, &mut entropy).unwrap();
        assert_eq!(published(&room), Some(SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 77), PORT)), "seat {seat}");
        let masked = room.routes.peer_lan;
        assert!(masked.iter().all(|&id| room.dht.0.fixture_wanted(id.into())), "seat {seat} looks for the other side at home");
    }
}

/// A network that comes and goes: the record follows at most once in ten seconds, and ends at the last address.
#[test]
fn a_network_that_flaps_is_followed_at_most_every_ten_seconds() {
    let mut entropy = entropy();
    let mut host = open(0, quiet(0), &mut entropy);
    let (a, b) = ([192, 168, 12, 10], [192, 168, 12, 77]);
    let (mut changes, mut last) = (Vec::new(), published(&host));
    for now in (1_000..61_000).step_by(100) {
        // Every half second the other address, until 55 s; the last one is b.
        if now % 500 == 0 && now <= 55_500 { host.lan_now(lan(if now % 1_000 == 0 { a } else { b })); }
        host.tick(UTC, now, &mut entropy).unwrap();
        let word = published(&host);
        if word != last { changes.push(now); last = word; }
    }
    assert!((1..=7).contains(&changes.len()), "{changes:?}");
    assert!(changes.windows(2).all(|pair| pair[1] - pair[0] >= 10_000), "{changes:?}");
    assert_eq!(last.map(|at| at.ip().octets()), Some(b));
}

#[test]
fn a_short_change_and_back_sends_nothing() {
    let mut entropy = entropy();
    let mut host = open(0, quiet(0), &mut entropy);
    assert!(host.lan_now(lan([192, 168, 12, 77])));
    host.tick(UTC, 1_000, &mut entropy).unwrap();
    let moved = published(&host);
    for now in (1_100..9_000).step_by(100) {
        host.lan_now(lan(if now < 2_000 { [192, 168, 12, 10] } else { [192, 168, 12, 77] }));
        host.tick(UTC, now, &mut entropy).unwrap();
        assert_eq!(published(&host), moved);
    }
    host.tick(UTC, 30_000, &mut entropy).unwrap();
    assert_eq!(published(&host), moved);
}

/// A DHT node keeps what it was told earlier beside the new address, in an order of its own.
fn stale_and_new(guest: &mut SecureRendezvous, ips: [[u8; 4]; 2], now: u64) {
    let masks = guest.current.lan_masks(Side::Host);
    for index in 0..3 {
        let values = ips.map(|ip| {
            let address = u32::from(Ipv4Addr::from(ip));
            let word = [(address >> 16) as u16, address as u16, PORT][index];
            SocketAddrV4::new(EGRESS, word ^ masks[index])
        });
        guest.offer_values(RendezvousEvent {
            generation: guest.generation,
            target: Some(guest.routes.peer_lan[index].into()),
            values: values.to_vec(),
            ..RendezvousEvent::default()
        }, now);
    }
}

#[test]
fn a_joiner_tries_the_new_address_beside_the_old_one() {
    let (old, new) = ([192, 168, 12, 10], [192, 168, 12, 77]);
    for order in [[old, new], [new, old]] {
        let wire = Arc::new(Mutex::new(Wire::default()));
        let mut entropy = entropy();
        let mut guest = room(&wire, 1, 50_913, quiet(1), &mut entropy);
        observe(&mut guest, 50_913);
        stale_and_new(&mut guest, order, 50);
        for now in (51..1_000).step_by(10) {
            wire.lock().unwrap().now = now;
            guest.tick(UTC, now, &mut entropy).unwrap();
        }
        let wire = wire.lock().unwrap();
        for ip in [old, new] {
            let at = SocketAddrV4::new(ip.into(), PORT);
            assert!(wire.sent.iter().any(|(_, _, to, kind)| *to == at && *kind == Message::Hello), "{order:?}");
        }
    }
}

/// The joiner comes into the home while it searches: what it read before counts from then on.
#[test]
fn a_joiner_that_comes_home_during_its_search_uses_what_it_has_read() {
    let wire = Arc::new(Mutex::new(Wire::default()));
    let mut entropy = entropy();
    let mut guest = room(&wire, 1, 50_913, Some(lan([10, 9, 9, 9])), &mut entropy);
    observe(&mut guest, 50_913);
    let host = SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 10), PORT);
    words(&mut guest, host, 50);
    guest.tick(UTC, 60, &mut entropy).unwrap();
    assert!(wire.lock().unwrap().sent.is_empty(), "another network");
    assert!(guest.lan_now(lan([192, 168, 12, 11])));
    for now in (100..500).step_by(10) { guest.tick(UTC, now, &mut entropy).unwrap(); }
    assert!(wire.lock().unwrap().sent.iter().any(|(_, _, to, kind)| *to == host && *kind == Message::Hello));
}

/// The next code of the same room starts with the address of that moment.
#[test]
fn the_next_code_names_the_address_of_that_moment() {
    let mut entropy = entropy();
    let mut host = open(0, quiet(0), &mut entropy);
    let first = *host.code.as_ref().unwrap().as_bytes();
    host.activity(DISPLAY_MS - PREVIEW_MS);
    host.tick(UTC + (DISPLAY_MS - PREVIEW_MS) / 1_000, DISPLAY_MS - PREVIEW_MS, &mut entropy).unwrap();
    let next = host.rotation.as_ref().unwrap().prepared.as_ref().unwrap();
    host.dht.0.fixture_ack(next.epoch.routes.main.into(), next.epoch.generation);
    assert!(host.lan_now(lan([192, 168, 12, 77])));
    for now in [DISPLAY_MS, DISPLAY_MS + 1_000] { host.tick(UTC + now / 1_000, now, &mut entropy).unwrap(); }
    assert!(*host.code.as_ref().unwrap().as_bytes() != first);
    assert_eq!(published(&host), Some(SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 77), PORT)));
}

/// An address at home that does not answer can be the one from before the other side moved.
#[test]
fn a_joiner_reads_the_address_at_home_again_while_nobody_answers() {
    for known in [true, false] {
        let wire = Arc::new(Mutex::new(Wire::default()));
        let mut entropy = entropy();
        let mut guest = room(&wire, 1, 50_913, quiet(1), &mut entropy);
        observe(&mut guest, 50_913);
        let (word, mut again) = (guest.routes.peer_lan[1].into(), Vec::new());
        guest.tick(UTC, 1, &mut entropy).unwrap();
        guest.dht.0.fixture_asked_again(word);
        for now in (10..JOIN_WINDOW_MS + 5_000).step_by(10) {
            if known && now % 1_000 == 0 { words(&mut guest, SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 10), PORT), now); }
            guest.tick(UTC, now, &mut entropy).unwrap();
            if guest.dht.0.fixture_asked_again(word) { again.push(now); }
        }
        assert_eq!(again, if known { vec![4_000, 8_000] } else { vec![] });
    }
}

/// With the search for a volunteer a join lasts longer than its first twelve seconds, and so does this.
#[test]
fn a_longer_search_goes_on_reading_the_address_at_home() {
    let wire = Arc::new(Mutex::new(Wire::default()));
    let mut entropy = entropy();
    let mut guest = room(&wire, 1, 50_913, quiet(1), &mut entropy);
    guest.require_grant();
    assert!(guest.enable_member_admission(true) && guest.enable_volunteer_admission(true));
    observe(&mut guest, 50_913);
    let (word, mut again) = (guest.routes.peer_lan[1].into(), Vec::new());
    for now in (10..30_000).step_by(10) {
        if now % 1_000 == 0 { words(&mut guest, SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 10), PORT), now); }
        guest.tick(UTC, now, &mut entropy).unwrap();
        if guest.dht.0.fixture_asked_again(word) { again.push(now); }
    }
    assert!(guest.join_deadline() > 30_000);
    assert!(again.last().is_some_and(|&at| at > 25_000), "{again:?}");
    // The first one is the start itself.
    assert!(again[1..].windows(2).all(|pair| pair[1] - pair[0] >= 4_000), "{again:?}");
}
