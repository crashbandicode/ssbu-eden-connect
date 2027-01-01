use super::{decode, encode, Contact, RoutingStart, ROUTING_CACHE_MAX};
use crate::{
    secure::{clock::StillTime, RoomCode, SecureRendezvous, Side},
    DatagramSocket, Rendezvous,
};
use mainline::Id;
use std::{
    collections::VecDeque,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const UTC: u64 = 100_800;

#[derive(Debug, Default)]
struct Wire {
    reads: VecDeque<(SocketAddrV4, Vec<u8>)>,
    sent: Vec<(SocketAddrV4, Vec<u8>)>,
}

#[derive(Debug)]
struct FakeSocket(Arc<Mutex<Wire>>);

impl DatagramSocket for FakeSocket {
    fn local_addr(&self) -> io::Result<SocketAddrV4> {
        // Wildcard keeps public-contact policy active. This transport never opens a socket.
        Ok(SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 4_000))
    }

    fn send_to(&mut self, packet: &[u8], to: SocketAddrV4) -> io::Result<()> {
        self.0.lock().unwrap().sent.push((to, packet.to_vec()));
        Ok(())
    }

    fn recv_from(&mut self, buf: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        Ok(self
            .0
            .lock()
            .unwrap()
            .reads
            .pop_front()
            .map(|(from, packet)| {
                buf[..packet.len()].copy_from_slice(&packet);
                (from, packet.len())
            }))
    }
}

fn peer(label: u8) -> Contact {
    let ip = Ipv4Addr::new(23, 18 + label, 61, 23);
    Contact {
        address: SocketAddrV4::new(ip, 4_100),
        id: Id::from_ipv4(ip),
        seen: UTC,
        misses: 0,
    }
}

fn blob(contacts: &[Contact]) -> Vec<u8> {
    let mut bytes = vec![0; ROUTING_CACHE_MAX];
    let len = encode(&mut bytes, contacts).unwrap().unwrap_or(0);
    bytes.truncate(len);
    bytes
}

fn entropy(out: &mut [u8]) -> io::Result<()> {
    out.fill(0x17);
    Ok(())
}

fn room(side: Side, seeds: &[SocketAddrV4]) -> (Box<SecureRendezvous>, Arc<Mutex<Wire>>) {
    room_at(side, seeds, UTC)
}

fn room_at(side: Side, seeds: &[SocketAddrV4], utc: u64) -> (Box<SecureRendezvous>, Arc<Mutex<Wire>>) {
    let wire = Arc::new(Mutex::new(Wire::default()));
    let room = SecureRendezvous::new(
        Rendezvous::new(FakeSocket(wire.clone()), seeds).unwrap(),
        side,
        RoomCode::parse(*b"12345678").unwrap(),
        None,
        utc,
        0,
        &mut entropy,
    )
    .unwrap();
    (room, wire)
}

fn get_peers(wire: &Wire) -> Vec<&(SocketAddrV4, Vec<u8>)> {
    wire.sent
        .iter()
        .filter(|(_, bytes)| bytes.windows(12).any(|w| w == b"1:q9:get_pee"))
        .collect()
}

fn target(query: &[u8]) -> &[u8] {
    let key = b"9:info_hash20:";
    let start = query.windows(key.len()).position(|w| w == key).unwrap() + key.len();
    &query[start..start + 20]
}

fn reply(wire: &Arc<Mutex<Wire>>, sent_to: SocketAddrV4, from: SocketAddrV4, id: Id, value: bool) {
    let mut wire = wire.lock().unwrap();
    let (_, query) = get_peers(&wire)
        .into_iter()
        .find(|(to, _)| *to == sent_to)
        .unwrap();
    let end = query.windows(4).position(|w| w == b"1:t4").unwrap() + 5;
    let tid: [u8; 4] = query[end..end + 4].try_into().unwrap();
    let mut packet = b"d1:rd2:id20:".to_vec();
    packet.extend(id.as_bytes());
    if !value {
        packet.extend(b"5:nodes0:");
    }
    packet.extend(b"5:token1:q");
    if value {
        packet.extend(b"6:valuesl6:");
        packet.extend([41, 23, 21, 19, 0x10, 0x10]);
        packet.extend(b"e");
    }
    packet.extend(b"e1:t4:");
    packet.extend(tid);
    packet.extend(b"1:y1:re");
    wire.reads.push_back((from, packet));
}

fn append_referral(wire: &Arc<Mutex<Wire>>, contact: Contact) {
    let mut wire = wire.lock().unwrap();
    let packet = &mut wire.reads.back_mut().unwrap().1;
    let at = packet.windows(9).position(|part| part == b"5:nodes0:").unwrap();
    let mut referral = b"5:nodes26:".to_vec();
    referral.extend(contact.id.as_bytes());
    referral.extend(contact.address.ip().octets());
    referral.extend(contact.address.port().to_be_bytes());
    packet.splice(at..at + 9, referral);
}

fn got_request(wire: &Arc<Mutex<Wire>>, to: Contact) -> bool {
    get_peers(&wire.lock().unwrap())
        .iter()
        .any(|(address, _)| *address == to.address)
}

fn assert_export(room: &SecureRendezvous, expected: &[Contact]) {
    let mut bytes = vec![0; ROUTING_CACHE_MAX];
    let result = room.routing_export(&mut bytes, UTC).unwrap();
    if expected.is_empty() {
        assert!(result.is_none());
    } else {
        let nodes = decode(&bytes[..result.unwrap()], UTC);
        assert_eq!(nodes.len(), expected.len());
        assert!(expected.iter().all(|expected| {
            nodes
                .iter()
                .any(|node| node.address == expected.address && node.id == expected.id)
        }));
    }
}

#[test]
fn cold_switch_and_invalid_files_follow_the_uncached_path() {
    let _still = StillTime::new();
    let seed = peer(1);
    let cached = peer(2);
    let good = blob(&[cached]);
    let mut corrupt = good.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    let mut version = good.clone();
    version[4] ^= 1;
    for (mode, bytes) in [
        (None, good.as_slice()),
        (Some(RoutingStart::Cold), good.as_slice()),
        (Some(RoutingStart::UseCache), &[]),
        (Some(RoutingStart::UseCache), corrupt.as_slice()),
        (Some(RoutingStart::UseCache), version.as_slice()),
    ] {
        let (mut room, wire) = room(Side::Host, &[seed.address]);
        if let Some(mode) = mode {
            room.routing_start(mode, bytes, UTC).unwrap();
            assert!(room.routing_start(mode, bytes, UTC).is_err());
        }
        room.tick(UTC, 0, &mut entropy).unwrap();
        assert!(room
            .routing_start(RoutingStart::UseCache, bytes, UTC)
            .is_err());
        assert!(got_request(&wire, seed));
        assert!(!got_request(&wire, cached));
        assert!(!room.progress().cache_bootstrap_active);
        reply(&wire, seed.address, seed.address, seed.id, false);
        room.tick(UTC, 5, &mut entropy).unwrap();
        let expected = [seed];
        assert_export(
            &room,
            if mode == Some(RoutingStart::UseCache) {
                &expected
            } else {
                &[]
            },
        );
    }
}

#[test]
fn partial_outage_and_network_change_do_not_block_live_bootstrap() {
    let _still = StillTime::new();
    let online = peer(1);
    let offline = peer(2);
    let cached_offline = peer(3);
    let older = Contact {
        seen: UTC - 86_401,
        ..peer(4)
    };
    for use_cache in [false, true] {
        let (mut room, wire) = room(Side::Host, &[online.address, offline.address]);
        if use_cache {
            room.routing_start(
                RoutingStart::UseCache,
                &blob(&[cached_offline, older]),
                UTC,
            )
            .unwrap();
        }
        room.tick(UTC, 0, &mut entropy).unwrap();
        assert!(got_request(&wire, online));
        assert_eq!(got_request(&wire, older), use_cache);
        assert_eq!(got_request(&wire, cached_offline), use_cache);
        if use_cache {
            let wire = wire.lock().unwrap();
            assert_eq!(get_peers(&wire).first().unwrap().0, online.address);
        }
        // Simulate the previous endpoint now replying under a different route.
        // The transaction cannot be transferred to it on the new network.
        if use_cache {
            reply(
                &wire,
                cached_offline.address,
                peer(5).address,
                cached_offline.id,
                false,
            );
        }
        reply(&wire, online.address, online.address, online.id, false);
        room.tick(UTC, 5, &mut entropy).unwrap();
        let expected = [online, cached_offline, older];
        assert_export(&room, if use_cache { &expected } else { &[] });
    }
}

#[test]
fn complete_dns_outage_waits_for_a_live_cached_reply_on_both_sides() {
    let _still = StillTime::new();
    let contact = peer(1);
    let deadline = mainline::DEFAULT_REQUEST_TIMEOUT;
    let deadline_ms = u64::try_from(deadline.as_millis()).unwrap();
    let just_before = deadline - Duration::from_millis(1);
    for side in [Side::Host, Side::Guest] {
        let (mut room, wire) = room(side, &[]);
        room.routing_start(RoutingStart::UseCache, &blob(&[contact]), UTC)
            .unwrap();
        // DNS already completed with zero addresses. Control the transaction
        // clock so test-runner pauses cannot expire the only outstanding probe.
        let began = Instant::now();
        room.fixture_request_time(began);
        room.tick(UTC, 0, &mut entropy).unwrap();
        assert!(got_request(&wire, contact));
        assert!(room.progress().cache_bootstrap_active);
        assert_export(&room, &[contact]);
        room.fixture_request_time(began + just_before);
        room.tick(UTC, deadline_ms - 1, &mut entropy).unwrap();
        assert!(room.progress().cache_bootstrap_active);
        let new_id = Id::from_ipv4(*contact.address.ip());
        reply(&wire, contact.address, contact.address, new_id, true);
        room.tick(UTC, deadline_ms - 1, &mut entropy).unwrap();
        assert!(room.progress().cache_bootstrap_active);
        assert_export(
            &room,
            &[Contact {
                id: new_id,
                ..contact
            }],
        );
    }
    let (mut expired_room, wire) = room(Side::Guest, &[]);
    expired_room
        .routing_start(RoutingStart::UseCache, &blob(&[contact]), UTC)
        .unwrap();
    let began = Instant::now();
    expired_room.fixture_request_time(began);
    expired_room.tick(UTC, 0, &mut entropy).unwrap();
    assert!(expired_room.progress().cache_bootstrap_active);
    expired_room.fixture_request_time(began + deadline);
    assert!(!expired_room.progress().cache_bootstrap_active);
    reply(&wire, contact.address, contact.address, contact.id, false);
    expired_room.tick(UTC, deadline_ms, &mut entropy).unwrap();
    let mut empty = [0; ROUTING_CACHE_MAX];
    let len = expired_room.routing_export(&mut empty, UTC).unwrap().unwrap();
    let saved = decode(&empty[..len], UTC);
    assert_eq!(saved.len(), 1);
    assert_eq!(saved[0].address, contact.address);
    assert_eq!(saved[0].misses, 1);
    for explicit_opt_in in [false, true] {
        let (mut room, wire) = room(Side::Guest, &[]);
        if explicit_opt_in {
            room.routing_start(RoutingStart::UseCache, &[], UTC)
                .unwrap();
        }
        room.tick(UTC, 0, &mut entropy).unwrap();
        assert!(!room.progress().cache_bootstrap_active);
        assert!(get_peers(&wire.lock().unwrap()).is_empty());
        assert_export(&room, &[]);
    }
}

// The normal publication doubles as the normal lookup. The
// separate symmetric lookup still has to visit the numeric bootstrap.
const INITIAL_TARGETS: usize = 2;

#[test]
fn dns_inserts_into_existing_cache_traversal_and_merges_duplicates() {
    let _still = StillTime::new();
    let duplicate = peer(1);
    let online = peer(2);
    let (mut room, wire) = room(Side::Host, &[]);
    room.routing_start(RoutingStart::UseCache, &blob(&[duplicate]), UTC)
        .unwrap();
    room.tick(UTC, 0, &mut entropy).unwrap();
    assert!(got_request(&wire, duplicate));
    room.seed(&[duplicate.address, online.address]).unwrap();
    room.tick(UTC, 5, &mut entropy).unwrap();
    assert!(got_request(&wire, online));
    {
        let wire = wire.lock().unwrap();
        let queries = get_peers(&wire);
        let keys: Vec<_> = queries.iter().filter(|(to, _)| *to == duplicate.address)
            .map(|(_, packet)| target(packet)).collect();
        assert_eq!(keys.len(), INITIAL_TARGETS);
        assert_eq!(keys.iter().collect::<std::collections::HashSet<_>>().len(), INITIAL_TARGETS);
    }
    reply(&wire, online.address, online.address, online.id, false);
    room.tick(UTC, 10, &mut entropy).unwrap();
    assert_export(&room, &[online, duplicate]);
}

#[test]
fn dead_cache_candidate_does_not_suppress_later_numeric_bootstrap() {
    let _still = StillTime::new();
    let cached = peer(1);
    let online = peer(2);
    let (mut room, wire) = room(Side::Host, &[]);
    room.routing_start(RoutingStart::UseCache, &blob(&[cached]), UTC)
        .unwrap();
    room.tick(UTC, 0, &mut entropy).unwrap();
    assert!(room.progress().cache_bootstrap_active);
    let invalid = (0u8..=255)
        .map(|n| Id::from([n; 20]))
        .find(|id| !id.is_valid_for_ip(*cached.address.ip()))
        .unwrap();
    reply(&wire, cached.address, cached.address, invalid, false);
    room.tick(UTC, 5, &mut entropy).unwrap();
    assert!(!room.progress().cache_bootstrap_active);
    assert_export(&room, &[cached]);
    room.seed(&[online.address]).unwrap();
    room.tick(UTC, 10, &mut entropy).unwrap();
    assert!(got_request(&wire, online));
    reply(&wire, online.address, online.address, online.id, false);
    room.tick(UTC, 15, &mut entropy).unwrap();
    assert_export(&room, &[online, cached]);
}

#[test]
fn fully_blackholed_snapshot_leaves_late_bootstrap_unblocked() {
    let _still = StillTime::new();
    let dead: Vec<_> = (1..=48).map(peer).collect();
    let online = peer(49);
    let (mut room, wire) = room(Side::Host, &[]);
    room.routing_start(RoutingStart::UseCache, &blob(&dead), UTC)
        .unwrap();
    room.tick(UTC, 0, &mut entropy).unwrap();
    assert_eq!(get_peers(&wire.lock().unwrap()).len(), 8);
    assert!(room.progress().cache_bootstrap_active);

    room.seed(&[online.address]).unwrap();
    room.tick(UTC, 5, &mut entropy).unwrap();
    {
        let wire = wire.lock().unwrap();
        let queries = get_peers(&wire);
        let main = target(&queries[0].1);
        let main_queries: Vec<_> = queries.iter().filter(|(_, packet)| target(packet) == main).collect();
        assert_eq!(main_queries.len(), 9);
        assert!(main_queries[8].0 == online.address);
        assert_eq!(queries.len(), 8 + INITIAL_TARGETS);
        assert!(queries[8..].iter().all(|(to, _)| *to == online.address));
        assert_eq!(queries[8..].iter().map(|(_, packet)| target(packet))
            .collect::<std::collections::HashSet<_>>().len(), INITIAL_TARGETS);
    }

    reply(&wire, online.address, online.address, online.id, false);
    room.tick(UTC, 10, &mut entropy).unwrap();
    assert!(!room.progress().cache_bootstrap_active);
    let expected: Vec<_> = std::iter::once(online).chain(dead.into_iter().take(47)).collect();
    let mut out = [0; ROUTING_CACHE_MAX];
    let len = room.routing_export(&mut out, UTC).unwrap().unwrap();
    let saved = decode(&out[..len], UTC);
    assert_eq!(saved.len(), expected.len());
    assert!(saved.iter().any(|entry| entry.id == online.id));
}

#[test]
fn live_referral_promotes_an_outstanding_hint_to_an_ordinary_flight() {
    let _still = StillTime::new();
    for referred in [false, true] {
        let cached = peer(1);
        let seed = peer(2);
        let (mut room, wire) = room(Side::Host, &[seed.address]);
        room.routing_start(RoutingStart::UseCache, &blob(&[cached]), UTC).unwrap();
        room.tick(UTC, 0, &mut entropy).unwrap();
        assert!(got_request(&wire, cached));
        reply(&wire, seed.address, seed.address, seed.id, false);
        if referred {
            append_referral(&wire, cached);
        }
        for t in 1..=3 {
            room.tick(UTC, t, &mut entropy).unwrap();
        }
        assert_eq!(room.progress().cache_bootstrap_active, referred);
        if referred {
            reply(&wire, cached.address, cached.address, cached.id, false);
            room.tick(UTC, 5, &mut entropy).unwrap();
            assert_export(&room, &[seed, cached]);
        }
    }
}

#[test]
fn quiet_numeric_bootstrap_does_not_block_reachable_cache_replies() {
    let _still = StillTime::new();
    let seeds = [peer(12), peer(13)];
    let addresses = seeds.map(|seed| seed.address);
    for live_cache_count in [0, 1, 8] {
        let cached: Vec<_> = (1..=live_cache_count).map(peer).collect();
        let (mut room, wire) = room(Side::Guest, &addresses);
        room.routing_start(RoutingStart::UseCache, &blob(&cached), UTC).unwrap();
        room.tick(UTC, 0, &mut entropy).unwrap();
        assert!(seeds.into_iter().all(|seed| got_request(&wire, seed)));
        assert!(cached.iter().all(|&contact| got_request(&wire, contact)));
        assert!(!room.progress().peer_record_seen);
        // Every configured seed accepted the outbound datagram. Only the
        // separately cached contacts answer, before any seed timeout.
        for &contact in &cached {
            reply(&wire, contact.address, contact.address, contact.id, true);
        }
        room.tick(UTC, 5, &mut entropy).unwrap();
        assert_eq!(room.progress().peer_record_seen, live_cache_count > 0);
        if cached.is_empty() {
            let mut out = [0; ROUTING_CACHE_MAX];
            let len = room.routing_export(&mut out, UTC).unwrap().unwrap();
            assert_eq!(&out[..len], blob(&[]));
        } else {
            assert_export(&room, &cached);
        }
    }
}

#[test]
fn weeks_old_contacts_are_probed_with_or_without_live_bootstrap() {
    let _still = StillTime::new();
    let seed = peer(1);
    for hours in [25, 7 * 24, 30 * 24] {
        for bootstrap_reachable in [false, true] {
            let now = UTC + hours * 3_600;
            let (mut room, wire) = room_at(Side::Guest, &[seed.address], now);
            let old = peer(2);
            let mut current = peer(3);
            current.seen = now;
            room.routing_start(RoutingStart::UseCache, &blob(&[old, current]), now).unwrap();
            room.tick(now, 0, &mut entropy).unwrap();
            assert!(got_request(&wire, seed));
            assert!(got_request(&wire, old), "old contact missing at age {hours}h");
            assert!(got_request(&wire, current));
            if bootstrap_reachable {
                reply(&wire, seed.address, seed.address, seed.id, false);
            }
            reply(&wire, old.address, old.address, old.id, false);
            room.tick(now, 5, &mut entropy).unwrap();
            let mut output = [0; ROUTING_CACHE_MAX];
            let len = room.routing_export(&mut output, now).unwrap().unwrap();
            let saved = decode(&output[..len], now);
            assert!(saved.iter().any(|contact| contact.id == old.id && contact.seen == now));
        }
    }
}

#[test]
fn partial_export_retains_checked_file_and_rejected_file_exports_empty_envelope() {
    let _still = StillTime::new();
    let contacts: Vec<_> = (1..=28).map(peer).collect();
    let good = blob(&contacts);
    let mut corrupt = good.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    for (source, valid) in [(good, true), (corrupt, false)] {
        let (mut room, wire) = room(Side::Host, &[]);
        let now = UTC + 60;
        room.routing_start(RoutingStart::UseCache, &source, now).unwrap();
        room.tick(now, 0, &mut entropy).unwrap();
        let first = get_peers(&wire.lock().unwrap()).first().map(|item| item.0);
        if valid {
            let sent = first.unwrap();
            let checked = contacts.iter().find(|contact| contact.address == sent).unwrap();
            reply(&wire, sent, sent, checked.id, true);
            room.tick(now, 5, &mut entropy).unwrap();
        } else {
            assert!(first.is_none());
        }
        let mut out = [0; ROUTING_CACHE_MAX];
        let len = room.routing_export(&mut out, now).unwrap().unwrap();
        let saved = decode(&out[..len], now);
        if valid {
            assert_eq!(saved.len(), 28);
            assert_eq!(saved.iter().filter(|contact| contact.seen == now).count(), 1);
            for original in &contacts {
                let entry = saved.iter().find(|c| c.id == original.id).unwrap();
                assert!(entry.address == original.address);
                let expected = if Some(entry.address) == first { now } else { original.seen };
                assert_eq!(entry.seen, expected);
            }
        } else {
            // decode() also returns no records on bad CRC. Check the complete canonical
            // v2 empty envelope against an independent CRC32 fixture.
            let empty: [u8; 16] = [
                0x45, 0x44, 0x52, 0x43, 0x02, 0x00, 0x23, 0x00,
                0x00, 0x00, 0x00, 0x00, 0xb0, 0x75, 0x67, 0x2c,
            ];
            assert_eq!(&out[..len], empty.as_slice());
            assert!(saved.is_empty());
            assert_ne!(&out[..len], source.as_slice());
        }
    }
}

fn saved_cache(room: &SecureRendezvous, now: u64) -> Vec<u8> {
    let mut out = vec![0; ROUTING_CACHE_MAX];
    let len = room.routing_export(&mut out, now).unwrap().unwrap();
    out.truncate(len);
    out
}

#[test]
fn unanswered_cache_probes_demote_once_per_completed_start_and_recovery_resets() {
    let _still = StillTime::new();
    let original = peer(1);
    let began = Instant::now();
    let deadline = mainline::DEFAULT_REQUEST_TIMEOUT;
    let mut current = blob(&[original]);
    let mut histories = Vec::new();
    for strikes in 1..=3 {
        let now = UTC + 60 * strikes;
        let (mut guest, wire) = room_at(Side::Guest, &[], now);
        guest.fixture_request_time(began);
        guest.routing_start(RoutingStart::UseCache, &current, now).unwrap();
        guest.tick(now, 0, &mut entropy).unwrap();
        assert_eq!(get_peers(&wire.lock().unwrap()).len(), 1);
        assert_eq!(saved_cache(&guest, now), current, "pending must preserve the previous file");
        guest.fixture_request_time(began + deadline);
        let updated = saved_cache(&guest, now);
        assert_eq!(updated, saved_cache(&guest, now), "re-export is not another start");
        let decoded = decode(&updated, now);
        if strikes < 3 {
            assert_eq!(decoded.len(), 1);
            assert_eq!((decoded[0].seen, decoded[0].misses), (original.seen, strikes as u8));
        } else {
            assert_eq!(updated, blob(&[]));
        }
        if strikes < 3 {
            histories.push(updated.clone());
        }
        current = updated;
    }

    // Test a separate start after either one or two misses. An older zero-miss
    // contact should outrank the more recent missed hint, and that hint can heal.
    for history in histories {
        let now = UTC + 86_400;
        let (mut guest, wire) = room_at(Side::Guest, &[], now);
        let recovering = decode(&history, now)[0];
        let unstained = Contact { seen: UTC - 86_400 + 10, ..peer(2) };
        guest.routing_start(RoutingStart::UseCache, &blob(&[recovering, unstained]), now).unwrap();
        guest.tick(now, 0, &mut entropy).unwrap();
        let emitted: Vec<_> = get_peers(&wire.lock().unwrap()).iter().map(|item| item.0).collect();
        assert!(emitted == [unstained.address, original.address]);
        reply(&wire, original.address, original.address, original.id, true);
        guest.tick(now, 5, &mut entropy).unwrap();
        let checked = decode(&saved_cache(&guest, now), now);
        assert_eq!((checked[0].id, checked[0].seen, checked[0].misses), (original.id, now, 0));
        assert_eq!(checked.len(), 2);
    }
}

#[test]
fn only_the_lowest_priority_saved_contact_yields_to_a_new_verified_reply() {
    let _still = StillTime::new();
    let online = peer(49);
    let mut saved: Vec<_> = (1..=48).map(peer).collect();
    saved[0].misses = 2;
    saved[0].seen += 1; // Newer, but ranked behind the zero-miss entries.
    let now = UTC + 2;
    let (mut guest, wire) = room(Side::Guest, &[online.address]);
    guest.routing_start(RoutingStart::UseCache, &blob(&saved), now).unwrap();
    guest.tick(now, 0, &mut entropy).unwrap();
    reply(&wire, online.address, online.address, online.id, true);
    guest.tick(now, 5, &mut entropy).unwrap();
    let exported = decode(&saved_cache(&guest, now), now);
    assert_eq!(exported.len(), 48);
    assert_eq!((exported[0].id, exported[0].seen), (online.id, now));
    assert!(saved[1..].iter().all(|old| exported.iter().any(|new| new.id == old.id)));
    assert!(!exported.iter().any(|new| new.id == saved[0].id));
}

#[test]
fn routing_v1_valid_checksum_is_rejected_whole() {
    let _still = StillTime::new();
    // An empty v1 envelope cannot detect accidental v1 import. Start with a
    // valid eligible contact, remove only its v2 miss byte and restore v1.
    let mut legacy = blob(&[peer(1)]);
    assert_eq!(legacy.len(), 16 + 35);
    legacy.truncate(16 + 34);
    legacy[4..6].copy_from_slice(&1u16.to_le_bytes());
    legacy[6..8].copy_from_slice(&34u16.to_le_bytes());
    let crc = super::crc32(&legacy[..12], &legacy[16..]);
    legacy[12..16].copy_from_slice(&crc.to_le_bytes());
    let (mut guest, wire) = room(Side::Guest, &[]);
    guest.routing_start(RoutingStart::UseCache, &legacy, UTC).unwrap();
    guest.tick(UTC, 0, &mut entropy).unwrap();
    assert!(get_peers(&wire.lock().unwrap()).is_empty());
    let replacement = saved_cache(&guest, UTC);
    assert_eq!(replacement, blob(&[]));
    assert_ne!(replacement, legacy);
    // An otherwise valid v2 checksum cannot make an impossible strike valid.
    let impossible = Contact { misses: 3, ..peer(3) };
    assert!(decode(&blob(&[peer(1), impossible]), UTC).is_empty());
}

#[test]
fn old_dead_cache_probes_each_contact_once_and_keeps_the_join_deadline() {
    struct RestoreClock;
    impl Drop for RestoreClock {
        fn drop(&mut self) {
            mainline::eden_set_test_time(None);
        }
    }
    let _restore = RestoreClock;
    let began = Instant::now();
    let now = UTC + 30 * 86_400;
    let contacts: Vec<_> = (1..=48).map(peer).collect();
    let seed = peer(49);
    for seed_replies in [false, true] {
        mainline::eden_set_test_time(Some(began));
        let (mut guest, wire) = room_at(Side::Guest, &[seed.address], now);
        guest.routing_start(RoutingStart::UseCache, &blob(&contacts), now).unwrap();
        guest.tick(now, 0, &mut entropy).unwrap();
        assert!(got_request(&wire, seed));
        if seed_replies {
            reply(&wire, seed.address, seed.address, seed.id, false);
        }
        let mut closed = None;
        for elapsed in (5..=12_005).step_by(5) {
            mainline::eden_set_test_time(Some(began + Duration::from_millis(elapsed)));
            guest.tick(now + elapsed / 1_000, elapsed, &mut entropy).unwrap();
            if guest.availability(elapsed) == crate::secure::Availability::Closed {
                closed = Some(elapsed);
                break;
            }
        }
        let wire = wire.lock().unwrap();
        let sent = get_peers(&wire);
        let count = |address| sent.iter().filter(|item| item.0 == address).count();
        assert_eq!(closed, Some(12_000));
        assert!(!guest.progress().peer_record_seen);
        assert!(guest.take_handoff().is_none());
        assert!(contacts.iter().all(|contact| count(contact.address) <= 1));
        let cache_sends: usize = contacts.iter().map(|contact| count(contact.address)).sum();
        if !seed_replies {
            // With distinct eligible addresses, no competing replies, and a 5 ms
            // clock this must exercise the tail, not merely the first eight hints.
            assert_eq!(cache_sends, contacts.len(), "a silent prefix starved a later hint");
            assert!(wire.sent.iter().all(|(_, packet)| !packet.starts_with(b"EDP3")));
        }
        println!("dead 30-day cache, seed replied={seed_replies}: cache_queries={cache_sends} seed_queries={} datagrams={} close_ms={}", count(seed.address), wire.sent.len(), closed.unwrap());
    }
}

#[test]
fn late_ordinary_reply_resets_an_earlier_cache_probe_miss() {
    let _still = StillTime::new();
    let saved = Contact { misses: 2, ..peer(1) };
    let seed = peer(2);
    let began = Instant::now();
    let timeout = mainline::DEFAULT_REQUEST_TIMEOUT;
    let elapsed = timeout.as_millis().try_into().unwrap();
    let utc = UTC + timeout.as_secs();
    let (mut guest, wire) = room(Side::Guest, &[]);
    guest.fixture_request_time(began);
    guest.routing_start(RoutingStart::UseCache, &blob(&[saved]), UTC).unwrap();
    guest.tick(UTC, 0, &mut entropy).unwrap();
    assert!(got_request(&wire, saved));
    guest.fixture_request_time(began + timeout);
    guest.tick(utc, elapsed, &mut entropy).unwrap();
    assert_eq!(saved_cache(&guest, utc), blob(&[]));

    wire.lock().unwrap().sent.clear();
    guest.seed(&[seed.address]).unwrap();
    guest.tick(utc, elapsed + 5, &mut entropy).unwrap();
    assert!(got_request(&wire, seed));
    reply(&wire, seed.address, seed.address, seed.id, false);
    append_referral(&wire, saved);
    guest.tick(utc, elapsed + 10, &mut entropy).unwrap();
    assert!(got_request(&wire, saved));
    reply(&wire, saved.address, saved.address, saved.id, true);
    guest.tick(utc, elapsed + 15, &mut entropy).unwrap();
    let checked = decode(&saved_cache(&guest, utc), utc);
    assert!(checked.iter().any(|entry| {
        entry.id == saved.id && entry.address == saved.address && entry.misses == 0
    }));
}

#[test]
fn two_hundred_forty_successive_rooms_preserve_usable_routing_cache() {
    use std::collections::HashSet;

    struct RestoreClock;
    impl Drop for RestoreClock {
        fn drop(&mut self) {
            mainline::eden_set_test_time(None);
        }
    }
    let _restore = RestoreClock;
    const ROOMS: usize = 240;
    let began = Instant::now();
    let start = UTC + 31 * 86_400;
    let dead = peer(1);
    let intermittent = peer(2);
    let replacement = peer(49);
    let durable: Vec<_> = (3..=48).map(peer).collect();
    let mut known = vec![dead, intermittent];
    known.extend(&durable);
    for (index, entry) in known.iter_mut().enumerate() {
        entry.seen = start - [86_400, 7 * 86_400, 30 * 86_400][index % 3];
    }
    let mut current = blob(&known);
    known.push(replacement);
    let mut totals = [[0usize; 7]; 3];
    for cycle in 0..ROOMS {
        let utc = start + 65 * cycle as u64;
        let wall = began + Duration::from_secs(65 * cycle as u64);
        let side = if cycle % 2 == 0 { Side::Guest } else { Side::Host };
        let partial = cycle % 5 == 4;
        let misses_once = cycle % 5 == 1;
        // The replacement seed is learned only after the third unsuccessful start.
        let seeds: Vec<_> = (cycle >= 3).then_some(replacement.address).into_iter().collect();
        mainline::eden_set_test_time(Some(wall));
        let (mut session, wire) = room_at(side, &seeds, utc);
        session.fixture_request_time(wall);
        session.routing_start(RoutingStart::UseCache, &current, utc).unwrap();

        let imported = decode(&current, utc);
        let mut replied = HashSet::new();
        let end = if partial { 50 } else { 8_000 };
        for elapsed in (0..=end).step_by(25) {
            let now = wall + Duration::from_millis(elapsed);
            mainline::eden_set_test_time(Some(now));
            session.fixture_request_time(now);
            session.tick(utc + elapsed / 1_000, elapsed, &mut entropy).unwrap();
            let candidates: Vec<_> = get_peers(&wire.lock().unwrap())
                .iter().map(|item| item.0).collect();
            for address in candidates {
                if address == dead.address || (misses_once && address == intermittent.address)
                    || (partial && !replied.is_empty()) || !replied.insert(address)
                {
                    continue;
                }
                let node = known.iter().find(|entry| entry.address == address).unwrap();
                reply(&wire, address, address, node.id, false);
            }
        }
        mainline::eden_set_test_time(Some(wall + Duration::from_millis(end + 5)));
        let saved_at = utc + end / 1_000;
        session.tick(saved_at, end + 5, &mut entropy).unwrap();
        let next = saved_cache(&session, saved_at);
        assert_eq!(next, saved_cache(&session, saved_at), "save must be idempotent at room {cycle}");
        let saved = decode(&next, saved_at);
        if cycle < 3 {
            assert!(got_request(&wire, dead), "no probe of dead contact in room {cycle}");
        }
        assert_eq!(saved.len(), if cycle == 2 { 47 } else { 48 }, "room {cycle}");
        assert_eq!(next.len(), 16 + saved.len() * 35);
        assert!(durable.iter().all(|anchor| saved.iter().any(|entry| entry.id == anchor.id)));
        assert_eq!(
            saved.iter().find(|entry| entry.id == dead.id).map(|entry| entry.misses),
            match cycle { 0 => Some(1), 1 => Some(2), _ => None },
            "dead contact disposition in room {cycle}",
        );
        let live = saved.iter().find(|entry| entry.id == intermittent.id).unwrap();
        assert_eq!(live.misses, u8::from(misses_once), "transient misses in room {cycle}");
        if partial {
            assert_eq!(replied.len(), 1);
            for old in imported {
                let entry = saved.iter().find(|entry| entry.id == old.id).unwrap();
                if !replied.contains(&old.address) {
                    assert_eq!((entry.seen, entry.misses), (old.seen, old.misses));
                }
            }
        } else {
            assert!(durable.iter().all(|anchor| saved.iter().any(
                |entry| entry.id == anchor.id && entry.seen >= utc && entry.seen <= saved_at && entry.misses == 0
            )), "live contact left stale in room {cycle}");
        }
        let third = &mut totals[cycle / (ROOMS / 3)];
        third[0] += next.len();
        for entry in saved {
            let age_bucket = match saved_at - entry.seen { 0..=119 => 0, 120..=86_399 => 1, _ => 2 };
            third[1 + age_bucket] += 1;
            third[4 + usize::from(entry.misses)] += 1;
        }
        current = next;
    }
    assert_eq!(totals[1], totals[2], "age, size or strikes changed in steady state");
    println!("240 routing rooms: third totals [bytes; <120s/2min–1d/older; strikes0/1/2] {totals:?}");
}