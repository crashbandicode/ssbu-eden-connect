use super::{decode, encode, Contact, RoutingStart, ROUTING_CACHE_MAX};
use crate::{
    secure::{RoomCode, SecureRendezvous, Side},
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
    let wire = Arc::new(Mutex::new(Wire::default()));
    let room = SecureRendezvous::new(
        Rendezvous::new(FakeSocket(wire.clone()), seeds).unwrap(),
        side,
        RoomCode::parse(*b"12345678").unwrap(),
        None,
        UTC,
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
    let seed = peer(1);
    let cached = peer(2);
    let stale = peer(3);
    let good = blob(&[cached]);
    let mut corrupt = good.clone();
    *corrupt.last_mut().unwrap() ^= 1;
    let mut version = good.clone();
    version[4] ^= 1;
    let stale = blob(&[Contact {
        seen: UTC - 86_401,
        ..stale
    }]);
    for (mode, bytes) in [
        (None, good.as_slice()),
        (Some(RoutingStart::Cold), good.as_slice()),
        (Some(RoutingStart::UseCache), &[]),
        (Some(RoutingStart::UseCache), corrupt.as_slice()),
        (Some(RoutingStart::UseCache), version.as_slice()),
        (Some(RoutingStart::UseCache), stale.as_slice()),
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
    let online = peer(1);
    let offline = peer(2);
    let cached_offline = peer(3);
    let expired = Contact {
        seen: UTC - 86_401,
        ..peer(4)
    };
    for use_cache in [false, true] {
        let (mut room, wire) = room(Side::Host, &[online.address, offline.address]);
        if use_cache {
            room.routing_start(
                RoutingStart::UseCache,
                &blob(&[cached_offline, expired]),
                UTC,
            )
            .unwrap();
        }
        room.tick(UTC, 0, &mut entropy).unwrap();
        assert!(got_request(&wire, online));
        assert!(!got_request(&wire, expired));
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
        let expected = [online];
        assert_export(&room, if use_cache { &expected } else { &[] });
    }
}

#[test]
fn complete_dns_outage_waits_for_a_live_cached_reply_on_both_sides() {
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
        assert_export(&room, &[]);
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
    assert_export(&expired_room, &[]);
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
    assert_export(&room, &[online]);
}

#[test]
fn dead_cache_candidate_does_not_suppress_later_numeric_bootstrap() {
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
    assert_export(&room, &[]);
    room.seed(&[online.address]).unwrap();
    room.tick(UTC, 10, &mut entropy).unwrap();
    assert!(got_request(&wire, online));
    reply(&wire, online.address, online.address, online.id, false);
    room.tick(UTC, 15, &mut entropy).unwrap();
    assert_export(&room, &[online]);
}

#[test]
fn fully_blackholed_snapshot_leaves_late_bootstrap_unblocked() {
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
    assert_export(&room, &[online]);
}

#[test]
fn live_referral_promotes_an_outstanding_hint_to_an_ordinary_flight() {
    for referred in [false, true] {
        let cached = peer(1);
        let seed = peer(2);
        let (mut room, wire) = room(Side::Host, &[seed.address]);
        room.routing_start(RoutingStart::UseCache, &blob(&[cached]), UTC).unwrap();
        room.tick(UTC, 0, &mut entropy).unwrap();
        assert!(got_request(&wire, cached));
        reply(&wire, seed.address, seed.address, seed.id, false);
        if referred {
            let mut w = wire.lock().unwrap();
            let packet = &mut w.reads.front_mut().unwrap().1;
            let at = packet.windows(9).position(|x| x == b"5:nodes0:").unwrap();
            let mut referral = b"5:nodes26:".to_vec();
            referral.extend(cached.id.as_bytes());
            referral.extend(cached.address.ip().octets());
            referral.extend(cached.address.port().to_be_bytes());
            packet.splice(at..at + 9, referral);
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
