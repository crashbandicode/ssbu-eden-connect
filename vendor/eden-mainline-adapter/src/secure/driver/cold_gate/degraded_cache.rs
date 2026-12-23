use super::*;
use crate::secure::routing::{self, Contact, ROUTING_CACHE_MAX};

const CACHE_UTC: u64 = UTC + 31 * 86_400;
const ONE_DAY: u64 = 86_400;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Cache {
    Fresh,
    Aged(u64),
    Silent,
    PartlyAged,
    PartlySilent,
    OneLive,
    DeadPrefix,
    NetworkChanged,
    Truncated,
    Checksum,
    Version,
    Garbage,
    Empty,
    Oversized,
}

impl Cache {
    fn snapshot(self, issuers: &BTreeMap<SocketAddrV4, Id>, target: [u8; 20]) -> Vec<u8> {
        let indexes: &[usize] = match self {
            Self::DeadPrefix => &[3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18],
            Self::OneLive => &[3, 6, 7, 8],
            Self::PartlyAged | Self::PartlySilent => &[3, 4, 5, 6, 7, 8],
            Self::Silent => &[6, 7, 8],
            _ => &[3, 4, 5],
        };
        let mut candidates: Vec<_> = issuers.iter().collect();
        if self == Self::DeadPrefix {
            candidates[3..].sort_unstable_by_key(|(_, id)| distance(id, target));
        }
        let records: Vec<_> = indexes
            .iter()
            .map(|index| {
                let (&address, &id) = candidates[*index];
                let age = match self {
                    Self::Aged(seconds) => seconds,
                    Self::PartlyAged => [0, 25 * 3_600, 7 * ONE_DAY, 30 * ONE_DAY, 7 * ONE_DAY, 25 * 3_600][index - 3],
                    _ => 0,
                };
                Contact { address, id, seen: CACHE_UTC - age, misses: 0 }
            })
            .collect();
        let mut blob = vec![0; ROUTING_CACHE_MAX];
        let length = routing::encode(&mut blob, &records).unwrap().unwrap();
        blob.truncate(length);
        match self {
            Self::Truncated => blob.truncate(length - 1),
            Self::Checksum => blob[12] ^= 1,
            Self::Version => {
                blob[4] ^= 1;
                let crc = blob[..12]
                    .iter()
                    .chain(&blob[16..])
                    .fold(!0u32, |crc, byte| {
                        (0..8).fold(crc ^ u32::from(*byte), |bits, _| {
                            (bits >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(bits & 1))
                        })
                    });
                blob[12..16].copy_from_slice(&(!crc).to_le_bytes());
                // Restore the supported version and checksum independently to prove
                // this fixture altered only the version and its corresponding checksum.
                let mut original = [0; ROUTING_CACHE_MAX];
                routing::encode(&mut original, &records).unwrap().unwrap();
                assert_eq!(blob[16..], original[16..length]);
            }
            Self::Garbage => blob.fill(0xff),
            Self::Empty => blob.clear(),
            Self::Oversized => blob.resize(ROUTING_CACHE_MAX + 1, 0),
            _ => {}
        }
        blob
    }
}

fn distance(id: &Id, target: [u8; 20]) -> [u8; 20] {
    std::array::from_fn(|index| id.as_bytes()[index] ^ target[index])
}

#[derive(Debug)]
struct CacheSample {
    confirm: Option<u64>,
    terminal_at: u64,
    host_first_ack_ms: Option<u64>,
    host_first_close_ms: u64,
    sent: [[u32; 2]; 3],
    host_seed_sends: usize,
    guest_seed_sends: usize,
    guest_silent_sends: usize,
    imported_contacts: usize,
    exported_contacts: usize,
    first_live_cache_send_ms: [Option<u64>; 2],
    cache_replies: [usize; 2],
}

fn start_room(
    wire: &Arc<Mutex<Network>>,
    seeds: &[SocketAddrV4],
    start: Instant,
    seat: usize,
    at: u64,
    entropy: &mut impl Entropy,
) -> Box<SecureRendezvous> {
    mainline::eden_set_test_time(Some(start + Duration::from_millis(at)));
    let side = if seat == 0 { Side::Host } else { Side::Guest };
    let code = RoomCode::parse([b'1'; 8]).unwrap();
    let dht = Rendezvous::with_lan(Socket(wire.clone(), seat), seeds).unwrap();
    let mut clock = WorkerClock::new(at);
    clock.fixed = Some(at);
    SecureRendezvous::new_timed(
        dht,
        side,
        code,
        Shape::WanLanOff.lan(seat),
        CACHE_UTC,
        clock,
        entropy,
    )
    .unwrap()
}

fn cache_from_previous_egress(start: Instant) -> Vec<u8> {
    let (wire, seeds) = network(Shape::WanLanOff, 9);
    let mut value = 41u8;
    let mut entropy = |buffer: &mut [u8]| {
        buffer.fill(value);
        value = value.wrapping_add(1);
        Ok(())
    };
    let mut guest = start_room(&wire, &seeds, start, 1, 0, &mut entropy);
    wire.lock().unwrap().shared = guest.routes.peer;
    guest.routing_start(RoutingStart::UseCache, &[], CACHE_UTC).unwrap();
    for now in (0..=300).step_by(STEP as usize) {
        mainline::eden_set_test_time(Some(start + Duration::from_millis(now)));
        wire.lock().unwrap().advance(now);
        guest.tick(CACHE_UTC, now, &mut entropy).unwrap();
    }
    let mut blob = vec![0; ROUTING_CACHE_MAX];
    let len = guest.routing_export(&mut blob, CACHE_UTC).unwrap().unwrap();
    blob.truncate(len);
    assert!(routing::decode(&blob, CACHE_UTC).iter().any(|c| !seeds.contains(&c.address)));
    blob
}

fn scenario(
    cache: Cache,
    guest_seed_silent: bool,
    host_seed_silent: bool,
    force_cold: bool,
) -> CacheSample {
    let shape = Shape::WanLanOff;
    let start = Instant::now();
    mainline::eden_set_test_time(Some(start));
    let _restore = RestoreClock;
    let old_cache = (cache == Cache::NetworkChanged).then(|| cache_from_previous_egress(start));
    let (wire, seeds) = network(shape, if cache == Cache::DeadPrefix { 19 } else { 9 });
    let mut entropy_value = 19u8;
    let mut entropy = |buffer: &mut [u8]| {
        buffer.fill(entropy_value);
        entropy_value = entropy_value.wrapping_add(1);
        Ok(())
    };
    let mut host = start_room(&wire, &seeds, start, 0, 0, &mut entropy);
    let shared = host.routes.peer;
    let supplied_to_both_seats = matches!(cache, Cache::DeadPrefix | Cache::Aged(_) | Cache::PartlyAged);
    let host_uses_cache = host_seed_silent || supplied_to_both_seats;
    let (host_cache, guest_cache) = {
        let mut net = wire.lock().unwrap();
        if host_seed_silent {
            net.silent[0].extend(seeds.iter().copied());
        }
        if guest_seed_silent {
            net.silent[1].extend(seeds.iter().copied());
        }
        let host_kind = if supplied_to_both_seats {
            cache
        } else {
            Cache::Fresh
        };
        let host_cache = host_kind.snapshot(&net.issuers, shared);
        let guest_cache = if let Some(blob) = old_cache {
            let former = net.public_endpoint(1);
            let mut moved = former.ip().octets();
            moved[3] += 8;
            let current = SocketAddrV4::new(Ipv4Addr::from(moved), former.port());
            assert_ne!(former, current);
            net.egress_override[1] = Some(current);
            blob
        } else {
            cache.snapshot(&net.issuers, shared)
        };
        if cache == Cache::DeadPrefix {
            let mut ranked: Vec<_> = net
                .issuers
                .iter()
                .skip(3)
                .map(|(&address, id)| (distance(id, shared), address))
                .collect();
            ranked.sort_unstable();
            assert_eq!(ranked.len(), 16);
            assert!(ranked[7].0 < ranked[8].0);
            let dead = ranked[..8].iter().map(|&(_, address)| address);
            net.silent[0].extend(dead.clone());
            net.silent[1].extend(dead);
        } else {
            let silent_hints: Vec<_> = net.issuers.keys().copied().skip(6).collect();
            net.silent[1].extend(silent_hints);
        }
        if host_uses_cache {
            net.cache_members[0].extend(
                routing::decode(&host_cache, CACHE_UTC)
                    .into_iter()
                    .map(|c| c.address),
            );
        }
        if !force_cold {
            net.cache_members[1].extend(
                routing::decode(&guest_cache, CACHE_UTC)
                    .into_iter()
                    .map(|c| c.address),
            );
        }
        net.shared = shared;
        (host_cache, guest_cache)
    };
    let mode = if host_uses_cache {
        RoutingStart::UseCache
    } else {
        RoutingStart::Cold
    };
    host.routing_start(mode, &host_cache, CACHE_UTC).unwrap();
    // The operator starts the Join clock only once the host actually has a code to share.
    let join = (0..=5_000)
        .step_by(STEP as usize)
        .find(|&now| {
            mainline::eden_set_test_time(Some(start + Duration::from_millis(now)));
            wire.lock().unwrap().advance(now);
            host.tick(CACHE_UTC + now / 1_000, now, &mut entropy)
                .unwrap();
            now >= JOIN && host.progress().first_close_ack_ms.is_some()
        })
        .unwrap_or_else(|| {
            panic!(
                "host never displayed: {cache:?}; first ACK {:?}",
                host.progress().first_ack_ms
            )
        });
    let host_progress = host.progress();
    let mode = if force_cold {
        RoutingStart::Cold
    } else {
        RoutingStart::UseCache
    };
    let mut guest = start_room(&wire, &seeds, start, 1, join, &mut entropy);
    guest.routing_start(mode, &guest_cache, CACHE_UTC).unwrap();
    {
        let mut net = wire.lock().unwrap();
        net.open[1] = true;
        net.sent = [[0; 2]; 3];
    }
    let mut terminal_at = 0;
    let mut confirm = None;
    for now in (join..=join + JOIN_WINDOW_MS + STEP).step_by(STEP as usize) {
        mainline::eden_set_test_time(Some(start + Duration::from_millis(now)));
        if now > join {
            wire.lock().unwrap().advance(now);
        }
        let utc = CACHE_UTC + now / 1_000;
        if now > join {
            host.tick(utc, now, &mut entropy).unwrap();
        }
        guest.tick(utc, now, &mut entropy).unwrap();
        for entry in std::iter::from_fn(|| guest.next_mark()) {
            assert_ne!(entry.step, mark::OVERFLOW);
            if entry.step == mark::CONFIRMED {
                confirm = Some(u64::from(entry.elapsed_ms));
            }
        }
        if guest.progress().handoff_ready || guest.availability(now) == Availability::Closed {
            terminal_at = now - join;
            break;
        }
    }
    assert!(
        terminal_at > 0,
        "guest never finished within its bounded Join window"
    );
    if confirm.is_some() {
        let guest_peer = guest.take_handoff().unwrap().authenticated;
        let host_peer = host.take_handoff().unwrap().authenticated;
        assert!(guest_peer.session_key() == host_peer.session_key());
    } else {
        assert_eq!(terminal_at, JOIN_WINDOW_MS);
        assert!(!guest.progress().peer_record_seen);
        assert!(host.take_handoff().is_none());
    }
    let net = wire.lock().unwrap();
    let mut encoded = [0; ROUTING_CACHE_MAX];
    let exported_contacts = guest
        .routing_export(&mut encoded, CACHE_UTC + terminal_at / 1_000)
        .unwrap()
        .map_or(0, |len| {
            routing::decode(&encoded[..len], CACHE_UTC + terminal_at / 1_000).len()
        });
    let silent_seed_sends = |seat: usize| net.silent_seed_sends[seat];
    CacheSample {
        confirm,
        terminal_at,
        host_first_ack_ms: host_progress.first_ack_ms,
        host_first_close_ms: host_progress.first_close_ack_ms.unwrap(),
        sent: net.sent,
        host_seed_sends: silent_seed_sends(0),
        guest_seed_sends: silent_seed_sends(1),
        guest_silent_sends: net.silent_sends[1],
        imported_contacts: routing::decode(&guest_cache, CACHE_UTC).len(),
        exported_contacts,
        first_live_cache_send_ms: [
            net.first_live_cache_send[0],
            net.first_live_cache_send[1].map(|time| time - join),
        ],
        cache_replies: [net.cache_replies[0], net.cache_replies[1]],
    }
}

#[test]
fn fresh_and_degraded_caches_can_confirm_with_bootstrap_silent() {
    let mut timings = Vec::new();
    for (cache, contacts, dead) in [
        (Cache::Fresh, 3, 0),
        (Cache::PartlyAged, 6, 3),
        (Cache::PartlySilent, 6, 3),
        (Cache::OneLive, 4, 3),
    ] {
        let result = scenario(cache, true, true, false);
        assert_eq!(result.imported_contacts, contacts, "{cache:?}: {result:?}");
        assert!(
            result
                .host_first_ack_ms
                .is_some_and(|ack| ack <= result.host_first_close_ms)
        );
        assert!(
            result.host_seed_sends >= 3 && result.guest_seed_sends >= 3,
            "{cache:?}: {result:?}"
        );
        assert!(
            result.guest_silent_sends >= result.guest_seed_sends + dead,
            "{cache:?}: {result:?}"
        );
        assert!(result.cache_replies.into_iter().all(|count| count > 0));
        let confirmed = result
            .confirm
            .unwrap_or_else(|| panic!("{cache:?}: {result:?}"));
        assert!(confirmed < 2_000, "{cache:?}: {result:?}");
        println!("silent bootstrap {cache:?}: {result:?}");
        timings.push(confirmed);
    }
    assert_eq!(timings[1], timings[0], "silent old hints delayed a live reply");
    assert!(
        timings[2].saturating_sub(timings[0]) < 2_000,
        "dead hints added a full timeout"
    );
}

#[test]
fn unusable_cache_fails_bounded_when_bootstrap_is_silent() {
    for cache in [
        Cache::Empty,
        Cache::Silent,
        Cache::Truncated,
        Cache::Checksum,
        Cache::Version,
        Cache::Garbage,
        Cache::Oversized,
    ] {
        let result = scenario(cache, true, false, false);
        assert_eq!(result.confirm, None, "{cache:?}: {result:?}");
        assert_eq!(result.cache_replies[1], 0);
        assert_eq!(result.terminal_at, JOIN_WINDOW_MS, "{cache:?}: {result:?}");
        assert!(result.guest_seed_sends >= 3, "{cache:?}: {result:?}");
        if cache == Cache::Silent {
            assert!(
                result.guest_silent_sends > result.guest_seed_sends,
                "{cache:?}: {result:?}"
            );
        } else {
            assert_eq!(result.imported_contacts, 0, "{cache:?}: {result:?}");
            assert_eq!(
                result.guest_silent_sends, result.guest_seed_sends,
                "{cache:?}: {result:?}"
            );
        }
        println!("unusable cache {cache:?}: {result:?}");
    }
}

#[test]
fn damaged_cache_is_cold_and_replaced_by_verified_contacts_with_live_seeds() {
    let cold = scenario(Cache::Fresh, false, false, true);
    let expected = cold.confirm.expect("cold fixture confirmation");
    for cache in [
        Cache::Empty,
        Cache::Truncated,
        Cache::Checksum,
        Cache::Version,
        Cache::Garbage,
        Cache::Oversized,
    ] {
        let result = scenario(cache, false, false, false);
        assert_eq!(result.confirm, Some(expected), "{cache:?}: {result:?}");
        assert_eq!(result.sent, cold.sent, "{cache:?}: {result:?}");
        assert_eq!(result.guest_silent_sends, 0, "{cache:?}: {result:?}");
        assert!(result.exported_contacts > 0, "{cache:?}: {result:?}");
        println!("fallback with valid bootstrap {cache:?}: {result:?}");
    }
    let silent = scenario(Cache::Silent, false, false, false);
    let confirmed = silent
        .confirm
        .expect("dead cache must not block live seed replies");
    assert!(confirmed <= expected + STEP, "{silent:?}, cold {cold:?}");
    assert!(
        silent.guest_silent_sends > 0 && silent.exported_contacts > 0,
        "{silent:?}"
    );
    println!("silent cached contacts with valid bootstrap: {silent:?}");
}

#[test]
fn forced_cold_ignores_fresh_cache_when_seeds_are_silent() {
    let result = scenario(Cache::Fresh, true, false, true);
    assert_eq!(result.imported_contacts, 3);
    assert_eq!(result.confirm, None);
    assert_eq!(result.terminal_at, JOIN_WINDOW_MS);
    assert_eq!(result.guest_silent_sends, result.guest_seed_sends);
    assert_eq!(result.cache_replies[1], 0);
    assert_eq!(result.exported_contacts, 0);
    println!("forced cold with silent bootstrap: {result:?}");
}

#[test]
fn dead_closest_cache_wave_is_distinct_from_interleaved_staleness() {
    for (guest_silent, host_silent) in [(false, false), (true, false), (false, true), (true, true)]
    {
        let result = scenario(Cache::DeadPrefix, guest_silent, host_silent, false);
        assert_eq!(result.imported_contacts, 16);
        assert!(
            result.cache_replies.into_iter().all(|count| count > 0),
            "{result:?}"
        );
        assert!(
            result
                .first_live_cache_send_ms
                .into_iter()
                .all(|send| send.is_some()),
            "{result:?}"
        );
        if guest_silent && host_silent {
            assert_eq!(
                result.first_live_cache_send_ms, [Some(0), Some(0)],
                "useful hints behind eight silent nearer hints must start in the first wave: {result:?}"
            );
        }
        assert!(
            result.confirm.is_some(),
            "guest silent {guest_silent}, host silent {host_silent}: {result:?}"
        );
        println!(
            "ranked dead prefix (guest seed silent {guest_silent}, host seed silent {host_silent}): {result:?}"
        );
    }
}

#[test]
fn previously_exported_contacts_are_revalidated_after_an_egress_change() {
    for silent in [false, true] {
        let result = scenario(Cache::NetworkChanged, silent, false, false);
        assert!(result.imported_contacts > 0, "{result:?}");
        assert!(result.cache_replies[1] > 0, "{result:?}");
        assert!(result.exported_contacts > 0, "{result:?}");
        assert!(result.confirm.is_some_and(|ms| ms < 2_000), "{result:?}");
        if silent {
            assert!(result.guest_seed_sends >= 3, "{result:?}");
        }
        println!("changed egress (guest seeds silent {silent}): {result:?}");
    }
}

#[test]
fn aged_files_can_connect_with_and_without_bootstrap() {
    for (cache, count) in [
        (Cache::Aged(25 * 3_600), 3),
        (Cache::Aged(7 * ONE_DAY), 3),
        (Cache::Aged(30 * ONE_DAY), 3),
        (Cache::PartlyAged, 6),
    ] {
        for silent in [false, true] {
            let result = scenario(cache, silent, silent, false);
            assert_eq!(result.imported_contacts, count, "{result:?}");
            assert!(result.cache_replies.into_iter().all(|count| count > 0), "{result:?}");
            assert!(result.confirm.is_some_and(|ms| ms < 2_000), "{result:?}");
            println!("cache {cache:?}, seeds silent {silent}: {result:?}");
        }
    }
}
