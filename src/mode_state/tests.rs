use super::*;
use std::sync::atomic::{AtomicI32, AtomicU32};

fn text(rev: u64, painted: Option<Painted>, now: u64) -> String {
    let mut out = [0u8; MAX_PAYLOAD];
    let len = encode(&mut out, rev, painted, now).unwrap();
    String::from_utf8(out[..len].to_vec()).unwrap()
}

fn painted(shown: Shown, at_ms: u64) -> Option<Painted> {
    Some(Painted { sequence: 7, at_ms, shown })
}

#[test]
fn every_banner_maps_to_a_round_tripping_code() {
    let modes = [
        BannerMode::Nintendo,
        BannerMode::Pending,
        BannerMode::Refused,
        BannerMode::RestartForSwitch,
        BannerMode::RecoveryClosed,
    ];
    for mode in modes {
        let shown = Shown::from_banner(&mode).unwrap();
        assert_eq!(Shown::from_code(shown.code()), Some(shown));
        assert_eq!(shown.label(), mode.label());
    }
    // `encode` quotes labels without escaping.
    for code in 0..=u8::MAX {
        if let Some(shown) = Shown::from_code(code) {
            assert!(!shown.label().contains(['"', '\\', '\n']), "{}", shown.label());
        }
    }
    for (index, service) in SERVICES.iter().enumerate() {
        let shown = Shown::from_banner(&BannerMode::Private(service.banner)).unwrap();
        assert_eq!(shown, Shown::Private(index as u8));
        assert_eq!(Shown::from_code(shown.code()), Some(shown));
        assert_eq!(shown.label(), service.banner);
        assert_eq!(shown.service(), service.token());
    }
}

#[test]
fn unknown_private_labels_and_codes_are_not_observations() {
    assert_eq!(Shown::from_banner(&BannerMode::Private("Somewhere Else")), None);
    for code in [0u8, 6, 0x0f, 0x10 | SERVICES.len() as u8, 0x20, 0xff] {
        assert_eq!(Shown::from_code(code), None, "code {code:#x}");
    }
}

#[test]
fn a_fresh_private_banner_is_published_with_the_bridge_prefix_first() {
    let opensmash = Shown::from_banner(&BannerMode::Private(SERVICES[3].banner)).unwrap();
    assert_eq!(text(3, painted(opensmash, 1000), 1200),
        "schema=ssc.mode/1\nrev=3\nboot=0\nack=0\nack.result=unsupported\nfocus=private\n\
         observation=7\nobservation.active=yes\nmode=private\nservice=opensmash-official\n\
         label=\"OpenSmash Online\"\n");
}

#[test]
fn stock_and_transitional_banners_name_their_mode() {
    let stock = text(1, painted(Shown::Nintendo, 0), 0);
    assert!(stock.contains("\nfocus=nintendo\n") && stock.contains("\nservice=nintendo\n"));
    assert!(stock.ends_with("label=\"Nintendo Online\"\n"));
    let pending = text(1, painted(Shown::Pending, 0), 0);
    assert!(pending.contains("\nmode=pending\nservice=none\nlabel=\"Parking and switching...\"\n"));
    let restart = text(1, painted(Shown::RestartForSwitch, 0), 0);
    assert!(restart.contains("\nmode=restart\n"));
    let closed = text(1, painted(Shown::RecoveryClosed, 0), 0);
    assert!(closed.contains("\nmode=recovery_closed\n"));
}

#[test]
fn a_stale_or_missing_paint_publishes_nothing_as_observed() {
    let stale = text(4, painted(Shown::Nintendo, 1000), 1000 + MAX_AGE_MS + 1);
    assert!(stale.contains("\nfocus=unknown\nobservation=7\nobservation.active=no\nmode=unknown\nservice=unknown\nlabel=\"\"\n"));
    let edge = text(4, painted(Shown::Nintendo, 1000), 1000 + MAX_AGE_MS);
    assert!(edge.contains("\nobservation.active=yes\n"));
    let never = text(1, None, 50);
    assert!(never.contains("\nfocus=unknown\nobservation=0\nobservation.active=no\n"));
    // A clock that reads earlier than the paint is not fresh.
    assert!(text(1, painted(Shown::Nintendo, 1000), 999).contains("observation.active=no"));
}

#[test]
fn the_recorder_advances_only_when_the_painted_mode_changes() {
    let recorder = Recorder::new();
    assert_eq!(recorder.read().unwrap(), None);
    recorder.record(Some(Shown::Nintendo), 10);
    recorder.record(Some(Shown::Nintendo), 26);
    assert_eq!(recorder.read().unwrap(), Some(Painted { sequence: 1, at_ms: 26, shown: Shown::Nintendo }));
    recorder.record(Some(Shown::Pending), 42);
    assert_eq!(recorder.read().unwrap(), Some(Painted { sequence: 2, at_ms: 42, shown: Shown::Pending }));
    // Stop a writer between its timestamp and sequence stores.
    let saved = recorder.stamped_mode.swap((500 << 8) | 1, Ordering::Release);
    assert!(recorder.read().is_err());
    recorder.stamped_mode.store(saved, Ordering::Release);
    // An unrecognised banner leaves the last observation to go stale.
    recorder.record(None, 500);
    assert_eq!(recorder.read().unwrap(), Some(Painted { sequence: 2, at_ms: 42, shown: Shown::Pending }));
}

#[test]
fn the_cadence_publishes_on_change_and_retries_a_dropped_publish() {
    let mut cadence = Cadence::default();
    let first = painted(Shown::Nintendo, 0);
    assert!(cadence.due(first, 0));
    // Dropped: nothing settled; the next interval retries.
    assert!(!cadence.due(first, INTERVAL_MS - 1));
    assert!(cadence.due(first, INTERVAL_MS));
    cadence.published(first, INTERVAL_MS);
    assert!(!cadence.due(first, 2 * INTERVAL_MS));
    // Going stale is a change, and so is a new observation.
    assert!(cadence.due(first, 4 * INTERVAL_MS));
    cadence.published(first, 4 * INTERVAL_MS);
    let next = Some(Painted { sequence: 8, at_ms: 5 * INTERVAL_MS, shown: Shown::Refused });
    assert!(cadence.due(next, 5 * INTERVAL_MS));
}

#[test]
fn discovery_looks_once_a_second_for_thirty_seconds() {
    let mut discovery = Discovery::default();
    let start = 5_000;
    let looks = (start..start + 40_000).step_by(100).filter(|now| discovery.due(*now)).count();
    assert_eq!(looks, 30);
    let mut found = Discovery::default();
    assert!(found.due(0));
    found.finish();
    assert!(!found.due(1_000));
}

#[test]
fn every_payload_fits_its_buffer() {
    let longest = SERVICES.len() as u8;
    for code in 0..=u8::MAX {
        let painted = Shown::from_code(code).map(|shown| Painted { sequence: u64::MAX >> 8, at_ms: 0, shown });
        let mut out = [0u8; MAX_PAYLOAD];
        assert!(encode(&mut out, u64::MAX, painted, 0).is_some(), "code {code:#x} ({longest})");
    }
}

static REGISTERED: AtomicU32 = AtomicU32::new(0);
static PUBLISH_RESULT: AtomicI32 = AtomicI32::new(PUBLISHED);

extern "C" fn register(name: *const u8, len: u32, schema: u32, version: u32) -> i32 {
    let name = unsafe { std::slice::from_raw_parts(name, len as usize) };
    assert_eq!((name, schema, version), (NAME, SCHEMA_ID, VERSION));
    REGISTERED.fetch_add(1, Ordering::Relaxed);
    5
}

extern "C" fn publish(handle: i32, _: *const u8, _: u32) -> i32 {
    assert_eq!(handle, 5);
    PUBLISH_RESULT.load(Ordering::Relaxed)
}

fn header() -> Header {
    Header {
        magic: u32::from_le_bytes(*b"BRST"),
        abi: 1,
        size: core::mem::size_of::<Api>() as u32,
        readers: 1,
        max_payload: 2048,
        max_providers: 8,
    }
}

#[test]
fn registration_requires_the_exact_bridge_contract() {
    let api = Api { header: header(), register: Some(register), publish: Some(publish), event: Some(publish) };
    let registered = Registered::register(&api).unwrap();
    assert_eq!(REGISTERED.load(Ordering::Relaxed), 1);
    assert!(registered.send(b"x"));
    PUBLISH_RESULT.store(1, Ordering::Relaxed);
    assert!(!registered.send(b"x"));
    PUBLISH_RESULT.store(PUBLISHED, Ordering::Relaxed);

    let refused = [
        Header { magic: 0, ..header() },
        Header { abi: 2, ..header() },
        Header { size: 8, ..header() },
        Header { readers: 2, ..header() },
        Header { max_payload: 1024, ..header() },
        Header { max_providers: 4, ..header() },
    ];
    for header in refused {
        let api = Api { header, register: Some(register), publish: Some(publish), event: Some(publish) };
        assert!(Registered::register(&api).is_none());
    }
    let api = Api { header: header(), register: Some(register), publish: Some(publish), event: None };
    assert!(Registered::register(&api).is_none());
    assert_eq!(REGISTERED.load(Ordering::Relaxed), 1);
}
