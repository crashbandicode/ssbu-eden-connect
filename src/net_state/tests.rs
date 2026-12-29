use super::*;
use crate::mode_state::{Api, Header, Registered};
use std::collections::BTreeSet;

const DOC: &str = include_str!("../../docs/BRIDGE-STATE.md");

fn live() -> Live {
    Live { service: "nintendo", selected: "nintendo", route: Route::Native, park: Park::None, now_ms: 0 }
}

fn block(snapshot: &Snapshot) -> String {
    let mut out = [0u8; MAX_PAYLOAD];
    let len = encode(&mut out, 1, snapshot).unwrap();
    String::from_utf8(out[..len].to_vec()).unwrap()
}

fn pairs(text: &str) -> Vec<(&str, &str)> {
    text.lines().filter_map(|line| line.split_once('=')).collect()
}

fn value(text: &str, key: &str) -> String {
    pairs(text).into_iter().find(|(name, _)| *name == key).unwrap().1.to_owned()
}

/// The keys whose lines differ between two snapshots.
fn changed(before: &Snapshot, after: &Snapshot) -> Vec<String> {
    let (a, b) = (block(before), block(after));
    pairs(&a).into_iter().zip(pairs(&b))
        .filter(|(x, y)| x != y).map(|(x, _)| x.0.to_owned()).collect()
}

/// One list of the documented fixed values: a `name: a b c` line of the doc.
fn listed(name: &str) -> BTreeSet<String> {
    let rest = DOC.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(": ")).unwrap();
    rest.split_whitespace().map(str::to_owned).collect()
}

fn variants(snapshot: impl Fn(u8) -> Snapshot, key: &str, count: usize) -> BTreeSet<String> {
    (0..count as u8).map(|code| value(&block(&snapshot(code)), key)).collect()
}

#[test]
fn the_block_at_its_defaults_is_the_fixed_prefix_then_each_key_once() {
    let snapshot = Taps::new().snapshot(live());
    let expected = [
        "schema=ssc.net/1", "rev=1", "boot=0", "ack=0", "ack.result=unsupported", "focus=none",
        "service=nintendo", "selected=nintendo", "route=native", "visit=none", "visit.gen=0", "cause=none", "cause.gen=0",
        "close.kind=none", "fwd.delivered=0", "fwd.retried=0",
        "fwd.drop.not_ready=0", "fwd.drop.inactive=0", "fwd.drop.no_slot=0", "fwd.drop.no_ticket=0",
        "fwd.drop.registry=0", "fwd.drop.foreign=0", "fwd.drop.denied=0", "fwd.drop.expired=0",
        "fwd.send_error=0", "fwd.send_error.kind=none", "peers=0", "park=none", "worker=present",
        "worker.removed=0", "worker.rebuilt=0", "dlv.delivered=0", "dlv.retried=0",
        "dlv.drop.not_ready=0", "dlv.drop.poisoned=0", "dlv.drop.inactive=0", "dlv.drop.no_slot=0",
        "dlv.drop.no_ticket=0", "dlv.drop.registry=0", "dlv.drop.pack=0", "dlv.drop.write=0",
        "dlv.drop.stale=0", "dlv.drop.expired=0", "dlv.drop.foreign=0", "dlv.drop.denied=0",
        "dlv.miss.frame=0", "dlv.miss.scope=0", "dlv.full.small=0", "dlv.full.medium=0",
        "dlv.full.large=0", "hook.errno.11=0", "hook.errno.13=0", "hook.errno.90=0",
        "hook.errno.107=0", "hook.errno.other=0", "online.seats=unknown", "online.rooms=unknown",
        "online.searching=unknown", "online.partition=unknown", "online.age_s=none",
        "online.eden=unknown", "online.switch=unknown",
    ];
    assert_eq!(block(&snapshot), expected.join("\n") + "\n");
    // No service: the token is none and the route is none.
    let none = Taps::new().snapshot(Live { service: "", selected: "", route: Route::None, park: Park::None, now_ms: 0 });
    assert!(block(&none).contains("\nservice=none\nselected=none\nroute=none\n"));
}

#[test]
fn each_key_changes_independently() {
    type Case = (&'static str, fn(&Taps), &'static [&'static str]);
    let cases: [Case; 18] = [
        ("visit", |t| t.visit(Visit::Requested), &["focus", "visit", "visit.gen"]),
        ("cause", |t| t.cause(Some(Cause::Busy)), &["cause", "cause.gen"]),
        ("unknown cause", |t| t.cause(None), &["cause", "cause.gen"]),
        ("close", |t| t.closed(ErrorKind::TimedOut), &["close.kind"]),
        ("send error", |t| t.send_error(ErrorKind::WriteZero), &["fwd.send_error", "fwd.send_error.kind"]),
        ("peers", |t| t.peers(3), &["peers"]),
        ("worker", |t| t.worker_removed(), &["worker", "worker.removed"]),
        ("delivered", |t| t.forwarded(Offer::Delivered), &["fwd.delivered"]),
        ("retried", |t| t.forwarded(Offer::Retry), &["fwd.retried"]),
        ("a drop", |t| t.forwarded(Offer::Refused(Refusal::Expired)), &["fwd.drop.expired"]),
        ("no key", |t| t.forwarded(Offer::Refused(Refusal::Poisoned)), &[]),
        ("handed to the game", |t| t.delivery(Offer::Delivered), &["dlv.delivered"]),
        ("delivery retried", |t| t.delivery(Offer::Retry), &["dlv.retried"]),
        ("frame not accepted", |t| t.missed_frame(), &["dlv.miss.frame"]),
        ("not this visit", |t| t.missed_scope(), &["dlv.miss.scope"]),
        ("queue class full", |t| t.queue_full(1), &["dlv.full.medium"]),
        ("hook refusal", |t| t.hook_refused(13), &["hook.errno.13"]),
        ("hook refusal, unlisted errno", |t| t.hook_refused(22), &["hook.errno.other"]),
    ];
    for (label, tap, keys) in cases {
        let taps = Taps::new();
        let before = taps.snapshot(live());
        tap(&taps);
        let after = taps.snapshot(live());
        assert_eq!(changed(&before, &after), keys, "{label}");
    }
    // The drop keys follow the reasons they are named for.
    for (reason, name) in [
        (Refusal::NotReady, "not_ready"), (Refusal::Inactive, "inactive"), (Refusal::NoSlot, "no_slot"),
        (Refusal::NoTicket, "no_ticket"), (Refusal::Registry, "registry"), (Refusal::Foreign, "foreign"),
        (Refusal::Denied, "denied"), (Refusal::Expired, "expired"),
    ] {
        let taps = Taps::new();
        let before = taps.snapshot(live());
        taps.forwarded(Offer::Refused(reason));
        assert_eq!(changed(&before, &taps.snapshot(live())), [format!("fwd.drop.{name}")]);
    }
    // Relay to game: every reason of the block has its key, named as the reason is.
    for (reason, name) in Refusal::ALL.iter().zip(DELIVERY_NAMES) {
        assert_eq!(Snake(reason).to_string(), name);
        let taps = Taps::new();
        let before = taps.snapshot(live());
        taps.delivery(Offer::Refused(*reason));
        assert_eq!(changed(&before, &taps.snapshot(live())), [format!("dlv.drop.{name}")]);
    }
    // The queue classes are the outbox's, and a size picks the smallest that holds it.
    for (len, name) in [(0, "small"), (128, "small"), (129, "medium"), (1472, "medium"), (1473, "large"),
                        (usize::MAX, "large")] {
        let taps = Taps::new();
        let before = taps.snapshot(live());
        taps.queue_full(crate::outbox::class(len));
        assert_eq!(changed(&before, &taps.snapshot(live())), [format!("dlv.full.{name}")], "{len}");
    }
    // The hook's own errno values, and one key for the rest.
    for (errno, name) in [(11, "11"), (13, "13"), (90, "90"), (107, "107"), (5, "other"), (-1, "other")] {
        let taps = Taps::new();
        let before = taps.snapshot(live());
        taps.hook_refused(errno);
        assert_eq!(changed(&before, &taps.snapshot(live())), [format!("hook.errno.{name}")]);
    }
    // A relay DATA frame is known by its header, whatever its version.
    assert!(crate::relay::data_header(b"SN\x02\x06") && crate::relay::data_header(b"SN\x03\x06rest"));
    for other in [&b"SN\x02\x05"[..], b"SN\x02", b"XN\x02\x06", b""] {
        assert!(!crate::relay::data_header(other));
    }
    // The six reasons with no key change nothing.
    let hidden = Refusal::ALL.iter().filter(|reason| drop_slot(**reason).is_none()).count();
    assert_eq!(hidden, 6);
    // What the worker reads itself.
    let taps = Taps::new();
    let before = taps.snapshot(live());
    let relay = taps.snapshot(Live { service: "opensmash-mock", route: Route::Relay, park: Park::Running, ..live() });
    assert_eq!(changed(&before, &relay), ["service", "route", "park"]);
    // The choice changes on its own (Rulings 1319, 1321): chosen, not in charge yet.
    let chosen = taps.snapshot(Live { selected: "pando", ..live() });
    assert_eq!(changed(&before, &chosen), ["selected"]);
    taps.peers(1000);
    assert_eq!(value(&block(&taps.snapshot(live())), "peers"), "255");
}

#[test]
fn the_visit_generation_counts_changes_of_the_value_and_an_entry_restores_the_worker() {
    let taps = Taps::new();
    for (next, generation) in [
        (Visit::Requested, 1), (Visit::Requested, 1), (Visit::Admitted, 2), (Visit::Entered, 3),
        (Visit::Entered, 3), (Visit::Parked, 4), (Visit::Closed, 5), (Visit::Requested, 6),
    ] {
        taps.visit(next);
        let text = block(&taps.snapshot(live()));
        assert_eq!((value(&text, "visit"), value(&text, "visit.gen")), (next.name().to_owned(), generation.to_string()));
        assert_eq!(value(&text, "focus"), next.name());
    }
    taps.worker_removed();
    taps.worker_removed();
    let text = block(&taps.snapshot(live()));
    assert_eq!((value(&text, "worker").as_str(), value(&text, "worker.removed").as_str()), ("removed", "2"));
    taps.visit(Visit::Entered);
    let text = block(&taps.snapshot(live()));
    assert_eq!((value(&text, "worker").as_str(), value(&text, "worker.removed").as_str()), ("present", "2"));
    // The title's worker coming back is not observed anywhere.
    assert_eq!(value(&text, "worker.rebuilt"), "0");
}

#[test]
fn a_cause_is_kept_until_the_next_one_and_counted_each_time() {
    let taps = Taps::new();
    taps.cause(Some(Cause::NoAccount));
    taps.cause(Some(Cause::NoAccount));
    let text = block(&taps.snapshot(live()));
    assert_eq!((value(&text, "cause").as_str(), value(&text, "cause.gen").as_str()), ("no_account", "2"));
    taps.cause(None);
    let text = block(&taps.snapshot(live()));
    assert_eq!((value(&text, "cause").as_str(), value(&text, "cause.gen").as_str()), ("unknown", "3"));
}

#[test]
fn an_unlisted_error_kind_is_other() {
    let taps = Taps::new();
    taps.closed(ErrorKind::OutOfMemory);
    taps.send_error(ErrorKind::AddrInUse);
    let text = block(&taps.snapshot(live()));
    assert_eq!(value(&text, "close.kind"), "other");
    assert_eq!(value(&text, "fwd.send_error.kind"), "other");
    assert_eq!(value(&text, "fwd.send_error"), "1");
    taps.closed(ErrorKind::BrokenPipe);
    assert_eq!(value(&block(&taps.snapshot(live())), "close.kind"), "broken_pipe");
}

#[test]
fn the_counts_mirror_hands_every_outcome_to_the_taps_without_changing_the_counts() {
    static MIRRORED: Taps = Taps::new();
    fn mirror(offer: Offer, _: usize) {
        MIRRORED.forwarded(offer);
    }
    let _: fn(Offer, usize) = forwarded;
    let counts = crate::outbox::Counts::mirrored(mirror);
    for offer in [Offer::Delivered, Offer::Retry, Offer::Retry, Offer::Refused(Refusal::Foreign),
                  Offer::Refused(Refusal::Pack)] {
        counts.record(offer);
    }
    let text = block(&MIRRORED.snapshot(live()));
    assert_eq!(value(&text, "fwd.delivered"), "1");
    assert_eq!(value(&text, "fwd.retried"), "2");
    assert_eq!(value(&text, "fwd.drop.foreign"), "1");
    // The relay to game counts have their own mirror and their own keys.
    let _: fn(Offer, usize) = delivered;
    let (delivered, retried, refused) = counts.take();
    assert_eq!((delivered, retried, refused[Refusal::Foreign as usize], refused[Refusal::Pack as usize]), (1, 2, 1, 1));
}

fn publish(publisher: &mut Publisher, taps: &Taps, now: u64, sent: bool) -> Option<String> {
    let mut out = [0u8; MAX_PAYLOAD];
    let mut attempted = None;
    let counted = publisher.service(taps.snapshot(live()), now, &mut out, |bytes| {
        attempted = Some(String::from_utf8(bytes.to_vec()).unwrap());
        sent
    });
    assert_eq!(counted, None);
    attempted
}

#[test]
fn a_changed_block_is_published_at_most_every_interval_and_a_dropped_one_retries() {
    let (mut publisher, taps) = (Publisher::default(), Taps::new());
    let rev = |text: &Option<String>| value(text.as_deref().unwrap(), "rev");
    // The first block goes out at once, as revision 1.
    assert_eq!(rev(&publish(&mut publisher, &taps, 0, true)), "1");
    // Unchanged values publish nothing; a change waits for the interval.
    assert_eq!(publish(&mut publisher, &taps, 100, true), None);
    taps.visit(Visit::Requested);
    assert_eq!(publish(&mut publisher, &taps, 100, true), None);
    assert_eq!(publish(&mut publisher, &taps, INTERVAL_MS - 1, true), None);
    assert_eq!(rev(&publish(&mut publisher, &taps, INTERVAL_MS, true)), "2");
    assert_eq!(publish(&mut publisher, &taps, 5 * INTERVAL_MS, true), None);
    // A publish the bridge drops is not settled: the same revision retries on the next interval.
    taps.peers(2);
    let dropped = publish(&mut publisher, &taps, 6 * INTERVAL_MS, false);
    assert_eq!(rev(&dropped), "3");
    assert_eq!(publish(&mut publisher, &taps, 6 * INTERVAL_MS + 100, true), None);
    let retried = publish(&mut publisher, &taps, 7 * INTERVAL_MS, true);
    assert_eq!(retried, dropped);
    assert_eq!(publish(&mut publisher, &taps, 9 * INTERVAL_MS, true), None);
    // A change back to an earlier value is still a change from the last block.
    taps.peers(0);
    assert_eq!(rev(&publish(&mut publisher, &taps, 10 * INTERVAL_MS, true)), "4");
}

#[test]
fn a_block_that_does_not_fit_publishes_nothing_and_is_counted() {
    let (mut publisher, taps) = (Publisher::default(), Taps::new());
    let snapshot = taps.snapshot(live());
    let mut small = [0u8; 100];
    assert_eq!(publisher.service(snapshot, 0, &mut small, |_| panic!("sent a cut block")), Some(1));
    // Not before the interval, and the same block is tried again after it.
    assert_eq!(publisher.service(snapshot, INTERVAL_MS - 1, &mut small, |_| panic!("sent a cut block")), None);
    assert_eq!(publisher.service(snapshot, INTERVAL_MS, &mut small, |_| panic!("sent a cut block")), Some(2));
    // Nothing was cut into a smaller block: the buffer never holds a partial line either.
    assert_eq!(encode(&mut small, 1, &snapshot), None);
    // With room, the first revision still goes out.
    let rev = publish(&mut publisher, &taps, 3 * INTERVAL_MS, true).unwrap();
    assert_eq!(value(&rev, "rev"), "1");
}

fn online(taps: &Taps, now: u64) -> [String; 5] {
    let text = block(&taps.snapshot(Live { now_ms: now, ..live() }));
    ["seats", "rooms", "searching", "partition", "age_s"].map(|key| value(&text, &format!("online.{key}")))
}

#[test]
fn the_relay_counts_are_the_newest_pong_and_unknown_without_one() {
    let taps = Taps::new();
    let unknown = ["unknown", "unknown", "unknown", "unknown", "none"];
    assert_eq!(online(&taps, 0), unknown);
    assert_eq!(taps.online_shown(0), None);
    // The short PONG has no second pair: it stays unknown, zero is a count.
    taps.online(2, 0, None, 1_000);
    assert_eq!(online(&taps, 1_000), ["2", "0", "unknown", "unknown", "0"]);
    assert_eq!(taps.online_shown(1_000), Some(Online { seats: 2, rooms: 0 }));
    taps.online(u16::MAX, 7, Some((1, 2)), 1_500);
    assert_eq!(online(&taps, 1_500), ["65535", "7", "1", "2", "0"]);
    // The age counts whole seconds from acceptance of a PONG;
    // the same counts in a new PONG start it again.
    assert_eq!(online(&taps, 4_499)[4], "2");
    taps.online(u16::MAX, 7, Some((1, 2)), 4_600);
    assert_eq!(online(&taps, 4_600)[4], "0");
    // At the relay's lease the counts are still shown; past it they are withdrawn, for the banner too.
    assert_eq!(online(&taps, 4_600 + ONLINE_MAX_AGE_MS)[4], "10");
    assert_eq!(online(&taps, 4_601 + ONLINE_MAX_AGE_MS), unknown);
    assert_eq!(taps.online_shown(4_601 + ONLINE_MAX_AGE_MS), None);
    // A new request and the end of a visit drop the counts; an admission and an entry keep them.
    for (visit, kept) in [(Visit::Admitted, true), (Visit::Entered, true), (Visit::Requested, false),
                          (Visit::Parked, false), (Visit::Closed, false)] {
        taps.online(3, 1, Some((0, 3)), 50_000);
        taps.visit(visit);
        assert_eq!(taps.online_shown(50_000).is_some(), kept, "{visit:?}");
        let shown = online(&taps, 50_000);
        assert_eq!(shown != unknown, kept, "{visit:?}");
    }
    // The banner shows the counts every other period, and never without them.
    let count = Online { seats: 12, rooms: 3 };
    for (now, shown) in [(0, false), (ONLINE_BANNER_MS - 1, false), (ONLINE_BANNER_MS, true),
                         (2 * ONLINE_BANNER_MS - 1, true), (2 * ONLINE_BANNER_MS, false)] {
        assert_eq!(banner_turn(None, Some(count), now), if shown { Turn::Count(count) } else { Turn::Label }, "{now}");
        assert_eq!(banner_turn(None, None, now), Turn::Label);
    }
}

#[test]
fn autos_region_takes_the_middle_turn_and_only_while_the_counts_are_known() {
    let count = Online { seats: 12, rooms: 3 };
    let region = AutoRegion::new(1).unwrap();
    // Name, region, counts: three seconds each, then again.
    for (period, turn) in [(0, Turn::Label), (1, Turn::Region(region)), (2, Turn::Count(count)),
                           (3, Turn::Label), (4, Turn::Region(region)), (5, Turn::Count(count))] {
        for now in [period * ONLINE_BANNER_MS, (period + 1) * ONLINE_BANNER_MS - 1] {
            assert_eq!(banner_turn(Some(region), Some(count), now), turn, "{now}");
            // A lobby that is not answering shows its name alone.
            assert_eq!(banner_turn(Some(region), None, now), Turn::Label, "{now}");
        }
    }
}

#[test]
fn autos_region_words_follow_the_region_rows_and_fit_the_banner() {
    use crate::relay::official::{Choice, Region};
    for (index, region) in Region::ALL.into_iter().enumerate() {
        let auto = AutoRegion::new(index).unwrap();
        assert_eq!(Choice::Fixed(region).label(), format!("Region: {}", auto.name()));
        assert_eq!(auto.banner(), format!("Auto: {}", auto.name()));
        assert!(auto.banner().len() <= crate::dashboard_layout::BANNER_BYTES);
        assert_eq!(auto.row(), format!("{} ({})", Choice::Auto.label(), auto.name()));
        // The log word is the lobby's own prefix.
        assert!(region.endpoint().0.starts_with(&format!("{}.", auto.class().split('-').next().unwrap())));
        assert_eq!(AutoRegion::from_code(auto.code()), Some(auto));
    }
    assert_eq!((AutoRegion::new(3), AutoRegion::from_code(0), AutoRegion::from_code(4)), (None, None, None));
}

#[test]
fn the_tap_holds_autos_newest_region_and_a_region_picked_by_hand_clears_it() {
    let taps = Taps::new();
    assert_eq!(taps.auto_shown(), None);
    for index in [1, 0, 2] {
        taps.auto_region(AutoRegion::new(index));
        assert_eq!(taps.auto_shown(), AutoRegion::new(index));
    }
    use crate::relay::official::Choice;
    taps.region_setting(Choice::Auto);
    assert_eq!(taps.auto_shown(), AutoRegion::new(2));
    // Cycle back to Auto without connecting. No successful lookup is needed to clear it.
    let mut setting = Choice::Auto;
    for _ in 0..4 {
        setting = setting.next();
        taps.region_setting(setting);
        assert_eq!(taps.auto_shown(), None);
    }
    assert!(setting == Choice::Auto);
}

#[test]
fn a_delayed_poll_cannot_restart_the_pong_clock_or_mix_two_replies() {
    let taps = Taps::new();
    let unknown = ["unknown", "unknown", "unknown", "unknown", "none"];
    let start = (1 << 31) - 500;
    taps.online(5, 0, Some((1, 4)), start);
    assert_eq!(online(&taps, start + 1_000), ["5", "0", "1", "4", "1"]);
    assert_eq!(taps.online_shown(start + 10_001), None);
    assert_eq!(online(&taps, start + 10_001), unknown);

    taps.online(6, 1, Some((2, 3)), start + 12_000);
    let first = taps.online.load(Relaxed);
    taps.online(9, 2, Some((3, 7)), start + 13_000);
    // Stop a publication between the two stores. No fields from different PONGs.
    let second = taps.online.swap(first, Relaxed);
    assert_eq!(online(&taps, start + 13_000), unknown);
    taps.online.store(second, Relaxed);
    assert_eq!(online(&taps, start + 13_000), ["9", "2", "3", "7", "0"]);
    // An official room lease ends without a Quickplay Visit::Closed.
    taps.withdraw_online();
    assert_eq!(online(&taps, start + 13_001), unknown);
    assert_eq!(taps.online_shown(start + 13_001), None);
    taps.online(1, 0, None, start + 13_002);
    assert_eq!(online(&taps, start + 13_002), ["1", "0", "unknown", "unknown", "0"]);
}

#[test]
fn the_longest_block_fits_the_cap_exactly_as_far_as_needed() {
    let length = |snapshot: &Snapshot| {
        let mut out = [0u8; MAX_PAYLOAD];
        encode(&mut out, u64::MAX, snapshot).unwrap()
    };
    let mut worst = Snapshot {
        service: "abcdefghijklmnopqrstuvwx", selected: "abcdefghijklmnopqrstuvwx", route: Route::None, visit: Visit::None, visit_gen: u64::MAX,
        cause: 0, cause_gen: u64::MAX, close_kind: 0, delivered: u64::MAX, retried: u64::MAX,
        drops: [u64::MAX; DROPS], send_error: u64::MAX, send_error_kind: 0, peers: u8::MAX,
        park: Park::None, worker: Worker::Present, worker_removed: u64::MAX, worker_rebuilt: u64::MAX,
        dlv_delivered: u64::MAX, dlv_retried: u64::MAX, dlv_drops: [u64::MAX; REASONS],
        miss_frame: u64::MAX, miss_scope: u64::MAX, queue_full: [u64::MAX; 3], hook_errno: [u64::MAX; 5],
        wide: [u64::MAX; WIDE], lease_end: 0, lease_end_gen: 0, online: None, online_v3: None, online_age_s: None, pando: None,
    };
    // The words for a missing count are longer than any count.
    for known in [Snapshot { online: Some((u16::MAX, u16::MAX)), ..worst },
                  Snapshot { online_v3: Some((u16::MAX, u16::MAX)), ..worst },
                  Snapshot { online_age_s: Some(u8::MAX), ..worst }] {
        assert!(length(&known) < length(&worst));
    }
    // Every field's length adds, so the longest choice of each gives the longest block.
    for cause in 0..=UNKNOWN_CAUSE {
        if length(&Snapshot { cause, ..worst }) > length(&worst) { worst = Snapshot { cause, ..worst }; }
    }
    for kind in 0..=KINDS.len() as u8 {
        if length(&Snapshot { close_kind: kind, ..worst }) > length(&worst) { worst = Snapshot { close_kind: kind, ..worst }; }
        if length(&Snapshot { send_error_kind: kind, ..worst }) > length(&worst) { worst = Snapshot { send_error_kind: kind, ..worst }; }
    }
    for route in Route::ALL {
        if length(&Snapshot { route: *route, ..worst }) > length(&worst) { worst = Snapshot { route: *route, ..worst }; }
    }
    for visit in Visit::ALL {
        if length(&Snapshot { visit: *visit, ..worst }) > length(&worst) { worst = Snapshot { visit: *visit, ..worst }; }
    }
    for park in Park::ALL {
        if length(&Snapshot { park: *park, ..worst }) > length(&worst) { worst = Snapshot { park: *park, ..worst }; }
    }
    for state in Worker::ALL {
        if length(&Snapshot { worker: *state, ..worst }) > length(&worst) { worst = Snapshot { worker: *state, ..worst }; }
    }
    let longest = length(&worst);
    assert_eq!(longest, 1908);
    assert!(longest <= MAX_PAYLOAD && MAX_PAYLOAD - longest < 16);
    // ssc.mode/1 keeps 512; the bridge takes up to 2048.
    const { assert!(MAX_PAYLOAD > 512 && MAX_PAYLOAD < 2048) };
}

#[test]
fn the_names_in_the_code_are_exactly_the_names_in_the_doc() {
    let text = |snapshot: Snapshot| block(&snapshot);
    let base = Taps::new().snapshot(live());
    assert_eq!(variants(|code| Snapshot { visit: Visit::from_code(code), ..base }, "visit", Visit::ALL.len()),
               listed("visit"));
    assert_eq!(Visit::ALL.iter().map(|visit| visit.name().to_owned()).collect::<BTreeSet<_>>(), listed("visit"));
    assert_eq!(Park::ALL.iter().map(|park| park.name().to_owned()).collect::<BTreeSet<_>>(), listed("park"));
    assert_eq!(Route::ALL.iter().map(|route| route.name().to_owned()).collect::<BTreeSet<_>>(), listed("route"));
    assert_eq!(Worker::ALL.iter().map(|state| state.name().to_owned()).collect::<BTreeSet<_>>(), listed("worker"));
    // `from_code` reads back every visit and worker value in order.
    for (code, visit) in Visit::ALL.iter().enumerate() {
        assert_eq!(Visit::from_code(code as u8), *visit);
    }
    for (code, state) in Worker::ALL.iter().enumerate() {
        assert_eq!(Worker::from_code(code as u8), *state);
    }
    // Causes: none, the variant names in snake_case, and unknown.
    let causes = variants(|code| Snapshot { cause: code, ..base }, "cause", usize::from(UNKNOWN_CAUSE) + 1);
    assert_eq!(causes, listed("cause"));
    assert_eq!(causes.len(), Cause::ALL.len() + 2);
    for name in &causes {
        assert!(!name.is_empty() && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'), "{name}");
        assert!(!name.starts_with('_') && !name.ends_with('_') && !name.contains("__"), "{name}");
    }
    // Error kinds: none and the fixed list, for the close and for the send error.
    let closes = variants(|code| Snapshot { close_kind: code, ..base }, "close.kind", KINDS.len() + 1);
    let sends = variants(|code| Snapshot { send_error_kind: code, ..base }, "fwd.send_error.kind", KINDS.len() + 1);
    assert_eq!(closes, listed("kind"));
    assert_eq!(sends, listed("kind"));
    assert_eq!(closes.len(), KINDS.len() + 1);
    // Every key the block can emit is described in the doc.
    for (key, _) in pairs(&text(base)) {
        assert!(DOC.contains(&format!("`{key}`")), "{key}");
    }
}

fn relay(now_ms: u64) -> Live {
    Live { service: "opensmash-official", selected: "opensmash-official", route: Route::Relay, park: Park::None, now_ms }
}

fn journal_lines(journal: &mut Journal, taps: &Taps, live: Live) -> Vec<String> {
    let mut lines = Vec::new();
    journal.service(&taps.snapshot(live), live.now_ms, |line| lines.push(line.to_owned()));
    lines
}

#[test]
fn the_journal_writes_each_changed_decision_once_and_nothing_for_an_unchanged_turn() {
    let (mut journal, taps) = (Journal::default(), Taps::new());
    // The first snapshot is the baseline: the boot state is not a decision.
    assert!(journal_lines(&mut journal, &taps, relay(0)).is_empty());
    assert!(journal_lines(&mut journal, &taps, relay(10)).is_empty());
    taps.visit(Visit::Requested);
    assert_eq!(journal_lines(&mut journal, &taps, relay(20)), ["net visit=requested service=opensmash-official route=relay"]);
    taps.cause(Some(Cause::Busy));
    assert_eq!(journal_lines(&mut journal, &taps, relay(30)), ["net cause=busy"]);
    taps.closed(ErrorKind::TimedOut);
    assert_eq!(journal_lines(&mut journal, &taps, relay(40)), ["net closed kind=timed_out"]);
    taps.worker_removed();
    assert_eq!(journal_lines(&mut journal, &taps, relay(50)), ["net worker=removed removed=1"]);
    // The reader's own fixed words become a class; the same reason twice is two lines.
    for (reason, name) in [
        ("Visit ended", "visit_ended"), ("Lease expired", "lease_expired"),
        ("Admission timed out", "admission_timed_out"), ("Admission timed out", "admission_timed_out"),
        ("Lease ended", "lease_ended"), ("Regional socket unavailable", "no_socket"),
        ("Regional receive failed", "receive_failed"), ("anything else", "other"),
    ] {
        taps.lease_ended(reason);
        assert_eq!(journal_lines(&mut journal, &taps, relay(55)), [format!("net lease end reason={name}")]);
    }
    // A peer count before the admission is a line, not a link.
    taps.peers(2);
    assert_eq!(journal_lines(&mut journal, &taps, relay(60)), ["net peers=2"]);
    let parked = Live { park: Park::Running, ..relay(70) };
    assert_eq!(journal_lines(&mut journal, &taps, parked), ["net park=running"]);
    assert!(journal_lines(&mut journal, &taps, parked).is_empty());
    // The route's service is part of the visit line; no service is the word none.
    let none = Live { service: "", selected: "", route: Route::None, park: Park::Running, now_ms: 80 };
    assert_eq!(journal_lines(&mut journal, &taps, none), ["net visit=requested service=none route=none"]);
}

#[test]
fn a_peer_link_writes_its_first_datagram_each_way_then_counters_every_period_and_at_its_end() {
    let (mut journal, taps) = (Journal::default(), Taps::new());
    assert!(journal_lines(&mut journal, &taps, relay(0)).is_empty());
    taps.visit(Visit::Admitted);
    assert_eq!(journal_lines(&mut journal, &taps, relay(500)), ["net visit=admitted service=opensmash-official route=relay"]);
    // The official relay announces no roster: the first datagram starts the link.
    taps.forwarded(Offer::Delivered);
    assert_eq!(journal_lines(&mut journal, &taps, relay(1_000)), ["net first out after_ms=0"]);
    taps.delivery(Offer::Delivered);
    assert_eq!(journal_lines(&mut journal, &taps, relay(1_500)), ["net first in after_ms=500"]);
    taps.forwarded(Offer::Refused(Refusal::Denied));
    taps.hook_refused(13);
    taps.missed_frame();
    taps.delivery(Offer::Refused(Refusal::Inactive));
    taps.queue_full(2);
    taps.send_error(ErrorKind::WouldBlock);
    assert!(journal_lines(&mut journal, &taps, relay(1_000 + journal::COUNTERS_MS - 1)).is_empty());
    assert_eq!(journal_lines(&mut journal, &taps, relay(1_000 + journal::COUNTERS_MS)), [
        "net link live s=5 out=1 out.retry=0 in=1 in.retry=0 send_error=1 kind=would_block \
         out.drop[denied=1] in.drop[inactive=1] in.miss[frame=1] in.full[large=1] hook.errno[13=1]",
    ]);
    // A quiet link writes nothing until it ends; the end line has the whole link's counts.
    assert!(journal_lines(&mut journal, &taps, relay(1_000 + 2 * journal::COUNTERS_MS)).is_empty());
    taps.visit(Visit::Closed);
    assert_eq!(journal_lines(&mut journal, &taps, relay(12_000)), [
        "net visit=closed service=opensmash-official route=relay",
        "net link end s=11 out=1 out.retry=0 in=1 in.retry=0 send_error=1 kind=would_block \
         out.drop[denied=1] in.drop[inactive=1] in.miss[frame=1] in.full[large=1] hook.errno[13=1]",
    ]);
    // The next visit's link counts from its own start, and a peer count starts one too.
    taps.visit(Visit::Entered);
    taps.peers(1);
    assert_eq!(journal_lines(&mut journal, &taps, relay(20_000)),
               ["net visit=entered service=opensmash-official route=relay", "net peers=1"]);
    // A visit on the title's own stack has no link.
    taps.forwarded(Offer::Retry);
    let native = Live { now_ms: 21_000, ..live() };
    assert_eq!(journal_lines(&mut journal, &taps, native), [
        "net visit=entered service=nintendo route=native",
        "net link end s=1 out=0 out.retry=1 in=0 in.retry=0",
    ]);
    taps.forwarded(Offer::Delivered);
    assert!(journal_lines(&mut journal, &taps, Live { now_ms: 40_000, ..live() }).is_empty());
}

#[test]
fn an_admission_past_a_removed_address_rule_is_one_line_per_period() {
    assert_eq!(Wide::ALL.iter().map(|kind| kind.name()).collect::<Vec<_>>(), WIDE_NAMES);
    for (slot, kind) in Wide::ALL.iter().enumerate() {
        assert_eq!(*kind as usize, slot);
    }
    let _: fn(Wide) = widened;
    let (mut journal, taps) = (Journal::default(), Taps::new());
    taps.widened(Wide::Host);
    // Counts from before the first snapshot are not reported.
    assert!(journal_lines(&mut journal, &taps, relay(0)).is_empty());
    for _ in 0..3 {
        taps.widened(Wide::Send);
    }
    assert_eq!(journal_lines(&mut journal, &taps, relay(100)), ["net admitted outside[send=3]"]);
    taps.widened(Wide::Send);
    taps.widened(Wide::Station);
    assert!(journal_lines(&mut journal, &taps, relay(100 + journal::COUNTERS_MS - 1)).is_empty());
    assert_eq!(journal_lines(&mut journal, &taps, relay(100 + journal::COUNTERS_MS)),
               ["net admitted outside[send=1,station=1]"]);
    // The block of the bridge does not carry these counts.
    assert_eq!(changed(&Taps::new().snapshot(live()), &taps.snapshot(live())), Vec::<String>::new());
}

#[test]
fn a_journal_line_is_cut_at_its_cap_and_holds_no_address_or_name() {
    let mut journal = Journal::default();
    let zero = Taps::new().snapshot(relay(0));
    journal.service(&zero, 0, |_| panic!("a line for the baseline"));
    let worst = Snapshot {
        visit: Visit::Admitted, visit_gen: 1, cause: UNKNOWN_CAUSE, cause_gen: 1, close_kind: 1,
        delivered: u64::MAX, retried: u64::MAX, drops: [u64::MAX; DROPS], send_error: u64::MAX,
        send_error_kind: 1, peers: u8::MAX, worker: Worker::Removed, worker_removed: u64::MAX,
        dlv_delivered: u64::MAX, dlv_retried: u64::MAX, dlv_drops: [u64::MAX; REASONS],
        miss_frame: u64::MAX, miss_scope: u64::MAX, queue_full: [u64::MAX; 3], hook_errno: [u64::MAX; 5],
        wide: [u64::MAX; WIDE], ..zero
    };
    let mut lines = Vec::new();
    journal.service(&worst, journal::COUNTERS_MS, |line| lines.push(line.to_owned()));
    journal.service(&Snapshot { visit: Visit::Closed, visit_gen: 2, ..worst }, 2 * journal::COUNTERS_MS,
                    |line| lines.push(line.to_owned()));
    assert!(lines.iter().any(|line| line.starts_with("net link end ")));
    assert!(lines.iter().any(|line| line.len() == journal::LINE_MAX));
    for line in &lines {
        assert!(line.starts_with("net ") && line.len() <= journal::LINE_MAX, "{line}");
        // events.log cuts at 512 bytes with its stamp.
        assert!(line.len() + 64 <= 512);
        assert!(line.bytes().all(|b| b.is_ascii_graphic() || b == b' '), "{line}");
        assert!(!line.split(' ').any(|word| word.parse::<std::net::Ipv4Addr>().is_ok()), "{line}");
    }
}

extern "C" fn register(name: *const u8, len: u32, schema: u32, version: u32) -> i32 {
    let name = unsafe { std::slice::from_raw_parts(name, len as usize) };
    assert_eq!((name, schema, version), (NAME, 17, 1));
    9
}

extern "C" fn publish_block(handle: i32, _: *const u8, _: u32) -> i32 {
    assert_eq!(handle, 9);
    0
}

#[test]
fn the_block_registers_under_its_own_name_and_schema() {
    assert_eq!((NAME, SCHEMA_ID, VERSION), (&b"ssc.net"[..], 17, 1));
    let header = Header {
        magic: u32::from_le_bytes(*b"BRST"), abi: 1, size: core::mem::size_of::<Api>() as u32,
        readers: 1, max_payload: 2048, max_providers: 8,
    };
    let api = Api { header, register: Some(register), publish: Some(publish_block), event: Some(publish_block) };
    let registered = Registered::register(&api, NAME, SCHEMA_ID, VERSION).unwrap();
    assert!(registered.send(b"x"));
}

#[test]
fn file_service_token_never_goes_to_the_journal() {
    let (mut journal, taps) = (Journal::default(), Taps::new());
    assert!(journal_lines(&mut journal, &taps, live()).is_empty());
    taps.visit(Visit::Requested);
    let file = Live { service: "fixture-alias", ..relay(10) };
    assert_eq!(journal_lines(&mut journal, &taps, file), ["net visit=requested service=file route=relay"]);
}

fn all_arrival_lines(arrivals: &arrivals::Arrivals, shown: &mut arrivals::Shown, now_ms: u64) -> Vec<String> {
    let mut lines = Vec::new();
    arrivals.report(shown, now_ms, |line| lines.push(line.to_owned()));
    lines
}

/// Without the per-peer length lines and the quiet-socket line, which have their own test.
fn arrival_lines(arrivals: &arrivals::Arrivals, shown: &mut arrivals::Shown, now_ms: u64) -> Vec<String> {
    let mut lines = all_arrival_lines(arrivals, shown, now_ms);
    lines.retain(|line| !line.starts_with("net sizes") && !line.starts_with("net sock quiet"));
    lines
}

#[test]
fn sent_and_delivered_datagrams_are_counted_by_length_per_peer_and_a_quiet_socket_or_kept_close_is_named() {
    let a = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    let peer = std::net::Ipv4Addr::new(10, 13, 7, 41);
    let mut frame = vec![0x32, 0xAB, 0x98, 0x64];
    frame.resize(200, 7);
    a.begin();
    a.opened(true);
    a.bound(3, 40_123, false);
    a.arrival(peer, 40_123, &frame[..20]);
    a.arrival(peer, 40_123, &frame);
    a.arrival(peer, 40_123, &[1; 300]);
    a.delivery(peer, &frame[..20], crate::outbox::Offer::Delivered);
    a.delivery(peer, &frame, crate::outbox::Offer::Delivered);
    a.delivery(peer, &[1; 300], crate::outbox::Offer::Delivered);
    a.sent(peer, &frame[..60]);
    a.sent(peer, &frame);
    a.close_kept(2);
    let lines = all_arrival_lines(&a, &mut shown, 1_000);
    assert_eq!(lines, [
        "net sock open=1 native=0 bound=1 implicit=0 closed=0 live=1 bind_port[other=1] close.kept[registry=1]",
        "net arrivals peers=1 out[p1=2] in[p1=3] match=1",
        "net sizes peer=p1 out[64=1,256=1] in[32=1,256=1,512=1] pia[out=2,in=2]",
    ]);
    for line in &lines {
        for secret in ["10.13", "40123", "41"] {
            assert!(!line.contains(secret), "{line}");
        }
    }
    // Nothing arrives for the bound socket: one line once the wait is over, and no second.
    assert!(all_arrival_lines(&a, &mut shown, 1_000 + arrivals::QUIET_MS - 1).is_empty());
    assert_eq!(all_arrival_lines(&a, &mut shown, 1_000 + arrivals::QUIET_MS), ["net sock quiet port=other quiet_s=30 live=1"]);
    assert!(all_arrival_lines(&a, &mut shown, 1_000 + 2 * arrivals::QUIET_MS).is_empty());
    // An arrival starts the wait again.
    a.arrival(peer, 40_123, &frame);
    a.delivery(peer, &frame, crate::outbox::Offer::Delivered);
    assert_eq!(all_arrival_lines(&a, &mut shown, 100_000), [
        "net arrivals peers=1 out[p1=2] in[p1=4] match=1",
        "net sizes peer=p1 out[64=1,256=1] in[32=1,256=2,512=1] pia[out=2,in=3]",
    ]);
    assert_eq!(all_arrival_lines(&a, &mut shown, 100_000 + arrivals::QUIET_MS), ["net sock quiet port=other quiet_s=30 live=1"]);
    a.closed(3, 40_123);
    assert_eq!(all_arrival_lines(&a, &mut shown, 200_000), [
        "net sock open=1 native=0 bound=1 implicit=0 closed=1 live=0 bind_port[other=1] close_port[other=1] close.kept[registry=1]",
    ]);
}

#[test]
fn two_peers_sending_to_a_port_no_socket_holds_are_told_apart_by_ordinal_and_port_class() {
    let arrivals = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    let (first, second) = (std::net::Ipv4Addr::new(10, 13, 7, 41), std::net::Ipv4Addr::new(10, 13, 9, 77));
    let pia = [0x32, 0xAB, 0x98, 0x64, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17];
    arrivals.begin();
    arrivals.opened(true);
    arrivals.opened(false);
    arrivals.bound(0, 40_123, false);
    // Delivered: the game holds that port. It is counted for its peer and nothing else.
    arrivals.arrival(first, 40_123, &pia);
    arrivals.arrival(first, 7701, b"\x09HERE\x0e");
    arrivals.arrival(second, 7701, b"\x09HERE\x0e");
    arrivals.arrival(second, 51_000, &pia);
    arrivals.arrival(second, 7701, &[2, 0, 0]);
    // What the game sent: to the first peer, and to one that has not been heard from.
    arrivals.sent(first, &[0; 40]);
    arrivals.sent(first, &[0; 40]);
    arrivals.sent(std::net::Ipv4Addr::new(10, 13, 200, 5), &[0; 40]);
    let lines = arrival_lines(&arrivals, &mut shown, 1_000);
    assert_eq!(lines, [
        "net sock open=1 native=1 bound=1 implicit=0 closed=0 live=1 bind_port[other=1]",
        "net unbound n=1 peer=p1 port=rollback was=never kind=here size=16 version=14",
        "net unbound n=2 peer=p2 port=rollback was=never kind=here size=16 version=14",
        "net unbound n=3 peer=p2 port=other was=never kind=pia size=128",
        "net unbound n=4 peer=p2 port=rollback was=never kind=rollback size=16",
        "net arrivals peers=3 out[p1=2,p3=1] in[p1=2,p2=3] unbound[p1=1,p2=3] port[rollback=3,other=1] was[never=4] kind[here=2,rollback=1,pia=1] here.version=14",
    ]);
    // No address and no port number reaches a line.
    for line in &lines {
        for secret in ["10.13", "7701", "40123", "51000", "41", "77", "200"] {
            assert!(!line.contains(secret), "{line}");
        }
    }
    // Nothing new: no line. More of the same inside the period: no totals line yet.
    assert!(arrival_lines(&arrivals, &mut shown, 2_000).is_empty());
    arrivals.arrival(first, 7701, b"\x09HERE\x0e");
    assert_eq!(arrival_lines(&arrivals, &mut shown, 3_000), [
        "net unbound n=5 peer=p1 port=rollback was=never kind=here size=16 version=14",
    ]);
    assert_eq!(arrival_lines(&arrivals, &mut shown, 1_000 + arrivals::PERIOD_MS), [
        "net arrivals peers=3 out[p1=2,p3=1] in[p1=3,p2=3] unbound[p1=2,p2=3] port[rollback=4,other=1] was[never=5] kind[here=3,rollback=1,pia=1] here.version=14",
    ]);
}

#[test]
fn a_closed_port_is_named_and_only_the_first_arrivals_of_a_visit_get_a_line_each() {
    let arrivals = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    let peers: Vec<_> = (1..=10).map(|last| std::net::Ipv4Addr::new(10, 13, 0, last)).collect();
    arrivals.begin();
    arrivals.opened(true);
    arrivals.bound(0, 49_200, true);
    arrivals.closed(0, 49_200);
    // A socket that never got a port closes without naming one.
    arrivals.opened(true);
    arrivals.closed(0, 0);
    for round in 0..4 {
        for peer in &peers {
            arrivals.arrival(*peer, 49_200, &[round; 600]);
        }
    }
    arrivals.arrival(peers[0], 60_000, &[]);
    let lines = arrival_lines(&arrivals, &mut shown, 10);
    assert_eq!(lines.len(), 1 + arrivals::FIRSTS + 1);
    assert_eq!(lines[0], "net sock open=2 native=0 bound=0 implicit=1 closed=2 live=0 bind_port[other=1] close_port[other=1]");
    assert_eq!(lines[1], "net unbound n=1 peer=p1 port=other was=closed kind=other size=more");
    assert_eq!(lines[9], "net unbound n=9 peer=more port=other was=closed kind=other size=more");
    assert_eq!(
        lines[17],
        "net arrivals peers=9+ in[p1=5,p2=4,p3=4,p4=4,p5=4,p6=4,p7=4,p8=4,more=8] unbound[p1=5,p2=4,p3=4,p4=4,p5=4,p6=4,p7=4,p8=4,more=8] port[nex=1,other=40] was[closed=40,never=1] kind[empty=1,other=40]",
    );
    // The same port bound again is live: its arrivals are delivered, not listed.
    arrivals.bound(0, 49_200, false);
    arrivals.arrival(peers[0], 49_200, &[1]);
    assert_eq!(arrival_lines(&arrivals, &mut shown, 20_000), [
        "net sock open=2 native=0 bound=1 implicit=1 closed=2 live=1 bind_port[other=2] close_port[other=1]",
        "net arrivals peers=9+ in[p1=6,p2=4,p3=4,p4=4,p5=4,p6=4,p7=4,p8=4,more=8] unbound[p1=5,p2=4,p3=4,p4=4,p5=4,p6=4,p7=4,p8=4,more=8] port[nex=1,other=40] was[closed=40,never=1] kind[empty=1,other=40]",
    ]);
    // The next visit counts from nothing and lists its own first arrivals; the port stays known.
    arrivals.begin();
    arrivals.closed(0, 49_200);
    arrivals.arrival(peers[3], 49_200, &[1]);
    assert_eq!(arrival_lines(&arrivals, &mut shown, 40_000), [
        "net sock open=2 native=0 bound=1 implicit=1 closed=3 live=0 bind_port[other=2] close_port[other=2]",
        "net unbound n=1 peer=p1 port=other was=closed kind=other size=16",
        "net arrivals peers=1 in[p1=1] unbound[p1=1] port[other=1] was[closed=1] kind[other=1]",
    ]);
}

#[test]
fn port_history_outlives_the_live_socket_table() {
    let a = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    a.begin();
    for port in 40_000..40_017 {
        a.bound(0, port, false);
        a.closed(0, port);
    }
    a.begin();
    let peer = std::net::Ipv4Addr::LOCALHOST;
    a.arrival(peer, 40_000, &[]);
    a.arrival(peer, 40_017, &[]);
    let lines = arrival_lines(&a, &mut shown, 100);
    assert!(lines[1].contains("was=closed"));
    assert!(lines[2].contains("was=never"));
}

#[test]
fn a_new_lease_during_a_log_write_cannot_replace_the_previous_visits_lines() {
    let a = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    let peer = std::net::Ipv4Addr::LOCALHOST;
    a.begin();
    a.arrival(peer, 7701, &[1]);
    a.arrival(peer, 7701, &[1]);
    a.sent(peer, &[0; 40]);
    let mut lines = Vec::new();
    a.report(&mut shown, 100, |line| {
        lines.push(line.to_owned());
        if lines.len() == 1 {
            // The reader can start its next visit while the room worker writes the first line.
            a.begin();
            a.arrival(peer, 60_000, &[]);
            a.arrival(peer, 60_000, &[]);
            a.sent(peer, &[0; 40]);
            a.sent(peer, &[0; 40]);
        }
    });
    // The per-peer length line has its own test.
    lines.retain(|line| !line.starts_with("net sizes"));
    assert_eq!(lines.len(), 3);
    assert!(lines[1].contains("port=rollback"));
    assert!(lines[2].contains("port[rollback=2]"));
    assert!(lines[2].contains("out[p1=1] in[p1=2]"));
    let fresh = arrival_lines(&a, &mut shown, 110);
    assert_eq!(fresh.len(), 3);
    assert!(fresh[0].contains("n=1 peer=p1 port=nex"));
    assert!(fresh[1].contains("n=2 peer=p1 port=nex"));
    assert!(fresh[2].contains("port[nex=2]"));
    assert!(fresh[2].contains("out[p1=2] in[p1=2]"));
}

#[test]
fn closing_one_slot_keeps_another_live_and_the_last_port_bit_is_distinct() {
    let a = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    a.begin();
    a.bound(0, u16::MAX, false);
    a.bound(15, u16::MAX, true);
    a.closed(0, u16::MAX);
    let peer = std::net::Ipv4Addr::UNSPECIFIED;
    a.arrival(peer, u16::MAX, &[]);
    a.closed(15, u16::MAX);
    a.arrival(peer, u16::MAX, &[]);
    a.arrival(std::net::Ipv4Addr::BROADCAST, u16::MAX - 1, &[]);
    let lines = arrival_lines(&a, &mut shown, 100);
    assert_eq!(lines.len(), 4);
    assert!(lines[1].contains("n=1 peer=p1 port=other was=closed"));
    assert!(lines[2].contains("n=2 peer=p2 port=other was=never"));
    assert!(lines[3].contains("peers=2 in[p1=2,p2=1] unbound[p1=1,p2=1]"));
}

#[test]
fn both_directions_share_an_ordinal_and_an_outbound_only_change_gets_a_total() {
    let a = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    let peer = std::net::Ipv4Addr::LOCALHOST;
    a.begin();
    a.bound(0, 40_000, false);
    let start = std::sync::Barrier::new(2);
    std::thread::scope(|scope| {
        scope.spawn(|| {
            start.wait();
            a.sent(peer, &[0; 40]);
        });
        start.wait();
        a.arrival(peer, 40_000, &[]);
    });
    assert_eq!(arrival_lines(&a, &mut shown, 0)[1], "net arrivals peers=1 out[p1=1] in[p1=1]");
    a.sent(peer, &[0; 40]);
    assert!(arrival_lines(&a, &mut shown, arrivals::PERIOD_MS - 1).is_empty());
    assert_eq!(arrival_lines(&a, &mut shown, arrivals::PERIOD_MS), [
        "net arrivals peers=1 out[p1=2] in[p1=1]",
    ]);
    a.begin();
    a.sent(std::net::Ipv4Addr::BROADCAST, &[0; 40]);
    assert_eq!(arrival_lines(&a, &mut shown, arrivals::PERIOD_MS + 1), [
        "net arrivals peers=1 out[p1=1]",
    ]);
}

#[test]
fn only_successful_loopback_delivery_adds_inbound_sizes() {
    let a = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    let peer = std::net::Ipv4Addr::LOCALHOST;
    let bytes = [0x32, 0xab, 0x98, 0x64];
    a.begin();
    a.bound(0, 40_123, false);
    // The lease reader saw the bound socket. Nothing reached the game yet.
    a.arrival(peer, 40_123, &bytes);
    let first = all_arrival_lines(&a, &mut shown, 100);
    assert!(first.iter().any(|s| s == "net arrivals peers=1 in[p1=1]"));
    assert!(!first.iter().any(|s| s.starts_with("net sizes")), "{first:?}");
    use crate::outbox::{Offer, Refusal};
    let next = 100 + arrivals::PERIOD_MS;
    for outcome in [Offer::Refused(Refusal::NoTicket), Offer::Refused(Refusal::Expired),
                    Offer::from_loopback_write(Ok(0), 10), Offer::from_loopback_write(Ok(1), 10)] {
        a.delivery(peer, &bytes, outcome);
    }
    assert!(all_arrival_lines(&a, &mut shown, next).is_empty());
    a.delivery(peer, &bytes, Offer::from_loopback_write(Ok(10), 10));
    assert_eq!(all_arrival_lines(&a, &mut shown, next + 1), [
        "net arrivals peers=1 in[p1=1] match=1",
        "net sizes peer=p1 in[32=1] pia[in=1]",
    ]);
    assert!(all_arrival_lines(&a, &mut shown, next + 1 + arrivals::PERIOD_MS).is_empty());
    a.begin();
    a.sent(peer, &[0; 33]);
    assert_eq!(all_arrival_lines(&a, &mut shown, next + 2 + arrivals::PERIOD_MS), [
        "net arrivals peers=1 out[p1=1]",
        "net sizes peer=p1 out[64=1]",
    ]);
}

#[test]
fn quiet_timer_belongs_to_the_bind_even_when_slot_and_port_are_reused() {
    let a = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    a.begin();
    a.bound(2, 40_123, false);
    all_arrival_lines(&a, &mut shown, 0);
    for (turn, port) in [(1, 40_123), (2, 7701)] {
        a.closed(2, 40_123);
        a.bound(2, port, true);
        let lines = all_arrival_lines(&a, &mut shown, turn * arrivals::QUIET_MS);
        assert!(!lines.iter().any(|s| s.starts_with("net sock quiet")));
    }
    assert_eq!(all_arrival_lines(&a, &mut shown, 3 * arrivals::QUIET_MS), [
        "net sock quiet port=rollback quiet_s=30 live=1",
    ]);
}

#[test]
fn stream_reads_are_counted_by_service_and_length_and_match_peers_are_counted_per_totals_line() {
    use crate::outbox::Offer;
    let a = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    a.stream_end(1, false);
    a.stream(2, 40, Some(40));
    a.stream(2, 100, None);
    a.stream(2, 200, Some(300));
    a.stream(3, 1_000, Some(1_000));
    // A stream that is not counted adds nothing.
    a.stream(usize::MAX, 5, Some(5));
    assert_eq!(all_arrival_lines(&a, &mut shown, 1_000), [
        "net stream secure[open=1] secure.out[seg=2,bytes=340] secure.in[seg=1,bytes=1000] secure.out.len[64=1,more=1] secure.in.len[more=1]",
    ]);
    a.stream_end(1, true);
    assert!(all_arrival_lines(&a, &mut shown, 2_000).is_empty());
    assert_eq!(all_arrival_lines(&a, &mut shown, 1_000 + arrivals::PERIOD_MS), [
        "net stream secure[open=1,closed=1] secure.out[seg=2,bytes=340] secure.in[seg=1,bytes=1000] secure.out.len[64=1,more=1] secure.in.len[more=1]",
    ]);
    // Three peers' datagrams reach the game, then only one of them: the line says how many.
    let pia = [0x32, 0xAB, 0x98, 0x64, 0, 0];
    a.begin();
    a.bound(0, 40_123, false);
    let peers: Vec<_> = (1..=3).map(|last| std::net::Ipv4Addr::new(10, 13, 0, last)).collect();
    for peer in &peers {
        a.arrival(*peer, 40_123, &pia);
        a.delivery(*peer, &pia, Offer::from_loopback_write(Ok(6), 6));
        a.delivery(*peer, &pia, Offer::from_loopback_write(Ok(6), 6));
    }
    let lines = all_arrival_lines(&a, &mut shown, 20_000);
    assert!(lines.iter().any(|line| line == "net arrivals peers=3 in[p1=1,p2=1,p3=1] match=3"), "{lines:?}");
    a.delivery(peers[1], &pia, Offer::from_loopback_write(Ok(6), 6));
    let lines = all_arrival_lines(&a, &mut shown, 30_000);
    assert_eq!(lines[0], "net arrivals peers=3 in[p1=1,p2=1,p3=1] match=1");
    for line in &lines {
        assert!(!line.contains("10.13") && !line.contains("40123"), "{line}");
    }
}

#[test]
fn match_senders_do_not_cross_visits_or_silently_saturate() {
    let a = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    let peer = |n| std::net::Ipv4Addr::new(10, 13, 0, n);
    let pia = [0x32, 0xAB, 0x98, 0x64];
    let delivered = crate::outbox::Offer::from_loopback_write(Ok(4), 4);
    a.begin();
    a.sent(peer(1), &pia);
    let _ = all_arrival_lines(&a, &mut shown, 100);
    a.delivery(peer(1), &pia, delivered);
    assert!(all_arrival_lines(&a, &mut shown, 101).is_empty());
    // The reader was replaced before its next totals line.
    a.begin();
    a.sent(peer(2), &pia);
    let lines = all_arrival_lines(&a, &mut shown, 200);
    assert_eq!(lines[0], "net arrivals peers=1 out[p1=1]");
    for n in 1..=10 {
        a.delivery(peer(n), &pia, delivered);
    }
    let lines = all_arrival_lines(&a, &mut shown, 200 + arrivals::PERIOD_MS);
    assert!(lines[0].ends_with(" match=9+"), "{lines:?}");
    // Two senders beyond p8 must still be distinct in the next interval.
    for n in [9, 10, 9] {
        a.delivery(peer(n), &pia, delivered);
    }
    let lines = all_arrival_lines(&a, &mut shown, 200 + arrivals::PERIOD_MS * 2);
    assert!(lines[0].ends_with(" match=2"), "{lines:?}");
}

#[test]
fn a_datagram_given_up_is_counted_by_direction_reason_and_length() {
    let a = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    assert!(all_arrival_lines(&a, &mut shown, 0).is_empty());
    a.dropped(false, Refusal::Expired as usize, 100);
    a.dropped(false, Refusal::NoSlot as usize, 40);
    a.dropped(false, Refusal::NoSlot as usize, 6);
    a.dropped(true, Refusal::Contended as usize, 300);
    a.dropped(true, Refusal::Evicted as usize, 0);
    a.dropped_full(1400);
    a.dropped(true, usize::MAX, 1);
    assert_eq!(all_arrival_lines(&a, &mut shown, 10), [
        "net drops out.drop.contended[more=1] out.drop.evicted[32=1] in.drop.no_slot[32=1,64=1] \
         in.drop.expired[128=1] in.drop.full[more=1]"
    ]);
    // Totals since boot, one line per period, and only when something was given up.
    a.dropped(true, Refusal::Expired as usize, 64);
    assert!(all_arrival_lines(&a, &mut shown, 11).is_empty());
    assert_eq!(all_arrival_lines(&a, &mut shown, 10 + arrivals::PERIOD_MS), [
        "net drops out.drop.expired[64=1] out.drop.contended[more=1] out.drop.evicted[32=1] \
         in.drop.no_slot[32=1,64=1] in.drop.expired[128=1] in.drop.full[more=1]"
    ]);
    assert!(all_arrival_lines(&a, &mut shown, 10 + arrivals::PERIOD_MS * 2).is_empty());
    // Datagrams for an unbound port are on the line but do not write one by themselves.
    a.dropped(false, Refusal::NoSlot as usize, 6);
    assert!(all_arrival_lines(&a, &mut shown, 10 + arrivals::PERIOD_MS * 3).is_empty());
    a.dropped(false, Refusal::Evicted as usize, 200);
    let lines = all_arrival_lines(&a, &mut shown, 10 + arrivals::PERIOD_MS * 3);
    assert!(lines[0].contains(" in.drop.no_slot[32=2,64=1] ") && lines[0].ends_with(" in.drop.evicted[256=1] in.drop.full[more=1]"), "{lines:?}");
    // The mirrors of both directions feed it with the length the queue reports.
    let _: fn(Offer, usize) = delivered;
    let _: fn(Offer, usize) = forwarded;
}

#[test]
fn a_pairing_end_names_which_side_went_quiet_first_and_large_datagrams_are_sized_against_the_link() {
    let a = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    let peer = |n| std::net::Ipv4Addr::new(10, 13, 0, n);
    let pia = |len: usize| {
        let mut bytes = vec![0x32, 0xAB, 0x98, 0x64];
        bytes.resize(len, 7);
        bytes
    };
    let delivered = Offer::Delivered;
    a.begin();
    a.bound(2, 40_123, false);
    // The opening exchange: lengths above 256 B have their own classes, and the ones that
    // pass the link size with the relay header on (1385 B and up) are counted apart.
    a.tick(10_000);
    for len in [300, 600, 1100, 1384, 1385, 1472, 1473] {
        a.sent(peer(1), &pia(len));
    }
    a.delivery(peer(1), &pia(1385), delivered);
    a.delivery(peer(1), &pia(40), delivered);
    a.send_fault(peer(1), false);
    a.send_fault(peer(1), true);
    a.send_fault(peer(1), true);
    let lines = all_arrival_lines(&a, &mut shown, 10_001);
    assert_eq!(lines[1..], [
        "net arrivals peers=1 out[p1=7] match=1",
        "net sizes peer=p1 out[512=1,1024=1,1280=1,1472=3,more=1] in[64=1,1472=1] pia[out=7,in=2] \
         over[out=3,in=1] send[short=1,size=2]",
    ]);
    // Our last stream read went out 600 ms before the end; the peer was heard 100 ms before
    // it and our last datagram left 1.5 s before it. The socket's close ends the pairing.
    a.tick(12_000);
    a.sent(peer(1), &pia(40));
    a.tick(12_900);
    a.stream(2, 38, Some(38));
    a.tick(13_400);
    a.delivery(peer(1), &pia(40), delivered);
    a.tick(13_500);
    a.closed(2, 40_123);
    let lines = all_arrival_lines(&a, &mut shown, 13_600);
    assert!(lines.contains(&"net end peer=p1 why=close in.quiet_ms=250 out.quiet_ms=2000 stream.out_ms=1000 \
                             stream.in_ms=never large[out=7,in=1]".to_owned()), "{lines:?}");
    // One line per ending: nothing more for that peer until it is heard again.
    assert!(!all_arrival_lines(&a, &mut shown, 30_000).iter().any(|line| line.starts_with("net end")));
    // A peer that goes silent with the socket still open: one line after the wait, with
    // only what is new since its last one. A server ordinal that sends no peer-protocol
    // datagram gets none.
    a.tick(40_000);
    a.delivery(peer(1), &pia(300), delivered);
    a.delivery(peer(2), &[1; 20], delivered);
    a.tick(40_200);
    a.sent(peer(1), &pia(40));
    assert!(!all_arrival_lines(&a, &mut shown, 40_200 + arrivals::END_QUIET_MS - 1).iter().any(|line| line.starts_with("net end")));
    let ends: Vec<String> = all_arrival_lines(&a, &mut shown, 40_200 + arrivals::END_QUIET_MS)
        .into_iter().filter(|line| line.starts_with("net end")).collect();
    assert_eq!(ends, ["net end peer=p1 why=quiet in.quiet_ms=more out.quiet_ms=5000 stream.out_ms=more \
                       stream.in_ms=never large[in=1]"]);
    for line in &ends {
        for secret in ["10.13", "40123"] {
            assert!(!line.contains(secret), "{line}");
        }
    }
}

#[test]
fn a_late_poll_preserves_the_pairing_quiet_boundary() {
    let a = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    let peer = std::net::Ipv4Addr::LOCALHOST;
    let pia = [0x32, 0xab, 0x98, 0x64];
    a.begin();
    a.tick(1_000);
    a.delivery(peer, &pia, Offer::Delivered);
    a.tick(1_600);
    a.sent(peer, &pia);
    // A room-worker pass need not hit the exact millisecond of the threshold.
    a.tick(6_601);
    a.stream(3, 8, Some(8));
    let lines = all_arrival_lines(&a, &mut shown, 6_601);
    assert!(lines.iter().any(|line| line.contains("why=quiet in.quiet_ms=more out.quiet_ms=5000 stream.out_ms=never stream.in_ms=after")));
}

#[test]
fn a_close_before_first_delivery_cannot_end_the_new_pairing() {
    let a = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    a.begin();
    a.tick(500);
    a.bound(0, 40_123, false);
    a.closed(0, 40_123);
    a.tick(600);
    a.delivery(std::net::Ipv4Addr::LOCALHOST, &[0x32, 0xab, 0x98, 0x64], Offer::Delivered);
    assert!(!all_arrival_lines(&a, &mut shown, 610).iter().any(|line| line.starts_with("net end")));
    let lines = all_arrival_lines(&a, &mut shown, 5_601);
    assert!(lines.iter().any(|line| line.contains("why=quiet")));
}

#[test]
fn a_new_visit_cannot_inherit_a_previous_stream_stamp() {
    let a = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    a.begin();
    a.tick(500);
    a.stream(2, 8, Some(8));
    a.begin();
    a.tick(9_000);
    a.bound(0, 40_123, false);
    a.delivery(std::net::Ipv4Addr::LOCALHOST, &[0x32, 0xab, 0x98, 0x64], Offer::Delivered);
    a.tick(9_500);
    a.closed(0, 40_123);
    let lines = all_arrival_lines(&a, &mut shown, 9_510);
    assert!(lines.iter().any(|line| line.contains("stream.out_ms=never stream.in_ms=never")));
}

#[test]
fn the_game_is_told_the_relay_address_only_inside_that_relay_visit() {
    let own = game_view::Own::new();
    let relay = std::net::Ipv4Addr::new(10, 13, 0, 7);
    // Nintendo's service, parked and closed have no private visit: the system answers.
    assert_eq!(own.get(None), None);
    assert_eq!(own.get(Some(7)), None);
    own.publish(7, relay);
    assert_eq!(own.get(Some(7)), Some(relay));
    assert_eq!(own.get(None), None);
    assert_eq!(own.get(Some(8)), None);
    // Another visit's end leaves this one's answer; its own end takes it away.
    own.retire(8);
    assert_eq!(own.get(Some(7)), Some(relay));
    own.retire(7);
    assert_eq!(own.get(Some(7)), None);
    // The mask and gateway are the ones the PC client's layer reports.
    assert_eq!(MASK, std::net::Ipv4Addr::new(255, 255, 0, 0));
    assert_eq!(GATEWAY, std::net::Ipv4Addr::new(10, 13, 0, 1));
    let mut shown = game_view::Shown::default();
    let mut lines = Vec::new();
    own.report(&mut shown, &mut |line| lines.push(line.to_owned()));
    own.told(true);
    own.told(false);
    own.told(true);
    own.report(&mut shown, &mut |line| lines.push(line.to_owned()));
    own.report(&mut shown, &mut |line| lines.push(line.to_owned()));
    assert_eq!(lines, ["net own relay=2 system=1"]);
}

#[test]
fn the_disconnect_notice_on_a_private_service_needs_a_battle_cut_in_this_start() {
    const NOTICE: u32 = -993i32 as u32;
    let leaves = game_view::Leaves::new();
    // Nintendo (no relay visit): never touched, cut or not.
    assert!(!leaves.drop_notice(NOTICE, 6, 0x16823c4));
    leaves.arm(true);
    // A private visit with no battle cut in this start: the notice from state 14 goes.
    assert!(leaves.drop_notice(NOTICE, 6, 0x16823c4));
    // Not the notice: other codes, types and places stay.
    assert!(!leaves.drop_notice(-992i32 as u32, 0, 0x1682374));
    assert!(!leaves.drop_notice(NOTICE, 1, 0x16823c4));
    assert!(!leaves.drop_notice(NOTICE, 6, 0x16cd3e4));
    // A search error before any battle is no cut.
    leaves.note(LeaveSource::Queue, NOTICE, 0, 0x1682e10);
    assert!(leaves.drop_notice(NOTICE, 6, 0x16823c4));
    // A battle drop (-989 at .16cfc44, recorded at the 16:44Z and 17:46Z cuts) keeps the notice for the rest of
    // this start, after a service switch (disarm, arm) and after a second battle.
    leaves.note(LeaveSource::Queue, -989i32 as u32, 0, 0x16cfc44);
    assert!(!leaves.drop_notice(NOTICE, 6, 0x16823c4));
    leaves.arm(false);
    leaves.arm(true);
    assert!(!leaves.drop_notice(NOTICE, 6, 0x16823c4));
    // During Nintendo a drop is not noted (the existing rule), so it does not count.
    let nintendo = game_view::Leaves::new();
    nintendo.note(LeaveSource::Queue, -989i32 as u32, 0, 0x16cfc44);
    nintendo.arm(true);
    assert!(nintendo.drop_notice(NOTICE, 6, 0x16823c4));
}

#[test]
fn a_leave_reason_is_written_once_with_its_code_place_and_phase() {
    let leaves = game_view::Leaves::new();
    let mut shown = game_view::Shown::default();
    let report = |leaves: &game_view::Leaves, shown: &mut game_view::Shown, now_ms, phase| {
        let mut lines = Vec::new();
        leaves.report(shown, now_ms, phase, &mut |line| lines.push(line.to_owned()));
        lines
    };
    // Outside a relay visit nothing is kept.
    leaves.note(LeaveSource::Queue, -989i32 as u32, 2, 0x16cfc0c);
    assert!(report(&leaves, &mut shown, 1_000, "search").is_empty());
    leaves.arm(true);
    leaves.note(LeaveSource::Queue, -989i32 as u32, 2, 0x16cfc0c);
    assert_eq!(report(&leaves, &mut shown, 2_000, "paired"), ["net leave why=queue code=-989 type=2 from=0x16cfc0c phase=paired"]);
    // The game can raise the same reason every frame: once in five seconds.
    leaves.note(LeaveSource::Queue, -989i32 as u32, 2, 0x16cfc0c);
    assert!(report(&leaves, &mut shown, 2_100, "paired").is_empty());
    leaves.note(LeaveSource::Queue, -989i32 as u32, 2, 0x16cfc0c);
    assert_eq!(report(&leaves, &mut shown, 2_000 + game_view::REPEAT_MS, "quiet").len(), 1);
    // The error applet's two forms, oldest first.
    leaves.note(LeaveSource::Applet, 2618 << 16 | 201, 0, 0x16bb6a8);
    leaves.note(LeaveSource::AppletResult, (300 << 9) | 124, 0, 0);
    assert_eq!(
        report(&leaves, &mut shown, 20_000, "search"),
        [
            "net leave why=applet code=2618-0201 from=0x16bb6a8 phase=search",
            "net leave why=applet code=2124-0300 from=0x0 phase=search",
        ]
    );
    leaves.arm(false);
    leaves.note(LeaveSource::Applet, 2618 << 16 | 201, 0, 0);
    assert!(report(&leaves, &mut shown, 30_000, "search").is_empty());
}

#[test]
fn the_pairing_phase_follows_the_peer_traffic() {
    let a = arrivals::Arrivals::new();
    let pia = [0x32, 0xab, 0x98, 0x64];
    a.begin();
    a.tick(1_000);
    assert_eq!(a.phase(1_000), "search");
    a.delivery(std::net::Ipv4Addr::LOCALHOST, &pia, Offer::Delivered);
    assert_eq!(a.phase(1_500), "paired");
    a.tick(3_000);
    a.sent(std::net::Ipv4Addr::LOCALHOST, &pia);
    assert_eq!(a.phase(7_999), "paired");
    assert_eq!(a.phase(8_000), "quiet");
}

#[test]
fn a_pending_switch_cannot_answer_for_the_unsealed_predecessor() {
    use crate::relay::{park_transport::Registry, quickplay::service::{switching::Deadline, BoundService, ServiceId, ServiceScope}};
    let clock = Deadline::new();
    let own = game_view::Own::new();
    let registry = Registry::new();
    let bound = BoundService { service: ServiceId::OpenSmash, generation: 7.try_into().unwrap() };
    let scope = || ServiceScope::Private(bound);
    registry.activate(bound).unwrap();
    own.publish(bound.key(), std::net::Ipv4Addr::LOCALHOST);
    clock.start(10);
    // Old traffic is allowed to finish. A new address read must still use NIFM.
    assert!(clock.allows_opening(0, 7, || 11));
    let mut calls = 0;
    assert_eq!(own.answer(&clock, &registry, scope, || { calls += 1; 0 }, |_| unreachable!()), 0);
    assert_eq!(calls, 1);
    clock.refuse();
    // A refused request before the cut leaves the existing private visit whole.
    let mut answered = false;
    own.answer(&clock, &registry, scope, || { calls += 1; 0 }, |_| {
        answered = true;
        // PARK cannot finish as the answer is being committed.
        assert!(registry.seal(bound).is_err());
    });
    assert!(answered);
    own.answer(&clock, &registry, scope, || { calls += 1; 0 }, |_| unreachable!());
    assert_eq!(calls, 3);
}

#[test]
fn a_native_address_call_spanning_a_switch_never_leaks_a_relay_answer() {
    use crate::relay::{park_transport::Registry, quickplay::service::{switching::Deadline, BoundService, ServiceId, ServiceScope}};
    let own = game_view::Own::new();
    let clock = Deadline::new();
    let registry = Registry::new();
    let old = BoundService { service: ServiceId::Internal, generation: 7.try_into().unwrap() };
    let stock = BoundService { service: ServiceId::Nintendo, generation: 8.try_into().unwrap() };
    let direct = BoundService { service: ServiceId::EdenNso, ..old };
    let relay = std::net::Ipv4Addr::LOCALHOST;
    let private = || ServiceScope::Private(old);
    registry.activate(old).unwrap();
    own.publish(old.key(), relay);
    let mut calls = 0;
    for scope in [ServiceScope::Stock, ServiceScope::Closed, ServiceScope::Private(direct)] {
        own.answer(&clock, &registry, || scope, || { calls += 1; 0 }, |_| unreachable!());
    }
    // Native failure is preserved even with a live private owner.
    assert_eq!(own.answer(&clock, &registry, private, || { calls += 1; 55 }, |_| unreachable!()), 55);
    own.answer(&clock, &registry, private, || {
        calls += 1;
        clock.start(10);
        0
    }, |_| unreachable!());
    assert!(clock.finish(11));
    // The original can run across an entire park. A stale scope cannot grant a permit.
    own.answer(&clock, &registry, private, || {
        calls += 1;
        registry.seal(old).unwrap();
        registry.retire(old).unwrap();
        registry.activate(stock).unwrap();
        0
    }, |_| unreachable!());
    assert_eq!(calls, 6);
}

#[test]
fn alternating_error_sources_do_not_defeat_the_five_second_limit() {
    let leaves = game_view::Leaves::new();
    let mut shown = game_view::Shown::default();
    leaves.arm(true);
    let mut lines = Vec::new();
    for at in [10, 11, 20, 30, 40] {
        leaves.note(LeaveSource::Queue, -989i32 as u32, 2, 0x16cfc0c);
        leaves.note(LeaveSource::Applet, 2618 << 16 | 201, 0, 0x16bb6a8);
        leaves.report(&mut shown, at, "search", &mut |line| lines.push(line.to_owned()));
    }
    assert_eq!(lines.len(), 2);
}

/// The visit lines R577 is about; socket and size lines have their own tests.
fn room_lines(arrivals: &arrivals::Arrivals, shown: &mut arrivals::Shown, now_ms: u64) -> Vec<String> {
    let mut lines = all_arrival_lines(arrivals, shown, now_ms);
    lines.retain(|line| ["net arrivals", "net end", "net room"].iter().any(|start| line.starts_with(start)));
    lines
}

fn tag_of(line: &str) -> &str {
    let at = line.find(" tag=").expect(line) + 5;
    &line[at..at + 5]
}

#[test]
fn peer_ordinals_start_afresh_at_each_pairing_and_the_room_is_named_once_with_stable_tags() {
    use crate::outbox::Offer;
    let a = arrivals::Arrivals::new();
    // The room worker asks for the salt until the journal has it.
    let mut journal = Journal::default();
    assert!(!journal.salted());
    journal.salt(7);
    assert!(journal.salted());
    let mut shown = arrivals::Shown::default();
    shown.salt(7);
    let pia = [0x32, 0xab, 0x98, 0x64, 0, 0];
    let peer = |n: u8| std::net::Ipv4Addr::new(10, 13, 0, n);
    let meet =|n: u8, port: u16| {
        a.arrival(peer(n), port, &pia);
        a.delivery(peer(n), &pia, Offer::Delivered);
        a.sent(peer(n), &pia);
    };
    a.begin();
    a.bound(0, 40_000, false);
    a.tick(1_000);
    for n in [2, 3, 4] {
        meet(n, 40_000);
    }
    assert_eq!(room_lines(&a, &mut shown, 1_000), ["net arrivals peers=3 out[p1=1,p2=1,p3=1] in[p1=1,p2=1,p3=1] match=3"]);
    // The same table stays active mid-pairing.
    a.tick(2_000);
    a.sent(peer(2), &pia);
    a.closed(0, 40_000);
    let ends = room_lines(&a, &mut shown, 2_000);
    assert_eq!(ends.len(), 3, "{ends:?}");
    let tags: Vec<String> = ends.iter().map(|line| tag_of(line).to_owned()).collect();
    for (line, name) in ends.iter().zip(["p1", "p2", "p3"]) {
        assert!(line.starts_with(&format!("net end peer={name} tag={} why=close ", tag_of(line))), "{line}");
        assert!(tag_of(line).bytes().all(|b| b.is_ascii_hexdigit()));
    }
    assert!(tags[0] != tags[1] && tags[1] != tags[2] && tags[0] != tags[2], "{tags:?}");
    // The room waits for every socket to have stayed closed, then is written once, after
    // the pairing's last totals, whatever the period.
    assert_eq!(room_lines(&a, &mut shown, 2_000 + arrivals::END_QUIET_MS - 1),
               ["net arrivals peers=3 out[p1=2,p2=1,p3=1] in[p1=1,p2=1,p3=1]"]);
    a.sent(peer(2), &pia);
    assert_eq!(room_lines(&a, &mut shown, 2_000 + arrivals::END_QUIET_MS), [
        "net arrivals peers=3 out[p1=3,p2=1,p3=1] in[p1=1,p2=1,p3=1]".to_owned(),
        format!("net room n=3 peers=[{}]", tags.join(",")),
    ]);
    assert!(room_lines(&a, &mut shown, 2_000 + 3 * arrivals::END_QUIET_MS).is_empty());
    // The worker already switched tables. A new peer is p1; one met before has its tag again.
    a.bound(0, 40_001, false);
    a.tick(30_000);
    meet(9, 40_001);
    meet(3, 40_001);
    assert_eq!(room_lines(&a, &mut shown, 30_000), ["net arrivals peers=2 out[p1=1,p2=1] in[p1=1,p2=1] match=2"]);
    a.tick(31_000);
    a.closed(0, 40_001);
    let again = room_lines(&a, &mut shown, 31_000);
    assert_eq!(again.len(), 2, "{again:?}");
    assert!(again[1].starts_with(&format!("net end peer=p2 tag={} why=close ", tags[1])), "{again:?}");
    assert!(!tags.iter().any(|tag| tag == tag_of(&again[0])), "{again:?}");
    assert_eq!(room_lines(&a, &mut shown, 31_000 + arrivals::END_QUIET_MS),
               [format!("net room n=2 peers=[{},{}]", tag_of(&again[0]), tags[1])]);
    // Another boot's salt gives the same address another tag; with no salt nothing is tagged.
    for salt in [Some(8), None] {
        let b = arrivals::Arrivals::new();
        let mut other = arrivals::Shown::default();
        if let Some(salt) = salt {
            other.salt(salt);
        }
        b.begin();
        b.bound(0, 40_000, false);
        b.tick(1_000);
        b.arrival(peer(3), 40_000, &pia);
        b.delivery(peer(3), &pia, Offer::Delivered);
        b.closed(0, 40_000);
        let lines = room_lines(&b, &mut other, 1_000);
        let end = lines.iter().find(|line| line.starts_with("net end")).expect("an end line");
        match salt {
            Some(_) => assert!(tag_of(end) != tags[1], "{lines:?}"),
            None => assert!(end.starts_with("net end peer=p1 why=close "), "{lines:?}"),
        }
        let last = room_lines(&b, &mut other, 1_000 + arrivals::END_QUIET_MS);
        assert_eq!(last.iter().any(|line| line.starts_with("net room")), salt.is_some(), "{last:?}");
    }
}

#[test]
fn the_first_outbound_packet_survives_a_room_report_and_the_next_relay_read() {
    let a = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    shown.salt(7);
    let pia = [0x32, 0xab, 0x98, 0x64, 0, 0];
    let old = std::net::Ipv4Addr::LOCALHOST;
    let next = std::net::Ipv4Addr::from(2u32);
    a.begin();
    a.bound(0, 40_000, false);
    a.tick(1_000);
    a.arrival(old, 40_000, &pia);
    a.delivery(old, &pia, crate::outbox::Offer::Delivered);
    a.closed(0, 40_000);
    room_lines(&a, &mut shown, 1_000);
    // On the room worker the report returns, then the editor can send
    // before the lease thread sees any reply. That first send must survive.
    assert!(room_lines(&a, &mut shown, 1_000 + arrivals::END_QUIET_MS)
        .iter().any(|line| line.starts_with("net room ")));
    a.bound(0, 40_001, false);
    a.tick(7_000);
    a.sent(next, &pia);
    a.arrival(next, 40_001, &pia);
    assert_eq!(room_lines(&a, &mut shown, 20_000), ["net arrivals peers=1 out[p1=1] in[p1=1]"]);
    // The opposite order: the lease reader can run inside an SD append.
    // Its new arrival must survive the rest of the old report.
    a.tick(21_000);
    a.delivery(next, &pia, crate::outbox::Offer::Delivered);
    a.closed(0, 40_001);
    room_lines(&a, &mut shown, 21_000);
    a.report(&mut shown, 21_000 + arrivals::END_QUIET_MS, |line| {
        if line.starts_with("net room ") {
            a.bound(0, 40_002, false);
            a.arrival(old, 40_002, &pia);
        }
    });
    assert_eq!(room_lines(&a, &mut shown, 30_000), ["net arrivals peers=1 in[p1=1]"]);
}

#[test]
fn in_a_room_of_more_than_two_a_peer_that_goes_quiet_gets_its_own_line_while_the_others_go_on() {
    use crate::outbox::Offer;
    let a = arrivals::Arrivals::new();
    let mut shown = arrivals::Shown::default();
    shown.salt(7);
    let pia = [0x32, 0xab, 0x98, 0x64, 0, 0];
    let peer = |n: u8| std::net::Ipv4Addr::new(10, 13, 0, n);
    a.begin();
    a.bound(0, 40_000, false);
    for second in 1..=8u64 {
        a.tick(second * 1_000);
        // The second of three opponents is heard and answered once, the others every second.
        for n in [2, 3, 4] {
            if n != 3 || second == 1 {
                a.arrival(peer(n), 40_000, &pia);
                a.delivery(peer(n), &pia, Offer::Delivered);
                a.sent(peer(n), &pia);
            }
        }
        let mut lines = room_lines(&a, &mut shown, second * 1_000);
        lines.retain(|line| line.starts_with("net end"));
        if second * 1_000 == 1_000 + arrivals::END_QUIET_MS {
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert_eq!(lines[0], format!(
                "net end peer=p2 tag={} why=quiet in.quiet_ms=5000 out.quiet_ms=5000 stream.out_ms=never stream.in_ms=never",
                tag_of(&lines[0])));
        } else {
            assert!(lines.is_empty(), "{second}: {lines:?}");
        }
    }
    // The socket is still open: no room line and no new table yet.
    a.tick(9_000);
    a.sent(peer(2), &pia);
    let lines = room_lines(&a, &mut shown, 9_000 + arrivals::PERIOD_MS);
    assert!(lines.iter().any(|line| line.starts_with("net arrivals peers=3 out[p1=9,")), "{lines:?}");
    assert!(!lines.iter().any(|line| line.starts_with("net room")), "{lines:?}");
}

#[test]
fn the_first_sync_mismatch_of_a_fight_is_written_once_before_the_error_it_leads_to() {
    let leaves = game_view::Leaves::new();
    let mut shown = game_view::Shown::default();
    let mut lines = |now_ms: u64| {
        let mut lines = Vec::new();
        leaves.report(&mut shown, now_ms, "paired", &mut |line| lines.push(line.to_owned()));
        lines
    };
    // Outside a relay visit nothing is kept.
    leaves.mismatch(2, 4_321);
    assert!(lines(0).is_empty());
    leaves.arm(true);
    leaves.mismatch(2, 4_321);
    leaves.mismatch(3, 4_322);
    leaves.note(game_view::Source::Queue, (-990i32) as u32, 0, 0x16cd4b0);
    assert_eq!(lines(10), [
        "net sync slot=2 frame=4321 words=different phase=paired",
        "net leave why=queue code=-990 type=0 from=0x16cd4b0 phase=paired",
    ]);
    assert!(lines(20).is_empty());
    // A slot beyond the game's sixteen is held to the last; the frame is its 16 bits.
    leaves.mismatch(200, u16::MAX);
    assert_eq!(lines(30), ["net sync slot=15 frame=65535 words=different phase=paired"]);
}
// Ruling 987 C: Pando's counts, kept in their own word beside the relay's.
#[test]
fn pando_counts_are_the_newest_answer_for_90_s_and_withdrawn_by_a_park_or_a_new_visit() {
    let taps = Taps::new();
    let counts = PandoCounts { total: 33, split: Some((27, 6)) };
    assert_eq!(taps.pando_shown(0), None);
    taps.pando_counts(counts, 1_000);
    assert_eq!(taps.pando_shown(1_000), Some(counts));
    assert_eq!(taps.pando_shown(1_000 + 90_000), Some(counts), "90 s without a newer answer: still shown");
    assert_eq!(taps.pando_shown(1_000 + 90_001), None, "then withdrawn");
    let total = PandoCounts { total: 6, split: None };
    taps.pando_counts(total, 200_000);
    assert_eq!(taps.pando_shown(200_000), Some(total));
    assert_eq!(taps.online_shown(200_000), None, "the relay's counts are not Pando's");
    taps.withdraw_pando();
    assert_eq!(taps.pando_shown(200_000), None);
    // Park, close or a new request withdraws them, as it does the relay's; an entry does not.
    for (visit, kept) in [(Visit::Requested, false), (Visit::Parked, false), (Visit::Closed, false), (Visit::Entered, true)] {
        let taps = Taps::new();
        taps.pando_counts(counts, 0);
        taps.visit(visit);
        assert_eq!(taps.pando_shown(1).is_some(), kept, "{visit:?}");
    }
    // The largest counts the word holds round-trip exactly.
    let full = PandoCounts { total: 0x7fff, split: Some((0x7000, 0x0fff)) };
    taps.pando_counts(full, 5);
    assert_eq!(taps.pando_shown(5), Some(full));
}

#[test]
fn the_receipt_carries_pandos_total_and_split_under_online() {
    let taps = Taps::new();
    taps.pando_counts(PandoCounts { total: 33, split: Some((27, 6)) }, 0);
    let text = block(&taps.snapshot(Live { now_ms: 4_000, ..live() }));
    for (key, expected) in [("online.seats", "33"), ("online.rooms", "unknown"), ("online.searching", "unknown"),
                            ("online.partition", "unknown"), ("online.age_s", "4"),
                            ("online.eden", "27"), ("online.switch", "6")] {
        assert_eq!(value(&text, key), expected, "{key}");
    }
    let taps = Taps::new();
    taps.pando_counts(PandoCounts { total: 6, split: None }, 0);
    let text = block(&taps.snapshot(live()));
    assert_eq!((value(&text, "online.seats"), value(&text, "online.eden"), value(&text, "online.switch")),
               ("6".to_owned(), "unknown".to_owned(), "unknown".to_owned()));
    // The relay's receipt is unchanged by the new keys.
    let taps = Taps::new();
    taps.online(12, 3, None, 0);
    let text = block(&taps.snapshot(live()));
    assert_eq!((value(&text, "online.seats"), value(&text, "online.rooms"), value(&text, "online.eden")),
               ("12".to_owned(), "3".to_owned(), "unknown".to_owned()));
}

#[test]
fn pandos_banner_shows_the_name_then_the_total_then_the_split() {
    let split = PandoCounts { total: 33, split: Some((27, 6)) };
    let total = PandoCounts { total: 6, split: None };
    for period in 0..12u64 {
        let now = period * ONLINE_BANNER_MS + 1;
        assert_eq!(pando_turn(None, now), Turn::Label, "no counts: the name only");
        let expected = match period % 3 { 0 => Turn::Label, 1 => Turn::Pando(split, false), _ => Turn::Pando(split, true) };
        assert_eq!(pando_turn(Some(split), now), expected, "{period}");
        let expected = if period % 2 == 1 { Turn::Pando(total, false) } else { Turn::Label };
        assert_eq!(pando_turn(Some(total), now), expected, "{period}");
    }
}