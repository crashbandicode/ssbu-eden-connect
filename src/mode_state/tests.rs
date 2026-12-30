use super::*;
use std::sync::atomic::{AtomicI32, AtomicU32};

fn text(rev: u64, painted: Option<Painted>, now: u64) -> String {
    let mut out = [0u8; MAX_PAYLOAD];
    let len = encode(&mut out, rev, painted, now, None).unwrap();
    String::from_utf8(out[..len].to_vec()).unwrap()
}

fn painted(shown: Shown, at_ms: u64) -> Option<Painted> {
    Some(Painted { sequence: 7, at_ms, shown, count: None, auto: None, pando: None })
}

/// A table with file rows of every shape, so no test reads the process-wide boot table.
/// Row 4 is Pando; row 7 is NSO-style (never selectable); row 8 is an undefined file row.
fn table(first_file_token: &'static str) -> [Row; ROWS] {
    let row = |banner, token, selectable| Row { banner, token, selectable };
    [
        row("Nintendo Online", "nintendo", true),
        row("Eden NSO", "eden-nso", true),
        row("Mock OpenSmash Online", "opensmash-mock", true),
        row("OpenSmash Online", "opensmash-official", true),
        row("Pando Online", "pando", true),
        row("Lab Online", first_file_token, true),
        row("Q \"x\\y", "quote", true),
        row("Dev NSO", "dev-nso", false),
        row("", "", true),
    ]
}

/// The text the UI pass paints for `mode`.
fn painter_text(mode: BannerMode) -> String {
    let mut buffer = [0; BANNER_BYTES];
    mode.text(&mut buffer).to_owned()
}

fn encoded(rows: &[Row], shown: Shown) -> String {
    let mut out = [0u8; MAX_PAYLOAD];
    let at = Some(Painted { sequence: 7, at_ms: 0, shown, count: None, auto: None, pando: None });
    let len = encode_in(rows, &mut out, 3, at, 0, None).unwrap();
    String::from_utf8(out[..len].to_vec()).unwrap()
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
    let rows = table("lab");
    for mode in modes {
        let shown = Shown::from_banner_in(&rows, &mode).unwrap();
        assert_eq!(Shown::from_code(shown.code()), Some(shown));
        assert_eq!(shown.text(&rows, &mut [0; BANNER_BYTES]), painter_text(mode));
    }
    // Every selectable row of the table, built-in and file-defined, by its own banner.
    for (index, row) in rows.iter().enumerate().filter(|(_, row)| row.selectable) {
        let mode = BannerMode::Private(row.banner);
        let shown = Shown::from_banner_in(&rows, &mode).unwrap();
        assert_eq!(shown, Shown::Private(index as u8));
        assert_eq!(Shown::from_code(shown.code()), Some(shown));
        assert_eq!(shown.text(&rows, &mut [0; BANNER_BYTES]), row.banner);
        assert_eq!(shown.service(&rows), row.token);
    }
    // The line's own table agrees for its compiled-in rows (file rows depend on the boot file).
    let live = live_rows();
    for (index, row) in live.iter().enumerate().take(BUILT_IN_ROWS) {
        let shown = Shown::from_banner(&BannerMode::Private(row.banner)).unwrap();
        assert_eq!(shown, Shown::Private(index as u8));
        assert_eq!(shown.service(&live), SERVICES[index].id.token());
    }
}

#[test]
fn a_label_with_a_quote_or_backslash_is_shown_with_question_marks() {
    let rows = table("lab");
    let text = encoded(&rows, Shown::Private(6));
    assert!(text.contains("\nservice=quote\nlabel=\"Q ?x?y\"\n"), "{text}");
    // Only the label's own two quotes remain in the field.
    assert_eq!(text.matches('"').count(), 2);
    for shown in (0..=u16::MAX).filter_map(Shown::from_code) {
        let text = encoded(&rows, shown);
        assert_eq!(text.matches('"').count(), 2, "{shown:?}");
        assert!(!text.contains('\\'), "{shown:?}");
    }
}

#[test]
fn unknown_private_labels_and_codes_are_not_observations() {
    assert_eq!(Shown::from_banner(&BannerMode::Private("Somewhere Else")), None);
    let step = u16::from(crate::relay::quickplay::service::switching::ROW_STEP);
    let past_the_table = (FILE_ROWS as u16 + 1) * step + Cause::NoAccount as u16;
    for code in [0u16, 6, 0x0f, 0x10 | SERVICES.len() as u16, 0x20, 0xff, 0x100, 0x100 | (Cause::ALL.len() as u16 + 1),
                 0x100 | past_the_table, 0x100 | step, 0x200, 0xffff] {
        assert_eq!(Shown::from_code(code), None, "code {code:#x}");
    }
    // A cause with no row, and one on each file row the table has, is a code.
    for row in 0..FILE_ROWS {
        assert!(Shown::from_code(0x100 | u16::from(Cause::Busy.pack(Some(row)))).is_some(), "{row}");
    }
}

#[test]
fn a_cause_banner_is_recorded_and_published_as_a_failed_switch_with_its_painted_text() {
    let rows = table("lab");
    let recorder = Recorder::new();
    for (index, cause) in Cause::ALL.into_iter().enumerate() {
        let shown = Shown::from_banner_in(&rows, &cause.banner(None)).unwrap();
        assert_eq!(shown, Shown::Failed(cause.pack(None)));
        assert_eq!(Shown::from_code(shown.code()), Some(shown));
        recorder.record(Some(shown), 10 + index as u64);
        let read = recorder.read().unwrap().unwrap();
        assert_eq!((read.shown, read.sequence, read.at_ms), (shown, index as u64 + 1, 10 + index as u64));
        let text = encoded(&rows, read.shown);
        assert!(text.contains("\nfocus=switch_failed\n"), "{text}");
        assert!(text.ends_with(&format!("\nmode=switch_failed\nservice=none\nlabel=\"{}\"\nregion.auto=none\n", cause.label())), "{text}");
        assert_eq!(read.shown.text(&rows, &mut [0; BANNER_BYTES]), painter_text(cause.banner(None)));
    }
    // The plain refusal keeps its own code and the same mode.
    let refused = encoded(&rows, Shown::Refused);
    assert!(refused.ends_with("\nmode=switch_failed\nservice=none\nlabel=\"Switch failed\"\nregion.auto=none\n"));
}

#[test]
fn a_cause_on_a_file_row_is_recorded_with_the_text_the_painter_builds_around_its_name() {
    let rows = table("lab");
    let recorder = Recorder::new();
    let mut named = 0;
    for cause in Cause::ALL {
        if cause.around_name().is_none() { continue; }
        named += 1;
        // Rows 5 and 6 are defined; row 8 is undefined and shows the word instead.
        for row in [0, 1, 3] {
            let token = rows[BUILT_IN_ROWS + row].token;
            let mode = cause.banner(Some(token));
            assert!(matches!(mode, BannerMode::Named { .. }));
            let shown = Shown::from_banner_in(&rows, &mode).unwrap();
            assert_eq!(shown, Shown::Failed(cause.pack(Some(row))));
            recorder.record(Some(shown), 5);
            let read = recorder.read().unwrap().unwrap().shown;
            assert_eq!(read, shown);
            let text = encoded(&rows, read);
            let expected = painter_text(cause.banner(Some(token)));
            assert!(text.ends_with(&format!("\nmode=switch_failed\nservice=none\nlabel=\"{expected}\"\nregion.auto=none\n")), "{text}");
            assert!(expected.len() <= BANNER_BYTES);
        }
        // A token that does not leave room is painted as the word "service"; the same text is published.
        let long = table("abcdefghijklmnopqrstuvwx");
        let token = long[BUILT_IN_ROWS].token;
        let shown = Shown::from_banner_in(&long, &cause.banner(Some(token))).unwrap();
        assert_eq!(shown.text(&long, &mut [0; BANNER_BYTES]), painter_text(cause.banner(Some(token))));
        assert!(!shown.text(&long, &mut [0; BANNER_BYTES]).contains("abcdef"));
    }
    assert_eq!(named, 7);
    let lab = Shown::from_banner_in(&rows, &Cause::NotSetUp.banner(Some("lab"))).unwrap();
    assert!(encoded(&rows, lab).ends_with("\nmode=switch_failed\nservice=none\nlabel=\"lab not set up\"\nregion.auto=none\n"));
}

#[test]
fn a_banner_that_cannot_be_traced_records_nothing() {
    let rows = table("lab");
    assert_eq!(Shown::from_banner_in(&rows, &BannerMode::Cause("No such cause")), None);
    assert_eq!(Shown::from_banner_in(&rows, &BannerMode::Private("Somewhere Else")), None);
    // Text around a name that no cause puts there.
    assert_eq!(Shown::from_banner_in(&rows, &BannerMode::Named { before: "", name: "lab", after: " never closed" }), None);
    let traced = BannerMode::Named { before: "No ", name: "lab", after: " account" };
    assert_eq!(Shown::from_banner_in(&rows, &traced), Some(Shown::Failed(Cause::NoAccount.pack(Some(0)))));
    // A named cause on a token the table does not hold, and on a built-in row's token.
    for name in ["nowhere", "nintendo", "opensmash-official"] {
        let mode = BannerMode::Named { before: "No ", name, after: " account" };
        assert_eq!(Shown::from_banner_in(&rows, &mode), None, "{name}");
    }
    // Two selectable rows with one banner: the text cannot say which row is shown.
    let mut twins = table("lab");
    twins[6].banner = "Lab Online";
    assert_eq!(Shown::from_banner_in(&twins, &BannerMode::Private("Lab Online")), None);
    // The NSO-style file row shares row 1's banner but is never selectable.
    let mut nso = table("lab");
    nso[1].banner = "Dev NSO";
    assert_eq!(Shown::from_banner_in(&nso, &BannerMode::Private("Dev NSO")), Some(Shown::Private(1)));
    // A banner that cannot be traced leaves the last observation to go stale.
    let recorder = Recorder::new();
    recorder.record(Shown::from_banner_in(&rows, &BannerMode::Cause("No such cause")), 9);
    assert_eq!(recorder.read().unwrap(), None);
    recorder.record(Some(Shown::Pending), 12);
    recorder.record(Shown::from_banner_in(&rows, &BannerMode::Private("Somewhere Else")), 99);
    assert_eq!(recorder.read().unwrap(), Some(Painted { sequence: 1, at_ms: 12, shown: Shown::Pending, count: None, auto: None, pando: None }));
}

#[test]
fn a_fresh_private_banner_is_published_with_the_bridge_prefix_first() {
    let opensmash = Shown::from_banner(&BannerMode::Private("OpenSmash Online")).unwrap();
    assert_eq!(text(3, painted(opensmash, 1000), 1200),
        "schema=ssc.mode/1\nrev=3\nboot=0\nack=0\nack.result=unsupported\nfocus=private\n\
         observation=7\nobservation.active=yes\nmode=private\nservice=opensmash-official\n\
         label=\"OpenSmash Online\"\nregion.auto=none\n");
}

#[test]
fn stock_and_transitional_banners_name_their_mode() {
    let stock = text(1, painted(Shown::Nintendo, 0), 0);
    assert!(stock.contains("\nfocus=nintendo\n") && stock.contains("\nservice=nintendo\n"));
    assert!(stock.ends_with("label=\"\"\nregion.auto=none\n"));
    let pending = text(1, painted(Shown::Pending, 0), 0);
    assert!(pending.contains("\nmode=pending\nservice=none\nlabel=\"Parking and switching...\"\n"));
    let restart = text(1, painted(Shown::RestartForSwitch, 0), 0);
    assert!(restart.contains("\nmode=restart\n"));
    let closed = text(1, painted(Shown::RecoveryClosed, 0), 0);
    assert!(closed.contains("\nmode=recovery_closed\n"));
}

#[test]
fn a_failed_switch_reads_switch_failed_then_nintendo_once_nintendo_is_back() {
    use crate::relay::quickplay::service::switching::{Restored, CAUSE_SHOWN};
    let rows = table("lab");
    let (recorder, restored) = (Recorder::new(), Restored::new());
    // The UI pass at 60 Hz, in ticks; the recorder in milliseconds.
    let paint = |mode: BannerMode, tick: u64| {
        recorder.record(Shown::from_banner_in(&rows, &mode), tick / 19_200);
        let read = recorder.read().unwrap().unwrap();
        (read.sequence, encoded(&rows, read.shown))
    };
    let stock = |tick| Cause::restored_banner(Some(Cause::NoAccount), None, &restored, tick);
    // The return to Nintendo is under way, then Nintendo is restored.
    let (pending, _) = paint(BannerMode::Pending, 1_000_000);
    let start = 2_000_000;
    let (failed, text) = paint(stock(start), start);
    assert_eq!(failed, pending + 1);
    assert!(text.ends_with("\nmode=switch_failed\nservice=none\nlabel=\"No OpenSmash account\"\nregion.auto=none\n"), "{text}");
    let mut tick = start;
    while tick + 320_000 < start + CAUSE_SHOWN {
        tick += 320_000;
        let (sequence, text) = paint(stock(tick), tick);
        assert_eq!(sequence, failed);
        assert!(text.contains("\nfocus=switch_failed\n"), "{text}");
    }
    // Three seconds after the first paint the text is gone for good.
    for tick in [start + CAUSE_SHOWN, start + 2 * CAUSE_SHOWN, start + 400 * CAUSE_SHOWN] {
        let (sequence, text) = paint(stock(tick), tick);
        assert_eq!(sequence, failed + 1);
        assert!(text.contains("\nfocus=nintendo\n"), "{text}");
        assert!(text.ends_with("\nobservation.active=yes\nmode=nintendo\nservice=nintendo\nlabel=\"\"\nregion.auto=none\n"), "{text}");
    }
    // The next L3 reaches the mock row: a private banner is painted as before.
    let (sequence, text) = paint(BannerMode::Private("Mock OpenSmash Online"), start + 401 * CAUSE_SHOWN);
    assert_eq!(sequence, failed + 2);
    assert!(text.ends_with("\nmode=private\nservice=opensmash-mock\nlabel=\"Mock OpenSmash Online\"\nregion.auto=none\n"), "{text}");
    // A cause on a file row: its own text, then the same Nintendo block.
    let lab = Restored::new();
    let named = |tick| Cause::restored_banner(Some(Cause::NoAccount), Some("lab"), &lab, tick);
    assert!(paint(named(start), start).1.ends_with("\nmode=switch_failed\nservice=none\nlabel=\"No lab account\"\nregion.auto=none\n"));
    assert!(paint(named(start + CAUSE_SHOWN), start + CAUSE_SHOWN).1.ends_with("\nmode=nintendo\nservice=nintendo\nlabel=\"\"\nregion.auto=none\n"));
}

#[test]
fn nintendo_is_published_by_mode_and_service_with_no_banner_text() {
    let rows = table("lab");
    // The UI pass hides the pane for Nintendo; that is still a fresh observation.
    let mut buffer = [0; BANNER_BYTES];
    assert_eq!(BannerMode::Nintendo.painted(&mut buffer), None);
    let shown = Shown::from_banner_in(&rows, &BannerMode::Nintendo).unwrap();
    assert_eq!(text(3, painted(shown, 1000), 1200),
        "schema=ssc.mode/1\nrev=3\nboot=0\nack=0\nack.result=unsupported\nfocus=nintendo\n\
         observation=7\nobservation.active=yes\nmode=nintendo\nservice=nintendo\nlabel=\"\"\nregion.auto=none\n");
    // The name of Nintendo's row is in no block: not for Nintendo, not for any other mode.
    for shown in (0..=u16::MAX).filter_map(Shown::from_code).filter(|shown| *shown != Shown::Private(0)) {
        assert!(!encoded(&rows, shown).contains("Nintendo"), "{shown:?}");
    }
    // An empty label with `mode=nintendo` is not the stale block, which names no mode.
    let stale = text(3, painted(shown, 1000), 1001 + MAX_AGE_MS);
    assert!(stale.ends_with("\nobservation.active=no\nmode=unknown\nservice=unknown\nlabel=\"\"\nregion.auto=none\n"), "{stale}");
    // Leaving Nintendo and coming back are both changes of the observation.
    let recorder = Recorder::new();
    recorder.record(Some(shown), 10);
    recorder.record(Shown::from_banner_in(&rows, &BannerMode::Private("Mock OpenSmash Online")), 20);
    recorder.record(Some(shown), 30);
    assert_eq!(recorder.read().unwrap(), Some(Painted { sequence: 3, at_ms: 30, shown: Shown::Nintendo, count: None, auto: None, pando: None }));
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
    assert_eq!(recorder.read().unwrap(), Some(Painted { sequence: 1, at_ms: 26, shown: Shown::Nintendo, count: None, auto: None, pando: None }));
    recorder.record(Some(Shown::Pending), 42);
    assert_eq!(recorder.read().unwrap(), Some(Painted { sequence: 2, at_ms: 42, shown: Shown::Pending, count: None, auto: None, pando: None }));
    // Stop a writer between its timestamp and sequence stores.
    let saved = recorder.stamped_mode.swap((500 << CODE_BITS) | 1, Ordering::Release);
    assert!(recorder.read().is_err());
    recorder.stamped_mode.store(saved, Ordering::Release);
    // An unrecognised banner leaves the last observation to go stale.
    recorder.record(None, 500);
    assert_eq!(recorder.read().unwrap(), Some(Painted { sequence: 2, at_ms: 42, shown: Shown::Pending, count: None, auto: None, pando: None }));
}

#[test]
fn the_cadence_publishes_on_change_and_retries_a_dropped_publish() {
    let mut cadence = Cadence::default();
    let first = painted(Shown::Nintendo, 0);
    assert!(cadence.due(first, 0, None));
    // Dropped: nothing settled; the next interval retries.
    assert!(!cadence.due(first, INTERVAL_MS - 1, None));
    assert!(cadence.due(first, INTERVAL_MS, None));
    cadence.published(first, INTERVAL_MS, None);
    assert!(!cadence.due(first, 2 * INTERVAL_MS, None));
    // Going stale is a change, and so is a new observation.
    assert!(cadence.due(first, 4 * INTERVAL_MS, None));
    cadence.published(first, 4 * INTERVAL_MS, None);
    let next = Some(Painted { sequence: 8, at_ms: 5 * INTERVAL_MS, shown: Shown::Refused, count: None, auto: None, pando: None });
    assert!(cadence.due(next, 5 * INTERVAL_MS, None));
}

#[test]
fn a_relay_banner_alternates_with_the_counts_and_the_label_is_the_painted_text() {
    let rows = table("lab");
    let count = |seats, rooms| Online { seats, rooms };
    let mut buffer = [0; BANNER_BYTES];
    // Both counts when they fit the banner, the players alone when they do not.
    for (online, shown) in [
        (count(12, 3), "12 online, 3 rooms"), (count(0, 0), "0 online, 0 rooms"), (count(2, 1), "2 online, 1 room"),
        (count(999, 999), "999 online, 999 rooms"), (count(1000, 999), "1000 online"),
        (count(u16::MAX, u16::MAX), "65535 online"), (count(u16::MAX, 1), "65535 online, 1 room"),
    ] {
        assert_eq!(count_text(online, &mut buffer), shown);
        assert!(shown.len() <= BANNER_BYTES);
        // The block carries that text under the service's own mode and token.
        let at = Some(Painted { sequence: 7, at_ms: 0, shown: Shown::Private(3), count: Some(online), auto: None, pando: None });
        let mut out = [0u8; MAX_PAYLOAD];
        let len = encode_in(&rows, &mut out, 3, at, 0, None).unwrap();
        let text = String::from_utf8(out[..len].to_vec()).unwrap();
        assert!(text.ends_with(&format!("\nmode=private\nservice=opensmash-official\nlabel=\"{shown}\"\nregion.auto=none\n")), "{text}");
    }
    // The recorder keeps the counts only beside a service's banner, and the mode's
    // observation number does not move with them.
    let recorder = Recorder::new();
    recorder.record_text(Some(Shown::Private(3)), 10, Turn::Label);
    recorder.record_text(Some(Shown::Private(3)), 20, Turn::Count(count(12, 3)));
    assert_eq!(recorder.read().unwrap(),
               Some(Painted { sequence: 1, at_ms: 20, shown: Shown::Private(3), count: Some(count(12, 3)), auto: None, pando: None }));
    recorder.record_text(Some(Shown::Private(3)), 30, Turn::Label);
    assert_eq!(recorder.read().unwrap(), Some(Painted { sequence: 1, at_ms: 30, shown: Shown::Private(3), count: None, auto: None, pando: None }));
    recorder.record_text(Some(Shown::Nintendo), 40, Turn::Count(count(12, 3)));
    assert_eq!(recorder.read().unwrap(), Some(Painted { sequence: 2, at_ms: 40, shown: Shown::Nintendo, count: None, auto: None, pando: None }));
    // A change of the painted counts is published like a change of the mode.
    let mut cadence = Cadence::default();
    let base = Painted { sequence: 1, at_ms: 0, shown: Shown::Private(3), count: None, auto: None, pando: None };
    let plain = Some(base);
    let counted = Some(Painted { count: Some(count(12, 3)), ..base });
    assert!(cadence.due(plain, 0, None));
    cadence.published(plain, 0, None);
    assert!(!cadence.due(plain, INTERVAL_MS, None));
    assert!(cadence.due(counted, INTERVAL_MS, None));
    cadence.published(counted, INTERVAL_MS, None);
    assert!(!cadence.due(counted, 2 * INTERVAL_MS, None));
    assert!(cadence.due(Some(Painted { count: Some(count(13, 3)), ..base }), 2 * INTERVAL_MS, None));
}

#[test]
fn a_count_must_belong_to_the_same_paint_as_the_mode() {
    let recorder = Recorder::new();
    recorder.record_text(Some(Shown::Private(3)), 10, Turn::Count(Online { seats: 2, rooms: 0 }));
    let first = recorder.count.load(Ordering::Acquire);
    recorder.record_text(Some(Shown::Private(3)), 20, Turn::Count(Online { seats: 9, rooms: 1 }));
    // The worker loaded the preceding count beside a new timestamp.
    let second = recorder.count.swap(first, Ordering::Release);
    assert!(recorder.read().is_err());
    recorder.count.store(second, Ordering::Release);
    assert_eq!(recorder.read().unwrap().unwrap().count, Some(Online { seats: 9, rooms: 1 }));
    // The next service can be painted in the same millisecond.
    recorder.record_text(Some(Shown::Private(2)), 20, Turn::Label);
    recorder.count.store(second, Ordering::Release);
    assert!(recorder.read().is_err());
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
    let long_name = table("abcdefghijklmnopqrstuvwx");
    for code in 0..=u16::MAX {
        let painted = Shown::from_code(code).map(|shown| Painted { sequence: u64::MAX >> CODE_BITS, at_ms: 0, shown, count: None, auto: None, pando: None });
        let mut out = [0u8; MAX_PAYLOAD];
        assert!(encode(&mut out, u64::MAX, painted, 0, AutoRegion::new(1)).is_some(), "code {code:#x} ({longest})");
        // The longest labels: every cause on the longest token, and a 21-byte banner.
        assert!(encode_in(&long_name, &mut out, u64::MAX, painted, 0, AutoRegion::new(1)).is_some(), "code {code:#x}");
    }
    let mut out = [0u8; MAX_PAYLOAD];
    let widest = Some(Painted { sequence: u64::MAX >> CODE_BITS, at_ms: 0, shown: Shown::RestartForSwitch, count: None, auto: None, pando: None });
    let len = encode(&mut out, u64::MAX, widest, 0, AutoRegion::new(1)).unwrap();
    assert!(len <= MAX_PAYLOAD);
}

#[test]
fn the_block_names_autos_region_and_the_label_is_the_painted_region() {
    let rows = table("lab");
    let block = |painted, pick| {
        let mut out = [0u8; MAX_PAYLOAD];
        let len = encode_in(&rows, &mut out, 3, Some(painted), 0, pick).unwrap();
        String::from_utf8(out[..len].to_vec()).unwrap()
    };
    let base = Painted { sequence: 7, at_ms: 0, shown: Shown::Private(3), count: None, auto: None, pando: None };
    for (index, class, banner) in [(0, "eu", "Auto: Europe"), (1, "na-east", "Auto: NA East"), (2, "sa", "Auto: South America")] {
        let region = AutoRegion::new(index);
        // The key holds the pick on every turn; the label is the region only on its own turn.
        assert!(block(base, region).ends_with(&format!("\nlabel=\"OpenSmash Online\"\nregion.auto={class}\n")));
        assert!(block(Painted { auto: region, ..base }, region)
            .ends_with(&format!("\nmode=private\nservice=opensmash-official\nlabel=\"{banner}\"\nregion.auto={class}\n")));
    }
    // A visit can leave a previous pick in memory for settings. It is not Nintendo's.
    let old = AutoRegion::new(2);
    let native = Painted { shown: Shown::Nintendo, ..base };
    assert!(block(native, old).ends_with("\nmode=nintendo\nservice=nintendo\nlabel=\"\"\nregion.auto=none\n"));
    let other = Painted { shown: Shown::Private(1), ..base };
    assert!(block(other, old).ends_with("\nregion.auto=none\n"));
    let mut hidden = Cadence::default();
    hidden.published(Some(native), 0, old);
    assert!(!hidden.due(Some(native), INTERVAL_MS, None));
    // The recorder keeps the region only beside a service's banner, as it does the counts.
    let recorder = Recorder::new();
    let region = AutoRegion::new(2).unwrap();
    recorder.record_text(Some(Shown::Private(3)), 10, Turn::Region(region));
    assert_eq!(recorder.read().unwrap(), Some(Painted { at_ms: 10, sequence: 1, auto: Some(region), ..base }));
    recorder.record_text(Some(Shown::Private(3)), 20, Turn::Count(Online { seats: 3, rooms: 1 }));
    assert_eq!(recorder.read().unwrap().unwrap().auto, None);
    recorder.record_text(Some(Shown::Nintendo), 30, Turn::Region(region));
    assert_eq!(recorder.read().unwrap().unwrap().auto, None);
    // The region's turn and a new pick are each published like a change of the mode.
    let mut cadence = Cadence::default();
    assert!(cadence.due(Some(base), 0, None));
    cadence.published(Some(base), 0, None);
    assert!(!cadence.due(Some(base), INTERVAL_MS, None));
    assert!(cadence.due(Some(base), INTERVAL_MS, Some(region)));
    cadence.published(Some(base), INTERVAL_MS, Some(region));
    assert!(!cadence.due(Some(base), 2 * INTERVAL_MS, Some(region)));
    assert!(cadence.due(Some(Painted { auto: Some(region), ..base }), 2 * INTERVAL_MS, Some(region)));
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
    let registered = Registered::register(&api, NAME, SCHEMA_ID, VERSION).unwrap();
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
        assert!(Registered::register(&api, NAME, SCHEMA_ID, VERSION).is_none());
    }
    let api = Api { header: header(), register: Some(register), publish: Some(publish), event: None };
    assert!(Registered::register(&api, NAME, SCHEMA_ID, VERSION).is_none());
    assert_eq!(REGISTERED.load(Ordering::Relaxed), 1);
}

// Ruling 987 C: Pando's counts on the card and our menu, drafts "33 online" / "27 Eden, 6 Switch"
// and "33 playing now: 27 on Eden, 6 on Switch".
#[test]
fn pandos_card_and_menu_texts_are_the_drafts_and_fall_back_to_the_total() {
    use crate::dashboard_layout::{pando_card_text, pando_menu_text, MENU_LINE_BYTES};
    use crate::net_state::PandoCounts;
    let split = |total, eden, switch| PandoCounts { total, split: Some((eden, switch)) };
    let alone = |total| PandoCounts { total, split: None };
    let mut card = [0; BANNER_BYTES];
    let mut menu = [0; MENU_LINE_BYTES];
    for (counts, total, divided, line) in [
        (split(33, 27, 6), "33 online", "27 Eden, 6 Switch", "33 playing now: 27 on Eden, 6 on Switch"),
        (split(0, 0, 0), "0 online", "0 Eden, 0 Switch", "0 playing now: 0 on Eden, 0 on Switch"),
        (split(1100, 1000, 100), "1100 online", "1000 Eden, 100 Switch", "1100 playing now: 1000 on Eden, 100 on Switch"),
        // The split does not fit the banner: the total stands in for it.
        (split(32767, 20000, 12767), "32767 online", "32767 online", "32767 playing now: 20000 on Eden, 12767 on Switch"),
        // No split known: the total in both turns and on the menu.
        (alone(6), "6 online", "6 online", "6 playing now"),
    ] {
        assert_eq!(pando_card_text(counts, false, &mut card), total);
        assert_eq!(pando_card_text(counts, true, &mut card), divided);
        assert!(total.len() <= BANNER_BYTES && divided.len() <= BANNER_BYTES);
        assert_eq!(pando_menu_text(counts, &mut menu), line);
    }
}

#[test]
fn a_pando_turn_is_recorded_and_published_as_the_painted_text() {
    use crate::net_state::PandoCounts;
    let rows = table("lab");
    let counts = PandoCounts { total: 33, split: Some((27, 6)) };
    let recorder = Recorder::new();
    recorder.record_text(Some(Shown::Private(3)), 10, Turn::Pando(counts, true));
    let painted = recorder.read().unwrap().unwrap();
    assert_eq!((painted.count, painted.auto, painted.pando), (None, None, Some((counts, true))));
    recorder.record_text(Some(Shown::Private(3)), 20, Turn::Pando(counts, false));
    // The total's turn keeps only the total it painted.
    assert_eq!(recorder.read().unwrap().unwrap().pando, Some((PandoCounts { total: 33, split: None }, false)));
    recorder.record_text(Some(Shown::Private(3)), 30, Turn::Label);
    assert_eq!(recorder.read().unwrap().unwrap().pando, None);
    // Nothing beside Nintendo's own Online.
    recorder.record_text(Some(Shown::Nintendo), 40, Turn::Pando(counts, true));
    assert_eq!(recorder.read().unwrap().unwrap().pando, None);
    // The block's label is the painted text, under the service's own token.
    for (split, label) in [(true, "27 Eden, 6 Switch"), (false, "33 online")] {
        let at = Some(Painted { sequence: 7, at_ms: 0, shown: Shown::Private(3), count: None, auto: None, pando: Some((counts, split)) });
        let mut out = [0u8; MAX_PAYLOAD];
        let len = encode_in(&rows, &mut out, 3, at, 0, None).unwrap();
        let text = String::from_utf8(out[..len].to_vec()).unwrap();
        assert!(text.ends_with(&format!("\nmode=private\nservice=opensmash-official\nlabel=\"{label}\"\nregion.auto=none\n")), "{text}");
    }
    // A new Pando turn is a change the publisher sends.
    let base = Painted { sequence: 1, at_ms: 0, shown: Shown::Private(3), count: None, auto: None, pando: None };
    let mut cadence = Cadence::default();
    assert!(cadence.due(Some(base), 0, None));
    cadence.published(Some(base), 0, None);
    assert!(cadence.due(Some(Painted { pando: Some((counts, false)), ..base }), INTERVAL_MS, None));
}