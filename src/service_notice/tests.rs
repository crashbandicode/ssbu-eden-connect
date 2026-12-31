use super::*;

#[test]
fn review_notice_late_reply_does_not_follow_the_player_out_of_main() {
    for service in [Service::Pando, Service::OpenSmash] {
        let popup = Popup::new();
        popup.ask(Some(service));
        popup.left_main();
        popup.ended(service, true);
        assert!(popup.take().is_none(), "previous scene supplied a new panel");
        popup.ask(Some(service));
        popup.ended(service, true);
        assert!(popup.take() == Some(service));
    }
}

#[test]
fn review_notice_native_dialog_owns_its_own_dismissal() {
    for button in [1, 2] {
        let last = AtomicU64::new(0);
        assert!(!Popup::close_pressed(&last, Some(button), true), "native confirmation also closed SSC");
        assert!(!Popup::close_pressed(&last, Some(button), false));
        assert!(!Popup::close_pressed(&last, Some(0), false));
        assert!(Popup::close_pressed(&last, Some(button), false));
    }
}

#[test]
fn review_notice_reconnecting_a_held_pad_is_not_a_new_press() {
    for button in [1, 2] {
        let last = AtomicU64::new(button);
        assert!(!Popup::close_pressed(&last, None, false));
        assert!(!Popup::close_pressed(&last, Some(button), false), "a missing sample counted as release");
        assert!(!Popup::close_pressed(&last, Some(0), false));
        assert!(Popup::close_pressed(&last, Some(button), false));
    }
}

/// Read from Pando on 2026-12-30.
const TOO_NEW: &str = "Your linked Discord account is too new to play online. It needs to be at least 3 days old; try again later.";

#[test]
fn a_services_sentence_is_kept_word_for_word() {
    assert_eq!(Notice::outside(TOO_NEW.as_bytes()).unwrap().as_str(), TOO_NEW);
    // 300 characters of ordinary words are kept whole and fit both places.
    let long = "Your account cannot play online at this time because of the rule about shared accounts and devices. ".repeat(3);
    let long = long.trim_end();
    assert!((290..=LIMIT).contains(&long.len()), "{}", long.len());
    assert_eq!(Notice::outside(long.as_bytes()).unwrap().as_str(), long);
}

#[test]
fn text_from_outside_is_plain_bounded_and_on_one_line() {
    let shown = |raw: &str| Notice::outside(raw.as_bytes()).map(|n| n.as_str().to_owned());
    assert_eq!(shown("  Can\u{2019}t play\u{a0}yet \u{2014}\r\n\ttry \u{201c}later\u{201d}\u{2026} ").as_deref(), Some("Can't play yet - try \"later\"..."));
    // Control and format characters, the game's own text tags, direction marks and signs go.
    assert_eq!(shown("a\u{0e}\u{01}\u{02}b \u{1b}[31mred\u{7}\u{0} \u{202e}c\u{200b}d\u{feff} \u{1f600}!").as_deref(), Some("ab [31mred cd !"));
    // Markup is only characters.
    assert_eq!(shown("<b>No</b> &amp; %s {0}").as_deref(), Some("<b>No</b> &amp; %s {0}"));
    // Letters the font may not have, nothing readable, or no text at all: SSC's own text instead.
    for unusable in ["アカウントは新しすぎます", "Votre compte est trop récent", "\u{1}\u{2}", " \n ", "...", ""] {
        assert_eq!(shown(unusable), None, "{unusable:?}");
    }
    assert!(Notice::outside(b"\xff\xfe broken").is_none());
    // Too long: a whole word, then dots, inside the limit's room.
    let long = shown(&"many words here ".repeat(1000)).unwrap();
    assert!(long.len() <= LIMIT + 3 && long.ends_with("..."), "{long}");
    let kept = long.trim_end_matches('.');
    assert!(["many", "words", "here"].iter().any(|word| kept.ends_with(word)), "{long}");
    // One endless word has no line to stand on.
    assert_eq!(shown(&"x".repeat(5000)), None);
    assert_eq!(shown(&"x".repeat(90)), None);
}

/// Whatever is kept can be drawn whole in both places.
#[test]
fn everything_kept_fits_the_message_box_and_the_panel() {
    for raw in [TOO_NEW.to_owned(), "WWW MMM ".repeat(60), "i ".repeat(400), "Word, ".repeat(70), "https://pandoproject.net/account now".into()] {
        let notice = Notice::outside(raw.as_bytes()).unwrap();
        for em in [STATUS_EM, PANEL_EM] {
            let mut out = [0; 2 * MESSAGE_UNITS];
            let (wrapped, lines) = wrap(notice.as_str(), em, &mut out);
            assert!(lines <= crate::dashboard_layout::MESSAGE_LINES, "{lines}");
            let shown: Vec<&str> = message_lines(wrapped).iter().map_while(|line| *line).collect();
            assert_eq!(shown.len(), lines);
            assert_eq!(shown.join(" ").replace("/ ", "/"), notice.as_str(), "nothing is cut on the screen");
            for line in shown { assert!(width(line.trim_end()) <= em, "{line}"); }
        }
    }
}

#[test]
fn a_notice_never_prints_its_words() {
    let notice = Notice::outside(TOO_NEW.as_bytes()).unwrap();
    assert_eq!(format!("{notice:?}"), format!("Notice({})", TOO_NEW.len()));
    assert_eq!(format!("{:?}", Notice::NONE), "Notice(0)");
    // Nothing in the module, and no caller, hands the words to the log or the Bridge.
    let own = include_str!("../service_notice.rs");
    assert!(!own.contains("event("));
    for source in [include_str!("../runtime/editor.rs"), include_str!("../runtime/dashboard.rs"), include_str!("../runtime/https_probe/pando_account.rs"),
                   include_str!("../runtime/https_probe/trial.rs"), include_str!("../runtime/quickplay/lease.rs")] {
        for line in source.lines().filter(|line| line.contains("event(") || line.contains("log_status(") || line.contains("publish(")) {
            assert!(!line.contains("notice"), "{line}");
        }
    }
}

/// The panel is for a player who asked: a take-up at a start shows only the tile's short text.
#[test]
fn the_panel_opens_once_and_only_after_the_player_asked() {
    let popup = Popup::new();
    popup.ended(Service::Pando, true);
    assert!(popup.take().is_none(), "nobody asked");
    popup.ask(Some(Service::Pando));
    assert!(popup.take().is_none(), "still opening");
    popup.ended(Service::Pando, true);
    assert!(popup.take() == Some(Service::Pando) && popup.take().is_none());
    // Ended for another reason: the tile's text is enough, and nothing waits for the next time.
    popup.ask(Some(Service::Pando));
    popup.ended(Service::Pando, false);
    popup.ended(Service::Pando, true);
    assert!(popup.take().is_none());
    // Another service's end does not answer this ask.
    popup.ask(Some(Service::OpenSmash));
    popup.ended(Service::Pando, true);
    popup.ended(Service::OpenSmash, true);
    assert!(popup.take() == Some(Service::OpenSmash));
    // It opened, or the player went on.
    popup.ask(Some(Service::Pando));
    popup.ask(None);
    popup.ended(Service::Pando, true);
    assert!(popup.take().is_none());
    popup.ask(Some(Service::Pando));
    popup.ended(Service::Pando, true);
    popup.left_main();
    assert!(popup.take().is_none());
    assert!(service_of(ServiceId::Nintendo).is_none() && service_of(ServiceId::Pando) == Some(Service::Pando));
}

/// The one test that uses the shared state (tests run at once).
#[test]
fn each_service_keeps_its_own_words_until_they_are_taken_back() {
    prepare();
    let before = stamp();
    let notice = Notice::outside(TOO_NEW.as_bytes()).unwrap();
    set(Service::Pando, notice);
    assert!(stamp() != before && get(Service::Pando) == notice && peek(Service::Pando) == Some(notice));
    assert!(get(Service::OpenSmash).is_empty());
    let shown = stamp();
    set(Service::Pando, notice);
    assert_eq!(stamp(), shown, "nothing changed");
    clear(Service::Pando);
    assert!(get(Service::Pando).is_empty() && stamp() != shown);
}
