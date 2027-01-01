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

/// Operator, 2026-12-30: the reason shows right away, not after a press of Online. Once for each
/// refusal, whatever is tried again meanwhile.
#[test]
fn a_refusal_comes_up_by_itself_once() {
    let popup = Popup::new();
    assert!(popup.take_new(|_| true).is_none());
    popup.refused(5);
    assert!(popup.take().is_none(), "nobody pressed Online");
    assert!(popup.take_new(|_| false).is_none(), "the words are being written: the next frame");
    assert!(popup.take_new(|service| service == Service::Pando) == Some(Service::Pando));
    for _ in 0..3 {
        popup.refused(5);
        assert!(popup.take_new(|_| true).is_none(), "a retry says nothing new");
    }
    // Another reason is news, and so is the same one after the account could play.
    popup.refused(6);
    assert!(popup.take_new(|_| true).is_some() && popup.take_new(|_| true).is_none());
    popup.over();
    popup.refused(6);
    assert!(popup.take_new(|_| true).is_some());
    // Over before the main menu was free: nothing to say.
    popup.refused(5);
    popup.over();
    assert!(popup.take_new(|_| true).is_none());
}

/// Found in a match, in a room or while another dialog is up, it waits for the main menu.
#[test]
fn a_refusal_found_away_from_the_main_menu_waits_for_it() {
    let popup = Popup::new();
    popup.refused(5);
    popup.left_main();
    assert!(popup.take_new(|_| true) == Some(Service::Pando));
}

/// A press of Online shows it every time, and never a second panel for the same press.
#[test]
fn a_press_of_online_still_shows_it() {
    let popup = Popup::new();
    popup.ask(Some(Service::Pando));
    popup.refused(5);
    assert!(popup.take_new(|_| true).is_none(), "the press answers for it");
    popup.ended(Service::Pando, true);
    assert!(popup.take_new(|_| true).is_none());
    assert!(popup.take() == Some(Service::Pando) && popup.take_new(|_| true).is_none());
    for _ in 0..2 {
        popup.ask(Some(Service::Pando));
        popup.refused(5);
        popup.ended(Service::Pando, true);
        assert!(popup.take() == Some(Service::Pando) && popup.take_new(|_| true).is_none());
    }
    // The opening ended for another reason, or the player left: the refusal is still news.
    popup.over();
    popup.ask(Some(Service::Pando));
    popup.refused(5);
    popup.ended(Service::Pando, false);
    assert!(popup.take_new(|_| true).is_some());
}

/// Read under the rows of Online Settings after a sign-in, it does not come up again; for a
/// player who chose another service it does not come up at all.
#[test]
fn words_already_read_or_no_longer_wanted_stay_away() {
    let popup = Popup::new();
    popup.refused(5);
    popup.read(Service::OpenSmash);
    assert!(popup.take_new(|_| true).is_some(), "the other service's words");
    popup.over();
    popup.refused(5);
    popup.read(Service::Pando);
    popup.refused(5);
    assert!(popup.take_new(|_| true).is_none());
    popup.over();
    popup.refused(5);
    popup.put_off();
    assert!(popup.take_new(|_| true).is_none());
    popup.refused(5);
    assert!(popup.take_new(|_| true).is_some(), "back on Pando");
    // Reading nothing does not hide what comes.
    popup.over();
    popup.read(Service::Pando);
    popup.put_off();
    popup.refused(5);
    assert!(popup.take_new(|_| true).is_some());
}

#[test]
fn review_kept_a_failed_job_cannot_retract_an_unread_refusal() {
    use crate::https::pando::{live::Outcome, Barred, Refusal};
    let popup = Popup::new();
    let refusal = Refusal { class: Barred::Other, passes: true, notice: Notice::outside(TOO_NEW.as_bytes()).unwrap() };
    popup.refused(refusal.class as u8);
    let mut current = Outcome::Barred(Box::new(refusal)).notice_update().unwrap();
    if let Some(new) = Outcome::Failed.notice_update() { current = new; }
    assert_eq!(popup.take_new(|_| !current.is_empty()), Some(Service::Pando));
    assert_eq!(current.as_str(), TOO_NEW);
    assert!(Outcome::SignedOut.notice_update().unwrap().is_empty());
}

/// The runtime's side (Switch-only sources).
#[test]
fn the_runtime_says_what_it_knows_and_waits_for_a_free_main_menu() {
    const ACCOUNT: &str = include_str!("../runtime/https_probe/pando_account.rs");
    const PANEL: &str = include_str!("../runtime/dashboard.rs");
    const SWITCH: &str = include_str!("../runtime/quickplay/switch.rs");
    let body = |source: &'static str, from: &str, to: &str| {
        let rest = &source[source.find(from).unwrap_or_else(|| panic!("{from}"))..];
        &rest[..rest.find(to).unwrap()]
    };
    // Every account job is heard: the first of a sign-in and the ones with a saved sign-in. The
    // words stand before the panel can want them.
    let hear = body(ACCOUNT, "fn hear(", "\n}\n");
    assert!(hear.find("service_notice::set(").unwrap() < hear.find("POPUP.refused(refusal.class as u8)").unwrap());
    assert!(hear.contains("Outcome::Fresh(_) | Outcome::SignedOut => POPUP.over(),"), "a failure is no answer");
    assert_eq!(ACCOUNT.matches("hear(&outcome);").count(), 2);
    for start in ["fn sign_out(&mut self)", "fn start_in(&mut self"] { assert!(body(ACCOUNT, start, "\n    }\n").contains("POPUP.over();"), "{start}"); }
    // Any tile of a settled main menu: no dialog, no popup, no picker, no other scene.
    let main = body(PANEL, "unsafe fn main_service_button(", "\n}\n");
    let free = main.find("top.settled_main(settled)) {\n        if super::parked::news()").expect("free");
    // SSC's own words about a kept room first; its minute runs.
    assert!(main[free..].contains("} else if let Some(service) = notice_due() {"));
    assert!(main.find("if !super::local_scene::main_menu() { return; }").unwrap() < free && main.find("PICK.load(Ordering::Acquire) != 0").unwrap() < free);
    assert!(main[free..].contains("top.tile == ONLINE_TILE") && main[free..].contains("switch::auto_request()"), "a take-up is as before");
    let due = body(PANEL, "fn notice_due()", "\n}\n");
    assert!(due.contains("take_new(|service| peek(service).is_some_and(|notice| !notice.is_empty()))"));
    assert!(body(PANEL, "unsafe fn paint_status(", "\n}\n").contains("POPUP.read(service);"));
    assert!(body(SWITCH, "fn select(id: ServiceId)", "\n}\n").contains("POPUP.put_off();"));
}

/// The panel about an untested simulation number (Switch-only sources): over a free main menu with
/// OpenSmash chosen, and no press of Online goes through before it.
#[test]
fn online_waits_for_the_panel_about_an_untested_number() {
    const PANEL: &str = include_str!("../runtime/dashboard.rs");
    const ENTRY: &str = include_str!("../runtime/quickplay.rs");
    let body = |source: &'static str, from: &str, to: &str| {
        let rest = &source[source.find(from).unwrap_or_else(|| panic!("{from}"))..];
        &rest[..rest.find(to).unwrap()]
    };
    let waits = body(ENTRY, "fn untested_waits()", "\n}\n");
    assert!(waits.contains("selection::selected() == Some(ServiceId::OpenSmash) && crate::service_notice::UNTESTED.waits()"));
    let press = body(ENTRY, "pub(super) fn allow_online_decision(", "\n}\n");
    assert!(press.find("if untested_waits() { return false; }").unwrap() < press.find("online_decision(owns_input)").unwrap());
    let main = body(PANEL, "unsafe fn main_service_button(", "\n}\n");
    let up = main.find("} else if super::quickplay::untested_waits() && crate::service_notice::UNTESTED.take() {").unwrap();
    assert!(main.find("top.settled_main(settled)) {\n        if super::parked::news()").unwrap() < up && up < main.find("notice_due()").unwrap());
    assert!(main[up..].contains("NOTICE_OF.store(UNTESTED_NOTICE, Ordering::Relaxed);"));
    assert!(body(PANEL, "unsafe fn draw_notice(", "\n}\n").contains("of == UNTESTED_NOTICE { Some(crate::service_notice::UNTESTED_TEXT) }"));
    // The whole text is on the panel.
    assert_eq!(Notice::own(UNTESTED_TEXT).as_str(), UNTESTED_TEXT);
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
