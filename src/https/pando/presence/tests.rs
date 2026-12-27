use super::*;
use crate::https::Response;

const DEVICE: &[u8; 32] = b"0123456789abcdef0123456789abcdef";
const BEARER: &[u8] = b"fixture-bearer-aaaaaaaaaaaaaaaa";

fn session() -> Session<'static> { Session { origin: super::super::ORIGIN.as_bytes(), device: DEVICE, bearer: BEARER } }

fn text(report: Report) -> String { String::from_utf8(request(&session(), report).unwrap().bytes().to_vec()).unwrap() }

fn body(report: Report) -> String { text(report).split("\r\n\r\n").nth(1).unwrap().to_owned() }

#[test]
fn a_report_is_one_signed_in_post_with_the_platforms_spelling_and_no_app_field() {
    let eden = text(Report::Playing(Platform::Eden));
    assert!(eden.starts_with("POST /api/presence HTTP/1.1\r\nHost: pandoproject.net\r\n"), "{eden}");
    assert!(eden.contains("\r\nAuthorization: Bearer fixture-bearer-aaaaaaaaaaaaaaaa\r\n"), "{eden}");
    assert!(eden.contains(&format!("\r\nUser-Agent: SmashSwitchConnect/{}\r\n", env!("CARGO_PKG_VERSION"))), "{eden}");
    assert_eq!(body(Report::Playing(Platform::Eden)),
               r#"{"status":2,"detail":"","title_id":"01006A800016E000","game":"Super Smash Bros. Ultimate"}"#);
    assert_eq!(body(Report::Playing(Platform::Switch)),
               r#"{"status":2,"detail":"","title_id":"01006a800016e000","game":"Super Smash Bros. Ultimate"}"#);
    assert_eq!(body(Report::Offline), r#"{"status":0,"detail":""}"#);
    for report in [Report::Playing(Platform::Eden), Report::Playing(Platform::Switch), Report::Offline] {
        let lower = text(report).to_ascii_lowercase();
        for absent in ["app_field", "cookie", "device", "account"] { assert!(!lower.contains(absent), "{absent}: {lower}"); }
    }
    // Another origin's session is never sent anywhere.
    let other = Session { origin: b"example.net", device: DEVICE, bearer: BEARER };
    assert!(request(&other, Report::Offline).is_err());
}

#[test]
fn a_200_is_taken_whatever_its_body_and_400_or_401_sign_out() {
    let reply = |status, json| -> io::Result<Response> { Ok(Response { status, json_content: json, body: Scratch::concat(&[&b"{}"[..]]) }) };
    assert_eq!(answer(&reply(200, true)), Answer::Ok(()));
    assert_eq!(answer(&reply(200, false)), Answer::Ok(()));
    assert_eq!(answer(&reply(400, true)), Answer::SignedOut);
    assert_eq!(answer(&reply(401, false)), Answer::SignedOut);
    assert_eq!(answer(&reply(500, true)), Answer::Failed);
    assert_eq!(answer(&Err(io::ErrorKind::TimedOut.into())), Answer::Failed);
}

#[test]
fn eden_if_either_fact_says_emulator_switch_only_if_both_say_console() {
    use Fact::*;
    assert_eq!(detect(Emulator, Emulator), Detected::Eden);
    assert_eq!(detect(Emulator, Console), Detected::Eden, "one fact covers our Eden");
    assert_eq!(detect(Console, Emulator), Detected::Eden, "the other covers eden-nx");
    assert_eq!(detect(Emulator, Unknown), Detected::Eden);
    assert_eq!(detect(Unknown, Emulator), Detected::Eden);
    assert_eq!(detect(Console, Console), Detected::Switch);
    for (a, b) in [(Console, Unknown), (Unknown, Console), (Unknown, Unknown)] {
        assert_eq!(detect(a, b), Detected::NotDetected, "{a:?} {b:?}");
    }
}

#[test]
fn the_players_choice_wins_and_auto_without_a_detection_reports_nothing() {
    for detected in [Detected::Eden, Detected::Switch, Detected::NotDetected] {
        assert_eq!(platform(Choice::Eden, detected), Some(Platform::Eden));
        assert_eq!(platform(Choice::Switch, detected), Some(Platform::Switch));
    }
    assert_eq!(platform(Choice::Auto, Detected::Eden), Some(Platform::Eden));
    assert_eq!(platform(Choice::Auto, Detected::Switch), Some(Platform::Switch));
    assert_eq!(platform(Choice::Auto, Detected::NotDetected), None);
    assert_eq!(row(Choice::Auto, Detected::Eden), "Shown on Pando as: Auto (Eden)");
    assert_eq!(row(Choice::Auto, Detected::NotDetected), "Shown on Pando as: Auto (not detected)");
    assert_eq!(row(Choice::Eden, Detected::Switch), "Shown on Pando as: Eden");
    assert_eq!(row(Choice::Switch, Detected::Eden), "Shown on Pando as: Switch");
    // Before anything is read or found: Auto, not detected, nothing reported. No test writes
    // the shared one.
    assert_eq!((SHOWN.choice(), SHOWN.detected(), SHOWN.platform()), (Choice::Auto, Detected::NotDetected, None));
    let shown = Shown::new();
    assert_eq!((shown.choice(), shown.detected(), shown.platform()), (Choice::Auto, Detected::NotDetected, None));
    shown.set_detected(Detected::Switch);
    assert_eq!(shown.platform(), Some(Platform::Switch));
    shown.set_choice(Choice::Eden);
    assert_eq!((shown.platform(), shown.row()), (Some(Platform::Eden), "Shown on Pando as: Eden"));
    for text in [row(Choice::Auto, Detected::NotDetected), row(Choice::Eden, Detected::Eden)] {
        assert!(!text.to_ascii_lowercase().contains("refus"));
    }
}

#[test]
fn one_report_per_60_s_a_change_at_once_and_status_0_only_after_a_report() {
    let mut schedule = Schedule::new();
    assert_eq!(schedule.due(100, None, false), None, "nothing to show, nothing sent");
    assert_eq!(schedule.due(100, None, true), None, "leaving before any report sends nothing");
    assert_eq!(schedule.due(100, Some(Platform::Eden), false), Some(Report::Playing(Platform::Eden)));
    assert_eq!(schedule.due(100, Some(Platform::Eden), false), None);
    assert_eq!(schedule.due(159, Some(Platform::Eden), false), None);
    assert_eq!(schedule.due(160, Some(Platform::Eden), false), Some(Report::Playing(Platform::Eden)), "every 60 s");
    assert_eq!(schedule.due(170, Some(Platform::Switch), false), Some(Report::Playing(Platform::Switch)), "a change at once");
    assert_eq!(schedule.due(171, Some(Platform::Switch), false), None);
    assert_eq!(schedule.due(172, None, false), Some(Report::Offline), "back to Auto, not detected");
    assert_eq!(schedule.due(173, None, false), None);
    assert_eq!(schedule.due(174, Some(Platform::Eden), false), Some(Report::Playing(Platform::Eden)));
    assert_eq!(schedule.due(175, Some(Platform::Eden), true), Some(Report::Offline), "leaving");
    assert_eq!(schedule.due(176, Some(Platform::Eden), true), None, "status 0 once");
}

#[test]
fn the_choice_is_saved_as_a_word_and_anything_else_is_auto() {
    let root = std::env::temp_dir().join(format!("ssc-pando-shown-as-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    assert_eq!(stored(&root), Choice::Auto);
    for expected in [Choice::Eden, Choice::Switch, Choice::Auto, Choice::Eden] {
        let (choice, written) = step(&root);
        written.unwrap();
        assert_eq!(choice, expected);
    }
    assert_eq!(fs::read(root.join(FILE)).unwrap(), b"eden");
    for junk in [&b"EDEN"[..], b"console", b"", b"switch-ish"] {
        fs::write(root.join(FILE), junk).unwrap();
        assert_eq!(stored(&root), Choice::Auto, "{junk:?}");
    }
    fs::write(root.join(FILE), b"switch\r\n").unwrap();
    assert_eq!(stored(&root), Choice::Switch);
    fs::remove_dir_all(&root).unwrap();
}
