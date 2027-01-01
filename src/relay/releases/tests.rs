use super::*;
use crate::https::response;

const SIM_H: &str = "/* The simulation version: SIM_VERSION is named here too.\n * #define is not one in a comment. */\n#pragma once\n\n#define SIM_VERSION @u\n";
const NET_H: &str = "#include \"recomp.h\"\n#define NET_PROTOCOL    @P             /* a private room's relay */\n\
    #define NET_PROTOCOL_V3 @Q             /* the lobby's */\n#define NET_PROTOCOL_DEFAULT NET_PROTOCOL   /* (3 once) */\n\
    /* 3 = 0.6.4 */\n#define NET_CLIENT_LEVEL @L\nvoid net_part_key(char *out, size_t n);\n";

fn answer(status: u16, kind: &str, body: &str) -> io::Result<Response> {
    response(format!("HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes())
}
fn release(tag: &str, test: bool) -> io::Result<Response> {
    answer(200, "application/json; charset=utf-8",
        &format!(r#"{{"author":{{"tag_name":"v9.9.9"}},"tag_name":"{tag}","draft":false,"prerelease":{test},"assets":[{{"name":"a"}}],"body":"level 7 \u00e9"}}"#))
}
fn numbers(c: u16, simulation: u32, level: u16) -> Numbers { Numbers { version: [0, 6, c], simulation, level, protocols: [2, 3] } }
fn from_github(numbers: Numbers) -> Report { Report { numbers, source: Source::GitHub, ..Report::BUILT_IN } }

/// A whole GitHub of one release; gives what a check found and the targets it asked for.
fn github(held: &Report, latest: Numbers) -> (io::Result<Option<Report>>, Vec<String>) {
    let mut asked = Vec::new();
    let result = check(held, "2026-12-31", |host, request| {
        let text = std::str::from_utf8(request.bytes()).unwrap();
        let target = text.split(' ').nth(1).unwrap().to_owned();
        assert!(text.contains(&format!("\r\nHost: {}\r\n", host.to_str().unwrap())));
        let [a, b, c] = latest.version;
        let found = match target.rsplit('/').next().unwrap() {
            "latest" => { assert_eq!(host, API); release(&format!("v{a}.{b}.{c}"), false) }
            file => {
                assert!(host == RAW && target.contains(&format!("/v{a}.{b}.{c}/runtime/")), "{target}");
                let text = if file == "sim_version.h" { SIM_H.replace('@', &latest.simulation.to_string()) } else {
                    NET_H.replace("@P", &latest.protocols[0].to_string()).replace("@Q", &latest.protocols[1].to_string())
                        .replace("@L", &latest.level.to_string())
                };
                answer(200, "text/plain; charset=utf-8", &text)
            }
        };
        asked.push(target);
        found
    });
    (result, asked)
}

#[test]
fn every_join_carries_the_followed_level_and_the_built_simulation_number() {
    use crate::relay::{join, name, official::Region};
    let ends = |level: &[u8; 4]| {
        assert_eq!(&join([1; 8], name("A"))[116..], [b"WS\0\0\0\x05\0", &level[..]].concat());
        let official = Region::Europe.admission([1; 8], name("A"), "private", b"ticket").unwrap();
        assert!(official.bytes.bytes().ends_with(&[b"ticket", &level[..]].concat()));
    };
    ends(b"CV\0\x03");
    from_github(numbers(8, 5, 4)).adopt();
    ends(b"CV\0\x04");
    // Never below the level this build was made for.
    from_github(numbers(8, 5, 2)).adopt();
    ends(b"CV\0\x03");
}

#[test]
fn only_the_level_of_the_same_line_and_simulation_is_followed() {
    assert_eq!(follow(&BUILT), Ok(3));
    assert_eq!(follow(&numbers(7, 5, 3)), Ok(3));
    assert_eq!(follow(&numbers(8, 5, 4)), Ok(4));
    assert_eq!(follow(&numbers(8, 6, 4)), Err(Kept::Simulation));
    assert_eq!(follow(&Numbers { protocols: [2, 4], ..numbers(8, 5, 4) }), Err(Kept::Protocol));
    assert_eq!(follow(&Numbers { protocols: [3, 3], ..numbers(8, 5, 4) }), Err(Kept::Protocol));
    assert_eq!(follow(&Numbers { version: [0, 7, 0], ..BUILT }), Err(Kept::Line));
    assert_eq!(follow(&Numbers { version: [1, 6, 9], ..BUILT }), Err(Kept::Line));
    assert_eq!(follow(&numbers(4, 5, 3)), Err(Kept::Older));
    assert_eq!(follow(&numbers(8, 5, 2)), Err(Kept::Level));
    assert_eq!(follow(&numbers(8, 5, 100)), Err(Kept::Level));
}

/// 0.6.2 to 0.6.7 as published (2026-12-15 to 2026-12-31), for a build made for 0.6.5.
#[test]
fn the_releases_of_december_2026() {
    for (patch, simulation, level, expected) in [
        (2, 1, 2, Err(Kept::Older)), (3, 1, 2, Err(Kept::Older)), (4, 5, 3, Err(Kept::Older)),
        (5, 5, 3, Ok(3)), (6, 5, 3, Ok(3)), (7, 5, 3, Ok(3)),
    ] {
        assert_eq!(follow(&numbers(patch, simulation, level)), expected, "0.6.{patch}");
    }
}

#[test]
fn a_check_reads_the_numbers_at_the_tag_of_the_release() {
    let (found, asked) = github(&Report::BUILT_IN, numbers(8, 5, 4));
    let found = found.unwrap().unwrap();
    assert_eq!(found, Report { date: "2026-12-31".into(), ..from_github(numbers(8, 5, 4)) });
    assert_eq!(asked, ["/repos/OpenSmash-Ultimate/OpenSmash-Ultimate/releases/latest",
        "/OpenSmash-Ultimate/OpenSmash-Ultimate/v0.6.8/runtime/sim_version.h",
        "/OpenSmash-Ultimate/OpenSmash-Ultimate/v0.6.8/runtime/net.h"]);
    assert_eq!(found.adopt(), "opensmash numbers version=0.6.8 simulation=5 level=4 source=github");
    assert_eq!(numbers::level(), 4);
    // The same release again: one request and nothing new.
    let (again, asked) = github(&found, numbers(8, 5, 4));
    assert!(again.unwrap().is_none() && asked.len() == 1);
}

#[test]
fn another_simulation_number_is_kept_in_the_file_and_not_sent() {
    let held = from_github(numbers(8, 5, 4));
    let left = github(&held, numbers(9, 6, 5)).0.unwrap().unwrap();
    assert_eq!((left.numbers, left.source, left.newest), (held.numbers, Source::GitHub, Some(numbers(9, 6, 5))));
    assert_eq!(left.adopt(), "opensmash numbers version=0.6.8 simulation=5 level=4 source=github not_followed=0.6.9/6/5/2/3 why=simulation");
    assert_eq!(numbers::level(), 4, "the old one is kept");
    assert_eq!(github(&left, numbers(9, 6, 5)).1.len(), 1, "known already");
    let line = github(&Report::BUILT_IN, Numbers { version: [0, 7, 0], ..BUILT }).0.unwrap().unwrap().adopt();
    assert_eq!(line, "opensmash numbers version=0.6.5 simulation=5 level=3 source=built-in not_followed=0.7.0/5/3/2/3 why=line");
    // A file that an older SSC left behind, after an update to this one.
    let waiting = Report { newest: Some(numbers(9, 5, 5)), ..Report::BUILT_IN };
    assert_eq!(waiting.adopt(), "opensmash numbers version=0.6.9 simulation=5 level=5 source=github");
}

#[test]
fn an_older_wrong_or_oversized_answer_changes_nothing() {
    let (older, asked) = github(&from_github(numbers(8, 5, 4)), numbers(7, 5, 3));
    assert!(older.unwrap().is_none() && asked.len() == 1);
    assert!(github(&Report::BUILT_IN, numbers(4, 5, 3)).0.unwrap().is_none());
    let first = |found: fn() -> io::Result<Response>| check(&Report::BUILT_IN, "", |_, _| found());
    for found in [
        || release("v0.6.8-rc.1", false), || release("0.6.8", false), || release("v0.6", false), || release("v0.6.8.1", false),
        || release("v0.6.8", true), || release("v0.6.99999", false),
        || answer(403, "application/json", r#"{"message":"API rate limit exceeded"}"#),
        || answer(302, "application/json", ""), || answer(200, "text/html", "<html>"),
        || answer(200, "application/json", r#"{"tag_name":"v0.6.8","tag_name":"v0.6.9","draft":false,"prerelease":false}"#),
        || answer(200, "application/json", &"x".repeat(https::BODY_LIMIT + 1)),
        || Err(io::ErrorKind::TimedOut.into()),
    ] as [fn() -> io::Result<Response>; 12] {
        assert!(first(found).is_err());
    }
    // A source file without the number, with two of them, or with something else in its place.
    for source in ["", "#define SIM_VERSION\n", "#define SIM_VERSION SIX\n", "#define SIM_VERSION 5u\n#define SIM_VERSION 6u\n",
                   "#define SIM_VERSION_OLD 5u\n", "#define SIM_VERSION 99999999999u\n", "404: Not Found"] {
        let found = check(&Report::BUILT_IN, "", |host, request| {
            if host == API { return release("v0.6.8", false); }
            let net = request.bytes().windows(6).any(|w| w == b"/net.h");
            answer(200, "text/plain", if net { NET_H } else { source })
        });
        assert!(found.is_err(), "{source}");
    }
    assert_eq!(numbers::level(), 3);
}

#[test]
fn a_check_sends_a_plain_request_and_nothing_of_the_player() {
    let mut seen = 0;
    let _ = check(&Report::BUILT_IN, "", |_, request| {
        seen += 1;
        assert_eq!(std::str::from_utf8(request.bytes()).unwrap(), format!("GET {LATEST} HTTP/1.1\r\nHost: api.github.com\r\n\
            Connection: close\r\nAccept-Encoding: identity\r\nAccept: application/json\r\nUser-Agent: SmashSwitchConnect/{}\r\n\r\n",
            env!("CARGO_PKG_VERSION")));
        Err(io::ErrorKind::NotConnected.into())
    });
    assert_eq!(seen, 1, "no second try");
}

#[test]
fn a_player_can_write_the_file_and_the_same_rule_holds() {
    let hand = Report::parse(b"\xef\xbb\xbf; mine\r\n Version = 0.6.8 \r\nsimulation=5\r\nlevel=4\r\n").unwrap();
    assert_eq!((hand.numbers, hand.source, hand.checked), (numbers(8, 5, 4), Source::Hand, None));
    assert_eq!(hand.adopt(), "opensmash numbers version=0.6.8 simulation=5 level=4 source=hand");
    let other = Report::parse(b"version=0.6.8\nsimulation=6\nlevel=4\n").unwrap();
    assert_eq!(other.adopt(), "opensmash numbers version=0.6.5 simulation=5 level=3 source=built-in not_followed=0.6.8/6/4/2/3 why=simulation");
    // A change by hand in a file SSC wrote makes it the player's.
    let text = from_github(numbers(7, 5, 3)).render().replace("\nlevel=3\n", "\nlevel=4\n");
    assert_eq!(Report::parse(text.as_bytes()).unwrap().source, Source::Hand);
    // An older release than the player's does not take its place; the same one does.
    assert!(github(&hand, numbers(7, 5, 3)).0.unwrap().is_none());
    assert_eq!(github(&hand, numbers(8, 5, 3)).0.unwrap().unwrap(), Report { date: "2026-12-31".into(), ..from_github(numbers(8, 5, 3)) });
}

#[test]
fn a_damaged_file_is_not_used() {
    for bad in ["", "version=0.6.8", "version=0.6.8\nsimulation=5\n", "version=0.6\nsimulation=5\nlevel=3", "version=0.6.8\nsimulation=5\nlevel=-3",
                "version=0.6.8\nsimulation=5\nlevel=70000", "version=0.6.8\nsimulation=5\nlevel=3\nlevel=4", "version=0.6.8\nsimulation=5\nlevel=3\nwhat",
                "version=0.6.8\nsimulation=5\nlevel=3\nchecked=-1", "version=0.6.8\nsimulation=5\nlevel=3\nnewest=0.6.9/6", "version=0.6.8\nsimulation=5\nlevel=3\nlevle=4"] {
        assert_eq!(Report::parse(bad.as_bytes()), None, "{bad}");
    }
    assert_eq!(Report::parse(&[0xff; 8]), None);
    let long = format!("version=0.6.8\nsimulation=5\nlevel=3\n;{}", "x".repeat(FILE_LIMIT));
    assert_eq!(Report::parse(long.as_bytes()), None);
}

#[test]
fn the_file_keeps_what_was_read() {
    let root = std::env::temp_dir().join(format!("ssc-osversion-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    assert_eq!(load(&root), (Report::BUILT_IN, true));
    for report in [
        Report { checked: Some(1_798_761_600), ..Report::BUILT_IN },
        Report { date: "2026-12-31".into(), checked: Some(7), newest: Some(numbers(9, 6, 5)), ..from_github(numbers(8, 5, 4)) },
        Report { source: Source::Hand, ..from_github(numbers(8, 5, 4)) },
    ] {
        save(&root, &report).unwrap();
        assert_eq!(load(&root), (report, true));
        assert!(!root.join(STAGED).exists());
    }
    fs::write(root.join(FILE), "version=0.6.8\nlevel\n").unwrap();
    assert_eq!(load(&root), (Report::BUILT_IN, false), "left for the player to see");
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn a_day_is_written_as_a_date() {
    for (unix, text) in [(0, "1970-01-01"), (951_782_400, "2000-02-29"), (1_798_761_599, "2026-12-31"), (1_798_761_600, "2027-01-01")] {
        assert_eq!(day(unix), text);
    }
}

#[test]
fn a_line_in_the_settings_file_switches_it_off() {
    let root = std::env::temp_dir().join(format!("ssc-osversion-ini-{}", std::process::id()));
    fs::create_dir_all(&root).unwrap();
    assert!(!switched_off(&root), "no file");
    let off = |text: &str| { fs::write(root.join("config.ini"), text).unwrap(); switched_off(&root) };
    assert!(off("[pando]\nplatform = auto\n\n[OpenSmash]\r\nVersion_Check = OFF\r\n"));
    for on in ["", "[opensmash]\nversion_check = on\n", "[pando]\nversion_check = off\n", "; [opensmash]\nversion_check = off\n"] {
        assert!(!off(on), "{on}");
    }
    fs::remove_dir_all(root).unwrap();
}

const HOUR: i64 = 60 * 60 * 1000;

#[test]
fn a_check_runs_once_in_twelve_hours_also_over_a_restart() {
    let mut turn = Turn::new();
    assert_eq!(turn.next(0, false), None, "only while OpenSmash is connected");
    assert_eq!(turn.next(0, true), Some(true));
    assert_eq!(turn.next(1, true), None, "one at a time");
    turn.finished(3);
    assert_eq!(turn.next(12 * HOUR - 1, true), None, "also after a failed one");
    assert_eq!(turn.next(12 * HOUR, true), Some(true));
    for (checked, unix, due) in [(Some(100), Some(100 + 11 * 3600), false), (Some(100), Some(100 + 12 * 3600), true),
                                 (Some(100), Some(99), true), (None, Some(100), true), (Some(100), None, true)] {
        let mut turn = Turn::new();
        turn.resume(checked, unix, 5_000);
        assert_eq!(turn.next(5_000, true).is_some(), due, "{checked:?} {unix:?}");
    }
}

#[test]
fn update_required_asks_at_once_and_tries_again_once() {
    for online in [true, false] {
        let mut turn = Turn::new();
        turn.resume(Some(0), Some(2 * 3600), 1000);
        turn.refused(3, online);
        assert_eq!((turn.answer(online), turn.answer(!online)), (None, Some(false)));
        assert_eq!(turn.next(1000, false), Some(true));
        assert_eq!(turn.answer(online), None);
        turn.finished(4);
        assert_eq!((turn.answer(online), turn.answer(online)), (Some(true), Some(false)));
        // Refused again with the new level: the file is read, GitHub is not asked, no second try.
        turn.refused(4, online);
        assert_eq!(turn.next(2000, false), Some(false));
        turn.finished(4);
        assert_eq!(turn.answer(online), Some(false));
        // An hour later it may ask again.
        turn.refused(4, online);
        assert_eq!(turn.next(1000 + HOUR, false), Some(true));
        turn.finished(4);
        assert_eq!(turn.answer(online), Some(false), "nothing newer: no new try");
    }
}

#[test]
fn a_refusal_during_an_ordinary_check_is_not_lost() {
    let mut turn = Turn::new();
    assert_eq!(turn.next(0, true), Some(true));
    turn.refused(3, true);
    turn.finished(3);
    assert_eq!(turn.answer(true), None);
    assert_eq!(turn.next(1, false), Some(false));
}

/// The Switch-only side, pinned by its sources.
#[test]
fn the_runtime_asks_from_the_account_helper_and_only_for_opensmash() {
    let trial = include_str!("../../runtime/https_probe/trial.rs");
    let turns = &trial[trial.find("fn next_turn(&mut self)").unwrap()..];
    let turns = &turns[..turns.find("\n    }\n").unwrap()];
    assert!(turns.contains("Next::Nothing => if let Some(ask) = super::numbers::due() {"));
    assert!(turns.contains("self.turns.occupy();"), "a sign-in waits for it");
    let side = include_str!("../../runtime/https_probe/numbers.rs");
    assert!(side.contains("crate::runtime::quickplay::opensmash_admitted()"));
    assert!(!side.contains("login") && !side.contains("SDK_ORIGIN") && !side.contains("request_with_auth"));
    let editor = include_str!("../../runtime/editor.rs");
    assert!(editor.contains("if reason == 8 && super::quickplay::on_opensmash() { super::https_probe::numbers::refused(true); }"));
    for hook in [include_str!("../../runtime/dashboard.rs"), include_str!("../../runtime/quickplay/lease.rs")] {
        assert!(!hook.contains("numbers::"), "never on a game thread");
    }
}
