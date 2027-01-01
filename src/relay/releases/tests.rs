use super::*;

const SIM_H: &str = "/* The simulation version: SIM_VERSION is named here too.\n * #define is not one in a comment. */\n#pragma once\n\n#define SIM_VERSION @u\n";
const NET_H: &str = "#include \"recomp.h\"\n#define NET_PROTOCOL    @P             /* a private room's relay */\n\
    #define NET_PROTOCOL_V3 @Q             /* the lobby's */\n#define NET_PROTOCOL_DEFAULT NET_PROTOCOL   /* (3 once) */\n\
    /* 3 = 0.6.4 */\n#define NET_CLIENT_LEVEL @L\nvoid net_part_key(char *out, size_t n);\n";

fn answer(status: u16, kind: &str, body: &str) -> io::Result<Answer> {
    read(format!("HTTP/1.1 {status} X\r\nContent-Type: {kind}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes())
}
/// The headers as GitHub sends them, and no body.
fn bare(status: u16, headers: &str) -> io::Result<Answer> {
    read(format!("HTTP/1.1 {status} X\r\n{headers}Content-Length: 0\r\n\r\n").as_bytes())
}
fn release(tag: &str, test: bool) -> io::Result<Answer> {
    answer(200, "application/json; charset=utf-8",
        &format!(r#"{{"author":{{"tag_name":"v9.9.9"}},"tag_name":"{tag}","draft":false,"prerelease":{test},"assets":[{{"name":"a"}}],"body":"level 7 \u00e9"}}"#))
}
fn numbers(c: u16, simulation: u32, level: u16) -> Numbers { of([0, 6, c], simulation, level) }
fn of(version: [u16; 3], simulation: u32, level: u16) -> Numbers { Numbers { version, simulation, level, protocols: [2, 3] } }
fn from_github(numbers: Numbers) -> Report { Report { numbers, source: Source::GitHub, ..Report::BUILT_IN } }

/// A whole GitHub of one release; gives what a check found and the targets it asked for.
fn github(held: &Report, latest: Numbers) -> (io::Result<Option<Report>>, Vec<String>) {
    let [a, b, c] = latest.version;
    let mut held = held.clone();
    let (newer, asked) = github_by(&mut held, latest, &mut |_| release(&format!("v{a}.{b}.{c}"), false));
    (newer.map(|newer| newer.then_some(held)), asked)
}
/// The same with the API's own answer, which gets the text of its request.
fn github_by(held: &mut Report, latest: Numbers, api: &mut dyn FnMut(&str) -> io::Result<Answer>) -> (io::Result<bool>, Vec<String>) {
    let mut asked = Vec::new();
    let result = check(held, "2026-12-31", |host, request| {
        let text = std::str::from_utf8(request.bytes()).unwrap();
        let target = text.split(' ').nth(1).unwrap().to_owned();
        assert!(text.contains(&format!("\r\nHost: {}\r\n", host.to_str().unwrap())));
        let [a, b, c] = latest.version;
        let found = match target.rsplit('/').next().unwrap() {
            "latest" if host == API => api(text),
            "latest" => {
                assert!(host == SITE && !text.contains("If-None-Match"));
                bare(302, &format!("Location: https://github.com/OpenSmash-Ultimate/OpenSmash-Ultimate/releases/tag/v{a}.{b}.{c}\r\n"))
            }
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
    from_github(numbers(8, 5, 4)).adopt(false);
    ends(b"CV\0\x04");
    // Never below the level this build was made for.
    from_github(numbers(8, 5, 2)).adopt(false);
    ends(b"CV\0\x03");
}

#[test]
fn every_version_with_the_same_message_forms_is_followed() {
    for simulation_too in [false, true] {
        let follow = |reported| follow(&reported, simulation_too);
        assert_eq!(follow(BUILT), Ok((5, 3)));
        assert_eq!(follow(numbers(7, 5, 3)), Ok((5, 3)));
        assert_eq!(follow(numbers(8, 5, 4)), Ok((5, 4)));
        // The simulation number only if the player asked for it, and only a higher one.
        assert_eq!(follow(numbers(8, 6, 4)), if simulation_too { Ok((6, 4)) } else { Err(Kept::Simulation) });
        assert_eq!(follow(numbers(8, 6, 3)), if simulation_too { Ok((6, 3)) } else { Err(Kept::Simulation) });
        assert_eq!(follow(numbers(8, 4, 4)), Err(Kept::Simulation));
        // The version line does not matter, only the message forms do.
        for version in [[0, 6, 8], [0, 7, 0], [0, 10, 0], [1, 0, 0], [1, 6, 9], [12, 34, 567]] {
            assert_eq!(follow(of(version, 5, 3)), Ok((5, 3)));
            assert_eq!(follow(of(version, 5, 4)), Ok((5, 4)));
            assert_eq!(follow(of(version, 6, 4)), if simulation_too { Ok((6, 4)) } else { Err(Kept::Simulation) });
            for protocols in [[2, 4], [3, 3], [1, 3], [3, 4]] {
                for simulation in [5, 6] {
                    assert_eq!(follow(Numbers { protocols, ..of(version, simulation, 4) }), Err(Kept::Protocol));
                }
            }
            // A new line that counts from 1 again.
            assert_eq!(follow(of(version, 1, 1)), Err(Kept::Simulation));
            assert_eq!(follow(of(version, 5, 1)), Err(Kept::Level));
        }
        for version in [[0, 6, 4], [0, 5, 99], [0, 0, 70]] {
            assert_eq!(follow(of(version, 5, 4)), Err(Kept::Older));
        }
        assert_eq!(follow(numbers(8, 5, 2)), Err(Kept::Level));
        assert_eq!(follow(numbers(8, 5, 100)), Err(Kept::Level));
    }
}

/// The number the player chose to follow is in every JOIN, and a room of ours admits the same one.
#[test]
fn a_followed_simulation_number_is_sent_logged_and_given_back() {
    use crate::relay::{admission, join, name, official::Region, Admission};
    let left = github(&from_github(numbers(8, 5, 4)), numbers(9, 6, 5)).0.unwrap().unwrap();
    let built = join([1; 8], name("A"));
    assert_eq!(left.adopt(true), "opensmash numbers version=0.6.9 simulation=6 level=5 source=github \
        simulation_source=github follow_simulation=on");
    let followed = join([1; 8], name("A"));
    assert_eq!(&followed[116..], b"WS\0\0\0\x06\0CV\0\x05");
    let official = Region::Europe.admission([1; 8], name("A"), "private", b"ticket").unwrap();
    assert_eq!(&official.bytes.bytes()[116..], b"WS\0\0\0\x06\0TK\0\x06ticketCV\0\x05");
    assert!(matches!(admission(&followed), Some(Admission::Join(..))));
    assert!(matches!(admission(&built), Some(Admission::Refuse(_, 6))), "another fight is computed there");
    // Switched off again: the numbers from before are still in the file.
    assert_eq!(left.adopt(false), "opensmash numbers version=0.6.8 simulation=5 level=4 source=github \
        simulation_source=built-in follow_simulation=off not_followed=0.6.9/6/5/2/3 why=simulation");
    assert_eq!(numbers::used(), (5, 4));
    // By hand the same, and the line says so.
    let hand = Report::parse(b"version=0.6.8\nsimulation=7\nlevel=4\n").unwrap();
    assert_eq!(hand.adopt(true), "opensmash numbers version=0.6.8 simulation=7 level=4 source=hand \
        simulation_source=hand follow_simulation=on");
    // In a new line the same, and the switch holds there too.
    let line = github(&Report::BUILT_IN, of([0, 7, 0], 6, 3)).0.unwrap().unwrap();
    assert_eq!(line.adopt(true), "opensmash numbers version=0.7.0 simulation=6 level=3 source=github \
        simulation_source=github follow_simulation=on");
    assert_eq!(numbers::used(), (6, 3));
    assert!(line.adopt(false).ends_with("simulation_source=built-in follow_simulation=off not_followed=0.7.0/6/3/2/3 why=simulation"));
    assert_eq!(numbers::used(), (5, 3));
}

/// 0.6.2 to 0.6.7 as published (2026-12-15 to 2026-12-31), for a build made for 0.6.5.
#[test]
fn the_releases_of_december_2026() {
    for (patch, simulation, level, expected) in [
        (2, 1, 2, Err(Kept::Older)), (3, 1, 2, Err(Kept::Older)), (4, 5, 3, Err(Kept::Older)),
        (5, 5, 3, Ok((5, 3))), (6, 5, 3, Ok((5, 3))), (7, 5, 3, Ok((5, 3))),
    ] {
        assert_eq!(follow(&numbers(patch, simulation, level), false), expected, "0.6.{patch}");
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
    assert_eq!(found.adopt(false), "opensmash numbers version=0.6.8 simulation=5 level=4 source=github simulation_source=built-in follow_simulation=off");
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
    assert_eq!(left.adopt(false), "opensmash numbers version=0.6.8 simulation=5 level=4 source=github simulation_source=built-in follow_simulation=off not_followed=0.6.9/6/5/2/3 why=simulation");
    assert_eq!(numbers::level(), 4, "the old one is kept");
    assert_eq!(github(&left, numbers(9, 6, 5)).1.len(), 1, "known already");
    // A file that an older SSC left behind, after an update to this one.
    let waiting = Report { newest: Some(numbers(9, 5, 5)), ..Report::BUILT_IN };
    assert_eq!(waiting.adopt(false), "opensmash numbers version=0.6.9 simulation=5 level=5 source=github simulation_source=built-in follow_simulation=off");
}

/// Every step up is taken, as numbers and not as text, and no step back.
#[test]
fn a_new_version_line_is_followed_upwards() {
    let steps = [[0, 6, 8], [0, 6, 10], [0, 7, 0], [0, 9, 9], [0, 10, 0], [0, 10, 12], [0, 99, 0], [1, 0, 0], [1, 0, 1], [2, 0, 0], [10, 0, 0]];
    let mut held = Report::BUILT_IN;
    for (at, version) in steps.into_iter().enumerate() {
        let latest = of(version, 5, 4);
        let (found, asked) = github(&held, latest);
        held = found.unwrap().unwrap();
        assert_eq!(asked.len(), 3);
        assert_eq!(held, Report { date: "2026-12-31".into(), ..from_github(latest) });
        // Also over a restart.
        assert_eq!(Report::parse(held.render().as_bytes()).unwrap(), held);
        let [a, b, c] = version;
        assert_eq!(held.adopt(true), format!("opensmash numbers version={a}.{b}.{c} simulation=5 level=4 source=github \
            simulation_source=built-in follow_simulation=on"));
        assert_eq!(numbers::used(), (5, 4));
        for older in &steps[..at] {
            let (found, asked) = github(&held, of(*older, 5, 5));
            assert!(found.unwrap().is_none() && asked.len() == 1, "{older:?} after {version:?}");
        }
    }
    // The page that names the release when the API refuses, and the player's own file.
    let mut held = Report::BUILT_IN;
    assert!(github_by(&mut held, of([1, 10, 0], 5, 4), &mut |_| bare(403, "")).0.unwrap());
    assert_eq!(held.numbers, of([1, 10, 0], 5, 4));
    let hand = Report::parse(b"version=0.7.0\nsimulation=5\nlevel=4\n").unwrap();
    assert_eq!(hand.adopt(true), "opensmash numbers version=0.7.0 simulation=5 level=4 source=hand simulation_source=built-in follow_simulation=on");
    // What an SSC that stayed within 0.6 left in the file.
    let waiting = Report { newest: Some(of([0, 7, 0], 5, 4)), ..from_github(numbers(8, 5, 3)) };
    assert_eq!(waiting.adopt(true), "opensmash numbers version=0.7.0 simulation=5 level=4 source=github simulation_source=built-in follow_simulation=on");
}

#[test]
fn a_new_line_with_other_message_forms_is_not_followed() {
    let held = from_github(numbers(8, 5, 4));
    for version in [[0, 7, 0], [1, 0, 0]] {
        let latest = Numbers { protocols: [2, 4], ..of(version, 6, 5) };
        let left = github(&held, latest).0.unwrap().unwrap();
        assert_eq!((left.numbers, left.newest), (held.numbers, Some(latest)));
        let [a, b, c] = version;
        assert_eq!(left.adopt(true), format!("opensmash numbers version=0.6.8 simulation=5 level=4 source=github \
            simulation_source=built-in follow_simulation=on not_followed={a}.{b}.{c}/6/5/2/4 why=protocol"));
        assert_eq!(numbers::used(), (5, 4), "so the lobby's Update required is true");
    }
}

/// A new line can have its sources in another place or under other names.
#[test]
fn a_moved_or_renamed_number_keeps_the_last_ones() {
    let gone = || answer(404, "text/plain; charset=utf-8", "404: Not Found");
    let text = |text: String| answer(200, "text/plain; charset=utf-8", &text);
    let sim = || SIM_H.replace('@', "6");
    let net = || NET_H.replace("@P", "2").replace("@Q", "3").replace("@L", "5");
    let without = |source: String, name: &str| {
        let renamed = source.replace(&format!("#define {name} "), &format!("#define NEW_{name} "));
        assert_ne!(renamed, source, "{name}");
        renamed
    };
    let held = Report { etag: MARK.into(), ..from_github(numbers(8, 5, 4)) };
    for version in ["v0.7.0", "v1.0.0"] {
        for case in 0..8 {
            let mut now = held.clone();
            let mut asked = 0;
            let found = check(&mut now, "2027-01-01", |host, request| {
                asked += 1;
                if host == API { return bare_release(version, "\"new\""); }
                let simulation = request.bytes().windows(14).any(|w| w == b"/sim_version.h");
                match (case, simulation) {
                    (0, true) | (1, false) => gone(),
                    (2, true) => text(without(sim(), "SIM_VERSION")),
                    (3, false) => text(without(net(), "NET_PROTOCOL")),
                    (4, false) => text(without(net(), "NET_PROTOCOL_V3")),
                    (5, false) => text(without(net(), "NET_CLIENT_LEVEL")),
                    (6, false) => text(net().replace("NET_PROTOCOL_V3 3", "NET_PROTOCOL_V3 NET_PROTOCOL_NEW")),
                    (_, true) => text(sim()),
                    (_, false) => text(net()),
                }
            });
            if case == 7 { assert!(found.unwrap() && now.newest == Some(of(version.strip_prefix('v').and_then(super::version).unwrap(), 6, 5))); continue; }
            assert_eq!(found.unwrap_err().kind(), io::ErrorKind::InvalidData, "{version} {case}");
            // Nor the mark: the next check reads the sources again.
            assert!(now == held && asked == 3, "{version} {case}");
            now.adopt(true);
            assert_eq!(numbers::used(), (5, 4));
        }
    }
}

#[test]
fn an_older_wrong_or_oversized_answer_changes_nothing() {
    let (older, asked) = github(&from_github(numbers(8, 5, 4)), numbers(7, 5, 3));
    assert!(older.unwrap().is_none() && asked.len() == 1);
    assert!(github(&Report::BUILT_IN, numbers(4, 5, 3)).0.unwrap().is_none());
    let first = |found: fn() -> io::Result<Answer>| {
        let mut held = Report::BUILT_IN;
        let result = check(&mut held, "", |_, _| found());
        assert_eq!(held, Report::BUILT_IN);
        result
    };
    for found in [
        || release("v0.6.8-rc.1", false), || release("0.6.8", false), || release("v0.6", false), || release("v0.6.8.1", false),
        || release("v0.6.8", true), || release("v0.6.99999", false),
        // No longer text either: three numbers, and no test version.
        || release("v1.0", false), || release("v1.0.0.1", false), || release("v1.0.0-rc.1", false), || release("v0.7.0-beta", false),
        || release("v1.0.0", true), || release("v65536.0.0", false), || release("v0.0000000010.0", false),
        || answer(403, "application/json", r#"{"message":"API rate limit exceeded"}"#),
        || answer(302, "application/json", ""), || answer(200, "text/html", "<html>"),
        || answer(200, "application/json", r#"{"tag_name":"v0.6.8","tag_name":"v0.6.9","draft":false,"prerelease":false}"#),
        || answer(200, "application/json", &"x".repeat(https::BODY_LIMIT + 1)),
        || Err(io::ErrorKind::TimedOut.into()),
    ] as [fn() -> io::Result<Answer>; 19] {
        assert!(first(found).is_err());
    }
    // A source file without the number, with two of them, or with something else in its place.
    for source in ["", "#define SIM_VERSION\n", "#define SIM_VERSION SIX\n", "#define SIM_VERSION 5u\n#define SIM_VERSION 6u\n",
                   "#define SIM_VERSION_OLD 5u\n", "#define SIM_VERSION 99999999999u\n", "404: Not Found"] {
        let mut held = Report::BUILT_IN;
        let found = check(&mut held, "", |host, request| {
            if host == API { return bare_release("v0.6.8", MARK); }
            let net = request.bytes().windows(6).any(|w| w == b"/net.h");
            answer(200, "text/plain", if net { NET_H } else { source })
        });
        assert!(found.is_err() && held == Report::BUILT_IN, "no mark either, or the numbers would never be read: {source}");
    }
    assert_eq!(numbers::level(), 3);
}

const MARK: &str = "W/\"ddbe40e578aa3434ddd7406b7ab8b1b9d68e10f57ae4dc91a883f9bf775184c4\"";
/// The API's answer with its mark.
fn bare_release(tag: &str, mark: &str) -> io::Result<Answer> {
    let body = format!(r#"{{"tag_name":"{tag}","draft":false,"prerelease":false}}"#);
    read(format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: {mark}\r\nContent-Length: {}\r\n\r\n{body}", body.len()).as_bytes())
}

#[test]
fn an_unchanged_answer_costs_one_small_request_and_the_sources_are_read_once_for_a_tag() {
    let mut held = Report::BUILT_IN;
    let (newer, asked) = github_by(&mut held, numbers(8, 5, 4), &mut |request| {
        assert!(!request.contains("If-None-Match"), "nothing is known yet");
        bare_release("v0.6.8", MARK)
    });
    assert!(newer.unwrap() && asked.len() == 3);
    assert_eq!(held, Report { etag: MARK.into(), date: "2026-12-31".into(), ..from_github(numbers(8, 5, 4)) });
    // Also over a restart.
    let mut held = Report::parse(held.render().as_bytes()).unwrap();
    let before = held.clone();
    let (newer, asked) = github_by(&mut held, numbers(8, 5, 4), &mut |request| {
        assert!(request.ends_with(&format!("\r\nIf-None-Match: {MARK}\r\n\r\n")) && request.matches("\r\n\r\n").count() == 1);
        bare(304, &format!("ETag: {MARK}\r\n"))
    });
    assert!(!newer.unwrap() && asked.len() == 1 && held == before);
    // The same release with other download counts: a new mark and no source file.
    let (newer, asked) = github_by(&mut held, numbers(8, 5, 4), &mut |_| bare_release("v0.6.8", "\"b\""));
    assert!(!newer.unwrap() && asked.len() == 1);
    assert_eq!(held, Report { etag: "\"b\"".into(), ..before });
    // A version that is not followed is known as well.
    let (newer, _) = github_by(&mut held, numbers(9, 6, 5), &mut |_| bare_release("v0.6.9", "\"c\""));
    assert!(newer.unwrap() && held.etag == "\"c\"");
    let (newer, asked) = github_by(&mut held, numbers(9, 6, 5), &mut |request| {
        assert!(request.contains("\r\nIf-None-Match: \"c\"\r\n"));
        bare(304, "")
    });
    assert!(!newer.unwrap() && asked.len() == 1);
    // After a change by hand the numbers of that answer are not here any more.
    let mut hand = Report { source: Source::Hand, newest: None, ..held };
    let (newer, _) = github_by(&mut hand, numbers(8, 5, 4), &mut |request| {
        assert!(!request.contains("If-None-Match"));
        bare_release("v0.6.8", MARK)
    });
    assert!(newer.unwrap() && hand.source == Source::GitHub);
}

#[test]
fn a_mark_that_is_none_is_not_kept_or_sent() {
    for bad in ["", "x", "\"", "\"\"", "W/x", "\"a\"b\"", "\"a b\"", "\"a\r\nHost: b\"", "\"\u{e9}\""] {
        assert_eq!(etag(bad), None, "{bad}");
    }
    assert_eq!(etag(&format!("\"{}\"", "x".repeat(127))), None);
    let file = Report::parse(b"version=0.6.8\nsimulation=5\nlevel=4\nsource=github 0.6.8/5/4/2/3\netag=\"a b\"\n").unwrap();
    assert_eq!((file.source, file.etag.as_str()), (Source::GitHub, ""));
    let two = bare(200, "ETag: \"a\"\r\nEtag: \"b\"\r\nLocation: /a\r\nLocation: /b\r\n").unwrap();
    assert!(two.etag.is_none() && two.location.is_none());
}

#[test]
fn when_the_api_refuses_the_page_of_the_newest_release_names_it() {
    for status in [403, 429, 404, 500, 503] {
        let mut held = Report { etag: MARK.into(), ..from_github(numbers(7, 5, 3)) };
        let (newer, asked) = github_by(&mut held, numbers(8, 5, 4), &mut |_| answer(status, "application/json", "{}"));
        assert!(newer.unwrap(), "{status}");
        assert_eq!(asked[..2], [LATEST, PAGE]);
        assert_eq!(asked.len(), 4);
        // The mark was another version's.
        assert_eq!(held, Report { date: "2026-12-31".into(), ..from_github(numbers(8, 5, 4)) });
        let (newer, asked) = github_by(&mut held, numbers(8, 5, 4), &mut |_| answer(status, "application/json", "{}"));
        assert!(!newer.unwrap() && asked.len() == 2, "known already");
    }
    // Only the address of a release of OpenSmash, and only as a redirect.
    let to = |status, location: &str| {
        let mut held = Report::BUILT_IN;
        let mut asked = 0;
        let result = check(&mut held, "", |host, _| {
            asked += 1;
            if host == API { return bare(403, ""); }
            assert_eq!(host, SITE, "the address is never asked");
            bare(status, &format!("Location: {location}\r\n"))
        });
        assert!(result.is_err() && asked == 2 && held == Report::BUILT_IN, "{status} {location}");
    };
    for location in ["https://github.com/login", "https://github.com/Other/OpenSmash-Ultimate/releases/tag/v0.6.8", "/releases/tag/v0.6.8",
                     "http://github.com/OpenSmash-Ultimate/OpenSmash-Ultimate/releases/tag/v0.6.8", &format!("{TAGGED}0.6.8"),
                     &format!("{TAGGED}v0.6.8-rc.1"), &format!("{TAGGED}v0.6.8/../x"), &format!("{TAGGED}v0.6.8?a=b")] {
        to(302, location);
    }
    to(200, &format!("{TAGGED}v0.6.8"));
    to(404, &format!("{TAGGED}v0.6.8"));
}

#[test]
fn a_check_sends_a_plain_request_and_nothing_of_the_player() {
    let mut seen = 0;
    let _ = check(&mut Report::BUILT_IN.clone(), "", |_, request| {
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
    assert_eq!(hand.adopt(false), "opensmash numbers version=0.6.8 simulation=5 level=4 source=hand simulation_source=built-in follow_simulation=off");
    let other = Report::parse(b"version=0.6.8\nsimulation=6\nlevel=4\n").unwrap();
    assert_eq!(other.adopt(false), "opensmash numbers version=0.6.5 simulation=5 level=3 source=built-in simulation_source=built-in follow_simulation=off not_followed=0.6.8/6/4/2/3 why=simulation");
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
                "version=0.6.8\nsimulation=5\nlevel=3\nchecked=-1", "version=0.6.8\nsimulation=5\nlevel=3\nupdate_required=x", "version=0.6.8\nsimulation=5\nlevel=3\ntold=six",
                "version=0.6.8\nsimulation=5\nlevel=3\ncheck_minutes=often", "version=0.6.8\nsimulation=5\nlevel=3\ncheck_minutes=-5", "version=0.6.8\nsimulation=5\nlevel=3\nnewest=0.6.9/6", "version=0.6.8\nsimulation=5\nlevel=3\nlevle=4"] {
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
        Report { check_minutes: 15, checked: Some(1_798_761_600), refused: Some(1_798_761_500), told: 999_999_999, etag: format!("W/\"{}\"", "e".repeat(124)),
                 date: "2026-12-31".into(), newest: Some(Numbers { protocols: [999_999_999; 2], ..of([65535; 3], 999_999_999, 65535) }),
                 ..from_github(of([65535; 3], 999_999_999, 65535)) },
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

#[test]
fn the_simulation_number_is_followed_until_a_line_in_the_settings_file_says_off() {
    let root = std::env::temp_dir().join(format!("ssc-osversion-sim-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    assert!(follows_simulation(&root), "no file");
    let on = |text: &str| { fs::write(root.join("config.ini"), text).unwrap(); follows_simulation(&root) };
    assert!(!on("[opensmash]\nversion_check = on\nfollow_simulation = off\n") && !on("[OpenSmash]\r\nFollow_Simulation=OFF\r\n"));
    for text in ["", "[opensmash]\n", "[opensmash]\nfollow_simulation = on\n", "[opensmash]\nversion_check = off\n",
                 "[pando]\nfollow_simulation = off\n", "[opensmash]\n; follow_simulation = off\n"] {
        assert!(on(text), "{text}");
    }
    fs::remove_dir_all(root).unwrap();
}

/// One panel for each new number SSC was not tested with; none for a level, and none for a version
/// whose messages differ.
#[test]
fn an_untested_simulation_number_is_told_once_over_restarts() {
    use crate::service_notice::Untested;
    // A start of the game with this file, and what the main menu does then.
    let start = |file: &Report, simulation_too: bool| {
        let notice = Untested::new();
        file.adopt(simulation_too);
        notice.used(numbers::used().0, SIMULATION, file.told);
        notice
    };
    let level = github(&Report::BUILT_IN, numbers(8, 5, 4)).0.unwrap().unwrap();
    assert!(!start(&level, true).waits() && numbers::used() == (5, 4), "a level says nothing");
    let forms = github(&level, Numbers { protocols: [2, 4], ..numbers(9, 6, 5) }).0.unwrap().unwrap();
    assert!(!start(&forms, true).waits() && numbers::used() == (5, 4), "not followed: Update required");

    let mut file = github(&level, numbers(9, 6, 5)).0.unwrap().unwrap();
    assert!(!start(&file, false).waits(), "switched off");
    let notice = start(&file, true);
    assert!(notice.waits() && !notice.unsaved());
    assert!(notice.take() && !notice.take() && !notice.waits());
    // Another check in the same run, before the file has it.
    notice.used(6, SIMULATION, file.told);
    assert!(!notice.waits());
    assert!(notice.unsaved());
    assert_eq!((notice.save(), notice.save()), (Some(6), None));
    file.told = 6;
    let file = Report::parse(file.render().as_bytes()).unwrap();
    assert!(file.told == 6 && !start(&file, true).waits(), "a restart does not say it again");
    // The next answer keeps it, and the next number is news.
    let next = github(&file, numbers(10, 7, 5)).0.unwrap().unwrap();
    assert_eq!(next.told, 6);
    assert!(start(&next, true).take());
    // A new version line is news by its number only, and none with other message forms.
    let line = github(&file, of([1, 0, 0], 6, 6)).0.unwrap().unwrap();
    assert!(!start(&line, true).waits() && numbers::used() == (6, 6));
    let line = github(&file, of([1, 0, 0], 7, 6)).0.unwrap().unwrap();
    assert!(start(&line, true).take() && numbers::used() == (7, 6));
    let forms = github(&level, Numbers { protocols: [3, 3], ..of([1, 0, 0], 7, 6) }).0.unwrap().unwrap();
    assert!(!start(&forms, true).waits() && numbers::used() == (5, 4));
    // An SSC that was tested with it says nothing.
    let notice = Untested::new();
    notice.used(7, 7, 0);
    assert!(!notice.waits());
}

#[test]
fn a_told_number_is_written_by_a_job_of_its_own_when_nothing_else_waits() {
    let mut turn = Turn::new();
    assert_eq!((turn.rewrite(), turn.rewrite()), (Some(Look::File), None));
    turn.finished(3);
    assert_eq!(turn.next(0, true), Some(Look::Newest), "it was no check");
    turn.finished(3);
    turn.refused(3, true);
    assert_eq!(turn.rewrite(), None);
    assert_eq!(turn.next(1, false), Some(Look::Refused));
    turn.finished(4);
    assert_eq!((turn.rewrite(), turn.answer(true)), (None, Some(true)), "the new try is not lost");
}

const HOUR: i64 = 60 * 60 * 1000;

/// Two hours unless the file says otherwise, from 15 minutes to a day.
#[test]
fn the_time_between_checks_is_in_the_file() {
    let minutes = |line: &str| Report::parse(format!("version=0.6.8\nsimulation=5\nlevel=4\n{line}\n").as_bytes()).unwrap().check_minutes;
    for (line, expected) in [("", 120), ("check_minutes=120", 120), ("Check_Minutes = 45", 45), ("check_minutes=15", 15), ("check_minutes=14", 15),
                             ("check_minutes=0", 15), ("check_minutes=1440", 1440), ("check_minutes=1441", 1440), ("check_minutes=999999999", 1440)] {
        assert_eq!(minutes(line), expected, "{line}");
    }
    let text = Report { checked: Some(1_798_761_600), ..from_github(numbers(8, 5, 4)) }.render();
    assert!(text.contains("\ncheck_minutes=120\nchecked=1798761600\n"), "{text}");
    // The player's own time does not make the numbers the player's, and an answer leaves it.
    let edited = Report::parse(text.replace("minutes=120", "minutes=30").as_bytes()).unwrap();
    assert_eq!((edited.source, edited.check_minutes), (Source::GitHub, 30));
    assert_eq!(github(&edited, numbers(9, 5, 5)).0.unwrap().unwrap().check_minutes, 30);
}

#[test]
fn a_check_runs_once_in_the_time_of_the_file_also_over_a_restart() {
    let mut turn = Turn::new();
    assert_eq!(turn.next(0, false), None, "only while OpenSmash is connected");
    assert_eq!(turn.next(0, true), Some(Look::Newest));
    assert_eq!(turn.next(1, true), None, "one at a time");
    turn.finished(3);
    assert_eq!(turn.next(2 * HOUR - 1, true), None, "also after a failed one");
    assert_eq!(turn.next(2 * HOUR, true), Some(Look::Newest));
    // A change in the file counts from the next time it is read.
    turn.every(15);
    turn.finished(3);
    assert_eq!(turn.next(2 * HOUR + HOUR / 4 - 1, true), None);
    assert_eq!(turn.next(2 * HOUR + HOUR / 4, true), Some(Look::Newest));
    for (check_minutes, checked, unix, due) in [
        (120, Some(100), Some(100 + 7199), false), (120, Some(100), Some(100 + 7200), true),
        (15, Some(100), Some(100 + 899), false), (15, Some(100), Some(100 + 900), true),
        (120, Some(100), Some(99), true), (120, None, Some(100), true), (120, Some(100), None, true),
    ] {
        let mut turn = Turn::new();
        turn.resume(&Report { check_minutes, checked, ..Report::BUILT_IN }, unix, 5_000);
        assert_eq!(turn.next(5_000, true).is_some(), due, "{check_minutes} {checked:?} {unix:?}");
    }
}

#[test]
fn update_required_asks_at_once_and_tries_again_once() {
    for online in [true, false] {
        let mut turn = Turn::new();
        // An ordinary check a minute ago does not hold it back: the lobby can change in between.
        turn.resume(&Report { checked: Some(0), ..Report::BUILT_IN }, Some(60), 1000);
        turn.refused(3, online);
        assert_eq!((turn.answer(online), turn.answer(!online)), (None, Some(false)));
        assert_eq!(turn.next(1000, false), Some(Look::Refused));
        assert_eq!(turn.answer(online), None);
        turn.finished(4);
        assert_eq!((turn.answer(online), turn.answer(online)), (Some(true), Some(false)));
        // Refused again with the new level: the file is read, GitHub is not asked, no second try.
        turn.refused(4, online);
        assert_eq!(turn.next(2000, false), Some(Look::File));
        turn.finished(4);
        assert_eq!(turn.answer(online), Some(false));
        // Not before an hour has passed, whatever the ordinary time is; then it may ask again.
        turn.every(15);
        turn.refused(4, online);
        assert_eq!(turn.next(1000 + HOUR - 1, false), Some(Look::File));
        turn.finished(4);
        turn.refused(4, online);
        assert_eq!(turn.next(1000 + HOUR, false), Some(Look::Refused));
        turn.finished(4);
        assert_eq!(turn.answer(online), Some(false), "nothing newer: no new try");
    }
}

#[test]
fn a_restart_does_not_reset_the_hour_after_update_required() {
    for (unix, look) in [(3599, Look::File), (3600, Look::Refused)] {
        let mut turn = Turn::new();
        turn.resume(&Report { checked: Some(0), refused: Some(0), ..Report::BUILT_IN }, Some(unix), 1000);
        turn.refused(3, true);
        assert_eq!(turn.next(1000, false), Some(look));
    }
}

#[test]
fn a_refusal_during_an_ordinary_check_is_not_lost() {
    let mut turn = Turn::new();
    assert_eq!(turn.next(0, true), Some(Look::Newest));
    turn.refused(3, true);
    turn.finished(3);
    assert_eq!(turn.answer(true), None);
    assert_eq!(turn.next(1, false), Some(Look::Refused));
}
/// The Switch-only side, pinned by its sources.
#[test]
fn the_runtime_asks_from_the_account_helper_and_only_for_opensmash() {
    let trial = include_str!("../../runtime/https_probe/trial.rs");
    let turns = &trial[trial.find("fn next_turn(&mut self)").unwrap()..];
    let turns = &turns[..turns.find("\n    }\n").unwrap()];
    assert!(turns.contains("Next::Nothing => if let Some(look) = super::numbers::due() {"));
    assert!(turns.contains("self.turns.occupy();"), "a sign-in waits for it");
    let side = include_str!("../../runtime/https_probe/numbers.rs");
    assert!(side.contains("crate::runtime::quickplay::opensmash_admitted()"));
    assert_eq!(side.matches("failed(note.step.word(), &error)").count(), 1, "one line for a check that finds no numbers");
    assert!(!side.contains("login") && !side.contains("SDK_ORIGIN") && !side.contains("request_with_auth"));
    let editor = include_str!("../../runtime/editor.rs");
    assert!(editor.contains("if reason == 8 && super::quickplay::on_opensmash() { super::https_probe::numbers::refused(true); }"));
    for hook in [include_str!("../../runtime/dashboard.rs"), include_str!("../../runtime/quickplay/lease.rs")] {
        assert!(!hook.contains("numbers::"), "never on a game thread");
    }
}
