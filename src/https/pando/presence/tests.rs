use super::*;
use crate::https::Response;

const DEVICE: &[u8; 32] = b"0123456789abcdef0123456789abcdef";
const BEARER: &[u8] = b"fixture-bearer-aaaaaaaaaaaaaaaa";

fn session() -> Session<'static> { Session { origin: super::super::ORIGIN.as_bytes(), device: DEVICE, bearer: BEARER } }

fn text(report: Report) -> String { String::from_utf8(request(&session(), report).unwrap().bytes().to_vec()).unwrap() }

fn body(report: Report) -> String { text(report).split("\r\n\r\n").nth(1).unwrap().to_owned() }

#[test]
fn a_report_is_one_signed_in_post_with_the_platforms_spelling_and_no_app_field() {
    let eden = text(Report::Playing(Place::EdenDesktop));
    assert!(eden.starts_with("POST /api/presence HTTP/1.1\r\nHost: pandoproject.net\r\n"), "{eden}");
    assert!(eden.contains("\r\nAuthorization: Bearer fixture-bearer-aaaaaaaaaaaaaaaa\r\n"), "{eden}");
    // Ruling 1015 A: the place goes out as the ID's spelling (Eden for both Eden kinds) and in
    // the report's User-Agent; status 0 carries SSC's plain name.
    let version = env!("CARGO_PKG_VERSION");
    for (place, title, agent) in [
        (Place::EdenDesktop, "01006A800016E000", format!("SmashSwitchConnect/{version} (Eden; desktop)")),
        (Place::EdenAndroid, "01006A800016E000", format!("SmashSwitchConnect/{version} (Eden; Android)")),
        (Place::Switch, "01006a800016e000", format!("SmashSwitchConnect/{version} (Nintendo Switch)")),
    ] {
        let report = Report::Playing(place);
        assert_eq!(body(report), format!(r#"{{"status":2,"detail":"","title_id":"{title}","game":"Super Smash Bros. Ultimate"}}"#));
        assert!(text(report).contains(&format!("\r\nUser-Agent: {agent}\r\n")), "{place:?}");
        assert_eq!(place.user_agent(), agent);
    }
    assert!(text(Report::Offline).contains(&format!("\r\nUser-Agent: SmashSwitchConnect/{version}\r\n")));
    assert_eq!(body(Report::Offline), r#"{"status":0,"detail":""}"#);
    for report in [Report::Playing(Place::EdenDesktop), Report::Playing(Place::EdenAndroid), Report::Playing(Place::Switch), Report::Offline] {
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
fn eden_if_any_fact_says_emulator_otherwise_switch() {
    use Fact::*;
    // Ruling 1003 D2: once the facts are read, Auto is never "not detected".
    let all = [Emulator, Console, Unknown];
    for a in all { for b in all { for c in all {
        let expected = if [a, b, c].contains(&Emulator) { Detected::Eden } else { Detected::Switch };
        assert_eq!(detect([a, b, c]), expected, "{a:?} {b:?} {c:?}");
    }}}
    // The cases the facts were chosen for.
    assert_eq!(detect([Emulator, Console, Emulator]), Detected::Eden, "our Eden");
    assert_eq!(detect([Console, Console, Emulator]), Detected::Eden, "our Eden with the auth name in its NSO-LAN list");
    assert_eq!(detect([Console, Emulator, Emulator]), Detected::Eden, "eden-nx");
    assert_eq!(detect([Console, Console, Console]), Detected::Switch, "a console");
    assert_eq!(detect([Console, Console, Unknown]), Detected::Switch, "a console slid into Eden's window");
    assert_eq!(detect([Unknown; 3]), Detected::Switch, "nothing could be read");
    assert_eq!(Verdicts([Console, Emulator, Unknown]).line(), "pando presence facts A=console B=emulator C=unknown auto=eden");
    assert_eq!(Verdicts([Console; 3]).line(), "pando presence facts A=console B=console C=console auto=switch");
    assert_eq!(Verdicts([Unknown; 3]).line(), "pando presence facts A=unknown B=unknown C=unknown auto=switch");
    // Until the place is read nothing is reported.
    assert_eq!(Shown::new().place(), None);
}

fn fqdn(name: &[u8]) -> [u8; 256] {
    let mut out = [0u8; 256];
    out[..name.len()].copy_from_slice(name);
    out
}

#[test]
fn fact_a_reads_nsds_own_answer_to_the_environment_marker() {
    assert_eq!(fact_a(Some(&fqdn(b"g23380901-lp1.s.n.srv.nintendo.net"))), Fact::Console);
    assert_eq!(fact_a(Some(&fqdn(NSD_QUERY.to_bytes()))), Fact::Emulator);
    for other in [&b""[..], b"g23380901-dd1.s.n.srv.nintendo.net", b"g23380901-lp1.s.n.srv.nintendo.net.", b"pandoproject.net"] {
        assert_eq!(fact_a(Some(&fqdn(other))), Fact::Unknown, "{other:?}");
    }
    assert_eq!(fact_a(Some(&[b'g'; 256])), Fact::Unknown, "no terminator");
    assert_eq!(fact_a(None), Fact::Unknown, "nsd refused");
}

#[test]
fn fact_b_is_mesospheres_answer_and_only_invalid_enum_value_says_emulator() {
    assert_eq!((MESOSPHERE_META, INVALID_ENUM_VALUE), (65000, 1 | (120 << 9)));
    assert_eq!(fact_b(Ok(0)), Fact::Console);
    assert_eq!(fact_b(Ok(0x1234_5678)), Fact::Console);
    assert_eq!(fact_b(Err(INVALID_ENUM_VALUE)), Fact::Emulator);
    for other in [0xE401, 0xF201, 0xFA01, 1] { assert_eq!(fact_b(Err(other)), Fact::Unknown, "{other:#x}"); }
}

#[test]
fn fact_c_is_edens_fixed_window_against_a_2_mib_slide() {
    const ASLR: u64 = 0x800_0000;
    // Both Edens: 0x8000_0000 + (random << 12) & 0xff_f000, also with a direct-map base.
    for base in [0, 0x40_0000_0000u64] {
        for offset in [0x1000u64, 0x12_3000, 0xff_f000] {
            assert_eq!(fact_c(base + 0x8000_0000 + offset, base + ASLR), Fact::Emulator, "{base:#x} {offset:#x}");
        }
        // An offset that happens to be 2 MiB aligned says nothing.
        for offset in [0, 0x20_0000, 0xe0_0000] {
            assert_eq!(fact_c(base + 0x8000_0000 + offset, base + ASLR), Fact::Unknown, "{offset:#x}");
        }
    }
    // A console: any multiple of 2 MiB over the region.
    for slide in [0u64, 1, 2, 0x3bf, 0x3c8, 100_000] {
        assert_eq!(fact_c(ASLR + slide * (2 << 20), ASLR), Fact::Console, "{slide}");
    }
    // A console slid into Eden's window says nothing; so does anything else.
    assert_eq!(fact_c(ASLR + 0x3c0 * (2 << 20), ASLR), Fact::Unknown);
    assert_eq!(fact_c(ASLR + 0x7900_1000, ASLR), Fact::Unknown);
    assert_eq!(fact_c(ASLR - 0x1000, ASLR), Fact::Unknown, "below the region");
}

#[test]
fn the_walk_finds_the_first_module_and_stops_on_anything_unexpected() {
    // Free, then rtld (text, rodata, data), then main's text at 0x8010_5000.
    let map = [(0u64, 0x8010_0000u64, 0u32), (0x8010_0000, 0x3000, 3), (0x8010_3000, 0x1000, 4), (0x8010_4000, 0x1000, 4)];
    let query = |at: u64| map.iter().copied().find(|(base, size, _)| at >= *base && at < base + size);
    assert_eq!(first_code_start(0x8010_5000, query), Some(0x8010_0000));
    assert_eq!(first_code_start(0x8010_5000, |_| None), None, "a step that cannot be read");
    assert_eq!(first_code_start(0x8010_5000, |at| Some((at & !0xfff, 0x10, 3))), None, "a mapping that does not end here");
    let mut steps = 0;
    assert_eq!(first_code_start(0x1_0000_0000, |at| { steps += 1; Some((at + 1 - 0x1000, 0x1000, 3)) }), None, "bounded");
    assert_eq!(steps, 64);
    assert_eq!(first_code_start(0x1000, |_| Some((0, 0x1000, 3))), Some(0), "the bottom of the space");
}

#[test]
fn the_place_is_switch_eden_desktop_or_eden_android_and_d_is_read_only_for_eden() {
    use Fact::*;
    // D is read only once A to C say Eden: the console never runs the instruction for this.
    for facts in [[Console; 3], [Unknown; 3], [Console, Console, Unknown]] {
        assert_eq!(place(facts, || panic!("D read on a console")), Place::Switch, "{facts:?}");
    }
    // Eden's translating CPU answers the constant; anything else is the native CPU (Android).
    for facts in [[Emulator, Console, Emulator], [Console, Emulator, Emulator], [Console, Console, Emulator]] {
        assert_eq!(place(facts, || EDEN_CTR), Place::EdenDesktop, "{facts:?}");
        for host in [0x8444_8004u64, 0xb444_c004, 0x9444_c004, 0, u64::MAX] {
            assert_eq!(place(facts, || host), Place::EdenAndroid, "{facts:?} {host:#x}");
        }
    }
    assert_eq!(EDEN_CTR, 0x8444_c004);
    for (place, platform, word) in [(Place::Switch, Platform::Switch, "switch"), (Place::EdenDesktop, Platform::Eden, "eden_desktop"), (Place::EdenAndroid, Platform::Eden, "eden_android")] {
        assert_eq!((place.platform(), place.word()), (platform, word));
    }
    // The shared place: unknown until set, and a new visit clears it.
    assert_eq!(SHOWN.place(), None, "no test writes the shared one");
    let shown = Shown::new();
    assert_eq!(shown.place(), None);
    for (place, by_ini) in [(Place::EdenAndroid, false), (Place::Switch, true), (Place::EdenDesktop, true)] {
        shown.set(place, by_ini);
        assert_eq!(shown.place(), Some(place));
    }
    shown.clear();
    assert_eq!(shown.place(), None);
    // The events.log line names the result and the source, never a value.
    assert_eq!(place_line(Place::EdenDesktop, false), "pando presence place=eden_desktop by=facts");
    assert_eq!(place_line(Place::Switch, true), "pando presence place=switch by=ini");
    assert_eq!(place_line(Place::EdenAndroid, true), "pando presence place=eden_android by=ini");
}
#[test]
fn one_report_per_60_s_a_change_at_once_and_status_0_only_after_a_report() {
    let eden = Some(Place::EdenDesktop);
    let mut schedule = Schedule::new();
    assert_eq!(schedule.due(100, None, false), None, "nothing to show, nothing sent");
    assert_eq!(schedule.due(100, None, true), None, "leaving before any report sends nothing");
    assert_eq!(schedule.due(100, eden, false), Some(Report::Playing(Place::EdenDesktop)));
    schedule.outcome(100, Report::Playing(Place::EdenDesktop), Delivery::Sent);
    assert_eq!(schedule.due(100, eden, false), None);
    assert_eq!(schedule.due(159, eden, false), None);
    assert_eq!(schedule.due(160, eden, false), Some(Report::Playing(Place::EdenDesktop)), "every 60 s");
    schedule.outcome(160, Report::Playing(Place::EdenDesktop), Delivery::Sent);
    assert_eq!(schedule.due(170, Some(Place::Switch), false), Some(Report::Playing(Place::Switch)), "a change at once");
    schedule.outcome(170, Report::Playing(Place::Switch), Delivery::Sent);
    assert_eq!(schedule.due(171, Some(Place::Switch), false), None);
    assert_eq!(schedule.due(172, None, false), Some(Report::Offline), "back to Auto, not detected");
    schedule.outcome(172, Report::Offline, Delivery::Sent);
    assert_eq!(schedule.due(173, None, false), None);
    assert_eq!(schedule.due(174, eden, false), Some(Report::Playing(Place::EdenDesktop)));
    schedule.outcome(174, Report::Playing(Place::EdenDesktop), Delivery::Sent);
    assert_eq!(schedule.due(175, eden, true), Some(Report::Offline), "leaving");
    schedule.outcome(175, Report::Offline, Delivery::Sent);
    assert_eq!(schedule.due(176, eden, true), None, "status 0 once");
}

#[test]
fn a_report_that_failed_or_never_started_is_due_again_after_30_s_and_never_counts_as_sent() {
    let eden = Some(Place::EdenDesktop);
    for miss in [Delivery::Failed, Delivery::NotStarted] {
        let mut schedule = Schedule::new();
        assert_eq!(schedule.due(100, eden, false), Some(Report::Playing(Place::EdenDesktop)));
        schedule.outcome(100, Report::Playing(Place::EdenDesktop), miss);
        assert_eq!(schedule.due(101, eden, false), None, "{miss:?}: not on every pass");
        assert_eq!(schedule.due(129, eden, false), None, "{miss:?}");
        assert_eq!(schedule.due(130, eden, false), Some(Report::Playing(Place::EdenDesktop)), "{miss:?}: again after 30 s, not 60");
        // It never went out: nothing to take back, so no status 0.
        assert_eq!(schedule.due(130, None, false), None, "{miss:?}: never counted as sent");
        assert_eq!(schedule.due(130, eden, true), None, "{miss:?}: no status 0 when leaving");
        // Once it is sent, the next is due after 60 s.
        schedule.outcome(130, Report::Playing(Place::EdenDesktop), Delivery::Sent);
        assert_eq!(schedule.due(189, eden, false), None);
        assert_eq!(schedule.due(190, eden, false), Some(Report::Playing(Place::EdenDesktop)));
        // A periodic report that fails keeps the platform shown (the site still holds the last
        // one) and is due again after 30 s.
        schedule.outcome(190, Report::Playing(Place::EdenDesktop), miss);
        assert_eq!(schedule.due(219, eden, false), None);
        assert_eq!(schedule.due(220, eden, false), Some(Report::Playing(Place::EdenDesktop)));
        // A change is still reported at once (R994 A4): the wait holds only the report that missed.
        assert_eq!(schedule.due(200, None, false), Some(Report::Offline), "still shown: status 0 is owed");
        // A status 0 that failed is due again after 30 s too.
        schedule.outcome(200, Report::Offline, miss);
        assert_eq!(schedule.due(229, None, false), None);
        assert_eq!(schedule.due(230, None, false), Some(Report::Offline));
        assert_eq!(schedule.due(210, Some(Place::Switch), false), Some(Report::Playing(Place::Switch)), "a change at once");
    }
}

#[test]
fn the_ini_override_is_pando_platform_and_anything_else_is_auto() {
    let read = |text: &str| platform_override(text.as_bytes());
    assert_eq!(read(""), None, "empty");
    assert_eq!(read(INI_DEFAULT), None, "the default is auto");
    for (value, place) in [("switch", Place::Switch), ("eden_desktop", Place::EdenDesktop), ("eden_android", Place::EdenAndroid)] {
        assert_eq!(read(&format!("[pando]\nplatform = {value}\n")), Some(place), "{value}");
        assert_eq!(read(&format!("[pando]\r\nplatform={value}\r\n")), Some(place), "CRLF, no spaces");
        assert_eq!(read(&format!("  [ PANDO ]  \n  Platform   =   {value}   \n")), Some(place), "spaces and case of names");
        assert_eq!(read(&format!("[pando]\nplatform = {}\n", value.to_ascii_uppercase())), Some(place), "case of the value");
        assert_eq!(read(&format!("[Pando]\nPLATFORM = {}{}\n", value[..1].to_ascii_uppercase(), &value[1..])), Some(place), "mixed case");
        assert_eq!(read(&format!("; note\n# note\n[other]\nplatform = switch\n[pando]\nplatform = {value}\n[last]\nplatform = switch\n")), Some(place), "other sections");
        assert_eq!(read(&format!("platform = {value}\n")), None, "outside [pando]");
        assert_eq!(read(&format!("[other]\nplatform = {value}\n")), None, "another section");
    }
    for junk in ["[pando]\nplatform = auto\n", "[pando]\nplatform = eden\n", "[pando]\nplatform = Switchy\n", "[pando]\nplatform\n",
                 "[pando]\nplatform = \n", "[pando\nplatform = switch\n", "[pando]\nplatforms = switch\n"] {
        assert_eq!(read(junk), None, "{junk:?}");
    }
    assert_eq!(platform_override(b"[pando]\nplatform = switch\xff\n"), None, "not text");
}

#[test]
fn a_missing_ini_is_written_once_an_existing_one_never_and_a_change_is_read_at_the_next_visit() {
    let root = std::env::temp_dir().join(format!("ssc-pando-ini-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    fs::create_dir_all(&root).unwrap();
    let path = root.join(INI);
    assert_eq!(read_override(&root), None, "missing: auto");
    assert_eq!(fs::read_to_string(&path).unwrap(), INI_DEFAULT, "written with the default");
    assert_eq!(INI_DEFAULT.lines().filter(|line| line.starts_with(';')).count(), 1, "one comment line");
    // The player changes it; the next visit reads the change, and nothing rewrites the file.
    fs::write(&path, "[pando]\r\nplatform = eden_android\r\n").unwrap();
    assert_eq!(read_override(&root), Some(Place::EdenAndroid));
    assert_eq!(fs::read_to_string(&path).unwrap(), "[pando]\r\nplatform = eden_android\r\n");
    fs::write(&path, "[pando]\nplatform = what\n").unwrap();
    assert_eq!(read_override(&root), None);
    assert_eq!(fs::read_to_string(&path).unwrap(), "[pando]\nplatform = what\n", "unknown: auto, the file stays");
    // A file too long to read whole is unreadable: auto.
    fs::write(&path, format!("[pando]\nplatform = switch\n;{}\n", "x".repeat(5000))).unwrap();
    assert_eq!(read_override(&root), None);
    fs::remove_dir_all(&root).unwrap();
}
/// Ruling 1031 A: on the Switch a missing file opens as `Other`, never `NotFound` (Skyline's
/// std), so a `NotFound` arm after `File::open` never writes the default there. Absence is
/// asked with `try_exists` before the open, and no arm waits for `NotFound`.
#[test]
fn the_default_ini_is_written_by_asking_for_the_file_before_opening_it() {
    let source = include_str!("../presence.rs");
    let body = &source[source.find("pub(crate) fn read_override(").unwrap()..];
    let body = &body[..body.find("\n}\n").unwrap()];
    let asked = body.find("path.try_exists()").expect("asks for the file");
    let opened = body.find("fs::File::open(&path)").expect("opens it");
    assert!(asked < opened, "asked before opened");
    assert!(body.contains("Ok(false) => {") && body.contains("store::reserve(&path, INI_DEFAULT.len())"));
    assert!(!body.contains("ErrorKind::NotFound"), "no NotFound arm");
}
/// Ruling 1322, point 7: where the two kernel facts already decide, nsd is not asked at the
/// worker's start, so nothing new runs at start on a console. Either fact saying emulator
/// decides (Ruling 1000), and so do both saying console (Ruling 1062 C2).
#[test]
fn nsd_is_not_asked_at_start_where_the_kernel_facts_decide() {
    use Fact::{Console, Emulator, Unknown};
    for (b, c, decided) in [
        (Console, Console, true),   // a Switch
        (Console, Emulator, true),  // our Eden
        (Emulator, Emulator, true), // eden-nx
        (Emulator, Unknown, true),
        (Unknown, Emulator, true),
        (Console, Unknown, false),
        (Unknown, Console, false),
        (Unknown, Unknown, false),
    ] {
        assert_eq!(kernel_decides(b, c), decided, "{b:?} {c:?}");
    }
    let source = include_str!("../../../runtime/quickplay/platform_facts.rs");
    let body = &source[source.find("pub(super) fn read_host()").unwrap()..];
    let body = &body[..body.find("\n}\n").unwrap()];
    assert!(body.contains("if kernel_decides(b, c) { Fact::Unknown } else { fact_a("), "nsd only when undecided");
    assert_eq!(body.matches("sdk_resolve(").count(), 1);
    // The plugin-start publication asks no service at all.
    let start = &source[source.find("pub(super) fn publish_at_start()").unwrap()..];
    let start = &start[..start.find("\n}\n").unwrap()];
    assert!(!start.contains("sdk_resolve") && !start.contains("read()"));
}
/// The Switch-only sources this module's rules run in.
const VISIT_RS: &str = include_str!("../../../runtime/quickplay/pando_visit.rs");
const ACCOUNT_RS: &str = include_str!("../../../runtime/https_probe/pando_account.rs");

fn between<'a>(source: &'a str, from: &str, to: &str) -> &'a str {
    let start = source.find(from).unwrap_or_else(|| panic!("{from}"));
    let length = source[start..].find(to).unwrap_or_else(|| panic!("{to}"));
    &source[start..start + length]
}

/// Rulings 994 A1 and 1000: a report never holds a park or a switch. It asks no resolver (a
/// blocked lookup holds the park's permit until it returns) and goes to the address the visit
/// pinned for the origin; from the request to park on none starts, so no socket of it enters the
/// park's census. The game's own teardown after an Online session is no leaving: it sends no
/// status 0. At a park nothing is sent; the site forgets a report by itself.
#[test]
fn a_report_holds_no_park_and_a_return_from_online_is_no_leaving() {
    let pinned = between(ACCOUNT_RS, "fn request_pinned(", "\n}\n");
    assert!(pinned.contains("SocketAddrV4::new(host, 443)") && !pinned.contains("resolve"), "no lookup");
    let report = between(ACCOUNT_RS, "pub(in crate::runtime) fn visit_presence(", "\n}\n");
    assert!(report.contains("request_pinned(visit, serial, host, &q)") && !report.contains("resolve"));
    let renew = between(VISIT_RS, "fn renew(", "pub(super) fn retired(");
    assert!(renew.contains("if jobs.is_none() && !parking {"), "no report starts during a park");
    assert!(renew.contains("visit.presence.due(now, SHOWN.place(), false)"));
    assert!(!renew.contains("TEARDOWN.busy()"), "the teardown after an Online session is not a park");
    assert!(renew.contains("(super::pando_account_visit(), super::account::pando_auth(bound))"));
}
/// What the Switch-only sources must hold before a report can leave (Ruling 994 A1, A6): it
/// starts only inside the Pando account visit, which does not exist while another service is
/// selected; it reads and parses SSC's own saved session before a request is built, and
/// without one sends nothing; and the request runs inside that visit, so it ends as soon as
/// the visit is no longer the current one.
fn report_is_guarded(visit_rs: &str, account_rs: &str, quickplay_rs: &str, probe_rs: &str) -> bool {
    let part = |source: &str, from: &str, to: &str| {
        let start = source.find(from)?;
        Some(source[start..start + source[start..].find(to)?].to_owned())
    };
    let Some(renew) = part(visit_rs, "fn renew(", "pub(super) fn retired(") else { return false };
    let Some(started) = part(&renew, "visit.presence.due(", "Job::Presence(report,") else { return false };
    let Some(report) = part(account_rs, "pub(in crate::runtime) fn visit_presence(", "\n}\n") else { return false };
    let Some(pinned) = part(account_rs, "fn request_pinned(", "\n}\n") else { return false };
    let Some(visit) = part(quickplay_rs, "fn pando_account_visit()", "\n}\n") else { return false };
    let Some(current) = part(probe_rs, "fn current() -> Option<Visit> {", "\n}\n") else { return false };
    let Some(check) = part(probe_rs, "fn check(&self) -> io::Result<()> {", "\n    }\n") else { return false };
    let Some(live) = part(probe_rs, "pub(in crate::runtime) fn live(visit: Visit) -> Option<Visit> {", "\n}\n") else { return false };
    let order = [report.find("store.load(Path::new(ROOT))"), report.find("pando::Session::parse(value.bytes())"),
                 report.find("pando::presence::request(&session, report)"), report.find("request_pinned(visit, serial, host, &q)")];
    // Inside the Pando account visit only, which needs Pando selected.
    started.contains("super::pando_account_visit()")
        && visit.contains("destination() != Some(ServiceId::Pando) { return None; }")
        // The saved session first; none, or one that does not parse, sends nothing.
        && order.iter().all(Option::is_some) && order.windows(2).all(|pair| pair[0] < pair[1])
        && report.contains("_ => return pando::Answer::Failed,")
        && report.contains("pando::Session::parse(value.bytes()) else { return pando::Answer::Failed };")
        // The request belongs to the visit: one current visit at a time, checked at every step.
        && pinned.contains("Attempt::new(visit, 12)") && pinned.contains("sdk::exchange(&mut a,")
        && current.contains("(Some(visit), None, None) | (None, Some(visit), None) | (None, None, Some(visit)) => Some(visit),")
        && check.contains("self.visit.check(live(self.visit), self.deadline)")
        // A visit that is not a main-menu sign-in's is live only as the one current visit.
        && live.contains("if crate::signin_page::is_menu(visit) { menu_visit() } else { current() }")
}

/// Rulings 994 A6 and 996: nothing is sent while another service is selected or without a
/// sign-in. The runtime enforces it; this holds the runtime to it, and each guard taken away
/// is seen.
#[test]
fn nothing_is_sent_while_another_service_is_selected_or_without_a_sign_in() {
    let quickplay = include_str!("../../../runtime/quickplay.rs");
    let probe = include_str!("../../../runtime/https_probe.rs");
    assert!(report_is_guarded(VISIT_RS, ACCOUNT_RS, quickplay, probe));
    // A report started outside the Pando account visit.
    let broken = between(VISIT_RS, "visit.presence.due(", "Job::Presence(report,").replace("super::pando_account_visit()", "Some(visit)");
    let unguarded = VISIT_RS.replace(between(VISIT_RS, "visit.presence.due(", "Job::Presence(report,"), &broken);
    assert!(!report_is_guarded(&unguarded, ACCOUNT_RS, quickplay, probe), "outside the visit");
    // A Pando account visit while another service is selected.
    let other = quickplay.replace("destination() != Some(ServiceId::Pando) { return None; }", "false { return None; }");
    assert!(!report_is_guarded(VISIT_RS, ACCOUNT_RS, &other, probe), "another service selected");
    // A report without a saved session, or with one that does not parse.
    for (guard, without) in [("_ => return pando::Answer::Failed,", "_ => Default::default(),"),
                             ("pando::Session::parse(value.bytes()) else { return pando::Answer::Failed };",
                              "pando::Session::parse(value.bytes()) else { panic!() };")] {
        assert!(!report_is_guarded(VISIT_RS, &ACCOUNT_RS.replace(guard, without), quickplay, probe), "{guard}");
    }
    // A request that outlives its visit.
    let outliving = probe.replace("self.visit.check(live(self.visit), self.deadline)", "Ok(())");
    assert!(!report_is_guarded(VISIT_RS, ACCOUNT_RS, quickplay, &outliving), "after the visit");
    // A visit taken as live without being the current one.
    let outliving = probe.replace("{ menu_visit() } else { current() }", "{ menu_visit() } else { Some(visit) }");
    assert!(!report_is_guarded(VISIT_RS, ACCOUNT_RS, quickplay, &outliving), "after the visit");
    // And in the request itself: another origin's session is refused before anything is built.
    let other = Session { origin: b"example.net", device: DEVICE, bearer: BEARER };
    for report in [Report::Playing(Place::EdenDesktop), Report::Offline] { assert!(request(&other, report).is_err()); }
}
/// Ruling 1003 D2 in the Switch-only visit: what `Schedule::outcome` is told. Only an answer
/// the site took (a 200) is recorded as sent; every other answer, and a report whose job could
/// not start, is recorded as missed, so it is due again after `RETRY_S` and not on every pass.
fn outcome_is_recorded(visit_rs: &str) -> bool {
    let renew = between(visit_rs, "fn renew(", "pub(super) fn retired(");
    let answered = between(renew, "Some((_, Job::Presence(report, answer))) => {", "Some((_, Job::Place(");
    let started = between(renew, "visit.presence.due(", "visit.counts.due(");
    answered.contains("let delivery = if matches!(answer, Answer::Ok(())) { Delivery::Sent } else { Delivery::Failed };")
        && answered.contains("visit.presence.outcome(now, report, delivery);")
        && started.contains("} else { false };")
        && started.contains("if !started { visit.presence.outcome(now, report, Delivery::NotStarted); }")
        && renew.matches("visit.presence.outcome(").count() == 2
        && renew.matches("Delivery::Sent").count() == 1
}

#[test]
fn the_visit_records_a_report_as_sent_only_on_a_200_and_as_missed_when_it_could_not_start() {
    assert!(outcome_is_recorded(VISIT_RS));
    // A sign-out answer (400 or 401) taken as sent: the next report would wait 60 s and a
    // status 0 could follow a report the site never took.
    let signed_out = VISIT_RS.replace("matches!(answer, Answer::Ok(()))", "matches!(answer, Answer::Ok(()) | Answer::SignedOut)");
    assert!(!outcome_is_recorded(&signed_out), "400 or 401 is not sent");
    // Every answer taken as sent, as before Ruling 1003 D2.
    let always = VISIT_RS.replace("{ Delivery::Sent } else { Delivery::Failed }", "{ Delivery::Sent } else { Delivery::Sent }");
    assert!(!outcome_is_recorded(&always), "a failure is not sent");
    // A report that could not start and is not recorded: due again on every pass.
    let unrecorded = VISIT_RS.replace("if !started { visit.presence.outcome(now, report, Delivery::NotStarted); }", "");
    assert!(!outcome_is_recorded(&unrecorded), "not started is missed");
    // The answer of a finished report not recorded at all: the same report on every pass.
    let dropped = VISIT_RS.replace("visit.presence.outcome(now, report, delivery);", "");
    assert!(!outcome_is_recorded(&dropped), "an answer is recorded");
}

/// Ruling 1015 A: the ini as a player's editor leaves it, and as the Switch's card takes it.
#[test]
fn a_byte_order_mark_is_not_part_of_the_ini_and_the_default_is_created_with_its_length() {
    // An editor that saves UTF-8 with a byte-order mark: the first line is still `[pando]`.
    assert_eq!(platform_override("\u{feff}[pando]\r\nplatform = eden_android\r\n".as_bytes()), Some(Place::EdenAndroid));
    assert_eq!(platform_override("\u{feff}; note\n[pando]\nplatform = switch\n".as_bytes()), Some(Place::Switch));
    assert_eq!(platform_override("\u{feff}".as_bytes()), None);
    // Only at the start: elsewhere it is part of a name.
    assert_eq!(platform_override("[pando]\n\u{feff}platform = switch\n".as_bytes()), None);
    // The Switch's card file must be created exclusively and sized before any write
    // (`store::reserve`); a plain create and write leaves an empty file there, which is then
    // never rewritten. A default that could not be written whole does not stay.
    let source = include_str!("../presence.rs");
    let start = source.find("pub(crate) fn read_override(").unwrap();
    let read = &source[start..start + source[start..].find("\n}\n").unwrap()];
    assert!(read.contains("crate::https::store::reserve(&path, INI_DEFAULT.len())"));
    assert!(read.contains("if let Ok(Err(_)) = written { let _ = crate::https::store::remove(&path); }"));
    assert!(!read.contains("OpenOptions") && !read.contains("fs::write") && !read.contains("File::create"));
}
