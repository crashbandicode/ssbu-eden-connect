use super::*;
use std::collections::BTreeSet;

const DOC: &str = include_str!("../../docs/BRIDGE-STATE.md");

fn block(s: &Snapshot) -> String {
    let mut out = [0u8; MAX_PAYLOAD];
    let len = encode(&mut out, 1, s).unwrap();
    String::from_utf8(out[..len].to_vec()).unwrap()
}

fn value(text: &str, key: &str) -> String {
    text.lines().filter_map(|l| l.split_once('=')).find(|(k, _)| *k == key).unwrap().1.to_owned()
}

#[test]
fn the_block_at_its_defaults_is_the_fixed_prefix_then_each_key_once() {
    let expected = [
        "schema=ssc.form/1", "rev=1", "boot=0", "ack=0", "ack.result=unsupported", "focus=unknown",
        "form.page=unknown", "form.visible=0", "form.focus=none",
        "form.host.set=unknown", "form.host.len=unknown", "form.host.valid=unknown",
        "form.port.set=unknown", "form.port.len=unknown", "form.port.valid=unknown",
        "form.password.set=unknown", "form.password.len=unknown", "form.password.valid=unknown",
        "form.state=idle", "form.state.gen=0", "form.declined.class=none", "form.room.members=unknown",
        "form.kbd.count=0", "form.kbd.field=none", "form.kbd.last=none",
    ];
    assert_eq!(block(&Taps::new().snapshot()), expected.join("\n") + "\n");
}

#[test]
fn a_full_join_form_fits_and_reports_no_value() {
    let t = Taps::new();
    t.nav(Page::Ip, Some(crate::menu_model::Row::Password), true);
    let ip = Ipv4Addr::new(203, 0, 113, 254);
    t.fields(Facts::host(Some(ip)), Facts::port(24872), Facts::password(4));
    t.keyboard_shown(Typed::Password);
    t.keyboard(Typed::Password, Outcome::Ok);
    t.status(State::Joined, Class::None, Some((2, 4)));
    let text = block(&t.snapshot());
    assert!(text.len() < 600, "{}", text.len());
    for (key, want) in [
        ("form.page", "ip"), ("form.visible", "1"), ("form.focus", "password"),
        ("form.host.set", "1"), ("form.host.len", "13"), ("form.host.valid", "1"),
        ("form.port.set", "1"), ("form.port.len", "5"), ("form.port.valid", "1"),
        ("form.password.set", "1"), ("form.password.len", "4"), ("form.password.valid", "1"),
        ("form.state", "joined"), ("form.room.members", "2/4"),
        ("form.kbd.count", "1"), ("form.kbd.field", "password"), ("form.kbd.last", "ok"),
    ] {
        assert_eq!(value(&text, key), want, "{key}");
    }
    // No digit group of the address or port appears anywhere.
    t.password_cleared();
    let after = block(&t.snapshot());
    for key in ["form.password.set", "form.password.len", "form.password.valid"] {
        assert_eq!(value(&after, key), "0");
    }
    assert_eq!(value(&after, "form.state"), "joined");
    for secret in ["203", "113", "254", "24872"] {
        assert!(!text.contains(secret), "{secret} leaked");
    }
}

#[test]
fn host_length_is_that_of_the_dotted_text() {
    for ip in [Ipv4Addr::new(0, 0, 0, 0), Ipv4Addr::new(10, 1, 99, 100), Ipv4Addr::new(255, 255, 255, 255)] {
        assert_eq!(usize::from(Facts::host(Some(ip)).len), ip.to_string().len());
    }
    assert_eq!(Facts::host(None), Facts::default());
    for port in [1u16, 9, 10, 99, 100, 999, 1000, 9999, 10000, 65535] {
        assert_eq!(usize::from(Facts::port(port).len), port.to_string().len());
    }
    assert!(!Facts::port(0).valid && !Facts::port(0).set);
    assert!(!Facts::password(0).set && !Facts::password(33).valid && Facts::password(32).valid);
}

#[test]
fn status_generation_counts_only_changes_and_refusals_are_classed() {
    let t = Taps::new();
    t.status(State::Connecting, Class::None, None);
    t.status(State::Connecting, Class::None, None);
    let c = Class::of("wrong_password");
    t.status(c.state(), c, None);
    let text = block(&t.snapshot());
    assert_eq!(value(&text, "form.state"), "declined");
    assert_eq!(value(&text, "form.declined.class"), "auth");
    assert_eq!(value(&text, "form.state.gen"), "2");
    for (reason, class, state) in [
        ("room_full", "full", "declined"), ("version_mismatch", "version", "declined"),
        ("banned", "host", "declined"), ("name_collision", "name", "declined"),
        ("unreachable", "unreachable", "failed"), ("admission_timeout", "timeout", "failed"),
        ("room_closed", "closed", "failed"), ("unavailable: guard", "scope", "failed"),
        ("Mods don't match this server", "version", "declined"),
        ("OpenSmash was updated. Update Smash Switch Connect.", "version", "declined"),
        ("anything else", "other", "failed"),
    ] {
        let c = Class::of(reason);
        t.status(c.state(), c, None);
        let text = block(&t.snapshot());
        assert_eq!((value(&text, "form.declined.class").as_str(), value(&text, "form.state").as_str()), (class, state));
    }
}

#[test]
fn host_and_port_keyboards_are_number_pads_and_accept_only_their_characters() {
    assert_eq!(Typed::Host.layout(0), Layout { mode: 1, left_symbol: Some(u16::from(b'.')), limit: 15 });
    assert_eq!(Typed::Port.layout(0), Layout { mode: 1, left_symbol: None, limit: 5 });
    assert_eq!(Typed::Password.layout(0), Layout { mode: 0, left_symbol: None, limit: 32 });
    assert_eq!(Typed::Email.layout(0).mode, 2);
    for ok in ["192.0.2.1", "1", "255.255.255.255"] { assert!(Typed::Host.accepts(ok), "{ok}"); }
    for bad in ["", "192.0.2.1:80", "a.b.c.d", "1 2", "1234567890123456", "192,0,2,1"] {
        assert!(!Typed::Host.accepts(bad), "{bad}");
    }
    for ok in ["1", "65535", "00080"] { assert!(Typed::Port.accepts(ok), "{ok}"); }
    for bad in ["", "-1", "1.0", "123456", "8o"] { assert!(!Typed::Port.accepts(bad), "{bad}"); }
    assert!(Typed::Password.accepts("any text: 1.2"));
    assert_eq!(Typed::Code.layout(0), Layout { mode: 2, left_symbol: None, limit: 9 }, "R675: the ASCII layout, room for the hyphen");
    for ok in ["00012345", "ABCD-EFGH", "abcdefgh", "o1l2-i3z4"] { assert!(Typed::Code.accepts(ok), "{ok}"); }
    for bad in ["", "1234567", "123456789", "1234 567", "1234-567", "1234567u", "ABCD--EFGH"] { assert!(!Typed::Code.accepts(bad), "{bad}"); }
}

#[test]
fn publisher_sends_changes_only_and_at_most_every_interval() {
    let t = Taps::new();
    let mut p = Publisher::default();
    let mut out = [0u8; MAX_PAYLOAD];
    let mut sent = 0;
    assert!(p.service(t.snapshot(), 0, &mut out, |_| { sent += 1; true }));
    assert!(p.service(t.snapshot(), 1000, &mut out, |_| { sent += 1; true }));
    t.nav(Page::Main, Some(crate::menu_model::Row::ConnectBy), true);
    assert!(p.service(t.snapshot(), 1100, &mut out, |_| { sent += 1; true }));
    assert_eq!(sent, 2);
    assert!(p.service(t.snapshot(), 1250, &mut out, |_| { sent += 1; true }));
    assert_eq!(sent, 2);
}

/// One list of the documented fixed values: a `name: a b c` line of the doc.
fn listed(name: &str) -> BTreeSet<String> {
    let rest = DOC.lines().find_map(|line| line.strip_prefix(name)?.strip_prefix(": ")).unwrap();
    rest.split_whitespace().map(str::to_owned).collect()
}

#[test]
fn the_documented_values_are_the_encoded_ones() {
    let set = |names: &[&str]| names.iter().map(|s| (*s).to_owned()).collect::<BTreeSet<_>>();
    assert_eq!(listed("form.page"), set(&PAGE_NAMES));
    assert_eq!(listed("form.state"), set(&STATE_NAMES));
    assert_eq!(listed("form.declined.class"), set(&CLASS_NAMES));
    assert_eq!(listed("form.kbd.field"), set(&TYPED_NAMES));
    assert_eq!(listed("form.kbd.last"), set(&OUTCOME_NAMES));
    let mut foci = BTreeSet::new();
    for page in 0..=8u8 {
        for row in 0..=255u8 { foci.insert(focus(page, row).to_owned()); }
    }
    assert_eq!(listed("form.focus"), foci);
    for key in block(&Taps::new().snapshot()).lines().filter_map(|l| l.split_once('=')).map(|(k, _)| k) {
        let generic = ["host", "port", "password"].iter().fold(key.to_owned(), |k, f| k.replace(&format!(".{f}."), ".<field>."));
        assert!(DOC.contains(&format!("`{generic}`")), "{key} undocumented");
    }
}

#[test]
fn every_variant_has_its_listed_name_and_the_registration_is_fixed() {
    assert_eq!((NAME, SCHEMA_ID, VERSION), (&b"ssc.form"[..], 18, 1));
    let states = [State::Idle, State::Pending, State::Connecting, State::Joined, State::Hosting,
                  State::Online, State::Account, State::Left, State::Refused, State::Failed];
    for (i, state) in states.into_iter().enumerate() {
        FORM.status(state, Class::None, None);
        assert_eq!(value(&block(&FORM.snapshot()), "form.state"), STATE_NAMES[i]);
    }
    let typed = [Typed::Host, Typed::Port, Typed::Password, Typed::Email, Typed::AccountPassword, Typed::Code];
    let outcomes = [Outcome::Ok, Outcome::Rejected, Outcome::Cancel, Outcome::Fail];
    for (i, t) in typed.into_iter().enumerate() {
        for (j, o) in outcomes.into_iter().enumerate() {
            FORM.keyboard(t, o);
            let text = block(&FORM.snapshot());
            assert_eq!((value(&text, "form.kbd.field"), value(&text, "form.kbd.last")),
                       (TYPED_NAMES[i + 1].to_owned(), OUTCOME_NAMES[j + 1].to_owned()));
        }
    }
    assert_eq!(Typed::AccountPassword.layout(64).limit, 64);
}

#[test]
fn the_longest_block_fits_its_cap() {
    let t = Taps::new();
    t.nav(Page::Settings, Some(crate::menu_model::Row::AccountPassword), true);
    let wide = Facts { set: true, len: 63, valid: true };
    t.fields(wide, wide, wide);
    for _ in 0..3 { t.keyboard_shown(Typed::AccountPassword); }
    t.keyboard(Typed::AccountPassword, Outcome::Rejected);
    t.status(State::Connecting, Class::Unreachable, Some((254, 127)));
    let mut s = t.snapshot();
    s.state_gen = u32::MAX;
    s.kbd_count = u32::MAX;
    assert!(block(&s).len() < 600);
}
#[test]
fn reopening_the_menu_clears_only_the_previous_room_close() {
    for (state, class) in [(State::Left, Class::None), (State::Failed, Class::of("room_closed")),
                           (State::Failed, Class::of("disconnected"))] {
        let t = Taps::new();
        t.keyboard_shown(Typed::Code);
        t.keyboard(Typed::Code, Outcome::Ok);
        t.status(state, class, None);
        t.nav(Page::Native, None, false);
        t.nav(Page::Button, None, true);
        t.nav(Page::Main, None, false);
        assert_eq!(t.snapshot().state, state as u8);
        t.nav(Page::Main, Some(crate::menu_model::Row::ConnectBy), true);
        t.nav(Page::Main, Some(crate::menu_model::Row::CreateRoom), true);
        let text = block(&t.snapshot());
        assert_eq!(value(&text, "form.state"), "idle");
        assert_eq!(value(&text, "form.declined.class"), "none");
        assert_eq!(value(&text, "form.state.gen"), "2");
        assert_eq!(value(&text, "form.kbd.field"), "none");
        assert_eq!(value(&text, "form.kbd.last"), "none");
        assert_eq!(value(&text, "form.kbd.count"), "1");
    }
    for (state, class) in [(State::Joined, Class::None), (State::Pending, Class::None),
                           (State::Failed, Class::Timeout), (State::Refused, Class::Full)] {
        let t = Taps::new();
        t.status(state, class, None);
        t.nav(Page::Main, None, true);
        assert_eq!(t.snapshot().state, state as u8);
    }
}

#[test]
fn opening_another_keyboard_cannot_replay_the_last_success() {
    let t = Taps::new();
    t.keyboard_shown(Typed::Host);
    t.keyboard(Typed::Host, Outcome::Ok);
    t.keyboard_shown(Typed::Port);
    let text = block(&t.snapshot());
    assert_eq!(value(&text, "form.kbd.count"), "2");
    assert_eq!(value(&text, "form.kbd.field"), "port");
    assert_eq!(value(&text, "form.kbd.last"), "none");
    t.keyboard(Typed::Port, Outcome::Rejected);
    let text = block(&t.snapshot());
    assert_eq!(value(&text, "form.kbd.last"), "rejected");
}
