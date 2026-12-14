use super::*;
use crate::https::response;
use std::num::NonZeroU64;

fn visit(n: u64) -> Visit {
    Visit {
        scene: NonZeroU64::new(n).unwrap(),
        admission: NonZeroU64::new(1).unwrap(),
    }
}
const KEY: &[u8] = b"synthetic-public";
const GRANT: &str = r#"{"access_token":"first","refresh_token":"replacement","expires_in":120,"user":{"id":"synthetic"}}"#;
fn reply(code: u16, body: &str) -> io::Result<Response> {
    let wire=format!("HTTP/1.1 {code} fixture\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",body.len());
    response(wire.as_bytes())
}
fn target(a: &Attempt) -> String {
    format!(
        "{}?state={}&refresh_token=x%2By%3Dz",
        a.callback_prefix(),
        a.state()
    )
}
fn block(raw: &str) -> Vec<u8> {
    let len = raw.len() + 1;
    let mut out = vec![2, 0, 0, 0, 0, 0, 0, 0];
    out[2..4].copy_from_slice(&(len as u16).to_le_bytes());
    out.extend_from_slice(raw.as_bytes());
    out.push(0);
    out
}
fn returned(block: &[u8]) -> WebReturn<'_> {
    WebReturn {
        rc: 0,
        reason: 3,
        block,
        url_offset: 8,
        url_length: block.len() - 8,
    }
}

#[test]
fn callback_refresh_rotation_and_sign_out() {
    let mut login = Login::default();
    let current = Some(visit(1));
    let a = login.begin(visit(1), 53211, [0xa1; 24]).unwrap();
    let b = block(&target(&a));
    let completion = a
        .exchange(
            returned(&b),
            || login.scope(current),
            KEY,
            10,
            |q| {
                let request = std::str::from_utf8(q.bytes()).unwrap();
                assert!(request
                    .starts_with("POST /auth/v1/token?grant_type=refresh_token HTTP/1.1\r\n"));
                assert!(request.ends_with(r#"{"refresh_token":"x+y=z"}"#));
                reply(200, GRANT)
            },
        )
        .unwrap();
    assert!(!login.signed_in());
    login.install(completion, current).unwrap();
    assert!(login.signed_in());
    login
        .renew(69, || current, KEY, |_| panic!("early renewal"))
        .unwrap();
    login
        .renew(
            70,
            || current,
            KEY,
            |q| {
                assert!(q.bytes().ends_with(br#"{"refresh_token":"replacement"}"#));
                reply(200, &GRANT.replace("replacement", "rotated"))
            },
        )
        .unwrap();
    assert!(login
        .renew(
            130,
            || current,
            KEY,
            |q| {
                assert!(q.bytes().ends_with(br#"{"refresh_token":"rotated"}"#));
                reply(401, "{}")
            }
        )
        .is_err());
    assert!(!login.signed_in());
    let a = login.begin(visit(1), 53211, [17; 24]).unwrap();
    let b = block(&target(&a));
    let c = a
        .exchange(
            returned(&b),
            || login.scope(current),
            KEY,
            10,
            |_| reply(200, GRANT),
        )
        .unwrap();
    login.install(c, current).unwrap();
    login.sign_out();
    assert!(!login.signed_in());
    assert!(login
        .renew(200, || current, KEY, |_| panic!("signed out"))
        .is_err());
}

#[test]
fn callback_mismatches_never_exchange() {
    let mut login = Login::default();
    let a = login.begin(visit(1), 53211, [0xa1; 24]).unwrap();
    let url = target(&a);
    let cases = [
        url.replace("53211", "53212"),
        url.replace("127.0.0.1", "localhost"),
        url.replace("127.0.0.1", "127.0.0.1@192.0.2.8"),
        url.replace("http:", "https:"),
        url.replace("/callback?", "/callback/?"),
        url.replace(a.state(), "wrong"),
        format!("{url}&state={}", a.state()),
        format!("{url}&refresh_token=x"),
        format!("{url}#fragment"),
        format!("{url}&foo=bar"),
        url.replace("x%2By%3Dz", ""),
        url.replace("x%2By%3Dz", "%zz"),
        url.replace("x%2By%3Dz", "%00"),
        url.replace("x%2By%3Dz", "%"),
        url.replace("refresh_token=", "error="),
    ];
    for bad in cases {
        let a = login.begin(visit(1), 53211, [0xa1; 24]).unwrap();
        assert!(a
            .exchange(
                returned(&block(&bad)),
                || login.scope(Some(visit(1))),
                KEY,
                0,
                |_| panic!("invalid callback")
            )
            .is_err());
    }
    for i in 0..6 {
        let a = login.begin(visit(1), 53211, [0xa1; 24]).unwrap();
        let mut b = block(&url);
        if i == 0 {
            b[0] = 3;
        }
        if i == 1 {
            *b.last_mut().unwrap() = 1;
        }
        let mut ret = returned(&b);
        match i {
            2 => ret.rc = 1,
            3 => ret.reason = 2,
            4 => ret.url_offset = usize::MAX,
            5 => ret.url_length -= 1,
            _ => (),
        }
        assert!(a
            .exchange(
                ret,
                || login.scope(Some(visit(1))),
                KEY,
                0,
                |_| panic!("bad SDK return")
            )
            .is_err());
    }
    assert!(!login.signed_in());
}

#[test]
fn late_and_cancelled_results_cannot_sign_in() {
    let mut login = Login::default();
    let current = Some(visit(1));
    for i in 0..4 {
        let mut a = login.begin(visit(1), 53211, [2; 24]).unwrap();
        let b = block(&target(&a));
        let mut now = current;
        match i {
            0 => login.sign_out(),
            1 => {
                login.begin(visit(1), 53212, [3; 24]).unwrap();
            }
            2 => a.deadline = Instant::now(),
            _ => now = Some(visit(2)),
        }
        assert!(a
            .exchange(
                returned(&b),
                || login.scope(now),
                KEY,
                0,
                |_| panic!("expired/revoked")
            )
            .is_err());
    }
    let a = login.begin(visit(1), 53211, [2; 24]).unwrap();
    let b = block(&target(&a));
    let c = a
        .exchange(
            returned(&b),
            || login.scope(current),
            KEY,
            0,
            |_| reply(200, GRANT),
        )
        .unwrap();
    login.sign_out();
    assert!(login.install(c, current).is_err());
    assert!(!login.signed_in());
}

#[test]
fn ending_an_admitted_visit_wipes_idle_tokens() {
    let mut login = Login::default();
    login.release_closed_visit(|| panic!("idle account read the game"));
    let owner = visit(1);
    let readmitted = Visit {
        admission: NonZeroU64::new(2).unwrap(),
        ..owner
    };
    for next in [None, Some(visit(2)), Some(readmitted)] {
        let attempt = login.begin(owner, 53211, [17; 24]).unwrap();
        let bytes = block(&target(&attempt));
        let completion = attempt
            .exchange(
                returned(&bytes),
                || login.scope(Some(owner)),
                KEY,
                10,
                |_| reply(200, GRANT),
            )
            .unwrap();
        login.install(completion, Some(owner)).unwrap();
        login.release_closed_visit(|| Some(owner));
        assert!(login.signed_in());
        login.release_closed_visit(|| next);
        assert!(!login.signed_in());
    }
}

#[test]
fn stock_trial_url_and_redacted_receipt() {
    let mut login = Login::default();
    let a = login.begin(visit(1), 53211, [0xa1; 24]).unwrap();
    assert_eq!(a.launcher_url().bytes(),
        b"https://account.opensmashultimate.com/launcher?port=53211&state=a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1&provider=discord\0");
    let b = block(&target(&a));
    let ret = returned(&b);
    let mut receipt = Vec::new();
    ret.write_observation(&mut receipt).unwrap();
    assert_eq!(
        String::from_utf8(receipt).unwrap(),
        format!(
            "stage=web_return rc=00000000 exit=3 callback=1 url_len={}\n",
            ret.url_length
        )
    );
}

#[test]
fn trial_reads_profile_then_ticket_once() {
    use std::cell::Cell;
    for case in 0..3 {
        let mut login = Login::default();
        let v = visit(1);
        let a = login.begin(v, 53211, [9; 24]).unwrap();
        let b = block(&target(&a));
        let mut grant = a
            .exchange(
                returned(&b),
                || login.scope(Some(v)),
                KEY,
                0,
                |_| reply(200, GRANT),
            )
            .unwrap();
        let active = Cell::new(Some(v));
        let mut requests = Vec::new();
        let mut checked = Vec::new();
        let result = grant.trial_checks(
            KEY,
            1,
            200,
            || login.scope(active.get()),
            |s, q| {
                requests.push(s);
                match s {
                    TrialStep::Profile => {
                        assert!(q.bytes().starts_with(b"GET /rest/v1/profiles?"));
                        if case == 1 {
                            return reply(401, "{}");
                        }
                        if case == 2 {
                            active.set(None);
                        }
                        reply(200, r#"[{"username":"test","tag":0}]"#)
                    }
                    TrialStep::Ticket => {
                        assert!(q.bytes().starts_with(b"POST /rest/v1/rpc/lobby_ticket "));
                        reply(200, r#""synthetic|Test|1000|100.signature""#)
                    }
                    _ => panic!("unexpected request"),
                }
            },
            |step, ok| {
                checked.push((step, ok));
                Ok(())
            },
        );
        assert_eq!(result.is_ok(), case == 0);
        assert_eq!(
            requests,
            if case == 0 {
                vec![TrialStep::Profile, TrialStep::Ticket]
            } else {
                vec![TrialStep::Profile]
            }
        );
        assert_eq!(checked.first(), Some(&(TrialStep::Profile, case == 0)));
    }
}

fn discord_attempt(login: &mut Login) -> Attempt {
    let mut a = login.begin(visit(1), 53211, [0xa1; 24]).unwrap();
    a.discord(
        &[
            116, 24, 223, 180, 151, 153, 224, 37, 79, 250, 96, 125, 216, 173, 187, 186, 22, 212,
            37, 77, 105, 214, 191, 240, 91, 88, 5, 88, 83, 132, 141, 121,
        ],
        |v| {
            assert_eq!(v, b"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
            [
                19, 211, 30, 150, 26, 26, 216, 236, 47, 22, 177, 12, 76, 152, 46, 8, 118, 168, 120,
                173, 109, 241, 68, 86, 110, 225, 137, 74, 203, 112, 249, 195,
            ]
        },
    );
    a
}

#[test]
fn direct_discord_pkce_exchange() {
    let mut login = Login::default();
    let a = discord_attempt(&mut login);
    let prefix = a.callback_prefix();
    assert_eq!(
        prefix,
        format!("http://127.0.0.1:53211/callback/{}", a.state())
    );
    assert_eq!(a.launcher_url().bytes(),format!("https://{}/auth/v1/authorize?provider=discord&redirect_to=http%3A%2F%2F127.0.0.1%3A53211%2Fcallback%2F{}&code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM&code_challenge_method=s256\0",crate::https::official::ORIGIN,a.state()).as_bytes());
    let data = block(&format!("{prefix}?code=opaque%2Bvalue"));
    let c = a.exchange(returned(&data),||login.scope(Some(visit(1))),KEY,0,|q| {
        assert!(q.bytes().starts_with(b"POST /auth/v1/token?grant_type=pkce HTTP/1.1\r\n"));
        assert!(q.bytes().ends_with(br#"{"auth_code":"opaque+value","code_verifier":"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}"#));
        reply(200,GRANT)
    }).unwrap();
    login.install(c, Some(visit(1))).unwrap();
    assert!(login.signed_in());
}

#[test]
fn direct_callback_refusals() {
    let mut login = Login::default();
    for suffix in [
        "?code=",
        "?code=1&code=2",
        "?code=x#f",
        "?code=%00",
        "?refresh_token=x",
        "x?code=y",
        "/next?code=z",
    ] {
        let a = discord_attempt(&mut login);
        let data = block(&format!("{}{suffix}", a.callback_prefix()));
        assert!(a
            .exchange(
                returned(&data),
                || login.scope(Some(visit(1))),
                KEY,
                0,
                |_| panic!("unexpected exchange")
            )
            .is_err());
    }
}

#[test]
fn discord_return_must_belong_to_the_live_attempt() {
    let mut login = Login::default();
    let cases = [
        "first state byte", "last state byte", "scheme", "port", "superseded",
        "expired", "SDK failure", "user exit", "visit changed",
    ];
    for case in cases {
        let mut attempt = discord_attempt(&mut login);
        let prefix = attempt.callback_prefix();
        let state = attempt.state();
        let target = match case {
            "first state byte" => prefix.replace(state, &format!("0{}", &state[1..])),
            "last state byte" => prefix.replace(state, &format!("{}0", &state[..47])),
            "scheme" => prefix.replace("http:", "https:"),
            "port" => prefix.replace(":53211/", ":53212/"),
            _ => prefix,
        };
        if case == "superseded" {
            login.sign_out();
        }
        if case == "expired" {
            attempt.deadline = Instant::now();
        }
        let data = block(&format!("{target}?code=synthetic"));
        let mut ret = returned(&data);
        if case == "SDK failure" {
            ret.rc = 1;
        }
        if case == "user exit" {
            ret.reason = 1;
        }
        let current = if case == "visit changed" { visit(2) } else { visit(1) };
        assert!(attempt
            .exchange(ret, || login.scope(Some(current)), KEY, 0, |_| {
                panic!("{case} reached HTTPS")
            })
            .is_err());
    }
}

#[test]
fn second_device_return_uses_the_reviewed_discord_grant() {
    let mut login = Login::default();
    let attempt = discord_attempt(&mut login);
    let target = attempt.callback_prefix();
    for bad in [format!("{target}?code=x?y"), format!("{target}0?code=x"),
                format!("{target}?refresh_token=x")] {
        assert!(attempt.discord_return_code(bad.as_bytes()).is_err());
    }
    let url = format!("{target}?code=Case%2B%252a");
    let code = attempt.discord_return_code(url.as_bytes()).unwrap();
    assert_eq!(code.bytes(), b"Case+%2a");
    let completion = attempt.redeem_code(&code, || login.scope(Some(visit(1))), KEY, 0, |req| {
        assert!(req.bytes().ends_with(br#"{"auth_code":"Case+%2a","code_verifier":"dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"}"#));
        reply(200, GRANT)
    }).unwrap();
    login.install(completion, Some(visit(1))).unwrap();
    let cancelled = discord_attempt(&mut login);
    login.sign_out();
    assert!(cancelled.redeem_code(&code, || login.scope(Some(visit(1))), KEY, 0,
        |_| panic!("cancelled return reached HTTPS")).is_err());
}

#[test]
fn pasted_email_uses_the_launcher_and_refresh_grant_with_pkce_armed() {
    let mut login = Login::default();
    let a = discord_attempt(&mut login);
    assert_eq!(a.email_url().bytes(), format!(
        "https://account.opensmashultimate.com/launcher?port=53211&state={}&provider=discord\0", a.state()
    ).as_bytes());
    let raw = format!("{}?state={}&refresh_token=Email%2B%252B", a.launcher_callback(), a.state());
    let credential = a.pasted_return(raw.as_bytes()).unwrap();
    let grant = a.redeem(credential, || login.scope(Some(visit(1))), KEY, 0, |request| {
        assert!(request.bytes().starts_with(b"POST /auth/v1/token?grant_type=refresh_token "));
        assert!(request.bytes().ends_with(br#"{"refresh_token":"Email+%2B"}"#));
        reply(200, GRANT)
    }).unwrap();
    login.install(grant, Some(visit(1))).unwrap();
    let next = login.begin(visit(1), 53211, [0x44; 24]).unwrap();
    assert!(next.pasted_return(raw.as_bytes()).is_err(), "replay on a new attempt");
}

#[test]
fn pasted_email_refuses_wrong_state_port_and_oversize() {
    let a = discord_attempt(&mut Login::default());
    let raw = format!("{}?state={}&refresh_token=synthetic", a.launcher_callback(), a.state());
    for bad in [raw.replace(a.state(), "wrong"), raw.replace(":53211/", ":53212/"),
                raw.replace("synthetic", ""), raw.replace("synthetic", &"z".repeat(HEAD_LIMIT)),
                raw.replace("/callback?", &format!("/callback/{}?", a.state()))] {
        assert!(a.pasted_return(bad.as_bytes()).is_err());
    }
}
