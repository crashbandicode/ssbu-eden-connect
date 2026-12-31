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
        a.launcher_callback(),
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
        format!("{}/{}?code=synthetic", a.launcher_callback(), a.state()),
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
        b"https://account.opensmashultimate.com/launcher?port=53211&state=a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1a1&provider=discord");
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
        if case == 0 {
            use crate::relay::official::Region;
            login.install(grant, Some(v)).unwrap();
            let code = "0123456789abcdef0123456789abcdef";
            let (frame, remaining) = login.regional_join(v, Region::Europe, code, [5;8], 201).unwrap();
            assert_eq!(&frame.bytes.bytes()[12..44], code.as_bytes());
            assert_eq!(remaining.as_secs(), 799);
            assert!(login.regional_join(visit(2), Region::Europe, code, [5;8], 201).is_err());
            assert!(login.regional_join(v, Region::Europe, code, [5;8], 1000).is_err());
            login.sign_out();
            assert!(login.regional_join(v, Region::Europe, code, [5;8], 201).is_err());
        }
    }
}

#[test]
fn pasted_launcher_return_uses_refresh_grant_once() {
    let mut login = Login::default();
    let a = login.begin(visit(1), 53211, [0xa1; 24]).unwrap();
    assert_eq!(a.launcher_url().bytes(), format!(
        "https://account.opensmashultimate.com/launcher?port=53211&state={}&provider=discord", a.state()
    ).as_bytes());
    let raw = format!("{}?state={}&refresh_token=Email%2B%252B", a.launcher_callback(), a.state());
    let credential = a.launcher_return(raw.as_bytes()).unwrap();
    let grant = a.redeem(credential, || login.scope(Some(visit(1))), KEY, 0, |request| {
        assert!(request.bytes().starts_with(b"POST /auth/v1/token?grant_type=refresh_token "));
        assert!(request.bytes().ends_with(br#"{"refresh_token":"Email+%2B"}"#));
        reply(200, GRANT)
    }).unwrap();
    login.install(grant, Some(visit(1))).unwrap();
    let next = login.begin(visit(1), 53211, [0x44; 24]).unwrap();
    assert!(next.launcher_return(raw.as_bytes()).is_err(), "replay on a new attempt");
}

#[test]
fn pasted_email_refuses_wrong_state_port_and_oversize() {
    let a = Login::default().begin(visit(1), 53211, [0xa1; 24]).unwrap();
    let raw = format!("{}?state={}&refresh_token=synthetic", a.launcher_callback(), a.state());
    for bad in [raw.replace(a.state(), "wrong"), raw.replace(":53211/", ":53212/"),
                raw.replace("synthetic", ""), raw.replace("synthetic", &"z".repeat(HEAD_LIMIT)),
                raw.replace("/callback?", &format!("/callback/{}?", a.state()))] {
        assert!(a.launcher_return(bad.as_bytes()).is_err());
    }
}

#[test]
fn online_ticket_renewal_publishes_rotation_before_ticket_and_preserves_owner() {
    use std::cell::Cell;
    let v = visit(1);
    let mut login = Login::default();
    let attempt = login.begin(v, 53211, [1;24]).unwrap();
    let value = attempt.launcher_return(target(&attempt).as_bytes()).unwrap();
    let grant = attempt.redeem(value, || login.scope(Some(v)), KEY, 0, |_| reply(200, GRANT)).unwrap();
    login.install(grant, Some(v)).unwrap();
    let durable = Cell::new(false);
    login.refresh_lobby(61, 220, KEY, |refresh, _| {
        if refresh { return reply(200, GRANT); }
        assert!(durable.get());
        reply(200, r#""synthetic|User|500|210.signed""#)
    }, |rotated| {
        assert_eq!(rotated, b"replacement");
        durable.set(true);
        Ok(())
    }).unwrap();
    assert!(login.ticket_for(visit(2)).is_none());
    assert_eq!(login.ticket_for(v).unwrap().wire(), b"synthetic|User|500|210.signed");
    login.refresh_lobby(62, 221, KEY, |_,_| panic!("valid cached grant"), |_| panic!("unneeded rotation")).unwrap();
}

#[test]
fn regional_installation_cannot_follow_a_replaced_account_visit() {
    let old = visit(1);
    let successor = visit(2);
    let mut login = Login::default();
    let attempt = login.begin(old, 53211, [1; 24]).unwrap();
    let value = attempt.launcher_return(target(&attempt).as_bytes()).unwrap();
    let grant = attempt
        .redeem(value, || login.scope(Some(old)), KEY, 0, |_| reply(200, GRANT))
        .unwrap();
    login.install(grant, Some(old)).unwrap();
    login.refresh_lobby(
        1,
        220,
        KEY,
        |refresh, _| {
            assert!(!refresh);
            reply(200, r#""synthetic|User|500|210.signed""#)
        },
        |_| panic!("unneeded rotation"),
    )
    .unwrap();
    let must_not_load = |_: &[u8; 32]| panic!("obsolete installation lookup");
    assert!(login.native_installation(old, 1, 220, |_| Ok([7, 8])).is_ok());
    assert!(login.native_installation(successor, 1, 220, must_not_load).is_err());
    login.release_closed_visit(|| Some(successor));
    assert!(login.native_installation(old, 1, 220, must_not_load).is_err());
}


#[test]
fn pasted_callback_trims_outer_whitespace_and_preserves_the_encoded_value() {
    let a = Login::default().begin(visit(1), 53211, [7;24]).unwrap();
    let pasted = format!(" \t{}\r\n", target(&a));
    assert_eq!(a.launcher_return(pasted.as_bytes()).unwrap().bytes(), b"x+y=z");
    assert!(a.launcher_return(pasted.replace(a.state(), "wrong").as_bytes()).is_err());
}


// A sent renewal reads its answer and saves before the visit's teardown takes
// effect. These tests drive the saving path with the cancel arriving at each point.
mod renewal {
    use super::*;
    use crate::https::store::{renewal_blocked, Store};
    use std::cell::{Cell, RefCell};
    use std::path::{Path, PathBuf};

    fn seeded(tag: &str) -> (Store, PathBuf) {
        let root = std::env::temp_dir().join(format!("ssc-renewal-{tag}-{}", std::process::id()));
        let mut store = Store::<crate::https::store::OpenSmash>::default();
        let generation = store.generation();
        store.rotated(&root, generation, b"synthetic-old").unwrap();
        (store, root)
    }

    /// One renewal as the sign-in job runs it. The visit ends before the
    /// request is built, or right after it has left.
    fn renew(
        store: &mut Store,
        root: &Path,
        cancel_before_send: bool,
        cancel_after_send: bool,
        answer: impl FnOnce(&Scratch) -> io::Result<Response>,
    ) -> (Option<io::ErrorKind>, bool) {
        let v = visit(1);
        let mut login = Login::default();
        let attempt = login.begin(v, 53211, [7; 24]).unwrap();
        let generation = store.generation();
        let token = store.load(root).unwrap().unwrap();
        let cancelled = Cell::new(cancel_before_send);
        let sent = Cell::new(false);
        let store = RefCell::new(store);
        let result = attempt.redeem_saving(
            token,
            || login.scope(if cancelled.get() { None } else { Some(v) }),
            KEY,
            0,
            |q| {
                sent.set(true);
                let reply = answer(q);
                if cancel_after_send {
                    cancelled.set(true);
                }
                store.borrow_mut().answered(root, generation, &reply)?;
                reply
            },
            |new| store.borrow_mut().rotated(root, generation, new),
        );
        (result.err().map(|e| e.kind()), sent.get())
    }

    fn record(store: &mut Store, root: &Path) -> Option<Vec<u8>> {
        store.load(root).unwrap().map(|s| s.bytes().to_vec())
    }

    #[test]
    fn cancel_before_send_sends_nothing_and_keeps_the_record() {
        let (mut store, root) = seeded("before");
        let (error, sent) = renew(&mut store, &root, true, false, |_| panic!("nothing is sent"));
        assert_eq!(error, Some(io::ErrorKind::Interrupted));
        assert!(!sent);
        assert_eq!(record(&mut store, &root).unwrap(), b"synthetic-old");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cancel_after_send_with_an_answer_saves_the_new_record_then_ends() {
        let (mut store, root) = seeded("answered");
        let (error, sent) = renew(&mut store, &root, false, true, |q| {
            assert!(q.bytes().ends_with(br#"{"refresh_token":"synthetic-old"}"#));
            reply(200, GRANT)
        });
        assert!(sent);
        // The job ends cancelled, so no session leaves it, but the new record is saved.
        assert_eq!(error, Some(io::ErrorKind::Interrupted));
        assert_eq!(record(&mut store, &root).unwrap(), b"replacement");
        // A later renewal starts from the new record, never from the old one.
        let (error, sent) = renew(&mut store, &root, false, false, |q| {
            assert!(q.bytes().ends_with(br#"{"refresh_token":"replacement"}"#));
            reply(200, &GRANT.replace("replacement", "second"))
        });
        assert!(sent && error.is_none());
        assert_eq!(record(&mut store, &root).unwrap(), b"second");
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn review_notice_an_account_restriction_does_not_erase_a_saved_session() {
        let (mut store, root) = seeded("account-restriction");
        for status in [403, 400, 401] {
            let (error, sent) = renew(&mut store, &root, false, false, |_| {
                reply(status, r#"{"error_code":"user_banned","msg":"Account suspended."}"#)
            });
            assert!(sent && error.is_some(), "the refusal still prevents admission");
            assert!(record(&mut store, &root).as_deref() == Some(b"synthetic-old"), "lost the saved session on {status}");
        }
        let (_, sent) = renew(&mut store, &root, false, false, |_| reply(400, r#"{"error_code":"refresh_token_not_found"}"#));
        assert!(sent && record(&mut store, &root).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cancel_after_send_with_a_401_answer_clears_the_record() {
        let (mut store, root) = seeded("unauthorized");
        let (error, sent) = renew(&mut store, &root, false, true, |_| reply(401, "{}"));
        assert!(sent && error.is_some());
        assert!(record(&mut store, &root).is_none());
        assert!(!root.join("session.bin").exists());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_400_answer_clears_and_other_statuses_keep_the_record() {
        let (mut store, root) = seeded("statuses");
        let (_, sent) = renew(&mut store, &root, false, false, |_| reply(503, "{}"));
        assert!(sent);
        assert_eq!(record(&mut store, &root).unwrap(), b"synthetic-old");
        let (_, sent) = renew(&mut store, &root, false, false, |_| reply(400, "{}"));
        assert!(sent);
        assert!(record(&mut store, &root).is_none());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn cancel_after_send_with_a_transport_error_keeps_the_old_record() {
        let (mut store, root) = seeded("transport");
        for kind in [io::ErrorKind::TimedOut, io::ErrorKind::ConnectionReset, io::ErrorKind::Interrupted] {
            let (error, sent) = renew(&mut store, &root, false, true, |_| Err(kind.into()));
            assert!(sent);
            assert_eq!(error, Some(kind));
            assert_eq!(record(&mut store, &root).unwrap(), b"synthetic-old");
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_second_renewal_waits_for_the_pending_one() {
        assert!(!renewal_blocked(false, false));
        assert!(renewal_blocked(true, false));
        assert!(renewal_blocked(false, true));
        assert!(renewal_blocked(true, true));
    }
}