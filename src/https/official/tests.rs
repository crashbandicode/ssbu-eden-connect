use super::*;
use crate::https::response;
use std::io::Read;

const KEY: &[u8] = b"public-fixture";
const GRANT: &str =
    r#"{"access_token":"access1","refresh_token":"next1","expires_in":120,"user":{"id":"user+1"}}"#;
const RAW: &str = "user+1|Player|4000|100|extra.field.signature";
struct Fragments<'a>(&'a [u8], usize);
impl Read for Fragments<'_> {
    fn read(&mut self, out: &mut [u8]) -> io::Result<usize> {
        let n = out.len().min(self.1);
        self.0.read(&mut out[..n])
    }
}
fn reply(code: u16, body: &str, step: usize) -> io::Result<Response> {
    reply_as(code, body, step, "application/json")
}
fn reply_as(code: u16, body: &str, step: usize, media: &str) -> io::Result<Response> {
    let wire = format!(
        "HTTP/1.1 {code} fixture\r\nContent-Type: {media}\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    response(Fragments(wire.as_bytes(), step))
}
fn signed() -> Session {
    let mut s = Session::from_refresh(b"seed").unwrap();
    s.refresh(KEY, 0, |_| reply(200, GRANT, 1)).unwrap();
    s
}

#[test]
fn account_exchange_whole_and_bytewise() {
    for step in [usize::MAX, 1] {
        let mut s = Session::from_refresh(br#"seed"\"#).unwrap();
        s.refresh(KEY, 10, |q| {
            let s = std::str::from_utf8(q.bytes()).unwrap();
            assert!(s.starts_with("POST /auth/v1/token?grant_type=refresh_token HTTP/1.1\r\n"));
            assert!(s.contains(&format!("Host: {ORIGIN}\r\n")));
            assert!(s.contains("apikey: public-fixture\r\n"));
            assert!(!s.contains("Authorization:"));
            assert!(s.ends_with(r#"{"refresh_token":"seed\"\\"}"#));
            reply(200, GRANT, step)
        })
        .unwrap();
        let p = s
            .profile(KEY, 20, |q| {
                let s = std::str::from_utf8(q.bytes()).unwrap();
                assert!(s.starts_with(
                    "GET /rest/v1/profiles?select=username,tag&id=eq.user%2B1 HTTP/1.1\r\n"
                ));
                assert!(s.contains("Authorization: Bearer access1\r\n"));
                reply(
                    200,
                    r#"[{"username":"A\u00e9","tag":-42},{"username":"other"}]"#,
                    step,
                )
            })
            .unwrap();
        assert_eq!(p.username.bytes(), "Aé".as_bytes());
        assert_eq!(p.tag, -42);
        let t = s
            .ticket(KEY, 20, 150, |q| {
                let s = std::str::from_utf8(q.bytes()).unwrap();
                assert!(s.starts_with("POST /rest/v1/rpc/lobby_ticket HTTP/1.1\r\n"));
                assert!(s.contains("Authorization: Bearer access1\r\n"));
                assert!(s.ends_with("\r\n\r\n{}"));
                reply(200, &format!("\"{RAW}\""), step)
            })
            .unwrap();
        let join = t.admission(Region::Europe, "CaseX", [3; 8], 151).unwrap();
        assert_eq!(&join.bytes.bytes()[127..127 + RAW.len()], RAW.as_bytes());
        assert!(t.admission(Region::Europe, "CaseX", [3; 8], 4000).is_err());
        assert!(s
            .ticket(KEY, 22, 152, |_| panic!("reused ticket must not request"))
            .is_ok());
    }
}

#[test]
fn invalidation_and_rotation() {
    let mut s = signed();
    assert!(!s.needs_refresh(59));
    assert!(s.needs_refresh(60));
    assert!(s
        .profile(KEY, 120, |_| panic!("expired bearer must not be used"))
        .is_err());
    s.refresh(KEY, 120, |q| {
        assert!(q.bytes().ends_with(br#"{"refresh_token":"next1"}"#));
        reply(
            200,
            &GRANT
                .replace("next1", "next2")
                .replace("access1", "access2"),
            1,
        )
    })
    .unwrap();
    s.profile(KEY, 121, |q| {
        assert!(std::str::from_utf8(q.bytes())
            .unwrap()
            .contains("Bearer access2\r\n"));
        reply(200, r#"[{"username":"ok"}]"#, 1)
    })
    .unwrap();
    assert!(s
        .refresh(KEY, 121, |q| {
            assert!(q.bytes().ends_with(br#"{"refresh_token":"next2"}"#));
            reply(400, "{}", 1)
        })
        .is_err());
    assert!(s.signed_out());
    for code in [400, 401] {
        let mut s = signed();
        assert!(s.profile(KEY, 10, |_| reply(code, "{}", 1)).is_err());
        assert!(s.signed_out());
        let mut s = signed();
        assert!(s.ticket(KEY, 10, 150, |_| reply(code, "{}", 1)).is_err());
        assert!(s.signed_out());
    }
}

#[test]
fn malformed_and_oversized() {
    for shape in [
        "[]",
        r#"[{"username":"  "}]"#,
        r#"[{"username":"a","tag":2147483648}]"#,
        r#"[{"username":"a"},broken]"#,
        r#"[{"username":"a"}]junk"#,
    ] {
        assert!(signed().profile(KEY, 0, |_| reply(200, shape, 1)).is_err());
    }
    for tag in ["null", "true", "\"123\""] {
        let p = signed()
            .profile(KEY, 0, |_| {
                reply(200, &format!(r#"[{{"username":"a","tag":{tag}}}]"#), 1)
            })
            .unwrap();
        assert_eq!(p.tag, 0);
    }
    let mut s = signed();
    assert!(s
        .profile(b"key\r\nInjected: x", 0, |_| panic!("header injection"))
        .is_err());
    assert!(s
        .refresh(KEY, 0, |_| reply(200, &GRANT.replace("120", "null"), 1))
        .is_err());
    assert!(s.signed_out());
    assert!(response(b"HTTP/1.1 200 OK\r\nContent-Length: 65537\r\n\r\n".as_slice()).is_err());
    for raw in [
        "".to_owned(),
        "X".repeat(320),
        RAW.replace("user+1", "foreign"),
        RAW.replace("4000", "150"),
    ] {
        let mut s = signed();
        let error = s
            .ticket(KEY, 0, 150, |_| reply(200, &format!("\"{raw}\""), 1))
            .err()
            .unwrap();
        assert_eq!(error.to_string(), "Signed out: invalid lobby ticket");
        assert!(s.signed_out());
        assert!(s.ticket(KEY, 0, 151, |_| panic!("signed out")).is_err());
    }
    let max = format!("{RAW}{}", "x".repeat(319 - RAW.len()));
    let mut s = signed();
    let t = s
        .ticket(KEY, 0, 150, |_| reply(200, &format!("\"{max}\""), 1))
        .unwrap();
    assert_eq!(
        t.admission(Region::Europe, "", [0; 8], 150)
            .unwrap()
            .bytes
            .bytes()
            .len(),
        450
    );
}

#[test]
fn official_join_vectors() {
    let nonce = [23; 8];
    let nick = relay::name("P");
    let raw = b"opaque";
    let normal = relay::join(nonce, nick);
    let out = Region::NorthAmericaEast
        .admission(nonce, nick, "", raw)
        .unwrap();
    let w = out.bytes.bytes();
    assert_eq!(&w[..123], &normal[..123]);
    assert_eq!(&w[123..], b"TK\0\x06opaqueCV\0\x01");
    assert_eq!(w.len(), 131 + raw.len());
    assert!(relay::admission(w).is_none());
    let code = "X".repeat(32);
    let c = Region::Europe.admission(nonce, nick, &code, raw).unwrap();
    assert_eq!(&c.bytes.bytes()[12..44], code.as_bytes());
    assert!(Region::Europe
        .admission(nonce, nick, &"x".repeat(33), raw)
        .is_err());
    assert!(Region::Europe.admission(nonce, nick, "", &[]).is_err());
    let p = Region::probe(nonce);
    assert_eq!(&p[..12], &normal[..12]);
    assert_eq!(&p[44..48], b"ping");
    assert_eq!(p[76..], [0; 40]);
    assert_eq!(
        out.region.endpoint(),
        ("na.lobby.opensmashultimate.com", 39421)
    );
    assert_eq!(Region::auto([[None; 3]; 3], None), Region::Europe);
    let times = [
        [Some(41), Some(20), Some(200)],
        [Some(49), None, None],
        [None; 3],
    ];
    assert_eq!(
        Region::auto(times, Some(Region::NorthAmericaEast)),
        Region::NorthAmericaEast
    );
    assert_eq!(Region::auto(times, None), Region::Europe);
}

#[test]
fn official_reply_checks_origin_nonce_and_roster() {
    use relay::official::Decision;
    let ep = "192.0.2.1:39421".parse().unwrap();
    let nonce = [5; 8];
    let j = Region::Europe
        .admission(nonce, [0; 32], "local", b"synthetic")
        .unwrap();
    let mut w = [0; 62];
    w[..4].copy_from_slice(b"SN\x02\x02");
    w[4..12].copy_from_slice(&nonce);
    w[12..16].copy_from_slice(&[10, 13, 0, 12]);
    w[16..24].fill(7);
    w[24] = 5;
    w[25] = 1;
    assert!(
        matches!(j.reply(ep,ep,&w),Some(Decision::Welcome {members:1,flags:5,cookie,..}) if cookie.bytes()==[7;8])
    );
    for size in 0..62 {
        assert!(j.reply(ep, ep, &w[..size]).is_none());
    }
    assert!(j
        .reply(ep, "192.0.2.2:39421".parse().unwrap(), &w)
        .is_none());
    let mut refusal = [0; 77];
    refusal[..12].copy_from_slice(&w[..12]);
    refusal[3] = 3;
    refusal[12] = 6;
    for size in 0..77 {
        assert!(j.reply(ep, ep, &refusal[..size]).is_none());
    }
    assert!(matches!(
        j.reply(ep, ep, &refusal),
        Some(Decision::Refused(6))
    ));
    w[5] ^= 1;
    assert!(j.reply(ep, ep, &w).is_none());
}

#[test]
fn decoded_grant_and_escaped_profile_target_respect_their_limits() {
    for (needle, oversized) in [
        ("access1", "a".repeat(HEAD_LIMIT + 1)),
        ("next1", "r".repeat(HEAD_LIMIT + 1)),
        ("user+1", "u".repeat(2049)),
    ] {
        let mut s = signed();
        assert!(s
            .refresh(KEY, 10, |_| reply(
                200,
                &GRANT.replace(needle, &oversized),
                1024
            ))
            .is_err());
        assert!(s.signed_out());
    }
    let mut s = Session::from_refresh(b"seed").unwrap();
    s.refresh(KEY, 10, |_| {
        reply(200, &GRANT.replace("user+1", &"+".repeat(700)), 1024)
    })
    .unwrap();
    assert!(s
        .profile(KEY, 11, |_| panic!("oversized target reached exchange"))
        .is_err());
}

#[test]
fn truncated_refresh_retains_token_until_explicit_retry_is_rejected() {
    let mut s = signed();
    s.ticket(KEY, 10, 150, |_| reply(200, &format!("\"{RAW}\""), 1))
        .unwrap();
    let mut attempts = 0;
    let truncated = b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n{}";
    let error = s
        .refresh(KEY, 10, |request| {
            attempts += 1;
            assert!(request.bytes().ends_with(br#"{"refresh_token":"next1"}"#));
            response(truncated.as_slice())
        })
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    assert_eq!(attempts, 1);
    assert!(s.ticket.is_some());
    assert!(!s.signed_out());

    let error = s
        .refresh(KEY, 11, |request| {
            attempts += 1;
            assert!(request.bytes().ends_with(br#"{"refresh_token":"next1"}"#));
            reply(401, "{}", 1)
        })
        .unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
    assert_eq!(attempts, 2);
    assert!(s.signed_out());
    assert!(s.ticket.is_none());
    assert!(s
        .profile(KEY, 12, |_| panic!("signed-out access used"))
        .is_err());
}

#[test]
fn official_success_requires_json_and_auth_errors_take_precedence() {
    let mut s = signed();
    assert!(s
        .refresh(KEY, 10, |_| reply_as(200, GRANT, 1, "text/plain"))
        .is_err());
    assert!(s.signed_out());

    let mut s = signed();
    assert!(s
        .profile(KEY, 10, |_| reply_as(
            200,
            r#"[{"username":"ok"}]"#,
            1,
            "text/plain"
        ))
        .is_err());
    assert!(!s.signed_out());
    let error = s
        .ticket(KEY, 10, 150, |_| {
            reply_as(200, &format!("\"{RAW}\""), 1, "text/plain")
        })
        .err()
        .unwrap();
    assert_eq!(error.to_string(), "Signed out: invalid lobby ticket");
    assert!(s.signed_out());

    for code in [400, 401] {
        let mut s = signed();
        let error = s
            .refresh(KEY, 10, |_| reply_as(code, "denied", 1, "text/plain"))
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::PermissionDenied);
        assert!(s.signed_out());
    }
}
