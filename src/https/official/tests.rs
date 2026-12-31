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
fn regional_installation_requires_a_live_grant_and_matching_ticket() {
    let must_not_load = |_: &[u8; 32]| panic!("unauthorized installation lookup");
    assert!(Session::from_refresh(b"seed")
        .unwrap()
        .native_installation(0, 150, must_not_load)
        .is_err());
    let mut session = signed();
    assert!(session.native_installation(0, 150, must_not_load).is_err());
    let bad_ticket = RAW.replace("user+1", "other");
    assert!(session
        .ticket(KEY, 0, 150, |_| reply(200, &format!("\"{bad_ticket}\""), 1))
        .is_err());
    assert!(session.native_installation(0, 150, must_not_load).is_err());
    let mut session = signed();
    session
        .ticket(KEY, 0, 150, |_| reply(200, &format!("\"{RAW}\""), 1))
        .unwrap();
    let (_, lifetime) = session.native_installation(100, 150, |_| Ok([1, 2])).unwrap();
    assert_eq!(lifetime.as_secs(), 19);
    assert!(session.native_installation(119, 150, must_not_load).is_err());
    assert!(session.native_installation(0, 99, must_not_load).is_err());
    assert!(session.native_installation(0, 4000, must_not_load).is_err());
}

#[test]
fn review_notice_a_ticket_refusal_is_not_proof_the_login_ended() {
    for text in ["Unavailable today.", "Réessayez demain.", ""] {
        let mut s = signed();
        let result = s.ticket(KEY, 10, 150, |_| reply(400, &format!(r#"{{"code":"P0001","message":"{text}"}}"#), 3));
        let Err(error) = result else { panic!("no ticket should be issued") };
        assert!(!crate::https::ending::service_said_no(&error), "account policy was treated as a rejected credential");
        assert!(s.native_installation(10, 150, |_| Ok([1, 2])).is_err());
    }
}

#[test]
fn only_words_meant_for_the_player_are_taken_from_the_accounts_server() {
    let shown = |code: u16, body: &str| said(&reply(code, body, 64)).map(|notice| notice.as_str().to_owned());
    assert_eq!(shown(400, r#"{"code":"P0001","message":"You are banned until Friday.","details":null,"hint":null}"#).as_deref(),
               Some("You are banned until Friday."));
    assert_eq!(shown(403, r#"{"code":403,"error_code":"user_banned","msg":"User is banned"}"#).as_deref(), Some("User is banned"));
    for technical in [r#"{"code":"PGRST301","message":"JWT expired"}"#, r#"{"code":400,"error_code":"refresh_token_not_found","msg":"Invalid Refresh Token"}"#,
                      r#"{"message":"x"}"#, "{}", "[]", r#"{"code":"P0001","message":7}"#] {
        assert_eq!(shown(400, technical), None, "{technical}");
    }
    assert_eq!(shown(200, r#"{"code":"P0001","message":"x"}"#), None);
    assert_eq!(shown(500, r#"{"code":"P0001","message":"x"}"#), None);
    assert!(said(&Err(io::ErrorKind::TimedOut.into())).is_none());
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
        t.admission(Region::Europe, "Caps", [0; 8], 150)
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
        .admission(nonce, nick, "Case", raw)
        .unwrap();
    let w = out.bytes.bytes();
    assert_eq!(&w[44..123], &normal[44..123]);
    assert_eq!(&normal[123..], b"CV\0\x03");
    for public in ["", "smash"] { assert!(Region::Europe.admission(nonce, nick, public, raw).is_err()); }
    assert_eq!(&w[123..], b"TK\0\x06opaqueCV\0\x03");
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
    let mut w = [0; 26];
    w[..4].copy_from_slice(b"SN\x02\x02");
    w[4..12].copy_from_slice(&nonce);
    w[12..16].copy_from_slice(&[10, 13, 0, 12]);
    w[16..24].fill(7);
    w[24] = 1;
    assert!(
        matches!(j.reply(ep,ep,&w),Some(Decision::Welcome(lobby)) if lobby.peers.is_empty() && lobby.flags==1)
    );
    let mut populated = [0; 62];
    populated[..26].copy_from_slice(&w);
    populated[25] = 1;
    populated[26..30].copy_from_slice(&[10, 13, 0, 7]);
    populated[30..34].copy_from_slice(b"Peer");
    let Some(Decision::Welcome(mut lobby)) = j.reply(ep, ep, &populated) else { panic!("one populated WELCOME") };
    assert_eq!(lobby.peers, [(std::net::Ipv4Addr::new(10,13,0,7), relay::name("Peer"))]);
    assert!(!lobby.update_members(ep, b"SN\x02\x07\x01"));
    assert_eq!(lobby.peers.len(), 1);
    assert!(lobby.update_members(ep, b"SN\x02\x07\0"));
    assert!(lobby.peers.is_empty());
    assert!(j.reply(ep, ep, &populated[..26]).is_none());
    for size in 0..w.len() {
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

// Replays the masked manual-0842 shapes. All payload values below are synthetic.
#[test]
fn captured_region_probes_choose_na_east() {
    let mut samples = [[None; 3]; 3];
    let observed = [[125, 109, 125], [31, 31, 16], [140, 141, 140]];
    for (region, times) in observed.iter().enumerate() {
        let endpoint = std::net::SocketAddrV4::new([192, 0, 2, 1 + region as u8].into(), 39421);
        for (index, rtt) in times.iter().enumerate() {
            let nonce = [(3 * region + index) as u8; 8];
            let probe = Region::probe(nonce);
            assert_eq!(probe.len(), 116);
            assert_eq!(&probe[..4], b"SN\x02\x01");
            assert_eq!(&probe[4..12], &nonce);
            assert_eq!(&probe[12..44], &relay::name("smash"));
            assert_eq!(&probe[44..76], &relay::name("ping"));
            assert_eq!(&probe[76..], &[0; 40]);
            let mut reply = [0; 77];
            reply[..12].copy_from_slice(&probe[..12]);
            reply[3] = 3;
            assert!(Region::probe_reply(endpoint, endpoint, nonce, &reply));
            assert!(!Region::probe_reply(
                endpoint,
                endpoint,
                nonce,
                &reply[..76]
            ));
            assert!(!Region::probe_reply(endpoint, endpoint, [200; 8], &reply));
            assert!(!Region::probe_reply(
                endpoint,
                std::net::SocketAddrV4::new([192, 0, 2, 9].into(), 39421),
                nonce,
                &reply
            ));
            samples[region][index] = Some(*rtt);
        }
    }
    assert_eq!(Region::auto(samples, None), Region::NorthAmericaEast);
}

#[test]
fn captured_single_seat_admission_heartbeat_and_empty_scan() {
    use relay::official::Decision;
    let id = "00000000-0000-0000-0000-000000000000";
    let raw = format!(
        "{id}|DemoSeat|1700001800|1700000000|{}.{}",
        "x".repeat(20),
        "a".repeat(64)
    );
    assert_eq!(raw.len(), 153);
    let ticket = Ticket::parse(
        Scratch::concat(&[raw.as_bytes()]),
        id.as_bytes(),
        1700000001,
    )
    .unwrap();
    let nonce = [9; 8];
    let code = "X".repeat(32);
    let join = ticket
        .admission(Region::NorthAmericaEast, &code, nonce, 1700000002)
        .unwrap();
    let w = join.bytes.bytes();
    assert_eq!(w.len(), 284);
    assert_eq!(&w[..4], b"SN\x02\x01");
    assert_eq!(&w[4..12], &nonce);
    assert_eq!(&w[12..44], code.as_bytes());
    assert_eq!(&w[44..76], &relay::name("DemoSeat"));
    assert_eq!(&w[76..116], b"21450C647B8C5940ED5B68218EA128FD3C5D597D");
    assert_eq!(&w[116..127], b"WS\0\0\0\x05\0TK\0\x99");
    assert_eq!(&w[127..280], raw.as_bytes());
    assert_eq!(&w[280..], b"CV\0\x03");

    let endpoint = std::net::SocketAddrV4::new([192, 0, 2, 1].into(), 39421);
    let foreign = std::net::SocketAddrV4::new([192, 0, 2, 2].into(), 39421);
    let assigned = [10, 13, 44, 201]; // Not a private host's eight indexed seats.
    let mut welcome = [0; 26];
    welcome[..4].copy_from_slice(b"SN\x02\x02");
    welcome[4..12].copy_from_slice(&nonce);
    welcome[12..16].copy_from_slice(&assigned);
    welcome[16..24].fill(7);
    welcome[24] = 1;
    for (at, value) in [(4, 8), (12, 192), (24, 0), (25, 1)] {
        let mut bad = welcome;
        bad[at] = value;
        assert!(join.reply(endpoint, endpoint, &bad).is_none());
    }
    let mut no_cookie = welcome;
    no_cookie[16..24].fill(0);
    assert!(join.reply(endpoint, endpoint, &no_cookie).is_none());
    let Some(Decision::Welcome(mut lobby)) = join.reply(endpoint, endpoint, &welcome) else {
        panic!("empty peer roster is admitted");
    };
    assert_eq!(lobby.assigned.octets(), assigned);
    assert_eq!((lobby.flags, lobby.peers.len()), (1, 0));

    let local = std::net::SocketAddrV4::new([192, 0, 2, 8].into(), 29999);
    let ping = lobby.ping(100, local).unwrap();
    assert_eq!(ping.bytes().len(), 46);
    assert_eq!(&ping.bytes()[..4], b"SN\x02\x04");
    assert_eq!(&ping.bytes()[4..12], &nonce);
    assert_eq!(&ping.bytes()[20..28], &[7; 8]);
    assert_eq!(ping.bytes()[40], 0);
    // Masked manual-0842-official-wire.json examples/in/5: v2, 29 B,
    // echo matched, flags 1. Synthetic optional NAT fields per stock v0.6.0.
    let mut pong = [0; 29];
    pong[21..23].copy_from_slice(b"NA");
    pong[23..].copy_from_slice(&[0x40,0,0x40,1,0x40,2]);
    pong[..4].copy_from_slice(b"SN\x02\x05");
    pong[4..12].copy_from_slice(&ping.bytes()[12..20]);
    pong[16] = 1;
    assert!(!lobby.accept_pong(foreign, &pong, 130));
    assert!(!lobby.accept_pong(endpoint, &pong[..18], 130));
    let mut stale = pong;
    stale[5] ^= 1;
    assert!(!lobby.accept_pong(endpoint, &stale, 130));
    assert!(lobby.accept_pong(endpoint, &pong, 131));
    assert!(!lobby.accept_pong(endpoint, &pong, 132));
    assert!(lobby.ping(1099, local).is_none());
    let next = lobby.ping(1131, local).unwrap();
    assert_eq!(&next.bytes()[28..30], &31u16.to_be_bytes());
    pong[4..12].copy_from_slice(&next.bytes()[12..20]);
    assert!(lobby.accept_pong(endpoint, &pong[..17], 1162));
    let next = lobby.ping(2131, local).unwrap();
    pong[4..12].copy_from_slice(&next.bytes()[12..20]);
    assert!(lobby.accept_pong(endpoint, &pong[..21], 2162));

    let seq = 0x12345678_u32;
    let request = lobby.scan(seq, 2000);
    assert_eq!(
        request.bytes(),
        b"SN\x02\x09\x07\x07\x07\x07\x07\x07\x07\x07\x12\x34\x56\x78"
    );
    let end = b"SN\x02\x0b\x12\x34\x56\x78\0";
    assert!(!lobby.directory_packet(foreign, end, 2001));
    let mut other = *end;
    other[7] ^= 1;
    assert!(!lobby.directory_packet(endpoint, &other, 2001));
    let mut populated = *end;
    populated[8] = 1;
    assert!(lobby.directory_packet(endpoint, &populated, 2001));
    lobby.scan(seq, 2002);
    assert!(lobby.directory_packet(endpoint, end, 2003));
    assert!(!lobby.directory_packet(endpoint, end, 2003));

    let descriptor = [0x5a; 0x480];
    let mut buf = [0; 1172];
    let frame = relay::native(lobby.assigned, relay::BROADCAST, 1, &descriptor, &mut buf).unwrap();
    assert_eq!((frame.len(), relay::kind(frame)), (1172, Some(6)));
    let (route, body) = relay::read_data(frame).unwrap();
    assert_eq!(route.to.port(), 65511);
    assert_eq!(
        relay::operation(route, body),
        Some((1, descriptor.as_slice()))
    );
}


#[test]
fn v060_coded_session_heartbeat_timeout_and_leave() {
    use relay::official::Connection;
    let region = Region::NorthAmericaEast;
    let remote = "192.0.2.1:39421".parse().unwrap();
    let foreign = "192.0.2.2:39421".parse().unwrap();
    let local = "192.0.2.3:45001".parse().unwrap();
    let nonce = [0xab; 8];
    let code = "0123456789abcdef0123456789abcdef";
    for (length, extent) in [(153, 284), (138, 269)] {
        let join = region.admission(nonce, relay::name("Test"), code, &vec![b'x'; length]).unwrap();
        let mut session = Connection::new(join, remote, 15000).unwrap();
        let mut sent = Vec::new();
        let mut tick = |session: &mut Connection, now| {
            sent.clear();
            session.tick(now, local, |to, packet| {
                assert_eq!(to, remote);
                sent.push(packet.to_vec());
                Ok(())
            }).map(|_| sent.first().cloned())
        };
        let join = tick(&mut session, 0).unwrap().unwrap();
        assert_eq!(join.len(), extent);
        assert_eq!(&join[extent-4..], b"CV\0\x03");
        assert_eq!(&join[12..44], code.as_bytes());
        assert_eq!(tick(&mut session, 499).unwrap(), None);
        assert_eq!(tick(&mut session, 500).unwrap().unwrap(), join);
        let mut welcome = [0;26];
        welcome[..4].copy_from_slice(b"SN\x02\x02");
        welcome[4..12].copy_from_slice(&nonce);
        welcome[12..16].copy_from_slice(&[10,13,5,9]);
        welcome[16..24].fill(6);
        welcome[24] = 1;
        session.receive(foreign,&welcome,532).unwrap();
        assert!(!session.admitted());
        session.receive(remote,&welcome,532).unwrap();
        assert!(session.admitted());
        let mut now = 532;
        for _ in 0..3 {
            let ping = tick(&mut session, now).unwrap().unwrap();
            assert_eq!(ping.len(), 46);
            assert_eq!(&ping[20..28], &[6;8]);
            let mut pong = [0;29];
            pong[..4].copy_from_slice(b"SN\x02\x05");
            pong[4..12].copy_from_slice(&ping[12..20]);
            pong[16]=1;
            session.receive(remote,&pong,now+31).unwrap();
            assert!(tick(&mut session, now+999).unwrap().is_none());
            now += 1031;
        }
        assert_eq!(tick(&mut session, 12626).unwrap().unwrap(), join);
        assert!(!session.admitted());
        assert!(tick(&mut session, 15000).is_err());
        let mut leaves = 0;
        session.leave(|to, frame| {
            assert_eq!(to, remote);
            assert_eq!(frame, relay::leave(nonce));
            leaves += 1;
            Ok(())
        }).unwrap();
        assert_eq!(leaves,1);
    }
}

#[test]
fn official_private_code_preserves_stock_text_and_padding() {
    use crate::model::{command, Command};
    use relay::official::{partition, Choice};

    for code in ["12345", "Case sensitive!", "  keep spaces  ", "Ab".repeat(16).as_str(), "é".repeat(16).as_str()] {
        let line = format!("official-join na {code}");
        let Some(Command::OfficialJoin(Choice::Fixed(region), parsed)) = command(&line) else {
            panic!("expected private regional command");
        };
        assert_eq!(parsed, code);
        assert_eq!(partition(code, true), Ok(Some(code)));
        let packet = region.admission([1; 8], relay::name("P"), parsed, b"ticket").unwrap();
        let field = &packet.bytes.bytes()[12..44];
        let mut expected = [0u8; 32];
        expected[..code.len()].copy_from_slice(code.as_bytes());
        assert_eq!(field, expected);
    }
    for code in ["", "smash", "a\0b", &"é".repeat(17), &"x".repeat(33)] {
        assert!(command(&format!("official-join na {code}")).is_none());
        assert!(partition(code, false).is_err());
    }
    assert!(command("official-join custom 12345").is_none());
}

#[test]
fn blank_official_code_selects_the_public_namespace_only_in_browser_mode() {
    use relay::official::partition;
    let ticket = Ticket::parse(Scratch::concat(&[RAW.as_bytes()]), b"user+1", 201).unwrap();
    let selected = partition("", true).unwrap();
    assert_eq!(selected, None);
    let join = ticket.admission_in(Region::Europe, selected, [1; 8], 202).unwrap();
    assert_eq!(&join.bytes.bytes()[12..44], &relay::name("smash"));
    assert!(partition("", false).is_err());
    assert!(partition("smash", true).is_err());
}

#[test]
fn regional_lease_survives_a_stalled_room_consumer() {
    use relay::official::Connection;
    let endpoint = "192.0.2.1:39421".parse().unwrap();
    let local = "192.0.2.2:41000".parse().unwrap();
    for version in [2, 3] {
        let nonce = [7; 8];
        let join = Region::Europe.admission(nonce, relay::name("Test"), "unit", b"fixture").unwrap();
        let connection = Connection::new(join, endpoint, 60_000).unwrap();
        let mut connection = if version == 3 { connection.with_v3() } else { connection };
        assert_eq!(connection.next_join_ms(), 0);
        connection.tick(1, local, |_, _| Ok(())).unwrap();
        let mut welcome = [0; 26];
        welcome[..4].copy_from_slice(&[b'S', b'N', version, 2]);
        welcome[4..12].copy_from_slice(&nonce);
        welcome[12..16].copy_from_slice(&[10, 13, 0, 42]);
        welcome[16..24].fill(8);
        welcome[24] = 1;
        connection.receive(endpoint, &welcome, 5).unwrap();
        let mut pulse = connection.take_heartbeat().unwrap();
        assert!(connection.take_heartbeat().is_none());
        for i in 0..24 {
            let now = 5 + 1000 * i;
            assert_eq!(pulse.next_control_ms(now), now);
            assert!(!pulse.expired(now));
            let ping = pulse.ping(now, local).unwrap();
            let mut pong = [0; 29];
            pong[..4].copy_from_slice(&[b'S', b'N', version, 5]);
            pong[4..12].copy_from_slice(&ping.bytes()[12..20]);
            pong[16] = 1;
            assert!(pulse.accept_pong(endpoint, &pong, now + 5));
            assert!(!pulse.accept_pong(endpoint, &pong, now + 6));
        }
        // The room worker first observes admission after a whole native load.
        connection.tick(23_011, local, |_, _| panic!("second heartbeat owner")).unwrap();
        assert!(connection.admitted());
        assert_eq!(connection.assigned().unwrap().octets(), [10, 13, 0, 42]);
        assert!(!pulse.expired(33_010));
        assert!(pulse.expired(33_011));
        assert_eq!(connection.terminal_packet().unwrap()[2..4], [version, 8]);
    }
}
