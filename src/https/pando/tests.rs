use super::*;
use crate::https::{store::{self, Kind, Store}, Response};
use std::fs;

const BEARER_A: &[u8] = b"fixture-bearer-aaaaaaaaaaaaaaaa";
const BEARER_B: &[u8] = b"fixture-bearer-bbbbbbbbbbbbbbbb";
const DEVICE: [u8; 32] = *b"0123456789abcdef0123456789abcdef";

fn value(bearer: &[u8]) -> Scratch { Session { origin: ORIGIN.as_bytes(), device: &DEVICE, bearer }.encode().unwrap() }

fn root(name: &str) -> std::path::PathBuf {
    let root = std::env::temp_dir().join(format!("ssc-pando-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&root);
    root
}

#[test]
fn a_session_value_holds_only_format_origin_device_and_bearer() {
    let saved = value(BEARER_A);
    assert_eq!(saved.bytes(), b"pando-session/2 pandoproject.net 0123456789abcdef0123456789abcdef fixture-bearer-aaaaaaaaaaaaaaaa");
    let read = Session::parse(saved.bytes()).unwrap();
    assert_eq!((read.origin, read.device, read.bearer), (ORIGIN.as_bytes(), &DEVICE[..], BEARER_A));
    for bad in [
        &b""[..],
        b"pando-session/2 pandoproject.net 0123456789abcdef0123456789abcdef",
        b"pando-session/1 pandoproject.net fixture-bearer-aaaaaaaaaaaaaaaa",
        b"pando-session/3 pandoproject.net 0123456789abcdef0123456789abcdef fixture-bearer-aaaaaaaaaaaaaaaa",
        b"pando-session/2 pandoproject.net 0123456789abcdef0123456789abcdef fixture-bearer-aaaaaaaaaaaaaaaa extra",
        b"pando-session/2  0123456789abcdef0123456789abcdef fixture-bearer-aaaaaaaaaaaaaaaa",
        b"pando-session/2 pando/project 0123456789abcdef0123456789abcdef fixture-bearer-aaaaaaaaaaaaaaaa",
        b"pando-session/2 pandoproject.net 0123456789ABCDEF0123456789abcdef fixture-bearer-aaaaaaaaaaaaaaaa",
        b"pando-session/2 pandoproject.net 0123456789abcdef0123456789abcde fixture-bearer-aaaaaaaaaaaaaaaa",
        b"pando-session/2 pandoproject.net 0123456789abcdef0123456789abcdef short",
        b"pando-session/2 pandoproject.net 0123456789abcdef0123456789abcdef fixture-bearer\x7faaaaaaaaaaaaaaa",
        // An OpenSmash refresh token is not a Pando session.
        b"opensmash-refresh-token-value",
    ] {
        assert!(Session::parse(bad).is_err(), "{bad:?}");
        assert!(store::Pando::check(bad).is_err());
    }
    let long = vec![b'a'; 2049];
    assert!(Session { origin: ORIGIN.as_bytes(), device: &DEVICE, bearer: &long }.encode().is_err());
}

#[test]
fn a_session_cannot_direct_account_credentials_elsewhere_or_print_them() {
    let session = Session { origin: b"other.invalid", device: &DEVICE, bearer: BEARER_A };
    assert_eq!(format!("{session:?}"), "Session([redacted])");
    assert!(session.encode().is_err());
    assert!(Session::parse(b"pando-session/2 other.invalid 0123456789abcdef0123456789abcdef fixture-bearer-aaaaaaaaaaaaaaaa").is_err());
    assert!(me_request(&session).is_err());
    assert!(online_status_request(&session).is_err());
    assert!(game_token_request(&session).is_err());
}

#[test]
fn the_pando_session_rotates_survives_a_restart_and_is_sealed() {
    let root = root("rotate");
    let mut s = Store::<store::Pando>::default();
    assert!(s.load(&root).unwrap().is_none());
    s.rotated(&root, 0, value(BEARER_A).bytes()).unwrap();
    let live = root.join("session.bin");
    let sealed = fs::read(&live).unwrap();
    assert!(!sealed.windows(BEARER_A.len()).any(|w| w == BEARER_A), "only the sealed record reaches the disk");
    assert!(!sealed.windows(6).any(|w| w == b"pando-"));
    // A reboot: a fresh store reads the same session.
    assert_eq!(Store::<store::Pando>::default().load(&root).unwrap().unwrap().bytes(), value(BEARER_A).bytes());
    // An interrupted save (live moved to prior, staged file partial) recovers the prior.
    fs::rename(&live, root.join("session.prev")).unwrap();
    fs::write(root.join("session.tmp"), b"partial").unwrap();
    assert_eq!(Store::<store::Pando>::default().load(&root).unwrap().unwrap().bytes(), value(BEARER_A).bytes());
    assert!(!root.join("session.tmp").exists() && !root.join("session.prev").exists());
    // A new import can replace a sign-in without an intervening sign-out. A late
    // renewal answer from the old bearer must not erase the new one.
    let old = s.generation();
    s.rotated(&root, old, value(BEARER_B).bytes()).unwrap();
    assert_ne!(old, s.generation());
    s.refused(&root, old).unwrap();
    assert_eq!(Store::<store::Pando>::default().load(&root).unwrap().unwrap().bytes(), value(BEARER_B).bytes());
    // An invalid value is never written, and the saved one stays.
    assert!(s.rotated(&root, s.generation(), b"not a session").is_err());
    assert_eq!(Store::<store::Pando>::default().load(&root).unwrap().unwrap().bytes(), value(BEARER_B).bytes());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn sign_out_and_a_400_or_401_clear_the_session_and_nothing_else_does() {
    let root = root("clear");
    let mut s = Store::<store::Pando>::default();
    s.rotated(&root, 0, value(BEARER_A).bytes()).unwrap();
    let answer = |status| -> io::Result<Response> {
        Ok(Response { status, json_content: true, body: Scratch::concat(&[]) })
    };
    for kept in [answer(200), answer(403), answer(429), answer(500), Err(io::ErrorKind::TimedOut.into())] {
        s.answered(&root, s.generation(), &kept).unwrap();
        assert!(Store::<store::Pando>::default().load(&root).unwrap().is_some());
    }
    // A 401 for an older generation (a late answer after a new sign-in) changes nothing.
    let old = s.generation();
    s.clear(&root).unwrap();
    s.rotated(&root, s.generation(), value(BEARER_B).bytes()).unwrap();
    s.answered(&root, old, &answer(401)).unwrap();
    assert!(Store::<store::Pando>::default().load(&root).unwrap().is_some());
    for status in [400, 401] {
        s.rotated(&root, s.generation(), value(BEARER_A).bytes()).unwrap();
        s.answered(&root, s.generation(), &answer(status)).unwrap();
        assert!(Store::<store::Pando>::default().load(&root).unwrap().is_none(), "{status}");
        assert!(!root.join("session.bin").exists());
    }
    // Explicit sign-out.
    s.rotated(&root, s.generation(), value(BEARER_A).bytes()).unwrap();
    s.clear(&root).unwrap();
    assert!(Store::<store::Pando>::default().load(&root).unwrap().is_none());
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn one_providers_record_never_opens_as_the_others() {
    let pando = root("cross-p");
    let opensmash = root("cross-o");
    Store::<store::Pando>::default().rotated(&pando, 0, value(BEARER_A).bytes()).unwrap();
    Store::<store::OpenSmash>::default().rotated(&opensmash, 0, b"opensmash-refresh-token-value").unwrap();
    // Swap the two files: each is erased by the other provider's store, not opened.
    let p = fs::read(pando.join("session.bin")).unwrap();
    let o = fs::read(opensmash.join("session.bin")).unwrap();
    fs::write(pando.join("session.bin"), &o).unwrap();
    fs::write(opensmash.join("session.bin"), &p).unwrap();
    assert!(Store::<store::Pando>::default().load(&pando).unwrap().is_none());
    assert!(Store::<store::OpenSmash>::default().load(&opensmash).unwrap().is_none());
    assert!(!pando.join("session.bin").exists() && !opensmash.join("session.bin").exists());
    fs::remove_dir_all(pando).unwrap();
    fs::remove_dir_all(opensmash).unwrap();
}

#[test]
fn an_import_is_taken_once_only_for_its_own_code_and_only_within_five_minutes() {
    use std::time::{Duration, Instant};
    let start = Instant::now();
    let mut attempt = Import::new(*b"acdefhjk", DEVICE, start);
    assert_eq!(attempt.deadline(), start + Duration::from_secs(300));
    for bad in [
        &b"pando1:acdefhjm:fixture-bearer-aaaaaaaaaaaaaaaa"[..], // another attempt's code
        b"pando1:acdefhj:fixture-bearer-aaaaaaaaaaaaaaaa",
        b"pando2:acdefhjk:fixture-bearer-aaaaaaaaaaaaaaaa",
        b"pando1:acdefhjk:short",
        b"pando1:acdefhjk",
        b"fixture-bearer-aaaaaaaaaaaaaaaa",
    ] {
        assert_eq!(attempt.take(bad, start).err().map(|e| e.kind()).unwrap(), io::ErrorKind::InvalidData, "{bad:?}");
    }
    // A bearer may itself hold colons; only the first two separate fields.
    let saved = attempt.take(b"pando1:acdefhjk:fixture:bearer:aaaaaaaaaaaaaaaa", start + Duration::from_secs(299)).unwrap();
    assert_eq!(Session::parse(saved.bytes()).unwrap().bearer, b"fixture:bearer:aaaaaaaaaaaaaaaa");
    assert_eq!(attempt.take(b"pando1:acdefhjk:fixture-bearer-aaaaaaaaaaaaaaaa", start).err().map(|e| e.kind()).unwrap(),
               io::ErrorKind::AlreadyExists, "single use");
    let mut late = Import::new(*b"acdefhjk", DEVICE, start);
    assert_eq!(late.take(b"pando1:acdefhjk:fixture-bearer-aaaaaaaaaaaaaaaa", start + IMPORT_LIMIT).err().map(|e| e.kind()).unwrap(),
               io::ErrorKind::TimedOut);
}

#[test]
fn the_emulator_handoff_takes_the_helpers_file_once_and_saves_the_session() {
    use crate::https::handoff::{self, PANDO_CODE, PANDO_RETURN};
    let dir = root("handoff");
    let store_root = dir.join("pando");
    fs::create_dir_all(&dir).unwrap();
    let mut attempt = Import::new(*b"wxvtrpnm", DEVICE, std::time::Instant::now());
    // What the seat writes for the helper: the code and the seat's device id.
    fs::write(dir.join(PANDO_CODE), [&attempt.code()[..], b" ", attempt.device(), b"\n"].concat()).unwrap();
    assert!(handoff::consume_named(&dir, PANDO_RETURN).unwrap().is_none());
    // What the helper writes: the import and a line end.
    fs::write(dir.join(PANDO_RETURN), b"pando1:wxvtrpnm:fixture-bearer-aaaaaaaaaaaaaaaa\n").unwrap();
    let raw = handoff::consume_named(&dir, PANDO_RETURN).unwrap().unwrap();
    assert!(!dir.join(PANDO_RETURN).exists(), "read once");
    let import = raw.bytes().trim_ascii_end();
    let value = attempt.take(import, std::time::Instant::now()).unwrap();
    let mut store = Store::<store::Pando>::default();
    store.rotated(&store_root, store.generation(), value.bytes()).unwrap();
    handoff::clear(&dir).unwrap();
    assert!(!dir.join(PANDO_CODE).exists());
    let reloaded = Store::<store::Pando>::default().load(&store_root).unwrap().unwrap();
    assert_eq!(Session::parse(reloaded.bytes()).unwrap().bearer, BEARER_A);
    assert_eq!(Session::parse(reloaded.bytes()).unwrap().device, &DEVICE[..], "the device id is kept with the session");
    fs::remove_dir_all(dir).unwrap();
}

fn reply(status: u16, body: &str) -> io::Result<Response> {
    Ok(Response { status, json_content: true, body: Scratch::concat(&[body.as_bytes()]) })
}

#[test]
fn account_requests_carry_only_the_bearer_to_the_sessions_origin() {
    let session = Session { origin: ORIGIN.as_bytes(), device: &DEVICE, bearer: BEARER_A };
    let me = me_request(&session).unwrap();
    assert_eq!(std::str::from_utf8(me.bytes()).unwrap(), format!("GET /api/me HTTP/1.1\r\nHost: pandoproject.net\r\nConnection: close\r\nAccept-Encoding: identity\r\nAccept: application/json\r\nUser-Agent: SmashSwitchConnect/{}\r\nAuthorization: Bearer fixture-bearer-aaaaaaaaaaaaaaaa\r\n\r\n", env!("CARGO_PKG_VERSION")));
    let status = std::str::from_utf8(online_status_request(&session).unwrap().bytes()).unwrap().to_owned();
    assert!(status.starts_with("GET /api/online-status HTTP/1.1\r\n") && status.contains("\r\nAccept: application/json\r\nUser-Agent: SmashSwitchConnect/"));
    let proof = std::str::from_utf8(game_token_request(&session).unwrap().bytes()).unwrap().to_owned();
    assert!(proof.starts_with("POST /api/game-token HTTP/1.1\r\nHost: pandoproject.net\r\n"));
    assert!(proof.contains("\r\nAccept: application/json\r\nUser-Agent: SmashSwitchConnect/"));
    assert!(proof.ends_with("\r\n\r\n{\"title_id\":\"01006a800016e000\"}"));
    assert!(!proof.contains("apikey"));
    assert_eq!(TITLE_ID.len(), 16);
    assert!(TITLE_ID.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)));
}

#[test]
fn account_answers_sign_out_only_on_400_or_401() {
    assert_eq!(me_answer(&reply(200, r#"{"account":{"pid":77,"username":"fixture","verified":true}}"#)), Answer::Ok((77, None)));
    // The account number is inside `account`, never a top-level one.
    assert_eq!(me_answer(&reply(200, r#"{"pid":77}"#)), Answer::Failed);
    assert_eq!(me_answer(&reply(200, r#"{"account":{"id":5}}"#)), Answer::Failed);
    assert_eq!(me_answer(&reply(200, r#"{"account":{"pid":0}}"#)), Answer::Failed);
    assert_eq!(me_answer(&reply(200, r#"{"account":{"username":"x"}}"#)), Answer::Failed);
    assert_eq!(me_answer(&reply(400, "{}")), Answer::SignedOut);
    assert_eq!(me_answer(&reply(401, "{}")), Answer::SignedOut);
    for status in [403, 429, 500, 503] { assert_eq!(me_answer(&reply(status, "{}")), Answer::Failed); }
    assert_eq!(me_answer(&Err(io::ErrorKind::TimedOut.into())), Answer::Failed);
    let mut not_json = reply(200, r#"{"account":{"pid":77}}"#).unwrap();
    not_json.json_content = false;
    assert_eq!(me_answer(&Ok(not_json)), Answer::Failed);

    match game_token_answer(&reply(200, r#"{"token":"fixture.game.proof","expires_in":900}"#)) {
        Answer::Ok(p) => assert_eq!((p.token.bytes(), p.lifetime), (&b"fixture.game.proof"[..], 900)),
        other => panic!("{other:?}"),
    }
    for bad in [r#"{"token":"x","expires_in":0}"#, r#"{"token":"x","expires_in":-5}"#, r#"{"token":"","expires_in":900}"#,
                r#"{"token":"a\"b","expires_in":900}"#, r#"{"expires_in":900}"#, r#"{"token":"x"}"#, r#"{"token":"x","expires_in":86401}"#] {
        assert_eq!(game_token_answer(&reply(200, bad)), Answer::Failed, "{bad}");
    }
    assert_eq!(game_token_answer(&reply(401, "{}")), Answer::SignedOut);
}

#[test]
fn me_answer_reads_country_uppercase() {
    assert_eq!(me_answer(&reply(200, r#"{"account":{"pid":77,"country":"ca"}}"#)), Answer::Ok((77, Some(*b"CA"))));
    assert_eq!(me_answer(&reply(200, r#"{"account":{"country":"Us","pid":78}}"#)), Answer::Ok((78, Some(*b"US"))));
    assert_eq!(me_answer(&reply(200, r#"{"account":{"pid":79,"country":"JP"}}"#)), Answer::Ok((79, Some(*b"JP"))));
}

#[test]
fn me_answer_rejects_bad_country() {
    for country in [r#""""#, r#""U""#, r#""USA""#, r#""1A""#, r#""é1""#, "null", "12", r#"{"code":"US"}"#] {
        let body = format!(r#"{{"account":{{"pid":77,"country":{country}}}}}"#);
        assert_eq!(me_answer(&reply(200, &body)), Answer::Ok((77, None)), "{country}");
    }
    // A bad country never hides a bad account number.
    assert_eq!(me_answer(&reply(200, r#"{"account":{"pid":0,"country":"US"}}"#)), Answer::Failed);
}

#[test]
fn a_proof_is_renewed_a_minute_early_never_sooner_than_30_s_or_after_it_expires() {
    assert_eq!(renew_after(900), 840);
    assert_eq!(renew_after(90), 30);
    assert_eq!(renew_after(60), 30);
    assert_eq!(renew_after(20), 20);
    let snapshot = Snapshot { generation: 3, renew_at: 840, expires_at: 900, envelope: Scratch::concat(&[b"e.n.v"]) };
    assert_eq!(snapshot.usable(3, 0), Some(&b"e.n.v"[..]));
    assert_eq!(snapshot.usable(3, 899), Some(&b"e.n.v"[..]));
    assert_eq!(snapshot.usable(3, 900), None, "expiry fails closed");
    assert_eq!(snapshot.usable(4, 10), None, "another provider generation");
    assert!(!snapshot.due(839) && snapshot.due(840));
}

#[test]
fn online_status_gives_a_class_never_the_services_text() {
    assert_eq!(online_status_answer(&reply(200, r#"{"allow":true,"reason":null,"message":null,"email_verified":true}"#)), Answer::Ok(None));
    assert_eq!(online_status_answer(&reply(200, r#"{"allow":false,"reason":"email_unverified","message":"Verify your email","email_verified":false}"#)),
               Answer::Ok(Some(Barred::EmailUnverified)));
    assert_eq!(online_status_answer(&reply(200, r#"{"allow":false,"reason":"maintenance","message":"x","email_verified":true}"#)),
               Answer::Ok(Some(Barred::Other)));
    assert_eq!(online_status_answer(&reply(200, r#"{"allow":false,"reason":null,"message":"x","email_verified":false}"#)),
               Answer::Ok(Some(Barred::EmailUnverified)));
    assert_eq!(online_status_answer(&reply(403, r#"{"error":"account_disabled","message":"Your account is disabled"}"#)),
               Answer::Ok(Some(Barred::Disabled)));
    assert_eq!(online_status_answer(&reply(403, "")), Answer::Ok(Some(Barred::Other)));
    assert_eq!(online_status_answer(&reply(401, "{}")), Answer::SignedOut);
    for bad in [reply(200, r#"{"allow":"yes"}"#), reply(200, "{}"), reply(500, "{}"), Err(io::ErrorKind::TimedOut.into())] {
        assert_eq!(online_status_answer(&bad), Answer::Failed);
    }
    for class in [Barred::Disabled, Barred::EmailUnverified, Barred::Other] {
        assert!(!class.word().contains("refus") && class.word().len() < 12);
    }
}

#[test]
fn a_device_id_is_32_lowercase_hex() {
    let made = new_device_id(&[0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0, 0xff, 0x10, 0x20, 0x30, 0x40, 0x50, 0x60]);
    assert_eq!(&made, b"0123456789abcdef00ff102030405060");
    assert!(device_id(&made));
    for bad in [&b""[..], b"0123456789ABCDEF00ff102030405060", b"0123456789abcdef00ff10203040506", b"0123456789abcdef00ff10203040506g"] {
        assert!(!device_id(bad));
    }
    assert!(USER_AGENT.starts_with("SmashSwitchConnect/") && USER_AGENT.len() > 19);
}