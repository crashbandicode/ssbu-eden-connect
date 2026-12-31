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
    // A new sign-in can replace a sign-in without an intervening sign-out. A late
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

// The phone sign-in (Ruling 1252). The fixture's random bytes are 0, 1, ..., 71: the verifier
// is base64url of the first 48, the state of the last 24 (values computed with Python's
// base64.urlsafe_b64encode and hashlib.sha256, outside this crate).
const VERIFIER: &str = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8gISIjJCUmJygpKissLS4v";
const STATE: &str = "MDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZH";
const CHALLENGE: &str = "kLfxiTSrox_ke7yPyjvQYBZ97Vxt2KfwU9deyoPONcI";
const CODE: &str = "fixture-code_0123456789.abcdefghijklmnopqrs~";

fn fixture_sign_in(port: u16, now: std::time::Instant) -> io::Result<SignIn> {
    let mut random = [0u8; SIGN_IN_RANDOM];
    for (i, b) in random.iter_mut().enumerate() { *b = i as u8; }
    let sign_in = SignIn::new(&mut random, port, now);
    assert_eq!(random, [0; SIGN_IN_RANDOM], "the random bytes are wiped");
    sign_in
}

fn returned(port: u16, query: &str) -> String { format!("http://127.0.0.1:{port}/callback?{query}") }

#[test]
fn the_pkce_challenge_is_base64url_of_the_verifiers_sha256() {
    // Expected value from Python: base64.urlsafe_b64encode(hashlib.sha256(v).digest()), unpadded.
    assert_eq!(&challenge(b"dBjftJeZ4CVP-mJ92IVb8hmjxi4qmRMjqiR2mGLYI8E"), b"qRfp05o3_g5Ka2VspSNcNtGG7mBq1LSubqWaUj2IERk");
    assert_eq!(&challenge(VERIFIER.as_bytes()), CHALLENGE.as_bytes());
}

#[test]
fn the_sign_in_link_is_pandos_connect_page_with_pkce_and_a_loopback_redirect() {
    let now = std::time::Instant::now();
    let sign_in = fixture_sign_in(50000, now).unwrap();
    assert_eq!(std::str::from_utf8(sign_in.link().bytes()).unwrap(), format!(
        "https://pandoproject.net/connect?client_id=oe_q7Lm2Vx9Tc4R\
         &redirect_uri=http%3A%2F%2F127.0.0.1%3A50000%2Fcallback&state={STATE}\
         &code_challenge={CHALLENGE}&code_challenge_method=S256"));
    // The same limit as OpenSmash's sign-in attempt; the LAN page uses the redirect's port.
    assert_eq!(sign_in.deadline(), now + std::time::Duration::from_secs(600));
    assert_eq!(sign_in.port(), 50000);
    // The redirect port is a dynamic one; nothing listens there.
    for port in [0, 80, 1024, 49151] {
        assert!(fixture_sign_in(port, now).is_err(), "{port}");
    }
    assert!(fixture_sign_in(49152, now).is_ok() && fixture_sign_in(65535, now).is_ok());
}

/// The fake account server: one HTTP/1.1 exchange on a loopback socket. It records the request
/// and answers `reply`; the seat's side parses the answer with the crate's own reader.
fn fake_account_server(request: &[u8], reply: &'static [u8]) -> (Vec<u8>, io::Result<Response>) {
    use std::io::{Read as _, Write as _};
    let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut peer, _) = listener.accept().unwrap();
        let mut seen = Vec::new();
        let mut buf = [0; 4096];
        // The head, then exactly Content-Length body bytes.
        loop {
            let n = peer.read(&mut buf).unwrap();
            seen.extend_from_slice(&buf[..n]);
            if let Some(end) = seen.windows(4).position(|w| w == b"\r\n\r\n") {
                let head = std::str::from_utf8(&seen[..end]).unwrap();
                let length = head.lines().find_map(|l| l.strip_prefix("Content-Length: ")).map_or(0, |n| n.parse().unwrap());
                if seen.len() >= end + 4 + length { break; }
            }
            assert_ne!(n, 0, "the request ended early");
        }
        peer.write_all(reply).unwrap();
        seen
    });
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream.write_all(request).unwrap();
    let response = crate::https::response(&mut stream);
    (server.join().unwrap(), response)
}

const TOKEN_REPLY: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 188\r\nConnection: close\r\n\r\n\
{\"access_token\":\"fixture-bearer-aaaaaaaaaaaaaaaa\",\"token_type\":\"Bearer\",\"scope\":\"profile friends presence\",\
\"account\":{\"pid\":1234567,\"username\":\"fixture\",\"country\":\"US\",\"avatar_version\":0}}";

#[test]
fn a_pasted_pando_return_address_signs_in_through_a_fake_account_server() {
    use crate::https::lan_page;
    use std::cell::RefCell;
    use std::io::{Read as _, Write as _};
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    let root = root("phone");
    // The page the phone opens on the console's LAN address (here loopback), as OpenSmash's.
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let SocketAddr::V4(addr) = listener.local_addr().unwrap() else { unreachable!() };
    let port = 50000;
    let (shown_tx, shown) = mpsc::channel();
    let phone = std::thread::spawn(move || {
        let line: String = shown.recv_timeout(Duration::from_secs(5)).unwrap();
        let authority = line.rsplit("http://").next().unwrap().strip_suffix("/acdefhjk").unwrap().to_owned();
        let mut get = TcpStream::connect(&authority).unwrap();
        write!(get, "GET /acdefhjk HTTP/1.1\r\nHost: {authority}\r\n\r\n").unwrap();
        let mut page = String::new();
        get.read_to_string(&mut page).unwrap();
        // The Sign in link is Pando's connect page; `&` is escaped for the attribute.
        assert!(page.contains(&format!("href='https://pandoproject.net/connect?client_id=oe_q7Lm2Vx9Tc4R&amp;redirect_uri=http%3A%2F%2F127.0.0.1%3A{port}%2Fcallback&amp;state={STATE}&amp;code_challenge={CHALLENGE}&amp;code_challenge_method=S256'>Sign in</a>")), "{page}");
        // What the phone shows after Allow: the loopback address that does not load. Pasted.
        let body = format!("result={}\r\n", returned(port, &format!("code={CODE}&state={STATE}")));
        let mut post = TcpStream::connect(&authority).unwrap();
        write!(post, "POST /acdefhjk HTTP/1.1\r\nHost: {authority}\r\nOrigin: http://{authority}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
        let mut answer = Vec::new();
        post.read_to_end(&mut answer).unwrap();
        assert!(answer.starts_with(b"HTTP/1.1 200 OK"));
    });
    let sign_in = RefCell::new(fixture_sign_in(port, Instant::now()).unwrap());
    let link = sign_in.borrow().link();
    let deadline = Instant::now() + Duration::from_secs(30);
    let code = lan_page::receive(
        addr,
        move || { let (s, _) = listener.accept()?; s.set_nonblocking(true)?; Ok(s) },
        "/acdefhjk", link.bytes(),
        || if Instant::now() < deadline { Ok(()) } else { Err(io::ErrorKind::TimedOut.into()) },
        |line| shown_tx.send(line.to_owned()).unwrap(),
        |raw| sign_in.borrow_mut().take(raw, Instant::now()),
    ).unwrap();
    phone.join().unwrap();
    let Returned::Code(code) = code else { panic!("a code was pasted") };
    assert_eq!(code.bytes(), CODE.as_bytes());
    // The exchange: the exact form body, to the pinned account origin.
    let q = sign_in.borrow().token_request(&code, &DEVICE).unwrap();
    let body = format!("grant_type=authorization_code&code={CODE}&client_id=oe_q7Lm2Vx9Tc4R\
        &redirect_uri=http%3A%2F%2F127.0.0.1%3A{port}%2Fcallback&code_verifier={VERIFIER}\
        &device_id=0123456789abcdef0123456789abcdef&device_name=Smash+Switch+Connect");
    let expected = format!("POST /api/oauth/token HTTP/1.1\r\nHost: pandoproject.net\r\nConnection: close\r\n\
        Accept-Encoding: identity\r\nAccept: application/json\r\nUser-Agent: SmashSwitchConnect/{}\r\n\
        Content-Type: application/x-www-form-urlencoded\r\nContent-Length: {}\r\n\r\n{body}", env!("CARGO_PKG_VERSION"), body.len());
    let (seen, response) = fake_account_server(q.bytes(), TOKEN_REPLY);
    assert_eq!(std::str::from_utf8(&seen).unwrap(), expected);
    let bearer = token_answer(&response).unwrap();
    assert_eq!(bearer.bytes(), BEARER_A);
    // Saved as today: sealed, the seat's device id with it, read again after a restart.
    let value = Session { origin: ORIGIN.as_bytes(), device: &DEVICE, bearer: bearer.bytes() }.encode().unwrap();
    let mut store = Store::<store::Pando>::default();
    store.rotated(&root, store.generation(), value.bytes()).unwrap();
    let reloaded = Store::<store::Pando>::default().load(&root).unwrap().unwrap();
    let session = Session::parse(reloaded.bytes()).unwrap();
    assert_eq!((session.device, session.bearer), (&DEVICE[..], BEARER_A));
    // One answer is taken once.
    let again = returned(port, &format!("code={CODE}&state={STATE}"));
    assert_eq!(sign_in.borrow_mut().take(again.as_bytes(), Instant::now()).err().unwrap().kind(), io::ErrorKind::AlreadyExists);
    fs::remove_dir_all(root).unwrap();
}

#[test]
fn wrong_state_port_or_path_second_use_denied_late_and_malformed_returns_are_refused() {
    use std::time::{Duration, Instant};
    let now = Instant::now();
    let port = 50000;
    let ok = format!("code={CODE}&state={STATE}");
    let other_state = "MDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZI";
    let wrong = [
        returned(port, &format!("code={CODE}&state={other_state}")),
        returned(port, &format!("code={CODE}&state={}", &STATE[..31])),
        returned(port, &format!("code={CODE}")),
        returned(port, &format!("code={CODE}&state={STATE}&state={STATE}")),
        returned(port, &format!("code={CODE}&code={CODE}&state={STATE}")),
        returned(port, &format!("code=&state={STATE}")),
        returned(port, &format!("code={}&state={STATE}", "a".repeat(513))),
        returned(port, &format!("code=a%20b&state={STATE}")),
        returned(port, &format!("code=a+b&state={STATE}")),
        returned(port, &format!("state={STATE}")),
        returned(port, &format!("code={CODE}&error=access_denied&state={STATE}")),
        returned(port, &format!("error=access_denied&state={other_state}")),
        format!("{}#x", returned(port, &ok)),
        format!("{}\0", returned(port, &ok)),
        returned(50001, &ok),
        format!("http://127.0.0.1:{port}/callbac?{ok}"),
        format!("http://127.0.0.1:{port}/callback/?{ok}"),
        format!("https://127.0.0.1:{port}/callback?{ok}"),
        format!("http://localhost:{port}/callback?{ok}"),
        format!("http://127.0.0.2:{port}/callback?{ok}"),
        format!("http://127.0.0.1:{port}/callback"),
        format!("http://127.0.0.1:{port}/callback?{ok}&{}", "x".repeat(8192)),
        ok.clone(),
        String::new(),
    ];
    let mut sign_in = fixture_sign_in(port, now).unwrap();
    for bad in &wrong {
        // A wrong paste leaves the attempt open (the page counts it).
        assert_eq!(sign_in.take(bad.as_bytes(), now).err().map(|e| e.kind()), Some(io::ErrorKind::InvalidData), "{bad:?}");
    }
    // Clipboard whitespace and parameters Pando may add are accepted (RFC 6749 4.1.2).
    let taken = sign_in.take(format!(" {}\n", returned(port, &format!("iss=https%3A%2F%2Fpandoproject.net&{ok}&extra"))).as_bytes(), now).unwrap();
    assert!(matches!(&taken, Returned::Code(code) if code.bytes() == CODE.as_bytes()));
    // Second use.
    assert_eq!(sign_in.take(returned(port, &ok).as_bytes(), now).err().map(|e| e.kind()), Some(io::ErrorKind::AlreadyExists));
    // Denied: the attempt ends, once.
    let mut denied = fixture_sign_in(port, now).unwrap();
    assert!(matches!(denied.take(returned(port, &format!("error=access_denied&state={STATE}")).as_bytes(), now), Ok(Returned::Denied)));
    assert_eq!(denied.take(returned(port, &ok).as_bytes(), now).err().map(|e| e.kind()), Some(io::ErrorKind::AlreadyExists));
    // Too late.
    let mut late = fixture_sign_in(port, now).unwrap();
    assert_eq!(late.take(returned(port, &ok).as_bytes(), now + Duration::from_secs(600)).err().map(|e| e.kind()), Some(io::ErrorKind::TimedOut));
}

#[test]
fn the_address_and_its_keys_are_compared_as_written_and_never_decoded() {
    let now = std::time::Instant::now();
    let port = 50000;
    let ok = format!("code={CODE}&state={STATE}");
    let mut sign_in = fixture_sign_in(port, now).unwrap();
    for bad in [
        // A percent-encoded or differently cased key is another parameter: the state is missing.
        returned(port, &format!("code={CODE}&%73tate={STATE}")),
        returned(port, &format!("code={CODE}&State={STATE}")),
        // And so is the code.
        returned(port, &format!("%63ode={CODE}&state={STATE}")),
        returned(port, &format!("CODE={CODE}&state={STATE}")),
        // A percent-encoded state is not this attempt's state.
        returned(port, &format!("code={CODE}&state=%4D{}", &STATE[1..])),
        // Only the first `?` starts the query.
        returned(port, &format!("x?{ok}")),
        // The part before the query is this attempt's redirect, byte for byte.
        format!("HTTP://127.0.0.1:{port}/callback?{ok}"),
        format!("http://x@127.0.0.1:{port}/callback?{ok}"),
        format!("http://127.0.0.1:0{port}/callback?{ok}"),
        format!("http://127.0.0.1:{port}//callback?{ok}"),
        format!("http://127.0.0.1:{port}/%63allback?{ok}"),
        format!("127.0.0.1:{port}/callback?{ok}"),
    ] {
        assert_eq!(sign_in.take(bad.as_bytes(), now).err().map(|e| e.kind()), Some(io::ErrorKind::InvalidData), "{bad:?}");
    }
    // An encoded look-alike beside the real keys is an unknown parameter: it replaces nothing.
    let taken = sign_in.take(returned(port, &format!("{ok}&%63ode=other&%73tate=other")).as_bytes(), now).unwrap();
    assert!(matches!(&taken, Returned::Code(code) if code.bytes() == CODE.as_bytes()));
}

/// The console's page for `sign_in` on loopback, with `pastes` sent one after the other as the
/// page's form sends them. Gives what the page ended with, the status line of each answer
/// ("closed" when the page no longer listens), and last whether it still listens.
fn page_with_pastes(sign_in: SignIn, pastes: Vec<String>) -> (io::Result<Returned>, Vec<String>) {
    use crate::https::lan_page;
    use std::cell::RefCell;
    use std::io::{Read as _, Write as _};
    use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
    use std::sync::mpsc;
    use std::time::{Duration, Instant};
    let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let SocketAddr::V4(addr) = listener.local_addr().unwrap() else { unreachable!() };
    let (shown_tx, shown) = mpsc::channel();
    let phone = std::thread::spawn(move || {
        let line: String = shown.recv_timeout(Duration::from_secs(5)).unwrap();
        let authority = line.rsplit("http://").next().unwrap().strip_suffix("/acdefhjk").unwrap().to_owned();
        let mut answers = Vec::new();
        for paste in pastes {
            let Ok(mut post) = TcpStream::connect(&authority) else { answers.push("closed".to_owned()); continue };
            post.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
            let body = format!("result={paste}\r\n");
            write!(post, "POST /acdefhjk HTTP/1.1\r\nHost: {authority}\r\nOrigin: http://{authority}\r\nContent-Type: text/plain\r\nContent-Length: {}\r\n\r\n{body}", body.len()).unwrap();
            let mut answer = Vec::new();
            let _ = post.read_to_end(&mut answer);
            answers.push(String::from_utf8_lossy(&answer).lines().next().unwrap_or("").to_owned());
        }
        answers.push(if TcpStream::connect(&authority).is_ok() { "open" } else { "closed" }.to_owned());
        answers
    });
    let link = sign_in.link();
    let sign_in = RefCell::new(sign_in);
    let deadline = Instant::now() + Duration::from_secs(30);
    let result = lan_page::receive(
        addr,
        move || { let (s, _) = listener.accept()?; s.set_nonblocking(true)?; Ok(s) },
        "/acdefhjk", link.bytes(),
        || if Instant::now() < deadline { Ok(()) } else { Err(io::ErrorKind::TimedOut.into()) },
        |line| shown_tx.send(line.to_owned()).unwrap(),
        |raw| sign_in.borrow_mut().take(raw, Instant::now()),
    );
    (result, phone.join().unwrap())
}

#[test]
fn the_page_keeps_open_after_a_wrong_paste_and_closes_after_five_or_a_denial() {
    let port = 50000;
    let right = returned(port, &format!("code={CODE}&state={STATE}"));
    // Another attempt's address: the right shape, a state that is not this attempt's.
    let wrong = returned(port, &format!("code={CODE}&state=MDEyMzQ1Njc4OTo7PD0-P0BBQkNERUZI"));
    let fresh = || fixture_sign_in(port, std::time::Instant::now()).unwrap();
    // Four wrong pastes leave the page open; the right address is then taken.
    let mut pastes = vec![wrong.clone(); 4];
    pastes.push(right.clone());
    let (result, answers) = page_with_pastes(fresh(), pastes);
    assert!(matches!(&result, Ok(Returned::Code(code)) if code.bytes() == CODE.as_bytes()));
    assert_eq!(answers, ["HTTP/1.1 400 Bad Request", "HTTP/1.1 400 Bad Request", "HTTP/1.1 400 Bad Request",
                         "HTTP/1.1 400 Bad Request", "HTTP/1.1 200 OK", "closed"]);
    // The fifth wrong paste ends the attempt: the right address is no longer taken.
    let mut pastes = vec![wrong; 5];
    pastes.push(right.clone());
    let (result, answers) = page_with_pastes(fresh(), pastes);
    assert_eq!(result.err().map(|e| e.kind()), Some(io::ErrorKind::InvalidData));
    assert_eq!(answers[..4], ["HTTP/1.1 400 Bad Request"; 4]);
    assert!(!answers[4].starts_with("HTTP/1.1 200"), "{}", answers[4]);
    assert_eq!(answers[5..], ["closed", "closed"]);
    // Pando's denial for this attempt ends it at once.
    let (result, answers) = page_with_pastes(fresh(), vec![returned(port, &format!("error=access_denied&state={STATE}")), right]);
    assert!(matches!(result, Ok(Returned::Denied)));
    assert_eq!(answers, ["HTTP/1.1 200 OK", "closed", "closed"]);
}

#[test]
fn the_exchange_is_built_only_from_a_plain_code_and_the_seats_device_id() {
    let sign_in = fixture_sign_in(50000, std::time::Instant::now()).unwrap();
    let long = "a".repeat(513);
    for code in ["", "a b", "a&device_id=0", "a%26b", "a=b", "a\r\nAuthorization: x", long.as_str()] {
        assert!(sign_in.token_request(&Scratch::concat(&[code.as_bytes()]), &DEVICE).is_err(), "{code:?}");
    }
    let code = Scratch::concat(&[CODE.as_bytes()]);
    for device in [*b"0123456789ABCDEF0123456789abcdef", *b"0123456789abcdef0123456789abcde&", *b"0123456789abcdef0123456789abcde "] {
        assert!(sign_in.token_request(&code, &device).is_err());
    }
    // No bearer or key header exists before the exchange has answered.
    let q = sign_in.token_request(&code, &DEVICE).unwrap();
    let text = std::str::from_utf8(q.bytes()).unwrap();
    assert!(text.starts_with("POST /api/oauth/token HTTP/1.1\r\nHost: pandoproject.net\r\n"));
    assert!(!text.contains("Authorization") && !text.contains("apikey"));
}

#[test]
fn the_token_answer_needs_a_200_json_bearer_and_a_nonzero_account() {
    let good = r#"{"access_token":"fixture-bearer-aaaaaaaaaaaaaaaa","token_type":"Bearer","account":{"pid":7}}"#;
    assert_eq!(token_answer(&reply(200, good)).unwrap().bytes(), BEARER_A);
    for (status, body) in [
        (200, r#"{"access_token":"fixture-bearer-aaaaaaaaaaaaaaaa","account":{"pid":0}}"#),
        (200, r#"{"access_token":"fixture-bearer-aaaaaaaaaaaaaaaa","account":{"pid":"7"}}"#),
        (200, r#"{"access_token":"fixture-bearer-aaaaaaaaaaaaaaaa","account":{"pid":-7}}"#),
        (200, r#"{"access_token":"fixture-bearer-aaaaaaaaaaaaaaaa","account":7}"#),
        (200, r#"{"access_token":"fixture-bearer-aaaaaaaaaaaaaaaa"}"#),
        (200, r#"{"access_token":"short","account":{"pid":7}}"#),
        (200, r#"{"access_token":"fixture bearer aaaaaaaaaaaaaaaa","account":{"pid":7}}"#),
        (200, r#"{"access_token":7,"account":{"pid":7}}"#),
        (200, r#"{"account":{"pid":7}}"#),
        (200, "not json"),
        (201, good),
        (400, r#"{"error":"invalid_grant"}"#),
        (401, good),
    ] {
        assert_eq!(token_answer(&reply(status, body)).err().map(|e| e.kind()), Some(io::ErrorKind::InvalidData), "{status} {body}");
    }
    let plain = Ok(Response { status: 200, json_content: false, body: Scratch::concat(&[good.as_bytes()]) });
    assert!(token_answer(&plain).is_err());
    // No answer at all: Pando could not be reached.
    assert_eq!(token_answer(&Err(io::ErrorKind::TimedOut.into())).err().map(|e| e.kind()), Some(io::ErrorKind::NotConnected));
    // The visit ended while the exchange ran: the sign-in ended, Pando was not unreachable.
    assert_eq!(token_answer(&Err(io::ErrorKind::Interrupted.into())).err().map(|e| e.kind()), Some(io::ErrorKind::Interrupted));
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
    // The menu's Account row: the name only from a 200 answer that carries one.
    assert_eq!(me_username(&reply(200, r#"{"account":{"pid":77,"username":"fixture","verified":true}}"#)).map(|n| n.bytes().to_vec()), Some(b"fixture".to_vec()));
    assert!(me_username(&reply(200, r#"{"account":{"pid":77}}"#)).is_none());
    assert!(me_username(&reply(200, r#"{"account":{"pid":77,"username":"  "}}"#)).is_none());
    assert!(me_username(&reply(401, r#"{"account":{"username":"fixture"}}"#)).is_none());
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

/// A 400 says that Pando did not like the request, for example a field of a presence report it
/// no longer takes, and nothing about the sign-in. Only a 401 does.
#[test]
fn a_bad_request_does_not_sign_the_player_out() {
    let bad = reply(400, r#"{"error":"invalid_request"}"#);
    assert_eq!(me_answer(&bad), Answer::Failed);
    assert_eq!(online_status_answer(&bad), Answer::Failed);
    assert_eq!(game_token_answer(&bad), Answer::Failed);
    assert_eq!(presence::answer(&bad), Answer::Failed);
    for answer in [reply(401, "{}"), reply(401, "")] {
        assert_eq!(me_answer(&answer), Answer::SignedOut);
        assert_eq!(presence::answer(&answer), Answer::SignedOut);
    }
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

/// What Pando answered on 2026-12-30.
const TOO_NEW: &str = r#"{"allow":false,"reason":"discord_too_new","message":"Your linked Discord account is too new to play online. It needs to be at least 3 days old; try again later.","email_verified":true,"until":null}"#;

fn refused(response: &io::Result<Response>) -> Box<Refusal> {
    match online_status_answer(response) { Answer::Ok(Some(refusal)) => refusal, other => panic!("{other:?}") }
}

#[test]
fn a_refusal_keeps_pandos_own_words_whole() {
    let refusal = refused(&reply(200, TOO_NEW));
    assert_eq!((refusal.class, refusal.passes), (Barred::DiscordNew, true));
    assert_eq!(refusal.notice.as_str(), "Your linked Discord account is too new to play online. It needs to be at least 3 days old; try again later.");
    // The 403 form, on any account request.
    let answer = reply(403, r#"{"error":"account_disabled","message":"Your account is disabled."}"#);
    for refusal in [refused(&answer), turned_away(&answer).unwrap()] {
        assert_eq!((refusal.class, refusal.passes, refusal.notice.as_str()), (Barred::Disabled, false, "Your account is disabled."));
    }
    // Only Pando's own refusal: a page, another JSON or another status is none.
    let mut page = reply(403, r#"{"error":"x"}"#).unwrap();
    page.json_content = false;
    for other in [Ok(page), reply(403, "{}"), reply(403, r#"{"error":{"a":1}}"#), reply(401, r#"{"error":"x"}"#), reply(500, r#"{"error":"x"}"#),
                  Err(io::ErrorKind::TimedOut.into())] {
        assert!(turned_away(&other).is_none());
    }
}

#[test]
fn a_refusal_without_usable_words_gets_ssc_s_own_for_its_class() {
    let own = |reason: &str, message: &str| refused(&reply(200, &format!(r#"{{"allow":false,"reason":"{reason}","message":{message}}}"#))).notice;
    for message in ["null", r#""""#, r#""\u0001""#, "7", r#""アカウント""#] {
        assert_eq!(own("discord_too_new", message).as_str(), "Your Discord account is too new for Pando. Try again in a few days.", "{message}");
    }
    let mut texts = std::collections::BTreeSet::new();
    for reason in ["account_disabled", "banned", "suspended", "email_unverified", "discord_too_new", "discord_required", "maintenance", "other"] {
        let notice = own(reason, "null");
        assert!(notice.as_str().starts_with("Pando ") || notice.as_str().contains("for Pando"), "{notice:?}");
        assert!(texts.insert(notice.as_str().to_owned()), "one text per class");
    }
    // A 403 that is no JSON still names Pando's refusal.
    assert_eq!(refused(&reply(403, "")).notice.as_str(), own("other", "null").as_str());
}

/// discord, email, maintenance and unknown reasons, and anything with an end, can pass: the
/// sign-in is worth keeping. A ban, a disabled account and a suspension without an end are not.
#[test]
fn only_a_refusal_for_good_ends_a_new_sign_in() {
    let refusal = |reason: &str, more: &str| refused(&reply(200, &format!(r#"{{"allow":false,"reason":"{reason}"{more}}}"#)));
    for (reason, class, passes) in [
        ("account_disabled", Barred::Disabled, false), ("disabled", Barred::Disabled, false),
        ("account_banned", Barred::Banned, false), ("banned", Barred::Banned, false),
        ("account_suspended", Barred::Suspended, false), ("suspended", Barred::Suspended, false),
        ("email_unverified", Barred::EmailUnverified, true), ("discord_too_new", Barred::DiscordNew, true),
        ("discord_required", Barred::Discord, true), ("discord", Barred::Discord, true),
        ("maintenance", Barred::Maintenance, true), ("something_new", Barred::Other, true), ("", Barred::Other, true),
    ] {
        let found = refusal(reason, "");
        assert_eq!((found.class, found.passes), (class, passes), "{reason}");
        // An end: it passes. An empty one is none.
        assert!(refusal(reason, r#","until":"2027-01-02T00:00:00Z""#).passes && refusal(reason, r#","suspended_until":1798700000"#).passes);
        for none in ["null", r#""""#, "0", "false"] { assert_eq!(refusal(reason, &format!(r#","until":{none}"#)).passes, passes); }
    }
    assert_eq!(refused(&reply(200, r#"{"allow":false,"reason":null,"email_verified":false}"#)).class, Barred::EmailUnverified);
}

#[test]
fn online_status_is_a_refusal_only_when_it_says_so_and_the_log_gets_the_class() {
    assert_eq!(online_status_answer(&reply(200, r#"{"allow":true,"reason":null,"message":null,"email_verified":true}"#)), Answer::Ok(None));
    assert_eq!(online_status_answer(&reply(401, "{}")), Answer::SignedOut);
    for bad in [reply(200, r#"{"allow":"yes"}"#), reply(200, "{}"), reply(500, "{}"), Err(io::ErrorKind::TimedOut.into())] {
        assert_eq!(online_status_answer(&bad), Answer::Failed);
    }
    for class in [Barred::Disabled, Barred::Banned, Barred::Suspended, Barred::EmailUnverified, Barred::DiscordNew, Barred::Discord,
                  Barred::Maintenance, Barred::Other] {
        let line = class.line();
        assert!(line.starts_with("pando account jobs barred=") && !line.contains("refus") && line.len() < 48, "{line}");
        assert!(line.bytes().all(|b| b.is_ascii_lowercase() || b"_= ".contains(&b)), "{line}");
    }
    assert!(!format!("{:?}", refused(&reply(200, TOO_NEW))).contains("too new"), "Debug has no service text");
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