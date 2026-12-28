use super::*;
use crate::relay::quickplay::pando::key_pin::{self, Seen, Step, WOULD_BLOCK};

/// What the Pando host presents (measured 2026-12-28, `hw-tls/cert_facts.py`): for the auth name
/// as SNI, a leaf chained to its root that names the auth name (key `PANDO_KEY_PIN`); for no
/// name or an IPv4 literal, a regenerated self-signed default certificate.
const AUTH_LEAF: &[u8] = b"pando auth-name leaf";
const DEFAULT_LEAF: &[u8] = b"pando default certificate";

/// Which WebSocket of the visit: the auth stream (the title's name is the auth name) or a Secure
/// stream on an IPv4 literal (the title's name is the literal).
#[derive(Clone, Copy, Debug)]
enum Stream { Auth, SecureLiteral }

/// One connection under a console's SSL service, with SSC's handshake check (`key_pin::step`)
/// fed exactly what the service delivers. `would_block` calls precede the successful one; the
/// certificate, when delivered, fills the buffer once, on the first call (rule 3).
fn console(setup: TlsSetup, stream: Stream, would_block: usize) -> Result<(), &'static str> {
    // Rule 1: the title ends the connection with curl 35 on a refused SetVerifyOption.
    if !console::set_verify_option(setup.skip_default_verify, setup.verify_mask) { return Err("verify option refused"); }
    let auth_name = match (setup.name, stream) { (Name::Auth, _) | (Name::Title, Stream::Auth) => true, (Name::Title, Stream::SecureLiteral) => false };
    let leaf = if auth_name { AUTH_LEAF } else { DEFAULT_LEAF };
    // The service's own verification, against imported roots only.
    let chains = setup.import_root && auth_name;
    if !console::verifies(setup.verify_mask, chains, auth_name) { return Err("service verification failed"); }
    // Rule 2: nothing is delivered without PeerCa.
    let delivered = console::delivers_certificate(setup.verify_mask);
    let mut seen = Seen::Nothing;
    for call in 0..=would_block {
        let rc = if call == would_block { 0 } else { WOULD_BLOCK };
        let checked = (delivered && call == 0).then_some(leaf == AUTH_LEAF);
        match key_pin::step(seen, rc, checked) {
            Step::Pending(next) => seen = next,
            Step::Failed => return Err("handshake failed"),
            Step::Succeeded(Some(true)) => return Ok(()),
            Step::Succeeded(Some(false)) => return Err("key mismatch"),
            Step::Succeeded(None) => return Err("no certificate"),
        }
    }
    Err("unreachable")
}

/// Eden's service: every mask is forced to 0 and the certificate comes back on the call that
/// succeeds, whatever the mask (`ssl.cpp:221-226,262-295`).
fn eden(setup: TlsSetup, stream: Stream) -> Result<(), &'static str> {
    let auth_name = matches!((setup.name, stream), (Name::Auth, _) | (Name::Title, Stream::Auth));
    let leaf = if auth_name { AUTH_LEAF } else { DEFAULT_LEAF };
    match key_pin::step(Seen::Nothing, 0, Some(leaf == AUTH_LEAF)) {
        Step::Succeeded(Some(true)) => Ok(()),
        _ => Err("key mismatch"),
    }
}

#[test]
fn a_console_accepts_the_pando_verify_option() {
    assert!(console::set_verify_option(PANDO_TLS.skip_default_verify, PANDO_TLS.verify_mask),
        "rule 1: SkipDefaultVerify off needs PeerCa|HostName");
    const { assert!(!PANDO_TLS.skip_default_verify, "the service's own checks stay on") };
}

#[test]
fn a_console_hands_the_certificate_to_the_key_pin() {
    assert!(console::delivers_certificate(PANDO_TLS.verify_mask), "rule 2: PeerCa");
    assert_eq!(PANDO_TLS.verify_mask & DATE_CHECK, DATE_CHECK, "dates are checked too");
}

#[test]
fn the_auth_websocket_is_pinned_through_the_three_console_rules() {
    for would_block in 0..4 {
        assert_eq!(console(PANDO_TLS, Stream::Auth, would_block), Ok(()), "{would_block} would-block calls");
    }
}

#[test]
fn a_secure_websocket_on_a_literal_is_pinned_through_the_three_console_rules() {
    for would_block in 0..4 {
        assert_eq!(console(PANDO_TLS, Stream::SecureLiteral, would_block), Ok(()), "{would_block} would-block calls");
    }
}

/// "The same as OpenSmash": the fixed visit's shape at the same sites (`fixed_tls.rs`): its CA
/// imported at the context callback, SkipDefaultVerify off, mask 7, the certificate's own name.
#[test]
fn the_pando_setup_has_the_shape_of_the_opensmash_setup() {
    let opensmash = TlsSetup { skip_default_verify: false, verify_mask: PEER_CA | HOST_NAME | DATE_CHECK, import_root: true, name: Name::Auth };
    assert_eq!(PANDO_TLS, opensmash);
}

/// Why Eden passed 56895faf: it enforces none of the three rules, so both setups pass there.
#[test]
fn eden_never_showed_the_console_rules() {
    let cleared = TlsSetup { skip_default_verify: false, verify_mask: 0, import_root: false, name: Name::Title };
    assert_eq!(eden(cleared, Stream::Auth), Ok(()));
    assert_eq!(console(cleared, Stream::Auth, 1), Err("verify option refused"));
    assert_eq!(eden(PANDO_TLS, Stream::Auth), Ok(()));
}

#[test]
fn the_pando_root_is_the_measured_issuer() {
    // The pin is over the embedded bytes themselves.
    assert_eq!(crate::https::store::digest(PANDO_ROOT_PEM), PANDO_ROOT_SHA256);
    // One PEM certificate, LF lines, no NUL: the form the SSL service's PEM import takes.
    let text = std::str::from_utf8(PANDO_ROOT_PEM).unwrap();
    let body = text.strip_prefix("-----BEGIN CERTIFICATE-----\n").unwrap().strip_suffix("-----END CERTIFICATE-----\n").unwrap();
    assert!(!text.contains('\r') && !text.contains('\0') && !body.contains("-----"), "one certificate, LF only");
    assert!(body.lines().all(|line| !line.is_empty() && line.len() <= 64));
    // Its DER is the root measured on the Pando host (`hw-tls/ca_facts.py`).
    let der = base64(body);
    assert_eq!(der.len(), 1371);
    assert_eq!(der[0], 0x30, "a DER SEQUENCE");
    assert_eq!(crate::https::store::digest(&der).to_vec(), hex("76b70f4b1eda1874e4a09628bf54b99ef1a224f5b95c42ebcbedbf0fa803aa21"));
}

/// Standard base64 with padding, line breaks skipped (test only).
fn base64(text: &str) -> Vec<u8> {
    let value = |c: u8| match c {
        b'A'..=b'Z' => c - b'A', b'a'..=b'z' => c - b'a' + 26, b'0'..=b'9' => c - b'0' + 52, b'+' => 62, b'/' => 63,
        _ => panic!("not base64"),
    };
    let symbols: Vec<u8> = text.bytes().filter(|c| *c != b'\n' && *c != b'=').map(value).collect();
    let mut out = Vec::new();
    for group in symbols.chunks(4) {
        let word = group.iter().fold(0u32, |word, v| word << 6 | u32::from(*v)) << (6 * (4 - group.len()));
        out.extend_from_slice(&word.to_be_bytes()[1..group.len()]);
    }
    out
}

/// The default certificate is regenerated (its key changed between C23 and 2026-12-28), so its
/// key is never accepted: only the auth-name leaf's key passes.
#[test]
fn the_regenerated_default_key_is_never_accepted() {
    // A throwaway self-signed certificate (no real host), with the digest replaced by the key in question.
    let der = hex("3082018030820127a00302010202146f42ea78ead712aaf9ff7bf95a5fc23940e49f6c300a06082a8648ce3d04030230163114301206035504030c0b70696e2e696e76616c6964301e170d3236313232373035333330305a170d3336313232343035333330305a30163114301206035504030c0b70696e2e696e76616c69643059301306072a8648ce3d020106082a8648ce3d03010703420004feb711f858b6122b5913d29e31c0e0fc3dd2351ed38df3cd554e8447f17d7f44159da49e07886e87ffa61295561f4e4ce859c2b0c310892de3b8a30f94d6a5c5a3533051301d0603551d0e04160414c29e9261577e2b01086f9c1a51aec345592d2591301f0603551d23041830168014c29e9261577e2b01086f9c1a51aec345592d2591300f0603551d130101ff040530030101ff300a06082a8648ce3d04030203470030440220769b8995315e28d82993cd86ad3647d5ab7679b79794a8f600b8f4f319e1a05e0220781351fdfb7b90b9c42936a2a13ae7f369f155153951a425b0e69dfe649741d4");
    for old_default in ["d8fb79250a8e4a63a10b3bd7707ba784ed808390d93c979f6028bd18ade2e872",
                        "e8ae500ec98c2646397813ddba6e9db16d1d67fd15ea9c7df25320ae452d7a47"] {
        let key: [u8; 32] = hex(old_default).try_into().unwrap();
        assert!(!key_pin::key_pinned(&der, |_| key), "{old_default}");
    }
    assert!(key_pin::key_pinned(&der, |_| key_pin::PANDO_KEY_PIN));
}

fn hex(text: &str) -> Vec<u8> {
    (0..text.len()).step_by(2).map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap()).collect()
}

/// Read from the Switch-only hook source: the Pando setup reaches the title only at the existing
/// sites, for the live Pando visit's own WebSocket only; the OpenSmash branches are unchanged; a
/// failed root import or name closes the connection; no new native hook.
#[test]
fn the_pando_setup_is_written_only_at_the_existing_sites_and_only_for_the_visits_websocket() {
    let tls = include_str!("../../../../runtime/quickplay/retail_tcp/fixed_tls.rs");
    let between = |a: &str, b: &str| &tls[tls.find(a).unwrap()..tls.find(b).unwrap()];
    let context = between("unsafe fn context_option(", "unsafe extern \"C\" fn private_context(");
    assert!(context.contains("fixed_names::pando_selected().is_some()") && context.contains("== expected"),
        "only the stock callback, only under a Pando visit");
    let root = between("unsafe extern \"C\" fn pando_context(", "#[skyline::hook(offset = 0x26728");
    let stock = root.find("unsafe { create(easy, ctx, userdata) }").unwrap();
    let gate = root.find("if rc != 0 || !pando_worker() { return rc; }").unwrap();
    // R1129 A1: PEM through the import OpenSmash's visit uses on a real Switch; no DER import.
    let import = root.find("sdk::import_retail_ca(ctx, PANDO_ROOT_PEM)").unwrap();
    assert!(stock < gate && gate < import, "stock first; any other context keeps the stock result");
    assert!(root.contains("digest(PANDO_ROOT_PEM) != PANDO_ROOT_SHA256") && root.contains("return CURL_CERT_ERROR;"), "fail closed");
    let sdk = include_str!("../../../../runtime/https_probe/sdk.rs");
    assert!(!sdk.contains("der_root") && !tls.contains("der_root"));
    assert_eq!(sdk.matches("import_server_pki(").count(), 2, "the declaration and the one PEM import");
    assert!(sdk.contains("import_server_pki(ctx, &mut id, ca.as_ptr(), length, 1)"), "format 1 = PEM");
    let name = between("unsafe extern \"C\" fn set_name(", "#[skyline::hook(offset = 0x267bc");
    let pando = name.find("PANDO_TLS.name == Name::Auth && pando_worker()").unwrap();
    assert!(pando < name.find("fixed_names::selected().is_none()").unwrap());
    assert!(name.contains("original(conn, name.as_ptr().cast(), name.len() as u32)"));
    let verify = between("unsafe fn default_verify(", "pub(super) unsafe fn handshake(");
    assert!(verify.contains("if fixed_worker() {\n        ctx.registers[2].set_x(0);"));
    assert!(verify.contains("if fixed_worker() {\n        ctx.registers[1].set_x(7);"));
    assert!(verify.contains("set_x(u64::from(PANDO_TLS.skip_default_verify))") && verify.contains("set_x(u64::from(PANDO_TLS.verify_mask))"));
    assert_eq!(tls.matches("#[skyline::hook(").count(), 7, "no new native hook");
    for banned in ["lock(", "Vec", "String", "format!", "event("] {
        assert!(!root.contains(banned), "{banned}");
    }
}
