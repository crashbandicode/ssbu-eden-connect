//! P2 C22: the Pando host's certificate key pin. After the handshake the SHA-256 of the server
//! certificate's SubjectPublicKeyInfo must be the Pando host's pinned key, else the connection
//! closes. Pure: parses the certificate the SSL service returned, no allocation.
//!
//! P2 C23: the host presents a certificate chosen by the TLS server name. For the retail auth
//! name it presents a leaf chained to its root whose key is `PANDO_KEY_PIN`. H1/Pando-HW: every
//! Pando WebSocket now sends that name (`console_tls::PANDO_TLS`), the auth stream and a Secure
//! stream on an IPv4 literal alike, so that leaf is the only one accepted. The host's default
//! certificate (no name, or a literal) is self-signed and regenerated (its key changed between
//! C23 and 2026-12-28, `hw-tls/cert_facts.py`), so its key is not pinned.

/// SHA-256 of the key (SubjectPublicKeyInfo DER) the Pando host presents for the game's auth
/// name. A public value.
pub const PANDO_KEY_PIN: [u8; 32] = [
    0x1c, 0xf4, 0x94, 0x9d, 0x7e, 0x7e, 0x77, 0x4e, 0x7a, 0x08, 0x8c, 0x95, 0x3a, 0xd5, 0x89, 0x03,
    0x14, 0xe2, 0x4f, 0x16, 0x3c, 0x0c, 0x25, 0x0c, 0x96, 0x00, 0xa5, 0x22, 0x0e, 0xc2, 0xef, 0x97,
];

/// The SSL service's chain form (GetServerCertChain set): magic, count, then (size, offset)
/// entries; without that option the buffer is the leaf's DER itself.
const CHAIN_MAGIC: u64 = 0x4E4D_6843_7472_6543;

/// The leaf certificate's DER in what the handshake returned.
pub fn leaf(buffer: &[u8]) -> Option<&[u8]> {
    let word = |at: usize| buffer.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    let magic = buffer.get(..8).map(|b| u64::from_le_bytes(b.try_into().unwrap_or_default()));
    if magic != Some(CHAIN_MAGIC) { return (!buffer.is_empty()).then_some(buffer); }
    if word(8)? == 0 { return None; }
    let (size, offset) = (word(16)?, word(20)?);
    buffer.get(offset..offset.checked_add(size)?)
}

/// One DER element at the start of `input`: its tag, and the whole element and its content.
fn element(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let (&tag, rest) = input.split_first()?;
    let (&first, rest) = rest.split_first()?;
    let (len, header) = match first {
        0..=0x7f => (usize::from(first), 2),
        0x81..=0x83 => {
            let n = usize::from(first & 0x7f);
            let len = rest.get(..n)?.iter().fold(0usize, |len, &b| len << 8 | usize::from(b));
            (len, 2 + n)
        }
        _ => return None,
    };
    let whole = input.get(..header.checked_add(len)?)?;
    Some((tag, whole, &whole[header..]))
}

/// The SubjectPublicKeyInfo element of an X.509 certificate's DER.
pub fn public_key_info(der: &[u8]) -> Option<&[u8]> {
    const SEQUENCE: u8 = 0x30;
    let (SEQUENCE, _, certificate) = element(der)? else { return None };
    let (SEQUENCE, _, mut tbs) = element(certificate)? else { return None };
    // [0] version (optional), serial, signature, issuer, validity, subject, then the key.
    if tbs.first() == Some(&0xa0) { tbs = &tbs[element(tbs)?.1.len()..]; }
    for _ in 0..5 { tbs = &tbs[element(tbs)?.1.len()..]; }
    let (SEQUENCE, key, _) = element(tbs)? else { return None };
    Some(key)
}

/// Whether the handshake's server certificate carries the pinned public key.
/// `digest` is SHA-256 (the SSL-side `https::store::digest`).
pub fn key_pinned(buffer: &[u8], digest: impl Fn(&[u8]) -> [u8; 32]) -> bool {
    key_in(buffer, digest, &[PANDO_KEY_PIN])
}

fn key_in(buffer: &[u8], digest: impl Fn(&[u8]) -> [u8; 32], pins: &[[u8; 32]]) -> bool {
    leaf(buffer).and_then(public_key_info).is_some_and(|key| pins.contains(&digest(key)))
}

#[cfg(test)]
fn key_matches(buffer: &[u8], digest: impl Fn(&[u8]) -> [u8; 32], pin: &[u8; 32]) -> bool {
    key_in(buffer, digest, &[*pin])
}

/// The SSL service's "would block": the non-blocking handshake has not finished.
pub const WOULD_BLOCK: u32 = 0x1987b;

/// The certificate bytes one handshake call left in the buffer (P2 C23). The call's reported
/// size when it reported one; otherwise the span the content frames itself, a DER leaf or a
/// chain (header, entries, data), because on a console in non-blocking mode the buffer "will be
/// only filled in once" and the call that returns success "will generally be empty" (libnx
/// `ssl.h:551`), so the filling call need not be the one that reports. The caller clears the
/// entire output before each call, including when the title provides a different buffer.
pub fn delivered(buffer: &[u8], size: u32, count: u32) -> Option<&[u8]> {
    let buffer = if size == 0 { buffer } else { buffer.get(..size as usize)? };
    if size > 0 && count > 0 { return Some(buffer); }
    let word = |at: usize| buffer.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize);
    if buffer.get(..8).map(|b| u64::from_le_bytes(b.try_into().unwrap_or_default())) == Some(CHAIN_MAGIC) {
        let count = word(8)?;
        if count == 0 || count > 64 { return None; }
        let mut end = 16 + count * 8;
        for i in 0..count {
            let (size, offset) = (word(16 + i * 8)?, word(20 + i * 8)?);
            end = end.max(offset.checked_add(size)?);
        }
        return buffer.get(..end);
    }
    match element(buffer)? { (0x30, whole, _) => Some(whole), _ => None }
}

/// Classify the native output. Malformed or truncated output is a failed observation.
pub fn observation(buffer: &[u8], size: u32, count: u32, check: &dyn Fn(&[u8]) -> bool) -> Option<bool> {
    match delivered(buffer, size, count) {
        Some(bytes) => Some(check(bytes)),
        None if size == 0 && buffer.iter().all(|byte| *byte == 0) => None,
        None => Some(false),
    }
}

/// What a connection's handshake calls delivered so far.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Seen { Nothing, Matched, Other }

impl Seen {
    pub const fn code(self) -> u8 { match self { Self::Nothing => 0, Self::Matched => 1, Self::Other => 2 } }
    pub const fn from_code(code: u8) -> Self { match code { 1 => Self::Matched, 2 => Self::Other, _ => Self::Nothing } }
}

/// The I/O permit excludes Destroy and reuse of this connection slot until the call returns.
/// Overlapping retries on the same live connection leave its native buffer and verdict alone.
pub fn with_verdict<T>(state: &std::sync::atomic::AtomicU8, call: impl FnOnce(&mut Seen) -> T) -> Option<T> {
    use std::sync::atomic::Ordering::{AcqRel, Release};
    const IN_CALL: u8 = u8::MAX;
    let previous = state.swap(IN_CALL, AcqRel);
    if previous == IN_CALL { return None; }
    let mut seen = Seen::from_code(previous);
    let result = call(&mut seen);
    state.store(seen.code(), Release);
    Some(result)
}

/// One handshake call's outcome.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    /// Not finished: keep this state for the connection's next call.
    Pending(Seen),
    /// The service failed the handshake itself; its result goes back unchanged.
    Failed,
    /// The handshake finished: `Some(true)` only when a delivered certificate passed the check on
    /// some call and none failed it; `None` when no call ever delivered a certificate.
    Succeeded(Option<bool>),
}

/// How one handshake call ended, for the `pando tls` lines (H1): a class, no value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// Not finished (would block), or a retry overlapped a call in progress.
    Pending,
    /// Finished, and the delivered certificate carried the pinned key.
    Pinned,
    /// Finished, and a delivered certificate carried another key.
    Mismatch,
    /// Finished, but no call ever delivered a certificate (a console without PeerCa).
    NoCertificate,
    /// The SSL service failed the handshake itself (its own verification, or the network).
    Failed,
}

impl Verdict {
    pub const fn of(step: Step) -> Self {
        match step {
            Step::Pending(_) => Self::Pending,
            Step::Failed => Self::Failed,
            Step::Succeeded(Some(true)) => Self::Pinned,
            Step::Succeeded(Some(false)) => Self::Mismatch,
            Step::Succeeded(None) => Self::NoCertificate,
        }
    }
}

/// Fold one call into the connection's state. `checked` is the check's verdict on the
/// certificate this call delivered (None: it delivered none). A failed certificate is never
/// overwritten by a later one.
pub fn step(seen: Seen, rc: u32, checked: Option<bool>) -> Step {
    let seen = match (seen, checked) {
        (_, Some(false)) | (Seen::Other, _) => Seen::Other,
        (_, Some(true)) => Seen::Matched,
        (seen, None) => seen,
    };
    match rc {
        0 => Step::Succeeded(match seen { Seen::Nothing => None, Seen::Matched => Some(true), Seen::Other => Some(false) }),
        WOULD_BLOCK => Step::Pending(seen),
        _ => Step::Failed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const D: fn(&[u8]) -> [u8; 32] = crate::https::store::digest;

    /// A throwaway self-signed P-256 certificate (no real host); its key's SHA-256 is `KEY`.
    const LEAF: &str = "3082018030820127a00302010202146f42ea78ead712aaf9ff7bf95a5fc23940e49f6c300a06082a8648ce3d04030230163114301206035504030c0b70696e2e696e76616c6964301e170d3236313232373035333330305a170d3336313232343035333330305a30163114301206035504030c0b70696e2e696e76616c69643059301306072a8648ce3d020106082a8648ce3d03010703420004feb711f858b6122b5913d29e31c0e0fc3dd2351ed38df3cd554e8447f17d7f44159da49e07886e87ffa61295561f4e4ce859c2b0c310892de3b8a30f94d6a5c5a3533051301d0603551d0e04160414c29e9261577e2b01086f9c1a51aec345592d2591301f0603551d23041830168014c29e9261577e2b01086f9c1a51aec345592d2591300f0603551d130101ff040530030101ff300a06082a8648ce3d04030203470030440220769b8995315e28d82993cd86ad3647d5ab7679b79794a8f600b8f4f319e1a05e0220781351fdfb7b90b9c42936a2a13ae7f369f155153951a425b0e69dfe649741d4";
    const KEY: &str = "09cdff35545629f3a63ce5d6a104192539de3fbc207256dc17edac9cfa88f953";

    fn bytes(hex: &str) -> Vec<u8> {
        (0..hex.len()).step_by(2).map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap()).collect()
    }

    fn chain(certs: &[&[u8]]) -> Vec<u8> {
        let mut out = CHAIN_MAGIC.to_le_bytes().to_vec();
        out.extend((certs.len() as u32).to_le_bytes());
        out.extend(0u32.to_le_bytes());
        let mut offset = 16 + certs.len() * 8;
        for cert in certs {
            out.extend((cert.len() as u32).to_le_bytes());
            out.extend((offset as u32).to_le_bytes());
            offset += cert.len();
        }
        for cert in certs { out.extend_from_slice(cert); }
        out
    }

    #[test]
    fn the_key_digest_is_the_public_key_infos_in_either_buffer_form() {
        let leaf_der = bytes(LEAF);
        let key = public_key_info(&leaf_der).unwrap();
        assert_eq!(key[0], 0x30);
        assert_eq!(crate::https::store::digest(key).to_vec(), bytes(KEY));
        assert_eq!(leaf(&leaf_der), Some(leaf_der.as_slice()));
        let other = [0x30, 0x03, 0x02, 0x01, 0x01];
        let wrapped = chain(&[&leaf_der, &other]);
        assert_eq!(leaf(&wrapped), Some(leaf_der.as_slice()), "the chain's first entry is the leaf");
        // Pass with the fixture's own key; the product pin is the Pando host's, not this one.
        let pin: [u8; 32] = bytes(KEY).try_into().unwrap();
        assert!(key_matches(&leaf_der, D, &pin) && key_matches(&wrapped, D, &pin));
        assert!(!key_pinned(&leaf_der, D) && !key_pinned(&wrapped, D));
        let mut other_pin = pin;
        other_pin[31] ^= 1;
        assert!(!key_matches(&leaf_der, D, &other_pin));
    }

    /// Read from the Switch-only hook source: every Pando WebSocket handshake (current station or
    /// not) goes through the pin, first; EdenNso's leaf pin and other TLS are unchanged.
    #[test]
    fn every_pando_websocket_handshake_is_key_pinned_at_the_existing_handshake_hook() {
        let tls = include_str!("../../../runtime/quickplay/retail_tcp/fixed_tls.rs");
        let hook = &tls[tls.find("pub(super) unsafe fn handshake(").unwrap()..tls.find("#[skyline::hook(offset = 0x26670").unwrap()];
        let pando = hook.find("if crate::runtime::quickplay::private_selected_this_boot() && pando_websocket() {").unwrap();
        assert!(pando < hook.find("unsafe { original(conn, size, count) }").unwrap());
        assert!(pando < hook.find("sdk::retail_pinned_handshake(conn, size, count, state, &pin)").unwrap());
        let body = &tls[tls.find("unsafe fn pando_handshake(").unwrap()..tls.find("unsafe extern \"C\" fn reject_context(").unwrap()];
        assert!(body.contains("sdk::retail_checked_handshake(conn, size, count,") && body.contains("key_pin::key_pinned(der, crate::https::store::digest)"));
        for banned in ["lock(", "Vec", "String", "format!", "event("] { assert!(!body.contains(banned), "{banned}"); }
        let websocket = &tls[tls.find("fn pando_websocket(").unwrap()..tls.find("unsafe fn pando_handshake(").unwrap()];
        assert!(websocket.contains("key.pando()"));
        // No new native hook: the install list is unchanged.
        assert_eq!(tls.matches("#[skyline::hook(").count(), 7);
    }

    /// P2 C23 / H1 (hw-tls/cert_facts.py on the Pando host, 2026-12-28): the key of the leaf the
    /// host presents for the game's auth name.
    #[test]
    fn the_pin_is_the_auth_name_leafs_key() {
        assert_eq!(PANDO_KEY_PIN.to_vec(), bytes("1cf4949d7e7e774e7a088c953ad5890314e24f163c0c250c9600a5220ec2ef97"));
    }

    #[test]
    fn either_pinned_key_passes_and_no_other() {
        let leaf_der = bytes(LEAF);
        let key: [u8; 32] = bytes(KEY).try_into().unwrap();
        let mut other = key;
        other[0] ^= 1;
        for pins in [[key, other], [other, key]] {
            assert!(key_in(&leaf_der, D, &pins) && key_in(&chain(&[&leaf_der]), D, &pins));
        }
        assert!(!key_in(&leaf_der, D, &[other, PANDO_KEY_PIN]));
    }

    /// The certificate as a call leaves it: raw DER or chain, reported or only in the content.
    #[test]
    fn a_delivered_certificate_is_found_reported_or_by_its_content() {
        let leaf_der = bytes(LEAF);
        let wrapped = chain(&[&leaf_der, &[0x30, 0x03, 0x02, 0x01, 0x01]]);
        for form in [&leaf_der, &wrapped] {
            let mut buffer = vec![0u8; 4096];
            buffer[..form.len()].copy_from_slice(form);
            assert_eq!(delivered(&buffer, form.len() as u32, 1), Some(form.as_slice()), "reported");
            assert_eq!(delivered(&buffer, 0, 0), Some(form.as_slice()), "content only");
            assert_eq!(leaf(delivered(&buffer, 0, 0).unwrap()), Some(leaf_der.as_slice()));
        }
        assert_eq!(delivered(&[0u8; 64], 0, 0), None, "a cleared buffer delivers nothing");
        assert_eq!(delivered(&leaf_der[..100], 0, 0), None, "a truncated leaf delivers nothing");
        let mut cut = wrapped.clone();
        cut.truncate(wrapped.len() - 1);
        assert_eq!(delivered(&cut, 0, 0), None, "a truncated chain delivers nothing");
        // A reported size past the buffer means the record was truncated.
        assert_eq!(delivered(&leaf_der[..100], 900, 1), None);
    }

    #[test]
    fn a_retry_distinguishes_an_empty_output_from_a_malformed_certificate() {
        let der = bytes(LEAF);
        let check = |record: &[u8]| record == der;
        assert_eq!(observation(&der, 0, 0, &check), Some(true));
        assert_eq!(observation(&der, der.len() as u32 + 1, 1, &check), Some(false));
        assert_eq!(observation(&der, 2, 0, &check), Some(false));
        assert_eq!(observation(&[0xff], 0, 0, &check), Some(false));
        for count in [0, 1] {
            assert_eq!(observation(&[0; 32], 0, count, &check), None);
        }
    }

    #[test]
    fn overlapping_handshake_calls_leave_the_active_verdict_untouched() {
        use std::sync::atomic::AtomicU8;
        let state = AtomicU8::new(Seen::Nothing.code());
        with_verdict(&state, |seen| {
            assert!(with_verdict(&state, |_| panic!("overlapping native call")).is_none());
            *seen = Seen::Other;
        }).unwrap();
        let result = with_verdict(&state, |seen| step(*seen, 0, Some(true)));
        assert_eq!(result, Some(Step::Succeeded(Some(false))));
    }

    /// The handshake calls of one connection, as `checked_handshake` folds them.
    fn run(calls: &[(u32, &[u8], u32, u32)], pin: &[u8; 32]) -> Vec<Step> {
        let mut seen = Seen::Nothing;
        calls.iter().map(|&(rc, buffer, size, count)| {
            let checked = observation(buffer, size, count, &|der| key_matches(der, D, pin));
            let step = step(seen, rc, checked);
            if let Step::Pending(next) = step { seen = next; } else { seen = Seen::Nothing; }
            step
        }).collect()
    }

    /// Console, non-blocking: the certificate arrives on a call that would block; the call that
    /// succeeds leaves the buffer empty. The earlier verdict decides.
    #[test]
    fn a_certificate_filled_on_an_earlier_call_decides_the_successful_call() {
        let leaf_der = bytes(LEAF);
        let pin: [u8; 32] = bytes(KEY).try_into().unwrap();
        let mut filled = vec![0u8; 2048];
        filled[..leaf_der.len()].copy_from_slice(&leaf_der);
        let empty = vec![0u8; 2048];
        // Empty after success (cleared), or untouched since the filling call.
        for last in [&empty, &filled] {
            let steps = run(&[(WOULD_BLOCK, &empty[..], 0, 0), (WOULD_BLOCK, &filled[..], 0, 0), (0, &last[..], 0, 0)], &pin);
            assert_eq!(steps[1], Step::Pending(Seen::Matched));
            assert_eq!(steps[2], Step::Succeeded(Some(true)));
        }
        let wrapped = chain(&[&leaf_der]);
        let steps = run(&[(WOULD_BLOCK, &wrapped[..], 0, 0), (0, &empty[..], 0, 0)], &pin);
        assert_eq!(steps[1], Step::Succeeded(Some(true)), "chain form");
        // Another key on the filling call stays failed even if a later call shows the pinned one.
        let mut other = pin;
        other[5] ^= 1;
        let steps = run(&[(WOULD_BLOCK, &filled[..], 0, 0), (0, &empty[..], 0, 0)], &other);
        assert_eq!(steps[1], Step::Succeeded(Some(false)));
        assert_eq!(step(Seen::Other, 0, Some(true)), Step::Succeeded(Some(false)));
        // Eden: the successful call itself fills and reports.
        let steps = run(&[(WOULD_BLOCK, &empty[..], 0, 0), (0, &filled[..], leaf_der.len() as u32, 1)], &pin);
        assert_eq!(steps[1], Step::Succeeded(Some(true)));
    }

    #[test]
    fn a_handshake_that_never_delivered_a_certificate_ends_closed() {
        let pin: [u8; 32] = bytes(KEY).try_into().unwrap();
        let empty = vec![0u8; 2048];
        let steps = run(&[(WOULD_BLOCK, &empty[..], 0, 0), (WOULD_BLOCK, &empty[..], 0, 0), (0, &empty[..], 0, 0)], &pin);
        assert_eq!(steps[2], Step::Succeeded(None));
        assert_eq!(step(Seen::Matched, 0x1234, None), Step::Failed, "a service failure passes through");
        assert_eq!((0..3).map(|c| Seen::from_code(Seen::from_code(c).code())).collect::<Vec<_>>(),
            [Seen::Nothing, Seen::Matched, Seen::Other]);
    }

    #[test]
    fn a_truncated_or_empty_certificate_is_never_pinned() {
        let leaf_der = bytes(LEAF);
        for cut in [0, 1, 2, 10, 100, leaf_der.len() / 2] {
            assert_eq!(public_key_info(&leaf_der[..cut]), None, "{cut}");
            assert!(!key_pinned(&leaf_der[..cut], D));
        }
        assert_eq!(leaf(&chain(&[])), None);
        let mut short = chain(&[&leaf_der]);
        short.truncate(40);
        assert_eq!(leaf(&short), None);
        assert!(!key_pinned(&[0xff; 64], D));
    }
}
