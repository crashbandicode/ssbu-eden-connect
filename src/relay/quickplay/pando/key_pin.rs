//! P2 C22: the Pando host's certificate key pin. The visit's own WebSocket TLS (auth and
//! Secure streams) keeps its cleared verification; after the handshake the SHA-256 of the
//! server certificate's SubjectPublicKeyInfo must equal `PANDO_KEY_PIN`, else the connection
//! closes. Pure: parses the certificate the SSL service returned, no allocation.

/// SHA-256 of the Pando host's public key (SubjectPublicKeyInfo DER). A public value.
pub const PANDO_KEY_PIN: [u8; 32] = [
    0xd8, 0xfb, 0x79, 0x25, 0x0a, 0x8e, 0x4a, 0x63, 0xa1, 0x0b, 0x3b, 0xd7, 0x70, 0x7b, 0xa7, 0x84,
    0xed, 0x80, 0x83, 0x90, 0xd9, 0x3c, 0x97, 0x9f, 0x60, 0x28, 0xbd, 0x18, 0xad, 0xe2, 0xe8, 0x72,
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
    key_matches(buffer, digest, &PANDO_KEY_PIN)
}

fn key_matches(buffer: &[u8], digest: impl Fn(&[u8]) -> [u8; 32], pin: &[u8; 32]) -> bool {
    leaf(buffer).and_then(public_key_info).is_some_and(|key| digest(key) == *pin)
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
        assert!(pando < hook.find("sdk::retail_pinned_handshake(conn, size, count, &pin)").unwrap());
        let body = &tls[tls.find("unsafe fn pando_handshake(").unwrap()..tls.find("unsafe extern \"C\" fn reject_context(").unwrap()];
        assert!(body.contains("sdk::retail_checked_handshake(conn, size, count,") && body.contains("key_pin::key_pinned(der, crate::https::store::digest)"));
        for banned in ["lock(", "Vec", "String", "format!", "event("] { assert!(!body.contains(banned), "{banned}"); }
        let websocket = &tls[tls.find("fn pando_websocket(").unwrap()..tls.find("unsafe fn pando_handshake(").unwrap()];
        assert!(websocket.contains("key.pando()"));
        // No new native hook: the install list is unchanged.
        assert_eq!(tls.matches("#[skyline::hook(").count(), 7);
    }

    #[test]
    fn the_pin_is_the_kept_chains_leaf_key() {
        assert_eq!(PANDO_KEY_PIN.to_vec(), bytes("d8fb79250a8e4a63a10b3bd7707ba784ed808390d93c979f6028bd18ade2e872"));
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
