//! The native ID-token envelope the title loads from its token cache, built as
//! ENVELOPE-FACTS.md describes: header.payload.signature, base64url without padding.
//! The provider's trust rests on the game proof (`gt`), not on the signature, so the third
//! segment is a filler of 256 bytes (342 characters). Signing, if a live run ever shows it is
//! needed, goes into `signature` alone. No RSA code and no new crypto here.
use super::{invalid, Scratch};
use std::io::{self, Write};

/// The public BaaS host the header and issuer name (Nintendo's production values).
const BAAS: &str = "https://e0d67c509fb203858ebcb2fe3f88c2aa.baas.nintendo.com";
const JKU: &str = "https://e0d67c509fb203858ebcb2fe3f88c2aa.baas.nintendo.com/1.0.0/certificates";
const AUDIENCE: &str = "ed9e2f05d286f7b8";
const SERIAL: &str = "XAW10000000000";
/// Lifetime of the envelope itself; the proof inside has its own, shorter one.
const LIFETIME: i64 = 10800;
/// Signature segment length: 256 bytes as base64url.
pub(crate) const SIGNATURE_CHARS: usize = 342;
/// Longest envelope built; the proof is at most `PROOF_LIMIT`.
pub(crate) const ENVELOPE_LIMIT: usize = 8192;

/// Fresh random values for one envelope (from the caller's CSPRNG).
pub(crate) struct Random {
    pub sub: [u8; 16],
    pub jti: [u8; 16],
    pub di: [u8; 16],
    pub did: [u8; 16],
}

pub(super) fn base64url(out: &mut Scratch, input: &[u8]) {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    for chunk in input.chunks(3) {
        let n = (u32::from(chunk[0]) << 16) | (u32::from(*chunk.get(1).unwrap_or(&0)) << 8) | u32::from(*chunk.get(2).unwrap_or(&0));
        for i in 0..=chunk.len() {
            out.0.push(ALPHABET[(n >> (18 - 6 * i)) as usize & 63]);
        }
    }
}

fn hex(out: &mut Vec<u8>, bytes: &[u8]) {
    for b in bytes { let _ = write!(out, "{b:02x}"); }
}

fn uuid(out: &mut Vec<u8>, random: &[u8; 16]) {
    let mut b = *random;
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    for (i, part) in [&b[0..4], &b[4..6], &b[6..8], &b[8..10], &b[10..16]].into_iter().enumerate() {
        if i != 0 { out.push(b'-'); }
        hex(out, part);
    }
}

/// The signature segment over `signing_input` (header.payload). A filler for now.
pub(crate) fn signature(_signing_input: &[u8]) -> [u8; 256] { [0; 256] }

/// Builds the envelope for `proof` at Unix time `now`. `version` is the title version
/// string when known (digits and dots only).
pub(crate) fn build(proof: &[u8], now: i64, version: Option<&str>, random: &Random) -> io::Result<Scratch> {
    if !super::proof_text(proof) || now <= 0
        || version.is_some_and(|v| v.is_empty() || v.len() > 16 || !v.bytes().all(|b| b.is_ascii_digit() || b == b'.')) {
        return Err(invalid());
    }
    let header = format!(r#"{{"alg":"RS256","jku":"{JKU}","kid":"online-baas-key-1","typ":"id_token"}}"#);
    let mut payload = Scratch::new(proof.len() + 768);
    let p = &mut payload.0;
    p.extend_from_slice(br#"{"sub":""#); hex(p, &random.sub);
    let _ = write!(p, r#"","aud":"{AUDIENCE}","iss":"{BAAS}","typ":"id_token","iat":{now},"exp":{},"jku":"{JKU}","jti":""#, now + LIFETIME);
    uuid(p, &random.jti);
    p.extend_from_slice(br#"","di":""#); hex(p, &random.di);
    let _ = write!(p, r#"","sn":"{SERIAL}","bs:did":""#);
    hex(p, &random.did);
    let _ = write!(p, r#"","nintendo":{{"dt":"NX Prod 1","pc":"HAC","sn":"{SERIAL}","ist":false,"di":""#);
    hex(p, &random.di);
    p.extend_from_slice(br#""},"gt":""#);
    p.extend_from_slice(proof);
    p.push(b'"');
    if let Some(version) = version { let _ = write!(p, r#","tv":"{version}""#); }
    p.extend_from_slice(br#","hm":true}"#);
    let mut out = Scratch::new(ENVELOPE_LIMIT);
    base64url(&mut out, header.as_bytes());
    out.0.push(b'.');
    base64url(&mut out, payload.bytes());
    let mut filler = signature(out.bytes());
    out.0.push(b'.');
    base64url(&mut out, &filler);
    super::super::wipe(&mut filler);
    if out.bytes().len() > ENVELOPE_LIMIT { return Err(invalid()); }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(segment: &[u8]) -> Vec<u8> {
        let value = |c: u8| match c { b'A'..=b'Z' => c - b'A', b'a'..=b'z' => c - b'a' + 26, b'0'..=b'9' => c - b'0' + 52, b'-' => 62, b'_' => 63, _ => panic!() };
        let mut out = Vec::new();
        for chunk in segment.chunks(4) {
            let n = chunk.iter().enumerate().fold(0u32, |n, (i, c)| n | (u32::from(value(*c)) << (18 - 6 * i)));
            out.extend_from_slice(&n.to_be_bytes()[1..chunk.len()]);
        }
        out
    }

    #[test]
    fn base64url_has_no_padding_and_round_trips() {
        for (input, expected) in [(&b""[..], ""), (b"f", "Zg"), (b"fo", "Zm8"), (b"foo", "Zm9v"), (b"\xfb\xff", "-_8")] {
            let mut out = Scratch::new(8);
            base64url(&mut out, input);
            assert_eq!(out.bytes(), expected.as_bytes());
            assert_eq!(decode(out.bytes()), input);
        }
    }

    #[test]
    fn the_envelope_has_the_documented_shape_claims_and_a_filler_signature() {
        let random = Random { sub: [0x11; 16], jti: [0x22; 16], di: [0x33; 16], did: [0x44; 16] };
        let built = build(b"fixture.game.proof", 1_800_000_000, Some("13.0.5"), &random).unwrap();
        let parts: Vec<&[u8]> = built.bytes().split(|b| *b == b'.').collect();
        assert_eq!(parts.len(), 3);
        assert!(built.bytes().iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.')));
        assert_eq!(parts[2].len(), SIGNATURE_CHARS);
        let header = String::from_utf8(decode(parts[0])).unwrap();
        assert_eq!(header, format!(r#"{{"alg":"RS256","jku":"{JKU}","kid":"online-baas-key-1","typ":"id_token"}}"#));
        let payload = String::from_utf8(decode(parts[1])).unwrap();
        let order = ["\"sub\":\"11111111111111111111111111111111\"", "\"aud\":\"ed9e2f05d286f7b8\"", "\"iss\":", "\"typ\":\"id_token\"",
                     "\"iat\":1800000000", "\"exp\":1800010800", "\"jku\":", "\"jti\":\"22222222-2222-4222-a222-222222222222\"",
                     "\"di\":\"33333333333333333333333333333333\"", "\"sn\":\"XAW10000000000\"", "\"bs:did\":\"44444444444444444444444444444444\"",
                     "\"nintendo\":{\"dt\":\"NX Prod 1\",\"pc\":\"HAC\",\"sn\":\"XAW10000000000\",\"ist\":false,\"di\":\"33333333333333333333333333333333\"}",
                     "\"gt\":\"fixture.game.proof\"", "\"tv\":\"13.0.5\"", "\"hm\":true}"];
        let mut at = 0;
        for claim in order {
            let found = payload[at..].find(claim).unwrap_or_else(|| panic!("{claim} after {at} in {payload}"));
            at += found + claim.len();
        }
        assert!(!build(b"fixture.game.proof", 1_800_000_000, None, &random).unwrap().bytes().is_empty());
    }

    #[test]
    fn an_unsafe_proof_or_version_builds_nothing() {
        let random = Random { sub: [0; 16], jti: [0; 16], di: [0; 16], did: [0; 16] };
        for proof in [&b""[..], b"quote\"in", b"back\\slash", b"sp ace"] {
            assert!(build(proof, 1, None, &random).is_err());
        }
        assert!(build(b"ok", 1, Some("13.0.5\""), &random).is_err());
        assert!(build(b"ok", 0, None, &random).is_err());
        assert!(build(&vec![b'a'; 4096], 1, Some("13.0.5"), &random).is_ok());
        assert!(build(&vec![b'a'; 4097], 1, None, &random).is_err());
    }
}
