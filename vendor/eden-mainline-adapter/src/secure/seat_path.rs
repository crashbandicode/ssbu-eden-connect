//! Batch 2 (DESIGN-paths.md §2, §8 rows 1a/2a/2b/4b/4c, §11): the sealed framing of a seat's room
//! connection off its first tuple, shared by the seat and the creator. Game-independent: payloads
//! are opaque bytes.
//!
//! A sealed datagram: `MAGIC_DATA | path number (16) | sequence (8) | cookie (8)`, then the payload
//! under ChaCha20-Poly1305 with the direction's derived seat key, the whole header as associated
//! data. The first payload byte says data or echo. A new source first gets a stateless cookie (no
//! AEAD work, no state), then a challenge; only the sealed echo of that challenge from the new tuple
//! moves the path.
#![allow(dead_code)] // the seat side is wired with the products (FFI-CHANGES-paths.md rows 2, 5)

use std::net::SocketAddrV4;

use zeroize::Zeroize;

use super::session_state::SeatKeys;

pub(crate) const MAGIC_DATA: [u8; 4] = *b"SEA1";
pub(crate) const MAGIC_COOKIE: [u8; 4] = *b"SEC1";
pub(crate) const MAGIC_CHALLENGE: [u8; 4] = *b"SEH1";
pub(crate) const HEADER: usize = 4 + 16 + 8 + 8;
pub(crate) const TAG: usize = 16;
pub(crate) const KIND_DATA: u8 = 0;
pub(crate) const KIND_ECHO: u8 = 1;
pub(crate) const COOKIE_REPLY: usize = 4 + 16 + 8;
pub(crate) const CHALLENGE_REPLY: usize = 4 + 16 + 16;
/// A sealed echo on the wire: header, kind, the 16-byte challenge, tag. The only length opened from
/// a source that is not the path's tuple.
pub(crate) const ECHO_LEN: usize = HEADER + 1 + 16 + TAG;
/// The existing stateless cookie's time slot (host.rs `COOKIE_SLOT_MS`): this one and the last.
const SLOT_MS: u64 = super::host::COOKIE_SLOT_MS;

/// A parsed frame; nothing is authenticated yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Frame {
    Data { nonce: [u8; 16], sequence: u64, cookie: [u8; 8] },
    Cookie { nonce: [u8; 16], cookie: [u8; 8] },
    Challenge { nonce: [u8; 16], challenge: [u8; 16] },
}

pub(crate) fn parse(wire: &[u8]) -> Option<Frame> {
    let magic: [u8; 4] = wire.get(..4)?.try_into().ok()?;
    let nonce: [u8; 16] = wire.get(4..20)?.try_into().ok()?;
    match magic {
        MAGIC_DATA if wire.len() > HEADER + TAG => Some(Frame::Data {
            nonce,
            sequence: u64::from_be_bytes(wire[20..28].try_into().ok()?),
            cookie: wire[28..36].try_into().ok()?,
        }),
        MAGIC_COOKIE if wire.len() == COOKIE_REPLY => Some(Frame::Cookie { nonce, cookie: wire[20..28].try_into().ok()? }),
        MAGIC_CHALLENGE if wire.len() == CHALLENGE_REPLY => {
            Some(Frame::Challenge { nonce, challenge: wire[20..36].try_into().ok()? })
        }
        _ => None,
    }
}

fn mac(key: &[u8; 32], parts: &[&[u8]]) -> [u8; 32] {
    use hmac::{Hmac, KeyInit, Mac};
    let mut mac = <Hmac<sha2::Sha256> as KeyInit>::new_from_slice(key).expect("HMAC accepts any key size");
    for part in parts {
        mac.update(part);
    }
    mac.finalize().into_bytes().into()
}

/// The seat's path number for its `generation`th direct path: random-looking to anyone without the
/// seat keys, never derivable from public ids (§8 row 4c), the same at both ends.
pub(crate) fn path_nonce(keys: &SeatKeys, generation: u32) -> Option<[u8; 16]> {
    let full = mac(keys.path()?, &[b"direct path", &generation.to_be_bytes()]);
    full[..16].try_into().ok()
}

fn address(source: SocketAddrV4) -> [u8; 6] {
    let mut out = [0; 6];
    out[..4].copy_from_slice(&source.ip().octets());
    out[4..].copy_from_slice(&source.port().to_be_bytes());
    out
}

fn slot(now: u64) -> u64 {
    now / SLOT_MS
}

/// The stateless cookie proving `source` receives at its address (§8 rows 4b/4c, §11.6).
pub(crate) fn cookie(keys: &SeatKeys, source: SocketAddrV4, nonce: &[u8; 16], slot: u64) -> Option<[u8; 8]> {
    let full = mac(keys.path()?, &[b"cookie", &address(source), nonce, &slot.to_be_bytes()]);
    full[..8].try_into().ok()
}

/// Whether `value` is this slot's or the last slot's cookie for `source`.
pub(crate) fn cookie_valid(keys: &SeatKeys, source: SocketAddrV4, nonce: &[u8; 16], now: u64, value: [u8; 8]) -> bool {
    use subtle::ConstantTimeEq;
    let now = slot(now);
    [now, now.saturating_sub(1)].iter().any(|&at| {
        cookie(keys, source, nonce, at).is_some_and(|expected| bool::from(expected.ct_eq(&value)))
    })
}

/// The challenge for `source` (stateless); the seat echoes it sealed.
pub(crate) fn challenge(keys: &SeatKeys, source: SocketAddrV4, nonce: &[u8; 16], slot: u64) -> Option<[u8; 16]> {
    let full = mac(keys.path()?, &[b"challenge", &address(source), nonce, &slot.to_be_bytes()]);
    full[..16].try_into().ok()
}

pub(crate) fn challenge_valid(keys: &SeatKeys, source: SocketAddrV4, nonce: &[u8; 16], now: u64, value: &[u8]) -> bool {
    use subtle::ConstantTimeEq;
    let now = slot(now);
    [now, now.saturating_sub(1)].iter().any(|&at| {
        challenge(keys, source, nonce, at).is_some_and(|expected| bool::from(expected[..].ct_eq(value)))
    })
}

pub(crate) fn write_cookie(nonce: &[u8; 16], cookie: [u8; 8], out: &mut [u8]) -> Option<usize> {
    let out = out.get_mut(..COOKIE_REPLY)?;
    out[..4].copy_from_slice(&MAGIC_COOKIE);
    out[4..20].copy_from_slice(nonce);
    out[20..28].copy_from_slice(&cookie);
    Some(COOKIE_REPLY)
}

pub(crate) fn write_challenge(nonce: &[u8; 16], challenge: [u8; 16], out: &mut [u8]) -> Option<usize> {
    let out = out.get_mut(..CHALLENGE_REPLY)?;
    out[..4].copy_from_slice(&MAGIC_CHALLENGE);
    out[4..20].copy_from_slice(nonce);
    out[20..36].copy_from_slice(&challenge);
    Some(CHALLENGE_REPLY)
}

fn aead_nonce(sequence: u64) -> chacha20poly1305::Nonce {
    let mut nonce = chacha20poly1305::Nonce::default();
    nonce[4..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}

/// Seal `kind` + `payload` under `key`; the length written.
pub(crate) fn seal(
    key: &[u8; 32], (nonce, sequence, cookie): (&[u8; 16], u64, [u8; 8]), kind: u8, payload: &[u8], out: &mut [u8],
) -> Option<usize> {
    use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit};
    let len = HEADER + 1 + payload.len() + TAG;
    let wire = out.get_mut(..len)?;
    wire[..4].copy_from_slice(&MAGIC_DATA);
    wire[4..20].copy_from_slice(nonce);
    wire[20..28].copy_from_slice(&sequence.to_be_bytes());
    wire[28..36].copy_from_slice(&cookie);
    wire[HEADER] = kind;
    wire[HEADER + 1..len - TAG].copy_from_slice(payload);
    let (associated, rest) = wire.split_at_mut(HEADER);
    let (plain, tag) = rest.split_at_mut(rest.len() - TAG);
    let value = ChaCha20Poly1305::new(key.into())
        .encrypt_inout_detached(&aead_nonce(sequence), associated, plain.into())
        .ok()?;
    tag.copy_from_slice(&value);
    Some(len)
}

/// Open a data frame under `key` into `out`: its kind and the payload length. Nothing is kept on
/// failure.
pub(crate) fn open(key: &[u8; 32], wire: &[u8], out: &mut [u8]) -> Option<(u8, usize)> {
    use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Tag};
    let Frame::Data { sequence, .. } = parse(wire)? else { return None };
    #[cfg(test)]
    OPENS.with(|opens| opens.set(opens.get() + 1));
    let (associated, rest) = wire.split_at(HEADER);
    let (sealed, tag) = rest.split_at(rest.len() - TAG);
    let mut plain = vec![0; sealed.len()];
    plain.copy_from_slice(sealed);
    if ChaCha20Poly1305::new(key.into())
        .decrypt_inout_detached(&aead_nonce(sequence), associated, plain.as_mut_slice().into(), &Tag::try_from(tag).ok()?)
        .is_err()
    {
        plain.zeroize();
        return None;
    }
    let kind = plain[0];
    let body = &plain[1..];
    let len = body.len();
    out.get_mut(..len)?.copy_from_slice(body);
    plain.zeroize();
    Some((kind, len))
}

#[cfg(test)]
thread_local! {
    /// AEAD opens on this thread (tests only: the cost the length rule bounds).
    pub(crate) static OPENS: std::cell::Cell<u64> = const { std::cell::Cell::new(0) };
}

/// §12: the hop root both ends derive for a rebound scope: from the seat's own hop key, the new
/// scope's route nonce and the resume proof's counter. Used in place of a join's exporter:
/// `scope.guest_hop_key(&root)`.
pub(crate) fn resume_hop_root(keys: &SeatKeys, route: &[u8; 16], counter: u64) -> Option<zeroize::Zeroizing<[u8; 32]>> {
    Some(zeroize::Zeroizing::new(mac(keys.hop()?, &[b"resume hop", route, &counter.to_be_bytes()])))
}

/// §12: the inner (end-to-end) root of a seat that has no join tunnel (a direct seat moving to a
/// member or volunteer lane): derived from the seat's own hop key, the same at both ends.
pub(crate) fn seat_inner_root(keys: &SeatKeys) -> Option<zeroize::Zeroizing<[u8; 32]>> {
    Some(zeroize::Zeroizing::new(mac(keys.hop()?, &[b"seat inner"])))
}

pub(crate) const MAGIC_RESUME: [u8; 4] = *b"SER1";
pub(crate) const RESUME_LEN: usize = 4 + 16 + 8 + 8 + 16;

/// What a resume proof binds besides the seat (§4a, §8 row 1e): the volunteer ticket's serial, the
/// outside route nonce it came over, and the roster generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct ResumeBinding {
    pub(crate) ticket: u64,
    pub(crate) route: [u8; 16],
    pub(crate) roster_generation: u64,
}

fn resume_tag(keys: &SeatKeys, nonce: &[u8; 16], counter: u64, binding: ResumeBinding) -> Option<[u8; 16]> {
    let full = mac(keys.resume()?, &[
        &MAGIC_RESUME, nonce, &counter.to_be_bytes(), &binding.ticket.to_be_bytes(), &binding.route,
        &binding.roster_generation.to_be_bytes(),
    ]);
    full[..16].try_into().ok()
}

/// The seat's resume proof (§4a): `MAGIC_RESUME | path number | counter | roster generation | tag`.
/// Never an admission: it only proves the session key for a held seat.
pub(crate) fn write_resume(keys: &SeatKeys, nonce: &[u8; 16], counter: u64, binding: ResumeBinding, out: &mut [u8]) -> Option<usize> {
    let tag = resume_tag(keys, nonce, counter, binding)?;
    let out = out.get_mut(..RESUME_LEN)?;
    out[..4].copy_from_slice(&MAGIC_RESUME);
    out[4..20].copy_from_slice(nonce);
    out[20..28].copy_from_slice(&counter.to_be_bytes());
    out[28..36].copy_from_slice(&binding.roster_generation.to_be_bytes());
    out[36..52].copy_from_slice(&tag);
    Some(RESUME_LEN)
}

/// A resume proof's path number and counter, unauthenticated.
pub(crate) fn parse_resume(proof: &[u8]) -> Option<([u8; 16], u64, u64)> {
    (proof.len() == RESUME_LEN && proof[..4] == MAGIC_RESUME).then_some(())?;
    Some((proof[4..20].try_into().ok()?, u64::from_be_bytes(proof[20..28].try_into().ok()?),
        u64::from_be_bytes(proof[28..36].try_into().ok()?)))
}

/// Whether `proof` carries the right tag for `binding` under these keys.
pub(crate) fn resume_valid(keys: &SeatKeys, proof: &[u8], binding: ResumeBinding) -> bool {
    use subtle::ConstantTimeEq;
    let Some((nonce, counter, generation)) = parse_resume(proof) else { return false };
    generation == binding.roster_generation
        && resume_tag(keys, &nonce, counter, binding).is_some_and(|tag| bool::from(tag[..].ct_eq(&proof[36..52])))
}

pub(crate) const MAGIC_GRANT: [u8; 4] = *b"SEG1";
/// `MAGIC_GRANT | counter` before the sealed payload and its tag.
pub(crate) const GRANT_HEADER: usize = 4 + 8;

/// §12 "the grant back" (§8 1f): the one-time key for the grant answering the proof with `counter`
/// over `lane` (its ticket or nomination and route nonce). Derived from the resume key, which itself
/// only makes the proof's tag; one key per counter and lane, so the AEAD nonce can be fixed.
fn grant_key(keys: &SeatKeys, counter: u64, lane: (u64, [u8; 16])) -> Option<zeroize::Zeroizing<[u8; 32]>> {
    Some(zeroize::Zeroizing::new(mac(keys.resume()?, &[b"resume grant", &counter.to_be_bytes(), &lane.0.to_be_bytes(), &lane.1])))
}

/// The creator's grant for a resumed seat: `payload` (the lane's new scope) sealed under the
/// one-time key of that proof. The same proof gets the same bytes again (a repeated proof, §12).
pub(crate) fn write_resume_grant(keys: &SeatKeys, counter: u64, lane: (u64, [u8; 16]), payload: &[u8], out: &mut [u8]) -> Option<usize> {
    use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit};
    let key = grant_key(keys, counter, lane)?;
    let len = GRANT_HEADER + payload.len() + TAG;
    let wire = out.get_mut(..len)?;
    wire[..4].copy_from_slice(&MAGIC_GRANT);
    wire[4..12].copy_from_slice(&counter.to_be_bytes());
    wire[GRANT_HEADER..len - TAG].copy_from_slice(payload);
    let (associated, rest) = wire.split_at_mut(GRANT_HEADER);
    let (plain, tag) = rest.split_at_mut(rest.len() - TAG);
    let value = ChaCha20Poly1305::new((&*key).into())
        .encrypt_inout_detached(&chacha20poly1305::Nonce::default(), associated, plain.into())
        .ok()?;
    tag.copy_from_slice(&value);
    Some(len)
}

/// The seat opens a grant only for a counter of its own candidate set and that candidate's lane;
/// the payload length. Nothing is kept on failure.
pub(crate) fn open_resume_grant(keys: &SeatKeys, counter: u64, lane: (u64, [u8; 16]), wire: &[u8], out: &mut [u8]) -> Option<usize> {
    use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Tag};
    (wire.len() >= GRANT_HEADER + TAG && wire[..4] == MAGIC_GRANT && wire[4..12] == counter.to_be_bytes()).then_some(())?;
    let key = grant_key(keys, counter, lane)?;
    let (associated, rest) = wire.split_at(GRANT_HEADER);
    let (sealed, tag) = rest.split_at(rest.len() - TAG);
    let mut plain = zeroize::Zeroizing::new(sealed.to_vec());
    ChaCha20Poly1305::new((&*key).into())
        .decrypt_inout_detached(&chacha20poly1305::Nonce::default(), associated, plain.as_mut_slice().into(), &Tag::try_from(tag).ok()?)
        .ok()?;
    out.get_mut(..plain.len())?.copy_from_slice(&plain);
    Some(plain.len())
}

/// Sources the per-source credit table tracks (§8 rows 4b/4c, §11.6: fixed size; the oldest
/// entry gives way).
const SOURCES: usize = 16;
/// The credit per source: the existing Hello pacing (host.rs `HELLO_INTERVAL_MS`, `HELLO_BURST`),
/// but counted per source, never from the join credit.
const SOURCE_INTERVAL_MS: u64 = super::host::HELLO_INTERVAL_MS;
const SOURCE_BURST: u64 = super::host::HELLO_BURST;

/// §11.6: AEAD work for a new source is paid from that source's own credit, after its cookie
/// proved its address. A flood from one source cannot starve another.
pub(crate) struct SourceCredit {
    entries: [Option<(SocketAddrV4, u64, u64)>; SOURCES],
}

impl Default for SourceCredit {
    fn default() -> Self {
        Self { entries: [None; SOURCES] }
    }
}

impl SourceCredit {
    /// Spend one unit of `source`'s credit at `now`; false when it has none left.
    pub(crate) fn take(&mut self, source: SocketAddrV4, now: u64) -> bool {
        let index = match self.entries.iter().position(|entry| entry.is_some_and(|(at, _, _)| at == source)) {
            Some(index) => index,
            None => {
                let free = self.entries.iter().position(Option::is_none).unwrap_or_else(|| {
                    // The least recently refilled source gives way.
                    self.entries.iter().enumerate()
                        .min_by_key(|(_, entry)| entry.map_or(0, |(_, _, last)| last))
                        .map_or(0, |(index, _)| index)
                });
                self.entries[free] = Some((source, SOURCE_BURST, now));
                free
            }
        };
        let Some((_, credit, last)) = &mut self.entries[index] else { return false };
        *credit = SOURCE_BURST.min(credit.saturating_add(now.saturating_sub(*last)));
        *last = now;
        if *credit < SOURCE_INTERVAL_MS {
            return false;
        }
        *credit -= SOURCE_INTERVAL_MS;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn a_flooding_source_spends_only_its_own_credit() {
        let mut credit = SourceCredit::default();
        let flood = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 9), 9);
        let player = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 1);
        let burst = (SOURCE_BURST / SOURCE_INTERVAL_MS) as usize;
        assert_eq!((0..burst + 10).filter(|_| credit.take(flood, 1_000)).count(), burst, "a burst, then nothing");
        assert!(credit.take(player, 1_000), "another source keeps its own credit");
        assert!(credit.take(flood, 1_000 + SOURCE_INTERVAL_MS), "the flood's credit refills at the Hello pace");
        for i in 0..SOURCES as u16 * 2 {
            credit.take(SocketAddrV4::new(Ipv4Addr::new(10, 1, 0, 0), i), 2_000 + u64::from(i));
        }
        assert!(credit.take(player, 3_000), "a fixed-size table: an evicted source starts with a fresh burst");
    }

    #[test]
    fn a_sealed_frame_opens_only_under_its_key_and_header() {
        let keys = SeatKeys::derive(&[3; 32], &[1; 16], &[2; 16]);
        let nonce = path_nonce(&keys, 0).unwrap();
        assert_ne!(nonce, path_nonce(&keys, 1).unwrap(), "one number per path generation");
        let mut wire = [0; 256];
        let len = seal(keys.to_creator().unwrap(), (&nonce, 7, [9; 8]), KIND_DATA, b"copy", &mut wire).unwrap();
        let mut out = [0; 64];
        assert_eq!(open(keys.to_creator().unwrap(), &wire[..len], &mut out), Some((KIND_DATA, 4)));
        assert_eq!(&out[..4], b"copy");
        assert_eq!(open(keys.to_seat().unwrap(), &wire[..len], &mut out), None, "the other direction's key");
        let echo = seal(keys.to_creator().unwrap(), (&nonce, 8, [9; 8]), KIND_ECHO, &[7; 16], &mut [0; 256]).unwrap();
        assert_eq!(echo, ECHO_LEN, "the one length opened from a new source");
        wire[30] ^= 1;
        assert_eq!(open(keys.to_creator().unwrap(), &wire[..len], &mut out), None, "the header is authenticated");
    }

    #[test]
    fn cookies_and_challenges_bind_the_address_and_the_slot() {
        let keys = SeatKeys::derive(&[3; 32], &[1; 16], &[2; 16]);
        let nonce = [4; 16];
        let a = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 5_000);
        let b = SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 1), 5_001);
        let value = cookie(&keys, a, &nonce, slot(12_000)).unwrap();
        assert!(cookie_valid(&keys, a, &nonce, 12_000, value));
        assert!(cookie_valid(&keys, a, &nonce, 12_000 + SLOT_MS, value), "the last slot still counts");
        assert!(!cookie_valid(&keys, a, &nonce, 12_000 + 2 * SLOT_MS, value), "older slots do not");
        assert!(!cookie_valid(&keys, b, &nonce, 12_000, value), "bound to the address");
        let challenge = challenge(&keys, a, &nonce, slot(12_000)).unwrap();
        assert!(challenge_valid(&keys, a, &nonce, 12_000, &challenge));
        assert!(!challenge_valid(&keys, b, &nonce, 12_000, &challenge));
        let mut out = [0; 64];
        let len = write_cookie(&nonce, value, &mut out).unwrap();
        assert_eq!(parse(&out[..len]), Some(Frame::Cookie { nonce, cookie: value }));
    }

    /// §12 the grant back: sealed under a one-time key of that proof's counter and lane. Only the seat
    /// (same keys) opens it, only for that counter and lane; the same proof gets the same bytes again.
    #[test]
    fn a_resume_grant_opens_only_for_its_counter_and_lane() {
        let keys = SeatKeys::derive(&[3; 32], &[1; 16], &[2; 16]);
        let other = SeatKeys::derive(&[4; 32], &[1; 16], &[2; 16]);
        let lane = (9, [7; 16]);
        let scope = b"the lane's new scope";
        let (mut wire, mut again, mut out) = ([0; 128], [0; 128], [0; 128]);
        let len = write_resume_grant(&keys, 5, lane, scope, &mut wire).unwrap();
        assert_eq!(write_resume_grant(&keys, 5, lane, scope, &mut again), Some(len));
        assert_eq!(wire[..len], again[..len], "a repeated proof gets the same grant");
        assert_eq!(open_resume_grant(&keys, 5, lane, &wire[..len], &mut out), Some(scope.len()));
        assert_eq!(&out[..scope.len()], scope);
        assert_eq!(open_resume_grant(&keys, 4, lane, &wire[..len], &mut out), None, "another counter");
        assert_eq!(open_resume_grant(&keys, 5, (8, [7; 16]), &wire[..len], &mut out), None, "another lane");
        assert_eq!(open_resume_grant(&other, 5, lane, &wire[..len], &mut out), None, "another seat");
        let mut forged = wire;
        forged[GRANT_HEADER] ^= 1;
        assert_eq!(open_resume_grant(&keys, 5, lane, &forged[..len], &mut out), None, "authenticated");
    }
}
