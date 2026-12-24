//! Pando's account API as SSC uses it: the saved account session, and (later parts) the
//! account and game-proof requests and the native ID-token envelope.
//!
//! Written from fact documents only (PROTOCOL.md, ENVELOPE-FACTS.md); no code, structure or
//! comment of any GPL or AGPL Pando client is used.
use super::{invalid, Scratch};
use std::io;

/// Pando's production account origin.
pub(crate) const ORIGIN: &str = "pandoproject.net";

/// The first word of a saved session value; a new format gets a new word.
const SESSION_FORMAT: &[u8] = b"pando-session/1";
/// The shortest and longest access bearer taken.
const BEARER: std::ops::RangeInclusive<usize> = 16..=2048;

/// The saved Pando account session: only the format, the account origin it was issued by and
/// the account access bearer. No cookie, password, OAuth code or verifier, game proof or
/// account profile is ever part of it; the profile is fetched again with `/api/me`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Session<'a> {
    pub origin: &'a [u8],
    pub bearer: &'a [u8],
}

fn host(name: &[u8]) -> bool {
    (1..=253).contains(&name.len())
        && name.iter().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
        && !name.starts_with(b".") && !name.starts_with(b"-")
}

/// An access bearer as SSC accepts it: printable ASCII without spaces, bounded.
pub(crate) fn bearer(value: &[u8]) -> bool {
    BEARER.contains(&value.len()) && value.iter().all(u8::is_ascii_graphic)
}

impl<'a> Session<'a> {
    /// Reads a saved value. Anything else than exactly the three fields is invalid.
    pub(crate) fn parse(value: &'a [u8]) -> io::Result<Self> {
        let mut fields = value.split(|b| *b == b' ');
        let (Some(SESSION_FORMAT), Some(origin), Some(bearer_value), None) =
            (fields.next(), fields.next(), fields.next(), fields.next()) else { return Err(invalid()) };
        if !host(origin) || !bearer(bearer_value) { return Err(invalid()); }
        Ok(Self { origin, bearer: bearer_value })
    }

    /// The value to save.
    pub(crate) fn encode(&self) -> io::Result<Scratch> {
        if !host(self.origin) || !bearer(self.bearer) { return Err(invalid()); }
        Ok(Scratch::concat(&[SESSION_FORMAT, b" ", self.origin, b" ", self.bearer]))
    }
}

/// How long one sign-in attempt waits for the PC helper's import.
pub(crate) const IMPORT_LIMIT: std::time::Duration = std::time::Duration::from_secs(5 * 60);
/// The first field of the helper's import (`tools/pando-sign-in.py`).
const IMPORT_FORMAT: &[u8] = b"pando1";

/// One sign-in attempt on this seat: the PC helper signs in in the operator's browser (PKCE,
/// state check, loopback callback; all on the PC) and hands over `pando1:<code>:<bearer>`
/// through the LAN page or the emulator's handoff folder. `code` is this attempt's own random
/// code, shown to the operator (LAN address) or written for the helper (emulator file), so an
/// import made for another seat or attempt is not taken. One import is taken, within
/// `IMPORT_LIMIT`.
pub(crate) struct Import {
    code: [u8; 8],
    deadline: std::time::Instant,
    taken: bool,
}

impl Import {
    pub(crate) fn new(code: [u8; 8], now: std::time::Instant) -> Self {
        Self { code, deadline: now + IMPORT_LIMIT, taken: false }
    }

    pub(crate) fn code(&self) -> &[u8; 8] { &self.code }

    pub(crate) fn deadline(&self) -> std::time::Instant { self.deadline }

    /// Takes the import and returns the session value to save. A wrong code or a malformed
    /// import leaves the attempt open; once one import was taken, or after the deadline,
    /// nothing more is taken.
    pub(crate) fn take(&mut self, import: &[u8], now: std::time::Instant) -> io::Result<Scratch> {
        if self.taken { return Err(io::ErrorKind::AlreadyExists.into()); }
        if now >= self.deadline { return Err(io::ErrorKind::TimedOut.into()); }
        let mut fields = import.splitn(3, |b| *b == b':');
        let (Some(IMPORT_FORMAT), Some(code), Some(bearer_value)) = (fields.next(), fields.next(), fields.next())
            else { return Err(invalid()) };
        if !super::same_target(code, &self.code) || !bearer(bearer_value) { return Err(invalid()); }
        let value = Session { origin: ORIGIN.as_bytes(), bearer: bearer_value }.encode()?;
        self.taken = true;
        Ok(value)
    }
}

impl Drop for Import {
    fn drop(&mut self) { super::wipe(&mut self.code); }
}

/// SSBU's title id, as `POST /api/game-token` wants it: 16 lowercase hex characters.
pub(crate) const TITLE_ID: &str = "01006a800016e000";
/// The longest game proof and the longest lifetime taken.
const PROOF_LIMIT: usize = 4096;
const LIFETIME_LIMIT: u64 = 24 * 60 * 60;

/// `GET /api/me`: the account behind the saved bearer.
pub(crate) fn me_request(session: &Session) -> io::Result<Scratch> {
    let host = std::str::from_utf8(session.origin).map_err(|_| invalid())?;
    super::request_with_auth(host, "/api/me", None, Some((None, Some(session.bearer))))
}

/// `POST /api/game-token` for SSBU.
pub(crate) fn game_token_request(session: &Session) -> io::Result<Scratch> {
    let host = std::str::from_utf8(session.origin).map_err(|_| invalid())?;
    let body = Scratch::concat(&[br#"{"title_id":""#, TITLE_ID.as_bytes(), br#""}"#]);
    super::request_with_auth(host, "/api/game-token", Some(body.bytes()), Some((None, Some(session.bearer))))
}

/// What one account answer means for the session.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answer<T> {
    Ok(T),
    /// 400 or 401: the bearer is no longer usable; the saved session is cleared.
    SignedOut,
    /// Anything else (transport, server, malformed): the session stays, the visit does not open.
    Failed,
}

fn answer<T>(response: &io::Result<super::Response>, parse: impl FnOnce(&[u8]) -> io::Result<T>) -> Answer<T> {
    match response {
        Ok(r) if matches!(r.status, 400 | 401) => Answer::SignedOut,
        Ok(r) if r.status == 200 && r.json_content => parse(r.body.bytes()).map_or(Answer::Failed, Answer::Ok),
        _ => Answer::Failed,
    }
}

/// The answer to `/api/me`: a JSON object with a nonzero account number (`pid`, or `id`).
pub(crate) fn me_answer(response: &io::Result<super::Response>) -> Answer<()> {
    answer(response, |body| {
        let pid = match super::json::field(body, "pid")? { Some(pid) => pid, None => super::json::field(body, "id")?.ok_or_else(invalid)? };
        match pid.parse::<u64>() { Ok(n) if n != 0 => Ok(()), _ => Err(invalid()) }
    })
}

/// A game proof and its lifetime in seconds, as the issuer returned them.
pub(crate) struct Proof {
    pub token: Scratch,
    pub lifetime: u64,
}

impl std::fmt::Debug for Proof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "Proof({} s)", self.lifetime) }
}
impl PartialEq for Proof {
    fn eq(&self, other: &Self) -> bool { self.token.bytes() == other.token.bytes() && self.lifetime == other.lifetime }
}
impl Eq for Proof {}

/// A proof as the envelope may carry it: printable ASCII with no quote or backslash.
fn proof_text(value: &[u8]) -> bool {
    (1..=PROOF_LIMIT).contains(&value.len()) && value.iter().all(|b| b.is_ascii_graphic() && !matches!(b, b'"' | b'\\'))
}

/// The answer to `/api/game-token`: `token` and a positive `expires_in`.
pub(crate) fn game_token_answer(response: &io::Result<super::Response>) -> Answer<Proof> {
    answer(response, |body| {
        let token = super::json::string(super::json::field(body, "token")?.ok_or_else(invalid)?.as_bytes())?;
        let lifetime = super::json::field(body, "expires_in")?.ok_or_else(invalid)?.parse::<u64>().map_err(|_| invalid())?;
        if !proof_text(token.bytes()) || !(1..=LIFETIME_LIMIT).contains(&lifetime) { return Err(invalid()); }
        Ok(Proof { token, lifetime })
    })
}

/// When to fetch the next proof, in seconds after this one was issued: the lifetime less
/// 60 s, at least 30 s, and never after the proof itself expires.
pub(crate) fn renew_after(lifetime: u64) -> u64 { lifetime.saturating_sub(60).max(30).min(lifetime) }

/// The one published proof. Hooks take it only for the provider generation it was made for
/// and only before it expires; anything else fails closed.
pub(crate) struct Snapshot {
    pub generation: u64,
    /// Clock values in the caller's unit (seconds or ticks), issued and expiry.
    pub renew_at: u64,
    pub expires_at: u64,
    pub envelope: Scratch,
}

impl Snapshot {
    pub(crate) fn usable(&self, generation: u64, now: u64) -> Option<&[u8]> {
        (self.generation == generation && now < self.expires_at).then(|| self.envelope.bytes())
    }
    pub(crate) fn due(&self, now: u64) -> bool { now >= self.renew_at }
}

pub(crate) mod envelope;

#[cfg(test)]
mod tests;
