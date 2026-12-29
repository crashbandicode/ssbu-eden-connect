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
const SESSION_FORMAT: &[u8] = b"pando-session/2";
/// The shortest and longest access bearer taken.
const BEARER: std::ops::RangeInclusive<usize> = 16..=2048;

/// The saved Pando account session: only the format, the account origin it was issued by, the
/// seat's device id the bearer was issued to (binding metadata, not secret) and the account
/// access bearer. No cookie, password, OAuth code or verifier, game proof or
/// account profile is ever part of it; the profile is fetched again with `/api/me`.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Session<'a> {
    pub origin: &'a [u8],
    pub device: &'a [u8],
    pub bearer: &'a [u8],
}

impl std::fmt::Debug for Session<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Session([redacted])")
    }
}

/// SSC's own client name for Pando's API (`Accept` + `User-Agent` on every account request).
pub(crate) const USER_AGENT: &str = concat!("SmashSwitchConnect/", env!("CARGO_PKG_VERSION"));

/// A seat's device id: 32 lowercase hex characters.
pub(crate) fn device_id(value: &[u8]) -> bool {
    value.len() == 32 && value.iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b))
}

/// A new device id from 16 random bytes; the seat makes it once and keeps it.
pub(crate) fn new_device_id(random: &[u8; 16]) -> [u8; 32] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = [0; 32];
    for (pair, byte) in out.as_chunks_mut::<2>().0.iter_mut().zip(random) {
        *pair = [HEX[usize::from(byte >> 4)], HEX[usize::from(byte & 15)]];
    }
    out
}

/// An access bearer as SSC accepts it: printable ASCII without spaces, bounded.
pub(crate) fn bearer(value: &[u8]) -> bool {
    BEARER.contains(&value.len()) && value.iter().all(u8::is_ascii_graphic)
}

impl<'a> Session<'a> {
    // The recorded origin verifies the binding. It never selects a destination.
    fn account_host(&self) -> io::Result<&'static str> {
        if self.origin != ORIGIN.as_bytes() || !device_id(self.device) || !bearer(self.bearer) {
            return Err(invalid());
        }
        Ok(ORIGIN)
    }

    /// Reads a saved value. Anything else than exactly the four fields is invalid.
    pub(crate) fn parse(value: &'a [u8]) -> io::Result<Self> {
        let mut fields = value.split(|b| *b == b' ');
        let (Some(SESSION_FORMAT), Some(origin), Some(device), Some(bearer_value), None) =
            (fields.next(), fields.next(), fields.next(), fields.next(), fields.next()) else { return Err(invalid()) };
        let session = Self { origin, device, bearer: bearer_value };
        session.account_host()?;
        Ok(session)
    }

    /// The value to save.
    pub(crate) fn encode(&self) -> io::Result<Scratch> {
        self.account_host()?;
        Ok(Scratch::concat(&[SESSION_FORMAT, b" ", self.origin, b" ", self.device, b" ", self.bearer]))
    }
}

/// How long one sign-in attempt waits for the PC helper's import.
pub(crate) const IMPORT_LIMIT: std::time::Duration = std::time::Duration::from_secs(5 * 60);
/// The first field of the helper's import (`tools/pando_sign_in.py`).
const IMPORT_FORMAT: &[u8] = b"pando1";

/// One sign-in attempt on this seat: the PC helper signs in in the operator's browser (PKCE,
/// state check, loopback callback; all on the PC) and hands over `pando1:<code>:<bearer>`
/// through the LAN page or the emulator's handoff folder. `code` is this attempt's own random
/// code, shown to the operator (LAN address) or written for the helper (emulator file), so an
/// import made for another seat or attempt is not taken. One import is taken, within
/// `IMPORT_LIMIT`. The seat's device id goes to the helper with the code (emulator file, or the
/// LAN page) and is saved with the session it was used for.
pub(crate) struct Import {
    code: [u8; 8],
    device: [u8; 32],
    deadline: std::time::Instant,
    taken: bool,
}

impl Import {
    pub(crate) fn new(code: [u8; 8], device: [u8; 32], now: std::time::Instant) -> Self {
        Self { code, device, deadline: now + IMPORT_LIMIT, taken: false }
    }

    pub(crate) fn code(&self) -> &[u8; 8] { &self.code }

    pub(crate) fn device(&self) -> &[u8; 32] { &self.device }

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
        let value = Session { origin: ORIGIN.as_bytes(), device: &self.device, bearer: bearer_value }.encode()?;
        self.taken = true;
        Ok(value)
    }
}

impl Drop for Import {
    fn drop(&mut self) { super::wipe(&mut self.code); }
}

/// Random bytes one phone sign-in takes: 48 for the PKCE verifier, 24 for the state.
pub(crate) const SIGN_IN_RANDOM: usize = 72;

/// RED STUB (replaced by the implementation commit).
pub(crate) fn challenge(_verifier: &[u8]) -> [u8; 43] { [0; 43] }

/// RED STUB (replaced by the implementation commit).
pub(crate) enum Returned { Code(Scratch), Denied }

/// RED STUB (replaced by the implementation commit).
pub(crate) struct SignIn { deadline: std::time::Instant }

impl SignIn {
    pub(crate) fn new(random: &mut [u8; SIGN_IN_RANDOM], _port: u16, now: std::time::Instant) -> io::Result<Self> {
        super::wipe(random);
        Ok(Self { deadline: now })
    }
    pub(crate) fn deadline(&self) -> std::time::Instant { self.deadline }
    pub(crate) fn link(&self) -> Scratch { Scratch::concat(&[]) }
    pub(crate) fn take(&mut self, _pasted: &[u8], _now: std::time::Instant) -> io::Result<Returned> { Err(invalid()) }
    pub(crate) fn token_request(&self, _code: &Scratch, _device: &[u8; 32]) -> io::Result<Scratch> { Err(invalid()) }
}

/// RED STUB (replaced by the implementation commit).
pub(crate) fn token_answer(_response: &io::Result<super::Response>) -> io::Result<Scratch> { Err(invalid()) }

/// SSBU's title id, as `POST /api/game-token` wants it: 16 lowercase hex characters.
pub(crate) const TITLE_ID: &str = "01006a800016e000";
/// The longest game proof and the longest lifetime taken.
const PROOF_LIMIT: usize = 4096;
const LIFETIME_LIMIT: u64 = 24 * 60 * 60;

/// `GET /api/me`: the account behind the saved bearer.
pub(crate) fn me_request(session: &Session) -> io::Result<Scratch> {
    let host = session.account_host()?;
    super::request_with_auth(host, "/api/me", None, Some((None, Some(session.bearer))), Some(USER_AGENT))
}

/// `POST /api/game-token` for SSBU.
pub(crate) fn game_token_request(session: &Session) -> io::Result<Scratch> {
    let host = session.account_host()?;
    let body = Scratch::concat(&[br#"{"title_id":""#, TITLE_ID.as_bytes(), br#""}"#]);
    super::request_with_auth(host, "/api/game-token", Some(body.bytes()), Some((None, Some(session.bearer))), Some(USER_AGENT))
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

/// The answer to `/api/me`: the nonzero account number `account.pid`, the account id the
/// native login carries (never logged), and `account.country` when it is two ASCII letters
/// (uppercased); any other country is None.
pub(crate) fn me_answer(response: &io::Result<super::Response>) -> Answer<(u64, Option<[u8; 2]>)> {
    answer(response, |body| {
        let account = super::json::field(body, "account")?.ok_or_else(invalid)?;
        let pid = super::json::field(account.as_bytes(), "pid")?.ok_or_else(invalid)?;
        let pid = match pid.parse::<u64>() { Ok(n) if n != 0 => n, _ => return Err(invalid()) };
        let country = super::json::field(account.as_bytes(), "country")?
            .and_then(|value| super::json::string(value.as_bytes()).ok())
            .and_then(|code| country_code(code.bytes()));
        Ok((pid, country))
    })
}

/// Two ASCII letters, uppercased; anything else is None.
fn country_code(code: &[u8]) -> Option<[u8; 2]> {
    match code {
        [a, b] if a.is_ascii_alphabetic() && b.is_ascii_alphabetic() => Some([a.to_ascii_uppercase(), b.to_ascii_uppercase()]),
        _ => None,
    }
}

/// `GET /api/online-status`: whether the account may play online now.
pub(crate) fn online_status_request(session: &Session) -> io::Result<Scratch> {
    let host = session.account_host()?;
    super::request_with_auth(host, "/api/online-status", None, Some((None, Some(session.bearer))), Some(USER_AGENT))
}

/// Why the service does not let the account online, as a class only. The service's own
/// `message` text is never kept or logged; the row shows SSC's text for the class.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Barred {
    Disabled,
    EmailUnverified,
    Other,
}

impl Barred {
    fn of(code: Option<&str>, email_verified: Option<&str>) -> Self {
        let code = code.and_then(|c| super::json::string(c.as_bytes()).ok());
        match code.as_ref().map(Scratch::bytes) {
            Some(b"account_disabled" | b"account_banned" | b"account_suspended") => Self::Disabled,
            Some(b"email_unverified" | b"email_not_verified") => Self::EmailUnverified,
            _ if email_verified == Some("false") => Self::EmailUnverified,
            _ => Self::Other,
        }
    }
    /// The class's log word (no service text).
    // restriction: PANDO-ACCOUNT
    pub(crate) fn word(self) -> &'static str {
        match self { Self::Disabled => "disabled", Self::EmailUnverified => "email", Self::Other => "other" }
    }
}

/// The answer to `/api/online-status`: `Ok(None)` = allowed, `Ok(Some(class))` = not allowed
/// (`allow` false, or HTTP 403 with an `error` code).
pub(crate) fn online_status_answer(response: &io::Result<super::Response>) -> Answer<Option<Barred>> {
    if let Ok(r) = response {
        if r.status == 403 {
            let code = r.json_content.then(|| super::json::field(r.body.bytes(), "error").ok().flatten()).flatten();
            return Answer::Ok(Some(Barred::of(code, None)));
        }
    }
    answer(response, |body| {
        match super::json::field(body, "allow")?.ok_or_else(invalid)? {
            "true" => Ok(None),
            "false" => Ok(Some(Barred::of(super::json::field(body, "reason")?, super::json::field(body, "email_verified")?))),
            _ => Err(invalid()),
        }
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

pub(crate) mod counts;
pub(crate) mod envelope;
pub(crate) mod live;
pub(crate) mod presence;

#[cfg(test)]
mod tests;
