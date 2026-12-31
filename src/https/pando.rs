//! Pando's account API as SSC uses it: the saved account session, and (later parts) the
//! account and game-proof requests and the native ID-token envelope.
//!
//! Written from fact documents only (PROTOCOL.md, ENVELOPE-FACTS.md); no code, structure or
//! comment of any GPL or AGPL Pando client is used.
use super::{invalid, Scratch};
use crate::service_notice::Notice;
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

/// Pando's public desktop OAuth client id, registered for a loopback redirect (PROTOCOL.md
/// "Authorize", AUTH-LIVE-TEST.md "oauth client").
pub(crate) const CLIENT_ID: &str = "oe_q7Lm2Vx9Tc4R";
/// The device name the exchange gives the seat, form-encoded ("Smash Switch Connect").
const DEVICE_NAME_FORM: &str = "Smash+Switch+Connect";
const FORM_TYPE: &str = "application/x-www-form-urlencoded";
/// One sign-in attempt's time limit: the same as OpenSmash's (`login::Login::begin`).
pub(crate) const SIGN_IN_LIMIT: std::time::Duration = std::time::Duration::from_secs(600);
/// Random bytes one phone sign-in takes: 48 for the PKCE verifier, 24 for the state.
pub(crate) const SIGN_IN_RANDOM: usize = 72;
/// The longest authorization code taken (Pando's are 43 characters).
const CODE_LIMIT: usize = 512;

/// base64url without padding of exactly `N` characters' worth of input.
fn base64url<const N: usize>(input: &[u8]) -> [u8; N] {
    let mut text = Scratch::new(N);
    envelope::base64url(&mut text, input);
    let mut out = [0; N];
    out.copy_from_slice(text.bytes());
    out
}

/// The PKCE S256 challenge of `verifier`: base64url(SHA-256(verifier)).
pub(crate) fn challenge(verifier: &[u8]) -> [u8; 43] {
    let mut digest = super::store::digest(verifier);
    let out = base64url(&digest);
    super::wipe(&mut digest);
    out
}

/// An authorization code as SSC takes it: bounded, URL-unreserved characters only, so it is
/// form-encoded as it stands.
fn code_text(value: &[u8]) -> bool {
    (1..=CODE_LIMIT).contains(&value.len())
        && value.iter().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~'))
}

/// What one pasted return address said.
pub(crate) enum Returned {
    /// The authorization code to exchange.
    Code(Scratch),
    /// Pando answered with an error (for example `access_denied`): the attempt ends.
    Denied,
}

/// One phone sign-in on this seat, as Pando's own desktop sign-in does it (PKCE S256, state,
/// a loopback redirect on a dynamic port), except that nothing listens on the loopback: the
/// player pastes the address the phone lands on into the console's LAN page. One answer is
/// taken, within `SIGN_IN_LIMIT`. Verifier and state are wiped when the attempt is dropped.
pub(crate) struct SignIn {
    verifier: [u8; 64],
    state: [u8; 32],
    port: u16,
    deadline: std::time::Instant,
    taken: bool,
}

impl Drop for SignIn {
    fn drop(&mut self) {
        super::wipe(&mut self.verifier);
        super::wipe(&mut self.state);
    }
}

impl SignIn {
    /// A new attempt from fresh random bytes, which are wiped. `port` is the redirect's
    /// dynamic port (49152..=65535).
    pub(crate) fn new(random: &mut [u8; SIGN_IN_RANDOM], port: u16, now: std::time::Instant) -> io::Result<Self> {
        let sign_in = (port >= 49152).then(|| Self {
            verifier: base64url(&random[..48]),
            state: base64url(&random[48..]),
            port,
            deadline: now + SIGN_IN_LIMIT,
            taken: false,
        });
        super::wipe(random);
        sign_in.ok_or_else(invalid)
    }

    pub(crate) fn deadline(&self) -> std::time::Instant { self.deadline }

    /// The redirect's port; the console's LAN page uses the same one.
    pub(crate) fn port(&self) -> u16 { self.port }

    fn redirect_uri(&self) -> String { format!("http://127.0.0.1:{}/callback", self.port) }

    /// The `redirect_uri` value, percent-encoded for a query or a form.
    fn redirect_encoded(&self) -> String { format!("http%3A%2F%2F127.0.0.1%3A{}%2Fcallback", self.port) }

    /// Pando's connect page for this attempt: the page's **Sign in** link.
    pub(crate) fn link(&self) -> Scratch {
        let redirect = self.redirect_encoded();
        Scratch::concat(&[
            b"https://", ORIGIN.as_bytes(), b"/connect?client_id=", CLIENT_ID.as_bytes(),
            b"&redirect_uri=", redirect.as_bytes(),
            b"&state=", &self.state,
            b"&code_challenge=", &challenge(&self.verifier),
            b"&code_challenge_method=S256",
        ])
    }

    /// Checks one pasted return address: exactly this attempt's scheme, host, port and path,
    /// no fragment, the state (constant time), and either one bounded `code` or one `error`.
    /// Each of these keys at most once; other parameters are ignored (RFC 6749 4.1.2). A wrong
    /// paste is `InvalidData` and leaves the attempt open; once an answer was taken, or after
    /// the deadline, nothing more is taken.
    pub(crate) fn take(&mut self, pasted: &[u8], now: std::time::Instant) -> io::Result<Returned> {
        if self.taken { return Err(io::ErrorKind::AlreadyExists.into()); }
        if now >= self.deadline { return Err(io::ErrorKind::TimedOut.into()); }
        let raw = pasted.trim_ascii();
        if raw.len() > super::HEAD_LIMIT || raw.contains(&b'#') || raw.contains(&0) { return Err(invalid()); }
        let pos = raw.iter().position(|b| *b == b'?').ok_or_else(invalid)?;
        if raw[..pos] != *self.redirect_uri().as_bytes() { return Err(invalid()); }
        let (mut state, mut code, mut error) = (None, None, None);
        for pair in raw[pos + 1..].split(|b| *b == b'&') {
            let (key, value) = match pair.iter().position(|b| *b == b'=') {
                Some(i) => (&pair[..i], &pair[i + 1..]),
                None => (pair, &b""[..]),
            };
            let slot = match key {
                b"state" => &mut state,
                b"code" => &mut code,
                b"error" => &mut error,
                _ => continue,
            };
            if slot.replace(value).is_some() { return Err(invalid()); }
        }
        if !state.is_some_and(|s| super::same_target(s, &self.state)) { return Err(invalid()); }
        let answer = match (code, error) {
            (Some(code), None) if code_text(code) => Returned::Code(Scratch::concat(&[code])),
            (None, Some(error)) if !error.is_empty() => Returned::Denied,
            _ => return Err(invalid()),
        };
        self.taken = true;
        Ok(answer)
    }

    /// `POST /api/oauth/token`: the code exchange, form-encoded, with the seat's device id.
    pub(crate) fn token_request(&self, code: &Scratch, device: &[u8; 32]) -> io::Result<Scratch> {
        if !code_text(code.bytes()) || !device_id(device) { return Err(invalid()); }
        let redirect = self.redirect_encoded();
        let body = Scratch::concat(&[
            b"grant_type=authorization_code&code=", code.bytes(),
            b"&client_id=", CLIENT_ID.as_bytes(),
            b"&redirect_uri=", redirect.as_bytes(),
            b"&code_verifier=", &self.verifier,
            b"&device_id=", device,
            b"&device_name=", DEVICE_NAME_FORM.as_bytes(),
        ]);
        super::request_with_body(ORIGIN, "/api/oauth/token", Some((FORM_TYPE, body.bytes())), None, Some(USER_AGENT))
    }
}

/// The answer to the code exchange: only a 200 JSON answer with a usable `access_token` and a
/// nonzero `account.pid` gives the bearer. No answer is `NotConnected` (Pando unreachable),
/// unless the visit ended (`Interrupted`); anything else is `InvalidData`.
pub(crate) fn token_answer(response: &io::Result<super::Response>) -> io::Result<Scratch> {
    let r = response.as_ref().map_err(|e| io::Error::from(match e.kind() {
        io::ErrorKind::Interrupted => io::ErrorKind::Interrupted,
        _ => io::ErrorKind::NotConnected,
    }))?;
    if r.status != 200 || !r.json_content { return Err(invalid()); }
    let body = r.body.bytes();
    let token = super::json::string(super::json::field(body, "access_token")?.ok_or_else(invalid)?.as_bytes())?;
    let account = super::json::field(body, "account")?.ok_or_else(invalid)?;
    let pid = super::json::field(account.as_bytes(), "pid")?.ok_or_else(invalid)?;
    if !matches!(pid.parse::<u64>(), Ok(n) if n != 0) || !bearer(token.bytes()) { return Err(invalid()); }
    Ok(token)
}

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

/// `POST /api/oauth/revoke`: ends the sign-in this bearer belongs to. It has no body.
pub(crate) fn revoke_request(session: &Session) -> io::Result<Scratch> {
    let host = session.account_host()?;
    super::request_with_auth(host, "/api/oauth/revoke", Some(b""), Some((None, Some(session.bearer))), Some(USER_AGENT))
}

/// What one account answer means for the session.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answer<T> {
    Ok(T),
    /// 401: the bearer is no longer usable; the saved session is cleared. A 400 is about the
    /// request, not the sign-in.
    SignedOut,
    /// Anything else (transport, server, malformed): the session stays, the visit does not open.
    Failed,
}

fn answer<T>(response: &io::Result<super::Response>, parse: impl FnOnce(&[u8]) -> io::Result<T>) -> Answer<T> {
    match response {
        Ok(r) if r.status == 401 => Answer::SignedOut,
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

/// The account's `account.username` from a `/api/me` answer (ENVELOPE-FACTS; the fixture
/// carries one), for the menu's Account row only: RAM, never logged. None without one.
pub(crate) fn me_username(response: &io::Result<super::Response>) -> Option<Scratch> {
    let r = response.as_ref().ok().filter(|r| r.status == 200 && r.json_content)?;
    let account = super::json::field(r.body.bytes(), "account").ok()??;
    let name = super::json::field(account.as_bytes(), "username").ok()??;
    let name = super::json::string(name.as_bytes()).ok()?;
    (!std::str::from_utf8(name.bytes()).ok()?.trim().is_empty()).then_some(name)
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

/// Why the service does not let the account online, as a class: the only part that is logged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Barred {
    Disabled,
    Banned,
    Suspended,
    EmailUnverified,
    /// `discord_too_new`: the linked Discord account is not old enough yet.
    DiscordNew,
    /// Any other `discord...` reason: none linked, or its link is not enough.
    Discord,
    Maintenance,
    Other,
}

/// One refusal: its class, whether it can pass by itself or by what the player does (the sign-in
/// is then worth keeping), and the text for the player: the service's own, or SSC's for the class.
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Refusal {
    pub class: Barred,
    pub passes: bool,
    pub notice: Notice,
}

impl Refusal {
    /// From an answer's JSON, with the class under `code`. A field that is missing or not what
    /// it should be counts as absent.
    fn of(body: &[u8], code: &str) -> Box<Self> {
        let field = |key: &str| super::json::field(body, key).ok().flatten();
        let class = Barred::of(field(code), field("email_verified"));
        // A date (or any other value) says when it ends.
        let ends = ["until", "suspended_until"].into_iter()
            .any(|key| field(key).is_some_and(|value| !matches!(value, "null" | "false" | "0" | "\"\"")));
        let said = field("message").and_then(|text| super::json::string(text.as_bytes()).ok())
            .and_then(|text| Notice::outside(text.bytes()));
        Box::new(Self {
            class,
            passes: ends || !matches!(class, Barred::Disabled | Barred::Banned | Barred::Suspended),
            notice: said.unwrap_or_else(|| Notice::own(class.text())),
        })
    }
}

/// A 403 with an `error` code on any account request: the same refusal as `online-status` gives.
pub(crate) fn turned_away(response: &io::Result<super::Response>) -> Option<Box<Refusal>> {
    let r = response.as_ref().ok().filter(|r| r.status == 403 && r.json_content)?;
    super::json::field(r.body.bytes(), "error").ok().flatten().filter(|code| code.starts_with('"'))?;
    Some(Refusal::of(r.body.bytes(), "error"))
}

impl Barred {
    fn of(code: Option<&str>, email_verified: Option<&str>) -> Self {
        let code = code.and_then(|c| super::json::string(c.as_bytes()).ok());
        match code.as_ref().map(Scratch::bytes) {
            Some(b"account_disabled" | b"disabled") => Self::Disabled,
            Some(b"account_banned" | b"banned") => Self::Banned,
            Some(b"account_suspended" | b"suspended") => Self::Suspended,
            Some(b"discord_too_new") => Self::DiscordNew,
            Some(code) if code.starts_with(b"discord") => Self::Discord,
            Some(code) if code.starts_with(b"email") => Self::EmailUnverified,
            Some(code) if code.starts_with(b"maintenance") => Self::Maintenance,
            _ if email_verified == Some("false") => Self::EmailUnverified,
            _ => Self::Other,
        }
    }
    /// The class's log line (no service text).
    // restriction: PANDO-ACCOUNT
    pub(crate) fn line(self) -> &'static str {
        match self {
            Self::Disabled => "pando account jobs barred=disabled",
            Self::Banned => "pando account jobs barred=banned",
            Self::Suspended => "pando account jobs barred=suspended",
            Self::EmailUnverified => "pando account jobs barred=email",
            Self::DiscordNew => "pando account jobs barred=discord_too_new",
            Self::Discord => "pando account jobs barred=discord",
            Self::Maintenance => "pando account jobs barred=maintenance",
            Self::Other => "pando account jobs barred=other",
        }
    }
    /// SSC's own text, when the service gave no usable one. Provisional (2026-12-30, the operator
    /// approves the wording).
    fn text(self) -> &'static str {
        match self {
            Self::Disabled => "Pando has disabled this account.", // restriction: PANDO-ACCOUNT
            Self::Banned => "Pando has banned this account from online play.",
            Self::Suspended => "Pando has suspended this account.",
            Self::EmailUnverified => "Pando needs you to confirm your email address. Do that on pandoproject.net, then try again.",
            Self::DiscordNew => "Your Discord account is too new for Pando. Try again in a few days.",
            Self::Discord => "Pando needs a linked Discord account. Check it on pandoproject.net, then try again.",
            Self::Maintenance => "Pando is down for maintenance. Try again later.",
            Self::Other => "Pando does not let this account play online right now. Try again later.",
        }
    }
}

/// The answer to `/api/online-status`: `Ok(None)` = allowed, `Ok(Some(refusal))` = not allowed
/// (`allow` false, or HTTP 403, with an `error` code when it is JSON).
pub(crate) fn online_status_answer(response: &io::Result<super::Response>) -> Answer<Option<Box<Refusal>>> {
    if let Some(r) = response.as_ref().ok().filter(|r| r.status == 403) {
        return Answer::Ok(Some(Refusal::of(if r.json_content { r.body.bytes() } else { b"" }, "error")));
    }
    answer(response, |body| {
        match super::json::field(body, "allow")?.ok_or_else(invalid)? {
            "true" => Ok(None),
            "false" => Ok(Some(Refusal::of(body, "reason"))), // restriction: PANDO-ACCOUNT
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
