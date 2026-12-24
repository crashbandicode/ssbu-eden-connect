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

#[cfg(test)]
mod tests;
