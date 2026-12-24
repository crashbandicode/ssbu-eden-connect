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

#[cfg(test)]
mod tests;
