//! Single-use account handoff from the console web applet. No network destination is opened here.
/// The SDK returns a pointer to TLV 2's payload and a separate TLV 3 length
/// which includes the terminating NUL. The preceding eight bytes are its TLV header.
pub(crate) fn last_url(result: &[u8], offset: usize, reported: usize) -> Option<&[u8]> {
    let header = result.get(offset.checked_sub(8)?..offset)?;
    if header[..2] != 2u16.to_le_bytes() {
        return None;
    }
    let capacity = usize::from(u16::from_le_bytes([header[2], header[3]]));
    let field = result.get(offset..)?.get(..capacity)?;
    let url = field.get(..reported)?.strip_suffix(&[0])?;
    (!url.contains(&0)).then_some(url)
}

use super::{invalid, official::Session, Response, Scratch, Visit, HEAD_LIMIT};
use std::{
    io,
    time::{Duration, Instant},
};

#[derive(Default)]
pub(crate) struct Fields<'a> {
    pub target: Option<&'a [u8]>,
    pub state: Option<&'a [u8]>,
    pub token: Option<&'a [u8]>,
    pub complete: bool,
}

// Compare the raw scheme, authority, port and path. Decode only the token
// value, only after all delimiters, keys and the originating state match.
pub(crate) fn callback_fields(url: &[u8]) -> Fields<'_> {
    let mut fields = Fields::default();
    let Some(pos) = url.iter().position(|&b| b == b'?') else {
        return fields;
    };
    fields.target = Some(&url[..pos]);
    for pair in url[pos + 1..].split(|&b| b == b'&') {
        if let Some(s) = pair.strip_prefix(b"state=") {
            if fields.state.is_some() {
                return fields;
            }
            fields.state = Some(s);
        } else if let Some(t) = pair.strip_prefix(b"refresh_token=") {
            if fields.token.is_some() {
                return fields;
            }
            fields.token = Some(t);
        } else {
            return fields;
        }
    }
    fields.complete = fields.state.is_some()
        && fields.token.is_some()
        && !url.contains(&0)
        && !url.contains(&b'#');
    fields
}

fn token_value(encoded: &[u8]) -> io::Result<Scratch> {
    let mut value = Scratch::new(encoded.len().min(HEAD_LIMIT));
    let mut bytes = encoded.iter().copied();
    while let Some(b) = bytes.next() {
        let b = match b {
            b'%' => {
                let mut digit = || {
                    bytes
                        .next()
                        .and_then(|b| char::from(b).to_digit(16))
                        .ok_or_else(invalid)
                };
                (16 * digit()? + digit()?) as u8
            }
            b'+' => b' ',
            b => b,
        };
        if !b.is_ascii_graphic() || value.0.len() == HEAD_LIMIT {
            return Err(invalid());
        }
        value.0.push(b);
    }
    Ok(value)
}

pub(crate) fn hex_state(random: &[u8; 16]) -> [u8; 32] {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut state = [0; 32];
    for (i, b) in random.iter().copied().enumerate() {
        state[2 * i] = HEX[usize::from(b >> 4)];
        state[2 * i + 1] = HEX[usize::from(b & 15)];
    }
    state
}

/// An owned worker keeps the SDK return block alive until the receiver has
/// copied the one accepted credential. No socket listens on the callback port.
pub struct WebReturn<'a> {
    pub rc: u32,
    pub reason: i32,
    pub block: &'a [u8],
    pub url_offset: usize,
    pub url_length: usize,
}

pub struct Attempt {
    generation: u64,
    visit: Visit,
    deadline: Instant,
    state: [u8; 32],
    port: u16,
}
impl Drop for Attempt {
    fn drop(&mut self) {
        super::wipe(&mut self.state);
    }
}
impl Attempt {
    fn check(&self, scope: Option<(Visit, u64)>) -> io::Result<()> {
        self.visit.check(
            scope
                .filter(|(_, generation)| *generation == self.generation)
                .map(|(visit, _)| visit),
            self.deadline,
        )
    }
    pub fn callback_prefix(&self) -> String {
        format!("http://127.0.0.1:{}/callback", self.port)
    }
    pub fn state(&self) -> &str {
        std::str::from_utf8(&self.state).unwrap()
    }

    /// Consume exactly one callback. The account owner checks the generation
    /// again before it installs the refreshed session.
    pub fn exchange(
        self,
        ret: WebReturn<'_>,
        current: impl Fn() -> Option<(Visit, u64)>,
        api_key: &[u8],
        elapsed: u64,
        https: impl FnOnce(&Scratch) -> io::Result<Response>,
    ) -> io::Result<Completion> {
        self.check(current())?;
        if ret.rc != 0 || ret.reason != 3 || ret.block.len() > 0x2000 {
            return Err(invalid());
        }
        let raw = last_url(ret.block, ret.url_offset, ret.url_length).ok_or_else(invalid)?;
        let f = callback_fields(raw);
        if !f.complete
            || f.target != Some(self.callback_prefix().as_bytes())
            || f.state != Some(&self.state)
        {
            return Err(invalid());
        }
        let mut session = Session::from_owned_refresh(token_value(f.token.ok_or_else(invalid)?)?)?;
        self.check(current())?;
        session.refresh(api_key, elapsed, https)?;
        self.check(current())?;
        Ok(Completion {
            generation: self.generation,
            visit: self.visit,
            deadline: self.deadline,
            session,
        })
    }
}

/// A completion exists only after the existing refresh exchange validated a grant.
pub struct Completion {
    generation: u64,
    visit: Visit,
    deadline: Instant,
    session: Session,
}

#[derive(Default)]
pub struct Login {
    generation: u64,
    session: Session,
    owner: Option<Visit>,
}
impl Login {
    pub fn sign_out(&mut self) {
        self.generation = self.generation.wrapping_add(1);
        self.session = Session::default();
        self.owner = None;
    }
    /// Worker tick. An idle account never examines the game. An authenticated
    /// account drops its secrets even if no refresh is due when the visit ends.
    pub fn release_closed_visit(&mut self, current: impl FnOnce() -> Option<Visit>) {
        if self.owner.is_some() && self.owner != current() {
            self.sign_out();
        }
    }
    pub fn scope(&self, current: Option<Visit>) -> Option<(Visit, u64)> {
        current.map(|v| (v, self.generation))
    }
    pub fn signed_in(&self) -> bool {
        !self.session.signed_out()
    }

    /// Called with fresh SDK random bytes, after admission and closed-port preflight.
    pub fn begin(&mut self, visit: Visit, port: u16, mut random: [u8; 16]) -> io::Result<Attempt> {
        self.sign_out();
        if port < 49152 {
            super::wipe(&mut random);
            return Err(invalid());
        }
        let state = hex_state(&random);
        super::wipe(&mut random);
        Ok(Attempt {
            generation: self.generation,
            visit,
            deadline: Instant::now() + Duration::from_secs(600),
            state,
            port,
        })
    }

    /// Renew through the same account origin and verified HTTPS exchange as the
    /// initial grant. A revoked visit never retains a late rotated token.
    pub fn renew(
        &mut self,
        elapsed: u64,
        current: impl Fn() -> Option<Visit>,
        key: &[u8],
        https: impl FnOnce(&Scratch) -> io::Result<Response>,
    ) -> io::Result<()> {
        if self.owner.is_none() || current() != self.owner {
            self.sign_out();
            return Err(io::ErrorKind::Interrupted.into());
        }
        if !self.session.needs_refresh(elapsed) {
            return Ok(());
        }
        let result = self.session.refresh(key, elapsed, https);
        if current() != self.owner {
            self.sign_out();
            return Err(io::ErrorKind::Interrupted.into());
        }
        if self.session.signed_out() {
            self.owner = None;
        }
        result
    }
    pub fn install(&mut self, result: Completion, current: Option<Visit>) -> io::Result<()> {
        result.visit.check(current, result.deadline)?;
        if self.generation != result.generation {
            return Err(io::ErrorKind::Interrupted.into());
        }
        self.owner = Some(result.visit);
        self.session = result.session;
        Ok(())
    }
}

#[cfg(test)]
mod tests;
