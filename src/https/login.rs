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

pub(crate) fn hex_state(random: &[u8], state: &mut [u8]) {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    assert_eq!(state.len(), random.len() * 2);
    for (i, b) in random.iter().copied().enumerate() {
        state[2 * i] = HEX[usize::from(b >> 4)];
        state[2 * i + 1] = HEX[usize::from(b & 15)];
    }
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

impl<'a> WebReturn<'a> {
    pub(crate) fn callback(&self) -> io::Result<&'a [u8]> {
        if self.rc != 0 || self.reason != 3 || self.block.len() > 0x2000 {
            return Err(invalid());
        }
        last_url(self.block, self.url_offset, self.url_length).ok_or_else(invalid)
    }

    /// Local receipt metadata only. The SDK block may contain a live credential.
    pub fn write_observation(&self, mut out: impl io::Write) -> io::Result<()> {
        writeln!(
            out,
            "stage=web_return rc={:08x} exit={} callback={} url_len={}",
            self.rc,
            self.reason,
            u8::from(self.rc == 0 && self.reason == 3),
            self.url_length
        )
    }
}

// RFC 7636 uses the URL-safe alphabet without trailing padding.
fn base64url(input: &[u8; 32]) -> Scratch {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = Scratch::new(43);
    for chunk in input.chunks(3) {
        let n = u32::from_be_bytes([0, chunk[0], chunk[1], chunk.get(2).copied().unwrap_or(0)]);
        for shift in [18, 12, 6, 0].into_iter().take(chunk.len() + 1) {
            out.0.push(ABC[((n >> shift) & 63) as usize]);
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Provider {
    SecondDevice,
    Discord,
}

pub(crate) enum Credential {
    Code(Scratch),
    Refresh(Scratch),
}

pub struct Attempt {
    generation: u64,
    visit: Visit,
    pub(crate) deadline: Instant,
    state: [u8; 48],
    proof: Option<(Scratch, Scratch)>,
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
        let mut prefix = self.launcher_callback();
        if self.proof.is_some() {
            prefix.push('/');
            prefix.push_str(self.state());
        }
        prefix
    }
    pub fn discord(&mut self, entropy: &[u8; 32], sha256: impl FnOnce(&[u8]) -> [u8; 32]) {
        let verifier = base64url(entropy);
        let challenge = base64url(&sha256(verifier.bytes()));
        self.proof = Some((verifier, challenge));
    }

    pub fn launcher_url(&self) -> Scratch {
        if let Some((_, challenge)) = &self.proof {
            let port = self.port.to_string();
            return Scratch::concat(&[
                b"https://",
                super::official::ORIGIN.as_bytes(),
                b"/auth/v1/authorize?provider=discord&redirect_to=http%3A%2F%2F127.0.0.1%3A",
                port.as_bytes(),
                b"%2Fcallback%2F",
                &self.state,
                b"&code_challenge=",
                challenge.bytes(),
                b"&code_challenge_method=s256",
                &[0],
            ]);
        }
        self.email_url()
    }

    fn launcher_callback(&self) -> String {
        format!("http://127.0.0.1:{}/callback", self.port)
    }

    pub fn email_url(&self) -> Scratch {
        let port = self.port.to_string();
        Scratch::concat(&[
            b"https://account.opensmashultimate.com/launcher?port=",
            port.as_bytes(),
            b"&state=",
            &self.state,
            b"&provider=discord",
            &[0],
        ])
    }
    pub fn state(&self) -> &str {
        std::str::from_utf8(&self.state).unwrap()
    }

    /// Decode a complete stock loopback return from either handoff.
    pub(crate) fn discord_return_code(&self, raw: &[u8]) -> io::Result<Scratch> {
        if self.proof.is_none() || raw.len() > HEAD_LIMIT {
            return Err(invalid());
        }
        let prefix = self.callback_prefix();
        let (target, query) = raw.split_at_checked(prefix.len()).ok_or_else(invalid)?;
        if !super::same_target(target, prefix.as_bytes()) {
            return Err(invalid());
        }
        let encoded = query
            .strip_prefix(b"?code=")
            .filter(|code| {
                !code.is_empty() && !code.iter().any(|b| matches!(b, b'&' | b'#' | b'?'))
            })
            .ok_or_else(invalid)?;
        token_value(encoded)
    }

    pub(crate) fn redeem_code(
        self,
        code: &Scratch,
        current: impl Fn() -> Option<(Visit, u64)>,
        api_key: &[u8],
        elapsed: u64,
        https: impl FnOnce(&Scratch) -> io::Result<Response>,
    ) -> io::Result<Completion> {
        self.check(current())?;
        let (verifier, _) = self.proof.as_ref().ok_or_else(invalid)?;
        let session = Session::redeem(api_key, elapsed, code, verifier, https)?;
        self.complete(session, current())
    }

    fn launcher_return(&self, raw: &[u8]) -> io::Result<Scratch> {
        if raw.len() > HEAD_LIMIT {
            return Err(invalid());
        }
        let f = callback_fields(raw);
        if !f.complete || f.target != Some(self.launcher_callback().as_bytes())
            || !super::same_target(f.state.unwrap_or_default(), &self.state)
        {
            return Err(invalid());
        }
        token_value(f.token.filter(|value| !value.is_empty()).ok_or_else(invalid)?)
    }

    #[cfg(any(target_os = "switch", test))]
    pub(crate) fn pasted_return(&self, raw: &[u8]) -> io::Result<Credential> {
        if raw.split(|b| *b == b'?').next().unwrap_or_default().ends_with(b"/callback") {
            self.launcher_return(raw).map(Credential::Refresh)
        } else {
            self.discord_return_code(raw).map(Credential::Code)
        }
    }

    pub(crate) fn redeem(
        self,
        credential: Credential,
        current: impl Fn() -> Option<(Visit, u64)>,
        api_key: &[u8],
        elapsed: u64,
        https: impl FnOnce(&Scratch) -> io::Result<Response>,
    ) -> io::Result<Completion> {
        match credential {
            Credential::Code(code) => self.redeem_code(&code, current, api_key, elapsed, https),
            Credential::Refresh(token) => {
                self.check(current())?;
                let mut session = Session::from_owned_refresh(token)?;
                session.refresh(api_key, elapsed, https)?;
                self.complete(session, current())
            }
        }
    }

    fn complete(&self, session: Session, scope: Option<(Visit, u64)>) -> io::Result<Completion> {
        self.check(scope)?;
        Ok(Completion {
            generation: self.generation,
            visit: self.visit,
            deadline: self.deadline,
            session,
        })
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
        let raw = ret.callback()?;
        let credential = if self.proof.is_some() {
            Credential::Code(self.discord_return_code(raw)?)
        } else {
            Credential::Refresh(self.launcher_return(raw)?)
        };
        self.redeem(credential, current, api_key, elapsed, https)
    }
}

/// A completion exists only after the existing refresh exchange validated a grant.
pub struct Completion {
    generation: u64,
    visit: Visit,
    deadline: Instant,
    session: Session,
}

impl Completion {
    /// The trial stops after reading the two account objects. No lobby transport
    /// is passed to this path. Recheck admission between requests.
    pub fn trial_checks(
        &mut self,
        key: &[u8],
        elapsed: u64,
        unix: i64,
        current: impl Fn() -> Option<(Visit, u64)>,
        mut exchange: impl FnMut(TrialStep, &Scratch) -> io::Result<Response>,
        mut checked: impl FnMut(TrialStep, bool) -> io::Result<()>,
    ) -> io::Result<()> {
        for step in [TrialStep::Profile, TrialStep::Ticket] {
            self.visit.check(
                current()
                    .filter(|(_, g)| *g == self.generation)
                    .map(|s| s.0),
                self.deadline,
            )?;
            let result = match step {
                TrialStep::Profile => self
                    .session
                    .profile(key, elapsed, |q| exchange(step, q))
                    .map(drop),
                TrialStep::Ticket => self
                    .session
                    .ticket(key, elapsed, unix, |q| exchange(step, q))
                    .map(|_| ()),
                TrialStep::Refresh => unreachable!(),
            };
            let result = result.and_then(|_| {
                self.visit.check(
                    current()
                        .filter(|(_, g)| *g == self.generation)
                        .map(|s| s.0),
                    self.deadline,
                )
            });
            checked(step, result.is_ok())?;
            result?;
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrialStep {
    Refresh,
    Profile,
    Ticket,
}

impl TrialStep {
    pub fn name(self) -> &'static str {
        match self {
            Self::Refresh => "refresh",
            Self::Profile => "profile",
            Self::Ticket => "ticket",
        }
    }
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
    pub fn begin(&mut self, visit: Visit, port: u16, mut random: [u8; 24]) -> io::Result<Attempt> {
        self.sign_out();
        if port < 49152 {
            super::wipe(&mut random);
            return Err(invalid());
        }
        let mut state = [0; 48];
        hex_state(&random, &mut state);
        super::wipe(&mut random);
        Ok(Attempt {
            generation: self.generation,
            visit,
            deadline: Instant::now() + Duration::from_secs(600),
            state,
            proof: None,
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
