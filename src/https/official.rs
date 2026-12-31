//! Offline account calls. The caller supplies the authenticated HTTPS exchange;
//! no dashboard, worker or command file can dispatch one in this phase.
use super::{invalid, json, request_with_auth, Response, Scratch, HEAD_LIMIT};
use crate::relay::{
    self,
    official::{Region, RegionalJoin},
};
use std::io;
use std::io::Write;

// OpenSmash v0.5.9 public client identifier from the clean-room Route C constants.
pub const PUBLIC_CLIENT_KEY: &[u8] = b"sb_publishable_v5DkzLiVBpTnDMy6BdpI7A_rqZSSQWz";
pub const SDK_ORIGIN: &std::ffi::CStr = c"gnufjvqwynxmudpgrded.supabase.co";
pub const ORIGIN: &str = match std::str::from_utf8(SDK_ORIGIN.to_bytes()) {
    Ok(name) => name,
    Err(_) => panic!("invalid SDK origin"),
};
const REFRESH: &str = "/auth/v1/token?grant_type=refresh_token";
const TICKET: &str = "/rest/v1/rpc/lobby_ticket";
// Without a scope the issuer ends every sign-in of the account.
#[cfg(any(target_os = "switch", test))]
const LOGOUT: &str = "/auth/v1/logout?scope=local";

struct Grant {
    access: Scratch,
    user_id: Scratch,
    refresh_at: u64,
    expires_at: u64,
}

struct Tokens {
    refresh: Scratch,
    grant: Option<Grant>,
}

#[derive(Default)]
pub struct Session {
    tokens: Option<Tokens>,
    ticket: Option<Ticket>,
}

pub struct Profile {
    pub username: Scratch,
    pub tag: i32,
}

fn required<'a>(object: &'a [u8], key: &str) -> io::Result<&'a [u8]> {
    json::field(object, key)?
        .map(str::as_bytes)
        .ok_or_else(invalid)
}

fn json_body(response: Response) -> io::Result<Scratch> {
    if response.json_content {
        Ok(response.body)
    } else {
        Err(invalid())
    }
}

pub(super) fn token(s: &[u8]) -> io::Result<()> {
    if s.is_empty() || s.len() > HEAD_LIMIT || !s.iter().all(u8::is_ascii_graphic) {
        return Err(invalid());
    }
    Ok(())
}

fn refresh_body(s: &[u8]) -> Scratch {
    let mut out = Scratch::new(20 + 2 * s.len());
    out.0.extend_from_slice(br#"{"refresh_token":""#);
    escaped(&mut out, s);
    out.0.extend_from_slice(br#""}"#);
    out
}

fn escaped(out: &mut Scratch, s: &[u8]) {
    for &b in s {
        if matches!(b, b'\\' | b'"') {
            out.0.push(b'\\');
        }
        out.0.push(b);
    }
}

/// OpenSmash account policy is not a rejected credential, even without a drawable message.
fn policy_field(r: &Response) -> Option<&'static str> {
    if !(400..500).contains(&r.status) || !r.json_content { return None; }
    let text = |key| json::field(r.body.bytes(), key).ok().flatten().and_then(|value| json::string(value.as_bytes()).ok());
    if text("code").is_some_and(|code| code.bytes() == b"P0001") { Some("message") }
    else if text("error_code").is_some_and(|code| code.bytes() == b"user_banned") { Some("msg") }
    else { None }
}

pub(super) fn rejected_credential(r: &Response) -> bool {
    matches!(r.status, 400 | 401) && policy_field(r).is_none()
}

/// Only words meant for the player, not technical answers.
#[cfg(any(target_os = "switch", test))]
pub(crate) fn said(response: &io::Result<Response>) -> Option<crate::service_notice::Notice> {
    let r = response.as_ref().ok()?;
    let value = json::field(r.body.bytes(), policy_field(r)?).ok()??;
    crate::service_notice::Notice::outside(json::string(value.as_bytes()).ok()?.bytes())
}

impl Session {
    /// Seed only from an approved bootstrap. Exclusive access across a call
    /// serializes rotation and prevents overlapping replies from reinstalling old tokens.
    pub fn from_refresh(value: &[u8]) -> io::Result<Self> {
        token(value)?;
        Self::from_owned_refresh(Scratch::concat(&[value]))
    }
    pub(super) fn from_owned_refresh(refresh: Scratch) -> io::Result<Self> {
        token(refresh.bytes())?;
        Ok(Self {
            tokens: Some(Tokens {
                refresh,
                grant: None,
            }),
            ticket: None,
        })
    }

    pub(crate) fn refresh_credential(&self) -> io::Result<&[u8]> {
        self.tokens.as_ref().map(|t| t.refresh.bytes()).ok_or_else(invalid)
    }

    pub fn needs_refresh(&self, now: u64) -> bool {
        self.tokens
            .as_ref()
            .and_then(|t| t.grant.as_ref())
            .is_none_or(|g| now >= g.refresh_at)
    }

    pub(crate) fn cached_ticket(&self) -> Option<&Ticket> { self.ticket.as_ref() }

    pub fn signed_out(&self) -> bool {
        self.tokens.is_none()
    }

    fn checked(&mut self, response: Response) -> io::Result<Response> {
        match response.status {
            200..=299 => Ok(response),
            400 | 401 => {
                *self = Self::default();
                if !rejected_credential(&response) { return Err(invalid()); }
                Err(io::ErrorKind::PermissionDenied.into())
            }
            _ => Err(io::ErrorKind::InvalidData.into()),
        }
    }

    pub fn refresh(
        &mut self,
        key: &[u8],
        now: u64,
        exchange: impl FnOnce(&Scratch) -> io::Result<Response>,
    ) -> io::Result<()> {
        let old = self.tokens.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        let body = refresh_body(old.refresh.bytes());
        let request = request_with_auth(ORIGIN, REFRESH, Some(body.bytes()), Some((Some(key), None)), None)?;
        drop(body);
        // A transport error does not tell us whether the issuer rotated the
        // token. Keep it for an explicit retry; a rejected credential signs out.
        let response = exchange(&request);
        drop(request);
        let response = self.checked(response?)?;
        // A successful exchange can consume the old refresh token even if
        // the replacement body is malformed. Never replay it after that.
        let previous = self.tokens.take();
        let cached_ticket = self.ticket.take();
        let reply = json_body(response)?;
        let access = json::bounded_string(required(reply.bytes(), "access_token")?, HEAD_LIMIT)?;
        let refresh = json::bounded_string(required(reply.bytes(), "refresh_token")?, HEAD_LIMIT)?;
        token(access.bytes())?;
        token(refresh.bytes())?;
        let user_id =
            json::bounded_string(required(required(reply.bytes(), "user")?, "id")?, 2048)?;
        if user_id.bytes().is_empty() {
            return Err(invalid());
        }
        if previous
            .as_ref()
            .and_then(|t| t.grant.as_ref())
            .is_some_and(|g| g.user_id.bytes() != user_id.bytes())
        {
            return Err(invalid());
        }
        let lifetime: u64 = std::str::from_utf8(required(reply.bytes(), "expires_in")?)
            .map_err(|_| invalid())?
            .parse()
            .map_err(|_| invalid())?;
        let expires_at = now
            .checked_add(lifetime)
            .filter(|_| lifetime > 0)
            .ok_or_else(invalid)?;
        self.tokens = Some(Tokens {
            refresh,
            grant: Some(Grant {
                access,
                user_id,
                expires_at,
                refresh_at: now + lifetime.saturating_sub(60),
            }),
        });
        self.ticket = cached_ticket;
        Ok(())
    }

    fn grant(&self, now: u64) -> io::Result<&Grant> {
        self.tokens
            .as_ref()
            .and_then(|t| t.grant.as_ref())
            .filter(|g| now < g.expires_at)
            .ok_or_else(|| io::ErrorKind::PermissionDenied.into())
    }

    /// Ends this sign-in, and only this one, at the issuer.
    #[cfg(any(target_os = "switch", test))]
    pub(super) fn logout_request(&self, key: &[u8], now: u64) -> io::Result<Scratch> {
        let access = self.grant(now)?.access.bytes();
        request_with_auth(ORIGIN, LOGOUT, Some(b"{}"), Some((Some(key), Some(access))), None)
    }

    #[cfg(any(target_os = "switch", test))]
    pub(crate) fn native_installation(
        &self,
        elapsed: u64,
        unix: i64,
        installation_words: impl FnOnce(&[u8; 32]) -> io::Result<[u64; 2]>,
    ) -> io::Result<(crate::relay::quickplay::RegionalInstall, std::time::Duration)> {
        let grant = self.grant(elapsed)?;
        let ticket = self.cached_ticket().filter(|t| t.live(unix))
            .ok_or(io::ErrorKind::PermissionDenied)?;
        // Clock readings have whole-second precision. Expire before the
        // rounded remaining access lifetime can overstate authorization.
        let lifetime = grant.expires_at.saturating_sub(elapsed).saturating_sub(1);
        if lifetime == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let subject = Scratch::concat(&[b"SSC/Regional/account/v1", grant.user_id.bytes()]);
        let scope = super::store::digest(subject.bytes());
        let words = installation_words(&scope)?;
        let installation = crate::relay::quickplay::RegionalInstall::from_signed_account(
            &scope, words, &ticket.display,
        )?;
        Ok((installation, std::time::Duration::from_secs(lifetime)))
    }

    pub fn profile(
        &mut self,
        key: &[u8],
        now: u64,
        exchange: impl FnOnce(&Scratch) -> io::Result<Response>,
    ) -> io::Result<Profile> {
        let grant = self.grant(now)?;
        const PREFIX: &[u8] = b"/rest/v1/profiles?select=username,tag&id=eq.";
        let id = grant.user_id.bytes();
        let unreserved = |b: u8| b.is_ascii_alphanumeric() || b"-._~".contains(&b);
        let length = PREFIX.len() + id.len() + 2 * id.iter().filter(|&&b| !unreserved(b)).count();
        if length > 2048 {
            return Err(invalid());
        }
        // The account identifier also appears in this request target. Keep
        // its percent-encoded copy in one allocation that is wiped on drop.
        let mut target = Scratch::new(length);
        target.0.extend_from_slice(PREFIX);
        for &b in id {
            if unreserved(b) {
                target.0.push(b);
            } else {
                write!(target.0, "%{b:02X}")?;
            }
        }
        let req = request_with_auth(
            ORIGIN,
            std::str::from_utf8(target.bytes()).map_err(|_| invalid())?,
            None,
            Some((Some(key), Some(grant.access.bytes()))),
            None,
        )?;
        drop(target);
        let body = json_body(self.checked(exchange(&req)?)?)?;
        let row = json::first(body.bytes())?;
        let username = json::string(required(row, "username")?)?;
        if std::str::from_utf8(username.bytes())
            .map_err(|_| invalid())?
            .trim()
            .is_empty()
        {
            return Err(invalid());
        }
        let tag = match json::field(row, "tag")? {
            Some(v) if v.starts_with('-') || v.as_bytes()[0].is_ascii_digit() => {
                v.parse::<i32>().map_err(|_| invalid())?
            }
            _ => 0,
        };
        Ok(Profile { username, tag })
    }

    /// Both clocks are explicit: access lifetime uses elapsed seconds and the
    /// issuer's ticket timestamps use Unix seconds.
    pub fn ticket(
        &mut self,
        key: &[u8],
        elapsed: u64,
        unix: i64,
        exchange: impl FnOnce(&Scratch) -> io::Result<Response>,
    ) -> io::Result<&Ticket> {
        let grant = self.grant(elapsed)?;
        if self.ticket.as_ref().is_none_or(|t| !t.reusable(unix)) {
            let req = request_with_auth(
                ORIGIN,
                TICKET,
                Some(b"{}"),
                Some((Some(key), Some(grant.access.bytes()))),
                None,
            )?;
            let response = self.checked(exchange(&req)?)?;
            let id = self.grant(elapsed)?.user_id.bytes();
            match json_body(response)
                .and_then(|body| json::bounded_string(body.bytes(), relay::official::MAX_TICKET))
                .and_then(|raw| Ticket::parse(raw, id, unix))
            {
                Ok(ticket) => self.ticket = Some(ticket),
                Err(_) => {
                    // Approved 03:46Z: a partial signed ticket cannot authorize JOIN.
                    *self = Self::default();
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "Signed out: invalid lobby ticket",
                    ));
                }
            }
        }
        Ok(self.ticket.as_ref().unwrap())
    }
}

/// Opaque issuer bytes are forwarded unchanged. No signing key is needed.
/// Timestamps only limit local use; the server authenticates the signature.
pub struct Ticket {
    raw: Scratch,
    issued: Option<i64>,
    expiry: i64,
    received: i64,
    display: relay::Name,
}

impl Ticket {
    fn parse(raw: Scratch, id: &[u8], now: i64) -> io::Result<Self> {
        if now < 0 || raw.bytes().is_empty() || raw.bytes().len() > relay::official::MAX_TICKET {
            return Err(invalid());
        }
        let text = std::str::from_utf8(raw.bytes()).map_err(|_| invalid())?;
        let (plain, suffix) = text.rsplit_once('.').ok_or_else(invalid)?;
        let mut fields = plain.split('|');
        if suffix.is_empty() || fields.next().map(str::as_bytes) != Some(id) {
            return Err(invalid());
        }
        let nick = fields.next().ok_or_else(invalid)?.as_bytes();
        if nick.is_empty() || nick.len() > 32 || nick.contains(&0) {
            return Err(invalid());
        }
        let mut display = [0; 32];
        display[..nick.len()].copy_from_slice(nick);
        let expiry = fields
            .next()
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|v| *v > now)
            .ok_or_else(invalid)?;
        let issued = fields
            .next()
            .and_then(|s| s.parse::<i64>().ok())
            .filter(|t| *t > 0 && *t <= now);
        Ok(Self {
            raw,
            issued,
            expiry,
            received: now,
            display,
        })
    }

    fn reusable(&self, now: i64) -> bool {
        now >= self.received
            && self.issued.is_some_and(|start| {
                now >= start
                    && now - start < 600
                    && now < self.expiry
                    && now - start < self.expiry - now
            })
    }

    fn live(&self, unix: i64) -> bool {
        self.received <= unix && unix < self.expiry
    }

    #[cfg(any(target_os = "switch", test))]
    pub(crate) fn wire(&self) -> &[u8] { self.raw.bytes() }

    pub(crate) fn expires_at(&self) -> i64 { self.expiry }

    pub fn admission(
        &self,
        region: Region,
        code: &str,
        nonce: relay::Nonce,
        unix: i64,
    ) -> io::Result<RegionalJoin> {
        self.admission_in(region, Some(code), nonce, unix)
    }

    pub(crate) fn admission_in(&self, region: Region, code: Option<&str>, nonce: relay::Nonce, unix: i64) -> io::Result<RegionalJoin> {
        if !self.live(unix) {
            return Err(invalid());
        }
        match code {
            Some(code) => region.admission(nonce, self.display, code, self.raw.bytes()),
            None => region.join_namespace(nonce, self.display, "smash", self.raw.bytes()),
        }
    }
}
#[cfg(test)]
mod tests;
