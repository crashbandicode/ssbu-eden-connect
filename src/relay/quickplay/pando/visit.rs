//! Opening a Pando visit (stage P2, C7): the rules `Entry::open_pando` follows, host-tested.
//! The runtime keeps the statics; nothing here touches the network, a file or a hook.
//!
//! Order at entry: the routes the selection verified, then the account jobs inside the Pando
//! account visit, then the private image, then (once the image attaches) the routes and the
//! envelope are published together. Order at retirement: the attempt ends first, so no account
//! job of this visit can start again, then the visit is withdrawn.
use super::{text, RouteSet};
use std::sync::atomic::{AtomicU64, Ordering::{AcqRel, Acquire}};

/// `dashboard::tick` runs at 19.2 MHz.
const TICKS_PER_SECOND: u64 = 19_200_000;
/// How long the routes a selection verified stay good for that selection's open.
pub const CARRY_TICKS: u64 = 60 * TICKS_PER_SECOND;

/// The routes the last admitted selection verified, carried to its open. Editor thread only.
#[derive(Debug, Default)]
pub struct Carried { held: Option<(RouteSet, u64)> }

impl Carried {
    pub const fn new() -> Self { Self { held: None } }

    /// A selection verified `routes` at `now`. A newer selection replaces an older one.
    pub fn put(&mut self, routes: RouteSet, now: u64) { self.held = Some((routes, now)); }

    /// The player left the row: nothing is carried.
    pub fn clear(&mut self) { self.held = None; }

    /// The open takes the routes once. Routes older than `CARRY_TICKS`, or from a clock that
    /// went back, are dropped all the same and give nothing.
    pub fn take(&mut self, now: u64) -> Option<RouteSet> {
        let (routes, at) = self.held.take()?;
        (now >= at && now - at <= CARRY_TICKS).then_some(routes)
    }
}

/// The key of the live open attempt, 0 when none. The Pando account visit exists only while
/// this names the selected key. Only `begin` and `end` write it.
#[derive(Debug, Default)]
pub struct AttemptCell(AtomicU64);

impl AttemptCell {
    pub const fn new() -> Self { Self(AtomicU64::new(0)) }

    /// One attempt at a time, and never for key 0.
    pub fn begin(&self, key: u64) -> bool {
        key != 0 && self.0.compare_exchange(0, key, AcqRel, Acquire).is_ok()
    }

    /// Lock-free.
    #[inline]
    pub fn is(&self, key: u64) -> bool { key != 0 && self.0.load(Acquire) == key }

    /// Ends `key`'s attempt only; a later attempt's key is left alone.
    pub fn end(&self, key: u64) -> bool {
        key != 0 && self.0.compare_exchange(key, 0, AcqRel, Acquire).is_ok()
    }
}

/// Retirement: the attempt ends before `withdraw` runs, so the account visit is gone first.
pub fn retire(attempt: &AttemptCell, key: u64, withdraw: impl FnOnce()) {
    attempt.end(key);
    withdraw();
}

/// Why an open did not finish. Each maps to one Pando cause through its text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenFailure {
    /// No routes carried from the selection (none verified, or too old).
    NoRoutes,
    /// The account jobs gave no fresh envelope.
    Jobs,
    /// The selection or the attempt closed while opening.
    Closed,
    /// The private image could not be bound or opened.
    Save,
}

impl OpenFailure {
    pub const ALL: [Self; 4] = [Self::NoRoutes, Self::Jobs, Self::Closed, Self::Save];

    /// The banner text, which `Cause::of` maps to `PandoUnreachable` or `PandoOpenFailed`.
    pub const fn text(self) -> &'static str {
        match self {
            Self::NoRoutes | Self::Jobs => text::UNREACHABLE,
            Self::Closed | Self::Save => text::OPEN_FAILED,
        }
    }

    /// The events.log line: the step only, never a name, account or address.
    pub const fn line(self) -> &'static str {
        match self {
            Self::NoRoutes => "pando visit open ended step=routes",
            Self::Jobs => "pando visit open ended step=jobs",
            Self::Closed => "pando visit open ended step=closed",
            Self::Save => "pando visit open ended step=save",
        }
    }
}

/// The entry's publication runs once. Taken, it is either published or spent: a spent
/// publication failed and is never tried again; the visit closes.
#[derive(Debug)]
pub enum Stage<T> {
    Pending(T),
    Published,
    Spent,
}

impl<T> Stage<T> {
    /// The pending publication, once.
    pub fn take(&mut self) -> Option<T> {
        match std::mem::replace(self, Self::Spent) {
            Self::Pending(value) => Some(value),
            Self::Published => { *self = Self::Published; None }
            Self::Spent => None,
        }
    }

    /// The taken publication finished.
    pub fn published(&mut self) { if matches!(self, Self::Spent) { *self = Self::Published; } }

    pub fn pending(&self) -> bool { matches!(self, Self::Pending(_)) }
    pub fn is_published(&self) -> bool { matches!(self, Self::Published) }
}

/// Seconds between renewal tries after a failed one, until the envelope expires (D4).
pub const RETRY_SECONDS: u64 = 30;

/// When the renewal runs next, in seconds of the system tick: at `renew_at`, or after a failed
/// try, `RETRY_SECONDS` after it if that is later. None once the envelope expired: nothing is
/// tried again, and the next login reads the expired slot and fails closed.
pub fn next_wake(now: u64, renew_at: u64, expires_at: u64, last_failed: Option<u64>) -> Option<u64> {
    if now >= expires_at { return None; }
    Some(last_failed.map_or(renew_at, |at| renew_at.max(at.saturating_add(RETRY_SECONDS))))
}

/// The class of a renewal's account jobs, as logged.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Jobs { Ok, SignedOut, Barred, Failed }

impl Jobs {
    pub const fn line(self) -> &'static str {
        match self {
            Self::Ok => "pando visit jobs ok",
            Self::SignedOut => "pando visit jobs signed_out",
            Self::Barred => "pando visit jobs barred",
            Self::Failed => "pando visit jobs failed",
        }
    }
}

/// The one log line per generation naming the Secure station's class, never its address.
pub const fn secure_line(class: super::StationClass) -> &'static str {
    use super::StationClass::*;
    match class {
        Public => "pando secure station class=public",
        Private => "pando secure station class=private",
        Loopback => "pando secure station class=loopback",
        Unusable => "pando secure station class=unusable",
    }
}

/// How SSC answered the game's login and Secure WebSockets under a Pando visit, by class only
/// (P2 C15). The hooks count; the editor writes one line for each class that moved.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StreamNote {
    /// The nsd arm gave the game the auth name for its environment pattern.
    NameMapped,
    /// The NEX DNS check's station parser got the auth name and SSC gave it the visit's auth
    /// route (P2 C16), or got another name and kept the declined conversion.
    StationAuth,
    StationName,
    /// The WebSocket started on the visit's auth route.
    Auth,
    /// The `secure_station` hook recorded the Secure station from the StationURL's numeric
    /// cache, or from its text (P2 C17).
    SecureCache,
    SecureText,
    /// P2 C18: that station's literal was local, so its streams go to the visit's auth route
    /// address on the handed-over port (counted together with its form).
    SecureMapped,
    /// P2 C19: that station's port is the authenticated reply's, not the native Secure port;
    /// the table took it only because the station's destination is the visit's pinned host
    /// (counted together with its form; the port itself is never logged).
    SecurePortReply,
    /// The `secure_station` hook recorded nothing (the previous station is revoked): no station
    /// or address; text that is not a StationURL; an address that is a name (never looked up);
    /// port 0 or none; not global unicast; or no live login of this visit, or the table declined.
    SecureMissing,
    SecureMalformed,
    SecureName,
    SecurePortZero,
    /// P2 C20b: C19's single `port` class is split by the table check that closed the
    /// handoff (`routes::HandoffMiss`): the auth port; a mapped request whose literal is
    /// global or the auth address; no auth route; another station write in flight; no
    /// generation left; the table not this visit's.
    SecureAuthPort,
    SecureClass,
    SecureAuthRoute,
    SecureBusy,
    SecureExhausted,
    SecureVisit,
    /// A public literal, on any port, that is not the visit's pinned auth host.
    SecureHost,
    SecureUnusable,
    /// No live login of this visit, before the read or after the record.
    SecureOwner,
    /// The station parser got a literal this visit's table does not route (P2 C17).
    StationLiteral,
    /// The station parser kept the native conversion of a global-unicast literal during the
    /// live login (P2 C17); not a route.
    StationKept,
    /// P2 C18: the same for a local unicast literal (as EdenNso keeps every literal; the
    /// Register reply carries the seat's own local station). Not a route.
    StationKeptLocal,
    /// The WebSocket started on the current Secure station.
    Secure,
    /// Not this visit's own scheduled work (no live owner, permit or schedule).
    Owner,
    /// Not an https URL.
    Url,
    /// Neither the auth name on its port nor an IPv4 literal.
    Name,
    /// The auth name, with no auth route published.
    Route,
    /// A literal that is not the current Secure station on its port, or a stale pin.
    Station,
    /// cURL's connect target was not the URL's route.
    Connect,
    /// curl's parser got this visit's current endpoint, but the running WebSocket pinned
    /// another station (or none) at its start (P2 C17).
    Pin,
    /// P2 C18: the game's native TCP connect (Main+0x1bdbcc) under the visit stops; its target
    /// is the current Secure station's literal on its port, or anything else.
    TcpSecure,
    TcpOther,
    /// Pia's NAT name lookup: the primary or secondary NAT name got its route; a NAT name with
    /// no route (the secondary until D2 is ruled); any other name (P2 C17).
    NatPrimary,
    NatSecondary,
    NatRoute,
    NatName,
    /// P2 C21: a fixed datagram of the game's own passed unchanged (counted, never gated).
    DatagramGame,
    /// A fixed datagram the table declined (sendto EACCES, recvfrom dropped), by
    /// `routes::DatagramMiss`: a mapped Secure station's literal on its port; the retail
    /// (Nintendo) preflight answer; no visit (parked or switched); port 0 or unspecified.
    DatagramSecure,
    DatagramRetail,
    DatagramVisit,
    DatagramAddress,
}

impl StreamNote {
    pub const ALL: [Self; NOTE_CLASSES] = [Self::NameMapped, Self::StationAuth, Self::StationName, Self::Auth,
                                Self::SecureCache, Self::SecureText, Self::SecureMapped, Self::SecurePortReply,
                                Self::SecureMissing, Self::SecureMalformed, Self::SecureName, Self::SecurePortZero,
                                Self::SecureAuthPort, Self::SecureClass, Self::SecureAuthRoute, Self::SecureBusy,
                                Self::SecureExhausted, Self::SecureVisit, Self::SecureHost, Self::SecureUnusable,
                                Self::SecureOwner, Self::StationLiteral, Self::StationKept, Self::StationKeptLocal,
                                Self::Secure, Self::Owner, Self::Url, Self::Name, Self::Route, Self::Station,
                                Self::Connect, Self::Pin, Self::TcpSecure, Self::TcpOther,
                                Self::NatPrimary, Self::NatSecondary, Self::NatRoute, Self::NatName,
                                Self::DatagramGame, Self::DatagramSecure, Self::DatagramRetail, Self::DatagramVisit, Self::DatagramAddress];

    pub const fn line(self) -> &'static str {
        match self {
            Self::NameMapped => "pando login name mapped",
            Self::StationAuth => "pando station route=auth",
            Self::StationName => "pando station ended reason=name",
            Self::Auth => "pando stream route=auth",
            Self::SecureCache => "pando secure handoff form=cache",
            Self::SecureText => "pando secure handoff form=text",
            Self::SecureMapped => "pando secure handoff form=mapped",
            Self::SecurePortReply => "pando secure handoff port=reply",
            Self::SecureMissing => "pando secure handoff ended reason=missing",
            Self::SecureMalformed => "pando secure handoff ended reason=malformed",
            Self::SecureName => "pando secure handoff ended reason=name",
            Self::SecurePortZero => "pando secure handoff ended reason=port_zero",
            Self::SecureAuthPort => "pando secure handoff ended reason=auth_port",
            Self::SecureClass => "pando secure handoff ended reason=class",
            Self::SecureAuthRoute => "pando secure handoff ended reason=auth_route",
            Self::SecureBusy => "pando secure handoff ended reason=busy",
            Self::SecureExhausted => "pando secure handoff ended reason=exhausted",
            Self::SecureVisit => "pando secure handoff ended reason=visit",
            Self::SecureHost => "pando secure handoff ended reason=host",
            Self::SecureUnusable => "pando secure handoff ended reason=unusable",
            Self::SecureOwner => "pando secure handoff ended reason=owner",
            Self::StationLiteral => "pando station ended reason=literal",
            Self::StationKept => "pando station kept literal",
            Self::StationKeptLocal => "pando station kept local",
            Self::Secure => "pando stream route=secure",
            Self::Owner => "pando stream ended reason=owner",
            Self::Url => "pando stream ended reason=url",
            Self::Name => "pando stream ended reason=name",
            Self::Route => "pando stream ended reason=route",
            Self::Station => "pando stream ended reason=station",
            Self::Connect => "pando stream ended reason=connect",
            Self::Pin => "pando stream ended reason=pin",
            Self::TcpSecure => "pando tcp ended reason=secure",
            Self::TcpOther => "pando tcp ended reason=other",
            Self::NatPrimary => "pando nat route=primary",
            Self::NatSecondary => "pando nat route=secondary",
            Self::NatRoute => "pando nat ended reason=route",
            Self::NatName => "pando nat ended reason=name",
            Self::DatagramSecure => "pando datagram ended reason=secure",
            Self::DatagramGame => "pando datagram route=game",
            Self::DatagramRetail => "pando datagram ended reason=retail",
            Self::DatagramVisit => "pando datagram ended reason=visit",
            Self::DatagramAddress => "pando datagram ended reason=address",
        }
    }
}

impl StreamNote {
    /// The class of a Secure handoff the table did not record (P2 C20b).
    pub const fn handoff_miss(miss: super::routes::HandoffMiss) -> Self {
        use super::routes::HandoffMiss as M;
        match miss {
            M::Visit => Self::SecureVisit,
            M::AuthRoute => Self::SecureAuthRoute,
            M::PortZero => Self::SecurePortZero,
            M::AuthPort => Self::SecureAuthPort,
            M::Class => Self::SecureClass,
            M::Host => Self::SecureHost,
            M::Busy => Self::SecureBusy,
            M::Exhausted => Self::SecureExhausted,
        }
    }

    /// The class of a fixed datagram the table declined (P2 C21).
    pub const fn datagram_miss(miss: super::routes::DatagramMiss) -> Self {
        use super::routes::DatagramMiss as M;
        match miss {
            M::Visit => Self::DatagramVisit,
            M::Address => Self::DatagramAddress,
            M::Retail => Self::DatagramRetail,
            M::Secure => Self::DatagramSecure,
        }
    }
}

/// How many `StreamNote` classes there are.
pub const NOTE_CLASSES: usize = 43;

/// One counter per `StreamNote`. Game hooks add one (one relaxed atomic add: no lock, no
/// allocation, no wait); the editor compares with what it already wrote.
pub struct StreamNotes([std::sync::atomic::AtomicU32; NOTE_CLASSES]);

impl StreamNotes {
    pub const fn new() -> Self { Self([const { std::sync::atomic::AtomicU32::new(0) }; NOTE_CLASSES]) }

    /// Game hook.
    #[inline]
    pub fn note(&self, note: StreamNote) {
        self.0[note as usize].fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// The counts now; a new visit starts from here, so an earlier visit's notes stay unwritten.
    pub fn snapshot(&self) -> [u32; NOTE_CLASSES] {
        std::array::from_fn(|i| self.0[i].load(std::sync::atomic::Ordering::Relaxed))
    }

    /// Editor: each class that moved since `shown`, in `ALL` order, once.
    pub fn report(&self, shown: &mut [u32; NOTE_CLASSES], mut line: impl FnMut(&'static str)) {
        let now = self.snapshot();
        for note in StreamNote::ALL {
            if now[note as usize] != shown[note as usize] { line(note.line()); }
        }
        *shown = now;
    }
}

impl Default for StreamNotes {
    fn default() -> Self { Self::new() }
}

/// The live counters (P2 C15).
pub static STREAM_NOTES: StreamNotes = StreamNotes::new();

/// One live visit's renewal: when it runs next, and which lines it still owes.
#[derive(Debug)]
pub struct Renewal {
    renew_at: u64,
    expires_at: u64,
    last_failed: Option<u64>,
    stopped: bool,
    last: Jobs,
    secure_logged: Option<u32>,
}

impl Renewal {
    /// At publication, from the open's fresh envelope (its `ok` line is the caller's).
    pub const fn new(renew_at: u64, expires_at: u64) -> Self {
        Self { renew_at, expires_at, last_failed: None, stopped: false, last: Jobs::Ok, secure_logged: None }
    }

    /// A renewal should start now.
    pub fn due(&self, now: u64) -> bool {
        !self.stopped && next_wake(now, self.renew_at, self.expires_at, self.last_failed).is_some_and(|at| now >= at)
    }

    pub fn stopped(&self) -> bool { self.stopped }

    /// A fresh envelope was published. The line, if the class changed.
    pub fn renewed(&mut self, renew_at: u64, expires_at: u64) -> Option<&'static str> {
        (self.renew_at, self.expires_at, self.last_failed) = (renew_at, expires_at, None);
        self.note(Jobs::Ok)
    }

    /// Signed out or barred. Keep the visit, but fail the next login even if the
    /// previously published proof has time left (D4).
    pub fn ended(&mut self, jobs: Jobs, revoke: impl FnOnce()) -> Option<&'static str> {
        revoke();
        self.stopped = true;
        self.note(jobs)
    }

    /// The jobs failed, or their answer could not be published: again in `RETRY_SECONDS`.
    pub fn failed(&mut self, now: u64) -> Option<&'static str> {
        self.last_failed = Some(now);
        self.note(Jobs::Failed)
    }

    /// True once for each Secure station generation: the caller logs its class then.
    pub fn secure_unlogged(&mut self, generation: u32) -> bool {
        if self.secure_logged == Some(generation) { return false; }
        self.secure_logged = Some(generation);
        true
    }

    fn note(&mut self, jobs: Jobs) -> Option<&'static str> {
        (std::mem::replace(&mut self.last, jobs) != jobs).then_some(jobs.line())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::quickplay::service::switching::Cause;
    use std::net::Ipv4Addr;

    #[test]
    fn next_wake_is_the_renewal_time_without_a_failure() {
        assert_eq!(next_wake(10, 100, 200, None), Some(100));
        assert_eq!(next_wake(150, 100, 200, None), Some(100), "overdue: now");
    }

    #[test]
    fn next_wake_retries_thirty_seconds_after_a_failure() {
        assert_eq!(next_wake(120, 100, 200, Some(110)), Some(140));
        assert_eq!(next_wake(50, 100, 200, Some(20)), Some(100), "never before the renewal time");
        assert_eq!(next_wake(120, 100, 200, Some(u64::MAX)), Some(u64::MAX), "no overflow");
    }

    #[test]
    fn next_wake_stops_at_expiry() {
        assert_eq!(next_wake(200, 100, 200, None), None);
        assert_eq!(next_wake(250, 100, 200, Some(190)), None);
        assert_eq!(next_wake(199, 100, 200, Some(190)), Some(220), "a retry past expiry is never reached");
        assert!(!Renewal::new(100, 200).due(200));
    }

    #[test]
    fn renewal_runs_when_due_and_logs_each_class_change_once() {
        let mut r = Renewal::new(100, 200);
        assert!(!r.due(99) && r.due(100));
        assert_eq!(r.failed(100), Some("pando visit jobs failed"));
        assert!(!r.due(129) && r.due(130));
        assert_eq!(r.failed(130), None, "same class: no new line");
        assert_eq!(r.renewed(300, 400), Some("pando visit jobs ok"));
        assert!(!r.due(299) && r.due(300));
        assert_eq!(r.renewed(500, 600), None);
        assert_eq!(r.ended(Jobs::SignedOut, || {}), Some("pando visit jobs signed_out"));
        assert!(r.stopped() && !r.due(500), "signed out: no more renewals");
        let mut barred = Renewal::new(100, 200);
        assert_eq!(barred.ended(Jobs::Barred, || {}), Some("pando visit jobs barred"));
        assert!(!barred.due(150));
    }

    #[test]
    fn the_secure_class_is_logged_once_per_generation_and_by_class_only() {
        use super::super::StationClass;
        let mut r = Renewal::new(100, 200);
        assert!(r.secure_unlogged(3) && !r.secure_unlogged(3));
        assert!(r.secure_unlogged(4));
        for class in [StationClass::Public, StationClass::Private, StationClass::Loopback, StationClass::Unusable] {
            let line = secure_line(class);
            assert_eq!(line.strip_prefix("pando secure station class="), Some(class.name()));
        }
        for jobs in [Jobs::Ok, Jobs::SignedOut, Jobs::Barred, Jobs::Failed] {
            let line = jobs.line();
            assert!(!line.to_ascii_lowercase().contains("refus") && !line.bytes().any(|b| b.is_ascii_digit()), "{line}");
        }
    }

    #[test]
    fn stream_notes_are_written_once_per_class_that_moved_and_by_class_only() {
        let notes = StreamNotes::new();
        let mut shown = notes.snapshot();
        let mut lines = Vec::new();
        notes.report(&mut shown, |l| lines.push(l));
        assert!(lines.is_empty(), "nothing moved");
        notes.note(StreamNote::Name);
        notes.note(StreamNote::NameMapped);
        notes.note(StreamNote::Name);
        notes.report(&mut shown, |l| lines.push(l));
        assert_eq!(lines, ["pando login name mapped", "pando stream ended reason=name"]);
        lines.clear();
        notes.report(&mut shown, |l| lines.push(l));
        assert!(lines.is_empty(), "written once");
        // A new visit starts from the counts at its publication.
        notes.note(StreamNote::Owner);
        let mut fresh = notes.snapshot();
        notes.note(StreamNote::Auth);
        notes.report(&mut fresh, |l| lines.push(l));
        assert_eq!(lines, ["pando stream route=auth"]);
        // P2 C16: the station parser's classes come between the nsd and the WebSocket lines.
        lines.clear();
        notes.note(StreamNote::Auth);
        notes.note(StreamNote::StationName);
        notes.note(StreamNote::StationAuth);
        notes.note(StreamNote::NameMapped);
        notes.report(&mut fresh, |l| lines.push(l));
        assert_eq!(lines, ["pando login name mapped", "pando station route=auth",
                           "pando station ended reason=name", "pando stream route=auth"]);
        assert_eq!(StreamNote::ALL.len(), NOTE_CLASSES);
        for (index, note) in StreamNote::ALL.into_iter().enumerate() {
            assert_eq!(note as usize, index);
            let line = note.line();
            assert!(line.starts_with("pando "), "{line}");
            assert!(!line.to_ascii_lowercase().contains("refus") && !line.bytes().any(|b| b.is_ascii_digit()), "{line}");
            assert!(!line.contains('.') && !line.contains(':'), "no name or address: {line}");
        }
    }

    /// P2 C17: the Secure handoff's classes come after the auth stream and before the Secure
    /// stream, so one row names the sub-step even when the login still stops.
    #[test]
    fn each_secure_handoff_class_has_its_own_line_between_the_auth_and_secure_streams() {
        let notes = StreamNotes::new();
        let mut shown = notes.snapshot();
        let mut lines = Vec::new();
        for note in [StreamNote::Secure, StreamNote::StationLiteral, StreamNote::SecureOwner, StreamNote::SecureUnusable,
                     StreamNote::SecureHost, StreamNote::SecureVisit, StreamNote::SecureExhausted, StreamNote::SecureBusy,
                     StreamNote::SecureAuthRoute, StreamNote::SecureClass, StreamNote::SecureAuthPort,
                     StreamNote::SecurePortZero, StreamNote::SecureName, StreamNote::SecureMalformed,
                     StreamNote::SecureMissing, StreamNote::SecureText, StreamNote::SecureCache, StreamNote::Auth] {
            notes.note(note);
        }
        notes.report(&mut shown, |l| lines.push(l));
        assert_eq!(lines, ["pando stream route=auth", "pando secure handoff form=cache", "pando secure handoff form=text",
                           "pando secure handoff ended reason=missing", "pando secure handoff ended reason=malformed",
                           "pando secure handoff ended reason=name", "pando secure handoff ended reason=port_zero",
                           "pando secure handoff ended reason=auth_port", "pando secure handoff ended reason=class",
                           "pando secure handoff ended reason=auth_route", "pando secure handoff ended reason=busy",
                           "pando secure handoff ended reason=exhausted", "pando secure handoff ended reason=visit",
                           "pando secure handoff ended reason=host",
                           "pando secure handoff ended reason=unusable", "pando secure handoff ended reason=owner",
                           "pando station ended reason=literal", "pando stream route=secure"]);
    }

    /// P2 C17, read from the Switch-only hook source: the Pando Secure arm.
    #[test]
    fn the_secure_arm_reads_either_form_only_inside_a_live_login_and_counts_each_class() {
        let names = include_str!("../../../runtime/quickplay/retail_tcp/fixed_names.rs");
        let start = names.find("unsafe fn station_cache(").unwrap();
        let arm = &names[start..names.find("static STATION_GENERATION").unwrap()];
        let body = &arm[arm.find("unsafe fn pando_secure_station(").unwrap()..];
        // Live login before the read; after the record; a late loss revokes what was recorded.
        let before = body.find("if pando_login() != Some(bound) { Err(StreamNote::SecureOwner) }").unwrap();
        assert!(before < body.find("station_cache(station)").unwrap());
        let filled = body.find("if pando::filled_cache(cache).is_some()").unwrap();
        let fallback = body.find("station_text(station)").unwrap();
        assert!(filled < fallback && body[filled..fallback].contains("None } else {"));
        assert!(body[fallback..].find("pando_login() != Some(bound)").unwrap()
            < body[fallback..].find("account::pando_record_secure(").unwrap());
        let record = body.find("account::pando_record_secure(bound, ip, port)").unwrap();
        let after = body.find("(Ok((_, form, _)), Ok(_)) if pando_login() == Some(bound) => form,").unwrap();
        assert!(record < after);
        assert!(body[after..].contains("account::pando_revoke_handoff(bound, generation)"));
        // Either form goes through the one pure classifier; every outcome is counted once.
        assert!(body.contains("pando::secure_endpoint(cache, text)"));
        assert_eq!(body.matches("pando_station_note(").count(), 3);
        // P2 C18: a local literal records through the mapped arm only, with the game's own
        // literal and port (the table supplies the destination); `form=mapped` is counted only
        // with a recorded form, never with a close.
        assert!(body.contains("let recorded = if mapped { account::pando_record_mapped_secure(bound, ip, port) }"));
        assert!(body.contains("let taken = matches!(note, StreamNote::SecureCache | StreamNote::SecureText);"));
        assert!(body.contains("if mapped && taken { pando_station_note(StreamNote::SecureMapped); }"));
        // P2 C19: `port=reply` only with a taken station whose port is not the native one.
        assert!(body.contains("if taken && port != crate::relay::quickplay::pando::routes::SECURE_PORT {\n        pando_station_note(StreamNote::SecurePortReply);"));
        assert!(!body.contains("pando_secure(") && !body.contains(".auth("), "the hook never picks an address");
        // P2 C20b: a declined handoff takes the class of the table check that closed it while
        // the login is live, else the lost login; the class comes after the revoke.
        assert!(body.contains("(Ok(_), Err(miss)) if pando_login() == Some(bound) => StreamNote::handoff_miss(miss),"));
        assert_eq!(body.matches("account::pando_record_secure(").count(), 1);
        assert!(body.contains("(Ok(_), Err(_)) => StreamNote::SecureOwner,"));
        assert!(!body.contains("pando_is_visit_host") && !body.contains("SecurePort }"));
        // The text read is bounded and in place: no lock, allocation, lookup or log text.
        for banned in ["lock(", "Vec", "String", "format!", "Box", "resolve", "event(", "CStr::from_ptr", "with_companion"] {
            assert!(!arm.contains(banned), "{banned}");
        }
        assert!(arm.contains("(0..STATION_TEXT_MAX).find("));
        // EdenNso keeps its own Secure handoff unchanged; Pando goes only to its arm.
        let hook = &names[names.find("unsafe fn secure_station(").unwrap()..names.find("fn pando_station_note(").unwrap()];
        // P2 C19: the Nintendo path never reaches either arm.
        assert!(hook.find("if !crate::runtime::quickplay::private_selected_this_boot() { return; }").unwrap()
            < hook.find("pando_selected()").unwrap());
        assert!(hook.contains("if let Some(bound) = pando_selected() { return unsafe { pando_secure_station(ctx, bound) }; }"));
        assert!(hook.contains("station_handoff(ctx, crate::relay::quickplay::eden_nso::Role::Secure)"));
        // A literal the table does not route is counted at the station parser.
        let parser = &names[names.find("unsafe fn station_ip(").unwrap()..names.find("// Both callers of the numeric parser").unwrap()];
        let literal = &parser[parser.find("account::pando_convert(visit, ip)").unwrap()..parser.find("// A name (P2 C16)").unwrap()];
        assert!(literal.contains("StreamNote::StationLiteral"));
        // A literal the table does not route keeps its native conversion only when it is global
        // unicast and this visit's login is live; it is never added to the table there.
        let kept = literal.find("if crate::relay::quickplay::pando::global_unicast(ip) && pando_login() == Some(visit) {").unwrap();
        assert!(kept < literal.find("StreamNote::StationKept").unwrap());
        assert!(literal[kept..].find("} else {").unwrap() < literal.find("ctx.registers[0].set_x(0);").unwrap());
        assert!(!literal.contains("record_"));
        // P2 C21: a kept literal is the game's own; nothing admits or gates it.
        assert!(!parser.contains("admit_peer") && !parser.contains("account::pando_secure(visit)"));
        // P2 C18: a local unicast literal is kept too, during the live login only, counted apart.
        let local = literal.find("} else if crate::relay::quickplay::pando::routes::local(ip) && pando_login() == Some(visit) {").unwrap();
        assert!(kept < local && local < literal.find("StreamNote::StationKeptLocal").unwrap());
        assert!(literal.find("StreamNote::StationKeptLocal").unwrap() < literal.find("ctx.registers[0].set_x(0);").unwrap());
        // curl's parser names a stale pin separately from an unknown endpoint.
        let curl = &names[names.find("unsafe fn curl_owner_ip(").unwrap()..names.find("unsafe fn curl_parent_ip(").unwrap()];
        assert!(curl.contains("None => return stop(StreamNote::Pin),"));
        // Pia's NAT lookup counts each answer and still looks nothing up.
        let udp = include_str!("../../../runtime/quickplay/retail_udp.rs");
        let nat = &udp[udp.find("ServiceScope::Private(bound) if bound.service == ServiceId::Pando => {").unwrap()..];
        let nat = &nat[..nat.find("        _ => match origin {").unwrap()];
        for class in ["StreamNote::NatPrimary", "StreamNote::NatSecondary", "StreamNote::NatRoute", "StreamNote::NatName"] {
            assert!(nat.contains(class), "{class}");
        }
        assert!(!nat.contains("resolve") && !nat.contains("CStr"));
    }

    /// P2 C17: the later classes keep their order after the Secure stream.
    #[test]
    fn the_pin_and_nat_classes_follow_the_stream_lines() {
        let notes = StreamNotes::new();
        let mut shown = notes.snapshot();
        let mut lines = Vec::new();
        for note in [StreamNote::NatName, StreamNote::NatRoute, StreamNote::NatSecondary, StreamNote::NatPrimary,
                     StreamNote::Pin, StreamNote::Secure, StreamNote::StationKept] {
            notes.note(note);
        }
        notes.report(&mut shown, |l| lines.push(l));
        assert_eq!(lines, ["pando station kept literal", "pando stream route=secure", "pando stream ended reason=pin",
                           "pando nat route=primary", "pando nat route=secondary", "pando nat ended reason=route",
                           "pando nat ended reason=name"]);
    }

    /// P2 C18: the mapped handoff, the local literal, the native TCP stop and the declined
    /// datagram each have their own line, in path order.
    #[test]
    fn the_mapped_secure_and_later_stops_have_their_own_lines_in_path_order() {
        let notes = StreamNotes::new();
        let mut shown = notes.snapshot();
        let mut lines = Vec::new();
        for note in [StreamNote::DatagramAddress, StreamNote::DatagramVisit, StreamNote::DatagramRetail, StreamNote::DatagramSecure, StreamNote::DatagramGame, StreamNote::NatPrimary, StreamNote::TcpOther,
                     StreamNote::TcpSecure, StreamNote::Secure, StreamNote::StationKeptLocal, StreamNote::SecurePortReply,
                     StreamNote::SecureMapped, StreamNote::SecureText, StreamNote::Auth] {
            notes.note(note);
        }
        notes.report(&mut shown, |l| lines.push(l));
        assert_eq!(lines, ["pando stream route=auth", "pando secure handoff form=text", "pando secure handoff form=mapped",
                           "pando secure handoff port=reply", "pando station kept local", "pando stream route=secure", "pando tcp ended reason=secure",
                           "pando tcp ended reason=other", "pando nat route=primary", "pando datagram route=game",
                           "pando datagram ended reason=secure", "pando datagram ended reason=retail",
                           "pando datagram ended reason=visit", "pando datagram ended reason=address"]);
    }

    /// P2 C21, read from the Switch-only hook sources: both datagram directions go through the one
    /// counted check (the game's own passes, a miss is counted by class); the native TCP stop
    /// (NEX's service transport) is counted and opens nothing.
    #[test]
    fn datagrams_are_counted_and_native_tcp_stays_closed() {
        let udp = include_str!("../../../runtime/quickplay/retail_udp.rs");
        assert!(udp.contains("return pando_datagram(bound, to).map_or_else(|| refuse(13), send_to);"));
        assert!(udp.contains("            pando_datagram(bound, source)\n"));
        let declined = &udp[udp.find("fn pando_datagram(").unwrap()..udp.find("pub(super) fn prepare_fixed(").unwrap()];
        assert!(declined.contains("StreamNote::datagram_miss") && declined.contains("StreamNote::DatagramGame"));
        for banned in ["lock(", "Vec", "String", "format!", "Box", "admit_peer", "send", "record_"] {
            assert!(!declined.contains(banned), "{banned}");
        }
        let tcp = include_str!("../../../runtime/quickplay/retail_tcp.rs");
        let owned = &tcp[tcp.find("unsafe fn connect_owned(").unwrap()..tcp.find("unsafe extern \"C\" fn curl_connect(").unwrap()];
        let arm = &owned[owned.find("ServiceScope::Private(bound) if bound.service == super::ServiceId::Pando => {").unwrap()..];
        let arm = &arm[..arm.find("fail(13)\n").unwrap()];
        assert!(arm.contains("StreamNote::TcpSecure") && arm.contains("StreamNote::TcpOther"));
        assert!(!arm.contains("retail.connect") && !arm.contains("redirect("), "nothing is opened");
    }

    /// P2 C16, read from the Switch-only hook source: the NEX DNS check's name arm.
    #[test]
    fn the_station_parser_gives_only_a_live_login_its_auth_route_and_keeps_the_resolver_fence() {
        let names = include_str!("../../../runtime/quickplay/retail_tcp/fixed_names.rs");
        let arm = &names[names.find("unsafe fn pando_auth_station(").unwrap()..];
        let arm = &arm[..arm.find("\n}\n").unwrap()];
        // The live login (Pando selected AND this generation's attempt) before and after the read.
        assert_eq!(arm.matches("pando_login() != Some(visit)").count(), 1);
        assert!(arm.find("pando_login() != Some(visit)").unwrap() < arm.find("pando_station_name(").unwrap());
        assert!(arm.contains("(pando_login() == Some(visit)).then_some(ip)"));
        // Bounded stack copy; no lock, allocation, lookup or log text on the game thread.
        for banned in ["lock(", "Vec", "String", "format!", "Box", "resolve", "event(", "CStr::from_ptr"] {
            assert!(!arm.contains(banned), "{banned}");
        }
        let hook = &names[names.find("unsafe fn station_ip(").unwrap()..names.find("// Both callers of the numeric parser").unwrap()];
        let pando = &hook[hook.find("if let Some(visit) = pando {").unwrap()..];
        // A literal still goes only through the table; a name only through the auth-name arm.
        assert!(pando.find("account::pando_convert(visit, ip)").unwrap() < pando.find("pando_auth_station(visit, host)").unwrap());
        assert!(pando.contains("StreamNote::StationAuth") && pando.contains("StreamNote::StationName"));
        // The resolver fence is unchanged: only Stock may look a name up; a private scope gets 8.
        let tcp = include_str!("../../../runtime/quickplay/retail_tcp.rs");
        let resolve = &tcp[tcp.find("unsafe extern \"C\" fn resolve(").unwrap()..tcp.find("unsafe extern \"C\" fn curl_resolve(").unwrap()];
        let curl = &tcp[tcp.find("unsafe extern \"C\" fn curl_resolve(").unwrap()..tcp.find("fn mock_service(").unwrap()];
        for (body, call) in [(resolve, "(retail.resolve)"), (curl, "(retail.curl_resolve)")] {
            let pin = body.find("if let Some(_stock) = REGISTRY.stock_resolver(service_scope) {").unwrap();
            assert!(pin < body.find(call).unwrap());
            assert!(!body.contains("live_owner()"));
        }
        assert!(resolve.contains("8 // EAI_NONAME"));
        assert!(!resolve.contains("Pando") && !resolve.contains("pando"));
    }

    /// Every stop on the visit's own WebSocket at curl's parser and connect names its class.
    #[test]
    fn each_pando_stream_stop_at_curl_parser_and_connect_is_counted() {
        let names = include_str!("../../../runtime/quickplay/retail_tcp/fixed_names.rs");
        let parser = &names[names.find("unsafe fn curl_owner_ip(").unwrap()..names.find("unsafe fn curl_parent_ip(").unwrap()];
        // Not counted before the owner check: other curl work is not this visit's stream.
        assert!(parser.find("if !owner { return; }").unwrap() < parser.find("let stop =").unwrap());
        assert!(parser.contains("let stop = |note| if pando.is_some() { pando_station_note(note) };"));
        let owned = &parser[parser.find("let stop =").unwrap()..];
        assert_eq!(owned.matches("return stop(StreamNote::Station)").count(), 4);
        assert!(!owned.contains("return;") && !owned.contains("return }"));
        let tcp = include_str!("../../../runtime/quickplay/retail_tcp.rs");
        let connect = &tcp[tcp.find("unsafe extern \"C\" fn curl_connect(").unwrap()..tcp.find("unsafe fn redirect(").unwrap()];
        let arm = &connect[connect.find("ServiceId::EdenNso | super::ServiceId::Pando) {").unwrap()..];
        let arm = &arm[..arm.find("let native = super::super::native(dest);").unwrap()];
        assert!(arm.contains("if bound.service == super::ServiceId::Pando { pando_note(StreamNote::Connect); }"));
        // Each early stop goes through `stop`; only `fixed_stream`, which counts itself, does not.
        assert_eq!(arm.matches("return stop(").count(), 5);
        assert_eq!(arm.matches("return fail(").count(), 1);
        assert!(arm.contains("fixed_stream(bound, object as *mut u8, Some(target)) }) else { return fail(13) }"));
    }

    const ROUTES: RouteSet = RouteSet::fixture(Ipv4Addr::new(203, 0, 113, 1),
        [Ipv4Addr::new(203, 0, 113, 2), Ipv4Addr::UNSPECIFIED]);

    #[test]
    fn carried_routes_reach_the_open_once() {
        let mut carried = Carried::new();
        assert_eq!(carried.take(5), None, "nothing selected");
        carried.put(ROUTES, 10);
        assert_eq!(carried.take(10 + CARRY_TICKS), Some(ROUTES));
        assert_eq!(carried.take(10 + CARRY_TICKS), None, "taken once");
    }

    #[test]
    fn carried_routes_from_the_newest_selection_only() {
        let mut carried = Carried::new();
        carried.put(ROUTES, 10);
        let newer = RouteSet { auth: Ipv4Addr::new(203, 0, 113, 9), ..ROUTES };
        carried.put(newer, 20);
        assert_eq!(carried.take(30), Some(newer));
        carried.put(ROUTES, 40);
        carried.clear();
        assert_eq!(carried.take(41), None, "the player left the row");
    }

    #[test]
    fn carried_routes_too_old_or_from_a_clock_that_went_back_give_nothing() {
        let mut carried = Carried::new();
        carried.put(ROUTES, 10);
        assert_eq!(carried.take(11 + CARRY_TICKS), None);
        assert_eq!(carried.take(10), None, "dropped by the failed take");
        carried.put(ROUTES, 10);
        assert_eq!(carried.take(9), None);
    }

    #[test]
    fn one_attempt_at_a_time_and_only_its_own_end() {
        let cell = AttemptCell::new();
        assert!(!cell.begin(0) && !cell.is(0));
        assert!(cell.begin(7) && cell.is(7));
        assert!(!cell.begin(8), "one at a time");
        assert!(!cell.end(8) && cell.is(7), "a stale end leaves the live attempt");
        assert!(cell.end(7) && !cell.is(7));
        assert!(!cell.end(7), "ends once");
        assert!(cell.begin(8) && cell.is(8));
    }

    #[test]
    fn retirement_ends_the_attempt_before_withdrawal() {
        let cell = AttemptCell::new();
        assert!(cell.begin(7));
        let mut withdrawn = false;
        retire(&cell, 7, || {
            assert!(!cell.is(7), "the account visit is gone before the withdrawal");
            withdrawn = true;
        });
        assert!(withdrawn);
        // A late retirement of an old visit withdraws only its own, and leaves the live attempt.
        assert!(cell.begin(9));
        retire(&cell, 7, || ());
        assert!(cell.is(9));
    }

    #[test]
    fn open_failures_map_to_the_pando_causes() {
        let expected = [(OpenFailure::NoRoutes, Cause::PandoUnreachable), (OpenFailure::Jobs, Cause::PandoUnreachable),
                        (OpenFailure::Closed, Cause::PandoOpenFailed), (OpenFailure::Save, Cause::PandoOpenFailed)];
        assert_eq!(expected.map(|(f, _)| f), OpenFailure::ALL);
        for (failure, cause) in expected {
            assert_eq!(Cause::of(failure.text()), Some(cause), "{failure:?}");
            let line = failure.line();
            assert!(line.starts_with("pando visit open ended step="), "{line}");
            assert!(!line.to_ascii_lowercase().contains("refus") && !line.bytes().any(|b| b.is_ascii_digit()), "{line}");
        }
    }

    #[test]
    fn publication_runs_once_and_a_failure_is_never_retried() {
        let mut stage = Stage::Pending(3);
        assert!(stage.pending());
        assert_eq!(stage.take(), Some(3));
        assert!(!stage.pending() && !stage.is_published(), "spent: the publication failed");
        assert_eq!(stage.take(), None, "no retry");
        let mut stage = Stage::Pending(4);
        assert_eq!(stage.take(), Some(4));
        stage.published();
        assert!(stage.is_published());
        assert_eq!(stage.take(), None);
        assert!(stage.is_published(), "taking again leaves it published");
        let mut pending = Stage::Pending(5);
        pending.published();
        assert!(pending.pending(), "only a taken publication can finish");
    }

    #[test]
    fn the_runtime_open_uses_the_pando_account_visit_and_its_serial() {
        let open = include_str!("../../../runtime/quickplay/pando_visit.rs");
        for call in ["format!", "socket(", "connect(", "sendto("] {
            assert!(!open.contains(call), "{call}");
        }
        // Only the fixed class lines are logged: no name, account or address can reach one.
        for line in open.lines().filter(|l| l.contains("event(")) {
            assert!(line.contains(".line())") || line.contains("secure_line(") || line.contains("event(line)"), "{line}");
        }
        // The serial is read before the visit: a sign-out in between ends the jobs.
        let serial = open.find("let serial = super::super::https_probe::trial_serial();").expect("serial");
        let visit = open.find("let visit = super::pando_account_visit()").expect("visit");
        assert!(serial < visit);
        assert_eq!(open.matches("pando_visit_refresh(").count(), 1);
        assert!(open.contains("pando_visit_refresh(visit, serial)"));
        // A failed open ends its attempt.
        assert!(open.contains("super::PANDO_ATTEMPT.end(key)"));
        let entry = include_str!("../../../runtime/quickplay.rs");
        assert!(entry.contains("pando::visit::retire(&PANDO_ATTEMPT, self.key, || account::withdraw(self.bound))"));
        let switch = include_str!("../../../runtime/quickplay/switch.rs");
        assert!(switch.contains("pando::carry(routes,"), "the selection's routes are carried");
    }

    /// C13 activation fence, read from the runtime sources (none of it runs on the host).
    #[test]
    fn the_activated_visit_keeps_each_service_on_its_own_servers() {
        let switch = include_str!("../../../runtime/quickplay/switch.rs");
        // The carry survives into the private scope: nothing clears it between the selection's
        // check and the open, and the check runs before anything is parked.
        assert!(!switch.contains("deselect") && !switch.contains("select_on_retail_route"));
        let begin = &switch[switch.find("fn begin(").unwrap()..switch.find("fn pando_admitted(").unwrap()];
        let check = begin.find("Self::pando_admitted(id)").expect("pre-park check");
        assert!(check < begin.find("s.arm(").unwrap() && check < begin.find("park::owner()").unwrap());
        // Signed out: the existing pass-through ("No Pando account") comes first, unchanged.
        assert!(begin.find("ServiceId::Pando => pando_session()").unwrap() < check);
        assert!(begin.find("pando::text::SIGN_IN_FIRST").unwrap() < check);
        let admitted = &switch[switch.find("fn pando_admitted(").unwrap()..];
        let admitted = &admitted[..admitted.find("\n    }\n").unwrap()];
        assert!(admitted.contains("pando::carry(routes,") && admitted.contains("s.pass_through(ServiceId::Pando"));

        let runtime = include_str!("../../../runtime/quickplay/pando.rs");
        // Nintendo's row opens only on a finished, not-redirected check; there is no Pando row
        // on Nintendo's route any more.
        assert!(runtime.contains("fn retail_open() -> bool { REDIRECT.retail_open(false) }"));
        // C14a (provisional): Pando routes itself. The selection's routes come from SSC's own
        // answer for Pando's host only, the redirect verdict is published for Nintendo exactly as
        // before, and only a selection's check builds routes.
        let check = &runtime[runtime.find("fn check(").unwrap()..runtime.find("fn post(").unwrap()];
        assert!(check.contains("let verdict = if answered { pando::classify(&retail, &own) } else { Verdict::Unknown };"));
        assert!(check.contains("REDIRECT.publish(serial, verdict)"));
        assert!(check.contains("if visit { pando::visit_routes(&retail, &own) } else { None }"));
        assert!(!runtime.contains("Verdict::Active"), "the redirect no longer admits Pando");
        assert_eq!(runtime.matches("post(&mut helper, now, true)").count(), 1, "only the selection builds routes");
        assert!(runtime.contains("pando::visit_admits(REDIRECT.answer(serial), routes.is_some())"));
        for gone in ["SELECTED", "fn selected(", "fn choose(", "fn deselect("] {
            assert!(!runtime.contains(gone), "{gone}");
        }
        let entry = include_str!("../../../runtime/quickplay.rs");
        assert!(!entry.contains("pando::selected()"));
        // Stock (Nintendo's servers) only on Nintendo's own route and only while not redirected:
        // a Pando route is Private or Closed, never Stock.
        let scope = &entry[entry.find("fn service_scope()").unwrap()..entry.find("fn native_scope()").unwrap()];
        let stock = &scope[scope.find("if destination()").unwrap()..scope.find("ServiceScope::Stock").unwrap()];
        assert!(stock.contains("destination() == Some(ServiceId::Nintendo)") && stock.contains("pando::retail_open()"));
        assert_eq!(scope.matches("ServiceScope::Stock").count(), 1);

        // Pando's routes have one writer, for a Pando bound only: under NSO or OpenSmash their
        // owner stays 0 and every Pando hook arm refuses.
        let account = include_str!("../../../runtime/quickplay/account/mod.rs");
        assert_eq!(account.matches("self.routes.publish_visit(").count(), 1);
        let writer = &account[account.find("fn publish_pando_routes(").unwrap()..account.find("fn publish_pando_visit(").unwrap()];
        assert!(writer.contains("if bound.service != ServiceId::Pando { return Err("));
        assert!(writer.find("bound.service != ServiceId::Pando").unwrap() < writer.find("self.routes.publish_visit(").unwrap());

        // The live visit is a routed private visit, not Nintendo's native route.
        let mode = include_str!("../../../runtime/mode_provider.rs");
        assert!(mode.contains("Some(ServiceId::Nintendo) => Route::Native") && !mode.contains("ServiceId::Pando) => Route::Native"));

        // A failed selection reuses the existing cause and text ("Pando not set up").
        assert!(switch.contains("if target == ServiceId::Pando && !Self::pando_admitted(id)? {\n            return Err(crate::relay::quickplay::pando::text::NOT_ACTIVE);"));
    }

    #[test]
    fn a_visit_routes_owner_is_live_only_between_publish_and_clear() {
        use super::super::routes::PandoRoutes;
        let routes = PandoRoutes::new();
        assert!(!routes.owner_is(7));
        assert!(routes.publish(7, Ipv4Addr::new(203, 0, 113, 1), [Ipv4Addr::new(203, 0, 113, 2), Ipv4Addr::UNSPECIFIED]));
        assert!(routes.owner_is(7) && !routes.owner_is(8) && !routes.owner_is(0));
        let _ = routes.clear(8);
        assert!(routes.owner_is(7), "another visit's withdrawal clears nothing");
        let _ = routes.clear(7);
        assert!(!routes.owner_is(7));
    }
}
