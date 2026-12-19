//! Read-only `ssc.net/1` state for the optional ssbu-hw-bridge registry: what
//! SSC decided about the network path (service, visit, causes, forwarder
//! counts, park and the title's network worker). Operator Ruling 168.
//! Hooks and game threads only do relaxed atomic stores and adds into `TAPS`;
//! the room worker builds and publishes the block. Nothing here locks,
//! allocates in a tap, reads game memory or does I/O. The schema is
//! documented in docs/BRIDGE-STATE.md and a host test keeps the two equal.
use core::{
    fmt::{self, Debug, Write},
    sync::atomic::{AtomicU64, AtomicU8, Ordering::Relaxed},
};
use std::io::ErrorKind;

use crate::{
    mode_state::Buf,
    outbox::{Offer, Refusal, REASONS},
    relay::quickplay::service::switching::Cause,
};

pub const NAME: &[u8] = b"ssc.net";
pub const SCHEMA_ID: u32 = 17;
pub const VERSION: u32 = 1;
/// A changed block is published at most this often.
pub const INTERVAL_MS: u64 = 250;
/// The longest block (every counter at `u64::MAX`, the longest names) is 1832
/// bytes, so the 512 bytes of `ssc.mode/1` do not hold it. The bridge accepts 2048.
pub const MAX_PAYLOAD: usize = 1840;
/// Counts of a relay PONG older than this are no longer shown: the relay's own lease.
pub const ONLINE_MAX_AGE_MS: u64 = 10_000;
/// The Online banner gives way to the counts every other period of this length.
pub const ONLINE_BANNER_MS: u64 = 3_000;

macro_rules! names {
    ($(#[$meta:meta])* $kind:ident { $($variant:ident = $name:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        pub enum $kind { $($variant),+ }

        impl $kind {
            #[cfg(test)]
            pub const ALL: &[$kind] = &[$($kind::$variant),+];

            pub fn name(self) -> &'static str {
                match self { $($kind::$variant => $name),+ }
            }
        }
    };
}

names! {
    /// The newest decision SSC took about a visit to the active service.
    Visit {
        None = "none", Requested = "requested", Admitted = "admitted",
        Entered = "entered", Parked = "parked", Closed = "closed",
    }
}

names! {
    /// How the active service's traffic leaves: the title's own stack or SSC's relay.
    Route { None = "none", Native = "native", Relay = "relay" }
}

names! {
    /// The park of the previous service, from `teardown::Phase`.
    Park {
        None = "none", Requested = "requested", Running = "running", Drained = "drained",
        Left = "left", Failed = "failed", Recovering = "recovering",
    }
}

names! {
    /// The title's network worker, as far as SSC's own removal call shows.
    Worker { Present = "present", Removed = "removed" }
}

impl Visit {
    fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Requested,
            2 => Self::Admitted,
            3 => Self::Entered,
            4 => Self::Parked,
            5 => Self::Closed,
            _ => Self::None,
        }
    }
}

impl Worker {
    fn from_code(code: u8) -> Self {
        if code == Self::Removed as u8 { Self::Removed } else { Self::Present }
    }
}

/// `cause` is 0 before any cause, then `Cause as u8`, then this for a failure
/// that has no known cause.
const UNKNOWN_CAUSE: u8 = Cause::ALL.len() as u8 + 1;

/// Closing and send errors are reported from this fixed list; anything else is `Other`,
/// which is first so its code is 1. Code 0 is "none yet".
pub const KINDS: [ErrorKind; 18] = [
    ErrorKind::Other, ErrorKind::Interrupted, ErrorKind::InvalidInput, ErrorKind::InvalidData,
    ErrorKind::TimedOut, ErrorKind::WouldBlock, ErrorKind::WriteZero, ErrorKind::ConnectionReset,
    ErrorKind::ConnectionAborted, ErrorKind::NotConnected, ErrorKind::BrokenPipe,
    ErrorKind::UnexpectedEof, ErrorKind::PermissionDenied, ErrorKind::NotFound,
    ErrorKind::ConnectionRefused, ErrorKind::AddrNotAvailable, ErrorKind::AlreadyExists,
    ErrorKind::Unsupported,
];

fn kind_code(kind: ErrorKind) -> u8 {
    KINDS.iter().position(|known| *known == kind).map_or(1, |index| index as u8 + 1)
}

/// The forwarder's drop reasons published, in key order.
const DROP_NAMES: [&str; 8] =
    ["not_ready", "inactive", "no_slot", "no_ticket", "registry", "foreign", "denied", "expired"];
const DROPS: usize = DROP_NAMES.len();

/// `Poisoned`, `Pack`, `Write` and `Stale` have no key.
fn drop_slot(reason: Refusal) -> Option<usize> {
    Some(match reason {
        Refusal::NotReady => 0,
        Refusal::Inactive => 1,
        Refusal::NoSlot => 2,
        Refusal::NoTicket => 3,
        Refusal::Registry => 4,
        Refusal::Foreign => 5,
        Refusal::Denied => 6,
        Refusal::Expired => 7,
        Refusal::Poisoned | Refusal::Pack | Refusal::Write | Refusal::Stale => return None,
    })
}

/// Relay to game: every reason has a key, in `Refusal::ALL` order.
const DELIVERY_NAMES: [&str; REASONS] = [
    "not_ready", "poisoned", "inactive", "no_slot", "no_ticket", "registry", "pack", "write",
    "stale", "expired", "foreign", "denied",
];
/// The queue from the lease worker to the editor, by `outbox::class`.
const CLASS_NAMES: [&str; 3] = ["small", "medium", "large"];
/// The errno values the game's send hook answers with itself; anything else is `other`.
const ERRNO_NAMES: [&str; 5] = ["11", "13", "90", "107", "other"];

fn errno_slot(code: i32) -> usize {
    match code {
        11 => 0,
        13 => 1,
        90 => 2,
        107 => 3,
        _ => 4,
    }
}

/// Counts are since boot and never reset. Every field is written by a relaxed
/// store or add and read by the room worker.
pub struct Taps {
    visit: AtomicU8,
    cause: AtomicU8,
    close_kind: AtomicU8,
    send_error_kind: AtomicU8,
    peers: AtomicU8,
    worker: AtomicU8,
    visit_gen: AtomicU64,
    cause_gen: AtomicU64,
    delivered: AtomicU64,
    retried: AtomicU64,
    drops: [AtomicU64; DROPS],
    send_errors: AtomicU64,
    worker_removed: AtomicU64,
    dlv_delivered: AtomicU64,
    dlv_retried: AtomicU64,
    dlv_drops: [AtomicU64; REASONS],
    miss_frame: AtomicU64,
    miss_scope: AtomicU64,
    queue_full: [AtomicU64; 3],
    hook_errno: [AtomicU64; 5],
    /// PONG number (high 31 bits), then `KNOWN`, seats and rooms.
    online: AtomicU64,
    /// `KNOWN`, searching and partition.
    online_v3: AtomicU64,
}

/// Set in a count word that holds counts; without it the counts are unknown.
const KNOWN: u64 = 1 << 32;
/// The PONG number survives a withdrawal, so the next PONG is always a new word.
const NUMBER: u64 = !(KNOWN | 0xffff_ffff);

fn pair(word: u64) -> Option<(u16, u16)> {
    (word & KNOWN != 0).then_some(((word >> 16) as u16, word as u16))
}

/// Players and advertised rooms on the relay, from its newest PONG.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Online {
    pub seats: u16,
    pub rooms: u16,
}

/// The counts the banner paints at `now_ms`: every other period, and only while known.
pub fn banner_count(online: Option<Online>, now_ms: u64) -> Option<Online> {
    online.filter(|_| now_ms / ONLINE_BANNER_MS % 2 == 1)
}

/// Kept by the room worker: how old the newest PONG's counts are, by its own clock.
#[derive(Default)]
pub struct OnlineAge {
    word: u64,
    since_ms: u64,
}

impl OnlineAge {
    /// Whole seconds since the counts last arrived; None with no counts. Counts
    /// older than `ONLINE_MAX_AGE_MS` are withdrawn, for the banner as well.
    pub fn service(&mut self, taps: &Taps, now_ms: u64) -> Option<u8> {
        let word = taps.online.load(Relaxed);
        if word != self.word {
            (self.word, self.since_ms) = (word, now_ms);
        }
        if word & KNOWN == 0 {
            return None;
        }
        let age = now_ms.saturating_sub(self.since_ms);
        if age > ONLINE_MAX_AGE_MS {
            // A PONG that arrived meanwhile keeps its counts.
            if taps.online.compare_exchange(word, word & NUMBER, Relaxed, Relaxed).is_ok() {
                taps.online_v3.store(0, Relaxed);
            }
            return None;
        }
        Some((age / 1000) as u8)
    }
}

pub static TAPS: Taps = Taps::new();

/// The forwarder's outcome counter (`Counts::mirrored`).
pub(crate) fn forwarded(offer: Offer) {
    TAPS.forwarded(offer);
}

/// The relay to game delivery counter (`Counts::mirrored`).
pub(crate) fn delivered(offer: Offer) {
    TAPS.delivery(offer);
}

impl Taps {
    pub const fn new() -> Self {
        Self {
            visit: AtomicU8::new(0),
            cause: AtomicU8::new(0),
            close_kind: AtomicU8::new(0),
            send_error_kind: AtomicU8::new(0),
            peers: AtomicU8::new(0),
            worker: AtomicU8::new(0),
            visit_gen: AtomicU64::new(0),
            cause_gen: AtomicU64::new(0),
            delivered: AtomicU64::new(0),
            retried: AtomicU64::new(0),
            drops: [const { AtomicU64::new(0) }; DROPS],
            send_errors: AtomicU64::new(0),
            worker_removed: AtomicU64::new(0),
            dlv_delivered: AtomicU64::new(0),
            dlv_retried: AtomicU64::new(0),
            dlv_drops: [const { AtomicU64::new(0) }; REASONS],
            miss_frame: AtomicU64::new(0),
            miss_scope: AtomicU64::new(0),
            queue_full: [const { AtomicU64::new(0) }; 3],
            hook_errno: [const { AtomicU64::new(0) }; 5],
            online: AtomicU64::new(0),
            online_v3: AtomicU64::new(0),
        }
    }

    /// The count fields of one accepted relay PONG; `regional` is searching and
    /// partition, which only the v3 form carries. Runs on the relay socket's reader.
    pub fn online(&self, seats: u16, rooms: u16, regional: Option<(u16, u16)>) {
        let number = (self.online.load(Relaxed) >> 33).wrapping_add(1) & 0x7fff_ffff;
        self.online_v3.store(regional.map_or(0, |(searching, partition)| {
            KNOWN | u64::from(searching) << 16 | u64::from(partition)
        }), Relaxed);
        self.online.store(number << 33 | KNOWN | u64::from(seats) << 16 | u64::from(rooms), Relaxed);
    }

    /// Seats and rooms for the banner: one relaxed load, safe in the UI pass.
    pub fn online_shown(&self) -> Option<Online> {
        pair(self.online.load(Relaxed)).map(|(seats, rooms)| Online { seats, rooms })
    }

    /// One outcome of handing a relay datagram to the game's socket.
    pub fn delivery(&self, offer: Offer) {
        let counter = match offer {
            Offer::Delivered => &self.dlv_delivered,
            Offer::Retry => &self.dlv_retried,
            Offer::Refused(reason) => &self.dlv_drops[reason as usize],
        };
        counter.fetch_add(1, Relaxed);
    }

    /// The lease worker read a relay DATA frame that the visit's check did not accept.
    pub fn missed_frame(&self) {
        self.miss_frame.fetch_add(1, Relaxed);
    }

    /// An accepted relay datagram arrived while the native scope was not this visit.
    pub fn missed_scope(&self) {
        self.miss_scope.fetch_add(1, Relaxed);
    }

    /// An accepted relay datagram found its size class of the queue full.
    pub fn queue_full(&self, class: usize) {
        self.queue_full[class.min(2)].fetch_add(1, Relaxed);
    }

    /// The game's send hook answered the game with this errno. Runs in the hook.
    pub fn hook_refused(&self, errno: i32) {
        self.hook_errno[errno_slot(errno)].fetch_add(1, Relaxed);
    }

    /// A decision about the visit. The generation counts changes of the value.
    /// A native Online entry also means the title builds its worker again.
    pub fn visit(&self, next: Visit) {
        if self.visit.swap(next as u8, Relaxed) != next as u8 {
            self.visit_gen.fetch_add(1, Relaxed);
        }
        if next == Visit::Entered {
            self.worker.store(Worker::Present as u8, Relaxed);
        }
        // Counts belong to the relay of one visit: a new request and the end of a visit drop them.
        if matches!(next, Visit::Requested | Visit::Parked | Visit::Closed) {
            self.online.fetch_and(NUMBER, Relaxed);
            self.online_v3.store(0, Relaxed);
        }
    }

    /// A cause was set; `None` is a failure whose cause is not known.
    pub fn cause(&self, cause: Option<Cause>) {
        self.cause.store(cause.map_or(UNKNOWN_CAUSE, |cause| cause as u8), Relaxed);
        self.cause_gen.fetch_add(1, Relaxed);
    }

    pub fn closed(&self, kind: ErrorKind) {
        self.close_kind.store(kind_code(kind), Relaxed);
    }

    pub fn send_error(&self, kind: ErrorKind) {
        self.send_errors.fetch_add(1, Relaxed);
        self.send_error_kind.store(kind_code(kind), Relaxed);
    }

    pub fn peers(&self, count: usize) {
        self.peers.store(count.min(usize::from(u8::MAX)) as u8, Relaxed);
    }

    /// SSC's removal call for the title's network worker returned.
    pub fn worker_removed(&self) {
        self.worker.store(Worker::Removed as u8, Relaxed);
        self.worker_removed.fetch_add(1, Relaxed);
    }

    pub fn forwarded(&self, offer: Offer) {
        let counter = match offer {
            Offer::Delivered => &self.delivered,
            Offer::Retry => &self.retried,
            Offer::Refused(reason) => match drop_slot(reason) {
                Some(slot) => &self.drops[slot],
                None => return,
            },
        };
        counter.fetch_add(1, Relaxed);
    }

    pub fn snapshot(&self, live: Live) -> Snapshot {
        Snapshot {
            service: live.service,
            route: live.route,
            visit: Visit::from_code(self.visit.load(Relaxed)),
            visit_gen: self.visit_gen.load(Relaxed),
            cause: self.cause.load(Relaxed),
            cause_gen: self.cause_gen.load(Relaxed),
            close_kind: self.close_kind.load(Relaxed),
            delivered: self.delivered.load(Relaxed),
            retried: self.retried.load(Relaxed),
            drops: core::array::from_fn(|slot| self.drops[slot].load(Relaxed)),
            send_error: self.send_errors.load(Relaxed),
            send_error_kind: self.send_error_kind.load(Relaxed),
            peers: self.peers.load(Relaxed),
            park: live.park,
            worker: Worker::from_code(self.worker.load(Relaxed)),
            worker_removed: self.worker_removed.load(Relaxed),
            // No existing observation sees the worker come back.
            worker_rebuilt: 0,
            dlv_delivered: self.dlv_delivered.load(Relaxed),
            dlv_retried: self.dlv_retried.load(Relaxed),
            dlv_drops: core::array::from_fn(|slot| self.dlv_drops[slot].load(Relaxed)),
            miss_frame: self.miss_frame.load(Relaxed),
            miss_scope: self.miss_scope.load(Relaxed),
            queue_full: core::array::from_fn(|slot| self.queue_full[slot].load(Relaxed)),
            hook_errno: core::array::from_fn(|slot| self.hook_errno[slot].load(Relaxed)),
            online: pair(self.online.load(Relaxed)).filter(|_| live.online_age_s.is_some()),
            online_v3: pair(self.online_v3.load(Relaxed)).filter(|_| live.online_age_s.is_some()),
            online_age_s: live.online_age_s,
        }
    }
}

/// What the worker thread reads directly instead of through a tap.
#[derive(Clone, Copy, Debug)]
pub struct Live {
    pub service: &'static str,
    pub route: Route,
    pub park: Park,
    /// From `OnlineAge::service`.
    pub online_age_s: Option<u8>,
}

/// Every value of one block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    service: &'static str,
    route: Route,
    visit: Visit,
    visit_gen: u64,
    cause: u8,
    cause_gen: u64,
    close_kind: u8,
    delivered: u64,
    retried: u64,
    drops: [u64; DROPS],
    send_error: u64,
    send_error_kind: u8,
    peers: u8,
    park: Park,
    worker: Worker,
    worker_removed: u64,
    worker_rebuilt: u64,
    dlv_delivered: u64,
    dlv_retried: u64,
    dlv_drops: [u64; REASONS],
    miss_frame: u64,
    miss_scope: u64,
    queue_full: [u64; 3],
    hook_errno: [u64; 5],
    online: Option<(u16, u16)>,
    online_v3: Option<(u16, u16)>,
    online_age_s: Option<u8>,
}

/// A count, or the word for one that did not arrive.
struct Count<T>(Option<T>, &'static str);

impl<T: fmt::Display> fmt::Display for Count<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Some(count) => fmt::Display::fmt(count, f),
            None => f.write_str(self.1),
        }
    }
}

/// `Debug` name of a variant in snake_case, written straight to the output.
struct Snake<'a, T: Debug>(&'a T);

struct SnakeOut<'a, 'b> {
    out: &'a mut fmt::Formatter<'b>,
    start: bool,
}

impl Write for SnakeOut<'_, '_> {
    fn write_str(&mut self, text: &str) -> fmt::Result {
        for ch in text.chars() {
            if ch.is_ascii_uppercase() {
                if !self.start {
                    self.out.write_char('_')?;
                }
                self.out.write_char(ch.to_ascii_lowercase())?;
            } else {
                self.out.write_char(ch)?;
            }
            self.start = false;
        }
        Ok(())
    }
}

impl<T: Debug> fmt::Display for Snake<'_, T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(SnakeOut { out: f, start: true }, "{:?}", self.0)
    }
}

struct CauseName(u8);

impl fmt::Display for CauseName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match (self.0, Cause::from_code(self.0)) {
            (0, _) => f.write_str("none"),
            (_, Some(cause)) => fmt::Display::fmt(&Snake(&cause), f),
            _ => f.write_str("unknown"),
        }
    }
}

struct KindName(u8);

impl fmt::Display for KindName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match usize::from(self.0).checked_sub(1) {
            None => f.write_str("none"),
            Some(index) => fmt::Display::fmt(&Snake(&KINDS[index.min(KINDS.len() - 1)]), f),
        }
    }
}

/// The bridge's fixed prefix (as `ssc.mode/1`, `focus` is the visit) and then
/// one `key=value` per line. None when the block does not fit: nothing is cut.
pub fn encode(out: &mut [u8], rev: u64, s: &Snapshot) -> Option<usize> {
    let mut buf = Buf::new(out);
    let service = if s.service.is_empty() { "none" } else { s.service };
    let _ = writeln!(buf, "schema=ssc.net/1\nrev={rev}\nboot=0\nack=0\nack.result=unsupported\nfocus={}",
                     s.visit.name());
    let _ = writeln!(buf, "service={service}\nroute={}\nvisit={}\nvisit.gen={}",
                     s.route.name(), s.visit.name(), s.visit_gen);
    let _ = writeln!(buf, "cause={}\ncause.gen={}\nclose.kind={}",
                     CauseName(s.cause), s.cause_gen, KindName(s.close_kind));
    let _ = writeln!(buf, "fwd.delivered={}\nfwd.retried={}", s.delivered, s.retried);
    for (name, count) in DROP_NAMES.iter().zip(s.drops) {
        let _ = writeln!(buf, "fwd.drop.{name}={count}");
    }
    let _ = writeln!(buf, "fwd.send_error={}\nfwd.send_error.kind={}", s.send_error, KindName(s.send_error_kind));
    let _ = writeln!(buf, "peers={}\npark={}\nworker={}\nworker.removed={}\nworker.rebuilt={}",
                     s.peers, s.park.name(), s.worker.name(), s.worker_removed, s.worker_rebuilt);
    let _ = writeln!(buf, "dlv.delivered={}\ndlv.retried={}", s.dlv_delivered, s.dlv_retried);
    for (name, count) in DELIVERY_NAMES.iter().zip(s.dlv_drops) {
        let _ = writeln!(buf, "dlv.drop.{name}={count}");
    }
    let _ = writeln!(buf, "dlv.miss.frame={}\ndlv.miss.scope={}", s.miss_frame, s.miss_scope);
    for (name, count) in CLASS_NAMES.iter().zip(s.queue_full) {
        let _ = writeln!(buf, "dlv.full.{name}={count}");
    }
    for (name, count) in ERRNO_NAMES.iter().zip(s.hook_errno) {
        let _ = writeln!(buf, "hook.errno.{name}={count}");
    }
    let (ab, v3) = (s.online, s.online_v3);
    let _ = writeln!(buf, "online.seats={}\nonline.rooms={}\nonline.searching={}\nonline.partition={}\nonline.age_s={}",
                     Count(ab.map(|c| c.0), "unknown"), Count(ab.map(|c| c.1), "unknown"),
                     Count(v3.map(|c| c.0), "unknown"), Count(v3.map(|c| c.1), "unknown"),
                     Count(s.online_age_s, "none"));
    buf.finish()
}

/// Change-only publishing, at most once every `INTERVAL_MS`. A dropped
/// publish retries on the next interval; a block that does not fit is counted.
#[derive(Default)]
pub struct Publisher {
    last: Option<Snapshot>,
    next_ms: u64,
    rev: u64,
    over_cap: u64,
}

impl Publisher {
    /// Returns the over-cap count when this turn counted one.
    pub fn service(
        &mut self, snapshot: Snapshot, now_ms: u64, out: &mut [u8], send: impl FnOnce(&[u8]) -> bool,
    ) -> Option<u64> {
        if now_ms < self.next_ms || self.last == Some(snapshot) {
            return None;
        }
        self.next_ms = now_ms + INTERVAL_MS;
        let rev = self.rev + 1;
        let Some(len) = encode(out, rev, &snapshot) else {
            self.over_cap += 1;
            return Some(self.over_cap);
        };
        if send(&out[..len]) {
            self.rev = rev;
            self.last = Some(snapshot);
        }
        None
    }
}

#[cfg(test)]
mod tests;
