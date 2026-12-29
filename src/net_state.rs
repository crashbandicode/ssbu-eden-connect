//! Read-only `ssc.net/1` state for the optional ssbu-hw-bridge registry: what
//! SSC decided about the network path (service, visit, causes, forwarder
//! counts, park and the title's network worker). Operator Ruling 168.
//! Hooks and game threads only do relaxed atomic stores and adds into `TAPS`;
//! the room worker builds and publishes the block. Nothing here locks,
//! allocates in a tap, reads game memory or does I/O. The schema is
//! documented in docs/BRIDGE-STATE.md and a host test keeps the two equal.
use core::{
    fmt::{self, Debug, Write},
    sync::atomic::{AtomicU64, AtomicU8, Ordering::{Acquire, Relaxed, Release}},
};
use std::io::ErrorKind;

use crate::{
    mode_state::Buf,
    outbox::{Offer, Refusal, REASONS},
    relay::quickplay::service::switching::Cause,
};

mod arrivals;
mod game_view;
mod journal;
pub use arrivals::ARRIVALS;
pub use game_view::{Source as LeaveSource, GATEWAY, LEAVES, MASK, OWN};
pub use journal::Journal;

pub const NAME: &[u8] = b"ssc.net";
pub const SCHEMA_ID: u32 = 17;
pub const VERSION: u32 = 1;
/// A changed block is published at most this often.
pub const INTERVAL_MS: u64 = 250;
/// The longest block (every counter at `u64::MAX`, the longest names) is 1908
/// bytes, so the 512 bytes of `ssc.mode/1` do not hold it. The bridge accepts 2048.
pub const MAX_PAYLOAD: usize = 1920;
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

names! {
    /// A peer or host that an address, range or slot rule used to refuse on a service that is
    /// not Nintendo's and that is now admitted and counted (operator order of 2026-12-20,
    /// coordinator Ruling 502). The fence toward Nintendo is the service, not the address.
    Wide {
        Send = "send", Receive = "receive", Station = "station", Resolve = "resolve",
        RoomIn = "room_in", RoomOut = "room_out", Seat = "seat", Node = "node",
        Assign = "assign", Nso = "nso", Host = "host",
    }
}

/// `Wide` in key order.
const WIDE_NAMES: [&str; WIDE] = [
    "send", "receive", "station", "resolve", "room_in", "room_out", "seat", "node", "assign",
    "nso", "host",
];
const WIDE: usize = Wide::Host as usize + 1;

/// Why a relay lease's reader ended by itself, in code order from 1; 0 is "none yet". The
/// reader's own words are fixed text and known by how they begin; the last name stands for one
/// this list lacks.
const LEASE_ENDS: [(&str, &str); 7] = [
    ("Visit ended", "visit_ended"), ("Lease expired", "lease_expired"),
    ("Admission timed out", "admission_timed_out"), ("Lease ended", "lease_ended"),
    ("Regional socket", "no_socket"),
    ("Regional receive failed", "receive_failed"), ("", "other"),
];

fn lease_end_name(code: u8) -> &'static str {
    match usize::from(code).checked_sub(1) {
        None => "none",
        Some(index) => LEASE_ENDS[index.min(LEASE_ENDS.len() - 1)].1,
    }
}

/// One admission that an address rule would have refused. Atomic add only: safe in a hook.
pub fn widened(kind: Wide) {
    TAPS.widened(kind);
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
        // The last two are newer than the block's layout: `events.log` names them.
        Refusal::Poisoned | Refusal::Pack | Refusal::Write | Refusal::Stale | Refusal::Contended | Refusal::Evicted => return None,
    })
}

/// Relay to game: the reasons the `ssc.net/1` block and the link line name, in
/// `Refusal::ALL` order. The two newer ones are on the `net drops` line only.
const DELIVERY_NAMES: [&str; 12] = [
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
    /// Not in the `ssc.net/1` block, which has no room for them: `events.log` only.
    wide: [AtomicU64; WIDE],
    lease_end: AtomicU8,
    lease_end_gen: AtomicU64,
    /// Receipt time (low 31 bits of system milliseconds), known bit, seats and rooms.
    online: AtomicU64,
    /// The same receipt time, known bit, searching and partition.
    online_v3: AtomicU64,
    /// The newest region the Auto setting chose this boot: its code, or 0.
    auto: AtomicU8,
    /// Pando's counts (Ruling 987 C): receipt time, known bit, split bit, then Eden and
    /// Switch, or the total alone without the split bit. Written by the Pando worker.
    pando: AtomicU64,
}

/// Set in a count word that holds counts; without it the counts are unknown.
const KNOWN: u64 = 1 << 32;
// The lease expires after 10 seconds and its reader clears the word on exit.
// Modular subtraction also covers a live lease crossing the 31-bit boundary.
const TIME_MASK: u64 = u64::MAX >> 33;

fn age_ms(word: u64, now_ms: u64) -> Option<u64> {
    let age = now_ms.wrapping_sub(word >> 33) & TIME_MASK;
    (word & KNOWN != 0 && age <= ONLINE_MAX_AGE_MS).then_some(age)
}

/// Set in Pando's word when it holds Eden (bits 16–30) and Switch (bits 0–15); without it
/// the low bits are the total alone.
const PANDO_SPLIT: u64 = 1 << 31;

/// Pando's counts and their age, while younger than 90 s.
fn pando_word(word: u64, now_ms: u64) -> Option<(PandoCounts, u64)> {
    let age = now_ms.wrapping_sub(word >> 33) & TIME_MASK;
    if word & KNOWN == 0 || age > crate::https::pando::counts::MAX_AGE_MS { return None; }
    let counts = if word & PANDO_SPLIT != 0 {
        let (eden, switch) = ((word >> 16) as u16 & 0x7fff, word as u16);
        PandoCounts { total: eden + switch, split: Some((eden, switch)) }
    } else {
        PandoCounts { total: word as u16, split: None }
    };
    Some((counts, age))
}

fn pair(word: u64) -> Option<(u16, u16)> {
    (word & KNOWN != 0).then_some(((word >> 16) as u16, word as u16))
}

/// Players and advertised rooms on the relay, from its newest PONG.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Online {
    pub seats: u16,
    pub rooms: u16,
}

/// The region the Auto setting chose, by its place in `Region::ALL`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AutoRegion(u8);

impl AutoRegion {
    const NAMES: [[&'static str; 4]; 3] = [
        ["eu", "Europe", "Auto: Europe", "Region: Auto (Europe)"],
        ["na-east", "NA East", "Auto: NA East", "Region: Auto (NA East)"],
        ["sa", "South America", "Auto: South America", "Region: Auto (South America)"],
    ];
    pub fn new(index: usize) -> Option<Self> {
        (index < Self::NAMES.len()).then_some(Self(index as u8))
    }
    /// The word in `events.log` and on the Bridge.
    pub fn class(self) -> &'static str { Self::NAMES[usize::from(self.0)][0] }
    pub fn name(self) -> &'static str { Self::NAMES[usize::from(self.0)][1] }
    /// The banner's turn between the service's name and the counts.
    pub fn banner(self) -> &'static str { Self::NAMES[usize::from(self.0)][2] }
    /// The settings row in place of "Region: Auto".
    pub fn row(self) -> &'static str { Self::NAMES[usize::from(self.0)][3] }
    pub(crate) fn code(self) -> u8 { self.0 + 1 }
    pub(crate) fn from_code(code: u8) -> Option<Self> { Self::new(usize::from(code).checked_sub(1)?) }
}

/// What the banner of a relay service paints in one period.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Turn {
    Label,
    Region(AutoRegion),
    Count(Online),
    /// Pando's counts: the total, or with `true` the Eden and Switch split.
    Pando(PandoCounts, bool),
}

/// Pando's counts as the banner and our menu show them.
pub(crate) use crate::https::pando::counts::Counts as PandoCounts;

/// Pando's banner at `now_ms`, like a relay's: without counts only the name; with them the
/// name, the total and, when both device classes are known, the split take turns.
pub fn pando_turn(counts: Option<PandoCounts>, now_ms: u64) -> Turn {
    let Some(counts) = counts else { return Turn::Label };
    let period = now_ms / ONLINE_BANNER_MS;
    match (counts.split.is_some(), period % 3, period % 2) {
        (true, 1, _) | (false, _, 1) => Turn::Pando(counts, false),
        (true, 2, _) => Turn::Pando(counts, true),
        _ => Turn::Label,
    }
}

/// The banner's text at `now_ms`. Without counts the lobby is not answering and
/// only the name is shown; with them the name and the counts take turns, and
/// the region Auto chose stands between the two.
pub fn banner_turn(auto: Option<AutoRegion>, online: Option<Online>, now_ms: u64) -> Turn {
    let Some(online) = online else { return Turn::Label };
    let period = now_ms / ONLINE_BANNER_MS;
    match (auto, period % 3, period % 2) {
        (Some(region), 1, _) => Turn::Region(region),
        (Some(_), 2, _) | (None, _, 1) => Turn::Count(online),
        _ => Turn::Label,
    }
}

pub static TAPS: Taps = Taps::new();

/// The forwarder's outcome counter (`Counts::mirrored`). A datagram given up is also
/// counted by reason and length for `events.log`.
pub(crate) fn forwarded(offer: Offer, len: usize) {
    TAPS.forwarded(offer);
    if let Offer::Refused(reason) = offer {
        ARRIVALS.dropped(true, reason as usize, len);
    }
}

/// The relay to game delivery counter (`Counts::mirrored`), counted like `forwarded`.
pub(crate) fn delivered(offer: Offer, len: usize) {
    TAPS.delivery(offer);
    if let Offer::Refused(reason) = offer {
        ARRIVALS.dropped(false, reason as usize, len);
    }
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
            wide: [const { AtomicU64::new(0) }; WIDE],
            lease_end: AtomicU8::new(0),
            lease_end_gen: AtomicU64::new(0),
            online: AtomicU64::new(0),
            online_v3: AtomicU64::new(0),
            auto: AtomicU8::new(0),
            pando: AtomicU64::new(0),
        }
    }

    /// Both settings pages and a saved selection pass here before any lookup can fail.
    pub fn region_setting(&self, choice: crate::relay::official::Choice) {
        if matches!(choice, crate::relay::official::Choice::Fixed(_)) {
            self.auto_region(None);
        }
    }

    /// The region selection finished: with Auto its choice, with a region picked by hand nothing.
    pub fn auto_region(&self, pick: Option<AutoRegion>) {
        self.auto.store(pick.map_or(0, AutoRegion::code), Relaxed);
    }

    /// One relaxed load, safe in the UI pass.
    pub fn auto_shown(&self) -> Option<AutoRegion> {
        AutoRegion::from_code(self.auto.load(Relaxed))
    }

    /// The count fields of one accepted relay PONG; `regional` is searching and
    /// partition, which only the v3 form carries. Runs on the relay socket's reader.
    pub fn online(&self, seats: u16, rooms: u16, regional: Option<(u16, u16)>, at_ms: u64) {
        // Each accepted PONG answers a distinct, one-second-spaced ping.
        let stamp = at_ms << 33;
        let extra = regional.map_or(0, |(searching, partition)| {
            KNOWN | u64::from(searching) << 16 | u64::from(partition)
        });
        self.online_v3.store(stamp | extra, Relaxed);
        self.online.store(stamp | KNOWN | u64::from(seats) << 16 | u64::from(rooms), Release);
    }

    /// Clearing the primary word invalidates both pairs without a second store
    /// that could erase a newer PONG's extension.
    pub fn withdraw_online(&self) {
        self.online.store(0, Relaxed);
    }

    /// One readable answer of Pando's counts, received at `at_ms`. Runs on the Pando worker's
    /// editor pass.
    pub fn pando_counts(&self, counts: PandoCounts, at_ms: u64) {
        use crate::https::pando::counts::COUNT_MAX;
        let value = match counts.split {
            Some((eden, switch)) if eden <= COUNT_MAX && switch <= COUNT_MAX
                && u32::from(eden) + u32::from(switch) == u32::from(counts.total) =>
                PANDO_SPLIT | u64::from(eden) << 16 | u64::from(switch),
            None if counts.total <= COUNT_MAX => u64::from(counts.total),
            // Not what an answer gives: never shown.
            _ => return self.withdraw_pando(),
        };
        self.pando.store(at_ms << 33 | KNOWN | value, Release);
    }

    /// Pando is no longer selected, or its visit parked, closed or was replaced.
    pub fn withdraw_pando(&self) {
        self.pando.store(0, Relaxed);
    }

    /// Pando's counts for the card and our menu: one relaxed load, safe in the UI pass.
    /// None after 90 s without a newer answer.
    pub fn pando_shown(&self, now_ms: u64) -> Option<PandoCounts> {
        pando_word(self.pando.load(Relaxed), now_ms).map(|(counts, _)| counts)
    }

    /// Seats and rooms for the banner: one relaxed load, safe in the UI pass.
    pub fn online_shown(&self, now_ms: u64) -> Option<Online> {
        let word = self.online.load(Relaxed);
        age_ms(word, now_ms)?;
        Some(Online { seats: (word >> 16) as u16, rooms: word as u16 })
    }

    /// One outcome of handing a relay datagram to the game's socket.
    pub fn delivery(&self, offer: Offer) {
        let counter = match offer {
            Offer::Delivered => &self.dlv_delivered,
            Offer::Retry | Offer::Busy => &self.dlv_retried,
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

    /// A relay lease's reader ended by itself with this fixed reason. Runs on that reader.
    pub fn lease_ended(&self, reason: &str) {
        let last = LEASE_ENDS.len() - 1;
        let index = LEASE_ENDS[..last].iter().position(|(text, _)| reason.starts_with(*text)).unwrap_or(last);
        self.lease_end.store(index as u8 + 1, Relaxed);
        self.lease_end_gen.fetch_add(1, Relaxed);
    }

    /// An address rule that no longer refuses admitted this one.
    pub fn widened(&self, kind: Wide) {
        self.wide[kind as usize].fetch_add(1, Relaxed);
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
            self.withdraw_online();
            self.withdraw_pando();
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
            Offer::Retry | Offer::Busy => &self.retried,
            Offer::Refused(reason) => match drop_slot(reason) {
                Some(slot) => &self.drops[slot],
                None => return,
            },
        };
        counter.fetch_add(1, Relaxed);
    }

    pub fn snapshot(&self, live: Live) -> Snapshot {
        let word = self.online.load(Acquire);
        let extra = self.online_v3.load(Relaxed);
        let age = age_ms(word, live.now_ms)
            .filter(|_| word >> 33 == extra >> 33 && self.online.load(Acquire) == word);
        Snapshot {
            service: live.service,
            selected: live.selected,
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
            wide: core::array::from_fn(|slot| self.wide[slot].load(Relaxed)),
            lease_end: self.lease_end.load(Relaxed),
            lease_end_gen: self.lease_end_gen.load(Relaxed),
            online: age.and_then(|_| pair(word)),
            online_v3: age.and_then(|_| pair(extra)),
            online_age_s: age.map(|ms| (ms / 1_000) as u8),
            pando: pando_word(self.pando.load(Acquire), live.now_ms)
                .map(|(counts, age)| (counts, (age / 1_000).min(u64::from(u8::MAX)) as u8)),
        }
    }
}

/// What the worker thread reads directly instead of through a tap.
#[derive(Clone, Copy, Debug)]
pub struct Live {
    pub service: &'static str,
    /// The token of the SELECTED service (Rulings 1319, 1321); `service` is the one in charge.
    pub selected: &'static str,
    pub route: Route,
    pub park: Park,
    pub now_ms: u64,
}

/// Every value of one block.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Snapshot {
    service: &'static str,
    selected: &'static str,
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
    wide: [u64; WIDE],
    lease_end: u8,
    lease_end_gen: u64,
    online: Option<(u16, u16)>,
    online_v3: Option<(u16, u16)>,
    online_age_s: Option<u8>,
    /// Pando's counts and their age in whole seconds, while they are shown.
    pando: Option<(PandoCounts, u8)>,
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
    let selected = if s.selected.is_empty() { "none" } else { s.selected };
    let _ = writeln!(buf, "service={service}\nselected={selected}\nroute={}\nvisit={}\nvisit.gen={}",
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
    // Pando's counts take the relay's keys only when no relay counts are held.
    let pando = s.pando.filter(|_| ab.is_none());
    let split = pando.and_then(|(counts, _)| counts.split);
    let _ = writeln!(buf, "online.seats={}\nonline.rooms={}\nonline.searching={}\nonline.partition={}\nonline.age_s={}",
                     Count(ab.map(|c| c.0).or(pando.map(|(counts, _)| counts.total)), "unknown"),
                     Count(ab.map(|c| c.1), "unknown"),
                     Count(v3.map(|c| c.0), "unknown"), Count(v3.map(|c| c.1), "unknown"),
                     Count(s.online_age_s.or(pando.map(|(_, age)| age)), "none"));
    let _ = writeln!(buf, "online.eden={}\nonline.switch={}",
                     Count(split.map(|s| s.0), "unknown"), Count(split.map(|s| s.1), "unknown"));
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
