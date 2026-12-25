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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::quickplay::service::switching::Cause;
    use std::net::Ipv4Addr;

    const ROUTES: RouteSet = RouteSet { auth: Ipv4Addr::new(203, 0, 113, 1),
                                        nat: [Ipv4Addr::new(203, 0, 113, 2), Ipv4Addr::UNSPECIFIED] };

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
        for call in ["format!", "event(", "socket(", "connect(", "sendto("] {
            assert!(!open.contains(call), "{call}");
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
        assert!(switch.contains("pando::choose(routes, tick)"), "the selection's routes are carried");
    }
}
