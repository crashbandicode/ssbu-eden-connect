//! Pando at runtime: the redirect check, which keeps Nintendo's row closed while the retail
//! path is redirected, and (C14a, provisional) admits a Pando visit with routes built from
//! SSC's own answer for Pando's host, with no emulator or user redirect. Rules and texts live
//! in `relay::quickplay::pando`.
//!
//! The check is at most two SDK name lookups (the retail auth name; Pando's own name when the
//! retail name answered or a selection asked) on one helper thread kept for good, never on a
//! game thread. SSC opens no connection to Pando or anywhere else here. Game hooks read only
//! two atomics. Log lines name neither host, nor any address.
use super::super::libc;
use crate::helper::{Helper, Poll};
use crate::relay::quickplay::pando::{self, visit::Carried, Addresses, OwnClass, Redirect, RetailClass, RouteSet, Verdict};
use std::{
    ffi::CStr,
    net::Ipv4Addr,
    sync::{atomic::{AtomicBool, AtomicU64, Ordering::Relaxed}, Mutex, PoisonError, TryLockError},
    time::{Duration, Instant},
};

/// The retail Online name the emulator redirects (a public fact of Pando's setup).
const RETAIL: &CStr = pando::AUTH_NAME;
/// Pando's own public name: the redirect verdict compares the retail answer with its
/// addresses, and a Pando visit's routes are built from them alone.
const PANDO: &CStr = c"pandoproject.net";

static REDIRECT: Redirect = Redirect::new();
/// A check's serial, and whether a Pando selection asked for it (only then are routes built).
type Job = (u32, bool);
/// What a check found: the routes (a selection's only) and the classes of both answers
/// (Ruling 1310 A5), and whether the console is a real Switch by the hardware facts.
pub(super) struct Checked { routes: Option<RouteSet>, pub(super) own: OwnClass, pub(super) retail: RetailClass, pub(super) console: bool }
static CHECK: Mutex<Helper<Job, Checked>> =Mutex::new(Helper::new("ssc-pando-check", Some(32 * 1024), check));
/// When the last check was handed out (`dashboard::tick`), and how many retries were made.
static LAST_POST: AtomicU64 = AtomicU64::new(0);
static RETRIES: AtomicU64 = AtomicU64::new(0);
/// Ruling 1062 C2: a real Switch by both kernel facts, read once on the check's helper.
static CONSOLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();

/// How long a selection waits for its own check.
pub(super) const SELECT_LIMIT: Duration = Duration::from_secs(4);

/// The last check saw the redirect. Lock-free.
#[inline]
pub(in crate::runtime) fn redirect_active() -> bool { REDIRECT.active() }

/// Nintendo's retail path may open: only on a finished check that found it not redirected.
/// A redirected, pending or unknown path stays closed. Pando never runs the retail path; its
/// visit is routed (P2). Lock-free; read by game hooks through `service_scope`.
#[inline]
pub(in crate::runtime) fn retail_open() -> bool { REDIRECT.retail_open(false) }

/// Ruling 1062 C4: a press of Online on Nintendo's row was turned away because the check has
/// no definite answer. Lock-free.
static TURNED_AWAY: AtomicBool = AtomicBool::new(false);

/// `allow_online_decision` discarded a press of Online on Nintendo's row. That is where the
/// press ends: the game never gets as far as a connection, so no socket hook sees it. Noted
/// only when the check is the reason (no definite answer; a seen redirect has its own text).
/// One relaxed store; no lock.
#[inline]
pub(in crate::runtime) fn note_turned_away() {
    if !REDIRECT.retail_open(false) && !REDIRECT.active() { TURNED_AWAY.store(true, Relaxed); }
}

/// A press of Online was turned away by the check, and the check is still without an answer.
pub(in crate::runtime) fn turned_away() -> bool { TURNED_AWAY.load(Relaxed) && REDIRECT.unknown() }

/// The routes the admitted selection verified, carried to the visit's open. Editor thread
/// only; no hook takes this lock.
static CARRIED: Mutex<Carried> = Mutex::new(Carried::new());

/// The open takes the carried routes once (`Carried::take`). Editor thread only.
pub(super) fn take_routes(now: u64) -> Option<RouteSet> {
    CARRIED.lock().unwrap_or_else(PoisonError::into_inner).take(now)
}

fn lookup(name: &CStr) -> Addresses {
    let mut found = Addresses::default();
    unsafe {
        let mut hints: libc::addrinfo = std::mem::zeroed();
        hints.ai_family = libc::AF_INET;
        hints.ai_socktype = libc::SOCK_STREAM;
        let mut list = std::ptr::null_mut();
        if libc::getaddrinfo(name.as_ptr().cast(), c"443".as_ptr().cast(), &hints, &mut list) != 0 || list.is_null() {
            return found;
        }
        let mut current = list;
        // Count records before deduplication. A non-null tail after eight is incomplete.
        for _ in 0..pando::MAX_ADDRESSES {
            let Some(entry) = current.as_ref() else { break };
            current = entry.ai_next;
            if entry.ai_family != libc::AF_INET || entry.ai_addr.is_null()
                || (entry.ai_addrlen as usize) < size_of::<libc::sockaddr_in>() {
                found.incomplete();
                break;
            }
            found.push(Ipv4Addr::from((*entry.ai_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr.to_ne_bytes()));
        }
        if !current.is_null() { found.incomplete(); }
        libc::freeaddrinfo(list);
    }
    found
}

/// The helper's job: publish the verdict of check `serial` (Nintendo's row, unchanged from
/// C13). Only the newest check can publish. For a Pando selection its answer is the visit's
/// routes, built from SSC's own answer for Pando's host (`visit_routes`, C14a).
fn check((serial, visit): Job) -> Checked {
    let retail = lookup(RETAIL);
    let answered = retail != Addresses::default();
    // Pando's name is looked up only where C13 did (a retail answer to compare) or for a selection.
    let own = if answered || visit { lookup(PANDO) } else { Addresses::default() };
    // Ruling 1062 C1, C2: a real Switch by both kernel facts, read once on this helper.
    let console = *CONSOLE.get_or_init(super::platform_facts::console_by_hardware);
    let verdict = if answered { pando::check_verdict(&retail, &own, console) } else { Verdict::Unknown };
    let _ = REDIRECT.publish(serial, verdict);
    let routes = if visit { pando::visit_routes(&retail, &own) } else { None };
    Checked { routes, own: OwnClass::of(&own), retail: RetailClass::of(&retail), console }
}

/// Hand a new check to the helper. Plugin threads only; never waits.
fn post(helper: &mut Helper<Job, Checked>, now: u64, visit: bool) -> Option<u32> {
    if matches!(helper.take(), Poll::Busy) { return None; }
    let serial = REDIRECT.begin();
    LAST_POST.store(now.max(1), Relaxed);
    if !helper.post((serial, visit)) {
        // No job will answer. Count this as a finished unknown attempt, so
        // the selection fails now and the editor keeps its normal retry cap.
        let _ = REDIRECT.publish(serial, Verdict::Unknown);
    }
    Some(serial)
}

/// At boot, on the plugin thread: the first check, so that the Nintendo row knows whether the
/// emulator sends it to Pando.
pub(super) fn boot(now: u64) {
    let mut helper = CHECK.lock().unwrap_or_else(PoisonError::into_inner);
    let _ = post(&mut helper, now, false);
}

/// Editor pass: while nothing definite is known (the network was not up at boot), check
/// again every `RETRY_TICKS`, at Main with Nintendo selected (`pando::retry_due`). Never waits for the lock.
#[inline(never)]
pub(in crate::runtime) fn service(now: u64) {
    // Nintendo is the route AND the player's choice. After a failed private pick the route stays
    // on Nintendo while the private service is chosen: no retry then (boot ssc032-int-sf1, B).
    // The start check and a Pando pick's own check (Ruling 1330 D) are not retries.
    let nintendo = super::destination() == Some(super::ServiceId::Nintendo) && super::selection::nintendo_selected();
    // A definite answer ends a turned-away press (the row is open or named redirected), and so
    // does another row: the text never comes back for a press made before a switch.
    if !REDIRECT.unknown() || !nintendo { TURNED_AWAY.store(false, Relaxed); }
    if !pando::retry_due(&REDIRECT, RETRIES.load(Relaxed), now.saturating_sub(LAST_POST.load(Relaxed)),
        crate::runtime::local_scene::main_menu(), nintendo) {
        return;
    }
    let mut helper = match CHECK.try_lock() {
        Ok(helper) => helper,
        Err(TryLockError::Poisoned(e)) => e.into_inner(),
        Err(TryLockError::WouldBlock) => return,
    };
    if post(&mut helper, now, false).is_some() { RETRIES.fetch_add(1, Relaxed); }
}

/// The player chose the Pando row: a fresh check, waited for up to `limit` on the editor
/// thread. The visit's routes only when this check finished and built them from Pando's own
/// answer (no emulator redirect needed). Selects nothing itself. With the routes, what this
/// check found (None when it did not finish, or the hooks are missing).
#[inline(never)]
pub(super) fn select(limit: Duration, now: u64) -> (Option<RouteSet>, Option<Checked>) {
    // The common TCP installer can succeed without the fixed name and TLS hooks.
    // Without those hooks the visit cannot map and pin its own WebSockets.
    if !super::retail_tcp::fixed_names::available() { return (None, None); }
    let until = Instant::now() + limit;
    let mut helper = CHECK.lock().unwrap_or_else(PoisonError::into_inner);
    // An earlier check still out (the boot one) is let finish first; its answer never admits.
    let serial = loop {
        match post(&mut helper, now, true) {
            Some(serial) => break serial,
            None if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
            None => return (None, None),
        }
    };
    let checked = loop {
        match helper.take() {
            Poll::Busy if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
            Poll::Done(checked) => break checked,
            _ => return (None, None),
        }
    };
    // The lock is held throughout, so this answer is the job of `serial`, not of a later check.
    let routes = checked.routes.filter(|_| pando::visit_admits(REDIRECT.answer(serial), true));
    (routes, Some(checked))
}

/// Carries the routes a selection's check built to the visit's open; a selection that built
/// none leaves nothing carried. Editor thread only.
pub(super) fn carry(routes: Option<RouteSet>, now: u64) {
    let mut carried = CARRIED.lock().unwrap_or_else(PoisonError::into_inner);
    match routes { Some(routes) => carried.put(routes, now), None => carried.clear() }
}
