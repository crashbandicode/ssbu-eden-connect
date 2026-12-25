//! Pando at runtime: the redirect check, which keeps Nintendo's row closed while the retail
//! path is redirected, and admits a Pando visit (P2) with the routes it verified. Rules and
//! texts live in `relay::quickplay::pando`.
//!
//! The check is SDK name lookups (two, and the two NAT names once the redirect is seen) on one helper thread kept for good, never on a game
//! thread. SSC opens no connection to Pando or anywhere else here. Game hooks read only two
//! atomics. Log lines name neither host, nor any address.
use super::super::libc;
use crate::helper::{Helper, Poll};
use crate::relay::quickplay::pando::{self, visit::Carried, Addresses, Redirect, RouteSet, Verdict};
use std::{
    ffi::CStr,
    net::Ipv4Addr,
    sync::{atomic::{AtomicU64, Ordering::Relaxed}, Mutex, PoisonError, TryLockError},
    time::{Duration, Instant},
};

/// The retail Online name the emulator redirects (a public fact of Pando's setup).
const RETAIL: &CStr = pando::AUTH_NAME;
/// Pando's own public name; the retail name must resolve only to its addresses.
const PANDO: &CStr = c"pandoproject.net";
/// The two retail NAT-check names the emulator redirects (public facts, PROTOCOL.md "NAT").
/// A Pando visit opens only when both, and the auth name, stay inside Pando's addresses.
const NAT_PRIMARY: &CStr = c"nncs1-lp1.n.n.srv.nintendo.net";
const NAT_SECONDARY: &CStr = c"nncs2-lp1.n.n.srv.nintendo.net";

static REDIRECT: Redirect = Redirect::new();
static CHECK: Mutex<Helper<u32, Option<RouteSet>>> =Mutex::new(Helper::new("ssc-pando-check", Some(32 * 1024), check));
/// When the last check was handed out (`dashboard::tick`), and how many retries were made.
static LAST_POST: AtomicU64 = AtomicU64::new(0);
static RETRIES: AtomicU64 = AtomicU64::new(0);

const TICKS_PER_SECOND: u64 = 19_200_000;
/// A check that found nothing definite is made again this long after, at most `MAX_RETRIES` times.
const RETRY_TICKS: u64 = 10 * TICKS_PER_SECOND;
const MAX_RETRIES: u64 = 30;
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
        // Bound the walk even for repeated addresses or a cycle.
        for _ in 0..=pando::MAX_ADDRESSES {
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

/// The helper's job: publish the verdict of check `serial`. Only the newest check can publish.
/// Its answer is the visit's routes, when the auth name and both NAT names stayed inside Pando.
fn check(serial: u32) -> Option<RouteSet> {
    let retail = lookup(RETAIL);
    let mut routes = None;
    let verdict = if retail == Addresses::default() {
        Verdict::Unknown
    } else {
        let own = lookup(PANDO);
        let verdict = pando::classify(&retail, &own);
        // The NAT names matter only to a Pando visit; Nintendo's row keeps the verdict alone.
        if verdict == Verdict::Active {
            let names = pando::VisitNames { auth: &retail, nat_primary: &lookup(NAT_PRIMARY),
                                            nat_secondary: &lookup(NAT_SECONDARY) };
            routes = pando::visit_routes(&names, &own);
        }
        verdict
    };
    let _ = REDIRECT.publish(serial, verdict);
    routes
}

/// Hand a new check to the helper. Plugin threads only; never waits.
fn post(helper: &mut Helper<u32, Option<RouteSet>>, now: u64) -> Option<u32> {
    if matches!(helper.take(), Poll::Busy) { return None; }
    let serial = REDIRECT.begin();
    LAST_POST.store(now.max(1), Relaxed);
    if !helper.post(serial) {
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
    let _ = post(&mut helper, now);
}

/// Editor pass: while nothing definite is known (the network was not up at boot), check
/// again every `RETRY_TICKS`, a bounded number of times. Never waits for the lock.
#[inline(never)]
pub(in crate::runtime) fn service(now: u64) {
    if !REDIRECT.unknown() || REDIRECT.pending() || RETRIES.load(Relaxed) >= MAX_RETRIES
        || now.saturating_sub(LAST_POST.load(Relaxed)) < RETRY_TICKS {
        return;
    }
    let mut helper = match CHECK.try_lock() {
        Ok(helper) => helper,
        Err(TryLockError::Poisoned(e)) => e.into_inner(),
        Err(TryLockError::WouldBlock) => return,
    };
    if post(&mut helper, now).is_some() { RETRIES.fetch_add(1, Relaxed); }
}

/// The player chose the Pando row: a fresh check, waited for up to `limit` on the editor
/// thread. The visit's routes only when this check saw the redirect and every name inside
/// Pando. Selects nothing itself (`choose`).
#[inline(never)]
pub(super) fn select(limit: Duration, now: u64) -> Option<RouteSet> {
    let until = Instant::now() + limit;
    let mut helper = CHECK.lock().unwrap_or_else(PoisonError::into_inner);
    // An earlier check still out (the boot one) is let finish first; its verdict never admits.
    let serial = loop {
        match post(&mut helper, now) {
            Some(serial) => break serial,
            None if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
            None => return None,
        }
    };
    let routes = loop {
        match helper.take() {
            Poll::Busy if Instant::now() < until => std::thread::sleep(Duration::from_millis(10)),
            Poll::Done(routes) => break routes,
            _ => return None,
        }
    };
    // The lock is held throughout, so this answer is the job of `serial`, not of a later check.
    if pando::visit_admits(REDIRECT.answer(serial), routes.is_some()) { routes } else { None }
}

/// Carries the routes a selection's check verified to the visit's open; a selection that
/// verified none leaves nothing carried. Editor thread only.
pub(super) fn carry(routes: Option<RouteSet>, now: u64) {
    let mut carried = CARRIED.lock().unwrap_or_else(PoisonError::into_inner);
    match routes { Some(routes) => carried.put(routes, now), None => carried.clear() }
}
