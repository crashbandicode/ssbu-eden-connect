//! Opening, publishing and renewing a Pando visit (stage P2, C7 and C8). Editor thread and
//! one renewal helper thread only; never a game hook.
//! Reached through Pando's private route (C13). The rules live in
//! `relay::quickplay::pando::visit`; no line here names a host, account or address.
use super::{BoundService, ServiceId};
use crate::helper::Runner;
use crate::https::pando::{counts::{Counts, Poll}, live::{Fresh, Outcome}, presence::{place_line, read_override, Delivery, Fact, Place, Report, Schedule, Verdicts, SHOWN}, Answer};
use crate::relay::quickplay::pando::{visit::{secure_line, Jobs, OpenFailure, Renewal, Stage, STREAM_NOTES}, RouteSet, StationClass};
use std::{io, sync::{Mutex, MutexGuard, PoisonError}};

/// What the open verified, kept until the private image attaches.
pub(in crate::runtime) struct Prepared {
    fresh: Fresh,
    routes: RouteSet,
}

impl Prepared {
    /// The routes carried from the selection, then the account jobs inside the Pando account
    /// visit, then the private image. Any failure ends the attempt.
    pub(super) fn open(bound: BoundService, key: u64) -> Result<Box<Self>, OpenFailure> {
        let routes = super::pando::take_routes(super::super::dashboard::tick()).ok_or(OpenFailure::NoRoutes)?;
        if !super::PANDO_ATTEMPT.begin(key) { return Err(OpenFailure::Closed); }
        let opened = open_in_attempt(bound, key, routes);
        if opened.is_err() { super::PANDO_ATTEMPT.end(key); }
        opened
    }
}

/// The account jobs inside the Pando account visit, for the open and for each renewal. The
/// serial is read first: a sign-out after this read ends the jobs.
fn account_jobs() -> Option<impl FnOnce() -> Outcome + Send + 'static> {
    let serial = super::super::https_probe::trial_serial();
    let visit = super::pando_account_visit()?;
    Some(move || super::super::https_probe::pando_visit_refresh(visit, serial))
}

fn open_in_attempt(bound: BoundService, key: u64, routes: RouteSet) -> Result<Box<Prepared>, OpenFailure> {
    let jobs = account_jobs().ok_or(OpenFailure::Closed)?;
    let fresh = match jobs() {
        Outcome::Fresh(fresh) => fresh,
        Outcome::Barred(_) => return Err(OpenFailure::Barred),
        Outcome::SignedOut | Outcome::Failed => return Err(OpenFailure::Jobs),
    };
    if super::preparing_service(key) != Some(bound) { return Err(OpenFailure::Closed); }
    let mut attempt = [0; 8];
    crate::entropy::fill(&mut attempt).map_err(|_| OpenFailure::Save)?;
    let image = crate::relay::quickplay::private_image::Binding::pando(bound, fresh.account, routes.auth(), attempt)
        .map_err(|_| OpenFailure::Save)?;
    super::save_view::open(key, image).map_err(|_| OpenFailure::Save)?;
    Ok(Box::new(Prepared { fresh, routes }))
}

/// The entry's Pando arm. Once the private image attaches: the routes and the envelope,
/// published once. A failure has already unwound what was published, and closes the visit;
/// nothing retries it.
#[inline(never)]
pub(super) fn service(bound: BoundService, key: u64, stage: &mut Stage<Box<Prepared>>) -> io::Result<Option<ServiceId>> {
    if super::preparing_service(key) != Some(bound) { return Err(io::ErrorKind::Interrupted.into()); }
    if stage.is_published() {
        renew(bound, key);
        return Ok(None);
    }
    if !stage.pending() { return Err(io::ErrorKind::NotConnected.into()); }
    if !super::save_view::attached(bound)? { return Ok(None); }
    let prepared = stage.take().ok_or(io::ErrorKind::NotConnected)?;
    let (renew_at, expires_at) = super::account::publish_pando_visit(bound, &prepared.fresh, prepared.routes)?;
    // From here a failure leaves the visit published; the entry's retirement withdraws it.
    if super::preparing_service(key) != Some(bound) { return Err(io::ErrorKind::Interrupted.into()); }
    // Take the baseline before a title callback can report this visit's first lookup.
    let streams = STREAM_NOTES.snapshot();
    super::switch::publish_ready(key)?;
    stage.published();
    // Arrival: the first counts request goes out on the next pass at Main or our menu, and the
    // first presence report once this visit's place is read (Ruling 1015 A).
    SHOWN.clear();
    *live() = Some(Live { key, renewal: Renewal::new(renew_at, expires_at), streams, counts: Poll::new(), presence: Schedule::new(), placed: false });
    crate::runtime::event(Jobs::Ok.line());
    Ok(Some(bound.service))
}

/// The live visit's renewal, and the `pando stream` classes it already wrote (P2 C15). Editor
/// thread only; no hook takes this lock (the hooks only count, in `STREAM_NOTES`).
struct Live { key: u64, renewal: Renewal, streams: [u32; crate::relay::quickplay::pando::visit::NOTE_CLASSES], counts: Poll, presence: Schedule, placed: bool }
/// One job of the visit's helper: a renewal of the account jobs, a presence report, or Pando's
/// public counts.
enum Job { Renewal(Outcome), Place(Place, bool, Option<[Fact; 3]>), Presence(Report, Answer<()>), Counts(Option<Counts>) }
/// Ruling 1000 / 1015 A: the facts are read once per boot, at the first Pando arrival, on the
/// visit's helper.
static FACTS: std::sync::OnceLock<([Fact; 3], Place)> = std::sync::OnceLock::new();
static LIVE: Mutex<Option<Live>> = Mutex::new(None);
/// The renewal's account jobs and the counts request, on one helper thread kept for good; the
/// answer names its key.
static JOBS: Mutex<Runner<(u64, Job)>> = Mutex::new(Runner::new());

fn live() -> MutexGuard<'static, Option<Live>> { LIVE.lock().unwrap_or_else(PoisonError::into_inner) }
fn jobs() -> MutexGuard<'static, Runner<(u64, Job)>> { JOBS.lock().unwrap_or_else(PoisonError::into_inner) }

/// Editor pass while the visit is published: the Secure class line once per generation, a
/// finished renewal's answer, and a new renewal when due (D4: signed out or barred stops it,
/// a failure retries in 30 s until the envelope expires).
#[inline(never)]
fn renew(bound: BoundService, key: u64) {
    let mut live = live();
    let Some(visit) = live.as_mut().filter(|visit| visit.key == key) else { return };
    let now = super::account::now_seconds();
    if let Some(station) = super::account::pando_secure(bound) {
        if visit.renewal.secure_unlogged(station.generation) {
            crate::runtime::event(secure_line(StationClass::of(station.ip)));
        }
    }
    // How SSC answered the game's WebSockets since the last pass: one line per class.
    STREAM_NOTES.report(&mut visit.streams, |line| crate::runtime::event(line));
    // Ruling 996 D: from the request to park on, no counts request starts and no answer is shown.
    let parking = super::teardown::park_phase_number() != 0;
    let mut jobs = jobs();
    if jobs.is_finished() {
        // An answer for an earlier visit is dropped (the facts stay read in `FACTS`).
        match jobs.join().filter(|(owner, _)| *owner == key) {
            // Ruling 987 C: an answer that could not be read changes nothing; the shown numbers
            // age out after 90 s.
            Some((_, Job::Counts(counts))) => {
                if let Some(counts) = counts.filter(|_| !parking) { crate::net_state::TAPS.pando_counts(counts, crate::runtime::mode_provider::now_ms()); }
            }
            Some((_, Job::Renewal(outcome))) => {
            let revoke = || super::account::revoke_pando_login(bound);
            let line = match outcome {
                Outcome::Fresh(fresh) => match super::account::publish_pando(bound, &fresh) {
                    Ok((renew_at, expires_at)) => visit.renewal.renewed(renew_at, expires_at),
                    Err(_) => visit.renewal.failed(now),
                },
                Outcome::SignedOut => visit.renewal.ended(Jobs::SignedOut, revoke),
                Outcome::Barred(_) => visit.renewal.ended(Jobs::Barred, revoke),
                Outcome::Failed => visit.renewal.failed(now),
            };
            if let Some(line) = line { crate::runtime::event(line); }
            }
            // Ruling 994 A: the class of the report and of its answer only.
            Some((_, Job::Presence(report, answer))) => {
                // Ruling 1003 D2: only a report the site took counts as sent; any other is due
                // again after 30 s.
                let delivery = if matches!(answer, Answer::Ok(())) { Delivery::Sent } else { Delivery::Failed };
                visit.presence.outcome(now, report, delivery);
                let line = presence_line(report, &answer);
                crate::runtime::event(line);
            }
            // Ruling 1015 A: the place and whether the ini decided it; the verdicts once per boot.
            Some((_, Job::Place(place, by_ini, facts))) => {
                SHOWN.set(place, by_ini);
                if let Some(facts) = facts { crate::runtime::event(&Verdicts(facts).line()); }
                let line = place_line(place, by_ini);
                crate::runtime::event(line);
            }
            None => {}
        }
    }
    if jobs.is_none() && visit.renewal.due(now) {
        let started = account_jobs().is_some_and(|run| jobs.start("ssc-pando-renew", Some(64 * 1024), move || (key, Job::Renewal(run()))));
        if !started {
            if let Some(line) = visit.renewal.failed(now) { crate::runtime::event(line); }
        }
    }
    // Ruling 1015 A: this visit's place before its first report: the ini file, read when the
    // visit starts, and the facts, read once per boot (nsd is up once Pando has arrived).
    if jobs.is_none() && !visit.placed {
        visit.placed = jobs.start("ssc-pando-renew", Some(64 * 1024), move || {
            let fresh = FACTS.get().is_none();
            let &(facts, found) = FACTS.get_or_init(super::platform_facts::read_place);
            // Ruling 1307 B1: with nsd up, the account stores learn this verdict too.
            super::platform_facts::publish(super::platform_facts::store_host(facts));
            let forced = read_override(std::path::Path::new(super::super::P2P_ROOT));
            (key, Job::Place(forced.unwrap_or(found), forced.is_some(), fresh.then_some(facts)))
        });
    }
    // Ruling 994 A: where the player is shown, on arrival, on a change and every 60 s; status 0
    // when nothing is to be shown any more. It holds no park and no switch: from the request to
    // park on no report starts (one could not finish before the seal without holding it; the
    // site forgets a report by itself), and a report goes to the address this visit pinned for
    // the origin, so nothing is looked up. The game's own teardown after an Online session is
    // not a leaving.
    if jobs.is_none() && !parking {
        if let Some(report) = visit.presence.due(now, SHOWN.place(), false) {
            let serial = super::super::https_probe::trial_serial();
            let started = if let (Some(account), Some(host)) = (super::pando_account_visit(), super::account::pando_auth(bound)) {
                jobs.start("ssc-pando-renew", Some(64 * 1024), move || {
                    (key, Job::Presence(report, super::super::https_probe::pando_visit_presence(account, serial, report, host)))
                })
            } else { false };
            // A report that could not start never went out: due again after 30 s.
            if !started { visit.presence.outcome(now, report, Delivery::NotStarted); }
        }
    }
    // Ruling 987 C: Pando's counts, only at Main or in our menu (never searching, in an arena,
    // at character select or in a match): on arrival, then every 30 s. Anonymous, inside this visit.
    // The request goes to the address this visit pinned for the origin: nothing is looked up.
    if jobs.is_none() && visit.counts.due(now, crate::runtime::local_scene::main_menu(), parking) {
        let serial = super::super::https_probe::trial_serial();
        if let (Some(account), Some(host)) = (super::pando_account_visit(), super::account::pando_auth(bound)) {
            jobs.start("ssc-pando-renew", Some(64 * 1024), move || {
                (key, Job::Counts(super::super::https_probe::pando_visit_counts(account, serial, host)))
            });
        }
    }
}

/// The events.log line of one presence report: its kind and the answer's class, nothing else.
fn presence_line(report: Report, answer: &Answer<()>) -> &'static str {
    match (report, answer) {
        (Report::Playing(_), Answer::Ok(())) => "pando presence shown ok",
        (Report::Playing(_), Answer::SignedOut) => "pando presence shown signed_out",
        (Report::Playing(_), Answer::Failed) => "pando presence shown failed",
        (Report::Offline, Answer::Ok(())) => "pando presence offline ok",
        (Report::Offline, Answer::SignedOut) => "pando presence offline signed_out",
        (Report::Offline, Answer::Failed) => "pando presence offline failed",
    }
}

/// The entry retired: its renewal ends. A renewal still out finishes inside the ended
/// attempt, fails its visit check, and its answer is dropped.
pub(super) fn retired(key: u64) {
    let mut live = live();
    if let Some(visit) = live.as_mut().filter(|visit| visit.key == key) {
        // H1/Pando-HW: the classes the WebSockets counted since the last pass (a failed TLS step
        // closes the visit before the next pass) are written once more before the visit ends.
        STREAM_NOTES.report(&mut visit.streams, |line| crate::runtime::event(line));
        *live = None;
    }
    // Ruling 987 C: parking or switching withdraws Pando's counts; an answer still out is dropped.
    crate::net_state::TAPS.withdraw_pando();
}
