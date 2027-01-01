//! OpenSmash's newest numbers on this console: the file, and the check on the OpenSmash account's
//! helper (`relay::releases`). Plugin threads only; the JOIN reads one atomic.
use super::{sdk, Attempt};
use crate::{https::Visit, relay::{numbers::{level, used, SIMULATION}, releases::{self, Look, Turn}}};
use crate::service_notice::UNTESTED;
use std::{io, num::NonZeroU64, path::Path, sync::{Mutex, MutexGuard, PoisonError}};

const ROOT: &str = crate::runtime::P2P_ROOT;
static TURN: Mutex<Turn> = Mutex::new(Turn::new());

fn turn() -> MutexGuard<'static, Turn> { TURN.lock().unwrap_or_else(PoisonError::into_inner) }
fn now_ms() -> i64 { crate::runtime::mode_provider::now_ms() as i64 }

/// SSC's worker, once, before the first JOIN: the numbers of the file.
#[inline(never)]
pub(in crate::runtime) fn load() {
    let root = Path::new(ROOT);
    let (report, usable) = releases::load(root);
    if !usable { crate::runtime::event("opensmash numbers file=unusable"); }
    adopt(&report, root);
    turn().resume(&report, super::trial::unix_seconds().ok(), now_ms());
}

/// Sends these numbers from now on. The main menu tells the player about an untested one.
fn adopt(report: &releases::Report, root: &Path) {
    crate::runtime::event(&report.adopt(releases::follows_simulation(root)));
    UNTESTED.used(used().0, SIMULATION, report.told);
}

/// The lobby said "Update required" to the level of the last JOIN.
pub(in crate::runtime) fn refused(online: bool) { turn().refused(level(), online); }

/// `Turn::answer`.
pub(in crate::runtime) fn answer(online: bool) -> Option<bool> { turn().answer(online) }

/// The account's helper is free: the job that is due now.
pub(super) fn due() -> Option<Look> {
    let mut turn = turn();
    turn.next(now_ms(), crate::runtime::quickplay::opensmash_admitted())
        .or_else(|| if UNTESTED.unsaved() { turn.rewrite() } else { None })
}

pub(super) fn not_started() { turn().finished(level()); }

/// On the helper. The player may be anywhere by now, as for `super::end`: no visit is asked. One
/// 12 s limit for all of it and no second try.
#[inline(never)]
pub(super) fn run(look: Look) {
    let root = Path::new(ROOT);
    let (mut report, usable) = releases::load(root);
    if let Some(told) = UNTESTED.save() {
        crate::runtime::event(&format!("opensmash numbers notice=untested simulation={told}"));
        report.told = told;
        if usable { if let Err(error) = releases::save(root, &report) { failed("save", &error); } }
    }
    if look != Look::File && !releases::switched_off(root) {
        let unix = super::trial::unix_seconds().ok();
        report.checked = unix;
        if look == Look::Refused { report.refused = unix; }
        // Counted before it is sent. A file that cannot be used is the player's until there is an answer.
        if usable { let _ = releases::save(root, &report); }
        let mut attempt = Attempt::new(Visit { scene: NonZeroU64::MIN, admission: NonZeroU64::MIN }, 12);
        attempt.sent = true;
        let before = report.clone();
        let found = releases::check(&mut report, &unix.map_or_else(String::new, releases::day), |host, request| {
            let ip = sdk::resolve(&attempt, host)?;
            sdk::exchange(&mut attempt, std::net::SocketAddrV4::new(ip, 443), host, |stream| {
                stream.send(request.bytes())?;
                releases::read(stream)
            })
        });
        // The note is a sign-in's; the next one starts without this one's.
        let note = sdk::take_note();
        match found {
            Ok(true) => (),
            Ok(false) => crate::runtime::event("opensmash numbers check=nothing_newer"),
            Err(error) => failed(note.step.word(), &error),
        }
        if report != before {
            if let Err(error) = releases::save(root, &report) { failed("save", &error); }
        }
    }
    adopt(&report, root);
    let mut turn = turn();
    turn.every(report.check_minutes);
    turn.finished(level());
}

fn failed(step: &str, error: &io::Error) {
    crate::runtime::event(&format!("opensmash numbers check=failed step={step} kind={:?}", error.kind()));
}
