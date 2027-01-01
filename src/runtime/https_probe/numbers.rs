//! OpenSmash's newest numbers on this console: the file, and the check on the OpenSmash account's
//! helper (`relay::releases`). Plugin threads only; the JOIN reads one atomic.
use super::{sdk, Attempt};
use crate::{https::{self, Visit}, relay::{numbers::level, releases::{self, Turn}}};
use std::{io, num::NonZeroU64, path::Path, sync::{Mutex, MutexGuard, PoisonError}};

const ROOT: &str = crate::runtime::P2P_ROOT;
static TURN: Mutex<Turn> = Mutex::new(Turn::new());

fn turn() -> MutexGuard<'static, Turn> { TURN.lock().unwrap_or_else(PoisonError::into_inner) }
fn now_ms() -> i64 { crate::runtime::mode_provider::now_ms() as i64 }

/// SSC's worker, once, before the first JOIN: the numbers of the file.
#[inline(never)]
pub(in crate::runtime) fn load() {
    let (report, usable) = releases::load(Path::new(ROOT));
    if !usable { crate::runtime::event("opensmash numbers file=unusable"); }
    crate::runtime::event(&report.adopt());
    turn().resume(report.checked, super::trial::unix_seconds().ok(), now_ms());
}

/// The lobby said "Update required" to the level of the last JOIN.
pub(in crate::runtime) fn refused(online: bool) { turn().refused(level(), online); }

/// `Turn::answer`.
pub(in crate::runtime) fn answer(online: bool) -> Option<bool> { turn().answer(online) }

/// The account's helper is free: the check that is due now, and whether it may ask GitHub.
pub(super) fn due() -> Option<bool> { turn().next(now_ms(), crate::runtime::quickplay::opensmash_admitted()) }

pub(super) fn not_started() { turn().finished(level()); }

/// On the helper. The player may be anywhere by now, as for `super::end`: no visit is asked. One
/// 12 s limit for all of it and no second try.
#[inline(never)]
pub(super) fn run(ask: bool) {
    let root = Path::new(ROOT);
    let (mut report, usable) = releases::load(root);
    if ask && !https::pando::presence::read_ini(root).is_some_and(|ini| releases::switched_off(&ini)) {
        let unix = super::trial::unix_seconds().ok();
        report.checked = unix;
        // Counted before it is sent. A file that cannot be used is the player's until there is an answer.
        if usable { let _ = releases::save(root, &report); }
        let mut attempt = Attempt::new(Visit { scene: NonZeroU64::MIN, admission: NonZeroU64::MIN }, 12);
        attempt.sent = true;
        let found = releases::check(&report, &unix.map_or_else(String::new, releases::day), |host, request| {
            let ip = sdk::resolve(&attempt, host)?;
            sdk::exchange(&mut attempt, std::net::SocketAddrV4::new(ip, 443), host, |stream| {
                stream.send(request.bytes())?;
                https::response(stream)
            })
        });
        // The note is a sign-in's; the next one starts without this one's.
        let note = sdk::take_note();
        match found {
            Ok(Some(newer)) => {
                report = newer;
                if let Err(error) = releases::save(root, &report) { failed("save", &error); }
            }
            Ok(None) => crate::runtime::event("opensmash numbers check=nothing_newer"),
            Err(error) => failed(note.step.word(), &error),
        }
    }
    crate::runtime::event(&report.adopt());
    turn().finished(level());
}

fn failed(step: &str, error: &io::Error) {
    crate::runtime::event(&format!("opensmash numbers check=failed step={step} kind={:?}", error.kind()));
}
