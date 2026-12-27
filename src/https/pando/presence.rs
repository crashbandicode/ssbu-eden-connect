//! What SSC tells Pando about where it runs (Ruling 994 A, P6): `POST /api/presence` with the
//! signed-in session, the way Pando's own emulator reports a game (status 2, the game's ID and
//! name, empty detail, no `app_field`), again every 60 s because the site forgets a report
//! after two minutes, and status 0 on leaving. The ID's spelling is what the site reads as the
//! platform (19 paired reads, Ruling 990 C): capital = Eden, small = Switch.
//!
//! Where SSC runs comes from two read-only facts (Ruling 996 E): Eden if either says emulator,
//! Switch only if both say console, otherwise not detected; nothing is reported then until the
//! player chooses. The player's choice (Auto, Eden, Switch) is a small file in SSC's card folder
//! and wins over the detection.
use super::{Answer, Session, USER_AGENT};
use crate::https::Scratch;
use std::{fs, io, path::Path, sync::atomic::{AtomicU8, Ordering::{Acquire, Release}}};

pub(crate) const PATH: &str = "/api/presence";
/// A report again after this many seconds; the site forgets one after 120.
pub(crate) const PERIOD_S: u64 = 60;
/// The game's name as Pando's emulator sends it.
pub(crate) const GAME: &str = "Super Smash Bros. Ultimate";

/// Where the player is shown on Pando.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Platform { Eden, Switch }

impl Platform {
    /// The game's ID in the spelling the site reads as this platform.
    pub(crate) const fn title_id(self) -> &'static str {
        match self {
            Self::Eden => super::counts::EDEN_KEY,
            Self::Switch => super::counts::SWITCH_KEY,
        }
    }
}

/// One report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Report { Playing(Platform), Offline }

/// `POST /api/presence` for `report`, with the session's bearer and SSC's own client name.
pub(crate) fn request(session: &Session, report: Report) -> io::Result<Scratch> {
    let host = session.account_host()?;
    let body = match report {
        Report::Playing(platform) => Scratch::concat(&[
            br#"{"status":2,"detail":"","title_id":""#, platform.title_id().as_bytes(),
            br#"","game":""#, GAME.as_bytes(), br#""}"#,
        ]),
        Report::Offline => Scratch::concat(&[&br#"{"status":0,"detail":""}"#[..]]),
    };
    crate::https::request_with_auth(host, PATH, Some(body.bytes()), Some((None, Some(session.bearer))), Some(USER_AGENT))
}

/// 200 is taken whatever its body; 400 or 401 signs out as every account answer does.
pub(crate) fn answer(response: &io::Result<crate::https::Response>) -> Answer<()> {
    match response {
        Ok(r) if matches!(r.status, 400 | 401) => Answer::SignedOut,
        Ok(r) if r.status == 200 => Answer::Ok(()),
        _ => Answer::Failed,
    }
}

/// What one read-only fact says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fact { Emulator, Console, Unknown }

/// What Auto found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Detected { NotDetected = 0, Eden = 1, Switch = 2 }

/// Ruling 996 E: Eden if either fact says emulator, Switch only if both say console.
pub(crate) const fn detect(first: Fact, second: Fact) -> Detected {
    match (first, second) {
        (Fact::Emulator, _) | (_, Fact::Emulator) => Detected::Eden,
        (Fact::Console, Fact::Console) => Detected::Switch,
        _ => Detected::NotDetected,
    }
}

/// The player's choice on the menu row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Choice { Auto = 0, Eden = 1, Switch = 2 }

impl Choice {
    const fn next(self) -> Self {
        match self { Self::Auto => Self::Eden, Self::Eden => Self::Switch, Self::Switch => Self::Auto }
    }
}

/// Where the player is shown: the choice, or for Auto what it found; None reports nothing.
pub(crate) const fn platform(choice: Choice, detected: Detected) -> Option<Platform> {
    match (choice, detected) {
        (Choice::Eden, _) | (Choice::Auto, Detected::Eden) => Some(Platform::Eden),
        (Choice::Switch, _) | (Choice::Auto, Detected::Switch) => Some(Platform::Switch),
        (Choice::Auto, Detected::NotDetected) => None,
    }
}

/// The row's text (drafts for the operator, Ruling 994 A4).
pub(crate) const fn row(choice: Choice, detected: Detected) -> &'static str {
    match (choice, detected) {
        (Choice::Auto, Detected::Eden) => "Shown on Pando as: Auto (Eden)",
        (Choice::Auto, Detected::Switch) => "Shown on Pando as: Auto (Switch)",
        (Choice::Auto, Detected::NotDetected) => "Shown on Pando as: Auto (not detected)",
        (Choice::Eden, _) => "Shown on Pando as: Eden",
        (Choice::Switch, _) => "Shown on Pando as: Switch",
    }
}

/// The saved choice, beside SSC's other settings: `eden` or `switch`; no file is Auto.
pub(crate) const FILE: &str = "pando-shown-as";

/// What the card holds. Anything that cannot be read as one of the two words is Auto.
pub(crate) fn stored(root: &Path) -> Choice {
    let mut bytes = [0u8; 8];
    let read = fs::File::open(root.join(FILE)).and_then(|mut file| io::Read::read(&mut file, &mut bytes));
    match read.ok().map(|n| bytes[..n].trim_ascii()) {
        Some(b"eden") => Choice::Eden,
        Some(b"switch") => Choice::Switch,
        _ => Choice::Auto,
    }
}

fn store(root: &Path, choice: Choice) -> io::Result<()> {
    let path = root.join(FILE);
    match choice {
        Choice::Auto => crate::https::store::remove(&path),
        Choice::Eden => fs::write(path, b"eden"),
        Choice::Switch => fs::write(path, b"switch"),
    }
}

/// The row was pressed: the next choice is written. Returns what the card holds afterwards,
/// which is what the row shows and what is reported, and whether the write went through.
pub(crate) fn step(root: &Path) -> (Choice, io::Result<()>) {
    let written = store(root, stored(root).next());
    (stored(root), written)
}

/// The choice and the detection, for the menu frame and the visit's helper: two atomics.
pub(crate) struct Shown { choice: AtomicU8, detected: AtomicU8 }

pub(crate) static SHOWN: Shown = Shown::new();

impl Shown {
    pub(crate) const fn new() -> Self { Self { choice: AtomicU8::new(0), detected: AtomicU8::new(0) } }

    pub(crate) fn set_choice(&self, choice: Choice) { self.choice.store(choice as u8, Release); }

    pub(crate) fn set_detected(&self, detected: Detected) { self.detected.store(detected as u8, Release); }

    pub(crate) fn choice(&self) -> Choice {
        match self.choice.load(Acquire) { 1 => Choice::Eden, 2 => Choice::Switch, _ => Choice::Auto }
    }

    pub(crate) fn detected(&self) -> Detected {
        match self.detected.load(Acquire) { 1 => Detected::Eden, 2 => Detected::Switch, _ => Detected::NotDetected }
    }

    pub(crate) fn platform(&self) -> Option<Platform> { platform(self.choice(), self.detected()) }

    pub(crate) fn row(&self) -> &'static str { row(self.choice(), self.detected()) }
}

impl Default for Shown {
    fn default() -> Self { Self::new() }
}

/// When the visit's helper reports: at once on arrival and on a change, then every 60 s; one
/// status 0 on leaving, or when nothing is to be shown any more, if a report was sent.
#[derive(Debug, Default)]
pub(crate) struct Schedule { sent: Option<Platform>, next_at: u64 }

impl Schedule {
    pub(crate) const fn new() -> Self { Self { sent: None, next_at: 0 } }

    /// The report due now, if any. `wanted` is `Shown::platform`; `leaving` a park, a switch
    /// or a sign-out under way.
    pub(crate) fn due(&mut self, now: u64, wanted: Option<Platform>, leaving: bool) -> Option<Report> {
        match (leaving, wanted) {
            (true, _) | (false, None) => self.sent.take().map(|_| Report::Offline),
            (false, Some(platform)) if self.sent != Some(platform) || now >= self.next_at => {
                self.sent = Some(platform);
                self.next_at = now.saturating_add(PERIOD_S);
                Some(Report::Playing(platform))
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests;
