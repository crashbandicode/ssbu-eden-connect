//! What SSC tells Pando about where it runs (Ruling 994 A, P6): `POST /api/presence` with the
//! signed-in session, the way Pando's own emulator reports a game (status 2, the game's ID and
//! name, empty detail, no `app_field`), again every 60 s because the site forgets a report
//! after two minutes, and status 0 when nothing is to be shown any more. At a park or a switch
//! nothing is sent: a report started then could not finish before the seal without holding the
//! park, and the site forgets by itself. The ID's spelling is what the site reads as the
//! platform (19 paired reads, Ruling 990 C): capital = Eden, small = Switch.
//!
//! Where SSC runs comes from three read-only facts (Ruling 1000): Eden if any says emulator,
//! otherwise Switch (Ruling 1003 D2). Until they are read Auto is "not detected" and nothing is
//! reported unless the player chose. The player's choice (Auto, Eden, Switch) is a small file in SSC's card folder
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
pub(crate) enum Detected { Unknown = 0, Eden = 1, Switch = 2 }

impl Fact {
    const fn word(self) -> &'static str {
        match self { Self::Emulator => "emulator", Self::Console => "console", Self::Unknown => "unknown" }
    }
}

/// Ruling 1003 D2: Eden if any fact says emulator, otherwise Switch. "Not detected" is only the
/// state before the facts are read.
pub(crate) fn detect(facts: [Fact; 3]) -> Detected {
    if facts.contains(&Fact::Emulator) { Detected::Eden } else { Detected::Switch }
}

/// The three verdicts, A, B and C.
pub(crate) struct Verdicts(pub [Fact; 3]);

impl Verdicts {
    /// The events.log line of the detection: the verdict per fact and the result, never a value.
    pub(crate) fn line(&self) -> String {
        let facts = self.0;
        let found = match detect(facts) { Detected::Eden => "eden", Detected::Switch => "switch", Detected::Unknown => "not_detected" };
        format!("pando presence facts A={} B={} C={} auto={found}", facts[0].word(), facts[1].word(), facts[2].word())
    }
}

/// Fact A: the name nsd gives for the game's auth name with its environment marker, read
/// through the SDK itself (not the game's import, which SSC answers while Pando is selected).
/// The console's nsd answers `-lp1.`; our Eden gives the marker back unless its NSO-LAN list
/// names the host (`nso_lan.cpp` ResolveServiceName); eden-nx answers `lp1` (`nsd.cpp`).
pub(crate) const NSD_QUERY: &std::ffi::CStr = c"g23380901-%.s.n.srv.nintendo.net";

pub(crate) fn fact_a(answer: Option<&[u8; 256]>) -> Fact {
    let Some(name) = answer.and_then(|out| std::ffi::CStr::from_bytes_until_nul(out).ok()) else { return Fact::Unknown };
    let name = name.to_bytes();
    if name == b"g23380901-lp1.s.n.srv.nintendo.net" { Fact::Console }
    else if name == NSD_QUERY.to_bytes() { Fact::Emulator }
    else { Fact::Unknown }
}

/// Fact B: `svcGetInfo(65000, 0)`, Mesosphere's kernel version. Atmosphere and our Eden answer
/// it; eden-nx has no such case and returns InvalidEnumValue. Any other error says nothing.
pub(crate) const MESOSPHERE_META: u32 = 65000;
/// The kernel's InvalidEnumValue (module 1, description 120).
pub(crate) const INVALID_ENUM_VALUE: u32 = 0xF001;

pub(crate) const fn fact_b(answer: Result<u64, u32>) -> Fact {
    match answer {
        Ok(_) => Fact::Console,
        Err(INVALID_ENUM_VALUE) => Fact::Emulator,
        Err(_) => Fact::Unknown,
    }
}

/// Fact C: where the first code module starts, from the start of the ASLR region. Both Edens
/// put a 39-bit program's code at 0x8000_0000 + a page-aligned offset under 16 MiB, past a
/// region that starts at 0x800_0000 (both shifted alike by the direct-map base on a native
/// CPU); a console's loader slides it by a random multiple of 2 MiB over the whole region.
pub(crate) const EDEN_CODE: std::ops::Range<u64> = 0x7800_0000..0x7900_0000;
const SLIDE_UNIT: u64 = 2 << 20;

pub(crate) const fn fact_c(code_start: u64, aslr_start: u64) -> Fact {
    let Some(distance) = code_start.checked_sub(aslr_start) else { return Fact::Unknown };
    let eden = distance >= EDEN_CODE.start && distance < EDEN_CODE.end;
    let slid = distance % SLIDE_UNIT == 0;
    match (eden, slid) {
        (true, false) => Fact::Emulator,
        (false, true) => Fact::Console,
        _ => Fact::Unknown,
    }
}

/// Memory states of a module's mappings (`svc::MemoryState` Code and CodeData).
const CODE_STATES: [u32; 2] = [0x03, 0x04];
/// The most mappings walked back; a module has three or four.
const WALK_LIMIT: usize = 64;

/// The start of the first of the contiguous code mappings that end at `from` (the main
/// module's text), one `query` (base, size, state) per step, bounded. None if a step cannot
/// be read, or the walk does not end within the bound.
pub(crate) fn first_code_start(from: u64, mut query: impl FnMut(u64) -> Option<(u64, u64, u32)>) -> Option<u64> {
    let mut start = from;
    for _ in 0..WALK_LIMIT {
        let Some(before) = start.checked_sub(1) else { return Some(start) };
        let (base, size, state) = query(before)?;
        if base.checked_add(size) != Some(start) || base >= start { return None; }
        if !CODE_STATES.contains(&state) { return Some(start); }
        start = base;
    }
    None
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
        (Choice::Auto, Detected::Unknown) => None,
    }
}

/// The row's text (drafts for the operator, Ruling 994 A4).
pub(crate) const fn row(choice: Choice, detected: Detected) -> &'static str {
    match (choice, detected) {
        (Choice::Auto, Detected::Eden) => "Shown on Pando as: Auto (Eden)",
        (Choice::Auto, Detected::Switch) => "Shown on Pando as: Auto (Switch)",
        (Choice::Auto, Detected::Unknown) => "Shown on Pando as: Auto (not detected)",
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
        match self.detected.load(Acquire) { 1 => Detected::Eden, 2 => Detected::Switch, _ => Detected::Unknown }
    }

    pub(crate) fn platform(&self) -> Option<Platform> { platform(self.choice(), self.detected()) }

    pub(crate) fn row(&self) -> &'static str { row(self.choice(), self.detected()) }
}

impl Default for Shown {
    fn default() -> Self { Self::new() }
}

/// Ruling 1003 D2: a report that failed or never started is due again after this long; a
/// change is still reported at once.
pub(crate) const RETRY_S: u64 = 30;

/// When the visit's helper reports: at once on arrival and on a change, then every 60 s; one
/// status 0 when nothing is to be shown any more, if a report was sent.
#[derive(Debug, Default)]
pub(crate) struct Schedule {
    /// What the site was last told and took: a report counts only once it went out.
    sent: Option<Platform>,
    next_at: u64,
    /// The last report that did not go out, and when it is due again.
    missed: Option<(Report, u64)>,
}

impl Schedule {
    pub(crate) const fn new() -> Self { Self { sent: None, next_at: 0, missed: None } }

    /// The report due now, if any. `wanted` is `Shown::platform`. The visit passes `leaving`
    /// false and starts no report during a park (`pando_visit::renew`); `leaving` is a park, a switch
    /// or a sign-out under way. Nothing changes here: `outcome` records what became of it.
    pub(crate) fn due(&mut self, now: u64, wanted: Option<Platform>, leaving: bool) -> Option<Report> {
        let report = match (wanted.filter(|_| !leaving), self.sent) {
            (Some(platform), Some(sent)) if platform == sent => {
                if now < self.next_at { return None; }
                Report::Playing(platform)
            }
            (Some(platform), _) => Report::Playing(platform),
            (None, Some(_)) => Report::Offline,
            (None, None) => return None,
        };
        match self.missed {
            Some((missed, at)) if missed == report && now < at => None,
            _ => Some(report),
        }
    }

    /// What became of a report `due` gave: sent, it is what the site holds; failed or not
    /// started, it is due again after `RETRY_S`.
    pub(crate) fn outcome(&mut self, now: u64, report: Report, delivery: Delivery) {
        match delivery {
            Delivery::Sent => {
                self.missed = None;
                match report {
                    Report::Playing(platform) => {
                        self.sent = Some(platform);
                        self.next_at = now.saturating_add(PERIOD_S);
                    }
                    Report::Offline => self.sent = None,
                }
            }
            Delivery::Failed | Delivery::NotStarted => self.missed = Some((report, now.saturating_add(RETRY_S))),
        }
    }
}

/// What became of one report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Delivery { Sent, Failed, NotStarted }

#[cfg(test)]
mod tests;
