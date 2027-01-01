//! What SSC tells Pando about where it runs (Ruling 994 A, P6): `POST /api/presence` with the
//! signed-in session, the way Pando's own emulator reports a game (status 2, the game's ID and
//! name, empty detail, no `app_field`), again every 60 s because the site forgets a report
//! after two minutes, and status 0 when nothing is to be shown any more. At a park or a switch
//! nothing is sent: a report started then could not finish before the seal without holding the
//! park, and the site forgets by itself. The ID's spelling is what the site reads as the
//! platform (19 paired reads, Ruling 990 C): capital = Eden, small = Switch.
//!
//! Where SSC runs (Ruling 1015 A): the Switch, Eden on a desktop or Eden on Android. Three
//! read-only facts tell Eden from the console (Ruling 1000: Eden if any says emulator,
//! otherwise Switch); a fourth, read only for Eden, tells its translating CPU (desktop) from the
//! native one (Android). The place goes out with the report: the ID's spelling (Eden or Switch)
//! and the report's User-Agent. `[pando] platform` in SSC's `config.ini` overrides it. Until
//! the place is known nothing is reported.
use super::{Answer, Session};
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

/// Where SSC runs.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Place { Switch = 1, EdenDesktop = 2, EdenAndroid = 3 }

impl Place {
    /// The spelling of the game's ID: Eden for both Eden kinds.
    pub(crate) const fn platform(self) -> Platform {
        match self { Self::Switch => Platform::Switch, Self::EdenDesktop | Self::EdenAndroid => Platform::Eden }
    }

    /// The report's User-Agent: SSC's own name with the place.
    pub(crate) const fn user_agent(self) -> &'static str {
        match self {
            Self::Switch => concat!("SmashSwitchConnect/", env!("CARGO_PKG_VERSION"), " (Nintendo Switch)"),
            Self::EdenDesktop => concat!("SmashSwitchConnect/", env!("CARGO_PKG_VERSION"), " (Eden; desktop)"),
            Self::EdenAndroid => concat!("SmashSwitchConnect/", env!("CARGO_PKG_VERSION"), " (Eden; Android)"),
        }
    }

    /// The word of the place, as the ini file and events.log name it.
    pub(crate) const fn word(self) -> &'static str {
        match self { Self::Switch => "switch", Self::EdenDesktop => "eden_desktop", Self::EdenAndroid => "eden_android" }
    }
}

/// One report.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Report { Playing(Place), Offline }

/// `POST /api/presence` for `report`, with the session's bearer. A report of where SSC runs
/// carries the place in its User-Agent; status 0 carries the plain one.
pub(crate) fn request(session: &Session, report: Report) -> io::Result<Scratch> {
    let host = session.account_host()?;
    let (body, client) = match report {
        Report::Playing(place) => (Scratch::concat(&[
            br#"{"status":2,"detail":"","title_id":""#, place.platform().title_id().as_bytes(),
            br#"","game":""#, GAME.as_bytes(), br#""}"#,
        ]), place.user_agent()),
        Report::Offline => (Scratch::concat(&[&br#"{"status":0,"detail":""}"#[..]]), super::USER_AGENT),
    };
    crate::https::request_with_auth(host, PATH, Some(body.bytes()), Some((None, Some(session.bearer))), Some(client))
}

/// 200 is taken whatever its body; 401 signs out as every account answer does.
pub(crate) fn answer(response: &io::Result<crate::https::Response>) -> Answer<()> {
    match response {
        Ok(r) if r.status == 401 => Answer::SignedOut,
        Ok(r) if r.status == 200 => Answer::Ok(()),
        _ => Answer::Failed,
    }
}

/// What one read-only fact says.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Fact { Emulator, Console, Unknown }

/// What the facts A to C found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Detected { Eden, Switch }

impl Fact {
    const fn word(self) -> &'static str {
        match self { Self::Emulator => "emulator", Self::Console => "console", Self::Unknown => "unknown" }
    }
}

/// Ruling 1003 D2: Eden if any fact says emulator, otherwise Switch.
pub(crate) fn detect(facts: [Fact; 3]) -> Detected {
    if facts.contains(&Fact::Emulator) { Detected::Eden } else { Detected::Switch }
}

/// The three verdicts, A, B and C.
pub(crate) struct Verdicts(pub [Fact; 3]);

impl Verdicts {
    /// The events.log line of the detection: the verdict per fact and the result, never a value.
    pub(crate) fn line(&self) -> String {
        let facts = self.0;
        let found = match detect(facts) { Detected::Eden => "eden", Detected::Switch => "switch" };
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

/// Ruling 1322: the two kernel facts decide alone when either says emulator (Ruling 1000) or
/// both say console (Ruling 1062 C2). Then nsd's fact is not asked for at the worker's start.
pub(crate) fn kernel_decides(b: Fact, c: Fact) -> bool {
    matches!((b, c), (Fact::Emulator, _) | (_, Fact::Emulator) | (Fact::Console, Fact::Console))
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

/// Fact D, read only once A to C say Eden: `ctr_el0`. Eden's translating CPU answers this
/// constant (`arm_dynarmic_64.cpp:364`; eden-nx `:246`); its native CPU passes the host's own
/// value through (`arm/nce/patcher.cpp` replaces only TPIDR, TPIDRRO, CNTPCT and CNTFRQ).
/// Known limits, both for the ini: Eden Android on the translating CPU reads as desktop, and
/// Eden on the native CPU of an ARM computer reads as Android.
pub(crate) const EDEN_CTR: u64 = 0x8444_c004;

/// The place from the facts. `ctr` is read only when the answer is Eden.
pub(crate) fn place(facts: [Fact; 3], ctr: impl FnOnce() -> u64) -> Place {
    match detect(facts) {
        Detected::Eden if ctr() == EDEN_CTR => Place::EdenDesktop,
        Detected::Eden => Place::EdenAndroid,
        Detected::Switch => Place::Switch,
    }
}

/// SSC's settings file in its card folder, and the default it is written with when missing.
pub(crate) const INI: &str = "config.ini";
pub(crate) const INI_DEFAULT: &str =
    "; Where Pando is told SSC runs: auto, switch, eden_desktop or eden_android.\n[pando]\nplatform = auto\n";
/// The longest file read; a longer one is unreadable, so auto.
const INI_LIMIT: usize = 4096;

/// The first value of `key` in `[section]`. Lines may end in CR; spaces around names and values do
/// not count; `;` and `#` start a comment line; section and key names are compared without case.
pub(crate) fn ini_value<'a>(text: &'a [u8], section: &str, wanted: &str) -> Option<&'a str> {
    let text = std::str::from_utf8(text).ok()?;
    // An editor's byte-order mark before the first line is not part of it.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut inside = false;
    for line in text.split('\n') {
        let line = line.trim();
        if line.is_empty() || line.starts_with(';') || line.starts_with('#') { continue; }
        if let Some(name) = line.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
            inside = name.trim().eq_ignore_ascii_case(section);
            continue;
        }
        let Some((key, value)) = line.split_once('=') else { continue };
        if inside && key.trim().eq_ignore_ascii_case(wanted) { return Some(value.trim()); }
    }
    None
}

/// `[pando] platform` from the file's text: a place, or None for auto. Anything unreadable or
/// unknown is auto; the value is compared without case.
pub(crate) fn platform_override(text: &[u8]) -> Option<Place> {
    let value = ini_value(text, "pando", "platform")?;
    [Place::Switch, Place::EdenDesktop, Place::EdenAndroid].into_iter().find(|place| value.eq_ignore_ascii_case(place.word()))
}

/// The override in `root`'s `config.ini`, read when a visit starts (on the visit's helper). A
/// missing file is written once with the default; an existing file is never rewritten.
pub(crate) fn read_override(root: &Path) -> Option<Place> {
    let path = root.join(INI);
    // Ruling 1031 A: the Switch's File::open reports a missing entry as `Other`, never
    // `NotFound`, so absence is asked first (as `default_image` and `handoff` do).
    match path.try_exists() {
        Ok(true) => {}
        Ok(false) => {
            // The Switch's card file is created with its length before the write
            // (`store::reserve`); a default that could not be written whole is taken away again.
            let written = crate::https::store::reserve(&path, INI_DEFAULT.len())
                .map(|mut file| io::Write::write_all(&mut file, INI_DEFAULT.as_bytes()));
            if let Ok(Err(_)) = written { let _ = crate::https::store::remove(&path); }
            return None;
        }
        Err(_) => return None,
    }
    platform_override(&ini_text(fs::File::open(&path).ok()?)?)
}

/// The text of `root`'s `config.ini`; None when it is missing, unreadable or too long.
pub(crate) fn read_ini(root: &Path) -> Option<Vec<u8>> { ini_text(fs::File::open(root.join(INI)).ok()?) }

fn ini_text(mut file: fs::File) -> Option<Vec<u8>> {
    let mut text = Vec::with_capacity(INI_LIMIT + 1);
    io::Read::read_to_end(&mut io::Read::take(&mut file, INI_LIMIT as u64 + 1), &mut text).ok()?;
    (text.len() <= INI_LIMIT).then_some(text)
}

/// The place reported and whether the ini decided it, for the visit's helper: one atomic.
pub(crate) struct Shown(AtomicU8);

pub(crate) static SHOWN: Shown = Shown::new();

/// Set in `Shown` when the ini file decided the place.
const BY_INI: u8 = 0x80;

impl Shown {
    pub(crate) const fn new() -> Self { Self(AtomicU8::new(0)) }

    pub(crate) fn set(&self, place: Place, by_ini: bool) { self.0.store(place as u8 | if by_ini { BY_INI } else { 0 }, Release); }

    /// A new visit: nothing is reported until its place is read again.
    pub(crate) fn clear(&self) { self.0.store(0, Release); }

    /// The place to report; None until it is known.
    pub(crate) fn place(&self) -> Option<Place> {
        match self.0.load(Acquire) & !BY_INI { 1 => Some(Place::Switch), 2 => Some(Place::EdenDesktop), 3 => Some(Place::EdenAndroid), _ => None }
    }
}

impl Default for Shown {
    fn default() -> Self { Self::new() }
}

/// The events.log line of the place: the result and whether the ini decided it, never a value.
pub(crate) fn place_line(place: Place, by_ini: bool) -> &'static str {
    match (place, by_ini) {
        (Place::Switch, false) => "pando presence place=switch by=facts",
        (Place::EdenDesktop, false) => "pando presence place=eden_desktop by=facts",
        (Place::EdenAndroid, false) => "pando presence place=eden_android by=facts",
        (Place::Switch, true) => "pando presence place=switch by=ini",
        (Place::EdenDesktop, true) => "pando presence place=eden_desktop by=ini",
        (Place::EdenAndroid, true) => "pando presence place=eden_android by=ini",
    }
}

/// Ruling 1003 D2: a report that failed or never started is due again after this long; a
/// change is still reported at once.
pub(crate) const RETRY_S: u64 = 30;

/// When the visit's helper reports: at once on arrival and on a change, then every 60 s; one
/// status 0 when nothing is to be shown any more, if a report was sent.
#[derive(Debug, Default)]
pub(crate) struct Schedule {
    /// What the site was last told and took: a report counts only once it went out.
    sent: Option<Place>,
    next_at: u64,
    /// The last report that did not go out, and when it is due again.
    missed: Option<(Report, u64)>,
}

impl Schedule {
    pub(crate) const fn new() -> Self { Self { sent: None, next_at: 0, missed: None } }

    /// The report due now, if any. `wanted` is `Shown::place`. The visit passes `leaving`
    /// false and starts no report during a park (`pando_visit::renew`); `leaving` is a park, a switch
    /// or a sign-out under way. Nothing changes here: `outcome` records what became of it.
    pub(crate) fn due(&mut self, now: u64, wanted: Option<Place>, leaving: bool) -> Option<Report> {
        let report = match (wanted.filter(|_| !leaving), self.sent) {
            (Some(place), Some(sent)) if place == sent => {
                if now < self.next_at { return None; }
                Report::Playing(place)
            }
            (Some(place), _) => Report::Playing(place),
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
                    Report::Playing(place) => {
                        self.sent = Some(place);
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
