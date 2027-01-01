//! OpenSmash's newest numbers, read from its public releases and kept in a small file on the card.
//!
//! The newest release's tag comes from GitHub's API; the numbers come from the two source files that
//! define them, at that tag. The main branch is not asked: it can be ahead of the release (from
//! 2026-12-24 to 2026-12-30 it was). Plain requests, no account data.
//!
//! Plugin threads only.
use super::numbers::{self, BUILT_LEVEL, SIMULATION};
use crate::https::{self, json, Response, Scratch};
use std::{ffi::CStr, fmt, fs, io::{self, Read, Write}, path::Path};

pub(crate) const API: &CStr = c"api.github.com";
pub(crate) const RAW: &CStr = c"raw.githubusercontent.com";
const LATEST: &str = "/repos/OpenSmash-Ultimate/OpenSmash-Ultimate/releases/latest";
const SOURCE: &str = "/OpenSmash-Ultimate/OpenSmash-Ultimate";

pub(crate) const FILE: &str = "opensmash-version.txt";
const STAGED: &str = "opensmash-version.tmp";
const FILE_LIMIT: usize = 1024;
/// OpenSmash raises its level by one at a time. Anything past this is not a level.
const LEVEL_TOP: u16 = 99;

/// One check in this time.
const DAILY_MS: i64 = 12 * 60 * 60 * 1000;
/// After "Update required": one check in this time.
const REFUSED_MS: i64 = 60 * 60 * 1000;

/// One OpenSmash version and what its games say to the lobby. Written as `0.6.7/5/3/2/3`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Numbers {
    pub(crate) version: [u16; 3],
    pub(crate) simulation: u32,
    pub(crate) level: u16,
    /// `NET_PROTOCOL` and `NET_PROTOCOL_V3`, the two forms of its messages.
    pub(crate) protocols: [u32; 2],
}

/// What this build was made for: the floor, and what is used when nothing else is known.
pub(crate) const BUILT: Numbers =
    Numbers { version: [0, 6, 5], simulation: SIMULATION, level: BUILT_LEVEL, protocols: [2, 3] };

impl fmt::Display for Numbers {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ([a, b, c], [p, q]) = (self.version, self.protocols);
        write!(f, "{a}.{b}.{c}/{}/{}/{p}/{q}", self.simulation, self.level)
    }
}

impl Numbers {
    fn parse(text: &str) -> Option<Self> {
        let mut parts = text.split('/');
        let mut next = || parts.next();
        let (v, simulation, level, p, q) = (next()?, next()?, next()?, next()?, next()?);
        if next().is_some() { return None; }
        Some(Self { version: version(v)?, simulation: number(simulation)?, level: number(level)?, protocols: [number(p)?, number(q)?] })
    }
}

/// Why a reported version is not followed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Kept { Older, Line, Protocol, Simulation, Level }

impl Kept {
    fn class(self) -> &'static str {
        match self {
            Self::Older => "older",
            Self::Line => "line",
            Self::Protocol => "protocol",
            Self::Simulation => "simulation",
            Self::Level => "level",
        }
    }
}

/// The level to send for a reported version. Only inside the line this build was made for, and only
/// with its simulation number and message forms: with others SSC would claim to play a game it was
/// not tested with. Then it keeps its own, and the lobby's "Update required" is true.
pub(crate) fn follow(reported: &Numbers) -> Result<u16, Kept> {
    if reported.version[..2] != BUILT.version[..2] { return Err(Kept::Line); }
    if reported.version < BUILT.version { return Err(Kept::Older); }
    if reported.protocols != BUILT.protocols { return Err(Kept::Protocol); }
    if reported.simulation != BUILT.simulation { return Err(Kept::Simulation); }
    if !(BUILT.level..=LEVEL_TOP).contains(&reported.level) { return Err(Kept::Level); }
    Ok(reported.level)
}

fn number<T: std::str::FromStr>(text: &str) -> Option<T> {
    if text.is_empty() || text.len() > 9 || !text.bytes().all(|b| b.is_ascii_digit()) { return None; }
    text.parse().ok()
}

/// `0.6.7`. A test version such as `0.6.4-rc.7` is none.
fn version(text: &str) -> Option<[u16; 3]> {
    let mut parts = text.split('.');
    let version = [number(parts.next()?)?, number(parts.next()?)?, number(parts.next()?)?];
    parts.next().is_none().then_some(version)
}

/// What the file holds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Report {
    /// The numbers SSC goes by.
    pub(crate) numbers: Numbers,
    pub(crate) source: Source,
    /// A newer version that SSC does not follow.
    pub(crate) newest: Option<Numbers>,
    /// The day of the last answer, `2026-12-31`, or empty.
    pub(crate) date: String,
    /// The last check in Unix seconds, whatever became of it.
    pub(crate) checked: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Source { BuiltIn, GitHub, Hand }

impl Source {
    fn class(self) -> &'static str {
        match self { Self::BuiltIn => "built-in", Self::GitHub => "github", Self::Hand => "hand" }
    }
}

impl Report {
    pub(crate) const BUILT_IN: Self =
        Self { numbers: BUILT, source: Source::BuiltIn, newest: None, date: String::new(), checked: None };

    /// `key=value` lines. `version`, `simulation` and `level` are needed and enough, so a player can
    /// write the file by hand. None for anything damaged.
    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        const KEYS: [&str; 8] = ["version", "simulation", "level", "protocols", "source", "newest", "date", "checked"];
        if bytes.len() > FILE_LIMIT { return None; }
        let text = std::str::from_utf8(bytes).ok()?;
        let mut found = [None; KEYS.len()];
        for line in text.strip_prefix('\u{feff}').unwrap_or(text).lines().map(str::trim) {
            if line.is_empty() || line.starts_with([';', '#']) { continue; }
            let (key, value) = line.split_once('=')?;
            let at = KEYS.iter().position(|name| key.trim().eq_ignore_ascii_case(name))?;
            if found[at].replace(value.trim()).is_some() { return None; }
        }
        let [v, simulation, level, protocols, source, newest, date, checked] = found;
        let protocols = match protocols {
            None => BUILT.protocols,
            Some(text) => { let (p, q) = text.split_once('/')?; [number(p)?, number(q)?] }
        };
        let numbers = Numbers { version: version(v?)?, simulation: number(simulation?)?, level: number(level?)?, protocols };
        // The source names the numbers it gave: after an edit by hand the file is the player's.
        let source = [Source::GitHub, Source::BuiltIn].into_iter()
            .find(|from| source == Some(&format!("{} {numbers}", from.class()))).unwrap_or(Source::Hand);
        let newest = match newest { None => None, Some(text) => Some(Numbers::parse(text)?) };
        let checked = match checked { None => None, Some(text) => Some(text.parse().ok().filter(|at| *at >= 0)?) };
        let date = date.filter(|d| d.len() <= 16 && d.bytes().all(|b| b.is_ascii_digit() || b == b'-')).unwrap_or("").to_owned();
        Some(Self { numbers, source, newest, date, checked })
    }

    pub(crate) fn render(&self) -> String {
        let Numbers { version: [a, b, c], simulation, level, protocols: [p, q] } = self.numbers;
        let mut text = format!("; The OpenSmash version SSC goes by. You can change version, simulation and level.\n\
            version={a}.{b}.{c}\nsimulation={simulation}\nlevel={level}\nprotocols={p}/{q}\n");
        if self.source != Source::Hand { text += &format!("source={} {}\n", self.source.class(), self.numbers); }
        if let Some(newest) = &self.newest { text += &format!("newest={newest}\n"); }
        if !self.date.is_empty() { text += &format!("date={}\n", self.date); }
        if let Some(checked) = self.checked { text += &format!("checked={checked}\n"); }
        text
    }

    /// Sends these numbers from now on, or the built-in ones, and gives the events.log line. A newer
    /// SSC may follow what an older one had to leave.
    pub(crate) fn adopt(&self) -> String {
        let newest = self.newest.as_ref().map(|newest| (newest, Source::GitHub));
        let (used, source, level) = newest.into_iter().chain([(&self.numbers, self.source)])
            .find_map(|(numbers, source)| follow(numbers).ok().map(|level| (numbers, source, level)))
            .unwrap_or((&BUILT, Source::BuiltIn, BUILT.level));
        numbers::set_level(level);
        let [a, b, c] = used.version;
        let mut line = format!("opensmash numbers version={a}.{b}.{c} simulation={SIMULATION} level={level} source={}", source.class());
        let left = self.newest.as_ref().unwrap_or(&self.numbers);
        if let Err(kept) = follow(left) { line += &format!(" not_followed={left} why={}", kept.class()); }
        line
    }
}

/// The file in SSC's folder. False beside it: a file is there but cannot be used, and is left as it
/// is until an answer replaces it.
pub(crate) fn load(root: &Path) -> (Report, bool) {
    let path = root.join(FILE);
    // The Switch reports a missing read-only open as `Other`: absence is asked first.
    if let Ok(false) = path.try_exists() { return (Report::BUILT_IN, true); }
    let mut bytes = Vec::new();
    let read = fs::File::open(path).and_then(|file| file.take(FILE_LIMIT as u64 + 1).read_to_end(&mut bytes));
    match read.ok().and_then(|_| Report::parse(&bytes)) {
        Some(report) => (report, true),
        None => (Report::BUILT_IN, false),
    }
}

pub(crate) fn save(root: &Path, report: &Report) -> io::Result<()> {
    use crate::https::store::{remove, reserve, sync_directory};
    let (text, staged, live) = (report.render(), root.join(STAGED), root.join(FILE));
    fs::create_dir_all(root)?;
    remove(&staged)?;
    let mut file = reserve(&staged, text.len())?;
    file.write_all(text.as_bytes())?;
    file.sync_all()?;
    drop(file);
    // Without the file the built-in numbers are used, so a stop between the two steps does no harm.
    if live.try_exists()? { remove(&live)?; }
    fs::rename(&staged, &live)?;
    sync_directory(root)
}

fn invalid() -> io::Error { io::ErrorKind::InvalidData.into() }

/// The tag of an answer that is a published release and no test version.
fn latest(answer: &Response) -> Option<[u16; 3]> {
    if answer.status != 200 || !answer.json_content { return None; }
    let field = |key| json::field(answer.body.bytes(), key).ok().flatten();
    if field("draft")? != "false" || field("prerelease")? != "false" { return None; }
    let tag = json::string(field("tag_name")?.as_bytes()).ok()?;
    version(std::str::from_utf8(tag.bytes()).ok()?.strip_prefix('v')?)
}

/// The one `#define name <number>` of a C source.
fn define<T: std::str::FromStr>(answer: &Response, name: &str) -> Option<T> {
    if answer.status != 200 { return None; }
    let mut values = std::str::from_utf8(answer.body.bytes()).ok()?.lines().filter_map(|line| {
        let mut words = line.trim_start().strip_prefix("#define")?.split_ascii_whitespace();
        (words.next() == Some(name)).then(|| words.next().unwrap_or(""))
    });
    let value = values.next()?;
    if values.next().is_some() { return None; }
    number(value.strip_suffix(['u', 'U']).unwrap_or(value))
}

/// One check, three requests at most. `get` sends one request to a host and reads its answer. None:
/// nothing newer than `held`. An error, or an answer that is not as expected, changes nothing.
pub(crate) fn check(held: &Report, day: &str, mut get: impl FnMut(&'static CStr, &Scratch) -> io::Result<Response>) -> io::Result<Option<Report>> {
    let mut ask = |host: &'static CStr, target: &str| {
        let name = host.to_str().map_err(|_| invalid())?;
        get(host, &https::plain_request(name, target)?)
    };
    let version = latest(&ask(API, LATEST)?).ok_or_else(invalid)?;
    if version < held.numbers.version.max(BUILT.version) { return Ok(None); }
    let known = held.newest.as_ref().or((held.source == Source::GitHub).then_some(&held.numbers));
    if known.is_some_and(|known| known.version == version) { return Ok(None); }
    let [a, b, c] = version;
    let simulation = ask(RAW, &format!("{SOURCE}/v{a}.{b}.{c}/runtime/sim_version.h"))?;
    let net = ask(RAW, &format!("{SOURCE}/v{a}.{b}.{c}/runtime/net.h"))?;
    let found = (|| Some(Numbers {
        version,
        simulation: define(&simulation, "SIM_VERSION")?,
        level: define(&net, "NET_CLIENT_LEVEL")?,
        protocols: [define(&net, "NET_PROTOCOL")?, define(&net, "NET_PROTOCOL_V3")?],
    }))().ok_or_else(invalid)?;
    let mut report = Report { date: day.to_owned(), newest: None, ..held.clone() };
    if follow(&found).is_ok() { (report.numbers, report.source) = (found, Source::GitHub); } else { report.newest = Some(found); }
    Ok(Some(report))
}

/// The day of a Unix time, `2026-12-31` (UTC).
pub(crate) fn day(unix: i64) -> String {
    // Days from 0000-03-01, in 400-year eras (Howard Hinnant's `civil_from_days`).
    let days = unix.div_euclid(86_400) + 719_468;
    let (era, doe) = (days.div_euclid(146_097), days.rem_euclid(146_097));
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    format!("{:04}-{month:02}-{:02}", yoe + era * 400 + i64::from(month <= 2), doy - (153 * mp + 2) / 5 + 1)
}

/// `[opensmash] version_check = off` in the `config.ini` of SSC's folder.
pub(crate) fn switched_off(root: &Path) -> bool {
    use crate::https::pando::presence::{ini_value, read_ini};
    read_ini(root).is_some_and(|ini| ini_value(&ini, "opensmash", "version_check").is_some_and(|value| value.eq_ignore_ascii_case("off")))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Stage {
    Idle,
    /// The lobby refused this level: look for a newer one.
    Asked(u16),
    Running(Option<u16>),
    /// Whether the level is higher now than the refused one.
    Done(bool),
}

/// When a check is due, and what became of the one a refusal asked for.
pub(crate) struct Turn {
    /// The last check on the monotonic clock in ms. Negative: before this start.
    tried: Option<i64>,
    stage: Stage,
    /// The refused entry was Online's, not a Local Wireless lobby's.
    online: bool,
}

impl Turn {
    pub(crate) const fn new() -> Self { Self { tried: None, stage: Stage::Idle, online: false } }

    /// The last check of an earlier start. A time in the future (the console's clock was set back)
    /// or an unreadable clock counts as none.
    pub(crate) fn resume(&mut self, checked: Option<i64>, unix: Option<i64>, now_ms: i64) {
        self.tried = checked.zip(unix).map(|(checked, unix)| unix - checked).filter(|age| *age >= 0)
            .map(|age| now_ms.saturating_sub(age.saturating_mul(1000)));
    }

    /// The lobby said "Update required" to `level`.
    pub(crate) fn refused(&mut self, level: u16, online: bool) { (self.stage, self.online) = (Stage::Asked(level), online); }

    /// The job to start now, if any, and whether it may ask GitHub. `admitted`: on OpenSmash, at the
    /// main menu. After a refusal the file is read again in any case.
    pub(crate) fn next(&mut self, now_ms: i64, admitted: bool) -> Option<bool> {
        let due = |after| self.tried.is_none_or(|tried| now_ms.saturating_sub(tried) >= after);
        let (stage, ask) = match self.stage {
            Stage::Asked(level) => (Stage::Running(Some(level)), due(REFUSED_MS)),
            Stage::Idle | Stage::Done(_) if admitted && due(DAILY_MS) => (Stage::Running(None), true),
            _ => return None,
        };
        self.stage = stage;
        if ask { self.tried = Some(now_ms); }
        Some(ask)
    }

    /// The job has ended, or could not be started.
    pub(crate) fn finished(&mut self, level: u16) {
        self.stage = match self.stage {
            Stage::Running(Some(refused)) => Stage::Done(level > refused),
            // The refusal came while an ordinary check ran: its own turn is next.
            asked @ Stage::Asked(_) => asked,
            _ => Stage::Idle,
        };
    }

    /// For the entry that was refused: None while the check runs, then once whether to try again.
    pub(crate) fn answer(&mut self, online: bool) -> Option<bool> {
        if self.online != online { return Some(false); }
        match self.stage {
            Stage::Asked(_) | Stage::Running(Some(_)) => None,
            Stage::Done(again) => { self.stage = Stage::Idle; Some(again) }
            Stage::Idle | Stage::Running(None) => Some(false),
        }
    }
}

#[cfg(test)]
mod tests;
