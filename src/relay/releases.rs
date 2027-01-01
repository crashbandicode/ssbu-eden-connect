//! OpenSmash's newest numbers, read from its public releases and kept in a small file on the card.
//!
//! The newest release's tag comes from GitHub's API or, when that refuses, from the page
//! `releases/latest`, which leads to it: the way OpenSmash's own launcher goes. The numbers come from
//! the two source files that define them, at that tag, read once for each tag. The main branch is not asked: it can be ahead of the release (from
//! 2026-12-24 to 2026-12-30 it was). Plain requests, no account data.
//!
//! Plugin threads only.
use super::numbers::{self, BUILT_LEVEL, SIMULATION};
use crate::https::{self, json, Response, Scratch};
use std::{ffi::CStr, fmt, fs, io::{self, Read, Write}, path::Path};

pub(crate) const API: &CStr = c"api.github.com";
/// GitHub's own pages.
pub(crate) const SITE: &CStr = c"github.com";
pub(crate) const RAW: &CStr = c"raw.githubusercontent.com";
const LATEST: &str = "/repos/OpenSmash-Ultimate/OpenSmash-Ultimate/releases/latest";
const PAGE: &str = "/OpenSmash-Ultimate/OpenSmash-Ultimate/releases/latest";
/// Where `PAGE` leads, before the tag.
const TAGGED: &str = "https://github.com/OpenSmash-Ultimate/OpenSmash-Ultimate/releases/tag/";
const SOURCE: &str = "/OpenSmash-Ultimate/OpenSmash-Ultimate";

pub(crate) const FILE: &str = "opensmash-version.txt";
const STAGED: &str = "opensmash-version.tmp";
const FILE_LIMIT: usize = 1024;
/// OpenSmash raises its level by one at a time. Anything past this is not a level.
const LEVEL_TOP: u16 = 99;

/// One check in this many minutes, unless the file says otherwise (operator, 2026-12-31).
const CHECK_MINUTES: u16 = 120;
/// What the file may say. GitHub's API answers 60 requests an hour for one address. For never there is
/// `version_check = off`.
const CHECK_RANGE: (u32, u32) = (15, 24 * 60);
/// After "Update required": one check in this time, whenever the last ordinary one was.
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

/// The simulation number and the level to send for a reported version. Only inside the line this
/// build was made for, and only with its message forms. A higher simulation number says that fights
/// may be computed in another way, which SSC was not tested with: the player is told once
/// (`service_notice::Untested`) and can switch it off (`simulation_too`). Then, and with other message
/// forms, SSC keeps its own numbers, and the lobby's "Update required" is true.
pub(crate) fn follow(reported: &Numbers, simulation_too: bool) -> Result<(u32, u16), Kept> {
    if reported.version[..2] != BUILT.version[..2] { return Err(Kept::Line); }
    if reported.version < BUILT.version { return Err(Kept::Older); }
    if reported.protocols != BUILT.protocols { return Err(Kept::Protocol); }
    let higher = simulation_too && reported.simulation > BUILT.simulation;
    if reported.simulation != BUILT.simulation && !higher { return Err(Kept::Simulation); }
    if !(BUILT.level..=LEVEL_TOP).contains(&reported.level) { return Err(Kept::Level); }
    Ok((reported.simulation, reported.level))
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
    /// The time between two checks, in minutes.
    pub(crate) check_minutes: u16,
    /// The last check in Unix seconds, whatever became of it.
    pub(crate) checked: Option<i64>,
    /// The last one that "Update required" asked for.
    pub(crate) refused: Option<i64>,
    /// The last simulation number the player was told about. 0: none.
    pub(crate) told: u32,
    /// GitHub's mark of the API answer that named the newest version held here, or empty.
    pub(crate) etag: String,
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
        Self { numbers: BUILT, source: Source::BuiltIn, newest: None, date: String::new(), check_minutes: CHECK_MINUTES,
               checked: None, refused: None, told: 0, etag: String::new() };

    /// `key=value` lines. `version`, `simulation` and `level` are needed and enough, so a player can
    /// write the file by hand. None for anything damaged.
    pub(crate) fn parse(bytes: &[u8]) -> Option<Self> {
        const KEYS: [&str; 12] = ["version", "simulation", "level", "protocols", "source", "newest", "date",
            "check_minutes", "checked", "update_required", "told", "etag"];
        if bytes.len() > FILE_LIMIT { return None; }
        let text = std::str::from_utf8(bytes).ok()?;
        let mut found = [None; KEYS.len()];
        for line in text.strip_prefix('\u{feff}').unwrap_or(text).lines().map(str::trim) {
            if line.is_empty() || line.starts_with([';', '#']) { continue; }
            let (key, value) = line.split_once('=')?;
            let at = KEYS.iter().position(|name| key.trim().eq_ignore_ascii_case(name))?;
            if found[at].replace(value.trim()).is_some() { return None; }
        }
        let [v, simulation, level, protocols, source, newest, date, minutes, checked, refused, told, mark] = found;
        let protocols = match protocols {
            None => BUILT.protocols,
            Some(text) => { let (p, q) = text.split_once('/')?; [number(p)?, number(q)?] }
        };
        let numbers = Numbers { version: version(v?)?, simulation: number(simulation?)?, level: number(level?)?, protocols };
        // The source names the numbers it gave: after an edit by hand the file is the player's.
        let source = [Source::GitHub, Source::BuiltIn].into_iter()
            .find(|from| source == Some(&format!("{} {numbers}", from.class()))).unwrap_or(Source::Hand);
        let newest = match newest { None => None, Some(text) => Some(Numbers::parse(text)?) };
        let time = |text: Option<&str>| match text {
            None => Some(None),
            Some(text) => text.parse::<i64>().ok().filter(|at| *at >= 0).map(Some),
        };
        let (checked, refused) = (time(checked)?, time(refused)?);
        let check_minutes = match minutes {
            None => CHECK_MINUTES,
            Some(text) => number::<u32>(text)?.clamp(CHECK_RANGE.0, CHECK_RANGE.1) as u16,
        };
        let told = match told { None => 0, Some(text) => number(text)? };
        let etag = mark.and_then(etag).unwrap_or("").to_owned();
        let date = date.filter(|d| d.len() <= 16 && d.bytes().all(|b| b.is_ascii_digit() || b == b'-')).unwrap_or("").to_owned();
        Some(Self { numbers, source, newest, date, check_minutes, checked, refused, told, etag })
    }

    pub(crate) fn render(&self) -> String {
        let Numbers { version: [a, b, c], simulation, level, protocols: [p, q] } = self.numbers;
        let mut text = format!("; The OpenSmash version SSC goes by. You can change version, simulation and level.\n\
            ; SSC looks for a newer one every check_minutes: {} to {}.\n\
            version={a}.{b}.{c}\nsimulation={simulation}\nlevel={level}\nprotocols={p}/{q}\n", CHECK_RANGE.0, CHECK_RANGE.1);
        if self.source != Source::Hand { text += &format!("source={} {}\n", self.source.class(), self.numbers); }
        if let Some(newest) = &self.newest { text += &format!("newest={newest}\n"); }
        if !self.date.is_empty() { text += &format!("date={}\n", self.date); }
        text += &format!("check_minutes={}\n", self.check_minutes);
        if let Some(checked) = self.checked { text += &format!("checked={checked}\n"); }
        if let Some(refused) = self.refused { text += &format!("update_required={refused}\n"); }
        if self.told != 0 { text += &format!("told={}\n", self.told); }
        if !self.etag.is_empty() { text += &format!("etag={}\n", self.etag); }
        text
    }

    /// Sends these numbers from now on, or the built-in ones, and gives the events.log line. A newer
    /// SSC may follow what an older one had to leave. `simulation_too`: `follows_simulation`.
    pub(crate) fn adopt(&self, simulation_too: bool) -> String {
        let newest = self.newest.as_ref().map(|newest| (newest, Source::GitHub));
        let (used, source, (simulation, level)) = newest.into_iter().chain([(&self.numbers, self.source)])
            .find_map(|(numbers, source)| follow(numbers, simulation_too).ok().map(|sent| (numbers, source, sent)))
            .unwrap_or((&BUILT, Source::BuiltIn, (BUILT.simulation, BUILT.level)));
        numbers::set(simulation, level);
        let [a, b, c] = used.version;
        let from = if simulation == BUILT.simulation { Source::BuiltIn } else { source };
        let mut line = format!("opensmash numbers version={a}.{b}.{c} simulation={simulation} level={level} source={} \
            simulation_source={} follow_simulation={}", source.class(), from.class(), if simulation_too { "on" } else { "off" });
        let left = self.newest.as_ref().unwrap_or(&self.numbers);
        if let Err(kept) = follow(left, simulation_too) { line += &format!(" not_followed={left} why={}", kept.class()); }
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

/// An answer with the two headers a check goes by.
pub(crate) struct Answer {
    response: Response,
    etag: Option<String>,
    location: Option<String>,
}

pub(crate) fn read(stream: impl Read) -> io::Result<Answer> {
    let mut found = [Vec::new(), Vec::new()];
    let response = https::response_with(stream, &mut |name, value| {
        let wanted = [&b"ETag"[..], b"Location"];
        if let Some(at) = wanted.iter().position(|wanted| name.eq_ignore_ascii_case(wanted)) {
            found[at].push(String::from_utf8_lossy(value).into_owned());
        }
    })?;
    // Two of one kind say nothing.
    let [etag, location] = found.map(|mut all| all.pop().filter(|_| all.is_empty()));
    Ok(Answer { response, etag, location })
}

/// An entity tag as HTTP writes it. It goes back to GitHub in a header, also from the file.
fn etag(text: &str) -> Option<&str> {
    let inner = text.strip_prefix("W/").unwrap_or(text).strip_prefix('"')?.strip_suffix('"')?;
    (!inner.is_empty() && text.len() <= 128 && inner.bytes().all(|b| b.is_ascii_graphic() && b != b'"')).then_some(text)
}

/// The tag that `PAGE` leads to. The address is read, never asked.
fn led_to(answer: &Answer) -> Option<[u16; 3]> {
    if !(300..400).contains(&answer.response.status) { return None; }
    version(answer.location.as_deref()?.strip_prefix(TAGGED)?.strip_prefix('v')?)
}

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

/// One check, four requests at most. `get` sends one request to a host and reads its answer. Whether
/// `held` has newer numbers now. An error, or an answer that is not as expected, changes nothing.
pub(crate) fn check(held: &mut Report, day: &str, mut get: impl FnMut(&'static CStr, &Scratch) -> io::Result<Answer>) -> io::Result<bool> {
    let mut ask = |host: &'static CStr, target: &str, mark: Option<&str>| {
        let name = host.to_str().map_err(|_| invalid())?;
        let plain = https::plain_request(name, target)?;
        let Some(mark) = mark else { return get(host, &plain) };
        let head = plain.bytes().strip_suffix(b"\r\n").ok_or_else(invalid)?;
        get(host, &Scratch::concat(&[head, b"If-None-Match: ", mark.as_bytes(), b"\r\n\r\n"]))
    };
    let known = held.newest.as_ref().or((held.source == Source::GitHub).then_some(&held.numbers)).map(|known| known.version);
    // "Not changed" says something only while the numbers of that answer are here.
    let mark = known.and(etag(&held.etag));
    let answer = ask(API, LATEST, mark)?;
    let (version, mark) = match answer.response.status {
        304 if mark.is_some() => return Ok(false),
        200 => (latest(&answer.response), answer.etag.as_deref().and_then(etag)),
        // Refused, for example over the hourly limit of the player's address.
        _ => (led_to(&ask(SITE, PAGE, None)?), None),
    };
    let version = version.ok_or_else(invalid)?;
    if version < held.numbers.version.max(BUILT.version) { return Ok(false); }
    if known == Some(version) {
        // The same release. The answer also has its download counts, so the mark moves on.
        if let Some(mark) = mark { held.etag = mark.to_owned(); }
        return Ok(false);
    }
    let [a, b, c] = version;
    let simulation = ask(RAW, &format!("{SOURCE}/v{a}.{b}.{c}/runtime/sim_version.h"), None)?.response;
    let net = ask(RAW, &format!("{SOURCE}/v{a}.{b}.{c}/runtime/net.h"), None)?.response;
    let found = (|| Some(Numbers {
        version,
        simulation: define(&simulation, "SIM_VERSION")?,
        level: define(&net, "NET_CLIENT_LEVEL")?,
        protocols: [define(&net, "NET_PROTOCOL")?, define(&net, "NET_PROTOCOL_V3")?],
    }))().ok_or_else(invalid)?;
    (held.date, held.newest, held.etag) = (day.to_owned(), None, mark.unwrap_or("").to_owned());
    // By the strict rule, whatever the player chose: these are the numbers to go back to.
    if follow(&found, false).is_ok() { (held.numbers, held.source) = (found, Source::GitHub); } else { held.newest = Some(found); }
    Ok(true)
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

/// Whether the `[opensmash]` part of `config.ini` in SSC's folder has this value for the key.
fn set_to(root: &Path, key: &str, wanted: &str) -> bool {
    use crate::https::pando::presence::{ini_value, read_ini};
    read_ini(root).is_some_and(|ini| ini_value(&ini, "opensmash", key).is_some_and(|value| value.eq_ignore_ascii_case(wanted)))
}

/// `version_check = off`.
pub(crate) fn switched_off(root: &Path) -> bool { set_to(root, "version_check", "off") }

/// Not `follow_simulation = off` (on by default: operator, 2026-12-31).
pub(crate) fn follows_simulation(root: &Path) -> bool { !set_to(root, "follow_simulation", "off") }

/// What a job has to do.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Look {
    /// Read the file again.
    File,
    /// Ask GitHub too.
    Newest,
    /// The same, because of "Update required".
    Refused,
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
    /// The same for the last one that "Update required" asked for.
    refused: Option<i64>,
    every_ms: i64,
    stage: Stage,
    /// The refused entry was Online's, not a Local Wireless lobby's.
    online: bool,
}

impl Turn {
    pub(crate) const fn new() -> Self {
        Self { tried: None, refused: None, every_ms: CHECK_MINUTES as i64 * 60_000, stage: Stage::Idle, online: false }
    }

    /// The last checks of an earlier start. A time in the future (the console's clock was set back)
    /// or an unreadable clock counts as none.
    pub(crate) fn resume(&mut self, report: &Report, unix: Option<i64>, now_ms: i64) {
        let at = |checked: Option<i64>| checked.zip(unix).map(|(checked, unix)| unix - checked).filter(|age| *age >= 0)
            .map(|age| now_ms.saturating_sub(age.saturating_mul(1000)));
        (self.tried, self.refused) = (at(report.checked), at(report.refused));
        self.every(report.check_minutes);
    }

    /// The file has to be written for another reason (`Untested::save`): a job that only does that, when
    /// nothing else waits.
    pub(crate) fn rewrite(&mut self) -> Option<Look> {
        if self.stage != Stage::Idle { return None; }
        self.stage = Stage::Running(None);
        Some(Look::File)
    }

    /// The time between two checks, as the file has it.
    pub(crate) fn every(&mut self, minutes: u16) { self.every_ms = i64::from(minutes) * 60_000; }

    /// The lobby said "Update required" to `level`.
    pub(crate) fn refused(&mut self, level: u16, online: bool) { (self.stage, self.online) = (Stage::Asked(level), online); }

    /// The job to start now, if any. `admitted`: on OpenSmash, at the main menu. After a refusal the
    /// file is read again in any case.
    pub(crate) fn next(&mut self, now_ms: i64, admitted: bool) -> Option<Look> {
        let due = |last: Option<i64>, after| last.is_none_or(|last| now_ms.saturating_sub(last) >= after);
        let (stage, look) = match self.stage {
            Stage::Asked(level) => (Stage::Running(Some(level)), if due(self.refused, REFUSED_MS) { Look::Refused } else { Look::File }),
            Stage::Idle | Stage::Done(_) if admitted && due(self.tried, self.every_ms) => (Stage::Running(None), Look::Newest),
            _ => return None,
        };
        self.stage = stage;
        if look != Look::File { self.tried = Some(now_ms); }
        if look == Look::Refused { self.refused = Some(now_ms); }
        Some(look)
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
