//! Read-only `ssc.mode/1` state for the optional ssbu-hw-bridge registry: the
//! Main Menu Online banner exactly as the UI pass last painted it. On Nintendo
//! the pass paints nothing and hides the pane: the mode is reported with an
//! empty label. A relay service's banner alternates with the relay's counts;
//! the label is whichever text is on screen. Nothing here reads game memory,
//! takes a lock or allocates.
use core::{
    fmt::Write,
    sync::atomic::{AtomicU64, Ordering},
};

use crate::{
    dashboard_layout::{count_text, pando_card_text, BannerMode, BANNER_BYTES},
    net_state::{AutoRegion, Online, PandoCounts, Turn},
    relay::quickplay::service::{
        switching::Cause,
        BUILT_IN_ROWS, FILE_ROWS, SERVICES,
    },
};

pub const NAME: &[u8] = b"ssc.mode";
pub const SCHEMA_ID: u32 = 16;
pub const VERSION: u32 = 1;
/// A painted banner older than this is no longer an observation.
pub const MAX_AGE_MS: u64 = 300;
/// The worker republishes at most this often.
pub const INTERVAL_MS: u64 = 100;
pub const MAX_PAYLOAD: usize = 512;

/// One service table row as the UI pass reads it: what it paints, its token, and
/// whether the row can be selected (a file row defined NSO-style never is).
#[derive(Clone, Copy)]
struct Row {
    banner: &'static str,
    token: &'static str,
    selectable: bool,
}

const ROWS: usize = SERVICES.len();

/// The table as it reads now. The boot table is written once, so a row never changes.
fn live_rows() -> [Row; ROWS] {
    core::array::from_fn(|index| {
        let id = SERVICES[index].id;
        Row { banner: id.banner(), token: id.token(), selectable: !id.is_nso_file_row() }
    })
}

/// The banner text the UI pass shows on the Online card.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Shown {
    Nintendo,
    /// Index into `SERVICES`.
    Private(u8),
    Pending,
    Refused,
    RestartForSwitch,
    RecoveryClosed,
    /// A switch or open that failed, named by its cause: the byte is `Cause::pack`
    /// (the cause in the low five bits, the file row plus one in the high three).
    Failed(u8),
}

impl Shown {
    pub fn code(self) -> u16 {
        match self {
            Self::Nintendo => 1,
            Self::Pending => 2,
            Self::Refused => 3,
            Self::RestartForSwitch => 4,
            Self::RecoveryClosed => 5,
            Self::Private(index) => 0x10 | u16::from(index & 0x0f),
            Self::Failed(byte) => 0x100 | u16::from(byte),
        }
    }

    pub fn from_code(code: u16) -> Option<Self> {
        Some(match code {
            1 => Self::Nintendo,
            2 => Self::Pending,
            3 => Self::Refused,
            4 => Self::RestartForSwitch,
            5 => Self::RecoveryClosed,
            0x10..=0x1f if usize::from(code & 0x0f) < SERVICES.len() => Self::Private((code & 0x0f) as u8),
            0x100..=0x1ff => {
                let byte = (code & 0xff) as u8;
                match Cause::unpack(byte) {
                    (Some(_), row) if row.is_none_or(|row| row < FILE_ROWS) => Self::Failed(byte),
                    _ => return None,
                }
            }
            _ => return None,
        })
    }

    /// What the UI pass paints for `mode`. A banner that cannot be traced to one
    /// table row or one cause is not reported.
    pub fn from_banner(mode: &BannerMode) -> Option<Self> {
        Self::from_banner_in(&live_rows(), mode)
    }

    fn from_banner_in(rows: &[Row], mode: &BannerMode) -> Option<Self> {
        Some(match mode {
            BannerMode::Nintendo => Self::Nintendo,
            BannerMode::Private(label) => {
                // A text two selectable rows share says nothing about which one is shown.
                let mut found = None;
                for (index, row) in rows.iter().enumerate() {
                    if row.selectable && row.banner == *label {
                        if found.is_some() { return None; }
                        found = Some(index);
                    }
                }
                Self::Private(u8::try_from(found?).ok()?)
            }
            BannerMode::Pending => Self::Pending,
            BannerMode::Refused => Self::Refused,
            BannerMode::Cause(label) => {
                let cause = Cause::ALL.into_iter().find(|cause| cause.label() == *label)?;
                Self::Failed(cause.pack(None))
            }
            BannerMode::Named { before, name, after } => {
                let cause = Cause::ALL.into_iter().find(|cause| cause.around_name() == Some((*before, *after)))?;
                let row = rows.get(BUILT_IN_ROWS..)?.iter().position(|row| row.token == *name)?;
                Self::Failed(cause.pack(Some(row)))
            }
            BannerMode::RestartForSwitch => Self::RestartForSwitch,
            BannerMode::RecoveryClosed => Self::RecoveryClosed,
        })
    }

    fn banner(self, rows: &[Row]) -> BannerMode {
        match self {
            Self::Nintendo => BannerMode::Nintendo,
            Self::Private(index) => rows.get(usize::from(index)).map_or(BannerMode::Refused, |row| BannerMode::Private(row.banner)),
            Self::Pending => BannerMode::Pending,
            Self::Refused => BannerMode::Refused,
            Self::RestartForSwitch => BannerMode::RestartForSwitch,
            Self::RecoveryClosed => BannerMode::RecoveryClosed,
            Self::Failed(byte) => match Cause::unpack(byte) {
                (Some(cause), row) => {
                    let name = row.and_then(|row| rows.get(BUILT_IN_ROWS + row)).map(|row| row.token);
                    cause.banner(name)
                }
                (None, _) => BannerMode::Refused,
            },
        }
    }

    fn mode(self) -> &'static str {
        match self {
            Self::Nintendo => "nintendo",
            Self::Private(_) => "private",
            Self::Pending => "pending",
            Self::Refused | Self::Failed(_) => "switch_failed",
            Self::RestartForSwitch => "restart",
            Self::RecoveryClosed => "recovery_closed",
        }
    }

    fn service(self, rows: &[Row]) -> &'static str {
        match self {
            Self::Nintendo => rows.first().map_or("none", |row| row.token),
            Self::Private(index) => rows.get(usize::from(index)).map_or("none", |row| row.token),
            _ => "none",
        }
    }

    /// The text the UI pass paints for this mode, built the way the painter builds it.
    fn text<'a>(self, rows: &[Row], buffer: &'a mut [u8; BANNER_BYTES]) -> &'a str {
        self.banner(rows).text(buffer)
    }
}

/// A label with the bytes the quoted field cannot carry shown as `?`. File-row
/// banners may hold a quote or a backslash.
struct Quoted<'a>(&'a str);

impl core::fmt::Display for Quoted<'_> {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        for ch in self.0.chars() {
            f.write_char(if matches!(ch, '"' | '\\') || ch.is_control() { '?' } else { ch })?;
        }
        Ok(())
    }
}

const CODE_BITS: u32 = 16;
const CODE_MASK: u64 = (1 << CODE_BITS) - 1;
/// In a recorded text without the relay's presence bit: Pando's counts were painted, and with
/// the second bit their split (Eden in bits 15–29, Switch in 0–14), else the total in 0–14.
const PANDO_TEXT: u64 = 1 << 31;
const PANDO_SPLIT_TEXT: u64 = 1 << 30;

/// One painted observation: a paint sequence number and its millisecond time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Painted {
    pub sequence: u64,
    pub at_ms: u64,
    pub shown: Shown,
    /// The relay's counts, when they were the text painted in place of the service's banner.
    pub count: Option<Online>,
    /// The region Auto chose, when it was the text painted.
    pub auto: Option<AutoRegion>,
    /// Pando's counts, when they were the text painted: the total, or with `true` the split.
    pub pando: Option<(crate::net_state::PandoCounts, bool)>,
}

/// Written by the UI pass, read by the worker: three atomics, no lock.
/// `word` is the observation sequence (high 48 bits) and the mode code (low 16);
/// the sequence advances only when the painted mode changes.
pub struct Recorder {
    word: AtomicU64,
    // Keep the mode alongside its time so a reader can reject a mixed paint.
    stamped_mode: AtomicU64,
    // Low 31 bits of stamped_mode, presence bit, seats and rooms; without the
    // presence bit the low byte is the painted region's code.
    count: AtomicU64,
}

impl Recorder {
    pub const fn new() -> Self {
        Self { word: AtomicU64::new(0), stamped_mode: AtomicU64::new(0), count: AtomicU64::new(0) }
    }

    /// A banner whose label is not a known service is not an observation, so it goes stale.
    #[cfg(test)]
    pub fn record(&self, shown: Option<Shown>, now_ms: u64) {
        self.record_text(shown, now_ms, Turn::Label);
    }

    /// `turn` tells what was painted in place of the service's banner, if anything.
    pub fn record_text(&self, shown: Option<Shown>, now_ms: u64, turn: Turn) {
        let Some(shown) = shown else { return };
        let code = u64::from(shown.code());
        let word = self.word.load(Ordering::Relaxed);
        let stamp = (now_ms << CODE_BITS) | code;
        let text = match turn {
            Turn::Label => 0,
            Turn::Region(region) => u64::from(region.code()),
            Turn::Count(c) => 1 << 32 | u64::from(c.seats) << 16 | u64::from(c.rooms),
            // Bit 32 clear: bit 31 marks Pando's text, bit 30 its split, then 15-bit counts.
            Turn::Pando(c, split) => match c.split.filter(|_| split) {
                Some((eden, switch)) => PANDO_TEXT | PANDO_SPLIT_TEXT | u64::from(eden & 0x7fff) << 15 | u64::from(switch & 0x7fff),
                None => PANDO_TEXT | u64::from(c.total & 0x7fff),
            },
        };
        self.count.store((stamp << 33) | text, Ordering::Release);
        self.stamped_mode.store(stamp, Ordering::Release);
        if word == 0 || word & CODE_MASK != code {
            self.word.store((((word >> CODE_BITS) + 1) << CODE_BITS) | code, Ordering::Release);
        }
    }

    /// A mode change in flight is skipped until the next worker turn.
    pub fn read(&self) -> Result<Option<Painted>, ()> {
        let word = self.word.load(Ordering::Acquire);
        let stamp = self.stamped_mode.load(Ordering::Acquire);
        let count = self.count.load(Ordering::Acquire);
        if word & CODE_MASK != stamp & CODE_MASK || count >> 33 != stamp & (u64::MAX >> 33)
            || self.word.load(Ordering::Acquire) != word {
            return Err(());
        }
        let counted = count & (1 << 32) != 0;
        Ok(Shown::from_code((word & CODE_MASK) as u16).map(|shown| Painted {
            sequence: word >> CODE_BITS, at_ms: stamp >> CODE_BITS, shown,
            // Only a service's own banner alternates with the counts and the region.
            count: (counted && matches!(shown, Shown::Private(_)))
                .then_some(Online { seats: (count >> 16) as u16, rooms: count as u16 }),
            auto: AutoRegion::from_code(count as u8)
                .filter(|_| !counted && count & PANDO_TEXT == 0 && matches!(shown, Shown::Private(_))),
            pando: (!counted && count & PANDO_TEXT != 0 && matches!(shown, Shown::Private(_))).then(|| {
                let (eden, switch) = (((count >> 15) & 0x7fff) as u16, (count & 0x7fff) as u16);
                if count & PANDO_SPLIT_TEXT != 0 {
                    (PandoCounts { total: eden + switch, split: Some((eden, switch)) }, true)
                } else {
                    (PandoCounts { total: switch, split: None }, false)
                }
            }),
        }))
    }
}

impl Default for Recorder {
    fn default() -> Self { Self::new() }
}

/// `observation.active` holds only while the newest paint is fresh.
pub fn active(painted: Option<Painted>, now_ms: u64) -> bool {
    painted.is_some_and(|p| now_ms.checked_sub(p.at_ms).is_some_and(|age| age <= MAX_AGE_MS))
}

/// A fixed output slice; a write that does not fit cuts it and every later write fails.
pub(crate) struct Buf<'a> {
    out: &'a mut [u8],
    len: usize,
    cut: bool,
}

impl<'a> Buf<'a> {
    pub(crate) fn new(out: &'a mut [u8]) -> Self {
        Self { out, len: 0, cut: false }
    }

    /// The bytes written, or None once anything was cut.
    pub(crate) fn finish(&self) -> Option<usize> {
        (!self.cut).then_some(self.len)
    }
}

impl Write for Buf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len + s.len();
        if end > self.out.len() {
            self.cut = true;
            return Err(core::fmt::Error);
        }
        self.out[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// A fresh observation from another service can straddle a route change.
/// With no fresh observation the publisher's current route alone decides.
fn visible_pick(shown: Option<Shown>, pick: Option<AutoRegion>) -> Option<AutoRegion> {
    use crate::relay::quickplay::service::ServiceId;
    match shown {
        None => pick,
        Some(Shown::Private(index)) if SERVICES.get(usize::from(index)).is_some_and(|row| row.id == ServiceId::OpenSmash) => pick,
        _ => None,
    }
}

/// The bridge's fixed prefix (`schema`, `rev`, `boot`, `ack`, `ack.result`,
/// `focus`) and then the banner fields. `boot` is the bridge's placeholder.
/// The publisher supplies a pick only on the OpenSmash route.
pub fn encode(out: &mut [u8; MAX_PAYLOAD], rev: u64, painted: Option<Painted>, now_ms: u64, pick: Option<AutoRegion>) -> Option<usize> {
    encode_in(&live_rows(), out, rev, painted, now_ms, pick)
}

fn encode_in(rows: &[Row], out: &mut [u8; MAX_PAYLOAD], rev: u64, painted: Option<Painted>, now_ms: u64, pick: Option<AutoRegion>) -> Option<usize> {
    let live = active(painted, now_ms);
    let shown = painted.filter(|_| live).map(|p| p.shown);
    let mut buf = Buf::new(out);
    let focus = shown.map_or("unknown", Shown::mode);
    let _ = writeln!(buf, "schema=ssc.mode/1\nrev={rev}\nboot=0\nack=0\nack.result=unsupported\nfocus={focus}");
    let _ = writeln!(buf, "observation={}\nobservation.active={}",
                     painted.map_or(0, |p| p.sequence), if live { "yes" } else { "no" });
    // The label is exactly the text the UI pass painted; `Quoted` keeps it inside its quotes.
    let mut text = [0; BANNER_BYTES];
    let (service, label) = match (shown, painted.and_then(|p| p.count), painted.and_then(|p| p.auto), painted.and_then(|p| p.pando)) {
        (Some(shown), Some(count), ..) => (shown.service(rows), count_text(count, &mut text)),
        (Some(shown), None, Some(region), _) => (shown.service(rows), region.banner()),
        (Some(shown), None, None, Some((counts, split))) => (shown.service(rows), pando_card_text(counts, split, &mut text)),
        (Some(shown), None, None, None) => (shown.service(rows), shown.text(rows, &mut text)),
        (None, ..) => ("unknown", ""),
    };
    let _ = writeln!(buf, "mode={focus}\nservice={service}\nlabel=\"{}\"\nregion.auto={}", Quoted(label),
                     visible_pick(shown, pick).map_or("none", AutoRegion::class));
    buf.finish()
}

/// Observation, freshness, painted counts, then the painted region and Auto's newest region.
type Published = (u64, bool, Option<Online>, [Option<AutoRegion>; 2], Option<(PandoCounts, bool)>);

/// Publish when the observation, its freshness, the painted turn or Auto's region changed,
/// at most every `INTERVAL_MS`.
#[derive(Default)]
pub struct Cadence {
    last: Option<Published>,
    next_ms: u64,
}

impl Cadence {
    pub fn due(&mut self, painted: Option<Painted>, now_ms: u64, pick: Option<AutoRegion>) -> bool {
        let state = Self::state(painted, now_ms, pick);
        if now_ms < self.next_ms || self.last == Some(state) {
            return false;
        }
        self.next_ms = now_ms + INTERVAL_MS;
        true
    }

    /// Only a successful publish settles the state; a dropped one retries next time.
    pub fn published(&mut self, painted: Option<Painted>, now_ms: u64, pick: Option<AutoRegion>) {
        self.last = Some(Self::state(painted, now_ms, pick));
    }

    fn state(painted: Option<Painted>, now_ms: u64, pick: Option<AutoRegion>) -> Published {
        let live = active(painted, now_ms);
        let shown = painted.filter(|_| live).map(|p| p.shown);
        (painted.map_or(0, |p| p.sequence), live, painted.and_then(|p| p.count),
         [painted.and_then(|p| p.auto), visible_pick(shown, pick)], painted.and_then(|p| p.pando))
    }
}

/// One lookup a second, for the first 30 seconds of the worker.
#[derive(Default)]
pub struct Discovery {
    next_ms: Option<u64>,
    start_ms: u64,
    finished: bool,
}

impl Discovery {
    pub fn due(&mut self, now_ms: u64) -> bool {
        let next = *self.next_ms.get_or_insert_with(|| { self.start_ms = now_ms; now_ms });
        if now_ms.saturating_sub(self.start_ms) >= 30_000 {
            self.finished = true;
        }
        if self.finished || now_ms < next {
            return false;
        }
        self.next_ms = Some(now_ms + 1000);
        true
    }

    pub fn finish(&mut self) {
        self.finished = true;
    }
}

/// The bridge's exported `StateApiV1` prefix (ssbu-hw-bridge `docs/PLUGIN-STATE.md`).
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Header {
    pub magic: u32,
    pub abi: u32,
    pub size: u32,
    pub readers: u32,
    pub max_payload: u32,
    pub max_providers: u32,
}

pub type Register = extern "C" fn(*const u8, u32, u32, u32) -> i32;
pub type Publish = extern "C" fn(i32, *const u8, u32) -> i32;

#[repr(C)]
pub struct Api {
    pub header: Header,
    pub register: Option<Register>,
    pub publish: Option<Publish>,
    pub event: Option<Publish>,
}

impl Header {
    pub fn compatible(self) -> bool {
        self.magic == u32::from_le_bytes(*b"BRST")
            && self.abi == 1
            && self.size as usize >= core::mem::size_of::<Api>()
            && self.readers == 1
            && self.max_payload == 2048
            && self.max_providers == 8
    }
}

#[derive(Clone, Copy)]
pub struct Registered {
    handle: i32,
    publish: Publish,
}

pub const PUBLISHED: i32 = 0;

impl Registered {
    pub fn register(api: &Api, name: &[u8], schema_id: u32, version: u32) -> Option<Self> {
        if !api.header.compatible() || api.event.is_none() {
            return None;
        }
        let publish = api.publish?;
        let handle = api.register?(name.as_ptr(), name.len() as u32, schema_id, version);
        (handle >= 0).then_some(Self { handle, publish })
    }

    pub fn send(&self, bytes: &[u8]) -> bool {
        (self.publish)(self.handle, bytes.as_ptr(), bytes.len() as u32) == PUBLISHED
    }
}

#[cfg(test)]
mod tests;
