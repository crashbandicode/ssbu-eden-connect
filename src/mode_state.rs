//! Read-only `ssc.mode/1` state for the optional ssbu-hw-bridge registry: the
//! Main Menu Online banner exactly as the UI pass last painted it. Nothing
//! here reads game memory, takes a lock or allocates.
use core::{
    fmt::Write,
    sync::atomic::{AtomicU64, Ordering},
};

use crate::{dashboard_layout::BannerMode, relay::quickplay::service::SERVICES};

pub const NAME: &[u8] = b"ssc.mode";
pub const SCHEMA_ID: u32 = 16;
pub const VERSION: u32 = 1;
/// A painted banner older than this is no longer an observation.
pub const MAX_AGE_MS: u64 = 300;
/// The worker republishes at most this often.
pub const INTERVAL_MS: u64 = 100;
pub const MAX_PAYLOAD: usize = 512;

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
}

impl Shown {
    pub fn code(self) -> u8 {
        match self {
            Self::Nintendo => 1,
            Self::Pending => 2,
            Self::Refused => 3,
            Self::RestartForSwitch => 4,
            Self::RecoveryClosed => 5,
            Self::Private(index) => 0x10 | (index & 0x0f),
        }
    }

    pub fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::Nintendo,
            2 => Self::Pending,
            3 => Self::Refused,
            4 => Self::RestartForSwitch,
            5 => Self::RecoveryClosed,
            0x10..=0x1f if usize::from(code & 0x0f) < SERVICES.len() => Self::Private(code & 0x0f),
            _ => return None,
        })
    }

    /// What the UI pass paints for `mode`; a private label outside `SERVICES` is not reported.
    pub fn from_banner(mode: &BannerMode) -> Option<Self> {
        Some(match mode {
            BannerMode::Nintendo => Self::Nintendo,
            BannerMode::Private(label) => SERVICES.iter().position(|service| service.banner == *label)
                .and_then(|index| u8::try_from(index).ok())
                .map(Self::Private)?,
            BannerMode::Pending => Self::Pending,
            BannerMode::Refused => Self::Refused,
            BannerMode::RestartForSwitch => Self::RestartForSwitch,
            BannerMode::RecoveryClosed => Self::RecoveryClosed,
        })
    }

    fn banner(self) -> BannerMode {
        match self {
            Self::Nintendo => BannerMode::Nintendo,
            Self::Private(index) => BannerMode::Private(SERVICES[usize::from(index)].banner),
            Self::Pending => BannerMode::Pending,
            Self::Refused => BannerMode::Refused,
            Self::RestartForSwitch => BannerMode::RestartForSwitch,
            Self::RecoveryClosed => BannerMode::RecoveryClosed,
        }
    }

    fn mode(self) -> &'static str {
        match self {
            Self::Nintendo => "nintendo",
            Self::Private(_) => "private",
            Self::Pending => "pending",
            Self::Refused => "switch_failed",
            Self::RestartForSwitch => "restart",
            Self::RecoveryClosed => "recovery_closed",
        }
    }

    fn service(self) -> &'static str {
        match self {
            Self::Nintendo => SERVICES[0].token(),
            Self::Private(index) => SERVICES[usize::from(index)].token(),
            _ => "none",
        }
    }

    /// The text the UI pass paints for this mode.
    fn label(self) -> &'static str {
        self.banner().label()
    }
}

/// One painted observation: a paint sequence number and its millisecond time.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Painted {
    pub sequence: u64,
    pub at_ms: u64,
    pub shown: Shown,
}

/// Written by the UI pass, read by the worker: two atomics, no lock.
/// `word` is the observation sequence (high 56 bits) and the mode code (low 8);
/// the sequence advances only when the painted mode changes.
pub struct Recorder {
    word: AtomicU64,
    // Keep the mode alongside its time so a reader can reject a mixed paint.
    stamped_mode: AtomicU64,
}

impl Recorder {
    pub const fn new() -> Self {
        Self { word: AtomicU64::new(0), stamped_mode: AtomicU64::new(0) }
    }

    /// A banner whose label is not a known service is not an observation, so it goes stale.
    pub fn record(&self, shown: Option<Shown>, now_ms: u64) {
        let Some(shown) = shown else { return };
        let code = u64::from(shown.code());
        let word = self.word.load(Ordering::Relaxed);
        self.stamped_mode.store((now_ms << 8) | code, Ordering::Release);
        if word == 0 || word & 0xff != code {
            self.word.store((((word >> 8) + 1) << 8) | code, Ordering::Release);
        }
    }

    /// A mode change in flight is skipped until the next worker turn.
    pub fn read(&self) -> Result<Option<Painted>, ()> {
        let word = self.word.load(Ordering::Acquire);
        let stamp = self.stamped_mode.load(Ordering::Acquire);
        if word & 0xff != stamp & 0xff || self.word.load(Ordering::Acquire) != word {
            return Err(());
        }
        Ok(Shown::from_code(word as u8).map(|shown| Painted {
            sequence: word >> 8, at_ms: stamp >> 8, shown,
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

struct Buf<'a> {
    out: &'a mut [u8; MAX_PAYLOAD],
    len: usize,
    cut: bool,
}

impl Write for Buf<'_> {
    fn write_str(&mut self, s: &str) -> core::fmt::Result {
        let end = self.len + s.len();
        if end > MAX_PAYLOAD {
            self.cut = true;
            return Err(core::fmt::Error);
        }
        self.out[self.len..end].copy_from_slice(s.as_bytes());
        self.len = end;
        Ok(())
    }
}

/// The bridge's fixed prefix (`schema`, `rev`, `boot`, `ack`, `ack.result`,
/// `focus`) and then the banner fields. `boot` is the bridge's placeholder.
pub fn encode(out: &mut [u8; MAX_PAYLOAD], rev: u64, painted: Option<Painted>, now_ms: u64) -> Option<usize> {
    let live = active(painted, now_ms);
    let shown = painted.filter(|_| live).map(|p| p.shown);
    let mut buf = Buf { out, len: 0, cut: false };
    let focus = shown.map_or("unknown", Shown::mode);
    let _ = writeln!(buf, "schema=ssc.mode/1\nrev={rev}\nboot=0\nack=0\nack.result=unsupported\nfocus={focus}");
    let _ = writeln!(buf, "observation={}\nobservation.active={}",
                     painted.map_or(0, |p| p.sequence), if live { "yes" } else { "no" });
    // Stock labels contain no quote, backslash or newline.
    let _ = writeln!(buf, "mode={focus}\nservice={}\nlabel=\"{}\"",
                     shown.map_or("unknown", Shown::service), shown.map_or("", Shown::label));
    (!buf.cut).then_some(buf.len)
}

/// Publish when the observation or its freshness changed, at most every `INTERVAL_MS`.
#[derive(Default)]
pub struct Cadence {
    last: Option<(u64, bool)>,
    next_ms: u64,
}

impl Cadence {
    pub fn due(&mut self, painted: Option<Painted>, now_ms: u64) -> bool {
        let state = (painted.map_or(0, |p| p.sequence), active(painted, now_ms));
        if now_ms < self.next_ms || self.last == Some(state) {
            return false;
        }
        self.next_ms = now_ms + INTERVAL_MS;
        true
    }

    /// Only a successful publish settles the state; a dropped one retries next time.
    pub fn published(&mut self, painted: Option<Painted>, now_ms: u64) {
        self.last = Some((painted.map_or(0, |p| p.sequence), active(painted, now_ms)));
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
    pub fn register(api: &Api) -> Option<Self> {
        if !api.header.compatible() || api.event.is_none() {
            return None;
        }
        let publish = api.publish?;
        let handle = api.register?(NAME.as_ptr(), NAME.len() as u32, SCHEMA_ID, VERSION);
        (handle >= 0).then_some(Self { handle, publish })
    }

    pub fn send(&self, bytes: &[u8]) -> bool {
        (self.publish)(self.handle, bytes.as_ptr(), bytes.len() as u32) == PUBLISHED
    }
}

#[cfg(test)]
mod tests;
