//! A service's own words for why it does not let an account play online ("Your linked Discord
//! account is too new to play online. ..."), shown whole: in the message box of Online Settings,
//! and in a panel over the main menu: when the player asked for Online and was turned away, and
//! for Pando by itself as soon as the refusal is known. The same panel has SSC's own words about a
//! simulation number of OpenSmash that SSC was not tested with (`Untested`).
//!
//! The words come from outside and are treated so: bounded, plain printable ASCII only (the
//! characters every font set of the game draws), on one line, never a format code, never logged
//! (`Debug` gives the length) and never published to the Bridge. RAM only.
use crate::{
    menu_model::{message_lines, Service, MESSAGE_UNITS, STATUS_EM},
    relay::quickplay::service::ServiceId,
    signin_page::{width, wrap},
};
use std::sync::{atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicU8, Ordering::{AcqRel, Acquire, Relaxed, Release}}, Mutex, PoisonError};

/// The longest text kept whole. A longer one ends at a word, with "...".
pub(crate) const LIMIT: usize = 300;
const BYTES: usize = LIMIT + 3;
/// The panel's lines at font 20 inside the row's text width, in hundredths of an em.
pub(crate) const PANEL_EM: u32 = 3_000;

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Notice { len: u16, text: [u8; BYTES] }

impl Default for Notice { fn default() -> Self { Self::NONE } }

impl std::fmt::Debug for Notice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "Notice({})", self.len) }
}

/// Every line of `text` fits both places it is shown in.
fn fits(text: &str) -> bool {
    [STATUS_EM, PANEL_EM].into_iter().all(|em| {
        let mut out = [0; 2 * MESSAGE_UNITS];
        let (wrapped, _) = wrap(text, em, &mut out);
        message_lines(wrapped)[0].is_some() && wrapped.lines().all(|line| width(line.trim_end()) <= em)
    })
}

impl Notice {
    pub(crate) const NONE: Self = Self { len: 0, text: [0; BYTES] };

    fn of(text: &str) -> Option<Self> {
        if text.len() > BYTES || !fits(text) { return None; }
        let mut notice = Self::NONE;
        notice.text[..text.len()].copy_from_slice(text.as_bytes());
        notice.len = text.len() as u16;
        Some(notice)
    }

    /// SSC's own text for a class the service gave no usable words for.
    pub(crate) fn own(text: &'static str) -> Self { Self::of(text).unwrap_or(Self::NONE) }

    /// A service's text. Any blank becomes one space, typographic quotes, dashes and dots their
    /// plain forms; other signs and every control or format character go. None when nothing
    /// readable is left, or when it has letters the font may not have: a text with holes in it
    /// says something else than the service did.
    pub(crate) fn outside(raw: &[u8]) -> Option<Self> {
        let raw = std::str::from_utf8(raw).ok()?.trim();
        let mut text = String::with_capacity(BYTES);
        let mut cut = false;
        for c in raw.chars() {
            let mut plain = [0; 4];
            let part = match c {
                c if c.is_whitespace() => if text.ends_with(' ') { "" } else { " " },
                '!'..='~' => &*c.encode_utf8(&mut plain),
                '\u{2018}' | '\u{2019}' => "'",
                '\u{201c}' | '\u{201d}' => "\"",
                '\u{2010}'..='\u{2015}' => "-",
                '\u{2026}' => "...",
                c if c.is_alphanumeric() => return None,
                _ => "",
            };
            if text.len() + part.len() > LIMIT {
                cut = true;
                // Not in the middle of a word.
                if !part.starts_with(' ') { text.truncate(text.rfind(' ')?); }
                break;
            }
            text.push_str(part);
        }
        if !text.bytes().any(|b| b.is_ascii_alphanumeric()) { return None; }
        loop {
            text.truncate(text.trim_end().len());
            let whole = if cut { format!("{}...", text.trim_end_matches('.')) } else { text.clone() };
            if let Some(notice) = Self::of(whole.trim_start()) { return Some(notice); }
            // Wider than the lines there are: one word less.
            text.truncate(text.rfind(' ')?);
            cut = true;
        }
    }

    pub(crate) fn as_str(&self) -> &str { std::str::from_utf8(&self.text[..usize::from(self.len)]).unwrap_or("") }
    pub(crate) fn is_empty(&self) -> bool { self.len == 0 }
}

// Written by plugin threads (the account helpers, the editor, the lobby lease); each lock is held
// for one copy. The frame only tries it.
static NOTICES: [Mutex<Notice>; 2] = [const { Mutex::new(Notice::NONE) }; 2];
/// Counts the changes, for the page's own stamp.
static STAMP: AtomicU32 = AtomicU32::new(0);

pub(crate) fn get(service: Service) -> Notice { *NOTICES[service as usize].lock().unwrap_or_else(PoisonError::into_inner) }

/// What `service` said last. `NONE` takes it back.
pub(crate) fn set(service: Service, notice: Notice) {
    let mut held = NOTICES[service as usize].lock().unwrap_or_else(PoisonError::into_inner);
    if *held != notice { *held = notice; STAMP.fetch_add(1, AcqRel); }
}

pub(crate) fn clear(service: Service) { set(service, Notice::NONE); }

/// Frame hook: never waits. None when a plugin thread is writing it this instant.
pub(crate) fn peek(service: Service) -> Option<Notice> { NOTICES[service as usize].try_lock().ok().map(|held| *held) }

pub(crate) fn stamp() -> u32 { STAMP.load(Acquire) }

/// Before the frame hook is installed: the locks' own first use.
pub(crate) fn prepare() { for service in [Service::OpenSmash, Service::Pando] { let _ = get(service); } }

/// The services that have words of their own.
pub(crate) fn service_of(id: ServiceId) -> Option<Service> {
    match id { ServiceId::OpenSmash => Some(Service::OpenSmash), ServiceId::Pando => Some(Service::Pando), _ => None }
}

/// The panel over the main menu. For a player who asked for Online (a press of the tile, or a
/// pick) it comes up every time; Pando's refusal also comes up by itself, once, as soon as an
/// account job found it and the main menu is free. Atomics only; hooks may call it.
pub(crate) struct Popup {
    asked: AtomicU8,
    /// Pando's refusal: its class above two bits, `NEW` until the player had the words before
    /// them and `TOLD` after. 0: none stands.
    refusal: AtomicU32,
}
#[cfg(target_os = "switch")]
pub(crate) static POPUP: Popup = Popup::new();

impl Popup {
    /// A missing pad must release A and B on return. A native dialog consumes its own edge.
    pub(crate) fn close_pressed(last: &AtomicU64, pad: Option<u64>, takeover: bool) -> bool {
        const A_OR_B: u64 = 1 | 2;
        let held = pad.unwrap_or(A_OR_B);
        let edge = held & !last.swap(held, Relaxed);
        pad.is_some() && !takeover && edge & A_OR_B != 0
    }

    // A single transition from asked to due, so leaving Main cannot race a second publication.
    const DUE: u8 = 0x80;
    const NEW: u32 = 1;
    const TOLD: u32 = 2;
    pub(crate) const fn new() -> Self { Self { asked: AtomicU8::new(0), refusal: AtomicU32::new(0) } }

    fn code(service: Option<Service>) -> u8 { service.map_or(0, |service| service as u8 + 1) }

    /// The player asked for `service`; None: nothing is asked any more (it opened).
    pub(crate) fn ask(&self, service: Option<Service>) { self.asked.store(Self::code(service), Release); }

    /// The opening of `service` ended without it. `said`: the service gave its words for it.
    pub(crate) fn ended(&self, service: Service, said: bool) {
        let code = Self::code(Some(service));
        let next = if said { code | Self::DUE } else { 0 };
        let _ = self.asked.compare_exchange(code, next, AcqRel, Acquire);
    }

    /// The main menu is gone: the press is over. A refusal the player has not read yet stands.
    pub(crate) fn left_main(&self) { self.ask(None); }

    /// The panel the player asked for, once.
    pub(crate) fn take(&self) -> Option<Service> {
        let state = self.asked.load(Acquire);
        if state & Self::DUE == 0 { return None; }
        self.asked.compare_exchange(state, 0, AcqRel, Acquire).ok()?;
        let service = match state & !Self::DUE { 1 => Service::OpenSmash, 2 => Service::Pando, _ => return None };
        self.read(service);
        Some(service)
    }

    /// Pando does not let the account play, found by any of its account jobs. `reason`: the
    /// refusal's class. The first time it is known it comes up by itself.
    pub(crate) fn refused(&self, reason: u8) {
        let reason = u32::from(reason) << 2;
        self.step(|old| (old == 0 || old & !3 != reason).then_some(reason | Self::NEW));
    }

    fn step(&self, change: impl Fn(u32) -> Option<u32>) -> bool { self.refusal.fetch_update(AcqRel, Acquire, change).is_ok() }
    fn told(old: u32) -> Option<u32> { (old & 3 == Self::NEW).then_some(old & !3 | Self::TOLD) }

    /// That refusal is over: the account plays, or it was signed out or signs in again.
    pub(crate) fn over(&self) { self.refusal.store(0, Release); }

    /// The player has the words before them under the rows of Online Settings.
    pub(crate) fn read(&self, service: Service) { if service == Service::Pando { self.step(Self::told); } }

    /// The player chose another service: Pando's words do not follow them there.
    pub(crate) fn put_off(&self) { self.step(|old| (old & 3 == Self::NEW).then_some(0)); }

    /// The panel that comes up by itself, once for each refusal. `words`: whether they can be read now.
    /// While a press for Pando is still being answered, that answer shows it.
    pub(crate) fn take_new(&self, words: impl FnOnce(Service) -> bool) -> Option<Service> {
        if self.refusal.load(Acquire) & 3 != Self::NEW
            || self.asked.load(Acquire) & !Self::DUE == Self::code(Some(Service::Pando))
            || !words(Service::Pando) { return None; }
        self.step(Self::told).then_some(Service::Pando)
    }
}

/// OpenSmash raised its simulation number and SSC follows it (operator, 2026-12-31: "give a notice
/// when it changes and we have not tested it"). Provisional wording, the operator approves it.
pub(crate) const UNTESTED_TEXT: &str = "This OpenSmash update is not tested with SSC yet. You can play, but your matches may desync until SSC is updated.";

/// The panel about it: once for each number, before the first Online entry with it. Atomics only;
/// the file keeps the number (`relay::releases`, `told`), which a plugin thread writes.
pub(crate) struct Untested {
    /// The number the player has not read about yet. 0: none.
    due: AtomicU32,
    told: AtomicU32,
    unsaved: AtomicBool,
}
#[cfg(target_os = "switch")]
pub(crate) static UNTESTED: Untested = Untested::new();

impl Untested {
    pub(crate) const fn new() -> Self { Self { due: AtomicU32::new(0), told: AtomicU32::new(0), unsaved: AtomicBool::new(false) } }

    /// The next JOIN carries `simulation`; `tested` is this build's own, `told` the file's.
    pub(crate) fn used(&self, simulation: u32, tested: u32, told: u32) {
        let told = self.told.fetch_max(told, AcqRel).max(told);
        self.due.store(if simulation > tested && simulation > told { simulation } else { 0 }, Release);
    }

    /// Online waits for the panel.
    pub(crate) fn waits(&self) -> bool { self.due.load(Acquire) != 0 }

    /// The main menu is free: whether the panel comes up now.
    pub(crate) fn take(&self) -> bool {
        let simulation = self.due.swap(0, AcqRel);
        if simulation == 0 { return false; }
        self.told.fetch_max(simulation, AcqRel);
        self.unsaved.store(true, Release);
        true
    }

    pub(crate) fn unsaved(&self) -> bool { self.unsaved.load(Acquire) }

    /// The number the file does not have yet, once.
    pub(crate) fn save(&self) -> Option<u32> { self.unsaved.swap(false, AcqRel).then(|| self.told.load(Acquire)) }
}

#[cfg(test)]
mod tests;
