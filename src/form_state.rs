//! Read-only `ssc.form/1` state for the optional ssbu-hw-bridge registry
//! (Ruling 418): which Eden-room form page and row has focus, per field only
//! whether it is set, its length and whether it is valid, the keyboard's last
//! outcome, and the room connection state. Never a value and never a hash of
//! one: a lane that typed a value from its own file compares the length and
//! `valid` locally, and the connection state proves the rest.
//! The frame hook, the editor and the room worker only do relaxed atomic
//! stores here; the worker builds and publishes the block. Nothing here locks,
//! allocates in a store, reads game memory or does I/O. The schema is
//! documented in docs/BRIDGE-STATE.md and a host test keeps the two equal.
use core::{
    fmt::Write,
    sync::atomic::{AtomicU32, Ordering::Relaxed},
};
use std::net::Ipv4Addr;

use crate::{form_input::Page, mode_state::Buf};

pub const NAME: &[u8] = b"ssc.form";
pub const SCHEMA_ID: u32 = 18;
pub const VERSION: u32 = 1;
/// Change-only, at most once every 250 ms.
pub const INTERVAL_MS: u64 = 250;
pub const MAX_PAYLOAD: usize = 640;

/// Longest dotted IPv4 text and the port's five digits.
pub const HOST_MAX: usize = 15;
pub const PORT_MAX: usize = 5;
pub const PASSWORD_MAX: usize = 32;
/// A room code is eight symbols; typed with its hyphen it is nine characters.
pub const CODE_MAX: usize = 9;

/// The keyboard a form field opens. Host and port use the number pad, the room code the ASCII layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Layout {
    /// nn::swkbd KeyboardMode: 0 full, 1 numeric, 2 ASCII (keeps @ and period).
    pub mode: u32,
    /// The number pad's extra key, if any.
    pub left_symbol: Option<u16>,
    pub limit: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Typed { Host, Port, Password, Email, AccountPassword, Code }

impl Typed {
    pub const fn layout(self, account_password_max: u32) -> Layout {
        match self {
            Self::Host => Layout { mode: 1, left_symbol: Some(b'.' as u16), limit: HOST_MAX as u32 },
            Self::Port => Layout { mode: 1, left_symbol: None, limit: PORT_MAX as u32 },
            Self::Password => Layout { mode: 0, left_symbol: None, limit: PASSWORD_MAX as u32 },
            Self::Email => Layout { mode: 2, left_symbol: None, limit: 254 },
            Self::AccountPassword => Layout { mode: 0, left_symbol: None, limit: account_password_max },
            Self::Code => Layout { mode: 2, left_symbol: None, limit: CODE_MAX as u32 },
        }
    }

    /// Only digits and periods for the host, only digits for the port. A
    /// frontend that ignores the number pad cannot put anything else there.
    pub fn accepts(self, text: &str) -> bool {
        match self {
            Self::Host => !text.is_empty() && text.len() <= HOST_MAX && text.bytes().all(|b| b.is_ascii_digit() || b == b'.'),
            Self::Port => !text.is_empty() && text.len() <= PORT_MAX && text.bytes().all(|b| b.is_ascii_digit()),
            Self::Code => text.len() <= CODE_MAX && crate::p2p::code::normalise(text).is_some(),
            Self::Password | Self::Email | Self::AccountPassword => true,
        }
    }

    const fn code(self) -> u32 {
        match self {
            Self::Host => 1,
            Self::Port => 2,
            Self::Password => 3,
            Self::Email => 4,
            Self::AccountPassword => 5,
            Self::Code => 6,
        }
    }
}

const TYPED_NAMES: [&str; 7] = ["none", "host", "port", "password", "email", "account_password", "code"];

/// What one field holds, without its value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Facts {
    pub set: bool,
    pub len: u8,
    pub valid: bool,
}

impl Facts {
    pub fn host(ip: Option<Ipv4Addr>) -> Self {
        // A stored address always parsed; its length is that of its dotted text.
        ip.map_or_else(Self::default, |ip| {
            let o = ip.octets();
            let len = o.iter().map(|&b| if b >= 100 { 3 } else if b >= 10 { 2 } else { 1 }).sum::<u8>() + 3;
            Self { set: true, len, valid: true }
        })
    }

    pub fn port(port: u16) -> Self {
        let len = match port { 0 => 0, 1..=9 => 1, 10..=99 => 2, 100..=999 => 3, 1000..=9999 => 4, _ => 5 };
        Self { set: port != 0, len, valid: port != 0 }
    }

    /// Length in bytes, capped at 63 for the packed word.
    pub fn password(len: usize) -> Self {
        Self { set: len != 0, len: len.min(63) as u8, valid: (1..=PASSWORD_MAX).contains(&len) }
    }

    const fn pack(self) -> u32 {
        1 << 15 | (self.set as u32) << 8 | (self.valid as u32) << 9 | self.len as u32
    }

    const fn unpack(word: u32) -> Option<Self> {
        if word & 1 << 15 == 0 {
            return None;
        }
        Some(Self { set: word & 1 << 8 != 0, valid: word & 1 << 9 != 0, len: (word & 0xff) as u8 })
    }
}

/// The room connection state, from the worker's status line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State { Idle, Pending, Connecting, Joined, Hosting, Online, Account, Left, Refused, Failed }

const STATE_NAMES: [&str; 10] =
    ["idle", "pending", "connecting", "joined", "hosting", "online", "account", "left", "declined", "failed"];

/// Why a connection ended, by class. A refusal is a host or room answer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Class { None, Auth, Full, Version, Host, Name, Unreachable, Timeout, Closed, Scope, Other }

const CLASS_NAMES: [&str; 11] =
    ["none", "auth", "full", "version", "host", "name", "unreachable", "timeout", "closed", "scope", "other"];

impl Class {
    /// The worker's failure reason token, as room_status names it.
    pub fn of(reason: &str) -> Self {
        match reason {
            "wrong_password" => Self::Auth,
            "room_full" | "p2p_room_full" => Self::Full,
            "version_mismatch" | "p2p_update_needed" => Self::Version,
            _ if reason == crate::relay::official::MOD_MISMATCH => Self::Version,
            "banned" | "kicked" => Self::Host,
            "name_collision" | "ip_collision" => Self::Name,
            "unreachable" | "socket_open" | "p2p_no_room" | "p2p_no_direct_path" | "p2p_unverified" | "p2p_dht_unreachable" | "p2p_lan_online" => Self::Unreachable,
            "admission_timeout" | "p2p_code_expired" => Self::Timeout,
            "room_closed" | "disconnected" => Self::Closed,
            r if r.starts_with("unavailable") => Self::Scope,
            _ => Self::Other,
        }
    }

    /// Refused: the host or room answered no. Failed: no usable answer.
    pub fn state(self) -> State {
        match self {
            Self::Auth | Self::Full | Self::Version | Self::Host | Self::Name => State::Refused,
            _ => State::Failed,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome { Ok, Rejected, Cancel, Fail }

const OUTCOME_NAMES: [&str; 5] = ["none", "ok", "rejected", "cancel", "fail"];

impl Outcome {
    const fn code(self) -> u32 {
        match self { Self::Ok => 1, Self::Rejected => 2, Self::Cancel => 3, Self::Fail => 4 }
    }
}

/// The relaxed stores every writer uses. One instance, `FORM`.
pub struct Taps {
    nav: AtomicU32,
    host: AtomicU32,
    port: AtomicU32,
    password: AtomicU32,
    status: AtomicU32,
    status_gen: AtomicU32,
    kbd: AtomicU32,
    kbd_count: AtomicU32,
}

pub static FORM: Taps = Taps::new();

const KNOWN: u32 = 1 << 31;

impl Taps {
    pub const fn new() -> Self {
        Self {
            nav: AtomicU32::new(0), host: AtomicU32::new(0), port: AtomicU32::new(0),
            password: AtomicU32::new(0), status: AtomicU32::new(0), status_gen: AtomicU32::new(0),
            kbd: AtomicU32::new(0), kbd_count: AtomicU32::new(0),
        }
    }

    /// Frame hook: the dashboard page and row, and whether it is drawn.
    pub fn nav(&self, page: Page, index: usize, visible: bool) {
        let word = KNOWN | (visible as u32) << 16 | (index.min(255) as u32) << 8 | page_code(page);
        // Keep the outcome until the menu is drawn again. Never overwrite a
        // newer connection published by the worker or reset the keyboard count.
        if visible && page == Page::Menu {
            let status = self.status.load(Relaxed);
            let left = KNOWN | State::Left as u32;
            let closed = KNOWN | (Class::Closed as u32) << 8 | State::Failed as u32;
            if (status == left || status == closed)
                && self.status.compare_exchange(status, KNOWN | State::Idle as u32, Relaxed, Relaxed).is_ok()
            {
                self.status_gen.fetch_add(1, Relaxed);
                let last = self.kbd.load(Relaxed);
                if last >> 8 == Typed::Code.code() {
                    let _ = self.kbd.compare_exchange(last, 0, Relaxed, Relaxed);
                }
            }
        }
        self.nav.store(word, Relaxed);
    }

    /// Editor: the three room fields after every change.
    pub fn fields(&self, host: Facts, port: Facts, password: Facts) {
        self.host.store(host.pack(), Relaxed);
        self.port.store(port.pack(), Relaxed);
        self.password.store(password.pack(), Relaxed);
    }

    /// Editor: the room secret was erased after dispatch.
    pub fn password_cleared(&self) {
        self.password.store(Facts::default().pack(), Relaxed);
    }

    /// Editor: a keyboard opened.
    pub fn keyboard_shown(&self, typed: Typed) {
        // The worker publishes between opening the applet and receiving its
        // result. Do not pair the new count with a previous confirmation.
        self.kbd.store(typed.code() << 8, Relaxed);
        self.kbd_count.fetch_add(1, Relaxed);
    }

    /// Editor: what the keyboard returned for which field.
    pub fn keyboard(&self, typed: Typed, outcome: Outcome) {
        self.kbd.store(typed.code() << 8 | outcome.code(), Relaxed);
    }

    /// Room worker: each new status line. `members` only while in a room.
    pub fn status(&self, state: State, class: Class, members: Option<(u32, u32)>) {
        let (n, cap) = members.map_or((0, 0), |(n, c)| (n.min(254) + 1, c.min(127)));
        let word = KNOWN | n << 16 | cap << 24 & 0x7f00_0000 | (class as u32) << 8 | state as u32;
        if self.status.swap(word, Relaxed) != word {
            self.status_gen.fetch_add(1, Relaxed);
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        let nav = self.nav.load(Relaxed);
        let status = self.status.load(Relaxed);
        let kbd = self.kbd.load(Relaxed);
        Snapshot {
            page: if nav & KNOWN != 0 { (nav & 0xff) as u8 } else { 0 },
            index: (nav >> 8 & 0xff) as u8,
            visible: nav & KNOWN != 0 && nav & 1 << 16 != 0,
            host: Facts::unpack(self.host.load(Relaxed)),
            port: Facts::unpack(self.port.load(Relaxed)),
            password: Facts::unpack(self.password.load(Relaxed)),
            state: if status & KNOWN != 0 { (status & 0xff) as u8 } else { State::Idle as u8 },
            class: (status >> 8 & 0xff) as u8,
            members: match status >> 16 & 0xff {
                0 => None,
                n => Some(((n - 1) as u8, (status >> 24 & 0x7f) as u8)),
            },
            state_gen: self.status_gen.load(Relaxed),
            kbd_field: (kbd >> 8 & 0xff) as u8,
            kbd_last: (kbd & 0xff) as u8,
            kbd_count: self.kbd_count.load(Relaxed),
        }
    }
}

impl Default for Taps {
    fn default() -> Self { Self::new() }
}

const PAGE_NAMES: [&str; 15] = [
    "unknown", "none", "button", "menu", "join", "host", "private", "private_host", "private_join",
    "official", "account", "returning", "departing", "solo", "code",
];

const fn page_code(page: Page) -> u32 {
    match page {
        Page::Native => 1,
        Page::Button => 2,
        Page::Menu => 3,
        Page::Join => 4,
        Page::Host => 5,
        Page::Private => 6,
        Page::PrivateHost => 7,
        Page::PrivateJoin => 8,
        Page::Official => 9,
        Page::Account => 10,
        Page::Returning => 11,
        Page::Departing => 12,
        Page::SoloSettings => 13,
        Page::Code => 14,
    }
}

/// The focused row's name for a page code and row index.
fn focus(page: u8, index: u8) -> &'static str {
    const ROOM: [&str; 5] = ["host", "port", "password", "players", "submit"];
    const HOST_ROOM: [&str; 5] = ["seats", "port", "password", "players", "submit"];
    const PRIVATE_ROOM: [&str; 3] = ["host", "port", "submit"];
    const MENU: [&str; 5] = ["join_room", "host_room", "opensmash", "account", "room_by_code"];
    const CODE: [&str; 4] = ["create", "code", "submit", "relay_consent"];
    const PRIVATE: [&str; 4] = ["private_join", "private_host", "official", "solo"];
    const OFFICIAL: [&str; 4] = ["region", "password", "browser", "submit"];
    let rows: &[&str] = match page {
        2 => &["button"],
        3 => &MENU,
        4 => &ROOM,
        5 => &HOST_ROOM,
        6 => &PRIVATE,
        7 | 8 => &PRIVATE_ROOM,
        9 => &OFFICIAL,
        14 => &CODE,
        _ => &[],
    };
    rows.get(usize::from(index)).copied().unwrap_or(if page <= 1 { "none" } else { "other" })
}

/// Every value of one block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot {
    page: u8,
    index: u8,
    visible: bool,
    host: Option<Facts>,
    port: Option<Facts>,
    password: Option<Facts>,
    state: u8,
    class: u8,
    members: Option<(u8, u8)>,
    state_gen: u32,
    kbd_field: u8,
    kbd_last: u8,
    kbd_count: u32,
}

fn name(names: &'static [&'static str], code: u8) -> &'static str {
    names.get(usize::from(code)).copied().unwrap_or("unknown")
}

fn facts(buf: &mut Buf<'_>, field: &str, facts: Option<Facts>) {
    let _ = match facts {
        Some(f) => writeln!(buf, "form.{field}.set={}\nform.{field}.len={}\nform.{field}.valid={}",
                            u8::from(f.set), f.len, u8::from(f.valid)),
        None => writeln!(buf, "form.{field}.set=unknown\nform.{field}.len=unknown\nform.{field}.valid=unknown"),
    };
}

/// The bridge's fixed prefix (`focus` is the page) and then one `key=value`
/// per line. None when the block does not fit: nothing is cut.
pub fn encode(out: &mut [u8], rev: u64, s: &Snapshot) -> Option<usize> {
    let mut buf = Buf::new(out);
    let page = name(&PAGE_NAMES, s.page);
    let _ = writeln!(buf, "schema=ssc.form/1\nrev={rev}\nboot=0\nack=0\nack.result=unsupported\nfocus={page}");
    let _ = writeln!(buf, "form.page={page}\nform.visible={}\nform.focus={}",
                     u8::from(s.visible), focus(s.page, s.index));
    facts(&mut buf, "host", s.host);
    facts(&mut buf, "port", s.port);
    facts(&mut buf, "password", s.password);
    let _ = writeln!(buf, "form.state={}\nform.state.gen={}\nform.declined.class={}",
                     name(&STATE_NAMES, s.state), s.state_gen, name(&CLASS_NAMES, s.class));
    let _ = match s.members {
        Some((n, cap)) => writeln!(buf, "form.room.members={n}/{cap}"),
        None => writeln!(buf, "form.room.members=unknown"),
    };
    let _ = writeln!(buf, "form.kbd.count={}\nform.kbd.field={}\nform.kbd.last={}",
                     s.kbd_count, name(&TYPED_NAMES, s.kbd_field), name(&OUTCOME_NAMES, s.kbd_last));
    buf.finish()
}

/// Change-only publishing, at most once every `INTERVAL_MS`. A dropped
/// publish retries on the next interval.
#[derive(Default)]
pub struct Publisher {
    last: Option<Snapshot>,
    next_ms: u64,
    rev: u64,
}

impl Publisher {
    /// False only when the block did not fit its cap.
    pub fn service(&mut self, snapshot: Snapshot, now_ms: u64, out: &mut [u8], send: impl FnOnce(&[u8]) -> bool) -> bool {
        if now_ms < self.next_ms || self.last == Some(snapshot) {
            return true;
        }
        self.next_ms = now_ms + INTERVAL_MS;
        let rev = self.rev + 1;
        let Some(len) = encode(out, rev, &snapshot) else { return false };
        if send(&out[..len]) {
            self.rev = rev;
            self.last = Some(snapshot);
        }
        true
    }
}

#[cfg(test)]
mod tests;
