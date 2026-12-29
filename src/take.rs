//! Take exports (Ruling 1328; film-runner DESIGN-post.md, "SSC exports"): what the Bridge's take verbs reach in SSC.
//! Three C functions (ABI v1, `runtime/take_exports.rs`): read the creator's current room code, join a room by a
//! given code, leave the room by code. They call the room functions through the room worker's own `dispatch`, never
//! the menu page, and only in Local Wireless with no other online service open.
//!
//! Pure and host-tested. The exports touch only the atomics below: no lock, no hook, no allocation, no log. The room
//! worker publishes what the exports read (`SLOT`, `CONTEXT`) and consumes what they post (`MAILBOX`). A code goes
//! nowhere from here but the caller's buffer and the worker's `dispatch`: never a log, a Bridge key, a file or a text.
use std::num::NonZeroU64;
use std::sync::atomic::{fence, AtomicBool, AtomicU64, AtomicU8, Ordering::*};

pub const ABI: u32 = 1;
/// Typed input longer than this is no code (the longest accepted form is a few separators around eight symbols).
pub const TYPED_MAX: usize = 32;

pub const OK: i32 = 0;
pub const NOT_LOCAL_WIRELESS: i32 = 1;
pub const ONLINE_SERVICE: i32 = 2;
pub const NO_CODE: i32 = 3;
pub const BAD_CODE: i32 = 4;
pub const BUSY: i32 = 5;
pub const NO_CODE_ROOM: i32 = 6;
pub const BAD_ARGUMENT: i32 = 7;
pub const OTHER_ROOM: i32 = 8;

/// A result as the worker's event line names it.
pub fn token(result: i32) -> &'static str {
    match result {
        OK => "ok",
        NOT_LOCAL_WIRELESS => "not_local_wireless",
        ONLINE_SERVICE => "online_service",
        NO_CODE => "no_code",
        BAD_CODE => "bad_code",
        BUSY => "busy",
        NO_CODE_ROOM => "no_code_room",
        BAD_ARGUMENT => "bad_argument",
        OTHER_ROOM => "other_room",
        _ => "unknown",
    }
}

/// `ssc_take_code_v1`'s output, in the caller's buffer.
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CodeV1 {
    pub abi_version: u32,
    pub seconds_left: u32,
    pub code: [u8; 8],
}

/// Overwrites `bytes` in a way the optimizer keeps.
pub fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        // SAFETY: a valid, aligned reference to one byte.
        unsafe { std::ptr::write_volatile(byte, 0) };
    }
    std::sync::atomic::compiler_fence(SeqCst);
}

/// What this console is in, for the take operations.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Room {
    None,
    /// The creator of a room by code.
    CodeHost,
    /// A member of a room by code.
    CodeGuest,
    /// A guest looking for the room of its code.
    CodeSearch,
    /// A room by address (Eden or Yuzu room).
    Other,
    /// An online service's visit or room (OpenSmash, Pando, official).
    Service,
}

impl Room {
    fn from_u8(value: u8) -> Self {
        match value {
            1 => Room::CodeHost,
            2 => Room::CodeGuest,
            3 => Room::CodeSearch,
            4 => Room::Other,
            5 => Room::Service,
            _ => Room::None,
        }
    }

    fn number(self) -> u8 {
        match self {
            Room::None => 0,
            Room::CodeHost => 1,
            Room::CodeGuest => 2,
            Room::CodeSearch => 3,
            Room::Other => 4,
            Room::Service => 5,
        }
    }
}

/// The room worker's facts for one decision: the Local Wireless visit, whether a native Online visit is open, and
/// the room.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    pub visit: Option<NonZeroU64>,
    pub online: bool,
    pub room: Room,
}

fn service(facts: &Facts) -> Result<(), i32> {
    if facts.visit.is_none() {
        return Err(NOT_LOCAL_WIRELESS);
    }
    if facts.online || facts.room == Room::Service {
        return Err(ONLINE_SERVICE);
    }
    Ok(())
}

/// Reading the code: only the creator of a room by code.
pub fn gate_code(facts: &Facts) -> Result<(), i32> {
    service(facts)?;
    if facts.room != Room::CodeHost {
        return Err(NO_CODE);
    }
    Ok(())
}

/// Joining: in Local Wireless, not in a room by address. A room by code this console is in is left for the new one,
/// as the menu's Join does.
pub fn gate_join(facts: &Facts) -> Result<(), i32> {
    service(facts)?;
    if facts.room == Room::Other {
        return Err(OTHER_ROOM);
    }
    Ok(())
}

/// Leaving: only a room by code or its search.
pub fn gate_leave(facts: &Facts) -> Result<(), i32> {
    service(facts)?;
    if matches!(facts.room, Room::None | Room::Other) {
        return Err(NO_CODE_ROOM);
    }
    Ok(())
}

/// What the room worker last saw. Written by the worker each full pass; the exports read it without waiting.
pub struct Context {
    room: AtomicU8,
    online: AtomicBool,
}

impl Context {
    pub const fn new() -> Self {
        Self { room: AtomicU8::new(0), online: AtomicBool::new(false) }
    }

    pub fn publish(&self, facts: &Facts) {
        self.room.store(facts.room.number(), Release);
        self.online.store(facts.online, Release);
    }

    /// The worker's room and Online facts with the visit the caller read now.
    pub fn facts(&self, visit: Option<NonZeroU64>) -> Facts {
        Facts { visit, online: self.online.load(Acquire), room: Room::from_u8(self.room.load(Acquire)) }
    }
}

impl Default for Context {
    fn default() -> Self {
        Self::new()
    }
}

/// The creator's code as the status line shows it: published, with whole seconds left. One writer (the room worker);
/// a reader that meets a write in progress gets `BUSY` and never waits.
pub struct Slot {
    seq: AtomicU64,
    code: AtomicU64,
    expires_ms: AtomicU64,
    visit: AtomicU64,
}

impl Slot {
    pub const fn new() -> Self {
        Self { seq: AtomicU64::new(0), code: AtomicU64::new(0), expires_ms: AtomicU64::new(0), visit: AtomicU64::new(0) }
    }

    fn write(&self, code: u64, expires_ms: u64, visit: u64) {
        let seq = self.seq.load(Relaxed);
        self.seq.store(seq.wrapping_add(1), Relaxed);
        fence(Release);
        self.code.store(code, Relaxed);
        self.expires_ms.store(expires_ms, Relaxed);
        self.visit.store(visit, Relaxed);
        self.seq.store(seq.wrapping_add(2), Release);
    }

    /// Room worker only: the code on the creator's screen in `visit`, `seconds` before it changes, at `now_ms`.
    pub fn publish(&self, code: [u8; 8], seconds: u16, visit: u64, now_ms: u64) {
        if seconds == 0 || visit == 0 {
            return self.clear();
        }
        self.write(u64::from_le_bytes(code), now_ms.saturating_add(u64::from(seconds) * 1000), visit);
    }

    /// Room worker only: no code is on the screen.
    pub fn clear(&self) {
        if self.code.load(Relaxed) != 0 {
            self.write(0, 0, 0);
        }
    }

    /// The code and its whole seconds left, while at least one is left in the caller's visit.
    pub fn read(&self, now_ms: u64, visit: Option<NonZeroU64>) -> Result<([u8; 8], u32), i32> {
        let before = self.seq.load(Acquire);
        if before & 1 == 1 {
            return Err(BUSY);
        }
        let (code, expires_ms, at) = (self.code.load(Relaxed), self.expires_ms.load(Relaxed), self.visit.load(Relaxed));
        fence(Acquire);
        if self.seq.load(Relaxed) != before {
            return Err(BUSY);
        }
        let left_ms = expires_ms.saturating_sub(now_ms);
        if code == 0 || visit.map(NonZeroU64::get) != Some(at) || left_ms < 1000 {
            return Err(NO_CODE);
        }
        Ok((code.to_le_bytes(), (left_ms / 1000).min(u64::from(u32::MAX)) as u32))
    }
}

impl Default for Slot {
    fn default() -> Self {
        Self::new()
    }
}

/// One operation the room worker carries out on its next pass.
pub enum Op {
    Join([u8; 8]),
    Leave,
}

const EMPTY: u8 = 0;
const WRITING: u8 = 1;
const JOIN: u8 = 2;
const LEAVE: u8 = 3;

/// One slot from the exports to the room worker. A post while one waits is `BUSY`.
pub struct Mailbox {
    state: AtomicU8,
    code: AtomicU64,
}

impl Mailbox {
    pub const fn new() -> Self {
        Self { state: AtomicU8::new(EMPTY), code: AtomicU64::new(0) }
    }

    pub fn post_join(&self, code: [u8; 8]) -> i32 {
        if self.state.compare_exchange(EMPTY, WRITING, Acquire, Relaxed).is_err() {
            return BUSY;
        }
        self.code.store(u64::from_le_bytes(code), Relaxed);
        self.state.store(JOIN, Release);
        OK
    }

    pub fn post_leave(&self) -> i32 {
        match self.state.compare_exchange(EMPTY, LEAVE, AcqRel, Relaxed) {
            Ok(_) => OK,
            Err(_) => BUSY,
        }
    }

    /// Room worker only: the waiting operation, which leaves the slot empty and its code wiped.
    pub fn take(&self) -> Option<Op> {
        match self.state.load(Acquire) {
            JOIN => {
                let code = self.code.swap(0, AcqRel).to_le_bytes();
                self.state.store(EMPTY, Release);
                Some(Op::Join(code))
            }
            LEAVE => {
                self.state.store(EMPTY, Release);
                Some(Op::Leave)
            }
            _ => None,
        }
    }
}

impl Default for Mailbox {
    fn default() -> Self {
        Self::new()
    }
}

pub static SLOT: Slot = Slot::new();
pub static CONTEXT: Context = Context::new();
pub static MAILBOX: Mailbox = Mailbox::new();

/// `ssc_take_code_v1`: the creator's code and its seconds left.
pub fn read_code(facts: &Facts, slot: &Slot, now_ms: u64) -> Result<([u8; 8], u32), i32> {
    gate_code(facts)?;
    slot.read(now_ms, facts.visit)
}

/// `ssc_take_join_v1`: the typed code, in any form the menu's keypad accepts, for the worker.
pub fn post_join(facts: &Facts, mailbox: &Mailbox, typed: &[u8]) -> i32 {
    if let Err(result) = gate_join(facts) {
        return result;
    }
    if typed.len() > TYPED_MAX {
        return BAD_CODE;
    }
    let Some(code) = std::str::from_utf8(typed).ok().and_then(crate::p2p::code::normalise) else { return BAD_CODE };
    mailbox.post_join(code)
}

/// `ssc_take_leave_v1`.
pub fn post_leave(facts: &Facts, mailbox: &Mailbox) -> i32 {
    match gate_leave(facts) {
        Ok(()) => mailbox.post_leave(),
        Err(result) => result,
    }
}

#[cfg(test)]
#[path = "take_tests.rs"]
mod tests;
