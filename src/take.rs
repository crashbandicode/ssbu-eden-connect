//! Take exports (Ruling 1328): tests first. Every function below is a stub that answers nothing useful; the
//! implementation follows in the next commit.
#![allow(unused_variables, dead_code)]
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, AtomicU8, Ordering::*};

pub const ABI: u32 = 0;
pub const TYPED_MAX: usize = 0;

pub const OK: i32 = 0;
pub const NOT_LOCAL_WIRELESS: i32 = 1;
pub const ONLINE_SERVICE: i32 = 2;
pub const NO_CODE: i32 = 3;
pub const BAD_CODE: i32 = 4;
pub const BUSY: i32 = 5;
pub const NO_CODE_ROOM: i32 = 6;
pub const BAD_ARGUMENT: i32 = 7;
pub const OTHER_ROOM: i32 = 8;

pub fn token(result: i32) -> &'static str {
    "refused"
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct CodeV1 {
    pub code: [u8; 8],
    pub abi_version: u32,
    pub seconds_left: u32,
}

pub fn wipe(bytes: &mut [u8]) {}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Room {
    None,
    CodeHost,
    CodeGuest,
    CodeSearch,
    Other,
    Service,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Facts {
    pub visit: Option<NonZeroU64>,
    pub online: bool,
    pub room: Room,
}

pub fn gate_code(facts: &Facts) -> Result<(), i32> {
    Ok(())
}

pub fn gate_join(facts: &Facts) -> Result<(), i32> {
    Ok(())
}

pub fn gate_leave(facts: &Facts) -> Result<(), i32> {
    Ok(())
}

pub struct Context;

impl Context {
    pub const fn new() -> Self {
        Self
    }

    pub fn publish(&self, facts: &Facts) {}

    pub fn facts(&self, visit: Option<NonZeroU64>) -> Facts {
        Facts { visit: None, online: false, room: Room::Service }
    }
}

pub struct Slot {
    seq: AtomicU64,
}

impl Slot {
    pub const fn new() -> Self {
        Self { seq: AtomicU64::new(0) }
    }

    pub fn publish(&self, code: [u8; 8], seconds: u16, visit: u64, now_ms: u64) {}

    pub fn clear(&self) {}

    pub fn read(&self, now_ms: u64, visit: Option<NonZeroU64>) -> Result<([u8; 8], u32), i32> {
        Ok(([0; 8], 0))
    }
}

pub enum Op {
    Join([u8; 8]),
    Leave,
}

pub struct Mailbox {
    state: AtomicU8,
    code: AtomicU64,
}

impl Mailbox {
    pub const fn new() -> Self {
        Self { state: AtomicU8::new(0), code: AtomicU64::new(1) }
    }

    pub fn post_join(&self, code: [u8; 8]) -> i32 {
        OK
    }

    pub fn post_leave(&self) -> i32 {
        OK
    }

    pub fn take(&self) -> Option<Op> {
        let _ = self.state.load(Relaxed);
        Some(Op::Leave)
    }
}

pub static SLOT: Slot = Slot::new();
pub static CONTEXT: Context = Context::new();
pub static MAILBOX: Mailbox = Mailbox::new();

pub fn read_code(facts: &Facts, slot: &Slot, now_ms: u64) -> Result<([u8; 8], u32), i32> {
    Err(OK)
}

pub fn post_join(facts: &Facts, mailbox: &Mailbox, typed: &[u8]) -> i32 {
    OK
}

pub fn post_leave(facts: &Facts, mailbox: &Mailbox) -> i32 {
    OK
}

#[cfg(test)]
#[path = "take_tests.rs"]
mod tests;
