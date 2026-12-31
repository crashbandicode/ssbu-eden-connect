//! A room asked for on SSC's panel that does not come about leads back to that panel (0.3.4).
//!
//! The panel leaves for Local Wireless, whose parent scene waits at its first step while the room
//! worker works. Cancelled or failed, the parent goes to the main menu instead of the Rooms List,
//! and the panel opens there once on the page the player came from. One word for the entry in
//! progress; atomics only, written by the game's scene and panel hooks and by the room worker.
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

/// How long the main menu may keep the panel from opening.
pub const GIVE_UP_MS: u64 = 10_000;
/// How long the panel may take to open once it was told to.
pub const OPENING_MS: u64 = 2_000;

#[derive(Default)]
pub struct TurnBack { word: AtomicU64, since: AtomicU64, off: AtomicU64 }

impl TurnBack {
    pub const fn new() -> Self { Self { word: AtomicU64::new(0), since: AtomicU64::new(0), off: AtomicU64::new(0) } }
    /// The game is not as expected here: every entry ends in the Rooms List, as before 0.3.4.
    pub fn disable(&self) { self.off.store(1, SeqCst); }
    /// Scene hook: the parent of `visit` waits for the room the panel asked for.
    pub fn hold(&self, _visit: u64) {}
    /// The parent goes on into Local Wireless: the room came about, or its form is gone.
    pub fn release(&self) {}
    /// Worker: the entry ended without a room. False: no parent waits for it.
    pub fn refuse(&self) -> bool { false }
    pub fn refused(&self) -> bool { false }
    /// Worker: nothing of the attempt is left.
    pub fn settle(&self) {}
    /// Scene hook, on every frame of the waiting parent: whether it leaves for the main menu.
    pub fn take(&self, _visit: u64) -> bool { false }
    /// Panel hook, on a frame of the main menu with the panel closed: whether to open it.
    /// `may`: the game would let the player open it.
    pub fn wants_open(&self, _may: bool, _now: u64) -> bool { false }
    /// Panel hook: the panel took the command.
    pub fn opening(&self, _now: u64) {}
    /// Panel hook, on a frame with the panel open: whether it shows the page the player came from.
    pub fn land(&self) -> bool { false }
    /// Scene hook: the main menu is left.
    pub fn left_main(&self) {}
    /// No entry of the panel is under way or was turned back.
    pub fn idle(&self) -> bool { true }
}

#[cfg(test)]
mod tests;
