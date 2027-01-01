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
/// How long the reason is readable before a message that needs the player takes the line.
pub const READ_MS: u64 = 10_000;

#[derive(Default)]
pub struct TurnBack { word: AtomicU64, since: AtomicU64, off: AtomicU64, said: AtomicU64 }

// The state, under the visit the entry waits in.
/// The parent waits for the room.
const HELD: u64 = 1;
/// There will be no room; the attempt is still being closed.
const REFUSED: u64 = 2;
/// Nothing of the attempt is left: the parent may leave.
const OVER: u64 = 3;
/// On the way to the main menu, or there and the panel not open yet.
const LEAVING: u64 = 4;
const OPENING: u64 = 5;
/// The player is back on the page.
const HOME: u64 = 6;

// `said`, the reason in the panel's line: 0 none, else since when it is read.
/// No frame has drawn it yet.
const UNREAD: u64 = 1;

impl TurnBack {
    pub const fn new() -> Self { Self { word: AtomicU64::new(0), since: AtomicU64::new(0), off: AtomicU64::new(0), said: AtomicU64::new(0) } }
    fn state(&self) -> u64 { self.word.load(SeqCst) & 7 }
    /// To `to` (0: no entry), in the same visit. Whether the state was one of `from`.
    fn change(&self, from: &[u64], to: u64) -> bool {
        self.word.fetch_update(SeqCst, SeqCst, |word| from.contains(&(word & 7)).then_some(if to == 0 { 0 } else { word & !7 | to })).is_ok()
    }
    /// The game is not as expected here: every entry ends in the Rooms List, as before 0.3.4.
    pub fn disable(&self) { self.off.store(1, SeqCst); }
    /// Scene hook: the parent of `visit` waits for the room the panel asked for.
    pub fn hold(&self, visit: u64) { self.said.store(0, SeqCst); if self.off.load(SeqCst) == 0 { self.word.store(visit << 3 | HELD, SeqCst); } }
    /// The parent goes on into Local Wireless: the room came about, or its form is gone.
    pub fn release(&self) { if self.change(&[HELD, REFUSED, OVER], 0) { self.said.store(0, SeqCst); } }
    /// Worker: the entry ended without a room. False: no parent waits for it.
    pub fn refuse(&self) -> bool { self.change(&[HELD, REFUSED], REFUSED) }
    pub fn refused(&self) -> bool { self.state() == REFUSED }
    /// Worker: nothing of the attempt is left, and the panel has the reason.
    pub fn settle(&self) {
        if self.refused() { self.said.store(UNREAD, SeqCst); }
        self.change(&[REFUSED], OVER);
    }
    /// Scene hook, on every frame of the waiting parent: whether it leaves for the main menu.
    pub fn take(&self, visit: u64) -> bool {
        self.since.store(0, SeqCst);
        self.word.compare_exchange(visit << 3 | OVER, visit << 3 | LEAVING, SeqCst, SeqCst).is_ok()
    }
    /// Panel hook, on a frame of the main menu with the panel closed: whether to open it.
    /// `may`: the game would let the player open it.
    pub fn wants_open(&self, may: bool, now: u64) -> bool {
        let state = self.state();
        if !matches!(state, LEAVING | OPENING) { return false; }
        // From the first such frame, or from the command.
        let since = match self.since.load(SeqCst) { 0 => { self.since.store(now.max(1), SeqCst); now } since => since };
        if now.saturating_sub(since) >= if state == OPENING { OPENING_MS } else { GIVE_UP_MS } {
            self.change(&[state], 0);
            return false;
        }
        may && state == LEAVING
    }
    /// Panel hook: the panel took the command.
    pub fn opening(&self, now: u64) { if self.change(&[LEAVING], OPENING) { self.since.store(now.max(1), SeqCst); } }
    /// Panel hook, on a frame with the panel open: whether it shows the page the player came from.
    pub fn land(&self) -> bool { self.change(&[LEAVING, OPENING], HOME) }
    /// Scene hook: the main menu is left.
    pub fn left_main(&self) { self.said.store(0, SeqCst); self.change(&[LEAVING, OPENING, HOME], 0); }
    /// Panel hook, on a frame that draws the page: whether the reason is the line there. It stays
    /// until the player does something; `needed`, a message that needs him, takes the line from it
    /// after `READ_MS`.
    pub fn says(&self, now: u64, needed: bool) -> bool {
        match self.said.load(SeqCst) {
            0 => false,
            UNREAD => self.said.compare_exchange(UNREAD, now.max(UNREAD + 1), SeqCst, SeqCst).is_ok(),
            since if needed && now.saturating_sub(since) >= READ_MS => { self.said.store(0, SeqCst); false }
            _ => true,
        }
    }
    /// Panel hook: the player pressed something there. Before he could read it, it is no answer.
    pub fn pressed(&self) { if self.said.load(SeqCst) > UNREAD { self.said.store(0, SeqCst); } }
    /// Panel hook: the page is left.
    pub fn page_left(&self) { self.said.store(0, SeqCst); }
    /// No entry of the panel is under way or was turned back.
    pub fn idle(&self) -> bool { self.state() == 0 }
}

#[cfg(test)]
mod tests;
