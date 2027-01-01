//! A room by code kept while its player passes the main menu (0.3.4, PLAN-034 package C).
//!
//! Smash leaves Local Wireless for the main menu when its lobby is lost. The room and its seat
//! stay for up to a minute, for room control and acknowledgements only, and go on in the next
//! Local Wireless visit. The room worker keeps the room (runtime/parked.rs); here are the rules.
use crate::model::{MEMBER_ID, PAIR_MESSAGE};
use std::sync::atomic::{AtomicU64, Ordering::SeqCst};

pub const TEXT: &str = "You are still in the room. Open Local Wireless.";
/// How long a room is kept.
pub const KEPT_MS: u64 = 60_000;
/// Two passes of a kept room further apart than this: the console slept between them.
pub const GAP_MS: u64 = 2_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase { Free, Kept, Asked, Cut, Bound, Leaving }

/// Which visit the room's sockets may be used in. A room is known by the visit it began in, for
/// good; once kept, it lives on in a later visit (`Bound`). Written by the room worker and the
/// game's scene hooks; atomics only.
#[derive(Default)]
pub struct Lease { room: AtomicU64, word: AtomicU64, armed: AtomicU64 }

const KEPT: u64 = 1;
/// The player chose something else: the worker still tells the members, then closes the room.
const ASKED: u64 = 2;
/// Another scene opens: from this instant nothing is sent or read.
const CUT: u64 = 3;
const BOUND: u64 = 4;
/// Its creator left while its hand-over runs: the room lives on for that alone.
const LEAVING: u64 = 5;

impl Lease {
    pub const fn new() -> Self { Self { room: AtomicU64::new(0), word: AtomicU64::new(0), armed: AtomicU64::new(0) } }
    fn change(&self, from: &[u64], to: u64) -> bool {
        self.word.fetch_update(SeqCst, SeqCst, |word| from.contains(&word).then_some(to)).is_ok()
    }
    /// Worker, on every full pass: the room to keep if the visit ends now, and whether its creator
    /// leaves it and hands it over. The end itself is the scene hook's, so the room's socket never
    /// meets a moment without a visit.
    pub fn arm(&self, room: Option<(u64, bool)>) {
        let Some((room, leaving)) = room else { return self.armed.store(0, SeqCst) };
        if self.room.load(SeqCst) != room {
            // The last kept room is long gone.
            self.armed.store(0, SeqCst);
            self.word.store(0, SeqCst);
            self.room.store(room, SeqCst);
        }
        self.armed.store(if leaving { LEAVING } else { KEPT }, SeqCst);
    }
    /// Scene hook: the room is kept for its player if the visit ends now.
    pub fn keeps_place(&self) -> bool { self.armed.load(SeqCst) == KEPT }
    /// Scene hook, before the visit ends.
    pub fn exit(&self) {
        let armed = self.armed.swap(0, SeqCst);
        if armed != 0 { self.word.store(armed, SeqCst); }
    }
    /// Scene hook: Local Wireless `visit` begins. Whether it takes the kept room.
    pub fn enter(&self, visit: u64) -> bool {
        if self.change(&[KEPT], visit << 3 | BOUND) { return true; }
        // Only the good-bye was still going out. It cannot accompany another visit.
        self.change(&[ASKED], CUT);
        false
    }
    pub fn ask(&self) { self.change(&[KEPT], ASKED); }
    pub fn cut(&self) { self.change(&[KEPT, ASKED], CUT); }
    /// Scene hook: the game builds a scene's parent. `stays`: the main menu's or Local
    /// Wireless's own. `at_main`: the main menu is up and was not left. One more parent follows
    /// every main menu by itself; another scene comes only after the main menu ended.
    pub fn parent(&self, stays: bool, at_main: bool) { if !stays && !at_main { self.cut(); } }
    /// Scene hook: Online opens. A hand-over ends here too.
    pub fn silence(&self) { self.change(&[KEPT, ASKED, LEAVING], CUT); }
    /// Worker: the kept room is gone. Whether a visit had taken it, and waits.
    pub fn free(&self) -> bool { self.word.swap(0, SeqCst) & 7 == BOUND }
    /// Worker: close the old transport, then release any visit waiting for the room.
    pub fn close(&self, drain: impl FnOnce()) -> bool {
        // The departure vote may wait for its reply. Withdraw the seat before surrendering it,
        // but keep Online out until the socket is gone.
        self.ask();
        drain();
        self.free()
    }
    pub fn phase(&self) -> Phase {
        match self.word.load(SeqCst) & 7 { KEPT => Phase::Kept, ASKED => Phase::Asked, CUT => Phase::Cut, BOUND => Phase::Bound, LEAVING => Phase::Leaving, _ => Phase::Free }
    }
    /// A kept room is not closed yet: no online service opens.
    pub fn held(&self) -> bool { matches!(self.phase(), Phase::Kept | Phase::Asked | Phase::Cut | Phase::Leaving) }
    /// The visit that `room` lives in now.
    pub fn current(&self, room: u64) -> u64 {
        let word = self.word.load(SeqCst);
        if word & 7 == BOUND && self.room.load(SeqCst) == room { word >> 3 } else { room }
    }
    /// Whether a room's socket may be used while the game is in `visit` (0: not in Local Wireless).
    pub fn permits(&self, room: u64, visit: u64) -> bool {
        room != 0 && (self.current(room) == visit
            || matches!(self.phase(), Phase::Kept | Phase::Asked | Phase::Leaving) && self.room.load(SeqCst) == room)
    }
}

/// The game's error message to its scenes, by its level: this one sends Local Wireless to the
/// main menu.
const LEAVE_LEVEL: u8 = 3;
/// This one ends the lobby and opens the Rooms List, where a player that leaves a lobby goes too.
const LIST_LEVEL: u8 = 2;
/// How long the screen may stay black on the way straight back to the Rooms List before the main menu opens instead.
pub const DIRECT_MS: u64 = 15_000;

/// What the Local Wireless parent does in this frame.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Step {
    /// The game's own frame.
    Stock,
    /// Nothing: the lobby is still being torn down, or the room is not ready.
    Wait,
    /// The visit ends for SSC, as at the main menu.
    Leave,
    /// The next visit begins, with the kept room.
    Enter,
    /// The game starts its local network again and opens the Rooms List.
    Rooms,
    /// The game leaves for the main menu, as without SSC.
    Main,
}

/// What a frame of the parent sees.
#[derive(Clone, Copy, Debug)]
pub struct Sight {
    /// The lobby's scenes are gone: the screen is black.
    pub gone: bool,
    /// So are its session and local network, by the game's own tests.
    pub quiet: bool,
    /// The game itself asked for another scene meanwhile.
    pub called: bool,
    /// The kept room, and whether its seat is there: not on its way to a new host.
    pub room: Phase,
    pub ready: bool,
    /// The new visit waits for the worker, and the worker has admitted the room.
    pub held: bool,
    pub admitted: bool,
}

/// 0.3.4: out of a lost lobby straight back to the Rooms List, without the main menu. The game's
/// message to leave Local Wireless stays with the parent; the old visit ends and the next one
/// begins in between, by the same rules as over the main menu. Written by the game's scene
/// thread; atomics only.
#[derive(Default)]
pub struct Direct { word: AtomicU64, last: AtomicU64, told: AtomicU64 }

const CLOSING: u64 = 1;
const AWAY: u64 = 2;
const BACK: u64 = 3;
/// The Rooms List is on its way: the parent is the game's again, the words are still up.
const LANDING: u64 = 4;
/// The lobby is still presenting its own pages, including full-black fades between them.
const PAGES: u64 = 5;

impl Direct {
    pub const fn new() -> Self { Self { word: AtomicU64::new(0), last: AtomicU64::new(0), told: AtomicU64::new(0) } }
    /// The game's error message reached the parent. `leaving`: the parent already leaves for the
    /// main menu. `keeps`: the room is kept for its player. Whether SSC takes the message.
    pub fn takes(&self, level: u8, leaving: bool, keeps: bool, now: u64) -> bool {
        if level != LEAVE_LEVEL || leaving { return false; }
        if self.active() { return true; }
        if keeps {
            self.last.store(now, SeqCst);
            self.word.store(now << 3 | CLOSING, SeqCst);
        }
        keeps
    }
    pub fn active(&self) -> bool { matches!(self.word.load(SeqCst) & 7, CLOSING | PAGES | AWAY | BACK) }
    /// One frame of the parent.
    pub fn step(&self, sight: Sight, now: u64) -> Step {
        let word = self.word.load(SeqCst);
        let stage = word & 7;
        if !self.active() { return Step::Stock; }
        // The time counts on the black screen: not while the game stands still under its error
        // window, and not while a page of the lobby, such as Results, waits for the player.
        let stood = now.saturating_sub(self.last.swap(now, SeqCst)) > GAP_MS;
        let since = if matches!(stage, CLOSING | PAGES) && (stood || !sight.gone) { now } else { word >> 3 };
        let took = now.saturating_sub(since);
        let (next, step) = match stage {
            _ if sight.called || took >= DIRECT_MS => (0, Step::Main),
            CLOSING | PAGES if !sight.gone => (PAGES, Step::Wait),
            CLOSING | PAGES if sight.quiet => (AWAY, Step::Leave),
            CLOSING | PAGES => (CLOSING, Step::Wait),
            AWAY if sight.room != Phase::Kept => (0, Step::Main),
            AWAY if sight.ready => (BACK, Step::Enter),
            BACK if !sight.held && sight.admitted => (LANDING, Step::Rooms),
            BACK if !sight.held => (0, Step::Main),
            stage => (stage, Step::Wait),
        };
        if matches!(step, Step::Rooms | Step::Main) { self.told.store(took << 2 | if step == Step::Rooms { 1 } else { 2 }, SeqCst); }
        self.word.store(if next == 0 { 0 } else { since << 3 | next }, SeqCst);
        step
    }
    /// Whether words belong on the game's black, from the lost lobby to the first frame of the
    /// Rooms List. They are drawn only where that black is full.
    pub fn words(&self) -> bool { !matches!(self.word.load(SeqCst) & 7, 0 | PAGES) }
    /// The Rooms List is drawn.
    pub fn landed(&self) { if self.word.load(SeqCst) & 7 == LANDING { self.word.store(0, SeqCst); } }
    /// The parent ends.
    pub fn cancel(&self) { self.word.store(0, SeqCst); }
    /// Worker, once each: where the way ended (true: at the Rooms List) and how long it took.
    pub fn told(&self) -> Option<(bool, u64)> {
        let word = self.told.swap(0, SeqCst);
        (word != 0).then_some((word & 3 == 1, word >> 2))
    }
}

/// The tick at which the game ended a lobby by its own error and stayed in Local Wireless. Written
/// by the game's message handler, read by the room worker.
#[derive(Default)]
pub struct Broken(AtomicU64);
impl Broken {
    pub const fn new() -> Self { Self(AtomicU64::new(0)) }
    /// Scene hook: the game's error message to its scenes.
    pub fn message(&self, level: u8, tick: u64) { if level == LIST_LEVEL { self.0.store(tick, SeqCst); } }
    pub fn at(&self) -> u64 { self.0.load(SeqCst) }
}

/// Tells a lobby that was lost from one the player left: leaving goes by the Rooms List.
#[derive(Default)]
pub struct Lobby { last: u64, began: u64 }
impl Lobby {
    /// Every full worker pass. `list`: the tick of the last Rooms List frame.
    pub fn observe(&mut self, in_lobby: bool, now: u64, list: u64) {
        if in_lobby {
            if self.last == 0 { self.began = now; }
            self.last = now;
        } else if list > self.last { self.last = 0; }
    }
    /// Whether the game's own error ended the last lobby, `broken` being the tick of the last one.
    pub fn broke(&self, broken: u64) -> bool { self.began != 0 && broken > self.began }
    /// Whether a visit that ends now ends out of a lobby.
    pub fn lost(&self) -> bool { self.last != 0 }
}

/// What becomes of a room by code whose visit ends now. None: it ends. `Some(false)`: it is kept
/// for its player. `Some(true)`: it lives on for its creator's hand-over alone. `lost`: out of a
/// lost lobby. `running`: a hand-over runs, and `waiting`: this creator's leaving waits on it.
/// `heirs`: its creator could begin one now, with a member in the room.
pub fn keeps(lost: bool, running: bool, waiting: bool, heirs: bool) -> Option<bool> {
    if running { return waiting.then_some(true); }
    if lost { return Some(false); }
    heirs.then_some(true)
}

/// Why a kept room ends now. `other_room`: this console has, looks for or asks for another room.
pub fn ended(phase: Phase, since: u64, last: u64, now: u64, other_room: bool, io: bool) -> Option<&'static str> {
    match phase {
        Phase::Asked | Phase::Cut => return Some("menu"),
        Phase::Free => return Some("freed"),
        Phase::Kept | Phase::Bound | Phase::Leaving => (),
    }
    if other_room { return Some("new_room"); }
    if !io { return Some("io"); }
    if now < last || now - last > GAP_MS { return Some("sleep"); }
    (now.saturating_sub(since) >= KEPT_MS).then_some("timeout")
}

/// The adapter's `PairKind::Stream`: a game packet between two members that may be lost.
const STREAM: u8 = 9;

/// Whether a room message is the game's: a game packet, a Local Wireless message, or a game
/// packet between two members. A kept room's host drops these and hands on everything else.
pub fn game(message: &[u8]) -> bool {
    match message.first() {
        Some(5 | 6) => true,
        Some(&PAIR_MESSAGE) => message.get(1 + MEMBER_ID + 5) == Some(&STREAM),
        _ => false,
    }
}

#[cfg(test)]
mod tests;
