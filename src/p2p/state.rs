//! Read-only `ssc.p2p/3` state for the optional ssbu-hw-bridge registry: where a room by code
//! stands. Classes, counts and times only. Never the code, an address, a port, an id, a nonce
//! or the password: a test that needs the code reads it from the screen, as a person does.
//! The room worker does relaxed atomic stores; the same worker builds and publishes the block.
//! Also the SSC side of the adapter's room: the host line for each code snapshot, the
//! phase and the timing marks, all without the adapter's types so the host tests
//! reach them.
use core::{
    fmt::Write,
    sync::atomic::{AtomicU32, AtomicU64, Ordering::Relaxed},
};

use super::findable::Why;
use crate::{mode_state::Buf, model::Occupancy};

pub const NAME: &[u8] = b"ssc.p2p";
pub const SCHEMA_ID: u32 = 19;
pub const VERSION: u32 = 3;
pub const MAX_PAYLOAD: usize = 448;
/// Change-only, at most once every 250 ms.
pub const INTERVAL_MS: u64 = 250;
/// Ruling 1407 (operator, word for word, the same in Eden): the line while the core's volunteer
/// search runs, after direct and members failed and the room was found.
pub const LOOKING_FOR_VOLUNTEER: &str = "Looking for a volunteer…";

/// The host's line while its code is of no use to anyone: the network is away, or the DHT does not
/// answer or takes no record (`findable`).
// restriction: HOST-NOT-FINDABLE
const NOT_FINDABLE: &str = "Players can't find the room. Reconnecting…";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State { Idle, Deriving, Dht, Waiting, Punching, Connected, Failed }
const STATE_NAMES: [&str; 7] = ["idle", "deriving", "dht", "waiting", "punching", "connected", "failed"];
const ROLE_NAMES: [&str; 3] = ["none", "host", "guest"];
/// Why an attempt ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End { None, CodeExpired, NoRoom, NoDirectPath, DhtUnreachable, Socket, Memory, Cancelled, Stopped, Unverified, Full, UpdateNeeded, LanOnline }
const END_NAMES: [&str; 13] = ["none", "code_expired", "no_room", "no_direct_path", "dht_unreachable", "socket", "memory", "cancelled", "stopped", "unverified", "room_full", "update_needed", "lan_online"];

impl End {
    /// The worker's failure token; `room_status` turns it into the text on screen.
    pub fn token(self) -> &'static str {
        match self {
            Self::None | Self::Cancelled => "p2p_cancelled",
            Self::CodeExpired => "p2p_code_expired",
            Self::NoRoom => "p2p_no_room",
            Self::NoDirectPath => "p2p_no_direct_path",
            Self::DhtUnreachable => "p2p_dht_unreachable",
            Self::Socket => "socket_open",
            Self::Memory => "p2p_memory",
            Self::Stopped => "p2p_stopped",
            Self::Unverified => "p2p_unverified",
            Self::Full => "p2p_room_full",
            Self::UpdateNeeded => "p2p_update_needed",
            Self::LanOnline => "p2p_lan_online",
        }
    }
}

/// The adapter's room lifecycle (`Availability`) in SSC's terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Room { Open, Full, Paused, Expired, Closed }

/// Why a room that no longer admits ended, or None while it runs.
///
/// A host's room that is full or paused runs on, and so does one whose admission expired or
/// closed while guests hold seats (`occupied`): only new players can no longer find it. An
/// empty one ends with its admission.
///
/// A guest's room closes when its join window ends (`occupied` is unused). No record of the
/// host under the typed code means a wrong or old code, but only when the DHT demonstrably
/// worked (`worked`: a token, an acknowledgement or a peer record was seen). A window that
/// closes without any of them never reached the DHT. A peer record alone is a hint anyone can
/// leave on the public DHT: only a host that answered the guest's Hello with its Challenge
/// (`answered`) is a player of the room, and only then is the missing rest a missing path. A
/// hint nobody stood behind ends as unverified.
pub fn ended(host: bool, room: Room, occupied: bool, peer_seen: bool, answered: bool, worked: bool) -> Option<End> {
    match (room, host) {
        (Room::Open | Room::Paused, _) | (Room::Full, true) => None,
        (Room::Expired | Room::Closed, true) if occupied => None,
        (Room::Expired, true) => Some(End::CodeExpired),
        (_, true) => Some(End::NoDirectPath),
        (_, false) if peer_seen && answered => Some(End::NoDirectPath),
        (_, false) if peer_seen => Some(End::Unverified),
        (_, false) if !worked => Some(End::DhtUnreachable),
        (_, false) => Some(End::NoRoom),
    }
}

/// What a guest is told when its join ended with `end`. A host that proved the code and
/// answered that every seat is taken ends the join as full. A join that met only frames of
/// another protocol revision, where it would otherwise report a missing room or path, ends
/// as an update that one of the two builds needs.
pub fn guest_end(end: End, full: bool, incompatible_frames: u32) -> End {
    match end {
        _ if full => End::Full,
        End::NoRoom | End::Unverified | End::NoDirectPath if incompatible_frames != 0 => End::UpdateNeeded,
        other => other,
    }
}
/// Every seed name is resolved: with no seed taken, no qualified LAN and nothing yet that
/// shows the DHT worked (a token, an acknowledgement or a peer record, sticky for the attempt),
/// there is no route at all, unless the adapter still works from cached contacts
/// (`Progress::cache_bootstrap_active` from the current tick).
pub fn unreachable(seeded: bool, lan: bool, worked: bool, cache_active: bool) -> bool {
    !seeded && !lan && !worked && !cache_active
}

/// The adapter's `code_display()` after a tick, in SSC's terms.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Display { Inactive, Refreshing, Current([u8; 8], u32), Lost(Why) }

/// One worker observation of the attempt, after a tick.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct View {
    /// The worker has built the adapter's room (keys derived, DHT node up).
    pub opened: bool,
    /// The adapter's own times of the first acknowledged announce and of the first one from a
    /// close node, already in milliseconds since SSC accepted Create or Join.
    pub first_ack_ms: Option<u64>,
    pub first_close_ack_ms: Option<u64>,
    pub peer_seen: bool,
    pub display: Display,
}

impl View {
    pub const fn new() -> Self {
        Self { opened: false, first_ack_ms: None, first_close_ack_ms: None, peer_seen: false, display: Display::Inactive }
    }
}

impl Default for View {
    fn default() -> Self { Self::new() }
}

impl State {
    /// The phase of a running attempt. A host waits once a close node acknowledged its first
    /// code (the moment the code first appears); a refresh later does not step it back.
    pub fn of(host: bool, view: &View) -> Self {
        if !view.opened { return Self::Deriving; }
        if view.peer_seen { return Self::Punching; }
        let published = if host { view.first_close_ack_ms } else { view.first_ack_ms };
        if published.is_some() { Self::Waiting } else { Self::Dht }
    }
}

/// One step of the adapter's mark queue (`secure::mark`), in SSC's terms: the worker maps
/// the adapter's own constants onto these.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Overflow, Derive, Published, Ready, PeerSeen, PunchSent, PunchReceived, Confirmed,
    NextPrepared, NextAck, NextReady, Refreshing,
    /// The main record's token, announce and ack, then the Ready and Hello exchange.
    MainToken, MainAnnounce, MainAck, ReadySent, ReadyReceived, HelloSent, HelloDirect, HelloAfterReady,
    ChallengeSent, ChallengeReceived, HelloRetryAdvanced,
    /// What became of the Hello that was brought forward: sent, put off, or failed.
    HelloRetrySent, HelloRetryDeferred, HelloRetryFailed,
    /// The guest's own Hello to the LAN: sent, failed to send, or answered by a Challenge.
    LanSolicitSent, LanSolicitFailed, LanSolicitChallenge,
    /// A step this build does not know.
    Other,
}

impl Step {
    /// The name in `p2p <name> ms=`. Names the harness already reads stay as they were.
    pub fn name(self) -> &'static str {
        match self {
            Self::Overflow => "marks_overflow",
            Self::Derive => "derive",
            Self::Published => "published",
            Self::Ready => "ready",
            Self::PeerSeen => "peer_seen",
            Self::PunchSent => "punch_sent",
            Self::PunchReceived => "punch_received",
            Self::Confirmed => "confirmed",
            Self::NextPrepared => "next_prepared",
            Self::NextAck => "next_ack",
            Self::NextReady => "next_ready",
            Self::Refreshing => "code_refreshing",
            Self::MainToken => "main_token",
            Self::MainAnnounce => "main_announce",
            Self::MainAck => "main_ack",
            Self::ReadySent => "ready_sent",
            Self::ReadyReceived => "ready_received",
            Self::HelloSent => "hello_sent",
            Self::HelloDirect => "hello_direct",
            Self::HelloAfterReady => "hello_after_ready",
            Self::ChallengeSent => "challenge_sent",
            Self::ChallengeReceived => "challenge_received",
            Self::HelloRetryAdvanced => "hello_retry_advanced",
            Self::HelloRetrySent => "hello_retry_sent",
            Self::HelloRetryDeferred => "hello_retry_deferred",
            Self::HelloRetryFailed => "hello_retry_failed",
            Self::LanSolicitSent => "lan_solicit_sent",
            Self::LanSolicitFailed => "lan_solicit_failed",
            Self::LanSolicitChallenge => "lan_solicit_challenge",
            Self::Other => "mark_other",
        }
    }
}

/// The timing of one attempt: the adapter's marks as milliseconds since SSC accepted Create or
/// Join, and SSC's own mark of a code reaching the host's screen. Only a step name and a time
/// leave this.
#[derive(Default)]
pub struct Marks {
    /// Milliseconds from SSC accepting Create or Join to the time the adapter's room was built
    /// with; the adapter counts from there.
    offset: u64,
    overflowed: bool,
    /// The host was heard on this socket: its Ready, or an answer to a Hello.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub heard: bool,
    /// The code on the screen, while one is.
    code: Option<[u8; 8]>,
}

impl Marks {
    /// `accepted` is when SSC accepted Create or Join; `origin` the `now_ms` handed into the
    /// adapter's `new()`, sampled before the keys are derived. The adapter counts from
    /// `origin`, so the derivation is counted once, by the adapter.
    pub fn since(accepted: u64, origin: u64) -> Self { Self { offset: origin.saturating_sub(accepted), ..Self::default() } }

    /// Both the progress snapshot and the queue start at the same pre-derivation origin.
    pub fn at(&self, elapsed_ms: u64) -> u64 { self.offset.saturating_add(elapsed_ms) }

    /// The line for one drained record. An overflow is one line without a time, once per
    /// attempt: the attempt's timing row is incomplete.
    pub fn line(&mut self, step: Step, elapsed_ms: u32) -> Option<String> {
        if step == Step::Overflow {
            if self.overflowed { return None; }
            self.overflowed = true;
            return Some("p2p marks_overflow".into());
        }
        Some(format!("p2p {} ms={}", step.name(), self.at(u64::from(elapsed_ms))))
    }

    /// SSC's mark: a code that was not on the host's screen is now, at `elapsed` since SSC
    /// accepted Create or Join, sampled when the status line the frame draws was stored.
    pub fn shown(&mut self, shown: Shown, elapsed: u64) -> Option<String> {
        let code = match shown { Shown::Code(code, _, _) => Some(code), Shown::Refreshing => None, Shown::Lost(_) => return None };
        let new = code.is_some() && code != self.code;
        self.code = code;
        new.then(|| format!("p2p code_shown ms={elapsed}"))
    }
}

/// What the adapter shows of this attempt, counts only. `acks` and `published` are its own
/// figures for our current main record (acknowledged announces, refreshes included, and nodes
/// holding a fresh acknowledgement), `held` the traversal sends its limiter held back.
/// `peer_seen` and `peer_sym_seen` say an eligible record of the peer arrived, and `legacy`
/// counts frames of an older protocol revision that were set aside.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally { pub acks: u16, pub published: u16, pub held: u32, pub peer_seen: bool, pub peer_sym_seen: bool, pub legacy: u16 }

impl Tally {
    /// The adapter's figures, capped rather than wrapped.
    pub fn new(acks: u32, published: u32, held: u32, peer_seen: bool, peer_sym_seen: bool, legacy: u32) -> Self {
        Self { acks: acks.min(0xffff) as u16, published: published.min(0xffff) as u16, held, peer_seen, peer_sym_seen, legacy: legacy.min(0xffff) as u16 }
    }
}

/// One instance, `P2P`.
pub struct Taps { word: AtomicU32, code_s: AtomicU32, connect_ms: AtomicU32, generation: AtomicU32, tally: [AtomicU32; 3], accepted: AtomicU64 }

pub static P2P: Taps = Taps::new();

impl Taps {
    pub const fn new() -> Self {
        Self {
            word: AtomicU32::new(0), code_s: AtomicU32::new(0), connect_ms: AtomicU32::new(0), generation: AtomicU32::new(0),
            tally: [AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0)], accepted: AtomicU64::new(0),
        }
    }

    /// A new attempt, accepted at `now_ms`: `host` or guest. A guest has its typed code in hand.
    pub fn begin(&self, host: bool, now_ms: u64) {
        self.generation.fetch_add(1, Relaxed);
        self.code_s.store(0, Relaxed);
        self.tally(Tally::default());
        self.connect_ms.store(0, Relaxed);
        self.accepted.store(now_ms, Relaxed);
        self.word.store(State::Deriving as u32 | (1 + u32::from(!host)) << 4 | u32::from(!host) << 12, Relaxed);
    }

    /// Milliseconds since the running attempt was accepted.
    pub fn elapsed(&self, now_ms: u64) -> u64 { now_ms.saturating_sub(self.accepted.load(Relaxed)) }


    /// The running attempt's phase.
    pub fn progress(&self, state: State) {
        let word = self.word.load(Relaxed);
        self.word.store(word & !0xf | state as u32, Relaxed);
    }

    /// The host's code line: digits on screen and their whole seconds left, or none.
    pub fn shown(&self, shown: Shown) {
        let word = self.word.load(Relaxed);
        let (present, seconds) = match shown { Shown::Code(_, _, seconds) => (true, seconds), Shown::Refreshing | Shown::Lost(_) => (false, None) };
        self.code_s.store(seconds.map_or(0, |seconds| u32::from(seconds) + 1), Relaxed);
        self.word.store(word & !(1 << 12) | u32::from(present) << 12, Relaxed);
    }

    /// The adapter's counts of the running attempt. They stay readable after it ends.
    pub fn tally(&self, tally: Tally) {
        self.tally[0].store(u32::from(tally.acks) | u32::from(tally.published) << 16, Relaxed);
        self.tally[1].store(u32::from(tally.peer_seen) | u32::from(tally.peer_sym_seen) << 1 | u32::from(tally.legacy) << 16, Relaxed);
        self.tally[2].store(tally.held, Relaxed);
    }

    pub fn tallied(&self) -> Tally {
        let (own, peer) = (self.tally[0].load(Relaxed), self.tally[1].load(Relaxed));
        Tally { acks: own as u16, published: (own >> 16) as u16, held: self.tally[2].load(Relaxed), peer_seen: peer & 1 != 0, peer_sym_seen: peer & 2 != 0, legacy: (peer >> 16) as u16 }
    }

    /// Verified and handed to the room transport. The code is no longer shown.
    pub fn connected(&self, connect_ms: u64) {
        let word = self.word.load(Relaxed);
        self.connect_ms.store(connect_ms.min(u64::from(u32::MAX - 1)) as u32 + 1, Relaxed);
        self.code_s.store(0, Relaxed);
        self.word.store(word & !0xf & !(1 << 12) | State::Connected as u32, Relaxed);
    }

    /// A host's search ended while its room has members: the room is still connected, and
    /// it shows no code any more. The time of the first connection stays.
    pub fn occupied(&self) {
        let word = self.word.load(Relaxed);
        self.code_s.store(0, Relaxed);
        self.word.store(word & !0xf & !(1 << 12) & !(0xf << 16) | State::Connected as u32, Relaxed);
    }

    /// The attempt ended without a room. The code is withdrawn.
    pub fn ended(&self, end: End) {
        let word = self.word.load(Relaxed);
        let state = if end == End::None { State::Idle } else { State::Failed };
        self.code_s.store(0, Relaxed);
        self.word.store(word & !0xf & !(1 << 12) & !(0xf << 16) | state as u32 | (end as u32) << 16, Relaxed);
    }

    pub fn snapshot(&self) -> Snapshot {
        let word = self.word.load(Relaxed);
        Snapshot {
            state: (word & 0xf) as u8, role: (word >> 4 & 3) as u8, code: word & 1 << 12 != 0, end: (word >> 16 & 0xf) as u8,
            code_s: self.code_s.load(Relaxed), connect_ms: self.connect_ms.load(Relaxed), generation: self.generation.load(Relaxed), tally: self.tallied(),
        }
    }
}

impl Default for Taps {
    fn default() -> Self { Self::new() }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot { state: u8, role: u8, code: bool, end: u8, code_s: u32, connect_ms: u32, generation: u32, tally: Tally }

fn name(names: &'static [&'static str], code: u8) -> &'static str {
    names.get(usize::from(code)).copied().unwrap_or("unknown")
}

/// The bridge's fixed prefix (`focus` is the state) and then one `key=value` per line.
pub fn encode(out: &mut [u8], rev: u64, s: &Snapshot) -> Option<usize> {
    let mut buf = Buf::new(out);
    let state = name(&STATE_NAMES, s.state);
    let _ = writeln!(buf, "schema=ssc.p2p/3\nrev={rev}\nboot=0\nack=0\nack.result=unsupported\nfocus={state}");
    let _ = writeln!(buf, "p2p.state={state}\np2p.gen={}\np2p.role={}\np2p.code={}", s.generation, name(&ROLE_NAMES, s.role), if s.code { "present" } else { "absent" });
    let _ = match s.code_s {
        0 => writeln!(buf, "p2p.code_s=none"),
        seconds => writeln!(buf, "p2p.code_s={}", seconds - 1),
    };
    let _ = writeln!(buf, "p2p.cause={}\np2p.acks={}\np2p.published={}\np2p.held={}\np2p.peer_seen={}\np2p.peer_sym_seen={}\np2p.legacy_frames={}",
                     name(&END_NAMES, s.end), s.tally.acks, s.tally.published, s.tally.held, u8::from(s.tally.peer_seen), u8::from(s.tally.peer_sym_seen), s.tally.legacy);
    let _ = match s.connect_ms {
        0 => writeln!(buf, "p2p.connect_ms=unknown"),
        ms => writeln!(buf, "p2p.connect_ms={}", ms - 1),
    };
    buf.finish()
}

/// Change-only publishing, at most once every `INTERVAL_MS`.
#[derive(Default)]
pub struct Publisher { last: Option<Snapshot>, next_ms: u64, rev: u64 }

impl Publisher {
    pub fn service(&mut self, snapshot: Snapshot, now_ms: u64, out: &mut [u8], send: impl FnOnce(&[u8]) -> bool) {
        if now_ms < self.next_ms || self.last == Some(snapshot) { return; }
        self.next_ms = now_ms + INTERVAL_MS;
        let rev = self.rev + 1;
        let Some(len) = encode(out, rev, &snapshot) else { return };
        if send(&out[..len]) {
            self.rev = rev;
            self.last = Some(snapshot);
        }
    }
}

/// What a host shows for its code. The digits go to the status line only: never to a log, a
/// Bridge key or a file.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Shown {
    /// The digits, whether a DHT node has acknowledged their record, and the whole seconds
    /// left before the code changes (none for a code that does not change).
    Code([u8; 8], bool, Option<u16>),
    /// No acknowledged current code: there are no digits to pass on.
    Refreshing,
    /// There is a code, and nobody can find the room with it now (`findable`).
    Lost(Why),
}

impl Shown {
    /// The host line for one display snapshot: the digits only in the Current state, which the
    /// adapter reaches only with a close node's acknowledgement, with its own countdown.
    pub fn of(display: Display) -> Self {
        match display {
            Display::Current(code, seconds) => Shown::Code(code, true, Some(seconds.min(u32::from(u16::MAX)) as u16)),
            Display::Inactive | Display::Refreshing => Shown::Refreshing,
            Display::Lost(why) => Shown::Lost(why),
        }
    }

    /// The status line of a host whose room holds `room`. The code stays on screen while
    /// players are inside, since more of them can join with it; the count of players then
    /// stands where the line says it is waiting.
    pub fn line(&self, room: Occupancy) -> String {
        let joined = room.members > 1;
        match *self {
            Shown::Code(code, published, seconds) => {
                let left = seconds.map(|seconds| format!("{}:{:02} · ", seconds / 60, seconds % 60)).unwrap_or_default();
                let code = super::code::shown(&code);
                match (published, joined) {
                    (false, _) => format!("Room code: {code} · {left}publishing…"),
                    (true, false) => format!("Room code: {code} · {left}waiting for players"),
                    (true, true) => format!("Room code: {code} · {left}{room}"),
                }
            }
            Shown::Refreshing if joined => format!("Refreshing code… · {room}"),
            Shown::Refreshing => "Refreshing code…".into(),
            Shown::Lost(_) if joined => format!("{NOT_FINDABLE} · {room}"),
            Shown::Lost(_) => NOT_FINDABLE.into(),
        }
    }

    /// The code on the game's own two screens, where the host refreshes it with `press`
    /// ("Press L3"), which stands on a line of its own; the count says in short whether somebody
    /// is in the room. None while there is no code to replace.
    pub fn button_line(&self, room: Occupancy, press: &str) -> Option<String> {
        let Shown::Code(code, true, Some(seconds)) = *self else { return None };
        Some(format!("Room code: {} · {}:{:02} · {room}\n{press} to refresh code", super::code::shown(&code), seconds / 60, seconds % 60))
    }

    /// The part of the line that may reach `events.log`: no digit, no seconds.
    pub fn fixed(&self) -> &'static str {
        match self {
            Shown::Code(_, false, _) => "Room code, publishing",
            Shown::Code(_, true, _) => "Room code",
            Shown::Refreshing => "Refreshing code",
            Shown::Lost(Why::Silent) => "Room not findable, no answer",
            Shown::Lost(Why::Unconfirmed) => "Room not findable, not confirmed",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ruling 1407: the operator's words, unchanged, and they fit the status line (96 units).
    #[test]
    fn the_volunteer_search_line_is_the_operators_text() {
        assert_eq!(LOOKING_FOR_VOLUNTEER, "Looking for a volunteer\u{2026}");
        assert!(LOOKING_FOR_VOLUNTEER.encode_utf16().count() <= 96);
    }

    /// On the Rooms List and in the waiting room the host's code stands first, and the line under
    /// it says what to press.
    #[test]
    fn the_line_on_the_two_game_screens_names_the_button_and_fits_both_panes() {
        use crate::game_integration::smash::new_code_input::RefreshButton;
        let code = *b"12345678";
        let (alone, two) = (Occupancy { members: 1, capacity: 4 }, Occupancy { members: 2, capacity: 4 });
        let live = Shown::Code(code, true, Some(252));
        assert_eq!(live.button_line(alone, "Press L3").as_deref(), Some("Room code: 1234-5678 · 4:12 · 1/4\nPress L3 to refresh code"));
        assert_eq!(live.button_line(two, "Hold X+Y").as_deref(), Some("Room code: 1234-5678 · 4:12 · 2/4\nHold X+Y to refresh code"));
        for shown in [Shown::Refreshing, Shown::Code(code, false, Some(9)), Shown::Code(code, true, None)] {
            assert_eq!(shown.button_line(two, "Press L3"), None, "no published code with a timer, no button");
        }
        // Every choice fits both panes: the game's font takes at most 0.6 of its x size per letter
        // (0.56 measured on both screens).
        use crate::dashboard_layout::{screen_line, LIST_LINE, WAITING_LINE};
        for press in RefreshButton::ALL.into_iter().flat_map(|b| [b.press(false), b.press(true)]).flatten() {
            let text = live.button_line(two, press).unwrap();
            assert!(text.len() < 96 && text.lines().count() == 2, "{text}");
            assert!(text.lines().next().unwrap().chars().count() > text.lines().nth(1).unwrap().chars().count(), "the code's line is the longer one");
            for (list, (width, _)) in [(true, LIST_LINE), (false, WAITING_LINE)] {
                let (_, font) = screen_line(list, true);
                for line in text.lines() { assert!(line.chars().count() as f32 * 0.6 * font.0 <= width, "{line} at {}", font.0); }
            }
        }
    }

    #[test]
    fn the_host_line_shows_the_code_its_seconds_left_and_the_refreshing_state_and_logs_no_digit() {
        let code = *b"12345678";
        let alone = Occupancy { members: 1, capacity: 4 };
        assert_eq!(Shown::Code(code, false, None).line(alone), "Room code: 1234-5678 · publishing…");
        assert_eq!(Shown::Code(code, true, None).line(alone), "Room code: 1234-5678 · waiting for players");
        assert_eq!(Shown::Code(code, true, Some(30)).line(alone), "Room code: 1234-5678 · 0:30 · waiting for players");
        assert_eq!(Shown::Code(code, true, Some(300)).line(alone), "Room code: 1234-5678 · 5:00 · waiting for players", "minutes and seconds");
        assert_eq!(Shown::Code(code, true, Some(61)).line(alone), "Room code: 1234-5678 · 1:01 · waiting for players");
        assert_eq!(Shown::Code(code, false, Some(1)).line(alone), "Room code: 1234-5678 · 0:01 · publishing…");
        assert_eq!(Shown::Refreshing.line(alone), "Refreshing code…");
        // With players inside, their count stands where the line said it was waiting.
        let two = Occupancy { members: 2, capacity: 4 };
        let full = Occupancy { members: 4, capacity: 4 };
        assert_eq!(Shown::Code(code, true, Some(299)).line(two), "Room code: 1234-5678 · 4:59 · 2/4");
        assert_eq!(Shown::Code(code, true, None).line(full), "Room code: 1234-5678 · 4/4");
        assert_eq!(Shown::Code(code, false, Some(9)).line(two), "Room code: 1234-5678 · 0:09 · publishing…");
        assert_eq!(Shown::Refreshing.line(two), "Refreshing code… · 2/4");
        // The longest line fits the 96-byte value the frame copies.
        let most = Occupancy { members: u32::MAX, capacity: u32::MAX };
        for room in [alone, most] {
            for shown in [Shown::Code(code, true, Some(u16::MAX)), Shown::Code(code, false, Some(u16::MAX)), Shown::Refreshing] {
                assert!(shown.line(room).len() < 96);
            }
        }
        for shown in [Shown::Code(code, false, Some(7)), Shown::Code(code, true, Some(7)), Shown::Refreshing] {
            assert!(!shown.fixed().bytes().any(|byte| byte.is_ascii_digit()), "{}", shown.fixed());
        }
    }

    /// A code nobody can find the room with is not shown, and the line says so. The longest is
    /// no longer than the longest line of a code, which fits the game's own two screens.
    #[test]
    fn a_room_nobody_can_find_says_so_and_shows_no_digit() {
        let (alone, two) = (Occupancy { members: 1, capacity: 4 }, Occupancy { members: 2, capacity: 4 });
        let longest = Shown::Code(*b"12345678", true, Some(300)).line(alone).chars().count();
        for (why, log) in [(Why::Silent, "Room not findable, no answer"), (Why::Unconfirmed, "Room not findable, not confirmed")] {
            let shown = Shown::of(Display::Lost(why));
            assert_eq!(shown.line(alone), "Players can't find the room. Reconnecting…");
            assert_eq!(shown.line(two), "Players can't find the room. Reconnecting… · 2/4");
            assert_eq!(shown.fixed(), log, "the reason's class only");
            assert!(!shown.line(alone).bytes().any(|byte| byte.is_ascii_digit()));
            assert!(shown.line(two).chars().count() <= longest);
            // Nor the host's button, which would replace a code nobody sees.
            assert_eq!(shown.button_line(two, "Press L3"), None);
            // The Bridge reads it as no code.
            let taps = Taps::new();
            taps.begin(true, 0);
            taps.shown(Shown::Code(*b"12345678", true, Some(60)));
            taps.shown(shown);
            assert!(!taps.snapshot().code && taps.snapshot().code_s == 0);
        }
    }

    /// The code that comes back is the one that was there: no second `p2p code_shown`, so the
    /// change stays one line in events.log.
    #[test]
    fn a_code_that_comes_back_is_not_a_new_one() {
        let mut marks = Marks::default();
        let code = |n: u8| Shown::Code([b'0' + n; 8], true, Some(200));
        assert_eq!(marks.shown(code(1), 1_000).as_deref(), Some("p2p code_shown ms=1000"));
        assert_eq!(marks.shown(Shown::Lost(Why::Silent), 20_000), None);
        assert_eq!(marks.shown(code(1), 60_000), None);
        assert_eq!(marks.shown(Shown::Lost(Why::Silent), 90_000), None);
        assert_eq!(marks.shown(code(2), 95_000).as_deref(), Some("p2p code_shown ms=95000"), "a new one is");
    }

    #[test]
    fn digits_appear_only_for_a_current_code_and_the_log_text_stays_the_same_as_seconds_pass() {
        let code = *b"00012345";
        assert!(Shown::of(Display::Current(code, 30)) == Shown::Code(code, true, Some(30)));
        assert!(Shown::of(Display::Current(code, 1)) == Shown::Code(code, true, Some(1)));
        assert!(Shown::of(Display::Current(code, 300)) == Shown::Code(code, true, Some(300)), "a five-minute code keeps its seconds");
        assert!(Shown::of(Display::Current(code, 70_000)) == Shown::Code(code, true, Some(u16::MAX)), "capped, not wrapped");
        assert!(Shown::of(Display::Refreshing) == Shown::Refreshing);
        assert!(Shown::of(Display::Inactive) == Shown::Refreshing, "no room: no digits");
        // The status line changes every second; the text that may reach events.log does not.
        let fixed: Vec<_> = (1..=30).map(|seconds| Shown::of(Display::Current(code, seconds)).fixed()).collect();
        assert!(fixed.iter().all(|text| *text == "Room code"));
        let alone = Occupancy { members: 1, capacity: 4 };
        assert_ne!(Shown::of(Display::Current(code, 30)).line(alone), Shown::of(Display::Current(code, 29)).line(alone));
        assert!(!Shown::of(Display::Refreshing).line(alone).bytes().any(|byte| byte.is_ascii_digit()));
    }

    #[test]
    fn the_phase_follows_the_adapters_progress_and_a_refresh_does_not_step_it_back() {
        let mut view = View::new();
        assert_eq!((State::of(true, &view), State::of(false, &view)), (State::Deriving, State::Deriving));
        view.opened = true;
        assert_eq!((State::of(true, &view), State::of(false, &view)), (State::Dht, State::Dht));
        view.first_ack_ms = Some(900);
        assert_eq!((State::of(true, &view), State::of(false, &view)), (State::Dht, State::Waiting), "a host waits for a close node");
        view.first_close_ack_ms = Some(1_400);
        view.display = Display::Refreshing;
        assert_eq!(State::of(true, &view), State::Waiting);
        view.peer_seen = true;
        assert_eq!((State::of(true, &view), State::of(false, &view)), (State::Punching, State::Punching));
    }

    #[test]
    fn a_room_that_is_no_longer_open_ends_with_a_reason_of_its_own() {
        use Room::*;
        for host in [true, false] { for answered in [true, false] { for worked in [true, false] { assert_eq!(ended(host, Open, false, true, answered, worked), None); } } }
        for occupied in [true, false] {
            assert_eq!(ended(true, Full, occupied, true, true, true), None, "a full room runs on");
            assert_eq!(ended(true, Paused, occupied, true, true, true), None, "a match is being played");
        }
        // Admission that expired or closed ends an empty room and leaves an occupied one.
        assert_eq!(ended(true, Expired, true, true, true, true), None);
        assert_eq!(ended(true, Closed, true, true, true, true), None);
        // A guest that learns the room is full, or that met another revision only.
        assert_eq!(guest_end(End::NoDirectPath, true, 0), End::Full);
        assert_eq!(guest_end(End::NoRoom, true, 3), End::Full);
        for end in [End::NoRoom, End::Unverified, End::NoDirectPath] {
            assert_eq!(guest_end(end, false, 1), End::UpdateNeeded);
            assert_eq!(guest_end(end, false, 0), end);
        }
        for end in [End::DhtUnreachable, End::Memory, End::Cancelled, End::CodeExpired] { assert_eq!(guest_end(end, false, 9), end); }
        // A host's reasons do not depend on what the DHT showed.
        for worked in [true, false] {
            assert_eq!(ended(true, Expired, false, false, false, worked), Some(End::CodeExpired));
            assert_eq!(ended(true, Closed, false, false, false, worked), Some(End::NoDirectPath));
        }
        assert_eq!(ended(false, Closed, false, false, false, true), Some(End::NoRoom), "wrong or old code: the DHT answered and holds no record under it");
        assert_eq!(ended(false, Closed, false, false, false, false), Some(End::DhtUnreachable), "nothing ever answered");
    }

    #[test]
    fn a_guest_that_saw_only_an_unverified_record_is_not_told_about_another_player() {
        use Room::*;
        for worked in [true, false] {
            // A record under the code and no Challenge from a host. Seen with a wrong code.
            assert_eq!(ended(false, Closed, false, true, false, worked), Some(End::Unverified));
            // The host answered the Hello and the exchange still did not finish: a path is missing.
            assert_eq!(ended(false, Closed, false, true, true, worked), Some(End::NoDirectPath));
        }
        // A Challenge without a record (same network) changes neither of the other two endings.
        assert_eq!(ended(false, Closed, false, false, true, true), Some(End::NoRoom));
        assert_eq!(ended(false, Closed, false, false, true, false), Some(End::DhtUnreachable));
        // A host never ends unverified.
        for answered in [true, false] { assert_eq!(ended(true, Closed, false, true, answered, true), Some(End::NoDirectPath)); }
    }

    #[test]
    fn exhausted_bootstrap_fails_only_without_a_seed_a_lan_or_an_acknowledgement() {
        assert!(unreachable(false, false, false, false));
        for (seeded, lan, acknowledged) in [(true, false, false), (false, true, false), (false, false, true)] {
            assert!(!unreachable(seeded, lan, acknowledged, false));
        }
    }

    #[test]
    fn zero_dns_answers_keep_an_attempt_while_cached_contacts_are_active_and_end_it_as_before_without_them() {
        // Off, cold, empty and invalid caches all leave the adapter's flag false: the end is
        // the rule without cached contacts exactly, for every combination.
        for bits in 0..8u8 {
            let (seeded, lan, acknowledged) = (bits & 1 != 0, bits & 2 != 0, bits & 4 != 0);
            assert_eq!(unreachable(seeded, lan, acknowledged, false), !seeded && !lan && !acknowledged);
            // With cached contacts pending or replying, no DNS answer alone ends the attempt.
            assert!(!unreachable(seeded, lan, acknowledged, true));
        }
    }

    #[test]
    fn adapter_marks_are_logged_by_name_in_time_since_acceptance_and_an_overflow_once_without_a_time() {
        use Step::*;
        // SSC accepted at 1 000 ms and handed `now` = 1 040 ms into the adapter's `new()`. The
        // derivation inside `new()` is in the adapter's own times only: not added again.
        let mut marks = Marks::since(1_000, 1_040);
        let all = [Derive, Published, Ready, PeerSeen, PunchSent, PunchReceived, Confirmed, NextPrepared, NextAck, NextReady, Refreshing, Other];
        let lines: Vec<_> = all.iter().zip(0u32..).map(|(step, i)| marks.line(*step, 1_000 * i).unwrap()).collect();
        assert_eq!(lines, ["p2p derive ms=40", "p2p published ms=1040", "p2p ready ms=2040", "p2p peer_seen ms=3040",
            "p2p punch_sent ms=4040", "p2p punch_received ms=5040", "p2p confirmed ms=6040", "p2p next_prepared ms=7040",
            "p2p next_ack ms=8040", "p2p next_ready ms=9040", "p2p code_refreshing ms=10040", "p2p mark_other ms=11040"]);
        assert_eq!(marks.line(Overflow, 12_345).as_deref(), Some("p2p marks_overflow"), "no time from that row");
        assert_eq!(marks.line(Overflow, 13_000), None, "once per attempt");
        assert_eq!(marks.line(Published, u32::MAX).as_deref(), Some("p2p published ms=4294967335"), "widened, not wrapped");
        assert_eq!(Marks::since(0, 0).line(Overflow, 0).as_deref(), Some("p2p marks_overflow"), "a new attempt starts clean");
        // A derivation of 600 ms that ended at 1 640 ms reads 640, not 1 240.
        assert_eq!(Marks::since(1_000, 1_040).line(Derive, 600).as_deref(), Some("p2p derive ms=640"));
        assert_eq!(marks.at(750), 790, "the first ACK follows derivation on the same clock");
        assert_eq!(marks.line(Published, 750).as_deref(), Some("p2p published ms=790"));
        assert_eq!(Marks::since(5_000, 4_000).line(Derive, 7).as_deref(), Some("p2p derive ms=7"), "never before acceptance");
        // The record and handshake steps, each by its own name on the same clock.
        let later = [MainToken, MainAnnounce, MainAck, ReadySent, ReadyReceived, HelloSent, HelloDirect, HelloAfterReady, ChallengeSent, ChallengeReceived, HelloRetryAdvanced,
            HelloRetrySent, HelloRetryDeferred, HelloRetryFailed, LanSolicitSent, LanSolicitFailed, LanSolicitChallenge];
        let names: Vec<_> = later.iter().map(|step| Marks::since(0, 0).line(*step, 5).unwrap()).collect();
        assert_eq!(names, ["p2p main_token ms=5", "p2p main_announce ms=5", "p2p main_ack ms=5", "p2p ready_sent ms=5", "p2p ready_received ms=5",
            "p2p hello_sent ms=5", "p2p hello_direct ms=5", "p2p hello_after_ready ms=5", "p2p challenge_sent ms=5", "p2p challenge_received ms=5",
            "p2p hello_retry_advanced ms=5", "p2p hello_retry_sent ms=5", "p2p hello_retry_deferred ms=5", "p2p hello_retry_failed ms=5",
            "p2p lan_solicit_sent ms=5", "p2p lan_solicit_failed ms=5", "p2p lan_solicit_challenge ms=5"]);
        for step in all.into_iter().chain(later).chain([Overflow]) {
            let name = step.name();
            assert!(!name.contains("refus") && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_'), "{name}");
        }
    }

    #[test]
    fn a_code_is_marked_shown_when_a_new_one_or_the_same_one_again_reaches_the_screen() {
        let mut marks = Marks::since(0, 0);
        let (first, second) = (*b"11112222", *b"33334444");
        let mut out = Vec::new();
        let mut at = |marks: &mut Marks, shown: Shown, ms: u64| if let Some(line) = marks.shown(shown, ms) { out.push(line) };
        at(&mut marks, Shown::Refreshing, 100);
        at(&mut marks, Shown::Code(first, true, Some(30)), 1_600);
        // The countdown changes the line, not the code on the screen.
        at(&mut marks, Shown::Code(first, true, Some(29)), 2_600);
        at(&mut marks, Shown::Code(second, true, Some(30)), 31_600);
        // A lost acknowledgement takes the same code off the screen and back.
        at(&mut marks, Shown::Refreshing, 40_000);
        at(&mut marks, Shown::Refreshing, 40_100);
        at(&mut marks, Shown::Code(second, true, Some(21)), 41_000);
        assert_eq!(out, ["p2p code_shown ms=1600", "p2p code_shown ms=31600", "p2p code_shown ms=41000"]);
    }

    #[test]
    fn a_join_is_timed_from_the_attempt_and_a_room_with_members_outlives_its_search() {
        let taps = Taps::new();
        taps.begin(false, 10_000);
        assert_eq!(taps.elapsed(12_500), 2_500);
        taps.begin(true, 20_000);
        assert_eq!(taps.elapsed(20_400), 400);
        // A host with a member inside: the search ends (here because admission expired).
        taps.progress(State::Waiting);
        taps.shown(Shown::of(Display::Current(*b"87654321", 30)));
        taps.connected(1_874);
        taps.ended(End::CodeExpired);
        assert!(text(&taps, 1).contains("p2p.state=failed\n") && text(&taps, 1).contains("p2p.cause=code_expired\n"));
        taps.occupied();
        let kept = text(&taps, 2);
        assert!(kept.contains("focus=connected\np2p.state=connected\n") && kept.contains("p2p.role=host\np2p.code=absent\np2p.code_s=none\np2p.cause=none\n"), "{kept}");
        assert!(kept.ends_with("p2p.connect_ms=1874\n"), "{kept}");
    }

    fn text(taps: &Taps, rev: u64) -> String {
        let mut out = [0u8; MAX_PAYLOAD];
        let len = encode(&mut out, rev, &taps.snapshot()).expect("fits");
        String::from_utf8(out[..len].to_vec()).unwrap()
    }

    #[test]
    fn the_p2p_block_carries_classes_counts_times_and_the_seconds_left_and_never_a_code() {
        let taps = Taps::new();
        assert_eq!(text(&P2P, 1), text(&taps, 1));
        assert_eq!(text(&taps, 1), "schema=ssc.p2p/3\nrev=1\nboot=0\nack=0\nack.result=unsupported\nfocus=idle\n\
            p2p.state=idle\np2p.gen=0\np2p.role=none\np2p.code=absent\np2p.code_s=none\np2p.cause=none\np2p.acks=0\np2p.published=0\np2p.held=0\np2p.peer_seen=0\np2p.peer_sym_seen=0\np2p.legacy_frames=0\np2p.connect_ms=unknown\n");
        taps.begin(true, 1);
        assert!(text(&taps, 2).contains("p2p.state=deriving\np2p.gen=1\np2p.role=host\np2p.code=absent\np2p.code_s=none\n"), "a host has no code before its first is acknowledged");
        taps.progress(State::Waiting);
        taps.shown(Shown::of(Display::Current(*b"87654321", 30)));
        assert!(text(&taps, 3).contains("focus=waiting\np2p.state=waiting\np2p.gen=1\np2p.role=host\np2p.code=present\np2p.code_s=30\np2p.cause=none\n"));
        taps.shown(Shown::of(Display::Current(*b"87654321", 1)));
        assert!(text(&taps, 3).contains("p2p.code=present\np2p.code_s=1\n"));
        taps.shown(Shown::of(Display::Refreshing));
        assert!(text(&taps, 3).contains("p2p.code=absent\np2p.code_s=none\n"));
        taps.progress(State::Punching);
        taps.tally(Tally::new(9, 8, 70_000, true, false, 3));
        assert!(text(&taps, 3).contains("p2p.cause=none\np2p.acks=9\np2p.published=8\np2p.held=70000\np2p.peer_seen=1\np2p.peer_sym_seen=0\np2p.legacy_frames=3\n"));
        taps.shown(Shown::of(Display::Current(*b"87654321", 12)));
        taps.connected(1_874);
        let done = text(&taps, 4);
        assert!(done.contains("p2p.state=connected\n") && done.contains("p2p.code=absent\np2p.code_s=none\n") && done.ends_with("p2p.connect_ms=1874\n"), "{done}");
        taps.begin(false, 2);
        assert_eq!(taps.tallied(), Tally::default(), "a new attempt starts its counts at zero");
        assert!(text(&taps, 5).contains("p2p.role=guest\np2p.code=present\np2p.code_s=none\n"), "a guest holds its typed code; it has no countdown");
        taps.progress(State::Dht);
        taps.ended(End::NoRoom);
        let failed = text(&taps, 5);
        assert!(failed.contains("p2p.state=failed\np2p.gen=2\np2p.role=guest\np2p.code=absent\n") && failed.contains("p2p.cause=no_room\n") && failed.ends_with("p2p.connect_ms=unknown\n"), "{failed}");
        // Every value is one of a fixed set or a number: no digit run of a code's length.
        for block in [text(&taps, 6), done] {
            for line in block.lines() {
                let value = line.split_once('=').unwrap().1;
                assert!(value.len() < 8 || !value.bytes().all(|b| b.is_ascii_digit()), "{line}");
            }
        }
        // The largest block fits.
        taps.begin(false, 3);
        taps.progress(State::Punching);
        taps.tally(Tally::new(u32::MAX, u32::MAX, u32::MAX, true, true, u32::MAX));
        taps.shown(Shown::Code(*b"99999999", true, Some(u16::MAX)));
        assert!(text(&taps, u64::MAX).len() <= MAX_PAYLOAD);
        taps.connected(u64::MAX);
        taps.ended(End::DhtUnreachable);
        assert!(text(&taps, u64::MAX).len() <= MAX_PAYLOAD);
    }

    #[test]
    fn a_block_is_published_on_change_and_at_most_every_250_ms() {
        let (taps, mut publisher, mut out, mut sent) = (Taps::new(), Publisher::default(), [0u8; MAX_PAYLOAD], Vec::new());
        let mut publish = |taps: &Taps, now, accept: bool| publisher.service(taps.snapshot(), now, &mut out, |bytes| { sent.push((now, bytes.len())); accept });
        publish(&taps, 0, true);
        publish(&taps, 300, true);
        taps.begin(true, 300);
        publish(&taps, 400, false);
        publish(&taps, 600, true);
        taps.progress(State::Dht);
        publish(&taps, 700, true);
        publish(&taps, 850, true);
        publish(&taps, 1_200, true);
        assert_eq!(sent.iter().map(|(now, _)| *now).collect::<Vec<_>>(), [0, 400, 700], "a block the bridge did not take is sent again with the next change");
    }

    #[test]
    fn every_failure_has_its_own_token_and_no_token_says_refused() {
        let ends = [End::CodeExpired, End::NoRoom, End::NoDirectPath, End::DhtUnreachable, End::Socket, End::Memory, End::Cancelled, End::Stopped, End::Unverified, End::Full, End::UpdateNeeded, End::LanOnline];
        for (at, end) in ends.iter().enumerate() {
            assert!(!end.token().contains("refus"));
            assert!(ends[..at].iter().all(|other| other.token() != end.token()));
        }
        assert_eq!((STATE_NAMES.len(), END_NAMES.len()), (State::Failed as usize + 1, End::LanOnline as usize + 1));
        assert!(END_NAMES.iter().all(|name| !name.contains("refus")));
        assert_eq!((NAME, SCHEMA_ID, VERSION), (&b"ssc.p2p"[..], 19, 3));
    }

    #[test]
    fn a_room_that_was_not_found_names_both_causes_and_the_other_endings_keep_their_text() {
        // The runtime is Switch-only, so pin its texts by reading its source.
        let source = include_str!("../runtime/room_status.rs");
        let shown = |token: &str| {
            let (_, rest) = source.split_once(&format!("\"{token}\" => \"")).expect(token);
            rest.split_once('"').unwrap().0
        };
        // A guest whose build looks under another discovery key never meets the host, so a
        // wrong code and an outdated build end alike: the line has to stay true for both.
        let not_found = shown(End::NoRoom.token());
        assert_eq!(not_found, "Room not found. Check code and version.");
        assert!(!source.contains("Room code invalid or expired"));
        // The status buffer holds 96 bytes including the trailing zero.
        assert!(not_found.len() < 96);
        assert_eq!(shown(End::CodeExpired.token()), "Room expired");
        assert_eq!(shown(End::NoDirectPath.token()), "No direct path to a player");
        assert_eq!(shown(End::Full.token()), "Room full");
        assert_eq!(shown(End::UpdateNeeded.token()), "Update required");
        // A record without an answer is a wrong code or two networks that pass nothing; the line is true for both.
        let unverified = shown(End::Unverified.token());
        assert_eq!(unverified, "Could not connect. Check code, version and network.");
        assert!(unverified.len() < 96);
        assert_eq!(shown(End::DhtUnreachable.token()), "Could not reach the DHT");
        // Ruling 772: Eden keeps its LAN Online transport for the whole Eden session.
        let lan_online = shown(End::LanOnline.token());
        assert_eq!(lan_online, "LAN Online is on. Turn it off in Eden's settings and restart Eden to use a room code.");
        assert!(lan_online.len() < 96);
        assert_eq!(shown("version_mismatch"), "Room version mismatch");
    }
}
