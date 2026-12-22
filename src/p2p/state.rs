//! Read-only `ssc.p2p/2` state for the optional ssbu-hw-bridge registry: where a room by code
//! stands. Classes, counts and times only. Never the code, an address, a port, an id, a nonce
//! or the password: a lane that needs the code reads it from the screen, as a person does.
//! The room worker does relaxed atomic stores; the same worker builds and publishes the block.
use core::{
    fmt::Write,
    sync::atomic::{AtomicU32, Ordering::Relaxed},
};

use super::session::{Cause, Phase};
use crate::mode_state::Buf;

pub const NAME: &[u8] = b"ssc.p2p";
pub const SCHEMA_ID: u32 = 19;
pub const VERSION: u32 = 2;
pub const MAX_PAYLOAD: usize = 448;
/// Change-only, at most once every 250 ms.
pub const INTERVAL_MS: u64 = 250;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State { Idle, Deriving, Dht, Waiting, Punching, Connected, Failed }
const STATE_NAMES: [&str; 7] = ["idle", "deriving", "dht", "waiting", "punching", "connected", "failed"];
const ROLE_NAMES: [&str; 3] = ["none", "host", "guest"];
const NAT_NAMES: [&str; 4] = ["unknown", "independent", "dependent", "inconsistent"];
/// Why an attempt ended. The first four are the protocol's; the rest are ours.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum End { None, CodeExpired, NoRoom, NoDirectPath, DhtUnreachable, Socket, Memory, Cancelled }
const END_NAMES: [&str; 8] = ["none", "code_expired", "no_room", "no_direct_path", "dht_unreachable", "socket", "memory", "cancelled"];

impl From<Phase> for State {
    fn from(phase: Phase) -> Self {
        match phase { Phase::Dht => Self::Dht, Phase::Waiting => Self::Waiting, Phase::Punching => Self::Punching }
    }
}

impl From<Cause> for End {
    fn from(cause: Cause) -> Self {
        match cause {
            Cause::CodeExpired => Self::CodeExpired,
            Cause::NoRoom => Self::NoRoom,
            Cause::NoDirectPath => Self::NoDirectPath,
            Cause::DhtUnreachable => Self::DhtUnreachable,
        }
    }
}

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
        }
    }
}

/// One instance, `P2P`.
/// What the DHT has shown of this attempt, counts only. `acks`, `published` and `held`
/// are the adapter's own figures: acknowledged announces of our ordinary and second id
/// (refreshes included), nodes holding a fresh acknowledgement of them, and traversal sends
/// its limiter held back. `peer_values` and `peer_sym` are answers that carried an entry
/// under the peer's ordinary and its second id.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Tally { pub acks: u16, pub published: u16, pub peer_values: u16, pub peer_sym: u16, pub held: u32 }

/// Keeps one attempt's counts. No addresses, no allocation.
pub struct Watch { own: usize, tally: Tally }

impl Watch {
    /// Ids are numbered as the attempt lists them: the host's five (ordinary, second, three
    /// same-network hints), then the guest's five.
    pub fn new(host: bool) -> Self { Self { own: if host { 0 } else { 5 }, tally: Tally::default() } }

    /// The two ids we publish under: ordinary, second.
    pub fn own(&self) -> [usize; 2] { [self.own, self.own + 1] }

    /// An answer carried at least one entry under `id`.
    pub fn values(&mut self, id: usize) {
        let peer = 5 - self.own;
        if id == peer { self.tally.peer_values = self.tally.peer_values.saturating_add(1); }
        if id == peer + 1 { self.tally.peer_sym = self.tally.peer_sym.saturating_add(1); }
    }

    /// The adapter's figures for our own two ids, summed by the caller. True once: when the
    /// first announce of our own id has been acknowledged.
    pub fn publication(&mut self, acks: u32, published: u32, held: u32) -> bool {
        let first = self.tally.acks == 0 && acks != 0;
        // The total never steps back if the adapter re-registers an id.
        self.tally.acks = self.tally.acks.max(acks.min(0xffff) as u16);
        self.tally.published = published.min(0xffff) as u16;
        self.tally.held = held;
        first
    }

    pub fn published(&self) -> bool { self.tally.acks != 0 }

    pub fn tallied(&self) -> Tally { self.tally }
}
pub struct Taps { word: AtomicU32, counts: AtomicU32, connect_ms: AtomicU32, generation: AtomicU32, tally: [AtomicU32; 3] }

pub static P2P: Taps = Taps::new();

impl Taps {
    pub const fn new() -> Self {
        Self { word: AtomicU32::new(0), counts: AtomicU32::new(0), connect_ms: AtomicU32::new(0), generation: AtomicU32::new(0), tally: [AtomicU32::new(0), AtomicU32::new(0), AtomicU32::new(0)] }
    }

    /// A new attempt: `host` or guest, with a code in hand.
    pub fn begin(&self, host: bool) {
        self.generation.fetch_add(1, Relaxed);
        self.counts.store(0, Relaxed);
        self.tally(Tally::default());
        self.connect_ms.store(0, Relaxed);
        self.word.store(State::Deriving as u32 | (1 + u32::from(!host)) << 4 | 1 << 12, Relaxed);
    }

    /// The running attempt's phase, NAT class and counts.
    pub fn progress(&self, state: State, nat: u8, nodes: usize, candidates: usize) {
        let word = self.word.load(Relaxed);
        self.word.store(word & !0xf & !(3 << 8) | state as u32 | u32::from(nat & 3) << 8, Relaxed);
        self.counts.store(nodes.min(0xffff) as u32 | (candidates.min(0xffff) as u32) << 16, Relaxed);
    }

    /// The DHT counts of the running attempt. They stay readable after it ends.
    pub fn tally(&self, tally: Tally) {
        self.tally[0].store(u32::from(tally.acks) | u32::from(tally.published) << 16, Relaxed);
        self.tally[1].store(u32::from(tally.peer_values) | u32::from(tally.peer_sym) << 16, Relaxed);
        self.tally[2].store(tally.held, Relaxed);
    }

    pub fn tallied(&self) -> Tally {
        let (own, peer) = (self.tally[0].load(Relaxed), self.tally[1].load(Relaxed));
        Tally { acks: own as u16, published: (own >> 16) as u16, peer_values: peer as u16, peer_sym: (peer >> 16) as u16, held: self.tally[2].load(Relaxed) }
    }

    /// Verified and handed to the room transport. The code is no longer shown.
    pub fn connected(&self, connect_ms: u64) {
        let word = self.word.load(Relaxed);
        self.connect_ms.store(connect_ms.min(u64::from(u32::MAX - 1)) as u32 + 1, Relaxed);
        self.word.store(word & !0xf & !(1 << 12) | State::Connected as u32, Relaxed);
    }

    /// The attempt ended without a room. The code is withdrawn.
    pub fn ended(&self, end: End) {
        let word = self.word.load(Relaxed);
        let state = if end == End::None { State::Idle } else { State::Failed };
        self.word.store(word & !0xf & !(1 << 12) & !(0xf << 16) | state as u32 | (end as u32) << 16, Relaxed);
    }

    pub fn snapshot(&self) -> Snapshot {
        let (word, counts) = (self.word.load(Relaxed), self.counts.load(Relaxed));
        Snapshot {
            state: (word & 0xf) as u8, role: (word >> 4 & 3) as u8, nat: (word >> 8 & 3) as u8,
            code: word & 1 << 12 != 0, end: (word >> 16 & 0xf) as u8,
            nodes: counts as u16, candidates: (counts >> 16) as u16,
            connect_ms: self.connect_ms.load(Relaxed), generation: self.generation.load(Relaxed), tally: self.tallied(),
        }
    }
}

impl Default for Taps {
    fn default() -> Self { Self::new() }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot { state: u8, role: u8, nat: u8, code: bool, end: u8, nodes: u16, candidates: u16, connect_ms: u32, generation: u32, tally: Tally }

fn name(names: &'static [&'static str], code: u8) -> &'static str {
    names.get(usize::from(code)).copied().unwrap_or("unknown")
}

/// The bridge's fixed prefix (`focus` is the state) and then one `key=value` per line.
pub fn encode(out: &mut [u8], rev: u64, s: &Snapshot) -> Option<usize> {
    let mut buf = Buf::new(out);
    let state = name(&STATE_NAMES, s.state);
    let _ = writeln!(buf, "schema=ssc.p2p/2\nrev={rev}\nboot=0\nack=0\nack.result=unsupported\nfocus={state}");
    let _ = writeln!(buf, "p2p.state={state}\np2p.gen={}\np2p.role={}\np2p.code={}\np2p.nat={}\np2p.nodes={}\np2p.candidates={}\np2p.cause={}",
                     s.generation, name(&ROLE_NAMES, s.role), if s.code { "present" } else { "absent" },
                     name(&NAT_NAMES, s.nat), s.nodes, s.candidates, name(&END_NAMES, s.end));
    let _ = writeln!(buf, "p2p.acks={}\np2p.published={}\np2p.peer_values={}\np2p.peer_sym={}\np2p.held={}", s.tally.acks, s.tally.published, s.tally.peer_values, s.tally.peer_sym, s.tally.held);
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
    Code([u8; 8], bool, Option<u8>),
    /// The next code is not acknowledged yet: there are no digits to pass on. Built once
    /// the code rotates (coordinator Ruling 635).
    #[allow(dead_code)]
    Refreshing,
}

impl Shown {
    /// The status line.
    pub fn line(&self) -> String {
        match *self {
            Shown::Code(code, published, seconds) => {
                let digits = core::str::from_utf8(&code).unwrap_or_default();
                let left = seconds.map(|seconds| format!("{seconds} s · ")).unwrap_or_default();
                format!("Room code: {} {} · {left}{}", &digits[..digits.len().min(4)], &digits[digits.len().min(4)..],
                    if published { "waiting for the other player" } else { "publishing…" })
            }
            Shown::Refreshing => "Refreshing code…".into(),
        }
    }

    /// The part of the line that may reach `events.log`: no digit, no seconds.
    pub fn fixed(&self) -> &'static str {
        match self {
            Shown::Code(_, false, _) => "Room code, publishing",
            Shown::Code(_, true, _) => "Room code",
            Shown::Refreshing => "Refreshing code",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_host_line_shows_the_code_its_seconds_left_and_the_refreshing_state_and_logs_no_digit() {
        let code = *b"12345678";
        assert_eq!(Shown::Code(code, false, None).line(), "Room code: 1234 5678 · publishing…");
        assert_eq!(Shown::Code(code, true, None).line(), "Room code: 1234 5678 · waiting for the other player");
        assert_eq!(Shown::Code(code, true, Some(30)).line(), "Room code: 1234 5678 · 30 s · waiting for the other player");
        assert_eq!(Shown::Code(code, false, Some(1)).line(), "Room code: 1234 5678 · 1 s · publishing…");
        assert_eq!(Shown::Refreshing.line(), "Refreshing code…");
        // The longest line fits the 96-byte value the frame copies.
        assert!(Shown::Code(code, true, Some(255)).line().len() < 96);
        for shown in [Shown::Code(code, false, Some(7)), Shown::Code(code, true, Some(7)), Shown::Refreshing] {
            assert!(!shown.fixed().bytes().any(|byte| byte.is_ascii_digit()), "{}", shown.fixed());
        }
    }

    fn text(taps: &Taps, rev: u64) -> String {
        let mut out = [0u8; MAX_PAYLOAD];
        let len = encode(&mut out, rev, &taps.snapshot()).expect("fits");
        String::from_utf8(out[..len].to_vec()).unwrap()
    }

    #[test]
    fn the_p2p_block_carries_classes_counts_and_times_and_never_a_code() {
        let taps = Taps::new();
        assert_eq!(text(&P2P, 1), text(&taps, 1));
        assert_eq!(text(&taps, 1), "schema=ssc.p2p/2\nrev=1\nboot=0\nack=0\nack.result=unsupported\nfocus=idle\n\
            p2p.state=idle\np2p.gen=0\np2p.role=none\np2p.code=absent\np2p.nat=unknown\np2p.nodes=0\np2p.candidates=0\np2p.cause=none\np2p.acks=0\np2p.published=0\np2p.peer_values=0\np2p.peer_sym=0\np2p.held=0\np2p.connect_ms=unknown\n");
        taps.begin(true);
        assert!(text(&taps, 2).contains("p2p.state=deriving\np2p.gen=1\np2p.role=host\np2p.code=present\n"));
        taps.progress(Phase::Punching.into(), 2, 41, 3);
        assert!(text(&taps, 3).contains("focus=punching\np2p.state=punching\np2p.gen=1\np2p.role=host\np2p.code=present\np2p.nat=dependent\np2p.nodes=41\np2p.candidates=3\np2p.cause=none\n"));
        taps.tally(Tally { acks: 9, published: 8, peer_values: 2, peer_sym: 1, held: 70_000 });
        assert!(text(&taps, 3).contains("p2p.cause=none\np2p.acks=9\np2p.published=8\np2p.peer_values=2\np2p.peer_sym=1\np2p.held=70000\n"));
        taps.connected(1_874);
        let done = text(&taps, 4);
        assert!(done.contains("p2p.state=connected\n") && done.contains("p2p.code=absent\n") && done.ends_with("p2p.connect_ms=1874\n"), "{done}");
        taps.begin(false);
        assert_eq!(taps.tallied(), Tally::default(), "a new attempt starts its counts at zero");
        taps.progress(State::Dht, 0, 0, 0);
        taps.ended(Cause::NoDirectPath.into());
        let failed = text(&taps, 5);
        assert!(failed.contains("p2p.state=failed\np2p.gen=2\np2p.role=guest\np2p.code=absent\n") && failed.contains("p2p.cause=no_direct_path\n") && failed.ends_with("p2p.connect_ms=unknown\n"), "{failed}");
        // Every value is one of a fixed set or a number: no digit run of a code's length.
        for block in [text(&taps, 6), done] {
            for line in block.lines() {
                let value = line.split_once('=').unwrap().1;
                assert!(value.len() < 8 || !value.bytes().all(|b| b.is_ascii_digit()), "{line}");
            }
        }
        // The largest block fits.
        taps.begin(false);
        taps.progress(State::Punching, 3, usize::MAX, usize::MAX);
        taps.tally(Tally { acks: u16::MAX, published: u16::MAX, peer_values: u16::MAX, peer_sym: u16::MAX, held: u32::MAX });
        taps.connected(u64::MAX);
        taps.ended(End::DhtUnreachable);
        assert!(text(&taps, u64::MAX).len() <= MAX_PAYLOAD);
    }

    #[test]
    fn the_watch_counts_acknowledged_announces_of_our_own_id_and_the_peers_entries() {
        let mut host = Watch::new(true);
        assert!(!host.published() && host.own() == [0, 1]);
        assert!(!host.publication(0, 0, 12), "sends held back are not publication");
        assert_eq!(host.tallied(), Tally { held: 12, ..Tally::default() });
        assert!(host.publication(1, 1, 40), "the first acknowledgement is reported once");
        assert!(!host.publication(9, 8, 300));
        assert!(host.published());
        assert_eq!(host.tallied(), Tally { acks: 9, published: 8, peer_values: 0, peer_sym: 0, held: 300 });
        // Nodes whose acknowledgement went stale leave `published`; the total stays.
        assert!(!host.publication(9, 0, 300));
        assert_eq!((host.tallied().acks, host.tallied().published), (9, 0));
        assert!(!host.publication(0, 0, 300), "an id registered anew does not take the total back");
        assert_eq!(host.tallied().acks, 9);
        // The guest's ordinary and second id; our own entries coming back are not the peer's.
        for id in [5, 5, 6, 0, 7] { host.values(id); }
        assert_eq!(host.tallied(), Tally { acks: 9, published: 0, peer_values: 2, peer_sym: 1, held: 300 });
        // A guest: its ids are the second five, the host's are the peer's.
        let mut guest = Watch::new(false);
        assert_eq!(guest.own(), [5, 6]);
        assert!(guest.publication(u32::MAX, u32::MAX, u32::MAX), "large figures are capped, not wrapped");
        for id in [0, 1] { guest.values(id); }
        assert_eq!(guest.tallied(), Tally { acks: u16::MAX, published: u16::MAX, peer_values: 1, peer_sym: 1, held: u32::MAX });
    }
    #[test]
    fn a_block_is_published_on_change_and_at_most_every_250_ms() {
        let (taps, mut publisher, mut out, mut sent) = (Taps::new(), Publisher::default(), [0u8; MAX_PAYLOAD], Vec::new());
        let mut publish = |taps: &Taps, now, accept: bool| publisher.service(taps.snapshot(), now, &mut out, |bytes| { sent.push((now, bytes.len())); accept });
        publish(&taps, 0, true);
        publish(&taps, 300, true);
        taps.begin(true);
        publish(&taps, 400, false);
        publish(&taps, 600, true);
        taps.progress(State::Dht, 0, 1, 0);
        publish(&taps, 700, true);
        publish(&taps, 850, true);
        publish(&taps, 1_200, true);
        assert_eq!(sent.iter().map(|(now, _)| *now).collect::<Vec<_>>(), [0, 400, 700], "a block the bridge did not take is sent again with the next change");
    }

    #[test]
    fn every_failure_has_its_own_token_and_no_token_says_refused() {
        let ends = [End::CodeExpired, End::NoRoom, End::NoDirectPath, End::DhtUnreachable, End::Socket, End::Memory, End::Cancelled];
        for (at, end) in ends.iter().enumerate() {
            assert!(!end.token().contains("refus"));
            assert!(ends[..at].iter().all(|other| other.token() != end.token()));
        }
        assert_eq!((STATE_NAMES.len(), END_NAMES.len()), (State::Failed as usize + 1, End::Cancelled as usize + 1));
        assert_eq!((NAME, SCHEMA_ID, VERSION), (&b"ssc.p2p"[..], 19, 2));
    }
}
