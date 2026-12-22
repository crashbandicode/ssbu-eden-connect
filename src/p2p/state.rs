//! Read-only `ssc.p2p/1` state for the optional ssbu-hw-bridge registry: where a room by code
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
pub const VERSION: u32 = 1;
pub const MAX_PAYLOAD: usize = 320;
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
pub struct Taps { word: AtomicU32, counts: AtomicU32, connect_ms: AtomicU32, generation: AtomicU32 }

pub static P2P: Taps = Taps::new();

impl Taps {
    pub const fn new() -> Self {
        Self { word: AtomicU32::new(0), counts: AtomicU32::new(0), connect_ms: AtomicU32::new(0), generation: AtomicU32::new(0) }
    }

    /// A new attempt: `host` or guest, with a code in hand.
    pub fn begin(&self, host: bool) {
        self.generation.fetch_add(1, Relaxed);
        self.counts.store(0, Relaxed);
        self.connect_ms.store(0, Relaxed);
        self.word.store(State::Deriving as u32 | (1 + u32::from(!host)) << 4 | 1 << 12, Relaxed);
    }

    /// The running attempt's phase, NAT class and counts.
    pub fn progress(&self, state: State, nat: u8, nodes: usize, candidates: usize) {
        let word = self.word.load(Relaxed);
        self.word.store(word & !0xf & !(3 << 8) | state as u32 | u32::from(nat & 3) << 8, Relaxed);
        self.counts.store(nodes.min(0xffff) as u32 | (candidates.min(0xffff) as u32) << 16, Relaxed);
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
            connect_ms: self.connect_ms.load(Relaxed), generation: self.generation.load(Relaxed),
        }
    }
}

impl Default for Taps {
    fn default() -> Self { Self::new() }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Snapshot { state: u8, role: u8, nat: u8, code: bool, end: u8, nodes: u16, candidates: u16, connect_ms: u32, generation: u32 }

fn name(names: &'static [&'static str], code: u8) -> &'static str {
    names.get(usize::from(code)).copied().unwrap_or("unknown")
}

/// The bridge's fixed prefix (`focus` is the state) and then one `key=value` per line.
pub fn encode(out: &mut [u8], rev: u64, s: &Snapshot) -> Option<usize> {
    let mut buf = Buf::new(out);
    let state = name(&STATE_NAMES, s.state);
    let _ = writeln!(buf, "schema=ssc.p2p/1\nrev={rev}\nboot=0\nack=0\nack.result=unsupported\nfocus={state}");
    let _ = writeln!(buf, "p2p.state={state}\np2p.gen={}\np2p.role={}\np2p.code={}\np2p.nat={}\np2p.nodes={}\np2p.candidates={}\np2p.cause={}",
                     s.generation, name(&ROLE_NAMES, s.role), if s.code { "present" } else { "absent" },
                     name(&NAT_NAMES, s.nat), s.nodes, s.candidates, name(&END_NAMES, s.end));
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_one_instance_starts_idle_with_no_role_and_no_code() {
        let mut out = [0u8; MAX_PAYLOAD];
        let len = encode(&mut out, 1, &P2P.snapshot()).expect("fits");
        let block = core::str::from_utf8(&out[..len]).unwrap();
        for line in ["p2p.state=idle", "p2p.role=none", "p2p.code=absent", "p2p.cause=none", "p2p.connect_ms=unknown"] {
            assert!(block.lines().any(|found| found == line), "{line}");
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
        assert_eq!(text(&taps, 1), "schema=ssc.p2p/1\nrev=1\nboot=0\nack=0\nack.result=unsupported\nfocus=idle\n\
            p2p.state=idle\np2p.gen=0\np2p.role=none\np2p.code=absent\np2p.nat=unknown\np2p.nodes=0\np2p.candidates=0\np2p.cause=none\np2p.connect_ms=unknown\n");
        taps.begin(true);
        assert!(text(&taps, 2).contains("p2p.state=deriving\np2p.gen=1\np2p.role=host\np2p.code=present\n"));
        taps.progress(Phase::Punching.into(), 2, 41, 3);
        assert!(text(&taps, 3).contains("focus=punching\np2p.state=punching\np2p.gen=1\np2p.role=host\np2p.code=present\np2p.nat=dependent\np2p.nodes=41\np2p.candidates=3\np2p.cause=none\n"));
        taps.connected(1_874);
        let done = text(&taps, 4);
        assert!(done.contains("p2p.state=connected\n") && done.contains("p2p.code=absent\n") && done.ends_with("p2p.connect_ms=1874\n"), "{done}");
        taps.begin(false);
        taps.progress(State::Dht, 0, 0, 0);
        taps.ended(Cause::NoDirectPath.into());
        let failed = text(&taps, 5);
        assert!(failed.contains("p2p.state=failed\np2p.gen=2\np2p.role=guest\np2p.code=absent\n") && failed.contains("p2p.cause=no_direct_path\np2p.connect_ms=unknown\n"), "{failed}");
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
        assert_eq!((NAME, SCHEMA_ID, VERSION), (&b"ssc.p2p"[..], 19, 1));
    }
}
