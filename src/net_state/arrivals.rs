//! Who sends to this seat on a relay visit and whether a game socket is bound where it
//! arrives (coordinator Ruling 531): a public Quickplay pairing stayed at Ready while
//! datagrams kept arriving for a port no game socket of the visit held. Lines for
//! `events.log` only; nothing here decides a send or a delivery.
//!
//! The game's socket hooks only update relaxed atomics. The lease reader publishes a
//! visit sample. The editor counts sends and the room worker writes the lines.
//! Addresses and port numbers stay in memory. The log uses peer ordinals, port
//! classes, counts and the rollback message version.
use super::journal::{moved, Line};
use core::{
    fmt::Write,
    sync::atomic::{fence, AtomicU16, AtomicU32, AtomicU64, AtomicU8, Ordering::{Acquire, Relaxed, Release}},
};
use std::net::Ipv4Addr;

/// Peers told apart; any further one is counted together as `more`.
const PEERS: usize = 4;
/// Mirror the 16 slots in retail_udp::State. A port outlives a slot in the boot history.
const SLOTS: usize = 16;
const HISTORY_WORDS: usize = (1 << 16) / 64;
/// Arrivals for an unbound port written one by one per visit.
pub const FIRSTS: usize = 16;
/// The totals line is written at most this often.
pub const PERIOD_MS: u64 = 5_000;

const PEER_NAMES: [&str; PEERS + 1] = ["p1", "p2", "p3", "p4", "more"];
/// The OpenSmash client's rollback port, the lobby's game server ports, its NAT check ports.
const PORT_NAMES: [&str; 4] = ["rollback", "nex", "nat", "other"];
const WAS_NAMES: [&str; 2] = ["closed", "never"];
/// `here`: the rollback presence message; `rollback`: anything else for that port; `pia`:
/// the game's own peer protocol.
const KIND_NAMES: [&str; 5] = ["here", "rollback", "pia", "empty", "other"];
const SIZE_NAMES: [&str; 4] = ["16", "128", "512", "more"];
const SOCKET_NAMES: [&str; 5] = ["open", "native", "bound", "implicit", "closed"];

const ROLLBACK_PORT: u16 = 7701;
const PIA_MAGIC: [u8; 4] = [0x32, 0xAB, 0x98, 0x64];

fn port_class(port: u16) -> usize {
    match port {
        ROLLBACK_PORT => 0,
        60000 | 60001 => 1,
        10025 | 10125 | 33335 => 2,
        _ => 3,
    }
}

/// The payload's kind and, for a presence message, the rollback version it names.
fn kind(port: u16, payload: &[u8]) -> (usize, u8) {
    match payload {
        [] => (3, 0),
        [9, b'H', b'E', b'R', b'E', version] => (0, *version),
        _ if port == ROLLBACK_PORT => (1, 0),
        _ if payload.starts_with(&PIA_MAGIC) => (2, 0),
        _ => (4, 0),
    }
}

fn size_class(len: usize) -> usize {
    match len {
        0..=16 => 0,
        17..=128 => 1,
        129..=512 => 2,
        _ => 3,
    }
}

pub struct Arrivals {
    /// One writer (the lease reader), odd while resetting or recording an arrival.
    seq: AtomicU64,
    /// Counts one relay visit; `begin` starts the next.
    epoch: AtomicU32,
    peers: [AtomicU64; PEERS],
    seen: [AtomicU64; PEERS + 1],
    /// Game datagrams handed to the relay for each peer.
    out: [AtomicU64; PEERS + 1],
    unbound: [AtomicU64; PEERS + 1],
    port: [AtomicU64; 4],
    was: [AtomicU64; 2],
    kind: [AtomicU64; 5],
    here_version: AtomicU8,
    firsts: [AtomicU32; FIRSTS],
    first_n: AtomicU32,
    /// The hooks publish the port of each live relay descriptor and one bit per
    /// port ever bound. Reusing a descriptor cannot evict a closed port's history.
    live: [AtomicU16; SLOTS],
    history: [AtomicU64; HISTORY_WORDS],
    binds: [AtomicU64; 4],
    closes: [AtomicU64; 4],
    /// `SOCKET_NAMES` order, since boot.
    sockets: [AtomicU64; 5],
}

pub static ARRIVALS: Arrivals = Arrivals::new();

impl Arrivals {
    pub const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            epoch: AtomicU32::new(0),
            peers: [const { AtomicU64::new(0) }; PEERS],
            seen: [const { AtomicU64::new(0) }; PEERS + 1],
            out: [const { AtomicU64::new(0) }; PEERS + 1],
            unbound: [const { AtomicU64::new(0) }; PEERS + 1],
            port: [const { AtomicU64::new(0) }; 4],
            was: [const { AtomicU64::new(0) }; 2],
            kind: [const { AtomicU64::new(0) }; 5],
            here_version: AtomicU8::new(0),
            firsts: [const { AtomicU32::new(0) }; FIRSTS],
            first_n: AtomicU32::new(0),
            live: [const { AtomicU16::new(0) }; SLOTS],
            history: [const { AtomicU64::new(0) }; HISTORY_WORDS],
            binds: [const { AtomicU64::new(0) }; 4],
            closes: [const { AtomicU64::new(0) }; 4],
            sockets: [const { AtomicU64::new(0) }; 5],
        }
    }

    /// The game opened a datagram socket; `tagged` when it belongs to a private visit.
    /// Runs in the game's hook.
    pub fn opened(&self, tagged: bool) {
        self.sockets[usize::from(!tagged)].fetch_add(1, Relaxed);
    }

    /// A tagged socket got its port, by the game's bind or by its first send. Runs in the
    /// game's hook, under the socket table's lock.
    pub fn bound(&self, slot: usize, port: u16, implicit: bool) {
        if let Some(live) = self.live.get(slot) {
            live.store(port, Relaxed);
            self.history[usize::from(port) / 64].fetch_or(1 << (port % 64), Relaxed);
            self.binds[port_class(port)].fetch_add(1, Relaxed);
            self.sockets[2 + usize::from(implicit)].fetch_add(1, Relaxed);
        }
    }

    /// Successful close only. A socket never bound to a relay port has port zero.
    pub fn closed(&self, slot: usize, port: u16) {
        if let Some(live) = self.live.get(slot) {
            live.store(0, Relaxed);
            if port != 0 {
                self.closes[port_class(port)].fetch_add(1, Relaxed);
            }
            self.sockets[4].fetch_add(1, Relaxed);
        }
    }

    /// Only the lease reader resets the visit and records inbound datagrams.
    /// The editor increments out after admission and stops before the next
    /// lease. It never writes seq. A report overlapping a reset can skip a pass.
    fn update(&self, write: impl FnOnce()) {
        let seq = self.seq.load(Relaxed);
        self.seq.store(seq.wrapping_add(1), Relaxed);
        fence(Release);
        write();
        self.seq.store(seq.wrapping_add(2), Release);
    }

    /// A relay visit's reader starts: its peers and counts are its own.
    pub fn begin(&self) {
        self.update(|| {
            self.epoch.fetch_add(1, Relaxed);
            for word in &self.peers {
                word.store(0, Relaxed);
            }
            for count in self.seen.iter().chain(&self.out).chain(&self.unbound).chain(&self.port).chain(&self.was).chain(&self.kind) {
                count.store(0, Relaxed);
            }
            self.here_version.store(0, Relaxed);
            self.first_n.store(0, Relaxed);
        });
    }

    /// One game datagram the forwarder gave the relay for that peer. Runs on the editor thread.
    pub fn sent(&self, to: Ipv4Addr) {
        self.out[self.peer(u32::from(to))].fetch_add(1, Relaxed);
    }

    /// One datagram the relay handed over for this seat. Runs on the visit's reader only.
    pub fn arrival(&self, from: Ipv4Addr, port: u16, payload: &[u8]) {
        self.update(|| self.record(from, port, payload));
    }

    fn record(&self, from: Ipv4Addr, port: u16, payload: &[u8]) {
        let peer = self.peer(u32::from(from));
        self.seen[peer].fetch_add(1, Relaxed);
        if port != 0 && self.live.iter().any(|entry| entry.load(Relaxed) == port) {
            return;
        }
        let bit = 1 << (port % 64);
        let was = usize::from(self.history[usize::from(port) / 64].load(Relaxed) & bit == 0);
        let (kind, version) = kind(port, payload);
        if kind == 0 {
            self.here_version.store(version, Relaxed);
        }
        self.unbound[peer].fetch_add(1, Relaxed);
        self.port[port_class(port)].fetch_add(1, Relaxed);
        self.was[was].fetch_add(1, Relaxed);
        self.kind[kind].fetch_add(1, Relaxed);
        let n = self.first_n.load(Relaxed) as usize;
        if n < FIRSTS {
            let record = peer | port_class(port) << 3 | was << 5 | kind << 6 | size_class(payload.len()) << 9
                | usize::from(version) << 11;
            self.firsts[n].store(record as u32, Relaxed);
            self.first_n.store(n as u32 + 1, Relaxed);
        }
    }

    fn peer(&self, address: u32) -> usize {
        // Reserve zero for an empty slot without treating a sender as overflow.
        let address = u64::from(address) + 1;
        for (index, word) in self.peers.iter().enumerate() {
            match word.load(Relaxed) {
                known if known == address => return index,
                // The reader and the editor thread can both meet a new peer.
                0 => match word.compare_exchange(0, address, Relaxed, Relaxed) {
                    Ok(_) => return index,
                    Err(other) if other == address => return index,
                    Err(_) => (),
                },
                _ => (),
            }
        }
        PEERS
    }

    /// Called from the room worker; `line` gets each new line.
    pub fn report(&self, shown: &mut Shown, now_ms: u64, mut line: impl FnMut(&str)) {
        let sockets = snapshot(&self.sockets);
        if sockets != shown.sockets && now_ms >= shown.sockets_next_ms {
            let live = self.live.iter().filter(|entry| entry.load(Relaxed) != 0).count();
            let mut out = Line::new();
            let _ = out.write_str("net sock");
            for (name, count) in SOCKET_NAMES.iter().zip(sockets) {
                let _ = write!(out, " {name}={count}");
            }
            let _ = write!(out, " live={live}");
            for (name, counts) in [("bind_port", &self.binds), ("close_port", &self.closes)] {
                let totals = snapshot(counts);
                moved(&mut out, name, &PORT_NAMES, &totals, &[0; 4]);
            }
            line(out.text());
            shown.sockets = sockets;
            shown.sockets_next_ms = now_ms + PERIOD_MS;
        }
        // Copy before the first visit line. SD writes can straddle an entire
        // reset. The next worker pass takes a fresh sample on any overlap.
        let seq = self.seq.load(Acquire);
        if seq & 1 != 0 {
            return;
        }
        let epoch = self.epoch.load(Relaxed);
        let first_n = (self.first_n.load(Relaxed) as usize).min(FIRSTS);
        let firsts: [u32; FIRSTS] = core::array::from_fn(|i| self.firsts[i].load(Relaxed));
        let seen = snapshot(&self.seen);
        let out_to = snapshot(&self.out);
        let unbound = snapshot(&self.unbound);
        let port = snapshot(&self.port);
        let was = snapshot(&self.was);
        let kind = snapshot(&self.kind);
        let version = self.here_version.load(Relaxed);
        fence(Acquire);
        if seq != self.seq.load(Relaxed) {
            return;
        }
        if epoch != shown.epoch {
            *shown = Shown { epoch, sockets: shown.sockets, sockets_next_ms: shown.sockets_next_ms, ..Shown::default() };
        }
        while shown.firsts < first_n {
            let record = firsts[shown.firsts] as usize;
            shown.firsts += 1;
            let mut out = Line::new();
            let _ = write!(
                out,
                "net unbound n={} peer={} port={} was={} kind={} size={}",
                shown.firsts,
                PEER_NAMES[(record & 7).min(PEERS)],
                PORT_NAMES[record >> 3 & 3],
                WAS_NAMES[record >> 5 & 1],
                KIND_NAMES[(record >> 6 & 7).min(4)],
                SIZE_NAMES[record >> 9 & 3],
            );
            if record >> 6 & 7 == 0 {
                let _ = write!(out, " version={}", record >> 11 & 255);
            }
            line(out.text());
        }
        let totals = [seen, out_to, unbound];
        if totals == shown.totals || now_ms < shown.next_ms {
            return;
        }
        shown.totals = totals;
        shown.next_ms = now_ms + PERIOD_MS;
        let zero = [0; PEERS + 1];
        let mut out = Line::new();
        let peers = seen.iter().zip(&out_to).filter(|(seen, out)| **seen != 0 || **out != 0).count();
        let suffix = if seen[PEERS] != 0 || out_to[PEERS] != 0 { "+" } else { "" };
        let _ = write!(out, "net arrivals peers={peers}{suffix}");
        moved(&mut out, "out", &PEER_NAMES, &out_to, &zero);
        moved(&mut out, "in", &PEER_NAMES, &seen, &zero);
        moved(&mut out, "unbound", &PEER_NAMES, &unbound, &zero);
        moved(&mut out, "port", &PORT_NAMES, &port, &zero[..4]);
        moved(&mut out, "was", &WAS_NAMES, &was, &zero[..2]);
        moved(&mut out, "kind", &KIND_NAMES, &kind, &zero);
        if kind[0] != 0 {
            let _ = write!(out, " here.version={version}");
        }
        line(out.text());
    }
}

fn snapshot<const N: usize>(counts: &[AtomicU64; N]) -> [u64; N] {
    core::array::from_fn(|i| counts[i].load(Relaxed))
}

/// What the room worker has written so far.
#[derive(Default)]
pub struct Shown {
    epoch: u32,
    firsts: usize,
    totals: [[u64; PEERS + 1]; 3],
    next_ms: u64,
    sockets: [u64; 5],
    sockets_next_ms: u64,
}
