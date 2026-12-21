//! Who sends to this seat on a relay visit and whether a game socket is bound where it
//! arrives (coordinator Ruling 531): a public Quickplay pairing stayed at Ready while
//! datagrams kept arriving for a port no game socket of the visit held. Lines for
//! `events.log` only; nothing here decides a send or a delivery.
//!
//! The game's socket hooks and the lease reader do relaxed atomic stores and adds; the room
//! worker writes the lines. A peer's address and a port number are kept in memory to tell
//! one from another and are never written: a line holds a peer's ordinal, a port class,
//! counts and the rollback message version only.
use super::journal::{moved, Line};
use core::{
    fmt::Write,
    sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering::Relaxed},
};
use std::net::Ipv4Addr;

/// Peers told apart; any further one is counted together as `more`.
const PEERS: usize = 4;
/// Game datagram ports remembered since boot.
const PORTS: usize = 16;
/// Arrivals for an unbound port written one by one per visit.
pub const FIRSTS: usize = 16;
/// The totals line is written at most this often.
pub const PERIOD_MS: u64 = 5_000;

const LIVE: u32 = 1 << 16;
const CLOSED: u32 = 1 << 17;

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
    /// Counts one relay visit; `begin` starts the next.
    epoch: AtomicU32,
    peers: [AtomicU32; PEERS],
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
    /// Port, `LIVE` or `CLOSED`; zero is a free entry. Since boot.
    ports: [AtomicU32; PORTS],
    /// `SOCKET_NAMES` order, since boot.
    sockets: [AtomicU64; 5],
}

pub static ARRIVALS: Arrivals = Arrivals::new();

impl Arrivals {
    pub const fn new() -> Self {
        Self {
            epoch: AtomicU32::new(0),
            peers: [const { AtomicU32::new(0) }; PEERS],
            seen: [const { AtomicU64::new(0) }; PEERS + 1],
            out: [const { AtomicU64::new(0) }; PEERS + 1],
            unbound: [const { AtomicU64::new(0) }; PEERS + 1],
            port: [const { AtomicU64::new(0) }; 4],
            was: [const { AtomicU64::new(0) }; 2],
            kind: [const { AtomicU64::new(0) }; 5],
            here_version: AtomicU8::new(0),
            firsts: [const { AtomicU32::new(0) }; FIRSTS],
            first_n: AtomicU32::new(0),
            ports: [const { AtomicU32::new(0) }; PORTS],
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
    pub fn bound(&self, port: u16, implicit: bool) {
        self.sockets[2 + usize::from(implicit)].fetch_add(1, Relaxed);
        let value = u32::from(port) | LIVE;
        let slot = self.entry(port).or_else(|| self.ports.iter().position(|entry| entry.load(Relaxed) == 0))
            .or_else(|| self.ports.iter().position(|entry| entry.load(Relaxed) & CLOSED != 0));
        if let Some(slot) = slot {
            self.ports[slot].store(value, Relaxed);
        }
    }

    /// The game closed a tagged socket that held `port` (zero: it never got one). Runs in
    /// the game's hook, under the socket table's lock.
    pub fn closed(&self, port: u16) {
        self.sockets[4].fetch_add(1, Relaxed);
        if let Some(slot) = self.entry(port) {
            self.ports[slot].store(u32::from(port) | CLOSED, Relaxed);
        }
    }

    fn entry(&self, port: u16) -> Option<usize> {
        if port == 0 {
            return None;
        }
        self.ports.iter().position(|entry| {
            let value = entry.load(Relaxed);
            value != 0 && value as u16 == port
        })
    }

    /// A relay visit's reader starts: its peers and counts are its own.
    pub fn begin(&self) {
        self.epoch.fetch_add(1, Relaxed);
        for word in &self.peers {
            word.store(0, Relaxed);
        }
        for count in self.seen.iter().chain(&self.out).chain(&self.unbound).chain(&self.port).chain(&self.was).chain(&self.kind) {
            count.store(0, Relaxed);
        }
        self.here_version.store(0, Relaxed);
        self.first_n.store(0, Relaxed);
    }

    /// One game datagram the forwarder gave the relay for that peer. Runs on the editor thread.
    pub fn sent(&self, to: Ipv4Addr) {
        self.out[self.peer(u32::from(to))].fetch_add(1, Relaxed);
    }

    /// One datagram the relay handed over for this seat. Runs on the visit's reader only.
    pub fn arrival(&self, from: Ipv4Addr, port: u16, payload: &[u8]) {
        let peer = self.peer(u32::from(from));
        self.seen[peer].fetch_add(1, Relaxed);
        let was = match self.entry(port).map(|slot| self.ports[slot].load(Relaxed)) {
            Some(value) if value & LIVE != 0 => return,
            Some(_) => 0,
            None => 1,
        };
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
        if address == 0 {
            return PEERS;
        }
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
        let sockets: [u64; 5] = core::array::from_fn(|slot| self.sockets[slot].load(Relaxed));
        if sockets != shown.sockets && now_ms >= shown.sockets_next_ms {
            let live = self.ports.iter().filter(|entry| entry.load(Relaxed) & LIVE != 0).count();
            let mut out = Line::new();
            let _ = out.write_str("net sock");
            for (name, count) in SOCKET_NAMES.iter().zip(sockets) {
                let _ = write!(out, " {name}={count}");
            }
            let _ = write!(out, " live={live}");
            line(out.text());
            shown.sockets = sockets;
            shown.sockets_next_ms = now_ms + PERIOD_MS;
        }
        let epoch = self.epoch.load(Relaxed);
        if epoch != shown.epoch {
            *shown = Shown { epoch, sockets: shown.sockets, sockets_next_ms: shown.sockets_next_ms, ..Shown::default() };
        }
        let first_n = (self.first_n.load(Relaxed) as usize).min(FIRSTS);
        while shown.firsts < first_n {
            let record = self.firsts[shown.firsts].load(Relaxed) as usize;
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
        let seen: [u64; PEERS + 1] = core::array::from_fn(|slot| self.seen[slot].load(Relaxed));
        let out_to: [u64; PEERS + 1] = core::array::from_fn(|slot| self.out[slot].load(Relaxed));
        let unbound: [u64; PEERS + 1] = core::array::from_fn(|slot| self.unbound[slot].load(Relaxed));
        let totals = [seen, out_to, unbound];
        if totals == shown.totals || now_ms < shown.next_ms {
            return;
        }
        shown.totals = totals;
        shown.next_ms = now_ms + PERIOD_MS;
        let zero = [0; PEERS + 1];
        let mut out = Line::new();
        let peers = seen.iter().zip(&out_to).filter(|(seen, out)| **seen != 0 || **out != 0).count();
        let _ = write!(out, "net arrivals peers={peers}");
        moved(&mut out, "out", &PEER_NAMES, &out_to, &zero);
        moved(&mut out, "in", &PEER_NAMES, &seen, &zero);
        moved(&mut out, "unbound", &PEER_NAMES, &unbound, &zero);
        let port: [u64; 4] = core::array::from_fn(|slot| self.port[slot].load(Relaxed));
        moved(&mut out, "port", &PORT_NAMES, &port, &zero[..4]);
        let was: [u64; 2] = core::array::from_fn(|slot| self.was[slot].load(Relaxed));
        moved(&mut out, "was", &WAS_NAMES, &was, &zero[..2]);
        let kind: [u64; 5] = core::array::from_fn(|slot| self.kind[slot].load(Relaxed));
        moved(&mut out, "kind", &KIND_NAMES, &kind, &zero);
        if kind[0] != 0 {
            let _ = write!(out, " here.version={}", self.here_version.load(Relaxed));
        }
        line(out.text());
    }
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
