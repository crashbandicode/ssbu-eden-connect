//! Who sends to this seat on a relay visit and whether a game socket is bound where it
//! arrives (coordinator Ruling 531): a public Quickplay pairing stayed at Ready while
//! datagrams kept arriving for a port no game socket of the visit held. Lines for
//! `events.log` only; nothing here decides a send or a delivery. It also counts every
//! datagram SSC gives up, by reason and length (coordinator Order R551).
//!
//! The game's socket hooks only update relaxed atomics. The lease reader publishes a
//! visit sample. The editor counts sends and the room worker writes the lines.
//! Addresses and port numbers stay in memory. The log uses peer ordinals, port
//! classes, counts and the rollback message version.
//!
//! Ordinals belong to one pairing (coordinator Order R577). When every relay game socket
//! has closed and stayed closed, the room worker switches tables before writing the old
//! room. The next sender or receiver gets the first ordinal. A peer's tag is a salted
//! hash of the address the relay gave it: equal for the same address in one boot.
use super::journal::{moved, Line};
use core::{
    fmt::Write,
    sync::atomic::{fence, AtomicU32, AtomicU64, AtomicU8, Ordering::{AcqRel, Acquire, Relaxed, Release}},
};
use std::net::Ipv4Addr;

/// Peers told apart; any further one is counted together as `more`.
const PEERS: usize = 8;
/// Mirror the 16 slots in retail_udp::State. A port outlives a slot in the boot history.
const SLOTS: usize = 16;
const HISTORY_WORDS: usize = (1 << 16) / 64;
/// Arrivals for an unbound port written one by one per visit.
pub const FIRSTS: usize = 16;
/// The totals line is written at most this often.
pub const PERIOD_MS: u64 = 5_000;

const PEER_NAMES: [&str; PEERS + 1] = ["p1", "p2", "p3", "p4", "p5", "p6", "p7", "p8", "more"];
/// The OpenSmash client's rollback port, the lobby's game server ports, its NAT check ports.
const PORT_NAMES: [&str; 4] = ["rollback", "nex", "nat", "other"];
const WAS_NAMES: [&str; 2] = ["closed", "never"];
/// `here`: the rollback presence message; `rollback`: anything else for that port; `pia`:
/// the game's own peer protocol.
const KIND_NAMES: [&str; 5] = ["here", "rollback", "pia", "empty", "other"];
const SIZE_NAMES: [&str; 4] = ["16", "128", "512", "more"];
const SOCKET_NAMES: [&str; 5] = ["open", "native", "bound", "implicit", "closed"];
/// Payload length buckets of a datagram that went to or came from a bound game socket.
const LENGTH_NAMES: [&str; 5] = ["32", "64", "128", "256", "more"];
const PIA_NAMES: [&str; 2] = ["out", "in"];
/// Why a close the game asked for did not close: the socket table was busy, the socket
/// was not known, the registry was busy, the system's close failed.
const KEPT_NAMES: [&str; 4] = ["busy", "unknown", "registry", "native"];
/// A bound socket with no arrival for this long gets one line.
pub const QUIET_MS: u64 = 30_000;
/// The game's two streams to the matchmaking service, each way: `TAP_NAMES[service * 2 + inward]`.
const TAP_NAMES: [&str; 4] = ["auth.out", "auth.in", "secure.out", "secure.in"];
const TAP_LENGTH_NAMES: [&str; 4] = ["auth.out.len", "auth.in.len", "secure.out.len", "secure.in.len"];
const SERVICE_NAMES: [&str; 2] = ["auth", "secure"];
const COUNT_NAMES: [&str; 2] = ["seg", "bytes"];
const END_NAMES: [&str; 2] = ["open", "closed"];
/// Every reason a datagram is given up for (`outbox::Refusal::ALL` order), then a full queue.
const DROP_KINDS: usize = crate::outbox::REASONS + 1;
const FULL: usize = crate::outbox::REASONS;
const NO_SLOT: usize = crate::outbox::Refusal::NoSlot as usize;
/// Game to relay, then relay to game.
const DROP_NAMES: [[&str; DROP_KINDS]; 2] = [
    [
        "out.drop.not_ready", "out.drop.poisoned", "out.drop.inactive", "out.drop.no_slot", "out.drop.no_ticket",
        "out.drop.registry", "out.drop.pack", "out.drop.write", "out.drop.stale", "out.drop.expired",
        "out.drop.foreign", "out.drop.denied", "out.drop.contended", "out.drop.evicted", "out.drop.full",
    ],
    [
        "in.drop.not_ready", "in.drop.poisoned", "in.drop.inactive", "in.drop.no_slot", "in.drop.no_ticket",
        "in.drop.registry", "in.drop.pack", "in.drop.write", "in.drop.stale", "in.drop.expired",
        "in.drop.foreign", "in.drop.denied", "in.drop.contended", "in.drop.evicted", "in.drop.full",
    ],
];
/// Keep one extra sender so a full set can report a lower bound.
const RECENT: usize = PEERS + 1;

/// Datagram payload lengths on `net sizes`: finer above 256 B, where the opening exchange of
/// a pairing lives (coordinator Order R555).
const DATAGRAM_NAMES: [&str; 9] = ["32", "64", "128", "256", "512", "1024", "1280", "1472", "more"];

fn datagram_class(len: usize) -> usize {
    match len {
        0..=32 => 0,
        33..=64 => 1,
        65..=128 => 2,
        129..=256 => 3,
        257..=512 => 4,
        513..=1024 => 5,
        1025..=1280 => 6,
        1281..=1472 => 7,
        _ => 8,
    }
}

/// The first `DATAGRAM_NAMES` class above 256 B.
const LARGE: usize = 4;
/// The relay's DATA header in front of every game datagram.
const RELAY_HEADER: usize = 16;
/// The console's default link size: a datagram longer than this with the relay header on.
const LINK_BYTES: usize = 1400;
const OVER_NAMES: [&str; 2] = ["out", "in"];
/// A relay send that wrote only part of a datagram, or that the socket refused for its size.
const FAULT_NAMES: [&str; 2] = ["short", "size"];
/// A peer with nothing either way for this long gets its `net end` line.
pub(super) const END_QUIET_MS: u64 = 5_000;
/// How long before the end something last happened, as an upper bound in milliseconds.
const AGO_NAMES: [&str; 6] = ["250", "1000", "2000", "5000", "more", "never"];

fn ago(end_ms: u64, stamp_ms: u64) -> &'static str {
    // A stream can still move between a peer going quiet and the worker reporting it.
    if stamp_ms > end_ms { return "after"; }
    AGO_NAMES[match (stamp_ms, end_ms - stamp_ms) {
        (0, _) => 5,
        (_, 0..=250) => 0,
        (_, 251..=1000) => 1,
        (_, 1001..=2000) => 2,
        (_, 2001..=5000) => 3,
        _ => 4,
    }]
}

fn length_class(len: usize) -> usize {
    match len {
        0..=32 => 0,
        33..=64 => 1,
        65..=128 => 2,
        129..=256 => 3,
        _ => 4,
    }
}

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

// Only the small table shared with the lease reader is doubled. The editor
// and the log run on the same room worker, so its own totals need no spare.
struct PeerTable {
    peers: [AtomicU64; PEERS],
    seen: [AtomicU64; PEERS + 1],
    unbound: [AtomicU64; PEERS + 1],
    port: [AtomicU64; 4],
    was: [AtomicU64; 2],
    kind: [AtomicU64; 5],
    here_version: AtomicU8,
}

impl PeerTable {
    const fn new() -> Self {
        Self {
            peers: [const { AtomicU64::new(0) }; PEERS],
            seen: [const { AtomicU64::new(0) }; PEERS + 1],
            unbound: [const { AtomicU64::new(0) }; PEERS + 1],
            port: [const { AtomicU64::new(0) }; 4],
            was: [const { AtomicU64::new(0) }; 2],
            kind: [const { AtomicU64::new(0) }; 5],
            here_version: AtomicU8::new(0),
        }
    }

    fn clear(&self) {
        for word in self.peers.iter().chain(&self.seen).chain(&self.unbound)
            .chain(&self.port).chain(&self.was).chain(&self.kind)
        {
            word.store(0, Relaxed);
        }
        self.here_version.store(0, Relaxed);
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
}

// Bit 0 selects the table. Bit 1 is set for the duration of a lease update.
// Every completed update advances the sequence by four.
const TABLE: u64 = 1;
const UPDATING: u64 = 2;

pub struct Arrivals {
    tables: [PeerTable; 2],
    seq: AtomicU64,
    /// Counts one relay visit; `begin` starts the next.
    epoch: AtomicU32,
    /// Game datagrams handed to the relay for each peer.
    out: [AtomicU64; PEERS + 1],
    firsts: [AtomicU32; FIRSTS],
    first_n: AtomicU32,
    /// Zero or a bind sequence with its port in the low 16 bits. Keep them in
    /// one word so a quiet report cannot pair an old timer with a new port.
    live: [AtomicU64; SLOTS],
    /// One bit per port ever bound, independent of slot reuse.
    history: [AtomicU64; HISTORY_WORDS],
    binds: [AtomicU64; 4],
    closes: [AtomicU64; 4],
    /// `SOCKET_NAMES` order, since boot.
    sockets: [AtomicU64; 5],
    /// `KEPT_NAMES` order, since boot.
    refused: [AtomicU64; 4],
    /// Arrivals at a bound port, sampled by the reader before queuing.
    slot_in: [AtomicU64; SLOTS],
    /// Per peer, by `DATAGRAM_NAMES`: datagrams sent, and received for a bound socket.
    out_len: [[AtomicU64; 9]; PEERS + 1],
    in_len: [[AtomicU64; 9]; PEERS + 1],
    /// Per peer, `OVER_NAMES` order: those longer than the link size with the relay header on.
    over: [[AtomicU64; 2]; PEERS + 1],
    /// Per peer, `FAULT_NAMES` order.
    fault: [[AtomicU64; 2]; PEERS + 1],
    /// The editor's clock at its last pass; zero before the first.
    now: AtomicU64,
    /// Per peer: when a datagram was last sent to it and last delivered from it; zero is never.
    last: [[AtomicU64; 2]; PEERS + 1],
    /// `TAP_NAMES` order: when a stream read was last forwarded.
    stream_at: [AtomicU64; 4],
    /// Latest bound close in this visit, sampled at editor-pass resolution.
    end_at: AtomicU64,
    /// Per peer, `PIA_NAMES` order: those of them in the game's own peer protocol.
    pia: [[AtomicU64; 2]; PEERS + 1],
    /// Senders whose peer-protocol datagrams reached the game since the last totals line.
    recent: [AtomicU64; RECENT],
    /// `TAP_NAMES` order, since boot: reads forwarded and their bytes, and reads by length.
    stream: [[AtomicU64; 2]; 4],
    stream_len: [[AtomicU64; 5]; 4],
    /// Per service: streams opened and ended, since boot.
    stream_ends: [[AtomicU64; 2]; 2],
    /// Datagrams given up since boot, by direction, reason and `LENGTH_NAMES`.
    drops: [[[AtomicU64; 5]; DROP_KINDS]; 2],
}

pub static ARRIVALS: Arrivals = Arrivals::new();

impl Arrivals {
    pub const fn new() -> Self {
        Self {
            seq: AtomicU64::new(0),
            epoch: AtomicU32::new(0),
            tables: [const { PeerTable::new() }; 2],
            out: [const { AtomicU64::new(0) }; PEERS + 1],
            firsts: [const { AtomicU32::new(0) }; FIRSTS],
            first_n: AtomicU32::new(0),
            live: [const { AtomicU64::new(0) }; SLOTS],
            history: [const { AtomicU64::new(0) }; HISTORY_WORDS],
            binds: [const { AtomicU64::new(0) }; 4],
            closes: [const { AtomicU64::new(0) }; 4],
            sockets: [const { AtomicU64::new(0) }; 5],
            refused: [const { AtomicU64::new(0) }; 4],
            slot_in: [const { AtomicU64::new(0) }; SLOTS],
            out_len: [const { [const { AtomicU64::new(0) }; 9] }; PEERS + 1],
            in_len: [const { [const { AtomicU64::new(0) }; 9] }; PEERS + 1],
            over: [const { [const { AtomicU64::new(0) }; 2] }; PEERS + 1],
            fault: [const { [const { AtomicU64::new(0) }; 2] }; PEERS + 1],
            now: AtomicU64::new(0),
            last: [const { [const { AtomicU64::new(0) }; 2] }; PEERS + 1],
            stream_at: [const { AtomicU64::new(0) }; 4],
            end_at: AtomicU64::new(0),
            pia: [const { [const { AtomicU64::new(0) }; 2] }; PEERS + 1],
            recent: [const { AtomicU64::new(0) }; RECENT],
            stream: [const { [const { AtomicU64::new(0) }; 2] }; 4],
            stream_len: [const { [const { AtomicU64::new(0) }; 5] }; 4],
            stream_ends: [const { [const { AtomicU64::new(0) }; 2] }; 2],
            drops: [const { [const { [const { AtomicU64::new(0) }; 5] }; DROP_KINDS] }; 2],
        }
    }

    /// A datagram was given up: `outward` for game to relay, `reason` in
    /// `outbox::Refusal::ALL` order. One relaxed add, from the reader or the editor.
    pub fn dropped(&self, outward: bool, reason: usize, len: usize) {
        if let Some(counts) = self.drops[usize::from(!outward)].get(reason) {
            counts[length_class(len)].fetch_add(1, Relaxed);
        }
    }

    /// A relay datagram found its size class of the queue full.
    pub fn dropped_full(&self, len: usize) {
        self.dropped(false, FULL, len);
    }

    /// A proxy write succeeded. A short write advances bytes only. Count the
    /// read and its original length once, when the last byte is forwarded.
    pub fn stream(&self, tap: usize, bytes: usize, completed: Option<usize>) {
        if let (Some(counts), Some(lengths)) = (self.stream.get(tap), self.stream_len.get(tap)) {
            self.stream_at[tap].store(self.now.load(Relaxed), Relaxed);
            counts[1].fetch_add(bytes as u64, Relaxed);
            if let Some(len) = completed {
                counts[0].fetch_add(1, Relaxed);
                lengths[length_class(len)].fetch_add(1, Relaxed);
            }
        }
    }

    /// One of the game's matchmaking streams was opened (`ended` false) or ended.
    pub fn stream_end(&self, service: usize, ended: bool) {
        if let Some(counts) = self.stream_ends.get(service) {
            counts[usize::from(ended)].fetch_add(1, Relaxed);
        }
    }

    /// A device close was refused or reported failure (`KEPT_NAMES` order).
    /// Some failures precede device lookup. Runs in the game's hook.
    pub fn close_kept(&self, why: usize) {
        if let Some(count) = self.refused.get(why) {
            count.fetch_add(1, Relaxed);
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
            self.history[usize::from(port) / 64].fetch_or(1 << (port % 64), Relaxed);
            self.binds[port_class(port)].fetch_add(1, Relaxed);
            self.sockets[2 + usize::from(implicit)].fetch_add(1, Relaxed);
            let binds = self.sockets[2].load(Relaxed).wrapping_add(self.sockets[3].load(Relaxed));
            live.store((binds << 16) | u64::from(port), Relaxed);
        }
    }

    /// Successful close only. A socket never bound to a relay port has port zero.
    pub fn closed(&self, slot: usize, port: u16) {
        if let Some(live) = self.live.get(slot) {
            live.store(0, Relaxed);
            if port != 0 {
                self.closes[port_class(port)].fetch_add(1, Relaxed);
                // Publish one stamp, so the worker cannot pair a new close with an old time.
                self.end_at.store(self.now.load(Relaxed), Relaxed);
            }
            self.sockets[4].fetch_add(1, Relaxed);
        }
    }

    /// Only the lease reader resets the visit and records inbound datagrams.
    /// The editor records sends and deliveries after admission and stops before
    /// the next lease. The room worker rejects a sample that spans a visit reset.
    fn update(&self, write: impl FnOnce(&PeerTable)) {
        let seq = self.seq.fetch_add(UPDATING, AcqRel);
        write(&self.tables[(seq & TABLE) as usize]);
        self.seq.fetch_add(UPDATING, Release);
    }

    /// A relay visit's reader starts: its peers and counts are its own.
    pub fn begin(&self) {
        self.update(|table| {
            self.epoch.fetch_add(1, Relaxed);
            self.now.store(0, Relaxed);
            self.end_at.store(0, Relaxed);
            for stamp in &self.stream_at {
                stamp.store(0, Relaxed);
            }
            table.clear();
            self.clear_editor_counts();
            self.first_n.store(0, Relaxed);
        });
    }

    fn clear_editor_counts(&self) {
        for count in self.recent.iter().chain(&self.out)
            .chain(self.out_len.iter().flatten()).chain(self.in_len.iter().flatten()).chain(self.pia.iter().flatten())
            .chain(self.over.iter().flatten()).chain(self.fault.iter().flatten()).chain(self.last.iter().flatten())
        {
            count.store(0, Relaxed);
        }
    }

    /// The editor's clock for this pass, in the room worker's milliseconds. Sends, deliveries,
    /// stream reads and socket closes are stamped with it.
    pub fn tick(&self, now_ms: u64) {
        self.now.store(now_ms.max(1), Relaxed);
    }

    /// Room worker, for a `net leave` line: `search` before any peer's game datagram
    /// reached the game in this visit, `paired` while one moved either way within
    /// `END_QUIET_MS`, `quiet` after that.
    pub fn phase(&self, now_ms: u64) -> &'static str {
        let mut newest = None;
        for (pia, last) in self.pia.iter().zip(&self.last) {
            if pia[1].load(Relaxed) != 0 {
                let stamp = last[0].load(Relaxed).max(last[1].load(Relaxed));
                newest = Some(newest.map_or(stamp, |seen: u64| seen.max(stamp)));
            }
        }
        match newest {
            None => "search",
            Some(stamp) if now_ms.saturating_sub(stamp) < END_QUIET_MS => "paired",
            Some(_) => "quiet",
        }
    }

    /// A relay send for that peer wrote a short count (`size` false) or was refused for
    /// its size. Runs on the editor thread.
    pub fn send_fault(&self, to: Ipv4Addr, size: bool) {
        self.fault[self.peer(u32::from(to))][usize::from(size)].fetch_add(1, Relaxed);
    }

    /// One game datagram the forwarder gave the relay for that peer. Runs on the editor thread.
    pub fn sent(&self, to: Ipv4Addr, payload: &[u8]) {
        let peer = self.peer(u32::from(to));
        self.out[peer].fetch_add(1, Relaxed);
        self.out_len[peer][datagram_class(payload.len())].fetch_add(1, Relaxed);
        self.last[peer][0].store(self.now.load(Relaxed), Relaxed);
        if payload.len() + RELAY_HEADER > LINK_BYTES {
            self.over[peer][0].fetch_add(1, Relaxed);
        }
        if payload.starts_with(&PIA_MAGIC) {
            self.pia[peer][0].fetch_add(1, Relaxed);
        }
    }

    /// The editor has offered a datagram to the game's loopback socket. A retry
    /// leaves the head queued. Only a complete write counts, once.
    pub fn delivery(&self, from: Ipv4Addr, payload: &[u8], outcome: crate::outbox::Offer) {
        if outcome != crate::outbox::Offer::Delivered {
            return;
        }
        let peer = self.peer(u32::from(from));
        self.in_len[peer][datagram_class(payload.len())].fetch_add(1, Relaxed);
        self.last[peer][1].store(self.now.load(Relaxed), Relaxed);
        if payload.len() + RELAY_HEADER > LINK_BYTES {
            self.over[peer][1].fetch_add(1, Relaxed);
        }
        if payload.starts_with(&PIA_MAGIC) {
            self.pia[peer][1].fetch_add(1, Relaxed);
            let address = u64::from(u32::from(from)) + 1;
            for word in &self.recent {
                match word.load(Relaxed) {
                    known if known == address => break,
                    0 => {
                        word.store(address, Relaxed);
                        break;
                    }
                    _ => (),
                }
            }
        }
    }

    /// One datagram the relay handed over for this seat. Runs on the visit's reader only.
    pub fn arrival(&self, from: Ipv4Addr, port: u16, payload: &[u8]) {
        self.update(|table| self.record(table, from, port, payload));
    }

    fn record(&self, table: &PeerTable, from: Ipv4Addr, port: u16, payload: &[u8]) {
        let peer = table.peer(u32::from(from));
        table.seen[peer].fetch_add(1, Relaxed);
        if let Some(slot) = self.live.iter().position(|entry| entry.load(Relaxed) as u16 == port).filter(|_| port != 0) {
            self.slot_in[slot].fetch_add(1, Relaxed);
            return;
        }
        let bit = 1 << (port % 64);
        let was = usize::from(self.history[usize::from(port) / 64].load(Relaxed) & bit == 0);
        let (kind, version) = kind(port, payload);
        if kind == 0 {
            table.here_version.store(version, Relaxed);
        }
        table.unbound[peer].fetch_add(1, Relaxed);
        table.port[port_class(port)].fetch_add(1, Relaxed);
        table.was[was].fetch_add(1, Relaxed);
        table.kind[kind].fetch_add(1, Relaxed);
        let n = self.first_n.load(Relaxed) as usize;
        if n < FIRSTS {
            let record = peer | port_class(port) << 4 | was << 6 | kind << 7 | size_class(payload.len()) << 10
                | usize::from(version) << 12;
            self.firsts[n].store(record as u32, Relaxed);
            self.first_n.store(n as u32 + 1, Relaxed);
        }
    }

    fn peer(&self, address: u32) -> usize {
        self.tables[(self.seq.load(Acquire) & TABLE) as usize].peer(address)
    }

    /// Called from the room worker; `line` gets each new line. The two halves keep their
    /// snapshots in their own frames, off the worker's.
    pub fn report(&self, shown: &mut Shown, now_ms: u64, mut line: impl FnMut(&str)) {
        self.report_boot(shown, now_ms, &mut line);
        self.report_visit(shown, now_ms, &mut line);
    }

    /// Sockets, streams and drops: counts since boot.
    #[inline(never)]
    fn report_boot(&self, shown: &mut Shown, now_ms: u64, line: &mut dyn FnMut(&str)) {
        let sockets = snapshot(&self.sockets);
        let refused = snapshot(&self.refused);
        let bindings = snapshot(&self.live);
        let live = bindings.iter().filter(|&&binding| binding != 0).count();
        // A bound socket nothing arrives for: the game kept it past its match, or a close
        // was refused. One line per quiet spell.
        for (slot, held) in shown.held.iter_mut().enumerate() {
            let (stamp, count) = (bindings[slot], self.slot_in[slot].load(Relaxed));
            if stamp == 0 || (stamp, count) != (held.stamp, held.count) {
                *held = Held { stamp, count, since_ms: now_ms, said: false };
            } else if !held.said && now_ms.saturating_sub(held.since_ms) >= QUIET_MS {
                held.said = true;
                let mut out = Line::new();
                let port = PORT_NAMES[port_class(stamp as u16)];
                let _ = write!(out, "net sock quiet port={port} quiet_s={} live={live}", QUIET_MS / 1000);
                line(out.text());
            }
        }
        if (sockets != shown.sockets || refused != shown.refused) && now_ms >= shown.sockets_next_ms {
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
            moved(&mut out, "close.kept", &KEPT_NAMES, &refused, &[0; 4]);
            line(out.text());
            shown.sockets = sockets;
            shown.refused = refused;
            shown.sockets_next_ms = now_ms + PERIOD_MS;
        }
        let stream: [[u64; 2]; 4] = core::array::from_fn(|tap| snapshot(&self.stream[tap]));
        let ends: [[u64; 2]; 2] = core::array::from_fn(|service| snapshot(&self.stream_ends[service]));
        if (stream != shown.stream || ends != shown.stream_ends) && now_ms >= shown.stream_next_ms {
            let mut out = Line::new();
            let _ = out.write_str("net stream");
            for (name, counts) in SERVICE_NAMES.iter().zip(&ends) {
                moved(&mut out, name, &END_NAMES, counts, &[0; 2]);
            }
            for (name, counts) in TAP_NAMES.iter().zip(&stream) {
                moved(&mut out, name, &COUNT_NAMES, counts, &[0; 2]);
            }
            for (name, counts) in TAP_LENGTH_NAMES.iter().zip(&self.stream_len) {
                moved(&mut out, name, &LENGTH_NAMES, &snapshot(counts), &[0; 5]);
            }
            line(out.text());
            shown.stream = stream;
            shown.stream_ends = ends;
            shown.stream_next_ms = now_ms + PERIOD_MS;
        }
        let drops: [[[u64; 5]; DROP_KINDS]; 2] =
            core::array::from_fn(|way| core::array::from_fn(|kind| snapshot(&self.drops[way][kind])));
        // An unbound port alone writes no line: the totals line already counts those, and
        // a peer's presence messages would add a line every period.
        let lost = |all: &[[[u64; 5]; DROP_KINDS]; 2]| {
            let mut all = *all;
            all[1][NO_SLOT] = [0; 5];
            all
        };
        if lost(&drops) != lost(&shown.drops) && now_ms >= shown.drops_next_ms {
            // What was lost, by reason and length: totals since boot.
            let mut out = Line::new();
            let _ = out.write_str("net drops");
            for (names, counts) in DROP_NAMES.iter().zip(&drops) {
                for (name, counts) in names.iter().zip(counts) {
                    moved(&mut out, name, &LENGTH_NAMES, counts, &[0; 5]);
                }
            }
            line(out.text());
            shown.drops = drops;
            shown.drops_next_ms = now_ms + PERIOD_MS;
        }
    }

    /// One relay visit's peers, sizes and pairing ends.
    #[inline(never)]
    fn report_visit(&self, shown: &mut Shown, now_ms: u64, line: &mut dyn FnMut(&str)) {
        // Copy before the first visit line. SD writes can straddle an entire
        // reset. The next worker pass takes a fresh sample on any overlap.
        let seq = self.seq.load(Acquire);
        if seq & UPDATING != 0 {
            return;
        }
        let epoch = self.epoch.load(Relaxed);
        let table = &self.tables[(seq & TABLE) as usize];
        let addresses = snapshot(&table.peers);
        let first_n = (self.first_n.load(Relaxed) as usize).min(FIRSTS);
        let firsts: [u32; FIRSTS] = core::array::from_fn(|i| self.firsts[i].load(Relaxed));
        let seen = snapshot(&table.seen);
        let out_to = snapshot(&self.out);
        let unbound = snapshot(&table.unbound);
        let port = snapshot(&table.port);
        let was = snapshot(&table.was);
        let kind = snapshot(&table.kind);
        let version = table.here_version.load(Relaxed);
        let lengths: [[[u64; 9]; 2]; PEERS + 1] =
            core::array::from_fn(|peer| [snapshot(&self.out_len[peer]), snapshot(&self.in_len[peer])]);
        let pia: [[u64; 2]; PEERS + 1] = core::array::from_fn(|peer| snapshot(&self.pia[peer]));
        let extras: [[[u64; 2]; 2]; PEERS + 1] =
            core::array::from_fn(|peer| [snapshot(&self.over[peer]), snapshot(&self.fault[peer])]);
        let last: [[u64; 2]; PEERS + 1] = core::array::from_fn(|peer| snapshot(&self.last[peer]));
        let end_at = self.end_at.load(Relaxed);
        let stream_at = snapshot(&self.stream_at);
        fence(Acquire);
        if seq != self.seq.load(Relaxed) {
            return;
        }
        if epoch != shown.epoch {
            // A new visit counts from nothing; what is counted since boot stays. Field by
            // field: a whole default value would be a second copy on this frame.
            shown.epoch = epoch;
            shown.firsts = 0;
            shown.reset_pairing();
            shown.end_at = 0;
            shown.closed_ms = None;
        }
        // Switch before writing any lines. An overlapping lease update (even
        // one that already finished) or a visit change defers this to a later
        // pass. Neither thread waits. A PONG never resets the editor's sends.
        let over = end_at == shown.end_at
            && shown.closed_ms.is_some_and(|at| now_ms >= at.saturating_add(END_QUIET_MS))
            && self.live.iter().all(|entry| entry.load(Relaxed) == 0);
        if over {
            self.tables[((seq ^ TABLE) & TABLE) as usize].clear();
            if self.end_at.load(Relaxed) != end_at || self.live.iter().any(|entry| entry.load(Relaxed) != 0)
                || self.seq.compare_exchange(seq, seq ^ TABLE, AcqRel, Relaxed).is_err()
            {
                return;
            }
            shown.closed_ms = None;
        }
        // How a pairing ended: which side went quiet first and what the stream did last. One
        // line for each peer whose peer-protocol datagrams reached the game since its last
        // such line, when a bound socket closes or after `END_QUIET_MS` of nothing either way.
        let closed = end_at != shown.end_at;
        shown.end_at = end_at;
        if closed {
            shown.closed_ms = Some(now_ms);
        }
        for (peer, name) in PEER_NAMES.iter().enumerate() {
            let [sent, got] = last[peer];
            let tag = addresses.get(peer).and_then(|address| shown.tag(*address));
            let base = &mut shown.ended[peer];
            if got == 0 || pia[peer][1] <= base.pia {
                continue;
            }
            // The game can close a socket before a peer starts or resumes. Report
            // only an end at or after its last activity. A late poll must not push
            // both directions into the "more" bucket after five seconds of silence.
            let latest = sent.max(got);
            let quiet_at = latest.saturating_add(END_QUIET_MS);
            let (why, end_ms) = if closed && (latest..=quiet_at).contains(&end_at) {
                ("close", end_at)
            } else if now_ms >= quiet_at {
                ("quiet", quiet_at)
            } else {
                continue;
            };
            let large = [0, 1].map(|way| lengths[peer][way][LARGE..].iter().sum::<u64>());
            let mut out = Line::new();
            let _ = write!(out, "net end peer={name}");
            if let Some(tag) = tag {
                let _ = write!(out, " tag={tag:05x}");
            }
            let _ = write!(
                out,
                " why={why} in.quiet_ms={} out.quiet_ms={} stream.out_ms={} stream.in_ms={}",
                ago(end_ms, got),
                ago(end_ms, sent),
                ago(end_ms, stream_at[2]),
                ago(end_ms, stream_at[3]),
            );
            moved(&mut out, "large", &OVER_NAMES, &large, &base.large);
            line(out.text());
            *base = Ended { pia: pia[peer][1], large };
        }
        while shown.firsts < first_n {
            let record = firsts[shown.firsts] as usize;
            shown.firsts += 1;
            let mut out = Line::new();
            let _ = write!(
                out,
                "net unbound n={} peer={} port={} was={} kind={} size={}",
                shown.firsts,
                PEER_NAMES[(record & 15).min(PEERS)],
                PORT_NAMES[record >> 4 & 3],
                WAS_NAMES[record >> 6 & 1],
                KIND_NAMES[(record >> 7 & 7).min(4)],
                SIZE_NAMES[record >> 10 & 3],
            );
            if record >> 7 & 7 == 0 {
                let _ = write!(out, " version={}", record >> 12 & 255);
            }
            line(out.text());
        }
        let totals = [seen, out_to, unbound];
        // Delivery can succeed on a later pass without another arrival.
        let same = totals == shown.totals && lengths == shown.lengths && extras == shown.extras;
        if !same && (over || now_ms >= shown.next_ms) {
            self.totals(shown, now_ms, totals, &lengths, &extras, &pia, [&port[..], &was[..], &kind[..]], version, line);
        }
        if over {
            self.room(shown, &addresses, &pia, line);
            self.clear_editor_counts();
            shown.reset_pairing();
        }
    }

    /// One line a pairing, at its end: how many peers' game datagrams reached the game
    /// and their tags, in ordinal order. No line without a salt or without such a peer.
    fn room(&self, shown: &Shown, addresses: &[u64; PEERS], pia: &[[u64; 2]; PEERS + 1], line: &mut dyn FnMut(&str)) {
        let tags = || addresses.iter().zip(pia).filter(|(_, pia)| pia[1] != 0).filter_map(|(address, _)| shown.tag(*address));
        let n = tags().count();
        if n == 0 {
            return;
        }
        let mut out = Line::new();
        let _ = write!(out, "net room n={n} peers=[");
        for (index, tag) in tags().enumerate() {
            let _ = write!(out, "{}{tag:05x}", if index == 0 { "" } else { "," });
        }
        let _ = out.write_str("]");
        line(out.text());
    }

    /// The totals line and each moved peer's sizes line.
    #[allow(clippy::too_many_arguments)]
    fn totals(
        &self, shown: &mut Shown, now_ms: u64, totals: [[u64; PEERS + 1]; 3], lengths: &[[[u64; 9]; 2]; PEERS + 1],
        extras: &[[[u64; 2]; 2]; PEERS + 1], pia: &[[u64; 2]; PEERS + 1], classes: [&[u64]; 3], version: u8,
        line: &mut dyn FnMut(&str),
    ) {
        let [seen, out_to, unbound] = totals;
        let [port, was, kind] = classes;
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
        moved(&mut out, "port", &PORT_NAMES, port, &zero[..4]);
        moved(&mut out, "was", &WAS_NAMES, was, &zero[..2]);
        moved(&mut out, "kind", &KIND_NAMES, kind, &zero);
        if kind[0] != 0 {
            let _ = write!(out, " here.version={version}");
        }
        // How many senders' peer-protocol datagrams reached the game since the last
        // totals line: the match peers of this search, whatever their ordinals.
        let matched = self.recent.iter().filter(|word| word.swap(0, Relaxed) != 0).count();
        if matched != 0 {
            let suffix = if matched == RECENT { "+" } else { "" };
            let _ = write!(out, " match={matched}{suffix}");
        }
        line(out.text());
        // Sizes give evidence about traffic during a stall. They do not decode frame data.
        for (peer, name) in PEER_NAMES.iter().enumerate() {
            let (now, extra) = (&lengths[peer], &extras[peer]);
            if *now == shown.lengths[peer] && *extra == shown.extras[peer] {
                continue;
            }
            shown.lengths[peer] = *now;
            shown.extras[peer] = *extra;
            let mut out = Line::new();
            let _ = write!(out, "net sizes peer={name}");
            moved(&mut out, "out", &DATAGRAM_NAMES, &now[0], &zero);
            moved(&mut out, "in", &DATAGRAM_NAMES, &now[1], &zero);
            moved(&mut out, "pia", &PIA_NAMES, &pia[peer], &zero[..2]);
            // Longer than the link size with the relay header on, and relay sends that failed.
            moved(&mut out, "over", &OVER_NAMES, &extra[0], &zero[..2]);
            moved(&mut out, "send", &FAULT_NAMES, &extra[1], &zero[..2]);
            line(out.text());
        }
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
    refused: [u64; 4],
    held: [Held; SLOTS],
    lengths: [[[u64; 9]; 2]; PEERS + 1],
    extras: [[[u64; 2]; 2]; PEERS + 1],
    end_at: u64,
    ended: [Ended; PEERS + 1],
    stream: [[u64; 2]; 4],
    stream_ends: [[u64; 2]; 2],
    stream_next_ms: u64,
    drops: [[[u64; 5]; DROP_KINDS]; 2],
    drops_next_ms: u64,
    /// When a relay game socket last closed in this pairing.
    closed_ms: Option<u64>,
    /// Made once a boot from the system's random source; never stored or written.
    salt: Option<u64>,
}

impl Shown {
    fn reset_pairing(&mut self) {
        self.next_ms = 0;
        self.totals = [[0; PEERS + 1]; 3];
        self.lengths = [[[0; 9]; 2]; PEERS + 1];
        self.extras = [[[0; 2]; 2]; PEERS + 1];
        self.ended = [Ended::default(); PEERS + 1];
    }

    pub fn salted(&self) -> bool {
        self.salt.is_some()
    }

    pub fn salt(&mut self, salt: u64) {
        self.salt = Some(salt);
    }

    /// Twenty bits of a salted mix of a peer-table word: the same for one relay address in
    /// one boot, and nothing of the address without the salt.
    fn tag(&self, address: u64) -> Option<u32> {
        let mut word = self.salt?.wrapping_add(address.checked_sub(1)?.wrapping_mul(0x9e37_79b9_7f4a_7c15));
        word = (word ^ word >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        word = (word ^ word >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
        Some(((word ^ word >> 31) >> 44) as u32)
    }
}

/// What a peer's last `net end` line covered.
#[derive(Clone, Copy, Default)]
struct Ended {
    pia: u64,
    large: [u64; 2],
}

#[derive(Clone, Copy, Default)]
struct Held {
    stamp: u64,
    count: u64,
    since_ms: u64,
    said: bool,
}

#[test]
fn a_lease_update_in_progress_defers_the_room_rotation() {
    let a = Arrivals::new();
    let mut shown = Shown::default();
    shown.salt(7);
    let peer = Ipv4Addr::LOCALHOST;
    a.begin();
    a.tick(1_000);
    a.bound(0, 40_000, false);
    a.arrival(peer, 40_000, &PIA_MAGIC);
    a.delivery(peer, &PIA_MAGIC, crate::outbox::Offer::Delivered);
    a.closed(0, 40_000);
    a.report(&mut shown, 1_000, |_| {});
    let end = 1_000 + END_QUIET_MS;
    a.update(|table| {
        a.report(&mut shown, end, |line| assert!(!line.starts_with("net room ")));
        a.record(table, peer, 40_000, &PIA_MAGIC);
    });
    let mut lines = Vec::new();
    a.report(&mut shown, end + 1, |line| lines.push(line.to_owned()));
    assert!(lines.iter().any(|line| line.starts_with("net arrivals peers=1 in[p1=2]")));
    assert_eq!(lines.iter().filter(|line| line.starts_with("net room n=1 ")).count(), 1);
}
