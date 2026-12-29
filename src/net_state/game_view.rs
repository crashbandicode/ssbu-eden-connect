//! What the game is told about its own address during a relay visit, and why the game
//! ended a pairing or raised a communication error in one (coordinator Order R562).
//!
//! The OpenSmash client answers the game's own-address questions with the relay's virtual
//! address, mask and gateway, so a PC's game has one address, local and public alike. The
//! console's game asked the system and got its LAN address: to its peer it looked like a
//! station behind a router. `OWN` holds the relay-given address for the two hooks that now
//! answer as the PC layer does.
//!
//! `LEAVES` keeps what the game's own error paths said, for one `net leave` line each,
//! and the fight's first sync mismatch for one `net sync` line (coordinator Order R577).
//! The hooks only store a word; the room worker formats. A line carries the game's error
//! number, the place in the game that raised it and a pairing phase: no address, port,
//! name, id or rating.
use super::journal::Line;
use crate::relay::{
    park_transport::Registry,
    quickplay::service::{private_writer, switching::Deadline, BoundService, PrivateWriter, ServiceScope},
};
use core::{
    fmt::Write,
    sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
};
use std::net::Ipv4Addr;

/// The relay's virtual network as the OpenSmash client reports it to its game
/// (`hle_net.c`, `nn::nifm`): mask, gateway, first name server; the second is unset.
pub const MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 0, 0);
pub const GATEWAY: Ipv4Addr = Ipv4Addr::new(10, 13, 0, 1);

/// The address a relay gave this seat, for the visit that holds it.
pub struct Own {
    visit: AtomicU64,
    address: AtomicU64,
    /// Own-address questions answered with the relay's address, and left to the system.
    told: [AtomicU32; 2],
}

const HELD: u64 = 1 << 32;

impl Own {
    pub const fn new() -> Self {
        Self { visit: AtomicU64::new(0), address: AtomicU64::new(0), told: [const { AtomicU32::new(0) }; 2] }
    }

    /// Editor thread, when the relay visit's forwarder exists.
    pub fn publish(&self, visit: u64, address: Ipv4Addr) {
        self.address.store(0, Ordering::Release);
        self.visit.store(visit, Ordering::Release);
        self.address.store(HELD | u64::from(u32::from(address)), Ordering::Release);
    }

    /// Editor thread, when that forwarder goes. Another visit's address stays.
    pub fn retire(&self, visit: u64) {
        if self.visit.load(Ordering::Acquire) == visit {
            self.address.store(0, Ordering::Release);
        }
    }

    /// Match the publication to the full service and generation key.
    pub fn get(&self, visit: Option<u64>) -> Option<Ipv4Addr> {
        let address = self.address.load(Ordering::Acquire);
        if address & HELD == 0 || Some(self.visit.load(Ordering::Acquire)) != visit {
            return None;
        }
        // A retire and publish between the two loads would pair a new visit with an old
        // address: the address is read again and must not have moved.
        (self.address.load(Ordering::Acquire) == address).then(|| Ipv4Addr::from(address as u32))
    }
}

impl Own {
    /// Run NIFM once without holding a permit. Only replace a successful answer
    /// if the same live relay owns both sides of that call. Pin the final copy
    /// against PARK using the registry's atomic owner permit.
    pub(crate) fn answer(
        &self,
        clock: &Deadline,
        registry: &Registry,
        scope: impl Fn() -> ServiceScope,
        original: impl FnOnce() -> u32,
        replace: impl FnOnce(Ipv4Addr),
    ) -> u32 {
        let current = || -> Option<(BoundService, Ipv4Addr)> {
            if self.address.load(Ordering::Acquire) == 0 || clock.switching() {
                return None;
            }
            let ServiceScope::Private(bound) = scope() else { return None };
            if private_writer(bound.service) != Some(PrivateWriter::OpenSmash) {
                return None;
            }
            Some((bound, self.get(Some(bound.key()))?))
        };
        let before = current();
        let rc = original();
        if rc == 0 {
            if let Some((bound, address)) = before {
                if let Ok(_permit) = registry.io_owner(bound) {
                    if current() == before && !clock.switching() {
                        replace(address);
                        self.told(true);
                        return rc;
                    }
                }
            }
        }
        self.told(false);
        rc
    }

    /// A hook answered an own-address question: one relaxed add.
    pub fn told(&self, relay: bool) {
        self.told[usize::from(!relay)].fetch_add(1, Ordering::Relaxed);
    }

    /// Room worker: one line when either count moved.
    #[inline(never)]
    pub fn report(&self, shown: &mut Shown, line: &mut dyn FnMut(&str)) {
        let told = [self.told[0].load(Ordering::Relaxed), self.told[1].load(Ordering::Relaxed)];
        if told != shown.told {
            shown.told = told;
            let mut out = Line::new();
            let _ = write!(out, "net own relay={} system={}", told[0], told[1]);
            line(out.text());
        }
    }
}

pub static OWN: Own = Own::new();

/// Where a leave reason came from.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Source {
    /// The game's network error queue: its own negative code and type.
    Queue = 1,
    /// The error applet, asked with a category and number.
    Applet = 2,
    /// The error applet, asked with a system result.
    AppletResult = 3,
}

const SLOTS: usize = 8;
/// The same reason from the same place is written once in this long.
pub const REPEAT_MS: u64 = 5_000;

/// What the game's error paths said during a relay visit, newest eight.
pub struct Leaves {
    armed: AtomicBool,
    next: AtomicU32,
    slots: [AtomicU64; SLOTS],
    /// The first sync mismatch not yet written: a set bit, the player slot, the record's frame.
    sync: AtomicU64,
    /// A battle on a private service was cut in this start of Smash (set once, never cleared).
    cut: AtomicBool,
}

/// The fight's network object (.16cb000-.16d7000): its drops are raised from there (-989 at .16cfc44).
const BATTLE_NET: core::ops::Range<usize> = 0x16cb000..0x16d7000;
/// State 14's own "you disconnected" notice: -993, type 6, returning to .16823c4.
const NOTICE: (u32, u8, usize) = (-993i32 as u32, 6, 0x16823c4);

const SYNC_HELD: u64 = 1 << 32;

/// One word a record: source (2 bits), type (6), the caller's text offset in
/// instructions (24), the code (32). A source is never zero, so a record never is.
fn pack(source: Source, code: u32, kind: u8, from: usize) -> u64 {
    (source as u64) << 62 | u64::from(kind.min(63)) << 56 | ((from as u64 >> 2) & 0xff_ffff) << 32 | u64::from(code)
}

impl Leaves {
    pub const fn new() -> Self {
        Self {
            armed: AtomicBool::new(false),
            next: AtomicU32::new(0),
            slots: [const { AtomicU64::new(0) }; SLOTS],
            sync: AtomicU64::new(0),
            cut: AtomicBool::new(false),
        }
    }

    /// Game hook, where the fight's sync check finds a peer's record for a frame differing
    /// from this console's and first sets its flag: one load, and during a relay visit one
    /// compare and store. The first unwritten one is kept.
    pub fn mismatch(&self, slot: u8, frame: u16) {
        if self.armed.load(Ordering::Relaxed) {
            let word = SYNC_HELD | u64::from(slot.min(15)) << 16 | u64::from(frame);
            let _ = self.sync.compare_exchange(0, word, Ordering::Relaxed, Ordering::Relaxed);
        }
    }

    /// Editor thread: a relay visit's forwarder exists, or has gone.
    pub fn arm(&self, on: bool) {
        self.armed.store(on, Ordering::Release);
    }

    /// Game hooks: one load, and during a relay visit one add and one store.
    /// `from` is the caller's offset in the game's text, 0 when not known.
    pub fn note(&self, source: Source, code: u32, kind: u8, from: usize) {
        if !self.armed.load(Ordering::Relaxed) {
            return;
        }
        if matches!(source, Source::Queue) && BATTLE_NET.contains(&from) {
            self.cut.store(true, Ordering::Relaxed);
        }
        let slot = self.next.fetch_add(1, Ordering::Relaxed) as usize % SLOTS;
        self.slots[slot].store(pack(source, code, kind, from), Ordering::Relaxed);
    }

    /// Game hook: drop state 14's notice on a private visit when no battle was cut in this start.
    pub fn drop_notice(&self, code: u32, kind: u8, from: usize) -> bool {
        (code, kind, from) == NOTICE && self.armed.load(Ordering::Relaxed) && !self.cut.load(Ordering::Relaxed)
    }

    /// Room worker. Oldest first; `phase` is the pairing phase at this pass.
    #[inline(never)]
    pub fn report(&self, shown: &mut Shown, now_ms: u64, phase: &str, line: &mut dyn FnMut(&str)) {
        // The mismatch comes before the error it leads to. The hook is reached only when
        // the two words differ; neither word is read.
        let sync = self.sync.swap(0, Ordering::Relaxed);
        if sync != 0 {
            let mut out = Line::new();
            let _ = write!(out, "net sync slot={} frame={} words=different phase={phase}", (sync >> 16) & 15, sync as u16);
            line(out.text());
        }
        let start = self.next.load(Ordering::Relaxed) as usize;
        for step in 0..SLOTS {
            let word = self.slots[(start + step) % SLOTS].swap(0, Ordering::Relaxed);
            if word == 0 || shown.recent.iter().any(|&(key, until)| word == key && now_ms < until) {
                continue;
            }
            // A queue error and its applet may alternate every frame.
            shown.recent[shown.next] = (word, now_ms + REPEAT_MS);
            shown.next = (shown.next + 1) % SLOTS;
            let code = word as u32;
            let from = ((word >> 32) & 0xff_ffff) << 2;
            let mut out = Line::new();
            let _ = match word >> 62 {
                1 => write!(out, "net leave why=queue code={} type={}", code as i32, (word >> 56) & 63),
                2 => write!(out, "net leave why=applet code={:04}-{:04}", code >> 16, code & 0xffff),
                // The number the system shows for a result: 2000 + module, then the description.
                _ => write!(out, "net leave why=applet code={:04}-{:04}", 2000 + (code & 0x1ff), (code >> 9) & 0x1fff),
            };
            let _ = write!(out, " from={from:#x} phase={phase}");
            line(out.text());
        }
    }
}

pub static LEAVES: Leaves = Leaves::new();

/// Suppress repeats of the last eight distinct reasons on the room worker.
#[derive(Default)]
pub struct Shown {
    recent: [(u64, u64); SLOTS],
    next: usize,
    told: [u32; 2],
}
