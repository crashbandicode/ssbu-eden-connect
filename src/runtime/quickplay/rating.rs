//! The native fighter rating table is lent to exactly one provider visit.
use std::{
    io,
    sync::{
        atomic::{AtomicBool, AtomicUsize, Ordering::*},
        Mutex,
    },
};

const EMPTY_FIGHTER: u64 = 0xc1ff_ff00_0000_0000;
const ROSTER: usize = 99;
const RECORD_SIZE: usize = 32;
const SLOTS: usize = ROSTER * RECORD_SIZE;
const TABLE_SIZE: usize = SLOTS + 9; // two summary words and their initialized byte

fn cold(table: &[u8]) -> bool {
    table.len() == TABLE_SIZE
        && table[SLOTS..].iter().all(|&byte| byte == 0)
        && table[..SLOTS]
            .as_chunks::<RECORD_SIZE>()
            .0
            .iter()
            .all(|slot| {
                slot[..8] == EMPTY_FIGHTER.to_le_bytes() && slot[8..].iter().all(|&byte| byte == 0)
            })
}

fn restore_cold(table: &mut [u8]) {
    table.fill(0);
    for slot in table[..SLOTS].as_chunks_mut::<RECORD_SIZE>().0 {
        slot[..8].copy_from_slice(&EMPTY_FIGHTER.to_le_bytes());
    }
}

/// The three native calculator outputs attributed to one private Solo result.
#[derive(Clone, Copy)]
struct CalculatedRating {
    visit: u64,
    fighter: u64,
    words: [u8; 12],
}

fn from_private_record(
    visit: u64,
    slot: &[u8; RECORD_SIZE],
    requested: &[u8; RECORD_SIZE],
    calculated: Option<CalculatedRating>,
) -> Option<[u8; RECORD_SIZE]> {
    let mut private = *slot;
    private[..8].copy_from_slice(&requested[..8]);
    if slot[8..20] != requested[8..20] {
        let result = calculated?;
        let fighter = u64::from_le_bytes(requested[..8].try_into().ok()?);
        let slot_fighter = u64::from_le_bytes(slot[..8].try_into().ok()?);
        if visit == 0
            || result.visit != visit
            || result.fighter != fighter
            || (slot_fighter != fighter && slot_fighter != EMPTY_FIGHTER)
            || result.words != requested[8..20]
        {
            return None;
        }
        private[8..20].copy_from_slice(&result.words);
    }
    Some(private)
}

unsafe fn load(address: usize, offset: usize) -> usize {
    if address == 0 {
        return 0;
    }
    unsafe { ((address + offset) as *const usize).read_volatile() }
}

// Native result rows start with the station identity, placement and fighter.
unsafe fn scored_lanes(
    rows: usize,
    local: u32,
    fighter: u64,
    slot: &[u8; RECORD_SIZE],
) -> Option<(u8, u8)> {
    let mut own_lane = None;
    let mut peer_lane = None;
    for lane in 0..8u8 {
        let row = rows + usize::from(lane) * 0xb0;
        let station = unsafe { (row as *const u8).read_volatile() };
        let place = unsafe { ((row + 4) as *const i32).read_volatile() };
        if station == 0xff || place == -1 {
            continue;
        }
        if !(0..4).contains(&place) {
            return None;
        }
        if u32::from(station) == local {
            if own_lane.replace(lane).is_some() || unsafe { load(row, 8) } as u64 != fighter {
                return None;
            }
            for (n, expected) in slot[8..20].as_chunks::<4>().0.iter().enumerate() {
                let input = unsafe { ((row + 0x60 + 8 * n) as *const u32).read_volatile() };
                if input.to_le_bytes() != *expected {
                    return None;
                }
            }
        } else if peer_lane.replace(lane).is_some() {
            return None;
        }
    }
    Some((own_lane?, peer_lane?))
}

// The dispatcher holds the scheduler lock from selection of this head through
// completion. The closure is the one captured by the private job at creation.
struct Completion {
    output: usize,
    owner: usize,
    job: u32,
    status: u32,
}

unsafe fn active_private_job(
    head: usize,
    event: Completion,
    closure: usize,
    claimed_owner: usize,
    rating_vtable: usize,
) -> bool {
    let Completion {
        output,
        owner,
        job,
        status,
    } = event;
    if head == 0
        || head.checked_add(0x68) != Some(output)
        || closure <= 1
        || owner == 0
        || owner != claimed_owner
    {
        return false;
    }
    let node = head + 0x10;
    unsafe {
        load(node, 0) == rating_vtable
            && load(node, 0x78) == closure
            && ((node + 0x18) as *const u32).read() == job
            && ((node + 0x30) as *const u32).read() == status
            && load(closure, 0x10) == owner
    }
}

// The native named job registry checks exactly eight key/value entries. A fresh
// method-84 reply must target an empty map with no outstanding roster output.
unsafe fn cleared_rating_reply(context: usize) -> bool {
    context != 0
        && unsafe { load(context, 0xe0) } == context + 0xe8
        && unsafe { load(context, 0xe8) } == 0
        && unsafe { load(context, 0xf0) } == 0
        && unsafe { load(context, 0x118) } == 0
}

unsafe fn empty_reply_map(entries: usize) -> bool {
    if entries == 0 {
        return false;
    }
    for index in 0..8 {
        let entry = entries + index * 0x18;
        if unsafe { load(entry, 0) } & 0x00ff_ffff_ffff != 0x0006_d889_2622 {
            continue;
        }
        let context = unsafe { load(load(entry, 8), 0x10) };
        return unsafe { cleared_rating_reply(context) };
    }
    false
}

#[derive(Default)]
struct Visit {
    peer: peer::PeerWitness,
    key: u64,
    closing: bool,
}

// The high bit reserves the same native table for a private visit; lower bits
// count live uses. Native Stock producers never wait for a plugin mutex.
const PRIVATE_TABLE: usize = 1 << (usize::BITS - 1);

struct Jobs {
    visit: Mutex<Visit>,
    producer: AtomicBool,
    closure: AtomicUsize,
    destination: AtomicUsize,
    callbacks: AtomicUsize,
    fault: AtomicBool,
    peer_missed: AtomicBool,
}

impl Jobs {
    const fn new() -> Self {
        Self {
            visit: Mutex::new(Visit {
                peer: peer::PeerWitness::new(),
                key: 0,
                closing: false,
            }),
            producer: AtomicBool::new(false),
            closure: AtomicUsize::new(0),
            destination: AtomicUsize::new(0),
            callbacks: AtomicUsize::new(0),
            fault: AtomicBool::new(false),
            peer_missed: AtomicBool::new(false),
        }
    }

    fn claim(&self, key: u64, attach: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let mut visit = self
            .visit
            .try_lock()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        if key == 0 || visit.key != 0 || self.fault.load(Acquire) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.callbacks
            .compare_exchange(0, PRIVATE_TABLE, AcqRel, Acquire)
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        if let Err(error) = attach() {
            self.callbacks.store(0, Release);
            return Err(error);
        }
        visit.key = key;
        Ok(())
    }

    #[cfg(test)]
    fn start(&self, key: u64) -> bool {
        self.start_checked(key).is_ok()
    }

    /// `start`, naming the first condition that refused. Same order and effect.
    fn start_checked(&self, key: u64) -> Result<(), Refusal> {
        let Ok(visit) = self.visit.try_lock() else {
            return Err(Refusal::Busy);
        };
        let refusal = if key == 0 || visit.key != key {
            Refusal::Visit
        } else if visit.closing {
            Refusal::Closing
        } else if self.fault.load(Acquire) {
            Refusal::Fault
        } else if self.closure.load(Acquire) != 0 {
            Refusal::Closure
        } else if self.destination.load(Acquire) != 0 {
            Refusal::Destination
        } else if self.callbacks.load(Acquire) != PRIVATE_TABLE {
            Refusal::Callbacks
        } else if self.producer.swap(true, AcqRel) {
            Refusal::Producer
        } else {
            return Ok(());
        };
        Err(refusal)
    }

    // Keep a new private claim out until the native stock producer has either
    // completed synchronously or published its job to the native scheduler.
    fn start_stock(&self, stock: impl FnOnce() -> bool) -> bool {
        let reserved = self.callbacks.fetch_update(AcqRel, Acquire, |count| {
            (count < PRIVATE_TABLE - 1).then(|| count + 1)
        });
        if reserved.is_err() {
            return false;
        }
        if self.fault.load(Acquire) || !stock() {
            self.callbacks.fetch_sub(1, AcqRel);
            return false;
        }
        true
    }

    // Seven title callbacks share the same nonblocking visit reservation.
    #[inline(never)]
    fn peer_visit(&self, key: u64) -> Option<std::sync::MutexGuard<'_, Visit>> {
        let Ok(mut visit) = self.visit.try_lock() else {
            self.peer_missed.store(true, Release);
            return None;
        };
        if key == 0 || visit.key != key || visit.closing {
            return None;
        }
        if self.peer_missed.swap(false, AcqRel) {
            visit.peer.clear();
        }
        Some(visit)
    }

    #[inline(never)]
    fn finish_peer(&self, mut visit: std::sync::MutexGuard<'_, Visit>) -> bool {
        if self.peer_missed.load(Acquire) {
            visit.peer.clear();
            return false;
        }
        true
    }

    fn with_peer<R>(&self, key: u64, action: impl FnOnce(&mut peer::PeerWitness) -> R) -> Option<R> {
        let mut visit = self.peer_visit(key)?;
        let result = action(&mut visit.peer);
        self.finish_peer(visit).then_some(result)
    }

    fn register(&self, object: usize, cell: &AtomicUsize) {
        if object == 0
            || !self.producer.load(Acquire)
            || cell.compare_exchange(0, object, AcqRel, Acquire).is_err()
        {
            self.fault.store(true, Release);
        }
    }

    // Native allocations are aligned. Keep the slot reserved until the actual
    // deleting destructor returns, including across allocator address reuse.
    fn begin_delete(&self, object: usize) -> bool {
        object > 1
            && self
                .closure
                .compare_exchange(object, 1, AcqRel, Acquire)
                .is_ok()
    }

    fn end_delete(&self) {
        self.closure.store(0, Release);
    }

    fn retire(&self, key: u64, restore: impl FnOnce() -> io::Result<()>) -> io::Result<()> {
        let mut visit = self
            .visit
            .try_lock()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        if key == 0 || visit.key != key || self.fault.load(Acquire) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        visit.closing = true;
        if self.producer.load(Acquire)
            || self.closure.load(Acquire) != 0
            || self.destination.load(Acquire) != 0
            || self.callbacks.load(Acquire) != PRIVATE_TABLE
        {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        restore()?;
        *visit = Visit::default();
        self.callbacks.store(0, Release);
        Ok(())
    }
}

/// Why a rating write did not reach the native writer. `Sent` means it did.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum Refusal {
    Sent = 0,
    Scope,
    Owner,
    Writer,
    Busy,
    Visit,
    Closing,
    Fault,
    Closure,
    Destination,
    Callbacks,
    Producer,
    Record,
    Catalog,
    Fighter,
    Frame,
    Lanes,
    Peer,
    Mismatch,
}

const REFUSALS: [&str; 19] = [
    "sent", "scope", "owner", "writer", "busy", "visit", "closing", "fault", "closure",
    "destination", "callbacks", "producer", "record", "catalog", "fighter", "frame", "lanes",
    "peer", "mismatch",
];

/// Which writer the hook chose. Nothing about the account or the values.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
enum Writer {
    None = 0,
    Stock,
    Private,
    Companion,
}

const WRITERS: [&str; 4] = ["none", "stock", "private", "companion"];

/// Lifecycle hooks that returned early because no private service was selected yet this boot.
const SKIPPED_BIRTH: u8 = 1;
const SKIPPED_UNBIND: u8 = 2;
const SKIPPED_DELETE: u8 = 4;

/// The outcome of the last rating write. The game hook publishes it with one relaxed store
/// (no lock, no I/O, no allocation); the SSC worker turns a new one into one events.log line.
/// Word: bits 0..16 sequence (never 0 once written), bit 16 apply, bits 17..19 writer,
/// bits 24..32 refusal, bit 32 native writer returned non-zero, bits 40..48 peer detail.
struct WriteOutcome {
    word: std::sync::atomic::AtomicU64,
    skipped: std::sync::atomic::AtomicU8,
}

impl WriteOutcome {
    const fn new() -> Self {
        Self {
            word: std::sync::atomic::AtomicU64::new(0),
            skipped: std::sync::atomic::AtomicU8::new(0),
        }
    }

    /// Game thread. One load and one store, both relaxed; the hook is the only writer.
    fn record(&self, apply: bool, writer: Writer, refusal: Refusal, accepted: bool, detail: peer::PeerDetail) {
        let seq = (self.word.load(Relaxed) & 0xffff) % 0xffff + 1;
        let word = seq
            | u64::from(apply) << 16
            | (writer as u64) << 17
            | (refusal as u64) << 24
            | u64::from(accepted) << 32
            | (detail as u64) << 40;
        self.word.store(word, Relaxed);
    }

    /// Game thread: one relaxed fetch_or.
    fn skip(&self, bit: u8) {
        self.skipped.fetch_or(bit, Relaxed);
    }

    /// SSC worker only. A line when the outcome changed since `seen`.
    fn line(&self, seen: &mut u64) -> Option<String> {
        let word = self.word.load(Relaxed);
        if word & 0xffff == 0 || word == *seen {
            return None;
        }
        let last = *seen & 0xffff;
        *seen = word;
        let seq = word & 0xffff;
        let more = if last == 0 { seq } else { (seq + 0xffff - last) % 0xffff }.saturating_sub(1);
        let writer = WRITERS[((word >> 17) & 3) as usize];
        let apply = if word >> 16 & 1 == 1 { "yes" } else { "no" };
        let reason = REFUSALS.get(((word >> 24) & 0xff) as usize).copied().unwrap_or("unknown");
        let mut line = if reason == "sent" {
            let native = if word >> 32 & 1 == 1 { "accepted" } else { "declined" };
            format!("rating_write sent writer={writer} apply={apply} native={native}")
        } else {
            format!("rating_write refused reason={reason} writer={writer} apply={apply}")
        };
        let detail = ((word >> 40) & 0xff) as usize;
        if detail != 0 {
            line.push_str(" detail=");
            line.push_str(peer::PEER_DETAILS.get(detail).copied().unwrap_or("unknown"));
        }
        if more != 0 {
            line.push_str(&format!(" earlier_unlogged={more}"));
        }
        let skipped = self.skipped.load(Relaxed);
        if skipped != 0 {
            line.push_str(" skipped_before_private=");
            let names = [(SKIPPED_BIRTH, "birth"), (SKIPPED_UNBIND, "unbind"), (SKIPPED_DELETE, "delete")];
            let mut first = true;
            for (_, name) in names.iter().filter(|(bit, _)| skipped & bit != 0) {
                if !first {
                    line.push(',');
                }
                line.push_str(name);
                first = false;
            }
        }
        Some(line)
    }
}

#[path = "rating/live.rs"]
mod live;
#[path = "rating/peer.rs"]
mod peer;
#[cfg(target_os = "switch")]
pub(super) use live::OrdinaryRatings;
#[cfg(target_os = "switch")]
mod native;
#[cfg(target_os = "switch")]
pub(super) use native::{claim, install, retire, warm, write_line};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_names_the_first_refusing_condition_in_order() {
        let jobs = Jobs::new();
        assert_eq!(jobs.start_checked(9), Err(Refusal::Visit));
        jobs.claim(9, || Ok(())).unwrap();
        assert_eq!(jobs.start_checked(7), Err(Refusal::Visit));
        jobs.callbacks.fetch_add(1, AcqRel);
        assert_eq!(jobs.start_checked(9), Err(Refusal::Callbacks));
        jobs.callbacks.fetch_sub(1, AcqRel);
        jobs.destination.store(60, Release);
        assert_eq!(jobs.start_checked(9), Err(Refusal::Destination));
        jobs.closure.store(80, Release);
        assert_eq!(jobs.start_checked(9), Err(Refusal::Closure));
        jobs.fault.store(true, Release);
        assert_eq!(jobs.start_checked(9), Err(Refusal::Fault));
        jobs.fault.store(false, Release);
        jobs.closure.store(0, Release);
        jobs.destination.store(0, Release);
        assert_eq!(jobs.start_checked(9), Ok(()));
        assert_eq!(jobs.start_checked(9), Err(Refusal::Producer));
        jobs.producer.store(false, Release);
        let held = jobs.visit.lock().unwrap();
        assert_eq!(jobs.start_checked(9), Err(Refusal::Busy));
        drop(held);
        jobs.visit.lock().unwrap().closing = true;
        assert_eq!(jobs.start_checked(9), Err(Refusal::Closing));
        assert!(!jobs.producer.load(Acquire));
    }

    #[test]
    fn write_outcome_logs_each_new_outcome_once_without_values() {
        assert_eq!(REFUSALS.len(), Refusal::Mismatch as usize + 1);
        assert_eq!(REFUSALS[Refusal::Peer as usize], "peer");
        let outcome = WriteOutcome::new();
        let mut seen = 0;
        assert_eq!(outcome.line(&mut seen), None);
        outcome.record(true, Writer::Private, Refusal::Owner, false, peer::PeerDetail::None);
        assert_eq!(outcome.line(&mut seen).as_deref(),
            Some("rating_write refused reason=owner writer=private apply=yes"));
        assert_eq!(outcome.line(&mut seen), None);
        outcome.record(false, Writer::Private, Refusal::Frame, false, peer::PeerDetail::None);
        outcome.record(true, Writer::Private, Refusal::Sent, true, peer::PeerDetail::None);
        outcome.skip(SKIPPED_DELETE);
        outcome.skip(SKIPPED_BIRTH);
        assert_eq!(outcome.line(&mut seen).as_deref(),
            Some("rating_write sent writer=private apply=yes native=accepted earlier_unlogged=1 skipped_before_private=birth,delete"));
        outcome.record(false, Writer::Companion, Refusal::Sent, false, peer::PeerDetail::None);
        let line = outcome.line(&mut seen).unwrap();
        assert!(line.starts_with("rating_write sent writer=companion apply=no native=declined"), "{line}");
        // The same outcome written again is still a new write.
        outcome.record(false, Writer::Companion, Refusal::Sent, false, peer::PeerDetail::None);
        assert!(outcome.line(&mut seen).is_some());
        // Only words, never digits beyond the unlogged count.
        assert!(!line.contains("0x"));
    }

    #[test]
    fn every_refusal_and_writer_has_its_own_word() {
        use Refusal::*;
        let all = [Sent, Scope, Owner, Writer, Busy, Visit, Closing, Fault, Closure, Destination,
                   Callbacks, Producer, Record, Catalog, Fighter, Frame, Lanes, Peer, Mismatch];
        for (index, refusal) in all.into_iter().enumerate() {
            assert_eq!(refusal as usize, index);
            let outcome = WriteOutcome::new();
            outcome.record(false, super::Writer::None, refusal, false, peer::PeerDetail::None);
            let line = outcome.line(&mut 0).unwrap();
            assert!(line.contains(REFUSALS[index]), "{line}");
        }
        for (index, writer) in [super::Writer::None, super::Writer::Stock, super::Writer::Private,
                                super::Writer::Companion].into_iter().enumerate() {
            let outcome = WriteOutcome::new();
            outcome.record(true, writer, Mismatch, false, peer::PeerDetail::None);
            assert!(outcome.line(&mut 0).unwrap().contains(&format!("writer={}", WRITERS[index])));
        }
        let outcome = WriteOutcome::new();
        outcome.skip(SKIPPED_UNBIND);
        outcome.record(true, super::Writer::Stock, Sent, true, peer::PeerDetail::None);
        assert!(outcome.line(&mut 0).unwrap().ends_with(" skipped_before_private=unbind"));
        let outcome = WriteOutcome::new();
        outcome.record(true, super::Writer::Private, Peer, false, peer::PeerDetail::ClosedCurrentWrite);
        assert_eq!(outcome.line(&mut 0).as_deref(),
            Some("rating_write refused reason=peer writer=private apply=yes detail=closed-current-write"));
    }

    #[test]
    fn write_outcome_sequence_wraps_without_reaching_zero() {
        let outcome = WriteOutcome::new();
        outcome.word.store(0xffff, Relaxed);
        let mut seen = 0xffff;
        outcome.record(true, Writer::Stock, Refusal::Sent, true, peer::PeerDetail::None);
        assert_eq!(outcome.word.load(Relaxed) & 0xffff, 1);
        let line = outcome.line(&mut seen).unwrap();
        assert!(!line.contains("earlier_unlogged"), "{line}");
    }

    #[test]
    fn read_requires_the_named_native_reply_map_to_be_empty_and_unbound() {
        let mut entries = [0usize; 24];
        let mut object = [0usize; 3];
        let mut context = [0usize; 0x120 / 8];
        let base = context.as_ptr() as usize;
        object[2] = base;
        entries[21] = 0x0006_d889_2622;
        entries[22] = object.as_ptr() as usize;
        context[0xe0 / 8] = base + 0xe8;
        assert!(unsafe { empty_reply_map(entries.as_ptr() as usize) });
        for offset in [0xe8, 0xf0, 0x118] {
            context[offset / 8] = 1;
            assert!(!unsafe { empty_reply_map(entries.as_ptr() as usize) });
            context[offset / 8] = 0;
        }
        entries[21] = 1;
        assert!(!unsafe { empty_reply_map(entries.as_ptr() as usize) });
    }

    #[test]
    fn native_cold_table_and_exact_restore() {
        let mut bytes = vec![0; TABLE_SIZE + 1];
        assert!(!cold(&bytes[..TABLE_SIZE]));
        bytes[TABLE_SIZE] = 73;
        restore_cold(&mut bytes[..TABLE_SIZE]);
        assert!(cold(&bytes[..TABLE_SIZE]));
        let mut modified = bytes.clone();
        modified[SLOTS - 1] = 3;
        modified[SLOTS + 8] = 1;
        assert!(!cold(&modified[..TABLE_SIZE]));
        restore_cold(&mut modified[..TABLE_SIZE]);
        assert_eq!(bytes, modified);
    }

    #[test]
    fn closure_and_native_destination_both_outlive_origin_and_logout() {
        let jobs = Jobs::new();
        assert!(jobs
            .claim(9, || Err(io::ErrorKind::WouldBlock.into()))
            .is_err());
        assert!(!jobs.start(9));
        jobs.claim(9, || Ok(())).unwrap();
        assert!(!jobs.start(7));
        assert!(jobs.start(9));
        jobs.register(60, &jobs.destination);
        jobs.register(80, &jobs.closure);
        assert!(!jobs.start(9));
        let waiting = || {
            jobs.retire(9, || panic!("premature restore"))
                .unwrap_err()
                .kind()
        };
        assert_eq!(waiting(), io::ErrorKind::WouldBlock);
        jobs.producer.store(false, Release);
        assert_eq!(waiting(), io::ErrorKind::WouldBlock);
        assert!(jobs
            .closure
            .compare_exchange(11, 0, AcqRel, Acquire)
            .is_err());
        assert!(jobs
            .destination
            .compare_exchange(60, 0, AcqRel, Acquire)
            .is_ok());
        assert_eq!(waiting(), io::ErrorKind::WouldBlock);
        jobs.callbacks.fetch_add(1, AcqRel);
        assert!(jobs.begin_delete(80));
        assert!(!jobs.begin_delete(80));
        assert_eq!(waiting(), io::ErrorKind::WouldBlock);
        jobs.end_delete();
        assert_eq!(waiting(), io::ErrorKind::WouldBlock);
        jobs.callbacks.fetch_sub(1, AcqRel);
        assert!(!jobs.start(9));
        assert!(jobs.retire(7, || panic!("foreign restore")).is_err());
        jobs.retire(9, || Ok(())).unwrap();
        jobs.claim(12, || Ok(())).unwrap();
        assert!(jobs.start(12));
    }

    #[test]
    fn update_never_copies_unqualified_numbers_or_metadata() {
        let mut slot = [1; RECORD_SIZE];
        slot[..8].copy_from_slice(&EMPTY_FIGHTER.to_le_bytes());
        let mut request = slot;
        request[..8].fill(7);
        request[20..].fill(9);
        let outgoing = from_private_record(1, &slot, &request, None).unwrap();
        assert_eq!(&outgoing[..8], &request[..8]);
        assert_eq!(&outgoing[8..], &slot[8..]);
        for at in [8, 12, 16] {
            let mut changed = request;
            changed[at] ^= 1;
            assert!(from_private_record(1, &slot, &changed, None).is_none());
        }
    }

    #[test]
    fn changed_result_preserves_private_metadata_and_requires_the_exact_output() {
        let fighter = 27_u64;
        let mut slot = [0x5a; RECORD_SIZE];
        slot[..8].copy_from_slice(&EMPTY_FIGHTER.to_le_bytes());
        let mut request = [0xdb; RECORD_SIZE];
        request[..8].copy_from_slice(&fighter.to_le_bytes());
        let result = CalculatedRating {
            visit: 3,
            fighter,
            words: [0xdb; 12],
        };
        for slot_key in [EMPTY_FIGHTER, fighter] {
            slot[..8].copy_from_slice(&slot_key.to_le_bytes());
            let sent = from_private_record(3, &slot, &request, Some(result)).unwrap();
            assert_eq!(&sent[..20], &request[..20]);
            assert_eq!(&sent[20..], &slot[20..]);
        }
        assert!(from_private_record(0, &slot, &request, Some(result)).is_none());
        assert!(from_private_record(4, &slot, &request, Some(result)).is_none());
        assert!(from_private_record((1 << 32) | 3, &slot, &request, Some(result)).is_none());
        let foreign = CalculatedRating {
            fighter: fighter + 1,
            ..result
        };
        assert!(from_private_record(3, &slot, &request, Some(foreign)).is_none());
        for offset in [8, 12, 16] {
            let mut different = request;
            different[offset] ^= 1;
            assert!(from_private_record(3, &slot, &different, Some(result)).is_none());
        }
        slot[..8].copy_from_slice(&(fighter + 1).to_le_bytes());
        assert!(from_private_record(3, &slot, &request, Some(result)).is_none());
    }

    #[test]
    fn stock_producer_finishes_before_claim_and_old_service_stays_retired() {
        let jobs = Jobs::new();
        assert!(!jobs.start_stock(|| false));
        assert!(jobs.start_stock(|| true));
        assert_eq!(
            jobs.claim(7, || panic!("active ordinary producer"))
                .unwrap_err()
                .kind(),
            io::ErrorKind::WouldBlock
        );
        jobs.callbacks.fetch_sub(1, AcqRel);
        jobs.claim(7, || Ok(())).unwrap();
        assert!(!jobs.start_stock(|| true));
        jobs.retire(7, || Ok(())).unwrap();
        let other_service = (1 << 32) | 7;
        jobs.claim(other_service, || Ok(())).unwrap();
        assert!(!jobs.start(7));
        jobs.retire(other_service, || Ok(())).unwrap();
        assert!(jobs.start_stock(|| true));
        jobs.callbacks.fetch_sub(1, AcqRel);
    }

    #[test]
    fn private_completion_requires_the_actual_job_even_after_address_reuse() {
        let mut head = [0usize; 20];
        let mut closure = [0usize; 5];
        let node = head.as_ptr() as usize;
        let object = closure.as_ptr() as usize;
        closure[2] = 77;
        head[2] = 10;
        head[5] = 123;
        head[8] = 1;
        head[17] = object;
        let valid = |out, owner, job, status, registered| unsafe {
            active_private_job(
                node,
                Completion {
                    output: out,
                    owner,
                    job,
                    status,
                },
                registered,
                77,
                10,
            )
        };
        assert!(valid(node + 0x68, 77, 123, 1, object));
        assert!(!valid(node + 0x68, 77, 123, 1, 0)); // retired, including in Stock
        assert!(!valid(node + 0x68, 77, 122, 1, object)); // new job reused this address
        assert!(!valid(node + 0x68, 78, 123, 1, object));
        assert!(!valid(node + 0x68, 77, 123, 2, object));
        assert!(!valid(node + 0x60, 77, 123, 1, object));
        std::hint::black_box((head, closure));
    }

    #[test]
    fn mirror_fighters_are_disambiguated_by_station_and_private_input_words() {
        #[repr(align(8))]
        struct Rows([u8; 0xb0 * 8]);
        let mut rows = Rows([0xff; 0xb0 * 8]);
        let mut slot = [0; RECORD_SIZE];
        slot[8..20].copy_from_slice(b"abcdefghijkl");
        let fighter = 23_u64;
        let row = |table: &mut Rows, lane: usize, station: u8, place: i32| {
            let r = &mut table.0[lane * 0xb0..][..0xb0];
            r[0] = station;
            r[4..8].copy_from_slice(&place.to_le_bytes());
            r[8..16].copy_from_slice(&fighter.to_le_bytes());
            for (n, word) in slot[8..20].as_chunks::<4>().0.iter().enumerate() {
                r[0x60 + n * 8..0x64 + n * 8].copy_from_slice(word);
            }
        };
        row(&mut rows, 0, 9, 1);
        row(&mut rows, 1, 6, 0);
        let inspect =
            |table: &Rows, key| unsafe { scored_lanes(table.0.as_ptr() as usize, 6, key, &slot) };
        assert_eq!(inspect(&rows, fighter), Some((1, 0)));
        assert!(inspect(&rows, fighter + 1).is_none());
        rows.0[0xb0 + 0x68] ^= 1;
        assert!(inspect(&rows, fighter).is_none());
        row(&mut rows, 1, 6, 0);
        row(&mut rows, 2, 4, 2);
        assert!(inspect(&rows, fighter).is_none());
        rows.0[2 * 0xb0] = 0xff;
        rows.0[0] = 6;
        assert!(inspect(&rows, fighter).is_none());
    }

    #[test]
    fn missed_peer_event_never_grants_the_old_result() {
        let jobs = Jobs::new();
        jobs.claim(8, || Ok(())).unwrap();
        let result = jobs.with_peer(8, |_| {
            assert!(jobs.with_peer(8, |_| panic!("nested event")).is_none());
            true
        });
        assert!(result.is_none());
        assert!(jobs.with_peer(7, |_| panic!("stale generation")).is_none());
        jobs.retire(8, || Ok(())).unwrap();
        assert!(jobs.with_peer(8, |_| panic!("retired result")).is_none());
        assert!(jobs
            .with_peer(0, |_| panic!("no service selected"))
            .is_none());
    }

    #[test]
    fn unexpected_second_publication_holds_the_visit_closed() {
        let jobs = Jobs::new();
        jobs.claim(8, || Ok(())).unwrap();
        assert!(jobs.start(8));
        jobs.register(2, &jobs.closure);
        jobs.register(3, &jobs.closure);
        jobs.producer.store(false, Release);
        assert!(jobs.retire(8, || panic!("uncertain owner")).is_err());
        assert!(!jobs.start(8));
    }
}
