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

unsafe fn load(address: usize, offset: usize) -> usize {
    if address == 0 {
        return 0;
    }
    unsafe { ((address + offset) as *const usize).read_volatile() }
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
}

/// Which native writer a rating call belongs to.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Producer {
    Stock,
    Private,
    Companion,
}

/// The selected service as the rating hooks see it. A private visit names its
/// writer; `Writer::None` is a service without one.
#[derive(Clone, Copy)]
enum Scope {
    Stock,
    Private { visit: u64, writer: Writer },
    Closed,
}

impl Jobs {
    const fn new() -> Self {
        Self {
            visit: Mutex::new(Visit {
                key: 0,
                closing: false,
            }),
            producer: AtomicBool::new(false),
            closure: AtomicUsize::new(0),
            destination: AtomicUsize::new(0),
            callbacks: AtomicUsize::new(0),
            fault: AtomicBool::new(false),
        }
    }

    /// The service fence for one rating call. It decides whose call this is and
    /// never looks at the record: a private visit's call must come from the owner
    /// of the table lent to that visit and hold the visit's claim; a Nintendo call
    /// must come from Nintendo's owner while no table is lent.
    fn route(
        &self,
        scope: Scope,
        owner: usize,
        birth: usize,
        stock_owner: impl FnOnce() -> usize,
        still_stock: impl FnOnce() -> bool,
    ) -> Result<Producer, (Writer, Refusal)> {
        match scope {
            Scope::Stock if owner != 0 && owner == stock_owner() => {
                if self.start_stock(still_stock) {
                    Ok(Producer::Stock)
                } else {
                    Err((Writer::Stock, Refusal::Callbacks))
                }
            }
            Scope::Stock => Err((Writer::Stock, Refusal::Owner)),
            Scope::Private { visit, writer } => {
                let producer = match writer {
                    Writer::Private => Producer::Private,
                    Writer::Companion => Producer::Companion,
                    Writer::None | Writer::Stock => return Err((Writer::None, Refusal::Writer)),
                };
                if owner == 0 || owner != birth {
                    return Err((writer, Refusal::Owner));
                }
                self.start_checked(visit).map(|()| producer).map_err(|why| (writer, why))
            }
            Scope::Closed => Err((Writer::None, Refusal::Scope)),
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
}

const REFUSALS: [&str; 12] = [
    "sent", "scope", "owner", "writer", "busy", "visit", "closing", "fault", "closure",
    "destination", "callbacks", "producer",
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
/// bits 24..32 refusal, bit 32 native writer returned non-zero.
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
    fn record(&self, apply: bool, writer: Writer, refusal: Refusal, accepted: bool) {
        let seq = (self.word.load(Relaxed) & 0xffff) % 0xffff + 1;
        let word = seq
            | u64::from(apply) << 16
            | (writer as u64) << 17
            | (refusal as u64) << 24
            | u64::from(accepted) << 32;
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
            format!("rating_write declined reason={reason} writer={writer} apply={apply}")
        };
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
        assert_eq!(REFUSALS.len(), Refusal::Producer as usize + 1);
        let outcome = WriteOutcome::new();
        let mut seen = 0;
        assert_eq!(outcome.line(&mut seen), None);
        outcome.record(true, Writer::Private, Refusal::Owner, false);
        assert_eq!(outcome.line(&mut seen).as_deref(),
            Some("rating_write declined reason=owner writer=private apply=yes"));
        assert_eq!(outcome.line(&mut seen), None);
        // A pre-match write and the scored one, both sent as the game made them.
        outcome.record(false, Writer::Private, Refusal::Sent, true);
        assert_eq!(outcome.line(&mut seen).as_deref(),
            Some("rating_write sent writer=private apply=no native=accepted"));
        outcome.record(false, Writer::Private, Refusal::Busy, false);
        outcome.record(true, Writer::Private, Refusal::Sent, true);
        outcome.skip(SKIPPED_DELETE);
        outcome.skip(SKIPPED_BIRTH);
        assert_eq!(outcome.line(&mut seen).as_deref(),
            Some("rating_write sent writer=private apply=yes native=accepted earlier_unlogged=1 skipped_before_private=birth,delete"));
        outcome.record(false, Writer::Companion, Refusal::Sent, false);
        let line = outcome.line(&mut seen).unwrap();
        assert!(line.starts_with("rating_write sent writer=companion apply=no native=declined"), "{line}");
        // The same outcome written again is still a new write.
        outcome.record(false, Writer::Companion, Refusal::Sent, false);
        assert!(outcome.line(&mut seen).is_some());
        // Only words, never digits beyond the unlogged count.
        assert!(!line.contains("0x"));
    }

    #[test]
    fn every_refusal_and_writer_has_its_own_word() {
        use Refusal::*;
        let all = [Sent, Scope, Owner, Writer, Busy, Visit, Closing, Fault, Closure, Destination,
                   Callbacks, Producer];
        assert_eq!(all.len(), REFUSALS.len());
        for (index, refusal) in all.into_iter().enumerate() {
            assert_eq!(refusal as usize, index);
            let outcome = WriteOutcome::new();
            outcome.record(false, super::Writer::None, refusal, false);
            let line = outcome.line(&mut 0).unwrap();
            assert!(line.contains(REFUSALS[index]), "{line}");
            // No refusal judges the record or where its numbers came from.
            assert!(!line.contains("detail="), "{line}");
        }
        for word in ["record", "catalog", "fighter", "frame", "lanes", "peer", "mismatch"] {
            assert!(!REFUSALS.contains(&word));
        }
        for (index, writer) in [super::Writer::None, super::Writer::Stock, super::Writer::Private,
                                super::Writer::Companion].into_iter().enumerate() {
            let outcome = WriteOutcome::new();
            outcome.record(true, writer, Busy, false);
            assert!(outcome.line(&mut 0).unwrap().contains(&format!("writer={}", WRITERS[index])));
        }
        let outcome = WriteOutcome::new();
        outcome.skip(SKIPPED_UNBIND);
        outcome.record(true, super::Writer::Stock, Sent, true);
        assert!(outcome.line(&mut 0).unwrap().ends_with(" skipped_before_private=unbind"));
    }

    const VISIT: u64 = (2 << 32) | 5;
    const LENT_OWNER: usize = 0x7000;
    const NINTENDO_OWNER: usize = 0x9000;

    fn private(jobs: &Jobs, writer: Writer, visit: u64, owner: usize) -> Result<Producer, (Writer, Refusal)> {
        jobs.route(
            Scope::Private { visit, writer },
            owner,
            LENT_OWNER,
            || panic!("a private visit never reads Nintendo's owner"),
            || panic!("a private visit never starts a Nintendo producer"),
        )
    }

    fn nintendo(jobs: &Jobs, owner: usize, still_stock: bool) -> Result<Producer, (Writer, Refusal)> {
        jobs.route(Scope::Stock, owner, LENT_OWNER, || NINTENDO_OWNER, || still_stock)
    }

    #[test]
    fn private_visit_sends_every_rating_write_the_game_makes() {
        // The route never sees the record, the apply flag, the caller or the peer:
        // host or guest, pre-match or scored, the first match or a later one.
        for (writer, producer) in [(Writer::Private, Producer::Private), (Writer::Companion, Producer::Companion)] {
            let jobs = Jobs::new();
            jobs.claim(VISIT, || Ok(())).unwrap();
            for _ in 0..6 {
                assert_eq!(private(&jobs, writer, VISIT, LENT_OWNER), Ok(producer));
                // The update hook releases the producer when the native writer returns.
                jobs.producer.store(false, Release);
            }
            jobs.retire(VISIT, || Ok(())).unwrap();
        }
    }

    #[test]
    fn private_visit_writes_only_through_its_own_lent_table_and_claim() {
        let jobs = Jobs::new();
        // No claim: nothing is lent, nothing is written.
        assert_eq!(private(&jobs, Writer::Private, VISIT, LENT_OWNER), Err((Writer::Private, Refusal::Visit)));
        jobs.claim(VISIT, || Ok(())).unwrap();
        // Nintendo's owner, or none, is never the private writer's owner.
        for owner in [NINTENDO_OWNER, 0] {
            assert_eq!(private(&jobs, Writer::Private, VISIT, owner), Err((Writer::Private, Refusal::Owner)));
            assert_eq!(private(&jobs, Writer::Companion, VISIT, owner), Err((Writer::Companion, Refusal::Owner)));
        }
        // Another service, another generation, or a service without a writer.
        for other in [VISIT + 1, VISIT + (1 << 32)] {
            assert_eq!(private(&jobs, Writer::Private, other, LENT_OWNER), Err((Writer::Private, Refusal::Visit)));
        }
        assert_eq!(private(&jobs, Writer::None, VISIT, LENT_OWNER), Err((Writer::None, Refusal::Writer)));
        assert_eq!(private(&jobs, Writer::Stock, VISIT, LENT_OWNER), Err((Writer::None, Refusal::Writer)));
        // While the table is lent, no Nintendo write starts, from either owner.
        assert_eq!(nintendo(&jobs, NINTENDO_OWNER, true), Err((Writer::Stock, Refusal::Callbacks)));
        assert_eq!(nintendo(&jobs, LENT_OWNER, true), Err((Writer::Stock, Refusal::Owner)));
        assert_eq!(jobs.callbacks.load(Acquire), PRIVATE_TABLE);
        // A closed scope writes nowhere.
        let closed = jobs.route(Scope::Closed, LENT_OWNER, LENT_OWNER, || panic!("closed"), || panic!("closed"));
        assert_eq!(closed, Err((Writer::None, Refusal::Scope)));
        // One write at a time, and none once the visit is closing.
        assert_eq!(private(&jobs, Writer::Private, VISIT, LENT_OWNER), Ok(Producer::Private));
        assert_eq!(private(&jobs, Writer::Private, VISIT, LENT_OWNER), Err((Writer::Private, Refusal::Producer)));
        jobs.producer.store(false, Release);
        jobs.retire(VISIT, || Ok(())).unwrap();
        assert_eq!(private(&jobs, Writer::Private, VISIT, LENT_OWNER), Err((Writer::Private, Refusal::Visit)));
    }

    #[test]
    fn nintendo_visit_is_untouched() {
        let jobs = Jobs::new();
        for _ in 0..2 {
            assert_eq!(nintendo(&jobs, NINTENDO_OWNER, true), Ok(Producer::Stock));
            assert_eq!(jobs.callbacks.load(Acquire), 1);
            // The update hook returns the use when the native writer returns.
            jobs.callbacks.fetch_sub(1, AcqRel);
            assert_eq!(nintendo(&jobs, LENT_OWNER, true), Err((Writer::Stock, Refusal::Owner)));
            assert_eq!(nintendo(&jobs, 0, true), Err((Writer::Stock, Refusal::Owner)));
            // The scope left Nintendo while the producer started: nothing is held.
            assert_eq!(nintendo(&jobs, NINTENDO_OWNER, false), Err((Writer::Stock, Refusal::Callbacks)));
            assert_eq!(jobs.callbacks.load(Acquire), 0);
            // The same after a private visit came and went.
            jobs.claim(VISIT, || Ok(())).unwrap();
            jobs.retire(VISIT, || Ok(())).unwrap();
        }
    }

    #[test]
    fn site_guard_names_the_first_changed_window() {
        use crate::site_guard::first_window_mismatch;

        // Synthetic text; no retail instructions.
        let text: Vec<u8> = (0..0x200u32).map(|n| (n * 7 + 3) as u8).collect();
        let hash = |offset: usize| {
            text[offset..offset + 64].iter().fold(2166136261u32, |hash, &byte| {
                (hash ^ u32::from(byte)).wrapping_mul(16777619)
            })
        };
        let windows = [(0x10, hash(0x10)), (0x90, hash(0x90)), (0x1c0, hash(0x1c0))];
        assert_eq!(first_window_mismatch(&text, &windows), None);
        let mut changed = text.clone();
        changed[0x90 + 63] ^= 1;
        assert_eq!(first_window_mismatch(&changed, &windows), Some(0x90));
        changed[0x10] ^= 1;
        assert_eq!(first_window_mismatch(&changed, &windows), Some(0x10));
        // A window that runs past the text is a mismatch, not a read.
        assert_eq!(first_window_mismatch(&text[..0x1ff], &windows), Some(0x1c0));
    }

    #[test]
    fn write_outcome_sequence_wraps_without_reaching_zero() {
        let outcome = WriteOutcome::new();
        outcome.word.store(0xffff, Relaxed);
        let mut seen = 0xffff;
        outcome.record(true, Writer::Stock, Refusal::Sent, true);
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
