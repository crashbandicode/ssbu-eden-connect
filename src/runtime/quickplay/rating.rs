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

    /// Run `write` only while the tables are lent to visit `key`. The visit lock is held
    /// throughout, so no claim or retire runs beside the write.
    fn with_lent<T>(&self, key: u64, write: impl FnOnce() -> io::Result<T>) -> io::Result<T> {
        let visit = self.visit.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
        if key == 0 || visit.key != key || visit.closing || self.fault.load(Acquire) {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        write()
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

/// The disconnect notice as the game queues it: error -993, type 6, from login state 14
/// (.16823c0, return .16823c4). The game ends a repeat of it only by adding a newer kind-0
/// record (state 15, .1682460), and that append gives up at once when
/// `nn::time::StandardNetworkSystemClock::GetCurrentTime` fails (.17051cc).
const NOTICE_CODE: u32 = -993i32 as u32;
const NOTICE_TYPE: u8 = 6;
const NOTICE_FROM: usize = 0x16823c4;
const NOTICE_HELD: u64 = 1 << 63;

/// The word the existing error-queue hook (.167ebf0) hands over: one store, nothing else.
pub(crate) struct NoticeWord(AtomicUsize);

impl NoticeWord {
    pub(crate) const fn new() -> Self {
        Self(AtomicUsize::new(0))
    }

    /// Game hook: store the queued error, its type and the caller's text offset.
    pub(crate) fn hand_over(&self, code: u32, kind: u8, from: usize) {
        let word = NOTICE_HELD | u64::from(kind) << 56 | ((from as u64 >> 2) & 0xff_ffff) << 32 | u64::from(code);
        self.0.store(word as usize, Relaxed);
    }

    /// Worker: true once for each handed-over disconnect notice.
    fn take_notice(&self) -> bool {
        let word = self.0.swap(0, Relaxed) as u64;
        word & NOTICE_HELD != 0
            && word as u32 == NOTICE_CODE
            && (word >> 56) as u8 & 0x7f == NOTICE_TYPE
            && ((word >> 32) & 0xff_ffff) << 2 == NOTICE_FROM as u64
    }
}

// Read and written only by the Switch hook and worker.
#[cfg_attr(not(target_os = "switch"), allow(dead_code))]
pub(crate) static NOTICE: NoticeWord = NoticeWord::new();

/// What one worker pass did with a notice.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum NoticeStep {
    Idle,
    /// Not a private visit with lent tables.
    Left,
    /// The network clock works: the game adds kind 0 itself.
    ClockOk,
    /// The owner was busy; the clock's answer is kept for the next pass.
    Waiting,
    Added,
    /// The newest record is no longer kind 5 or 6: the game's own append got there.
    Superseded,
    Failed,
}

struct PendingNotice {
    visit: u64,
    clock: u32,
    user: Option<u64>,
}

/// One kind-0 record per notice, only for a private visit whose tables are lent, only after
/// the network clock call failed. The clock is asked once per notice.
#[derive(Default)]
struct NoticeGate {
    pending: Option<PendingNotice>,
}

fn clock_text(result: u32) -> String {
    format!("{:04}-{:04}", 2000 + (result & 0x1ff), (result >> 9) & 0x1fff)
}

impl NoticeGate {
    /// `visit`: the private visit the tables are lent to, if any. `network`: the SDK network
    /// clock call (0 = it worked). `user`: the user clock. `newest`: the newest record's kind.
    /// `write`: add the record under the owner rule; `Ok(Some(kind))` added on top of `kind`,
    /// `Ok(None)` the newest record is no longer 5 or 6.
    #[allow(clippy::too_many_arguments)]
    fn step(
        &mut self,
        notice: bool,
        visit: Option<u64>,
        network: impl FnOnce() -> u32,
        user: impl FnOnce() -> Option<u64>,
        newest: impl FnOnce() -> Option<u8>,
        write: impl FnOnce(Option<u64>) -> io::Result<Option<u8>>,
        line: &mut dyn FnMut(&str),
    ) -> NoticeStep {
        if self.pending.as_ref().is_some_and(|p| Some(p.visit) != visit) {
            self.pending = None; // switched away: nothing is written for the old visit
        }
        if notice && self.pending.is_none() {
            let Some(visit) = visit else { return NoticeStep::Left };
            let clock = network();
            if clock == 0 {
                let kind = newest().map_or_else(|| "none".to_string(), |k| k.to_string());
                line(&format!("history notice=-993 newest_kind={kind} network_clock=ok action=none"));
                return NoticeStep::ClockOk;
            }
            self.pending = Some(PendingNotice { visit, clock, user: user() });
        }
        let Some(pending) = self.pending.take() else { return NoticeStep::Idle };
        let clock = clock_text(pending.clock);
        match write(pending.user) {
            Ok(Some(kind)) => {
                line(&format!("history notice=-993 newest_kind={kind} network_clock={clock} action=kind0_added"));
                NoticeStep::Added
            }
            Ok(None) => {
                line(&format!("history notice=-993 newest_kind=other network_clock={clock} action=none"));
                NoticeStep::Superseded
            }
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                self.pending = Some(pending);
                NoticeStep::Waiting
            }
            Err(_) => {
                line(&format!("history notice=-993 network_clock={clock} action=not_added"));
                NoticeStep::Failed
            }
        }
    }
}

/// RAM only, for this run of the game. Per private service and account scope: the history
/// block a visit ended with after SSC added a kind-0 record for a failing network clock (or
/// after a visit that started from such a block). The next visit of the same service and
/// account starts from it instead of empty. With its data id set, the game does not load the
/// service's list again, so the notice that record answered does not come back. A game
/// restart forgets it. Nothing here is logged.
pub(crate) struct HistoryKeep {
    slots: Mutex<Vec<Kept>>,
}

struct Kept {
    service: u64,
    scope: [u8; 32],
    /// A visit's block was copied in: the next visit starts from it.
    filled: bool,
    block: Box<HistoryBlock>,
}

/// Two private services for each of a console's eight users (the coordinator's word on the
/// review of c9f6520). Each slot is made only when a visit needs it; the oldest goes first.
const KEEP_SLOTS: usize = 16;

/// A lock taken or left alone, never waited for: the save hook's side.
fn try_locked<T>(lock: &Mutex<T>) -> io::Result<std::sync::MutexGuard<'_, T>> {
    match lock.try_lock() {
        Ok(guard) => Ok(guard),
        Err(std::sync::TryLockError::Poisoned(poisoned)) => Ok(poisoned.into_inner()),
        Err(std::sync::TryLockError::WouldBlock) => Err(io::ErrorKind::WouldBlock.into()),
    }
}

impl HistoryKeep {
    pub(crate) const fn new() -> Self {
        Self { slots: Mutex::new(Vec::new()) }
    }

    /// Worker only: the slot for this service and account, made now if there is none. The
    /// only place a slot is allocated, and the only one that waits for the lock.
    fn reserve(&self, service: u64, scope: &[u8; 32]) {
        let mut slots = self.slots.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if slots.iter().any(|k| k.service == service && k.scope == *scope) {
            return;
        }
        if slots.len() >= KEEP_SLOTS {
            slots.remove(0);
        }
        slots.push(Kept { service, scope: *scope, filled: false, block: Box::new([0; live::HISTORY_SIZE]) });
    }

    /// Save hook's side: `with` the slot of this service and account, if one exists. The lock
    /// is only tried (WouldBlock: the next frame tries again); nothing is allocated.
    fn try_slot<T>(
        &self,
        service: u64,
        scope: &[u8; 32],
        with: impl FnOnce(Option<&mut Kept>) -> io::Result<T>,
    ) -> io::Result<T> {
        let mut slots = try_locked(&self.slots)?;
        with(slots.iter_mut().find(|k| k.service == service && k.scope == *scope))
    }

    /// The block kept for this service and account (tests).
    #[cfg(test)]
    fn find(&self, service: u64, scope: &[u8; 32]) -> Option<Box<HistoryBlock>> {
        let slots = self.slots.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        slots.iter().find(|k| k.filled && k.service == service && k.scope == *scope).map(|k| k.block.clone())
    }
}

/// One history block: the 100 records and the data id.
pub(crate) type HistoryBlock = [u8; live::HISTORY_SIZE];

/// The lent visit, its service and account scope, and whether its history block is to be
/// kept at its return: it started from a kept block, or SSC added a kind-0 record in it.
struct LentHistory {
    visit: u64,
    service: u64,
    scope: [u8; 32],
    keep: bool,
}

/// The kept blocks and the visit they are lent to. `claim` and `retire` are the save hook's
/// side (the game's thread, under the game's file mutex); `mark_added` is the worker's.
pub(crate) struct HistoryKeeping {
    lent: Mutex<Option<LentHistory>>,
    kept: HistoryKeep,
}

impl HistoryKeeping {
    pub(crate) const fn new() -> Self {
        Self { lent: Mutex::new(None), kept: HistoryKeep::new() }
    }

    /// Save hook: lend to `visit`, starting from the block kept for this service and account,
    /// if any. `attach` does the lend with that block.
    pub(crate) fn claim(
        &self,
        visit: u64,
        service: u64,
        scope: [u8; 32],
        attach: impl FnOnce(Option<&HistoryBlock>) -> io::Result<()>,
    ) -> io::Result<()> {
        // Both locks are only tried, and the lend copies straight from the slot into the live
        // block: no wait and no allocation on the game's thread.
        let mut lent = try_locked(&self.lent)?;
        let keep = self.kept.try_slot(service, &scope, |slot| {
            let kept = slot.filter(|slot| slot.filled).map(|slot| &*slot.block);
            attach(kept).map(|()| kept.is_some())
        })?;
        *lent = Some(LentHistory { visit, service, scope, keep });
        Ok(())
    }

    /// Save hook: return visit `key`'s blocks; `restore` does it and copies the visit's
    /// history into the block it is given, when the visit's block is to be kept.
    pub(crate) fn retire(
        &self,
        key: u64,
        restore: impl FnOnce(Option<&mut HistoryBlock>) -> io::Result<()>,
    ) -> io::Result<()> {
        // As `claim`: tried locks only, and the copy goes straight from the live block into the
        // slot the worker made (or the one this visit started from).
        let mut lent = try_locked(&self.lent)?;
        let kept = lent.as_ref().filter(|l| l.visit == key && l.keep).map(|l| (l.service, l.scope));
        match kept {
            Some((service, scope)) => self.kept.try_slot(service, &scope, |slot| match slot {
                Some(slot) => {
                    restore(Some(&mut *slot.block))?;
                    slot.filled = true;
                    Ok(())
                }
                None => restore(None),
            })?,
            None => restore(None)?,
        }
        if lent.as_ref().is_some_and(|l| l.visit == key) {
            *lent = None;
        }
        Ok(())
    }

    /// The block kept for this service and account (tests).
    #[cfg(test)]
    fn kept(&self, service: u64, scope: &[u8; 32]) -> Option<Box<HistoryBlock>> {
        self.kept.find(service, scope)
    }

    /// Worker: a kind-0 record was added in visit `visit`: keep its block at the return. The
    /// slot it will be copied into is made here, on the worker, so the hook's side finds it.
    pub(crate) fn mark_added(&self, visit: u64) {
        let mut lent = self.lent.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(l) = lent.as_mut().filter(|l| l.visit == visit) {
            l.keep = true;
            self.kept.reserve(l.service, &l.scope);
        }
    }
}

#[path = "rating/live.rs"]
mod live;
#[cfg(target_os = "switch")]
pub(super) use live::OrdinaryRatings;
#[cfg(target_os = "switch")]
mod native;
#[cfg(target_os = "switch")]
pub(super) use native::{claim, install, repeat_notice, retire, warm, write_line};

#[cfg(test)]
mod tests {
    use super::*;

    const PANDO_VISIT: u64 = (2 << 32) | 7;
    const CLOCK_MISMATCH: u32 = 116 | 102 << 9; // 2116-0102
    const OTHER_VISIT: u64 = (3 << 32) | 8;

    /// One gate pass with counted calls; `write` answers with `written`.
    fn pass(
        gate: &mut NoticeGate,
        notice: bool,
        visit: Option<u64>,
        clock: u32,
        written: io::Result<Option<u8>>,
    ) -> (NoticeStep, [u32; 3], Vec<String>) {
        let mut calls = [0u32; 3];
        let mut lines = Vec::new();
        let mut written = Some(written);
        let step = {
            let calls = std::cell::RefCell::new(&mut calls);
            gate.step(
                notice,
                visit,
                || { calls.borrow_mut()[0] += 1; clock },
                || { calls.borrow_mut()[1] += 1; Some(5_000) },
                || Some(6),
                |user| {
                    calls.borrow_mut()[2] += 1;
                    assert_eq!(user, Some(5_000));
                    written.take().unwrap()
                },
                &mut |line| lines.push(line.to_string()),
            )
        };
        (step, calls, lines)
    }

    #[test]
    fn the_hook_word_is_the_notice_only_for_minus_993_type_6_from_login_state_14() {
        let word = NoticeWord::new();
        assert!(!word.take_notice());
        word.hand_over(-993i32 as u32, 6, 0x16823c4);
        assert!(word.take_notice());
        assert!(!word.take_notice(), "taken once");
        for (code, kind, from) in [(-992i32 as u32, 6, 0x16823c4), (-993i32 as u32, 2, 0x16823c4), (-993i32 as u32, 6, 0x16823c8)] {
            word.hand_over(code, kind, from);
            assert!(!word.take_notice(), "{code:#x} {kind} {from:#x}");
        }
    }

    #[test]
    fn clock_fails_one_record_is_added_and_logged() {
        let mut gate = NoticeGate::default();
        let (step, calls, lines) = pass(&mut gate, true, Some(PANDO_VISIT), CLOCK_MISMATCH, Ok(Some(6)));
        assert_eq!(step, NoticeStep::Added);
        assert_eq!(calls, [1, 1, 1]);
        assert_eq!(lines, ["history notice=-993 newest_kind=6 network_clock=2116-0102 action=kind0_added"]);
        assert!(lines.iter().all(|l| !l.contains("refus")));
    }

    #[test]
    fn clock_works_nothing_is_written() {
        let mut gate = NoticeGate::default();
        let (step, calls, lines) = pass(&mut gate, true, Some(PANDO_VISIT), 0, Ok(Some(6)));
        assert_eq!(step, NoticeStep::ClockOk);
        assert_eq!(calls, [1, 0, 0]);
        assert_eq!(lines, ["history notice=-993 newest_kind=6 network_clock=ok action=none"]);
    }

    #[test]
    fn nintendo_nothing_not_even_a_clock_call() {
        let mut gate = NoticeGate::default();
        let (step, calls, lines) = pass(&mut gate, true, None, CLOCK_MISMATCH, Ok(Some(6)));
        assert_eq!(step, NoticeStep::Left);
        assert_eq!(calls, [0, 0, 0]);
        assert!(lines.is_empty());
    }

    #[test]
    fn a_second_notice_in_the_same_visit_is_answered_by_the_record_not_by_a_flag() {
        let mut gate = NoticeGate::default();
        assert_eq!(pass(&mut gate, true, Some(PANDO_VISIT), CLOCK_MISMATCH, Ok(Some(6))).0, NoticeStep::Added);
        // The newest record is now kind 0: the write finds nothing to answer.
        let (step, calls, _) = pass(&mut gate, true, Some(PANDO_VISIT), CLOCK_MISMATCH, Ok(None));
        assert_eq!(step, NoticeStep::Superseded);
        assert_eq!(calls, [1, 1, 1]);
        // A new disconnect in the same visit is answered again.
        assert_eq!(pass(&mut gate, true, Some(PANDO_VISIT), CLOCK_MISMATCH, Ok(Some(6))).0, NoticeStep::Added);
    }
    #[test]
    fn the_games_own_append_first_means_no_record() {
        let mut gate = NoticeGate::default();
        let (step, _, lines) = pass(&mut gate, true, Some(PANDO_VISIT), CLOCK_MISMATCH, Ok(None));
        assert_eq!(step, NoticeStep::Superseded);
        assert_eq!(lines, ["history notice=-993 newest_kind=other network_clock=2116-0102 action=none"]);
    }

    #[test]
    fn a_busy_owner_is_waited_for_without_asking_the_clock_again_and_a_switch_drops_it() {
        let mut gate = NoticeGate::default();
        let busy = || Err(io::ErrorKind::WouldBlock.into());
        assert_eq!(pass(&mut gate, true, Some(PANDO_VISIT), CLOCK_MISMATCH, busy()).0, NoticeStep::Waiting);
        let (step, calls, _) = pass(&mut gate, false, Some(PANDO_VISIT), 0, Ok(Some(6)));
        assert_eq!(step, NoticeStep::Added);
        assert_eq!(calls, [0, 0, 1], "the clock is asked once per notice");
        // Waiting, then the visit switches away: nothing is written for the old visit.
        let mut gate = NoticeGate::default();
        assert_eq!(pass(&mut gate, true, Some(PANDO_VISIT), CLOCK_MISMATCH, busy()).0, NoticeStep::Waiting);
        let (step, calls, lines) = pass(&mut gate, false, Some(OTHER_VISIT), CLOCK_MISMATCH, Ok(Some(6)));
        assert_eq!((step, calls), (NoticeStep::Idle, [0, 0, 0]));
        assert!(lines.is_empty());
        let (step, calls, _) = pass(&mut gate, false, None, CLOCK_MISMATCH, Ok(Some(6)));
        assert_eq!((step, calls), (NoticeStep::Idle, [0, 0, 0]));
    }

    /// One call of the save hook's side on its own thread: its answer, or None when it had not
    /// come back after two seconds (it waited for a lock).
    fn on_the_hook<T: Send + 'static>(call: impl FnOnce() -> T + Send + 'static) -> Option<T> {
        let (done, wait) = std::sync::mpsc::channel();
        std::thread::spawn(move || { let _ = done.send(call()); });
        wait.recv_timeout(std::time::Duration::from_secs(2)).ok()
    }

    /// Review of c9f6520: `claim` and `retire` run on the game's thread under the game's file
    /// mutex. While the worker holds either lock they must come back at once with WouldBlock,
    /// without lending or returning anything, and go through on the next frame.
    #[test]
    fn the_save_hook_never_waits_for_the_worker() {
        static KEEPING: HistoryKeeping = HistoryKeeping::new();
        const SCOPE: [u8; 32] = [4; 32];
        let would_block = |answer: Option<io::Result<bool>>| answer.map(|answer| answer.map_err(|error| error.kind()));
        let claim = || {
            let mut ran = false;
            KEEPING.claim(PANDO_VISIT, 2, SCOPE, |_| { ran = true; Ok(()) }).map(|()| ran)
        };
        let retire = || {
            let mut ran = false;
            KEEPING.retire(PANDO_VISIT, |_| { ran = true; Ok(()) }).map(|()| ran)
        };
        // The worker holds the visit's word (as in `mark_added`).
        let worker = KEEPING.lent.lock().unwrap();
        assert_eq!(would_block(on_the_hook(claim)), Some(Err(io::ErrorKind::WouldBlock)), "claim waited for the worker");
        drop(worker);
        // The worker holds the slots (as while it makes one).
        let worker = KEEPING.kept.slots.lock().unwrap();
        assert_eq!(would_block(on_the_hook(claim)), Some(Err(io::ErrorKind::WouldBlock)), "claim waited for the slots");
        drop(worker);
        // The next frame: it goes through.
        assert_eq!(would_block(on_the_hook(claim)), Some(Ok(true)));
        KEEPING.mark_added(PANDO_VISIT);
        let worker = KEEPING.lent.lock().unwrap();
        assert_eq!(would_block(on_the_hook(retire)), Some(Err(io::ErrorKind::WouldBlock)), "retire waited for the worker");
        drop(worker);
        let worker = KEEPING.kept.slots.lock().unwrap();
        assert_eq!(would_block(on_the_hook(retire)), Some(Err(io::ErrorKind::WouldBlock)), "retire waited for the slots");
        drop(worker);
        assert_eq!(would_block(on_the_hook(retire)), Some(Ok(true)));
    }

    /// A slot is made by the worker and only when a visit needs one; a visit with a working
    /// clock (nothing added) keeps nothing and makes none.
    #[test]
    fn a_slot_is_made_by_the_worker_only_when_a_record_was_added() {
        let keeping = HistoryKeeping::new();
        const SCOPE: [u8; 32] = [4; 32];
        let slots = |keeping: &HistoryKeeping| keeping.kept.slots.lock().unwrap().len();
        keeping.claim(PANDO_VISIT, 2, SCOPE, |kept| { assert!(kept.is_none()); Ok(()) }).unwrap();
        keeping.retire(PANDO_VISIT, |keep| { assert!(keep.is_none()); Ok(()) }).unwrap();
        assert_eq!(slots(&keeping), 0, "a working clock keeps nothing");
        keeping.claim(PANDO_VISIT, 2, SCOPE, |kept| { assert!(kept.is_none()); Ok(()) }).unwrap();
        assert_eq!(slots(&keeping), 0, "the hook's side makes no slot");
        keeping.mark_added(PANDO_VISIT);
        assert_eq!(slots(&keeping), 1, "the worker made it");
        keeping.retire(PANDO_VISIT, |keep| { keep.expect("the visit's block is kept")[0] = 7; Ok(()) }).unwrap();
        // The next visit of the same service and account starts from it; another does not.
        keeping.claim(OTHER_VISIT, 3, SCOPE, |kept| { assert!(kept.is_none()); Ok(()) }).unwrap();
        keeping.retire(OTHER_VISIT, |keep| { assert!(keep.is_none()); Ok(()) }).unwrap();
        keeping.claim(PANDO_VISIT + 1, 2, SCOPE, |kept| { assert_eq!(kept.map(|block| block[0]), Some(7)); Ok(()) }).unwrap();
        // A return that fails leaves the kept block as it was, and the visit lent.
        assert!(keeping.retire(PANDO_VISIT + 1, |_| Err(io::ErrorKind::WouldBlock.into())).is_err());
        keeping.retire(PANDO_VISIT + 1, |keep| { keep.expect("kept again")[0] = 8; Ok(()) }).unwrap();
        assert_eq!(slots(&keeping), 1);
    }

    #[test]
    fn the_lent_write_runs_only_for_the_visit_the_tables_are_lent_to() {
        let jobs = Jobs::new();
        let mut ran = 0;
        assert!(jobs.with_lent(PANDO_VISIT, || { ran += 1; Ok(()) }).is_err(), "nothing lent: Nintendo");
        jobs.claim(PANDO_VISIT, || Ok(())).unwrap();
        assert!(jobs.with_lent(OTHER_VISIT, || { ran += 1; Ok(()) }).is_err());
        assert!(jobs.with_lent(0, || { ran += 1; Ok(()) }).is_err());
        jobs.with_lent(PANDO_VISIT, || { ran += 1; Ok(()) }).unwrap();
        assert_eq!(ran, 1);
    }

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
