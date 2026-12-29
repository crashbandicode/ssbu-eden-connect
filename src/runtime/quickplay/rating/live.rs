use super::{load, restore_cold, TABLE_SIZE};
use std::{io, mem::MaybeUninit, ptr};

/// Scratch owned by the worker-allocated save view, for exactly one private visit.
pub(crate) struct OrdinaryRatings {
    generation: u64,
    owner: usize,
    table: [u8; TABLE_SIZE],
    history: [u8; HISTORY_SIZE],
    // The native constructor initializes the version, but leaves the body unspecified
    // before a successful read. Preserve its representation without interpreting it.
    reply: [MaybeUninit<u8>; 20],
    version: u8,
    context: usize,
    incarnation: usize,
}

impl OrdinaryRatings {
    pub(crate) const fn new() -> Self {
        Self {
            generation: 0,
            owner: 0,
            table: [0; TABLE_SIZE],
            history: [0; HISTORY_SIZE],
            reply: [MaybeUninit::uninit(); 20],
            version: 0,
            context: 0,
            incarnation: 0,
        }
    }

    unsafe fn take_reply(&mut self, ctx: usize, epoch: usize) {
        if ctx != 0 {
            self.version = unsafe { ((ctx + 0x100) as *const u8).read() };
            unsafe {
                ptr::copy_nonoverlapping(
                    (ctx + 0x104) as *const MaybeUninit<u8>,
                    self.reply.as_mut_ptr(),
                    self.reply.len(),
                );
                reset_reply(ctx);
            }
        }
        self.context = ctx;
        self.incarnation = epoch;
    }

    unsafe fn return_reply(&mut self, ctx: usize, disposition: ReplyReturn) {
        match disposition {
            ReplyReturn::Restore => unsafe {
                ((ctx + 0x100) as *mut u8).write(self.version);
                ptr::copy_nonoverlapping(
                    self.reply.as_ptr(),
                    (ctx + 0x104) as *mut MaybeUninit<u8>,
                    self.reply.len(),
                );
            },
            ReplyReturn::Reset => unsafe { reset_reply(ctx) },
            ReplyReturn::None => {}
        }
        self.reply.fill(MaybeUninit::new(0));
        self.version = 0;
        self.context = 0;
        self.incarnation = 0;
    }

    fn take(&mut self, key: u64, owner: usize, table: &mut [u8; TABLE_SIZE]) -> io::Result<()> {
        if key == 0 || owner == 0 || self.generation != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.table.copy_from_slice(table);
        restore_cold(table);
        self.owner = owner;
        self.generation = key;
        Ok(())
    }

    fn give_back(
        &mut self,
        key: u64,
        owner: usize,
        table: &mut [u8; TABLE_SIZE],
    ) -> io::Result<()> {
        if key == 0 || self.generation != key || self.owner != owner {
            return Err(io::ErrorKind::InvalidData.into());
        }
        table.copy_from_slice(&self.table);
        self.table.fill(0);
        self.owner = 0;
        self.generation = 0;
        Ok(())
    }

    /// Lend the owner's per-service blocks to visit `key`: the rating table cold, the penalty
    /// history empty with data id 0, so the login loader (.1704db0) fetches the visited
    /// service's own object. The caller holds the owner idle.
    unsafe fn lend(&mut self, key: u64, owner: usize) -> io::Result<()> {
        unsafe { self.lend_from(key, owner, None) }
    }

    /// `lend`, but the visit's history starts from `kept`: the block this service and account
    /// ended its last visit with in this run (see `HistoryKeep`). With its data id set, the
    /// game does not load the list again.
    unsafe fn lend_from(
        &mut self,
        key: u64,
        owner: usize,
        kept: Option<&[u8; HISTORY_SIZE]>,
    ) -> io::Result<()> {
        let (table, history) = unsafe { owner_blocks(owner) }?;
        self.take(key, owner, table)?;
        self.history.copy_from_slice(history);
        match kept {
            Some(kept) => history.copy_from_slice(kept),
            None => history.fill(0),
        }
        Ok(())
    }

    /// Return the home blocks the visit `key` borrowed. The visit's records and id are dropped:
    /// they belong to the visited service, which keeps its own copy.
    unsafe fn return_lent(&mut self, key: u64, owner: usize) -> io::Result<()> {
        unsafe { self.return_keeping(key, owner, None) }
    }

    /// `return_lent`, first copying the visit's block into `keep` when one is given.
    unsafe fn return_keeping(
        &mut self,
        key: u64,
        owner: usize,
        keep: Option<&mut [u8; HISTORY_SIZE]>,
    ) -> io::Result<()> {
        let (table, history) = unsafe { owner_blocks(owner) }?;
        self.give_back(key, owner, table)?;
        // Straight from the live block, before the home block goes back over it: no copy of
        // it on this (the game's) thread's stack.
        if let Some(keep) = keep {
            keep.copy_from_slice(history);
        }
        history.copy_from_slice(&self.history);
        self.history.fill(0);
        Ok(())
    }
}

const BUSY_AT: usize = 0x10;
const TABLE_AT: usize = 0xc0;
/// 100 penalty records of {u64 time, u8 kind}, 16 bytes apart, then the DataStore data id at
/// +0x1370. Filled by the load callback .16ff350, appended and uploaded by .1705170 (callback
/// .16ffe60 stores a new id), read by login state .1682300 for the disconnect notice.
const HISTORY_AT: usize = 0xd30;
pub(super) const HISTORY_SIZE: usize = 0x1378 - HISTORY_AT;

/// The native busy word: the id of the job the owner started last. The history loader stores it
/// at .1705114 (.1704eec stores 0: the job could not start) and the append at .1705b94, each
/// after its job is running; the history callbacks clear it only after their last write
/// (.16ff524, .16ffe70, .16ffeb8).
///
/// It is ONE word for all of the owner's jobs (some 29 stores in .16fe000-.170d000) and no starter
/// reads it first. It covers a late history callback only while no second owner job runs beside
/// the history job: another job's callback clears the word too. The history jobs are not the
/// job class `check_rating_jobs` first looked for (+0x509e018 is set at .1704230 and .17046b4 only).
/// So `check_rating_jobs` also finds this owner's history jobs themselves in the job lists.
unsafe fn owner_idle(owner: usize) -> io::Result<()> {
    if owner == 0 {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if unsafe { ((owner + BUSY_AT) as *const u32).read_volatile() } != 0 {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    Ok(())
}

#[allow(clippy::type_complexity)]
unsafe fn owner_blocks<'a>(
    owner: usize,
) -> io::Result<(&'a mut [u8; TABLE_SIZE], &'a mut [u8; HISTORY_SIZE])> {
    const _: () = assert!(TABLE_AT + TABLE_SIZE <= HISTORY_AT);
    unsafe { owner_idle(owner) }?;
    Ok(unsafe {
        (
            &mut *((owner + TABLE_AT) as *mut [u8; TABLE_SIZE]),
            &mut *((owner + HISTORY_AT) as *mut [u8; HISTORY_SIZE]),
        )
    })
}

const RECORD_STRIDE: usize = 16;
const RECORDS: usize = 100;

/// The newest record's kind (index 0), when that record is set.
fn newest_kind(history: &[u8; HISTORY_SIZE]) -> Option<u8> {
    (history[..8] != [0; 8]).then_some(history[8])
}

/// What state 15 (.1682460) would have done had its append not failed on the network clock:
/// one {time, kind 0} record at index 0, the others one place down, the last of 100 dropped.
/// Only while the newest record is a disconnect (kind 5 or 6); returns that kind. The time is
/// the user clock, but always newer than the newest record. The data id is left alone.
fn insert_clean_record(history: &mut [u8; HISTORY_SIZE], user: Option<u64>) -> Option<u8> {
    let kind = newest_kind(history).filter(|&kind| kind == 5 || kind == 6)?;
    let newest = u64::from_le_bytes(history[..8].try_into().ok()?);
    let time = user.filter(|&t| t > newest).unwrap_or(newest.checked_add(1)?);
    history.copy_within(..(RECORDS - 1) * RECORD_STRIDE, RECORD_STRIDE);
    history[..RECORD_STRIDE].fill(0);
    history[..8].copy_from_slice(&time.to_le_bytes());
    Some(kind)
}

/// Add the record in the owner's live history block: the block lent to the current visit.
/// The owner must be idle (busy word 0); the caller also holds the scheduler idle.
unsafe fn add_clean_record(owner: usize, user: Option<u64>) -> io::Result<Option<u8>> {
    let (_, history) = unsafe { owner_blocks(owner) }?;
    Ok(insert_clean_record(history, user))
}

/// The live block's newest kind, for the log line only.
#[cfg_attr(not(target_os = "switch"), allow(dead_code))]
unsafe fn live_newest_kind(owner: usize) -> Option<u8> {
    if owner == 0 {
        return None;
    }
    newest_kind(unsafe { &*((owner + HISTORY_AT) as *const [u8; HISTORY_SIZE]) })
}

unsafe fn reset_reply(ctx: usize) {
    // Reset the constructor's version byte. The v0 three u32/u64 response body
    // is output-only; clear it independently, without publishing a response or
    // setting the owner's initialized flag. Native 115/84 still has to succeed.
    unsafe {
        ((ctx + 0x100) as *mut u8).write(0);
        ptr::write_bytes((ctx + 0x104) as *mut u8, 0, 20);
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum ReplyReturn {
    None,
    Restore,
    Reset,
}

fn reply_return(saved: usize, now: usize, before: usize, after: usize) -> io::Result<ReplyReturn> {
    if before == usize::MAX || after == usize::MAX {
        return Err(io::ErrorKind::InvalidData.into());
    }
    match (saved, now) {
        (0, 0) => Ok(ReplyReturn::None), // unmaterialized, or genuinely retired
        (0, _) if before.checked_add(1) == Some(after) => Ok(ReplyReturn::Reset),
        (_, _) if saved == now && before == after => Ok(ReplyReturn::Restore),
        _ => Err(io::ErrorKind::InvalidData.into()),
    }
}

// Called at settled Main. The sole ctor +22b8d6c publishes all three links
// before publishing root at +22b9200; no recorded birth is needed for first L3.
unsafe fn owned_rating_manager(base: usize, root: usize, expected: usize) -> io::Result<usize> {
    let hub = unsafe { load(root, 8) };
    let owner = unsafe { load(hub, 0xa8) };
    if owner == 0
        || (expected != 0 && expected != owner)
        || unsafe { load(hub, 0xa0) } != base + 0x509cbb8
        || unsafe { load(owner, 8) } != root
        || unsafe { load(owner, 0x30) } != base + 0x509cd58
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    Ok(owner)
}

/// The DataStore job class the history loader (.1704fb8) and the append (.1705690, .1705948)
/// enqueue. Other DataStore work uses it too (.16c2954, .370e67c, .370e71c).
const DATASTORE_JOB: usize = 0x523c1b0;
/// The owner's member callback: [+0] this class, [+0x10] the owner, [+0x18] the method.
const OWNER_CALLBACK: usize = 0x509ca08;
/// The two history methods: load reply (.16ff350, closure built at .1704e74) and upload reply
/// (.16ffe60, closures built at .17053a4 and .170553c).
const HISTORY_METHODS: [usize; 2] = [0x16ff350, 0x16ffe60];
/// A queued job's callback, as the append stores it at .17056f8 (job + 0x88).
const QUEUED_CALLBACK_AT: usize = 0x88;

/// This owner's history load or upload. Only a queued job's callback cell is known; a running
/// job is matched by its class alone (see `check_rating_jobs`).
unsafe fn history_callback(base: usize, owner: usize, callback: usize) -> bool {
    callback != 0
        && callback & 7 == 0
        && owner != 0
        && unsafe { load(callback, 0) } == base + OWNER_CALLBACK
        && unsafe { load(callback, 0x10) } == owner
        && HISTORY_METHODS
            .iter()
            .any(|&method| unsafe { load(callback, 0x18) } == base + method)
}

// Only read the two native job collections while their own locks are held. The owner's busy
// word is shared by all its jobs, so a history job still out is found here, in the lists.
unsafe fn check_rating_jobs(base: usize, scheduler: usize, owner: usize) -> io::Result<()> {
    let mut node = unsafe { load(scheduler, 0x30) };
    let start = unsafe { load(scheduler, 0x10) };
    let end = unsafe { load(scheduler, 0x18) };
    let mut remaining = end.saturating_sub(start) / 0x18;
    while node != 0 {
        if remaining == 0 || node & 7 != 0 || node < start || node > end.saturating_sub(0x18) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let class = unsafe { load(node, 0x10) };
        if class == base + 0x509e018
            || (class == base + DATASTORE_JOB
                && unsafe { history_callback(base, owner, load(node, QUEUED_CALLBACK_AT)) })
        {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        remaining -= 1;
        node = unsafe { load(node, 8) };
    }
    for index in 0..16 {
        let slot = scheduler + 0x60 + index * 0x208;
        // Where a running slot keeps the job's callback is not established, so any running
        // DataStore job holds the switch until it has finished. That only waits longer.
        if unsafe { (slot as *const u8).read_volatile() } != 0
            && matches!(unsafe { load(slot, 8) }, c if c == base + 0x509e018 || c == base + DATASTORE_JOB)
        {
            return Err(io::ErrorKind::WouldBlock.into());
        }
    }
    Ok(())
}

#[cfg(target_os = "switch")]
mod game {
    use super::*;
    use skyline::hooks::InlineCtx;
    use std::sync::atomic::{AtomicUsize, Ordering};

    static INCARNATION: AtomicUsize = AtomicUsize::new(0);

    #[skyline::hook(offset = 0x170d5ac, inline)]
    unsafe fn ssc_rating_context_published(_ctx: &InlineCtx) {
        if !crate::runtime::quickplay::private_selected_this_boot() { return; }
        // Retail publishes a freshly allocated, fully constructed TaskRating holder here.
        let _ = INCARNATION.fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
            Some(old.saturating_add(1))
        });
    }

    pub(in super::super) fn install() {
        skyline::install_hooks!(ssc_rating_context_published);
    }

    unsafe extern "C" {
        #[link_name = "_ZNSt3__115recursive_mutex8try_lockEv"]
        fn try_recursive(lock: usize) -> bool;
        #[link_name = "_ZNSt3__115recursive_mutex6unlockEv"]
        fn unlock_recursive(lock: usize);
    }

    struct Held(usize);

    impl Held {
        unsafe fn acquire(lock: usize) -> io::Result<Self> {
            if unsafe { try_recursive(lock) } {
                Ok(Self(lock))
            } else {
                Err(io::ErrorKind::WouldBlock.into())
            }
        }
    }

    impl Drop for Held {
        fn drop(&mut self) {
            unsafe { unlock_recursive(self.0) };
        }
    }

    unsafe fn idle_scheduler(
        base: usize,
        system: usize,
        owner: usize,
    ) -> io::Result<Option<(Held, Held)>> {
        let scheduler = unsafe { load(system, 0x30) };
        if scheduler == 0 {
            // +22b8ee8 starts it null. A rating job cannot enqueue without it.
            return Ok(None);
        }
        // The game's list lock spans the actual callback, destructor and unlink
        // (+22de3fc..+22de4b4). Its separate fixed slots have their own mutex.
        let list = unsafe { Held::acquire(scheduler + 0x40) }?;
        let fixed = unsafe { Held::acquire(scheduler + 0x20e0) }?;
        unsafe { check_rating_jobs(base, scheduler, owner) }?;
        Ok(Some((list, fixed)))
    }

    unsafe fn rating_context(base: usize, owner: usize) -> io::Result<usize> {
        let entries = unsafe { load(base, 0x533a0b8) };
        if entries != 0 {
            for i in 0..8 {
                let entry = entries + i * 0x18;
                if unsafe { load(entry, 0) } & 0xff_ffff_ffff != 0x0006_d889_2622 {
                    continue;
                }
                let holder = unsafe { load(entry, 8) };
                if unsafe { load(entry, 0x10) } != owner + 0x30
                    || holder != unsafe { load(owner, 0x38) }
                {
                    break;
                }
                if holder == 0 {
                    return Ok(0);
                }
                if unsafe { load(holder, 0) } != base + 0x509cd00 {
                    break;
                }
                let ctx = unsafe { load(holder, 0x10) };
                if ctx == 0 || unsafe { load(ctx, 0xf8) } != base + 0x509cd38 {
                    break;
                }
                if !unsafe { super::super::cleared_rating_reply(ctx) } {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                return Ok(ctx);
            }
        }
        Err(io::ErrorKind::InvalidData.into())
    }

    unsafe fn with_idle_owner<T>(
        base: usize,
        expected: usize,
        f: impl FnOnce(usize, usize, usize) -> io::Result<T>,
    ) -> io::Result<T> {
        let root = unsafe { load(base, 0x52c4c58) };
        let owner = unsafe { owned_rating_manager(base, root, expected) }?;
        let system = unsafe { load(base, 0x533a0a0) };
        if system == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let _guards = unsafe { idle_scheduler(base, system, owner) }?;
        if unsafe { ((owner + 0x10) as *const u32).read_volatile() } != 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        let ctx = unsafe { rating_context(base, owner) }?;
        let epoch = INCARNATION.load(Ordering::Acquire);
        if epoch == usize::MAX {
            return Err(io::ErrorKind::InvalidData.into());
        }
        f(owner, ctx, epoch)
    }

    /// The owner rule as it applies to the history block: the owner seen at the lend, its job
    /// lists without a rating or history job (scheduler locks held), its busy word 0. The rating
    /// reply map is the rating table's condition, not the history's, so it is not asked here.
    pub(in super::super) unsafe fn add_clean_record_idle(
        base: usize,
        expected: usize,
        user: Option<u64>,
    ) -> io::Result<Option<u8>> {
        if expected == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let root = unsafe { load(base, 0x52c4c58) };
        let owner = unsafe { owned_rating_manager(base, root, expected) }?;
        let system = unsafe { load(base, 0x533a0a0) };
        if system == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let _guards = unsafe { idle_scheduler(base, system, owner) }?;
        unsafe { add_clean_record(owner, user) }
    }

    pub(in super::super) unsafe fn newest_kind_of(base: usize, expected: usize) -> Option<u8> {
        let root = unsafe { load(base, 0x52c4c58) };
        let owner = unsafe { owned_rating_manager(base, root, expected) }.ok()?;
        unsafe { live_newest_kind(owner) }
    }

    impl OrdinaryRatings {
        pub(in super::super) unsafe fn claim(
            &mut self,
            base: usize,
            key: u64,
            observed_birth: usize,
            kept: Option<&[u8; HISTORY_SIZE]>,
        ) -> io::Result<usize> {
            unsafe {
                with_idle_owner(base, observed_birth, |owner, ctx, epoch| {
                    if ctx != 0 && load(ctx, 0) != 0 {
                        // A still-connected previous DataStore client has not retired.
                        return Err(io::ErrorKind::WouldBlock.into());
                    }
                    self.lend_from(key, owner, kept)?;
                    self.take_reply(ctx, epoch);
                    Ok(owner)
                })
            }
        }

        pub(in super::super) unsafe fn retire(
            &mut self,
            base: usize,
            key: u64,
            keep: Option<&mut [u8; HISTORY_SIZE]>,
        ) -> io::Result<()> {
            unsafe {
                with_idle_owner(base, self.owner, |owner, ctx, epoch| {
                    let disposition = reply_return(self.context, ctx, self.incarnation, epoch)?;
                    if ctx != 0 && load(ctx, 0) != 0 {
                        return Err(io::ErrorKind::WouldBlock.into());
                    }
                    self.return_keeping(key, owner, keep)?;
                    self.return_reply(ctx, disposition);
                    Ok(())
                })
            }
        }
    }
}

#[cfg(target_os = "switch")]
pub(super) use game::{add_clean_record_idle, install, newest_kind_of};

#[cfg(test)]
mod tests {
    use super::super::{cold, SLOTS};
    use super::*;

    #[test]
    fn missing_birth_requires_the_same_retail_owner_graph() {
        let base = 0x1000;
        let mut root = [0usize; 2];
        let mut hub = [0usize; 22];
        let mut owner = [0usize; 7];
        let owner_ptr = owner.as_mut_ptr() as usize;
        let root_ptr = root.as_mut_ptr() as usize;
        root[1] = hub.as_mut_ptr() as usize;
        hub[0xa0 / 8] = base + 0x509cbb8;
        hub[0xa8 / 8] = owner_ptr;
        owner[1] = root_ptr;
        owner[0x30 / 8] = base + 0x509cd58;
        let check = |previous| unsafe { owned_rating_manager(base, root_ptr, previous) };
        assert_eq!(check(0).unwrap(), owner_ptr);
        assert_eq!(check(owner_ptr).unwrap(), owner_ptr);
        assert!(check(owner_ptr + 8).is_err());
        owner[1] = 0;
        assert!(check(0).is_err());
        // The retail reader traverses this complete graph through integer addresses.
        std::hint::black_box((&root, &hub, &owner));
    }

    #[test]
    fn private_or_stock_rating_node_excludes_claim_even_after_callback_clears_pending() {
        let base = 0x1000;
        let mut scheduler = vec![0usize; 0x20e8 / 8];
        let mut node = [0usize; 4];
        let ptr = node.as_mut_ptr() as usize;
        scheduler[0x10 / 8] = ptr;
        scheduler[0x18 / 8] = ptr + std::mem::size_of_val(&node);
        scheduler[0x30 / 8] = ptr;
        let scheduler_ptr = scheduler.as_ptr() as usize;
        let check = || unsafe { check_rating_jobs(base, scheduler_ptr, 0x7000) };
        node[2] = base + 0x509e018;
        assert_eq!(check().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        node[2] = base + 0x509cd00;
        assert!(check().is_ok());
        scheduler[0x60 / 8] = 1;
        scheduler[0x68 / 8] = base + 0x509e018;
        assert_eq!(check().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        scheduler[0x60 / 8] = 0;
        assert!(check().is_ok());
        std::hint::black_box((&node, &scheduler));
    }

    /// Another owner job's callback clears the shared busy word while a history upload is still
    /// queued or running. The switch must still wait, so the late answer cannot store its id or
    /// records into the other service's block.
    #[test]
    fn a_history_job_still_out_holds_the_switch_after_another_job_cleared_the_busy_word() {
        let base = 0x1000;
        let mut home = Owner::new();
        let owner = home.address();
        let mut scheduler = vec![0usize; 0x20e8 / 8];
        let mut job = [0usize; 0x98 / 8];
        let job_ptr = job.as_mut_ptr() as usize;
        scheduler[0x10 / 8] = job_ptr;
        scheduler[0x18 / 8] = job_ptr + std::mem::size_of_val(&job);
        let scheduler_ptr = scheduler.as_ptr() as usize;
        let mut callback = [0usize; 5];
        callback[0] = base + 0x509ca08;
        callback[2] = owner;
        callback[3] = base + 0x16ffe60; // upload reply
        job[0x10 / 8] = base + 0x523c1b0;
        job[0x88 / 8] = callback.as_ptr() as usize;
        let check = || unsafe { check_rating_jobs(base, scheduler_ptr, owner) };
        home.set_busy(0); // cleared by another job's callback
        assert!(check().is_ok(), "nothing queued yet");
        scheduler[0x30 / 8] = job_ptr; // the upload is queued
        assert_eq!(check().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        callback[3] = base + 0x16ff350; // a load reply holds it the same way
        assert_eq!(check().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        callback[2] = owner + 0x2000; // another owner's job does not
        assert!(check().is_ok());
        callback[2] = owner;
        callback[3] = base + 0x1700000; // nor another method of this owner
        assert!(check().is_ok());
        // Running: the class alone holds it, because a slot's callback cell is not established.
        scheduler[0x30 / 8] = 0;
        scheduler[0x60 / 8] = 1;
        scheduler[0x68 / 8] = base + 0x523c1b0;
        assert_eq!(check().unwrap_err().kind(), io::ErrorKind::WouldBlock);
        scheduler[0x60 / 8] = 0;
        assert!(check().is_ok());
        std::hint::black_box((&job, &callback, &scheduler));
    }

    #[test]
    fn reply_scratch_requires_the_original_incarnation_or_a_private_birth() {
        assert_eq!(reply_return(0, 0, 0, 0).unwrap(), ReplyReturn::None);
        assert_eq!(reply_return(0, 0, 0, 1).unwrap(), ReplyReturn::None);
        assert_eq!(reply_return(0, 16, 0, 1).unwrap(), ReplyReturn::Reset);
        assert_eq!(reply_return(16, 16, 4, 4).unwrap(), ReplyReturn::Restore);
        assert!(reply_return(16, 16, 4, 5).is_err()); // allocator reused the same address
        assert!(reply_return(16, 32, 4, 5).is_err());
        assert!(reply_return(16, 0, 4, 4).is_err());
        assert!(reply_return(0, 16, 4, 4).is_err());
        assert!(reply_return(0, 16, 4, 6).is_err());
    }

    #[test]
    fn scratch_preserves_the_opaque_ordinary_representation_and_neighbour_bytes() {
        let mut ordinary = OrdinaryRatings::new();
        let original: [u8; 0x120] = std::array::from_fn(|i| (i % 251) as u8);
        let mut ctx = original;
        let address = ctx.as_mut_ptr() as usize;
        unsafe { ordinary.take_reply(address, 2) };
        assert_eq!(ctx[0x100], 0);
        assert_eq!(ctx[0x104..0x118], [0; 20]);
        assert_eq!(ctx[0x101..0x104], original[0x101..0x104]);
        ctx[0x104..0x118].fill(0xd1);
        let disposition = reply_return(ordinary.context, address, ordinary.incarnation, 2).unwrap();
        unsafe { ordinary.return_reply(address, disposition) };
        assert_eq!(ctx, original);
        unsafe { ordinary.take_reply(0, 2) };
        let disposition = reply_return(ordinary.context, address, ordinary.incarnation, 3).unwrap();
        unsafe { ordinary.return_reply(address, disposition) };
        assert_eq!(ctx[0x104..0x118], [0; 20]);
        assert_eq!(ctx[..0x100], original[..0x100]);
        assert_eq!(ctx[0x118..], original[0x118..]);
    }

    #[test]
    fn ordinary_roster_and_summary_survive_private_write() {
        let mut saved = OrdinaryRatings::new();
        let original = std::array::from_fn(|i| (i % 251 + 1) as u8);
        let mut native = original;
        saved.take(7, 16, &mut native).unwrap();
        assert!(cold(&native));
        native[8..20].fill(0xb1);
        native[SLOTS..].fill(0xa5);
        saved.give_back(7, 16, &mut native).unwrap();
        assert_eq!(native, original);
        assert!(saved.table.iter().all(|&byte| byte == 0));
    }

    // The owner's penalty history: 100 records of {u64 time, u8 kind} 16 bytes apart at +0xd30,
    // and the DataStore data id at +0x1370 (.16ff350 fills both, .1705170 appends, .1682300 reads).
    const RECORDS: usize = 0xd30;
    const DATA_ID: usize = 0x1370;
    const OWNER_LEN: usize = 0x1380;

    struct Owner(Vec<u64>);

    impl Owner {
        fn new() -> Self {
            Self(vec![0; OWNER_LEN / 8])
        }
        fn address(&mut self) -> usize {
            self.0.as_mut_ptr() as usize
        }
        fn bytes(&mut self) -> &mut [u8] {
            unsafe { std::slice::from_raw_parts_mut(self.0.as_mut_ptr().cast(), OWNER_LEN) }
        }
        /// What the native loader callback leaves: downloaded records and the object's id.
        fn load(&mut self, records: &[(u64, u8)], id: u64) {
            for (i, (time, kind)) in records.iter().enumerate() {
                let at = RECORDS + i * 16;
                self.bytes()[at..at + 8].copy_from_slice(&time.to_le_bytes());
                self.bytes()[at + 8] = *kind;
            }
            self.bytes()[DATA_ID..DATA_ID + 8].copy_from_slice(&id.to_le_bytes());
        }
        /// The newest record as login state 14 reads it, and the id the next upload targets.
        fn newest(&mut self) -> (u64, u8, u64) {
            let b = self.bytes();
            (
                u64::from_le_bytes(b[RECORDS..RECORDS + 8].try_into().unwrap()),
                b[RECORDS + 8],
                u64::from_le_bytes(b[DATA_ID..DATA_ID + 8].try_into().unwrap()),
            )
        }
        fn history(&mut self) -> Vec<u8> {
            self.bytes()[RECORDS..DATA_ID + 8].to_vec()
        }
        fn set_busy(&mut self, busy: u32) {
            self.bytes()[0x10..0x14].copy_from_slice(&busy.to_le_bytes());
        }
    }

    const NINTENDO_ID: u64 = 0x4e1;
    const PANDO_ID: u64 = 0x9a;
    const OPENSMASH_ID: u64 = 0x05;

    #[test]
    fn nintendo_history_stays_home_while_pando_visits_and_appends() {
        let mut home = Owner::new();
        home.load(&[(500, 6), (400, 0)], NINTENDO_ID);
        let before = home.history();
        let owner = home.address();
        let mut saved = OrdinaryRatings::new();
        unsafe { saved.lend(7, owner) }.unwrap();
        // Entry: empty history and id 0, so the loader fetches Pando's own object.
        assert_eq!(home.newest(), (0, 0, 0));
        assert!(home.history().iter().all(|&b| b == 0));
        home.load(&[(900, 0)], PANDO_ID);
        home.load(&[(950, 6), (900, 0)], PANDO_ID); // an append on Pando, uploaded under Pando's id
        unsafe { saved.return_lent(7, owner) }.unwrap();
        assert_eq!(home.history(), before);
        assert_eq!(home.newest(), (500, 6, NINTENDO_ID));
    }

    #[test]
    fn pando_history_never_reaches_nintendo_and_is_fetched_again_next_visit() {
        let mut home = Owner::new(); // Nintendo never loaded in this boot
        let owner = home.address();
        let mut saved = OrdinaryRatings::new();
        unsafe { saved.lend(7, owner) }.unwrap();
        home.load(&[(950, 6)], PANDO_ID);
        unsafe { saved.return_lent(7, owner) }.unwrap();
        // Home: empty and id 0, so a Nintendo login fetches its own and appends never target Pando's id.
        assert_eq!(home.newest(), (0, 0, 0));
        assert!(home.history().iter().all(|&b| b == 0));
        unsafe { saved.lend(8, owner) }.unwrap();
        assert_eq!(home.newest(), (0, 0, 0), "the next Pando visit reloads from Pando");
        unsafe { saved.return_lent(8, owner) }.unwrap();
    }

    #[test]
    fn opensmash_visit_after_pando_starts_from_its_own_empty_history() {
        let mut home = Owner::new();
        home.load(&[(100, 0)], NINTENDO_ID);
        let before = home.history();
        let owner = home.address();
        let mut saved = OrdinaryRatings::new();
        unsafe { saved.lend(7, owner) }.unwrap();
        home.load(&[(950, 5)], PANDO_ID);
        unsafe { saved.return_lent(7, owner) }.unwrap();
        unsafe { saved.lend(9, owner) }.unwrap();
        assert_eq!(home.newest(), (0, 0, 0));
        home.load(&[(990, 0)], OPENSMASH_ID);
        unsafe { saved.return_lent(9, owner) }.unwrap();
        assert_eq!(home.history(), before);
    }

    fn record(home: &mut Owner, index: usize) -> (u64, u8) {
        let at = RECORDS + index * 16;
        let b = home.bytes();
        (u64::from_le_bytes(b[at..at + 8].try_into().unwrap()), b[at + 8])
    }

    /// A full list of 100: newest kind 6 at time 1100, then 1099 .. 1001 with kinds 0..6 cycling.
    fn full_list(newest_kind: u8) -> Vec<(u64, u8)> {
        let mut list = vec![(1100, newest_kind)];
        list.extend((1..100).map(|i| (1100 - i as u64, (i % 7) as u8)));
        list
    }

    #[test]
    fn a_failed_clock_gets_one_kind0_record_on_top_and_the_last_of_100_drops() {
        let mut home = Owner::new();
        let list = full_list(6);
        home.load(&list, PANDO_ID);
        let owner = home.address();
        assert_eq!(unsafe { add_clean_record(owner, Some(5_000)) }.unwrap(), Some(6));
        assert_eq!(record(&mut home, 0), (5_000, 0));
        for i in 1..100 {
            assert_eq!(record(&mut home, i), list[i - 1], "record {i}");
        }
        assert_eq!(home.newest().2, PANDO_ID, "the data id stays");
        // Padding of the new record is clean, as a native record's.
        assert!(home.bytes()[RECORDS + 9..RECORDS + 16].iter().all(|&b| b == 0));
    }

    #[test]
    fn the_new_record_is_always_newer_than_the_disconnect() {
        for user in [None, Some(10), Some(1100)] {
            let mut home = Owner::new();
            home.load(&[(1100, 5), (900, 0)], PANDO_ID);
            assert_eq!(unsafe { add_clean_record(home.address(), user) }.unwrap(), Some(5));
            assert_eq!(record(&mut home, 0), (1101, 0), "user clock {user:?}");
            assert_eq!(record(&mut home, 1), (1100, 5));
        }
    }

    #[test]
    fn nothing_is_added_when_the_newest_record_is_not_a_disconnect_or_the_owner_is_busy() {
        for newest in [0u8, 7] {
            let mut home = Owner::new();
            home.load(&[(1100, newest), (900, 6)], PANDO_ID);
            let before = home.history();
            assert_eq!(unsafe { add_clean_record(home.address(), Some(5_000)) }.unwrap(), None);
            assert_eq!(home.history(), before);
        }
        let mut empty = Owner::new();
        assert_eq!(unsafe { add_clean_record(empty.address(), Some(5_000)) }.unwrap(), None);
        let mut busy = Owner::new();
        busy.load(&[(1100, 6)], PANDO_ID);
        busy.set_busy(2);
        let before = busy.history();
        assert_eq!(
            unsafe { add_clean_record(busy.address(), Some(5_000)) }.unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(busy.history(), before);
    }

    /// The game and SSC around one Online entry, with the network clock failing:
    /// login state 14 loads the service's list when the data id is 0 (.1704db0 / .16ff350),
    /// raises the notice when the newest record is kind 5 or 6 (.16823c0), the game's own
    /// kind-0 append fails (.17051cc), and SSC's worker adds the record. Returns the notice.
    fn online_entry(home: &mut Owner, server: &[(u64, u8)], id: u64) -> bool {
        if home.newest().2 == 0 {
            home.load(server, id);
        }
        let notice = matches!(home.newest().1, 5 | 6) && home.newest().0 != 0;
        if notice {
            assert!(unsafe { add_clean_record(home.address(), Some(5_000)) }.unwrap().is_some());
        }
        notice
    }

    /// One private visit as SSC lends it: from the kept block of this service, if any; kept
    /// again at the return when it started from one or SSC added a record in it.
    fn visit(
        home: &mut Owner,
        keep: &super::super::HistoryKeeping,
        service: u64,
        entries: usize,
        server: &[(u64, u8)],
        id: u64,
    ) -> usize {
        const SCOPE: [u8; 32] = [4; 32];
        let owner = home.address();
        let mut saved = OrdinaryRatings::new();
        // The save hook's side lends straight from the kept slot, if there is one.
        keep.claim(9, service, SCOPE, |kept| unsafe { saved.lend_from(9, owner, kept) }).unwrap();
        let mut notices = 0;
        for _ in 0..entries {
            if online_entry(home, server, id) {
                notices += 1;
                // The worker, after it added the record: it makes the slot.
                keep.mark_added(9);
            }
        }
        // The save hook's side copies the live block straight into the slot.
        keep.retire(9, |block| unsafe { saved.return_keeping(9, owner, block) }).unwrap();
        notices
    }

    const PANDO: u64 = 2;
    const OPENSMASH: u64 = 4;

    #[test]
    fn out_and_in_three_times_on_one_service_shows_one_notice() {
        let keep = super::super::HistoryKeeping::new();
        let mut home = Owner::new();
        let pando = [(1100, 6), (900, 0)];
        // Back to Main and in again inside one visit, then three separate visits.
        assert_eq!(visit(&mut home, &keep, PANDO, 3, &pando, PANDO_ID), 1);
        for _ in 0..3 {
            assert_eq!(visit(&mut home, &keep, PANDO, 1, &pando, PANDO_ID), 0);
        }
    }

    #[test]
    fn a_switch_to_another_private_service_and_back_shows_no_second_notice() {
        let keep = super::super::HistoryKeeping::new();
        let mut home = Owner::new();
        let pando = [(1100, 6), (900, 0)];
        let opensmash = [(700, 0)];
        let mut notices = 0;
        for _ in 0..3 {
            notices += visit(&mut home, &keep, PANDO, 1, &pando, PANDO_ID);
            notices += visit(&mut home, &keep, OPENSMASH, 1, &opensmash, OPENSMASH_ID);
        }
        assert_eq!(notices, 1);
        // OpenSmash never saw Pando's records: nothing of OpenSmash was kept at all.
        assert!(keep.kept(OPENSMASH, &[4; 32]).is_none());
    }

    #[test]
    fn a_new_disconnect_after_that_shows_one_more_notice() {
        let keep = super::super::HistoryKeeping::new();
        let mut home = Owner::new();
        let pando = [(1100, 6), (900, 0)];
        assert_eq!(visit(&mut home, &keep, PANDO, 1, &pando, PANDO_ID), 1);
        // A new disconnect record lands in Pando's block (other time), then the entries go on.
        let owner = home.address();
        let mut saved = OrdinaryRatings::new();
        let kept = keep.kept(PANDO, &[4; 32]).unwrap();
        unsafe { saved.lend_from(9, owner, Some(&kept)) }.unwrap();
        let mut block = *kept;
        block.copy_within(..99 * 16, 16);
        block[..16].fill(0);
        block[..8].copy_from_slice(&6_000u64.to_le_bytes());
        block[8] = 6;
        home.bytes()[RECORDS..RECORDS + HISTORY_SIZE].copy_from_slice(&block);
        let mut notices = 0;
        for _ in 0..3 {
            notices += usize::from(online_entry(&mut home, &pando, PANDO_ID));
        }
        assert_eq!(notices, 1);
        assert_eq!(record(&mut home, 0), (6_001, 0));
        unsafe { saved.return_lent(9, owner) }.unwrap();
    }

    #[test]
    fn nintendo_keeps_its_own_history_through_all_of_it() {
        let keep = super::super::HistoryKeeping::new();
        let mut home = Owner::new();
        home.load(&[(500, 6), (400, 0)], NINTENDO_ID);
        let before = home.history();
        for _ in 0..2 {
            visit(&mut home, &keep, PANDO, 2, &[(1100, 6)], PANDO_ID);
            assert_eq!(home.history(), before);
        }
        assert_eq!(home.newest(), (500, 6, NINTENDO_ID));
    }

    #[test]
    fn the_added_record_stays_with_its_service_when_the_visit_switches_away() {
        let mut home = Owner::new();
        home.load(&[(500, 6), (400, 0)], NINTENDO_ID);
        let before = home.history();
        let owner = home.address();
        let mut saved = OrdinaryRatings::new();
        unsafe { saved.lend(7, owner) }.unwrap();
        home.load(&[(1100, 6)], PANDO_ID); // Pando's list, loaded by the game
        assert_eq!(unsafe { add_clean_record(owner, Some(5_000)) }.unwrap(), Some(6));
        unsafe { saved.return_lent(7, owner) }.unwrap();
        // Home (Nintendo) gets nothing of it, and its own disconnect record is untouched.
        assert_eq!(home.history(), before);
        assert_eq!(home.newest(), (500, 6, NINTENDO_ID));
    }

    #[test]
    fn a_job_in_flight_holds_the_switch_until_its_callback_has_written_and_cleared() {
        let mut home = Owner::new();
        home.load(&[(500, 6)], NINTENDO_ID);
        let before = home.history();
        let owner = home.address();
        let mut saved = OrdinaryRatings::new();
        // A home loader or upload still running: nothing is lent.
        home.set_busy(3);
        assert_eq!(unsafe { saved.lend(7, owner) }.unwrap_err().kind(), io::ErrorKind::WouldBlock);
        assert_eq!(home.history(), before);
        home.set_busy(0);
        unsafe { saved.lend(7, owner) }.unwrap();
        // A visit's upload still running at exit: its callback lands in the visit's block first.
        home.set_busy(4);
        assert_eq!(
            unsafe { saved.return_lent(7, owner) }.unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        home.load(&[(960, 6)], PANDO_ID); // .16ffe60 stores the new id, then clears the busy word
        home.set_busy(0);
        unsafe { saved.return_lent(7, owner) }.unwrap();
        assert_eq!(home.history(), before);
    }

    #[test]
    fn stale_claim_and_mismatched_return_preserve_both_views() {
        let mut saved = OrdinaryRatings::new();
        let mut native = [0x6d; TABLE_SIZE];
        assert!(saved.take(0, 16, &mut native).is_err());
        assert_eq!(native, [0x6d; TABLE_SIZE]);
        saved.take(7, 16, &mut native).unwrap();
        let changed = [0xee; TABLE_SIZE];
        native = changed;
        assert!(saved.take(8, 16, &mut native).is_err());
        assert!(saved.give_back(7, 32, &mut native).is_err());
        assert!(saved.give_back(8, 16, &mut native).is_err());
        assert_eq!(native, changed);
        saved.give_back(7, 16, &mut native).unwrap();
        assert_eq!(native, [0x6d; TABLE_SIZE]);
        assert!(saved.give_back(7, 16, &mut native).is_err());
    }
}
