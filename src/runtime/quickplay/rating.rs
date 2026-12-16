//! The isolated boot lends its initially empty native fighter ratings to one visit.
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
        && table[..SLOTS].as_chunks::<RECORD_SIZE>().0.iter().all(|slot| {
            slot[..8] == EMPTY_FIGHTER.to_le_bytes() && slot[8..].iter().all(|&byte| byte == 0)
        })
}

fn restore_cold(table: &mut [u8]) {
    table.fill(0);
    for slot in table[..SLOTS].as_chunks_mut::<RECORD_SIZE>().0 {
        slot[..8].copy_from_slice(&EMPTY_FIGHTER.to_le_bytes());
    }
}

// Use only the selected private slot as the source of every opaque/numeric
// field. A changed result needs its own independently qualified match source.
fn from_private_record(
    slot: &[u8; RECORD_SIZE],
    requested: &[u8; RECORD_SIZE],
) -> Option<[u8; RECORD_SIZE]> {
    if slot[8..20] != requested[8..20] {
        return None;
    }
    let mut private = *slot;
    private[..8].copy_from_slice(&requested[..8]);
    Some(private)
}

unsafe fn load(address: usize, offset: usize) -> usize {
    if address == 0 {
        return 0;
    }
    unsafe { ((address + offset) as *const usize).read_volatile() }
}

// The native named job registry checks exactly eight key/value entries. A fresh
// method-84 reply must target an empty map with no outstanding roster output.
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
        return context != 0
            && unsafe { load(context, 0xe0) } == context + 0xe8
            && unsafe { load(context, 0xe8) } == 0
            && unsafe { load(context, 0xf0) } == 0
            && unsafe { load(context, 0x118) } == 0;
    }
    false
}

#[derive(Default)]
struct Visit {
    key: u64,
    closing: bool,
}

struct Jobs {
    visit: Mutex<Visit>,
    producer: AtomicBool,
    closure: AtomicUsize,
    destination: AtomicUsize,
    callbacks: AtomicUsize,
    fault: AtomicBool,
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

    fn claim(&self, key: u64, empty: impl FnOnce() -> bool) -> io::Result<()> {
        let mut visit = self
            .visit
            .try_lock()
            .map_err(|_| io::ErrorKind::WouldBlock)?;
        if key == 0 || visit.key != 0 || self.fault.load(Acquire) || !empty() {
            return Err(io::ErrorKind::InvalidData.into());
        }
        visit.key = key;
        Ok(())
    }

    fn start(&self, key: u64) -> bool {
        let Ok(visit) = self.visit.try_lock() else {
            return false;
        };
        key != 0
            && visit.key == key
            && !visit.closing
            && !self.fault.load(Acquire)
            && self.closure.load(Acquire) == 0
            && self.destination.load(Acquire) == 0
            && self.callbacks.load(Acquire) == 0
            && !self.producer.swap(true, AcqRel)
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
            || self.callbacks.load(Acquire) != 0
        {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        restore()?;
        *visit = Visit::default();
        Ok(())
    }
}

#[cfg(target_os = "switch")]
mod native;
#[cfg(target_os = "switch")]
pub(super) use native::{claim, install, retire};

#[cfg(test)]
mod tests {
    use super::*;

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
        assert!(jobs.claim(9, || false).is_err());
        assert!(!jobs.start(9));
        jobs.claim(9, || true).unwrap();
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
        jobs.claim(12, || true).unwrap();
        assert!(jobs.start(12));
    }

    #[test]
    fn update_never_copies_unqualified_numbers_or_metadata() {
        let mut slot = [1; RECORD_SIZE];
        slot[..8].copy_from_slice(&EMPTY_FIGHTER.to_le_bytes());
        let mut request = slot;
        request[..8].fill(7);
        request[20..].fill(9);
        let outgoing = from_private_record(&slot, &request).unwrap();
        assert_eq!(&outgoing[..8], &request[..8]);
        assert_eq!(&outgoing[8..], &slot[8..]);
        for at in [8, 12, 16] {
            let mut changed = request;
            changed[at] ^= 1;
            assert!(from_private_record(&slot, &changed).is_none());
        }
    }

    #[test]
    fn unexpected_second_publication_holds_the_visit_closed() {
        let jobs = Jobs::new();
        jobs.claim(8, || true).unwrap();
        assert!(jobs.start(8));
        jobs.register(2, &jobs.closure);
        jobs.register(3, &jobs.closure);
        jobs.producer.store(false, Release);
        assert!(jobs.retire(8, || panic!("uncertain owner")).is_err());
        assert!(!jobs.start(8));
    }
}
