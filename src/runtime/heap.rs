//! Requested-byte high water for this NRO's Rust allocator. After startup,
//! relay workers are excluded from the game-callback allocation count.
use skyline::nn;
use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering::Relaxed},
};

static LIVE: AtomicUsize = AtomicUsize::new(0);
static PEAK: AtomicUsize = AtomicUsize::new(0);
static NONWORKER: AtomicUsize = AtomicUsize::new(0);
static WORKER: AtomicUsize = AtomicUsize::new(0);
static LEASE_WORKER: AtomicUsize = AtomicUsize::new(0);
static ARMED: AtomicBool = AtomicBool::new(false);

pub(super) fn identify_worker() {
    WORKER.store(unsafe { nn::os::GetCurrentThread() } as usize, Relaxed);
}
/// Visit replacement joins the old lease worker before starting the next.
pub(super) fn on_lease_worker(run: impl FnOnce()) {
    LEASE_WORKER.store(unsafe { nn::os::GetCurrentThread() } as usize, Relaxed);
    run();
    LEASE_WORKER.store(0, Relaxed);
}
pub(super) fn arm() {
    ARMED.store(true, Relaxed);
}
pub(super) fn reading() -> (usize, usize) {
    (NONWORKER.load(Relaxed), PEAK.load(Relaxed))
}

fn account(old: usize, new: usize) {
    if new >= old {
        let diff = new - old;
        let live = LIVE.fetch_add(diff, Relaxed) + diff;
        PEAK.fetch_max(live, Relaxed);
    } else {
        LIVE.fetch_sub(old - new, Relaxed);
    }
    if ARMED.load(Relaxed) {
        let thread = unsafe { nn::os::GetCurrentThread() } as usize;
        if thread != WORKER.load(Relaxed) && thread != LEASE_WORKER.load(Relaxed) {
            NONWORKER.fetch_add(1, Relaxed);
        }
    }
}

struct CountingAllocator;
#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc(layout) };
        if !p.is_null() {
            account(0, layout.size());
        }
        p
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let p = unsafe { System.alloc_zeroed(layout) };
        if !p.is_null() {
            account(0, layout.size());
        }
        p
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 {
        let p = unsafe { System.realloc(ptr, layout, size) };
        if !p.is_null() {
            account(layout.size(), size);
        }
        p
    }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        LIVE.fetch_sub(layout.size(), Relaxed);
        unsafe { System.dealloc(ptr, layout) }
    }
}
