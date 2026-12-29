#![cfg(not(target_os = "switch"))]

#[path = "../src/runtime/quickplay/rating.rs"]
mod rating;

#[path = "../src/site_guard.rs"]
mod site_guard;

/// Heap allocations of the thread that turned counting on (this test binary only).
struct Counting;
thread_local! { static ALLOCATIONS: std::cell::Cell<(bool, usize)> = const { std::cell::Cell::new((false, 0)) }; }
fn allocated() {
    let _ = ALLOCATIONS.try_with(|count| {
        let (on, made) = count.get();
        if on { count.set((on, made + 1)); }
    });
}
use std::alloc::{GlobalAlloc, Layout, System};
unsafe impl GlobalAlloc for Counting {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 { allocated(); unsafe { System.alloc(layout) } }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 { allocated(); unsafe { System.alloc_zeroed(layout) } }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 { allocated(); unsafe { System.realloc(ptr, layout, size) } }
    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) { unsafe { System.dealloc(ptr, layout) } }
}
#[global_allocator]
static COUNTING: Counting = Counting;

/// How many heap allocations `run` makes on this thread.
fn allocations(run: impl FnOnce()) -> usize {
    ALLOCATIONS.with(|count| count.set((true, 0)));
    run();
    ALLOCATIONS.with(|count| count.replace((false, 0)).1)
}

/// Review of c9f6520: the save hook's side of the kept history (`claim` and `retire`, on the
/// game's thread under the game's file mutex) allocates nothing: not for a first visit, not when
/// the visit's block is kept, not when the next visit starts from the kept block. The worker's
/// side (`mark_added`) makes the slot and is not counted.
#[test]
fn the_save_hooks_side_of_the_kept_history_allocates_nothing() {
    let keeping = rating::HistoryKeeping::new();
    let scope = [4u8; 32];
    let mut live = [0u8; std::mem::size_of::<rating::HistoryBlock>()];
    live[0] = 6;
    let mut hook = 0;
    // A first visit: nothing kept yet.
    hook += allocations(|| keeping.claim(9, 2, scope, |kept| { assert!(kept.is_none()); Ok(()) }).unwrap());
    keeping.mark_added(9);
    hook += allocations(|| keeping.retire(9, |keep| { keep.expect("kept").copy_from_slice(&live); Ok(()) }).unwrap());
    // The next visit starts from the kept block and is kept again.
    hook += allocations(|| keeping.claim(10, 2, scope, |kept| { assert_eq!(kept.expect("kept")[0], 6); Ok(()) }).unwrap());
    hook += allocations(|| keeping.retire(10, |keep| { keep.expect("kept").copy_from_slice(&live); Ok(()) }).unwrap());
    // A visit whose return is not ready yet tries again on the next frame.
    hook += allocations(|| keeping.claim(11, 2, scope, |_| Ok(())).unwrap());
    hook += allocations(|| assert!(keeping.retire(11, |_| Err(std::io::ErrorKind::WouldBlock.into())).is_err()));
    hook += allocations(|| keeping.retire(11, |_| Ok(())).unwrap());
    assert_eq!(hook, 0, "heap allocations on the save hook's side");
}
