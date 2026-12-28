//! Where SSC's worker and its readiness waiter may run.
//!
//! `nn::os::CreateThread` without an ideal core gives a thread the process default core only
//! (core 0, the game main thread's core) and SSC's threads inherit kernel priority 48 from
//! Skyline's loader thread, below the main thread's 44. Horizon time-slices only priorities
//! 59/63, so a pass waits on core 0 while cores 1 and 2 may be idle. Allowing the game's cores
//! 0..=2 with ideal core 1 lets the kernel run a waiting SSC thread on any idle one of them;
//! the priority is unchanged, so a game thread on any core still preempts it.

/// The cores of the stock SSBU NPDM (Skyline's cross.npdm adds core 3, its loader's core).
pub const GAME_CORES: u64 = 0b0111;
pub const IDEAL_CORE: i32 = 1;

/// The ideal core and mask for the process's available cores; `None` keeps the default.
pub fn choice(available: u64) -> Option<(i32, u64)> {
    let mask = available & GAME_CORES;
    (mask & (1 << IDEAL_CORE) != 0).then_some((IDEAL_CORE, mask))
}

/// One event line for a thread's placement after `apply` (`None` = left on its default core).
pub fn line(thread: &str, placed: Option<(i32, u64)>) -> String {
    match placed {
        Some((ideal, mask)) => format!("thread_cores thread={thread} ideal={ideal} mask={mask:#x}"),
        None => format!("thread_cores thread={thread} placement=default"),
    }
}

#[cfg(target_os = "switch")]
mod horizon {
    use skyline::nn;
    use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

    unsafe extern "C" {
        #[link_name = "_ZN2nn2os26GetThreadAvailableCoreMaskEv"]
        fn available_cores() -> u64;
        #[link_name = "nnosSetThreadCoreMask"]
        fn set_core_mask(thread: *mut nn::os::ThreadType, ideal: i32, mask: u64);
        #[link_name = "nnosGetThreadCoreMask"]
        fn get_core_mask(ideal: *mut i32, mask: *mut u64, thread: *const nn::os::ThreadType);
    }

    /// Placements for the worker's log (`WORKER`, `WAITER`): ideal core in bits 32.., mask
    /// below; 0 = default.
    static PLACED: [AtomicU64; 2] = [const { AtomicU64::new(0) }; 2];
    pub const WORKER: usize = 0;
    pub const WAITER: usize = 1;

    /// Places a created, not yet started thread; the read-back must match, else `None`.
    ///
    /// # Safety
    /// `thread` is a thread created by `nn::os::CreateThread`.
    pub unsafe fn apply(thread: *mut nn::os::ThreadType) -> Option<(i32, u64)> {
        let (want_ideal, want_mask) = super::choice(unsafe { available_cores() })?;
        let (mut ideal, mut mask) = (-1, 0);
        unsafe {
            set_core_mask(thread, want_ideal, want_mask);
            get_core_mask(&mut ideal, &mut mask, thread);
        }
        (ideal == want_ideal && mask == want_mask).then_some((ideal, mask))
    }

    pub fn store(who: usize, placed: Option<(i32, u64)>) {
        PLACED[who].store(placed.map_or(0, |(ideal, mask)| u64::from(ideal as u32) << 32 | mask), Relaxed);
    }

    pub fn placed(who: usize) -> Option<(i32, u64)> {
        let packed = PLACED[who].load(Relaxed);
        (packed != 0).then_some(((packed >> 32) as i32, packed & 0xFFFF_FFFF))
    }
}
#[cfg(target_os = "switch")]
pub use horizon::{apply, placed, store, WAITER, WORKER};

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placement_spans_the_game_cores_with_ideal_core_one_and_never_core_three() {
        // Skyline's cross.npdm: cores 0..=3; the stock NPDM: 0..=2.
        assert_eq!(choice(0b1111), Some((1, 0b0111)));
        assert_eq!(choice(0b0111), Some((1, 0b0111)));
        // Core 0 stays allowed: an idle core 0 may still take a waiting SSC thread.
        assert_ne!(choice(0b1111).unwrap().1 & 1, 0);
        assert_eq!(choice(0b0011), Some((1, 0b0011)));
        // Without core 1 the thread keeps its default placement.
        assert_eq!(choice(0b0001), None);
        assert_eq!(choice(0b1101), None);
        assert_eq!(choice(0), None);
    }

    #[test]
    fn the_log_line_names_the_placement_only() {
        assert_eq!(line("worker", Some((1, 0b0111))), "thread_cores thread=worker ideal=1 mask=0x7");
        assert_eq!(line("waiter", None), "thread_cores thread=waiter placement=default");
    }
}
