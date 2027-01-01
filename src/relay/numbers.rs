//! The two numbers every JOIN of ours carries. No version text is sent. OpenSmash's lobby reads
//! - the simulation number (`SIM_VERSION` in its `runtime/sim_version.h`): only players with the
//!   same one meet, because their games compute the same fight;
//! - the online level (`NET_CLIENT_LEVEL` in its `runtime/net.h`): one below the lobby's minimum is
//!   refused with reason 8, "Update required".
//!
//! The constants are what this build was made and tested for: OpenSmash 0.6.5 (651a4cb6); 0.6.6 and
//! 0.6.7 have the same. Both may only move upwards, by the rule in `releases::follow`; the simulation
//! number only until the player switches that off.
use std::sync::atomic::{AtomicU64, Ordering::Acquire};

pub(crate) const SIMULATION: u32 = 5;
pub(crate) const BUILT_LEVEL: u16 = 3;

/// Both in one value, so a JOIN never has the one from before a check and the other from after it.
const fn pair(simulation: u32, level: u16) -> u64 { (simulation as u64) << 16 | level as u64 }

#[cfg(not(test))]
static USED: AtomicU64 = AtomicU64::new(pair(SIMULATION, BUILT_LEVEL));
// Host tests run side by side: each thread has its own.
#[cfg(test)]
thread_local! { static USED: AtomicU64 = const { AtomicU64::new(pair(SIMULATION, BUILT_LEVEL)) }; }

fn with<T>(act: impl FnOnce(&AtomicU64) -> T) -> T {
    #[cfg(not(test))]
    return act(&USED);
    #[cfg(test)]
    USED.with(act)
}

/// The simulation number and the online level the next JOIN carries.
pub(crate) fn used() -> (u32, u16) {
    let both = with(|used| used.load(Acquire));
    ((both >> 16) as u32, both as u16)
}

#[cfg(any(test, target_os = "switch"))]
pub(crate) fn level() -> u16 { used().1 }

/// Never below the numbers this build was made for.
#[cfg(any(test, target_os = "switch"))]
pub(super) fn set(simulation: u32, level: u16) {
    let both = pair(simulation.max(SIMULATION), level.max(BUILT_LEVEL));
    with(|used| used.store(both, std::sync::atomic::Ordering::Release));
}

/// The end of every JOIN: `CV` and the online level.
pub(super) fn tail(level: u16) -> [u8; 4] {
    let [high, low] = level.to_be_bytes();
    [b'C', b'V', high, low]
}
