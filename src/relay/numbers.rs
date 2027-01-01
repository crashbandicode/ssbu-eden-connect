//! The two numbers every JOIN of ours carries. No version text is sent. OpenSmash's lobby reads
//! - the simulation number (`SIM_VERSION` in its `runtime/sim_version.h`): only players with the
//!   same one meet, because their games compute the same fight;
//! - the online level (`NET_CLIENT_LEVEL` in its `runtime/net.h`): one below the lobby's minimum is
//!   refused with reason 8, "Update required".
//!
//! The constants are what this build was made and tested for: OpenSmash 0.6.5 (651a4cb6); 0.6.6 and
//! 0.6.7 have the same. Only the level may move, upwards, by the rule in `releases::follow`.
use std::sync::atomic::{AtomicU16, Ordering::Acquire};

pub(crate) const SIMULATION: u32 = 5;
pub(crate) const BUILT_LEVEL: u16 = 3;

#[cfg(not(test))]
static LEVEL: AtomicU16 = AtomicU16::new(BUILT_LEVEL);
// Host tests run side by side: each thread has its own.
#[cfg(test)]
thread_local! { static LEVEL: AtomicU16 = const { AtomicU16::new(BUILT_LEVEL) }; }

fn with<T>(act: impl FnOnce(&AtomicU16) -> T) -> T {
    #[cfg(not(test))]
    return act(&LEVEL);
    #[cfg(test)]
    LEVEL.with(act)
}

/// The online level the next JOIN carries.
pub(crate) fn level() -> u16 { with(|level| level.load(Acquire)) }

/// Never below the level this build was made for.
#[cfg(any(test, target_os = "switch"))]
pub(super) fn set_level(level: u16) {
    with(|held| held.store(level.max(BUILT_LEVEL), std::sync::atomic::Ordering::Release));
}

/// The end of every JOIN: `CV` and the online level.
pub(crate) fn tail() -> [u8; 4] {
    let [high, low] = level().to_be_bytes();
    [b'C', b'V', high, low]
}
