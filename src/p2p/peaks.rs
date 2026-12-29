//! Ruling 1366 (FFI-CHANGES-batch1 rows 3a and 3c): the core accepts an essential path on a
//! helper only if its busiest 1.071 s window fits beside what the helper already accepted.
//! The core holds no game figure: the application gives the bytes of ONE routed pair and of a
//! join tunnel PER OTHER MEMBER, both directions. 0 = unknown: the core then accepts by its
//! byte budget's drop order alone. The networking code here stays game-independent; the
//! runtime sets the figures once, before any room.
use eden_mainline_adapter::secure::relay::{AllocationPool, RelayForwarder};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};

static PAIR: AtomicU32 = AtomicU32::new(0);
static TUNNEL_PER_MEMBER: AtomicU32 = AtomicU32::new(0);

/// The application's figures; the runtime calls this once at start.
#[cfg_attr(not(target_os = "switch"), allow(dead_code))]
pub(crate) fn set(pair: u32, tunnel_per_member: u32) {
    PAIR.store(pair, Relaxed);
    TUNNEL_PER_MEMBER.store(tunnel_per_member, Relaxed);
}

/// (pair, tunnel per other member) as set; (0, 0) until then.
pub(crate) fn get() -> (u32, u32) { (PAIR.load(Relaxed), TUNNEL_PER_MEMBER.load(Relaxed)) }

/// A forwarder as it is created (row 3c: at the member's join, before its first report).
pub(crate) fn forwarder(relay: &mut RelayForwarder) {
    let (pair, tunnel) = get();
    relay.set_peaks(pair, tunnel);
}

/// The creator's pool as it is created.
pub(crate) fn pool(pool: &mut AllocationPool) {
    let (pair, tunnel) = get();
    pool.set_peaks(pair, tunnel);
}
