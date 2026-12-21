//! What the game's datagram hooks and the lease reader share without the socket
//! table's lock (coordinator Order R551): which relay ports the game's sockets hold,
//! packing buffers for the hooks, and the reader's decision for an arriving datagram.
//! Before this the hooks held the table across the native socket call, the forwarder
//! met that lock, and about one datagram in a hundred was given up.
use std::{
    cell::UnsafeCell,
    sync::{
        atomic::{AtomicBool, AtomicU32, Ordering},
        Mutex, MutexGuard, OnceLock,
    },
};

/// The relay ports the game's sockets hold, by table slot; zero is none. Written with
/// the slot while the table is held and read by the lease reader, which must not
/// take that lock.
pub(super) struct Ports([AtomicU32; 16]);

impl Ports {
    pub(super) const fn new() -> Self {
        Self([const { AtomicU32::new(0) }; 16])
    }

    /// The slot's socket was bound to `port`, or closed (`port` zero).
    pub(super) fn set(&self, slot: usize, port: u16) {
        if let Some(held) = self.0.get(slot) {
            held.store(u32::from(port), Ordering::Relaxed);
        }
    }

    /// Whether some game socket holds this relay port. A datagram for a port none
    /// holds can never be delivered.
    pub(super) fn holds(&self, port: u16) -> bool {
        port != 0 && self.0.iter().any(|held| held.load(Ordering::Relaxed) == u32::from(port))
    }
}

/// Immediate tries a hook makes for the socket table before it answers would-block.
/// Every holder on the datagram path keeps the table for a few instructions and no
/// system call, so a busy table clears within these tries. A hook never waits on it.
pub(super) const TABLE_TRIES: usize = 64;

pub(super) fn try_few<T>(lock: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    for _ in 0..TABLE_TRIES {
        if let Ok(guard) = lock.try_lock() {
            return Some(guard);
        }
        core::hint::spin_loop();
    }
    None
}

/// Pia's send thread, its receive thread and one more caller.
pub(super) const SCRATCHES: usize = 3;

/// Packing buffers for the relay path of the game's send and receive hooks, so the
/// socket table is not held across the native call. A hook claims one with a single
/// atomic swap and gives it back when it returns; with none free it answers
/// would-block. Allocated once by the editor at the first relay visit and kept.
pub(super) struct Scratch {
    size: usize,
    claimed: [AtomicBool; SCRATCHES],
    buffers: OnceLock<[Cell; SCRATCHES]>,
}

struct Cell(UnsafeCell<Box<[u8]>>);
// A cell is reached only through the claim that owns its flag.
unsafe impl Sync for Cell {}

pub(super) struct Claim<'a> {
    pool: &'a Scratch,
    index: usize,
}

impl Scratch {
    pub(super) const fn new(size: usize) -> Self {
        Self { size, claimed: [const { AtomicBool::new(false) }; SCRATCHES], buffers: OnceLock::new() }
    }

    /// Editor only: this allocates.
    pub(super) fn prepare(&self) {
        self.buffers
            .get_or_init(|| core::array::from_fn(|_| Cell(UnsafeCell::new(vec![0; self.size].into_boxed_slice()))));
    }

    pub(super) fn claim(&self) -> Option<Claim<'_>> {
        self.buffers.get()?;
        (0..SCRATCHES)
            .find(|&index| !self.claimed[index].swap(true, Ordering::Acquire))
            .map(|index| Claim { pool: self, index })
    }
}

impl Claim<'_> {
    pub(super) fn bytes(&mut self) -> &mut [u8] {
        let cells = self.pool.buffers.get().expect("claimed after prepare");
        // The claim flag gives this caller the cell until it drops.
        unsafe { &mut *cells[self.index].0.get() }
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.pool.claimed[self.index].store(false, Ordering::Release);
    }
}

/// Where an accepted relay datagram ends on the lease reader.
#[derive(Debug, PartialEq, Eq)]
pub(super) enum Arrival {
    Queued,
    /// The native scope is not this visit.
    Missed,
    /// No game socket holds its port: nothing could deliver it, so it takes no queue
    /// slot and no pass of the forwarder. Counted as `no_slot`, as the forwarder did.
    Unbound,
    Full,
}

pub(super) fn admit(ready: bool, held: bool, queue: impl FnOnce() -> bool) -> Arrival {
    if !ready {
        Arrival::Missed
    } else if !held {
        Arrival::Unbound
    } else if queue() {
        Arrival::Queued
    } else {
        Arrival::Full
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_datagram_for_a_port_no_socket_holds_is_never_queued() {
        let ports = Ports::new();
        assert!(!ports.holds(0) && !ports.holds(40_123));
        ports.set(5, 40_123);
        ports.set(99, 40_999);
        assert!(ports.holds(40_123) && !ports.holds(40_124) && !ports.holds(40_999) && !ports.holds(0));
        let mut queued = 0;
        assert_eq!(admit(true, ports.holds(7701), || { queued += 1; true }), Arrival::Unbound);
        assert_eq!(admit(false, ports.holds(40_123), || { queued += 1; true }), Arrival::Missed);
        assert_eq!(queued, 0);
        assert_eq!(admit(true, ports.holds(40_123), || { queued += 1; true }), Arrival::Queued);
        assert_eq!(admit(true, ports.holds(40_123), || { queued += 1; false }), Arrival::Full);
        assert_eq!(queued, 2);
        // A closed socket's port is unbound again.
        ports.set(5, 0);
        assert_eq!(admit(true, ports.holds(40_123), || unreachable!()), Arrival::Unbound);
    }

    #[test]
    fn hooks_pack_in_their_own_buffers_while_the_table_is_free_for_the_other_thread() {
        let pool = Scratch::new(96);
        let table = Mutex::new(0u32);
        // Nothing to claim before a visit prepared the buffers: would-block, no allocation.
        assert!(pool.claim().is_none());
        pool.prepare();
        // A send and a receive are in their native calls, each holding a buffer and not the table.
        let (mut send, mut recv) = (pool.claim().unwrap(), pool.claim().unwrap());
        send.bytes().fill(1);
        recv.bytes().fill(2);
        assert_eq!((send.bytes().len(), send.bytes()[95], recv.bytes()[0]), (96, 1, 2));
        // The forwarder and a third caller get the table and the last buffer meanwhile.
        *try_few(&table).unwrap() += 1;
        let third = pool.claim().unwrap();
        assert!(pool.claim().is_none());
        drop(send);
        assert_eq!(pool.claim().unwrap().bytes()[0], 1);
        drop((recv, third));
        // Each claim returns its buffer when it drops.
        assert_eq!((0..SCRATCHES * 2).filter_map(|_| pool.claim()).count(), SCRATCHES * 2);
        // A table that stays held is would-block after the immediate tries, never a wait.
        let held = table.lock().unwrap();
        assert!(try_few(&table).is_none());
        drop(held);
        assert_eq!(*try_few(&table).unwrap(), 1);
    }
}
