//! What the game's datagram hooks and the lease reader share without the socket
//! table's lock (coordinator Order R551): which relay ports the game's sockets hold,
//! packing buffers for the hooks, and the reader's decision for an arriving datagram.
//! Before this the hooks held the table across the native socket call, the forwarder
//! met that lock, and about one datagram in a hundred was given up.
use crate::datagram::Tag;
use std::{
    cell::UnsafeCell,
    sync::{
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
        Mutex, MutexGuard, OnceLock,
    },
};

/// Publish the port and its non-repeating registry ticket together. Closing and
/// rebinding the same port within a visit must not transfer queued datagrams.
pub(super) struct Ports([AtomicU64; 16]);

impl Ports {
    pub(super) const fn new() -> Self {
        Self([const { AtomicU64::new(0) }; 16])
    }

    pub(super) fn set(&self, slot: usize, port: u16, serial: u32) {
        if let Some(held) = self.0.get(slot) {
            held.store((u64::from(serial) << 16) | u64::from(port), Ordering::Release);
        }
    }

    /// No OS descriptor crosses this queue. Its fd field carries all 32 bits
    /// of the ticket, checked against the current descriptor before delivery.
    pub(super) fn destination(&self, port: u16, visit: Tag) -> Option<Tag> {
        if port == 0 { return None; }
        self.0.iter().find_map(|held| {
            let value = held.load(Ordering::Acquire);
            let serial = (value >> 16) as u32;
            (value as u16 == port && serial != 0).then_some(Tag { fd: serial as i32, ..visit })
        })
    }
}

pub(super) fn try_table<T>(lock: &Mutex<T>) -> Option<MutexGuard<'_, T>> {
    lock.try_lock().ok()
}

pub(super) enum Direction { Send, Receive }

/// Pia's send thread, its receive thread and one more caller.
pub(super) const SCRATCHES: usize = 3;

/// Packing buffers for the relay path of the game's send and receive hooks, so the
/// socket table is not held across the native call. A hook tries each buffer
/// at most once and gives its claim back on return. With none free it answers
/// would-block. Allocated once by the editor at the first relay visit and kept.
pub(super) struct Scratch {
    size: usize,
    active: AtomicU32,
    claimed: [AtomicBool; SCRATCHES],
    buffers: OnceLock<[Cell; SCRATCHES]>,
}

struct Cell(UnsafeCell<Box<[u8]>>);
// A cell is reached only through the claim that owns its flag.
unsafe impl Sync for Cell {}

pub(super) struct Claim<'a> {
    pool: &'a Scratch,
    direction: u32,
    index: usize,
}

impl Scratch {
    pub(super) const fn new(size: usize) -> Self {
        Self { size, active: AtomicU32::new(0), claimed: [const { AtomicBool::new(false) }; SCRATCHES], buffers: OnceLock::new() }
    }

    /// Editor only: this allocates.
    pub(super) fn prepare(&self) {
        self.buffers
            .get_or_init(|| core::array::from_fn(|_| Cell(UnsafeCell::new(vec![0; self.size].into_boxed_slice()))));
    }

    /// Claim under the table lock. An overlapping send on the same socket
    /// cannot overtake its predecessor. Receive has a separate bit.
    pub(super) fn claim(&self, slot: usize, op: Direction) -> Option<Claim<'_>> {
        self.buffers.get()?;
        if slot >= 16 { return None; }
        let direction = 1u32 << (2 * slot + op as usize);
        if self.active.fetch_or(direction, Ordering::Acquire) & direction != 0 { return None; }
        let Some(index) = (0..SCRATCHES).find(|&index| !self.claimed[index].swap(true, Ordering::Acquire)) else {
            self.active.fetch_and(!direction, Ordering::Release);
            return None;
        };
        Some(Claim { pool: self, index, direction })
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
        self.pool.active.fetch_and(!self.direction, Ordering::Release);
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

pub(super) fn admit(ready: bool, destination: Option<Tag>, queue: impl FnOnce(Tag) -> bool) -> Arrival {
    if !ready {
        Arrival::Missed
    } else if let Some(tag) = destination {
        if queue(tag) { Arrival::Queued } else { Arrival::Full }
    } else {
        Arrival::Unbound
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_datagram_for_a_port_no_socket_holds_is_never_queued() {
        let ports = Ports::new();
        let visit = Tag { fd: -1, generation: 1, session: 1 };
        let destination = |port| ports.destination(port, visit);
        assert!(destination(0).is_none() && destination(40_123).is_none());
        ports.set(5, 40_123, u32::MAX);
        assert_eq!(destination(40_123).unwrap().fd as u32, u32::MAX);
        ports.set(99, 40_999, 2);
        assert!(destination(40_123).is_some() && destination(40_124).is_none() && destination(40_999).is_none());
        let mut queued = 0;
        assert_eq!(admit(true, destination(7701), |_| unreachable!()), Arrival::Unbound);
        assert_eq!(admit(false, destination(40_123), |_| unreachable!()), Arrival::Missed);
        assert_eq!(admit(true, destination(40_123), |_| { queued += 1; true }), Arrival::Queued);
        assert_eq!(admit(true, destination(40_123), |_| { queued += 1; false }), Arrival::Full);
        assert_eq!(queued, 2);
        ports.set(5, 0, 0);
        assert_eq!(admit(true, destination(40_123), |_| unreachable!()), Arrival::Unbound);
    }

    #[test]
    fn busy_head_cannot_follow_same_port_rebind_in_the_same_visit() {
        use crate::{outbox::{channel, Counts, HeadRetry, Offer, Refusal}, proxy::Route};
        use crate::relay::{park_transport::{Error, Handle, ParkOwner, Registry}, quickplay::service::ServiceId};
        use std::net::{Ipv4Addr, SocketAddrV4};
        let registry = Registry::new();
        let owner = ParkOwner { service: ServiceId::Internal, generation: 2.try_into().unwrap() };
        registry.activate(owner).unwrap();
        let fd = 11;
        let open = || registry.derive(&registry.io_owner(owner).unwrap(), Handle::Fd(fd)).unwrap();
        let first = open();
        let (writer, mut reader) = channel();
        let ports = Ports::new();
        let visit = Tag { fd: -1, generation: 2, session: 1 };
        let to = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9900);
        let route = Route { from: to, to, broadcast: false };
        let enqueue = |data| admit(true, ports.destination(to.port(), visit), |tag| writer.send(tag, route, &[data]));
        let (counts, mut retry) = (Counts::new(), HeadRetry::default());
        ports.set(0, to.port(), first.serial());
        assert_eq!(enqueue(1), Arrival::Queued);
        reader.drain(1, 1, 2, &mut retry, &counts, || true, |_, _, _| Offer::Busy, || ());
        let live = registry.io(first).unwrap();
        assert!(matches!(registry.begin_close(first), Err(Error::Busy)));
        drop(live);
        registry.begin_close(first).unwrap().finish(true);
        ports.set(0, 0, 0);
        assert_eq!(enqueue(2), Arrival::Unbound);
        let second = open();
        ports.set(0, to.port(), second.serial());
        assert_eq!(enqueue(3), Arrival::Queued);
        let mut received = Vec::new();
        reader.drain(2, 1, 2, &mut retry, &counts, || true, |tag, _, b| {
            if !second.matches_fd(fd, tag.fd as u32) { return Offer::Refused(Refusal::Stale); }
            let _permit = registry.io(second).unwrap();
            received.push(b[0]);
            Offer::Delivered
        }, || ());
        assert_eq!(received, [3]);
        assert_eq!(counts.take().2[Refusal::Stale as usize], 1);
    }

    #[test]
    fn hooks_pack_in_their_own_buffers_while_the_table_is_free_for_the_other_thread() {
        let pool = Scratch::new(96);
        let table = Mutex::new(0u32);
        // Nothing to claim before a visit prepared the buffers: would-block, no allocation.
        assert!(pool.claim(0, Direction::Send).is_none());
        pool.prepare();
        // A send and a receive are in their native calls, each holding a buffer and not the table.
        let (mut send, mut recv) = (pool.claim(0, Direction::Send).unwrap(), pool.claim(0, Direction::Receive).unwrap());
        assert!(pool.claim(0, Direction::Send).is_none());
        assert!(pool.claim(0, Direction::Receive).is_none());
        send.bytes().fill(1);
        recv.bytes().fill(2);
        assert_eq!((send.bytes().len(), send.bytes()[95], recv.bytes()[0]), (96, 1, 2));
        // The forwarder and a third caller get the table and the last buffer meanwhile.
        *try_table(&table).unwrap() += 1;
        let third = pool.claim(15, Direction::Receive).unwrap();
        assert!(pool.claim(2, Direction::Send).is_none());
        drop(send);
        assert_eq!(pool.claim(0, Direction::Send).unwrap().bytes()[0], 1);
        drop((recv, third));
        assert!(pool.claim(2, Direction::Send).is_some());
        // Each claim returns its buffer when it drops.
        assert_eq!((0..SCRATCHES * 2).filter_map(|_| pool.claim(0, Direction::Send)).count(), SCRATCHES * 2);
        // A table that stays held is would-block immediately, never a wait.
        let held = table.lock().unwrap();
        assert!(try_table(&table).is_none());
        drop(held);
        assert_eq!(*try_table(&table).unwrap(), 1);
    }
}
