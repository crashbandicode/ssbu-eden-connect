//! Who reaches the room transport of a room by code, and how the room socket is read when
//! most of what arrives is not for that transport.
//!
//! A room by code shares one UDP socket between discovery and the room transport. Only a
//! peer that proved the room's code may speak to the transport, and it may do so only from
//! the address it proved the code from. `Admitted` is that set of addresses. It has one entry
//! on a guest (the host) and up to `MAX` on a host (every other member). Everything else on
//! the socket belongs to discovery, which the host keeps running to take further players.
use std::{
    collections::VecDeque,
    io,
    net::SocketAddrV4,
    sync::{Arc, Mutex},
};

/// The most peers one member's transport can hear: every seat of the largest room but its own.
pub const MAX: usize = crate::model::RoomSeats::MAX.get() as usize - 1;

/// One peer that proved the code.
struct Entry {
    peer: SocketAddrV4,
    /// The peer has joined the room.
    seated: bool,
}

/// The peers that proved the code, by transport address.
#[derive(Default)]
pub struct Admitted {
    entries: [Option<Entry>; MAX],
}

impl Admitted {
    /// `peer` proved the code. An address already admitted keeps its entry. False when
    /// every entry is taken.
    pub fn admit(&mut self, peer: SocketAddrV4) -> bool {
        if self.passes(peer) { return true; }
        let Some(free) = self.entries.iter_mut().find(|entry| entry.is_none()) else { return false };
        *free = Some(Entry { peer, seated: false });
        true
    }

    /// Whether a datagram from `from` may reach the room transport.
    pub fn passes(&self, from: SocketAddrV4) -> bool {
        self.entries.iter().flatten().any(|entry| entry.peer == from)
    }

    /// `peer` is in the room. True the first time.
    pub fn seat(&mut self, peer: SocketAddrV4) -> bool {
        let Some(entry) = self.entries.iter_mut().flatten().find(|entry| entry.peer == peer) else { return false };
        !std::mem::replace(&mut entry.seated, true)
    }

    /// Keeps the peers `keep` names. A peer that left, or whose held seat lapsed, has to
    /// prove the code again.
    pub fn retain(&mut self, mut keep: impl FnMut(SocketAddrV4) -> bool) {
        for slot in &mut self.entries {
            if slot.as_ref().is_some_and(|entry| !keep(entry.peer)) { *slot = None; }
        }
    }

    /// How many peers are admitted.
    #[cfg(test)]
    pub fn count(&self) -> usize { self.entries.iter().flatten().count() }
}

/// The most datagrams a standby transport holds between two worker passes.
#[cfg_attr(not(target_os = "switch"), allow(dead_code))]
pub const STANDBY_HELD: usize = 16;
/// The most bytes a standby transport holds between two worker passes, all its datagrams
/// together, each kept at its own length.
#[cfg_attr(not(target_os = "switch"), allow(dead_code))]
pub const STANDBY_BYTES: usize = 16 * 1024;

#[cfg_attr(not(target_os = "switch"), allow(dead_code))]
struct Held {
    peers: Admitted,
    queue: VecDeque<(SocketAddrV4, Box<[u8]>)>,
    /// The bytes of the datagrams in `queue`.
    bytes: usize,
    dropped: u64,
}

/// A member's second transport on the room socket while its room is handed over to a member
/// it follows, or by it to members that follow it (stage 3b): the datagrams that socket read
/// from the proved endpoints of this member's replacement legs, for the standby ENet host on
/// the same socket to take on the same worker pass. The socket has one reader; this queue is
/// the only way the standby host hears anything.
///
/// Only the room worker uses it. A full queue counts each drop. A failed lock
/// passes nothing to standby. Dropping the last handle frees the queue.
#[cfg_attr(not(target_os = "switch"), allow(dead_code))]
#[derive(Clone)]
pub struct Standby(Arc<Mutex<Held>>);

#[cfg_attr(not(target_os = "switch"), allow(dead_code))]
impl Standby {
    /// The standby transport of a member whose legs reach `peers`. None when they do not fit.
    pub fn new(peers: &[SocketAddrV4]) -> Option<Self> {
        let mut admitted = Admitted::default();
        for &peer in peers {
            if admitted.passes(peer) || !admitted.admit(peer) { return None; }
        }
        Some(Self(Arc::new(Mutex::new(Held { peers: admitted, queue: VecDeque::new(), bytes: 0, dropped: 0 }))))
    }

    /// Whether the datagram is the standby transport's. `old`: the addresses the room
    /// transport this member has now hears. A datagram from one of them stays the old
    /// room's, whoever else it is; one from an address neither proved is nobody's here.
    pub fn offer(&self, old: &Admitted, from: SocketAddrV4, datagram: &[u8]) -> bool {
        if old.passes(from) { return false; }
        let Ok(mut held) = self.0.try_lock() else { return false };
        if !held.peers.passes(from) { return false; }
        if held.queue.len() < STANDBY_HELD && datagram.len() <= rusty_enet::MTU_MAX + 1 && held.bytes + datagram.len() <= STANDBY_BYTES {
            held.bytes += datagram.len();
            held.queue.push_back((from, datagram.into()));
        } else {
            held.dropped = held.dropped.saturating_add(1);
        }
        true
    }

    /// The next datagram for the standby host, oldest first.
    pub fn take(&self) -> Option<(SocketAddrV4, Box<[u8]>)> {
        let mut held = self.0.try_lock().ok()?;
        let next = held.queue.pop_front()?;
        held.bytes -= next.1.len();
        Some(next)
    }

    /// Whether `peer` is one of this transport's peers.
    pub fn reaches(&self, peer: SocketAddrV4) -> bool {
        self.0.try_lock().is_ok_and(|held| held.peers.passes(peer))
    }

    /// The datagrams for the standby host that were not kept.
    pub fn dropped(&self) -> u64 {
        self.0.try_lock().map_or(0, |held| held.dropped)
    }
}

/// What became of one datagram read from a shared socket.
pub enum Read<T> {
    /// For the caller.
    Deliver(T),
    /// Not for the caller: answered, consumed elsewhere or dropped.
    Skip,
}

/// The most datagrams one worker pass reads from the room socket, delivered or not.
pub const DRAIN: usize = 32;

/// What one worker pass may still read from the room socket.
///
/// The budget belongs to the pass, not to one call: the transport calls again after every
/// delivered datagram, and it does not count a datagram too large for its buffer against
/// its own limit. Every datagram read counts, so no mix of traffic holds the worker.
pub struct Budget {
    left: usize,
    spent: bool,
}

impl Default for Budget {
    fn default() -> Self { Self { left: DRAIN, spent: false } }
}

impl Budget {
    /// Discovery already had this pass. ENet may send its connect now, but the next
    /// read belongs to the next worker pass, even if discovery used fewer than 32.
    pub fn handed_off() -> Self { Self { left: 0, spent: true } }

    /// Starts the next pass.
    pub fn refill(&mut self) { *self = Self::default(); }

    /// The pass stopped reading with datagrams possibly still queued: the caller should come
    /// back sooner than its usual period.
    pub fn spent(&self) -> bool { self.spent }
}

/// Reads until a datagram is for the caller, the socket is empty or the pass's budget is spent.
///
/// The transport stops reading a socket for this pass as soon as a read returns nothing. A
/// datagram that is not for it must therefore not end the read: everything queued behind it
/// would wait for the next pass, and a stream of such datagrams would starve the room. The
/// budget keeps one pass short when little but such datagrams arrives. `None` means the
/// socket is empty, or that the budget is spent, which `Budget::spent` reports.
pub fn drain<T>(budget: &mut Budget, mut read: impl FnMut() -> io::Result<Option<Read<T>>>) -> io::Result<Option<T>> {
    loop {
        if budget.left == 0 {
            budget.spent = true;
            return Ok(None);
        }
        let next = match read() {
            // Somebody refused an earlier datagram of ours. The socket is fine: read on.
            Err(error) if super::ports::refused_elsewhere(error.raw_os_error()) => {
                budget.left -= 1;
                continue;
            }
            next => next?,
        };
        match next {
            None => return Ok(None),
            Some(Read::Deliver(datagram)) => {
                budget.left -= 1;
                return Ok(Some(datagram));
            }
            Some(Read::Skip) => budget.left -= 1,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn peer(port: u16) -> SocketAddrV4 { SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), port) }

    /// Eden on Windows, a hosted room: any address on the internet that refuses one datagram of
    /// the DHT puts an error on the socket. The room ended with `socket_error`.
    #[test]
    fn a_datagram_somebody_refused_does_not_end_the_room() {
        let refused = || io::Error::from_raw_os_error(104);
        let mut queue = vec![Ok(None), Ok(Some(Read::Deliver(7))), Err(refused()), Err(refused())];
        let mut budget = Budget::default();
        assert_eq!(drain(&mut budget, || queue.pop().unwrap()).unwrap(), Some(7));
        assert_eq!(drain(&mut budget, || queue.pop().unwrap()).unwrap(), None);
        assert!(!budget.spent());
        // It counts against the pass, and an error of the socket itself still ends the room.
        let mut budget = Budget::default();
        assert!(drain::<u8>(&mut budget, || Err(refused())).unwrap().is_none() && budget.spent());
        assert_eq!(drain::<u8>(&mut Budget::default(), || Err(io::Error::from_raw_os_error(9))).unwrap_err().raw_os_error(), Some(9));
    }

    #[test]
    fn only_addresses_that_proved_the_code_pass() {
        let mut admitted = Admitted::default();
        assert!(admitted.count() == 0 && !admitted.passes(peer(1)));
        assert!(admitted.admit(peer(1)) && admitted.admit(peer(2)) && admitted.admit(peer(3)));
        assert_eq!(admitted.count(), 3);
        // The same host on another port is another peer.
        assert!(admitted.passes(peer(1)) && admitted.passes(peer(2)) && admitted.passes(peer(3)) && !admitted.passes(peer(4)));
    }

    #[test]
    fn each_member_is_seated_once_and_a_new_proof_from_its_address_changes_nothing() {
        let mut admitted = Admitted::default();
        assert!(admitted.admit(peer(1)) && admitted.admit(peer(2)));
        assert!(!admitted.seat(peer(9)), "a stranger is not seated");
        assert!(admitted.seat(peer(1)));
        assert!(!admitted.seat(peer(1)), "once per member");
        assert!(admitted.seat(peer(2)) && admitted.passes(peer(1)) && admitted.passes(peer(2)));
        assert!(admitted.admit(peer(1)));
        assert!(admitted.count() == 2 && !admitted.seat(peer(1)), "a known address keeps its entry");
        // A member that left and came back from the same address is seated again.
        admitted.retain(|kept| kept != peer(1));
        assert!(!admitted.passes(peer(1)) && admitted.admit(peer(1)) && admitted.seat(peer(1)));
    }

    #[test]
    fn a_full_set_takes_nobody_new_until_a_peer_is_dropped() {
        let mut admitted = Admitted::default();
        for port in 0..MAX as u16 { assert!(admitted.admit(peer(port))); }
        assert!(!admitted.admit(peer(100)));
        assert!(admitted.admit(peer(0)), "a known address is not a new entry");
        // The members at ports 2 and 5 left.
        admitted.retain(|kept| kept.port() != 2 && kept.port() != 5);
        assert_eq!(admitted.count(), MAX - 2);
        assert!(!admitted.passes(peer(2)) && !admitted.passes(peer(5)) && admitted.passes(peer(3)));
        assert!(admitted.admit(peer(100)) && admitted.admit(peer(101)) && !admitted.admit(peer(102)));
        for port in [0, 1, 3, 4, 6, 100, 101] { assert!(admitted.passes(peer(port))); }
        assert_eq!(MAX, 7);
    }

    #[test]
    fn a_read_passes_over_datagrams_that_are_not_for_the_caller_up_to_a_bound() {
        // Three strangers' datagrams ahead of a member's: the member's is delivered now.
        let mut budget = Budget::default();
        let mut queue = vec![Read::Deliver(7), Read::Skip, Read::Skip, Read::Skip];
        assert_eq!(drain(&mut budget, || Ok(queue.pop())).unwrap(), Some(7));
        assert!(queue.is_empty() && !budget.spent());
        // An empty socket ends the read at once, and is not a spent budget.
        let mut reads = 0;
        assert_eq!(drain::<u8>(&mut budget, || { reads += 1; Ok(None) }).unwrap(), None);
        assert!(reads == 1 && !budget.spent());
        // Nothing but strangers: the pass stops after the bound, says so once, and reads
        // nothing more until the next pass starts.
        budget.refill();
        let mut reads = 0;
        assert_eq!(drain::<u8>(&mut budget, || { reads += 1; Ok(Some(Read::Skip)) }).unwrap(), None);
        assert_eq!(drain::<u8>(&mut budget, || { reads += 1; Ok(Some(Read::Skip)) }).unwrap(), None);
        assert_eq!(reads, DRAIN);
        assert!(budget.spent());
        budget.refill();
        assert!(!budget.spent());
        // The datagram behind the last one passed over is delivered by the next pass.
        let mut queue: Vec<Read<u8>> = std::iter::once(Read::Deliver(9)).chain((0..DRAIN).map(|_| Read::Skip)).collect();
        assert_eq!(drain(&mut budget, || Ok(queue.pop())).unwrap(), None);
        assert!(budget.spent());
        budget.refill();
        assert_eq!(drain(&mut budget, || Ok(queue.pop())).unwrap(), Some(9));
        // A socket error is the caller's.
        let failed = drain::<u8>(&mut budget, || Err(io::ErrorKind::NotConnected.into()));
        assert_eq!(failed.unwrap_err().kind(), io::ErrorKind::NotConnected);
    }

    #[test]
    fn handoff_never_grants_a_second_read_budget_in_the_same_pass() {
        let mut budget = Budget::handed_off();
        assert_eq!(drain::<u8>(&mut budget, || panic!("read on handoff")).unwrap(), None);
        assert!(budget.spent());
        budget.refill();
        assert_eq!(drain(&mut budget, || Ok(Some(Read::Deliver(1)))).unwrap(), Some(1));
        assert!(!budget.spent());
    }

    #[test]
    fn the_budget_is_shared_by_every_read_of_one_pass() {
        // Thirty-three members' datagrams: thirty-two are delivered, the last waits a pass.
        let mut budget = Budget::default();
        let mut queue: Vec<Read<u8>> = (0..=DRAIN as u8).rev().map(Read::Deliver).collect();
        let mut delivered = Vec::new();
        while let Some(datagram) = drain(&mut budget, || Ok(queue.pop())).unwrap() { delivered.push(datagram); }
        assert_eq!(delivered, (0..DRAIN as u8).collect::<Vec<_>>());
        assert!(budget.spent() && queue.len() == 1);
        budget.refill();
        assert_eq!(drain(&mut budget, || Ok(queue.pop())).unwrap(), Some(DRAIN as u8));
        assert_eq!(drain(&mut budget, || Ok(queue.pop())).unwrap(), None);
        assert!(!budget.spent(), "the socket ran empty inside the budget");
        // Members' datagrams between strangers' do not renew the allowance.
        budget.refill();
        let mut queue: Vec<Read<u8>> = (0..DRAIN).flat_map(|n| [Read::Deliver(n as u8), Read::Skip]).collect();
        let mut delivered = 0;
        while drain(&mut budget, || Ok(queue.pop())).unwrap().is_some() { delivered += 1; }
        assert_eq!(delivered, DRAIN / 2);
        assert!(budget.spent() && queue.len() == DRAIN);
        assert_eq!(DRAIN, 32);
    }
}
#[cfg(test)]
mod standby_tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn at(port: u16) -> SocketAddrV4 { SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), port) }

    #[test]
    fn the_standby_queue_never_takes_a_datagram_of_the_old_room_or_of_an_unproved_address() {
        let (creator, leg, stranger) = (at(1), at(2), at(3));
        let mut old = Admitted::default();
        assert!(old.admit(creator));
        // Even a leg peer listed at the creator's address is left to the old room.
        let standby = Standby::new(&[leg, creator]).unwrap();
        assert!(!standby.offer(&old, creator, b"room"));
        // An address neither transport proved is nobody's here: the caller passes it over.
        assert!(!standby.offer(&old, stranger, b"room"));
        assert!(!old.passes(stranger));
        assert!(standby.offer(&old, leg, b"leg"));
        let (from, bytes) = standby.take().unwrap();
        assert_eq!((from, &bytes[..]), (leg, &b"leg"[..]));
        assert!(standby.take().is_none());
        assert_eq!(standby.dropped(), 0);
    }

    #[test]
    fn a_full_standby_queue_drops_and_counts_and_never_holds_the_reader() {
        let leg = at(2);
        let standby = Standby::new(&[leg]).unwrap();
        let old = Admitted::default();
        for _ in 0..STANDBY_HELD + 3 { assert!(standby.offer(&old, leg, &[7; 8])); }
        assert_eq!(standby.dropped(), 3);
        // Oversize is dropped and counted too, never truncated.
        assert!(standby.offer(&old, leg, &vec![0; rusty_enet::MTU_MAX + 2]));
        assert_eq!(standby.dropped(), 4);
        let mut n = 0;
        while standby.take().is_some() { n += 1; }
        assert_eq!(n, STANDBY_HELD);
    }

    #[test]
    fn the_standby_queue_holds_at_most_its_byte_cap_and_frees_bytes_as_it_is_read() {
        let leg = at(2);
        let standby = Standby::new(&[leg]).unwrap();
        let old = Admitted::default();
        let big = vec![7; rusty_enet::MTU_MAX + 1];
        let fit = STANDBY_BYTES / big.len();
        for _ in 0..STANDBY_HELD { assert!(standby.offer(&old, leg, &big)); }
        // Fewer than 16 datagrams of the largest size fit; the rest are dropped and counted.
        assert!(fit < STANDBY_HELD);
        assert_eq!(standby.dropped(), (STANDBY_HELD - fit) as u64);
        // A small datagram still fits beside them, each kept at its own length.
        assert!(standby.offer(&old, leg, &[1; 8]));
        assert_eq!(standby.dropped(), (STANDBY_HELD - fit) as u64);
        let (_, first) = standby.take().unwrap();
        assert_eq!(first.len(), big.len());
        // Reading one frees its bytes for the next.
        assert!(standby.offer(&old, leg, &big));
        assert_eq!(standby.dropped(), (STANDBY_HELD - fit) as u64);
        let mut n = 1;
        while standby.take().is_some() { n += 1; }
        assert_eq!(n, fit + 2);
    }

    #[test]
    fn cancelling_frees_the_queue_with_its_last_handle() {
        let leg = at(2);
        let standby = Standby::new(&[leg]).unwrap();
        let socket_side = standby.clone();
        assert!(standby.offer(&Admitted::default(), leg, &[1; 64]));
        let weak = Arc::downgrade(&standby.0);
        drop(standby);
        assert!(weak.upgrade().is_some());
        drop(socket_side);
        assert!(weak.upgrade().is_none());
    }

    #[test]
    fn standby_reads_count_against_the_one_budget_of_the_pass() {
        let leg = at(2);
        let standby = Standby::new(&[leg]).unwrap();
        let old = Admitted::default();
        let mut budget = Budget::default();
        // Every datagram the standby queue takes is a Skip for the old transport's read.
        let read = drain(&mut budget, || Ok(Some(if standby.offer(&old, leg, b"x") { Read::<()>::Skip } else { Read::Deliver(()) })));
        assert!(matches!(read, Ok(None)));
        assert!(budget.spent());
        assert_eq!(standby.dropped(), (DRAIN - STANDBY_HELD) as u64);
    }

    #[test]
    fn more_leg_peers_than_one_member_hears_make_no_standby() {
        let peers: Vec<_> = (1..=MAX as u16 + 1).map(at).collect();
        assert!(Standby::new(&[at(1), at(1)]).is_none());
        assert!(Standby::new(&peers).is_none());
        assert!(Standby::new(&peers[..MAX]).is_some());
    }
}