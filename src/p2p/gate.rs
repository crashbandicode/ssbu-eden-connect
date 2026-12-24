//! Who reaches the room transport of a room by code, and how the room socket is read when
//! most of what arrives is not for that transport.
//!
//! A room by code shares one UDP socket between discovery and the room transport. Only a
//! peer that proved the room's code may speak to the transport, and it may do so only from
//! the address it proved the code from. `Admitted` is that set of addresses. It has one entry
//! on a guest (the host) and up to `MAX` on a host (every other member).
use std::{io, net::SocketAddrV4};

/// The most peers one member's transport can hear: every seat of the largest room but its own.
pub const MAX: usize = crate::model::RoomSeats::MAX.get() as usize - 1;

/// One peer that proved the code.
struct Entry<R> {
    peer: SocketAddrV4,
    /// What answers a repeat of the peer's last handshake datagram until the peer is in the
    /// room: that datagram's reply can be lost after the handshake state is gone.
    repair: Option<R>,
    /// The peer has joined the room.
    seated: bool,
}

/// The peers that proved the code, by transport address. `R` is the handshake's repair state.
pub struct Admitted<R> {
    entries: [Option<Entry<R>>; MAX],
}

impl<R> Default for Admitted<R> {
    fn default() -> Self { Self { entries: std::array::from_fn(|_| None) } }
}

impl<R> Admitted<R> {
    /// `peer` proved the code. Proving it again from the same address starts that entry over.
    /// False when every entry is taken.
    pub fn admit(&mut self, peer: SocketAddrV4, repair: Option<R>) -> bool {
        let known = self.entries.iter().position(|entry| entry.as_ref().is_some_and(|entry| entry.peer == peer));
        let Some(index) = known.or_else(|| self.entries.iter().position(Option::is_none)) else { return false };
        self.entries[index] = Some(Entry { peer, repair, seated: false });
        true
    }

    fn entry(&mut self, peer: SocketAddrV4) -> Option<&mut Entry<R>> {
        self.entries.iter_mut().flatten().find(|entry| entry.peer == peer)
    }

    /// Whether a datagram from `from` may reach the room transport.
    pub fn passes(&self, from: SocketAddrV4) -> bool {
        self.entries.iter().flatten().any(|entry| entry.peer == from)
    }

    /// The repair state of a peer that is not in the room yet.
    pub fn repair(&mut self, from: SocketAddrV4) -> Option<&mut R> {
        self.entry(from)?.repair.as_mut()
    }

    /// `peer` is in the room: nothing repairs its handshake any more. True the first time.
    pub fn seat(&mut self, peer: SocketAddrV4) -> bool {
        let Some(entry) = self.entry(peer) else { return false };
        entry.repair = None;
        !std::mem::replace(&mut entry.seated, true)
    }

    /// Keeps the peers `keep` names. A peer that left, or whose reserved seat lapsed, has to
    /// prove the code again.
    pub fn retain(&mut self, mut keep: impl FnMut(SocketAddrV4) -> bool) {
        for slot in &mut self.entries {
            if slot.as_ref().is_some_and(|entry| !keep(entry.peer)) { *slot = None; }
        }
    }

    /// Every admitted address, in no particular order.
    pub fn peers(&self) -> [Option<SocketAddrV4>; MAX] {
        std::array::from_fn(|index| self.entries[index].as_ref().map(|entry| entry.peer))
    }

    /// How many peers are admitted.
    pub fn count(&self) -> usize { self.entries.iter().flatten().count() }
}

/// What became of one datagram read from a shared socket.
pub enum Read<T> {
    /// For the caller.
    Deliver(T),
    /// Not for the caller: answered, consumed elsewhere or dropped.
    Skip,
}

/// The most datagrams one `drain` passes over.
pub const DRAIN: usize = 16;

/// Reads until a datagram is for the caller, the socket is empty or `DRAIN` datagrams were
/// passed over.
///
/// The transport stops reading a socket for this pass as soon as a read returns nothing. A
/// datagram that is not for it must therefore not end the read: everything queued behind it
/// would wait for the next pass, and a stream of such datagrams would starve the room. The
/// bound keeps one pass short when nothing but such datagrams arrives.
pub fn drain<T>(mut read: impl FnMut() -> io::Result<Option<Read<T>>>) -> io::Result<Option<T>> {
    for _ in 0..DRAIN {
        match read()? {
            None => return Ok(None),
            Some(Read::Deliver(datagram)) => return Ok(Some(datagram)),
            Some(Read::Skip) => (),
        }
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn peer(port: u16) -> SocketAddrV4 { SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), port) }

    #[test]
    fn only_addresses_that_proved_the_code_pass_and_each_keeps_its_own_repair() {
        let mut admitted = Admitted::<u8>::default();
        assert!(admitted.count() == 0 && !admitted.passes(peer(1)));
        assert!(admitted.admit(peer(1), Some(10)) && admitted.admit(peer(2), Some(20)) && admitted.admit(peer(3), None));
        assert_eq!(admitted.count(), 3);
        // The same host on another port is another peer.
        assert!(admitted.passes(peer(1)) && admitted.passes(peer(2)) && admitted.passes(peer(3)) && !admitted.passes(peer(4)));
        assert_eq!(admitted.repair(peer(1)).copied(), Some(10));
        assert_eq!(admitted.repair(peer(2)).copied(), Some(20));
        assert_eq!(admitted.repair(peer(3)).copied(), None);
        assert_eq!(admitted.repair(peer(4)).copied(), None);
    }

    #[test]
    fn each_member_is_seated_once_and_loses_only_its_own_repair() {
        let mut admitted = Admitted::<u8>::default();
        assert!(admitted.admit(peer(1), Some(10)) && admitted.admit(peer(2), Some(20)));
        assert!(!admitted.seat(peer(9)), "a stranger is not seated");
        assert!(admitted.seat(peer(1)));
        assert!(!admitted.seat(peer(1)), "once per member");
        assert_eq!(admitted.repair(peer(1)).copied(), None);
        assert_eq!(admitted.repair(peer(2)).copied(), Some(20), "the member still joining keeps its repair");
        assert!(admitted.seat(peer(2)) && admitted.passes(peer(1)) && admitted.passes(peer(2)));
        // Proving the code again from a seated address starts that entry over.
        assert!(admitted.admit(peer(1), Some(11)));
        assert_eq!((admitted.count(), admitted.repair(peer(1)).copied()), (2, Some(11)));
        assert!(admitted.seat(peer(1)));
    }

    #[test]
    fn a_full_set_takes_nobody_new_until_a_peer_is_dropped() {
        let mut admitted = Admitted::<u8>::default();
        for port in 0..MAX as u16 { assert!(admitted.admit(peer(port), None)); }
        assert!(!admitted.admit(peer(100), None));
        assert!(admitted.admit(peer(0), Some(1)), "a known address is not a new entry");
        // The members at ports 2 and 5 left.
        admitted.retain(|kept| kept.port() != 2 && kept.port() != 5);
        assert_eq!(admitted.count(), MAX - 2);
        assert!(!admitted.passes(peer(2)) && !admitted.passes(peer(5)) && admitted.passes(peer(3)));
        assert!(admitted.admit(peer(100), None) && admitted.admit(peer(101), None) && !admitted.admit(peer(102), None));
        let mut ports: Vec<u16> = admitted.peers().into_iter().flatten().map(|kept| kept.port()).collect();
        ports.sort_unstable();
        assert_eq!(ports, [0, 1, 3, 4, 6, 100, 101]);
        assert_eq!(MAX, 7);
    }

    #[test]
    fn a_read_passes_over_datagrams_that_are_not_for_the_caller_up_to_a_bound() {
        // Three strangers' datagrams ahead of a member's: the member's is delivered now.
        let mut queue = vec![Read::Deliver(7), Read::Skip, Read::Skip, Read::Skip];
        assert_eq!(drain(|| Ok(queue.pop())).unwrap(), Some(7));
        assert!(queue.is_empty());
        // An empty socket ends the read at once.
        let mut reads = 0;
        assert_eq!(drain::<u8>(|| { reads += 1; Ok(None) }).unwrap(), None);
        assert_eq!(reads, 1);
        // Nothing but strangers: the read gives up after the bound and leaves the rest queued.
        let mut reads = 0;
        assert_eq!(drain::<u8>(|| { reads += 1; Ok(Some(Read::Skip)) }).unwrap(), None);
        assert_eq!(reads, DRAIN);
        // The datagram after the last one passed over is still read by the next call.
        let mut queue: Vec<Read<u8>> = std::iter::once(Read::Deliver(9)).chain((0..DRAIN).map(|_| Read::Skip)).collect();
        assert_eq!(drain(|| Ok(queue.pop())).unwrap(), None);
        assert_eq!(drain(|| Ok(queue.pop())).unwrap(), Some(9));
        // A socket error is the caller's.
        let failed = drain::<u8>(|| Err(io::ErrorKind::NotConnected.into()));
        assert_eq!(failed.unwrap_err().kind(), io::ErrorKind::NotConnected);
    }
}
