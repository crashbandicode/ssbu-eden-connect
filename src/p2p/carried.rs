//! 0.3.2 admission, creator side: the room connections of guests that joined through a carrying
//! member. ENet addresses such a guest by a typed local address of its seat, never on the wire
//! and never a pair candidate; its datagrams travel sealed through the carrier. The room socket's
//! gate queues the carriers' tunnel datagrams here; the room worker opens them for ENet and seals
//! ENet's answers, on its own pass. Only the room worker takes the lock, and never blocks on it.

use eden_mainline_adapter::secure::{SeatId, SecureRendezvous, ADMISSION_DATAGRAM_MAX, ADMISSION_WIRE_MAX};
use std::{collections::VecDeque, net::{Ipv4Addr, SocketAddrV4}, sync::{Arc, Mutex}};

/// The most datagrams each queue holds; the oldest is dropped beyond it, like a lost datagram.
const HELD: usize = 32;
/// The most carried seats at once (a room of four has three guests; Eden rooms hold eight).
const SEATS: usize = 7;

/// The typed local address ENet knows a carried seat by: loopback, port 0, never sent to.
pub(crate) fn local_address(slot: usize) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(127, 77, 0, 1 + slot as u8), 0)
}

#[derive(Default)]
struct Queues {
    /// The carried seats, by slot: seat and its local address.
    seats: [Option<u64>; SEATS],
    /// Tunnel datagrams from carriers, as read: source and bytes.
    inbound: VecDeque<(SocketAddrV4, Box<[u8]>)>,
    /// Opened datagrams for ENet: local address and bytes.
    to_enet: VecDeque<(SocketAddrV4, Box<[u8]>)>,
    /// ENet's datagrams to a carried seat: local address and bytes.
    from_enet: VecDeque<(SocketAddrV4, Box<[u8]>)>,
}

/// Shared by the room socket and the room worker.
#[derive(Clone, Default)]
pub(crate) struct Carried(Arc<Mutex<Queues>>);

impl Carried {
    /// A carried seat the creator committed: its local address.
    pub(crate) fn add(&self, _seat: u64) -> Option<SocketAddrV4> { None }

    /// The seat left: its local address is free again.
    pub(crate) fn remove(&self, _seat: u64) {}

    /// The seat of a local address.
    pub(crate) fn seat_of(&self, _address: SocketAddrV4) -> Option<u64> { None }

    /// The gate: a tunnel datagram from an admitted member, for the worker. Whether it was kept.
    pub(crate) fn offer(&self, _from: SocketAddrV4, _datagram: &[u8]) -> bool { false }

    /// The room socket: the next opened datagram for ENet, into `out`.
    pub(crate) fn take_for_enet(&self, _out: &mut [u8]) -> Option<(SocketAddrV4, usize)> { None }

    /// The room socket: ENet sends `datagram` to a carried seat's local address. Whether it was
    /// taken (over the tunnel's size it is refused before anything is copied).
    pub(crate) fn send_from_enet(&self, _to: SocketAddrV4, _datagram: &[u8]) -> bool { false }

    /// The room worker's pass: open what the carriers sent, seal what ENet sent, each written
    /// to its carrier by `write`. How many datagrams went each way.
    pub(crate) fn pump(&self, _room: &mut SecureRendezvous, _now: u64, _write: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> (usize, usize) { (0, 0) }
}

const _: () = assert!(ADMISSION_WIRE_MAX > ADMISSION_DATAGRAM_MAX);

#[cfg(test)]
mod tests {
    use super::*;
    use eden_mainline_adapter::secure::admission_fixture::{carried_join, Side3};

    /// A guest's ENet datagram through the carrier reaches ENet at the seat's local address, and
    /// ENet's answer to that address reaches the guest; 1,025 B to the seat is refused.
    #[test]
    fn a_carried_seat_talks_to_enet_by_its_local_address() {
        let mut join = carried_join();
        let carried = Carried::default();
        let local = carried.add(join.seat.get()).expect("a local address for the carried seat");
        assert_eq!(carried.seat_of(local), Some(join.seat.get()));
        let now = join.joined_at + 1;
        // The guest sends; the carrier forwards; the creator's room socket reads it.
        let mut wire = [0; ADMISSION_WIRE_MAX];
        let (to, n) = join.endpoint.seal(now, &[0x61; 300], &mut wire).unwrap();
        assert!(join.send_raw(Side3::Guest, to, &wire[..n]));
        let (from, packet) = join.next_raw(Side3::Member).unwrap();
        let mut forwarded = [0; ADMISSION_WIRE_MAX];
        let mut out = None;
        join.forwarder.admission_forward(&mut join.carrier_control, now, (from, &packet), &mut forwarded, |to, wire| { out = Some((to, wire.to_vec())); true }).unwrap();
        let (to, wire) = out.unwrap();
        assert!(join.send_raw(Side3::Member, to, &wire));
        let (from, packet) = join.next_raw(Side3::Creator).unwrap();
        assert!(carried.offer(from, &packet));
        let mut writes = Vec::new();
        assert_eq!(carried.pump(&mut join.creator, now, &mut |to, wire| { writes.push((to, wire.to_vec())); true }), (1, 0));
        let mut enet = [0; 1_400];
        assert_eq!(carried.take_for_enet(&mut enet), Some((local, 300)));
        assert_eq!(&enet[..300], &[0x61; 300][..]);
        // ENet answers the local address: sealed for the carrier on the next pump.
        assert!(carried.send_from_enet(local, &[0x62; 200]));
        assert!(!carried.send_from_enet(local, &[0x63; ADMISSION_DATAGRAM_MAX + 1]));
        assert_eq!(carried.pump(&mut join.creator, now, &mut |to, wire| { writes.push((to, wire.to_vec())); true }), (0, 1));
        let (to, wire) = writes.pop().unwrap();
        assert_eq!(to, join.member_addr);
        assert!(join.send_raw(Side3::Creator, to, &wire));
        let (from, packet) = join.next_raw(Side3::Member).unwrap();
        let mut out = None;
        join.forwarder.admission_forward(&mut join.carrier_control, now, (from, &packet), &mut forwarded, |to, wire| { out = Some((to, wire.to_vec())); true }).unwrap();
        let (to, wire) = out.unwrap();
        assert!(join.send_raw(Side3::Member, to, &wire));
        let (from, packet) = join.next_raw(Side3::Guest).unwrap();
        let mut plain = [0; ADMISSION_DATAGRAM_MAX];
        assert_eq!(join.endpoint.open(now, from, &packet, &mut plain), Some(200));
        // The seat leaves: its address is not a seat any more and takes nothing.
        carried.remove(join.seat.get());
        assert_eq!(carried.seat_of(local), None);
        assert!(!carried.send_from_enet(local, &[0x64; 10]));
    }
}
