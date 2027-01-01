use std::{collections::VecDeque, io, net::SocketAddrV4, sync::{Arc, Mutex}};

use crate::DatagramSocket;

const MAX_CONTROL: usize = 8;
const MAX_DHT: usize = 24;
const MAX_BYTES: usize = 2048;

/// Result of offering a datagram to rendezvous. The caller gates all other
/// transport traffic separately.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Ingress {
    NotMine = 0,
    Queued = 1,
    Consumed = 2,
}

struct Packet {
    from: SocketAddrV4,
    bytes: Vec<u8>,
}

/// Saturating, cumulative counters. Malformed counts recognizable room
/// envelopes rejected at ingress, not authentication or transport failures.
#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct IngressDrops {
    pub control_full: u64,
    pub dht_full: u64,
    pub malformed: u64,
    pub allocation: u64,
}

#[derive(Default)]
struct Queues {
    drops: IngressDrops,
    control: VecDeque<Packet>,
    dht: VecDeque<Packet>,
    dht_turn: bool,
}

/// Bounded receive queues for a caller that is the socket's sole reader.
/// Ingress copies the packet without invoking adapter state or cryptography.
#[derive(Clone)]
pub struct IngressQueue(Arc<Mutex<Queues>>);

impl IngressQueue {
    pub(crate) fn new() -> io::Result<Self> {
        let mut queues = Queues::default();
        queues.control.try_reserve_exact(MAX_CONTROL).map_err(oom)?;
        queues.dht.try_reserve_exact(MAX_DHT).map_err(oom)?;
        Ok(Self(Arc::new(Mutex::new(queues))))
    }

    pub fn ingest(&self, from: SocketAddrV4, bytes: &[u8]) -> Ingress {
        // EDVT: the volunteer ticket's control between a creator and a volunteer.
        let control = [b"EDP2", b"EDP3", b"EDMC", b"EDRA", b"EDVT"].iter().any(|magic| bytes.starts_with(*magic));
        if !control && !mainline::is_krpc_datagram(bytes) {
            return Ingress::NotMine;
        }
        let Ok(mut queues) = self.0.lock() else {
            return Ingress::Consumed;
        };
        let counter = if from.port() == 0 || bytes.len() > MAX_BYTES
            || (control && !mainline::is_room_datagram(bytes))
        {
            Some(&mut queues.drops.malformed)
        } else if control && queues.control.len() >= MAX_CONTROL {
            Some(&mut queues.drops.control_full)
        } else if !control && queues.dht.len() >= MAX_DHT {
            Some(&mut queues.drops.dht_full)
        } else {
            None
        };
        if let Some(counter) = counter {
            *counter = counter.saturating_add(1);
            return Ingress::Consumed;
        }
        let mut copy = Vec::new();
        if copy.try_reserve_exact(bytes.len()).is_err() {
            queues.drops.allocation = queues.drops.allocation.saturating_add(1);
            return Ingress::Consumed;
        }
        copy.extend_from_slice(bytes);
        let queue = if control { &mut queues.control } else { &mut queues.dht };
        queue.push_back(Packet { from, bytes: copy });
        Ingress::Queued
    }

    pub fn drops(&self) -> IngressDrops {
        self.0.lock().unwrap_or_else(|err| err.into_inner()).drops
    }

    /// Discard queued protocol traffic when the caller pauses admissions.
    pub fn clear(&self) {
        if let Ok(mut queues) = self.0.lock() {
            queues.control.clear();
            queues.dht.clear();
            queues.dht_turn = false;
        }
    }

    fn receive(&self, buffer: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        let mut queues = self.0.lock().map_err(|_| io::ErrorKind::Other)?;
        let packet = if queues.dht_turn {
            queues.dht.pop_front().or_else(|| queues.control.pop_front())
        } else {
            queues.control.pop_front().or_else(|| queues.dht.pop_front())
        };
        let Some(packet) = packet else {
            return Ok(None);
        };
        queues.dht_turn = !queues.dht_turn;
        let bytes = buffer.get_mut(..packet.bytes.len()).ok_or(io::ErrorKind::InvalidData)?;
        bytes.copy_from_slice(&packet.bytes);
        Ok(Some((packet.from, bytes.len())))
    }
}

fn oom(_: std::collections::TryReserveError) -> io::Error {
    io::ErrorKind::OutOfMemory.into()
}

pub(crate) struct PushSocket<S> {
    pub(crate) socket: S,
    pub(crate) ingress: IngressQueue,
}

impl<S> std::fmt::Debug for PushSocket<S> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PushSocket").finish_non_exhaustive()
    }
}

impl<S: DatagramSocket> DatagramSocket for PushSocket<S> {
    fn local_addr(&self) -> io::Result<SocketAddrV4> {
        self.socket.local_addr()
    }

    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
        self.socket.send_to(bytes, to)
    }

    fn send_short(&mut self, bytes: &[u8], to: SocketAddrV4, hops: u32) -> io::Result<()> {
        self.socket.send_short(bytes, to, hops)
    }

    fn can_send_short(&mut self, hops: u32) -> bool { self.socket.can_send_short(hops) }

    fn send_aside(&mut self, bytes: &[u8], to: SocketAddrV4, hops: Option<u32>) -> io::Result<()> {
        self.socket.send_aside(bytes, to, hops)
    }

    fn recv_aside(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> { self.socket.recv_aside(bytes) }

    fn close_aside(&mut self) { self.socket.close_aside(); }

    fn recv_from(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        self.ingress.receive(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn admission_relay_ingress_retains_full_datagrams_in_the_room_budget() {
        let queues = IngressQueue::new().unwrap();
        let from = SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 1);
        let mut packet = [0; 1145];
        packet[..6].copy_from_slice(b"EDRA\x01\x05");
        packet[8] = 1;
        packet[31] = 1;
        packet[39] = 1;
        packet[1143] = 1;

        assert_eq!(queues.ingest(from, b"EDRA"), Ingress::Consumed);
        assert_eq!(queues.ingest(from, &packet[..64]), Ingress::Consumed);
        assert_eq!(queues.ingest(from, &packet), Ingress::Consumed);
        assert_eq!(queues.ingest(from, b"EDMS game traffic"), Ingress::NotMine);
        assert_eq!(queues.ingest(from, b"other datagram"), Ingress::NotMine);

        let control = &packet[..1144];
        for _ in 0..MAX_CONTROL {
            assert_eq!(queues.ingest(from, control), Ingress::Queued);
        }
        assert_eq!(queues.ingest(from, control), Ingress::Consumed);
        assert_eq!(queues.drops().control_full, 1);
        assert_eq!(queues.drops().malformed, 3);

        // A caller that owns the socket hands volunteer ticket control to the
        // adapter too: without it no registration, readiness or carried flight
        // ever reaches a creator or a volunteer in a product.
        let tickets = IngressQueue::new().unwrap();
        let mut ticket = [0; 64];
        ticket[..6].copy_from_slice(b"EDVT\x01\x01");
        assert_eq!(tickets.ingest(from, &ticket), Ingress::Queued);
        assert_eq!(tickets.ingest(from, &ticket[..63]), Ingress::Consumed);
        assert_eq!(tickets.drops().malformed, 1);

        let mut buffer = [0; MAX_BYTES];
        for _ in 0..MAX_CONTROL {
            assert_eq!(queues.receive(&mut buffer).unwrap(), Some((from, control.len())));
            assert_eq!(&buffer[..control.len()], control);
        }
        assert!(queues.receive(&mut buffer).unwrap().is_none());
    }

    #[test]
    fn protocol_inboxes_have_independent_budgets_and_alternate() {
        let queues = IngressQueue::new().unwrap();
        let from = SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 1);
        let krpc = b"d1:ad2:id20:abcdefghijklmnopqrste1:q4:ping1:t4:test1:y1:qe";
        assert_eq!(queues.ingest(from, b"EDP3"), Ingress::Consumed);
        let mut packet = [0; 136];
        packet[..6].copy_from_slice(b"EDP3\x06\x01");
        let control = &packet[..];
        assert_eq!(queues.ingest(from, b"do not interpret transport bytes"), Ingress::NotMine);
        for _ in 0..MAX_CONTROL {
            assert_eq!(queues.ingest(from, control), Ingress::Queued);
        }
        assert_eq!(queues.ingest(from, control), Ingress::Consumed);
        for _ in 0..MAX_DHT {
            assert_eq!(queues.ingest(from, krpc), Ingress::Queued);
        }
        assert_eq!(queues.ingest(from, krpc), Ingress::Consumed);

        assert_eq!(queues.drops().control_full, 1);
        assert_eq!(queues.drops().dht_full, 1);
        assert_eq!(queues.drops().malformed, 1);
        let mut buffer = [0; 136];
        let len = queues.receive(&mut buffer).unwrap().unwrap().1;
        assert_eq!(&buffer[..len], control);
        let len = queues.receive(&mut buffer).unwrap().unwrap().1;
        assert_eq!(&buffer[..len], krpc);
        queues.clear();
        assert!(queues.receive(&mut buffer).unwrap().is_none());
    }
}
