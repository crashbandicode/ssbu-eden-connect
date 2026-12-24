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

#[derive(Default)]
struct Queues {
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
        let control = [b"EDP2", b"EDP3", b"EDMC"].iter().any(|magic| bytes.starts_with(*magic));
        if !control && !mainline::is_krpc_datagram(bytes) {
            return Ingress::NotMine;
        }
        if from.port() == 0 || bytes.len() > MAX_BYTES {
            return Ingress::Consumed;
        }
        let Ok(mut queues) = self.0.lock() else {
            return Ingress::Consumed;
        };
        let (queue, limit) = if control { (&mut queues.control, MAX_CONTROL) }
            else { (&mut queues.dht, MAX_DHT) };
        if queue.len() == limit {
            return Ingress::Consumed;
        }
        let mut copy = Vec::new();
        if copy.try_reserve_exact(bytes.len()).is_err() {
            return Ingress::Consumed;
        }
        copy.extend_from_slice(bytes);
        queue.push_back(Packet { from, bytes: copy });
        Ingress::Queued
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

    fn recv_from(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        self.ingress.receive(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn protocol_inboxes_have_independent_budgets_and_alternate() {
        let queues = IngressQueue::new().unwrap();
        let from = SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 1);
        let krpc = b"d1:ad2:id20:abcdefghijklmnopqrste1:q4:ping1:t4:test1:y1:qe";
        let control = b"EDP3";
        assert_eq!(queues.ingest(from, b"do not interpret transport bytes"), Ingress::NotMine);
        for _ in 0..MAX_CONTROL {
            assert_eq!(queues.ingest(from, control), Ingress::Queued);
        }
        assert_eq!(queues.ingest(from, control), Ingress::Consumed);
        for _ in 0..MAX_DHT {
            assert_eq!(queues.ingest(from, krpc), Ingress::Queued);
        }
        assert_eq!(queues.ingest(from, krpc), Ingress::Consumed);

        let mut buffer = [0; 64];
        let len = queues.receive(&mut buffer).unwrap().unwrap().1;
        assert_eq!(&buffer[..len], control);
        let len = queues.receive(&mut buffer).unwrap().unwrap().1;
        assert_eq!(&buffer[..len], krpc);
        queues.clear();
        assert!(queues.receive(&mut buffer).unwrap().is_none());
    }
}
