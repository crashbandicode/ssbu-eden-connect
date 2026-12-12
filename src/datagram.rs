//! Bounded, reusable storage between the socket calls and the room worker.
use crate::ldn::Network;
use crate::proxy::{Route, MAX_UDP};
use std::{
    collections::VecDeque,
    net::{Ipv4Addr, SocketAddrV4},
};

struct Queue {
    meta: VecDeque<(Route, usize)>,
    bytes: VecDeque<u8>,
}
impl Queue {
    fn new() -> Self {
        Self {
            meta: VecDeque::with_capacity(256),
            bytes: VecDeque::with_capacity(2 * MAX_UDP),
        }
    }
    fn push(&mut self, r: Route, bytes: &[u8]) -> bool {
        if self.meta.len() == self.meta.capacity()
            || bytes.len() > MAX_UDP
            || bytes.len() > self.bytes.capacity() - self.bytes.len()
        {
            return false;
        }
        self.bytes.extend(bytes);
        self.meta.push_back((r, bytes.len()));
        true
    }
    fn read(&mut self, out: &mut [u8], peek: bool) -> Option<(Route, usize)> {
        let &(route, n) = self.meta.front()?;
        let copied = n.min(out.len());
        let (a, b) = self.bytes.as_slices();
        let split = copied.min(a.len());
        out[..split].copy_from_slice(&a[..split]);
        out[split..copied].copy_from_slice(&b[..copied - split]);
        if !peek {
            self.meta.pop_front();
            self.bytes.drain(..n);
        }
        Some((route, n))
    }
    fn clear(&mut self) {
        self.meta.clear();
        self.bytes.clear();
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Tag {
    pub fd: i32,
    pub(crate) generation: u64,
    session: u64,
}

pub struct Plane {
    tag: Option<Tag>,
    generation: u64,
    bound: Option<SocketAddrV4>,
    broadcast: bool,
    outgoing: Queue,
    incoming: Queue,
}
impl Default for Plane {
    /// Allocate once on the worker, before the game can claim a descriptor.
    fn default() -> Self {
        Self {
            tag: None,
            generation: 0,
            bound: None,
            broadcast: false,
            outgoing: Queue::new(),
            incoming: Queue::new(),
        }
    }
}
impl Plane {
    pub fn tag(&self) -> Option<Tag> {
        self.tag
    }
    pub fn open(&mut self, session: u64, fd: i32) -> Option<Tag> {
        if session == 0 {
            return None;
        }
        if self.tag.is_some_and(|t| t.session != session) {
            self.clear();
        }
        if fd < 0 || self.tag.is_some() {
            return None;
        }
        self.generation = self.generation.checked_add(1)?;
        self.tag = Some(Tag {
            fd,
            generation: self.generation,
            session,
        });
        self.tag
    }
    pub fn clear(&mut self) {
        self.tag = None;
        self.bound = None;
        self.broadcast = false;
        self.incoming.clear();
        self.outgoing.clear();
    }
    pub fn close(&mut self, t: Tag) -> bool {
        if self.tag != Some(t) {
            return false;
        }
        self.clear();
        true
    }
    pub fn bind(&mut self, t: Tag, local: SocketAddrV4) -> bool {
        if self.tag != Some(t) || self.bound.is_some() {
            return false;
        }
        self.bound = Some(local);
        true
    }
    pub fn broadcast(&mut self, t: Tag, on: bool) -> bool {
        if self.tag != Some(t) {
            return false;
        }
        self.broadcast = on;
        true
    }
    pub fn send(&mut self, t: Tag, to: SocketAddrV4, data: &[u8]) -> bool {
        let Some(from) = self.bound else {
            return false;
        };
        self.tag == Some(t)
            && self.outgoing.push(
                Route {
                    from,
                    to,
                    broadcast: self.broadcast && to.ip().octets()[3] == 255,
                },
                data,
            )
    }
    pub fn next_send(&mut self, out: &mut [u8]) -> Option<(Route, usize)> {
        if out.len() < self.outgoing.meta.front()?.1 {
            return None;
        }
        self.outgoing.read(out, false)
    }
    pub fn destination(&self, r: Route) -> Option<Tag> {
        let bound = self.bound?;
        (r.to.port() == bound.port()
            && if r.broadcast {
                self.broadcast
            } else {
                r.to.ip() == bound.ip()
            })
        .then_some(self.tag)?
    }
    pub fn deliver(&mut self, expected: Tag, r: Route, bytes: &[u8]) -> bool {
        self.destination(r) == Some(expected) && self.incoming.push(r, bytes)
    }
    /// The returned length is the original datagram's size, so the SDK adapter
    /// can report EMSGSIZE after copying a truncated prefix, including on peek.
    pub fn receive(&mut self, t: Tag, out: &mut [u8], peek: bool) -> Option<(SocketAddrV4, usize)> {
        if self.tag != Some(t) {
            return None;
        }
        self.incoming.read(out, peek).map(|(r, n)| (r.from, n))
    }
}

/// Routing corroboration only; an Eden relay doesn't attest the wire source.
pub fn active_node(net: &Network, ip: Ipv4Addr) -> bool {
    let mut addr = ip.octets();
    addr.reverse();
    net[0x68..0x268]
        .as_chunks::<64>()
        .0
        .iter()
        .any(|n| n[11] == 1 && n[..4] == addr)
}

/// Borrow no game-owned storage while encoding, decoding or servicing ENet.
pub struct Relay<'a> {
    pub plane: &'a std::sync::Mutex<Plane>,
    pub epoch: u64,
}
/// Keep accepted room traffic ordered when a nonblocking game hook owns the
/// socket. Only the room worker touches the backlog. Descriptor generation is
/// sampled at arrival and rechecked on delivery, including after fd reuse.
#[derive(Default)]
pub struct Ingress {
    pending: Option<Queue>,
    identity: Option<(u64, u64)>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Delivery {
    Delivered,
    Deferred,
    Rejected,
    Full,
}
impl Ingress {
    fn select(&mut self, epoch: u64, generation: u64) {
        if self.identity != Some((epoch, generation)) {
            if let Some(q) = &mut self.pending {
                q.clear();
            }
            self.identity = Some((epoch, generation));
        }
    }
    pub fn flush(&mut self, relay: &Relay<'_>, generation: u64, scratch: &mut [u8]) -> usize {
        self.select(relay.epoch, generation);
        let Some(q) = self.pending.as_mut().filter(|q| !q.meta.is_empty()) else {
            return 0;
        };
        let Ok(mut plane) = relay.plane.try_lock() else {
            return 0;
        };
        let Some(tag) = plane
            .tag()
            .filter(|t| (t.session, t.generation) == (relay.epoch, generation))
        else {
            q.clear();
            return 0;
        };
        let mut delivered = 0;
        while let Some(&(route, n)) = q.meta.front() {
            if scratch.len() < n {
                break;
            }
            q.read(scratch, true);
            if plane.destination(route) == Some(tag) {
                if !plane.deliver(tag, route, &scratch[..n]) {
                    break;
                }
                delivered += 1;
            }
            q.meta.pop_front();
            q.bytes.drain(..n);
        }
        delivered
    }
    pub fn incoming(
        &mut self,
        relay: &Relay<'_>,
        generation: u64,
        net: &Network,
        wire: &[u8],
        scratch: &mut [u8],
    ) -> Delivery {
        self.select(relay.epoch, generation);
        let Some((route, frame)) = Route::read(wire) else {
            return Delivery::Rejected;
        };
        if generation == 0 || !active_node(net, *route.from.ip()) {
            return Delivery::Rejected;
        }
        let Some(n) = crate::proxy::decode_frame(frame, scratch) else {
            return Delivery::Rejected;
        };
        if self.pending.as_ref().is_none_or(|q| q.meta.is_empty()) {
            if let Ok(mut plane) = relay.plane.try_lock() {
                let Some(tag) = plane
                    .destination(route)
                    .filter(|t| (t.session, t.generation) == (relay.epoch, generation))
                else {
                    return Delivery::Rejected;
                };
                if plane.deliver(tag, route, &scratch[..n]) {
                    return Delivery::Delivered;
                }
            }
        }
        if self
            .pending
            .get_or_insert_with(Queue::new)
            .push(route, &scratch[..n])
        {
            Delivery::Deferred
        } else {
            Delivery::Full
        }
    }
}
impl Relay<'_> {
    pub fn outgoing(&self, scratch: &mut [u8], wire: &mut [u8]) -> Option<usize> {
        let (r, n) = {
            let mut plane = self.plane.try_lock().ok()?;
            if plane.tag()?.session != self.epoch {
                return None;
            }
            plane.next_send(scratch)?
        };
        r.encode(&scratch[..n], wire)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn two_workers_exchange_a_datagram_and_ignore_retired_session() {
        let a = "192.168.1.1:35671".parse::<SocketAddrV4>().unwrap();
        let b = "192.168.1.2:49212".parse::<SocketAddrV4>().unwrap();
        let setup = |epoch, endpoint| {
            let mut plane = Plane::default();
            let tag = plane.open(epoch, 4).unwrap();
            assert!(plane.bind(tag, endpoint));
            (tag, std::sync::Mutex::new(plane))
        };
        let (at, ap) = setup(5, a);
        let (bt, bp) = setup(11, b);
        let sender = Relay {
            plane: &ap,
            epoch: 5,
        };
        let receiver = Relay {
            plane: &bp,
            epoch: 11,
        };
        let mut net = [0; 0x480];
        net[0x68..0x6c].copy_from_slice(&[1, 1, 168, 192]);
        net[0x73] = 1;
        let mut scratch = [0; 84];
        let mut wire = [0; 128];
        assert!(ap.lock().unwrap().send(at, b, b"first"));
        let n = sender.outgoing(&mut scratch, &mut wire).unwrap();
        let stale = Relay {
            plane: &bp,
            epoch: 10,
        };
        let mut ingress = Ingress::default();
        assert_eq!(
            ingress.incoming(&stale, bt.generation, &net, &wire[..n], &mut scratch),
            Delivery::Rejected
        );
        assert_eq!(
            ingress.incoming(
                &receiver,
                bt.generation,
                &[0; 0x480],
                &wire[..n],
                &mut scratch
            ),
            Delivery::Rejected
        );
        let held = bp.lock().unwrap();
        assert_eq!(
            ingress.incoming(&receiver, bt.generation, &net, &wire[..n], &mut scratch),
            Delivery::Deferred
        );
        drop(held);
        assert_eq!(ingress.flush(&receiver, bt.generation, &mut scratch), 1);
        assert_eq!(
            bp.lock().unwrap().receive(bt, &mut scratch, false),
            Some((a, 5))
        );
        assert_eq!(&scratch[..5], b"first");
        assert!(bp
            .lock()
            .unwrap()
            .receive(bt, &mut scratch, false)
            .is_none());
    }
    #[test]
    fn deferred_records_keep_order_and_cannot_cross_fd_reuse() {
        let mut plane = Plane::default();
        let endpoint: SocketAddrV4 = "192.168.1.2:12345".parse().unwrap();
        let tag = plane.open(1, 4).unwrap();
        assert!(plane.bind(tag, endpoint));
        let socket = std::sync::Mutex::new(plane);
        let relay = Relay {
            plane: &socket,
            epoch: 1,
        };
        let route = Route {
            from: "192.168.1.1:12345".parse().unwrap(),
            to: endpoint,
            broadcast: false,
        };
        let mut net = [0; 0x480];
        net[0x68..0x6c].copy_from_slice(&[1, 1, 168, 192]);
        net[0x73] = 1;
        let mut ingress = Ingress::default();
        let mut wire = [0; 1600];
        let mut scratch = [0; 1472];
        let held = socket.lock().unwrap();
        let size = route.encode(&[1; 1456], &mut wire).unwrap();
        assert_eq!(
            ingress.incoming(&relay, tag.generation, &net, &wire[..size], &mut scratch),
            Delivery::Deferred
        );
        drop(held);
        let size = route.encode(&[2; 80], &mut wire).unwrap();
        assert_eq!(
            ingress.incoming(&relay, tag.generation, &net, &wire[..size], &mut scratch),
            Delivery::Deferred
        );
        assert_eq!(ingress.flush(&relay, tag.generation, &mut scratch), 2);
        let mut held = socket.lock().unwrap();
        assert_eq!(
            held.receive(tag, &mut scratch, false),
            Some((route.from, 1456))
        );
        assert_eq!(scratch[..1456], [1; 1456]);
        assert_eq!(
            held.receive(tag, &mut scratch, false),
            Some((route.from, 80))
        );
        assert_eq!(scratch[..80], [2; 80]);
        assert_eq!(
            ingress.incoming(&relay, tag.generation, &net, &wire[..size], &mut scratch),
            Delivery::Deferred
        );
        assert!(held.close(tag));
        let next = held.open(1, 4).unwrap();
        assert!(held.bind(next, endpoint));
        drop(held);
        assert_eq!(ingress.flush(&relay, next.generation, &mut scratch), 0);
        assert_eq!(
            socket.lock().unwrap().receive(next, &mut scratch, false),
            None
        );
    }
    #[test]
    fn queue_full_peek_truncation_and_fd_reuse() {
        let mut p = Plane::default();
        let t = p.open(1, 71).unwrap();
        let local = "192.168.1.2:4321".parse().unwrap();
        let peer = "192.168.1.1:7891".parse().unwrap();
        p.bind(t, local);
        let r = Route {
            from: peer,
            to: local,
            broadcast: false,
        };
        let large = vec![3; MAX_UDP];
        assert!(p.deliver(t, r, &large));
        assert!(p.deliver(t, r, &large));
        while p.deliver(t, r, &large) {} // allocator may round the requested capacity up
        let mut short = [0; 5];
        assert_eq!(p.receive(t, &mut short, true), Some((peer, MAX_UDP)));
        assert_eq!(short, [3; 5]);
        assert_eq!(p.receive(t, &mut short, false), Some((peer, MAX_UDP)));
        assert!(p.send(t, peer, b"old"));
        assert!(p.close(t));
        let next = p.open(1, 71).unwrap();
        p.bind(next, local);
        assert!(!p.deliver(t, r, b"late"));
        assert!(!p.close(t));
        assert!(p.next_send(&mut short).is_none());
        assert!(p.receive(next, &mut short, false).is_none());
        let br = Route {
            to: "192.168.1.255:4321".parse().unwrap(),
            broadcast: true,
            ..r
        };
        assert!(!p.deliver(next, br, b"b"));
        p.broadcast(next, true);
        assert!(p.deliver(next, br, b"b"));
        let replacement = p.open(2, 71).unwrap();
        assert_ne!(replacement, next);
        assert!(p.receive(replacement, &mut short, false).is_none());
        assert!(!p.deliver(next, r, b"late"));
    }
}
