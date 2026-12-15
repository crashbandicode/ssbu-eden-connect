//! Worker adapter between private relay records and the existing virtual LDN visit.
use super::{game, local_scene, normal_io, Udp};
use crate::{
    datagram,
    ldn::{self, Body, Message, Network},
    proxy::Route,
    relay::{self, room::Room},
};
use rusty_enet::Socket;
use std::{
    net::{Ipv4Addr, SocketAddrV4},
    time::Instant,
};

fn owner(n: &Network) -> Ipv4Addr {
    Ipv4Addr::from(u32::from_le_bytes(n[0x68..0x6c].try_into().unwrap()))
}
fn session(n: &Network) -> [u8; 16] {
    n[16..32].try_into().unwrap()
}
struct Station {
    host: Ipv4Addr,
    id: [u8; 16],
    request: Option<[u8; 52]>,
    sent: u8,
    next: u64,
    last: u64,
}
struct Advert {
    net: Network,
    at: u64,
}
pub(super) struct Private {
    pub socket: Udp,
    pub room: Room,
    pub(super) lease: Option<super::regional_lease::Lease>,
    pub port: u16,
    clock: Instant,
    local: SocketAddrV4,
    adverts: Vec<Advert>,
    scan: bool,
    station: Option<Station>,
    hosting: Option<[u8; 16]>,
    next_advert: u64,
    keeps: [(Ipv4Addr, u64); 8],
    scan_seq: u32,
    lobby_ui: super::v3_lobby::Controls,
}
impl Private {
    pub fn new(socket: Udp, to: Option<SocketAddrV4>, port: u16, nick: &str) -> Result<Box<Self>, &'static str> {
        let room = if let Some(server) = to {
            let mut nonce = [0; 8];
            crate::entropy::fill(&mut nonce).map_err(|_| "entropy_error")?;
            Room::guest(server, nonce, relay::name(nick))
        } else {
            Room::host(relay::name(nick))
        };
        Ok(Self::with_room(socket, room, port, Instant::now()))
    }

    pub fn with_room(socket: Udp, room: Room, port: u16, clock: Instant) -> Box<Self> {
        let local = socket.local_endpoint();
        Box::new(Self {
            socket,
            room,
            lease: None,
            port,
            local,
            clock,
            adverts: Vec::new(),
            scan: false,
            station: None,
            hosting: None,
            next_advert: 0,
            keeps: [(Ipv4Addr::UNSPECIFIED, 0); 8],
            scan_seq: 0,
            lobby_ui: Default::default(),
        })
    }
    pub(super) fn now(&self) -> u64 {
        self.clock.elapsed().as_millis() as u64
    }
    pub fn select(&mut self, n: &Network) {
        self.station = Some(Station {
            host: owner(n),
            id: session(n),
            request: None,
            sent: 0,
            next: 0,
            last: self.now(),
        });
    }
    fn emit(&mut self, to: Ipv4Addr, op: u8, p: &[u8]) -> bool {
        let Some(ip) = self.room.ip() else {
            return false;
        };
        let mut buf = [0; 20 + 0x480];
        let Some(n) = relay::native(ip, to, op, p, &mut buf).map(<[u8]>::len) else { return false };
        buf[2] = self.room.version();
        self.data(&buf[..n])
    }
    pub fn data(&mut self, w: &[u8]) -> bool {
        if self.lease.as_ref().is_some_and(|l| !l.live()) { return false; }
        self.room.send(w, &mut |to, w| {
            self.socket.send(to, w).is_ok_and(|n| n == w.len())
        })
    }
    pub fn control(&mut self, w: &[u8]) -> bool {
        let Some(m) = Message::read(w) else {
            return false;
        };
        let to = m.destination.into();
        match m.body {
            Body::Scan => {
                self.scan = true;
                let now = self.now();
                if let Some(c) = self.room.region() {
                    self.scan_seq = self.scan_seq.wrapping_add(1);
                    let Some(q) = c.start_scan(self.scan_seq, now) else { return false };
                    return self.socket.send(c.endpoint(), q.bytes()).is_ok_and(|n| n == q.bytes().len());
                }
                true
            }
            Body::Connect(node) => {
                let now = self.now();
                let Some(s) = self.station.as_mut().filter(|s| s.host == to) else {
                    return false;
                };
                let mut req = [0; 52];
                req[..16].copy_from_slice(&s.id);
                req[16..48].copy_from_slice(&node[12..44]);
                req[48..50].copy_from_slice(&node[46..48]);
                s.request = Some(req);
                s.sent = 1;
                s.next = now + 1000;
                self.emit(to, 2, &req)
            }
            Body::Sync(net) => {
                self.next_advert = 0;
                self.emit(to, 3, net)
            }
            Body::Disconnect(_) => self
                .station
                .take()
                .is_none_or(|s| self.emit(s.host, 6, &s.id)),
            Body::Destroy => self.hosting.is_none_or(|id| self.emit(to, 7, &id)),
            Body::ScanResponse(_) => true,
        }
    }
    fn submit(from: Ipv4Addr, to: Ipv4Addr, body: Body<'_>) {
        let mut wire = [0; 15 + 0x480];
        let msg = Message {
            source: from.octets(),
            destination: to.octets(),
            broadcast: false,
            body,
        };
        if let Some(n) = msg.write(&mut wire) {
            game::receive(&wire[..n], &mut []);
        }
    }
    fn forget_station(&mut self, ip: Ipv4Addr) {
        if let Some(s) = self.station.take() {
            Self::submit(s.host, ip, Body::Destroy);
        }
    }
    fn native(&mut self, now: u64, ip: Ipv4Addr, r: Route, op: u8, p: &[u8]) -> bool {
        let from = *r.from.ip();
        match op {
            1 | 3 => {
                let net: &Network = p.try_into().unwrap();
                if !ldn::valid_network(net) || owner(net) != from {
                    return true;
                }
                if op == 1 {
                    if let Some(a) = self.adverts.iter_mut().find(|a| owner(&a.net) == from) {
                        a.net = *net;
                        a.at = now;
                    } else if self.adverts.len() < 24 {
                        self.adverts.push(Advert { net: *net, at: now });
                    }
                    Self::submit(from, ip, Body::ScanResponse(net));
                }
                if let Some(s) = self
                    .station
                    .as_mut()
                    .filter(|s| s.host == from && s.id == session(net))
                {
                    if op == 3 && !r.broadcast || op == 1 && s.request.is_none() {
                        if datagram::active_node(net, ip) {
                            s.request = None;
                            s.last = now;
                            Self::submit(from, ip, Body::Sync(net));
                        } else if s.request.is_none() {
                            self.forget_station(ip);
                        }
                    }
                }
            }
            2 => {
                let Some(net) = game::network().filter(|n| owner(n) == ip && p[..16] == session(n))
                else {
                    return true;
                };
                if r.broadcast {
                    return true;
                }
                if !datagram::active_node(&net, from) && (net[0x62] == 1 || net[0x67] >= net[0x66])
                {
                    return self.emit(from, 4, &[1]);
                }
                let mut node = [0; 64];
                node[..4].copy_from_slice(&u32::from(from).to_le_bytes());
                node[4] = 2;
                node[6..10].copy_from_slice(&from.octets());
                node[11] = 1;
                node[12..44].copy_from_slice(&p[16..48]);
                node[46..48].copy_from_slice(&p[48..50]);
                Self::submit(from, ip, Body::Connect(&node));
            }
            4 if self
                .station
                .as_ref()
                .is_some_and(|s| s.host == from && s.request.is_some()) =>
            {
                self.forget_station(ip)
            }
            5 | 6 if self.hosting.is_some_and(|id| id == p) && !r.broadcast => {
                if op == 6 {
                    game::lost(from.octets());
                    self.next_advert = 0;
                } else if let Some((_, last)) = self.keeps.iter_mut().find(|(ip, _)| *ip == from) {
                    *last = now;
                }
            }
            7 | 8 => {
                if op == 7 {
                    self.adverts
                        .retain(|a| owner(&a.net) != from || session(&a.net) != p);
                }
                if self
                    .station
                    .as_ref()
                    .is_some_and(|s| s.host == from && s.id == p)
                {
                    self.forget_station(ip);
                }
            }
            _ => (),
        }
        true
    }
    fn remove_departed(&mut self, previous: u8) {
        let lost = self.room.take_departed(previous);
        if lost == 0 {
            return;
        }
        let Some(ip) = self.room.ip() else { return };
        for i in 0..8 {
            if lost & (1 << i) != 0 {
                let peer = relay::virtual_ip(i);
                game::lost(peer.octets());
                for slot in &mut self.keeps { if slot.0 == peer { slot.0 = Ipv4Addr::UNSPECIFIED; } }
                self.adverts.retain(|a| owner(&a.net) != peer);
                if self.station.as_ref().is_some_and(|s| s.host == peer) {
                    self.forget_station(ip);
                }
            }
        }
    }
    pub fn tick(
        &mut self,
        buf: &mut [u8],
        mut gameplay: impl FnMut(&[u8]),
    ) -> Result<(), &'static str> {
        if self.lease.as_ref().is_some_and(|l| !l.live()) { return Err("room_closed"); }
        let now = self.now();
        if let Some(c) = self.room.region() {
            if c.requested_v3() {
                if let Some(frame) = self.lobby_ui.service(c, self.socket.1, now) {
                    self.socket.send(c.endpoint(), frame.bytes()).map_err(|_| "send_failed")?;
                }
            }
        }
        let old = self.room.member_mask();
        if !self.room.tick(now, self.local, &mut |to, w| {
            self.socket.send(to, w).is_ok_and(|n| n == w.len())
        }) {
            return Err("send_failed");
        }
        self.remove_departed(old);
        for _ in 0..64 {
            if !normal_io() || !local_scene::MODE.permits(Some(self.socket.1)) {
                break;
            }
            let input = match &mut self.lease {
                Some(lease) => lease.read(buf)?,
                None => self.socket.read(buf).map_err(|_| "socket_error")?,
            };
            let Some((from, n)) = input else {
                break;
            };
            if !normal_io() || !local_scene::MODE.permits(Some(self.socket.1)){return Ok(());}
            let w = &buf[..n];
            let old = self.room.member_mask();
            if !self.room.receive(now, from, w, &mut |to, w| {
                self.socket.send(to, w).is_ok_and(|n| n == w.len())
            })? {
                self.remove_departed(old);
                if let Some(c) = self.room.region() {
                    if let (Some(ip), Some(net)) = (c.assigned(), c.new_listing()) {
                        Self::submit(owner(net), ip, Body::ScanResponse(net));
                    }
                }
                continue;
            }
            // The worker already validated this socket, negotiated version and DATA route.
            // Hand native control and gameplay to the shared in-process v2 decoder.
            buf[2] = 2;
            let w = &buf[..n];
            let (route, p) = relay::read_data(w).unwrap();
            if route.to.port() == relay::CONTROL {
                if let Some((op, p)) = relay::operation(route, p) {
                    if !self.native(now, self.room.ip().unwrap(), route, op, p) {
                        return Err("send_failed");
                    }
                }
            } else {
                gameplay(w);
            }
        }
        let Some(ip) = self.room.ip() else {
            return Ok(());
        };
        self.adverts.retain(|a| now.saturating_sub(a.at) <= 3500);
        if std::mem::take(&mut self.scan) {
            for a in &self.adverts {
                Self::submit(owner(&a.net), ip, Body::ScanResponse(&a.net));
            }
        }
        // Only the game's actual AP owns and advertises node zero.
        if let Some(net) = game::network().filter(|n| owner(n) == ip) {
            let id = session(&net);
            if self.hosting != Some(id) || now >= self.next_advert {
                self.hosting = Some(id);
                self.next_advert = now + 1000;
                if !self.emit(relay::BROADCAST, 1, &net) {
                    return Err("send_failed");
                }
                // Keepalives follow game-assigned node slots. Regional virtual
                // addresses can be anywhere in 10.13/16, unlike private seats.
                for (slot, node) in self.keeps.iter_mut().zip(net[0x68..0x268].as_chunks::<64>().0) {
                    let peer = Ipv4Addr::from(u32::from_le_bytes(node[..4].try_into().unwrap()));
                    if node[11] == 0 || peer == ip { slot.0 = Ipv4Addr::UNSPECIFIED; }
                    else if slot.0 != peer { *slot = (peer, now); }
                    else if now.saturating_sub(slot.1) > 6000 { game::lost(peer.octets()); }
                }
            }
        } else if let Some(id) = self.hosting.take() {
            if !self.emit(relay::BROADCAST, 7, &id) {
                return Err("send_failed");
            }
        }
        if let Some(s) = &mut self.station {
            if now.saturating_sub(s.last) > 6000 {
                self.forget_station(ip);
            } else if now >= s.next {
                s.next = now + 1000;
                let host = s.host;
                if let Some(req) = s.request {
                    if s.sent < 5 {
                        s.sent += 1;
                        if !self.emit(host, 2, &req) {
                            return Err("send_failed");
                        }
                    }
                } else {
                    let id = s.id;
                    if !self.emit(host, 5, &id) {
                        return Err("send_failed");
                    }
                }
            }
        }
        Ok(())
    }
    pub fn close(&mut self) {
        if let Some(lease) = &mut self.lease { lease.stop(); return; }
        // Only the private protocol's terminal notice may use the closing window.
        let mut terminal = |to, w: &[u8]| {
            (local_scene::MODE.permits(Some(self.socket.1))
                || local_scene::closing_window(self.socket.1))
                && self.socket.write(to, w).is_ok_and(|n| n == w.len())
        };
        if self.room.server().is_some() {
            self.room.leave(&mut terminal);
        } else if let Some(id) = self.hosting {
            let mut buf = [0; 36];
            if let Some(w) = relay::native(relay::HOST, relay::BROADCAST, 7, &id, &mut buf) {
                self.room.send(w, &mut terminal);
            }
        }
    }
}
