//! Private room server. The game on this machine occupies the first roster slot.
use crate::{
    ldn::{Ip, Message},
    proxy::Route,
};
use rusty_enet::{Event, Host, HostSettings, PeerID, Socket};
use std::time::Instant;

pub const HOST_IP: Ip = [192, 168, 1, 1];
const SLOTS: usize = 8;

struct Fields<'a>(&'a [u8]);
impl<'a> Fields<'a> {
    fn bytes(&mut self, count: usize) -> Option<&'a [u8]> {
        let (field, tail) = self.0.split_at_checked(count)?;
        self.0 = tail;
        Some(field)
    }
    fn number(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.bytes(4)?.try_into().ok()?))
    }
    fn string(&mut self) -> Option<&'a [u8]> {
        let len = self.number()? as usize;
        self.bytes(len)
    }
}
struct Member {
    peer: Option<PeerID>,
    nick: Vec<u8>,
    ip: Ip,
    game: Vec<u8>,
}
fn string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}
pub struct Server<S: Socket> {
    pub budget:crate::reliable::Budget,
    host: Host<S>,
    members: Vec<Member>,
    port: u16,
    password: Vec<u8>,
}
impl<S: Socket> Server<S> {
    pub fn new(socket: S, port: u16, password: &str, nick: &str) -> Result<Self, &'static str> {
        let start = Instant::now();
        let host = Host::new(
            socket,
            HostSettings {
                peer_limit: SLOTS,
                channel_limit: 1,
                time: Box::new(move || start.elapsed()),
                ..Default::default()
            },
        )
        .map_err(|_| "transport_init")?;
        Ok(Self {
            budget:Default::default(),
            host,
            port,
            password: password.as_bytes().to_vec(),
            members: vec![Member {
                peer: None,
                nick: nick.as_bytes().to_vec(),
                ip: HOST_IP,
                game: crate::model::game_info()[1..].to_vec(),
            }],
        })
    }
    fn admit(&mut self, peer: PeerID, body: &[u8]) -> Option<Result<Ip, u8>> {
        let mut f = Fields(body);
        let nick = f.string()?;
        let preferred: Ip = f.bytes(4)?.try_into().ok()?;
        let version = f.number()?;
        let password = f.string()?;
        f.string()?;
        if !f.0.is_empty() {
            return None;
        }
        if self.members.len() >= SLOTS {
            return Some(Err(13));
        }
        if password != self.password {
            return Some(Err(11));
        }
        if !(4..=20).contains(&nick.len())
            || !nick
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b" ._-".contains(b))
            || self
                .members
                .iter()
                .any(|m| m.nick == nick || m.peer == Some(peer))
        {
            return Some(Err(8));
        }
        let occupied = |ip| self.members.iter().any(|m| m.ip == ip);
        let ip = if preferred == [255; 4] {
            (1..=254)
                .flat_map(|a| (1..=254).map(move |b| [192, 168, a, b]))
                .find(|&ip| !occupied(ip))?
        } else if !crate::model::fake_ip(preferred) || occupied(preferred) {
            return Some(Err(9));
        } else {
            preferred
        };
        if version != 1 {
            return Some(Err(10));
        }
        self.members.push(Member {
            peer: Some(peer),
            nick: nick.to_vec(),
            ip,
            game: vec![0; 16],
        });
        Some(Ok(ip))
    }
    fn roster(&mut self) {
        let mut w = vec![3];
        string(&mut w, b"Eden Connect");
        string(&mut w, b"");
        w.extend_from_slice(&(SLOTS as u32).to_be_bytes());
        w.extend_from_slice(&self.port.to_be_bytes());
        string(&mut w, b"Super Smash Bros. Ultimate");
        string(&mut w, &self.members[0].nick);
        w.extend_from_slice(&(self.members.len() as u32).to_be_bytes());
        for m in &self.members {
            string(&mut w, &m.nick);
            w.extend_from_slice(&m.ip);
            w.extend_from_slice(&m.game);
            w.extend_from_slice(&[0; 12]);
        }
        let Some(pkt)=self.budget.packet(&w) else{return;};
        for id in self.members.iter().filter_map(|m| m.peer) {
            let _ = self.host.peer_mut(id).send(0, &pkt);
        }
    }
    fn route(&mut self, source: Option<PeerID>, wire: &[u8]) -> Option<bool> {
        let (from, to, broadcast) = match wire.first()? {
            5 => {
                let (r, _) = Route::read(wire)?;
                (r.from.ip().octets(), r.to.ip().octets(), r.broadcast)
            }
            6 => {
                let m = Message::read(wire)?;
                (m.source, m.destination, m.broadcast)
            }
            _ => return None,
        };
        if !self
            .members
            .iter()
            .any(|m| m.peer == source && m.ip == from)
        {
            return None;
        }
        let mut local = false;
        let pkt=self.budget.packet(wire)?;
        for m in self
            .members
            .iter()
            .filter(|m| m.peer != source && (broadcast || m.ip == to))
        {
            if let Some(id) = m.peer {
                self.host.peer_mut(id).send(0, &pkt).ok()?;
            } else {
                local = true
            }
        }
        Some(local)
    }
    pub fn send_room(&mut self, w: &[u8]) -> bool {
        self.route(None, w).is_some()
    }
    pub fn flush(&mut self) {
        self.host.flush()
    }
    pub fn tick(
        &mut self,
        mut receive: impl FnMut(&[u8], &mut [u8]) -> Option<usize>,
        mut lost: impl FnMut(Ip),
    ) -> Result<(), S::Error> {
        for _ in 0..32 {
            match self.host.service()? {
                None => break,
                Some(Event::Disconnect { peer, .. }) => {
                    let id = peer.id();
                    if let Some(i) = self.members.iter().position(|m| m.peer == Some(id)) {
                        lost(self.members.remove(i).ip);
                        self.roster();
                    }
                }
                Some(Event::Receive {
                    peer,
                    channel_id: 0,
                    packet,
                }) => {
                    let id = peer.id();
                    let Some((&kind, body)) = packet.data().split_first() else {
                        continue;
                    };
                    match kind {
                        1 => {
                            if let Some(result) = self.admit(id, body) {
                                let reply = match result {
                                    Ok(ip) => {
                                        self.roster();
                                        let mut w = vec![2];
                                        w.extend(ip);
                                        w
                                    }
                                    Err(10) => vec![10, 0, 0, 0, 1],
                                    Err(rc) => vec![rc],
                                };
                                if let Some(pkt)=self.budget.packet(&reply){let _=self.host.peer_mut(id).send(0,&pkt);}
                            }
                        }
                        4 => {
                            if let Some(m) = self.members.iter_mut().find(|m| m.peer == Some(id)) {
                                let mut f = Fields(body);
                                if f.string().is_some()
                                    && f.bytes(8).is_some()
                                    && f.string().is_some()
                                    && f.0.is_empty()
                                {
                                    m.game = body.to_vec();
                                    self.roster();
                                }
                            }
                        }
                        5 | 6 if self.route(Some(id), packet.data()) == Some(true) => {
                                let mut out = [0; 15 + 0x480];
                                if let Some(w) =
                                    receive(packet.data(), &mut out).and_then(|n| out.get(..n))
                                {
                                    self.send_room(w);
                                }
                        }
                        _ => (),
                    }
                }
                _ => (),
            }
        }
        Ok(())
    }
    pub fn close(&mut self) {
        let pkt = self.budget.packet(&[12]);
        for id in self.members.iter().filter_map(|m| m.peer) {
            let peer = self.host.peer_mut(id);
            if let Some(p)=&pkt{let _=peer.send(0,p);}
            peer.disconnect_later(0);
        }
        self.host.flush();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::join_request;
    use std::net::UdpSocket;

    #[test]
    fn password_and_address_ownership_follow_peer_lifetime() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut server = Server::new(sock, 24872, "private", "Host").unwrap();
        let peer = PeerID(0);
        let bad = join_request("Guest", "wrong");
        assert_eq!(server.admit(peer, &bad[1..]), Some(Err(11)));
        let good = join_request("Guest", "private");
        assert_eq!(server.admit(peer, &good[1..]), Some(Ok([192, 168, 1, 2])));
        assert_eq!(server.admit(PeerID(1), &good[1..]), Some(Err(8)));
        let mut scan = [6, 0, 192, 168, 1, 2, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        assert_eq!(server.route(Some(PeerID(1)), &scan), None);
        assert_eq!(server.route(Some(peer), &scan), Some(true));
        scan[5] = 1;
        assert_eq!(server.route(Some(peer), &scan), None);
    }
}
