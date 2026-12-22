//! Private room server. The game on this machine occupies the first roster slot.
use crate::{
    ldn::{Ip, Message},
    proxy::Route,
};
use rusty_enet::{Event, Host, HostSettings, PeerID, Socket};
use std::time::{Duration, Instant};

pub const HOST_IP: Ip = [192, 168, 1, 1];
use crate::model::{Occupancy, RoomSeats};
const PENDING_LIMIT: usize = 2;
const ADMISSION_TIME: Duration = Duration::from_secs(5);
const MAX_JOIN_BYTES: usize = 4096;
const MAX_GAME_NAME: usize = 256;
const MAX_VERSION: usize = 64;
const ROOM_NAME: &[u8] = b"Eden Connect";
const GAME_NAME: &[u8] = b"Super Smash Bros. Ultimate";

fn valid_metadata(body: &[u8]) -> bool {
    let mut f = Fields(body);
    f.string().is_some_and(|s| s.len() <= MAX_GAME_NAME)
        && f.bytes(8).is_some()
        && f.string().is_some_and(|s| s.len() <= MAX_VERSION)
        && f.0.is_empty()
}

#[derive(Default)]
pub struct Delivery {
    pub failures: u64,
    pub partial: u64,
    pub expired: u64,
    pub rejected: u64,
    /// Members that left, and the transport's disconnect code of the newest one.
    pub left: u64,
    pub left_code: u32,
    /// Join requests answered with a refusal, and the newest reply code.
    pub refused: u64,
    pub refusal: u8,
    /// Datagrams sent to the room subnet's broadcast address or to 255.255.255.255 without
    /// the broadcast flag: delivered as a broadcast.
    pub subnet_broadcast: u64,
    pub limited_broadcast: u64,
    /// Datagrams for an address no member holds: a guest's goes to the host's game only, the
    /// host's own goes nowhere; neither ends the room.
    pub unknown_dst: u64,
    /// Datagrams whose sender address is not the sending member's.
    pub spoofed: u64,
    /// The first `NOTES` datagrams of this room that were not plainly routed, for the log.
    pub notes: Vec<RouteNote>,
    noted: usize,
}

/// How many unusual datagrams of one room are described one by one.
pub const NOTES: usize = 8;

/// Where a room datagram was addressed, as a class.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Destination { Flagged, Host, Member, SubnetBroadcast, LimitedBroadcast, Other }

/// One datagram that was not plainly routed. Classes and sizes only: no address or name.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteNote {
    /// 0 is the host's own game, n the nth guest seat; `None` is a peer with no seat.
    pub source: Option<u8>,
    pub destination: Destination,
    pub broadcast: bool,
    pub kind: u8,
    pub size: usize,
    pub result: &'static str,
}

impl RouteNote {
    pub fn line(&self) -> String {
        let source = match self.source {
            None => "unseated",
            Some(0) => "host",
            Some(_) => "guest",
        };
        let destination = match self.destination {
            Destination::Flagged => "flagged",
            Destination::Host => "host",
            Destination::Member => "member",
            Destination::SubnetBroadcast => "subnet_broadcast",
            Destination::LimitedBroadcast => "limited_broadcast",
            Destination::Other => "other",
        };
        format!("room route src={source} dst={destination} bcast={} kind={} size={} result={}",
                u8::from(self.broadcast), self.kind, self.size, self.result)
    }
}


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
    pub profile: crate::proxy::Profile, pub budget:crate::reliable::Budget,
    host: Host<S>,
    members: Vec<Member>,
    port: u16,
    seats: RoomSeats,
    password: Vec<u8>,
    pending: Vec<(PeerID, Instant)>,
    pub delivery: Delivery,
}
impl<S: Socket> Server<S> {
    pub fn new(socket: S, port: u16, password: &str, nick: &str) -> Result<Self, &'static str> {
        Self::with_seats(socket, port, password, nick, RoomSeats::MAX)
    }
    pub fn with_seats(socket: S, port: u16, password: &str, nick: &str, seats: RoomSeats) -> Result<Self, &'static str> {
        let start = Instant::now();
        let host = Host::new(
            socket,
            HostSettings {
                peer_limit: usize::from(seats.get()) - 1 + PENDING_LIMIT,
                channel_limit: 1,
                time: Box::new(move || start.elapsed()),
                ..Default::default()
            },
        )
        .map_err(|_| "transport_init")?;
        Ok(Self {
            profile:Default::default(),
            budget:Default::default(),
            host,
            pending: Vec::with_capacity(PENDING_LIMIT),
            delivery: Delivery::default(),
            port, seats,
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
        if body.len()>MAX_JOIN_BYTES {return None;}
        let mut f = Fields(body);
        let nick = f.string()?;
        let preferred: Ip = f.bytes(4)?.try_into().ok()?;
        let version = f.number()?;
        let password = f.string()?;
        f.string()?;
        if !f.0.is_empty() {
            return None;
        }
        if self.members.len() >= usize::from(self.seats.get()) {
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
    /// A room by code learns its password when its guest is verified.
    pub fn set_password(&mut self, password: &str) { self.password = password.as_bytes().to_vec(); }
    pub fn member_count(&self)->usize { self.members.len() }

    pub fn seats(&self) -> RoomSeats { self.seats }
    pub fn occupancy(&self) -> Occupancy {
        Occupancy { members: self.member_count() as u32, capacity: u32::from(self.seats.get()) }
    }
    fn remove_peer(&mut self, id: PeerID) -> Option<Ip> {
        self.pending.retain(|(p,_)| *p != id);
        let index = self.members.iter().position(|m| m.peer == Some(id))?;
        Some(self.members.remove(index).ip)
    }

    fn roster_packet(&self)->Option<rusty_enet::Packet> {
        let fixed = 1 + 4*6 + ROOM_NAME.len() + 2 + GAME_NAME.len() + self.members[0].nick.len();
        let size = fixed + self.members.iter().map(|m| 20+m.nick.len()+m.game.len()).sum::<usize>();
        if !self.budget.fits(size) {return None;}
        let mut w=Vec::with_capacity(size);
        w.push(3);
        string(&mut w,ROOM_NAME);
        string(&mut w,b"");
        w.extend_from_slice(&u32::from(self.seats.get()).to_be_bytes());
        w.extend_from_slice(&self.port.to_be_bytes());
        string(&mut w,GAME_NAME);
        string(&mut w,&self.members[0].nick);
        w.extend_from_slice(&(self.members.len() as u32).to_be_bytes());
        for m in &self.members {
            string(&mut w,&m.nick);
            w.extend_from_slice(&m.ip);
            w.extend_from_slice(&m.game);
            w.extend_from_slice(&[0;12]);
        }
        debug_assert_eq!(size,w.len());
        self.budget.packet(&w)
    }

    fn publish_roster(&mut self, skip: Option<PeerID>) {
        let pkt=self.roster_packet();
        let mut delivered=0;
        let mut failed=0;
        for id in self.members.iter().filter_map(|m| m.peer).filter(|id| Some(*id)!=skip) {
            if pkt.as_ref().is_some_and(|p|self.host.peer_mut(id).send(0,p).is_ok()) {delivered+=1;} else {failed+=1;}
        }
        self.delivery.failures+=failed;
        self.delivery.partial+=u64::from(failed>0 && delivered>0);
    }

    fn joined(&mut self,id:PeerID,ip:Ip)->bool {
        let mut success=[2u8;5];
        success[1..].copy_from_slice(&ip);
        let admitted=self.roster_packet().zip(self.budget.packet(&success))
            .is_some_and(|(roster,reply)| {
                let peer=self.host.peer_mut(id);
                peer.send(0,&roster).and_then(|_|peer.send(0,&reply)).is_ok()
            });
        if admitted {
            self.pending.retain(|(p,_)|*p!=id);
            self.publish_roster(Some(id));
        } else {
            self.members.retain(|m|m.peer!=Some(id));
            self.delivery.failures+=1;
            self.disconnect_pending(id);
        }
        admitted
    }

    fn disconnect_pending(&mut self,id:PeerID) {
        self.pending.retain(|(p,_)|*p!=id);
        self.host.peer_mut(id).disconnect_now(0);
    }

    fn expire(&mut self,now:Instant) {
        while let Some(&(id,_))=self.pending.iter().find(|(_,at)|now>=*at) {
            self.disconnect_pending(id);
            self.delivery.expired+=1;
        }
    }
    fn route(&mut self, source: Option<PeerID>, wire: &[u8]) -> Option<bool> {
        let (from, to, broadcast) = match wire.first()? {
            5 => {
                let (r, _) = Route::read_for(self.profile,wire)?;
                (r.from.ip().octets(), r.to.ip().octets(), r.broadcast)
            }
            6 => {
                let m = Message::read(wire)?;
                (m.source, m.destination, m.broadcast)
            }
            _ => return None,
        };
        let seat = self.members.iter().position(|m| m.peer == source).map(|seat| seat as u8);
        let destination = if broadcast {
            Destination::Flagged
        } else if let Some(member) = self.members.iter().find(|m| m.ip == to) {
            if member.peer.is_none() { Destination::Host } else { Destination::Member }
        } else if to == [255; 4] {
            Destination::LimitedBroadcast
        } else if crate::model::directed_broadcast(from, to, false) {
            Destination::SubnetBroadcast
        } else {
            Destination::Other
        };
        let mut note = RouteNote { source: seat, destination, broadcast, kind: wire[0], size: wire.len(), result: "sent" };
        if !self
            .members
            .iter()
            .any(|m| m.peer == source && m.ip == from)
        {
            self.delivery.spoofed += 1;
            note.result = "spoofed";
            self.note(note);
            return None;
        }
        // A sender without the broadcast option still reaches every member when it names a
        // broadcast address: Eden flags a broadcast only for such a socket, a console's
        // radio delivers it either way (coordinator Ruling 508).
        let all = match destination {
            Destination::Flagged => true,
            Destination::SubnetBroadcast => { self.delivery.subnet_broadcast += 1; true }
            Destination::LimitedBroadcast => { self.delivery.limited_broadcast += 1; true }
            _ => false,
        };
        // An address no member holds: a guest's datagram goes to the host's game only, so
        // no other guest gets a copy it was not sent; the host's own goes nowhere. Counted
        // and logged, never a failure (operator order 2026-12-20: admit and log).
        let unknown = destination == Destination::Other;
        let mut local = unknown && source.is_some();
        if unknown { self.delivery.unknown_dst += 1; }
        let mut sent=0;
        let mut failed=0;
        let pkt=self.budget.packet(wire);
        for m in self.members.iter().filter(|m|m.peer!=source && (all || m.ip==to)) {
            if let Some(id)=m.peer {
                if pkt.as_ref().is_some_and(|p|self.host.peer_mut(id).send(0,p).is_ok()) {sent+=1;} else {failed+=1;}
            } else {local=true;}
        }
        if !all && !unknown && !local && sent==0 && failed==0 {failed=1;}
        self.delivery.failures+=failed;
        self.delivery.partial+=u64::from(failed>0 && (sent>0 || local));
        if failed > 0 || (all && !broadcast) || unknown {
            note.result = if failed > 0 { "send_failed" } else if !unknown { "sent" } else if local { "host_only" } else { "not_sent" };
            self.note(note);
        }
        // Deliver the host's own copy even if another destination refused.
        if failed>0 && !local {None} else {Some(local)}
    }
    fn note(&mut self, note: RouteNote) {
        if self.delivery.noted < NOTES {
            self.delivery.noted += 1;
            self.delivery.notes.push(note);
        }
    }
    pub fn send_room(&mut self, w: &[u8]) -> bool {
        self.route(None, w).is_some()
    }
    pub fn flush(&mut self) {
        self.host.flush()
    }
    pub fn tick(
        &mut self,
        running: impl Fn() -> bool,
        mut receive: impl FnMut(&[u8], &mut [u8]) -> Option<usize>,
        mut lost: impl FnMut(Ip),
    ) -> Result<(), S::Error> {
        self.expire(Instant::now());
        for _ in crate::closing::service_batch(&running) {
            match self.host.service()? {
                None => break,
                Some(Event::Connect {peer,..}) => {
                    let id=peer.id();
                    if self.pending.len()<PENDING_LIMIT {
                        self.pending.push((id,Instant::now()+ADMISSION_TIME));
                    } else {
                        self.delivery.rejected+=1;
                        peer.disconnect_now(0);
                    }
                }
                Some(Event::Disconnect { peer, data }) => {
                    let id = peer.id();
                    if let Some(ip) = self.remove_peer(id) {
                        self.delivery.left += 1;
                        self.delivery.left_code = data;
                        lost(ip);
                        if !running() { break; }
                        self.publish_roster(None);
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
                        1 if self.pending.iter().any(|(p,_)|*p==id) => {
                            match self.admit(id,body) {
                                Some(Ok(ip))=>{self.joined(id,ip);}
                                Some(Err(rc))=>{
                                    self.delivery.refused+=1;
                                    self.delivery.refusal=rc;
                                    let status=[rc,0,0,0,1];
                                    let len=if rc==10 {5} else {1};
                                    if self.budget.packet(&status[..len]).is_some_and(|p|self.host.peer_mut(id).send(0,&p).is_ok()) {
                                        self.host.peer_mut(id).disconnect_later(0);
                                    } else {self.delivery.failures+=1;self.disconnect_pending(id);}
                                }
                                None=>{self.delivery.rejected+=1;self.disconnect_pending(id);}
                            }
                        }
                        4 if valid_metadata(body) => {
                            if let Some(m)=self.members.iter_mut().find(|m|m.peer==Some(id)) {
                                m.game=body.to_vec();
                                self.publish_roster(None);
                            }
                        }
                        4 => {self.delivery.rejected+=1;}
                        5 | 6 if self.route(Some(id), packet.data()) == Some(true) => {
                                let mut out = [0; 15 + 0x480];
                                if let Some(w) =
                                    receive(packet.data(), &mut out).and_then(|n| out.get(..n))
                                {
                                    if !running() { break; }
                                    let _queued = self.send_room(w);
                                    #[cfg(target_os = "switch")]
                                    if _queued { crate::runtime::room_queued(w); }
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
    pub fn member_addresses(&self) -> impl Iterator<Item=S::Address> + '_ {
        self.members.iter().filter_map(|member| self.host.get_peer(member.peer?).and_then(|peer|peer.address()))
    }
    pub fn socket_mut(&mut self) -> &mut S { self.host.socket_mut() }
    pub fn service_disconnect(&mut self) { let _ = self.host.service(); }
    pub fn close(&mut self) {
        let pkt = rusty_enet::Packet::reliable(&[12u8][..]);
        for id in self.members.iter().filter_map(|m| m.peer) {
            let peer = self.host.peer_mut(id);
            let _=peer.send(0,&pkt);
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
    fn selected_capacity_controls_admission_roster_and_denominator() {
        use crate::model::{reply, Reply};
        for limit in [2, 4, 8] {
            let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
            let mut server = Server::with_seats(sock, 24872, "pw", "Host", RoomSeats::new(limit).unwrap()).unwrap();
            let check_roster = |server: &Server<UdpSocket>, count: u8| {
                let packet = server.roster_packet().unwrap();
                let Some(Reply::Roster(roster)) = reply(packet.data()) else { panic!("invalid roster") };
                assert_eq!(roster, server.occupancy());
                assert_eq!(roster.to_string(), format!("{count}/{limit}"));
            };
            check_roster(&server, 1);
            for index in 0..limit-1 {
                let request = join_request(&format!("Guest{index}"), "pw");
                assert!(server.admit(PeerID(usize::from(index)), &request[1..]).unwrap().is_ok());
            }
            check_roster(&server, limit);
            let replacement = join_request("NextGuest", "pw");
            let peer = PeerID(usize::from(limit-1));
            assert_eq!(server.admit(peer, &replacement[1..]), Some(Err(13)));
            assert!(server.remove_peer(PeerID(0)).is_some());
            check_roster(&server, limit-1);
            assert!(server.admit(peer, &replacement[1..]).unwrap().is_ok());
            check_roster(&server, limit);
        }
    }

    #[test]
    fn failed_success_send_releases_member_and_pending_slot() {
        let mut s=Server::new(UdpSocket::bind("127.0.0.1:0").unwrap(),24872,"pw","Host").unwrap();
        let peer=PeerID(0);
        s.pending.push((peer,Instant::now()+ADMISSION_TIME));
        let ip=s.admit(peer,&join_request("Guest","pw")[1..]).unwrap().unwrap();
        // No connected transport peer can accept either reliable packet.
        assert!(!s.joined(peer,ip));
        assert_eq!(s.member_count(),1);
        assert!(s.pending.is_empty());
        assert_eq!(s.delivery.failures,1);
    }

    #[test]
    fn metadata_bounds_apply_before_copy_and_deadlines_release_peers() {
        fn fields(name:usize,version:usize)->Vec<u8> {
            let mut b=Vec::new();string(&mut b,&vec![b'x';name]);b.extend_from_slice(&[0;8]);
            string(&mut b,&vec![b'1';version]);b
        }
        assert!(valid_metadata(&fields(MAX_GAME_NAME,MAX_VERSION)));
        assert!(!valid_metadata(&fields(MAX_GAME_NAME+1,1)));
        assert!(!valid_metadata(&fields(1,MAX_VERSION+1)));
        let mut s=Server::new(UdpSocket::bind("127.0.0.1:0").unwrap(),24872,"pw","Host").unwrap();
        let now=Instant::now();
        s.pending.push((PeerID(0),now));
        s.pending.push((PeerID(1),now+ADMISSION_TIME));
        s.expire(now);
        assert_eq!(s.pending.len(),1);
        assert_eq!(s.delivery.expired,1);
    }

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
        assert_eq!(server.delivery.spoofed, 2);
    }

    fn message(source: Ip, destination: Ip, broadcast: bool) -> [u8; 15] {
        let mut wire = [0u8; 15];
        wire[0] = 6;
        wire[2..6].copy_from_slice(&source);
        wire[6..10].copy_from_slice(&destination);
        wire[10] = u8::from(broadcast);
        wire
    }

    #[test]
    fn a_datagram_for_a_broadcast_address_or_for_no_member_is_delivered_and_counted_by_class() {
        let mut server = Server::new(UdpSocket::bind("127.0.0.1:0").unwrap(), 24872, "pw", "Host").unwrap();
        let guest = PeerID(0);
        let own = [192, 168, 1, 2];
        assert_eq!(server.admit(guest, &join_request("Guest", "pw")[1..]), Some(Ok(own)));
        // To the host, and flagged broadcast: routed as before, nothing noted.
        assert_eq!(server.route(Some(guest), &message(own, HOST_IP, false)), Some(true));
        assert_eq!(server.route(Some(guest), &message(own, [0; 4], true)), Some(true));
        assert!(server.delivery.notes.is_empty());
        // The subnet's broadcast address and 255.255.255.255 without the flag reach the host too.
        assert_eq!(server.route(Some(guest), &message(own, [192, 168, 1, 255], false)), Some(true));
        assert_eq!(server.route(Some(guest), &message(own, [255; 4], false)), Some(true));
        assert_eq!((server.delivery.subnet_broadcast, server.delivery.limited_broadcast), (1, 1));
        // An address no member holds: the host's game gets the guest's datagram.
        assert_eq!(server.route(Some(guest), &message(own, [192, 168, 1, 9], false)), Some(true));
        assert_eq!(server.route(Some(guest), &message(own, [10, 0, 0, 7], false)), Some(true));
        assert_eq!(server.delivery.unknown_dst, 2);
        // The host's own datagram for no member is not a failed send: the room stays.
        assert!(server.send_room(&message(HOST_IP, [192, 168, 1, 9], false)));
        assert_eq!((server.delivery.unknown_dst, server.delivery.failures), (3, 0));
        // A sender address that is not the member's own is still refused.
        assert_eq!(server.route(Some(guest), &message(HOST_IP, HOST_IP, false)), None);
        assert_eq!(server.route(Some(PeerID(1)), &message(own, HOST_IP, false)), None);
        assert_eq!(server.delivery.spoofed, 2);
        // A real transport failure is still one: this guest has no connected peer.
        assert!(!server.send_room(&message(HOST_IP, own, false)));
        assert_eq!(server.delivery.failures, 1);
        let lines: Vec<String> = server.delivery.notes.iter().map(RouteNote::line).collect();
        assert_eq!(lines, [
            "room route src=guest dst=subnet_broadcast bcast=0 kind=6 size=15 result=sent",
            "room route src=guest dst=limited_broadcast bcast=0 kind=6 size=15 result=sent",
            "room route src=guest dst=other bcast=0 kind=6 size=15 result=host_only",
            "room route src=guest dst=other bcast=0 kind=6 size=15 result=host_only",
            "room route src=host dst=other bcast=0 kind=6 size=15 result=not_sent",
            "room route src=guest dst=host bcast=0 kind=6 size=15 result=spoofed",
            "room route src=unseated dst=host bcast=0 kind=6 size=15 result=spoofed",
            "room route src=host dst=member bcast=0 kind=6 size=15 result=send_failed",
        ]);
        // Only the first eight of a room are described; the counts go on.
        assert!(server.send_room(&message(HOST_IP, [192, 168, 1, 9], false)));
        assert_eq!((server.delivery.notes.len(), server.delivery.unknown_dst), (NOTES, 4));
        // The host alone: its unflagged broadcast has no recipient and is no failure.
        let mut alone = Server::new(UdpSocket::bind("127.0.0.1:0").unwrap(), 24873, "pw", "Host").unwrap();
        assert!(alone.send_room(&message(HOST_IP, [192, 168, 1, 255], false)));
        assert_eq!((alone.delivery.subnet_broadcast, alone.delivery.failures), (1, 0));
    }
}
