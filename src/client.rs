//! One outgoing room session; only the worker services the host.
use crate::model::{self, Reply};
use rusty_enet::{Event, Host, HostSettings, Socket};
use std::{net::Ipv4Addr, time::{Duration, Instant}};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State { Connecting, Admitting, Joined(Ipv4Addr), End(&'static str) }
impl State {
    fn deadline(self) -> Self { match self { Self::Connecting => Self::End("unreachable"), Self::Admitting => Self::End("admission_timeout"), other => other } }
}
pub struct Client<S: Socket> { pub profile: crate::proxy::Profile, pub budget:crate::reliable::Budget, host: Host<S>, pub state: State, pub roster: model::Occupancy, /** The transport's code when the host disconnected this guest. */ pub end_code: Option<u32>, since: Instant, join: Option<Join> }

/// What answers a room by code's challenge: the proof for that challenge over the join
/// request's covered bytes, or None when the guest holds no seat.
pub type Prove = Box<dyn FnOnce(&[u8; model::CHALLENGE], &[u8]) -> Option<[u8; model::PROOF]>>;

/// The join request a guest still has to send.
enum Join {
    /// A room with a shared password: sent as soon as the transport connects.
    Password(Vec<u8>),
    /// A room by code: built when the host's challenge arrives.
    Proof(String, Prove),
    Confirm(model::Membership),
}
impl<S: Socket> Client<S> {
    pub fn new(sock: S, addr: S::Address, nick: &str, password: &str) -> Result<Self,&'static str> {
        Self::open(sock, addr, Join::Password(model::join_request(nick,password)))
    }
    /// Joins a room by code: the host challenges the connection and `prove` answers.
    pub fn by_code(sock: S, addr: S::Address, nick: &str, prove: Prove) -> Result<Self,&'static str> {
        Self::open(sock, addr, Join::Proof(nick.into(), prove))
    }
    fn open(sock: S, addr: S::Address, join: Join) -> Result<Self,&'static str> {
        let since=Instant::now();
        let mut host=Host::new(sock, HostSettings {peer_limit:1,channel_limit:1,time:Box::new(move || since.elapsed()),..Default::default()}).map_err(|_| "transport_init")?;
        host.connect(addr,1,0).map_err(|_| "transport_connect")?;
        Ok(Self {profile:Default::default(),budget:Default::default(),host,state:State::Connecting,roster:model::Occupancy { members:0, capacity:u32::from(model::RoomSeats::MAX.get()) },end_code:None,since,join:Some(join)})
    }
    pub fn tick(&mut self) { self.tick_control(|_,_|None); }
    /// The worker consumes payloads only after fake-IP assignment, on reliable room channel 0.
    pub fn tick_control(&mut self, mut on_ldn:impl FnMut(&[u8], &mut [u8])->Option<usize>) {
        self.tick_room(|| true, |w,out| if w[0]==6 {on_ldn(w,out)}else{None});
    }
    pub fn send_room(&mut self, wire:&[u8]) -> bool {
        if !matches!(self.state,State::Joined(_)) || !matches!(wire.first(),Some(5|6)){return false;}
        let Some(packet)=self.budget.packet(wire) else{return false;};
        self.host.peers_mut().next().is_some_and(|peer|peer.send(0,&packet).is_ok())
    }
    pub fn tick_room(&mut self, running: impl Fn() -> bool, mut on_room:impl FnMut(&[u8], &mut [u8])->Option<usize>) {
        // A bounded batch leaves command consumption responsive even with busy room traffic.
        for _ in crate::closing::service_batch(&running) {
            match self.host.service() {
                // A room by code: the transport is up, and the host's challenge has the same
                // time to arrive that the connection had.
                Ok(Some(Event::Connect {..})) if self.state==State::Connecting && matches!(self.join,Some(Join::Proof(..))) => self.since=Instant::now(),
                Ok(Some(Event::Connect {peer,..})) if self.state==State::Connecting => {
                    let Some(Join::Password(join))=self.join.take() else {self.state=State::End("protocol_error");break};
                    let (Some(join),Some(game))=(self.budget.packet(&join),self.budget.packet(&model::game_info())) else {self.state=State::End("send_budget");break;};
                    if peer.send(0,&join).and_then(|_| peer.send(0,&game)).is_err() { self.state=State::End("send_failed");break; }
                    self.state=State::Admitting;self.since=Instant::now();
                }
                Ok(Some(Event::Receive{channel_id:0,packet,peer})) if self.state==State::Connecting && packet.data().first()==Some(&model::CHALLENGE_MESSAGE) => {
                    // One challenge per connection: a second one finds no proof to give.
                    let join=<&[u8;model::CHALLENGE]>::try_from(&packet.data()[1..]).ok().zip(self.join.take()).and_then(|(challenge,join)| match join {
                        Join::Proof(nick,prove)=>{
                            let request = model::proved_join(&nick,|covered| prove(challenge,covered))?;
                            self.join = Some(Join::Confirm(model::Membership::new(nick)));
                            Some(request)
                        }
                        _=>None,
                    });
                    let Some(join)=join else {self.state=State::End("protocol_error");break};
                    let (Some(join),Some(game))=(self.budget.packet(&join),self.budget.packet(&model::game_info())) else {self.state=State::End("send_budget");break;};
                    if peer.send(0,&join).and_then(|_| peer.send(0,&game)).is_err() { self.state=State::End("send_failed");break; }
                    self.state=State::Admitting;self.since=Instant::now();
                }
                Ok(Some(Event::Receive{channel_id:0,packet,peer})) if matches!(self.state,State::Joined(_)) && matches!(packet.data().first(),Some(5|6)) => {
                    let mut response=[0u8;15+0x480];
                    if let Some(n)=on_room(packet.data(),&mut response) {
                        if !running() { break; }
                        let Some(bytes)=response.get(..n) else { self.state=State::End("protocol_error");break; };
                        let Some(packet)=self.budget.packet(bytes) else{self.state=State::End("send_budget");break;};
                        if peer.send(0,&packet).is_err(){self.state=State::End("send_failed");break;}
                        #[cfg(target_os = "switch")]
                        crate::runtime::room_queued(bytes);
                    }
                }
                Ok(Some(Event::Receive{channel_id:0,packet,..})) => {
                    let result = match &mut self.join {
                        Some(Join::Confirm(waiting)) => waiting.observe(packet.data(), &mut self.roster),
                        _ => model::reply(packet.data()),
                    };
                    match result {
                        Some(Reply::Roster(roster)) => self.roster = roster,
                        Some(Reply::Joined(ip)) if self.state == State::Admitting => {
                            self.join = None;
                            self.state = State::Joined(ip);
                            break;
                        }
                        Some(Reply::End(msg)) => { self.state = State::End(msg); break; }
                        Some(Reply::Other) => (),
                        _ => { self.state = State::End("protocol_error"); break; }
                    }
                }
                Ok(Some(Event::Disconnect{data,..}))=>{self.end_code=Some(data);self.state=State::End(if self.state==State::Connecting {"unreachable"}else{"disconnected"});break},
                Err(_)=>{self.state=State::End("socket_error");break}, Ok(None)=>break, Ok(Some(_))=>(),
            }
        }
        if self.since.elapsed()>=Duration::from_secs(5) {self.state=self.state.deadline();}
    }
    pub fn socket_mut(&mut self) -> &mut S { self.host.socket_mut() }
    pub fn start_disconnect(&mut self) {
        for peer in self.host.connected_peers_mut() { peer.disconnect(0); }
        self.host.flush();
    }
    pub fn service_disconnect(&mut self) { let _ = self.host.service(); }
    pub fn flush_room(&mut self) { self.host.flush(); }
    pub fn leave(&mut self) { for p in self.host.peers_mut() {p.disconnect_now(0);} self.host.flush(); }
}
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn admission_outcomes() {
        assert_eq!(model::reply(&[11]), Some(Reply::End("wrong_password"))); assert_eq!(State::Connecting.deadline(),State::End("unreachable"));
        assert_eq!(State::Admitting.deadline(),State::End("admission_timeout")); let joined=State::Joined(Ipv4Addr::LOCALHOST);assert_eq!(joined.deadline(),joined);
    }
}
