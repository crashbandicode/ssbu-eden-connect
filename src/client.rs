//! One outgoing room session; only the worker services the host.
mod return_socket;
pub(crate) use return_socket::{ClientSocket, Leg};
use crate::model::{self, Reply};
use rusty_enet::{Event, Host, HostSettings, Socket};
use std::{net::Ipv4Addr, time::{Duration, Instant}};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum State { Connecting, Admitting, Joined(Ipv4Addr), End(&'static str) }
impl State {
    fn deadline(self) -> Self { match self { Self::Connecting => Self::End("unreachable"), Self::Admitting => Self::End("admission_timeout"), other => other } }
}
pub struct Client<S: Socket> { pub profile: crate::proxy::Profile, pub budget:crate::reliable::Budget, host: Host<ClientSocket<S>>, pub state: State, pub roster: model::Occupancy, /** The transport's code when the host disconnected this guest. */ pub end_code: Option<u32>, since: Instant, join: Option<Join>, /** A room by code: this guest's links to the other guests. */ pub links: Option<Box<dyn Links>>, /** Member control held until Joined, and what the channels dropped. */ pub order: Box<ControlOrder>, /** 0.3.2 admission (Ruling 1333 C): a room connection in a carrier's tunnel asks this before a room packet of this length goes to ENet; false drops it as a lost datagram. None: nothing is asked. */ pub game_gate: Option<GameGate> }

/// `Client::game_gate`: asked with a room packet's length.
pub type GameGate = Box<dyn FnMut(usize) -> bool + Send>;

/// Ruling 1333 C: whether the room packet `message` (kind 5, the game's own datagrams, which it
/// repeats itself) may go to ENet. Anything else is never asked: control, pair frames, and the
/// Local Wireless messages (kind 6: Connect, Sync, Disconnect, Destroy), which are sent once.
/// As Eden, which asks for its proxy packets only.
fn game_admits(gate:&mut Option<GameGate>, message:&[u8]) -> bool {
    message.first()!=Some(&5) || gate.as_mut().is_none_or(|gate| gate(message.len()))
}

/// The order of member control against admission (Ruling 732). ENet orders each channel
/// alone, so the host's first control on `model::CONTROL_CHANNEL` can overtake this guest's
/// Joined on channel 0: such packets wait here, in arrival order, and are handed to the
/// links once Joined, before anything read after them. Never read before Joined; gone with
/// the client when admission fails or the connection closes.
#[derive(Default)]
pub struct ControlOrder {
    early: std::collections::VecDeque<Box<[u8]>>,
    /// Early control over `model::early_control_packets` or `model::CONTROL_PACKET_MAX`;
    /// each ends its visit (`control_gap`).
    pub overflow: u32,
    /// Packets on the wrong channel: member control on channel 0 outside admission, or
    /// anything but member control on the control channel.
    pub misplaced: u32,
    /// A standby transport whose candidate already took the room (Ruling 758): the
    /// admission frames it sent on channel 0 before this member was promoted, in order,
    /// read once it is (`Client::promote`).
    standing: Vec<Box<[u8]>>,
}

/// The most admission frames a standby transport holds for its promotion: the challenge
/// and the two of the greeting.
const STANDING_HELD: usize = 3;

impl ControlOrder {
    /// Holds one control packet that came before Joined. False, counted, for one over
    /// the cap or the size: the visit then ends, since its control would have a gap.
    fn hold(&mut self, packet: &[u8], capacity: u8) -> bool {
        let limit = model::RoomSeats::new(capacity).map_or(0, model::early_control_packets);
        if self.early.len() >= limit || packet.len() > model::CONTROL_PACKET_MAX {
            self.overflow += 1;
            self.early = Default::default();
            return false;
        }
        self.early.push_back(packet.into());
        true
    }
    /// What a standby transport heard from a candidate that already took the room: its
    /// admission on channel 0 is held for the promotion, its member control for Joined.
    /// False, counted, for more than either holds.
    fn stand(&mut self, channel: u8, packet: &[u8], capacity: u8) -> bool {
        match channel {
            0 if self.standing.len() < STANDING_HELD && packet.len() <= model::CONTROL_PACKET_MAX => { self.standing.push(packet.into()); true }
            0 => { self.overflow += 1; self.standing = Vec::new(); false }
            model::CONTROL_CHANNEL => self.hold(packet, capacity),
            _ => { self.misplaced += 1; true }
        }
    }
    /// How many control packets wait for Joined.
    pub fn held(&self) -> usize { self.early.len() }
}

/// What answers a room by code's challenge: the proof for that challenge over the join
/// request's covered bytes, or None when the guest holds no seat.
pub type Prove = Box<dyn FnOnce(&[u8; model::CHALLENGE], &[u8]) -> Option<[u8; model::PROOF]>>;

/// A guest's links to the other guests of a room by code. The host forwards what two guests
/// send each other over their link without reading it, and a link that proved a route of
/// its own carries their packets past the host. Room worker only, like the client that
/// holds them. `send` queues one message for the host on the reliable room channel.
pub trait Links {
    /// Capacity from the authenticated grant. Kept across a return with the member links.
    fn capacity(&self) -> u8;
    /// A frame of the host's sealed control channel to this guest, which has the room
    /// address `own`. An error ends the visit with that reason.
    fn control(&mut self, own: Ipv4Addr, frame: &[u8], send: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), &'static str>;
    /// What the host forwarded from another guest: that guest's identity and its frame.
    /// The room packet the frame carried, if it carried one.
    fn relayed(&mut self, body: &[u8], send: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]>;
    /// Leave a proxy datagram in the worker's FIFO while its pair changes terms.
    fn holds(&self, _route: crate::proxy::Route) -> bool { false }
    /// A room packet this guest sends. None when no link takes it; otherwise whether it
    /// was sent. `room(count, len)`: whether the host's reliable queue keeps room for
    /// `count` more packets of `len` bytes within half of its budget (Ruling 1005 B).
    fn route(&mut self, wire: &[u8], room: &dyn Fn(usize, usize) -> bool, send: &mut dyn FnMut(&[u8]) -> bool) -> Option<bool>;
    /// Once per worker pass.
    fn service(&mut self, send: &mut dyn FnMut(&[u8]) -> bool);
    /// Transit traffic only. No reliable room queue or game-thread callback.
    fn forward_transit(&mut self) {}
    /// Only after the worker has served admission, gameplay and Leave.
    fn recover(&mut self, _send: &mut dyn FnMut(&[u8]) -> bool) {}
    /// The next room packet that reached this guest straight from another on this pass.
    fn direct(&mut self, send: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]>;
    /// A room that was handed over: once its new host's roster came, this guest's sealed
    /// note for that host, which says that it follows it. Once.
    fn returned(&mut self) -> Option<Box<[u8]>> { None }
    /// A room whose creator handed it over: what that made of this guest, once.
    fn moved(&mut self) -> Option<Moved> { None }
    /// When the room's creator told this guest that it hands the room over, on the
    /// worker's clock.
    fn began(&self) -> Option<u64> { None }
    /// Remained on this connection after verified retirement.
    fn kept(&self) -> bool { false }
    /// Local installation failed before a new server took ownership.
    fn keep_room(&mut self) -> bool { false }
    /// For this guest's status line. Some(false) while its room's creator hands the room
    /// over; Some(true) for a moment once this guest follows the room's new host.
    fn handing(&mut self) -> Option<bool> { None }
    /// For this guest's status line: how many players it relays for (0 or 2).
    fn relaying(&self) -> u8 { 0 }
    /// 0.3.2 volunteering: an outside route's datagram on this member's forwarder (`forward`
    /// gets it and whether the pass has a place left; it says whether one went out). None
    /// while this guest has no live member forwarder.
    #[cfg(any(test, target_os = "switch"))]
    fn outside(&mut self, _forward: &mut dyn FnMut(&mut eden_mainline_adapter::secure::relay::RelayForwarder, bool) -> bool) -> Option<bool> { None }
    /// Ruling 1292: a room grant for a blocked pair was installed since the last read.
    fn take_reclaim(&mut self, _now: u64) -> bool { false }
    /// co11/R5: the creator's tuple once this guest's pair with the creator completed a direct
    /// cutover, once per cutover: the room connection proves it (its tunnel's `cut_over`).
    fn take_creator_direct(&mut self) -> Option<std::net::SocketAddrV4> { None }
    /// §12: what this seat last knew for its resume: room id, the grant's coordinator
    /// generation, the roster generation, and the creator's volunteer lanes.
    #[cfg(any(test, target_os = "switch"))]
    fn seat_context(&self) -> Option<([u8; 16], u64, u64, eden_mainline_adapter::secure::member_control::ResumeLanes)> { None }
    /// §12: the other members' proved tuples, each a member lane a held seat may resume through.
    fn resume_members(&self) -> Vec<std::net::SocketAddrV4> { Vec::new() }
    /// A guest that took its room over and has installed it: its sealed note for the
    /// creator, on the channel it still has to it. Whether the host's queue took it; once.
    fn report(&mut self, _send: &mut dyn FnMut(&[u8]) -> bool) -> bool { false }
    /// After `report`: the invitations to the members that stay, for the new room to repeat.
    #[cfg(any(test, target_os = "switch"))]
    fn invited(&mut self) -> Vec<crate::p2p::pairs::Invitation> { Vec::new() }
    /// While this guest stages a hand-over with members that follow: the proved endpoints
    /// its standby host hears (stage 3b).
    fn staging(&self) -> Option<Vec<std::net::SocketAddrV4>> { None }
    /// The standby queue its room socket's gate now holds for this guest, or none: its
    /// standby host is made on it, or dropped (stage 3b).
    #[cfg(any(test, target_os = "switch"))]
    fn stand_by(&mut self, _queue: Option<&crate::p2p::gate::Standby>) {}
    /// Once per worker pass while this guest has a standby host: the replacement
    /// carrier's frames both ways (stage 3b).
    fn standby_turn(&mut self) {}
    /// A hand-over that committed: this guest's standby host, for its promotion in place
    /// to the room connection (Ruling 758), for the caller that knows its type. Once.
    fn standby_host(&mut self) -> Option<Box<dyn std::any::Any>> { None }
    /// This guest leaves gracefully: from here `control` reads only the host's exchange of
    /// this guest's vote, and nothing else of the room is read or sent. Whether a vote may
    /// still be asked of it.
    fn leave(&mut self) -> bool { false }
    /// A guest that leaves: its vote is sealed and handed to the host's queue. Offers the
    /// queue what is left of it first.
    fn voted(&mut self, _send: &mut dyn FnMut(&[u8]) -> bool) -> bool { false }
}

/// How a graceful leave's wait for this guest's vote ended (Ruling 754 step 4).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub struct Lingered {
    /// "none" (no vote owed, nothing sent), "delivered", "host_gone", "scene", "deadline".
    pub end: &'static str,
    pub ms: u64,
    /// What this guest sent on its connection meanwhile: the notice and its vote only.
    pub frames: u32,
    pub bytes: u32,
}

/// What a hand-over of its room made of a guest.
#[cfg_attr(not(target_os = "switch"), allow(dead_code))]
pub enum Moved {
    /// Another member took the room: where that member is reached.
    Follows(std::net::SocketAddrV4),
    /// This guest took it: what its room is restored from, for the caller that knows it.
    Took(Box<dyn std::any::Any>),
    /// Neither, and why: for the log.
    Lost(&'static str),
}

/// Queues one message for the host on its reliable channel: member control on
/// `model::CONTROL_CHANNEL`, everything else on the room data channel 0.
fn queue<S: Socket>(budget:&crate::reliable::Budget, peer:&mut rusty_enet::Peer<S>, message:&[u8]) -> bool {
    budget.packet(message).is_some_and(|packet| peer.send(model::channel_of(message),&packet).is_ok())
}

/// Queues a link's message for the host and notes one that was not taken. A guest's own
/// sealed word to the host is not room traffic: the links keep it and offer it again when
/// the queue has room, so only another message's failure is noted.
fn offer<S: Socket>(budget:&crate::reliable::Budget, peer:&mut rusty_enet::Peer<S>, message:&[u8], unsent:&mut bool) -> bool {
    if message.first()==Some(&model::CONTROL_MESSAGE) {return budget.fits(message.len()) && queue(budget,peer,message);}
    let sent=queue(budget,peer,message);
    *unsent|=!sent;
    sent
}

/// The room's side of a packet: what it answers into the buffer, if anything.
type OnRoom<'a> = dyn FnMut(&[u8],&mut [u8])->Option<usize> + 'a;

/// A room packet that reached this guest over a link. The room takes it as it takes one the
/// host sent, and its answer goes to the host. False when the room is closing. The answer's
/// buffer stays out of the caller's frame.
#[inline(never)]
fn hand_on<S: Socket>(budget:&crate::reliable::Budget, peer:&mut rusty_enet::Peer<S>, gate:&mut Option<GameGate>, wire:&[u8], running:&dyn Fn()->bool, on_room:&mut OnRoom<'_>) -> Result<bool,&'static str> {
    let mut response=[0u8;15+0x480];
    let Some(n)=on_room(wire,&mut response) else {return Ok(true)};
    if !running() {return Ok(false);}
    let bytes=response.get(..n).ok_or("protocol_error")?;
    // Ruling 1333 C: over a tunnel without game room, dropped as a lost datagram.
    if !game_admits(gate,bytes) {return Ok(true);}
    let packet=budget.packet(bytes).ok_or("send_budget")?;
    peer.send(0,&packet).map_err(|_| "send_failed")?;
    #[cfg(target_os = "switch")]
    crate::runtime::room_queued(bytes);
    Ok(true)
}

/// What one frame of a returning member's admission made of its visit.
enum Returned { Wait, Admitting, End(&'static str) }

/// One frame a returning member heard before its Join went. The new host challenges the
/// connection like any other and tells this member the roster and the map on their sealed
/// channel. Once the links have both, they have the member's note: that goes first, then
/// the Join for the address the member had. The host takes the Join only from a connection
/// whose note it could open. Its own frame, never the worker's.
#[inline(never)]
fn returning_frame<S: Socket>(join: &mut Option<Join>, links: &mut Option<Box<dyn Links>>, budget: &crate::reliable::Budget, order: &mut ControlOrder, peer: &mut rusty_enet::Peer<S>, channel: u8, data: &[u8]) -> Returned {
    let (Some(Join::Return(nick,own,challenged)),Some(links))=(join.as_mut(),links.as_deref_mut()) else {return Returned::End("protocol_error")};
    let mut unsent=false;
    // All of it admission, on channel 0 in order; migration control that came early on
    // the control channel waits for Joined.
    match (channel,data.split_first()) {
        (0,Some((&model::CHALLENGE_MESSAGE,_))) => *challenged=true,
        (0,Some((&model::CONTROL_MESSAGE,body))) => if let Err(reason)=links.control(*own,body,&mut |message| {
            // The voter key emitted after the address map is part of the return.
            // The pending host accepts key, note and Join on channel 0, in order.
            let sent = message.first() == Some(&model::CONTROL_MESSAGE)
                && budget.packet(message).is_some_and(|packet| peer.send(0, &packet).is_ok());
            unsent |= !sent;
            sent
        }) {return Returned::End(reason)},
        (model::CONTROL_CHANNEL,Some((&model::CONTROL_MESSAGE,_))) => return if order.hold(data, links.capacity()) {Returned::Wait} else {Returned::End("control_gap")},
        // A late frame of a standby transport that was promoted is one of these too.
        (model::CONTROL_CHANNEL,_) => {order.misplaced+=1;return Returned::Wait}
        _ => return Returned::Wait,
    }
    if unsent {return Returned::End("send_failed")}
    let Some(note)=challenged.then(|| links.returned()).flatten() else {return Returned::Wait};
    let sealed=[&[model::CONTROL_MESSAGE][..],&note[..]].concat();
    let (Some(sealed),Some(request),Some(game))=(budget.packet(&sealed),budget.packet(&model::returning_join(nick,*own)),budget.packet(&model::game_info())) else {return Returned::End("send_budget")};
    if peer.send(0,&sealed).and_then(|_| peer.send(0,&request)).and_then(|_| peer.send(0,&game)).is_err() {return Returned::End("send_failed")}
    *join=Some(Join::Confirm(model::Membership::new(std::mem::take(nick)), Some(*own)));
    Returned::Admitting
}

/// The join request a guest still has to send.
enum Join {
    /// A room with a shared password: sent as soon as the transport connects.
    Password(Vec<u8>),
    /// A room by code: built when the host's challenge arrives.
    Proof(String, Prove, Option<Box<[u8]>>),
    Confirm(model::Membership, Option<Ipv4Addr>),
    /// A room that was handed over, joined again by a member of it: the nickname, the
    /// room address it had, and whether the host's challenge has come. The new host speaks
    /// first on the sealed channel; the member's links answer with its note, and the Join
    /// goes after the note.
    Return(String, Ipv4Addr, bool),
    /// A standby transport to a hand-over's candidate (stage 3b): the connection is the
    /// whole join. The candidate's standby server is reached only through its socket's
    /// standby gate, which passes only the proved endpoints of its legs' peers; it admits
    /// nobody into the room and gives no seat.
    Standby,
}

/// The channel of the replacement carrier's frames on a standby transport (stage 3b),
/// reliable and in order. A standby transport has the room's channels from its setup, so
/// that it can be promoted in place to the room connection (Ruling 758); its frames go on
/// the control channel and never start like member control. Room admission stays on
/// channel 0, so a late standby frame is never read as admission or room traffic: once
/// promoted, both ends count it as misplaced and drop it.
pub const STANDBY_CHANNEL: u8 = model::CONTROL_CHANNEL;
/// A standby transport has the room's channels.
pub const STANDBY_CHANNELS: usize = model::ROOM_CHANNELS;
/// The most events a standby transport services on one pass: as many as its queue holds.
pub const STANDBY_PASS: usize = 16;
impl<S: Socket> Client<S> {
    pub fn new(sock: S, addr: S::Address, nick: &str, password: &str) -> Result<Self,&'static str> {
        Self::open(sock, addr, Join::Password(model::join_request(nick,password)))
    }
    /// Joins a room by code: the host challenges the connection and `prove` answers.
    pub fn by_code(sock: S, addr: S::Address, nick: &str, prove: Prove) -> Result<Self,&'static str> {
        Self::by_code_with_report(sock, addr, nick, prove, None)
    }

    /// §12 (coordinator, 0.3.2): every guest of a room by code, a direct one too, offers the
    /// tunnel's datagram size (1,024 B, not ENet's stock 1,392 B) before CONNECT. ENet's size is
    /// fixed at connect, and the seat's room connection may move onto a lane at any time, where a
    /// larger datagram would never seal. Match traffic's largest datagram (810 B) fits; a room by
    /// address keeps the stock size.
    pub fn by_code_with_report(sock: S, addr: S::Address, nick: &str, prove: Prove, report: Option<Box<[u8]>>) -> Result<Self,&'static str> {
        Self::open_sized(sock, addr, Join::Proof(nick.into(), prove, report), Some(model::ADMISSION_MTU))
    }
    /// 0.3.2 admission: a join whose room connection runs through a carrying member. ENet offers
    /// the tunnel's datagram size before CONNECT; the creator's other peers keep the stock size.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub fn by_code_tunneled(sock: S, addr: S::Address, nick: &str, prove: Prove, report: Option<Box<[u8]>>) -> Result<Self,&'static str> {
        Self::open_sized(sock, addr, Join::Proof(nick.into(), prove, report), Some(model::ADMISSION_MTU))
    }
    /// Returns to a room whose creator handed it over to the member at `addr`. `own` is the
    /// room address this guest keeps. The caller gives the client this guest's links, whose
    /// channel is the one to that member, before the first tick.
    #[allow(dead_code)]
    pub fn returning(sock: S, addr: S::Address, nick: &str, own: Ipv4Addr) -> Result<Self,&'static str> {
        Self::open(sock, addr, Join::Return(nick.into(), own, false))
    }
    /// A transport change within the same admission, never a second LDN visit.
    pub(crate) fn returning_address(&self) -> Option<Ipv4Addr> {
        match &self.join {
            Some(Join::Return(_, own, _) | Join::Confirm(_, Some(own))) => Some(*own),
            _ => None,
        }
    }
    /// A standby transport to a hand-over's candidate at `addr` (stage 3b), on a socket that
    /// reads only what its room transport's gate left for it, sized for the grant's `seats`.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn standby_for(sock: S, addr: S::Address, seats: model::RoomSeats) -> Result<Self,&'static str> {
        let mut client = Self::open(sock, addr, Join::Standby)?;
        client.roster.capacity = u32::from(seats.get());
        Ok(client)
    }
    /// A standby transport's pass (stage 3b): each frame its peer sent on the standby
    /// channel goes to `heard`. Connected, it is `Admitting` and never more; a disconnect
    /// ends it. A candidate that already took the room speaks to it as to a returning
    /// member: that admission is held for `promote`, and member control for Joined.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub fn tick_standby(&mut self, heard: &mut dyn FnMut(&[u8])) {
        if !matches!(self.join, Some(Join::Standby)) { return; }
        for _ in 0..STANDBY_PASS {
            match self.host.service() {
                Ok(Some(Event::Connect {..})) if self.state==State::Connecting => self.state=State::Admitting,
                Ok(Some(Event::Receive {channel_id,packet,..})) if self.state==State::Admitting && (channel_id!=STANDBY_CHANNEL || packet.data().first()==Some(&model::CONTROL_MESSAGE)) => {
                    if !self.order.stand(channel_id, packet.data(), self.roster.capacity as u8) { self.state=State::End("control_gap"); break }
                }
                Ok(Some(Event::Receive {channel_id:STANDBY_CHANNEL,packet,..})) if self.state==State::Admitting => heard(packet.data()),
                Ok(Some(Event::Disconnect {..})) | Err(_) => { self.state=State::End("disconnected"); break }
                Ok(Some(_)) => {}
                Ok(None) => break,
            }
        }
    }
    /// One frame on a connected standby transport (stage 3b). Whether its queue took it.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub fn send_standby(&mut self, frame: &[u8]) -> bool {
        if !matches!(self.join, Some(Join::Standby)) || self.state!=State::Admitting { return false; }
        let Some(packet)=self.budget.packet(frame) else { return false };
        self.host.peers_mut().next().is_some_and(|peer| peer.send(STANDBY_CHANNEL,&packet).is_ok())
    }
    /// A standby transport promoted in place to the room connection (Ruling 758): the
    /// candidate at `to` took the room, and this member returns to it as `nick` under the
    /// room address `own` it keeps, over the connection it already has. Nothing new
    /// connects: the new host's challenge, or what of its admission already came, is read
    /// as a returning member's. The caller gives the client this guest's links before the
    /// next tick. False, and nothing changed, unless this is a connected standby transport
    /// to `to`. A follower no longer promotes (C15): it returns over a new connection
    /// (`returning`). This stays for the host's tests of a standing connection that answers.
    #[cfg(test)]
    pub fn promote(&mut self, to: S::Address, nick: &str, own: Ipv4Addr) -> bool where S::Address: PartialEq {
        if !matches!(self.join, Some(Join::Standby)) || self.state!=State::Admitting { return false; }
        if !self.host.peers_mut().next().is_some_and(|peer| peer.connected() && peer.address().as_ref()==Some(&to)) { return false; }
        self.join=Some(Join::Return(nick.into(), own, false));
        self.state=State::Connecting;
        self.since=Instant::now();
        true
    }
    /// A promoted member's admission frames that its standby transport held, in the order
    /// they came, before anything read since. Its own frame, never the worker's.
    #[inline(never)]
    fn standing_admission(&mut self) {
        let standing=std::mem::take(&mut self.order.standing);
        let Some(peer)=self.host.peers_mut().next() else {return};
        for frame in standing {
            match returning_frame(&mut self.join, &mut self.links, &self.budget, &mut self.order, peer, 0, &frame) {
                Returned::Wait => (),
                Returned::Admitting => { self.state=State::Admitting; self.since=Instant::now(); return }
                Returned::End(reason) => { self.state=State::End(reason); return }
            }
        }
    }
    fn open(sock: S, addr: S::Address, join: Join) -> Result<Self,&'static str> {
        Self::open_sized(sock, addr, join, None)
    }
    /// `mtu`: the datagram size ENet offers in its CONNECT; None keeps ENet's stock size.
    fn open_sized(sock: S, addr: S::Address, join: Join, mtu: Option<u16>) -> Result<Self,&'static str> {
        let since=Instant::now();
        let channels=if matches!(join, Join::Standby) { STANDBY_CHANNELS } else { model::ROOM_CHANNELS };
        let leg = match &join {
            Join::Standby => Leg::Standby,
            Join::Return(..) => Leg::Return,
            _ => Leg::Room,
        };
        let socket = ClientSocket { inner: sock, leg };
        let mut host=Host::new(socket, HostSettings {peer_limit:1,channel_limit:channels,time:Box::new(move || since.elapsed()),..Default::default()}).map_err(|_| "transport_init")?;
        if let Some(mtu) = mtu { host.set_mtu(mtu).map_err(|_| "transport_init")?; }
        let by_code = matches!(join, Join::Proof(..));
        let peer = host.connect(addr,channels,0).map_err(|_| "transport_connect")?;
        // The seat hold: a guest of a room by code keeps its connection through a silence of
        // up to 10-30 s, so its seat can resume on a new path (model::SEAT_HOLD_MS).
        if by_code { peer.set_timeout(0, model::SEAT_HOLD_MS.0, model::SEAT_HOLD_MS.1); }
        Ok(Self {profile:Default::default(),budget:Default::default(),host,state:State::Connecting,roster:model::Occupancy { members:0, capacity:u32::from(model::RoomSeats::MAX.get()) },end_code:None,since,join:Some(join),links:None,order:Box::default(),game_gate:None})
    }
    pub fn tick(&mut self) { self.tick_control(|_,_|None); }
    /// The worker consumes payloads only after fake-IP assignment, on reliable room channel 0;
    /// member control has its own channel, `model::CONTROL_CHANNEL`.
    pub fn tick_control(&mut self, mut on_ldn:impl FnMut(&[u8], &mut [u8])->Option<usize>) {
        self.tick_room(|| true, |w,out| if w[0]==6 {on_ldn(w,out)}else{None});
    }
    pub fn send_room(&mut self, wire:&[u8]) -> bool {
        if !matches!(self.state,State::Joined(_)) || !matches!(wire.first(),Some(5|6)){return false;}
        if let Some(sent)=self.linked(wire) {return sent;}
        // Ruling 1333 C: over a tunnel without game room, dropped as a lost datagram.
        if !game_admits(&mut self.game_gate,wire) {return true;}
        let Some(packet)=self.budget.packet(wire) else{return false;};
        self.host.peers_mut().next().is_some_and(|peer|peer.send(0,&packet).is_ok())
    }
    /// Once Joined: the member control that came before Joined goes to the links, in the
    /// order it came, before anything the transport has read since. A guest without links
    /// passes it over, as it does later control.
    #[inline(never)]
    fn early_control(&mut self) {
        let State::Joined(own)=self.state else {return};
        if self.order.early.is_empty() {return;}
        let early=std::mem::take(&mut self.order.early);
        let (Some(links),Some(peer))=(self.links.as_mut(),self.host.peers_mut().next()) else {return};
        let (budget,mut unsent)=(&self.budget,false);
        for packet in early {
            let done=links.control(own,&packet[1..],&mut |message| offer(budget,peer,message,&mut unsent));
            if let Err(reason)=done.and(if unsent {Err("send_failed")} else {Ok(())}) {self.state=State::End(reason);return;}
        }
    }
    /// A packet for one other guest goes over this guest's link to it, when it has one.
    /// A link's frame that the host's queue does not take would leave the other guest a gap
    /// that nothing fills: the visit ends.
    fn linked(&mut self, wire:&[u8]) -> Option<bool> {
        let (links,budget,peer,gate,mut unsent)=(self.links.as_mut()?,&self.budget,self.host.peers_mut().next()?,&mut self.game_gate,false);
        // Ruling 1333 C: a copy that goes as a room packet over a tunnel without game room is
        // dropped as a lost datagram; pair frames and control are never asked.
        let sent=links.route(wire,&|count,len| budget.half_holds(count,len),&mut |message| !game_admits(gate,message) || offer(budget,peer,message,&mut unsent));
        if unsent {self.state=State::End("send_failed");}
        sent
    }
    pub fn tick_room(&mut self, running: impl Fn() -> bool, mut on_room:impl FnMut(&[u8], &mut [u8])->Option<usize>) {
        if self.state==State::Connecting && !self.order.standing.is_empty() {self.standing_admission();}
        self.early_control();
        // A bounded batch leaves command consumption responsive even with busy room traffic.
        for _ in crate::closing::service_batch(&running) {
            match self.host.service() {
                // A room by code: the transport is up, and the host's challenge has the same
                // time to arrive that the connection had.
                Ok(Some(Event::Connect {..})) if self.state==State::Connecting && matches!(self.join,Some(Join::Proof(..)|Join::Return(..))) => self.since=Instant::now(),
                Ok(Some(Event::Connect {peer,..})) if self.state==State::Connecting => {
                    let Some(Join::Password(join))=self.join.take() else {self.state=State::End("protocol_error");break};
                    let (Some(join),Some(game))=(self.budget.packet(&join),self.budget.packet(&model::game_info())) else {self.state=State::End("send_budget");break;};
                    if peer.send(0,&join).and_then(|_| peer.send(0,&game)).is_err() { self.state=State::End("send_failed");break; }
                    self.state=State::Admitting;self.since=Instant::now();
                }
                // A room that was handed over. Its new host challenges the connection like
                // any other and tells this member the roster and the map on their sealed
                // channel. Once the links have both, they have the member's note: that goes
                // first, then the Join for the address the member had. The host takes the
                // Join only from a connection whose note it could open.
                Ok(Some(Event::Receive{channel_id,packet,peer})) if self.state==State::Connecting && matches!(self.join,Some(Join::Return(..))) => {
                    match returning_frame(&mut self.join, &mut self.links, &self.budget, &mut self.order, peer, channel_id, packet.data()) {
                        Returned::Wait => continue,
                        Returned::Admitting => { self.state=State::Admitting;self.since=Instant::now(); }
                        Returned::End(reason) => { self.state=State::End(reason);break }
                    }
                }
                Ok(Some(Event::Receive{channel_id:0,packet,peer})) if self.state==State::Connecting && packet.data().first()==Some(&model::CHALLENGE_MESSAGE) => {
                    // One challenge per connection: a second one finds no proof to give.
                    let join=<&[u8;model::CHALLENGE]>::try_from(&packet.data()[1..]).ok().zip(self.join.take()).and_then(|(challenge,join)| match join {
                        Join::Proof(nick, prove, report)=>{
                            let request = model::proved_join_with_report(&nick, report.as_deref().unwrap_or_default(), |covered| prove(challenge, covered))?;
                            self.join = Some(Join::Confirm(model::Membership::new(nick), None));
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
                // A room by code: the host's sealed word to this guest, or another guest's
                // sealed frame that the host forwarded. A guest without links passes it over.
                Ok(Some(Event::Receive{channel_id,packet,peer})) if matches!(self.state,State::Joined(_)) && matches!((channel_id,packet.data().first()),(model::CONTROL_CHANNEL,Some(&model::CONTROL_MESSAGE))|(0,Some(&model::PAIR_MESSAGE))) => {
                    let (State::Joined(own),Some(links))=(self.state,self.links.as_mut()) else {continue};
                    let (kind,body)=(packet.data()[0],&packet.data()[1..]);
                    if kind==model::CONTROL_MESSAGE {
                        let (budget,mut unsent)=(&self.budget,false);
                        let done=links.control(own,body,&mut |message| offer(budget,peer,message,&mut unsent));
                        if let Err(reason)=done.and(if unsent {Err("send_failed")} else {Ok(())}) {self.state=State::End(reason);break;}
                        continue;
                    }
                    let (budget,mut unsent)=(&self.budget,false);
                    let carried=links.relayed(body,&mut |message| offer(budget,peer,message,&mut unsent));
                    let handed=match carried {Some(wire) if !unsent=>hand_on(budget,peer,&mut self.game_gate,wire,&running,&mut on_room),_=>Ok(true)};
                    match handed {
                        _ if unsent=>{self.state=State::End("send_failed");break},
                        Err(reason)=>{self.state=State::End(reason);break},
                        Ok(false)=>break, Ok(true)=>(),
                    }
                }
                // Member control before this guest's Joined: held in arrival order, read once
                // Joined (Ruling 732).
                Ok(Some(Event::Receive{channel_id:model::CONTROL_CHANNEL,packet,..})) if !matches!(self.state,State::Joined(_)) && packet.data().first()==Some(&model::CONTROL_MESSAGE) => {
                    let capacity = self.links.as_deref().map_or(model::RoomSeats::BY_CODE.get(), Links::capacity);
                    if !self.order.hold(packet.data(), capacity) {self.state=State::End("control_gap");break}
                }
                // Member control on the room data channel, or anything else on the control
                // channel, is not heard: dropped unread and counted.
                Ok(Some(Event::Receive{channel_id:0,packet,..})) if packet.data().first()==Some(&model::CONTROL_MESSAGE) => self.order.misplaced+=1,
                Ok(Some(Event::Receive{channel_id:model::CONTROL_CHANNEL,..})) => self.order.misplaced+=1,
                Ok(Some(Event::Receive{channel_id:0,packet,..})) => {
                    let result = match &mut self.join {
                        Some(Join::Confirm(waiting, _)) => waiting.observe(packet.data(), &mut self.roster),
                        _ => model::reply(packet.data()),
                    };
                    match result {
                        Some(Reply::Roster(roster)) => self.roster = roster,
                        Some(Reply::Joined(ip)) if self.state == State::Admitting => {
                            if self.returning_address().is_some_and(|own| own != ip) {
                                self.state=State::End("protocol_error");
                                break;
                            }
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
        // A visit that ended (admission refused or failed, the connection closed) frees the
        // control it still held for Joined: none of it is ever read.
        if matches!(self.state,State::End(_)) && !self.order.early.is_empty() {self.order.early=Default::default();}
        // A room by code: the room packets that reached this guest straight from another,
        // then the links' own turn. Everything this pass read is taken first, so that an
        // acknowledgement among it counts before a link's wait for one is judged.
        if let (true,State::Joined(_),Some(links),Some(peer))=(running(),self.state,self.links.as_mut(),self.host.peers_mut().next()) {
            let (budget,gate,mut unsent,mut end)=(&self.budget,&mut self.game_gate,false,None);
            while end.is_none() && !unsent {
                let Some(wire)=links.direct(&mut |message| offer(budget,peer,message,&mut unsent)) else {break};
                match hand_on(budget,peer,gate,wire,&running,&mut on_room) {Ok(true)=>(),Ok(false)=>break,Err(reason)=>end=Some(reason)}
            }
            if end.is_none() && !unsent {links.service(&mut |message| offer(budget,peer,message,&mut unsent));}
            if let Some(reason)=end.or(unsent.then_some("send_failed")) {self.state=State::End(reason);}
        }
        if self.since.elapsed()>=Duration::from_secs(5) {self.state=self.state.deadline();}
    }
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn forward_transit(&mut self) {
        if !matches!(self.state, State::Joined(_)) { return; }
        if let Some(links) = self.links.as_mut() { links.forward_transit(); }
    }

    /// A spent worker batch gives recovery no turn. A link that proves its route
    /// can queue an acknowledgement and an offer. Leave room for both on every
    /// link before polling, so recovery cannot exhaust the reliable queue.
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn recover(&mut self, spare: bool) {
        if !spare || !matches!(self.state, State::Joined(_)) { return; }
        let (Some(links), Some(peer)) = (self.links.as_mut(), self.host.peers_mut().next()) else { return };
        let (budget, mut unsent) = (&self.budget, false);
        let envelope = 1 + model::MEMBER_ID + model::PAIR_FRAME_MAX;
        if !budget.fits(2 * envelope * usize::from(links.capacity())) { return; }
        links.recover(&mut |message| offer(budget, peer, message, &mut unsent));
        if unsent { self.state = State::End("send_failed"); }
    }
    /// A guest that took its room over, once that room is installed here: its links' note
    /// goes to the creator, and the connection closes behind it. The transport closes a
    /// connection that way only when the host has acknowledged everything queued before,
    /// so the note is not lost to the close. Whether the note was queued.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub fn part(&mut self) -> bool {
        let (Some(links),Some(peer))=(self.links.as_mut(),self.host.peers_mut().next()) else {return false};
        let (budget,mut unsent)=(&self.budget,false);
        let told=links.report(&mut |message| offer(budget,peer,message,&mut unsent));
        peer.disconnect_later(0);
        self.host.flush();
        told
    }
    /// ENet leaves DisconnectLater for Disconnecting once the reliable queue
    /// drains. A remote hangup, timeout or socket error is not that witness.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub fn parted(&mut self) -> Option<bool> {
        for _ in 0..64 {
            let idle = match self.host.service() {
                Ok(Some(Event::Disconnect { .. })) | Err(_) => return Some(false),
                Ok(None) => true,
                Ok(Some(_)) => false,
            };
            if self.host.peer(rusty_enet::PeerID(0)).state() == rusty_enet::PeerState::Disconnecting {
                self.host.flush();
                return Some(true);
            }
            if idle { break; }
        }
        None
    }
    pub fn socket_mut(&mut self) -> &mut S { &mut self.host.socket_mut().inner }
    pub fn start_disconnect(&mut self) {
        for peer in self.host.connected_peers_mut() { peer.disconnect(0); }
        self.host.flush();
    }
    /// A member that leaves gracefully while its room certifies its electorate (Ruling 754
    /// step 4), before the transport's disconnect: it tells the host on its control channel
    /// (`model::LEAVING`), and this worker, never the game thread, waits at most `bound`
    /// for the host's exchange of its vote, answering that only. It ends as soon as the
    /// reliable channel drains, the host is gone, or `live` says the scene is lost.
    /// Nothing else is read or sent meanwhile: every other packet is dropped unread.
    #[inline(never)]
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub fn linger(&mut self, bound: Duration, live: &mut dyn FnMut(&mut S) -> bool) -> Lingered {
        let Self { host, budget, state, links, .. } = self;
        let mut done = Lingered { end: "none", ..Lingered::default() };
        let (State::Joined(own), Some(links)) = (*state, links.as_mut()) else { return done };
        if !links.leave() { return done; }
        let start = Instant::now();
        let (mut frames, mut bytes) = (0u32, 0u32);
        let budget: &crate::reliable::Budget = budget;
        let mut say = |host: &mut Host<ClientSocket<S>>, message: &[u8]| {
            let sent = message.first() == Some(&model::CONTROL_MESSAGE) && queue(budget, host.peer_mut(rusty_enet::PeerID(0)), message);
            if sent { frames += 1; bytes += message.len() as u32; }
            sent
        };
        done.end = if !live(&mut host.socket_mut().inner) { "scene" }
        else if !say(host, &model::LEAVING) { "host_gone" } else {
            host.flush();
            let id = rusty_enet::PeerID(0);
            let mut draining = false;
            loop {
                // disconnect(0) clears ENet's outgoing and in-flight reliable queues.
                // DisconnectLater keeps retransmission alive until the last ACK. Only
                // the transition to Disconnecting witnesses that drain, not flush().
                if draining && host.peer(id).state() == rusty_enet::PeerState::Disconnecting {
                    host.flush();
                    break "delivered";
                }
                if start.elapsed() >= bound { break "deadline"; }
                if !live(&mut host.socket_mut().inner) { break "scene"; }
                if !draining && links.voted(&mut |message| say(host, message)) {
                    draining = true;
                    host.peer_mut(id).disconnect_later(0);
                    host.flush();
                }
                match host.service() {
                    Ok(Some(Event::Receive { channel_id: model::CONTROL_CHANNEL, packet, .. })) if !draining => {
                        if let Some((&model::CONTROL_MESSAGE, body)) = packet.data().split_first() {
                            if links.control(own, body, &mut |message| say(host, message)).is_err() { break "host_gone"; }
                            host.flush();
                        }
                    }
                    Ok(Some(Event::Disconnect { .. })) | Err(_) => break "host_gone",
                    Ok(Some(_)) => (),
                    Ok(None) => std::thread::sleep(Duration::from_millis(1)),
                }
            }
        };
        done.ms = start.elapsed().as_millis() as u64;
        (done.frames, done.bytes) = (frames, bytes);
        done
    }
    pub fn service_disconnect(&mut self) { let _ = self.host.service(); }
    pub fn flush_room(&mut self) { self.host.flush(); }
    pub fn leave(&mut self) { for p in self.host.peers_mut() {p.disconnect_now(0);} self.host.flush(); }
    /// FFI-CHANGES-paths row 8: the room connection's path is back after a silence. Its
    /// reliable commands go out at the next service with a fresh timeout, not at their doubled
    /// retransmission timeout. BATCH 2: called when the core raises `take_path_restored` for
    /// the creator's seat; that call is not in the pinned core yet.
    /// `proven`: the creator's own word that the new path works (a member's grant, its datagram
    /// on a proven tuple) restarts the transport's timeout clock. A volunteer lane switches
    /// when its proof goes out, with no such word: the resend then keeps the clock, or a guest
    /// whose creator is gone would never time out while a volunteer still answers.
    #[allow(dead_code)]
    pub fn resend_now(&mut self, proven: bool) {
        for peer in self.host.peers_mut().filter(|peer| peer.connected()) {
            if proven { peer.resend_now_restarting_clock(); } else { peer.resend_now(); }
        }
    }
    /// FFI-CHANGES-paths R3 (§12 requirement 5): since when, on the worker's clock `now`, the
    /// room connection has a reliable command its timeout ran out on without an acknowledgement
    /// (the transport's own acks); None while everything timed out was acknowledged.
    #[allow(dead_code)]
    pub fn unacked_since(&mut self, now: u64) -> Option<u64> {
        let waited = self.host.peers_mut().filter(|peer| peer.connected()).filter_map(|peer| peer.unacked_for()).max()?;
        Some(now.saturating_sub(u64::try_from(waited.as_millis()).unwrap_or(u64::MAX)))
    }
}
#[cfg(test)] mod tests {
    use super::*;
    #[test] fn admission_outcomes() {
        assert_eq!(model::reply(&[11]), Some(Reply::End("wrong_password"))); assert_eq!(State::Connecting.deadline(),State::End("unreachable"));
        assert_eq!(State::Admitting.deadline(),State::End("admission_timeout")); let joined=State::Joined(Ipv4Addr::LOCALHOST);assert_eq!(joined.deadline(),joined);
    }

    /// Links whose only word is the note of a guest that took its room over.
    struct Note(bool);
    impl Links for Note {
        fn capacity(&self) -> u8 { model::RoomSeats::BY_CODE.get() }
        fn control(&mut self, _: Ipv4Addr, _: &[u8], _: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), &'static str> { Ok(()) }
        fn relayed(&mut self, _: &[u8], _: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> { None }
        fn route(&mut self, _: &[u8], _: &dyn Fn(usize, usize) -> bool, _: &mut dyn FnMut(&[u8]) -> bool) -> Option<bool> { None }
        fn service(&mut self, _: &mut dyn FnMut(&[u8]) -> bool) {}
        fn direct(&mut self, _: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> { None }
        fn report(&mut self, send: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            !std::mem::replace(&mut self.0, true) && send(&[model::CONTROL_MESSAGE, 7, 7])
        }
    }

    /// Links that keep every control frame they are given, in order.
    struct Kept(std::rc::Rc<std::cell::RefCell<Vec<Vec<u8>>>>, u8);
    impl Links for Kept {
        fn capacity(&self) -> u8 { self.1 }
        fn forward_transit(&mut self) { self.0.borrow_mut().push(vec![1]); }
        fn recover(&mut self, _: &mut dyn FnMut(&[u8]) -> bool) { self.0.borrow_mut().push(Vec::new()); }
        fn control(&mut self, _: Ipv4Addr, frame: &[u8], _: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), &'static str> {
            self.0.borrow_mut().push(frame.to_vec());
            Ok(())
        }
        fn relayed(&mut self, _: &[u8], _: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> { None }
        fn route(&mut self, _: &[u8], _: &dyn Fn(usize, usize) -> bool, _: &mut dyn FnMut(&[u8]) -> bool) -> Option<bool> { None }
        fn service(&mut self, _: &mut dyn FnMut(&[u8]) -> bool) {}
        fn direct(&mut self, _: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> { None }
    }

    #[test]
    fn transit_waits_for_the_post_gameplay_turn_and_a_joined_visit() {
        let (_, mut guest) = admitted_with(&[], &[], &[]);
        let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        guest.links = Some(Box::new(Kept(seen.clone(), 4)));
        guest.tick();
        let joined = guest.state;
        guest.state = State::Admitting;
        guest.forward_transit();
        assert!(seen.borrow().is_empty());
        guest.state = joined;
        guest.forward_transit();
        guest.recover(true);
        assert_eq!(&*seen.borrow(), &[vec![1], Vec::new()]);
    }

    #[test]
    fn recovery_needs_a_joined_guest_and_a_spare_pass() {
        let (_, mut guest) = admitted_with(&[], &[], &[]);
        let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        guest.links = Some(Box::new(Kept(seen.clone(), 4)));
        guest.tick();
        assert!(seen.borrow().is_empty());
        guest.recover(false);
        assert!(seen.borrow().is_empty());
        let joined = guest.state;
        guest.state = State::Admitting;
        guest.recover(true);
        assert!(seen.borrow().is_empty());
        guest.state = joined;
        guest.recover(true);
        assert_eq!(seen.borrow().len(), 1);
    }

    /// A guest admitted by an in-memory host that sends `before` on the control channel
    /// ahead of its Joined on channel 0, then `after`: what the guest's links were given,
    /// and the guest.
    fn admitted_with(before: &[Vec<u8>], after: &[Vec<u8>], data: &[Vec<u8>]) -> (Vec<Vec<u8>>, Client<UdpLink>) {
        answered_with(before, after, data, &[2, 192, 168, 1, 2])
    }

    /// As `admitted_with`, with `answer` in place of the Joined.
    fn answered_with(before: &[Vec<u8>], after: &[Vec<u8>], data: &[Vec<u8>], answer: &[u8]) -> (Vec<Vec<u8>>, Client<UdpLink>) {
        answer_at_capacity(before, after, data, answer, model::RoomSeats::BY_CODE.get())
    }

    fn answer_at_capacity(before: &[Vec<u8>], after: &[Vec<u8>], data: &[Vec<u8>], answer: &[u8], capacity: u8) -> (Vec<Vec<u8>>, Client<UdpLink>) {
        let (a, b) = (std::net::SocketAddr::from(([127,0,0,1], 1)), std::net::SocketAddr::from(([127,0,0,1], 2)));
        let (left, right) = (LinkQueue::default(), LinkQueue::default());
        let mut creator = Host::new(UdpLink { from: b, input: left.clone(), output: right.clone() },
            HostSettings { peer_limit: 1, channel_limit: model::ROOM_CHANNELS, ..Default::default() }).unwrap();
        let mut guest = Client::new(UdpLink { from: a, input: right, output: left }, a, "Guest", "").unwrap();
        let kept = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        guest.links = Some(Box::new(Kept(kept.clone(), capacity)));
        for _ in 0..16 {
            guest.tick();
            while creator.service().unwrap().is_some() {}
            if guest.state != State::Connecting { break; }
        }
        assert_eq!(guest.state, State::Admitting);
        let peer = creator.peers_mut().find(|peer| peer.connected()).map(|peer| peer.id()).unwrap();
        let mut send = |channel: u8, message: &[u8]| { creator.peer_mut(peer).send(channel, &rusty_enet::Packet::reliable(message)).unwrap(); };
        for message in before { send(model::CONTROL_CHANNEL, message); }
        for message in data { send(0, message); }
        send(0, answer);
        for message in after { send(model::CONTROL_CHANNEL, message); }
        creator.flush();
        // They reach the guest in the order queued, as ENet may deliver two channels. A
        // visit that ended is not ticked again, as the worker ends its session then.
        for _ in 0..16 {
            if matches!(guest.state, State::End(_)) { break; }
            guest.tick();
            while creator.service().unwrap().is_some() {}
        }
        let kept = kept.borrow().clone();
        (kept, guest)
    }

    type LinkQueue = std::rc::Rc<std::cell::RefCell<std::collections::VecDeque<Vec<u8>>>>;
    /// One end of an in-memory link.
    struct UdpLink { from: std::net::SocketAddr, input: LinkQueue, output: LinkQueue }
    impl Socket for UdpLink {
        type Address = std::net::SocketAddr;
        type Error = std::io::Error;
        fn send(&mut self, _: std::net::SocketAddr, data: &[u8]) -> std::io::Result<usize> {
            self.output.borrow_mut().push_back(data.to_vec());
            Ok(data.len())
        }
        fn receive(&mut self, data: &mut [u8; rusty_enet::MTU_MAX]) -> std::io::Result<Option<(std::net::SocketAddr, rusty_enet::PacketReceived)>> {
            Ok(self.input.borrow_mut().pop_front().map(|bytes| {
                data[..bytes.len()].copy_from_slice(&bytes);
                (self.from, rusty_enet::PacketReceived::Complete(bytes.len()))
            }))
        }
    }

    /// 0.3.2 admission: a join through a carrying member offers the tunnel's 1,024 B datagram
    /// size before CONNECT, and (§12) so does a direct join by code, whose path may move onto a
    /// lane later; a room by address keeps ENet's stock 1,392 B.
    #[test]
    fn a_join_by_code_offers_the_tunnel_size_before_connect() {
        let link = |port: u16| UdpLink { from: std::net::SocketAddr::from(([127, 0, 0, 1], port)), input: LinkQueue::default(), output: LinkQueue::default() };
        let addr = std::net::SocketAddr::from(([127, 0, 0, 1], 9));
        let prove = || -> Prove { Box::new(|_, _| None) };
        let tunneled = Client::by_code_tunneled(link(1), addr, "n", prove(), None).unwrap();
        assert_eq!(usize::from(tunneled.host.mtu()), eden_mainline_adapter::secure::ADMISSION_DATAGRAM_MAX);
        assert_eq!(tunneled.host.mtu(), model::ADMISSION_MTU);
        let direct = Client::by_code_with_report(link(2), addr, "n", prove(), None).unwrap();
        assert_eq!(direct.host.mtu(), model::ADMISSION_MTU, "a direct seat by code may move onto a lane");
        let by_address = Client::new(link(3), addr, "n", "").unwrap();
        assert_eq!(by_address.host.mtu(), 1_392, "a room by address keeps the stock size");
    }

    #[test]
    fn control_that_overtakes_joined_waits_for_it_and_keeps_its_order() {
        let control = |n: u8| vec![model::CONTROL_MESSAGE, n];
        // Control first, then Joined: held, then handed on in arrival order once Joined,
        // ahead of what came after it.
        let (kept, guest) = admitted_with(&[control(1), control(2)], &[control(3)], &[]);
        assert_eq!(guest.state, State::Joined(Ipv4Addr::new(192, 168, 1, 2)));
        assert_eq!(kept, [vec![1], vec![2], vec![3]]);
        assert_eq!((guest.order.held(), guest.order.overflow, guest.order.misplaced), (0, 0, 0));
        // Joined first, then control: handed on as it comes.
        let (kept, guest) = admitted_with(&[], &[control(4), control(5)], &[]);
        assert_eq!(guest.state, State::Joined(Ipv4Addr::new(192, 168, 1, 2)));
        assert_eq!(kept, [vec![4], vec![5]]);
        assert_eq!((guest.order.overflow, guest.order.misplaced), (0, 0));
    }

    #[test]
    fn early_control_fits_the_granted_room_even_when_the_guest_hosts_a_smaller_one() {
        // No room roster has arrived. The authenticated links already know its capacity.
        for (seats, cap) in [(8, 9), (4, 5), (2, 3)] {
            let messages: Vec<_> = (1..=cap + 1).map(|n| vec![model::CONTROL_MESSAGE, n]).collect();
            let connect = |burst: &[Vec<u8>]| answer_at_capacity(burst, &[], &[], &[2, 192, 168, 1, 2], seats);
            let (kept, guest) = connect(&messages[..usize::from(cap)]);
            assert!(matches!(guest.state, State::Joined(_)));
            assert_eq!(kept, (1..=cap).map(|n| vec![n]).collect::<Vec<_>>());
            assert_eq!((guest.order.held(), guest.order.overflow), (0, 0));
            let (kept, guest) = connect(&messages);
            assert_eq!(guest.state, State::End("control_gap"));
            assert!(kept.is_empty());
            assert_eq!((guest.order.held(), guest.order.overflow), (0, 1));
        }
    }

    #[test]
    fn a_full_first_burst_before_joined_is_kept_in_order_and_one_more_ends_the_visit() {
        let control = |n: u8| vec![model::CONTROL_MESSAGE, n];
        let cap = model::early_control_packets(model::RoomSeats::BY_CODE) as u8;
        // Roster, map and an introduction for each other member at capacity, all before
        // Joined: every one handed on in order once Joined.
        let (kept, guest) = admitted_with(&(1..=cap).map(control).collect::<Vec<_>>(), &[], &[]);
        assert_eq!(guest.state, State::Joined(Ipv4Addr::new(192, 168, 1, 2)));
        assert_eq!(kept, (1..=cap).map(|n| vec![n]).collect::<Vec<_>>());
        assert_eq!((guest.order.held(), guest.order.overflow, guest.order.misplaced), (0, 0, 0));
        // One more ends the visit at once, counted, and frees what was held: none is read.
        let (kept, guest) = admitted_with(&(1..=cap + 1).map(control).collect::<Vec<_>>(), &[], &[]);
        assert_eq!(guest.state, State::End("control_gap"));
        assert!(kept.is_empty());
        assert_eq!((guest.order.held(), guest.order.overflow), (0, 1));
        // One over the size, the same.
        let mut large = vec![model::CONTROL_MESSAGE; model::CONTROL_PACKET_MAX + 1];
        large[1] = 9;
        let (kept, guest) = admitted_with(&[control(1), large], &[], &[]);
        assert_eq!(guest.state, State::End("control_gap"));
        assert!(kept.is_empty());
        assert_eq!((guest.order.held(), guest.order.overflow), (0, 1));
        // Admission refused: what was held is freed and never read; a new connection is a
        // new client with a queue of its own, so connecting again grows nothing.
        for _ in 0..2 {
            let (kept, guest) = answered_with(&(1..=cap).map(control).collect::<Vec<_>>(), &[], &[], &[11]);
            assert_eq!(guest.state, State::End("wrong_password"));
            assert!(kept.is_empty());
            assert_eq!((guest.order.held(), guest.order.overflow), (0, 0));
        }
        // Member control on the room data channel is dropped unread and counted.
        let (kept, guest) = admitted_with(&[], &[control(7)], &[control(8)]);
        assert_eq!(kept, [vec![7]]);
        assert_eq!((guest.order.overflow, guest.order.misplaced), (0, 1));
    }
    #[test]
    fn only_an_acknowledged_note_counts_as_progress_before_close() {
        use std::{cell::RefCell, collections::VecDeque, io, net::SocketAddr, rc::Rc};
        type Queue = Rc<RefCell<VecDeque<Vec<u8>>>>;
        struct Link { from: SocketAddr, input: Queue, output: Queue, broken: bool }
        impl Socket for Link {
            type Address = SocketAddr;
            type Error = io::Error;
            fn send(&mut self, _: SocketAddr, data: &[u8]) -> io::Result<usize> {
                self.output.borrow_mut().push_back(data.to_vec());
                Ok(data.len())
            }
            fn receive(&mut self, data: &mut [u8; rusty_enet::MTU_MAX]) -> io::Result<Option<(SocketAddr, rusty_enet::PacketReceived)>> {
                if self.broken { return Err(io::ErrorKind::NotConnected.into()); }
                Ok(self.input.borrow_mut().pop_front().map(|bytes| {
                    data[..bytes.len()].copy_from_slice(&bytes);
                    (self.from, rusty_enet::PacketReceived::Complete(bytes.len()))
                }))
            }
        }
        for broken in [false, true] {
            let (a, b) = (SocketAddr::from(([127,0,0,1], 1)), SocketAddr::from(([127,0,0,1], 2)));
            let (left, right) = (Queue::default(), Queue::default());
            let mut creator = Host::new(Link { from: b, input: left.clone(), output: right.clone(), broken: false },
                HostSettings { peer_limit: 1, channel_limit: model::ROOM_CHANNELS, ..Default::default() }).unwrap();
            let mut guest = Client::new(Link { from: a, input: right, output: left, broken: false }, a, "Guest", "").unwrap();
            guest.links = Some(Box::new(Note(false)));
            for _ in 0..16 {
                guest.tick();
                while creator.service().unwrap().is_some() {}
                if guest.state != State::Connecting { break; }
            }
            assert_eq!(guest.state, State::Admitting);
            assert!(guest.part());
            assert_eq!(guest.parted(), None, "sending is not an acknowledgement");
            guest.socket_mut().broken = broken;
            let mut result = None;
            for _ in 0..16 {
                while creator.service().unwrap().is_some() {}
                result = guest.parted();
                if result.is_some() { break; }
            }
            assert_eq!(result, Some(!broken));
        }
    }

    #[test]
    fn a_guest_that_took_its_room_closes_its_connection_to_the_creator_only_behind_its_note() {
        use std::net::UdpSocket;
        let there = UdpSocket::bind("127.0.0.1:0").unwrap();
        let to = there.local_addr().unwrap();
        let mut creator = Host::new(there, HostSettings { peer_limit: 1, channel_limit: model::ROOM_CHANNELS, ..Default::default() }).unwrap();
        let mut guest = Client::new(UdpSocket::bind("127.0.0.1:0").unwrap(), to, "Guest", "").unwrap();
        guest.links = Some(Box::new(Note(false)));
        // What the creator's transport hands up, in order: each message, and None for the close.
        let mut heard: Vec<Option<Vec<u8>>> = Vec::new();
        let turn = |creator: &mut Host<UdpSocket>, heard: &mut Vec<Option<Vec<u8>>>| {
            while let Ok(Some(event)) = creator.service() {
                match event {
                    Event::Receive { packet, .. } => heard.push(Some(packet.data().to_vec())),
                    Event::Disconnect { .. } => heard.push(None),
                    _ => (),
                }
            }
        };
        for _ in 0..200 {
            guest.tick();
            turn(&mut creator, &mut heard);
            if guest.state != State::Connecting { break; }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(guest.state, State::Admitting);
        // The note is queued once, and the close waits behind it: within the second the
        // caller gives it, the creator has the note first and the close after it.
        assert!(guest.part());
        let mut gone = false;
        for _ in 0..200 {
            gone = guest.parted().unwrap_or(false);
            turn(&mut creator, &mut heard);
            if gone { break; }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(gone);
        turn(&mut creator, &mut heard);
        assert_eq!(heard[heard.len() - 2..], [Some(vec![model::CONTROL_MESSAGE, 7, 7]), None]);
        // A guest without links has no note; its connection is not closed for one.
        let mut plain = Client::new(UdpSocket::bind("127.0.0.1:0").unwrap(), to, "Other", "").unwrap();
        assert!(!plain.part());
    }
    /// Ruling 1333 C: over a tunnel only the game's room packets (kind 5) are asked for game
    /// room; member control and pair frames never are. A refused room packet is dropped.
    #[test]
    fn only_room_packets_ask_the_tunnels_game_room() {
        let asked = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counter = asked.clone();
        let mut gate: Option<GameGate> = Some(Box::new(move |_| { counter.fetch_add(1, std::sync::atomic::Ordering::Relaxed); false }));
        assert!(game_admits(&mut gate, &[model::CONTROL_MESSAGE, 1, 2]));
        assert!(game_admits(&mut gate, &[model::PAIR_MESSAGE, 1, 2]));
        assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert!(!game_admits(&mut gate, &[5, 0, 0]) && !game_admits(&mut gate, &[5, 1, 0]));
        assert_eq!(asked.load(std::sync::atomic::Ordering::Relaxed), 2);
        assert!(game_admits(&mut None, &[5, 0, 0]), "no tunnel: nothing asked");
    }
    /// Review of Ruling 1333 C: a Local Wireless message (kind 6: Connect, Sync, Disconnect,
    /// Destroy) is sent once and the game never repeats it, so it is never asked and never
    /// dropped. Eden asks for its proxy packets (kind 5) only.
    #[test]
    fn local_wireless_messages_never_ask_the_tunnels_game_room() {
        let mut gate: Option<GameGate> = Some(Box::new(|_| false));
        for kind in 0..=5u8 { assert!(game_admits(&mut gate, &[6, kind, 0]), "Local Wireless message {kind} was dropped"); }
        assert!(!game_admits(&mut gate, &[5, 0, 0]));
    }
}
