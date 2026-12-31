//! Private room server. The game on this machine occupies the first roster slot.
use crate::{
    ldn::{Ip, Message},
    proxy::Route,
};
use rusty_enet::{Event, Host, HostSettings, PeerID, Socket};
#[cfg(target_os = "switch")]
use eden_mainline_adapter::secure::{relay::RelayLegSample, wire_view::{self, FrameView, PairKind}};
use crate::client::{ClientSocket, Leg};
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};

pub const HOST_IP: Ip = [192, 168, 1, 1];
use crate::model::{channel_of, Occupancy, RoomSeats, CHALLENGE, CHALLENGE_MESSAGE, CONTROL_CHANNEL, CONTROL_MESSAGE, LEAVING, MEMBER_ID, PAIR_FRAME_MAX, PAIR_MESSAGE, PROOF};
const PENDING_LIMIT: usize = 2;
const ADMISSION_TIME: Duration = Duration::from_secs(5);
/// How long the connection of a member that said it leaves is kept for its vote: the
/// adapter's departure token holds five seconds.
const LINGER: Duration = Duration::from_secs(5);
/// How long a guest that proved a room's code keeps its seat before it has joined the room.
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
    /// Connections and frames turned away or let go, by `Turned` class.
    pub turned: [u64; TURNED],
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
    /// One final native Destroy for this seated connection, if it was not queued.
    close_destroy: bool,
    nick: Vec<u8>,
    ip: Ip,
    game: Vec<u8>,
}

/// Who may take a seat in a room by code.
///
/// Each guest proved the code in a key exchange of its own, from one transport address. The
/// code's admission holds a seat for that address and knows what proves, on the room
/// transport, that a connection is that guest. The room server only carries the question and
/// the answer: it sends a challenge to a new connection and has the Join's proof checked. A
/// proof is bound to its connection's challenge and to the Join it arrived in, so it opens
/// the room once and for nobody else.
pub trait Seats<A> {
    /// A connection arrived from `address`: the seat held for it and a fresh challenge for
    /// this connection. None when no seat is held for that address.
    fn challenge(&mut self, address: &A) -> Option<(u64, [u8; CHALLENGE])>;
    /// Whether `proof` answers `challenge` for `seat` over `join`, the Join's bytes from its
    /// nickname length to its version.
    fn verify(&mut self, seat: u64, address: &A, challenge: &[u8; CHALLENGE], join: &[u8], proof: &[u8; PROOF]) -> bool;
    /// A code-room Join may carry one negotiated endpoint report. An old admission
    /// implementation accepts only the original Join.
    fn verify_report(&mut self, seat: u64, address: &A, challenge: &[u8; CHALLENGE], (join, report): (&[u8], &[u8]), proof: &[u8; PROOF]) -> Option<Option<SocketAddrV4>> {
        (report.is_empty() && self.verify(seat, address, challenge, join, proof)).then_some(None)
    }
    /// The guest of `seat` is a member now. False when the seat is no longer held.
    fn attached(&mut self, seat: u64) -> bool;
    /// `seat` is free: its guest left, did not join or was turned away.
    fn release(&mut self, seat: u64);
    /// The guest of `seat` joined and was given the room address `room`: its identity, by
    /// which other members address frames to it.
    fn member(&mut self, _seat: u64, _room: Ip) -> Sealed { Sealed::Unused }
    fn member_with_report(&mut self, seat: u64, room: Ip, _report: Option<SocketAddrV4>) -> Sealed {
        self.member(seat, room)
    }
    /// A frame that the member with this identity sent the host on its sealed channel.
    fn heard(&mut self, _member: &[u8; MEMBER_ID], _frame: &[u8]) {}
    /// 0.3.2 admission: a flight a carrying member sent on its sealed channel, answered at once
    /// through `reply`, which queues one sealed control for that member only when the room
    /// connection has room for it and never sends the member away. Whether it was one.
    fn admission_heard(&mut self, _member: &[u8; MEMBER_ID], _frame: &[u8], _reply: &mut dyn FnMut(&[u8]) -> bool) -> bool { false }
    /// Authorize a sealed gameplay copy under the pair's current chair grant.
    #[cfg(target_os = "switch")]
    fn forward_chair(&mut self, _from: &[u8; MEMBER_ID], _to: &[u8; MEMBER_ID], _frame: &[u8], _submit: &mut dyn FnMut() -> bool) -> bool { false }

    /// Observe a pair frame that the host forwarded without opening it.
    fn carried(&mut self, _from: &[u8; MEMBER_ID], _to: &[u8; MEMBER_ID], _frame: &[u8]) {}
    /// Ruling 1250 Goal A: a pair frame member `from` sent the creator itself (`to`): the
    /// length of the room packet it carried for the creator's game, in `out`. None when `to` is
    /// not the creator: the frame is then no pair message this host carries.
    fn own_pair(&mut self, _from: &[u8; MEMBER_ID], _to: &[u8; MEMBER_ID], _frame: &[u8], _out: &mut [u8]) -> Option<Option<usize>> { None }
    /// Ruling 1250 Goal A: the creator links' datagrams the room socket read on this pass: the
    /// next room packet for the creator's game, in `out`.
    fn own_receive(&mut self, _out: &mut [u8]) -> Option<usize> { None }
    /// Only the old control can vote. Never fall back to current-member handling.
    fn departure_vote(&mut self, _member: &[u8; MEMBER_ID], _frame: &[u8]) {}
    /// Drop the old control even when certification has settled or is paused.
    fn retain_voters(&mut self, _live: &dyn Fn(&[u8; MEMBER_ID]) -> bool) {}
    /// The member with this identity said it leaves (`model::LEAVING`). The admission
    /// frees its seat itself, at once: None when it does not know the member. Some(true)
    /// while the member's connection may still carry its vote (at most five seconds, then
    /// `departure_vote` hears nothing more of it); Some(false) when nothing is owed.
    fn departing(&mut self, _member: &[u8; MEMBER_ID]) -> Option<bool> { None }
    /// A room that was handed over: a connection from `address`, challenged for `seat` and
    /// not joined yet, sent `frame` on the sealed channel a member of that room kept.
    /// Whether it proved to be that member. Only then does `verify` take its Join, and
    /// only for the room address it had.
    fn returned(&mut self, _seat: u64, _address: &A, _frame: &[u8]) -> bool { false }
    /// A room that was handed over: what its host tells the member of `seat` first, on
    /// the connection that came from that member's address and was just challenged. Two
    /// room messages, sealed for that member. None for every other seat.
    fn greeting(&mut self, _seat: u64) -> Option<[Box<[u8]>; 2]> { None }
}

/// What the admission knows of a member that joined.
pub enum Sealed {
    /// The admission gives members no identity.
    Unused,
    /// The member's identity. The host has a sealed channel to it.
    Member([u8; MEMBER_ID]),
    /// The admission gives members an identity and has none for this one: the host could
    /// never tell it who else is in the room. It leaves and can join again.
    Lost,
}

/// A room with a shared password holds no seats.
impl<A> Seats<A> for () {
    fn challenge(&mut self, _: &A) -> Option<(u64, [u8; CHALLENGE])> { None }
    fn verify(&mut self, _: u64, _: &A, _: &[u8; CHALLENGE], _: &[u8], _: &[u8; PROOF]) -> bool { false }
    fn attached(&mut self, _: u64) -> bool { false }
    fn release(&mut self, _: u64) {}
}

/// Takes a room datagram for the game and writes the game's reply, if it has one.
type Receive<'a> = dyn FnMut(&[u8], &mut [u8]) -> Option<usize> + 'a;

/// What a join request has to present.
enum Access {
    /// One password that every guest of the room knows.
    Shared(Vec<u8>),
    /// A room by code: the connections that were sent a challenge.
    Granted(Vec<Attach>),
}

/// One connection of a room by code and the seat it attaches to.
struct Attach {
    peer: PeerID,
    seat: u64,
    challenge: [u8; CHALLENGE],
}

impl Attach {
    /// ENet allows a second connect ID at one address. Only the original
    /// connection can own this seat, including until its release is drained.
    fn claim(self, owners: &mut Vec<Self>, released: &[u64]) -> bool {
        if released.contains(&self.seat) || owners.iter().any(|a| a.seat == self.seat || a.peer == self.peer) {
            return false;
        }
        owners.push(self);
        true
    }
}

/// The proof in a Join's password field: 64 lowercase hexadecimal characters.
fn proof(password: &[u8]) -> Option<[u8; PROOF]> {
    let digit = |byte: u8| match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    };
    let mut out = [0; PROOF];
    if password.len() != 2 * PROOF { return None; }
    for (byte, pair) in out.iter_mut().zip(password.as_chunks::<2>().0) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

fn string(out: &mut Vec<u8>, s: &[u8]) {
    out.extend_from_slice(&(s.len() as u32).to_be_bytes());
    out.extend_from_slice(s);
}
/// 0.3.2 admission (Ruling 1333 C): `Server::game_gate`, asked with a member's address and a room
/// packet's length.
pub type GameGate<A> = Box<dyn FnMut(&A, usize) -> bool + Send>;

pub struct Server<S: Socket> {
    pub profile: crate::proxy::Profile, pub budget:crate::reliable::Budget,
    host: Host<ClientSocket<S>>,
    members: Vec<Member>,
    port: u16,
    seats: RoomSeats,
    access: Access,
    /// Seats of a room by code that became free since the last pass told the admission.
    released: Vec<u64>,
    /// The identity of each member of a room by code that has one, by connection.
    identities: Vec<(PeerID, [u8; MEMBER_ID])>,
    /// Members that said they leave (`model::LEAVING`): no longer in the room and their
    /// seat free, each connection kept until its deadline for that member's sealed vote
    /// only (Ruling 754 step 4).
    lingering: Vec<(PeerID, [u8; MEMBER_ID], Instant)>,
    pending: Vec<(PeerID, Instant)>,
    /// A promoted room's standby connections that have not yet taken an admission step.
    /// A member may return over a new connection from the same proved address instead
    /// (Eden does, and an SSC follower that cannot promote does): that one replaces it.
    standing: Vec<PeerID>,
    pending_limit: usize,
    /// A room that was handed over: the room addresses of the members that stayed. Each
    /// is its member's to return to, and no new member is given one.
    reserved: Vec<(u64, Ip)>,
    /// The last ordinary room address given out: the next goes to the first free one after
    /// it, round the pool, so a member that left is not followed by one with its address.
    cursor: u32,
    /// Addresses of members that left, each with how far the cursor must still go round
    /// the pool to reach it (`u32::MAX`: outside the pool, never). Until it does, a guest
    /// that asks for one is given the next free address instead (Ruling 748), so nothing
    /// sent to the member that left reaches a newcomer at once.
    quarantine: Vec<(Ip, u32)>,
    /// The creator left Local Wireless while it hands this room over: see `retire`.
    retiring: bool,
    /// The game's messages are dropped unread: see `hold_game`.
    held: bool,
    /// Another member has the room: see `handed_on`.
    handed: bool,
    /// Frames between two members that a retiring room did not forward.
    unforwarded: u64,
    /// 0.3.2 admission (Ruling 1333 C): asked for each game packet (kind 5) to a member whose room
    /// connection runs in a carrier's tunnel (only such a member's address answers): whether the
    /// tunnel's window has game room for it. False: that member's copy is dropped before ENet,
    /// so the room's control to it keeps its room. None: no member is ever asked.
    pub game_gate: Option<GameGate<S::Address>>,
    // At most one receive batch. Each entry reuses the existing carried message
    // allocation. The same pass drains these only after the host's own gameplay.
    #[cfg(target_os = "switch")]
    chair: Vec<([u8; MEMBER_ID], Vec<u8>)>,
    pub delivery: Delivery,
}

/// The ordinary room addresses: the 254 host addresses of the room's /24, the subnet of
/// the host's own room address (the creator's 192.168.1.1, or the address a successor
/// kept), so every member stays in one emulated subnet, as in Eden.
const POOL: u32 = 254;

fn pool_address(net: Ip, index: u32) -> Ip { [net[0], net[1], net[2], (index % POOL + 1) as u8] }

fn pool_index(net: Ip, ip: Ip) -> Option<u32> {
    (ip[..3] == net[..3] && (1..=254).contains(&ip[3])).then(|| u32::from(ip[3] - 1))
}

/// A retired room's peers schedule no new ENet PING: its final-write filter never sends
/// one, and one never acknowledged would end the member at ENet's timeout. A ping queued
/// before is left out and counted there.
fn quiet<S: Socket>(host: &mut Host<S>) {
    for peer in host.peers_mut() { peer.set_ping_interval(u32::MAX); }
}

/// A room by code answers a connection with its challenge, and only one from an address a
/// seat is held for. Whether the connection holds that seat now and its queue took the
/// challenge. Its own frame.
#[inline(never)]
fn challenge<S: Socket>(budget: &crate::reliable::Budget, attaching: &mut Vec<Attach>, released: &[u64], peer: &mut rusty_enet::Peer<S>, seats: &mut dyn Seats<S::Address>) -> Result<(), Turned> {
    let (id, from) = (peer.id(), peer.address());
    let (seat, challenge) = from.as_ref().and_then(|from| seats.challenge(from)).ok_or(Turned::NoSeat)?;
    if !(Attach { peer: id, seat, challenge }).claim(attaching, released) {
        return Err(Turned::SeatClaimed);
    }
    let mut message = [CHALLENGE_MESSAGE; 1 + CHALLENGE];
    message[1..].copy_from_slice(&challenge);
    // A room that was handed over: its host's first sealed word to a member that
    // stayed goes right behind the challenge, on the admission channel 0 like its
    // answer, the member's note.
    let sent = budget.packet(&message).is_some_and(|packet| peer.send(0, &packet).is_ok())
        && seats.greeting(seat).is_none_or(|greeting| greeting.iter().all(|message| {
            budget.packet(message).is_some_and(|packet| peer.send(0, &packet).is_ok())
        }));
    if sent { Ok(()) } else { Err(Turned::Unsent) }
}

/// Why the host turned a connection or one of its frames away, or let it go, by class
/// only: never an address, port, id or name (C15). In `TURNED_NAMES` order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Turned {
    /// A connection from an address no live seat is held for.
    NoSeat,
    /// A second connection for a seat that another connection already claims.
    SeatClaimed,
    /// The challenge or greeting could not be queued.
    Unsent,
    /// A connection while the room was retiring or its admission queue was full.
    Closed,
    /// A frame on a channel its kind does not use, or one a retiring room does not hear.
    Channel,
    /// A sealed frame from a connection that has no challenged seat, or that did not open.
    Unchallenged,
    /// A Join that could not be read.
    JoinMalformed,
    /// A Join whose seat lapsed on its way.
    SeatLapsed,
    /// Game information that could not be read.
    Metadata,
    /// A frame between two members that could not be forwarded.
    Pair,
    /// A leaving note the admission did not know.
    Leaving,
    /// A connection that did not join within the admission time.
    Expired,
    /// A standby connection replaced by the same member's new connection.
    Superseded,
}

/// The log's word for each `Turned` class.
pub const TURNED_NAMES: [&str; TURNED] = [
    "no_seat", "seat_claimed", "unsent", "closed", "channel", "unchallenged", "join_malformed",
    "seat_lapsed", "metadata", "pair", "leaving", "expired", "superseded",
];
pub const TURNED: usize = 13;

/// How many connections may be waiting for their Join at once.
///
/// A room with a shared password takes connections from anybody, so few may wait. In a room
/// by code only an address that proved the code reaches the transport at all, and every free
/// seat can be granted in the same moment: each of those guests must be able to connect.
fn pending_limit(access: &Access, seats: RoomSeats) -> usize {
    match access {
        Access::Shared(_) => PENDING_LIMIT,
        Access::Granted(_) => PENDING_LIMIT.max(usize::from(seats.get()) - 1),
    }
}
impl<S: Socket> Server<S> {
    pub fn new(socket: S, port: u16, password: &str, nick: &str) -> Result<Self, &'static str> {
        Self::with_seats(socket, port, password, nick, RoomSeats::MAX)
    }
    pub fn with_seats(socket: S, port: u16, password: &str, nick: &str, seats: RoomSeats) -> Result<Self, &'static str> {
        Self::open(socket, port, Access::Shared(password.as_bytes().to_vec()), nick, seats)
    }
    /// A room by code: a guest joins only through a seat the `Seats` of `tick` hold for it.
    pub fn by_code(socket: S, port: u16, nick: &str, seats: RoomSeats) -> Result<Self, &'static str> {
        Self::open(socket, port, Access::Granted(Vec::with_capacity(usize::from(seats.get()) - 1)), nick, seats)
    }
    /// A room by code that its creator handed over to this member: the room goes on under
    /// the room address `own` that the member had in it, and the members that stay return
    /// to theirs.
    pub fn handed_over(socket: S, port: u16, nick: &str, seats: RoomSeats, own: Ip) -> Result<Self, &'static str> {
        let mut room = Self::by_code(socket, port, nick, seats)?;
        room.members[0].ip = own;
        // Round the pool of its own /24 from the member's own address, as from the creator's.
        room.cursor = pool_index(own, own).unwrap_or(0);
        Ok(room)
    }
    /// The standby server of a hand-over's candidate (stage 3b), on a socket that reads only
    /// what its room transport's gate left for it, which is what the proved endpoints of its
    /// legs' peers sent. No discovery, no admission and no seats: `tick` is never called on
    /// it, only `tick_standby`, and a connection is the whole join. Its transport is sized
    /// and channelled for the room by code it may be promoted to (`promoted`, Ruling 758).
    /// An Eden-created room can be larger than an SSC-created one, so the transport is sized
    /// for the grant's `seats` before a single follower connects.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn standby_for(socket: S, followers: usize, seats: RoomSeats) -> Result<Self, &'static str> {
        let start = Instant::now();
        let room_peers = usize::from(seats.get()) - 1 + pending_limit(&Access::Granted(Vec::new()), seats);
        let host = Host::new(ClientSocket { inner: socket, leg: Leg::Room }, HostSettings {
            peer_limit: followers.max(room_peers),
            channel_limit: crate::client::STANDBY_CHANNELS,
            time: Box::new(move || start.elapsed()),
            ..Default::default()
        }).map_err(|_| "transport_init")?;
        let mut room = Self::open_on(host, 0, Access::Granted(Vec::new()), "", seats);
        room.pending_limit = 0;
        Ok(room)
    }
    /// A candidate's standby server promoted in place to the room it took (Ruling 758): the
    /// room by code that its creator handed over to this member, as `handed_over` makes it,
    /// on the transport the followers are already connected to. Each of them is challenged
    /// as a returning member once the admission holds its seat, within the admission time,
    /// over the connection it has: nothing new connects. None when its transport is too
    /// small for `seats`.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub fn promoted(mut self, port: u16, nick: &str, seats: RoomSeats, own: Ip) -> Option<Self> {
        if seats.get() > self.seats.get() { return None; }
        let access = Access::Granted(Vec::with_capacity(usize::from(seats.get()) - 1));
        (self.pending_limit, self.port, self.seats, self.access) = (pending_limit(&access, seats), port, seats, access);
        self.members[0].nick = nick.as_bytes().to_vec();
        self.members[0].ip = own;
        self.cursor = pool_index(own, own).unwrap_or(0);
        let deadline = Instant::now() + ADMISSION_TIME;
        let standing: Vec<PeerID> = self.host.peers_mut().filter(|peer| peer.connected()).map(|peer| peer.id()).collect();
        for id in standing {
            if self.pending.len() < self.pending_limit { self.pending.push((id, deadline)); self.standing.push(id); } else { self.host.peer_mut(id).disconnect_now(0); }
        }
        Some(self)
    }
    /// A promoted room's followers that wait for their challenge: each is sent it once the
    /// admission holds its seat. One that never is goes at the admission time like any
    /// connection whose Join did not come. Its own frame.
    #[inline(never)]
    fn challenge_standing(&mut self, seats: &mut dyn Seats<S::Address>) {
        let Access::Granted(attaching) = &mut self.access else { return };
        if self.retiring { return; }
        for &(id, _) in &self.pending {
            if attaching.iter().any(|attach| attach.peer == id) { continue; }
            let peer = self.host.peer_mut(id);
            // Not yet held is not turned away: it is tried again next pass until it expires.
            let _ = challenge(&self.budget, attaching, &self.released, peer, seats);
        }
    }
    /// A standby server's pass (stage 3b): each frame a connected follower sent on the
    /// standby channel goes to `heard` with where it came from. A follower that
    /// disconnects is simply gone.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub fn tick_standby(&mut self, heard: &mut dyn FnMut(&S::Address, &[u8])) {
        for _ in 0..crate::client::STANDBY_PASS {
            match self.host.service() {
                Ok(Some(Event::Receive { channel_id: crate::client::STANDBY_CHANNEL, packet, peer })) => {
                    if let Some(from) = peer.address() { heard(&from, packet.data()); }
                }
                Ok(Some(_)) => {}
                Ok(None) | Err(_) => break,
            }
        }
    }
    /// One frame to the connected follower at `to` on the standby channel (stage 3b).
    /// Whether its queue took it.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub fn send_standby(&mut self, to: &S::Address, frame: &[u8]) -> bool where S::Address: PartialEq {
        let Some(packet) = self.budget.packet(frame) else { return false };
        self.host.peers_mut().find(|peer| peer.connected() && peer.address().as_ref() == Some(to)).is_some_and(|peer| peer.send(crate::client::STANDBY_CHANNEL, &packet).is_ok())
    }
    /// A room that was handed over: `ip` is the room address of a member that stayed.
    pub fn reserve(&mut self, seat: u64, ip: Ip) {
        if !self.reserved.contains(&(seat, ip)) { self.reserved.push((seat, ip)); }
    }
    /// The room address of this room's host.
    pub fn address(&self) -> Ip { self.members[0].ip }
    /// The creator of this room by code left Local Wireless while it hands the room over.
    /// From here the room carries the hand-over and nothing else: a member's sealed word
    /// to the host is heard and the host's to a member is sent; no connection is taken,
    /// no join, no game packet, no Local Wireless message, no frame between two members
    /// and no roster is read, forwarded or sent. There is no way back.
    pub fn retire(&mut self) {
        self.retiring = true;
        quiet(&mut self.host);
    }
    /// A member that stayed has the room now, and this creator goes. The others may still be on
    /// their way to it, on the word of the new host.
    pub fn handed_on(&mut self) { self.handed = true; }
    /// A kept room (`kept_room`): its host is at the main menu and the room carries no game.
    pub fn hold_game(&mut self, on: bool) {
        self.held = on;
    }
    /// Whether the room passes over a message of this kind on this ENet channel unread,
    /// from a member, or from a connection still `admitting`. Admission stays on channel 0
    /// in its own order (Ruling 732): there a returning member's note comes before its Join.
    /// Control from an admitted member is heard on `CONTROL_CHANNEL` only, and nothing
    /// else is heard there: anything on the wrong channel is counted and dropped. A
    /// retiring room admits nobody and hears admitted members' control alone. A frame
    /// between two members is sealed between them: the host cannot tell a vote of the
    /// hand-over from a game packet, so none is forwarded and each is counted. Two members
    /// whose only path to each other is this host cannot finish the hand-over.
    fn passed_over(&mut self, channel: u8, kind: u8, admitting: bool) -> bool {
        let migration = kind == CONTROL_MESSAGE && !admitting;
        if channel != if migration { CONTROL_CHANNEL } else { 0 } {
            self.delivery.rejected += 1;
            self.turned(Turned::Channel);
            return true;
        }
        if !self.retiring || migration { return false; }
        if kind == PAIR_MESSAGE { self.unforwarded += 1; }
        self.delivery.rejected += 1;
        self.turned(Turned::Channel);
        true
    }
    /// How many frames between two members a retiring room did not forward.
    pub fn unforwarded(&self) -> u64 { self.unforwarded }
    fn open(socket: S, port: u16, access: Access, nick: &str, seats: RoomSeats) -> Result<Self, &'static str> {
        let start = Instant::now();
        let pending_limit = pending_limit(&access, seats);
        let host = Host::new(
            ClientSocket { inner: socket, leg: Leg::Room },
            HostSettings {
                peer_limit: usize::from(seats.get()) - 1 + pending_limit,
                channel_limit: crate::model::ROOM_CHANNELS,
                time: Box::new(move || start.elapsed()),
                ..Default::default()
            },
        )
        .map_err(|_| "transport_init")?;
        Ok(Self::open_on(host, port, access, nick, seats))
    }
    fn open_on(host: Host<ClientSocket<S>>, port: u16, access: Access, nick: &str, seats: RoomSeats) -> Self {
        let pending_limit = pending_limit(&access, seats);
        Self {
            profile:Default::default(),
            budget:Default::default(),
            host,
            pending: Vec::with_capacity(pending_limit),
            standing: Vec::new(),
            pending_limit,
            released: Vec::new(),
            identities: Vec::new(),
            lingering: Vec::new(),
            delivery: Delivery::default(),
            reserved: Vec::new(),
            cursor: pool_index(HOST_IP, HOST_IP).unwrap_or(0),
            quarantine: Vec::new(),
            retiring: false,
            held: false,
            handed: false,
            unforwarded: 0,
            game_gate: None,
            #[cfg(target_os = "switch")]
            chair: Vec::new(),
            port, seats, access,
            members: vec![Member {
                peer: None,
                close_destroy: false,
                nick: nick.as_bytes().to_vec(),
                ip: HOST_IP,
                game: crate::model::game_info()[1..].to_vec(),
            }],
        }
    }
    #[cfg(test)]
    fn admit(&mut self, peer: PeerID, body: &[u8]) -> Option<Result<Ip, u8>> { self.admit_from(peer, None, body, &mut ()) }
    #[cfg(test)]
    fn admit_from(&mut self, peer: PeerID, from: Option<&S::Address>, body: &[u8], seats: &mut dyn Seats<S::Address>) -> Option<Result<Ip, u8>> {
        self.admit_with_report(peer, from, body, seats).map(|result| result.map(|(ip, _)| ip))
    }

    /// The authenticated report stays on this dispatch until the guest actually joins.
    fn admit_with_report(&mut self, peer: PeerID, from: Option<&S::Address>, body: &[u8], seats: &mut dyn Seats<S::Address>) -> Option<Result<(Ip, Option<SocketAddrV4>), u8>> {
        if body.len()>MAX_JOIN_BYTES {return None;}
        let mut f = Fields(body);
        let nick = f.string()?;
        let preferred: Ip = f.bytes(4)?.try_into().ok()?;
        let version = f.number()?;
        // What a proof covers: the request from its nickname length to its version.
        let signed = &body[..body.len() - f.0.len()];
        let password = f.string()?;
        let extra = f.string()?;
        let report = f.0;
        let allowed = match self.access {
            Access::Granted(_) => extra.is_empty() && matches!(report.len(), 0 | crate::model::LOCAL_REPORT_BYTES),
            Access::Shared(_) => report.is_empty(),
        };
        if !allowed { return None; }
        if self.members.len() >= usize::from(self.seats.get()) {
            return Some(Err(13));
        }
        // A room by code: the connection must have been challenged and carry a well-formed
        // proof. The proof itself is checked last, when nothing else can turn the Join
        // away, because the admission accepts it once.
        let attach = match &self.access {
            Access::Shared(shared) if password == shared => None,
            Access::Shared(_) => return Some(Err(11)),
            Access::Granted(attaching) => match attaching.iter().find(|attach| attach.peer == peer).zip(from).zip(proof(password)) {
                Some(((attach, from), proof)) => Some((attach.seat, from, attach.challenge, proof)),
                None => return Some(Err(11)),
            },
        };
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
        let reservation = |ip| self.reserved.iter().find(|(_, held)| *held == ip).map(|(seat, _)| *seat);
        let net = self.members[0].ip;
        // A member that left keeps its address from a newcomer that asks for it until the
        // cursor reaches it (Ruling 748): that newcomer is given the next free one instead.
        let quarantined = self.quarantine.iter().any(|(held, _)| *held == preferred);
        let (ip, step) = if preferred == [255; 4] || (quarantined && reservation(preferred).is_none()) {
            let (step, ip) = (1..=POOL)
                .map(|step| (step, pool_address(net, (self.cursor + step) % POOL)))
                // A prior preferred grant need not have advanced the cursor.
                // Do not hand that same quarantined preference back via the fallback.
                .find(|&(_, ip)| ip != preferred && !occupied(ip) && reservation(ip).is_none())?;
            (ip, Some(step))
        } else if let Some(owner) = reservation(preferred) {
            // The authenticated snapshot is authoritative even outside the local pool.
            // The seat proof below is still required for this exact connection.
            if occupied(preferred) || attach.as_ref().is_none_or(|(seat, ..)| *seat != owner) {
                return Some(Err(11));
            }
            (preferred, None)
        } else if !crate::model::fake_ip(preferred) || occupied(preferred) {
            return Some(Err(9));
        } else {
            (preferred, None)
        };
        if version != 1 {
            return Some(Err(10));
        }
        let local = match attach {
            Some((seat, from, challenge, proof)) => {
                let Some(local) = seats.verify_report(seat, from, &challenge, (signed, report), &proof) else { return Some(Err(11)); };
                local
            }
            None => None,
        };
        if let Some(step) = step {
            self.cursor = pool_index(net, ip).unwrap_or(self.cursor);
            // The cursor went `step` addresses round the pool: those it reached are free again.
            self.quarantine.retain_mut(|(_, left)| {
                if *left != u32::MAX { *left = left.saturating_sub(step); }
                *left > 0
            });
        }
        self.members.push(Member {
            peer: Some(peer),
            close_destroy: false,
            nick: nick.to_vec(),
            ip,
            game: vec![0; 16],
        });
        Some(Ok((ip, local)))
    }
    /// The seat a connection of a room by code attaches to.
    fn seat(&self, id: PeerID) -> Option<u64> {
        match &self.access {
            Access::Shared(_) => None,
            Access::Granted(attaching) => attaching.iter().find(|attach| attach.peer == id).map(|attach| attach.seat),
        }
    }
    /// A connection of a room by code is gone or was turned away: its seat is free.
    fn detach(&mut self, id: PeerID) {
        self.identities.retain(|(peer, _)| *peer != id);
        if let Access::Granted(attaching) = &mut self.access {
            if let Some(index) = attaching.iter().position(|attach| attach.peer == id) {
                self.released.push(attaching.swap_remove(index).seat);
            }
        }
    }
    /// A frame on a connection's sealed channel. A member's goes to the admission under
    /// the member's identity. A connection that has not joined has that channel only as a
    /// member of a room that was handed over, and only the admission can tell.
    fn sealed(&mut self, id: PeerID, from: Option<&S::Address>, body: &[u8], seats: &mut dyn Seats<S::Address>) {
        if let Some(&(_, member)) = self.identities.iter().find(|(peer, _)| *peer == id) {
            // 0.3.2 admission: a carried flight is answered in this same pass, in control order.
            // A reply the queue has no room for is not queued, and the member stays (R1259 E).
            let Self { host, budget, .. } = self;
            let mut reply = |wire: &[u8]| {
                let mut message = Vec::with_capacity(1 + wire.len());
                message.push(CONTROL_MESSAGE);
                message.extend_from_slice(wire);
                budget.fits(message.len()) && budget.packet(&message).is_some_and(|packet| host.peer_mut(id).send(channel_of(&message), &packet).is_ok())
            };
            if seats.admission_heard(&member, body, &mut reply) { return; }
            return seats.heard(&member, body);
        }
        // A member that left and owes its vote: that vote only, and nothing else of it.
        if let Some(&(_, member, until)) = self.lingering.iter().find(|(peer, ..)| *peer == id) {
            if !self.retiring && Instant::now() < until { seats.departure_vote(&member, body); }
            return;
        }
        let waiting = self.pending.iter().any(|(peer, _)| *peer == id);
        if self.seat(id).zip(from).is_some_and(|(seat, from)| waiting && seats.returned(seat, from, body)) {
            // An admission step: this connection is the returning member's now.
            self.standing.retain(|p| *p != id);
        } else {
            self.delivery.rejected += 1;
            self.turned(Turned::Unchallenged);
        }
    }
    /// A member is gone: its place in the room is free, and so is its seat.
    fn unseat(&mut self, id: PeerID) -> Option<Ip> {
        self.detach(id);
        self.vacate(id)
    }
    /// A member said it leaves (`model::LEAVING`): the admission freed its seat already,
    /// so nothing is released for this connection again. It is out of the room now, as
    /// at a disconnect; its connection lingers for its vote alone, or is let go. False
    /// when the admission does not know it.
    fn depart(&mut self, id: PeerID, seats: &mut dyn Seats<S::Address>, lost: &mut dyn FnMut(Ip)) -> bool {
        let Some(&(_, member)) = self.identities.iter().find(|(peer, _)| *peer == id) else { return false };
        if self.retiring { return false; }
        let Some(lingers) = seats.departing(&member) else { return false };
        self.identities.retain(|(peer, _)| *peer != id);
        if let Access::Granted(attaching) = &mut self.access { attaching.retain(|attach| attach.peer != id); }
        if lingers {
            self.lingering.push((id, member, Instant::now() + LINGER));
        } else {
            self.host.peer_mut(id).disconnect_now(0);
        }
        if let Some(ip) = self.vacate(id) {
            self.delivery.left += 1;
            lost(ip);
            self.publish_roster(None);
        }
        true
    }
    /// The members that left and still owe their vote.
    pub fn lingering(&self) -> usize { self.lingering.len() }

    /// Only old ENet connections can still carry a vote. These are transport
    /// routes, never seats, admission challenges, roster or game destinations.
    #[cfg(any(test, target_os = "switch"))]
    pub fn vote_routes(&self) -> impl Iterator<Item = (S::Address, Instant)> + '_ {
        self.lingering.iter().filter_map(|(id, _, until)| {
            Some((self.host.get_peer(*id)?.address()?, *until))
        })
    }

    fn vacate(&mut self, id: PeerID) -> Option<Ip> {
        let index = self.members.iter().position(|m| m.peer == Some(id))?;
        let ip = self.members.remove(index).ip;
        // How far the cursor must go to reach it: once round the pool when it stands on it.
        let left = pool_index(self.members[0].ip, ip).map_or(u32::MAX, |at| match (at + POOL - self.cursor) % POOL {
            0 => POOL,
            ahead => ahead,
        });
        self.quarantine.retain(|(held, _)| *held != ip);
        self.quarantine.push((ip, left));
        Some(ip)
    }
    pub fn member_count(&self)->usize { self.members.len() }

    pub fn seats(&self) -> RoomSeats { self.seats }
    pub fn occupancy(&self) -> Occupancy {
        Occupancy { members: self.member_count() as u32, capacity: u32::from(self.seats.get()) }
    }
    fn remove_peer(&mut self, id: PeerID) -> Option<Ip> {
        self.pending.retain(|(p,_)| *p != id);
        self.standing.retain(|p| *p != id);
        self.lingering.retain(|(peer, ..)| *peer != id);
        self.unseat(id)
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
        if self.retiring { return; }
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
            self.unseat(id);
            self.delivery.failures+=1;
            self.disconnect_pending(id);
        }
        admitted
    }

    fn disconnect_pending(&mut self,id:PeerID) {
        self.pending.retain(|(p,_)|*p!=id);
        self.standing.retain(|p|*p!=id);
        self.detach(id);
        self.host.peer_mut(id).disconnect_now(0);
    }

    /// A new connection `id` from the address of a promoted standby connection that took no
    /// admission step: the member returns over the new one (C15). The standing one goes,
    /// and its claim on the seat with it, without releasing the seat: the new connection
    /// is challenged for it as usual and proves itself the same way.
    fn supersede_standing(&mut self, id: PeerID, from: Option<&S::Address>) {
        use rusty_enet::Address as _;
        let Some(from) = from else { return };
        let Some(old) = self.standing.iter().copied().find(|old| *old != id && self.host.peer(*old).address().is_some_and(|at| at.same(from))) else { return };
        self.standing.retain(|p| *p != old);
        self.pending.retain(|(p, _)| *p != old);
        self.identities.retain(|(p, _)| *p != old);
        if let Access::Granted(attaching) = &mut self.access { attaching.retain(|attach| attach.peer != old); }
        // Let go without a word: a disconnect sent to that address reaches the member's new
        // connection, whose transport reads the same address and may carry the same peer and
        // session ids, and would close it. The old end times out by itself.
        self.host.peer_mut(old).reset();
        self.turned(Turned::Superseded);
    }
    fn turned(&mut self, class: Turned) { self.delivery.turned[class as usize] += 1; }
    fn expire(&mut self,now:Instant) {
        while let Some(&(id,_))=self.pending.iter().find(|(_,at)|now>=*at) {
            self.disconnect_pending(id);
            self.delivery.expired+=1;
            self.turned(Turned::Expired);
        }
        // A member that left and did not vote in time: its connection is let go.
        while let Some(index)=self.lingering.iter().position(|(.., until)|now>=*until) {
            let (id, ..)=self.lingering.swap_remove(index);
            // An unacknowledged proposal must not keep an ENet slot past this bound.
            self.host.peer_mut(id).disconnect_now(0);
        }
    }
    fn route(&mut self, source: Option<PeerID>, wire: &[u8]) -> Option<bool> {
        if self.retiring { return None; }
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
        // radio delivers it either way.
        let all = match destination {
            Destination::Flagged => true,
            Destination::SubnetBroadcast => { self.delivery.subnet_broadcast += 1; true }
            Destination::LimitedBroadcast => { self.delivery.limited_broadcast += 1; true }
            _ => false,
        };
        // An address no member holds: a guest's datagram goes to the host's game only, so
        // no other guest gets a copy it was not sent; the host's own goes nowhere. Counted
        // and logged, never a failure: a room admits such a member and records it.
        let unknown = destination == Destination::Other;
        let mut local = unknown && source.is_some();
        if unknown { self.delivery.unknown_dst += 1; }
        let mut sent=0;
        let mut failed=0;
        let mut dropped=0;
        let pkt=self.budget.packet(wire);
        for m in self.members.iter().filter(|m|m.peer!=source && (all || m.ip==to)) {
            if let Some(id)=m.peer {
                // Ruling 1333 C: a member's copy its tunnel's window has no game room for is
                // dropped here, as a lost datagram; it is neither sent nor a failure. Only the
                // game's own datagrams (kind 5) are asked: a Local Wireless message (kind 6)
                // is sent once and must arrive.
                let gate=&mut self.game_gate;
                if wire[0]==5 && gate.as_mut().is_some_and(|gate| self.host.peer_mut(id).address().is_some_and(|to| !gate(&to, wire.len()))) {dropped+=1;continue;}
                if pkt.as_ref().is_some_and(|p|self.host.peer_mut(id).send(0,p).is_ok()) {sent+=1;} else {failed+=1;}
            } else {local=true;}
        }
        if !all && !unknown && !local && sent==0 && failed==0 && dropped==0 {failed=1;}
        self.delivery.failures+=failed;
        self.delivery.partial+=u64::from(failed>0 && (sent>0 || local));
        if failed > 0 || (all && !broadcast) || unknown {
            note.result = if failed > 0 { "send_failed" } else if !unknown { "sent" } else if local { "host_only" } else { "not_sent" };
            self.note(note);
        }
        // Deliver the host's own copy even if another destination refused.
        if failed>0 && !local {None} else {Some(local)}
    }
    /// A frame one member sends another by way of the host: where it goes, and the
    /// message that carries it there. The body is the destination's identity and the frame.
    /// The host does not read the frame. It names the sender itself, from the connection
    /// the frame arrived on, so a member cannot speak under another's identity. None when
    /// the sender or the destination is no member with an identity, when a member
    /// addresses itself, or when the frame is empty or larger than any pair frame.
    fn relayed(&self, source: PeerID, body: &[u8]) -> Option<(PeerID, Vec<u8>)> {
        let (to, frame) = body.split_first_chunk::<MEMBER_ID>()?;
        if frame.is_empty() || frame.len() > PAIR_FRAME_MAX { return None; }
        let from = self.identities.iter().find(|(peer, _)| *peer == source)?.1;
        let target = self.identities.iter().find(|(peer, member)| member == to && *peer != source)?.0;
        let mut message = Vec::with_capacity(1 + MEMBER_ID + frame.len());
        message.push(PAIR_MESSAGE);
        message.extend_from_slice(&from);
        message.extend_from_slice(frame);
        Some((target, message))
    }
    /// Queues the host's sealed `message` on the reliable room channel for the member with
    /// this identity. The host numbers what it seals for a member, and the member takes
    /// nothing after a gap: one message that cannot be queued, or that the host could not
    /// seal (None), would leave the member with a wrong picture of the room for good. The
    /// member leaves instead and can join again; the others then learn who is left. False
    /// when the message was not queued.
    pub fn send_member(&mut self, member: &[u8; MEMBER_ID], message: Option<&[u8]>) -> bool {
        // A member that left and owes its vote is reached until its deadline.
        let peer = self.identities.iter().find(|(_, held)| held == member).map(|(peer, _)| *peer)
            .or_else(|| {
                if self.retiring || message?.first() != Some(&CONTROL_MESSAGE) { return None; }
                self.lingering.iter().find(|(_, held, until)| held == member && Instant::now() < *until).map(|(peer, ..)| *peer)
            });
        let Some(peer) = peer else { return false };
        // A retiring room: only the hand-over's sealed word, and nobody is sent away for
        // anything else that was not sent.
        if self.retiring && message.is_some_and(|message| message.first() != Some(&CONTROL_MESSAGE)) { return false; }
        let sent = message.and_then(|message| Some((channel_of(message), self.budget.packet(message)?)))
            .is_some_and(|(channel, packet)| self.host.peer_mut(peer).send(channel, &packet).is_ok());
        if !sent {
            self.delivery.failures += 1;
            self.host.peer_mut(peer).disconnect_later(0);
        }
        sent
    }
    /// Ruling 1250 Goal A: a pair frame from the creator (`from`) to member `to` on the reliable
    /// room channel, as the host forwards one member's frame to another. A frame that cannot
    /// be queued sends that member away, as for a forwarded frame: it can join again.
    pub fn send_pair(&mut self, from: &[u8; MEMBER_ID], to: &[u8; MEMBER_ID], frame: &[u8]) -> bool {
        // A member that is gone has no connection to queue on. As for the host's own room
        // packet to an address nobody holds: counted, never a failed send.
        let Some(peer) = self.identities.iter().find(|(_, member)| member == to).map(|(peer, _)| *peer) else {
            self.delivery.unknown_dst += 1;
            return true;
        };
        if self.retiring || frame.is_empty() || frame.len() > PAIR_FRAME_MAX { return false; }
        let mut message = Vec::with_capacity(1 + MEMBER_ID + frame.len());
        message.push(PAIR_MESSAGE);
        message.extend_from_slice(from);
        message.extend_from_slice(frame);
        let sent = self.budget.packet(&message).is_some_and(|packet| self.host.peer_mut(peer).send(0, &packet).is_ok());
        if !sent {
            self.delivery.failures += 1;
            self.host.peer_mut(peer).disconnect_later(0);
        }
        sent
    }

    fn note(&mut self, note: RouteNote) {
        if self.delivery.noted < NOTES {
            self.delivery.noted += 1;
            self.delivery.notes.push(note);
        }
    }
    /// Ruling 1007 4: the transport's round trip to the connected member at `address`, in
    /// milliseconds as ENet keeps it; 0 when there is none.
    #[cfg(target_os = "switch")]
    pub fn round_trip(&mut self, address: &S::Address, room_routing: bool) -> RelayLegSample where S::Address: PartialEq {
        let Some(peer) = self.host.peers_mut().find(|peer| peer.connected() && peer.address().as_ref() == Some(address)) else {
            return RelayLegSample::default();
        };
        let ms = |duration: Duration| u16::try_from(duration.as_millis()).unwrap_or(u16::MAX);
        let srtt_ms = ms(peer.round_trip_time());
        if !room_routing || srtt_ms == 0 { return RelayLegSample { srtt_ms, ..RelayLegSample::default() }; }
        let loss = peer.packet_loss().min(rusty_enet::consts::PEER_PACKET_LOSS_SCALE);
        // The shared report accepts per-mille resolution. Rounding up
        // keeps a value just over the loss limit above it.
        let loss_basis_points = ((loss * 1_000).div_ceil(rusty_enet::consts::PEER_PACKET_LOSS_SCALE) * 10) as u16;
        RelayLegSample { srtt_ms, rttvar_ms: ms(peer.round_trip_time_variance()), loss_basis_points }
    }
    pub fn send_room(&mut self, w: &[u8]) -> bool {
        let sent = self.route(None, w).is_some();
        if !sent && w.starts_with(&[6, 5]) {
            // The worker ends the session on a failed reliable send. Keep the AP's
            // exact unsent Destroy for its current recipient until that close.
            if let Some(message) = crate::ldn::Message::read(w) { self.remember_destroy(message); }
        }
        sent
    }

    pub fn has_unsent_destroy(&self) -> bool { self.members.iter().any(|member| member.close_destroy) }

    fn remember_destroy(&mut self, message: crate::ldn::Message<'_>) {
        if message.body != crate::ldn::Body::Destroy || message.broadcast || message.source != self.address() { return; }
        if let Some(member) = self.members.iter_mut().find(|m| m.peer.is_some() && m.ip == message.destination) {
            member.close_destroy = true;
        }
    }

    /// Explicit creator Leave can precede the game's DestroyNetwork. Finish only
    /// this room's own AP. A Destroy already queued by the game is not repeated.
    pub fn finish_native_ap(&mut self, control: &mut crate::ldn::Control) {
        if control.ip() != self.address() { return; }
        if control.state() == crate::ldn::State::Created { let _ = control.destroy(); }
        control.host_updates(|message| self.remember_destroy(message));
    }

    /// Voluntary creator close while the same Local Wireless visit still owns I/O.
    /// Channel zero orders Destroy before CloseRoom. DisconnectLater preserves its
    /// reliable prefix until acknowledged. Service ENet only, without game dispatch.
    pub fn close_ordered(&mut self, mut live: impl FnMut(&mut S) -> bool) {
        let source = self.address();
        for member in &mut self.members {
            let Some(id) = member.peer else { continue };
            if !std::mem::take(&mut member.close_destroy) { continue; }
            let mut wire = [0; 15];
            let destroy = crate::ldn::Message { source, destination: member.ip, broadcast: false, body: crate::ldn::Body::Destroy };
            if let Some(n) = destroy.write(&mut wire) {
                // Bounded terminal traffic, like the close reply below: one fixed
                // packet for this member, even if gameplay used all reliable credit.
                let _ = self.host.peer_mut(id).send(0, &rusty_enet::Packet::reliable(&wire[..n]));
            }
        }
        self.close();
        // A room that was handed over has no good-bye to wait for, but the retirement and its
        // certificate, which every member needs to follow, may still be on their way.
        while (if self.handed { !self.budget.settled() } else { self.members.iter().filter_map(|m| m.peer).any(|id| self.host.peer(id).state() == rusty_enet::PeerState::DisconnectLater) })
            && live(&mut self.host.socket_mut().inner)
        {
            if self.host.service().is_err() { break; }
            std::thread::sleep(Duration::from_millis(1));
        }
    }
    pub fn flush(&mut self) {
        self.host.flush()
    }
    pub fn tick(
        &mut self,
        running: impl Fn() -> bool,
        mut receive: impl FnMut(&[u8], &mut [u8]) -> Option<usize>,
        mut lost: impl FnMut(Ip),
        seats: &mut dyn Seats<S::Address>,
    ) -> Result<(), S::Error> {
        let served = self.serve(running, &mut receive, &mut lost, seats);
        // The admission learns of every seat that became free, also on a pass that failed.
        for seat in self.released.drain(..) { seats.release(seat); }
        seats.retain_voters(&|member| self.lingering.iter().any(|(_, held, _)| held == member));
        served
    }

    fn serve(
        &mut self,
        running: impl Fn() -> bool,
        receive: &mut Receive<'_>,
        lost: &mut dyn FnMut(Ip),
        seats: &mut dyn Seats<S::Address>,
    ) -> Result<(), S::Error> {
        #[cfg(target_os = "switch")]
        self.chair.clear();
        self.expire(Instant::now());
        self.challenge_standing(seats);
        for _ in crate::closing::service_batch(&running) {
            match self.host.service()? {
                None => break,
                Some(Event::Connect {peer,..}) => {
                    let (id, from) = (peer.id(), peer.address());
                    self.supersede_standing(id, from.as_ref());
                    let peer = self.host.peer_mut(id);
                    // The seat hold: a room by code keeps a silent guest's connection for
                    // 10-30 s (model::SEAT_HOLD_MS), so its seat can resume on a new path;
                    // a room by address keeps ENet's stock timeout. A leave still ends it at once.
                    if matches!(self.access, Access::Granted(_)) {
                        peer.set_timeout(0, crate::model::SEAT_HOLD_MS.0, crate::model::SEAT_HOLD_MS.1);
                    }
                    // A room by code answers a connection with its challenge, and only one
                    // from an address a seat is held for.
                    let welcome = if self.retiring || self.pending.len() >= self.pending_limit { Err(Turned::Closed) } else { match &mut self.access {
                        Access::Shared(_) => Ok(()),
                        Access::Granted(attaching) => challenge(&self.budget, attaching, &self.released, peer, seats),
                    } };
                    match welcome {
                        Ok(()) => self.pending.push((id,Instant::now()+ADMISSION_TIME)),
                        Err(class) => {
                            self.delivery.rejected+=1;
                            peer.disconnect_now(0);
                            self.detach(id);
                            self.turned(class);
                        }
                    }
                }
                Some(Event::Disconnect { peer, data }) => {
                    // BATCH 2 (FFI-CHANGES-paths row 3): the core is told the transport ended
                    // this seat (`seat_transport_ended(seat, now)`, separate from a Leave); the
                    // seat hold then ends only after both 10 s and this.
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
                    channel_id,
                    packet,
                }) => {
                    let (id, from) = (peer.id(), peer.address());
                    let Some((&kind, body)) = packet.data().split_first() else {
                        continue;
                    };
                    match kind {
                        // A retiring room hears the hand-over only.
                        _ if { let admitting = self.pending.iter().any(|(p,_)|*p==id); self.passed_over(channel_id, kind, admitting) } => (),
                        _ if self.held && crate::kept_room::game(packet.data()) => (),
                        1 if self.pending.iter().any(|(p,_)|*p==id) => {
                            self.standing.retain(|p| *p != id);
                            match self.admit_with_report(id,from.as_ref(),body,seats) {
                                // The seat lapsed while the request was on its way.
                                Some(Ok(_)) if self.seat(id).is_some_and(|seat| !seats.attached(seat)) => {
                                    self.unseat(id);
                                    self.delivery.rejected+=1;
                                    self.disconnect_pending(id);
                                    self.turned(Turned::SeatLapsed);
                                }
                                Some(Ok((ip, report)))=>{
                                    if self.joined(id,ip) {
                                        match self.seat(id).map(|seat| seats.member_with_report(seat, ip, report)) {
                                            Some(Sealed::Member(member)) => self.identities.push((id, member)),
                                            Some(Sealed::Lost) => {
                                                self.delivery.failures += 1;
                                                self.host.peer_mut(id).disconnect_later(0);
                                            }
                                            Some(Sealed::Unused) | None => (),
                                        }
                                    }
                                }
                                Some(Err(rc))=>{
                                    self.delivery.refused+=1;
                                    self.delivery.refusal=rc;
                                    let status=[rc,0,0,0,1];
                                    let len=if rc==10 {5} else {1};
                                    if self.budget.packet(&status[..len]).is_some_and(|p|self.host.peer_mut(id).send(0,&p).is_ok()) {
                                        self.host.peer_mut(id).disconnect_later(0);
                                    } else {self.delivery.failures+=1;self.disconnect_pending(id);}
                                }
                                None=>{self.delivery.rejected+=1;self.disconnect_pending(id);self.turned(Turned::JoinMalformed);}
                            }
                        }
                        4 if valid_metadata(body) => {
                            if let Some(m)=self.members.iter_mut().find(|m|m.peer==Some(id)) {
                                m.game=body.to_vec();
                                self.publish_roster(None);
                            }
                        }
                        4 => {self.delivery.rejected+=1;self.turned(Turned::Metadata);}
                        // A member's own sealed word to the host, or that of a member
                        // returning to a room that was handed over.
                        // A member that says it leaves: out of the room at once.
                        CONTROL_MESSAGE if body == &LEAVING[1..] => if !self.depart(id, seats, lost) { self.delivery.rejected += 1; self.turned(Turned::Leaving); },
                        CONTROL_MESSAGE => self.sealed(id, from.as_ref(), body, seats),
                        PAIR_MESSAGE => match self.relayed(id, body) {
                            Some((to, message)) => {
                                #[cfg(target_os = "switch")]
                                if let Some(dest) = body.first_chunk::<MEMBER_ID>() {
                                    let frame = &message[1 + MEMBER_ID..];
                                    if frame.get(5) == Some(&(PairKind::Stream as u8))
                                        && matches!(wire_view::classify(frame), Some(FrameView::Pair(view)) if view.kind == PairKind::Stream)
                                    {
                                        self.chair.push((*dest, message));
                                        continue;
                                    }
                                }
                                // The two members number their frames, and neither hands on
                                // what comes after a gap. A frame this host cannot queue
                                // would stop their link for good, with both still in the
                                // room: the member it was for leaves instead and can join
                                // again.
                                if !self.budget.packet(&message).is_some_and(|packet| self.host.peer_mut(to).send(0, &packet).is_ok()) {
                                    self.delivery.failures += 1;
                                    self.host.peer_mut(to).disconnect_later(0);
                                } else if let (Some((from, frame)), Some(dest)) = (message[1..].split_first_chunk::<MEMBER_ID>(), body.first_chunk::<MEMBER_ID>()) {
                                    // The coordinator's own observation of this pair on the hub.
                                    seats.carried(from, dest, frame);
                                }
                            }
                            // Ruling 1250 Goal A: a frame for the creator's own end of a pair.
                            None if self.own_pair(id, body, receive, seats) => (),
                            None => { self.delivery.rejected += 1; self.turned(Turned::Pair); }
                        },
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
            }
        }
        self.own_receive(receive, seats);
        Ok(())
    }

    /// Ruling 1250 Goal A: a pair frame member `source` sent the creator itself. Whether it
    /// was one; its room packet goes to the creator's game as any packet for the host.
    #[inline(never)]
    fn own_pair(&mut self, source: PeerID, body: &[u8], receive: &mut Receive<'_>, seats: &mut dyn Seats<S::Address>) -> bool {
        let Some((to, frame)) = body.split_first_chunk::<MEMBER_ID>() else { return false };
        let Some(from) = self.identities.iter().find(|(peer, _)| *peer == source).map(|(_, member)| *member) else { return false };
        if frame.is_empty() || frame.len() > PAIR_FRAME_MAX { return false; }
        let mut packet = [0; PAIR_FRAME_MAX];
        match seats.own_pair(&from, to, frame, &mut packet) {
            None => false,
            Some(None) => true,
            Some(Some(n)) => {
                self.own_packet(&packet[..n], receive);
                true
            }
        }
    }

    /// Ruling 1250 Goal A: the room packets the creator's own links read on the room socket.
    #[inline(never)]
    fn own_receive(&mut self, receive: &mut Receive<'_>, seats: &mut dyn Seats<S::Address>) {
        let mut packet = [0; PAIR_FRAME_MAX];
        while let Some(n) = seats.own_receive(&mut packet) { self.own_packet(&packet[..n], receive); }
    }

    /// A room packet a creator link opened for the creator's game, handed on as one that came
    /// on the room connection; the game's answer goes out as any.
    #[inline(never)]
    fn own_packet(&mut self, wire: &[u8], receive: &mut Receive<'_>) {
        let mut out = [0; 15 + 0x480];
        if let Some(w) = receive(wire, &mut out).and_then(|n| out.get(..n)) {
            let _queued = self.send_room(w);
            #[cfg(target_os = "switch")]
            if _queued { crate::runtime::room_queued(w); }
        }
    }
    /// Run after the host's own send batch. A withheld copy is a dropped game
    /// datagram; it cannot consume reliable space or displace a newer own send.
    #[inline(never)]
    #[cfg(target_os = "switch")]
    pub(crate) fn chair_turn(&mut self, spare: bool, seats: &mut dyn Seats<S::Address>) -> bool {
        if !spare || self.retiring {
            self.chair.clear();
            return false;
        }
        let Self { chair, host, budget, identities, .. } = self;
        let mut queued = false;
        for (dest, message) in chair.drain(..) {
            if !budget.half_holds(1, message.len()) { break; }
            let Some(to) = identities.iter().find_map(|(peer, member)| (*member == dest).then_some(*peer)) else { continue; };
            let Some((from, frame)) = message[1..].split_first_chunk::<MEMBER_ID>() else { continue; };
            queued |= seats.forward_chair(from, &dest, frame, &mut || {
                budget.packet(&message).is_some_and(|packet| host.peer_mut(to).send(0, &packet).is_ok())
            });
        }
        queued
    }

    pub fn member_addresses(&self) -> impl Iterator<Item=S::Address> + '_ {
        self.members.iter().filter_map(|member| self.host.get_peer(member.peer?).and_then(|peer|peer.address()))
    }
    pub fn socket_mut(&mut self) -> &mut S { &mut self.host.socket_mut().inner }
    pub fn service_disconnect(&mut self) { let _ = self.host.service(); }
    // BATCH 2 (FFI-CHANGES-paths row 8): when the core raises `take_path_restored` for a seat,
    // the creator calls `resend_now()` on that member's ENet peer (`members[..].peer`), as
    // `Client::resend_now` does for the guest. Waits for the seat-keyed API of row 2.
    pub fn close(&mut self) {
        // CloseRoom would end the room for a member that has not moved to its new host yet. It
        // lets this connection go when it moves, or by its timeout.
        if self.handed { return self.host.flush(); }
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
    fn many_joins_go_round_the_rooms_24_skipping_live_members_and_held_addresses() {
        let mut server = Server::with_seats(UdpSocket::bind("127.0.0.1:0").unwrap(), 24872, "pw", "Host", RoomSeats::new(4).unwrap()).unwrap();
        // A returning member's address is held; a member that stays keeps its own.
        server.reserve(9, [192, 168, 1, 3]);
        let stays = server.admit(PeerID(0), &join_request("Stays", "pw")[1..]).unwrap().unwrap();
        assert_eq!(stays, [192, 168, 1, 2]);
        let mut last = pool_index(HOST_IP, stays).unwrap();
        let mut wrapped = false;
        // More joins than the pool has addresses: each takes the next free one after the
        // last given, never the host's, a held one or a live member's, and never one
        // outside the room's /24: after 192.168.1.254 comes 192.168.1.2 again.
        for n in 1..=(2 * POOL as usize + 30) {
            let peer = PeerID(n);
            let ip = server.admit(peer, &join_request(&format!("G{n:06}"), "pw")[1..]).unwrap().unwrap();
            assert_eq!(ip[..3], [192, 168, 1], "join {n}");
            let index = pool_index(HOST_IP, ip).unwrap();
            let mut expected = (last + 1) % POOL;
            while [HOST_IP, [192, 168, 1, 3], stays].contains(&pool_address(HOST_IP, expected)) { expected = (expected + 1) % POOL; }
            assert_eq!(index, expected, "join {n}");
            wrapped |= index < last;
            last = index;
            assert!(server.remove_peer(peer).is_some());
        }
        assert!(wrapped);
        // A member that just left is not followed at once by another with its address.
        let a = server.admit(PeerID(1), &join_request("Again", "pw")[1..]).unwrap().unwrap();
        assert!(server.remove_peer(PeerID(1)).is_some());
        let b = server.admit(PeerID(2), &join_request("Other", "pw")[1..]).unwrap().unwrap();
        assert_ne!(a, b);
    }

    #[test]
    fn a_successor_gives_addresses_round_its_own_24_from_its_own_address() {
        // A successor whose room address is in another /24 (a mixed room's creator chose
        // it) keeps that subnet for every new member, wrapping inside it.
        let own = [192, 168, 7, 250];
        let mut server = Server::handed_over(UdpSocket::bind("127.0.0.1:0").unwrap(), 24872, "Taker", RoomSeats::new(4).unwrap(), own).unwrap();
        // Joins by password here only to reach the address choice without seats.
        server.access = Access::Shared(b"pw".to_vec());
        let mut given = Vec::new();
        for n in 0..8 {
            let ip = server.admit(PeerID(n), &join_request(&format!("Guest{n}"), "pw")[1..]).unwrap().unwrap();
            assert!(server.remove_peer(PeerID(n)).is_some());
            given.push(ip);
        }
        assert_eq!(given, [[192, 168, 7, 251], [192, 168, 7, 252], [192, 168, 7, 253], [192, 168, 7, 254], [192, 168, 7, 1], [192, 168, 7, 2], [192, 168, 7, 3], [192, 168, 7, 4]]);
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

    /// An admission that holds seats by address and accepts one proof per seat: the
    /// challenge, then the signed bytes' length, padded with the seat number.
    struct Held<A = std::net::SocketAddr> {
        seats: Vec<(u64, A)>,
        attached: Vec<u64>,
        released: Vec<u64>,
        challenges: u8,
        verified: u8,
        /// A room that was handed over: the room address each seat's member had.
        returning: Vec<(u64, Ip)>,
        /// The seats whose member proved itself on its kept channel.
        proved: Vec<u64>,
        // The transport rows model both halves of the real return greeting.
        require_key: bool,
        keyed: Vec<u64>,
        /// The identity each seat's member is given once it joined; Unused for the others.
        members: Vec<(u64, [u8; MEMBER_ID])>,
        /// What each member sent the host on its sealed channel, in order.
        heard: Vec<([u8; MEMBER_ID], Vec<u8>)>,
        /// What `departing` answers, and the members that said they leave.
        lingers: Option<bool>,
        departs: Vec<[u8; MEMBER_ID]>,
        /// 0.3.2 admission: the answer to a carried flight (`b"flight"`), and whether each
        /// answer was queued.
        answer: Option<Vec<u8>>,
        answered: Vec<bool>,
    }

    impl<A> Default for Held<A> {
        fn default() -> Self {
            Self { seats: Vec::new(), attached: Vec::new(), released: Vec::new(), challenges: 0, verified: 0, returning: Vec::new(), proved: Vec::new(), require_key: false, keyed: Vec::new(), members: Vec::new(), heard: Vec::new(), lingers: None, departs: Vec::new(), answer: None, answered: Vec::new() }
        }
    }

    impl<A> Held<A> {
        fn proof(seat: u64, challenge: &[u8; CHALLENGE], join: &[u8]) -> String {
            let mut proof = [seat as u8; PROOF];
            proof[..CHALLENGE].copy_from_slice(challenge);
            proof[CHALLENGE] = join.len() as u8;
            proof.iter().map(|byte| format!("{byte:02x}")).collect()
        }
    }

    impl<A: PartialEq + Copy> Seats<A> for Held<A> {
        fn challenge(&mut self, address: &A) -> Option<(u64, [u8; CHALLENGE])> {
            let seat = self.seats.iter().find(|(_, held)| held == address)?.0;
            self.challenges += 1;
            Some((seat, [self.challenges; CHALLENGE]))
        }
        fn verify(&mut self, seat: u64, address: &A, challenge: &[u8; CHALLENGE], join: &[u8], proof: &[u8; PROOF]) -> bool {
            self.verified += 1;
            if let Some((_, had)) = self.returning.iter().find(|(held, _)| *held == seat) {
                // The address the Join asks for follows its nickname.
                let asked = join.get(..4).and_then(|size| join.get(4 + u32::from_be_bytes(size.try_into().ok()?) as usize..)?.get(..4));
                return self.proved.contains(&seat) && asked == Some(&had[..]);
            }
            self.seats.contains(&(seat, *address)) && super::proof(Self::proof(seat, challenge, join).as_bytes()) == Some(*proof)
        }
        fn greeting(&mut self, seat: u64) -> Option<[Box<[u8]>; 2]> {
            (self.require_key && self.returning.iter().any(|(held, _)| *held == seat)).then(|| {
                [1, 2].map(|part| Box::<[u8]>::from([CONTROL_MESSAGE, part]))
            })
        }
        fn returned(&mut self, seat: u64, address: &A, frame: &[u8]) -> bool {
            if !self.seats.contains(&(seat, *address)) { return false; }
            if self.require_key && !self.keyed.contains(&seat) {
                if frame != b"key" { return false; }
                self.keyed.push(seat);
                return true;
            }
            let proved = frame == b"mine";
            if proved { self.proved.push(seat); }
            proved
        }
        fn attached(&mut self, seat: u64) -> bool {
            let held = self.seats.iter().any(|(held, _)| *held == seat);
            if held { self.attached.push(seat); }
            held
        }
        fn release(&mut self, seat: u64) { self.released.push(seat); }
        fn member(&mut self, seat: u64, _: Ip) -> Sealed {
            self.members.iter().find(|(held, _)| *held == seat).map_or(Sealed::Unused, |&(_, member)| Sealed::Member(member))
        }
        fn heard(&mut self, member: &[u8; MEMBER_ID], frame: &[u8]) { self.heard.push((*member, frame.to_vec())); }
        fn admission_heard(&mut self, _: &[u8; MEMBER_ID], frame: &[u8], reply: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            let Some(answer) = self.answer.as_deref().filter(|_| frame == b"flight") else { return false };
            self.answered.push(reply(answer));
            true
        }
        fn departure_vote(&mut self, member: &[u8; MEMBER_ID], frame: &[u8]) { self.heard.push((*member, frame.to_vec())); }
        fn departing(&mut self, member: &[u8; MEMBER_ID]) -> Option<bool> {
            self.departs.push(*member);
            self.lingers
        }
    }

    /// A member that leaves gracefully (Ruling 754 step 4), joined to a real host over
    /// loopback. The host's exchange of its vote is `[1]` from the host, `[2]` back.
    struct Voting { voted: bool, leaves: bool, heard: Vec<Vec<u8>> }
    impl crate::client::Links for Voting {
        fn capacity(&self) -> u8 { RoomSeats::BY_CODE.get() }
        fn control(&mut self, _: std::net::Ipv4Addr, frame: &[u8], send: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), &'static str> {
            self.heard.push(frame.to_vec());
            if frame == [1] { self.voted = send(&[CONTROL_MESSAGE, 2]); }
            Ok(())
        }
        fn relayed(&mut self, _: &[u8], _: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> { None }
        fn route(&mut self, _: &[u8], _: &dyn Fn(usize, usize) -> bool, _: &mut dyn FnMut(&[u8]) -> bool) -> Option<bool> { None }
        fn service(&mut self, _: &mut dyn FnMut(&[u8]) -> bool) {}
        fn direct(&mut self, _: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> { None }
        fn leave(&mut self) -> bool { self.leaves }
        fn voted(&mut self, _: &mut dyn FnMut(&[u8]) -> bool) -> bool { self.voted }
    }

    const VOTER: [u8; MEMBER_ID] = [0xc8; MEMBER_ID];

    /// A host by code and one member of it (seat 7, `VOTER`), joined.
    fn voting(lingers: Option<bool>, leaves: bool) -> (Server<UdpSocket>, crate::client::Client<UdpSocket>, Held) {
        use crate::client::{Client, State};
        let mut server = Server::by_code(UdpSocket::bind("127.0.0.1:0").unwrap(), 24872, "Host", RoomSeats::new(4).unwrap()).unwrap();
        let to = server.socket_mut().local_addr().unwrap();
        let guest = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut held = Held { seats: vec![(7, guest.local_addr().unwrap())], members: vec![(7, VOTER)], lingers, ..Held::default() };
        let prove: crate::client::Prove = Box::new(|challenge: &[u8; CHALLENGE], covered: &[u8]| super::proof(Held::<std::net::SocketAddr>::proof(7, challenge, covered).as_bytes()));
        let mut client = Client::by_code(guest, to, "Guest0", prove).unwrap();
        client.links = Some(Box::new(Voting { voted: false, leaves, heard: Vec::new() }));
        for _ in 0..200 {
            client.tick_room(|| true, |_, _| None);
            server.tick(|| true, |_, _| None, |_| (), &mut held).unwrap();
            std::thread::sleep(Duration::from_millis(5));
            if matches!(client.state, State::Joined(_) | State::End(_)) { break; }
        }
        assert!(matches!(client.state, State::Joined(_)));
        assert_eq!(server.member_count(), 2);
        (server, client, held)
    }

    #[test]
    fn a_member_that_says_it_leaves_is_out_at_once_and_its_link_carries_only_its_vote() {
        let (mut server, mut client, mut held) = voting(Some(true), true);
        let wire = message(HOST_IP, [255; 4], true);
        let (mut asked, mut passes) = (false, 0);
        let lingered = client.linger(Duration::from_secs(5), &mut |_| {
            passes += 1;
            server.tick(|| true, |_, _| None, |_| (), &mut held).unwrap();
            // Once the member is out: game data for the room, then the host's exchange.
            if !asked && server.lingering() == 1 {
                assert!(server.send_room(&wire));
                asked = server.send_member(&VOTER, Some(&[CONTROL_MESSAGE, 1]));
                server.flush();
            }
            true
        });
        // The worker stays on the old channel until the reliable vote has reached the host.
        assert_eq!(held.heard, [(VOTER, vec![2])]);
        assert_eq!((lingered.end, lingered.frames, lingered.bytes), ("delivered", 2, (LEAVING.len() + 2) as u32));
        assert!(lingered.ms < 5_000 && passes > 0);
        for _ in 0..100 {
            server.tick(|| true, |_, _| None, |_| (), &mut held).unwrap();
            if held.heard.len() == 1 { break; }
            std::thread::sleep(Duration::from_millis(5));
        }
        // Out of the room at once: its seat is the admission's again, never released twice.
        assert_eq!((held.departs.as_slice(), server.member_count(), server.delivery.left), (&[VOTER][..], 1, 1));
        assert!(held.released.is_empty());
        // The host heard its vote on its old connection, and it heard nothing but the
        // host's exchange: no game data reached the link.
        assert_eq!(held.heard, [(VOTER, vec![2])]);
        assert_eq!(server.delivery.rejected, 0);
    }

    #[test]
    fn a_carried_flights_answer_without_room_is_dropped_and_the_carrier_stays() {
        // 0.3.2 admission (R1259 E): the creator answers a carrier's flight in the same pass.
        // The answer here is the host's `[1]`, which the member's link answers with `[2]`.
        let (mut server, mut client, mut held) = voting(None, false);
        held.answer = Some(vec![1]);
        let carrier = server.identities.iter().find(|(_, member)| *member == VOTER).unwrap().0;
        let mut pressure = Vec::new();
        for size in [65_536, 128] {
            let data = vec![0; size];
            while let Some(packet) = server.budget.packet(&data) { pressure.push(packet); }
        }
        // No room: the answer is not queued, the flight is not an ordinary sealed frame, and
        // the carrier is neither counted as a failed send nor sent away.
        server.sealed(carrier, None, b"flight", &mut held);
        assert_eq!(held.answered, [false]);
        assert!(held.heard.is_empty());
        assert_eq!((server.delivery.failures, server.delivery.rejected, server.member_count()), (0, 0, 2));
        drop(pressure);
        for _ in 0..20 {
            client.tick_room(|| true, |_, _| None);
            server.tick(|| true, |_, _| None, |_| (), &mut held).unwrap();
            std::thread::sleep(Duration::from_millis(5));
        }
        assert!(matches!(client.state, crate::client::State::Joined(_)));
        assert!(held.heard.is_empty() && server.member_count() == 2);
        // With room again the next flight's answer reaches the carrier on its connection.
        server.sealed(carrier, None, b"flight", &mut held);
        assert_eq!(held.answered, [false, true]);
        for _ in 0..200 {
            server.flush();
            client.tick_room(|| true, |_, _| None);
            server.tick(|| true, |_, _| None, |_| (), &mut held).unwrap();
            if !held.heard.is_empty() { break; }
            std::thread::sleep(Duration::from_millis(5));
        }
        assert_eq!(held.heard, [(VOTER, vec![2])]);
        assert_eq!((server.delivery.failures, server.member_count()), (0, 2));
    }

    #[test]
    fn a_timed_out_room_cannot_hold_a_new_parent_during_its_departure_vote() {
        use crate::kept_room::{ended, KEPT_MS};
        let mode = crate::local_mode::LocalMode::new();
        mode.enter();
        let room = mode.visit().unwrap();
        mode.kept.arm(Some((room.get(), false)));
        mode.kept.exit();
        mode.exit();
        let (mut server, mut client, mut held) = voting(Some(true), true);
        assert_eq!(ended(mode.kept.phase(), 0, KEPT_MS - 1, KEPT_MS, false, true), Some("timeout"));
        let mut taken = None;
        let released = mode.kept.close(|| {
            let result = client.linger(Duration::from_millis(300), &mut |_| {
                server.tick(|| true, |_, _| None, |_| (), &mut held).unwrap();
                if server.lingering() == 1 && taken.is_none() {
                    // The old host has actually unseated us. A new parent comes in now.
                    mode.enter();
                    taken = Some(mode.kept.enter(mode.visit().unwrap().get()));
                }
                mode.permits(Some(room))
            });
            assert_eq!((result.end, result.frames), ("scene", 1));
        });
        assert_eq!(taken, Some(false), "the new Local Wireless parent waited for a seat already surrendered");
        assert!(!released && !mode.kept.held());
    }

    #[test]
    fn a_leaving_members_wait_ends_at_its_bound_on_scene_loss_and_when_the_host_lets_it_go() {
        // Nobody asks for the vote: the bound ends it, with the notice the only frame sent.
        let (mut server, mut client, mut held) = voting(Some(true), true);
        let lingered = client.linger(Duration::from_millis(300), &mut |_| { server.tick(|| true, |_, _| None, |_| (), &mut held).unwrap(); true });
        assert_eq!((lingered.end, lingered.frames, lingered.bytes), ("deadline", 1, LEAVING.len() as u32));
        assert!((300..1_000).contains(&lingered.ms), "{}", lingered.ms);
        // The host sent a proposal but is no longer servicing its socket. An
        // enqueued and flushed vote alone must not be reported as delivered.
        let (mut server, mut client, mut held) = voting(Some(true), true);
        let mut asked = false;
        let lingered = client.linger(Duration::from_millis(300), &mut |_| {
            if !asked {
                server.tick(|| true, |_, _| None, |_| (), &mut held).unwrap();
                if server.lingering() == 1 {
                    asked = server.send_member(&VOTER, Some(&[CONTROL_MESSAGE, 1]));
                    server.flush();
                }
            }
            true
        });
        assert_eq!((lingered.end, lingered.frames), ("deadline", 2));
        assert!(held.heard.is_empty());
        // A scene lost before the first turn allows no notice.
        let (_server, mut client, _) = voting(Some(true), true);
        let lingered = client.linger(Duration::from_secs(5), &mut |_| false);
        assert_eq!((lingered.end, lingered.frames), ("scene", 0));
        // The scene is lost on the third pass.
        let (mut server, mut client, mut held) = voting(Some(true), true);
        let mut passes = 0;
        let lingered = client.linger(Duration::from_secs(5), &mut |_| { passes += 1; server.tick(|| true, |_, _| None, |_| (), &mut held).unwrap(); passes < 3 });
        assert_eq!((lingered.end, lingered.frames, passes), ("scene", 1, 3));
        // The host owes it nothing and lets the connection go: the wait ends with it.
        let (mut server, mut client, mut held) = voting(Some(false), true);
        let lingered = client.linger(Duration::from_secs(5), &mut |_| { server.tick(|| true, |_, _| None, |_| (), &mut held).unwrap(); true });
        assert_eq!((lingered.end, lingered.frames), ("host_gone", 1));
        assert!(lingered.ms < 5_000);
        assert_eq!((server.member_count(), server.lingering()), (1, 0));
        // A member with no vote sends nothing and does not wait.
        let (_, mut client, _) = voting(Some(true), false);
        assert_eq!(client.linger(Duration::from_secs(5), &mut |_| true), crate::client::Lingered { end: "none", ..Default::default() });
    }

    /// Live 2026-12-31: the creator closed its room in the pass in which the new host reported,
    /// and a member that had not moved yet read 'Room closed' and lost the room that went on.
    #[test]
    fn a_creator_whose_room_was_taken_goes_without_ending_it_for_a_member_still_on_its_way() {
        use crate::client::State;
        for handed in [true, false] {
            let (mut server, mut client, _held) = voting(None, false);
            if handed { server.handed_on(); }
            let start = Instant::now();
            let mut turn = || { if matches!(client.state, State::Joined(_)) { client.tick_room(|| true, |_, _| None); } start.elapsed() < Duration::from_millis(500) };
            server.close_ordered(|_| turn());
            while turn() { std::thread::sleep(Duration::from_millis(5)); }
            if handed { assert!(matches!(client.state, State::Joined(_)), "{:?}", client.state); } else { assert_eq!(client.state, State::End("room_closed")); }
        }
        // Every end of the creator's room asks this server, at the Rooms List and at the main menu.
        let worker = include_str!("runtime.rs");
        let turn = &worker[worker.find("fn room_turn(").unwrap()..];
        assert!(turn[..turn.find("\n}\n").unwrap()].contains("if search.transfer(server) == Some(crate::p2p::pairs::Handover::Done) { server.handed_on(); }"));
    }

    /// The creator goes in the pass in which the new host reports. What another member needs to
    /// follow (the retirement and its certificate) went out just before and may be lost on the way.
    #[test]
    fn a_creator_whose_room_was_taken_goes_once_its_last_word_has_arrived() {
        use std::sync::{atomic::{AtomicBool, Ordering::Relaxed}, Arc};
        struct Hears(Arc<AtomicBool>);
        impl crate::client::Links for Hears {
            fn capacity(&self) -> u8 { RoomSeats::BY_CODE.get() }
            fn control(&mut self, _: std::net::Ipv4Addr, frame: &[u8], _: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), &'static str> { self.0.fetch_or(frame == [9], Relaxed); Ok(()) }
            fn relayed(&mut self, _: &[u8], _: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> { None }
            fn route(&mut self, _: &[u8], _: &dyn Fn(usize, usize) -> bool, _: &mut dyn FnMut(&[u8]) -> bool) -> Option<bool> { None }
            fn service(&mut self, _: &mut dyn FnMut(&[u8]) -> bool) {}
            fn direct(&mut self, _: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> { None }
        }
        let (mut server, mut client, _held) = voting(None, false);
        let heard = Arc::new(AtomicBool::new(false));
        client.links = Some(Box::new(Hears(heard.clone())));
        assert!(server.send_member(&VOTER, Some(&[CONTROL_MESSAGE, 9])));
        server.flush();
        // The network loses it.
        std::thread::sleep(Duration::from_millis(20));
        let (mut lost, mut datagrams) = ([0; 2048], 0);
        while client.socket_mut().recv_from(&mut lost).is_ok() { datagrams += 1; }
        assert!(datagrams > 0 && !heard.load(Relaxed));
        server.handed_on();
        let start = Instant::now();
        let bound = Duration::from_secs(5);
        server.close_ordered(|_| { client.tick_room(|| true, |_, _| None); start.elapsed() < bound });
        assert!(heard.load(Relaxed), "the member never learns that the room moved");
        // Still in the room, not told that it closed; and the creator waited no longer than that.
        assert!(matches!(client.state, crate::client::State::Joined(_)) && start.elapsed() < bound, "{:?}", client.state);
        // A member that is gone holds the creator only as long as it may wait.
        assert!(server.send_member(&VOTER, Some(&[CONTROL_MESSAGE, 9])));
        let mut passes = 0;
        server.close_ordered(|_| { passes += 1; passes < 5 });
        assert_eq!(passes, 5);
    }

    #[test]
    fn the_host_lets_a_leaving_members_link_go_at_its_deadline_and_hears_a_notice_from_members_only() {
        let (mut server, mut client, mut held) = voting(Some(true), true);
        // An unknown member's notice frees nothing.
        held.lingers = None;
        let id = server.identities[0].0;
        assert!(!server.depart(id, &mut held, &mut |_| ()));
        assert_eq!(server.member_count(), 2);
        held.lingers = Some(true);
        assert!(server.depart(id, &mut held, &mut |_| ()));
        assert_eq!((server.member_count(), server.lingering()), (1, 1));
        // Reached on the old connection, outside the active gate and game roster.
        let routes: Vec<_> = server.vote_routes().collect();
        assert_eq!(routes.len(), 1);
        assert!(!server.send_member(&VOTER, Some(&[PAIR_MESSAGE, 1])));
        assert_eq!(routes[0].0, client.socket_mut().local_addr().unwrap());
        assert_eq!(server.member_addresses().count(), 0);
        // Reached for its vote until the deadline, then let go.
        assert!(server.send_member(&VOTER, Some(&[CONTROL_MESSAGE, 1])));
        server.expire(Instant::now() + LINGER);
        assert_eq!(server.lingering(), 0);
        assert_eq!(server.host.peer(id).state(), rusty_enet::PeerState::Disconnected);
        assert_eq!(server.vote_routes().count(), 0);
        assert!(!server.send_member(&VOTER, Some(&[CONTROL_MESSAGE, 1])));
    }

    /// What a proof covers of `join_request(nick, ..)`.
    fn signed(nick: &str) -> Vec<u8> {
        let request = join_request(nick, "");
        request[1..request.len() - 8].to_vec()
    }

    #[test]
    fn sh1_report_reaches_only_the_negotiated_admission_with_exact_wire_length() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let from = sock.local_addr().unwrap();
        let mut server = Server::by_code(sock, 0, "Host", RoomSeats::BY_CODE).unwrap();
        let mut held = Held { seats: vec![(7, from)], ..Held::default() };
        let challenge = [0xa1; CHALLENGE];
        let Access::Granted(attaching) = &mut server.access else { panic!("a room by code") };
        attaching.push(Attach { peer: PeerID(0), seat: 7, challenge });
        let mut join = crate::model::proved_join_with_report("Guest0", &[0x48; crate::model::LOCAL_REPORT_BYTES], |covered| {
            super::proof(Held::<std::net::SocketAddr>::proof(7, &challenge, covered).as_bytes())
        }).unwrap();
        // A legacy admission cannot silently strip a purported report. A short report
        // also never reaches the attachment proof verifier.
        assert!(matches!(server.admit_with_report(PeerID(0), Some(&from), &join[1..], &mut held), Some(Err(11))));
        join.pop();
        assert!(server.admit_with_report(PeerID(0), Some(&from), &join[1..], &mut held).is_none());
        assert_eq!(held.verified, 0);
    }

    #[test]
    fn a_room_by_code_seats_each_guest_only_with_its_own_credential_from_its_own_address() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut server = Server::by_code(sock, 24872, "Host", RoomSeats::new(4).unwrap()).unwrap();
        let [first, second, third]: [std::net::SocketAddr; 3] = ["203.0.113.5:4000", "203.0.113.5:4001", "198.51.100.7:4000"].map(|a| a.parse().unwrap());
        let mut held = Held { seats: vec![(7, first), (8, second)], ..Held::default() };
        let (one, two) = ([0xa1; CHALLENGE], [0xb2; CHALLENGE]);
        let Access::Granted(attaching) = &mut server.access else { panic!("a room by code") };
        attaching.push(Attach { peer: PeerID(0), seat: 7, challenge: one });
        attaching.push(Attach { peer: PeerID(1), seat: 8, challenge: two });
        let good = Held::<std::net::SocketAddr>::proof(7, &one, &signed("Guest0"));
        let join = |server: &mut Server<UdpSocket>, held: &mut Held, peer: usize, from: Option<&std::net::SocketAddr>, nick: &str, password: &str| {
            server.admit_from(PeerID(peer), from, &join_request(nick, password)[1..], held)
        };
        // No proof, the room's old kind of password, another seat's proof, a proof for
        // another challenge or another nickname, the right proof from another address or
        // port or from an address the transport does not know, and a connection that was
        // never challenged: all are turned away.
        // A code room never carries the ordinary verification token. Its bytes are
        // outside the signed prefix, so reject them before asking for the proof.
        let mut extra = join_request("Guest0", &good);
        extra.pop();
        extra.extend([1, 0]);
        assert_eq!(server.admit_from(PeerID(0), Some(&first), &extra[1..], &mut held), None);
        assert_eq!(held.verified, 0);
        let other_seat = Held::<std::net::SocketAddr>::proof(8, &one, &signed("Guest0"));
        let other_challenge = Held::<std::net::SocketAddr>::proof(7, &two, &signed("Guest0"));
        let other_nick = Held::<std::net::SocketAddr>::proof(7, &one, &signed("Guest00"));
        for (peer, from, password) in [
            (0, Some(&first), ""), (0, Some(&first), "pw"), (0, Some(&first), other_seat.as_str()),
            (0, Some(&first), other_challenge.as_str()), (0, Some(&first), other_nick.as_str()),
            (0, Some(&second), good.as_str()), (0, Some(&third), good.as_str()), (0, None, good.as_str()),
            (2, Some(&first), good.as_str()),
        ] {
            assert_eq!(join(&mut server, &mut held, peer, from, "Guest0", password), Some(Err(11)), "{peer} {from:?} {password}");
        }
        assert_eq!(join(&mut server, &mut held, 0, Some(&first), "Guest0", &good.to_uppercase()), Some(Err(11)), "lowercase only");
        assert_eq!(join(&mut server, &mut held, 0, Some(&first), "Guest0", &good), Some(Ok([192, 168, 1, 2])));
        let second_proof = Held::<std::net::SocketAddr>::proof(8, &two, &signed("Guest1"));
        assert_eq!(join(&mut server, &mut held, 1, Some(&second), "Guest1", &second_proof), Some(Ok([192, 168, 1, 3])));
        assert_eq!(server.occupancy().to_string(), "3/4");
        let packet = server.roster_packet().unwrap();
        let ip = server.members[1].ip;
        let assignment = [2, ip[0], ip[1], ip[2], ip[3]];
        use crate::model::{Membership, Reply};
        let mut roster = server.occupancy();
        for (one, two) in [(packet.data(), &assignment[..]), (&assignment[..], packet.data())] {
            let mut waiting = Membership::new("Guest0".into());
            assert_eq!(waiting.observe(one, &mut roster), Some(Reply::Other));
            assert_eq!(waiting.observe(two, &mut roster), Some(Reply::Joined(ip.into())));
        }
        for name in ["Missing", "Guest1"] {
            let mut waiting = Membership::new(name.into());
            assert_eq!(waiting.observe(&assignment, &mut roster), Some(Reply::Other));
            assert_ne!(waiting.observe(packet.data(), &mut roster), Some(Reply::Joined(ip.into())));
        }
        assert_eq!((server.seat(PeerID(0)), server.seat(PeerID(1)), server.seat(PeerID(2))), (Some(7), Some(8), None));
        // A member that leaves frees its own seat only, and the admission is told once.
        assert_eq!(server.remove_peer(PeerID(0)), Some([192, 168, 1, 2]));
        assert_eq!((server.released.as_slice(), server.seat(PeerID(0)), server.seat(PeerID(1))), (&[7][..], None, Some(8)));
        assert_eq!(server.remove_peer(PeerID(0)), None);
        assert_eq!(server.released, [7]);
        // A room with a shared password asks no admission.
        let mut shared = Server::new(UdpSocket::bind("127.0.0.1:0").unwrap(), 24873, "pw", "Host").unwrap();
        assert_eq!(shared.admit_from(PeerID(0), Some(&first), &join_request("Guest0", "pw")[1..], &mut held), Some(Ok([192, 168, 1, 2])));
        assert_eq!(shared.seat(PeerID(0)), None);
    }

    struct Quiet;
    impl Socket for Quiet {
        type Address = std::net::SocketAddr;
        type Error = std::io::Error;
        fn send(&mut self, _: Self::Address, bytes: &[u8]) -> Result<usize, Self::Error> { Ok(bytes.len()) }
        fn receive(&mut self, _: &mut [u8; rusty_enet::MTU_MAX]) -> Result<Option<(Self::Address, rusty_enet::PacketReceived)>, Self::Error> { Ok(None) }
    }

    #[test]
    fn a_freed_preference_at_the_next_cursor_position_is_not_reissued_by_the_fallback() {
        let mut server = Server::by_code(Quiet, 24872, "Host", RoomSeats::MAX).unwrap();
        let here = std::net::SocketAddr::from(([127, 0, 0, 1], 5000));
        let old = pool_address(HOST_IP, server.cursor + 1);
        let next = pool_address(HOST_IP, server.cursor + 2);
        let mut held = Held { seats: vec![(7, here), (8, here)], ..Held::default() };
        for (peer, seat, nick, expected) in [(PeerID(0), 7, "First", old), (PeerID(1), 8, "Second", next)] {
            let challenge = [seat as u8; CHALLENGE];
            let Access::Granted(table) = &mut server.access else { unreachable!() };
            table.push(Attach { peer, seat, challenge });
            let mut prefix = signed(nick);
            let at = 4 + nick.len();
            prefix[at..at + 4].copy_from_slice(&old);
            let mut join = join_request(nick, &Held::<std::net::SocketAddr>::proof(seat, &challenge, &prefix));
            join[1..1 + prefix.len()].copy_from_slice(&prefix);
            assert_eq!(server.admit_from(peer, Some(&here), &join[1..], &mut held), Some(Ok(expected)));
            if seat == 7 { assert_eq!(server.unseat(peer), Some(old)); }
        }
        assert!(server.send_room(&message(HOST_IP, old, false)));
        assert_eq!((server.delivery.unknown_dst, server.delivery.failures), (1, 0));
    }

    #[test]
    fn a_reserved_address_outside_the_local_pool_belongs_only_to_its_snapshot_seat() {
        let mut server = Server::handed_over(Quiet, 24872, "Taker", RoomSeats::MAX, [10, 13, 0, 2]).unwrap();
        let peer = PeerID(0);
        let here = std::net::SocketAddr::from(([127, 0, 0, 1], 5000));
        let address = [10, 13, 0, 3];
        server.reserve(7, address);
        let mut seats = Held { seats: vec![(7, here)], returning: vec![(7, address)], proved: vec![7], ..Held::default() };
        let Access::Granted(table) = &mut server.access else { unreachable!() };
        table.push(Attach { peer, seat: 7, challenge: [1; CHALLENGE] });
        // Even a valid proof for another seat cannot appropriate a reservation.
        let other = [192, 168, 1, 5];
        server.reserve(8, other);
        seats.returning[0].1 = other;
        let wrong = crate::model::returning_join("Guest0", other.into());
        assert_eq!(server.admit_from(peer, Some(&here), &wrong[1..], &mut seats), Some(Err(11)));
        seats.returning[0].1 = address;
        let join = crate::model::returning_join("Guest0", address.into());
        assert_eq!(server.admit_from(peer, Some(&here), &join[1..], &mut seats), Some(Ok(address)));
        // Ruling 748: once it has left, it is still given its own reserved address on its return.
        assert_eq!(server.unseat(peer), Some(address));
        let Access::Granted(table) = &mut server.access else { unreachable!() };
        table.push(Attach { peer, seat: 7, challenge: [1; CHALLENGE] });
        assert_eq!(server.admit_from(peer, Some(&here), &join[1..], &mut seats), Some(Ok(address)));
    }

    #[test]
    fn a_member_of_a_room_that_was_handed_over_returns_to_its_own_address_only_once_it_proved_itself() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut server = Server::handed_over(sock, 24872, "Taker", RoomSeats::new(4).unwrap(), [192, 168, 1, 3]).unwrap();
        // The room goes on under the address its new host had as a guest.
        assert_eq!(server.members[0].ip, [192, 168, 1, 3]);
        let [first, second]: [std::net::SocketAddr; 2] = ["203.0.113.5:4000", "198.51.100.7:4000"].map(|a| a.parse().unwrap());
        let mut held = Held { seats: vec![(7, first), (8, second)], returning: vec![(7, [192, 168, 1, 2]), (8, [192, 168, 1, 4])], ..Held::default() };
        let Access::Granted(attaching) = &mut server.access else { panic!("a room by code") };
        attaching.push(Attach { peer: PeerID(0), seat: 7, challenge: [0xa1; CHALLENGE] });
        attaching.push(Attach { peer: PeerID(1), seat: 8, challenge: [0xb2; CHALLENGE] });
        for peer in 0..2 { server.pending.push((PeerID(peer), Instant::now() + ADMISSION_TIME)); }
        // A returning member's Join carries no proof of the code and asks for an address.
        let request = |nick: &str, ip: Ip| crate::model::returning_join(nick, ip.into());
        // Byte for byte an ordinary Join with that address and 64 zeros for a password.
        let mut plain = join_request("Guest0", &"0".repeat(2 * PROOF));
        plain[11..15].copy_from_slice(&[192, 168, 1, 2]);
        assert_eq!(request("Guest0", [192, 168, 1, 2]), plain);
        let own = request("Guest0", [192, 168, 1, 2]);
        // Before it proved itself it is nobody.
        assert_eq!(server.admit_from(PeerID(0), Some(&first), &own[1..], &mut held), Some(Err(11)));
        // A frame that does not open, the right frame from another member's address, and
        // one on a connection that was never challenged prove nothing.
        server.sealed(PeerID(0), Some(&first), b"other", &mut held);
        server.sealed(PeerID(0), Some(&second), b"mine", &mut held);
        server.sealed(PeerID(2), Some(&first), b"mine", &mut held);
        assert_eq!((server.delivery.rejected, held.proved.len()), (3, 0));
        server.sealed(PeerID(0), Some(&first), b"mine", &mut held);
        assert_eq!((server.delivery.rejected, held.proved.as_slice()), (3, &[7][..]));
        // It returns to the address it had: not to another member's, and not to a free one.
        assert_eq!(server.admit_from(PeerID(0), Some(&first), &request("Guest0", [192, 168, 1, 4])[1..], &mut held), Some(Err(11)));
        assert_eq!(server.admit_from(PeerID(0), Some(&first), &join_request("Guest0", &"0".repeat(2 * PROOF))[1..], &mut held), Some(Err(11)));
        assert_eq!(server.admit_from(PeerID(0), Some(&first), &own[1..], &mut held), Some(Ok([192, 168, 1, 2])));
        // The other member's connection proved nothing and stays out.
        assert_eq!(server.admit_from(PeerID(1), Some(&second), &request("Guest1", [192, 168, 1, 4])[1..], &mut held), Some(Err(11)));
        assert_eq!(server.occupancy().to_string(), "2/4");
        assert_eq!(server.address(), [192, 168, 1, 3]);
        // A player that joins by the code meanwhile is given the first address that is
        // neither in use nor one a member that stayed has yet to return to.
        for ip in [[192, 168, 1, 1], [192, 168, 1, 4], [192, 168, 1, 4]] { server.reserve(8, ip); }
        let third: std::net::SocketAddr = "192.0.2.9:4000".parse().unwrap();
        held.seats.push((9, third));
        let Access::Granted(attaching) = &mut server.access else { panic!("a room by code") };
        attaching.push(Attach { peer: PeerID(3), seat: 9, challenge: [0xc3; CHALLENGE] });
        let proof = Held::<std::net::SocketAddr>::proof(9, &[0xc3; CHALLENGE], &signed("Guest9"));
        assert_eq!(server.admit_from(PeerID(3), Some(&third), &join_request("Guest9", &proof)[1..], &mut held), Some(Ok([192, 168, 1, 5])));
        // The member that stayed still returns to its own.
        server.sealed(PeerID(1), Some(&second), b"mine", &mut held);
        assert_eq!(server.admit_from(PeerID(1), Some(&second), &request("Guest1", [192, 168, 1, 4])[1..], &mut held), Some(Ok([192, 168, 1, 4])));
        assert_eq!(server.occupancy().to_string(), "4/4");
        // After it joined, its sealed frames are a member's: none here, it has no identity
        // until the admission gives it one.
        server.identities.push((PeerID(0), [9; MEMBER_ID]));
        server.sealed(PeerID(0), Some(&first), b"mine", &mut held);
        assert_eq!((server.delivery.rejected, held.proved.len()), (3, 2));
    }

    #[test]
    fn a_frame_between_two_members_is_forwarded_unread_under_the_senders_own_identity() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut server = Server::by_code(sock, 24872, "Host", RoomSeats::new(4).unwrap()).unwrap();
        let (a, b, c) = ([0xa0; MEMBER_ID], [0xb0; MEMBER_ID], [0xc0; MEMBER_ID]);
        server.identities = vec![(PeerID(1), a), (PeerID(2), b)];
        let message = |to: [u8; MEMBER_ID], frame: &[u8]| [&to[..], frame].concat();
        let relayed = |server: &Server<UdpSocket>, source: usize, body: &[u8]| server.relayed(PeerID(source), body).map(|(to, sent)| (to.0, sent));
        // A to B: B gets the frame as it was, behind A's identity.
        assert_eq!(relayed(&server, 1, &message(b, b"sealed")), Some((2, [&[PAIR_MESSAGE][..], &a[..], b"sealed"].concat())));
        // The identity a member writes is the destination only: naming itself, a stranger
        // or nobody sends nothing, and so does a connection without an identity.
        assert_eq!(relayed(&server, 1, &message(a, b"sealed")), None);
        assert_eq!(relayed(&server, 1, &message(c, b"sealed")), None);
        assert_eq!(relayed(&server, 3, &message(a, b"sealed")), None);
        assert_eq!(relayed(&server, 1, &b[..]), None, "no frame");
        assert_eq!(relayed(&server, 1, &b[..MEMBER_ID - 1]), None);
        // The largest pair frame passes and one byte more does not.
        assert!(relayed(&server, 1, &message(b, &[7; PAIR_FRAME_MAX])).is_some());
        assert_eq!(relayed(&server, 1, &message(b, &[7; PAIR_FRAME_MAX + 1])), None);
        // The host's own sealed word to a member: one that cannot be queued, or that the
        // host could not seal, counts and sends that member away. A stranger gets nothing.
        assert!(!server.send_member(&c, Some(b"sealed")));
        assert_eq!(server.delivery.failures, 0);
        assert!(!server.send_member(&a, Some(b"sealed")) && !server.send_member(&a, None));
        assert_eq!(server.delivery.failures, 2);
        // A member that left is no destination and no sender any more.
        server.detach(PeerID(2));
        assert_eq!(relayed(&server, 1, &message(b, b"sealed")), None);
        assert_eq!(relayed(&server, 2, &message(a, b"sealed")), None);
    }
    #[test]
    fn a_pair_frame_for_a_member_that_left_is_no_failed_send() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut server = Server::by_code(sock, 24872, "Host", RoomSeats::new(4).unwrap()).unwrap();
        let (creator, gone) = ([0xc0; MEMBER_ID], [0xa0; MEMBER_ID]);
        // The creator's game still sends to a member whose connection just ended.
        assert!(server.send_pair(&creator, &gone, b"sealed"));
        assert_eq!((server.delivery.unknown_dst, server.delivery.failures), (1, 0));
    }

    #[test]
    fn a_retiring_room_carries_the_hand_over_and_nothing_else() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut server = Server::by_code(sock, 24872, "Host", RoomSeats::new(4).unwrap()).unwrap();
        let (a, b) = ([0xa0; MEMBER_ID], [0xb0; MEMBER_ID]);
        server.identities = vec![(PeerID(1), a), (PeerID(2), b)];
        let (host, guest) = (HOST_IP, [192, 168, 1, 2]);
        // In the room's ordinary life the host's own Local Wireless message is routed.
        assert!(server.send_room(&message(host, [255; 4], true)));
        server.retire();
        // From here no game packet and no Local Wireless message leaves or is forwarded,
        // whoever it is from and whoever it is for.
        assert!(!server.send_room(&message(host, [255; 4], true)));
        assert!(!server.send_room(&message(host, guest, false)));
        assert_eq!(server.route(Some(PeerID(1)), &message(guest, host, false)), None);
        assert!(server.delivery.notes.is_empty() && server.delivery.spoofed == 0);
        // No roster either.
        server.publish_roster(None);
        // The host's word to a member: the hand-over's sealed frame is still tried (no
        // connection here, so it counts as one that could not be queued); anything else
        // is not, and sends nobody away.
        let failures = server.delivery.failures;
        assert!(!server.send_member(&a, Some(&[CONTROL_MESSAGE, 1, 2, 3])));
        assert_eq!(server.delivery.failures, failures + 1);
        for other in [&[PAIR_MESSAGE, 1][..], &[5, 1], &[6, 1], &[2], &[]] {
            assert!(!server.send_member(&b, Some(other)));
        }
        assert_eq!(server.delivery.failures, failures + 1);
    }
    #[test]
    fn a_retired_rooms_peers_send_no_ping_in_the_hand_overs_twenty_seconds() {
        use std::{collections::VecDeque, net::{Ipv4Addr, SocketAddrV4}, sync::{atomic::{AtomicU64, Ordering::Relaxed}, Arc, Mutex}};
        type Queue = Arc<Mutex<VecDeque<(SocketAddrV4, Vec<u8>)>>>;
        /// One end of an in-memory link; what this end sends is kept in `sent`.
        struct End { at: SocketAddrV4, to: Queue, from: Queue, sent: Queue }
        impl Socket for End {
            type Address = SocketAddrV4;
            type Error = std::io::Error;
            fn send(&mut self, _: SocketAddrV4, bytes: &[u8]) -> Result<usize, Self::Error> {
                self.to.lock().unwrap().push_back((self.at, bytes.to_vec()));
                self.sent.lock().unwrap().push_back((self.at, bytes.to_vec()));
                Ok(bytes.len())
            }
            fn receive(&mut self, buffer: &mut [u8; rusty_enet::MTU_MAX]) -> Result<Option<(SocketAddrV4, rusty_enet::PacketReceived)>, Self::Error> {
                let Some((from, bytes)) = self.from.lock().unwrap().pop_front() else { return Ok(None) };
                buffer[..bytes.len()].copy_from_slice(&bytes);
                Ok(Some((from, rusty_enet::PacketReceived::Complete(bytes.len()))))
            }
        }
        /// Whether a datagram holds a PING command (ENet command 5).
        fn pings(bytes: &[u8]) -> bool {
            let mut at = if bytes[0] & 0x80 != 0 { 4 } else { 2 };
            while at < bytes.len() {
                let command = bytes[at] & 15;
                if command == 5 { return true; }
                at += match command { 1 | 4 => 8, 2 => 48, 3 => 44, 6 => 6 + usize::from(u16::from_be_bytes([bytes[at + 4], bytes[at + 5]])), _ => return false };
            }
            false
        }
        for retired in [false, true] {
            let clock = Arc::new(AtomicU64::new(0));
            let (to_host, to_guest, sent) = (Queue::default(), Queue::default(), Queue::default());
            let (host_at, guest_at) = (SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1), SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2));
            let settings = |clock: &Arc<AtomicU64>| { let clock = clock.clone(); HostSettings { peer_limit: 2, channel_limit: crate::model::ROOM_CHANNELS, time: Box::new(move || Duration::from_millis(clock.load(Relaxed))), ..Default::default() } };
            let mut host = Host::new(End { at: host_at, to: to_guest.clone(), from: to_host.clone(), sent: sent.clone() }, settings(&clock)).unwrap();
            let mut guest = Host::new(End { at: guest_at, to: to_host.clone(), from: to_guest.clone(), sent: Queue::default() }, settings(&clock)).unwrap();
            guest.connect(host_at, crate::model::ROOM_CHANNELS, 0).unwrap();
            for _ in 0..20 {
                while host.service().unwrap().is_some() {}
                while guest.service().unwrap().is_some() {}
                clock.fetch_add(10, Relaxed);
            }
            assert_eq!(host.peers_mut().filter(|peer| peer.connected()).count(), 1);
            if retired { quiet(&mut host); }
            sent.lock().unwrap().clear();
            // The guest stays silent, as a member whose ENet heard nothing it must answer:
            // only the host could ping. Twenty seconds in 100 ms passes.
            for _ in 0..200 {
                clock.fetch_add(100, Relaxed);
                while host.service().unwrap().is_some() {}
                to_host.lock().unwrap().clear();
            }
            let pinged = sent.lock().unwrap().iter().any(|(_, bytes)| pings(bytes));
            assert_eq!(pinged, !retired, "retired={retired}");
        }
    }    /// Today's behaviour, fixed here so that a change to it shows: a retiring host does
    /// not forward a frame between two members, vote or not, and counts each one.
    #[test]
    fn a_retiring_room_forwards_no_frame_between_two_members_and_counts_each() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut server = Server::by_code(sock, 24872, "Host", RoomSeats::new(4).unwrap()).unwrap();
        // An ordinary room passes nothing over.
        for kind in [1, 4, 5, 6, PAIR_MESSAGE] { assert!(!server.passed_over(0, kind, false), "{kind}"); }
        assert!(!server.passed_over(CONTROL_CHANNEL, CONTROL_MESSAGE, false));
        assert_eq!((server.unforwarded(), server.delivery.rejected), (0, 0));
        server.retire();
        // The members' sealed word to the host is heard; everything else is passed over.
        assert!(!server.passed_over(CONTROL_CHANNEL, CONTROL_MESSAGE, false));
        for kind in [1, 4, 5, 6] { assert!(server.passed_over(0, kind, false), "{kind}"); }
        assert_eq!((server.unforwarded(), server.delivery.rejected), (0, 4));
        // A frame between two members is passed over like a game packet, and counted.
        assert!(server.passed_over(0, PAIR_MESSAGE, false) && server.passed_over(0, PAIR_MESSAGE, false));
        assert_eq!((server.unforwarded(), server.delivery.rejected), (2, 6));
    }
    #[test]
    fn member_control_is_heard_on_channel_one_only_and_a_retiring_room_drops_channel_zero() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut server = Server::by_code(sock, 24872, "Host", RoomSeats::new(4).unwrap()).unwrap();
        // Control on the room data channel, and room data on the control channel, are
        // dropped and counted, in an ordinary room as in a retiring one; nothing is forwarded.
        assert!(server.passed_over(0, CONTROL_MESSAGE, false));
        for kind in [1, 4, 5, 6, PAIR_MESSAGE] { assert!(server.passed_over(CONTROL_CHANNEL, kind, false), "{kind}"); }
        assert_eq!((server.unforwarded(), server.delivery.rejected), (0, 6));
        // Admission is channel 0 alone (Ruling 732): a returning member's note and its Join
        // are heard there; its control or Join on the control channel is not.
        assert!(!server.passed_over(0, CONTROL_MESSAGE, true) && !server.passed_over(0, 1, true));
        assert!(server.passed_over(CONTROL_CHANNEL, CONTROL_MESSAGE, true) && server.passed_over(CONTROL_CHANNEL, 1, true));
        assert_eq!(server.delivery.rejected, 8);
        server.retire();
        // Retiring: channel-one control is heard; all of channel zero is dropped, control too,
        // and nobody's admission is heard.
        assert!(!server.passed_over(CONTROL_CHANNEL, CONTROL_MESSAGE, false));
        for kind in [1, 4, 5, 6, CONTROL_MESSAGE] { assert!(server.passed_over(0, kind, false), "{kind}"); }
        assert!(server.passed_over(CONTROL_CHANNEL, PAIR_MESSAGE, false));
        assert!(server.passed_over(0, CONTROL_MESSAGE, true) && server.passed_over(CONTROL_CHANNEL, CONTROL_MESSAGE, true));
        assert_eq!((server.unforwarded(), server.delivery.rejected), (0, 16));
    }
    #[test]
    fn a_host_and_a_member_by_code_carry_control_on_channel_one_and_game_data_on_channel_zero() {
        use crate::client::{Client, Links, State};
        use std::{cell::RefCell, net::Ipv4Addr, rc::Rc};
        /// Links that keep each control frame the host sent, and send one of their own once.
        struct Kept(Rc<RefCell<Vec<Vec<u8>>>>, bool);
        impl Links for Kept {
            fn capacity(&self) -> u8 { RoomSeats::BY_CODE.get() }
            fn control(&mut self, _: Ipv4Addr, frame: &[u8], _: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), &'static str> {
                self.0.borrow_mut().push(frame.to_vec());
                Ok(())
            }
            fn relayed(&mut self, _: &[u8], _: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> { None }
            fn route(&mut self, _: &[u8], _: &dyn Fn(usize, usize) -> bool, _: &mut dyn FnMut(&[u8]) -> bool) -> Option<bool> { None }
            fn service(&mut self, send: &mut dyn FnMut(&[u8]) -> bool) {
                if !self.1 { self.1 = send(&[CONTROL_MESSAGE, 9, 9]); }
            }
            fn direct(&mut self, _: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> { None }
        }
        let mut server = Server::by_code(UdpSocket::bind("127.0.0.1:0").unwrap(), 24872, "Host", RoomSeats::new(4).unwrap()).unwrap();
        let to = server.socket_mut().local_addr().unwrap();
        let guest = UdpSocket::bind("127.0.0.1:0").unwrap();
        let identity = [0xc7; MEMBER_ID];
        let mut held = Held { seats: vec![(7, guest.local_addr().unwrap())], members: vec![(7, identity)], ..Held::default() };
        let prove: crate::client::Prove = Box::new(|challenge: &[u8; CHALLENGE], covered: &[u8]| super::proof(Held::<std::net::SocketAddr>::proof(7, challenge, covered).as_bytes()));
        let mut client = Client::by_code(guest, to, "Guest0", prove).unwrap();
        let control = Rc::new(RefCell::new(Vec::new()));
        client.links = Some(Box::new(Kept(control.clone(), false)));
        let mut game: Vec<Vec<u8>> = Vec::new();
        let turn = |server: &mut Server<UdpSocket>, client: &mut Client<UdpSocket>, held: &mut Held, game: &mut Vec<Vec<u8>>| {
            client.tick_room(|| true, |wire, _| { game.push(wire.to_vec()); None });
            server.tick(|| true, |_, _| None, |_| (), held).unwrap();
            std::thread::sleep(Duration::from_millis(5));
        };
        for _ in 0..200 {
            turn(&mut server, &mut client, &mut held, &mut game);
            if matches!(client.state, State::Joined(_) | State::End(_)) { break; }
        }
        assert_eq!(client.state, State::Joined(Ipv4Addr::new(192, 168, 1, 2)));
        // The host's sealed word goes on channel 1 and a game packet on channel 0; the
        // member's own sealed word comes back on channel 1. The client hears control on
        // channel 1 only and game data on channel 0 only, and so does the host.
        assert!(server.send_member(&identity, Some(&[CONTROL_MESSAGE, 1, 2, 3])));
        let wire = message(HOST_IP, [255; 4], true);
        assert!(server.send_room(&wire));
        server.flush();
        for _ in 0..200 {
            turn(&mut server, &mut client, &mut held, &mut game);
            if !control.borrow().is_empty() && !game.is_empty() && !held.heard.is_empty() { break; }
        }
        assert_eq!(*control.borrow(), [vec![1, 2, 3]]);
        assert_eq!(game, [wire.to_vec()]);
        assert_eq!(held.heard, [(identity, vec![9, 9])]);
        assert_eq!(server.delivery.rejected, 0);
    }
    #[test]
    fn a_gap_on_the_room_data_channel_does_not_hold_up_a_control_frame_on_channel_one() {
        use std::{collections::VecDeque, net::{Ipv4Addr, SocketAddrV4}, sync::{atomic::{AtomicU64, Ordering::Relaxed}, Arc, Mutex}};
        type Queue = Arc<Mutex<VecDeque<(SocketAddrV4, Vec<u8>)>>>;
        /// One end of an in-memory link.
        struct End { at: SocketAddrV4, to: Queue, from: Queue }
        impl Socket for End {
            type Address = SocketAddrV4;
            type Error = std::io::Error;
            fn send(&mut self, _: SocketAddrV4, bytes: &[u8]) -> Result<usize, Self::Error> {
                self.to.lock().unwrap().push_back((self.at, bytes.to_vec()));
                Ok(bytes.len())
            }
            fn receive(&mut self, buffer: &mut [u8; rusty_enet::MTU_MAX]) -> Result<Option<(SocketAddrV4, rusty_enet::PacketReceived)>, Self::Error> {
                let Some((from, bytes)) = self.from.lock().unwrap().pop_front() else { return Ok(None) };
                buffer[..bytes.len()].copy_from_slice(&bytes);
                Ok(Some((from, rusty_enet::PacketReceived::Complete(bytes.len()))))
            }
        }
        let clock = Arc::new(AtomicU64::new(0));
        let settings = |clock: &Arc<AtomicU64>| { let clock = clock.clone(); HostSettings { peer_limit: 2, channel_limit: crate::model::ROOM_CHANNELS, time: Box::new(move || Duration::from_millis(clock.load(Relaxed))), ..Default::default() } };
        let (to_host, to_member) = (Queue::default(), Queue::default());
        let (host_at, member_at) = (SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1), SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2));
        let mut host = Host::new(End { at: host_at, to: to_member.clone(), from: to_host.clone() }, settings(&clock)).unwrap();
        let mut member = Host::new(End { at: member_at, to: to_host.clone(), from: to_member.clone() }, settings(&clock)).unwrap();
        member.connect(host_at, crate::model::ROOM_CHANNELS, 0).unwrap();
        let mut heard: Vec<(u8, Vec<u8>)> = Vec::new();
        let turn = |host: &mut Host<End>, member: &mut Host<End>, heard: &mut Vec<(u8, Vec<u8>)>| {
            while host.service().unwrap().is_some() {}
            while let Some(event) = member.service().unwrap() {
                if let Event::Receive { channel_id, packet, .. } = event { heard.push((channel_id, packet.data().to_vec())); }
            }
            clock.fetch_add(10, Relaxed);
        };
        for _ in 0..20 { turn(&mut host, &mut member, &mut heard); }
        let id = host.peers_mut().find(|peer| peer.connected()).map(|peer| peer.id()).unwrap();
        let send = |host: &mut Host<End>, message: &[u8]| {
            host.peer_mut(id).send(channel_of(message), &rusty_enet::Packet::reliable(message)).unwrap();
            host.flush();
        };
        // A reliable game packet on channel 0 is lost on the wire; the next one waits behind
        // its gap. The control frame sent after both arrives at once on channel 1.
        send(&mut host, &[6, 1]);
        to_member.lock().unwrap().clear();
        send(&mut host, &[6, 2]);
        send(&mut host, &[CONTROL_MESSAGE, 7]);
        while let Some(event) = member.service().unwrap() {
            if let Event::Receive { channel_id, packet, .. } = event { heard.push((channel_id, packet.data().to_vec())); }
        }
        assert_eq!(heard, [(CONTROL_CHANNEL, vec![CONTROL_MESSAGE, 7])]);
        // The lost packet is sent again, and channel 0 goes on in its own order.
        for _ in 0..300 {
            turn(&mut host, &mut member, &mut heard);
            if heard.len() == 3 { break; }
        }
        assert_eq!(heard, [(CONTROL_CHANNEL, vec![CONTROL_MESSAGE, 7]), (0, vec![6, 1]), (0, vec![6, 2])]);
    }
    /// A guest's links that only count the member control frames they hear.
    struct Counted(std::rc::Rc<std::cell::Cell<usize>>);
    impl crate::client::Links for Counted {
        fn capacity(&self) -> u8 { RoomSeats::BY_CODE.get() }
        fn control(&mut self, _: std::net::Ipv4Addr, _: &[u8], _: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), &'static str> {
            self.0.set(self.0.get() + 1);
            Ok(())
        }
        fn relayed(&mut self, _: &[u8], _: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> { None }
        fn route(&mut self, _: &[u8], _: &dyn Fn(usize, usize) -> bool, _: &mut dyn FnMut(&[u8]) -> bool) -> Option<bool> { None }
        fn service(&mut self, _: &mut dyn FnMut(&[u8]) -> bool) {}
        fn direct(&mut self, _: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> { None }
    }

    /// A full room by code over loopback: its host and one guest per other seat, joined,
    /// with the host's game as the native host and each guest's game as its station.
    struct Full {
        server: Server<UdpSocket>,
        held: Held,
        guests: Vec<crate::client::Client<UdpSocket>>,
        heard: Vec<std::rc::Rc<std::cell::Cell<usize>>>,
        host_game: crate::ldn::Control,
        stations: Vec<crate::ldn::Control>,
    }

    impl Full {
        fn new() -> Self {
            use crate::client::{Client, State};
            use crate::ldn::Control;
            let seats = RoomSeats::BY_CODE;
            let mut server = Server::by_code(UdpSocket::bind("127.0.0.1:0").unwrap(), 24872, "Host", seats).unwrap();
            let to = server.socket_mut().local_addr().unwrap();
            let sockets: Vec<UdpSocket> = (1..seats.get()).map(|_| UdpSocket::bind("127.0.0.1:0").unwrap()).collect();
            let mut held = Held { seats: sockets.iter().enumerate().map(|(i, s)| (7 + i as u64, s.local_addr().unwrap())).collect(), ..Held::default() };
            let mut heard = Vec::new();
            let mut guests: Vec<Client<UdpSocket>> = sockets.into_iter().enumerate().map(|(i, socket)| {
                let seat = 7 + i as u64;
                let prove: crate::client::Prove = Box::new(move |challenge: &[u8; CHALLENGE], covered: &[u8]| super::proof(Held::<std::net::SocketAddr>::proof(seat, challenge, covered).as_bytes()));
                let mut guest = Client::by_code(socket, to, &format!("Guest{i}"), prove).unwrap();
                let count = std::rc::Rc::new(std::cell::Cell::new(0));
                guest.links = Some(Box::new(Counted(count.clone())));
                heard.push(count);
                guest
            }).collect();
            for _ in 0..400 {
                for guest in &mut guests { guest.tick_room(|| true, |_, _| None); }
                server.tick(|| true, |_, _| None, |_| (), &mut held).unwrap();
                if guests.iter().all(|guest| matches!(guest.state, State::Joined(_))) { break; }
                std::thread::sleep(Duration::from_millis(2));
            }
            assert_eq!(server.member_count(), usize::from(seats.get()));
            // The host's game hosts the native room; each guest's game joined it.
            let mut host_game = Control::new(server.address());
            host_game.initialize();
            host_game.open_ap().unwrap();
            let mut config = [0; 32];
            config[18] = seats.get();
            host_game.create_from_config(&config, &[0; 68], &[0; 48], [1; 16]).unwrap();
            let now = std::time::Instant::now();
            let mut stations = guests.iter().map(|guest| {
                let State::Joined(own) = guest.state else { unreachable!() };
                let mut station = Control::new(own.octets());
                station.initialize();
                station.open_station().unwrap();
                host_game.host_request(&station.begin_connect(now, host_game.network().unwrap(), &[0; 48], 1).unwrap());
                station
            }).collect::<Vec<_>>();
            host_game.host_updates(|message| {
                let station = stations.iter_mut().find(|station| station.ip() == message.destination).unwrap();
                station.station_update(now, &message).unwrap();
            });
            assert!(stations.iter().all(|station| station.state() == crate::ldn::State::Connected));
            Self { server, held, guests, heard, host_game, stations }
        }

        /// One pass of the host and of every guest. Each LDN message a guest's room
        /// delivers goes to its station, and is counted when it is a Destroy.
        fn pass(&mut self, destroys: &mut [usize]) {
            self.server.tick(|| true, |_, _| None, |_| (), &mut self.held).unwrap();
            for (index, guest) in self.guests.iter_mut().enumerate() {
                let station = &mut self.stations[index];
                guest.tick_room(|| true, |wire, _| {
                    let message = crate::ldn::Message::read(wire)?;
                    if message.body == crate::ldn::Body::Destroy { destroys[index] += 1; }
                    let _ = station.station_update(std::time::Instant::now(), &message);
                    None
                });
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// The creator of a full room by code leaves its native room and nobody can take the room
    /// over (PLAN-034): it ends for every member. Its game's Destroy reaches each member's game
    /// once, and each member ends with the closed-room reply; no member hears a member control
    /// frame.
    #[test]
    fn a_creator_that_leaves_ends_its_full_room_for_every_member_with_one_destroy_each() {
        use crate::client::State;
        use crate::p2p::handover::{exit, Exit};
        let mut full = Full::new();
        let members = full.guests.len();
        // The creator left with guests inside, and the hand-over it waited on was cancelled.
        assert_eq!(exit(true, true, true, Some(crate::p2p::pairs::Handover::Cancelled), 0, 100), Exit::Leave("cancelled"));
        // Its game destroys the native room first: one Destroy per station, over the room.
        full.host_game.destroy().unwrap();
        let mut wires = Vec::new();
        full.host_game.host_updates(|message| {
            let mut buffer = [0; 15 + 0x480];
            let size = message.write(&mut buffer).unwrap();
            wires.push(buffer[..size].to_vec());
        });
        assert_eq!(wires.len(), members);
        for wire in &wires { assert!(full.server.send_room(wire)); }
        // Told once: nothing more for the game to send.
        full.host_game.host_updates(|_| panic!("a second update"));
        let mut destroys = vec![0; members];
        for _ in 0..400 {
            full.pass(&mut destroys);
            if destroys.iter().all(|&count| count == 1) { break; }
        }
        assert_eq!(destroys, vec![1; members]);
        assert!(full.stations.iter().all(|station| station.state() == crate::ldn::State::Station));
        // Then the room by code ends as a room whose host left: every member is told so.
        full.server.close();
        for _ in 0..400 {
            full.pass(&mut destroys);
            if full.guests.iter().all(|guest| matches!(guest.state, State::End(_))) { break; }
        }
        assert!(full.guests.iter().all(|guest| guest.state == State::End("room_closed")));
        assert_eq!(destroys, vec![1; members]);
        assert!(full.heard.iter().all(|heard| heard.get() == 0));
    }

    /// PLAN-034, package C: a creator and a guest that pass the main menu. Neither the members'
    /// game messages nor the game's own go through the room; the seats and addresses stay, and
    /// the same room carries the game again afterwards.
    #[test]
    fn a_kept_room_carries_no_game_and_goes_on_in_the_same_seats() {
        use crate::client::State;
        let mut full = Full::new();
        let seats: Vec<_> = full.guests.iter().map(|guest| guest.state).collect();
        let addresses: Vec<_> = full.server.member_addresses().collect();
        let ip = |state: State| match state { State::Joined(ip) => ip.octets(), _ => unreachable!() };
        let mut buffer = [0; 15 + 0x480];
        let message = Message { source: ip(seats[0]), destination: ip(seats[1]), broadcast: false, body: crate::ldn::Body::Destroy };
        let size = message.write(&mut buffer).unwrap();
        let mut heard = vec![0; full.guests.len()];
        full.server.hold_game(true);
        assert!(full.guests[0].send_room(&buffer[..size]));
        for _ in 0..40 { full.pass(&mut heard); }
        assert!(heard.iter().all(|&count| count == 0), "a kept room handed on a game message");
        assert!(full.guests.iter().zip(&seats).all(|(guest, seat)| guest.state == *seat));
        assert_eq!(full.server.member_addresses().collect::<Vec<_>>(), addresses);
        full.server.hold_game(false);
        assert!(full.guests[0].send_room(&buffer[..size]));
        for _ in 0..200 { full.pass(&mut heard); if heard[1] != 0 { break; } }
        assert_eq!(heard[1], 1);
    }

    /// Drive each station through its first terminal event; that event must see
    /// its native association already ended by exactly one delivered Destroy.
    fn receive_close(guests: &mut [crate::client::Client<UdpSocket>], stations: &mut [crate::ldn::Control], counts: &mut [usize]) -> bool {
        use crate::client::State;
        for ((guest, station), count) in guests.iter_mut().zip(stations).zip(counts) {
            if matches!(guest.state, State::End(_)) { continue; }
            guest.tick_room(|| true, |wire, _| {
                let msg = Message::read(wire)?;
                if msg.body == crate::ldn::Body::Destroy {
                    station.station_update(Instant::now(), &msg).unwrap();
                    *count += 1;
                }
                None
            });
            guest.flush_room();
            if let State::End(reason) = guest.state {
                assert_eq!((reason, *count, station.state()), ("room_closed", 1, crate::ldn::State::Station));
            }
        }
        guests.iter().any(|guest| !matches!(guest.state, State::End(_)))
    }

    /// The creator's full close must retain ENet until a station that missed the
    /// first Destroy can receive the reliable retry on channel zero before CloseRoom.
    #[test]
    fn creator_close_retries_a_lost_destroy_before_the_close_reply() {
        use crate::{client::State, ldn::{Body, Message}};
        let Full { mut server, mut guests, mut host_game, mut stations, .. } = Full::new();
        let mut destroys = vec![0; guests.len()];
        host_game.destroy().unwrap();
        host_game.host_updates(|message| {
            let mut bytes = [0; 15];
            let n = message.write(&mut bytes).unwrap();
            assert!(server.send_room(&bytes[..n]));
        });
        server.flush();
        // Drop, at this station's real UDP socket, the datagram containing its Destroy.
        let lost = Message { source: server.address(), destination: stations[0].ip(), broadcast: false, body: Body::Destroy };
        let mut expected = [0; 15];
        lost.write(&mut expected).unwrap();
        let mut datagram = [0; rusty_enet::MTU_MAX];
        let start = Instant::now();
        loop {
            match guests[0].socket_mut().recv_from(&mut datagram) {
                Ok((n, _)) if datagram[..n].windows(expected.len()).any(|w| w == expected) => break,
                Ok(_) => (),
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => std::thread::sleep(Duration::from_millis(1)),
                Err(e) => panic!("{e}"),
            }
            assert!(start.elapsed() < LINGER, "first Destroy never reached the socket");
        }
        let mut receive = || receive_close(&mut guests, &mut stations, &mut destroys) && start.elapsed() < LINGER;
        server.close_ordered(|_| receive());
        drop(server);
        while receive() { std::thread::sleep(Duration::from_millis(1)); }
        assert_eq!(destroys, vec![1; guests.len()]);
        assert!(guests.iter().all(|guest| guest.state == State::End("room_closed")));
    }

    #[test]
    fn explicit_creator_leave_and_queue_pressure_preserve_one_destroy_per_seat() {
        let Full { mut server, mut host_game, mut guests, mut stations, .. } = Full::new();
        // The first game Destroy cannot use normal credit. The same close path also
        // handles an explicit Leave that arrives before DestroyNetwork was drained.
        let mut pressure = Vec::new();
        for size in [65_536, 128] {
            let data = vec![0; size];
            while let Some(packet) = server.budget.packet(&data) { pressure.push(packet); }
        }
        let first = stations[0].ip();
        let mut failed = [0; 15];
        crate::ldn::Message { source: server.address(), destination: first, broadcast: false, body: crate::ldn::Body::Destroy }.write(&mut failed).unwrap();
        assert!(!server.send_room(&failed));
        assert!(server.has_unsent_destroy());
        server.finish_native_ap(&mut host_game);
        server.finish_native_ap(&mut host_game);
        let mut count = vec![0; guests.len()];
        let start = Instant::now();
        let mut receive = || receive_close(&mut guests, &mut stations, &mut count) && start.elapsed() < LINGER;
        server.close_ordered(|_| receive());
        while receive() { std::thread::sleep(Duration::from_millis(1)); }
        assert!(!server.has_unsent_destroy());
        assert_eq!(count, vec![1; guests.len()]);
        assert!(guests.iter().all(|guest| guest.state == crate::client::State::End("room_closed")));
    }

    /// A member that leaves a full room by code does not end it for the others.
    #[test]
    fn a_member_that_leaves_a_full_room_leaves_it_open_for_the_others() {
        use crate::client::State;
        let mut full = Full::new();
        let members = full.guests.len();
        full.guests[0].start_disconnect();
        let mut destroys = vec![0; members];
        for _ in 0..400 {
            full.pass(&mut destroys);
            if full.server.member_count() == members { break; }
        }
        assert_eq!(full.server.member_count(), members);
        // The others stay, for a while after.
        for _ in 0..50 { full.pass(&mut destroys); }
        assert!(full.guests[1..].iter().all(|guest| matches!(guest.state, State::Joined(_))));
        assert_eq!(destroys, vec![0; members]);
        assert!(full.heard.iter().all(|heard| heard.get() == 0));
    }

    /// R61 row (b): a guest that leaves with B on the Rooms List. The game's release of Local
    /// Wireless is over before the room worker's next pass (2.4 ms at 19.2 MHz here). The guest's
    /// goodbye still goes out on that pass and the others see the seat free at once, not only
    /// when the transport times the silent guest out (10 s and more, `model::SEAT_HOLD_MS`).
    #[test]
    fn a_guest_whose_scene_is_released_before_the_workers_pass_still_says_goodbye() {
        let mut full = Full::new();
        let members = full.guests.len();
        let (visit, release) = (7, 9_000);
        let departure = crate::closing::RoomDeparture::new();
        departure.begin(visit);
        departure.next_parent(true);
        // `Session::end_visit`: the disconnect only inside the window.
        if departure.open(visit, release, release + 46_080) { full.guests[0].start_disconnect(); }
        let mut destroys = vec![0; members];
        for _ in 0..400 {
            full.pass(&mut destroys);
            if full.server.member_count() == members { break; }
        }
        assert_eq!(full.server.member_count(), members, "the seat of the guest that left is free");
    }

    #[test]
    fn a_proof_is_sixty_four_lowercase_hexadecimal_characters() {
        let text: String = (0..PROOF as u8).map(|byte| format!("{:02x}", byte.wrapping_mul(9))).collect();
        let bytes: Vec<u8> = (0..PROOF as u8).map(|byte| byte.wrapping_mul(9)).collect();
        assert_eq!(proof(text.as_bytes()).as_ref().map(|proof| &proof[..]), Some(&bytes[..]));
        assert_eq!(proof(text.to_uppercase().as_bytes()), None);
        assert_eq!(proof(&text.as_bytes()[..63]), None);
        assert_eq!(proof(format!("{text}0").as_bytes()), None);
        assert_eq!(proof(text.replace('0', "g").as_bytes()), None);
        assert_eq!(proof(b""), None);
    }

    #[test]
    fn a_room_by_code_lets_every_free_seat_connect_at_once() {
        let shared = Access::Shared(Vec::new());
        let granted = Access::Granted(Vec::new());
        assert_eq!(pending_limit(&shared, RoomSeats::MAX), 2);
        assert_eq!(pending_limit(&granted, RoomSeats::BY_CODE), 3, "three guests beside the host");
        assert_eq!(pending_limit(&granted, RoomSeats::MAX), 7);
        assert_eq!(pending_limit(&granted, RoomSeats::new(2).unwrap()), 2);
    }

    #[test]
    fn a_seat_is_given_back_when_its_connection_ends_before_or_after_it_joined() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut server = Server::by_code(sock, 24872, "Host", RoomSeats::new(3).unwrap()).unwrap();
        let address = |port: u16| std::net::SocketAddr::from(([203, 0, 113, 5], port));
        let mut held = Held { seats: vec![(1, address(1)), (2, address(2)), (3, address(3))], ..Held::default() };
        let challenge = [9; CHALLENGE];
        let Access::Granted(attaching) = &mut server.access else { panic!("a room by code") };
        for seat in 1..=3 { attaching.push(Attach { peer: PeerID(seat as usize), seat, challenge }); }
        // A connection that never sends its Join runs out of time.
        server.pending.push((PeerID(2), Instant::now()));
        server.expire(Instant::now());
        assert_eq!(server.released, [2]);
        // A member whose Join reply cannot be sent is no member, and its seat is free.
        let proof = Held::<std::net::SocketAddr>::proof(1, &challenge, &signed("Guest1"));
        let ip = server.admit_from(PeerID(1), Some(&address(1)), &join_request("Guest1", &proof)[1..], &mut held).unwrap().unwrap();
        assert!(!server.joined(PeerID(1), ip));
        assert_eq!((server.member_count(), server.released.as_slice()), (1, &[2, 1][..]));
        // A full room turns the next Join away before its proof is looked at, and the seat
        // of a request that was turned away is free as soon as its connection is dropped.
        let mut two = Server::by_code(UdpSocket::bind("127.0.0.1:0").unwrap(), 24873, "Host", RoomSeats::new(2).unwrap()).unwrap();
        let Access::Granted(attaching) = &mut two.access else { panic!("a room by code") };
        for seat in 1..=2 { attaching.push(Attach { peer: PeerID(seat as usize), seat, challenge }); }
        assert!(two.admit_from(PeerID(1), Some(&address(1)), &join_request("Guest1", &proof)[1..], &mut held).unwrap().is_ok());
        let late = Held::<std::net::SocketAddr>::proof(2, &challenge, &signed("Guest2"));
        assert_eq!(two.admit_from(PeerID(2), Some(&address(2)), &join_request("Guest2", &late)[1..], &mut held), Some(Err(13)));
        two.disconnect_pending(PeerID(2));
        assert_eq!((two.member_count(), two.released.as_slice()), (2, &[2][..]));
        // Nothing here told the admission of a member: that is the pass's part.
        assert!(held.attached.is_empty() && held.released.is_empty());
    }

    #[test]
    fn a_second_connection_cannot_release_an_incumbents_seat() {
        let sock = UdpSocket::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let mut server = Server::by_code(sock, 1, "Host", RoomSeats::BY_CODE).unwrap();
        let connection = |id, seat| Attach { peer: PeerID(id), seat, challenge: [1; CHALLENGE] };
        let Access::Granted(owners) = &mut server.access else { unreachable!() };
        assert!(connection(0, 7).claim(owners, &server.released));
        assert!(!connection(1, 7).claim(owners, &server.released));
        server.detach(PeerID(1));
        assert!(server.released.is_empty());
        assert_eq!(server.seat(PeerID(0)), Some(7));
        server.detach(PeerID(0));
        let Access::Granted(owners) = &mut server.access else { unreachable!() };
        assert!(!connection(1, 7).claim(owners, &server.released));
        assert!(connection(1, 8).claim(owners, &server.released));
        assert_eq!(server.released, [7]);
    }

    #[test]
    fn a_new_guest_at_a_departed_members_address_needs_its_own_seat() {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let mut server = Server::by_code(sock, 24872, "Host", RoomSeats::new(3).unwrap()).unwrap();
        let address = std::net::SocketAddr::from(([203, 0, 113, 5], 4000));
        let mut held = Held { seats: vec![(1, address)], ..Held::default() };
        let (old, new) = ([0xc3; CHALLENGE], [0xd4; CHALLENGE]);
        let Access::Granted(attaching) = &mut server.access else { panic!("a room by code") };
        attaching.push(Attach { peer: PeerID(1), seat: 1, challenge: old });
        let departed = Held::<std::net::SocketAddr>::proof(1, &old, &signed("Guest1"));
        assert!(server.admit_from(PeerID(1), Some(&address), &join_request("Guest1", &departed)[1..], &mut held).unwrap().is_ok());
        // A Join that is turned away for its own content does not use up its proof: the
        // admission is asked only when the Join would otherwise be accepted.
        let other = std::net::SocketAddr::from(([203, 0, 113, 6], 4000));
        held.seats.push((2, other));
        let Access::Granted(attaching) = &mut server.access else { panic!("a room by code") };
        attaching.push(Attach { peer: PeerID(3), seat: 2, challenge: old });
        let taken = Held::<std::net::SocketAddr>::proof(2, &old, &signed("Guest1"));
        let asked = held.verified;
        assert_eq!(server.admit_from(PeerID(3), Some(&other), &join_request("Guest1", &taken)[1..], &mut held), Some(Err(8)), "the nickname is taken");
        assert_eq!(held.verified, asked);
        server.detach(PeerID(3));
        assert_eq!(server.remove_peer(PeerID(1)), Some([192, 168, 1, 2]));
        assert_eq!(server.released, [2, 1]);
        // Another player joins from the same address: the admission holds a new seat for
        // it, and its connection was given a new challenge.
        held.seats = vec![(4, address)];
        let Access::Granted(attaching) = &mut server.access else { panic!("a room by code") };
        attaching.push(Attach { peer: PeerID(2), seat: 4, challenge: new });
        // What the departed member proved its seat with opens nothing on the new connection.
        assert_eq!(server.admit_from(PeerID(2), Some(&address), &join_request("Guest1", &departed)[1..], &mut held), Some(Err(11)));
        let renewed = Held::<std::net::SocketAddr>::proof(4, &new, &signed("Guest1"));
        assert!(server.admit_from(PeerID(2), Some(&address), &join_request("Guest1", &renewed)[1..], &mut held).unwrap().is_ok());
        // The old connection ending once more frees nothing: the new member keeps its seat.
        assert_eq!(server.remove_peer(PeerID(1)), None);
        server.detach(PeerID(1));
        assert_eq!((server.released.as_slice(), server.seat(PeerID(2)), server.member_count()), (&[2, 1][..], Some(4), 2));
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

    /// Address reuse (Ruling 734 item 4, Ruling 736 item 3). What binds a game (kind 5) or
    /// LDN (kind 6) datagram to its sender is the connection it arrived on together with
    /// the address that connection's member holds now: both, or it is dropped and counted
    /// (`spoofed`). The destination is looked up only among the members of the moment. A
    /// member that left is no member, and the next one is given the next free address
    /// round the pool, not the freed one.
    #[test]
    fn a_late_datagram_of_a_member_that_left_is_never_delivered_to_or_counted_for_the_member_after_it() {
        let mut server = Server::new(UdpSocket::bind("127.0.0.1:0").unwrap(), 24872, "pw", "Host").unwrap();
        let (stays, leaves) = (PeerID(0), PeerID(1));
        let (a, b, c) = ([192, 168, 1, 2], [192, 168, 1, 3], [192, 168, 1, 4]);
        assert_eq!(server.admit(stays, &join_request("Stays", "pw")[1..]), Some(Ok(a)));
        assert_eq!(server.admit(leaves, &join_request("Leaves", "pw")[1..]), Some(Ok(b)));
        let game = |from: Ip, to: Ip, profile| {
            let route = crate::proxy::Route { from: std::net::SocketAddrV4::new(from.into(), 30_000), to: std::net::SocketAddrV4::new(to.into(), 30_000), broadcast: false };
            let mut wire = [0; 64];
            let n = route.encode_for(profile, b"late", &mut wire).unwrap();
            wire[..n].to_vec()
        };
        assert_eq!(server.unseat(leaves), Some(b));
        // Sent by the member that left and arriving late, game or LDN, to a member, the host
        // or everyone: its connection is no member's any more.
        for wire in [game(b, a, server.profile), message(b, a, false).to_vec(), message(b, HOST_IP, false).to_vec(), message(b, [0; 4], true).to_vec()] {
            assert_eq!(server.route(Some(leaves), &wire), None);
        }
        assert_eq!(server.delivery.spoofed, 4);
        // A replacement on the same connection slot gets the next address, not the freed one.
        assert_eq!(server.admit(leaves, &join_request("Comes", "pw")[1..]), Some(Ok(c)));
        // The old address from that slot is still not the new member's: dropped, counted.
        assert_eq!(server.route(Some(leaves), &message(b, a, false)), None);
        assert_eq!(server.route(Some(leaves), &game(b, a, server.profile)), None);
        assert_eq!(server.delivery.spoofed, 6);
        // Addressed to the member that left, game or LDN: no member holds that address, so
        // the replacement gets no copy; it is counted, and only the host's game sees it.
        for wire in [game(a, b, server.profile), message(a, b, false).to_vec()] {
            let before = server.delivery.unknown_dst;
            assert_eq!(server.route(Some(stays), &wire), Some(true));
            assert_eq!(server.delivery.unknown_dst, before + 1);
            let last = server.delivery.notes.last().map(RouteNote::line).unwrap();
            assert!(last.contains("dst=other") && last.ends_with("result=host_only"), "{last}");
        }
        assert_eq!(server.delivery.failures, 0);
    }

    /// Ruling 748: a guest may ask for a room address (Eden's can). The address of a member
    /// that left is not given to a newcomer that asks for it until the cursor has reached
    /// it round the pool: the newcomer is given the next free one, and nothing addressed
    /// to the member that left reaches it. Any other free address is given as asked.
    #[test]
    fn a_newcomer_that_asks_for_the_address_of_a_member_that_just_left_is_given_the_next_one() {
        let mut server = Server::new(UdpSocket::bind("127.0.0.1:0").unwrap(), 24872, "pw", "Host").unwrap();
        // The address a Join asks for follows its nickname (a length, then the bytes).
        let asking = |nick: &str, ip: Ip| {
            let mut join = join_request(nick, "pw");
            let at = 1 + 4 + nick.len();
            join[at..at + 4].copy_from_slice(&ip);
            join
        };
        let (stays, leaves, comes) = (PeerID(0), PeerID(1), PeerID(2));
        let (a, b, c) = ([192, 168, 1, 2], [192, 168, 1, 3], [192, 168, 1, 4]);
        assert_eq!(server.admit(stays, &join_request("Stays", "pw")[1..]), Some(Ok(a)));
        assert_eq!(server.admit(leaves, &join_request("Leaves", "pw")[1..]), Some(Ok(b)));
        assert_eq!(server.unseat(leaves), Some(b));
        assert_eq!(server.admit(comes, &asking("Comes", b)[1..]), Some(Ok(c)));
        // Addressed to the member that left, from a member or the host: no member holds it,
        // so the newcomer gets no copy; counted, and only the host's game sees a guest's.
        assert_eq!(server.route(Some(stays), &message(a, b, false)), Some(true));
        assert!(server.send_room(&message(HOST_IP, b, false)));
        assert_eq!((server.delivery.unknown_dst, server.delivery.failures), (2, 0));
        // A free address no member had is given as asked.
        let other = [192, 168, 1, 9];
        assert_eq!(server.admit(PeerID(3), &asking("Other", other)[1..]), Some(Ok(other)));
        assert_eq!(server.unseat(PeerID(3)), Some(other));

        // The cursor goes on round the pool, one newcomer after another, each of which
        // leaves again. The address stays kept until the cursor reaches it; there the
        // ordinary round gives it out, as before, and it is kept no longer.
        let mut given = 0;
        let ip = loop {
            let ip = server.admit(PeerID(4), &join_request("Round", "pw")[1..]).unwrap().unwrap();
            given += 1;
            if ip == b { break ip; }
            assert!(server.quarantine.iter().any(|(held, _)| *held == b), "{given}");
            assert_eq!(server.unseat(PeerID(4)), Some(ip));
        };
        // .5 to .254, then past the host's and a member's address to .3.
        assert_eq!((ip, given), (b, 251));
        assert!(!server.quarantine.iter().any(|(held, _)| *held == b));
        // Freed again, it is kept again from a newcomer that asks for it.
        assert_eq!(server.unseat(PeerID(4)), Some(b));
        assert_ne!(server.admit(PeerID(5), &asking("Asks", b)[1..]), Some(Ok(b)));
    }
    /// Review of Ruling 1333 C: the host's Local Wireless messages (kind 6) are sent once and
    /// never repeated, so no member's tunnel window is asked for them and none is dropped,
    /// to one member or to all. Eden's room asks for proxy packets (kind 5) only.
    #[test]
    fn local_wireless_messages_never_ask_a_members_tunnel_window() {
        use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};
        let (mut server, client, _held) = voting(None, false);
        let crate::client::State::Joined(guest) = client.state else { unreachable!() };
        let asked = std::sync::Arc::new(AtomicUsize::new(0));
        let counter = asked.clone();
        server.game_gate = Some(Box::new(move |_, _| { counter.fetch_add(1, Relaxed); false }));
        assert!(server.send_room(&message(HOST_IP, guest.octets(), false)));
        assert!(server.send_room(&message(HOST_IP, [255; 4], true)));
        assert_eq!(asked.load(Relaxed), 0, "a Local Wireless message asked for game room");
        assert_eq!(server.delivery.failures, 0);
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

    /// Ruling 1002 C1: a guest's addressed copy of its game broadcast is an ordinary game
    /// packet to the creator. One named to the creator's own address reaches the creator's
    /// game and nobody else; one named to another member goes to that member only; the flagged
    /// broadcast still goes to everybody. (The members here have no connected transport, so a
    /// forward shows as exactly one failed send per member it went to.)
    #[test]
    fn a_guests_addressed_broadcast_copy_reaches_exactly_the_member_it_names() {
        let mut server = Server::new(UdpSocket::bind("127.0.0.1:0").unwrap(), 24872, "pw", "Host").unwrap();
        let (a, b, c) = ([192, 168, 1, 2], [192, 168, 1, 3], [192, 168, 1, 4]);
        for (peer, nick, ip) in [(PeerID(0), "Alpha", a), (PeerID(1), "Bravo", b), (PeerID(2), "Charlie", c)] {
            assert_eq!(server.admit(peer, &join_request(nick, "pw")[1..]), Some(Ok(ip)));
        }
        let profile = server.profile;
        let game = |to: Ip, broadcast: bool| {
            let route = crate::proxy::Route { from: std::net::SocketAddrV4::new(a.into(), 30_000), to: std::net::SocketAddrV4::new(to.into(), 30_000), broadcast };
            let mut wire = [0; 64];
            let n = route.encode_for(profile, b"frame", &mut wire).unwrap();
            wire[..n].to_vec()
        };
        // The creator's copy: delivered to its own game, sent to no member.
        assert_eq!(server.route(Some(PeerID(0)), &game(HOST_IP, false)), Some(true));
        assert_eq!((server.delivery.failures, server.delivery.partial, server.delivery.unknown_dst), (0, 0, 0));
        // B's copy: to B alone, not to the creator's game (None: not local), not to C.
        assert_eq!(server.route(Some(PeerID(0)), &game(b, false)), None);
        assert_eq!((server.delivery.failures, server.delivery.partial), (1, 0));
        // The flagged broadcast, as before: the creator's game and both other members.
        assert_eq!(server.route(Some(PeerID(0)), &game([255; 4], true)), Some(true));
        assert_eq!((server.delivery.failures, server.delivery.partial), (3, 1));
        assert_eq!(server.delivery.spoofed, 0);
    }

    /// Ruling 758: a hand-over's standby transports promoted in place to the room, over the
    /// standby seam (the real ENet client and server, the room's standby queues as the wire).
    mod promotion {
        use super::*;
        use crate::client::{Client, Links, State};
        use crate::p2p::pairs::standby::{tests::{wires, Wire}, StandbyHost};
        use std::net::{Ipv4Addr, SocketAddrV4};

        const SEATS: RoomSeats = RoomSeats::BY_CODE;
        fn at(port: u16) -> SocketAddrV4 { SocketAddrV4::new(Ipv4Addr::LOCALHOST, port) }

        /// The links of a member that stays: its note says that it follows, once.
        struct Stays(u8);
        impl Links for Stays {
            fn capacity(&self) -> u8 { RoomSeats::BY_CODE.get() }
            // As in Pairs::control, emit the key only after roster and map. The
            // server rejects the note unless the key arrived on admission first.
            fn control(&mut self, _: Ipv4Addr, frame: &[u8], send: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), &'static str> {
                match (self.0, frame) {
                    (0, [1]) => self.0 = 1,
                    (1, [2]) if send(&[CONTROL_MESSAGE, b'k', b'e', b'y']) => self.0 = 2,
                    _ => return Err("protocol_error"),
                }
                Ok(())
            }
            fn relayed(&mut self, _: &[u8], _: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> { None }
            fn route(&mut self, _: &[u8], _: &dyn Fn(usize, usize) -> bool, _: &mut dyn FnMut(&[u8]) -> bool) -> Option<bool> { None }
            fn service(&mut self, _: &mut dyn FnMut(&[u8]) -> bool) {}
            fn direct(&mut self, _: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> { None }
            fn returned(&mut self) -> Option<Box<[u8]>> { (self.0 == 2).then(|| { self.0 = 3; b"mine"[..].into() }) }
        }

        /// A room's traffic, counted: room packets each joined guest sent its host and the
        /// host heard, and the host's announcements to its members and what they heard.
        #[derive(Default, Debug)]
        struct Count { sent: u32, heard: u32, announced: u32, told: u32 }

        /// One worker turn of a room: with `send`, each joined guest sends the host a room
        /// packet and the host announces one to every member.
        fn turn(host: &mut Server<Wire>, held: &mut Held<SocketAddrV4>, guests: &mut [&mut Client<Wire>], count: &mut Count, send: bool) {
            for guest in guests.iter_mut() {
                if let (true, State::Joined(ip)) = (send, guest.state) {
                    if guest.send_room(&message(ip.octets(), [255; 4], true)) { count.sent += 1; }
                }
                let told = &mut count.told;
                guest.tick_room(|| true, |wire, _| { if wire[0] == 6 { *told += 1; } None });
            }
            if send && host.member_count() > 1 && host.send_room(&message(host.address(), [255; 4], true)) { count.announced += 1; }
            let heard = &mut count.heard;
            host.tick(|| true, |_, _| { *heard += 1; None }, |_| (), held).unwrap();
            host.flush();
        }

        /// A room by code on `host_wire` and a guest on `guest_wire` at `guest_at` that joined it.
        fn joined(host_wire: Wire, guest_wire: Wire, host_at: SocketAddrV4, guest_at: SocketAddrV4) -> (Server<Wire>, Held<SocketAddrV4>, Client<Wire>) {
            let mut host = Server::by_code(host_wire, 24872, "Host", SEATS).unwrap();
            let mut held = Held { seats: vec![(7, guest_at)], ..Held::default() };
            let prove: crate::client::Prove = Box::new(|challenge: &[u8; CHALLENGE], covered: &[u8]| crate::server::proof(Held::<std::net::SocketAddr>::proof(7, challenge, covered).as_bytes()));
            let mut guest = Client::by_code(guest_wire, host_at, "Guest0", prove).unwrap();
            for _ in 0..64 {
                turn(&mut host, &mut held, &mut [&mut guest], &mut Count::default(), false);
                if matches!(guest.state, State::Joined(_) | State::End(_)) { break; }
            }
            assert_eq!(guest.state, State::Joined(Ipv4Addr::new(192, 168, 1, 2)));
            (host, held, guest)
        }

        #[test]
        fn a_creators_goodbye_never_writes_a_carried_seat_to_udp() {
            use crate::p2p::carried::{Carried, CarriedSeats};
            let mut seats = CarriedSeats::default();
            let local = seats.attach(7, None, true, true).unwrap();
            assert_eq!(local, SocketAddrV4::new(Ipv4Addr::new(127, 77, 0, 1), 0));
            for peer in [at(2), local] {
                let [server, mut wire]: [Wire; 2] = wires(&[(at(1), &[peer]), (peer, &[at(1)])]).try_into().ok().unwrap();
                let (mut host, _, _guest) = joined(server, wire.clone(), at(1), peer);
                let mut bytes = [0; rusty_enet::MTU_MAX];
                while wire.receive(&mut bytes).unwrap().is_some() {}
                host.close_ordered(|_| false);
                let Some((_, rusty_enet::PacketReceived::Complete(n))) = wire.receive(&mut bytes).unwrap() else { panic!("no goodbye") };
                let goodbye = &bytes[..n];
                if peer == local {
                    assert_eq!(Carried::route_enet(Some(&seats.queues), false, peer, goodbye), Some(n));
                    // stop_discovery removed the host queue before close_ordered.
                    assert_eq!(Carried::route_enet(None, false, peer, goodbye), Some(0));
                    seats.release(7);
                    assert_eq!(Carried::route_enet(Some(&seats.queues), true, peer, goodbye), Some(0));
                } else {
                    assert_eq!(Carried::route_enet(None, false, peer, goodbye), None);
                }
            }
        }

        /// A standby pair: the candidate's server on `candidate_wire` and the follower's
        /// client to it at `candidate_at`, connected.
        fn standing(candidate_wire: Wire, follower_wire: Wire, candidate_at: SocketAddrV4) -> (Server<Wire>, Client<Wire>) {
            let (mut candidate, mut follower) = (Server::standby_for(candidate_wire, 1, RoomSeats::BY_CODE).unwrap(), Client::standby_for(follower_wire, candidate_at, RoomSeats::BY_CODE).unwrap());
            for _ in 0..16 { follower.tick_standby(&mut |_| ()); candidate.tick_standby(&mut |_, _| ()); }
            assert_eq!(follower.state, State::Admitting);
            (candidate, follower)
        }

        /// What one take-over did to the follower's traffic.
        #[derive(Debug)]
        struct Report { before: Count, after: Count, gap: u32, rejected: u64, misplaced: u32 }

        /// `guest` sends to `old` for twelve turns. Each side sends one frame on the standby
        /// carrier, which arrives late; then the candidate takes the room under `host_ip`
        /// and the follower, which it reaches at `route`, returns to it at `host_at` in place.
        /// With `read_first`
        /// the follower's standby transport reads once in between, so that the new host's
        /// challenge waits there for the promotion. Then twelve more turns, and four to
        /// drain. `gap`: the worker turns in which the follower had no room to send to.
        fn take_over(old: &mut Server<Wire>, old_held: &mut Held<SocketAddrV4>, mut guest: Client<Wire>, (mut candidate, mut follower): (Server<Wire>, Client<Wire>), (host_at, route): (SocketAddrV4, SocketAddrV4), (host_ip, members): (Ip, Vec<(u64, [u8; MEMBER_ID])>), read_first: bool) -> (Server<Wire>, Held<SocketAddrV4>, Client<Wire>, Report) {
            let State::Joined(own) = guest.state else { panic!("a member") };
            let mut before = Count::default();
            for _ in 0..12 {
                turn(old, old_held, &mut [&mut guest], &mut before, true);
                follower.tick_standby(&mut |_| ());
                candidate.tick_standby(&mut |_, _| ());
            }
            for _ in 0..4 { turn(old, old_held, &mut [&mut guest], &mut before, false); }
            drop(guest);
            assert!(follower.send_standby(&[1, 7]) && candidate.send_standby(&route, &[1, 8]));
            let mut room = candidate.promoted(24872, "Taker", SEATS, host_ip).unwrap();
            let mut held = Held { require_key: true, seats: vec![(7, route)], returning: vec![(7, own.octets())], members, ..Held::default() };
            let mut after = Count::default();
            turn(&mut room, &mut held, &mut [], &mut after, true);
            if read_first { follower.tick_standby(&mut |_| ()); }
            assert!(follower.promote(host_at, "Guest0", own));
            follower.links = Some(Box::new(Stays(0)));
            let mut gap = 1;
            for _ in 0..12 {
                if !matches!(follower.state, State::Joined(_)) { gap += 1; }
                turn(&mut room, &mut held, &mut [&mut follower], &mut after, true);
            }
            for _ in 0..4 { turn(&mut room, &mut held, &mut [&mut follower], &mut after, false); }
            let report = Report { before, after, gap, rejected: room.delivery.rejected, misplaced: follower.order.misplaced };
            (room, held, follower, report)
        }

        #[test]
        fn a_followers_room_traffic_and_announcements_go_on_over_its_promoted_standby_connection() {
            let (x, a, sa, c) = (at(10), at(11), at(21), at(23));
            let [wx, wa, wsa, wc]: [Wire; 4] = wires(&[(x, &[a][..]), (a, &[x][..]), (sa, &[c][..]), (c, &[sa][..])]).try_into().ok().unwrap();
            let (mut old, mut old_held, guest) = joined(wx, wa, x, a);
            let pair = standing(wc, wsa, c);
            let (room, held, follower, report) = take_over(&mut old, &mut old_held, guest, pair, (c, sa), ([192, 168, 1, 3], Vec::new()), true);
            eprintln!("promotion row: {report:?}");
            assert_eq!(follower.state, State::Joined(Ipv4Addr::new(192, 168, 1, 2)));
            assert_eq!(held.keyed, [7]);
            assert_eq!((room.address(), room.occupancy().to_string(), held.proved.as_slice()), ([192, 168, 1, 3], "2/4".to_string(), &[7][..]));
            // Nothing that either room took was lost: every room packet reached its host and
            // every announcement its member, before the take-over and after it.
            let Report { before, after, gap, rejected, misplaced } = report;
            assert_eq!((before.sent, before.heard, before.announced, before.told), (12, 12, 12, 12));
            assert!(after.sent > 0 && after.announced > 0);
            assert_eq!((after.heard, after.told), (after.sent, after.announced));
            // The follower's late standby frame reached the new host after its promotion:
            // counted and dropped, never read as admission. No new connection was made.
            assert_eq!((rejected, misplaced), (1, 0));
            assert!(gap <= 3, "gap {gap}");
        }

        #[test]
        fn a_follower_that_cannot_promote_returns_over_a_new_connection_and_the_room_stays() {
            let (sa, sb, c) = (at(21), at(22), at(23));
            let [wsa, wsb, wc]: [Wire; 3] = wires(&[(sa, &[c][..]), (sb, &[c][..]), (c, &[sa, sb][..])]).try_into().ok().unwrap();
            let (mut candidate, mut follower) = (Server::standby_for(wc, 2, RoomSeats::BY_CODE).unwrap(), Client::standby_for(wsa, c, RoomSeats::BY_CODE).unwrap());
            // The second follower's standby transport never connected.
            let mut unconnected = Client::standby_for(wsb.clone(), c, RoomSeats::BY_CODE).unwrap();
            for _ in 0..16 { follower.tick_standby(&mut |_| ()); candidate.tick_standby(&mut |_, _| ()); }
            let mut room = candidate.promoted(24872, "Taker", SEATS, [192, 168, 1, 3]).unwrap();
            let mut held = Held { require_key: true, seats: vec![(7, sa), (8, sb)], returning: vec![(7, [192, 168, 1, 2]), (8, [192, 168, 1, 4])], ..Held::default() };
            // Promotion is only to the member that took the room, over a connected transport.
            assert!(!follower.promote(at(99), "Guest0", Ipv4Addr::new(192, 168, 1, 2)));
            assert!(!unconnected.promote(c, "Guest1", Ipv4Addr::new(192, 168, 1, 4)));
            assert_eq!((follower.state, unconnected.state), (State::Admitting, State::Connecting));
            assert!(follower.promote(c, "Guest0", Ipv4Addr::new(192, 168, 1, 2)));
            follower.links = Some(Box::new(Stays(0)));
            drop(unconnected);
            let mut returning = Client::returning(wsb, c, "Guest1", Ipv4Addr::new(192, 168, 1, 4)).unwrap();
            returning.links = Some(Box::new(Stays(0)));
            let (mut count, mut turns) = (Count::default(), [0u32; 2]);
            for _ in 0..32 {
                for (n, guest) in turns.iter_mut().zip([&follower, &returning]) { if !matches!(guest.state, State::Joined(_)) { *n += 1; } }
                turn(&mut room, &mut held, &mut [&mut follower, &mut returning], &mut count, true);
            }
            eprintln!("fallback row: turns to Joined promoted={} new connection={}", turns[0], turns[1]);
            assert_eq!((follower.state, returning.state), (State::Joined(Ipv4Addr::new(192, 168, 1, 2)), State::Joined(Ipv4Addr::new(192, 168, 1, 4))));
            assert_eq!(room.occupancy().to_string(), "3/4");
            assert_eq!((held.keyed.len(), held.proved.len(), room.delivery.rejected), (2, 2, 0));
            assert!(turns[0] < turns[1]);
        }

        /// C15 (r880): the member's standby connection is up and is promoted and challenged,
        /// but the member returns over a new connection from the same proved address, as
        /// Eden does (and an SSC follower that cannot promote). The new connection replaces
        /// the silent standby one and takes the kept seat; nothing is turned away.
        #[test]
        fn a_return_over_a_new_connection_from_the_standby_address_replaces_the_silent_standby_connection() {
            let (sa, c) = (at(21), at(23));
            let [wsa, wc]: [Wire; 2] = wires(&[(sa, &[c][..]), (c, &[sa][..])]).try_into().ok().unwrap();
            let (candidate, standby) = standing(wc, wsa.clone(), c);
            let mut room = candidate.promoted(24872, "Taker", SEATS, [192, 168, 1, 3]).unwrap();
            let mut held = Held { require_key: true, seats: vec![(7, sa)], returning: vec![(7, [192, 168, 1, 2])], ..Held::default() };
            // The standing connection is challenged for the kept seat and stays silent.
            turn(&mut room, &mut held, &mut [], &mut Count::default(), false);
            let mut returning = Client::returning(wsa, c, "Guest0", Ipv4Addr::new(192, 168, 1, 2)).unwrap();
            returning.links = Some(Box::new(Stays(0)));
            for _ in 0..32 {
                turn(&mut room, &mut held, &mut [&mut returning], &mut Count::default(), true);
                if matches!(returning.state, State::Joined(_) | State::End(_)) { break; }
            }
            assert_eq!(returning.state, State::Joined(Ipv4Addr::new(192, 168, 1, 2)));
            assert_eq!(room.occupancy().to_string(), "2/4");
            assert_eq!((held.keyed.as_slice(), held.proved.as_slice()), (&[7][..], &[7][..]));
            let turned = room.delivery.turned;
            assert_eq!((turned[Turned::Superseded as usize], turned[Turned::SeatClaimed as usize], room.delivery.rejected), (1, 0, 0));
            drop(standby);
        }

        #[test]
        fn a_second_connection_cannot_displace_a_return_between_key_and_proof() {
            let (sa, c) = (at(21), at(23));
            let [wsa, wc]: [Wire; 2] = wires(&[(sa, &[c][..]), (c, &[sa][..])]).try_into().ok().unwrap();
            let (candidate, _standby) = standing(wc, wsa.clone(), c);
            let mut room = candidate.promoted(24872, "Taker", SEATS, [192, 168, 1, 3]).unwrap();
            let mut held = Held { require_key: true, seats: vec![(7, sa)], returning: vec![(7, [192, 168, 1, 2])], ..Held::default() };
            turn(&mut room, &mut held, &mut [], &mut Count::default(), false);
            let original = room.standing[0];
            room.sealed(original, Some(&sa), b"key", &mut held);
            assert_eq!(held.keyed, [7]);
            assert!(held.proved.is_empty());
            let mut second = Client::returning(wsa, c, "Guest9", Ipv4Addr::new(192, 168, 1, 2)).unwrap();
            for _ in 0..32 {
                turn(&mut room, &mut held, &mut [&mut second], &mut Count::default(), false);
                if room.delivery.turned[Turned::SeatClaimed as usize] != 0 { break; }
            }
            assert_eq!(room.delivery.turned[Turned::SeatClaimed as usize], 1);
            assert_eq!(room.delivery.turned[Turned::Superseded as usize], 0);
            assert_eq!(room.seat(original), Some(7));
            assert!(held.released.is_empty());
            assert_eq!(room.member_count(), 1);
            room.sealed(original, Some(&sa), b"mine", &mut held);
            assert_eq!(held.proved, [7]);
        }

        /// A standby connection that took an admission step is the member's: a second
        /// connection from its address is turned away as before, by class.
        #[test]
        fn a_standby_connection_that_answered_is_not_replaced() {
            let (sa, c) = (at(21), at(23));
            let [wsa, wc]: [Wire; 2] = wires(&[(sa, &[c][..]), (c, &[sa][..])]).try_into().ok().unwrap();
            let (candidate, mut follower) = standing(wc, wsa.clone(), c);
            let mut room = candidate.promoted(24872, "Taker", SEATS, [192, 168, 1, 3]).unwrap();
            let mut held = Held { require_key: true, seats: vec![(7, sa)], returning: vec![(7, [192, 168, 1, 2])], ..Held::default() };
            assert!(follower.promote(c, "Guest0", Ipv4Addr::new(192, 168, 1, 2)));
            follower.links = Some(Box::new(Stays(0)));
            for _ in 0..32 {
                turn(&mut room, &mut held, &mut [&mut follower], &mut Count::default(), true);
                if matches!(follower.state, State::Joined(_) | State::End(_)) { break; }
            }
            assert_eq!(follower.state, State::Joined(Ipv4Addr::new(192, 168, 1, 2)));
            let mut second = Client::returning(wsa, c, "Guest9", Ipv4Addr::new(192, 168, 1, 2)).unwrap();
            for _ in 0..8 { turn(&mut room, &mut held, &mut [&mut second], &mut Count::default(), false); }
            assert!(!matches!(second.state, State::Joined(_)));
            assert_eq!(room.occupancy().to_string(), "2/4");
            assert_eq!(room.delivery.turned[Turned::Superseded as usize], 0);
        }

        /// What the runtime does for a follower when the member it follows took the room
        /// (`runtime::moved`): its standby transport goes to `StandbyHost::follow`, and the
        /// follower returns over a new connection on its room socket, from the same proved
        /// address; the standby transport goes only after that connection is open.
        fn follow(standby: StandbyHost<Wire>, room: Wire, to: SocketAddrV4, nick: &str, own: Ipv4Addr) -> Client<Wire> {
            assert_eq!(standby.follow(), Ok("standby_up"));
            let mut next = Client::returning(room, to, nick, own).unwrap();
            drop(standby);
            next.links = Some(Box::new(Stays(0)));
            next
        }

        /// C15 (R897): an Eden successor closes its standby leg at the planned removal and
        /// takes each follower back over a new connection only. The follower's standby
        /// transport is still connected at succession: it must return over a second
        /// connection and be admitted, not wait on the closed leg until `unreachable`.
        #[test]
        fn a_follower_returns_over_a_new_connection_to_a_successor_that_closed_its_standby_leg() {
            let (sa, c) = (at(21), at(23));
            let [wsa, wc]: [Wire; 2] = wires(&[(sa, &[c][..]), (c, &[sa][..])]).try_into().ok().unwrap();
            let (candidate, follower) = standing(wc.clone(), wsa.clone(), c);
            // The standby leg goes without a word; the room is a new server on the same
            // address that holds the member's seat for its return.
            drop(candidate);
            let mut room = Server::standby_for(wc, 1, SEATS).unwrap().promoted(24872, "Taker", SEATS, [192, 168, 1, 3]).unwrap();
            let mut held = Held { require_key: true, seats: vec![(7, sa)], returning: vec![(7, [192, 168, 1, 2])], ..Held::default() };
            let own = Ipv4Addr::new(192, 168, 1, 2);
            let mut back = follow(StandbyHost::Follower(Box::new(follower), [3; MEMBER_ID]), wsa, c, "Guest0", own);
            let began = Instant::now();
            while !matches!(back.state, State::Joined(_) | State::End(_)) && began.elapsed() < Duration::from_secs(6) {
                turn(&mut room, &mut held, &mut [&mut back], &mut Count::default(), false);
                std::thread::sleep(Duration::from_millis(1));
            }
            assert_eq!(back.state, State::Joined(own));
            assert_eq!(room.occupancy().to_string(), "2/4");
            assert_eq!((held.proved.as_slice(), room.delivery.rejected), (&[7][..], 0));
        }

        /// r856: two followers of an SSC successor that promoted its standby server, whose
        /// standing connections it challenged, are both admitted again.
        #[test]
        fn followers_of_an_ssc_successor_that_promoted_its_standby_server_are_admitted() {
            let (sa, sb, c) = (at(21), at(22), at(23));
            let [wsa, wsb, wc]: [Wire; 3] = wires(&[(sa, &[c][..]), (sb, &[c][..]), (c, &[sa, sb][..])]).try_into().ok().unwrap();
            let mut candidate = Server::standby_for(wc, 2, SEATS).unwrap();
            let mut followers = [&wsa, &wsb].map(|wire| Client::standby_for(wire.clone(), c, SEATS).unwrap());
            for _ in 0..16 {
                for follower in followers.iter_mut() { follower.tick_standby(&mut |_| ()); }
                candidate.tick_standby(&mut |_, _| ());
            }
            assert!(followers.iter().all(|follower| follower.state == State::Admitting));
            let mut room = candidate.promoted(24872, "Taker", SEATS, [192, 168, 1, 3]).unwrap();
            let mut held = Held { require_key: true, seats: vec![(7, sa), (8, sb)], returning: vec![(7, [192, 168, 1, 2]), (8, [192, 168, 1, 4])], ..Held::default() };
            // The new host challenges both standing connections; each standby transport reads it.
            turn(&mut room, &mut held, &mut [], &mut Count::default(), false);
            for follower in followers.iter_mut() { follower.tick_standby(&mut |_| ()); }
            let [fa, fb] = followers;
            let (own_a, own_b) = (Ipv4Addr::new(192, 168, 1, 2), Ipv4Addr::new(192, 168, 1, 4));
            let mut a = follow(StandbyHost::Follower(Box::new(fa), [3; MEMBER_ID]), wsa, c, "Guest0", own_a);
            let mut b = follow(StandbyHost::Follower(Box::new(fb), [3; MEMBER_ID]), wsb, c, "Guest1", own_b);
            for _ in 0..64 {
                turn(&mut room, &mut held, &mut [&mut a, &mut b], &mut Count::default(), true);
                if [&a, &b].iter().all(|guest| matches!(guest.state, State::Joined(_) | State::End(_))) { break; }
            }
            assert_eq!((a.state, b.state), (State::Joined(own_a), State::Joined(own_b)));
            assert_eq!(room.occupancy().to_string(), "3/4");
            assert_eq!((held.proved.len(), room.delivery.rejected), (2, 0));
            // Each new connection replaced its member's silent standby connection.
            assert_eq!(room.delivery.turned[Turned::Superseded as usize], 2);
        }

        #[test]
        fn a_hand_over_cancelled_before_retire_leaves_the_old_room_untouched() {
            let (x, a, sa, c) = (at(10), at(11), at(21), at(23));
            let [wx, wa, wsa, wc]: [Wire; 4] = wires(&[(x, &[a][..]), (a, &[x][..]), (sa, &[c][..]), (c, &[sa][..])]).try_into().ok().unwrap();
            let (mut old, mut old_held, mut guest) = joined(wx, wa, x, a);
            let (mut candidate, mut follower) = standing(wc, wsa, c);
            let mut count = Count::default();
            let mut carried = 0;
            for _ in 0..12 {
                turn(&mut old, &mut old_held, &mut [&mut guest], &mut count, true);
                assert!(follower.send_standby(&[1, 7]));
                follower.tick_standby(&mut |_| ());
                candidate.tick_standby(&mut |_, _| carried += 1);
            }
            // Cancelled: both standby hosts go; the room goes on as it was.
            drop((candidate, follower));
            let mut quiet = 0;
            for _ in 0..12 {
                let heard = count.heard;
                turn(&mut old, &mut old_held, &mut [&mut guest], &mut count, true);
                if count.heard == heard { quiet += 1; }
            }
            for _ in 0..4 { turn(&mut old, &mut old_held, &mut [&mut guest], &mut count, false); }
            assert!(carried > 0);
            assert_eq!(guest.state, State::Joined(Ipv4Addr::new(192, 168, 1, 2)));
            assert_eq!((count.sent, count.heard, count.announced, count.told), (24, 24, 24, 24));
            assert_eq!((old.occupancy().to_string(), old.delivery.rejected, guest.order.misplaced, quiet), ("2/4".to_string(), 0, 0, 0));
        }

        #[test]
        fn the_promoted_successor_hands_its_room_over_again() {
            let (x, a, sa, c, sa2, d) = (at(10), at(11), at(21), at(23), at(31), at(33));
            let [wx, wa, wsa, wc, wsa2, wd]: [Wire; 6] = wires(&[(x, &[a][..]), (a, &[x][..]), (sa, &[c][..]), (c, &[sa][..]), (sa2, &[d][..]), (d, &[sa2][..])]).try_into().ok().unwrap();
            let (mut old, mut old_held, guest) = joined(wx, wa, x, a);
            let (mut room, mut held, follower, _) = take_over(&mut old, &mut old_held, guest, standing(wc, wsa, c), (c, sa), ([192, 168, 1, 3], Vec::new()), true);
            // The promoted room and its promoted member are the old room of the next
            // hand-over. This time the follower promotes before its standby transport reads
            // again, so the late standby frame reaches its room connection.
            let (next, _, again, report) = take_over(&mut room, &mut held, follower, standing(wd, wsa2, d), (d, sa2), ([192, 168, 1, 5], Vec::new()), false);
            eprintln!("second hand-over row: {report:?}");
            assert_eq!((again.state, next.address()), (State::Joined(Ipv4Addr::new(192, 168, 1, 2)), [192, 168, 1, 5]));
            let Report { before, after, gap, rejected, misplaced } = report;
            assert_eq!((before.sent, before.heard, before.announced, before.told), (12, 12, 12, 12));
            assert!(after.sent > 0 && (after.heard, after.told) == (after.sent, after.announced));
            assert_eq!((rejected, misplaced), (1, 1));
            assert!(gap <= 3, "gap {gap}");
        }

        #[test]
        fn a_follower_leaves_with_its_departure_vote_right_after_its_in_place_promotion() {
            let (x, a, sa, c) = (at(10), at(11), at(21), at(23));
            let [wx, wa, wsa, wc]: [Wire; 4] = wires(&[(x, &[a][..]), (a, &[x][..]), (sa, &[c][..]), (c, &[sa][..])]).try_into().ok().unwrap();
            let (mut old, mut old_held, guest) = joined(wx, wa, x, a);
            let (mut room, mut held, mut follower, report) = take_over(&mut old, &mut old_held, guest, standing(wc, wsa, c), (c, sa), ([192, 168, 1, 3], vec![(7, VOTER)]), true);
            assert_eq!((follower.state, room.member_count()), (State::Joined(Ipv4Addr::new(192, 168, 1, 2)), 2));
            assert!(report.gap <= 3, "gap {}", report.gap);
            // Right after the promotion the member leaves gracefully: its vote goes over the
            // promoted connection, the room's only one to it.
            held.lingers = Some(true);
            follower.links = Some(Box::new(Voting { voted: false, leaves: true, heard: Vec::new() }));
            let (mut asked, mut passes) = (false, 0);
            let lingered = follower.linger(Duration::from_secs(5), &mut |_| {
                passes += 1;
                room.tick(|| true, |_, _| None, |_| (), &mut held).unwrap();
                if !asked && room.lingering() == 1 {
                    asked = room.send_member(&VOTER, Some(&[CONTROL_MESSAGE, 1]));
                    room.flush();
                }
                true
            });
            eprintln!("departure after promotion row: {lingered:?} passes={passes}");
            assert_eq!((lingered.end, lingered.frames, lingered.bytes), ("delivered", 2, (LEAVING.len() + 2) as u32));
            assert!(lingered.ms < 5_000 && asked);
            for _ in 0..100 {
                if held.heard.iter().any(|(member, frame)| *member == VOTER && frame == &[2]) { break; }
                room.tick(|| true, |_, _| None, |_| (), &mut held).unwrap();
                room.flush();
            }
            // Out of the promoted room at once, its seat the admission's, its vote heard once.
            assert_eq!((held.departs.as_slice(), room.member_count(), room.delivery.left), (&[VOTER][..], 1, 1));
            assert!(held.released.is_empty());
            assert_eq!(held.heard.iter().filter(|(member, frame)| *member == VOTER && frame == &[2]).count(), 1);
        }
    }
}
