//! Direct links between the guests of a room by code.
//!
//! The host stays every guest's way into the room. It also tells each guest, over that
//! guest's sealed control channel, who is in the room (the roster) and gives every two
//! guests one secret between them (an introduction). With it the two seal the room packets
//! they send each other, so the host forwards those unread, and they try to prove a route
//! straight to each other. Once both proved it, packets travel that route; a packet the
//! other end does not acknowledge goes through the host again, the very same sealed bytes,
//! in order, and the link stays on the host from then on.
//!
//! The adapter owns the keys, the proof, the sequence numbers and the acknowledgement.
//! This module decides when to probe, when to give a route up, and what is sent where.
//! Nothing here may log an identity, an address or a key.

use eden_mainline_adapter::secure::{
    member_control::{Introduction, MemberControl, Roster, CONTROL_OVERHEAD, PAIR_CANDIDATES_MAX},
    pair_session::{PairPacket, PairSession, PAIR_OVERHEAD, PAIR_PAYLOAD_MAX},
    pairs::{PairIdentity, Transport, PROBE_LEN},
};
use std::{
    collections::VecDeque,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

use crate::model::{CONTROL_MESSAGE, MEMBER_ID};
use crate::proxy::{Profile, Route};

type Id = [u8; MEMBER_ID];

/// The other guests one guest can have a link to.
const LINKS: usize = 7;
/// How long two introduced guests may take to prove a route. The adapter's upper bound.
const PROVE_MS: u32 = 12_000;
/// The time between two probes of one link. The adapter allows twelve per introduction.
const PROBE_EVERY_MS: u64 = 500;
/// How long a packet sent on a direct route may stay unacknowledged before the link goes
/// back to the host. A direct route answers within a frame or two; the host path is slower
/// than that, never lost.
const ACK_WAIT_MS: u64 = 250;
/// The pair datagrams one worker pass keeps for the links: the socket's read budget.
const HELD: usize = 32;
/// The largest control frame: a roster.
const CONTROL_FRAME: usize = 8 + MEMBER_ID + 8 * MEMBER_ID + CONTROL_OVERHEAD;
/// The largest pair frame.
pub(crate) const PAIR_FRAME: usize = PAIR_OVERHEAD + PAIR_PAYLOAD_MAX;
/// The first byte of a pair payload that tells the sender's own room address.
const ADDRESS: u8 = 0;
/// The first byte of a pair payload that is a room packet.
const PACKET: u8 = 5;

/// What the host's sealed control channels could not carry.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Announced {
    /// Members that were told the roster.
    pub(crate) rosters: u8,
    /// Pairs that were introduced to each other.
    pub(crate) introductions: u8,
    /// Messages that could not be sealed or queued.
    pub(crate) failed: u8,
}

struct Seat {
    seat: u64,
    member: Id,
    address: SocketAddrV4,
    control: Box<MemberControl>,
}

/// The host's side: one control channel per guest that joined the room.
pub(crate) struct Hub {
    /// The host's own identity in the roster, drawn for the first roster and fixed for
    /// the room.
    creator: Option<Id>,
    /// The adapter's roster generation, which it does not tell: one more for every seat
    /// that was committed and for every committed seat that was released.
    generation: u64,
    /// The generation the members were last told.
    announced: u64,
    committed: Vec<u64>,
    seats: Vec<Seat>,
    /// The pairs that hold an introduction. A pair is introduced once; a later roster
    /// leaves its link as it is.
    introduced: Vec<(Id, Id)>,
}

impl Hub {
    pub(crate) fn new() -> Self {
        Self { creator: None, generation: 0, announced: 0, committed: Vec::new(), seats: Vec::new(), introduced: Vec::new() }
    }

    /// The adapter committed `seat`.
    pub(crate) fn committed(&mut self, seat: u64) {
        if !self.committed.contains(&seat) {
            self.committed.push(seat);
            self.generation += 1;
        }
    }

    /// The member in `seat` joined the room from `address`; `control` is its channel.
    pub(crate) fn seated(&mut self, seat: u64, address: SocketAddrV4, control: Box<MemberControl>) -> Option<Id> {
        if self.seats.len() == LINKS || self.seats.iter().any(|held| held.seat == seat) { return None; }
        let member = control.grant().member;
        self.seats.push(Seat { seat, member, address, control });
        Some(member)
    }

    /// The adapter let go of `seat`.
    pub(crate) fn released(&mut self, seat: u64) {
        let Some(index) = self.committed.iter().position(|held| *held == seat) else { return };
        self.committed.swap_remove(index);
        self.generation += 1;
        if let Some(index) = self.seats.iter().position(|held| held.seat == seat) {
            let gone = self.seats.swap_remove(index).member;
            self.introduced.retain(|(first, second)| *first != gone && *second != gone);
        }
    }

    /// After the room's members changed: every member is told the roster, and every two
    /// members that have no link yet are introduced. `send` queues one message for one
    /// member on the room's reliable channel, in the order given. One attempt per roster:
    /// a member that could not be told keeps the host path for everything.
    pub(crate) fn announce(&mut self, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(&Id, &[u8]) -> bool) -> Announced {
        let mut done = Announced::default();
        // Every committed seat has handed over its channel; until then the roster would
        // name a member the adapter does not let this host speak for.
        if self.announced == self.generation || self.seats.is_empty() || self.seats.len() != self.committed.len() { return done; }
        self.announced = self.generation;
        let creator = match self.creator {
            Some(creator) => creator,
            None => {
                let mut creator = [0; MEMBER_ID];
                if !entropy(&mut creator) {
                    done.failed = 1;
                    return done;
                }
                *self.creator.insert(creator)
            }
        };
        let mut members = [[0; MEMBER_ID]; 8];
        members[0] = creator;
        for (slot, seat) in members[1..].iter_mut().zip(&self.seats) { *slot = seat.member; }
        members[..self.seats.len() + 1].sort_unstable();
        let Some(roster) = Roster::new(self.generation, creator, members) else {
            done.failed = 1;
            return done;
        };
        let mut message = [0; 1 + CONTROL_FRAME];
        message[0] = CONTROL_MESSAGE;
        let mut told = [false; LINKS];
        for (told, seat) in told.iter_mut().zip(&mut self.seats) {
            let sealed = seat.control.seal_roster(roster, &mut message[1..]);
            *told = sealed.is_some_and(|n| send(&seat.member, &message[..1 + n]));
            if *told { done.rosters += 1; } else { done.failed += 1; }
        }
        for first in 0..self.seats.len() {
            for second in first + 1..self.seats.len() {
                let (low, high) = if self.seats[first].member < self.seats[second].member { (first, second) } else { (second, first) };
                let pair = (self.seats[low].member, self.seats[high].member);
                if !told[first] || !told[second] || self.introduced.contains(&pair) { continue; }
                self.introduced.push(pair);
                let grant = self.seats[low].control.grant();
                let (mut id, mut secret) = ([0; MEMBER_ID], Zeroizing::new([0; 32]));
                if !entropy(&mut id) || !entropy(&mut secret[..]) {
                    done.failed += 1;
                    continue;
                }
                let identity = PairIdentity {
                    room: grant.room,
                    pair: id,
                    coordinator_generation: grant.coordinator_generation,
                    roster_generation: self.generation,
                    members: [pair.0, pair.1],
                };
                let mut both = true;
                for (to, other) in [(low, high), (high, low)] {
                    let mut candidates = [None; PAIR_CANDIDATES_MAX];
                    candidates[0] = Some(self.seats[other].address);
                    // An address the adapter does not take as a candidate: the two keep
                    // their link on the host path.
                    let introduction = Introduction::new(identity, secret.clone(), PROVE_MS, candidates)
                        .or_else(|| Introduction::new(identity, secret.clone(), PROVE_MS, [None; PAIR_CANDIDATES_MAX]));
                    let seat = &mut self.seats[to];
                    let sealed = introduction.and_then(|introduction| seat.control.seal_introduction(&introduction, &mut message[1..]));
                    both &= sealed.is_some_and(|n| send(&seat.member, &message[..1 + n]));
                }
                if both { done.introductions += 1; } else { done.failed += 1; }
            }
        }
        done
    }
}

struct Queue {
    pairs: [Id; LINKS],
    held: VecDeque<(SocketAddrV4, Box<[u8]>)>,
}

/// The pair datagrams a guest's room socket read, for its links to take on the same worker
/// pass. The socket's gate fills it; it keeps only datagrams that name a pair this guest
/// has, and no more than one pass reads.
#[derive(Clone)]
pub(crate) struct Inbox(Arc<Mutex<Queue>>);

impl Inbox {
    fn new() -> Self {
        Self(Arc::new(Mutex::new(Queue { pairs: [[0; MEMBER_ID]; LINKS], held: VecDeque::new() })))
    }

    /// Whether `datagram` is a pair's and not the room transport's. It is kept when it
    /// names a pair of this guest and the pass has room for it.
    pub(crate) fn offer(&self, from: SocketAddrV4, datagram: &[u8]) -> bool {
        let pair = if datagram.starts_with(b"EDMP\x01") {
            (datagram.len() == PROBE_LEN).then(|| &datagram[24..40])
        } else if datagram.starts_with(b"EDMT\x01") {
            (PAIR_OVERHEAD + 1..=PAIR_FRAME).contains(&datagram.len()).then(|| &datagram[8..24])
        } else {
            return false;
        };
        // Only the room worker uses the queue; a lock it cannot take drops the datagram.
        let (Some(pair), Ok(mut queue)) = (pair, self.0.try_lock()) else { return true };
        if pair != [0; MEMBER_ID] && queue.held.len() < HELD && queue.pairs.iter().any(|known| known == pair) {
            queue.held.push_back((from, datagram.into()));
        }
        true
    }

    fn watch(&self, pairs: [Id; LINKS]) {
        if let Ok(mut queue) = self.0.try_lock() {
            queue.pairs = pairs;
            queue.held.retain(|(_, datagram)| {
                let pair = if datagram.len() == PROBE_LEN && datagram.starts_with(b"EDMP") { &datagram[24..40] } else { &datagram[8..24] };
                pairs.iter().any(|known| known == pair)
            });
        }
    }

    fn take(&self) -> Option<(SocketAddrV4, Box<[u8]>)> {
        self.0.try_lock().ok()?.held.pop_front()
    }
}

/// Where a link's frame goes.
pub(crate) enum Path<'a> {
    /// To the host, for it to forward to this member.
    Hub(&'a Id),
    /// Straight to the member's proved address.
    Direct(SocketAddrV4),
}

struct Link {
    member: Id,
    /// The member's room address, once it told it over this link.
    address: Option<Ipv4Addr>,
    session: PairSession,
    candidates: [Option<SocketAddrV4>; PAIR_CANDIDATES_MAX],
    probe_at: u64,
    /// This guest told the member its own room address.
    told: bool,
    /// Since when a directly sent packet has been waiting for its acknowledgement.
    waiting: Option<u64>,
    /// This guest's packets go straight to the member.
    direct: bool,
    /// The direct route was given up. The link stays on the host path.
    ended: bool,
}

impl Link {
    /// The frames that were sent directly and not acknowledged go through the host, oldest
    /// first, as they were sealed.
    fn flush(&mut self, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        while let Some((sequence, frame)) = self.session.next_relay() {
            if !send(Path::Hub(&self.member), frame) { break; }
            self.session.relay_queued(sequence);
        }
    }

    /// Back to the host path for good, and the member is told to do the same.
    fn fall_back(&mut self, frame: &mut [u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        if !self.ended {
            if let Some(n) = self.session.fallback(frame) {
                send(Path::Hub(&self.member), &frame[..n]);
            }
            (self.ended, self.direct) = (true, false);
        }
        self.flush(send);
    }

    /// What an opened frame asks for. The length of a room packet that `out` now holds for
    /// the room: one this member sent from the room address it told for itself, to one
    /// address. A member cannot speak for another's address over its own link.
    fn opened(&mut self, packet: PairPacket, out: &[u8], frame: &mut [u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<usize> {
        match packet {
            PairPacket::Data(n) => match out.get(..n)? {
                // A member has one room address for as long as it is in the room.
                [ADDRESS, a, b, c, d] => {
                    if self.address.is_none() { self.address = Some(Ipv4Addr::new(*a, *b, *c, *d)); }
                    None
                }
                wire @ [PACKET, ..] => {
                    let (route, _) = Route::read_for(Profile::Eden, wire)?;
                    (!route.broadcast && Some(*route.from.ip()) == self.address).then_some(n)
                }
                _ => None,
            },
            PairPacket::AcceptedOffer(offer) => {
                if let Some(n) = self.session.acknowledge_direct(offer, frame) {
                    send(Path::Hub(&self.member), &frame[..n]);
                }
                None
            }
            PairPacket::DirectActive => {
                self.direct = true;
                None
            }
            PairPacket::Fallback => {
                (self.ended, self.direct) = (true, false);
                self.flush(send);
                None
            }
            PairPacket::DeliveryAcknowledged => {
                self.waiting = None;
                None
            }
        }
    }
}

/// A guest's side: its control channel from the host and its links to the other guests.
pub(crate) struct Pairs {
    control: Box<MemberControl>,
    links: Vec<Link>,
    inbox: Inbox,
    /// One sealed frame at a time.
    frame: Box<[u8; PAIR_FRAME]>,
    /// The room packet a frame carried, until the room has taken it.
    packet: Box<[u8; PAIR_PAYLOAD_MAX]>,
}

impl Pairs {
    pub(crate) fn new(control: Box<MemberControl>) -> Self {
        Self { control, links: Vec::new(), inbox: Inbox::new(), frame: Box::new([0; PAIR_FRAME]), packet: Box::new([0; PAIR_PAYLOAD_MAX]) }
    }

    /// For the room socket's gate.
    pub(crate) fn inbox(&self) -> Inbox { self.inbox.clone() }

    /// The links this guest has, and how many of them send straight to the member.
    pub(crate) fn links(&self) -> (usize, usize) {
        (self.links.len(), self.links.iter().filter(|link| link.direct).count())
    }

    fn watch(&self) {
        let mut pairs = [[0; MEMBER_ID]; LINKS];
        for (slot, link) in pairs.iter_mut().zip(&self.links) { *slot = link.session.identity().pair; }
        self.inbox.watch(pairs);
    }

    /// A frame of the host's control channel: the roster, or an introduction. A roster
    /// takes the links to members that left with it. `challenge` is fresh entropy for a
    /// new link's route proof.
    pub(crate) fn control(&mut self, frame: &[u8], now: u64, challenge: &mut dyn FnMut() -> Option<[u8; 16]>) {
        if let Some(roster) = self.control.open_roster(frame) {
            self.links.retain(|link| roster.members().contains(&link.member));
            self.watch();
            return;
        }
        let Some(introduction) = self.control.open_introduction(frame, now) else { return };
        let (identity, candidates) = (introduction.identity(), *introduction.candidates());
        let own = self.control.grant().member;
        let member = identity.members[usize::from(identity.members[0] == own)];
        let Some(session) = challenge().and_then(|challenge| introduction.into_session(now, challenge)) else { return };
        self.links.retain(|link| link.member != member);
        if self.links.len() < LINKS {
            self.links.push(Link { member, address: None, session, candidates, probe_at: now, told: false, waiting: None, direct: false, ended: false });
        }
        self.watch();
    }

    /// A frame another member sent through the host: that member's identity as the host
    /// wrote it, then the frame. The room packet it carried, if it carried one.
    pub(crate) fn relayed(&mut self, body: &[u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<&[u8]> {
        let (member, sealed) = body.split_first_chunk::<MEMBER_ID>()?;
        let Self { links, frame, packet, .. } = self;
        let link = links.iter_mut().find(|link| link.member == *member)?;
        let opened = link.session.open(Transport::Hub, sealed, &mut packet[..])?;
        let n = link.opened(opened, &packet[..], &mut frame[..], send)?;
        Some(&packet[..n])
    }

    /// The pair datagrams the socket read on this pass, up to the first that carried a
    /// room packet: that packet. None when the pass's datagrams are used up.
    pub(crate) fn direct(&mut self, now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<&[u8]> {
        let Self { links, frame, inbox, packet, .. } = self;
        while let Some((from, datagram)) = inbox.take() {
            if datagram.len() == PROBE_LEN && datagram.starts_with(b"EDMP") {
                for link in links.iter_mut() {
                    let Some(action) = link.session.receive_probe(from, &datagram, now) else { continue };
                    if let Some(reply) = action.reply { send(Path::Direct(from), &reply[..]); }
                    // Each end offers the route for its own packets, over the host.
                    if action.established.is_some() {
                        if let Some(n) = link.session.offer_direct(&mut frame[..]) {
                            send(Path::Hub(&link.member), &frame[..n]);
                        }
                    }
                    break;
                }
            } else if let Some(link) = links.iter_mut().find(|link| link.session.identity().pair == datagram[8..24]) {
                let opened = link.session.open(Transport::Direct(from), &datagram, &mut packet[..]);
                let carried = opened.and_then(|opened| link.opened(opened, &packet[..], &mut frame[..], send));
                if let Some(n) = carried { return Some(&packet[..n]); }
            }
        }
        None
    }

    /// A room packet this guest sends. None when no link takes it: it is not for one other
    /// guest that told its room address, or too large for a pair frame. The packet then
    /// goes to the host as it is. Otherwise whether it was sent.
    pub(crate) fn route(&mut self, wire: &[u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<bool> {
        if wire.len() > PAIR_PAYLOAD_MAX { return None; }
        let (route, _) = Route::read_for(Profile::Eden, wire)?;
        if route.broadcast { return None; }
        let Self { links, frame, .. } = self;
        let link = links.iter_mut().find(|link| link.address == Some(*route.to.ip()))?;
        if link.session.send_blocked() { link.fall_back(&mut frame[..], send); }
        let (path, n) = link.session.seal_data(wire, &mut frame[..])?;
        Some(match path {
            Transport::Hub => send(Path::Hub(&link.member), &frame[..n]),
            // A datagram the socket did not take is kept by the link and goes through the
            // host when its acknowledgement does not come.
            Transport::Direct(to) => {
                send(Path::Direct(to), &frame[..n]);
                true
            }
        })
    }

    /// Once per worker pass, after the pass's datagrams: this guest's room address is told
    /// on each new link, routes are probed, received packets are acknowledged, and a link
    /// whose direct packet stayed unacknowledged goes back to the host.
    pub(crate) fn tick(&mut self, own: Ipv4Addr, now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        let Self { links, frame, .. } = self;
        for link in links.iter_mut() {
            if !link.told {
                let [a, b, c, d] = own.octets();
                link.told = link.session.seal_data(&[ADDRESS, a, b, c, d], &mut frame[..]).is_some_and(|(path, n)| match path {
                    Transport::Hub => send(Path::Hub(&link.member), &frame[..n]),
                    Transport::Direct(to) => { send(Path::Direct(to), &frame[..n]); true }
                });
            }
            if !link.ended && now >= link.probe_at && link.candidates.iter().any(Option::is_some) {
                if let Some(probe) = link.session.probe(now) {
                    for candidate in link.candidates.iter().flatten() { send(Path::Direct(*candidate), &probe[..]); }
                }
                link.probe_at = now + PROBE_EVERY_MS;
            }
            if let Some((path, n)) = link.session.delivery_ack(&mut frame[..]) {
                // The acknowledgement is sealed once. One the direct route did not take
                // goes through the host, which takes it as it is.
                let direct = match path {
                    Transport::Direct(to) => send(Path::Direct(to), &frame[..n]),
                    Transport::Hub => false,
                };
                if !direct { send(Path::Hub(&link.member), &frame[..n]); }
            }
            if !link.session.awaiting_delivery() {
                link.waiting = None;
            } else if now.saturating_sub(*link.waiting.get_or_insert(now)) >= ACK_WAIT_MS || link.session.send_blocked() {
                link.fall_back(&mut frame[..], send);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eden_mainline_adapter::secure::{Guest, Host, RoomCode, Workspace};
    use std::io;

    enum Wire {
        Hub(Id, Vec<u8>),
        Direct(SocketAddrV4, Vec<u8>),
    }

    fn wire_of(path: Path<'_>, frame: &[u8]) -> Wire {
        match path {
            Path::Hub(to) => Wire::Hub(*to, frame.to_vec()),
            Path::Direct(to) => Wire::Direct(to, frame.to_vec()),
        }
    }

    struct Member {
        id: Id,
        /// Where the others reach this member's socket.
        socket: SocketAddrV4,
        /// Its address in the room.
        room: Ipv4Addr,
        pairs: Pairs,
        got: Vec<Vec<u8>>,
    }

    struct Room {
        host: Host,
        hub: Hub,
        seats: Vec<u64>,
        members: Vec<Member>,
        seed: u32,
        now: u64,
        /// The members' candidate addresses reach each other.
        reach: bool,
        /// Direct datagrams still to lose.
        lose: usize,
        /// Direct datagrams carried.
        direct: usize,
        /// Frames the host forwarded.
        forwarded: usize,
    }

    fn fill(seed: &mut u32, bytes: &mut [u8]) {
        *seed += 1;
        let mut state = *seed ^ 0x9e37_79b9;
        for byte in bytes {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (state >> 24) as u8 | 1;
        }
    }

    impl Room {
        /// A hosted room with `guests` members that proved the code and joined.
        fn of(guests: u8) -> Self {
            let mut seed = 0u32;
            let mut crypto = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) };
            let host = Host::with_capacity(0, &mut crypto, 4).unwrap();
            let mut room = Self { host, hub: Hub::new(), seats: Vec::new(), members: Vec::new(), seed: 1_000, now: 1_000, reach: true, lose: 0, direct: 0, forwarded: 0 };
            for number in 1..=guests { room.join(number); }
            room
        }

        /// One more guest proves the code, joins, and the host announces the change.
        fn join(&mut self, number: u8) -> Announced {
            let mut seed = self.seed;
            let mut crypto = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) };
            let mut workspace = Workspace::allocate().unwrap();
            let invite = workspace.derive(&RoomCode::parse([b'2'; 8]).unwrap(), 24).unwrap();
            let host_route = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
            let peer = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, number), 2);
            let mut guest = Guest::new(host_route, &invite, 0, &mut crypto).unwrap();
            let hello = *guest.outbound(0).unwrap();
            let challenge = self.host.receive(peer, &hello, &invite, 0, &mut crypto).unwrap().unwrap();
            guest.receive(host_route, &challenge, &invite, 0, &mut crypto).unwrap();
            let share = *guest.outbound(0).unwrap();
            let host_share = self.host.receive(peer, &share, &invite, 0, &mut crypto).unwrap().unwrap();
            guest.receive(host_route, &host_share, &invite, 0, &mut crypto).unwrap();
            let proof = *guest.outbound(0).unwrap();
            guest.note_sent();
            let reply = self.host.receive(peer, &proof, &invite, 0, &mut crypto).unwrap().unwrap();
            let (seat, _) = self.host.take_confirmed_seat(peer, &reply).unwrap();
            let grant = *self.host.control_reply(peer, &reply).unwrap();
            guest.receive(host_route, &reply, &invite, 0, &mut crypto).unwrap();
            guest.receive(host_route, &grant, &invite, 0, &mut crypto).unwrap();
            let mut admitted = guest.take_admitted().unwrap();
            let attach = admitted.attach_proof(&[3; 16], b"join").unwrap();
            assert!(self.host.verify_attach(seat, peer, 0, &[3; 16], b"join", &attach));
            assert!(self.host.commit_seat(seat, 0));
            self.seed = seed;
            self.hub.committed(seat.get());
            let socket = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, number), 4000 + u16::from(number));
            let id = self.hub.seated(seat.get(), socket, self.host.take_seat_control(seat, 0).unwrap()).unwrap();
            self.seats.push(seat.get());
            self.members.push(Member { id, socket, room: Ipv4Addr::new(10, 0, 0, 1 + number), pairs: Pairs::new(admitted.take_member_control().unwrap()), got: Vec::new() });
            self.announce()
        }

        /// The member at `index` leaves, and the host announces the change.
        fn leave(&mut self, index: usize) -> Announced {
            let seat = self.seats.remove(index);
            assert!(self.host.release_seat(eden_mainline_adapter::secure::SeatId::from_raw(seat).unwrap()));
            self.hub.released(seat);
            self.members.remove(index);
            self.announce()
        }

        fn announce(&mut self) -> Announced {
            let (mut seed, mut messages) = (self.seed, Vec::new());
            let done = self.hub.announce(&mut |bytes| { fill(&mut seed, bytes); true }, &mut |to, message| { messages.push((*to, message.to_vec())); true });
            self.seed = seed;
            for (to, message) in messages {
                assert_eq!(message[0], CONTROL_MESSAGE);
                let (now, member) = (self.now, self.members.iter_mut().find(|member| member.id == to).unwrap());
                member.pairs.control(&message[1..], now, &mut || { let mut challenge = [0; 16]; fill(&mut seed, &mut challenge); Some(challenge) });
            }
            self.seed = seed;
            done
        }

        /// Carries what `from` sent: frames for the host to forward, and direct datagrams.
        fn carry(&mut self, from: usize, sent: Vec<Wire>) -> Vec<(usize, Vec<Wire>)> {
            let (id, socket) = (self.members[from].id, self.members[from].socket);
            let mut next = Vec::new();
            for sent in sent {
                let mut replies = Vec::new();
                match sent {
                    Wire::Hub(to, frame) => {
                        self.forwarded += 1;
                        let Some(index) = self.members.iter().position(|member| member.id == to) else { continue };
                        let member = &mut self.members[index];
                        let body = [&id[..], &frame[..]].concat();
                        let got = member.pairs.relayed(&body, &mut |path, frame| { replies.push(wire_of(path, frame)); true }).map(<[u8]>::to_vec);
                        member.got.extend(got);
                        next.push((index, replies));
                    }
                    Wire::Direct(to, frame) => {
                        let Some(index) = self.members.iter().position(|member| member.socket == to).filter(|_| self.reach) else { continue };
                        if self.lose > 0 && frame.starts_with(b"EDMT") {
                            self.lose -= 1;
                            continue;
                        }
                        self.direct += 1;
                        let (now, member) = (self.now, &mut self.members[index]);
                        assert!(member.pairs.inbox().offer(socket, &frame));
                        while let Some(got) = member.pairs.direct(now, &mut |path, frame| { replies.push(wire_of(path, frame)); true }).map(<[u8]>::to_vec) {
                            member.got.push(got);
                        }
                        next.push((index, replies));
                    }
                }
            }
            next
        }

        /// Every member's worker passes until nobody has anything left to send.
        fn settle(&mut self) {
            for _ in 0..40 {
                let mut work = Vec::new();
                for index in 0..self.members.len() {
                    let (now, member, mut sent) = (self.now, &mut self.members[index], Vec::new());
                    member.pairs.tick(member.room, now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
                    work.push((index, sent));
                }
                let mut quiet = true;
                while let Some((from, sent)) = work.pop() {
                    quiet &= sent.is_empty();
                    work.extend(self.carry(from, sent));
                }
                if quiet { return; }
                self.now += 1;
            }
            panic!("the room did not settle");
        }

        /// A room packet from the member at `from` to the member at `to`.
        fn packet(&self, from: usize, to: usize, payload: &[u8]) -> Vec<u8> {
            let route = Route { from: SocketAddrV4::new(self.members[from].room, 30_000), to: SocketAddrV4::new(self.members[to].room, 30_000), broadcast: false };
            let mut wire = [0; 2048];
            let n = route.encode_for(Profile::Eden, payload, &mut wire).unwrap();
            wire[..n].to_vec()
        }

        /// The member at `from` sends the room packet `wire`; false when no link took it.
        fn send(&mut self, from: usize, wire: &[u8]) -> bool {
            let mut sent = Vec::new();
            let routed = self.members[from].pairs.route(wire, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
            let mut work = vec![(from, sent)];
            while let Some((from, sent)) = work.pop() { work.extend(self.carry(from, sent)); }
            routed == Some(true)
        }
    }

    #[test]
    fn the_host_tells_every_member_the_roster_and_introduces_each_pair_once() {
        let mut room = Room::of(0);
        // One guest: a roster, nobody to introduce.
        assert_eq!(room.join(1), Announced { rosters: 1, introductions: 0, failed: 0 });
        assert_eq!(room.join(2), Announced { rosters: 2, introductions: 1, failed: 0 });
        // The third guest meets the two; their own link is not made again.
        assert_eq!(room.join(3), Announced { rosters: 3, introductions: 2, failed: 0 });
        assert_eq!(room.members.iter().map(|member| member.pairs.links().0).collect::<Vec<_>>(), [2, 2, 2]);
        // Nothing changed: nothing is said.
        assert_eq!(room.announce(), Announced::default());
    }

    #[test]
    fn two_members_seal_their_packets_and_the_host_forwards_them_unread() {
        let mut room = Room::of(2);
        let (there, back) = (room.packet(0, 1, b"to the other guest"), room.packet(1, 0, b"and back"));
        // Before the two told each other their room addresses no link takes a packet.
        assert!(!room.send(0, &there));
        room.reach = false;
        room.settle();
        let before = room.forwarded;
        assert!(room.send(0, &there) && room.send(1, &back));
        assert_eq!((room.members[1].got.as_slice(), room.members[0].got.as_slice()), (&[there.clone()][..], &[back][..]));
        // Nothing answers at the candidates of this room, so both went through the host.
        assert_eq!((room.forwarded - before, room.direct), (2, 0));
        // These stay with the host: a packet too large for a pair frame, one to everybody,
        // one to an address no guest told, and a message that is no room packet.
        let all = Route { from: SocketAddrV4::new(room.members[0].room, 1), to: SocketAddrV4::new(Ipv4Addr::BROADCAST, 1), broadcast: true };
        let mut wire = [0; 64];
        let n = all.encode_for(Profile::Eden, b"all", &mut wire).unwrap();
        let large = room.packet(0, 1, &[7; PAIR_PAYLOAD_MAX]);
        let mut elsewhere = there.clone();
        elsewhere[12] ^= 0x40;
        assert!(!room.send(0, &large) && !room.send(0, &wire[..n]) && !room.send(0, &elsewhere) && !room.send(0, &[6, 1, 2]));
        // A member cannot send under an address that is not the one it told.
        let forged = room.packet(1, 1, b"as somebody else");
        let got = room.members[1].got.len();
        let link = &mut room.members[0].pairs.links[0];
        let mut frame = [0; PAIR_FRAME];
        let (_, n) = link.session.seal_data(&forged, &mut frame).unwrap();
        let (id, to) = (room.members[0].id, room.members[1].id);
        let body = [&id[..], &frame[..n]].concat();
        let member = room.members.iter_mut().find(|member| member.id == to).unwrap();
        assert!(member.pairs.relayed(&body, &mut |_, _| true).is_none());
        assert_eq!(room.members[1].got.len(), got);
    }

    /// Two members whose candidates reach each other: the route is proved and offered.
    fn direct() -> Room {
        let mut room = Room::of(2);
        room.settle();
        assert_eq!(room.members.iter().map(|member| member.pairs.links()).collect::<Vec<_>>(), [(1, 1), (1, 1)]);
        room
    }

    #[test]
    fn a_proved_route_carries_the_packets_and_each_is_acknowledged() {
        let mut room = direct();
        let (forwarded, carried) = (room.forwarded, room.direct);
        let packets: Vec<_> = (0..20u8).map(|n| room.packet(0, 1, &[n])).collect();
        for packet in &packets {
            assert!(room.send(0, packet));
            room.settle();
        }
        assert_eq!(room.members[1].got, packets);
        // Nothing of it went through the host: twenty packets and their acknowledgements.
        assert_eq!((room.forwarded, room.direct - carried), (forwarded, 40));
        assert_eq!(room.members[0].pairs.links(), (1, 1));
    }

    #[test]
    fn a_packet_lost_on_the_direct_route_arrives_through_the_host_in_order() {
        let mut room = direct();
        let packets: Vec<_> = (0..5u8).map(|n| room.packet(0, 1, &[n])).collect();
        room.lose = 1;
        for packet in &packets { assert!(room.send(0, packet)); }
        // The first was lost; the four behind it are not handed on across the gap.
        assert!(room.members[1].got.is_empty());
        room.settle();
        assert!(room.members[1].got.is_empty());
        room.now += ACK_WAIT_MS;
        room.settle();
        assert_eq!(room.members[1].got, packets);
        // The link stays on the host path, and still carries packets both ways.
        assert_eq!(room.members.iter().map(|member| member.pairs.links()).collect::<Vec<_>>(), [(1, 0), (1, 0)]);
        let (direct, there, back) = (room.direct, room.packet(0, 1, &[9]), room.packet(1, 0, &[8]));
        assert!(room.send(0, &there) && room.send(1, &back));
        assert_eq!((room.members[1].got.last(), room.members[0].got.as_slice(), room.direct), (Some(&there), &[back][..], direct));
    }

    #[test]
    fn eight_unacknowledged_packets_send_the_ninth_and_all_before_it_through_the_host() {
        let mut room = direct();
        let packets: Vec<_> = (0..9u8).map(|n| room.packet(0, 1, &[n])).collect();
        room.lose = usize::MAX;
        for packet in &packets { assert!(room.send(0, packet)); }
        assert_eq!(room.members[1].got, packets);
        assert_eq!(room.members[0].pairs.links(), (1, 0));
    }

    #[test]
    fn a_member_that_left_takes_its_links_with_it() {
        let mut room = Room::of(3);
        room.settle();
        let gone = room.packet(0, 2, b"to the one that leaves");
        assert!(room.send(0, &gone));
        assert_eq!(room.leave(2), Announced { rosters: 2, introductions: 0, failed: 0 });
        assert_eq!(room.members.iter().map(|member| member.pairs.links().0).collect::<Vec<_>>(), [1, 1]);
        // No link takes a packet for the member that left.
        assert!(!room.send(0, &gone));
        // The two that stayed keep their link as it was.
        let kept = room.packet(0, 1, b"still here");
        assert!(room.send(0, &kept));
        assert_eq!(room.members[1].got.last(), Some(&kept));
        // A new guest in the freed seat is introduced to both.
        assert_eq!(room.join(4), Announced { rosters: 3, introductions: 2, failed: 0 });
    }

    #[test]
    fn the_socket_keeps_only_datagrams_of_a_pair_the_guest_has() {
        let room = Room::of(2);
        let (inbox, from) = (room.members[0].pairs.inbox(), SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 9), 9));
        // The room transport's datagram is not taken.
        assert!(!inbox.offer(from, &[0x80, 0, 1, 2]));
        // A pair datagram is, whoever sent it; one that names no pair of this guest is dropped.
        let mut probe = [0; PROBE_LEN];
        probe[..5].copy_from_slice(b"EDMP\x01");
        assert!(inbox.offer(from, &probe) && inbox.take().is_none());
        probe[24..40].copy_from_slice(&[7; 16]);
        assert!(inbox.offer(from, &probe) && inbox.take().is_none());
        let pair = room.members[0].pairs.links[0].session.identity().pair;
        probe[24..40].copy_from_slice(&pair);
        for _ in 0..HELD + 4 { assert!(inbox.offer(from, &probe)); }
        // No more than one pass reads.
        assert_eq!(std::iter::from_fn(|| inbox.take()).count(), HELD);
        // A pair frame of a wrong size is the pairs' and dropped.
        assert!(inbox.offer(from, b"EDMT\x01") && inbox.take().is_none());
    }
}
