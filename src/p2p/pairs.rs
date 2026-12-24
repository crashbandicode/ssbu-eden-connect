//! Direct links between the guests of a room by code.
//!
//! The host stays every guest's way into the room. It also tells each guest, over that
//! guest's sealed control channel, who is in the room (the roster) and which room address
//! each member has (the map), and gives every two guests one secret between them (an
//! introduction). With it the two seal the room packets they send each other, so the host
//! forwards those unread, and they try to prove a route straight to each other. Once both
//! proved it, packets travel that route; a packet the other end does not acknowledge goes
//! through the host again, the very same sealed bytes, in order, and the link stays on the
//! host from then on.
//!
//! The adapter owns the keys, the proof, the sequence numbers and the acknowledgement.
//! This module decides when to probe, when to give a route up, and what is sent where.
//! Nothing here may log an identity, an address or a key.

use eden_mainline_adapter::secure::{
    member_control::{Introduction, MemberControl, Roster, RosterAddresses, CONTROL_OVERHEAD, PAIR_CANDIDATES_MAX},
    pair_session::{PairPacket, PairSession, PAIR_OVERHEAD, PAIR_PAYLOAD_MAX},
    authority::VoterIdentity,
    pairs::{PairIdentity, Transport, PROBE_LEN},
};
use std::{
    collections::VecDeque,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{Arc, Mutex},
};
use zeroize::Zeroizing;

use crate::model::{CONTROL_MESSAGE, MEMBER_ID};
use crate::p2p::authority::Elector;
use crate::proxy::{Profile, Route};

type Id = [u8; MEMBER_ID];

/// The other guests one guest can have a link to.
const LINKS: usize = 7;
/// How long two introduced guests may take to prove a route. The adapter's upper bound.
const PROVE_MS: u32 = 12_000;
/// The time between two probes of one link. The adapter allows twelve per introduction.
const PROBE_EVERY_MS: u64 = 500;
/// How long the oldest packet sent on a direct route may wait while the member
/// acknowledges nothing new, before the link goes back to the host. A direct route answers
/// within a frame or two; the host path is slower than that, never lost.
const ACK_WAIT_MS: u64 = 250;
/// The pair datagrams one worker pass keeps for the links: the socket's read budget.
const HELD: usize = 32;
/// The largest control frame: a roster.
const CONTROL_FRAME: usize = 8 + MEMBER_ID + 8 * MEMBER_ID + CONTROL_OVERHEAD;
/// The largest pair frame.
pub(crate) const PAIR_FRAME: usize = PAIR_OVERHEAD + PAIR_PAYLOAD_MAX;
/// The first byte of a room packet, the only thing a pair frame carries.
const PACKET: u8 = 5;

/// What one turn of the host's sealed control channels did.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Announced {
    /// Members that were told the roster and the map.
    pub(crate) rosters: u8,
    /// Pairs that were introduced to each other.
    pub(crate) introductions: u8,
    /// Members that could not be told and leave the room.
    pub(crate) failed: u8,
}

struct Seat {
    seat: u64,
    member: Id,
    /// Where the host's room transport hears this member.
    address: SocketAddrV4,
    /// Its address in the room.
    room: Ipv4Addr,
    control: Box<MemberControl>,
    /// The host could not tell this member something. It was sent away and is passed over
    /// until its seat is released.
    retired: bool,
    /// The voting key it registered. Kept for a hand-over; an ordinary room asks no votes.
    voter: Option<VoterIdentity>,
}

/// The host's side: one control channel per guest that joined the room.
pub(crate) struct Hub {
    /// The host's own identity in the roster, drawn for the first roster and fixed for
    /// the room.
    creator: Option<Id>,
    /// The roster generation the members were last told.
    announced: u64,
    /// The seats the adapter committed.
    committed: Vec<u64>,
    seats: Vec<Seat>,
    /// The pairs that hold an introduction. A pair is introduced once; a later roster
    /// leaves its link as it is.
    introduced: Vec<(Id, Id)>,
}

impl Hub {
    pub(crate) fn new() -> Self {
        Self { creator: None, announced: 0, committed: Vec::new(), seats: Vec::new(), introduced: Vec::new() }
    }

    /// The adapter committed `seat`.
    pub(crate) fn committed(&mut self, seat: u64) {
        if !self.committed.contains(&seat) { self.committed.push(seat); }
    }

    /// The member in `seat` joined the room from `address` and was given the room address
    /// `room`; `control` is its channel.
    pub(crate) fn seated(&mut self, seat: u64, address: SocketAddrV4, room: Ipv4Addr, control: Box<MemberControl>) -> Option<Id> {
        if self.seats.len() == LINKS || self.seats.iter().any(|held| held.seat == seat) { return None; }
        let member = control.grant().member;
        self.seats.push(Seat { seat, member, address, room, control, retired: false, voter: None });
        Some(member)
    }

    /// The adapter let go of `seat`.
    /// A frame a member sent the host on its sealed channel: its voting key, once. The
    /// adapter takes it only from the member's own committed seat. Off the admission path:
    /// nothing waits for it.
    pub(crate) fn heard(&mut self, member: &Id, frame: &[u8]) -> bool {
        let Some(seat) = self.seats.iter_mut().find(|seat| seat.member == *member && !seat.retired) else { return false };
        let Some(voter) = seat.control.open_voter_key(frame) else { return false };
        seat.voter = Some(voter);
        true
    }

    /// How many of the seated members have registered a voting key.
    pub(crate) fn enrolled(&self) -> usize {
        self.seats.iter().filter(|seat| seat.voter.is_some()).count()
    }

    pub(crate) fn released(&mut self, seat: u64) {
        self.committed.retain(|held| *held != seat);
        if let Some(index) = self.seats.iter().position(|held| held.seat == seat) {
            let gone = self.seats.swap_remove(index).member;
            self.introduced.retain(|(first, second)| *first != gone && *second != gone);
        }
    }

    /// One sealed message for one member. A member the host cannot seal for, or whose
    /// queue does not take the message, is sent away: `send` with no message does that.
    /// Its seat's release then gives the others a corrected roster.
    fn tell(seat: &mut Seat, message: &mut [u8; 1 + CONTROL_FRAME], send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool, seal: impl FnOnce(&mut MemberControl, &mut [u8]) -> Option<usize>) -> bool {
        let told = match seal(&mut seat.control, &mut message[1..]) {
            Some(n) => send(&seat.member, Some(&message[..1 + n])),
            None => {
                send(&seat.member, None);
                false
            }
        };
        seat.retired |= !told;
        told
    }

    /// Once per worker pass, with the adapter's roster generation and the host's own room
    /// address. After the room's members changed, every member is told the roster and then
    /// the map of room addresses; every two members that have no link yet are introduced.
    /// `send` queues one message for one member on the room's reliable channel, in the
    /// order given, and sends that member away when it cannot, or when it is given none.
    pub(crate) fn announce(&mut self, generation: Option<u64>, own: Ipv4Addr, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> Announced {
        let mut done = Announced::default();
        let Some(generation) = generation else { return done };
        // Every committed seat has handed over its channel; until then the roster would
        // name a member the adapter does not let this host speak for.
        if self.seats.is_empty() || self.seats.len() != self.committed.len() { return done; }
        let mut message = [0; 1 + CONTROL_FRAME];
        message[0] = CONTROL_MESSAGE;
        if self.announced != generation {
            let creator = match self.creator {
                Some(creator) => creator,
                None => {
                    let mut creator = [0; MEMBER_ID];
                    // Tried again on the next pass.
                    if !entropy(&mut creator) { return done; }
                    *self.creator.insert(creator)
                }
            };
            let mut members = [[0; MEMBER_ID]; 8];
            members[0] = creator;
            for (slot, seat) in members[1..].iter_mut().zip(&self.seats) { *slot = seat.member; }
            members[..self.seats.len() + 1].sort_unstable();
            let Some(roster) = Roster::new(generation, creator, members) else { return done };
            let mut map = RosterAddresses { generation, addresses: [Ipv4Addr::UNSPECIFIED; 8] };
            for (slot, member) in map.addresses.iter_mut().zip(roster.members()) {
                *slot = self.seats.iter().find(|seat| seat.member == *member).map_or(own, |seat| seat.room);
            }
            self.announced = generation;
            for seat in self.seats.iter_mut().filter(|seat| !seat.retired) {
                let told = Self::tell(seat, &mut message, send, |control, out| control.seal_roster(roster, out))
                    && Self::tell(seat, &mut message, send, |control, out| control.seal_addresses(map, out));
                if told { done.rosters += 1; } else { done.failed += 1; }
            }
        }
        for first in 0..self.seats.len() {
            for second in first + 1..self.seats.len() {
                let (low, high) = if self.seats[first].member < self.seats[second].member { (first, second) } else { (second, first) };
                let pair = (self.seats[low].member, self.seats[high].member);
                if self.seats[first].retired || self.seats[second].retired || self.introduced.contains(&pair) { continue; }
                let grant = self.seats[low].control.grant();
                let (mut id, mut secret) = ([0; MEMBER_ID], Zeroizing::new([0; 32]));
                // Tried again on the next pass.
                if !entropy(&mut id) || !entropy(&mut secret[..]) { continue; }
                self.introduced.push(pair);
                let identity = PairIdentity {
                    room: grant.room,
                    pair: id,
                    coordinator_generation: grant.coordinator_generation,
                    roster_generation: generation,
                    members: [pair.0, pair.1],
                };
                // The second is given the secret only when the first has it: neither may
                // send the other a frame it cannot open.
                let mut both = true;
                for (to, other) in [(low, high), (high, low)] {
                    if !both { break; }
                    let mut candidates = [None; PAIR_CANDIDATES_MAX];
                    candidates[0] = Some(self.seats[other].address);
                    // An address the adapter does not take as a candidate: the two keep
                    // their link on the host path.
                    let introduction = Introduction::new(identity, secret.clone(), PROVE_MS, candidates)
                        .or_else(|| Introduction::new(identity, secret.clone(), PROVE_MS, [None; PAIR_CANDIDATES_MAX]));
                    both = Self::tell(&mut self.seats[to], &mut message, send, |control, out| control.seal_introduction(&introduction?, out));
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
            // A proved NAT mapping may differ from the introduction, but a probe
            // must not solicit a reply to a source excluded as a route candidate.
            let ip = from.ip();
            if from.port() == 0 || ip.is_unspecified() || ip.is_loopback() || ip.is_link_local() || ip.octets()[0] >= 224 {
                return true;
            }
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
    /// To the host itself, on this guest's sealed channel.
    Host,
}

struct Link {
    member: Id,
    /// The member's room address, from the host's map.
    address: Option<Ipv4Addr>,
    session: PairSession,
    /// One opaque hub offer can arrive before the last proof datagram. It grants
    /// nothing until the adapter opens it again on the proved route.
    early_offer: Option<[u8; PAIR_OVERHEAD + 16]>,
    candidates: [Option<SocketAddrV4>; PAIR_CANDIDATES_MAX],
    probe_at: u64,
    /// Since when the oldest packet sent directly has waited while the member
    /// acknowledged nothing new.
    waiting: Option<u64>,
    /// The last packet the member acknowledged.
    delivered: u64,
    /// This guest's packets go straight to the member.
    direct: bool,
    /// The direct route was given up. The link stays on the host path.
    ended: bool,
}

impl Link {
    /// The frames that were sent directly and not acknowledged go through the host, oldest
    /// first, as they were sealed. False when the host's queue did not take one: that one
    /// stays the link's next, and nothing newer may pass it.
    fn flush(&mut self, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        while let Some((sequence, frame)) = self.session.next_relay() {
            if !send(Path::Hub(&self.member), frame) { return false; }
            self.session.relay_queued(sequence);
        }
        true
    }

    /// Back to the host path for good, and the member is told to do the same. False when
    /// the host's queue did not take all of it.
    fn fall_back(&mut self, frame: &mut [u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        if !self.ended {
            self.early_offer = None;
            (self.ended, self.direct, self.waiting) = (true, false, None);
            if let Some(n) = self.session.fallback(frame) {
                if !send(Path::Hub(&self.member), &frame[..n]) { return false; }
            }
        }
        self.flush(send)
    }

    /// What an opened frame asks for. The length of a room packet that `out` now holds for
    /// the room: one from the room address the host's map gives this member, to this
    /// guest's own address and no other. A member cannot speak for another's address over
    /// its own link, nor to everybody.
    fn opened(&mut self, packet: PairPacket, out: &[u8], own: Option<Ipv4Addr>, now: u64, frame: &mut [u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<usize> {
        match packet {
            PairPacket::Data(n) => {
                let wire = out.get(..n).filter(|wire| wire.first() == Some(&PACKET))?;
                let (route, _) = Route::read_for(Profile::Eden, wire)?;
                (!route.broadcast && self.address == Some(*route.from.ip()) && own == Some(*route.to.ip())).then_some(n)
            }
            PairPacket::AcceptedOffer(offer) => {
                if let Some(n) = self.session.acknowledge_direct(offer, frame) {
                    send(Path::Hub(&self.member), &frame[..n]);
                }
                // The member offered, so it has proved the route: this end's own offer
                // cannot reach it before that. An offer that did would be lost for good.
                if let Some(n) = self.session.offer_direct(frame) {
                    send(Path::Hub(&self.member), &frame[..n]);
                }
                None
            }
            PairPacket::DirectActive => {
                self.direct = true;
                None
            }
            PairPacket::Fallback => {
                self.early_offer = None;
                (self.ended, self.direct, self.waiting) = (true, false, None);
                self.flush(send);
                None
            }
            // Only an acknowledgement of something new restarts the wait. One that repeats
            // the last says a later packet arrived and an earlier one did not.
            PairPacket::DeliveryAcknowledged(delivered) => {
                if delivered > self.delivered {
                    self.delivered = delivered;
                    self.waiting = (!self.ended && self.session.awaiting_delivery()).then_some(now);
                }
                None
            }
            // A signed authority message from this member. Nothing reads one yet, and the
            // frame alone gives its sender nothing.
            PairPacket::Authority(_) => None,
        }
    }
}

/// A guest's side: its control channel from the host and its links to the other guests.
pub(crate) struct Pairs {
    control: Box<MemberControl>,
    /// Who is in the room, as the host last told.
    roster: Option<Roster>,
    /// The members' room addresses, as the host last told.
    map: Vec<(Id, Ipv4Addr)>,
    links: Vec<Link>,
    /// This guest's vote in the room, made at the first roster.
    elector: Option<Box<Elector>>,
    /// What this guest sealed for the host and the host's queue has yet to take, in the
    /// order sealed: the host takes nothing that comes after a gap.
    outbox: VecDeque<Box<[u8]>>,
    inbox: Inbox,
    /// One sealed frame at a time.
    frame: Box<[u8; PAIR_FRAME]>,
    /// The room packet a frame carried, until the room has taken it.
    packet: Box<[u8; PAIR_PAYLOAD_MAX]>,
}

fn address_of(map: &[(Id, Ipv4Addr)], member: &Id) -> Option<Ipv4Addr> {
    map.iter().find(|(known, _)| known == member).map(|(_, address)| *address)
}

impl Pairs {
    pub(crate) fn new(control: Box<MemberControl>) -> Self {
        Self { control, roster: None, map: Vec::new(), links: Vec::new(), elector: None, outbox: VecDeque::new(), inbox: Inbox::new(), frame: Box::new([0; PAIR_FRAME]), packet: Box::new([0; PAIR_PAYLOAD_MAX]) }
    }

    /// For the room socket's gate.
    pub(crate) fn inbox(&self) -> Inbox { self.inbox.clone() }

    /// The links this guest has, and how many of them send straight to the member.
    pub(crate) fn links(&self) -> (usize, usize) {
        (self.links.len(), self.links.iter().filter(|link| link.direct).count())
    }

    /// This guest's own room address in the host's map.
    fn own(&self) -> Option<Ipv4Addr> {
        address_of(&self.map, &self.control.grant().member)
    }

    fn watch(&self) {
        let mut pairs = [[0; MEMBER_ID]; LINKS];
        for (slot, link) in pairs.iter_mut().zip(&self.links) { *slot = link.session.identity().pair; }
        self.inbox.watch(pairs);
    }

    /// A frame of the host's control channel: the roster, the map of room addresses, or an
    /// introduction. A roster takes the links to members that left with it. `own` is the
    /// room address the host gave this guest when it joined, and `entropy` fills a new
    /// link's route proof and this guest's voting key. An error ends the visit: the host and the
    /// other guests go on as if this guest had what the frame gave it, and nothing sent
    /// again would change that.
    pub(crate) fn control(&mut self, frame: &[u8], own: Ipv4Addr, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Result<(), &'static str> {
        if let Some(roster) = self.control.open_roster(frame) {
            self.links.retain(|link| roster.members().contains(&link.member));
            self.roster = Some(roster);
            self.watch();
            // A member of the room has a vote in it. The host is told the key once; a
            // guest that cannot make one stays, without a vote.
            let grant = self.control.grant();
            if self.elector.is_none() { self.elector = Elector::new(grant.room, grant.member, entropy); }
            let sealed = self.elector.as_ref().and_then(|elector| self.control.seal_voter_key(elector.voter(), &mut self.frame[..]));
            if let Some(n) = sealed { self.outbox.push_back(self.frame[..n].into()); }
            self.post(send);
            return Ok(());
        }
        if let Some(map) = self.control.open_addresses(frame) {
            let Some(roster) = self.roster else { return Ok(()) };
            self.map.clear();
            self.map.extend(roster.members().iter().copied().zip(map.addresses));
            // Before any packet is taken under it: a map that gives this guest another
            // address than the host did at the join is not used at all.
            if self.own() != Some(own) {
                self.map.clear();
                for link in &mut self.links { link.address = None; }
                return Err("protocol_error");
            }
            for link in &mut self.links { link.address = address_of(&self.map, &link.member); }
            return Ok(());
        }
        let Some(introduction) = self.control.open_introduction(frame, now) else { return Ok(()) };
        let (identity, candidates) = (introduction.identity(), *introduction.candidates());
        let own = self.control.grant().member;
        let member = identity.members[usize::from(identity.members[0] == own)];
        // The host introduces a pair once and the other guest has its end by now.
        let mut challenge = [0; 16];
        let Some(session) = entropy(&mut challenge).then(|| introduction.into_session(now, challenge)).flatten() else { return Err("link_setup") };
        self.links.retain(|link| link.member != member);
        if self.links.len() < LINKS {
            let address = address_of(&self.map, &member);
            self.links.push(Link { member, address, session, early_offer: None, candidates, probe_at: now, waiting: None, delivered: 0, direct: false, ended: false });
        }
        self.watch();
        Ok(())
    }

    /// Offers the host what this guest sealed for it, oldest first, as far as the host's
    /// queue takes it. Nothing of it is urgent: what is left goes on a later pass.
    fn post(&mut self, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        while self.outbox.front().is_some_and(|frame| send(Path::Host, frame)) { self.outbox.pop_front(); }
    }

    /// A frame another member sent through the host: that member's identity as the host
    /// wrote it, then the frame. The room packet it carried, if it carried one.
    pub(crate) fn relayed(&mut self, body: &[u8], now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<&[u8]> {
        let (member, sealed) = body.split_first_chunk::<MEMBER_ID>()?;
        let own = self.own();
        let Self { links, frame, packet, .. } = self;
        let link = links.iter_mut().find(|link| link.member == *member)?;
        let Some(opened) = link.session.open(Transport::Hub, sealed, &mut packet[..]) else {
            // EDMT v1 Offer (two u64s). These public fields only select what to
            // retain for this link. Proof and acceptance both stay in the adapter.
            if !link.ended && !link.direct && sealed.starts_with(b"EDMT\x01\x02")
                && sealed.get(8..24) == Some(&link.session.identity().pair[..])
                && sealed.len() == PAIR_OVERHEAD + 16
            {
                link.early_offer = sealed.try_into().ok();
            }
            return None;
        };
        let n = link.opened(opened, &packet[..], own, now, &mut frame[..], send)?;
        Some(&packet[..n])
    }

    /// The pair datagrams the socket read on this pass, up to the first that carried a
    /// room packet: that packet. None when the pass's datagrams are used up.
    pub(crate) fn direct(&mut self, now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<&[u8]> {
        let own = self.own();
        let Self { links, frame, inbox, packet, .. } = self;
        while let Some((from, datagram)) = inbox.take() {
            if datagram.len() == PROBE_LEN && datagram.starts_with(b"EDMP") {
                for link in links.iter_mut() {
                    let Some(action) = link.session.receive_probe(from, &datagram, now) else { continue };
                    if let Some(reply) = action.reply { send(Path::Direct(from), &reply[..]); }
                    if action.established.is_none() { break; }
                    let offered = link.early_offer.take().and_then(|early| link.session.open(Transport::Hub, &early, &mut packet[..]));
                    if let Some(opened @ PairPacket::AcceptedOffer(_)) = offered {
                        link.opened(opened, &packet[..], own, now, &mut frame[..], send);
                        break;
                    }
                    // Each end offers the route for its own packets, over the host. The end
                    // whose proof ends with a datagram still on its way to the member waits
                    // for the member's offer: the host's channel may be the faster one.
                    if action.reply.is_none() {
                        if let Some(n) = link.session.offer_direct(&mut frame[..]) {
                            send(Path::Hub(&link.member), &frame[..n]);
                        }
                    }
                    break;
                }
            } else if let Some(link) = links.iter_mut().find(|link| link.session.identity().pair == datagram[8..24]) {
                let opened = link.session.open(Transport::Direct(from), &datagram, &mut packet[..]);
                let carried = opened.and_then(|opened| link.opened(opened, &packet[..], own, now, &mut frame[..], send));
                if let Some(n) = carried { return Some(&packet[..n]); }
            }
        }
        None
    }

    /// A room packet this guest sends. None only when it is no link's: it is not a room
    /// packet for one other guest that has a link. The packet then goes to the host as it
    /// is; one too large for a pair frame does too, once everything the link sent before
    /// it and has no acknowledgement for is on its way through the host. Otherwise whether
    /// it was sent. A frame the host's queue did not take is never passed by a newer one.
    pub(crate) fn route(&mut self, wire: &[u8], now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<bool> {
        if wire.first() != Some(&PACKET) { return None; }
        let (route, _) = Route::read_for(Profile::Eden, wire)?;
        if route.broadcast { return None; }
        let Self { links, frame, .. } = self;
        let link = links.iter_mut().find(|link| link.address == Some(*route.to.ip()))?;
        if wire.len() > PAIR_PAYLOAD_MAX {
            if link.session.awaiting_delivery() && !link.fall_back(&mut frame[..], send) { return Some(false); }
            return None;
        }
        // A ninth packet without an acknowledgement, or earlier ones the host has yet to take.
        if link.session.send_blocked() && !link.fall_back(&mut frame[..], send) { return Some(false); }
        let Some((path, n)) = link.session.seal_data(wire, &mut frame[..]) else { return Some(false) };
        Some(match path {
            Transport::Hub => send(Path::Hub(&link.member), &frame[..n]),
            Transport::Direct(to) => {
                if link.waiting.is_none() { link.waiting = Some(now); }
                // The link keeps the frame until it is acknowledged. One the socket did
                // not take goes through the host at once, and the link with it.
                send(Path::Direct(to), &frame[..n]) || link.fall_back(&mut frame[..], send)
            }
        })
    }

    /// Once per worker pass, after the pass's datagrams: routes are probed, received
    /// packets are acknowledged, and a link whose oldest direct packet waited too long
    /// goes back to the host.
    pub(crate) fn tick(&mut self, now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        self.post(send);
        let Self { links, frame, .. } = self;
        for link in links.iter_mut() {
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
                if !direct && !send(Path::Hub(&link.member), &frame[..n]) { return; }
            }
            if link.ended || !link.session.awaiting_delivery() {
                link.waiting = None;
            } else if now.saturating_sub(*link.waiting.get_or_insert(now)) >= ACK_WAIT_MS && !link.fall_back(&mut frame[..], send) {
                return;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eden_mainline_adapter::secure::{Guest, Host, RoomCode, SeatId, Workspace};
    use std::io;

    /// The host's own room address.
    const HOST: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

    enum Wire {
        Hub(Id, Vec<u8>),
        Direct(SocketAddrV4, Vec<u8>),
        Host(Vec<u8>),
    }

    fn wire_of(path: Path<'_>, frame: &[u8]) -> Wire {
        match path {
            Path::Hub(to) => Wire::Hub(*to, frame.to_vec()),
            Path::Direct(to) => Wire::Direct(to, frame.to_vec()),
            Path::Host => Wire::Host(frame.to_vec()),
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
        /// The adapter's roster generation: one more for every seat it committed and for
        /// every committed seat it released.
        generation: u64,
        seats: Vec<u64>,
        members: Vec<Member>,
        seed: u32,
        now: u64,
        /// The members' candidate addresses reach each other.
        reach: bool,
        /// Direct datagrams still to lose.
        lose: usize,
        /// Which of the direct datagrams still to come is lost, whatever it is.
        skip: Option<usize>,
        /// Direct datagrams carried.
        direct: usize,
        /// Frames the host forwarded.
        forwarded: usize,
        /// A member, and how many more messages the host's queue takes for it.
        mute: Option<(Id, usize)>,
        /// The members the host sent away.
        retired: Vec<Id>,
        /// A member that gets no entropy for a link.
        dry: Option<Id>,
        /// The host's queue takes nothing a guest seals for the host itself.
        deaf: bool,
        /// The members whose visit a control frame ended, and why.
        ended: Vec<(Id, &'static str)>,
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
            let mut room = Self {
                host, hub: Hub::new(), generation: 0, seats: Vec::new(), members: Vec::new(), seed: 1_000, now: 1_000,
                reach: true, lose: 0, skip: None, direct: 0, forwarded: 0, mute: None, retired: Vec::new(), dry: None, deaf: false, ended: Vec::new(),
            };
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
            self.generation += 1;
            self.hub.committed(seat.get());
            let socket = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, number), 4000 + u16::from(number));
            let address = Ipv4Addr::new(10, 0, 0, 1 + number);
            let id = self.hub.seated(seat.get(), socket, address, self.host.take_seat_control(seat, 0).unwrap()).unwrap();
            self.seats.push(seat.get());
            self.members.push(Member { id, socket, room: address, pairs: Pairs::new(admitted.take_member_control().unwrap()), got: Vec::new() });
            self.announce()
        }

        /// The member at `index` leaves, and the host announces the change.
        fn leave(&mut self, index: usize) -> Announced {
            let seat = self.seats.remove(index);
            assert!(self.host.release_seat(SeatId::from_raw(seat).unwrap()));
            self.generation += 1;
            self.hub.released(seat);
            self.members.remove(index);
            self.announce()
        }

        fn announce(&mut self) -> Announced {
            let (mut seed, mut messages, mut mute, mut retired) = (self.seed, Vec::new(), self.mute, Vec::new());
            let done = self.hub.announce(Some(self.generation), HOST, &mut |bytes| { fill(&mut seed, bytes); true }, &mut |to, message| {
                let taken = match &mut mute {
                    Some((member, left)) if *member == *to => {
                        let taken = *left > 0;
                        *left = left.saturating_sub(1);
                        taken
                    }
                    _ => true,
                };
                match message {
                    Some(message) if taken => { messages.push((*to, message.to_vec())); true }
                    _ => { retired.push(*to); false }
                }
            });
            (self.seed, self.mute) = (seed, mute);
            self.retired.extend(retired);
            for (to, message) in messages {
                assert_eq!(message[0], CONTROL_MESSAGE);
                let (now, dry, deaf, member) = (self.now, self.dry == Some(to), self.deaf, self.members.iter_mut().find(|member| member.id == to).unwrap());
                let mut sent = Vec::new();
                let done = member.pairs.control(&message[1..], member.room, now, &mut |bytes| {
                    fill(&mut seed, bytes);
                    !dry
                }, &mut |path, frame| {
                    if deaf && matches!(path, Path::Host) { return false; }
                    sent.push(wire_of(path, frame));
                    true
                });
                if let Err(reason) = done { self.ended.push((to, reason)); }
                let from = self.members.iter().position(|member| member.id == to).unwrap();
                self.deliver(from, sent);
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
                    Wire::Host(frame) => { self.hub.heard(&id, &frame); }
                    Wire::Hub(to, frame) => {
                        self.forwarded += 1;
                        let Some(index) = self.members.iter().position(|member| member.id == to) else { continue };
                        let (now, member) = (self.now, &mut self.members[index]);
                        let body = [&id[..], &frame[..]].concat();
                        let got = member.pairs.relayed(&body, now, &mut |path, frame| { replies.push(wire_of(path, frame)); true }).map(<[u8]>::to_vec);
                        member.got.extend(got);
                        next.push((index, replies));
                    }
                    Wire::Direct(to, frame) => {
                        let Some(index) = self.members.iter().position(|member| member.socket == to).filter(|_| self.reach) else { continue };
                        if let Some(skip) = self.skip {
                            self.skip = skip.checked_sub(1);
                            if skip == 0 { continue; }
                        }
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

        /// Carries what `from` sent, and everything sent in answer.
        fn deliver(&mut self, from: usize, sent: Vec<Wire>) {
            // In the order sent: the host's channel is an ordered one.
            let mut work = VecDeque::from([(from, sent)]);
            while let Some((from, sent)) = work.pop_front() { work.extend(self.carry(from, sent)); }
        }

        /// One member's worker pass. Whether it had nothing to send.
        fn turn(&mut self, index: usize) -> bool {
            let (now, deaf, member, mut sent) = (self.now, self.deaf, &mut self.members[index], Vec::new());
            member.pairs.tick(now, &mut |path, frame| {
                if deaf && matches!(path, Path::Host) { return false; }
                sent.push(wire_of(path, frame));
                true
            });
            let quiet = sent.is_empty();
            self.deliver(index, sent);
            quiet
        }

        /// Every member's worker pass at this moment. Whether none had anything to send.
        fn pass(&mut self) -> bool {
            let mut quiet = true;
            for index in 0..self.members.len() { quiet &= self.turn(index); }
            quiet
        }

        /// Worker passes until nobody has anything left to send.
        fn settle(&mut self) {
            for _ in 0..40 {
                if self.pass() { return; }
                self.now += 1;
            }
            panic!("the room did not settle");
        }

        /// A room packet from the member at `from` to the member at `to`.
        fn packet(&self, from: usize, to: usize, payload: &[u8]) -> Vec<u8> {
            self.addressed(from, self.members[to].room, payload)
        }

        /// A room packet from the member at `from` to the room address `to`.
        fn addressed(&self, from: usize, to: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
            let route = Route { from: SocketAddrV4::new(self.members[from].room, 30_000), to: SocketAddrV4::new(to, 30_000), broadcast: false };
            let mut wire = [0; 2048];
            let n = route.encode_for(Profile::Eden, payload, &mut wire).unwrap();
            wire[..n].to_vec()
        }

        /// The member at `from` sends the room packet `wire`; false when no link took it.
        fn send(&mut self, from: usize, wire: &[u8]) -> bool {
            let (now, mut sent) = (self.now, Vec::new());
            let routed = self.members[from].pairs.route(wire, now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
            self.deliver(from, sent);
            routed == Some(true)
        }

        /// What the member at `to` makes of `wire` when the member at `from` seals it on
        /// their link and the host forwards it.
        fn sealed(&mut self, from: usize, to: usize, wire: &[u8]) -> Option<Vec<u8>> {
            let (id, target, now) = (self.members[from].id, self.members[to].id, self.now);
            let link = self.members[from].pairs.links.iter_mut().find(|link| link.member == target).unwrap();
            let mut frame = [0; PAIR_FRAME];
            let (_, n) = link.session.seal_data(wire, &mut frame).unwrap();
            let body = [&id[..], &frame[..n]].concat();
            self.members[to].pairs.relayed(&body, now, &mut |_, _| true).map(<[u8]>::to_vec)
        }

        fn links(&self) -> Vec<(usize, usize)> {
            self.members.iter().map(|member| member.pairs.links()).collect()
        }
    }

    #[test]
    fn the_host_tells_every_member_the_roster_and_introduces_each_pair_once() {
        let mut room = Room::of(0);
        // One guest: a roster and its map, nobody to introduce.
        assert_eq!(room.join(1), Announced { rosters: 1, introductions: 0, failed: 0 });
        assert_eq!(room.join(2), Announced { rosters: 2, introductions: 1, failed: 0 });
        // The third guest meets the two; their own link is not made again.
        assert_eq!(room.join(3), Announced { rosters: 3, introductions: 2, failed: 0 });
        assert_eq!(room.links().iter().map(|links| links.0).collect::<Vec<_>>(), [2, 2, 2]);
        // Every member has every other's room address from the host, and its own.
        for member in &room.members {
            assert_eq!(member.pairs.own(), Some(member.room));
            assert!(member.pairs.links.iter().all(|link| link.address.is_some()));
            assert_eq!(address_of(&member.pairs.map, &room.hub.creator.unwrap()), Some(HOST));
        }
        // Nothing changed: nothing is said.
        assert_eq!(room.announce(), Announced::default());
        assert!(room.retired.is_empty());
    }

    #[test]
    fn a_member_the_host_cannot_tell_leaves_and_the_others_get_a_corrected_roster() {
        let mut room = Room::of(2);
        // The second member's queue takes the roster and the map of the next change, and
        // not its introduction to the third.
        let muted = room.members[1].id;
        room.mute = Some((muted, 2));
        assert_eq!(room.join(3), Announced { rosters: 3, introductions: 1, failed: 1 });
        assert_eq!(room.retired, [muted]);
        // It is passed over from here on.
        assert_eq!(room.announce(), Announced::default());
        // Its seat's release tells the two others who is left; their link stays.
        assert_eq!(room.leave(1), Announced { rosters: 2, introductions: 0, failed: 0 });
        assert_eq!(room.links().iter().map(|links| links.0).collect::<Vec<_>>(), [1, 1]);
        let kept = room.packet(0, 1, b"still here");
        assert!(room.send(0, &kept));
        assert_eq!(room.members[1].got, [kept]);

        // A member that cannot be told the roster itself is not introduced to anybody.
        let mut room = Room::of(2);
        let muted = room.members[0].id;
        room.mute = Some((muted, 0));
        assert_eq!(room.join(3), Announced { rosters: 2, introductions: 1, failed: 1 });
        assert_eq!(room.retired, [muted]);
        assert_eq!(room.links().iter().map(|links| links.0).collect::<Vec<_>>(), [1, 2, 1]);
    }

    #[test]
    fn two_members_seal_their_packets_and_the_host_forwards_them_unread() {
        let mut room = Room::of(2);
        room.reach = false;
        room.settle();
        let (there, back) = (room.packet(0, 1, b"to the other guest"), room.packet(1, 0, b"and back"));
        let before = room.forwarded;
        assert!(room.send(0, &there) && room.send(1, &back));
        assert_eq!((room.members[1].got.as_slice(), room.members[0].got.as_slice()), (&[there.clone()][..], &[back][..]));
        // Nothing answers at the candidates of this room, so both went through the host.
        assert_eq!((room.forwarded - before, room.direct), (2, 0));
        // These stay with the host: a packet too large for a pair frame, one to everybody,
        // one to an address no guest has, and a message that is no room packet.
        let all = Route { from: SocketAddrV4::new(room.members[0].room, 1), to: SocketAddrV4::new(Ipv4Addr::BROADCAST, 1), broadcast: true };
        let mut wire = [0; 64];
        let n = all.encode_for(Profile::Eden, b"all", &mut wire).unwrap();
        let large = room.packet(0, 1, &[7; PAIR_PAYLOAD_MAX]);
        let elsewhere = room.addressed(0, Ipv4Addr::new(10, 0, 0, 99), b"nobody");
        for stays in [&large[..], &wire[..n], &elsewhere[..], &[6, 1, 2][..]] {
            let now = room.now;
            assert_eq!(room.members[0].pairs.route(stays, now, &mut |_, _| panic!("no link's packet")), None);
        }
        // A member cannot send under an address that is not its own in the host's map,
        // nor to an address that is not the receiver's, nor to everybody's.
        let got = room.members[1].got.len();
        let forged = room.packet(1, 1, b"as somebody else");
        let stray = room.addressed(0, Ipv4Addr::new(10, 0, 0, 99), b"to somebody else");
        let everybody = room.addressed(0, Ipv4Addr::new(10, 0, 0, 255), b"to everybody");
        assert!(room.sealed(0, 1, &forged).is_none() && room.sealed(0, 1, &stray).is_none() && room.sealed(0, 1, &everybody).is_none());
        assert_eq!(room.members[1].got.len(), got);
        assert_eq!(room.sealed(0, 1, &there), Some(there));
    }

    #[test]
    fn every_guest_registers_its_voting_key_with_the_host_once() {
        let mut room = Room::of(3);
        assert_eq!(room.hub.enrolled(), 3);
        let keys: Vec<_> = room.hub.seats.iter().map(|seat| seat.voter.unwrap()).collect();
        assert!(keys.iter().all(|key| room.members.iter().any(|member| member.id == key.member)));
        // A later roster brings no second key, and a member cannot register for another.
        assert_eq!(room.leave(2), Announced { rosters: 2, introductions: 0, failed: 0 });
        assert_eq!(room.hub.enrolled(), 2);
        let first = room.members[0].id;
        let mut frame = [0; PAIR_FRAME];
        let pairs = &mut room.members[0].pairs;
        assert!(pairs.control.seal_voter_key(pairs.elector.as_ref().unwrap().voter(), &mut frame).is_none());
        let other = Elector::new(pairs.control.grant().room, first, &mut |bytes| { bytes.fill(7); true }).unwrap();
        assert!(pairs.control.seal_voter_key(other.voter(), &mut frame).is_none());
        // The room asked nobody for a vote: the guests have a key and no cohort.
        assert!(room.retired.is_empty() && room.ended.is_empty());
    }

    #[test]
    fn a_key_the_hosts_queue_does_not_take_is_kept_and_registers_once() {
        let mut room = Room::of(0);
        room.deaf = true;
        room.join(1);
        room.join(2);
        // Both guests are in the room with their link, and neither visit ended.
        assert_eq!((room.hub.enrolled(), room.ended.len()), (0, 0));
        assert_eq!(room.links().iter().map(|links| links.0).collect::<Vec<_>>(), [1, 1]);
        // One member's own registration, sent under the other's name, registers nobody.
        let captured = room.members[0].pairs.outbox.front().unwrap().clone();
        let other = room.members[1].id;
        assert!(!room.hub.heard(&other, &captured));
        room.pass();
        assert_eq!(room.hub.enrolled(), 0);
        // The queue has room again: each key goes once, and the other member's is its own.
        room.deaf = false;
        room.pass();
        assert_eq!(room.hub.enrolled(), 2);
        assert!(room.members.iter().all(|member| member.pairs.outbox.is_empty()));
        room.pass();
        assert_eq!(room.hub.enrolled(), 2);
        assert!(room.ended.is_empty());
    }

    #[test]
    fn a_guest_that_cannot_set_its_end_of_a_link_up_ends_its_visit() {
        let mut room = Room::of(1);
        let dry = room.members[0].id;
        room.dry = Some(dry);
        // The host made the introduction, once, and the new guest has its end of the link.
        assert_eq!(room.join(2), Announced { rosters: 2, introductions: 1, failed: 0 });
        assert_eq!(room.links(), [(0, 0), (1, 0)]);
        assert_eq!(room.ended, [(dry, "link_setup")]);
    }

    #[test]
    fn a_map_that_gives_a_guest_another_address_than_its_join_did_is_not_used() {
        let mut room = Room::of(2);
        room.reach = false;
        // The next map names the room's broadcast address for the second member.
        let (wronged, everybody) = (room.members[1].id, Ipv4Addr::new(10, 0, 0, 255));
        room.hub.seats.iter_mut().find(|seat| seat.member == wronged).unwrap().room = everybody;
        room.join(3);
        assert_eq!(room.ended, [(wronged, "protocol_error")]);
        // Nothing a member seals on that pass reaches its room: not under the map's
        // address, which the room would take for a packet to everybody, nor under its own.
        let (to_all, to_it) = (room.addressed(0, everybody, b"to the map's address"), room.packet(0, 1, b"to its own"));
        assert!(room.sealed(0, 1, &to_all).is_none() && room.sealed(0, 1, &to_it).is_none());
        assert!(room.members[1].got.is_empty());
    }

    /// Two members whose candidates reach each other: the route is proved and offered.
    fn direct() -> Room {
        let mut room = Room::of(2);
        room.settle();
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
        room
    }

    fn early_offer(corrupt: bool) -> (Room, usize) {
        let mut room = Room::of(2);
        let a = usize::from(room.members[0].id > room.members[1].id);
        let b = 1 - a;
        let probe = room.members[a].pairs.links[0].session.probe(room.now).unwrap();
        let mut flight = vec![Wire::Direct(room.members[b].socket, probe.to_vec())];
        // Leave the responder's final confirmation in flight.
        for from in [a, b, a] {
            let mut replies = room.carry(from, flight);
            assert_eq!(replies.len(), 1);
            flight = replies.pop().unwrap().1;
        }
        // A peer that offers as soon as it proves the path can beat the confirmation.
        let mut offer = [0; PAIR_FRAME];
        let n = room.members[b].pairs.links[0].session.offer_direct(&mut offer).unwrap();
        if corrupt { offer[n - 1] ^= 1; }
        let early = Wire::Hub(room.members[a].id, offer[..n].to_vec());
        let held = room.carry(b, vec![early]);
        assert_eq!(held.len(), 1);
        assert!(held[0].1.is_empty());
        assert_eq!(room.links(), [(1, 0), (1, 0)]);
        room.deliver(b, flight);
        (room, b)
    }

    #[test]
    fn an_offer_that_beats_the_last_proof_waits_for_the_proved_route() {
        let (room, _) = early_offer(false);
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
    }

    #[test]
    fn proof_alone_does_not_accept_a_damaged_early_offer() {
        let (room, responder) = early_offer(true);
        assert_eq!(room.members[responder].pairs.links(), (1, 0));
        assert_eq!(room.members[1 - responder].pairs.links(), (1, 1));
    }

    #[test]
    fn a_lost_datagram_of_the_route_proof_still_ends_with_both_ends_direct() {
        // Whichever datagram it is, the last of the proof too: the end that waits for it
        // has not proved the route yet, so SSC waits to make its own offer.
        for lost in 0..6 {
            let mut room = Room::of(2);
            room.skip = Some(lost);
            for _ in 0..3 {
                room.settle();
                room.now += PROBE_EVERY_MS;
            }
            room.settle();
            assert_eq!(room.links(), [(1, 1), (1, 1)], "datagram {lost}");
        }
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
        // A large packet for the same member finds nothing owed, and the link stays.
        let (large, now) = (room.packet(0, 1, &[7; PAIR_PAYLOAD_MAX]), room.now);
        assert_eq!(room.members[0].pairs.route(&large, now, &mut |_, _| panic!("nothing is owed")), None);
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
        assert_eq!(room.links(), [(1, 0), (1, 0)]);
        let (direct, there, back) = (room.direct, room.packet(0, 1, &[9]), room.packet(1, 0, &[8]));
        assert!(room.send(0, &there) && room.send(1, &back));
        assert_eq!((room.members[1].got.last(), room.members[0].got.as_slice(), room.direct), (Some(&there), &[back][..], direct));
    }

    #[test]
    fn an_acknowledgement_read_on_the_pass_the_wait_ends_keeps_the_route() {
        let mut room = direct();
        let (sent, packet) = (room.now, room.packet(0, 1, b"in time"));
        assert!(room.send(0, &packet));
        // The member's acknowledgement reaches the sender on the very pass its wait would
        // end. It is read before the wait is judged.
        room.now = sent + ACK_WAIT_MS;
        assert!(!room.turn(1));
        room.turn(0);
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
        assert!(room.members[0].pairs.links[0].waiting.is_none());
    }

    #[test]
    fn an_acknowledgement_of_nothing_new_does_not_restart_the_wait() {
        let mut room = direct();
        room.now += ACK_WAIT_MS + 1;
        let (sent, packets) = (room.now, [room.packet(0, 1, &[0]), room.packet(0, 1, &[1])]);
        // The first is lost and the second arrives: the member acknowledges what it had
        // before, which is nothing.
        room.lose = 1;
        assert!(room.send(0, &packets[0]) && room.send(0, &packets[1]));
        room.now = sent + ACK_WAIT_MS - 2;
        assert!(!room.turn(1));
        assert_eq!(room.members[0].pairs.links[0].waiting, Some(sent));
        room.now = sent + ACK_WAIT_MS - 1;
        room.pass();
        assert_eq!((room.links(), room.members[1].got.len()), (vec![(1, 1), (1, 1)], 0));
        room.now = sent + ACK_WAIT_MS;
        room.pass();
        assert_eq!(room.members[1].got, packets);
        assert_eq!(room.links(), [(1, 0), (1, 0)]);
    }

    #[test]
    fn eight_unacknowledged_packets_send_the_ninth_and_all_before_it_through_the_host() {
        let mut room = direct();
        let packets: Vec<_> = (0..9u8).map(|n| room.packet(0, 1, &[n])).collect();
        room.lose = usize::MAX;
        for packet in &packets[..8] { assert!(room.send(0, packet)); }
        // Eight are out and none acknowledged. Until a ninth is sent or the wait ends,
        // the route stays.
        room.pass();
        assert_eq!((room.members[0].pairs.links(), room.members[1].got.len()), ((1, 1), 0));
        assert!(room.send(0, &packets[8]));
        assert_eq!(room.members[1].got, packets);
        assert_eq!(room.members[0].pairs.links(), (1, 0));
    }

    #[test]
    fn a_frame_the_host_cannot_queue_stays_the_links_next() {
        let mut room = direct();
        let packets: Vec<_> = (0..9u8).map(|n| room.packet(0, 1, &[n])).collect();
        room.lose = usize::MAX;
        for packet in &packets[..8] { assert!(room.send(0, packet)); }
        // The ninth sends the link back to the host. The host's queue takes the word of
        // that and the first of the eight, and not the second.
        let (now, mut sent, mut asked) = (room.now, Vec::new(), 0);
        let routed = room.members[0].pairs.route(&packets[8], now, &mut |path, frame| {
            asked += 1;
            if asked < 3 { sent.push(wire_of(path, frame)); }
            asked < 3
        });
        // Nothing was tried behind the one that was not taken, and the ninth was not sent
        // on any path.
        assert_eq!((routed, asked, sent.len()), (Some(false), 3, 2));
        room.deliver(0, sent);
        assert_eq!(room.members[1].got, packets[..1]);
        // A large packet for the same member does not pass the seven either.
        let large = room.packet(0, 1, &[7; PAIR_PAYLOAD_MAX]);
        assert_eq!(room.members[0].pairs.route(&large, now, &mut |_, _| false), Some(false));
        // Once the queue takes frames again, the seven go first, as they were sealed.
        assert!(room.send(0, &packets[8]));
        assert_eq!(room.members[1].got, packets);
    }

    #[test]
    fn a_large_packet_waits_behind_what_the_link_still_owes() {
        let mut room = direct();
        let (small, large) = (room.packet(0, 1, b"first"), room.packet(0, 1, &[7; PAIR_PAYLOAD_MAX]));
        room.lose = 1;
        assert!(room.send(0, &small));
        assert!(room.members[1].got.is_empty());
        // The large one goes to the host as it is, behind the lost one's sealed bytes.
        let (now, mut sent) = (room.now, Vec::new());
        assert_eq!(room.members[0].pairs.route(&large, now, &mut |path, frame| { sent.push(wire_of(path, frame)); true }), None);
        assert!(sent.iter().all(|wire| matches!(wire, Wire::Hub(..))));
        room.deliver(0, sent);
        assert_eq!(room.members[1].got, [small]);
        assert_eq!(room.links(), [(1, 0), (1, 0)]);
    }

    #[test]
    fn a_datagram_the_socket_does_not_take_goes_through_the_host_at_once() {
        let mut room = direct();
        let (packet, now, mut sent) = (room.packet(0, 1, b"not on the wire"), room.now, Vec::new());
        let routed = room.members[0].pairs.route(&packet, now, &mut |path, frame| match path {
            Path::Direct(_) | Path::Host => false,
            Path::Hub(_) => { sent.push(wire_of(path, frame)); true }
        });
        assert_eq!(routed, Some(true));
        room.deliver(0, sent);
        assert_eq!(room.members[1].got, [packet]);
        assert_eq!(room.links(), [(1, 0), (1, 0)]);
    }

    #[test]
    fn a_member_that_left_takes_its_links_with_it() {
        let mut room = Room::of(3);
        room.settle();
        assert_eq!(room.links(), [(2, 2), (2, 2), (2, 2)]);
        let gone = room.packet(0, 2, b"to the one that leaves");
        assert!(room.send(0, &gone));
        let (left, from) = (room.members[2].id, room.members[2].socket);
        let pair = room.members[0].pairs.links.iter().find(|link| link.member == left).unwrap().session.identity().pair;
        assert_eq!(room.leave(2), Announced { rosters: 2, introductions: 0, failed: 0 });
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
        // No link takes a packet for the member that left, and the socket keeps no
        // datagram of the pair it had with it.
        assert!(!room.send(0, &gone));
        let mut probe = [0; PROBE_LEN];
        probe[..5].copy_from_slice(b"EDMP\x01");
        probe[24..40].copy_from_slice(&pair);
        let inbox = room.members[0].pairs.inbox();
        assert!(inbox.offer(from, &probe) && inbox.take().is_none());
        // The two that stayed keep their link as it was.
        let kept = room.packet(0, 1, b"still here");
        assert!(room.send(0, &kept));
        assert_eq!(room.members[1].got.last(), Some(&kept));
        // A new guest in the freed seat is introduced to both.
        assert_eq!(room.join(4), Announced { rosters: 3, introductions: 2, failed: 0 });
    }

    #[test]
    fn probes_may_change_ports_but_their_sources_must_be_usable_candidates() {
        let mut room = Room::of(2);
        let a = usize::from(room.members[0].id > room.members[1].id);
        let probe = room.members[a].pairs.links[0].session.probe(room.now).unwrap();
        let pairs = &mut room.members[1 - a].pairs;
        let inbox = pairs.inbox();
        for ip in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::LOCALHOST, Ipv4Addr::BROADCAST,
            Ipv4Addr::new(169, 254, 1, 2), Ipv4Addr::new(224, 0, 0, 1), Ipv4Addr::new(240, 0, 0, 1)] {
            assert!(inbox.offer(SocketAddrV4::new(ip, 9), &probe));
            assert!(pairs.direct(room.now, &mut |_, _| panic!("no reply to an invalid source")).is_none());
        }
        let mut mapped = room.members[a].socket;
        mapped.set_port(0);
        assert!(inbox.offer(mapped, &probe) && inbox.take().is_none());
        mapped.set_port(9);
        assert!(inbox.offer(mapped, &probe));
        let mut answered = false;
        let _ = room.members[1 - a].pairs.direct(room.now, &mut |path, _| {
            answered = matches!(path, Path::Direct(to) if to == mapped);
            true
        });
        assert!(answered);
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
