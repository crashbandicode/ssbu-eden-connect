//! 0.3.4: a room by code changes its host as often as its players like. The same four players go
//! through every change. Each host is a real SecureRendezvous with the product's Hub and the
//! product's own driver (`chair::Leaving`), each guest the product's Pairs, admitted through the
//! adapter's own handshake. Time goes a millisecond a step; datagrams get lost.

use super::secure_room::{krpc, Capture, GuestSocket, Sent, TestTime, CARRIER, TUNNELED_HINT, UTC};
use super::*;
use crate::p2p::chair::Leaving;
use crate::reliable::Budget;
use eden_mainline_adapter::{secure::{private_transfer_fixture::admission_dispatch_allowed, Availability, CodeDisplay, Side}, IngressQueue};

/// What a player runs: who may take the room first, and how it behaves as a host that left.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Plays {
    /// Forwards the members' frames also once retired, and tells the others a roster without the
    /// player that took the room.
    Eden,
    Ssc,
    /// SSC 0.3.3: does not say that it can move again.
    Older,
}

/// Where the players are while the host leaves.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Moment { RoomsList, AfterMatch, InMatch }

/// On its way. The first number: which host's room it belongs to.
enum Load {
    Note(u32, Id, Vec<u8>),
    Relay(u32, Id, Id, Vec<u8>),
    Word(u32, Id, Vec<u8>),
    Relayed(u32, Id, Id, Vec<u8>),
    Datagram(SocketAddrV4, SocketAddrV4, Vec<u8>),
    /// On the replacement connection, which is a new one at every change: nothing of it reaches the next.
    Standby(u32, Id, Id, Vec<u8>),
}

#[derive(Default)]
struct Net {
    on_way: Vec<(u64, u64, Load)>, last: Vec<((u32, Id, Id, u8), u64)>, count: u64, loss: u32, dice: u32,
    /// What the host of this term tells this player comes this much later, from its first word on:
    /// the roster, the addresses and the introductions, which share one ENet channel.
    late: Option<(u32, Id, u64)>,
}

impl Net {
    fn roll(&mut self, below: u32) -> u32 {
        self.dice ^= self.dice << 13;
        self.dice ^= self.dice >> 17;
        self.dice ^= self.dice << 5;
        self.dice % below
    }
    fn lost(&mut self) -> bool { self.roll(1_000) < self.loss }
    fn put(&mut self, at: u64, load: Load) { self.count += 1; self.on_way.push((at, self.count, load)); }
    fn cast(&mut self, now: u64, load: Load) {
        let at = now + 1 + u64::from(self.roll(3));
        if !self.lost() { self.put(at, load); }
    }
    /// ENet's reliable channel: again after 50 ms, then twice that, handed on in the order sent.
    fn reliable(&mut self, now: u64, lane: (u32, Id, Id, u8), load: Load) {
        let (mut at, mut again) = (now + 1 + u64::from(self.roll(3)), 50);
        while self.lost() { at += again; again *= 2; }
        if let Some((.., ms)) = self.late.filter(|(term, to, _)| lane == (*term, NOBODY, *to, 1)) { (at, self.late) = (at + ms, None); }
        if let Some(held) = self.last.iter_mut().find(|held| held.0 == lane) { at = at.max(held.1); held.1 = at; } else { self.last.push((lane, at)); }
        self.put(at, load);
    }
    fn due(&mut self, now: u64) -> Vec<Load> {
        let (mut due, mut at) = (Vec::new(), 0);
        while at < self.on_way.len() { if self.on_way[at].0 <= now { due.push(self.on_way.swap_remove(at)); } else { at += 1; } }
        due.sort_by_key(|load| (load.0, load.1));
        due.into_iter().map(|(.., load)| load).collect()
    }
}

const NOBODY: Id = [0; MEMBER_ID];

/// The player that hosts, or hosted until now.
struct Seated {
    person: usize,
    term: u32,
    hub: Hub,
    worker: Box<SecureRendezvous>,
    input: IngressQueue,
    sent: Sent,
    /// What the worker wrote for somebody who joins.
    mail: Vec<(SocketAddrV4, Vec<u8>)>,
    room: Ipv4Addr,
    /// Since when its part is over: somebody took the room.
    done: Option<u64>,
    told: bool,
    /// What its hand-over came to, other than done.
    over: Option<(u64, String)>,
}

struct Player { person: usize, term: u32, member: Member, waiting: Vec<Load> }

struct Chain {
    plays: [Plays; 4],
    host: Seated,
    retiring: Option<Seated>,
    old: Vec<Seated>,
    guests: Vec<Player>,
    /// The guest that holds the room, and when it stands.
    taking: Option<(usize, Box<Seated>, u64)>,
    net: Net,
    now: u64,
    seed: u32,
    joins: u16,
    playing: bool,
    /// The match: how many packets went from one player to another, and the first of them on the
    /// pair the two have now.
    match_sent: std::collections::BTreeMap<(usize, usize), ([u8; 16], u32, u32)>,
    time: TestTime,
}

fn socket(person: usize) -> SocketAddrV4 { SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1 + person as u8), 4_001 + person as u16) }
fn address(person: usize) -> Ipv4Addr { Ipv4Addr::new(10, 0, 0, 1 + person as u8) }
const SEED_NODE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), 4_002);

/// The product's driver for the host `at`.
macro_rules! driver { ($seated:expr, $now:expr) => { Leaving { room: &mut $seated.worker, utc_ms: UTC * 1_000 + $now } } }

impl Seated {
    fn id(&self) -> Id { self.hub.creator.unwrap() }

    /// One pass of its room, as the worker's `room_turn`.
    fn pass(&mut self, now: u64, net: &mut Net, seed: &mut u32) {
        let (generation, room, mut words) = (self.worker.roster_generation(), self.room, Vec::new());
        let mut send = |to: &Id, message: Option<&[u8]>| message.is_some_and(|message| { words.push((*to, message.to_vec())); true });
        let mut entropy = |bytes: &mut [u8]| { fill(seed, bytes); true };
        if self.done.is_none() { self.hub.announce(&Budget::default(), generation, room, &mut entropy, &mut send); }
        self.hub.certification_pass(now, &mut driver!(self, now), &mut send);
        match self.hub.transfer(now, &mut driver!(self, now), &Budget::default(), &mut entropy, &mut send) {
            Some(Handover::Done) => { self.done.get_or_insert(now); }
            Some(Handover::Running) | None => {}
            Some(ended) => { self.over.get_or_insert_with(|| (now, format!("{ended:?}"))); }
        }
        for (to, message) in words { net.reliable(now, (self.term, NOBODY, to, 1), Load::Word(self.term, to, message)); }
    }

    /// The adapter's own turn: its DHT is answered, and what it says to a player that joins is kept.
    fn tick(&mut self, now: u64, seed: &mut u32) {
        let mut crypto = |bytes: &mut [u8]| -> io::Result<()> { fill(seed, bytes); Ok(()) };
        let utc = UTC + now / 1_000;
        self.worker.tick(utc, now, &mut crypto).unwrap();
        // The key work of `Attempt::admission`, done here at once: a room that was taken over gets its next code by it.
        if self.worker.availability(now) == Availability::Expired {
            if let Some(reopen) = self.worker.begin_reopen(utc, now, &mut crypto).unwrap() {
                assert!(self.worker.finish_reopen(reopen.run(), utc, now, &mut crypto).unwrap());
            }
        } else if let Some(derivation) = self.worker.take_host_derivation() {
            self.worker.complete_host_derivation(derivation.run()).unwrap();
        }
        for (to, packet) in std::mem::take(&mut *self.sent.lock().unwrap()) {
            match krpc(to, &packet, None) {
                Some(reply) => { self.input.ingest(to, &reply); }
                None => self.mail.push((to, packet)),
            }
        }
    }

    /// Eden, once the player that took the room is gone from the old one.
    fn roster_without(&mut self, taker: Id, now: u64, net: &mut Net) {
        let seat = self.hub.seats.iter().find(|seat| seat.member == taker).unwrap().seat;
        assert!(self.worker.release(SeatId::from_raw(seat).unwrap()));
        let (generation, creator) = (self.worker.roster_generation().unwrap(), self.id());
        let mut members = [[0; MEMBER_ID]; 8];
        members[0] = creator;
        for (slot, seat) in members[1..].iter_mut().zip(self.hub.seats.iter().filter(|seat| seat.member != taker)) { *slot = seat.member; }
        let count = self.hub.seats.len();
        members[..count].sort_unstable();
        let roster = Roster::new(generation, creator, members).unwrap();
        for seat in self.hub.seats.iter_mut().filter(|seat| seat.member != taker) {
            let mut frame = [0; 1 + CONTROL_FRAME];
            frame[0] = CONTROL_MESSAGE;
            let Some(n) = seat.control.seal_roster(roster, &mut frame[1..]) else { continue };
            net.reliable(now, (self.term, NOBODY, seat.member, 1), Load::Word(self.term, seat.member, frame[..1 + n].to_vec()));
        }
    }

    /// The invariant of an old host: nobody gets in there, whatever it is asked.
    fn shut_out(&mut self, now: u64) {
        assert!(!admission_dispatch_allowed(&mut self.worker, now));
        assert!(!self.worker.set_waiting_eligible(true, now));
        assert!(!matches!(self.worker.code_display(), CodeDisplay::Current { .. }));
    }
}

impl Chain {
    fn open(plays: [Plays; 4], loss: u32, dice: u32) -> Self {
        let time = TestTime::new();
        let mut seed = dice.wrapping_mul(1_000);
        let sent: Sent = Arc::default();
        let (dht, input) = Rendezvous::with_ingress(Capture(sent.clone()), &[SEED_NODE], true).unwrap();
        let mut crypto = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) };
        let code = RoomCode::parse([b'2'; 8]).unwrap();
        let mut worker = SecureRendezvous::new_host_with_policy(dht, (4, crate::p2p::transfer_policy::BY_CODE), code, None, UTC, 0, &mut crypto).unwrap();
        assert!(worker.enable_room_routing());
        let mut host = Seated { person: 0, term: 1, hub: Hub::new(), worker, input, sent, mail: Vec::new(), room: address(0), done: None, told: false, over: None };
        assert!(host.hub.certify_genesis(&mut driver!(host, 0), &mut |bytes| { fill(&mut seed, bytes); true }));
        let net = Net { loss, dice: dice.wrapping_mul(0x9e37_79b9) | 1, ..Net::default() };
        let mut chain = Self { plays, host, retiring: None, old: Vec::new(), guests: Vec::new(), taking: None, net, now: 0, seed, joins: 0, playing: false, match_sent: Default::default(), time };
        chain.until(2_000, "the code is out", |chain| chain.host.worker.progress().first_close_ack_ms.is_some());
        for person in 1..4 { chain.join(person); }
        chain
    }

    fn run(&mut self, ms: u64) { for _ in 0..ms { self.step(); } }

    fn until(&mut self, ms: u64, what: &str, done: impl Fn(&Self) -> bool) {
        for _ in 0..ms {
            if done(self) { return; }
            self.step();
        }
        let terms: Vec<_> = self.guests.iter().map(|guest| (guest.person, guest.term)).collect();
        let left = (self.host.hub.invited.0.len(), self.host.hub.invited.2);
        let stuck: Vec<_> = self.guests.iter().filter(|guest| guest.term != self.host.term).map(|guest| {
            let (pairs, now) = (&guest.member.pairs, self.now);
            (guest.person, pairs.succession.as_deref().map(|s| (now - s.since, s.settled, s.lost, s.host.is_some(), s.retirement.is_some(),
                s.stage.as_deref().map(|stage| stage.confirmed()))),
                pairs.links.iter().map(|link| (link.direct, link.ended, link.route.is_some(), link.session.awaiting_delivery())).collect::<Vec<_>>())
        }).collect();
        println!("invitations left {left:?}; who did not follow (since, settled, lost, host, retirement, legs confirmed), links: {stuck:?}");
        panic!("not within {ms} ms: {what}; now {} host {} term {} over {:?} declined {:?} at {:?} retiring {:?} guests {terms:?} loss {}",
            self.now, self.host.person, self.host.term, self.host.over, self.host.hub.declined(), self.host.hub.transfer.as_deref().map(Hub::stood), self.retiring.as_ref().map(|old| (old.person, old.done, old.over.clone())), self.net.loss);
    }

    /// One millisecond of everybody.
    fn step(&mut self) {
        self.now += 1;
        self.time.pass(1);
        let now = self.now;
        for load in self.net.due(now) { self.land(load); }
        if now.is_multiple_of(50) {
            self.host.tick(now, &mut self.seed);
            if let Some(old) = self.retiring.as_mut() { old.tick(now, &mut self.seed); }
        }
        if now.is_multiple_of(5) {
            self.host.pass(now, &mut self.net, &mut self.seed);
            let (from, mut casts) = (socket(self.host.person), Vec::new());
            self.host.hub.invite_again(now, &mut |to, frame| casts.push((to, frame.to_vec())));
            for (to, frame) in casts { self.net.cast(now, Load::Datagram(from, to, frame)); }
        }
        self.retire(now);
        for at in 0..self.guests.len() {
            if at < self.guests.len() && now % 7 == at as u64 { self.guest_pass(at); }
        }
        if self.taking.as_ref().is_some_and(|(.., stands)| now >= *stands) { self.stand(); }
    }

    fn land(&mut self, load: Load) {
        let now = self.now;
        let seated = |chain: &mut Self, term: u32| -> Option<*mut Seated> {
            if chain.host.term == term { return Some(&mut chain.host); }
            chain.retiring.as_mut().filter(|old| old.term == term).map(|old| old as *mut _)
        };
        match load {
            Load::Note(term, id, frame) => {
                let Some(at) = seated(self, term) else { return };
                // SAFETY: a field of `self`, used here alone.
                let at = unsafe { &mut *at };
                if !at.hub.certification(&id, &frame, now, &mut driver!(at, now)) { at.hub.heard(&id, &frame); }
            }
            Load::Relay(term, from, to, frame) => {
                let eden = |person: usize| self.plays[person] == Plays::Eden;
                let forwards = if self.host.term == term { true } else { self.retiring.as_ref().is_some_and(|old| old.term == term && (old.done.is_none() || eden(old.person))) };
                if !forwards { return; }
                // SAFETY: as above.
                if let Some(at) = seated(self, term) { unsafe { (*at).hub.carried(&from, &to, &frame); } }
                self.net.reliable(now, (term, from, to, 0), Load::Relayed(term, from, to, frame));
            }
            load => {
                let at = self.guests.iter().position(|guest| match &load {
                    Load::Word(term, to, _) | Load::Relayed(term, _, to, _) => guest.term == *term && guest.member.id == *to,
                    Load::Standby(term, _, to, _) => guest.term == *term && guest.member.id == *to,
                    Load::Datagram(_, to, _) => guest.member.socket == *to,
                    Load::Note(..) | Load::Relay(..) => false,
                });
                if let Some(at) = at { self.guests[at].waiting.push(load); }
            }
        }
    }

    fn dispatch(&mut self, at: usize, sent: Vec<Wire>) {
        let (now, guest) = (self.now, &self.guests[at]);
        let (term, id, from) = (guest.term, guest.member.id, guest.member.socket);
        for wire in sent {
            match wire {
                Wire::Host(frame) => self.net.reliable(now, (term, id, NOBODY, 1), Load::Note(term, id, frame)),
                Wire::Hub(to, frame) => self.net.reliable(now, (term, id, to, 0), Load::Relay(term, id, to, frame)),
                Wire::Direct(to, frame) => self.net.cast(now, Load::Datagram(from, to, frame)),
                Wire::Room(_) => {}
            }
        }
    }

    /// One worker pass of a guest: the room connection as it came, the datagrams, its own turn,
    /// the replacement carrier, the game, then the move.
    fn guest_pass(&mut self, at: usize) {
        let (now, mut sent, mut seed, mut datagrams, mut standby) = (self.now, Vec::new(), self.seed, Vec::new(), Vec::new());
        let others: Vec<(usize, Ipv4Addr)> = self.guests.iter().enumerate().filter(|(other, _)| *other != at).map(|(_, guest)| (guest.person, guest.member.room)).collect();
        let playing = self.playing;
        let Player { member, waiting, term, person } = &mut self.guests[at];
        let term = *term;
        let Member { pairs, room, id, got, .. } = member;
        let mut keep = |path: Path<'_>, frame: &[u8]| { sent.push(wire_of(path, frame)); true };
        for load in std::mem::take(waiting) {
            match load {
                Load::Word(_, _, message) => pairs.control(&message[1..], *room, now, &mut |bytes| { fill(&mut seed, bytes); true }, &mut keep).unwrap(),
                Load::Relayed(_, from, _, frame) => {
                    let body = [&from[..], &frame[..]].concat();
                    got.extend(pairs.relayed(&body, now, &mut keep).map(<[u8]>::to_vec));
                }
                Load::Datagram(from, _, frame) => datagrams.push((from, frame)),
                Load::Standby(_, from, _, frame) => standby.push((from, frame)),
                Load::Note(..) | Load::Relay(..) => {}
            }
        }
        for (from, frame) in datagrams { pairs.inbox().offer(from, &frame); }
        while let Some(packet) = pairs.direct(now, &mut noise, &mut keep).map(<[u8]>::to_vec) { got.push(packet); }
        pairs.tick(now, &mut keep);
        pairs.recover(now, &mut noise, &mut keep);
        pairs.succeed(now, &mut |bytes| { fill(&mut seed, bytes); true }, &mut keep);
        let stood = pairs.standing().is_some();
        let own = *id;
        for (from, frame) in standby { if stood { pairs.standby(&from, &frame); } else { waiting.push(Load::Standby(term, from, own, frame)); } }
        let mut frames = Vec::new();
        pairs.carry(&mut |to, frame| {
            let (Carrier::Leg(to) | Carrier::Relay(to) | Carrier::Via(to)) = to;
            frames.push((*to, frame.to_vec()));
            true
        });
        if playing && now % 14 < 7 {
            for (whom, to) in &others {
                let route = Route { from: SocketAddrV4::new(*room, 30_000), to: SocketAddrV4::new(*to, 30_000), broadcast: false };
                // As the runtime: a drain holds the game's packets for that member where they are.
                if pairs.holds(route) { continue; }
                let mut wire = [0; 2_048];
                // Each packet says the how manyth it is.
                let Some(pair) = pairs.links.iter().find(|link| link.address == Some(*to)).map(|link| link.session.identity().pair) else { continue };
                let (on, first, count) = self.match_sent.entry((*person, *whom)).or_insert((pair, 0, 0));
                if *on != pair { (*on, *first) = (pair, *count); }
                let n = route.encode(&[b"match"[..].to_vec(), count.to_be_bytes().to_vec()].concat(), &mut wire).unwrap();
                if pairs.route(&wire[..n], now, &mut keep) == Some(true) { *count += 1; }
            }
        }
        let role = pairs.succession(now, UTC * 1_000 + now);
        assert_eq!(pairs.lapsed(now), None, "player {} lost its host", self.guests[at].person);
        self.seed = seed;
        self.dispatch(at, sent);
        for (to, frame) in frames { self.net.reliable(now, (term, own, to, 2), Load::Standby(term, own, to, frame)); }
        match role {
            Some(Role::Host { successor, note, manifest, chair }) => self.take(at, *successor, note, manifest, chair),
            Some(Role::Guest { host, to }) => {
                assert_eq!((host, to), (self.host.id(), socket(self.host.person)), "it follows the host that stands");
                self.come_back(at);
            }
            None => {}
        }
    }

    /// As `Attempt::taken`.
    fn take(&mut self, at: usize, successor: Successor, note: Box<[u8]>, manifest: [u8; 32], chair: Option<Box<Elector>>) {
        assert!(self.taking.is_none() && self.retiring.is_none(), "two players take the room");
        let (now, mut seed, person, id) = (self.now, self.seed, self.guests[at].person, self.guests[at].member.id);
        // From its Retire on the old host lets nobody in: there is no moment with two.
        self.host.shut_out(now);
        for old in &mut self.old { old.shut_out(now); }
        let sent: Sent = Arc::default();
        let (dht, input) = Rendezvous::with_ingress(Capture(sent.clone()), &[SEED_NODE], true).unwrap();
        let mut crypto = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) };
        let restored = SecureRendezvous::new_successor(dht, successor, None, (now, UTC * 1_000 + now), &mut crypto).unwrap();
        let mut worker = restored.driver;
        worker.enable_room_routing();
        assert!(!admission_dispatch_allowed(&mut worker, now));
        let (mut hub, mut installed) = (Hub::taken(id, note, chair, now), Vec::new());
        for seat in restored.seats.into_iter().flatten() {
            hub.kept(seat.seat.get(), seat.route.endpoint, seat.route.member.virtual_ip, seat.route.control).unwrap();
            installed.push(seat.seat);
        }
        assert_eq!(installed.len(), self.guests.len() - 1);
        assert!(worker.activate_planned(manifest, &installed, now));
        hub.activated();
        assert!(worker.set_waiting_eligible(true, now));
        let mut next = Seated { person, term: self.host.term + 1, hub, worker, input, sent, mail: Vec::new(), room: address(person), done: None, told: false, over: None };
        assert!(next.hub.certify_successor(&mut driver!(next, now)));
        self.seed = seed;
        let stands = now + 20 + u64::from(self.net.roll(30));
        self.taking = Some((at, Box::new(next), stands));
    }

    /// The new host's room is installed: it tells the old one, and invites the others.
    fn stand(&mut self) {
        let (at, mut next, _) = self.taking.take().unwrap();
        let (now, mut sent) = (self.now, Vec::new());
        let pairs = &mut self.guests[at].member.pairs;
        assert!(pairs.report(&mut |path, frame| { sent.push(wire_of(path, frame)); true }));
        next.hub.invite(pairs.invited(), now);
        self.dispatch(at, sent);
        self.guests.remove(at);
        self.retiring = Some(std::mem::replace(&mut self.host, *next));
    }

    /// The host that leaves, until it heard that the room is taken and the others are gone.
    fn retire(&mut self, now: u64) {
        let Some(old) = self.retiring.as_mut() else { return };
        if now.is_multiple_of(5) { old.pass(now, &mut self.net, &mut self.seed); }
        let Some(done) = old.done else { return };
        if self.plays[old.person] == Plays::Eden && !old.told && now >= done + 5 {
            old.told = true;
            old.roster_without(self.host.hub.creator.unwrap(), now, &mut self.net);
        }
        if now >= done + 400 && self.guests.iter().all(|guest| guest.term == self.host.term) {
            old.shut_out(now);
            let old = self.retiring.take().unwrap();
            self.old.push(old);
        }
    }

    /// A player that follows, back on its seat in the new host's room.
    fn come_back(&mut self, at: usize) {
        let (now, generation, room) = (self.now, self.host.worker.roster_generation(), self.host.room);
        let Player { member, term, waiting, .. } = &mut self.guests[at];
        let hub = &mut self.host.hub;
        let seat = hub.seats.iter().find(|seat| seat.member == member.id).unwrap().seat;
        let join = [&4u32.to_be_bytes()[..], b"Nick", &member.room.octets()[..], &1u32.to_be_bytes()[..]].concat();
        // No seat before the player proved that it follows this host.
        assert_eq!(hub.rejoins(seat, &join), Some(false));
        assert!(!hub.rejoined(seat));
        let greeting = hub.greet(seat, generation, room).unwrap();
        let mut answers = Vec::new();
        for message in greeting.iter() {
            member.pairs.control(&message[1..], member.room, now, &mut noise, &mut |path, frame| { answers.push(wire_of(path, frame)); true }).unwrap();
        }
        let [Wire::Host(key)] = &answers[..] else { panic!("one frame, for the host") };
        assert!(hub.returning(seat, key));
        assert_eq!(hub.rejoins(seat, &join), Some(false));
        let note = member.pairs.returned().unwrap();
        assert!(hub.returning(seat, &note));
        assert_eq!(hub.rejoins(seat, &join), Some(true));
        assert!(hub.rejoined(seat));
        *term = self.host.term;
        waiting.retain(|load| matches!(load, Load::Datagram(..)));
    }

    fn join(&mut self, person: usize) { self.join_by(person, false); }

    /// `person` joins by the code that the host has now, through the adapter's own handshake.
    /// `carried`: through a member or a volunteer, so without a direct way to this host.
    fn join_by(&mut self, person: usize, carried: bool) {
        assert!(self.host.person != person && self.guests.iter().all(|guest| guest.person != person));
        self.joins += 1;
        let peer = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 10 + person as u8), 4_100 + self.joins);
        self.until(20_000, "the host's code", |chain| matches!(chain.host.worker.code_display(), CodeDisplay::Current { .. }));
        let CodeDisplay::Current { code, .. } = self.host.worker.code_display() else { unreachable!() };
        let (code, typed, route, outbound) = (RoomCode::parse(*code).unwrap(), *code, self.host.worker.bound(), Sent::default());
        let (dht, input) = Rendezvous::with_ingress(GuestSocket(peer, outbound.clone()), &[SEED_NODE], true).unwrap();
        let mut seed = self.seed;
        let mut crypto = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) };
        let mut guest = SecureRendezvous::new(dht, Side::Guest, code, None, UTC + self.now / 1_000, self.now, &mut crypto).unwrap();
        guest.require_grant();
        assert!(guest.enable_room_routing());
        // As the products do before their first tick.
        if self.plays[person] == Plays::Eden { assert!(guest.enable_hosts_eight(true)); }
        if self.plays[person] != Plays::Older { assert!(guest.enable_moves_again(true)); }
        self.seed = seed;
        let (mut admitted, mut said) = (None, std::collections::BTreeMap::<String, usize>::new());
        let mut count = |way: &str, packet: &[u8]| {
            let kind = if packet.first() == Some(&b'd') { "dht".into() } else { format!("{} {:?}", String::from_utf8_lossy(&packet[..4]), &packet[4..packet.len().min(8)]) };
            *said.entry(format!("{way} {kind} len {}", packet.len())).or_default() += 1;
        };
        // A room that was taken over lets nobody try its code for ten seconds (the core's `inherit`: a change of the
        // host gives no new tries). A join goes on that long, as the product's does.
        for _ in 0..1_250 {
            let (now, mut seed) = (self.now, self.seed);
            let mut crypto = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) };
            guest.tick(UTC + now / 1_000, now, &mut crypto).unwrap();
            self.seed = seed;
            for (to, packet) in std::mem::take(&mut *outbound.lock().unwrap()) {
                count(if to == route { "to the host" } else { "elsewhere" }, &packet);
                if to == route { self.host.input.ingest(peer, &packet); } else if let Some(reply) = krpc(to, &packet, Some(route)) { input.ingest(to, &reply); }
            }
            self.host.tick(now, &mut self.seed);
            let (mine, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.host.mail).into_iter().partition(|(to, _)| *to == peer);
            self.host.mail = rest;
            for (_, packet) in mine { count("from the host", &packet); input.ingest(route, &packet); }
            if let Some(handoff) = guest.take_handoff() { admitted = Some(handoff.authenticated); break; }
            self.run(20);
        }
        let mut admitted = admitted.unwrap_or_else(|| {
            let (now, host) = (self.now, &mut self.host);
            let (phase, seats) = (host.worker.availability(now), host.worker.occupancy(now).map(|seats| (seats.members, seats.capacity)));
            let same = matches!(host.worker.code_display(), CodeDisplay::Current { code: shown, .. } if *shown == typed);
            panic!("player {person} did not get in: now {now} host {} term {} {phase:?} seats {seats:?} code still shown {same} dispatch {} record seen {} full {} drops {:?} said {said:?}",
                host.person, host.term, admission_dispatch_allowed(&mut host.worker, now), guest.progress().peer_record_seen, guest.guest_full(), host.input.drops());
        });
        let (now, worker) = (self.now, &mut self.host.worker);
        let seat = worker.next_attachment().unwrap().seat;
        // No seat without the proof.
        assert!(!worker.verify_attach(seat, peer, now, &[3; 16], b"join", &[0; 32]));
        let proof = admitted.attach_proof(&[3; 16], b"join").unwrap();
        assert!(worker.verify_attach(seat, peer, now, &[3; 16], b"join", &proof));
        assert!(worker.attached(seat, now));
        let control = worker.take_seat_control(seat, now).unwrap();
        let hub = &mut self.host.hub;
        hub.committed(seat.get());
        let id = if carried {
            hub.seated_tunneled(seat.get(), CARRIER, address(person), control, Some(TUNNELED_HINT)).unwrap()
        } else {
            hub.seated(seat.get(), socket(person), address(person), control).unwrap()
        };
        let mut pairs = Pairs::new(admitted.take_member_control().unwrap());
        if carried { pairs.set_tunneled(); } else { pairs.set_host(socket(self.host.person)); }
        self.guests.push(Player { person, term: self.host.term, member: Member { id, socket: socket(person), room: address(person), pairs, got: Vec::new() }, waiting: Vec::new() });
    }

    /// Every two guests reach each other directly, and the live room is certified.
    fn settled(&self) -> bool {
        let count = self.guests.len();
        self.host.worker.current_certification().is_some_and(|live| live.voters().count() == count + 1)
            && self.host.hub.introduced.len() == count * (count - 1) / 2
            && self.guests.iter().all(|guest| guest.member.pairs.links.len() == count - 1
                && guest.member.pairs.links.iter().all(|link| link.session.direct_evidence().is_some()))
    }

    fn hands_on(&self) -> bool {
        let worker = &self.host.worker;
        self.host.hub.hands_on(worker.roster_generation(), &|roster| worker.moves_again_mask(roster))
    }

    /// The host leaves, and somebody of those who stay hosts. Who.
    fn change(&mut self, moment: Moment) -> usize {
        self.playing = true;
        self.until(30_000, "every pair direct and the room certified", |chain| chain.settled());
        if moment != Moment::InMatch {
            self.playing = false;
            self.run(if moment == Moment::RoomsList { 6_000 } else { 500 });
        }
        let (left, term, stay) = (self.host.person, self.host.term, self.persons());
        assert!(self.hands_on(), "player {left} cannot hand the room on: change {term}");
        let (now, mut seed, mut words, generation) = (self.now, self.seed, Vec::new(), self.host.worker.roster_generation());
        let host = &mut self.host;
        let began = host.hub.hand_over(generation, now, &mut |bytes| { fill(&mut seed, bytes); true }, &mut driver!(host, now), &mut |to, message| {
            message.is_some_and(|message| { words.push((*to, message.to_vec())); true })
        });
        self.seed = seed;
        assert!(began, "{:?}", self.host.hub.declined());
        for (to, message) in words { self.net.reliable(now, (term, NOBODY, to, 1), Load::Word(term, to, message)); }
        self.until(HAND_OVER_MS, "somebody took the room and everybody is there", |chain| {
            chain.host.term == term + 1 && chain.retiring.is_none() && chain.guests.iter().all(|guest| guest.term == term + 1)
        });
        assert_ne!(self.host.person, left);
        let mut now_here = self.persons();
        now_here.push(self.host.person);
        now_here.sort_unstable();
        assert_eq!(now_here, stay, "nobody got lost");
        self.host.person
    }

    /// The match ends and everything on its way lands: what each guest had from each other one on the
    /// pair they have now came once, in order, and nothing is missing.
    fn nothing_missing(&mut self, what: &str) {
        self.playing = false;
        self.run(1_500);
        for to in &self.guests {
            for from in self.guests.iter().filter(|from| from.person != to.person) {
                let Some((pair, first, count)) = self.match_sent.get(&(from.person, to.person)) else { panic!("{what}: {} sent {} nothing", from.person, to.person) };
                assert!(from.member.pairs.links.iter().any(|link| link.member == to.member.id && link.session.identity().pair == *pair) && count > first, "{what}");
                let got: Vec<u32> = to.member.got.iter().filter_map(|packet| {
                    let (route, body) = Route::read(packet)?;
                    // The payload is the end of a frame of its own.
                    let number = body.get(body.len().checked_sub(9)?..)?.strip_prefix(b"match")?;
                    (*route.from.ip() == from.member.room).then_some(u32::from_be_bytes(number.try_into().ok()?))
                }).filter(|number| number >= first).collect();
                assert_eq!((got.len(), got.first(), got.is_sorted_by(|a, b| a + 1 == *b)), ((count - first) as usize, Some(first), true),
                    "{what}: from {} to {}, {first} to {count}", from.person, to.person);
            }
        }
    }

    fn persons(&self) -> Vec<usize> {
        let mut persons: Vec<usize> = self.guests.iter().map(|guest| guest.person).collect();
        persons.sort_unstable();
        persons
    }
}

/// Changes of the host until the first one hosted again, three at least; the one that left is
/// back as a guest before the next. How many.
fn changes(plays: [Plays; 4], moment: Moment, loss: u32, dice: u32) -> usize {
    let mut chain = Chain::open(plays, loss, dice);
    let mut hosts = vec![0];
    // Among players of both programs the first host, on SSC, never gets its turn again: Eden goes first. There it is the second.
    let mixed = plays.iter().any(|play| *play != plays[0]);
    let again = |hosts: &[usize]| if mixed { hosts.len() > 2 && hosts[2..].contains(&hosts[1]) } else { hosts[1..].contains(&0) };
    while hosts.len() < 4 || !again(&hosts) {
        assert!(hosts.len() < 16, "nobody hosts a second time: {hosts:?}");
        let left = chain.host.person;
        let next = chain.change(moment);
        // Eden goes first as long as one is there, at every change.
        if (0..4).any(|person| person != left && plays[person] == Plays::Eden) { assert_eq!(plays[next], Plays::Eden, "{hosts:?}"); }
        hosts.push(next);
        chain.join(left);
        assert_eq!(chain.persons(), (0..4).filter(|person| *person != next).collect::<Vec<_>>());
    }
    for old in &mut chain.old { old.shut_out(chain.now); }
    hosts.len() - 1
}

const SSC: [Plays; 4] = [Plays::Ssc; 4];
const EDEN: [Plays; 4] = [Plays::Eden; 4];
const MIXED: [Plays; 4] = [Plays::Ssc, Plays::Eden, Plays::Ssc, Plays::Eden];

#[test]
fn the_same_four_players_change_the_host_three_times_and_the_first_one_hosts_again() {
    for plays in [SSC, MIXED, EDEN] {
        for moment in [Moment::RoomsList, Moment::AfterMatch, Moment::InMatch] {
            assert!(changes(plays, moment, 0, 7) >= 3);
            for dice in [7, 8, 9] { assert!(changes(plays, moment, 10, dice) >= 3); }
        }
    }
}

/// More of the same: `REHOST_TRIALS=200 cargo test rehost_rates -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a gate row"]
fn rehost_rates() {
    let trials: u32 = std::env::var("REHOST_TRIALS").ok().and_then(|n| n.parse().ok()).unwrap_or(20);
    for plays in [SSC, MIXED, EDEN] {
        for loss in [0, 10] {
            let total: usize = (1..=trials).map(|dice| changes(plays, [Moment::RoomsList, Moment::AfterMatch, Moment::InMatch][dice as usize % 3], loss, dice)).sum();
            println!("plays={plays:?} loss={}% rooms={trials} changes={total} failed=0", loss / 10);
        }
    }
}

#[test]
fn a_player_that_joined_through_somebody_else_moves_twice() {
    for loss in [0, 10] {
        let mut chain = Chain::open(SSC, loss, 3);
        // Player 3 leaves its seat and comes back through a member or a volunteer.
        let at = chain.guests.iter().position(|guest| guest.person == 3).unwrap();
        let seat = chain.host.hub.seats.iter().find(|seat| seat.member == chain.guests[at].member.id).unwrap().seat;
        chain.guests.remove(at);
        assert!(chain.host.worker.release(SeatId::from_raw(seat).unwrap()));
        chain.host.hub.released(seat);
        chain.join_by(3, true);
        // It may host itself in between: then it leaves, and what it did as a guest counts on.
        let (mut moved, mut hosts) = (0, vec![0]);
        while moved < 2 {
            assert!(hosts.len() < 12, "it moved {moved} times: {hosts:?}");
            let left = chain.host.person;
            let next = chain.change(Moment::InMatch);
            hosts.push(next);
            if left != 3 && next != 3 { moved += 1; }
            chain.join_by(left, left == 3);
        }
    }
}

#[test]
fn a_room_that_was_taken_over_is_not_handed_on_while_somebody_cannot_move_again() {
    // In the room from the start: the first change goes as ever, the next host closes at once.
    let mut chain = Chain::open([Plays::Ssc, Plays::Ssc, Plays::Older, Plays::Ssc], 0, 5);
    assert!(chain.hands_on(), "a room that never changed its host is not asked");
    chain.change(Moment::InMatch);
    assert!(!chain.hands_on());
    // In a room where everybody can, until an older one joins, and again once it left.
    let mut chain = Chain::open(SSC, 0, 5);
    chain.change(Moment::InMatch);
    assert!(chain.hands_on());
    chain.plays[0] = Plays::Older;
    chain.join(0);
    assert!(!chain.hands_on());
    let at = chain.guests.iter().position(|guest| guest.person == 0).unwrap();
    let seat = chain.host.hub.seats.iter().find(|seat| seat.member == chain.guests[at].member.id).unwrap().seat;
    chain.guests.remove(at);
    assert!(chain.host.worker.release(SeatId::from_raw(seat).unwrap()));
    chain.host.hub.released(seat);
    assert!(chain.hands_on());
    chain.change(Moment::InMatch);
}

/// How late the host's word comes: one, two and three losses in a row.
const LATE: [u64; 3] = [50, 300, 900];

#[test]
fn what_comes_before_the_introduction_after_a_join_is_not_lost() {
    for ms in LATE {
        // The newcomer hears late who is there, or somebody who is there hears late of it.
        for late in [3, 1] {
            let mut chain = Chain::open(SSC, 0, 7);
            let at = chain.guests.iter().position(|guest| guest.person == 3).unwrap();
            let seat = chain.host.hub.seats.iter().find(|seat| seat.member == chain.guests[at].member.id).unwrap().seat;
            chain.guests.remove(at);
            assert!(chain.host.worker.release(SeatId::from_raw(seat).unwrap()));
            chain.host.hub.released(seat);
            chain.playing = true;
            chain.run(200);
            chain.join(3);
            let id = chain.guests.iter().find(|guest| guest.person == late).unwrap().member.id;
            chain.net.late = Some((chain.host.term, id, ms));
            chain.run(3_000);
            chain.nothing_missing(&format!("player {late} hears of it {ms} ms late"));
            chain.change(Moment::InMatch);
        }
    }
}

#[test]
fn what_comes_before_the_introduction_after_a_change_of_the_host_is_not_lost() {
    for plays in [SSC, EDEN] {
        for ms in LATE {
            for late in 1..4 {
                let mut chain = Chain::open(plays, 0, 7);
                let id = chain.guests.iter().find(|guest| guest.person == late).unwrap().member.id;
                // The old pair is still there when the packets of the new one come.
                chain.net.late = Some((chain.host.term + 1, id, ms));
                if chain.change(Moment::InMatch) == late { continue; }
                chain.run(3_000);
                chain.nothing_missing(&format!("{plays:?}: player {late} hears the new host {ms} ms late"));
                chain.join(0);
                chain.change(Moment::InMatch);
            }
        }
    }
}

#[test]
fn an_invented_pair_number_delivers_nothing_and_who_leaves_takes_its_packets_along() {
    let mut chain = Chain::open(SSC, 0, 7);
    chain.playing = true;
    chain.until(30_000, "every pair direct and the room certified", |chain| chain.settled());
    let (two, now) = (chain.guests.iter().find(|guest| guest.person == 2).unwrap().member.id, chain.now);
    let one = chain.guests.iter().position(|guest| guest.person == 1).unwrap();
    let invented = |pair: u8, sequence: u64, size: usize| {
        let mut frame = [&two[..], b"EDMT\x02\x01\x00\x00", &[pair; 16], &sequence.to_be_bytes(), &1u64.to_be_bytes()].concat();
        frame.resize(MEMBER_ID + size, 0x5a);
        frame
    };
    let pairs = &mut chain.guests[one].member.pairs;
    for (pair, size) in [(1, 100), (2, 1_064), (3, 400)] {
        for sequence in 1..5_000 {
            assert!(pairs.relayed(&invented(pair, sequence, size), now, &mut |_, _| panic!("an answer")).is_none());
        }
        let (frames, bytes) = pairs.early.waiting();
        assert!(frames > 100 && frames <= early::FRAMES && bytes <= early::BYTES + 16 * 1024, "{frames} packets, {bytes} bytes");
    }
    // The match is not disturbed by it, and what nobody introduces is not kept for long.
    chain.run(early::KEEP_MS + 10);
    assert!(chain.guests[one].member.pairs.early.is_empty());
    chain.nothing_missing("with invented packets");
    // The member leaves while something of it waits.
    let now = chain.now;
    assert!(chain.guests[one].member.pairs.relayed(&invented(4, 1, 100), now, &mut |_, _| panic!("an answer")).is_none());
    assert!(!chain.guests[one].member.pairs.early.is_empty());
    let seat = chain.host.hub.seats.iter().find(|seat| seat.member == two).unwrap().seat;
    chain.guests.retain(|guest| guest.person != 2);
    assert!(chain.host.worker.release(SeatId::from_raw(seat).unwrap()));
    chain.host.hub.released(seat);
    chain.run(500);
    assert!(chain.guests.iter().all(|guest| guest.member.pairs.early.is_empty()));
}
