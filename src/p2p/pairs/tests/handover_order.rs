//! Take B2 of the 0.3.4 console run (2026-12-31): an Eden host left in a match, one member took
//! the room, and the other never followed. The new host lets its invitation (the lease
//! certificate) go only once its room stands, on the same turn as its note to the creator. Eden,
//! told by that note, lets the taker go and at once tells the member that stays a roster without
//! it. A worker pass reads the creator's word before the members' datagrams, so on one pass that
//! roster comes first.

use super::*;

/// The candidate took the room of two and reported. What it sent, still on its way: the frames
/// for the member that follows, and its note to the creator.
struct Taken { room: Room, first: usize, driver: Driver, host: Hub, invitation: Vec<Wire>, note: Vec<Wire> }

/// The new host's side of the room `successor` restores, its one member still away.
fn new_host(room: &mut Room, taker: usize, successor: Successor, note: Box<[u8]>, chair: Option<Box<Elector>>) -> Hub {
    let (now, mut seed) = (room.now, room.seed);
    let mut crypto = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) };
    let restored = SecureRendezvous::new_successor(Rendezvous::new(Quiet, &[]).unwrap(), successor, None, (now, 0), &mut crypto).unwrap();
    room.seed = seed;
    let mut hub = Hub::taken(room.members[taker].id, note, chair, now);
    for seat in restored.seats.into_iter().flatten() { hub.kept(seat.seat.get(), seat.route.endpoint, seat.route.member.virtual_ip, seat.route.control).unwrap(); }
    assert_eq!(hub.seats.len(), 1);
    hub
}

/// What an Eden creator does with the taker's note: the taker's seat goes, and the member that
/// stays is told the roster without it, on its own control.
fn roster_without(room: &mut Room, taker: usize) -> (Id, Vec<u8>) {
    let (seat, follower) = (room.seats[taker], room.members[1 - taker].id);
    let creator = room.hub.creator.unwrap();
    assert!(room.host.release_seat(SeatId::from_raw(seat).unwrap()));
    let mut members = [[0; MEMBER_ID]; 8];
    (members[0], members[1]) = (creator, follower);
    members[..2].sort_unstable();
    let roster = Roster::new(room.generation + 1, creator, members).unwrap();
    let seat = room.hub.seats.iter_mut().find(|seat| seat.member == follower).unwrap();
    let mut frame = [0; CONTROL_FRAME];
    let n = seat.control.seal_roster(roster, &mut frame).unwrap();
    (follower, frame[..n].to_vec())
}

fn taken() -> Taken {
    let (mut room, _) = Room::staged(2, true, None);
    let mut driver = Driver::default();
    assert!(room.hand_over(&mut driver));
    room.run(&mut driver, |room| (0..2).any(|at| room.succession(at).lease.is_some()));
    let first = (0..2).find(|&at| room.succession(at).lease.is_some()).unwrap();
    let now = room.now;
    let Some(Role::Host { successor, note, chair, .. }) = room.members[first].pairs.succession(now, 1_000_000) else { panic!("the candidate did not take the room") };
    let mut host = new_host(&mut room, first, *successor, note, chair);
    let mut sent = Vec::new();
    assert!(room.members[first].pairs.report(&mut |path, frame| { sent.push(wire_of(path, frame)); true }));
    host.invite(room.members[first].pairs.invited(), now);
    let (note, invitation) = sent.into_iter().partition(|wire| matches!(wire, Wire::Host(_)));
    Taken { room, first, driver, host, invitation, note }
}

impl Taken {
    /// The follower's pass after it read what came: whether it follows the taker.
    fn follows(&mut self) -> bool {
        let (at, now, taker) = (1 - self.first, self.room.now, self.room.members[self.first].id);
        let sent = self.room.succeed(at);
        self.room.deliver(at, sent);
        matches!(self.room.members[at].pairs.succession(now, 0), Some(Role::Guest { host, .. }) if host == taker)
    }
}

#[test]
fn a_retired_creators_roster_read_before_the_new_hosts_invitation_does_not_lose_the_new_host() {
    let mut taken = taken();
    let note = std::mem::take(&mut taken.note);
    taken.room.deliver(taken.first, note);
    assert_eq!(taken.room.lead(&mut taken.driver, &[]), Some(Handover::Done));
    let (_, roster) = roster_without(&mut taken.room, taken.first);
    let (now, member) = (taken.room.now, &mut taken.room.members[1 - taken.first]);
    member.pairs.control(&roster, member.room, now, &mut |_| true, &mut |_, _| true).unwrap();
    let invitation = std::mem::take(&mut taken.invitation);
    taken.room.deliver(taken.first, invitation);
    assert!(taken.follows(), "the member that stays lost the new host");
}

#[test]
fn an_invitation_lost_on_the_direct_route_still_reaches_the_member_through_the_creator() {
    let mut taken = taken();
    let relayed: Vec<Wire> = std::mem::take(&mut taken.invitation).into_iter().filter(|wire| matches!(wire, Wire::Hub(..))).collect();
    taken.room.deliver(taken.first, relayed);
    assert!(taken.follows(), "one lost datagram decided the hand-over");
}

/// An SSC creator that left Local Wireless forwards nothing between members.
#[test]
fn a_new_host_repeats_a_lost_invitation_until_the_member_is_back_and_ten_times_at_most() {
    let mut taken = taken();
    let (began, socket) = (taken.room.now, taken.room.members[taken.first].socket);
    let mut sent = Vec::new();
    for now in began..began + 5_000 { taken.host.invite_again(now, &mut |to, frame| sent.push((now - began, to, frame.to_vec()))); }
    assert_eq!(sent.iter().map(|(at, ..)| *at).collect::<Vec<_>>(), (1..=10).map(|n| n * 100).collect::<Vec<_>>());
    // Every one of them is the invitation itself: the member that heard none follows on the last.
    let (_, to, frame) = sent.pop().unwrap();
    taken.room.arrive(socket, to, &frame);
    assert!(taken.follows());
    // Once it is back nothing more goes.
    let invited = vec![(taken.room.members[1 - taken.first].id, to, frame.into_boxed_slice())];
    taken.host.invite(invited, began);
    taken.host.seats[0].away = false;
    taken.host.invite_again(began + 100, &mut |_, _| panic!("an invitation to a member that is back"));
}

// ---- The same hand-over on a simulated network, one millisecond a step.

/// Who hands the room over.
#[derive(Clone, Copy, PartialEq, Debug)]
enum Creator {
    /// Forwards the members' frames to each other also once retired, and tells the member that
    /// stays a roster when the taker leaves.
    Eden,
    /// An SSC creator that left Local Wireless: forwards nothing between members, tells no
    /// roster.
    Ssc,
}

/// One frame on its way.
enum Load {
    /// A member's sealed word to the creator.
    Note(Id, Vec<u8>),
    /// A pair frame for the creator to forward: from, to.
    Relay(Id, Id, Vec<u8>),
    /// The creator's word to a member, its first byte included.
    Word(Id, Vec<u8>),
    /// A pair frame the creator forwarded: from, to.
    Relayed(Id, Id, Vec<u8>),
    Datagram(SocketAddrV4, SocketAddrV4, Vec<u8>),
    /// The replacement carrier: from, to.
    Standby(Id, Id, Vec<u8>),
}

struct Net { on_way: Vec<(u64, u64, Load)>, last: Vec<((Id, Id, u8), u64)>, count: u64, loss: u32, dice: u32 }

impl Net {
    fn roll(&mut self, below: u32) -> u32 {
        self.dice ^= self.dice << 13;
        self.dice ^= self.dice >> 17;
        self.dice ^= self.dice << 5;
        self.dice % below
    }
    fn lost(&mut self) -> bool { self.roll(1_000) < self.loss }
    fn put(&mut self, at: u64, load: Load) { self.count += 1; self.on_way.push((at, self.count, load)); }
    /// A datagram: one to three milliseconds, or lost.
    fn cast(&mut self, now: u64, load: Load) {
        let at = now + 1 + u64::from(self.roll(3));
        if !self.lost() { self.put(at, load); }
    }
    /// ENet's reliable channel: sent again after 50 ms, then twice that each time, and handed on
    /// in the order sent.
    fn reliable(&mut self, now: u64, lane: (Id, Id, u8), load: Load) {
        let (mut at, mut again) = (now + 1 + u64::from(self.roll(3)), 50);
        while self.lost() { at += again; again *= 2; }
        if let Some(held) = self.last.iter_mut().find(|held| held.0 == lane) { at = at.max(held.1); held.1 = at; } else { self.last.push((lane, at)); }
        self.put(at, load);
    }
    fn due(&mut self, now: u64) -> Vec<Load> {
        let mut due: Vec<_> = Vec::new();
        let mut at = 0;
        while at < self.on_way.len() { if self.on_way[at].0 <= now { due.push(self.on_way.swap_remove(at)); } else { at += 1; } }
        due.sort_by_key(|load| (load.0, load.1));
        due.into_iter().map(|(.., load)| load).collect()
    }
}

const NOBODY: Id = [0; MEMBER_ID];

/// Everything the harness would have carried at once goes on the network instead.
fn dispatch(room: &mut Room, net: &mut Net) {
    let now = room.now;
    for (from, sent) in room.captured.as_mut().map(std::mem::take).unwrap() {
        let (id, socket) = (room.members[from].id, room.members[from].socket);
        for wire in sent {
            match wire {
                Wire::Host(frame) => net.reliable(now, (id, NOBODY, 1), Load::Note(id, frame)),
                Wire::Hub(to, frame) => net.reliable(now, (id, NOBODY, 0), Load::Relay(id, to, frame)),
                Wire::Direct(to, frame) => net.cast(now, Load::Datagram(socket, to, frame)),
                Wire::Room(_) => {}
            }
        }
    }
}

/// One hand-over of a room of three in which the creator leaves, on a network that loses `loss`
/// per mille. `pass`: how often the follower's worker runs. How long after the taker's report
/// the other member followed; None when it never did.
fn hand_over_once(creator: Creator, loss: u32, pass: u64, dice: u32) -> Option<u64> {
    let (mut room, _) = Room::staged(2, true, None);
    let mut driver = Driver::default();
    let mut net = Net { on_way: Vec::new(), last: Vec::new(), count: 0, loss, dice: dice.wrapping_mul(0x9e37_79b9) | 1 };
    room.captured = Some(Vec::new());
    assert!(room.hand_over(&mut driver));
    let (began, phase) = (room.now, [u64::from(net.roll(5)), u64::from(net.roll(pass as u32))]);
    let mut waiting: [Vec<Load>; 2] = [Vec::new(), Vec::new()];
    let (mut stands, mut reported, mut goes, mut host) = (None, None, None, None::<Hub>);
    while room.now < began + HAND_OVER_MS + 1_000 {
        let now = room.now;
        for load in net.due(now) {
            match load {
                Load::Note(id, frame) => { room.hub.heard(&id, &frame); }
                Load::Relay(from, to, frame) => if creator == Creator::Eden { net.reliable(now, (NOBODY, to, 0), Load::Relayed(from, to, frame)); },
                load => {
                    let at = room.members.iter().position(|member| match &load {
                        Load::Word(to, _) | Load::Relayed(_, to, _) | Load::Standby(_, to, _) => member.id == *to,
                        Load::Datagram(_, to, _) => member.socket == *to,
                        _ => false,
                    });
                    if let Some(at) = at { waiting[at].push(load); }
                }
            }
        }
        // The creator's pass.
        let mut words = Vec::new();
        let state = room.hub.transfer(now, &mut driver, &crate::reliable::Budget::default(), &mut |_| true, &mut |to, message| {
            message.is_some_and(|message| { words.push((*to, message.to_vec())); true })
        });
        // Eden's roster goes when the taker's old connection has closed, 3 to 8 ms after its note
        // in the live takes (3, 5 and 7 ms).
        if state == Some(Handover::Done) && goes.is_none() { goes = Some(now + 3 + u64::from(net.roll(6))); }
        if creator == Creator::Eden && goes == Some(now) {
            let taker = room.members.iter().position(|member| Some(member.id) == driver.candidate).unwrap();
            let (to, frame) = roster_without(&mut room, taker);
            words.push((to, [&[CONTROL_MESSAGE][..], &frame[..]].concat()));
        }
        for (to, message) in words { net.reliable(now, (NOBODY, to, 1), Load::Word(to, message)); }
        for at in [0, 1] {
            let taker = Some(room.members[at].id) == driver.candidate;
            let (period, phase) = if taker { (5, phase[0]) } else { (pass, phase[1]) };
            if now % period != phase { continue; }
            if stands.is_some() && taker {
                // Its room stands: what it reads from here is the new room's.
                if reported.is_none() && stands.is_some_and(|stands| now >= stands) {
                    let mut sent = Vec::new();
                    assert!(room.members[at].pairs.report(&mut |path, frame| { sent.push(wire_of(path, frame)); true }));
                    room.deliver(at, sent);
                    host.as_mut().unwrap().invite(room.members[at].pairs.invited(), now);
                    reported = Some(now);
                }
                let socket = room.members[at].socket;
                host.as_mut().unwrap().invite_again(now, &mut |to, frame| net.cast(now, Load::Datagram(socket, to, frame.to_vec())));
                waiting[at].clear();
                dispatch(&mut room, &mut net);
                continue;
            }
            // As `Client::tick_room` and `runtime::handed_over`: the room connection as it came,
            // the datagrams, this guest's own turn, the replacement carrier, then the move.
            let (mut datagrams, mut standby) = (Vec::new(), Vec::new());
            for load in std::mem::take(&mut waiting[at]) {
                match load {
                    Load::Word(to, message) => room.told(vec![(to, message)]),
                    Load::Relayed(from, _, frame) => {
                        let (body, mut sent) = ([&from[..], &frame[..]].concat(), Vec::new());
                        room.members[at].pairs.relayed(&body, now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
                        room.deliver(at, sent);
                    }
                    Load::Datagram(from, _, frame) => datagrams.push((from, frame)),
                    Load::Standby(from, _, frame) => standby.push((from, frame)),
                    Load::Note(..) | Load::Relay(..) => {}
                }
            }
            let mut sent = Vec::new();
            for (from, frame) in datagrams { room.members[at].pairs.inbox().offer(from, &frame); }
            while room.members[at].pairs.direct(now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true }).is_some() {}
            room.deliver(at, sent);
            let sent = room.succeed(at);
            room.deliver(at, sent);
            let id = room.members[at].id;
            // Nobody connects to a member before it has its standby host: ENet keeps the frame.
            let stood = room.members[at].pairs.standing().is_some();
            for (from, frame) in standby {
                if stood { room.members[at].pairs.standby(&from, &frame); } else { waiting[at].push(Load::Standby(from, id, frame)); }
            }
            let mut frames = Vec::new();
            room.members[at].pairs.carry(&mut |to, frame| {
                let (Carrier::Leg(to) | Carrier::Relay(to) | Carrier::Via(to)) = to;
                frames.push((*to, frame.to_vec()));
                true
            });
            for (to, frame) in frames { net.reliable(now, (id, to, 2), Load::Standby(id, to, frame)); }
            match room.members[at].pairs.succession(now, 1_000_000) {
                // As long as the console took in the live takes.
                Some(Role::Host { successor, note, chair, .. }) => {
                    host = Some(new_host(&mut room, at, *successor, note, chair));
                    stands = Some(now + 20 + u64::from(net.roll(30)));
                }
                Some(Role::Guest { host, .. }) => return (Some(host) == driver.candidate).then(|| now - reported.unwrap()),
                None => if room.members[at].pairs.lapsed(now).is_some() { return None },
            }
            dispatch(&mut room, &mut net);
        }
        room.now += 1;
    }
    None
}

/// `trials` hand-overs: how many the member that stays missed, and the longest wait of the rest.
fn hand_overs(creator: Creator, loss: u32, pass: u64, trials: u32) -> (usize, u64) {
    let workers = std::thread::available_parallelism().map_or(1, |n| n.get().min(8)) as u32;
    let runs: Vec<Option<u64>> = std::thread::scope(|scope| {
        let runs: Vec<_> = (0..workers).map(|worker| scope.spawn(move || {
            (0..trials).filter(|trial| trial % workers == worker).map(|trial| hand_over_once(creator, loss, pass, trial + 1)).collect::<Vec<_>>()
        })).collect();
        runs.into_iter().flat_map(|run| run.join().unwrap()).collect()
    });
    (runs.iter().filter(|run| run.is_none()).count(), runs.iter().flatten().copied().max().unwrap_or(0))
}

#[test]
fn every_simulated_hand_over_takes_the_other_member_along() {
    for creator in [Creator::Eden, Creator::Ssc] {
        assert_eq!(hand_overs(creator, 100, 16, 24).0, 0, "{creator:?}");
    }
}

/// The rates of the handoff notes: `HANDOVER_TRIALS=500 cargo test handover_rates -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, not a gate row"]
fn handover_rates() {
    let trials = std::env::var("HANDOVER_TRIALS").ok().and_then(|n| n.parse().ok()).unwrap_or(500);
    for creator in [Creator::Eden, Creator::Ssc] {
        for loss in [0, 10] {
            for pass in [5, 16, 33] {
                let (missed, longest) = hand_overs(creator, loss, pass, trials);
                println!("creator={creator:?} loss={}% pass={pass}ms trials={trials} missed={missed} longest_ms={longest}", loss / 10);
            }
        }
    }
}
