//! R1332 5: one member's room connection through a carrier's tunnel, with the tunnel's limits,
//! in the room harness. Everything on that member's room connection (room control, pair frames
//! the hub carries, room packets) is a reliable ENet packet (server.rs, client.rs). It crosses
//! the tunnel in the order sent, each direction within the carrier's byte window of 32,768 B
//! per 17 x 63 ms, charged with the tunnel's 120 B and IPv4/UDP's 28 B (CONTRACT-admission-
//! through-member.md, capacity check). What the window does not let through waits. The
//! carrier queue (4 per direction, 7 shared) drops what does not fit, and ENet sends it again,
//! so here it waits too; those resends cost no bytes in this model.
//!
//! Each side's reliable queue is the product's `reliable::Budget`, charged until the packet has
//! crossed. Game data the product sends only while half of it is free (`half_holds`: a guest's
//! packets and pair stream frames, the creator's own): refused when it is not, as the product
//! refuses it. Anything else that does not fit is the product's failed reliable send: the
//! creator sends the member away (server.rs `send_pair`/`send_member`), or the guest's session
//! ends. From then on nothing more crosses that member's room connection.
//!
//! Ruling 1333 C: each sending end mirrors its direction of the window with the product's
//! `TunnelBudget`, charged what it writes, and drops a room packet (the game's own data) that the
//! window's game share has no room for before its reliable queue takes it, as client.rs and
//! server.rs do. Control and pair frames are never asked.

use super::*;
use crate::p2p::tunnel_budget::TunnelBudget;
use crate::reliable::Budget;

/// The carrier's byte window per direction, and its span: 17 bins of 63 ms.
/// One allowance for everything the helper carries, both directions together (core 8d4cc0a
/// `Bytes::spend_shared`, Ruling 1346): 374,850 B per window.
const WINDOW_BYTES: usize = crate::p2p::tunnel_budget::WINDOW;
const WINDOW_MS: u64 = 17 * 63;
/// The tunnel's own bytes per datagram (EDRA header and tag, the inner seal) and IPv4/UDP's.
const OVERHEAD: usize = 120 + 28;
/// ENet's reliable command around each message (one message a datagram in this model).
const ENET_COMMAND: usize = 12;

enum Item {
    /// What a side sent on the room connection, carried as the harness carries it.
    Wire(usize, Wire),
    /// A room packet for the tunneled member's game.
    Got(Vec<u8>),
    /// A room control message for the tunneled member.
    Control(Vec<u8>),
}

struct Queued {
    at: u64,
    control: bool,
    room: bool,
    len: usize,
    item: Item,
    /// The reliable queue's charge, held until the packet has crossed.
    _charge: rusty_enet::Packet,
}

const UP: usize = 0;
const DOWN: usize = 1;

pub(super) struct Tunnel {
    pub(super) member: usize,
    pub(super) releasing: bool,
    /// What is being released came down this tunnel: it crossed its sender's tunnel before, so no
    /// tunnel takes it up again.
    down: bool,
    queues: [VecDeque<Queued>; 2],
    crossed: [VecDeque<(u64, usize)>; 2],
    budgets: [Budget; 2],
    /// Game data the sender refused for want of half its reliable queue, per direction.
    pub(super) refused: [u32; 2],
    /// Frames that crossed, and the longest wait of a room control message, per direction.
    pub(super) carried: [u32; 2],
    pub(super) control_wait_ms: [u64; 2],
    /// When and why the member's room connection ended.
    pub(super) ended: Option<(u64, &'static str)>,
    /// The highest window sum per direction, and room packets that crossed per direction.
    pub(super) peak: [usize; 2],
    pub(super) room_crossed: [u32; 2],
    /// Room packets the sending end dropped before its reliable queue, per direction.
    pub(super) dropped: [u32; 2],
    /// Passes that ended with something still waiting for the helper's allowance, per direction.
    pub(super) waited: [u32; 2],
    /// The room packets the sending end dropped, per direction, as they were.
    pub(super) dropped_packets: [Vec<Vec<u8>>; 2],
    /// Ruling 1333 C: each sending end's mirror of its direction of the window, as the product
    /// keeps it (the guest's `GuestTunnel`, the creator's carried seat in `Carried`).
    windows: [TunnelBudget; 2],
}

impl Tunnel {
    pub(super) fn new(member: usize) -> Box<Self> {
        Box::new(Self {
            member, releasing: false, down: false, queues: Default::default(), crossed: Default::default(),
            budgets: [Budget::default(), Budget::default()], refused: [0; 2], carried: [0; 2], control_wait_ms: [0; 2], ended: None,
            peak: [0; 2], room_crossed: [0; 2], dropped: [0; 2], waited: [0; 2], dropped_packets: Default::default(), windows: Default::default(),
        })
    }

    /// What still waits for the window, up and down.
    pub(super) fn queued(&self) -> [usize; 2] { [self.queues[UP].len(), self.queues[DOWN].len()] }

    /// Queue `item` of `len` bytes in `direction`. `game`: data the sender gates on half its queue;
    /// `room`: a room packet (the game's own data, not a pair frame or control).
    fn queue(&mut self, direction: usize, now: u64, (control, game, room): (bool, bool, bool), len: usize, item: Item) {
        if self.ended.is_some() { return; }
        // Ruling 1333 C: a room packet goes to the reliable queue only while the sending end's
        // window has game room for it (client.rs `game_admits`, server.rs `route`).
        if room && !self.windows[direction].admit_game(len, now) {
            self.dropped[direction] += 1;
            if let Item::Wire(_, Wire::Room(packet)) | Item::Got(packet) = &item { self.dropped_packets[direction].push(packet.clone()); }
            return;
        }
        let budget = &self.budgets[direction];
        if game && !budget.half_holds(1, len) {
            self.refused[direction] += 1;
            return;
        }
        let Some(charge) = budget.packet(&vec![0; len]) else {
            self.ended = Some((now, if direction == DOWN { "creator: reliable queue full, member sent away" } else { "guest: reliable queue full, session ended" }));
            for queue in &mut self.queues { queue.clear(); }
            return;
        };
        // One message a datagram: the sending end writes it sealed now (ENet's command, the
        // tunnel's 120 B); the carrier charges that and IPv4/UDP's 28 B.
        self.windows[direction].sent(len + ENET_COMMAND + 120, now);
        self.queues[direction].push_back(Queued { at: now, control, room, len, item, _charge: charge });
    }

    /// The next item the window lets cross in `direction` at `now`.
    fn next(&mut self, direction: usize, now: u64) -> Option<Item> {
        // As the core spends it (relay.rs `Bytes::spend_shared`): 17 rotations of 63 ms, a tick's bytes
        // leaving the sum whole, 17 ticks after their own, both directions in one sum.
        for crossed in &mut self.crossed {
            while crossed.front().is_some_and(|&(at, _)| now / 63 - at / 63 >= WINDOW_MS / 63) { crossed.pop_front(); }
        }
        let used: usize = self.crossed.iter().flatten().map(|&(_, bytes)| bytes).sum();
        let crossed = &mut self.crossed[direction];
        let cost = self.queues[direction].front()?.len + ENET_COMMAND + OVERHEAD;
        if used + cost > WINDOW_BYTES { self.waited[direction] += 1; return None; }
        let queued = self.queues[direction].pop_front()?;
        crossed.push_back((now, cost));
        self.peak[direction] = self.peak[direction].max(used + cost);
        self.carried[direction] += 1;
        if queued.room { self.room_crossed[direction] += 1; }
        if queued.control { self.control_wait_ms[direction] = self.control_wait_ms[direction].max(now - queued.at); }
        Some(queued.item)
    }
}

fn is_stream(frame: &[u8]) -> bool {
    matches!(wire_view::classify(frame), Some(wire_view::FrameView::Pair(view)) if view.kind == wire_view::PairKind::Stream)
}

impl Room {
    /// The member at `at` reaches the room through a carrier's tunnel of its own from here on.
    pub(super) fn tunnel_member(&mut self, at: usize) { self.tunnels.push(*Tunnel::new(at)); }

    /// The first tunneled member's tunnel.
    pub(super) fn tunnel(&self) -> &Tunnel { self.tunnels.first().expect("a tunneled member") }

    /// The tunnel of the member at `at`.
    pub(super) fn tunnel_of(&self, at: usize) -> &Tunnel {
        self.tunnels.iter().find(|tunnel| tunnel.member == at).expect("that member is tunneled")
    }

    /// The tunneled member at `index` of a room with a real creator worker leaves: the worker
    /// releases its seat, its tunnel goes with it (the others keep theirs), and the creator
    /// announces the change.
    pub(super) fn leave_tunneled(&mut self, index: usize) -> Announced {
        self.tunnels.retain(|tunnel| tunnel.member != index);
        for tunnel in &mut self.tunnels { if tunnel.member > index { tunnel.member -= 1; } }
        let seat = self.seats.remove(index);
        let worker = &mut self.secure.as_deref_mut().expect("a room with a real creator worker").worker;
        assert!(worker.release(SeatId::from_raw(seat).unwrap()));
        self.generation = worker.roster_generation().unwrap();
        self.hub.released(seat);
        self.members.remove(index);
        self.announce()
    }

    /// `carry`'s hook: None when `wire` crosses a tunneled member's room connection (it is
    /// carried when the tunnel lets it through), else `wire` as it was. A sender's own tunnel
    /// first (up), then the receiver's (down).
    pub(super) fn tunnel_take(&mut self, from: usize, wire: Wire) -> Option<Wire> {
        let now = self.now;
        let crossed = self.tunnels.iter().any(|tunnel| tunnel.releasing && tunnel.down);
        if let Some(at) = self.tunnels.iter().position(|tunnel| !crossed && !tunnel.releasing && tunnel.member == from) {
            let (kind, len) = match &wire {
                Wire::Host(frame) => ((true, false, false), 1 + frame.len()),
                Wire::Room(packet) => ((false, true, true), packet.len()),
                Wire::Hub(_, frame) => ((false, is_stream(frame), false), 1 + MEMBER_ID + frame.len()),
                _ => return Some(wire),
            };
            self.tunnels[at].queue(UP, now, kind, len, Item::Wire(from, wire));
            return None;
        }
        let Wire::Hub(to, frame) = &wire else { return Some(wire) };
        let Some(at) = self.tunnels.iter().position(|tunnel| !tunnel.releasing && self.members[tunnel.member].id == *to) else { return Some(wire) };
        let (kind, len) = ((false, from == CREATOR && is_stream(frame), false), 1 + MEMBER_ID + frame.len());
        self.tunnels[at].queue(DOWN, now, kind, len, Item::Wire(from, wire));
        None
    }

    /// `routed`'s hook: a tunneled member's own room packets go up its tunnel (None); a copy for
    /// each other tunneled member it is for goes down its tunnel (None when it was only for one).
    /// Anything else as it was.
    pub(super) fn tunnel_routed(&mut self, from: usize, packet: Vec<u8>) -> Option<Vec<u8>> {
        let now = self.now;
        if let Some(at) = self.tunnels.iter().position(|tunnel| !tunnel.releasing && tunnel.member == from) {
            let len = packet.len();
            self.tunnels[at].queue(UP, now, (false, true, true), len, Item::Wire(from, Wire::Room(packet)));
            return None;
        }
        let route = RoomAddressing::endpoints(&packet).unwrap();
        let mut only = false;
        for at in 0..self.tunnels.len() {
            let member = self.tunnels[at].member;
            if self.tunnels[at].releasing || member == from { continue; }
            let named = !route.broadcast && *route.to.ip() == self.members[member].room;
            if !route.broadcast && !named { continue; }
            only |= named;
            self.tunnels[at].queue(DOWN, now, (false, false, true), packet.len(), Item::Got(packet.clone()));
        }
        (!only).then_some(packet)
    }

    /// `announce`'s hook: room control for a tunneled member waits in its tunnel (None).
    pub(super) fn tunnel_control(&mut self, to: Id, message: Vec<u8>) -> Option<Vec<u8>> {
        let now = self.now;
        let Some(at) = self.tunnels.iter().position(|tunnel| !tunnel.releasing && self.members[tunnel.member].id == to) else { return Some(message) };
        let len = message.len();
        self.tunnels[at].queue(DOWN, now, (true, false, false), len, Item::Control(message));
        None
    }

    /// One worker pass of the whole room as the product runs it: every member's pass with its
    /// relay turn (`participate`: consent intent and route reports, runtime/p2p.rs) and its
    /// forwarding turn, the coordinator on the room's clock, and the creator's announce.
    pub(super) fn play_pass(&mut self) {
        let now = self.now;
        if let Some(coordinator) = self.hub.participant.as_deref_mut().and_then(|party| party.coordinator.as_deref_mut()) { coordinator.at(now); }
        self.pass();
        for at in 0..self.members.len() {
            let (_, taken) = self.relay_turn(at, true);
            self.deliver(at, taken);
            let mut sent = Vec::new();
            self.members[at].pairs.forward_transit(now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
            self.deliver(at, sent);
        }
        self.announce();
    }

    /// Once per pass: what each tunnel's window lets cross, both ways, in the order sent.
    pub(super) fn tunnel_turn(&mut self) {
        let now = self.now;
        for at in 0..self.tunnels.len() {
        for direction in [UP, DOWN] {
            while let Some(item) = self.tunnels[at].next(direction, now) {
                let member = self.tunnels[at].member;
                match item {
                    Item::Wire(from, wire) => {
                        (self.tunnels[at].releasing, self.tunnels[at].down) = (true, direction == DOWN);
                        let next = self.carry(from, vec![wire]);
                        (self.tunnels[at].releasing, self.tunnels[at].down) = (false, false);
                        for (from, sent) in next { self.deliver(from, sent); }
                    }
                    Item::Got(packet) => self.members[member].got.push(packet),
                    Item::Control(message) => {
                        let (id, mut seed, mut sent) = (self.members[member].id, self.seed, Vec::new());
                        let member_ref = &mut self.members[member];
                        let done = member_ref.pairs.control(&message[1..], member_ref.room, now, &mut |bytes| { fill(&mut seed, bytes); true }, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
                        self.seed = seed;
                        if let Err(reason) = done { self.ended.push((id, reason)); }
                        self.deliver(member, sent);
                    }
                }
            }
        }
        }
    }
}
