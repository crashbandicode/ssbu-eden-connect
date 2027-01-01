//! A room by code on the room worker: the adapter's SecureRendezvous (DHT discovery, EDP3,
//! its revision set by the adapter, SPAKE2 with mutual confirmation, the rotating code, its
//! mark queue and the seats of a host) on the room socket it shares with the room transport.
//!
//! A guest's search ends when the host is verified: the adapter is dropped and the room
//! transport is the socket's only reader. A host's search lasts as long as its room, since
//! further players can join with the code. There the room transport is the only reader from
//! the start, and hands what belongs to discovery to the adapter's ingress queue.
//!
//! This file and `p2p/code.rs` (the code's text rules) are SSC's only contact with the
//! adapter's API. Reached only inside a Local Wireless visit in Eden mode; every datagram in
//! or out passes the same visit check as the room transport. No game hook calls in here. Log
//! lines carry classes, counts and times only: never the code, an address, a port, an id, a
//! nonce, a key or a credential.
use super::{event, local_scene, mode_provider::now_ms, normal_io, room_status, BoundUdp};
use crate::p2p::{
    code::Code,
    findable::{Findable, Seen},
    gate::{Admitted, Standby, MAX},
    routing_cache::{Cache, Routing, RoutingAdapter, RoutingStart},
    state::{self, End, Marks, Shown, State, Step, Tally, View, P2P},
};
use eden_mainline_adapter::{
    secure::{mark, preferred_lan_port, Authenticated, Availability, CodeDisplay, HostDerived, LanConfig, RoomCode, SeatId, SecureRendezvous, Side, Workspace},
    DatagramSocket, Ingress, IngressQueue, Rendezvous,
};
use skyline::libc;
use std::{
    ffi::CStr,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU64,
    path::Path,
    sync::{atomic::{AtomicU32, AtomicU64, Ordering::Relaxed}, Arc},
};
use crate::helper::{Helper, Poll, Runner};
use crate::model::MEMBER_ID;
use crate::p2p::pairs::{standby::StandbyHost, Announced, Chair, Departure, Handover, Hub, Inbox, Installed, Pairs, Path as LinkPath, Prepared as SignedPrepare, Role, PAIR_FRAME};
use crate::p2p::handover::{Notice, Showing, SHOWN_MS};
use crate::p2p::admission::{self, AdmissionScene};
use crate::p2p::member_dht::{DhtGate, MemberDht};
use crate::p2p::missed::{self as joins, Door, Missed};
use crate::p2p::ports;
use super::dashboard::Scene;
use eden_mainline_adapter::secure::{authority::{AuthorityRoster, Ballot, Lease, Voter}, member_control::{MemberControl, Roster}, migration::{RestoredHost, Successor}, authority_control::{Message, PLANNED_PREPARE}, planned_handover::{Manifest, PlannedHandover, Preparation, PREPARE_MESSAGE_BYTES, RETIREMENT_BYTES}, reachability::{Collection, Reachability}, shadow_control::InstalledSurvivors, RoomFullObservation};

/// The players this console's room by code missed. Room worker only, so the lock is never
/// waited for.
static MISSED: std::sync::Mutex<Missed> = std::sync::Mutex::new(Missed::new());
fn missed(turn: impl FnOnce(&mut Missed)) { if let Ok(mut held) = MISSED.try_lock() { turn(&mut held); } }

/// What the room transport lets through on this socket.
pub(super) enum Gate {
    /// An ordinary room.
    Open,
    /// A hosted room by code whose adapter is not built yet: nothing is read.
    Rendezvous,
    /// No discovery. A guest of a room by code hears only the host it proved the code to,
    /// from the address it proved the code from; the datagrams of its links to other
    /// guests are left for the links. A host whose search failed hears only guests
    /// already in the room, until each leaves.
    /// `Option<Standby>`: during a hand-over with members that follow, the datagrams of this
    /// guest's replacement legs, for its standby host on the same socket (stage 3b).
    Members(Admitted, Option<Inbox>, Option<Standby>),
    /// The socket of a standby host (stage 3b): it reads nothing itself and takes what the
    /// room transport's gate left in the queue for it.
    Standby(Standby),
    /// The host of a room by code. Every other member reaches the room transport from the
    /// address it proved the code from. Discovery traffic goes to the adapter's ingress
    /// queue, except while admission is paused: then it is dropped unread.
    /// `relay`: the room's participant queue for relay envelopes (EDMR) from admitted
    /// members (the staying chair, step S8b); None until then, and they are dropped.
    /// `own`: Ruling 1250 Goal A, the creator's own links' queue for the pair datagrams of
    /// admitted members; None until the creator has a link.
    Hub { members: Box<Admitted>, ingress: IngressQueue, paused: bool, voters: Vec<(SocketAddrV4, std::time::Instant)>, relay: Option<Inbox>, own: Option<Inbox>, carried: Option<crate::p2p::carried::Carried> },
    /// The host of a room by code that left Local Wireless while it hands the room over,
    /// since `began`: only the members it had, each from and to its own address, and only
    /// while the hand-over's time lasts. No discovery: nobody is admitted.
    /// `dropped`: reliable ENet commands the final-write filter left out. `relay` as `Hub`'s.
    Retiring { members: Admitted, began: u64, dropped: u64, relay: Option<Inbox> },
}

impl Gate {
    /// A guest's gate: the host it proved the code to.
    pub(super) fn host(peer: SocketAddrV4) -> Self {
        let mut admitted = Admitted::default();
        admitted.admit(peer);
        Self::Members(admitted, None, None)
    }

    /// 0.3.2 admission: the carried seats' queue of a hosted room by code.
    pub(super) fn carried(&self) -> Option<&crate::p2p::carried::Carried> {
        match self { Self::Hub { carried, .. } => carried.as_ref(), _ => None }
    }

    /// The peers that proved the code.
    pub(super) fn members(&mut self) -> Option<&mut Admitted> {
        match self {
            Self::Members(members, ..) | Self::Retiring { members, .. } => Some(members),
            Self::Hub { members, .. } => Some(members.as_mut()),
            Self::Open | Self::Rendezvous | Self::Standby(_) => None,
        }
    }

    /// `peer` is in the room. True the first time.
    pub(super) fn seat(&mut self, peer: SocketAddrV4) -> bool {
        self.members().is_some_and(|members| members.seat(peer))
    }

    /// Whether the room transport may see a datagram from `from`.
    pub(super) fn passes(&self, from: SocketAddrV4) -> bool {
        match self {
            Self::Open => true,
            Self::Rendezvous => false,
            Self::Members(members, ..) | Self::Retiring { members, .. } => members.passes(from),
            Self::Hub { members, voters, .. } => members.passes(from)
                || voters.iter().any(|&(peer, until)| peer == from && std::time::Instant::now() < until),
            Self::Standby(standby) => standby.reaches(from),
        }
    }

    /// The host left Local Wireless while it hands the room over, which began at `began`.
    pub(super) fn retire(&mut self, began: u64) {
        if !matches!(self, Self::Retiring { .. }) {
            let relay = if let Self::Hub { relay, .. } = self { relay.take() } else { None };
            let Some(members) = self.members() else { return };
            *self = Self::Retiring { members: std::mem::take(members), began, dropped: 0, relay };
        }
    }

    /// A retiring room's final writes left out `n` more reliable commands.
    pub(super) fn dropped(&mut self, n: u32) {
        if let Self::Retiring { dropped, .. } = self { *dropped = dropped.saturating_add(u64::from(n)); }
    }

    /// The reliable commands a retiring room's final writes left out so far.
    pub(super) fn left_out(&self) -> u64 { if let Self::Retiring { dropped, .. } = self { *dropped } else { 0 } }

    /// Whether this is a retiring room's socket that may still be used at `now`.
    pub(super) fn retiring(&self, now: u64) -> bool {
        matches!(self, Self::Retiring { began, .. } if crate::p2p::handover::window(*began, now))
    }

    /// Whether `datagram` belongs to discovery and was handed to the adapter, which reads
    /// it on its next tick. The adapter decides by the datagram's first bytes alone; a
    /// member's address does not exempt its discovery traffic, and no room transport
    /// datagram starts like one.
    pub(super) fn discovery(&self, from: SocketAddrV4, datagram: &[u8]) -> bool {
        // Seen here because a paused or closed room drops a join unread.
        if joins::kind(datagram).is_some() && matches!(self, Self::Hub { .. }) { missed(|missed| missed.heard(from, datagram, now_ms())); }
        match self {
            // 0.3.2 outside admission: a tunnel datagram that may be an outside seat's route is
            // the carried queue's (`pair_or_relay`), also while admission is paused.
            Self::Hub { carried: Some(carried), .. } if datagram.starts_with(b"EDRA") && carried.outside_from(from) => false,
            // §12: a volunteer lane's sealed tunnel datagram for a seat that resumed there.
            Self::Hub { carried: Some(carried), .. } if carried.lane_data(datagram) => false,
            Self::Hub { ingress, paused: false, .. } => {
                let mine = ingress.ingest(from, datagram) != Ingress::NotMine;
                // The DHT's own datagrams are bencoded dictionaries; a player's never are.
                if mine && datagram.starts_with(b"d") { DHT_HEARD.fetch_add(1, Relaxed); }
                mine
            }
            // Core b949ac1: a paused creator (a match is on) still serves its volunteer lanes, so a
            // held seat's switch to its spare reaches the core; volunteer datagrams only.
            Self::Hub { ingress, paused: true, .. } if crate::p2p::admission::reaches_core_while_paused(datagram) => ingress.ingest(from, datagram) != Ingress::NotMine,
            _ => false,
        }
    }

    /// A guest whose room was handed over hears its new host and nobody else. Its links
    /// keep the pair datagrams.
    pub(super) fn follow(&mut self, peer: SocketAddrV4) {
        if let Self::Members(members, _, standby) = self {
            *standby = None;
            *members = Admitted::default();
            members.admit(peer);
        }
    }

    /// A guest's links take the pair datagrams of this socket from here on.
    pub(super) fn link(&mut self, inbox: Inbox) {
        if let Self::Members(_, links, _) = self { *links = Some(inbox); }
    }

    /// Linked guests already classify EDMR in Inbox::offer (after EDMT and EDMP).
    /// Never test a miss there again. The host admits only members to its relay queue.
    pub(super) fn pair_or_relay(&self, from: SocketAddrV4, datagram: &[u8]) -> bool {
        let queue = match self {
            Self::Members(_, Some(inbox), _) => return inbox.offer(from, datagram),
            Self::Open | Self::Rendezvous | Self::Standby(_) => return false,
            // Ruling 1250 Goal A: an admitted member's pair datagram for the creator's own links.
            // The staying chair's relay queue keeps the envelopes while it has one.
            // 0.3.2 admission: a carrying member's tunnel datagram, for the room worker's pass.
            // 0.3.2 outside admission: an outside seat's route reaches the creator from its
            // volunteer, who is no member; the core opens or drops it on the worker's pass.
            Self::Hub { members, carried: Some(carried), .. } if datagram.starts_with(b"EDRA") && members.passes(from) => { carried.offer(from, datagram); return true; }
            // Someone who is no member takes no place from the room's own carried seats.
            Self::Hub { carried: Some(carried), .. } if datagram.starts_with(b"EDRA") && carried.outside_from(from) => { carried.offer_outside(from, datagram); return true; }
            // §12: a seat that resumed through a volunteer's lane is heard from that volunteer, who is
            // no member; its sealed data take no place from the room's own carried seats either.
            Self::Hub { carried: Some(carried), .. } if carried.lane_data(datagram) => { carried.offer_outside(from, datagram); return true; }
            // R1 (§12): a seat's own sealed path frame, from whatever tuple the seat proves; the
            // core answers a new tuple itself (cookie, then challenge) on the worker's pass and
            // opens room traffic only from the seat's proven tuple.
            Self::Hub { carried: Some(carried), .. } if crate::p2p::tunnel::seat_path_frame(datagram) => { carried.offer_seat_path(from, datagram); return true; }
            // One prefix compare first: an ordinary game datagram costs no member lookup.
            Self::Hub { members, relay, own: Some(own), .. } if crate::p2p::pairs::pair_prefix(datagram) && members.passes(from) && !(relay.is_some() && crate::p2p::participant::envelope(datagram)) && own.offer(from, datagram) => return true,
            // Every other datagram costs this one prefix compare, before any member lookup.
            _ if !crate::p2p::participant::envelope(datagram) => return false,
            Self::Hub { members, relay, .. } => relay.as_ref().filter(|_| members.passes(from)),
            Self::Retiring { members, relay, .. } => relay.as_ref().filter(|_| members.passes(from)),
            Self::Members(_, None, _) => None,
        };
        let Some(kept) = crate::p2p::participant::gate(from, datagram, queue) else { return false };
        if !kept { PASSED_OVER.fetch_add(1, Relaxed); }
        true
    }

    /// Whether `datagram` is for this guest's standby host and was left in its queue
    /// (stage 3b). The host this guest proved the code to always keeps its own.
    pub(super) fn standby(&self, from: SocketAddrV4, datagram: &[u8]) -> bool {
        matches!(self, Self::Members(members, _, Some(standby)) if standby.offer(members, from, datagram))
    }

    /// A hand-over with members that follow began (`Some`) or ended (`None`) for this guest.
    /// What the queue it ends had to drop.
    pub(super) fn stand_by(&mut self, standby: Option<Standby>) -> u64 {
        let Self::Members(_, _, held) = self else { return 0 };
        std::mem::replace(held, standby).map_or(0, |ended| ended.dropped())
    }

    /// Whether this guest's gate holds a standby queue.
    pub(super) fn standing_by(&self) -> bool { matches!(self, Self::Members(_, _, Some(_))) }

    /// The next datagram of a standby host's socket.
    pub(super) fn standing(&self) -> Option<Option<(SocketAddrV4, Box<[u8]>)>> {
        match self { Self::Standby(standby) => Some(standby.take()), _ => None }
    }

    /// Drop the ingress queue with the failed search. Do not add any new address.
    pub(super) fn stop_discovery(&mut self) {
        if let Self::Hub { members, .. } = self {
            *self = Self::Members(std::mem::take(members.as_mut()), None, None);
        }
    }

    /// Admission paused or resumed.
    pub(super) fn pause(&mut self, now: bool) {
        if let Self::Hub { paused, .. } = self { *paused = now; }
    }
}

/// R1263 C2: one event-log line for a route over a member: how it started or why it ended.
/// A word only: no address and no identity.
fn route_line(note: crate::p2p::participant::RouteNote) {
    match note {
        crate::p2p::participant::RouteNote::Installed(via) => event(&format!("p2p route installed via={via}")),
        crate::p2p::participant::RouteNote::Ended(why) => event(&format!("p2p route ended why={why}")),
        // Ruling 1343: the same words as Eden's line.
        crate::p2p::participant::RouteNote::Refused(why) => event(&format!("p2p relay grant declined reason={why}")),
    }
}

/// A guest's links to the other guests, with the room socket their own datagrams go out on.
struct GuestLinks {
    pairs: Pairs,
    socket: Arc<BoundUdp>,
    visit: NonZeroU64,
    /// One forwarded frame at a time, in the host's envelope.
    message: Vec<u8>,
    /// The link counts last logged.
    shown: (usize, usize),
    utc: Utc,
    /// This guest follows a new host: since when its line says so, 0 until it first does.
    followed: Option<u64>,
    /// While this guest stages a hand-over with members that follow (stage 3b).
    standby: Option<StandbyHost<super::Udp>>,
    /// The dropped relay envelope count last logged.
    via: u32,
    /// The released relay grant count last logged (step S7).
    released: u32,
    /// The forwarder's stream counts last logged (Ruling 1006 B8).
    forwarded: (u64, u64, u64),
    /// Ruling 1366 row 3b: the forwarder's copies for routes it does not hold, as last written.
    unrouted: u64,
    /// R1265 D: the admission place's counts last logged.
    admission: crate::p2p::participant::forward::AdmissionCounts,
    /// 0.3.2 admission (R1270 A): the kept worker, idle until nominated.
    dht: Option<MemberDht<KeptWorker>>,
    /// Ruling 1285 D: the lost-result counts last logged.
    lost: [u32; 5],
}

/// Eden test seats only: the seat's file names the member whose direct path it drops. One
/// line when it does; no address in it.
#[cfg(feature = "test-block-direct")]
fn block_direct(mut pairs: Pairs) -> Pairs {
    let peer = crate::p2p::test_block::peer();
    if peer.is_some() { event("p2p test-block-direct active"); }
    pairs.block_direct(peer);
    pairs
}

/// The links of a guest that the host gave a control channel, on the guest's room socket.
#[allow(clippy::too_many_arguments)]
pub(super) fn links(control: Box<MemberControl>, socket: Arc<BoundUdp>, visit: NonZeroU64, gate: &mut Gate, local: Option<crate::p2p::local_pair::Interface>, host: SocketAddrV4, (tunneled, creator_room): (bool, [Option<SocketAddrV4>; 4]), kept: Option<(KeptWorker, DhtGate)>, seat_gate: Option<DhtGate>) -> Box<dyn crate::client::Links> {
    let mut pairs = Pairs::new(control);
    // Ruling 1250 Goal A: a link to the creator uses this room connection's address only.
    // 0.3.2 (R1260 A): through a carrier that address is the carrier's, never a candidate.
    if tunneled { pairs.set_tunneled(); } else { pairs.set_host(host); }
    // co11/R6: a tunneled (member- or volunteer-carried) guest passes the joined room record's
    // creator endpoints (`Authenticated::creator_room()`), in record order and never `host` (the
    // carrier's tuple). All None (no record endpoint): the creator link has no direct leg.
    if tunneled { pairs.set_creator_room(creator_room.map(|room| room.filter(|room| *room != host))); }
    pairs.set_local_interface(local);
    // Offer to forward within this room, including when its coordinator speaks the older protocol.
    pairs.relay_consent(true);
    // Eden test seats only (feature `test-block-direct`, Ruling 799).
    #[cfg(feature = "test-block-direct")]
    let pairs = block_direct(pairs);
    gate.link(pairs.inbox());
    // R1270 A3: DHT datagrams from unknown nodes reach the kept worker only through its gate.
    // Ruling 1407 (R1407b): every seat with a join handle hands it its own lookups' replies too.
    if let Some(queue) = kept.as_ref().map(|(_, queue)| queue.clone()).or(seat_gate) { pairs.inbox().keep_dht(queue, mainline::is_krpc_datagram); }
    let dht = kept.map(|(worker, queue)| MemberDht::new(worker, queue));
    Box::new(GuestLinks { pairs, socket, visit, message: Vec::with_capacity(1 + MEMBER_ID + PAIR_FRAME), shown: (0, 0), utc: Utc::default(), followed: None, standby: None, via: 0, released: 0, forwarded: (0, 0, 0), unrouted: 0, admission: Default::default(), dht, lost: [0; 5] })
}

/// The room is over for this guest, on the room worker: the counts not written yet.
impl Drop for GuestLinks {
    fn drop(&mut self) { self.pairs.ack_trace_end(&mut |line| event(line)); }
}

impl GuestLinks {
    /// Where a link's frame goes: to the host in its envelope for the other guest, or
    /// straight to that guest's proved address.
    fn carry<'a>(socket: &'a BoundUdp, visit: NonZeroU64, message: &'a mut Vec<u8>, send: &'a mut dyn FnMut(&[u8]) -> bool) -> impl FnMut(LinkPath<'_>, &[u8]) -> bool + 'a {
        move |path, frame| match path {
            LinkPath::Hub(member) => {
                message.clear();
                message.push(crate::model::PAIR_MESSAGE);
                message.extend_from_slice(member);
                message.extend_from_slice(frame);
                send(&message[..])
            }
            LinkPath::Host => {
                message.clear();
                message.push(crate::model::CONTROL_MESSAGE);
                message.extend_from_slice(frame);
                send(&message[..])
            }
            // A room packet goes to the host as it is, on the room data channel.
            LinkPath::Room => send(frame),
            // A relay envelope goes out exactly as a direct frame does (participant relay).
            LinkPath::Direct(to) | LinkPath::Via(to) => normal_io() && local_scene::MODE.permits(Some(visit)) && socket.write_unlogged(to, frame).is_ok_and(|n| n == frame.len()),
        }
    }

    /// The link counts, logged when they change. No identity and no address.
    fn note(&mut self) {
        let now = self.pairs.links();
        if now != self.shown {
            self.shown = now;
            event(&format!("p2p links={} direct={}", now.0, now.1));
        }
        // Relay envelopes dropped: logged at 1, 2, 4, 8 ... so a flood writes few lines.
        let dropped = self.pairs.relay_dropped();
        if crate::p2p::participant::log_drop(self.via, dropped) {
            self.via = dropped;
            event(&format!("p2p via dropped={dropped}"));
        }
        // Relay grants let go (step S7): one count-only line per change. The core's release
        // window bounds how often this member sends one.
        // R1263 C2: each route over a member that started or ended, with its reason.
        while let Some(note) = self.pairs.take_route_note() { route_line(note); }
        let released = self.pairs.released();
        if released != self.released {
            self.released = released;
            event(&format!("p2p via released={released}"));
        }
        // Gameplay this guest carries as a volunteer: one count-only line per change; the
        // count lines of the links bound how often (Ruling 1006 B8).
        let forwarded = self.pairs.stream_forwarded();
        let unrouted = self.pairs.stream_unrouted();
        if (forwarded != self.forwarded || unrouted != self.unrouted) && (forwarded.1 != self.forwarded.1 || forwarded.2 != self.forwarded.2 || unrouted != self.unrouted || forwarded.0 >= self.forwarded.0.saturating_add(256)) {
            (self.forwarded, self.unrouted) = (forwarded, unrouted);
            event(&format!("p2p via stream forwarded={} budget_dropped={} send_dropped={} unrouted={unrouted}", forwarded.0, forwarded.1, forwarded.2));
        }
        // R1265 D: this member's admission place, one count-only line per change of a count;
        // bytes alone write a line at most every 256 forwarded datagrams, as above.
        let admission = self.pairs.admission_counts();
        let was = self.admission;
        let counted = (admission.controls, admission.declined, admission.handshakes, admission.dropped, admission.udp_unsent, admission.control_unsent);
        if counted != (was.controls, was.declined, was.handshakes, was.dropped, was.udp_unsent, was.control_unsent) || admission.forwarded >= was.forwarded.saturating_add(256) {
            self.admission = admission;
            event(&format!("p2p admission carrier controls={} declined={} received={} handshakes={} forwarded={} dropped={} udp_unsent={} control_unsent={} up_bytes={} down_bytes={} up_peak={} down_peak={}",
                admission.controls, admission.declined, admission.received, admission.handshakes, admission.forwarded, admission.dropped,
                admission.udp_unsent, admission.control_unsent, admission.bytes[0], admission.bytes[1], admission.peak[0], admission.peak[1]));
        }
        // Ruling 1285 D: results the member's place lost, counted.
        if let Some(line) = crate::p2p::carried::LOST.line(&mut self.lost) { event(&line); }
        // R828 ACK-path trace: each link's ACK-wait lines and rate-bounded counts.
        self.pairs.ack_trace(now_ms(), &mut |line| event(line));
    }
}

impl crate::client::Links for GuestLinks {
    fn capacity(&self) -> u8 { self.pairs.capacity() }

    fn outside(&mut self, forward: &mut dyn FnMut(&mut eden_mainline_adapter::secure::relay::RelayForwarder, bool) -> bool) -> Option<bool> {
        self.pairs.outside_forward(forward)
    }

    fn take_reclaim(&mut self, now: u64) -> bool { self.pairs.take_reclaim(now) }

    fn take_creator_direct(&mut self) -> Option<SocketAddrV4> { self.pairs.take_creator_direct() }

    fn seat_context(&self) -> Option<crate::p2p::tunnel::SeatContext> { self.pairs.seat_context() }

    fn resume_members(&self) -> Vec<SocketAddrV4> { self.pairs.resume_members() }

    fn control(&mut self, own: Ipv4Addr, frame: &[u8], send: &mut dyn FnMut(&[u8]) -> bool) -> Result<(), &'static str> {
        let Self { pairs, socket, visit, message, .. } = self;
        let done = {
            let mut carry = Self::carry(socket, *visit, message, send);
            pairs.control(frame, own, now_ms(), &mut |bytes| entropy(bytes).is_ok(), &mut carry)
        };
        self.note();
        done
    }

    fn relayed(&mut self, body: &[u8], send: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> {
        let Self { pairs, socket, visit, message, .. } = self;
        let mut carry = Self::carry(socket, *visit, message, send);
        pairs.relayed(body, now_ms(), &mut carry)
    }

    fn holds(&self, route: crate::proxy::Route) -> bool { self.pairs.holds(route) }

    fn route(&mut self, wire: &[u8], room: &dyn Fn(usize, usize) -> bool, send: &mut dyn FnMut(&[u8]) -> bool) -> Option<bool> {
        let Self { pairs, socket, visit, message, .. } = self;
        let mut carry = Self::carry(socket, *visit, message, send);
        pairs.route_within(wire, now_ms(), room, &mut carry)
    }

    fn service(&mut self, send: &mut dyn FnMut(&[u8]) -> bool) {
        let Self { pairs, socket, visit, message, .. } = self;
        let (now, mut carry) = (now_ms(), Self::carry(socket, *visit, message, send));
        pairs.tick(now, &mut carry);
        // A room whose creator hands it over: this guest's votes, and its turn to ask.
        pairs.succeed(now, &mut |bytes| entropy(bytes).is_ok(), &mut carry);
        // Endpoint work only. Transit traffic waits for the gameplay drain.
        pairs.participate(now, &mut carry);
        drop(carry);
        // R1270 A2/A4: after the member's own work, the kept worker: synced, and ticked only
        // while a nomination is published.
        if let (Some(dht), Some(utc)) = (self.dht.as_mut(), self.utc.at(now)) {
            let pairs = &mut self.pairs;
            dht.turn(|worker| pairs.admission_sync(|forwarder, control| { if let Ok(mut room) = worker.room.try_lock() { room.sync_admission_publications(forwarder, control, now); } }), utc, now);
        }
        self.note();
    }

    fn forward_transit(&mut self) {
        let Self { pairs, socket, visit, message, .. } = self;
        pairs.forward_transit(now_ms(), &mut Self::carry(socket, *visit, message, &mut |_| false));
    }

    fn recover(&mut self, send: &mut dyn FnMut(&[u8]) -> bool) {
        let Self { pairs, socket, visit, message, .. } = self;
        {
            let mut carry = Self::carry(socket, *visit, message, send);
            pairs.recover(now_ms(), &mut |bytes| entropy(bytes).is_ok(), &mut carry);
        }
        self.note();
    }

    fn returned(&mut self) -> Option<Box<[u8]>> { self.pairs.returned() }

    fn moved(&mut self) -> Option<crate::client::Moved> {
        use crate::client::Moved;
        let now = now_ms();
        // Without the wall clock the room's code is not carried over; the room is.
        let utc_ms = self.utc.at(now).map_or(0, |seconds| seconds.saturating_mul(1_000));
        match self.pairs.succession(now, utc_ms) {
            Some(Role::Guest { to, .. }) => {
                // Ruling 1285 B: a hand-over ends member admission; the kept worker goes as on leave.
                if let Some(mut dht) = self.dht.take() { dht.leave(); }
                self.followed = Some(0);
                Some(Moved::Follows(to))
            }
            Some(Role::Host { successor, note: proof, manifest, chair }) => Some(Moved::Took(Box::new(Taking { successor, proof, member: self.pairs.member(), manifest, chair }))),
            None => self.pairs.lapsed(now).map(Moved::Lost),
        }
    }

    fn began(&self) -> Option<u64> { self.pairs.began() }
    fn kept(&self) -> bool { self.pairs.kept() }
    fn relaying(&self) -> u8 { self.pairs.relaying() }
    fn keep_room(&mut self) -> bool { self.pairs.keep_room() }

    fn staging(&self) -> Option<Vec<SocketAddrV4>> { self.pairs.staging() }

    #[inline(never)]
    fn stand_by(&mut self, queue: Option<&Standby>) {
        let Some(queue) = queue else {
            if self.standby.take().is_some() { event("p2p standby host ended"); }
            return;
        };
        if self.standby.is_some() { return; }
        let Some((candidate, peers)) = self.pairs.standing() else { return };
        let udp = super::Udp(self.socket.clone(), self.visit, None, None, Gate::Standby(queue.clone()), crate::p2p::gate::Budget::handed_off(), None);
        let Some(seats) = crate::model::RoomSeats::new(self.pairs.capacity()) else { return };
        self.standby = StandbyHost::new(udp, candidate, peers, seats);
        let made = if self.standby.is_some() { if candidate { "candidate" } else { "follower" } } else { "none" };
        event(&format!("p2p standby host role={made}"));
    }

    /// The replacement carrier's frames: what was heard goes to the stage, then what the
    /// stage sends goes out. Its own frame, never the worker's.
    #[inline(never)]
    fn standby_turn(&mut self) {
        let Self { pairs, standby, .. } = self;
        if let Some(host) = standby.as_mut() {
            for (from, frame) in host.heard() { pairs.standby(&from, &frame); }
            pairs.carry(&mut |carrier, frame| host.send(carrier, frame));
        }
        // Its pairs went back to the old room, which serves on; the creator cancels.
        if let Some(why) = pairs.declined() { event(&format!("p2p handover stage declined={why}")); }
    }

    fn standby_host(&mut self) -> Option<Box<dyn std::any::Any>> {
        self.standby.take().map(|host| Box::new(host) as Box<dyn std::any::Any>)
    }

    fn handing(&mut self) -> Option<bool> {
        let now = now_ms();
        match self.followed {
            Some(0) => { self.followed = Some(now.max(1)); Some(true) }
            Some(since) => (now.saturating_sub(since) < SHOWN_MS).then_some(true),
            None => self.pairs.pending().then_some(false),
        }
    }

    fn report(&mut self, send: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        let Self { pairs, socket, visit, message, .. } = self;
        let mut carry = Self::carry(socket, *visit, message, send);
        pairs.report(&mut carry)
    }

    fn invited(&mut self) -> Vec<crate::p2p::pairs::Invitation> {
        self.pairs.invited()
    }

    fn leave(&mut self) -> bool {
        // R1270 A5: nothing left published, the worker's gate shut.
        if let Some(dht) = self.dht.as_mut() { dht.leave(); }
        self.pairs.leave()
    }

    fn voted(&mut self, send: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        let Self { pairs, socket, visit, message, .. } = self;
        let mut carry = Self::carry(socket, *visit, message, send);
        pairs.voted(&mut carry)
    }

    fn direct(&mut self, send: &mut dyn FnMut(&[u8]) -> bool) -> Option<&[u8]> {
        let Self { pairs, socket, visit, message, .. } = self;
        let mut carry = Self::carry(socket, *visit, message, send);
        pairs.direct(now_ms(), &mut |bytes| entropy(bytes).is_ok(), &mut carry)
    }
}

/// What a guest that took its room over restores the room from: the adapter's part, the
/// note each member that follows will send as it reads before it is sealed, and this
/// guest's identity in the room.
pub(super) struct Taking {
    successor: Box<Successor>,
    proof: Box<[u8]>,
    member: [u8; MEMBER_ID],
    /// The planned transfer the room is activated for, once.
    manifest: [u8; 32],
    /// This guest's vote, for the room's own hand-over later.
    chair: Option<Box<crate::p2p::authority::Elector>>,
}

/// The adapter's view of the room socket. It holds the socket only while the DHT node lives.
/// The room socket of one visit, and the broadcast that tells LAN Online apart (p2p::lan_online).
/// `.3`: 0.3.2 admission, the kept worker's queue; once kept, the only thing the worker reads.
struct Shim(Arc<BoundUdp>, NonZeroU64, Option<Ipv4Addr>, DhtGate);

impl std::fmt::Debug for Shim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("room socket") }
}

// SAFETY: only the room worker creates, drives and drops the DHT node and this socket.
unsafe impl Send for Shim {}

impl Shim {
    fn permitted(&self) -> io::Result<()> {
        if normal_io() && local_scene::MODE.permits(Some(self.1)) { Ok(()) } else { Err(io::ErrorKind::NotConnected.into()) }
    }
}

impl DatagramSocket for Shim {
    fn local_addr(&self) -> io::Result<SocketAddrV4> { self.0.bound_address() }

    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
        self.permitted()?;
        // Zero bytes is a nonblocking socket that took nothing: unsent.
        let written = self.0.write_unlogged(to, bytes).inspect_err(|error| {
            if crate::p2p::lan_online::signature(self.2, *to.ip(), error.raw_os_error()) { crate::p2p::lan_online::seen(self.1); }
        })?;
        match written {
            n if n == bytes.len() => {
                // Only a host sends a Ready, a Challenge or a confirmation of its own.
                if joins::kind(bytes).is_some() { missed(|missed| missed.sent(to, bytes, now_ms())); }
                Ok(())
            }
            _ => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn send_short(&mut self, bytes: &[u8], to: SocketAddrV4, hops: u32) -> io::Result<()> {
        self.permitted()?;
        let _ = self.0.short(hops, || { let _ = self.0.write_unlogged(to, bytes); });
        Ok(())
    }

    fn recv_from(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        self.permitted()?;
        // R1270 A: after the join the room transport is the socket's only reader.
        if self.3.kept() { return Ok(self.3.take(bytes)); }
        self.0.ride(bytes)
    }
}

const SEEDS: [(&CStr, u16); 4] = [
    (c"router.bittorrent.com", 6881), (c"dht.transmissionbt.com", 6881),
    (c"router.utorrent.com", 6881), (c"dht.libtorrent.org", 25401),
];

/// One outstanding SDK lookup across all visits, on one helper thread that the worker keeps
/// for good: no thread starts or ends per name. Cancellation never waits on a blocked call
/// or leaves the helper running more names.
pub(super) struct Resolver(Helper<(&'static CStr, u16, NonZeroU64), Vec<SocketAddrV4>>);

impl Default for Resolver {
    fn default() -> Self { Self(Helper::new("ssc-p2p-dns", Some(32 * 1024), lookup)) }
}

fn lookup((name, port, visit): (&'static CStr, u16, NonZeroU64)) -> Vec<SocketAddrV4> {
    if normal_io() && local_scene::MODE.permits(Some(visit)) { resolve(name, port) } else { Vec::new() }
}

/// A unicast address the public DHT can use: not private, shared, loopback, link-local,
/// documentation, benchmark, multicast or reserved.
fn public(ip: Ipv4Addr) -> bool {
    !matches!(ip.octets(),
        [0 | 10 | 127, ..] | [100, 64..=127, ..] | [169, 254, ..] | [172, 16..=31, ..] | [192, 168, ..]
        | [192, 0, 0 | 2, _] | [198, 18 | 19, ..] | [198, 51, 100, _] | [203, 0, 113, _] | [224..=255, ..])
}

fn resolve(name: &CStr, port: u16) -> Vec<SocketAddrV4> {
    let mut seeds = Vec::new();
    unsafe {
        let mut hints: libc::addrinfo = std::mem::zeroed();
        hints.ai_family = libc::AF_INET;
        hints.ai_socktype = libc::SOCK_DGRAM;
        let mut found = std::ptr::null_mut();
        if libc::getaddrinfo(name.as_ptr().cast(), std::ptr::null(), &hints, &mut found) != 0 || found.is_null() { return seeds; }
        // The adapter admits 64 public seeds. Bound both work and storage per name.
        let mut current = found;
        for _ in 0..64 {
            let Some(entry) = current.as_ref() else { break };
            current = entry.ai_next;
            if entry.ai_family != libc::AF_INET || entry.ai_addr.is_null()
                || (entry.ai_addrlen as usize) < size_of::<libc::sockaddr_in>() { continue; }
            let ip = Ipv4Addr::from((*entry.ai_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr.to_ne_bytes());
            let addr = SocketAddrV4::new(ip, port);
            if public(ip) && !seeds.contains(&addr) { seeds.push(addr); }
        }
        libc::freeaddrinfo(found);
    }
    seeds
}

/// One NIFM sample for LAN discovery and the diagnostic. Never log its contents.
fn ip_config() -> Option<[Ipv4Addr; 5]> {
    let own = room_status::lan_address()?;
    let address = super::dashboard_asset::symbol(c"_ZN2nn4nifm22GetCurrentIpConfigInfoEP7in_addrS2_S2_S2_S2_")?;
    let read = unsafe { std::mem::transmute::<usize, unsafe extern "C" fn(*mut u32, *mut u32, *mut u32, *mut u32, *mut u32) -> u32>(address) };
    let mut words = [0u32; 5];
    let [ip, mask, gateway, first, second] = &mut words;
    if unsafe { read(ip, mask, gateway, first, second) } != 0 { return None; }
    if Ipv4Addr::from(words[0].to_ne_bytes()) != own { return None; }
    Some(words.map(|word| Ipv4Addr::from(word.to_ne_bytes())))
}

// Same-router pairs (SH1, Ruling 1034): negotiate the local endpoint report.
const LOCAL_ENDPOINT_REPORTS: bool = true;

fn local_interface() -> Option<[Ipv4Addr; 3]> {
    Some(*ip_config()?.first_chunk()?)
}

fn report_interface(socket: &BoundUdp) -> Option<(crate::p2p::local_pair::Interface, SocketAddrV4)> {
    let interface = crate::p2p::local_pair::Interface::new(local_interface)?;
    Some((interface, interface.endpoint(socket.bound_address().ok()?.port())?))
}

pub(super) fn local_report(seat: &mut Authenticated, socket: &BoundUdp) -> Option<(Option<Box<[u8]>>, Option<crate::p2p::local_pair::Interface>)> {
    if !seat.expects_local_endpoint_report() { return Some((None, None)); }
    let (interface, endpoint) = report_interface(socket)?;
    Some((Some(Box::new(seat.seal_local_endpoint(endpoint)?)), Some(interface)))
}

/// UTC seconds for the adapter's hourly salt: read from the system clock at most once a
/// second, carried on the monotonic clock in between. Worker only.
#[derive(Default)]
struct Utc(Option<(u64, u64)>);

impl Utc {
    fn at(&mut self, now: u64) -> Option<u64> {
        if let Some((seconds, read)) = self.0.filter(|(_, read)| now.saturating_sub(*read) < 1_000) {
            return Some(seconds + (now - read) / 1_000);
        }
        let mut time = skyline::nn::time::PosixTime::default();
        let seconds = (skyline::nn::time::StandardUserSystemClock::GetCurrentTime(&mut time) == 0)
            .then_some(time.time).filter(|seconds| *seconds != 0);
        self.0 = seconds.map(|seconds| (seconds, now));
        seconds
    }
}

fn entropy(out: &mut [u8]) -> io::Result<()> { crate::entropy::fill(out) }

/// The adapter's driver of a room whose creator hands it over.
struct Leaving<'a> {
    room: &'a mut SecureRendezvous,
    /// The wall clock, never ahead of the real one: the state's deadlines are measured by it.
    utc_ms: u64,
}

/// The signed Prepare (EDAE 11: the manifest, then the receipt) and the collector of its
/// Installed reports, boxed in this frame.
#[inline(never)]
fn prepared(manifest: &Manifest, plan: &PlannedHandover<'_>, receipt: &[u8; RETIREMENT_BYTES], installed: InstalledSurvivors) -> Option<Box<SignedPrepare>> {
    let mut body = vec![0; PREPARE_MESSAGE_BYTES];
    let preparation = Preparation::from_bytes(*receipt);
    manifest.encode(&preparation, &mut body)?;
    let reference = preparation.private_transfer_reference();
    let mut message = vec![0; crate::p2p::authority::MESSAGE_MAX];
    let n = Message::encode(PLANNED_PREPARE, &body, &mut message)?;
    message.truncate(n);
    let mut transfer = [0; 32];
    transfer.copy_from_slice(&receipt[32..64]);
    Some(Box::new(SignedPrepare { candidate: plan.candidate, transfer, message, installed: Box::new(installed), reference, preparation: *receipt }))
}

impl Chair for Leaving<'_> {
    fn freeze(&mut self, manifest: [u8; 32], now: u64) -> bool { self.room.freeze_planned(manifest, now) }

    fn cancel(&mut self, manifest: [u8; 32]) -> bool { self.room.cancel_planned(manifest) }

    fn roster(&mut self, control: &mut MemberControl, cohort: &AuthorityRoster, voter: &Voter, now: u64, out: &mut [u8]) -> Option<usize> {
        self.room.seal_planned_voter_roster(control, cohort, voter, now, out)
    }

    fn state(&mut self, control: &mut MemberControl, now: u64, out: &mut [u8]) -> Option<usize> {
        self.room.seal_live_migration(control, self.utc_ms, now, out)
    }

    fn hosts_eight(&self, roster: &Roster) -> u8 { self.room.hosts_eight_mask(roster) }

    fn reach_ask(&mut self, control: &mut MemberControl, collection: Collection, now: u64, out: &mut [u8]) -> Option<usize> {
        self.room.seal_handover_reachability(control, collection, now, out)
    }

    // Out of line: the manifest, the receipt and the collector are built here, never on
    // the room worker's frame; only the box comes back.
    #[inline(never)]
    fn prepare(&mut self, collection: Collection, cohorts: [&AuthorityRoster; 3], (roster, graph): (&Roster, Reachability), voter: &Voter, now: u64, cancel: &mut [u8; 32]) -> Option<Box<SignedPrepare>> {
        let manifest = self.room.seal_frozen_manifest(collection, cohorts, roster, graph, 0)?;
        let plan = manifest.plan(cohorts[1], cohorts[2])?;
        // The seal above already replaced the anchor, even if the deadline expires next.
        *cancel = plan.manifest;
        let receipt = *self.room.prepare_planned(&plan, voter, now)?.as_bytes();
        let installed = self.room.planned_survivors(&plan, voter, now)?;
        prepared(&manifest, &plan, &receipt, installed)
    }

    fn retire(&mut self, plan: &PlannedHandover<'_>, voter: &Voter, now: u64, installed: &dyn Installed) -> Option<[u8; RETIREMENT_BYTES]> {
        let installed = installed.as_any().downcast_ref::<InstalledSurvivors>()?;
        self.room.retire_planned_ready(plan, voter, now, installed).map(|retired| *retired.as_bytes())
    }

    fn relay_standby(&mut self, plan: &PlannedHandover<'_>, prepared: &SignedPrepare, now: u64) -> Option<eden_mainline_adapter::secure::relay::Standby> {
        self.room.plan_relay_standby(plan, &Preparation::from_bytes(prepared.preparation), now)
    }

    // Ruling 754's exception: the adapter freezes and retires a private transfer only in a
    // room by code with the private-voluntary policy and an unavailable certified majority.
    #[inline(never)]
    fn freeze_private(&mut self, voter: &Voter, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> Option<[u8; 16]> {
        let mut fill = |bytes: &mut [u8]| if entropy(bytes) { Ok(()) } else { Err(std::io::Error::other("entropy")) };
        self.room.freeze_private_transfer(voter, now, &mut fill)
    }

    fn retire_private(&mut self, plan: &PlannedHandover<'_>, voter: &Voter, now: u64, installed: &dyn Installed, votes: &[Ballot]) -> Option<[u8; RETIREMENT_BYTES]> {
        let installed = installed.as_any().downcast_ref::<InstalledSurvivors>()?;
        self.room.retire_private_transfer(plan, voter, now, installed, None, votes).map(|retired| *retired.as_bytes())
    }

    fn genesis(&self) -> Option<[u8; 16]> { self.room.certification_genesis_room() }

    fn enable_certification(&mut self, voter: &mut Voter, certified: AuthorityRoster) -> bool {
        self.room.enable_certification(voter, certified)
    }

    fn poll_certification(&mut self, voter: &mut Voter, now: u64) -> bool { self.room.poll_certification(voter, now) }

    // Out of line: the frame buffers are on the heap, never on the room worker's frame.
    #[inline(never)]
    fn send_certification(&mut self, control: &mut MemberControl, now: u64, submit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        let frame = crate::p2p::authority::MESSAGE_MAX + eden_mainline_adapter::secure::member_control::CONTROL_OVERHEAD;
        let (mut output, mut plain, mut scratch) = (vec![0; frame], vec![0; frame], vec![0; frame]);
        self.room.send_certification(control, None, now, &mut output, &mut plain, &mut scratch, |sealed| submit(sealed))
    }

    #[inline(never)]
    fn receive_certification(&mut self, control: &mut MemberControl, now: u64, frame: &[u8]) -> bool {
        let mut scratch = vec![0; crate::p2p::authority::MESSAGE_MAX + eden_mainline_adapter::secure::member_control::CONTROL_OVERHEAD];
        self.room.receive_certification(control, None, now, frame, &mut scratch)
    }

    fn current_certification(&self) -> Option<AuthorityRoster> { self.room.current_certification().and_then(crate::p2p::pairs::copy_of) }

    fn certified_predecessor(&self) -> Option<AuthorityRoster> { self.room.certified_predecessor().and_then(crate::p2p::pairs::copy_of) }

    fn release_for_certification(&mut self, seat: u64, control: &MemberControl, now: u64) -> Option<Departure> {
        let seat = SeatId::from_raw(seat)?;
        self.room.release_for_certification(seat, control, now).map(Departure::of)
    }

    #[inline(never)]
    fn send_departure(&mut self, control: &mut MemberControl, departure: &mut Departure, now: u64, submit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        let Some(vote) = departure.vote() else { return false };
        let frame = crate::p2p::authority::MESSAGE_MAX + eden_mainline_adapter::secure::member_control::CONTROL_OVERHEAD;
        let (mut output, mut plain, mut scratch) = (vec![0; frame], vec![0; frame], vec![0; frame]);
        self.room.send_certification(control, Some(vote), now, &mut output, &mut plain, &mut scratch, |sealed| submit(sealed))
    }

    #[inline(never)]
    fn receive_departure(&mut self, control: &mut MemberControl, departure: &Departure, now: u64, frame: &[u8]) -> bool {
        let Some(vote) = departure.get() else { return false };
        let mut scratch = vec![0; crate::p2p::authority::MESSAGE_MAX + eden_mainline_adapter::secure::member_control::CONTROL_OVERHEAD];
        self.room.receive_certification(control, Some(vote), now, frame, &mut scratch)
    }
}


// The adapter's own routing calls, behind the seam the host tests fake.
impl RoutingAdapter for SecureRendezvous {
    fn routing_start(&mut self, flags: RoutingStart, cache: &[u8], utc_seconds: u64) -> io::Result<()> {
        SecureRendezvous::routing_start(self, flags, cache, utc_seconds)
    }
    fn routing_export(&mut self, out: &mut [u8], utc_seconds: u64) -> io::Result<Option<usize>> {
        SecureRendezvous::routing_export(self, out, utc_seconds)
    }
}

/// The attempt's one routing snapshot, just before the adapter lets go of its table.
/// Worker only; the log line carries a class and a length.
#[inline(never)]
fn snapshot(routing: &mut Routing, cache: &mut Cache, room: &mut SecureRendezvous, utc: Option<u64>) {
    if let Some(line) = routing.release(cache, room, utc) { event(&line.to_string()); }
}

fn end_of(error: &io::Error) -> End {
    if error.kind() == io::ErrorKind::OutOfMemory { End::Memory } else { End::Stopped }
}

/// 0.3.2 admission (R1270 A): a carrying member's kept worker. The DHT work it does after the
/// join is this one function's: a tick, its marks and FULL decisions drained unread.
/// §4a: the join's rendezvous is shared with the seat's room path (`JoinRoom`), which keeps it
/// for the volunteer lane. Only the room worker locks it, never while it holds it already.
pub(super) struct KeptWorker { room: JoinShared }

/// The join's `SecureRendezvous`, kept after the handoff (§4a, binding: the same one, not a new one).
type JoinShared = Arc<std::sync::Mutex<Box<SecureRendezvous>>>;

/// One tick of the join's rendezvous; its marks and FULL decisions drained unread.
fn join_tick(room: &mut SecureRendezvous, utc: u64, now: u64) {
    let mut fill = entropy;
    let _ = room.tick(utc, now, &mut fill);
    while room.next_mark().is_some() {}
    while room.next_room_full().is_some() {}
}

impl crate::p2p::member_dht::Worker for KeptWorker {
    fn publishing(&self) -> bool { self.room.try_lock().is_ok_and(|room| room.admission_publishing()) }
    #[inline(never)]
    fn tick(&mut self, utc: u64, now: u64) {
        if let Ok(mut room) = self.room.try_lock() { join_tick(&mut room, utc, now); }
    }
    fn withdraw(&mut self) {
        // A withdrawal is never skipped: the lock is taken, poisoned or not.
        self.room.lock().unwrap_or_else(std::sync::PoisonError::into_inner).withdraw_admission_publications();
    }
}

/// §4a: the join's rendezvous as the seat's room path keeps it for the volunteer lane: ticked on
/// that lane's passes, fed by the room socket's gate (its queue, `DhtGate`).
pub(super) struct JoinRoom { room: JoinShared, gate: DhtGate, utc: Utc }

impl JoinRoom {
    /// Ruling 1407 (R1407b): the seat handle's gate, for the room socket's links to fill.
    pub(super) fn gate(&self) -> DhtGate { self.gate.clone() }
}

impl crate::p2p::tunnel::JoinWorker for JoinRoom {
    #[inline(never)]
    fn tick(&mut self, now: u64) {
        let Some(utc) = self.utc.at(now) else { return };
        if let Ok(mut room) = self.room.try_lock() { join_tick(&mut room, utc, now); }
    }
    fn offer(&mut self, from: SocketAddrV4, datagram: &[u8]) -> bool { self.gate.offer_resume(from, datagram) }
    fn with_room(&mut self, call: &mut dyn FnMut(&mut SecureRendezvous)) {
        if let Ok(mut room) = self.room.try_lock() { call(&mut room); }
    }
}

/// 0.3.2 volunteering: the core's code-free worker (`SecureRendezvous::new_volunteer`) on its
/// own socket, which only this worker reads; what is not an outside route's goes to its ingress.
pub(super) struct VolunteerEngine {
    room: Box<SecureRendezvous>,
    ingress: IngressQueue,
    utc: Utc,
    out: Box<[u8; eden_mainline_adapter::secure::ADMISSION_WIRE_MAX]>,
}

/// The volunteer's own socket, bound for one visit; every datagram in or out passes that
/// visit's check, as the room socket's do.
pub(super) struct VolunteerNet { socket: Arc<BoundUdp>, visit: NonZeroU64 }

/// The live code-free worker of a volunteer.
pub(super) type Volunteering = crate::p2p::volunteer::Live<VolunteerEngine, VolunteerNet>;

/// Open the code-free worker for `visit`: its own socket (any port), the core's DHT node on it
/// through an ingress queue, seeded from the routing cache as a room is. None when any step
/// fails (the runner counts it).
#[inline(never)]
pub(super) fn open_volunteer(visit: NonZeroU64, routing: &mut Routing) -> Option<Volunteering> {
    if !normal_io() || !local_scene::MODE.permits(Some(visit)) { return None; }
    let socket = Arc::new(BoundUdp::bind_socket(0).ok()?);
    // R1270 A trap: a default (never kept) gate, so the core's sends pass the visit check and
    // nothing is read through the shim: this worker reads the socket and fills the ingress.
    let (dht, ingress) = Rendezvous::with_ingress(Shim(socket.clone(), visit, None, DhtGate::default()), &[], false).ok()?;
    let mut utc = Utc::default();
    let now = now_ms();
    let seconds = utc.at(now)?;
    let mut fill = entropy;
    let mut room = SecureRendezvous::new_volunteer(dht, seconds, now, &mut fill).ok()?;
    let (_, line) = routing.start(Path::new(super::P2P_ROOT), &mut *room, seconds);
    if let Some(line) = line { event(&line.to_string()); }
    // The worker's own forwarder (outside a room), under an id of its own.
    let mut id = [0; MEMBER_ID];
    entropy(&mut id).ok()?;
    let engine = VolunteerEngine { room, ingress, utc, out: Box::new([0; eden_mainline_adapter::secure::ADMISSION_WIRE_MAX]) };
    let mut relay = eden_mainline_adapter::secure::relay::RelayForwarder::new(id);
    crate::p2p::peaks::forwarder(&mut relay);
    Some(crate::p2p::volunteer::Live::new(engine, VolunteerNet { socket, visit }, relay))
}

impl crate::p2p::volunteer::Engine for VolunteerEngine {
    fn service(&mut self, now: u64, activity: crate::p2p::volunteer::Activity) -> io::Result<()> {
        let crate::p2p::volunteer::Activity { opted_in, allow_new, reclaim, refresh } = activity;
        let mut fill = entropy;
        self.room.volunteer_service(now, eden_mainline_adapter::secure::VolunteerActivity { opted_in, allow_new, reclaim, refresh }, &mut fill)
    }

    fn forward(&mut self, relay: &mut eden_mainline_adapter::secure::relay::RelayForwarder, now: u64, from: SocketAddrV4, wire: &[u8], send: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> Option<usize> {
        self.room.volunteer_forward(relay, now, (from, wire), &mut self.out[..], |to, bytes| send(to, bytes))
    }

    fn ingest(&mut self, from: SocketAddrV4, wire: &[u8]) -> Ingress { self.ingress.ingest(from, wire) }

    fn seed(&mut self, seeds: &[SocketAddrV4]) -> io::Result<()> { self.room.seed(seeds) }

    #[inline(never)]
    fn tick(&mut self, now: u64) -> io::Result<()> {
        let utc = self.utc.at(now).ok_or(io::ErrorKind::NotConnected)?;
        let mut fill = entropy;
        let ticked = self.room.tick(utc, now, &mut fill);
        // A code-free worker keeps no timing row and no room: its marks are drained unread.
        while self.room.next_mark().is_some() {}
        while self.room.next_room_full().is_some() {}
        ticked
    }

    fn counts(&self) -> (u64, u64) { self.room.volunteer_counts() }
}

impl crate::p2p::volunteer::Net for VolunteerNet {
    fn read(&mut self, buffer: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        if !(normal_io() && local_scene::MODE.permits(Some(self.visit))) { return Err(io::ErrorKind::NotConnected.into()); }
        self.socket.read_unlogged(buffer)
    }

    fn write(&mut self, to: SocketAddrV4, bytes: &[u8]) -> bool {
        normal_io() && local_scene::MODE.permits(Some(self.visit)) && self.socket.write_unlogged(to, bytes).is_ok_and(|n| n == bytes.len())
    }
}

/// The volunteer's turn on the shared bootstrap resolver, the names in order from `next`: the
/// answer it got (a search's leftover answer, `next == 0`, is dropped) and the next index.
pub(super) fn volunteer_seed(resolver: &mut Resolver, next: usize, visit: NonZeroU64) -> (Option<Vec<SocketAddrV4>>, usize) {
    if next > SEEDS.len() { return (None, next); }
    let answer = match resolver.0.take() {
        Poll::Busy => return (None, next),
        Poll::Done(seeds) => (next != 0).then_some(seeds),
        Poll::Idle | Poll::Lost => None,
    };
    if let Some(&(name, port)) = SEEDS.get(next) { resolver.0.post((name, port, visit)); }
    (answer, next + 1)
}

/// A guest verified its host: the host's address and what proves this guest's seat to the
/// host's room.
pub(super) struct Connected {
    pub(super) peer: SocketAddrV4,
    pub(super) seat: Authenticated,
    /// 0.3.2 admission: the join went through a carrying member; `peer` is the carrier's
    /// proved tuple, and the room connection runs in this tunnel for its lifetime.
    pub(super) tunnel: Option<Box<crate::p2p::tunnel::GuestTunnel>>,
    /// 0.3.2 admission (R1270 A1): a direct guest whose control agreed member admission keeps
    /// its worker, idle until nominated, with the worker's queue.
    pub(super) kept: Option<(KeptWorker, DhtGate)>,
    /// §4a (binding): every guest keeps its join's rendezvous for the volunteer lane.
    pub(super) join: Option<JoinRoom>,
}

/// What the helper thread prepared for a host's admission.
pub(super) enum Prepared {
    /// The keys of the next code. With members in the room they are derived off the room
    /// worker, which has their datagrams to forward.
    Keys(HostDerived),
    /// The key workspace for admission to resume with, and the pause it answers.
    Space(u64, io::Result<Workspace>),
    /// A fresh invitation, after the host asked for one.
    Reopened(HostDerived),
}

/// The worker's one helper for a host's admission, kept for good. A result that belongs to
/// an earlier room is dropped: only the attempt that started a job takes its answer, and the
/// adapter checks the answer against the room and the admission revision it was made for.
pub(super) type Keys = Runner<Prepared>;

/// Datagrams on a room by code's socket that were neither discovery's nor from an address
/// that proved the code, since the count was last logged. Room worker only.
pub(super) static PASSED_OVER: AtomicU32 = AtomicU32::new(0);
/// DHT datagrams a host's room socket has read. Room worker only.
static DHT_HEARD: AtomicU64 = AtomicU64::new(0);

const KEYS_THREAD: &str = "ssc-p2p-keys";
/// The room worker derives keys on a stack of this size.
const KEYS_STACK: usize = 128 * 1024;

pub(super) enum Outcome { Reporting, Running, Connected(Box<Connected>), Failed(End) }

/// The old transport is the only socket reader until it drains. Keep the
/// worker free for native requests, scene changes and the normal close path.
struct Parting {
    client: super::Client<super::Udp>,
    until: u64,
    elapsed: u64,
}

/// Ruling 1250 Goal A: where a frame of the creator's own links goes.
enum OwnTo { Member([u8; MEMBER_ID]), Datagram(SocketAddrV4), Room }

impl OwnTo {
    fn of(path: LinkPath<'_>) -> Option<Self> {
        match path {
            LinkPath::Hub(member) => Some(Self::Member(*member)),
            LinkPath::Direct(to) | LinkPath::Via(to) => Some(Self::Datagram(to)),
            LinkPath::Room => Some(Self::Room),
            LinkPath::Host => None,
        }
    }
}

pub(super) struct Attempt {
    parting: Option<Box<Parting>>,
    eligible_since: Option<u64>,
    visit: NonZeroU64,
    socket: Arc<BoundUdp>,
    host: bool,
    /// A guest's typed code until the worker opens the room; a host draws its own there.
    typed: Option<Code>,
    /// The same, kept until the join ends for a second try on a new port, and the tries so far.
    again: Option<Code>,
    tries: u8,
    /// This socket takes a hop limit, so the host speaks first (`p2p::ports`).
    short: bool,
    lan: Option<LanConfig>,
    /// The guest broadcast to observe, only for the automatic LAN Online profile.
    watch: Option<Ipv4Addr>,
    look: crate::p2p::lan_look::LanLook,
    port: &'static str,
    /// Built on the first worker pass, never in `start`: the keys and the 4 MiB workspace.
    room: Option<Box<SecureRendezvous>>,
    accepted: u64,
    utc: Utc,
    next_seed: usize,
    seeded: bool,
    /// Every seed name has been resolved.
    exhausted: bool,
    view: View,
    screen: Option<Shown>,
    phase: Option<State>,
    marks: Marks,
    /// This attempt's use of the routing cache, decided after the room opens.
    cache: Cache,
    /// The DHT demonstrably worked for this attempt (a token, an acknowledgement or a
    /// peer record was seen). Sticky.
    worked: bool,
    /// A host answered this guest's Hello with its Challenge. Sticky.
    answered: bool,
    /// A host's ingress queue, from the moment the room is built.
    ingress: Option<IngressQueue>,
    /// The room transport has been given its gate.
    gated: bool,
    /// The seats the adapter holds for guests that proved the code, with their addresses.
    held: [Option<(SeatId, SocketAddrV4)>; MAX],
    /// The admission revision of the pause in force.
    paused: Option<u64>,
    /// When a code screen came back during that pause.
    returned: Option<u64>,
    /// No resume is tried before this time.
    retry_at: u64,
    /// This attempt has a job out on the helper.
    job: bool,
    /// Admission expired or closed while guests hold seats: the room goes on without a code.
    closed: bool,
    /// What a host tells its guests about each other.
    hub: Hub,
    /// The search ended on an error. Under a host with guests the attempt stays for their
    /// seats and for `hub`, and is not serviced again.
    stopped: bool,
    /// The creator hands this room over: where that is, as last logged. From its start
    /// the room takes nobody new and admission is not resumed.
    leaving: Option<Handover>,
    /// This host's own address in the room.
    own: Ipv4Addr,
    /// Capacity from the original room, including an Eden creator's larger room.
    capacity: crate::model::RoomSeats,
    /// What a hand-over put in this host's status line.
    showing: Showing,
    /// When this creator's hand-over began.
    began: u64,
    /// The creator left its native room and its leaving waits on the hand-over.
    exit: bool,
    /// Ruling 1250 Goal A: frames of the creator's own links that a room server hook made,
    /// sent by the room server right after its turn on the same pass.
    own_out: Vec<(OwnTo, Box<[u8]>)>,
    /// 0.3.2 admission: the room connections of guests that joined through a carrying member,
    /// shared with the room socket's gate, and the observed address each carrier reported.
    carried: crate::p2p::carried::CarriedSeats,
    /// Ruling 1285 D: the lost-result counts last logged.
    lost: [u32; 5],
    /// R1265 D: the creator's tunnel counts last logged.
    tunnel_logged: crate::p2p::carried::TunnelCounts,
    /// 0.3.2 outside admission: refresh calls the core failed.
    outside_errors: u32,
    /// 0.3.2 admission: a guest's worker queue, kept after its join with member admission.
    dht: DhtGate,
    /// The coordinator's permit to admit, from the frame hook's positive observations.
    permit: crate::p2p::admission::Permit<super::dashboard::Scene>,
    /// What the adapter was last told of that permit (its own starting value is true).
    eligible: bool,
    /// A guest held a seat in this room at some point: when it empties after its code
    /// expired, away from the lobby, the room stays and renews when its host is back.
    hosted: bool,
    /// Whether a new player can find this host's room now: its line shows the code only then.
    findable: Findable,
}

pub(super) fn allow_broadcast(socket: &BoundUdp) -> bool {
    let on: i32 = 1;
    unsafe { libc::setsockopt(socket.fd(), libc::SOL_SOCKET, libc::SO_BROADCAST, (&on as *const i32).cast(), size_of::<i32>() as _) == 0 }
}

/// Room worker only.
static UNUSED: ports::Unused = ports::Unused::new();

/// The room is over, on the room worker: the joiners it missed that have no line yet, or a guest's port.
impl Drop for Attempt {
    fn drop(&mut self) {
        if self.host { missed(|missed| missed.end(now_ms(), &mut |line| event(line))); }
        else { UNUSED.ended(self.socket.2.load(Relaxed), self.tries, self.view.peer_seen); }
    }
}

/// The LAN whose address goes into the room's masked records, and which the room socket may
/// broadcast on where `ports::LAN_SEARCH` says so.
fn lan_of(socket: &BoundUdp, host: bool) -> (Option<LanConfig>, Option<Ipv4Addr>) {
    let broadcast = allow_broadcast(socket);
    let Some(config) = ip_config().filter(|_| broadcast) else { return (None, None) };
    let lan = LanConfig::new(config[0], config[1]).map(|lan| if ports::LAN_SEARCH { lan } else { lan.without_broadcast() });
    if host && lan.is_some() { missed(|missed| missed.lan(config[0], config[1])); }
    (lan, crate::p2p::lan_online::watched(config))
}

/// The room socket: a port the system picks, or the role's old LAN port, any port serving the
/// rest when that one is taken.
fn room_socket(side: Side) -> std::io::Result<(BoundUdp, &'static str)> {
    if ports::LAN_SEARCH {
        if let Ok(socket) = BoundUdp::bind_socket(preferred_lan_port(side)) { return Ok((socket, "lan")); }
    }
    let port = if matches!(side, Side::Guest) { UNUSED.take() } else { 0 };
    if port != 0 { if let Ok(socket) = BoundUdp::bind_socket(port) { return Ok((socket, "same")); } }
    BoundUdp::bind_socket(0).map(|socket| (socket, "os"))
}

/// The counts as the tail of a log line.
pub(super) struct Tail(pub(super) Tally);

impl std::fmt::Display for Tail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "acks={} published={} held={} peer_seen={} peer_sym_seen={} legacy={}", self.0.acks, self.0.published, self.0.held,
            u8::from(self.0.peer_seen), u8::from(self.0.peer_sym_seen), self.0.legacy)
    }
}

impl Attempt {
    /// Bind the room socket and note the LAN; nothing else. The keys, the DHT node and the
    /// handshake state are built by `service` on this worker, outside this frame.
    pub(super) fn start(host: bool, code: Option<Code>, visit: NonZeroU64) -> Result<Box<Self>, End> {
        let accepted = now_ms();
        crate::p2p::lan_online::begin();
        P2P.begin(host, accepted);
        let fail = |end: End| { P2P.ended(end); end };
        if !normal_io() || !local_scene::MODE.permits(Some(visit)) || (!host && crate::p2p::cancel::CANCEL.requested()) { return Err(fail(End::Cancelled)); }
        let side = if host { Side::Host } else { Side::Guest };
        let (socket, port) = room_socket(side).map_err(|_| fail(End::Socket))?;
        let (lan, watch) = lan_of(&socket, host);
        // Eden's LAN Online is told apart by the error of one broadcast, sent only on the network
        // that this setting makes: without the old search nothing else sends one.
        if let Some(to) = watch.filter(|_| !ports::LAN_SEARCH) {
            let error = socket.write_unlogged(SocketAddrV4::new(to, preferred_lan_port(Side::Host)), &[0]).err();
            if error.is_some_and(|error| crate::p2p::lan_online::signature(watch, to, error.raw_os_error())) { crate::p2p::lan_online::seen(visit); }
        }
        // For this console's draws only: see `entropy::bound`.
        crate::entropy::bound(socket.bound_address().map_or(0, |bound| bound.port()));
        Ok(Box::new(Self {
            visit, socket: Arc::new(socket), host, typed: code, again: code, tries: 1, short: false, lan, watch, look: Default::default(), port, room: None,
            accepted, utc: Utc::default(), next_seed: 0, seeded: false, exhausted: false,
            view: View::new(), screen: Some(Shown::Refreshing), phase: None, marks: Marks::default(), cache: Cache::Off, worked: false, answered: false,
            ingress: None, gated: false, parting: None, eligible_since: None, held: [None; MAX], paused: None, returned: None, retry_at: 0, job: false, closed: false, hub: Hub::new(), stopped: false, leaving: None,
            own: crate::server::HOST_IP.into(), capacity: crate::model::RoomSeats::BY_CODE, showing: Showing::default(), began: 0, exit: false, own_out: Vec::new(), carried: crate::p2p::carried::CarriedSeats::default(), lost: [0; 5], tunnel_logged: Default::default(), outside_errors: 0, dht: DhtGate::default(),
            permit: Default::default(), eligible: true, hosted: false, findable: Findable::default(),
        }))
    }

    /// A room by code that its creator handed over to this console, a guest of it until
    /// now, on the room socket it has and under the room address `own` it had. The
    /// adapter restores the room's host with a seat for each member that stayed, at the
    /// address that member proved; each returns over its kept channel. The caller keeps
    /// this guest's links and its connection to the creator alive until this returned:
    /// the adapter restores from them. An error leaves everything as it was.
    #[inline(never)]
    pub(super) fn taken(socket: Arc<BoundUdp>, visit: NonZeroU64, taking: Box<Taking>, own: Ipv4Addr) -> Result<Box<Self>, &'static str> {
        let Taking { successor, proof, member, manifest, chair } = *taking;
        let now = now_ms();
        if !normal_io() || !local_scene::MODE.permits(Some(visit)) { return Err("visit"); }
        let (lan, _) = lan_of(&socket, true);
        let mut utc = Utc::default();
        // Without the wall clock the room's code is not carried over; the room is.
        let utc_ms = utc.at(now).map_or(0, |seconds| seconds.saturating_mul(1_000));
        let (dht, ingress) = Rendezvous::with_ingress(Shim(socket.clone(), visit, None, DhtGate::default()), &[], lan.is_some()).map_err(|_| "socket")?;
        let mut fill = entropy;
        let RestoredHost { driver: mut room, seats } = SecureRendezvous::new_successor(dht, *successor, lan, (now, utc_ms), &mut fill).map_err(|_| "restore")?;
        room.enable_room_routing();
        let capacity = room.occupancy(now).and_then(|s| crate::model::RoomSeats::new(s.capacity)).ok_or("capacity")?;
        let capacity = crate::p2p::handover::taken_seats(capacity, seats.iter().flatten().count());
        let (mut hub, mut held) = (Hub::taken(member, proof, chair, now), [None; MAX]);
        let mut installed = Vec::with_capacity(MAX);
        for (slot, seat) in held.iter_mut().zip(seats.into_iter().flatten()) {
            let (id, route) = (seat.seat, seat.route);
            hub.kept(id.get(), route.endpoint, route.member.virtual_ip, route.control).ok_or("seat")?;
            installed.push(id);
            *slot = Some((id, route.endpoint));
        }
        // The planned transfer is activated once, unarmed, with exactly the returning seats
        // installed: from here the room admits under no lease, and only after a fresh
        // positive observation of this console's own waiting visit (the stage 1 permit).
        let activate_at = now_ms();
        if !normal_io() || !local_scene::MODE.permits(Some(visit)) {
            room.set_waiting_eligible(false, activate_at);
            return Err("visit");
        }
        if !room.activate_planned(manifest, &installed, activate_at) { return Err("activate"); }
        hub.activated();
        let (permit, eligible) = crate::p2p::admission::Permit::after_activation(Scene::now());
        // The exact cohort the members that stayed certified goes on being certified.
        let certified = hub.certify_successor(&mut Leaving { room: &mut *room, utc_ms });
        event(&format!("p2p certification start=successor enabled={}", u8::from(certified)));
        let paused = None;
        ingress.clear();
        let mut showing = Showing::default();
        showing.set(Notice::Hosting, now);
        Ok(Box::new(Self {
            visit, socket, host: true, typed: None, again: None, tries: 1, short: false, lan, watch: None, look: Default::default(), port: "kept", room: Some(room),
            accepted: now, utc, next_seed: 0, seeded: false, exhausted: false,
            view: View::new(), screen: Some(Shown::Refreshing), phase: None, marks: Marks::since(now, now), cache: Cache::Off, worked: false, answered: false,
            ingress: Some(ingress), gated: false, parting: None, eligible_since: None, held, paused, returned: None, retry_at: 0, job: false, closed: false, hub, stopped: false, leaving: None,
            own, capacity, showing, began: 0, exit: false, own_out: Vec::new(), carried: crate::p2p::carried::CarriedSeats::default(), lost: [0; 5], tunnel_logged: Default::default(), outside_errors: 0, dht: DhtGate::default(),
            permit, eligible, hosted: true, findable: Findable::default(),
        }))
    }

    /// The room's seats: four, also in a room taken over from a larger one (`taken_seats`).
    pub(super) fn capacity(&self) -> crate::model::RoomSeats { self.capacity }

    #[inline(never)]
    pub(super) fn report(&mut self, mut client: super::Client<super::Udp>, elapsed: u64) {
        let told = client.part();
        if let Some(links) = client.links.as_mut() { self.hub.invite(links.invited(), now_ms()); }
        if told {
            self.parting = Some(Box::new(Parting { client, until: now_ms() + 1_000, elapsed }));
        } else {
            event(&format!("p2p succession role=host told=0 ms={elapsed}"));
        }
    }

    fn drain_report(&mut self) {
        let Some(old) = self.parting.as_mut() else { return };
        let told = if now_ms() < old.until {
            old.client.socket_mut().5.refill();
            let Some(done) = old.client.parted() else { return };
            done
        } else { false };
        event(&format!("p2p succession role=host told={} ms={}", u8::from(told), old.elapsed));
        self.parting = None;
    }

    pub(super) fn frozen(&self) -> bool { self.hub.restored() || self.leaving.is_some() }

    pub(super) fn kept(&self) -> impl Iterator<Item = (u64, Ipv4Addr)> + '_ {
        self.held.iter().flatten().filter_map(|(seat, _)| Some((seat.get(), self.hub.keeps(seat.get())?.1)))
    }

    pub(super) fn visit(&self) -> NonZeroU64 { self.visit }
    /// The room socket, to hand to the room transport.
    pub(super) fn socket(&self) -> Arc<BoundUdp> { self.socket.clone() }

    /// Ruling 1333 C: the carried seats' queues, whose windows the room server asks before a room
    /// packet goes to a carried seat.
    pub(super) fn carried_queues(&self) -> crate::p2p::carried::Carried { self.carried.queues.clone() }
    /// For the host's screen only: the code of the adapter's last snapshot with its seconds
    /// left, or the refreshing state while an eligible lobby awaits a new code.
    pub(super) fn on_screen(&self) -> Option<Shown> {
        self.screen.filter(|_| self.eligible && !self.frozen() && !self.stopped)
    }

    /// Right after the worker stored the status line the game's frame draws from
    /// `on_screen()`: SSC's `p2p code_shown` mark when that line carries a new code.
    pub(super) fn line_stored(&mut self) {
        let Some(screen) = self.on_screen().filter(|_| self.host) else { return };
        if let Some(line) = self.marks.shown(screen, now_ms().saturating_sub(self.accepted)) { event(&line); }
    }

    /// Once, when a host's room is built: the gate its room transport reads the socket through.
    pub(super) fn hub(&mut self) -> Option<Gate> {
        if self.gated || self.parting.is_some() { return None; }
        let ingress = self.ingress.clone()?;
        self.gated = true;
        Some(Gate::Hub { members: Box::default(), ingress, paused: false, voters: Vec::new(), relay: None, own: None, carried: Some(self.carried.queues.clone()) })
    }

    /// The addresses of the guests that hold a seat.
    pub(super) fn held(&self) -> impl Iterator<Item = SocketAddrV4> + '_ {
        self.held.iter().flatten().map(|(_, peer)| *peer)
    }

    /// Whether a guest at `peer` holds a seat.
    pub(super) fn holds(&self, peer: SocketAddrV4) -> bool { self.held().any(|held| held == peer) }

    /// Guests hold seats in this host's room.
    pub(super) fn occupied(&self) -> bool { self.host && (self.hub.restored() || self.held.iter().any(Option::is_some)) }

    /// Admission is paused.
    pub(super) fn paused(&self) -> bool { self.paused.is_some() || self.frozen() }

    /// The search ended on an error and is not serviced again.
    pub(super) fn stopped(&self) -> bool { self.stopped }

    /// After the room server's turn: when the members of a hosted room changed, each is
    /// told who is in the room and at which room address, and every two guests that have
    /// no link yet are introduced. `send` queues one message for one member on the
    /// reliable room channel, and sends away a member it cannot queue for or is given no
    /// message for.
    /// Ruling 1007 4: the room transport's round trip to each seated member, for the relay pass.
    pub(super) fn round_trips(&mut self, rtt: &mut dyn FnMut(SocketAddrV4, bool) -> eden_mainline_adapter::secure::relay::RelayLegSample) { self.hub.round_trips(rtt); }

    /// Ruling 1250 Goal A: the queue the room socket's gate fills for the creator's links.
    pub(super) fn own_inbox(&self) -> Option<Inbox> { self.hub.own_inbox() }

    /// 0.3.2 admission: the carried seats' queue the room socket's gate and ENet share.
    pub(super) fn carried(&self) -> crate::p2p::carried::Carried { self.carried.queues.clone() }

    /// 0.3.2 admission, the creator's turn: a nomination for each carrier when one is due (its
    /// whole ordered enqueue reserved first), each carrier's revocations and closes, the carried
    /// joins the core committed to a seat, and the carried seats' datagrams both ways.
    pub(super) fn admission_turn(&mut self, server: &mut crate::server::Server<super::Udp>) {
        let now = now_ms();
        // Ruling 1285 E: without wall-clock time only nominations wait; carried seats go on.
        let utc = self.utc.at(now);
        let Self { room, hub, carried, held, socket, visit, tunnel_logged, lost, outside_errors, .. } = self;
        let Some(room) = room.as_deref_mut() else { return };
        let budget = server.budget.clone();
        // Ruling 1295 B: every capable carrier is asked on every pass (`Hub::admission_pass`).
        let carriers = hub.admission_pass(room, (utc, now), &|len| budget.fits(len), &mut |member, message| server.send_member(member, Some(message)));
        // 0.3.2 outside admission (Ruling 1289 C3): the existing refresh opportunity on every
        // pass, as Eden's hub gives it; the core spaces the standby ticket's renewals itself.
        // This room does not volunteer (`opted_in` false). A failed call is counted.
        let mut fill = entropy;
        let refresh = eden_mainline_adapter::secure::VolunteerActivity { opted_in: false, allow_new: false, reclaim: false, refresh: true };
        if room.volunteer_service(now, refresh, &mut fill).is_err() {
            *outside_errors = outside_errors.saturating_add(1);
            event(&format!("p2p outside service_error={outside_errors}"));
        }
        // 0.3.2 outside admission: a guest that joined through an outside volunteer, committed
        // to a seat by the core, takes its place as a carried seat does (the held place first).
        while let Some(attachment) = room.next_outside_attachment(now) {
            let slot = held.iter().position(Option::is_none);
            // No held place or no local address: the core is told, as on the direct path.
            let (Some(slot), Some(local)) = (slot, carried.attach(attachment.seat.get(), attachment.observed, slot.is_some(), true)) else { room.release(attachment.seat); continue };
            held[slot] = Some((attachment.seat, local));
            missed(|missed| missed.seated(now));
        }
        // Ruling 1284: a room with no carrier and no carried seat makes the calls of 0.3.1 and
        // the one outside attachment poll above, and no others. A carried seat comes only
        // through a carrier or a volunteer and has a hint entry from its attachment to its release.
        // §12 (R2): a direct seat whose path moved has datagrams in the queues too.
        let active = carried.active(carriers);
        if !active && !carried.queues.pending() { return; }
        while active {
            let Some(attachment) = room.next_carried_attachment(now) else { break };
            // The held place first: a carried address taken for a seat that then finds no
            // place would stay taken.
            let slot = held.iter().position(Option::is_none);
            // No held place or no local address: the core is told, as on the direct path.
            let (Some(slot), Some(local)) = (slot, carried.attach(attachment.seat.get(), attachment.observed, slot.is_some(), false)) else { room.release(attachment.seat); continue };
            held[slot] = Some((attachment.seat, local));
            missed(|missed| missed.seated(now));
        }
        let (socket, visit) = (socket.clone(), *visit);
        carried.queues.pump(room, now, &mut |to, wire| normal_io() && local_scene::MODE.permits(Some(visit)) && socket.write_unlogged(to, wire).is_ok_and(|n| n == wire.len()));
        if let Some(line) = carried.queues.counts().and_then(|counts| counts.line("creator", tunnel_logged)) { event(&line); }
        if let Some(line) = crate::p2p::carried::LOST.line(lost) { event(&line); }
    }

    /// One frame of the creator's own links, sent at once: a pair message to a member on the
    /// room connection, a datagram on the room socket, or a room packet the server routes.
    fn own_send(server: &mut crate::server::Server<super::Udp>, socket: &BoundUdp, visit: NonZeroU64, creator: &[u8; MEMBER_ID], to: OwnTo, frame: &[u8]) -> bool {
        match to {
            OwnTo::Member(member) => server.send_pair(creator, &member, frame),
            OwnTo::Datagram(at) => normal_io() && local_scene::MODE.permits(Some(visit)) && socket.write_unlogged(at, frame).is_ok_and(|n| n == frame.len()),
            OwnTo::Room => server.send_room(frame),
        }
    }

    /// The creator's game sends `wire`, in the send batch itself: through the creator's own
    /// links, or None for the room server as today. No extra worker turn.
    pub(super) fn own_route(&mut self, server: &mut crate::server::Server<super::Udp>, wire: &[u8]) -> Option<bool> {
        let creator = self.hub.creator_id()?;
        let (socket, visit, budget) = (self.socket.clone(), self.visit, server.budget.clone());
        self.hub.own_route(wire, now_ms(), &|count, len| budget.half_holds(count, len), &mut |path, frame| {
            OwnTo::of(path).is_some_and(|to| Self::own_send(server, &socket, visit, &creator, to, frame))
        })
    }

    /// After the room server's turn, on every pass: what its hooks made for the creator's links.
    pub(super) fn own_flush(&mut self, server: &mut crate::server::Server<super::Udp>) {
        if self.own_out.is_empty() { return; }
        let Some(creator) = self.hub.creator_id() else { self.own_out.clear(); return };
        let socket = self.socket.clone();
        for (to, frame) in self.own_out.drain(..) { Self::own_send(server, &socket, self.visit, &creator, to, &frame); }
    }

    /// The creator links' turn and recovery, after the room's own turn.
    pub(super) fn own_turn(&mut self, server: &mut crate::server::Server<super::Udp>) {
        while let Some(note) = self.hub.take_route_note() { route_line(note); }
        let Some(creator) = self.hub.creator_id() else { return };
        let (socket, visit, now) = (self.socket.clone(), self.visit, now_ms());
        let mut send = |path: LinkPath<'_>, frame: &[u8]| OwnTo::of(path).is_some_and(|to| Self::own_send(server, &socket, visit, &creator, to, frame));
        self.hub.own_tick(now, &mut |bytes| entropy(bytes).is_ok(), &mut send);
        self.hub.own_recover(now, &mut |bytes| entropy(bytes).is_ok(), &mut send);
    }

    pub(super) fn announce(&mut self, budget: &crate::reliable::Budget, send: &mut dyn FnMut(&[u8; MEMBER_ID], Option<&[u8]>) -> bool) {
        // A room that was handed over to this host: a member that stayed and did not come
        // back within its twenty seconds has no seat any more.
        let (now, mut gone) = (now_ms(), 0);
        while let Some(seat) = self.hub.absent(now) {
            <Self as crate::server::Seats<SocketAddrV4>>::release(self, seat);
            gone += 1;
        }
        if gone != 0 { event(&format!("p2p succession released={gone}")); }
        let generation = self.room.as_ref().and_then(|room| room.roster_generation());
        // 0.3.2 step 4: while a member joined through a carrier, the worker marks it for each
        // route decision, on the worker's own clock; otherwise the pool's own selector.
        let done = match self.room.as_deref_mut().filter(|_| self.hub.carried_members()) {
            Some(worker) => {
                let mut routes = crate::p2p::participant::allocate::WorkerRoutes { worker, worker_now: now };
                self.hub.announce_routed(budget, (generation, self.own), &mut routes, &mut |bytes| entropy(bytes).is_ok(), send)
            }
            None => self.hub.announce(budget, generation, self.own, &mut |bytes| entropy(bytes).is_ok(), send),
        };
        // Ruling 1250 Goal A: after the guests' introductions, the creator's own.
        self.hub.own_introductions(now, self.own, &mut |bytes| entropy(bytes).is_ok(), send);
        if done != Announced::default() {
            event(&format!("p2p roster members={} introduced={} unsent={}", done.rosters, done.introductions, done.failed));
        }
        // Ruling 1011 C3: a pair the round-trip bound left on this host's path, by its sums.
        if let Some((rejected, selected)) = self.hub.hub_rtt_kept() {
            event(&format!("p2p relay hub_rtt rejected_sum_ms={rejected} selected_sum_ms={selected}"));
        }
    }

    /// The creator begins to hand its room over to the members that stay. False when the
    /// room cannot be handed over and goes on as it was: no room, a search that ended, a
    /// member without its key or its roster. From a true answer the room takes nobody new;
    /// `transfer` runs it on every pass after the room server's turn. `send` as for
    /// `announce`.
    ///
    #[inline(never)]
    fn hand_over(&mut self, send: &mut dyn FnMut(&[u8; MEMBER_ID], Option<&[u8]>) -> bool) -> bool {
        if !crate::p2p::handover::CREATOR_HANDS_OVER || !self.host || self.stopped || self.leaving.is_some() || self.hub.taken_over() { return false; }
        let now = now_ms();
        let utc_ms = self.utc.at(now).map_or(0, |seconds| seconds.saturating_mul(1_000));
        let Some(room) = self.room.as_mut() else { return false };
        let generation = room.roster_generation();
        let began = self.hub.hand_over(generation, now, &mut |bytes| entropy(bytes).is_ok(), &mut Leaving { room: &mut **room, utc_ms }, send);
        if began {
            // No new player from here, and none whose join is under way. The freeze takes the
            // permit too: no observation from before it grants again.
            self.permit.revoke(Scene::now());
            self.eligible = false;
            crate::p2p::transfer_policy::after_freeze(room, self.hub.private_transfer(), now, &mut self.paused);
            if let Some(ingress) = &self.ingress { ingress.clear(); }
            self.leaving = Some(Handover::Running);
            self.began = now;
            self.showing.set(Notice::Running, now);
        }
        // A declined attempt says why; a lost majority of the certified electorate is
        // counted (Ruling 738 item 2).
        let declined = match self.hub.declined() {
            (Some(reason), lost) if !began => format!(" declined={reason} majority_lost={lost}"),
            _ => String::new(),
        };
        // A private transfer by the live coordinator says so (Ruling 754's exception).
        let path = if began && self.hub.private_transfer() { " path=private" } else { "" };
        event(&format!("p2p handover begun={} members={}{declined}{path}", u8::from(began), self.held.iter().flatten().count()));
        began
    }

    /// The creator held the control in the native waiting room with a guest in the room.
    /// A room that is being handed over, was handed over or was taken over does nothing
    /// with it. A room that cannot be handed over right now says so for a moment.
    pub(super) fn requested(&mut self, has_guest: bool) -> bool {
        // A press is taken and dropped: only leaving starts a hand-over.
        let eligible = crate::p2p::handover::HOLD_HANDS_OVER && has_guest && !self.frozen();
        crate::game_integration::smash::handover_input::HOLD.request(eligible, &mut self.eligible_since, now_ms())
    }

    pub(super) fn ask(&mut self, send: &mut dyn FnMut(&[u8; MEMBER_ID], Option<&[u8]>) -> bool) {
        if self.leaving.is_some() || self.hub.restored() { return; }
        if !self.begin("hold", send) { self.showing.set(Notice::NotReady, now_ms()); }
    }

    /// A hand-over begins, and the log says what asked for it.
    fn begin(&mut self, trigger: &'static str, send: &mut dyn FnMut(&[u8; MEMBER_ID], Option<&[u8]>) -> bool) -> bool {
        let began = self.hand_over(send);
        if began { event(&format!("p2p handover trigger={trigger}")); }
        began
    }

    /// Whether leaving now begins a hand-over: this console created the room, `guests` are in
    /// it, and none began yet.
    pub(super) fn hands_over(&self, guests: bool) -> bool { guests && self.host && !self.stopped && self.leaving.is_none() && !self.hub.taken_over() }

    /// Once per pass of the creator's room, after the room server's turn. `left`: the
    /// creator left its native room and is at the Rooms List, or Local Wireless altogether,
    /// where its room by code ended until now; `guests`: somebody else is in the room. With
    /// a guest inside the room is handed over instead, as by the hold, and the creator's
    /// leaving waits for the end of that: None. Some when the room ends on this console now, with what the
    /// hand-over came to: empty when there was none to wait for, `not_ready` when none
    /// could begin. A second exit meanwhile is the same leaving.
    #[inline(never)]
    pub(super) fn exit(&mut self, left: bool, guests: bool, send: &mut dyn FnMut(&[u8; MEMBER_ID], Option<&[u8]>) -> bool) -> Option<&'static str> {
        use crate::p2p::handover::{exit, Exit};
        match exit(left, self.hands_over(guests), self.exit, self.leaving, self.began, now_ms()) {
            Exit::Stay => None,
            Exit::Begin if self.leaving.is_some() => {
                // The hold began it: one hand-over, and its time is not started again.
                event("p2p handover trigger=native_exit running=1");
                self.exit = true;
                None
            }
            Exit::Begin => {
                self.exit = self.begin("native_exit", send);
                (!self.exit).then_some("not_ready")
            }
            Exit::Leave(why) => { self.exit = false; Some(why) }
        }
    }

    /// The creator's leaving waits on its hand-over.
    pub(super) fn waiting(&self) -> bool { self.exit }

    /// This creator's hand-over, if one began, and when.
    pub(super) fn handing(&self) -> (Option<Handover>, u64) { (self.leaving, self.began) }

    /// What a creator that left keeps in its line of a hand-over that its leaving waited on.
    pub(super) fn ended(&self) -> Option<Notice> {
        self.leaving.map(|at| if at == Handover::Done { Notice::Done } else { Notice::Failed })
    }

    /// The status line of this host's room, which holds `room`.
    pub(super) fn status(&mut self, room: crate::model::Occupancy) -> room_status::Status {
        match self.showing.at(now_ms()) {
            Some(notice) => room_status::Status::Handover(Some(notice), room, true),
            None if self.frozen() => room_status::Status::Handover(None, room, true),
            None => room_status::Status::ByCode(self.on_screen().filter(|_| room.members < room.capacity), room, true),
        }
    }

    /// One pass of the creator's hand-over, after the room server's turn. None while there
    /// is none. `Done`: a member that stays has the room and this creator's part is over.
    /// `Failed`: no timely report. Show the kept text only on positive failure.
    /// A creator whose exit waited on the hand-over ends the room.
    #[inline(never)]
    pub(super) fn transfer(&mut self, server: &mut crate::server::Server<super::Udp>) -> Option<Handover> {
        let last = self.leaving?;
        let now = now_ms();
        let room = self.room.as_mut()?;
        // Without the wall clock no state can be sealed: the hand-over runs into its end.
        let utc_ms = self.utc.at(now).map_or(0, |seconds| seconds.saturating_mul(1_000));
        // The creator's visit ended before it retired: the attempt is cancelled with the
        // current digest and the room serves on (after retirement this changes nothing).
        let private = self.hub.private_transfer();
        if !local_scene::MODE.permits(Some(self.visit)) {
            if private && self.hub.retirement().is_none() { room.set_waiting_eligible(false, now); }
            self.hub.abandon();
        }
        // Share the live charge so Abort sees any frames this same pass queued.
        let budget = server.budget.clone();
        let at = self.hub.transfer(now, &mut Leaving { room: &mut **room, utc_ms }, &budget,
            &mut |bytes| entropy(bytes).is_ok(), &mut |member, message| server.send_member(member, message))?;
        // A missing report alone leaves just the occupancy line. A candidate
        // may still tell this connection that it stayed after our clock ran out.
        let unknown = at == Handover::Failed && !self.exit && !self.hub.terminal();
        let learned = at == Handover::Failed && !unknown && self.showing.at(now).is_none();
        if at != last || learned {
            // A cancelled transfer gives the room back to its creator. Admission stays paused
            // until a fresh positive waiting visit grants the permit again (`may_admit`); a
            // leaving that waited on it ends as one whose hand-over did not happen.
            self.leaving = if at == Handover::Cancelled && !self.exit { None } else { Some(at) };
            if at == Handover::Cancelled {
                // Observations made during the frozen attempt grant nothing.
                self.permit.revoke(Scene::now());
                self.eligible = false;
                // Refresh even an older pause. The freeze advanced its revision.
                if private { self.paused = room.pause_admission(now); }
            }
            let state = match at { Handover::Running => "running", Handover::Done => "done", Handover::Failed => "failed", Handover::Cancelled => "cancelled" };
            // Nobody took the room of a creator that stayed: it keeps its members and their
            // links and admits nobody (`may_admit` holds no permit while `leaving` is set).
            let notice = (!unknown).then(|| crate::p2p::handover::creator_notice(at, self.exit));
            if let Some(notice) = notice { self.showing.set(notice, now); } else { self.showing = Showing::default(); }
            let state = if unknown { "unconfirmed" } else { state };
            let stood = self.hub.stalled().map_or_else(String::new, |stood| format!(" at={stood}"));
            event(&format!("p2p handover state={state}{stood} ms={}", now.saturating_sub(self.accepted)));
            if notice == Some(Notice::Kept) { event("p2p handover room_kept=1 role=creator admission=0"); }
        }
        Some(at)
    }

    /// The coordinator's permit to admit, sampled now and given to the adapter whenever it
    /// changes: before each tick, when a helper job is taken and at each attach dispatch.
    /// Only the frame hook's positive observation of this visit's safe waiting room or stable
    /// Rooms List grants it (`p2p::admission`); a room that is handed over or stopped has none,
    /// nor has one taken over from a larger room once four are in it. Existing members' traffic
    /// never depends on it.
    #[inline(never)]
    fn may_admit(&mut self) -> bool {
        let Some(room) = self.room.as_mut().filter(|_| self.host) else { return false };
        let word = Scene::observation();
        let tick = Scene::now();
        // A kept room admits in the visit it is in now (`kept_room`).
        let visit = local_scene::MODE.current(self.visit).get();
        // A real waiting-scene exit or worker discontinuity cancels the private
        // freeze before dispatch, even though admission is already disabled.
        if self.hub.private_pending() && (!local_scene::MODE.permits(Some(self.visit))
            || !self.permit.same_scene(word, visit, tick)) {
            room.suspend_authority(now_ms());
            self.hub.abandon();
        }
        let observed = self.permit.sample(word, visit, tick);
        let wanted = observed && self.leaving.is_none() && !self.hub.restored() && !self.stopped
            && !room.occupancy(now_ms()).is_some_and(|seats| crate::p2p::handover::taken_full((seats.members, seats.capacity), self.capacity));
        missed(|missed| missed.door(match (self.paused.is_some(), wanted, observed) {
            (false, true, _) => Door::Open,
            (false, false, true) => Door::Handover,
            _ => Door::Screen,
        }));
        if wanted == self.eligible { return wanted; }
        let now = now_ms();
        let eligible = room.set_waiting_eligible(wanted, now) && wanted;
        if eligible == self.eligible { return eligible; }
        self.eligible = eligible;
        // The adapter's revocation moved its admission revision. A pause in force must hold the
        // current one, or the workspace prepared for its resume could never match it.
        if !eligible && self.paused.is_some() { self.paused = room.pause_admission(now); }
        event(&format!("p2p admission eligible={}", u8::from(eligible)));
        eligible
    }

    /// The worker's first pass: derive the keys in the adapter's 4 MiB workspace,
    /// start the DHT node on the room socket, open the room.
    #[inline(never)]
    fn open(&mut self, now: u64) -> Result<(), End> {
        let utc = self.utc.at(now).ok_or(End::Stopped)?;
        let shim = Shim(self.socket.clone(), self.visit, self.watch, self.dht.clone());
        // A host's room transport is the socket's only reader and feeds the adapter's queue;
        // a guest's adapter reads the socket itself until it hands it on.
        let dht = if self.host {
            let (dht, ingress) = Rendezvous::with_ingress(shim, &[], self.lan.is_some()).map_err(|_| End::Socket)?;
            self.ingress = Some(ingress);
            dht
        } else {
            (if self.lan.is_some() { Rendezvous::with_lan(shim, &[]) } else { Rendezvous::new(shim, &[]) }).map_err(|_| End::Socket)?
        };
        let code = (match self.typed.take() {
            Some(code) => RoomCode::canonicalize(&code),
            None => RoomCode::generate(entropy),
        }).map_err(|error| end_of(&error))?;
        let mut fill = entropy;
        // Sample after setup, immediately before the adapter starts its own clock.
        let origin = now_ms();
        let room = if self.host {
            SecureRendezvous::new_host_with_policy(dht, (crate::model::RoomSeats::BY_CODE.get(), crate::p2p::transfer_policy::BY_CODE), code, self.lan, utc, origin, &mut fill)
        } else {
            // A guest joins only a host that grants it a seat: before its first tick.
            SecureRendezvous::new(dht, Side::Guest, code, self.lan, utc, origin, &mut fill).map(|mut room| {
                room.require_grant();
                let short = self.socket.short(ports::OPENING_HOPS, || ());
                self.short = short.is_ok();
                if self.short {
                    room.let_host_go_first(ports::HOST_FIRST_MS, Some(ports::OPENING_HOPS));
                } else if self.tries == 2 {
                    room.let_host_go_first(ports::SECOND_TURN_MS, None);
                }
                if self.tries == 1 { event(&ports::order_line(short)); }
                room
            })
        };
        let mut room = room.map_err(|error| end_of(&error))?;
        room.enable_room_routing();
        // Ruling 1250 Goal A: offered with room routing, by a new room only (a room taken
        // over by a successor keeps today's paths).
        room.enable_creator_links(true);
        // 0.3.2 admission (R1260): joining through a directly joined member, offered by a new
        // room and by a guest alike; an older peer simply does not agree it.
        // A refused enable (no discovery target free) leaves the join as without it; counted.
        if !room.enable_member_admission(true) { event("p2p member admission off"); }
        // 0.3.2 outside admission (Rulings 1289 C2, 1294 B): every room by code, creator and
        // guest alike, needs no setting to use a volunteer; a room by address never gets here,
        // and a room taken over (`taken`) never enables it. A refused enable is counted (the core
        // refuses it also when member admission is off).
        if !room.enable_volunteer_admission(true) { event("p2p outside admission off"); }
        // A creator outside the LAN can still broker a pair's two reports.
        if LOCAL_ENDPOINT_REPORTS && (self.host || (self.lan.is_some() && report_interface(&self.socket).is_some())) {
            room.enable_local_endpoint_reports();
        }
        self.room = Some(room);
        self.marks = Marks::since(self.accepted, origin);
        if self.host { self.certify_genesis(); }
        Ok(())
    }

    /// Before the room's first reservation: the creator alone is certified as the room's
    /// first electorate, and every later change of it in the background (Ruling 754). A
    /// room where that cannot start serves as before; its hand-over falls back on the
    /// joint change, or is declined as majority_lost.
    #[inline(never)]
    fn certify_genesis(&mut self) {
        let Some(room) = self.room.as_mut() else { return };
        let enabled = self.hub.certify_genesis(&mut Leaving { room: &mut **room, utc_ms: 0 }, &mut |bytes| entropy(bytes).is_ok());
        event(&format!("p2p certification start=genesis enabled={}", u8::from(enabled)));
    }

    /// After the room server's turn and the roster: one background certification pass.
    #[inline(never)]
    pub(super) fn certify(&mut self, send: &mut dyn FnMut(&[u8; MEMBER_ID], Option<&[u8]>) -> bool) {
        if !self.host || self.stopped || self.leaving.is_some() || self.hub.restored() { return; }
        let Some(room) = self.room.as_mut() else { return };
        // No pending work on a settled or unenrolled room. Avoid reconstructing
        // the electorate and allocating per-seat wire buffers on every idle turn.
        if room.current_certification().is_some() || room.certified_predecessor().is_none() { return; }
        let done = self.hub.certification_pass(now_ms(), &mut Leaving { room: &mut **room, utc_ms: 0 }, send);
        if done.installed { event("p2p certification installed=1"); }
    }

    /// Feed each result into the live traversals before resolving the next name. No stale
    /// result can cross an attempt: index zero means this attempt never started a lookup.
    fn bootstrap(&mut self, resolver: &mut Resolver) {
        if self.next_seed > SEEDS.len() { return; }
        match resolver.0.take() {
            Poll::Busy => return,
            Poll::Done(seeds) => if let Some(room) = self.room.as_mut().filter(|_| self.next_seed != 0 && !seeds.is_empty()) {
                let ok = room.seed(&seeds).is_ok();
                self.seeded |= ok;
                event(&format!("p2p seeds count={} ok={ok}", seeds.len()));
            },
            Poll::Idle | Poll::Lost => (),
        }
        if let Some(&(name, port)) = SEEDS.get(self.next_seed) {
            resolver.0.post((name, port, self.visit));
        } else {
            // Judged in `tick` on every pass from here on, after receiving replies.
            self.exhausted = true;
        }
        self.next_seed += 1;
    }

    /// Once, after the room is open and before its first tick, on this worker: the flags,
    /// unless opted out the stored contacts, handed to the adapter. Never waits on a name
    /// lookup: the resolver's answers are only polled in `bootstrap`, and this reads a local
    /// file of at most 2 KiB and makes one call that borrows the bytes.
    #[inline(never)]
    fn start_routing(&mut self, routing: &mut Routing, now: u64) {
        let (Some(room), Some(utc)) = (self.room.as_mut(), self.utc.at(now)) else { return };
        let (cache, line) = routing.start(Path::new(super::P2P_ROOT), &mut **room, utc);
        self.cache = cache;
        if let Some(line) = line { event(&line.to_string()); }
    }

    /// A search that ends from outside (cancel, Leave, the visit ending) takes its routing
    /// snapshot before the room is dropped.
    #[inline(never)]
    pub(super) fn release(&mut self, routing: &mut Routing) {
        // A search that ended on an error took its snapshot then.
        if self.stopped { return; }
        let Some(room) = self.room.as_mut() else { return };
        snapshot(routing, &mut self.cache, room, self.utc.at(now_ms()));
    }

    fn failed(&mut self, end: End, now: u64, routing: &mut Routing) -> Outcome {
        if let Some(room) = self.room.as_mut() {
            snapshot(routing, &mut self.cache, room, self.utc.at(now));
            room.close();
            Self::marks(room, &mut self.marks, &mut self.worked, &mut self.answered);
        }
        self.stopped = true;
        P2P.ended(end);
        event(&format!("p2p ended cause={} ms={} {} rust_heap_peak_bytes={}", end.token(), now.saturating_sub(self.accepted), Tail(P2P.tallied()), super::heap::reading().1));
        Outcome::Failed(end)
    }

    /// One worker pass: open the room on the first, then one adapter tick and what it shows.
    /// `screen` says a screen that shows the room's code is up: only then does a host take
    /// players, and the admission pause follows it alone. `vacant` says a seat is free: only
    /// then does a host start key work. A full room on such a screen is not paused, so it
    /// still tells a player with a valid code that the room is full.
    pub(super) fn service(&mut self, resolver: &mut Resolver, routing: &mut Routing, keys: &mut Keys, screen: bool, vacant: bool) -> Outcome {
        let code_screen = admission::vacant_code_screen(screen, vacant);
        // A visit can end while its helper owns the arena. Keep servicing
        // cancellation, but never open a second arena beside the first.
        if self.room.is_none() && !keys.discard_finished() { return Outcome::Running; }
        // Activation precedes report(). The old client remains the sole reader
        // through the pass that drains it or reaches the one-second deadline.
        // Leave the new gate closed until its own fresh read budget next pass.
        if self.hub.hold_socket(self.parting.is_some()) {
            self.drain_report();
            P2P.occupied();
            return Outcome::Reporting;
        }
        if !self.host || (code_screen && !self.frozen()) { self.bootstrap(resolver); }
        let now = now_ms();
        let Self { hub, socket, visit, .. } = self;
        hub.invite_again(now, &mut |to, frame| if normal_io() && local_scene::MODE.permits(Some(*visit)) { let _ = socket.write_unlogged(to, frame); });
        if self.room.is_none() {
            if let Err(end) = self.open(now) { return self.failed(end, now_ms(), routing); }
            let opened = now_ms();
            self.view.opened = true;
            event(&format!("p2p start role={} lan={} port={} derive_ms={}", if self.host { "host" } else { "guest" },
                if self.lan.is_some() { "on" } else { "off" }, self.port, opened.saturating_sub(now)));
            if let Some(room) = self.room.as_mut() { Self::marks(room, &mut self.marks, &mut self.worked, &mut self.answered); }
            self.start_routing(routing, opened);
            if self.host { self.screen_gate(screen, opened); self.may_admit(); }
            return Outcome::Running;
        }
        let Some(utc) = self.utc.at(now) else { return self.failed(End::Stopped, now, routing) };
        match self.retry(now) {
            Ok(false) => (),
            Ok(true) => return Outcome::Running,
            Err(end) => return self.failed(end, now_ms(), routing),
        }
        if self.host && self.leaving.is_none() { self.screen_gate(screen, now); }
        // Before the tick dispatches anything: publication, handshakes and grants.
        if self.host {
            self.may_admit();
            self.new_code(now);
            missed(|missed| missed.service(now, &mut |line| event(line)));
        }
        match self.tick(utc, now, routing, code_screen) {
            Ok(Some(done)) => Outcome::Connected(done),
            Ok(None) => {
                // Away from an admitting screen or at capacity, only drain outstanding work.
                if self.host && self.leaving.is_none() && (code_screen || keys.is_some()) {
                    self.admission(keys, code_screen, utc, now);
                }
                Outcome::Running
            }
            Err(end) => self.failed(end, now_ms(), routing),
        }
    }

    /// The host pressed the button for a new code. The adapter brings its own renewal forward,
    /// or refuses while one runs, somebody is joining or the code is only seconds old.
    fn new_code(&mut self, now: u64) {
        let asked = crate::game_integration::smash::new_code_input::NEW_CODE.take(now);
        if !asked || !matches!(self.on_screen(), Some(Shown::Code(..))) { return; }
        if self.room.as_mut().is_some_and(|room| room.request_new_code()) { event("p2p new_code requested"); }
    }

    /// A guest whose host is known and silent starts over on a new socket (`p2p::ports`): a router
    /// that the first port spoke to too early knows nothing of the second. The old room goes before
    /// the new one is built: one key workspace at a time. Without a second socket the first try goes on.
    #[inline(never)]
    fn retry(&mut self, now: u64) -> Result<bool, End> {
        let since = now.saturating_sub(self.accepted);
        if self.host || !ports::retry_due(self.short, self.tries, self.view.peer_seen, self.marks.heard, since) { return Ok(false); }
        // A carrier that is being asked keeps its flight: it knows this socket.
        if self.room.as_ref().is_none_or(|room| room.asks_a_carrier()) { return Ok(false); }
        self.tries = 2;
        let Ok(socket) = BoundUdp::bind_socket(0) else { return Ok(false) };
        let contacts = self.room.as_mut().map(|room| { let contacts = room.contacts(); room.close(); contacts }).unwrap_or_default();
        self.room = None;
        let (lan, _) = lan_of(&socket, false);
        crate::entropy::bound(socket.bound_address().map_or(0, |bound| bound.port()));
        (self.socket, self.lan, self.port, self.typed, self.view) = (Arc::new(socket), lan, "os", self.again, View::new());
        self.open(now)?;
        self.view.opened = true;
        let Some(room) = self.room.as_mut() else { return Err(End::Stopped) };
        let known = room.seed(&contacts).is_ok();
        event(&format!("p2p second_try port=os contacts={} ms={since}", if known { contacts.len() } else { 0 }));
        Self::marks(room, &mut self.marks, &mut self.worked, &mut self.answered);
        Ok(true)
    }

    /// Revoke the old revision before the next tick or any helper completion.
    #[inline(never)]
    fn screen_gate(&mut self, code_screen: bool, now: u64) {
        let first = self.paused.is_none();
        if !crate::p2p::admission::must_pause(code_screen, !first, &mut self.returned, now) { return; }
        let Some(room) = self.room.as_mut() else { return };
        self.paused = room.pause_admission(now);
        if let Some(ingress) = &self.ingress { ingress.clear(); }
        if first && self.paused.is_some() {
            let members = room.occupancy(now).map_or(1, |seats| seats.members);
            let drops = self.ingress.as_ref().map(IngressQueue::drops).unwrap_or_default();
            event(&format!("p2p admission paused members={members} passed_over={} control_full={} dht_full={} malformed={} allocation={}",
                PASSED_OVER.swap(0, Relaxed), drops.control_full, drops.dht_full, drops.malformed, drops.allocation));
        }
    }

    /// A host's admission after its tick. It runs only while a screen shows the room's
    /// code: away from those screens the adapter stops publishing and answering and frees
    /// its 4 MiB key workspace, so none of that runs beside a match. Members keep their
    /// seats throughout. Whatever needs the workspace or derives keys runs on the helper;
    /// this worker starts the job and takes its answer on a later pass.
    #[inline(never)]
    fn admission(&mut self, keys: &mut Keys, code_screen: bool, utc: u64, now: u64) {
        // Sampled again here, where a helper's answer is taken and a new job may start: the
        // permit at the start of this pass decides neither.
        let permitted = self.may_admit();
        let Some(room) = self.room.as_mut() else { return };
        let mut fill = entropy;
        if keys.is_finished() {
            let prepared = keys.join();
            // An answer to an earlier room's job is dropped here.
            if std::mem::take(&mut self.job) {
                match prepared {
                    Some(Prepared::Keys(derived)) => if room.complete_host_derivation(derived).is_err() {
                        self.retry_at = admission::retry_after_key_error(now);
                        event("p2p keys error");
                    },
                    // Only the pause this workspace was prepared for takes it, and only while
                    // a code screen is still up. Otherwise it is dropped here.
                    Some(Prepared::Space(revision, Ok(space))) => if self.paused == Some(revision) && code_screen && permitted {
                        if room.resume_admission(revision, space, now) {
                            self.paused = None;
                            event(&format!("p2p admission resumed ms={}", now.saturating_sub(self.returned.take().unwrap_or(now))));
                        } else {
                            self.retry_at = admission::retry_after_key_error(now);
                        }
                    },
                    Some(Prepared::Space(_, Err(_))) | None => {
                        self.retry_at = admission::retry_after_key_error(now);
                        event("p2p keys error");
                    }
                    Some(Prepared::Reopened(derived)) => match room.finish_reopen(derived, utc, now, &mut fill) {
                        Ok(true) => {
                            (self.paused, self.returned, self.closed) = (None, None, false);
                            event("p2p admission reopened");
                        }
                        // An invalidated answer from a visit that has already left needs
                        // no retry. If still eligible, pace the next attempt as usual.
                        Ok(false) => if code_screen && permitted {
                            self.retry_at = admission::retry_after_key_error(now);
                        },
                        Err(_) => {
                            self.retry_at = admission::retry_after_key_error(now);
                            event("p2p keys error");
                        }
                    },
                }
            }
        }
        if !admission::key_work_due(code_screen && permitted && keys.is_none(), now, self.retry_at) { return; }
        let expired = room.availability(now) == Availability::Expired;
        // Taking a derivation marks it running in the adapter. Do that
        // only after the long-lived helper exists and can accept it.
        if !keys.ready(KEYS_THREAD, Some(KEYS_STACK)) {
            self.retry_at = admission::retry_after_key_error(now);
            event("p2p keys helper not started");
            return;
        }
        let started = if expired {
            // An eligible lobby keeps asking after expiry, even on the same waiting visit.
            // Reopen retires the old invitation and checks authority and vacancy again.
            match room.begin_reopen(utc, now, &mut fill) {
                Ok(Some(reopen)) => {
                    event("p2p admission reopen trigger=automatic");
                    Some(keys.start(KEYS_THREAD, Some(KEYS_STACK), move || Prepared::Reopened(reopen.run())))
                }
                Ok(None) => {
                    self.retry_at = admission::retry_after_key_error(now);
                    None
                }
                Err(_) => {
                    self.retry_at = admission::retry_after_key_error(now);
                    event("p2p keys error");
                    None
                }
            }
        } else if let Some(revision) = self.paused {
            // An expired room resumes only by a fresh invitation.
            Some(keys.start(KEYS_THREAD, Some(KEYS_STACK), move || Prepared::Space(revision, Workspace::allocate())))
        } else {
            room.take_host_derivation().map(|derivation| keys.start(KEYS_THREAD, Some(KEYS_STACK), move || Prepared::Keys(derivation.run())))
        };
        match started {
            Some(true) => self.job = true,
            Some(false) => {
                self.retry_at = admission::retry_after_key_error(now);
                event("p2p keys helper not started");
            }
            None => (),
        }
    }

    /// The one place adapter progress becomes `p2p <step> ms=` lines: the
    /// adapter's mark queue drained to empty, as milliseconds since SSC accepted Create or Join
    /// and the step name only. Called after the room is built and after every tick, the
    /// terminal one included, before the room is dropped.
    fn marks(room: &mut SecureRendezvous, marks: &mut Marks, worked: &mut bool, answered: &mut bool) {
        while let Some(record) = room.next_mark() {
            // Any of these shows the DHT answered this attempt.
            *worked |= matches!(record.step, mark::MAIN_TOKEN | mark::MAIN_ACK | mark::PEER_SEEN);
            *answered |= matches!(record.step, mark::CHALLENGE_RECEIVED | mark::LAN_SOLICIT_CHALLENGE);
            marks.heard |= matches!(record.step, mark::READY_RECEIVED | mark::PUNCH_RECEIVED | mark::CHALLENGE_RECEIVED | mark::LAN_SOLICIT_CHALLENGE);
            let step = match record.step {
                mark::OVERFLOW => Step::Overflow,
                mark::DERIVE => Step::Derive,
                mark::PUBLISHED => Step::Published,
                mark::READY => Step::Ready,
                mark::PEER_SEEN => Step::PeerSeen,
                mark::PUNCH_SENT => Step::PunchSent,
                mark::PUNCH_RECEIVED => Step::PunchReceived,
                mark::CONFIRMED => Step::Confirmed,
                mark::NEXT_PREPARED => Step::NextPrepared,
                mark::NEXT_ACK => Step::NextAck,
                mark::NEXT_READY => Step::NextReady,
                mark::REFRESHING => Step::Refreshing,
                mark::MAIN_TOKEN => Step::MainToken,
                mark::MAIN_ANNOUNCE => Step::MainAnnounce,
                mark::MAIN_ACK => Step::MainAck,
                mark::READY_SENT => Step::ReadySent,
                mark::READY_RECEIVED => Step::ReadyReceived,
                mark::HELLO_SENT => Step::HelloSent,
                mark::HELLO_DIRECT => Step::HelloDirect,
                mark::HELLO_AFTER_READY => Step::HelloAfterReady,
                mark::CHALLENGE_SENT => Step::ChallengeSent,
                mark::CHALLENGE_RECEIVED => Step::ChallengeReceived,
                mark::HELLO_RETRY_ADVANCED => Step::HelloRetryAdvanced,
                mark::HELLO_RETRY_SENT => Step::HelloRetrySent,
                mark::HELLO_RETRY_DEFERRED => Step::HelloRetryDeferred,
                mark::HELLO_RETRY_REFUSED => Step::HelloRetryFailed,
                mark::LAN_SOLICIT_SENT => Step::LanSolicitSent,
                mark::LAN_SOLICIT_REFUSED => Step::LanSolicitFailed,
                mark::LAN_SOLICIT_CHALLENGE => Step::LanSolicitChallenge,
                _ => Step::Other,
            };
            if let Some(line) = marks.line(step, record.elapsed_ms) { event(&line); }
        }
    }

    /// Ruling 860: the adapter's authenticated FULL decisions, drained to empty after every
    /// tick on the room worker: one count-only line each (seat occupancy at the decision), or
    /// how many the adapter's bounded queue dropped. No member or room identity.
    #[inline(never)]
    fn room_full(room: &mut SecureRendezvous) {
        while let Some(seen) = room.next_room_full() {
            match seen {
                RoomFullObservation::Counts(full) => event(&format!("p2p room full capacity={} members={} attaching={} reserved={} same_group={}",
                    full.capacity, full.members, full.attaching, full.reserved, full.same_group)),
                RoomFullObservation::Overflow(dropped) => event(&format!("p2p room full overflow={dropped}")),
            }
        }
    }

    /// The LAN address of now, for the record a player in the same home finds this side by. Without one the
    /// adapter keeps the last. The log gets no address.
    #[inline(never)]
    fn look_at_lan(&mut self) {
        let Some(lan) = ip_config().and_then(|config| LanConfig::new(config[0], config[1])) else { return };
        if self.room.as_mut().is_some_and(|room| room.lan_now(lan)) {
            self.lan = Some(lan);
            event("p2p lan address changed");
        }
    }

    /// One adapter tick in its own frame, then the snapshot SSC shows, counts and marks.
    #[inline(never)]
    fn tick(&mut self, utc: u64, now: u64, routing: &mut Routing, code_screen: bool) -> Result<Option<Box<Connected>>, End> {
        let screen = code_screen && !self.frozen();
        let admitting = screen && self.eligible;
        if self.look.due(now, !self.host || admitting) { self.look_at_lan(); }
        let room = self.room.as_mut().ok_or(End::Stopped)?;
        let mut fill = entropy;
        let ticked = room.tick(utc, now, &mut fill);
        // Confirmation may occur inside this tick. Observe its outcome before
        // draining marks to the card, never at the tick's earlier input time.
        let elapsed = now_ms().saturating_sub(self.accepted);
        Self::marks(room, &mut self.marks, &mut self.worked, &mut self.answered);
        Self::room_full(room);
        let progress = room.progress();
        self.worked |= progress.first_ack_ms.is_some() || progress.peer_record_seen;
        // A handoff that became ready on a tick that also ended the room wins over the
        // end, so it is taken before the tick's own status is looked at. The routing
        // snapshot comes first, while the adapter still owns its table.
        if progress.handoff_ready { snapshot(routing, &mut self.cache, room, Some(utc)); }
        let handoff = room.take_handoff();
        if handoff.is_none() { ticked.map_err(|error| end_of(&error))?; }
        self.view = View {
            opened: true,
            first_ack_ms: progress.first_ack_ms.map(|ms| self.marks.at(ms)),
            first_close_ack_ms: progress.first_close_ack_ms.map(|ms| self.marks.at(ms)),
            peer_seen: progress.peer_record_seen,
            display: match room.code_display() {
                CodeDisplay::Inactive => state::Display::Inactive,
                CodeDisplay::Refreshing => state::Display::Refreshing,
                CodeDisplay::Current { code, remaining_seconds } => state::Display::Current(*code, remaining_seconds),
            },
        };
        let stats = room.publications();
        // The adapter keeps a code current long after the network went away.
        let seen = Seen { current: self.host && matches!(self.view.display, state::Display::Current(..)), acks: stats.acks, fresh: stats.published, heard: DHT_HEARD.load(Relaxed) };
        if let Some(why) = self.findable.pass(now, seen) { self.view.display = state::Display::Lost(why); }
        let (held, deferrals) = (room.stats().traversal_refusals, room.stats().send_deferrals);
        let tally = Tally::new(stats.acks, stats.published, held, progress.peer_record_seen, progress.symmetric_peer_seen, room.incompatible_frames());
        let availability = match room.availability(now) {
            Availability::Open => state::Room::Open,
            Availability::Full => state::Room::Full,
            Availability::Paused => state::Room::Paused,
            Availability::Expired => state::Room::Expired,
            Availability::Closed => state::Room::Closed,
        };
        P2P.tally(tally);
        let connected = |peer: SocketAddrV4| {
            P2P.connected(elapsed);
            event(&format!("p2p connected ms={elapsed} route={} send_deferrals={deferrals} {} rust_heap_peak_bytes={}",
                if peer.ip().is_private() { "lan" } else { "public" }, Tail(tally), super::heap::reading().1));
        };
        if self.host {
            // Each guest that proved the code holds a seat from here; its address reaches
            // the room transport as long as the adapter keeps the seat.
            while let Some(arrival) = room.next_attachment() {
                match self.held.iter_mut().find(|slot| slot.is_none()) {
                    // A room that was taken over seats nobody new, whatever reached it.
                    Some(slot) if self.leaving.is_none() && !self.hub.restored() => { *slot = Some((arrival.seat, arrival.peer)); missed(|missed| missed.seated(now)); connected(arrival.peer); }
                    _ => { room.release(arrival.seat); }
                }
            }
            // A seat the adapter let go (its guest never attached, or it timed out) frees its
            // carried address, hint and outside mark too: nothing else releases them, and an
            // outside seat without a known tuple would keep the gate open to anyone.
            self.carried.free_dead(&mut self.held, &mut |seat| room.seat_live(seat, now));
            let occupied = self.held.iter().any(Option::is_some);
            self.hosted |= occupied;
            let kept = if availability == state::Room::Expired {
                admission::keep_expired(self.permit.renewal_can_wait(screen, admitting), occupied, self.hosted)
            } else {
                occupied
            };
            let closed = kept && matches!(availability, state::Room::Expired | state::Room::Closed);
            if closed && !self.closed {
                let end = if availability == state::Room::Expired { End::CodeExpired } else { End::NoDirectPath };
                event(&format!("p2p admission closed cause={} members={}", end.token(), room.occupancy(now).map_or(1, |seats| seats.members)));
            }
            self.closed = closed;
            self.screen = (admitting && availability != state::Room::Closed).then(|| Shown::of(self.view.display));
            // The Bridge reads a code as present only while the status line shows one.
            P2P.shown(self.screen.unwrap_or(Shown::Refreshing));
            if let Some(end) = state::ended(true, availability, kept, progress.peer_record_seen, self.answered, self.worked) {
                return Err(end);
            }
            // As for a guest below; a room that has guests is past that question.
            if !kept && self.exhausted && state::unreachable(self.seeded, self.lan.is_some(), self.worked, progress.cache_bootstrap_active) {
                return Err(End::DhtUnreachable);
            }
            let phase = if occupied { State::Connected } else { State::of(true, &self.view) };
            P2P.progress(phase);
            if self.phase != Some(phase) {
                self.phase = Some(phase);
                event(&format!("p2p phase={phase:?} ms={elapsed} {}", Tail(tally)));
            }
            return Ok(None);
        }
        if let Some(handoff) = handoff {
            let peer = handoff.authenticated.peer;
            // The adapter has retired its DHT work; dropping it here leaves the socket to the
            // room transport alone and frees the workspace now.
            let mut seat = handoff.authenticated;
            let tunnel = seat.take_admission_endpoint().map(|endpoint| crate::p2p::tunnel::GuestTunnel::new(endpoint, peer));
            // §4a (binding): every guest keeps its join's rendezvous for the volunteer lane; from
            // here its socket reads only its queue (`DhtGate`), which the room socket's gate fills.
            // R1270 A1: a direct guest whose control agreed member admission also publishes on it.
            let room: Option<JoinShared> = self.room.take().map(|room| Arc::new(std::sync::Mutex::new(room)));
            // Ruling 1407 (R1407b): the seat looks up its own volunteer and spare on this handle on
            // every pass, so its DHT replies and a volunteer's Knock reach it without a nomination.
            if room.is_some() { self.dht.keep(); self.dht.seat(); }
            let kept = room.clone().filter(|_| tunnel.is_none() && seat.member_admission()).map(|room| (KeptWorker { room }, self.dht.clone()));
            let join = room.map(|room| JoinRoom { room, gate: self.dht.clone(), utc: Utc::default() });
            connected(peer);
            return Ok(Some(Box::new(Connected { peer, seat, tunnel, kept, join })));
        }
        if let Some(end) = state::ended(false, availability, false, progress.peer_record_seen, self.answered, self.worked) {
            return Err(crate::p2p::lan_online::ending(state::guest_end(end, room.guest_full(), room.incompatible_frames()), self.visit));
        }
        // The last empty DNS result can coincide with a reply. Let this tick take its
        // handoff first, then use what the DHT showed and the cache activity together (a token
        // or a peer record counts like an ACK, for the rest of the attempt).
        if self.exhausted && state::unreachable(self.seeded, ports::LAN_SEARCH && self.lan.is_some(),
            self.worked, progress.cache_bootstrap_active) {
            return Err(crate::p2p::lan_online::ending(End::DhtUnreachable, self.visit));
        }
        // Ruling 1407 (operator): after direct and members failed and the room was found, the
        // core's own volunteer search (its own 30 s) shows "Looking for a volunteer…".
        super::room_status::publish(if progress.volunteer_search { super::room_status::Status::Volunteer } else { super::room_status::Status::Finding });
        let phase = State::of(false, &self.view);
        P2P.progress(phase);
        if self.phase != Some(phase) {
            self.phase = Some(phase);
            event(&format!("p2p phase={phase:?} ms={elapsed} {}", Tail(tally)));
        }
        Ok(None)
    }
}

// The seats of a hosted room by code are the adapter's: it reserved one for each guest
// during that guest's handshake and holds the credential the guest proves it with. Room
// worker only, from the room server's tick.
impl crate::server::Seats<SocketAddrV4> for Attempt {
    fn challenge(&mut self, address: &SocketAddrV4) -> Option<(u64, [u8; crate::model::CHALLENGE])> {
        if self.leaving.is_some() { return None; }
        let seat = self.held.iter().flatten().find(|(_, peer)| peer == address)?.0;
        if !self.room.as_mut()?.seat_live(seat, now_ms()) { return None; }
        let mut challenge = [0; crate::model::CHALLENGE];
        entropy(&mut challenge).ok()?;
        Some((seat.get(), challenge))
    }

    fn verify(&mut self, seat: u64, address: &SocketAddrV4, challenge: &[u8; crate::model::CHALLENGE], join: &[u8], proof: &[u8; crate::model::PROOF]) -> bool {
        self.verify_report(seat, address, challenge, (join, &[]), proof).is_some()
    }

    fn verify_report(&mut self, seat: u64, address: &SocketAddrV4, challenge: &[u8; crate::model::CHALLENGE], (join, report): (&[u8], &[u8]), proof: &[u8; crate::model::PROOF]) -> Option<Option<SocketAddrV4>> {
        // The seat of a member that stayed in a room that was handed over: it proved
        // itself on its kept channel, and its Join is for the room address it had.
        if self.leaving.is_some() { return None; }
        if let Some(back) = self.hub.rejoins(seat, join) {
            return (report.is_empty() && back && self.hub.accepting_returns(now_ms())).then_some(None);
        }
        // A new member: the permit is checked again at this dispatch.
        if !self.may_admit() { return None; }
        // 0.3.2 admission: a seat that joined through a carrier proves its Join on its route.
        if self.carried.holds(seat) {
            let outside = self.carried.outside(seat);
            let (seat, room) = (SeatId::from_raw(seat)?, self.room.as_mut()?);
            // 0.3.2 outside admission: a seat that joined through a volunteer proves it on its route.
            let verified = if outside { room.verify_outside_attach(seat, now_ms(), (challenge, join, proof)) } else { room.verify_carried_attach(seat, now_ms(), (challenge, join, proof)) };
            return (report.is_empty() && verified).then_some(None);
        }
        let (seat, room) = (SeatId::from_raw(seat)?, self.room.as_mut()?);
        if report.is_empty() {
            return room.verify_attach(seat, *address, now_ms(), challenge, join, proof).then_some(None);
        }
        if !LOCAL_ENDPOINT_REPORTS { return None; }
        let covered = [join, report].concat();
        room.verify_attach_with_local_endpoint(seat, *address, now_ms(), challenge, (&covered, report.len()), proof)
    }

    fn attached(&mut self, seat: u64) -> bool {
        // A member that stayed is in the adapter's roster already.
        if self.leaving.is_some() { return false; }
        if self.hub.keeps(seat).is_some() {
            return self.hub.accepting_returns(now_ms())
                && SeatId::from_raw(seat).zip(self.room.as_mut()).is_some_and(|(seat, room)| room.seat_live(seat, now_ms()))
                && self.hub.rejoined(seat);
        }
        // The final attach of a new member: the permit is checked again at this commit.
        if !self.may_admit() { return false; }
        let (carried, outside) = (self.carried.holds(seat), self.carried.outside(seat));
        let attached = match (SeatId::from_raw(seat), self.room.as_mut()) {
            // 0.3.2 outside admission: committed by the creator's outside admission.
            (Some(seat), Some(room)) if outside => room.commit_outside(seat, now_ms()),
            // 0.3.2 admission: a carried seat is committed by the creator's admission.
            (Some(seat), Some(room)) if carried => room.commit_carried(seat, now_ms()),
            (Some(seat), Some(room)) => room.attached(seat, now_ms()),
            _ => false,
        };
        if attached { self.hub.committed(seat); }
        attached
    }

    fn returned(&mut self, seat: u64, address: &SocketAddrV4, frame: &[u8]) -> bool {
        self.leaving.is_none() && self.hub.accepting_returns(now_ms()) && self.held.iter().flatten().any(|(held, peer)| held.get() == seat && peer == address) && self.hub.returning(seat, frame)
    }

    fn greeting(&mut self, seat: u64) -> Option<[Box<[u8]>; 2]> {
        let generation = self.room.as_ref()?.roster_generation();
        self.hub.greet(seat, generation, self.own)
    }

    fn member_with_report(&mut self, seat: u64, room: [u8; 4], report: Option<SocketAddrV4>) -> crate::server::Sealed {
        // A member that stayed: this host has its channel since it took the room.
        if let Some((member, _)) = self.hub.keeps(seat) { return crate::server::Sealed::Member(member); }
        let member = SeatId::from_raw(seat).and_then(|id| {
            let address = self.held.iter().flatten().find(|(held, _)| *held == id)?.1;
            let control = self.room.as_mut()?.take_seat_control(id, now_ms())?;
            // 0.3.2 admission: its transport address is local; the carrier's report is a hint only.
            if let Some(hint) = self.carried.hint(seat) {
                return self.hub.seated_tunneled(seat, address, room.into(), control, hint);
            }
            // §12 (R2): a direct seat, known by its address, for when its path moves.
            self.carried.queues.add_direct(seat, address);
            self.hub.seated_with_report(seat, address, room.into(), control, report)
        });
        member.map_or(crate::server::Sealed::Lost, crate::server::Sealed::Member)
    }

    fn admission_heard(&mut self, member: &[u8; MEMBER_ID], frame: &[u8], reply: &mut dyn FnMut(&[u8]) -> bool) -> bool {
        if !frame.starts_with(&crate::p2p::participant::member_header(eden_mainline_adapter::secure::wire_view::MemberKind::AdmissionFlight)) { return false; }
        let now = now_ms();
        let (Some(utc), Some(room)) = (self.utc.at(now), self.room.as_deref_mut()) else { return true };
        let Some((seat, control)) = self.hub.admission_carrier(member) else { return true };
        let Some(seat) = SeatId::from_raw(seat) else { return true };
        let mut fill = entropy;
        // A refused reply ends that carried visit in the core; the member keeps its seat.
        // Ruling 1285 D: a core error (entropy) is counted; a flight it declines is no error.
        if room.admission_control((seat, control), frame, (utc, now), &mut fill, |wire| reply(wire)).is_err() {
            crate::p2p::carried::LOST.count(crate::p2p::carried::CONTROL_ERROR);
        }
        true
    }

    fn heard(&mut self, member: &[u8; MEMBER_ID], frame: &[u8]) {
        // A certification frame first: any other frame is left whole for the hub.
        if let Some(room) = self.room.as_mut() {
            if self.hub.certification(member, frame, now_ms(), &mut Leaving { room: &mut **room, utc_ms: 0 }) { return; }
        }
        self.hub.heard(member, frame);
    }

    fn forward_chair(&mut self, from: &[u8; MEMBER_ID], to: &[u8; MEMBER_ID], frame: &[u8], submit: &mut dyn FnMut() -> bool) -> bool {
        self.hub.forward_chair(from, to, frame, submit)
    }

    fn carried(&mut self, from: &[u8; MEMBER_ID], to: &[u8; MEMBER_ID], frame: &[u8]) {
        self.hub.carried(from, to, frame);
    }

    fn own_pair(&mut self, from: &[u8; MEMBER_ID], to: &[u8; MEMBER_ID], frame: &[u8], out: &mut [u8]) -> Option<Option<usize>> {
        if self.hub.creator_id() != Some(*to) { return None; }
        let Self { hub, own_out, .. } = self;
        let got = hub.own_relayed(from, frame, now_ms(), &mut |path, frame| {
            own_out.extend(OwnTo::of(path).map(|to| (to, frame.into())));
            true
        });
        Some(got.and_then(|got| { out.get_mut(..got.len())?.copy_from_slice(got); Some(got.len()) }))
    }

    fn own_receive(&mut self, out: &mut [u8]) -> Option<usize> {
        let Self { hub, own_out, .. } = self;
        let got = hub.own_direct(now_ms(), &mut |bytes| entropy(bytes).is_ok(), &mut |path, frame| {
            own_out.extend(OwnTo::of(path).map(|to| (to, frame.into())));
            true
        })?;
        out.get_mut(..got.len())?.copy_from_slice(got);
        Some(got.len())
    }

    fn departure_vote(&mut self, member: &[u8; MEMBER_ID], frame: &[u8]) {
        if let Some(room) = self.room.as_mut() {
            self.hub.departure_vote(member, frame, now_ms(), &mut Leaving { room: &mut **room, utc_ms: 0 });
        }
    }

    fn retain_voters(&mut self, live: &dyn Fn(&[u8; MEMBER_ID]) -> bool) {
        self.hub.retain_voters(live);
    }

    fn departing(&mut self, member: &[u8; MEMBER_ID]) -> Option<bool> {
        // The adapter frees the seat itself; its vote is kept apart from every seat.
        let room = self.room.as_mut()?;
        let (seat, lingers) = self.hub.depart(member, now_ms(), &mut Leaving { room: &mut **room, utc_ms: 0 })?;
        // 0.3.2 admission: nothing is released for this connection again (server `depart`), so
        // a carried seat's local address and hint go here, as in `release`.
        self.carried.release(seat);
        for slot in &mut self.held {
            if slot.is_some_and(|(held, _)| held.get() == seat) { *slot = None; }
        }
        Some(lingers)
    }

    fn release(&mut self, seat: u64) {
        self.hub.released(seat);
        // 0.3.2 admission: a carried seat's local address is free again.
        self.carried.release(seat);
        let Some(seat) = SeatId::from_raw(seat) else { return };
        if let Some(room) = self.room.as_mut() { room.release(seat); }
        for slot in &mut self.held {
            if slot.is_some_and(|(held, _)| held == seat) { *slot = None; }
        }
    }
}
