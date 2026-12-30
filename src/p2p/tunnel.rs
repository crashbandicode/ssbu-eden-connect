//! 0.3.2 admission (CONTRACT-admission-through-member.md): a joining guest's room connection
//! through a carrying member. ENet's datagrams to the carrier are sealed for the tunnel, and only
//! the tunnel's datagrams from the carrier reach ENet; nothing else the carrier's tuple sends is
//! taken as room transport.
//!
//! 0.3.2 paths (FFI-CHANGES-paths R3/R5): the seat's session kept across paths moves the room
//! connection off the tunnel. Once the seat's pair with the creator completed a direct cutover,
//! the seat proves the creator's tuple for the room connection (once per cutover); when the
//! creator sends there, ENet's datagrams are sealed with the seat's session to that tuple and the
//! tunnel endpoint is dropped. ENet keeps the one address it joined by (`peer`) throughout.

use eden_mainline_adapter::secure::{member_control::ResumeLanes, AdmissionEndpoint, MemberResume, MemberResumeStep, ResumeStep, SeatInbound, SeatSession, SecureRendezvous, ADMISSION_DATAGRAM_MAX, ADMISSION_WIRE_MAX};
use crate::p2p::tunnel_budget::TunnelBudget;
use std::{net::SocketAddrV4, sync::{Arc, Mutex}};

/// What a datagram on the room socket is to the tunnel.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum TunnelRead {
    /// A tunnel datagram from the carrier, opened: this many ENet bytes in the caller's buffer.
    Deliver(usize),
    /// From the carrier and not for ENet (another kind, or one the core did not open): dropped.
    Skip,
    /// Not from the carrier: the socket's other readers decide.
    NotMine,
}

/// Whether `datagram` has the shape of a seat's own sealed path frame (core `seat_path`: the
/// sealed datagram SEA1, the creator's cookie SEC1 and challenge SEH1), by its magic and length.
pub(crate) fn seat_path_frame(datagram: &[u8]) -> bool {
    match datagram {
        [b'S', b'E', b'A', b'1', ..] => (53..=36 + 1 + 1_080 + 16).contains(&datagram.len()),
        [b'S', b'E', b'C', b'1', ..] => datagram.len() == 28,
        [b'S', b'E', b'H', b'1', ..] => datagram.len() == 36,
        _ => false,
    }
}

/// An EDRA tunnel datagram's kind byte (offset 5) for sealed room traffic.
const SEALED_KIND: u8 = 5;
/// A volunteer's Cookie for a seat's resume: EDRA kind 2, header and tail only (a Cookie's 64 B).
const VOLUNTEER_COOKIE_KIND: u8 = 2;
const VOLUNTEER_COOKIE_LEN: usize = 64;

/// The largest seat-path frame: header 36, kind 1, payload up to 1,080, tag 16.
const SEAT_WIRE: usize = 36 + 1 + 1_080 + 16;

/// The guest's end of the tunnel, owned by its room socket. On the heap.
pub(crate) struct GuestTunnel {
    /// The tunnel's endpoint; dropped once the room connection moved to the creator's tuple (R5).
    endpoint: Option<Box<AdmissionEndpoint>>,
    /// §12: a direct seat still on its first, clear path to the creator: ENet's own datagrams
    /// pass as they always did, and only the seat's path work (its session, a resume) is here.
    plain: bool,
    /// The tuple of the lane the room connection rides now (the carrier's).
    carrier: SocketAddrV4,
    /// The address ENet knows the room by (the carrier it joined through), whatever path the
    /// room connection rides.
    peer: SocketAddrV4,
    wire: Box<[u8; ADMISSION_WIRE_MAX]>,
    /// The core was told of the Join once.
    joined: bool,
    /// R1265 D: this end's counts.
    counts: crate::p2p::carried::TunnelCounts,
    logged: crate::p2p::carried::TunnelCounts,
    /// Ruling 1333 C: this guest's up direction of its carrier's window, shared with the
    /// guest's room transport, which asks it before a room packet goes to ENet (`GameWindow`).
    window: Arc<Mutex<TunnelBudget>>,
    /// R5/§12: the seat's session, when the core kept its key.
    session: Option<Box<SeatSession>>,
    /// R5: the creator's tuple the room connection rides after a completed proof.
    direct: Option<SocketAddrV4>,
    /// The room connection's path changed since the room socket last asked (R4: the transport
    /// resends at once).
    switched: bool,
    /// The last switch came without the creator's word (a volunteer lane switches when its proof
    /// goes out): the transport resends at once but keeps its timeout clock, or a guest whose
    /// creator is gone would never time out while a volunteer answers (`take_unproven`).
    unproven: bool,
    seat_wire: Box<[u8; SEAT_WIRE]>,
    /// §12: the member lane a held seat resumes through now (beside the volunteer lane), and how
    /// many member lanes this stall started.
    resume: Option<MemberResume>,
    lanes: usize,
    /// §12: what the seat last knew for its resume proof (`SeatContext`).
    context: Option<SeatContext>,
    /// §4a: the join's rendezvous, kept and ticked for the volunteer lane, and whether a volunteer
    /// resume is under way on it.
    worker: Option<Box<dyn JoinWorker>>,
    volunteering: bool,
}

/// §12: what a seat last knew for its resume: room id, the grant's coordinator generation, the
/// roster generation, and the creator's volunteer lanes from its last roster frame.
pub(crate) type SeatContext = ([u8; 16], u64, u64, ResumeLanes);

/// §4a (binding): the join's own `SecureRendezvous`, kept alive after the handoff. It sends the
/// volunteer lane's Selector and proof on the room socket's own tuple, and a volunteer's cookie
/// reaches the resume only through its tick, from the queue the room socket's gate fills.
pub(crate) trait JoinWorker {
    /// One tick of the join's rendezvous.
    fn tick(&mut self, now: u64);
    /// A datagram from a volunteer lane's tuple, for the rendezvous's next tick. Whether kept.
    fn offer(&mut self, from: SocketAddrV4, datagram: &[u8]) -> bool;
    /// The rendezvous, for one call.
    fn with_room(&mut self, call: &mut dyn FnMut(&mut SecureRendezvous));
}

/// Ruling 1333 C: the up direction of a carried guest's tunnel window, as the guest's room
/// transport asks it. Only the room worker uses it (the socket and the transport are both its).
#[derive(Clone)]
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) struct GameWindow(Arc<Mutex<TunnelBudget>>);

#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
impl GameWindow {
    /// Whether a room packet of `len` bytes may go to ENet at `now`; false: drop it (counted).
    /// A lock the worker cannot take asks nothing of the window.
    pub(crate) fn admit(&self, len: usize, now: u64) -> bool { self.0.try_lock().map_or(true, |mut window| window.admit_game(len, now)) }
}

impl GuestTunnel {
    pub(crate) fn new(endpoint: Box<AdmissionEndpoint>, carrier: SocketAddrV4) -> Box<Self> {
        let mut route = Self::new_parts(carrier);
        route.endpoint = Some(endpoint);
        route
    }

    /// §12: a direct seat's room path (binding: every seat holds its session, direct ones
    /// included). peer: the creator's address ENet joined by. Until the seat's path moves, ENet's
    /// datagrams go and come in the clear as before (carries is false).
    pub(crate) fn plain(peer: SocketAddrV4) -> Box<Self> {
        let mut route = Self::new_parts(peer);
        route.plain = true;
        route
    }

    fn new_parts(peer: SocketAddrV4) -> Box<Self> {
        Box::new(Self {
            endpoint: None, plain: false, carrier: peer, peer, wire: Box::new([0; ADMISSION_WIRE_MAX]), joined: false, counts: Default::default(), logged: Default::default(), window: Arc::default(),
            session: None, direct: None, switched: false, unproven: false, seat_wire: Box::new([0; SEAT_WIRE]), resume: None, lanes: 0, context: None,
            worker: None, volunteering: false,
        })
    }

    /// Whether ENet's datagrams go through this room path (a tunnel, or the seat's own sealed
    /// path): false for a direct seat still on its clear path.
    pub(crate) fn carries(&self) -> bool { !self.plain }

    /// §4a: the join's rendezvous for the volunteer lane (None: no volunteer lane).
    pub(crate) fn with_worker(mut self: Box<Self>, worker: Option<Box<dyn JoinWorker>>) -> Box<Self> {
        self.worker = worker;
        self
    }

    /// R5/§12: the seat's session for this room connection (None: it never leaves the tunnel).
    pub(crate) fn with_session(mut self: Box<Self>, session: Option<Box<SeatSession>>) -> Box<Self> {
        self.session = session;
        self
    }

    /// Ruling 1333 C: the window the room transport asks before a room packet goes to ENet.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn game_window(&self) -> GameWindow { GameWindow(self.window.clone()) }

    /// The tunnel's sealed datagram of `n` bytes was written: the carrier charges it to this
    /// guest's up window.
    fn charged(&self, n: usize, now: u64) { if let Ok(mut window) = self.window.try_lock() { window.sent(n, now); } }

    /// The carrier's proved tuple: the lane the room connection rides. Never a pair candidate.
    pub(crate) fn carrier(&self) -> SocketAddrV4 { self.carrier }

    /// The address ENet knows the room by: what the room connection's datagrams are delivered
    /// from, whichever path carried them.
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn peer(&self) -> SocketAddrV4 { self.peer }

    /// Whether `from` is a tuple of this room connection's that nothing but the tunnel may
    /// deliver from: the lane's or the one ENet joined by.
    #[cfg_attr(test, allow(dead_code))]
    pub(crate) fn owns(&self, from: SocketAddrV4) -> bool { !self.plain && (from == self.carrier || from == self.peer) }

    /// R5: the creator's tuple the room connection rides, once its proof completed.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn direct(&self) -> Option<SocketAddrV4> { self.direct }

    /// ENet sends `datagram`: sealed for the carrier, or (R5) for the creator's tuple once the
    /// room connection moved there, and handed to `write`. The bytes ENet may count as sent (all
    /// of them, or 0 when refused: over the tunnel's size, before anything is copied, or the core
    /// seals nothing).
    pub(crate) fn send(&mut self, now: u64, datagram: &[u8], write: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> usize {
        if datagram.len() > ADMISSION_DATAGRAM_MAX { self.counts.oversize += 1; return 0; }
        if let (Some(to), Some(session)) = (self.direct, self.session.as_mut()) {
            let Some(n) = session.seal(now, datagram, &mut self.seat_wire[..]) else { self.counts.unsealed += 1; return 0 };
            return if write(to, &self.seat_wire[..n]) { datagram.len() } else { self.counts.unsent += 1; 0 };
        }
        let Some(endpoint) = self.endpoint.as_deref_mut() else { self.counts.unsealed += 1; return 0 };
        let Some((to, n)) = endpoint.seal(now, datagram, &mut self.wire[..]) else { self.counts.unsealed += 1; return 0 };
        // The endpoint knows its lane: after a rebind onto another helper, that one's tuple.
        self.carrier = to;
        if write(to, &self.wire[..n]) { self.counts.sealed += 1; self.charged(n, now); datagram.len() } else { self.counts.unsent += 1; 0 }
    }

    /// A datagram the room socket read from `from`. `out` is ENet's receive buffer; `write`
    /// sends a proof step's answer back (R5).
    pub(crate) fn receive(&mut self, now: u64, from: SocketAddrV4, datagram: &[u8], out: &mut [u8], write: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> TunnelRead {
        // R5: the seat's own sealed path, wherever the creator answers from; the session decides.
        if seat_path_frame(datagram) {
            if let Some(read) = self.seat_path(now, from, datagram, out, write) { return read; }
        }
        // §12: the member lane a held seat resumes through answers its ask or carries the grant.
        if datagram.starts_with(b"EDRA") && self.resume.as_ref().is_some_and(|lane| lane.member() == from) {
            if let Some(read) = self.lane(now, from, datagram, write) { return read; }
        }
        // §4a: a volunteer's own resume datagram (its Cookie) goes to the join's rendezvous, never
        // to ENet. Sealed room traffic (EDRA kind 5) never does. Ruling 1407 (R1407b, as Eden 0bb8e964e0): the seat looks up its own volunteer and keeps a
        // spare warm on every pass, so a volunteer's Cookie (EDRA kind 2, 64 B), from whichever
        // volunteer the core picked, goes to the rendezvous whenever the seat is seated.
        if self.session.is_some() && datagram.len() == VOLUNTEER_COOKIE_LEN && datagram.starts_with(b"EDRA") && datagram.get(5) == Some(&VOLUNTEER_COOKIE_KIND) {
            if let Some(worker) = self.worker.as_deref_mut() {
                worker.offer(from, datagram);
                return TunnelRead::Skip;
            }
        }
        // A direct seat on its clear path: everything else is ENet's and the room socket's.
        if self.plain { return TunnelRead::NotMine; }
        if from != self.carrier { return TunnelRead::NotMine; }
        // The carrier is also a member: its own pair datagrams are its links', not ENet's.
        if datagram.starts_with(b"EDM") { return TunnelRead::NotMine; }
        if !datagram.starts_with(b"EDRA") { self.counts.foreign += 1; return TunnelRead::Skip; }
        self.counts.read += 1;
        let Some(endpoint) = self.endpoint.as_deref_mut() else { self.counts.unopened += 1; return TunnelRead::Skip };
        // 0.3.2 outside admission (Ruling 1273 A): the volunteer's acknowledgement of this
        // route's lease renewal is typed control, never ENet's. The core takes it only on the
        // bound tuple while a renewal of its own is pending; anything else goes on below.
        if endpoint.open_volunteer_renewal(now, from, datagram) {
            self.counts.renewal_acks += 1;
            return TunnelRead::Skip;
        }
        match endpoint.open(now, from, datagram, out) {
            Some(n) => { self.counts.opened += 1; TunnelRead::Deliver(n) }
            None => { self.counts.unopened += 1; TunnelRead::Skip }
        }
    }

    /// R5: a seat-path frame. None when this room connection has no session (not its frame).
    fn seat_path(&mut self, now: u64, from: SocketAddrV4, datagram: &[u8], out: &mut [u8], write: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> Option<TunnelRead> {
        let session = self.session.as_mut()?;
        // Room traffic on the proven path: opened as such, no proof step.
        if self.direct == Some(from) && datagram.starts_with(b"SEA1") {
            return Some(session.open(datagram, out).map_or(TunnelRead::Skip, TunnelRead::Deliver));
        }
        Some(match session.open_from(from, now, datagram, out) {
            SeatInbound::Reply(n) => {
                if let Some(reply) = out.get(..n) { write(from, reply); }
                TunnelRead::Skip
            }
            SeatInbound::Data(n) => TunnelRead::Deliver(n),
            SeatInbound::Moved(n) => {
                // The creator rides the proven tuple: so does the room connection, and the
                // tunnel endpoint goes (the creator closed the carrier's visit for it).
                // A direct seat that proved its creator's tuple anew rides it sealed from now on, and
                // any lane still asked for it ends (the first switch ends the others).
                (self.direct, self.endpoint, self.switched, self.plain, self.resume) = (Some(from), None, true, false, None);
                self.unproven = false; // the creator's own sealed datagram from the proven tuple
                self.end_volunteer();
                TunnelRead::Deliver(n)
            }
            SeatInbound::Nothing => TunnelRead::Skip,
        })
    }

    /// §12: a datagram from the member lane under way. None when it is no step of that lane (a
    /// tunnel datagram of that member as the carrier goes on to the tunnel).
    fn lane(&mut self, now: u64, from: SocketAddrV4, datagram: &[u8], write: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> Option<TunnelRead> {
        let (Some(session), Some(lane), Some((room, _, generation, _))) = (self.session.as_mut(), self.resume.as_mut(), self.context) else { return None };
        match lane.receive(session, self.endpoint.as_deref_mut(), (from, datagram), (room, generation), now, &mut self.seat_wire[..]) {
            MemberResumeStep::Nothing => None,
            MemberResumeStep::Reply(n) => {
                write(from, &self.seat_wire[..n]);
                Some(TunnelRead::Skip)
            }
            MemberResumeStep::Moved(step) => {
                self.switched_to(Some(from), step);
                Some(TunnelRead::Skip)
            }
        }
    }

    /// §12: the creator's grant moved the seat's end to the lane through `member`: the same seat
    /// and session. The tunnel endpoint was rebound in place (`Switched(None)`), or a seat that had
    /// none (its room connection had moved to the creator's tuple) rides the new one; the old path
    /// is left.
    fn switched_to(&mut self, member: Option<SocketAddrV4>, step: ResumeStep) {
        match step {
            ResumeStep::Switched(Some(endpoint)) => self.endpoint = Some(endpoint),
            ResumeStep::Switched(None) => {}
            ResumeStep::Waiting | ResumeStep::Sent => return,
        }
        // A volunteer's tuple is not handed back: the endpoint's next seal names it (`send`).
        // The volunteer lane switches when its proof goes OUT (it has no grant), and the creator
        // may take the member lane's proof first: that lane stays under way, and its grant moves
        // the seat again (`detect` ends it). A member's grant is the creator's word: it ends both.
        if let Some(member) = member { (self.carrier, self.resume) = (member, None); }
        // Only a member's grant is the creator's word; a volunteer's switch is not proven yet.
        self.unproven = member.is_none();
        // Ruling 1407 (core-032-slots): the volunteer resume is not ended here; the core drops the
        // flight it used and keeps a new spare once the resume is no longer due.
        (self.direct, self.switched, self.plain) = (None, true, false);
    }

    /// §4a: the volunteer lane's state on the join's rendezvous goes (path back, switched, or
    /// the seat ends).
    fn end_volunteer(&mut self) {
        if !std::mem::take(&mut self.volunteering) { return; }
        if let Some(worker) = self.worker.as_deref_mut() { worker.with_room(&mut |room| room.end_volunteer_resume()); }
    }

    /// §12 detection, once per full pass: the transport's oldest unacknowledged data (`since`,
    /// None: all acknowledged). Whether the seat's resume is due. Nothing without a session.
    pub(crate) fn detect(&mut self, since: Option<u64>, now: u64) -> bool {
        let due = self.session.as_mut().is_some_and(|session| {
            session.transport_unacked(since);
            session.resume_due(now)
        });
        // The path is back (or the transport never stalled): no lane is asked any more, and the
        // next stall starts with the members again.
        if !due {
            // A switch makes the transport resend, which restarts its clock: not due, yet nothing
            // is acknowledged. A member lane under way is kept over that (its grant may be on its
            // way) until everything is acknowledged or its own give-up time.
            let waiting = since.is_some() && self.resume.as_ref().is_some_and(|lane| !lane.given_up(now));
            if !waiting { self.resume = None; }
            self.lanes = 0;
            // Ruling 1407: the volunteer resume stays (its spare); it ends only with the seat.
        }
        due
    }

    /// Ruling 1407 (core-032-slots), on every full pass while the resume is NOT due: the core keeps
    /// one spare volunteer warm for this seat and never moves it (`volunteer_resume` answers
    /// `Waiting`), so a resume that becomes due uses it at once. `context`: what the seat knew.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn spare_pass(&mut self, now: u64, context: Option<SeatContext>, entropy: &mut dyn FnMut(&mut [u8]) -> bool) {
        if self.session.is_none() { return; }
        if context.is_some() { self.context = context; }
        if self.worker.is_some() && self.context.is_some() { self.volunteer_pass(now, entropy); }
    }

    /// §12, once per full pass while the resume is due (`detect`): the member lane (each other
    /// member in turn) and the volunteer lane on the join's rendezvous (`volunteer_resume`, which
    /// passes from lane to lane itself), together on every pass. The creator takes the first valid
    /// proof; the seat keeps its place, and the first switch ends the other lane. `context`: what
    /// the seat last knew.
    pub(crate) fn resume_pass(&mut self, now: u64, (members, context): (&[SocketAddrV4], Option<SeatContext>), entropy: &mut dyn FnMut(&mut [u8]) -> bool, write: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) {
        if self.session.is_none() { return; }
        if context.is_some() { self.context = context; }
        // §12 (coordinator's order, the creator's first valid proof wins since core 0f27d39): the
        // member lane and the volunteer lane on every pass, together; the first switch ends the
        // other (`switched_to`).
        // Ruling 1407: the seat picks its volunteer itself; the creator's lane list is always empty
        // and is no condition any more. The join's kept worker and what the seat knew are enough.
        let volunteers = self.worker.is_some() && self.context.is_some();
        // Direct → direct first (no helper's bytes), beside the lanes.
        self.direct_pass(now, write);
        self.member_pass(now, members, entropy, write);
        if volunteers && !self.switched { self.volunteer_pass(now, entropy); }
    }

    /// §12 direct → direct: a proof of the creator's room tuple on every pass while the resume is
    /// due (co9: a link silent past the proof's give-up asks again); the core starts none while one is
    /// under way, and `proof_pass` sends its steps again. The tuple is the one ENet joined by for a
    /// direct seat on its clear path, or the creator's tuple a moved seat rides. The creator's
    /// answers come through `seat_path` (`open_from`); `Moved` puts the room connection there.
    fn direct_pass(&mut self, now: u64, write: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) {
        let Some(to) = (if self.plain { Some(self.peer) } else { self.direct }) else { return };
        let Some(session) = self.session.as_mut() else { return };
        let Some(n) = session.start_direct_proof(to, now, &mut self.seat_wire[..]) else { return };
        write(to, &self.seat_wire[..n]);
    }

    /// §12: one member-lane step. The lane under way sends its step again when due; a lane given
    /// up after 1 s makes way for the next member in `members` (their proved tuples, never the one
    /// the room connection rides), with a fresh random route from `entropy`.
    fn member_pass(&mut self, now: u64, members: &[SocketAddrV4], entropy: &mut dyn FnMut(&mut [u8]) -> bool, write: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) {
        if let Some(lane) = self.resume.as_mut().filter(|lane| !lane.given_up(now)) {
            if let Some((to, n)) = lane.resend(now, &mut self.seat_wire[..]) { write(to, &self.seat_wire[..n]); }
            return;
        }
        self.resume = None;
        let riding = if self.direct.is_some() || self.plain { None } else { Some(self.carrier) };
        let lanes: Vec<SocketAddrV4> = members.iter().copied().filter(|member| Some(*member) != riding).collect();
        if lanes.is_empty() || self.context.is_none() { return; }
        let member = lanes[self.lanes % lanes.len()];
        let mut route = [0; 16];
        if !entropy(&mut route) { return; }
        let Some((lane, n)) = MemberResume::start(member, route, now, &mut self.seat_wire[..]) else { return };
        self.lanes = self.lanes.wrapping_add(1);
        write(member, &self.seat_wire[..n]);
        self.resume = Some(lane);
    }

    /// §4a: one volunteer-lane step. The join's rendezvous ticks first (a cookie it was handed
    /// reaches the resume only through its tick), then `volunteer_resume`: the seat's own endpoint
    /// rebound onto the volunteer (`Switched(None)`), or a new one for a seat that has none.
    fn volunteer_pass(&mut self, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool) {
        let (Some(session), Some(worker), Some((room, term, generation, lanes))) = (self.session.as_mut(), self.worker.as_deref_mut(), self.context) else { return };
        worker.tick(now);
        // A plain reborrow for the closure below (the session stays this path's).
        let session: &mut SeatSession = session;
        let mut endpoint = self.endpoint.as_deref_mut();
        let mut step = None;
        // The caller's entropy (the runtime's csrng), as the core's `Entropy` wants it.
        let mut fill = |bytes: &mut [u8]| if entropy(bytes) { Ok(()) } else { Err(std::io::Error::other("no entropy")) };
        worker.with_room(&mut |rendezvous| step = rendezvous.volunteer_resume(session, endpoint.take(), lanes, (room, term, generation), now, &mut fill).ok());
        self.volunteering = true;
        if let Some(step) = step { self.switched_to(None, step); }
    }

    /// The seat's visit ends (`end_visit`), before its closing window: the join's kept worker
    /// goes (§4a), whose DHT node holds the room socket, so the session holds it alone when it is
    /// closed. The tunnel itself stays: a carried guest's disconnect goes through its carrier.
    pub(crate) fn before_closing_window(&mut self) {
        self.end_volunteer();
        self.worker = None;
    }

    /// §4a: whether a volunteer resume is under way on the join's rendezvous.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn volunteering(&self) -> bool { self.volunteering }

    /// §12: the member lane a held seat asks now.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn resuming(&self) -> Option<SocketAddrV4> { self.resume.as_ref().map(MemberResume::member) }

    /// R5: the seat's pair with the creator completed its direct cutover on `to`
    /// (`Pairs::take_creator_direct`): ONE proof of that tuple for the room connection, sent
    /// there. Nothing without a session, while a proof is under way, or on that path already.
    pub(crate) fn cut_over(&mut self, to: SocketAddrV4, now: u64, write: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> bool {
        // A direct seat on its clear path rides the creator's tuple already.
        if self.plain { return false; }
        let Some(session) = self.session.as_mut() else { return false };
        let Some(n) = session.start_direct_proof(to, now, &mut self.seat_wire[..]) else { return false };
        write(to, &self.seat_wire[..n])
    }

    /// Once per full pass: the proof's current step again when it is due (no timer of its own).
    pub(crate) fn proof_pass(&mut self, now: u64, write: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) {
        let Some(session) = self.session.as_mut() else { return };
        if let Some((to, n)) = session.proof_resend(now, &mut self.seat_wire[..]) { write(to, &self.seat_wire[..n]); }
    }

    /// The room connection's path changed since the last call: the transport resends at once
    /// (FFI-CHANGES-paths row 8).
    pub(crate) fn take_switched(&mut self) -> bool { std::mem::take(&mut self.switched) }

    /// Whether the switch just taken came without the creator's word (a volunteer lane's proof
    /// going out): the transport then resends at once and keeps its timeout clock. A member's
    /// grant and a proven direct tuple are the creator's word: they restart it.
    pub(crate) fn take_unproven(&mut self) -> bool { std::mem::take(&mut self.unproven) }

    /// 0.3.2 outside admission (Ruling 1273 A, Ruling 1289 C3): once per full pass after the
    /// Join, the existing refresh opportunity. The core seals a renewal of the route's 60 s
    /// lease only when one is due (28 s after the last) and repeats an unanswered one after its
    /// 2 s query timeout, at most twice; a member's tunnel has no outside lease and seals
    /// nothing. Nothing due is the core's None, not a failure. Whether one was written.
    pub(crate) fn renew(&mut self, now: u64, write: &mut dyn FnMut(SocketAddrV4, &[u8]) -> bool) -> bool {
        if !self.joined { return false; }
        let Some(endpoint) = self.endpoint.as_deref_mut() else { return false };
        let Some((to, n)) = endpoint.seal_volunteer_renewal(now, true, &mut self.wire[..]) else { return false };
        let written = write(to, &self.wire[..n]);
        if written { self.counts.renewals += 1; self.charged(n, now); } else { self.counts.renewal_unsent += 1; }
        written
    }

    /// R1265 D: this end's trace line, when one is due.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn trace(&mut self) -> Option<String> { let counts = self.counts(); counts.line("guest", &mut self.logged) }

    /// R1265 D: this end's counts so far.
    pub(crate) fn counts(&self) -> crate::p2p::carried::TunnelCounts {
        let mut counts = self.counts;
        if let Ok(window) = self.window.try_lock() { (counts.game_admitted, counts.game_dropped) = (window.counts.admitted, window.counts.dropped); }
        counts
    }

    /// The ordinary application Join completed on this connection: the core is told once.
    /// Whether this call told it.
    pub(crate) fn joined(&mut self, now: u64) -> bool {
        if std::mem::replace(&mut self.joined, true) { return false; }
        self.endpoint.as_deref_mut().is_some_and(|endpoint| endpoint.attached(now))
    }
}

impl Drop for GuestTunnel {
    /// §4a: the seat ends: no volunteer resume is left on the join's rendezvous.
    fn drop(&mut self) { self.end_volunteer(); }
}

const _: () = assert!(ADMISSION_DATAGRAM_MAX == crate::model::ADMISSION_MTU as usize);

#[cfg(test)]
mod tests {
    use super::*;
    use eden_mainline_adapter::secure::admission_fixture::{carried_join, CarriedJoin, Side3};

    fn tunnel(join: &mut CarriedJoin) -> Box<GuestTunnel> {
        // The fixture's endpoint is attached already; a product's is attached after its Join.
        let endpoint = std::mem::replace(&mut join.endpoint, carried_join().endpoint);
        GuestTunnel::new(endpoint, join.member_addr)
    }

    /// The carrier forwards the next datagram it got, and the far end `to` reads it.
    fn carry(join: &mut CarriedJoin, to: Side3, now: u64) -> Option<(SocketAddrV4, Vec<u8>)> {
        let (source, packet) = join.next_raw(Side3::Member)?;
        let mut forwarded = [0; ADMISSION_WIRE_MAX];
        let mut out = None;
        join.forwarder.admission_forward(&mut join.carrier_control, now, (source, &packet), &mut forwarded, |to, wire| { out = Some((to, wire.to_vec())); true })?;
        let (dest, wire) = out?;
        assert!(join.send_raw(Side3::Member, dest, &wire));
        join.next_raw(to)
    }

    /// ENet's datagram of the full 1,024 B goes through the carrier to the creator's seat, and the
    /// creator's answer comes back to ENet in full; 1,025 B is refused before anything is written.
    #[test]
    fn enet_datagrams_cross_the_tunnel_both_ways_and_an_oversize_one_is_refused() {
        let mut join = carried_join();
        let mut guest = tunnel(&mut join);
        let now = join.joined_at + 1;
        let mut written = Vec::new();
        assert_eq!(guest.send(now, &[0x11; ADMISSION_DATAGRAM_MAX], &mut |to, wire| { written.push((to, wire.to_vec())); true }), ADMISSION_DATAGRAM_MAX);
        let (to, wire) = written.pop().expect("sealed for the carrier");
        assert_eq!(to, join.member_addr);
        assert!(join.send_raw(Side3::Guest, to, &wire));
        let (from, packet) = carry(&mut join, Side3::Creator, now).expect("the creator got it");
        let (mut scratch, mut plain) = (vec![0; ADMISSION_WIRE_MAX], [0; ADMISSION_DATAGRAM_MAX]);
        assert_eq!(join.creator.open_carried(from, now, &packet, &mut scratch, &mut plain), Some((join.seat, ADMISSION_DATAGRAM_MAX)));
        // The creator's answer.
        let mut sealed = [0; ADMISSION_WIRE_MAX];
        let (to, n) = join.creator.seal_carried(join.seat, now, &[0x22; ADMISSION_DATAGRAM_MAX], &mut sealed).unwrap();
        assert!(join.send_raw(Side3::Creator, to, &sealed[..n]));
        let (from, packet) = carry(&mut join, Side3::Guest, now).expect("the guest got it");
        let mut enet = [0; 1_400];
        assert_eq!(guest.receive(now, from, &packet, &mut enet, &mut |_, _| true), TunnelRead::Deliver(ADMISSION_DATAGRAM_MAX));
        assert_eq!(&enet[..ADMISSION_DATAGRAM_MAX], &[0x22; ADMISSION_DATAGRAM_MAX][..]);
        // One byte over: refused, nothing written.
        let mut written = 0;
        assert_eq!(guest.send(now, &[0x33; ADMISSION_DATAGRAM_MAX + 1], &mut |_, _| { written += 1; true }), 0);
        assert_eq!(written, 0);
        // R1265 D: one sealed and written, one over the size, one read and opened.
        let counts = guest.counts();
        assert_eq!((counts.sealed, counts.oversize, counts.read, counts.opened, counts.unopened, counts.unsent), (1, 1, 1, 1, 0, 0));
        // A datagram the socket does not write is counted and reported as unsent to ENet.
        assert_eq!(guest.send(now, &[0x34; 10], &mut |_, _| false), 0);
        assert_eq!(guest.counts().unsent, 1);
        // One trace line for the change, then none until the next one.
        assert!(guest.trace().is_some_and(|line| line.starts_with("p2p admission tunnel side=guest ") && line.contains(" unsent=1 ")));
        assert!(guest.trace().is_none());
    }

    /// From the carrier only tunnel datagrams reach ENet: anything else from that tuple is dropped
    /// (Skip), and a tunnel datagram from another source is not the tunnel's (NotMine).
    #[test]
    fn only_the_carriers_tunnel_datagrams_reach_enet() {
        let mut join = carried_join();
        let mut guest = tunnel(&mut join);
        let now = join.joined_at + 1;
        let carrier = guest.carrier();
        let mut enet = [0; 1_400];
        // An ENet command or a room packet straight from the carrier's tuple.
        assert_eq!(guest.receive(now, carrier, &[0x80, 0, 0x12, 0x34], &mut enet, &mut |_, _| true), TunnelRead::Skip);
        assert_eq!(guest.counts().foreign, 1, "counted, never ENet's");
        // A pair datagram of the carrier's own links is not ENet either, and is left for the links.
        assert_eq!(guest.receive(now, carrier, b"EDMT\x02 pair", &mut enet, &mut |_, _| true), TunnelRead::NotMine);
        // A real tunnel datagram replayed from a stranger.
        let mut sealed = [0; ADMISSION_WIRE_MAX];
        let (to, n) = join.creator.seal_carried(join.seat, now, &[0x44; 32], &mut sealed).unwrap();
        assert!(join.send_raw(Side3::Creator, to, &sealed[..n]));
        let (_, packet) = carry(&mut join, Side3::Guest, now).unwrap();
        let stranger = SocketAddrV4::new(std::net::Ipv4Addr::new(198, 51, 100, 9), 40_009);
        assert_eq!(guest.receive(now, stranger, &packet, &mut enet, &mut |_, _| true), TunnelRead::NotMine);
        // The same from the carrier opens once; the replay is dropped.
        assert_eq!(guest.receive(now, carrier, &packet, &mut enet, &mut |_, _| true), TunnelRead::Deliver(32));
        assert_eq!(guest.receive(now, carrier, &packet, &mut enet, &mut |_, _| true), TunnelRead::Skip);
        // R1265 D: both tries were read from the carrier; the replay is the one not opened.
        assert_eq!(guest.counts().read, 2);
        assert_eq!((guest.counts().opened, guest.counts().unopened), (1, 1));
        // The core is told of the Join once, however often the room socket sees it Joined.
        guest.joined(now);
        assert!(!guest.joined(now));
    }

    /// Ruling 1273 A on a member's tunnel: there is no outside lease, so the pass's renewal
    /// opportunity writes nothing and counts nothing, before and after the Join, and the
    /// member's tunnel datagrams still reach ENet.
    #[test]
    fn a_members_tunnel_has_no_lease_to_renew() {
        let mut join = carried_join();
        let mut guest = tunnel(&mut join);
        let now = join.joined_at + 1;
        let mut written = 0;
        assert!(!guest.renew(now, &mut |_, _| { written += 1; true }), "not before the Join");
        guest.joined(now);
        assert!(!guest.renew(now, &mut |_, _| { written += 1; true }));
        assert_eq!(written, 0);
        let mut sealed = [0; ADMISSION_WIRE_MAX];
        let (to, n) = join.creator.seal_carried(join.seat, now, &[0x45; 16], &mut sealed).unwrap();
        assert!(join.send_raw(Side3::Creator, to, &sealed[..n]));
        let (from, packet) = carry(&mut join, Side3::Guest, now).unwrap();
        let mut enet = [0; 1_400];
        assert_eq!(guest.receive(now, from, &packet, &mut enet, &mut |_, _| true), TunnelRead::Deliver(16));
        // A whole refresh opportunity later there is still nothing to renew.
        assert!(!guest.renew(now + 28_000, &mut |_, _| { written += 1; true }));
        assert_eq!(written, 0);
        let counts = guest.counts();
        assert_eq!((counts.renewals, counts.renewal_unsent, counts.renewal_acks), (0, 0, 0));
    }
    /// Ruling 1333 C: what the guest writes into its tunnel is charged to the up window its room
    /// transport asks: after twenty full datagrams little game room is left, and a room packet
    /// that does not fit is refused and counted.
    #[test]
    fn what_the_guest_writes_is_charged_to_the_window_its_transport_asks() {
        use crate::p2p::tunnel_budget::{COPY_OVERHEAD, GAME_SHARE, IP_UDP};
        let mut join = carried_join();
        let mut guest = tunnel(&mut join);
        let window = guest.game_window();
        let now = join.joined_at + 1;
        for _ in 0..20 { assert_eq!(guest.send(now, &[0x12; ADMISSION_DATAGRAM_MAX], &mut |_, _| true), ADMISSION_DATAGRAM_MAX); }
        let room = GAME_SHARE.saturating_sub(20 * (ADMISSION_DATAGRAM_MAX + IP_UDP)) / (200 + COPY_OVERHEAD);
        let admitted = (0..2_000).take_while(|_| window.admit(200, now)).count();
        assert!(admitted <= room, "{admitted} admitted, at most {room} fit beside what was written");
        assert_eq!((guest.counts().game_admitted, guest.counts().game_dropped), (admitted as u32, 1));
    }

    type Writes = Vec<(SocketAddrV4, Vec<u8>)>;

    /// The guest's ENet datagram `payload` through its room connection: what the room socket wrote.
    fn guest_send(guest: &mut GuestTunnel, now: u64, payload: &[u8]) -> Writes {
        let mut writes = Vec::new();
        assert_eq!(guest.send(now, payload, &mut |to, wire| { writes.push((to, wire.to_vec())); true }), payload.len());
        writes
    }

    /// The creator's room socket gate and its worker's pass (`Carried`): a datagram read from
    /// `from` is offered as the gate does, then pumped. What the pump wrote.
    fn creator_reads(join: &mut CarriedJoin, carried: &crate::p2p::carried::Carried, (from, packet): (SocketAddrV4, Vec<u8>), now: u64) -> ((usize, usize), Writes) {
        let kept = if packet.starts_with(b"EDRA") { carried.offer(from, &packet) } else { carried.offer_seat_path(from, &packet) };
        assert!(kept, "the creator's gate keeps it for the worker");
        let mut writes = Vec::new();
        let pumped = carried.pump(&mut join.creator, now, &mut |to, wire| { writes.push((to, wire.to_vec())); true });
        (pumped, writes)
    }

    /// R5 (co11): the carried seat's pair with the creator completed its direct cutover. The room
    /// connection proves the creator's tuple ONCE (cookie, challenge, echo), through the creator's
    /// room socket gate and carried queue (R1); ENet's datagrams stay on the tunnel until the
    /// creator sends on the proven tuple (R2), then ride it both ways. The tunnel endpoint is
    /// dropped and the helper's tunnel carries 0 B for the seat from then on. Same seat.
    #[test]
    fn r5_the_creator_pairs_cutover_moves_the_room_connection_off_the_tunnel() {
        let mut join = carried_join();
        join.roster();
        let session = join.guest_session.take();
        assert!(session.is_some(), "the carried seat's session");
        let mut guest = tunnel(&mut join).with_session(session);
        guest.joined(join.joined_at);
        let carried = crate::p2p::carried::Carried::default();
        let local = carried.add(join.seat.get(), false).unwrap();
        let (now, creator, seat_tuple) = (join.joined_at + 10_000, join.creator_addr, join.guest_addr);
        let mut enet = [0; 1_400];

        // On the tunnel: through the carrier to ENet's local address for the seat.
        let (to, wire) = guest_send(&mut guest, now, b"tunnel").pop().unwrap();
        assert_eq!(to, join.member_addr);
        assert!(join.send_raw(Side3::Guest, to, &wire));
        let read = carry(&mut join, Side3::Creator, now).unwrap();
        assert_eq!(creator_reads(&mut join, &carried, read, now).0, (1, 0));
        assert_eq!(carried.take_for_enet(&mut enet), Some((local, 6)));
        let sealed = guest.counts().sealed;

        // The cutover: one proof, never a second beside it.
        let mut sent = Vec::new();
        assert!(guest.cut_over(creator, now, &mut |to, wire| { sent.push((to, wire.to_vec())); true }));
        assert!(!guest.cut_over(creator, now, &mut |_, _| true), "never a second proof beside it");
        // The first datagram is lost: the pass sends it again 250 ms later, and no sooner.
        sent.clear();
        guest.proof_pass(now + 100, &mut |to, wire| { sent.push((to, wire.to_vec())); true });
        assert!(sent.is_empty(), "250 ms apart");
        guest.proof_pass(now + 250, &mut |to, wire| { sent.push((to, wire.to_vec())); true });
        assert_eq!(sent.len(), 1, "the proof's first step again");
        for step in 0..3 {
            let (to, wire) = sent.pop().expect("a proof step for the creator");
            assert_eq!(to, creator, "every proof step goes to the creator's tuple");
            assert!(join.send_raw(Side3::Guest, to, &wire));
            let read = join.next_raw(Side3::Creator).unwrap();
            assert_eq!(creator_reads(&mut join, &carried, read, now).0, (0, 0), "nothing reaches ENet before the proof");
            assert!(carried.take_for_enet(&mut enet).is_none());
            // The echo (the third step) moves the creator's end; nothing answers it.
            if step == 2 { break; }
            let (from, answer) = join.next_raw(Side3::Guest).expect("the core's own answer");
            assert_eq!(from, creator);
            assert_eq!(guest.receive(now, from, &answer, &mut enet, &mut |to, wire| { sent.push((to, wire.to_vec())); true }), TunnelRead::Skip);
        }
        assert_eq!(guest.direct(), None, "the seat has not switched before the creator sent on the path");

        // ENet answers the seat: sealed for the seat's own tuple, never the carrier's.
        assert!(carried.send_from_enet(local, b"room copy"));
        let mut writes = Vec::new();
        assert_eq!(carried.pump(&mut join.creator, now + 1, &mut |to, wire| { writes.push((to, wire.to_vec())); true }), (0, 1));
        let (to, wire) = writes.pop().unwrap();
        assert_eq!(to, seat_tuple, "the creator sends on the proven tuple");
        assert!(join.send_raw(Side3::Creator, to, &wire));
        let (from, packet) = join.next_raw(Side3::Guest).unwrap();
        assert_eq!(guest.receive(now + 1, from, &packet, &mut enet, &mut |_, _| panic!("no answer to room traffic")), TunnelRead::Deliver(9));
        assert_eq!(&enet[..9], b"room copy");
        assert_eq!((guest.direct(), guest.take_switched(), guest.take_switched()), (Some(creator), true, false), "moved once; the transport resends once");
        assert!(!guest.take_unproven(), "the creator's own datagram on the proven tuple: its word");

        // The seat's room traffic on the direct path, opened for the same seat's ENet address.
        for n in 0..3u8 {
            let writes = guest_send(&mut guest, now + 2, &[b'g', n]);
            assert!(writes.iter().all(|(to, _)| *to == creator), "nothing to the carrier");
            let (to, wire) = writes.into_iter().next().unwrap();
            assert!(join.send_raw(Side3::Guest, to, &wire));
            let read = join.next_raw(Side3::Creator).unwrap();
            assert_eq!(creator_reads(&mut join, &carried, read, now + 2).0, (1, 0));
            assert_eq!(carried.take_for_enet(&mut enet), Some((local, 2)));
        }
        assert_eq!(guest.counts().sealed, sealed, "the helper's tunnel carried 0 B for the seat after the move");
        assert!(join.next_raw(Side3::Member).is_none(), "nothing reached the carrier");
        assert_eq!(carried.seat_of(local), Some(join.seat.get()), "the same seat");
        assert!(!guest.cut_over(creator, now + 5, &mut |_, _| true), "already on that path");
    }

    /// One resume turn of the room socket's pass: what it wrote.
    fn resume_turn(guest: &mut GuestTunnel, at: u64, members: &[SocketAddrV4], context: Option<SeatContext>) -> Writes {
        let mut writes = Vec::new();
        guest.resume_pass(at, (members, context), &mut |bytes| { bytes.fill(0x77); true }, &mut |to, wire| { writes.push((to, wire.to_vec())); true });
        writes
    }

    /// §12, one lane at a time per seat: once the transport's own acknowledgements stall for the
    /// detection time, the seat asks ONE member lane (never the carrier it rides), sends that step
    /// again 250 ms apart at most three times, and a lane not granted within 1 s makes way for the
    /// next member. A datagram of no resume step from that member changes nothing, and once the
    /// path is back no lane is asked. The seat keeps its place throughout: the same tunnel, the
    /// same ENet address, and the creator's room traffic still opens on it (no rejoin).
    #[test]
    fn a_stalled_seat_asks_one_member_lane_at_a_time_and_keeps_its_seat() {
        let mut join = carried_join();
        join.roster();
        let session = join.guest_session.take();
        let mut guest = tunnel(&mut join).with_session(session);
        let (carrier, now) = (join.member_addr, join.joined_at + 10_000);
        let lane = |last: u8| SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, last), 4_000 + u16::from(last));
        let members = [carrier, lane(21), lane(22)];
        let context = seat_context(&join, ResumeLanes::default());
        assert!(!guest.detect(None, now), "everything acknowledged");
        assert!(!guest.detect(Some(now), now + 499), "not before the detection time");
        let at = now + 500;
        assert!(guest.detect(Some(now), at));
        let asked = resume_turn(&mut guest, at, &members, context);
        assert_eq!(asked.len(), 1, "one lane");
        assert!(asked[0].0 == lane(21) && asked[0].1.starts_with(b"EDRA"), "the first member that is not the carrier, asked by an EDRA ask");
        assert_eq!(guest.resuming(), Some(lane(21)));
        let sends = |guest: &mut GuestTunnel, at| resume_turn(guest, at, &members, context).iter().filter(|(to, _)| *to == lane(21)).count();
        assert_eq!(sends(&mut guest, at + 100), 0, "250 ms apart");
        assert_eq!(sends(&mut guest, at + 250), 1);
        assert_eq!(sends(&mut guest, at + 500), 1);
        assert_eq!(sends(&mut guest, at + 750), 0, "three sends at most");
        // A datagram of no resume step from the lane: nothing moves, and it is no tunnel datagram.
        let mut forged = vec![0; 80];
        forged[..6].copy_from_slice(b"EDRA\x01\x01");
        let mut enet = [0; 1_400];
        assert_eq!(guest.receive(at + 800, lane(21), &forged, &mut enet, &mut |_, _| panic!("nothing answers it")), TunnelRead::NotMine);
        assert_eq!((guest.resuming(), guest.carrier(), guest.take_switched()), (Some(lane(21)), carrier, false));
        // Not granted within 1 s: the next member, one lane again.
        let asked = resume_turn(&mut guest, at + 1_000, &members, context);
        assert_eq!(asked.iter().map(|(to, _)| *to).collect::<Vec<_>>(), [lane(22)]);
        // The seat kept its place: the creator's room traffic still opens on the same tunnel.
        let mut sealed = [0; ADMISSION_WIRE_MAX];
        let (to, n) = join.creator.seal_carried(join.seat, at + 1_000, &[0x46; 16], &mut sealed).unwrap();
        assert!(join.send_raw(Side3::Creator, to, &sealed[..n]));
        let (from, packet) = carry(&mut join, Side3::Guest, at + 1_000).unwrap();
        assert_eq!(guest.receive(at + 1_000, from, &packet, &mut enet, &mut |_, _| true), TunnelRead::Deliver(16));
        assert_eq!((guest.carrier(), guest.peer()), (carrier, carrier), "the same room connection");
        // The path is back: no lane is asked any more.
        assert!(!guest.detect(None, at + 1_100));
        assert_eq!(guest.resuming(), None);
    }

    /// §12 (binding: every seat holds its session, direct ones included): a direct seat's room
    /// path. On its clear path it takes nothing of ENet's or the room socket's (nothing sealed,
    /// the creator's datagrams pass on, no R5 proof: it rides the creator's tuple already), yet a
    /// stall starts a member lane as a carried seat's does, with no endpoint to rebind (the grant
    /// gives it one).
    #[test]
    fn a_direct_seat_holds_its_session_on_its_clear_path_and_resumes_like_a_carried_one() {
        let mut join = carried_join();
        join.roster();
        let session = join.guest_session.take();
        let creator = join.creator_addr;
        let mut route = GuestTunnel::plain(creator).with_session(session);
        assert!(!route.carries() && !route.owns(creator), "ENet's datagrams go as before");
        let mut enet = [0; 1_400];
        assert_eq!(route.receive(10, creator, &[0x80, 0, 0x12, 0x34], &mut enet, &mut |_, _| panic!("nothing answers")), TunnelRead::NotMine);
        assert!(!route.cut_over(creator, 10, &mut |_, _| panic!("no proof")), "it rides the creator's tuple already");
        let now = join.joined_at + 10_000;
        assert!(route.detect(Some(now), now + 500));
        let lane = SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 31), 4_031);
        let context = seat_context(&join, ResumeLanes::default());
        let asked = resume_turn(&mut route, now + 500, &[lane], context);
        assert_eq!(asked.iter().map(|(to, _)| *to).collect::<Vec<_>>(), [creator, lane], "the creator's tuple first (direct to direct), then the member lane");
        assert_eq!((route.resuming(), route.carries()), (Some(lane), false), "on its clear path until a grant");
    }

    /// What a seat last knew for its resume, from the carried join, with `lanes`.
    fn seat_context(join: &CarriedJoin, lanes: ResumeLanes) -> Option<SeatContext> {
        let grant = join.guest_control.grant();
        Some((grant.room, grant.coordinator_generation, join.creator.roster_generation().unwrap(), lanes))
    }

    /// The join's rendezvous as the runtime keeps it, with what the gate handed it and its ticks.
    struct Kept { room: Box<SecureRendezvous>, seen: std::rc::Rc<std::cell::RefCell<(u32, Writes)>> }

    impl JoinWorker for Kept {
        fn tick(&mut self, _: u64) { self.seen.borrow_mut().0 += 1; }
        fn offer(&mut self, from: SocketAddrV4, datagram: &[u8]) -> bool { self.seen.borrow_mut().1.push((from, datagram.to_vec())); true }
        fn with_room(&mut self, call: &mut dyn FnMut(&mut SecureRendezvous)) { call(&mut self.room); }
    }

    /// §12/§4a, lanes in parallel (the creator's first valid proof wins): on the stall's first
    /// pass the seat asks the other member's lane AND the volunteer lane on the JOIN's own
    /// rendezvous (kept after the handoff): it ticks, and (Ruling 1407) the core picks the volunteer
    /// itself, never the creator's listed lane. While that resume is under way, the volunteer's resume
    /// datagrams go to the rendezvous, never to ENet. Ruling 1407: once the path is back the
    /// volunteer resume stays (the core's spare); on every pass that is not due the seat keeps
    /// asking the core (`spare_pass`, the rendezvous ticks), and the volunteer's datagrams still
    /// go to the rendezvous. Only the seat's end ends it.
    #[test]
    fn a_stalled_seat_asks_the_member_and_the_volunteer_lane_on_the_same_pass() {
        use eden_mainline_adapter::secure::member_control::ResumeLane;
        let mut join = carried_join();
        join.roster();
        let session = join.guest_session.take();
        let seen = std::rc::Rc::new(std::cell::RefCell::new((0, Writes::new())));
        let room = std::mem::replace(&mut join.guest, carried_join().guest);
        let mut guest = tunnel(&mut join).with_session(session).with_worker(Some(Box::new(Kept { room, seen: seen.clone() })));
        let volunteer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(at_volunteer) = volunteer.local_addr().unwrap() else { panic!("an IPv4 socket") };
        let context = seat_context(&join, ResumeLanes::new([ResumeLane { volunteer: at_volunteer, id: [7; 20] }]));
        let member = SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 21), 4_021);
        let members = [join.member_addr, member];
        let now = join.joined_at + 10_000;
        assert!(guest.detect(Some(now), now + 500));
        // One pass: the other member's lane (never the carrier it rides) and the volunteer resume.
        let asked = resume_turn(&mut guest, now + 500, &members, context);
        assert_eq!(asked.iter().map(|(to, _)| *to).collect::<Vec<_>>(), [member], "the member's ask; the rendezvous sends its own");
        assert!(guest.volunteering() && guest.resuming() == Some(member), "both lanes on the same pass");
        assert_eq!(seen.borrow().0, 1, "the join's rendezvous ticked first");
        // Ruling 1407: the creator's lane list is no longer read (the seat picks its volunteer from
        // the directory itself), so nothing goes to the listed lane.
        let mut selector = [0; 2_048];
        volunteer.set_read_timeout(Some(std::time::Duration::from_millis(200))).unwrap();
        assert!(volunteer.recv_from(&mut selector).is_err(), "no Selector to the creator's listed lane");
        // A volunteer's answer goes to the rendezvous while the resume is under way.
        let mut cookie = vec![0u8; 64];
        cookie[..8].copy_from_slice(b"EDRA\x01\x02\x00\x00");
        let mut enet = [0; 1_400];
        assert_eq!(guest.receive(now + 600, at_volunteer, &cookie, &mut enet, &mut |_, _| panic!("nothing answers it here")), TunnelRead::Skip);
        assert_eq!(seen.borrow().1.iter().map(|(from, _)| *from).collect::<Vec<_>>(), [at_volunteer]);
        // The path is back: the volunteer resume stays, the next pass keeps the spare warm, and
        // the volunteer's datagrams still go to the rendezvous.
        assert!(!guest.detect(None, now + 700));
        assert!(guest.volunteering(), "the spare stays");
        guest.spare_pass(now + 750, context, &mut |bytes| { bytes.fill(0x77); true });
        assert_eq!(seen.borrow().0, 2, "the join's rendezvous ticked on the pass that was not due");
        assert_eq!(guest.receive(now + 800, at_volunteer, &cookie, &mut enet, &mut |_, _| panic!("nothing answers it")), TunnelRead::Skip);
        assert_eq!(seen.borrow().1.len(), 2);
        // The seat ends: only now the volunteer resume goes.
        guest.before_closing_window();
        assert!(!guest.volunteering());
    }

    /// Ruling 1407 (R1407b, as Eden 0bb8e964e0): a seated player's spare volunteer is looked up on
    /// the join's rendezvous on every pass, not only during a resume, and that volunteer is one
    /// the creator never listed. Its Cookie (EDRA kind 2, 64 B) must reach the rendezvous while the
    /// seat is simply seated: no stall, no resume due, any volunteer address.
    #[test]
    fn a_seated_players_volunteer_cookie_reaches_its_rendezvous_without_a_resume() {
        let mut join = carried_join();
        join.roster();
        let session = join.guest_session.take();
        let seen = std::rc::Rc::new(std::cell::RefCell::new((0, Writes::new())));
        let room = std::mem::replace(&mut join.guest, carried_join().guest);
        let mut guest = tunnel(&mut join).with_session(session).with_worker(Some(Box::new(Kept { room, seen: seen.clone() })));
        let volunteer = SocketAddrV4::new(std::net::Ipv4Addr::new(198, 51, 100, 77), 40_077);
        let now = join.joined_at + 10_000;
        assert!(!guest.detect(None, now), "seated, nothing unacknowledged: no resume");
        let mut cookie = vec![0u8; 64];
        cookie[..8].copy_from_slice(b"EDRA\x01\x02\x00\x00");
        let mut enet = [0; 1_400];
        assert_eq!(guest.receive(now + 10, volunteer, &cookie, &mut enet, &mut |_, _| panic!("nothing answers it here")), TunnelRead::Skip);
        assert_eq!(seen.borrow().1.iter().map(|(from, _)| *from).collect::<Vec<_>>(), [volunteer], "the cookie went to the rendezvous");
        // Sealed room traffic (kind 5) is never the rendezvous's.
        let mut sealed = cookie.clone();
        sealed[5] = SEALED_KIND;
        assert_ne!(guest.receive(now + 20, volunteer, &sealed, &mut enet, &mut |_, _| true), TunnelRead::Skip);
        assert_eq!(seen.borrow().1.len(), 1);
    }

    /// §4a fault (reader's check): the lane the room connection rides is also in the creator's
    /// lane list, and the resume stays due until ENet's data is acknowledged again. The room
    /// traffic that lane carries (EDRA kind 5, Sealed) must still reach ENet then; only the
    /// resume's own kinds (the volunteer's cookie) go to the join's rendezvous, and only while a
    /// volunteer resume is under way.
    #[test]
    fn the_lane_it_rides_reaches_enet_while_the_resume_is_still_due() {
        use eden_mainline_adapter::secure::member_control::ResumeLane;
        let mut join = carried_join();
        join.roster();
        let session = join.guest_session.take();
        let seen = std::rc::Rc::new(std::cell::RefCell::new((0, Writes::new())));
        // The fixture keeps the guest's room socket (the carrier forwards to it, and `carry` reads
        // it); the kept rendezvous here is another join's, which this test only hands datagrams to.
        let room = carried_join().guest;
        let mut guest = tunnel(&mut join).with_session(session).with_worker(Some(Box::new(Kept { room, seen: seen.clone() })));
        let rides = join.member_addr;
        let context = seat_context(&join, ResumeLanes::new([ResumeLane { volunteer: rides, id: [9; 20] }]));
        let now = join.joined_at + 10_000;
        assert!(guest.detect(Some(now), now + 500));
        // No other member: the volunteer lane, on the lane it rides (its Selector is dropped here).
        resume_turn(&mut guest, now + 500, &[rides], context);
        assert!(guest.volunteering());
        while join.next_raw(Side3::Member).is_some() {}
        // The creator's room traffic through that lane, while the resume is still due.
        let mut sealed = [0; ADMISSION_WIRE_MAX];
        let (to, n) = join.creator.seal_carried(join.seat, now + 600, &[0x47; 16], &mut sealed).unwrap();
        assert!(join.send_raw(Side3::Creator, to, &sealed[..n]));
        let (from, packet) = carry(&mut join, Side3::Guest, now + 600).unwrap();
        assert_eq!(from, rides);
        assert!(guest.detect(Some(now), now + 600), "still due");
        let mut enet = [0; 1_400];
        assert_eq!(guest.receive(now + 600, from, &packet, &mut enet, &mut |_, _| true), TunnelRead::Deliver(16), "room traffic reaches ENet");
        assert!(seen.borrow().1.is_empty(), "nothing of it went to the rendezvous");
        // The volunteer's cookie (kind 2) is the resume's.
        let mut cookie = vec![0u8; 64];
        cookie[..8].copy_from_slice(b"EDRA\x01\x02\x00\x00");
        assert_eq!(guest.receive(now + 650, rides, &cookie, &mut enet, &mut |_, _| panic!("nothing answers it here")), TunnelRead::Skip);
        assert_eq!(seen.borrow().1.len(), 1);
    }

    /// §12/§4a (reader's check): the volunteer lane moves the seat's end when its proof goes OUT
    /// (that lane has no grant), yet the creator takes the first valid proof, which may be the
    /// member lane's. So the member lane under way outlives the volunteer lane's switch, and the
    /// passes after it on which the transport still has unacknowledged data: its grant can still
    /// move the seat to where the creator sends. It ends with its own give-up time (or when
    /// everything is acknowledged, as before). The core's step is handed in as `volunteer_pass`
    /// hands it on: no volunteer answers in this test.
    #[test]
    fn the_member_lane_outlives_the_volunteer_lanes_switch_until_its_own_give_up_time() {
        use eden_mainline_adapter::secure::member_control::ResumeLane;
        let mut join = carried_join();
        join.roster();
        let session = join.guest_session.take();
        let seen = std::rc::Rc::new(std::cell::RefCell::new((0, Writes::new())));
        let mut guest = tunnel(&mut join).with_session(session).with_worker(Some(Box::new(Kept { room: carried_join().guest, seen })));
        let volunteer = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let std::net::SocketAddr::V4(at_volunteer) = volunteer.local_addr().unwrap() else { panic!("an IPv4 socket") };
        let context = seat_context(&join, ResumeLanes::new([ResumeLane { volunteer: at_volunteer, id: [7; 20] }]));
        let member = SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 21), 4_021);
        let members = [join.member_addr, member];
        let now = join.joined_at + 10_000;
        assert!(guest.detect(Some(now), now + 500));
        resume_turn(&mut guest, now + 500, &members, context);
        assert!(guest.volunteering() && guest.resuming() == Some(member), "both lanes on the same pass");
        // The volunteer lane's proof went out: the seat's end is on that lane.
        guest.switched_to(None, ResumeStep::Switched(None));
        assert!(guest.take_switched(), "the transport resends at once");
        assert!(guest.take_unproven(), "without the creator's word: the transport's timeout clock keeps running");
        assert_eq!(guest.resuming(), Some(member), "the member lane's grant may still come");
        // The resend restarts the transport's clock: not due again yet, and nothing acknowledged.
        assert!(!guest.detect(Some(now + 510), now + 520));
        assert_eq!(guest.resuming(), Some(member), "still that lane");
        // The lane's own give-up time (1 s after its ask).
        assert!(!guest.detect(Some(now + 1_400), now + 1_500));
        assert_eq!(guest.resuming(), None);
    }

    /// §12 direct → direct (the core's "→ direct" cell): a direct seat's stall first proves the
    /// creator's room tuple (the address ENet joined by), ONCE per stall, with no helper's bytes.
    /// The creator answers on its own (cookie, challenge); the echo moves the creator's end, and
    /// its next room datagram moves the seat's: from then on ENet's datagrams go sealed to that
    /// tuple, both ways, the same seat.
    #[test]
    fn a_direct_seats_stall_proves_the_creators_tuple_first_and_rides_it_sealed() {
        let mut join = carried_join();
        join.roster();
        let session = join.guest_session.take();
        let (creator, seat_tuple) = (join.creator_addr, join.guest_addr);
        let mut route = GuestTunnel::plain(creator).with_session(session);
        let carried = crate::p2p::carried::Carried::default();
        let local = carried.add(join.seat.get(), false).unwrap();
        let context = seat_context(&join, ResumeLanes::default());
        let now = join.joined_at + 10_000;
        assert!(route.detect(Some(now), now + 500));
        let mut sent = resume_turn(&mut route, now + 500, &[], context);
        assert_eq!(sent.iter().map(|(to, _)| *to).collect::<Vec<_>>(), [creator], "the creator's tuple first");
        assert!(resume_turn(&mut route, now + 510, &[], context).is_empty(), "once per stall");
        let mut enet = [0; 1_400];
        for step in 0..3 {
            let (to, wire) = sent.pop().expect("a proof step for the creator");
            assert_eq!(to, creator);
            assert!(join.send_raw(Side3::Guest, to, &wire));
            let read = join.next_raw(Side3::Creator).unwrap();
            assert_eq!(creator_reads(&mut join, &carried, read, now + 510).0, (0, 0), "nothing reaches ENet before the proof");
            if step == 2 { break; }
            let (from, answer) = join.next_raw(Side3::Guest).expect("the core's own answer");
            assert_eq!(route.receive(now + 510, from, &answer, &mut enet, &mut |to, wire| { sent.push((to, wire.to_vec())); true }), TunnelRead::Skip);
        }
        assert!(!route.carries(), "still on its clear path until the creator sends on the proven tuple");
        // The creator's room traffic on the proven tuple moves the seat's end.
        assert!(carried.send_from_enet(local, b"room copy"));
        let mut writes = Vec::new();
        assert_eq!(carried.pump(&mut join.creator, now + 520, &mut |to, wire| { writes.push((to, wire.to_vec())); true }), (0, 1));
        let (to, wire) = writes.pop().unwrap();
        assert_eq!(to, seat_tuple);
        assert!(join.send_raw(Side3::Creator, to, &wire));
        let (from, packet) = join.next_raw(Side3::Guest).unwrap();
        assert_eq!(route.receive(now + 520, from, &packet, &mut enet, &mut |_, _| panic!("no answer to room traffic")), TunnelRead::Deliver(9));
        assert_eq!((route.carries(), route.direct(), route.take_switched()), (true, Some(creator), true));
        // ENet's datagrams now go sealed to the creator's tuple and reach the same seat.
        let writes = guest_send(&mut route, now + 530, b"up");
        assert_eq!(writes.iter().map(|(to, _)| *to).collect::<Vec<_>>(), [creator]);
        let (to, wire) = writes.into_iter().next().unwrap();
        assert!(join.send_raw(Side3::Guest, to, &wire));
        let read = join.next_raw(Side3::Creator).unwrap();
        assert_eq!(creator_reads(&mut join, &carried, read, now + 530).0, (1, 0));
        assert_eq!(carried.take_for_enet(&mut enet), Some((local, 2)));
    }

    /// co9 (Wi-Fi gone for three seconds): a direct seat whose own link stayed silent past its
    /// proof's give-up (1 s) asks again on the next pass while the resume is due: a fresh proof
    /// of the creator's tuple, which the creator answers. In a room of two there is no member to
    /// go through, so without it the seat would be lost.
    #[test]
    fn a_direct_seat_silent_past_its_proofs_give_up_asks_again() {
        let mut join = carried_join();
        join.roster();
        let session = join.guest_session.take();
        let creator = join.creator_addr;
        let mut route = GuestTunnel::plain(creator).with_session(session);
        let carried = crate::p2p::carried::Carried::default();
        let _local = carried.add(join.seat.get(), false).unwrap();
        let context = seat_context(&join, ResumeLanes::default());
        let now = join.joined_at + 10_000;
        assert!(route.detect(Some(now), now + 500));
        let lost = resume_turn(&mut route, now + 500, &[], context);
        assert_eq!(lost.iter().map(|(to, _)| *to).collect::<Vec<_>>(), [creator], "the first proof, lost in the silence");
        assert!(resume_turn(&mut route, now + 510, &[], context).is_empty(), "none while that one is under way");
        assert!(route.detect(Some(now), now + 3_500));
        let again = resume_turn(&mut route, now + 3_500, &[], context);
        assert_eq!(again.iter().map(|(to, _)| *to).collect::<Vec<_>>(), [creator], "asked again after the silence");
        let (to, wire) = again.into_iter().next().unwrap();
        assert!(join.send_raw(Side3::Guest, to, &wire));
        let read = join.next_raw(Side3::Creator).unwrap();
        assert_eq!(creator_reads(&mut join, &carried, read, now + 3_500).0, (0, 0), "nothing reaches ENet before the proof");
        assert!(join.next_raw(Side3::Guest).is_some(), "the creator answers the fresh proof");
    }

    /// Coordinator (0.3.2 has no seat-keeping takeover): a seat whose join gave no session behaves
    /// exactly as today. Its stall is never due here, no resume or direct-proof datagram is ever
    /// sent, the cutover starts nothing, and the creator's datagrams pass on as before.
    #[test]
    fn a_seat_without_a_session_never_sends_a_resume_datagram() {
        let mut join = carried_join();
        join.roster();
        let creator = join.creator_addr;
        let lane = SocketAddrV4::new(std::net::Ipv4Addr::new(192, 0, 2, 31), 4_031);
        let context = seat_context(&join, ResumeLanes::default());
        let now = join.joined_at + 10_000;
        for mut route in [GuestTunnel::plain(creator), tunnel(&mut join)] {
            assert!(!route.detect(Some(now), now + 5_000), "never due without a session");
            assert!(resume_turn(&mut route, now + 5_000, &[lane], context).is_empty(), "no resume datagram");
            assert!(!route.cut_over(creator, now + 5_000, &mut |_, _| panic!("no proof")));
            route.proof_pass(now + 5_250, &mut |_, _| panic!("no proof step"));
            assert!(route.resuming().is_none() && !route.volunteering() && route.direct().is_none());
        }
        let mut route = GuestTunnel::plain(creator);
        let mut enet = [0; 1_400];
        assert_eq!(route.receive(now, creator, &[0x80, 0, 0x12, 0x34], &mut enet, &mut |_, _| panic!("nothing answers")), TunnelRead::NotMine, "the creator's datagrams pass on");
    }

    /// The room socket as the runtime's `BoundUdp` holds it: a descriptor, -1 once the closing
    /// window's last step took it, and closed by the last holder's drop otherwise. `closes`
    /// counts every close.
    #[derive(Debug)]
    struct RoomSocket { fd: i32, closes: Arc<std::sync::atomic::AtomicUsize> }

    impl Drop for RoomSocket {
        fn drop(&mut self) {
            if self.fd >= 0 { self.closes.fetch_add(1, std::sync::atomic::Ordering::SeqCst); }
        }
    }

    /// The runtime's `Shim`: the DHT node's view of the room socket, a clone of its `Arc`.
    #[derive(Debug)]
    // Held only to keep the room socket's Arc alive, as the runtime's Shim does.
    struct Shim(#[allow(dead_code)] Arc<RoomSocket>);

    impl eden_mainline_adapter::DatagramSocket for Shim {
        fn local_addr(&self) -> std::io::Result<SocketAddrV4> { Ok(SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 4_000)) }
        fn send_to(&mut self, _: &[u8], _: SocketAddrV4) -> std::io::Result<()> { Ok(()) }
        fn recv_from(&mut self, _: &mut [u8]) -> std::io::Result<Option<(SocketAddrV4, usize)>> { Ok(None) }
    }

    /// The runtime's `JoinShared`: the join's own rendezvous, shared by the room path's worker
    /// (`JoinRoom`) and a direct guest's member-admission worker (`KeptWorker`).
    type JoinShared = Arc<Mutex<Box<SecureRendezvous>>>;

    /// The runtime's `JoinRoom`, as it keeps the join's rendezvous in the room path.
    struct JoinRoom { room: JoinShared }

    impl JoinWorker for JoinRoom {
        fn tick(&mut self, _: u64) {}
        fn offer(&mut self, _: SocketAddrV4, _: &[u8]) -> bool { false }
        fn with_room(&mut self, call: &mut dyn FnMut(&mut SecureRendezvous)) {
            if let Ok(mut room) = self.room.try_lock() { call(&mut room); }
        }
    }

    /// A guest's join as the runtime makes it: the DHT node on a clone of the room socket
    /// (`Rendezvous::new(Shim(..))`) and the guest's `SecureRendezvous` on it.
    fn join_on(socket: &Arc<RoomSocket>) -> JoinShared {
        let mut seed = 0x5eed_u32;
        let mut crypto = |bytes: &mut [u8]| -> std::io::Result<()> {
            for byte in bytes { seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12_345); *byte = (seed >> 16) as u8; }
            Ok(())
        };
        let dht = eden_mainline_adapter::Rendezvous::new(Shim(socket.clone()), &[]).unwrap();
        let code = eden_mainline_adapter::secure::RoomCode::parse([b'2'; 8]).unwrap();
        let room = SecureRendezvous::new(dht, eden_mainline_adapter::secure::Side::Guest, code, None, 24 * 3600 + 900, 0, &mut crypto).unwrap();
        Arc::new(Mutex::new(room))
    }

    /// Ruling 1390: a guest by code leaves its room after a match (`end_visit`), a direct one
    /// whose control agreed member admission (its links keep a `KeptWorker` on the join's
    /// rendezvous) and a carried one (its tunnel). In the runtime's order: the links go, the room
    /// path's `before_closing_window`, the closing window (`drain`), then `close_exclusive` on the
    /// room socket. The socket closes there exactly once, the game never aborts (RC1 did: the
    /// room path's `JoinRoom` still held the socket through the join's DHT node), and the tunnel
    /// stays for the carried guest's disconnect through its carrier.
    #[test]
    fn a_guest_by_code_closes_its_room_socket_once_with_its_join_kept() {
        let creator = SocketAddrV4::new(std::net::Ipv4Addr::new(198, 51, 100, 1), 5_000);
        for carried in [false, true] {
            let closes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
            let socket = Arc::new(RoomSocket { fd: 7, closes: closes.clone() });
            let join = join_on(&socket);
            // A direct guest with member admission: its links' `KeptWorker` (none when carried).
            let links: Option<JoinShared> = (!carried).then(|| join.clone());
            let route = if carried { tunnel(&mut carried_join()) } else { GuestTunnel::plain(creator) };
            let route = route.with_worker(Some(Box::new(JoinRoom { room: join })));
            // `end_visit`: the links go first, then what the room path holds.
            drop(links);
            let mut session = (socket, route);
            session.1.before_closing_window();
            let closed_here = crate::closing::drain(session, |_| false, |_| (), |mut session| {
                let mut closed_here = false;
                crate::closing::close_exclusive(&mut session.0, |bound| {
                    bound.fd = -1;
                    closes.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    closed_here = true;
                });
                // The tunnel lived through the window: a carried guest's goodbye rode it.
                assert_eq!(session.1.carries(), carried);
                drop(session);
                closed_here
            });
            assert!(closed_here, "the closing window's last step closes the socket (carried={carried})");
            assert_eq!(closes.load(std::sync::atomic::Ordering::SeqCst), 1, "closed exactly once (carried={carried})");
        }
    }

    /// Ruling 1390: should another holder of the room socket ever be left at the closing
    /// window's last step (here a `KeptWorker` whose links did not go), closing does not abort:
    /// nothing is closed there, and the last holder's drop closes the socket, once.
    #[test]
    fn a_room_socket_still_held_elsewhere_is_closed_once_by_its_last_holder() {
        use crate::closing::SocketClose;
        let closes = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let socket = Arc::new(RoomSocket { fd: 7, closes: closes.clone() });
        let join = join_on(&socket);
        let left = join.clone();
        let mut route = GuestTunnel::plain(SocketAddrV4::new(std::net::Ipv4Addr::new(198, 51, 100, 1), 5_000)).with_worker(Some(Box::new(JoinRoom { room: join })));
        route.before_closing_window();
        let closed = crate::closing::drain((socket, route), |_| false, |_| (), |mut session| {
            let closed = crate::closing::close_exclusive(&mut session.0, |bound| { bound.fd = -1; });
            drop(session);
            closed
        });
        assert_eq!(closed, SocketClose::Shared(2), "the session and the join's DHT node");
        assert_eq!(closes.load(std::sync::atomic::Ordering::SeqCst), 0, "nothing closed at the last step");
        drop(left);
        assert_eq!(closes.load(std::sync::atomic::Ordering::SeqCst), 1, "the last holder's drop closed it once");
    }
}