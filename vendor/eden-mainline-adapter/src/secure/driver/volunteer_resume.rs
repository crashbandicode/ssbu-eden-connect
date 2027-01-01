//! DESIGN-paths §4a, the seat's side: a held seat whose carrier or path is gone carries on with the SAME session
//! through a volunteer's lane. Selector, Cookie, then ReturnedResume (the seat's resume proof): never a new
//! admission. The volunteer's ticket, cookie and one-route rules apply as for a join. Ruling 1407: the seat picks the
//! volunteer itself from the public directory, as a newcomer does, under its session's want id; the creator registers it.
use std::{io, net::SocketAddrV4, sync::Arc};

use super::{
    super::{
        AdmissionEndpoint,
        admission::CONFIRM_MS,
        admission_carrier::encode_volunteer_datagram,
        admission_tunnel::Scope,
        admission_wire::{Datagram, EDRA_HEADER_BYTES, EDRA_TAIL_BYTES, Header, Kind, ReturnedRoute},
        crypto::nonce,
        guest::{MAX_STEP_SENDS, UNANSWERED_AFTER_MS},
        host::session_paths::SeatSession,
        seat_path::{RESUME_LEN, resume_hop_root},
        traversal::{Leg, Pace, Retry, Words},
        wire::join_group,
    },
    Entropy, ResumeStep, SecureRendezvous, entropy_error,
};

/// The Selector and the copies of the proof.
static ASKS: Pace = Pace { pauses: &[UNANSWERED_AFTER_MS], sends: MAX_STEP_SENDS };

/// The volunteer this seat asks, from the cookie request to the proof.
struct Flight {
    /// By the address the directory has.
    peer: SocketAddrV4,
    leg: Leg<ReturnedRoute>,
    readiness: [u8; 20],
    route: [u8; 16],
    retry: Retry,
    /// It knocked: one more Selector, now.
    asks_again: bool,
    cookie: Option<(u64, [u8; 8], [u8; EDRA_TAIL_BYTES])>,
    /// Ruling 1407: when the last nominated cookie came (a spare's cookie ages while the seat waits).
    cookie_at: Option<u64>,
    proof: Option<[u8; RESUME_LEN]>,
}

/// One held seat's resume through volunteers: its directory lookups and the volunteers they named, those it passed
/// (each unanswered for a step), and at most one flight at a time.
#[derive(Default)]
pub(super) struct SeatResume {
    directory: [Option<super::volunteer_discovery::Target>; super::CANDIDATES],
    /// 0.3.4 fault 2: the ordinals that finished in this directory round. Each starts again when it finishes, so the
    /// four never stand finished together; a round is over once each one finished in it.
    directory_done: [bool; super::CANDIDATES],
    own: Vec<SocketAddrV4>,
    passed: Vec<SocketAddrV4>,
    flight: Option<Flight>,
    /// Ruling 1405: the flight's volunteer knocked and got its Selector again.
    knocked: bool,
    /// Ruling 1407: the knock announcements for the volunteers named (at most CANDIDATES), kept while the seat lives.
    announced: Vec<[u8; 20]>,
    /// A named volunteer that knocked: asked next.
    next: Option<SocketAddrV4>,
    /// Volunteers that knocked from another port than the directory has.
    words: Words,
}

impl SeatResume {
    pub(super) fn record(&mut self, event: &crate::RendezvousEvent, allow: impl Fn(SocketAddrV4) -> bool) {
        if self.directory.iter().flatten().any(|target| target.matches(event)) {
            for peer in event.values.iter().copied().filter(|&peer| allow(peer)) {
                if !self.own.contains(&peer) && self.own.len() < super::MAX_ROOM_PEERS {
                    self.own.push(peer);
                }
            }
        }
    }

    /// Ruling 1405: the volunteer asked knocked: its Selector goes out once more. Ruling 1407: any other volunteer the
    /// directory named that knocks is asked next, unless the one asked has answered.
    pub(super) fn knocked(&mut self, source: SocketAddrV4) -> bool {
        if let Some(flight) = self.flight.as_mut().filter(|flight| flight.peer == source && flight.cookie.is_none()) {
            if !std::mem::replace(&mut self.knocked, true) {
                flight.retry.move_to(0); // at once
                flight.asks_again = true;
            }
            return true;
        }
        if let Some(named) = self.own.iter().find(|name| name.ip() == source.ip()).copied().filter(|_| !self.own.contains(&source)) {
            // Not proven, so no answer of its own: the next datagrams go there too.
            self.words.note(named, source);
            match self.flight.as_mut().filter(|flight| flight.peer == named) {
                Some(flight) => { flight.leg.word(source); }
                None => self.passed.retain(|peer| *peer != named),
            }
            self.next.get_or_insert(named);
            return true;
        }
        if !self.own.contains(&source) || self.flight.as_ref().is_some_and(|flight| flight.cookie.is_some()) {
            return false;
        }
        self.passed.retain(|peer| *peer != source);
        self.next = Some(source);
        self.flight = None;
        self.knocked = false;
        true
    }
}

impl SeatResume {
    fn datagram(flight: &Flight, kind: Kind, body: &[u8], out: &mut [u8]) -> Option<usize> {
        let (nomination, cookie, tail) = match (kind, flight.cookie) {
            (Kind::ReturnedResume, Some((nomination, cookie, tail))) => (nomination, cookie, tail),
            (Kind::Selector, Some((0, cookie, tail))) => (0, cookie, tail),
            _ => (0, [0; 8], [0; EDRA_TAIL_BYTES]),
        };
        encode_volunteer_datagram(
            Header { kind, route: flight.route, sequence: 0, nomination, cookie },
            body,
            &tail,
            out,
        )
    }
}

impl SecureRendezvous {
    /// DESIGN-paths §4a, Ruling 1407: call on EVERY pass while the seat is seated. While `SeatSession::resume_due`
    /// does not hold, a seat carried by a volunteer keeps one spare volunteer warm (never the one that carries it) and
    /// this always returns `Waiting`; once it holds, the spare is used at once. `endpoint` is the
    /// seat's lane Endpoint if it has one (a carried seat; it is rebound), None for a direct seat (it gets one).
    /// `_lanes` is no longer read (Ruling 1407: the creator keeps no lanes; the C call keeps its signature). `room`
    /// and `term` come from its grant, `generation` is the roster generation the seat last knew. A second call
    /// while a flight is out never sends a second Selector.
    pub fn volunteer_resume(
        &mut self,
        session: &mut SeatSession,
        mut endpoint: Option<&mut AdmissionEndpoint>,
        _lanes: super::super::member_control::ResumeLanes,
        (room, term, generation): ([u8; 16], u64, u64),
        now: u64,
        entropy: &mut impl Entropy,
    ) -> io::Result<ResumeStep> {
        let want = session.keys().want();
        let creator = self.seat_creator;
        let due = session.resume_due(now);
        // The last move had no word of the creator (the proof only went out) and nothing came since: the lane it left
        // may be back, and the volunteer moved to may be gone or pass nothing on. Each has its turn until one delivers.
        // The product hears of the first move, and of any later one once the creator is heard.
        if let Some(endpoint) = endpoint.as_deref_mut() {
            if endpoint.take_word() {
                return Ok(ResumeStep::Switched(None));
            }
            if let Some(told) = if due { endpoint.turn(now) } else { None } {
                return Ok(if told { ResumeStep::Switched(None) } else { ResumeStep::Waiting });
            }
        }
        let carrier = endpoint.as_deref().and_then(AdmissionEndpoint::volunteer_carrier);
        if !due && carrier.is_none() {
            // Nothing to keep warm: a direct or member-carried seat picks only once its resume is due.
            return Ok(ResumeStep::Waiting);
        }
        // The carrier may speak from another port than the directory has.
        let same = |peer: &SocketAddrV4| carrier.is_some_and(|carrier| carrier.ip() == peer.ip());
        let state = self.seat_resume.get_or_insert_with(Box::default);
        if let Some(flight) = state.flight.as_mut() {
            if !due && (flight.proof.is_some() || same(&flight.peer)) {
                // The resume is over (or this spare now carries the seat): a new spare comes next.
                state.flight = None;
            } else if due && flight.proof.is_none() && flight.cookie_at.is_some_and(|at| now >= at + CONFIRM_MS) {
                // The spare's cookie is old: one Selector round for a fresh one, no DHT step.
                flight.cookie = None;
                flight.cookie_at = None;
                flight.retry = Retry::starting(now);
            }
        }
        // A volunteer that left the cookie request unanswered may carry another route already (row 9): pass on.
        // So is one whose proof went out in all its copies while the product still asks (the path did not come
        // back): the next pick gets a new proof.
        if state.flight.as_ref().is_some_and(|flight| {
            let unanswered = flight.retry.sends() != 0 && !flight.asks_again && now >= flight.retry.next();
            unanswered && (flight.cookie.is_none() || flight.proof.is_some() && flight.retry.spent(&ASKS))
        }) {
            let flight = state.flight.take().expect("checked flight");
            state.passed.push(flight.peer);
            state.knocked = false;
        }
        // Ruling 1407: the public directory, as the join reads it; a finished ordinal starts again.
        for (ordinal, slot) in state.directory.iter_mut().enumerate() {
            match slot {
                Some(target) if target.complete(&self.dht) && state.flight.is_none() => {
                    target.stop(&mut self.dht);
                    let _ = target.start_recovery(&mut self.dht);
                    state.directory_done[ordinal] = true;
                }
                None => {
                    let target = super::volunteer_discovery::Target::new(
                        super::volunteer_discovery::directory(ordinal as u8),
                        self.generation,
                    );
                    if target.start_recovery(&mut self.dht) {
                        *slot = Some(target);
                    }
                }
                _ => {}
            }
        }
        // Ruling 1407: announce under the keys of the volunteers named (never the carrier; at most CANDIDATES), so a
        // restricted one finds this seat before it is asked. Again on every pass (a full table gives a place later).
        for &peer in state.own.iter().filter(|peer| !same(peer)).take(super::CANDIDATES) {
            let key = super::knock::volunteer_key(peer);
            if !state.announced.contains(&key) {
                state.announced.push(key);
            }
            let _ = self.dht.0.stage_beside_main_class(key.into(), self.generation, crate::room::CLASS_RECOVERY);
        }
        if state.flight.is_none() {
            // Its own pick, at random among the volunteers named and not passed. Passed does not mean gone: once every
            // one was asked, the next turn starts, at once when the resume is due, after the directory's own round
            // while the path is healthy.
            let candidates = |peer: &SocketAddrV4| !same(peer);
            let round_over = state.directory_done.iter().all(|&done| done);
            if state.own.iter().filter(|peer| candidates(peer)).all(|peer| state.passed.contains(peer)) && (due || round_over) {
                state.passed.clear();
                state.directory_done = [false; super::CANDIDATES];
            }
            let free = state.own.iter().copied().filter(|peer| !state.passed.contains(peer) && candidates(peer)).collect::<Vec<_>>();
            if free.is_empty() {
                return Ok(ResumeStep::Waiting);
            }
            let peer = match state.next.take().filter(|peer| free.contains(peer)) {
                Some(peer) => peer,
                None => match super::volunteer_discovery::choose(entropy, free.len()) {
                    Ok(index) => free[index],
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(ResumeStep::Waiting),
                    Err(error) => return Err(error),
                },
            };
            let route = nonce(entropy).map_err(entropy_error)?;
            let mut leg = Leg::new(peer, 1);
            if let Some(source) = state.words.of(peer) { leg.word(source); }
            state.flight = Some(Flight {
                peer,
                leg,
                readiness: want,
                route,
                retry: Retry::starting(now),
                asks_again: false,
                cookie: None,
                cookie_at: None,
                proof: None,
            });
        }
        let flight = state.flight.as_mut().expect("a flight");

        let mut out = [0; EDRA_HEADER_BYTES + RESUME_LEN + EDRA_TAIL_BYTES];
        // Ruling 1407: a cookie under no nomination (the volunteer holds no ticket for this seat yet) goes back with
        // the Selector, at the schedule's step, until the creator has registered it and a nominated cookie comes.
        let Some((nomination, ..)) = flight.cookie.filter(|(nomination, ..)| *nomination != 0) else {
            if (flight.retry.sends() == 0 || flight.asks_again || flight.cookie.is_some()) && now >= flight.retry.next() {
                let body = super::volunteer_guest::selector_body(flight.readiness, creator);
                let len = SeatResume::datagram(flight, Kind::Selector, &body, &mut out)
                    .ok_or(io::ErrorKind::InvalidData)?;
                self.dht.send_raw(flight.leg.to(), &out[..len])?;
                flight.leg.sent(now);
                flight.asks_again = false;
                flight.retry = Retry::starting(now);
                flight.retry.sent(&ASKS, now);
            }
            return Ok(ResumeStep::Waiting);
        };
        if !due {
            // Ruling 1407: the spare is ready (it holds a ticket for this seat). Its Selector again at the existing
            // refresh keeps the hole through both routers open; no proof goes out before the resume is due.
            let last = flight.retry.last(&ASKS).unwrap_or(0);
            if u128::from(now.saturating_sub(last)) >= crate::room::PUBLICATION_REFRESH.as_millis() {
                let body = super::volunteer_guest::selector_body(flight.readiness, creator);
                let header = Header { kind: Kind::Selector, route: flight.route, sequence: 0, nomination: 0, cookie: [0; 8] };
                let len = encode_volunteer_datagram(header, &body, &[0; EDRA_TAIL_BYTES], &mut out)
                    .ok_or(io::ErrorKind::InvalidData)?;
                self.dht.send_raw(flight.leg.peer(), &out[..len])?;
                flight.retry = Retry::starting(now);
                flight.retry.sent(&ASKS, now);
            }
            return Ok(ResumeStep::Waiting);
        }
        if let Some(proof) = flight.proof {
            // Copies of the same proof, at the schedule's step; the volunteer and the creator answer a copy
            // with the same grant.
            if flight.retry.due(&ASKS, now) {
                let len = SeatResume::datagram(flight, Kind::ReturnedResume, &proof, &mut out)
                    .ok_or(io::ErrorKind::InvalidData)?;
                self.dht.send_raw(flight.leg.peer(), &out[..len])?;
                flight.retry.sent(&ASKS, now);
            }
            return Ok(ResumeStep::Sent);
        }
        let mut proof = [0; RESUME_LEN];
        session
            .resume_proof(nomination, flight.route, generation, &mut proof)
            .ok_or(io::ErrorKind::InvalidData)?;
        let len = SeatResume::datagram(flight, Kind::ReturnedResume, &proof, &mut out)
            .ok_or(io::ErrorKind::InvalidData)?;
        self.dht.send_raw(flight.leg.peer(), &out[..len])?;
        flight.proof = Some(proof);
        flight.retry = Retry::starting(now);
        flight.retry.sent(&ASKS, now);
        let scope = Scope::for_volunteer(room, term, nomination, flight.route, join_group(flight.route), flight.readiness)
            .ok_or(io::ErrorKind::InvalidData)?;
        let root = resume_hop_root(session.keys(), &flight.route, session.resume_counter())
            .ok_or(io::ErrorKind::InvalidData)?;
        let hop = scope.guest_hop_key(&root);
        let clocks = (now, now.saturating_add(CONFIRM_MS));
        if let Some(endpoint) = endpoint {
            let told = endpoint.rebind_unproven(scope, &hop, flight.leg.peer(), clocks).ok_or(io::ErrorKind::InvalidData)?;
            return Ok(if told { ResumeStep::Switched(None) } else { ResumeStep::Sent });
        }
        let owner = Arc::new(());
        let mut lane = session
            .lane_endpoint(scope, &hop, flight.leg.peer(), clocks, Arc::downgrade(&owner))
            .ok_or(io::ErrorKind::InvalidData)?;
        lane.attached(now);
        Ok(ResumeStep::Switched(Some(Box::new(AdmissionEndpoint::new(lane, Some(owner))))))
    }

    /// Test view: the spare holds a ticket for this seat (its cookie names one).
    #[cfg(test)]
    pub(super) fn spare_ready(&self) -> bool {
        self.seat_resume.as_ref().and_then(|state| state.flight.as_ref()).is_some_and(|flight| {
            flight.proof.is_none() && flight.cookie.is_some_and(|(nomination, ..)| nomination != 0)
        })
    }

    /// Test view: (volunteers passed, flight stage 0 none / 1 cookie asked / 2 cookie in / 3 proof out).
    #[cfg(test)]
    pub(super) fn resume_view(&self) -> (usize, u8) {
        self.seat_resume.as_ref().map_or((0, 0), |state| {
            let stage = state.flight.as_ref().map_or(0, |flight| match (flight.cookie, flight.proof) {
                (None, _) => 1,
                (Some(_), None) => 2,
                (Some(_), Some(_)) => 3,
            });
            (state.passed.len(), stage)
        })
    }

    /// The seat's path is back (or the seat ended): the resume state goes.
    pub fn end_volunteer_resume(&mut self) {
        if let Some(state) = self.seat_resume.take() {
            for key in state.announced {
                self.dht.0.stop_target(key.into(), self.generation);
            }
            for target in state.directory.into_iter().flatten() {
                target.stop(&mut self.dht);
            }
        }
    }
    /// A volunteer's cookie for the seat's flight (from that volunteer, on that route).
    pub(super) fn resume_cookie(&mut self, source: SocketAddrV4, wire: &[u8]) -> bool {
        let Some(flight) = self.seat_resume.as_mut().and_then(|state| state.flight.as_mut()) else {
            return false;
        };
        let Some(frame) = Datagram::decode_volunteer(wire) else {
            return false;
        };
        if flight.leg.settled() && source != flight.leg.peer() || frame.header.kind != Kind::Cookie || frame.header.route != flight.route {
            return false;
        }
        if !flight.leg.settled()
            && !ReturnedRoute::check(&frame, &flight.route, source).is_some_and(|proof| flight.leg.accept(proof))
        {
            return true;
        }
        if flight.cookie.is_none_or(|(nomination, ..)| nomination == 0) || frame.header.nomination != 0 {
            flight.cookie = Some((frame.header.nomination, frame.header.cookie, *frame.tail));
            if frame.header.nomination != 0 {
                flight.cookie_at = Some(self.monotonic);
            }
        }
        true
    }
}
