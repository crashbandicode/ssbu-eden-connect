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
        admission_wire::{Datagram, EDRA_HEADER_BYTES, EDRA_TAIL_BYTES, Header, Kind},
        crypto::nonce,
        guest::{MAX_STEP_SENDS, UNANSWERED_AFTER_MS},
        host::session_paths::SeatSession,
        seat_path::{RESUME_LEN, resume_hop_root},
        wire::join_group,
    },
    Entropy, ResumeStep, SecureRendezvous, entropy_error,
};

/// The volunteer this seat asks, from the cookie request to the proof.
struct Flight {
    peer: SocketAddrV4,
    readiness: [u8; 20],
    route: [u8; 16],
    sent_at: u64,
    sends: u8,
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
    own: Vec<SocketAddrV4>,
    passed: Vec<SocketAddrV4>,
    flight: Option<Flight>,
    /// Ruling 1405: the flight's volunteer knocked and got its Selector again.
    knocked: bool,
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

    /// Ruling 1405: the volunteer asked knocked: its Selector goes out once more.
    pub(super) fn knocked(&mut self, source: SocketAddrV4) -> bool {
        let Some(flight) = self.flight.as_mut().filter(|flight| flight.peer == source && flight.cookie.is_none()) else {
            return false;
        };
        if !std::mem::replace(&mut self.knocked, true) {
            flight.sends = 0;
        }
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
        endpoint: Option<&mut AdmissionEndpoint>,
        _lanes: super::super::member_control::ResumeLanes,
        (room, term, generation): ([u8; 16], u64, u64),
        now: u64,
        entropy: &mut impl Entropy,
    ) -> io::Result<ResumeStep> {
        let want = session.keys().want();
        let creator = self.creator_room.as_ref().and_then(|(_, endpoints)| endpoints.first().copied());
        let due = session.resume_due(now);
        let carrier = endpoint.as_deref().and_then(AdmissionEndpoint::volunteer_carrier);
        if !due && carrier.is_none() {
            // Nothing to keep warm: a direct or member-carried seat picks only once its resume is due.
            return Ok(ResumeStep::Waiting);
        }
        let state = self.seat_resume.get_or_insert_with(Box::default);
        if let Some(flight) = state.flight.as_mut() {
            if !due && (flight.proof.is_some() || Some(flight.peer) == carrier) {
                // The resume is over (or this spare now carries the seat): a new spare comes next.
                state.flight = None;
            } else if due && flight.proof.is_none() && flight.cookie_at.is_some_and(|at| now >= at + CONFIRM_MS) {
                // The spare's cookie is old: one Selector round for a fresh one, no DHT step.
                flight.cookie = None;
                flight.cookie_at = None;
                flight.sends = 0;
                flight.sent_at = now;
            }
        }
        // A volunteer that left the cookie request unanswered may carry another route already (row 9): pass on.
        // So is one whose proof went out in all its copies while the product still asks (the path did not come
        // back): the next pick gets a new proof.
        if state.flight.as_ref().is_some_and(|flight| {
            let unanswered = now.saturating_sub(flight.sent_at) >= UNANSWERED_AFTER_MS;
            unanswered && (flight.cookie.is_none() || flight.proof.is_some() && flight.sends >= MAX_STEP_SENDS)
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
                    let _ = target.start(&mut self.dht, false);
                }
                None => {
                    let target = super::volunteer_discovery::Target::new(
                        super::volunteer_discovery::directory(ordinal as u8),
                        self.generation,
                    );
                    if target.start(&mut self.dht, false) {
                        *slot = Some(target);
                    }
                }
                _ => {}
            }
        }
        if state.flight.is_none() {
            // Its own pick, at random among the volunteers named and not passed; once every one was, again.
            if state.own.iter().all(|peer| state.passed.contains(peer)) {
                state.passed.clear();
            }
            let free = state.own.iter().copied().filter(|peer| !state.passed.contains(peer) && Some(*peer) != carrier).collect::<Vec<_>>();
            if free.is_empty() {
                return Ok(ResumeStep::Waiting);
            }
            let peer = match super::volunteer_discovery::choose(entropy, free.len()) {
                Ok(index) => free[index],
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(ResumeStep::Waiting),
                Err(error) => return Err(error),
            };
            let route = nonce(entropy).map_err(entropy_error)?;
            state.flight = Some(Flight {
                peer,
                readiness: want,
                route,
                sent_at: now,
                sends: 0,
                cookie: None,
                cookie_at: None,
                proof: None,
            });
            // Ruling 1405: where that volunteer, behind a restricted router, looks for whoever asks it.
            let _ = self.dht.0.stage_beside_main(super::knock::volunteer_key(peer).into(), self.generation);
        }
        let flight = state.flight.as_mut().expect("a flight");
        let mut out = [0; EDRA_HEADER_BYTES + RESUME_LEN + EDRA_TAIL_BYTES];
        // Ruling 1407: a cookie under no nomination (the volunteer holds no ticket for this seat yet) goes back with
        // the Selector, at the schedule's step, until the creator has registered it and a nominated cookie comes.
        let Some((nomination, ..)) = flight.cookie.filter(|(nomination, ..)| *nomination != 0) else {
            if flight.sends == 0 || flight.cookie.is_some() && now.saturating_sub(flight.sent_at) >= UNANSWERED_AFTER_MS {
                let body = super::volunteer_guest::selector_body(flight.readiness, creator);
                let len = SeatResume::datagram(flight, Kind::Selector, &body, &mut out)
                    .ok_or(io::ErrorKind::InvalidData)?;
                self.dht.send_raw(flight.peer, &out[..len])?;
                flight.sends = 1;
                flight.sent_at = now;
            }
            return Ok(ResumeStep::Waiting);
        };
        if !due {
            // Ruling 1407: the spare is ready (it holds a ticket for this seat). Its Selector again at the existing
            // refresh keeps the hole through both routers open; no proof goes out before the resume is due.
            if u128::from(now.saturating_sub(flight.sent_at)) >= crate::room::PUBLICATION_REFRESH.as_millis() {
                let body = super::volunteer_guest::selector_body(flight.readiness, creator);
                let header = Header { kind: Kind::Selector, route: flight.route, sequence: 0, nomination: 0, cookie: [0; 8] };
                let len = encode_volunteer_datagram(header, &body, &[0; EDRA_TAIL_BYTES], &mut out)
                    .ok_or(io::ErrorKind::InvalidData)?;
                self.dht.send_raw(flight.peer, &out[..len])?;
                flight.sent_at = now;
            }
            return Ok(ResumeStep::Waiting);
        }
        if let Some(proof) = flight.proof {
            // Copies of the same proof, at the schedule's step; the volunteer and the creator answer a copy
            // with the same grant.
            if flight.sends < MAX_STEP_SENDS && now.saturating_sub(flight.sent_at) >= UNANSWERED_AFTER_MS {
                let len = SeatResume::datagram(flight, Kind::ReturnedResume, &proof, &mut out)
                    .ok_or(io::ErrorKind::InvalidData)?;
                self.dht.send_raw(flight.peer, &out[..len])?;
                flight.sends += 1;
                flight.sent_at = now;
            }
            return Ok(ResumeStep::Sent);
        }
        let mut proof = [0; RESUME_LEN];
        session
            .resume_proof(nomination, flight.route, generation, &mut proof)
            .ok_or(io::ErrorKind::InvalidData)?;
        let len = SeatResume::datagram(flight, Kind::ReturnedResume, &proof, &mut out)
            .ok_or(io::ErrorKind::InvalidData)?;
        self.dht.send_raw(flight.peer, &out[..len])?;
        flight.proof = Some(proof);
        flight.sends = 1;
        flight.sent_at = now;
        let scope = Scope::for_volunteer(room, term, nomination, flight.route, join_group(flight.route), flight.readiness)
            .ok_or(io::ErrorKind::InvalidData)?;
        let root = resume_hop_root(session.keys(), &flight.route, session.resume_counter())
            .ok_or(io::ErrorKind::InvalidData)?;
        let hop = scope.guest_hop_key(&root);
        let clocks = (now, now.saturating_add(CONFIRM_MS));
        if let Some(endpoint) = endpoint {
            if !endpoint.rebind(scope, &hop, flight.peer, clocks) {
                return Err(io::ErrorKind::InvalidData.into());
            }
            return Ok(ResumeStep::Switched(None));
        }
        let owner = Arc::new(());
        let mut lane = session
            .lane_endpoint(scope, &hop, flight.peer, clocks, Arc::downgrade(&owner))
            .ok_or(io::ErrorKind::InvalidData)?;
        lane.attached(now);
        Ok(ResumeStep::Switched(Some(Box::new(AdmissionEndpoint::new(lane, Some(owner))))))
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
        self.seat_resume = None;
    }
    /// A volunteer's cookie for the seat's flight (from that volunteer, on that route).
    pub(super) fn resume_cookie(&mut self, source: SocketAddrV4, wire: &[u8]) -> bool {
        let Some(flight) = self.seat_resume.as_mut().and_then(|state| state.flight.as_mut()) else {
            return false;
        };
        let Some(frame) = Datagram::decode_volunteer(wire) else {
            return false;
        };
        if source != flight.peer || frame.header.kind != Kind::Cookie || frame.header.route != flight.route {
            return false;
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
