//! DESIGN-paths §4a, the seat's side: a held seat whose carrier or path is gone carries on with the SAME session
//! through a volunteer's lane. Selector, Cookie, then ReturnedResume (the seat's resume proof): never a new
//! admission. The volunteer's ticket, cookie and one-route rules apply as for a join. The volunteers come from the
//! creator's lane list in the seat's last roster frame (Ruling b'), never from a DHT lookup.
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
        member_control::ResumeLanes,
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
    proof: Option<[u8; RESUME_LEN]>,
}

/// One held seat's resume through volunteers: the lanes it passed (each unanswered for a step) and at most one
/// flight at a time.
#[derive(Default)]
pub(super) struct SeatResume {
    passed: Vec<[u8; 20]>,
    flight: Option<Flight>,
}

impl SeatResume {
    fn datagram(flight: &Flight, kind: Kind, body: &[u8], out: &mut [u8]) -> Option<usize> {
        let (nomination, cookie, tail) = match (kind, flight.cookie) {
            (Kind::ReturnedResume, Some((nomination, cookie, tail))) => (nomination, cookie, tail),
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
    /// DESIGN-paths §4a: call on each pass while the product's `SeatSession::resume_due` holds. `endpoint` is the
    /// seat's lane Endpoint if it has one (a carried seat; it is rebound), None for a direct seat (it gets one).
    /// `lanes` is the creator's lane list from the seat's member control (`MemberControl::resume_lanes`); `room`
    /// and `term` come from its grant, `generation` is the roster generation the seat last knew. A second call
    /// while a flight is out never sends a second Selector.
    pub fn volunteer_resume(
        &mut self,
        session: &mut SeatSession,
        endpoint: Option<&mut AdmissionEndpoint>,
        lanes: ResumeLanes,
        (room, term, generation): ([u8; 16], u64, u64),
        now: u64,
        entropy: &mut impl Entropy,
    ) -> io::Result<ResumeStep> {
        let state = self.seat_resume.get_or_insert_with(Box::default);
        // A volunteer that left the cookie request unanswered may carry another route already (row 9): pass on.
        // So is a lane whose proof went out in all its copies while the product still asks (the path did not come
        // back: its volunteer lost the creator, or the creator's lane was taken): the next lane gets a new proof.
        if state.flight.as_ref().is_some_and(|flight| {
            let unanswered = now.saturating_sub(flight.sent_at) >= UNANSWERED_AFTER_MS;
            unanswered && (flight.cookie.is_none() || flight.proof.is_some() && flight.sends >= MAX_STEP_SENDS)
        }) {
            let flight = state.flight.take().expect("checked flight");
            state.passed.push(flight.readiness);
        }
        if state.flight.is_none() {
            // The next lane of the creator's current list not passed yet; once every one was, the list again.
            state.passed.retain(|id| lanes.iter().any(|lane| lane.id == *id));
            let next = |passed: &[[u8; 20]]| lanes.iter().find(|lane| !passed.contains(&lane.id));
            let lane = match next(&state.passed) {
                Some(lane) => lane,
                None => {
                    state.passed.clear();
                    let Some(lane) = next(&[]) else {
                        return Ok(ResumeStep::Waiting);
                    };
                    lane
                }
            };
            let route = nonce(entropy).map_err(entropy_error)?;
            state.flight = Some(Flight {
                peer: lane.volunteer,
                readiness: lane.id,
                route,
                sent_at: now,
                sends: 0,
                cookie: None,
                proof: None,
            });
        }
        let flight = state.flight.as_mut().expect("a flight");
        let mut out = [0; EDRA_HEADER_BYTES + RESUME_LEN + EDRA_TAIL_BYTES];
        let Some((nomination, ..)) = flight.cookie else {
            if flight.sends == 0 {
                let len = SeatResume::datagram(flight, Kind::Selector, &flight.readiness, &mut out)
                    .ok_or(io::ErrorKind::InvalidData)?;
                self.dht.send_raw(flight.peer, &out[..len])?;
                flight.sends = 1;
                flight.sent_at = now;
            }
            return Ok(ResumeStep::Waiting);
        };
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
        if flight.cookie.is_none() {
            flight.cookie = Some((frame.header.nomination, frame.header.cookie, *frame.tail));
        }
        true
    }
}
