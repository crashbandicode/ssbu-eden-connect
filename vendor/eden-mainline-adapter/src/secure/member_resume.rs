//! DESIGN-paths §12, through a member (cases 1 and 4): a held seat's resume over one member's lane,
//! the seat's side. The member answers the ask with its stateless cookie as for a Hello; the seat
//! returns it with its resume proof (bound to that member's nomination and a fresh route); the member
//! carries the proof to the creator and the creator's sealed grant back. The seat then moves its end of
//! the room connection to that lane: the same session, keys and inner sequence.
//!
//! No timer of its own: the product calls `resend` on its existing pass (each step up to three times,
//! 250 ms apart, §12 timing table) and gives up the lane after the set's give-up time.
use std::net::SocketAddrV4;

use super::admission_carrier::encode_datagram;
use super::admission_endpoint::AdmissionEndpoint;
use super::admission_tunnel::Scope;
use super::admission_wire::{Datagram, Header, Kind, ReturnedRoute, EDRA_TAIL_BYTES, RESUME_GRANT_PAYLOAD};
use super::driver::ResumeStep;
use super::host::session_paths::SeatSession;
use super::seat_path::{self, RESUME_LEN};
use super::traversal::{Leg, Pace, Retry};
use super::wire::join_group;

/// §12 timing table: each step up to three sends, 250 ms apart; a lane not granted within 1 s is
/// given up (the old path stays).
static STEPS: Pace = Pace { pauses: &[super::timing::ACK_WAIT_MS], sends: 3 };
const GIVE_UP_MS: u64 = 1_000;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    /// The ask is out, waiting for the member's cookie.
    Ask,
    /// The proof is out, waiting for the creator's grant through the member.
    Proof { nomination: u64, cookie: [u8; 8], tail: [u8; EDRA_TAIL_BYTES], counter: u64 },
}

/// One lane of a held seat's resume through one member.
pub struct MemberResume {
    leg: Leg<ReturnedRoute>,
    route: [u8; 16],
    step: Step,
    proof: [u8; RESUME_LEN],
    since: u64,
    retry: Retry,
}

impl MemberResume {
    /// Start a lane through `member` (a tuple the seat knows from its room): the ask, to send to
    /// `member`. `route` is a fresh random nonce for this lane.
    pub fn start(member: SocketAddrV4, route: [u8; 16], now: u64, out: &mut [u8]) -> Option<(Self, usize)> {
        let header = Header { kind: Kind::ReturnedResume, route, nomination: 0, sequence: 0, cookie: [0; 8] };
        let len = encode_datagram(header, &[], &[0; EDRA_TAIL_BYTES], out)?;
        let mut lane = Self {
            leg: Leg::new(member, 1), route, step: Step::Ask, proof: [0; RESUME_LEN], since: now, retry: Retry::starting(now),
        };
        lane.sent(now);
        Some((lane, len))
    }

    fn sent(&mut self, now: u64) {
        self.retry.sent(&STEPS, now);
        self.leg.sent(now);
    }

    /// The member's tuple this lane goes through: the one its cookie came from.
    pub fn member(&self) -> SocketAddrV4 {
        self.leg.peer()
    }

    /// Whether this lane is given up (not granted within the give-up time).
    pub fn given_up(&self, now: u64) -> bool {
        now.saturating_sub(self.since) >= GIVE_UP_MS
    }

    /// The current step again, when its last send is 250 ms old and it went out fewer than three
    /// times: the same bytes (the member's cookie and the creator's counter check need the same proof).
    pub fn resend(&mut self, now: u64, out: &mut [u8]) -> Option<(SocketAddrV4, usize)> {
        if self.given_up(now) || !self.retry.due(&STEPS, now) {
            return None;
        }
        let len = self.write(out)?;
        let to = self.leg.to();
        self.sent(now);
        Some((to, len))
    }

    fn write(&self, out: &mut [u8]) -> Option<usize> {
        match self.step {
            Step::Ask => {
                let header = Header { kind: Kind::ReturnedResume, route: self.route, nomination: 0, sequence: 0, cookie: [0; 8] };
                encode_datagram(header, &[], &[0; EDRA_TAIL_BYTES], out)
            }
            Step::Proof { nomination, cookie, tail, .. } => {
                let header = Header { kind: Kind::ReturnedResume, route: self.route, nomination, sequence: 0, cookie };
                encode_datagram(header, &self.proof, &tail, out)
            }
        }
    }

    /// A datagram from the member's tuple. Its cookie gets the proof (`Reply`: send `out` to the
    /// member); its forwarded grant moves the seat's end to this lane: `endpoint` (a carried seat's) is
    /// rebound, or a seat without one (a direct seat) gets a new one. `room` and `term` come from the
    /// product's member control; `roster_generation` is the last roster the seat knows.
    #[allow(clippy::too_many_arguments)]
    pub fn receive(
        &mut self,
        session: &mut SeatSession,
        endpoint: Option<&mut AdmissionEndpoint>,
        (source, wire): (SocketAddrV4, &[u8]),
        (room, roster_generation): ([u8; 16], u64),
        now: u64,
        out: &mut [u8],
    ) -> MemberResumeStep {
        if self.leg.settled() && source != self.leg.peer() || self.given_up(now) {
            return MemberResumeStep::Nothing;
        }
        let Some(datagram) = Datagram::decode(wire) else { return MemberResumeStep::Nothing };
        if datagram.header.route != self.route {
            return MemberResumeStep::Nothing;
        }
        match (self.step, datagram.header.kind) {
            (Step::Ask, Kind::Cookie) => {
                if !ReturnedRoute::check(&datagram, &self.route, source).is_some_and(|proof| self.leg.accept(proof)) {
                    return MemberResumeStep::Nothing;
                }
                let nomination = datagram.header.nomination;
                let Some(len) = session.resume_proof(nomination, self.route, roster_generation, &mut self.proof) else {
                    return MemberResumeStep::Nothing;
                };
                debug_assert_eq!(len, RESUME_LEN);
                let counter = session.resume_counter();
                self.step = Step::Proof { nomination, cookie: datagram.header.cookie, tail: *datagram.tail, counter };
                self.retry = Retry::starting(now);
                self.sent(now);
                match self.write(out) {
                    Some(len) => MemberResumeStep::Reply(len),
                    None => MemberResumeStep::Nothing,
                }
            }
            (Step::Proof { nomination, counter, .. }, Kind::Flight) if datagram.header.nomination == nomination => {
                let mut term = [0; RESUME_GRANT_PAYLOAD];
                let keys = session.keys();
                if seat_path::open_resume_grant(keys, counter, (nomination, self.route), datagram.body, &mut term)
                    != Some(RESUME_GRANT_PAYLOAD)
                {
                    return MemberResumeStep::Nothing;
                }
                let Some((path, ..)) = seat_path::parse_resume(&self.proof) else { return MemberResumeStep::Nothing };
                let Some(scope) = Scope::new(room, u64::from_be_bytes(term), nomination, self.route, join_group(path)) else {
                    return MemberResumeStep::Nothing;
                };
                let Some(root) = seat_path::resume_hop_root(keys, &self.route, counter) else { return MemberResumeStep::Nothing };
                let hop = scope.guest_hop_key(&root);
                let clocks = (now, now.saturating_add(GIVE_UP_MS));
                let step = match endpoint {
                    Some(endpoint) => {
                        if !endpoint.rebind(scope, &hop, self.leg.peer(), clocks) {
                            return MemberResumeStep::Nothing;
                        }
                        ResumeStep::Switched(None)
                    }
                    None => {
                        let owner = std::sync::Arc::new(());
                        let Some(mut lane) = session.lane_endpoint(scope, &hop, self.leg.peer(), clocks, std::sync::Arc::downgrade(&owner))
                        else {
                            return MemberResumeStep::Nothing;
                        };
                        if !lane.attached(now) {
                            return MemberResumeStep::Nothing;
                        }
                        ResumeStep::Switched(Some(Box::new(AdmissionEndpoint::new(lane, Some(owner)))))
                    }
                };
                MemberResumeStep::Moved(step)
            }
            _ => MemberResumeStep::Nothing,
        }
    }
}

/// What a datagram from the member meant for this lane.
pub enum MemberResumeStep {
    Nothing,
    /// Send these bytes to the member (the proof with its cookie).
    Reply(usize),
    /// The creator's grant arrived: the seat's end rides this lane now (`Switched`).
    Moved(ResumeStep),
}
