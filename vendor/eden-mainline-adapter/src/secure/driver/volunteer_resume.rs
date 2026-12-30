//! DESIGN-paths §4a, Ruling 1408 (operator): in 0.3.2 a seat whose volunteer is gone drops when its hold runs
//! out; handing it over to another volunteer is 0.3.3. A short loss on the same volunteer comes back by itself, as
//! the lane's own traffic resumes. The calls keep their signatures (the products need no change) and do nothing:
//! no lookup, no announcement, no resume.
use std::io;

use super::{
    super::{AdmissionEndpoint, host::session_paths::SeatSession, member_control::ResumeLanes},
    Entropy, ResumeStep, SecureRendezvous,
};

impl SecureRendezvous {
    /// Ruling 1408: no resume through another volunteer in 0.3.2; always `Waiting`.
    pub fn volunteer_resume(
        &mut self,
        _session: &mut SeatSession,
        _endpoint: Option<&mut AdmissionEndpoint>,
        _lanes: ResumeLanes,
        _scope: ([u8; 16], u64, u64),
        _now: u64,
        _entropy: &mut impl Entropy,
    ) -> io::Result<ResumeStep> {
        Ok(ResumeStep::Waiting)
    }

    /// The seat's path is back, or the seat ended: nothing to end in 0.3.2.
    pub fn end_volunteer_resume(&mut self) {}
}
