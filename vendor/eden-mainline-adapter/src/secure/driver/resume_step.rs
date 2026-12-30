//! DESIGN-paths §4a: what one resume call of a held seat did, for a member carrier's lane and a volunteer's alike.
use super::super::AdmissionEndpoint;

/// The result of one resume call on one lane.
pub enum ResumeStep {
    /// Looking for a lane, or waiting for its cookie.
    Waiting,
    /// The resume proof is out (again); the seat's path already points at the lane.
    Sent,
    /// The proof went out and the seat's end moved to the lane: the given Endpoint was rebound (None), or a seat
    /// that had none (a direct seat) gets this one.
    Switched(Option<Box<AdmissionEndpoint>>),
}
