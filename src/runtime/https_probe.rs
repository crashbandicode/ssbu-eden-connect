//! Visit-scoped account HTTPS and regional admission.
use crate::https::Visit;
use std::{io, sync::atomic::AtomicBool, time::{Duration,Instant}};
pub(in crate::runtime) mod sdk;
mod trial;
mod regional;
pub(super) use trial::Trial;
static BUSY: AtomicBool=AtomicBool::new(false);

fn current() -> Option<Visit> {
    match (super::local_scene::account_visit(), super::quickplay::regional_account_visit()) {
        (Some(visit), None) | (None, Some(visit)) => Some(visit),
        _ => None,
    }
}
struct Attempt {
    visit: Visit,
    trial_serial: Option<u64>,
    deadline: Instant,
}
impl Attempt {
    fn new(visit: Visit, seconds: u64) -> Self {
        Self {
            visit,
            trial_serial: None,
            deadline: Instant::now() + Duration::from_secs(seconds),
        }
    }
    fn check(&self) -> io::Result<()> {
        if self.trial_serial.is_some_and(|s| !trial::valid(s)) { return Err(io::ErrorKind::Interrupted.into()); }
        self.visit.check(current(), self.deadline)
    }
}

pub(in crate::runtime) use trial::{cancel_and_is_busy, clear_handoff, LAN_MESSAGE};
pub(in crate::runtime) fn trial_live(visit: Visit, serial: u64) -> bool {
    trial::valid(serial) && current() == Some(visit) && super::local_scene::account_visit() == Some(visit)
}
