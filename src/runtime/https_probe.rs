//! Visit-scoped account HTTPS and regional admission.
use crate::https::Visit;
use std::{io, sync::atomic::AtomicBool, time::{Duration,Instant}};
pub(in crate::runtime) mod sdk;
mod trial;
mod regional;
pub(super) use trial::Trial;
mod pando_account;
pub(super) use pando_account::{account as pando_account, page as pando_page, set_page as set_pando_page};
pub(in crate::runtime) use pando_account::visit_refresh as pando_visit_refresh;
pub(in crate::runtime) use pando_account::visit_counts as pando_visit_counts;
pub(in crate::runtime) use pando_account::visit_presence as pando_visit_presence;

/// The sign-in serial now. Account jobs started with it end once a sign-out moves it on.
pub(in crate::runtime) fn trial_serial() -> u64 { trial::serial() }
static BUSY: AtomicBool=AtomicBool::new(false);

/// The sign-in opened from the main menu's Account page (Ruling 1307 B2).
pub(in crate::runtime) static MENU: crate::signin_page::MenuSignIn = crate::signin_page::MenuSignIn::new();

/// The main-menu sign-in's visit while it is live.
pub(in crate::runtime) fn menu_visit() -> Option<Visit> {
    MENU.visit(super::dashboard::tick(), super::local_scene::main_menu())
}

/// The live visit of `visit`'s kind: a main-menu sign-in's own, or the one current visit.
/// A main-menu sign-in does not take the place of a selected service's account visit: each
/// job checks only its own.
pub(in crate::runtime) fn live(visit: Visit) -> Option<Visit> {
    if crate::signin_page::is_menu(visit) { menu_visit() } else { current() }
}

/// The tick of the last frame showing `visit`'s sign-in page: the side panel for a main-menu
/// sign-in, the stable Rooms List for a Local Wireless one. A job waits for one after it
/// starts before it opens its listener, so the code is on screen first.
pub(in crate::runtime) fn page_tick(visit: Visit) -> u64 {
    if crate::signin_page::is_menu(visit) { MENU.shown_tick() } else { super::dashboard::list_tick() }
}

fn current() -> Option<Visit> {
    // Exactly one visit may be current; two at once give none.
    match (super::local_scene::account_visit(), super::quickplay::regional_account_visit(),
           super::quickplay::pando_account_visit()) {
        (Some(visit), None, None) | (None, Some(visit), None) | (None, None, Some(visit)) => Some(visit),
        _ => None,
    }
}
struct Attempt {
    visit: Visit,
    trial_serial: Option<u64>,
    deadline: Instant,
    // A renewal request has left. Its answer is read to the end of the
    // request's own deadline even if the visit or serial is cancelled, so the
    // answer is saved before the sign-in state is dropped.
    sent: bool,
    // Pando's public counts (Ruling 996 D): asked only at Main or in our menu, and a request
    // still out when the game leaves it ends there.
    at_main: bool,
}
impl Attempt {
    fn new(visit: Visit, seconds: u64) -> Self {
        Self {
            visit,
            trial_serial: None,
            deadline: Instant::now() + Duration::from_secs(seconds),
            sent: false,
            at_main: false,
        }
    }
    fn check(&self) -> io::Result<()> {
        if self.at_main && !super::local_scene::main_menu() {
            return Err(io::ErrorKind::Interrupted.into());
        }
        if self.sent {
            return if Instant::now() >= self.deadline {
                Err(io::ErrorKind::TimedOut.into())
            } else {
                Ok(())
            };
        }
        if self.trial_serial.is_some_and(|s| !trial::valid(s)) { return Err(io::ErrorKind::Interrupted.into()); }
        self.visit.check(live(self.visit), self.deadline)
    }
}

pub(in crate::runtime) use trial::{cancel_and_is_busy, clear_handoff};
pub(in crate::runtime) fn trial_live(visit: Visit, serial: u64) -> bool {
    trial::valid(serial) && live(visit) == Some(visit)
        && (crate::signin_page::is_menu(visit) || super::local_scene::account_visit() == Some(visit))
}
