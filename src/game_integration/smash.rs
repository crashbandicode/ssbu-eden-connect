//! Super Smash Bros. Ultimate 13.0.5 on the Switch: the Local Wireless screens on which the
//! host of a room by code may admit, and the control that hands such a room over.
use crate::p2p::{addressing::Addressing, admission::AdmissionClock};
use crate::proxy::{Profile, Route};

pub(crate) mod handover_input;
pub(crate) mod new_code_input;
pub(crate) mod rooms_list;

/// One second in Switch system ticks (`nn::os::GetSystemTick`, 19.2 MHz), the clock the
/// game's frame hooks stamp their observations with.
pub const SECOND: u64 = 19_200_000;

/// The game's admission scene. Its clock and the permit's figures are here; the
/// observations it gives the room worker (`AdmissionScene`) come from the frame hooks in
/// `runtime::dashboard`, which implement the rest for it on the console.
pub(crate) enum Smash {}

impl AdmissionClock for Smash { const SECOND: u64 = SECOND; }

/// A room by code carries the game's Local Wireless packets in Eden's LDN proxy dialect.
impl Addressing for Smash {
    #[inline]
    fn endpoints(wire: &[u8]) -> Option<Route> {
        Route::read_for(Profile::Eden, wire).map(|(route, _)| route)
    }
    #[inline]
    fn readdress(wire: &mut [u8], to: std::net::Ipv4Addr, broadcast: bool) -> bool {
        Route::readdress_for(Profile::Eden, wire, to, broadcast)
    }
}

// The figures every room has admitted with: two seconds of linger, a quarter second fresh,
// one second to a discontinuity.
const _: () = assert!(Smash::LINGER == 38_400_000 && Smash::FRESH == SECOND / 4 && Smash::DISCONTINUITY == SECOND);
