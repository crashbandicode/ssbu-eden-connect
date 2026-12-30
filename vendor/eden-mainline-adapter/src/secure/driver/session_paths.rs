//! Batch 2 SIGNATURES ONLY (DESIGN-paths.md rev 3, Ruling 1366). No behaviour yet: every call
//! answers "not supported" (false or None) and no product calls them. The red cases in
//! `admission_fixture::tests::session_red` fail at their assertions until batch 2 lands.
#![allow(dead_code)] // signatures only until batch 2's code; used by the red cases

use std::net::SocketAddrV4;

use super::SecureRendezvous;
use crate::secure::SeatId;

/// DESIGN §4 (operator, 10 s): the MINIMUM a seat is kept without a path. A seat whose transport
/// keeps it longer keeps it longer; a Leave frees it at once. Moves beside `Seats` with the code.
pub const SEAT_HOLD_MS: u64 = 10_000;

/// What the creator's socket layer made of one datagram for a seat (DESIGN §2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SeatDatagram {
    /// Opened on the seat's current path: `len` payload bytes for the seat's logical address.
    Opened { seat: SeatId, len: usize },
    /// A datagram from a tuple not on the seat's path without a valid cookie: a stateless cookie of
    /// `len` bytes was written for `to`; nothing else was done.
    Cookie { to: SocketAddrV4, len: usize },
    /// A valid datagram from a tuple not on the seat's path: no move; a challenge of `len` bytes
    /// was written for `to`.
    Candidate { seat: SeatId, to: SocketAddrV4, len: usize },
    /// The sealed echo of the challenge came from the new tuple: the seat's path moved there.
    Moved { seat: SeatId },
}

impl SecureRendezvous {
    /// The one batch 2 capability bit, beside member admission (DESIGN §6): set before the first tick,
    /// as member admission is. Offering it in the handshake follows with the sealed framing.
    pub fn enable_session_paths(&mut self, enabled: bool) -> bool {
        if self.ticked {
            return false;
        }
        self.session_paths = enabled;
        true
    }

    /// Whether this worker offers the batch 2 capability bit.
    pub fn session_paths(&self) -> bool {
        self.session_paths
    }

    /// Whether `seat` is held: seated, with no live path, inside the hold (DESIGN §3, §4).
    pub fn seat_held(&mut self, seat: SeatId, now: u64) -> bool {
        self.host.as_mut().is_some_and(|host| host.seat_held(seat, now))
    }

    /// The application's transport ended `seat` (not a Leave). After the hold the seat ends only
    /// once this was reported (DESIGN §4).
    pub fn seat_transport_ended(&mut self, seat: SeatId, now: u64) -> bool {
        self.host.as_mut().is_some_and(|host| host.seat_transport_ended(seat, now))
    }

    /// Seal `payload` for `seat` on its current path: the destination and the length written.
    pub fn seal_seat(&mut self, seat: SeatId, _now: u64, payload: &[u8], out: &mut [u8]) -> Option<(SocketAddrV4, usize)> {
        self.host.as_mut()?.seal_seat(seat, payload, out)
    }

    /// §11.2: the next seat whose path came back after a silence (raised once per restoration, only by
    /// an end-to-end-sealed datagram). The product makes its transport resend to that peer at once.
    pub fn take_path_restored(&mut self) -> Option<SeatId> {
        self.host.as_mut()?.take_path_restored()
    }

    /// Check a datagram from `source` for any seat, cheapest step first (DESIGN §2).
    pub fn open_seat(&mut self, source: SocketAddrV4, now: u64, wire: &[u8], out: &mut [u8]) -> Option<SeatDatagram> {
        self.host.as_mut()?.open_seat(source, now, wire, out)
    }

    /// The tuple the creator may probe for a carried seat's direct leg: its observed address,
    /// never the synthetic one (DESIGN §5).
    pub fn carried_direct_target(&self, seat: SeatId) -> Option<SocketAddrV4> {
        self.host.as_ref()?.carried_direct_target(seat)
    }

    /// A resume proof that a volunteer forwarded for a held seat (DESIGN §4a): the seat, if valid.
    pub fn open_resume(&mut self, proof: &[u8], ticket: u64, route: [u8; 16], now: u64) -> Option<SeatId> {
        self.host.as_mut()?.open_resume(proof, (ticket, route), now)
    }
}
