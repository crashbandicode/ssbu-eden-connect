//! The seats of a hosted room by code.
//!
//! A guest that finished the code's key exchange holds a seat for a short time, at the
//! address the exchange was made with. The room server asks here before it lets a connection
//! from that address join, and reports here when the guest is a member and when it is gone.
//! A seat that is held and not yet taken counts against the room's capacity, so two guests
//! that prove the code in the same moment cannot both be promised the last seat.
use crate::{model::{CHALLENGE, PROOF}, server::Seats};
use std::{io, net::SocketAddrV4, time::{Duration, Instant}};

/// How long a seat is held for a guest that has not joined the room transport yet.
pub const HELD: Duration = Duration::from_secs(5);

struct Seat {
    id: u64,
    peer: SocketAddrV4,
    /// What the guest's join request has to present: both sides derived it in the exchange.
    secret: [u8; PROOF],
    until: Instant,
    member: bool,
}

/// The seats held and taken in one room. The host's own seat is not among them.
pub struct Held {
    seats: Vec<Seat>,
    issued: u64,
    /// Random bytes for a challenge.
    fill: fn(&mut [u8]) -> io::Result<()>,
}

/// Compares every byte, whatever the first difference is.
fn same(a: &[u8; PROOF], b: &[u8; PROOF]) -> bool {
    a.iter().zip(b).fold(0, |difference, (x, y)| difference | (x ^ y)) == 0
}

impl Held {
    pub fn new(fill: fn(&mut [u8]) -> io::Result<()>) -> Self { Self { seats: Vec::new(), issued: 0, fill } }

    /// Seats held for guests that did not join in time are free again.
    fn lapse(&mut self, now: Instant) { self.seats.retain(|seat| seat.member || now < seat.until); }

    /// Holds a seat for the guest that proved the code from `peer`. `guests` is how many
    /// guests the room takes. Proving the code again from an address whose seat is not
    /// taken yet renews that seat with the new secret. False when a member already joined
    /// from that address or every seat is held or taken.
    pub fn hold(&mut self, peer: SocketAddrV4, secret: [u8; PROOF], guests: usize, now: Instant) -> bool {
        self.lapse(now);
        let until = now + HELD;
        if let Some(seat) = self.seats.iter_mut().find(|seat| seat.peer == peer) {
            if seat.member { return false; }
            (seat.secret, seat.until) = (secret, until);
            return true;
        }
        if self.seats.len() >= guests { return false; }
        self.issued += 1;
        self.seats.push(Seat { id: self.issued, peer, secret, until, member: false });
        true
    }

    /// Whether a seat is held or taken at `peer`.
    pub fn holds(&mut self, peer: SocketAddrV4, now: Instant) -> bool {
        self.lapse(now);
        self.seats.iter().any(|seat| seat.peer == peer)
    }

    /// Every seat is free: the room ended.
    pub fn clear(&mut self) { self.seats.clear(); }

    /// Seats held or taken.
    #[cfg(test)]
    pub fn count(&self) -> usize { self.seats.len() }
}

impl Seats<SocketAddrV4> for Held {
    fn challenge(&mut self, address: &SocketAddrV4) -> Option<(u64, [u8; CHALLENGE])> {
        self.lapse(Instant::now());
        let seat = self.seats.iter().find(|seat| seat.peer == *address && !seat.member)?;
        let mut challenge = [0; CHALLENGE];
        (self.fill)(&mut challenge).ok()?;
        Some((seat.id, challenge))
    }

    fn verify(&mut self, seat: u64, address: &SocketAddrV4, _: &[u8; CHALLENGE], _: &[u8], proof: &[u8; PROOF]) -> bool {
        self.seats.iter().any(|held| held.id == seat && held.peer == *address && !held.member && same(&held.secret, proof))
    }

    fn attached(&mut self, seat: u64) -> bool {
        self.lapse(Instant::now());
        let Some(held) = self.seats.iter_mut().find(|held| held.id == seat && !held.member) else { return false };
        held.member = true;
        true
    }

    fn release(&mut self, seat: u64) { self.seats.retain(|held| held.id != seat); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn peer(port: u16) -> SocketAddrV4 { SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 5), port) }
    fn fill(out: &mut [u8]) -> io::Result<()> { out.fill(0x5a); Ok(()) }
    fn dry(_: &mut [u8]) -> io::Result<()> { Err(io::ErrorKind::Other.into()) }

    #[test]
    fn a_held_seat_counts_against_capacity_until_it_is_taken_lapses_or_is_released() {
        let mut held = Held::new(fill);
        let now = Instant::now();
        // A room of three: two guests prove the code at once, a third finds no seat.
        assert!(held.hold(peer(1), [1; PROOF], 2, now) && held.hold(peer(2), [2; PROOF], 2, now));
        assert!(!held.hold(peer(3), [3; PROOF], 2, now));
        assert_eq!(held.count(), 2);
        // Proving the code again from the same address renews that seat only.
        assert!(held.hold(peer(1), [9; PROOF], 2, now + HELD / 2));
        assert_eq!(held.count(), 2);
        // The second guest never joins: its seat is free once the hold has run out.
        assert!(!held.hold(peer(3), [3; PROOF], 2, now + HELD - Duration::from_millis(1)));
        assert!(held.hold(peer(3), [3; PROOF], 2, now + HELD));
        assert!(!held.holds(peer(2), now + HELD) && held.holds(peer(1), now + HELD) && held.holds(peer(3), now + HELD));
        // A released seat can be held by the next guest.
        let (third, _) = held.challenge(&peer(3)).unwrap();
        held.release(third);
        assert!(held.hold(peer(4), [4; PROOF], 2, now + HELD));
        held.clear();
        assert_eq!(held.count(), 0);
    }

    #[test]
    fn a_seat_is_taken_once_with_its_own_secret_from_its_own_address() {
        let mut held = Held::new(fill);
        let now = Instant::now();
        assert!(held.challenge(&peer(1)).is_none(), "nobody proved the code from there");
        assert!(held.hold(peer(1), [1; PROOF], 3, now) && held.hold(peer(2), [2; PROOF], 3, now));
        let (first, challenge) = held.challenge(&peer(1)).unwrap();
        let (second, _) = held.challenge(&peer(2)).unwrap();
        assert_ne!(first, second);
        assert_eq!(challenge, [0x5a; CHALLENGE]);
        // Another seat's secret, the right secret from another address, an unknown seat.
        assert!(!held.verify(first, &peer(1), &challenge, b"", &[2; PROOF]));
        assert!(!held.verify(first, &peer(2), &challenge, b"", &[1; PROOF]));
        assert!(!held.verify(99, &peer(1), &challenge, b"", &[1; PROOF]));
        assert!(held.verify(first, &peer(1), &challenge, b"", &[1; PROOF]));
        assert!(held.attached(first) && !held.attached(first), "taken once");
        // A member's seat does not lapse, opens the room for nobody else and is not held again.
        assert!(held.holds(peer(1), now + HELD * 100));
        assert!(!held.verify(first, &peer(1), &challenge, b"", &[1; PROOF]));
        assert!(held.challenge(&peer(1)).is_none());
        assert!(!held.hold(peer(1), [7; PROOF], 3, now));
        // The member leaves: the same player can prove the code and come back.
        held.release(first);
        assert!(!held.holds(peer(1), now) && held.hold(peer(1), [7; PROOF], 3, now));
        let (again, _) = held.challenge(&peer(1)).unwrap();
        assert!(again != first && held.verify(again, &peer(1), &challenge, b"", &[7; PROOF]));
        // Without random bytes there is no challenge, and so no join.
        let mut dry = Held::new(dry);
        assert!(dry.hold(peer(1), [1; PROOF], 3, now) && dry.challenge(&peer(1)).is_none());
        assert!(same(&[3; PROOF], &[3; PROOF]) && !same(&[3; PROOF], &[4; PROOF]));
    }
}
