use std::io;
use std::net::SocketAddrV4;
use std::num::NonZeroU64;

use super::host::{CarriedVisit, VisitPeer};
use super::roster_limits::{MAX_ROOM_CAPACITY, MIN_ROOM_CAPACITY};
use super::wire::{join_group, JoinGroup, Nonce, RoomTag};

/// An opaque reservation or membership handle issued by one host instance.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeatId(NonZeroU64);

impl SeatId {
    pub fn from_raw(value: u64) -> Option<Self> {
        NonZeroU64::new(value).map(Self)
    }

    pub fn get(self) -> u64 {
        self.0.get()
    }
}

/// The host occupies one seat. Attaching peers already passed mutual
/// confirmation but have yet to join the application transport.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SeatCounts {
    pub capacity: u8,
    pub reserved: u8,
    pub attaching: u8,
    pub members: u8,
}

// A carrier's reported tuple can suppress a redundant Ready for this
// invite. It is never proof of a direct endpoint.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct ReadyHint {
    pub(super) endpoint: SocketAddrV4,
    pub(super) epoch: u64,
    pub(super) room_tag: RoomTag,
}

#[derive(Clone, Copy)]
enum Phase {
    Reserved { until: u64 },
    Attaching { until: u64 },
    Active { carried_hint: Option<ReadyHint> },
}

struct Seat {
    id: SeatId,
    phase: Phase,
    peer: Option<VisitPeer>,
    attempt: Option<JoinGroup>,
    /// 0.3.4: what its confirmed join said (`wire::CLAIMS`), also for a seat taken over from another host.
    claims: u32,
}

pub(super) struct Seats {
    capacity: u8,
    latest_id: u64,
    guests: Vec<Seat>,
}

impl Seats {
    pub(super) fn new(capacity: u8) -> io::Result<Self> {
        if !(MIN_ROOM_CAPACITY..=MAX_ROOM_CAPACITY).contains(&capacity) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut guests = Vec::new();
        guests
            .try_reserve_exact(usize::from(capacity - 1))
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        Ok(Self { capacity, latest_id: 0, guests })
    }

    pub(super) fn counts(&self) -> SeatCounts {
        let mut counts = SeatCounts {
            capacity: self.capacity,
            reserved: 0,
            attaching: 0,
            members: 1,
        };
        for guest in &self.guests {
            match guest.phase {
                Phase::Reserved { .. } => counts.reserved += 1,
                Phase::Attaching { .. } => counts.attaching += 1,
                Phase::Active { .. } => counts.members += 1,
            }
        }
        counts
    }

    pub(super) fn full(&self) -> bool {
        self.guests.len() + 1 == usize::from(self.capacity)
    }

    pub(super) fn reserve(&mut self, until: u64, now: u64) -> Option<SeatId> {
        self.expire(now);
        if self.full() || now >= until {
            return None;
        }
        let id = SeatId::from_raw(self.latest_id.checked_add(1)?)?;
        self.latest_id = id.get();
        self.guests.push(Seat { id, phase: Phase::Reserved { until }, peer: None, attempt: None, claims: 0 });
        Some(id)
    }

    /// Insert a member whose current tuple was proved before the transfer.
    /// No provisional seat or old per-connection credential is copied.
    pub(super) fn restore_active(&mut self, peer: Option<SocketAddrV4>) -> Option<SeatId> {
        let peer = peer.map(VisitPeer::Direct);
        if self.full() || peer.is_some_and(|peer| self.guests.iter().any(|seat| seat.peer == Some(peer))) {
            return None;
        }
        let id = SeatId::from_raw(self.latest_id.checked_add(1)?)?;
        self.latest_id = id.get();
        self.guests.push(Seat { id, phase: Phase::Active { carried_hint: None }, peer, attempt: None, claims: 0 });
        Some(id)
    }

    pub(super) fn attaching(
        &mut self, id: SeatId, peer: impl Into<VisitPeer>, nonce: Nonce, until: u64, now: u64,
    ) -> bool {
        self.expire(now);
        let peer = peer.into();
        let attempt = join_group(nonce);
        if self.guests.iter().any(|seat| seat.peer == Some(peer) || seat.attempt == Some(attempt)) {
            return false;
        }
        let Some(seat) = self.guests.iter_mut().find(|seat| seat.id == id) else {
            return false;
        };
        if !matches!(seat.phase, Phase::Reserved { .. }) || now >= until {
            return false;
        }
        seat.phase = Phase::Attaching { until };
        seat.peer = Some(peer);
        seat.attempt = Some(attempt);
        true
    }

    pub(super) fn admit(&mut self, id: SeatId, now: u64, carried_hint: Option<ReadyHint>) -> bool {
        self.expire(now);
        let Some(seat) = self.guests.iter_mut().find(|seat| seat.id == id) else {
            return false;
        };
        if !matches!(seat.phase, Phase::Attaching { .. }) {
            return false;
        }
        seat.phase = Phase::Active { carried_hint };
        true
    }

    pub(super) fn suppresses_ready(&self, hint: ReadyHint) -> bool {
        self.guests.iter().any(|seat| {
            matches!(seat.phase, Phase::Active { carried_hint: Some(held) } if held == hint)
        })
    }

    pub(super) fn contains(&self, id: SeatId) -> bool {
        self.guests.iter().any(|seat| seat.id == id)
    }

    pub(super) fn has_confirmed_attempt(&self, attempt: JoinGroup) -> bool {
        self.guests.iter().any(|seat| seat.attempt == Some(attempt))
    }

    pub(super) fn set_claims(&mut self, id: SeatId, claims: u32) {
        if let Some(seat) = self.guests.iter_mut().find(|seat| seat.id == id) {
            seat.claims = claims & super::wire::CLAIMS;
        }
    }

    #[cfg(test)]
    pub(super) fn ids(&self) -> Vec<SeatId> { self.guests.iter().map(|seat| seat.id).collect() }

    /// The active seats whose player said `claim`.
    pub(super) fn claiming(&self, claim: u32) -> impl Iterator<Item = SeatId> + '_ {
        self.guests.iter()
            .filter(move |seat| seat.claims & claim != 0 && matches!(seat.phase, Phase::Active { .. }))
            .map(|seat| seat.id)
    }

    pub(super) fn active(&self, id: SeatId) -> bool {
        self.guests.iter().any(|seat| seat.id == id && matches!(seat.phase, Phase::Active { .. }))
    }

    /// Batch 2 (§5): an active carried seat's observed tuple from its Confirm, the creator's direct
    /// probe target. It is the carrier's report of a public address, never a synthetic one.
    pub(super) fn carried_observed(&self, id: SeatId) -> Option<SocketAddrV4> {
        self.guests.iter().find_map(|seat| match &seat.phase {
            Phase::Active { carried_hint: Some(hint) } if seat.id == id => Some(hint.endpoint),
            _ => None,
        })
    }

    /// §12: an active seat that resumed over a member's lane rides that lane's visit from now on: the
    /// same seat, never a second one.
    pub(super) fn resumed_over(&mut self, id: SeatId, visit: CarriedVisit) -> bool {
        let Some(seat) = self.guests.iter_mut().find(|seat| seat.id == id && matches!(seat.phase, Phase::Active { .. })) else {
            return false;
        };
        seat.peer = Some(VisitPeer::Carried(visit));
        true
    }

    /// §4a: an active seat that resumed over a volunteer's lane rides that lane's visit from now on (no carrier
    /// member any more): the same seat, never a second one.
    pub(super) fn resumed_outside(&mut self, id: SeatId, visit: super::host::OutsideVisit) -> bool {
        let Some(seat) = self.guests.iter_mut().find(|seat| seat.id == id && matches!(seat.phase, Phase::Active { .. })) else {
            return false;
        };
        seat.peer = Some(VisitPeer::Outside(visit));
        true
    }

    /// Batch 2: the carrier seat of an active carried seat.
    pub(super) fn carrier_of(&self, id: SeatId) -> Option<SeatId> {
        let seat = self.guests.iter().find(|seat| seat.id == id && matches!(seat.phase, Phase::Active { .. }))?;
        match seat.peer? {
            VisitPeer::Carried(visit) => Some(visit.carrier),
            VisitPeer::Direct(_) | VisitPeer::Outside(_) => None,
        }
    }

    pub(super) fn direct_endpoint(&self, id: SeatId) -> Option<SocketAddrV4> {
        let seat = self.guests.iter().find(|seat| seat.id == id && matches!(seat.phase, Phase::Active { .. }))?;
        match seat.peer? {
            VisitPeer::Direct(endpoint) => Some(endpoint),
            VisitPeer::Carried(_) | VisitPeer::Outside(_) => None,
        }
    }

    pub(super) fn release(&mut self, id: SeatId) -> bool {
        let before = self.guests.len();
        self.guests.retain(|seat| seat.id != id);
        self.guests.len() != before
    }

    pub(super) fn expire(&mut self, now: u64) {
        self.guests.retain(|seat| match seat.phase {
            Phase::Reserved { until } | Phase::Attaching { until } => now < until,
            Phase::Active { .. } => true,
        });
    }

    pub(super) fn cancel_provisional(&mut self) {
        self.guests.retain(|seat| matches!(seat.phase, Phase::Active { .. }));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn peer(n: u8) -> SocketAddrV4 {
        SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, u16::from(n))
    }

    #[test]
    fn reservations_count_against_capacity_and_active_seats_can_be_replaced() {
        for capacity in [4, 8] {
            let mut seats = Seats::new(capacity).unwrap();
            let mut ids = Vec::new();
            for _ in 1..capacity {
                ids.push(seats.reserve(10, 0).unwrap());
            }
            assert!(seats.full());
            assert!(seats.reserve(10, 0).is_none());
            assert_eq!(seats.counts().reserved, capacity - 1);
            for (&seat, n) in ids.iter().zip(1..capacity) {
                assert!(seats.attaching(seat, peer(n), [n; 16], 20, 1));
                assert!(seats.admit(seat, 2, None));
                assert!(!seats.admit(seat, 2, None));
            }
            seats.expire(30);
            assert_eq!(seats.counts().members, capacity);
            assert!(seats.release(ids[0]));
            let replacement = seats.reserve(40, 30).unwrap();
            assert_ne!(replacement, ids[0]);
            assert!(!seats.release(ids[0]));
            assert!(seats.full());
        }
    }

    #[test]
    fn verified_incumbent_keeps_its_route_and_join_identity() {
        let mut seats = Seats::new(4).unwrap();
        let incumbent = seats.reserve(10, 0).unwrap();
        assert!(seats.attaching(incumbent, peer(1), [1; 16], 8, 1));
        assert!(seats.admit(incumbent, 2, None));
        let contender = seats.reserve(25, 20).unwrap();
        assert!(!seats.attaching(contender, peer(1), [2; 16], 24, 21));
        assert!(!seats.attaching(contender, peer(2), [1; 16], 24, 21));
        assert_eq!(seats.counts().members, 2);
        assert!(seats.attaching(contender, peer(2), [2; 16], 24, 21));
    }

    #[test]
    fn expiry_and_pause_drop_only_provisional_seats() {
        let mut seats = Seats::new(4).unwrap();
        let member = seats.reserve(10, 0).unwrap();
        let timed_out = seats.reserve(5, 0).unwrap();
        assert!(seats.attaching(member, peer(1), [1; 16], 8, 1));
        assert!(seats.admit(member, 7, None));
        assert!(!seats.attaching(timed_out, peer(2), [2; 16], 8, 5));

        let expired_attach = seats.reserve(10, 5).unwrap();
        assert!(seats.attaching(expired_attach, peer(3), [3; 16], 12, 9));
        assert!(!seats.admit(expired_attach, 12, None));

        let pending = seats.reserve(40, 15).unwrap();
        let attaching = seats.reserve(40, 15).unwrap();
        assert!(seats.attaching(attaching, peer(4), [4; 16], 45, 16));
        seats.cancel_provisional();
        assert_eq!(seats.counts(), SeatCounts { capacity: 4, reserved: 0, attaching: 0, members: 2 });
        assert!(!seats.attaching(pending, peer(5), [5; 16], 45, 17));
        assert!(!seats.admit(attaching, 17, None));
    }
}
