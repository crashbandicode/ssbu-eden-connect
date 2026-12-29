use super::{MemberControl, MemberSide, CONTROL_OVERHEAD};
use crate::secure::admission_wire::{
    Flight, FlightDirection, Nomination, RouteNotice, FLIGHT_BODY_MAX, FLIGHT_KIND,
    NOMINATION_KIND, ROUTE_KIND,
};
use std::net::SocketAddrV4;
use std::sync::{Arc, Weak};
use zeroize::Zeroizing;

impl MemberControl {
    pub(in crate::secure) fn with_admission_peer(mut self, peer: Option<SocketAddrV4>) -> Self {
        if self.member_admission {
            self.admission_peer = peer;
        }
        self
    }

    pub(in crate::secure) fn admission_peer(&self) -> Option<SocketAddrV4> {
        self.admission_term(MemberSide::Member)?;
        self.admission_peer
    }

    pub(in crate::secure) fn admission_scope(&self) -> Option<([u8; 16], u64)> {
        let term = self.admission_term(self.side)?;
        Some((self.grant.room, term))
    }

    fn admission_term(&self, side: MemberSide) -> Option<u64> {
        self.member_admission.then_some(())?;
        Some(self.relay_feedback_scope(side)?.term)
    }

    pub(in crate::secure) fn admission_owner(&mut self) -> Option<Weak<()>> {
        self.admission_term(self.side)?;
        Some(Arc::downgrade(
            self.admission_owner.get_or_insert_with(Arc::default),
        ))
    }

    pub(in crate::secure) fn seal_admission_nomination(
        &mut self,
        nomination: Nomination,
        wire: &mut [u8],
    ) -> Option<usize> {
        if nomination.term != self.admission_term(MemberSide::Coordinator)? {
            return None;
        }
        self.seal(NOMINATION_KIND, &nomination.encode()?, wire)
    }

    pub(in crate::secure) fn open_admission_nomination(
        &mut self,
        wire: &[u8],
    ) -> Option<Nomination> {
        let term = self.admission_term(MemberSide::Member)?;
        let mut body = [0; 52];
        let sequence = self.open(wire, NOMINATION_KIND, &mut body)?;
        let nomination = Nomination::decode(&body)?;
        if nomination.term != term {
            return None;
        }
        self.rx = sequence;
        Some(nomination)
    }

    pub(in crate::secure) fn seal_admission_flight(
        &mut self,
        (nomination, route): (u64, [u8; 16]),
        packet: &[u8],
        observed: Option<SocketAddrV4>,
        wire: &mut [u8],
    ) -> Option<usize> {
        self.admission_term(self.side)?;
        let direction = match self.side {
            MemberSide::Coordinator => FlightDirection::CreatorToGuest,
            MemberSide::Member => FlightDirection::GuestToCreator,
        };
        let mut body = [0; FLIGHT_BODY_MAX];
        let len = Flight::encode(nomination, route, direction, packet, observed, &mut body)?;
        self.seal(FLIGHT_KIND, &body[..len], wire)
    }

    pub(in crate::secure) fn open_admission_flight(&mut self, wire: &[u8]) -> Option<Flight> {
        self.admission_term(self.side)?;
        let direction = match self.side {
            MemberSide::Coordinator => FlightDirection::GuestToCreator,
            MemberSide::Member => FlightDirection::CreatorToGuest,
        };
        let mut body = [0; FLIGHT_BODY_MAX];
        let len = wire.len().checked_sub(CONTROL_OVERHEAD)?;
        let body = body.get_mut(..len)?;
        let sequence = self.open(wire, FLIGHT_KIND, body)?;
        let flight = Flight::decode(body, direction)?;
        self.rx = sequence;
        Some(flight)
    }

    pub(in crate::secure) fn seal_admission_route(
        &mut self,
        notice: &RouteNotice,
        wire: &mut [u8],
    ) -> Option<usize> {
        self.admission_term(MemberSide::Coordinator)?;
        self.seal(ROUTE_KIND, &notice.encode()?[..], wire)
    }

    pub(in crate::secure) fn open_admission_route(&mut self, wire: &[u8]) -> Option<RouteNotice> {
        self.admission_term(MemberSide::Member)?;
        let mut body = Zeroizing::new([0; 108]);
        let sequence = self.open(wire, ROUTE_KIND, &mut body[..])?;
        let notice = RouteNotice::decode(&body[..])?;
        self.rx = sequence;
        Some(notice)
    }
}
