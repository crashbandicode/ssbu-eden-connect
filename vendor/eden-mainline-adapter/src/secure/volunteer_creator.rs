//! Creator-side admission over one proved outside ticket.
//!
//! The ticket authenticates the relay and its tuple. The host still authenticates
//! the room exchange, spends the shared join credits and owns the only seat.
use std::net::SocketAddrV4;
use std::sync::Arc;

use zeroize::Zeroizing;

use super::admission::{Availability, CONFIRM_MS};
use super::admission_tunnel::{Endpoint, EndpointRole, Scope};
use super::admission_wire::{
    Datagram, Flight, FlightDirection, Kind as AdmissionKind, RouteGrant, RouteNotice,
};
use super::control::GRANT_BYTES;
use super::crypto::{Entropy, HandshakeError};
use super::host::{Host, Invite, OutsideAttachment, OutsideVisit};
use super::seats::SeatId;
use super::volunteer_decision::{Scope as DecisionScope, WRAPPED_BYTES};
use super::volunteer_ticket::{CONTROL_BODY_MAX, Kind, Readiness, Ticket, WIRE_MAX};
use super::wire::{Frame, Message, Packet, join_group};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct InviteStamp {
    readiness: [u8; 20],
    epoch: u64,
    serial: u64,
}

impl InviteStamp {
    fn bind(row: Readiness, serial: u64, ticket: u64, epoch: u64, now: u64) -> Option<Self> {
        (row.serial == ticket && row.epoch == epoch && now < row.until).then_some(Self {
            readiness: row.id,
            epoch,
            serial,
        })
    }
}

struct Tunnel {
    attachment: OutsideAttachment,
    member: [u8; 16],
    endpoint: Endpoint,
    _owner: Arc<()>,
    reported: bool,
    verified: bool,
    attached: bool,
}

struct Completion {
    response: Packet,
    decision: [u8; WRAPPED_BYTES],
    grant: Option<RouteGrant>,
    tunnel: Option<Tunnel>,
}

struct Visit {
    id: OutsideVisit,
    invite: InviteStamp,
    last: u64,
    until: u64,
    completed: Option<Completion>,
}

use super::admission_creator::MovedEndpoint;

#[derive(Default)]
pub(super) struct VolunteerCreator {
    visit: Option<Box<Visit>>,
    closing: Option<OutsideVisit>,
}

impl VolunteerCreator {
    /// DESIGN-paths §4a: a held seat's session leaves this lane for another one. Its Endpoint goes with it
    /// (rebound there); this lane's visit then holds none and closes as an ordinary visit.
    pub(super) fn take_seat(&mut self, seat: SeatId) -> Option<MovedEndpoint> {
        let done = self.visit.as_mut()?.completed.as_mut()?;
        if done.tunnel.as_ref()?.attachment.seat != seat {
            return None;
        }
        let tunnel = done.tunnel.take()?;
        done.grant = None;
        Some(MovedEndpoint { endpoint: tunnel.endpoint, member: tunnel.member, visit: None })
    }
}

fn ticket_owns(id: OutsideVisit, ticket: &Ticket, now: u64) -> bool {
    id.ticket == ticket.serial() && id.endpoint == ticket.peer() && ticket.live(now)
}

fn send(
    ticket: &mut Ticket,
    now: u64,
    kind: Kind,
    body: &[u8],
    submit: &mut impl FnMut(&[u8]) -> bool,
) -> bool {
    let mut output = [0; WIRE_MAX];
    ticket
        .seal(now, kind, body, &mut output)
        .is_some_and(|len| submit(&output[..len]))
}

fn send_flight(
    ticket: &mut Ticket,
    id: OutsideVisit,
    now: u64,
    packet: &[u8],
    submit: &mut impl FnMut(&[u8]) -> bool,
) -> bool {
    let mut body = [0; CONTROL_BODY_MAX];
    Flight::encode_volunteer(
        id.ticket,
        id.route,
        FlightDirection::CreatorToGuest,
        packet,
        None,
        &mut body,
    )
    .is_some_and(|len| send(ticket, now, Kind::Flight, &body[..len], submit))
}

impl VolunteerCreator {
    fn close(&mut self, host: &mut Host, id: OutsideVisit) {
        if self.visit.as_ref().is_some_and(|visit| visit.id == id) {
            self.visit = None;
        }
        host.revoke_outside(id);
        self.closing = Some(id);
    }

    fn send_close(
        &mut self,
        ticket: &mut Ticket,
        now: u64,
        submit: &mut impl FnMut(&[u8]) -> bool,
    ) {
        let Some(id) = self.closing.filter(|id| ticket_owns(*id, ticket, now)) else {
            return;
        };
        let notice = RouteNotice {
            nomination: id.ticket,
            route: id.route,
            grant: None,
        };
        if notice
            .encode()
            .is_some_and(|body| send(ticket, now, Kind::Route, &body[..], submit))
        {
            self.closing = None;
            let _ = ticket.keep_route_until(now, None);
        }
    }

    /// Clear local state immediately on opt-out or loss of coordinator authority.
    pub(super) fn cancel(
        &mut self,
        host: &mut Host,
        ticket: Option<&mut Ticket>,
        now: u64,
        mut submit: impl FnMut(&[u8]) -> bool,
    ) {
        if let Some(visit) = &self.visit {
            self.close(host, visit.id);
        }
        if let Some(ticket) = ticket {
            self.send_close(ticket, now, &mut submit);
        }
        self.closing = None;
    }

    pub(super) fn service(
        &mut self,
        host: &mut Host,
        ticket: Option<&mut Ticket>,
        (allowed, now): (bool, u64),
        mut submit: impl FnMut(&[u8]) -> bool,
    ) {
        if self.visit.as_mut().is_some_and(|visit| {
            let unavailable = host.coordinator_generation() != visit.id.term || now < visit.last;
            let tunnel = visit
                .completed
                .as_mut()
                .and_then(|done| done.tunnel.as_mut());
            if let Some(tunnel) = tunnel.filter(|tunnel| tunnel.attached) {
                // A seat whose own data now opens on another path has left this tunnel: the volunteer gets its
                // bytes back (as CreatorAdmission does for a member-carried seat).
                return unavailable
                    || !host.seat_live(tunnel.attachment.seat, now)
                    || host.seat_left_tunnel(tunnel.attachment.seat)
                    || !tunnel.endpoint.live(now);
            }
            unavailable
                || !allowed
                || !ticket
                    .as_deref()
                    .is_some_and(|ticket| ticket_owns(visit.id, ticket, now))
                || now >= visit.until
                || host.outside_won_elsewhere(visit.id)
        }) {
            let id = self.visit.as_ref().expect("checked visit").id;
            self.close(host, id);
        }
        if let Some(ticket) = ticket {
            self.send_close(ticket, now, &mut submit);
        }
        // An exact Close can no longer be sealed once its ticket disappears.
        if self
            .closing
            .is_some_and(|id| host.coordinator_generation() != id.term)
        {
            self.closing = None;
        }
    }

    /// The driver passes only a flight opened on this exact ticket.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn receive<'a>(
        &mut self,
        host: &mut Host,
        ticket: &mut Ticket,
        flight: &Flight,
        readiness: Option<(Readiness, u64)>,
        (invites, now): (impl FnOnce(u64) -> [Option<Invite<'a>>; 4], u64),
        (entropy, clock): (&mut impl Entropy, impl FnOnce() -> u64),
        mut submit: impl FnMut(&[u8]) -> bool,
    ) -> Result<bool, HandshakeError> {
        if !ticket.live(now) || flight.nomination != ticket.serial() {
            return Ok(false);
        }
        let Some(frame) = Frame::parse(flight.inner()) else {
            return Ok(false);
        };
        if frame.context.guest != flight.route || flight.route == [0; 16] {
            return Ok(false);
        }
        let id = OutsideVisit {
            endpoint: ticket.peer(),
            term: host.coordinator_generation(),
            ticket: ticket.serial(),
            route: flight.route,
        };
        if self
            .closing
            .is_some_and(|closed| ticket_owns(closed, ticket, now))
        {
            let same = self.closing == Some(id);
            self.send_close(ticket, now, &mut submit);
            if same || self.closing.is_some() {
                return Ok(false);
            }
        } else {
            self.closing = None;
        }
        let (stamp, until) = if let Some(visit) = &self.visit {
            if visit.id != id
                || now < visit.last
                || now >= visit.until
                || (visit.completed.is_some() && frame.kind != Message::GuestConfirm)
                || visit
                    .completed
                    .as_ref()
                    .and_then(|done| done.tunnel.as_ref())
                    .is_some_and(|tunnel| tunnel.attached)
            {
                return Ok(false);
            }
            (visit.invite, visit.until)
        } else {
            if frame.kind != Message::Hello || host.tick(now) != Availability::Open {
                return Ok(false);
            }
            let Some((row, serial)) = readiness.filter(|(row, _)| ticket.has_readiness(now, *row))
            else {
                return Ok(false);
            };
            let Some(stamp) = InviteStamp::bind(row, serial, id.ticket, frame.context.epoch, now)
            else {
                return Ok(false);
            };
            (stamp, row.until)
        };
        if frame.context.epoch != stamp.epoch {
            return Ok(false);
        }
        let invite = invites(stamp.epoch).into_iter().flatten().find(|invite| {
            invite.serial == stamp.serial
                && invite.keys.epoch() == stamp.epoch
                && now < invite.until
        });
        let Some(invite) = invite else {
            return Ok(false);
        };
        if host.outside_won_elsewhere(id)
            || (self.visit.is_none() && frame.body != invite.keys.room_tag())
        {
            self.close(host, id);
            self.send_close(ticket, now, &mut submit);
            return Ok(false);
        }
        let invite_until = invite.until;
        let Some(response) = host.receive_outside(
            (id, flight.observed),
            flight.inner(),
            [Some(invite)],
            now,
            entropy,
            clock,
        )?
        else {
            return Ok(false);
        };

        let visit = self.visit.get_or_insert_with(|| {
            Box::new(Visit {
                id,
                invite: stamp,
                last: now,
                until: until.min(invite_until).min(now.saturating_add(CONFIRM_MS)),
                completed: None,
            })
        });
        visit.last = now;
        if let Some(accepted) = host.outside_decision(id, &response) {
            let Some(done) = Self::complete(
                host,
                id,
                stamp,
                (&accepted.decision, &accepted.exporter, accepted.attachment),
                (now, visit.until),
                entropy,
                response,
            ) else {
                self.close(host, id);
                self.send_close(ticket, now, &mut submit);
                return Ok(false);
            };
            if let Some(tunnel) = &done.tunnel {
                let attach_cutoff = tunnel.attachment.until_ms.min(visit.until);
                let _ = ticket.keep_route_until(now, Some(attach_cutoff));
            }
            visit.completed = Some(done);
        }
        let sent = if let Some(done) = &visit.completed {
            done.response == response && Self::send_completion(done, id, ticket, now, &mut submit)
        } else {
            send_flight(ticket, id, now, &response, &mut submit)
        };
        if !sent {
            self.close(host, id);
            self.send_close(ticket, now, &mut submit);
        }
        Ok(sent)
    }

    fn complete(
        host: &Host,
        id: OutsideVisit,
        stamp: InviteStamp,
        (decision, exporter, attachment): (
            &[u8; GRANT_BYTES],
            &[u8; 32],
            Option<OutsideAttachment>,
        ),
        clocks: (u64, u64),
        entropy: &mut impl Entropy,
        response: Packet,
    ) -> Option<Completion> {
        let decision_wire =
            DecisionScope::new(id.ticket, id.route, stamp.readiness)?.seal(exporter, decision)?;
        let mut done = Completion {
            response,
            decision: decision_wire,
            grant: None,
            tunnel: None,
        };
        if let Some(mut attachment) = attachment {
            let (now, until) = clocks;
            attachment.until_ms = attachment.until_ms.min(until);
            let scope = Scope::for_volunteer(
                host.room_id(),
                id.term,
                id.ticket,
                id.route,
                join_group(id.route),
                stamp.readiness,
            )?;
            let mut creator_key = Zeroizing::new([0; 32]);
            entropy.fill(&mut creator_key[..]).ok()?;
            let guest_key = scope.guest_hop_key(exporter);
            let inner_key = scope.end_to_end_key(exporter);
            let owner = Arc::new(());
            let endpoint = Endpoint::new(
                scope,
                EndpointRole::Creator,
                id.endpoint,
                (&creator_key, &inner_key),
                (now, attachment.until_ms),
                Arc::downgrade(&owner),
            )?;
            // Use the already-public route nonce as the relay's attachment
            // handle. Keep the real member id inside the endpoint-only decision.
            done.grant = Some(RouteGrant {
                attach: id.route,
                guest_key,
                creator_key,
            });
            done.tunnel = Some(Tunnel {
                attachment,
                member: decision[40..56].try_into().expect("fixed member field"),
                endpoint,
                _owner: owner,
                reported: false,
                verified: false,
                attached: false,
            });
        }
        Some(done)
    }

    fn send_completion(
        done: &Completion,
        id: OutsideVisit,
        ticket: &mut Ticket,
        now: u64,
        submit: &mut impl FnMut(&[u8]) -> bool,
    ) -> bool {
        if let Some(grant) = &done.grant {
            let notice = RouteNotice {
                nomination: id.ticket,
                route: id.route,
                grant: Some(RouteGrant {
                    attach: grant.attach,
                    guest_key: grant.guest_key.clone(),
                    creator_key: grant.creator_key.clone(),
                }),
            };
            if !notice
                .encode()
                .is_some_and(|body| send(ticket, now, Kind::Route, &body[..], submit))
            {
                return false;
            }
        }
        send_flight(ticket, id, now, &done.response, submit)
            && send_flight(ticket, id, now, &done.decision, submit)
    }

    /// DESIGN-paths §4a: a held seat's resume proof over this lane's ticket. Never an admission: the host checks
    /// the proof (`open_resume`), the seat's Endpoint moves here from wherever it is (`take`; a direct seat has none
    /// and gets one from its keys), it is rebound to this lane's scope and the volunteer gets the route grant.
    /// A repeated copy of the same proof only resends the grant.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn resume(
        &mut self,
        host: &mut Host,
        ticket: &mut Ticket,
        flight: &Flight,
        take: impl FnOnce(&mut Host, SeatId) -> Option<MovedEndpoint>,
        (now, entropy): (u64, &mut impl Entropy),
        mut submit: impl FnMut(&[u8]) -> bool,
    ) -> bool {
        if !ticket.live(now) || flight.nomination != ticket.serial() || flight.route == [0; 16] {
            return false;
        }
        let id = OutsideVisit {
            endpoint: ticket.peer(),
            term: host.coordinator_generation(),
            ticket: ticket.serial(),
            route: flight.route,
        };
        if let Some(visit) = &self.visit {
            // A copy of the proof whose grant went out already: the grant again, nothing else.
            return visit.id == id
                && visit.completed.as_ref().is_some_and(|done| {
                    done.tunnel.as_ref().is_some_and(|tunnel| tunnel.verified)
                        && Self::send_grant(done, id, ticket, now, &mut submit)
                });
        }
        // Ruling b': a resume is scoped by the registration's resume id (the one the seat named), published or kept.
        let resume_id = ticket.resume_id();
        let proof = flight.inner();
        let Some((_, counter, _)) = super::seat_path::parse_resume(proof) else {
            return false;
        };
        let Some(seat) = host.open_resume(proof, (id.ticket, id.route), now) else {
            return false;
        };
        let Some(scope) = Scope::for_volunteer(host.room_id(), id.term, id.ticket, id.route, join_group(id.route), resume_id)
        else {
            return false;
        };
        let Some((guest_key, inner)) = host.seat_keys(seat).and_then(|keys| {
            let root = super::seat_path::resume_hop_root(keys, &id.route, counter)?;
            Some((scope.guest_hop_key(&root), super::seat_path::seat_inner_root(keys)?))
        }) else {
            return false;
        };
        let mut creator_key = Zeroizing::new([0; 32]);
        if entropy.fill(&mut creator_key[..]).is_err() {
            return false;
        }
        let until = now.saturating_add(CONFIRM_MS);
        let owner = Arc::new(());
        let (mut endpoint, member) = match take(host, seat) {
            Some(mut moved) => {
                if !moved.endpoint.rebind(scope, &creator_key, id.endpoint, (now, until), Arc::downgrade(&owner)) {
                    return false;
                }
                (moved.endpoint, moved.member)
            }
            None => {
                let Some(member) = host.seat_member(seat) else {
                    return false;
                };
                let Some(endpoint) = Endpoint::new(
                    scope,
                    EndpointRole::Creator,
                    id.endpoint,
                    (&creator_key, &inner),
                    (now, until),
                    Arc::downgrade(&owner),
                ) else {
                    return false;
                };
                (endpoint, member)
            }
        };
        // The seat rides this lane from now on: no carrier member, no hold, its silence clock starts afresh.
        if !host.seat_resumed_outside(seat, id, now) {
            return false;
        }
        let attached = endpoint.attached(now);
        let done = Completion {
            response: [0; super::wire::PACKET_LEN],
            decision: [0; WRAPPED_BYTES],
            grant: Some(RouteGrant {
                attach: id.route,
                guest_key,
                creator_key,
            }),
            tunnel: Some(Tunnel {
                attachment: OutsideAttachment {
                    seat,
                    visit: id,
                    observed: None,
                    until_ms: until,
                },
                member,
                endpoint,
                _owner: owner,
                // The seat is the room's already: nothing to report, verify or commit again.
                reported: true,
                verified: true,
                attached,
            }),
        };
        let _ = ticket.keep_route_until(now, Some(until));
        let sent = Self::send_grant(&done, id, ticket, now, &mut submit);
        self.visit = Some(Box::new(Visit {
            id,
            invite: InviteStamp {
                readiness: resume_id,
                epoch: 0,
                serial: 0,
            },
            last: now,
            until,
            completed: Some(done),
        }));
        sent
    }

    fn send_grant(
        done: &Completion,
        id: OutsideVisit,
        ticket: &mut Ticket,
        now: u64,
        submit: &mut impl FnMut(&[u8]) -> bool,
    ) -> bool {
        let Some(grant) = &done.grant else {
            return false;
        };
        let notice = RouteNotice {
            nomination: id.ticket,
            route: id.route,
            grant: Some(RouteGrant {
                attach: grant.attach,
                guest_key: grant.guest_key.clone(),
                creator_key: grant.creator_key.clone(),
            }),
        };
        notice
            .encode()
            .is_some_and(|body| send(ticket, now, Kind::Route, &body[..], submit))
    }

    fn tunnel(&mut self, host: &mut Host, now: u64) -> Option<&mut Completion> {
        let visit = self.visit.as_mut()?;
        if host.coordinator_generation() != visit.id.term || now < visit.last {
            return None;
        }
        let completed = visit.completed.as_mut()?;
        let tunnel = completed.tunnel.as_mut()?;
        if (!tunnel.attached && now >= visit.until)
            || !host.seat_live(tunnel.attachment.seat, now)
            || !tunnel.endpoint.live(now)
        {
            return None;
        }
        Some(completed)
    }

    pub(super) fn next_attachment(
        &mut self,
        host: &mut Host,
        now: u64,
    ) -> Option<OutsideAttachment> {
        let finished = self.tunnel(host, now)?;
        let tunnel = finished.tunnel.as_mut()?;
        if tunnel.reported || tunnel.attached {
            return None;
        }
        tunnel.reported = true;
        Some(tunnel.attachment)
    }

    pub(super) fn verify_attach(
        &mut self,
        host: &mut Host,
        seat: SeatId,
        now: u64,
        (challenge, fields, proof): (&[u8; 16], &[u8], &[u8; 32]),
    ) -> bool {
        let Some(finished) = self.tunnel(host, now) else {
            return false;
        };
        let Some(tunnel) = finished.tunnel.as_mut() else {
            return false;
        };
        if tunnel.attachment.seat != seat || tunnel.verified || tunnel.attached {
            return false;
        }
        let id = tunnel.attachment.visit;
        if !host.verify_outside_attach(tunnel.attachment, now, challenge, fields, proof) {
            self.close(host, id);
            return false;
        }
        tunnel.verified = true;
        true
    }

    pub(super) fn commit(&mut self, host: &mut Host, seat: SeatId, now: u64) -> bool {
        let Some(finished) = self.tunnel(host, now) else {
            return false;
        };
        let Some(tunnel) = finished.tunnel.as_mut() else {
            return false;
        };
        if tunnel.attachment.seat != seat
            || !tunnel.verified
            || tunnel.attached
            || !host.commit_seat(seat, now)
        {
            return false;
        }
        tunnel.attached = tunnel.endpoint.attached(now);
        debug_assert!(tunnel.attached);
        finished.grant = None;
        tunnel.attached
    }

    pub(super) fn endpoint(
        &mut self,
        host: &mut Host,
        seat: SeatId,
        now: u64,
    ) -> Option<&mut Endpoint> {
        let finished = self.tunnel(host, now)?;
        let tunnel = finished.tunnel.as_mut()?;
        (tunnel.attachment.seat == seat).then_some(&mut tunnel.endpoint)
    }

    pub(super) fn inbound_endpoint(
        &mut self,
        host: &mut Host,
        source: SocketAddrV4,
        wire: &[u8],
        now: u64,
    ) -> Option<(SeatId, &mut Endpoint)> {
        let header = Datagram::decode_volunteer(wire)?.header;
        let finished = self.tunnel(host, now)?;
        let tunnel = finished.tunnel.as_mut()?;
        let id = tunnel.attachment.visit;
        (header.kind == AdmissionKind::Sealed
            && id.endpoint == source
            && header.nomination == id.ticket
            && header.route == id.route)
            .then_some((tunnel.attachment.seat, &mut tunnel.endpoint))
    }

    pub(super) fn carried_member(&mut self, host: &mut Host, now: u64) -> Option<[u8; 16]> {
        let finished = self.tunnel(host, now)?;
        let tunnel = finished.tunnel.as_ref()?;
        tunnel.attached.then_some(tunnel.member)
    }

    pub(super) fn control_deadline(&mut self, host: &mut Host, now: u64) -> Option<u64> {
        let visit = self.visit.as_mut()?;
        if host.coordinator_generation() != visit.id.term || now < visit.last {
            return None;
        }
        let tunnel = visit
            .completed
            .as_mut()
            .and_then(|done| done.tunnel.as_mut());
        match tunnel {
            Some(tunnel) if tunnel.attached => tunnel.endpoint.volunteer_deadline(now),
            _ => (now < visit.until).then_some(visit.until),
        }
    }

    /// Keep close/control usable until the already-established route deadline.
    pub(super) fn keep_route_control(&self, ticket: &mut Ticket, now: u64, deadline: u64) -> bool {
        self.visit.as_ref().is_some_and(|visit| {
            ticket_owns(visit.id, ticket, now)
                && visit
                    .completed
                    .as_ref()
                    .and_then(|done| done.tunnel.as_ref())
                    .is_some_and(|tunnel| tunnel.attached)
                && ticket.keep_route_until(now, Some(deadline))
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn outside_invite_requires_its_exact_ticket_epoch_and_original_deadline() {
        let stamp = InviteStamp {
            readiness: [6; 20],
            epoch: 12,
            serial: 34,
        };
        let row = Readiness {
            id: stamp.readiness,
            serial: 56,
            epoch: stamp.epoch,
            until: 100,
        };
        assert_eq!(InviteStamp::bind(row, 34, 56, 12, 99), Some(stamp));
        assert_eq!(InviteStamp::bind(row, 34, 57, 12, 99), None);
        assert_eq!(InviteStamp::bind(row, 34, 56, 13, 99), None);
        assert_eq!(InviteStamp::bind(row, 34, 56, 12, 100), None);
    }
}
