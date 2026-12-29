//! Creator-side state for admission over an authenticated room member.

use std::net::SocketAddrV4;
use std::sync::Weak;

use super::admission::{Availability, CONFIRM_MS};
use super::admission_tunnel::{Endpoint, EndpointRole, Scope};
use super::admission_wire::{
    Datagram, Kind, Nomination, NominationOp, RouteGrant, RouteNotice, FLIGHT_BODY_MAX,
};
use super::control::GRANT_BYTES;
use super::crypto::{Entropy, HandshakeError};
use super::host::{CarriedAttachment, CarriedVisit, Host, Invite};
use super::member_control::{MemberControl, CONTROL_OVERHEAD};
use super::seats::SeatId;
use super::wire::{join_group, Frame, Message, Packet};

const CONTROL_FRAME_BYTES: usize = FLIGHT_BODY_MAX + CONTROL_OVERHEAD;

/// The creator accepts at most one carried visit per live carrier seat.
#[derive(Default)]
pub(super) struct CreatorAdmission {
    serial: u64,
    carriers: Vec<NominationRow>,
}

struct NominationRow {
    seat: SeatId,
    owner: Weak<()>,
    endpoint: SocketAddrV4,
    publication: Nomination,
    invite_serial: u64,
    until: u64,
    at: u64,
    published: bool,
    visit: Option<Visit>,
}

#[derive(Clone, Copy)]
struct InviteStamp {
    epoch: u64,
    serial: u64,
}

enum Visit {
    Flight {
        id: CarriedVisit,
        invite: InviteStamp,
        until: u64,
        shared: bool,
    },
    Tunnel(Box<AdmittedTunnel>),
    Closing(CarriedVisit),
}

struct AdmittedTunnel {
    invite: InviteStamp,
    attachment: CarriedAttachment,
    member: [u8; 16],
    endpoint: Endpoint,
    reported: bool,
    verified: bool,
    attached: bool,
}

impl Visit {
    fn id(&self) -> CarriedVisit {
        match self {
            Self::Flight { id, .. } | Self::Closing(id) => *id,
            Self::Tunnel(tunnel) => tunnel.attachment.visit,
        }
    }
}

impl NominationRow {
    fn route(&self, nomination: u64, route: [u8; 16]) -> CarriedVisit {
        CarriedVisit {
            carrier: self.seat,
            carrier_ip: *self.endpoint.ip(),
            term: self.publication.term,
            nomination,
            route,
        }
    }

    fn live(&self, host: &Host, now: u64) -> bool {
        now >= self.at
            && self.owner.strong_count() != 0
            && host.coordinator_generation() == self.publication.term
            && host.direct_carrier_endpoint(self.seat) == Some(self.endpoint)
    }

    fn close_visit(&mut self, host: &mut Host) {
        if let Some(visit) = self.visit.take() {
            let id = visit.id();
            host.revoke_carried(id);
            self.visit = Some(Visit::Closing(id));
        }
    }

    fn send_close(&mut self, control: &mut MemberControl, submit: &mut impl FnMut(&[u8]) -> bool) {
        let Some(Visit::Closing(id)) = self.visit else {
            return;
        };
        let mut output = [0; CONTROL_FRAME_BYTES];
        let notice = RouteNotice {
            nomination: id.nomination,
            route: id.route,
            grant: None,
        };
        if control
            .seal_admission_route(&notice, &mut output)
            .is_some_and(|len| submit(&output[..len]))
        {
            self.visit = None;
        }
    }

    fn revoke_publication(
        &mut self,
        control: &mut MemberControl,
        submit: &mut impl FnMut(&[u8]) -> bool,
    ) {
        if !self.published {
            return;
        }
        let notice = Nomination {
            op: NominationOp::Revoke,
            remaining_ms: 0,
            discovery: [0; 20],
            ..self.publication
        };
        let mut output = [0; CONTROL_FRAME_BYTES];
        if control
            .seal_admission_nomination(notice, &mut output)
            .is_some_and(|len| submit(&output[..len]))
        {
            self.published = false;
        }
    }
}

impl CreatorAdmission {
    pub(super) fn carried_members(
        &self, host: &mut Host, now: u64, members: &mut [[u8; 16]; super::roster_limits::MAX_ROOM_PEERS],
    ) -> usize {
        let mut count = 0;
        for row in &self.carriers {
            if let Some(Visit::Tunnel(tunnel)) = &row.visit {
                if row.live(host, now) && tunnel.attached && host.seat_live(tunnel.attachment.seat, now) {
                    members[count] = tunnel.member;
                    count += 1;
                }
            }
        }
        count
    }

    pub(super) fn attachment(&self, seat: SeatId) -> Option<CarriedAttachment> {
        self.carriers.iter().find_map(|row| match &row.visit {
            Some(Visit::Tunnel(tunnel)) if tunnel.attachment.seat == seat => Some(tunnel.attachment),
            _ => None,
        })
    }

    fn owner(host: &Host, seat: SeatId, control: &mut MemberControl) -> Option<Weak<()>> {
        if !host.owns_control(control) || control.certification_departure_member(seat).is_none() {
            return None;
        }
        control.admission_owner()
    }

    /// The invite comes from the creator's current or grace invitation list.
    pub(super) fn nominate(
        &mut self,
        host: &mut Host,
        (carrier, control): (SeatId, &mut MemberControl),
        invite: Invite<'_>,
        now: u64,
        out: &mut [u8],
    ) -> Option<usize> {
        self.purge(host, now);
        if host.tick(now) != Availability::Open {
            return None;
        }
        let owner = Self::owner(host, carrier, control)?;
        let previous = self.carriers.iter_mut().find(|row| row.seat == carrier);
        if previous.as_ref().is_some_and(|row| {
            !row.owner.ptr_eq(&owner)
                || (row.published && row.invite_serial == invite.serial
                    && row.publication.epoch == invite.keys.epoch())
        }) {
            return None;
        }
        let serial = self.serial.checked_add(1)?;
        let term = host.coordinator_generation();
        let endpoint = host.direct_carrier_endpoint(carrier)?;
        let publication = Nomination {
            op: NominationOp::Publish,
            term,
            serial,
            epoch: invite.keys.epoch(),
            remaining_ms: u32::try_from(invite.until.checked_sub(now)?).ok()?,
            discovery: invite.keys.member_admission_id(),
        };
        let len = control.seal_admission_nomination(publication, out)?;
        self.serial = serial;
        let mut row = NominationRow {
            seat: carrier,
            owner,
            endpoint,
            publication,
            invite_serial: invite.serial,
            until: invite.until,
            at: now,
            published: true,
            visit: None,
        };
        if let Some(previous) = previous {
            row.visit = previous.visit.take();
            *previous = row;
        } else {
            self.carriers.push(row);
        }
        Some(len)
    }

    fn purge(&mut self, host: &mut Host, now: u64) {
        self.carriers.retain(|row| {
            if row.live(host, now) {
                return true;
            }
            if let Some(visit) = &row.visit {
                host.revoke_carried(visit.id());
            }
            false
        });
    }

    /// Drive expiry and send an exact Close through the same ordered control.
    /// If the queue declines it, the row keeps only the scope for the next service.
    pub(super) fn service(
        &mut self,
        host: &mut Host,
        (carrier, control): (SeatId, &mut MemberControl),
        (allowed, now): (bool, u64),
        mut submit: impl FnMut(&[u8]) -> bool,
    ) {
        self.purge(host, now);
        let Some(owner) = Self::owner(host, carrier, control) else {
            return;
        };
        let Some(index) = self
            .carriers
            .iter()
            .position(|row| row.seat == carrier && row.owner.ptr_eq(&owner))
        else {
            return;
        };
        let row = &mut self.carriers[index];
        row.at = now;
        let state = host.tick(now);
        let admitting = allowed && matches!(state, Availability::Open | Availability::Full);
        if row.visit.as_ref().is_some_and(|visit| match visit {
            Visit::Flight { until, .. } => !admitting || now >= *until,
            Visit::Tunnel(tunnel) => {
                !host.seat_live(tunnel.attachment.seat, now)
                    || !tunnel.attached && (!admitting || now >= tunnel.attachment.until_ms)
            }
            Visit::Closing(_) => false,
        }) {
            row.close_visit(host);
        }
        row.send_close(control, &mut submit);
        if !admitting || state == Availability::Full || now >= row.until {
            row.revoke_publication(control, &mut submit);
        }
        if !row.published && row.visit.is_none() {
            self.carriers.swap_remove(index);
        }
    }

    /// Process an EDMI 23 only on the member control that owns this nomination.
    /// The callback must enqueue accepted messages in order.
    pub(super) fn receive<'a>(
        &mut self,
        host: &mut Host,
        (carrier, control): (SeatId, &mut MemberControl),
        wire: &[u8],
        (invites, now): (impl FnOnce(u64) -> [Option<Invite<'a>>; 4], u64),
        (entropy, clock): (&mut impl Entropy, impl FnOnce() -> u64),
        mut submit: impl FnMut(&[u8]) -> bool,
    ) -> Result<bool, HandshakeError> {
        self.purge(host, now);
        let Some(owner) = Self::owner(host, carrier, control) else {
            return Ok(false);
        };
        let Some(row) = self
            .carriers
            .iter_mut()
            .find(|row| row.seat == carrier && row.owner.ptr_eq(&owner))
        else {
            return Ok(false);
        };
        let Some(flight) = control.open_admission_flight(wire) else {
            return Ok(false);
        };
        let Some(frame) = Frame::parse(flight.inner()) else {
            return Ok(false);
        };
        let id = row.route(flight.nomination, flight.route);
        let same = row.visit.as_ref().is_some_and(|visit| visit.id() == id);
        let (stamp, until) = match row.visit.as_ref() {
            None if frame.kind == Message::Hello
                && id.nomination == row.publication.serial
                && row.published
                && host.tick(now) == Availability::Open => (
                    InviteStamp { epoch: row.publication.epoch, serial: row.invite_serial },
                    row.until,
                ),
            Some(Visit::Flight { invite, until, .. }) if same => (*invite, *until),
            Some(Visit::Tunnel(tunnel))
                if same && !tunnel.attached && frame.kind == Message::GuestConfirm =>
                (tunnel.invite, tunnel.attachment.until_ms),
            _ => return Ok(false),
        };
        if frame.context.epoch != stamp.epoch || now >= until {
            return Ok(false);
        }
        let invite = invites(stamp.epoch).into_iter().flatten().find(|invite| {
            invite.serial == stamp.serial && now < invite.until
        });
        let Some(invite) = invite else {
            return Ok(false);
        };
        row.at = now;
        if row.visit.is_none() && frame.body != invite.keys.room_tag() {
            // Only a definitive mismatch on the authenticated current
            // nomination closes the carrier's fresh visit.
            row.visit = Some(Visit::Closing(id));
            row.send_close(control, &mut submit);
            return Ok(false);
        }
        let Some(response) = host.receive_carried_timed(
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
        let made_share = frame.kind == Message::GuestShare;
        if row.visit.is_none()
            || made_share && matches!(row.visit, Some(Visit::Flight { shared: false, .. }))
        {
            let confirm_until = now.saturating_add(CONFIRM_MS).min(invite.until);
            // Replacing the publication never extends the older visit.
            let until = if id.nomination == row.publication.serial {
                confirm_until
            } else {
                confirm_until.min(until)
            };
            row.visit = Some(Visit::Flight { id, invite: stamp, until, shared: made_share });
        }
        let decision = host.control_reply_carried(id, &response).copied();
        let sent = row.send_response(
            host,
            control,
            id,
            stamp,
            frame,
            now,
            &response,
            decision.as_ref(),
            entropy,
            &mut submit,
        );
        if !sent {
            row.close_visit(host);
            row.send_close(control, &mut submit);
        }
        Ok(sent)
    }

    pub(super) fn next_attachment(
        &mut self,
        host: &mut Host,
        now: u64,
    ) -> Option<CarriedAttachment> {
        self.purge(host, now);
        self.carriers
            .iter_mut()
            .find_map(|row| match &mut row.visit {
                Some(Visit::Tunnel(tunnel))
                    if !tunnel.reported
                        && now < tunnel.attachment.until_ms
                        && host.seat_live(tunnel.attachment.seat, now) =>
                {
                    tunnel.reported = true;
                    Some(tunnel.attachment)
                }
                _ => None,
            })
    }

    pub(super) fn endpoint(
        &mut self,
        host: &mut Host,
        seat: SeatId,
        now: u64,
    ) -> Option<&mut Endpoint> {
        if !host.seat_live(seat, now) {
            return None;
        }
        self.carriers
            .iter_mut()
            .filter(|row| row.live(host, now))
            .find_map(|row| match &mut row.visit {
                Some(Visit::Tunnel(tunnel))
                    if tunnel.attachment.seat == seat
                        && (tunnel.attached || now < tunnel.attachment.until_ms) =>
                {
                    Some(&mut tunnel.endpoint)
                }
                _ => None,
            })
    }

    pub(super) fn inbound_endpoint(
        &mut self,
        host: &mut Host,
        wire: &[u8],
        now: u64,
    ) -> Option<(SeatId, &mut Endpoint)> {
        let header = Datagram::decode(wire)?.header;
        if header.kind != Kind::Sealed {
            return None;
        }
        self.carriers
            .iter_mut()
            .filter(|row| row.live(host, now))
            .find_map(|row| match &mut row.visit {
                Some(Visit::Tunnel(tunnel))
                    if tunnel.attachment.visit.route == header.route
                        && tunnel.attachment.visit.nomination == header.nomination
                        && (tunnel.attached || now < tunnel.attachment.until_ms) =>
                {
                    Some((tunnel.attachment.seat, &mut tunnel.endpoint))
                }
                _ => None,
            })
            .filter(|(seat, _)| host.seat_live(*seat, now))
    }

    pub(super) fn verify_attach(
        &mut self,
        host: &mut Host,
        attachment: CarriedAttachment,
        now: u64,
        (challenge, fields, proof): (&[u8; 16], &[u8], &[u8; 32]),
    ) -> bool {
        let Some(row) = self.carriers.iter_mut().find(|row| {
            row.live(host, now) && matches!(&row.visit, Some(Visit::Tunnel(tunnel))
                if tunnel.attachment.seat == attachment.seat
                    && tunnel.attachment.visit == attachment.visit)
        }) else {
            return false;
        };
        let Some(Visit::Tunnel(tunnel)) = &mut row.visit else {
            return false;
        };
        if tunnel.verified || now >= tunnel.attachment.until_ms {
            return false;
        }
        if !host.verify_carried_attach(
            attachment.seat, attachment.visit, now, challenge, fields, proof,
        ) {
            row.close_visit(host);
            return false;
        }
        tunnel.verified = true;
        true
    }

    pub(super) fn commit(&mut self, host: &mut Host, seat: SeatId, now: u64) -> bool {
        let Some(tunnel) = self
            .carriers
            .iter_mut()
            .filter(|row| row.live(host, now))
            .find_map(|row| match &mut row.visit {
                Some(Visit::Tunnel(tunnel)) if tunnel.attachment.seat == seat => Some(tunnel),
                _ => None,
            })
        else {
            return false;
        };
        if !tunnel.verified || tunnel.attached || now >= tunnel.attachment.until_ms
            || !tunnel.endpoint.live(now) || !host.commit_seat(seat, now)
        {
            return false;
        }
        tunnel.attached = tunnel.endpoint.attached(now);
        debug_assert!(tunnel.attached);
        true
    }
}

impl NominationRow {
    #[allow(clippy::too_many_arguments)]
    fn send_response(
        &mut self,
        host: &mut Host,
        control: &mut MemberControl,
        id: CarriedVisit,
        invite: InviteStamp,
        frame: Frame<'_>,
        now: u64,
        response: &Packet,
        decision: Option<&[u8; GRANT_BYTES]>,
        entropy: &mut impl Entropy,
        submit: &mut impl FnMut(&[u8]) -> bool,
    ) -> bool {
        let mut output = [0; CONTROL_FRAME_BYTES];
        if let Some(decision) = decision {
            if let Some((attachment, exporter)) = host.take_carried_attachment(id, response) {
                let Some(scope) = Scope::new(
                    host.room_id(),
                    id.term,
                    id.nomination,
                    id.route,
                    join_group(frame.context.guest),
                ) else {
                    return false;
                };
                let mut creator_key = zeroize::Zeroizing::new([0; 32]);
                if entropy.fill(&mut creator_key[..]).is_err() { return false; }
                let guest_key = scope.guest_hop_key(&exporter);
                let inner_key = scope.end_to_end_key(&exporter);
                let Some(endpoint) = Endpoint::new(
                    scope,
                    EndpointRole::Creator,
                    self.endpoint,
                    (&creator_key, &inner_key),
                    (now, attachment.until_ms),
                    self.owner.clone(),
                ) else {
                    return false;
                };
                // EDMC authenticates these member bytes to the guest.
                let attach = decision[40..56].try_into().expect("fixed member field");
                let notice = RouteNotice {
                    nomination: id.nomination,
                    route: id.route,
                    grant: Some(RouteGrant {
                        attach,
                        guest_key,
                        creator_key,
                    }),
                };
                if !control
                    .seal_admission_route(&notice, &mut output)
                    .is_some_and(|len| submit(&output[..len]))
                {
                    return false;
                }
                self.visit = Some(Visit::Tunnel(Box::new(AdmittedTunnel {
                    invite,
                    attachment,
                    member: attach,
                    endpoint,
                    attached: false,
                    reported: false,
                    verified: false,
                })));
            }
        }
        if !control
            .seal_admission_flight((id.nomination, id.route), response, None, &mut output)
            .is_some_and(|len| submit(&output[..len]))
        {
            return false;
        }
        if let Some(decision) = decision {
            if !control
                .seal_admission_flight((id.nomination, id.route), decision, None, &mut output)
                .is_some_and(|len| submit(&output[..len]))
            {
                return false;
            }
            if !matches!(self.visit, Some(Visit::Tunnel(_))) {
                // Authenticated Full is delivered without installing a route.
                self.visit = None;
            }
        }
        true
    }
}
