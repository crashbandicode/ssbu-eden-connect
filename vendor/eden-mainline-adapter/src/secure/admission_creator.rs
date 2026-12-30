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
use super::admission_wire::RESUME_GRANT_PAYLOAD;
use super::driver::{DISPLAY_MS, GRACE_MS};
use super::seat_path::{self, RESUME_LEN};
use super::wire::{join_group, Frame, Message, Packet};

const CONTROL_FRAME_BYTES: usize = FLIGHT_BODY_MAX + CONTROL_OVERHEAD;

/// DESIGN-paths §4a: a held seat's Endpoint on its way from the member row or volunteer lane that carried it to
/// the lane its resume came through.
pub(super) struct MovedEndpoint {
    pub endpoint: Endpoint,
    #[allow(dead_code)] // DESIGN-paths §4a: the volunteer resume row reads it
    pub member: [u8; 16],
    /// The member visit it leaves (that helper gets the existing Close); None for a volunteer lane.
    pub visit: Option<CarriedVisit>,
}

/// The creator accepts at most `admission_carrier::VISITS` carried visits per live carrier seat (Ruling 1366, the
/// carrier's visit table); each is handled by its own id (carrier, term, nomination, route) alone.
#[derive(Default)]
pub(super) struct CreatorAdmission {
    serial: u64,
    carriers: Vec<NominationRow>,
    /// §12: the endpoints of seats whose carrier left while they stay seated (held): kept for their
    /// resume, which needs the same session; dropped (and wiped) when the seat ends.
    held: Vec<(SeatId, Endpoint, [u8; 16])>,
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
    /// §12 full room: the nomination is resume-only (Keep), published nowhere.
    kept: bool,
    /// The same table size as the carrier's (`admission_carrier::VISITS`).
    visits: [Option<Visit>; super::admission_carrier::VISITS],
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
    /// §12: the sealed grant of the resume that made this tunnel, sent again for the same proof.
    resume_grant: Option<(u64, Vec<u8>)>,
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

    /// Put a visit in the first free place of the table (callers check that one is free).
    fn place(&mut self, visit: Visit) {
        if let Some(slot) = self.visits.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some(visit);
        }
    }

    fn visit_index(&self, id: CarriedVisit) -> Option<usize> {
        self.visits.iter().position(|visit| visit.as_ref().is_some_and(|visit| visit.id() == id))
    }

    /// Close this one visit; the carrier's other visits stay as they are.
    fn close_visit(&mut self, host: &mut Host, id: CarriedVisit) {
        if let Some(index) = self.visit_index(id) {
            host.revoke_carried(id);
            self.visits[index] = Some(Visit::Closing(id));
        }
    }

    fn send_close(&mut self, control: &mut MemberControl, submit: &mut impl FnMut(&[u8]) -> bool) {
        for index in 0..self.visits.len() {
            let Some(Visit::Closing(id)) = self.visits[index] else {
                continue;
            };
            let mut output = [0; CONTROL_FRAME_BYTES];
            let notice = RouteNotice {
                nomination: id.nomination,
                route: id.route,
                grant: None,
            };
            if !control
                .seal_admission_route(&notice, &mut output)
                .is_some_and(|len| submit(&output[..len]))
            {
                return; // ordered control: the next service sends it again
            }
            self.visits[index] = None;
        }
    }

    fn revoke_publication(
        &mut self,
        control: &mut MemberControl,
        submit: &mut impl FnMut(&[u8]) -> bool,
    ) {
        if !self.published && !self.kept {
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
            self.kept = false;
        }
    }
}

impl CreatorAdmission {
    pub(super) fn carried_members(
        &self, host: &mut Host, now: u64, members: &mut [[u8; 16]; super::roster_limits::MAX_ROOM_PEERS],
    ) -> usize {
        let mut count = 0;
        for row in &self.carriers {
            if !row.live(host, now) {
                continue;
            }
            for visit in row.visits.iter().flatten() {
                if let Visit::Tunnel(tunnel) = visit {
                    if tunnel.attached && host.seat_live(tunnel.attachment.seat, now) && count < members.len() {
                        members[count] = tunnel.member;
                        count += 1;
                    }
                }
            }
        }
        count
    }

    /// DESIGN-paths §4a: a held seat's session leaves the member that carried it for another lane. Its Endpoint
    /// goes with it (rebound there); the member's row keeps no visit for it.
    #[allow(dead_code)] // DESIGN-paths §4a: the member and volunteer resume rows call this next
    pub(super) fn take_seat(&mut self, seat: SeatId) -> Option<MovedEndpoint> {
        if let Some(index) = self.held.iter().position(|(held, ..)| *held == seat) {
            let (_, endpoint, member) = self.held.swap_remove(index);
            return Some(MovedEndpoint { endpoint, member, visit: None });
        }
        let slot = self.carriers.iter_mut().flat_map(|row| row.visits.iter_mut()).find(|slot| {
            matches!(slot, Some(Visit::Tunnel(tunnel)) if tunnel.attachment.seat == seat)
        })?;
        let Some(Visit::Tunnel(tunnel)) = slot.take() else {
            return None;
        };
        let tunnel = *tunnel;
        // §12: the old helper gets the existing Close on its row's next service.
        *slot = Some(Visit::Closing(tunnel.attachment.visit));
        Some(MovedEndpoint {
            endpoint: tunnel.endpoint,
            member: tunnel.member,
            visit: Some(tunnel.attachment.visit),
        })
    }

    pub(super) fn attachment(&self, seat: SeatId) -> Option<CarriedAttachment> {
        self.carriers.iter().flat_map(|row| row.visits.iter().flatten()).find_map(|visit| match visit {
            Visit::Tunnel(tunnel) if tunnel.attachment.seat == seat => Some(tunnel.attachment),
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
        // §12 full room (as the volunteers' kept registration): a member nominated in a full room carries only
        // held seats' resumes (Keep), published nowhere; service renews it while the room stays full.
        let keep = match host.tick(now) {
            Availability::Open => false,
            Availability::Full => true,
            _ => return None,
        };
        let owner = Self::owner(host, carrier, control)?;
        let previous = self.carriers.iter_mut().find(|row| row.seat == carrier);
        if previous.as_ref().is_some_and(|row| {
            !row.owner.ptr_eq(&owner)
                || (keep && row.kept)
                || (row.published && row.invite_serial == invite.serial
                    && row.publication.epoch == invite.keys.epoch())
        }) {
            return None;
        }
        let serial = self.serial.checked_add(1)?;
        let term = host.coordinator_generation();
        let endpoint = host.direct_carrier_endpoint(carrier)?;
        let publication = if keep {
            Nomination {
                op: NominationOp::Keep,
                term,
                serial,
                epoch: invite.keys.epoch(),
                remaining_ms: DISPLAY_MS as u32,
                discovery: [0; 20],
            }
        } else {
            Nomination {
                op: NominationOp::Publish,
                term,
                serial,
                epoch: invite.keys.epoch(),
                remaining_ms: u32::try_from(invite.until.checked_sub(now)?).ok()?,
                discovery: invite.keys.member_admission_id(),
            }
        };
        let len = control.seal_admission_nomination(publication, out)?;
        self.serial = serial;
        let mut row = NominationRow {
            seat: carrier,
            owner,
            endpoint,
            publication,
            invite_serial: invite.serial,
            until: if keep { now.saturating_add(DISPLAY_MS) } else { invite.until },
            at: now,
            published: !keep,
            kept: keep,
            visits: Default::default(),
        };
        if let Some(previous) = previous {
            row.visits = std::mem::take(&mut previous.visits);
            *previous = row;
        } else {
            self.carriers.push(row);
        }
        Some(len)
    }

    fn purge(&mut self, host: &mut Host, now: u64) {
        let held = &mut self.held;
        self.carriers.retain_mut(|row| {
            if row.live(host, now) {
                return true;
            }
            // The carrier left: every visit it carried ends, each by its own id. A seat it carried that
            // stays seated keeps its end of the session for its resume (§12).
            for visit in row.visits.iter_mut() {
                let Some(gone) = visit.take() else { continue };
                host.revoke_carried(gone.id());
                if let Visit::Tunnel(tunnel) = gone {
                    if tunnel.attached && host.seat_live(tunnel.attachment.seat, now) {
                        held.push((tunnel.attachment.seat, tunnel.endpoint, tunnel.member));
                    }
                }
            }
            false
        });
        self.held.retain(|(seat, ..)| host.seat_live(*seat, now));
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
        // Each visit ends on its own conditions; one carried player leaving touches no other visit.
        let ending = row
            .visits
            .iter()
            .flatten()
            .filter(|visit| match visit {
                Visit::Flight { until, .. } => !admitting || now >= *until,
                Visit::Tunnel(tunnel) => {
                    // §12 (b): a seat that moved off this tunnel closes it, its seat stays.
                    host.seat_left_tunnel(tunnel.attachment.seat)
                        || !host.seat_live(tunnel.attachment.seat, now)
                        || !tunnel.attached && (!admitting || now >= tunnel.attachment.until_ms)
                }
                Visit::Closing(_) => false,
            })
            .map(Visit::id)
            .collect::<Vec<_>>();
        for id in ending {
            row.close_visit(host, id);
        }
        row.send_close(control, &mut submit);
        // §12 full room (as the volunteers' Keep): a member that carries for this room keeps carrying held
        // seats' resumes, resume-only, instead of losing its nomination when the room fills. A freed seat
        // brings back the ordinary publication by the existing `nominate` path.
        if allowed && state == Availability::Full && (row.published || row.kept) {
            if !row.kept || now.saturating_add(GRACE_MS) >= row.until {
                let serial = self.serial.saturating_add(1);
                let keep = Nomination {
                    op: NominationOp::Keep,
                    serial,
                    remaining_ms: DISPLAY_MS as u32,
                    discovery: [0; 20],
                    ..row.publication
                };
                let mut output = [0; CONTROL_FRAME_BYTES];
                if control.seal_admission_nomination(keep, &mut output).is_some_and(|len| submit(&output[..len])) {
                    self.serial = serial;
                    row.publication = keep;
                    row.published = false;
                    row.kept = true;
                    row.until = now.saturating_add(DISPLAY_MS);
                }
            }
        } else if !admitting || state == Availability::Full || now >= row.until {
            row.revoke_publication(control, &mut submit);
        }
        if !row.published && !row.kept && row.visits.iter().all(Option::is_none) {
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
        // `take_outside`: a resumed seat's end of the session when a volunteer's lane holds it (this
        // table does not).
        (entropy, clock, take_outside): (
            &mut impl Entropy,
            impl FnOnce() -> u64,
            impl FnOnce(SeatId) -> Option<MovedEndpoint>,
        ),
        mut submit: impl FnMut(&[u8]) -> bool,
    ) -> Result<bool, HandshakeError> {
        self.purge(host, now);
        let Some(owner) = Self::owner(host, carrier, control) else {
            return Ok(false);
        };
        let Some(row_index) = self
            .carriers
            .iter()
            .position(|row| row.seat == carrier && row.owner.ptr_eq(&owner))
        else {
            return Ok(false);
        };
        let Some(flight) = control.open_admission_flight(wire) else {
            return Ok(false);
        };
        if let Ok(proof) = <[u8; RESUME_LEN]>::try_from(flight.inner()) {
            if super::admission_wire::is_resume_proof(&proof) {
                let lane = (flight.nomination, flight.route, flight.observed);
                return Ok(self.resume(host, (row_index, control), lane, &proof, now, (entropy, take_outside), &mut submit));
            }
        }
        let row = &mut self.carriers[row_index];
        let Some(frame) = Frame::parse(flight.inner()) else {
            return Ok(false);
        };
        let id = row.route(flight.nomination, flight.route);
        let index = row.visit_index(id);
        // A new visit only while the table has room, and never for a route this carrier already holds.
        let (stamp, until) = match index.and_then(|index| row.visits[index].as_ref()) {
            None if frame.kind == Message::Hello
                && row.visits.iter().any(Option::is_none)
                && id.nomination == row.publication.serial
                && row.published
                && host.tick(now) == Availability::Open => (
                    InviteStamp { epoch: row.publication.epoch, serial: row.invite_serial },
                    row.until,
                ),
            Some(Visit::Flight { invite, until, .. }) => (*invite, *until),
            Some(Visit::Tunnel(tunnel)) if !tunnel.attached && frame.kind == Message::GuestConfirm => {
                (tunnel.invite, tunnel.attachment.until_ms)
            }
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
        if index.is_none() && frame.body != invite.keys.room_tag() {
            // Only a definitive mismatch on the authenticated current
            // nomination closes the carrier's fresh visit.
            row.place(Visit::Closing(id));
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
        let current = row.visit_index(id);
        if current.is_none()
            || made_share
                && current.is_some_and(|index| matches!(row.visits[index], Some(Visit::Flight { shared: false, .. })))
        {
            let confirm_until = now.saturating_add(CONFIRM_MS).min(invite.until);
            // Replacing the publication never extends the older visit.
            let until = if id.nomination == row.publication.serial {
                confirm_until
            } else {
                confirm_until.min(until)
            };
            let visit = Visit::Flight { id, invite: stamp, until, shared: made_share };
            match current {
                Some(index) => row.visits[index] = Some(visit),
                None => row.place(visit),
            }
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
            row.close_visit(host, id);
            row.send_close(control, &mut submit);
        }
        Ok(sent)
    }

    /// §12 through a member: a held seat's resume proof carried over this row's lane. The creator
    /// checks it (`open_resume`: held, generation, counter, tag) before anything changes; then the
    /// seat's endpoint moves to this lane by `rebind` (a direct seat gets one from its own keys), the
    /// carrier gets the existing route grant and the seat its grant sealed under the proof's one-time
    /// key. No seat reservation, no Hello; the old helper gets the existing Close. A repeated proof
    /// gets the same grant again and changes nothing.
    #[allow(clippy::too_many_arguments)]
    fn resume(
        &mut self,
        host: &mut Host,
        (row, control): (usize, &mut MemberControl),
        (nomination, route, observed): (u64, [u8; 16], Option<SocketAddrV4>),
        proof: &[u8; RESUME_LEN],
        now: u64,
        (entropy, take_outside): (&mut impl Entropy, impl FnOnce(SeatId) -> Option<MovedEndpoint>),
        submit: &mut impl FnMut(&[u8]) -> bool,
    ) -> bool {
        let id = self.carriers[row].route(nomination, route);
        let Some((path, counter, _)) = seat_path::parse_resume(proof) else { return false };
        let mut output = [0; CONTROL_FRAME_BYTES];
        if let Some(index) = self.carriers[row].visit_index(id) {
            let Some(Visit::Tunnel(tunnel)) = &self.carriers[row].visits[index] else { return false };
            let Some((_, grant)) = tunnel.resume_grant.as_ref().filter(|(held, _)| *held == counter) else { return false };
            return control
                .seal_admission_flight((nomination, route), grant, None, &mut output)
                .is_some_and(|len| submit(&output[..len]));
        }
        {
            let lane = &self.carriers[row];
            if nomination != lane.publication.serial || !(lane.published || lane.kept) || lane.visits.iter().all(Option::is_some) {
                return false;
            }
        }
        if !host.resume_names_a_seat(proof) {
            // No seat of this room has that path number: nothing can ever come of this visit. The member
            // took a place for it on a cookie alone (it cannot check a proof), so it gets the existing Close
            // at once, as for a Hello with the wrong room tag. A proof of a known seat that is not held yet
            // keeps its visit: its next copy may be taken.
            self.carriers[row].place(Visit::Closing(id));
            self.carriers[row].send_close(control, submit);
            return false;
        }
        let Some(seat) = host.open_resume(proof, (nomination, route), now) else { return false };
        let Some(scope) = Scope::new(host.room_id(), id.term, nomination, route, join_group(path)) else { return false };
        let Some(member) = host.seat_member(seat) else { return false };
        let mut creator_key = zeroize::Zeroizing::new([0; 32]);
        if entropy.fill(&mut creator_key[..]).is_err() {
            return false;
        }
        let (guest_key, grant, inner) = {
            let Some(keys) = host.seat_keys(seat) else { return false };
            let Some(root) = seat_path::resume_hop_root(keys, &route, counter) else { return false };
            let mut grant = [0; seat_path::GRANT_HEADER + RESUME_GRANT_PAYLOAD + seat_path::TAG];
            let Some(len) = seat_path::write_resume_grant(keys, counter, (nomination, route), &id.term.to_be_bytes(), &mut grant)
            else {
                return false;
            };
            (scope.guest_hop_key(&root), grant[..len].to_vec(), seat_path::seat_inner_root(keys))
        };
        let notice = RouteNotice {
            nomination,
            route,
            grant: Some(RouteGrant { attach: member, guest_key, creator_key: creator_key.clone() }),
        };
        if !control.seal_admission_route(&notice, &mut output).is_some_and(|len| submit(&output[..len]))
            || !control
                .seal_admission_flight((nomination, route), &grant, None, &mut output)
                .is_some_and(|len| submit(&output[..len]))
        {
            return false;
        }
        let (tuple, owner) = (self.carriers[row].endpoint, self.carriers[row].owner.clone());
        let clocks = (now, now.saturating_add(CONFIRM_MS));
        // The seat's end of the session comes from wherever it is: a member's row or the kept ends here, or
        // a volunteer's lane. Only a seat with none (a direct one) gets a new end from its own keys; a new
        // end beside a live one would not match the keys and sequence the seat goes on with.
        let endpoint = match self.take_seat(seat).or_else(|| take_outside(seat)) {
            Some(moved) => {
                if let Some(old) = moved.visit {
                    host.revoke_carried(old);
                }
                let mut endpoint = moved.endpoint;
                if !endpoint.rebind(scope, &creator_key, tuple, clocks, owner) {
                    return false;
                }
                endpoint
            }
            None => {
                let Some(inner) = inner else { return false };
                let Some(endpoint) = Endpoint::new(scope, EndpointRole::Creator, tuple, (&creator_key, &inner), clocks, owner) else {
                    return false;
                };
                endpoint
            }
        };
        let mut endpoint = endpoint;
        let attached = endpoint.attached(now);
        let attachment = CarriedAttachment { seat, visit: id, observed, until_ms: clocks.1 };
        let invite = InviteStamp { epoch: self.carriers[row].publication.epoch, serial: self.carriers[row].invite_serial };
        self.carriers[row].place(Visit::Tunnel(Box::new(AdmittedTunnel {
            invite,
            attachment,
            member,
            endpoint,
            reported: true,
            verified: true,
            attached,
            resume_grant: Some((counter, grant)),
        })));
        host.seat_resumed_over(seat, id)
    }

    pub(super) fn next_attachment(
        &mut self,
        host: &mut Host,
        now: u64,
    ) -> Option<CarriedAttachment> {
        self.purge(host, now);
        self.carriers
            .iter_mut()
            .flat_map(|row| row.visits.iter_mut().flatten())
            .find_map(|visit| match visit {
                Visit::Tunnel(tunnel)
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
            .flat_map(|row| row.visits.iter_mut().flatten())
            .find_map(|visit| match visit {
                Visit::Tunnel(tunnel)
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
        // The one tunnel this datagram names by its nomination and route.
        self.carriers
            .iter_mut()
            .filter(|row| row.live(host, now))
            .flat_map(|row| row.visits.iter_mut().flatten())
            .find_map(|visit| match visit {
                Visit::Tunnel(tunnel)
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
            row.live(host, now) && row.visit_index(attachment.visit).is_some_and(|index| matches!(
                &row.visits[index],
                Some(Visit::Tunnel(tunnel)) if tunnel.attachment.seat == attachment.seat
            ))
        }) else {
            return false;
        };
        let index = row.visit_index(attachment.visit).expect("matched visit");
        let Some(Visit::Tunnel(tunnel)) = &mut row.visits[index] else {
            return false;
        };
        if tunnel.verified || now >= tunnel.attachment.until_ms {
            return false;
        }
        if !host.verify_carried_attach(
            attachment.seat, attachment.visit, now, challenge, fields, proof,
        ) {
            row.close_visit(host, attachment.visit);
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
            .flat_map(|row| row.visits.iter_mut().flatten())
            .find_map(|visit| match visit {
                Visit::Tunnel(tunnel) if tunnel.attachment.seat == seat => Some(tunnel),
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
                let tunnel = Visit::Tunnel(Box::new(AdmittedTunnel {
                    invite,
                    attachment,
                    member: attach,
                    endpoint,
                    attached: false,
                    reported: false,
                    verified: false,
                    resume_grant: None,
                }));
                // This visit only: the carrier's other visits keep their own state.
                match self.visit_index(id) {
                    Some(index) => self.visits[index] = Some(tunnel),
                    None => return false,
                }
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
            if let Some(index) = self.visit_index(id) {
                if !matches!(self.visits[index], Some(Visit::Tunnel(_))) {
                    // Authenticated Full is delivered without installing a route.
                    self.visits[index] = None;
                }
            }
        }
        true
    }
}
