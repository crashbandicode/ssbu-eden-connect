use pakery_spake2::Spake2Output;
use std::{io, net::SocketAddrV4};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::roster_limits::MAX_ROOM_MEMBERS;
use super::admission::{Admission, Availability, CONFIRM_MS, PENDING_LIMIT};
use super::control::{self, AttachProof, Grant, GRANT_BYTES};
use super::crypto::{confirm, cookie, nonce, start_host, Entropy, HandshakeError};
use super::keys::EpochSecret;
use super::marks::RoomFullCounts;
use super::member_control::{ActiveMembers, MemberControl, MemberSide};
use std::sync::{Arc, Mutex};
use super::seats::{SeatCounts, SeatId, Seats};
use super::wire::{Context, Frame, Message, Packet, CAPABILITIES};

const COOKIE_SLOT_MS: u64 = 5_000;
// Room burst plus one new trial per second across the two live cookie slots.
const REPLAY_LIMIT: usize = 22;
const HELLO_INTERVAL_MS: u64 = 31;
const HELLO_BURST: u64 = HELLO_INTERVAL_MS * 32;

struct Attempt {
    id: Identity,
    serial: u64,
    seat: Option<SeatId>,
    shared_hold: bool,
    already_confirmed: bool,
    guest_share: [u8; 65],
    response: Packet,
    duplicate_replies: u8,
    alternate_confirmation_checked: bool,
    output: Spake2Output,
    deadline: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity {
    source: SocketAddrV4,
    context: Context,
}

#[derive(Clone, Copy)]
pub(super) struct Invite<'a> {
    pub keys: &'a EpochSecret,
    pub serial: u64,
    pub until: u64,
}

struct Completion {
    id: Identity,
    replay: ConfirmationReplay,
    key: Option<Zeroizing<[u8; 32]>>,
    seat: Option<SeatId>,
    decision: Option<[u8; GRANT_BYTES]>,
    attach: Option<AttachProof>,
    proof_used: bool,
    member_control: Option<Box<MemberControl>>,
}

/// A verified route allowed to complete an application Join.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Attachment {
    pub seat: SeatId,
    pub peer: SocketAddrV4,
    pub until_ms: u64,
}

/// The authenticated endpoint and one-use application session key.
pub struct Authenticated {
    pub peer: SocketAddrV4,
    pub(crate) key: Zeroizing<[u8; 32]>,
    pub(crate) grant: Option<Box<(Grant, AttachProof)>>,
    member_control_taken: bool,
    local_endpoint_report: bool,
    room_routing: bool,
    creator_links: bool,
    pending_control: Option<Box<MemberControl>>,
}

impl Authenticated {
    pub(super) fn new(peer: SocketAddrV4, key: Zeroizing<[u8; 32]>, local_endpoint_report: bool) -> Self {
        Self {
            peer, key, grant: None, member_control_taken: false, local_endpoint_report,
            pending_control: None,
            room_routing: false,
            creator_links: false,
        }
    }

    pub(super) fn with_room_routing(mut self, enabled: bool) -> Self {
        self.room_routing = enabled;
        self
    }

    pub(super) fn with_creator_links(mut self, enabled: bool) -> Self {
        self.creator_links = enabled;
        self
    }

    pub fn expects_local_endpoint_report(&self) -> bool {
        self.local_endpoint_report
    }

    pub fn seal_local_endpoint(
        &mut self, endpoint: SocketAddrV4,
    ) -> Option<[u8; super::member_control::LOCAL_ENDPOINT_REPORT_BYTES]> {
        if !self.local_endpoint_report || self.member_control_taken
            || !super::local_pair::valid_endpoint(endpoint)
        {
            return None;
        }
        let grant = *self.grant()?;
        let control = self.pending_control.get_or_insert_with(|| Box::new(
            MemberControl::new(grant, &self.key, MemberSide::Member)
                .with_local_endpoint_report(true).with_room_routing(self.room_routing)
                .with_creator_links(self.creator_links),
        ));
        control.seal_local_endpoint(endpoint)
    }

    pub fn grant(&self) -> Option<&Grant> {
        self.grant.as_ref().map(|grant| &grant.0)
    }

    pub fn attach_proof(&self, challenge: &[u8; 16], join_fields: &[u8]) -> Option<[u8; 32]> {
        self.grant.as_ref()?.1.sign(challenge, join_fields)
    }

    /// Transfer the control channel once after the application Join succeeds.
    pub fn take_member_control(&mut self) -> Option<Box<MemberControl>> {
        if self.local_endpoint_report && self.pending_control.is_none() {
            return None;
        }
        let grant = *self.grant()?;
        if std::mem::replace(&mut self.member_control_taken, true) {
            return None;
        }
        Some(self.pending_control.take().unwrap_or_else(|| Box::new(
            MemberControl::new(grant, &self.key, MemberSide::Member).with_room_routing(self.room_routing)
                .with_creator_links(self.creator_links),
        )))
    }

    pub fn session_key(&self) -> &[u8; 32] {
        &self.key
    }

    /// Shared Eden and SSC application password, as 32 lowercase ASCII bytes.
    pub fn room_password(&self) -> Zeroizing<[u8; 32]> {
        super::keys::room_password(&self.key)
    }
}

/// Bounded recovery after the host socket has been handed to gameplay.
pub struct ConfirmationReplay {
    peer: SocketAddrV4,
    request: Packet,
    response: Packet,
    until_ms: u64,
    remaining: u8,
}

impl ConfirmationReplay {
    pub fn reply(&mut self, peer: SocketAddrV4, data: &[u8], now_ms: u64) -> Option<&Packet> {
        if now_ms >= self.until_ms
            || peer != self.peer
            || self.remaining == 0
            || !bool::from(self.request[..].ct_eq(data))
        {
            return None;
        }
        self.remaining -= 1;
        Some(&self.response)
    }
}

/// Host-side lifecycle and one authenticated guest seat. The caller runs its
/// DHT publication cancellation whenever this reports a terminal state.
pub struct Host {
    cookie_key: Zeroizing<[u8; 32]>,
    admission: Admission,
    pending: Vec<Attempt>,
    seen: Vec<(Identity, u64)>,
    completed: Vec<Completion>,
    seats: Option<Seats>,
    room_id: [u8; 16],
    coordinator_generation: u64,
    transfer_policy: super::TransferPolicy,
    roster_generation: u64,
    active_members: Option<Arc<Mutex<ActiveMembers>>>,
    // Only a restored certificate, never a roster proposed during a freeze.
    restored_cohort: Option<(u64, [u8; 32])>,
    monotonic_ms: u64,
    hello_credit: u64,
    duplicate_join_groups: u32,
    room_full: Option<RoomFullCounts>,
    local_endpoint_reports: bool,
    room_routing: bool,
    creator_links: bool,
}

impl Host {
    #[inline(never)]
    pub fn new(now_ms: u64, entropy: &mut impl Entropy) -> io::Result<Self> {
        Self::open(now_ms, entropy, None)
    }

    /// Retain authentication state and existing membership across successive
    /// joins. Capacity includes the creator.
    #[inline(never)]
    pub fn with_capacity(now_ms: u64, entropy: &mut impl Entropy, capacity: u8) -> io::Result<Self> {
        Self::open(now_ms, entropy, Some(Seats::new(capacity)?))
    }

    #[inline(never)]
    fn open(now_ms: u64, entropy: &mut impl Entropy, seats: Option<Seats>) -> io::Result<Self> {
        let mut cookie_key = Zeroizing::new([0; 32]);
        entropy.fill(&mut cookie_key[..])?;
        let mut pending = Vec::new();
        let mut seen = Vec::new();
        pending
            .try_reserve_exact(PENDING_LIMIT)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        seen.try_reserve_exact(REPLAY_LIMIT)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        let mut completed = Vec::new();
        let replay_capacity = seats.as_ref().map_or(1, |_| REPLAY_LIMIT);
        completed.try_reserve_exact(replay_capacity).map_err(|_| io::ErrorKind::OutOfMemory)?;
        let mut room_id = [0u8; 16];
        if seats.is_some() {
            entropy.fill(&mut room_id)?;
            if room_id == [0; 16] {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        Ok(Self {
            cookie_key,
            admission: Admission::new(now_ms)?,
            pending,
            seen,
            completed,
            seats,
            room_id,
            coordinator_generation: 1,
            transfer_policy: super::TransferPolicy::Strict,
            roster_generation: 0,
            active_members: None,
            restored_cohort: None,
            monotonic_ms: now_ms,
            hello_credit: HELLO_BURST,
            duplicate_join_groups: 0,
            room_full: None,
            local_endpoint_reports: false,
            room_routing: false,
            creator_links: false,
        })
    }

    pub fn tick(&mut self, now_ms: u64) -> Availability {
        let now_ms = now_ms.max(self.monotonic_ms);
        self.hello_credit =
            HELLO_BURST.min(self.hello_credit.saturating_add(now_ms - self.monotonic_ms));
        self.monotonic_ms = now_ms;
        let state = self.admission.tick(now_ms);
        if state == Availability::Open {
            self.pending.retain(|attempt| now_ms < attempt.deadline);
            self.seen.retain(|&(_, deadline)| now_ms < deadline);
        } else {
            self.pending.clear();
            self.seen.clear();
        }
        if self.seats.is_none()
            && self.completed.first().is_some_and(|done| now_ms >= done.replay.until_ms)
        {
            // No final datagram ever made it onto the wire.
            self.close();
            return Availability::Closed;
        }
        self.completed.retain(|done| now_ms < done.replay.until_ms);
        if let Some(seats) = &mut self.seats {
            seats.expire(now_ms);
            if state != Availability::Open {
                seats.cancel_provisional();
                // Expiry revokes every outstanding Grant and refusal together
                // with the provisional routes, even before an explicit reopen.
                self.completed.clear();
            }
            if state == Availability::Open && seats.full() {
                return Availability::Full;
            }
        }
        if state == Availability::Expired {
            self.cookie_key.zeroize();
        }
        state
    }

    pub(super) fn take_hello_credit(&mut self, now: u64) -> bool {
        if !matches!(self.tick(now), Availability::Open | Availability::Full)
            || self.hello_credit < HELLO_INTERVAL_MS
        {
            return false;
        }
        self.hello_credit -= HELLO_INTERVAL_MS;
        true
    }

    pub(super) fn duplicate_join_groups(&self) -> u32 {
        self.duplicate_join_groups
    }

    pub(super) fn final_send_pending(&self) -> bool {
        self.completed.iter().any(|done| done.key.is_some())
    }

    pub(super) fn exchange_deadline(&self) -> Option<u64> {
        self.pending.iter().map(|attempt| attempt.deadline).min()
    }

    pub(super) fn retire_generation(&mut self, serial: u64) {
        let seats = &mut self.seats;
        self.pending.retain(|attempt| {
            if attempt.serial != serial {
                return true;
            }
            if let (Some(seats), Some(seat)) = (seats.as_mut(), attempt.seat) {
                seats.release(seat);
            }
            false
        });
    }

    pub fn local_activity(&mut self, now_ms: u64) {
        self.tick(now_ms);
        self.admission.local_activity(self.monotonic_ms);
    }

    pub fn close(&mut self) {
        self.admission.close();
        self.pending.clear();
        self.seen.clear();
        self.completed.clear();
        if let Some(seats) = &mut self.seats {
            seats.cancel_provisional();
        }
        self.cookie_key.zeroize();
    }

    /// A caller can close admission when another local path occupies the seat.
    pub fn mark_full(&mut self, now_ms: u64) {
        self.tick(now_ms);
        if self.admission.fill(self.monotonic_ms) {
            self.pending.clear();
            self.seen.clear();
            self.cookie_key.zeroize();
        }
    }

    #[inline(never)]
    pub fn receive(
        &mut self,
        source: SocketAddrV4,
        bytes: &[u8],
        keys: &EpochSecret,
        now_ms: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Option<Packet>, HandshakeError> {
        self.receive_invites(source, bytes, [
            Some(Invite { keys, serial: 0, until: u64::MAX }), None
        ], now_ms, entropy)
    }

    #[inline(never)]
    pub(super) fn receive_invites<const INVITES: usize>(
        &mut self,
        source: SocketAddrV4,
        bytes: &[u8],
        invites: [Option<Invite<'_>>; INVITES],
        now_ms: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Option<Packet>, HandshakeError> {
        self.receive_timed(source, bytes, invites, now_ms, entropy, || now_ms)
    }

    #[inline(never)]
    pub(super) fn receive_timed<const INVITES: usize>(
        &mut self,
        source: SocketAddrV4,
        bytes: &[u8],
        mut invites: [Option<Invite<'_>>; INVITES],
        now_ms: u64,
        entropy: &mut impl Entropy,
        clock: impl FnOnce() -> u64,
    ) -> Result<Option<Packet>, HandshakeError> {
        self.room_full = None;
        let phase = self.tick(now_ms);
        let now = self.monotonic_ms;
        if let Some(reply) = self.completed.iter_mut()
            .find_map(|done| done.replay.reply(source, bytes, now).copied())
        {
            return Ok(Some(reply));
        }
        if phase == Availability::Full && self.seats.is_none() {
            return Ok(None);
        }
        let Some(frame) = Frame::parse(bytes) else {
            return Ok(None);
        };
        if !matches!(phase, Availability::Open | Availability::Full) {
            return Ok(None);
        }
        if phase == Availability::Full && self.admission.tick(now) != Availability::Open {
            return Ok(None);
        }
        for invite in &mut invites {
            *invite = invite.filter(|invite| {
                now < invite.until && invite.keys.epoch() == frame.context.epoch
            });
        }
        let id = Identity {
            source,
            context: frame.context,
        };
        match frame.kind {
            Message::Hello => {
                // The guest cannot know that the host rotated after the code
                // was copied. CURRENT may name either live invite by exact tag.
                // PREVIOUS can name only the grace invite. Keep the wire slot
                // unchanged and bind the cookie to the one matching serial.
                let Some(invite) = invites.into_iter().skip(usize::from(frame.context.slot))
                    .flatten().find(|invite| frame.body == invite.keys.room_tag())
                else {
                    return Ok(None);
                };
                if !self.take_hello_credit(now) {
                    return Ok(None);
                }
                let mut context = frame.context;
                context.host = nonce(entropy)?;
                let capacity = self.seats.as_ref().map_or(0, |seats| seats.counts().capacity);
                context.host_offer = CAPABILITIES | (u32::from(capacity) << 16);
                if capacity != 0 && self.room_routing {
                    context.host_offer |= context.guest_offer & super::wire::ROOM_ROUTING;
                    if self.creator_links && context.host_offer & super::wire::ROOM_ROUTING != 0 {
                        context.host_offer |= context.guest_offer & super::wire::CREATOR_LINKS;
                    }
                }
                if capacity != 0 && self.local_endpoint_reports {
                    context.host_offer |= context.guest_offer & super::wire::LOCAL_ENDPOINT_REPORT;
                }
                context.cookie = cookie(
                    &self.cookie_key, source, context, invite.serial, now / COOKIE_SLOT_MS,
                );
                Ok(Some(context.packet(Message::Challenge, &invite.keys.room_tag())))
            }
            Message::GuestShare => self.share(id, frame.body, invites, now, entropy),
            Message::GuestConfirm => self.finish(id, frame.body, invites, now, entropy, clock),
            _ => Ok(None),
        }
    }

    fn share<const INVITES: usize>(
        &mut self,
        id: Identity,
        guest_share: &[u8],
        invites: [Option<Invite<'_>>; INVITES],
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Option<Packet>, HandshakeError> {
        if let Some(pending) = self.pending.iter_mut().find(|row| row.id == id) {
            // Initial reply plus one reply per bounded guest retransmission.
            if !invites.iter().flatten().any(|invite| invite.serial == pending.serial)
                || pending.guest_share != guest_share
                || pending.duplicate_replies == 0
            {
                return Ok(None);
            }
            pending.duplicate_replies -= 1;
            return Ok(Some(pending.response));
        }
        let slot = now / COOKIE_SLOT_MS;
        let mut matched = None;
        for invite in invites.into_iter().flatten() {
            for cookie_slot in [slot, slot.saturating_sub(1)] {
                let expected = cookie(&self.cookie_key, id.source, id.context, invite.serial, cookie_slot);
                if bool::from(id.context.cookie.ct_eq(&expected)) {
                    matched = Some((invite, cookie_slot));
                }
            }
        }
        let Some((invite, cookie_slot)) = matched else { return Ok(None); };
        if self.pending.len() >= PENDING_LIMIT
            || self.seen.len() >= REPLAY_LIMIT
            || self.seen.iter().any(|&(seen, _)| id == seen)
            || !self.admission.reserve_trial(*id.source.ip(), now)
        {
            return Ok(None);
        }
        self.seen.push((
            id,
            cookie_slot.saturating_add(2).saturating_mul(COOKIE_SLOT_MS),
        ));
        let deadline = now.saturating_add(CONFIRM_MS).min(invite.until);
        let (host_share, output) = start_host(invite.keys, id.context, guest_share, entropy)?;
        let group = super::wire::join_group(id.context.guest);
        // Each route spends a trial. Remember why a route got no seat:
        // a shared hold, an existing winner, or no capacity at all.
        let already_confirmed = self.seats.as_ref()
            .is_some_and(|seats| seats.has_confirmed_attempt(group));
        let shared_hold = self.pending.iter().any(|attempt| {
            attempt.seat.is_some() && super::wire::join_group(attempt.id.context.guest) == group
        });
        let seat = if shared_hold || already_confirmed {
            None
        } else {
            self.seats.as_mut().and_then(|seats| seats.reserve(deadline, now))
        };
        let response = id.context.packet(Message::HostShare, &host_share);
        self.pending.push(Attempt {
            id,
            serial: invite.serial,
            seat,
            shared_hold,
            already_confirmed,
            guest_share: guest_share.try_into().expect("fixed share length"),
            response,
            duplicate_replies: 5,
            alternate_confirmation_checked: false,
            output,
            deadline,
        });
        Ok(Some(response))
    }

    fn finish<const INVITES: usize>(
        &mut self,
        id: Identity,
        confirmation: &[u8],
        invites: [Option<Invite<'_>>; INVITES],
        now: u64,
        entropy: &mut impl Entropy,
        clock: impl FnOnce() -> u64,
    ) -> Result<Option<Packet>, HandshakeError> {
        let Some(index) = self.pending.iter().position(|row| {
            row.id.context == id.context && row.id.source.ip() == id.source.ip()
        }) else {
            return Ok(None);
        };
        let pending = &mut self.pending[index];
        let Some(invite) = invites.into_iter().flatten().find(|invite| invite.serial == pending.serial)
        else { return Ok(None); };
        let alternate = id.source != pending.id.source;
        if alternate && std::mem::replace(&mut pending.alternate_confirmation_checked, true) {
            return Ok(None);
        }
        let key = confirm(&pending.output, confirmation, invite.keys, id.context);
        if alternate && key.is_err() {
            return Err(HandshakeError::InvalidProof);
        }
        let pending = self.pending.swap_remove(index);
        if key.is_err() {
            self.release_reservation(pending.seat);
        }
        let key = key?;
        let response = id
            .context
            .packet(Message::HostConfirm, &pending.output.confirmation_mac);
        // Recheck the selected invite and room after confirmation work.
        self.tick(now.max(clock()));
        let now = self.monotonic_ms;
        let until_ms = now.saturating_add(CONFIRM_MS);
        if now >= pending.deadline || now >= invite.until
            || self.admission.tick(now) != Availability::Open
        {
            self.release_reservation(pending.seat);
            return Ok(None);
        }
        let mut decision = None;
        let mut attach = None;
        let mut member_control = None;
        let mut seat = pending.seat;
        if let Some(seats) = &mut self.seats {
            let attempt_group = super::wire::join_group(id.context.guest);
            // A late sibling of a winner cannot take a subsequent visit's
            // reservation if the winner left while this proof was in flight.
            if pending.already_confirmed {
                self.duplicate_join_groups = self.duplicate_join_groups.saturating_add(1);
                return Ok(None);
            }
            seat = seat.filter(|id| seats.contains(*id));
            let mut same_group = 0;
            self.pending.retain(|attempt| {
                if super::wire::join_group(attempt.id.context.guest) != attempt_group {
                    return true;
                }
                same_group += 1;
                if let Some(sibling) = attempt.seat.filter(|id| seats.contains(*id)) {
                    if seat.is_none() {
                        seat = Some(sibling);
                    } else {
                        seats.release(sibling);
                    }
                }
                false
            });
            if seats.has_confirmed_attempt(attempt_group) {
                self.duplicate_join_groups = self.duplicate_join_groups.saturating_add(1);
                self.release_reservation(seat);
                return Ok(None);
            }
            if self.completed.len() == REPLAY_LIMIT {
                self.release_reservation(seat);
                return Ok(None);
            }
            // The owner could have expired, retired or failed its proof
            // before this sibling confirmed. Never extend that hold. Only
            // a route which shared one may claim an actually vacant seat
            // now, under its own still-live deadline. Never take an
            // unrelated vacancy for a group that had no reservation.
            if seat.is_none() && pending.shared_hold {
                seat = seats.reserve(pending.deadline, now);
            }
            let mut member = [0; 16];
            if let Some(seat) = seat {
                let next_id = nonce(entropy);
                if !matches!(&next_id, Ok(id) if id != &[0; 16]) {
                    seats.release(seat);
                    return Err(next_id.err().unwrap_or(HandshakeError::InvalidProof));
                }
                member = next_id.expect("checked entropy");
                if !seats.attaching(seat, id.source, id.context.guest, until_ms, now) {
                    seats.release(seat);
                    return Ok(None);
                }
            } else {
                let SeatCounts { capacity, members, attaching, reserved } = seats.counts();
                self.room_full = Some(RoomFullCounts {
                    capacity, members, attaching, reserved, same_group,
                });
            }
            let flight = control::flight_hash(
                &id.context.aad(&invite.keys.v3_authentication_id()),
                &pending.guest_share,
                &pending.response[71..],
            );
            let grant = Grant {
                room: self.room_id,
                member,
                coordinator_generation: self.coordinator_generation,
                transfer_policy: self.transfer_policy,
                roster_generation: self.roster_generation,
                capacity: seats.counts().capacity,
            };
            let (wire, credential) = control::seal(grant, &key, &flight);
            if credential.is_some() {
                member_control = Some(Box::new(
                    MemberControl::new(grant, &key, MemberSide::Coordinator)
                        .with_local_endpoint_report(id.context.local_endpoint_report())
                        .with_room_routing(id.context.room_routing())
                        .with_creator_links(id.context.creator_links()),
                ));
            }
            decision = Some(wire);
            attach = credential;
        } else {
            if !self.admission.fill(now) {
                return Ok(None);
            }
            self.pending.clear();
            self.seen.clear();
            self.cookie_key.zeroize();
        }
        let replay = ConfirmationReplay {
            peer: id.source,
            request: id.context.packet(Message::GuestConfirm, confirmation),
            response,
            until_ms,
            remaining: 8,
        };
        self.completed.push(Completion {
            id,
            replay,
            key: Some(key),
            seat,
            decision,
            attach,
            proof_used: false,
            member_control,
        });
        Ok(Some(response))
    }

    /// Report the successful UDP send of the final confirmation. Only that
    /// exact endpoint and message can consume the one-time host handoff.
    pub fn confirm_sent(
        &mut self,
        peer: SocketAddrV4,
        sent: &Packet,
        now_ms: u64,
    ) -> Option<(Authenticated, ConfirmationReplay)> {
        self.tick(now_ms);
        if self.seats.is_some() {
            return None;
        }
        let done = self.completed.first()?;
        if peer != done.id.source || *sent != done.replay.response {
            return None;
        }
        let mut done = self.completed.swap_remove(0);
        let authenticated = Authenticated::new(peer, done.key.take()?, false);
        Some((authenticated, done.replay))
    }

    fn release_reservation(&mut self, seat: Option<SeatId>) {
        if let (Some(seat), Some(seats)) = (seat, self.seats.as_mut()) {
            seats.release(seat);
        }
    }

    /// Return a verified seat once. Its confirmation replay stays with the
    /// live host; the transport must commit the seat before its deadline.
    pub fn take_confirmed_seat(&mut self, peer: SocketAddrV4, reply: &Packet)
        -> Option<(SeatId, Authenticated)>
    {
        let done = self.completed.iter_mut()
            .find(|done| done.id.source == peer && done.replay.response == *reply)?;
        let seat = done.seat?;
        let key = done.key.take()?;
        Some((seat, Authenticated::new(peer, key, false)))
    }

    pub fn control_reply(&self, peer: SocketAddrV4, sent: &Packet) -> Option<&[u8; GRANT_BYTES]> {
        self.completed.iter().find(|done| done.id.source == peer && done.replay.response == *sent)?
            .decision.as_ref()
    }

    pub fn verify_attach(
        &mut self, seat: SeatId, peer: SocketAddrV4, now: u64, challenge: &[u8; 16],
        join_fields: &[u8], proof: &[u8; 32],
    ) -> bool {
        self.verify_attach_with_local_endpoint(seat, peer, now, challenge, (join_fields, 0), proof).is_some()
    }

    pub(super) fn enable_room_routing(&mut self) {
        self.room_routing = true;
    }

    pub(super) fn enable_creator_links(&mut self, enabled: bool) {
        self.creator_links = enabled;
    }

    pub(super) fn enable_local_endpoint_reports(&mut self) {
        self.local_endpoint_reports = true;
    }

    pub(super) fn verify_attach_with_local_endpoint(
        &mut self, seat: SeatId, peer: SocketAddrV4, now: u64, challenge: &[u8; 16],
        (join_fields, trailer_len): (&[u8], usize), proof: &[u8; 32],
    ) -> Option<Option<SocketAddrV4>> {
        self.tick(now);
        let done = self.completed.iter_mut()
            .find(|done| done.seat == Some(seat) && done.id.source == peer)?;
        if !done.attach.as_ref()?.check(challenge, join_fields, proof) {
            return None;
        }
        let control = done.member_control.as_mut()?;
        let local = match (control.expects_local_endpoint_report(), trailer_len) {
            (false, 0) => None,
            (true, super::member_control::LOCAL_ENDPOINT_REPORT_BYTES) => {
                let base_len = join_fields.len().checked_sub(trailer_len)?;
                if base_len == 0 {
                    return None;
                }
                Some(control.open_local_endpoint(join_fields.get(base_len..)?)?)
            }
            _ => return None,
        };
        done.attach = None;
        done.proof_used = true;
        Some(local)
    }

    pub fn next_attachment(&mut self) -> Option<Attachment> {
        let done = self.completed.iter_mut().find(|done| done.seat.is_some() && done.key.is_some())?;
        done.key.take();
        Some(Attachment { seat: done.seat?, peer: done.id.source, until_ms: done.replay.until_ms })
    }

    pub(super) fn reopen(&mut self, now: u64, entropy: &mut impl Entropy) -> io::Result<bool> {
        if !self.persistent() || self.tick(now) != Availability::Expired {
            return Ok(false);
        }
        let mut key = Zeroizing::new([0; 32]);
        entropy.fill(&mut key[..])?;
        if !self.admission.reopen(now) {
            return Ok(false);
        }
        self.cookie_key = key;
        Ok(true)
    }

    pub(super) fn pause(&mut self, now: u64) {
        self.tick(now);
        self.pending.clear();
        self.completed.clear();
        if let Some(seats) = &mut self.seats {
            seats.cancel_provisional();
        }
    }

    pub(super) fn admission_deadline(&self) -> u64 {
        self.admission.deadline()
    }

    pub(super) fn restore(
        &mut self, room: [u8; 16], coordinator: [u8; 16], roster: u64, now: u64, deadline: u64,
    ) {
        self.room_id = room;
        self.roster_generation = roster;
        let members = self.active_members.get_or_insert_with(Default::default);
        members.lock().unwrap_or_else(|error| error.into_inner()).seed_coordinator(coordinator);
        self.admission.inherit(now, deadline);
    }

    pub(super) fn restore_active(
        &mut self, peer: SocketAddrV4, member: [u8; 16], control: &mut MemberControl,
    ) -> Option<super::SeatId> {
        self.restore_member(Some(peer), member, control)
    }

    /// A verified relay carrier owns the route. The physical relay tuple
    /// also belongs to its own admitted seat and cannot identify this one.
    pub(super) fn restore_relayed(
        &mut self, member: [u8; 16], control: &mut MemberControl,
    ) -> Option<super::SeatId> {
        self.restore_member(None, member, control)
    }

    fn restore_member(
        &mut self, peer: Option<SocketAddrV4>, member: [u8; 16], control: &mut MemberControl,
    ) -> Option<super::SeatId> {
        let members = self.active_members.as_ref()?;
        let seat = self.seats.as_mut()?.restore_active(peer)?;
        members.lock().unwrap_or_else(|error| error.into_inner())
            .add(seat, member, self.roster_generation);
        control.bind(seat, members);
        Some(seat)
    }

    pub(super) fn certification_scope(&self) -> Option<(u64, [[u8; 16]; MAX_ROOM_MEMBERS])> {
        let live = match &self.active_members {
            Some(members) => members.try_lock().ok()?.certification_live(),
            None => [[0; 16]; MAX_ROOM_MEMBERS],
        };
        self.persistent().then_some((self.roster_generation, live))
    }

    /// Reserve generation one for the creator's authenticated electorate.
    /// A previously issued attachment must keep its original generation.
    pub(super) fn certification_genesis_room(&self) -> Option<[u8; 16]> {
        let counts = self.seats.as_ref()?.counts();
        if self.coordinator_generation != 1 || self.roster_generation != 0
            || self.active_members.is_some()
            || counts.members != 1 || counts.reserved != 0 || counts.attaching != 0
        {
            return None;
        }
        Some(self.room_id)
    }

    pub(super) fn certified_successor(&self) -> Option<([u8; 32], [u8; 32])> {
        let (generation, digest) = self.restored_cohort?;
        let current = self.unarmed_cohort()?;
        (generation == self.roster_generation && current.0 == digest).then_some(current)
    }

    pub(super) fn start_certification_generation(&mut self) {
        debug_assert_eq!(self.roster_generation, 0);
        self.roster_generation = 1;
    }

    pub(super) fn certification_roster(
        &self, chair: &super::authority::Voter,
    ) -> Option<super::authority::AuthorityRoster> {
        if !self.persistent() || chair.room() != self.room_id {
            return None;
        }
        let identity = chair.identity();
        match &self.active_members {
            Some(members) => members.try_lock().ok()?.certification_roster(
                self.room_id, self.roster_generation, identity,
            ),
            None => super::authority::AuthorityRoster::new(
                self.room_id, self.roster_generation, &[identity],
            ),
        }
    }

    pub(super) fn room_id(&self) -> [u8; 16] {
        self.room_id
    }

    pub(super) fn seed_cohort(&mut self, cohort: [u8; 32], key: [u8; 32]) {
        self.restored_cohort = Some((self.roster_generation, cohort));
        let mut members = self.active_members.as_ref().expect("restored members")
            .lock().unwrap_or_else(|error| error.into_inner());
        members.coordinator_key = Some(key);
        members.cohort = Some(cohort);
        members.fenced = true;
    }

    pub(super) fn owns_control(&self, control: &MemberControl) -> bool {
        self.active_members.as_ref().is_some_and(|members| control.owns_roster(members))
    }

    pub(super) fn seal_planned_voter_roster(
        &self,
        control: &mut MemberControl,
        voters: &super::authority::AuthorityRoster,
        coordinator: &super::authority::Voter,
        attempt: [u8; 32],
        output: &mut [u8],
    ) -> Option<usize> {
        let members = self.active_members.as_ref()?;
        if !control.owns_roster(members) {
            return None;
        }
        control.seal_voter_roster_for(voters, coordinator, output, Some(attempt))
    }

    pub(super) fn unarmed_cohort(&self) -> Option<([u8; 32], [u8; 32])> {
        let members = self.active_members.as_ref()?.try_lock().ok()?;
        if members.fenced {
            return None;
        }
        Some((members.cohort?, members.coordinator_key?))
    }

    pub(super) fn cohort(&self) -> Option<[u8; 32]> {
        self.active_members.as_ref()?.try_lock().ok()?.cohort
    }

    pub(super) fn disarm_planned_successor(&mut self, now: u64, has_invites: bool) {
        self.active_members.as_ref().expect("restored successor")
            .lock().unwrap_or_else(|error| error.into_inner()).fenced = false;
        if has_invites {
            self.admission.activate_transferred_invites(now);
        }
    }

    pub(super) fn requires_lease(&self) -> bool {
        self.active_members.as_ref().is_some_and(|members| {
            members.lock().unwrap_or_else(|error| error.into_inner()).fenced
        })
    }

    pub(super) fn coordinator_member(&self) -> Option<[u8; 16]> {
        self.active_members.as_ref()?.try_lock().ok()?.coordinator()
    }

    pub(super) fn transfer_policy(&self) -> super::TransferPolicy {
        self.transfer_policy
    }

    pub(super) fn set_transfer_policy(&mut self, policy: super::TransferPolicy) {
        self.transfer_policy = policy;
    }

    pub(super) fn coordinator_generation(&self) -> u64 {
        self.coordinator_generation
    }

    pub(super) fn set_coordinator_generation(&mut self, term: u64) -> bool {
        if term < self.coordinator_generation {
            return false;
        }
        if term > self.coordinator_generation {
            self.pending.clear();
            self.completed.clear();
            if let Some(seats) = &mut self.seats {
                seats.cancel_provisional();
            }
            self.coordinator_generation = term;
        }
        true
    }

    pub(super) fn persistent(&self) -> bool {
        self.seats.is_some()
    }

    pub(super) fn roster_generation(&self) -> Option<u64> {
        self.persistent().then_some(self.roster_generation)
    }

    pub fn seat_live(&mut self, seat: SeatId, now: u64) -> bool {
        self.tick(now);
        self.seats.as_ref().is_some_and(|seats| seats.contains(seat))
    }

    pub(super) fn take_room_full(&mut self) -> Option<RoomFullCounts> {
        self.room_full.take()
    }

    pub fn occupancy(&mut self, now: u64) -> Option<SeatCounts> {
        self.tick(now);
        self.seats.as_ref().map(Seats::counts)
    }

    pub fn commit_seat(&mut self, seat: SeatId, now: u64) -> bool {
        self.tick(now);
        let Some(done) = self.completed.iter_mut().find(|done| {
            done.seat == Some(seat) && done.proof_used
        }) else {
            return false;
        };
        if self.seats.as_mut().is_some_and(|seats| seats.admit(seat, self.monotonic_ms)) {
            self.roster_generation = self.roster_generation.saturating_add(1);
            if let Some(control) = &mut done.member_control {
                let active = self.active_members.get_or_insert_with(Default::default);
                active.lock().unwrap_or_else(|e| e.into_inner())
                    .add(seat, control.grant().member, self.roster_generation);
                control.bind(seat, active);
            }
            return true;
        }
        false
    }

    /// Transfer the matching channel only after the application committed this seat.
    pub fn take_seat_control(&mut self, seat: SeatId, now: u64) -> Option<Box<MemberControl>> {
        self.tick(now);
        if !self.seats.as_ref()?.active(seat) {
            return None;
        }
        self.completed.iter_mut().find(|done| done.seat == Some(seat))?.member_control.take()
    }

    pub fn release_seat(&mut self, seat: SeatId) -> bool {
        let Some(seats) = &mut self.seats else { return false; };
        self.pending.retain(|attempt| attempt.seat != Some(seat));
        self.completed.retain(|done| done.seat != Some(seat));
        let active = seats.active(seat);
        let released = seats.release(seat);
        if active && released {
            self.roster_generation = self.roster_generation.saturating_add(1);
            if let Some(members) = &self.active_members {
                let mut members = members.lock().unwrap_or_else(|e| e.into_inner());
                members.remove(seat, self.roster_generation);
                members.remaining_chair(self.room_id);
            }
        }
        released
    }
}

#[cfg(test)]
mod seat_fixture;
