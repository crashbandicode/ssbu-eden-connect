//! Volunteer lookups and publication share the existing DHT scheduler.
use std::{io, net::SocketAddrV4};

use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::super::{
    Entropy,
    admission::CONFIRM_MS,
    admission_wire::{Nomination, NominationOp},
    volunteer_renewal::Request,
    volunteer_ticket::{
        Kind, READINESS_MS, Readiness, Registration, RegistrationEvent, Ticket, WIRE_MAX,
    },
};
use super::{CANDIDATES, volunteer_join::MappingRefresh};
use crate::{Rendezvous, RendezvousEvent};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Target {
    pub id: [u8; 20],
    generation: u64,
}

impl Target {
    pub(super) fn new(id: [u8; 20], generation: u64) -> Self {
        Self { id, generation }
    }
    pub(super) fn start(self, dht: &mut Rendezvous, publish: bool) -> bool {
        dht.0
            .start_outside(self.id.into(), self.generation, publish)
    }
    pub(super) fn stop(self, dht: &mut Rendezvous) {
        dht.0.stop_outside(self.id.into(), self.generation);
    }
    pub(super) fn matches(self, event: &RendezvousEvent) -> bool {
        event.generation == self.generation && event.target == Some(self.id.into())
    }
    pub(super) fn complete(self, dht: &Rendezvous) -> bool {
        dht.0.outside_live(self.id.into(), self.generation)
            && dht.0.lookup_finished(self.id.into(), self.generation)
    }
}

pub(super) fn directory(ordinal: u8) -> [u8; 20] {
    let mut hash = Sha256::new();
    hash.update(b"multi/v1/DHT volunteer directory");
    hash.update([ordinal]);
    hash.finalize()[..20]
        .try_into()
        .expect("fixed digest truncation")
}

pub(super) fn choose(entropy: &mut impl Entropy, count: usize) -> io::Result<usize> {
    let count = u16::try_from(count).expect("bounded choices");
    let top = 256 - (256 % count);
    // A rejected sample defers this turn. Do not bias the draw or spin on an
    // entropy provider that repeatedly fails to produce an eligible sample.
    let mut byte = [0; 1];
    entropy.fill(&mut byte)?;
    let draw = u16::from(byte[0]);
    if draw >= top {
        return Err(io::ErrorKind::WouldBlock.into());
    }
    Ok(usize::from(draw % count))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Invitation {
    pub serial: u64,
    pub term: u64,
    pub epoch: u64,
    pub seed: [u8; 20],
    pub until: u64,
}

impl Invitation {
    fn same_scope(self, other: Self) -> bool {
        (self.serial, self.term, self.epoch, self.seed)
            == (other.serial, other.term, other.epoch, other.seed)
    }

    fn nomination(self, serial: u64, now: u64) -> Option<Nomination> {
        Some(Nomination {
            op: NominationOp::Publish,
            serial,
            term: serial,
            epoch: self.epoch,
            remaining_ms: u32::try_from(self.until.checked_sub(now)?.min(READINESS_MS)).ok()?,
            discovery: self.seed,
        })
    }

    fn revoke(self, serial: u64) -> Nomination {
        Nomination {
            op: NominationOp::Revoke,
            serial,
            term: serial,
            epoch: self.epoch,
            remaining_ms: 0,
            discovery: [0; 20],
        }
    }
}

struct Sample {
    targets: [Target; CANDIDATES],
    seen: [Option<SocketAddrV4>; CANDIDATES],
    started: u64,
}

impl Sample {
    fn stop(&self, dht: &mut Rendezvous) {
        for target in self.targets {
            target.stop(dht);
        }
    }

    fn record(&mut self, event: &RendezvousEvent, allow: impl Fn(SocketAddrV4) -> bool) {
        if !self.targets.iter().any(|target| target.matches(event)) {
            return;
        }
        for peer in event.values.iter().copied().filter(|&peer| allow(peer)) {
            if self
                .seen
                .iter()
                .flatten()
                .any(|previous| previous.ip() == peer.ip())
            {
                continue;
            }
            let Some(slot) = self.seen.iter_mut().find(|slot| slot.is_none()) else {
                break;
            };
            *slot = Some(peer);
        }
    }
}

pub(super) struct CreatorDiscovery {
    sample: Option<Sample>,
    registration: Option<(u64, Registration)>,
    pub ticket: Option<Ticket>,
    pub nomination: Option<(Readiness, u64)>,
    invitation: Option<Invitation>,
    generation: u64,
    refresh: MappingRefresh,
    requested: Option<Request<WIRE_MAX>>,
    last_sample: Option<u64>,
    /// Ruling b': the room is full; this lane's registration is kept for its seated members' resumes only.
    keep: bool,
    /// The volunteer acknowledged the keep (the lane is in the members' list).
    pub kept: bool,
    /// Ruling 1385: the volunteer a newcomer picked, which announced itself for this room; this lane registers with it
    /// instead of sampling the directory.
    pub asked: Option<SocketAddrV4>,
}

impl CreatorDiscovery {
    pub(super) fn new(now: u64) -> Self {
        Self {
            sample: None,
            registration: None,
            ticket: None,
            nomination: None,
            invitation: None,
            generation: 0,
            refresh: MappingRefresh::new(now),
            requested: None,
            last_sample: None,
            keep: false,
            kept: false,
            asked: None,
        }
    }

    /// The volunteer this lane holds or is registering with.
    pub(super) fn volunteer(&self) -> Option<SocketAddrV4> {
        self.ticket.as_ref().map(|ticket| ticket.peer())
            .or_else(|| self.registration.as_ref().map(|(_, registration)| registration.peer()))
    }

    pub(super) fn record(&mut self, event: &RendezvousEvent, allow: impl Fn(SocketAddrV4) -> bool) {
        if let Some(sample) = &mut self.sample {
            sample.record(event, allow);
        }
    }

    pub(super) fn service(
        &mut self,
        dht: &mut Rendezvous,
        now: u64,
        (invitation, hold, keep): (Option<Invitation>, bool, bool),
        has_route: bool,
        (opportunity, others): (bool, &[SocketAddrV4]),
        entropy: &mut impl Entropy,
    ) -> io::Result<()> {
        if self.ticket.as_ref().is_some_and(|ticket| !ticket.live(now)) {
            self.ticket = None;
            self.nomination = None;
            self.requested = None;
            self.kept = false;
        }
        // A kept registration cannot publish again (its readiness is closed): an open room registers anew.
        if invitation.is_some() && self.keep && !has_route {
            self.ticket = None;
            self.requested = None;
            self.kept = false;
        }
        let to_keep = keep && invitation.is_none() && !has_route;
        if to_keep && !self.keep {
            if let Some(ticket) = self.ticket.as_mut() {
                self.nomination = None;
                self.invitation = None;
                self.requested = send_keep(dht, ticket, now);
            }
        }
        self.keep = to_keep;
        // `hold`: the invitation closed while a visit through this ticket is completing. Neither withdraw nor
        // publish; only an outstanding request keeps its retries.
        if hold && self.invitation.is_some() {
            if let (Some(ticket), Some(request)) = (self.ticket.as_mut(), self.requested.as_mut()) {
                let _ = request.retry(now, |wire| dht.send_raw(ticket.peer(), wire).is_ok());
            }
            return Ok(());
        }
        if let Some(old) = self
            .invitation
            .filter(|old| !invitation.is_some_and(|new| old.same_scope(new)))
        {
            self.withdraw(dht, old, now, has_route);
            // A lane going over to a full room's keep goes on with its search and registration.
            if !self.keep {
                if let Some(sample) = self.sample.take() {
                    sample.stop(dht);
                }
                self.registration = None;
            }
        }
        if let Some(invite) = invitation {
            self.invitation = Some(invite);
        } else if !has_route {
            self.invitation = None;
        }
        if let Some(ticket) = self.ticket.as_mut() {
            if self.refresh.take(now, true, opportunity) {
                if self.keep {
                    self.requested = send_keep(dht, ticket, now);
                } else if let Some(invite) = invitation {
                    self.publish(dht, invite, now);
                } else if let Some(old) = self.invitation {
                    self.requested = send_ready(dht, ticket, old.revoke(ticket.serial()), now);
                }
            } else if let Some(request) = &mut self.requested {
                let _ = request.retry(now, |wire| dht.send_raw(ticket.peer(), wire).is_ok());
            }
            return Ok(());
        }
        if invitation.is_none() && !self.keep {
            return Ok(());
        }
        if self
            .registration
            .as_ref()
            .is_some_and(|(until, _)| now >= *until)
        {
            self.registration = None;
        }
        if self.registration.is_some() {
            return Ok(());
        }
        if let Some(peer) = self.asked {
            let mut output = [0; WIRE_MAX];
            if others.contains(&peer) {
                return Ok(());
            }
            if let Some((registration, len)) = Registration::start(now, peer, entropy, &mut output)? {
                if dht.send_raw(peer, &output[..len]).is_ok() {
                    self.registration = Some((now.saturating_add(CONFIRM_MS), registration));
                }
            }
            return Ok(());
        }
        if let Some(sample) = &self.sample {
            for target in sample.targets {
                let _ = target.start(dht, false);
            }
            let elapsed = now.saturating_sub(sample.started);
            if !sample.targets.iter().all(|target| target.complete(dht))
                && u128::from(elapsed) < crate::room::PUBLICATION_REFRESH.as_millis()
                && sample.seen.iter().any(Option::is_none)
            {
                return Ok(());
            }
            let sample = self.sample.take().expect("live sample");
            sample.stop(dht);
            // Rig co14: never the volunteer another lane holds or is registering with, whenever it was sampled.
            let free = || sample.seen.into_iter().flatten().filter(|peer| !others.contains(peer));
            let count = free().count();
            if count == 0 {
                return Ok(());
            }
            let index = match choose(entropy, count) {
                Ok(index) => index,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(error) => return Err(error),
            };
            let peer = free().nth(index).expect("bounded choice");
            let mut output = [0; WIRE_MAX];
            if let Some((registration, len)) = Registration::start(now, peer, entropy, &mut output)?
            {
                if dht.send_raw(peer, &output[..len]).is_ok() {
                    self.registration = Some((now.saturating_add(CONFIRM_MS), registration));
                }
            }
            return Ok(());
        }
        if self.last_sample.is_none_or(|last| {
            opportunity
                && now.checked_sub(last).is_some_and(|age| {
                    u128::from(age) >= crate::room::PUBLICATION_REFRESH.as_millis()
                })
        }) {
            let Some(generation) = self.generation.checked_add(1) else {
                return Ok(());
            };
            self.generation = generation;
            let targets = std::array::from_fn(|i| Target::new(directory(i as u8), generation));
            self.sample = Some(Sample {
                targets,
                seen: [None; CANDIDATES],
                started: now,
            });
            self.last_sample = Some(now);
        }
        Ok(())
    }

    pub(super) fn registration_reply(
        &mut self,
        dht: &mut Rendezvous,
        now: u64,
        source: SocketAddrV4,
        wire: &[u8],
        entropy: &mut impl Entropy,
    ) -> io::Result<bool> {
        let Some((_, flight)) = &mut self.registration else {
            return Ok(false);
        };
        let mut output = [0; WIRE_MAX];
        match flight.receive(now, source, wire, entropy, &mut output)? {
            RegistrationEvent::Ignored => return Ok(false),
            RegistrationEvent::Send(len) => {
                if dht.send_raw(source, &output[..len]).is_err() {
                    self.registration = None;
                }
            }
            RegistrationEvent::Registered(ticket) => {
                self.registration = None;
                self.ticket = Some(*ticket);
                self.refresh = MappingRefresh::new(now);
                if let Some(invite) = self.invitation.filter(|_| !self.keep) {
                    self.publish(dht, invite, now);
                } else if self.keep {
                    let ticket = self.ticket.as_mut().expect("just registered");
                    self.requested = send_keep(dht, ticket, now);
                }
            }
        }
        Ok(true)
    }

    pub(super) fn acknowledge(&mut self, now: u64, kind: Kind, body: &[u8]) {
        let Ok(sequence) = body.try_into().map(u64::from_be_bytes) else {
            return;
        };
        if !self
            .requested
            .as_mut()
            .is_some_and(|request| request.acknowledge(now, sequence))
        {
            return;
        }
        self.requested = None;
        if kind == Kind::Busy {
            self.nomination = None;
            self.ticket = None;
            self.kept = false;
        } else if self.keep {
            self.kept = true;
        }
    }

    fn publish(&mut self, dht: &mut Rendezvous, invite: Invitation, now: u64) {
        let Some(ticket) = &mut self.ticket else {
            return;
        };
        let Some(nomination) = invite.nomination(ticket.serial(), now) else {
            return;
        };
        self.requested = send_ready(dht, ticket, nomination, now);
        if self.requested.is_some() {
            self.nomination = ticket
                .track_readiness(now, nomination)
                .map(|row| (row, invite.serial));
        }
    }

    fn withdraw(&mut self, dht: &mut Rendezvous, invite: Invitation, now: u64, has_route: bool) {
        if let Some(ticket) = &mut self.ticket {
            if self.nomination.take().is_some() {
                self.requested = None;
                let _ = send_ready(dht, ticket, invite.revoke(ticket.serial()), now);
                ticket.revoke_readiness();
            }
        }
        if !has_route {
            self.ticket = None;
            self.requested = None;
        }
    }

    pub(super) fn stop(&mut self, dht: &mut Rendezvous, now: u64) {
        if let Some(invite) = self.invitation {
            self.withdraw(dht, invite, now, false);
        }
        if let Some(sample) = self.sample.take() {
            sample.stop(dht);
        }
        self.ticket = None;
        self.nomination = None;
        self.registration = None;
        self.invitation = None;
        self.requested = None;
        self.keep = false;
        self.kept = false;
    }
}

/// Ruling b': keep the ticket for resumes only, one readiness period ahead; the volunteer stops publishing it.
fn send_keep(dht: &mut Rendezvous, ticket: &mut Ticket, now: u64) -> Option<Request<WIRE_MAX>> {
    let mut wire = Zeroizing::new([0; WIRE_MAX]);
    let len = ticket.seal(now, Kind::Keep, &READINESS_MS.to_be_bytes(), &mut wire[..])?;
    dht.send_raw(ticket.peer(), &wire[..len]).ok()?;
    let _ = ticket.keep_for_resume(now, READINESS_MS);
    ticket.revoke_readiness();
    Request::new(now, ticket.sent_sequence(), &wire[..len])
}

fn send_ready(
    dht: &mut Rendezvous,
    ticket: &mut Ticket,
    value: Nomination,
    now: u64,
) -> Option<Request<WIRE_MAX>> {
    let body = value.encode()?;
    let mut wire = Zeroizing::new([0; WIRE_MAX]);
    let len = ticket.seal(now, Kind::Ready, &body, &mut wire[..])?;
    dht.send_raw(ticket.peer(), &wire[..len]).ok()?;
    Request::new(now, ticket.sent_sequence(), &wire[..len])
}
