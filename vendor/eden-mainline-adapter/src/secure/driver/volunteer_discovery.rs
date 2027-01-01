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
use super::volunteer_join::MappingRefresh;
use crate::{Rendezvous, RendezvousEvent};

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct Target {
    pub id: [u8; 20],
    pub generation: u64,
}

impl Target {
    pub(super) fn new(id: [u8; 20], generation: u64) -> Self {
        Self { id, generation }
    }
    pub(super) fn start(self, dht: &mut Rendezvous, publish: bool) -> bool {
        dht.0
            .start_outside(self.id.into(), self.generation, publish)
    }
    /// Ruling 1407: a seat's recovery work, ahead of admission in the room's scheduler.
    pub(super) fn start_recovery(self, dht: &mut Rendezvous) -> bool {
        dht.0.start_outside_class(self.id.into(), self.generation, false, crate::room::CLASS_RECOVERY)
    }

    pub(super) fn stop(self, dht: &mut Rendezvous) {
        dht.0.stop_outside(self.id.into(), self.generation);
    }
    pub(super) fn matches(self, event: &RendezvousEvent) -> bool {
        event.generation == self.generation && event.target == Some(self.id.into())
    }
    /// Complete, and begun long enough ago that it may begin again. The search for a seat that lost its path does not
    /// wait for this: the game stands still meanwhile.
    pub(super) fn due(self, dht: &Rendezvous) -> bool {
        self.complete(dht) && dht.0.outside_due(self.id.into(), self.generation)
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

pub(super) struct CreatorDiscovery {
    registration: Option<(u64, Registration)>,
    pub ticket: Option<Ticket>,
    pub nomination: Option<(Readiness, u64)>,
    invitation: Option<Invitation>,
    refresh: MappingRefresh,
    requested: Option<Request<WIRE_MAX>>,
    /// Ruling b': the room is full; this lane's registration is kept for its seated members' resumes only.
    keep: bool,
    /// The volunteer acknowledged the keep (the lane is in the members' list).
    pub kept: bool,
    /// Ruling 1385: the volunteer a newcomer picked, which announced itself for this room; this lane registers with it.
    pub asked: Option<SocketAddrV4>,
    /// Ruling 1407: the want id of the seat whose own pick this lane serves (kept for that seat's resume only).
    pub resume: Option<[u8; 20]>,
    /// A knock already restarted the registration in flight. Knocks carry no proof of their sender, so one
    /// registration answers one; the rest are dropped.
    knock_answered: bool,
}

impl CreatorDiscovery {
    pub(super) fn new(now: u64) -> Self {
        Self {
            registration: None,
            ticket: None,
            nomination: None,
            invitation: None,
            refresh: MappingRefresh::new(now),
            requested: None,
            keep: false,
            kept: false,
            asked: None,
            resume: None,
            knock_answered: false,
        }
    }

    /// The volunteer this lane holds or is registering with, by the address its record has: it may speak from another.
    pub(super) fn volunteer(&self) -> Option<SocketAddrV4> {
        self.ticket.as_ref().map(|ticket| ticket.peer())
            .or_else(|| self.registration.as_ref().map(|(_, registration)| registration.peer()))
            .map(|peer| self.asked.unwrap_or(peer))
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
        // Ruling 1407: a lane for a seat's own pick is kept for that seat only, from its registration on.
        let to_keep = keep && self.resume.is_some() && invitation.is_none() && !has_route;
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
            if !self.keep {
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
                if let Some(want) = self.resume.filter(|_| self.keep) {
                    self.requested = send_keep(dht, ticket, want, now);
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
        if let Some((_, registration)) = &mut self.registration {
            registration.probe(now, |to, wire| dht.send_raw(to, wire).is_ok());
            return Ok(());
        }
        if let Some(peer) = self.asked.filter(|peer| !others.contains(peer)) {
            if let Some(mut registration) = Registration::start(now, peer, entropy)? {
                if registration.probe(now, |to, wire| dht.send_raw(to, wire).is_ok()) {
                    self.registration = Some((now.saturating_add(CONFIRM_MS), registration));
                    self.knock_answered = false;
                }
            }
        }
        Ok(())
    }

    /// Ruling 1405: the volunteer this lane is registering with knocked, so its router now lets the creator in:
    /// send the registration again, at once (the first one was dropped), once per registration. The Probe is no longer
    /// than the Knock. One from another port of that volunteer gets it there.
    pub(super) fn knocked(
        &mut self,
        dht: &mut Rendezvous,
        now: u64,
        source: SocketAddrV4,
        entropy: &mut impl Entropy,
    ) -> io::Result<bool> {
        let Some((_, held)) = self.registration.as_mut().filter(|_| self.ticket.is_none()) else { return Ok(false) };
        if !held.unanswered() {
            return Ok(held.peer() == source); // it answers already: nothing to begin again
        }
        let named = held.peer();
        if !held.word(source) {
            return Ok(false);
        }
        if self.knock_answered {
            return Ok(true);
        }
        if let Some(mut registration) = Registration::start(now, named, entropy)? {
            registration.word(source);
            if registration.probe(now, |to, wire| dht.send_raw(to, wire).is_ok()) {
                self.knock_answered = true;
                self.registration = Some((now.saturating_add(CONFIRM_MS), registration));
            }
        }
        Ok(true)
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
                } else if let Some(want) = self.resume.filter(|_| self.keep) {
                    let ticket = self.ticket.as_mut().expect("just registered");
                    self.requested = send_keep(dht, ticket, want, now);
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
        self.ticket = None;
        self.nomination = None;
        self.registration = None;
        self.invitation = None;
        self.requested = None;
        self.keep = false;
        self.kept = false;
    }
}

/// Ruling 1407: keep the ticket for one seat's resume only, one readiness period ahead, under that seat's want id
/// (the existing Keep nomination; nothing is published).
fn send_keep(dht: &mut Rendezvous, ticket: &mut Ticket, want: [u8; 20], now: u64) -> Option<Request<WIRE_MAX>> {
    let serial = ticket.serial();
    let value = Nomination {
        op: NominationOp::Keep,
        serial,
        term: serial,
        epoch: 0,
        remaining_ms: READINESS_MS as u32,
        discovery: want,
    };
    let request = send_ready(dht, ticket, value, now)?;
    let _ = ticket.keep_for_resume(now, READINESS_MS);
    ticket.set_resume_id(want);
    ticket.revoke_readiness();
    Some(request)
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

#[cfg(test)]
mod tests {
    use std::{
        net::Ipv4Addr,
        sync::{Arc, Mutex},
    };

    use super::*;

    #[derive(Clone, Debug, Default)]
    struct Sink(Arc<Mutex<Vec<SocketAddrV4>>>);
    impl crate::DatagramSocket for Sink {
        fn local_addr(&self) -> io::Result<SocketAddrV4> {
            Ok(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1))
        }

        fn send_to(&mut self, _: &[u8], endpoint: SocketAddrV4) -> io::Result<()> {
            self.0.lock().unwrap().push(endpoint);
            Ok(())
        }

        fn recv_from(&mut self, _: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
            Ok(None)
        }
    }

    /// A knock is 64 bytes that anyone can send with the volunteer's address as its source. The genuine volunteer
    /// knocks an address once; every knock after the first must cost the creator nothing and leave the registration
    /// in flight, and its window, alone.
    #[test]
    fn repeated_knocks_restart_one_registration_once() {
        let sink = Sink::default();
        let mut dht = Rendezvous::new(sink.clone(), &[]).unwrap();
        let mut next = 7u8;
        let mut random = move |out: &mut [u8]| {
            out.fill(next);
            next = next % 251 + 1;
            Ok(())
        };
        // Loopback: the sink's own address is loopback, and the socket then sends nowhere else.
        let volunteer = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4_000);
        let mut lane = CreatorDiscovery::new(0);
        let registration = Registration::start(0, volunteer, &mut random).unwrap().unwrap();
        lane.registration = Some((CONFIRM_MS, registration));
        let sent = |sink: &Sink| sink.0.lock().unwrap().iter().filter(|to| **to == volunteer).count();
        let before = sent(&sink);
        for now in 1..=5 {
            assert!(lane.knocked(&mut dht, now, volunteer, &mut random).unwrap(), "a knock is never anything else");
        }
        assert_eq!(sent(&sink) - before, 1, "one registration sent again, whatever the number of knocks");
        assert_eq!(
            lane.registration.as_ref().map(|(until, _)| *until),
            Some(1 + CONFIRM_MS),
            "later knocks do not move the registration's window",
        );
    }
}