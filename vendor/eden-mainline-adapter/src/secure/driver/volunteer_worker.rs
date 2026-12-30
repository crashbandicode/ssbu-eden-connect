//! Default-off public volunteer service on one worker socket.
use std::{io, net::SocketAddrV4};

use zeroize::Zeroizing;

use super::super::{
    Entropy,
    admission_wire::{Nomination, NominationOp},
    relay::{Bytes, RelayForwarder},
    volunteer_carrier::{VolunteerCarrier, is_selector},
    volunteer_renewal::{Repeat, Replies},
    volunteer_ticket::{
        CONTROL_BODY_MAX, Counts, Kind, READINESS_MS, VolunteerTickets, WIRE_MAX, serial_from_wire, wanted_id,
    },
};
use super::{
    CANDIDATES,
    volunteer_discovery::{Target, choose, directory},
};
use crate::Rendezvous;

/// Supply eligibility on every worker pass. A play or screen transition can
/// stop new work immediately without changing the room-admission option.
#[derive(Clone, Copy, Default)]
pub struct VolunteerActivity {
    pub opted_in: bool,
    pub allow_new: bool,
    pub reclaim: bool,
    pub refresh: bool,
}

type RenewalReplies = Replies<WIRE_MAX, WIRE_MAX>;

pub(super) struct Volunteering {
    carrier: VolunteerCarrier,
    tickets: VolunteerTickets,
    directory: Target,
    readiness: [Option<Target>; CANDIDATES],
    replies: [Option<(u64, RenewalReplies)>; CANDIDATES],
    eligible: bool,
    generation: u64,
    /// Ruling 1385: the one room a newcomer asked this volunteer for: its announcement under the room's wanted id,
    /// the readiness id, and when the existing readiness period ends.
    wanted: Option<(Target, [u8; 20], u64)>,
}

impl Volunteering {
    pub(super) fn new(now: u64, generation: u64, entropy: &mut impl Entropy) -> io::Result<Self> {
        let ordinal = choose(entropy, CANDIDATES)? as u8;
        Ok(Self {
            carrier: VolunteerCarrier::new(now, entropy)?,
            tickets: VolunteerTickets::new(now, entropy)?,
            directory: Target::new(directory(ordinal), generation),
            readiness: [None; CANDIDATES],
            replies: std::array::from_fn(|_| None),
            eligible: false,
            generation,
            wanted: None,
        })
    }

    pub(super) fn counts(&self) -> Counts {
        self.tickets.counts()
    }

    pub(super) fn stop(&mut self, dht: &mut Rendezvous) {
        self.directory.stop(dht);
        for target in self.readiness.iter_mut().filter_map(Option::take) {
            target.stop(dht);
        }
        if let Some((target, _, _)) = self.wanted.take() {
            target.stop(dht);
        }
        self.carrier.revoke();
        self.tickets.clear();
        self.replies.fill_with(|| None);
        self.eligible = false;
    }

    pub(super) fn service(&mut self, dht: &mut Rendezvous, now: u64, activity: VolunteerActivity) {
        if activity.reclaim {
            if let Some(serial) = self.carrier.live_route(now) {
                self.carrier.release(serial);
                self.tickets.revoke(serial);
            }
        }
        self.carrier.service(now);
        self.eligible = activity.allow_new && !activity.reclaim;
        self.sync(dht, now);
    }

    fn sync(&mut self, dht: &mut Rendezvous, now: u64) {
        if let Some((serial, deadline)) = self.carrier.route_lease(now) {
            if let Some(ticket) = self.tickets.ticket_mut(serial, now) {
                let _ = ticket.keep_route_until(now, Some(deadline));
            } else {
                self.carrier.release(serial);
            }
        }
        self.tickets.tick(now);
        for slot in &mut self.replies {
            if slot
                .as_ref()
                .is_some_and(|(serial, _)| self.tickets.ticket_mut(*serial, now).is_none())
            {
                *slot = None;
            }
        }
        let capacity = self.eligible && self.carrier.live_route(now).is_none();
        if capacity {
            self.directory.start(dht, true);
        } else {
            self.directory.stop(dht);
        }
        let mut next = [None; CANDIDATES];
        if capacity {
            for (slot, ready) in next.iter_mut().zip(self.tickets.readiness(now)) {
                *slot = Some(Target::new(ready.id, self.generation));
            }
        }
        for target in self.readiness.into_iter().flatten() {
            if !next.contains(&Some(target)) {
                target.stop(dht);
            }
        }
        self.readiness = next;
        for target in next.into_iter().flatten() {
            target.start(dht, true);
        }
        // Ruling 1385: the announcement ends with the room's ticket, the readiness period, or this volunteer's capacity.
        if let Some((target, id, until)) = self.wanted {
            if !capacity || now >= until || self.tickets.ticket_for_readiness(id, now).is_some() {
                target.stop(dht);
                self.wanted = None;
            } else {
                target.start(dht, true);
            }
        }
    }

    pub(super) fn guest(
        &mut self,
        dht: &mut Rendezvous,
        now: u64,
        source: SocketAddrV4,
        wire: &[u8],
    ) -> bool {
        let selector = is_selector(wire);
        let taken = self.carrier.receive(
            now,
            (source, wire),
            &mut self.tickets,
            self.eligible,
            |peer, packet| dht.send_raw(peer, packet).is_ok(),
        ) || selector;
        // Ruling 1385: a newcomer returned the cookie for a room this volunteer holds no ticket for. Announce this
        // volunteer (its own address only) for that room, one room at a time, while it can take a route.
        if let Some(id) = self.carrier.take_asked() {
            if self.wanted.is_none() && self.eligible && self.carrier.live_route(now).is_none() {
                let target = Target::new(wanted_id(id), self.generation);
                target.start(dht, true);
                self.wanted = Some((target, id, now.saturating_add(READINESS_MS)));
            }
        }
        taken
    }

    pub(super) fn control(
        &mut self,
        dht: &mut Rendezvous,
        now: u64,
        source: SocketAddrV4,
        wire: &[u8],
        entropy: &mut impl Entropy,
    ) -> io::Result<()> {
        let mut output = Zeroizing::new([0; WIRE_MAX]);
        let available = self.eligible && self.carrier.live_route(now).is_none();
        let Some(serial) = serial_from_wire(wire) else {
            if let Some(len) =
                self.tickets
                    .register(now, source, wire, available, entropy, &mut output[..])?
            {
                let _ = dht.send_raw(source, &output[..len]);
            }
            return Ok(());
        };
        if self.tickets.ticket_mut(serial, now).is_none() {
            return Ok(());
        }
        if let Some((_, replies)) = self
            .replies
            .iter_mut()
            .flatten()
            .find(|(id, _)| *id == serial)
        {
            if let Repeat::Known(_) = replies.repeat(now, source, wire, |reply| {
                dht.send_raw(source, reply).is_ok()
            }) {
                return Ok(());
            }
        }
        let mut plaintext = Zeroizing::new([0; CONTROL_BODY_MAX]);
        let Some(opened) = self
            .tickets
            .ticket_mut(serial, now)
            .and_then(|ticket| ticket.open(now, source, wire, &mut plaintext[..]))
        else {
            return Ok(());
        };
        let body = &plaintext[..opened.length];
        match opened.kind {
            Kind::Ready => {
                self.ready(
                    dht,
                    now,
                    (serial, source),
                    opened.sequence,
                    (body, wire),
                    available,
                );
            }
            // Ruling b': a full room keeps this registration for its seated members' resumes only. Nothing is
            // published; a volunteer that takes no new work answers Busy as for a Ready.
            Kind::Keep => {
                let remaining = body.try_into().map(u64::from_be_bytes).unwrap_or(0);
                let eligible = self.eligible;
                let mut output = [0; WIRE_MAX];
                if let Some(len) = self.tickets.ticket_mut(serial, now).and_then(|ticket| {
                    let kind = if eligible && ticket.keep_for_resume(now, remaining) {
                        ticket.revoke_readiness();
                        Kind::ReadyAck
                    } else {
                        Kind::Busy
                    };
                    ticket.seal(now, kind, &opened.sequence.to_be_bytes(), &mut output)
                }) {
                    let accepted = dht.send_raw(source, &output[..len]).is_ok();
                    self.remember_reply(now, serial, (source, wire), &output[..len], accepted);
                }
            }
            Kind::Flight | Kind::Route => {
                let eligible = self.eligible;
                let accepted = self.carrier.control(
                    now,
                    (serial, source, opened.kind, body),
                    || eligible,
                    |peer, packet| dht.send_raw(peer, packet).is_ok(),
                );
                if accepted && opened.kind == Kind::Route {
                    if let Some((serial, deadline)) = self.carrier.route_lease(now) {
                        let _ = self.tickets.mark_visited(serial, now);
                        if let Some(ticket) = self.tickets.ticket_mut(serial, now) {
                            let _ = ticket.keep_route_until(now, Some(deadline));
                        }
                    }
                }
            }
            _ => {}
        }
        self.sync(dht, now);
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn ready(
        &mut self,
        dht: &mut Rendezvous,
        now: u64,
        (serial, source): (u64, SocketAddrV4),
        sequence: u64,
        (body, request): (&[u8], &[u8]),
        available: bool,
    ) {
        let Some(value) =
            Nomination::decode(body).filter(|value| (value.term, value.serial) == (serial, serial))
        else {
            return;
        };
        let kind = match value.op {
            NominationOp::Publish if !available => {
                self.tickets.mark_busy();
                Kind::Busy
            }
            NominationOp::Publish => {
                if self.tickets.set_readiness(serial, now, value).is_none() {
                    return;
                }
                Kind::ReadyAck
            }
            NominationOp::Revoke => Kind::ReadyAck,
            // A member carrier's resume-only nomination; a volunteer's lanes have their own Keep.
            NominationOp::Keep => return,
        };
        let mut output = [0; WIRE_MAX];
        if let Some(len) = self.tickets.ticket_mut(serial, now).and_then(|ticket| {
            let len = ticket.seal(now, kind, &sequence.to_be_bytes(), &mut output);
            if value.op == NominationOp::Revoke {
                ticket.revoke_readiness();
            }
            len
        }) {
            let accepted = dht.send_raw(source, &output[..len]).is_ok();
            self.remember_reply(now, serial, (source, request), &output[..len], accepted);
        }
    }

    fn remember_reply(
        &mut self,
        now: u64,
        serial: u64,
        (source, request): (SocketAddrV4, &[u8]),
        reply: &[u8],
        accepted: bool,
    ) {
        let index = self
            .replies
            .iter()
            .position(|entry| entry.as_ref().is_some_and(|(id, _)| *id == serial))
            .or_else(|| self.replies.iter().position(Option::is_none));
        if let Some(slot) = index {
            let (_, replies) = self.replies[slot].get_or_insert_with(|| (serial, Replies::default()));
            let _ = replies.remember(now, source, request, reply, accepted);
        }
    }

    pub(super) fn forward(
        &mut self,
        relay: &mut RelayForwarder,
        now: u64,
        input: (SocketAddrV4, &[u8]),
        output: &mut [u8],
        send_udp: impl FnMut(SocketAddrV4, &[u8]) -> bool,
    ) -> Option<usize> {
        let bytes: &mut [Bytes; 2] = relay.volunteer_byte_window();
        self.carrier.forward(now, input, output, bytes, send_udp)
    }
}
