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
    replies: [Option<(u64, RenewalReplies)>; CANDIDATES],
    eligible: bool,
    generation: u64,
    /// Ruling 1385: the one room a newcomer asked this volunteer for: its announcement under the room's wanted id,
    /// the readiness id, and when the existing readiness period ends.
    wanted: Option<(Target, [u8; 20], u64)>,
    /// The creator named with it. Another request that names the same one takes its place: it is the same room.
    wanted_for: Option<SocketAddrV4>,
    /// The creator this volunteer opens its own router for.
    opening: Option<super::knock::Opening>,
    router: super::knock::OwnSide,
    /// Ruling 1405: where those who want this volunteer announce themselves; it knocks them.
    knock: super::knock::Lookups,
}

impl Volunteering {
    pub(super) fn new(now: u64, generation: u64, entropy: &mut impl Entropy) -> io::Result<Self> {
        let ordinal = choose(entropy, CANDIDATES)? as u8;
        Ok(Self {
            carrier: VolunteerCarrier::new(now, entropy)?,
            tickets: VolunteerTickets::new(now, entropy)?,
            directory: Target::new(directory(ordinal), generation),
            replies: std::array::from_fn(|_| None),
            eligible: false,
            generation,
            wanted: None,
            wanted_for: None,
            opening: None,
            router: super::knock::OwnSide::default(),
            knock: super::knock::Lookups::default(),
        })
    }

    /// Ruling 1407, on every worker pass: while it can take work, whoever asks this volunteer announces itself under
    /// the key of the volunteer's own endpoint (as the directory lists it); the lookup there restarts once finished
    /// and what it finds is knocked. `own` is the mapping the worker observed (it does not lapse between replies).
    pub(super) fn knock_tick(&mut self, dht: &mut Rendezvous, now: u64, own: Option<SocketAddrV4>, router: super::knock::OwnSide) {
        self.router = router;
        self.open_for_creator(dht, now);
        let capacity = self.eligible && self.carrier.live_route(now).is_none();
        let bound = dht.local_addr();
        let own = own.or_else(|| Some(bound).filter(|b| crate::room::public(*b) || b.ip().is_loopback()));
        let wanted = own.filter(|_| capacity).map(|own| (super::knock::volunteer_key(own), self.generation));
        self.knock.sync(dht, wanted);
    }

    pub(super) fn knock_lookups(&self) -> &super::knock::Lookups {
        &self.knock
    }

    pub(super) fn counts(&self) -> Counts {
        self.tickets.counts()
    }

    pub(super) fn stop(&mut self, dht: &mut Rendezvous) {
        self.directory.stop(dht);
        if let Some((target, _, _)) = self.wanted.take() {
            target.stop(dht);
        }
        self.knock.sync(dht, None);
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

    fn open_for_creator(&mut self, dht: &mut Rendezvous, now: u64) {
        // The creator registered, or nobody asks any more.
        let router = self.router;
        if self.wanted.is_none() || self.opening.as_mut().is_some_and(|opening| !opening.step(dht, now, router)) {
            self.opening = None;
        }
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
        // Ruling 1385: the announcement ends with the room's ticket, the readiness period, or this volunteer's capacity.
        if let Some((target, id, until)) = self.wanted {
            if !capacity || now >= until || self.tickets.ticket_for_readiness(id, now).is_some()
                || self.tickets.ticket_for_resume(id, now).is_some()
            {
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
        if let Some((id, creator)) = self.carrier.take_asked() {
            let free = self.wanted.is_none() || self.wanted_for == Some(creator) && self.wanted.is_some_and(|(_, held, _)| held != id);
            if free && self.eligible && self.carrier.live_route(now).is_none() {
                if let Some((target, _, _)) = self.wanted.take() { target.stop(dht); }
                let target = Target::new(wanted_id(id), self.generation);
                target.start(dht, true);
                self.wanted = Some((target, id, now.saturating_add(READINESS_MS)));
                self.wanted_for = Some(creator);
                // Ruling 1407: this volunteer's router opens for the creator the Selector named (bound into its cookie),
                // so that the creator's registration gets in. The creator speaks first; a Knock goes all the way only
                // later. Once per wanted period, on the hello credit.
                let bound = dht.local_addr();
                let usable = creator != bound
                    && Some(creator) != dht.0.own_mapping()
                    && (crate::room::public(creator) || bound.ip().is_loopback() && creator.ip().is_loopback());
                if usable && self.carrier.take_knock_credit() {
                    let wait = (super::knock::CREATOR_FIRST_MS, super::READY_MS);
                    self.opening = Some(super::knock::Opening::new(dht, creator, wait, now));
                    self.open_for_creator(dht, now);
                }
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
            // Ruling 1407: a seat's own pick. The creator keeps this ticket for that seat's resume only, under the
            // seat's want id; nothing is published.
            NominationOp::Keep if !available => Kind::Busy,
            NominationOp::Keep => {
                let Some(ticket) = self.tickets.ticket_mut(serial, now) else { return };
                if !ticket.keep_for_resume(now, u64::from(value.remaining_ms)) {
                    return;
                }
                ticket.set_resume_id(value.discovery);
                ticket.revoke_readiness();
                Kind::ReadyAck
            }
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
