//! Forward a public volunteer visit without possessing an admitted room control.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::{io, net::SocketAddrV4, sync::Arc};
use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::admission::{Admission, CONFIRM_MS, PENDING_LIMIT};
use super::admission_carrier::{Step, Visit, encode_volunteer_datagram};
use super::admission_tunnel::{Carrier as Tunnel, Scope};
use super::admission_wire::{
    Datagram, EDRA_HEADER_BYTES, EDRA_TAIL_BYTES, FLIGHT_BODY_MAX, Flight, FlightDirection, Header,
    Kind, RouteNotice,
};
use super::crypto::Entropy;
use super::driver::JOIN_WINDOW_MS;
use super::host::{HELLO_BURST, HELLO_INTERVAL_MS};
use super::relay::Bytes;
use super::volunteer_decision::is_wrapped;
use super::volunteer_ticket::{Kind as TicketKind, Readiness, VolunteerTickets, WIRE_MAX};
use super::wire::{Frame, MEMBER_ADMISSION, Message, PACKET_LEN};

const PLAIN_MAX: usize = EDRA_HEADER_BYTES + PACKET_LEN + EDRA_TAIL_BYTES;

/// Ruling 1407: the asked id and the creator endpoint, as one value for the cookie tag.
fn bind_endpoint(id: [u8; 20], endpoint: [u8; 6]) -> [u8; 20] {
    use sha2::{Digest, Sha256};
    let mut hash = Sha256::new();
    hash.update(b"multi/v1/selector creator");
    hash.update(id);
    hash.update(endpoint);
    hash.finalize()[..20].try_into().expect("fixed digest truncation")
}

pub(super) fn is_selector(wire: &[u8]) -> bool {
    Datagram::decode_volunteer(wire).is_some_and(|frame| frame.header.kind == Kind::Selector)
}

struct Cookie(Zeroizing<[u8; 32]>);

impl Cookie {
    fn tag(
        &self,
        readiness: [u8; 20],
        ticket: u64,
        route: [u8; 16],
        guest: SocketAddrV4,
        at: u64,
    ) -> [u8; EDRA_TAIL_BYTES] {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.0[..]).expect("HMAC permits any key length");
        mac.update(b"multi/v1/admission-volunteer-return");
        mac.update(&readiness);
        mac.update(&ticket.to_be_bytes());
        mac.update(&route);
        mac.update(&guest.ip().octets());
        mac.update(&guest.port().to_be_bytes());
        mac.update(&at.to_be_bytes());
        let tag = mac.finalize().into_bytes();
        tag[..EDRA_TAIL_BYTES].try_into().expect("truncated MAC")
    }

    fn valid(
        &self,
        row: &Readiness,
        route: [u8; 16],
        guest: SocketAddrV4,
        at: u64,
        now: u64,
        tail: &[u8; EDRA_TAIL_BYTES],
    ) -> bool {
        now.checked_sub(at).is_some_and(|age| age < CONFIRM_MS)
            && now < row.until
            && bool::from(self.tag(row.id, row.serial, route, guest, at).ct_eq(tail))
    }
}

struct OutsideVisit {
    readiness: [u8; 20],
    creator: SocketAddrV4,
    visit: Visit,
    tunnel: Option<Tunnel>,
}

pub(super) struct VolunteerCarrier {
    owner: Option<Arc<()>>,
    cookie: Option<Cookie>,
    last: u64,
    hello_credit: u64,
    allowance: Admission,
    visits: [Option<Box<OutsideVisit>>; PENDING_LIMIT],
    active: Option<usize>,
    /// Ruling 1385: a newcomer returned this volunteer's cookie for a room it holds no ticket for, with the creator's
    /// endpoint its Selector named (Ruling 1407).
    asked: Option<([u8; 20], [u8; 6])>,
}

impl VolunteerCarrier {
    pub(super) fn new(now: u64, entropy: &mut impl Entropy) -> io::Result<Self> {
        let mut key = Zeroizing::new([0; 32]);
        entropy.fill(&mut key[..])?;
        Ok(Self {
            owner: Some(Arc::new(())),
            cookie: Some(Cookie(key)),
            last: now,
            hello_credit: HELLO_BURST,
            allowance: Admission::new(now)?,
            visits: std::array::from_fn(|_| None),
            active: None,
            asked: None,
        })
    }

    pub(super) fn revoke(&mut self) {
        self.owner = None;
        self.cookie = None;
        self.visits.fill_with(|| None);
        self.active = None;
    }

    pub(super) fn service(&mut self, now: u64) -> bool {
        if now < self.last {
            self.revoke();
        }
        if self.owner.is_none() {
            return false;
        }
        self.hello_credit = HELLO_BURST.min(self.hello_credit.saturating_add(now - self.last));
        self.last = now;
        if let Some(slot) = self.active {
            let live = self.visits[slot]
                .as_mut()
                .and_then(|visit| visit.tunnel.as_mut())
                .and_then(|tunnel| tunnel.volunteer_deadline(now))
                .is_some();
            if !live {
                self.close(slot);
            }
        } else {
            for visit in &mut self.visits {
                if visit.as_ref().is_some_and(|visit| now >= visit.visit.until) {
                    *visit = None;
                }
            }
        }
        true
    }

    fn visit_slot(&self, serial: u64) -> Option<usize> {
        self.visits.iter().position(|visit| {
            visit.as_ref().is_some_and(|visit| visit.visit.nomination == serial)
        })
    }

    fn close(&mut self, slot: usize) {
        self.visits[slot] = None;
        if self.active == Some(slot) {
            self.active = None;
        }
    }

    pub(super) fn release(&mut self, serial: u64) {
        if let Some(slot) = self.visit_slot(serial) {
            self.close(slot);
        }
    }

    pub(super) fn live_route(&mut self, now: u64) -> Option<u64> {
        self.route_lease(now).map(|(serial, _)| serial)
    }

    pub(super) fn route_lease(&mut self, now: u64) -> Option<(u64, u64)> {
        self.service(now).then_some(())?;
        let visit = self.visits[self.active?].as_mut()?;
        let until = visit.tunnel.as_mut()?.volunteer_deadline(now)?;
        Some((visit.visit.nomination, until))
    }

    pub(super) fn receive(
        &mut self,
        now: u64,
        (source, wire): (SocketAddrV4, &[u8]),
        tickets: &mut VolunteerTickets,
        eligible: bool,
        send_udp: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> bool {
        if !self.service(now)
            || !(crate::room::public(source) || (source.ip().is_loopback() && source.port() != 0))
        {
            return false;
        }
        let Some(frame) = Datagram::decode_volunteer(wire) else {
            return false;
        };
        match frame.header.kind {
            Kind::Selector if eligible && self.active.is_none() => {
                self.reply_cookie(now, source, &frame, tickets, send_udp)
            }
            Kind::ReturnedHello | Kind::Flight => {
                let slot = match self.visit_slot(frame.header.nomination) {
                    Some(slot) => Some(slot),
                    None if eligible && self.active.is_none()
                        && frame.header.kind == Kind::ReturnedHello =>
                    {
                        self.begin(now, source, &frame, tickets)
                    }
                    None => None,
                };
                slot.is_some_and(|slot| self.guest_flight(slot, now, (source, &frame), tickets, send_udp))
            }
            // DESIGN-paths §4a: a held seat returns the cookie with its resume proof. The same cookie, ticket,
            // cookie floor, trial and one-route rules as a join's returned Hello; the proof goes on unread.
            Kind::ReturnedResume => {
                let slot = match self.visit_slot(frame.header.nomination) {
                    Some(slot) => Some(slot),
                    None if eligible && self.active.is_none() => self.begin_resume(now, source, &frame, tickets),
                    None => None,
                };
                slot.is_some_and(|slot| self.resume_flight(slot, now, (source, &frame), tickets, send_udp))
            }
            _ => false,
        }
    }

    fn begin_resume(
        &mut self,
        now: u64,
        source: SocketAddrV4,
        datagram: &Datagram<'_>,
        tickets: &mut VolunteerTickets,
    ) -> Option<usize> {
        let slot = self.visits.iter().position(Option::is_none)?;
        let header = datagram.header;
        let row = tickets.resume_row(header.nomination, now)?;
        let (creator, cookie_floor) = tickets.visit_cookie_floor(row.serial, now)?;
        let cookie = self.cookie.as_ref()?;
        let at = u64::from_be_bytes(header.cookie);
        let until = row.until.min(at.saturating_add(JOIN_WINDOW_MS));
        if creator == source
            || now >= until
            || cookie_floor.is_some_and(|spent| at <= spent)
            || !cookie.valid(&row, header.route, source, at, now, datagram.tail)
        {
            return None;
        }
        self.allowance.reopen(now);
        if !self.allowance.reserve_trial(*source.ip(), now) {
            return None;
        }
        *cookie_floor = Some(now);
        self.visits[slot] = Some(Box::new(OutsideVisit {
            readiness: row.id,
            creator,
            visit: Visit::resumed(datagram, source, until),
            tunnel: None,
        }));
        Some(slot)
    }

    /// The seat's resume proof to the creator, as a kind-23 flight over the ticket.
    fn resume_flight(
        &mut self,
        slot: usize,
        now: u64,
        (source, frame): (SocketAddrV4, &Datagram<'_>),
        tickets: &mut VolunteerTickets,
        send_udp: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> bool {
        let Some(row) = self.visits[slot].as_mut() else {
            return false;
        };
        let visit = &mut row.visit;
        let Some(cookie) = &self.cookie else {
            return false;
        };
        let tag = cookie.tag(row.readiness, visit.nomination, visit.route, source, u64::from_be_bytes(frame.header.cookie));
        if !visit.matches(frame.header, source)
            || now >= visit.until
            || row.tunnel.is_some()
            || !bool::from(tag.ct_eq(frame.tail))
            || !visit.take_resume_send()
        {
            return false;
        }
        let mut body = [0; FLIGHT_BODY_MAX];
        let Some(len) = Flight::encode_volunteer(
            visit.nomination,
            visit.route,
            FlightDirection::GuestToCreator,
            frame.body,
            None,
            &mut body,
        ) else {
            return false;
        };
        let mut wire = Zeroizing::new([0; WIRE_MAX]);
        let accepted = tickets
            .ticket_mut(visit.nomination, now)
            .filter(|ticket| ticket.peer() == row.creator)
            .and_then(|ticket| ticket.seal(now, TicketKind::Flight, &body[..len], &mut wire[..]))
            .is_some_and(|len| send_udp(row.creator, &wire[..len]));
        if !accepted {
            self.close(slot);
            return false;
        }
        tickets.mark_visited(visit.nomination, now);
        true
    }

    fn reply_cookie(
        &mut self,
        now: u64,
        source: SocketAddrV4,
        frame: &Datagram<'_>,
        tickets: &mut VolunteerTickets,
        send_udp: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> bool {
        let (Ok(id), Ok(endpoint)) = (frame.body[..20].try_into(), frame.body[20..].try_into()) else {
            return false;
        };
        // A published readiness (a join), or a seated member's resume id (Ruling b'); the cookie binds the id it
        // was asked under, so a resume id's cookie never opens a join and a join's never a resume.
        let ticket = match tickets.ticket_for_readiness(id, now) {
            Some(ticket) => ticket,
            None => match tickets.ticket_for_resume(id, now) {
                Some(ticket) => ticket,
                None => return self.asked_for(now, source, frame, (id, endpoint), send_udp),
            },
        };
        if source == ticket.peer() || self.hello_credit < HELLO_INTERVAL_MS {
            return false;
        }
        let Some(cookie) = &self.cookie else {
            return false;
        };
        let nomination = ticket.serial();
        let header = Header {
            kind: Kind::Cookie,
            nomination,
            cookie: now.to_be_bytes(),
            ..frame.header
        };
        let tail = cookie.tag(id, nomination, header.route, source, now);
        let mut output = [0; EDRA_HEADER_BYTES + EDRA_TAIL_BYTES];
        let Some(len) = encode_volunteer_datagram(header, &[], &tail, &mut output) else {
            return false;
        };
        self.hello_credit -= HELLO_INTERVAL_MS;
        send_udp(source, &output[..len])
    }

    /// Ruling 1385: a Selector for a room this volunteer holds no ticket for. The first one gets a cookie (no ticket:
    /// nomination 0), no larger than the Selector, to its source only, keeping nothing per ask. The Selector that brings
    /// that cookie back marks the room asked for; the worker then announces itself for it.
    fn asked_for(
        &mut self,
        now: u64,
        source: SocketAddrV4,
        frame: &Datagram<'_>,
        (id, endpoint): ([u8; 20], [u8; 6]),
        send_udp: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> bool {
        let Some(cookie) = &self.cookie else {
            return false;
        };
        // Ruling 1407: the cookie binds the creator endpoint too, so one cookie names one knock target.
        let bound = bind_endpoint(id, endpoint);
        let at = u64::from_be_bytes(frame.header.cookie);
        if frame.header.nomination == 0
            && now.checked_sub(at).is_some_and(|age| age < CONFIRM_MS)
            && bool::from(cookie.tag(bound, 0, frame.header.route, source, at).ct_eq(frame.tail))
        {
            self.asked = Some((id, endpoint));
            return true;
        }
        if self.hello_credit < HELLO_INTERVAL_MS {
            return false;
        }
        let header = Header {
            kind: Kind::Cookie,
            nomination: 0,
            cookie: now.to_be_bytes(),
            ..frame.header
        };
        let tail = cookie.tag(bound, 0, header.route, source, now);
        let mut output = [0; EDRA_HEADER_BYTES + EDRA_TAIL_BYTES];
        let Some(len) = encode_volunteer_datagram(header, &[], &tail, &mut output) else {
            return false;
        };
        self.hello_credit -= HELLO_INTERVAL_MS;
        send_udp(source, &output[..len])
    }

    /// Ruling 1385: the room a newcomer asked this volunteer for, once, with the creator endpoint it named.
    pub(super) fn take_asked(&mut self) -> Option<([u8; 20], SocketAddrV4)> {
        self.asked.take().map(|(id, endpoint)| {
            let ip = std::net::Ipv4Addr::new(endpoint[0], endpoint[1], endpoint[2], endpoint[3]);
            (id, SocketAddrV4::new(ip, u16::from_be_bytes([endpoint[4], endpoint[5]])))
        })
    }

    /// Ruling 1407: a Knock to the creator spends the hello credit as a cookie reply does.
    pub(super) fn take_knock_credit(&mut self) -> bool {
        if self.hello_credit < HELLO_INTERVAL_MS {
            return false;
        }
        self.hello_credit -= HELLO_INTERVAL_MS;
        true
    }

    fn begin(
        &mut self,
        now: u64,
        source: SocketAddrV4,
        datagram: &Datagram<'_>,
        tickets: &mut VolunteerTickets,
    ) -> Option<usize> {
        let slot = self.visits.iter().position(Option::is_none)?;
        let header = datagram.header;
        let frame = Frame::parse(datagram.body)?;
        let row = tickets
            .readiness(now)
            .find(|row| row.serial == header.nomination && row.epoch == frame.context.epoch)?;
        let (creator, cookie_floor) = tickets.visit_cookie_floor(row.serial, now)?;
        let cookie = self.cookie.as_ref()?;
        let at = u64::from_be_bytes(header.cookie);
        let until = row.until.min(at.saturating_add(JOIN_WINDOW_MS));
        if creator == source
            || frame.kind != Message::Hello
            || frame.context.guest_offer & MEMBER_ADMISSION == 0
            || now >= until
            || cookie_floor.is_some_and(|spent| at <= spent)
            || !cookie.valid(&row, header.route, source, at, now, datagram.tail)
        {
            return None;
        }
        self.allowance.reopen(now);
        if !self.allowance.reserve_trial(*source.ip(), now) {
            return None;
        }
        // Consume older cookies for this ticket alone. An unconfirmed visit
        // uses a ticket row, and only a confirmed grant takes the place.
        *cookie_floor = Some(now);
        self.visits[slot] = Some(Box::new(OutsideVisit {
            readiness: row.id,
            creator,
            visit: Visit::new(datagram, source, until, frame.context),
            tunnel: None,
        }));
        Some(slot)
    }

    fn guest_flight(
        &mut self,
        slot: usize,
        now: u64,
        (source, frame): (SocketAddrV4, &Datagram<'_>),
        tickets: &mut VolunteerTickets,
        send_udp: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> bool {
        let Some(row) = self.visits[slot].as_mut() else {
            return false;
        };
        let visit = &mut row.visit;
        if !visit.matches(frame.header, source) || now >= visit.until {
            return false;
        }
        if frame.header.kind == Kind::ReturnedHello {
            let Some(cookie) = &self.cookie else {
                return false;
            };
            let tag = cookie.tag(
                row.readiness,
                visit.nomination,
                visit.route,
                source,
                u64::from_be_bytes(frame.header.cookie),
            );
            if !bool::from(tag.ct_eq(frame.tail)) {
                return false;
            }
        }
        let Some((step, context)) = visit.guest_step(frame) else {
            return false;
        };
        let observed = (step != visit.step && step == Step::Confirm).then_some(source);
        let mut body = [0; FLIGHT_BODY_MAX];
        let Some(len) = Flight::encode_volunteer(
            visit.nomination,
            visit.route,
            FlightDirection::GuestToCreator,
            frame.body,
            observed,
            &mut body,
        ) else {
            return false;
        };
        let mut wire = Zeroizing::new([0; WIRE_MAX]);
        let accepted = tickets
            .ticket_mut(visit.nomination, now)
            .filter(|ticket| ticket.peer() == row.creator)
            .and_then(|ticket| ticket.seal(now, TicketKind::Flight, &body[..len], &mut wire[..]))
            .is_some_and(|len| send_udp(row.creator, &wire[..len]));
        if !accepted {
            if row.tunnel.is_none() {
                self.close(slot);
            }
            return false;
        }
        visit.record_guest(step, context, frame.body);
        tickets.mark_visited(visit.nomination, now);
        true
    }

    /// Accept only control already authenticated by the live ticket.
    pub(super) fn control(
        &mut self,
        now: u64,
        (serial, source, kind, body): (u64, SocketAddrV4, TicketKind, &[u8]),
        claim: impl FnOnce() -> bool,
        send_udp: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> bool {
        if !self.service(now) {
            return false;
        }
        let Some(slot) = self.visit_slot(serial) else {
            return false;
        };
        let row = self.visits[slot].as_mut().expect("located visit");
        let visit = &mut row.visit;
        if source != row.creator || serial != visit.nomination {
            return false;
        }
        match kind {
            TicketKind::Flight if now < visit.until => {
                let Some(flight) = Flight::decode_volunteer(body, FlightDirection::CreatorToGuest)
                    .filter(|flight| (flight.nomination, flight.route) == (serial, visit.route))
                else {
                    return false;
                };
                let packet = flight.inner();
                let Some(index) = visit.creator_step_index(packet, is_wrapped(packet)) else {
                    return false;
                };
                let header = Header {
                    kind: Kind::Flight,
                    route: visit.route,
                    nomination: serial,
                    sequence: 0,
                    cookie: [0; 8],
                };
                let mut output = [0; PLAIN_MAX];
                let Some(len) =
                    encode_volunteer_datagram(header, packet, &[0; EDRA_TAIL_BYTES], &mut output)
                else {
                    return false;
                };
                if !send_udp(visit.guest, &output[..len]) {
                    return false;
                }
                visit.record_creator(index);
                true
            }
            TicketKind::Route => {
                let Some(notice) = RouteNotice::decode(body)
                    .filter(|notice| (notice.nomination, notice.route) == (serial, visit.route))
                else {
                    return false;
                };
                let Some(grant) = notice.grant else {
                    self.close(slot);
                    return true;
                };
                if self.active.is_some() || visit.step != Step::Confirm || now >= visit.until {
                    return false;
                }
                let Some(owner) = &self.owner else {
                    return false;
                };
                let Some(scope) = Scope::volunteer_forwarding(serial, visit.route, row.readiness)
                else {
                    return false;
                };
                let Some(mut tunnel) = Tunnel::new(
                    scope,
                    [visit.guest, row.creator],
                    [&grant.guest_key, &grant.creator_key],
                    (now, visit.until),
                    Arc::downgrade(owner),
                ) else {
                    return false;
                };
                if !tunnel.attached(now) || !claim() {
                    return false;
                }
                row.tunnel = Some(tunnel);
                self.active = Some(slot);
                for (other, visit) in self.visits.iter_mut().enumerate() {
                    if other != slot {
                        *visit = None;
                    }
                }
                true
            }
            _ => false,
        }
    }

    /// Return whether the packet was consumed as a renewal or successfully forwarded.
    pub(super) fn forward(
        &mut self,
        now: u64,
        input: (SocketAddrV4, &[u8]),
        output: &mut [u8],
        windows: &mut [Bytes; 2],
        mut send_udp: impl FnMut(SocketAddrV4, &[u8]) -> bool,
    ) -> Option<usize> {
        self.service(now).then_some(())?;
        let tunnel = self.visits[self.active?].as_mut()?.tunnel.as_mut()?;
        tunnel
            .renew(now, input, output, windows, &mut send_udp)
            .or_else(|| tunnel.forward(now, input, output, windows, send_udp))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn source(port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
    }

    fn readiness() -> Readiness {
        Readiness {
            serial: 9,
            id: [5; 20],
            epoch: 6,
            until: 10_000,
        }
    }

    #[test]
    fn return_cookie_binds_readiness_ticket_route_and_exact_guest() {
        let cookie = Cookie(Zeroizing::new([3; 32]));
        let row = readiness();
        let route = [7; 16];
        let guest = source(1234);
        let at = 100;
        let tail = cookie.tag(row.id, row.serial, route, guest, at);
        assert!(cookie.valid(&row, route, guest, at, 101, &tail));
        assert!(!cookie.valid(&row, route, source(1235), at, 101, &tail));
        assert!(!cookie.valid(&row, [8; 16], guest, at, 101, &tail));
        assert!(!cookie.valid(
            &Readiness { serial: 10, ..row },
            route,
            guest,
            at,
            101,
            &tail
        ));
        assert!(!cookie.valid(
            &Readiness { id: [6; 20], ..row },
            route,
            guest,
            at,
            101,
            &tail
        ));
        assert!(!cookie.valid(&row, route, guest, at, at - 1, &tail));
        assert!(!cookie.valid(&row, route, guest, at, at + CONFIRM_MS, &tail));
    }

    #[test]
    fn only_a_bootstrap_selector_owns_selector_dispatch() {
        let header = Header {
            kind: Kind::Selector,
            route: [8; 16],
            nomination: 0,
            sequence: 0,
            cookie: [0; 8],
        };
        let mut wire = [0; EDRA_HEADER_BYTES + 26 + EDRA_TAIL_BYTES];
        assert_eq!(
            encode_volunteer_datagram(header, &[4; 26], &[0; EDRA_TAIL_BYTES], &mut wire),
            Some(wire.len()),
        );
        assert!(is_selector(&wire));
        assert!(!is_selector(&wire[..wire.len() - 1]));
        wire[5] = Kind::Cookie as u8;
        assert!(!is_selector(&wire));
    }
}
