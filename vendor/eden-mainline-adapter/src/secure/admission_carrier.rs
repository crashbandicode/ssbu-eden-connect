//! The nominated member carries one visit on its existing forwarding place.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
    sync::Weak,
};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::admission::{Admission, CONFIRM_MS};
use super::admission_tunnel::{Carrier as Tunnel, Scope};
use super::admission_wire::{
    flight_permitted, Datagram, FlightDirection, Header, Kind, Nomination, NominationOp,
    RouteNotice, EDRA_HEADER_BYTES, EDRA_TAIL_BYTES, FLIGHT_BODY_MAX, FLIGHT_KIND, NOMINATION_KIND,
    ROUTE_KIND,
};
use super::crypto::Entropy;
use super::driver::JOIN_WINDOW_MS;
use super::guest::MAX_STEP_SENDS;
use super::host::{HELLO_BURST, HELLO_INTERVAL_MS};
use super::member_control::{MemberControl, MemberSide, CONTROL_OVERHEAD};
use super::relay::Bytes;
use super::wire::{join_group, Context, Frame, Message, Packet, PACKET_LEN};

const PLAIN_MAX: usize = EDRA_HEADER_BYTES + PACKET_LEN + EDRA_TAIL_BYTES;
const CONTROL_MAX: usize = CONTROL_OVERHEAD + FLIGHT_BODY_MAX;

pub(super) fn encode_datagram(
    header: Header,
    body: &[u8],
    tail: &[u8; EDRA_TAIL_BYTES],
    out: &mut [u8],
) -> Option<usize> {
    encode_plain_datagram(header, body, tail, out, false)
}

pub(super) fn encode_volunteer_datagram(
    header: Header,
    body: &[u8],
    tail: &[u8; EDRA_TAIL_BYTES],
    out: &mut [u8],
) -> Option<usize> {
    encode_plain_datagram(header, body, tail, out, true)
}

fn encode_plain_datagram(
    header: Header,
    body: &[u8],
    tail: &[u8; EDRA_TAIL_BYTES],
    out: &mut [u8],
    volunteer: bool,
) -> Option<usize> {
    if header.kind == Kind::Sealed || body.len() > PACKET_LEN {
        return None;
    }
    let end = EDRA_HEADER_BYTES + body.len();
    let wire = out.get_mut(..end + EDRA_TAIL_BYTES)?;
    wire[..EDRA_HEADER_BYTES].copy_from_slice(&header.encode()?);
    wire[EDRA_HEADER_BYTES..end].copy_from_slice(body);
    wire[end..].copy_from_slice(tail);
    if volunteer {
        Datagram::decode_volunteer(wire)?;
    } else {
        Datagram::decode(wire)?;
    }
    Some(wire.len())
}

#[derive(Clone, Copy)]
struct Publication {
    nomination: Nomination,
    until: u64,
}

struct CookieScope {
    room: [u8; 16],
    term: u64,
    key: Zeroizing<[u8; 32]>,
}

impl CookieScope {
    fn tag(&self, source: SocketAddrV4, header: Header, hello: &[u8]) -> [u8; EDRA_TAIL_BYTES] {
        let mut mac =
            Hmac::<Sha256>::new_from_slice(&self.key[..]).expect("HMAC permits any key length");
        mac.update(b"multi/v1/admission-carrier-return");
        mac.update(&self.room);
        mac.update(&self.term.to_be_bytes());
        mac.update(&header.nomination.to_be_bytes());
        mac.update(&header.route);
        mac.update(&header.cookie);
        mac.update(&source.ip().octets());
        mac.update(&source.port().to_be_bytes());
        mac.update(hello);
        let tag = mac.finalize().into_bytes();
        tag[..EDRA_TAIL_BYTES].try_into().expect("truncated MAC")
    }

    fn returned(&self, now: u64, source: SocketAddrV4, datagram: &Datagram<'_>) -> Option<u64> {
        let since = u64::from_be_bytes(datagram.header.cookie);
        if now.checked_sub(since)? >= CONFIRM_MS {
            return None;
        }
        bool::from(
            self.tag(source, datagram.header, datagram.body)
                .ct_eq(datagram.tail),
        )
        .then_some(since)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Step {
    Hello,
    Share,
    Confirm,
}

pub(super) struct Visit {
    pub(super) nomination: u64,
    pub(super) route: [u8; 16],
    pub(super) guest: SocketAddrV4,
    pub(super) until: u64,
    hello: Context,
    context: Context,
    cookie: [u8; 8],
    pub(super) step: Step,
    last_guest: Packet,
    guest_sends: u8,
    // Challenge, HostShare, HostConfirm, EDMC decision. The last two can arrive in either order.
    creator_sends: [u8; 4],
    tunnel: Option<([u8; 16], Tunnel)>,
}

impl Visit {
    pub(super) fn new(
        datagram: &Datagram<'_>,
        guest: SocketAddrV4,
        until: u64,
        context: Context,
    ) -> Self {
        Self {
            nomination: datagram.header.nomination,
            route: datagram.header.route,
            guest,
            until,
            hello: context,
            context,
            cookie: datagram.header.cookie,
            step: Step::Hello,
            last_guest: datagram.body.try_into().expect("parsed EDP3 packet"),
            guest_sends: 0,
            creator_sends: [0; 4],
            tunnel: None,
        }
    }

    pub(super) fn matches(&self, header: Header, guest: SocketAddrV4) -> bool {
        self.nomination == header.nomination && self.route == header.route && self.guest == guest
    }

    fn matches_hello(&self, context: Context) -> bool {
        context.epoch == self.hello.epoch
            && context.guest == self.hello.guest
            && context.slot == self.hello.slot
            && context.guest_offer == self.hello.guest_offer
    }

    pub(super) fn guest_step(&self, datagram: &Datagram<'_>) -> Option<(Step, Context)> {
        let packet = datagram.body;
        let frame = Frame::parse(packet)?;
        let step = match frame.kind {
            Message::Hello
                if datagram.header.kind == Kind::ReturnedHello
                    && self.step == Step::Hello
                    && self.cookie == datagram.header.cookie
                    && packet == &self.last_guest[..] =>
            {
                Step::Hello
            }
            Message::GuestShare
                if self.matches_hello(frame.context)
                    && self.step == Step::Hello
                    && self.creator_sends[0] != 0 =>
            {
                Step::Share
            }
            Message::GuestShare if self.step == Step::Share && packet == &self.last_guest[..] => {
                Step::Share
            }
            Message::GuestConfirm
                if self.step == Step::Share
                    && self.context == frame.context
                    && self.creator_sends[1] != 0 =>
            {
                Step::Confirm
            }
            Message::GuestConfirm
                if self.step == Step::Confirm && packet == &self.last_guest[..] =>
            {
                Step::Confirm
            }
            _ => return None,
        };
        (step != self.step || self.guest_sends < MAX_STEP_SENDS).then_some((step, frame.context))
    }

    fn creator_step(&self, packet: &[u8]) -> Option<usize> {
        if !flight_permitted(packet, FlightDirection::CreatorToGuest) {
            return None;
        }
        self.creator_step_index(packet, packet.starts_with(b"EDMC"))
    }

    pub(super) fn creator_step_index(&self, packet: &[u8], decision: bool) -> Option<usize> {
        let index = if decision {
            (self.step == Step::Confirm).then_some(3)?
        } else {
            let frame = Frame::parse(packet)?;
            match frame.kind {
                Message::Challenge
                    if self.step == Step::Hello
                        && self.matches_hello(frame.context)
                        && frame.context.member_admission() =>
                {
                    0
                }
                Message::HostShare if self.step == Step::Share && self.context == frame.context => {
                    1
                }
                Message::HostConfirm
                    if self.step == Step::Confirm && self.context == frame.context =>
                {
                    2
                }
                _ => return None,
            }
        };
        (self.creator_sends[index] < self.guest_sends).then_some(index)
    }

    pub(super) fn record_creator(&mut self, index: usize) {
        self.creator_sends[index] += 1;
    }

    pub(super) fn record_guest(&mut self, step: Step, context: Context, packet: &[u8]) {
        if step != self.step {
            self.context = context;
            self.last_guest.copy_from_slice(packet);
            self.step = step;
            self.guest_sends = 0;
        }
        self.guest_sends += 1;
    }
}

pub(super) struct Carrier {
    cookie: CookieScope,
    owner: Weak<()>,
    creator: SocketAddrV4,
    last: u64,
    hello_credit: u64,
    allowance: Admission,
    publication: Option<Publication>,
    last_nomination: u64,
    spent_through: Option<u64>,
    visit: Option<Box<Visit>>,
}

impl Carrier {
    pub(super) fn new(
        now: u64,
        control: &mut MemberControl,
        creator: SocketAddrV4,
        entropy: &mut impl Entropy,
    ) -> io::Result<Option<Self>> {
        if !valid_source(creator) || control.relay_feedback_scope(MemberSide::Member).is_none() {
            return Ok(None);
        }
        let Some((room, term)) = control.admission_scope() else {
            return Ok(None);
        };
        let Some(owner) = control.admission_owner() else {
            return Ok(None);
        };
        let mut key = Zeroizing::new([0; 32]);
        entropy.fill(&mut key[..])?;
        Ok(Some(Self {
            cookie: CookieScope { room, term, key },
            owner,
            creator,
            last: now,
            hello_credit: HELLO_BURST,
            allowance: Admission::new(now)?,
            publication: None,
            last_nomination: 0,
            spent_through: None,
            visit: None,
        }))
    }

    pub(super) fn revoke(&mut self) {
        self.owner = Weak::new();
        self.cookie.key.zeroize();
        self.publication = None;
        self.visit = None;
    }

    fn live(&mut self, now: u64) -> bool {
        if now < self.last || self.owner.strong_count() == 0 {
            self.revoke();
            return false;
        }
        self.hello_credit =
            HELLO_BURST.min(self.hello_credit.saturating_add(now - self.last));
        self.last = now;
        if self.publication.is_some_and(|entry| now >= entry.until) {
            self.publication = None;
        }
        if self
            .visit
            .as_ref()
            .is_some_and(|visit| visit.tunnel.is_none() && now >= visit.until)
        {
            self.visit = None;
        }
        true
    }

    /// Check the route owner against the caller's currently admitted control.
    /// The data path must obtain this check from that same control before forwarding.
    pub(super) fn authorized(&mut self, now: u64, control: &mut MemberControl) -> bool {
        self.live(now)
            && control.admission_scope() == Some((self.cookie.room, self.cookie.term))
            && control
                .admission_owner()
                .is_some_and(|owner| owner.ptr_eq(&self.owner))
    }

    pub(super) fn publications(&mut self, now: u64) -> [Option<Nomination>; 2] {
        self.live(now);
        [
            self.publication.map(|entry| Nomination {
                remaining_ms: (entry.until - now) as u32,
                ..entry.nomination
            }),
            None,
        ]
    }

    pub(super) fn occupied(&self) -> bool {
        self.owner.strong_count() != 0 && self.visit.is_some()
    }

    /// Joins this helper holds now, begun or tunneled (each is counted at its peak in `fits`).
    pub(super) fn joins_held(&self) -> usize {
        usize::from(self.occupied())
    }

    pub(super) fn active_route(&mut self, now: u64) -> Option<(u64, [u8; 16], [u8; 16])> {
        self.live(now);
        let visit = self.visit.as_ref()?;
        let (attach, _) = visit.tunnel.as_ref()?;
        Some((visit.nomination, visit.route, *attach))
    }

    fn update_nomination(&mut self, now: u64, nomination: Nomination) -> bool {
        if nomination.op == NominationOp::Revoke {
            if self.publication.is_some_and(|entry| {
                entry.nomination.serial == nomination.serial
                    && entry.nomination.epoch == nomination.epoch
            }) {
                self.publication = None;
                return true;
            }
            return false;
        }
        if nomination.serial <= self.last_nomination {
            return false;
        }
        let Some(until) = now.checked_add(u64::from(nomination.remaining_ms)) else {
            return false;
        };
        self.last_nomination = nomination.serial;
        self.publication = Some(Publication { nomination, until });
        true
    }

    fn update_route(&mut self, now: u64, notice: RouteNotice) -> bool {
        let Some(visit) = &mut self.visit else {
            return false;
        };
        if visit.nomination != notice.nomination || visit.route != notice.route {
            return false;
        }
        let Some(grant) = notice.grant else {
            self.visit = None;
            return true;
        };
        if visit.tunnel.is_some() || visit.step != Step::Confirm {
            return false;
        }
        let Some(scope) = Scope::new(
            self.cookie.room,
            self.cookie.term,
            visit.nomination,
            visit.route,
            join_group(visit.hello.guest),
        ) else {
            return false;
        };
        let Some(mut tunnel) = Tunnel::new(
            scope,
            [visit.guest, self.creator],
            [&grant.guest_key, &grant.creator_key],
            (now, visit.until),
            self.owner.clone(),
        ) else {
            return false;
        };
        // The creator closes this exact grant if its attach never commits.
        // Only this admitted control can authorize a route beyond its visit deadline.
        if !tunnel.attached(now) {
            return false;
        }
        visit.tunnel = Some((grant.attach, tunnel));
        true
    }

    pub(super) fn control(
        &mut self,
        now: u64,
        control: &mut MemberControl,
        wire: &[u8],
        send_udp: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> bool {
        if !self.authorized(now, control) {
            return false;
        }
        match wire.get(5).copied() {
            Some(NOMINATION_KIND) => control
                .open_admission_nomination(wire)
                .is_some_and(|nomination| self.update_nomination(now, nomination)),
            Some(ROUTE_KIND) => control
                .open_admission_route(wire)
                .is_some_and(|notice| self.update_route(now, notice)),
            Some(FLIGHT_KIND) => {
                let Some(flight) = control.open_admission_flight(wire) else {
                    return false;
                };
                let Some(visit) = self.visit.as_mut() else {
                    return false;
                };
                if (flight.nomination, flight.route) != (visit.nomination, visit.route)
                    || now >= visit.until
                {
                    return false;
                }
                let Some(index) = visit.creator_step(flight.inner()) else {
                    return false;
                };
                let header = Header {
                    kind: Kind::Flight,
                    route: visit.route,
                    nomination: visit.nomination,
                    sequence: 0,
                    cookie: [0; 8],
                };
                let mut packet = [0; PLAIN_MAX];
                let Some(len) =
                    encode_datagram(header, flight.inner(), &[0; EDRA_TAIL_BYTES], &mut packet)
                else {
                    return false;
                };
                if !send_udp(visit.guest, &packet[..len]) {
                    return false;
                }
                visit.record_creator(index);
                true
            }
            _ => false,
        }
    }

    pub(super) fn receive(
        &mut self,
        now: u64,
        (source, wire): (SocketAddrV4, &[u8]),
        control: &mut MemberControl,
        claim: impl FnOnce() -> bool,
        send_udp: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
        send_control: impl FnOnce(&[u8]) -> bool,
    ) -> bool {
        if source == self.creator || !valid_source(source) || !self.authorized(now, control) {
            return false;
        }
        let Some(datagram) = Datagram::decode(wire) else {
            return false;
        };
        match datagram.header.kind {
            // No cookie that `begin` would refuse: the place is checked here as well.
            Kind::Hello => claim() && self.reply_cookie(now, source, datagram, send_udp),
            Kind::ReturnedHello | Kind::Flight => {
                if self.visit.is_none()
                    && (datagram.header.kind != Kind::ReturnedHello
                        || !self.begin(now, source, &datagram, claim))
                {
                    return false;
                }
                self.guest_flight(now, source, datagram, control, send_control)
            }
            _ => false,
        }
    }

    fn reply_cookie(
        &mut self,
        now: u64,
        source: SocketAddrV4,
        datagram: Datagram<'_>,
        send_udp: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> bool {
        let Some(frame) = Frame::parse(datagram.body) else {
            return false;
        };
        let Some(publication) = self
            .publication
            .filter(|publication| publication.nomination.epoch == frame.context.epoch)
        else {
            return false;
        };
        if self.visit.is_some() || frame.context.guest_offer & super::wire::MEMBER_ADMISSION == 0 {
            return false;
        }
        if self.hello_credit < HELLO_INTERVAL_MS {
            return false;
        }
        self.hello_credit -= HELLO_INTERVAL_MS;
        let header = Header {
            kind: Kind::Cookie,
            nomination: publication.nomination.serial,
            cookie: now.to_be_bytes(),
            ..datagram.header
        };
        let tail = self.cookie.tag(source, header, datagram.body);
        let mut response = [0; EDRA_HEADER_BYTES + EDRA_TAIL_BYTES];
        let Some(len) = encode_datagram(header, &[], &tail, &mut response) else {
            return false;
        };
        send_udp(source, &response[..len])
    }

    fn begin(
        &mut self,
        now: u64,
        source: SocketAddrV4,
        datagram: &Datagram<'_>,
        claim: impl FnOnce() -> bool,
    ) -> bool {
        let header = datagram.header;
        let Some(frame) = Frame::parse(datagram.body) else {
            return false;
        };
        let Some(publication) = self.publication.filter(|publication| {
            publication.nomination.serial == header.nomination
                && publication.nomination.epoch == frame.context.epoch
        }) else {
            return false;
        };
        let Some(since) = self.cookie.returned(now, source, datagram) else {
            return false;
        };
        let until = since.saturating_add(JOIN_WINDOW_MS).min(publication.until);
        if now >= until || self.spent_through.is_some_and(|spent| since <= spent) || !claim() {
            return false;
        }
        self.allowance.reopen(now);
        if !self.allowance.reserve_trial(*source.ip(), now) {
            return false;
        }
        // While a visit owns the place no cookies are issued. Retire all
        // previously issued tokens, including later cookies for this same route.
        self.spent_through = Some(now);
        self.visit = Some(Box::new(Visit::new(datagram, source, until, frame.context)));
        true
    }

    fn guest_flight(
        &mut self,
        now: u64,
        source: SocketAddrV4,
        datagram: Datagram<'_>,
        control: &mut MemberControl,
        send_control: impl FnOnce(&[u8]) -> bool,
    ) -> bool {
        let Some(visit) = self.visit.as_mut() else {
            return false;
        };
        if !visit.matches(datagram.header, source) || now >= visit.until {
            return false;
        }
        if datagram.header.kind == Kind::ReturnedHello
            && !bool::from(
                self.cookie
                    .tag(source, datagram.header, datagram.body)
                    .ct_eq(datagram.tail),
            )
        {
            return false;
        }
        let Some((step, context)) = visit.guest_step(&datagram) else {
            return false;
        };
        let changed = step != visit.step;
        let observed = (changed && step == Step::Confirm).then_some(source);
        let mut wire = [0; CONTROL_MAX];
        let accepted = control
            .seal_admission_flight(
                (visit.nomination, visit.route),
                datagram.body,
                observed,
                &mut wire,
            )
            .is_some_and(|len| send_control(&wire[..len]));
        if !accepted {
            // EDMI accepts increasing sequences. This visit owns no queued retry.
            // A rejected retransmission must not discard an already granted route.
            if visit.tunnel.is_none() {
                self.visit = None;
            }
            return false;
        }
        visit.record_guest(step, context, datagram.body);
        true
    }

    pub(super) fn forward(
        &mut self,
        now: u64,
        (source, input): (SocketAddrV4, &[u8]),
        output: &mut [u8],
        allowances: (&mut [Bytes; 2], Option<(&mut Bytes, usize)>, usize),
        send_udp: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> Option<usize> {
        self.live(now).then_some(())?;
        let (_, tunnel) = self.visit.as_mut()?.tunnel.as_mut()?;
        tunnel.forward_with(now, (source, input), output, allowances, send_udp)
    }

    /// The held tunnel's own stream bytes in the current window (forwarded, asked for), if a tunnel is held.
    pub(super) fn tunnel_demand(&self, now: u64) -> Option<(usize, usize)> {
        let (_, tunnel) = self.visit.as_ref()?.tunnel.as_ref()?;
        Some(tunnel.stream_demand(now))
    }
}

#[cfg(test)]
impl Carrier {
    /// Fixture only: the visit after the creator granted its route, for the
    /// forwarder's place tests. The carried-join fixtures prove the handshake.
    pub(super) fn granted_for_fixture(
        &mut self,
        now: u64,
        attach: [u8; 16],
        guest: SocketAddrV4,
        scope: Scope,
        keys: [&[u8; 32]; 2],
    ) -> bool {
        let until = now + JOIN_WINDOW_MS;
        let Some(mut tunnel) =
            Tunnel::new(scope, [guest, self.creator], keys, (now, until), self.owner.clone())
        else {
            return false;
        };
        if !tunnel.attached(now) {
            return false;
        }
        let hello = Context::fresh(1, [9; 16]);
        self.visit = Some(Box::new(Visit {
            nomination: 1,
            route: [7; 16],
            guest,
            until,
            hello,
            context: hello,
            cookie: [0; 8],
            step: Step::Confirm,
            last_guest: hello.packet(Message::Hello, &[1; 16]),
            guest_sends: 1,
            creator_sends: [0; 4],
            tunnel: Some((attach, tunnel)),
        }));
        true
    }
}

fn valid_source(source: SocketAddrV4) -> bool {
    let ip = source.ip();
    source.port() != 0 && !ip.is_unspecified() && !ip.is_multicast() && *ip != Ipv4Addr::BROADCAST
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn carrier_cookie_requires_the_exact_source_hello_and_scope() {
        let cookie = CookieScope {
            room: [6; 16],
            term: 7,
            key: Zeroizing::new([8; 32]),
        };
        let source = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1301);
        let other_port = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1302);
        let at = 5_u64;
        let header = Header {
            kind: Kind::ReturnedHello,
            nomination: 4,
            route: [2; 16],
            sequence: 0,
            cookie: at.to_be_bytes(),
        };
        let hello = Context::fresh(3, [15; 16]).packet(Message::Hello, &[1; 16]);
        let tail = cookie.tag(source, header, &hello);
        let mut wire = [0; PLAIN_MAX];
        let len = encode_datagram(header, &hello, &tail, &mut wire).unwrap();
        let reply = Datagram::decode(&wire[..len]).unwrap();
        assert_eq!(
            cookie.returned(at + CONFIRM_MS - 1, source, &reply),
            Some(at)
        );
        assert_eq!(cookie.returned(at + CONFIRM_MS, source, &reply), None);
        assert_eq!(cookie.returned(at - 1, source, &reply), None);
        assert_eq!(cookie.returned(at + 1, other_port, &reply), None);
        let stale = CookieScope {
            term: 8,
            room: cookie.room,
            key: cookie.key.clone(),
        };
        assert_eq!(stale.returned(at + 1, source, &reply), None);
        wire[EDRA_HEADER_BYTES + 71] ^= 1;
        assert_eq!(
            cookie.returned(at + 1, source, &Datagram::decode(&wire[..len]).unwrap()),
            None
        );
    }

    #[test]
    fn visit_forwards_only_the_expected_phase_and_exact_retransmission() {
        let source = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1301);
        let mut hello = Context::fresh(3, [9; 16]);
        hello.guest_offer |= super::super::wire::MEMBER_ADMISSION;
        let mut challenged = hello;
        challenged.host_offer = hello.guest_offer;
        challenged.host = [4; 16];
        challenged.cookie = [5; 16];
        let header = Header {
            kind: Kind::Flight,
            nomination: 8,
            route: [7; 16],
            sequence: 0,
            cookie: [0; 8],
        };
        let mut visit = Visit {
            nomination: header.nomination,
            route: header.route,
            guest: source,
            until: 120,
            hello,
            context: hello,
            cookie: [0; 8],
            step: Step::Hello,
            last_guest: hello.packet(Message::Hello, &[1; 16]),
            guest_sends: 1,
            creator_sends: [0; 4],
            tunnel: None,
        };
        let mut share = [0; 65];
        share[0] = 4;
        let share = challenged.packet(Message::GuestShare, &share);
        let confirm = challenged.packet(Message::GuestConfirm, &[3; 32]);
        let tail = [0; EDRA_TAIL_BYTES];
        assert!(visit
            .guest_step(&Datagram {
                header,
                body: &share,
                tail: &tail
            })
            .is_none());
        assert_eq!(
            visit.creator_step(&challenged.packet(Message::Challenge, &[1; 16])),
            Some(0)
        );
        visit.creator_sends[0] = 1;
        assert!(visit
            .guest_step(&Datagram {
                header,
                body: &share,
                tail: &tail
            })
            .is_some_and(|(step, _)| step == Step::Share));
        assert!(visit
            .guest_step(&Datagram {
                header,
                body: &confirm,
                tail: &tail
            })
            .is_none());

        visit.step = Step::Share;
        visit.context = challenged;
        visit.last_guest = share;
        visit.creator_sends[1] = 1;
        assert!(visit
            .guest_step(&Datagram {
                header,
                body: &confirm,
                tail: &tail
            })
            .is_some_and(|(step, _)| step == Step::Confirm));
        let mut changed = share;
        changed[75] ^= 1;
        assert!(visit
            .guest_step(&Datagram {
                header,
                body: &changed,
                tail: &tail
            })
            .is_none());
        visit.guest_sends = MAX_STEP_SENDS;
        assert!(visit
            .guest_step(&Datagram {
                header,
                body: &share,
                tail: &tail
            })
            .is_none());
    }
}
