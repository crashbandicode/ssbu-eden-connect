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
    /// §12 through a member: a held seat's resume, not a join. Its one guest step is the proof
    /// (kept in `last_guest`), its one creator step the sealed grant; no handshake passes.
    resume: bool,
}

impl Visit {
    /// §12: the visit of a held seat's proven resume. Its scope's join group is the proof's path
    /// number (`Context::fresh`), which the seat and the creator read from the same proof.
    fn resume(datagram: &Datagram<'_>, guest: SocketAddrV4, until: u64, epoch: u64) -> Option<Self> {
        let (path, ..) = super::seat_path::parse_resume(datagram.body)?;
        let context = Context::fresh(epoch, path);
        let mut last_guest = [0; PACKET_LEN];
        last_guest.get_mut(..datagram.body.len())?.copy_from_slice(datagram.body);
        Some(Self {
            nomination: datagram.header.nomination,
            route: datagram.header.route,
            guest,
            until,
            hello: context,
            context,
            cookie: datagram.header.cookie,
            step: Step::Confirm,
            last_guest,
            guest_sends: 0,
            creator_sends: [0; 4],
            tunnel: None,
            resume: true,
        })
    }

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
            resume: false,
        }
    }

    /// DESIGN-paths §4a: a held seat's resume through a volunteer. No handshake runs: the proof is the seat's
    /// whole request and the creator answers it with the route grant, so the visit starts where a join's
    /// Confirm ends. Its proof copies count against the same send limit as a handshake step.
    pub(super) fn resumed(datagram: &Datagram<'_>, guest: SocketAddrV4, until: u64) -> Self {
        let context = Context::fresh(0, [0; 16]);
        Self {
            nomination: datagram.header.nomination,
            route: datagram.header.route,
            guest,
            until,
            hello: context,
            context,
            cookie: datagram.header.cookie,
            step: Step::Confirm,
            last_guest: [0; PACKET_LEN],
            guest_sends: 0,
            creator_sends: [0; 4],
            tunnel: None,
            // The volunteer's own flow (its route grant installs the tunnel); the member's §12 steps do not apply.
            resume: false,
        }
    }

    /// One more copy of a resume proof, within the step's send limit.
    pub(super) fn take_resume_send(&mut self) -> bool {
        if self.guest_sends >= MAX_STEP_SENDS {
            return false;
        }
        self.guest_sends += 1;
        true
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
        if self.resume {
            // The same proof again (its grant was lost): carried again, within the step's sends.
            return (datagram.header.kind == Kind::ReturnedResume
                && self.cookie == datagram.header.cookie
                && packet == &self.last_guest[..packet.len()]
                && self.guest_sends < MAX_STEP_SENDS)
                .then_some((Step::Confirm, self.context));
        }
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
        if self.resume || super::admission_wire::is_resume_grant(packet) {
            // A resume visit's one creator step is its sealed grant, and only a resume visit takes one.
            let index = 2;
            return (self.resume && super::admission_wire::is_resume_grant(packet)
                && self.creator_sends[index] < self.guest_sends)
                .then_some(index);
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
        if self.resume {
            self.guest_sends += 1;
            return;
        }
        if step != self.step {
            self.context = context;
            self.last_guest.copy_from_slice(packet);
            self.step = step;
            self.guest_sends = 0;
        }
        self.guest_sends += 1;
    }
}

/// Ruling 1366: the joins one helper carries at once, each only if it fits in the helper's
/// budget (the caller's `claim`). Each visit keeps its own cookie, route, sequence and tunnel; one visit's
/// datagrams never reach the other (matched by nomination, route and guest).
pub(super) const VISITS: usize = 4;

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
    visits: [Option<Box<Visit>>; VISITS],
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
            visits: Default::default(),
        }))
    }

    pub(super) fn revoke(&mut self) {
        self.owner = Weak::new();
        self.cookie.key.zeroize();
        self.publication = None;
        self.visits = Default::default();
    }

    /// The visit this datagram belongs to: its own nomination, route and guest.
    fn visit_for(&self, header: Header, guest: SocketAddrV4) -> Option<usize> {
        self.visits
            .iter()
            .position(|visit| visit.as_ref().is_some_and(|visit| visit.matches(header, guest)))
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
        for slot in &mut self.visits {
            if slot
                .as_ref()
                .is_some_and(|visit| visit.tunnel.is_none() && now >= visit.until)
            {
                *slot = None;
            }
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
            // A resume-only nomination (Keep) is published nowhere.
            self.publication.filter(|entry| entry.nomination.op != NominationOp::Keep).map(|entry| Nomination {
                remaining_ms: (entry.until - now) as u32,
                ..entry.nomination
            }),
            None,
        ]
    }

    pub(super) fn occupied(&self) -> bool {
        self.joins_held() != 0
    }

    /// Joins this helper holds now, begun or tunneled (each is counted at its peak in `fits`).
    pub(super) fn joins_held(&self) -> usize {
        if self.owner.strong_count() == 0 {
            return 0;
        }
        self.visits.iter().flatten().count()
    }

    /// The first held tunnel's route (nomination, route, attach id), if any visit has its tunnel.
    pub(super) fn active_route(&mut self, now: u64) -> Option<(u64, [u8; 16], [u8; 16])> {
        self.live(now);
        self.visits.iter().flatten().find_map(|visit| {
            let (attach, _) = visit.tunnel.as_ref()?;
            Some((visit.nomination, visit.route, *attach))
        })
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
        // Only the visit with this exact nomination and route; no other visit is touched.
        let Some(slot) = self.visits.iter_mut().find(|slot| {
            slot.as_ref()
                .is_some_and(|visit| visit.nomination == notice.nomination && visit.route == notice.route)
        }) else {
            return false;
        };
        let Some(grant) = notice.grant else {
            *slot = None;
            return true;
        };
        let visit = slot.as_mut().expect("matched visit");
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
                // The creator's flight goes to the one visit with its nomination and route.
                let Some(visit) = self.visits.iter_mut().flatten().find(|visit| {
                    (flight.nomination, flight.route) == (visit.nomination, visit.route)
                }) else {
                    return false;
                };
                if now >= visit.until {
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
                // A held visit's own datagram never asks for a place; only a new, proven join does (`begin`).
                let index = match self.visit_for(datagram.header, source) {
                    Some(index) => index,
                    None if datagram.header.kind == Kind::ReturnedHello => {
                        match self.begin(now, source, &datagram, claim) {
                            Some(index) => index,
                            None => return false,
                        }
                    }
                    None => return false,
                };
                self.guest_flight(index, now, source, datagram, control, send_control)
            }
            // §12 through a member: the ask gets the same stateless cookie as a Hello; the proof
            // after it is checked like a ReturnedHello and carried as a flight.
            Kind::ReturnedResume if datagram.header.nomination == 0 => {
                claim() && self.reply_resume_cookie(now, source, datagram, send_udp)
            }
            Kind::ReturnedResume => {
                let index = match self.visit_for(datagram.header, source) {
                    Some(index) => index,
                    None => match self.begin_resume(now, source, &datagram, claim) {
                        Some(index) => index,
                        None => return false,
                    },
                };
                self.guest_flight(index, now, source, datagram, control, send_control)
            }
            _ => false,
        }
    }

    /// §12: the cookie for a held seat's ask, as `reply_cookie` gives a Hello's: no state, a free
    /// place, not a tuple or route this helper holds, and the Hello pacing.
    fn reply_resume_cookie(
        &mut self,
        now: u64,
        source: SocketAddrV4,
        datagram: Datagram<'_>,
        send_udp: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> bool {
        let Some(publication) = self.publication.filter(|publication| now < publication.until) else {
            return false;
        };
        if self.visits.iter().all(Option::is_some)
            || self.visits.iter().flatten().any(|visit| visit.guest == source || visit.route == datagram.header.route)
            || self.hello_credit < HELLO_INTERVAL_MS
        {
            return false;
        }
        self.hello_credit -= HELLO_INTERVAL_MS;
        let header = Header {
            kind: Kind::Cookie,
            nomination: publication.nomination.serial,
            cookie: now.to_be_bytes(),
            ..datagram.header
        };
        let tail = self.cookie.tag(source, header, &[]);
        let mut response = [0; EDRA_HEADER_BYTES + EDRA_TAIL_BYTES];
        let Some(len) = encode_datagram(header, &[], &tail, &mut response) else {
            return false;
        };
        send_udp(source, &response[..len])
    }

    /// §12: a new visit for a held seat's proof whose returned cookie is this helper's (bound to the
    /// tuple, route and nomination, not to the proof), if the caller's `claim` says it fits. The same
    /// trial allowance and cookie spending as a join's `begin`.
    fn begin_resume(
        &mut self,
        now: u64,
        source: SocketAddrV4,
        datagram: &Datagram<'_>,
        claim: impl FnOnce() -> bool,
    ) -> Option<usize> {
        let header = datagram.header;
        let publication = self.publication.filter(|publication| publication.nomination.serial == header.nomination)?;
        let slot = self.visits.iter().position(Option::is_none)?;
        if self.visits.iter().flatten().any(|visit| visit.guest == source || visit.route == header.route) {
            return None;
        }
        let since = u64::from_be_bytes(header.cookie);
        if now.checked_sub(since)? >= CONFIRM_MS
            || !bool::from(self.cookie.tag(source, header, &[]).ct_eq(datagram.tail))
        {
            return None;
        }
        let until = since.saturating_add(JOIN_WINDOW_MS).min(publication.until);
        if now >= until || self.spent_through.is_some_and(|spent| since <= spent) || !claim() {
            return None;
        }
        self.allowance.reopen(now);
        if !self.allowance.reserve_trial(*source.ip(), now) {
            return None;
        }
        self.spent_through = Some(now);
        self.visits[slot] = Some(Box::new(Visit::resume(datagram, source, until, publication.nomination.epoch)?));
        Some(slot)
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
            // A resume-only nomination (Keep) gives a Hello no cookie: no join through it.
            .filter(|publication| publication.nomination.op == NominationOp::Publish)
            .filter(|publication| publication.nomination.epoch == frame.context.epoch)
        else {
            return false;
        };
        // No cookie without a free place, and none for a join this helper already holds.
        if self.visits.iter().all(Option::is_some)
            || self.visits.iter().flatten().any(|visit| visit.guest == source || visit.route == datagram.header.route)
            || frame.context.guest_offer & super::wire::MEMBER_ADMISSION == 0
        {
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

    /// A new visit for a proven returned cookie, in a free slot, if the caller's `claim` says it fits.
    fn begin(
        &mut self,
        now: u64,
        source: SocketAddrV4,
        datagram: &Datagram<'_>,
        claim: impl FnOnce() -> bool,
    ) -> Option<usize> {
        let header = datagram.header;
        let frame = Frame::parse(datagram.body)?;
        let publication = self.publication.filter(|publication| {
            publication.nomination.op == NominationOp::Publish
                && publication.nomination.serial == header.nomination
                && publication.nomination.epoch == frame.context.epoch
        })?;
        let slot = self.visits.iter().position(Option::is_none)?;
        // One visit per guest and per route: a new visit never shares a held visit's tuple or route.
        if self
            .visits
            .iter()
            .flatten()
            .any(|visit| visit.guest == source || visit.route == header.route)
        {
            return None;
        }
        let since = self.cookie.returned(now, source, datagram)?;
        let until = since.saturating_add(JOIN_WINDOW_MS).min(publication.until);
        if now >= until || self.spent_through.is_some_and(|spent| since <= spent) || !claim() {
            return None;
        }
        self.allowance.reopen(now);
        if !self.allowance.reserve_trial(*source.ip(), now) {
            return None;
        }
        // Retire every token issued before this visit began, including later cookies for this same route;
        // a further join needs a cookie issued after it.
        self.spent_through = Some(now);
        self.visits[slot] = Some(Box::new(Visit::new(datagram, source, until, frame.context)));
        Some(slot)
    }

    fn guest_flight(
        &mut self,
        index: usize,
        now: u64,
        source: SocketAddrV4,
        datagram: Datagram<'_>,
        control: &mut MemberControl,
        send_control: impl FnOnce(&[u8]) -> bool,
    ) -> bool {
        let Some(visit) = self.visits[index].as_mut() else {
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
        if datagram.header.kind == Kind::ReturnedResume
            && !bool::from(self.cookie.tag(source, datagram.header, &[]).ct_eq(datagram.tail))
        {
            return false;
        }
        let Some((step, context)) = visit.guest_step(&datagram) else {
            return false;
        };
        let changed = step != visit.step;
        // A flight carries the observed tuple only with a join's confirm; a resume's proof goes without.
        let observed = (changed && step == Step::Confirm && !visit.resume).then_some(source);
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
                self.visits[index] = None;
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
        // The tunnel of the visit this datagram names (its nomination and route), from its guest or the creator.
        let header = Datagram::decode(input)?.header;
        let creator = self.creator;
        let (_, tunnel) = self
            .visits
            .iter_mut()
            .flatten()
            .find(|visit| {
                visit.nomination == header.nomination
                    && visit.route == header.route
                    && (source == visit.guest || source == creator)
            })?
            .tunnel
            .as_mut()?;
        tunnel.forward_with(now, (source, input), output, allowances, send_udp)
    }

    /// Each held tunnel's own stream bytes in the current window (forwarded, asked for).
    pub(super) fn tunnel_demands(&self, now: u64) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.visits
            .iter()
            .flatten()
            .filter_map(move |visit| visit.tunnel.as_ref().map(|(_, tunnel)| tunnel.stream_demand(now)))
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
        self.visits[0] = Some(Box::new(Visit {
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
            resume: false,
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
            resume: false,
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
