//! Byte layouts for admission carried by an admitted room member.
//!
//! Parsing establishes framing only. The caller binds each message to its
//! authenticated control, current nomination and observed return path.

use std::net::{Ipv4Addr, SocketAddrV4};

use zeroize::Zeroizing;

use super::control::GRANT_BYTES;
use super::driver::{DISPLAY_MS, GRACE_MS};
use super::volunteer_decision;
use super::wire::{Frame, Message, Packet, PACKET_LEN};

pub(super) const NOMINATION_KIND: u8 = 22;
pub(super) const FLIGHT_KIND: u8 = 23;
pub(super) const ROUTE_KIND: u8 = 24;
pub(super) const NOMINATION_BYTES: usize = 52;
pub(super) const ROUTE_BYTES: usize = 108;
pub(super) const FLIGHT_BODY_MAX: usize = FLIGHT_PREFIX + PACKET_LEN;
pub(super) const EDRA_MAGIC: &[u8; 5] = b"EDRA\x01";
pub(super) const EDRA_HEADER_BYTES: usize = 48;
pub(super) const EDRA_TAIL_BYTES: usize = 16;
pub(super) const EDRA_BYTES_MAX: usize = EDRA_HEADER_BYTES + 56 + 1_024 + EDRA_TAIL_BYTES;

const FLAGS: u8 = 0;
const FLIGHT_PREFIX: usize = 28;
const CONFIRM_PREFIX: usize = 103;
const CONFIRM_OBSERVED_LEN: usize = CONFIRM_PREFIX + 6;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum NominationOp {
    Publish = 1,
    Revoke = 2,
    /// §12 full room (as the volunteers' Keep): the member keeps carrying only held seats' resumes, never a
    /// join. Not published anywhere (no discovery id); the same lifetime as a publication.
    Keep = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Nomination {
    pub op: NominationOp,
    pub term: u64,
    pub serial: u64,
    pub epoch: u64,
    pub remaining_ms: u32,
    pub discovery: [u8; 20],
}

impl Nomination {
    pub(super) fn encode(self) -> Option<[u8; NOMINATION_BYTES]> {
        if !self.valid() {
            return None;
        }
        let mut body = [0; NOMINATION_BYTES];
        body[0] = self.op as u8;
        body[4..12].copy_from_slice(&self.term.to_be_bytes());
        body[12..20].copy_from_slice(&self.serial.to_be_bytes());
        body[20..28].copy_from_slice(&self.epoch.to_be_bytes());
        body[28..32].copy_from_slice(&self.remaining_ms.to_be_bytes());
        body[32..].copy_from_slice(&self.discovery);
        Some(body)
    }

    pub(super) fn decode(body: &[u8]) -> Option<Self> {
        let body: &[u8; NOMINATION_BYTES] = body.try_into().ok()?;
        if body[1] != FLAGS || body[2..4] != [0; 2] {
            return None;
        }
        let value = Self {
            op: match body[0] {
                1 => NominationOp::Publish,
                2 => NominationOp::Revoke,
                3 => NominationOp::Keep,
                _ => return None,
            },
            term: u64::from_be_bytes(body[4..12].try_into().ok()?),
            serial: u64::from_be_bytes(body[12..20].try_into().ok()?),
            epoch: u64::from_be_bytes(body[20..28].try_into().ok()?),
            remaining_ms: u32::from_be_bytes(body[28..32].try_into().ok()?),
            discovery: body[32..].try_into().ok()?,
        };
        value.valid().then_some(value)
    }

    fn valid(self) -> bool {
        self.term != 0 && self.serial != 0 && match self.op {
            NominationOp::Publish => (1..=DISPLAY_MS + GRACE_MS).contains(&u64::from(self.remaining_ms))
                && self.discovery != [0; 20],
            NominationOp::Revoke => self.remaining_ms == 0 && self.discovery == [0; 20],
            // Ruling 1407: a volunteer's Keep names the seat's want id; a member carrier's carries none.
            NominationOp::Keep => (1..=DISPLAY_MS + GRACE_MS).contains(&u64::from(self.remaining_ms)),
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum FlightDirection {
    GuestToCreator,
    CreatorToGuest,
}

// Link the admission role table to the existing canonical EDP3 parser. EDMC
// authentication stays with the guest receiving the transcript decision.
pub(super) fn decision_permitted(bytes: &[u8]) -> bool {
    bytes.len() == GRANT_BYTES && bytes.starts_with(b"EDMC\x06") && matches!(bytes[5], 1 | 2)
}

/// §12: the creator's sealed grant for a resumed seat (`seat_path::write_resume_grant`): its magic and
/// the one payload it carries today, the lane's term.
pub(super) fn is_resume_grant(bytes: &[u8]) -> bool {
    use super::seat_path::{GRANT_HEADER, MAGIC_GRANT, TAG};
    bytes.len() == GRANT_HEADER + RESUME_GRANT_PAYLOAD + TAG && bytes[..4] == MAGIC_GRANT
}

/// The grant's payload: the lane's coordinator term.
pub(super) const RESUME_GRANT_PAYLOAD: usize = 8;

pub(super) fn flight_permitted(bytes: &[u8], direction: FlightDirection) -> bool {
    (direction == FlightDirection::CreatorToGuest && (decision_permitted(bytes) || is_resume_grant(bytes)))
        || (direction == FlightDirection::GuestToCreator && is_resume_proof(bytes))
        || handshake_permitted(bytes, direction)
}

pub(super) fn volunteer_flight_permitted(bytes: &[u8], direction: FlightDirection) -> bool {
    (direction == FlightDirection::CreatorToGuest && volunteer_decision::is_wrapped(bytes))
        || (direction == FlightDirection::GuestToCreator && is_resume_proof(bytes))
        || handshake_permitted(bytes, direction)
}

/// DESIGN-paths §4a: a held seat's resume proof (`seat_path::write_resume`), which the volunteer carries as is.
pub(super) fn is_resume_proof(bytes: &[u8]) -> bool {
    bytes.len() == super::seat_path::RESUME_LEN && bytes[..4] == super::seat_path::MAGIC_RESUME
}

fn handshake_permitted(bytes: &[u8], direction: FlightDirection) -> bool {
    let Some(frame) = Frame::parse(bytes) else { return false };
    match direction {
        FlightDirection::GuestToCreator => {
            matches!(frame.kind, Message::Hello | Message::GuestShare | Message::GuestConfirm)
        }
        FlightDirection::CreatorToGuest => {
            matches!(frame.kind, Message::Challenge | Message::HostShare | Message::HostConfirm)
        }
    }
}

pub(super) struct Flight {
    pub nomination: u64,
    pub route: [u8; 16],
    pub observed: Option<SocketAddrV4>,
    inner: Packet,
    len: usize,
}

impl Flight {
    pub(super) fn encode(
        nomination: u64,
        route: [u8; 16],
        direction: FlightDirection,
        inner: &[u8],
        observed: Option<SocketAddrV4>,
        out: &mut [u8],
    ) -> Option<usize> {
        Self::encode_scoped(nomination, route, direction, inner, observed, out, flight_permitted)
    }

    pub(super) fn encode_volunteer(
        nomination: u64,
        route: [u8; 16],
        direction: FlightDirection,
        inner: &[u8],
        observed: Option<SocketAddrV4>,
        out: &mut [u8],
    ) -> Option<usize> {
        Self::encode_scoped(nomination, route, direction, inner, observed, out, volunteer_flight_permitted)
    }

    fn encode_scoped(
        nomination: u64,
        route: [u8; 16],
        direction: FlightDirection,
        inner: &[u8],
        observed: Option<SocketAddrV4>,
        out: &mut [u8],
        permitted: fn(&[u8], FlightDirection) -> bool,
    ) -> Option<usize> {
        if nomination == 0 || route == [0; 16] || !permitted(inner, direction) {
            return None;
        }
        let len = if let Some(endpoint) = observed {
            if direction != FlightDirection::GuestToCreator || endpoint.port() == 0
                || !Frame::parse(inner).is_some_and(|frame| frame.kind == Message::GuestConfirm)
            {
                return None;
            }
            CONFIRM_OBSERVED_LEN
        } else {
            inner.len()
        };
        let body = out.get_mut(..FLIGHT_PREFIX + len)?;
        body[0] = if observed.is_some() { 2 } else { 1 };
        body[1] = 0;
        body[2..4].copy_from_slice(&(len as u16).to_be_bytes());
        body[4..12].copy_from_slice(&nomination.to_be_bytes());
        body[12..FLIGHT_PREFIX].copy_from_slice(&route);
        let payload = &mut body[FLIGHT_PREFIX..];
        if let Some(endpoint) = observed {
            payload[..CONFIRM_PREFIX].copy_from_slice(&inner[..CONFIRM_PREFIX]);
            payload[CONFIRM_PREFIX..CONFIRM_PREFIX + 4].copy_from_slice(&endpoint.ip().octets());
            payload[CONFIRM_PREFIX + 4..].copy_from_slice(&endpoint.port().to_be_bytes());
        } else {
            payload.copy_from_slice(inner);
        }
        Some(body.len())
    }

    pub(super) fn decode(body: &[u8], direction: FlightDirection) -> Option<Self> {
        Self::decode_scoped(body, direction, flight_permitted)
    }

    pub(super) fn decode_volunteer(body: &[u8], direction: FlightDirection) -> Option<Self> {
        Self::decode_scoped(body, direction, volunteer_flight_permitted)
    }

    fn decode_scoped(
        body: &[u8],
        direction: FlightDirection,
        permitted: fn(&[u8], FlightDirection) -> bool,
    ) -> Option<Self> {
        let prefix = body.get(..FLIGHT_PREFIX)?;
        let declared = u16::from_be_bytes(prefix[2..4].try_into().ok()?) as usize;
        let payload = &body[FLIGHT_PREFIX..];
        if prefix[1] != 0 || payload.len() != declared || declared > PACKET_LEN {
            return None;
        }
        let nomination = u64::from_be_bytes(prefix[4..12].try_into().ok()?);
        let route = prefix[12..].try_into().ok()?;
        if nomination == 0 || route == [0; 16] {
            return None;
        }
        let mut inner = [0; PACKET_LEN];
        let (len, observed) = match prefix[0] {
            1 => {
                inner[..declared].copy_from_slice(payload);
                (declared, None)
            }
            2 if direction == FlightDirection::GuestToCreator && declared == CONFIRM_OBSERVED_LEN => {
                inner[..CONFIRM_PREFIX].copy_from_slice(&payload[..CONFIRM_PREFIX]);
                let ip: [u8; 4] = payload[CONFIRM_PREFIX..CONFIRM_PREFIX + 4].try_into().ok()?;
                let port = u16::from_be_bytes(payload[CONFIRM_PREFIX + 4..].try_into().ok()?);
                if port == 0 || !Frame::parse(&inner).is_some_and(|frame| frame.kind == Message::GuestConfirm) {
                    return None;
                }
                (PACKET_LEN, Some(SocketAddrV4::new(Ipv4Addr::from(ip), port)))
            }
            _ => return None,
        };
        permitted(&inner[..len], direction).then_some(Self { nomination, route, observed, inner, len })
    }

    pub(super) fn inner(&self) -> &[u8] {
        &self.inner[..self.len]
    }
}

pub(super) struct RouteGrant {
    pub attach: [u8; 16],
    pub guest_key: Zeroizing<[u8; 32]>,
    pub creator_key: Zeroizing<[u8; 32]>,
}

pub(super) struct RouteNotice {
    pub nomination: u64,
    pub route: [u8; 16],
    pub grant: Option<RouteGrant>,
}

impl RouteNotice {
    pub(super) fn encode(&self) -> Option<Zeroizing<[u8; ROUTE_BYTES]>> {
        if !self.valid() {
            return None;
        }
        let mut body = Zeroizing::new([0; ROUTE_BYTES]);
        body[0] = if self.grant.is_some() { 1 } else { 2 };
        body[4..12].copy_from_slice(&self.nomination.to_be_bytes());
        body[12..28].copy_from_slice(&self.route);
        if let Some(grant) = &self.grant {
            body[28..44].copy_from_slice(&grant.attach);
            body[44..76].copy_from_slice(&grant.guest_key[..]);
            body[76..108].copy_from_slice(&grant.creator_key[..]);
        }
        Some(body)
    }

    pub(super) fn decode(body: &[u8]) -> Option<Self> {
        let body: &[u8; ROUTE_BYTES] = body.try_into().ok()?;
        if body[1..4] != [0; 3] {
            return None;
        }
        let grant = match body[0] {
            1 => Some(RouteGrant {
                attach: body[28..44].try_into().ok()?,
                guest_key: Zeroizing::new(body[44..76].try_into().ok()?),
                creator_key: Zeroizing::new(body[76..108].try_into().ok()?),
            }),
            2 if body[28..] == [0; 80] => None,
            _ => return None,
        };
        let value = Self {
            nomination: u64::from_be_bytes(body[4..12].try_into().ok()?),
            route: body[12..28].try_into().ok()?,
            grant,
        };
        value.valid().then_some(value)
    }

    fn valid(&self) -> bool {
        self.nomination != 0 && self.route != [0; 16] && self.grant.as_ref().is_none_or(|grant| {
            grant.attach != [0; 16] && *grant.guest_key != [0; 32] && *grant.creator_key != [0; 32]
                && *grant.guest_key != *grant.creator_key
        })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub(super) enum Kind {
    Hello = 1,
    Cookie,
    ReturnedHello,
    Flight,
    Sealed,
    Selector,
    /// DESIGN-paths §4a: a held seat returns a volunteer's cookie with its resume proof instead of a Hello.
    ReturnedResume,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Header {
    pub kind: Kind,
    pub route: [u8; 16],
    pub sequence: u64,
    pub nomination: u64,
    pub cookie: [u8; 8],
}

impl Header {
    pub(super) fn encode(self) -> Option<[u8; EDRA_HEADER_BYTES]> {
        if !self.valid() {
            return None;
        }
        let mut header = [0; EDRA_HEADER_BYTES];
        header[..5].copy_from_slice(EDRA_MAGIC);
        header[5] = self.kind as u8;
        header[8..24].copy_from_slice(&self.route);
        header[24..32].copy_from_slice(&self.sequence.to_be_bytes());
        header[32..40].copy_from_slice(&self.nomination.to_be_bytes());
        header[40..48].copy_from_slice(&self.cookie);
        Some(header)
    }

    fn decode(header: &[u8]) -> Option<Self> {
        let header: &[u8; EDRA_HEADER_BYTES] = header.try_into().ok()?;
        if &header[..5] != EDRA_MAGIC || header[6..8] != [0; 2] {
            return None;
        }
        let value = Self {
            kind: match header[5] {
                1 => Kind::Hello,
                2 => Kind::Cookie,
                3 => Kind::ReturnedHello,
                4 => Kind::Flight,
                5 => Kind::Sealed,
                6 => Kind::Selector,
                7 => Kind::ReturnedResume,
                _ => return None,
            },
            route: header[8..24].try_into().ok()?,
            sequence: u64::from_be_bytes(header[24..32].try_into().ok()?),
            nomination: u64::from_be_bytes(header[32..40].try_into().ok()?),
            cookie: header[40..].try_into().ok()?,
        };
        value.valid().then_some(value)
    }

    fn valid(self) -> bool {
        // §12 through a member: a held seat's first kind 7 asks for the member's cookie like a Hello
        // (no nomination, no cookie, no body); the returned one carries both and the proof.
        let resume_ask = self.kind == Kind::ReturnedResume && self.nomination == 0 && self.cookie == [0; 8];
        // Ruling 1385: a volunteer without the room's ticket answers a Selector with a cookie under no nomination; the
        // Selector that returns it carries that cookie.
        let no_ticket_cookie = self.kind == Kind::Cookie && self.nomination == 0;
        self.route != [0; 16]
            && (resume_ask || no_ticket_cookie || (self.nomination == 0) == matches!(self.kind, Kind::Hello | Kind::Selector))
            && (self.sequence != 0) == (self.kind == Kind::Sealed)
            && (matches!(self.kind, Kind::Cookie | Kind::ReturnedHello | Kind::ReturnedResume | Kind::Selector)
                || self.cookie == [0; 8])
    }
}

pub(super) struct Datagram<'a> {
    pub header: Header,
    pub body: &'a [u8],
    pub tail: &'a [u8; EDRA_TAIL_BYTES],
}

impl<'a> Datagram<'a> {
    pub(super) fn decode(packet: &'a [u8]) -> Option<Self> {
        Self::decode_scoped(packet, false, flight_permitted)
    }

    pub(super) fn decode_volunteer(packet: &'a [u8]) -> Option<Self> {
        Self::decode_scoped(packet, true, volunteer_flight_permitted)
    }

    fn decode_scoped(
        packet: &'a [u8],
        outside: bool,
        permitted: fn(&[u8], FlightDirection) -> bool,
    ) -> Option<Self> {
        if !(EDRA_HEADER_BYTES + EDRA_TAIL_BYTES..=EDRA_BYTES_MAX).contains(&packet.len()) {
            return None;
        }
        let header = Header::decode(&packet[..EDRA_HEADER_BYTES])?;
        let (body, tail) = packet[EDRA_HEADER_BYTES..].split_last_chunk::<EDRA_TAIL_BYTES>()?;
        let valid = match header.kind {
            Kind::Hello if outside => false,
            Kind::Hello | Kind::ReturnedHello => {
                Frame::parse(body).is_some_and(|frame| frame.kind == Message::Hello)
                    && (header.kind == Kind::ReturnedHello || *tail == [0; EDRA_TAIL_BYTES])
            }
            Kind::Cookie => body.is_empty(),
            Kind::Flight => *tail == [0; EDRA_TAIL_BYTES]
                && (permitted(body, FlightDirection::GuestToCreator)
                    || permitted(body, FlightDirection::CreatorToGuest)),
            Kind::Sealed => !body.is_empty(),
            Kind::Selector => {
                // Ruling 1407: the id asked for, then the creator's endpoint.
                outside && body.len() == 26 && body[..20] != [0; 20]
                    && (*tail == [0; EDRA_TAIL_BYTES]) == (header.cookie == [0; 8])
            }
            // A volunteer's comes after its Selector's cookie, always with the proof. A member's is first
            // the empty ask (Hello-style, member carriers only), then the proof after the cookie.
            Kind::ReturnedResume if header.nomination == 0 => !outside && body.is_empty() && *tail == [0; EDRA_TAIL_BYTES],
            Kind::ReturnedResume => is_resume_proof(body),
        };
        valid.then_some(Self { header, body, tail })
    }
}

/// A helper's Cookie repeats the 16-byte number this visit made up for itself: whoever sent it got a datagram of this
/// visit. One of another visit, or an older one, has another number.
pub(super) struct ReturnedRoute(());

impl super::traversal::Evidence for ReturnedRoute {
    const MOVES: Option<u8> = Some(1);
    fn any_address(&self) -> bool { false }
}

impl ReturnedRoute {
    pub(super) fn check(
        frame: &Datagram<'_>, route: &[u8; 16], source: std::net::SocketAddrV4,
    ) -> Option<super::traversal::Proven<Self>> {
        (frame.header.kind == Kind::Cookie && frame.header.route == *route)
            .then(|| super::traversal::Proven::new(Self(()), source))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure::wire::Context;

    #[test]
    fn nomination_has_one_publish_and_one_revoke_encoding() {
        let nomination = Nomination {
            op: NominationOp::Publish,
            term: 23,
            serial: 45,
            epoch: 65,
            remaining_ms: 123,
            discovery: [0xaa; 20],
        };
        let mut wire = nomination.encode().unwrap();
        assert_eq!(&wire[..32], &[
            1, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 23,
            0, 0, 0, 0, 0, 0, 0, 45,
            0, 0, 0, 0, 0, 0, 0, 65,
            0, 0, 0, 123,
        ]);
        assert_eq!(Nomination::decode(&wire), Some(nomination));
        assert!(Nomination::decode(&wire[..51]).is_none());
        wire[1] = 1;
        assert!(Nomination::decode(&wire).is_none());
        let revoke = Nomination { op: NominationOp::Revoke, remaining_ms: 0, discovery: [0; 20], ..nomination };
        let mut wire = revoke.encode().unwrap();
        assert_eq!(Nomination::decode(&wire), Some(revoke));
        wire[32] = 1;
        assert!(Nomination::decode(&wire).is_none());
    }

    #[test]
    fn compact_confirm_keeps_exact_confirmation_and_rejects_wrong_role() {
        let confirmation = Context::fresh(25, [6; 16]).packet(Message::GuestConfirm, &[0x21; 32]);
        let observed = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 10), 0x1234);
        let mut body = [0; FLIGHT_BODY_MAX];
        let direction = FlightDirection::GuestToCreator;
        let size = Flight::encode(0xab, [0xbb; 16], direction, &confirmation, Some(observed), &mut body).unwrap();
        assert_eq!(size, 137);
        assert_eq!(&body[..4], &[2, 0, 0, 109]);
        assert_eq!(&body[131..size], &[192, 0, 2, 10, 0x12, 0x34]);
        let decoded = Flight::decode(&body[..size], direction).unwrap();
        assert_eq!(decoded.nomination, 0xab);
        assert_eq!(decoded.route, [0xbb; 16]);
        assert_eq!(decoded.observed, Some(observed));
        assert_eq!(decoded.inner(), &confirmation);
        assert!(Flight::decode(&body[..size], FlightDirection::CreatorToGuest).is_none());
        assert!(Flight::decode(&body[..size - 1], direction).is_none());
        assert!(Flight::decode(&body[..size + 1], direction).is_none());
        body[FLIGHT_PREFIX + 5] = Message::HostConfirm as u8;
        assert!(Flight::decode(&body[..size], direction).is_none());

        let size = Flight::encode(0xab, [0xbb; 16], direction, &confirmation, None, &mut body).unwrap();
        assert_eq!(size, FLIGHT_BODY_MAX);
        let retransmit = Flight::decode(&body[..size], direction).unwrap();
        assert_eq!(retransmit.inner(), &confirmation);
        assert!(retransmit.observed.is_none());
    }

    #[test]
    fn grant_or_close_keep_one_scope_and_erase_unused_bytes() {
        let grant = RouteNotice {
            nomination: 4,
            route: [9; 16],
            grant: Some(RouteGrant {
                attach: [10; 16],
                guest_key: Zeroizing::new([11; 32]),
                creator_key: Zeroizing::new([12; 32]),
            }),
        };
        let mut wire = grant.encode().unwrap();
        assert_eq!(&wire[..4], &[1, 0, 0, 0]);
        assert_eq!(&wire[28..44], &[10; 16]);
        assert_eq!(&wire[44..76], &[11; 32]);
        assert_eq!(&wire[76..], &[12; 32]);
        let decoded = RouteNotice::decode(&wire[..]).unwrap();
        assert_eq!(decoded.nomination, 4);
        assert_eq!(decoded.route, [9; 16]);
        assert_eq!(*decoded.grant.unwrap().creator_key, [12; 32]);
        wire[0] = 2;
        assert!(RouteNotice::decode(&wire[..]).is_none());
        let close = RouteNotice { grant: None, ..grant };
        let wire = close.encode().unwrap();
        assert!(RouteNotice::decode(&wire[..]).unwrap().grant.is_none());
    }

    #[test]
    fn datagram_bounds_and_reserved_fields_are_checked_before_dispatch() {
        let first = Header {
            kind: Kind::Hello,
            route: [2; 16],
            sequence: 0,
            nomination: 0,
            cookie: [0; 8],
        };
        let hello = Context::fresh(25, [8; 16]).packet(Message::Hello, &[8; 16]);
        let mut packet = [0; EDRA_BYTES_MAX + 1];
        packet[..EDRA_HEADER_BYTES].copy_from_slice(&first.encode().unwrap());
        packet[EDRA_HEADER_BYTES..EDRA_HEADER_BYTES + PACKET_LEN].copy_from_slice(&hello);
        let len = EDRA_HEADER_BYTES + PACKET_LEN + EDRA_TAIL_BYTES;
        let decoded = Datagram::decode(&packet[..len]).unwrap();
        assert_eq!(decoded.header, first);
        assert_eq!(decoded.body, &hello);
        assert_eq!(*decoded.tail, [0; EDRA_TAIL_BYTES]);
        packet[6] = 1;
        assert!(Datagram::decode(&packet[..len]).is_none());
        packet[6] = 0;
        packet[len - 1] = 1;
        assert!(Datagram::decode(&packet[..len]).is_none());

        let transport = Header { kind: Kind::Sealed, sequence: 10, nomination: 8, ..first };
        packet[..EDRA_HEADER_BYTES].copy_from_slice(&transport.encode().unwrap());
        assert!(Datagram::decode(&packet[..EDRA_BYTES_MAX]).is_some());
        assert!(Datagram::decode(&packet).is_none());
        assert!(Header { sequence: 0, ..transport }.encode().is_none());
    }

    /// DESIGN-paths §4a: kind 7 is a volunteer datagram only, carrying exactly a resume proof after a cookie; a
    /// volunteer flight carries that proof only from the seat to the creator.
    #[test]
    fn a_returned_resume_carries_exactly_a_resume_proof_to_the_creator() {
        let mut proof = [0x44; crate::secure::seat_path::RESUME_LEN];
        proof[..4].copy_from_slice(&crate::secure::seat_path::MAGIC_RESUME);
        let header = Header { kind: Kind::ReturnedResume, route: [7; 16], sequence: 0, nomination: 9, cookie: [3; 8] };
        let mut wire = Vec::from(header.encode().expect("a returned resume header"));
        wire.extend_from_slice(&proof);
        wire.extend_from_slice(&[5; EDRA_TAIL_BYTES]);
        let datagram = Datagram::decode_volunteer(&wire).expect("a volunteer's returned resume");
        assert_eq!(datagram.header.kind, Kind::ReturnedResume);
        assert_eq!(datagram.body, &proof[..]);
        assert!(Datagram::decode(&wire).is_some(), "a member carrier's too (§12 through a member)");
        let mut short = wire.clone();
        short.remove(EDRA_HEADER_BYTES);
        assert!(Datagram::decode_volunteer(&short).is_none(), "exactly the proof's length");
        let mut other = wire.clone();
        other[EDRA_HEADER_BYTES] ^= 1;
        assert!(Datagram::decode_volunteer(&other).is_none(), "the proof's magic");
        assert!(Header { nomination: 0, ..header }.encode().is_none(), "the proof only after a cookie");
        // A member's ask: no nomination, no cookie, no body; never from outside.
        let ask = Header { nomination: 0, cookie: [0; 8], ..header };
        let mut asking = Vec::from(ask.encode().expect("a member's resume ask"));
        asking.extend_from_slice(&[0; EDRA_TAIL_BYTES]);
        assert!(Datagram::decode(&asking).is_some_and(|datagram| datagram.body.is_empty()));
        assert!(Datagram::decode_volunteer(&asking).is_none(), "a volunteer's lane starts with its Selector");
        let mut with_proof = Vec::from(ask.encode().unwrap());
        with_proof.extend_from_slice(&proof);
        with_proof.extend_from_slice(&[0; EDRA_TAIL_BYTES]);
        assert!(Datagram::decode(&with_proof).is_none(), "the ask carries no proof");

        let mut body = [0; FLIGHT_BODY_MAX];
        let len = Flight::encode_volunteer(9, [7; 16], FlightDirection::GuestToCreator, &proof, None, &mut body)
            .expect("the volunteer carries the proof to the creator");
        let flight = Flight::decode_volunteer(&body[..len], FlightDirection::GuestToCreator).unwrap();
        assert_eq!(flight.inner(), &proof[..]);
        assert!(Flight::encode_volunteer(9, [7; 16], FlightDirection::CreatorToGuest, &proof, None, &mut body).is_none());
        assert!(Flight::encode(9, [7; 16], FlightDirection::GuestToCreator, &proof, None, &mut body).is_some(), "a member carrier's flight too");
        assert!(Flight::encode(9, [7; 16], FlightDirection::CreatorToGuest, &proof, None, &mut body).is_none());
    }
}