//! The last admission path joins through a directory volunteer.
use std::{io, net::SocketAddrV4, sync::Arc};

use crate::Rendezvous;

use super::{
    super::{
        AdmissionEndpoint, Guest,
        admission::CONFIRM_MS,
        admission_carrier::encode_volunteer_datagram,
        admission_tunnel::{Endpoint, EndpointRole, Scope},
        admission_wire::{Datagram, EDRA_HEADER_BYTES, EDRA_TAIL_BYTES, Header, Kind, ReturnedRoute},
        guest::ProbeSend,
        traversal::Leg,
        volunteer_decision::{self, Open, WRAPPED_BYTES},
        wire::{CURRENT, Frame, LOCAL_ENDPOINT_REPORT, MEMBER_ADMISSION, Message, join_group},
    },
    Entropy, EpochSecret, PACKET_LEN,
    admission_guest::Outcome,
    entropy_error,
};

/// Ruling 1407: a Selector carries the id it asks for and the creator's endpoint (IPv4, port).
pub(in crate::secure) const SELECTOR_BODY: usize = 26;

pub(in crate::secure) fn selector_body(id: [u8; 20], creator: Option<SocketAddrV4>) -> [u8; SELECTOR_BODY] {
    let mut body = [0; SELECTOR_BODY];
    body[..20].copy_from_slice(&id);
    if let Some(creator) = creator {
        body[20..24].copy_from_slice(&creator.ip().octets());
        body[24..].copy_from_slice(&creator.port().to_be_bytes());
    }
    body
}

pub(super) struct Visit {
    /// The volunteer, by the address the directory has.
    pub peer: SocketAddrV4,
    leg: Leg<ReturnedRoute>,
    pub epoch: u64,
    readiness: [u8; 20],
    /// Ruling 1407: the Selector's body, the readiness then the creator's endpoint (zero when unknown).
    selector: [u8; SELECTOR_BODY],
    route: [u8; 16],
    cookie: Option<(u64, [u8; 8], [u8; EDRA_TAIL_BYTES])>,
    guest: Guest,
    selected: bool,
    early_decision: Option<[u8; WRAPPED_BYTES]>,
    decision: Open,
    /// Ruling 1405: the volunteer knocked and got its Selector again.
    knocked: bool,
    /// Ruling 1409: a visit to this volunteer already ended while it had no ticket of the creator.
    pub again: bool,
    /// The volunteer spoke from another port during this visit.
    pub moved: bool,
}

impl Visit {
    pub(super) fn new(
        peer: SocketAddrV4,
        keys: &EpochSecret,
        (readiness, creator): ([u8; 20], Option<SocketAddrV4>),
        group: [u8; 8],
        now: u64,
        entropy: &mut impl Entropy,
        offer: u32,
    ) -> io::Result<Self> {
        let guest = Guest::for_attempt(
            peer,
            keys,
            CURRENT,
            now,
            group,
            entropy,
            (offer & !LOCAL_ENDPOINT_REPORT) | MEMBER_ADMISSION,
        )
        .map_err(entropy_error)?;
        Ok(Self {
            peer,
            leg: Leg::new(peer, 1),
            epoch: keys.epoch(),
            readiness,
            selector: selector_body(readiness, creator),
            route: guest.nonce(),
            cookie: None,
            guest,
            selected: false,
            early_decision: None,
            decision: Open::default(),
            knocked: false,
            again: false,
            moved: false,
        })
    }

    /// A cookie came back: this volunteer answers.
    pub(super) fn answered(&self) -> bool {
        self.cookie.is_some()
    }

    pub(super) fn expired(&self, now: u64) -> bool {
        self.guest.expired(now)
    }

    /// R1366 row 6, read only: the volunteer left this visit's first Hello unanswered for the schedule's third step
    /// (a volunteer that already carries a route stays silent, row 9). Ruling 1409: or, asked again, it still has no
    /// ticket (nomination 0).
    pub(super) fn hello_unanswered(&self, now: u64) -> bool {
        self.cookie.is_none_or(|(nomination, _, _)| self.again && nomination == 0) && self.guest.hello_unanswered(now)
    }

    pub(super) fn matches(&self, source: SocketAddrV4, wire: &[u8]) -> bool {
        Datagram::decode_volunteer(wire).is_some_and(|frame| {
            // The first cookie may come from another port; `receive` checks it.
            frame.header.route == self.route && matches!(frame.header.kind, Kind::Cookie | Kind::Flight)
                && (source == self.leg.peer() || frame.header.kind == Kind::Cookie && !self.leg.settled())
        })
    }

    /// An unproven word from another port of this volunteer: the next datagrams go there too.
    pub(super) fn word(&mut self, source: SocketAddrV4) -> bool {
        self.leg.word(source)
    }

    /// Ruling 1405: the volunteer knocked (its router now lets this newcomer in): the Selector once more, at once,
    /// even when the schedule's sends are spent. Once per visit, before any cookie, inside the Hello's window.
    pub(super) fn knocked(&mut self, dht: &mut Rendezvous, now: u64, source: SocketAddrV4) -> bool {
        if source != self.peer || self.cookie.is_some() || self.knocked || self.guest.pending_hello(now).is_none() {
            return false;
        }
        self.knocked = true;
        let header = Header { kind: Kind::Selector, route: self.route, sequence: 0, nomination: 0, cookie: [0; 8] };
        let mut out = [0; EDRA_HEADER_BYTES + PACKET_LEN + EDRA_TAIL_BYTES];
        if let Some(len) = encode_volunteer_datagram(header, &self.selector, &[0; EDRA_TAIL_BYTES], &mut out) {
            let _ = dht.send_raw(source, &out[..len]);
        }
        true
    }

    pub(super) fn send(&mut self, dht: &mut Rendezvous, now: u64) {
        if self.guest.awaiting_confirmation() && !std::mem::replace(&mut self.selected, true) {
            self.guest.select(now);
        }
        let to = self.leg.to();
        let sent = self.guest.transmit(now, |packet| {
            let hello = Frame::parse(packet).is_some_and(|frame| frame.kind == Message::Hello);
            let zero = [0; EDRA_TAIL_BYTES];
            let (kind, nomination, cookie, body, tail) = match (hello, self.cookie.as_ref()) {
                (true, None) => (Kind::Selector, 0, [0; 8], &self.selector[..], &zero),
                // Ruling 1385: a volunteer without this room's ticket gave a cookie (nomination 0). The Selector goes
                // on with it, so the volunteer announces itself; once it holds the ticket it answers with its own.
                (true, Some((0, cookie, tail))) => (Kind::Selector, 0, *cookie, &self.selector[..], tail),
                (true, Some((nomination, cookie, tail))) => {
                    (Kind::ReturnedHello, *nomination, *cookie, &packet[..], tail)
                }
                (false, Some((nomination, _, _))) => {
                    (Kind::Flight, *nomination, [0; 8], &packet[..], &zero)
                }
                (false, None) => return Err(io::ErrorKind::WouldBlock.into()),
            };
            let mut out = [0; EDRA_HEADER_BYTES + PACKET_LEN + EDRA_TAIL_BYTES];
            let len = encode_volunteer_datagram(
                Header {
                    kind,
                    route: self.route,
                    sequence: 0,
                    nomination,
                    cookie,
                },
                body,
                tail,
                &mut out,
            )
            .ok_or(io::ErrorKind::InvalidData)?;
            dht.send_raw(to, &out[..len])
        });
        if matches!(sent, Some(ProbeSend::Sent)) {
            self.leg.sent(now);
        }
    }

    pub(super) fn receive(
        &mut self,
        source: SocketAddrV4,
        wire: &[u8],
        keys: &EpochSecret,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Outcome {
        let Some(frame) = Datagram::decode_volunteer(wire) else {
            return Outcome::Pending;
        };
        if frame.header.route != self.route || self.expired(now) {
            return Outcome::Pending;
        }
        if frame.header.kind == Kind::Cookie {
            if self.cookie.is_none_or(|(nomination, _, _)| nomination == 0)
                && self.guest.waiting_for_challenge()
                && self.guest.sent_any()
                && (self.leg.settled() || self.found(&frame, source, now))
            {
                self.cookie = Some((frame.header.nomination, frame.header.cookie, *frame.tail));
            }
            return Outcome::Pending;
        }
        let Some((nomination, _, _)) = self.cookie else {
            return Outcome::Pending;
        };
        let peer = self.leg.peer();
        if frame.header.kind != Kind::Flight || frame.header.nomination != nomination {
            return Outcome::Pending;
        }
        if volunteer_decision::is_wrapped(frame.body) && self.guest.sent_confirmation() {
            if let Ok(wire) = frame.body.try_into() {
                if self.guest.verified_session_key(now).is_some() {
                    self.open_decision(nomination, wire, now);
                } else if self.early_decision.is_none() {
                    self.early_decision = Some(*wire);
                }
            }
        } else {
            if self
                .guest
                .receive(peer, frame.body, keys, now, entropy)
                .is_err()
            {
                return Outcome::Pending;
            }
            if self.guest.verified_session_key(now).is_some() {
                if let Some(wire) = self.early_decision.take() {
                    self.open_decision(nomination, &wire, now);
                }
            }
        }
        if self.guest.full() {
            return Outcome::Full;
        }
        let Some(mut authenticated) = self.guest.take_admitted() else {
            return Outcome::Pending;
        };
        let Some(grant) = authenticated.grant().copied() else {
            return Outcome::Pending;
        };
        if !authenticated.member_admission() {
            return Outcome::Pending;
        }
        let Some(scope) = Scope::for_volunteer(
            grant.room,
            grant.coordinator_generation,
            nomination,
            self.route,
            join_group(self.route),
            self.readiness,
        ) else {
            return Outcome::Pending;
        };
        let owner = Arc::new(());
        let hop = scope.guest_hop_key(authenticated.session_key());
        let inner = scope.end_to_end_key(authenticated.session_key());
        let Some(endpoint) = Endpoint::new(
            scope,
            EndpointRole::Guest,
            peer,
            (&hop, &inner),
            (now, now.saturating_add(CONFIRM_MS)),
            Arc::downgrade(&owner),
        ) else {
            return Outcome::Pending;
        };
        authenticated.install_admission_endpoint(AdmissionEndpoint::new(endpoint, Some(owner)));
        Outcome::Admitted(Box::new(authenticated))
    }

    /// The volunteer's first cookie says where it is.
    fn found(&mut self, frame: &Datagram<'_>, source: SocketAddrV4, now: u64) -> bool {
        ReturnedRoute::check(frame, &self.route, source).is_some_and(|proof| self.leg.accept(proof))
            && self.guest.answered_by(source, now)
    }

    fn open_decision(&mut self, nomination: u64, wire: &[u8; WRAPPED_BYTES], now: u64) {
        let Some(exporter) = self.guest.verified_session_key(now) else {
            return;
        };
        let Some(scope) = volunteer_decision::Scope::new(nomination, self.route, self.readiness)
        else {
            return;
        };
        let Some(plain) = self.decision.open(scope, exporter, wire) else {
            return;
        };
        self.guest.receive_control(self.leg.peer(), &plain[..], now);
    }
}
