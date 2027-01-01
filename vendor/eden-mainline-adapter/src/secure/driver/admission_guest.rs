//! Guest admission through a nominated member.
use std::{io, net::SocketAddrV4, sync::Arc};

use super::{
    super::{
        admission_carrier::encode_datagram,
        admission_tunnel::{Endpoint, EndpointRole, Scope},
        admission_wire::{Datagram, FlightDirection, Header, Kind, ReturnedRoute, EDRA_TAIL_BYTES},
        guest::{ProbeSend, UNANSWERED_AFTER_MS},
        traversal::Leg,
        wire::{Frame, Message, CURRENT, LOCAL_ENDPOINT_REPORT, MEMBER_ADMISSION},
        AdmissionEndpoint, Guest,
    },
    entropy_error, Entropy, EpochSecret, PACKET_LEN,
};
use crate::Rendezvous;

/// Until then a member only prepares to carry this player: the last step waits, because the direct way may still come.
/// Nineteen of twenty direct joins are there by then (find rig).
const DIRECT_HEAD_START_MS: u64 = 2_900;
/// The same behind a router with a port for each peer: the host's packets cannot come in, so the joiner's own Hello has
/// to meet the host's opening.
const PORT_FOR_EACH_PEER_MS: u64 = 3_500;

pub(super) struct Visit {
    /// R1316 A / R1320 / R37: the nominated members, in turn until a cookie answers; each named one has its try before
    /// anybody has two. Then the one whose cookie answered, whom the handshake runs with.
    leg: Leg<ReturnedRoute>,
    pub epoch: u64,
    route: [u8; 16],
    cookie: Option<(u64, [u8; 8], [u8; EDRA_TAIL_BYTES])>,
    guest: Guest,
    selected: bool,
    /// Ruling 1405: held members whose knock was answered with a Hello.
    knocked: Vec<SocketAddrV4>,
}

impl Visit {
    pub(super) fn new(
        peer: SocketAddrV4,
        keys: &EpochSecret,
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
            // The carrier's tuple represents a tunnel, with no direct local
            // endpoint report on the creator-to-guest connection.
            (offer & !LOCAL_ENDPOINT_REPORT) | MEMBER_ADMISSION,
        )
        .map_err(entropy_error)?;
        let route = guest.nonce();
        Ok(Self {
            leg: Leg::new(peer, super::CANDIDATES + super::MAX_ROOM_PEERS),
            epoch: keys.epoch(),
            route,
            cookie: None,
            guest,
            selected: false,
            knocked: Vec::new(),
        })
    }

    /// Another nominated member from the lookup.
    pub(super) fn offer(&mut self, peer: SocketAddrV4) {
        self.leg.offer(peer);
    }

    /// An unproven word from another port of a member named here: the next Hellos go there too.
    fn word(&mut self, source: SocketAddrV4) -> bool {
        self.leg.word(source)
    }

    /// R1363: a visit that ended without a Challenge (its members silent, or the one whose cookie answered could no
    /// longer carry it) hands the named members it never sent a Hello to on to one new visit, with the same schedule.
    /// None when it reached a Challenge or every named member had its try.
    pub(super) fn successor(
        &self,
        keys: &EpochSecret,
        group: [u8; 8],
        now: u64,
        entropy: &mut impl Entropy,
        offer: u32,
    ) -> io::Result<Option<Self>> {
        if !self.guest.waiting_for_challenge() {
            return Ok(None);
        }
        let mut untried = self.leg.unasked().filter(|&peer| peer != self.leg.peer());
        let Some(first) = untried.next() else {
            return Ok(None);
        };
        let mut next = Self::new(first, keys, group, now, entropy, offer)?;
        for peer in untried {
            next.offer(peer);
        }
        Ok(Some(next))
    }

    /// R1366 row 7, read only: no nominated member of this visit can still help. No cookie came back
    /// and every named member's first Hello is at least `UNANSWERED_AFTER_MS` old (the schedule's third
    /// send). A member's begin refusal (row 3) will count here as well once it reaches the guest.
    pub(super) fn members_unanswered(&self, now: u64) -> bool {
        self.guest.waiting_for_challenge() && self.leg.unanswered(now, UNANSWERED_AFTER_MS)
    }

    pub(super) fn reply_in_progress(&self, now: u64) -> bool {
        self.guest.verified_session_key(now).is_some()
    }

    pub(super) fn expired(&self, now: u64) -> bool {
        self.guest.expired(now)
    }

    /// Ruling 1405: a held member knocked (its router now lets this newcomer in): send it the Hello once more, even
    /// when the schedule's sends are spent. Once per member and visit; nothing else changes. One that knocks from another
    /// port than it was named with gets no answer of its own: the next Hellos go there too.
    pub(super) fn knocked(&mut self, dht: &mut Rendezvous, now: u64, source: SocketAddrV4) -> bool {
        if self.cookie.is_some()
            || self.knocked.contains(&source)
            || !self.leg.names(source)
        {
            return self.word(source);
        }
        let Some(hello) = self.guest.pending_hello(now) else { return false };
        let header = Header { kind: Kind::Hello, route: self.route, sequence: 0, nomination: 0, cookie: [0; 8] };
        let mut wire = [0; PACKET_LEN + 64];
        if let Some(len) = encode_datagram(header, hello, &[0; EDRA_TAIL_BYTES], &mut wire) {
            let _ = dht.send_raw(source, &wire[..len]);
        }
        self.knocked.push(source); // bounded: the members this visit holds
        true
    }

    pub(super) fn send(&mut self, dht: &mut Rendezvous, now: u64, direct_selected: bool) {
        if self.guest.awaiting_confirmation() {
            if direct_selected {
                return;
            }
            if !std::mem::replace(&mut self.selected, true) {
                self.guest.select(now);
            }
        }
        let route = self.route;
        let header = |kind, nomination, cookie| Header {
            kind,
            route,
            sequence: 0,
            nomination,
            cookie,
        };
        let cookie_taken = self.cookie;
        let to = self.leg.to();
        let sent = self.guest.transmit(now, |packet| {
            let hello = Frame::parse(packet).is_some_and(|frame| frame.kind == Message::Hello);
            let zero = [0; EDRA_TAIL_BYTES];
            let (header, tail) = match (hello, cookie_taken.as_ref()) {
                (true, None) => (header(Kind::Hello, 0, [0; 8]), &zero),
                (true, Some((nomination, cookie, tail))) => {
                    (header(Kind::ReturnedHello, *nomination, *cookie), tail)
                }
                (false, Some((nomination, _, _))) => {
                    (header(Kind::Flight, *nomination, [0; 8]), &zero)
                }
                (false, None) => return Err(io::ErrorKind::WouldBlock.into()),
            };
            let mut wire = [0; PACKET_LEN + 64];
            let len = encode_datagram(header, packet, tail, &mut wire)
                .ok_or(io::ErrorKind::InvalidData)?;
            dht.send_raw(to, &wire[..len])
        });
        if matches!(sent, Some(ProbeSend::Sent)) {
            self.leg.sent(now);
        }
    }

    pub(super) fn receive(
        &mut self,
        source: SocketAddrV4,
        bytes: &[u8],
        keys: &EpochSecret,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Outcome {
        let Some(frame) = Datagram::decode(bytes) else {
            return Outcome::Pending;
        };
        if frame.header.route != self.route || self.expired(now) {
            return Outcome::Pending;
        }
        if frame.header.kind == Kind::Cookie {
            // The first nominated member whose cookie answers becomes the visit's peer, whoever was asked meanwhile.
            if self.cookie.is_none() && self.guest.waiting_for_challenge() && self.guest.sent_any()
                && ReturnedRoute::check(&frame, &self.route, source).is_some_and(|proof| self.leg.accept(proof))
                && self.guest.answered_by(source, now)
            {
                self.cookie = Some((frame.header.nomination, frame.header.cookie, *frame.tail));
            }
            return Outcome::Pending;
        }
        if source != self.leg.peer() {
            return Outcome::Pending;
        }
        let Some((nomination, _, _)) = self.cookie else {
            return Outcome::Pending;
        };
        if frame.header.kind != Kind::Flight
            || frame.header.nomination != nomination
            || !super::super::admission_wire::flight_permitted(
                frame.body,
                FlightDirection::CreatorToGuest,
            )
        {
            return Outcome::Pending;
        }
        if self
            .guest
            .receive(source, frame.body, keys, now, entropy)
            .is_err()
        {
            return Outcome::Pending;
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
        let group = self.route[..8].try_into().expect("join group prefix");
        let Some(scope) = Scope::new(
            grant.room,
            grant.coordinator_generation,
            nomination,
            self.route,
            group,
        ) else {
            return Outcome::Pending;
        };
        let owner = Arc::new(());
        let hop = scope.guest_hop_key(authenticated.session_key());
        let inner = scope.end_to_end_key(authenticated.session_key());
        let Some(endpoint) = Endpoint::new(
            scope,
            EndpointRole::Guest,
            self.leg.peer(),
            (&hop, &inner),
            (now, now.saturating_add(super::super::admission::CONFIRM_MS)),
            Arc::downgrade(&owner),
        ) else {
            return Outcome::Pending;
        };
        authenticated.install_admission_endpoint(AdmissionEndpoint::new(endpoint, Some(owner)));
        Outcome::Admitted(Box::new(authenticated))
    }
}

pub(super) enum Outcome {
    Pending,
    Full,
    Admitted(Box<super::super::Authenticated>),
}

impl super::SecureRendezvous {
    pub(super) fn send_member_admission(
        &mut self,
        window: super::EpochWindow,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> io::Result<()> {
        if !self.member_admission || now.saturating_sub(self.started) >= super::SEARCH_MS {
            return Ok(());
        }
        if self
            .admission_visit
            .as_ref()
            .is_some_and(|visit| visit.expired(now) || !window.accepts(visit.epoch))
        {
            let ended = self.admission_visit.take().expect("checked visit");
            // R1363 (rig rc-m8x2b): its cookie came from a member whose place was then taken, so the rest of the
            // schedule went to that member alone. The named members it never reached get one visit of their own.
            let offer = self.optional_offer();
            let next = match self.keys_for(ended.epoch, window) {
                Some(keys) => ended.successor(keys, self.join_group, now, entropy, offer)?,
                None => None,
            };
            self.admission_visit = next.map(Box::new);
        }
        // R1366 row 7's evidence rule between members too: a direct attempt whose Hello went unanswered for
        // `UNANSWERED_AFTER_MS` no longer holds the member visit back (it stays, and a late answer still wins).
        let live = self.candidates.iter()
            .filter(|candidate| !candidate.guest.as_ref().is_some_and(|guest| guest.hello_unanswered(now)))
            .count();
        if !self.admission_tried
            && self.selected.is_none()
            && live + self.outside_slot() < super::CANDIDATES - usize::from(!self.moved.moved() && self.outside_slot() == 0)
            // While the host goes first a known address is a direct try too, although nothing is sent to it yet.
            && (self.candidates.is_empty() && (self.turns.line().is_empty() || !self.host_first.order.waits(now, self.symmetric))
                || now.saturating_sub(self.started) >= super::AUTH_RECOVERY_MS)
        {
            if let Some(&(peer, epoch)) = self.admission_hints.first() {
                if let Some(keys) = self.keys_for(epoch, window) {
                    let mut visit = Visit::new(
                        peer,
                        keys,
                        self.join_group,
                        now,
                        entropy,
                        self.optional_offer(),
                    )?;
                    for &(other, _) in self.admission_hints.iter().skip(1).filter(|(_, e)| *e == epoch) {
                        visit.offer(other);
                    }
                    self.admission_visit = Some(Box::new(visit));
                    self.admission_tried = true;
                    self.progress.peer_record_seen = true;
                } else {
                    self.admission_hints.retain(|&(_, e)| e != epoch);
                }
            }
        }
        // A joiner that lets the host go first begins its direct tries later: they get that time back here.
        let direct_may = self.host_first.order.used()
            && (self.candidates.iter().any(|candidate| candidate.guest.is_some()) || !self.turns.line().is_empty());
        let head_start = if self.symmetric { PORT_FOR_EACH_PEER_MS } else { DIRECT_HEAD_START_MS };
        let hold = direct_may && now.saturating_sub(self.started) < head_start;
        if let Some(visit) = self.admission_visit.as_mut() {
            self.early_knocks.retain(|source| !visit.word(*source));
            visit.send(&mut self.dht, now, hold || self.selected.is_some());
        }
        Ok(())
    }

    pub(super) fn receive_admission(
        &mut self,
        source: SocketAddrV4,
        packet: &[u8],
        window: super::EpochWindow,
        now: u64,
        entropy: &mut impl Entropy,
    ) {
        let Some(visit) = self.admission_visit.as_mut() else {
            return;
        };
        if now.saturating_sub(self.started) >= super::SEARCH_MS || !window.accepts(visit.epoch)
        {
            return;
        }
        let keys = if self.current.epoch() == visit.epoch {
            &self.current
        } else {
            let Some(edge) = self
                .guest_edge
                .as_ref()
                .filter(|edge| edge.keys.epoch() == visit.epoch)
            else {
                return;
            };
            &edge.keys
        };
        match visit.receive(source, packet, keys, now, entropy) {
            Outcome::Pending => {}
            Outcome::Full if self.selected.is_some() => {
                self.admission_visit = None;
            }
            Outcome::Full => {
                self.guest_full = true;
                self.retire();
            }
            Outcome::Admitted(mut authenticated) => {
                self.observer.push(super::mark::CONFIRMED, now);
                self.give_creator_room(&mut authenticated);
                self.handoff = Some(super::Handoff {
                    authenticated: *authenticated,
                    final_reply: None,
                });
                self.retire();
            }
        }
    }
}
