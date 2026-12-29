//! Guest admission through one nominated member.
use std::{io, net::SocketAddrV4, sync::Arc};

use super::{
    super::{
        admission_carrier::encode_datagram,
        admission_tunnel::{Endpoint, EndpointRole, Scope},
        admission_wire::{Datagram, FlightDirection, Header, Kind, EDRA_TAIL_BYTES},
        wire::{Frame, Message, CURRENT, LOCAL_ENDPOINT_REPORT, MEMBER_ADMISSION},
        AdmissionEndpoint, Guest,
    },
    entropy_error, Entropy, EpochSecret, PACKET_LEN,
};
use crate::Rendezvous;

pub(super) struct Visit {
    pub peer: SocketAddrV4,
    pub epoch: u64,
    route: [u8; 16],
    cookie: Option<(u64, [u8; 8], [u8; EDRA_TAIL_BYTES])>,
    guest: Guest,
    selected: bool,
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
            peer,
            epoch: keys.epoch(),
            route,
            cookie: None,
            guest,
            selected: false,
        })
    }

    pub(super) fn quiet_hello_schedule_ended(&self) -> bool {
        self.guest.quiet_hello_schedule_ended()
    }

    pub(super) fn reply_in_progress(&self, now: u64) -> bool {
        self.guest.verified_session_key(now).is_some()
    }

    pub(super) fn expired(&self, now: u64) -> bool {
        self.guest.expired(now)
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
        let header = |kind, nomination, cookie| Header {
            kind,
            route: self.route,
            sequence: 0,
            nomination,
            cookie,
        };
        let _ = self.guest.transmit(now, |packet| {
            let hello = Frame::parse(packet).is_some_and(|frame| frame.kind == Message::Hello);
            let zero = [0; EDRA_TAIL_BYTES];
            let (header, tail) = match (hello, self.cookie.as_ref()) {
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
            dht.send_raw(self.peer, &wire[..len])
        });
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
        if source != self.peer || frame.header.route != self.route || self.expired(now) {
            return Outcome::Pending;
        }
        if frame.header.kind == Kind::Cookie {
            if self.cookie.is_none() && self.guest.waiting_for_challenge() && self.guest.sent_any()
            {
                self.cookie = Some((frame.header.nomination, frame.header.cookie, *frame.tail));
            }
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
            self.peer,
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
        if !self.member_admission || now.saturating_sub(self.started) >= super::JOIN_WINDOW_MS {
            return Ok(());
        }
        if self
            .admission_visit
            .as_ref()
            .is_some_and(|visit| visit.expired(now) || !window.accepts(visit.epoch))
        {
            self.admission_visit = None;
        }
        if !self.admission_tried
            && self.selected.is_none()
            && self.candidates.len() + self.outside_slot() < super::CANDIDATES - usize::from(!self.provisional_used && self.outside_slot() == 0)
            && (self.candidates.is_empty()
                || now.saturating_sub(self.started) >= super::AUTH_RECOVERY_MS)
        {
            if let Some((peer, epoch)) = self.admission_hint {
                if let Some(keys) = self.keys_for(epoch, window) {
                    let visit = Visit::new(
                        peer,
                        keys,
                        self.join_group,
                        now,
                        entropy,
                        self.optional_offer(),
                    )?;
                    self.admission_visit = Some(Box::new(visit));
                    self.admission_tried = true;
                    self.progress.peer_record_seen = true;
                } else {
                    self.admission_hint = None;
                }
            }
        }
        if let Some(visit) = self.admission_visit.as_mut() {
            visit.send(&mut self.dht, now, self.selected.is_some());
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
        if now.saturating_sub(self.started) >= super::JOIN_WINDOW_MS || !window.accepts(visit.epoch)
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
            Outcome::Admitted(authenticated) => {
                self.observer.push(super::mark::CONFIRMED, now);
                self.handoff = Some(super::Handoff {
                    authenticated: *authenticated,
                    final_reply: None,
                });
                self.retire();
            }
        }
    }
}
