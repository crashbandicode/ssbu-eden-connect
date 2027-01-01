//! The outside volunteer's creator-only registration and ticket control.
//!
//! Discovery supplies an address hint. A registration can send to that hint,
//! but responses and all subsequent control use the observed, proved tuple.
//! Tickets carry opaque readiness seeds; room and member identities stay in
//! the admission handshake between the creator and the joining player.

use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
};

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use pakery_core::crypto::DhGroup;
use pakery_crypto::P256Dh;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{
    admission::{Admission, CONFIRM_MS, PENDING_LIMIT},
    admission_wire::{Nomination, NominationOp, FLIGHT_BODY_MAX, NOMINATION_BYTES, ROUTE_BYTES},
    crypto::Entropy,
    host::{HELLO_BURST, HELLO_INTERVAL_MS},
    replay::Replay,
    traversal::{Evidence, Leg, Pace, Proven, Retry},
};

const MAGIC: &[u8; 5] = b"EDVT\x01";
const PREFIX: usize = 8;
const CHALLENGE_LEN: usize = 64;
const PROOF_LEN: usize = CHALLENGE_LEN + P256Dh::PK_LEN;
const ACCEPT_HEADER: usize = 32 + P256Dh::PK_LEN;
const ACCEPT_LEN: usize = ACCEPT_HEADER + 16;
const NONCE_END: usize = 24;
const ISSUED_END: usize = 32;
const CONTROL_HEADER: usize = 24;
const TAG_LEN: usize = 16;
const PROBE: u8 = 1;
const COOKIE: u8 = 2;
const PROOF: u8 = 3;
const ACCEPT: u8 = 4;
const SOURCE_INTERVAL_MS: u64 = 10_000;
pub(super) const READINESS_MS: u64 = 60_000;
pub(super) const CONTROL_BODY_MAX: usize = FLIGHT_BODY_MAX;
pub(super) const WIRE_MAX: usize = CONTROL_HEADER + CONTROL_BODY_MAX + TAG_LEN;

type Secret = Zeroizing<[u8; 32]>;
type Attempt = [u8; 16];
type Share = [u8; P256Dh::PK_LEN];
type Cookie = [u8; 32];
type ReadinessId = [u8; 20];

pub(super) fn is_ticket_wire(bytes: &[u8]) -> bool {
    bytes.starts_with(MAGIC)
}

fn header(kind: u8, out: &mut [u8]) {
    out[..PREFIX].fill(0);
    out[..5].copy_from_slice(MAGIC);
    out[5] = kind;
}

fn wire_kind(wire: &[u8]) -> Option<u8> {
    let prefix = wire.get(..PREFIX)?;
    (&prefix[..5] == MAGIC && prefix[6..8] == [0, 0]).then_some(prefix[5])
}

pub(super) fn serial_from_wire(wire: &[u8]) -> Option<u64> {
    if !(CONTROL_HEADER + TAG_LEN..=WIRE_MAX).contains(&wire.len()) {
        return None;
    }
    Kind::decode(wire_kind(wire)?)?;
    let serial = u64::from_be_bytes(wire[PREFIX..16].try_into().ok()?);
    (serial != 0).then_some(serial)
}

fn usable(peer: SocketAddrV4) -> bool {
    peer.port() != 0
        && !peer.ip().is_unspecified()
        && !peer.ip().is_multicast()
        && *peer.ip() != Ipv4Addr::BROADCAST
}

pub(super) fn readiness_id(seed: ReadinessId) -> ReadinessId {
    let mut hash = Sha256::new();
    hash.update(b"multi/v1/DHT volunteer ready");
    hash.update(seed);
    let digest = hash.finalize();
    digest[..20].try_into().expect("fixed digest truncation")
}

/// Ruling 1385: where a volunteer a newcomer picked announces itself for that room, so the creator finds it. Derived
/// from the readiness id alone; the volunteer learns nothing more of the room.
pub(super) fn wanted_id(readiness: ReadinessId) -> ReadinessId {
    let mut hash = Sha256::new();
    hash.update(b"multi/v1/DHT volunteer wanted");
    hash.update(readiness);
    let digest = hash.finalize();
    digest[..20].try_into().expect("fixed digest truncation")
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Side {
    Creator,
    Volunteer,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub(super) enum Kind {
    Ready = 22,
    Flight = 23,
    Route = 24,
    ReadyAck = 25,
    Busy = 26,
    /// DESIGN-paths §4a (Ruling b'): keep this ticket for resumes only, for the given milliseconds; no DHT
    /// publication and no joins.
    Keep = 27,
}

impl Kind {
    fn decode(value: u8) -> Option<Self> {
        match value {
            22 => Some(Self::Ready),
            23 => Some(Self::Flight),
            24 => Some(Self::Route),
            25 => Some(Self::ReadyAck),
            26 => Some(Self::Busy),
            27 => Some(Self::Keep),
            _ => None,
        }
    }

    fn allows_sender(self, side: Side) -> bool {
        match self {
            Self::Ready | Self::Route | Self::Keep => side == Side::Creator,
            Self::ReadyAck | Self::Busy => side == Side::Volunteer,
            Self::Flight => true,
        }
    }

    fn size(self, len: usize) -> bool {
        match self {
            Self::Ready => len == NOMINATION_BYTES,
            Self::Flight => (29..=FLIGHT_BODY_MAX).contains(&len),
            Self::Route => len == ROUTE_BYTES,
            Self::ReadyAck | Self::Busy | Self::Keep => len == 8,
        }
    }

    fn updates_readiness(self) -> bool {
        matches!(self, Self::Ready | Self::ReadyAck | Self::Busy | Self::Keep)
    }
}

struct KeyPair {
    private: Zeroizing<Vec<u8>>,
    share: Share,
}

fn keypair(entropy: &mut impl Entropy) -> io::Result<KeyPair> {
    let mut seed = Zeroizing::new([0; 32]);
    entropy.fill(&mut seed[..])?;
    let (private, share) = P256Dh::derive_keypair(&seed[..])
        .map_err(|_| io::Error::other("could not generate volunteer registration key"))?;
    Ok(KeyPair {
        private,
        share: share.try_into().map_err(|_| io::ErrorKind::InvalidData)?,
    })
}

struct Keys {
    creator: Secret,
    volunteer: Secret,
    confirmation: Secret,
    /// The id a room's seated members name this registration by in a resume (Ruling b'): new for each
    /// registration, nothing of the room or its invite in it.
    resume: [u8; 20],
}

fn keys(
    private: &[u8],
    remote: &Share,
    creator: &Share,
    volunteer: &Share,
    attempt: Attempt,
    cookie: Cookie,
    serial: u64,
) -> Option<Keys> {
    let shared = P256Dh::diffie_hellman(private, remote).ok()?;
    let mut transcript = Sha256::new();
    transcript.update(b"multi/v1/volunteer registration");
    transcript.update(attempt);
    transcript.update(cookie);
    transcript.update(creator);
    transcript.update(volunteer);
    transcript.update(serial.to_be_bytes());
    let transcript = transcript.finalize();
    let kdf = Hkdf::<Sha256>::new(Some(&transcript), &shared[..]);
    let derive = |label: &[u8]| {
        let mut key = Zeroizing::new([0; 32]);
        kdf.expand_multi_info(&[b"multi/v1/volunteer ticket/", label], &mut key[..])
            .ok()?;
        Some(key)
    };
    Some(Keys {
        creator: derive(b"creator to volunteer")?,
        volunteer: derive(b"volunteer to creator")?,
        confirmation: derive(b"registration acceptance")?,
        resume: derive(b"resume id")?[..20].try_into().ok()?,
    })
}

fn nonce(sequence: u64) -> Nonce {
    let mut nonce = Nonce::default();
    nonce[4..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}

fn auth_tag(key: &Secret, associated: &[u8]) -> Option<Tag> {
    let mut empty = [0u8; 0];
    ChaCha20Poly1305::new((&**key).into())
        .encrypt_inout_detached(&nonce(0), associated, empty.as_mut_slice().into())
        .ok()
}

/// The creator's first datagram to a volunteer, until its cookie comes back.
static PROBES: Pace = Pace { pauses: &[600, 1_200], sends: 4 };

/// A volunteer's registration cookie repeats the 16-byte number of this attempt: whoever sent it got the Probe.
struct ReturnedAttempt(());

impl Evidence for ReturnedAttempt {
    const MOVES: Option<u8> = Some(1);
    fn any_address(&self) -> bool { false }
}

pub(super) struct Registration {
    leg: Leg<ReturnedAttempt>,
    probes: Retry,
    started: u64,
    attempt: Attempt,
    pending: Option<(Cookie, KeyPair)>,
    completed: bool,
}

pub(super) enum RegistrationEvent {
    Ignored,
    Send(usize),
    Registered(Box<Ticket>),
}

impl Registration {
    /// The volunteer this registration goes to: where it is, as far as that is known.
    pub(super) fn peer(&self) -> SocketAddrV4 {
        self.leg.peer()
    }

    /// No cookie came back yet.
    pub(super) fn unanswered(&self) -> bool {
        !self.leg.settled()
    }

    /// An unproven word from this volunteer, maybe from another port than the one named: the Probes go there too.
    pub(super) fn word(&mut self, source: SocketAddrV4) -> bool {
        self.leg.names(source) || self.leg.word(source)
    }

    /// Send the Probe where it goes next, if it is due.
    pub(super) fn probe(&mut self, now: u64, send: impl FnOnce(SocketAddrV4, &[u8]) -> bool) -> bool {
        if self.leg.settled() || !self.probes.due(&PROBES, now) {
            return false;
        }
        let mut wire = [0; CHALLENGE_LEN];
        header(PROBE, &mut wire);
        wire[PREFIX..NONCE_END].copy_from_slice(&self.attempt);
        let sent = send(self.leg.to(), &wire);
        if sent {
            self.probes.sent(&PROBES, now);
            self.leg.sent(now);
        }
        sent
    }

    pub(super) fn start(
        now: u64,
        peer: SocketAddrV4,
        entropy: &mut impl Entropy,
    ) -> io::Result<Option<Self>> {
        if !usable(peer) {
            return Ok(None);
        }
        let mut attempt = [0; 16];
        entropy.fill(&mut attempt)?;
        Ok((attempt != [0; 16]).then(|| Self {
            leg: Leg::new(peer, 1),
            probes: Retry::starting(now),
            started: now,
            attempt,
            pending: None,
            completed: false,
        }))
    }

    pub(super) fn receive(
        &mut self,
        now: u64,
        source: SocketAddrV4,
        wire: &[u8],
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> io::Result<RegistrationEvent> {
        use subtle::ConstantTimeEq;

        if self.completed
            || self.leg.settled() && self.leg.peer() != source
            || now
                .checked_sub(self.started)
                .is_none_or(|age| age >= CONFIRM_MS)
            || wire.get(PREFIX..NONCE_END) != Some(self.attempt.as_slice())
        {
            return Ok(RegistrationEvent::Ignored);
        }
        match wire_kind(wire) {
            Some(COOKIE) if wire.len() == CHALLENGE_LEN && self.pending.is_none() => {
                // The number in front is this attempt's (checked above).
                if !self.leg.accept(Proven::new(ReturnedAttempt(()), source)) {
                    return Ok(RegistrationEvent::Ignored);
                }
                let Some(proof) = out.get_mut(..PROOF_LEN) else {
                    return Ok(RegistrationEvent::Ignored);
                };
                let key = keypair(entropy)?;
                let cookie = wire[ISSUED_END..CHALLENGE_LEN]
                    .try_into()
                    .expect("checked cookie length");
                proof[..CHALLENGE_LEN].copy_from_slice(wire);
                header(PROOF, proof);
                proof[CHALLENGE_LEN..].copy_from_slice(&key.share);
                self.pending = Some((cookie, key));
                Ok(RegistrationEvent::Send(proof.len()))
            }
            Some(ACCEPT) if wire.len() == ACCEPT_LEN => {
                let Some((cookie, local)) = self.pending.as_ref() else {
                    return Ok(RegistrationEvent::Ignored);
                };
                let serial = u64::from_be_bytes(
                    wire[NONCE_END..ISSUED_END]
                        .try_into()
                        .expect("checked acceptance"),
                );
                if serial == 0 {
                    return Ok(RegistrationEvent::Ignored);
                }
                let volunteer: &Share = wire[ISSUED_END..ACCEPT_HEADER]
                    .try_into()
                    .expect("fixed share length");
                let Some(keys) = keys(
                    &local.private,
                    volunteer,
                    &local.share,
                    volunteer,
                    self.attempt,
                    *cookie,
                    serial,
                ) else {
                    return Ok(RegistrationEvent::Ignored);
                };
                let Some(tag) = auth_tag(&keys.confirmation, &wire[..ACCEPT_HEADER]) else {
                    return Ok(RegistrationEvent::Ignored);
                };
                if !bool::from(tag.as_slice().ct_eq(&wire[ACCEPT_HEADER..])) {
                    return Ok(RegistrationEvent::Ignored);
                }
                self.pending = None;
                self.completed = true;
                Ok(RegistrationEvent::Registered(Box::new(Ticket::new(
                    Side::Creator,
                    self.leg.peer(),
                    serial,
                    now,
                    keys,
                ))))
            }
            _ => Ok(RegistrationEvent::Ignored),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Readiness {
    pub serial: u64,
    pub id: ReadinessId,
    pub epoch: u64,
    pub(super) until: u64,
}

pub(super) struct Opened {
    pub kind: Kind,
    pub length: usize,
    pub sequence: u64,
}

pub(super) struct Ticket {
    side: Side,
    peer: SocketAddrV4,
    serial: u64,
    created: u64,
    send: Secret,
    receive: Secret,
    tx: u64,
    rx: Replay,
    readiness_sequence: u64,
    readiness: Option<Readiness>,
    readiness_closed: bool,
    // A retired publication keeps the same exact ticket for an existing route.
    route_until: Option<u64>,
    visited: bool,
    resume_id: [u8; 20],
    /// Kept for resumes only (a full room), until then.
    keep_until: Option<u64>,
}

impl Ticket {
    fn new(side: Side, peer: SocketAddrV4, serial: u64, created: u64, keys: Keys) -> Self {
        let (send, receive) = match side {
            Side::Creator => (keys.creator, keys.volunteer),
            Side::Volunteer => (keys.volunteer, keys.creator),
        };
        Self {
            side,
            peer,
            serial,
            created,
            send,
            receive,
            tx: 0,
            rx: Replay::default(),
            readiness_sequence: 0,
            readiness: None,
            readiness_closed: false,
            route_until: None,
            visited: false,
            resume_id: keys.resume,
            keep_until: None,
        }
    }

    pub(super) fn serial(&self) -> u64 {
        self.serial
    }
    pub(super) fn peer(&self) -> SocketAddrV4 {
        self.peer
    }
    pub(super) fn sent_sequence(&self) -> u64 {
        self.tx
    }

    pub(super) fn live(&self, now: u64) -> bool {
        now >= self.created
            && (now - self.created < CONFIRM_MS
                || self.readiness.is_some_and(|row| now < row.until)
                || self.route_until.is_some_and(|until| now < until)
                || self.keep_until.is_some_and(|until| now < until))
    }

    pub(super) fn resume_id(&self) -> [u8; 20] {
        self.resume_id
    }

    /// Ruling 1407: the id a seat's own pick resumes under (both ends derive it from the seat's session).
    pub(super) fn set_resume_id(&mut self, id: [u8; 20]) {
        self.resume_id = id;
    }

    /// Keep this ticket for resumes only, `remaining_ms` ahead (at most a readiness period).
    pub(super) fn keep_for_resume(&mut self, now: u64, remaining_ms: u64) -> bool {
        if !self.live(now) || remaining_ms == 0 || remaining_ms > READINESS_MS {
            return false;
        }
        self.keep_until = Some(now + remaining_ms);
        true
    }

    /// Until when this registration takes a seat's resume: while it is published or kept.
    fn resume_until(&self, now: u64) -> Option<u64> {
        let published = self.readiness.map(|row| row.until);
        published.max(self.keep_until).filter(|&until| now >= self.created && now < until)
    }

    pub(super) fn keep_route_until(&mut self, now: u64, until: Option<u64>) -> bool {
        if !self.live(now) || until.is_some_and(|end| end <= now || end - now > READINESS_MS) {
            return false;
        }
        self.route_until = until;
        true
    }

    fn proposed_readiness(&self, now: u64, nomination: Nomination) -> Option<Readiness> {
        if !self.live(now)
            || self.readiness_closed
            || nomination.op != NominationOp::Publish
            || (nomination.term, nomination.serial) != (self.serial, self.serial)
            || u64::from(nomination.remaining_ms) > READINESS_MS
            || nomination.epoch == 0
        {
            return None;
        }
        nomination.encode()?;
        let next = Readiness {
            serial: self.serial,
            id: readiness_id(nomination.discovery),
            epoch: nomination.epoch,
            until: now.checked_add(u64::from(nomination.remaining_ms))?,
        };
        if self
            .readiness
            .is_some_and(|row| (row.id, row.epoch) != (next.id, next.epoch))
        {
            return None;
        }
        Some(next)
    }

    pub(super) fn track_readiness(
        &mut self,
        now: u64,
        nomination: Nomination,
    ) -> Option<Readiness> {
        let next = self.proposed_readiness(now, nomination)?;
        self.readiness = Some(next);
        Some(next)
    }

    pub(super) fn has_readiness(&self, now: u64, expected: Readiness) -> bool {
        self.readiness == Some(expected) && self.live(now) && now < expected.until
    }

    pub(super) fn revoke_readiness(&mut self) {
        self.readiness = None;
        self.readiness_closed = true;
    }

    pub(super) fn seal(
        &mut self,
        now: u64,
        kind: Kind,
        body: &[u8],
        out: &mut [u8],
    ) -> Option<usize> {
        if !self.live(now) || !kind.allows_sender(self.side) || !kind.size(body.len()) {
            return None;
        }
        let sequence = self.tx.checked_add(1)?;
        let wire = out.get_mut(..CONTROL_HEADER + body.len() + TAG_LEN)?;
        let (associated, rest) = wire.split_at_mut(CONTROL_HEADER);
        header(kind as u8, associated);
        associated[PREFIX..16].copy_from_slice(&self.serial.to_be_bytes());
        associated[16..24].copy_from_slice(&sequence.to_be_bytes());
        let (plain, tag_out) = rest.split_at_mut(body.len());
        plain.copy_from_slice(body);
        let tag = ChaCha20Poly1305::new((&*self.send).into())
            .encrypt_inout_detached(&nonce(sequence), associated, plain.into())
            .ok()?;
        tag_out.copy_from_slice(&tag);
        self.tx = sequence;
        Some(wire.len())
    }

    pub(super) fn open(
        &mut self,
        now: u64,
        source: SocketAddrV4,
        wire: &[u8],
        out: &mut [u8],
    ) -> Option<Opened> {
        use zeroize::Zeroize;

        if self.peer != source || !self.live(now) || serial_from_wire(wire)? != self.serial {
            return None;
        }
        let kind = Kind::decode(wire[5])?;
        let opposite = if self.side == Side::Creator {
            Side::Volunteer
        } else {
            Side::Creator
        };
        let sequence = u64::from_be_bytes(wire[16..CONTROL_HEADER].try_into().ok()?);
        let length = wire.len() - CONTROL_HEADER - TAG_LEN;
        if !kind.allows_sender(opposite)
            || !kind.size(length)
            || sequence == 0
            || !self.rx.might_accept(sequence)
            || kind.updates_readiness() && sequence <= self.readiness_sequence
        {
            return None;
        }
        let plain = out.get_mut(..length)?;
        let (associated, rest) = wire.split_at(CONTROL_HEADER);
        let (cipher, tag) = rest.split_at(length);
        plain.copy_from_slice(cipher);
        if ChaCha20Poly1305::new((&*self.receive).into())
            .decrypt_inout_detached(
                &nonce(sequence),
                associated,
                plain.into(),
                &Tag::try_from(tag).ok()?,
            )
            .is_err()
        {
            plain.zeroize();
            return None;
        }
        self.rx.commit(sequence);
        if kind.updates_readiness() {
            self.readiness_sequence = sequence;
        }
        Some(Opened {
            kind,
            length,
            sequence,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct Counts {
    pub busy: u64,
    pub unused_tickets: u64,
}

pub(super) struct VolunteerTickets {
    secret: Secret,
    trials: Admission,
    tickets: [Option<Ticket>; PENDING_LIMIT],
    visit_cookie_floors: [Option<u64>; PENDING_LIMIT],
    opened: [Option<(Ipv4Addr, u64)>; PENDING_LIMIT],
    issued: u64,
    cookie_at: u64,
    cookie_generation: u64,
    cookie_credit: u64,
    counts: Counts,
}

impl VolunteerTickets {
    pub(super) fn new(now: u64, entropy: &mut impl Entropy) -> io::Result<Self> {
        let mut secret = Zeroizing::new([0; 32]);
        entropy.fill(&mut secret[..])?;
        Ok(Self {
            secret,
            trials: Admission::new(now)?,
            tickets: std::array::from_fn(|_| None),
            visit_cookie_floors: [None; PENDING_LIMIT],
            opened: [None; PENDING_LIMIT],
            issued: 0,
            cookie_at: now,
            cookie_generation: 0,
            cookie_credit: HELLO_BURST,
            counts: Counts::default(),
        })
    }

    pub(super) fn counts(&self) -> Counts {
        self.counts
    }

    pub(super) fn mark_busy(&mut self) {
        self.counts.busy = self.counts.busy.saturating_add(1);
    }

    pub(super) fn clear(&mut self) {
        self.cookie_generation = self.cookie_generation.saturating_add(1);
        for slot in &mut self.tickets {
            Self::retire_slot(slot, &mut self.counts);
        }
    }

    pub(super) fn revoke(&mut self, serial: u64) -> bool {
        let Some(slot) = self
            .tickets
            .iter_mut()
            .find(|slot| slot.as_ref().is_some_and(|ticket| ticket.serial == serial))
        else {
            return false;
        };
        Self::retire_slot(slot, &mut self.counts);
        true
    }

    pub(super) fn tick(&mut self, now: u64) {
        for slot in &mut self.tickets {
            if slot.as_ref().is_some_and(|ticket| !ticket.live(now)) {
                Self::retire_slot(slot, &mut self.counts);
            }
        }
    }

    fn retire_slot(slot: &mut Option<Ticket>, counts: &mut Counts) {
        if slot.take().is_some_and(|ticket| !ticket.visited) {
            counts.unused_tickets = counts.unused_tickets.saturating_add(1);
        }
    }

    pub(super) fn ticket_mut(&mut self, serial: u64, now: u64) -> Option<&mut Ticket> {
        self.tickets
            .iter_mut()
            .flatten()
            .find(|ticket| ticket.serial == serial && ticket.live(now))
    }

    // The slot's cookie floor survives closing a visit, but never the ticket itself.
    pub(super) fn visit_cookie_floor(
        &mut self,
        serial: u64,
        now: u64,
    ) -> Option<(SocketAddrV4, &mut Option<u64>)> {
        self.tickets
            .iter()
            .zip(&mut self.visit_cookie_floors)
            .find_map(|(ticket, floor)| {
                let ticket = ticket.as_ref()?;
                (ticket.serial == serial && ticket.live(now)).then_some((ticket.peer, floor))
            })
    }

    pub(super) fn readiness(&self, now: u64) -> impl Iterator<Item = Readiness> + '_ {
        self.tickets.iter().flatten().filter_map(move |ticket| {
            ticket
                .readiness
                .filter(|row| now >= ticket.created && now < row.until)
        })
    }

    pub(super) fn ticket_for_readiness(
        &mut self,
        id: ReadinessId,
        now: u64,
    ) -> Option<&mut Ticket> {
        let serial = self.readiness(now).find(|row| row.id == id)?.serial;
        self.ticket_mut(serial, now)
    }

    /// DESIGN-paths §4a (Ruling b'): the registration a seated member names by its resume id.
    pub(super) fn ticket_for_resume(&mut self, id: ReadinessId, now: u64) -> Option<&mut Ticket> {
        self.tickets
            .iter_mut()
            .flatten()
            .find(|ticket| ticket.resume_id == id && ticket.resume_until(now).is_some())
    }

    /// The resume row of a ticket: its resume id, for as long as it is published or kept. A cookie bound to it
    /// never opens a join (joins check the published row).
    pub(super) fn resume_row(&self, serial: u64, now: u64) -> Option<Readiness> {
        let ticket = self.tickets.iter().flatten().find(|ticket| ticket.serial == serial)?;
        Some(Readiness { serial, id: ticket.resume_id, epoch: 0, until: ticket.resume_until(now)? })
    }

    pub(super) fn set_readiness(
        &mut self,
        serial: u64,
        now: u64,
        nomination: Nomination,
    ) -> Option<Readiness> {
        let proposed = readiness_id(nomination.discovery);
        if self
            .readiness(now)
            .any(|row| row.id == proposed && row.serial != serial)
        {
            return None;
        }
        self.ticket_mut(serial, now)?
            .track_readiness(now, nomination)
    }

    pub(super) fn mark_visited(&mut self, serial: u64, now: u64) -> bool {
        if let Some(ticket) = self.ticket_mut(serial, now) {
            ticket.visited = true;
            true
        } else {
            false
        }
    }

    fn registration_cookie(&self, source: SocketAddrV4, attempt: Attempt, at: u64) -> Cookie {
        let mut hmac =
            Hmac::<Sha256>::new_from_slice(&self.secret[..]).expect("HMAC accepts fixed key size");
        hmac.update(b"multi/v1/volunteer registration return");
        hmac.update(&self.cookie_generation.to_be_bytes());
        hmac.update(&source.ip().octets());
        hmac.update(&source.port().to_be_bytes());
        hmac.update(&attempt);
        hmac.update(&at.to_be_bytes());
        hmac.finalize().into_bytes().into()
    }

    pub(super) fn register(
        &mut self,
        now: u64,
        source: SocketAddrV4,
        wire: &[u8],
        available: bool,
        entropy: &mut impl Entropy,
        out: &mut [u8],
    ) -> io::Result<Option<usize>> {
        use subtle::ConstantTimeEq;

        if !available
            || !usable(source)
            || now < self.cookie_at
            || self.cookie_generation == u64::MAX
        {
            return Ok(None);
        }
        let Some(kind) = wire_kind(wire) else {
            return Ok(None);
        };
        if (kind == PROBE && wire.len() != CHALLENGE_LEN)
            || (kind == PROOF && wire.len() != PROOF_LEN)
            || !matches!(kind, PROBE | PROOF)
        {
            return Ok(None);
        }
        let attempt: Attempt = wire[PREFIX..NONCE_END]
            .try_into()
            .expect("checked registration prefix");
        if attempt == [0; 16] {
            return Ok(None);
        }
        self.tick(now);
        let Some(index) = self.tickets.iter().position(Option::is_none) else {
            return Ok(None);
        };
        if self
            .tickets
            .iter()
            .flatten()
            .any(|ticket| ticket.peer.ip() == source.ip())
        {
            return Ok(None);
        }

        if kind == PROBE {
            let Some(reply) = out.get_mut(..CHALLENGE_LEN) else {
                return Ok(None);
            };
            if wire[NONCE_END..CHALLENGE_LEN] != [0; CHALLENGE_LEN - NONCE_END] {
                return Ok(None);
            }
            self.cookie_credit = self
                .cookie_credit
                .saturating_add(now - self.cookie_at)
                .min(HELLO_BURST);
            self.cookie_at = now;
            if self.cookie_credit < HELLO_INTERVAL_MS {
                return Ok(None);
            }
            self.cookie_credit -= HELLO_INTERVAL_MS;
            header(COOKIE, reply);
            reply[PREFIX..NONCE_END].copy_from_slice(&attempt);
            reply[NONCE_END..ISSUED_END].copy_from_slice(&now.to_be_bytes());
            reply[ISSUED_END..].copy_from_slice(&self.registration_cookie(source, attempt, now));
            return Ok(Some(reply.len()));
        }

        let Some(reply) = out.get_mut(..ACCEPT_LEN) else {
            return Ok(None);
        };
        let at = u64::from_be_bytes(
            wire[NONCE_END..ISSUED_END]
                .try_into()
                .expect("checked cookie timestamp"),
        );
        let cookie = self.registration_cookie(source, attempt, at);
        if now.checked_sub(at).is_none_or(|age| age >= CONFIRM_MS)
            || !bool::from(cookie.as_slice().ct_eq(&wire[ISSUED_END..CHALLENGE_LEN]))
        {
            return Ok(None);
        }
        let ip = *source.ip();
        for slot in &mut self.opened {
            if slot.is_some_and(|(_, at)| now.saturating_sub(at) >= SOURCE_INTERVAL_MS) {
                *slot = None;
            }
        }
        if self.opened.iter().flatten().any(|(last, _)| *last == ip) {
            return Ok(None);
        }
        let Some(proof_slot) = self.opened.iter_mut().find(|slot| slot.is_none()) else {
            return Ok(None);
        };
        let Some(serial) = self.issued.checked_add(1) else {
            return Ok(None);
        };
        let _ = self.trials.reopen(now);
        if !self.trials.reserve_trial(ip, now) {
            return Ok(None);
        }
        *proof_slot = Some((ip, now));
        let local = keypair(entropy)?;
        let creator: &Share = wire[CHALLENGE_LEN..]
            .try_into()
            .expect("fixed share length");
        let Some(keys) = keys(
            &local.private,
            creator,
            creator,
            &local.share,
            attempt,
            cookie,
            serial,
        ) else {
            return Ok(None);
        };
        header(ACCEPT, reply);
        reply[PREFIX..NONCE_END].copy_from_slice(&attempt);
        reply[NONCE_END..ISSUED_END].copy_from_slice(&serial.to_be_bytes());
        reply[ISSUED_END..ACCEPT_HEADER].copy_from_slice(&local.share);
        let Some(tag) = auth_tag(&keys.confirmation, &reply[..ACCEPT_HEADER]) else {
            return Ok(None);
        };
        reply[ACCEPT_HEADER..].copy_from_slice(&tag);
        self.issued = serial;
        self.visit_cookie_floors[index] = None;
        self.tickets[index] = Some(Ticket::new(Side::Volunteer, source, serial, now, keys));
        Ok(Some(reply.len()))
    }
}

#[cfg(test)]
#[path = "volunteer_ticket_fixtures.rs"]
mod fixtures;
