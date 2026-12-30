//! Proof of a direct route between two members introduced by the coordinator.
//! The wire never carries the invitation code, a room password or a pair secret.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha256;
use std::net::SocketAddrV4;
use zeroize::Zeroizing;

pub const PROBE_LEN: usize = 120;
const HEADER_LEN: usize = 88;
pub(super) const PROBE_MAGIC: &[u8; 5] = b"EDMP\x01";
pub(super) const RECOVERY_MAGIC: &[u8; 5] = b"EDMP\x02";
pub(super) const REACHABILITY_MAGIC: &[u8; 5] = b"EDMP\x03";
type Member = [u8; 16];
type Nonce = [u8; 16];
type Tag = Hmac<Sha256>;

/// A coordinator assigns a fresh pair incarnation on each introduction.
/// An unchanged roster entry alone does not renew a pair credential.
#[derive(Clone, Copy, Eq, PartialEq)]
pub struct PairIdentity {
    pub room: [u8; 16],
    pub pair: [u8; 16],
    pub coordinator_generation: u64,
    pub roster_generation: u64,
    /// Members in byte order, established by the authenticated introduction.
    pub members: [Member; 2],
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum Flight {
    Probe = 1,
    Answer,
    Confirm,
    Confirmed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct VerifiedProbe {
    pub flight: Flight,
    pub challenge: Nonce,
    pub echo: Nonce,
}

/// Per-member pair-proof keys. The coordinator supplies the pair secret
/// confidentially over its established channel with that member.
pub struct ProbeKey {
    identity: PairIdentity,
    side: u8,
    direction: Zeroizing<[[u8; 32]; 2]>,
    context: ProbeContext,
}

enum ProbeContext {
    Setup,
    Recovery { term: u64, round: u64 },
    Reachability { term: u64, nonce_prefix: u64 },
}

impl ProbeKey {
    pub fn new(
        identity: PairIdentity,
        member: Member,
        secret: &[u8; 32],
        lifetime_ms: u32,
    ) -> Option<Self> {
        if identity.room == [0; 16]
            || identity.pair == [0; 16]
            || identity.coordinator_generation == 0
            || identity.roster_generation == 0
            || !(1..=super::member_control::MAX_LIFETIME_MS).contains(&lifetime_ms)
            || identity.members[0] == [0; 16]
            || identity.members[0] >= identity.members[1]
            || secret == &[0; 32]
        {
            return None;
        }
        let side = identity.members.iter().position(|&id| id == member)? as u8;
        let mut scope = [0; 84];
        scope[..16].copy_from_slice(&identity.room);
        scope[16..32].copy_from_slice(&identity.pair);
        scope[32..40].copy_from_slice(&identity.coordinator_generation.to_be_bytes());
        scope[40..48].copy_from_slice(&identity.roster_generation.to_be_bytes());
        scope[48..64].copy_from_slice(&identity.members[0]);
        scope[64..80].copy_from_slice(&identity.members[1]);
        scope[80..84].copy_from_slice(&lifetime_ms.to_be_bytes());
        let kdf = hkdf::Hkdf::<Sha256>::new(Some(&scope), secret);
        let mut direction = Zeroizing::new([[0; 32]; 2]);
        kdf.expand(b"multi/v5/pair/probe/0", &mut direction[0])
            .ok()?;
        kdf.expand(b"multi/v5/pair/probe/1", &mut direction[1])
            .ok()?;
        Some(Self {
            identity,
            side,
            direction,
            context: ProbeContext::Setup,
        })
    }

    pub(super) fn recovery(
        identity: PairIdentity, side: u8, secret: &[u8; 32],
        term: u64, roster: u64, round: u64,
    ) -> Self {
        let kdf = hkdf::Hkdf::<Sha256>::new(Some(&identity.room), secret);
        let mut direction = Zeroizing::new([[0; 32]; 2]);
        for (index, output) in direction.iter_mut().enumerate() {
            kdf.expand_multi_info(&[
                b"multi/v6/pair/recovery-proof", &identity.pair,
                &identity.members[0], &identity.members[1],
                &term.to_be_bytes(), &roster.to_be_bytes(), &round.to_be_bytes(), &[index as u8],
            ], output).expect("fixed recovery key length");
        }
        Self { identity, side, direction, context: ProbeContext::Recovery { term, round } }
    }

    pub(super) fn reachability(
        identity: PairIdentity, side: u8, secret: &[u8; 32],
        collection: super::reachability::Collection,
    ) -> Self {
        let kdf = hkdf::Hkdf::<Sha256>::new(Some(&identity.room), secret);
        let mut direction = Zeroizing::new([[0; 32]; 2]);
        for (index, output) in direction.iter_mut().enumerate() {
            kdf.expand_multi_info(&[
                b"multi/v6/pair/handover-reachability-proof", &identity.pair,
                &identity.members[0], &identity.members[1], &collection.encode(), &[index as u8],
            ], output).expect("fixed reachability key length");
        }
        let nonce_prefix = u64::from_be_bytes(collection.nonce[..8].try_into().expect("fixed nonce"));
        let context = ProbeContext::Reachability { term: collection.term, nonce_prefix };
        Self { identity, side, direction, context }
    }

    fn header(&self, side: u8, flight: Flight, challenge: Nonce, echo: Nonce) -> [u8; HEADER_LEN] {
        let mut out = [0; HEADER_LEN];
        let (magic, term, context) = match self.context {
            ProbeContext::Setup => (PROBE_MAGIC, self.identity.coordinator_generation, self.identity.roster_generation),
            ProbeContext::Recovery { term, round } => (RECOVERY_MAGIC, term, round),
            ProbeContext::Reachability { term, nonce_prefix } => (REACHABILITY_MAGIC, term, nonce_prefix),
        };
        out[..5].copy_from_slice(magic);
        out[5] = flight as u8;
        out[6] = side;
        out[8..24].copy_from_slice(&self.identity.room);
        out[24..40].copy_from_slice(&self.identity.pair);
        out[40..48].copy_from_slice(&term.to_be_bytes());
        out[48..56].copy_from_slice(&context.to_be_bytes());
        out[56..72].copy_from_slice(&challenge);
        out[72..88].copy_from_slice(&echo);
        out
    }

    /// Only a live proof state may answer a verified packet. This method
    /// carries no socket state and grants no authority to the sender tuple.
    pub fn encode(&self, flight: Flight, challenge: Nonce, echo: Nonce) -> Option<[u8; PROBE_LEN]> {
        if !valid_challenges(flight, challenge, echo) {
            return None;
        }
        let header = self.header(self.side, flight, challenge, echo);
        let mut mac = Tag::new_from_slice(&self.direction[usize::from(self.side)])
            .expect("HMAC accepts 32-byte keys");
        mac.update(&header);
        let mut out = [0; PROBE_LEN];
        out[..HEADER_LEN].copy_from_slice(&header);
        out[HEADER_LEN..].copy_from_slice(&mac.finalize().into_bytes());
        Some(out)
    }

    pub fn verify(&self, input: &[u8]) -> Option<VerifiedProbe> {
        if input.len() != PROBE_LEN {
            return None;
        }
        let flight = match input[5] {
            1 => Flight::Probe,
            2 => Flight::Answer,
            3 => Flight::Confirm,
            4 => Flight::Confirmed,
            _ => return None,
        };
        let challenge = input[56..72].try_into().ok()?;
        let echo = input[72..88].try_into().ok()?;
        let other = 1 - self.side;
        if !valid_challenges(flight, challenge, echo)
            || input[..HEADER_LEN] != self.header(other, flight, challenge, echo)
        {
            return None;
        }
        let mut mac = Tag::new_from_slice(&self.direction[usize::from(other)])
            .expect("HMAC accepts 32-byte keys");
        mac.update(&input[..HEADER_LEN]);
        mac.verify_slice(&input[HEADER_LEN..]).ok()?;
        Some(VerifiedProbe {
            flight,
            challenge,
            echo,
        })
    }
}

fn valid_challenges(flight: Flight, challenge: Nonce, echo: Nonce) -> bool {
    challenge != [0; 16] && ((echo == [0; 16]) == (flight == Flight::Probe))
}

const ROUTES: usize = 4;
const MAX_PROBES: u8 = 12;
const REPLIES_PER_ROUTE: u8 = 3;

#[derive(Clone, Copy)]
struct Attempt<L> {
    peer: L,
    challenge: Nonce,
    answers_left: u8,
    confirmed_left: u8,
    rtt_start: u16,
}

pub struct ProbeAction<L = SocketAddrV4> {
    pub reply: Option<[u8; PROBE_LEN]>,
    /// Populated only on the transition to a mutually proved route.
    pub established: Option<L>,
}

/// Worker-owned proof state. Candidate retries use the caller's bounded raw
/// send scheduler. Valid packets can add at most four exact source tuples.
pub struct RouteProof<L = SocketAddrV4> {
    key: ProbeKey,
    challenge: Nonce,
    deadline: u64,
    routes: [Option<Attempt<L>>; ROUTES],
    probes_left: u8,
    route: Option<L>,
}

impl<L: Copy + Eq> RouteProof<L> {
    pub fn new(key: ProbeKey, challenge: Nonce, deadline: u64) -> Option<Self> {
        if challenge == [0; 16] || deadline == 0 {
            return None;
        }
        Some(Self {
            key,
            challenge,
            deadline,
            routes: [None; ROUTES],
            probes_left: MAX_PROBES,
            route: None,
        })
    }

    pub(super) fn identity(&self) -> PairIdentity {
        self.key.identity
    }

    /// Both members may open NAT mappings by sending this bounded first flight.
    pub fn probe(&mut self, now: u64) -> Option<[u8; PROBE_LEN]> {
        if now >= self.deadline || self.route.is_some() || self.probes_left == 0 {
            return None;
        }
        self.probes_left -= 1;
        self.key.encode(Flight::Probe, self.challenge, [0; 16])
    }

    pub fn route(&self) -> Option<L> {
        self.route
    }

    /// The arriving carrier is recorded only after authenticating the proof.
    pub(super) fn receive_carrier(&mut self, from: L, data: &[u8], now: u64) -> Option<ProbeAction<L>> {
        if now >= self.deadline || self.route.is_some_and(|route| route != from)
        {
            return None;
        }
        let probe = self.key.verify(data)?;
        let side = self.key.side;
        let mut established = None;
        let reply = match (side, probe.flight) {
            (0, Flight::Probe) => {
                // The non-leading side's authenticated datagram can reveal a
                // destination-specific mapping before a directed attempt.
                let row = self.record(from, probe.challenge)?;
                if row.answers_left == 0 {
                    return None;
                }
                row.answers_left -= 1;
                self.probe(now)
            }
            (1, Flight::Probe) => {
                let row = self.record(from, probe.challenge)?;
                if row.answers_left == 0 {
                    return None;
                }
                row.answers_left -= 1;
                self.key
                    .encode(Flight::Answer, self.challenge, probe.challenge)
            }
            (0, Flight::Answer) if probe.echo == self.challenge => {
                let row = self.record(from, probe.challenge)?;
                if row.confirmed_left == 0 {
                    return None;
                }
                row.confirmed_left -= 1;
                self.key
                    .encode(Flight::Confirm, self.challenge, probe.challenge)
            }
            (1, Flight::Confirm) if probe.echo == self.challenge => {
                let row = self.exact(from, probe.challenge)?;
                if row.answers_left == REPLIES_PER_ROUTE || row.confirmed_left == 0 {
                    return None;
                }
                row.confirmed_left -= 1;
                if self.route.is_none() {
                    established = Some(from);
                    self.route = established;
                }
                self.key
                    .encode(Flight::Confirmed, self.challenge, probe.challenge)
            }
            (0, Flight::Confirmed) if probe.echo == self.challenge => {
                let row = self.exact(from, probe.challenge)?;
                if row.confirmed_left == REPLIES_PER_ROUTE || self.route.is_some() {
                    return None;
                }
                established = Some(from);
                self.route = established;
                None
            }
            _ => return None,
        };
        Some(ProbeAction { reply, established })
    }

    fn record(&mut self, peer: L, challenge: Nonce) -> Option<&mut Attempt<L>> {
        let index = if let Some(index) = self
            .routes
            .iter()
            .position(|row| row.is_some_and(|row| row.peer == peer))
        {
            index
        } else {
            let index = self.routes.iter().position(Option::is_none)?;
            self.routes[index] = Some(Attempt {
                peer,
                challenge,
                answers_left: REPLIES_PER_ROUTE,
                confirmed_left: REPLIES_PER_ROUTE,
                rtt_start: 0,
            });
            index
        };
        self.routes[index]
            .as_mut()
            .filter(|row| row.challenge == challenge)
    }

    fn exact(&mut self, peer: L, challenge: Nonce) -> Option<&mut Attempt<L>> {
        self.routes
            .iter_mut()
            .flatten()
            .find(|row| row.peer == peer && row.challenge == challenge)
    }
}


impl RouteProof {
    /// The caller checks ingress scope and owns socket I/O.
    pub fn receive(&mut self, from: SocketAddrV4, data: &[u8], now: u64) -> Option<ProbeAction> {
        if from.port() == 0 {
            return None;
        }
        let action = self.receive_carrier(from, data, now)?;
        if let Some(reply) = &action.reply {
            self.note_direct_dispatch(from, reply, now);
        }
        Some(action)
    }

    pub(super) fn note_direct_dispatch(&mut self, to: SocketAddrV4, packet: &[u8; PROBE_LEN], now: u64) {
        let Some(row) = self.routes.iter_mut().flatten().find(|row| row.peer == to) else { return };
        let remaining = match packet[5] {
            flight if flight == Flight::Answer as u8 => row.answers_left,
            flight if flight == Flight::Confirm as u8 => row.confirmed_left,
            _ => return,
        };
        // Retransmissions repeat the same echo. Keep evidence only if the
        // authenticated next flight identifies one unambiguous dispatch.
        row.rtt_start = if remaining == REPLIES_PER_ROUTE - 1 {
            u16::try_from(self.deadline.saturating_sub(now)).unwrap_or(0)
        } else {
            0
        };
    }

    pub(super) fn measured_rtt_ms(&self, now: u64) -> u16 {
        let Some(route) = self.route else { return 0 };
        let Some(row) = self.routes.iter().flatten().find(|row| row.peer == route) else { return 0 };
        // A peer can have two candidate tuples. The same challenge pair
        // produces identical echoes on both. A return on either tuple cannot
        // tell which dispatch it answered, even if each was sent only once.
        if self.routes.iter().flatten().any(|other| {
            other.peer != route && other.challenge == row.challenge
                && (if self.key.side == 0 { other.confirmed_left } else { other.answers_left }) < REPLIES_PER_ROUTE
        }) {
            return 0;
        }
        let Some(remaining) = self.deadline.checked_sub(now).filter(|&ms| ms != 0) else { return 0 };
        u64::from(row.rtt_start).checked_sub(remaining)
            .map_or(0, |elapsed| (elapsed as u16).max(1))
    }
}

/// An authenticated offer or acknowledgement carries this exact cutover.
/// The incarnation is monotonic within this pair's lifetime.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Cutover {
    pub incarnation: u64,
    pub first_sequence: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Transport {
    Hub,
    Direct(SocketAddrV4),
}

#[derive(Default)]
struct SequenceWindow {
    contiguous: u64,
    bits: u64,
}

impl SequenceWindow {
    fn accept(&mut self, seq: u64) -> bool {
        // Never age an outstanding frame out of the retransmission window.
        // The reliable sender retains out-of-window frames until delivery.
        let distance = seq.saturating_sub(self.contiguous);
        if !(1..=64).contains(&distance) {
            return false;
        }
        let bit = 1_u64 << (distance - 1);
        if self.bits & bit != 0 {
            return false;
        }
        self.bits |= bit;
        while self.bits & 1 != 0 {
            self.bits >>= 1;
            self.contiguous += 1;
        }
        true
    }
}

/// Transport routing for one proved pair. The caller passes only pair-authenticated
/// data and switch controls. Each logical frame gets one sequence on either path.
pub struct PairTransport {
    identity: PairIdentity,
    proved: Option<SocketAddrV4>,
    pending: Option<Cutover>,
    outgoing: Option<Cutover>,
    incoming: Option<Cutover>,
    awaiting_ack: Option<Cutover>,
    inherited_ingress: bool,
    last_offer: u64,
    last_peer_offer: u64,
    last_send: u64,
    receive: SequenceWindow,
}

impl PairTransport {
    pub fn new(identity: PairIdentity) -> Self {
        Self {
            identity,
            proved: None,
            pending: None,
            outgoing: None,
            incoming: None,
            awaiting_ack: None,
            inherited_ingress: false,
            last_offer: 0,
            last_peer_offer: 0,
            last_send: 0,
            receive: SequenceWindow::default(),
        }
    }

    /// Accept a proof result from the pair's own state machine.
    pub fn proved(&mut self, proof: &RouteProof) -> bool {
        let Some(route) = proof.route() else {
            return false;
        };
        if self.identity != proof.key.identity
            || self.proved.is_some_and(|established| established != route)
        {
            return false;
        }
        self.proved = Some(route);
        true
    }

    pub(super) fn endpoint(&self) -> Option<SocketAddrV4> {
        self.proved
    }

    pub(super) fn incoming_direct(&self) -> bool {
        self.incoming.is_some()
    }

    pub(super) fn outgoing_direct(&self) -> bool {
        self.outgoing.is_some()
    }

    pub(super) fn both_direct(&self) -> bool {
        self.incoming_direct() && self.outgoing_direct()
    }

    pub fn offer(&mut self) -> Option<Cutover> {
        self.proved?;
        if self.pending.is_some() || self.outgoing.is_some() {
            return None;
        }
        let offer = Cutover {
            incarnation: self.last_offer.checked_add(1)?,
            first_sequence: self.last_send.checked_add(1)?,
        };
        self.last_offer = offer.incarnation;
        self.pending = Some(offer);
        Some(offer)
    }

    /// Seeing an offer on the hub does not yet authorize direct ingress.
    pub fn accept_offer(&mut self, offer: Cutover) -> bool {
        if self.proved.is_none() || offer.first_sequence == 0 {
            return false;
        }
        if self.incoming.is_some() && !self.inherited_ingress
            || self.awaiting_ack.is_some() || offer.incarnation <= self.last_peer_offer
        {
            return false;
        }
        // Only an ingress carried from the previous term can be replaced
        // without a FALLBACK. Its ACK might never have reached the peer;
        // leave hub ingress open while the new cutover is acknowledged.
        self.incoming = None;
        self.inherited_ingress = false;
        self.last_peer_offer = offer.incarnation;
        self.awaiting_ack = Some(offer);
        true
    }

    pub(super) fn awaiting_ack(&self) -> Option<Cutover> {
        self.awaiting_ack
    }

    /// This end's own offer that the peer has not acknowledged yet.
    pub(super) fn pending_offer(&self) -> Option<Cutover> {
        self.pending
    }

    /// This end's own offer that is committed as its outgoing direction.
    pub(super) fn outgoing_offer(&self) -> Option<Cutover> {
        self.outgoing
    }

    /// Commit ingress only once the exact ACK is ready for reliable delivery.
    pub fn ack_sealed(&mut self, offer: Cutover) -> bool {
        if self.awaiting_ack != Some(offer) {
            return false;
        }
        self.incoming = self.awaiting_ack.take();
        true
    }

    pub fn acknowledge(&mut self, ack: Cutover) -> bool {
        if self.pending != Some(ack) {
            return false;
        }
        self.outgoing = self.pending.take();
        true
    }

    pub(super) fn next_path(&self) -> Option<Transport> {
        let next = self.last_send.checked_add(1)?;
        Some(match (self.proved, self.outgoing) {
            (Some(route), Some(cutover)) if next >= cutover.first_sequence => Transport::Direct(route),
            _ => Transport::Hub,
        })
    }

    pub fn next_frame(&mut self) -> Option<(u64, Transport)> {
        let path = self.next_path()?;
        self.last_send += 1;
        Some((self.last_send, path))
    }

    pub(super) fn allows_data(&self, seq: u64, transport: Transport) -> bool {
        match transport {
            Transport::Hub => true,
            Transport::Direct(from) => self.proved == Some(from)
                && self.incoming.is_some_and(|cutover| seq >= cutover.first_sequence),
        }
    }

    pub fn accept_data(&mut self, seq: u64, transport: Transport) -> bool {
        self.allows_data(seq, transport) && self.receive.accept(seq)
    }

    /// Switch controls are sealed for one coordinator term. An offer whose
    /// ACK has not been opened, or has not been sealed, when the next term
    /// installs can never complete. Forget both halves so either end can
    /// offer again. The proved route and committed directions stay.
    pub(super) fn term_installed(&mut self) {
        self.pending = None;
        self.awaiting_ack = None;
        self.inherited_ingress = self.incoming.is_some();
    }

    /// A route failure retains send order and the receive deduplication
    /// window. A caller can resend an in-flight frame over the hub unchanged.
    pub fn route_failed(&mut self) {
        self.proved = None;
        self.pending = None;
        self.outgoing = None;
        self.incoming = None;
        self.awaiting_ack = None;
        self.inherited_ingress = false;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_inherited_ingress_accepts_a_replacement_without_fallback() {
        let identity = PairIdentity {
            room: [1; 16],
            pair: [2; 16],
            members: [[3; 16], [4; 16]],
            coordinator_generation: 1,
            roster_generation: 1,
        };
        let mut receiver = PairTransport::new(identity);
        receiver.proved = Some(SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 8));
        let first = Cutover { incarnation: 1, first_sequence: 1 };
        let replacement = Cutover { incarnation: 2, first_sequence: 2 };
        let later = Cutover { incarnation: 3, first_sequence: 3 };

        assert!(receiver.accept_offer(first) && receiver.ack_sealed(first));
        assert!(!receiver.accept_offer(replacement));
        receiver.term_installed();
        assert!(!receiver.accept_offer(first));
        assert!(receiver.accept_offer(replacement) && receiver.ack_sealed(replacement));
        assert!(!receiver.accept_offer(later));
    }

    #[test]
    fn delayed_hub_retry_survives_a_full_window() {
        let mut window = SequenceWindow::default();
        for seq in 2..=64 {
            assert!(window.accept(seq));
        }
        assert!(!window.accept(65));
        assert!(window.accept(1));
        assert!(!window.accept(64));
        assert!(window.accept(65));
        assert!(!window.accept(1));
    }

    #[test]
    fn a_probe_is_bound_to_both_members_direction_and_authority() {
        let identity = PairIdentity {
            room: [1; 16],
            pair: [2; 16],
            coordinator_generation: 3,
            roster_generation: 4,
            members: [[5; 16], [6; 16]],
        };
        let secret = [7; 32];
        let a = ProbeKey::new(identity, identity.members[0], &secret, 1000).unwrap();
        let b = ProbeKey::new(identity, identity.members[1], &secret, 1000).unwrap();
        let challenge = [8; 16];
        let probe = a.encode(Flight::Probe, challenge, [0; 16]).unwrap();
        assert_eq!(b.verify(&probe).unwrap().challenge, challenge);
        assert!(a.verify(&probe).is_none());
        let other = ProbeKey::new(identity, identity.members[1], &secret, 999).unwrap();
        assert!(other.verify(&probe).is_none());
        assert!(ProbeKey::new(identity, [9; 16], &secret, 1000).is_none());

        for identity in [
            PairIdentity {
                coordinator_generation: 4,
                ..identity
            },
            PairIdentity {
                roster_generation: 5,
                ..identity
            },
            PairIdentity {
                pair: [10; 16],
                ..identity
            },
            PairIdentity {
                members: [[4; 16], [6; 16]],
                ..identity
            },
        ] {
            let other = ProbeKey::new(identity, identity.members[1], &secret, 1000).unwrap();
            assert!(other.verify(&probe).is_none());
        }
        for index in 0..probe.len() {
            let mut altered = probe;
            altered[index] ^= 1;
            assert!(b.verify(&altered).is_none());
        }

        let answer = b.encode(Flight::Answer, [9; 16], challenge).unwrap();
        assert_eq!(a.verify(&answer).unwrap().echo, challenge);
        assert!(b.encode(Flight::Answer, [9; 16], [0; 16]).is_none());
        assert!(b.encode(Flight::Probe, [0; 16], [0; 16]).is_none());
    }

    #[test]
    fn routes_need_both_live_challenges_and_recover_a_lost_final_reply() {
        let identity = PairIdentity {
            room: [1; 16],
            pair: [2; 16],
            coordinator_generation: 3,
            roster_generation: 4,
            members: [[5; 16], [6; 16]],
        };
        let secret = [7; 32];
        let socket = |port| SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, port);
        let observed_a = socket(1);
        let observed_b = socket(2);
        let other = socket(3);
        let mut a = RouteProof::new(
            ProbeKey::new(identity, identity.members[0], &secret, 1000).unwrap(),
            [8; 16],
            100,
        )
        .unwrap();
        let mut b = RouteProof::new(
            ProbeKey::new(identity, identity.members[1], &secret, 1000).unwrap(),
            [9; 16],
            100,
        )
        .unwrap();

        let first_from_b = b.probe(1).unwrap();
        let probe = a
            .receive(observed_b, &first_from_b, 2)
            .unwrap()
            .reply
            .unwrap();
        let answer = b.receive(observed_a, &probe, 3).unwrap().reply.unwrap();
        let confirm = a.receive(observed_b, &answer, 4).unwrap().reply.unwrap();
        assert!(b.receive(other, &confirm, 5).is_none());
        assert_eq!(a.route(), None);
        assert_eq!(b.route(), None);
        let lost = b.receive(observed_a, &confirm, 5).unwrap();
        assert_eq!(lost.established, Some(observed_a));
        assert_eq!(b.route(), Some(observed_a));
        assert_eq!(a.route(), None);

        let retry = b.receive(observed_a, &confirm, 6).unwrap();
        assert_eq!(retry.established, None);
        let confirmed = retry.reply.unwrap();
        assert!(a.receive(other, &confirmed, 7).is_none());
        assert_eq!(
            a.receive(observed_b, &confirmed, 7).unwrap().established,
            Some(observed_b)
        );
        assert!(a.receive(observed_b, &confirmed, 8).is_none());
        assert!(b.receive(other, &probe, 9).is_none());
        assert!(b.receive(observed_a, &confirm, 100).is_none());
    }

    #[test]
    fn cutover_is_acknowledged_and_fallback_deduplicates_inflight_packets() {
        let route = SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 7);
        let other = SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 8);
        let identity = PairIdentity {
            room: [1; 16],
            pair: [2; 16],
            coordinator_generation: 3,
            roster_generation: 4,
            members: [[5; 16], [6; 16]],
        };
        let mut tx = PairTransport::new(identity);
        let mut rx = PairTransport::new(identity);
        tx.proved = Some(route);
        rx.proved = Some(route);
        assert_eq!(tx.next_frame(), Some((1, Transport::Hub)));
        let switch = tx.offer().unwrap();
        assert_eq!(switch.first_sequence, 2);
        assert!(rx.accept_offer(switch));
        assert_eq!(tx.next_frame(), Some((2, Transport::Hub)));
        assert!(!rx.accept_data(2, Transport::Direct(route)));
        assert!(rx.accept_data(2, Transport::Hub));
        assert!(rx.ack_sealed(switch));
        assert!(!rx.ack_sealed(switch));
        assert!(tx.acknowledge(switch));
        assert_eq!(tx.next_frame(), Some((3, Transport::Direct(route))));
        assert!(!rx.accept_data(3, Transport::Direct(other)));
        assert!(rx.accept_data(3, Transport::Direct(route)));
        assert!(rx.accept_data(1, Transport::Hub));
        assert!(!rx.accept_data(3, Transport::Hub));
        tx.route_failed();
        rx.route_failed();
        assert_eq!(tx.next_frame(), Some((4, Transport::Hub)));
        assert!(!rx.accept_offer(switch));
        assert!(!rx.accept_data(4, Transport::Direct(route)));
        assert!(rx.accept_data(4, Transport::Hub));
        assert!(!rx.accept_data(4, Transport::Hub));
        tx.proved = Some(route);
        rx.proved = Some(route);
        let replacement = tx.offer().unwrap();
        assert_ne!(replacement.incarnation, switch.incarnation);
        assert!(!tx.acknowledge(switch));
        assert!(!rx.accept_offer(switch));
        assert!(rx.accept_offer(replacement));
        assert!(tx.acknowledge(replacement));
        assert_eq!(tx.next_frame(), Some((5, Transport::Direct(route))));
    }
}
