//! Single pair transport state shared by the direct and relayed paths.

use std::net::SocketAddrV4;
use std::sync::{Arc, Weak};

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use super::authority_control::{Message, PAYLOAD_MAX};
use super::pair_delivery::Delivery;
use super::pairs::{
    Cutover, PairIdentity, PairTransport, ProbeAction, ProbeKey, RouteProof, Transport,
};

const HEADER: usize = 32;
const TAG: usize = 16;
const DATA: u8 = 1;
const OFFER: u8 = 2;
const ACCEPT: u8 = 3;
const FALLBACK: u8 = 4;
const DELIVERY_ACK: u8 = 5;
const AUTHORITY: u8 = 6;
const RETAINED: u8 = 1;
const ACK_BYTES: usize = 8;
const SWITCH_BYTES: usize = 16;
pub const PAIR_OVERHEAD: usize = HEADER + TAG;
pub const PAIR_PAYLOAD_MAX: usize = 1_024;
pub const AUTHORITY_PAYLOAD_MAX: usize = PAYLOAD_MAX;

struct FrameKeys {
    tx: Zeroizing<[u8; 32]>,
    rx: Zeroizing<[u8; 32]>,
}

#[derive(Debug, Eq, PartialEq)]
pub enum PairPacket {
    Data(usize),
    AcceptedOffer(Cutover),
    DirectActive,
    Fallback,
    DeliveryAcknowledged(u64),
    Authority(usize),
}

/// One instance per negotiated pair. Both members keep the hub connection
/// available. Hub retransmissions use the same previously sealed frame.
pub struct PairSession {
    peer: Weak<()>,
    identity: PairIdentity,
    side: u8,
    proof: RouteProof,
    transport: PairTransport,
    controls: FrameKeys,
    data: FrameKeys,
    ack: FrameKeys,
    authority: FrameKeys,
    authority_sent: u64,
    authority_seen: u64,
    migration: Zeroizing<[u8; 32]>,
    migrated_term: u64,
    delivery: Delivery,
    ack_sent: u64,
    ack_seen: u64,
    control_sent: u64,
    control_seen: u64,
    direct_ended: bool,
    successor_route: Option<Arc<()>>,
}

impl PairSession {
    pub(crate) fn new(
        identity: PairIdentity,
        member: [u8; 16],
        secret: &[u8; 32],
        challenge: [u8; 16],
        until_ms: u64,
        lifetime_ms: u32,
        peer: Weak<()>,
    ) -> Option<Self> {
        let key = ProbeKey::new(identity, member, secret, lifetime_ms)?;
        // Bind the authenticated duration. Each endpoint has its own monotonic clock.
        let lifetime = lifetime_ms.to_be_bytes();
        let side = u8::from(member == identity.members[1]);
        let authority = identity.coordinator_generation.to_be_bytes();
        let roster = identity.roster_generation.to_be_bytes();
        let kdf = Hkdf::<Sha256>::new(Some(&identity.room), secret);
        let keys = |label: &[u8]| {
            let derive = |direction| {
                let mut output = Zeroizing::new([0; 32]);
                kdf.expand_multi_info(
                    &[
                        label,
                        &identity.pair,
                        &authority,
                        &roster,
                        &identity.members[0],
                        &identity.members[1],
                        &lifetime,
                        &[direction],
                    ],
                    &mut output[..],
                )
                .expect("fixed key length");
                output
            };
            FrameKeys {
                tx: derive(side),
                rx: derive(side ^ 1),
            }
        };
        let migration = keys(b"multi/v5/pair/migration");
        Some(Self {
            peer,
            identity,
            side,
            proof: RouteProof::new(key, challenge, until_ms)?,
            transport: PairTransport::new(identity),
            controls: keys(b"multi/v5/pair/switch"),
            data: keys(b"multi/v5/pair/data"),
            ack: keys(b"multi/v5/pair/delivery-ack"),
            authority: keys(b"multi/v5/pair/authority"),
            authority_sent: 0,
            authority_seen: 0,
            migration: if side == 0 { migration.tx } else { migration.rx },
            migrated_term: identity.coordinator_generation,
            delivery: Delivery::new(),
            ack_sent: 0,
            ack_seen: 0,
            control_sent: 0,
            control_seen: 0,
            direct_ended: false,
            successor_route: None,
        })
    }

    pub fn identity(&self) -> PairIdentity {
        self.identity
    }

    /// The caller must retain this live session and its transport on the same
    /// socket. A relayed or failed pair cannot be installed as a direct route.
    pub fn successor_route(&mut self) -> Option<super::migration::VerifiedRoute> {
        if self.peer.strong_count() == 0 || self.direct_ended {
            return None;
        }
        let endpoint = self.proof.route()?;
        let live = self.successor_route.get_or_insert_with(Default::default);
        Some(super::migration::VerifiedRoute::new(
            self.identity,
            usize::from(self.side),
            endpoint,
            self.peer.clone(),
            Arc::downgrade(live),
            self.migration.clone(),
        ))
    }

    pub(super) fn advance_migration(&mut self, term: u64) -> bool {
        if term <= self.migrated_term {
            return false;
        }
        self.migrated_term = term;
        true
    }

    pub fn probe(&mut self, now_ms: u64) -> Option<[u8; super::pairs::PROBE_LEN]> {
        if self.peer.strong_count() == 0 || self.direct_ended {
            return None;
        }
        self.proof.probe(now_ms)
    }

    pub fn receive_probe(
        &mut self,
        from: SocketAddrV4,
        packet: &[u8],
        now_ms: u64,
    ) -> Option<ProbeAction> {
        if self.peer.strong_count() == 0 || self.direct_ended {
            return None;
        }
        let result = self.proof.receive(from, packet, now_ms);
        self.transport.proved(&self.proof);
        result
    }

    /// Send the offer over the reliable ordered hub link. It is bound to
    /// a pair, a route incarnation and the first eligible direct sequence.
    pub fn offer_direct(&mut self, output: &mut [u8]) -> Option<usize> {
        if self.peer.strong_count() == 0 || output.len() < SWITCH_BYTES + PAIR_OVERHEAD {
            return None;
        }
        let offer = self.transport.offer()?;
        self.write_control(OFFER, offer, output)
    }

    pub fn acknowledge_direct(&mut self, offer: Cutover, output: &mut [u8]) -> Option<usize> {
        if self.peer.strong_count() == 0 || self.transport.awaiting_ack() != Some(offer) {
            return None;
        }
        let len = self.write_control(ACCEPT, offer, output)?;
        self.transport.ack_sealed(offer).then_some(len)
    }

    /// Change local dispatch immediately. The written control tells the peer
    /// to use hub routing before considering any later switch offer.
    pub fn fallback(&mut self, output: &mut [u8]) -> Option<usize> {
        if self.peer.strong_count() == 0 {
            return None;
        }
        let len = self.write_control(
            FALLBACK,
            Cutover {
                incarnation: 0,
                first_sequence: 0,
            },
            output,
        )?;
        self.end_direct();
        Some(len)
    }

    pub fn awaiting_delivery(&self) -> bool {
        self.peer.strong_count() != 0 && self.delivery.awaiting_ack()
    }

    pub fn send_blocked(&self) -> bool {
        if self.peer.strong_count() == 0 {
            return false;
        }
        match self.transport.next_path() {
            Some(Transport::Direct(_)) => self.delivery.full(),
            Some(Transport::Hub) => self.delivery.next_relay().is_some(),
            None => true,
        }
    }

    /// Once fallback starts, enqueue these frames in sequence on the hub.
    /// The storage stays live until authenticated cumulative acknowledgment.
    pub fn next_relay(&self) -> Option<(u64, &[u8])> {
        if self.peer.strong_count() == 0 || !self.direct_ended {
            return None;
        }
        self.delivery.next_relay()
    }

    pub fn relay_queued(&mut self, sequence: u64) -> bool {
        self.peer.strong_count() != 0 && self.direct_ended && self.delivery.relay_queued(sequence)
    }

    /// Acknowledge only delivered contiguous data. Coalesce every receipt
    /// drained during the caller's current worker turn into one ACK.
    pub fn delivery_ack(&mut self, output: &mut [u8]) -> Option<(Transport, usize)> {
        if self.peer.strong_count() == 0 {
            return None;
        }
        let sequence = self.ack_sent.checked_add(1)?;
        let payload = self.delivery.pending_ack()?.to_be_bytes();
        let size = self.seal(&self.ack.tx, [DELIVERY_ACK, 0], sequence, &payload, output)?;
        self.ack_sent = sequence;
        self.delivery.ack_emitted();
        let path = if self.direct_ended { None } else { self.proof.route() }
            .map_or(Transport::Hub, Transport::Direct);
        Some((path, size))
    }

    pub fn seal_data(&mut self, payload: &[u8], output: &mut [u8]) -> Option<(Transport, usize)> {
        if self.peer.strong_count() == 0 || payload.is_empty()
            || payload.len() > PAIR_PAYLOAD_MAX || self.send_blocked()
        {
            return None;
        }
        let required = payload.len() + PAIR_OVERHEAD;
        if output.len() < required
        {
            return None;
        }
        let mut retained = match self.transport.next_path()? {
            Transport::Hub => None,
            Transport::Direct(_) => Some(self.delivery.reserve_direct(required).ok()?),
        };
        let (sequence, path) = self.transport.next_frame()?;
        let flags = if retained.is_some() { RETAINED } else { 0 };
        let size = self.seal(&self.data.tx, [DATA, flags], sequence, payload, output)?;
        if let Some(frame) = &mut retained {
            frame.copy_from_slice(&output[..size]);
        }
        self.delivery.sent(sequence, retained);
        Some((path, size))
    }

    /// Carry signed authority messages separately from ordered gameplay.
    /// The caller retries the transaction if the peer is temporarily unreachable.
    pub fn seal_authority(&mut self, payload: &[u8], output: &mut [u8]) -> Option<(Transport, usize)> {
        let message = Message::decode(payload)?;
        if self.peer.strong_count() == 0
            || !message.matches_sender(
                self.identity.room, self.identity.members[usize::from(self.side)], false,
            )
        {
            return None;
        }
        let path = self.proof.route().filter(|_| !self.direct_ended)
            .map_or(Transport::Hub, Transport::Direct);
        let sequence = self.authority_sent.checked_add(1)?;
        let size = self.seal(&self.authority.tx, [AUTHORITY, 0], sequence, payload, output)?;
        self.authority_sent = sequence;
        Some((path, size))
    }

    pub fn open(&mut self, from: Transport, frame: &[u8], output: &mut [u8]) -> Option<PairPacket> {
        if self.peer.strong_count() == 0
            || !(PAIR_OVERHEAD + 1..=PAIR_OVERHEAD + PAIR_PAYLOAD_MAX).contains(&frame.len())
            || &frame[..5] != b"EDMT\x01"
            || frame[6] != (self.side ^ 1)
            || frame[8..24] != self.identity.pair
            || frame[7] != 0 && (frame[5] != DATA || frame[7] != RETAINED)
        {
            return None;
        }
        let kind = frame[5];
        // The sequence starts after the pair ID. The same bytes authenticate
        // identically when retransmitted through the hub.
        let sequence = u64::from_be_bytes(frame[24..HEADER].try_into().ok()?);
        if sequence == 0 {
            return None;
        }
        let len = frame.len() - PAIR_OVERHEAD;
        let (header, tail) = frame.split_at(HEADER);
        let (body, tag) = tail.split_at(len);
        if kind == DATA {
            let retained = frame[7] == RETAINED;
            if !self.transport.allows_data(sequence, from)
                || matches!(from, Transport::Direct(_)) && !retained
            {
                return None;
            }
            let plaintext = output.get_mut(..len)?;
            open(&self.data.rx, sequence, header, body, tag, plaintext)?;
            if self.delivery.receive(sequence, retained) {
                return Some(PairPacket::Data(len));
            }
            plaintext.zeroize();
            return None;
        }
        if kind == DELIVERY_ACK {
            if len != ACK_BYTES || sequence <= self.ack_seen
                || matches!(from, Transport::Direct(source)
                    if self.direct_ended || self.proof.route() != Some(source))
            {
                return None;
            }
            let mut plaintext = [0; ACK_BYTES];
            open(&self.ack.rx, sequence, header, body, tag, &mut plaintext)?;
            let delivered = u64::from_be_bytes(plaintext);
            if !self.delivery.acknowledge(delivered) {
                return None;
            }
            self.ack_seen = sequence;
            return Some(PairPacket::DeliveryAcknowledged(delivered));
        }
        if kind == AUTHORITY {
            if len > AUTHORITY_PAYLOAD_MAX || sequence <= self.authority_seen
                || matches!(from, Transport::Direct(source)
                    if self.direct_ended || self.proof.route() != Some(source))
            {
                return None;
            }
            let plaintext = output.get_mut(..len)?;
            open(&self.authority.rx, sequence, header, body, tag, plaintext)?;
            if !Message::decode(plaintext).is_some_and(|message| {
                message.matches_sender(
                    self.identity.room, self.identity.members[usize::from(self.side ^ 1)], false,
                )
            }) {
                plaintext.zeroize();
                return None;
            }
            self.authority_seen = sequence;
            return Some(PairPacket::Authority(len));
        }
        if from != Transport::Hub || sequence <= self.control_seen || len != SWITCH_BYTES {
            return None;
        }
        let mut plain = [0; SWITCH_BYTES];
        open(&self.controls.rx, sequence, header, body, tag, &mut plain)?;
        let offer = Cutover {
            incarnation: u64::from_be_bytes(plain[..8].try_into().ok()?),
            first_sequence: u64::from_be_bytes(plain[8..].try_into().ok()?),
        };
        let event = match kind {
            OFFER if self.transport.accept_offer(offer) => {
                PairPacket::AcceptedOffer(offer)
            }
            ACCEPT if self.transport.acknowledge(offer) => PairPacket::DirectActive,
            FALLBACK if plain == [0; SWITCH_BYTES] => {
                self.end_direct();
                PairPacket::Fallback
            }
            _ => return None,
        };
        self.control_seen = sequence;
        Some(event)
    }

    fn end_direct(&mut self) {
        self.direct_ended = true;
        self.successor_route = None;
        self.transport.route_failed();
    }

    fn write_control(&mut self, kind: u8, offer: Cutover, output: &mut [u8]) -> Option<usize> {
        let sequence = self.control_sent.checked_add(1)?;
        let mut payload = [0; SWITCH_BYTES];
        payload[..8].copy_from_slice(&offer.incarnation.to_be_bytes());
        payload[8..].copy_from_slice(&offer.first_sequence.to_be_bytes());
        let size = self.seal(&self.controls.tx, [kind, 0], sequence, &payload, output)?;
        self.control_sent = sequence;
        Some(size)
    }

    fn seal(
        &self,
        key: &[u8; 32],
        [kind, flags]: [u8; 2],
        sequence: u64,
        payload: &[u8],
        output: &mut [u8],
    ) -> Option<usize> {
        let output = output.get_mut(..payload.len() + PAIR_OVERHEAD)?;
        let (header, tail) = output.split_at_mut(HEADER);
        header[..5].copy_from_slice(b"EDMT\x01");
        header[5] = kind;
        header[6] = self.side;
        header[7] = flags;
        header[8..24].copy_from_slice(&self.identity.pair);
        header[24..HEADER].copy_from_slice(&sequence.to_be_bytes());
        let (body, tag) = tail.split_at_mut(payload.len());
        body.copy_from_slice(payload);
        let value = ChaCha20Poly1305::new(key.into())
            .encrypt_inout_detached(&nonce(sequence), header, body.into())
            .ok()?;
        tag.copy_from_slice(&value);
        Some(output.len())
    }
}

fn nonce(sequence: u64) -> Nonce {
    let mut value = Nonce::default();
    value[4..].copy_from_slice(&sequence.to_be_bytes());
    value
}

fn open(
    key: &[u8; 32],
    sequence: u64,
    header: &[u8],
    body: &[u8],
    tag: &[u8],
    output: &mut [u8],
) -> Option<()> {
    output.copy_from_slice(body);
    if ChaCha20Poly1305::new(key.into())
        .decrypt_inout_detached(
            &nonce(sequence),
            header,
            output.into(),
            &Tag::try_from(tag).ok()?,
        )
        .is_err()
    {
        output.zeroize();
        return None;
    }
    Some(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure::authority_control::LEASE_VOTE;
    use std::net::Ipv4Addr;

    use std::sync::Arc;

    fn pair() -> (PairSession, PairSession, Arc<()>) {
        let live = Arc::new(());
        let id = PairIdentity {
            room: [1; 16],
            pair: [2; 16],
            coordinator_generation: 3,
            roster_generation: 4,
            members: [[5; 16], [6; 16]],
        };
        (
            PairSession::new(id, id.members[0], &[7; 32], [8; 16], 1_000, 1000, Arc::downgrade(&live)).unwrap(),
            PairSession::new(id, id.members[1], &[7; 32], [9; 16], 1_000, 1000, Arc::downgrade(&live)).unwrap(),
            live,
        )
    }

    #[test]
    fn election_payloads_use_an_independent_authenticated_sequence() {
        let (mut sender, mut receiver, live) = pair();
        let mut authority = [0; PAIR_OVERHEAD + AUTHORITY_PAYLOAD_MAX];
        let mut game = [0; PAIR_OVERHEAD + 4];
        let mut out = [0; AUTHORITY_PAYLOAD_MAX];
        let from = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
        let mut body = [0; 112];
        body[32..48].copy_from_slice(&sender.identity.members[usize::from(sender.side)]);
        let mut vote = [0; 120];
        let len = Message::encode(LEASE_VOTE, &body, &mut vote).unwrap();
        assert!(sender.seal_authority(b"vote", &mut authority).is_none());
        assert_eq!(len, vote.len());
        let (path, count) = sender.seal_authority(&vote, &mut authority).unwrap();
        assert_eq!(path, Transport::Hub);
        assert!(receiver.open(Transport::Direct(from), &authority[..count], &mut out).is_none());
        authority[count - 1] ^= 1;
        assert!(receiver.open(path, &authority[..count], &mut out).is_none());
        authority[count - 1] ^= 1;
        assert_eq!(receiver.open(path, &authority[..count], &mut out), Some(PairPacket::Authority(vote.len())));
        assert_eq!(&out[..vote.len()], &vote);
        assert!(receiver.open(path, &authority[..count], &mut out).is_none());
        let (_, count) = sender.seal_data(b"play", &mut game).unwrap();
        assert_eq!(receiver.open(path, &game[..count], &mut out), Some(PairPacket::Data(4)));
        assert_eq!(&out[..4], b"play");
        drop(live);
        assert!(sender.seal_authority(&vote, &mut authority).is_none());
    }

    #[test]
    fn prior_cohort_cannot_use_a_pair_carrier() {
        use crate::secure::authority_control::PRIOR_COHORT;

        let (mut sender, mut receiver, _live) = pair();
        let mut body = [2; 57];
        body[..8].copy_from_slice(&1u64.to_be_bytes());
        body[8] = 1;
        let mut prior = [0; 65];
        assert_eq!(Message::encode(PRIOR_COHORT, &body, &mut prior), Some(65));
        let mut frame = [0; PAIR_OVERHEAD + 65];
        assert!(sender.seal_authority(&prior, &mut frame).is_none());
        let len = sender.seal(&sender.authority.tx, [AUTHORITY, 0], 1, &prior, &mut frame).unwrap();
        let mut out = [u8::MAX; 65];
        assert!(receiver.open(Transport::Hub, &frame[..len], &mut out).is_none());
        assert_eq!(out, [0; 65]);
    }

    #[test]
    fn lifetime_is_part_of_data_and_switch_context() {
        let (a, _, live) = pair();
        let id = a.identity;
        let b = PairSession::new(id, id.members[1], &[7; 32], [9; 16], 1_000, 999, Arc::downgrade(&live)).unwrap();
        assert!(a.data.tx[..] != b.data.rx[..]);
        assert!(a.controls.tx[..] != b.controls.rx[..]);
    }

    #[test]
    fn proved_reflexive_pair_switches_then_deduplicates_fallback() {
        let (mut a, mut b, _live) = pair();
        let a_actual = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7);
        let b_actual = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8);
        let false_source = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9);
        let mut switch = [0; SWITCH_BYTES + PAIR_OVERHEAD];
        assert!(a.offer_direct(&mut switch).is_none());

        let probe = a.probe(1).unwrap();
        let answer = b.receive_probe(a_actual, &probe, 2).unwrap().reply.unwrap();
        let confirm = a
            .receive_probe(b_actual, &answer, 3)
            .unwrap()
            .reply
            .unwrap();
        let confirmed = b
            .receive_probe(a_actual, &confirm, 4)
            .unwrap()
            .reply
            .unwrap();
        assert_eq!(
            a.receive_probe(b_actual, &confirmed, 5)
                .unwrap()
                .established,
            Some(b_actual)
        );

        let length = a.offer_direct(&mut switch).unwrap();
        let mut plain = [0; 64];
        let PairPacket::AcceptedOffer(offer) = b
            .open(Transport::Hub, &switch[..length], &mut plain)
            .unwrap()
        else {
            panic!("offer did not authorize a route");
        };
        assert!(b.acknowledge_direct(offer, &mut []).is_none());
        assert!(!b.transport.allows_data(offer.first_sequence, Transport::Direct(a_actual)));
        let length = b.acknowledge_direct(offer, &mut switch).unwrap();
        assert_eq!(
            a.open(Transport::Hub, &switch[..length], &mut plain),
            Some(PairPacket::DirectActive)
        );

        let mut sealed = [0; 64];
        let (path, len) = a.seal_data(b"one frame", &mut sealed).unwrap();
        assert_eq!(path, Transport::Direct(b_actual));
        assert!(b
            .open(Transport::Direct(false_source), &sealed[..len], &mut plain)
            .is_none());
        let mut changed = sealed;
        changed[HEADER] ^= 1;
        assert!(b
            .open(Transport::Direct(a_actual), &changed[..len], &mut plain)
            .is_none());
        assert_eq!(
            b.open(Transport::Direct(a_actual), &sealed[..len], &mut plain),
            Some(PairPacket::Data(9))
        );
        assert_eq!(&plain[..9], b"one frame");
        assert!(a.awaiting_delivery());
        let mut ack = [0; ACK_BYTES + PAIR_OVERHEAD];
        let (path, ack_size) = b.delivery_ack(&mut ack).unwrap();
        assert_eq!(path, Transport::Direct(a_actual));
        assert!(a.open(Transport::Direct(false_source), &ack[..ack_size], &mut plain).is_none());
        let mut invalid_ack = ack;
        invalid_ack[HEADER] ^= 1;
        assert!(a.open(Transport::Direct(b_actual), &invalid_ack[..ack_size], &mut plain).is_none());
        assert_eq!(a.open(Transport::Direct(b_actual), &ack[..ack_size], &mut plain),
            Some(PairPacket::DeliveryAcknowledged(1)));
        assert!(!a.awaiting_delivery());

        assert!(a.fallback(&mut []).is_none());
        let (path, len2) = a.seal_data(b"in flight", &mut changed).unwrap();
        assert_eq!(path, Transport::Direct(b_actual));
        let mut later = [0; 64];
        let (_, later_len) = a.seal_data(b"later", &mut later).unwrap();
        assert!(b.open(Transport::Direct(a_actual), &later[..later_len], &mut plain).is_none());
        let fallback = a.fallback(&mut switch).unwrap();
        assert_eq!(
            b.open(Transport::Hub, &switch[..fallback], &mut plain),
            Some(PairPacket::Fallback)
        );
        assert!(b.open(Transport::Hub, &sealed[..len], &mut plain).is_none());
        assert!(a.send_blocked());
        let (seq, lost) = a.next_relay().unwrap();
        assert_eq!(lost, &changed[..len2]);
        assert_eq!(b.open(Transport::Hub, lost, &mut plain), Some(PairPacket::Data(9)));
        assert_eq!(&plain[..9], b"in flight");
        assert!(a.relay_queued(seq));
        let (seq, retried) = a.next_relay().unwrap();
        assert_eq!(retried, &later[..later_len]);
        assert_eq!(b.open(Transport::Hub, retried, &mut plain), Some(PairPacket::Data(5)));
        assert_eq!(&plain[..5], b"later");
        assert!(a.relay_queued(seq));
        assert!(!a.send_blocked());
        assert!(a.awaiting_delivery());
        let (path, ack_size) = b.delivery_ack(&mut ack).unwrap();
        assert_eq!(path, Transport::Hub);
        assert_eq!(a.open(Transport::Hub, &ack[..ack_size], &mut plain),
            Some(PairPacket::DeliveryAcknowledged(3)));
        assert!(!a.awaiting_delivery());
        assert!(b.open(Transport::Hub, &changed[..len2], &mut plain).is_none());
        assert!(a.receive_probe(b_actual, &confirmed, 7).is_none());
        assert!(a.offer_direct(&mut switch).is_none());
        let (path, len) = a.seal_data(b"two", &mut sealed).unwrap();
        assert_eq!(path, Transport::Hub);
        assert_eq!(
            b.open(Transport::Hub, &sealed[..len], &mut plain),
            Some(PairPacket::Data(3))
        );
    }
}
