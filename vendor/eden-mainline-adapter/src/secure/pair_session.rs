//! Single pair transport state shared by the direct and relayed paths.

use std::net::SocketAddrV4;
use std::sync::{Arc, Weak};

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use super::authority_control::{Message, PAYLOAD_MAX, REACHABILITY_COLLECTION};
use super::pair_delivery::Delivery;
use super::pair_handover::{Drain, RetainedPairs, Transfer};
use super::pairs::{
    Cutover, PairIdentity, PairTransport, ProbeAction, ProbeKey, RouteProof, Transport,
};

const HEADER: usize = 40;
const CURRENT: &[u8; 5] = b"EDMT\x02";
const TAG: usize = 16;
const DATA: u8 = 1;
const OFFER: u8 = 2;
const ACCEPT: u8 = 3;
const FALLBACK: u8 = 4;
const DELIVERY_ACK: u8 = 5;
const AUTHORITY: u8 = 6;
const DRAIN_BOUNDARY: u8 = 7;
const DRAIN_ACK: u8 = 8;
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

struct PendingTerm {
    drain: Drain,
    marker: FrameKeys,
    data: FrameKeys,
}

#[derive(Clone, Copy)]
pub struct HandoverFrame {
    transfer: Transfer,
    kind: u8,
    boundary: u64,
    sequence: u64,
}

impl HandoverFrame {
    pub fn is_ack(self) -> bool { self.kind == DRAIN_ACK }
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
    traffic_term: u64,
    pending_term: Option<Box<PendingTerm>>,
    handover_sent: u64,
    handover_seen: u64,
    live_roster: u64,
    delivery: Delivery,
    ack_sent: u64,
    ack_seen: u64,
    control_sent: u64,
    control_seen: u64,
    direct_ended: bool,
    last_direct_evidence_ms: Option<u64>,
    successor_route: Option<Arc<()>>,
    shadow_nonces: Option<Arc<super::shadow_control::ShadowNonces>>,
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
            traffic_term: identity.coordinator_generation,
            pending_term: None,
            handover_sent: 0,
            handover_seen: 0,
            live_roster: identity.roster_generation,
            delivery: Delivery::new(),
            ack_sent: 0,
            ack_seen: 0,
            control_sent: 0,
            control_seen: 0,
            direct_ended: false,
            last_direct_evidence_ms: None,
            successor_route: None,
            shadow_nonces: None,
        })
    }

    pub fn identity(&self) -> PairIdentity {
        PairIdentity {
            coordinator_generation: self.traffic_term,
            roster_generation: self.live_roster,
            ..self.identity
        }
    }

    /// The caller must retain this live session and its transport on the same
    /// socket. A relayed or failed pair cannot be installed as a direct route.
    pub fn successor_route(&mut self) -> Option<super::migration::VerifiedRoute> {
        if self.peer.strong_count() == 0 || self.direct_ended {
            return None;
        }
        let endpoint = self.proof.route()?;
        let identity = self.identity();
        let live = self.successor_route.get_or_insert_with(Default::default);
        Some(super::migration::VerifiedRoute::new(
            identity,
            usize::from(self.side),
            endpoint,
            self.peer.clone(),
            Arc::downgrade(live),
            self.migration.clone(),
            self.shadow_nonces.get_or_insert_with(Default::default).clone(),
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
        if self.peer.strong_count() == 0 || self.direct_ended
            || self.traffic_term != self.identity.coordinator_generation
        {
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
        if self.peer.strong_count() == 0 || self.direct_ended
            || self.traffic_term != self.identity.coordinator_generation
        {
            return None;
        }
        let result = self.proof.receive(from, packet, now_ms);
        if result.as_ref().is_some_and(|action| action.established.is_some())
            && self.transport.proved(&self.proof)
        {
            self.last_direct_evidence_ms = Some(now_ms);
        }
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

    /// Hold application data at the caller without invalidating a proved route.
    pub fn handover_pending(&self) -> bool {
        self.peer.strong_count() != 0 && self.pending_term.is_some()
    }

    pub fn send_blocked(&self) -> bool {
        if self.peer.strong_count() == 0 {
            return false;
        }
        if self.pending_term.is_some() {
            return true;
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

    /// Call once the authenticated replacement carrier is installed. New
    /// data waits for the negotiated boundary; existing datagrams can drain.
    #[inline(never)]
    pub fn begin_handover(&mut self, room: &RetainedPairs) -> bool {
        if self.peer.strong_count() == 0 || self.pending_term.is_some() {
            return false;
        }
        let Some(transfer) = room.transfer(self.identity, self.traffic_term) else { return false };
        let marker = self.term_keys(transfer, b"multi/v6/pair/handover");
        let data = self.term_keys(transfer, b"multi/v6/pair/data");
        self.pending_term = Some(Box::new(PendingTerm {
            drain: Drain::new(transfer, self.delivery.sent_through()),
            marker,
            data,
        }));
        true
    }

    /// Use only on the exact authenticated replacement carrier. Call
    /// handover_queued after the immutable encrypted bytes enter its queue.
    pub fn handover_frame(&self, output: &mut [u8]) -> Option<(HandoverFrame, usize)> {
        let pending = self.pending_term.as_ref()?;
        let (kind, boundary) = if let Some(offer) = pending.drain.offer() {
            (DRAIN_BOUNDARY, offer)
        } else {
            (DRAIN_ACK, pending.drain.ack(self.delivery.received_through())?)
        };
        let transfer = pending.drain.transfer;
        let sequence = self.handover_sent.checked_add(1)?;
        let len = self.seal_term(
            &pending.marker.tx, [kind, 0], (sequence, transfer.term),
            &boundary.to_be_bytes(), output,
        )?;
        Some((HandoverFrame { transfer, kind, boundary, sequence }, len))
    }

    pub fn handover_queued(&mut self, frame: HandoverFrame) -> bool {
        let Some(pending) = self.pending_term.as_mut() else { return false };
        if frame.transfer != pending.drain.transfer
            || self.handover_sent.checked_add(1) != Some(frame.sequence)
        {
            return false;
        }
        if frame.kind == DRAIN_BOUNDARY && pending.drain.offer() == Some(frame.boundary) {
            pending.drain.offer_sent();
        } else if frame.kind == DRAIN_ACK
            && pending.drain.ack(self.delivery.received_through()) == Some(frame.boundary)
        {
            pending.drain.ack_sent();
        } else {
            return false;
        }
        self.handover_sent = frame.sequence;
        true
    }

    /// The caller dispatches this on the replacement control, never the
    /// old hub. The receiver still proves the pair and transfer end to end.
    pub fn receive_handover(&mut self, wire: &[u8]) -> bool {
        let Some(pending) = self.pending_term.as_mut() else { return false };
        if self.peer.strong_count() == 0 || wire.len() != PAIR_OVERHEAD + ACK_BYTES
            || &wire[..5] != CURRENT || wire[6] != self.side ^ 1 || wire[7] != 0
            || wire[8..24] != self.identity.pair
            || wire[32..40] != pending.drain.transfer.term.to_be_bytes()
            || !matches!(wire[5], DRAIN_BOUNDARY | DRAIN_ACK)
        {
            return false;
        }
        let sequence = u64::from_be_bytes(wire[24..32].try_into().expect("checked header"));
        if sequence <= self.handover_seen {
            return false;
        }
        let (header, body) = wire.split_at(HEADER);
        let (body, tag) = body.split_at(ACK_BYTES);
        let mut plaintext = [0; ACK_BYTES];
        if open(&pending.marker.rx, sequence, header, body, tag, &mut plaintext).is_none() {
            return false;
        }
        let boundary = u64::from_be_bytes(plaintext);
        let accepted = if wire[5] == DRAIN_BOUNDARY {
            pending.drain.see_offer(boundary, self.delivery.received_through())
        } else {
            pending.drain.see_ack(boundary)
        };
        if accepted {
            self.handover_seen = sequence;
        }
        accepted
    }

    /// Accept early new-term data on the replacement channel only after the
    /// old prefix drained and this receiver authenticated retirement.
    pub fn open_handover_data(
        &mut self, room: &RetainedPairs, from: Transport, frame: &[u8], output: &mut [u8],
    ) -> Option<PairPacket> {
        let pending = self.pending_term.as_ref()?;
        if self.peer.strong_count() == 0 || !room.retired()
            || room.transfer(self.identity, self.traffic_term) != Some(pending.drain.transfer)
            || !(PAIR_OVERHEAD + 1..=PAIR_OVERHEAD + PAIR_PAYLOAD_MAX).contains(&frame.len())
            || &frame[..5] != CURRENT || frame[5] != DATA || frame[6] != self.side ^ 1
            || frame[7] > RETAINED || frame[8..24] != self.identity.pair
            || frame[32..40] != pending.drain.transfer.term.to_be_bytes()
        {
            return None;
        }
        let sequence = u64::from_be_bytes(frame[24..32].try_into().ok()?);
        let retained = frame[7] == RETAINED;
        if !pending.drain.allows_new(sequence) || !self.transport.allows_data(sequence, from)
            || matches!(from, Transport::Direct(_)) && !retained
        {
            return None;
        }
        let len = frame.len() - PAIR_OVERHEAD;
        let plaintext = output.get_mut(..len)?;
        let (header, tail) = frame.split_at(HEADER);
        let (body, tag) = tail.split_at(len);
        open(&pending.data.rx, sequence, header, body, tag, plaintext)?;
        if self.delivery.receive(sequence, retained) {
            return Some(PairPacket::Data(len));
        }
        plaintext.zeroize();
        None
    }

    pub fn handover_drained(&self) -> bool {
        self.pending_term.as_ref().is_some_and(|pending| pending.drain.complete())
    }

    pub fn cancel_handover(&mut self, room: &RetainedPairs) -> bool {
        if room.retired() || !self.pending_term.as_ref().is_some_and(|pending| {
            room.transfer(self.identity, self.traffic_term) == Some(pending.drain.transfer)
        }) {
            return false;
        }
        self.pending_term = None;
        // A sealed but unqueued boundary may exist in the caller's scratch.
        // Never reuse its directional AEAD sequence after cancellation.
        self.handover_sent = self.handover_sent.saturating_add(1);
        true
    }

    #[inline(never)]
    pub fn install_handover(&mut self, room: &mut RetainedPairs) -> bool {
        let Some(pending) = self.pending_term.as_ref().filter(|pending| pending.drain.complete()) else {
            return false;
        };
        if self.peer.strong_count() == 0 {
            return false;
        }
        let term = pending.drain.transfer;
        let Some(owner) = room.adopt(self.identity, self.traffic_term, term) else { return false };
        let controls = self.term_keys(term, b"multi/v6/pair/switch");
        let ack = self.term_keys(term, b"multi/v6/pair/delivery-ack");
        let authority = self.term_keys(term, b"multi/v6/pair/authority");
        let pending = self.pending_term.take().expect("reserved handover");
        let acknowledged = self.delivery.acknowledge(pending.drain.local_boundary());
        debug_assert!(acknowledged);
        self.peer = owner;
        self.traffic_term = term.term;
        self.live_roster = term.roster;
        self.data = pending.data;
        self.controls = controls;
        self.ack = ack;
        self.authority = authority;
        self.last_direct_evidence_ms = None;
        true
    }

    fn term_keys(&self, transfer: Transfer, label: &[u8]) -> FrameKeys {
        let derive = |direction| {
            let mut key = Zeroizing::new([0; 32]);
            Hkdf::<Sha256>::new(Some(&transfer.digest), &self.migration[..])
                .expand_multi_info(
                    &[label, &self.identity.room, &transfer.term.to_be_bytes(), &transfer.roster.to_be_bytes(), &self.identity.pair,
                        &self.identity.members[0], &self.identity.members[1], &[direction]],
                    &mut key[..],
                ).expect("fixed key length");
            key
        };
        FrameKeys { tx: derive(self.side), rx: derive(self.side ^ 1) }
    }

    /// Carry signed authority messages separately from ordered gameplay.
    /// The caller retries the transaction if the peer is temporarily unreachable.
    pub fn seal_authority(&mut self, payload: &[u8], output: &mut [u8]) -> Option<(Transport, usize)> {
        let message = Message::decode(payload)?;
        if self.peer.strong_count() == 0 || message.kind() >= REACHABILITY_COLLECTION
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

    /// Direct receipt evidence is emitted only after pair authentication.
    pub fn open_at(
        &mut self, from: Transport, frame: &[u8], output: &mut [u8], now_ms: u64,
    ) -> Option<PairPacket> {
        let packet = self.open(from, frame, output)?;
        if matches!(from, Transport::Direct(_))
            && matches!(packet, PairPacket::Data(_) | PairPacket::DeliveryAcknowledged(_))
            && !self.direct_ended
        {
            self.last_direct_evidence_ms = Some(now_ms);
        }
        Some(packet)
    }

    pub fn direct_evidence(&self) -> Option<super::reachability::DirectEvidence> {
        if self.peer.strong_count() == 0 || self.direct_ended {
            return None;
        }
        Some(super::reachability::DirectEvidence::new(
            self.identity, self.traffic_term, self.last_direct_evidence_ms?,
        ))
    }

    pub fn open(&mut self, from: Transport, frame: &[u8], output: &mut [u8]) -> Option<PairPacket> {
        if self.peer.strong_count() == 0
            || !(PAIR_OVERHEAD + 1..=PAIR_OVERHEAD + PAIR_PAYLOAD_MAX).contains(&frame.len())
            || &frame[..5] != CURRENT
            || frame[32..40] != self.traffic_term.to_be_bytes()
            || frame[6] != (self.side ^ 1)
            || frame[8..24] != self.identity.pair
            || frame[7] != 0 && (frame[5] != DATA || frame[7] != RETAINED)
        {
            return None;
        }
        let kind = frame[5];
        // The sequence starts after the pair ID. The same bytes authenticate
        // identically when retransmitted through the hub.
        let sequence = u64::from_be_bytes(frame[24..32].try_into().ok()?);
        if sequence == 0 {
            return None;
        }
        let len = frame.len() - PAIR_OVERHEAD;
        let (header, tail) = frame.split_at(HEADER);
        let (body, tag) = tail.split_at(len);
        if kind == DATA {
            let retained = frame[7] == RETAINED;
            if !self.transport.allows_data(sequence, from)
                || self.pending_term.as_ref().is_some_and(|term| !term.drain.allows_old(sequence))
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
                message.kind() < REACHABILITY_COLLECTION && message.matches_sender(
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
        self.last_direct_evidence_ms = None;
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
        self.seal_term(key, [kind, flags], (sequence, self.traffic_term), payload, output)
    }

    fn seal_term(
        &self, key: &[u8; 32], [kind, flags]: [u8; 2], (sequence, term): (u64, u64),
        payload: &[u8], output: &mut [u8],
    ) -> Option<usize> {
        let output = output.get_mut(..payload.len() + PAIR_OVERHEAD)?;
        let (header, tail) = output.split_at_mut(HEADER);
        header[..5].copy_from_slice(CURRENT);
        header[5] = kind;
        header[6] = self.side;
        header[7] = flags;
        header[8..24].copy_from_slice(&self.identity.pair);
        header[24..32].copy_from_slice(&sequence.to_be_bytes());
        header[32..].copy_from_slice(&term.to_be_bytes());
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
    fn signed_handover_keeps_delivery_and_room_owned_liveness() {
        use super::super::{
            authority::{AuthorityRoster, LeaseAttempt, RosterTransition, Voter},
            member_control::MemberSide,
            migration::{MemberRoute, MigrationState},
            planned_handover::{PlannedHandover, Preparation, Retirement},
            shadow_control::{SHADOW_FRAME_BYTES, ShadowPhase},
        };

        let (mut a, mut b, predecessor_control) = pair();
        let scope = a.identity();
        let chair_id = [4; 16];
        let voter = |id: [u8; 16]| {
            Voter::new(scope.room, id, &mut |out: &mut [u8]| { out.fill(id[0]); Ok(()) }).unwrap()
        };
        let mut chair = voter(chair_id);
        let mut a_voter = voter(scope.members[0]);
        let mut b_voter = voter(scope.members[1]);
        let old = AuthorityRoster::new(scope.room, 4, &[chair.identity(), a_voter.identity(), b_voter.identity()]).unwrap();
        let survivors = AuthorityRoster::new(scope.room, 5, &[a_voter.identity(), b_voter.identity()]).unwrap();
        let local = |last| Ipv4Addr::new(127, 0, 0, last);
        let mut map = [None; 8];
        for (slot, (i, member)) in map.iter_mut().zip([chair_id, scope.members[0], scope.members[1]].into_iter().enumerate()) {
            *slot = Some(MemberRoute { member, virtual_ip: local(i as u8 + 1) });
        }
        let mut snapshot = MigrationState::new((scope.room, 3, 4), 4, None, map).unwrap();
        snapshot.planned_chair = Some(chair_id);
        snapshot.restrict_to_planned();
        snapshot.bind_cohort(old.fingerprint(), Arc::downgrade(&predecessor_control));
        // Each recipient opens and claims its own authenticated snapshot.
        let mut follower_snapshot = MigrationState::decode(&snapshot.encode()).unwrap();
        assert!(follower_snapshot.planned_only());
        follower_snapshot.planned_chair = Some(chair_id);
        follower_snapshot.bind_cohort(old.fingerprint(), Arc::downgrade(&predecessor_control));
        let plan = PlannedHandover { predecessor: &old, survivors: &survivors, candidate: scope.members[0], manifest: [14; 32] };
        let body = plan.retirement_body(&snapshot, &chair).unwrap();
        let prepare = Preparation::sign(body, &chair);
        let retire = Retirement::sign(body, &chair);
        let mut owner_a = RetainedPairs::prepare(&snapshot, &plan, &prepare).unwrap();
        let mut owner_b = RetainedPairs::prepare(&follower_snapshot, &plan, &prepare).unwrap();

        let a_addr = SocketAddrV4::new(local(1), 1);
        let b_addr = SocketAddrV4::new(local(2), 1);
        let probe = a.probe(1).unwrap();
        let answer = b.receive_probe(a_addr, &probe, 2).unwrap().reply.unwrap();
        let confirm = a.receive_probe(b_addr, &answer, 3).unwrap().reply.unwrap();
        let confirmed = b.receive_probe(a_addr, &confirm, 4).unwrap().reply.unwrap();
        assert!(a.receive_probe(b_addr, &confirmed, 5).unwrap().established.is_some());
        let route_a = a.successor_route().unwrap();
        let route_b = b.successor_route().unwrap();
        let mut shadow_a = snapshot.prepare_shadow(&plan, &prepare, scope.members[1], MemberSide::Coordinator, route_a).unwrap();
        let mut shadow_b = follower_snapshot.prepare_shadow(&plan, &prepare, scope.members[1], MemberSide::Member, route_b.clone()).unwrap();
        let mut shadow_wire = [0; SHADOW_FRAME_BYTES];
        assert!(!shadow_a.confirmed(ShadowPhase::Ready));
        assert!(shadow_a.seal(ShadowPhase::Installed, [8; 32], &mut shadow_wire).is_none());
        assert_eq!(shadow_a.seal(ShadowPhase::Ready, [9; 32], &mut shadow_wire), Some(SHADOW_FRAME_BYTES));
        assert!(shadow_a.queued(ShadowPhase::Ready));
        assert!(shadow_b.open(ShadowPhase::Ready, [9; 32], &shadow_wire));
        let mut second_shadow = follower_snapshot.prepare_shadow(&plan, &prepare, scope.members[1], MemberSide::Member, route_b).unwrap();
        assert!(!second_shadow.open(ShadowPhase::Ready, [9; 32], &shadow_wire));
        assert_eq!(shadow_b.seal(ShadowPhase::Ready, [9; 32], &mut shadow_wire), Some(SHADOW_FRAME_BYTES));
        assert!(shadow_a.open(ShadowPhase::Ready, [9; 32], &shadow_wire));
        assert!(shadow_a.confirmed(ShadowPhase::Ready));
        assert!(!shadow_b.confirmed(ShadowPhase::Ready));
        assert!(!shadow_b.queued(ShadowPhase::Installed));
        assert!(shadow_b.seal(ShadowPhase::Ready, [9; 32], &mut shadow_wire).is_none());
        assert!(shadow_b.queued(ShadowPhase::Ready));
        assert!(!shadow_b.queued(ShadowPhase::Ready));
        assert!(shadow_b.confirmed(ShadowPhase::Ready));

        let mut game = [0; PAIR_OVERHEAD + 8];
        let mut out = [0; 64];
        let (_, old_len) = a.seal_data(b"first", &mut game).unwrap();
        let mut ctrl = [0; PAIR_OVERHEAD + ACK_BYTES];
        let send = |from: &mut PairSession, to: &mut PairSession, wire: &mut [u8]| {
            let (mark, len) = from.handover_frame(wire).unwrap();
            assert!(from.handover_queued(mark));
            assert!(to.receive_handover(&wire[..len]));
            assert!(!to.receive_handover(&wire[..len]));
        };
        assert!(a.begin_handover(&owner_a) && b.begin_handover(&owner_b));
        assert!(a.send_blocked() && a.handover_pending());
        let before = a.delivery.sent_through();
        assert!(a.seal_data(b"hold", &mut ctrl).is_none());
        assert_eq!(a.delivery.sent_through(), before);
        assert!(a.successor_route().is_some());
        send(&mut a, &mut b, &mut ctrl);
        send(&mut b, &mut a, &mut ctrl);
        assert!(b.handover_frame(&mut ctrl).is_none());
        assert!(!a.install_handover(&mut owner_a));
        assert_eq!(b.open(Transport::Hub, &game[..old_len], &mut out), Some(PairPacket::Data(5)));
        send(&mut a, &mut b, &mut ctrl);
        send(&mut b, &mut a, &mut ctrl);
        assert!(a.handover_drained() && b.handover_drained());
        assert!(shadow_a.seal(ShadowPhase::Installed, [8; 32], &mut shadow_wire).is_some());
        assert!(shadow_a.queued(ShadowPhase::Installed));
        assert!(shadow_b.open(ShadowPhase::Installed, [8; 32], &shadow_wire));
        assert!(shadow_b.seal(ShadowPhase::Installed, [8; 32], &mut shadow_wire).is_some());
        assert!(shadow_b.queued(ShadowPhase::Installed));
        assert!(shadow_a.open(ShadowPhase::Installed, [8; 32], &shadow_wire));
        assert!(shadow_a.confirmed(ShadowPhase::Installed) && shadow_b.confirmed(ShadowPhase::Installed));
        assert!(chair.register(&old) && a_voter.register(&old) && b_voter.register(&old));
        let change = RosterTransition::new(&old, &survivors).unwrap();
        let chair_vote = chair.vote_transition(&change, 100).unwrap();
        let a_vote = a_voter.vote_transition(&change, 100).unwrap();
        let b_vote = b_voter.vote_transition(&change, 100).unwrap();
        let joint = change.commit(&[chair_vote, a_vote, b_vote], &[a_vote, b_vote]).unwrap();
        assert!(a_voter.install_transition(joint));
        assert!(b_voter.install_transition(joint));
        let attempt = LeaseAttempt::begin(
            &survivors, &a_voter, 4, 1, 110, &mut |out: &mut [u8]| { out.fill(19); Ok(()) },
        ).unwrap();
        let request = attempt.request();
        let votes = [
            a_voter.vote(&survivors, request, 111).unwrap(),
            b_voter.vote(&survivors, request, 111).unwrap(),
        ];
        let lease = attempt.finish(&survivors, &votes, 112).unwrap();
        assert!(follower_snapshot.follow(&mut b_voter, &survivors, (request, &votes), &mut b, 112).is_none());
        let impostor = Retirement::from_bytes(*prepare.as_bytes());
        assert!(follower_snapshot.follow_staged(
            (&mut b_voter, &mut b), &plan, (&prepare, &impostor), (request, &votes), 112, &shadow_b,
        ).is_none());
        let next = snapshot.authorize_staged(
            lease, &a_voter, &plan, (&prepare, &retire), (112, 38_000_112), &[&shadow_a],
        );
        let mut next = next.unwrap();
        let mut follower = follower_snapshot.follow_staged(
            (&mut b_voter, &mut b), &plan, (&prepare, &retire), (request, &votes), 112, &shadow_b,
        ).unwrap();
        assert_eq!(follower.grant().member, scope.members[1]);
        // Compare the two independently derived live controls on an authenticated
        // frame. The same frame cannot open under the standby exporter.
        let coordinator = &mut next.members[0].as_mut().unwrap().control;
        coordinator.seal_shadow(1, 10, &[7; 32], &[6; 32], &mut shadow_wire).unwrap();
        assert!(shadow_b.control.open_shadow(1, 0, &[7; 32], &[6; 32], &shadow_wire).is_none());
        assert!(follower.open_shadow(1, 0, &[7; 32], &[6; 32], &shadow_wire).is_some());
        assert!(!a.install_handover(&mut owner_a));
        assert!(owner_a.accept_retirement(&snapshot, &plan, &retire));
        assert!(owner_b.accept_retirement(&follower_snapshot, &plan, &retire));
        assert!(a.install_handover(&mut owner_a));
        assert!(!a.handover_pending());
        assert_eq!(a.identity().coordinator_generation, 4);
        assert!(b.open(Transport::Hub, &game[..old_len], &mut out).is_none());
        let (_, early) = a.seal_data(b"second", &mut game).unwrap();
        assert!(b.open(Transport::Hub, &game[..early], &mut out).is_none());
        assert_eq!(b.open_handover_data(&owner_b, Transport::Hub, &game[..early], &mut out), Some(PairPacket::Data(6)));
        assert!(b.install_handover(&mut owner_b));
        drop(predecessor_control);
        assert!(!shadow_a.confirmed(ShadowPhase::Installed));
        assert!(!shadow_b.confirmed(ShadowPhase::Installed));
        assert!(b.open(Transport::Hub, &game[..early], &mut out).is_none());
        let (_, live_len) = a.seal_data(b"third", &mut game).unwrap();
        assert_eq!(b.open(Transport::Hub, &game[..live_len], &mut out), Some(PairPacket::Data(5)));
        let mut switch = [0; PAIR_OVERHEAD + SWITCH_BYTES];
        let len = a.offer_direct(&mut switch).unwrap();
        let Some(PairPacket::AcceptedOffer(offer)) = b.open(Transport::Hub, &switch[..len], &mut out) else {
            panic!("retained direct proof did not allow a switch");
        };
        let len = b.acknowledge_direct(offer, &mut switch).unwrap();
        assert_eq!(a.open(Transport::Hub, &switch[..len], &mut out), Some(PairPacket::DirectActive));
        let (path, len) = a.seal_data(b"direct", &mut game).unwrap();
        assert_eq!(path, Transport::Direct(b_addr));
        assert_eq!(b.open(Transport::Direct(a_addr), &game[..len], &mut out), Some(PairPacket::Data(6)));
        owner_b.remove(scope.members[0]);
        assert!(b.seal_data(b"gone", &mut game).is_none());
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

        let mut sealed = [0; PAIR_OVERHEAD + 9];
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
