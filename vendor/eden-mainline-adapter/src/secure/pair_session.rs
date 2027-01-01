//! Single pair transport state shared by the direct and relayed paths.

use std::net::SocketAddrV4;
use std::sync::{Arc, Weak, atomic::{AtomicBool, Ordering}};

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use super::authority_control::{Message, PAYLOAD_MAX, REACHABILITY_COLLECTION};
use super::pair_delivery::Delivery;
use super::pair_stream::{StreamLane, StreamState};
use super::pair_handover::{Drain, RetainedPairs, Transfer};
use super::member_control::MemberControl;
use super::pairs::{
    Cutover, PairIdentity, PairTransport, ProbeAction, ProbeKey, RouteProof, Transport,
};

use super::recovery::{DirectRecovery, RecoverySend, RecoverySends, Scope};
use super::relay::TICK_MS;
use super::reachability::{Collection, DIRECT_EVIDENCE_MS, DirectEvidence, HandoverAsk, proof::Check};
use super::Entropy;

const HEADER: usize = 40;
pub(super) const CURRENT: &[u8; 5] = b"EDMT\x02";
const TAG: usize = 16;
pub(super) const DATA: u8 = 1;
pub(super) const OFFER: u8 = 2;
pub(super) const ACCEPT: u8 = 3;
pub(super) const FALLBACK: u8 = 4;
pub(super) const DELIVERY_ACK: u8 = 5;
pub(super) const AUTHORITY: u8 = 6;
pub(super) const DRAIN_BOUNDARY: u8 = 7;
pub(super) const DRAIN_ACK: u8 = 8;
pub(super) const STREAM: u8 = 9;
const STREAM_PROBE: u8 = 1;
const RETAINED: u8 = 1;
pub(super) const ACK_BYTES: usize = 8;
const SWITCH_BYTES: usize = 16;
pub const PAIR_OVERHEAD: usize = HEADER + TAG;
pub const PAIR_PAYLOAD_MAX: usize = 1_024;
pub const STREAM_PAYLOAD_MAX: usize = PAIR_PAYLOAD_MAX - ACK_BYTES;
pub const STREAM_OVERHEAD: usize = PAIR_OVERHEAD + ACK_BYTES;
pub const AUTHORITY_PAYLOAD_MAX: usize = PAYLOAD_MAX;

struct FrameKeys {
    tx: Zeroizing<[u8; 32]>,
    rx: Zeroizing<[u8; 32]>,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum StreamSend {
    Data,
    Ack,
    PendingAck,
    Probe,
}

struct Stream {
    keys: FrameKeys,
    state: StreamState,
}

impl Stream {
    fn new(keys: FrameKeys) -> Self {
        Self { keys, state: StreamState::default() }
    }
}

struct PendingTerm {
    drain: Drain,
    marker: FrameKeys,
    data: FrameKeys,
    stream: Stream,
    retirement: Weak<AtomicBool>,
}

impl PendingTerm {
    fn retired(&self) -> bool {
        self.retirement.upgrade().is_some_and(|retire| retire.load(Ordering::Relaxed))
    }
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
    /// A live direct stream payload. Zero is feedback and carries no room packet.
    Stream(usize),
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
    stream: Stream,
    stream_holds: u64,
    stream_last_sent: Option<u64>,
    /// After a completion on the peer's direct stream (co8): reliable frames
    /// follow the ones already given to the hub over the hub until the peer has
    /// acknowledged this one, the last sent via the hub (R797). The peer, direct
    /// again itself, acknowledges hub-carried frames too.
    hub_first_through: Option<u64>,
    /// The first sequence of our first offer since the last fallback.
    first_offered: Option<u64>,
    /// That completion has not been told to the caller yet: the completing
    /// open returned the stream frame (`take_direct_active`, or the late ACCEPT).
    direct_active_due: bool,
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
    direct_rtt_ms: u16,
    last_direct_evidence_ms: Option<u64>,
    recovery: Option<Box<DirectRecovery>>,
    handover_check: Option<Box<Check>>,
    last_direct_endpoint: Option<SocketAddrV4>,
    blocked_direct: bool,
    relay_grant: (u64, u64, u64),
    relay_standby: (u64, u64, u64),
    /// A pair with the room's creator ends with its term: a hand-over
    /// never carries it into the next one.
    creator_pair: bool,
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
            stream: Stream::new(keys(b"multi/v5/pair/stream")),
            stream_holds: 0,
            stream_last_sent: None,
            hub_first_through: None,
            first_offered: None,
            direct_active_due: false,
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
            direct_rtt_ms: 0,
            last_direct_evidence_ms: None,
            recovery: None,
            handover_check: None,
            last_direct_endpoint: None,
            blocked_direct: super::relay::blocks_direct(identity.members),
            relay_grant: (0, 0, 0),
            relay_standby: (0, 0, 0),
            creator_pair: false,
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

    pub(super) fn relay_leg_live(&self) -> bool {
        !self.direct_ended && self.peer.strong_count() != 0 && self.transport.both_direct()
    }

    /// Last unambiguous direct proof turnaround for the current live leg.
    /// Includes peer control processing and dispatch. Zero means absent.
    /// Fixed for the leg, however long the match. Gameplay and ACKs do
    /// not refresh it. Fallback clears it until recovery proves a new
    /// leg and both cutovers finish. Same-tick samples round up to one.
    pub fn relay_leg_rtt_ms(&self) -> u16 {
        if self.relay_leg_live() { self.direct_rtt_ms } else { 0 }
    }

    /// The witness borrows the current direct leg. Relay forwarding cannot
    /// keep a detached copy of a member's old peer tuple.
    pub fn relay_leg(&mut self) -> Option<super::relay::DirectLeg<'_>> {
        if !self.relay_leg_live() {
            return None;
        }
        let endpoint = self.transport.endpoint()?;
        self.successor_route.get_or_insert_with(Default::default);
        Some(super::relay::DirectLeg::new(self, self.identity(), self.side, endpoint))
    }

    pub(super) fn relay_lifetime(&self) -> Option<Weak<()>> {
        self.relay_leg_live().then(|| Arc::downgrade(self.successor_route.as_ref().expect("proved leg")))
    }

    /// The caller must retain this live session and its transport on the same
    /// socket. A relayed or failed pair cannot be installed as a direct route.
    pub fn successor_route(&mut self) -> Option<super::migration::VerifiedRoute> {
        if self.peer.strong_count() == 0 || self.direct_ended {
            return None;
        }
        let endpoint = self.transport.endpoint()?;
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
        if self.blocked_direct || self.peer.strong_count() == 0 || self.direct_ended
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
        if self.blocked_direct || self.peer.strong_count() == 0 || self.direct_ended
            || self.traffic_term != self.identity.coordinator_generation
        {
            return None;
        }
        let result = self.proof.receive(from, packet, now_ms);
        if result.as_ref().is_some_and(|action| action.established.is_some())
            && self.transport.proved(&self.proof)
        {
            self.last_direct_evidence_ms = Some(now_ms);
            self.last_direct_endpoint = self.transport.endpoint();
            self.direct_rtt_ms = self.proof.measured_rtt_ms(now_ms);
        }
        result
    }

    /// Arm an exact direct leg for an authenticated planned collection. A
    /// fresh endpoint can echo the other side's challenge without initiating
    /// traffic of its own. This does not affect the data transport or its RTT.
    #[inline(never)]
    pub fn arm_handover_reachability(
        &mut self, ask: &HandoverAsk,
        now_ms: u64, entropy: &mut impl Entropy,
    ) -> bool {
        if !self.relay_leg_live() || self.blocked_direct || self.pending_term.is_some()
            || !ask.authorizes(self.identity(), self.side, now_ms)
            || self.handover_check.as_ref().is_some_and(|check| check.collection() == ask.collection())
        {
            return false;
        }
        let Some(endpoint) = self.transport.endpoint() else { return false };
        let stale = self.last_direct_evidence_ms.and_then(|at| now_ms.checked_sub(at))
            .is_none_or(|age| age > DIRECT_EVIDENCE_MS);
        let Some(check) = Check::new(ask, self.identity, self.side, &self.migration, endpoint, stale, entropy)
        else { return false };
        self.handover_check = Some(Box::new(check));
        true
    }

    fn accepts_handover_check(&self, from: SocketAddrV4, now_ms: u64) -> bool {
        self.relay_leg_live() && !self.blocked_direct && self.pending_term.is_none()
            && self.transport.endpoint() == Some(from)
            && self.handover_check.as_ref().is_some_and(|check| {
                check.accepts(self.traffic_term, self.live_roster, from, now_ms)
            })
    }

    /// Consume a challenge or echo only on the existing proved direct tuple.
    /// An unsolicited packet never opens state and a duplicate never sends.
    pub fn receive_handover_reachability(&mut self, from: SocketAddrV4, wire: &[u8], now_ms: u64) -> bool {
        if !self.accepts_handover_check(from, now_ms) {
            return false;
        }
        self.handover_check.as_mut().is_some_and(|check| check.receive(wire, now_ms))
    }

    /// Poll behind gameplay and admission and use the same physical room
    /// allowance as direct recovery. Attempt the returned datagram once.
    pub fn poll_handover_reachability(&mut self, room: &mut RecoverySends, now_ms: u64) -> Option<RecoverySend> {
        let endpoint = self.transport.endpoint()?;
        if !self.accepts_handover_check(endpoint, now_ms) {
            return None;
        }
        let check = self.handover_check.as_mut()?;
        if !check.pending() || !room.available(now_ms) {
            return None;
        }
        let recovery = self.recovery.get_or_insert_with(|| Box::new(DirectRecovery::for_proved_route(now_ms)));
        recovery.charge_handover_proof(room, now_ms).then(|| check.send()).flatten()
    }

    /// A survivor can file its report when no checked pair is still waiting
    /// for an echo. Keep the ask live to answer peers until collection end.
    pub fn handover_reachability_pending(&self, ask: &HandoverAsk, now_ms: u64) -> bool {
        self.transport.endpoint().is_some_and(|endpoint| self.accepts_handover_check(endpoint, now_ms))
            && self.handover_check.as_ref().is_some_and(|check| {
                check.collection() == ask.collection() && check.awaiting_observation()
            })
    }

    pub(super) fn evidence_for_collection(&self, collection: Collection, now_ms: u64) -> Option<DirectEvidence> {
        let checked = self.transport.endpoint().filter(|&endpoint| self.accepts_handover_check(endpoint, now_ms))
            .and(self.handover_check.as_ref())
            .filter(|check| check.collection() == collection)
            .and_then(|check| check.observed_ms());
        checked.map(|observed| DirectEvidence::new(self.identity, self.traffic_term, observed))
            .or_else(|| self.direct_evidence())
    }

    fn recovery_scope(&self) -> Scope {
        Scope {
            // The transport keeps its original pair identity across rollover.
            // The proof key and wire header bind the current term separately.
            identity: self.identity,
            side: self.side,
            term: self.traffic_term,
            roster: self.live_roster,
        }
    }

    fn recovery_admitted(&self) -> bool {
        !self.blocked_direct && self.direct_ended && self.peer.strong_count() != 0
            && self.pending_term.is_none()
    }

    fn expire_recovery(&mut self, scope: Scope, now_ms: u64) {
        if self.recovery.as_mut().is_some_and(|state| state.expire(scope, now_ms)) {
            self.transport.route_failed();
        }
    }

    /// Poll only when the physical socket has a spare send opportunity and
    /// the fallback carrier is live. One room budget is shared by every pair.
    /// Attempt the returned datagram immediately; a failed send uses this
    /// slot and the round can recover normally. Do not enqueue another copy.
    pub fn poll_direct_recovery(
        &mut self, room: &mut RecoverySends, candidate: Option<SocketAddrV4>,
        now_ms: u64, entropy: &mut impl Entropy,
    ) -> Option<RecoverySend> {
        if !self.recovery_admitted() {
            return None;
        }
        let scope = self.recovery_scope();
        self.expire_recovery(scope, now_ms);
        let candidate = candidate.or(self.last_direct_endpoint)
            .unwrap_or_else(|| SocketAddrV4::new(std::net::Ipv4Addr::UNSPECIFIED, 0));
        let recovery = self.recovery.get_or_insert_with(|| Box::new(DirectRecovery::new(now_ms)));
        let send = recovery.next(scope, &self.migration, candidate, room, now_ms, entropy)?;
        if let Some(proof) = recovery.proof() {
            self.transport.proved(proof);
        }
        Some(send)
    }

    /// Receive a recovery probe from the room socket after its scope filter.
    /// Authenticated source changes remain provisional through the proof;
    /// the caller still uses the fallback carrier until the ordered cutover.
    pub fn receive_direct_recovery(
        &mut self, from: SocketAddrV4, packet: &[u8], now_ms: u64, entropy: &mut impl Entropy,
    ) -> bool {
        if !self.recovery_admitted() {
            return false;
        }
        let scope = self.recovery_scope();
        self.expire_recovery(scope, now_ms);
        // Do not allocate on unsolicited input. The worker arms recovery in
        // its normal spare polling pass before handling this route's probes.
        let Some(recovery) = self.recovery.as_mut() else { return false };
        if recovery.receive(scope, &self.migration, from, packet, now_ms, entropy).is_none() {
            return false;
        }
        if let Some(proof) = recovery.proof() {
            self.transport.proved(proof);
        }
        true
    }

    /// Send the offer over the reliable ordered hub link. It is bound to
    /// a pair, a route incarnation and the first eligible direct sequence.
    pub fn offer_direct(&mut self, output: &mut [u8]) -> Option<usize> {
        if self.peer.strong_count() == 0 || output.len() < SWITCH_BYTES + PAIR_OVERHEAD
            || self.direct_ended && (self.delivery.next_relay().is_some()
                || self.side != 0 && !self.transport.incoming_direct())
        {
            return None;
        }
        let offer = self.transport.offer()?;
        self.first_offered.get_or_insert(offer.first_sequence);
        self.write_control(OFFER, offer, output)
    }

    pub fn acknowledge_direct(&mut self, offer: Cutover, output: &mut [u8]) -> Option<usize> {
        if self.peer.strong_count() == 0 || self.transport.awaiting_ack() != Some(offer) {
            return None;
        }
        let len = self.write_control(ACCEPT, offer, output)?;
        if !self.transport.ack_sealed(offer) {
            return None;
        }
        self.complete_recovery();
        Some(len)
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

    /// True exactly once after the peer's direct stream completed this end's
    /// return to direct (`complete_on_peer_stream`). That open returns the
    /// stream frame, so it cannot also return `DirectActive`: the caller asks
    /// here after an opened stream frame and treats true as `DirectActive`.
    pub fn take_direct_active(&mut self) -> bool {
        std::mem::take(&mut self.direct_active_due)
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
        // During recovery one direction can already be active while the
        // reverse offer is still in flight. Keep new direct frames retained
        // for failure, but don't also dispatch them on a healthy hub.
        if self.peer.strong_count() == 0 || !self.direct_ended || self.transport.outgoing_direct() {
            return None;
        }
        self.delivery.next_relay()
    }

    pub fn relay_queued(&mut self, sequence: u64) -> bool {
        self.peer.strong_count() != 0 && self.direct_ended && !self.transport.outgoing_direct()
            && self.delivery.relay_queued(sequence)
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
        let path = self.transport.endpoint().filter(|_| !self.direct_ended)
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
        if self.hub_first_through.is_some_and(|through| self.delivery.acknowledged_through() >= through) {
            self.hub_first_through = None;
        }
        let hub_first = self.hub_first_through.is_some();
        let mut retained = match self.transport.next_path()? {
            Transport::Hub => None,
            Transport::Direct(_) if hub_first => None,
            Transport::Direct(_) => Some(self.delivery.reserve_direct(required).ok()?),
        };
        let (sequence, path) = self.transport.next_frame()?;
        let path = if hub_first { Transport::Hub } else { path };
        let flags = if retained.is_some() { RETAINED } else { 0 };
        let size = self.seal(&self.data.tx, [DATA, flags], sequence, payload, output)?;
        if let Some(frame) = &mut retained {
            frame.copy_from_slice(&output[..size]);
        }
        self.delivery.sent(sequence, retained);
        if hub_first {
            // A direct frame may go only once the peer has every hub frame before it.
            self.hub_first_through = Some(sequence);
        }
        Some((path, size))
    }

    pub(super) fn mark_creator_pair(&mut self) {
        self.creator_pair = true;
    }

    #[cfg(test)]
    pub(super) fn is_creator_pair(&self) -> bool {
        self.creator_pair
    }

    /// Call once the authenticated replacement carrier is installed. New
    /// data waits for the negotiated boundary; existing datagrams can drain.
    #[inline(never)]
    pub fn begin_handover(&mut self, room: &RetainedPairs) -> bool {
        if self.peer.strong_count() == 0 || self.pending_term.is_some() || self.creator_pair {
            return false;
        }
        let Some(transfer) = room.transfer(self.identity, self.traffic_term) else { return false };
        let marker = self.term_keys(transfer, b"multi/v6/pair/handover");
        let data = self.term_keys(transfer, b"multi/v6/pair/data");
        self.pending_term = Some(Box::new(PendingTerm {
            drain: Drain::new(transfer, self.delivery.sent_through()),
            marker,
            data,
            stream: Stream::new(self.term_keys(transfer, b"multi/v6/pair/stream")),
            retirement: room.retirement_witness(),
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

    pub(super) fn drained_prefixes(&self, room: &RetainedPairs) -> Option<(PairIdentity, [u64; 2], u8)> {
        let drain = &self.pending_term.as_ref()?.drain;
        if self.peer.strong_count() == 0
            || room.transfer(self.identity, self.traffic_term) != Some(drain.transfer)
        {
            return None;
        }
        Some((self.identity, drain.prefixes(self.side)?, self.side))
    }

    pub fn cancel_handover(&mut self, room: &RetainedPairs) -> bool {
        if room.retired() || !self.pending_term.as_ref().is_some_and(|pending| {
            room.transfer(self.identity, self.traffic_term) == Some(pending.drain.transfer)
                && !pending.retired()
                && !pending.stream.state.key_used()
        }) {
            return false;
        }
        self.pending_term = None;
        self.stream.state.direct.restart_wait();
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
        self.install_scope(term.term, term.roster);
        self.data = pending.data;
        let sampling = self.stream.state.direct.sampling_enabled();
        self.stream = pending.stream;
        if sampling { self.stream.state.enable_route_sampling(); }
        self.controls = controls;
        self.ack = ack;
        self.authority = authority;
        self.last_direct_evidence_ms = None;
        true
    }

    fn install_scope(&mut self, term: u64, roster: u64) {
        // New-term data and reliable controls can run before the next
        // recovery poll. Retain committed paths only, never a provisional
        // proof, pending offer or one-way cutover from the previous term.
        if self.direct_ended && self.transport.endpoint().is_some() {
            self.end_direct();
        }
        // An unanswered offer cannot be answered under the new keys. Its
        // sender offers again; a peer that already committed ingress to it
        // takes the newer offer in `accept_offer`.
        self.transport.term_installed();
        self.traffic_term = term;
        self.live_roster = roster;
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
        let path = self.transport.endpoint().filter(|_| !self.direct_ended)
            .map_or(Transport::Hub, Transport::Direct);
        let sequence = self.authority_sent.checked_add(1)?;
        let size = self.seal(&self.authority.tx, [AUTHORITY, 0], sequence, payload, output)?;
        self.authority_sent = sequence;
        Some((path, size))
    }

    /// Seal once for the committed outbound UDP path. No reliable frame is
    /// allocated and no stream bytes are retained for a later fallback.
    pub fn seal_stream(
        &mut self, room_packet: &[u8], output: &mut [u8], now_ms: u64,
    ) -> Option<(SocketAddrV4, usize)> {
        if !(1..=STREAM_PAYLOAD_MAX).contains(&room_packet.len())
            || !self.transport.both_direct() || !self.stream_route_live() || self.stream_in_hold(now_ms)
        {
            return None;
        }
        self.write_stream(self.transport.endpoint()?, room_packet, StreamSend::Data, output, now_ms)
    }

    /// Run after servicing the direct sends on the caller's existing turn.
    /// A quiet sender in hold probes the same route and piggybacks feedback.
    pub fn stream_ack(&mut self, output: &mut [u8], now_ms: u64) -> Option<(SocketAddrV4, usize)> {
        // The peer may finish both cutovers one hub leg before this end. Its
        // DATA is then already admitted here and must not wait for feedback.
        let endpoint = self.transport.endpoint()?;
        if !self.stream_peer_live() || !self.transport.incoming_direct() || self.stream_stalled(now_ms) {
            return None;
        }
        let mode = if self.stream_last_sent.is_some_and(|sent| now_ms.saturating_sub(sent) < TICK_MS) {
            // Only the current lane's probe reply can bypass feedback pacing.
            let lane = &self.stream.state.direct;
            if !lane.probe_waiting() || !lane.ack_due() { return None; }
            StreamSend::Ack
        } else if self.pending_term.as_ref().is_some_and(|pending| {
            pending.retired() && pending.stream.state.direct.ack_due()
        }) {
            StreamSend::PendingAck
        } else if self.stream_in_hold(now_ms) {
            StreamSend::Probe
        } else if self.pending_term.is_none()
            && self.stream_route_live() && self.transport.both_direct()
            && self.stream.state.direct.sampled_probe_due(now_ms)
        {
            // Only negotiated sampling has a probe slot. A quiet proved leg
            // supplies timing even without gameplay or an active room grant.
            StreamSend::Probe
        } else if self.stream.state.direct.ack_due() {
            StreamSend::Ack
        } else {
            return None;
        };
        self.write_stream(endpoint, &[], mode, output, now_ms)
    }

    /// The caller uses the existing hub FALLBACK at the second deadline.
    pub fn stream_stalled(&self, now_ms: u64) -> bool {
        self.can_hold_stream() && self.stream.state.direct.stalled(now_ms)
    }

    pub(super) fn enable_route_sampling(&mut self) {
        self.stream.state.enable_route_sampling();
    }

    /// Record accepted dispatch of these exact direct stream bytes on the
    /// room socket. This is telemetry only and cannot authorize a route.
    pub fn note_route_stream_dispatch(&mut self, frame: &[u8], now: u64) -> bool {
        if frame.len() < STREAM_OVERHEAD || &frame[..5] != CURRENT || frame[5] != STREAM
            || frame[6] != self.side || frame[8..24] != self.identity.pair
        {
            return false;
        }
        let sequence = u64::from_be_bytes(frame[24..32].try_into().expect("stream header"));
        let term = u64::from_be_bytes(frame[32..40].try_into().expect("stream header"));
        term == self.traffic_term && self.stream.state.direct.note_route_dispatch(sequence, now)
    }

    /// ACK turnaround on the proved direct leg. The coordinator normalizes
    /// this sample with the other member's measured ACK dispatch delay.
    pub fn relay_stream_sample(&self, now_ms: u64) -> Option<super::relay::RelayStreamSample> {
        self.stream_route_live().then(|| self.stream.state.sample(now_ms)).flatten()
    }

    /// Timestamp of the most recent authenticated stream watermark advance.
    /// Callers supplying clocks must receive stream traffic through open_at.
    pub fn stream_last_progress(&self) -> Option<u64> {
        if self.stream_route_live() { self.stream.state.direct.last_progress() } else { None }
    }

    /// Cumulative, including holds ended by a subsequent transfer.
    pub fn stream_holds(&self) -> u64 {
        self.stream_holds
    }

    fn can_hold_stream(&self) -> bool {
        self.pending_term.is_none() && self.stream_route_live() && self.transport.both_direct()
    }

    fn stream_in_hold(&mut self, now_ms: u64) -> bool {
        if !self.can_hold_stream() {
            return false;
        }
        let Some(entered) = self.stream.state.direct.enter_hold(now_ms) else { return false };
        if entered {
            self.stream_holds = self.stream_holds.saturating_add(1);
        }
        true
    }

    fn stream_route_live(&self) -> bool {
        !self.direct_ended && self.stream_peer_live()
    }

    fn stream_peer_live(&self) -> bool {
        !self.blocked_direct && self.peer.strong_count() != 0
    }

    fn write_stream(
        &mut self, endpoint: SocketAddrV4, packet: &[u8], mode: StreamSend, output: &mut [u8], now_ms: u64,
    ) -> Option<(SocketAddrV4, usize)> {
        let staged = mode == StreamSend::PendingAck;
        let (stream, term) = if staged {
            let pending = self.pending_term.as_ref()?;
            (&pending.stream, pending.drain.transfer.term)
        } else {
            (&self.stream, self.traffic_term)
        };
        let sequence = stream.state.next_sequence()?;
        let ack = stream.state.direct.watermark();
        let probe = mode == StreamSend::Probe;
        let flags = if probe { STREAM_PROBE } else { 0 };
        let size = self.seal_parts(
            &stream.keys.tx, [STREAM, flags], (sequence, term), [&ack, packet], output,
        )?;
        let stream = if staged { &mut self.pending_term.as_mut()?.stream } else { &mut self.stream };
        if mode == StreamSend::Data && stream.state.relay_active {
            stream.state.direct.restart_wait();
            stream.state.relay_active = false;
            if stream.state.room_detour {
                stream.state.reset_receive_loss();
                stream.state.room_detour = false;
            }
        }
        stream.state.record_sent(sequence);
        stream.state.direct.sent(sequence, !packet.is_empty(), probe, now_ms);
        // Old-term DATA cannot piggyback the pending term's watermark.
        // Continue pacing all standalone feedback across both terms.
        if mode != StreamSend::Data || !self.pending_term.as_ref().is_some_and(|pending| pending.retired()) {
            self.stream_last_sent = Some(now_ms);
        }
        Some((endpoint, size))
    }

    fn open_stream(
        &mut self, from: Transport, frame: &[u8], output: &mut [u8], now_ms: Option<u64>,
    ) -> Option<PairPacket> {
        let ackable = frame.len() > STREAM_OVERHEAD || frame[7] == STREAM_PROBE;
        // Like reliable DATA, ingress follows the committed direction and the
        // proved tuple, not this end's own return to direct.
        if frame.len() < STREAM_OVERHEAD || !self.stream_peer_live()
            || self.transport.endpoint().map(Transport::Direct) != Some(from)
            || ackable && !self.transport.incoming_direct()
            || !ackable && !self.transport.outgoing_direct()
        {
            return None;
        }
        let term = u64::from_be_bytes(frame[32..40].try_into().ok()?);
        let current_term = term == self.traffic_term;
        let stream = if current_term {
            &mut self.stream
        } else {
            let pending = self.pending_term.as_mut()?;
            // Only a verified Retire makes a staged term irrevocable. Do not
            // consume its receive sequence in an attempt that can still cancel.
            if pending.drain.transfer.term != term
                || !pending.retired()
            {
                return None;
            }
            &mut pending.stream
        };
        let (sequence, ack, len) = Self::read_stream(
            &mut stream.state, &stream.keys.rx, frame, output,
            super::relay::route_sample::StreamCarrier::Direct, now_ms,
        )?;
        stream.state.direct.received(sequence, ackable, ack, now_ms);
        if frame[7] == STREAM_PROBE {
            stream.state.direct.probe_received();
        }
        if ackable && current_term {
            self.complete_on_peer_stream();
        }
        Some(PairPacket::Stream(len))
    }

    /// co8 (2026-12-29): the peer seals ackable stream only once both of its
    /// directions are committed (`stream_route_live`), so its authenticated
    /// direct stream proves that it committed an offer of ours. Our pending
    /// offer starts at or after that one's first sequence (send order only
    /// grows), so its direction is safe to commit although the peer's ACCEPT
    /// is still on the hub or was "not taken" after a crossed re-offer. Without
    /// this, one end stays in fallback while the other is direct, and its proof
    /// window then tears the half-committed route down (recovery.rs
    /// PROOF_WINDOW_MS). The stream switches at once; reliable data keeps the
    /// ordered hub until the peer acknowledged its last hub frame
    /// (`hub_first_through`, R797). No timer.
    fn complete_on_peer_stream(&mut self) {
        if !self.direct_ended || self.pending_term.is_some() {
            return;
        }
        let Some(offer) = self.transport.pending_offer() else { return };
        if self.transport.acknowledge(offer) {
            self.complete_recovery();
            if !self.direct_ended {
                // Reliable frames already given to the hub keep their order:
                // later reliable frames follow them over the hub until the
                // peer (direct again, so it acknowledges hub-carried frames)
                // has acknowledged them, then go direct. Stream goes direct now.
                // The peer took an offer of ours from the same ordered link, so it has all we gave the hub before
                // the first one. Without a later one nothing is outstanding, and no acknowledgement would ever come.
                let sent = self.delivery.sent_through();
                self.hub_first_through = (self.first_offered.take().is_none_or(|first| sent >= first)).then_some(sent);
                // This open returns the stream frame, not DirectActive.
                self.direct_active_due = true;
            }
        }
    }

    fn read_stream(
        state: &mut StreamState, key: &[u8; 32], frame: &[u8], output: &mut [u8],
        carrier: super::relay::route_sample::StreamCarrier, now: Option<u64>,
    ) -> Option<(u64, u64, usize)> {
        let len = frame.len() - PAIR_OVERHEAD;
        let sequence = u64::from_be_bytes(frame[24..32].try_into().ok()?);
        if !state.accepts(sequence) {
            return None;
        }
        let (header, rest) = frame.split_at(HEADER);
        let (body, tag) = rest.split_at(len);
        let plain = output.get_mut(..len)?;
        open(key, sequence, header, body, tag, plain)?;
        if frame[7] == STREAM_PROBE && len != ACK_BYTES {
            plain.zeroize();
            return None;
        }
        let ack = u64::from_be_bytes(plain[..ACK_BYTES].try_into().expect("checked length"));
        state.commit_receive(sequence, carrier, now);
        plain.copy_within(ACK_BYTES.., 0);
        plain[len - ACK_BYTES..].zeroize();
        Some((sequence, ack, len - ACK_BYTES))
    }

    pub(super) fn can_stream_relay(&self, term: u64) -> bool {
        self.peer.strong_count() != 0 && self.traffic_term == term
    }

    pub(super) fn relay_stream_in_hold(&mut self, lane: &mut StreamLane, now_ms: u64) -> bool {
        let Some(entered) = lane.enter_hold(now_ms) else { return false };
        if entered {
            self.stream_holds = self.stream_holds.saturating_add(1);
        }
        true
    }

    pub(super) fn mark_room_detour(&mut self) {
        if !self.stream.state.room_detour {
            self.stream.state.room_detour = true;
            self.stream.state.direct.restart_wait();
            self.stream.state.reset_receive_loss();
        }
    }

    pub(super) fn write_relay_stream(
        &mut self, lane: &mut StreamLane, packet: &[u8], probe: bool, output: &mut [u8], now_ms: u64,
    ) -> Option<usize> {
        self.write_aux_stream(lane, (packet, probe), None, output, now_ms)
    }

    fn write_aux_stream(
        &mut self, lane: &mut StreamLane, (packet, probe): (&[u8], bool),
        key: Option<&[u8; 32]>, output: &mut [u8], now_ms: u64,
    ) -> Option<usize> {
        let sequence = self.stream.state.next_sequence()?;
        let flags = if probe { STREAM_PROBE } else { 0 };
        let size = self.seal_parts(
            key.unwrap_or(&self.stream.keys.tx), [STREAM, flags], (sequence, self.traffic_term),
            [&lane.watermark(), packet], output,
        )?;
        self.stream.state.record_sent(sequence);
        if !packet.is_empty() && !self.stream.state.relay_active {
            lane.restart_wait();
            self.stream.state.relay_active = true;
        }
        lane.sent(sequence, !packet.is_empty(), probe, now_ms);
        Some(size)
    }

    pub(super) fn open_relay_stream(
        &mut self, lane: &mut StreamLane, frame: &[u8], output: &mut [u8], now_ms: u64,
    ) -> Option<usize> {
        if !self.relay_stream_header(frame) {
            return None;
        }
        let (sequence, ack, len) = Self::read_stream(
            &mut self.stream.state, &self.stream.keys.rx, frame, output,
            super::relay::route_sample::StreamCarrier::Relay, Some(now_ms),
        )?;
        lane.received(sequence, len != 0 || frame[7] == STREAM_PROBE, ack, Some(now_ms));
        Some(len)
    }


    fn relay_stream_header(&self, frame: &[u8]) -> bool {
        (STREAM_OVERHEAD..=PAIR_OVERHEAD + PAIR_PAYLOAD_MAX).contains(&frame.len())
            && &frame[..5] == CURRENT && frame[5] == STREAM && frame[6] == (self.side ^ 1)
            && frame[7] <= STREAM_PROBE && frame[8..24] == self.identity.pair
            && frame[32..40] == self.traffic_term.to_be_bytes()
    }

    /// Direct receipt evidence is emitted only after pair authentication.
    pub fn open_at(
        &mut self, from: Transport, frame: &[u8], output: &mut [u8], now_ms: u64,
    ) -> Option<PairPacket> {
        let packet = self.open_frame(from, frame, output, Some(now_ms))?;
        if matches!(from, Transport::Direct(_))
            && matches!(packet, PairPacket::Data(_) | PairPacket::DeliveryAcknowledged(_) | PairPacket::Stream(_))
            && !self.direct_ended
        {
            self.last_direct_evidence_ms = Some(now_ms);
            if self.transport.both_direct() {
                if let Some(recovery) = self.recovery.as_mut() {
                    recovery.record_direct(now_ms);
                }
            }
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
        self.open_frame(from, frame, output, None)
    }

    fn open_frame(
        &mut self, from: Transport, frame: &[u8], output: &mut [u8], now_ms: Option<u64>,
    ) -> Option<PairPacket> {
        if self.peer.strong_count() == 0
            || !(PAIR_OVERHEAD + 1..=PAIR_OVERHEAD + PAIR_PAYLOAD_MAX).contains(&frame.len())
            || &frame[..5] != CURRENT
            || frame[6] != (self.side ^ 1)
            || frame[8..24] != self.identity.pair
            || frame[7] > match frame[5] {
                DATA => RETAINED,
                STREAM => STREAM_PROBE,
                _ => 0,
            }
        {
            return None;
        }
        let kind = frame[5];
        if kind == STREAM {
            return self.open_stream(from, frame, output, now_ms);
        }
        if frame[32..40] != self.traffic_term.to_be_bytes() {
            return None;
        }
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
            // R797: once this end is direct again, a hub-carried frame is
            // acknowledged too (directly), so the peer's hub_first_through moves.
            if self.delivery.receive(sequence, retained || !self.direct_ended) {
                return Some(PairPacket::Data(len));
            }
            plaintext.zeroize();
            return None;
        }
        if kind == DELIVERY_ACK {
            if len != ACK_BYTES || sequence <= self.ack_seen
                || matches!(from, Transport::Direct(source)
                    if self.direct_ended || self.transport.endpoint() != Some(source))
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
                    if self.direct_ended || self.transport.endpoint() != Some(source))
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
            ACCEPT if self.transport.acknowledge(offer) => {
                self.complete_recovery();
                PairPacket::DirectActive
            }
            // The peer's stream already completed this offer and the caller
            // has not been told (`take_direct_active`): its late ACCEPT is the
            // DirectActive the caller knows, once.
            ACCEPT if self.direct_active_due && self.transport.outgoing_offer() == Some(offer) => {
                self.direct_active_due = false;
                PairPacket::DirectActive
            }
            FALLBACK if plain == [0; SWITCH_BYTES] => {
                self.end_direct();
                PairPacket::Fallback
            }
            _ => return None,
        };
        self.control_seen = sequence;
        Some(event)
    }

    fn complete_recovery(&mut self) {
        if self.direct_ended && self.transport.both_direct() {
            self.direct_ended = false;
            self.last_direct_endpoint = self.transport.endpoint();
            if let Some(recovery) = self.recovery.as_mut() {
                self.direct_rtt_ms = self.last_direct_endpoint
                    .map_or(0, |peer| recovery.measured_rtt_ms(peer));
                recovery.finish();
            }
        }
    }

    fn end_direct(&mut self) {
        if let Some(check) = self.handover_check.as_mut() {
            check.revoke();
        }
        if let Some(recovery) = self.recovery.as_mut().filter(|_| {
            !self.direct_ended || self.transport.endpoint().is_some()
        }) {
            recovery.fell_back();
        }
        self.direct_ended = true;
        self.hub_first_through = None;
        self.first_offered = None;
        self.direct_active_due = false;
        self.direct_rtt_ms = 0;
        self.last_direct_evidence_ms = None;
        self.successor_route = None;
        self.stream.state.direct.end_route();
        if let Some(pending) = self.pending_term.as_mut() {
            pending.stream.state.direct.end_route();
        }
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
        self.seal_parts(key, [kind, flags], (sequence, term), [payload, &[]], output)
    }

    fn seal_parts(
        &self, key: &[u8; 32], [kind, flags]: [u8; 2], (sequence, term): (u64, u64),
        [prefix, payload]: [&[u8]; 2], output: &mut [u8],
    ) -> Option<usize> {
        let size = prefix.len() + payload.len();
        let output = output.get_mut(..size + PAIR_OVERHEAD)?;
        let (header, tail) = output.split_at_mut(HEADER);
        header[..5].copy_from_slice(CURRENT);
        header[5] = kind;
        header[6] = self.side;
        header[7] = flags;
        header[8..24].copy_from_slice(&self.identity.pair);
        header[24..32].copy_from_slice(&sequence.to_be_bytes());
        header[32..].copy_from_slice(&term.to_be_bytes());
        let (body, tag) = tail.split_at_mut(size);
        body[..prefix.len()].copy_from_slice(prefix);
        body[prefix.len()..].copy_from_slice(payload);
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


/// A room-carried stream authorized by a sealed current-term grant naming
/// the coordinator. Only the introduced pair can authenticate the payload.
pub struct ChairStream {
    scope: super::relay::Scope,
    identity: PairIdentity,
    keys: FrameKeys,
    side: u8,
    lane: StreamLane,
    budget: super::relay::Bytes,
    last_sent: Option<u64>,
    last_probe: Option<u64>,
    return_until: Option<std::ops::Range<u64>>,
    /// This end has opened one frame from the far end over this route (Ruling 1366, as R34 for room routes):
    /// until then the route carries only probes, and gameplay stays on the path that works.
    heard: bool,
}

impl ChairStream {
    fn live(&self, pair: &PairSession, control: &MemberControl) -> bool {
        let Some(channel) = control.relay_feedback_scope(super::member_control::MemberSide::Member)
            else { return false };
        let scope = self.scope;
        control.room_routing() && pair.identity == self.identity && pair.side == self.side
            && pair.relay_grant_matches(scope.stamp()) && pair.can_stream_relay(scope.term)
            && (channel.room, channel.term, channel.roster.generation(), channel.member) ==
                (scope.room, scope.term, scope.roster, scope.endpoints[usize::from(self.side)])
    }

    pub fn grant_nonce(&self) -> [u8; 16] { self.scope.nonce }

    pub fn seal(
        &mut self, pair: &mut PairSession, control: &MemberControl,
        packet: &[u8], now: u64, out: &mut [u8],
    ) -> Option<usize> {
        if self.return_until.is_some() || packet.len() > STREAM_PAYLOAD_MAX || pair.handover_pending() || !self.live(pair, control)
            || !pair.transport.both_direct()
        {
            return None;
        }
        // An unproved route is held like a stalled one: probes only, no gameplay copy (a refused grant then
        // costs no copy).
        let hold = pair.relay_stream_in_hold(&mut self.lane, now) || !self.heard;
        if !packet.is_empty() && hold {
            return None;
        }
        let probe = packet.is_empty() && hold && self.last_probe.is_none_or(|sent| {
            now.saturating_sub(sent) >= super::timing::ACK_WAIT_MS
        });
        if packet.is_empty() && (!probe && !self.lane.ack_due()
            || self.last_sent.is_some_and(|sent| now.saturating_sub(sent) < TICK_MS))
        {
            return None;
        }
        let mut budget = self.budget.clone();
        if !budget.spend(now, super::relay::stream_wire_cost(STREAM_OVERHEAD + packet.len()),
                         super::relay::STREAM_FORWARD_LIMIT)
        {
            return None;
        }
        let size = pair.write_aux_stream(&mut self.lane, (packet, probe), Some(&self.keys.tx), out, now)?;
        if !packet.is_empty() {
            pair.mark_room_detour();
        }
        self.budget = budget;
        self.last_sent = Some(now);
        if probe {
            self.last_probe = Some(now);
        }
        Some(size)
    }

    pub fn open(
        &mut self, pair: &mut PairSession, control: &MemberControl,
        frame: &[u8], now: u64, out: &mut [u8],
    ) -> Option<usize> {
        if self.return_until.as_ref().is_some_and(|open| !open.contains(&now))
            || !self.live(pair, control) || !pair.relay_stream_header(frame)
        {
            return None;
        }
        let (sequence, ack, len) = PairSession::read_stream(
            &mut pair.stream.state, &self.keys.rx, frame, out,
            super::relay::route_sample::StreamCarrier::Relay, Some(now),
        )?;
        self.lane.received(sequence, len != 0 || frame[7] == STREAM_PROBE, ack, Some(now));
        self.heard = true;
        Some(len)
    }

    pub fn begin_return_drain(&mut self, notice: super::relay::ReturnNotice) -> bool {
        if self.return_until.is_some() || !notice.matches(self.scope) {
            return false;
        }
        self.return_until = Some(notice.open());
        true
    }

    pub fn stalled(&self, now: u64) -> bool { self.lane.stalled(now) }

    pub fn seal_release(&self, control: &mut MemberControl, now: u64, out: &mut [u8]) -> Option<usize> {
        control.seal_relay_release(self.scope, self.identity.members[usize::from(self.side)], None, now, out)
    }
}

impl PairSession {
    pub fn open_chair_grant(
        &mut self, control: &mut MemberControl, consent: super::relay::Consent, frame: &[u8],
    ) -> Option<Box<ChairStream>> {
        let channel = control.relay_feedback_scope(super::member_control::MemberSide::Member)?;
        if self.handover_pending() || !control.room_routing() || !self.transport.both_direct()
            || !self.can_stream_relay(channel.term) || channel.room != self.identity.room
            || channel.member != self.identity.members[usize::from(self.side)]
        {
            return None;
        }
        let (sequence, original) = control.open_relay_material(frame)?;
        let scope = super::relay::Scope::decode(&original[..])?;
        if !scope.room_routing() || scope.relay != channel.roster.coordinator()
            || scope.room != channel.room || scope.term != channel.term
            || scope.endpoints != self.identity.members || !scope.matches(&channel.roster, consent)
            || self.identity.roster_generation > scope.roster || scope.stamp() <= self.relay_grant
        {
            return None;
        }
        let key = |base: &[u8]| {
            let mut key = Zeroizing::new([0; 32]);
            Hkdf::<Sha256>::new(Some(&scope.nonce), base)
                .expand(b"multi/v6/room-carried-stream", &mut key[..]).ok()?;
            Some(key)
        };
        let keys = FrameKeys { tx: key(&self.stream.keys.tx[..])?, rx: key(&self.stream.keys.rx[..])? };
        self.relay_grant = scope.stamp();
        control.commit_relay_material(sequence);
        Some(Box::new(ChairStream {
            scope, identity: self.identity, keys, side: self.side, lane: StreamLane::default(),
            budget: super::relay::Bytes::default(), last_sent: None, last_probe: None,
            return_until: None,
            heard: false,
        }))
    }
}

impl PairSession {
    pub fn open_relay_grant(
        &mut self, control: &mut MemberControl, consent: super::relay::Consent,
        frame: &[u8], now: u64, entropy: &mut impl Entropy,
    ) -> Option<super::relay::EndpointPath> {
        self.open_relay_allocation(control, consent, frame, None, now, entropy)
    }

    pub fn open_standby_relay(
        &mut self, control: &mut MemberControl, consent: super::relay::Consent,
        frame: &[u8], standby: &super::relay::Standby, now: u64, entropy: &mut impl Entropy,
    ) -> Option<super::relay::EndpointPath> {
        self.open_relay_allocation(control, consent, frame, Some(standby), now, entropy)
    }

    pub(super) fn open_own_room_grant(
        &mut self, chair: [u8; 16], carrier: Box<super::relay::EndpointCarrier>,
        now: u64, entropy: &mut impl Entropy,
    ) -> Option<super::relay::EndpointPath> {
        if self.peer.strong_count() == 0 || self.identity.members[usize::from(self.side)] != chair
            || self.handover_pending()
        {
            return None;
        }
        let path = super::relay::EndpointPath::start(carrier, self.identity(), &self.migration, now, entropy)?;
        let stamp = path.stamp();
        if stamp.0 != self.traffic_term || stamp <= self.relay_grant { return None; }
        self.relay_grant = stamp;
        Some(path)
    }

    fn open_relay_allocation(
        &mut self, control: &mut MemberControl, consent: super::relay::Consent,
        frame: &[u8], standby: Option<&super::relay::Standby>, now: u64, entropy: &mut impl Entropy,
    ) -> Option<super::relay::EndpointPath> {
        let grant = control.grant();
        if self.peer.strong_count() == 0
            || grant.member != self.identity.members[usize::from(self.side)]
            || grant.room != self.identity.room || grant.coordinator_generation != self.traffic_term
        {
            return None;
        }
        let (sequence, payload) = control.open_relay_material(frame)?;
        let installed = if let Some(standby) = standby {
            standby.open(control, consent, &payload)?
        } else {
            let roster = control.relay_roster()?;
            if self.identity.members.contains(&roster.coordinator()) && !control.creator_links() {
                return None;
            }
            super::relay::Installed::decode_for(
                &roster, consent,
                (grant.room, grant.coordinator_generation, grant.member),
                &payload, None, control.room_routing(), control.member_admission(),
            )?
        };
        let super::relay::Installed::Endpoint(carrier) = installed else { return None };
        let path = super::relay::EndpointPath::start(carrier, self.identity(), &self.migration, now, entropy)?;
        let stamp = path.stamp();
        let target = if standby.is_some() { &mut self.relay_standby } else { &mut self.relay_grant };
        if stamp <= *target {
            return None;
        }
        *target = stamp;
        control.commit_relay_material(sequence);
        Some(path)
    }

    pub fn standby_relay_route(
        &mut self, path: &super::relay::EndpointPath,
        room: (&super::member_control::Roster, super::relay::Consent),
        leg: super::relay::DirectLeg<'_>, now: u64,
    ) -> Option<super::migration::VerifiedRoute> {
        let identity = self.identity();
        let local = usize::from(self.side);
        let (binding, endpoint) = path.returning_leg(self, identity.members[local], room, leg, now)?;
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(&binding.transfer), &self.migration[..])
            .expand_multi_info(&[b"multi/v6/relay/migration", &binding.nonce], &mut key[..]).ok()?;
        let mut route = super::migration::VerifiedRoute::new(
            identity, local, endpoint, self.peer.clone(), Arc::downgrade(&path.lifetime), key,
            self.shadow_nonces.get_or_insert_with(Default::default).clone(),
        );
        route.relay = Some(binding);
        route.relay_live = Some(leg.lifetime()?);
        Some(route)
    }

    /// Seal fallback data once and keep the immutable bytes in the existing
    /// delivery window. A carrier change can retransmit the same inner frame.
    pub fn stage_relay_data(&mut self, payload: &[u8]) -> Option<u64> {
        if self.peer.strong_count() == 0 || self.pending_term.is_some()
            || payload.is_empty() || payload.len() > PAIR_PAYLOAD_MAX
            || self.transport.next_path()? != Transport::Hub || self.delivery.next_relay().is_some()
        {
            return None;
        }
        let mut frame = self.delivery.reserve_direct(payload.len() + PAIR_OVERHEAD).ok()?;
        let (sequence, _) = self.transport.next_frame()?;
        self.seal(&self.data.tx, [DATA, RETAINED], sequence, payload, &mut frame)?;
        self.delivery.sent(sequence, Some(frame));
        self.direct_ended = true;
        Some(sequence)
    }

    #[inline(never)]
    pub(super) fn new_former_relay(
        identity: PairIdentity, local: [u8; 16], secret: &[u8; 32], stamp: (u64, u64, u64),
        (now, peer): (u64, Weak<()>), entropy: &mut impl Entropy,
    ) -> Option<Box<Self>> {
        let duration = super::recovery::PROOF_WINDOW_MS;
        let mut challenge = [0; 16];
        entropy.fill(&mut challenge).ok()?;
        let mut pair = Box::new(Self::new(identity, local, secret, challenge, now.checked_add(duration)?,
            u32::try_from(duration).ok()?, peer)?);
        pair.relay_grant = stamp;
        pair.end_direct();
        Some(pair)
    }

    pub(super) fn relay_grant_matches(&self, stamp: (u64, u64, u64)) -> bool {
        self.peer.strong_count() != 0 && (self.relay_grant == stamp || self.relay_standby == stamp)
    }

    /// Reset only queue ownership. Authentication and the delivery watermark
    /// survive so a new carrier can resend unacknowledged ciphertext.
    pub fn relay_lost(&mut self) {
        self.delivery.rewind_relay();
    }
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


    fn direct_pair() -> (PairSession, PairSession, Arc<()>, [SocketAddrV4; 2]) {
        let (mut a, mut b, live) = pair();
        let left = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7);
        let right = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8);
        let probe = a.probe(1).unwrap();
        let answer = b.receive_probe(left, &probe, 2).unwrap().reply.unwrap();
        let confirm = a.receive_probe(right, &answer, 3).unwrap().reply.unwrap();
        let confirmed = b.receive_probe(left, &confirm, 4).unwrap().reply.unwrap();
        assert_eq!(a.receive_probe(right, &confirmed, 5).unwrap().established, Some(right));
        let mut wire = [0; PAIR_OVERHEAD + SWITCH_BYTES];
        let mut plain = [0; SWITCH_BYTES];
        install_direct_for_rtt(&mut a, &mut b, &mut wire, &mut plain);
        install_direct_for_rtt(&mut b, &mut a, &mut wire, &mut plain);
        (a, b, live, [left, right])
    }

    #[test]
    fn authenticated_stream_wire_opens_without_reliable_sequence() {
        let (a, mut b, _live, [left, _]) = direct_pair();
        let identity = a.identity();
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(&identity.room), &[7; 32])
            .expand_multi_info(
                &[b"multi/v5/pair/stream", &identity.pair, &3u64.to_be_bytes(),
                  &4u64.to_be_bytes(), &identity.members[0], &identity.members[1],
                  &1000u32.to_be_bytes(), &[0]],
                &mut key[..],
            ).unwrap();
        let mut wire = [0; PAIR_OVERHEAD + 9];
        a.seal(&key, [9, 0], 1, &[0, 0, 0, 0, 0, 0, 0, 0, 42], &mut wire).unwrap();
        let mut plain = [0; 9];
        assert!(b.open_at(Transport::Direct(left), &wire, &mut plain, 10).is_some(),
            "authenticated direct stream was not opened");
        assert_eq!(plain[0], 42);
        assert!(b.open_at(Transport::Direct(left), &wire, &mut plain, 11).is_none());
    }

    #[test]
    fn stream_delivers_reordered_frames_despite_loss_and_rejects_replay_and_wrong_source() {
        let (mut a, mut b, _live, [left, right]) = direct_pair();
        let from = Transport::Direct(left);
        let mut wire = [0; PAIR_OVERHEAD + PAIR_PAYLOAD_MAX];
        let mut slightly_late = wire;
        let mut first = wire;
        let mut plain = [0; PAIR_PAYLOAD_MAX];
        let payload = [42; STREAM_PAYLOAD_MAX];
        assert!(a.seal_stream(&[0; STREAM_PAYLOAD_MAX + 1], &mut wire, 7).is_none());
        let (route, len) = a.seal_stream(&payload, &mut first, 8).unwrap();
        assert_eq!(route, right);
        assert_eq!(len, wire.len());
        for now in 9..209 {
            a.seal_stream(&payload, &mut wire, now).unwrap();
            assert_eq!(b.open_at(from, &wire, &mut plain, now), Some(PairPacket::Stream(payload.len())));
        }
        a.seal_stream(&payload, &mut slightly_late, 209).unwrap();
        a.seal_stream(&payload, &mut wire, 210).unwrap();
        assert!(b.open_at(Transport::Direct(right), &wire, &mut plain, 211).is_none());
        assert!(b.open_at(Transport::Hub, &wire, &mut plain, 211).is_none());
        let mut forged_term = wire;
        forged_term[39] ^= 1;
        assert!(b.open_at(from, &forged_term, &mut plain, 211).is_none());
        let mut corrupted = wire;
        corrupted[HEADER] ^= 1;
        assert!(b.open_at(from, &corrupted, &mut plain, 211).is_none());
        assert_eq!(b.open_at(from, &wire, &mut plain, 211), Some(PairPacket::Stream(payload.len())));
        assert_eq!(&plain[..payload.len()], &payload);
        assert_eq!(b.open_at(from, &slightly_late, &mut plain, 212), Some(PairPacket::Stream(payload.len())));
        assert!(b.open_at(from, &slightly_late, &mut plain, 213).is_none());
        assert!(b.open_at(from, &first, &mut plain, 213).is_none());
        assert!(!a.awaiting_delivery());
        assert!(a.next_relay().is_none());
    }

    #[test]
    fn unanswered_idle_probes_do_not_hold_or_end_a_direct_route() {
        use crate::secure::relay::feedback::MIN_INTERVAL_MS;

        let (mut a, _b, _live, [_, right]) = direct_pair();
        a.enable_route_sampling();
        let mut wire = [0; STREAM_OVERHEAD];
        let start = 10;
        let interval = MIN_INTERVAL_MS - crate::secure::timing::ACK_WAIT_MS;
        for now in start..start + 4 * interval {
            let frame = a.stream_ack(&mut wire, now);
            if (now - start).is_multiple_of(interval) {
                assert_eq!(frame, Some((right, STREAM_OVERHEAD)), "probe at {now}");
                assert_eq!(wire[7], STREAM_PROBE);
                assert!(a.note_route_stream_dispatch(&wire, now));
            } else {
                assert!(frame.is_none(), "unanswered probe sent again at {now}");
            }
            assert!(!a.stream_stalled(now));
            assert_eq!(a.stream_holds(), 0);
            assert!(a.relay_stream_sample(now).is_none());
        }
    }

    #[test]
    fn idle_timing_requires_a_proved_and_committed_direct_route_with_sampling() {
        let (mut a, mut b, _live) = pair();
        a.enable_route_sampling();
        let mut wire = [0; 128];
        assert!(a.stream_ack(&mut wire, 0).is_none(), "hub has no timing probe");
        let [left, right] = [7, 8].map(|port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        let hello = a.probe(1).unwrap();
        let answer = b.receive_probe(left, &hello, 2).unwrap().reply.unwrap();
        let confirm = a.receive_probe(right, &answer, 3).unwrap().reply.unwrap();
        let confirmed = b.receive_probe(left, &confirm, 4).unwrap().reply.unwrap();
        assert_eq!(a.receive_probe(right, &confirmed, 5).unwrap().established, Some(right));
        assert!(a.stream_ack(&mut wire, 6).is_none(), "proof alone has no timing probe");
        let mut plain = [0; 128];
        install_direct_for_rtt(&mut a, &mut b, &mut wire, &mut plain);
        install_direct_for_rtt(&mut b, &mut a, &mut wire, &mut plain);
        assert!(b.stream_ack(&mut wire, 7).is_none(), "old peer has no timing probe");
        assert_eq!(a.stream_ack(&mut wire, 7), Some((right, STREAM_OVERHEAD)));
        a.end_direct();
        assert!(a.stream_ack(&mut wire, 10_000).is_none(), "ended leg has no timing probe");
    }

    #[test]
    fn idle_probe_uses_one_empty_ack_and_gameplay_takes_over_timing() {
        use crate::secure::relay::feedback::MIN_INTERVAL_MS;

        let (mut a, mut b, _live, [left, right]) = direct_pair();
        a.enable_route_sampling();
        b.enable_route_sampling();
        let mut wire = [0; 128];
        let mut plain = [0; 128];
        // B already sends gameplay and therefore only answers A's probe.
        let (_, len) = b.seal_stream(b"game", &mut wire, 10).unwrap();
        assert!(b.note_route_stream_dispatch(&wire[..len], 10));
        assert_eq!(a.open_at(Transport::Direct(right), &wire[..len], &mut plain, 17), Some(PairPacket::Stream(4)));
        assert_eq!(a.stream_ack(&mut wire, 18), Some((right, STREAM_OVERHEAD)));
        assert_eq!(wire[7], STREAM_PROBE);
        assert!(a.note_route_stream_dispatch(&wire[..STREAM_OVERHEAD], 18));
        assert_eq!(b.open_at(Transport::Direct(left), &wire[..STREAM_OVERHEAD], &mut plain, 25), Some(PairPacket::Stream(0)));
        assert_eq!(b.stream_ack(&mut wire, 25), Some((left, STREAM_OVERHEAD)));
        assert_eq!(wire[7], 0);
        assert!(b.note_route_stream_dispatch(&wire[..STREAM_OVERHEAD], 25));
        assert!(b.stream_ack(&mut wire, 26).is_none());
        assert_eq!(a.open_at(Transport::Direct(right), &wire[..STREAM_OVERHEAD], &mut plain, 32), Some(PairPacket::Stream(0)));
        assert_eq!(a.relay_stream_sample(32).unwrap().leg.srtt_ms, 14);

        // No pacing debt from the probe blocks real data. Continuous copies
        // and their covering feedback supply timing, with no new probes.
        let mut copy_at = 33;
        while copy_at < 3 * MIN_INTERVAL_MS {
            let (target, len) = a.seal_stream(b"game", &mut wire, copy_at).unwrap();
            assert_eq!((target, len, wire[7]), (right, STREAM_OVERHEAD + 4, 0));
            assert!(a.note_route_stream_dispatch(&wire[..len], copy_at));
            assert_eq!(b.open_at(Transport::Direct(left), &wire[..len], &mut plain, copy_at + 7), Some(PairPacket::Stream(4)));
            let (target, len) = b.seal_stream(b"game", &mut wire, copy_at + 7).unwrap();
            assert_eq!((target, len, wire[7]), (left, STREAM_OVERHEAD + 4, 0));
            assert!(b.note_route_stream_dispatch(&wire[..len], copy_at + 7));
            assert_eq!(a.open_at(Transport::Direct(right), &wire[..len], &mut plain, copy_at + 14), Some(PairPacket::Stream(4)));
            assert!(a.stream_ack(&mut wire, copy_at + 15).is_none());
            assert!(b.stream_ack(&mut wire, copy_at + 15).is_none());
            copy_at += 4 * TICK_MS;
        }
        assert!(a.relay_stream_sample(copy_at).is_some());
        assert_eq!(a.stream_holds(), 0);
    }
    #[test]
    fn a_peer_without_room_routing_answers_the_idle_probe_and_never_starts_one() {
        use crate::secure::relay::feedback::MIN_INTERVAL_MS;

        let (mut a, mut old, _live, [left, right]) = direct_pair();
        a.enable_route_sampling();
        let start = 10;
        let mut wire = [0; STREAM_OVERHEAD];
        let mut plain = [0; ACK_BYTES];
        assert_eq!(a.stream_ack(&mut wire, start), Some((right, STREAM_OVERHEAD)));
        assert_eq!(wire[7], STREAM_PROBE);
        assert!(a.note_route_stream_dispatch(&wire, start));
        assert_eq!(old.open_at(Transport::Direct(left), &wire, &mut plain, start + 7), Some(PairPacket::Stream(0)));
        assert_eq!(old.stream_ack(&mut wire, start + 7), Some((left, STREAM_OVERHEAD)));
        assert_eq!(wire[7], 0);
        assert_eq!(a.open_at(Transport::Direct(right), &wire, &mut plain, start + 14), Some(PairPacket::Stream(0)));
        assert_eq!(a.relay_stream_sample(start + 14).unwrap().leg.srtt_ms, 14);
        for now in start + 8..start + 2 * MIN_INTERVAL_MS {
            assert!(old.stream_ack(&mut wire, now).is_none(), "old peer sent another frame at {now}");
            assert!(!old.stream_stalled(now));
            assert!(!a.stream_stalled(now));
        }
        assert_eq!((a.stream_holds(), old.stream_holds()), (0, 0));
        assert!(old.transport.both_direct() && a.transport.both_direct());
    }
    #[test]
    fn a_probe_on_a_timed_lane_is_answered_inside_the_feedback_spacing() {
        let (mut a, mut b, _live, [left, right]) = direct_pair();
        a.enable_route_sampling();
        b.enable_route_sampling();
        let mut wire = [0; 128];
        let mut plain = [0; 128];
        // B's own frame starts its feedback spacing.
        let (_, len) = b.seal_stream(b"own", &mut wire, 1_000).unwrap();
        assert_eq!(a.open_at(Transport::Direct(right), &wire[..len], &mut plain, 1_005), Some(PairPacket::Stream(3)));
        // A's gameplay runs over a room grant, so its direct lane sends the timing probe.
        a.mark_room_detour();
        let (_, len) = a.stream_ack(&mut wire, 1_010).unwrap();
        assert_eq!(wire[7], STREAM_PROBE);
        assert!(a.note_route_stream_dispatch(&wire[..len], 1_010));
        assert_eq!(b.open_at(Transport::Direct(left), &wire[..len], &mut plain, 1_015), Some(PairPacket::Stream(0)));
        // 16 ms after B's own frame: the answer does not wait for the 63 ms spacing.
        let (_, len) = b.stream_ack(&mut wire, 1_016).expect("the probe's answer at once");
        assert!(b.stream_ack(&mut wire, 1_017).is_none(), "one answer per probe");
        assert_eq!(a.open_at(Transport::Direct(right), &wire[..len], &mut plain, 1_021), Some(PairPacket::Stream(0)));
        // The sample is the direct round trip, not the round trip plus B's spacing.
        assert_eq!(a.relay_stream_sample(1_021).unwrap().leg.srtt_ms, 11);
    }

    #[test]
    fn an_immediate_probe_reply_in_hold_only_sends_an_ack() {
        let (mut a, mut b, _live, [_, right]) = direct_pair();
        a.enable_route_sampling();
        b.enable_route_sampling();
        let mut wire = [0; 128];
        let mut plain = [0; 128];

        // Neither of A's first two frames reaches B, so A enters its normal hold.
        a.seal_stream(b"first", &mut wire, 0).unwrap();
        a.seal_stream(b"second", &mut wire, 10).unwrap();
        let (_, len) = a.stream_ack(&mut wire, 260).unwrap();
        assert_eq!(wire[7], STREAM_PROBE);
        assert!(a.note_route_stream_dispatch(&wire[..len], 260));

        // B's probe has an empty feedback watermark and cannot clear A's hold.
        b.mark_room_detour();
        let (_, len) = b.stream_ack(&mut wire, 262).unwrap();
        assert_eq!(wire[7], STREAM_PROBE);
        assert_eq!(a.open_at(Transport::Direct(right), &wire[..len], &mut plain, 263), Some(PairPacket::Stream(0)));
        let (_, len) = a.stream_ack(&mut wire, 263).expect("the peer's bare ACK goes at once");
        assert_eq!((wire[7], len), (0, STREAM_OVERHEAD));
        assert!(a.stream_ack(&mut wire, 325).is_none(), "the local probe still observes the spacing");
        assert!(a.stream_ack(&mut wire, 326).is_some());
        assert_eq!(wire[7], STREAM_PROBE, "the ordinary hold probe resumes");
    }

    #[test]
    fn stream_piggyback_and_bare_feedback_stop_the_stall_then_existing_fallback_clears_it() {
        let (mut a, mut b, _live, [left, right]) = direct_pair();
        let mut wire = [0; 128];
        let mut plain = [0; 128];
        let direct_a = Transport::Direct(left);
        let direct_b = Transport::Direct(right);

        let (_, len) = a.seal_stream(b"one", &mut wire, 10).unwrap();
        assert_eq!(b.open_at(direct_a, &wire[..len], &mut plain, 12), Some(PairPacket::Stream(3)));
        let (_, len) = b.seal_stream(b"two", &mut wire, 20).unwrap();
        assert_eq!(a.open_at(direct_b, &wire[..len], &mut plain, 21), Some(PairPacket::Stream(3)));
        assert!(!a.stream_stalled(260));
        assert!(b.stream_ack(&mut wire, 83).is_none(), "piggyback paid the debt");

        let (_, len) = a.seal_stream(b"three", &mut wire, 30).unwrap();
        assert_eq!(b.open_at(direct_a, &wire[..len], &mut plain, 31), Some(PairPacket::Stream(5)));
        assert!(b.stream_ack(&mut wire, 82).is_none());
        let (destination, len) = b.stream_ack(&mut wire, 83).unwrap();
        assert_eq!((destination, len), (left, PAIR_OVERHEAD + ACK_BYTES));
        assert_eq!(a.open_at(direct_b, &wire[..len], &mut plain, 84), Some(PairPacket::Stream(0)));
        assert!(!a.stream_stalled(400));
        assert!(b.stream_ack(&mut wire, 146).is_none());
        // The return DATA still needs feedback even if its receiver sent a bare ACK only later.
        assert!(!b.stream_stalled(270));

        a.seal_stream(b"lost", &mut wire, 400).unwrap();
        assert!(!a.stream_stalled(669), "one lost stream frame must not end a link");
        a.seal_stream(b"also lost", &mut wire, 670).unwrap();
        assert!(a.seal_stream(b"hold", &mut wire, 920).is_none());
        assert!(!a.stream_stalled(1_169));
        assert!(a.stream_stalled(1_170));
        let len = a.fallback(&mut wire).unwrap();
        assert_eq!(b.open_at(Transport::Hub, &wire[..len], &mut plain, 1_171), Some(PairPacket::Fallback));
        assert!(!a.stream_stalled(1_171));
        assert!(a.seal_stream(b"use the hub", &mut wire, 1_172).is_none());
        assert!(!a.awaiting_delivery());
        assert!(a.next_relay().is_none());
    }

    #[test]
    fn stream_quiet_enters_hold_before_fallback() {
        let (mut a, _, _live, _) = direct_pair();
        let mut wire = [0; 128];
        assert!(a.seal_stream(b"one", &mut wire, 1).is_some());
        assert!(a.seal_stream(b"two", &mut wire, 17).is_some());
        assert!(a.seal_stream(b"hub copy", &mut wire, 267).is_none(),
            "stream kept sealing gameplay after the hold deadline");
        assert!(!a.stream_stalled(267));
        for time in [267, 330, 393, 456] {
            let (_, size) = a.stream_ack(&mut wire, time).unwrap();
            assert_eq!((size, wire[7]), (STREAM_OVERHEAD, STREAM_PROBE));
            assert!(a.stream_ack(&mut wire, time + 1).is_none());
        }
        assert_eq!(a.stream_holds(), 1);
        assert!(!a.stream_stalled(516));
        assert!(a.stream_stalled(517));
        assert!(a.stream_ack(&mut wire, 517).is_none());
        assert!(a.fallback(&mut wire).is_some());
        // During the rest of the three-second cut no stream bytes are retained
        // or sent. The existing direct recovery has its own proof cadence.
        for time in (518..3_001).step_by(16) {
            assert!(a.seal_stream(b"hub", &mut wire, time).is_none());
            assert!(!a.stream_stalled(time));
        }
        assert_eq!(a.stream_holds(), 1);
        assert!(a.next_relay().is_none());
    }

    fn answer_stream(
        sender: &mut PairSession, receiver: &mut PairSession, route: [SocketAddrV4; 2],
        wire: &mut [u8], len: usize, receive_at: u64, answer_at: u64,
    ) {
        let mut plain = [0; 128];
        assert!(receiver.open_at(Transport::Direct(route[0]), &wire[..len], &mut plain, receive_at).is_some());
        let (_, len) = receiver.stream_ack(wire, receive_at).unwrap();
        assert_eq!(wire[7], 0);
        assert_eq!(sender.open_at(Transport::Direct(route[1]), &wire[..len], &mut plain, answer_at), Some(PairPacket::Stream(0)));
        assert_eq!(sender.stream_last_progress(), Some(answer_at));
        assert!(!sender.stream_stalled(answer_at));
    }

    #[test]
    fn stream_with_one_or_two_losses_at_four_hz_keeps_direct() {
        for lost in [1, 2] {
            let (mut a, mut b, _live, route) = direct_pair();
            let mut wire = [0; 128];
            a.seal_stream(b"lost", &mut wire, 10).unwrap();
            assert!(!a.stream_stalled(259));
            let (_, len) = a.seal_stream(b"next", &mut wire, 260).unwrap();
            if lost == 1 {
                answer_stream(&mut a, &mut b, route, &mut wire, len, 270, 280);
                assert!(a.seal_stream(b"direct", &mut wire, 510).is_some());
                assert_eq!(a.stream_holds(), 0);
            } else {
                assert!(a.seal_stream(b"hub", &mut wire, 510).is_none());
                let (_, n) = a.stream_ack(&mut wire, 510).unwrap();
                assert_eq!(wire[7], STREAM_PROBE);
                answer_stream(&mut a, &mut b, route, &mut wire, n, 520, 530);
                assert!(a.seal_stream(b"direct", &mut wire, 760).is_some());
                assert_eq!(a.stream_holds(), 1);
            }
        }
    }

    #[test]
    fn stream_with_300_ms_round_trip_does_not_fall_back() {
        let (mut a, mut b, _live, route) = direct_pair();
        let mut first = [0; 128];
        let mut wire = [0; 128];
        let (_, len) = a.seal_stream(b"first", &mut first, 1).unwrap();
        a.seal_stream(b"second", &mut wire, 17).unwrap();
        assert!(a.seal_stream(b"hub", &mut wire, 267).is_none());
        answer_stream(&mut a, &mut b, route, &mut first, len, 151, 301);
        assert!(a.seal_stream(b"direct", &mut wire, 302).is_some());
        assert_eq!(a.stream_holds(), 1);
    }

    #[test]
    fn stream_probe_recovers_a_300_ms_outage_without_fallback() {
        let (mut a, mut b, _live, route) = direct_pair();
        let mut wire = [0; 128];
        a.seal_stream(b"first", &mut wire, 1).unwrap();
        a.seal_stream(b"second", &mut wire, 17).unwrap();
        assert!(a.seal_stream(b"hub", &mut wire, 267).is_none());
        a.stream_ack(&mut wire, 267).unwrap();
        assert!(a.stream_ack(&mut wire, 329).is_none());
        let (_, len) = a.stream_ack(&mut wire, 330).unwrap();
        assert_eq!(wire[7], STREAM_PROBE);
        answer_stream(&mut a, &mut b, route, &mut wire, len, 340, 350);
        assert!(a.seal_stream(b"direct", &mut wire, 351).is_some());
        assert_eq!(a.stream_holds(), 1);
    }

    #[test]
    fn stream_rejects_payload_in_an_authenticated_probe_without_spending_receive_sequence() {
        let (mut a, mut b, _live, [left, _]) = direct_pair();
        let mut wire = [0; 128];
        let mut plain = [255; 128];
        let len = a.seal_parts(
            &a.stream.keys.tx, [STREAM, STREAM_PROBE], (70, a.traffic_term),
            [&[0; ACK_BYTES], b"no data allowed"], &mut wire,
        ).unwrap();
        assert!(b.open_at(Transport::Direct(left), &wire[..len], &mut plain, 10).is_none());
        assert_eq!(plain[0], 0);
        assert!(b.stream_ack(&mut wire, 11).is_none());
        let (_, len) = a.seal_stream(b"real", &mut wire, 12).unwrap();
        assert_eq!(b.open_at(Transport::Direct(left), &wire[..len], &mut plain, 13), Some(PairPacket::Stream(4)));
    }

    #[test]
    fn stream_progress_survives_a_600_ms_install_lag() {
        let (mut a, mut b, live, [left, right]) = direct_pair();
        let mut old = [0; 128];
        let (_, old_len) = a.seal_stream(b"old", &mut old, 10).unwrap();
        let mut last_feedback = 0;
        let mut wire = [0; 128];
        let mut plain = [0; 128];

        let _owners = install_next_term_with(&mut a, &mut b, &live, |a, b, retired| {
            if !retired {
                assert_eq!(b.open_at(Transport::Direct(left), &old[..old_len], &mut plain, 99),
                    Some(PairPacket::Stream(3)));
                return;
            }
            // The successor is already on the new term. The follower has
            // verified Retire but delays its own install for 600 ms.
            for now in (100..=700).step_by(75) {
                a.seal_stream(b"one", &mut wire, now).unwrap();
                let (_, len) = a.seal_stream(b"two", &mut wire, now + 1).unwrap();
                assert_eq!(b.open_at(Transport::Direct(left), &wire[..len], &mut plain, now + 2),
                    Some(PairPacket::Stream(3)));
                // Old-term gameplay cannot piggyback new-term feedback.
                b.seal_stream(b"old term", &mut wire, now + 2).unwrap();
                let (_, ack_len) = b.stream_ack(&mut wire, now + 3).unwrap();
                assert_eq!(&wire[32..40], &4u64.to_be_bytes(), "staged DATA got feedback under the old term");
                last_feedback = u64::from_be_bytes(wire[24..32].try_into().unwrap());
                assert_eq!(a.open_at(Transport::Direct(right), &wire[..ack_len], &mut plain, now + 4),
                    Some(PairPacket::Stream(0)));
                assert_eq!(a.stream_last_progress(), Some(now + 4));
                assert!(!a.stream_stalled(now + 4) && !b.stream_stalled(now + 4));
            }
        });

        let (_, len) = b.seal_stream(b"installed", &mut wire, 705).unwrap();
        assert_eq!(&wire[24..32], &(last_feedback + 1).to_be_bytes());
        assert_eq!(a.open_at(Transport::Direct(right), &wire[..len], &mut plain, 706),
            Some(PairPacket::Stream(9)));
        assert_eq!((a.stream_holds(), b.stream_holds()), (0, 0));
    }

    #[test]
    fn staged_stream_opens_before_install_and_retains_replay_after_handover() {
        let (mut a, mut b, live, [left, _]) = direct_pair();
        let from = Transport::Direct(left);
        let mut old = [0; 128];
        let (_, old_len) = a.seal_stream(b"old", &mut old, 6).unwrap();
        let mut next = [0; 128];
        let mut next_len = 0;
        let mut plain = [0; 128];
        let _owners = install_next_term_with(&mut a, &mut b, &live, |a, b, retired| {
            if !retired {
                b.seal_stream(b"before install", &mut plain, 7).unwrap();
                b.seal_stream(b"before install, again", &mut plain, 8).unwrap();
                assert!(!b.stream_stalled(260), "pending install fences the stall");
                assert_eq!(b.open_at(from, &old[..old_len], &mut plain, 261), Some(PairPacket::Stream(3)));
                (_, next_len) = a.seal_stream(b"new", &mut next, 262).unwrap();
                assert!(b.open_at(from, &next[..next_len], &mut plain, 263).is_none());
            } else {
                assert_eq!(b.open_at(from, &next[..next_len], &mut plain, 264), Some(PairPacket::Stream(3)));
                assert_eq!(&plain[..3], b"new");
            }
        });
        assert!(b.open_at(from, &next[..next_len], &mut plain, 265).is_none());
        assert!(b.open_at(from, &old[..old_len], &mut plain, 265).is_none());
        let (_, len) = a.seal_stream(b"continued", &mut next, 266).unwrap();
        assert_eq!(b.open_at(from, &next[..len], &mut plain, 267), Some(PairPacket::Stream(9)));
        assert_eq!(&plain[..9], b"continued");
        let (_, len) = b.stream_ack(&mut next, 268).unwrap();
        assert_eq!(a.open_at(Transport::Direct(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8)),
            &next[..len], &mut plain, 269), Some(PairPacket::Stream(0)));
        assert!(!a.stream_stalled(600) && !b.stream_stalled(600));
    }

    #[test]
    fn planned_reachability_uses_zero_two_or_four_disciplined_sends() {
        use super::super::member_control::Roster;
        let left = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7);
        let right = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8);
        let different_tuple = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9);
        let now = 7_000;
        let chair = [4; 16];
        for stale in [[false, false], [false, true], [true, false], [true, true]] {
            let (mut a, mut b, live) = pair();
            let probe = a.probe(1).unwrap();
            let answer = b.receive_probe(left, &probe, 2).unwrap().reply.unwrap();
            let confirm = a.receive_probe(right, &answer, 3).unwrap().reply.unwrap();
            let confirmed = b.receive_probe(left, &confirm, 4).unwrap().reply.unwrap();
            assert!(a.receive_probe(right, &confirmed, 5).unwrap().established.is_some());
            let (mut wire, mut plain) = ([0; 96], [0; 64]);
            install_direct_for_rtt(&mut a, &mut b, &mut wire, &mut plain);
            install_direct_for_rtt(&mut b, &mut a, &mut wire, &mut plain);
            let baseline_rtt = [a.relay_leg_rtt_ms(), b.relay_leg_rtt_ms()];

            // The introduction can predate the latest authenticated roster.
            let id = a.identity();
            let collection = Collection {
                room: id.room, term: id.coordinator_generation,
                roster_generation: id.roster_generation + 1, nonce: [17; 16],
            };
            let mut ids = [[0; 16]; 8];
            ids[..3].copy_from_slice(&[chair, id.members[0], id.members[1]]);
            let roster = Roster::new(collection.roster_generation, chair, ids).unwrap();
            let a_ask = HandoverAsk::new(collection, id.members[0], &roster, now, Arc::downgrade(&live)).unwrap();
            let b_ask = HandoverAsk::new(collection, id.members[1], &roster, now, Arc::downgrade(&live)).unwrap();
            let mut a_budget = RecoverySends::new();
            let mut b_budget = RecoverySends::new();
            assert!(a.poll_handover_reachability(&mut a_budget, now).is_none());
            if !stale[0] { a.last_direct_evidence_ms = Some(now - 1); }
            if !stale[1] { b.last_direct_evidence_ms = Some(now - 1); }
            let entropy = &mut |out: &mut [u8]| { out.fill(18); Ok(()) };
            assert!(!a.arm_handover_reachability(&b_ask, now, entropy));
            assert!(a.arm_handover_reachability(&a_ask, now, entropy));
            assert!(b.arm_handover_reachability(&b_ask, now, entropy));
            assert!(!a.arm_handover_reachability(&a_ask, now, entropy));
            let mut sent = 0;
            let (mut last_a, mut last_b) = (None, None);
            assert_eq!(a.handover_reachability_pending(&a_ask, now), stale[0]);
            assert_eq!(b.handover_reachability_pending(&b_ask, now), stale[1]);
            for tick in [now, now + 1, now + 200, now + 400, now + 600] {
                let mut deliver = |sender: &mut PairSession, receiver: &mut PairSession,
                                   budget: &mut RecoverySends, last: &mut Option<u64>, from, to| {
                    if let Some(send) = sender.poll_handover_reachability(budget, tick) {
                        assert!(last.is_none_or(|previous| tick >= previous + 200));
                        *last = Some(tick);
                        assert_eq!(send.peer, to);
                        assert!(!receiver.receive_handover_reachability(different_tuple, &send.packet, tick));
                        assert!(receiver.receive_handover_reachability(from, &send.packet, tick));
                        assert!(!receiver.receive_handover_reachability(from, &send.packet, tick));
                        sent += 1;
                    }
                };
                deliver(&mut a, &mut b, &mut a_budget, &mut last_a, left, right);
                deliver(&mut b, &mut a, &mut b_budget, &mut last_b, right, left);
            }
            assert_eq!(sent, 2 * usize::from(stale[0]) + 2 * usize::from(stale[1]));
            assert!(!a.handover_reachability_pending(&a_ask, now + 600));
            assert!(!b.handover_reachability_pending(&b_ask, now + 600));
            let mut reports = super::super::reachability::Reports::new(collection, roster).unwrap();
            for (id, pair) in id.members.into_iter().zip([&a, &b]) {
                let report = collection.report_from_pairs(&roster, id, now + 600, [pair]).unwrap();
                assert!(reports.insert(id, report));
            }
            assert_eq!(reports.graph(0b110).unwrap().fields().0[..3], [0, 4, 2]);
            assert_eq!([a.relay_leg_rtt_ms(), b.relay_leg_rtt_ms()], baseline_rtt);
            let unrelated = Collection { nonce: [19; 16], ..collection };
            if stale[0] {
                let mut other = super::super::reachability::Reports::new(unrelated, roster).unwrap();
                for (id, pair) in id.members.into_iter().zip([&a, &b]) {
                    let report = unrelated.report_from_pairs(&roster, id, now + 600, [pair]).unwrap();
                    assert!(other.insert(id, report));
                }
                assert_eq!(other.graph(0b110).unwrap().fields().0, [0; 8]);
            }
            drop(a_ask);
            assert!(!a.accepts_handover_check(right, now + 600));
            assert!(!b.accepts_handover_check(left, now + DIRECT_EVIDENCE_MS));
        }
    }

    #[test]
    fn report_turnaround_comes_from_an_unambiguous_proof_for_the_live_tuple() {
        let address_a = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7);
        let address_b = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8);
        let wrong = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9);
        for duplicate in [false, true] {
            let (mut a, mut b, _live) = pair();
            let probe = a.probe(1).unwrap();
            let mut answer = b.receive_probe(address_a, &probe, 3).unwrap().reply.unwrap();
            if duplicate {
                answer = b.receive_probe(address_a, &probe, 4).unwrap().reply.unwrap();
            }
            let confirm = a.receive_probe(address_b, &answer, 8).unwrap().reply.unwrap();
            assert!(b.receive_probe(wrong, &confirm, 9).is_none());
            let confirmed = b.receive_probe(address_a, &confirm, 21).unwrap().reply.unwrap();
            assert!(a.receive_probe(wrong, &confirmed, 22).is_none());
            assert!(a.receive_probe(address_b, &confirmed, 34).unwrap().established.is_some());
            assert_eq!(a.relay_leg_rtt_ms(), 0);
            assert_eq!(b.relay_leg_rtt_ms(), 0);

            let mut wire = [0; 96];
            let mut plain = [0; 64];
            install_direct_for_rtt(&mut a, &mut b, &mut wire, &mut plain);
            assert_eq!(a.relay_leg_rtt_ms(), 0);
            install_direct_for_rtt(&mut b, &mut a, &mut wire, &mut plain);
            assert_eq!(a.relay_leg_rtt_ms(), 26);
            assert_eq!(b.relay_leg_rtt_ms(), if duplicate { 0 } else { 18 });

            let n = a.fallback(&mut wire).unwrap();
            assert_eq!(b.open(Transport::Hub, &wire[..n], &mut plain), Some(PairPacket::Fallback));
            assert_eq!(a.relay_leg_rtt_ms(), 0);
            assert_eq!(b.relay_leg_rtt_ms(), 0);
        }
    }

    #[test]
    fn duplicate_echo_across_candidates_cannot_time_either_dispatch() {
        let (mut a, mut b, _live) = pair();
        let first = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7);
        let second = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8);
        let probe = a.probe(1).unwrap();
        let answer = b.receive_probe(first, &probe, 2).unwrap().reply.unwrap();
        assert_eq!(b.receive_probe(second, &probe, 3).unwrap().reply, Some(answer));
        let confirm = a.receive_probe(first, &answer, 4).unwrap().reply.unwrap();
        assert_eq!(a.receive_probe(second, &answer, 5).unwrap().reply, Some(confirm));
        let done = b.receive_probe(first, &confirm, 6).unwrap().reply.unwrap();
        assert!(a.receive_probe(first, &done, 7).unwrap().established.is_some());
        let mut wire = [0; 96];
        let mut plain = [0; 64];
        install_direct_for_rtt(&mut a, &mut b, &mut wire, &mut plain);
        install_direct_for_rtt(&mut b, &mut a, &mut wire, &mut plain);
        assert!(a.relay_leg_live() && b.relay_leg_live());
        assert_eq!((a.relay_leg_rtt_ms(), b.relay_leg_rtt_ms()), (0, 0));
    }

    fn install_direct_for_rtt(local: &mut PairSession, other: &mut PairSession, wire: &mut [u8], plain: &mut [u8]) {
        let n = local.offer_direct(wire).unwrap();
        let PairPacket::AcceptedOffer(offer) = other.open(Transport::Hub, &wire[..n], plain).unwrap()
        else { panic!("proved route rejected"); };
        let n = other.acknowledge_direct(offer, wire).unwrap();
        assert_eq!(local.open(Transport::Hub, &wire[..n], plain), Some(PairPacket::DirectActive));
    }

    #[test]
    fn a_creator_pair_never_enters_a_hand_over() {
        use super::super::{
            authority::{AuthorityRoster, Voter},
            migration::{MemberRoute, MigrationState},
            planned_handover::{PlannedHandover, Preparation},
        };

        // Both members survive the hand-over, as a staying creator and its guest do.
        let (mut a, mut b, predecessor_control) = pair();
        let scope = a.identity();
        let chair_id = [4; 16];
        let voter = |id: [u8; 16]| {
            Voter::new(scope.room, id, &mut |out: &mut [u8]| { out.fill(id[0]); Ok(()) }).unwrap()
        };
        let chair = voter(chair_id);
        let (a_voter, b_voter) = (voter(scope.members[0]), voter(scope.members[1]));
        let old = AuthorityRoster::new(scope.room, 4, &[chair.identity(), a_voter.identity(), b_voter.identity()]).unwrap();
        let survivors = AuthorityRoster::new(scope.room, 5, &[a_voter.identity(), b_voter.identity()]).unwrap();
        let mut map = [None; 8];
        for (slot, (i, member)) in map.iter_mut().zip([chair_id, scope.members[0], scope.members[1]].into_iter().enumerate()) {
            *slot = Some(MemberRoute { member, virtual_ip: Ipv4Addr::new(127, 0, 0, i as u8 + 1) });
        }
        let mut snapshot = MigrationState::new((scope.room, 3, 4), 4, None, map).unwrap();
        snapshot.planned_chair = Some(chair_id);
        snapshot.restrict_to_planned();
        snapshot.bind_cohort(old.fingerprint(), Arc::downgrade(&predecessor_control));
        let plan = PlannedHandover { predecessor: &old, survivors: &survivors, candidate: scope.members[0], manifest: [14; 32] };
        let prepare = Preparation::sign(plan.retirement_body(&snapshot, &chair).unwrap(), &chair);
        let owner = RetainedPairs::prepare(&snapshot, &plan, &prepare).unwrap();

        a.mark_creator_pair();
        assert!(!a.begin_handover(&owner), "the pair with the creator stays in its term");
        assert!(!a.handover_pending() && !a.send_blocked());
        assert!(b.begin_handover(&owner), "any other pair of two survivors enters it");
    }

    #[test]
    fn signed_handover_keeps_delivery_and_room_owned_liveness() {
        use super::super::{
            authority::{AuthorityRoster, LeaseAttempt, RosterTransition, Voter},
            member_control::MemberSide,
            migration::{MemberRoute, MigrationState},
            planned_handover::{PlannedHandover, Preparation, Retirement},
            relay::Promotion,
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
        assert!(owner_a.shadow_boundary(&[&a]).is_none());
        assert!(a.begin_handover(&owner_a) && b.begin_handover(&owner_b));
        assert!(owner_a.shadow_boundary(&[&a]).is_none());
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
        let transfer: [u8; 32] = prepare.as_bytes()[32..64].try_into().unwrap();
        assert!(owner_a.shadow_boundary(&[]).is_none());
        assert!(owner_b.shadow_boundary(&[]).is_none());
        let boundary = owner_a.shadow_boundary(&[&a]).unwrap();
        assert_eq!(owner_b.shadow_boundary(&[&b]), Some(boundary));
        assert_ne!(boundary, transfer);
        // A newer snapshot can revoke the old control proof even when the
        // pair itself remains live and drained.
        let current = Arc::new(());
        let mut stale = MigrationState::decode(&snapshot.encode()).unwrap();
        stale.planned_chair = Some(chair_id);
        stale.bind_cohort(old.fingerprint(), Arc::downgrade(&current));
        let revoked = RetainedPairs::prepare(&stale, &plan, &prepare).unwrap();
        assert_eq!(revoked.shadow_boundary(&[&a]), Some(boundary));
        drop(current);
        assert!(revoked.shadow_boundary(&[&a]).is_none());
        assert!(owner_a.shadow_boundary(&[&a, &a]).is_none());
        assert!(owner_a.shadow_boundary(&[&a; 8]).is_none());
        // A second follower makes the old-control report a set, whereas
        // either successor shadow is still just one authenticated pair.
        {
            let c = voter([7; 16]);
            let members = [chair.identity(), a_voter.identity(), b_voter.identity(), c.identity()];
            let prior = AuthorityRoster::new(scope.room, 4, &members).unwrap();
            let next = AuthorityRoster::new(scope.room, 5, &members[1..]).unwrap();
            map[3] = Some(MemberRoute { member: c.identity().member, virtual_ip: local(4) });
            let mut state = MigrationState::new((scope.room, 3, 4), 4, None, map).unwrap();
            state.planned_chair = Some(chair_id);
            state.restrict_to_planned();
            state.bind_cohort(prior.fingerprint(), Arc::downgrade(&predecessor_control));
            let many = PlannedHandover { predecessor: &prior, survivors: &next, ..plan };
            let signed = Preparation::sign(many.retirement_body(&state, &chair).unwrap(), &chair);
            let owner = RetainedPairs::prepare(&state, &many, &signed).unwrap();
            let drain = |peer, id| {
                let identity = PairIdentity { pair: [id; 16], members: [scope.members[0], peer], ..scope };
                let session = |member| PairSession::new(identity, member, &[7; 32], [id; 16],
                    1_000, 1000, Arc::downgrade(&predecessor_control)).unwrap();
                let mut left = session(scope.members[0]);
                let mut right = session(peer);
                assert!(left.begin_handover(&owner) && right.begin_handover(&owner));
                let mut frame = [0; PAIR_OVERHEAD + ACK_BYTES];
                for _ in 0..2 {
                    send(&mut left, &mut right, &mut frame);
                    send(&mut right, &mut left, &mut frame);
                }
                (left, right)
            };
            let (ab, ba) = drain(scope.members[1], 11);
            let (ac, _) = drain(c.identity().member, 10);
            let report = owner.shadow_boundary(&[&ab, &ac]).unwrap();
            assert_eq!(owner.shadow_boundary(&[&ac, &ab]), Some(report));
            assert_ne!(owner.shadow_boundary(&[&ab]).unwrap(), report);
            assert!(owner.shadow_boundary(&[&ba, &ac]).is_none());
            let (replacement, _) = drain(scope.members[1], 12);
            assert!(owner.shadow_boundary(&[&ab, &replacement]).is_none());
        }
        // A foreign transfer must not reuse a previously acknowledged pair.
        let other_plan = PlannedHandover { manifest: [15; 32], ..plan };
        let other_prepare = Preparation::sign(other_plan.retirement_body(&snapshot, &chair).unwrap(), &chair);
        let other_owner = RetainedPairs::prepare(&snapshot, &other_plan, &other_prepare).unwrap();
        assert!(other_owner.shadow_boundary(&[&a]).is_none());
        assert!(!a.cancel_handover(&other_owner));
        assert!(a.handover_drained());
        let mut shadow_wire = [0; SHADOW_FRAME_BYTES];
        assert!(!shadow_a.confirmed(ShadowPhase::Ready));
        assert!(shadow_a.seal(ShadowPhase::Installed, [8; 32], &mut shadow_wire).is_none());
        assert_eq!(shadow_a.seal(ShadowPhase::Ready, boundary, &mut shadow_wire), Some(SHADOW_FRAME_BYTES));
        assert!(shadow_a.queued(ShadowPhase::Ready));
        assert!(shadow_b.open(ShadowPhase::Ready, boundary, &shadow_wire));
        let mut second_shadow = follower_snapshot.prepare_shadow(&plan, &prepare, scope.members[1], MemberSide::Member, route_b).unwrap();
        assert!(!second_shadow.open(ShadowPhase::Ready, boundary, &shadow_wire));
        assert_eq!(shadow_b.seal(ShadowPhase::Ready, boundary, &mut shadow_wire), Some(SHADOW_FRAME_BYTES));
        assert!(shadow_a.open(ShadowPhase::Ready, boundary, &shadow_wire));
        assert!(shadow_a.confirmed(ShadowPhase::Ready));
        assert!(!shadow_b.confirmed(ShadowPhase::Ready));
        assert!(!shadow_b.queued(ShadowPhase::Installed));
        assert!(shadow_b.seal(ShadowPhase::Ready, boundary, &mut shadow_wire).is_none());
        assert!(shadow_b.queued(ShadowPhase::Ready));
        assert!(!shadow_b.queued(ShadowPhase::Ready));
        assert!(shadow_b.confirmed(ShadowPhase::Ready));

        assert!(shadow_a.seal(ShadowPhase::Installed, boundary, &mut shadow_wire).is_some());
        assert!(shadow_a.queued(ShadowPhase::Installed));
        assert!(shadow_b.open(ShadowPhase::Installed, boundary, &shadow_wire));
        assert!(shadow_b.seal(ShadowPhase::Installed, boundary, &mut shadow_wire).is_some());
        assert!(shadow_b.queued(ShadowPhase::Installed));
        assert!(shadow_a.open(ShadowPhase::Installed, boundary, &shadow_wire));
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
        assert!(Promotion::verify(&follower_snapshot, &plan, (&prepare, &impostor),
            &mut b_voter, (request, &votes), 112).is_none());
        assert!(Promotion::verify(&follower_snapshot, &plan, (&prepare, &retire),
            &mut b_voter, (request, &votes[..1]), 112).is_none());
        assert!(Promotion::verify(&follower_snapshot, &plan, (&prepare, &retire),
            &mut b_voter, (request, &votes), 112).is_some());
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
        // Even the exact retired owner cannot reopen either drain on an Abort.
        assert!(!a.cancel_handover(&owner_a));
        assert!(!b.cancel_handover(&owner_b));
        assert!(a.handover_drained() && b.handover_drained());
        assert!(a.install_handover(&mut owner_a));
        assert!(owner_a.shadow_boundary(&[&a]).is_none());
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

    /// A signed planned hand-over of the `pair()` room: the chair leaves and
    /// both members follow. Both drains and both installs are the real ones.
    /// The returned owners keep the adopted pair alive.
    fn install_next_term(a: &mut PairSession, b: &mut PairSession, control: &Arc<()>) -> [RetainedPairs; 2] {
        install_next_term_with(a, b, control, |_, _, _| {})
    }

    fn install_next_term_with(
        a: &mut PairSession, b: &mut PairSession, control: &Arc<()>,
        mut staged: impl FnMut(&mut PairSession, &mut PairSession, bool),
    ) -> [RetainedPairs; 2] {
        use super::super::{
            authority::{AuthorityRoster, Voter},
            migration::{MemberRoute, MigrationState},
            planned_handover::{PlannedHandover, Preparation, Retirement},
        };

        let scope = a.identity();
        let chair_id = [4; 16];
        let voter = |id: [u8; 16]| {
            Voter::new(scope.room, id, &mut |out: &mut [u8]| { out.fill(id[0]); Ok(()) }).unwrap()
        };
        let chair = voter(chair_id);
        let a_voter = voter(scope.members[0]);
        let b_voter = voter(scope.members[1]);
        let old = AuthorityRoster::new(scope.room, 4, &[chair.identity(), a_voter.identity(), b_voter.identity()]).unwrap();
        let survivors = AuthorityRoster::new(scope.room, 5, &[a_voter.identity(), b_voter.identity()]).unwrap();
        let mut map = [None; 8];
        for (slot, (i, member)) in map.iter_mut().zip([chair_id, scope.members[0], scope.members[1]].into_iter().enumerate()) {
            *slot = Some(MemberRoute { member, virtual_ip: Ipv4Addr::new(127, 0, 0, i as u8 + 1) });
        }
        let mut snapshot = MigrationState::new((scope.room, 3, 4), 4, None, map).unwrap();
        snapshot.planned_chair = Some(chair_id);
        snapshot.restrict_to_planned();
        snapshot.bind_cohort(old.fingerprint(), Arc::downgrade(control));
        let mut follower_snapshot = MigrationState::decode(&snapshot.encode()).unwrap();
        follower_snapshot.planned_chair = Some(chair_id);
        follower_snapshot.bind_cohort(old.fingerprint(), Arc::downgrade(control));
        let plan = PlannedHandover { predecessor: &old, survivors: &survivors, candidate: scope.members[0], manifest: [14; 32] };
        let body = plan.retirement_body(&snapshot, &chair).unwrap();
        let prepare = Preparation::sign(body, &chair);
        let retire = Retirement::sign(body, &chair);
        let mut owner_a = RetainedPairs::prepare(&snapshot, &plan, &prepare).unwrap();
        let mut owner_b = RetainedPairs::prepare(&follower_snapshot, &plan, &prepare).unwrap();

        assert!(a.begin_handover(&owner_a) && b.begin_handover(&owner_b));
        let mut marker = [0; PAIR_OVERHEAD + ACK_BYTES];
        fn send(from: &mut PairSession, to: &mut PairSession, wire: &mut [u8]) {
            let (mark, len) = from.handover_frame(wire).unwrap();
            assert!(from.handover_queued(mark));
            assert!(to.receive_handover(&wire[..len]));
        }
        for _ in 0..2 {
            send(a, b, &mut marker);
            send(b, a, &mut marker);
        }
        assert!(a.handover_drained() && b.handover_drained());
        assert!(owner_a.accept_retirement(&snapshot, &plan, &retire));
        assert!(a.install_handover(&mut owner_a));
        staged(a, b, false);
        assert!(owner_b.accept_retirement(&follower_snapshot, &plan, &retire));
        staged(a, b, true);
        assert!(b.install_handover(&mut owner_b));
        [owner_a, owner_b]
    }

    // P2-1. B sealed its ACCEPT in the old term and so committed its ingress,
    // but the ACCEPT reaches A only after both ends installed the next term.
    #[test]
    fn accepted_offer_without_its_ack_cuts_over_again_after_a_term_change() {
        exercise_offer_across_term_change(true);
    }

    // The same order of events when the old hub never delivered the OFFER.
    #[test]
    fn undelivered_offer_is_written_again_after_a_term_change() {
        exercise_offer_across_term_change(false);
    }

    fn exercise_offer_across_term_change(accepted: bool) {
        let (mut a, mut b, control) = pair();
        let a_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7);
        let b_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8);
        let probe = a.probe(1).unwrap();
        let answer = b.receive_probe(a_addr, &probe, 2).unwrap().reply.unwrap();
        let confirm = a.receive_probe(b_addr, &answer, 3).unwrap().reply.unwrap();
        let confirmed = b.receive_probe(a_addr, &confirm, 4).unwrap().reply.unwrap();
        assert!(a.receive_probe(b_addr, &confirmed, 5).unwrap().established.is_some());
        let mut wire = [0; 96];
        let mut plain = [0; 64];

        // B to A is committed on both ends and has carried data.
        install_direct_for_rtt(&mut b, &mut a, &mut wire, &mut plain);
        let (path, len) = b.seal_data(b"b1", &mut wire).unwrap();
        assert_eq!(path, Transport::Direct(a_addr));
        assert_eq!(a.open(Transport::Direct(b_addr), &wire[..len], &mut plain), Some(PairPacket::Data(2)));
        let (path, len) = a.delivery_ack(&mut wire).unwrap();
        assert_eq!(path, Transport::Direct(b_addr));
        assert_eq!(b.open(Transport::Direct(a_addr), &wire[..len], &mut plain),
            Some(PairPacket::DeliveryAcknowledged(1)));

        // A to B is on the hub. A offers; B's answer is still on the old hub.
        let (path, len) = a.seal_data(b"a1", &mut wire).unwrap();
        assert_eq!(path, Transport::Hub);
        assert_eq!(b.open(Transport::Hub, &wire[..len], &mut plain), Some(PairPacket::Data(2)));
        let mut old_offer = [0; 96];
        let offer_len = a.offer_direct(&mut old_offer).unwrap();
        let mut old_accept = [0; 96];
        let mut accept_len = 0;
        if accepted {
            let Some(PairPacket::AcceptedOffer(offer)) = b.open(Transport::Hub, &old_offer[..offer_len], &mut plain)
            else { panic!("proved route rejected") };
            accept_len = b.acknowledge_direct(offer, &mut old_accept).unwrap();
        }
        assert_eq!(b.transport.incoming_direct(), accepted);
        assert!(!a.transport.outgoing_direct());

        let _owners = install_next_term(&mut a, &mut b, &control);
        assert_eq!((a.identity().coordinator_generation, b.identity().coordinator_generation), (4, 4));

        // Nothing sealed for the old term opens in the new one, in either order.
        assert!(a.open(Transport::Hub, &old_accept[..accept_len.max(PAIR_OVERHEAD + SWITCH_BYTES)], &mut plain).is_none());
        assert!(b.open(Transport::Hub, &old_offer[..offer_len], &mut plain).is_none());
        assert!(!a.transport.outgoing_direct());

        // The committed direction keeps its path and its order.
        let (path, len) = b.seal_data(b"b2", &mut wire).unwrap();
        assert_eq!(path, Transport::Direct(a_addr));
        assert_eq!(a.open(Transport::Direct(b_addr), &wire[..len], &mut plain), Some(PairPacket::Data(2)));
        assert_eq!(&plain[..2], b"b2");
        assert!(a.open(Transport::Direct(b_addr), &wire[..len], &mut plain).is_none());

        // A's data stays ordered on the hub until a new-term cutover.
        let mut hub = [0; 96];
        let (path, hub_len) = a.seal_data(b"a2", &mut hub).unwrap();
        assert_eq!(path, Transport::Hub);
        assert!(b.open(Transport::Direct(a_addr), &hub[..hub_len], &mut plain).is_none());
        assert_eq!(b.open(Transport::Hub, &hub[..hub_len], &mut plain), Some(PairPacket::Data(2)));
        assert_eq!(&plain[..2], b"a2");

        // A writes a new offer for the new term, B answers it, A goes direct.
        let len = a.offer_direct(&mut wire).expect("the old-term offer still blocks a new one");
        assert_ne!(&wire[..len], &old_offer[..offer_len]);
        let Some(PairPacket::AcceptedOffer(offer)) = b.open(Transport::Hub, &wire[..len], &mut plain)
        else { panic!("the old-term ingress still blocks the new offer") };
        assert_eq!(offer.first_sequence, 3);
        assert!(!b.transport.incoming_direct());
        let len = b.acknowledge_direct(offer, &mut wire).unwrap();
        assert!(a.open(Transport::Hub, &old_accept[..accept_len.max(PAIR_OVERHEAD + SWITCH_BYTES)], &mut plain).is_none());
        assert_eq!(a.open(Transport::Hub, &wire[..len], &mut plain), Some(PairPacket::DirectActive));
        assert!(a.open(Transport::Hub, &wire[..len], &mut plain).is_none());
        assert!(a.transport.both_direct() && b.transport.both_direct());
        assert!(!a.direct_ended && !b.direct_ended);
        assert!(a.offer_direct(&mut wire).is_none() && b.offer_direct(&mut wire).is_none());

        let (path, len) = a.seal_data(b"a3", &mut wire).unwrap();
        assert_eq!(path, Transport::Direct(b_addr));
        assert_eq!(b.open(Transport::Direct(a_addr), &wire[..len], &mut plain), Some(PairPacket::Data(2)));
        assert_eq!(&plain[..2], b"a3");
        // No duplicate on either carrier, and the earlier hub frame stays spent.
        assert!(b.open(Transport::Direct(a_addr), &wire[..len], &mut plain).is_none());
        assert!(b.open(Transport::Hub, &wire[..len], &mut plain).is_none());
        assert!(b.open(Transport::Hub, &hub[..hub_len], &mut plain).is_none());
        let (path, len) = b.seal_data(b"b3", &mut wire).unwrap();
        assert_eq!(path, Transport::Direct(a_addr));
        assert_eq!(a.open(Transport::Direct(b_addr), &wire[..len], &mut plain), Some(PairPacket::Data(2)));
        assert_eq!(&plain[..2], b"b3");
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
            b.open_at(Transport::Direct(a_actual), &sealed[..len], &mut plain, 6),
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
        assert_eq!(a.open_at(Transport::Direct(b_actual), &ack[..ack_size], &mut plain, 7),
            Some(PairPacket::DeliveryAcknowledged(1)));
        assert!(a.direct_evidence().is_some() && b.direct_evidence().is_some());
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
        assert!(a.direct_evidence().is_none() && b.direct_evidence().is_none());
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


    #[test]
    fn fresh_recovery_proof_preserves_hub_delivery_until_ordered_cutover() {
        exercise_recovery(false);
    }

    #[test]
    fn provisional_recovery_cannot_switch_in_the_next_term_before_poll() {
        exercise_recovery(true);
    }

    // A scripted clock and channel allow replay at the exact reviewed scheduler.
    // Record only a side label and a time; this fixture never opens a socket.
    #[test]
    fn r739_silent_recovery_cadence_and_heal() {
        use std::collections::VecDeque;

        const DIRECT_ONE_WAY_MS: u64 = 25;
        const HUB_ONE_WAY_MS: u64 = 30;
        const ROW_END_MS: u64 = 240_000;

        let run = |heal_ms: u64, right_start_ms: u64, collect: bool| {
            let (a, b, _live) = pair();
            let mut peers = [a, b];
            let addr = [
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7),
                SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8),
            ];
            let mut budget = [RecoverySends::new(), RecoverySends::new()];
            let mut entropy = [|out: &mut [u8]| { out.fill(9); Ok(()) }; 2];
            let mut wire = [0; 96];
            let mut plain = [0; 64];
            let mut flights: VecDeque<(u64, usize, RecoverySend)> = VecDeque::new();
            let mut control: VecDeque<(u64, usize, Vec<u8>)> = VecDeque::new();
            let mut trace = [Vec::new(), Vec::new()];
            let mut offered = [false; 2];
            let mut proved_at = None;
            let len = peers[0].fallback(&mut wire).unwrap();
            assert_eq!(peers[1].open(Transport::Hub, &wire[..len], &mut plain),
                Some(PairPacket::Fallback));
            for now in 0..=if collect { 120_000 } else { ROW_END_MS } {
                while flights.front().is_some_and(|(at, ..)| *at == now) {
                    let (_, dst, datagram) = flights.pop_front().unwrap();
                    peers[dst].receive_direct_recovery(
                        addr[1 - dst], &datagram.packet, now, &mut entropy[dst],
                    );
                }
                while control.front().is_some_and(|(at, ..)| *at == now) {
                    let (_, dst, frame) = control.pop_front().unwrap();
                    match peers[dst].open(Transport::Hub, &frame, &mut plain) {
                        Some(PairPacket::AcceptedOffer(offer)) => {
                            let n = peers[dst].acknowledge_direct(offer, &mut wire).unwrap();
                            control.push_back((now + HUB_ONE_WAY_MS, 1 - dst, wire[..n].to_vec()));
                        }
                        Some(PairPacket::DirectActive) => {}
                        _ => offered[1 - dst] = false,
                    }
                }
                for side in 0..2 {
                    if side == 1 && now < right_start_ms {
                        continue;
                    }
                    if let Some(send) = peers[side].poll_direct_recovery(
                        &mut budget[side], Some(addr[1 - side]), now, &mut entropy[side],
                    ) {
                        if collect {
                            trace[side].push(now);
                        }
                        if now >= heal_ms {
                            flights.push_back((now + DIRECT_ONE_WAY_MS, 1 - side, send));
                        }
                    }
                    if peers[side].transport.endpoint().is_none() {
                        offered[side] = false;
                    }
                    if !offered[side] {
                        if let Some(n) = peers[side].offer_direct(&mut wire) {
                            offered[side] = true;
                            control.push_back((now + HUB_ONE_WAY_MS, 1 - side, wire[..n].to_vec()));
                        }
                    }
                }
                if peers.iter().all(|peer| peer.transport.endpoint().is_some()) {
                    proved_at.get_or_insert(now);
                }
                if peers.iter().all(|peer| peer.transport.both_direct()) {
                    let (path, n) = peers[0].seal_data(b"after heal", &mut wire).unwrap();
                    assert!(matches!(path, Transport::Direct(_)));
                    assert_eq!(peers[1].open(Transport::Direct(addr[0]), &wire[..n], &mut plain),
                        Some(PairPacket::Data(10)));
                    return (trace, proved_at, Some(now));
                }
            }
            (trace, proved_at, None)
        };

        for offset in [0, 400] {
            let (trace, proof, resumed) = run(u64::MAX, offset, true);
            assert_eq!(&trace[0][..5], &[1_000, 3_000, 7_000, 15_000, 31_000]);
            assert_eq!(&trace[1][..5], &[1_000 + offset, 3_000 + offset,
                7_000 + offset, 15_000 + offset, 31_000 + offset]);
            for side in &trace {
                assert_eq!(side.iter().take_while(|&&time| time < 60_000).count(), 5);
            }
            assert_eq!((proof, resumed), (None, None));
            println!("R739 silent offset_ms={offset} left_ms={:?} right_ms={:?}", trace[0], trace[1]);

            let mut successes = Vec::new();
            let mut missing = 0;
            for heal in (0..120_000).step_by(1_000) {
                let (_, proof, resumed) = run(heal, offset, false);
                if [2_000, 5_000, 12_000, 20_000, 50_000].contains(&heal) {
                    println!("R741 cut offset_ms={offset} heal_ms={heal} proof_ms={:?} direct_ms={:?}",
                        proof.map(|at| at - heal), resumed.map(|at| at - heal));
                }
                match resumed {
                    Some(at) => successes.push((at - heal, proof.unwrap() - heal, heal)),
                    None => missing += 1,
                }
            }
            assert_eq!(missing, 0);
            successes.sort_unstable();
            let mid = successes[successes.len() / 2];
            let slow = successes.last().unwrap();
            println!(
                "R739 healed offset_ms={offset} samples=120 missing={missing} best={:?} median={mid:?} worst={slow:?} tuple=(resume_ms,proof_ms,heal_at_ms)",
                successes.first().unwrap(),
            );
        }
    }

    fn exercise_recovery(change_term: bool) {
        let (mut a, mut b, _live) = pair();
        let address_a = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7);
        let old_address_b = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8);
        let address_b = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9);
        let mut wire = [0; 96];
        let mut plain = [0; 64];
        let mut a_budget = RecoverySends::new();
        let mut b_budget = RecoverySends::new();
        let mut a_entropy = |bytes: &mut [u8]| { bytes.fill(10); Ok(()) };
        let mut b_entropy = |bytes: &mut [u8]| { bytes.fill(11); Ok(()) };

        let setup = a.probe(1).unwrap();
        // The failed route had already consumed one stream sequence.
        a.stream.state.record_sent(1);
        a.stream.state.direct.sent(1, true, false, 1);
        let length = a.fallback(&mut wire).unwrap();
        assert_eq!(b.open(Transport::Hub, &wire[..length], &mut plain), Some(PairPacket::Fallback));
        assert!(a.poll_direct_recovery(&mut a_budget, Some(old_address_b), 5_000, &mut a_entropy).is_none());
        assert!(b.poll_direct_recovery(&mut b_budget, None, 5_000, &mut b_entropy).is_none());
        assert!(!b.receive_direct_recovery(address_a, &setup, 6_000, &mut b_entropy));
        assert!(b.receive_probe(address_a, &setup, 6_000).is_none());

        let probe = a.poll_direct_recovery(&mut a_budget, Some(old_address_b), 6_000, &mut a_entropy).unwrap();
        assert_eq!(probe.peer, old_address_b);
        assert!(b.receive_direct_recovery(address_a, &probe.packet, 6_000, &mut b_entropy));
        assert!(!b.receive_direct_recovery(address_a, &probe.packet, 6_000, &mut b_entropy));
        let answer = b.poll_direct_recovery(&mut b_budget, None, 6_000, &mut b_entropy).unwrap();
        assert_eq!(answer.peer, address_a);
        assert!(a.receive_direct_recovery(address_b, &answer.packet, 6_001, &mut a_entropy));
        assert!(a.poll_direct_recovery(&mut a_budget, None, 6_199, &mut a_entropy).is_none());
        assert!(a.offer_direct(&mut wire).is_none());
        let (path, length) = a.seal_data(b"fallback", &mut wire).unwrap();
        assert_eq!(path, Transport::Hub);
        assert_eq!(b.open(path, &wire[..length], &mut plain), Some(PairPacket::Data(8)));
        assert_eq!(&plain[..8], b"fallback");

        let confirm = a.poll_direct_recovery(&mut a_budget, None, 6_200, &mut a_entropy).unwrap();
        assert_eq!(confirm.peer, address_b);
        assert!(b.receive_direct_recovery(address_a, &confirm.packet, 6_200, &mut b_entropy));
        let confirmed = b.poll_direct_recovery(&mut b_budget, None, 6_200, &mut b_entropy).unwrap();
        assert!(a.receive_direct_recovery(address_b, &confirmed.packet, 6_201, &mut a_entropy));
        assert!(a.direct_ended && b.direct_ended);
        if change_term {
            assert_eq!(a.transport.endpoint(), Some(address_b));
            a.install_scope(a.traffic_term + 1, a.live_roster + 1);
            assert!(a.offer_direct(&mut wire).is_none());
            assert!(a.transport.endpoint().is_none());
            assert_eq!(a.seal_data(b"new term", &mut wire).unwrap().0, Transport::Hub);
            return;
        }
        assert!(b.offer_direct(&mut wire).is_none());
        {
            let (caller, other) = (&mut a, &mut b);
            // The proof has succeeded but outbound still goes via the hub
            // until the receiver's ordered cutover ACK is accepted.
            let length = caller.offer_direct(&mut wire).unwrap();
            let PairPacket::AcceptedOffer(offer) = other.open(Transport::Hub, &wire[..length], &mut plain).unwrap()
            else { panic!("proved route rejected"); };
            let (path, length) = caller.seal_data(b"hub during cutover", &mut wire).unwrap();
            assert_eq!(path, Transport::Hub);
            assert_eq!(other.open(path, &wire[..length], &mut plain), Some(PairPacket::Data(18)));
            let length = other.acknowledge_direct(offer, &mut wire).unwrap();
            assert_eq!(caller.open(Transport::Hub, &wire[..length], &mut plain), Some(PairPacket::DirectActive));
        }
        assert!(a.seal_stream(b"one-way", &mut wire, 6_201).is_none());
        assert!(!a.stream_stalled(6_501));
        // A is sending direct while B still sends over the hub. A's
        // retained frame must not be mistaken for an overdue fallback.
        let (path, length) = a.seal_data(b"one way", &mut wire).unwrap();
        assert_eq!(path, Transport::Direct(address_b));
        assert!(a.awaiting_delivery() && a.next_relay().is_none());
        assert!(!a.relay_queued(a.delivery.sent_through()));
        assert_eq!(b.open(Transport::Direct(address_a), &wire[..length], &mut plain), Some(PairPacket::Data(7)));
        let length = b.offer_direct(&mut wire).unwrap();
        let PairPacket::AcceptedOffer(offer) = a.open(Transport::Hub, &wire[..length], &mut plain).unwrap()
        else { panic!("reverse proved route rejected"); };
        let length = a.acknowledge_direct(offer, &mut wire).unwrap();
        // A finished both cutovers; its ACCEPT is still crossing the hub. B has
        // committed A's direction, so A's stream must open and be answered now.
        let mut early = [0; 96];
        let (destination, early_len) = a.seal_stream(b"early", &mut early, 6_502).unwrap();
        assert_eq!(destination, address_b);
        assert!(b.direct_ended);
        assert_eq!(b.open_at(Transport::Direct(address_a), &early[..early_len], &mut plain, 6_502),
            Some(PairPacket::Stream(5)), "stream lost while the reverse ACCEPT is in flight");
        let (destination, ack_len) = b.stream_ack(&mut early, 6_502).unwrap();
        assert_eq!(destination, address_a);
        assert_eq!(a.open_at(Transport::Direct(address_b), &early[..ack_len], &mut plain, 6_502),
            Some(PairPacket::Stream(0)));
        // c73c5f2 (R1002 G1 review, 2026-12-27) kept B's own stream DATA behind
        // A's hub ACCEPT only because B's direction was committed by that ACCEPT
        // alone. A's authenticated direct stream now proves that commit (co8,
        // 2026-12-29): B completes on it. The ACCEPT that follows commits
        // nothing more; it opens as DirectActive once, because the caller has
        // not asked take_direct_active (co8 review), and is spent after that.
        // Reliable order is kept by the hub-first rule in seal_data.
        assert!(!b.direct_ended);
        assert!(b.seal_stream(b"now", &mut early, 6_502).is_some());
        assert_eq!(b.open(Transport::Hub, &wire[..length], &mut plain), Some(PairPacket::DirectActive));
        assert!(b.open(Transport::Hub, &wire[..length], &mut plain).is_none());
        assert!(!b.take_direct_active());
        assert!(!a.direct_ended && !b.direct_ended);
        assert_eq!(a.last_direct_endpoint, Some(address_b));
        assert_eq!(b.last_direct_endpoint, Some(address_a));
        // A's Confirm was credited at 6200 and returned at 6201.
        // B's Answer was credited at 6000 and the Confirm arrived at 6200.
        assert_eq!(a.relay_leg_rtt_ms(), 1);
        assert_eq!(b.relay_leg_rtt_ms(), 200);
        let (destination, length) = a.seal_stream(b"again", &mut wire, 6_503).unwrap();
        assert_eq!(destination, address_b);
        assert_eq!(&wire[24..32], &3u64.to_be_bytes(), "fallback retains the stream nonce sequence");
        assert_eq!(b.open_at(Transport::Direct(address_a), &wire[..length], &mut plain, 6_504),
            Some(PairPacket::Stream(5)));
        let (path, length) = a.seal_data(b"direct", &mut wire).unwrap();
        assert_eq!(path, Transport::Direct(address_b));
        assert_eq!(b.open(Transport::Direct(address_a), &wire[..length], &mut plain), Some(PairPacket::Data(6)));
        assert!(b.open(Transport::Hub, &wire[..length], &mut plain).is_none());
    }

    // co8 (core 207511a, 2026-12-29): after an outage A finished both cutovers
    // and streams direct, but its ACCEPT of B's offer does not reach B over the
    // hub. A only streams once it has committed B's direction, so A's direct
    // stream proves that ACCEPT. B must complete on it and stop sending over
    // the hub; otherwise A's direct lane gets no feedback and stalls again.
    #[test]
    fn a_direct_stream_from_a_peer_that_finished_completes_this_ends_cutover() {
        exercise_lost_accept(false);
    }

    // The same, with one of B's reliable frames still on the hub: B keeps the
    // hub's order first and completes only after that frame is acknowledged.
    #[test]
    fn a_reliable_frame_on_the_hub_is_delivered_before_this_end_completes() {
        exercise_lost_accept(true);
    }

    fn exercise_lost_accept(reliable_on_hub: bool) {
        let (mut a, mut b, _live) = pair();
        let address_a = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7);
        let old_address_b = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8);
        let address_b = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9);
        let mut wire = [0; 96];
        let mut plain = [0; 64];
        let mut a_budget = RecoverySends::new();
        let mut b_budget = RecoverySends::new();
        let mut a_entropy = |bytes: &mut [u8]| { bytes.fill(10); Ok(()) };
        let mut b_entropy = |bytes: &mut [u8]| { bytes.fill(11); Ok(()) };

        let _setup = a.probe(1).unwrap();
        a.stream.state.record_sent(1);
        a.stream.state.direct.sent(1, true, false, 1);
        let length = a.fallback(&mut wire).unwrap();
        assert_eq!(b.open(Transport::Hub, &wire[..length], &mut plain), Some(PairPacket::Fallback));
        assert!(a.poll_direct_recovery(&mut a_budget, Some(old_address_b), 5_000, &mut a_entropy).is_none());
        assert!(b.poll_direct_recovery(&mut b_budget, None, 5_000, &mut b_entropy).is_none());
        let probe = a.poll_direct_recovery(&mut a_budget, Some(old_address_b), 6_000, &mut a_entropy).unwrap();
        assert!(b.receive_direct_recovery(address_a, &probe.packet, 6_000, &mut b_entropy));
        let answer = b.poll_direct_recovery(&mut b_budget, None, 6_000, &mut b_entropy).unwrap();
        assert!(a.receive_direct_recovery(address_b, &answer.packet, 6_001, &mut a_entropy));
        let confirm = a.poll_direct_recovery(&mut a_budget, None, 6_200, &mut a_entropy).unwrap();
        assert!(b.receive_direct_recovery(address_a, &confirm.packet, 6_200, &mut b_entropy));
        let confirmed = b.poll_direct_recovery(&mut b_budget, None, 6_200, &mut b_entropy).unwrap();
        assert!(a.receive_direct_recovery(address_b, &confirmed.packet, 6_201, &mut a_entropy));

        // A's direction: offered, accepted, acknowledged.
        let length = a.offer_direct(&mut wire).unwrap();
        let PairPacket::AcceptedOffer(offer) = b.open(Transport::Hub, &wire[..length], &mut plain).unwrap()
        else { panic!("proved route rejected"); };
        let length = b.acknowledge_direct(offer, &mut wire).unwrap();
        assert_eq!(a.open(Transport::Hub, &wire[..length], &mut plain), Some(PairPacket::DirectActive));
        // B's direction: offered and committed by A. A's ACCEPT is lost on the hub.
        let length = b.offer_direct(&mut wire).unwrap();
        let PairPacket::AcceptedOffer(offer) = a.open(Transport::Hub, &wire[..length], &mut plain).unwrap()
        else { panic!("reverse proved route rejected"); };
        let _lost_accept = a.acknowledge_direct(offer, &mut wire).unwrap();
        assert!(!a.direct_ended && b.direct_ended);

        if reliable_on_hub {
            // B's reliable frame goes over the hub and is still in flight.
            let mut held = [0; 96];
            let (path, held_len) = b.seal_data(b"hub", &mut held).unwrap();
            assert_eq!(path, Transport::Hub);
            // A's stream completes B at once: the stream may switch now.
            let (destination, length) = a.seal_stream(b"early", &mut wire, 6_502).unwrap();
            assert_eq!(destination, address_b);
            assert_eq!(b.open_at(Transport::Direct(address_a), &wire[..length], &mut plain, 6_502),
                Some(PairPacket::Stream(5)));
            assert!(!b.direct_ended);
            // B's next reliable frame follows the in-flight one over the hub.
            let mut next = [0; 96];
            let (path, next_len) = b.seal_data(b"still hub", &mut next).unwrap();
            assert_eq!(path, Transport::Hub, "reliable data overtook a frame still on the hub");
            // The ordered hub delivers both, in order, once each.
            assert_eq!(a.open(Transport::Hub, &held[..held_len], &mut plain), Some(PairPacket::Data(3)));
            assert_eq!(a.open(Transport::Hub, &next[..next_len], &mut plain), Some(PairPacket::Data(9)));
            assert!(a.open(Transport::Hub, &held[..held_len], &mut plain).is_none());
            // R797: A, direct again, acknowledges the hub-carried frames, directly.
            let (path, length) = a.delivery_ack(&mut wire).unwrap();
            assert_eq!(path, Transport::Direct(address_b));
            assert_eq!(b.open(Transport::Direct(address_a), &wire[..length], &mut plain),
                Some(PairPacket::DeliveryAcknowledged(2)));
            // From now on B's reliable data goes direct, once and in order.
            let (path, length) = b.seal_data(b"direct", &mut wire).unwrap();
            assert_eq!(path, Transport::Direct(address_a));
            assert_eq!(a.open(Transport::Direct(address_b), &wire[..length], &mut plain), Some(PairPacket::Data(6)));
            assert!(a.open(Transport::Hub, &next[..next_len], &mut plain).is_none());
            // B's stream stays direct both ways.
            let (destination, length) = b.seal_stream(b"stream", &mut wire, 6_503).unwrap();
            assert_eq!(destination, address_a);
            assert_eq!(a.open_at(Transport::Direct(address_b), &wire[..length], &mut plain, 6_503),
                Some(PairPacket::Stream(6)));
            return;
        }

        // A streams direct; B admits it.
        let (destination, length) = a.seal_stream(b"after", &mut wire, 6_503).unwrap();
        assert_eq!(destination, address_b);
        assert_eq!(b.open_at(Transport::Direct(address_a), &wire[..length], &mut plain, 6_503),
            Some(PairPacket::Stream(5)));
        // That stream proves A committed B's direction: B is direct too and
        // its own stream goes direct, with no later hub ACCEPT and no timer.
        assert!(!b.direct_ended, "one end direct, the other still on the hub");
        assert!(b.transport.both_direct());
        let (destination, length) = b.seal_stream(b"back", &mut wire, 6_503)
            .expect("B still holds its stream for the hub");
        assert_eq!(destination, address_a);
        assert_eq!(a.open_at(Transport::Direct(address_b), &wire[..length], &mut plain, 6_503),
            Some(PairPacket::Stream(4)));
        // R797: nothing of B's is on the hub, so its reliable data goes direct at once.
        let (path, length) = b.seal_data(b"data", &mut wire).unwrap();
        assert_eq!(path, Transport::Direct(address_a));
        assert_eq!(a.open(Transport::Direct(address_b), &wire[..length], &mut plain), Some(PairPacket::Data(4)));
    }

    // co8 traced (topology-matrix-2, 2026-12-29 21:51Z), the crossing step by
    // step. Side 0 (A) offers; its proof attempt expires before side 1 (B) is
    // ready, so A proves again and offers a new incarnation. B then accepts the
    // OLD offer: its ACCEPT is "NOT taken" at A. A accepts B's own offer, B is
    // direct and streams direct, A stays in fallback with a committed ingress.
    // Today A's next proof expiry (10 s) tears that ingress down and A refuses
    // B's live stream (NO_RESULT); B stalls. B's direct stream must complete A.
    #[test]
    fn a_crossed_offer_after_a_proof_expiry_completes_on_the_peers_direct_stream() {
        let (mut a, mut b, _live) = pair();
        let address_a = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7);
        let address_b = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9);
        let mut wire = [0; 96];
        let mut plain = [0; 64];
        let mut a_budget = RecoverySends::new();
        let mut b_budget = RecoverySends::new();
        let mut a_entropy = |bytes: &mut [u8]| { bytes.fill(10); Ok(()) };
        let mut b_entropy = |bytes: &mut [u8]| { bytes.fill(11); Ok(()) };
        a.stream.state.record_sent(1);
        a.stream.state.direct.sent(1, true, false, 1);
        let length = a.fallback(&mut wire).unwrap();
        assert_eq!(b.open(Transport::Hub, &wire[..length], &mut plain), Some(PairPacket::Fallback));
        assert!(a.poll_direct_recovery(&mut a_budget, Some(address_b), 5_000, &mut a_entropy).is_none());
        assert!(b.poll_direct_recovery(&mut b_budget, None, 5_000, &mut b_entropy).is_none());
        let mut prove = |a: &mut PairSession, b: &mut PairSession, at: u64,
                         a_budget: &mut RecoverySends, b_budget: &mut RecoverySends| {
            let probe = a.poll_direct_recovery(a_budget, Some(address_b), at, &mut a_entropy).unwrap();
            assert!(b.receive_direct_recovery(address_a, &probe.packet, at, &mut b_entropy));
            let answer = b.poll_direct_recovery(b_budget, None, at, &mut b_entropy).unwrap();
            assert!(a.receive_direct_recovery(address_b, &answer.packet, at + 1, &mut a_entropy));
            let confirm = a.poll_direct_recovery(a_budget, None, at + 200, &mut a_entropy).unwrap();
            assert!(b.receive_direct_recovery(address_a, &confirm.packet, at + 200, &mut b_entropy));
            let confirmed = b.poll_direct_recovery(b_budget, None, at + 200, &mut b_entropy).unwrap();
            assert!(a.receive_direct_recovery(address_b, &confirmed.packet, at + 201, &mut a_entropy));
        };
        prove(&mut a, &mut b, 6_000, &mut a_budget, &mut b_budget);

        // A's first OFFER (incarnation N); it does not reach B yet.
        let mut first_offer = [0; 96];
        let first_len = a.offer_direct(&mut first_offer).unwrap();
        // A's proof attempt expires: the route is failed at A only (pending
        // dropped), and A proves again and offers N+1.
        let scope = a.recovery_scope();
        a.expire_recovery(scope, 16_300);
        assert!(a.transport.endpoint().is_none());
        prove(&mut a, &mut b, 16_400, &mut a_budget, &mut b_budget);
        let mut second_offer = [0; 96];
        let second_len = a.offer_direct(&mut second_offer).unwrap();

        // B accepts the OLD offer; its ACCEPT for N is not taken at A.
        let PairPacket::AcceptedOffer(old) = b.open(Transport::Hub, &first_offer[..first_len], &mut plain).unwrap()
        else { panic!("B refused the first offer") };
        let length = b.acknowledge_direct(old, &mut wire).unwrap();
        assert!(a.open(Transport::Hub, &wire[..length], &mut plain).is_none(), "ACCEPT for N was taken");
        // B offers its own direction, A accepts, B completes.
        let length = b.offer_direct(&mut wire).unwrap();
        let PairPacket::AcceptedOffer(reverse) = a.open(Transport::Hub, &wire[..length], &mut plain).unwrap()
        else { panic!("A refused B's offer") };
        let length = a.acknowledge_direct(reverse, &mut wire).unwrap();
        assert_eq!(b.open(Transport::Hub, &wire[..length], &mut plain), Some(PairPacket::DirectActive));
        // A's OFFER N+1 is refused at B: its ingress is committed to N.
        assert!(b.open(Transport::Hub, &second_offer[..second_len], &mut plain).is_none());
        assert!(!b.direct_ended && a.direct_ended);

        // B streams direct. A admits it and completes on it.
        let (destination, length) = b.seal_stream(b"live", &mut wire, 16_700).unwrap();
        assert_eq!(destination, address_a);
        assert_eq!(a.open_at(Transport::Direct(address_b), &wire[..length], &mut plain, 16_700),
            Some(PairPacket::Stream(4)));
        assert!(!a.direct_ended, "side 0 stays in fallback with a committed ingress");
        // Past A's second proof window B's stream still opens at A.
        assert!(a.poll_direct_recovery(&mut a_budget, None, 27_000, &mut a_entropy).is_none());
        let (destination, length) = b.seal_stream(b"later", &mut wire, 27_000).unwrap();
        assert_eq!(destination, address_a);
        assert_eq!(a.open_at(Transport::Direct(address_b), &wire[..length], &mut plain, 27_000),
            Some(PairPacket::Stream(5)), "NO_RESULT after the proof window");
        // A's own stream and data go direct and B takes them.
        let (destination, length) = a.seal_stream(b"back", &mut wire, 27_001).unwrap();
        assert_eq!(destination, address_b);
        assert_eq!(b.open_at(Transport::Direct(address_a), &wire[..length], &mut plain, 27_001),
            Some(PairPacket::Stream(4)));
        // R797: nothing of A's is on the hub, so its reliable data goes direct at once.
        let (path, length) = a.seal_data(b"data", &mut wire).unwrap();
        assert_eq!(path, Transport::Direct(address_b));
        assert_eq!(b.open(Transport::Direct(address_a), &wire[..length], &mut plain), Some(PairPacket::Data(4)));
    }

    /// The lost-ACCEPT state of co8: A finished both cutovers; B committed A's
    /// direction and offered its own; A's ACCEPT of that offer is still on the
    /// hub. Returns the pair, the two tuples and that ACCEPT.
    fn one_end_finished() -> (PairSession, PairSession, Arc<()>, [SocketAddrV4; 2], Vec<u8>) {
        one_end_finished_after(0, 0)
    }

    /// The same where B gave the host `before` messages before its offer and `late` ones after it; all arrive.
    fn one_end_finished_after(before: u8, late: u8) -> (PairSession, PairSession, Arc<()>, [SocketAddrV4; 2], Vec<u8>) {
        let (mut a, mut b, live) = pair();
        let address_a = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7);
        let old_address_b = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 8);
        let address_b = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 9);
        let mut wire = [0; 96];
        let mut plain = [0; 64];
        let mut a_budget = RecoverySends::new();
        let mut b_budget = RecoverySends::new();
        let mut a_entropy = |bytes: &mut [u8]| { bytes.fill(10); Ok(()) };
        let mut b_entropy = |bytes: &mut [u8]| { bytes.fill(11); Ok(()) };

        let _setup = a.probe(1).unwrap();
        a.stream.state.record_sent(1);
        a.stream.state.direct.sent(1, true, false, 1);
        let length = a.fallback(&mut wire).unwrap();
        assert_eq!(b.open(Transport::Hub, &wire[..length], &mut plain), Some(PairPacket::Fallback));
        assert!(a.poll_direct_recovery(&mut a_budget, Some(old_address_b), 5_000, &mut a_entropy).is_none());
        assert!(b.poll_direct_recovery(&mut b_budget, None, 5_000, &mut b_entropy).is_none());
        let probe = a.poll_direct_recovery(&mut a_budget, Some(old_address_b), 6_000, &mut a_entropy).unwrap();
        assert!(b.receive_direct_recovery(address_a, &probe.packet, 6_000, &mut b_entropy));
        let answer = b.poll_direct_recovery(&mut b_budget, None, 6_000, &mut b_entropy).unwrap();
        assert!(a.receive_direct_recovery(address_b, &answer.packet, 6_001, &mut a_entropy));
        let confirm = a.poll_direct_recovery(&mut a_budget, None, 6_200, &mut a_entropy).unwrap();
        assert!(b.receive_direct_recovery(address_a, &confirm.packet, 6_200, &mut b_entropy));
        let confirmed = b.poll_direct_recovery(&mut b_budget, None, 6_200, &mut b_entropy).unwrap();
        assert!(a.receive_direct_recovery(address_b, &confirmed.packet, 6_201, &mut a_entropy));

        let length = a.offer_direct(&mut wire).unwrap();
        let PairPacket::AcceptedOffer(offer) = b.open(Transport::Hub, &wire[..length], &mut plain).unwrap()
        else { panic!("proved route rejected"); };
        let length = b.acknowledge_direct(offer, &mut wire).unwrap();
        assert_eq!(a.open(Transport::Hub, &wire[..length], &mut plain), Some(PairPacket::DirectActive));
        let through_the_host = |a: &mut PairSession, b: &mut PairSession, count: u8| for n in 0..count {
            let (mut wire, mut plain) = ([0; 96], [0; 64]);
            let (path, length) = b.seal_data(&[n + 1], &mut wire).unwrap();
            assert_eq!(path, Transport::Hub);
            assert_eq!(a.open(Transport::Hub, &wire[..length], &mut plain), Some(PairPacket::Data(1)));
        };
        through_the_host(&mut a, &mut b, before);
        let length = b.offer_direct(&mut wire).unwrap();
        let offer = wire[..length].to_vec();
        through_the_host(&mut a, &mut b, late);
        let PairPacket::AcceptedOffer(offer) = a.open(Transport::Hub, &offer, &mut plain).unwrap()
        else { panic!("reverse proved route rejected"); };
        let length = a.acknowledge_direct(offer, &mut wire).unwrap();
        assert!(!a.direct_ended && b.direct_ended);
        (a, b, live, [address_a, address_b], wire[..length].to_vec())
    }

    // co8 review (2026-12-29): the open that completes this end on the peer's
    // direct stream returns the stream frame, so it cannot also return
    // DirectActive, the only result a product marks the pair direct again on
    // (Eden pair_engine.cpp recovery.activated, SSC pairs.rs `direct = true`).
    // Without a signal that end's product keeps the pair "ended" and its own
    // copies stay on the hub until the next fallback. The core tells it
    // exactly once: by `take_direct_active` after the opened frame, which is
    // still delivered, or by the late ACCEPT opening as DirectActive.
    #[test]
    fn a_completion_on_the_peers_stream_is_told_to_the_caller_exactly_once() {
        let (mut a, mut b, _live, [address_a, _], _accept) = one_end_finished();
        let mut wire = [0; 96];
        let mut plain = [0; 64];
        assert!(!a.take_direct_active(), "A was told by its ACCEPT (DirectActive) already");
        assert!(!b.take_direct_active(), "nothing to tell before the completion");

        let (_, length) = a.seal_stream(b"after", &mut wire, 6_503).unwrap();
        assert_eq!(b.open_at(Transport::Direct(address_a), &wire[..length], &mut plain, 6_503),
            Some(PairPacket::Stream(5)), "the completing frame itself is delivered");
        assert_eq!(&plain[..5], b"after");
        assert!(!b.direct_ended);
        assert!(b.take_direct_active(), "the caller is not told that the pair is direct again");
        assert!(!b.take_direct_active(), "told twice");

        // A later frame of the same route tells nothing more.
        let (_, length) = a.seal_stream(b"more", &mut wire, 6_520).unwrap();
        assert_eq!(b.open_at(Transport::Direct(address_a), &wire[..length], &mut plain, 6_520),
            Some(PairPacket::Stream(4)));
        assert!(!b.take_direct_active());
    }

    /// A message made after the return goes straight, at both ends, when nothing of ours is under way through the host.
    /// The host's link is ordered: the peer took our offer, so it has everything we gave the host before it. Until
    /// 2027-01-01 the end that completed on the peer's stream sent its next message through the host all the same
    /// (Eden p2p_recovery.cpp: one message in 9 of 72 runs, always the first new one and never an outstanding one).
    #[test]
    fn a_new_message_after_the_return_never_goes_through_the_host_when_the_old_ones_arrived() {
        for late in [0u8, 2] {
            let (mut a, mut b, _live, [address_a, address_b], _accept) = one_end_finished_after(3, late);
            let mut wire = [0; 96];
            let mut plain = [0; 64];
            let (_, length) = a.seal_stream(b"after", &mut wire, 6_503).unwrap();
            assert!(b.direct_ended, "its own side is not back yet");
            assert_eq!(b.open_at(Transport::Direct(address_a), &wire[..length], &mut plain, 6_503), Some(PairPacket::Stream(5)));
            assert!(!b.direct_ended);
            let (path, length) = b.seal_data(b"new", &mut wire).unwrap();
            if late == 0 {
                assert_eq!(path, Transport::Direct(address_a), "nothing is outstanding");
                assert_eq!(a.open(Transport::Direct(address_b), &wire[..length], &mut plain), Some(PairPacket::Data(3)));
            } else {
                // Messages given to the host after the offer may still be under way: the order holds.
                assert_eq!(path, Transport::Hub);
            }
            // The end that had the ACCEPT sends straight in both cases.
            let (path, _) = a.seal_data(b"new", &mut wire).unwrap();
            assert_eq!(path, Transport::Direct(address_b));
        }
    }

    // The same completion with a caller that does not ask: the peer's ACCEPT,
    // late on the hub, opens as the DirectActive it always was, once. A caller
    // that did ask gets nothing more from it.
    #[test]
    fn the_late_accept_after_a_completion_on_the_stream_opens_as_direct_active_once() {
        for asked in [false, true] {
            let (mut a, mut b, _live, [address_a, address_b], accept) = one_end_finished();
            let mut wire = [0; 96];
            let mut plain = [0; 64];
            let (_, length) = a.seal_stream(b"after", &mut wire, 6_503).unwrap();
            assert_eq!(b.open_at(Transport::Direct(address_a), &wire[..length], &mut plain, 6_503),
                Some(PairPacket::Stream(5)));
            if asked {
                assert!(b.take_direct_active());
                assert!(b.open(Transport::Hub, &accept, &mut plain).is_none(), "told twice");
            } else {
                assert_eq!(b.open(Transport::Hub, &accept, &mut plain), Some(PairPacket::DirectActive),
                    "the late ACCEPT tells a caller that never asked");
                assert!(!b.take_direct_active(), "told twice");
            }
            // A replay of that ACCEPT tells nothing.
            assert!(b.open(Transport::Hub, &accept, &mut plain).is_none());
            // R797: nothing of B's is on the hub, so its reliable data goes direct either way.
            let (path, length) = b.seal_data(b"data", &mut wire).unwrap();
            assert_eq!(path, Transport::Direct(address_a));
            assert_eq!(a.open(Transport::Direct(address_b), &wire[..length], &mut plain), Some(PairPacket::Data(4)));
        }
    }

    // A fallback after the completion: nothing is left to tell.
    #[test]
    fn a_fallback_drops_an_untold_completion() {
        let (mut a, mut b, _live, [address_a, _], _accept) = one_end_finished();
        let mut wire = [0; 96];
        let mut plain = [0; 64];
        let (_, length) = a.seal_stream(b"after", &mut wire, 6_503).unwrap();
        assert_eq!(b.open_at(Transport::Direct(address_a), &wire[..length], &mut plain, 6_503),
            Some(PairPacket::Stream(5)));
        assert!(!b.direct_ended);
        let _fallback = b.fallback(&mut wire).unwrap();
        assert!(b.direct_ended);
        assert!(!b.take_direct_active(), "a pair that fell back again was reported direct");
    }
}
