//! One-hop carrier for already authenticated room members.

mod admission;

use std::collections::VecDeque;

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use super::authority::MemberId;
use super::member_control::Roster;
use super::pair_session::{PairSession, STREAM_OVERHEAD, STREAM_PAYLOAD_MAX};
use super::pair_stream::StreamLane;
use super::replay::Replay;
use super::roster_limits::{MAX_ROOM_CAPACITY, MAX_ROOM_MEMBERS};
use super::timing::ACK_WAIT_MS;

/// Logical identity of a relayed returning seat. The physical UDP tuple
/// remains the relay's and can also carry the relay's ordinary seat.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RouteBinding {
    pub member: MemberId,
    pub nonce: [u8; 16],
    pub(super) transfer: [u8; 32],
}

pub const MAX_INNER: usize = 1_080;
pub const MAX_FRAME: usize = 1_144;

pub fn is_frame(frame: &[u8]) -> bool {
    (HEADER + TAG + 1..=MAX_FRAME).contains(&frame.len()) && frame.starts_with(MAGIC)
}

const HEADER: usize = 48;
const TAG: usize = 16;
const MAGIC: &[u8; 5] = b"EDMR\x01";
pub(super) const FORWARD_LIMIT: u16 = 16 * 1024;
/// What one helper carries for others, all gameplay together, headers
/// included (Ruling 1346): each forwarded byte is one byte up and one down.
pub(super) const HELPER_BYTES_PER_SECOND: u32 = 350_000;
/// The same per 17 x 63 ms window: 374,850 B.
pub(super) const STREAM_FORWARD_LIMIT: u32 = HELPER_BYTES_PER_SECOND * (TICKS as u32 * TICK_MS as u32) / 1_000;

/// A join tunnel's expected busiest-window bytes: the caller's figure per other member times the room's
/// other members (Ruling 1366; the core holds no game figure).
pub(in crate::secure) const fn tunnel_peak_of(per_member: usize, members: usize) -> usize {
    per_member * members.saturating_sub(1)
}

/// The unit of the route report's spare field when the core fills it (32 B per window).
pub(super) const SPARE_UNIT: usize = 32;

/// Room-route places on one helper (Ruling 1365 row 11): a hard ceiling for memory and fan-out. What a
/// helper actually carries is bounded by the one stream allowance and its drop order, not by this count.
pub(super) const ROUTE_PLACES: usize = 4;

pub(super) const fn stream_wire_cost(inner: usize) -> usize {
    inner + HEADER + TAG + 28
}

/// A queued frame's charge to the queued allowance, IP and UDP included.
const fn queued_wire_cost(inner: usize) -> usize {
    inner + HEADER + TAG + 28
}

mod assignment;
pub(super) mod feedback;
mod routing;
pub(super) mod route_sample;
/// Batch 2 signatures only (DESIGN-paths.md).
mod session_paths;
pub use route_sample::RelayStreamSample;
use assignment::MAX_STANDBY_ALLOCATIONS;
pub use assignment::{StandbyAssignment, StandbyLeg};
pub use feedback::{FeedbackStats, RELAY_RELEASE_BYTES, RELAY_RELEASE_KIND, ROUTE_REPORT_BYTES,
    ROUTE_REPORT_KIND, RelayHubRtt, ReleaseKey, ReleaseReceipt, RELAY_RETURN_KIND, ReturnNotice};
use feedback::Feedback;
pub use feedback::{RelayLegSample, ROUTE_REPORT_V2_BYTES, UNKNOWN_ACK_DELAY_MS};
pub use routing::{RelayRouteDecision, RelayRouteEvidence, ROUTE_REQUEST_DETOUR, ROUTE_RETURN_DIRECT};
pub(super) const TICK_MS: u64 = 63;
const TICKS: usize = 17;
const MAX_QUEUE: usize = 7;
const MAX_DIRECTION: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum FrameClass {
    Proof = 1,
    Control = 2,
    Data = 3,
    Stream = 4,
}

impl FrameClass {
    pub(super) fn decode(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Proof),
            2 => Some(Self::Control),
            3 => Some(Self::Data),
            4 => Some(Self::Stream),
            _ => None,
        }
    }

    fn accepts(self, inner: &[u8]) -> bool {
        if inner.is_empty() || inner.starts_with(b"EDMR") {
            return false;
        }
        match self {
            Self::Proof => inner.len() == super::pairs::PROBE_LEN && inner.starts_with(b"EDMP")
                && !inner.starts_with(super::pairs::REACHABILITY_MAGIC),
            Self::Control => inner.starts_with(b"EDMI\x01")
                || inner.starts_with(super::pair_session::CURRENT) && inner.get(5)
                    .is_some_and(|&kind| !matches!(kind, super::pair_session::DATA | super::pair_session::STREAM)),
            Self::Data => inner.starts_with(b"EDMT\x02\x01"),
            Self::Stream => inner.len() >= super::pair_session::STREAM_OVERHEAD
                && inner.starts_with(super::pair_session::CURRENT)
                && inner.get(5) == Some(&super::pair_session::STREAM),
        }
    }
}

/// A roster-indexed value carried only on authenticated member controls.
/// Changing consent always advances the revision, including revoke/regrant.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Consent {
    room: [u8; 16],
    term: u64,
    roster: Option<Roster>,
    pub(super) revision: u64,
    pub(super) mask: u8,
}

impl Consent {
    pub fn disabled() -> Self {
        Self { room: [0; 16], term: 0, roster: None, revision: 0, mask: 0 }
    }

    pub(super) fn new(
        roster: &Roster, room: [u8; 16], term: u64, revision: u64, mask: u8,
    ) -> Option<Self> {
        let valid = u8::MAX >> (MAX_ROOM_MEMBERS - roster.members().len());
        (room != [0; 16] && term != 0 && (1..ROOM_ROUTING_SCOPE).contains(&revision) && mask & !valid == 0)
            .then_some(Self { room, term, roster: Some(*roster), revision, mask })
    }

    pub(super) fn belongs_to(self, roster: &Roster, room: [u8; 16], term: u64) -> bool {
        self.revision != 0 && self.room == room && self.term == term && self.roster.as_ref() == Some(roster)
    }

    pub fn allows(self, roster: &Roster, member: MemberId) -> bool {
        self.roster.as_ref() == Some(roster) && self.revision != 0
            && member != roster.coordinator() && roster.members().binary_search(&member).ok()
                .is_some_and(|index| self.mask & (1 << index) != 0)
    }
}

/// Information from recent, mutual authenticated legs. Costs are one-way
/// scores and use existing traffic evidence. Collecting them sends no packets.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RouteOption {
    pub relay: MemberId,
    pub leg_rtt_ms: [u16; 2],
    pub spare_bytes_per_second: u16,
}

/// Deterministic choice among already proved options. Live grant creation
/// separately checks the relay's current consent and both leg incarnations.
pub fn choose_relay(
    roster: &Roster, consent: Consent, endpoints: [MemberId; 2], routes: &[RouteOption],
) -> Option<MemberId> {
    routes.iter().filter(|option| {
        !endpoints.contains(&option.relay) && consent.allows(roster, option.relay)
            && option.spare_bytes_per_second != 0
    }).min_by_key(|option| {
        (
            u32::from(option.leg_rtt_ms[0]) + u32::from(option.leg_rtt_ms[1]),
            std::cmp::Reverse(option.spare_bytes_per_second),
            option.relay,
        )
    }).map(|option| option.relay)
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Scope {
    pub room: [u8; 16],
    pub term: u64,
    pub roster: u64,
    pub serial: u64,
    pub nonce: [u8; 16],
    pub consent_revision: u64,
    pub endpoints: [MemberId; 2],
    pub relay: MemberId,
    /// Zero on ordinary forwarding. The signed Prepare digest for standby.
    pub transfer: [u8; 32],
}

// The high revision bit is authenticated in the grant scope and key
// derivation. Ordinary and standby consent revisions never use it.
const ROOM_ROUTING_SCOPE: u64 = 1 << 63;
const BLOCKED_ROOM_ROUTING_SCOPE: u64 = ROOM_ROUTING_SCOPE | 1;

impl Scope {
    pub(super) fn room_routing(self) -> bool {
        matches!(self.consent_revision, ROOM_ROUTING_SCOPE | BLOCKED_ROOM_ROUTING_SCOPE)
    }

    fn blocked_room_pair(self) -> bool {
        self.consent_revision == BLOCKED_ROOM_ROUTING_SCOPE
    }

    pub(super) fn stamp(self) -> (u64, u64, u64) {
        (self.term, self.roster, self.serial)
    }

    pub(super) fn matches(self, roster: &Roster, consent: Consent) -> bool {
        self.room != [0; 16] && self.term > 0 && self.serial > 0 && self.nonce != [0; 16]
            && self.roster == roster.generation()
            && self.term.checked_sub(u64::from(self.transfer != [0; 32]))
                .is_some_and(|term| consent.belongs_to(roster, self.room, term))
            && self.endpoints[0] < self.endpoints[1]
            && self.endpoints.iter().all(|id| roster.members().binary_search(id).is_ok())
            && !self.endpoints.contains(&self.relay)
            && if self.room_routing() {
                self.transfer == [0; 32] && roster.members().binary_search(&self.relay).is_ok()
            } else {
                self.consent_revision == consent.revision && consent.allows(roster, self.relay)
            }
    }

    fn key(self, secret: &[u8; 32], side: u8, hop: u8) -> Zeroizing<[u8; 32]> {
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(&self.nonce), secret).expand_multi_info(
            &[b"multi/v6/relay/grant", &self.room, &self.term.to_be_bytes(),
              &self.roster.to_be_bytes(), &self.consent_revision.to_be_bytes(), &self.serial.to_be_bytes(),
              &self.endpoints[0], &self.endpoints[1], &self.relay, &self.transfer, &[side, hop]],
            &mut key[..],
        ).expect("fixed relay key length");
        key
    }
}

#[derive(Clone, Copy)]
struct Header {
    direction: u8,
    hop: u8,
    class: FrameClass,
    sequence: u64,
    size: usize,
}

impl Header {
    fn parse(scope: Scope, wire: &[u8]) -> Option<Self> {
        if !is_frame(wire) {
            return None;
        }
        let size = usize::from(u16::from_be_bytes(wire[40..42].try_into().ok()?));
        let sequence = u64::from_be_bytes(wire[32..40].try_into().ok()?);
        if wire[5] > 3 || wire[7] != 0
            || wire[8..24] != scope.nonce || wire[24..32] != scope.term.to_be_bytes()
            || wire[42..48] != [0; 6] || size + HEADER + TAG != wire.len() || sequence == 0
        {
            return None;
        }
        Some(Self {
            direction: wire[5] >> 1, hop: wire[5] & 1, class: FrameClass::decode(wire[6])?,
            sequence, size,
        })
    }

    fn encode(self, scope: Scope, out: &mut [u8]) {
        out[..HEADER].fill(0);
        out[..5].copy_from_slice(MAGIC);
        out[5] = self.direction << 1 | self.hop;
        out[6] = self.class as u8;
        out[8..24].copy_from_slice(&scope.nonce);
        out[24..32].copy_from_slice(&scope.term.to_be_bytes());
        out[32..40].copy_from_slice(&self.sequence.to_be_bytes());
        out[40..42].copy_from_slice(&(self.size as u16).to_be_bytes());
    }

    fn nonce(self) -> Nonce {
        let mut nonce = Nonce::default();
        nonce[4..].copy_from_slice(&self.sequence.to_be_bytes());
        nonce
    }
}

fn open(header: Header, key: &[u8; 32], wire: &[u8], inner: &mut [u8]) -> Option<()> {
    let (associated, rest) = wire.split_at(HEADER);
    let (sealed, tag) = rest.split_at(header.size);
    inner.copy_from_slice(sealed);
    if ChaCha20Poly1305::new(key.into()).decrypt_inout_detached(
        &header.nonce(), associated, inner.into(), &Tag::try_from(tag).ok()?,
    ).is_err() {
        inner.zeroize();
        return None;
    }
    Some(())
}

fn seal(
    header: Header, scope: Scope, key: &[u8; 32], len: usize, out: &mut [u8],
) -> Option<usize> {
    let (associated, rest) = out.get_mut(..len + HEADER + TAG)?.split_at_mut(HEADER);
    header.encode(scope, associated);
    let (inner, tag) = rest.split_at_mut(len);
    let value = ChaCha20Poly1305::new(key.into()).encrypt_inout_detached(
        &header.nonce(), associated, inner.into(),
    ).ok()?;
    tag.copy_from_slice(&value);
    Some(len + HEADER + TAG)
}

pub(super) struct EndpointCarrier {
    scope: Scope,
    side: u8,
    tx: u64,
    rx: Replay,
    send: Zeroizing<[u8; 32]>,
    receive: Zeroizing<[u8; 32]>,
}

impl EndpointCarrier {
    pub(super) fn fits_former(&self, local: MemberId, transfer: [u8; 32]) -> bool {
        self.scope.term > 1 && self.scope.transfer == transfer
            && self.scope.endpoints[usize::from(self.side)] == local
    }

    pub(super) fn wrap(&mut self, class: FrameClass, inner: &[u8], out: &mut [u8]) -> Option<usize> {
        let size = inner.len();
        if size > MAX_INNER || !class.accepts(inner) {
            return None;
        }
        out.get_mut(HEADER..HEADER + size)?.copy_from_slice(inner);
        self.wrap_prepared(class, size, out)
    }

    fn wrap_prepared(&mut self, class: FrameClass, size: usize, out: &mut [u8]) -> Option<usize> {
        let sequence = self.tx.checked_add(1)?;
        let header = Header { direction: self.side, hop: 1, class, sequence, size };
        let len = seal(header, self.scope, &self.send, size, out)?;
        self.tx = sequence;
        Some(len)
    }

    pub(super) fn unwrap(&mut self, class: FrameClass, wire: &[u8], output: &mut [u8]) -> Option<(FrameClass, usize)> {
        let header = Header::parse(self.scope, wire)?;
        if header.hop != 0 || header.direction == self.side || header.class != class
            || !self.rx.might_accept(header.sequence)
        {
            return None;
        }
        let inner = output.get_mut(..header.size)?;
        open(header, &self.receive, wire, inner)?;
        if !header.class.accepts(inner) {
            inner.zeroize();
            return None;
        }
        self.rx.commit(header.sequence);
        Some((header.class, header.size))
    }
}

#[derive(Clone, Default)]
pub(super) struct Bytes {
    rotations: [u32; TICKS],
    latest: Option<u64>,
}

/// A healthy return can finish one bounded flight with the credit that was
/// still available when the exact grant was released.
const RETURN_DRAIN_MS: u64 = ACK_WAIT_MS * super::timing::ACK_STRIKES as u64;

struct ReturnDrain {
    /// The clock sample that began the drain: a clock that steps back ends it.
    from: u64,
    until: u64,
    revision: Option<u64>,
    remaining: [u32; 2],
}

impl ReturnDrain {
    fn new(until: u64, now: u64, revision: Option<u64>, windows: &[Bytes; 2]) -> Self {
        // Either side may use what the helper's one allowance has left.
        let left = Bytes::shared_left(windows, now).unwrap_or(0);
        Self { from: now, until, revision, remaining: [left; 2] }
    }

    fn live(&self, now: u64, revision: u64) -> bool {
        (self.from..self.until).contains(&now) && self.revision.is_none_or(|current| current == revision)
    }
}

impl Bytes {
    /// The bytes held at `now_ms`, after this window's rotation to it.
    pub(super) fn held(&self, now_ms: u64) -> usize {
        let mut current = self.clone();
        current.spend(now_ms, 0, u32::MAX);
        current.rotations.iter().map(|&bytes| bytes as usize).sum()
    }

    /// What the helper's one allowance (both sides of `windows` together,
    /// Ruling 1346) has left at `now_ms`.
    pub(super) fn shared_left(windows: &[Bytes; 2], now_ms: u64) -> Option<u32> {
        let held = windows[0].held(now_ms) + windows[1].held(now_ms);
        Some((STREAM_FORWARD_LIMIT as usize).saturating_sub(held) as u32)
    }

    /// Side `side`'s window with `len` spent from the helper's one allowance,
    /// or None when both sides together would go over it. The caller commits
    /// the returned window only once the datagram is sent.
    pub(super) fn spend_shared(windows: &[Bytes; 2], side: usize, now_ms: u64, len: usize) -> Option<Bytes> {
        Self::spend_shared_beside(windows, side, now_ms, len, 0)
    }

    /// As `spend_shared`, keeping `reserved` bytes of the one allowance for the other essential paths
    /// on this helper that have not used their share yet (`RelayForwarder::stream_reserve`).
    pub(super) fn spend_shared_beside(
        windows: &[Bytes; 2], side: usize, now_ms: u64, len: usize, reserved: usize,
    ) -> Option<Bytes> {
        let other = windows[side ^ 1].held(now_ms);
        let limit = (STREAM_FORWARD_LIMIT as usize).checked_sub(other)?.checked_sub(reserved)?;
        let mut window = windows[side].clone();
        window.spend(now_ms, len, u32::try_from(limit).ok()?).then_some(window)
    }

    /// Spend `len` within `limit` for the window ending at `now_ms`. Every
    /// route and the tunnel of one direction share a window, and each passes
    /// its own reading of the same clock: a reading earlier than the window's
    /// last tick counts as that last tick (Ruling 1353), so a caller is never
    /// refused for coming second. All callers of one engine must read one
    /// clock; readings of clocks with different origins are not reconciled.
    pub(super) fn spend(&mut self, now_ms: u64, len: usize, limit: u32) -> bool {
        let mut tick = now_ms / TICK_MS;
        if let Some(last) = self.latest {
            tick = tick.max(last);
            let delta = tick - last;
            if delta >= TICKS as u64 {
                self.rotations.fill(0);
            } else {
                for advanced in 1..=delta {
                    self.rotations[((last + advanced) % TICKS as u64) as usize] = 0;
                }
            }
        }
        self.latest = Some(tick);
        if len + self.rotations.iter().map(|&bytes| bytes as usize).sum::<usize>() > limit as usize {
            return false;
        }
        self.rotations[(tick % TICKS as u64) as usize] += len as u32;
        true
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct StreamForwardStats {
    pub forwarded: u64,
    pub budget_dropped: u64,
    pub send_dropped: u64,
}

#[derive(Default)]
struct StreamForwarding {
    bytes: [Bytes; 2],
    stats: StreamForwardStats,
    /// What the path being served must leave for the other essential paths (set per call).
    reserve: usize,
}

struct Queued {
    scope: [u8; 16],
    header: Header,
    body: Box<[u8]>,
}

/// Old and standby grants share this queue and its byte window.
#[derive(Default)]
pub(super) struct Forwarding {
    queue: VecDeque<Queued>,
    bytes: Bytes,
    stream: StreamForwarding,
}

pub(super) struct RelayCarrier {
    scope: Scope,
    rx: [Replay; 2],
    tx: [u64; 2],
    send: [Zeroizing<[u8; 32]>; 2],
    receive: [Zeroizing<[u8; 32]>; 2],
    promoted: Option<u64>,
    drain: Option<ReturnDrain>,
    observed_consent: Option<u64>,
    /// This route's own stream bytes in the current window, both directions: forwarded, and asked for.
    used: Bytes,
    wanted: Bytes,
}

impl Forwarding {
    fn has_space(&self, direction: u8, class: FrameClass) -> bool {
        // Reserve control space in either direction even when one endpoint
        // produces all the data.
        let reserved = usize::from(class == FrameClass::Data);
        self.queue.len() < MAX_QUEUE - reserved && self.queue.iter().filter(|queued| {
            queued.header.direction == direction
        }).count() < MAX_DIRECTION - reserved
    }

    /// What the frames already queued will spend from the queued allowance.
    pub(super) fn waiting(&self) -> usize {
        self.queue.iter().map(|item| queued_wire_cost(item.header.size)).sum()
    }

    fn next(&self, scope: Scope, direction: Option<u8>) -> Option<usize> {
        self.queue.iter().enumerate().filter(|(_, item)| {
            item.scope == scope.nonce && direction.is_none_or(|side| side == item.header.direction)
        }).min_by_key(|(_, item)| item.header.class == FrameClass::Data).map(|(index, _)| index)
    }
}

impl RelayCarrier {
    /// Call only after confirming that ingress is this member's current
    /// authenticated direct leg. A failed queue operation consumes no sequence.
    pub(super) fn receive(
        &mut self, output: &mut Forwarding, member: MemberId, wire: &[u8],
    ) -> Option<()> {
        let header = Header::parse(self.scope, wire)?;
        let side = usize::from(header.direction);
        if header.hop != 1 || member != self.scope.endpoints[side]
            || !self.rx[side].might_accept(header.sequence)
            || header.class == FrameClass::Stream
            || !output.has_space(header.direction, header.class)
            || self.scope.transfer != [0; 32] && self.promoted.is_none() && header.class == FrameClass::Data
        {
            return None;
        }
        let mut storage = vec![0; header.size].into_boxed_slice();
        open(header, &self.receive[side], wire, &mut storage)?;
        if !header.class.accepts(&storage) {
            return None;
        }
        output.queue.push_back(Queued { scope: self.scope.nonce, header, body: storage });
        self.rx[side].commit(header.sequence);
        Some(())
    }

    fn forward_stream(
        &mut self, state: &mut StreamForwarding, member: MemberId, wire: &[u8],
        now_ms: u64, out: &mut [u8], submit: impl FnOnce(&[u8]) -> bool,
    ) -> Option<usize> {
        let header = Header::parse(self.scope, wire)?;
        let side = usize::from(header.direction);
        if header.hop != 1 || header.class != FrameClass::Stream
            || member != self.scope.endpoints[side] || !self.rx[side].might_accept(header.sequence)
            || self.scope.transfer != [0; 32] && self.promoted.is_none()
        {
            return None;
        }
        let inner = out.get_mut(HEADER..HEADER + header.size)?;
        open(header, &self.receive[side], wire, inner)?;
        if !header.class.accepts(inner) {
            inner.zeroize();
            return None;
        }
        // A stream datagram gets one forwarding opportunity, including when
        // the socket or this direction's allowance declines it.
        self.rx[side].commit(header.sequence);
        let cost = stream_wire_cost(header.size);
        self.wanted.spend(now_ms, cost, u32::MAX);
        let budget = Bytes::spend_shared_beside(&state.bytes, side, now_ms, cost, state.reserve)
            .filter(|_| self.drain.as_ref().is_none_or(|drain| cost <= drain.remaining[side] as usize));
        let Some(budget) = budget else {
            inner.zeroize();
            state.stats.budget_dropped = state.stats.budget_dropped.saturating_add(1);
            return None;
        };
        let sequence = self.tx[side].checked_add(1)?;
        let forwarding_header = Header { hop: 0, sequence, ..header };
        let len = seal(forwarding_header, self.scope, &self.send[side], header.size, out)?;
        self.tx[side] = sequence;
        if !submit(&out[..len]) {
            state.stats.send_dropped = state.stats.send_dropped.saturating_add(1);
            return None;
        }
        state.bytes[side] = budget;
        self.used.spend(now_ms, cost, u32::MAX);
        if let Some(drain) = &mut self.drain { drain.remaining[side] -= cost as u32; }
        state.stats.forwarded = state.stats.forwarded.saturating_add(1);
        Some(len)
    }

    /// The dispatcher spends the room allowance and offers one physical
    /// send. Backpressure keeps the immutable inner frame in its queue.
    fn dispatch(
        &mut self, queue: &mut Forwarding, now_ms: u64, target: MemberId, out: &mut [u8],
        submit: impl FnOnce(&[u8]) -> bool,
    ) -> Option<usize> {
        let side = self.scope.endpoints.iter().position(|&member| member == target)? ^ 1;
        let item = queue.next(self.scope, Some(side as u8))?;
        let queued = queue.queue.get(item)?;
        let size = queued.header.size;
        let frame_len = size + HEADER + TAG;
        let mut budget = queue.bytes.clone();
        if frame_len > out.len() || !budget.spend(now_ms, queued_wire_cost(size), u32::from(FORWARD_LIMIT)) {
            return None;
        }
        let sequence = self.tx[side].checked_add(1)?;
        let header = Header { hop: 0, sequence, ..queued.header };
        out[HEADER..HEADER + size].copy_from_slice(&queued.body);
        let len = seal(header, self.scope, &self.send[side], size, out)?;
        self.tx[side] = sequence;
        if !submit(&out[..len]) {
            return None;
        }
        queue.bytes = budget;
        queue.queue.remove(item);
        Some(len)
    }

    #[cfg(test)]
    fn forward(
        &mut self, queue: &mut Forwarding, now_ms: u64, target: MemberId, out: &mut [u8],
    ) -> Option<usize> {
        self.dispatch(queue, now_ms, target, out, |_| true)
    }

    pub(super) fn purge(self, queue: &mut Forwarding) {
        queue.queue.retain(|item| item.scope != self.scope.nonce);
    }
}

const SCOPE_BYTES: usize = 144;
const KEY_BYTES: usize = 32;
pub(super) const GRANT_PAYLOAD: usize = SCOPE_BYTES + 4 * KEY_BYTES;

impl Scope {
    fn encode(self, out: &mut [u8]) {
        out[0..16].copy_from_slice(&self.room);
        out[16..24].copy_from_slice(&self.term.to_be_bytes());
        out[24..32].copy_from_slice(&self.roster.to_be_bytes());
        out[32..48].copy_from_slice(&self.nonce);
        out[48..56].copy_from_slice(&self.consent_revision.to_be_bytes());
        out[56..72].copy_from_slice(&self.endpoints[0]);
        out[72..88].copy_from_slice(&self.endpoints[1]);
        out[88..104].copy_from_slice(&self.relay);
        out[104..136].copy_from_slice(&self.transfer);
        out[136..144].copy_from_slice(&self.serial.to_be_bytes());
    }

    pub(super) fn decode(wire: &[u8]) -> Option<Self> {
        Some(Self {
            room: wire.get(0..16)?.try_into().ok()?,
            term: u64::from_be_bytes(wire.get(16..24)?.try_into().ok()?),
            roster: u64::from_be_bytes(wire.get(24..32)?.try_into().ok()?),
            nonce: wire.get(32..48)?.try_into().ok()?,
            consent_revision: u64::from_be_bytes(wire.get(48..56)?.try_into().ok()?),
            endpoints: [wire.get(56..72)?.try_into().ok()?, wire.get(72..88)?.try_into().ok()?],
            relay: wire.get(88..104)?.try_into().ok()?,
            transfer: wire.get(104..136)?.try_into().ok()?,
            serial: u64::from_be_bytes(wire.get(136..144)?.try_into().ok()?),
        })
    }

    fn authorized(self, roster: &Roster, consent: Consent, promoted: Option<u64>) -> bool {
        match promoted {
            None => self.matches(roster, consent),
            Some(generation) => roster.generation() == generation
                && consent.belongs_to(roster, self.room, self.term)
                && self.consent_revision == consent.revision
                && !self.endpoints.contains(&self.relay) && consent.allows(roster, self.relay)
                && self.endpoints.iter().all(|id| roster.members().binary_search(id).is_ok()),
        }
    }

    /// Seal this material separately to each authenticated recipient.
    /// An endpoint never receives the other endpoint's ingress key.
    pub(super) fn material(
        self, member: MemberId, secret: &[u8; 32], out: &mut [u8; GRANT_PAYLOAD],
    ) -> Option<()> {
        self.encode(out);
        let keys = &mut out[SCOPE_BYTES..];
        keys.fill(0);
        if member == self.relay {
            for side in [0, 1] {
                for hop in [0, 1] {
                    let key = self.key(secret, side, hop);
                    let offset = (2 * usize::from(side) + usize::from(hop)) * KEY_BYTES;
                    keys[offset..offset + KEY_BYTES].copy_from_slice(&key[..]);
                }
            }
        } else {
            let side = self.endpoints.iter().position(|&id| id == member)? as u8;
            keys[..KEY_BYTES].copy_from_slice(&self.key(secret, side, 1)[..]);
            keys[KEY_BYTES..2 * KEY_BYTES].copy_from_slice(&self.key(secret, side ^ 1, 0)[..]);
        }
        Some(())
    }
}

/// Installed only from a typed, authenticated current roster control.
pub(super) enum Installed {
    Endpoint(Box<EndpointCarrier>),
    Relay(Box<RelayCarrier>),
}

impl Installed {
    pub(super) fn decode(
        roster: &Roster, consent: Consent, room: [u8; 16], term: u64,
        member: MemberId, wire: &[u8; GRANT_PAYLOAD], standby: Option<[u8; 32]>,
    ) -> Option<Self> {
        Self::decode_for(roster, consent, (room, term, member), wire, standby, false, false)
    }

    pub(super) fn decode_for(
        roster: &Roster, consent: Consent, (room, term, member): ([u8; 16], u64, MemberId),
        wire: &[u8; GRANT_PAYLOAD], standby: Option<[u8; 32]>, room_routing: bool, member_admission: bool,
    ) -> Option<Self> {
        let scope = Scope::decode(wire)?;
        if (scope.blocked_room_pair() && !member_admission)
            || (scope.room_routing() && (!room_routing || scope.relay == roster.coordinator()))
            || scope.room != room || !scope.matches(roster, consent)
        {
            return None;
        }
        match standby {
            Some(transfer) if scope.transfer == transfer && transfer != [0; 32]
                && scope.term == term.checked_add(1)? => {}
            None if scope.transfer == [0; 32] && scope.term == term => {}
            _ => return None,
        }
        let key = |index: usize| -> Option<Zeroizing<[u8; KEY_BYTES]>> {
            let start = SCOPE_BYTES + index * KEY_BYTES;
            let value = wire.get(start..start + KEY_BYTES)?;
            let value: [u8; KEY_BYTES] = value.try_into().ok()?;
            (value != [0; KEY_BYTES]).then_some(Zeroizing::new(value))
        };
        if member == scope.relay {
            Some(Self::Relay(Box::new(RelayCarrier {
                scope, rx: std::array::from_fn(|_| Replay::default()), tx: [0; 2],
                send: [key(0)?, key(2)?], receive: [key(1)?, key(3)?], promoted: None,
                drain: None, observed_consent: Some(consent.revision), used: Bytes::default(), wanted: Bytes::default(),
            })))
        } else {
            let side = scope.endpoints.iter().position(|&id| id == member)? as u8;
            if wire[SCOPE_BYTES + 2 * KEY_BYTES..] != [0; 2 * KEY_BYTES] {
                return None;
            }
            Some(Self::Endpoint(Box::new(EndpointCarrier {
                scope, side, tx: 0, rx: Replay::default(), send: key(0)?, receive: key(1)?,
            })))
        }
    }
}


pub struct Intent {
    member: MemberId,
    room: [u8; 16],
    term: u64,
    generation: u64,
    allowed: bool,
}

impl Intent {
    pub(super) fn new(
        member: MemberId, room: [u8; 16], term: u64, generation: u64, allowed: bool,
    ) -> Self {
        Self { member, room, term, generation, allowed }
    }
}

use super::member_control::MemberControl;
use super::Entropy;

struct Allocation {
    scope: Scope,
    // Promoted routes already have their local carriers. Their slot lasts
    // until the same route is removed, and its grant cannot be reissued.
    secret: Option<Zeroizing<[u8; 32]>>,
    chair_life: Option<std::sync::Arc<()>>,
    return_ready_at: Option<u64>,
    drain: Option<ReturnDrain>,
    /// When the route step dealt this grant (0: not dealt by the step). A helper's report older than this
    /// does not yet show the grant's bytes (Ruling 1366: the creator counts its own open grants).
    issued_at: u64,
}

/// Coordinator-only policy for one sealed roster. Product code keeps one
/// instance for the room and obtains intents from its admitted member links.
pub struct AllocationPool {
    roster: Roster,
    room: [u8; 16],
    term: u64,
    limit: usize,
    room_limit: usize,
    consent: Consent,
    allocations: [Option<Box<Allocation>>; MAX_ROOM_MEMBERS - 1],
    standby: [Option<Box<Allocation>>; MAX_STANDBY_ALLOCATIONS],
    sequence: u64,
    feedback: Option<Box<Feedback>>,
    routing: Option<Box<routing::RoutePolicy>>,
    chair_stream: Option<Box<[Bytes; 2]>>,
    carried_creator_members: u8,
    /// The application's expected busiest-window bytes of one routed pair (Ruling 1366); 0 = unknown.
    pair_peak: usize,
}

impl AllocationPool {
    /// As RelayForwarder::set_peaks, for the creator's helper preference (the pair figure is used).
    pub fn set_peaks(&mut self, pair: u32, _tunnel_per_member: u32) {
        self.pair_peak = pair as usize;
    }

    pub fn new(roster: Roster, room: [u8; 16], term: u64, capacity: u8) -> Option<Self> {
        if !(4..=MAX_ROOM_CAPACITY).contains(&capacity)
            || roster.members().len() > usize::from(capacity)
            || room == [0; 16] || term == 0
        {
            return None;
        }
        Some(Self {
            roster, room, term, limit: usize::from((capacity - 1) / 2),
            room_limit: usize::from(capacity - 1),
            consent: Consent::new(&roster, room, term, 1, 0)?,
            allocations: std::array::from_fn(|_| None), standby: std::array::from_fn(|_| None),
            sequence: 0, feedback: None, routing: None, chair_stream: None,
            carried_creator_members: 0, pair_peak: 0,
        })
    }

    /// Submit through the existing admitted room carrier. The coordinator
    /// sees the clear STREAM header and authenticated seat identities only.
    pub fn forward_chair_stream(
        &mut self, sender: &MemberControl, recipient: &MemberControl, frame: &[u8], now: u64,
        submit: impl FnOnce(&[u8]) -> bool,
    ) -> bool {
        use super::member_control::MemberSide;
        let Some(sender) = sender.relay_feedback_scope(MemberSide::Coordinator) else { return false };
        let Some(recipient) = recipient.relay_feedback_scope(MemberSide::Coordinator) else { return false };
        if sender.member == recipient.member || frame.len() > MAX_INNER || !FrameClass::Stream.accepts(frame)
            || sender.room != self.room || sender.term != self.term || sender.roster != self.roster
            || recipient.room != self.room || recipient.term != self.term || recipient.roster != self.roster
            || frame[32..40] != self.term.to_be_bytes()
        {
            return false;
        }
        let mut endpoints = [sender.member, recipient.member];
        endpoints.sort_unstable();
        let side = usize::from(sender.member != endpoints[0]);
        let Some(slot) = self.active_slot(endpoints) else { return false };
        let Some(allocation) = &mut self.allocations[slot] else { return false };
        let scope = allocation.scope;
        let cost = stream_wire_cost(frame.len());
        if usize::from(frame[6]) != side || !scope.room_routing()
            || scope.relay != self.roster.coordinator() || !scope.matches(&self.roster, self.consent)
            || allocation.drain.as_ref().is_some_and(|drain| {
                !drain.live(now, self.consent.revision) || cost > drain.remaining[side] as usize
            })
        {
            return false;
        }
        // The creator's grants share the one helper allowance, both sides
        // together. Switching or replacing a grant cannot refill it.
        let windows = self.chair_stream.get_or_insert_with(Default::default);
        let Some(budget) = Bytes::spend_shared(windows, side, now, cost) else { return false };
        if !submit(frame) {
            return false;
        }
        windows[side] = budget;
        if let Some(drain) = &mut allocation.drain { drain.remaining[side] -= cost as u32; }
        true
    }

    /// Copy the current snapshot. Every successfully constructed pool has one.
    pub fn consent(&self) -> Consent {
        self.consent
    }

    pub fn record_intent(&mut self, intent: Intent) -> Option<bool> {
        let index = self.roster.members().binary_search(&intent.member).ok()?;
        if (intent.room, intent.term, intent.generation) != (self.room, self.term, self.roster.generation())
            || intent.member == self.roster.coordinator()
        {
            return None;
        }
        let bit = 1 << index;
        let next = if intent.allowed { self.consent.mask | bit } else { self.consent.mask & !bit };
        if next == self.consent.mask {
            return Some(false);
        }
        let revision = self.consent.revision.checked_add(1)?;
        if revision == ROOM_ROUTING_SCOPE {
            return None;
        }
        self.consent.revision = revision;
        self.consent.mask = next;
        // A new consent snapshot fences old scopes. Send replacements only
        // after peers have consumed the new authenticated roster consent.
        for item in &mut self.allocations {
            if item.as_ref().is_some_and(|allocation| !allocation.scope.room_routing() || allocation.drain.is_some()) {
                *item = None;
            }
        }
        self.standby.fill_with(|| None);
        Some(true)
    }

    pub fn allocate(
        &mut self, endpoints: [MemberId; 2], routes: &[RouteOption], entropy: &mut impl Entropy,
    ) -> Option<u8> {
        self.allocate_for(endpoints, routes, None, None, entropy)
    }

    pub fn allocate_standby(
        &mut self, endpoints: [MemberId; 2], routes: &[RouteOption],
        standby: &Standby, entropy: &mut impl Entropy,
    ) -> Option<u8> {
        self.allocate_for(endpoints, routes, Some(standby), None, entropy)
    }

    /// Routes are independently proved reachability options. Only the report
    /// received on a candidate's admitted control supplies ranking metrics.
    pub fn allocate_reported(
        &mut self, endpoints: [MemberId; 2], routes: &[RouteOption],
        standby: Option<&Standby>, now: u64, entropy: &mut impl Entropy,
    ) -> Option<u8> {
        self.allocate_reported_with_hub_rtt(
            endpoints, routes, standby, now, &mut RelayHubRtt::default(), entropy,
        )
    }

    /// Rank current admitted route reports against the two controller-to-peer
    /// RTTs. A missing sample leaves that candidate eligible as before.
    pub fn allocate_reported_with_hub_rtt(
        &mut self, endpoints: [MemberId; 2], routes: &[RouteOption],
        standby: Option<&Standby>, now: u64, rtt: &mut RelayHubRtt, entropy: &mut impl Entropy,
    ) -> Option<u8> {
        rtt.rejected_sum_ms = 0;
        rtt.selected_sum_ms = 0;
        self.allocate_for(endpoints, routes, standby, Some((now, rtt)), entropy)
    }

    /// Initialize the new coordinator's first pool with the consent carried
    /// through the verified transfer. Each promoted route reserves its old
    /// allocation against this pool before the room resumes allocating.
    pub fn install_promoted_consent(&mut self, consent: Consent, promotion: &Promotion, now: u64) -> bool {
        if self.sequence != 0 || self.consent.revision != 1 || self.consent.mask != 0
            || !promotion.current_for(self.roster.coordinator(), now)
            || !promotion.matches_new(&self.roster) || self.room != promotion.standby.room
            || !consent.belongs_to(&self.roster, self.room, self.term) || self.term != promotion.standby.term
        {
            return false;
        }
        self.consent = consent;
        true
    }

    pub fn reserve_promoted(&mut self, path: &EndpointPath, promotion: &Promotion, now: u64) -> bool {
        let scope = path.carrier.scope;
        let local = scope.endpoints[usize::from(path.carrier.side)];
        if self.roster.coordinator() != local || self.room != scope.room || self.term != scope.term
            || path.promoted != Some(self.roster.generation()) || !promotion.permits(scope, local, now)
            || !scope.authorized(&self.roster, self.consent, path.promoted)
            || self.allocations.iter().chain(&self.standby).flatten().any(|item| {
                item.scope.endpoints == scope.endpoints || item.scope.relay == scope.relay
            })
        {
            return false;
        }
        let Some(slot) = (0..self.limit).find(|&index| {
            self.allocations[index].is_none() && self.standby[index].is_none()
        }) else { return false };
        self.sequence = self.sequence.max(scope.serial);
        self.allocations[slot] = Some(Box::new(Allocation { scope, secret: None, chair_life: None, return_ready_at: None, drain: None, issued_at: 0 }));
        true
    }

    pub fn clear_standby(&mut self) {
        self.standby.fill_with(|| None);
    }

    fn active_slot(&self, endpoints: [MemberId; 2]) -> Option<usize> {
        self.allocations.iter().position(|item| {
            item.as_ref().is_some_and(|item| item.scope.endpoints == endpoints)
        })
    }

    fn free_slots(&self) -> impl Iterator<Item = usize> + '_ {
        (0..self.limit).filter(|&slot| self.allocations[slot].is_none() && self.standby[slot].is_none())
    }

    fn relay_available(&self, endpoints: [MemberId; 2], active: Option<usize>, relay: MemberId) -> bool {
        !self.allocations.iter().chain(&self.standby).flatten().any(|item| {
            item.scope.relay == relay && item.scope.endpoints != endpoints
        }) && active.is_none_or(|slot| {
            self.allocations[slot].as_ref().is_some_and(|item| item.scope.relay == relay)
        })
    }

    fn allocate_for(
        &mut self, mut endpoints: [MemberId; 2], routes: &[RouteOption],
        standby: Option<&Standby>, mut reported: Option<(u64, &mut RelayHubRtt)>, entropy: &mut impl Entropy,
    ) -> Option<u8> {
        if standby.is_some_and(|next| {
            next.room != self.room || Some(next.term) != self.term.checked_add(1)
                || next.roster != self.roster.generation()
        }) {
            return None;
        }
        endpoints.sort_unstable();
        let active = self.active_slot(endpoints);
        if active.is_some() && standby.is_none()
            || self.allocations.iter().chain(&self.standby).flatten().count() >= self.room_limit
            || self.standby.iter().flatten().any(|item| item.scope.endpoints == endpoints)
            || routes.len() > MAX_ROOM_MEMBERS
        {
            return None;
        }
        let slot = active.filter(|&slot| slot < self.limit).or_else(|| self.free_slots().next())?;
        if self.standby[slot].is_some() {
            return None;
        }
        let mut available = [RouteOption {
            relay: [0; 16], leg_rtt_ms: [0; 2], spare_bytes_per_second: 0,
        }; MAX_ROOM_MEMBERS];
        for (destination, route) in available.iter_mut().zip(routes) {
            if self.relay_available(endpoints, active, route.relay) {
                *destination = *route;
            }
        }
        let (relay, selected_sum_ms) = match &mut reported {
            Some((now, rtt)) => self.choose_reported(endpoints, &available, *now, rtt)?,
            None => (choose_relay(&self.roster, self.consent, endpoints, &available)?, 0),
        };
        let sequence = self.sequence.checked_add(1)?;
        let mut random = Zeroizing::new([0; 32]);
        entropy.fill(&mut random[..]).ok()?;
        let hash = Hkdf::<Sha256>::new(Some(&self.room), &random[..]);
        let mut nonce = [0; 16];
        hash.expand_multi_info(
            &[b"multi/v6/relay/route", &self.term.to_be_bytes(), &sequence.to_be_bytes()],
            &mut nonce,
        ).ok()?;
        let scope = Scope {
            room: self.room, term: standby.map_or(self.term, |next| next.term), roster: self.roster.generation(),
            nonce, serial: sequence, consent_revision: self.consent.revision, endpoints, relay,
            transfer: standby.map_or([0; 32], |next| next.transfer),
        };
        if !scope.matches(&self.roster, self.consent) || standby.is_some_and(|next| !next.permits(scope)) {
            return None;
        }
        self.sequence = sequence;
        let entries: &mut [Option<Box<Allocation>>] = if standby.is_some() {
            &mut self.standby
        } else {
            &mut self.allocations
        };
        entries[slot] = Some(Box::new(Allocation { scope, secret: Some(random), chair_life: None, return_ready_at: None, drain: None, issued_at: 0 }));
        if let Some((_, rtt)) = reported {
            rtt.selected_sum_ms = selected_sum_ms;
        }
        Some(slot as u8)
    }

    fn free_room_slot(&self) -> Option<usize> {
        let count = self.allocations.iter().chain(&self.standby).flatten().count();
        if count >= self.room_limit {
            return None;
        }
        // Keep the legacy slot range available for standby migration when
        // the room has room elsewhere. Both kinds count against the room cap.
        (0..self.room_limit).rev().find(|&slot| self.allocations[slot].is_none()
            && self.standby.get(slot).is_none_or(Option::is_none))
    }

    fn allocate_room_scope(
        &mut self, endpoints: [MemberId; 2], relay: MemberId, blocked: bool, entropy: &mut impl Entropy,
    ) -> Option<u8> {
        if self.active_slot(endpoints).is_some()
            || self.standby.iter().flatten().any(|item| item.scope.endpoints == endpoints)
        {
            return None;
        }
        let slot = self.free_room_slot()?;
        let serial = self.sequence.checked_add(1)?;
        let mut secret = Zeroizing::new([0; 32]);
        entropy.fill(&mut secret[..]).ok()?;
        let mut nonce = [0; 16];
        Hkdf::<Sha256>::new(Some(&self.room), &secret[..]).expand_multi_info(
            &[b"multi/v6/relay/room-route", &self.term.to_be_bytes(), &serial.to_be_bytes()],
            &mut nonce,
        ).ok()?;
        let scope = Scope {
            room: self.room, term: self.term, roster: self.roster.generation(), serial, nonce,
            consent_revision: if blocked { BLOCKED_ROOM_ROUTING_SCOPE } else { ROOM_ROUTING_SCOPE },
            endpoints, relay, transfer: [0; 32],
        };
        if !scope.matches(&self.roster, self.consent) {
            return None;
        }
        self.allocations[slot] = Some(Box::new(Allocation { scope, secret: Some(secret), chair_life: None, return_ready_at: None, drain: None, issued_at: 0 }));
        self.sequence = serial;
        Some(slot as u8)
    }

    /// Read a same-term allocation identifier before distributing its
    /// grants. Delayed teardown cannot free a replacement in that slot.
    pub fn allocation_serial(&self, slot: u8) -> Option<u64> {
        Some(self.allocations.get(usize::from(slot))?.as_ref()?.scope.serial)
    }

    pub fn standby_serial(&self, slot: u8) -> Option<u64> {
        Some(self.standby.get(usize::from(slot))?.as_ref()?.scope.serial)
    }

    /// Open the coordinator's end from material it already owns. Once
    /// issued, this grant may never recreate the same sending sequence.
    #[inline(never)]
    pub fn own_endpoint_path(
        &mut self, slot: u8, pair: &mut PairSession, now: u64, entropy: &mut impl Entropy,
    ) -> Option<EndpointPath> {
        let chair = self.roster.coordinator();
        let allocation = self.allocations.get_mut(usize::from(slot))?.as_deref_mut()?;
        let scope = allocation.scope;
        if !scope.room_routing() || !scope.endpoints.contains(&chair) || allocation.chair_life.is_some()
            || !scope.matches(&self.roster, self.consent)
        {
            return None;
        }
        let mut payload = Zeroizing::new([0; GRANT_PAYLOAD]);
        scope.material(chair, allocation.secret.as_ref()?, &mut payload)?;
        let Installed::Endpoint(carrier) = Installed::decode_for(
            &self.roster, self.consent, (self.room, self.term, chair), &payload, None, true, true,
        )? else { return None };
        let mut path = pair.open_own_room_grant(chair, carrier, now, entropy)?;
        let live = std::sync::Arc::new(());
        path.former_allocation = Some(std::sync::Arc::downgrade(&live));
        allocation.chair_life = Some(live);
        path.observed_consent = Some(self.consent.revision);
        Some(path)
    }

    /// Drop an allocation locally. Use release_with_notice for grants
    /// already distributed to admitted members.
    pub fn release(&mut self, serial: u64) -> bool {
        self.take_allocation(|scope| scope.serial == serial).is_some()
    }

    fn take_allocation(&mut self, matches: impl Fn(&Scope) -> bool) -> Option<Scope> {
        self.allocations.iter_mut().chain(&mut self.standby).find_map(|item| {
            if !item.as_ref().is_some_and(|item| matches(&item.scope)) {
                return None;
            }
            item.take().map(|item| item.scope)
        })
    }

    pub fn seal_grant(&self, slot: u8, control: &mut MemberControl, out: &mut [u8]) -> Option<usize> {
        self.seal_allocation(self.allocations.get(usize::from(slot))?.as_deref()?, control, out)
    }

    pub fn seal_standby(&self, slot: u8, control: &mut MemberControl, out: &mut [u8]) -> Option<usize> {
        self.seal_allocation(self.standby.get(usize::from(slot))?.as_deref()?, control, out)
    }

    /// The old chair is the issuer, so its copy never crosses a member
    /// control. Both the local endpoint and its missing physical leg are
    /// created once against the exact signed standby allocation.
    #[inline(never)]
    pub fn begin_staying_chair(
        &mut self, serial: u64, standby: &Standby, chair: &mut super::former_chair::FormerChairProbe,
        intermediary: &MemberControl, now: u64, entropy: &mut impl Entropy,
    ) -> Option<(Box<EndpointPath>, Box<AdmittedRelayLeg>)> {
        let allocation = self.standby.iter_mut().flatten().find(|item| item.scope.serial == serial)?;
        let scope = allocation.scope;
        let local = standby.staying.as_ref()?.chair;
        if allocation.chair_life.is_some() || intermediary.relay_roster()? != self.roster || !standby.permits(scope)
            || chair.local_member() != local || intermediary.grant().member != scope.relay
            || !scope.matches(&self.roster, self.consent)
        {
            return None;
        }
        let leg = AdmittedRelayLeg::start(scope, standby, intermediary, now, entropy)?;
        if leg.local != local {
            return None;
        }
        let mut payload = Zeroizing::new([0; GRANT_PAYLOAD]);
        scope.material(local, allocation.secret.as_ref()?, &mut payload)?;
        let Installed::Endpoint(carrier) = Installed::decode(
            &self.roster, self.consent, self.room, self.term, local, &payload, Some(standby.transfer),
        )? else { return None };
        let mut path = chair.start_relay(carrier, now, entropy)?;
        let life = std::sync::Arc::new(());
        path.former_allocation = Some(std::sync::Arc::downgrade(&life));
        allocation.chair_life = Some(life);
        Some((path, leg))
    }

    fn seal_allocation(&self, item: &Allocation, control: &mut MemberControl, out: &mut [u8]) -> Option<usize> {
        let grant = control.grant();
        if grant.room != self.room || grant.coordinator_generation != self.term
            || control.relay_roster()? != self.roster
            || (item.scope.blocked_room_pair() && !control.member_admission())
            || (item.scope.room_routing() && (!control.room_routing()
                || item.scope.endpoints.contains(&self.roster.coordinator())
                    && item.scope.endpoints.contains(&grant.member) && !control.creator_links()))
        {
            return None;
        }
        let mut payload = Zeroizing::new([0; GRANT_PAYLOAD]);
        item.scope.material(grant.member, item.secret.as_ref()?, &mut payload)?;
        control.seal_relay_material(&payload, out)
    }
}


use super::pairs::{PairIdentity, ProbeKey, RouteProof, PROBE_LEN};

/// One proof for an authenticated grant. Its route identity is the grant,
/// independent of the relay's actual socket address.
pub struct EndpointPath {
    carrier: Box<EndpointCarrier>,
    proof: Box<RouteProof<[u8; 16]>>,
    until: u64,
    return_drain: Option<(std::ops::Range<u64>, Option<u64>)>,
    observed_consent: Option<u64>,
    pub(super) lifetime: std::sync::Arc<()>,
    promoted: Option<u64>,
    former_owner: Option<std::sync::Weak<()>>,
    pub(super) former_allocation: Option<std::sync::Weak<()>>,
    former_bound: bool,
    stream: StreamLane,
    stream_endpoint: Option<SocketAddrV4>,
    stream_last_sent: Option<u64>,
    stream_last_probe: Option<u64>,
    stream_budget: Bytes,
    stream_budget_dropped: u64,
    /// This end opened a stream frame from the far end on this route: its
    /// end is proved and accepts our copies (Ruling 1345).
    stream_heard: bool,
}

impl EndpointPath {
    pub(super) fn start(
        carrier: Box<EndpointCarrier>, identity: PairIdentity, migration: &[u8; 32],
        now: u64, entropy: &mut impl Entropy,
    ) -> Option<Self> {
        let scope = carrier.scope;
        // Control admission has already authenticated current membership.
        // With an earlier introduction, only the immediate successor's
        // signed standby scope can rebind the pair. The proof keeps the
        // existing incarnation and binds the nonce and complete grant scope.
        let generations_match = if scope.transfer == [0; 32] {
            scope.term == identity.coordinator_generation && identity.roster_generation <= scope.roster
        } else {
            (scope.term >= identity.coordinator_generation && scope.roster == identity.roster_generation)
                || (identity.roster_generation < scope.roster
                    && identity.coordinator_generation.checked_add(1) == Some(scope.term))
        };
        if scope.room != identity.room || scope.endpoints != identity.members || !generations_match
        {
            return None;
        }
        let mut binding = [0; SCOPE_BYTES];
        scope.encode(&mut binding);
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(&scope.nonce), migration).expand_multi_info(
            &[b"multi/v6/relay/path-proof", &binding], &mut key[..],
        ).ok()?;
        let mut challenge = [0; 16];
        entropy.fill(&mut challenge).ok()?;
        let until = now.checked_add(super::recovery::PROOF_WINDOW_MS)?;
        let lifetime = u32::try_from(super::recovery::PROOF_WINDOW_MS).ok()?;
        let key = ProbeKey::new(identity, scope.endpoints[usize::from(carrier.side)], &key, lifetime)?;
        let proof = Box::new(RouteProof::new(key, challenge, until)?);
        Some(Self { carrier, proof, until, return_drain: None, observed_consent: None, lifetime: std::sync::Arc::new(()), promoted: None,
            former_owner: None, former_allocation: None, former_bound: false,
            stream: StreamLane::default(), stream_endpoint: None, stream_last_sent: None,
            stream_last_probe: None, stream_budget: Bytes::default(), stream_budget_dropped: 0,
            stream_heard: false })
    }

    fn live_leg(&self, roster: &Roster, consent: Consent, leg: DirectLeg<'_>) -> bool {
        let scope = self.carrier.scope;
        (self.promoted.is_some() || self.former_allocation.as_ref().is_none_or(|live| live.strong_count() != 0))
            && scope.authorized(roster, consent, self.promoted) && leg.remote == scope.relay
            // The proved physical leg can keep its old pair keys while
            // the logical relay grant and inner pair move to the new term.
            && leg.fits(scope, scope.endpoints[usize::from(self.carrier.side)])
    }

    pub fn prove(
        &mut self, (roster, consent): (&Roster, Consent), leg: DirectLeg<'_>, now: u64, out: &mut [u8],
    ) -> Option<(SocketAddrV4, usize)> {
        if !self.live_leg(roster, consent, leg) {
            return None;
        }
        if self.return_drain.is_some() { return None; }
        let proof = self.proof.probe(now)?;
        Some((leg.endpoint, self.carrier.wrap(FrameClass::Proof, &proof, out)?))
    }

    /// Returns at most one sealed proof reply. The caller submits it on the
    /// same admitted direct leg used for this grant.
    pub fn open_proof(
        &mut self, (roster, consent): (&Roster, Consent), leg: DirectLeg<'_>,
        (source, frame): (SocketAddrV4, &[u8]), now: u64, out: &mut [u8],
    ) -> Option<Option<usize>> {
        if self.return_drain.is_some() || leg.endpoint != source || !self.live_leg(roster, consent, leg) || now >= self.until {
            return None;
        }
        let mut proof = [0; PROBE_LEN];
        let (class, len) = self.carrier.unwrap(FrameClass::Proof, frame, &mut proof)?;
        if class != FrameClass::Proof || len != PROBE_LEN {
            return None;
        }
        let action = self.proof.receive_carrier(self.carrier.scope.nonce, &proof, now)?;
        if let Some(reply) = action.reply {
            Some(Some(self.carrier.wrap(FrameClass::Proof, &reply, out)?))
        } else {
            Some(None)
        }
    }

    pub fn proved(&self) -> bool {
        self.proof.route().is_some()
    }

    pub fn relay(&self) -> MemberId {
        self.carrier.scope.relay
    }

    /// EDMR routing hint for this installed path, available before path proof.
    /// Only opening the frame on a proved leg authenticates it.
    pub fn grant_nonce(&self) -> [u8; 16] {
        self.carrier.scope.nonce
    }

    pub(super) fn former_binding(
        &self, (pair, transfer, owner): (PairIdentity, [u8; 32], std::sync::Weak<()>), leg: DirectLeg<'_>,
        (roster, consent): (&Roster, Consent), now: u64,
    ) -> Option<(RouteBinding, SocketAddrV4)> {
        let scope = self.carrier.scope;
        if self.former_bound || !self.former_owner.as_ref()?.ptr_eq(&owner) || now >= self.until || !self.proved() || scope.transfer != transfer
            || scope.room != pair.room || scope.endpoints != pair.members
            || scope.term != pair.coordinator_generation.checked_add(1)?
            || scope.roster != pair.roster_generation || !self.live_leg(roster, consent, leg)
        {
            return None;
        }
        Some((RouteBinding { member: scope.relay, nonce: scope.nonce, transfer }, leg.endpoint))
    }

    pub(super) fn set_former_owner(&mut self, owner: std::sync::Weak<()>) {
        self.former_owner = Some(owner);
    }

    pub(super) fn can_activate_former(
        &self, leg: &AdmittedRelayLeg, staged: &super::shadow_control::ShadowControl, now: u64,
    ) -> bool {
        let scope = self.carrier.scope;
        self.former_bound && self.promoted.is_none() && self.proved() && scope == leg.scope
            && leg.direct_leg(now).is_some() && leg.local == staged.member && leg.chair == staged.member
            && staged.route.matches_relay_lives(&self.lifetime, &leg.live)
            && staged.relay_binding() == Some(RouteBinding {
                member: scope.relay, nonce: scope.nonce, transfer: scope.transfer,
            })
    }

    pub(super) fn activate_former(&mut self, leg: &mut AdmittedRelayLeg, generation: u64) {
        self.promoted = Some(generation);
        leg.promoted = true;
    }

    /// Create the active data plane once, from the newly attached member
    /// control. Loss of that control also invalidates the traffic session.
    pub fn former_pair(
        &self, control: &mut MemberControl, now: u64, entropy: &mut impl Entropy,
    ) -> Option<Box<PairSession>> {
        if !self.former_bound {
            return None;
        }
        let scope = self.carrier.scope;
        let identity = PairIdentity { room: scope.room, pair: scope.nonce, coordinator_generation: scope.term,
            roster_generation: self.promoted?, members: scope.endpoints };
        control.former_relay_pair(RouteBinding {
            member: scope.relay, nonce: scope.nonce, transfer: scope.transfer,
        }, identity, scope.stamp(), now, entropy)
    }

    pub(super) fn bind_former(&mut self) {
        self.former_bound = true;
    }

    /// The ordinary shadow or active decoder still verifies the inner
    /// message. The carrier cannot confer admission or membership.
    pub fn wrap_former_control(
        &mut self, (roster, consent): (&Roster, Consent), leg: DirectLeg<'_>, inner: &[u8], out: &mut [u8],
    ) -> Option<(SocketAddrV4, usize)> {
        if !self.former_bound || !self.live_leg(roster, consent, leg) || !inner.starts_with(b"EDMI\x01") {
            return None;
        }
        Some((leg.endpoint, self.carrier.wrap(FrameClass::Control, inner, out)?))
    }

    pub fn open_former_control(
        &mut self, (roster, consent): (&Roster, Consent), leg: DirectLeg<'_>,
        source: SocketAddrV4, wire: &[u8], out: &mut [u8],
    ) -> Option<usize> {
        if !self.former_bound || leg.endpoint != source || !self.live_leg(roster, consent, leg) {
            return None;
        }
        let (_, size) = self.carrier.unwrap(FrameClass::Control, wire, out)?;
        out[..size].starts_with(b"EDMI\x01").then_some(size)
    }

    pub(super) fn returning_leg(
        &self, pair: &PairSession, local: MemberId, (roster, consent): (&Roster, Consent),
        leg: DirectLeg<'_>, now: u64,
    ) -> Option<(RouteBinding, SocketAddrV4)> {
        let scope = self.carrier.scope;
        let identity = pair.identity();
        if now >= self.until || !self.proved() || scope.transfer == [0; 32]
            || scope.term != identity.coordinator_generation.checked_add(1)?
            || identity != self.proof.identity()
            || !pair.relay_grant_matches(self.stamp()) || !scope.matches(roster, consent)
            || self.relay() != leg.remote || !leg.fits(scope, local)
        {
            return None;
        }
        Some((RouteBinding { member: scope.relay, nonce: scope.nonce, transfer: scope.transfer }, leg.endpoint))
    }
}


#[cfg(all(feature = "host-test-fixtures", any(target_os = "linux", target_os = "windows", target_os = "macos")))]
fn direct_test_matches(value: &str, members: [MemberId; 2]) -> bool {
    fn member(value: &str) -> Option<MemberId> {
        if value.len() != 32 || !value.is_ascii() {
            return None;
        }
        let mut bytes = [0; 16];
        for (index, slot) in bytes.iter_mut().enumerate() {
            *slot = u8::from_str_radix(value.get(index * 2..index * 2 + 2)?, 16).ok()?;
        }
        (bytes != [0; 16]).then_some(bytes)
    }

    value.split_once(':').is_some_and(|(first, second)| {
        let pair = [member(first), member(second)];
        pair == [Some(members[0]), Some(members[1])] || pair == [Some(members[1]), Some(members[0])]
    })
}

/// Desktop fixture input, compiled only with `host-test-fixtures`. A product
/// build never reads the environment. Read at pair creation. Never logs the value.
pub(super) fn blocks_direct(_members: [MemberId; 2]) -> bool {
    #[cfg(all(feature = "host-test-fixtures", any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    {
        std::env::var("EDEN_P2P_TEST_BLOCK_DIRECT_PAIR")
            .is_ok_and(|value| direct_test_matches(&value, _members))
    }
    #[cfg(not(all(feature = "host-test-fixtures", any(target_os = "linux", target_os = "windows", target_os = "macos"))))]
    {
        false
    }
}


use std::net::SocketAddrV4;

#[derive(Clone, Copy)]
pub struct DirectLeg<'a> {
    proof: LegProof<'a>,
    room: [u8; 16],
    term: u64,
    members: [MemberId; 2],
    remote: MemberId,
    endpoint: SocketAddrV4,
}

#[derive(Clone, Copy)]
enum LegProof<'a> {
    Pair(&'a PairSession),
    Admission(&'a AdmittedRelayLeg),
}

impl<'a> DirectLeg<'a> {
    pub(super) fn new(pair: &'a PairSession, identity: PairIdentity, local_side: u8, endpoint: SocketAddrV4) -> Self {
        Self {
            proof: LegProof::Pair(pair), room: identity.room, term: identity.coordinator_generation, members: identity.members,
            remote: identity.members[usize::from(local_side ^ 1)], endpoint,
        }
    }

    pub(super) fn admitted_until(self) -> Option<u64> {
        match self.proof {
            LegProof::Pair(_) => None,
            LegProof::Admission(leg) => Some(leg.until),
        }
    }

    pub(super) fn lifetime(self) -> Option<std::sync::Weak<()>> {
        match self.proof {
            LegProof::Pair(pair) => pair.relay_lifetime(),
            LegProof::Admission(leg) => Some(std::sync::Arc::downgrade(&leg.live)),
        }
    }

    fn fits(self, scope: Scope, local: MemberId) -> bool {
        let proved = match self.proof {
            LegProof::Pair(pair) => pair.relay_leg_live(),
            LegProof::Admission(leg) => leg.scope == scope,
        };
        proved && self.room == scope.room
            && (self.term == scope.term || scope.transfer != [0; 32] && self.term.checked_add(1) == Some(scope.term))
            && self.members.contains(&local)
            && (self.remote == scope.relay || scope.endpoints.contains(&self.remote))
            && local != self.remote && self.endpoint.port() != 0
    }
}

/// The old chair and intermediary prove this leg on their room sockets. A
/// control channel or its source tuple alone does not qualify as a direct leg.
pub struct AdmittedRelayLeg {
    scope: Scope,
    proof: Box<RouteProof>,
    chair: MemberId,
    local: MemberId,
    live: std::sync::Arc<()>,
    snapshot: std::sync::Weak<()>,
    until: u64,
    promoted: bool,
}

impl AdmittedRelayLeg {
    #[inline(never)]
    fn start(scope: Scope, standby: &Standby, control: &MemberControl, now: u64, entropy: &mut impl Entropy) -> Option<Box<Self>> {
        let staying = standby.staying.as_ref()?;
        let chair = staying.chair;
        if !standby.permits(scope) || !scope.endpoints.contains(&chair) {
            return None;
        }
        let term = scope.term.checked_sub(1)?;
        let mut binding = [0; SCOPE_BYTES];
        scope.encode(&mut binding);
        let (side, secret) = control.former_relay_leg_key((scope.room, term, scope.roster), chair, scope.relay,
            (staying.attempt, scope.transfer), &binding)?;
        let local = match side {
            super::member_control::MemberSide::Coordinator => chair,
            super::member_control::MemberSide::Member => scope.relay,
        };
        let mut members = [chair, scope.relay];
        members.sort_unstable();
        let identity = PairIdentity { room: scope.room, pair: scope.nonce, coordinator_generation: term,
            roster_generation: scope.roster, members };
        let mut challenge = [0; 16];
        entropy.fill(&mut challenge).ok()?;
        let duration = super::recovery::PROOF_WINDOW_MS;
        let until = now.checked_add(duration)?;
        let key = ProbeKey::new(identity, local, &secret, u32::try_from(duration).ok()?)?;
        Some(Box::new(Self { scope, proof: Box::new(RouteProof::new(key, challenge, until)?),
            chair, local, live: std::sync::Arc::new(()), snapshot: standby.snapshot.clone(), until, promoted: false }))
    }

    pub fn probe(&mut self, now: u64) -> Option<[u8; PROBE_LEN]> {
        (self.snapshot.strong_count() != 0 && !self.promoted).then_some(())?;
        self.proof.probe(now)
    }

    pub fn receive(&mut self, source: SocketAddrV4, frame: &[u8], now: u64) -> Option<super::pairs::ProbeAction> {
        (self.snapshot.strong_count() != 0 && !self.promoted).then_some(())?;
        self.proof.receive(source, frame, now)
    }

    pub fn direct_leg(&self, now: u64) -> Option<DirectLeg<'_>> {
        if !self.promoted && (now >= self.until || self.snapshot.strong_count() == 0) {
            return None;
        }
        let remote = if self.local == self.chair { self.scope.relay } else { self.chair };
        Some(DirectLeg { proof: LegProof::Admission(self), room: self.scope.room, term: self.scope.term.checked_sub(1)?,
            members: [self.local, remote], remote, endpoint: self.proof.route()? })
    }

    pub fn promote(&mut self, authorization: &Promotion, now: u64) -> bool {
        if self.promoted || self.direct_leg(now).is_none() || !authorization.permits(self.scope, self.local, now) {
            return false;
        }
        self.promoted = true;
        true
    }
}

/// Transient forwarding state for the one consenting seat. The physical
/// caller retains one room-wide byte/send budget outside this type and must
/// submit every returned datagram at most once, after ordinary room work.
pub struct RelayForwarder {
    local: MemberId,
    admission: Option<Box<super::admission_carrier::Carrier>>,
    permitted: bool,
    current: Option<Box<RelayCarrier>>,
    room_routes: [Option<Box<RelayCarrier>>; ROUTE_PLACES],
    standby: Option<Box<RelayCarrier>>,
    forwarding: Forwarding,
    last_grant: (u64, u64, u64),
    last_standby: (u64, u64, u64),
    last_admitted_leg: (u64, u64, u64),
    /// The newest grant this relay refused and released (seal_refusal).
    last_refusal: (u64, u64, u64),
    /// When a join of this member's own room last found no room beside the outside route it carries
    /// (`admission_reclaims_outside`).
    join_waits: Option<u64>,
    /// The caller's expected busiest-window bytes of one routed pair (both directions), and of a join tunnel
    /// per other member; 0 when the caller gives none, and then acceptance is by the byte budget's drop
    /// order alone.
    pair_peak: usize,
    tunnel_per_member: usize,
    /// Stream copies that arrived for a route this helper does not hold.
    stream_unrouted: u64,
}

impl RelayForwarder {
    #[inline(never)]
    pub fn new(local: MemberId) -> Box<Self> {
        Box::new(Self {
            local, admission: None, permitted: false, current: None, standby: None,
            room_routes: std::array::from_fn(|_| None),
            forwarding: Forwarding::default(), last_grant: (0, 0, 0), last_standby: (0, 0, 0), last_admitted_leg: (0, 0, 0),
            last_refusal: (0, 0, 0), join_waits: None, pair_peak: 0, tunnel_per_member: 0, stream_unrouted: 0,
        })
    }

    /// The application's expected busiest-window bytes (1.071 s, both directions) of one routed pair and of a
    /// join tunnel per other member (Ruling 1366; the core holds no game figure). 0 = unknown.
    pub fn set_peaks(&mut self, pair: u32, tunnel_per_member: u32) {
        self.pair_peak = pair as usize;
        self.tunnel_per_member = tunnel_per_member as usize;
    }

    pub(in crate::secure) fn tunnel_peak(&self, members: usize) -> usize {
        tunnel_peak_of(self.tunnel_per_member, members)
    }

    pub(in crate::secure) fn volunteer_byte_window(&mut self) -> &mut [Bytes; 2] {
        &mut self.forwarding.stream.bytes
    }

    pub fn set_consent(&mut self, permit: bool) {
        self.permitted = permit;
        if !permit {
            if let Some(current) = self.current.take() {
                current.purge(&mut self.forwarding);
            }
            self.clear_standby();
            for slot in &mut self.room_routes {
                if slot.as_ref().is_some_and(|route| route.drain.is_some()) {
                    if let Some(carrier) = slot.take() { carrier.purge(&mut self.forwarding); }
                }
            }
        }
    }

    pub fn install(
        &mut self, control: &mut MemberControl, consent: Consent, frame: &[u8],
    ) -> Option<()> {
        if !self.permitted || self.admission_occupied() {
            return None;
        }
        let own = control.grant();
        if own.member != self.local {
            return None;
        }
        let (sequence, payload) = control.open_relay_material(frame)?;
        let Installed::Relay(carrier) = Installed::decode(
            &control.relay_roster()?, consent, own.room, own.coordinator_generation,
            self.local, &payload, None,
        )? else { return None };
        let stamp = carrier.scope.stamp();
        if stamp <= self.last_grant {
            return None;
        }
        if self.room_routes.iter().all(Option::is_some) {
            return None;
        }
        if let Some(current) = self.current.take() {
            current.purge(&mut self.forwarding);
        }
        self.clear_standby();
        self.current = Some(carrier);
        self.last_grant = stamp;
        control.commit_relay_material(sequence);
        Some(())
    }

    /// Install the same sealed grant on an admitted, opted-in intermediary.
    /// Both automatic grants spend the forwarder's one existing queue and
    /// byte windows together with any ordinary grant.
    pub fn install_room_grant(
        &mut self, control: &mut MemberControl, consent: Consent, frame: &[u8],
    ) -> Option<[u8; 16]> {
        let own = control.grant();
        if !control.room_routing() || own.member != self.local {
            return None;
        }
        let (sequence, payload) = control.open_relay_material(frame)?;
        let Installed::Relay(carrier) = Installed::decode_for(
            &control.relay_roster()?, consent, (own.room, own.coordinator_generation, self.local),
            &payload, None, true, control.member_admission(),
        )? else { return None };
        // Ruling 1366: the helper rechecks the creator's choice (its report can be 2 s old). A route of
        // a pair without a direct leg is accepted only if its peak fits beside what is already accepted;
        // a latency detour needs no reservation, it gives way first.
        let members = control.relay_members()?;
        if carrier.scope.blocked_room_pair() && !self.fits(members, self.pair_peak) {
            return None;
        }
        let nonce = self.install_room_carrier(carrier)?;
        control.commit_relay_material(sequence);
        Some(nonce)
    }

    fn install_room_carrier(&mut self, carrier: Box<RelayCarrier>) -> Option<[u8; 16]> {
        let scope = carrier.scope;
        // A held tunnel takes none of the room-route places, and any pair's route may stand beside it
        // (Ruling 1365 row 4). Every path is charged to the same stream window, in the drop order of
        // `stream_reserve`: a latency detour first, then whatever essential path exceeds its share.
        if !scope.room_routing() || scope.relay != self.local || scope.stamp() <= self.last_grant {
            return None;
        }
        if self.room_routes.iter().flatten().chain(self.current.iter()).any(|route| {
            route.drain.is_none() && route.scope.endpoints == scope.endpoints
        }) {
            return None;
        }
        // Replace the old drain for this pair first. If only the shared
        // carrier limit forces a replacement, retire the earliest drain.
        let full = self.room_routes.iter().flatten().count()
            + usize::from(self.current.is_some())
            >= self.room_routes.len();
        let index = self.room_routes.iter().position(|slot| {
            slot.as_ref().is_some_and(|route| route.drain.is_some() && route.scope.endpoints == scope.endpoints)
        }).or_else(|| {
            if !full {
                return self.room_routes.iter().position(Option::is_none);
            }
            self.room_routes.iter().enumerate().filter_map(|(index, slot)| {
                Some((slot.as_ref()?.drain.as_ref()?.until, index))
            }).min().map(|(_, index)| index)
        })?;
        let slot = &mut self.room_routes[index];
        if let Some(old) = slot.take() {
            old.purge(&mut self.forwarding);
        }
        *slot = Some(carrier);
        self.last_grant = scope.stamp();
        Some(scope.nonce)
    }

    pub fn room_grant_members(&self, nonce: [u8; 16]) -> Option<[MemberId; 2]> {
        self.room_routes.iter().flatten().find(|carrier| carrier.scope.nonce == nonce)
            .map(|carrier| carrier.scope.endpoints)
    }

    /// Read the coordinator's authenticated blocked-pair reason after a
    /// successful install. Draining, revoked and superseded grants cannot
    /// reclaim an outside route.
    pub fn room_grant_reclaims(
        &self, control: &MemberControl, consent: Consent, nonce: [u8; 16],
    ) -> bool {
        if !control.member_admission() {
            return false;
        }
        let Some(current) = control.relay_feedback_scope(super::member_control::MemberSide::Member) else { return false; };
        current.member == self.local && self.room_routes.iter().flatten().any(|carrier| {
            let scope = carrier.scope;
            scope.nonce == nonce && carrier.drain.is_none() && scope.blocked_room_pair()
                && (scope.room, scope.term) == (current.room, current.term)
                && scope.matches(&current.roster, consent)
        })
    }

    pub fn clear_room_grant(&mut self, nonce: [u8; 16]) -> bool {
        let Some(slot) = self.room_routes.iter_mut().find(|slot| {
            slot.as_ref().is_some_and(|carrier| carrier.scope.nonce == nonce)
        }) else { return false; };
        if let Some(carrier) = slot.take() {
            carrier.purge(&mut self.forwarding);
        }
        true
    }

    fn room_carrier(
        &mut self, nonce: [u8; 16], (roster, consent): (&Roster, Consent), legs: [DirectLeg<'_>; 2],
    ) -> Option<(&mut RelayCarrier, &mut Forwarding)> {
        let slot = self.room_routes.iter_mut().find(|slot| {
            slot.as_ref().is_some_and(|carrier| carrier.scope.nonce == nonce)
        })?;
        let scope = slot.as_ref()?.scope;
        if !scope.matches(roster, consent)
            || !legs.iter().zip(scope.endpoints).all(|(leg, member)| {
                leg.remote == member && leg.fits(scope, self.local)
            })
        {
            if let Some(carrier) = slot.take() {
                carrier.purge(&mut self.forwarding);
            }
            return None;
        }
        Some((slot.as_deref_mut()?, &mut self.forwarding))
    }

    pub fn receive_room(
        &mut self, state: (&Roster, Consent), legs: [DirectLeg<'_>; 2],
        source: SocketAddrV4, wire: &[u8],
    ) -> bool {
        if !is_frame(wire) {
            return false;
        }
        let Some((incoming, _)) = Self::routed_legs(legs, source) else { return false; };
        let nonce: [u8; 16] = wire[8..24].try_into().expect("checked relay header");
        self.room_carrier(nonce, state, legs).is_some_and(|(carrier, queue)| {
            carrier.drain.is_none() && carrier.receive(queue, incoming.remote, wire).is_some()
        })
    }

    /// Essential before optional in the one stream allowance (Ruling 1365). Essential paths are a held
    /// join tunnel and the routes of pairs without a direct leg; each has an equal share of the allowance.
    /// What an essential path asked for in the window (up to its share) and has not been given is kept
    /// for it: no essential path starves another, and a latency detour (optional) spends only what the
    /// essential paths leave. An idle path keeps nothing. `user`: the route's nonce, or None for the tunnel.
    pub(super) fn stream_reserve(&self, now: u64, user: Option<[u8; 16]>) -> usize {
        // Each held join tunnel is one essential path (Ruling 1366).
        let tunnels = || self.admission.as_deref().into_iter().flat_map(|carrier| carrier.tunnel_demands(now));
        let essential = self.room_routes.iter().flatten()
            .filter(|route| route.drain.is_none() && route.scope.blocked_room_pair());
        let count = tunnels().count() + essential.clone().count();
        if count == 0 {
            return 0;
        }
        let share = STREAM_FORWARD_LIMIT as usize / count;
        let owed = |(used, wanted): (usize, usize)| wanted.min(share).saturating_sub(used);
        let routes: usize = essential.filter(|route| Some(route.scope.nonce) != user)
            .map(|route| owed((route.used.held(now), route.wanted.held(now)))).sum();
        routes + if user.is_some() { tunnels().map(owed).sum() } else { 0 }
    }

    /// The busiest-window bytes this helper has accepted for essential paths: each join it holds (begun
    /// or tunneled) and each standing route of a pair without a direct leg. Latency detours are not
    /// counted; they give way (`stream_reserve`, `displace_detour`).
    pub(in crate::secure) fn committed(&self, members: usize) -> usize {
        let joins = self.admission.as_deref().map_or(0, |carrier| carrier.joins_held());
        let blocked = self.room_routes.iter().flatten()
            .filter(|route| route.drain.is_none() && route.scope.blocked_room_pair()).count();
        // The outside (consent) route this member carries counts like one pair.
        let outside = usize::from(self.current.is_some());
        joins * self.tunnel_peak(members) + (blocked + outside) * self.pair_peak
    }

    /// Ruling 1366 (B): a join of this member's own room found no room beside the outside route it
    /// carries, within the last Join window. The product then gives the outside route back through its
    /// existing close path, and the join gets the place at its next Hello (own room first).
    pub fn admission_reclaims_outside(&self, now: u64) -> bool {
        self.current.is_some()
            && self.join_waits.is_some_and(|at| now.saturating_sub(at) < super::driver::JOIN_WINDOW_MS)
    }

    /// Ruling 1366: a new essential path whose busiest window is `peak` bytes is accepted only if it fits
    /// beside everything this helper has already accepted, within the one allowance. An accepted path
    /// then never loses packets because of a later one.
    pub(in crate::secure) fn fits(&self, members: usize, peak: usize) -> bool {
        self.committed(members) + peak <= STREAM_FORWARD_LIMIT as usize
    }

    /// The route report's spare figure (Ruling 1366 A), in `SPARE_UNIT`s within the report's 16,384
    /// bound: what is left of the allowance beyond the accepted peaks and beyond what is in use now.
    pub fn spare_units(&self, members: usize, now: u64) -> u16 {
        let held = self.forwarding.stream.bytes.iter().map(|bytes| bytes.held(now)).sum::<usize>();
        let taken = self.committed(members).max(held + self.stream_reserve(now, Some([0; 16])));
        let free = (STREAM_FORWARD_LIMIT as usize).saturating_sub(taken) / SPARE_UNIT;
        u16::try_from(free).unwrap_or(u16::MAX).min(FORWARD_LIMIT)
    }

    pub fn forward_room_stream(
        &mut self, state: (&Roster, Consent), legs: [DirectLeg<'_>; 2],
        (source, wire): (SocketAddrV4, &[u8]), now: u64, out: &mut [u8],
        submit: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> Option<usize> {
        if !is_frame(wire) || wire[6] != FrameClass::Stream as u8 {
            return None;
        }
        let (incoming, outgoing) = Self::routed_legs(legs, source)?;
        let nonce = wire[8..24].try_into().ok()?;
        self.forwarding.stream.reserve = self.stream_reserve(now, Some(nonce));
        let Some((carrier, budget)) = self.room_carrier(nonce, state, legs) else {
            // A copy for a route this helper does not hold (refused, released or never granted): counted.
            self.stream_unrouted = self.stream_unrouted.saturating_add(1);
            return None;
        };
        carrier.observed_consent = Some(state.1.revision);
        if carrier.drain.as_ref().is_some_and(|drain| !drain.live(now, state.1.revision)) {
            return None;
        }
        carrier.forward_stream(&mut budget.stream, incoming.remote, wire, now, out, |frame| {
            submit(outgoing.endpoint, frame)
        })
    }

    pub fn dispatch_room(
        &mut self, nonce: [u8; 16], state: (&Roster, Consent), legs: [DirectLeg<'_>; 2],
        now: u64, out: &mut [u8], submit: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> Option<usize> {
        let (carrier, queue) = self.room_carrier(nonce, state, legs)?;
        if carrier.drain.is_some() { return None; }
        let index = queue.next(carrier.scope, None)?;
        let leg = legs[usize::from(queue.queue.get(index)?.header.direction ^ 1)];
        carrier.dispatch(queue, now, leg.remote, out, |frame| submit(leg.endpoint, frame))
    }

    fn routed_legs<'a>(
        [a, b]: [DirectLeg<'a>; 2], source: SocketAddrV4,
    ) -> Option<(DirectLeg<'a>, DirectLeg<'a>)> {
        match (a.endpoint == source, b.endpoint == source) {
            (true, false) => Some((a, b)),
            (false, true) => Some((b, a)),
            _ => None,
        }
    }

    pub fn install_standby(
        &mut self, control: &mut MemberControl, consent: Consent,
        frame: &[u8], standby: &Standby,
    ) -> Option<()> {
        if !self.permitted || self.admission_occupied() || control.grant().member != self.local {
            return None;
        }
        let (sequence, payload) = control.open_relay_material(frame)?;
        let Installed::Relay(carrier) = standby.open(control, consent, &payload)? else { return None };
        let stamp = carrier.scope.stamp();
        if stamp <= self.last_standby || self.current.as_ref().is_some_and(|current| {
            current.scope.endpoints != carrier.scope.endpoints
        }) {
            return None;
        }
        self.clear_standby();
        self.standby = Some(carrier);
        self.last_standby = stamp;
        control.commit_relay_material(sequence);
        Some(())
    }

    /// The relay derives its physical witness on the old chair's authenticated
    /// member control, then proves the actual UDP endpoint independently.
    pub fn begin_admitted_leg(
        &mut self, control: &MemberControl, standby: &Standby, now: u64, entropy: &mut impl Entropy,
    ) -> Option<Box<AdmittedRelayLeg>> {
        let scope = self.standby.as_ref()?.scope;
        if !self.permitted || scope.relay != self.local || scope.stamp() <= self.last_admitted_leg
            || !control.owns_snapshot(&standby.snapshot)
        {
            return None;
        }
        let leg = AdmittedRelayLeg::start(scope, standby, control, now, entropy)?;
        if leg.local != self.local {
            return None;
        }
        self.last_admitted_leg = scope.stamp();
        Some(leg)
    }

    /// Preserve the standby grant's authenticated session and wire counters.
    /// The successor's independent lease and Installed checks still gate admission.
    pub fn promote(&mut self, promotion: &Promotion, now: u64) -> bool {
        if !self.permitted || self.room_routes.iter().all(Option::is_some)
            || self.standby.as_ref().is_none_or(|carrier| {
            !promotion.permits(carrier.scope, self.local, now)
        }) {
            return false;
        }
        if let Some(current) = self.current.take() {
            current.purge(&mut self.forwarding);
        }
        let mut carrier = self.standby.take().expect("checked standby");
        carrier.promoted = Some(promotion.generation);
        self.last_grant = carrier.scope.stamp();
        self.current = Some(carrier);
        true
    }

    pub fn forwarding_members(&self, standby: bool) -> Option<[MemberId; 2]> {
        let state = if standby { &self.standby } else { &self.current };
        Some(state.as_ref()?.scope.endpoints)
    }

    /// EDMR routing hint for the installed current or standby grant.
    /// Forwarding still checks the current consent, proved legs and frame.
    pub fn grant_nonce(&self, standby: bool) -> Option<[u8; 16]> {
        let state = if standby { &self.standby } else { &self.current };
        Some(state.as_ref()?.scope.nonce)
    }

    pub fn clear_standby(&mut self) {
        if let Some(carrier) = self.standby.take() {
            carrier.purge(&mut self.forwarding);
        }
    }

    pub fn clear(&mut self) {
        self.clear_member_admission();
        if let Some(carrier) = self.current.take() {
            carrier.purge(&mut self.forwarding);
        }
        self.clear_standby();
        for slot in &mut self.room_routes {
            if let Some(carrier) = slot.take() {
                carrier.purge(&mut self.forwarding);
            }
        }
    }

    fn check(&mut self, roster: &Roster, consent: Consent, legs: [DirectLeg<'_>; 2], standby: bool) -> bool {
        let state = if standby { &self.standby } else { &self.current };
        let valid = state.as_ref().is_some_and(|carrier| {
            let scope = carrier.scope;
            self.permitted && scope.authorized(roster, consent, carrier.promoted)
                && legs.iter().zip(scope.endpoints).all(|(leg, remote)| {
                    leg.fits(scope, self.local) && leg.remote == remote
                })
        });
        // A standby-only allocation is valid. Polling a missing or stale
        // current grant must never purge the independent shadow exchange.
        if valid {
            return true;
        }
        if standby {
            self.clear_standby();
        } else if let Some(current) = self.current.take() {
            current.purge(&mut self.forwarding);
        }
        false
    }

    pub fn receive(
        &mut self, (roster, consent): (&Roster, Consent), legs: [DirectLeg<'_>; 2],
        source: SocketAddrV4, wire: &[u8], standby: bool,
    ) -> bool {
        if !self.check(roster, consent, legs, standby) {
            return false;
        }
        let [a, b] = legs;
        let incoming = match (a.endpoint == source, b.endpoint == source) {
            (true, false) => a,
            (false, true) => b,
            _ => return false,
        };
        let state = if standby { &mut self.standby } else { &mut self.current };
        state.as_mut().is_some_and(|carrier| {
            carrier.receive(&mut self.forwarding, incoming.remote, wire).is_some()
        })
    }

    /// Authenticate and submit one stream datagram immediately. Stream frames
    /// never enter the retained control and data queue.
    pub fn forward_stream(
        &mut self, (roster, consent): (&Roster, Consent), legs: [DirectLeg<'_>; 2],
        (source, wire): (SocketAddrV4, &[u8]), now: u64, out: &mut [u8],
        submit: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> Option<usize> {
        if !is_frame(wire) || wire[6] != FrameClass::Stream as u8
            || !self.check(roster, consent, legs, false)
        {
            return None;
        }
        let [a, b] = legs;
        let (incoming, outgoing) = match (a.endpoint == source, b.endpoint == source) {
            (true, false) => (a, b),
            (false, true) => (b, a),
            _ => return None,
        };
        let nonce = self.current.as_ref()?.scope.nonce;
        self.forwarding.stream.reserve = self.stream_reserve(now, Some(nonce));
        self.current.as_mut()?.forward_stream(
            &mut self.forwarding.stream, incoming.remote, wire, now, out,
            |frame| submit(outgoing.endpoint, frame),
        )
    }

    /// Stream copies dropped here because no held route matched them (Ruling 1366: no uncounted drop).
    pub fn stream_unrouted(&self) -> u64 {
        self.stream_unrouted
    }

    pub fn stream_stats(&self) -> StreamForwardStats {
        self.forwarding.stream.stats
    }

    pub fn dispatch(
        &mut self, (roster, consent): (&Roster, Consent), legs: [DirectLeg<'_>; 2],
        now: u64, out: &mut [u8], standby: bool,
        submit: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> Option<usize> {
        if !self.check(roster, consent, legs, standby) {
            return None;
        }
        let state = if standby { &mut self.standby } else { &mut self.current };
        let carrier = state.as_mut()?;
        let first = self.forwarding.next(carrier.scope, None)?;
        let direction = self.forwarding.queue.get(first)?.header.direction;
        let leg = legs[usize::from(direction ^ 1)];
        carrier.dispatch(&mut self.forwarding, now, leg.remote, out, |frame| submit(leg.endpoint, frame))
    }
}


impl EndpointPath {
    pub fn promote(&mut self, promotion: &Promotion, now: u64) -> bool {
        let scope = self.carrier.scope;
        let local = scope.endpoints[usize::from(self.carrier.side)];
        if !self.proved() || self.promoted.is_some() || !promotion.permits(scope, local, now) {
            return false;
        }
        self.promoted = Some(promotion.generation);
        true
    }

    /// Whether the authenticated allocation belongs to automatic room routing.
    pub fn is_room_route(&self) -> bool {
        self.carrier.scope.room_routing()
    }

    pub(super) fn stamp(&self) -> (u64, u64, u64) {
        self.carrier.scope.stamp()
    }

    fn can_carry(
        &self, pair: &PairSession, roster: &Roster, consent: Consent, leg: DirectLeg<'_>,
    ) -> bool {
        if !self.proved() || !pair.relay_grant_matches(self.stamp()) {
            return false;
        }
        let scope = self.carrier.scope;
        let identity = pair.identity();
        let matches_pair = if scope.transfer == [0; 32] {
            // Reuse the exact incarnation already authenticated by the
            // proof. The live roster check below still revokes stale grants.
            identity == self.proof.identity()
        } else if let Some(generation) = self.promoted {
            identity.room == scope.room && identity.members == scope.endpoints
                && (identity.coordinator_generation == scope.term
                    || identity.coordinator_generation.checked_add(1) == Some(scope.term))
                && identity.roster_generation == generation
                && (self.proof.identity().roster_generation == scope.roster
                    || identity.pair == self.proof.identity().pair)
        } else {
            identity == self.proof.identity()
        };
        matches_pair && self.live_leg(roster, consent, leg)
    }

    fn can_stream(
        &self, pair: &PairSession, (roster, consent): (&Roster, Consent), leg: DirectLeg<'_>,
    ) -> bool {
        pair.can_stream_relay(self.carrier.scope.term)
            && (self.carrier.scope.transfer == [0; 32] || self.promoted.is_some())
            && self.can_carry(pair, roster, consent, leg)
    }

    fn stream_leg_changed(&mut self, endpoint: SocketAddrV4) {
        if self.stream_endpoint != Some(endpoint) {
            self.stream = StreamLane::default();
            self.stream_last_sent = None;
            self.stream_last_probe = None;
            self.stream_endpoint = Some(endpoint);
        }
    }

    pub fn seal_stream(
        &mut self, pair: &mut PairSession, state: (&Roster, Consent), leg: DirectLeg<'_>,
        packet: &[u8], now: u64, out: &mut [u8],
    ) -> Option<(SocketAddrV4, usize)> {
        // Ruling 1345: game data goes over a new route only once the far end
        // has been heard on it; until then the caller keeps the old way.
        if self.return_drain.is_some() || pair.handover_pending() || !self.stream_heard
            || !self.can_stream(pair, state, leg)
        {
            return None;
        }
        self.observed_consent = Some(state.1.revision);
        self.stream_leg_changed(leg.endpoint);
        if !(1..=STREAM_PAYLOAD_MAX).contains(&packet.len()) || pair.relay_stream_in_hold(&mut self.stream, now) {
            return None;
        }
        self.write_stream(pair, leg.endpoint, (packet, false), now, out)
    }

    pub fn stream_ack(
        &mut self, pair: &mut PairSession, state: (&Roster, Consent), leg: DirectLeg<'_>,
        now: u64, out: &mut [u8],
    ) -> Option<(SocketAddrV4, usize)> {
        if self.return_drain.is_some() || pair.handover_pending() || !self.can_stream(pair, state, leg) {
            return None;
        }
        self.observed_consent = Some(state.1.revision);
        self.stream_leg_changed(leg.endpoint);
        if self.stream_last_sent.is_some_and(|sent| now.saturating_sub(sent) < TICK_MS) {
            return None;
        }
        if !self.stream_heard {
            // Announce this proved end on each pass until the far end is
            // heard: the first one can reach it before its own end is proved.
            // An ackable empty frame: each one the far end opens makes its
            // answer due, so a lost answer is repeated while this end announces.
            return self.write_stream(pair, leg.endpoint, (&[], true), now, out);
        }
        let probe = pair.relay_stream_in_hold(&mut self.stream, now)
            && (!self.stream.stalled(now)
                || self.stream_last_probe.is_none_or(|sent| now.saturating_sub(sent) >= ACK_WAIT_MS));
        if !probe && !self.stream.ack_due() {
            return None;
        }
        self.write_stream(pair, leg.endpoint, (&[], probe), now, out)
    }

    /// An automatic room grant that never proved or whose stream stopped
    /// acknowledging. The caller can release this exact grant.
    pub fn room_route_failed(&self, now: u64) -> bool {
        self.return_drain.is_none() && self.is_room_route() && if self.proved() {
            self.stream.stalled(now)
        } else {
            now >= self.until
        }
    }

    /// Cumulative stream DATA copies declined by the sender's byte allowance.
    pub fn stream_budget_dropped(&self) -> u64 {
        self.stream_budget_dropped
    }

    fn write_stream(
        &mut self, pair: &mut PairSession, endpoint: SocketAddrV4,
        (packet, probe): (&[u8], bool), now: u64, out: &mut [u8],
    ) -> Option<(SocketAddrV4, usize)> {
        let size = STREAM_OVERHEAD + packet.len();
        let wire_size = size + HEADER + TAG;
        let out = out.get_mut(..wire_size)?;
        self.carrier.tx.checked_add(1)?;
        // Mirror the volunteer's per-direction allowance before consuming
        // either sequence. A DATA copy declined here can still use the hub.
        let mut budget = self.stream_budget.clone();
        if !budget.spend(now, wire_size + 28, STREAM_FORWARD_LIMIT) {
            if !packet.is_empty() {
                self.stream_budget_dropped = self.stream_budget_dropped.saturating_add(1);
            }
            return None;
        }
        let scratch = &mut out[HEADER..HEADER + size];
        let size = pair.write_relay_stream(&mut self.stream, packet, probe, scratch, now)?;
        let len = self.carrier.wrap_prepared(FrameClass::Stream, size, out)?;
        if !packet.is_empty() && self.carrier.scope.room_routing() {
            pair.mark_room_detour();
        }
        self.stream_budget = budget;
        self.stream_last_sent = Some(now);
        if probe {
            self.stream_last_probe = Some(now);
        }
        Some((endpoint, len))
    }

    /// Authenticate both the current relay envelope and its pair stream.
    /// A pending handover still accepts in-flight traffic for the installed term.
    /// A zero-length result is an internal acknowledgement or probe.
    pub fn open_stream(
        &mut self, pair: &mut PairSession, state: (&Roster, Consent), leg: DirectLeg<'_>,
        (source, wire, now): (SocketAddrV4, &[u8], u64), (inner, out): (&mut [u8], &mut [u8]),
    ) -> Option<usize> {
        if leg.endpoint != source || !self.can_stream(pair, state, leg)
            || self.return_drain.as_ref().is_some_and(|(open, revision)| {
                !open.contains(&now) || revision.is_some_and(|revision| revision != state.1.revision)
            })
        {
            return None;
        }
        let (_, len) = self.carrier.unwrap(FrameClass::Stream, wire, inner)?;
        self.observed_consent = Some(state.1.revision);
        self.stream_leg_changed(leg.endpoint);
        let opened = pair.open_relay_stream(&mut self.stream, &inner[..len], out, now)?;
        // An announcement, an ACK or an older far end's first game copy.
        self.stream_heard = true;
        Some(opened)
    }

    #[cfg(test)]
    pub(super) fn heard_for_fixture(&mut self) {
        self.stream_heard = true;
    }

    /// Submit the resulting frame once, under both the existing room send
    /// budget and the selected relay allocation. The inner frame is retained
    /// unchanged by the pair when delivery has not yet been acknowledged.
    pub fn wrap_frame(
        &mut self, pair: &PairSession, (roster, consent): (&Roster, Consent),
        leg: DirectLeg<'_>, class: FrameClass, inner: &[u8], out: &mut [u8],
    ) -> Option<(SocketAddrV4, usize)> {
        if self.return_drain.is_some() || matches!(class, FrameClass::Proof | FrameClass::Stream)
            || class == FrameClass::Data && self.carrier.scope.transfer != [0; 32] && self.promoted.is_none()
            || !self.can_carry(pair, roster, consent, leg)
        {
            return None;
        }
        let size = self.carrier.wrap(class, inner, out)?;
        Some((leg.endpoint, size))
    }

    /// An authenticated outer hop only identifies the carrier. The caller
    /// still verifies all inner payloads with the exact pair or member control.
    pub fn open_frame(
        &mut self, pair: &PairSession, (roster, consent): (&Roster, Consent),
        leg: DirectLeg<'_>, source: SocketAddrV4, frame: &[u8], out: &mut [u8],
    ) -> Option<(FrameClass, usize)> {
        if leg.endpoint != source || !self.can_carry(pair, roster, consent, leg) {
            return None;
        }
        let class = Header::parse(self.carrier.scope, frame)?.class;
        if self.return_drain.is_some() || matches!(class, FrameClass::Proof | FrameClass::Stream)
            || class == FrameClass::Data && self.carrier.scope.transfer != [0; 32] && self.promoted.is_none()
        {
            return None;
        }
        self.carrier.unwrap(class, frame, out)
    }
}


use super::migration::MigrationState;
use super::planned_handover::{PlannedHandover, Preparation, Retirement};

/// Permission to use an authenticated relay construction during preparation.
/// It is specific to the signed transfer and each survivor in that transfer.
pub struct Standby {
    room: [u8; 16],
    term: u64,
    roster: u64,
    transfer: [u8; 32],
    successor: MemberId,
    snapshot: std::sync::Weak<()>,
    survivors: [Option<MemberId>; MAX_ROOM_MEMBERS],
    staying: Option<Box<StayingAuthority>>,
}

struct StayingAuthority {
    chair: MemberId,
    attempt: [u8; 32],
}

impl Standby {
    pub fn verify(snapshot: &MigrationState, plan: &PlannedHandover<'_>, prepared: &Preparation) -> Option<Self> {
        if !snapshot.verifies_preparation(plan, prepared) {
            return None;
        }
        let (room, term, roster) = snapshot.scope();
        let mut survivors = [None; MAX_ROOM_MEMBERS];
        for (slot, member) in survivors.iter_mut().zip(plan.survivors.members()) {
            *slot = Some(member);
        }
        let chair = snapshot.planned_chair?;
        let staying = match plan.disposition(chair)? {
            super::planned_handover::Disposition::Stay => Some(Box::new(StayingAuthority {
                chair, attempt: snapshot.planned_attempt()?,
            })),
            super::planned_handover::Disposition::Leave => None,
        };
        Some(Self {
            room, term: term.checked_add(1)?, roster,
            transfer: prepared.as_bytes()[32..64].try_into().ok()?,
            successor: plan.candidate, snapshot: snapshot.lifetime()?, survivors,
            staying,
        })
    }

    fn permits(&self, scope: Scope) -> bool {
        self.snapshot.strong_count() != 0 && scope.room == self.room
            && scope.term == self.term && scope.roster == self.roster
            && scope.transfer == self.transfer && scope.endpoints.contains(&self.successor)
            && [scope.endpoints[0], scope.endpoints[1], scope.relay].into_iter()
                .all(|member| self.survivors.contains(&Some(member)))
    }

    pub(super) fn open(
        &self, control: &MemberControl, consent: Consent, payload: &[u8; GRANT_PAYLOAD],
    ) -> Option<Installed> {
        let own = control.grant();
        let scope = Scope::decode(payload)?;
        if !self.permits(scope) {
            return None;
        }
        Installed::decode(&control.relay_roster()?, consent, own.room, own.coordinator_generation,
            own.member, payload, Some(self.transfer))
    }
}

/// The authenticated survivor carrier can carry the successor certificate
/// after the retiring coordinator is unreachable. Verify it before promoting
/// the carrier to carry new-term gameplay.
pub struct Promotion {
    standby: Standby,
    generation: u64,
    holder: MemberId,
    snapshot: std::sync::Weak<()>,
    verified_at: u64,
    until: u64,
}

impl Promotion {
    pub fn verify(
        snapshot: &MigrationState, plan: &PlannedHandover<'_>,
        (prepared, retired): (&Preparation, &Retirement),
        voter: &mut super::authority::Voter,
        certificate: (super::authority::LeaseRequest, &[super::authority::Ballot]),
        now: u64,
    ) -> Option<Self> {
        let standby = Standby::verify(snapshot, plan, prepared)?;
        if !snapshot.verifies_planned(plan, retired)
            || retired.as_bytes()[32..64] != standby.transfer
        {
            return None;
        }
        let until = snapshot.accepted_relay_lease_until(plan, prepared, voter, certificate, now)?;
        Some(Self {
            standby, generation: plan.survivors.generation(), holder: voter.identity().member,
            snapshot: snapshot.lifetime()?,
            verified_at: now, until,
        })
    }

    fn current_for(&self, local: MemberId, now: u64) -> bool {
        self.holder == local && self.verified_at <= now && now < self.until
            && self.snapshot.strong_count() != 0
    }

    fn permits(&self, scope: Scope, local: MemberId, now: u64) -> bool {
        self.current_for(local, now) && self.standby.permits(scope)
    }

    fn matches_new(&self, roster: &Roster) -> bool {
        roster.generation() == self.generation && roster.coordinator() == self.standby.successor
            && self.standby.survivors.iter().flatten().copied().eq(roster.members().iter().copied())
    }

    /// Preserve an authenticated opt-in only for the same surviving
    /// incarnation, even when its roster index moved. A local opt-out
    /// still clears that participant's forwarding state immediately.
    pub fn carry_consent(&self, previous: (&Roster, Consent), current: &Roster, now: u64) -> Option<Consent> {
        let (old, consent) = previous;
        if !self.current_for(self.holder, now) || !self.matches_new(current)
            || old.generation() != self.standby.roster
            || !consent.belongs_to(old, self.standby.room, self.standby.term.checked_sub(1)?)
        {
            return None;
        }
        let mut mask = 0;
        for (index, &member) in current.members().iter().enumerate() {
            if member != current.coordinator() && consent.allows(old, member) {
                mask |= 1 << index;
            }
        }
        Consent::new(current, self.standby.room, self.standby.term, consent.revision, mask)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: MemberId = [2; 16];
    const B: MemberId = [3; 16];
    const C: MemberId = [4; 16];

    fn setup() -> (Roster, Scope, Consent) {
        let roster = Roster::new(4, [1; 16], [[1; 16], A, B, C, [0; 16], [0; 16], [0; 16], [0; 16]]).unwrap();
        let consent = Consent::new(&roster, [8; 16], 2, 6, 1 << 3).unwrap();
        let scope = Scope {
            room: [8; 16], term: 2, roster: 4, serial: 1, nonce: [9; 16], consent_revision: 6,
            endpoints: [A, B], relay: C, transfer: [0; 32],
        };
        (roster, scope, consent)
    }

    fn install(
        roster: &Roster, scope: Scope, consent: Consent, member: MemberId,
    ) -> Installed {
        let mut out = Zeroizing::new([0; GRANT_PAYLOAD]);
        scope.material(member, &[7; 32], &mut out).unwrap();
        Installed::decode(roster, consent, scope.room, scope.term, member, &out, None).unwrap()
    }

    #[test]
    fn relay_stream_cannot_enter_the_control_queue() {
        let mut inner = [0; 64];
        inner[..6].copy_from_slice(b"EDMT\x02\x09");
        assert!(!FrameClass::Control.accepts(&inner), "kind 9 entered the control class");
        let stream = FrameClass::decode(4).expect("relay must recognize the stream class");
        assert!(stream.accepts(&inner));
        let (roster, scope, consent) = setup();
        let Installed::Endpoint(mut a) = install(&roster, scope, consent, A) else { panic!("endpoint") };
        let Installed::Endpoint(mut b) = install(&roster, scope, consent, B) else { panic!("endpoint") };
        let Installed::Relay(mut c) = install(&roster, scope, consent, C) else { panic!("relay") };
        let mut wire = [0; MAX_FRAME];
        assert!(a.wrap(FrameClass::Control, &inner, &mut wire).is_none());
        // Simulate a malicious grant holder authenticating a mislabeled frame.
        wire[HEADER..HEADER + inner.len()].copy_from_slice(&inner);
        let len = a.wrap_prepared(FrameClass::Control, inner.len(), &mut wire).unwrap();
        let mut forwarding = Forwarding::default();
        assert!(c.receive(&mut forwarding, A, &wire[..len]).is_none());
        assert!(forwarding.queue.is_empty());
        let header = Header { direction: 0, hop: 0, class: FrameClass::Control, sequence: 1, size: inner.len() };
        wire[HEADER..HEADER + inner.len()].copy_from_slice(&inner);
        let len = seal(header, scope, &c.send[0], inner.len(), &mut wire).unwrap();
        assert!(b.unwrap(FrameClass::Control, &wire[..len], &mut [0; MAX_INNER]).is_none());
        inner[5] = 1;
        assert!(!stream.accepts(&inner));
    }

    /// Ruling 1352: the two sides of the one allowance are spent with the
    /// clocks of their callers. A side whose last spend reads later than this
    /// caller's clock refuses nothing; its bytes count as they stand.
    #[test]
    fn the_shared_allowance_does_not_refuse_a_side_whose_clock_reads_earlier() {
        // The other side's last spend is a later tick (31) than this caller's (15).
        let mut windows = [Bytes::default(), Bytes::default()];
        assert!(windows[1].spend(2_000, 100, STREAM_FORWARD_LIMIT));
        let side0 = Bytes::spend_shared(&windows, 0, 1_000, 100).expect("the other side's later clock refuses nothing");
        windows[0] = side0;
        assert_eq!(Bytes::shared_left(&windows, 1_000), Some(STREAM_FORWARD_LIMIT - 200));
        // Still one allowance: the other side's bytes are counted.
        assert!(Bytes::spend_shared(&windows, 0, 1_000, STREAM_FORWARD_LIMIT as usize - 200).is_some());
        assert!(Bytes::spend_shared(&windows, 0, 1_000, STREAM_FORWARD_LIMIT as usize - 199).is_none());
    }

    /// Ruling 1353 (reader): every route and the tunnel spend the same side;
    /// two callers on ONE side whose readings come in swapped order (a later
    /// tick, then an earlier one) both get their bytes, counted once each.
    #[test]
    fn two_callers_on_one_side_in_swapped_order_both_spend() {
        let mut windows = [Bytes::default(), Bytes::default()];
        windows[0] = Bytes::spend_shared(&windows, 0, 2_000, 100).unwrap();
        windows[0] = Bytes::spend_shared(&windows, 0, 1_000, 100).expect("an earlier reading is not refused");
        assert_eq!(Bytes::shared_left(&windows, 2_000), Some(STREAM_FORWARD_LIMIT - 200));
        let mut queued = Bytes::default();
        assert!(queued.spend(2_000, 100, u32::from(FORWARD_LIMIT)));
        assert!(queued.spend(1_000, 100, u32::from(FORWARD_LIMIT)), "the queued allowance too");
    }

    /// Ruling 1353: both sides alternate with clocks 40 ms apart (so they
    /// read different ticks), with three callers per side at readings up to
    /// 30 ms apart, either side ahead and either side first, at the
    /// measured 8-player peak through one helper (966 copies/s of 330 B, half
    /// each way). Nothing is refused below the allowance and the two sides
    /// together never hold more than 374,850 B.
    #[test]
    fn both_sides_at_skewed_clocks_carry_the_eight_player_peak() {
        for (ahead, first) in [(0, 0), (0, 1), (1, 0), (1, 1)] {
            let mut windows = [Bytes::default(), Bytes::default()];
            let per_tick = 966 * TICK_MS as usize / 2; // copies x 1,000 per side and tick
            let mut owed = [0_usize; 2];
            let mut caller = 0;
            for tick in 0..3 * TICKS as u64 {
                let base = 10_000 + tick * TICK_MS;
                let mut clocks = [base; 2];
                clocks[ahead] += 40;
                for side in [first, first ^ 1] {
                    owed[side] += per_tick;
                    while owed[side] >= 1_000 {
                        owed[side] -= 1_000;
                        // Three callers per side (routes, tunnel), each its own reading, in turn.
                        caller = (caller + 1) % 3;
                        let now = clocks[side] + [0, 30, 15][caller];
                        windows[side] = Bytes::spend_shared(&windows, side, now, 330)
                            .unwrap_or_else(|| panic!("ahead {ahead} first {first} tick {tick}: refused below the allowance"));
                        let total = windows[0].held(now) + windows[1].held(now);
                        assert!(total <= STREAM_FORWARD_LIMIT as usize, "{total}");
                    }
                }
            }
        }
    }

    #[test]
    fn relay_stream_has_two_fixed_allowances_and_keeps_control_available() {
        let (roster, scope, consent) = setup();
        let Installed::Endpoint(mut a) = install(&roster, scope, consent, A) else { panic!("endpoint") };
        let Installed::Endpoint(mut b) = install(&roster, scope, consent, B) else { panic!("endpoint") };
        let Installed::Relay(mut c) = install(&roster, scope, consent, C) else { panic!("relay") };
        let mut forwarding = Forwarding::default();
        let mut inner = [0; MAX_INNER];
        inner[..6].copy_from_slice(b"EDMT\x02\x09");
        let mut incoming = [0; MAX_FRAME];
        let mut outgoing = [0; MAX_FRAME];
        let slots = STREAM_FORWARD_LIMIT as usize / (MAX_FRAME + 28);

        for _ in 0..slots {
            let len = a.wrap(FrameClass::Stream, &inner, &mut incoming).unwrap();
            assert!(c.receive(&mut forwarding, A, &incoming[..len]).is_none());
            assert!(c.forward_stream(&mut forwarding.stream, A, &incoming[..len], 1, &mut outgoing, |_| true).is_some());
        }
        let len = a.wrap(FrameClass::Stream, &inner, &mut incoming).unwrap();
        assert!(c.forward_stream(&mut forwarding.stream, A, &incoming[..len], 1, &mut outgoing, |_| panic!("over budget")).is_none());
        assert!(c.forward_stream(&mut forwarding.stream, A, &incoming[..len], TICK_MS * TICKS as u64, &mut outgoing,
            |_| panic!("dropped datagram must not be replayable")).is_none());

        // Ruling 1346: the other direction shares the helper's one allowance.
        let len = b.wrap(FrameClass::Stream, &inner, &mut incoming).unwrap();
        assert!(c.forward_stream(&mut forwarding.stream, B, &incoming[..len], 1, &mut outgoing, |_| panic!("shared")).is_none());
        let next = TICK_MS * TICKS as u64;
        let len = b.wrap(FrameClass::Stream, &inner, &mut incoming).unwrap();
        assert!(c.forward_stream(&mut forwarding.stream, B, &incoming[..len], next, &mut outgoing, |_| true).is_some());
        let len = b.wrap(FrameClass::Stream, &inner, &mut incoming).unwrap();
        assert!(c.forward_stream(&mut forwarding.stream, B, &incoming[..len], next, &mut outgoing, |_| false).is_none());
        assert_eq!(forwarding.stream.stats, StreamForwardStats {
            forwarded: slots as u64 + 1, budget_dropped: 2, send_dropped: 1,
        });
        assert!(forwarding.queue.is_empty());

        let control = a.wrap(FrameClass::Control, b"EDMT\x02\x05opaque", &mut incoming).unwrap();
        assert!(c.receive(&mut forwarding, A, &incoming[..control]).is_some());
        assert!(c.dispatch(&mut forwarding, 1, B, &mut outgoing, |_| true).is_some());

        let len = a.wrap(FrameClass::Stream, &inner, &mut incoming).unwrap();
        assert!(c.forward_stream(&mut forwarding.stream, A, &incoming[..len], TICK_MS * TICKS as u64, &mut outgoing, |_| true).is_some());
    }

    #[test]
    fn relay_grant_requires_current_consent_and_passes_only_one_hop() {
        let (roster, scope, consent) = setup();
        assert!(choose_relay(&roster, Consent::disabled(), scope.endpoints, &[]).is_none());
        let options = &[
            RouteOption { relay: A, leg_rtt_ms: [1, 2], spare_bytes_per_second: 99 },
            RouteOption { relay: C, leg_rtt_ms: [30, 20], spare_bytes_per_second: 98 },
        ];
        assert_eq!(choose_relay(&roster, consent, scope.endpoints, options), Some(C));
        let mut material = Zeroizing::new([0; GRANT_PAYLOAD]);
        scope.material(A, &[7; 32], &mut material).unwrap();
        assert!(Installed::decode(&roster, Consent::disabled(), scope.room, scope.term, A, &material, None).is_none());
        let revoked = Consent::new(&roster, scope.room, scope.term, 7, 0).unwrap();
        assert!(Installed::decode(&roster, revoked, scope.room, scope.term, A, &material, None).is_none());

        let Installed::Endpoint(mut a) = install(&roster, scope, consent, A) else { panic!("endpoint") };
        let Installed::Endpoint(mut b) = install(&roster, scope, consent, B) else { panic!("endpoint") };
        let Installed::Relay(mut c) = install(&roster, scope, consent, C) else { panic!("relay") };
        let mut queue = Forwarding::default();
        let mut out = [0; MAX_FRAME];
        let inner = b"EDMT\x02\x01opaque";
        let len = a.wrap(FrameClass::Data, inner, &mut out).unwrap();
        assert!(b.unwrap(FrameClass::Data, &out[..len], &mut [0; MAX_INNER]).is_none());
        assert!(c.receive(&mut queue, B, &out[..len]).is_none());
        let mut tampered = out;
        tampered[HEADER] ^= 1;
        assert!(c.receive(&mut queue, A, &tampered[..len]).is_none());
        assert!(c.receive(&mut queue, A, &out[..len]).is_some());
        assert!(c.receive(&mut queue, A, &out[..len]).is_none());
        assert!(c.forward(&mut queue, 1, A, &mut out).is_none());
        let len = c.forward(&mut queue, 1, B, &mut out).unwrap();
        assert!(c.receive(&mut queue, A, &out[..len]).is_none());
        assert!(a.wrap(FrameClass::Data, &out[..len], &mut [0; MAX_FRAME]).is_none());
        let mut decoded = [0; MAX_INNER];
        assert_eq!(b.unwrap(FrameClass::Data, &out[..len], &mut decoded), Some((FrameClass::Data, inner.len())));
        assert_eq!(&decoded[..inner.len()], inner);
        assert!(b.unwrap(FrameClass::Data, &out[..len], &mut decoded).is_none());
    }

    #[test]
    fn relay_preserves_a_sealed_pair_frame_for_hub_fallback() {
        use crate::secure::{pair_session::{PAIR_OVERHEAD, PairPacket}, pairs::Transport};

        let (roster, scope, consent) = setup();
        let Installed::Endpoint(mut a) = install(&roster, scope, consent, A) else { panic!("endpoint") };
        let Installed::Endpoint(mut b) = install(&roster, scope, consent, B) else { panic!("endpoint") };
        let Installed::Relay(mut c) = install(&roster, scope, consent, C) else { panic!("relay") };
        let lifetime = std::sync::Arc::new(());
        let identity = PairIdentity {
            room: scope.room, pair: [1; 16], coordinator_generation: scope.term,
            roster_generation: scope.roster, members: scope.endpoints,
        };
        let mut a_pair = PairSession::new(
            identity, A, &[13; 32], [14; 16], 10_000, 10_000, std::sync::Arc::downgrade(&lifetime),
        ).unwrap();
        let mut b_pair = PairSession::new(
            identity, B, &[13; 32], [15; 16], 10_000, 10_000, std::sync::Arc::downgrade(&lifetime),
        ).unwrap();
        let mut queue = Forwarding::default();
        let mut outer = [0; MAX_FRAME];
        let mut inner = [0; MAX_INNER];
        let mut plaintext = [0; MAX_INNER];
        let data = b"pair payload held through relay loss";
        let sequence = a_pair.stage_relay_data(data).unwrap();
        let (pending, frame) = a_pair.next_relay().unwrap();
        assert_eq!(pending, sequence);
        assert!(!frame.windows(data.len()).any(|window| window == data));
        let bytes = a.wrap(FrameClass::Data, frame, &mut outer).unwrap();
        assert!(a_pair.relay_queued(sequence));
        assert!(c.receive(&mut queue, A, &outer[..bytes]).is_some());
        let bytes = c.forward(&mut queue, 1, B, &mut outer).unwrap();
        let (_, bytes) = b.unwrap(FrameClass::Data, &outer[..bytes], &mut inner).unwrap();
        assert_eq!(
            b_pair.open(Transport::Hub, &inner[..bytes], &mut plaintext),
            Some(PairPacket::Data(data.len()))
        );
        assert_eq!(&plaintext[..data.len()], data);

        // A lost relay acknowledgement changes the path, not the pair
        // sequence. The peer deduplicates the unchanged in-flight frame.
        assert!(a_pair.awaiting_delivery());
        c.purge(&mut queue);
        a_pair.relay_lost();
        let (pending, retry) = a_pair.next_relay().unwrap();
        assert_eq!(pending, sequence);
        assert_eq!(retry, &inner[..bytes]);
        assert!(b_pair.open(Transport::Hub, retry, &mut plaintext).is_none());
        assert!(a_pair.relay_queued(sequence));
        let mut ack = [0; PAIR_OVERHEAD + 8];
        let (path, bytes) = b_pair.delivery_ack(&mut ack).unwrap();
        assert_eq!(path, Transport::Hub);
        assert_eq!(
            a_pair.open(path, &ack[..bytes], &mut plaintext),
            Some(PairPacket::DeliveryAcknowledged(sequence))
        );
        assert!(!a_pair.awaiting_delivery());
    }

    #[cfg(not(feature = "host-test-fixtures"))]
    const DIRECT_BLOCK_VARIABLE: &str = "EDEN_P2P_TEST_BLOCK_DIRECT_PAIR";
    #[cfg(not(feature = "host-test-fixtures"))]
    const PROBE_REPORT: &str = "direct-block probe: the variable selects this pair";

    #[cfg(not(feature = "host-test-fixtures"))]
    fn selected_pair() -> String {
        let render = |member: MemberId| -> String {
            member.iter().map(|byte| format!("{byte:02x}")).collect()
        };
        format!("{}:{}", render(A), render(B))
    }

    // The parent test below runs this in a child process whose environment
    // selects the pair. Run on its own it only reads the environment it was
    // given, and it holds for any value: a build without the feature never
    // reads the variable. It reports when the selecting value is present.
    #[test]
    #[cfg(not(feature = "host-test-fixtures"))]
    fn direct_block_child_probe() {
        if std::env::var(DIRECT_BLOCK_VARIABLE).is_ok_and(|value| value == selected_pair()) {
            println!("{PROBE_REPORT}");
        }
        assert_eq!([blocks_direct([A, B]), blocks_direct([B, A])], [false, false]);
    }

    // The process environment of this parallel test binary is never changed.
    // The selecting value exists only in the child, which runs the one probe.
    #[test]
    #[cfg(not(feature = "host-test-fixtures"))]
    fn product_build_ignores_the_direct_block_variable() {
        let module = module_path!().split_once("::").expect("crate prefix").1;
        let probe = format!("{module}::direct_block_child_probe");
        let child = std::process::Command::new(std::env::current_exe().expect("test binary path"))
            .args([probe.as_str(), "--exact", "--nocapture", "--test-threads=1"])
            .env(DIRECT_BLOCK_VARIABLE, selected_pair())
            .output()
            .expect("start the test binary as a child");
        let stdout = String::from_utf8_lossy(&child.stdout);
        assert!(child.status.success(), "the probe failed in the child:\n{stdout}");
        assert!(stdout.contains("running 1 test"), "the child did not run exactly the probe:\n{stdout}");
        assert!(stdout.contains(PROBE_REPORT), "the probe did not see the selecting value:\n{stdout}");
        assert!(stdout.contains("test result: ok. 1 passed; 0 failed"), "the probe did not pass:\n{stdout}");
    }

    #[test]
    #[cfg(all(feature = "host-test-fixtures", any(target_os = "linux", target_os = "windows", target_os = "macos")))]
    fn desktop_direct_block_matches_only_the_selected_unordered_pair() {
        let render = |member: MemberId| -> String {
            member.iter().map(|byte| format!("{byte:02x}")).collect()
        };
        let selected = format!("{}:{}", render(A), render(B));
        assert!(direct_test_matches(&selected, [A, B]));
        assert!(direct_test_matches(&selected, [B, A]));
        assert!(!direct_test_matches(&selected, [A, C]));
        assert!(!direct_test_matches(&format!("{selected}:extra"), [A, B]));
        assert!(!direct_test_matches("all", [A, B]));
    }

    #[test]
    fn relay_promotion_is_local_current_and_lease_bounded() {
        let (_, mut scope, _) = setup();
        scope.transfer = [1; 32];
        let live = std::sync::Arc::new(());
        let promotion = Promotion {
            standby: Standby {
                room: scope.room, term: scope.term, roster: scope.roster, transfer: scope.transfer,
                successor: A, snapshot: std::sync::Arc::downgrade(&live), survivors: [Some(A), Some(B), Some(C), None, None, None, None, None],
                staying: None,
            },
            generation: 5, holder: C, snapshot: std::sync::Arc::downgrade(&live),
            verified_at: 50, until: 90,
        };
        assert!(promotion.permits(scope, C, 50));
        assert!(promotion.permits(scope, C, 89));
        assert!(!promotion.permits(scope, C, 49));
        assert!(!promotion.permits(scope, C, 90));
        assert!(!promotion.permits(scope, A, 89));
        assert!(!promotion.permits(Scope { transfer: [2; 32], ..scope }, C, 89));
        drop(live);
        assert!(!promotion.permits(scope, C, 89));
    }

    #[test]
    fn promotion_remaps_consent_by_member_and_reserves_the_existing_room_slot() {
        let (roster, mut scope, consent) = setup();
        scope.term += 1;
        scope.transfer = [1; 32];
        let live = std::sync::Arc::new(());
        let promotion = Promotion {
            standby: Standby {
                room: scope.room, term: scope.term, roster: scope.roster, transfer: scope.transfer,
                successor: A, snapshot: std::sync::Arc::downgrade(&live), survivors: [Some(A), Some(B), Some(C), None, None, None, None, None],
                staying: None,
            },
            generation: 5, holder: A, snapshot: std::sync::Arc::downgrade(&live),
            verified_at: 50, until: 90,
        };
        let mut members = [[0; 16]; 8];
        members[..3].copy_from_slice(&[A, B, C]);
        let successor = Roster::new(5, A, members).unwrap();
        let remapped = promotion.carry_consent((&roster, consent), &successor, 51).unwrap();
        assert_eq!(remapped.mask, 1 << 2);
        assert!(remapped.allows(&successor, C));
        assert!(!remapped.allows(&successor, B));
        assert!(!scope.authorized(&successor, consent, Some(5)));
        assert!(scope.authorized(&successor, remapped, Some(5)));
        assert!(promotion.carry_consent((&roster, consent), &successor, 90).is_none());
        members[2] = [9; 16];
        let wrong = Roster::new(5, A, members).unwrap();
        assert!(promotion.carry_consent((&roster, consent), &wrong, 51).is_none());
        // A caller-supplied roster must not reinterpret a consent bit as a
        // different member, even if the numeric generation matches.
        assert!(!remapped.allows(&wrong, [9; 16]));
        assert!(!remapped.belongs_to(&wrong, scope.room, scope.term));

        let mut payload = Zeroizing::new([0; GRANT_PAYLOAD]);
        scope.material(A, &[7; 32], &mut payload).unwrap();
        let Installed::Endpoint(carrier) = Installed::decode(
            &roster, consent, scope.room, scope.term - 1, A, &payload, Some(scope.transfer),
        ).unwrap() else { panic!("endpoint") };
        let identity = PairIdentity {
            room: scope.room, pair: [1; 16], coordinator_generation: scope.term - 1,
            roster_generation: scope.roster, members: scope.endpoints,
        };
        let mut rand = |out: &mut [u8]| { out.fill(7); Ok(()) };
        let mut path = EndpointPath::start(carrier, identity, &[2; 32], 50, &mut rand).unwrap();
        assert!(!path.promote(&promotion, 51));
        // The live network proof is tested separately. Exercise the pool
        // reservation once the endpoint's authenticated route is installed.
        path.promoted = Some(5);
        let mut pool = AllocationPool::new(successor, scope.room, scope.term, 4).unwrap();
        assert!(!pool.reserve_promoted(&path, &promotion, 51));
        assert!(pool.install_promoted_consent(remapped, &promotion, 51));
        assert!(pool.reserve_promoted(&path, &promotion, 51));
        assert!(!pool.reserve_promoted(&path, &promotion, 51));
        assert!(pool.allocations[0].as_ref().unwrap().secret.is_none());
        let revoke = Intent::new(C, scope.room, scope.term, 5, false);
        assert_eq!(pool.record_intent(revoke), Some(true));
        assert!(!pool.consent().allows(&successor, C));
        assert!(!pool.install_promoted_consent(remapped, &promotion, 51));
        assert!(!pool.reserve_promoted(&path, &promotion, 51));
    }

    #[test]
    fn queue_reserves_control_and_rate_cannot_be_reset_by_replacing_the_grant() {
        let (roster, scope, consent) = setup();
        let Installed::Endpoint(mut a) = install(&roster, scope, consent, A) else { panic!("endpoint") };
        let Installed::Endpoint(mut b) = install(&roster, scope, consent, B) else { panic!("endpoint") };
        let Installed::Relay(mut c) = install(&roster, scope, consent, C) else { panic!("relay") };
        let mut queue = Forwarding::default();
        let mut out = [0; MAX_FRAME];
        let mut inner = [0; MAX_INNER];
        inner[..6].copy_from_slice(b"EDMT\x02\x01");
        let data = FrameClass::Data;
        for idx in 0..7 {
            let (sender, endpoint) = if idx % 2 == 0 { (A, &mut a) } else { (B, &mut b) };
            let len = endpoint.wrap(data, &inner, &mut out).unwrap();
            assert_eq!(c.receive(&mut queue, sender, &out[..len]).is_some(), idx < 6);
        }
        let control = FrameClass::Control;
        let len = a.wrap(control, b"EDMI\x01opaque", &mut out).unwrap();
        assert!(c.receive(&mut queue, A, &out[..len]).is_some());
        assert_eq!(queue.queue.len(), MAX_QUEUE);
        assert!(c.dispatch(&mut queue, 1, B, &mut out, |frame| {
            assert_eq!(frame[6], FrameClass::Control as u8);
            false
        }).is_none());
        assert_eq!(queue.queue.len(), MAX_QUEUE);
        assert_eq!(queue.bytes.latest, None);
        while c.forward(&mut queue, 1, A, &mut out).is_some() {}
        while c.forward(&mut queue, 1, B, &mut out).is_some() {}
        assert!(queue.queue.is_empty());

        c.purge(&mut queue);
        let mut used = 6 * (MAX_FRAME + 28) + len + 28;
        let new = Scope { nonce: [10; 16], serial: 2, ..scope };
        let Installed::Endpoint(mut a) = install(&roster, new, consent, A) else { panic!("endpoint") };
        let Installed::Relay(mut c) = install(&roster, new, consent, C) else { panic!("relay") };
        loop {
            let len = a.wrap(data, &inner, &mut out).unwrap();
            assert!(c.receive(&mut queue, A, &out[..len]).is_some());
            if used + len + 28 > usize::from(FORWARD_LIMIT) {
                assert!(c.forward(&mut queue, 1, B, &mut out).is_none());
                break;
            }
            assert_eq!(c.forward(&mut queue, 1, B, &mut out), Some(len));
            used += len + 28;
        }
        assert!(c.forward(&mut queue, 1_000, B, &mut out).is_none());
        assert_eq!(c.forward(&mut queue, 1_071, B, &mut out), Some(MAX_FRAME));
    }
}
