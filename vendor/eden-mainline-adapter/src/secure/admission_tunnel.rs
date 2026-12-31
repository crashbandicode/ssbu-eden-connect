//! One confirmed room connection carried over two authenticated UDP hops.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::Weak;

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use super::admission_wire::{
    Datagram, Header, Kind, EDRA_BYTES_MAX, EDRA_HEADER_BYTES as OUTER_HEADER,
    EDRA_TAIL_BYTES as TAG,
};
use super::relay::{stream_wire_cost, Bytes, FORWARD_LIMIT};
use super::replay::Replay;

pub(super) const DATAGRAM_MAX: usize = 1_024;
pub(super) const INNER_MAX: usize = DATAGRAM_MAX + INNER_HEADER + TAG;
pub(super) const WIRE_MAX: usize = EDRA_BYTES_MAX;
const INNER_HEADER: usize = 40;
const _: () = assert!(INNER_MAX + OUTER_HEADER + TAG == WIRE_MAX);
const INNER_MAGIC: &[u8; 8] = b"EDAT\x01\0\0\0";
const INNER_MIN: usize = INNER_HEADER + TAG + 1;
const VOLUNTEER_LEASE_MS: u64 = 60_000;
const LEASE_OPPORTUNITY_MS: u64 = 28_000;
const _: () = assert!(mainline::DEFAULT_REQUEST_TIMEOUT.as_millis() <= u64::MAX as u128);
const RENEW_TIMEOUT_MS: u64 = mainline::DEFAULT_REQUEST_TIMEOUT.as_millis() as u64;
const RENEW_COPIES: u8 = 3;
const PROOF_CACHE_MS: u64 = RENEW_TIMEOUT_MS * RENEW_COPIES as u64;
const RENEW_BODY: usize = 9;
pub(crate) const RENEW_WIRE: usize = OUTER_HEADER + RENEW_BODY + TAG;
const RENEW_PROOF: u8 = 1;
/// How long one of two lanes is tried before the other one gets its turn: two copies of a resume proof.
const TURN_MS: u64 = 2 * super::guest::UNANSWERED_AFTER_MS;
const RENEW_ACK: u8 = 2;

type Secret = Zeroizing<[u8; 32]>;

#[derive(Clone, Copy)]
pub(super) struct Scope {
    room: [u8; 16],
    term: u64,
    nomination: u64,
    route: [u8; 16],
    join_group: [u8; 8],
    readiness: Option<[u8; 20]>,
}

impl Scope {
    pub(super) fn new(
        room: [u8; 16],
        term: u64,
        nomination: u64,
        route: [u8; 16],
        join_group: [u8; 8],
    ) -> Option<Self> {
        (room != [0; 16] && term != 0 && nomination != 0 && route != [0; 16]).then_some(Self {
            room,
            term,
            nomination,
            route,
            join_group,
            readiness: None,
        })
    }

    pub(super) fn for_volunteer(
        room: [u8; 16],
        term: u64,
        nomination: u64,
        route: [u8; 16],
        join_group: [u8; 8],
        readiness: [u8; 20],
    ) -> Option<Self> {
        let mut scope = Self::new(room, term, nomination, route, join_group)?;
        scope.readiness = Some(readiness);
        Some(scope)
    }

    pub(super) fn volunteer_forwarding(
        nomination: u64,
        route: [u8; 16],
        readiness: [u8; 20],
    ) -> Option<Self> {
        (nomination != 0 && route != [0; 16]).then_some(Self {
            room: [0; 16],
            term: 0,
            nomination,
            route,
            join_group: [0; 8],
            readiness: Some(readiness),
        })
    }

    fn inner_generation(self) -> u64 {
        self.readiness.map_or(self.term, |_| self.nomination)
    }

    /// Derive this at the guest and creator from the confirmed PAKE exporter.
    /// Only this hop root is shared with the carrier.
    pub(super) fn guest_hop_key(self, exporter: &[u8; 32]) -> Secret {
        self.derive(exporter, b"guest hop root", b"")
    }

    /// The carrier is never given this root or the PAKE exporter.
    pub(super) fn end_to_end_key(self, exporter: &[u8; 32]) -> Secret {
        self.derive(exporter, b"endpoint root", b"")
    }

    fn derive(self, secret: &[u8; 32], label: &[u8], role: &[u8]) -> Secret {
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(&self.room), secret)
            .expand_multi_info(
                &[
                    b"multi/v1/admission-tunnel/",
                    label,
                    b"/",
                    &self.term.to_be_bytes(),
                    &self.nomination.to_be_bytes(),
                    &self.route,
                    &self.join_group,
                    self.readiness.as_ref().map_or(&[][..], |id| &id[..]),
                    role,
                ],
                &mut key[..],
            )
            .expect("fixed tunnel key length");
        key
    }

    fn derive_hop(self, root: &[u8; 32], label: &[u8], role: u8) -> Secret {
        let Some(id) = self.readiness else {
            return self.derive(root, label, &[role]);
        };
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(&id), root)
            .expand_multi_info(
                &[
                    b"multi/v1/volunteer-tunnel/hop/",
                    label,
                    &self.nomination.to_be_bytes(),
                    &self.route,
                    &[role],
                ],
                &mut key[..],
            )
            .expect("fixed hop key length");
        key
    }

    fn outer_header(self, sequence: u64, out: &mut [u8]) -> Option<()> {
        let bytes = Header {
            kind: Kind::Sealed,
            route: self.route,
            sequence,
            nomination: self.nomination,
            cookie: [0; 8],
        }
        .encode()?;
        out[..OUTER_HEADER].copy_from_slice(&bytes);
        Some(())
    }

    fn outer_sequence(self, packet: &[u8], body: std::ops::RangeInclusive<usize>) -> Option<u64> {
        let datagram = Datagram::decode(packet)?;
        let header = datagram.header;
        (header.kind == Kind::Sealed
            && header.route == self.route
            && header.nomination == self.nomination
            && body.contains(&datagram.body.len()))
        .then_some(header.sequence)
    }

    fn inner_header(self, sequence: u64, out: &mut [u8]) {
        out[..8].copy_from_slice(INNER_MAGIC);
        out[8..24].copy_from_slice(&self.route);
        out[24..32].copy_from_slice(&sequence.to_be_bytes());
        out[32..40].copy_from_slice(&self.inner_generation().to_be_bytes());
    }

    fn inner_sequence(self, packet: &[u8]) -> Option<u64> {
        if !(INNER_MIN..=INNER_MAX).contains(&packet.len())
            || &packet[..8] != INNER_MAGIC
            || packet[8..24] != self.route
            || packet[32..40] != self.inner_generation().to_be_bytes()
        {
            return None;
        }
        nonzero_sequence(&packet[24..32])
    }
}

fn nonzero_sequence(bytes: &[u8]) -> Option<u64> {
    let sequence = u64::from_be_bytes(bytes.try_into().ok()?);
    (sequence != 0).then_some(sequence)
}

fn nonce(sequence: u64) -> Nonce {
    let mut nonce = Nonce::default();
    nonce[4..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}

fn seal(header: usize, key: &Secret, sequence: u64, wire: &mut [u8]) -> Option<()> {
    let (associated, rest) = wire.split_at_mut(header);
    let payload = rest.len() - TAG;
    let (plain, tag) = rest.split_at_mut(payload);
    let value = ChaCha20Poly1305::new((&**key).into())
        .encrypt_inout_detached(&nonce(sequence), associated, plain.into())
        .ok()?;
    tag.copy_from_slice(&value);
    Some(())
}

fn open(header: usize, key: &Secret, sequence: u64, wire: &[u8], plain: &mut [u8]) -> Option<()> {
    let (associated, rest) = wire.split_at(header);
    let (sealed, tag) = rest.split_at(rest.len() - TAG);
    plain.copy_from_slice(sealed);
    if ChaCha20Poly1305::new((&**key).into())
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
    Some(())
}

#[derive(Clone, Copy)]
pub(super) enum EndpointRole {
    Guest = 0,
    Creator = 1,
}

impl EndpointRole {
    fn other(self) -> u8 {
        (self as u8) ^ 1
    }

    fn hop_label(self) -> &'static [u8] {
        match self {
            Self::Guest => b"guest leg",
            Self::Creator => b"creator leg",
        }
    }
}

struct Direction {
    send: Secret,
    receive: Secret,
    tx: u64,
    rx: Replay,
}

impl Direction {
    fn hop(scope: Scope, root: &[u8; 32], label: &[u8], (send, receive): (u8, u8)) -> Self {
        Self {
            send: scope.derive_hop(root, label, send),
            receive: scope.derive_hop(root, label, receive),
            tx: 0,
            rx: Replay::default(),
        }
    }

    fn seal_renewal(
        &mut self,
        scope: Scope,
        kind: u8,
        round: u64,
        output: &mut [u8],
    ) -> Option<()> {
        let wire = output.get_mut(..RENEW_WIRE)?;
        wire[OUTER_HEADER] = kind;
        wire[OUTER_HEADER + 1..OUTER_HEADER + RENEW_BODY].copy_from_slice(&round.to_be_bytes());
        self.seal_outer(scope, wire)
    }

    fn open_renewal(&mut self, scope: Scope, kind: u8, wire: &[u8]) -> Option<u64> {
        let sequence = scope.outer_sequence(wire, RENEW_BODY..=RENEW_BODY)?;
        let mut body = [0; RENEW_BODY];
        self.open_outer(sequence, wire, &mut body)?;
        if body[0] != kind {
            return None;
        }
        nonzero_sequence(&body[1..])
    }

    fn new(scope: Scope, root: &[u8; 32], label: &[u8], (send, receive): (u8, u8)) -> Self {
        Self {
            send: scope.derive(root, label, &[send]),
            receive: scope.derive(root, label, &[receive]),
            tx: 0,
            rx: Replay::default(),
        }
    }

    fn seal_outer(&mut self, scope: Scope, wire: &mut [u8]) -> Option<()> {
        let sequence = self.tx.checked_add(1)?;
        scope.outer_header(sequence, wire)?;
        seal(OUTER_HEADER, &self.send, sequence, wire)?;
        self.tx = sequence;
        Some(())
    }

    fn open_outer(&mut self, sequence: u64, wire: &[u8], plain: &mut [u8]) -> Option<()> {
        if !self.rx.might_accept(sequence) {
            return None;
        }
        open(OUTER_HEADER, &self.receive, sequence, wire, plain)?;
        self.rx.commit(sequence);
        Some(())
    }
}

/// The owner is the exact current route, independent of the socket tuple.
struct Lifetime {
    owner: Weak<()>,
    last: u64,
    deadline: Option<u64>,
    attached: bool,
}

impl Lifetime {
    fn new(owner: Weak<()>, (now, deadline): (u64, u64)) -> Option<Self> {
        (owner.strong_count() != 0 && now < deadline).then_some(Self {
            owner,
            last: now,
            deadline: Some(deadline),
            attached: false,
        })
    }

    fn attach(&mut self, now: u64, outside: bool) -> Option<()> {
        if !self.attached {
            self.deadline = if outside {
                Some(now.checked_add(VOLUNTEER_LEASE_MS)?)
            } else {
                None
            };
            self.attached = true;
        }
        Some(())
    }

    fn live(&mut self, now: u64) -> bool {
        if self.owner.strong_count() == 0
            || now < self.last
            || self.deadline.is_some_and(|deadline| now >= deadline)
        {
            return false;
        }
        self.last = now;
        true
    }
}

fn valid_tuple(endpoint: SocketAddrV4) -> bool {
    let ip = endpoint.ip();
    endpoint.port() != 0 && !ip.is_unspecified() && !ip.is_multicast() && *ip != Ipv4Addr::BROADCAST
}

struct EndpointKeys {
    hop: Direction,
    inner: Direction,
}

/// One end of the tunneled ENet connection. The destination belongs to the
/// proved forwarding route constructed by the admission state machine.
pub(super) struct Endpoint {
    scope: Scope,
    /// This end's role, for its hop labels at a rebind (§12).
    #[cfg_attr(not(test), allow(dead_code))]
    role: EndpointRole,
    member: SocketAddrV4,
    life: Lifetime,
    /// The lane lapsed (owner gone, deadline passed, or the clock went back): it stays unusable
    /// whatever time is given next, as when a lapse wiped the keys. Only a rebind clears it.
    lapsed: bool,
    keys: Option<EndpointKeys>,
    renewal: Option<EndpointRenewal>,
    /// The lane not in use while the creator's word on the last move is missing (`rebind_unproven`): of the two, one
    /// is where the creator was heard last, the other where the seat's proof went.
    other: Option<Box<OtherLane>>,
    /// The lane in use is the one where the creator was heard last (always, while there is no other).
    heard_here: bool,
    /// Since when the lane in use is, or when it last delivered.
    turned: u64,
    word: Word,
}

/// What the product knows of the moves made without the creator's word. It sends its pending data again at a move it is
/// told of, and its transport may start its timeout clock again then: so it hears of the first move, and of the later
/// ones only once the creator is heard. Otherwise a seat whose creator is gone would never time out.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Word {
    /// The creator was heard on the lane in use, and the product knows the lane.
    Heard,
    /// Moved once since, told.
    Told,
    /// Moved again since, not told.
    Owed,
    /// Heard after moves the product was not told of: tell it now.
    Due,
}

struct OtherLane {
    scope: Scope,
    member: SocketAddrV4,
    life: Lifetime,
    lapsed: bool,
    hop: Direction,
    renewal: Option<EndpointRenewal>,
}

#[derive(Default)]
struct EndpointRenewal {
    attached_at: u64,
    opened: u64,
    pending: Option<RenewalFlight>,
}

struct RenewalFlight {
    wire: [u8; RENEW_WIRE],
    last_sent: u64,
    copies: u8,
}

impl Endpoint {
    /// Ruling 1407: the volunteer carrying this end, if a volunteer lane carries it.
    pub(super) fn volunteer_carrier(&self) -> Option<SocketAddrV4> {
        self.scope.readiness.map(|_| self.member)
    }

    pub(super) fn new(
        scope: Scope,
        role: EndpointRole,
        observed_member: SocketAddrV4,
        (hop_root, endpoint_root): (&[u8; 32], &[u8; 32]),
        clocks: (u64, u64),
        owner: Weak<()>,
    ) -> Option<Self> {
        if !valid_tuple(observed_member) || scope.term == 0 {
            return None;
        }
        let hop = Direction::hop(scope, hop_root, role.hop_label(), (0, 1));
        let inner = Direction::new(scope, endpoint_root, b"inner", (role as u8, role.other()));
        Some(Self {
            scope,
            role,
            member: observed_member,
            life: Lifetime::new(owner, clocks)?,
            lapsed: false,
            keys: Some(EndpointKeys { hop, inner }),
            renewal: scope.readiness.map(|_| EndpointRenewal::default()),
            other: None,
            heard_here: true,
            turned: clocks.0,
            word: Word::Heard,
        })
    }

    /// §12: switch this end to a new scope (new carrier or volunteer tuple), keeping the inner keys,
    /// replay window and inner sequence. `hop_root` is this end's hop root for the new scope, as for
    /// `new`: the guest's from `scope.guest_hop_key(&seat_path::resume_hop_root(..))`, the creator's
    /// the grant's random creator key. The old hop keys are wiped with their counters, so an
    /// old-scope datagram no longer opens. The lifetime is the new lane's (`clocks`, `owner`): it
    /// works when the old owner is already gone (the carrier left, the old lane was dropped), since
    /// the keys are the session's and only the hop and the life change.
    #[allow(dead_code)] // DESIGN-paths §4a: the member and volunteer resume rows call this next
    pub(super) fn rebind(
        &mut self, scope: Scope, hop_root: &[u8; 32], member: SocketAddrV4, clocks: (u64, u64), owner: Weak<()>,
    ) -> bool {
        if !valid_tuple(member) || scope.term == 0 {
            return false;
        }
        let Some(life) = Lifetime::new(owner, clocks) else { return false };
        let role = self.role;
        let Some(keys) = self.keys.as_mut() else { return false };
        keys.hop = Direction::hop(scope, hop_root, role.hop_label(), (0, 1));
        self.scope = scope;
        self.member = member;
        self.life = life;
        self.lapsed = false;
        self.renewal = scope.readiness.map(|_| EndpointRenewal::default());
        self.other = None;
        self.heard_here = true;
        self.turned = clocks.0;
        self.word = Word::Heard;
        true
    }

    /// A move without the creator's word, just made: whether the product is told of it.
    fn moved(&mut self) -> bool {
        let first = matches!(self.word, Word::Heard | Word::Due);
        self.word = if first { Word::Told } else { Word::Owed };
        first
    }

    /// Once, when the creator is heard after moves the product was not told of.
    pub(super) fn take_word(&mut self) -> bool {
        let due = self.word == Word::Due;
        if due {
            self.word = Word::Heard;
        }
        due
    }

    /// `rebind` for the seat's end when its proof has only gone out: a volunteer has no word of the creator to show,
    /// and may be gone or pass nothing on. The lane where the creator was heard last is kept with its hop keys and
    /// counters, so `turn` can go back to it. The inner keys, sequence and replay window are one for both lanes.
    /// None: not possible. Else whether the product is told of the move.
    pub(super) fn rebind_unproven(
        &mut self, scope: Scope, hop_root: &[u8; 32], member: SocketAddrV4, clocks: (u64, u64), owner: Weak<()>,
    ) -> Option<bool> {
        if !valid_tuple(member) || scope.term == 0 {
            return None;
        }
        let life = Lifetime::new(owner, clocks)?;
        let keys = self.keys.as_mut()?;
        let new = OtherLane {
            scope,
            member,
            life,
            lapsed: false,
            hop: Direction::hop(scope, hop_root, self.role.hop_label(), (0, 1)),
            renewal: scope.readiness.map(|_| EndpointRenewal::default()),
        };
        let left = Self::exchange(keys, (&mut self.scope, &mut self.member, &mut self.life, &mut self.lapsed, &mut self.renewal), new);
        if self.heard_here {
            self.other = Some(Box::new(left));
        }
        self.heard_here = false;
        self.turned = clocks.0;
        Some(self.moved())
    }

    #[allow(clippy::type_complexity)]
    fn exchange(
        keys: &mut EndpointKeys,
        (scope, member, life, lapsed, renewal): (
            &mut Scope, &mut SocketAddrV4, &mut Lifetime, &mut bool, &mut Option<EndpointRenewal>,
        ),
        new: OtherLane,
    ) -> OtherLane {
        use std::mem::replace;
        OtherLane {
            scope: replace(scope, new.scope),
            member: replace(member, new.member),
            life: replace(life, new.life),
            lapsed: replace(lapsed, new.lapsed),
            hop: replace(&mut keys.hop, new.hop),
            renewal: replace(renewal, new.renewal),
        }
    }

    /// While the seat still hears nothing: the other lane's turn, once this one had its time. The creator keeps one
    /// lane for a seat, so whichever it is on delivers in its turn. None: nothing to turn to, or not yet. Else whether the
    /// product is told of the move.
    pub(super) fn turn(&mut self, now: u64) -> Option<bool> {
        if now.saturating_sub(self.turned) < TURN_MS {
            return None;
        }
        let mut other = self.other.take()?;
        let keys = self.keys.as_mut()?;
        if other.lapsed || !other.life.live(now) {
            self.heard_here = true;
            return None;
        }
        let left = Self::exchange(keys, (&mut self.scope, &mut self.member, &mut self.life, &mut self.lapsed, &mut self.renewal), *other);
        self.other = Some(Box::new(left));
        self.heard_here = !self.heard_here;
        self.turned = now;
        Some(self.moved())
    }

    /// The creator's data opened on the lane in use. On the new lane that is its word: the old one goes. On the old
    /// one a late datagram proves nothing about where the creator is now, so the new one stays for its turn.
    fn heard(&mut self, now: u64) {
        self.turned = now;
        self.word = if matches!(self.word, Word::Owed | Word::Due) { Word::Due } else { Word::Heard };
        if !self.heard_here {
            self.other = None;
            self.heard_here = true;
        }
    }

    pub(super) fn live(&mut self, now: u64) -> bool {
        self.keys_at(now).is_some()
    }

    pub(super) fn attached(&mut self, now: u64) -> bool {
        if self.keys_at(now).is_none() {
            return false;
        }
        if !self.life.attached {
            if let Some(renewal) = &mut self.renewal {
                renewal.attached_at = now;
                renewal.opened = now;
            }
        }
        self.life
            .attach(now, self.scope.readiness.is_some())
            .is_some()
    }

    /// Wipe the keys at once. Since a lapse keeps them for a rebind, product code ends an
    /// endpoint by dropping it (which wipes the same keys); only tests call this.
    #[cfg(test)]
    pub(super) fn revoke(&mut self) {
        self.keys = None;
        self.renewal = None;
    }

    pub(super) fn volunteer_deadline(&mut self, now: u64) -> Option<u64> {
        if self.renewal.is_none() || !self.life.attached { return None; }
        self.keys_at(now)?;
        self.life.deadline
    }

    fn keys_at(&mut self, now: u64) -> Option<&mut EndpointKeys> {
        // §12: a lapsed lane makes the path unusable but keeps the session's keys (wiped on drop or
        // by `revoke`), so a held seat can still move to another lane by `rebind`.
        // The lapse is final for this lane: a later call with an earlier time must not bring it back.
        if self.lapsed || !self.life.live(now) {
            self.lapsed = true;
            return None;
        }
        self.keys.as_mut()
    }

    /// Service retries each worker tick. Only the existing mapping opportunity
    /// can open a fresh exchange, and ACKs stop the cached flight immediately.
    pub(super) fn seal_renewal(
        &mut self,
        now: u64,
        opportunity: bool,
        output: &mut [u8],
    ) -> Option<(SocketAddrV4, usize)> {
        self.keys_at(now)?;
        if !self.life.attached {
            return None;
        }
        let output = output.get_mut(..RENEW_WIRE)?;
        let renewal = self.renewal.as_mut()?;
        if now.saturating_sub(renewal.opened) >= LEASE_OPPORTUNITY_MS {
            if !opportunity {
                return None;
            }
            let round = now.checked_sub(renewal.attached_at)?;
            self.keys
                .as_mut()?
                .hop
                .seal_renewal(self.scope, RENEW_PROOF, round, output)?;
            renewal.opened = now;
            renewal.pending = Some(RenewalFlight {
                wire: (&*output).try_into().ok()?,
                last_sent: now,
                copies: 1,
            });
        } else {
            let flight = renewal.pending.as_mut()?;
            if flight.copies >= RENEW_COPIES
                || now.saturating_sub(flight.last_sent) < RENEW_TIMEOUT_MS
            {
                return None;
            }
            output.copy_from_slice(&flight.wire);
            flight.last_sent = now;
            flight.copies += 1;
        }
        Some((self.member, RENEW_WIRE))
    }

    /// Consumes a relay ACK without delivering anything to ENet. The endpoint
    /// never extends later than its own first proof send plus one lease.
    pub(super) fn open_renewal_ack(&mut self, now: u64, source: SocketAddrV4, wire: &[u8]) -> bool {
        self.accept_renewal_ack(now, source, wire).is_some()
    }

    fn accept_renewal_ack(&mut self, now: u64, source: SocketAddrV4, wire: &[u8]) -> Option<()> {
        self.keys_at(now)?;
        if !self.life.attached || source != self.member {
            return None;
        }
        let renewal = self.renewal.as_mut()?;
        renewal.pending.as_ref()?;
        if now.saturating_sub(renewal.opened) >= LEASE_OPPORTUNITY_MS {
            return None;
        }
        let round = self
            .keys
            .as_mut()?
            .hop
            .open_renewal(self.scope, RENEW_ACK, wire)?;
        if round != renewal.opened.checked_sub(renewal.attached_at)? {
            return None;
        }
        self.life.deadline = Some(renewal.opened.checked_add(VOLUNTEER_LEASE_MS)?);
        renewal.pending = None;
        Some(())
    }

    pub(super) fn seal(
        &mut self,
        now: u64,
        datagram: &[u8],
        output: &mut [u8],
    ) -> Option<(SocketAddrV4, usize)> {
        let scope = self.scope;
        let member = self.member;
        let keys = self.keys_at(now)?;
        if !(1..=DATAGRAM_MAX).contains(&datagram.len()) {
            return None;
        }
        let inner_len = INNER_HEADER + datagram.len() + TAG;
        let len = OUTER_HEADER + inner_len + TAG;
        let wire = output.get_mut(..len)?;
        let inner = &mut wire[OUTER_HEADER..OUTER_HEADER + inner_len];
        let sequence = keys.inner.tx.checked_add(1)?;
        scope.inner_header(sequence, inner);
        inner[INNER_HEADER..INNER_HEADER + datagram.len()].copy_from_slice(datagram);
        seal(INNER_HEADER, &keys.inner.send, sequence, inner)?;
        keys.inner.tx = sequence;
        keys.hop.seal_outer(scope, wire)?;
        Some((member, len))
    }

    pub(super) fn open(
        &mut self,
        now: u64,
        source: SocketAddrV4,
        wire: &[u8],
        scratch: &mut [u8],
        output: &mut [u8],
    ) -> Option<usize> {
        let scope = self.scope;
        let member = self.member;
        let keys = self.keys_at(now)?;
        if source != member {
            return None;
        }
        let outer_sequence = scope.outer_sequence(wire, INNER_MIN..=INNER_MAX)?;
        let inner_len = wire.len() - OUTER_HEADER - TAG;
        let len = inner_len - INNER_HEADER - TAG;
        let plain = output.get_mut(..len)?;
        let inner = scratch.get_mut(..inner_len)?;
        keys.hop.open_outer(outer_sequence, wire, inner)?;
        let sequence = scope.inner_sequence(inner)?;
        if !keys.inner.rx.might_accept(sequence) {
            return None;
        }
        open(INNER_HEADER, &keys.inner.receive, sequence, inner, plain)?;
        keys.inner.rx.commit(sequence);
        self.heard(now);
        Some(len)
    }
}

/// A carrier holds only two hop roots and the tuples established by the
/// return paths. It creates no budget and retains no datagrams of its own.
pub(super) struct Carrier {
    scope: Scope,
    endpoints: [SocketAddrV4; 2],
    life: Lifetime,
    hops: Option<[Direction; 2]>,
    renewal: Option<CarrierRenewal>,
    used: Bytes,
    wanted: Bytes,
}

#[derive(Default)]
struct CarrierRenewal {
    attached_at: u64,
    attach_slack: u64,
    proofs: [Option<LeaseProof>; 2],
    forwarded: bool,
}

struct LeaseProof {
    round: u64,
    deadline: u64,
    wire: [u8; RENEW_WIRE],
    copies: u8,
    replies: u8,
    /// The pair completed for this proof. Each reply seals its ACK afresh on
    /// the hop: a cached sealed copy would fall behind the far end's replay
    /// window once the route carries traffic between the two.
    acked: bool,
}

impl LeaseProof {
    fn fresh(&self, now: u64) -> bool {
        now < self.deadline
    }
}

impl Carrier {
    pub(super) fn new(
        scope: Scope,
        endpoints: [SocketAddrV4; 2],
        roots: [&[u8; 32]; 2],
        clocks: (u64, u64),
        owner: Weak<()>,
    ) -> Option<Self> {
        if endpoints[0] == endpoints[1]
            || !endpoints.into_iter().all(valid_tuple)
            || (scope.readiness.is_some() && scope.term != 0)
        {
            return None;
        }
        Some(Self {
            scope,
            endpoints,
            life: Lifetime::new(owner, clocks)?,
            hops: Some(
                [EndpointRole::Guest, EndpointRole::Creator].map(|role| {
                    Direction::hop(scope, roots[role as usize], role.hop_label(), (1, 0))
                }),
            ),
            renewal: scope.readiness.map(|_| CarrierRenewal::default()),
            used: Bytes::default(),
            wanted: Bytes::default(),
        })
    }

    /// This tunnel's own stream bytes in the current window, both directions: forwarded, asked for.
    pub(super) fn stream_demand(&self, now: u64) -> (usize, usize) {
        (self.used.held(now), self.wanted.held(now))
    }

    pub(super) fn attached(&mut self, now: u64) -> bool {
        if self.hops_at(now).is_none() {
            return false;
        }
        if !self.life.attached {
            if let (Some(renewal), Some(attach_deadline)) = (&mut self.renewal, self.life.deadline)
            {
                renewal.attached_at = now;
                renewal.attach_slack = attach_deadline - now;
            }
        }
        self.life
            .attach(now, self.scope.readiness.is_some())
            .is_some()
    }

    pub(super) fn volunteer_deadline(&mut self, now: u64) -> Option<u64> {
        if self.scope.readiness.is_none() || !self.life.attached {
            return None;
        }
        self.hops_at(now)?;
        self.life.deadline
    }

    pub(super) fn revoke(&mut self) {
        self.hops = None;
        self.renewal = None;
    }

    fn hops_at(&mut self, now: u64) -> Option<&mut [Direction; 2]> {
        if !self.life.live(now) {
            self.revoke();
        }
        self.hops.as_mut()
    }

    /// A fresh proof is replay-checked under its bound hop key. Identical
    /// copies within the same exchange can request the same cached ACK.
    pub(super) fn renew(
        &mut self,
        now: u64,
        (source, input): (SocketAddrV4, &[u8]),
        output: &mut [u8],
        windows: &mut [Bytes; 2],
        mut submit: impl FnMut(SocketAddrV4, &[u8]) -> bool,
    ) -> Option<usize> {
        self.hops_at(now)?;
        if !self.life.attached || input.len() != RENEW_WIRE {
            return None;
        }
        let wire = output.get_mut(..RENEW_WIRE)?;
        let renewal = self.renewal.as_mut()?;
        let side = self.endpoints.iter().position(|&known| known == source)?;
        let hops = self.hops.as_mut()?;
        let slot = &mut renewal.proofs[side];
        if let Some(proof) = slot.as_mut().filter(|proof| proof.wire.as_slice() == input) {
            if !proof.fresh(now) || proof.copies >= RENEW_COPIES {
                return None;
            }
            proof.copies += 1;
        } else {
            // R38: one exchange per opportunity, measured on the end's own
            // authenticated round, not on when its copy reached this carrier:
            // a first copy lost (or delayed) once must not move every later
            // exchange's acceptance past the end's next opportunity.
            let round = hops[side].open_renewal(self.scope, RENEW_PROOF, input)?;
            if slot.as_ref().is_some_and(|proof| round < proof.round.saturating_add(LEASE_OPPORTUNITY_MS))
                || round > now.saturating_sub(renewal.attached_at).saturating_add(renewal.attach_slack)
            {
                return None; // not this end's next opportunity, or a round its own attach cannot have reached yet
            }
            // A proof lost before its first receipt can still arrive late.
            // Compare its authenticated offset with our own elapsed time,
            // allowing only the original attach slack and retry horizon.
            let deadline = renewal
                .attached_at
                .checked_add(round)?
                .checked_add(renewal.attach_slack)?
                .checked_add(PROOF_CACHE_MS)?
                .min(now.checked_add(PROOF_CACHE_MS)?);
            if now >= deadline {
                return None;
            }
            *slot = Some(LeaseProof {
                round,
                deadline,
                wire: input.try_into().ok()?,
                copies: 1,
                replies: 0,
                acked: false,
            });
        }

        let completed = renewal.forwarded
            && renewal.proofs.iter().all(|proof| {
                proof
                    .as_ref()
                    .is_some_and(|proof| !proof.acked && proof.fresh(now))
            });
        if completed {
            let deadline = now.checked_add(VOLUNTEER_LEASE_MS)?;
            for proof in &mut renewal.proofs {
                proof.as_mut()?.acked = true;
            }
            self.life.deadline = Some(deadline);
            renewal.forwarded = false;
        }

        let mut accepted = 0;
        for (peer, proof) in renewal.proofs.iter_mut().enumerate() {
            if !completed && peer != side {
                continue;
            }
            let Some(proof) = proof
                .as_mut()
                .filter(|proof| proof.acked && proof.fresh(now) && proof.replies < proof.copies)
            else {
                continue;
            };
            // The successful second proof can complete two requests. Each
            // reply spends one received copy and its exact egress direction.
            let Some(budget) = Bytes::spend_shared(windows, peer ^ 1, now, stream_wire_cost(RENEW_BODY)) else {
                continue;
            };
            if hops[peer].seal_renewal(self.scope, RENEW_ACK, proof.round, wire).is_none() {
                continue;
            }
            if submit(self.endpoints[peer], wire) {
                windows[peer ^ 1] = budget;
                proof.replies += 1;
                accepted += 1;
            }
        }
        Some(accepted)
    }

    pub(super) fn forward(
        &mut self,
        now: u64,
        input: (SocketAddrV4, &[u8]),
        output: &mut [u8],
        windows: &mut [Bytes; 2],
        submit: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> Option<usize> {
        self.forward_with(now, input, output, (windows, None, 0), submit)
    }

    /// `queued`: the member's queued allowance and the bytes its frames
    /// already waiting will spend. A datagram that finds its direction's
    /// stream window full may spend only what is left of that allowance
    /// beyond them, so queued frames keep their bytes and their order.
    /// `reserved`: what the stream window must leave for the helper's other essential paths.
    pub(super) fn forward_with(
        &mut self,
        now: u64,
        (source, input): (SocketAddrV4, &[u8]),
        output: &mut [u8],
        (windows, queued, reserved): (&mut [Bytes; 2], Option<(&mut Bytes, usize)>, usize),
        submit: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> Option<usize> {
        let scope = self.scope;
        let endpoints = self.endpoints;
        let hops = self.hops_at(now)?;
        let side = endpoints.iter().position(|&known| known == source)?;
        let peer = side ^ 1;
        let sequence = scope.outer_sequence(input, INNER_MIN..=INNER_MAX)?;
        let wire = output.get_mut(..input.len())?;
        let size = wire.len() - OUTER_HEADER - TAG;
        let inner = &mut wire[OUTER_HEADER..OUTER_HEADER + size];
        hops[side].open_outer(sequence, input, inner)?;
        scope.inner_sequence(inner)?;
        // One forwarding opportunity for each authenticated incoming frame,
        // even if the shared allowance or transport declines the send.
        let cost = stream_wire_cost(size);
        let shared = Bytes::spend_shared_beside(windows, side, now, cost, reserved);
        let in_window = shared.is_some();
        let spill = if in_window {
            None
        } else {
            queued.as_ref().and_then(|(bytes, waiting)| {
                (**bytes).clone().spend(now, cost + *waiting, u32::from(FORWARD_LIMIT)).then(|| {
                    let mut spent = (**bytes).clone();
                    spent.spend(now, cost, u32::from(FORWARD_LIMIT));
                    spent
                })
            })
        };
        if !in_window && spill.is_none() {
            inner.zeroize();
            self.wanted.spend(now, cost, u32::MAX);
            return None;
        }
        hops[peer].seal_outer(scope, wire)?;
        // What this essential path asked of the shared window (relay.rs stream_reserve).
        self.wanted.spend(now, cost, u32::MAX);
        if !submit(endpoints[peer], wire) {
            return None;
        }
        match (shared, spill, queued) {
            (Some(budget), _, _) => {
                windows[side] = budget;
                self.used.spend(now, cost, u32::MAX);
            }
            (None, Some(spent), Some((bytes, _))) => *bytes = spent,
            _ => {}
        }
        if let Some(renewal) = &mut self.renewal {
            renewal.forwarded |= self.life.attached;
        }
        Some(wire.len())
    }
}

#[cfg(test)]
mod rebind_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use super::super::relay::STREAM_FORWARD_LIMIT;
    use std::sync::Arc;

    const GUEST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1001);
    const MEMBER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1002);
    const CREATOR: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1003);
    const OTHER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1004);
    const BEGIN: u64 = 10;
    const DEADLINE: u64 = 5_010;

    fn route(id: u8) -> (Arc<()>, Endpoint, Carrier, Endpoint) {
        let life = Arc::new(());
        let owner = Arc::downgrade(&life);
        let scope = Scope::new([1; 16], 2, 3, [id; 16], [4; 8]).unwrap();
        let guest_hop = scope.guest_hop_key(&[5; 32]);
        let creator_hop = [6; 32];
        let inner = scope.end_to_end_key(&[5; 32]);
        let times = (BEGIN, DEADLINE);
        let guest = Endpoint::new(
            scope,
            EndpointRole::Guest,
            MEMBER,
            (&guest_hop, &inner),
            times,
            owner.clone(),
        )
        .unwrap();
        let creator = Endpoint::new(
            scope,
            EndpointRole::Creator,
            MEMBER,
            (&creator_hop, &inner),
            times,
            owner.clone(),
        )
        .unwrap();
        let carrier = Carrier::new(
            scope,
            [GUEST, CREATOR],
            [&guest_hop, &creator_hop],
            times,
            owner,
        )
        .unwrap();
        (life, guest, carrier, creator)
    }

    #[test]
    fn maximum_datagram_survives_both_hops_in_each_direction() {
        let (_life, mut guest, mut carrier, mut creator) = route(7);
        let mut windows = [Bytes::default(), Bytes::default()];
        let mut input = [0; WIRE_MAX];
        let mut forwarded = [0; WIRE_MAX];
        let mut scratch = [0; INNER_MAX];
        let mut received = [0; DATAGRAM_MAX];

        for role in [EndpointRole::Guest, EndpointRole::Creator] {
            let (sender, receiver, from, to, payload) = match role {
                EndpointRole::Guest => (
                    &mut guest,
                    &mut creator,
                    GUEST,
                    CREATOR,
                    [0xc7; DATAGRAM_MAX],
                ),
                EndpointRole::Creator => (
                    &mut creator,
                    &mut guest,
                    CREATOR,
                    GUEST,
                    [0x8b; DATAGRAM_MAX],
                ),
            };
            assert_eq!(
                sender.seal(BEGIN, &payload, &mut input),
                Some((MEMBER, 1_144))
            );
            assert_eq!(
                carrier.forward(
                    BEGIN,
                    (OTHER, &input),
                    &mut forwarded,
                    &mut windows,
                    |_, _| panic!("unknown source forwarded")
                ),
                None
            );
            assert_eq!(
                carrier.forward(
                    BEGIN,
                    (from, &input),
                    &mut forwarded,
                    &mut windows,
                    |target, frame| {
                        assert_eq!(target, to);
                        assert_eq!(frame.len(), 1_144);
                        true
                    }
                ),
                Some(1_144)
            );
            assert_eq!(
                receiver.open(BEGIN, OTHER, &forwarded, &mut scratch, &mut received),
                None
            );
            assert_eq!(
                receiver.open(BEGIN, MEMBER, &forwarded, &mut scratch, &mut received),
                Some(DATAGRAM_MAX)
            );
            assert_eq!(received, payload);
        }
        assert_eq!(guest.seal(BEGIN, &[0; DATAGRAM_MAX + 1], &mut input), None);
        assert_eq!(
            carrier.forward(
                BEGIN,
                (GUEST, &[0; WIRE_MAX + 1]),
                &mut forwarded,
                &mut windows,
                |_, _| panic!("oversize forwarded")
            ),
            None
        );
    }

    #[test]
    fn new_hop_seal_cannot_replay_or_edit_the_endpoint_datagram() {
        let (_life, mut guest, mut carrier, mut creator) = route(7);
        let mut windows = [Bytes::default(), Bytes::default()];
        let mut input = [0; WIRE_MAX];
        let mut forwarded = [0; WIRE_MAX];
        let mut scratch = [0; INNER_MAX];
        let mut received = [0; DATAGRAM_MAX];

        let (_, n) = guest
            .seal(BEGIN, b"opaque to the member", &mut input)
            .unwrap();
        let mut bad = input;
        bad[n - 1] ^= 1;
        assert!(carrier
            .forward(
                BEGIN,
                (GUEST, &bad[..n]),
                &mut forwarded,
                &mut windows,
                |_, _| panic!("invalid hop tag forwarded")
            )
            .is_none());
        assert_eq!(
            carrier.forward(
                BEGIN,
                (GUEST, &input[..n]),
                &mut forwarded,
                &mut windows,
                |_, _| true
            ),
            Some(n)
        );
        assert!(carrier
            .forward(
                BEGIN,
                (GUEST, &input[..n]),
                &mut forwarded,
                &mut windows,
                |_, _| panic!("replayed incoming hop forwarded")
            )
            .is_none());
        assert_eq!(
            creator.open(BEGIN, MEMBER, &forwarded[..n], &mut scratch, &mut received),
            Some(20)
        );
        assert_eq!(&received[..20], b"opaque to the member");
        assert!(creator
            .open(BEGIN, MEMBER, &forwarded[..n], &mut scratch, &mut received)
            .is_none());

        let inner_end = n - TAG;
        let mut recarried = [0; WIRE_MAX];
        let carrier_keys = carrier.hops.as_mut().unwrap();
        // The carrier can read the opaque inner packet with its input key
        // and can reseal it under a genuinely fresh destination sequence.
        open(
            OUTER_HEADER,
            &carrier_keys[0].receive,
            1,
            &input[..n],
            &mut recarried[OUTER_HEADER..inner_end],
        )
        .unwrap();
        carrier_keys[1]
            .seal_outer(carrier.scope, &mut recarried[..n])
            .unwrap();
        assert!(creator
            .open(BEGIN, MEMBER, &recarried[..n], &mut scratch, &mut received)
            .is_none());

        open(
            OUTER_HEADER,
            &carrier_keys[0].receive,
            1,
            &input[..n],
            &mut recarried[OUTER_HEADER..inner_end],
        )
        .unwrap();
        // New inner sequence, unrelated ciphertext, authentic outer hop.
        recarried[OUTER_HEADER + 24..OUTER_HEADER + 32].copy_from_slice(&2_u64.to_be_bytes());
        carrier_keys[1]
            .seal_outer(carrier.scope, &mut recarried[..n])
            .unwrap();
        assert!(creator
            .open(BEGIN, MEMBER, &recarried[..n], &mut scratch, &mut received)
            .is_none());
    }

    #[test]
    fn forwarding_uses_the_existing_direction_window_and_commits_only_on_submit() {
        let (_life, mut guest, mut carrier, _) = route(7);
        let mut windows = [Bytes::default(), Bytes::default()];
        let mut input = [0; WIRE_MAX];
        let mut forwarded = [0; WIRE_MAX];
        let payload = [1; DATAGRAM_MAX];
        let cost = WIRE_MAX + 28;
        assert!(windows[0].spend(
            BEGIN,
            STREAM_FORWARD_LIMIT as usize - cost,
            STREAM_FORWARD_LIMIT
        ));

        guest.seal(BEGIN, &payload, &mut input).unwrap();
        assert_eq!(
            carrier.forward(
                BEGIN,
                (GUEST, &input),
                &mut forwarded,
                &mut windows,
                |_, _| false
            ),
            None
        );
        assert_eq!(
            carrier.forward(
                BEGIN,
                (GUEST, &input),
                &mut forwarded,
                &mut windows,
                |_, _| panic!("declined packet was replayed")
            ),
            None
        );

        guest.seal(BEGIN, &payload, &mut input).unwrap();
        assert_eq!(
            carrier.forward(
                BEGIN,
                (GUEST, &input),
                &mut forwarded,
                &mut windows,
                |_, _| true
            ),
            Some(WIRE_MAX)
        );

        let (_second_life, mut other_guest, mut replacement, mut creator) = route(8);
        other_guest.seal(BEGIN, &payload, &mut input).unwrap();
        assert_eq!(
            replacement.forward(
                BEGIN,
                (GUEST, &input),
                &mut forwarded,
                &mut windows,
                |_, _| panic!("replacement reset the shared window")
            ),
            None
        );
        // Ruling 1346: one allowance for the helper, both directions together.
        creator.seal(BEGIN, &payload, &mut input).unwrap();
        assert_eq!(
            replacement.forward(
                BEGIN,
                (CREATOR, &input),
                &mut forwarded,
                &mut windows,
                |_, _| panic!("the other direction shares the full allowance")
            ),
            None
        );
        creator.seal(BEGIN + 17 * 63, &payload, &mut input).unwrap();
        assert_eq!(
            replacement.forward(
                BEGIN + 17 * 63,
                (CREATOR, &input),
                &mut forwarded,
                &mut windows,
                |_, _| true
            ),
            Some(WIRE_MAX)
        );
    }

    #[test]
    fn expired_revoked_and_removed_routes_cannot_send_again() {
        let (life, mut guest, mut carrier, mut creator) = route(7);
        let mut windows = [Bytes::default(), Bytes::default()];
        let mut input = [0; WIRE_MAX];
        let mut forwarded = [0; WIRE_MAX];

        assert!(creator.attached(DEADLINE - 1));
        assert!(carrier.attached(DEADLINE - 1));
        let (_, n) = creator.seal(DEADLINE, b"attached", &mut input).unwrap();
        assert_eq!(guest.seal(DEADLINE, b"expired", &mut input), None);
        assert!(!guest.attached(DEADLINE - 1));
        assert_eq!(guest.seal(BEGIN, b"expired", &mut input), None);
        drop(life);
        assert_eq!(
            carrier.forward(
                DEADLINE,
                (CREATOR, &input[..n]),
                &mut forwarded,
                &mut windows,
                |_, _| panic!("removed member still forwards")
            ),
            None
        );
        assert_eq!(creator.seal(DEADLINE, b"removed", &mut input), None);

        let (_life, mut guest, mut carrier, _) = route(8);
        let (_, n) = guest.seal(BEGIN, b"in flight", &mut input).unwrap();
        guest.revoke();
        carrier.revoke();
        assert_eq!(guest.seal(BEGIN, b"revoked", &mut input), None);
        assert_eq!(
            carrier.forward(
                BEGIN,
                (GUEST, &input[..n]),
                &mut forwarded,
                &mut windows,
                |_, _| panic!("revoked route forwarded")
            ),
            None
        );
    }

    #[test]
    fn scope_and_clock_changes_cannot_restore_a_tunnel() {
        let (_life, mut guest, _, _) = route(7);
        let (_second_life, _, mut other_carrier, _) = route(8);
        let mut windows = [Bytes::default(), Bytes::default()];
        let mut input = [0; WIRE_MAX];
        let mut forwarded = [0; WIRE_MAX];
        let (_, n) = guest.seal(BEGIN + 1, b"old route", &mut input).unwrap();
        let mut rewritten_scope = input;
        rewritten_scope[8..24].copy_from_slice(&[8; 16]);
        assert_eq!(
            other_carrier.forward(
                BEGIN + 1,
                (GUEST, &rewritten_scope[..n]),
                &mut forwarded,
                &mut windows,
                |_, _| panic!("cross-route packet")
            ),
            None
        );
        assert_eq!(guest.seal(BEGIN, b"clock moved", &mut input), None);
        assert_eq!(guest.seal(BEGIN + 1, b"old route", &mut input), None);
    }

    fn outside(readiness: [u8; 20], creator_term: u64) -> (Arc<()>, Endpoint, Carrier, Endpoint) {
        let life = Arc::new(());
        let owner = Arc::downgrade(&life);
        let route = [7; 16];
        let guest_scope = Scope::for_volunteer([1; 16], 2, 3, route, [4; 8], readiness).unwrap();
        let creator_scope =
            Scope::for_volunteer([1; 16], creator_term, 3, route, [4; 8], readiness).unwrap();
        let hop = guest_scope.guest_hop_key(&[5; 32]);
        let endpoint = guest_scope.end_to_end_key(&[5; 32]);
        let creator_root = creator_scope.end_to_end_key(&[5; 32]);
        let times = (BEGIN, DEADLINE);
        let guest = Endpoint::new(
            guest_scope,
            EndpointRole::Guest,
            MEMBER,
            (&hop, &endpoint),
            times,
            owner.clone(),
        )
        .unwrap();
        let creator = Endpoint::new(
            creator_scope,
            EndpointRole::Creator,
            MEMBER,
            (&[6; 32], &creator_root),
            times,
            owner.clone(),
        )
        .unwrap();
        let carrier = Carrier::new(
            Scope::volunteer_forwarding(3, route, readiness).unwrap(),
            [GUEST, CREATOR],
            [&hop, &[6; 32]],
            times,
            owner,
        )
        .unwrap();
        (life, guest, carrier, creator)
    }

    #[test]
    fn outside_tunnel_hides_room_term_and_binds_both_layers() {
        for (term, expected) in [(2, Some(6)), (4, None)] {
            let (_life, mut guest, mut carrier, mut creator) = outside([8; 20], term);
            let mut input = [0; WIRE_MAX];
            let mut forwarded = [0; WIRE_MAX];
            let mut scratch = [0; INNER_MAX];
            let mut data = [0; DATAGRAM_MAX];
            let mut windows = [Bytes::default(), Bytes::default()];
            let (_, n) = guest.seal(BEGIN, b"opaque", &mut input).unwrap();
            let keys = carrier.hops.as_ref().unwrap();
            let inner = &mut scratch[..n - OUTER_HEADER - TAG];
            open(OUTER_HEADER, &keys[0].receive, 1, &input[..n], inner).unwrap();
            assert_eq!(&inner[32..40], &3_u64.to_be_bytes());
            let (_other_life, _, mut other_carrier, _) = outside([9; 20], term);
            for wrong in [&mut other_carrier, &mut route(7).2] {
                assert_eq!(
                    wrong.forward(
                        BEGIN,
                        (GUEST, &input[..n]),
                        &mut forwarded,
                        &mut windows,
                        |_, _| panic!("crossed tunnel scopes")
                    ),
                    None
                );
            }
            assert_eq!(
                carrier.forward(
                    BEGIN,
                    (GUEST, &input[..n]),
                    &mut forwarded,
                    &mut windows,
                    |_, _| true
                ),
                Some(n)
            );
            assert_eq!(
                creator.open(BEGIN, MEMBER, &forwarded[..n], &mut scratch, &mut data),
                expected
            );
            assert_eq!(
                creator.open(BEGIN, MEMBER, &forwarded[..n], &mut scratch, &mut data),
                None
            );
            assert_eq!(
                carrier.forward(
                    BEGIN,
                    (GUEST, &input[..n]),
                    &mut forwarded,
                    &mut windows,
                    |_, _| panic!("replay forwarded")
                ),
                None
            );
        }
    }

    #[test]
    fn outside_tunnel_attach_does_not_renew_and_cannot_restore_expired_route() {
        let (_life, mut guest, mut carrier, mut creator) = outside([8; 20], 2);
        assert!(guest.attached(BEGIN));
        assert_eq!(carrier.volunteer_deadline(BEGIN), None);
        assert!(carrier.attached(BEGIN));
        assert!(creator.attached(BEGIN));
        let expiry = BEGIN + 60_000;
        assert_eq!(carrier.volunteer_deadline(BEGIN), Some(expiry));
        assert!(guest.attached(expiry - 1));
        assert!(carrier.attached(expiry - 1));
        assert!(!guest.live(expiry));
        assert_eq!(carrier.volunteer_deadline(expiry), None);
        assert!(!carrier.attached(expiry));
        assert!(!guest.attached(expiry - 1));
        assert!(!carrier.attached(expiry - 1));
        creator.revoke();
        assert!(!creator.attached(BEGIN));
    }

    #[test]
    fn outside_renewal_requires_both_hops_and_real_forwarding() {
        let (_life, mut guest, mut carrier, mut creator) = outside([8; 20], 2);
        let (mut input, mut output) = ([0; WIRE_MAX], [0; WIRE_MAX]);
        let mut windows = [Bytes::default(), Bytes::default()];
        assert!(guest.attached(BEGIN));
        assert!(creator.attached(BEGIN));
        assert!(carrier.attached(BEGIN));
        let now = BEGIN + 30_000;
        let (_, n) = guest.seal(now, b"declined", &mut input).unwrap();
        assert_eq!(
            carrier.forward(
                now,
                (GUEST, &input[..n]),
                &mut output,
                &mut windows,
                |_, _| false
            ),
            None
        );
        for (endpoint, source) in [(&mut guest, GUEST), (&mut creator, CREATOR)] {
            let (_, n) = endpoint.seal_renewal(now, true, &mut input).unwrap();
            assert_eq!(
                carrier.renew(
                    now,
                    (source, &input[..n]),
                    &mut output,
                    &mut windows,
                    |_, _| panic!("renewed without forwarding")
                ),
                Some(0)
            );
        }

        let (_, n) = guest.seal(now, b"forwarded", &mut input).unwrap();
        assert!(carrier
            .forward(
                now,
                (GUEST, &input[..n]),
                &mut output,
                &mut windows,
                |_, _| true
            )
            .is_some());
        let now = now + RENEW_TIMEOUT_MS;
        let (_, n) = guest.seal_renewal(now, false, &mut input).unwrap();
        assert_eq!(
            carrier.renew(
                now,
                (CREATOR, &input[..n]),
                &mut output,
                &mut windows,
                |_, _| panic!("mixed hop")
            ),
            None
        );
        let mut ack = Vec::new();
        assert_eq!(
            carrier.renew(
                now,
                (GUEST, &input[..n]),
                &mut output,
                &mut windows,
                |to, wire| {
                    ack.push((to, wire.to_vec()));
                    true
                }
            ),
            Some(2)
        );
        assert_eq!(
            carrier.renew(
                now,
                (GUEST, &input[..n]),
                &mut output,
                &mut windows,
                |to, wire| {
                    assert_eq!(to, GUEST);
                    // The same ACK, sealed afresh on the hop: never the earlier bytes again.
                    assert_eq!(wire.len(), ack[0].1.len());
                    assert_ne!(wire, ack[0].1.as_slice());
                    true
                }
            ),
            Some(1)
        );
        assert_eq!(
            carrier.renew(
                now,
                (GUEST, &input[..n]),
                &mut output,
                &mut windows,
                |_, _| panic!("renewal replay acknowledged")
            ),
            None
        );
        assert_eq!(ack[0].0, GUEST);
        assert_eq!(ack[1].0, CREATOR);
        assert!(!guest.open_renewal_ack(now, MEMBER, &ack[1].1));
        assert!(!guest.open_renewal_ack(now, OTHER, &ack[0].1));
        assert!(guest.open_renewal_ack(now, MEMBER, &ack[0].1));
        assert!(!guest.open_renewal_ack(now, MEMBER, &ack[0].1));
        let expiry = BEGIN + 60_000;
        assert!(!creator.open_renewal_ack(expiry, MEMBER, &ack[1].1));
        assert!(guest.live(expiry));
        assert!(carrier.attached(expiry));

        let (_, n) = guest.seal_renewal(expiry, true, &mut input).unwrap();
        assert_eq!(
            carrier.renew(
                expiry,
                (GUEST, &input[..n]),
                &mut output,
                &mut windows,
                |_, _| panic!("renewed again without new forwarding")
            ),
            Some(0)
        );
        carrier.revoke();
        guest.revoke();
        assert!(guest.seal_renewal(expiry, true, &mut input).is_none());
        assert_eq!(
            carrier.renew(
                expiry,
                (GUEST, &input[..n]),
                &mut output,
                &mut windows,
                |_, _| panic!("revoked route acknowledged")
            ),
            None
        );
    }

    fn lease_probe(
        endpoint: &mut Endpoint,
        now: u64,
        opportunity: bool,
        output: &mut [u8],
    ) -> Option<(SocketAddrV4, usize)> {
        endpoint.seal_renewal(now, opportunity, output)
    }

    #[test]
    fn route_lease_survives_lost_first_ack_and_one_entire_opportunity() {
        let (_life, mut guest, mut carrier, mut creator) = outside([8; 20], 2);
        let mut windows = [Bytes::default(), Bytes::default()];
        let mut output = [0; WIRE_MAX];
        let mut proofs = [[0; 73]; 2];
        let mut stale = [0; 73];
        let mut acknowledgements = [[0; 73]; 2];
        let mut replayed = [[0; 73]; 2];
        let mut input = [0; WIRE_MAX];
        assert!(guest.attached(BEGIN));
        assert!(creator.attached(BEGIN));
        assert!(carrier.attached(BEGIN));

        for index in 1..=10 {
            let now = BEGIN + index * 28_000;
            let (_, n) = guest.seal(now, b"transport", &mut input).unwrap();
            assert_eq!(
                carrier.forward(
                    now,
                    (GUEST, &input[..n]),
                    &mut output,
                    &mut windows,
                    |_, _| true
                ),
                Some(n)
            );
            if index > 1 {
                assert!(carrier
                    .renew(
                        now,
                        (GUEST, &stale),
                        &mut output,
                        &mut windows,
                        |_, _| panic!("prior opportunity answered")
                    )
                    .is_none());
            }

            for retry in 0..3 {
                let clock = now + retry * 2_000;
                for (side, endpoint) in [&mut guest, &mut creator].into_iter().enumerate() {
                    assert_eq!(
                        lease_probe(endpoint, clock, retry == 0, &mut input),
                        Some((MEMBER, 73))
                    );
                    if retry == 0 {
                        proofs[side].copy_from_slice(&input[..73]);
                    } else {
                        assert_eq!(&input[..73], &proofs[side], "renewal retry changed bytes");
                    }
                    if index != 3 {
                        let source = [GUEST, CREATOR][side];
                        carrier
                            .renew(
                                clock,
                                (source, &input[..73]),
                                &mut output,
                                &mut windows,
                                |target, bytes| {
                                    let slot = usize::from(target == CREATOR);
                                    if retry == 0 {
                                        acknowledgements[slot].copy_from_slice(bytes);
                                    } else {
                                        replayed[slot].copy_from_slice(bytes);
                                    }
                                    true
                                },
                            )
                            .unwrap();
                    }
                }
                if index != 3 && retry == 1 {
                    // Each answer is sealed afresh on its hop, not resent from a cache.
                    assert_ne!(acknowledgements[0], replayed[0]);
                    assert_ne!(acknowledgements[1], replayed[1]);
                    assert!(guest.open_renewal_ack(clock, MEMBER, &replayed[0]));
                    assert!(creator.open_renewal_ack(clock, MEMBER, &replayed[1]));
                    assert!(lease_probe(&mut guest, clock, false, &mut input).is_none());
                    break;
                }
            }
            stale = proofs[0];
        }
        assert!(guest.live(BEGIN + 300_000));
        assert!(creator.live(BEGIN + 300_000));
        assert!(carrier.volunteer_deadline(BEGIN + 300_000).is_some());
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum LeaseCase {
        OnTime,
        CreatorFirstLate,
        GuestFirstLate,
        LostAck,
        CreatorFirstRetryAfterPair,
        OneSendPerCall,
        LoadBeforeRetry,
    }

    /// R38 (Ruling 1358, rig rc-v4): an outside route over more than four lease periods (9 opportunities, 252 s,
    /// synthetic time). Both ends renew at every opportunity, copies arrive with 40-60 ms of varying delay, and the
    /// route's transport seals and opens throughout. Variants: the creator's first renewal arrives only on its
    /// second copy; the same for the guest; one ack lost. Whatever the volunteer declines is classed by the guard.
    fn outside_route_over_four_leases(case: LeaseCase) {
        let (_life, mut guest, mut carrier, mut creator) = outside([8; 20], 2);
        let mut windows = [Bytes::default(), Bytes::default()];
        let (mut output, mut input, mut wire) = ([0; WIRE_MAX], [0; WIRE_MAX], [0; WIRE_MAX]);
        let mut scratch = [0; WIRE_MAX];
        let mut plain = [0; WIRE_MAX];
        assert!(guest.attached(BEGIN) && creator.attached(BEGIN) && carrier.attached(BEGIN));
        let (mut early, mut late_deadline, mut other) = (0, 0, 0);
        let mut taken_at: [Option<u64>; 2] = [None; 2]; // when the carrier last stored each side's new proof
        for opportunity in 1..=9_u64 {
            let start = BEGIN + opportunity * LEASE_OPPORTUNITY_MS;
            // Transport both ways in this opportunity: the route carries, and each end opens what the other sealed.
            let (_, n) = guest.seal(start, b"guest data", &mut input)
                .unwrap_or_else(|| panic!("{case:?}: guest seals at opportunity {opportunity}; declined renewal copies: early {early}, deadline {late_deadline}, other {other}"));
            let forwarded = carrier.forward(start, (GUEST, &input[..n]), &mut output, &mut windows, |_, _| true).unwrap();
            assert_eq!(creator.open(start, MEMBER, &output[..forwarded], &mut scratch, &mut plain), Some(10),
                "{case:?}: creator opens at {opportunity}");
            let (_, n) = creator.seal(start, b"creator data", &mut input)
                .unwrap_or_else(|| panic!("{case:?}: creator seals at opportunity {opportunity}; early {early} late {late_deadline} other {other}"));
            let forwarded = carrier.forward(start, (CREATOR, &input[..n]), &mut output, &mut windows, |_, _| true).unwrap();
            assert_eq!(guest.open(start, MEMBER, &output[..forwarded], &mut scratch, &mut plain), Some(12));
            let mut acked = [false; 2];
            for copy in 0..RENEW_COPIES as u64 {
                let sent = start + 100 + copy * RENEW_TIMEOUT_MS;
                let delay = if (opportunity + copy) % 2 == 0 { 60 } else { 40 };
                // Coordinator check (rc-v4): every period the creator's proof arrives first, the guest's
                // completes the pair, the creator's ack from that pair is lost, and its retry copy of the
                // same round reaches the volunteer after the pair is complete.
                let order = if matches!(case, LeaseCase::OnTime | LeaseCase::CreatorFirstLate
                    | LeaseCase::GuestFirstLate | LeaseCase::LostAck) { [0, 1] } else { [1, 0] };
                if case == LeaseCase::LoadBeforeRetry && copy == 1 {
                    // Game load on the creator's hop between the completed pair and the creator's retry copy:
                    // more sealed datagrams than the hop's replay window holds, each opened by the creator.
                    for index in 0..100 {
                        let at = sent - 1_000 + index * 5;
                        let (_, n) = guest.seal(at, b"load", &mut input).unwrap();
                        let forwarded = carrier.forward(at, (GUEST, &input[..n]), &mut output, &mut windows, |_, _| true)
                            .unwrap_or_else(|| panic!("{case:?}: load {index} forwarded at {opportunity}"));
                        assert_eq!(creator.open(at, MEMBER, &output[..forwarded], &mut scratch, &mut plain), Some(4));
                    }
                }
                for side in order {
                    if acked[side] {
                        continue;
                    }
                    let endpoint = if side == 0 { &mut guest } else { &mut creator };
                    let Some((to, len)) = endpoint.seal_renewal(sent, copy == 0, &mut wire) else { continue };
                    assert_eq!((to, len), (MEMBER, RENEW_WIRE));
                    let lost = opportunity == 1 && copy == 0
                        && (case == LeaseCase::CreatorFirstLate && side == 1
                            || case == LeaseCase::GuestFirstLate && side == 0);
                    if lost {
                        continue;
                    }
                    let at = sent + delay;
                    let before = carrier.renewal.as_ref().unwrap().proofs[side].as_ref().map(|proof| proof.round);
                    let mut acks = Vec::new();
                    let taken = carrier.renew(at, ([GUEST, CREATOR][side], &wire[..len]), &mut output, &mut windows,
                        |target, bytes| {
                            // A volunteer whose sink takes one datagram per call (Eden's collector).
                            if case == LeaseCase::OneSendPerCall && !acks.is_empty() {
                                return false;
                            }
                            acks.push((usize::from(target == CREATOR), bytes.to_vec()));
                            true
                        });
                    let after = carrier.renewal.as_ref().unwrap().proofs[side].as_ref().map(|proof| proof.round);
                    if before != after {
                        taken_at[side] = Some(at);
                    }
                    if taken.is_none() && before == after {
                        match before {
                            Some(_) if taken_at[side].is_some_and(|taken: u64| at.saturating_sub(taken) < LEASE_OPPORTUNITY_MS) => early += 1,
                            Some(_) => late_deadline += 1,
                            None => other += 1,
                        }
                    }
                    for (slot, ack) in acks {
                        let lost_ack = slot == 1 && copy == 0
                            && (case == LeaseCase::LostAck && opportunity == 2
                                || matches!(case, LeaseCase::CreatorFirstRetryAfterPair | LeaseCase::LoadBeforeRetry));
                        if lost_ack {
                            continue;
                        }
                        let end = if slot == 0 { &mut guest } else { &mut creator };
                        if end.open_renewal_ack(at + delay, MEMBER, &ack) {
                            acked[slot] = true;
                        }
                    }
                }
            }
            if matches!(case, LeaseCase::CreatorFirstRetryAfterPair | LeaseCase::OneSendPerCall | LeaseCase::LoadBeforeRetry) {
                assert_eq!(acked, [true; 2], "{case:?}: both ends acked at opportunity {opportunity}; \
                    declined copies: early {early}, deadline {late_deadline}, other {other}");
            }
        }
        let end = BEGIN + 9 * LEASE_OPPORTUNITY_MS + 30_000;
        assert!(guest.live(end) && creator.live(end),
            "{case:?}: both ends still hold the route; declined copies: early {early}, deadline {late_deadline}, other {other}");
        assert!(creator.seal(end, b"still", &mut input).is_some());
    }

    #[test]
    fn an_outside_route_renews_over_four_leases() {
        for case in [
            LeaseCase::OnTime,
            LeaseCase::CreatorFirstLate,
            LeaseCase::GuestFirstLate,
            LeaseCase::LostAck,
            LeaseCase::CreatorFirstRetryAfterPair,
            LeaseCase::OneSendPerCall,
            LeaseCase::LoadBeforeRetry,
        ] {
            outside_route_over_four_leases(case);
        }
    }

    /// R38 point 3: the member way. A carried seat's tunnel through a room member has no lease of its own (its
    /// attach takes the deadline away); over the same 252 s it seals and opens without any renewal.
    #[test]
    fn a_member_route_needs_no_renewal_over_four_lease_periods() {
        let (_life, mut guest, mut carrier, mut creator) = route(9);
        let mut windows = [Bytes::default(), Bytes::default()];
        let (mut output, mut input) = ([0; WIRE_MAX], [0; WIRE_MAX]);
        let (mut scratch, mut plain) = ([0; WIRE_MAX], [0; WIRE_MAX]);
        assert!(guest.attached(BEGIN) && creator.attached(BEGIN) && carrier.attached(BEGIN));
        for opportunity in 1..=9_u64 {
            let now = BEGIN + opportunity * LEASE_OPPORTUNITY_MS;
            let (_, n) = creator.seal(now, b"room", &mut input).expect("the member way seals");
            let forwarded = carrier.forward(now, (CREATOR, &input[..n]), &mut output, &mut windows, |_, _| true)
                .expect("the member forwards");
            assert_eq!(guest.open(now, MEMBER, &output[..forwarded], &mut scratch, &mut plain), Some(4));
            assert!(guest.seal_renewal(now, true, &mut input).is_none(), "no lease on the member way");
        }
    }

    #[test]
    fn absent_carrier_cannot_extend_route_by_sending_only_proofs() {
        let (_life, mut guest, _, _) = outside([8; 20], 2);
        let mut output = [0; WIRE_MAX];
        assert!(guest.attached(BEGIN));
        for opportunity in [28_000, 56_000] {
            assert_eq!(
                lease_probe(&mut guest, BEGIN + opportunity, true, &mut output),
                Some((MEMBER, 73))
            );
            assert!(
                lease_probe(&mut guest, BEGIN + opportunity + 1_999, false, &mut output).is_none()
            );
            assert_eq!(
                lease_probe(&mut guest, BEGIN + opportunity + 2_000, false, &mut output),
                Some((MEMBER, 73))
            );
        }
        assert!(guest.live(BEGIN + 59_999));
        assert!(!guest.live(BEGIN + 60_000));
        assert!(lease_probe(&mut guest, BEGIN + 60_000, false, &mut output).is_none());
    }
}
