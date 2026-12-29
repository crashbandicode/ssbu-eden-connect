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
use super::relay::{stream_wire_cost, Bytes, STREAM_FORWARD_LIMIT};
use super::replay::Replay;

pub(super) const DATAGRAM_MAX: usize = 1_024;
pub(super) const INNER_MAX: usize = DATAGRAM_MAX + INNER_HEADER + TAG;
pub(super) const WIRE_MAX: usize = EDRA_BYTES_MAX;
const INNER_HEADER: usize = 40;
const _: () = assert!(INNER_MAX + OUTER_HEADER + TAG == WIRE_MAX);
const INNER_MAGIC: &[u8; 8] = b"EDAT\x01\0\0\0";
const INNER_MIN: usize = INNER_HEADER + TAG + 1;

type Secret = Zeroizing<[u8; 32]>;

#[derive(Clone, Copy)]
pub(super) struct Scope {
    room: [u8; 16],
    term: u64,
    nomination: u64,
    route: [u8; 16],
    join_group: [u8; 8],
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
        })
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
                    role,
                ],
                &mut key[..],
            )
            .expect("fixed tunnel key length");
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

    fn outer_sequence(self, packet: &[u8]) -> Option<u64> {
        let datagram = Datagram::decode(packet)?;
        let header = datagram.header;
        (header.kind == Kind::Sealed
            && header.route == self.route
            && header.nomination == self.nomination
            && (INNER_MIN..=INNER_MAX).contains(&datagram.body.len()))
        .then_some(header.sequence)
    }

    fn inner_header(self, sequence: u64, out: &mut [u8]) {
        out[..8].copy_from_slice(INNER_MAGIC);
        out[8..24].copy_from_slice(&self.route);
        out[24..32].copy_from_slice(&sequence.to_be_bytes());
        out[32..40].copy_from_slice(&self.term.to_be_bytes());
    }

    fn inner_sequence(self, packet: &[u8]) -> Option<u64> {
        if !(INNER_MIN..=INNER_MAX).contains(&packet.len())
            || &packet[..8] != INNER_MAGIC
            || packet[8..24] != self.route
            || packet[32..40] != self.term.to_be_bytes()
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
}

impl Lifetime {
    fn new(owner: Weak<()>, (now, deadline): (u64, u64)) -> Option<Self> {
        (owner.strong_count() != 0 && now < deadline).then_some(Self {
            owner,
            last: now,
            deadline: Some(deadline),
        })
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
    member: SocketAddrV4,
    life: Lifetime,
    keys: Option<EndpointKeys>,
}

impl Endpoint {
    pub(super) fn new(
        scope: Scope,
        role: EndpointRole,
        observed_member: SocketAddrV4,
        (hop_root, endpoint_root): (&[u8; 32], &[u8; 32]),
        clocks: (u64, u64),
        owner: Weak<()>,
    ) -> Option<Self> {
        if !valid_tuple(observed_member) {
            return None;
        }
        let hop = Direction::new(scope, hop_root, role.hop_label(), (0, 1));
        let inner = Direction::new(scope, endpoint_root, b"inner", (role as u8, role.other()));
        Some(Self {
            scope,
            member: observed_member,
            life: Lifetime::new(owner, clocks)?,
            keys: Some(EndpointKeys { hop, inner }),
        })
    }

    pub(super) fn live(&mut self, now: u64) -> bool {
        self.keys_at(now).is_some()
    }

    pub(super) fn attached(&mut self, now: u64) -> bool {
        if self.keys_at(now).is_none() {
            return false;
        }
        self.life.deadline = None;
        true
    }

    pub(super) fn revoke(&mut self) {
        self.keys = None;
    }

    fn keys_at(&mut self, now: u64) -> Option<&mut EndpointKeys> {
        if !self.life.live(now) {
            self.revoke();
        }
        self.keys.as_mut()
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
        let outer_sequence = scope.outer_sequence(wire)?;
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
}

impl Carrier {
    pub(super) fn new(
        scope: Scope,
        endpoints: [SocketAddrV4; 2],
        roots: [&[u8; 32]; 2],
        clocks: (u64, u64),
        owner: Weak<()>,
    ) -> Option<Self> {
        if endpoints[0] == endpoints[1] || !endpoints.into_iter().all(valid_tuple) {
            return None;
        }
        Some(Self {
            scope,
            endpoints,
            life: Lifetime::new(owner, clocks)?,
            hops: Some(
                [EndpointRole::Guest, EndpointRole::Creator].map(|role| {
                    Direction::new(scope, roots[role as usize], role.hop_label(), (1, 0))
                }),
            ),
        })
    }

    pub(super) fn attached(&mut self, now: u64) -> bool {
        if self.hops_at(now).is_none() {
            return false;
        }
        self.life.deadline = None;
        true
    }

    pub(super) fn revoke(&mut self) {
        self.hops = None;
    }

    fn hops_at(&mut self, now: u64) -> Option<&mut [Direction; 2]> {
        if !self.life.live(now) {
            self.revoke();
        }
        self.hops.as_mut()
    }

    pub(super) fn forward(
        &mut self,
        now: u64,
        (source, input): (SocketAddrV4, &[u8]),
        output: &mut [u8],
        windows: &mut [Bytes; 2],
        submit: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> Option<usize> {
        let scope = self.scope;
        let endpoints = self.endpoints;
        let hops = self.hops_at(now)?;
        let side = endpoints.iter().position(|&known| known == source)?;
        let peer = side ^ 1;
        let sequence = scope.outer_sequence(input)?;
        let wire = output.get_mut(..input.len())?;
        let size = wire.len() - OUTER_HEADER - TAG;
        let inner = &mut wire[OUTER_HEADER..OUTER_HEADER + size];
        hops[side].open_outer(sequence, input, inner)?;
        scope.inner_sequence(inner)?;
        // One forwarding opportunity for each authenticated incoming frame,
        // even if the shared allowance or transport declines the send.
        let mut budget = windows[side].clone();
        if !budget.spend(now, stream_wire_cost(size), STREAM_FORWARD_LIMIT) {
            inner.zeroize();
            return None;
        }
        hops[peer].seal_outer(scope, wire)?;
        if !submit(endpoints[peer], wire) {
            return None;
        }
        windows[side] = budget;
        Some(wire.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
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
            usize::from(STREAM_FORWARD_LIMIT) - cost,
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
        creator.seal(BEGIN, &payload, &mut input).unwrap();
        assert_eq!(
            replacement.forward(
                BEGIN,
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
}
