//! Confidential control carried over an admitted member's room connection.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex, Weak};

use super::seats::SeatId;

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::Zeroizing;

use super::control::Grant;
use super::pair_session::PairSession;
use super::pairs::PairIdentity;

const HEADER_BYTES: usize = 16;
const TAG_BYTES: usize = 16;
const INTRO_BYTES: usize = 140;
const INTRO_KIND: u8 = 1;
const ROSTER_KIND: u8 = 2;
const ADDRESSES_KIND: u8 = 4;
const ADDRESSES_BYTES: usize = 8 + 8 * 4;
pub const ROSTER_ADDRESSES_FRAME_LEN: usize = ADDRESSES_BYTES + CONTROL_OVERHEAD;
const ROSTER_BYTES: usize = 8 + 16 + 8 * 16;
pub(super) const MAX_LIFETIME_MS: u32 = 12_000;
pub const CONTROL_OVERHEAD: usize = HEADER_BYTES + TAG_BYTES;
pub const CONTROL_PAYLOAD_MAX: usize = 1_024;
pub const PAIR_CANDIDATES_MAX: usize = 4;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MemberSide {
    Coordinator,
    Member,
}

impl MemberSide {
    fn direction(self) -> u8 {
        match self {
            Self::Coordinator => 0,
            Self::Member => 1,
        }
    }
}

/// Worker-side view of committed host seats, independent of handshake replay
/// expiry. The application supplies the creator ID on its first roster.
#[derive(Default)]
pub(super) struct ActiveMembers {
    generation: u64,
    coordinator: Option<[u8; 16]>,
    addresses: Option<RosterAddresses>,
    guests: [Option<(SeatId, [u8; 16])>; 7],
}

impl ActiveMembers {
    pub(super) fn add(&mut self, seat: SeatId, id: [u8; 16], generation: u64) {
        if let Some(slot) = self.guests.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some((seat, id));
            self.generation = generation;
            self.addresses = None;
        }
    }

    pub(super) fn remove(&mut self, seat: SeatId, generation: u64) {
        for slot in &mut self.guests {
            if slot.is_some_and(|(s, _)| s == seat) {
                *slot = None;
            }
        }
        self.generation = generation;
        self.addresses = None;
    }

    fn matches(&self, roster: Roster, seat: SeatId, member: [u8; 16]) -> bool {
        self.generation == roster.generation
            && self.coordinator.is_none_or(|id| id == roster.coordinator)
            && self.guests.contains(&Some((seat, member)))
            && self.guests.iter().flatten().count() + 1 == roster.count()
            && roster.members().iter().all(|id| {
                *id == roster.coordinator || self.guests.iter().flatten().any(|(_, m)| m == id)
            })
    }
}

type PeerLease = ([u8; 16], Arc<()>);

/// Sequences are local to one credential. Neither role may recreate a live
/// channel at sequence zero. Transfer this object with the room connection.
pub struct MemberControl {
    grant: Grant,
    side: MemberSide,
    authority: Option<(SeatId, Weak<Mutex<ActiveMembers>>)>,
    tx: u64,
    rx: u64,
    send: Zeroizing<[u8; 32]>,
    receive: Zeroizing<[u8; 32]>,
    roster: Option<Roster>,
    mapped: bool,
    introduced: [[u8; 16]; 7],
    generation: Option<Arc<()>>,
    // Ownership stays with the authenticated connection. A removed member
    // can never regain an old lease, including on re-entry with the same ID.
    peers: [Option<PeerLease>; 7],
}

impl MemberControl {
    pub(crate) fn new(grant: Grant, exporter: &[u8; 32], side: MemberSide) -> Self {
        let coordinator = grant.coordinator_generation.to_be_bytes();
        let roster = grant.roster_generation.to_be_bytes();
        let kdf = Hkdf::<Sha256>::new(Some(&grant.room), exporter);
        let expand = |label: &[u8]| {
            let mut key = Zeroizing::new([0; 32]);
            kdf.expand_multi_info(&[label, &grant.member, &coordinator, &roster], &mut key[..])
                .expect("fixed key length");
            key
        };
        let hub = expand(b"multi/v5/member-control/hub");
        let member = expand(b"multi/v5/member-control/member");
        let (send, receive) = match side {
            MemberSide::Coordinator => (hub, member),
            MemberSide::Member => (member, hub),
        };
        Self {
            grant,
            side,
            authority: None,
            tx: 0,
            rx: 0,
            send,
            receive,
            roster: None,
            mapped: false,
            introduced: [[0; 16]; 7],
            generation: None,
            peers: std::array::from_fn(|_| None),
        }
    }

    pub(super) fn bind(&mut self, seat: SeatId, active: &Arc<Mutex<ActiveMembers>>) {
        self.authority = Some((seat, Arc::downgrade(active)));
    }

    pub fn grant(&self) -> Grant {
        self.grant
    }

    /// Seal a strictly newer committed roster for this connection. The
    /// caller first validates membership against the application room.
    pub fn seal_roster(&mut self, roster: Roster, output: &mut [u8]) -> Option<usize> {
        if self.side != MemberSide::Coordinator || !self.next_roster(roster) {
            return None;
        }
        let (seat, active) = self.authority.as_ref()?;
        let active = active.upgrade()?;
        let mut current = active.try_lock().ok()?;
        if !current.matches(roster, *seat, self.grant.member) {
            return None;
        }
        let len = self.seal(ROSTER_KIND, &roster.encode(), output)?;
        current.coordinator = Some(roster.coordinator);
        self.roster = Some(roster);
        self.mapped = false;
        self.introduced = [[0; 16]; 7];
        Some(len)
    }

    pub fn open_roster(&mut self, frame: &[u8]) -> Option<Roster> {
        if self.side != MemberSide::Member || frame.len() != ROSTER_BYTES + CONTROL_OVERHEAD {
            return None;
        }
        let mut payload = [0; ROSTER_BYTES];
        let sequence = self.open(frame, ROSTER_KIND, &mut payload)?;
        let roster = Roster::decode(&payload)?;
        if !self.next_roster(roster) {
            return None;
        }
        self.rx = sequence;
        self.generation = Some(Arc::new(()));
        for slot in &mut self.peers {
            if slot.as_ref().is_some_and(|(id, _)| !roster.contains(*id)) {
                *slot = None;
            }
        }
        self.roster = Some(roster);
        self.mapped = false;
        self.introduced = [[0; 16]; 7];
        Some(roster)
    }

    /// Bind the room server's virtual addresses to the committed member order.
    /// Every committed seat receives the same map for this roster generation.
    pub fn seal_addresses(
        &mut self, map: RosterAddresses, output: &mut [u8],
    ) -> Option<usize> {
        let roster = self.roster?;
        if self.side != MemberSide::Coordinator || self.mapped || !map.matches(roster) {
            return None;
        }
        let (seat, active) = self.authority.as_ref()?;
        let active = active.upgrade()?;
        let mut current = active.try_lock().ok()?;
        if !current.matches(roster, *seat, self.grant.member)
            || current.addresses.is_some_and(|existing| existing != map)
        {
            return None;
        }
        let len = self.seal(ADDRESSES_KIND, &map.encode(), output)?;
        current.addresses = Some(map);
        self.mapped = true;
        Some(len)
    }

    /// A map applies to the current authenticated roster only.
    pub fn open_addresses(&mut self, frame: &[u8]) -> Option<RosterAddresses> {
        let roster = self.roster?;
        if self.side != MemberSide::Member || self.mapped {
            return None;
        }
        let mut payload = [0; ADDRESSES_BYTES];
        let sequence = self.open(frame, ADDRESSES_KIND, &mut payload)?;
        let map = RosterAddresses::decode(payload);
        if !map.matches(roster) {
            return None;
        }
        self.rx = sequence;
        self.mapped = true;
        Some(map)
    }

    fn next_roster(&self, roster: Roster) -> bool {
        roster.generation > self.grant.roster_generation
            && roster.count() <= usize::from(self.grant.capacity)
            && roster.coordinator != self.grant.member
            && roster.contains(self.grant.member)
            && self.roster.is_none_or(|old| {
                old.generation < roster.generation && old.coordinator == roster.coordinator
            })
    }

    /// The roster update and introduction travel on the same reliable,
    /// ordered room channel. The receiver rejects any earlier generation.
    pub fn seal_introduction(&mut self, intro: &Introduction, output: &mut [u8]) -> Option<usize> {
        if self.side != MemberSide::Coordinator || !intro.matches(self.grant, self.roster?) {
            return None;
        }
        let index = self.introduction_slot(intro)?;
        let (seat, active) = self.authority.as_ref()?;
        let active = active.upgrade()?;
        let current = active.try_lock().ok()?;
        if !current.matches(self.roster?, *seat, self.grant.member) {
            return None;
        }
        let payload = intro.encode();
        let len = self.seal(INTRO_KIND, &payload[..], output)?;
        self.introduced[index] = intro.other(self.grant.member)?;
        Some(len)
    }

    pub fn open_introduction(&mut self, frame: &[u8], now_ms: u64) -> Option<ReceivedIntroduction> {
        if self.side != MemberSide::Member || frame.len() != INTRO_BYTES + CONTROL_OVERHEAD {
            return None;
        }
        let mut payload = Zeroizing::new([0; INTRO_BYTES]);
        let sequence = self.open(frame, INTRO_KIND, &mut payload[..])?;
        let intro = Introduction::decode(&payload)?;
        if !intro.matches(self.grant, self.roster?) {
            return None;
        }
        let index = self.introduction_slot(&intro)?;
        let until_ms = now_ms.checked_add(u64::from(intro.lifetime_ms))?;
        let other = intro.other(self.grant.member)?;
        let generation = Arc::downgrade(self.generation.as_ref()?);
        let pos = self.peers.iter().position(|slot| {
            slot.as_ref().is_some_and(|(id, _)| *id == other)
        }).or_else(|| self.peers.iter().position(Option::is_none))?;
        let (_, live) = self.peers[pos].get_or_insert_with(|| (other, Arc::new(())));
        let peer = Arc::downgrade(live);
        self.introduced[index] = other;
        self.rx = sequence;
        Some(ReceivedIntroduction {
            generation,
            peer,
            intro,
            member: self.grant.member,
            until_ms,
        })
    }

    // Never recreate a pair traffic key and restart its nonce sequence.
    // A roster generation permits one introduction per remote member.
    fn introduction_slot(&self, intro: &Introduction) -> Option<usize> {
        let other = intro.other(self.grant.member)?;
        if self.introduced.contains(&other) {
            return None;
        }
        self.introduced.iter().position(|&member| member == [0; 16])
    }

    fn seal(&mut self, kind: u8, payload: &[u8], output: &mut [u8]) -> Option<usize> {
        if payload.len() > CONTROL_PAYLOAD_MAX || output.len() < payload.len() + CONTROL_OVERHEAD {
            return None;
        }
        let sequence = self.tx.checked_add(1)?;
        let (header, tail) = output.split_at_mut(HEADER_BYTES);
        header[..5].copy_from_slice(b"EDMI\x01");
        header[5] = kind;
        header[6] = self.side.direction();
        header[7] = 0;
        header[8..].copy_from_slice(&sequence.to_be_bytes());
        let (body, tail) = tail.split_at_mut(payload.len());
        body.copy_from_slice(payload);
        let tag = ChaCha20Poly1305::new((&*self.send).into())
            .encrypt_inout_detached(&packet_nonce(sequence), header, body.into())
            .ok()?;
        tail[..TAG_BYTES].copy_from_slice(&tag);
        self.tx = sequence;
        Some(payload.len() + CONTROL_OVERHEAD)
    }

    fn open(&self, frame: &[u8], kind: u8, payload: &mut [u8]) -> Option<u64> {
        if payload.len() > CONTROL_PAYLOAD_MAX || frame.len() != payload.len() + CONTROL_OVERHEAD {
            return None;
        }
        let (header, tail) = frame.split_at(HEADER_BYTES);
        if &header[..5] != b"EDMI\x01"
            || header[5] != kind
            || header[6] != (self.side.direction() ^ 1)
            || header[7] != 0
        {
            return None;
        }
        let sequence = u64::from_be_bytes(header[8..].try_into().ok()?);
        if sequence <= self.rx {
            return None;
        }
        let (body, tag) = tail.split_at(payload.len());
        payload.copy_from_slice(body);
        ChaCha20Poly1305::new((&*self.receive).into())
            .decrypt_inout_detached(
                &packet_nonce(sequence),
                header,
                payload.into(),
                &Tag::try_from(tag).ok()?,
            )
            .ok()?;
        Some(sequence)
    }
}

fn packet_nonce(sequence: u64) -> Nonce {
    let mut nonce = Nonce::default();
    nonce[4..].copy_from_slice(&sequence.to_be_bytes());
    nonce
}

/// A committed capacity-bounded roster. IDs are sorted with unused slots
/// filled by zero at the end. The coordinator occupies a normal member slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Roster {
    generation: u64,
    coordinator: [u8; 16],
    members: [[u8; 16]; 8],
}

impl Roster {
    pub fn new(generation: u64, coordinator: [u8; 16], members: [[u8; 16]; 8]) -> Option<Self> {
        let roster = Self {
            generation,
            coordinator,
            members,
        };
        let count = roster.count();
        if generation == 0
            || count < 2
            || !roster.contains(coordinator)
            || members[count..].iter().any(|member| *member != [0; 16])
            || members[..count].windows(2).any(|pair| pair[0] >= pair[1])
        {
            return None;
        }
        Some(roster)
    }

    pub fn generation(self) -> u64 {
        self.generation
    }

    pub fn coordinator(self) -> [u8; 16] {
        self.coordinator
    }

    pub fn members(&self) -> &[[u8; 16]] {
        &self.members[..self.count()]
    }

    fn count(self) -> usize {
        self.members
            .iter()
            .position(|member| *member == [0; 16])
            .unwrap_or(self.members.len())
    }

    fn contains(&self, member: [u8; 16]) -> bool {
        self.members().binary_search(&member).is_ok()
    }

    fn encode(self) -> [u8; ROSTER_BYTES] {
        let mut out = [0; ROSTER_BYTES];
        out[..8].copy_from_slice(&self.generation.to_be_bytes());
        out[8..24].copy_from_slice(&self.coordinator);
        for (slot, member) in out[24..].as_chunks_mut::<16>().0.iter_mut().zip(self.members) {
            slot.copy_from_slice(&member);
        }
        out
    }

    fn decode(data: &[u8; ROSTER_BYTES]) -> Option<Self> {
        let mut members = [[0; 16]; 8];
        for (slot, member) in data[24..].as_chunks::<16>().0.iter().zip(&mut members) {
            member.copy_from_slice(slot);
        }
        Self::new(
            u64::from_be_bytes(data[..8].try_into().ok()?),
            data[8..24].try_into().ok()?,
            members,
        )
    }
}

/// Virtual IPv4 addresses in the corresponding sorted roster's member order.
/// Use an unspecified address in each unused slot.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RosterAddresses {
    pub generation: u64,
    pub addresses: [Ipv4Addr; 8],
}

impl RosterAddresses {
    fn matches(self, roster: Roster) -> bool {
        let (assigned, unused) = self.addresses.split_at(roster.count());
        self.generation == roster.generation
            && unused.iter().all(Ipv4Addr::is_unspecified)
            && assigned.iter().enumerate().all(|(index, ip)| {
                !ip.is_unspecified()
                    && !ip.is_broadcast()
                    && !ip.is_multicast()
                    && !ip.is_loopback()
                    && !assigned[..index].contains(ip)
            })
    }

    fn encode(self) -> [u8; ADDRESSES_BYTES] {
        let mut out = [0; ADDRESSES_BYTES];
        out[..8].copy_from_slice(&self.generation.to_be_bytes());
        for (slot, addr) in out[8..].as_chunks_mut::<4>().0.iter_mut().zip(self.addresses) {
            *slot = addr.octets();
        }
        out
    }

    fn decode(bytes: [u8; ADDRESSES_BYTES]) -> Self {
        let (generation, addresses) = bytes.split_at(8);
        let addresses = addresses.as_chunks::<4>().0;
        Self {
            generation: u64::from_be_bytes(generation.try_into().expect("fixed generation length")),
            addresses: std::array::from_fn(|i| Ipv4Addr::from(addresses[i])),
        }
    }
}

/// A coordinator creates one introduction per pair and protects a copy for
/// each member using that member's authenticated control channel.
pub struct Introduction {
    identity: PairIdentity,
    secret: Zeroizing<[u8; 32]>,
    lifetime_ms: u32,
    candidates: [Option<SocketAddrV4>; PAIR_CANDIDATES_MAX],
}

impl Introduction {
    pub fn new(
        identity: PairIdentity,
        secret: Zeroizing<[u8; 32]>,
        lifetime_ms: u32,
        candidates: [Option<SocketAddrV4>; PAIR_CANDIDATES_MAX],
    ) -> Option<Self> {
        if identity.room == [0; 16]
            || identity.pair == [0; 16]
            || identity.coordinator_generation == 0
            || identity.roster_generation == 0
            || identity.members[0] == [0; 16]
            || identity.members[0] >= identity.members[1]
            || *secret == [0; 32]
            || !(1..=MAX_LIFETIME_MS).contains(&lifetime_ms)
            || candidates
                .iter()
                .flatten()
                .any(|addr| !valid_candidate(*addr))
        {
            return None;
        }
        Some(Self {
            identity,
            secret,
            lifetime_ms,
            candidates,
        })
    }

    fn other(&self, member: [u8; 16]) -> Option<[u8; 16]> {
        let index = self.identity.members.iter().position(|&id| id == member)?;
        Some(self.identity.members[index ^ 1])
    }

    fn matches(&self, grant: Grant, roster: Roster) -> bool {
        self.identity.room == grant.room
            && self.identity.coordinator_generation == grant.coordinator_generation
            && self.identity.roster_generation == roster.generation
            && self
                .identity
                .members
                .into_iter()
                .all(|member| member != roster.coordinator && roster.contains(member))
            && self.identity.members.contains(&grant.member)
    }

    fn encode(&self) -> Zeroizing<[u8; INTRO_BYTES]> {
        let id = self.identity;
        let mut out = Zeroizing::new([0; INTRO_BYTES]);
        out[..16].copy_from_slice(&id.room);
        out[16..32].copy_from_slice(&id.pair);
        out[32..40].copy_from_slice(&id.coordinator_generation.to_be_bytes());
        out[40..48].copy_from_slice(&id.roster_generation.to_be_bytes());
        out[48..64].copy_from_slice(&id.members[0]);
        out[64..80].copy_from_slice(&id.members[1]);
        out[80..112].copy_from_slice(&*self.secret);
        out[112..116].copy_from_slice(&self.lifetime_ms.to_be_bytes());
        for (slot, candidate) in out[116..].as_chunks_mut::<6>().0.iter_mut().zip(self.candidates) {
            if let Some(addr) = candidate {
                slot[..4].copy_from_slice(&addr.ip().octets());
                slot[4..].copy_from_slice(&addr.port().to_be_bytes());
            }
        }
        out
    }

    fn decode(bytes: &[u8; INTRO_BYTES]) -> Option<Self> {
        let identity = PairIdentity {
            room: bytes[..16].try_into().ok()?,
            pair: bytes[16..32].try_into().ok()?,
            coordinator_generation: u64::from_be_bytes(bytes[32..40].try_into().ok()?),
            roster_generation: u64::from_be_bytes(bytes[40..48].try_into().ok()?),
            members: [
                bytes[48..64].try_into().ok()?,
                bytes[64..80].try_into().ok()?,
            ],
        };
        let mut candidates = [None; PAIR_CANDIDATES_MAX];
        for (slot, candidate) in bytes[116..].as_chunks::<6>().0.iter().zip(&mut candidates) {
            if *slot != [0; 6] {
                let addr = Ipv4Addr::from(<[u8; 4]>::try_from(&slot[..4]).ok()?);
                let port = u16::from_be_bytes(slot[4..].try_into().ok()?);
                *candidate = Some(SocketAddrV4::new(addr, port));
            }
        }
        Self::new(
            identity,
            Zeroizing::new(bytes[80..112].try_into().ok()?),
            u32::from_be_bytes(bytes[112..116].try_into().ok()?),
            candidates,
        )
    }
}

fn valid_candidate(addr: SocketAddrV4) -> bool {
    let ip: Ipv4Addr = *addr.ip();
    addr.port() != 0
        && !ip.is_unspecified()
        && !ip.is_loopback()
        && !ip.is_multicast()
        && !ip.is_broadcast()
        && !ip.is_link_local()
        && ip.octets()[0] < 224
}

pub struct ReceivedIntroduction {
    generation: Weak<()>,
    peer: Weak<()>,
    intro: Introduction,
    member: [u8; 16],
    until_ms: u64,
}

impl ReceivedIntroduction {
    pub fn identity(&self) -> PairIdentity {
        self.intro.identity
    }

    pub fn until_ms(&self) -> u64 {
        self.until_ms
    }

    pub fn candidates(&self) -> &[Option<SocketAddrV4>; PAIR_CANDIDATES_MAX] {
        &self.intro.candidates
    }

    /// Start the introduced pair once. The challenge comes from the caller's
    /// OS or console entropy source. Construction consumes the introduction.
    pub fn into_session(self, now_ms: u64, challenge: [u8; 16]) -> Option<PairSession> {
        if now_ms >= self.until_ms || self.generation.strong_count() == 0 {
            return None;
        }
        PairSession::new(
            self.intro.identity,
            self.member,
            &self.intro.secret,
            challenge,
            self.until_ms,
            self.intro.lifetime_ms,
            self.peer,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn grant(member: u8) -> Grant {
        Grant {
            room: [1; 16],
            member: [member; 16],
            coordinator_generation: 1,
            roster_generation: 2,
            capacity: 8,
        }
    }

    fn bind(hub: &mut MemberControl, members: &[u8]) -> Arc<Mutex<ActiveMembers>> {
        let mut active = ActiveMembers::default();
        for &id in members {
            active.add(SeatId::from_raw(id.into()).unwrap(), [id; 16], 4);
        }
        let active = Arc::new(Mutex::new(active));
        hub.bind(SeatId::from_raw(hub.grant.member[0].into()).unwrap(), &active);
        active
    }

    #[test]
    fn releasing_a_seat_blocks_even_a_previously_transferred_control() {
        let mut hub = MemberControl::new(grant(3), &[6; 32], MemberSide::Coordinator);
        let active = bind(&mut hub, &[3, 4]);
        let mut members = [[0; 16]; 8];
        members[..3].copy_from_slice(&[[2; 16], [3; 16], [4; 16]]);
        let roster = Roster::new(4, [2; 16], members).unwrap();
        let mut frame = [0; 256];
        hub.seal_roster(roster, &mut frame).unwrap();
        let id = PairIdentity {
            room: [1; 16],
            pair: [7; 16],
            coordinator_generation: 1,
            roster_generation: 4,
            members: [[3; 16], [4; 16]],
        };
        let intro = Introduction::new(id, Zeroizing::new([8; 32]), 3000, [None; 4]).unwrap();
        active.lock().unwrap().remove(SeatId::from_raw(3).unwrap(), 5);
        assert!(hub.seal_introduction(&intro, &mut frame).is_none());
        let forged = Roster::new(5, [2; 16], members).unwrap();
        assert!(hub.seal_roster(forged, &mut frame).is_none());
    }

    #[test]
    fn addresses_are_unique_and_bound_to_one_committed_roster() {
        let mut hub = MemberControl::new(grant(3), &[6; 32], MemberSide::Coordinator);
        let mut other_hub = MemberControl::new(grant(4), &[7; 32], MemberSide::Coordinator);
        let mut member = MemberControl::new(grant(3), &[6; 32], MemberSide::Member);
        let active = bind(&mut hub, &[3, 4]);
        other_hub.bind(SeatId::from_raw(4).unwrap(), &active);
        let mut members = [[0; 16]; 8];
        members[..3].copy_from_slice(&[[2; 16], [3; 16], [4; 16]]);
        let roster = Roster::new(4, [2; 16], members).unwrap();
        let mut addresses = [Ipv4Addr::UNSPECIFIED; 8];
        for (i, entry) in addresses[..3].iter_mut().enumerate() {
            *entry = Ipv4Addr::new(10, 0, 0, 1 + i as u8);
        }
        let map = RosterAddresses { generation: 4, addresses };
        let mut frame = [0; ROSTER_ADDRESSES_FRAME_LEN];
        assert!(hub.seal_addresses(map, &mut frame).is_none());
        let mut roster_frame = [0; ROSTER_BYTES + CONTROL_OVERHEAD];
        hub.seal_roster(roster, &mut roster_frame).unwrap();
        let mut other_frame = [0; ROSTER_BYTES + CONTROL_OVERHEAD];
        other_hub.seal_roster(roster, &mut other_frame).unwrap();
        let mut conflicting = map;
        conflicting.addresses[0] = map.addresses[1];
        assert!(hub.seal_addresses(conflicting, &mut frame).is_none());
        conflicting.addresses[0] = map.addresses[0];
        conflicting.addresses[7] = map.addresses[0];
        assert!(hub.seal_addresses(conflicting, &mut frame).is_none());
        assert_eq!(hub.seal_addresses(map, &mut frame), Some(frame.len()));
        assert!(member.open_addresses(&frame).is_none());
        assert_eq!(member.open_roster(&roster_frame), Some(roster));
        let mut altered = frame;
        altered[HEADER_BYTES] ^= 1;
        assert!(member.open_addresses(&altered).is_none());
        assert_eq!(member.open_addresses(&frame), Some(map));
        assert!(member.open_addresses(&frame).is_none());
        assert!(hub.seal_addresses(map, &mut frame).is_none());
        let mut duplicate = [0; ROSTER_ADDRESSES_FRAME_LEN];
        hub.seal(ADDRESSES_KIND, &map.encode(), &mut duplicate).unwrap();
        assert!(member.open_addresses(&duplicate).is_none());
        conflicting = map;
        conflicting.addresses.swap(1, 2);
        assert!(other_hub.seal_addresses(conflicting, &mut frame).is_none());
        assert!(other_hub.seal_addresses(map, &mut frame).is_some());

        active.lock().unwrap().remove(SeatId::from_raw(4).unwrap(), 5);
        members[2] = [0; 16];
        let next = Roster::new(5, [2; 16], members).unwrap();
        hub.seal_roster(next, &mut roster_frame).unwrap();
        assert_eq!(member.open_roster(&roster_frame), Some(next));
        hub.seal(ADDRESSES_KIND, &map.encode(), &mut frame).unwrap();
        assert!(member.open_addresses(&frame).is_none());
        let mut next_map = map;
        next_map.generation = 5;
        next_map.addresses[2] = Ipv4Addr::UNSPECIFIED;
        assert!(other_hub.seal_addresses(next_map, &mut frame).is_none());
        assert!(hub.seal_addresses(next_map, &mut frame).is_some());
        assert_eq!(member.open_addresses(&frame), Some(next_map));
    }

    #[test]
    fn roster_departure_revokes_only_the_departing_peer() {
        let mut hub = MemberControl::new(grant(3), &[6; 32], MemberSide::Coordinator);
        let active = bind(&mut hub, &[3, 4, 5, 6]);
        let mut member = MemberControl::new(grant(3), &[6; 32], MemberSide::Member);
        let mut frame = [0; 256];
        let mut members = [[0; 16]; 8];
        members[..5].copy_from_slice(&[[2; 16], [3; 16], [4; 16], [5; 16], [6; 16]]);
        let roster = Roster::new(4, [2; 16], members).unwrap();
        let len = hub.seal_roster(roster, &mut frame).unwrap();
        member.open_roster(&frame[..len]).unwrap();
        let mut introduce = |peer| {
            let id = PairIdentity {
                room: [1; 16],
                pair: [peer; 16],
                coordinator_generation: 1,
                roster_generation: 4,
                members: [[3; 16], [peer; 16]],
            };
            let intro = Introduction::new(id, Zeroizing::new([peer; 32]), 3000, [None; 4]).unwrap();
            let len = hub.seal_introduction(&intro, &mut frame).unwrap();
            member.open_introduction(&frame[..len], 1).unwrap()
        };
        let mut gone = introduce(4).into_session(1, [7; 16]).unwrap();
        let mut kept = introduce(5).into_session(1, [8; 16]).unwrap();
        let pending = introduce(6);
        members.copy_within(3..5, 2);
        members[4] = [0; 16];
        let next = Roster::new(5, [2; 16], members).unwrap();
        assert!(hub.seal_roster(next, &mut frame).is_none());
        active.lock().unwrap().remove(SeatId::from_raw(4).unwrap(), 5);
        let len = hub.seal_roster(next, &mut frame).unwrap();
        member.open_roster(&frame[..len]).unwrap();
        assert!(gone.probe(2).is_none());
        assert!(gone.seal_data(b"gone", &mut frame).is_none());
        assert!(kept.seal_data(b"kept", &mut frame).is_some());
        assert!(pending.into_session(2, [9; 16]).is_none());
        drop(member);
        assert!(kept.seal_data(b"closed", &mut frame).is_none());
    }

    #[test]
    fn intro_requires_recipient_roster_and_authentication_and_rejects_replay() {
        let id = PairIdentity {
            room: [1; 16],
            pair: [2; 16],
            coordinator_generation: 1,
            roster_generation: 4,
            members: [[3; 16], [4; 16]],
        };
        let intro = Introduction::new(id, Zeroizing::new([5; 32]), 3_000, [None; 4]).unwrap();
        let mut hub = MemberControl::new(grant(4), &[6; 32], MemberSide::Coordinator);
        let _active = bind(&mut hub, &[3, 4]);
        let mut member = MemberControl::new(grant(4), &[6; 32], MemberSide::Member);
        let mut other = MemberControl::new(grant(3), &[6; 32], MemberSide::Member);
        let mut frame = [0; INTRO_BYTES + CONTROL_OVERHEAD];
        assert!(hub.seal_introduction(&intro, &mut frame).is_none());
        let mut members = [[0; 16]; 8];
        members[..3].copy_from_slice(&[[2; 16], [3; 16], [4; 16]]);
        let roster = Roster::new(4, [2; 16], members).unwrap();
        let mut roster_frame = [0; ROSTER_BYTES + CONTROL_OVERHEAD];
        assert_eq!(
            hub.seal_roster(roster, &mut roster_frame),
            Some(roster_frame.len())
        );
        assert_eq!(hub.seal_introduction(&intro, &mut frame), Some(frame.len()));
        assert!(other.open_roster(&roster_frame).is_none());
        assert!(member.open_introduction(&frame, 100).is_none());
        assert_eq!(member.open_roster(&roster_frame), Some(roster));
        assert!(member.open_roster(&roster_frame).is_none());
        let mut altered = frame;
        altered[11] ^= 1;
        assert!(member.open_introduction(&altered, 100).is_none());
        let received = member.open_introduction(&frame, 100).unwrap();
        assert!(received.identity() == id);
        assert_eq!(received.until_ms(), 3_100);
        assert!(received.into_session(100, [9; 16]).is_some());
        assert!(member.open_introduction(&frame, 101).is_none());
        assert!(hub.seal_introduction(&intro, &mut frame).is_none());
    }
}
