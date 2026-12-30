//! Confidential control carried over an admitted member's room connection.

#[path = "member_control_admission.rs"]
mod admission;

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Mutex, Weak};

use super::roster_limits::{MAX_ROOM_MEMBERS, MAX_ROOM_PEERS};
use super::seats::SeatId;

use chacha20poly1305::{AeadInOut, ChaCha20Poly1305, KeyInit, Nonce, Tag};
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use super::authority::{AuthorityRoster, MemberId, Voter, VoterIdentity};
use super::authority_control::{Message, PAYLOAD_MAX as AUTHORITY_MESSAGE_MAX, PLANNED_ABORT};
use super::control::Grant;
use super::migration::{MigrationState, SNAPSHOT_BYTES};
use super::pair_session::PairSession;
use super::pairs::PairIdentity;
use super::relay::{Consent, ReleaseKey, ReturnNotice, Scope, RELAY_RELEASE_KIND, RELAY_RETURN_KIND, ROUTE_REPORT_KIND};
use super::relay::feedback::{MIN_INTERVAL_MS, RelayLegSample, ReleaseWindow, RouteReport, RouteReportV2, RELAY_RELEASE_BODY};

const HEADER_BYTES: usize = 16;
const TAG_BYTES: usize = 16;
pub(super) const CONTROL_MAGIC: &[u8; 5] = b"EDMI\x01";
const INTRO_BYTES: usize = 140;
pub(super) const INTRO_KIND: u8 = 1;
pub(super) const ROSTER_KIND: u8 = 2;
pub(super) const MIGRATION_KIND: u8 = 3;
pub(super) const ADDRESSES_KIND: u8 = 4;
const ADDRESSES_BYTES: usize = 8 + MAX_ROOM_MEMBERS * 4;
pub const ROSTER_ADDRESSES_FRAME_LEN: usize = ADDRESSES_BYTES + CONTROL_OVERHEAD;
pub(super) const VOTER_KEY_KIND: u8 = 5;
pub(super) const VOTER_ROSTER_KIND: u8 = 6;
pub(super) const AUTHORITY_KIND: u8 = 7;
pub(super) const SHADOW_READY_KIND: u8 = 8;
pub(super) const PLANNED_VOTER_ROSTER_KIND: u8 = 10;
pub(super) const CERTIFICATION_KIND: u8 = 11;
const ATTEMPT_BYTES: usize = 32;
const VOTER_ROSTER_BYTES: usize = 8 + MAX_ROOM_MEMBERS * 32;
pub const VOTER_KEY_FRAME_LEN: usize = 32 + CONTROL_OVERHEAD;
pub const VOTER_ROSTER_FRAME_LEN: usize = VOTER_ROSTER_BYTES + CONTROL_OVERHEAD;
pub const PLANNED_VOTER_ROSTER_FRAME_LEN: usize = VOTER_ROSTER_FRAME_LEN + ATTEMPT_BYTES;
const ROSTER_BYTES: usize = 8 + 16 + MAX_ROOM_MEMBERS * 16;
pub(super) const MAX_LIFETIME_MS: u32 = 12_000;
pub const CONTROL_OVERHEAD: usize = HEADER_BYTES + TAG_BYTES;
const LOCAL_ENDPOINT_KIND: u8 = 20;
pub const LOCAL_ENDPOINT_REPORT_BYTES: usize = CONTROL_OVERHEAD + 6;
pub const CONTROL_PAYLOAD_MAX: usize = 1_024;
pub const PAIR_CANDIDATES_MAX: usize = 4;

/// DESIGN-paths §4a (Ruling b'): at most this many volunteer lanes in a roster's resume list (the creator's lane
/// bound: one per other seat).
pub const RESUME_LANES_MAX: usize = MAX_ROOM_PEERS;
const RESUME_LANE_BYTES: usize = 6 + 20;
const RESUME_LANES_BYTES: usize = 1 + RESUME_LANES_MAX * RESUME_LANE_BYTES;
// The largest roster (eight members) with the full list fits the products' 512-byte roster frame (FFI bound).
const _: () = assert!(ROSTER_BYTES + RESUME_LANES_BYTES + CONTROL_OVERHEAD <= 512);

/// One volunteer lane a seated member may resume through: the volunteer and the id it knows the creator's
/// registration by.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResumeLane {
    pub volunteer: SocketAddrV4,
    pub id: [u8; 20],
}

/// The creator's current volunteer lanes for its seated members; empty means none.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ResumeLanes([Option<ResumeLane>; RESUME_LANES_MAX]);

impl ResumeLanes {
    pub fn new(lanes: impl IntoIterator<Item = ResumeLane>) -> Self {
        let mut list = Self::default();
        for (slot, lane) in list.0.iter_mut().zip(lanes) {
            *slot = Some(lane);
        }
        list
    }

    pub fn iter(&self) -> impl Iterator<Item = ResumeLane> + '_ {
        self.0.iter().flatten().copied()
    }

    fn encode(&self, out: &mut [u8; RESUME_LANES_BYTES]) -> usize {
        let mut count = 0;
        for lane in self.iter() {
            let at = 1 + count * RESUME_LANE_BYTES;
            out[at..at + 4].copy_from_slice(&lane.volunteer.ip().octets());
            out[at + 4..at + 6].copy_from_slice(&lane.volunteer.port().to_be_bytes());
            out[at + 6..at + RESUME_LANE_BYTES].copy_from_slice(&lane.id);
            count += 1;
        }
        // No lanes: no list at all, the roster frame as before (empty means none).
        if count == 0 {
            return 0;
        }
        out[0] = count as u8;
        1 + count * RESUME_LANE_BYTES
    }

    /// Exactly `count` lanes, each a usable volunteer with a non-zero id, none twice.
    fn decode(bytes: &[u8]) -> Option<Self> {
        let (&count, rest) = bytes.split_first()?;
        let count = usize::from(count);
        if count > RESUME_LANES_MAX || rest.len() != count * RESUME_LANE_BYTES {
            return None;
        }
        let mut list = Self::default();
        for (slot, lane) in list.0.iter_mut().zip(rest.as_chunks::<RESUME_LANE_BYTES>().0) {
            let ip = Ipv4Addr::new(lane[0], lane[1], lane[2], lane[3]);
            let port = u16::from_be_bytes([lane[4], lane[5]]);
            let id: [u8; 20] = lane[6..].try_into().ok()?;
            if ip.is_unspecified() || port == 0 || id == [0; 20] {
                return None;
            }
            *slot = Some(ResumeLane { volunteer: SocketAddrV4::new(ip, port), id });
        }
        let lanes: Vec<_> = list.iter().collect();
        if lanes.iter().enumerate().any(|(i, a)| lanes[..i].iter().any(|b| b.volunteer == a.volunteer || b.id == a.id)) {
            return None;
        }
        Some(list)
    }
}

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
    pub(super) cohort: Option<[u8; 32]>,
    pub(super) fenced: bool,
    pub(super) coordinator_key: Option<[u8; 32]>,
    registrations: [Option<VoterIdentity>; MAX_ROOM_PEERS],
    guests: [Option<(SeatId, [u8; 16])>; MAX_ROOM_PEERS],
    /// Ruling b': the creator's volunteer lanes for its seated members, and a count of their changes.
    resume_lanes: ResumeLanes,
    lanes_version: u64,
}

impl ActiveMembers {
    /// The creator's current volunteer lanes; a change reaches each member with its next roster frame.
    pub(super) fn set_resume_lanes(&mut self, lanes: ResumeLanes) {
        if lanes != self.resume_lanes {
            self.resume_lanes = lanes;
            self.lanes_version = self.lanes_version.wrapping_add(1);
        }
    }

    pub(super) fn seed_coordinator(&mut self, member: [u8; 16]) {
        self.coordinator = Some(member);
    }

    pub(super) fn coordinator(&self) -> Option<[u8; 16]> {
        self.coordinator
    }

    pub(super) fn add(&mut self, seat: SeatId, id: [u8; 16], generation: u64) {
        if let Some(slot) = self.guests.iter_mut().find(|slot| slot.is_none()) {
            *slot = Some((seat, id));
            self.generation = generation;
            self.cohort = None;
            self.addresses = None;
        }
    }

    /// The member id of a seated guest.
    #[allow(dead_code)] // DESIGN-paths §4a: the member and volunteer resume rows call this next
    pub(super) fn member_of(&self, seat: SeatId) -> Option<[u8; 16]> {
        self.guests.iter().flatten().find(|(held, _)| *held == seat).map(|(_, member)| *member)
    }

    pub(super) fn remove(&mut self, seat: SeatId, generation: u64) {
        for slot in &mut self.guests {
            if let Some((_, member)) = slot.filter(|(s, _)| *s == seat) {
                *slot = None;
                if let Some(key) = self.registrations.iter_mut()
                    .find(|key| key.is_some_and(|id| id.member == member))
                {
                    *key = None;
                }
            }
        }
        self.generation = generation;
        self.cohort = None;
        self.addresses = None;
    }

    pub(super) fn remaining_chair(&mut self, room: [u8; 16]) {
        if !self.fenced || self.guests.iter().any(Option::is_some) {
            return;
        }
        if let (Some(member), Some(verification_key)) = (self.coordinator, self.coordinator_key) {
            // No guest remains to carry a roster frame. This only supplies
            // the expected digest. A joint commit is still required.
            let chair = VoterIdentity { member, verification_key };
            self.cohort = AuthorityRoster::new(room, self.generation, &[chair])
                .map(|roster| roster.fingerprint());
        }
    }

    pub(super) fn certification_live(&self) -> [[u8; 16]; MAX_ROOM_MEMBERS] {
        let mut live = [[0; 16]; MAX_ROOM_MEMBERS];
        for (entry, (_, member)) in live.iter_mut().zip(self.guests.iter().flatten()) {
            *entry = *member;
        }
        live
    }

    pub(super) fn certification_roster(
        &self, room: [u8; 16], generation: u64, chair: VoterIdentity,
    ) -> Option<AuthorityRoster> {
        if self.fenced || self.coordinator.is_some_and(|old| old != chair.member)
            || self.coordinator_key.is_some_and(|key| key != chair.verification_key)
        {
            return None;
        }
        let mut voters = [chair; MAX_ROOM_MEMBERS];
        let mut count = 1;
        for (_, member) in self.guests.iter().flatten() {
            let key = self.registrations.iter().flatten().find(|key| key.member == *member)?;
            voters[count] = *key;
            count += 1;
        }
        voters[..count].sort_unstable_by_key(|key| key.member);
        AuthorityRoster::new(room, generation, &voters[..count])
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

pub const RELAY_INTENT_BYTES: usize = 17 + CONTROL_OVERHEAD;
pub const RELAY_CONSENT_BYTES: usize = 25 + CONTROL_OVERHEAD;
pub const RELAY_GRANT_BYTES: usize = super::relay::GRANT_PAYLOAD + CONTROL_OVERHEAD;
// Relay frames share the member-control sequence with recertification
// but must be opened by their own typed handlers.
pub(super) const RELAY_INTENT_KIND: u8 = 12;
pub(super) const RELAY_CONSENT_KIND: u8 = 13;
pub(super) const RELAY_ROUTE_KIND: u8 = 14;

pub(super) struct RelayControlScope {
    pub room: [u8; 16],
    pub term: u64,
    pub roster: Roster,
    pub member: MemberId,
}

#[derive(Default)]
struct RelayFeedbackTx {
    report: Option<(u64, RouteReport)>,
    report_v2: Option<(u64, u64, RouteReportV2)>,
    releases: ReleaseWindow,
}

impl MemberControl {
    pub(super) fn relay_feedback_scope(&self, side: MemberSide) -> Option<RelayControlScope> {
        let roster = self.roster?;
        if self.side != side || side == MemberSide::Coordinator && !self.is_current_relay_roster(roster) {
            return None;
        }
        let (local, remote) = self.authority_members()?;
        let member = if side == MemberSide::Member { local } else { remote };
        (member != roster.coordinator()).then_some(RelayControlScope {
            room: self.grant.room,
            term: self.grant.coordinator_generation,
            roster,
            member,
        })
    }

    pub(super) fn seal_relay_feedback(&mut self, kind: u8, body: &[u8], out: &mut [u8]) -> Option<usize> {
        self.seal(kind, body, out)
    }

    pub(super) fn open_relay_feedback<const N: usize>(&mut self, frame: &[u8], kind: u8) -> Option<[u8; N]> {
        let mut body = [0; N];
        let sequence = self.open(frame, kind, &mut body)?;
        // Consumed authenticated messages share the ordered EDMI sequence even
        // when local policy subsequently declines the report or release.
        self.rx = sequence;
        Some(body)
    }

    /// Samples come from existing direct traffic. Keep the sealed bytes across
    /// backpressure and queue them in order with other member controls.
    pub fn seal_route_report(
        &mut self, consent: Consent, rtt_ms: [u16; MAX_ROOM_MEMBERS],
        spare: u16, now: u64, out: &mut [u8],
    ) -> Option<usize> {
        if self.room_routing { return None; }
        let channel = self.relay_feedback_scope(MemberSide::Member)?;
        if !consent.belongs_to(&channel.roster, channel.room, channel.term) {
            return None;
        }
        let members = channel.roster.members();
        let own = members.binary_search(&channel.member).ok()?;
        let spare = if consent.allows(&channel.roster, channel.member) {
            spare.min(super::relay::FORWARD_LIMIT)
        } else {
            0
        };
        let report = RouteReport {
            term: channel.term, roster: channel.roster.generation(), revision: consent.revision,
            spare, rtt: rtt_ms,
        };
        if !report.valid_legs(own, members.len()) {
            return None;
        }
        if self.relay_feedback_tx.as_ref().and_then(|state| state.report).is_some_and(|(last, previous)| {
            now < last.saturating_add(MIN_INTERVAL_MS) || !report.changed(previous)
        }) {
            return None;
        }
        let len = self.seal_relay_feedback(ROUTE_REPORT_KIND, &report.encode(), out)?;
        self.relay_feedback_tx.get_or_insert_default().report = Some((now, report));
        Some(len)
    }

    /// A fresh gameplay measurement (or a withdrawal) may consume one
    /// existing report slot. An idle caller has nothing new to report.
    // Keep the existing caller signature for the sealed report.
    #[allow(clippy::too_many_arguments)]
    pub fn seal_route_report_v2(
        &mut self, consent: Consent, legs: [RelayLegSample; MAX_ROOM_MEMBERS],
        spare: u16, mean_ack_delay_ms: u16, sampled_at: u64, now: u64, out: &mut [u8],
    ) -> Option<usize> {
        if !self.room_routing || now.checked_sub(sampled_at)? > MIN_INTERVAL_MS {
            return None;
        }
        let channel = self.relay_feedback_scope(MemberSide::Member)?;
        if !consent.belongs_to(&channel.roster, channel.room, channel.term) {
            return None;
        }
        let members = channel.roster.members();
        let own = members.binary_search(&channel.member).ok()?;
        let row = RouteReportV2 {
            term: channel.term, roster: channel.roster.generation(), revision: consent.revision,
            spare: spare.min(super::relay::FORWARD_LIMIT), legs, mean_ack_delay_ms,
        };
        if !row.valid_legs(own, members.len()) || self.relay_feedback_tx.as_ref()
            .and_then(|state| state.report_v2).is_some_and(|(last, sample, previous)| {
                now < last.saturating_add(MIN_INTERVAL_MS) || sampled_at <= sample && row == previous
            })
        {
            return None;
        }
        let len = self.seal_relay_feedback(ROUTE_REPORT_KIND, &row.encode(), out)?;
        self.relay_feedback_tx.get_or_insert_default().report_v2 = Some((now, sampled_at, row));
        Some(len)
    }

    pub(super) fn seal_relay_release(
        &mut self, scope: Scope, local: MemberId, promoted: Option<u64>, now: u64, out: &mut [u8],
    ) -> Option<usize> {
        let channel = self.relay_feedback_scope(MemberSide::Member)?;
        let generation = channel.roster.generation();
        let current = scope.term == channel.term && (scope.roster == generation || promoted == Some(generation));
        let standby = scope.transfer != [0; 32] && Some(scope.term) == channel.term.checked_add(1)
            && scope.roster == generation;
        if (scope.room, local) != (channel.room, channel.member) || !(current || standby)
            || self.relay_feedback_tx.as_ref().is_some_and(|state| !state.releases.available(now))
        {
            return None;
        }
        let len = self.seal_relay_feedback(RELAY_RELEASE_KIND, &ReleaseKey::from_scope(scope).encode(), out)?;
        self.relay_feedback_tx.get_or_insert_default().releases.spend(now);
        Some(len)
    }

    pub fn open_relay_release_notice(&mut self, frame: &[u8]) -> Option<ReleaseKey> {
        self.relay_feedback_scope(MemberSide::Member)?;
        self.open_relay_feedback::<RELAY_RELEASE_BODY>(frame, RELAY_RELEASE_KIND).map(ReleaseKey::decode)
    }

    pub fn open_relay_return_notice(&mut self, frame: &[u8], now: u64) -> Option<ReturnNotice> {
        let channel = self.relay_feedback_scope(MemberSide::Member)?;
        if !self.room_routing() { return None; }
        let body = self.open_relay_feedback::<RELAY_RELEASE_BODY>(frame, RELAY_RETURN_KIND)?;
        ReturnNotice::new(ReleaseKey::decode(body), channel.term, channel.roster.generation(), now)
    }

    pub fn seal_relay_intent(&mut self, permit: bool, out: &mut [u8]) -> Option<usize> {
        if self.side != MemberSide::Member || self.authority_members().is_none() {
            return None;
        }
        let mut payload = [0; 17];
        payload[..8].copy_from_slice(&self.grant.coordinator_generation.to_be_bytes());
        payload[8..16].copy_from_slice(&self.roster?.generation().to_be_bytes());
        payload[16] = u8::from(permit);
        self.seal(RELAY_INTENT_KIND, &payload, out)
    }

    pub fn open_relay_intent(&mut self, frame: &[u8]) -> Option<super::relay::Intent> {
        let roster = self.roster?;
        let (_, member) = self.authority_members()?;
        if self.side != MemberSide::Coordinator || !self.is_current_relay_roster(roster) {
            return None;
        }
        let mut payload = [0; 17];
        let sequence = self.open(frame, RELAY_INTENT_KIND, &mut payload)?;
        if payload[..8] != self.grant.coordinator_generation.to_be_bytes()
            || payload[8..16] != roster.generation().to_be_bytes() || payload[16] > 1
        {
            return None;
        }
        self.rx = sequence;
        Some(super::relay::Intent::new(
            member, self.grant.room, self.grant.coordinator_generation, roster.generation(), payload[16] == 1,
        ))
    }

    pub fn seal_relay_consent(&mut self, consent: super::relay::Consent, out: &mut [u8]) -> Option<usize> {
        let roster = self.roster?;
        if self.side != MemberSide::Coordinator || !self.is_current_relay_roster(roster) {
            return None;
        }
        if !consent.belongs_to(&roster, self.grant.room, self.grant.coordinator_generation) {
            return None;
        }
        let mut payload = [0; 25];
        payload[..8].copy_from_slice(&self.grant.coordinator_generation.to_be_bytes());
        payload[8..16].copy_from_slice(&roster.generation().to_be_bytes());
        payload[16..24].copy_from_slice(&consent.revision.to_be_bytes());
        payload[24] = consent.mask;
        self.seal(RELAY_CONSENT_KIND, &payload, out)
    }

    pub fn open_relay_consent(&mut self, frame: &[u8]) -> Option<super::relay::Consent> {
        let roster = self.roster?;
        if self.side != MemberSide::Member || self.authority_members().is_none() {
            return None;
        }
        let mut payload = [0; 25];
        let sequence = self.open(frame, RELAY_CONSENT_KIND, &mut payload)?;
        if payload[..8] != self.grant.coordinator_generation.to_be_bytes()
            || payload[8..16] != roster.generation().to_be_bytes()
        {
            return None;
        }
        let revision = u64::from_be_bytes(payload[16..24].try_into().ok()?);
        let consent = super::relay::Consent::new(
            &roster, self.grant.room, self.grant.coordinator_generation, revision, payload[24],
        )?;
        self.rx = sequence;
        Some(consent)
    }

    pub(super) fn seal_relay_material(
        &mut self, payload: &[u8; super::relay::GRANT_PAYLOAD], out: &mut [u8],
    ) -> Option<usize> {
        if self.side != MemberSide::Coordinator || !self.is_current_relay_roster(self.roster?) {
            return None;
        }
        self.seal(RELAY_ROUTE_KIND, payload, out)
    }

    pub(super) fn open_relay_material(&self, frame: &[u8]) -> Option<(u64, Zeroizing<[u8; super::relay::GRANT_PAYLOAD]>)> {
        if self.side != MemberSide::Member || self.authority_members().is_none() {
            return None;
        }
        let mut payload = Zeroizing::new([0; super::relay::GRANT_PAYLOAD]);
        let sequence = self.open(frame, RELAY_ROUTE_KIND, &mut payload[..])?;
        Some((sequence, payload))
    }

    pub(super) fn commit_relay_material(&mut self, sequence: u64) {
        debug_assert!(sequence > self.rx);
        self.rx = sequence;
    }

    pub(super) fn relay_roster(&self) -> Option<Roster> {
        self.roster
    }

    /// Members of the authenticated relay roster (the room size the peak figures scale with).
    pub fn relay_members(&self) -> Option<usize> {
        self.roster.map(|roster| roster.members().len())
    }

    fn is_current_relay_roster(&self, roster: Roster) -> bool {
        let Some((seat, active)) = self.authority.as_ref() else { return false };
        let Some(active) = active.upgrade() else { return false };
        let Ok(current) = active.try_lock() else { return false };
        !current.fenced && current.matches(roster, *seat, self.grant.member)
    }
}


/// Sequences are local to one credential. Neither role may recreate a live
/// channel at sequence zero. Transfer this object with the room connection.
pub struct MemberControl {
    grant: Grant,
    side: MemberSide,
    authority: Option<(SeatId, Weak<Mutex<ActiveMembers>>)>,
    local_endpoint_report: bool,
    room_routing: bool,
    creator_links: bool,
    creator_pair_issued: bool,
    member_admission: bool,
    admission_owner: Option<Arc<()>>,
    admission_peer: Option<SocketAddrV4>,
    tx: u64,
    rx: u64,
    send: Zeroizing<[u8; 32]>,
    receive: Zeroizing<[u8; 32]>,
    roster: Option<Roster>,
    addresses: Option<RosterAddresses>,
    voter_key_sent: bool,
    voter_roster_seen: bool,
    planned_attempt: Option<[u8; 32]>,
    reachability_ask: Option<Box<ReachabilityAuthority>>,
    private_window: Option<Box<([u8; 32], u64)>>,
    former_chair_transfer: Option<[u8; 32]>,
    former_relay: Option<Box<FormerRelayTraffic>>,
    relay_feedback_tx: Option<Box<RelayFeedbackTx>>,
    cohort: Option<[u8; 32]>,
    latest_snapshot: Option<Arc<()>>,
    adopted: Arc<std::sync::atomic::AtomicBool>,
    introduced: [[u8; 16]; MAX_ROOM_PEERS],
    /// Ruling b': the creator's lanes version last sealed on this connection (coordinator side), and the lanes
    /// last opened (member side).
    lanes_sent: Option<u64>,
    resume_lanes: ResumeLanes,
    generation: Option<Arc<()>>,
    // Ownership stays with the authenticated connection. A removed member
    // can never regain an old lease, including on re-entry with the same ID.
    peers: [Option<PeerLease>; MAX_ROOM_PEERS],
}

struct ReachabilityAuthority {
    nonce: [u8; 16],
    live: Arc<()>,
}

struct FormerRelayTraffic {
    binding: super::relay::RouteBinding,
    pair: Option<Arc<()>>,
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
            local_endpoint_report: false,
            room_routing: false,
            creator_links: false,
            creator_pair_issued: false,
            member_admission: false,
            admission_owner: None,
            admission_peer: None,
            tx: 0,
            rx: 0,
            send,
            receive,
            roster: None,
            addresses: None,
            voter_key_sent: false,
            voter_roster_seen: false,
            planned_attempt: None,
            reachability_ask: None,
            private_window: None,
            former_chair_transfer: None,
            former_relay: None,
            relay_feedback_tx: None,
            cohort: None,
            latest_snapshot: None,
            adopted: Arc::default(),
            introduced: [[0; 16]; MAX_ROOM_PEERS],
            lanes_sent: None,
            resume_lanes: ResumeLanes::default(),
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

    pub(super) fn owns_snapshot(&self, snapshot: &Weak<()>) -> bool {
        self.side == MemberSide::Member
            && self.latest_snapshot.as_ref().is_some_and(|live| Arc::downgrade(live).ptr_eq(snapshot))
    }

    pub(super) fn check_live_coordinator(&self) -> Option<()> {
        let (seat, active) = self.authority.as_ref()?;
        let active = active.upgrade()?;
        let live = active.try_lock().ok()?;
        (self.side == MemberSide::Coordinator
            && live.matches(self.roster?, *seat, self.grant.member)).then_some(())
    }

    pub(super) fn former_chair_key(
        &mut self, scope: ([u8; 16], u64, u64), members: (MemberId, MemberId),
        attempt: [u8; 32], transfer: [u8; 32],
    ) -> Option<(MemberSide, Zeroizing<[u8; 32]>)> {
        let (room, term, generation) = scope;
        let (chair, next) = members;
        let roster = self.roster?;
        if self.grant.room != room || self.grant.coordinator_generation != term
            || self.grant.member != next || roster.coordinator != chair
            || roster.generation != generation || self.addresses.is_none()
            || self.planned_attempt != Some(attempt) || self.former_chair_transfer == Some(transfer)
        {
            return None;
        }
        let key = self.transfer_exporter(scope, (chair, next), attempt, transfer,
            b"multi/v6/former-chair/exporter", &[])?;
        self.former_chair_transfer = Some(transfer);
        Some((self.side, key))
    }

    pub(super) fn former_relay_leg_key(
        &self, scope: ([u8; 16], u64, u64), chair: MemberId, relay: MemberId,
        (attempt, transfer): ([u8; 32], [u8; 32]), binding: &[u8],
    ) -> Option<(MemberSide, Zeroizing<[u8; 32]>)> {
        let (room, term, generation) = scope;
        let roster = self.roster?;
        if self.grant.room != room || self.grant.coordinator_generation != term
            || self.grant.member != relay || roster.coordinator != chair
            || roster.generation != generation || self.addresses.is_none()
            || self.planned_attempt != Some(attempt)
        {
            return None;
        }
        if self.side == MemberSide::Coordinator && !self.is_current_relay_roster(roster) {
            return None;
        }
        let key = self.transfer_exporter(scope, (chair, relay), attempt, transfer,
            b"multi/v6/former-chair/relay-leg", binding)?;
        Some((self.side, key))
    }

    fn transfer_exporter(
        &self, (room, term, generation): ([u8; 16], u64, u64), (chair, peer): (MemberId, MemberId),
        attempt: [u8; 32], transfer: [u8; 32], label: &[u8], binding: &[u8],
    ) -> Option<Zeroizing<[u8; 32]>> {
        let mut input = Zeroizing::new([0u8; 64]);
        let (hub, member) = match self.side {
            MemberSide::Coordinator => (&self.send, &self.receive),
            MemberSide::Member => (&self.receive, &self.send),
        };
        input[..32].copy_from_slice(&hub[..]);
        input[32..].copy_from_slice(&member[..]);
        let mut key = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(&transfer), &input[..]).expand_multi_info(
            &[label, &room, &term.to_be_bytes(), &generation.to_be_bytes(), &attempt, &chair, &peer, binding],
            &mut key[..],
        ).ok()?;
        Some(key)
    }

    pub(super) fn set_former_relay(&mut self, binding: super::relay::RouteBinding) {
        self.former_relay = Some(Box::new(FormerRelayTraffic { binding, pair: None }));
    }

    pub(super) fn former_relay_pair(
        &mut self, binding: super::relay::RouteBinding, identity: super::pairs::PairIdentity,
        stamp: (u64, u64, u64), now: u64, entropy: &mut impl super::Entropy,
    ) -> Option<Box<super::pair_session::PairSession>> {
        let grant = self.grant;
        let relay = self.former_relay.as_ref()?;
        if binding != relay.binding || relay.pair.is_some() || grant.room != identity.room
            || grant.coordinator_generation != identity.coordinator_generation
            // The restored Grant precedes the first current-roster frame.
            || grant.roster_generation.checked_add(1) != Some(identity.roster_generation)
            || !identity.members.contains(&grant.member)
        {
            return None;
        }
        let local = match self.side {
            MemberSide::Member => grant.member,
            MemberSide::Coordinator => *identity.members.iter().find(|&&member| member != grant.member)?,
        };
        let secret = self.transfer_exporter((identity.room, identity.coordinator_generation, identity.roster_generation),
            (identity.members[0], identity.members[1]), binding.transfer, [0; 32],
            b"multi/v6/former-chair/relay-data", &binding.nonce)?;
        let live = Arc::new(());
        let pair = super::pair_session::PairSession::new_former_relay(
            identity, local, &secret, stamp, (now, Arc::downgrade(&live)), entropy,
        )?;
        self.former_relay.as_mut()?.pair = Some(live);
        Some(pair)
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
        let mut payload = [0; ROSTER_BYTES + RESUME_LANES_BYTES];
        payload[..ROSTER_BYTES].copy_from_slice(&roster.encode());
        // Only a member that offered member admission reads a frame longer than the plain roster; an older
        // one checks the exact length and would drop its roster whole. It gets the plain frame, as before.
        let lanes = if self.member_admission {
            current.resume_lanes.encode((&mut payload[ROSTER_BYTES..]).try_into().expect("fixed size"))
        } else {
            0
        };
        let len = self.seal(ROSTER_KIND, &payload[..ROSTER_BYTES + lanes], output)?;
        self.lanes_sent = Some(current.lanes_version);
        current.coordinator = Some(roster.coordinator);
        self.roster = Some(roster);
        self.addresses = None;
        self.voter_roster_seen = false;
        self.planned_attempt = None;
        self.former_chair_transfer = None;
        self.cohort = None;
        self.latest_snapshot = None;
        self.introduced = [[0; 16]; MAX_ROOM_PEERS];
        Some(len)
    }

    /// DESIGN-paths §4a (Ruling b'): reseal this connection's current roster when only the creator's volunteer
    /// lanes changed. The products call it on each pass; 0 bytes when nothing changed.
    pub fn reseal_lanes(&mut self, output: &mut [u8]) -> Option<usize> {
        // Never for a member that did not offer member admission: it has no lane list to refresh (`seal_roster`).
        let roster = self.roster.filter(|_| self.side == MemberSide::Coordinator && self.member_admission)?;
        let (seat, active) = self.authority.as_ref()?;
        let active = active.upgrade()?;
        let current = active.try_lock().ok()?;
        if self.lanes_sent == Some(current.lanes_version) || !current.matches(roster, *seat, self.grant.member) {
            return None;
        }
        let mut payload = [0; ROSTER_BYTES + RESUME_LANES_BYTES];
        payload[..ROSTER_BYTES].copy_from_slice(&roster.encode());
        let lanes = current.resume_lanes.encode((&mut payload[ROSTER_BYTES..]).try_into().expect("fixed size"));
        let version = current.lanes_version;
        drop(current);
        let len = self.seal(ROSTER_KIND, &payload[..ROSTER_BYTES + lanes], output)?;
        self.lanes_sent = Some(version);
        Some(len)
    }

    /// The creator's volunteer lanes from its last roster frame (empty: none).
    pub fn resume_lanes(&self) -> ResumeLanes {
        self.resume_lanes
    }

    pub fn open_roster(&mut self, frame: &[u8]) -> Option<Roster> {
        let body = frame.len().checked_sub(CONTROL_OVERHEAD)?;
        if self.side != MemberSide::Member || !(ROSTER_BYTES..=ROSTER_BYTES + RESUME_LANES_BYTES).contains(&body) {
            return None;
        }
        let mut payload = [0; ROSTER_BYTES + RESUME_LANES_BYTES];
        let sequence = self.open(frame, ROSTER_KIND, &mut payload[..body])?;
        let roster = Roster::decode(payload[..ROSTER_BYTES].try_into().ok()?)?;
        // A frame without a list (an older creator) carries none; a malformed list refuses the whole frame.
        let lanes = if body == ROSTER_BYTES {
            ResumeLanes::default()
        } else {
            ResumeLanes::decode(&payload[ROSTER_BYTES..body])?
        };
        // The same roster again carries only a new lane list: nothing else of the roster's state changes, and the
        // product sees no new roster.
        if self.roster == Some(roster) {
            self.rx = sequence;
            self.resume_lanes = lanes;
            return None;
        }
        if !self.next_roster(roster) {
            return None;
        }
        self.resume_lanes = lanes;
        self.rx = sequence;
        self.generation = Some(Arc::new(()));
        self.reachability_ask = None;
        for slot in &mut self.peers {
            if slot.as_ref().is_some_and(|(id, _)| !roster.contains(*id)) {
                *slot = None;
            }
        }
        self.roster = Some(roster);
        self.addresses = None;
        self.voter_roster_seen = false;
        self.planned_attempt = None;
        self.former_chair_transfer = None;
        self.cohort = None;
        self.latest_snapshot = None;
        self.introduced = [[0; 16]; MAX_ROOM_PEERS];
        Some(roster)
    }

    /// Bind the room server's virtual addresses to the committed member order.
    /// Every committed seat receives the same map for this roster generation.
    pub fn seal_addresses(
        &mut self, map: RosterAddresses, output: &mut [u8],
    ) -> Option<usize> {
        let roster = self.roster?;
        if self.side != MemberSide::Coordinator || self.addresses.is_some() || !map.matches(roster) {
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
        self.addresses = Some(map);
        Some(len)
    }

    /// A map applies to the current authenticated roster only.
    pub fn open_addresses(&mut self, frame: &[u8]) -> Option<RosterAddresses> {
        let roster = self.roster?;
        if self.side != MemberSide::Member || self.addresses.is_some() {
            return None;
        }
        let mut payload = [0; ADDRESSES_BYTES];
        let sequence = self.open(frame, ADDRESSES_KIND, &mut payload)?;
        let map = RosterAddresses::decode(payload);
        if !map.matches(roster) {
            return None;
        }
        self.rx = sequence;
        self.addresses = Some(map);
        Some(map)
    }

    /// Register the process-local voting key over the admitted member channel.
    pub fn seal_voter_key(&mut self, voter: &Voter, output: &mut [u8]) -> Option<usize> {
        let identity = voter.identity();
        if self.side != MemberSide::Member || self.voter_key_sent
            || voter.room() != self.grant.room || identity.member != self.grant.member
        {
            return None;
        }
        let len = self.seal(VOTER_KEY_KIND, &identity.verification_key, output)?;
        self.voter_key_sent = true;
        Some(len)
    }

    /// Read a key only from its committed seat. Later packets cannot change it.
    pub fn open_voter_key(&mut self, frame: &[u8]) -> Option<VoterIdentity> {
        if self.side != MemberSide::Coordinator {
            return None;
        }
        let mut verification_key = [0; 32];
        let sequence = self.open(frame, VOTER_KEY_KIND, &mut verification_key)?;
        let key = ed25519_dalek::VerifyingKey::from_bytes(&verification_key).ok()?;
        if key.is_weak() {
            return None;
        }
        let (seat, active) = self.authority.as_ref()?;
        let active = active.upgrade()?;
        let mut current = active.try_lock().ok()?;
        if !current.guests.contains(&Some((*seat, self.grant.member)))
            || current.registrations.iter().flatten().any(|id| {
                id.member == self.grant.member || id.verification_key == verification_key
            })
        {
            return None;
        }
        let identity = VoterIdentity { member: self.grant.member, verification_key };
        *current.registrations.iter_mut().find(|slot| slot.is_none())? = Some(identity);
        self.rx = sequence;
        Some(identity)
    }

    /// Send the proposed voting cohort for this exact committed member roster.
    /// Each guest key must come from that seat's authenticated registration.
    pub fn seal_voter_roster(
        &mut self, voters: &AuthorityRoster, coordinator: &Voter, output: &mut [u8],
    ) -> Option<usize> {
        self.seal_voter_roster_for(voters, coordinator, output, None)
    }

    pub(super) fn owns_roster(
        &self, active: &Arc<Mutex<ActiveMembers>>,
    ) -> bool {
        self.authority.as_ref().is_some_and(|(_, ours)| ours.ptr_eq(&Arc::downgrade(active)))
    }

    pub(super) fn seal_voter_roster_for(
        &mut self, voters: &AuthorityRoster, coordinator: &Voter, output: &mut [u8],
        attempt: Option<[u8; 32]>,
    ) -> Option<usize> {
        let roster = self.roster?;
        let chair = coordinator.identity();
        let arm = attempt.is_none();
        if self.side != MemberSide::Coordinator
            || (arm && self.voter_roster_seen)
            || attempt.is_some_and(|digest| digest == [0; 32] || self.planned_attempt == attempt)
            || coordinator.room() != self.grant.room || chair.member != roster.coordinator
            || voters.scope() != (self.grant.room, roster.generation)
            || !voters.members().eq(roster.members().iter().copied())
        {
            return None;
        }
        let (seat, active) = self.authority.as_ref()?;
        let active = active.upgrade()?;
        let mut current = active.try_lock().ok()?;
        if !current.matches(roster, *seat, self.grant.member)
            || (!arm && current.fenced)
            || current.cohort.is_some_and(|digest| digest != voters.fingerprint())
            || current.coordinator_key.is_some_and(|key| key != chair.verification_key)
            || !voters.voters().all(|id| {
                if id.member == chair.member {
                    id == chair
                } else {
                    current.registrations.contains(&Some(id))
                }
            })
        {
            return None;
        }
        let mut body = [0; VOTER_ROSTER_BYTES + ATTEMPT_BYTES];
        body[..8].copy_from_slice(&roster.generation.to_be_bytes());
        let (cohort_body, attempt_body) = body.split_at_mut(VOTER_ROSTER_BYTES);
        for (slot, id) in cohort_body[8..].as_chunks_mut::<32>().0.iter_mut().zip(voters.voters()) {
            *slot = id.verification_key;
        }
        let len = if let Some(digest) = attempt {
            attempt_body.copy_from_slice(&digest);
            self.seal(PLANNED_VOTER_ROSTER_KIND, &body, output)?
        } else {
            self.seal(VOTER_ROSTER_KIND, cohort_body, output)?
        };
        current.coordinator_key = Some(chair.verification_key);
        current.cohort = Some(voters.fingerprint());
        current.fenced = arm;
        if let Some(digest) = attempt {
            self.planned_attempt = Some(digest);
        } else {
            self.voter_roster_seen = true;
        }
        Some(len)
    }

    /// Authenticate the cohort against the current roster and our local key.
    /// After initial registration, the voter still requires a joint commit.
    pub fn open_voter_roster(&mut self, voter: &Voter, frame: &[u8]) -> Option<AuthorityRoster> {
        let roster = self.roster?;
        let planned = frame.len() == PLANNED_VOTER_ROSTER_FRAME_LEN;
        if self.side != MemberSide::Member || !self.voter_key_sent
            || (!planned && self.voter_roster_seen)
            || voter.room() != self.grant.room || voter.identity().member != self.grant.member
        {
            return None;
        }
        let mut body = [0; VOTER_ROSTER_BYTES + ATTEMPT_BYTES];
        let (sequence, attempt) = if planned {
            let sequence = self.open(frame, PLANNED_VOTER_ROSTER_KIND, &mut body)?;
            let digest = <[u8; 32]>::try_from(&body[VOTER_ROSTER_BYTES..]).ok()?;
            if digest == [0; 32] || self.planned_attempt == Some(digest) {
                return None;
            }
            (sequence, Some(digest))
        } else {
            (self.open(frame, VOTER_ROSTER_KIND, &mut body[..VOTER_ROSTER_BYTES])?, None)
        };
        let (generation, keys) = body[..VOTER_ROSTER_BYTES].split_first_chunk::<8>()?;
        let keys = keys.as_chunks::<32>().0;
        if u64::from_be_bytes(*generation) != roster.generation
            || keys[roster.count()..].iter().any(|key| *key != [0; 32])
        {
            return None;
        }
        let mut identities = [voter.identity(); MAX_ROOM_MEMBERS];
        for ((id, member), key) in identities.iter_mut().zip(roster.members()).zip(keys) {
            *id = VoterIdentity { member: *member, verification_key: *key };
        }
        if !identities[..roster.count()].contains(&voter.identity()) {
            return None;
        }
        let voters = AuthorityRoster::new(self.grant.room, roster.generation, &identities[..roster.count()])?;
        if planned && self.cohort.is_some_and(|old| old != voters.fingerprint()) {
            return None;
        }
        self.rx = sequence;
        if let Some(digest) = attempt {
            self.planned_attempt = Some(digest);
            self.reachability_ask = None;
            self.latest_snapshot = None;
        } else {
            self.voter_roster_seen = true;
        }
        self.cohort = Some(voters.fingerprint());
        Some(voters)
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

    /// Carry election control over the reliable admitted connection, including
    /// the same connection's replacement after a verified succession.
    pub fn seal_authority_message(&mut self, payload: &[u8], output: &mut [u8]) -> Option<usize> {
        let (local, _) = self.authority_members()?;
        let message = Message::decode(payload)?;
        if matches!(message.kind(), super::authority_control::TRANSITION_INSTALLED
            | super::authority_control::PLANNED_REACHABILITY_COLLECTION)
            || !message.matches_sender(self.grant.room, local, self.side == MemberSide::Coordinator)
            || !self.accepts_abort_reference(&message)
        {
            return None;
        }
        self.seal(AUTHORITY_KIND, payload, output)
    }

    pub(super) fn seal_shadow(
        &mut self, phase: u8, reserved: u64, transfer: &[u8; 32], boundary: &[u8; 32], output: &mut [u8],
    ) -> Option<usize> {
        let mut evidence = [0; 64];
        evidence[..32].copy_from_slice(transfer);
        evidence[32..].copy_from_slice(boundary);
        self.tx = self.tx.max(reserved);
        self.seal(SHADOW_READY_KIND - 1 + phase, &evidence, output)
    }

    pub(super) fn open_shadow(
        &mut self, phase: u8, floor: u64, transfer: &[u8; 32], boundary: &[u8; 32], frame: &[u8],
    ) -> Option<u64> {
        let mut evidence = [0; 64];
        let seq = self.open(frame, SHADOW_READY_KIND - 1 + phase, &mut evidence)?;
        if seq <= floor || evidence[..32] != *transfer || evidence[32..] != *boundary {
            return None;
        }
        self.rx = seq;
        Some(seq)
    }

    /// Collect a survivor report only from that exact existing member control.
    /// Try typed collectors before the general authority handler. A different
    /// authenticated kind on this channel remains available to its own handler.
    pub fn accept_installed_survivor(
        &mut self, frame: &[u8], installed: &mut super::shadow_control::InstalledSurvivors,
        workspace: &mut [u8],
    ) -> bool {
        if self.side != MemberSide::Coordinator {
            return false;
        }
        let kind = super::authority_control::PLANNED_INSTALLED;
        let Some((member, len)) = self.open_authority(frame, workspace, Some(kind)) else { return false };
        installed.record(member, &workspace[super::authority_control::HEADER_BYTES..len])
    }

    /// Consumes one report on this authenticated member connection.
    pub fn accept_reachability_report(
        &mut self, frame: &[u8], reports: &mut super::reachability::Reports, workspace: &mut [u8],
    ) -> bool {
        if self.side != MemberSide::Coordinator {
            return false;
        }
        let kind = super::authority_control::REACHABILITY_REPORT;
        // A transfer and a relay collection share this kind and control. Commit
        // only after the authenticated report matched its collection and voter.
        let Some((voter, len, sequence)) = self.inspect_authority(frame, workspace, Some(kind)) else { return false };
        let filed = super::reachability::Report::decode(&workspace[super::authority_control::HEADER_BYTES..len])
            .is_some_and(|report| reports.insert(voter, report));
        if filed {
            self.rx = sequence;
        } else {
            workspace[..len].zeroize();
        }
        filed
    }

    pub(super) fn seal_handover_reachability(
        &mut self, scope: super::reachability::Collection, chair: [u8; 16], out: &mut [u8],
    ) -> Option<usize> {
        let kind = super::authority_control::PLANNED_REACHABILITY_COLLECTION;
        let (local, _) = self.authority_members()?;
        if self.side != MemberSide::Coordinator || chair != local
            || self.planned_attempt != Some(super::planned_handover::Manifest::freeze_anchor(scope.nonce))
            || self.grant.room != scope.room || self.grant.coordinator_generation != scope.term
            || self.roster?.generation() != scope.roster_generation
        {
            return None;
        }
        let mut message = [0; super::reachability::CONTEXT_BYTES + super::authority_control::HEADER_BYTES];
        let len = Message::encode(kind, &scope.encode(), &mut message)?;
        self.seal(AUTHORITY_KIND, &message[..len], out)
    }

    /// Only a live admitted incumbent can arm an on-demand collection. A
    /// probe or an ordinary reachability ask is never sufficient to arm it.
    #[inline(never)]
    pub fn open_handover_reachability(
        &mut self, frame: &[u8], now_ms: u64,
    ) -> Option<super::reachability::HandoverAsk> {
        use super::reachability::{CONTEXT_BYTES, Collection, HandoverAsk};
        use super::authority_control::{HEADER_BYTES, PLANNED_REACHABILITY_COLLECTION};
        if self.side != MemberSide::Member {
            return None;
        }
        let mut plain = [0; CONTEXT_BYTES + HEADER_BYTES];
        let (incumbent, len, sequence) = self.inspect_authority(
            frame, &mut plain, Some(PLANNED_REACHABILITY_COLLECTION),
        )?;
        let scope = Collection::decode(&plain[HEADER_BYTES..len])?;
        let roster = self.roster?;
        if scope.term != self.grant.coordinator_generation || scope.roster_generation != roster.generation()
            || incumbent != roster.coordinator()
            || self.planned_attempt != Some(super::planned_handover::Manifest::freeze_anchor(scope.nonce))
            || self.reachability_ask.as_ref().is_some_and(|old| old.nonce == scope.nonce)
        {
            return None;
        }
        let authority = Box::new(ReachabilityAuthority { nonce: scope.nonce, live: Arc::new(()) });
        let ask = HandoverAsk::new(scope, self.grant.member, &roster, now_ms,
            Arc::downgrade(&authority.live))?;
        self.reachability_ask = Some(authority);
        self.rx = sequence;
        Some(ask)
    }

    pub fn open_authority_message(&mut self, frame: &[u8], output: &mut [u8]) -> Option<usize> {
        self.open_authority(frame, output, None).map(|(_, len)| len)
    }

    // Check the inner kind before spending the shared sequence. Ready and
    // Installed even have the same length on the same EDMI channel.
    fn open_authority(
        &mut self, frame: &[u8], output: &mut [u8], expected: Option<u8>,
    ) -> Option<([u8; 16], usize)> {
        let (remote, len, sequence) = self.inspect_authority(frame, output, expected)?;
        // A nonce Abort has already matched this EDMI 10. Revoke even a
        // retained ask and keep the nonce spent until a new attempt. Digest
        // Abort still requires the caller to match its verified manifest.
        if len == super::authority_control::HEADER_BYTES + 17
            && Message::decode(&output[..len]).is_some_and(|message| {
                message.kind() == PLANNED_ABORT && message.body().first() == Some(&0)
            })
        {
            let nonce = output[super::authority_control::HEADER_BYTES + 1..len].try_into().ok()?;
            self.reachability_ask = Some(Box::new(ReachabilityAuthority { nonce, live: Arc::new(()) }));
        }
        self.rx = sequence;
        Some((remote, len))
    }

    fn inspect_authority(
        &self, frame: &[u8], output: &mut [u8], expected: Option<u8>,
    ) -> Option<([u8; 16], usize, u64)> {
        let (_, remote) = self.authority_members()?;
        let len = frame.len().checked_sub(CONTROL_OVERHEAD)?;
        if len > AUTHORITY_MESSAGE_MAX {
            return None;
        }
        let plaintext = output.get_mut(..len)?;
        let sequence = self.open(frame, AUTHORITY_KIND, plaintext)?;
        if !Message::decode(plaintext).is_some_and(|message| {
            message.kind() != super::authority_control::TRANSITION_INSTALLED
                && expected.map_or(
                    message.kind() != super::authority_control::PLANNED_REACHABILITY_COLLECTION,
                    |kind| kind == message.kind(),
                )
                && message.matches_sender(self.grant.room, remote, self.side == MemberSide::Member)
                && self.accepts_abort_reference(&message)
        }) {
            plaintext.zeroize();
            return None;
        }
        Some((remote, len, sequence))
    }

    fn accepts_abort_reference(&self, message: &Message<'_>) -> bool {
        if message.kind() != PLANNED_ABORT {
            return true;
        }
        let Some(attempt) = self.planned_attempt else { return false };
        match message.body() {
            [0, nonce @ ..] => <[u8; 16]>::try_from(nonce).is_ok_and(|nonce| {
                super::planned_handover::Manifest::freeze_anchor(nonce) == attempt
            }),
            // The caller owns the verified manifest and knows whether it has accepted Retire.
            [1, ..] => true,
            _ => false,
        }
    }

    pub(super) fn certification_host_member(&self) -> Option<[u8;16]> {
        (self.side == MemberSide::Coordinator).then_some(self.authority_members()?.1)
    }

    pub(super) fn certification_bound_member(&self, seat: SeatId) -> Option<[u8;16]> {
        let (bound, owner) = self.authority.as_ref()?;
        (self.side == MemberSide::Coordinator && *bound == seat && owner.strong_count() != 0)
            .then_some(self.grant.member)
    }

    pub(super) fn certification_departure_member(&self, seat: SeatId) -> Option<[u8;16]> {
        let member = self.certification_host_member()?;
        (self.certification_bound_member(seat) == Some(member)).then_some(member)
    }

    pub(super) fn seal_certification_host(
        &mut self, payload: &[u8], departure: Option<&super::certification::DepartureVote>, output: &mut [u8],
    ) -> Option<usize> {
        use super::authority_control::{PRIOR_COHORT, TRANSITION_CERTIFICATE, TRANSITION_PROPOSAL};
        let message = Message::decode(payload)?;
        if self.side != MemberSide::Coordinator || !(matches!(message.kind(), PRIOR_COHORT | TRANSITION_PROPOSAL)
            || departure.is_none() && message.kind() == TRANSITION_CERTIFICATE)
        {
            return None;
        }
        self.seal(CERTIFICATION_KIND, payload, output)
    }

    pub(super) fn accept_certification_host(
        &mut self, frame: &[u8], departure: Option<&super::certification::DepartureVote>, output: &mut [u8],
        accept: impl FnOnce(Message<'_>) -> bool,
    ) -> Option<()> {
        use super::authority_control::{TRANSITION_INSTALLED, TRANSITION_VOTE};
        if self.side != MemberSide::Coordinator {
            return None;
        }
        let (member, permit_ack) = match departure {
            None => (self.certification_host_member()?, true),
            Some(token) => (self.certification_bound_member(token.seat)?, false),
        };
        let len = frame.len().checked_sub(CONTROL_OVERHEAD)?;
        if len > AUTHORITY_MESSAGE_MAX {
            return None;
        }
        let plain = output.get_mut(..len)?;
        let sequence = self.open(frame, CERTIFICATION_KIND, plain)?;
        let message = Message::decode(plain)?;
        if !(message.kind() == TRANSITION_VOTE || permit_ack && message.kind() == TRANSITION_INSTALLED)
            || !message.matches_sender(self.grant.room, member, false) || !accept(message)
        {
            return None;
        }
        self.rx = sequence;
        Some(())
    }

    /// One member-side certification receive on its authenticated chair
    /// channel. Leave handling permits a vote but never installs authority.
    pub fn receive_certification(
        &mut self, state: &mut super::certification::CertificationMember, voter: &mut Voter,
        leaving: bool, now: u64, frame: &[u8], scratch: &mut [u8],
    ) -> bool {
        use super::authority_control::{PRIOR_COHORT, TRANSITION_CERTIFICATE, TRANSITION_PROPOSAL};
        let Some(roster) = self.roster else { return false; };
        if self.side != MemberSide::Member || self.grant.room != voter.room()
            || self.grant.member != voter.identity().member
        {
            return false;
        }
        let Some(len) = frame.len().checked_sub(CONTROL_OVERHEAD).filter(|len| *len <= AUTHORITY_MESSAGE_MAX) else {
            return false;
        };
        let Some(plain) = scratch.get_mut(..len) else { return false; };
        let Some(sequence) = self.open(frame, CERTIFICATION_KIND, plain) else { return false; };
        let Some(message) = Message::decode(plain) else { return false; };
        if !matches!(message.kind(), PRIOR_COHORT | TRANSITION_PROPOSAL | TRANSITION_CERTIFICATE)
            || !message.matches_sender(self.grant.room, roster.coordinator(), true)
            || !state.read(message, &roster, leaving, voter, now)
        {
            return false;
        }
        self.rx = sequence;
        true
    }

    pub fn send_certification(
        &mut self, state: &mut super::certification::CertificationMember, output: &mut [u8],
        plaintext: &mut [u8], scratch: &mut [u8], submit: impl FnOnce(&[u8]) -> bool,
    ) -> bool {
        if self.side != MemberSide::Member {
            return false;
        }
        let Some(len) = state.response(plaintext, scratch) else { return false; };
        let Some((local, _)) = self.authority_members() else { return false; };
        let plaintext = &plaintext[..len];
        if !Message::decode(plaintext).is_some_and(|msg| msg.matches_sender(self.grant.room, local, false)) {
            return false;
        }
        let Some(len) = self.seal(CERTIFICATION_KIND, plaintext, output) else { return false; };
        if !submit(&output[..len]) {
            return false;
        }
        state.response_dispatched();
        true
    }

    fn authority_members(&self) -> Option<([u8; 16], [u8; 16])> {
        let roster = self.roster?;
        let member = self.grant.member;
        let coordinator = roster.coordinator;
        match self.side {
            MemberSide::Member => roster.contains(member).then_some((member, coordinator)),
            MemberSide::Coordinator => {
                let (seat, active) = self.authority.as_ref()?;
                let active = active.upgrade()?;
                let current = active.try_lock().ok()?;
                (current.coordinator == Some(coordinator)
                    && current.guests.contains(&Some((*seat, member))))
                    .then_some((coordinator, member))
            }
        }
    }

    /// The roster update and introduction travel on the same reliable,
    /// ordered room channel. The receiver rejects any earlier generation.
    pub fn seal_introduction(&mut self, intro: &Introduction, output: &mut [u8]) -> Option<usize> {
        if self.side != MemberSide::Coordinator || !intro.matches(self.grant, self.roster?, false) {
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

    /// Install the creator's end of the same PAIR introduction. The
    /// per-admission peer token cannot be recreated on a roster revision.
    #[inline(never)]
    pub fn seal_own_introduction(
        &mut self, intro: &Introduction, now_ms: u64, challenge: [u8; 16], output: &mut [u8],
    ) -> Option<(usize, PairSession)> {
        if self.creator_pair_issued || !self.creator_links() {
            return None;
        }
        let channel = self.relay_feedback_scope(MemberSide::Coordinator)?;
        if !intro.matches(self.grant, channel.roster, true)
            || intro.other(channel.member) != Some(channel.roster.coordinator())
        {
            return None;
        }
        let index = self.introduction_slot(intro)?;
        let pos = self.peers.iter().position(Option::is_none)?;
        let live = Arc::new(());
        let mut pair = PairSession::new(
            intro.identity, channel.roster.coordinator(), &intro.secret, challenge,
            now_ms.checked_add(u64::from(intro.lifetime_ms))?, intro.lifetime_ms, Arc::downgrade(&live),
        )?;
        pair.enable_route_sampling();
        pair.mark_creator_pair();
        let length = self.seal(INTRO_KIND, &intro.encode()[..], output)?;
        self.peers[pos] = Some((channel.member, live));
        self.introduced[index] = channel.roster.coordinator();
        self.creator_pair_issued = true;
        Some((length, pair))
    }

    pub fn open_introduction(&mut self, frame: &[u8], now_ms: u64) -> Option<ReceivedIntroduction> {
        if self.side != MemberSide::Member || frame.len() != INTRO_BYTES + CONTROL_OVERHEAD {
            return None;
        }
        let mut payload = Zeroizing::new([0; INTRO_BYTES]);
        let sequence = self.open(frame, INTRO_KIND, &mut payload[..])?;
        let intro = Introduction::decode(&payload)?;
        let roster = self.roster?;
        let creator_pair = intro.identity.members.contains(&roster.coordinator());
        if !intro.matches(self.grant, roster, self.creator_links())
            || (creator_pair && self.creator_pair_issued)
        {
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
        self.creator_pair_issued |= creator_pair;
        self.rx = sequence;
        Some(ReceivedIntroduction {
            generation,
            peer,
            intro,
            member: self.grant.member,
            until_ms,
            room_routing: self.room_routing,
            creator_pair,
        })
    }

    /// Replicate one snapshot over the existing admitted member channel.
    /// The receiver cannot use it to admit until it has a current lease.
    pub(super) fn seal_migration(&mut self, snapshot: &MigrationState, output: &mut [u8]) -> Option<usize> {
        if self.side != MemberSide::Coordinator || !self.migration_matches(snapshot) {
            return None;
        }
        let (seat, active) = self.authority.as_ref()?;
        let active = active.upgrade()?;
        let live = active.try_lock().ok()?;
        if !live.matches(self.roster?, *seat, self.grant.member) {
            return None;
        }
        if snapshot.planned_only() && snapshot.planned_attempt() != self.planned_attempt {
            return None;
        }
        self.seal(MIGRATION_KIND, &snapshot.encode()[..], output)
    }

    pub fn open_migration(&mut self, frame: &[u8]) -> Option<MigrationState> {
        self.open_migration_inner(frame, None)
    }

    /// A private snapshot must have a local monotonic receive time. An
    /// authenticated resend of the same attempt cannot move that deadline.
    pub fn open_migration_at(&mut self, frame: &[u8], now: u64) -> Option<MigrationState> {
        self.open_migration_inner(frame, Some(now))
    }

    fn open_migration_inner(&mut self, frame: &[u8], now: Option<u64>) -> Option<MigrationState> {
        if self.side != MemberSide::Member || frame.len() != SNAPSHOT_BYTES + CONTROL_OVERHEAD {
            return None;
        }
        let mut bytes = Zeroizing::new([0; SNAPSHOT_BYTES]);
        let sequence = self.open(frame, MIGRATION_KIND, &mut bytes[..])?;
        let mut snapshot = MigrationState::decode(&bytes)?;
        if !self.migration_matches(&snapshot) {
            return None;
        }
        if snapshot.planned_only() {
            let attempt = self.planned_attempt?;
            snapshot.bind_planned_attempt(attempt);
            if snapshot.private_transfer() {
                let now = now?;
                let first_seen = self.private_window.as_deref().filter(|(old, _)| *old == attempt)
                    .map_or(now, |(_, first_seen)| *first_seen);
                let until = first_seen.checked_add(super::driver::PLANNED_TRANSFER_MS)?;
                if now < first_seen || now >= until {
                    return None;
                }
                snapshot.bind_private_window(first_seen, until);
                if self.private_window.as_deref().is_none_or(|(old, _)| *old != attempt) {
                    self.private_window = Some(Box::new((attempt, first_seen)));
                }
            }
        }
        let current = Arc::new(());
        snapshot.bind_cohort(self.cohort?, Arc::downgrade(&current));
        snapshot.planned_chair = Some(self.roster?.coordinator);
        snapshot.share_adoption(self.adopted.clone());
        self.latest_snapshot = Some(current);
        self.rx = sequence;
        Some(snapshot)
    }

    pub(super) fn migration_binding(&self) -> Option<(Roster, RosterAddresses)> {
        Some((self.roster?, self.addresses?))
    }

    fn migration_matches(&self, snapshot: &MigrationState) -> bool {
        let Some((roster, addresses)) = self.migration_binding() else { return false; };
        let (room, term, generation) = snapshot.scope();
        room == self.grant.room && term == self.grant.coordinator_generation
            && generation == roster.generation()
            && snapshot.capacity() == self.grant.capacity
            && snapshot.transfer_policy() == self.grant.transfer_policy
            && snapshot.members().iter().flatten().map(|route| (route.member, route.virtual_ip))
                .eq(roster.members().iter().copied().zip(addresses.addresses))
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

    pub(super) fn with_room_routing(mut self, enabled: bool) -> Self {
        self.room_routing = enabled;
        self
    }

    pub fn room_routing(&self) -> bool {
        self.room_routing
    }

    pub(super) fn with_creator_links(mut self, enabled: bool) -> Self {
        self.creator_links = enabled;
        self
    }

    #[cfg(test)]
    pub(super) fn set_creator_links_for_fixture(&mut self) {
        self.creator_links = true;
    }

    pub fn creator_links(&self) -> bool {
        self.room_routing && self.creator_links
    }

    pub(super) fn with_member_admission(mut self, enabled: bool) -> Self {
        self.member_admission = enabled;
        self
    }

    /// An authenticated offer that allows new admission messages on this control.
    pub fn member_admission(&self) -> bool {
        self.member_admission
    }

    pub(super) fn with_local_endpoint_report(mut self, enabled: bool) -> Self {
        self.local_endpoint_report = enabled;
        self
    }

    pub(super) fn expects_local_endpoint_report(&self) -> bool {
        self.local_endpoint_report
    }

    /// The first member-to-coordinator record is carried only in the
    /// challenge-bound application Join. It must precede the live control.
    pub(super) fn seal_local_endpoint(
        &mut self, endpoint: SocketAddrV4,
    ) -> Option<[u8; LOCAL_ENDPOINT_REPORT_BYTES]> {
        if self.side != MemberSide::Member || !self.local_endpoint_report || self.tx != 0
            || !super::local_pair::valid_endpoint(endpoint)
        {
            return None;
        }
        let mut body = Zeroizing::new([0; 6]);
        body[..4].copy_from_slice(&endpoint.ip().octets());
        body[4..].copy_from_slice(&endpoint.port().to_be_bytes());
        let mut wire = [0; LOCAL_ENDPOINT_REPORT_BYTES];
        self.seal(LOCAL_ENDPOINT_KIND, &body[..], &mut wire)?;
        Some(wire)
    }

    /// Call only after verifying the Join's proof over the sealed trailer.
    /// A failed open leaves the incoming sequence available for a valid Join.
    pub(super) fn open_local_endpoint(&mut self, wire: &[u8]) -> Option<SocketAddrV4> {
        if self.side != MemberSide::Coordinator || !self.local_endpoint_report || self.rx != 0
            || self.authority.is_some()
        {
            return None;
        }
        let mut body = Zeroizing::new([0; 6]);
        let sequence = self.open(wire, LOCAL_ENDPOINT_KIND, &mut body[..])?;
        let ip = Ipv4Addr::from(<[u8; 4]>::try_from(&body[..4]).ok()?);
        let port = u16::from_be_bytes(body[4..].try_into().ok()?);
        let endpoint = SocketAddrV4::new(ip, port);
        if sequence != 1 || !super::local_pair::valid_endpoint(endpoint) {
            return None;
        }
        self.rx = sequence;
        Some(endpoint)
    }

    fn seal(&mut self, kind: u8, payload: &[u8], output: &mut [u8]) -> Option<usize> {
        if payload.len() > CONTROL_PAYLOAD_MAX || output.len() < payload.len() + CONTROL_OVERHEAD {
            return None;
        }
        let sequence = self.tx.checked_add(1)?;
        let (header, tail) = output.split_at_mut(HEADER_BYTES);
        header[..5].copy_from_slice(CONTROL_MAGIC);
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
        if &header[..5] != CONTROL_MAGIC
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
    members: [[u8; 16]; MAX_ROOM_MEMBERS],
}

impl Roster {
    pub fn new(generation: u64, coordinator: [u8; 16], members: [[u8; 16]; MAX_ROOM_MEMBERS]) -> Option<Self> {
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
        let mut members = [[0; 16]; MAX_ROOM_MEMBERS];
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
    pub addresses: [Ipv4Addr; MAX_ROOM_MEMBERS],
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

    fn matches(&self, grant: Grant, roster: Roster, creator_links: bool) -> bool {
        self.identity.room == grant.room
            && self.identity.coordinator_generation == grant.coordinator_generation
            && self.identity.roster_generation == roster.generation
            && self.identity.members.into_iter().all(|member| roster.contains(member))
            && self.identity.members.contains(&grant.member)
            && (!self.identity.members.contains(&roster.coordinator)
                || creator_links && self.candidates.iter().all(Option::is_none))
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
    room_routing: bool,
    creator_pair: bool,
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
        let mut pair = PairSession::new(
            self.intro.identity,
            self.member,
            &self.intro.secret,
            challenge,
            self.until_ms,
            self.intro.lifetime_ms,
            self.peer,
        )?;
        if self.room_routing { pair.enable_route_sampling(); }
        if self.creator_pair { pair.mark_creator_pair(); }
        Some(pair)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_roster_and_address_bodies_keep_eight_wire_slots() {
        for count in [4, 8] {
            let members = std::array::from_fn(|index| {
                if index < count { [index as u8 + 1; 16] } else { [0; 16] }
            });
            let roster = Roster::new(19, [1; 16], members).unwrap();
            let mut roster_bytes = [0; 152];
            roster_bytes[7] = 19;
            roster_bytes[8..24].fill(1);

            let mut addresses = [Ipv4Addr::UNSPECIFIED; 8];
            let mut address_bytes = [0; 40];
            address_bytes[7] = 19;
            for (index, address) in addresses[..count].iter_mut().enumerate() {
                let member = index as u8 + 1;
                let roster_offset = 24 + 16 * index;
                roster_bytes[roster_offset..roster_offset + 16].fill(member);
                let ip = [192, 0, 2, member];
                *address = Ipv4Addr::from(ip);
                let address_offset = 8 + 4 * index;
                address_bytes[address_offset..address_offset + 4].copy_from_slice(&ip);
            }
            assert_eq!(roster.encode(), roster_bytes);
            let map = RosterAddresses { generation: 19, addresses };
            assert_eq!(map.encode(), address_bytes);
        }
    }

    // Independent ChaCha20-Poly1305 vectors. Fix the test sending key to
    // isolate the complete EDMI framing from the unrelated grant KDF.
    #[test]
    fn legacy_sealed_roster_and_map_bytes() {
        let frames: [[u8; 256]; 2] = [
            [
                0x45, 0x44, 0x4d, 0x49, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
                0xa2, 0x65, 0xce, 0xe4, 0xd8, 0x5f, 0x11, 0xa1, 0xea, 0x46, 0xca, 0xd6, 0x44, 0x19, 0x68, 0xa3,
                0x7f, 0x0b, 0xef, 0x8a, 0x6d, 0x06, 0x2b, 0xca, 0x86, 0x5c, 0x43, 0xa1, 0xcf, 0xaf, 0x8d, 0xf5,
                0x23, 0x20, 0xb2, 0x10, 0x63, 0xdd, 0x22, 0xfc, 0x3c, 0x5c, 0x34, 0x1b, 0x6e, 0xf1, 0x52, 0xf7,
                0xaa, 0x7d, 0x07, 0x73, 0x16, 0x96, 0x40, 0x18, 0x73, 0x3f, 0xc0, 0xcd, 0x1b, 0x9d, 0xc0, 0x3b,
                0x82, 0xdf, 0xa7, 0x79, 0xe0, 0x54, 0x15, 0x18, 0x54, 0x7b, 0xc6, 0xf0, 0x66, 0x08, 0x3e, 0xfc,
                0x1c, 0x7e, 0xbb, 0x50, 0x39, 0xea, 0x25, 0x91, 0x8d, 0x97, 0xbc, 0xb8, 0xf0, 0x0c, 0xce, 0x5c,
                0x89, 0x68, 0xe9, 0x42, 0x2e, 0x2f, 0xaf, 0xaa, 0x0d, 0xc6, 0x99, 0x83, 0x5a, 0x82, 0x5d, 0xa1,
                0x50, 0x9b, 0x00, 0x09, 0x00, 0x97, 0x36, 0xd2, 0x2f, 0x76, 0x3e, 0x31, 0x70, 0x62, 0x4c, 0xc5,
                0x2a, 0x09, 0x58, 0x46, 0x26, 0xfb, 0xfe, 0xad, 0xe6, 0x1a, 0x01, 0x8e, 0xc2, 0x0f, 0x0e, 0x04,
                0x7f, 0x2b, 0x31, 0x0d, 0x2c, 0xf2, 0x22, 0xd9, 0x71, 0xec, 0x58, 0x6f, 0x87, 0xf4, 0xa1, 0xf9,
                0x7a, 0xb9, 0x86, 0xd6, 0x68, 0x57, 0x4c, 0x21, 0x45, 0x44, 0x4d, 0x49, 0x01, 0x04, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x9b, 0x39, 0x7c, 0x93, 0x30, 0x26, 0xcb, 0xc5,
                0xd7, 0x61, 0xb7, 0x2b, 0x0a, 0xd8, 0xdb, 0x08, 0xff, 0x22, 0x51, 0xbf, 0x76, 0xba, 0x78, 0x8e,
                0xac, 0xaf, 0x8a, 0xf1, 0x4f, 0xf9, 0x87, 0x43, 0xc2, 0x0e, 0xe1, 0x54, 0x7e, 0x3a, 0xd3, 0x90,
                0x6d, 0x5b, 0x64, 0x45, 0xe5, 0xd4, 0x5c, 0xfa, 0x43, 0x58, 0x35, 0x81, 0xca, 0xeb, 0xa5, 0x42,
            ],
            [
                0x45, 0x44, 0x4d, 0x49, 0x01, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01,
                0x76, 0xfe, 0xd0, 0xe4, 0xca, 0x81, 0x83, 0x6a, 0x7e, 0xa6, 0x91, 0x9b, 0x81, 0xee, 0xd5, 0xca,
                0x87, 0xab, 0x53, 0xf1, 0x80, 0xe6, 0x26, 0xd1, 0x18, 0xdd, 0xa0, 0x8b, 0x70, 0x1e, 0xd8, 0x00,
                0x41, 0x5e, 0xa6, 0x86, 0x2d, 0x16, 0x65, 0x5e, 0x9d, 0x08, 0xde, 0x1c, 0x17, 0x86, 0xb4, 0x0f,
                0x40, 0x9c, 0xc2, 0x4e, 0xb4, 0x3e, 0xc4, 0x28, 0x4a, 0x3c, 0x35, 0x71, 0xfc, 0x83, 0xb0, 0x1f,
                0x71, 0x7f, 0xe4, 0xb3, 0x51, 0x00, 0xcb, 0x91, 0xe5, 0x9a, 0xde, 0x82, 0xfb, 0x2a, 0xd3, 0xaf,
                0x5c, 0x18, 0xc7, 0xa6, 0xde, 0x4e, 0xd8, 0x18, 0x74, 0x79, 0xd9, 0xa2, 0xb1, 0xa4, 0xe0, 0x35,
                0x83, 0x86, 0x1b, 0x2a, 0x0d, 0x49, 0x47, 0xaa, 0x37, 0x6b, 0xe3, 0x1d, 0x49, 0x80, 0x2b, 0xd5,
                0xf6, 0x68, 0xc3, 0x80, 0x24, 0x95, 0xd3, 0xc5, 0x3f, 0x7b, 0xed, 0x12, 0xfd, 0x78, 0x31, 0xe2,
                0xe9, 0x83, 0xa1, 0x75, 0x97, 0xd0, 0x8e, 0x38, 0x50, 0xf6, 0xda, 0x06, 0xed, 0x94, 0x07, 0x94,
                0x7f, 0xed, 0x4a, 0x9b, 0x58, 0x3f, 0x94, 0x57, 0xe2, 0x4c, 0x58, 0xbc, 0x14, 0x4b, 0xe2, 0xfd,
                0xf3, 0x6c, 0x48, 0x52, 0x42, 0xc7, 0xd4, 0x35, 0x45, 0x44, 0x4d, 0x49, 0x01, 0x04, 0x00, 0x00,
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x02, 0x56, 0x6f, 0x6d, 0x67, 0x33, 0xe4, 0xd8, 0x75,
                0x36, 0xc9, 0xee, 0x7c, 0x97, 0xec, 0x2a, 0x7b, 0x75, 0xf1, 0x42, 0x58, 0x26, 0x31, 0x76, 0x2d,
                0xd0, 0xda, 0xd2, 0x7c, 0x0c, 0x8d, 0x49, 0x36, 0xda, 0xbb, 0x46, 0x5f, 0xe7, 0x06, 0x97, 0xce,
                0x25, 0x0e, 0xa2, 0xd5, 0x1b, 0x84, 0x31, 0xf0, 0x38, 0x27, 0x64, 0xff, 0x71, 0x8d, 0x5a, 0x2b,
            ],
        ];
        for (count, expected) in [4u8, 8].into_iter().zip(frames) {
            let mut credential = grant(2);
            credential.capacity = count;
            let mut hub = MemberControl::new(credential, &[6; 32], MemberSide::Coordinator);
            hub.send.fill(count);
            let guests: Vec<_> = (2..=count).collect();
            let _active = bind(&mut hub, &guests);
            let mut members = [[0; 16]; 8];
            let mut addresses = [Ipv4Addr::UNSPECIFIED; 8];
            for id in 1..=count {
                let index = usize::from(id - 1);
                members[index].fill(id);
                addresses[index] = Ipv4Addr::new(192, 0, 2, id);
            }
            let roster = Roster::new(4, [1; 16], members).unwrap();
            let map = RosterAddresses { generation: 4, addresses };
            let mut out = [0xff; 256];
            assert_eq!(hub.seal_roster(roster, &mut out[..184]), Some(184));
            assert_eq!(hub.seal_addresses(map, &mut out[184..]), Some(72));
            assert_eq!(out, expected);
        }
    }

    fn grant(member: u8) -> Grant {
        Grant {
            room: [1; 16],
            member: [member; 16],
            coordinator_generation: 1,
            roster_generation: 2,
            capacity: 8,
            transfer_policy: Default::default(),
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

    fn lane(last: u8, id: u8) -> ResumeLane {
        ResumeLane { volunteer: SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, last), 4000), id: [id; 20] }
    }

    /// A member that did not offer member admission (an older build) reads only the plain roster frame and
    /// drops a longer one whole. It gets its roster as before, and never a lane list or a refresh of one.
    #[test]
    fn a_member_without_member_admission_gets_the_plain_roster_frame() {
        let mut hub = MemberControl::new(grant(3), &[6; 32], MemberSide::Coordinator);
        let active = bind(&mut hub, &[3]);
        let mut ids = [[0; 16]; 8];
        ids[..2].copy_from_slice(&[[2; 16], [3; 16]]);
        let roster = Roster::new(4, [2; 16], ids).unwrap();
        active.lock().unwrap().set_resume_lanes(ResumeLanes::new([lane(1, 7)]));
        let mut frame = [0; 512];
        let n = hub.seal_roster(roster, &mut frame).unwrap();
        assert_eq!(n, ROSTER_BYTES + CONTROL_OVERHEAD, "the frame an older member can read");
        active.lock().unwrap().set_resume_lanes(ResumeLanes::new([lane(1, 7), lane(2, 8)]));
        assert!(hub.reseal_lanes(&mut frame).is_none(), "and no refresh for it");
    }

    /// Ruling b': the creator's volunteer lanes ride the roster frame. A change without a roster change is resealed
    /// on the same roster; the member takes the new list and reports no new roster to the product.
    #[test]
    fn resume_lanes_ride_the_roster_and_a_lane_change_reseals_it() {
        let mut hub = MemberControl::new(grant(3), &[6; 32], MemberSide::Coordinator).with_member_admission(true);
        let active = bind(&mut hub, &[3]);
        let mut guest = MemberControl::new(grant(3), &[6; 32], MemberSide::Member);
        let mut ids = [[0; 16]; 8];
        ids[..2].copy_from_slice(&[[2; 16], [3; 16]]);
        let roster = Roster::new(4, [2; 16], ids).unwrap();
        active.lock().unwrap().set_resume_lanes(ResumeLanes::new([lane(1, 7)]));
        let mut frame = [0; 512];
        let n = hub.seal_roster(roster, &mut frame).unwrap();
        assert_eq!(n, ROSTER_BYTES + 1 + RESUME_LANE_BYTES + CONTROL_OVERHEAD);
        assert_eq!(guest.open_roster(&frame[..n]), Some(roster));
        assert_eq!(guest.resume_lanes(), ResumeLanes::new([lane(1, 7)]));
        assert!(hub.reseal_lanes(&mut frame).is_none(), "nothing changed");

        // The lane list changes, the roster does not.
        active.lock().unwrap().set_resume_lanes(ResumeLanes::new([lane(1, 7), lane(2, 8)]));
        let n = hub.reseal_lanes(&mut frame).unwrap();
        assert!(hub.reseal_lanes(&mut frame[..]).is_none(), "once per change");
        assert_eq!(guest.open_roster(&frame[..n]), None, "no new roster for the product");
        assert_eq!(guest.resume_lanes(), ResumeLanes::new([lane(1, 7), lane(2, 8)]));
        assert_eq!(guest.roster, Some(roster));
        assert!(guest.open_roster(&frame[..n]).is_none());

        // Empty means none: the frame is the plain roster frame and replaces the cached list.
        active.lock().unwrap().set_resume_lanes(ResumeLanes::default());
        let n = hub.reseal_lanes(&mut frame).unwrap();
        assert_eq!(n, ROSTER_BYTES + CONTROL_OVERHEAD);
        guest.open_roster(&frame[..n]);
        assert_eq!(guest.resume_lanes().iter().count(), 0);

    }

    /// Ruling b': a list from anyone but the creator, or a malformed one, is ignored and keeps the cached list.
    #[test]
    fn a_resume_list_from_a_non_creator_or_malformed_is_ignored() {
        let mut hub = MemberControl::new(grant(3), &[6; 32], MemberSide::Coordinator).with_member_admission(true);
        let active = bind(&mut hub, &[3]);
        let mut guest = MemberControl::new(grant(3), &[6; 32], MemberSide::Member);
        let mut ids = [[0; 16]; 8];
        ids[..2].copy_from_slice(&[[2; 16], [3; 16]]);
        let roster = Roster::new(4, [2; 16], ids).unwrap();
        active.lock().unwrap().set_resume_lanes(ResumeLanes::new([lane(1, 7)]));
        let mut frame = [0; 512];
        let n = hub.seal_roster(roster, &mut frame).unwrap();
        guest.open_roster(&frame[..n]).unwrap();

        // Another member's control (its own keys and direction) cannot pass a list as the creator's.
        let mut other = MemberControl::new(grant(4), &[6; 32], MemberSide::Member);
        let mut payload = [0; ROSTER_BYTES + RESUME_LANES_BYTES];
        payload[..ROSTER_BYTES].copy_from_slice(&roster.encode());
        let lanes = ResumeLanes::new([lane(9, 9)]).encode((&mut payload[ROSTER_BYTES..]).try_into().unwrap());
        let n = other.seal(ROSTER_KIND, &payload[..ROSTER_BYTES + lanes], &mut frame).unwrap();
        assert!(guest.open_roster(&frame[..n]).is_none());
        let n = guest.seal(ROSTER_KIND, &payload[..ROSTER_BYTES + lanes], &mut frame).unwrap();
        assert!(guest.open_roster(&frame[..n]).is_none(), "its own direction");
        assert_eq!(guest.resume_lanes(), ResumeLanes::new([lane(1, 7)]));

        // Malformed from the creator: a count past the bound, a zero id, the same volunteer twice.
        for bad in [
            {
                let mut body = payload;
                body[ROSTER_BYTES] = (RESUME_LANES_MAX + 1) as u8;
                (body, ROSTER_BYTES + lanes)
            },
            {
                let mut body = payload;
                body[ROSTER_BYTES + 1 + 6..ROSTER_BYTES + 1 + RESUME_LANE_BYTES].fill(0);
                (body, ROSTER_BYTES + lanes)
            },
            {
                let mut body = payload;
                let n = ResumeLanes::encode(
                    &ResumeLanes([Some(lane(9, 9)), Some(lane(9, 8)), None, None, None, None, None]),
                    (&mut body[ROSTER_BYTES..]).try_into().unwrap(),
                );
                (body, ROSTER_BYTES + n)
            },
        ] {
            let n = hub.seal(ROSTER_KIND, &bad.0[..bad.1], &mut frame).unwrap();
            assert!(guest.open_roster(&frame[..n]).is_none());
            assert_eq!(guest.resume_lanes(), ResumeLanes::new([lane(1, 7)]));
        }
    }

    enum RelayExercise {
        Reliable,
        StreamRecovery,
        StreamHandover,
    }

    #[test]
    fn authenticated_relay_grant_proves_both_hops_and_recovers_through_the_hub() {
        exercise_authenticated_relay(RelayExercise::Reliable);
    }

    #[test]
    fn authenticated_relay_stream_has_one_delivery_and_held_route_recovers() {
        exercise_authenticated_relay(RelayExercise::StreamRecovery);
    }

    #[test]
    fn relay_stream_drains_once_while_handover_is_pending() {
        exercise_authenticated_relay(RelayExercise::StreamHandover);
    }

    fn exercise_authenticated_relay(exercise: RelayExercise) {
        use crate::secure::{
            authority::{LeaseAttempt, RosterTransition},
            migration::MemberRoute,
            pair_handover::RetainedPairs,
            pair_session::{PAIR_OVERHEAD, PairPacket},
            pairs::Transport,
            planned_handover::{PlannedHandover, Preparation, Retirement},
            relay::{AllocationPool, FrameClass, MAX_FRAME, MAX_INNER, Promotion, RelayForwarder, RouteOption, Standby},
            shadow_control::ShadowPhase,
        };

        let room = [1; 16];
        let [chair, a_id, b_id, c_id] = [2, 3, 4, 5].map(|id| [id; 16]);
        let mut members = [[0; 16]; 8];
        members[..4].copy_from_slice(&[chair, a_id, b_id, c_id]);
        let roster = Roster::new(4, chair, members).unwrap();
        let mut wire = [0; 544];
        let controls = |id: u8, wire: &mut [u8]| {
            let mut host = MemberControl::new(grant(id), &[id; 32], MemberSide::Coordinator);
            let live = bind(&mut host, &[3, 4, 5]);
            let mut member = MemberControl::new(grant(id), &[id; 32], MemberSide::Member);
            let len = host.seal_roster(roster, wire).unwrap();
            assert_eq!(member.open_roster(&wire[..len]), Some(roster));
            (host, member, live)
        };
        let (mut a_host, mut a_control, _a_live) = controls(3, &mut wire);
        let (mut b_host, mut b_control, _b_live) = controls(4, &mut wire);
        let (mut c_host, mut c_control, _c_live) = controls(5, &mut wire);
        let mut pool = AllocationPool::new(roster, room, 1, 4).unwrap();
        let options = [RouteOption { relay: c_id, leg_rtt_ms: [8, 9], spare_bytes_per_second: 16_000 }];
        let mut random = |out: &mut [u8]| { out.fill(19); Ok(()) };
        assert!(pool.allocate([a_id, b_id], &options, &mut random).is_none());
        let len = c_control.seal_relay_intent(true, &mut wire).unwrap();
        let intent = c_host.open_relay_intent(&wire[..len]).unwrap();
        assert_eq!(pool.record_intent(intent), Some(true));
        let slot = pool.allocate([a_id, b_id], &options, &mut random).unwrap();
        let serial = pool.allocation_serial(slot).unwrap();
        let consent = |host: &mut MemberControl, member: &mut MemberControl, wire: &mut [u8]| {
            let len = host.seal_relay_consent(pool.consent(), wire).unwrap();
            member.open_relay_consent(&wire[..len]).unwrap()
        };
        let a_consent = consent(&mut a_host, &mut a_control, &mut wire);
        let b_consent = consent(&mut b_host, &mut b_control, &mut wire);
        let c_consent = consent(&mut c_host, &mut c_control, &mut wire);

        let live = Arc::new(());
        let pair = |members: [[u8; 16]; 2], incarnation: u8| {
            let identity = PairIdentity {
                room, pair: [incarnation; 16], coordinator_generation: 1, roster_generation: 4, members,
            };
            [0, 1].map(|side| PairSession::new(
                identity, members[side], &[incarnation; 32], [20 + side as u8; 16], 1000, 1000,
                Arc::downgrade(&live),
            ).unwrap())
        };
        let [mut a_pair, mut b_pair] = pair([a_id, b_id], 7);
        let [mut a_c, mut c_a] = pair([a_id, c_id], 8);
        let [mut b_c, mut c_b] = pair([b_id, c_id], 9);
        let [a, b, c] = [1, 2, 3].map(|last| SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, last), 1));
        let prove_direct = |left: &mut PairSession, right: &mut PairSession, l_addr, r_addr| {
            let probe = left.probe(1).unwrap();
            let answer = right.receive_probe(l_addr, &probe, 2).unwrap().reply.unwrap();
            let confirm = left.receive_probe(r_addr, &answer, 3).unwrap().reply.unwrap();
            let confirmed = right.receive_probe(l_addr, &confirm, 4).unwrap().reply.unwrap();
            assert!(left.receive_probe(r_addr, &confirmed, 5).unwrap().established.is_some());
            let mut switch = [0; PAIR_OVERHEAD + 16];
            let mut output = [0; 64];
            let len = left.offer_direct(&mut switch).unwrap();
            let Some(PairPacket::AcceptedOffer(offer)) = right.open(Transport::Hub, &switch[..len], &mut output)
                else { panic!("direct offer"); };
            let len = right.acknowledge_direct(offer, &mut switch).unwrap();
            assert_eq!(left.open(Transport::Hub, &switch[..len], &mut output), Some(PairPacket::DirectActive));
            let len = right.offer_direct(&mut switch).unwrap();
            let Some(PairPacket::AcceptedOffer(offer)) = left.open(Transport::Hub, &switch[..len], &mut output)
                else { panic!("reverse direct offer"); };
            let len = left.acknowledge_direct(offer, &mut switch).unwrap();
            assert_eq!(right.open(Transport::Hub, &switch[..len], &mut output), Some(PairPacket::DirectActive));
            assert!(left.relay_leg().is_some() && right.relay_leg().is_some());
        };
        prove_direct(&mut a_c, &mut c_a, a, c);
        prove_direct(&mut b_c, &mut c_b, b, c);
        let a_c_route = a_c.successor_route().unwrap();
        let c_a_route = c_a.successor_route().unwrap();
        assert!(a_pair.relay_leg().is_none() && b_pair.relay_leg().is_none());

        let len = pool.seal_grant(slot, &mut a_host, &mut wire).unwrap();
        let mut a_path = a_pair.open_relay_grant(&mut a_control, a_consent, &wire[..len], 6, &mut random).unwrap();
        let len = pool.seal_grant(slot, &mut b_host, &mut wire).unwrap();
        let mut b_path = b_pair.open_relay_grant(&mut b_control, b_consent, &wire[..len], 6, &mut random).unwrap();
        let len = pool.seal_grant(slot, &mut c_host, &mut wire).unwrap();
        let mut relay = RelayForwarder::new(c_id);
        assert!(relay.install(&mut c_control, c_consent, &wire[..len]).is_none());
        relay.set_consent(true);
        assert!(relay.install(&mut c_control, c_consent, &wire[..len]).is_some());
        let current_nonce = a_path.grant_nonce();
        assert!(current_nonce != [0; 16] && b_path.grant_nonce() == current_nonce);
        assert!(relay.grant_nonce(false) == Some(current_nonce) && relay.grant_nonce(true).is_none());

        let mut outbound = [0; MAX_FRAME];
        let mut forwarded = [0; MAX_FRAME];
        let mut scratch = [0; MAX_FRAME];
        assert!(a_path.seal_stream(&mut a_pair, (&roster, a_consent), a_c.relay_leg().unwrap(),
            b"unproved", 7, &mut outbound).is_none());
        let (destination, mut size) = a_path.prove((&roster, a_consent), a_c.relay_leg().unwrap(), 7, &mut outbound).unwrap();
        assert_eq!(destination, c);
        for step in 0..4 {
            let (source, target) = if step % 2 == 0 { (a, b) } else { (b, a) };
            let legs = [c_a.relay_leg().unwrap(), c_b.relay_leg().unwrap()];
            assert!(relay.receive((&roster, c_consent), legs, source, &outbound[..size], false));
            let len = relay.dispatch((&roster, c_consent), legs, 8 + step, &mut scratch, false,
                |endpoint, frame| {
                    assert_eq!(endpoint, target);
                    forwarded[..frame.len()].copy_from_slice(frame);
                    true
                },
            ).unwrap();
            let (path, leg, consent) = if target == a {
                (&mut a_path, &mut a_c, a_consent)
            } else {
                (&mut b_path, &mut b_c, b_consent)
            };
            let reply = path.open_proof(
                (&roster, consent), leg.relay_leg().unwrap(), (c, &forwarded[..len]), 8 + step,
                &mut outbound,
            ).unwrap();
            if step < 3 { size = reply.unwrap(); } else { assert!(reply.is_none()); }
        }
        assert!(a_path.proved() && b_path.proved());
        if matches!(exercise, RelayExercise::StreamRecovery) {
            let legs = [c_a.relay_leg().unwrap(), c_b.relay_leg().unwrap()];
            let mut forward = |source, now, wire: &[u8], output: &mut [u8]| {
                relay.forward_stream((&roster, c_consent), legs, (source, wire), now, &mut scratch,
                    |endpoint, frame| {
                        assert_eq!(endpoint, if source == a { b } else { a });
                        output[..frame.len()].copy_from_slice(frame);
                        true
                    },
                )
            };
            let a_state = (&roster, a_consent);
            let b_state = (&roster, b_consent);
            let mut inner = [0; MAX_INNER];
            let mut plaintext = [0; 1024];
            a_path.heard_for_fixture(); // the announcement exchange has its own cases (Ruling 1345)
            let (_, size) = a_path.seal_stream(&mut a_pair, a_state, a_c.relay_leg().unwrap(),
                b"game", 20, &mut outbound).unwrap();
            assert!(forward(b, 20, &outbound[..size], &mut forwarded).is_none());
            let len = forward(a, 20, &outbound[..size], &mut forwarded).unwrap();
            let mut tampered = forwarded;
            tampered[len - 1] ^= 1;
            for (source, wire) in [(a, &forwarded[..len]), (c, &tampered[..len])] {
                assert!(b_path.open_stream(&mut b_pair, b_state, b_c.relay_leg().unwrap(),
                    (source, wire, 21), (&mut inner, &mut plaintext)).is_none());
            }
            assert_eq!(b_path.open_stream(&mut b_pair, b_state, b_c.relay_leg().unwrap(),
                (c, &forwarded[..len], 21), (&mut inner, &mut plaintext)), Some(4));
            assert_eq!(&plaintext[..4], b"game");
            assert!(b_pair.open_at(Transport::Hub, &inner[..size - 64], &mut plaintext, 21).is_none());
            assert!(b_path.open_stream(&mut b_pair, b_state, b_c.relay_leg().unwrap(),
                (c, &forwarded[..len], 22), (&mut inner, &mut plaintext)).is_none());
            let (_, size) = b_path.stream_ack(&mut b_pair, b_state, b_c.relay_leg().unwrap(),
                22, &mut outbound).unwrap();
            let len = forward(b, 22, &outbound[..size], &mut forwarded).unwrap();
            assert_eq!(a_path.open_stream(&mut a_pair, a_state, a_c.relay_leg().unwrap(),
                (c, &forwarded[..len], 22), (&mut inner, &mut plaintext)), Some(0));
            assert!(a_path.stream_ack(&mut a_pair, a_state, a_c.relay_leg().unwrap(),
                23, &mut outbound).is_none());

            // The sender's allowance (Ruling 1346): what is left after the first copy, in large copies. 990 B leaves a
            // remainder under one copy but enough for the five probes and the resumed copy below.
            let max_payload = [0; 990];
            let left = crate::secure::relay::STREAM_FORWARD_LIMIT as usize - (4 + 156);
            let fills = left / (990 + 156);
            assert!(left % (990 + 156) >= 5 * 156 + 7 + 156);
            for _ in 0..fills {
                assert!(a_path.seal_stream(&mut a_pair, a_state, a_c.relay_leg().unwrap(),
                    &max_payload, 30, &mut outbound).is_some());
            }
            assert!(a_path.seal_stream(&mut a_pair, a_state, a_c.relay_leg().unwrap(),
                &max_payload, 30, &mut outbound).is_none());
            assert_eq!(a_path.stream_budget_dropped(), 1);
            assert!(a_path.seal_stream(&mut a_pair, a_state, a_c.relay_leg().unwrap(),
                b"held", 280, &mut outbound).is_none());
            assert_eq!(a_path.stream_budget_dropped(), 1);
            assert_eq!(a_pair.stream_holds(), 1);
            for at in [280, 343, 406, 469] {
                assert!(a_path.stream_ack(&mut a_pair, a_state, a_c.relay_leg().unwrap(),
                    at, &mut outbound).is_some());
            }
            for at in [530, 718] {
                assert!(a_path.stream_ack(&mut a_pair, a_state, a_c.relay_leg().unwrap(),
                    at, &mut outbound).is_none());
            }
            // A held path remains proved and can probe in the slower turns.
            let (_, size) = a_path.stream_ack(&mut a_pair, a_state, a_c.relay_leg().unwrap(),
                719, &mut outbound).unwrap();
            let len = forward(a, 719, &outbound[..size], &mut forwarded).unwrap();
            assert_eq!(b_path.open_stream(&mut b_pair, b_state, b_c.relay_leg().unwrap(),
                (c, &forwarded[..len], 720), (&mut inner, &mut plaintext)), Some(0));
            // 1 DATA + `fills` DATA + 5 probes. A declined seal consumed no sequence.
            assert_eq!(u64::from_be_bytes(inner[24..32].try_into().unwrap()), 1 + fills as u64 + 5);
            let (_, size) = b_path.stream_ack(&mut b_pair, b_state, b_c.relay_leg().unwrap(),
                721, &mut outbound).unwrap();
            let len = forward(b, 721, &outbound[..size], &mut forwarded).unwrap();
            assert_eq!(a_path.open_stream(&mut a_pair, a_state, a_c.relay_leg().unwrap(),
                (c, &forwarded[..len], 721), (&mut inner, &mut plaintext)), Some(0));
            assert!(a_pair.stream_last_progress().is_none() && b_pair.direct_evidence().is_none());
            let (_, size) = a_path.seal_stream(&mut a_pair, a_state, a_c.relay_leg().unwrap(),
                b"resumed", 722, &mut outbound).unwrap();
            let len = forward(a, 722, &outbound[..size], &mut forwarded).unwrap();
            assert_eq!(b_path.open_stream(&mut b_pair, b_state, b_c.relay_leg().unwrap(),
                (c, &forwarded[..len], 723), (&mut inner, &mut plaintext)), Some(7));
            prove_direct(&mut a_pair, &mut b_pair, a, b);
            assert!(b_pair.open_at(Transport::Direct(a), &inner[..size - 64], &mut plaintext, 724).is_none());
            let (_, size) = a_pair.seal_stream(b"direct", &mut outbound, 725).unwrap();
            assert_eq!(u64::from_be_bytes(outbound[24..32].try_into().unwrap()), 1 + fills as u64 + 7);
            assert_eq!(b_pair.open_at(Transport::Direct(a), &outbound[..size], &mut plaintext, 726),
                Some(PairPacket::Stream(6)));
            assert!(a_path.seal_stream(&mut a_pair, (&roster, crate::secure::relay::Consent::disabled()),
                a_c.relay_leg().unwrap(), b"revoked", 727, &mut outbound).is_none());
            assert_eq!(relay.stream_stats().forwarded, 5);
            return;
        }
        let lifetime = Arc::new(());
        let voter = |id: MemberId| Voter::new(room, id, &mut |out: &mut [u8]| {
            out.fill(id[0]); Ok(())
        }).unwrap();
        let [mut chair_voter, mut a_voter, mut b_voter, mut c_voter] = [chair, a_id, b_id, c_id].map(voter);
        let predecessor = AuthorityRoster::new(room, 4,
            &[chair_voter.identity(), a_voter.identity(), b_voter.identity(), c_voter.identity()]).unwrap();
        let successors = AuthorityRoster::new(room, 5,
            &[a_voter.identity(), b_voter.identity(), c_voter.identity()]).unwrap();
        let mut routes = [None; 8];
        for (index, member) in roster.members().iter().enumerate() {
            routes[index] = Some(MemberRoute {
                member: *member, virtual_ip: Ipv4Addr::new(10, 0, 0, index as u8 + 1),
            });
        }
        let mut snapshot = MigrationState::new((room, 1, 4), 4, None, routes).unwrap();
        snapshot.restrict_to_planned();
        snapshot.planned_chair = Some(chair);
        snapshot.bind_cohort(predecessor.fingerprint(), Arc::downgrade(&lifetime));
        let plan = PlannedHandover {
            predecessor: &predecessor, survivors: &successors, candidate: a_id, manifest: [23; 32],
        };
        let body = plan.retirement_body(&snapshot, &chair_voter).unwrap();
        let prepare = Preparation::sign(body, &chair_voter);
        let mut follower_snapshot = MigrationState::decode(&snapshot.encode()).unwrap();
        follower_snapshot.planned_chair = Some(chair);
        follower_snapshot.bind_cohort(predecessor.fingerprint(), Arc::downgrade(&lifetime));

        let drain = |a_pair: &mut PairSession, b_pair: &mut PairSession, wire: &mut [u8]| {
            let transfer = |sender: &mut PairSession, receiver: &mut PairSession, wire: &mut [u8]| {
                let (mark, len) = sender.handover_frame(wire).unwrap();
                assert!(sender.handover_queued(mark));
                assert!(receiver.receive_handover(&wire[..len]));
            };
            for _ in 0..2 {
                transfer(a_pair, b_pair, wire);
                transfer(b_pair, a_pair, wire);
            }
        };
        if matches!(exercise, RelayExercise::StreamHandover) {
            let mut in_flight = [[0; MAX_FRAME]; 2];
            let legs = [c_a.relay_leg().unwrap(), c_b.relay_leg().unwrap()];
            a_path.heard_for_fixture();
            let lengths = in_flight.each_mut().map(|pending| {
                let (_, size) = a_path.seal_stream(&mut a_pair, (&roster, a_consent),
                    a_c.relay_leg().unwrap(), b"old term", 20, &mut outbound).unwrap();
                relay.forward_stream((&roster, c_consent), legs, (a, &outbound[..size]), 21,
                    &mut scratch, |target, frame| {
                        assert_eq!(target, b);
                        pending[..frame.len()].copy_from_slice(frame);
                        true
                    },
                ).unwrap()
            });
            let mut a_owner = RetainedPairs::prepare(&snapshot, &plan, &prepare).unwrap();
            let mut b_owner = RetainedPairs::prepare(&follower_snapshot, &plan, &prepare).unwrap();
            assert!(b_pair.begin_handover(&b_owner));
            assert!(b_pair.handover_pending() && !a_pair.handover_pending());
            let mut inner = [0; MAX_INNER];
            let mut plain = [0; 128];
            assert_eq!(b_path.open_stream(&mut b_pair, (&roster, b_consent), b_c.relay_leg().unwrap(),
                (c, &in_flight[0][..lengths[0]], 22), (&mut inner, &mut plain)), Some(8),
                "current relay stream dropped during pending handover");
            assert_eq!(&plain[..8], b"old term");
            assert!(b_path.open_stream(&mut b_pair, (&roster, b_consent), b_c.relay_leg().unwrap(),
                (c, &in_flight[0][..lengths[0]], 22), (&mut inner, &mut plain)).is_none(),
                "pending handover admitted a replay");

            assert!(b_path.seal_stream(&mut b_pair, (&roster, b_consent), b_c.relay_leg().unwrap(),
                b"new send while pending", 22, &mut outbound).is_none());
            assert!(b_path.stream_ack(&mut b_pair, (&roster, b_consent), b_c.relay_leg().unwrap(),
                22, &mut outbound).is_none());
            assert!(a_pair.begin_handover(&a_owner));
            drain(&mut a_pair, &mut b_pair, &mut wire);
            let retire = Retirement::sign(body, &chair_voter);
            assert!(a_owner.accept_retirement(&snapshot, &plan, &retire));
            assert!(b_owner.accept_retirement(&follower_snapshot, &plan, &retire));
            assert!(a_pair.install_handover(&mut a_owner) && b_pair.install_handover(&mut b_owner));
            assert_eq!(b_pair.identity().coordinator_generation, 2);
            // Frame 1 has never reached this endpoint, so replay protection
            // alone cannot account for the rejection after install.
            for index in 0..2 {
                assert!(b_path.open_stream(&mut b_pair, (&roster, b_consent), b_c.relay_leg().unwrap(),
                    (c, &in_flight[index][..lengths[index]], 23), (&mut inner, &mut plain)).is_none());
            }
            return;
        }

        let sequence = a_pair.stage_relay_data(b"accepted only once").unwrap();
        let (_, immutable) = a_pair.next_relay().unwrap();
        let (_, size) = a_path.wrap_frame(&a_pair, (&roster, a_consent), a_c.relay_leg().unwrap(),
            FrameClass::Data, immutable, &mut outbound).unwrap();
        let legs = [c_a.relay_leg().unwrap(), c_b.relay_leg().unwrap()];
        assert!(relay.receive((&roster, c_consent), legs, a, &outbound[..size], false));
        assert!(a_pair.relay_queued(sequence));
        assert!(relay.dispatch((&roster, c_consent), legs, 12, &mut scratch, false, |_, _| false).is_none());
        let len = relay.dispatch((&roster, c_consent), legs, 13, &mut scratch, false, |_, frame| {
            forwarded[..frame.len()].copy_from_slice(frame);
            true
        }).unwrap();
        let mut inner = [0; MAX_INNER];
        let (class, size) = b_path.open_frame(&b_pair, (&roster, b_consent), b_c.relay_leg().unwrap(),
            c, &forwarded[..len], &mut inner).unwrap();
        assert_eq!(class, FrameClass::Data);
        let mut plaintext = [0; 128];
        assert_eq!(b_pair.open(Transport::Hub, &inner[..size], &mut plaintext), Some(PairPacket::Data(18)));

        relay.set_consent(false);
        assert!(!relay.receive((&roster, c_consent), legs, a, &outbound, false));
        assert!(pool.release(serial));
        let replacement = pool.allocate([a_id, b_id], &options, &mut random).unwrap();
        assert_eq!(replacement, slot);
        assert!(!pool.release(serial));
        a_pair.relay_lost();
        let (replayed, frame) = a_pair.next_relay().unwrap();
        assert_eq!(replayed, sequence);
        assert_eq!(frame, &inner[..size]);
        assert!(b_pair.open(Transport::Hub, frame, &mut plaintext).is_none());
        assert!(a_pair.relay_queued(sequence));
        let mut ack = [0; PAIR_OVERHEAD + 8];
        let (_, len) = b_pair.delivery_ack(&mut ack).unwrap();
        assert_eq!(a_pair.open(Transport::Hub, &ack[..len], &mut plaintext),
            Some(PairPacket::DeliveryAcknowledged(sequence)));

        // Return a follower over the same relay after the incumbent retires.
        // A separate successor grant carries the shadow and then new traffic.
        let mut a_c_shadow = snapshot.prepare_shadow(
            &plan, &prepare, c_id, MemberSide::Coordinator, a_c_route,
        ).unwrap();
        let mut c_a_shadow = snapshot.prepare_shadow(
            &plan, &prepare, c_id, MemberSide::Member, c_a_route,
        ).unwrap();
        // The unaffected direct leg reports its drain boundary on its own
        // authenticated transport. This fixture sends gameplay only on A–B.
        for phase in [ShadowPhase::Ready, ShadowPhase::Installed] {
            let boundary = [13; 32];
            let len = a_c_shadow.seal(phase, boundary, &mut wire).unwrap();
            assert!(a_c_shadow.queued(phase));
            assert!(c_a_shadow.open(phase, boundary, &wire[..len]));
            let len = c_a_shadow.seal(phase, boundary, &mut wire).unwrap();
            assert!(c_a_shadow.queued(phase));
            assert!(a_c_shadow.open(phase, boundary, &wire[..len]));
        }
        let standby = Standby::verify(&snapshot, &plan, &prepare).unwrap();
        let active = pool.allocation_serial(replacement).unwrap();
        let pending = pool.allocate_standby([a_id, b_id], &options, &standby, &mut random).unwrap();
        let cancelled = pool.standby_serial(pending).unwrap();
        assert_ne!(active, cancelled);
        assert!(pool.release(cancelled));
        assert_eq!(pool.allocation_serial(replacement), Some(active));
        let slot = pool.allocate_standby([a_id, b_id], &options, &standby, &mut random).unwrap();
        assert!(!pool.release(cancelled));
        let reserved = pool.standby_serial(slot).unwrap();
        assert!(pool.release(active));
        assert_eq!(pool.standby_serial(slot), Some(reserved));
        let len = pool.seal_standby(slot, &mut a_host, &mut wire).unwrap();
        let mut a_standby = a_pair.open_standby_relay(
            &mut a_control, a_consent, &wire[..len], &standby, 20, &mut random,
        ).unwrap();
        let len = pool.seal_standby(slot, &mut b_host, &mut wire).unwrap();
        let mut b_standby = b_pair.open_standby_relay(
            &mut b_control, b_consent, &wire[..len], &standby, 20, &mut random,
        ).unwrap();
        let len = pool.seal_standby(slot, &mut c_host, &mut wire).unwrap();
        relay.set_consent(true);
        relay.clear();
        assert!(relay.install_standby(&mut c_control, c_consent, &wire[..len], &standby).is_some());
        let standby_nonce = a_standby.grant_nonce();
        assert!(standby_nonce != current_nonce && b_standby.grant_nonce() == standby_nonce);
        assert!(relay.grant_nonce(false).is_none() && relay.grant_nonce(true) == Some(standby_nonce));
        let (_, mut size) = a_standby.prove((&roster, a_consent), a_c.relay_leg().unwrap(), 21, &mut outbound).unwrap();
        for step in 0..4 {
            let (source, target) = if step % 2 == 0 { (a, b) } else { (b, a) };
            assert!(relay.receive((&roster, c_consent), legs, source, &outbound[..size], true));
            // The scheduler can poll the ordinary queue before standby.
            assert!(relay.dispatch((&roster, c_consent), legs, 22 + step,
                &mut scratch, false, |_, _| panic!("no active grant")).is_none());
            let len = relay.dispatch((&roster, c_consent), legs, 22 + step, &mut scratch, true,
                |endpoint, frame| {
                    assert_eq!(endpoint, target);
                    forwarded[..frame.len()].copy_from_slice(frame);
                    true
                },
            ).unwrap();
            let (path, leg, consent) = if target == a {
                (&mut a_standby, &mut a_c, a_consent)
            } else {
                (&mut b_standby, &mut b_c, b_consent)
            };
            let reply = path.open_proof(
                (&roster, consent), leg.relay_leg().unwrap(), (c, &forwarded[..len]), 22 + step,
                &mut outbound,
            ).unwrap();
            if step < 3 { size = reply.unwrap(); } else { assert!(reply.is_none()); }
        }
        assert!(a_standby.proved());
        a_standby.heard_for_fixture(); // declined for being unpromoted, not for the far end (Ruling 1345)
        assert!(a_standby.seal_stream(&mut a_pair, (&roster, a_consent), a_c.relay_leg().unwrap(),
            b"unpromoted", 27, &mut outbound).is_none());
        let a_route = a_pair.standby_relay_route(&a_standby, (&roster, a_consent), a_c.relay_leg().unwrap(), 27).unwrap();
        let b_route = b_pair.standby_relay_route(&b_standby, (&roster, b_consent), b_c.relay_leg().unwrap(), 27).unwrap();
        let mut a_shadow = snapshot.prepare_shadow(&plan, &prepare, b_id, MemberSide::Coordinator, a_route).unwrap();
        let mut b_shadow = follower_snapshot.prepare_shadow(&plan, &prepare, b_id, MemberSide::Member, b_route).unwrap();
        assert_eq!(a_shadow.relay_binding(), b_shadow.relay_binding());
        assert_eq!(a_shadow.relay_binding().unwrap().member, c_id);

        let mut a_owner = RetainedPairs::prepare(&snapshot, &plan, &prepare).unwrap();
        let mut b_owner = RetainedPairs::prepare(&follower_snapshot, &plan, &prepare).unwrap();
        assert!(a_pair.begin_handover(&a_owner) && b_pair.begin_handover(&b_owner));
        drain(&mut a_pair, &mut b_pair, &mut wire);
        let boundary = a_owner.shadow_boundary(&[&a_pair]).unwrap();
        assert_eq!(b_owner.shadow_boundary(&[&b_pair]), Some(boundary));
        for phase in [ShadowPhase::Ready, ShadowPhase::Installed] {
            for (source, target) in [(a, b), (b, a)] {
                let (sender, receiver, path, pair, leg, consent) = if source == a {
                    (&mut a_shadow, &mut b_shadow, &mut a_standby, &a_pair, &mut a_c, a_consent)
                } else {
                    (&mut b_shadow, &mut a_shadow, &mut b_standby, &b_pair, &mut b_c, b_consent)
                };
                let len = sender.seal(phase, boundary, &mut wire).unwrap();
                let (_, size) = path.wrap_frame(pair, (&roster, consent), leg.relay_leg().unwrap(),
                    FrameClass::Control, &wire[..len], &mut outbound).unwrap();
                assert!(relay.receive((&roster, c_consent), legs, source, &outbound[..size], true));
                assert!(sender.queued(phase));
                let len = relay.dispatch((&roster, c_consent), legs, 28, &mut scratch, true,
                    |endpoint, frame| {
                        assert_eq!(endpoint, target);
                        forwarded[..frame.len()].copy_from_slice(frame);
                        true
                    },
                ).unwrap();
                let (path, pair, leg, consent) = if target == a {
                    (&mut a_standby, &a_pair, &mut a_c, a_consent)
                } else {
                    (&mut b_standby, &b_pair, &mut b_c, b_consent)
                };
                let (class, size) = path.open_frame(pair, (&roster, consent), leg.relay_leg().unwrap(),
                    c, &forwarded[..len], &mut inner).unwrap();
                assert_eq!(class, FrameClass::Control);
                assert!(receiver.open(phase, boundary, &inner[..size]));
            }
        }
        assert!(a_shadow.confirmed(ShadowPhase::Installed) && b_shadow.confirmed(ShadowPhase::Installed));

        // The old coordinator and its controls disappear after signing. The
        // relay proof must not depend on them for the successor's control.
        let retire = Retirement::sign(body, &chair_voter);
        drop((a_host, b_host, c_host));
        assert!(chair_voter.register(&predecessor) && a_voter.register(&predecessor)
            && b_voter.register(&predecessor) && c_voter.register(&predecessor));
        let transition = RosterTransition::new(&predecessor, &successors).unwrap();
        let old_vote = chair_voter.vote_transition(&transition, 100).unwrap();
        let vote_a = a_voter.vote_transition(&transition, 100).unwrap();
        let vote_b = b_voter.vote_transition(&transition, 100).unwrap();
        let vote_c = c_voter.vote_transition(&transition, 100).unwrap();
        let joint = transition.commit(&[old_vote, vote_a, vote_b, vote_c], &[vote_a, vote_b, vote_c]).unwrap();
        assert!(a_voter.install_transition(joint) && b_voter.install_transition(joint) && c_voter.install_transition(joint));
        let attempt = LeaseAttempt::begin(&successors, &a_voter, 2, 1, 110, &mut random).unwrap();
        let request = attempt.request();
        let ballots = [
            a_voter.vote(&successors, request, 111).unwrap(),
            b_voter.vote(&successors, request, 111).unwrap(),
            c_voter.vote(&successors, request, 111).unwrap(),
        ];
        let a_promotion = Promotion::verify(&snapshot, &plan, (&prepare, &retire), &mut a_voter, (request, &ballots), 112).unwrap();
        let b_promotion = Promotion::verify(&follower_snapshot, &plan, (&prepare, &retire), &mut b_voter, (request, &ballots), 112).unwrap();
        let c_promotion = Promotion::verify(&snapshot, &plan, (&prepare, &retire), &mut c_voter, (request, &ballots), 112).unwrap();
        let lease = attempt.finish(&successors, &ballots, 112).unwrap();
        let successor = snapshot.authorize_staged(
            lease, &a_voter, &plan, (&prepare, &retire), (112, 38_000_112), &[&a_shadow, &a_c_shadow],
        ).unwrap();
        let [relayed, direct] = [b_id, c_id].map(|id| successor.members.iter().flatten()
            .find(|member| member.member.member == id).unwrap());
        assert_eq!(relayed.relay, a_shadow.relay_binding());
        assert!(direct.relay.is_none());
        assert_eq!(relayed.endpoint, direct.endpoint);
        assert_ne!(relayed.member.virtual_ip, direct.member.virtual_ip);
        assert!(follower_snapshot.follow_staged(
            (&mut b_voter, &mut b_pair), &plan, (&prepare, &retire), (request, &ballots), 112, &b_shadow,
        ).is_some());
        assert!(a_owner.accept_retirement(&snapshot, &plan, &retire) && b_owner.accept_retirement(&follower_snapshot, &plan, &retire));
        assert!(a_pair.install_handover(&mut a_owner) && b_pair.install_handover(&mut b_owner));
        assert!(a_standby.promote(&a_promotion, 112) && b_standby.promote(&b_promotion, 112));
        assert!(relay.promote(&c_promotion, 112));
        assert!(relay.grant_nonce(false) == Some(standby_nonce) && relay.grant_nonce(true).is_none());
        assert!(a_standby.grant_nonce() == standby_nonce && b_standby.grant_nonce() == standby_nonce);
        members[..4].copy_from_slice(&[a_id, b_id, c_id, [0; 16]]);
        let new_roster = Roster::new(5, a_id, members).unwrap();
        let next_consent = a_promotion.carry_consent((&roster, a_consent), &new_roster, 112).unwrap();
        let mut next_pool = AllocationPool::new(new_roster, room, 2, 4).unwrap();
        assert!(next_pool.install_promoted_consent(next_consent, &a_promotion, 112));
        assert!(next_pool.reserve_promoted(&a_standby, &a_promotion, 112));
        let data = b"new term";
        a_pair.stage_relay_data(data).unwrap();
        let (_, sealed) = a_pair.next_relay().unwrap();
        let (_, len) = a_standby.wrap_frame(&a_pair, (&new_roster, next_consent), a_c.relay_leg().unwrap(),
            FrameClass::Data, sealed, &mut outbound).unwrap();
        assert!(relay.receive((&new_roster, next_consent), legs, a, &outbound[..len], false));
        let len = relay.dispatch((&new_roster, next_consent), legs, 113, &mut scratch, false, |endpoint, frame| {
            assert_eq!(endpoint, b);
            forwarded[..frame.len()].copy_from_slice(frame);
            true
        }).unwrap();
        let (_, len) = b_standby.open_frame(&b_pair, (&new_roster, next_consent), b_c.relay_leg().unwrap(),
            c, &forwarded[..len], &mut inner).unwrap();
        assert_eq!(b_pair.open(Transport::Hub, &inner[..len], &mut plaintext), Some(PairPacket::Data(data.len())));
        assert_eq!(&plaintext[..data.len()], data);
    }

    #[test]
    fn proactive_certification_concurrent_admission_and_graceful_departure_at_four_and_eight() {
        use crate::secure::certification::{Certification, CertificationMember};

        let voter = |id| Voter::new([1; 16], [id; 16], &mut |out: &mut [u8]| {
            out.fill(id);
            Ok(())
        }).unwrap();
        for capacity in [4, 8] {
            let mut chair = voter(2);
            let mut state = Certification::new(
                AuthorityRoster::new([1; 16], 3, &[chair.identity()]).unwrap(), &mut chair,
            ).unwrap();
            let active = Arc::new(Mutex::new(ActiveMembers::default()));
            let mut peers = Vec::new();
            for id in 3..2 + capacity {
                let mut grant = grant(id);
                grant.capacity = capacity;
                let seat = SeatId::from_raw(id.into()).unwrap();
                let mut hub = MemberControl::new(grant, &[id; 32], MemberSide::Coordinator);
                let guest = MemberControl::new(grant, &[id; 32], MemberSide::Member);
                active.lock().unwrap().add(seat, [id; 16], 4);
                hub.bind(seat, &active);
                peers.push((hub, guest, voter(id), CertificationMember::default(), seat));
            }
            let mut frame = [0; 545];
            let mut plaintext = [0; 512];
            let mut scratch = [0; 512];
            for generation in 4..=5 {
                let count = usize::from(capacity) - usize::from(generation == 5);
                let live_members = &peers[..count - 1];
                if generation == 5 {
                    let leaving = peers.last().unwrap().4;
                    assert!(peers.last().unwrap().0.certification_departure_member(leaving).is_some());
                    active.lock().unwrap().remove(leaving, generation);
                }
                let mut map = [[0; 16]; 8];
                map[0] = [2; 16];
                for (entry, (_, _, voter, _, _)) in map[1..].iter_mut().zip(live_members) {
                    *entry = voter.identity().member;
                }
                let live = Roster::new(generation, [2; 16], map).unwrap();
                for (hub, guest, voter, _, _) in &mut peers[..count - 1] {
                    let len = hub.seal_roster(live, &mut frame).unwrap();
                    assert!(guest.open_roster(&frame[..len]).is_some_and(|view| view.generation() == generation));
                    if generation == 4 {
                        let len = guest.seal_voter_key(voter, &mut frame).unwrap();
                        assert!(hub.open_voter_key(&frame[..len]).is_some());
                    }
                }
                let mut bytes = 0;
                let mut frames = 0;
                let mut max_frame = 0;
                let now = generation * 100;
                let mut departure = (generation == 5).then(|| {
                    let (hub, _, voter, _, seat) = peers.last().unwrap();
                    assert!(hub.certification_host_member().is_none());
                    state.departure(voter.identity().member, *seat, now).unwrap()
                });
                let next = active.lock().unwrap().certification_roster([1; 16], generation, chair.identity()).unwrap();
                state.observe(generation, map);
                assert!(state.can_start());
                assert!(state.start(next, &chair));
                assert!(!state.can_start() && state.certified().is_none());
                for _ in 0..5 {
                    for (hub, guest, voter, reply, _) in &mut peers {
                        let leaving = generation == 5 && usize::from(guest.grant.member[0] - 2) == count;
                        let token = if leaving { departure.as_mut() } else { None };
                        let member = voter.identity().member;
                        if let Some((len, slot, stage)) = state.next_message(member, &mut plaintext, &mut scratch) {
                            let len = hub.seal_certification_host(&plaintext[..len], token.as_deref(), &mut frame).unwrap();
                            assert!(guest.receive_certification(reply, voter, leaving, now, &frame[..len], &mut scratch));
                            state.dispatched(slot, stage);
                            if let Some(token) = token {
                                state.bind_departure(token);
                            }
                            bytes += len;
                            frames += 1;
                            max_frame = max_frame.max(len);
                        }
                        let token = if leaving { departure.as_ref() } else { None };
                        let mut submitted = 0;
                        if guest.send_certification(reply, &mut frame, &mut plaintext, &mut scratch, |wire| {
                            submitted = wire.len();
                            true
                        }) {
                            use crate::secure::authority_control::{TRANSITION_INSTALLED, TRANSITION_VOTE};
                            assert!(hub.accept_certification_host(&frame[..submitted], token, &mut scratch, |message| {
                                match message.kind() {
                                    TRANSITION_VOTE => state.record_vote(member, message.body()),
                                    TRANSITION_INSTALLED => state.certified().is_some() || state.record_install(member, message.body()),
                                    _ => false,
                                }
                            }).is_some());
                            bytes += submitted;
                            frames += 1;
                            max_frame = max_frame.max(submitted);
                        }
                    }
                    state.install_local(&mut chair, now);
                }
                assert!(state.certified().is_some_and(|roster| roster.scope().1 == generation));
                assert!(max_frame <= 545);
                println!("R740 capacity={capacity} generation={generation} bytes={bytes} frames={frames} max_frame={max_frame}");
            }
        }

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
    fn planned_probe_ask_is_typed_authenticated_and_single_use() {
        use crate::secure::{
            authority_control::{PLANNED_REACHABILITY_COLLECTION, REACHABILITY_COLLECTION},
            reachability::Collection,
        };
        let mut hub = MemberControl::new(grant(3), &[6; 32], MemberSide::Coordinator);
        let _active = bind(&mut hub, &[3]);
        let mut guest = MemberControl::new(grant(3), &[6; 32], MemberSide::Member);
        let mut ids = [[0; 16]; 8];
        ids[..2].copy_from_slice(&[[2; 16], [3; 16]]);
        let mut frame = [0; 256];
        let len = hub.seal_roster(Roster::new(4, [2; 16], ids).unwrap(), &mut frame).unwrap();
        guest.open_roster(&frame[..len]).unwrap();
        let scope = Collection { room: [1; 16], term: 1, roster_generation: 4, nonce: [7; 16] };
        let mut plain = [0; 56];
        let n = Message::encode(REACHABILITY_COLLECTION, &scope.encode(), &mut plain).unwrap();
        let len = hub.seal_authority_message(&plain[..n], &mut frame).unwrap();
        assert!(guest.open_handover_reachability(&frame[..len], 5).is_none());
        assert_eq!(guest.open_authority_message(&frame[..len], &mut plain), Some(n));

        let n = Message::encode(PLANNED_REACHABILITY_COLLECTION, &scope.encode(), &mut plain).unwrap();
        assert!(hub.seal_authority_message(&plain[..n], &mut frame).is_none());
        assert!(hub.seal_handover_reachability(scope, [2; 16], &mut frame).is_none());
        let voter = |member| Voter::new([1; 16], [member; 16], &mut |out: &mut [u8]| {
            out.fill(member);
            Ok(())
        }).unwrap();
        let chair = voter(2);
        let member = voter(3);
        let cohort = AuthorityRoster::new([1; 16], 4, &[chair.identity(), member.identity()]).unwrap();
        let mut cohort_wire = [0; 544];
        let len = guest.seal_voter_key(&member, &mut cohort_wire).unwrap();
        hub.open_voter_key(&cohort_wire[..len]).unwrap();
        let anchor = super::super::planned_handover::Manifest::freeze_anchor(scope.nonce);
        let len = hub.seal_voter_roster_for(&cohort, &chair, &mut cohort_wire, Some(anchor)).unwrap();
        guest.open_voter_roster(&member, &cohort_wire[..len]).unwrap();
        let wrong_nonce = Collection { nonce: [8; 16], ..scope };
        assert!(hub.seal_handover_reachability(wrong_nonce, [2; 16], &mut frame).is_none());
        let n = Message::encode(PLANNED_REACHABILITY_COLLECTION, &wrong_nonce.encode(), &mut plain).unwrap();
        let len = hub.seal(AUTHORITY_KIND, &plain[..n], &mut frame).unwrap();
        let before = guest.rx;
        assert!(guest.open_handover_reachability(&frame[..len], 5).is_none());
        assert_eq!(guest.rx, before);
        let wrong = Collection { term: scope.term + 1, ..scope };
        assert!(hub.seal_handover_reachability(wrong, [2; 16], &mut frame).is_none());
        let len = hub.seal_handover_reachability(scope, [2; 16], &mut frame).unwrap();
        assert_eq!(len, 88);
        assert!(guest.open_authority_message(&frame[..len], &mut plain).is_none());
        frame[len - 1] ^= 1;
        assert!(guest.open_handover_reachability(&frame[..len], 5).is_none());
        frame[len - 1] ^= 1;
        assert_eq!(guest.open_handover_reachability(&frame[..len], 5).unwrap().collection(), scope);
        assert!(guest.open_handover_reachability(&frame[..len], 6).is_none());
        let len = hub.seal_handover_reachability(scope, [2; 16], &mut frame).unwrap();
        assert!(guest.open_handover_reachability(&frame[..len], 7).is_none());
        let lease = Arc::downgrade(&guest.reachability_ask.as_ref().unwrap().live);
        let mut abort = [7; 17];
        abort[0] = 0;
        let n = Message::encode(PLANNED_ABORT, &abort, &mut plain).unwrap();
        let len = hub.seal_authority_message(&plain[..n], &mut frame).unwrap();
        guest.open_authority_message(&frame[..len], &mut plain).unwrap();
        assert!(lease.upgrade().is_none());
    }

    #[test]
    fn a_typed_collector_does_not_consume_another_authority_message() {
        use crate::secure::{
            authority_control::PLANNED_READY,
            planned_handover::{PlannedHandover, Preparation, PREPARATION_BYTES},
            reachability::{Collection, Reports},
            shadow_control::{installed_report, InstalledSurvivors},
        };
        let voter = |member| Voter::new([1; 16], [member; 16], &mut |out: &mut [u8]| {
            out.fill(member);
            Ok(())
        }).unwrap().identity();
        let old = AuthorityRoster::new([1; 16], 4, &[voter(2), voter(3)]).unwrap();
        let next = AuthorityRoster::new([1; 16], 5, &[voter(3)]).unwrap();
        let plan = PlannedHandover { predecessor: &old, survivors: &next, candidate: [3; 16], manifest: [8; 32] };
        let prepared = Preparation::from_bytes([9; PREPARATION_BYTES]);
        let mut installed = InstalledSurvivors::from_prepared(&plan, &prepared);
        let mut hub = MemberControl::new(grant(3), &[6; 32], MemberSide::Coordinator);
        let _active = bind(&mut hub, &[3]);
        let mut guest = MemberControl::new(grant(3), &[6; 32], MemberSide::Member);
        let mut ids = [[0; 16]; 8];
        ids[..2].copy_from_slice(&[[2; 16], [3; 16]]);
        let roster = Roster::new(4, [2; 16], ids).unwrap();
        let mut reports = Reports::new(Collection {
            room: [1; 16], term: 1, roster_generation: 4, nonce: [1; 16],
        }, roster).unwrap();
        let (mut frame, mut output, mut msg) = ([0; 544], [0; 512], [0; 72]);
        let n = hub.seal_roster(roster, &mut frame).unwrap();
        guest.open_roster(&frame[..n]).unwrap();

        // Certification acknowledgements are confined to EDMI 11.
        let n = Message::encode(crate::secure::authority_control::TRANSITION_INSTALLED,
            &[42; 32], &mut msg).unwrap();
        assert!(guest.seal_authority_message(&msg[..n], &mut frame).is_none());
        let len = guest.seal(AUTHORITY_KIND, &msg[..n], &mut frame).unwrap();
        assert!(hub.open_authority_message(&frame[..len], &mut output).is_none());

        // Ready and Installed have the same length and outer EDMI kind.
        let n = Message::encode(PLANNED_READY, &[1; 64], &mut msg).unwrap();
        let len = guest.seal_authority_message(&msg[..n], &mut frame).unwrap();
        assert!(!hub.accept_installed_survivor(&frame[..len], &mut installed, &mut output));
        assert_eq!(hub.open_authority_message(&frame[..len], &mut output), Some(n));
        assert!(hub.open_authority_message(&frame[..len], &mut output).is_none());

        let n = installed_report([9; 32], [3; 32], &mut msg).unwrap();
        let len = guest.seal_authority_message(&msg[..n], &mut frame).unwrap();
        assert!(!hub.accept_reachability_report(&frame[..len], &mut reports, &mut output));
        assert!(hub.accept_installed_survivor(&frame[..len], &mut installed, &mut output));
        assert!(hub.open_authority_message(&frame[..len], &mut output).is_none());

        // A late relay report reaches the transfer collector first. Same
        // roster and typed channel, different nonce. Only its pool spends it.
        let relay = Collection { nonce: [2; 16], ..reports.collection() };
        let mut pool = Reports::new(relay, roster).unwrap();
        let mut payload = [0; crate::secure::reachability::REPORT_BYTES];
        relay.report(&roster, [3; 16], 0, []).unwrap().encode(&mut payload).unwrap();
        let n = Message::encode(crate::secure::authority_control::REACHABILITY_REPORT,
            &payload, &mut output).unwrap();
        let len = guest.seal_authority_message(&output[..n], &mut frame).unwrap();
        assert!(!hub.accept_reachability_report(&frame[..len], &mut reports, &mut output));
        assert!(hub.accept_reachability_report(&frame[..len], &mut pool, &mut output));
        assert!(!hub.accept_reachability_report(&frame[..len], &mut pool, &mut output));
        assert!(hub.open_authority_message(&frame[..len], &mut output).is_none());
    }

    #[test]
    fn admitted_authority_channel_authenticates_voter_identity_and_rejects_retired_seat() {
        use crate::secure::authority_control::{LEASE_VOTE, PRIOR_COHORT, SUCCESSOR_ATTACHED};

        let mut hub = MemberControl::new(grant(3), &[6; 32], MemberSide::Coordinator);
        let active = bind(&mut hub, &[3]);
        let mut member = MemberControl::new(grant(3), &[6; 32], MemberSide::Member);
        let mut members = [[0; 16]; 8];
        members[..2].copy_from_slice(&[[2; 16], [3; 16]]);
        let roster = Roster::new(4, [2; 16], members).unwrap();
        let mut frame = [0; 544];
        let len = hub.seal_roster(roster, &mut frame).unwrap();
        member.open_roster(&frame[..len]).unwrap();

        let mut message = [0; 120];
        let mut plaintext = [0; 120];
        let mut ballot = [4; 112];
        let len = Message::encode(LEASE_VOTE, &ballot, &mut message).unwrap();
        assert!(member.seal_authority_message(&message[..len], &mut frame).is_none());
        ballot[32..48].fill(3);
        let len = Message::encode(LEASE_VOTE, &ballot, &mut message).unwrap();
        let sealed = member.seal_authority_message(&message[..len], &mut frame).unwrap();
        assert_eq!(hub.open_authority_message(&frame[..sealed], &mut plaintext), Some(len));
        assert_eq!(plaintext[..len], message[..len]);
        assert!(hub.open_authority_message(&frame[..sealed], &mut plaintext).is_none());

        let mut cohort = [7; 57];
        cohort[..8].copy_from_slice(&1u64.to_be_bytes());
        cohort[8] = 1;
        cohort[9..25].fill(2);
        let len = Message::encode(PRIOR_COHORT, &cohort, &mut message).unwrap();
        assert_eq!(&message[..8], b"EDAE\x01\x08\0\0");
        assert_eq!(len, 65);
        assert!(member.seal_authority_message(&message[..len], &mut frame).is_none());
        let sealed = hub.seal_authority_message(&message[..len], &mut frame).unwrap();
        assert_eq!(member.open_authority_message(&frame[..sealed], &mut plaintext), Some(len));
        assert_eq!(plaintext[..len], message[..len]);
        assert!(member.open_authority_message(&frame[..sealed], &mut plaintext).is_none());

        let sealed = member.seal(AUTHORITY_KIND, &message[..len], &mut frame).unwrap();
        assert!(hub.open_authority_message(&frame[..sealed], &mut plaintext).is_none());
        assert_eq!(plaintext[..len], [0; 65]);

        let len = Message::encode(SUCCESSOR_ATTACHED, &[5; 32], &mut message).unwrap();
        let sealed = member.seal_authority_message(&message[..len], &mut frame).unwrap();
        active.lock().unwrap().remove(SeatId::from_raw(3).unwrap(), 5);
        assert!(hub.open_authority_message(&frame[..sealed], &mut plaintext).is_none());
        assert!(hub.seal_authority_message(&message[..len], &mut frame).is_none());
    }

    #[test]
    fn planned_abort_on_admitted_control_rejects_wrong_direction_replay_and_replaced_nonce() {
        use super::super::planned_handover::Manifest;

        let mut hub = MemberControl::new(grant(3), &[6; 32], MemberSide::Coordinator);
        let _active = bind(&mut hub, &[3]);
        let mut guest = MemberControl::new(grant(3), &[6; 32], MemberSide::Member);
        let voter = |member| Voter::new([1; 16], [member; 16], &mut |out: &mut [u8]| {
            out.fill(member);
            Ok(())
        }).unwrap();
        let chair = voter(2);
        let member = voter(3);
        let mut members = [[0; 16]; 8];
        members[..2].copy_from_slice(&[[2; 16], [3; 16]]);
        let roster = Roster::new(4, [2; 16], members).unwrap();
        let cohort = AuthorityRoster::new([1; 16], 4, &[chair.identity(), member.identity()]).unwrap();
        let (mut frame, mut plain, mut message) = ([0; 544], [0; 512], [0; 512]);
        let len = hub.seal_roster(roster, &mut frame).unwrap();
        guest.open_roster(&frame[..len]).unwrap();
        let len = guest.seal_voter_key(&member, &mut frame).unwrap();
        hub.open_voter_key(&frame[..len]).unwrap();

        let mut nonce = [7; 17];
        nonce[0] = 0;
        let first = Manifest::freeze_anchor([7; 16]);
        let next = Manifest::freeze_anchor([8; 16]);
        let len = Message::encode(PLANNED_ABORT, &nonce, &mut message).unwrap();
        assert!(hub.seal_authority_message(&message[..len], &mut frame).is_none());
        let opened = hub.seal_voter_roster_for(&cohort, &chair, &mut frame, Some(first)).unwrap();
        guest.open_voter_roster(&member, &frame[..opened]).unwrap();
        assert!(guest.seal_authority_message(&message[..len], &mut frame).is_none());
        let sealed = guest.seal(AUTHORITY_KIND, &message[..len], &mut frame).unwrap();
        let before = hub.rx;
        assert!(hub.open_authority_message(&frame[..sealed], &mut plain).is_none());
        assert_eq!(hub.rx, before);

        let sealed = hub.seal_authority_message(&message[..len], &mut frame).unwrap();
        assert_eq!(sealed, 57);
        assert_eq!(guest.open_authority_message(&frame[..sealed], &mut plain), Some(len));
        assert_eq!(&plain[..len], &message[..len]);
        assert!(guest.open_authority_message(&frame[..sealed], &mut plain).is_none());

        let opened = hub.seal_voter_roster_for(&cohort, &chair, &mut frame, Some(next)).unwrap();
        guest.open_voter_roster(&member, &frame[..opened]).unwrap();
        assert!(hub.seal_authority_message(&message[..len], &mut frame).is_none());
        // Authenticate the stale nonce under a fresh sequence to isolate the attempt check.
        let sealed = hub.seal(AUTHORITY_KIND, &message[..len], &mut frame).unwrap();
        let before = guest.rx;
        assert!(guest.open_authority_message(&frame[..sealed], &mut plain).is_none());
        assert_eq!(guest.rx, before);
        nonce[1..].fill(8);
        let len = Message::encode(PLANNED_ABORT, &nonce, &mut message).unwrap();
        let sealed = hub.seal_authority_message(&message[..len], &mut frame).unwrap();
        assert_eq!(guest.open_authority_message(&frame[..sealed], &mut plain), Some(len));

        let mut manifest = [9; 33];
        manifest[0] = 1;
        let len = Message::encode(PLANNED_ABORT, &manifest, &mut message).unwrap();
        let sealed = hub.seal_authority_message(&message[..len], &mut frame).unwrap();
        assert_eq!(sealed, 73);
        assert_eq!(guest.open_authority_message(&frame[..sealed], &mut plain), Some(len));
        assert_eq!(Message::decode(&plain[..len]).unwrap().body(), &manifest);
    }

    #[test]
    fn migration_snapshot_reuses_only_the_authenticated_address_map() {
        use super::super::{migration::{MemberRoute, MigrationInvite}, RoomCode};

        let mut hub = MemberControl::new(grant(3), &[6; 32], MemberSide::Coordinator);
        let _active = bind(&mut hub, &[3]);
        let mut member = MemberControl::new(grant(3), &[6; 32], MemberSide::Member);
        let mut members = [[0; 16]; 8];
        members[..2].copy_from_slice(&[[2; 16], [3; 16]]);
        let roster = Roster::new(4, [2; 16], members).unwrap();
        let mut addresses = [Ipv4Addr::UNSPECIFIED; 8];
        addresses[0] = Ipv4Addr::new(10, 0, 0, 1);
        addresses[1] = Ipv4Addr::new(10, 0, 0, 2);
        let snapshot = |first| {
            let mut rows = [None; 8];
            rows[0] = Some(MemberRoute { member: members[0], virtual_ip: first });
            rows[1] = Some(MemberRoute { member: members[1], virtual_ip: addresses[1] });
            MigrationState::new(
                ([1; 16], 1, 4), 8,
                Some(MigrationInvite { deadline_ms: 6_000, display_until_ms: 2_000,
                    current: RoomCode::parse([b'A'; 8]).unwrap(), previous: None }),
                rows,
            ).unwrap()
        };
        let mut roster_frame = [0; ROSTER_BYTES + CONTROL_OVERHEAD];
        hub.seal_roster(roster, &mut roster_frame).unwrap();
        member.open_roster(&roster_frame).unwrap();
        let mut frame = [0; SNAPSHOT_BYTES + CONTROL_OVERHEAD];
        assert!(hub.seal_migration(&snapshot(addresses[0]), &mut frame).is_none());
        let mut map = [0; ROSTER_ADDRESSES_FRAME_LEN];
        hub.seal_addresses(RosterAddresses { generation: 4, addresses }, &mut map).unwrap();
        assert!(hub.seal_migration(&snapshot(Ipv4Addr::new(10, 0, 0, 3)), &mut frame).is_none());
        assert_eq!(hub.seal_migration(&snapshot(addresses[0]), &mut frame), Some(frame.len()));
        assert!(member.open_migration(&frame).is_none());
        member.open_addresses(&map).unwrap();
        assert!(member.open_migration(&frame).is_none()); // no authenticated voter roster
        member.cohort = Some([42; 32]);
        let old = member.open_migration(&frame).unwrap();
        assert!(old.current());
        assert!(member.open_migration(&frame).is_none());
        let dormant = MigrationState::new(
            old.scope(), old.capacity(), None, *old.members(),
        ).unwrap();
        hub.seal_migration(&dormant, &mut frame).unwrap();
        let latest = member.open_migration(&frame).unwrap();
        assert!(!old.current());
        assert!(latest.current());
    }

    #[test]
    fn voting_roster_uses_registered_keys_on_their_committed_channels() {
        let voter = |member| {
            Voter::new([1; 16], [member; 16], &mut |out: &mut [u8]| {
                out.fill(member);
                Ok(())
            }).unwrap()
        };
        let chair = voter(2);
        let mut candidate = voter(3);
        let guest = voter(4);
        let outsider = voter(5);
        let mut hub = MemberControl::new(grant(3), &[6; 32], MemberSide::Coordinator);
        let mut other_hub = MemberControl::new(grant(4), &[7; 32], MemberSide::Coordinator);
        let mut member = MemberControl::new(grant(3), &[6; 32], MemberSide::Member);
        let mut other = MemberControl::new(grant(4), &[7; 32], MemberSide::Member);
        let active = bind(&mut hub, &[3, 4]);
        other_hub.bind(SeatId::from_raw(4).unwrap(), &active);
        let mut members = [[0; 16]; 8];
        members[..3].copy_from_slice(&[[2; 16], [3; 16], [4; 16]]);
        let roster = Roster::new(4, [2; 16], members).unwrap();
        let correct = AuthorityRoster::new(
            [1; 16], 4, &[chair.identity(), candidate.identity(), guest.identity()]
        ).unwrap();
        let mut roster_frame = [0; ROSTER_BYTES + CONTROL_OVERHEAD];
        hub.seal_roster(roster, &mut roster_frame).unwrap();
        member.open_roster(&roster_frame).unwrap();
        other_hub.seal_roster(roster, &mut roster_frame).unwrap();
        other.open_roster(&roster_frame).unwrap();

        let mut key_frame = [0; VOTER_KEY_FRAME_LEN];
        let mut voting_frame = [0; VOTER_ROSTER_FRAME_LEN];
        assert!(hub.seal_voter_roster(&correct, &chair, &mut voting_frame).is_none());
        assert!(member.seal_voter_key(&outsider, &mut key_frame).is_none());
        assert_eq!(member.seal_voter_key(&candidate, &mut key_frame), Some(key_frame.len()));
        assert!(other_hub.open_voter_key(&key_frame).is_none());
        assert!(hub.open_voter_key(&key_frame).is_some_and(|id| id == candidate.identity()));
        assert!(hub.open_voter_key(&key_frame).is_none());
        assert!(hub.seal_voter_roster(&correct, &chair, &mut voting_frame).is_none());
        assert!(other.seal_voter_key(&guest, &mut key_frame).is_some());
        assert!(other_hub.open_voter_key(&key_frame).is_some());
        let mut impostor = outsider.identity();
        impostor.member = guest.identity().member;
        let forged = AuthorityRoster::new(
            [1; 16], 4, &[chair.identity(), candidate.identity(), impostor]
        ).unwrap();
        assert!(hub.seal_voter_roster(&forged, &chair, &mut voting_frame).is_none());
        assert_eq!(hub.seal_voter_roster(&correct, &chair, &mut voting_frame), Some(voting_frame.len()));
        assert!(other.open_voter_roster(&guest, &voting_frame).is_none());
        assert!(member.open_voter_roster(&outsider, &voting_frame).is_none());
        let cohort = member.open_voter_roster(&candidate, &voting_frame).unwrap();
        assert!(cohort.voters().eq(correct.voters()));
        assert!(candidate.register(&cohort));
        assert!(!candidate.register(&cohort));
        assert!(member.open_voter_roster(&candidate, &voting_frame).is_none());

        active.lock().unwrap().remove(SeatId::from_raw(4).unwrap(), 5);
        assert!(other_hub.seal_voter_roster(&correct, &chair, &mut voting_frame).is_none());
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
    fn successive_admissions_preserve_proved_pairs_for_joint_creator_loss() {
        use super::super::authority::{LeaseAttempt, RosterTransition};
        use super::super::migration::MemberRoute;

        let room = [1; 16];
        let mut voters: Vec<_> = (2..=5).map(|id| {
            Voter::new(room, [id; 16], &mut |out: &mut [u8]| {
                out.fill(id);
                Ok(())
            }).unwrap()
        }).collect();
        let active = Arc::new(Mutex::new(ActiveMembers::default()));
        let mut controls = Vec::new();
        let mut cohort = None;
        let mut early = None;
        let mut late = None;
        let mut frame = [0; 544];
        for guest_count in 1..=3 {
            let generation = guest_count as u64;
            let newcomer = voters[guest_count].identity().member[0];
            let seat = SeatId::from_raw(u64::from(newcomer)).unwrap();
            active.lock().unwrap().add(seat, [newcomer; 16], generation);
            let mut initial = grant(newcomer);
            initial.roster_generation = generation - 1;
            let mut hub = MemberControl::new(initial, &[newcomer; 32], MemberSide::Coordinator);
            hub.bind(seat, &active);
            let mut guest = MemberControl::new(initial, &[newcomer; 32], MemberSide::Member);
            let len = guest.seal_voter_key(&voters[guest_count], &mut frame).unwrap();
            hub.open_voter_key(&frame[..len]).unwrap();
            controls.push((hub, guest));

            let ids: Vec<_> = voters[..=guest_count].iter().map(Voter::identity).collect();
            let next = AuthorityRoster::new(room, generation, &ids).unwrap();
            let mut names = [[0; 16]; 8];
            let mut addresses = [Ipv4Addr::UNSPECIFIED; 8];
            for (index, id) in ids.iter().enumerate() {
                names[index] = id.member;
                addresses[index] = Ipv4Addr::new(10, 0, 0, id.member[0]);
            }
            let roster = Roster::new(generation, [2; 16], names).unwrap();
            for ((hub, guest), voter) in controls.iter_mut().zip(&voters[1..]) {
                let len = hub.seal_roster(roster, &mut frame).unwrap();
                guest.open_roster(&frame[..len]).unwrap();
                let map = RosterAddresses { generation, addresses };
                let len = hub.seal_addresses(map, &mut frame).unwrap();
                guest.open_addresses(&frame[..len]).unwrap();
                let len = hub.seal_voter_roster(&next, &voters[0], &mut frame).unwrap();
                let received = guest.open_voter_roster(voter, &frame[..len]).unwrap();
                assert_eq!(received.fingerprint(), next.fingerprint());
            }
            if let Some(old) = cohort.as_ref() {
                let draft = RosterTransition::new(old, &next).unwrap();
                let ballots: Vec<_> = voters[..=guest_count].iter_mut().map(|v| {
                    v.vote_transition(&draft, generation * 10).unwrap()
                }).collect();
                let change = draft.commit(&ballots[..guest_count], &ballots).unwrap();
                for voter in &mut voters[..=guest_count] {
                    assert!(voter.install_transition(change));
                }
            } else {
                assert!(voters[0].register(&next) && voters[1].register(&next));
            }
            cohort = Some(next);

            if guest_count >= 2 {
                let id = PairIdentity {
                    room, pair: [newcomer; 16], coordinator_generation: 1,
                    roster_generation: generation, members: [[3; 16], [newcomer; 16]],
                };
                let intro = Introduction::new(id, Zeroizing::new([9; 32]), 2_000, [None; 4]).unwrap();
                let mut make = |index: usize, nonce: u8| {
                    let (hub, guest) = &mut controls[index];
                    let len = hub.seal_introduction(&intro, &mut frame).unwrap();
                    guest.open_introduction(&frame[..len], 32).unwrap()
                        .into_session(32, [nonce; 16]).unwrap()
                };
                let (mut candidate, mut peer) = (make(0, 7), make(guest_count - 1, 8));
                let candidate_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 7);
                let peer_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, u16::from(newcomer));
                let probe = candidate.probe(32).unwrap();
                let answer = peer.receive_probe(candidate_address, &probe, 33).unwrap().reply.unwrap();
                let confirm = candidate.receive_probe(peer_address, &answer, 34).unwrap().reply.unwrap();
                let confirmed = peer.receive_probe(candidate_address, &confirm, 35).unwrap().reply.unwrap();
                assert_eq!(candidate.receive_probe(peer_address, &confirmed, 36).unwrap().established,
                    Some(peer_address));
                if guest_count == 2 {
                    early = Some((candidate, peer));
                } else {
                    late = Some((candidate, peer));
                }
            }
        }

        let old = cohort.unwrap();
        let mut members = [None; 8];
        for (slot, voter) in members.iter_mut().zip(&voters) {
            let member = voter.identity().member;
            *slot = Some(MemberRoute { member, virtual_ip: Ipv4Addr::new(10, 0, 0, member[0]) });
        }
        let state = MigrationState::new((room, 1, 3), 8, None, members).unwrap();
        let snapshots: Vec<_> = controls.iter_mut().map(|(hub, guest)| {
            let len = hub.seal_migration(&state, &mut frame).unwrap();
            guest.open_migration(&frame[..len]).unwrap()
        }).collect();
        drop(active);

        let survivors: Vec<_> = voters[1..].iter().map(Voter::identity).collect();
        let replacement = AuthorityRoster::new(room, 4, &survivors).unwrap();
        let draft = RosterTransition::new(&old, &replacement).unwrap();
        let votes: Vec<_> = voters[1..].iter_mut().map(|voter| voter.vote_transition(&draft, 60).unwrap()).collect();
        assert!(draft.commit(&votes[..2], &votes).is_none());
        let joint = draft.commit(&votes, &votes).unwrap();
        for voter in &mut voters[1..] {
            assert!(voter.install_transition(joint));
        }
        let attempt = LeaseAttempt::begin(&replacement, &voters[1], 2, 1, 61, &mut |out: &mut [u8]| {
            out.fill(7);
            Ok(())
        }).unwrap();
        let request = attempt.request();
        let votes: Vec<_> = voters[1..].iter_mut().map(|voter| voter.vote(&replacement, request, 62).unwrap()).collect();
        let lease = attempt.finish(&replacement, &votes, 63).unwrap();
        let (mut early, mut early_follower) = early.unwrap();
        let (mut late, mut late_follower) = late.unwrap();
        let routes = [early.successor_route().unwrap(), late.successor_route().unwrap()];
        assert!(snapshots[1].follow(&mut voters[2], &replacement, (request, &votes), &mut early_follower, 64).is_some());
        assert!(snapshots[2].follow(&mut voters[3], &replacement, (request, &votes), &mut late_follower, 64).is_some());
        let successor = snapshots[0].authorize(lease, &replacement, [3; 16], 2, (64, 0), &routes).unwrap();
        assert_eq!(successor.members.iter().flatten().count(), 2);

        drop(controls);
        assert!(early.successor_route().is_none());
        assert!(late.successor_route().is_none());
    }

    #[test]
    fn creator_pair_is_introduced_only_on_a_capable_member_control() {
        let intro = Introduction::new(
            PairIdentity {
                room: [1; 16], pair: [2; 16], coordinator_generation: 1, roster_generation: 4,
                members: [[2; 16], [4; 16]],
            },
            Zeroizing::new([7; 32]), 3_000, [None; 4],
        ).unwrap();
        let mut hub = MemberControl::new(grant(4), &[6; 32], MemberSide::Coordinator)
            .with_room_routing(true).with_creator_links(true);
        let active = bind(&mut hub, &[3, 4]);
        let member = || MemberControl::new(grant(4), &[6; 32], MemberSide::Member);
        let mut old = member();
        let mut capable = member().with_room_routing(true).with_creator_links(true);
        let mut members = [[0; 16]; 8];
        members[..3].copy_from_slice(&[[2; 16], [3; 16], [4; 16]]);
        let roster = Roster::new(4, [2; 16], members).unwrap();
        let mut wire = [0; 512];
        let length = hub.seal_roster(roster, &mut wire).unwrap();
        assert_eq!(old.open_roster(&wire[..length]), Some(roster));
        assert_eq!(capable.open_roster(&wire[..length]), Some(roster));

        let length = hub.seal(INTRO_KIND, &intro.encode()[..], &mut wire).unwrap();
        assert!(old.open_introduction(&wire[..length], 100).is_none());
        let consent = super::super::relay::Consent::new(&roster, [1; 16], 1, 1, 0).unwrap();
        let length = hub.seal_relay_consent(consent, &mut wire).unwrap();
        assert!(old.open_relay_consent(&wire[..length]).is_some(),
            "an older member still advances normally after ignoring the frame");
        assert!(hub.seal_introduction(&intro, &mut wire).is_none());
        assert!(hub.seal_own_introduction(&intro, 100, [0; 16], &mut wire).is_none());
        let (length, mut creator) = hub.seal_own_introduction(&intro, 100, [8; 16], &mut wire).unwrap();
        let received = capable.open_introduction(&wire[..length], 100)
            .expect("the opted-in seat accepts the chair's introduction");
        assert_eq!(received.candidates(), &[None; 4]);
        let mut peer = received.into_session(100, [9; 16]).unwrap();
        assert!(creator.is_creator_pair() && peer.is_creator_pair(), "both ends know the pair ends with the term");
        assert!(hub.seal_own_introduction(&intro, 101, [8; 16], &mut wire).is_none());
        let creator_room_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 20_001);
        let guest_room_address = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 20_002);
        let probe = creator.probe(100).expect("first probe has no extra timer");
        let answer = peer.receive_probe(creator_room_address, &probe, 101).unwrap().reply.unwrap();
        let confirm = creator.receive_probe(guest_room_address, &answer, 102).unwrap().reply.unwrap();
        let done = peer.receive_probe(creator_room_address, &confirm, 103).unwrap().reply.unwrap();
        creator.receive_probe(guest_room_address, &done, 104).unwrap();
        use crate::secure::{pair_session::PairPacket, pairs::Transport};
        let mut cutover = |sender: &mut PairSession, receiver: &mut PairSession| {
            let n = sender.offer_direct(&mut wire).unwrap();
            let mut plaintext = [0; 64];
            let Some(PairPacket::AcceptedOffer(offer)) = receiver.open(Transport::Hub, &wire[..n], &mut plaintext)
                else { panic!("creator pair uses the normal cutover"); };
            let n = receiver.acknowledge_direct(offer, &mut wire).unwrap();
            assert_eq!(sender.open(Transport::Hub, &wire[..n], &mut plaintext), Some(PairPacket::DirectActive));
        };
        cutover(&mut creator, &mut peer);
        cutover(&mut peer, &mut creator);
        let (target, length) = creator.seal_stream(b"first direct packet", &mut wire, 104).unwrap();
        assert_eq!(target, guest_room_address);
        let mut plaintext = [0; 64];
        assert_eq!(peer.open_at(Transport::Direct(creator_room_address), &wire[..length], &mut plaintext, 105),
            Some(PairPacket::Stream(19)));
        assert_eq!(&plaintext[..19], b"first direct packet");
        assert!(peer.open_at(Transport::Direct(creator_room_address), &wire[..length], &mut plaintext, 106).is_none());
        drop(hub);
        assert!(creator.seal_stream(b"retired seat", &mut wire, 107).is_none());
        drop(active);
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

#[cfg(test)]
mod home_path_tests;
