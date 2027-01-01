//! Bounded snapshot for an authenticated successor member.

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::{Arc, Weak};
use std::sync::atomic::{AtomicBool, Ordering};

use hkdf::Hkdf;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::{RoomCode, TransferPolicy};
use super::authority::{AuthorityRoster, Ballot, Lease, LeaseRequest, MemberId, Voter};
use super::control::Grant;
use super::member_control::{MemberControl, MemberSide};
use super::pair_session::PairSession;
use super::pairs::PairIdentity;
use super::planned_handover::{PlannedHandover, Preparation, PrivateApproval, Retirement};
use super::roster_limits::{MAX_ROOM_CAPACITY, MAX_ROOM_MEMBERS, MAX_ROOM_PEERS, MIN_ROOM_CAPACITY};

const MEMBER_ROUTES_END: usize = 80 + MAX_ROOM_MEMBERS * 20;
pub const SNAPSHOT_BYTES: usize = MEMBER_ROUTES_END + 12;

// Both endpoints verify the exact signed retirement and the elected lease
// before using this binding. Preserve the lease-only path for legacy restores.
pub(super) fn active_context(retired: &Retirement, lease_digest: [u8; 32]) -> [u8; 32] {
    Sha256::new()
        .chain_update(b"multi/v6/planned-active")
        .chain_update(Sha256::digest(retired.as_bytes()))
        .chain_update(lease_digest)
        .finalize().into()
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct MemberRoute {
    pub member: MemberId,
    pub virtual_ip: Ipv4Addr,
}

/// All deadlines are original UTC milliseconds. Transport leases use a
/// separate monotonic clock, while invite deadlines retain their wall clock.
pub struct MigrationState {
    adopted: Arc<AtomicBool>,
    cohort: Option<([u8; 32], Weak<()>)>,
    pub(super) planned_chair: Option<MemberId>,
    planned_only: bool,
    transfer_policy: TransferPolicy,
    private_transfer: bool,
    private_window: Option<(u64, u64)>,
    planned_attempt: Option<[u8; 32]>,
    room: [u8; 16],
    term: u64,
    roster_generation: u64,
    capacity: u8,
    invite: Option<MigrationInvite>,
    members: [Option<MemberRoute>; MAX_ROOM_MEMBERS],
    /// 0.3.4: everybody who stays said that it can move again: the place of the host, which did not, and the members
    /// that can host eight, one bit per place. None when somebody did not say it: the encoded state is then the one
    /// that 0.3.2 and 0.3.3 read.
    claims: Option<(u8, u8)>,
}

/// Created by the adapter from one proved pair on its current socket.
#[derive(Clone)]
pub struct VerifiedRoute {
    pair: PairIdentity,
    local: usize,
    endpoint: SocketAddrV4,
    member_live: Weak<()>,
    route_live: Weak<()>,
    migration: Zeroizing<[u8; 32]>,
    pub(super) shadow_nonces: Arc<super::shadow_control::ShadowNonces>,
    pub(super) former_chair: Option<[u8; 32]>,
    pub(super) relay: Option<super::relay::RouteBinding>,
    pub(super) relay_live: Option<Weak<()>>,
    pub(super) standby_allocation: Option<Weak<()>>,
    pub(super) admitted_leg_until: Option<u64>,
}

impl VerifiedRoute {
    pub(super) fn new(
        pair: PairIdentity, local: usize, endpoint: SocketAddrV4, member_live: Weak<()>,
        route_live: Weak<()>, migration: Zeroizing<[u8; 32]>,
        shadow_nonces: Arc<super::shadow_control::ShadowNonces>,
    ) -> Self {
        Self { pair, local, endpoint, member_live, route_live, migration, shadow_nonces, former_chair: None, relay: None,
            relay_live: None, standby_allocation: None, admitted_leg_until: None }
    }

    pub(super) fn live(&self) -> bool {
        self.member_live.strong_count() != 0 && self.route_live.strong_count() != 0
            && self.relay_live.as_ref().is_none_or(|live| live.strong_count() != 0)
            && self.standby_allocation.as_ref().is_none_or(|live| live.strong_count() != 0)
    }

    pub(super) fn matches_relay_lives(&self, path: &Arc<()>, leg: &Arc<()>) -> bool {
        self.route_live.ptr_eq(&Arc::downgrade(path))
            && self.relay_live.as_ref().is_some_and(|live| live.ptr_eq(&Arc::downgrade(leg)))
    }

    pub(super) fn member_control(
        &self, certificate: &[u8; 32], grant: Grant, side: MemberSide,
    ) -> Box<MemberControl> {
        let domain = if self.former_chair.is_some() {
            &b"multi/v6/former-chair/active"[..]
        } else {
            &b"multi/v6/member-migration/control"[..]
        };
        let mut control = self.control_in_domain(certificate, grant, side, domain);
        if let Some(relay) = self.relay.filter(|_| self.former_chair.is_some()) {
            control.set_former_relay(relay);
        }
        control
    }

    pub(super) fn control_in_domain(
        &self, certificate: &[u8; 32], grant: Grant, side: MemberSide, domain: &[u8],
    ) -> Box<MemberControl> {
        let mut exporter = Zeroizing::new([0; 32]);
        Hkdf::<Sha256>::new(Some(certificate), &self.migration[..])
            .expand(domain, &mut exporter[..])
            .expect("fixed key length");
        Box::new(MemberControl::new(grant, &exporter, side))
    }

    pub(super) fn matches(
        &self,
        room: [u8; 16],
        term: u64,
        roster: u64,
        local: MemberId,
        peer: MemberId,
    ) -> bool {
        self.live() && self.pair.room == room
            && self.pair.coordinator_generation == term
            && self.pair.roster_generation <= roster
            && self.pair.members[self.local] == local
            && self.pair.members[self.local ^ 1] == peer
    }
}

pub struct RestoredMember {
    pub member: MemberRoute,
    pub endpoint: SocketAddrV4,
    pub relay: Option<super::relay::RouteBinding>,
    pub control: Box<MemberControl>,
    /// What it said about itself in its join (`wire::CLAIMS`).
    pub(super) claims: u32,
    member_live: Weak<()>,
    route_live: Weak<()>,
    relay_live: Option<Weak<()>>,
}

impl RestoredMember {
    pub(super) fn live(&self) -> bool {
        self.member_live.strong_count() != 0 && self.route_live.strong_count() != 0
            && self.relay_live.as_ref().is_none_or(|live| live.strong_count() != 0)
    }

    pub(super) fn relay_lifetime(&self) -> Option<Weak<()>> {
        self.relay_live.clone()
    }

    pub(super) fn lifetimes(&self) -> (Weak<()>, Weak<()>) {
        (self.member_live.clone(), self.route_live.clone())
    }
}

pub struct Successor {
    pub(super) current_snapshot: Weak<()>,
    pub(super) room: [u8; 16],
    pub(super) coordinator: MemberId,
    pub(super) capacity: u8,
    pub(super) transfer_policy: TransferPolicy,
    pub(super) roster_generation: u64,
    pub(super) members: [Option<RestoredMember>; MAX_ROOM_PEERS],
    pub(super) lease: Lease,
    pub(super) planned: Option<[u8; 32]>,
    pub(super) private_deadline: Option<u64>,
    pub(super) invite: Option<MigrationInvite>,
    pub(super) sampled_utc_ms: u64,
    pub(super) sampled_monotonic_ms: u64,
}

pub struct RestoredSeat {
    pub seat: super::SeatId,
    pub route: RestoredMember,
}

pub struct RestoredHost {
    pub driver: Box<super::SecureRendezvous>,
    pub seats: [Option<RestoredSeat>; MAX_ROOM_PEERS],
}

pub struct MigrationInvite {
    pub deadline_ms: u64,
    pub display_until_ms: u64,
    pub current: RoomCode,
    pub previous: Option<(RoomCode, u64)>,
}

impl MigrationState {
    pub fn new(
        scope: ([u8; 16], u64, u64),
        capacity: u8,
        invite: Option<MigrationInvite>,
        members: [Option<MemberRoute>; MAX_ROOM_MEMBERS],
    ) -> Option<Self> {
        let (room, term, roster_generation) = scope;
        let count = members
            .iter()
            .position(Option::is_none)
            .unwrap_or(members.len());
        if room == [0; 16]
            || term == 0
            || roster_generation == 0
            || !(MIN_ROOM_CAPACITY..=MAX_ROOM_CAPACITY).contains(&capacity)
            || count == 0
            || count > usize::from(capacity)
            || members[count..].iter().any(Option::is_some)
            || invite.as_ref().is_some_and(|invite| {
                invite.deadline_ms == 0
                    || invite.display_until_ms == 0
                    || invite.previous.as_ref().is_some_and(|(code, until)| {
                        code.as_bytes() == invite.current.as_bytes()
                            || *until == 0
                            || *until > invite.display_until_ms
                    })
            })
        {
            return None;
        }
        let mut previous = [0; 16];
        for (index, route) in members[..count].iter().flatten().enumerate() {
            if route.member <= previous
                || route.virtual_ip.is_unspecified()
                || route.virtual_ip.is_multicast()
                || route.virtual_ip.is_broadcast()
                || members[..index]
                    .iter()
                    .flatten()
                    .any(|old| old.virtual_ip == route.virtual_ip)
            {
                return None;
            }
            previous = route.member;
        }
        Some(Self {
            adopted: Arc::default(),
            cohort: None,
            planned_chair: None,
            planned_only: false,
            transfer_policy: TransferPolicy::Strict,
            private_transfer: false,
            private_window: None,
            planned_attempt: None,
            room,
            term,
            roster_generation,
            capacity,
            invite,
            members,
            claims: None,
        })
    }

    /// Model the binding produced by opening an authenticated snapshot in a
    /// native debug fixture. Keep `live_channel` alive while testing adoption.
    #[cfg(all(
        feature = "host-test-fixtures",
        debug_assertions,
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    pub fn bind_for_host_test(
        mut self, cohort: &AuthorityRoster, live_channel: &Arc<()>,
    ) -> Option<Self> {
        if self.cohort.is_some()
            || cohort.scope() != (self.room, self.roster_generation)
            || !cohort.members().eq(self.members.iter().flatten().map(|route| route.member))
        {
            return None;
        }
        self.bind_cohort(cohort.fingerprint(), Arc::downgrade(live_channel));
        Some(self)
    }

    // Only an authenticated, current snapshot can authorize adoption. A
    // locally constructed or decoded snapshot alone conveys no authority.
    pub(super) fn bind_cohort(&mut self, hash: [u8; 32], live: Weak<()>) {
        self.cohort = Some((hash, live));
    }

    pub(super) fn share_adoption(&mut self, adopted: Arc<AtomicBool>) {
        self.adopted = adopted;
    }

    fn claim(&self) -> bool {
        !self.adopted.swap(true, Ordering::AcqRel)
    }

    pub(super) fn current(&self) -> bool {
        self.cohort.as_ref().is_some_and(|(_, live)| live.strong_count() != 0)
    }

    fn eligible(&self, voters: &AuthorityRoster, predecessor: Option<[u8; 32]>) -> bool {
        let Some((hash, _)) = &self.cohort else { return false; };
        if !self.current() || !voters.accepts_snapshot(self.room, self.roster_generation) {
            return false;
        }
        if voters.generation() == self.roster_generation {
            return voters.fingerprint() == *hash;
        }
        // A smaller roster is valid only after this exact old electorate
        // jointly authorized the change. A fresh singleton has no lineage.
        predecessor == Some(*hash) && voters.members().all(|id| {
            self.members.iter().flatten().any(|entry| entry.member == id)
        })
    }

    pub fn scope(&self) -> ([u8; 16], u64, u64) {
        (self.room, self.term, self.roster_generation)
    }

    pub fn members(&self) -> &[Option<MemberRoute>; MAX_ROOM_MEMBERS] {
        &self.members
    }

    pub fn capacity(&self) -> u8 {
        self.capacity
    }

    pub(super) fn transfer_policy(&self) -> TransferPolicy {
        self.transfer_policy
    }

    /// 0.3.4: what the members said in their joins, one bit per place, for the next host.
    pub(super) fn carry_claims(&mut self, host: MemberId, moves: u8, eight: u8) {
        let place = self.members.iter().flatten().position(|entry| entry.member == host);
        let others = place.map(|place| self.everybody() & !(1 << place)).filter(|others| *others != 0);
        self.claims = others.filter(|others| moves & others == *others)
            .and_then(|others| Some((u8::try_from(place?).ok()?, eight & others)));
    }

    fn everybody(&self) -> u8 {
        u8::try_from((1u32 << self.members.iter().flatten().count()) - 1).expect("at most eight members")
    }

    /// What `member` said, as the next host keeps it (`wire::CLAIMS`).
    pub(super) fn claims_of(&self, member: &MemberId) -> u32 {
        use super::wire::{HOSTS_EIGHT, MOVES_AGAIN};
        let place = self.members.iter().flatten().position(|entry| entry.member == *member);
        match (self.claims, place) {
            (Some((host, eight)), Some(place)) if place != usize::from(host) => {
                MOVES_AGAIN | if eight & 1 << place != 0 { HOSTS_EIGHT } else { 0 }
            }
            _ => 0,
        }
    }

    pub(super) fn set_transfer_policy(&mut self, policy: TransferPolicy) {
        self.transfer_policy = policy;
    }

    pub(super) fn mark_private_transfer(&mut self) {
        self.private_transfer = true;
    }

    /// Whether the authenticated snapshot is for a private exception attempt.
    pub fn private_transfer(&self) -> bool {
        self.private_transfer
    }

    pub(super) fn bind_private_window(&mut self, first_seen: u64, until: u64) {
        self.private_window = Some((first_seen, until));
    }

    fn private_window_allows(&self, now: u64) -> bool {
        !self.private_transfer || self.private_window.is_some_and(|(start, end)| start <= now && now < end)
    }

    pub(super) fn restrict_to_planned(&mut self) {
        self.planned_only = true;
    }

    pub(super) fn bind_planned_attempt(&mut self, digest: [u8; 32]) {
        self.planned_attempt = Some(digest);
    }

    pub(super) fn planned_attempt(&self) -> Option<[u8; 32]> {
        self.planned_attempt
    }

    pub(super) fn planned_only(&self) -> bool {
        self.planned_only
    }

    pub(crate) fn encode(&self) -> Zeroizing<[u8; SNAPSHOT_BYTES]> {
        let mut out = Zeroizing::new([0; SNAPSHOT_BYTES]);
        out[..5].copy_from_slice(b"EDMS\x01");
        out[5] = self.capacity;
        out[6] = u8::from(self.planned_only);
        out[7] = self.transfer_policy as u8 | (u8::from(self.private_transfer) << 1);
        out[8..24].copy_from_slice(&self.room);
        out[24..32].copy_from_slice(&self.term.to_be_bytes());
        out[32..40].copy_from_slice(&self.roster_generation.to_be_bytes());
        if let Some(invite) = &self.invite {
            out[40..48].copy_from_slice(&invite.deadline_ms.to_be_bytes());
            out[48..56].copy_from_slice(&invite.display_until_ms.to_be_bytes());
            out[56..64].copy_from_slice(invite.current.as_bytes());
            if let Some((code, until)) = &invite.previous {
                out[64..72].copy_from_slice(code.as_bytes());
                out[72..80].copy_from_slice(&until.to_be_bytes());
            }
        }
        for (slot, member) in out[80..MEMBER_ROUTES_END]
            .as_chunks_mut::<20>()
            .0
            .iter_mut()
            .zip(self.members)
        {
            if let Some(member) = member {
                slot[..16].copy_from_slice(&member.member);
                slot[16..20].copy_from_slice(&member.virtual_ip.octets());
            }
        }
        if let Some((host, eight)) = self.claims {
            out[MEMBER_ROUTES_END..MEMBER_ROUTES_END + 3].copy_from_slice(&[1, eight, host]);
        }
        out
    }

    pub(crate) fn decode(bytes: &[u8; SNAPSHOT_BYTES]) -> Option<Self> {
        if &bytes[..5] != b"EDMS\x01" || bytes[6] > 1 || bytes[7] > 3
            || bytes[MEMBER_ROUTES_END + 3..] != [0; 9]
        {
            return None;
        }
        let word = |start| {
            Some(u64::from_be_bytes(
                bytes.get(start..start + 8)?.try_into().ok()?,
            ))
        };
        let invite = if bytes[40..80] == [0; 40] {
            None
        } else {
            let current = RoomCode::parse(bytes[56..64].try_into().ok()?).ok()?;
            let previous = if bytes[64..80] == [0; 16] {
                None
            } else {
                Some((
                    RoomCode::parse(bytes[64..72].try_into().ok()?).ok()?,
                    word(72)?,
                ))
            };
            Some(MigrationInvite {
                deadline_ms: word(40)?,
                display_until_ms: word(48)?,
                current,
                previous,
            })
        };
        let mut members = [None; MAX_ROOM_MEMBERS];
        for (slot, member) in bytes[80..MEMBER_ROUTES_END].as_chunks::<20>().0.iter().zip(&mut members) {
            if *slot != [0; 20] {
                *member = Some(MemberRoute {
                    member: slot[..16].try_into().ok()?,
                    virtual_ip: Ipv4Addr::from(<[u8; 4]>::try_from(&slot[16..]).ok()?),
                });
            }
        }
        let mut snapshot = Self::new(
            (bytes[8..24].try_into().ok()?, word(24)?, word(32)?),
            bytes[5],
            invite,
            members,
        )?;
        match [bytes[MEMBER_ROUTES_END], bytes[MEMBER_ROUTES_END + 1], bytes[MEMBER_ROUTES_END + 2]] {
            [0, 0, 0] => {}
            [1, eight, host] => {
                let others = snapshot.everybody() & !1u8.checked_shl(host.into())?;
                if eight & !others != 0 || others == 0 || others == snapshot.everybody() { return None; }
                snapshot.claims = Some((host, eight));
            }
            _ => return None,
        }
        snapshot.planned_only = bytes[6] == 1;
        snapshot.transfer_policy = TransferPolicy::decode(bytes[7] & 1)?;
        snapshot.private_transfer = bytes[7] & 2 != 0;
        if snapshot.private_transfer && (!snapshot.planned_only
            || snapshot.transfer_policy != TransferPolicy::PrivateVoluntary)
        {
            return None;
        }
        Some(snapshot)
    }

    /// Verify the old coordinator's exact commitment before staging returning routes.
    pub fn verifies_preparation(&self, plan: &PlannedHandover<'_>, prepared: &Preparation) -> bool {
        let (Some(chair), Some((cohort, _))) = (self.planned_chair, &self.cohort) else {
            return false;
        };
        self.current() && *cohort == plan.predecessor.fingerprint()
            && plan.verifies_prepared(self, chair, prepared)
    }

    /// Validate the source of a planned retirement against the exact authenticated snapshot.
    pub fn verifies_planned(&self, plan: &PlannedHandover<'_>, retirement: &Retirement) -> bool {
        let (Some(chair), Some((cohort, _))) = (self.planned_chair, &self.cohort) else {
            return false;
        };
        self.current() && *cohort == plan.predecessor.fingerprint()
            && plan.verifies_retired(self, chair, retirement)
    }

    /// A private ballot endorses one prepared transfer while the old chair
    /// remains authoritative. It never edits the voter's installed roster.
    pub fn vote_private_transfer(
        &self, voter: &Voter, plan: &PlannedHandover<'_>, prepared: &Preparation, now: u64,
    ) -> Option<Ballot> {
        if !self.private_transfer || !self.private_window_allows(now)
            || !self.verifies_preparation(plan, prepared)
            || !voter.may_approve_private(plan.survivors, now)
        {
            return None;
        }
        Some(PrivateApproval::sign(prepared, voter))
    }

    /// Open the exact successor electorate only after the incumbent's
    /// irrevocable retirement. The normal short lease is still required.
    pub fn install_private_transfer(
        &self, voter: &mut Voter, plan: &PlannedHandover<'_>,
        (prepared, retired): (&Preparation, &Retirement), votes: &[Ballot], now: u64,
    ) -> bool {
        if !self.private_transfer || !self.private_window_allows(now) || self.adopted.load(Ordering::Acquire)
            || !self.verifies_preparation(plan, prepared) || !self.verifies_planned(plan, retired)
        {
            return false;
        }
        let Some(approval) = PrivateApproval::check(prepared, plan.survivors, votes) else { return false; };
        self.term.checked_add(1).is_some_and(|term| voter.install_retired_private(
            plan.predecessor, plan.survivors, (term, plan.candidate, approval.digest()), now,
        ))
    }

    pub(super) fn live_invite(&self, conservative_utc_ms: u64, grace_ms: u64) -> Option<MigrationInvite> {
        self.invite.as_ref().filter(|invite| {
            conservative_utc_ms != 0 && conservative_utc_ms < invite.deadline_ms
                && conservative_utc_ms < invite.display_until_ms.saturating_add(grace_ms)
        }).and_then(|invite| Some(MigrationInvite {
            deadline_ms: invite.deadline_ms,
            display_until_ms: invite.display_until_ms,
            current: RoomCode::parse(*invite.current.as_bytes()).ok()?,
            previous: invite.previous.as_ref()
                .filter(|(_, until)| conservative_utc_ms < *until)
                .and_then(|(code, until)| Some((RoomCode::parse(*code.as_bytes()).ok()?, *until))),
        }))
    }

    pub fn begin_former_chair(
        &self, control: &mut MemberControl, plan: &PlannedHandover<'_>,
        prepared: &Preparation, now_ms: u64, entropy: &mut impl super::Entropy,
    ) -> Option<Box<super::former_chair::FormerChairProbe>> {
        let source = &self.cohort.as_ref()?.1;
        if !control.owns_snapshot(source) {
            return None;
        }
        super::former_chair::FormerChairProbe::new(
            self, control, plan, prepared, now_ms, entropy,
        )
    }

    pub(super) fn lifetime(&self) -> Option<Weak<()>> {
        Some(self.cohort.as_ref()?.1.clone())
    }

    /// Stage an authenticated successor control without acquiring a lease,
    /// claiming the snapshot, or becoming an admission authority.
    pub fn prepare_shadow(
        &self, plan: &PlannedHandover<'_>, prepared: &Preparation,
        member: MemberId, side: MemberSide, route: VerifiedRoute,
    ) -> Option<super::shadow_control::ShadowControl> {
        if !self.verifies_preparation(plan, prepared) || plan.survivors.find(member).is_none()
            || member == plan.candidate || route.former_chair.is_some()
            || self.planned_chair == Some(member)
        {
            return None;
        }
        let (local, peer) = match side {
            MemberSide::Coordinator => (plan.candidate, member),
            MemberSide::Member => (member, plan.candidate),
        };
        if !route.matches(self.room, self.term, self.roster_generation, local, peer) {
            return None;
        }
        let transfer = prepared.as_bytes()[32..64].try_into().ok()?;
        let grant = self.migrated_grant(
            member, self.term.checked_add(1)?, plan.survivors.generation(),
        )?;
        let control = route.control_in_domain(
            &transfer, grant, side, b"multi/v6/planned-standby",
        );
        Some(super::shadow_control::ShadowControl::new(
            route, control, side, member, transfer, self.cohort.as_ref()?.1.clone(),
        ))
    }

    /// Authorize after retirement on the already installed transport.
    /// The active control derives separate keys from the new lease.
    pub fn authorize_staged(
        &self, lease: Lease, voter: &Voter, plan: &PlannedHandover<'_>,
        receipts: (&Preparation, &Retirement), clocks: (u64, u64),
        staged: &[&super::shadow_control::ShadowControl],
    ) -> Option<Successor> {
        use super::shadow_control::ShadowPhase;

        let transfer: &[u8; 32] = receipts.0.as_bytes()[32..64].try_into().ok()?;
        if staged.len() > MAX_ROOM_PEERS || staged.iter().enumerate().any(|(index, control)| {
            control.side != MemberSide::Coordinator || control.transfer != *transfer
                || (self.planned_chair == Some(control.member))
                    != (control.route.former_chair.as_ref() == Some(transfer))
                || !control.confirmed(ShadowPhase::Installed)
                || staged[..index].iter().any(|old| old.member == control.member)
        }) {
            return None;
        }
        let routes = staged.iter().map(|control| control.route.clone()).collect::<Vec<_>>();
        self.authorize_ready(lease, voter, plan, receipts, clocks, &routes)
    }

    pub fn follow_staged(
        &self, (voter, pair): (&mut Voter, &mut PairSession), plan: &PlannedHandover<'_>,
        receipts: (&Preparation, &Retirement), certificate: (LeaseRequest, &[Ballot]),
        now_ms: u64, staged: &super::shadow_control::ShadowControl,
    ) -> Option<Box<MemberControl>> {
        if staged.side != MemberSide::Member || staged.member != voter.identity().member
            || staged.transfer != receipts.0.as_bytes()[32..64]
            || staged.route.relay.is_some_and(|relay| relay.transfer != staged.transfer
                || plan.survivors.find(relay.member).is_none())
            || !staged.confirmed(super::shadow_control::ShadowPhase::Installed)
            || !self.verifies_preparation(plan, receipts.0) || !self.verifies_planned(plan, receipts.1)
            || certificate.0.coordinator != plan.candidate
            || certificate.0.term != self.term.checked_add(1)?
            || !self.private_window_allows(now_ms)
            || self.private_transfer && !voter.has_private_install(certificate.0.term, PrivateApproval::reference(receipts.0))
            || pair.identity() != staged.route.pair
        {
            return None;
        }
        let context = active_context(receipts.1, certificate.0.digest());
        self.follow_bound(voter, plan.survivors, certificate, pair, (now_ms, context), Some(&staged.route))
    }

    /// Only the named successor of a verified irrevocable retirement may stage
    /// a room which can later leave the short-lived election lease.
    pub fn authorize_planned(
        &self, lease: Lease, voter: &Voter, plan: &PlannedHandover<'_>,
        receipts: (&Preparation, &Retirement), clocks: (u64, u64), routes: &[VerifiedRoute],
    ) -> Option<Successor> {
        // A successor with followers must prove installation for each leg.
        if !routes.is_empty() {
            return None;
        }
        self.authorize_ready(lease, voter, plan, receipts, clocks, routes)
    }

    fn authorize_ready(
        &self, lease: Lease, voter: &Voter, plan: &PlannedHandover<'_>,
        receipts: (&Preparation, &Retirement), clocks: (u64, u64), routes: &[VerifiedRoute],
    ) -> Option<Successor> {
        if voter.identity().member != plan.candidate
            || !lease.owned_by(voter)
            || lease.predecessor != Some(plan.predecessor.fingerprint())
            || !self.private_window_allows(clocks.0)
            || self.private_transfer && !voter.has_private_install(self.term.checked_add(1)?, PrivateApproval::reference(receipts.0))
            || !self.verifies_preparation(plan, receipts.0) || !self.verifies_planned(plan, receipts.1)
        {
            return None;
        }
        if routes.iter().any(|route| route.relay.is_some_and(|relay| {
            relay.transfer != receipts.0.as_bytes()[32..64]
                || plan.survivors.find(relay.member).is_none()
        })) {
            return None;
        }
        let context = active_context(receipts.1, lease.digest());
        let mut successor = self.authorize_bound(
            (lease, context), plan.survivors, plan.candidate, self.term.checked_add(1)?, clocks, routes,
        )?;
        // A transfer may cross the display boundary while the code is still
        // inside its promised grace. The ordinary restore path stays display-only.
        successor.invite = self.live_invite(clocks.1, super::driver::GRACE_MS);
        successor.planned = Some(plan.manifest);
        Some(successor)
    }

    /// Check the locally accepted successor lease for an already verified
    /// planned retirement. The relay can carry standby control before this.
    pub(super) fn accepted_relay_lease_until(
        &self, plan: &PlannedHandover<'_>, prepared: &Preparation, voter: &mut Voter,
        (request, ballots): (LeaseRequest, &[Ballot]), now: u64,
    ) -> Option<u64> {
        if !self.private_window_allows(now) || !self.eligible(plan.survivors, voter.predecessor)
            || request.term != self.term.checked_add(1)? || request.coordinator != plan.candidate
            || self.private_transfer && !voter.has_private_install(request.term, PrivateApproval::reference(prepared))
        {
            return None;
        }
        voter.accept_certificate(plan.survivors, request, ballots, now)?;
        Some(voter.hold_deadline())
    }

    /// Establish the follower control only after accepting a live quorum
    /// certificate. The caller retires the former coordinator channel.
    pub fn follow(
        &self,
        voter: &mut Voter,
        voters: &AuthorityRoster,
        certificate: (LeaseRequest, &[Ballot]),
        pair: &mut PairSession,
        now_ms: u64,
    ) -> Option<Box<MemberControl>> {
        if self.planned_only {
            return None;
        }
        self.follow_bound(voter, voters, certificate, pair, (now_ms, certificate.0.digest()), None)
    }

    fn follow_bound(
        &self, voter: &mut Voter, voters: &AuthorityRoster,
        certificate: (LeaseRequest, &[Ballot]), pair: &mut PairSession,
        (now_ms, context): (u64, [u8; 32]), ready_route: Option<&VerifiedRoute>,
    ) -> Option<Box<MemberControl>> {
        if !self.eligible(voters, voter.predecessor) {
            return None;
        }
        let (request, ballots) = certificate;
        let (coordinator, term, _) = voter.accept_certificate(voters, request, ballots, now_ms)?;
        let member = voter.identity().member;
        let route = if let Some(route) = ready_route { route.clone() } else { pair.successor_route()? };
        if term <= self.term || coordinator == member
            || ![member, coordinator].into_iter().all(|id| {
                self.members.iter().flatten().any(|entry| entry.member == id)
            })
            || !route.matches(self.room, self.term, self.roster_generation, member, coordinator)
            || !pair.advance_migration(term)
            || !self.claim()
        {
            return None;
        }
        let grant = self.migrated_grant(member, term, voters.generation())?;
        Some(route.member_control(&context, grant, MemberSide::Member))
    }

    pub(super) fn migrated_grant(&self, member: MemberId, term: u64, roster: u64) -> Option<Grant> {
        Some(Grant {
            room: self.room,
            member,
            transfer_policy: self.transfer_policy,
            coordinator_generation: term,
            // The coordinator sends the existing committed roster as the
            // first frame on the rekeyed control channel.
            roster_generation: roster.checked_sub(1)?,
            capacity: self.capacity,
        })
    }

    /// Verify the elected successor, exact live members and every retained route.
    /// The authenticated original snapshot can authorize the same voter set,
    /// or a jointly committed removal. The new set cannot add identities.
    pub fn authorize(
        &self,
        lease: Lease,
        voters: &AuthorityRoster,
        successor: MemberId,
        term: u64,
        clocks: (u64, u64),
        routes: &[VerifiedRoute],
    ) -> Option<Successor> {
        if self.planned_only || routes.iter().any(|route| route.former_chair.is_some() || route.relay.is_some()) {
            return None;
        }
        let context = lease.digest();
        self.authorize_bound((lease, context), voters, successor, term, clocks, routes)
    }

    fn authorize_bound(
        &self, (mut lease, context): (Lease, [u8; 32]), voters: &AuthorityRoster,
        successor: MemberId, term: u64, clocks: (u64, u64), routes: &[VerifiedRoute],
    ) -> Option<Successor> {
        let (now_monotonic_ms, conservative_utc_ms) = clocks;
        if term <= self.term
            || !lease.permits(voters, successor, term, now_monotonic_ms)
            || !self.eligible(voters, lease.predecessor)
            || routes.len() > MAX_ROOM_PEERS
        {
            return None;
        }
        let mut members: [Option<RestoredMember>; MAX_ROOM_PEERS] = std::array::from_fn(|_| None);
        let mut filled = 0;
        for voter in voters.members() {
            let member = *self
                .members
                .iter()
                .flatten()
                .find(|member| member.member == voter)?;
            if voter == successor {
                continue;
            }
            let route = routes.iter().find(|route| {
                route.matches(
                    self.room,
                    self.term,
                    self.roster_generation,
                    successor,
                    voter,
                )
            })?;
            if members[..filled]
                .iter()
                .flatten()
                .any(|m| match (m.relay, route.relay) {
                    (None, None) => m.endpoint == route.endpoint,
                    (Some(a), Some(b)) => a.nonce == b.nonce,
                    _ => false,
                })
            {
                return None;
            }
            members[filled] = Some(RestoredMember {
                member,
                claims: self.claims_of(&voter),
                endpoint: route.endpoint,
                relay: route.relay,
                relay_live: route.relay_live.clone(),
                member_live: route.member_live.clone(),
                route_live: route.route_live.clone(),
                control: route.member_control(
                    &context,
                    self.migrated_grant(voter, term, voters.generation())?,
                    MemberSide::Coordinator,
                ),
            });
            filled += 1;
        }
        if filled != routes.len()
            || voters.generation() == self.roster_generation
                && filled + 1 != self.members.iter().flatten().count()
        {
            return None;
        }
        if !self.claim() { return None; }
        Some(Successor {
            transfer_policy: self.transfer_policy,
            private_deadline: self.private_window.map(|(_, until)| until),
            current_snapshot: self.cohort.as_ref()?.1.clone(),
            room: self.room,
            coordinator: successor,
            capacity: self.capacity,
            roster_generation: voters.generation(),
            members,
            lease,
            planned: None,
            invite: self.live_invite(conservative_utc_ms, 0),
            sampled_utc_ms: conservative_utc_ms,
            sampled_monotonic_ms: now_monotonic_ms,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_code(byte: u8) -> RoomCode {
        RoomCode::parse([byte; 8]).unwrap()
    }

    #[cfg(all(
        feature = "host-test-fixtures",
        debug_assertions,
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    ))]
    #[test]
    fn host_fixture_binds_only_the_same_roster_and_tracks_its_channel() {
        let room = [1; 16];
        let voter = |n| Voter::new(room, [n; 16], &mut |bytes: &mut [u8]| {
            bytes.fill(n);
            Ok(())
        }).unwrap().identity();
        let votes = [voter(2), voter(3)];
        let cohort = AuthorityRoster::new(room, 4, &votes).unwrap();
        let wrong_generation = AuthorityRoster::new(room, 5, &votes).unwrap();
        let wrong_member = AuthorityRoster::new(room, 4, &[votes[0], voter(4)]).unwrap();
        let mut members = [None; 8];
        for (slot, n) in members.iter_mut().zip(2..=3) {
            *slot = Some(MemberRoute {
                member: [n; 16], virtual_ip: Ipv4Addr::new(10, 0, 0, n),
            });
        }
        let snapshot = || MigrationState::new((room, 1, 4), 4, None, members).unwrap();
        let live = Arc::new(());
        assert!(!snapshot().eligible(&cohort, None));
        assert!(snapshot().bind_for_host_test(&wrong_generation, &live).is_none());
        assert!(snapshot().bind_for_host_test(&wrong_member, &live).is_none());
        let bound = snapshot().bind_for_host_test(&cohort, &live).unwrap();
        assert!(bound.eligible(&cohort, None));
        drop(live);
        assert!(!bound.eligible(&cohort, None));
        assert!(bound.bind_for_host_test(&cohort, &Arc::new(())).is_none());
    }

    #[test]
    fn full_rosters_keep_the_legacy_snapshot_offsets() {
        for capacity in [4u8, 8] {
            let mut routes = [None; 8];
            let mut expected = [0u8; 252];
            expected[..5].copy_from_slice(b"EDMS\x01");
            expected[5] = capacity;
            expected[8..24].fill(1);
            expected[31] = 2;
            expected[39] = 3;
            for (index, route) in routes[..usize::from(capacity)].iter_mut().enumerate() {
                let id = index as u8 + 1;
                *route = Some(MemberRoute {
                    member: [id; 16],
                    virtual_ip: Ipv4Addr::new(192, 0, 2, id),
                });
                let start = 80 + 20 * index;
                expected[start..start + 16].fill(id);
                expected[start + 16..start + 20].copy_from_slice(&[192, 0, 2, id]);
            }
            let snapshot = MigrationState::new(([1; 16], 2, 3), capacity, None, routes).unwrap();
            assert_eq!(&*snapshot.encode(), &expected);
            assert_eq!(&*MigrationState::decode(&expected).unwrap().encode(), &expected);
        }
    }

    /// What the players said about themselves goes over with the room only when everybody who stays can move again.
    /// Otherwise the room's last state is byte for byte the one that 0.3.2 and 0.3.3 read.
    #[test]
    fn claims_go_over_only_when_everybody_who_stays_can_move_again() {
        use crate::secure::wire::{HOSTS_EIGHT, MOVES_AGAIN};
        let mut routes = [None; 8];
        for (slot, id) in routes.iter_mut().zip(1..=4u8) {
            *slot = Some(MemberRoute { member: [id; 16], virtual_ip: Ipv4Addr::new(10, 0, 0, id) });
        }
        let state = || MigrationState::new(([1; 16], 2, 3), 8, None, routes).unwrap();
        let plain = state().encode();
        assert_eq!(plain[MEMBER_ROUTES_END..], [0; 12]);
        // Member 2 is the host. Everybody else can move again, 1 and 4 can host eight.
        let mut all = state();
        all.carry_claims([2; 16], 0b1101, 0b1001);
        let encoded = all.encode();
        assert_eq!(encoded[..MEMBER_ROUTES_END], plain[..MEMBER_ROUTES_END]);
        assert_ne!(encoded[MEMBER_ROUTES_END..], [0; 12]);
        let read = MigrationState::decode(&encoded).unwrap();
        assert_eq!(*read.encode(), *encoded, "both sides sign the same bytes");
        let of = |state: &MigrationState, id: u8| state.claims_of(&[id; 16]);
        assert_eq!([1, 2, 3, 4].map(|id| of(&read, id)), [HOSTS_EIGHT | MOVES_AGAIN, 0, MOVES_AGAIN, HOSTS_EIGHT | MOVES_AGAIN]);
        assert_eq!(of(&read, 9), 0, "nobody of this room");
        // One who stays did not say it: nothing goes over, and an older member reads the state.
        for moves in [0b1100, 0b0101, 0b1001, 0] {
            let mut some = state();
            some.carry_claims([2; 16], moves, 0b1001);
            assert_eq!(*some.encode(), *plain, "{moves:#b}");
            assert_eq!([1, 2, 3, 4].map(|id| of(&some, id)), [0; 4]);
        }
        // Anything else in those bytes is no state of a room.
        for (at, value) in [(0, 2), (0, 0), (1, 0b1_0000), (1, 0b0010), (2, 4), (2, 9), (11, 1)] {
            let mut bytes = encoded.clone();
            bytes[MEMBER_ROUTES_END + at] = value;
            assert!(MigrationState::decode(&bytes).is_none(), "{at} {value}");
        }
    }

    #[test]
    fn snapshot_encodes_original_deadlines_and_rejects_bad_rosters() {
        let mut members = [None; 8];
        members[0] = Some(MemberRoute {
            member: [2; 16],
            virtual_ip: Ipv4Addr::new(10, 0, 0, 10),
        });
        members[1] = Some(MemberRoute {
            member: [3; 16],
            virtual_ip: Ipv4Addr::new(10, 0, 0, 11),
        });
        let invite = || Some(MigrationInvite {
            deadline_ms: 100,
            display_until_ms: 80,
            current: fake_code(b'0'),
            previous: Some((fake_code(b'1'), 70)),
        });
        let snapshot = MigrationState::new(([1; 16], 2, 3), 4, invite(), members).unwrap();
        let mut replay = MigrationState::new(([1; 16], 2, 3), 4, invite(), members).unwrap();
        replay.share_adoption(snapshot.adopted.clone());
        assert!(snapshot.claim());
        assert!(!replay.claim());
        let mut packet = snapshot.encode();
        let parsed = MigrationState::decode(&packet).unwrap();
        assert!(parsed.members == members);
        assert_eq!(parsed.scope(), ([1; 16], 2, 3));
        let invite_state = parsed.invite.unwrap();
        assert_eq!(invite_state.deadline_ms, 100);
        assert_eq!(invite_state.display_until_ms, 80);
        assert_eq!(invite_state.previous.unwrap().1, 70);
        let paused = MigrationState::new(([1; 16], 2, 3), 4, None, members).unwrap();
        let mut paused_wire = paused.encode();
        let mut golden = [0; 252];
        golden[..8].copy_from_slice(b"EDMS\x01\x04\0\0");
        golden[8..24].fill(1);
        golden[31] = 2;
        golden[39] = 3;
        golden[80..96].fill(2);
        golden[96..100].copy_from_slice(&[10, 0, 0, 10]);
        golden[100..116].fill(3);
        golden[116..120].copy_from_slice(&[10, 0, 0, 11]);
        assert_eq!(&*paused_wire, &golden);
        let parsed = MigrationState::decode(&paused_wire).unwrap();
        assert_eq!(parsed.scope(), ([1; 16], 2, 3));
        assert!(parsed.invite.is_none() && parsed.members == members);
        paused_wire[40] = 1;
        assert!(MigrationState::decode(&paused_wire).is_none());
        packet[251] = 1;
        assert!(MigrationState::decode(&packet).is_none());
        members[1] = members[0];
        assert!(MigrationState::new(([1; 16], 2, 3), 4, invite(), members).is_none());
    }
}
