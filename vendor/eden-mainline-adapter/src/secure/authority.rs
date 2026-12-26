//! Quorum grants for the right to publish and admit after a coordinator loss.

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;
use std::sync::{Arc, Mutex, Weak};

use super::crypto::Entropy;
use super::roster_limits::MAX_ROOM_MEMBERS;

/// The requester starts measuring before transmitting. Voters hold their
/// reservation from receipt, longer than the requester's usable interval.
const USE_MS: u64 = 4_000;
const HOLD_MS: u64 = 5_000;
const LEASE_LABEL: &[u8] = b"multi/v5/authority/lease";
const ROSTER_LABEL: &[u8] = b"multi/v5/authority/roster";

pub type MemberId = [u8; 16];
pub const LEASE_REQUEST_BYTES: usize = 184;
pub const BALLOT_BYTES: usize = 80;

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct VoterIdentity {
    pub member: MemberId,
    pub verification_key: [u8; 32],
}

/// Voters must receive the same committed roster via authenticated member
/// control. Application occupants are not authority voters until this commit.
#[derive(Clone)]
pub struct AuthorityRoster {
    room: [u8; 16],
    generation: u64,
    members: [Option<VoterIdentity>; MAX_ROOM_MEMBERS],
    hash: [u8; 32],
    count: usize,
}

impl AuthorityRoster {
    pub fn new(room: [u8; 16], generation: u64, ordered: &[VoterIdentity]) -> Option<Self> {
        if room == [0; 16] || generation == 0 || !(1..=MAX_ROOM_MEMBERS).contains(&ordered.len()) {
            return None;
        }
        let mut digest = Sha256::new();
        digest.update(ROSTER_LABEL);
        digest.update(room);
        digest.update(generation.to_be_bytes());
        digest.update([ordered.len() as u8]);
        let mut members = [None; MAX_ROOM_MEMBERS];
        for (index, voter) in ordered.iter().enumerate() {
            let key = VerifyingKey::from_bytes(&voter.verification_key).ok()?;
            if key.is_weak()
                || voter.member == [0; 16]
                || index > 0 && ordered[index - 1].member >= voter.member
                || ordered[..index]
                    .iter()
                    .any(|id| id.verification_key == voter.verification_key)
            {
                return None;
            }
            digest.update(voter.member);
            digest.update(voter.verification_key);
            members[index] = Some(*voter);
        }
        Some(Self {
            room,
            generation,
            members,
            hash: digest.finalize().into(),
            count: ordered.len(),
        })
    }

    pub(super) fn fingerprint(&self) -> [u8; 32] {
        self.hash
    }

    pub fn scope(&self) -> ([u8; 16], u64) {
        (self.room, self.generation)
    }

    pub fn voters(&self) -> impl Iterator<Item = VoterIdentity> + '_ {
        self.members.iter().copied().flatten()
    }

    pub(super) fn accepts_snapshot(&self, room: [u8; 16], previous: u64) -> bool {
        self.room == room
            && (self.generation == previous || previous.checked_add(1) == Some(self.generation))
    }

    pub(super) fn members(&self) -> impl Iterator<Item = MemberId> + '_ {
        self.members.iter().flatten().map(|voter| voter.member)
    }

    pub(super) fn generation(&self) -> u64 {
        self.generation
    }

    pub(super) fn find(&self, member: MemberId) -> Option<(usize, VoterIdentity)> {
        self.members
            .iter()
            .copied()
            .flatten()
            .enumerate()
            .find(|(_, id)| id.member == member)
    }

    pub(super) fn has_quorum(&self, message: &[u8], votes: &[Ballot]) -> bool {
        if !(self.count / 2 + 1..=MAX_ROOM_MEMBERS).contains(&votes.len()) {
            return false;
        }
        let mut signers = 0u8;
        for vote in votes {
            if let Some(position) = self.ballot_slot(message, vote) {
                signers |= 1 << position;
            }
        }
        signers.count_ones() as usize > self.count / 2
    }

    fn ballot_slot(&self, message: &[u8], vote: &Ballot) -> Option<usize> {
        let (position, voter) = self.find(vote.member)?;
        let key = VerifyingKey::from_bytes(&voter.verification_key).ok()?;
        key.verify_strict(message, &Signature::from_bytes(&vote.signature)).ok()?;
        Some(position)
    }

    pub(super) fn majority(&self) -> usize {
        self.count / 2 + 1
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LeaseRequest {
    pub room: [u8; 16],
    pub roster: [u8; 32],
    pub coordinator: MemberId,
    pub term: u64,
    pub sequence: u64,
    pub nonce: [u8; 16],
    pub candidate_signature: [u8; 64],
}

impl LeaseRequest {
    /// These bytes travel only on an authenticated member control path.
    pub(super) fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }

    // A proposal signature must never be usable as its author's vote.
    fn ballot_digest(&self) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"multi/v5/authority/ballot");
        hash.update(self.encode());
        hash.finalize().into()
    }

    pub fn encode(&self) -> [u8; LEASE_REQUEST_BYTES] {
        let mut out = [0; LEASE_REQUEST_BYTES];
        out[..120].copy_from_slice(&self.bytes());
        out[120..].copy_from_slice(&self.candidate_signature);
        out
    }

    /// Decode shape only. Voting and collection both verify the registered
    /// candidate key and match the committed roster before accepting a vote.
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let data = <&[u8; LEASE_REQUEST_BYTES]>::try_from(bytes).ok()?;
        if &data[..LEASE_LABEL.len()] != LEASE_LABEL
            || data[LEASE_LABEL.len()..24].iter().any(|&byte| byte != 0)
        {
            return None;
        }
        Some(Self {
            room: data[24..40].try_into().ok()?,
            roster: data[40..72].try_into().ok()?,
            coordinator: data[72..88].try_into().ok()?,
            term: u64::from_be_bytes(data[88..96].try_into().ok()?),
            sequence: u64::from_be_bytes(data[96..104].try_into().ok()?),
            nonce: data[104..120].try_into().ok()?,
            candidate_signature: data[120..].try_into().ok()?,
        })
    }

    fn matches(&self, roster: &AuthorityRoster) -> bool {
        if self.room != roster.room
            || self.roster != roster.hash
            || self.term == 0
            || self.sequence == 0
            || self.nonce == [0; 16]
        {
            return false;
        }
        let Some((_, candidate)) = roster.find(self.coordinator) else {
            return false;
        };
        VerifyingKey::from_bytes(&candidate.verification_key).is_ok_and(|key| {
            key.verify_strict(
                &self.bytes(),
                &Signature::from_bytes(&self.candidate_signature),
            )
            .is_ok()
        })
    }

    fn bytes(&self) -> [u8; 120] {
        let mut out = [0; 120];
        let label = LEASE_LABEL.len();
        out[..label].copy_from_slice(LEASE_LABEL);
        out[24..40].copy_from_slice(&self.room);
        out[40..72].copy_from_slice(&self.roster);
        out[72..88].copy_from_slice(&self.coordinator);
        out[88..96].copy_from_slice(&self.term.to_be_bytes());
        out[96..104].copy_from_slice(&self.sequence.to_be_bytes());
        out[104..].copy_from_slice(&self.nonce);
        out
    }
}

#[derive(Clone, Copy)]
pub struct Ballot {
    pub member: MemberId,
    pub signature: [u8; 64],
}

impl Ballot {
    pub fn encode(&self) -> [u8; BALLOT_BYTES] {
        let mut out = [0; BALLOT_BYTES];
        out[..16].copy_from_slice(&self.member);
        out[16..].copy_from_slice(&self.signature);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let data = <&[u8; BALLOT_BYTES]>::try_from(bytes).ok()?;
        Some(Self {
            member: data[..16].try_into().ok()?,
            signature: data[16..].try_into().ok()?,
        })
    }
}

#[derive(Default)]
struct LocalGrant {
    observed_ms: u64,
    held: Option<(LeaseRequest, u64)>,
}

/// The signing key stays inside the live room worker. A restarted process has
/// a new key and therefore cannot vote under its previous committed roster.
pub struct Voter {
    room: [u8; 16],
    member: MemberId,
    signer: SigningKey,
    roster: Option<[u8; 32]>,
    hold_until_ms: u64,
    last: Option<LeaseRequest>,
    transition: Option<[u8; 32]>,
    private_install: Option<(u64, MemberId, [u8; 32])>,
    suspended: bool,
    tenure: Arc<Mutex<LocalGrant>>,
    pub(super) predecessor: Option<[u8; 32]>,
}

impl Voter {
    pub fn new(
        room: [u8; 16],
        member: MemberId,
        entropy: &mut impl Entropy,
    ) -> std::io::Result<Self> {
        if room == [0; 16] || member == [0; 16] {
            return Err(std::io::ErrorKind::InvalidInput.into());
        }
        let mut seed = Zeroizing::new([0; 32]);
        entropy.fill(&mut seed[..])?;
        let signer = SigningKey::from_bytes(&seed);
        Ok(Self {
            room,
            member,
            signer,
            roster: None,
            hold_until_ms: 0,
            last: None,
            transition: None,
            private_install: None,
            suspended: false,
            tenure: Arc::default(),
            predecessor: None,
        })
    }

    pub(super) fn room(&self) -> [u8; 16] {
        self.room
    }

    pub fn identity(&self) -> VoterIdentity {
        VoterIdentity {
            member: self.member,
            verification_key: self.signer.verifying_key().to_bytes(),
        }
    }

    /// Pin the initial committed roster delivered through the admitted control
    /// channel. Later versions are installed only by a verified joint commit.
    pub fn register(&mut self, roster: &AuthorityRoster) -> bool {
        if self.suspended || self.transition.is_some() || self.roster.is_some() || !self.belongs(roster) {
            return false;
        }
        self.roster = Some(roster.hash);
        true
    }

    /// Register the electorate for a planned handover. An exact retry leaves
    /// its existing vote holds and transition state intact.
    pub fn register_planned(&mut self, roster: &AuthorityRoster) -> bool {
        let Some(existing) = self.roster else {
            return self.register(roster);
        };
        !self.suspended && self.transition.is_none() && existing == roster.hash && self.belongs(roster)
    }

    pub(super) fn may_retire_unarmed(&self, roster: &AuthorityRoster, now: u64) -> bool {
        self.may_retire_with_pin(roster.fingerprint(), now)
    }

    pub(super) fn may_retire_with_pin(&self, fingerprint: [u8; 32], now: u64) -> bool {
        self.roster == Some(fingerprint) && self.observe(now)
    }

    pub(super) fn may_approve_private(&self, next: &AuthorityRoster, now: u64) -> bool {
        self.belongs(next) && self.hold_until_ms <= now && self.observe(now)
    }

    fn belongs(&self, roster: &AuthorityRoster) -> bool {
        roster.room == self.room
            && roster
                .find(self.member)
                .is_some_and(|(_, voter)| voter == self.identity())
    }

    fn advance_clock(&mut self, now_ms: u64) -> bool {
        if self.observe(now_ms) {
            return true;
        }
        self.suspend();
        false
    }

    fn observe(&self, now_ms: u64) -> bool {
        let Ok(mut grant) = self.tenure.lock() else { return false; };
        if self.suspended || now_ms < grant.observed_ms {
            return false;
        }
        grant.observed_ms = now_ms;
        true
    }

    fn reset_grant(&mut self) {
        let observed_ms = self.tenure.lock().unwrap_or_else(|e| e.into_inner()).observed_ms;
        self.tenure = Arc::new(Mutex::new(LocalGrant { observed_ms, held: None }));
    }

    /// A resume with an uncertain monotonic time cannot retain voting rights.
    pub fn suspend(&mut self) {
        self.tenure = Arc::default();
        self.suspended = true;
    }

    pub fn vote(
        &mut self,
        roster: &AuthorityRoster,
        request: LeaseRequest,
        now_ms: u64,
    ) -> Option<Ballot> {
        if !self.advance_clock(now_ms)
            || self.roster != Some(roster.hash)
            || self.transition.is_some()
            || !request.matches(roster)
            || !self.permits_candidate(request.term, request.coordinator)
        {
            return None;
        }
        if let Some(last) = self.last {
            if request == last {
                return (now_ms < self.hold_until_ms).then(|| self.sign(&request.ballot_digest()));
            }
            if request.term < last.term
                || request.term == last.term
                    && (request.coordinator != last.coordinator
                        || request.sequence <= last.sequence)
                || now_ms < self.hold_until_ms
                    && (request.term != last.term || request.coordinator != last.coordinator)
            {
                return None;
            }
        }
        self.hold_until_ms = now_ms.checked_add(HOLD_MS)?;
        self.last = Some(request);
        self.tenure.lock().ok()?.held = Some((request, self.hold_until_ms));
        Some(self.sign(&request.ballot_digest()))
    }

    /// Identify the coordinator from a quorum proof for the current local
    /// vote. This authorizes switching to an already peer-proved transport.
    /// Only the candidate can use its own lease to admit new members.
    pub fn accept_certificate(
        &mut self, roster: &AuthorityRoster, request: LeaseRequest, votes: &[Ballot], now_ms: u64,
    ) -> Option<([u8; 16], u64, u64)> {
        if !self.advance_clock(now_ms)
            || self.roster != Some(roster.hash)
            || self.transition.is_some()
            || !request.matches(roster)
            || self.last != Some(request)
            || now_ms >= self.hold_until_ms
            || !roster.has_quorum(&request.ballot_digest(), votes)
        {
            return None;
        }
        Some((request.coordinator, request.term, request.sequence))
    }

    pub(super) fn sign(&self, message: &[u8]) -> Ballot {
        Ballot {
            member: self.member,
            signature: self.signer.sign(message).to_bytes(),
        }
    }

    /// Signing a transition fences this voter from renewing the old roster.
    /// Call only once the existing local lease lock has elapsed.
    pub fn vote_transition(&mut self, draft: &RosterTransition<'_>, now_ms: u64) -> Option<Ballot> {
        if !self.advance_clock(now_ms)
            || self.hold_until_ms > now_ms
            || !((self.roster == Some(draft.old.hash) && self.belongs(draft.old))
                || (self.roster.is_none() && self.belongs(draft.next)))
        {
            return None;
        }
        let bytes = draft.bytes();
        let hash = Sha256::digest(bytes).into();
        if self.transition.is_some_and(|old| old != hash) {
            return None;
        }
        self.reset_grant();
        self.transition = Some(hash);
        Some(self.sign(&bytes))
    }

    pub(super) fn hold_deadline(&self) -> u64 {
        self.hold_until_ms
    }

    /// The receipt, exact room/term and private certificate are validated by
    /// MigrationState before this mutation. No pre-retirement ballot can reset
    /// a voter's lease, old certificate or pending transition.
    pub(super) fn has_private_install(&self, term: u64, reference: [u8; 32]) -> bool {
        self.private_install.is_some_and(|(installed, _, digest)| (installed, digest) == (term, reference))
    }

    // Before the first takeover vote, last need not identify the new chair.
    // Bind both local proposals and received requests to the signed choice.
    fn permits_candidate(&self, term: u64, candidate: MemberId) -> bool {
        self.private_install.is_none_or(|(installed, chosen, _)| {
            term > installed || (term == installed && candidate == chosen)
        })
    }

    pub(super) fn install_retired_private(
        &mut self, previous: &AuthorityRoster, next: &AuthorityRoster,
        (term, candidate, reference): (u64, MemberId, [u8; 32]), now: u64,
    ) -> bool {
        if !self.advance_clock(now) || !self.belongs(next) || !self.belongs(previous) || next.find(candidate).is_none() {
            return false;
        }
        if let Some((installed_term, chosen, installed_reference)) = self.private_install {
            if term <= installed_term {
                return term == installed_term && candidate == chosen && reference == installed_reference
                    && self.roster == Some(next.hash) && self.predecessor == Some(previous.hash);
            }
        }
        if self.hold_until_ms > now || self.last.is_some_and(|last| last.term >= term) {
            return false;
        }
        self.reset_grant();
        self.predecessor = Some(previous.hash);
        self.roster = Some(next.hash);
        self.transition = None;
        self.private_install = Some((term, candidate, reference));
        true
    }

    pub fn install_transition(&mut self, transition: JointRoster<'_>) -> bool {
        if self.suspended
            || !self.belongs(transition.next)
            || self.roster.is_some_and(|hash| hash != transition.old.hash)
            || self
                .transition
                .is_some_and(|hash| hash != transition.commitment)
        {
            return false;
        }
        self.reset_grant();
        self.predecessor = Some(transition.old.hash);
        self.roster = Some(transition.next.hash);
        self.transition = None;
        true
    }
}

/// One local attempt. Reconstructing it from packets would let delayed replies
/// reset the authority deadline, so a caller retains this opaque object.
pub struct LeaseAttempt {
    request: LeaseRequest,
    tenure: Weak<Mutex<LocalGrant>>,
    pub(super) predecessor: Option<[u8; 32]>,
    started_ms: u64,
    until_ms: u64,
}

impl LeaseAttempt {
    pub fn begin(
        roster: &AuthorityRoster,
        candidate: &Voter,
        term: u64,
        sequence: u64,
        now_ms: u64,
        entropy: &mut impl Entropy,
    ) -> Option<Self> {
        if candidate.suspended || !candidate.permits_candidate(term, candidate.member)
            || candidate.roster != Some(roster.hash)
            || candidate.transition.is_some() || !candidate.observe(now_ms)
            || candidate.last.is_some_and(|last| {
                term < last.term || (term == last.term &&
                    (last.coordinator != candidate.member || sequence <= last.sequence))
                    || (now_ms < candidate.hold_until_ms &&
                        (term != last.term || last.coordinator != candidate.member))
            })
        {
            return None;
        }
        let mut nonce = [0; 16];
        entropy.fill(&mut nonce).ok()?;
        let mut request = LeaseRequest {
            room: roster.room,
            roster: roster.hash,
            coordinator: candidate.member,
            term,
            sequence,
            nonce,
            candidate_signature: [0; 64],
        };
        request.candidate_signature = candidate.sign(&request.bytes()).signature;
        request.matches(roster).then_some(Self {
            request,
            tenure: Arc::downgrade(&candidate.tenure),
            predecessor: candidate.predecessor,
            started_ms: now_ms,
            until_ms: now_ms.checked_add(USE_MS)?,
        })
    }

    pub fn request(&self) -> LeaseRequest {
        self.request
    }

    pub fn finish(self, roster: &AuthorityRoster, votes: &[Ballot], now_ms: u64) -> Option<Lease> {
        if self.tenure.strong_count() == 0 || now_ms < self.started_ms
            || now_ms >= self.until_ms
            || !self.request.matches(roster)
            || !roster.has_quorum(&self.request.ballot_digest(), votes)
        {
            return None;
        }
        // A remote majority cannot replace the candidate's own live lock.
        // Re-read it after collecting signatures, including the clock floor
        // advanced by other operations since this attempt began.
        let owner = self.tenure.upgrade()?;
        let mut grant = owner.lock().ok()?;
        let (held, until) = grant.held?;
        if held != self.request || now_ms < grant.observed_ms || now_ms >= until {
            return None;
        }
        grant.observed_ms = now_ms;
        Some(Lease {
            request: self.request,
            tenure: self.tenure,
            predecessor: self.predecessor,
            chair: roster.find(self.request.coordinator)?.1,
            roster_generation: roster.generation,
            checked_ms: now_ms,
            until_ms: self.until_ms,
            invalid: false,
        })
    }
}

pub struct Lease {
    request: LeaseRequest,
    tenure: Weak<Mutex<LocalGrant>>,
    pub(super) predecessor: Option<[u8; 32]>,
    pub(super) chair: VoterIdentity,
    roster_generation: u64,
    checked_ms: u64,
    until_ms: u64,
    invalid: bool,
}

impl Lease {
    pub(crate) fn owned_by(&self, voter: &Voter) -> bool {
        self.tenure.ptr_eq(&Arc::downgrade(&voter.tenure))
    }

    pub(super) fn supersedes(&self, previous: &Self) -> bool {
        (self.request.term, self.request.sequence) >
            (previous.request.term, previous.request.sequence)
            && (self.cohort() == previous.cohort() || self.predecessor == Some(previous.cohort()))
    }

    pub(super) fn cohort(&self) -> [u8; 32] {
        self.request.roster
    }

    pub(super) fn digest(&self) -> [u8; 32] {
        self.request.digest()
    }

    pub(super) fn bound_to(&self, member: MemberId, roster_generation: u64) -> bool {
        self.request.coordinator == member && self.roster_generation == roster_generation
    }

    pub fn permits(
        &mut self,
        roster: &AuthorityRoster,
        member: MemberId,
        term: u64,
        now_ms: u64,
    ) -> bool {
        if self.invalid || self.tenure.strong_count() == 0 || now_ms < self.checked_ms || now_ms >= self.until_ms {
            self.invalidate();
            return false;
        }
        self.checked_ms = now_ms;
        self.request.roster == roster.hash
            && self.request.room == roster.room
            && self.request.coordinator == member
            && self.request.term == term
    }

    pub(super) fn valid_for(&self, room: [u8; 16], now_ms: u64) -> bool {
        !self.invalid && self.tenure.strong_count() != 0
            && now_ms >= self.checked_ms
            && now_ms < self.until_ms
            && self.request.room == room
    }

    pub(super) fn allow_room(&mut self, room: [u8; 16], now_ms: u64) -> Option<u64> {
        if self.invalid || self.tenure.strong_count() == 0
            || now_ms < self.checked_ms
            || now_ms >= self.until_ms
            || self.request.room != room
        {
            self.invalidate();
            return None;
        }
        self.checked_ms = now_ms;
        Some(self.request.term)
    }

    pub fn invalidate(&mut self) {
        self.invalid = true;
    }

    pub fn until_ms(&self) -> u64 {
        self.until_ms
    }
}

const TRANSITION_LABEL: &[u8] = b"multi/v5/authority/change";

pub struct RosterTransition<'a> {
    old: &'a AuthorityRoster,
    next: &'a AuthorityRoster,
}

impl<'a> RosterTransition<'a> {
    pub fn new(old: &'a AuthorityRoster, next: &'a AuthorityRoster) -> Option<Self> {
        // Application roster announcements can coalesce multiple joins or departures.
        // Sign the exact old and next cohorts, including their explicit generations.
        (old.room == next.room && old.generation < next.generation).then_some(Self { old, next })
    }

    fn bytes(&self) -> [u8; 128] {
        let mut out = [0; 128];
        out[..TRANSITION_LABEL.len()].copy_from_slice(TRANSITION_LABEL);
        out[32..48].copy_from_slice(&self.old.room);
        out[48..80].copy_from_slice(&self.old.hash);
        out[80..112].copy_from_slice(&self.next.hash);
        out[112..120].copy_from_slice(&self.old.generation.to_be_bytes());
        out[120..].copy_from_slice(&self.next.generation.to_be_bytes());
        out
    }

    /// Reference carried with ballots and both halves of a joint certificate.
    pub fn reference(&self) -> [u8; 32] {
        Sha256::digest(self.bytes()).into()
    }

    pub(super) fn authenticates(&self, ballot: &Ballot, next: bool) -> bool {
        let roster = if next { self.next } else { self.old };
        roster.ballot_slot(&self.bytes(), ballot).is_some()
    }

    pub fn commit(&self, old: &[Ballot], next: &[Ballot]) -> Option<JointRoster<'a>> {
        let bytes = self.bytes();
        if !self.old.has_quorum(&bytes, old) || !self.next.has_quorum(&bytes, next) {
            return None;
        }
        Some(JointRoster {
            old: self.old,
            next: self.next,
            commitment: Sha256::digest(bytes).into(),
        })
    }
}

/// Validated joint commit. A removed process cannot install the new roster.
#[derive(Clone, Copy)]
pub struct JointRoster<'a> {
    old: &'a AuthorityRoster,
    next: &'a AuthorityRoster,
    commitment: [u8; 32],
}

#[cfg(test)]
mod tests {
    use super::*;

    fn random(byte: u8) -> impl Entropy {
        move |out: &mut [u8]| {
            out.fill(byte);
            Ok(())
        }
    }

    fn voter(number: u8) -> Voter {
        Voter::new([1; 16], [number; 16], &mut random(number + 10)).unwrap()
    }

    #[test]
    fn private_term_rejects_an_alternate_before_the_first_lease_vote() {
        let (mut chosen, mut other) = (voter(2), voter(3));
        let keys = [chosen.identity(), other.identity()];
        let old = AuthorityRoster::new([1; 16], 1, &keys).unwrap();
        let next = AuthorityRoster::new([1; 16], 2, &keys).unwrap();
        let pin = (2, chosen.identity().member, [7; 32]);
        assert!(chosen.install_retired_private(&old, &next, pin, 1));
        assert!(other.register(&next));
        let alternate = LeaseAttempt::begin(&next, &other, 2, 1, 1, &mut random(5)).unwrap();
        assert!(chosen.vote(&next, alternate.request(), 2).is_none());
        assert!(other.install_retired_private(&old, &next, pin, 2));
        assert!(LeaseAttempt::begin(&next, &other, 2, 1, 3, &mut random(6)).is_none());
        assert!(other.vote(&next, alternate.request(), 3).is_none());
        let valid = LeaseAttempt::begin(&next, &chosen, 2, 1, 4, &mut random(7)).unwrap();
        let votes = [chosen.vote(&next, valid.request(), 5).unwrap(),
                     other.vote(&next, valid.request(), 5).unwrap()];
        assert!(valid.finish(&next, &votes, 6).is_some());
    }

    #[test]
    fn joint_commit_can_skip_application_generations() {
        let (mut creator, mut incumbent, mut newcomer) = (voter(2), voter(3), voter(4));
        let room = [1; 16];
        let old = AuthorityRoster::new(room, 1, &[creator.identity(), incumbent.identity()]).unwrap();
        let next = AuthorityRoster::new(
            room,
            4,
            &[creator.identity(), incumbent.identity(), newcomer.identity()],
        ).unwrap();
        let unchosen = AuthorityRoster::new(
            room,
            3,
            &[creator.identity(), incumbent.identity(), newcomer.identity()],
        ).unwrap();
        assert!(creator.register(&old));
        assert!(incumbent.register(&old));
        let change = RosterTransition::new(&old, &next).unwrap();
        let a = creator.vote_transition(&change, 1).unwrap();
        let b = incumbent.vote_transition(&change, 1).unwrap();
        let c = newcomer.vote_transition(&change, 1).unwrap();
        assert!(change.commit(&[a], &[b, c]).is_none());
        assert!(RosterTransition::new(&old, &unchosen).unwrap().commit(&[a, b], &[b, c]).is_none());
        assert!(RosterTransition::new(&next, &old).is_none());
        assert!(RosterTransition::new(&next, &next).is_none());
        let joint = change.commit(&[a, b], &[b, c]).unwrap();
        assert!(creator.install_transition(joint));
        assert!(incumbent.install_transition(joint));
        assert!(newcomer.install_transition(joint));
    }

    #[test]
    fn majority_waits_out_previous_coordinator_and_counts_each_signer_once() {
        let (mut first, mut second, mut third) = (voter(2), voter(3), voter(4));
        let roster = AuthorityRoster::new(
            [1; 16],
            1,
            &[first.identity(), second.identity(), third.identity()],
        )
        .unwrap();
        assert!(first.register(&roster));
        assert!(second.register(&roster));
        assert!(third.register(&roster));
        let a = LeaseAttempt::begin(&roster, &first, 1, 1, 0, &mut random(20)).unwrap();
        let encoded = a.request().encode();
        let a_request = LeaseRequest::decode(&encoded).unwrap();
        assert!(a_request == a.request());
        assert!(LeaseRequest::decode(&encoded[..encoded.len() - 1]).is_none());
        let mut impersonation = a_request;
        impersonation.coordinator = second.member;
        assert!(third.vote(&roster, impersonation, 99).is_none());
        let a1 = first.vote(&roster, a_request, 100).unwrap();
        let ballot_bytes = second.vote(&roster, a_request, 110).unwrap().encode();
        let a2 = Ballot::decode(&ballot_bytes).unwrap();
        assert!(!roster.has_quorum(&a_request.ballot_digest(), &[a1, a1]));
        let mut lease = a.finish(&roster, &[a1, a2], 140).unwrap();
        assert!(!lease.supersedes(&lease));
        let until = lease.until_ms();
        assert!(!lease.permits(&roster, [3; 16], 1, 200));
        assert!(lease.permits(&roster, [2; 16], 1, until - 1));
        assert!(!lease.permits(&roster, [2; 16], 1, until));
        assert!(!lease.permits(&roster, [2; 16], 1, until - 2));

        assert!(LeaseAttempt::begin(&roster, &second, 2, 1, 3_990, &mut random(21)).is_none());
        let b = LeaseAttempt::begin(&roster, &second, 2, 1, 5_110, &mut random(21)).unwrap();
        let b_request = b.request();
        let b3 = third.vote(&roster, b_request, 5_110).unwrap();
        assert_eq!(second.hold_until_ms, 5_110);
        let b2 = second.vote(&roster, b_request, 5_110).unwrap();
        assert!(!roster.has_quorum(&b_request.ballot_digest(), &[b2, a1]));
        let mut replacement = b.finish(&roster, &[b2, b3], 5_150).unwrap();
        assert!(replacement.permits(&roster, [3; 16], 2, 5_150));
        assert!(second.vote(&roster, a_request, 5_151).is_none());
        assert!(!lease.permits(&roster, [2; 16], 1, 5_151));
    }

    #[test]
    fn surviving_member_accepts_only_a_quorum_for_its_live_vote() {
        let (mut a, mut b, mut c) = (voter(2), voter(3), voter(4));
        let roster = AuthorityRoster::new([1; 16], 1, &[a.identity(), b.identity(), c.identity()]).unwrap();
        assert!(a.register(&roster));
        assert!(b.register(&roster));
        assert!(c.register(&roster));
        let old = LeaseAttempt::begin(&roster, &a, 1, 1, 0, &mut random(20)).unwrap().request();
        let a_vote = a.vote(&roster, old, 1).unwrap();
        let b_vote = b.vote(&roster, old, 1).unwrap();
        let votes = [a_vote, b_vote];
        assert!(c.accept_certificate(&roster, old, &votes, 2).is_none());
        c.vote(&roster, old, 2).unwrap();
        assert!(c.accept_certificate(&roster, old, &[a_vote, a_vote], 3).is_none());
        assert_eq!(c.accept_certificate(&roster, old, &votes, 3), Some(([2; 16], 1, 1)));
        assert!(c.accept_certificate(&roster, old, &votes, 5_002).is_none());

        let next = LeaseAttempt::begin(&roster, &b, 2, 1, 5_003, &mut random(21)).unwrap().request();
        let b_next = b.vote(&roster, next, 5_003).unwrap();
        let c_next = c.vote(&roster, next, 5_003).unwrap();
        assert!(c.accept_certificate(&roster, old, &votes, 5_004).is_none());
        assert_eq!(c.accept_certificate(&roster, next, &[b_next, c_next], 5_004), Some(([3; 16], 2, 1)));
        c.suspend();
        assert!(c.accept_certificate(&roster, next, &[b_next, c_next], 5_005).is_none());
    }

    #[test]
    fn two_require_both_voters_before_a_graceful_change_to_one() {
        let (mut first, mut second) = (voter(2), voter(3));
        let old = AuthorityRoster::new([1; 16], 1, &[first.identity(), second.identity()]).unwrap();
        let next = AuthorityRoster::new([1; 16], 2, &[second.identity()]).unwrap();
        assert!(first.register(&old));
        assert!(second.register(&old));
        let try_one = LeaseAttempt::begin(&old, &second, 2, 1, 0, &mut random(20)).unwrap();
        let vote = second.vote(&old, try_one.request(), 1).unwrap();
        assert!(try_one.finish(&old, &[vote], 2).is_none());
        let change = RosterTransition::new(&old, &next).unwrap();
        let a = first.vote_transition(&change, 10).unwrap();
        assert!(second.vote_transition(&change, 5_000).is_none());
        let b = second.vote_transition(&change, 5_001).unwrap();
        assert!(change.commit(&[b], &[b]).is_none());
        let joint = change.commit(&[a, b], &[b]).unwrap();
        assert!(!first.install_transition(joint));
        assert!(second.install_transition(joint));
        let new = LeaseAttempt::begin(&next, &second, 3, 1, 5_002, &mut random(21)).unwrap();
        assert!(first.vote(&next, new.request(), 5_003).is_none());
        let ballot = second.vote(&next, new.request(), 5_003).unwrap();
        assert!(new.finish(&next, &[ballot], 5_004).is_some());
    }

    #[test]
    fn remote_majority_cannot_override_local_grant_or_clock() {
        for case in 0..4 {
            let (mut a, mut b, mut c) = (voter(2), voter(3), voter(4));
            let roster = AuthorityRoster::new([1; 16], 1, &[a.identity(), b.identity(), c.identity()]).unwrap();
            assert!(a.register(&roster) && b.register(&roster) && c.register(&roster));
            let pending = LeaseAttempt::begin(&roster, &a, 1, 1, 10, &mut random(20)).unwrap();
            let rival = LeaseAttempt::begin(&roster, &b, 1, 1, 10, &mut random(21)).unwrap();
            let request = pending.request();
            let votes = [b.vote(&roster, request, 11).unwrap(), c.vote(&roster, request, 11).unwrap()];
            match case {
                0 => {} // missing
                1 => { a.vote(&roster, rival.request(), 12).unwrap(); }
                2 => { a.vote(&roster, request, 14).unwrap(); } // finish clock rolled back
                _ => { a.vote(&roster, request, 12).unwrap(); }
            }
            assert_eq!(pending.finish(&roster, &votes, 13).is_some(), case == 3);
        }
    }

    #[test]
    fn proposal_is_not_a_vote_and_suspension_revokes_outstanding_work() {
        for rollback in [false, true] {
            let mut a = voter(2);
            let roster = AuthorityRoster::new([1; 16], 1, &[a.identity()]).unwrap();
            assert!(a.register(&roster));
            let begin = |v: &Voter, n| LeaseAttempt::begin(&roster, v, 1, n, 10, &mut random(n as u8)).unwrap();
            let proposal = begin(&a, 1);
            let forged = Ballot { member: a.member, signature: proposal.request().candidate_signature };
            assert!(proposal.finish(&roster, &[forged], 11).is_none());
            let outstanding = begin(&a, 2);
            let current = begin(&a, 3);
            let vote = a.vote(&roster, outstanding.request(), 11).unwrap();
            let next_vote = a.vote(&roster, current.request(), 12).unwrap();
            let mut live = current.finish(&roster, &[next_vote], 13).unwrap();
            if rollback {
                assert!(a.vote(&roster, outstanding.request(), 9).is_none());
            } else {
                a.suspend();
            }
            assert!(outstanding.finish(&roster, &[vote], 14).is_none());
            assert!(!live.permits(&roster, a.member, 1, 14));
        }
    }

    #[test]
    fn replayed_ballots_expire_and_an_unregistered_restart_cannot_vote() {
        let mut incumbent = voter(2);
        let roster = AuthorityRoster::new([1; 16], 1, &[incumbent.identity()]).unwrap();
        assert!(incumbent.register(&roster));
        let a = LeaseAttempt::begin(&roster, &incumbent, 1, 1, 0, &mut random(22)).unwrap();
        let req = a.request();
        let ballot = incumbent.vote(&roster, req, 1).unwrap();
        assert!(a.finish(&roster, &[ballot], 4_000).is_none());
        let mut restarted = Voter::new([1; 16], [2; 16], &mut random(23)).unwrap();
        assert!(!restarted.register(&roster));
        assert!(restarted.vote(&roster, req, 5_100).is_none());
        assert!(incumbent.vote(&roster, req, 5_001).is_none());
        incumbent.suspend();
        assert!(LeaseAttempt::begin(&roster, &incumbent, 2, 1, 5_100, &mut random(24)).is_none());
    }

    #[test]
    fn roster_fences_conflicting_changes_and_rejects_duplicate_keys() {
        let (mut a, b, c) = (voter(2), voter(3), voter(4));
        let first = a.identity();
        let alias = VoterIdentity {
            member: [7; 16],
            ..first
        };
        assert!(AuthorityRoster::new([1; 16], 1, &[first, alias]).is_none());
        let initial = AuthorityRoster::new([1; 16], 1, &[first, b.identity()]).unwrap();
        let next = AuthorityRoster::new([1; 16], 2, &[first, b.identity(), c.identity()]).unwrap();
        let fork = AuthorityRoster::new([1; 16], 2, &[first]).unwrap();
        assert!(a.register(&initial));
        assert!(
            a.vote_transition(&RosterTransition::new(&initial, &next).unwrap(), 0)
                .is_some()
        );
        assert!(
            a.vote_transition(&RosterTransition::new(&initial, &fork).unwrap(), 1)
                .is_none()
        );
        assert!(LeaseAttempt::begin(&initial, &a, 1, 1, 2, &mut random(30)).is_none());
    }
}
