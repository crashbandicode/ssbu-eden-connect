//! Planned hand-over binds an irrevocable retirement to one exact successor.
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use super::authority::{AuthorityRoster, Ballot, MemberId, Voter};
use super::migration::MigrationState;
use super::roster_limits::{MAX_CERTIFICATE_VOTES, MAX_ROOM_MEMBERS};

pub const RETIREMENT_BYTES: usize = 144;
const BODY_BYTES: usize = 80;
pub const PREPARATION_BYTES: usize = RETIREMENT_BYTES;
const PREPARE_LABEL: &[u8] = b"multi/v6/planned-prepare";
const RETIRE_LABEL: &[u8] = b"multi/v6/planned-retire";
const TRANSFER_LABEL: &[u8] = b"multi/v6/planned-transfer";

/// Whether the old coordinator gives up its seat along with the role.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Disposition {
    Leave = 0,
    Stay = 1,
}

impl Disposition {
    /// Derive the next electorate from the authenticated live voter order.
    pub fn survivor_roster(self, live: &AuthorityRoster, chair: MemberId) -> Option<AuthorityRoster> {
        let (room, generation) = live.scope();
        let next_generation = generation.checked_add(1)?;
        let mut ordered = [live.find(chair)?.1; MAX_ROOM_MEMBERS];
        let mut count = 0;
        for voter in live.voters() {
            if self == Self::Stay || voter.member != chair {
                ordered[count] = voter;
                count += 1;
            }
        }
        AuthorityRoster::new(room, next_generation, &ordered[..count])
    }

    fn for_rosters(predecessor: &AuthorityRoster, next: &AuthorityRoster, chair: MemberId) -> Option<Self> {
        let stays = next.find(chair).is_some();
        if predecessor.find(chair).is_none()
            || !predecessor.voters().filter(|voter| stays || voter.member != chair).eq(next.voters())
        {
            return None;
        }
        Some(if stays { Self::Stay } else { Self::Leave })
    }
}

pub struct PlannedHandover<'a> {
    pub predecessor: &'a AuthorityRoster,
    pub survivors: &'a AuthorityRoster,
    pub candidate: MemberId,
    pub manifest: [u8; 32],
}

impl PlannedHandover<'_> {
    pub fn disposition(&self, chair: MemberId) -> Option<Disposition> {
        Disposition::for_rosters(self.predecessor, self.survivors, chair)
    }

    fn body(&self, snapshot: &MigrationState, chair: MemberId) -> Option<[u8; BODY_BYTES]> {
        let (room, term, generation) = snapshot.scope();
        let next_term = term.checked_add(1)?;
        let disposition = self.disposition(chair)?;
        if self.manifest == [0; 32]
            || self.predecessor.scope() != (room, generation)
            || self.survivors.scope() != (room, generation.checked_add(1)?)
            || self.candidate == chair
            || self.survivors.find(self.candidate).is_none()
            || !self.predecessor.members().eq(snapshot.members().iter().flatten().map(|entry| entry.member))
            || disposition == Disposition::Stay && snapshot.planned_attempt().is_none()
        {
            return None;
        }

        let mut transfer = Sha256::new();
        transfer.update(TRANSFER_LABEL);
        transfer.update([disposition as u8]);
        transfer.update(self.manifest);
        transfer.update(self.predecessor.fingerprint());
        transfer.update(self.survivors.fingerprint());
        transfer.update(&snapshot.encode()[..]);
        if let Some(attempt) = snapshot.planned_attempt() {
            transfer.update(attempt);
        }

        let mut body = [0; BODY_BYTES];
        body[..16].copy_from_slice(&room);
        body[16..24].copy_from_slice(&term.to_be_bytes());
        body[24..32].copy_from_slice(&next_term.to_be_bytes());
        body[32..64].copy_from_slice(&transfer.finalize());
        body[64..].copy_from_slice(&self.candidate);
        Some(body)
    }

    pub(super) fn retirement_body(
        &self, snapshot: &MigrationState, voter: &Voter,
    ) -> Option<[u8; BODY_BYTES]> {
        let chair = voter.identity();
        if self.predecessor.find(chair.member)?.1 != chair || voter.room() != snapshot.scope().0 {
            return None;
        }
        self.body(snapshot, chair.member)
    }

    pub(super) fn verifies_prepared(
        &self, snapshot: &MigrationState, chair: MemberId, preparation: &Preparation,
    ) -> bool {
        self.verifies(snapshot, chair, PREPARE_LABEL, &preparation.0)
    }

    pub(super) fn verifies_retired(
        &self, snapshot: &MigrationState, chair: MemberId, retirement: &Retirement,
    ) -> bool {
        self.verifies(snapshot, chair, RETIRE_LABEL, &retirement.0)
    }

    fn verifies(
        &self, snapshot: &MigrationState, chair: MemberId, label: &[u8],
        proof: &[u8; RETIREMENT_BYTES],
    ) -> bool {
        let Some(body) = self.body(snapshot, chair) else { return false; };
        let Some((_, chair)) = self.predecessor.find(chair) else { return false; };
        let Ok(key) = VerifyingKey::from_bytes(&chair.verification_key) else { return false; };
        proof[..BODY_BYTES] == body
            && key.verify_strict(
                signed_message(label, &body).as_slice(),
                &Signature::from_bytes(proof[BODY_BYTES..].try_into().expect("fixed signature")),
            ).is_ok()
    }
}


/// Fixed public part of the sealed Prepare message. The exact snapshot
/// (which can contain an invite) stays on the encrypted member controls.
const GRAPH_START: usize = 216;
const ELIGIBLE_OFFSET: usize = GRAPH_START + MAX_ROOM_MEMBERS;
const CANDIDATE_START: usize = ELIGIBLE_OFFSET + 1;
const NONCE_START: usize = CANDIDATE_START + 16;
const NONCE_END: usize = NONCE_START + 16;
pub const MANIFEST_BYTES: usize = NONCE_END + 1;
pub const PREPARE_MESSAGE_BYTES: usize = MANIFEST_BYTES + PREPARATION_BYTES;

pub struct Manifest([u8; MANIFEST_BYTES]);

impl Manifest {
    /// This attempt identifier exists before the frozen snapshot is known.
    pub fn freeze_anchor(nonce: [u8; 16]) -> [u8; 32] {
        let mut hash = Sha256::new();
        hash.update(b"multi/v6/planned-freeze");
        hash.update(nonce);
        hash.finalize().into()
    }

    pub fn as_bytes(&self) -> &[u8; MANIFEST_BYTES] {
        &self.0
    }

    pub(super) fn digest(&self) -> [u8; 32] {
        Sha256::digest(self.0).into()
    }

    pub fn build(
        snapshot: &MigrationState, cohorts: [&AuthorityRoster; 3],
        roster: &super::member_control::Roster, graph: super::reachability::Reachability,
        turn: usize, nonce: [u8; 16],
    ) -> Option<Self> {
        let [prior, live, survivors] = cohorts;
        let (room, term, generation) = snapshot.scope();
        let (prior_room, prior_generation) = prior.scope();
        let next = term.checked_add(1)?;
        let survivor_generation = generation.checked_add(1)?;
        let chair = roster.coordinator();
        let disposition = Disposition::for_rosters(live, survivors, chair)?;
        if prior_room != room || prior_generation > generation
            || live.scope() != (room, generation) || survivors.scope() != (room, survivor_generation)
            || roster.generation() != generation || nonce == [0; 16]
            || snapshot.planned_chair.is_some_and(|expected| expected != chair)
            || !snapshot.members().iter().flatten().map(|entry| entry.member).eq(roster.members().iter().copied())
            || !live.members().eq(roster.members().iter().copied())
            || disposition == Disposition::Stay && snapshot.planned_attempt().is_none()
        {
            return None;
        }
        let (rows, eligible) = graph.fields();
        let graph = super::reachability::Reachability::new(roster, rows, eligible)?;
        let candidate = roster.members()[graph.candidate(turn)?];
        let mut map = Sha256::new();
        map.update(b"multi/v6/planned-address-map");
        map.update(chair);
        for route in snapshot.members().iter().flatten() {
            map.update(route.member);
            map.update(route.virtual_ip.octets());
        }
        let mut protected = Sha256::new();
        protected.update(&snapshot.encode()[..]);
        protected.update([disposition as u8]);
        let mut bytes = [0; MANIFEST_BYTES];
        bytes[..16].copy_from_slice(&room);
        for (dst, value) in bytes[16..56].as_chunks_mut::<8>().0.iter_mut().zip([
            term, next, prior_generation, generation, survivor_generation,
        ]) {
            dst.copy_from_slice(&value.to_be_bytes());
        }
        for (dst, hash) in bytes[56..GRAPH_START].as_chunks_mut::<32>().0.iter_mut().zip([
            prior.fingerprint(), live.fingerprint(), survivors.fingerprint(),
            map.finalize().into(), protected.finalize().into(),
        ]) {
            dst.copy_from_slice(&hash);
        }
        bytes[GRAPH_START..ELIGIBLE_OFFSET].copy_from_slice(&rows);
        bytes[ELIGIBLE_OFFSET] = eligible;
        bytes[CANDIDATE_START..NONCE_START].copy_from_slice(&candidate);
        bytes[NONCE_START..NONCE_END].copy_from_slice(&nonce);
        bytes[NONCE_END] = disposition as u8;
        Some(Self(bytes))
    }

    pub fn plan<'a>(
        &self, predecessor: &'a AuthorityRoster, survivors: &'a AuthorityRoster,
    ) -> Option<PlannedHandover<'a>> {
        if self.0[88..120] != predecessor.fingerprint()
            || self.0[120..152] != survivors.fingerprint()
        {
            return None;
        }
        Some(PlannedHandover {
            predecessor,
            survivors,
            candidate: self.0[CANDIDATE_START..NONCE_START].try_into().ok()?,
            manifest: self.digest(),
        })
    }

    pub fn encode(&self, prepared: &Preparation, output: &mut [u8]) -> Option<usize> {
        let output = output.get_mut(..PREPARE_MESSAGE_BYTES)?;
        output[..MANIFEST_BYTES].copy_from_slice(&self.0);
        output[MANIFEST_BYTES..].copy_from_slice(prepared.as_bytes());
        Some(PREPARE_MESSAGE_BYTES)
    }

    pub fn verify(
        input: &[u8; PREPARE_MESSAGE_BYTES],
        snapshot: &MigrationState,
        cohorts: [&AuthorityRoster; 3],
        roster: &super::member_control::Roster,
        turn: usize,
    ) -> Option<(Self, Preparation)> {
        let rows = input[GRAPH_START..ELIGIBLE_OFFSET].try_into().ok()?;
        let graph = super::reachability::Reachability::new(roster, rows, input[ELIGIBLE_OFFSET])?;
        let nonce = input[NONCE_START..NONCE_END].try_into().ok()?;
        let manifest = Self::build(snapshot, cohorts, roster, graph, turn, nonce)?;
        let prepared = manifest.match_preparation(input)?;
        snapshot.verifies_preparation(&manifest.plan(cohorts[1], cohorts[2])?, &prepared)
            .then_some((manifest, prepared))
    }

    /// Rebuild using the exact roster and snapshot authenticated locally. A
    /// valid frame still has to pass verifies_preparation before staging.
    pub fn match_preparation(&self, input: &[u8]) -> Option<Preparation> {
        if input.len() != PREPARE_MESSAGE_BYTES || input[..MANIFEST_BYTES] != self.0 {
            return None;
        }
        Some(Preparation::from_bytes(input[MANIFEST_BYTES..].try_into().ok()?))
    }
}

pub struct Preparation([u8; PREPARATION_BYTES]);

impl Preparation {
    pub fn from_bytes(bytes: [u8; PREPARATION_BYTES]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; PREPARATION_BYTES] {
        &self.0
    }

    /// Reference carried alongside the private-transfer ballots for this Prepare.
    pub fn private_transfer_reference(&self) -> [u8; 32] {
        PrivateApproval::reference(self)
    }

    pub(super) fn sign(body: [u8; BODY_BYTES], voter: &Voter) -> Self {
        Self(sign(PREPARE_LABEL, body, voter))
    }
}

/// Verified strict majority of the exact private successor electorate.
/// This proof carries no lease or admission authority.
pub(super) struct PrivateApproval([u8; 32]);

impl PrivateApproval {
    pub(super) fn reference(preparation: &Preparation) -> [u8; 32] {
        Sha256::new().chain_update(b"multi/v6/private-voluntary-survivors")
            .chain_update(preparation.as_bytes()).finalize().into()
    }

    pub(super) fn sign(preparation: &Preparation, voter: &Voter) -> Ballot {
        voter.sign(&Self::reference(preparation))
    }

    pub(super) fn check(preparation: &Preparation, survivors: &AuthorityRoster, votes: &[Ballot])
        -> Option<Self>
    {
        let reference = Self::reference(preparation);
        (votes.len() <= MAX_CERTIFICATE_VOTES && survivors.has_quorum(&reference, votes)).then_some(Self(reference))
    }

    pub(super) fn digest(&self) -> [u8; 32] {
        self.0
    }
}

pub struct Retirement([u8; RETIREMENT_BYTES]);

impl Retirement {
    pub fn from_bytes(bytes: [u8; RETIREMENT_BYTES]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; RETIREMENT_BYTES] {
        &self.0
    }

    // This is called only after the transport owner has permanently fenced admission.
    pub(super) fn sign(body: [u8; BODY_BYTES], voter: &Voter) -> Self {
        Self(sign(RETIRE_LABEL, body, voter))
    }
}

fn sign(label: &[u8], body: [u8; BODY_BYTES], voter: &Voter) -> [u8; RETIREMENT_BYTES] {
    let proof = voter.sign(signed_message(label, &body).as_slice()).encode();
    let mut output = [0; RETIREMENT_BYTES];
    output[..BODY_BYTES].copy_from_slice(&body);
    output[BODY_BYTES..].copy_from_slice(&proof[16..]);
    output
}

fn signed_message(label: &[u8], body: &[u8; BODY_BYTES]) -> Vec<u8> {
    [label, body].concat()
}
