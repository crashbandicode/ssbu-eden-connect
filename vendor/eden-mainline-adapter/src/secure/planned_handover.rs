//! Planned hand-over binds an irrevocable retirement to one exact successor.
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

use super::authority::{AuthorityRoster, MemberId, Voter};
use super::migration::MigrationState;

pub const RETIREMENT_BYTES: usize = 144;
const BODY_BYTES: usize = 80;
pub const PREPARATION_BYTES: usize = RETIREMENT_BYTES;
const PREPARE_LABEL: &[u8] = b"multi/v6/planned-prepare";
const RETIRE_LABEL: &[u8] = b"multi/v6/planned-retire";
const TRANSFER_LABEL: &[u8] = b"multi/v6/planned-transfer";

pub struct PlannedHandover<'a> {
    pub predecessor: &'a AuthorityRoster,
    pub survivors: &'a AuthorityRoster,
    pub candidate: MemberId,
    pub manifest: [u8; 32],
}

impl PlannedHandover<'_> {
    fn body(&self, snapshot: &MigrationState, chair: MemberId) -> Option<[u8; BODY_BYTES]> {
        let (room, term, generation) = snapshot.scope();
        let next_term = term.checked_add(1)?;
        if self.manifest == [0; 32]
            || self.predecessor.scope() != (room, generation)
            || self.survivors.scope() != (room, generation.checked_add(1)?)
            || self.candidate == chair
            || self.survivors.find(self.candidate).is_none()
            || self.predecessor.find(chair).is_none()
            || !self.predecessor.members().eq(snapshot.members().iter().flatten().map(|entry| entry.member))
            || !self.predecessor.voters().filter(|entry| entry.member != chair).eq(self.survivors.voters())
        {
            return None;
        }

        let mut transfer = Sha256::new();
        transfer.update(TRANSFER_LABEL);
        transfer.update(self.manifest);
        transfer.update(self.predecessor.fingerprint());
        transfer.update(self.survivors.fingerprint());
        transfer.update(&snapshot.encode()[..]);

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

pub struct Preparation([u8; PREPARATION_BYTES]);

impl Preparation {
    pub fn from_bytes(bytes: [u8; PREPARATION_BYTES]) -> Self {
        Self(bytes)
    }

    pub fn as_bytes(&self) -> &[u8; PREPARATION_BYTES] {
        &self.0
    }

    pub(super) fn sign(body: [u8; BODY_BYTES], voter: &Voter) -> Self {
        Self(sign(PREPARE_LABEL, body, voter))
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
