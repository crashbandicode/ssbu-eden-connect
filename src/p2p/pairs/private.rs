//! The private voluntary transfer (Ruling 754's exception, operator-approved): the live
//! coordinator of a private room by code hands it over although at most half of the
//! electorate certified last is still here. The members that stay approve the exact
//! prepared transfer instead (EDAE 16, one ballot each), and the creator retires against a
//! strict majority of them (EDAE 17 carries those ballots to every survivor).
//!
//! Policy is not decided here: `transfer_policy.rs` gives a room by code its policy and the
//! adapter refuses the private freeze, ballot, retirement and install of any other room.
//! This module holds the attempt's three cohorts, the ballots, and their wire forms.

use eden_mainline_adapter::secure::{
    authority::{AuthorityRoster, Ballot, BALLOT_BYTES},
    authority_control::{Message, PRIVATE_TRANSFER_CERTIFICATE, PRIVATE_TRANSFER_VOTE},
    planned_handover::{Preparation, PREPARATION_BYTES},
};

use super::Id;

/// The most ballots one certificate carries: the adapter's bound.
pub(super) const BALLOTS: usize = 5;
/// What a ballot and a certificate begin with: the prepared transfer they approve.
const REFERENCE: usize = 32;
/// An authority message's header.
const HEADER: usize = 8;
/// The largest EDAE 17.
pub(super) const CERTIFICATE_MESSAGE: usize = HEADER + REFERENCE + 1 + BALLOTS * BALLOT_BYTES;
/// An EDAE 16.
pub(super) const VOTE_MESSAGE: usize = HEADER + REFERENCE + BALLOT_BYTES;

/// The creator's side of one private transfer. On the heap with its `Transfer`.
pub(super) struct Private {
    /// The electorate certified last: the chair's own, never enrolled over.
    pub(super) prior: AuthorityRoster,
    /// The live cohort the attempt froze, the creator in it.
    pub(super) live: AuthorityRoster,
    /// The live cohort without the creator: who approves, and who stays.
    pub(super) next: AuthorityRoster,
    /// One ballot per survivor at most, as each sent it on its own control.
    pub(super) ballots: Vec<Ballot>,
    /// The creator issued the private certificate. Delivery is not yet known.
    pub(super) certified: bool,
}

impl Private {
    /// A survivor's ballot (EDAE 16) on its own control for the prepared transfer
    /// `reference`: counted once, and only before the certificate. Check even the ballots
    /// outside the minimum majority the adapter will see. An invalid ballot must not use
    /// the sender's slot or stand in for its approval.
    pub(super) fn ballot(&mut self, reference: &[u8; REFERENCE], from: &Id, message: &[u8]) -> bool {
        if self.certified || self.ballots.iter().any(|ballot| ballot.member == *from) { return false; }
        let Some(ballot) = ballot_of(reference, message).filter(|ballot| ballot.member == *from) else { return false };
        let Some(voter) = self.next.voters().find(|voter| voter.member == *from) else { return false };
        let Ok(key) = ed25519_dalek::VerifyingKey::from_bytes(&voter.verification_key) else { return false };
        if key.verify_strict(reference, &ed25519_dalek::Signature::from_bytes(&ballot.signature)).is_err() { return false; }
        self.ballots.push(ballot);
        true
    }

    /// Whether every survivor approved.
    pub(super) fn approved(&self) -> bool { self.ballots.len() >= self.next.voters().count() }

    /// The ballots of the certificate: a strict majority of the survivors, by member.
    pub(super) fn votes(&mut self) -> &[Ballot] {
        self.ballots.sort_unstable_by_key(|ballot| ballot.member);
        let majority = (self.next.voters().count() / 2 + 1).min(BALLOTS).min(self.ballots.len());
        &self.ballots[..majority]
    }
}

/// Whether at most half of `prior` is in `live`: its majority cannot be had.
pub(super) fn majority_lost(prior: &AuthorityRoster, live: &AuthorityRoster) -> bool {
    let kept = prior.voters().filter(|voter| live.voters().any(|other| other == *voter)).count();
    kept * 2 <= prior.voters().count()
}

/// The prepared transfer a ballot approves: the adapter's reference over the signed Prepare.
pub(super) fn reference(prepared: &[u8; PREPARATION_BYTES]) -> [u8; REFERENCE] {
    Preparation::from_bytes(*prepared).private_transfer_reference()
}

/// This survivor's ballot as an EDAE 16.
pub(super) fn vote(reference: &[u8; REFERENCE], ballot: &Ballot, out: &mut [u8]) -> Option<usize> {
    let mut body = [0; REFERENCE + BALLOT_BYTES];
    body[..REFERENCE].copy_from_slice(reference);
    body[REFERENCE..].copy_from_slice(&ballot.encode());
    Message::encode(PRIVATE_TRANSFER_VOTE, &body, out)
}

/// The ballot of an EDAE 16 for `reference`.
fn ballot_of(reference: &[u8; REFERENCE], message: &[u8]) -> Option<Ballot> {
    let message = Message::decode(message).filter(|message| message.kind() == PRIVATE_TRANSFER_VOTE)?;
    let (named, ballot) = message.body().split_at_checked(REFERENCE)?;
    if named != reference { return None; }
    Ballot::decode(ballot)
}

/// The EDAE 17 over `ballots` (ordered by member, 1 to 5 of them).
pub(super) fn certificate(reference: &[u8; REFERENCE], ballots: &[Ballot], out: &mut [u8]) -> Option<usize> {
    if !(1..=BALLOTS).contains(&ballots.len()) { return None; }
    let mut body = [0; REFERENCE + 1 + BALLOTS * BALLOT_BYTES];
    body[..REFERENCE].copy_from_slice(reference);
    body[REFERENCE] = ballots.len() as u8;
    for (slot, ballot) in body[REFERENCE + 1..].as_chunks_mut::<BALLOT_BYTES>().0.iter_mut().zip(ballots) {
        *slot = ballot.encode();
    }
    Message::encode(PRIVATE_TRANSFER_CERTIFICATE, &body[..REFERENCE + 1 + ballots.len() * BALLOT_BYTES], out)
}

/// The ballots of an EDAE 17 for `reference`, and how many.
pub(super) fn certificate_of(reference: &[u8; REFERENCE], message: &[u8]) -> Option<([Ballot; BALLOTS], usize)> {
    let message = Message::decode(message).filter(|message| message.kind() == PRIVATE_TRANSFER_CERTIFICATE)?;
    let (named, rest) = message.body().split_at_checked(REFERENCE)?;
    if named != reference { return None; }
    let (&count, votes) = rest.split_first()?;
    let (chunks, tail) = votes.as_chunks::<BALLOT_BYTES>();
    let count = usize::from(count);
    if !(1..=BALLOTS).contains(&count) || chunks.len() != count || !tail.is_empty() { return None; }
    let mut ballots = [Ballot { member: [0; 16], signature: [0; 64] }; BALLOTS];
    for (slot, chunk) in ballots.iter_mut().zip(chunks) { *slot = Ballot::decode(chunk)?; }
    Some((ballots, count))
}

#[cfg(test)]
mod tests {
    use super::*;
    use eden_mainline_adapter::secure::authority::Voter;

    /// Real voters' identities: a roster takes only valid verification keys.
    fn cohort(generation: u64, members: &[u8]) -> AuthorityRoster {
        let voters: Vec<_> = members.iter().map(|member| {
            let mut fill = |bytes: &mut [u8]| -> std::io::Result<()> { bytes.fill(*member); Ok(()) };
            Voter::new([7; 16], [*member; 16], &mut fill).unwrap().identity()
        }).collect();
        AuthorityRoster::new([7; 16], generation, &voters).unwrap()
    }

    fn signed(member: u8, reference: &[u8; 32]) -> Ballot {
        use ed25519_dalek::{Signer, SigningKey};
        let signature = SigningKey::from_bytes(&[member; 32]).sign(reference).to_bytes();
        Ballot { member: [member; 16], signature }
    }

    fn ballot(member: u8) -> Ballot { signed(member, &[9; 32]) }

    #[test]
    fn the_third_survivor_must_sign_this_prepare_even_when_only_two_votes_go_on_the_wire() {
        let mut attempt = private();
        attempt.live = cohort(3, &[1, 4, 5, 6]);
        attempt.next = cohort(4, &[4, 5, 6]);
        let reference = [9; 32];
        let mut out = [0; VOTE_MESSAGE];
        for member in [4, 5] {
            let n = vote(&reference, &ballot(member), &mut out).unwrap();
            assert!(attempt.ballot(&reference, &[member; 16], &out[..n]));
        }
        let n = vote(&reference, &signed(6, &[8; 32]), &mut out).unwrap();
        assert!(!attempt.ballot(&reference, &[6; 16], &out[..n]));
        assert!(!attempt.approved());
        let n = vote(&reference, &ballot(6), &mut out).unwrap();
        assert!(attempt.ballot(&reference, &[6; 16], &out[..n]));
        assert!(attempt.approved());
        assert_eq!(attempt.votes().len(), 2);
    }

    fn private() -> Private {
        Private { prior: cohort(2, &[1, 2, 3]), live: cohort(3, &[1, 4, 5]), next: cohort(4, &[4, 5]), ballots: Vec::new(), certified: false }
    }

    #[test]
    fn the_majority_is_lost_only_when_at_most_half_of_the_certified_electorate_is_live() {
        assert!(majority_lost(&cohort(2, &[1, 2, 3]), &cohort(3, &[1, 4])));
        assert!(majority_lost(&cohort(2, &[1, 2, 3, 4]), &cohort(3, &[1, 2, 5])));
        assert!(!majority_lost(&cohort(2, &[1, 2, 3]), &cohort(3, &[1, 2, 4])));
        assert!(!majority_lost(&cohort(2, &[1, 2, 3]), &cohort(3, &[1, 2, 3])));
    }

    #[test]
    fn a_ballot_counts_once_from_its_own_survivor_for_this_transfer_and_never_after_the_certificate() {
        let mut private = private();
        let (reference, other) = ([9; 32], [8; 32]);
        let mut out = [0; VOTE_MESSAGE];
        let n = vote(&reference, &ballot(4), &mut out).unwrap();
        assert_eq!(n, VOTE_MESSAGE);
        // Another transfer's ballot, another sender's, a member that does not stay.
        assert!(!private.ballot(&other, &[4; 16], &out[..n]));
        assert!(!private.ballot(&reference, &[5; 16], &out[..n]));
        let mut stale = [0; VOTE_MESSAGE];
        let gone = vote(&reference, &ballot(2), &mut stale).unwrap();
        assert!(!private.ballot(&reference, &[2; 16], &stale[..gone]));
        // Its own, once; a replay is nothing.
        assert!(private.ballot(&reference, &[4; 16], &out[..n]));
        assert!(!private.ballot(&reference, &[4; 16], &out[..n]));
        assert!(!private.approved());
        let n5 = vote(&reference, &ballot(5), &mut out).unwrap();
        private.certified = true;
        assert!(!private.ballot(&reference, &[5; 16], &out[..n5]));
        private.certified = false;
        assert!(private.ballot(&reference, &[5; 16], &out[..n5]));
        assert!(private.approved());
        // A strict majority of two survivors is both, in member order.
        assert_eq!(private.votes().iter().map(|ballot| ballot.member[0]).collect::<Vec<_>>(), [4, 5]);
    }

    #[test]
    fn a_certificate_carries_one_to_five_ordered_ballots_for_its_own_transfer() {
        let reference = [9; 32];
        let mut out = [0; CERTIFICATE_MESSAGE];
        let n = certificate(&reference, &[ballot(3), ballot(4), ballot(6)], &mut out).unwrap();
        let (ballots, count) = certificate_of(&reference, &out[..n]).unwrap();
        assert_eq!(ballots[..count].iter().map(|ballot| ballot.member[0]).collect::<Vec<_>>(), [3, 4, 6]);
        assert!(certificate_of(&[8; 32], &out[..n]).is_none());
        // Unordered or too many: not a certificate at all.
        assert!(certificate(&reference, &[ballot(4), ballot(3)], &mut out).is_none());
        assert!(certificate(&reference, &[ballot(1), ballot(2), ballot(3), ballot(4), ballot(5), ballot(6)], &mut out).is_none());
        assert!(certificate(&reference, &[], &mut out).is_none());
        // A ballot is not a certificate.
        let n = vote(&reference, &ballot(4), &mut out).unwrap();
        assert!(certificate_of(&reference, &out[..n]).is_none());
    }
}
