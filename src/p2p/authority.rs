//! The lease a room's coordinator holds from the room's members.
//!
//! Every member of a room by code has a voting key that lives only in its room worker. An
//! ordinary room asks for no vote: its creator publishes and admits without a lease, and
//! nothing here runs. Only when the creator hands the room over do the members become a
//! cohort that votes, and from then on a coordinator needs a lease: its own signed request,
//! and the votes of more than half of the cohort. This module carries that exchange.
//! Whether a member is in the cohort, and who may ask, is the adapter's to decide; a frame
//! alone gives nobody anything.
//!
//! A planned hand-over then takes the creator out of the cohort: a change both the old and
//! the new cohort vote for, each with its own majority. A member votes for it only once its
//! vote for a lease has run out, so the change takes some seconds.
//!
//! Not wired into the room yet: the room worker gets it with the cohort's distribution.
#![cfg_attr(not(test), allow(dead_code))]

use eden_mainline_adapter::secure::{
    authority::{AuthorityRoster, Ballot, Lease, LeaseAttempt, LeaseRequest, RosterTransition, Voter, VoterIdentity, BALLOT_BYTES},
    authority_control::{
        lease_reference, Message, HEADER_BYTES, LEASE_CERTIFICATE, LEASE_VOTE, PAYLOAD_MAX, PRIOR_COHORT, REQUEST, SUCCESSOR_ATTACHED, TRANSITION_CERTIFICATE,
        TRANSITION_PROPOSAL, TRANSITION_VOTE,
    },
    member_control::MemberControl,
    migration::MigrationState,
    pair_session::PairSession,
    planned_handover::{Disposition, PlannedHandover, Preparation, Retirement},
    shadow_control::ShadowControl,
};
use std::io;

use crate::model::MEMBER_ID;

type Id = [u8; MEMBER_ID];

/// The longest authority message.
pub(crate) const MESSAGE_MAX: usize = PAYLOAD_MAX;
/// The votes one certificate can carry: more than half of eight.
const CERTIFICATE_VOTES: usize = 5;
/// What a vote and a certificate begin with: which request they are for.
const REFERENCE: usize = 32;
/// One voter of a proposed cohort: its member and its key.
const VOTER: usize = MEMBER_ID + 32;

type Ballots = ([Ballot; CERTIFICATE_VOTES], usize);

/// The kind of an authority message, if it is one.
pub(crate) fn kind(message: &[u8]) -> Option<u8> {
    Message::decode(message).map(|message| message.kind())
}

/// The votes of a certificate, after its count.
fn ballots(votes: &[u8]) -> Option<Ballots> {
    let (_, votes) = votes.split_first()?;
    let mut ballots = [Ballot { member: [0; MEMBER_ID], signature: [0; 64] }; CERTIFICATE_VOTES];
    let mut count = 0;
    for (slot, vote) in ballots.iter_mut().zip(votes.as_chunks::<BALLOT_BYTES>().0) {
        *slot = Ballot::decode(vote)?;
        count += 1;
    }
    Some((ballots, count))
}

/// One half (kind 6) of the certificate of the change `reference`: the old cohort's votes
/// when `new` is false, the new cohort's when it is true.
fn half(reference: &[u8; REFERENCE], new: bool, message: &[u8]) -> Option<Ballots> {
    let message = Message::decode(message).filter(|message| message.kind() == TRANSITION_CERTIFICATE)?;
    let (named, votes) = message.body().split_at_checked(REFERENCE)?;
    let (which, votes) = votes.split_first()?;
    if named != reference || *which != u8::from(new) { return None; }
    ballots(votes)
}

/// Which half a certificate of a change (kind 6) is: the new cohort's when true.
pub(crate) fn half_of(message: &[u8]) -> Option<bool> {
    let message = Message::decode(message).filter(|message| message.kind() == TRANSITION_CERTIFICATE)?;
    match message.body().get(REFERENCE)? {
        0 => Some(false),
        1 => Some(true),
        _ => None,
    }
}

/// Whether two cohorts are the same: room, generation and every voter in order.
pub(crate) fn same(first: &AuthorityRoster, second: &AuthorityRoster) -> bool {
    first.scope() == second.scope() && first.voters().eq(second.voters())
}

/// The coordinator's prior certified electorate (kind 8), for a member that has none of it:
/// a newcomer needs it to vote the joint change of a planned transfer.
pub(crate) fn prior(cohort: &AuthorityRoster, message: &mut [u8]) -> Option<usize> {
    let mut body = [0; 9 + 8 * VOTER];
    body[..8].copy_from_slice(&cohort.scope().1.to_be_bytes());
    let mut count = 0;
    for (slot, voter) in body[9..].as_chunks_mut::<VOTER>().0.iter_mut().zip(cohort.voters()) {
        slot[..MEMBER_ID].copy_from_slice(&voter.member);
        slot[MEMBER_ID..].copy_from_slice(&voter.verification_key);
        count += 1;
    }
    body[8] = count as u8;
    Message::encode(PRIOR_COHORT, &body[..9 + count * VOTER], message)
}

/// The electorate of a kind 8 message, in `room`. The adapter takes kind 8 only from the
/// coordinator's own control; what it says is checked again by the joint certificate.
pub(crate) fn prior_of(room: [u8; 16], message: &[u8]) -> Option<AuthorityRoster> {
    let message = Message::decode(message).filter(|message| message.kind() == PRIOR_COHORT)?;
    let (generation, rest) = message.body().split_first_chunk::<8>()?;
    let (count, voters) = rest.split_first()?;
    let (chunks, tail) = voters.as_chunks::<VOTER>();
    if usize::from(*count) != chunks.len() || !tail.is_empty() || chunks.is_empty() { return None; }
    let mut identities = [VoterIdentity { member: [0; MEMBER_ID], verification_key: [0; 32] }; 8];
    for (slot, chunk) in identities.iter_mut().zip(chunks) {
        slot.member.copy_from_slice(&chunk[..MEMBER_ID]);
        slot.verification_key.copy_from_slice(&chunk[MEMBER_ID..]);
    }
    AuthorityRoster::new(room, u64::from_be_bytes(*generation), identities.get(..chunks.len())?)
}

/// `cohort` without `gone`, one generation on: what a hand-over by `gone` leads to. None
/// when `gone` is not in the cohort or nobody else is.
/// The adapter's own derivation (Ruling 786), the one Eden uses: the same voter order, the
/// same generation, the same None.
pub(crate) fn without(cohort: &AuthorityRoster, gone: &Id) -> Option<AuthorityRoster> {
    Disposition::Leave.survivor_roster(cohort, *gone)
}

fn filling(entropy:&mut dyn FnMut(&mut [u8]) -> bool) -> impl FnMut(&mut [u8]) -> io::Result<()> + '_ {
    move |bytes| if entropy(bytes) { Ok(()) } else { Err(io::ErrorKind::Other.into()) }
}

/// One member's vote in its room: its key, the cohort it votes in, and the request it last
/// voted for. Boxed by its owner; nothing of it is on the room worker's frame.
pub(crate) struct Elector {
    voter: Voter,
    cohort: Option<AuthorityRoster>,
    asked: Option<LeaseRequest>,
}

impl Elector {
    /// A fresh key for `member` of `room`. A worker that starts again gets another, and
    /// cannot vote as the one it was.
    pub(crate) fn new(room: [u8; 16], member: Id, entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> Option<Box<Self>> {
        let voter = Voter::new(room, member, &mut filling(entropy)).ok()?;
        Some(Box::new(Self { voter, cohort: None, asked: None }))
    }

    /// The key itself, for the adapter's sealed registration with the host.
    pub(crate) fn voter(&self) -> &Voter { &self.voter }

    /// The key, for the adapter's background certification (Ruling 754): it installs each
    /// change of the electorate it certifies into this voter itself.
    pub(crate) fn voter_mut(&mut self) -> &mut Voter { &mut self.voter }

    /// The electorate the adapter certified for this voter last: the cohort from here, as
    /// if this member had installed it itself. Only a roster the adapter gave back for this
    /// voter is put here; a roster that is not this voter's own changes nothing later, since
    /// every vote and install checks the voter's own installed digest.
    pub(crate) fn adopt(&mut self, certified: AuthorityRoster) {
        (self.cohort, self.asked) = (Some(certified), None);
    }

    /// What the other members know this one's vote by.
    pub(crate) fn identity(&self) -> VoterIdentity { self.voter.identity() }

    /// This member's cohort, once it was told one.
    pub(crate) fn cohort(&self) -> Option<&AuthorityRoster> { self.cohort.as_ref() }

    /// The cohort of a planned transfer (an attempt's EDMI kind 10 roster): the first this
    /// member is told, or exactly the one it already has, for a retry or the next hand-over.
    /// A cohort registered here votes in planned transfers only. Any other cohort comes
    /// only by a joint change.
    pub(crate) fn enroll(&mut self, cohort: AuthorityRoster) -> bool {
        let enrolled = self.voter.register_planned(&cohort);
        if enrolled { self.cohort = Some(cohort); }
        enrolled
    }

    /// A lease request (kind 1) that `from` sent for itself: this member's vote (kind 2) in
    /// `reply`, if it gives one. It gives none to a second candidate while its vote for the
    /// first still holds.
    pub(crate) fn answer(&mut self, from: &Id, message: &[u8], now: u64, reply: &mut [u8]) -> Option<usize> {
        let message = Message::decode(message).filter(|message| message.kind() == REQUEST)?;
        let request = LeaseRequest::decode(message.body()).filter(|request| request.coordinator == *from)?;
        let ballot = self.voter.vote(self.cohort.as_ref()?, request, now)?;
        self.asked = Some(request);
        let mut body = [0; REFERENCE + BALLOT_BYTES];
        body[..REFERENCE].copy_from_slice(&lease_reference(&request));
        body[REFERENCE..].copy_from_slice(&ballot.encode());
        Message::encode(LEASE_VOTE, &body, reply)
    }

    /// A certificate (kind 3) for the request this member voted for: the coordinator it
    /// names, its term and the request's sequence. Votes are checked one by one against
    /// the cohort; a certificate for another request, or without a majority, is nothing.
    pub(crate) fn certified(&mut self, message: &[u8], now: u64) -> Option<(Id, u64, u64)> {
        let message = Message::decode(message).filter(|message| message.kind() == LEASE_CERTIFICATE)?;
        let (cohort, asked) = (self.cohort.as_ref()?, self.asked?);
        let (reference, votes) = message.body().split_at_checked(REFERENCE)?;
        if reference != lease_reference(&asked) { return None; }
        let (ballots, count) = ballots(votes)?;
        self.voter.accept_certificate(cohort, asked, &ballots[..count], now)
    }

    /// Whether `message` is a certificate (kind 3) for the request of `from` that this
    /// member voted for. Its votes are not checked here: that is for `follow`.
    pub(crate) fn names(&self, from: &Id, message: &[u8]) -> bool {
        let Some(message) = Message::decode(message).filter(|message| message.kind() == LEASE_CERTIFICATE) else { return false };
        self.asked.is_some_and(|asked| asked.coordinator == *from && message.body().get(..REFERENCE) == Some(&lease_reference(&asked)[..]))
    }

    /// This member's cohort without `gone`, one generation on: what a hand-over by `gone`
    /// leads to. None when `gone` is not in the cohort or nobody else is.
    pub(crate) fn without(&self, gone: &Id) -> Option<AuthorityRoster> { without(self.cohort.as_ref()?, gone) }

    /// Whether `member` has a vote in this member's cohort.
    pub(crate) fn votes_with(&self, member: &Id) -> bool {
        self.cohort.as_ref().is_some_and(|cohort| cohort.voters().any(|voter| voter.member == *member))
    }

    /// The members of this member's cohort, in their order.
    pub(crate) fn members(&self) -> impl Iterator<Item = Id> + '_ {
        self.cohort.iter().flat_map(|cohort| cohort.voters().map(|voter| voter.member))
    }

    /// The proposal (kind 4) that `next` follows this member's cohort.
    pub(crate) fn propose(&self, next: &AuthorityRoster, message: &mut [u8]) -> Option<usize> {
        let (_, generation) = self.cohort.as_ref()?.scope();
        let mut body = [0; 9 + 8 * VOTER];
        body[..8].copy_from_slice(&generation.to_be_bytes());
        let mut count = 0;
        for (slot, voter) in body[9..].as_chunks_mut::<VOTER>().0.iter_mut().zip(next.voters()) {
            slot[..MEMBER_ID].copy_from_slice(&voter.member);
            slot[MEMBER_ID..].copy_from_slice(&voter.verification_key);
            count += 1;
        }
        body[8] = count as u8;
        Message::encode(TRANSITION_PROPOSAL, &body[..9 + count * VOTER], message)
    }

    /// A proposal (kind 4) that `gone` sent: the cohort it leads to, only when that is this
    /// member's own cohort without `gone` and nothing else. Nobody is added by one, and
    /// nobody but its sender is taken out.
    pub(crate) fn proposed(&self, gone: &Id, message: &[u8]) -> Option<AuthorityRoster> {
        let message = Message::decode(message).filter(|message| message.kind() == TRANSITION_PROPOSAL)?;
        let next = self.without(gone)?;
        let mut own = [0; MESSAGE_MAX];
        let n = self.propose(&next, &mut own)?;
        (own[HEADER_BYTES..n] == *message.body()).then_some(next)
    }

    /// This member's vote (kind 5) for the change to `next`. None while its vote for a lease
    /// still holds: it is asked again on a later pass. A member that gave it votes for no
    /// lease of the old cohort again.
    pub(crate) fn change(&mut self, next: &AuthorityRoster, now: u64, message: &mut [u8]) -> Option<usize> {
        let Self { voter, cohort, .. } = self;
        Self::vote_for(voter, cohort.as_ref()?, next, now, message)
    }

    /// This member's vote (kind 5) for the joint change from `prior`, the electorate the
    /// coordinator last certified, to `next`, the room's live cohort, on an explicit planned
    /// transfer (Ruling 737). A member of `prior` votes in both halves; a newcomer that has
    /// no cohort yet votes as a member of `next` only. The adapter refuses any other.
    pub(crate) fn recertify(&mut self, prior: &AuthorityRoster, next: &AuthorityRoster, now: u64, message: &mut [u8]) -> Option<usize> {
        Self::vote_for(&mut self.voter, prior, next, now, message)
    }

    fn vote_for(voter: &mut Voter, prior: &AuthorityRoster, next: &AuthorityRoster, now: u64, message: &mut [u8]) -> Option<usize> {
        let draft = RosterTransition::new(prior, next)?;
        let ballot = voter.vote_transition(&draft, now)?;
        let mut body = [0; REFERENCE + BALLOT_BYTES];
        body[..REFERENCE].copy_from_slice(&draft.reference());
        body[REFERENCE..].copy_from_slice(&ballot.encode());
        Message::encode(TRANSITION_VOTE, &body, message)
    }

    /// Both halves (kind 6) of the certificate of the joint change from `prior` to `next`:
    /// with each verified, `next` is this member's cohort from here. The adapter installs it
    /// only over exactly `prior`, or over no cohort for a newcomer that voted in `next`.
    pub(crate) fn recertified(&mut self, prior: &AuthorityRoster, next: AuthorityRoster, old: &[u8], new: &[u8]) -> bool {
        let Some(draft) = RosterTransition::new(prior, &next) else { return false };
        let reference = draft.reference();
        let (Some((old, olds)), Some((new, news))) = (half(&reference, false, old), half(&reference, true, new)) else { return false };
        let Some(joint) = draft.commit(&old[..olds], &new[..news]) else { return false };
        if !self.voter.install_transition(joint) { return false; }
        (self.cohort, self.asked) = (Some(next), None);
        true
    }

    /// Both halves (kind 6) of the certificate of the change to `next`. With a majority of
    /// the old cohort and one of the new, each checked vote by vote, `next` is this
    /// member's cohort from here. One half alone, or halves of another change, are nothing.
    pub(crate) fn install(&mut self, next: AuthorityRoster, old: &[u8], new: &[u8]) -> bool {
        let Some(draft) = self.cohort.as_ref().and_then(|cohort| RosterTransition::new(cohort, &next)) else { return false };
        let reference = draft.reference();
        let (Some((old, olds)), Some((new, news))) = (half(&reference, false, old), half(&reference, true, new)) else { return false };
        let Some(joint) = draft.commit(&old[..olds], &new[..news]) else { return false };
        if !self.voter.install_transition(joint) { return false; }
        (self.cohort, self.asked) = (Some(next), None);
        true
    }

    /// A certificate (kind 3) for the request this member voted for, from the member that
    /// takes the room over: this member's channel to it as the room's new host, made from
    /// the room's last state `room` and the proved route `pair`. Once.
    pub(crate) fn follow(&mut self, room: &MigrationState, message: &[u8], pair: &mut PairSession, now: u64) -> Option<Box<MemberControl>> {
        let message = Message::decode(message).filter(|message| message.kind() == LEASE_CERTIFICATE)?;
        let (cohort, asked) = (self.cohort.as_ref()?, self.asked?);
        let (reference, votes) = message.body().split_at_checked(REFERENCE)?;
        if reference != lease_reference(&asked) { return None; }
        let (ballots, count) = ballots(votes)?;
        room.follow(&mut self.voter, cohort, (asked, &ballots[..count]), pair, now)
    }

    /// As `follow`, for a planned transfer: only over this member's installed leg to the
    /// candidate (stage 3b), with the creator's Prepare and verified Retire.
    pub(crate) fn follow_staged(&mut self, room: &MigrationState, (message, now): (&[u8], u64), pair: &mut PairSession, plan: &PlannedHandover<'_>, receipts: (&Preparation, &Retirement), staged: &ShadowControl) -> Option<Box<MemberControl>> {
        let message = Message::decode(message).filter(|message| message.kind() == LEASE_CERTIFICATE)?;
        let asked = self.asked?;
        let (reference, votes) = message.body().split_at_checked(REFERENCE)?;
        if reference != lease_reference(&asked) { return None; }
        let (ballots, count) = ballots(votes)?;
        room.follow_staged((&mut self.voter, pair), plan, receipts, (asked, &ballots[..count]), now, staged)
    }

    /// The note (kind 7) that this member has its channel to the room's new host.
    pub(crate) fn attached(&self, message: &mut [u8]) -> Option<usize> {
        Message::encode(SUCCESSOR_ATTACHED, &lease_reference(&self.asked?), message)
    }
}

/// The change a hand-over asks for, on the member that hands over: the cohort without it,
/// and the votes it has from the old cohort and from the new.
pub(crate) struct Change {
    next: AuthorityRoster,
    old: Vec<Ballot>,
    new: Vec<Ballot>,
}

impl Change {
    /// `chair` leaves its cohort.
    pub(crate) fn open(chair: &Elector) -> Option<Box<Self>> {
        let next = chair.without(&chair.identity().member)?;
        Some(Box::new(Self { next, old: Vec::new(), new: Vec::new() }))
    }

    /// The chair's certified electorate (its cohort) moves to `next`, the room's live
    /// cohort, before a planned transfer (Ruling 737): the old half from the members of the
    /// chair's cohort, the new half from `next`.
    pub(crate) fn to(next: AuthorityRoster) -> Box<Self> {
        Box::new(Self { next, old: Vec::new(), new: Vec::new() })
    }

    pub(crate) fn next(&self) -> &AuthorityRoster { &self.next }

    /// The chair belongs to both cohorts. Only ask for its binding vote when adding it
    /// could complete both majorities. The adapter still verifies every certificate.
    pub(crate) fn ready_for_chair(&self, chair: &Elector) -> bool {
        self.old.len() >= chair.members().count() / 2 && self.new.len() >= self.next.voters().count() / 2
    }

    /// A vote (kind 5) that `from` sent, or the chair's own. Whether it is a new vote of
    /// its sender for this change.
    pub(crate) fn vote(&mut self, chair: &Elector, from: &Id, message: &[u8]) -> bool {
        let Some(message) = Message::decode(message).filter(|message| message.kind() == TRANSITION_VOTE) else { return false };
        let Some(draft) = chair.cohort.as_ref().and_then(|cohort| RosterTransition::new(cohort, &self.next)) else { return false };
        let (reference, ballot) = message.body().split_at(REFERENCE);
        let Some(ballot) = Ballot::decode(ballot) else { return false };
        if reference != draft.reference() || ballot.member != *from { return false; }
        let mut counted = false;
        for (votes, voting) in [(&mut self.old, chair.votes_with(from)), (&mut self.new, self.next.voters().any(|voter| voter.member == *from))] {
            if voting && votes.len() < CERTIFICATE_VOTES && votes.iter().all(|vote| vote.member != ballot.member) {
                votes.push(ballot);
                counted = true;
            }
        }
        counted
    }

    /// Both halves (kind 6) of the certificate, once a majority of the old cohort and one
    /// of the new have voted and every vote verifies: `old` and `new`, and their lengths.
    pub(crate) fn certificate(&mut self, chair: &Elector, old: &mut [u8], new: &mut [u8]) -> Option<(usize, usize)> {
        let draft = RosterTransition::new(chair.cohort.as_ref()?, &self.next)?;
        self.old.sort_unstable_by_key(|vote| vote.member);
        self.new.sort_unstable_by_key(|vote| vote.member);
        draft.commit(&self.old, &self.new)?;
        let mut lengths = [0; 2];
        for ((length, (votes, out)), which) in lengths.iter_mut().zip([(&self.old, old), (&self.new, new)]).zip(0u8..) {
            let mut body = [0; REFERENCE + 2 + CERTIFICATE_VOTES * BALLOT_BYTES];
            body[..REFERENCE].copy_from_slice(&draft.reference());
            (body[REFERENCE], body[REFERENCE + 1]) = (which, votes.len() as u8);
            for (slot, vote) in body[REFERENCE + 2..].as_chunks_mut::<BALLOT_BYTES>().0.iter_mut().zip(votes) {
                slot.copy_from_slice(&vote.encode());
            }
            *length = Message::encode(TRANSITION_CERTIFICATE, &body[..REFERENCE + 2 + votes.len() * BALLOT_BYTES], out)?;
        }
        Some((lengths[0], lengths[1]))
    }
}

/// A member's open request for the lease, and the votes it has for it. One at a time: the
/// adapter measures the lease from the moment the request was made.
pub(crate) struct Candidacy {
    attempt: LeaseAttempt,
    votes: Vec<Ballot>,
    /// Who answered: also those whose vote the certificate has no place for.
    answered: Vec<Id>,
}

impl Candidacy {
    /// `candidate` asks for the lease of `term`: the request (kind 1) for every other member
    /// of its cohort is in `message`. Its own vote is given here. A renewal is the same term
    /// with the next sequence.
    pub(crate) fn open(candidate: &mut Elector, term: u64, sequence: u64, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool, message: &mut [u8]) -> Option<(Box<Self>, usize)> {
        let cohort = candidate.cohort.as_ref()?;
        let attempt = LeaseAttempt::begin(cohort, &candidate.voter, term, sequence, now, &mut filling(entropy))?;
        let own = candidate.voter.vote(cohort, attempt.request(), now)?;
        candidate.asked = Some(attempt.request());
        let n = Message::encode(REQUEST, &attempt.request().encode(), message)?;
        Some((Box::new(Self { attempt, votes: vec![own], answered: Vec::new() }), n))
    }

    /// A vote (kind 2) that `from` sent. Whether it is a new vote of its own for this request.
    pub(crate) fn vote(&mut self, from: &Id, message: &[u8]) -> bool {
        let Some(message) = Message::decode(message).filter(|message| message.kind() == LEASE_VOTE) else { return false };
        let (reference, ballot) = message.body().split_at(REFERENCE);
        let Some(ballot) = Ballot::decode(ballot) else { return false };
        if reference != lease_reference(&self.attempt.request()) || ballot.member != *from || self.votes.iter().any(|vote| vote.member == ballot.member) {
            return false;
        }
        if !self.answered(from) { self.answered.push(*from); }
        if self.votes.len() == CERTIFICATE_VOTES { return false; }
        self.votes.push(ballot);
        true
    }

    /// Whether `member` answered this request. Only who did can follow: see `Elector::names`.
    pub(crate) fn answered(&self, member: &Id) -> bool { self.answered.contains(member) }

    /// Whether enough members have answered for the votes to be worth checking. The answers
    /// are counted, not verified: only `close` says whether there is a lease, and nothing
    /// may be retired or attached on this.
    pub(crate) fn decided(&self, candidate: &Elector) -> bool {
        candidate.cohort.as_ref().is_some_and(|cohort| self.votes.len() > cohort.voters().count() / 2)
    }

    /// The lease, and its certificate (kind 3) for the members in `certificate`. Call once
    /// `decided`: the request is used up either way, and a vote that does not verify leaves
    /// the candidate without a lease until its next request.
    pub(crate) fn close(mut self: Box<Self>, candidate: &Elector, now: u64, certificate: &mut [u8]) -> Option<(Lease, usize)> {
        let request = self.attempt.request();
        self.votes.sort_unstable_by_key(|vote| vote.member);
        let mut body = [0; REFERENCE + 1 + CERTIFICATE_VOTES * BALLOT_BYTES];
        body[..REFERENCE].copy_from_slice(&lease_reference(&request));
        body[REFERENCE] = self.votes.len() as u8;
        for (slot, vote) in body[REFERENCE + 1..].as_chunks_mut::<BALLOT_BYTES>().0.iter_mut().zip(&self.votes) {
            slot.copy_from_slice(&vote.encode());
        }
        let Self { attempt, votes, .. } = *self;
        let lease = attempt.finish(candidate.cohort.as_ref()?, &votes, now)?;
        let n = Message::encode(LEASE_CERTIFICATE, &body[..REFERENCE + 1 + votes.len() * BALLOT_BYTES], certificate)?;
        Some((lease, n))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROOM: [u8; 16] = [1; 16];

    fn entropy(seed: u8) -> impl FnMut(&mut [u8]) -> bool {
        let mut state = (u32::from(seed) << 8) | 0x5d;
        move |bytes| {
            for byte in bytes {
                state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *byte = (state >> 24) as u8 | 1;
            }
            true
        }
    }

    /// The members 2, 3, … of one room, enrolled in the cohort of all of them.
    fn cohort(members: u8) -> Vec<Elector> {
        let mut electors: Vec<_> = (2..2 + members).map(|id| *Elector::new(ROOM, [id; 16], &mut entropy(id)).unwrap()).collect();
        let ids: Vec<_> = electors.iter().map(|elector| elector.identity()).collect();
        for elector in &mut electors {
            assert!(elector.enroll(AuthorityRoster::new(ROOM, 1, &ids).unwrap()));
        }
        electors
    }

    /// `from` asks `to`, and the candidacy takes the answer.
    fn ask(candidacy: &mut Candidacy, request: &[u8], from: &Id, to: &mut Elector, now: u64) -> bool {
        let mut reply = [0; MESSAGE_MAX];
        let voter = to.identity().member;
        to.answer(from, request, now, &mut reply).is_some_and(|n| candidacy.vote(&voter, &reply[..n]))
    }

    /// SSC's own derivation before Ruling 786, kept here as the reference.
    fn without_before(cohort: &AuthorityRoster, gone: &Id) -> Option<AuthorityRoster> {
        let (room, generation) = cohort.scope();
        let mut stay = [cohort.voters().next()?; 8];
        let mut count = 0;
        for voter in cohort.voters().filter(|voter| voter.member != *gone) {
            stay[count] = voter;
            count += 1;
        }
        if count == cohort.voters().count() { return None; }
        AuthorityRoster::new(room, generation.checked_add(1)?, &stay[..count])
    }

    /// The adapter's Leave survivors (Ruling 786) and SSC's derivation give the same roster
    /// (scope, voters, order) or both none: every size 1 to 8, each member gone, an outsider
    /// gone, and the last generation.
    #[test]
    fn the_adapters_leave_survivors_are_ssc_s_own_derivation() {
        let mut checked = 0;
        for size in 1..=8u8 {
            // The adapter keeps a roster in member order; gaps between the ids.
            let ids: Vec<_> = (0..size).map(|i| *Elector::new(ROOM, [2 + i * 3; 16], &mut entropy(i)).unwrap()).map(|elector| elector.identity()).collect();
            for generation in [1, 7, u64::MAX] {
                let Some(cohort) = AuthorityRoster::new(ROOM, generation, &ids) else { continue };
                let gone: Vec<Id> = ids.iter().map(|id| id.member).chain([[0xee; 16]]).collect();
                for gone in &gone {
                    let (old, new) = (without_before(&cohort, gone), without(&cohort, gone));
                    assert_eq!(old.is_some(), new.is_some(), "size {size} generation {generation}");
                    if let (Some(old), Some(new)) = (old, new) {
                        assert_eq!(old.scope(), new.scope());
                        assert!(old.voters().eq(new.voters()));
                    }
                    checked += 1;
                }
            }
        }
        assert!(checked >= 8 * 2);
    }

    #[test]
    fn a_majority_of_the_cohort_gives_the_candidate_the_lease_and_its_voters_the_certificate() {
        let mut electors = cohort(3);
        let (candidate, members) = electors.split_first_mut().unwrap();
        let id = candidate.identity().member;
        let (mut request, mut certificate) = ([0; MESSAGE_MAX], [0; MESSAGE_MAX]);
        let (mut candidacy, n) = Candidacy::open(candidate, 1, 1, 10, &mut entropy(9), &mut request).unwrap();
        // Its own vote is one of three.
        assert!(!candidacy.decided(candidate));
        assert!(ask(&mut candidacy, &request[..n], &id, &mut members[0], 11));
        assert!(candidacy.decided(candidate));
        let (lease, m) = candidacy.close(candidate, 12, &mut certificate).unwrap();
        assert!(lease.until_ms() > 12);
        // The member that voted reads who holds the lease. The one that was not asked
        // has no vote of its own to match the certificate against.
        assert_eq!(members[0].certified(&certificate[..m], 13), Some((id, 1, 1)));
        assert_eq!(members[1].certified(&certificate[..m], 13), None);
        // A certificate is not a request, and a request is not a certificate.
        assert_eq!(members[0].certified(&request[..n], 13), None);
        assert!(members[1].answer(&id, &certificate[..m], 13, &mut [0; MESSAGE_MAX]).is_none());
    }

    #[test]
    fn two_members_need_both_votes() {
        let mut electors = cohort(2);
        let (candidate, members) = electors.split_first_mut().unwrap();
        let id = candidate.identity().member;
        let (mut request, mut certificate) = ([0; MESSAGE_MAX], [0; MESSAGE_MAX]);
        let (mut candidacy, n) = Candidacy::open(candidate, 1, 1, 10, &mut entropy(9), &mut request).unwrap();
        assert!(!candidacy.decided(candidate));
        assert!(ask(&mut candidacy, &request[..n], &id, &mut members[0], 11));
        assert!(candidacy.decided(candidate));
        assert!(candidacy.close(candidate, 12, &mut certificate).is_some());

        // Alone with its own vote, the candidate has nothing: closing early gives no lease.
        let mut electors = cohort(2);
        let candidate = &mut electors[0];
        let (candidacy, _) = Candidacy::open(candidate, 1, 1, 10, &mut entropy(9), &mut request).unwrap();
        assert!(candidacy.close(candidate, 12, &mut certificate).is_none());
    }

    #[test]
    fn a_vote_counts_once_from_its_own_sender_and_only_for_the_open_request() {
        let mut electors = cohort(4);
        let (candidate, members) = electors.split_first_mut().unwrap();
        let id = candidate.identity().member;
        let (mut request, mut reply) = ([0; MESSAGE_MAX], [0; MESSAGE_MAX]);
        let (mut candidacy, n) = Candidacy::open(candidate, 1, 1, 10, &mut entropy(9), &mut request).unwrap();
        let voter = members[0].identity().member;
        let m = members[0].answer(&id, &request[..n], 11, &mut reply).unwrap();
        // Not under another member's name, and not twice.
        assert!(!candidacy.vote(&members[1].identity().member, &reply[..m]));
        assert!(candidacy.vote(&voter, &reply[..m]));
        assert!(!candidacy.vote(&voter, &reply[..m]));
        // A member does not answer a request that somebody else sent for the candidate.
        assert!(members[1].answer(&voter, &request[..n], 11, &mut reply).is_none());
        // A vote for the candidate's next request is not one for this.
        let mut later = [0; MESSAGE_MAX];
        let (mut renewal, k) = Candidacy::open(candidate, 1, 2, 12, &mut entropy(8), &mut later).unwrap();
        let m = members[2].answer(&id, &later[..k], 13, &mut reply).unwrap();
        assert!(!candidacy.vote(&members[2].identity().member, &reply[..m]));
        assert!(renewal.vote(&members[2].identity().member, &reply[..m]));
    }

    #[test]
    fn an_answer_that_does_not_verify_gives_no_lease_whatever_was_counted() {
        let mut electors = cohort(3);
        let (candidate, members) = electors.split_first_mut().unwrap();
        let id = candidate.identity().member;
        let (mut request, mut reply, mut certificate) = ([0; MESSAGE_MAX], [0; MESSAGE_MAX], [0; MESSAGE_MAX]);
        let (mut candidacy, n) = Candidacy::open(candidate, 1, 1, 10, &mut entropy(9), &mut request).unwrap();
        // The member's answer arrives damaged: it is its own, and for this request.
        let m = members[0].answer(&id, &request[..n], 11, &mut reply).unwrap();
        reply[m - 1] ^= 1;
        assert!(candidacy.vote(&members[0].identity().member, &reply[..m]));
        assert!(candidacy.decided(candidate));
        assert!(candidacy.close(candidate, 12, &mut certificate).is_none());
        // The next request, answered properly by the other member, is a lease.
        let (mut renewal, n) = Candidacy::open(candidate, 1, 2, 13, &mut entropy(8), &mut request).unwrap();
        assert!(ask(&mut renewal, &request[..n], &id, &mut members[1], 14));
        assert!(renewal.close(candidate, 15, &mut certificate).is_some());
    }

    #[test]
    fn a_member_of_an_ordinary_room_answers_no_request() {
        // Three members with their keys and no cohort: the room never asked for a vote.
        let mut electors: Vec<_> = (2..5).map(|id| *Elector::new(ROOM, [id; 16], &mut entropy(id)).unwrap()).collect();
        let mut request = [0; MESSAGE_MAX];
        assert!(Candidacy::open(&mut electors[0], 1, 1, 10, &mut entropy(9), &mut request).is_none());
        // Nor one from a room where the others did form a cohort without it.
        let mut others = cohort(2);
        let id = others[0].identity().member;
        let (_, n) = Candidacy::open(&mut others[0], 1, 1, 10, &mut entropy(9), &mut request).unwrap();
        assert!(electors[1].answer(&id, &request[..n], 11, &mut [0; MESSAGE_MAX]).is_none());
        assert!(electors[1].certified(&request[..n], 11).is_none());
    }

    #[test]
    fn a_member_that_voted_gives_no_second_candidate_its_vote_while_the_first_holds() {
        let mut electors = cohort(3);
        let (first, rest) = electors.split_first_mut().unwrap();
        let (second, members) = rest.split_first_mut().unwrap();
        let (one, two) = (first.identity().member, second.identity().member);
        let (mut request, mut rival, mut reply) = ([0; MESSAGE_MAX], [0; MESSAGE_MAX], [0; MESSAGE_MAX]);
        let (mut candidacy, n) = Candidacy::open(first, 1, 1, 10, &mut entropy(9), &mut request).unwrap();
        assert!(ask(&mut candidacy, &request[..n], &one, &mut members[0], 11));
        // Another member asks for the next term at once: the voter is still held.
        let (_, k) = Candidacy::open(second, 2, 1, 12, &mut entropy(8), &mut rival).unwrap();
        assert!(members[0].answer(&two, &rival[..k], 13, &mut reply).is_none());
        // The first candidate's renewal, the same term with the next sequence, is answered.
        let (mut renewal, k) = Candidacy::open(first, 1, 2, 2_000, &mut entropy(7), &mut request).unwrap();
        assert!(ask(&mut renewal, &request[..k], &one, &mut members[0], 2_001));
        assert!(renewal.close(first, 2_002, &mut reply).is_some());
    }

    /// The first of `electors` takes the lease of term 1 with every other member's vote,
    /// as a room's creator does when it hands over. Every vote holds from `now`.
    fn leased(electors: &mut [Elector], now: u64) {
        let (candidate, members) = electors.split_first_mut().unwrap();
        let id = candidate.identity().member;
        let (mut request, mut certificate) = ([0; MESSAGE_MAX], [0; MESSAGE_MAX]);
        let (mut candidacy, n) = Candidacy::open(candidate, 1, 1, now, &mut entropy(9), &mut request).unwrap();
        for member in members.iter_mut() { assert!(ask(&mut candidacy, &request[..n], &id, member, now)); }
        assert!(candidacy.close(candidate, now + 1, &mut certificate).is_some());
    }

    /// The vote of `voter` for the change, taken by the tally.
    fn change(tally: &mut Change, chair: &Elector, voter: &mut Elector, now: u64) -> bool {
        let (mut vote, id, next) = ([0; MESSAGE_MAX], voter.identity().member, chair.without(&chair.identity().member).unwrap());
        voter.change(&next, now, &mut vote).is_some_and(|n| tally.vote(chair, &id, &vote[..n]))
    }

    #[test]
    fn a_hand_over_takes_the_creator_out_of_the_cohort_with_a_majority_of_the_old_and_of_the_new() {
        let mut electors = cohort(3);
        leased(&mut electors, 10);
        let (creator, members) = electors.split_first_mut().unwrap();
        let id = creator.identity().member;
        let mut tally = Change::open(creator).unwrap();
        let mut proposal = [0; MESSAGE_MAX];
        let n = creator.propose(tally.next(), &mut proposal).unwrap();
        assert_eq!(kind(&proposal[..n]), Some(TRANSITION_PROPOSAL));
        // Nobody votes for the change while its vote for the lease holds.
        assert!(!change(&mut tally, creator, &mut members[0], 4_000));
        let mut own = [0; MESSAGE_MAX];
        assert!(creator.change(tally.next(), 4_000, &mut own).is_none());
        let m = creator.change(tally.next(), 5_100, &mut own).unwrap();
        assert!(tally.vote(creator, &id, &own[..m]));
        assert!(!tally.vote(creator, &id, &own[..m]));
        let (mut old, mut new) = ([0; MESSAGE_MAX], [0; MESSAGE_MAX]);
        assert!(tally.certificate(creator, &mut old, &mut new).is_none());
        // Two of the three old members, but one of the two that stay.
        assert!(change(&mut tally, creator, &mut members[0], 5_100));
        assert!(tally.certificate(creator, &mut old, &mut new).is_none());
        assert!(change(&mut tally, creator, &mut members[1], 5_100));
        let (a, b) = tally.certificate(creator, &mut old, &mut new).unwrap();
        assert_eq!((half_of(&old[..a]), half_of(&new[..b]), half_of(&proposal[..n])), (Some(false), Some(true), None));
        assert_eq!(creator.cohort().map(|cohort| cohort.scope().1), Some(1));
        for member in members.iter_mut() {
            let next = member.proposed(&id, &proposal[..n]).unwrap();
            // One half twice, or the halves the wrong way round, change nothing.
            assert!(!member.install(next, &old[..a], &old[..a]));
            let next = member.proposed(&id, &proposal[..n]).unwrap();
            assert!(!member.install(next, &new[..b], &old[..a]));
            let next = member.proposed(&id, &proposal[..n]).unwrap();
            assert!(member.install(next, &old[..a], &new[..b]));
            assert!(member.members().eq([[3; 16], [4; 16]]));
        }
        // The member that left has no place in the cohort it left.
        let next = creator.without(&id).unwrap();
        assert!(!creator.install(next, &old[..a], &new[..b]));
        // One of those that stay takes the lease of the next term from the other.
        let (successor, others) = members.split_first_mut().unwrap();
        let (mut request, mut certificate) = ([0; MESSAGE_MAX], [0; MESSAGE_MAX]);
        let (mut candidacy, n) = Candidacy::open(successor, 2, 1, 5_200, &mut entropy(8), &mut request).unwrap();
        assert!(ask(&mut candidacy, &request[..n], &[3; 16], &mut others[0], 5_201));
        // The member that left is asked in vain.
        assert!(!ask(&mut candidacy, &request[..n], &[3; 16], creator, 5_201));
        let (_, m) = candidacy.close(successor, 5_202, &mut certificate).unwrap();
        assert_eq!(others[0].certified(&certificate[..m], 5_203), Some(([3; 16], 2, 1)));
    }

    #[test]
    fn two_members_hand_over_only_with_both_votes_and_the_one_that_stays_leases_alone() {
        let mut electors = cohort(2);
        leased(&mut electors, 10);
        let (creator, members) = electors.split_first_mut().unwrap();
        let id = creator.identity().member;
        let mut tally = Change::open(creator).unwrap();
        let (mut proposal, mut old, mut new) = ([0; MESSAGE_MAX], [0; MESSAGE_MAX], [0; MESSAGE_MAX]);
        let n = creator.propose(tally.next(), &mut proposal).unwrap();
        assert!(change(&mut tally, creator, &mut members[0], 5_100));
        // The one that stays is all of the new cohort and half of the old.
        assert!(tally.certificate(creator, &mut old, &mut new).is_none());
        let mut own = [0; MESSAGE_MAX];
        let m = creator.change(tally.next(), 5_100, &mut own).unwrap();
        assert!(tally.vote(creator, &id, &own[..m]));
        let (a, b) = tally.certificate(creator, &mut old, &mut new).unwrap();
        let next = members[0].proposed(&id, &proposal[..n]).unwrap();
        assert!(members[0].install(next, &old[..a], &new[..b]));
        let (mut request, mut certificate) = ([0; MESSAGE_MAX], [0; MESSAGE_MAX]);
        let (candidacy, _) = Candidacy::open(&mut members[0], 2, 1, 5_200, &mut entropy(8), &mut request).unwrap();
        assert!(candidacy.decided(&members[0]));
        assert!(candidacy.close(&members[0], 5_201, &mut certificate).is_some());
    }

    #[test]
    fn a_proposal_takes_out_its_sender_and_nobody_else() {
        let mut electors = cohort(3);
        let (creator, members) = electors.split_first_mut().unwrap();
        let id = creator.identity().member;
        let mut proposal = [0; MESSAGE_MAX];
        let n = creator.propose(&creator.without(&id).unwrap(), &mut proposal).unwrap();
        assert!(members[0].proposed(&id, &proposal[..n]).is_some());
        // The same proposal from another member, and another member's proposal that the
        // creator leave.
        assert!(members[0].proposed(&[4; 16], &proposal[..n]).is_none());
        let n = members[1].propose(&members[1].without(&id).unwrap(), &mut proposal).unwrap();
        assert!(members[0].proposed(&[4; 16], &proposal[..n]).is_none());
        // A vote for a change is not a vote for a lease, and the other way round.
        let (mut vote, next) = ([0; MESSAGE_MAX], members[0].without(&id).unwrap());
        let m = members[0].change(&next, 10, &mut vote).unwrap();
        assert_eq!(kind(&vote[..m]), Some(TRANSITION_VOTE));
        let (mut request, mut tally) = ([0; MESSAGE_MAX], Change::open(creator).unwrap());
        let (mut candidacy, _) = Candidacy::open(creator, 1, 1, 10, &mut entropy(9), &mut request).unwrap();
        assert!(!candidacy.vote(&[3; 16], &vote[..m]));
        assert!(tally.vote(creator, &[3; 16], &vote[..m]));
        // And it counts for its own sender only.
        assert!(!tally.vote(creator, &[4; 16], &vote[..m]));
    }
}