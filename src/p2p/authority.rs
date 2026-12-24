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
//! Not wired into the room yet: the room worker gets it with the cohort's distribution.
#![cfg_attr(not(test), allow(dead_code))]

use eden_mainline_adapter::secure::{
    authority::{AuthorityRoster, Ballot, Lease, LeaseAttempt, LeaseRequest, Voter, VoterIdentity, BALLOT_BYTES},
    authority_control::{lease_reference, Message, LEASE_CERTIFICATE, LEASE_VOTE, PAYLOAD_MAX, REQUEST},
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

fn filling(entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> impl FnMut(&mut [u8]) -> io::Result<()> + '_ {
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

    /// What the other members know this one's vote by.
    pub(crate) fn identity(&self) -> VoterIdentity { self.voter.identity() }

    /// The first cohort this member is told. Later ones come only by a joint change.
    pub(crate) fn enroll(&mut self, cohort: AuthorityRoster) -> bool {
        let enrolled = self.voter.register(&cohort);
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
        let (_, votes) = votes.split_first()?;
        let mut ballots = [Ballot { member: [0; MEMBER_ID], signature: [0; 64] }; CERTIFICATE_VOTES];
        let mut count = 0;
        for (slot, vote) in ballots.iter_mut().zip(votes.as_chunks::<BALLOT_BYTES>().0) {
            *slot = Ballot::decode(vote)?;
            count += 1;
        }
        self.voter.accept_certificate(cohort, asked, &ballots[..count], now)
    }
}

/// A member's open request for the lease, and the votes it has for it. One at a time: the
/// adapter measures the lease from the moment the request was made.
pub(crate) struct Candidacy {
    attempt: LeaseAttempt,
    votes: Vec<Ballot>,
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
        Some((Box::new(Self { attempt, votes: vec![own] }), n))
    }

    /// A vote (kind 2) that `from` sent. Whether it is a new vote of its own for this request.
    pub(crate) fn vote(&mut self, from: &Id, message: &[u8]) -> bool {
        let Some(message) = Message::decode(message).filter(|message| message.kind() == LEASE_VOTE) else { return false };
        let (reference, ballot) = message.body().split_at(REFERENCE);
        let Some(ballot) = Ballot::decode(ballot) else { return false };
        if reference != lease_reference(&self.attempt.request()) || ballot.member != *from
            || self.votes.len() == CERTIFICATE_VOTES || self.votes.iter().any(|vote| vote.member == ballot.member)
        {
            return false;
        }
        self.votes.push(ballot);
        true
    }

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
        let Self { attempt, votes } = *self;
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
}
