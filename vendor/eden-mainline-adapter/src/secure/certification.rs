//! Joint electorate certification independent of room admission.
use super::{
    member_control::{MemberControl, Roster},
    roster_limits::MAX_ROOM_MEMBERS,
    SeatId,
    authority::{AuthorityRoster, BALLOT_BYTES, Ballot, MemberId, RosterTransition, Voter, VoterIdentity},
    authority_control::{Message, PRIOR_COHORT, TRANSITION_CERTIFICATE,
        TRANSITION_INSTALLED, TRANSITION_PROPOSAL, TRANSITION_VOTE},
};

struct Ballots {
    entries: Vec<Ballot>,
    majority: usize,
}

impl Ballots {
    fn new(roster: &AuthorityRoster) -> Self {
        let majority = roster.majority();
        Self { entries: Vec::with_capacity(majority), majority }
    }

    fn insert(&mut self, ballot: Ballot) {
        if self.complete() {
            return;
        }
        if let Err(slot) = self.entries.binary_search_by_key(&ballot.member, |value| value.member) {
            self.entries.insert(slot, ballot);
        }
    }

    fn complete(&self) -> bool {
        self.entries.len() == self.majority
    }
}

struct Draft {
    next: AuthorityRoster,
    reference: [u8; 32],
    old_votes: Ballots,
    next_votes: Ballots,
    installed: u8,
    stage: [u8; 2 * MAX_ROOM_MEMBERS],
    local_installed: bool,
}

/// One certification attempt and the newest request. Does not hold up
/// application admission and never discards a signature to try a new draft.
pub(super) struct Certification {
    chair: MemberId,
    certified: Box<AuthorityRoster>,
    draft: Option<Box<Draft>>,
    needed: u64,
    live: [MemberId; MAX_ROOM_MEMBERS],
    old_vote_carriers: [(MemberId, u64); MAX_ROOM_MEMBERS],
    carrier_overflow_until: u64,
}

impl Certification {
    pub(super) fn new(certified: AuthorityRoster, chair: &mut Voter) -> Option<Self> {
        if !chair.register_planned(&certified) {
            return None;
        }
        let needed = certified.scope().1;
        Some(Self { chair: chair.identity().member, certified: Box::new(certified), draft: None, needed, live: [[0; 16]; MAX_ROOM_MEMBERS], old_vote_carriers: [([0; 16], 0); MAX_ROOM_MEMBERS], carrier_overflow_until: 0 })
    }

    pub(super) fn observe(&mut self, generation: u64, live: [MemberId; MAX_ROOM_MEMBERS]) {
        if generation >= self.needed {
            if generation > self.needed && self.draft.as_ref().is_some_and(|draft| {
                !draft.local_installed && draft.stage.iter().all(|stage| *stage < 2)
                    && draft.old_votes.entries.is_empty() && draft.next_votes.entries.is_empty()
            }) {
                // A prior-cohort frame carries no proposal to vote on. A
                // draft that never reached any signer can be superseded.
                self.draft = None;
            }
            self.needed = generation;
            self.live = live;
            self.finish();
        }
    }

    pub(super) fn can_start(&self) -> bool {
        self.draft.is_none() && self.certified.scope().1 < self.needed
    }

    pub(super) fn departure(&self, member: MemberId, seat: SeatId, now: u64) -> Option<DepartureVote> {
        Self::slot_in(&self.certified, member)?;
        Some(DepartureVote { member, seat, deadline: now.checked_add(5_000)?, draft: None })
    }

    pub(super) fn retain_old_carrier(&mut self, vote: &DepartureVote, now: u64) {
        if let Some(slot) = self.old_vote_carriers.iter_mut().find(|slot| slot.1 <= now) {
            *slot = (vote.member, vote.deadline);
        } else {
            // An overflow cannot be evidence that the certified side is gone.
            self.carrier_overflow_until = self.carrier_overflow_until.max(vote.deadline);
        }
    }

    pub(super) fn committed(&self) -> &AuthorityRoster {
        self.draft.as_ref().filter(|draft| draft.local_installed)
            .map_or(self.certified.as_ref(), |draft| &draft.next)
    }

    /// Afford the certified side every still-live matching voter and every
    /// eligible graceful departure. Missing replies do not reduce this count.
    pub(super) fn unavailable_predecessor(
        &self, live: &AuthorityRoster, now: u64,
    ) -> Option<&AuthorityRoster> {
        if now < self.carrier_overflow_until {
            return None;
        }
        let certified = self.committed();
        let available = certified.voters().filter(|identity| {
            live.find(identity.member).is_some_and(|(_, bound)| bound == *identity)
                || self.old_vote_carriers.iter().any(|(member, deadline)| {
                    *member == identity.member && now < *deadline
                })
        }).count();
        (available < certified.majority()).then_some(certified)
    }

    pub(super) fn control_member(
        &self, control: &MemberControl, departure: Option<&DepartureVote>, now: u64,
    ) -> Option<MemberId> {
        match departure {
            None => control.certification_host_member(),
            Some(token) => {
                let draft = self.draft.as_ref()?;
                (now < token.deadline && token.draft.is_none_or(|reference| reference == draft.reference)
                    && Self::slot_in(&self.certified, token.member).is_some()
                    && Self::slot_in(&draft.next, token.member).is_none()
                    && control.certification_bound_member(token.seat) == Some(token.member))
                    .then_some(token.member)
            }
        }
    }

    pub(super) fn bind_departure(&self, token: &mut DepartureVote) {
        if let Some(draft) = self.draft.as_ref() {
            token.draft = Some(draft.reference);
        }
    }

    pub(super) fn certified(&self) -> Option<&AuthorityRoster> {
        (self.draft.is_none() && self.certified.scope().1 == self.needed).then_some(&self.certified)
    }

    pub(super) fn start(&mut self, next: AuthorityRoster, chair: &Voter) -> bool {
        if self.draft.is_some() || self.needed != next.scope().1 || chair.identity().member != self.chair
            || !next.voters().any(|key| key == chair.identity())
        {
            return false;
        }
        let Some(transition) = RosterTransition::new(&self.certified, &next) else {
            return false;
        };
        let reference = transition.reference();
        let old_votes = Ballots::new(&self.certified);
        let next_votes = Ballots::new(&next);
        self.draft = Some(Box::new(Draft {
            next, reference, old_votes, next_votes, installed: 0,
            stage: [0; 2 * MAX_ROOM_MEMBERS], local_installed: false,
        }));
        true
    }

    fn slot_in(roster: &AuthorityRoster, member: MemberId) -> Option<usize> {
        roster.members().position(|candidate| candidate == member)
    }

    pub(super) fn record_departure_vote(&mut self, token: &DepartureVote, body: &[u8]) -> bool {
        let Some(index) = Self::slot_in(&self.certified, token.member) else { return false; };
        let slot = index + MAX_ROOM_MEMBERS;
        let Some(draft) = self.draft.as_ref() else { return false; };
        // Cursor 2 means we submitted both records on the leaver's
        // control. Consume exactly one valid reply, even if re-enveloped.
        if token.draft != Some(draft.reference) || draft.stage[slot] != 2
            || Self::slot_in(&draft.next, token.member).is_some()
            || !self.record_vote(token.member, body)
        {
            return false;
        }
        self.draft.as_mut().expect("vote retains draft").stage[slot] = 3;
        true
    }

    pub(super) fn record_vote(&mut self, sender: MemberId, body: &[u8]) -> bool {
        let Some(draft) = self.draft.as_mut() else { return false };
        let Some((reference, bytes)) = body.split_first_chunk::<32>() else { return false };
        let Some(ballot) = Ballot::decode(bytes) else { return false };
        if draft.local_installed || *reference != draft.reference || ballot.member != sender {
            return false;
        }
        let Some(transition) = RosterTransition::new(&self.certified, &draft.next) else {
            return false;
        };
        let old = transition.authenticates(&ballot, false);
        let next = transition.authenticates(&ballot, true);
        if old {
            draft.old_votes.insert(ballot);
        }
        if next {
            draft.next_votes.insert(ballot);
        }
        old || next
    }

    pub(super) fn install_local(&mut self, chair: &mut Voter, now: u64) -> bool {
        let Some(draft) = self.draft.as_mut() else { return false };
        if draft.local_installed || chair.identity().member != self.chair
            || draft.old_votes.entries.len() + 1 < draft.old_votes.majority
            || draft.next_votes.entries.len() + 1 < draft.next_votes.majority
        {
            return false;
        }
        let Some(chair_slot) = Self::slot_in(&draft.next, self.chair) else { return false };
        let Some(transition) = RosterTransition::new(&self.certified, &draft.next) else {
            return false;
        };
        // The chair's vote is irrevocable. Sign only when doing so can
        // finish both independently verified majorities.
        let Some(vote) = chair.vote_transition(&transition, now) else { return false };
        draft.old_votes.insert(vote);
        draft.next_votes.insert(vote);
        let Some(joint) = transition.commit(&draft.old_votes.entries, &draft.next_votes.entries) else {
            return false;
        };
        if !chair.install_transition(joint) {
            return false;
        }
        draft.local_installed = true;
        draft.installed |= 1 << chair_slot;
        self.finish();
        true
    }

    pub(super) fn record_install(&mut self, sender: MemberId, body: &[u8]) -> bool {
        let Some(draft) = self.draft.as_mut() else { return false };
        let Some(slot) = Self::slot_in(&draft.next, sender) else { return false };
        if !draft.local_installed || body != draft.reference || draft.stage[slot] != 4 {
            return false;
        }
        draft.installed |= 1 << slot;
        self.finish();
        true
    }

    fn finish(&mut self) {
        if self.draft.as_ref().is_some_and(|draft| {
            draft.local_installed
                && draft.installed.count_ones() as usize >= draft.next.majority()
                && draft.next.members().enumerate().all(|(slot, member)| {
                    member == self.chair || !self.live.contains(&member) || draft.stage[slot] == 4
                })
        }) {
            *self.certified = self.draft.take().expect("installed draft").next;
        }
    }

    // The caller submits exactly one work item to its existing reliable
    // control channel. Backpressure never advances its application cursor.
    pub(super) fn next_message(
        &self, peer: MemberId, output: &mut [u8], workspace: &mut [u8],
    ) -> Option<(usize, usize, u8)> {
        let draft = self.draft.as_ref()?;
        let current = Self::slot_in(&draft.next, peer);
        let slot = current.or_else(|| Self::slot_in(&self.certified, peer).map(|slot| slot + MAX_ROOM_MEMBERS))?;
        let stage = draft.stage[slot];
        let len = match stage {
            0 => encode_cohort(PRIOR_COHORT, &self.certified, output, workspace)?,
            1 => encode_cohort(TRANSITION_PROPOSAL, &draft.next, output, workspace)?,
            2 if draft.local_installed && current.is_some() =>
                encode_certificate(draft.reference, 0, &draft.old_votes, output, workspace)?,
            3 if draft.local_installed && current.is_some() =>
                encode_certificate(draft.reference, 1, &draft.next_votes, output, workspace)?,
            _ => return None,
        };
        Some((len, slot, stage))
    }

    pub(super) fn dispatched(&mut self, slot: usize, stage: u8) {
        let Some(draft) = self.draft.as_mut() else { return };
        if let Some(cursor) = draft.stage.get_mut(slot).filter(|cursor| **cursor == stage) {
            *cursor += 1;
        }
        self.finish();
    }
}

/// Gives a removed seat access only to the exact old-half certification
/// exchange over its original admitted control. Does not retain membership.
pub struct DepartureVote {
    pub(super) member: MemberId,
    pub(super) seat: SeatId,
    deadline: u64,
    draft: Option<[u8; 32]>,
}

fn encode_cohort(kind: u8, roster: &AuthorityRoster, output: &mut [u8], work: &mut [u8]) -> Option<usize> {
    let count = roster.members().count();
    let body = work.get_mut(..9 + 48 * count)?;
    body[..8].copy_from_slice(&roster.scope().1.to_be_bytes());
    body[8] = count as u8;
    for (record, voter) in body[9..].as_chunks_mut::<48>().0.iter_mut().zip(roster.voters()) {
        record[..16].copy_from_slice(&voter.member);
        record[16..].copy_from_slice(&voter.verification_key);
    }
    Message::encode(kind, body, output)
}

fn encode_certificate(
    reference: [u8; 32], half: u8, votes: &Ballots, output: &mut [u8], work: &mut [u8],
) -> Option<usize> {
    let body = work.get_mut(..34 + BALLOT_BYTES * votes.entries.len())?;
    body[..32].copy_from_slice(&reference);
    body[32] = half;
    body[33] = votes.entries.len() as u8;
    for (record, vote) in body[34..].as_chunks_mut::<BALLOT_BYTES>().0.iter_mut().zip(&votes.entries) {
        record.copy_from_slice(&vote.encode());
    }
    Message::encode(TRANSITION_CERTIFICATE, body, output)
}

struct MemberDraft {
    old: AuthorityRoster,
    next: AuthorityRoster,
    reference: [u8; 32],
    vote: Option<Ballot>,
    halves: [Vec<Ballot>; 2],
    installed: bool,
    acknowledged: bool,
}

/// Receives certification over the admitted member control. Holds one
/// exact signed draft even if the application roster changes meanwhile.
#[derive(Default)]
pub struct CertificationMember {
    prior: Option<AuthorityRoster>,
    draft: Option<Box<MemberDraft>>,
}

impl CertificationMember {
    pub(super) fn read(
        &mut self, message: Message<'_>, live: &Roster, leaving: bool, voter: &mut Voter, now: u64,
    ) -> bool {
        let body = message.body();
        match message.kind() {
            PRIOR_COHORT => {
                if self.draft.as_ref().is_some_and(|draft| !draft.installed) {
                    return false;
                }
                let Some(prior) = decode_cohort(voter.room(), body) else { return false; };
                if !prior.members().any(|id| id == live.coordinator()) {
                    return false;
                }
                self.prior = Some(prior);
                true
            }
            TRANSITION_PROPOSAL => self.read_proposal(live, leaving, voter, body, now),
            TRANSITION_CERTIFICATE if !leaving => self.read_certificate(body, voter),
            _ => false,
        }
    }

    fn read_proposal(&mut self, live: &Roster, leaving: bool, voter: &mut Voter, body: &[u8], now: u64) -> bool {
        let Some(old) = self.prior.as_ref() else { return false; };
        let Some(next) = decode_cohort(voter.room(), body) else { return false; };
        let matches = if leaving {
            // A leaving voter has the pre-departure authenticated view. It
            // can sign a removal from that view and no new admissions.
            next.scope().1 > live.generation()
                && !next.members().any(|id| id == voter.identity().member)
                && next.members().all(|id| live.members().contains(&id))
        } else {
            // A newer ordinary roster can be queued before a frozen proposal.
            // The sealed proposal is the chair's view of that older generation.
            // Accept only our current incarnation and its bound key. The voter
            // still enforces the certified predecessor and single-draft pin.
            let generation = next.scope().1;
            if generation == live.generation() {
                next.members().eq(live.members().iter().copied())
                    && next.voters().any(|key| key == voter.identity())
            } else {
                generation < live.generation()
                    && live.members().contains(&voter.identity().member)
                    && next.voters().any(|key| key == voter.identity())
            }
        };
        if !matches || !next.members().any(|id| id == live.coordinator())
            || self.draft.as_ref().is_some_and(|draft| !draft.installed)
        {
            return false;
        }
        let Some(transition) = RosterTransition::new(old, &next) else { return false; };
        let Some(ballot) = voter.vote_transition(&transition, now) else { return false; };
        let reference = transition.reference();
        self.draft = Some(Box::new(MemberDraft {
            old: self.prior.take().expect("used prior"), next, reference, vote: Some(ballot),
            halves: std::array::from_fn(|_| Vec::new()), installed: false, acknowledged: false,
        }));
        true
    }

    fn read_certificate(&mut self, body: &[u8], voter: &mut Voter) -> bool {
        let Some(draft) = self.draft.as_mut() else { return false; };
        if draft.installed || body[..32] != draft.reference {
            return false;
        }
        let Some(transition) = RosterTransition::new(&draft.old, &draft.next) else { return false; };
        let side = usize::from(body[32]);
        if !draft.halves[side].is_empty() {
            return false;
        }
        let roster = if side == 0 { &draft.old } else { &draft.next };
        let mut ballot_set = Ballots::new(roster);
        for bytes in body[34..].as_chunks::<BALLOT_BYTES>().0 {
            let Some(ballot) = Ballot::decode(bytes).filter(|vote| transition.authenticates(vote, side == 1)) else {
                return false;
            };
            ballot_set.insert(ballot);
        }
        if !ballot_set.complete() || ballot_set.entries.len() != usize::from(body[33]) {
            return false;
        }
        let ballots = ballot_set.entries;
        draft.halves[side] = ballots;
        if let Some(joint) = transition.commit(&draft.halves[0], &draft.halves[1]) {
            draft.installed = voter.install_transition(joint);
        }
        true
    }

    pub(super) fn response(&self, output: &mut [u8], work: &mut [u8]) -> Option<usize> {
        let draft = self.draft.as_ref()?;
        if draft.installed && !draft.acknowledged {
            return Message::encode(TRANSITION_INSTALLED, &draft.reference, output);
        }
        let vote = draft.vote?;
        let body = work.get_mut(..32 + BALLOT_BYTES)?;
        body[..32].copy_from_slice(&draft.reference);
        body[32..].copy_from_slice(&vote.encode());
        Message::encode(TRANSITION_VOTE, body, output)
    }

    pub(super) fn response_dispatched(&mut self) {
        if let Some(draft) = &mut self.draft {
            draft.vote = None;
            draft.acknowledged = draft.installed;
        }
    }
}

fn decode_cohort(room: [u8; 16], body: &[u8]) -> Option<AuthorityRoster> {
    let mut rows = [VoterIdentity { member: [0; 16], verification_key: [0; 32] }; MAX_ROOM_MEMBERS];
    let count = usize::from(body[8]);
    for (row, record) in rows.iter_mut().zip(body[9..].as_chunks::<48>().0) {
        row.member = record[..16].try_into().ok()?;
        row.verification_key = record[16..].try_into().ok()?;
    }
    AuthorityRoster::new(room, u64::from_be_bytes(body[..8].try_into().ok()?), &rows[..count])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn voter(id: u8) -> Voter {
        Voter::new([1; 16], [id; 16], &mut |out: &mut [u8]| {
            out.fill(id);
            Ok(())
        }).unwrap()
    }

    #[test]
    fn legacy_cohort_frames_use_only_the_occupied_rows() {
        for (count, size) in [(4usize, 209usize), (8, 401)] {
            let voters: Vec<_> = (1..=count as u8).map(|id| voter(id).identity()).collect();
            let roster = AuthorityRoster::new([1; 16], 19, &voters).unwrap();
            for (kind, byte) in [(TRANSITION_PROPOSAL, 4), (PRIOR_COHORT, 8)] {
                let mut expected = [0; 401];
                expected[..5].copy_from_slice(b"EDAE\x01");
                expected[5] = byte;
                expected[15] = 19;
                expected[16] = count as u8;
                for (i, identity) in voters.iter().enumerate() {
                    let start = 17 + 48 * i;
                    expected[start..start + 16].fill(i as u8 + 1);
                    expected[start + 16..start + 48].copy_from_slice(&identity.verification_key);
                }
                let mut out = [0xff; 401];
                let mut work = [0xff; 393];
                assert_eq!(encode_cohort(kind, &roster, &mut out, &mut work), Some(size));
                assert_eq!(&out[..size], &expected[..size]);
            }
        }
    }

    #[test]
    fn departure_accepts_one_ballot_only_after_the_matching_proposal() {
        let mut chair = voter(2);
        let mut leaver = voter(3);
        let member = leaver.identity().member;
        let old = AuthorityRoster::new(chair.room(), 1, &[chair.identity(), leaver.identity()]).unwrap();
        assert!(leaver.register_planned(&old));
        let mut state = Certification::new(old, &mut chair).unwrap();
        state.observe(2, [[0; 16]; 8]);
        let mut token = state.departure(member, SeatId::from_raw(4).unwrap(), 0).unwrap();
        let next = AuthorityRoster::new(chair.room(), 2, &[chair.identity()]).unwrap();
        assert!(state.start(next, &chair));
        let draft = state.draft.as_ref().unwrap();
        let joint = RosterTransition::new(&state.certified, &draft.next).unwrap();
        let ballot = leaver.vote_transition(&joint, 100).unwrap();
        let mut body = [0; 32 + BALLOT_BYTES];
        body[..32].copy_from_slice(&draft.reference);
        body[32..].copy_from_slice(&ballot.encode());
        assert!(!state.record_departure_vote(&token, &body));
        let slot = MAX_ROOM_MEMBERS + Certification::slot_in(&state.certified, member).unwrap();
        state.dispatched(slot, 0);
        state.bind_departure(&mut token);
        assert!(!state.record_departure_vote(&token, &body));
        state.dispatched(slot, 1);
        assert!(state.record_departure_vote(&token, &body));
        assert!(!state.record_departure_vote(&token, &body));
        assert!(state.install_local(&mut chair, 101));
    }

    #[test]
    fn proactive_certification_can_supersede_an_unsent_proposal() {
        let mut chair = voter(2);
        let early = voter(3);
        let mut replacement = voter(4);
        let old = AuthorityRoster::new(chair.room(), 1, &[chair.identity()]).unwrap();
        let mut state = Certification::new(old, &mut chair).unwrap();
        let mut live = [[0; 16]; 8];
        live[0] = early.identity().member;
        state.observe(2, live);
        let first = AuthorityRoster::new(chair.room(), 2, &[chair.identity(), early.identity()]).unwrap();
        assert!(state.start(first, &chair));
        assert!(!state.install_local(&mut chair, 100));
        let staged = state.next_message(early.identity().member, &mut [0; 512], &mut [0; 512]).unwrap();
        state.dispatched(staged.1, staged.2);
        live[0] = replacement.identity().member;
        state.observe(3, live);
        let next = AuthorityRoster::new(chair.room(), 3, &[chair.identity(), replacement.identity()]).unwrap();
        assert!(state.start(next, &chair));
        let draft = state.draft.as_ref().unwrap();
        let joint = RosterTransition::new(&state.certified, &draft.next).unwrap();
        let ballot = replacement.vote_transition(&joint, 110).unwrap();
        let mut body = [0; 32 + BALLOT_BYTES];
        body[..32].copy_from_slice(&draft.reference);
        body[32..].copy_from_slice(&ballot.encode());
        assert!(state.record_vote(replacement.identity().member, &body));
        assert!(state.install_local(&mut chair, 110));
    }

    #[test]
    fn proactive_certification_cannot_clear_a_surviving_voters_signed_proposal() {
        let mut chair = voter(2);
        let mut survivor = voter(3);
        let old_gone = voter(4);
        let new_gone = [voter(5), voter(6)];
        let survivors = [chair.identity(), survivor.identity()];
        let mut live = [[0; 16]; 8];
        live[..3].copy_from_slice(&[[3; 16], [5; 16], [6; 16]]);
        let old = AuthorityRoster::new(chair.room(), 1, &[survivors[0], survivors[1], old_gone.identity()]).unwrap();
        assert!(survivor.register_planned(&old));
        let mut state = Certification::new(old, &mut chair).unwrap();
        state.observe(2, live);
        let drafted = AuthorityRoster::new(chair.room(), 2,
            &[survivors[0], survivors[1], new_gone[0].identity(), new_gone[1].identity()]).unwrap();
        assert!(state.start(drafted, &chair));
        let reference = state.draft.as_ref().unwrap().reference;
        let proposal = RosterTransition::new(&state.certified, &state.draft.as_ref().unwrap().next).unwrap();
        let ballot = survivor.vote_transition(&proposal, 100).unwrap();
        let mut body = [0; 32 + BALLOT_BYTES];
        body[..32].copy_from_slice(&reference);
        body[32..].copy_from_slice(&ballot.encode());
        assert!(state.record_vote(survivor.identity().member, &body));
        assert!(!state.install_local(&mut chair, 100));
        live[1..].fill([0; 16]);
        state.observe(3, live);
        let newest = AuthorityRoster::new(chair.room(), 3, &survivors).unwrap();
        let alternate = RosterTransition::new(&state.certified, &newest).unwrap();
        assert!(survivor.vote_transition(&alternate, 110).is_none());
        assert!(!state.start(newest, &chair));
        assert!(state.certified().is_none());
        assert_eq!(state.draft.as_ref().unwrap().reference, reference);
    }

    #[test]
    fn proactive_certification_never_replaces_a_signed_draft_after_losing_its_old_majority() {
        let mut chair = voter(2);
        let gone = [voter(3), voter(4)];
        let mut replacements = [voter(5), voter(6)];
        let electorate = AuthorityRoster::new(chair.room(), 1,
            &[chair.identity(), gone[0].identity(), gone[1].identity()]).unwrap();
        let roster = |generation, chair: &Voter, voters: &[Voter; 2]| {
            AuthorityRoster::new(chair.room(), generation,
                &[chair.identity(), voters[0].identity(), voters[1].identity()]).unwrap()
        };
        let mut state = Certification::new(electorate, &mut chair).unwrap();
        let mut live = [[0; 16]; 8];
        live[..2].copy_from_slice(&[[5; 16], [6; 16]]);
        state.observe(2, live);
        assert!(state.start(roster(2, &chair, &replacements), &chair));
        let reference = state.draft.as_ref().unwrap().reference;
        for replacement in &mut replacements {
            let draft = RosterTransition::new(&state.certified, &state.draft.as_ref().unwrap().next).unwrap();
            let ballot = replacement.vote_transition(&draft, 100).unwrap();
            let mut body = [0; 32 + BALLOT_BYTES];
            body[..32].copy_from_slice(&reference);
            body[32..].copy_from_slice(&ballot.encode());
            assert!(!state.record_vote([9; 16], &body));
            assert!(state.record_vote(replacement.identity().member, &body));
        }
        assert!(!state.install_local(&mut chair, 100));
        state.observe(3, live);
        assert!(state.certified().is_none());
        assert!(!state.start(roster(3, &chair, &replacements), &chair));
        assert_eq!(state.draft.as_ref().unwrap().reference, reference);
        assert_eq!(state.needed, 3);
    }
}
