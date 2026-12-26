//! Authenticated reports are collected once for one frozen roster.
use sha2::{Digest, Sha256};

use super::authority::{AuthorityRoster, MemberId};
use super::member_control::Roster;
use super::pairs::PairIdentity;
use super::roster_limits::MAX_ROOM_MEMBERS;

pub(crate) mod proof;
pub use proof::HandoverAsk;

pub const REPORT_BYTES: usize = 56 + MAX_ROOM_MEMBERS * 16;
pub const CONTEXT_BYTES: usize = 48;
pub const DIRECT_EVIDENCE_MS: u64 = 5_000;

/// Only PairSession can issue a report edge from its evidence on a direct path.
#[derive(Clone, Copy)]
pub struct DirectEvidence {
    identity: PairIdentity,
    term: u64,
    observed_ms: u64,
}

impl DirectEvidence {
    pub(super) fn new(identity: PairIdentity, term: u64, observed_ms: u64) -> Self {
        Self { identity, term, observed_ms }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Collection {
    pub room: [u8; 16],
    pub term: u64,
    pub roster_generation: u64,
    pub nonce: [u8; 16],
}

impl Collection {
    pub fn encode(self) -> [u8; CONTEXT_BYTES] {
        let mut out = [0; CONTEXT_BYTES];
        out[..16].copy_from_slice(&self.room);
        out[16..24].copy_from_slice(&self.term.to_be_bytes());
        out[24..32].copy_from_slice(&self.roster_generation.to_be_bytes());
        out[32..].copy_from_slice(&self.nonce);
        out
    }

    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let bytes: &[u8; CONTEXT_BYTES] = bytes.try_into().ok()?;
        let result = Self {
            room: bytes[..16].try_into().ok()?,
            term: u64::from_be_bytes(bytes[16..24].try_into().ok()?),
            roster_generation: u64::from_be_bytes(bytes[24..32].try_into().ok()?),
            nonce: bytes[32..].try_into().ok()?,
        };
        (result.room != [0; 16] && result.term != 0
            && result.roster_generation != 0 && result.nonce != [0; 16]).then_some(result)
    }

    /// Sample current pair evidence for this collection. A temporary proof
    /// contributes only to the exact authenticated collection that opened it.
    pub fn report_from_pairs<'a>(
        self, roster: &Roster, local: MemberId, now_ms: u64,
        pairs: impl IntoIterator<Item = &'a super::pair_session::PairSession>,
    ) -> Option<Report> {
        self.report(roster, local, now_ms, pairs.into_iter().filter_map(|pair| {
            pair.evidence_for_collection(self, now_ms)
        }))
    }

    pub fn report(
        self, roster: &Roster, local: MemberId, now_ms: u64,
        evidence: impl IntoIterator<Item = DirectEvidence>,
    ) -> Option<Report> {
        let local = roster.members().binary_search(&local).ok()?;
        if self.roster_generation != roster.generation() || Collection::decode(&self.encode()).is_none() {
            return None;
        }
        let mut result = Report { context: self, sender: local as u8, edges: [[0; 16]; MAX_ROOM_MEMBERS] };
        for edge in evidence {
            let id = edge.identity;
            if id.room != self.room || edge.term != self.term
                || now_ms.checked_sub(edge.observed_ms).is_none_or(|age| age > DIRECT_EVIDENCE_MS)
            {
                continue;
            }
            let here = roster.members()[local];
            let member = if id.members[0] == here {
                id.members[1]
            } else if id.members[1] == here {
                id.members[0]
            } else {
                continue;
            };
            let Ok(remote) = roster.members().binary_search(&member) else { continue };
            if remote == local {
                continue;
            }
            let mut hash = Sha256::new();
            hash.update(b"multi/v6/reachability/pair");
            hash.update(self.encode());
            hash.update(id.pair);
            let digest = hash.finalize();
            let incarnation: [u8; 16] = digest[..16].try_into().expect("fixed digest");
            let slot = &mut result.edges[remote];
            if *slot != [0; 16] && *slot != incarnation {
                return None;
            }
            *slot = incarnation;
        }
        Some(result)
    }
}

#[derive(Clone, Copy)]
pub struct Report {
    context: Collection,
    sender: u8,
    edges: [[u8; 16]; MAX_ROOM_MEMBERS],
}

impl Report {
    pub(super) fn room(&self) -> [u8; 16] {
        self.context.room
    }

    pub fn encode(self, out: &mut [u8]) -> Option<()> {
        let out = out.get_mut(..REPORT_BYTES)?;
        out[..CONTEXT_BYTES].copy_from_slice(&self.context.encode());
        out[CONTEXT_BYTES] = self.sender;
        out[CONTEXT_BYTES + 1..56].fill(0);
        for (dst, edge) in out[56..].as_chunks_mut::<16>().0.iter_mut().zip(self.edges) {
            dst.copy_from_slice(&edge);
        }
        Some(())
    }

    pub(super) fn decode(wire: &[u8]) -> Option<Self> {
        if wire.len() != REPORT_BYTES || wire[CONTEXT_BYTES] as usize >= MAX_ROOM_MEMBERS
            || wire[CONTEXT_BYTES + 1..56] != [0; 7]
        {
            return None;
        }
        let mut result = Self {
            context: Collection::decode(&wire[..CONTEXT_BYTES])?,
            sender: wire[CONTEXT_BYTES],
            edges: [[0; 16]; MAX_ROOM_MEMBERS],
        };
        for (dst, edge) in result.edges.iter_mut().zip(wire[56..].as_chunks::<16>().0) {
            dst.copy_from_slice(edge);
        }
        (result.edges[usize::from(result.sender)] == [0; 16]).then_some(result)
    }
}

/// The roster is immutable. A message from an earlier collection cannot
/// consume a report slot for this collection.
pub struct Reports {
    context: Collection,
    roster: Roster,
    reports: Vec<Option<Report>>,
}

impl Reports {
    pub fn new(context: Collection, roster: Roster) -> Option<Self> {
        if Collection::decode(&context.encode()).is_none() || context.roster_generation != roster.generation() {
            return None;
        }
        let mut reports = Vec::new();
        reports.try_reserve_exact(roster.members().len()).ok()?;
        reports.resize(roster.members().len(), None);
        Some(Self { context, roster, reports })
    }

    pub(super) fn insert(&mut self, authenticated_sender: MemberId, report: Report) -> bool {
        let index = usize::from(report.sender);
        let count = self.reports.len();
        if report.context != self.context || index >= count
            || authenticated_sender == self.roster.coordinator()
            || self.roster.members()[index] != authenticated_sender
            || report.edges[count..].iter().any(|edge| *edge != [0; 16])
            || self.reports[index].is_some()
        {
            return false;
        }
        self.reports[index] = Some(report);
        true
    }

    pub fn roster(&self) -> &Roster {
        &self.roster
    }

    pub fn collection(&self) -> Collection {
        self.context
    }

    /// The first candidate can take over a Leave only if the collection
    /// proved a mutual direct edge to every other survivor. Ineligible
    /// candidates still need a route. Stay proves the former chair separately.
    ///
    /// Use the exact next Leave roster and the same eligibility mask as
    /// manifest sealing at turn zero. If this returns None, cancel the
    /// collection before sealing. This is a preflight on sampled evidence;
    /// route and installation checks still apply to the transfer.
    pub fn direct_leave_qualifier(&self, survivors: &AuthorityRoster, eligible: u8) -> Option<MemberId> {
        let graph = self.leave_graph(survivors, eligible)?;
        let candidate = graph.candidate(0)?;
        let chair = self.roster.coordinator();
        let members = self.roster.members();
        members.iter().enumerate().all(|(index, &member)| {
            member == chair || index == candidate || graph.rows[candidate] & (1 << index) != 0
        }).then_some(members[candidate])
    }

    pub(super) fn leave_graph(&self, survivors: &AuthorityRoster, eligible: u8) -> Option<Reachability> {
        let (room, generation) = survivors.scope();
        let members = self.roster.members().iter().copied();
        if room != self.context.room || generation != self.context.roster_generation.checked_add(1)?
            || !survivors.members().eq(members.filter(|member| *member != self.roster.coordinator()))
        {
            return None;
        }
        self.graph(eligible)
    }

    pub fn graph(&self, eligible: u8) -> Option<Reachability> {
        let mut rows = [0; MAX_ROOM_MEMBERS];
        for (a, report) in self.reports.iter().enumerate() {
            let Some(report) = report else { continue };
            for (b, peer) in self.reports.iter().enumerate().skip(a + 1) {
                let edge = report.edges[b];
                if edge != [0; 16] && peer.as_ref().is_some_and(|peer| peer.edges[a] == edge) {
                    rows[a] |= 1 << b;
                    rows[b] |= 1 << a;
                }
            }
        }
        Reachability::new(&self.roster, rows, eligible)
    }
}

/// Only the sealed graph affects candidate preference. A graph conveys no vote.
#[derive(Clone, Copy)]
pub struct Reachability {
    rows: [u8; MAX_ROOM_MEMBERS],
    eligible: u8,
}

impl Reachability {
    pub fn new(roster: &Roster, rows: [u8; MAX_ROOM_MEMBERS], eligible: u8) -> Option<Self> {
        let members = roster.members();
        let chair = members.binary_search(&roster.coordinator()).ok()?;
        let valid = (u8::MAX >> (MAX_ROOM_MEMBERS - members.len())) & !(1 << chair);
        if eligible == 0 || eligible & !valid != 0 {
            return None;
        }
        for (a, row) in rows.into_iter().enumerate() {
            if row & (!valid | (1 << a)) != 0 || valid & (1 << a) == 0 && row != 0 {
                return None;
            }
            for (b, opposite) in rows.iter().enumerate().skip(a + 1) {
                if (row >> b) & 1 != (opposite >> a) & 1 {
                    return None;
                }
            }
        }
        Some(Self { rows, eligible })
    }

    pub fn fields(self) -> ([u8; MAX_ROOM_MEMBERS], u8) {
        (self.rows, self.eligible)
    }

    /// Index in the sealed roster of the candidate at this turn.
    pub fn candidate(self, place: usize) -> Option<usize> {
        let mut remaining = self.eligible;
        for turn in 0..=place.min(MAX_ROOM_MEMBERS) {
            let index = (0..MAX_ROOM_MEMBERS)
                .filter(|index| remaining & (1 << index) != 0)
                .max_by_key(|&index| (self.rows[index].count_ones(), MAX_ROOM_MEMBERS - index))?;
            if turn == place {
                return Some(index);
            }
            remaining &= !(1 << index);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(target_os = "switch"))]
    use crate::secure_ffi::check_collection_graph;

    #[test]
    fn leave_requires_every_survivor_and_preserves_turn_zero_order() {
        use super::super::authority::Voter;
        use super::super::planned_handover::Disposition;
        const IDS: [MemberId; 8] = [[1; 16], [2; 16], [3; 16], [4; 16], [5; 16], [0; 16], [0; 16], [0; 16]];
        let chair = IDS[2];
        let roster = Roster::new(5, chair, IDS).unwrap();
        let context = Collection { room: [6; 16], term: 8, roster_generation: 5, nonce: [7; 16] };
        let voters: Vec<_> = roster.members().iter().map(|&member| {
            Voter::new(context.room, member, &mut |buf: &mut [u8]| {
                buf.fill(member[0]);
                Ok(())
            }).unwrap().identity()
        }).collect();
        let live = AuthorityRoster::new(context.room, 5, &voters).unwrap();
        let survivors = Disposition::Leave.survivor_roster(&live, chair).unwrap();
        let stay = Disposition::Stay.survivor_roster(&live, chair).unwrap();

        // A-B-C-D path and then a ring. The first two labels are the lowest
        // roster entries. The chair occupies a different index.
        let path = [(0, 1), (1, 3), (3, 4)];
        let ring = [path[0], path[1], path[2], (4, 0)];
        for (edges, eligible, expected) in [
            (&path[..], 0b1_1011, None),
            (&ring[..], 0b1_1011, None),
            (&[ring[0], ring[1], ring[2], ring[3], (0, 3)][..], 0b1_1011, Some(IDS[0])),
            (&[ring[0], ring[1], ring[2], ring[3], (0, 3)][..], 0b1000, Some(IDS[3])),
            (&[ring[0], ring[1], ring[2], ring[3], (0, 3)][..], 0b0010, None),
        ] {
            let mut reports = Reports::new(context, roster).unwrap();
            for (index, &member) in roster.members().iter().enumerate().filter(|(_, member)| **member != chair) {
                let evidence = edges.iter().enumerate().filter(|(_, edge)| edge.0 == index || edge.1 == index)
                    .map(|(pair, &(a, b))| DirectEvidence::new(PairIdentity {
                        room: context.room, pair: [1 + pair as u8; 16],
                        coordinator_generation: context.term, roster_generation: roster.generation(),
                        members: [IDS[a], IDS[b]],
                    }, context.term, 2_000));
                let report = context.report(&roster, member, 2_001, evidence).unwrap();
                assert!(reports.insert(member, report));
            }
            assert_eq!(reports.direct_leave_qualifier(&survivors, eligible), expected);
            if let Some(winner) = expected {
                assert_eq!(roster.members()[reports.graph(eligible).unwrap().candidate(0).unwrap()], winner);
            }
            assert_eq!(reports.direct_leave_qualifier(&live, eligible), None);
            assert_eq!(reports.direct_leave_qualifier(&stay, eligible), None);
            let wrong = AuthorityRoster::new(context.room, 6, &[voters[0], voters[1], voters[3]]).unwrap();
            assert_eq!(reports.direct_leave_qualifier(&wrong, eligible), None);
            #[cfg(not(target_os = "switch"))]
            crate::secure_ffi::check_direct_leave_qualifier(&reports, &survivors, eligible, expected);
        }
    }

    #[test]
    fn match_both_incarnations_and_ignore_stale_missing_and_replayed_edges() {
        let roster = Roster::new(5, [1; 16], [[1; 16], [2; 16], [3; 16], [4; 16], [5; 16], [0; 16], [0; 16], [0; 16]]).unwrap();
        let context = Collection { room: [6; 16], term: 8, roster_generation: 5, nonce: [7; 16] };
        let edge = |a, b, pair, at| DirectEvidence::new(PairIdentity {
            room: context.room, pair: [pair; 16], coordinator_generation: 8,
            roster_generation: 5, members: [[a; 16], [b; 16]],
        }, 8, at);
        let good_two = edge(2, 3, 8, 2_000);
        let good_three = edge(3, 4, 9, 2_000);
        let wrong = edge(2, 4, 10, 2_000);
        let other = edge(2, 4, 11, 2_000);
        let stale = edge(3, 5, 12, 999);
        let mut reports = Reports::new(context, roster).unwrap();
        let r = context.report(&roster, [2; 16], 6_000, [good_two, wrong]).unwrap();
        let mut wire = [0; REPORT_BYTES];
        r.encode(&mut wire).unwrap();
        assert_eq!(wire.len(), REPORT_BYTES);
        let r = Report::decode(&wire).unwrap();
        assert!(!reports.insert([3; 16], r));
        assert!(reports.insert([2; 16], r));
        assert!(!reports.insert([2; 16], r));
        #[cfg(not(target_os = "switch"))]
        check_collection_graph(&reports, 0b1_1110, Some([0; 8]));
        let mut next = Reports::new(Collection { nonce: [19; 16], ..context }, roster).unwrap();
        assert!(!next.insert([2; 16], r));
        assert_eq!(next.graph(0b1_1110).unwrap().fields().0, [0; 8]);
        for (member, evidence) in [
            (3, &[good_two, good_three, stale][..]), (4, &[good_three, other]), (5, &[stale]),
        ] {
            let report = context.report(&roster, [member; 16], 6_000, evidence.iter().copied()).unwrap();
            assert!(reports.insert([member; 16], report));
        }
        let graph = reports.graph(0b1_1110).unwrap();
        let rows = [0, 4, 10, 4, 0, 0, 0, 0];
        assert_eq!(graph.fields().0, rows);
        #[cfg(not(target_os = "switch"))]
        {
            check_collection_graph(&reports, 0b1_1110, Some(rows));
            check_collection_graph(&reports, 0b10, Some(rows));
            check_collection_graph(&reports, 1, None);
            check_collection_graph(&next, 0b1_1110, Some([0; 8]));
        }
        assert_eq!((0..5).map(|turn| graph.candidate(turn)).collect::<Vec<_>>(),
            vec![Some(2), Some(1), Some(3), Some(4), None]);
        assert!(reports.graph(1).is_none());
        assert!(Reachability::new(&roster, [0, 4, 0, 0, 0, 0, 0, 0], 2).is_none());
    }
}
