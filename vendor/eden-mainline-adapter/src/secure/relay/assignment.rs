use super::AllocationPool;
use crate::secure::{
    authority::{AuthorityRoster, MemberId},
    reachability::Reports,
};

/// At most one relay for every two seats beyond the coordinator, constrained
/// by the existing roster mask width. The live pool may allow fewer.
pub const MAX_STANDBY_ALLOCATIONS: usize = (u8::BITS as usize - 1) / 2;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct StandbyLeg {
    pub follower: MemberId,
    pub intermediary: MemberId,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct StandbyAssignment {
    pub candidate: MemberId,
    count: u8,
    legs: [StandbyLeg; MAX_STANDBY_ALLOCATIONS],
}

impl StandbyAssignment {
    pub fn legs(&self) -> &[StandbyLeg] {
        &self.legs[..usize::from(self.count)]
    }
}

impl AllocationPool {
    /// Find a complete standby assignment for the turn-zero Leave candidate.
    ///
    /// Sampled evidence supplies the two direct legs for each intermediary.
    /// Use each returned intermediary as the sole option in allocate_reported
    /// when issuing the signed standby grant. Recheck the live graph and pool if either changes.
    /// Successful preflight neither reserves slots nor authorizes retirement:
    /// every selected path still needs its signed grant and live route proof.
    pub fn preflight_leave_standby(
        &self, reports: &Reports, survivors: &AuthorityRoster, eligible: u8, now: u64,
    ) -> Option<StandbyAssignment> {
        let context = reports.collection();
        if reports.roster() != &self.roster || context.room != self.room || context.term != self.term {
            return None;
        }
        let graph = reports.leave_graph(survivors, eligible)?;
        let candidate = graph.candidate(0)?;
        let (rows, _) = graph.fields();
        let members = self.roster.members();
        let mut assignment = StandbyAssignment { candidate: members[candidate], ..Default::default() };
        let mut choices = [[u8::MAX; u8::BITS as usize]; MAX_STANDBY_ALLOCATIONS];
        let mut free = self.free_slots().count();

        for (follower, &member) in members.iter().enumerate() {
            if member == self.roster.coordinator() || follower == candidate || rows[candidate] & (1 << follower) != 0 {
                continue;
            }
            let index = usize::from(assignment.count);
            let choices = choices.get_mut(index)?;
            let mut endpoints = [members[candidate], member];
            endpoints.sort_unstable();

            if self.standby.iter().flatten().any(|item| item.scope.endpoints == endpoints) {
                return None;
            }
            let active = self.active_slot(endpoints);
            if let Some(slot) = active {
                if self.standby[slot].is_some() {
                    return None;
                }
            } else {
                free = free.checked_sub(1)?;
            }

            let mut count = 0;
            for (relay, &intermediary) in members.iter().enumerate() {
                if (rows[candidate] & rows[follower]) & (1 << relay) != 0
                    && self.consent.allows(&self.roster, intermediary)
                    && self.relay_available(endpoints, active, intermediary)
                {
                    choices[count] = relay as u8;
                    count += 1;
                }
            }
            choices[..count].sort_unstable_by_key(|&relay| {
                self.reported_rank([candidate, follower], usize::from(relay), now)
            });
            assignment.legs[index].follower = member;
            assignment.count += 1;
        }

        let mut selected = [u8::MAX; MAX_STANDBY_ALLOCATIONS];
        let count = usize::from(assignment.count);
        if !match_legs(&choices[..count], &mut selected[..count], 0) {
            return None;
        }
        for (leg, index) in assignment.legs[..count].iter_mut().zip(selected) {
            leg.intermediary = members[usize::from(index)];
        }
        Some(assignment)
    }
}

// Try the highest-ranked options first without spending a relay that is
// required by a later leg. The existing allocation ceiling bounds recursion.
fn match_legs(choices: &[[u8; u8::BITS as usize]], selected: &mut [u8], used: u8) -> bool {
    let Some((row, rest)) = choices.split_first() else { return true; };
    for &relay in row.iter().take_while(|&&relay| relay != u8::MAX) {
        let bit = 1 << relay;
        if used & bit == 0 && match_legs(rest, &mut selected[1..], used | bit) {
            selected[0] = relay;
            return true;
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure::{
        authority::Voter,
        member_control::Roster,
        pairs::PairIdentity,
        planned_handover::Disposition,
        reachability::{Collection, DirectEvidence},
        relay::{Consent, Intent, RouteOption},
    };
    use std::sync::Arc;

    const N: usize = u8::BITS as usize;
    const MEMBERS: [MemberId; N] = [[1; 16], [2; 16], [3; 16], [4; 16], [5; 16], [6; 16], [7; 16], [8; 16]];
    const ROOM: [u8; 16] = [9; 16];
    const TERM: u64 = 3;
    const GENERATION: u64 = 4;
    const ELIGIBLE: u8 = 1 << 1;
    const EDGES: [(usize, usize); 7] = [(1, 5), (1, 6), (1, 7), (2, 5), (2, 6), (3, 5), (4, 7)];

    fn fill(out: &mut [u8]) -> std::io::Result<()> {
        out.fill(42);
        Ok(())
    }

    fn fixture(
        members: [MemberId; N], generation: u64, edges: &[(usize, usize)],
    ) -> (Reports, AuthorityRoster) {
        let roster = Roster::new(generation, members[0], members).unwrap();
        let context = Collection { room: ROOM, term: TERM, roster_generation: generation, nonce: [10; 16] };
        let voters = roster.members().iter().map(|&member| {
            Voter::new(ROOM, member, &mut |output: &mut [u8]| { output.fill(member[0]); Ok(()) })
                .unwrap().identity()
        }).collect::<Vec<_>>();
        let live = AuthorityRoster::new(ROOM, generation, &voters).unwrap();
        let next = Disposition::Leave.survivor_roster(&live, roster.coordinator()).unwrap();
        let mut reports = Reports::new(context, roster).unwrap();
        for (index, &member) in roster.members().iter().enumerate().skip(1) {
            let evidence = edges.iter().enumerate().filter(|(_, edge)| edge.0 == index || edge.1 == index)
                .map(|(edge, &(left, right))| DirectEvidence::new(PairIdentity {
                    room: ROOM, pair: [(edge + 1) as u8; 16], coordinator_generation: TERM,
                    roster_generation: generation - 1, members: [members[left], members[right]],
                }, TERM, 20));
            assert!(reports.insert(member, context.report(&roster, member, 20, evidence).unwrap()));
        }
        (reports, next)
    }

    fn options(relay: MemberId) -> [RouteOption; 1] {
        [RouteOption { relay, leg_rtt_ms: [0; 2], spare_bytes_per_second: 1 }]
    }

    #[test]
    fn eight_seat_leave_matches_all_standby_legs_without_spending_live_slots() {
        use crate::secure::relay::Standby;

        let (reports, survivors) = fixture(MEMBERS, GENERATION, &EDGES);
        let roster = *reports.roster();
        let mut pool = AllocationPool::new(roster, ROOM, TERM, N as u8).unwrap();
        pool.consent = Consent::new(&roster, ROOM, TERM, 1, 0b1110_0000).unwrap();
        let choice = pool.preflight_leave_standby(&reports, &survivors, ELIGIBLE, 20).unwrap();
        assert_eq!(choice.candidate, MEMBERS[1]);
        assert_eq!(choice.legs(), &[
            StandbyLeg { follower: MEMBERS[2], intermediary: MEMBERS[6] },
            StandbyLeg { follower: MEMBERS[3], intermediary: MEMBERS[5] },
            StandbyLeg { follower: MEMBERS[4], intermediary: MEMBERS[7] },
        ]);
        assert_eq!(pool.sequence, 0);
        assert_eq!(pool.free_slots().count(), 3);

        let active = pool.allocate([choice.candidate, MEMBERS[3]], &options(MEMBERS[5]), &mut fill).unwrap();
        assert_eq!(pool.preflight_leave_standby(&reports, &survivors, ELIGIBLE, 20), Some(choice));
        let (missing_leg, _) = fixture(MEMBERS, GENERATION, &EDGES[..EDGES.len() - 1]);
        assert!(pool.preflight_leave_standby(&missing_leg, &survivors, ELIGIBLE, 20).is_none());
        assert!(pool.preflight_leave_standby(&reports, &survivors, 1, 20).is_none());
        assert_eq!(pool.sequence, 1);

        // The signed-Prepare fixture exercises Standby::verify elsewhere.
        // Allocate these three precisely scoped replacements in the real pool.
        let live = Arc::new(());
        let mut exact_survivors = [None; N];
        for (slot, member) in exact_survivors.iter_mut().zip(survivors.members()) {
            *slot = Some(member);
        }
        let standby = Standby {
            room: ROOM, term: TERM + 1, roster: GENERATION, transfer: [11; 32], successor: choice.candidate,
            snapshot: Arc::downgrade(&live), survivors: exact_survivors, staying: None,
        };
        for &leg in choice.legs() {
            let slot = pool.allocate_reported([choice.candidate, leg.follower], &options(leg.intermediary),
                                              Some(&standby), 20, &mut fill).unwrap();
            if leg.follower == MEMBERS[3] { assert_eq!(slot, active); }
            assert!(pool.standby_serial(slot).is_some());
        }
        assert!(pool.free_slots().next().is_none());
        assert_eq!(pool.allocation_serial(active), Some(1));
        assert!(pool.preflight_leave_standby(&reports, &survivors, ELIGIBLE, 20).is_none());
        pool.clear_standby();
        assert_eq!(pool.preflight_leave_standby(&reports, &survivors, ELIGIBLE, 20), Some(choice));
        pool.allocate([MEMBERS[2], MEMBERS[4]], &options(MEMBERS[6]), &mut fill).unwrap();
        pool.allocate([MEMBERS[2], MEMBERS[3]], &options(MEMBERS[7]), &mut fill).unwrap();
        assert!(pool.preflight_leave_standby(&reports, &survivors, ELIGIBLE, 20).is_none());

        let withdrew = Intent::new(MEMBERS[5], ROOM, TERM, GENERATION, false);
        assert_eq!(pool.record_intent(withdrew), Some(true));
        assert!(pool.preflight_leave_standby(&reports, &survivors, ELIGIBLE, 20).is_none());

        let mut replaced = MEMBERS;
        replaced[7] = [12; 16];
        let (changed_reports, changed_survivors) = fixture(replaced, GENERATION + 1, &EDGES);
        assert!(pool.preflight_leave_standby(&changed_reports, &changed_survivors, ELIGIBLE, 20).is_none());
        assert!(pool.preflight_leave_standby(&reports, &changed_survivors, ELIGIBLE, 20).is_none());
    }

    #[test]
    fn four_seat_preflight_is_direct_first_and_optional_relay_needs_consent() {
        let [a, b, c, d, ..] = MEMBERS;
        let names = [a, b, c, d, [0; 16], [0; 16], [0; 16], [0; 16]];
        let (reports, survivors) = fixture(names, GENERATION, &[(1, 2), (1, 3)]);
        let roster = *reports.roster();
        let mut pool = AllocationPool::new(roster, ROOM, TERM, 4).unwrap();
        let direct = pool.preflight_leave_standby(&reports, &survivors, ELIGIBLE, 20).unwrap();
        assert_eq!(direct.candidate, b);
        assert!(direct.legs().is_empty());

        let (reports, _) = fixture(names, GENERATION, &[(1, 3), (2, 3)]);
        assert!(pool.preflight_leave_standby(&reports, &survivors, ELIGIBLE, 20).is_none());
        let permit = Intent::new(d, ROOM, TERM, GENERATION, true);
        assert_eq!(pool.record_intent(permit), Some(true));
        let planned = pool.preflight_leave_standby(&reports, &survivors, ELIGIBLE, 20).unwrap();
        assert_eq!(planned.legs(), &[StandbyLeg { follower: c, intermediary: d }]);
    }
}
