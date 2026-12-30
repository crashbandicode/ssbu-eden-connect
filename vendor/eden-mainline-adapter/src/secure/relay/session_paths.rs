//! Batch 2 (DESIGN-paths.md §1): the recovery rule's route step for one stranded pair at once (l).

use super::{AllocationPool, MemberId, RelayRouteDecision, RelayRouteEvidence};

impl AllocationPool {
    /// §1 recovery rule (l): a stranded Essential pair is decided at once, with the current evidence,
    /// outside the report cadence and before any other pair: the same selection as the route step
    /// (`evaluate_pair`), for this pair only. The decision is then allocated as usual
    /// (`allocate_room_route`); no gameplay goes on the new path before its proof answer (the stream's
    /// `heard` gate at both ends).
    pub fn stranded_route_step(
        &mut self, evidence: &RelayRouteEvidence, pair: [MemberId; 2], now: u64,
    ) -> Option<RelayRouteDecision> {
        let roster = self.roster;
        if !evidence.valid(roster.members().len(), roster.generation()) {
            return None;
        }
        let mut indices = [
            roster.members().binary_search(&pair[0]).ok()?,
            roster.members().binary_search(&pair[1]).ok()?,
        ];
        indices.sort_unstable();
        let [left, right] = indices;
        if left == right || !evidence.includes(left) || !evidence.includes(right) || !self.pair_endpoints_eligible(indices) {
            return None;
        }
        let endpoints = [roster.members()[left], roster.members()[right]];
        self.evaluate_pair(evidence, indices, endpoints, now)
    }

    /// §1 (l), the creator's tick: the first stranded pair (left on the hub fallback, no direct path and no
    /// relay) is decided at once, before any other pair; None when there is none or none can be helped.
    pub fn stranded_first(&mut self, evidence: &RelayRouteEvidence, now: u64) -> Option<RelayRouteDecision> {
        let members = self.roster.members().to_vec();
        let count = members.len();
        (0..count)
            .flat_map(|left| (left + 1..count).map(move |right| (left, right)))
            .filter(|&(left, right)| evidence.hub_fallback(left, right))
            .collect::<Vec<_>>()
            .into_iter()
            .find_map(|(left, right)| self.stranded_route_step(evidence, [members[left], members[right]], now))
    }
}
