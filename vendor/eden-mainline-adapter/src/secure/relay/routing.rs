use super::{AllocationPool, MemberId, feedback::MIN_INTERVAL_MS};
use crate::secure::roster_limits::MAX_ROOM_MEMBERS;

const FASTEST_GAIN_MS: u32 = 15;
const GAIN_PERCENT: u32 = 20;
const FORWARDING_COST_MS: u32 = 4;
const DIRECT_RETURN_MS: u32 = 5;
const QUALIFY_REPORTS: u8 = 3;
const LATENCY_SWITCH_MS: u64 = 30_000;
pub const ROUTE_REQUEST_DETOUR: u32 = 1;
pub const ROUTE_RETURN_DIRECT: u32 = 2;

#[derive(Clone, Copy, Debug, Default)]
#[repr(C)]
pub struct RelayRouteEvidence {
    pub roster_generation: u64,
    pub capable: u8,
    pub proved: [u8; MAX_ROOM_MEMBERS],
    pub stranded: [u8; MAX_ROOM_MEMBERS],
    pub forwarding: [u8; MAX_ROOM_MEMBERS],
}

impl RelayRouteEvidence {
    pub(super) fn valid(&self, members: usize, generation: u64) -> bool {
        if !(1..=MAX_ROOM_MEMBERS).contains(&members) || self.roster_generation != generation {
            return false;
        }
        let allowed = u8::MAX >> (MAX_ROOM_MEMBERS - members);
        self.capable & !allowed == 0
            && [self.proved, self.stranded, self.forwarding].iter().all(|graph| {
                graph[members..].iter().all(|&row| row == 0)
                    && graph[..members].iter().enumerate().all(|(index, &row)| {
                        row & !allowed == 0 && row & (1 << index) == 0
                            && graph[..members].iter().enumerate().all(|(other, &other_row)| {
                                (row >> other) & 1 == (other_row >> index) & 1
                            })
                    })
            })
            && self.proved.iter().zip(self.stranded).all(|(direct, stranded)| direct & stranded == 0)
            && self.stranded.iter().zip(self.forwarding).all(|(hub, relayed)| hub & relayed == 0)
    }

    fn includes(&self, member: usize) -> bool {
        self.capable & (1 << member) != 0
    }

    fn direct(&self, left: usize, right: usize) -> bool {
        self.proved[left] & (1 << right) != 0
    }

    fn hub_fallback(&self, left: usize, right: usize) -> bool {
        self.stranded[left] & (1 << right) != 0
    }

    fn relay_active(&self, left: usize, right: usize) -> bool {
        self.forwarding[left] & (1 << right) != 0
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(C)]
pub struct RelayRouteDecision {
    pub action: u32,
    pub endpoints: [MemberId; 2],
    pub relay: MemberId,
    /// Zero when a grant has not been allocated yet.
    pub serial: u64,
}

fn useful_detour(direct: u32, legs: u32) -> bool {
    let required = FASTEST_GAIN_MS.max((direct * GAIN_PERCENT).div_ceil(100));
    legs.saturating_add(FORWARDING_COST_MS).saturating_add(required) <= direct
}

fn direct_is_comparable(direct: u32, legs: u32) -> bool {
    direct <= legs.saturating_add(FORWARDING_COST_MS).saturating_add(DIRECT_RETURN_MS)
}

#[derive(Clone, Copy, Default)]
struct Qualification {
    choice: Option<MemberId>,
    latest_report: u64,
    qualifying_reports: u8,
    last_switch: Option<u64>,
}

impl Qualification {
    fn sample(&mut self, next: Option<MemberId>, latest_report: u64, now: u64) -> bool {
        let Some(next) = next else {
            self.choice = None;
            self.qualifying_reports = 0;
            return false;
        };
        if self.choice != Some(next) {
            self.choice = Some(next);
            self.latest_report = latest_report;
            self.qualifying_reports = 1;
        } else if latest_report > self.latest_report {
            self.latest_report = latest_report;
            self.qualifying_reports = (self.qualifying_reports + 1).min(QUALIFY_REPORTS);
        }
        self.qualifying_reports == QUALIFY_REPORTS
            && self.last_switch.is_none_or(|last| now.saturating_sub(last) >= LATENCY_SWITCH_MS)
    }

    fn switched(&mut self, now: u64) {
        self.choice = None;
        self.qualifying_reports = 0;
        self.last_switch = Some(now);
    }
}

const PAIRS: usize = MAX_ROOM_MEMBERS * (MAX_ROOM_MEMBERS - 1) / 2;
const ROUTES_PER_RELAY: usize = 2;

#[derive(Default)]
pub(super) struct RoutePolicy {
    pairs: [Qualification; PAIRS],
    forwarding: [u8; MAX_ROOM_MEMBERS],
}

fn pair_index(left: usize, right: usize) -> usize {
    left * (2 * MAX_ROOM_MEMBERS - left - 1) / 2 + right - left - 1
}

#[derive(Clone, Copy)]
struct RankedDetour {
    relay: MemberId,
    sum: u32,
    spare: u16,
    stamp: u64,
}

impl AllocationPool {
    pub fn relay_route_evidence_valid(&self, evidence: &RelayRouteEvidence) -> bool {
        evidence.valid(self.roster.members().len(), self.roster.generation())
    }

    /// Choose from independently demonstrated routes within the current
    /// authenticated roster. Grant issuance and proof remain separate steps.
    pub fn relay_route_step(&mut self, evidence: &RelayRouteEvidence, now: u64) -> Option<RelayRouteDecision> {
        let members = self.roster;
        if !evidence.valid(members.members().len(), members.generation()) {
            return None;
        }
        for (left, &a) in members.members().iter().enumerate() {
            for (right, &b) in members.members().iter().enumerate().skip(left + 1) {
                if !evidence.includes(left) || !evidence.includes(right)
                    || [a, b].contains(&members.coordinator())
                {
                    continue;
                }
                if let Some(decision) = self.evaluate_pair(evidence, [left, right], [a, b], now) {
                    return Some(decision);
                }
            }
        }
        None
    }

    /// Revalidate the same decision against current evidence before
    /// committing one room-scoped grant. A recommendation alone is not a
    /// permission to distribute a grant to stale members.
    pub fn allocate_room_route(
        &mut self, evidence: &RelayRouteEvidence, decision: RelayRouteDecision, now: u64,
        entropy: &mut impl super::Entropy,
    ) -> Option<u8> {
        let roster = self.roster;
        if !self.relay_route_evidence_valid(evidence)
            || decision.action != ROUTE_REQUEST_DETOUR || decision.serial != 0
            || decision.endpoints[0] >= decision.endpoints[1]
            || decision.endpoints.contains(&roster.coordinator())
        {
            return None;
        }
        let left = roster.members().binary_search(&decision.endpoints[0]).ok()?;
        let right = roster.members().binary_search(&decision.endpoints[1]).ok()?;
        if !evidence.includes(left) || !evidence.includes(right)
            || self.evaluate_pair(evidence, [left, right], decision.endpoints, now)? != decision
        {
            return None;
        }
        self.allocate_room_scope(decision.endpoints, decision.relay, entropy)
    }

    fn evaluate_pair(
        &mut self, evidence: &RelayRouteEvidence, [left, right]: [usize; 2],
        endpoints: [MemberId; 2], now: u64,
    ) -> Option<RelayRouteDecision> {
        let on_relay = evidence.relay_active(left, right);
        let on_hub = evidence.hub_fallback(left, right);
        let direct = !on_hub && self.mutually_reported(left, right, now);
        let pair = pair_index(left, right);
        let active = self.active_slot(endpoints)
            .and_then(|index| self.allocations[index].as_ref())
            .map(|allocation| (allocation.scope.relay, allocation.scope.serial));
        let previous = self.routing.as_ref().is_some_and(|state| {
            state.forwarding[left] & (1 << right) != 0
        });
        if previous != on_relay {
            let state = self.routing.get_or_insert_with(|| Box::new(RoutePolicy::default()));
            state.forwarding[left] ^= 1 << right;
            state.pairs[pair].switched(now);
        }
        if let Some((relay, serial)) = active.filter(|_| direct && on_relay) {
            let index = self.roster.members().binary_search(&relay).ok()?;
            // An expired timing sample alone does not invalidate a live grant.
            if evidence.hub_fallback(left, index) || evidence.hub_fallback(right, index) {
                return Some(RelayRouteDecision { action: ROUTE_RETURN_DIRECT, endpoints, relay, serial });
            }
        }
        let sample = direct.then(|| self.direct_cost(left, right, now)).flatten();
        let direct_loss = self.leg_high_loss(left, right, now);

        let next_route = self.free_room_slot().filter(|_| active.is_none() && !on_relay)
            .and_then(|_| self.choose_detour(evidence, left, right, now, on_hub));
        if let Some(best) = next_route.filter(|_| on_hub) {
            // Connectivity fallback is independent of the latency switch interval.
            return Some(RelayRouteDecision {
                action: ROUTE_REQUEST_DETOUR, endpoints, relay: best.relay, serial: 0,
            });
        }
        let proposed = sample.and_then(|(direct_cost, direct_stamp)| {
            if let Some((id, serial)) = active.filter(|_| on_relay) {
                let index = self.roster.members().binary_search(&id).ok()?;
                let relay_loss = self.detour_high_loss(left, right, index, now);
                let faster = self.detour_cost(left, right, index, now).and_then(|relay| {
                    direct_is_comparable(direct_cost, relay.sum).then_some(relay.stamp)
                });
                (!direct_loss).then_some(())?;
                let stamp = if relay_loss { direct_stamp } else { direct_stamp.min(faster?) };
                Some((RelayRouteDecision { action: ROUTE_RETURN_DIRECT, endpoints, relay: id, serial }, stamp))
            } else {
                let best = next_route?;
                (direct_loss || useful_detour(direct_cost, best.sum)).then_some((RelayRouteDecision {
                    action: ROUTE_REQUEST_DETOUR, endpoints, relay: best.relay, serial: 0,
                }, direct_stamp.min(best.stamp)))
            }
        });
        let (choice, stamp) = proposed.map_or((None, now), |(choice, stamp)| (Some(choice), stamp));
        let state = self.routing.get_or_insert_with(|| Box::new(RoutePolicy::default()));
        let next = choice.map(|decision| if decision.action == ROUTE_RETURN_DIRECT {
            [0; 16] // No member has the zero identity.
        } else {
            decision.relay
        });
        state.pairs[pair].sample(next, stamp, now).then_some(choice).flatten()
    }

    fn mutually_reported(&self, left: usize, right: usize, now: u64) -> bool {
        let window = u64::from(QUALIFY_REPORTS) * MIN_INTERVAL_MS;
        self.route_row_within(left, now, window).is_some_and(|(_, row)| row.legs[right].srtt_ms != 0)
            && self.route_row_within(right, now, window).is_some_and(|(_, row)| row.legs[left].srtt_ms != 0)
    }

    fn direct_cost(&self, left: usize, right: usize, now: u64) -> Option<(u32, u64)> {
        let (left_stamp, left_row) = self.sampled_route_row(left, now)?;
        let (right_stamp, right_row) = self.sampled_route_row(right, now)?;
        let a = left_row.legs[right].cost(right_row.mean_ack_delay_ms)?;
        let b = right_row.legs[left].cost(left_row.mean_ack_delay_ms)?;
        Some((a.max(b), left_stamp.min(right_stamp)))
    }

    fn leg_high_loss(&self, left: usize, right: usize, now: u64) -> bool {
        // Receiver row, indexed by the remote sender. Unknown is neutral.
        self.sampled_route_row(left, now).is_some_and(|(_, row)| row.legs[right].high_loss())
            || self.sampled_route_row(right, now).is_some_and(|(_, row)| row.legs[left].high_loss())
    }

    fn detour_high_loss(&self, left: usize, right: usize, index: usize, now: u64) -> bool {
        if self.roster.members()[index] == self.roster.coordinator() {
            return self.sampled_route_row(index, now).is_some_and(|(_, row)| {
                row.legs[left].high_loss() || row.legs[right].high_loss()
            });
        }
        self.leg_high_loss(left, index, now) || self.leg_high_loss(right, index, now)
    }

    fn detour_cost(&self, left: usize, right: usize, index: usize, now: u64) -> Option<RankedDetour> {
        let relay = self.roster.members()[index];
        let (stamp, row) = self.sampled_route_row(index, now)?;
        if self.detour_high_loss(left, right, index, now) {
            return None;
        }
        let (sum, stamp) = if relay == self.roster.coordinator() {
            // The existing room transport gives an RTT per admitted seat.
            // Its own reliable ACK turnaround is part of this carrier cost.
            (row.legs[left].cost(0)? + row.legs[right].cost(0)?, stamp)
        } else {
            let (first, first_stamp) = self.direct_cost(left, index, now)?;
            let (second, second_stamp) = self.direct_cost(right, index, now)?;
            (first + second, stamp.min(first_stamp).min(second_stamp))
        };
        Some(RankedDetour { relay, sum, spare: row.spare, stamp })
    }

    fn choose_detour(
        &self, evidence: &RelayRouteEvidence, left: usize, right: usize, now: u64, on_hub: bool,
    ) -> Option<RankedDetour> {
        use std::cmp::Reverse;
        self.roster.members().iter().enumerate().filter_map(|(relay, id)| {
            if relay == left || relay == right || !evidence.includes(relay)
                || on_hub && *id == self.roster.coordinator()
                || evidence.hub_fallback(left, relay) || evidence.hub_fallback(right, relay)
                || on_hub && (!evidence.direct(left, relay) || !evidence.direct(right, relay))
                || self.allocations.iter().chain(&self.standby).flatten()
                    .filter(|allocation| allocation.scope.relay == *id).count() >= ROUTES_PER_RELAY
            {
                return None;
            }
            let choice = self.detour_cost(left, right, relay, now)?;
            (choice.spare != 0).then_some(choice)
        }).min_by_key(|choice| (choice.sum, Reverse(choice.spare), choice.relay))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn route_evidence_rejects_an_unilateral_leg_and_a_hub_direct_conflict() {
        let mut evidence = RelayRouteEvidence { roster_generation: 5, capable: 0b111, ..Default::default() };
        evidence.proved[0] = 1 << 1;
        assert!(!evidence.valid(3, 5));
        evidence.proved[1] = 1 << 0;
        assert!(evidence.valid(3, 5));
        evidence.stranded = evidence.proved;
        assert!(!evidence.valid(3, 5));
    }

    #[test]
    fn qualifying_latency_needs_new_reports_and_honors_the_latency_cooldown() {
        assert!(!useful_detour(30, 20));
        assert!(useful_detour(90, 26));
        assert!(direct_is_comparable(34, 26));
        let relay = Some([3; 16]);
        let mut policy = Qualification::default();
        assert!(!policy.sample(relay, 0, 0));
        assert!(!policy.sample(relay, 0, 2_000));
        assert!(!policy.sample(relay, 2_000, 2_000));
        assert!(policy.sample(relay, 4_000, 4_000));
        policy.switched(4_000);
        assert!(!policy.sample(relay, 6_000, 6_000));
        assert!(!policy.sample(relay, 8_000, 8_000));
        assert!(!policy.sample(relay, 10_000, 10_000));
        assert!(policy.sample(relay, 10_000, 34_000));
    }
}
