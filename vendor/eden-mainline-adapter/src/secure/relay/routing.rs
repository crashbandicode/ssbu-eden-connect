use super::{AllocationPool, MemberId, feedback::MIN_INTERVAL_MS};
use crate::secure::roster_limits::MAX_ROOM_MEMBERS;

const FASTEST_GAIN_MS: u32 = 15;
const GAIN_PERCENT: u32 = 20;
const FORWARDING_COST_MS: u32 = 4;
const DIRECT_RETURN_MS: u32 = 5;
const QUALIFY_REPORTS: usize = 3;
const QUALIFY_WINDOW_MS: u64 = QUALIFY_REPORTS as u64 * MIN_INTERVAL_MS;
const LATENCY_SWITCH_MS: u64 = 30_000;
const RELAY_BAR_MS: u64 = crate::secure::timing::STEADY_WINDOW_MS;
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

    pub(super) fn includes(&self, member: usize) -> bool {
        self.capable & (1 << member) != 0
    }

    fn direct(&self, left: usize, right: usize) -> bool {
        self.proved[left] & (1 << right) != 0
    }

    pub(super) fn hub_fallback(&self, left: usize, right: usize) -> bool {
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

/// What a path costs: with its jitter part (twice the variance), and the
/// transit alone. `jitter_measured`: some sample of it carried a variance.
#[derive(Clone, Copy)]
struct Cost {
    total: u32,
    transit: u32,
    jitter_measured: bool,
}

impl Cost {
    fn leg(leg: super::RelayLegSample, receiver_delay_ms: u16) -> Option<Self> {
        Some(Self {
            total: leg.cost(receiver_delay_ms)?,
            transit: leg.transit(receiver_delay_ms)?,
            jitter_measured: leg.jitter_measured(),
        })
    }

    /// The two ends' views of one leg: the slower of each.
    fn slower(self, other: Self) -> Self {
        Self {
            total: self.total.max(other.total),
            transit: self.transit.max(other.transit),
            jitter_measured: self.jitter_measured || other.jitter_measured,
        }
    }

    /// The direct path and a detour in milliseconds on one basis. Jitter
    /// counts only when both were measured for it: a path whose jitter was
    /// not measured is not jitter-free, so the other is not charged for its
    /// own. The way in and the way back use the same rule.
    fn against(self, detour: &RankedDetour) -> (u32, u32) {
        if self.jitter_measured && detour.jitter_measured {
            (self.total, detour.sum)
        } else {
            (self.transit, detour.transit)
        }
    }
}

#[derive(Clone, Copy)]
enum LatencySample {
    Unknown,
    NotBetter,
    Better(MemberId),
}

#[derive(Clone, Copy, Default)]
struct Qualification {
    choice: Option<MemberId>,
    reports: [u64; QUALIFY_REPORTS],
    qualifying_reports: usize,
    last_switch: Option<u64>,
    /// Roster index plus one of the member carrying this pair's detour; zero for none.
    carrier: u8,
    /// This policy itself asked for the way back that is under way.
    returning: bool,
    /// By roster index: until when a member whose route for this pair was
    /// lost may not carry the pair again. Other members stay eligible.
    barred_until: [u64; MAX_ROOM_MEMBERS],
}

impl Qualification {
    fn pending(&self, now: u64) -> Option<MemberId> {
        self.choice.filter(|_| self.reports[..self.qualifying_reports].iter()
            .any(|stamp| (now.saturating_sub(QUALIFY_WINDOW_MS)..=now).contains(stamp)))
    }

    /// `starts_detour`: the choice begins another detour. Only that waits
    /// for the latency interval; the way back to direct never does.
    fn sample(&mut self, next: LatencySample, stamp: u64, now: u64, starts_detour: bool) -> bool {
        // Retain only observations in the existing three-interval window.
        let reports = &self.reports[..self.qualifying_reports];
        let expired = reports.partition_point(|&report| report < now.saturating_sub(QUALIFY_WINDOW_MS));
        let latest = reports.partition_point(|&report| report <= now);
        if expired != 0 {
            self.reports.copy_within(expired..latest, 0);
        }
        self.qualifying_reports = latest - expired;

        let next = match next {
            LatencySample::Unknown => return false,
            LatencySample::NotBetter => {
                self.choice = None;
                self.qualifying_reports = 0;
                return false;
            }
            LatencySample::Better(next) => next,
        };
        if now.checked_sub(stamp).is_none_or(|age| age > QUALIFY_WINDOW_MS) {
            return false;
        }
        if self.choice != Some(next) {
            self.choice = Some(next);
            self.qualifying_reports = 0;
        }
        if self.qualifying_reports == 0 || stamp >= self.reports[self.qualifying_reports - 1].saturating_add(MIN_INTERVAL_MS) {
            // The stamp is the oldest of several rows. Changes to two rows
            // inside the same report slot count as one observation.
            if self.qualifying_reports == QUALIFY_REPORTS {
                self.reports.rotate_left(1);
                self.qualifying_reports -= 1;
            }
            self.reports[self.qualifying_reports] = stamp;
            self.qualifying_reports += 1;
        }
        self.qualifying_reports == QUALIFY_REPORTS
            && (!starts_detour
                || self.last_switch.is_none_or(|last| now.saturating_sub(last) >= LATENCY_SWITCH_MS))
    }

    fn switched(&mut self, now: u64) {
        self.choice = None;
        self.qualifying_reports = 0;
        self.last_switch = Some(now);
    }

    /// The pair's stream began to travel through `carrier` (a roster index).
    fn started(&mut self, carrier: Option<usize>, now: u64) {
        self.carrier = carrier.map_or(0, |index| index as u8 + 1);
        self.returning = false;
        self.switched(now);
    }

    /// The pair's stream left its detour. When this policy did not ask for
    /// that, the route was lost: its member is barred for this pair. A lost
    /// route does not restart the latency interval, so the pair may take
    /// another member meanwhile.
    fn ended(&mut self, now: u64) {
        let carrier = std::mem::take(&mut self.carrier);
        if std::mem::take(&mut self.returning) {
            self.switched(now);
            return;
        }
        if let Some(until) = self.barred_until.get_mut(usize::from(carrier).wrapping_sub(1)) {
            *until = now.saturating_add(RELAY_BAR_MS);
        }
        self.choice = None;
        self.qualifying_reports = 0;
    }

    fn barred(&self, relay: usize, now: u64) -> bool {
        self.barred_until.get(relay).is_some_and(|&until| now < until)
    }
}

const PAIRS: usize = MAX_ROOM_MEMBERS * (MAX_ROOM_MEMBERS - 1) / 2;
const ROUTES_PER_RELAY: usize = super::ROUTE_PLACES;
/// A 0.3.1 helper's places (its forwarder holds two room routes).
const OLDER_ROUTES_PER_RELAY: usize = 2;

/// Ruling 1366 (A): among willing helpers (spare != 0, as before) one whose reported headroom holds one
/// pair's peak is preferred. The hard limit is `open_grants_fit` and the helper's own check at install.
/// Without the caller's pair peak there is no preference.
fn spare_fits(spare: u16, pair_peak: usize) -> bool {
    pair_peak == 0 || usize::from(spare) * super::SPARE_UNIT >= pair_peak
}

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
    /// Both legs without their jitter part, and whether both measured it.
    transit: u32,
    jitter_measured: bool,
    spare: u16,
    stamp: u64,
}

impl RankedDetour {
    fn useful_for(&self, direct: Cost, direct_loss: bool) -> bool {
        let (direct_ms, detour_ms) = direct.against(self);
        direct_loss || useful_detour(direct_ms, detour_ms)
    }

    fn within_hysteresis_of(&self, best: &Self) -> bool {
        let cost = Cost { total: self.sum, transit: self.transit, jitter_measured: self.jitter_measured };
        let (retained, alternative) = cost.against(best);
        retained <= alternative.saturating_add(DIRECT_RETURN_MS)
    }
}

impl AllocationPool {
    /// The creator supplies these IDs from its committed, still-live carried
    /// admissions after checking the pool's sealed roster generation.
    pub(in crate::secure) fn set_carried_creator_members(
        &mut self, room: [u8; 16], term: u64, members: &[MemberId],
    ) -> bool {
        self.carried_creator_members = 0;
        if (room, term) != (self.room, self.term) {
            return false;
        }
        let mut mask = 0;
        for member in members {
            let Ok(index) = self.roster.members().binary_search(member) else { return false; };
            let bit = 1 << index;
            if *member == self.roster.coordinator() || mask & bit != 0 {
                return false;
            }
            mask |= bit;
        }
        self.carried_creator_members = mask;
        true
    }

    pub(in crate::secure) fn matches_admission_room(&self, room: [u8; 16], term: u64, generation: u64) -> bool {
        (self.room, self.term, self.roster.generation()) == (room, term, generation)
    }

    pub fn relay_route_evidence_valid(&self, evidence: &RelayRouteEvidence) -> bool {
        evidence.valid(self.roster.members().len(), self.roster.generation())
    }

    /// Choose from independently demonstrated routes within the current
    /// authenticated roster. Grant issuance and proof remain separate steps.
    pub fn relay_route_step(&mut self, evidence: &RelayRouteEvidence, now: u64) -> Option<RelayRouteDecision> {
        for slot in &mut self.allocations {
            if slot.as_ref().and_then(|a| a.drain.as_ref()).is_some_and(|drain| {
                !drain.live(now, self.consent.revision)
            }) {
                *slot = None;
            }
            if let Some(allocation) = slot { allocation.return_ready_at = None; }
        }
        let members = self.roster;
        if !evidence.valid(members.members().len(), members.generation()) {
            return None;
        }
        for (left, &a) in members.members().iter().enumerate() {
            for (right, &b) in members.members().iter().enumerate().skip(left + 1) {
                if !evidence.includes(left) || !evidence.includes(right)
                    || !self.pair_endpoints_eligible([left, right])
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
        {
            return None;
        }
        let left = roster.members().binary_search(&decision.endpoints[0]).ok()?;
        let right = roster.members().binary_search(&decision.endpoints[1]).ok()?;
        if !evidence.includes(left) || !evidence.includes(right) || !self.pair_endpoints_eligible([left, right])
            || self.evaluate_pair(evidence, [left, right], decision.endpoints, now)? != decision
        {
            return None;
        }
        let blocked = evidence.hub_fallback(left, right)
            && self.room_grant_members_support_admission([decision.endpoints[0], decision.endpoints[1], decision.relay]);
        let slot = self.allocate_room_scope(decision.endpoints, decision.relay, blocked, entropy)?;
        if let Some(allocation) = self.allocations[usize::from(slot)].as_mut() {
            allocation.issued_at = now.max(1);
        }
        Some(slot)
    }

    /// Route places a helper takes. A 0.3.2 helper fills its report's spare with measured headroom, at most
    /// 374,850 / 32 = 11,714 units. A 0.3.1 helper sends its fixed willing value (the 16,384 cap): it keeps
    /// its old meaning and its old two places, so a mixed room deals an older helper no more than before.
    fn relay_places(&self, relay: usize, now: u64) -> usize {
        let measured_max = super::STREAM_FORWARD_LIMIT as usize / super::SPARE_UNIT;
        match self.sampled_route_row(relay, now) {
            Some((_, row)) if usize::from(row.spare) > measured_max => OLDER_ROUTES_PER_RELAY,
            _ => ROUTES_PER_RELAY,
        }
    }

    /// Ruling 1366: the helper's last reported headroom must hold one more pair beside the grants this
    /// creator dealt it since that report arrived (they are not in it yet; counted from its arrival, not its
    /// report slot, and from the same millisecond). Without the caller's pair figure there is no such count. With it, this filters every choice, so an older member reporting a small spare value
    /// is not chosen; one reporting the fixed 16,384 still is.
    fn open_grants_fit(&self, relay: usize, now: u64) -> bool {
        if self.pair_peak == 0 {
            return true;
        }
        let Some((_, row)) = self.sampled_route_row(relay, now) else { return false };
        if usize::from(row.spare) > super::STREAM_FORWARD_LIMIT as usize / super::SPARE_UNIT {
            return true; // an older helper's fixed value: its two places limit it (relay_places)
        }
        let stamp = self.route_row_arrival(relay, now).unwrap_or(0);
        let id = self.roster.members()[relay];
        let open = self.allocations.iter().flatten().filter(|allocation| {
            allocation.scope.relay == id && allocation.drain.is_none() && allocation.issued_at >= stamp
        }).count();
        usize::from(row.spare) * super::SPARE_UNIT >= (open + 1) * self.pair_peak
    }

    pub(super) fn pair_endpoints_eligible(&self, [left, right]: [usize; 2]) -> bool {
        let members = self.roster.members();
        let chair = self.roster.coordinator();
        if members[left] == chair {
            self.creator_pair_capable(right)
        } else if members[right] == chair {
            self.creator_pair_capable(left)
        } else {
            true
        }
    }

    pub(super) fn evaluate_pair(
        &mut self, evidence: &RelayRouteEvidence, [left, right]: [usize; 2],
        endpoints: [MemberId; 2], now: u64,
    ) -> Option<RelayRouteDecision> {
        let on_relay = evidence.relay_active(left, right);
        let on_hub = evidence.hub_fallback(left, right);
        let direct = !on_hub && self.mutually_reported(left, right, now);
        let pair = pair_index(left, right);
        let active_slot = self.active_slot(endpoints);
        let active = active_slot.and_then(|index| self.allocations[index].as_ref())
            .filter(|allocation| allocation.drain.is_none())
            .map(|allocation| (allocation.scope.relay, allocation.scope.serial));
        let previous = self.routing.as_ref().is_some_and(|state| {
            state.forwarding[left] & (1 << right) != 0
        });
        if previous != on_relay {
            let carrier = active.and_then(|(relay, _)| self.roster.members().binary_search(&relay).ok());
            let state = self.routing.get_or_insert_with(|| Box::new(RoutePolicy::default()));
            state.forwarding[left] ^= 1 << right;
            if on_relay {
                state.pairs[pair].started(carrier, now);
            } else {
                state.pairs[pair].ended(now);
            }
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

        let creator = self.roster.coordinator();
        let creator_guest = if endpoints[0] == creator {
            Some(right)
        } else {
            (endpoints[1] == creator).then_some(left)
        };
        let can_allocate = self.free_room_slot().is_some() && active_slot.is_none() && !on_relay;
        let next_route = (can_allocate && creator_guest.is_none_or(|guest| {
            direct || on_hub && self.carried_creator_members & (1 << guest) != 0
        })).then(|| self.choose_detour(evidence, left, right, now, on_hub)).flatten();
        if let Some(best) = next_route.filter(|_| on_hub) {
            // Connectivity fallback is independent of the latency switch interval.
            return Some(RelayRouteDecision {
                action: ROUTE_REQUEST_DETOUR, endpoints, relay: best.relay, serial: 0,
            });
        }
        // Essential before optional (Ruling 1365): a pair without a direct leg that finds no place
        // returns one latency detour (its pair has a direct leg) to direct through the loss-free drain,
        // so the place it frees can carry the blocked pair at a later step.
        if on_hub && next_route.is_none() && active_slot.is_none() && !on_relay
            && creator_guest.is_none_or(|guest| self.carried_creator_members & (1 << guest) != 0)
        {
            if let Some(decision) = self.displace_detour(evidence, [left, right], now) {
                return Some(decision);
            }
        }
        let pending = self.routing.as_ref()
            .filter(|_| !on_relay && !on_hub)
            .and_then(|state| state.pairs[pair].pending(now));
        let mut pending_unavailable = false;
        let retained = pending.and_then(|id| {
            if let Some(best) = next_route.filter(|best| best.relay == id) {
                return Some(best);
            }
            let index = self.roster.members().binary_search(&id).ok()?;
            let eligible = can_allocate && self.detour_eligible(evidence, [left, right], index, now, false);
            if !eligible || self.detour_high_loss(left, right, index, now) {
                pending_unavailable = true;
                return None;
            }
            let route = self.detour_cost(left, right, index, now)?;
            pending_unavailable = route.spare == 0;
            (!pending_unavailable).then_some(route)
        });
        let mut unknown = sample.is_none() && !on_hub && !pending_unavailable;
        let mut healthy_return = false;
        let proposed = sample.and_then(|(direct_cost, direct_stamp)| {
            if let Some((id, serial)) = active.filter(|_| on_relay) {
                let index = self.roster.members().binary_search(&id).ok()?;
                let relay_loss = self.detour_loss_stamp(left, right, index, now);
                (!direct_loss).then_some(())?;
                let relay_cost = self.detour_cost(left, right, index, now);
                // Each reason is qualified by the rows that give it. A loss
                // counts again only when a row reporting it has advanced, so
                // one loss report beside fresh direct reports is one sample.
                let stamp = match relay_loss {
                    Some(loss_stamp) => direct_stamp.min(loss_stamp),
                    None => {
                        unknown = relay_cost.is_none();
                        let relay_cost = relay_cost?;
                        let (direct_ms, detour_ms) = direct_cost.against(&relay_cost);
                        let stamp = direct_stamp.min(
                            direct_is_comparable(direct_ms, detour_ms).then_some(relay_cost.stamp)?,
                        );
                        healthy_return = true;
                        stamp
                    }
                };
                Some((RelayRouteDecision { action: ROUTE_RETURN_DIRECT, endpoints, relay: id, serial }, stamp))
            } else {
                let best = next_route.filter(|route| route.useful_for(direct_cost, direct_loss));
                // Revalidate the pending carrier with its own measurements.
                // Small changes in ranking do not invalidate its observations.
                let retained = retained.filter(|route| route.useful_for(direct_cost, direct_loss)
                    && best.is_none_or(|best| route.within_hysteresis_of(&best)));
                let Some(route) = retained.or(best) else {
                    // Missing measurements are neutral. A definite loss of
                    // eligibility or gain clears the pending qualification.
                    unknown = next_route.is_none() && !pending_unavailable;
                    return None;
                };
                Some((RelayRouteDecision {
                    action: ROUTE_REQUEST_DETOUR, endpoints, relay: route.relay, serial: 0,
                }, direct_stamp.min(route.stamp)))
            }
        });
        let (choice, stamp) = proposed.map_or((None, now), |(choice, stamp)| (Some(choice), stamp));
        let state = self.routing.get_or_insert_with(|| Box::new(RoutePolicy::default()));
        let next = match choice {
            Some(decision) if decision.action == ROUTE_RETURN_DIRECT => LatencySample::Better([0; 16]),
            Some(decision) => LatencySample::Better(decision.relay),
            None if unknown => LatencySample::Unknown,
            None => LatencySample::NotBetter,
        };
        let starts_detour = choice.is_some_and(|decision| decision.action == ROUTE_REQUEST_DETOUR);
        let pair_state = &mut state.pairs[pair];
        let decided = pair_state.sample(next, stamp, now, starts_detour).then_some(choice).flatten();
        if decided.is_some_and(|decision| decision.action == ROUTE_RETURN_DIRECT) {
            // The end of this detour is then no route loss.
            pair_state.returning = true;
            if healthy_return {
                if let Some(allocation) = active_slot.and_then(|slot| self.allocations[slot].as_mut()) {
                    allocation.return_ready_at = Some(now);
                }
            }
        }
        decided
    }

    /// The coordinator returned this pair's detour (loss-free drain): its end is then no route loss.
    pub(super) fn mark_returning(&mut self, endpoints: [MemberId; 2]) {
        let members = self.roster.members();
        let (Ok(left), Ok(right)) = (members.binary_search(&endpoints[0]), members.binary_search(&endpoints[1]))
            else { return };
        if left >= right {
            return;
        }
        let state = self.routing.get_or_insert_with(|| Box::new(RoutePolicy::default()));
        state.pairs[pair_index(left, right)].returning = true;
    }

    /// A member released its own room route: at that end the route failed
    /// (it never proved, or its stream stalled). Its member is barred for
    /// the pair here as well, because a grant that never proved may never
    /// have been reported as forwarding, and would otherwise be issued
    /// again as soon as it was released.
    pub(super) fn bar_released_route(&mut self, scope: super::Scope, now: u64) {
        if !scope.room_routing() {
            return;
        }
        let members = self.roster.members();
        let (Ok(left), Ok(right), Ok(relay)) = (
            members.binary_search(&scope.endpoints[0]), members.binary_search(&scope.endpoints[1]),
            members.binary_search(&scope.relay),
        ) else { return; };
        if left >= right {
            return;
        }
        let state = self.routing.get_or_insert_with(|| Box::new(RoutePolicy::default()));
        state.pairs[pair_index(left, right)].barred_until[relay] = now.saturating_add(RELAY_BAR_MS);
    }

    pub(super) fn mutually_reported(&self, left: usize, right: usize, now: u64) -> bool {
        self.endpoint_row(left, now, QUALIFY_WINDOW_MS).is_some_and(|(_, row)| row.legs[right].srtt_ms != 0)
            && self.endpoint_row(right, now, QUALIFY_WINDOW_MS).is_some_and(|(_, row)| row.legs[left].srtt_ms != 0)
    }

    fn endpoint_row(&self, index: usize, now: u64, window: u64) -> Option<(u64, super::feedback::RouteReportV2)> {
        if self.roster.members()[index] == self.roster.coordinator() {
            self.creator_pair_row(now, window)
        } else {
            self.route_row_within(index, now, window)
        }
    }

    fn direct_cost(&self, left: usize, right: usize, now: u64) -> Option<(Cost, u64)> {
        let (left_stamp, left_row) = self.endpoint_row(left, now, super::feedback::ROUTE_ROW_LIFETIME_MS)?;
        let (right_stamp, right_row) = self.endpoint_row(right, now, super::feedback::ROUTE_ROW_LIFETIME_MS)?;
        let a = Cost::leg(left_row.legs[right], right_row.mean_ack_delay_ms)?;
        let b = Cost::leg(right_row.legs[left], left_row.mean_ack_delay_ms)?;
        Some((a.slower(b), left_stamp.min(right_stamp)))
    }

    fn leg_high_loss(&self, left: usize, right: usize, now: u64) -> bool {
        self.leg_loss_stamp(left, right, now).is_some()
    }

    /// The stamp of the newest valid row that reports high loss on this leg.
    fn leg_loss_stamp(&self, left: usize, right: usize, now: u64) -> Option<u64> {
        // Receiver row, indexed by the remote sender. Unknown is neutral.
        let reported = |receiver: usize, sender: usize| {
            self.endpoint_row(receiver, now, super::feedback::ROUTE_ROW_LIFETIME_MS)
                .and_then(|(stamp, row)| row.legs[sender].high_loss().then_some(stamp))
        };
        reported(left, right).max(reported(right, left))
    }

    fn detour_high_loss(&self, left: usize, right: usize, index: usize, now: u64) -> bool {
        self.detour_loss_stamp(left, right, index, now).is_some()
    }

    /// The stamp of the newest valid row that reports high loss on a leg of
    /// the detour through `index`.
    fn detour_loss_stamp(&self, left: usize, right: usize, index: usize, now: u64) -> Option<u64> {
        let chair = self.roster.members()[index] == self.roster.coordinator();
        let loss = |peer| {
            if chair && self.direct_cost(peer, index, now).is_none() {
                // Reliable transport loss includes late ACKs. A leg with
                // only a room-transport cost has no datagram loss sample.
                return None;
            }
            self.leg_loss_stamp(peer, index, now)
        };
        loss(left).max(loss(right))
    }

    fn detour_cost(&self, left: usize, right: usize, index: usize, now: u64) -> Option<RankedDetour> {
        let relay = self.roster.members()[index];
        let (stamp, row) = self.sampled_route_row(index, now)?;
        if self.detour_high_loss(left, right, index, now) {
            return None;
        }
        let (first, second, stamp) = if relay == self.roster.coordinator() {
            // Prefer the same delay-normalised datagram cost used for
            // member carriers. Only a leg without a pair sample uses its
            // reliable room-transport RTT and variance.
            let cost = |peer: usize| {
                self.direct_cost(peer, index, now)
                    .or_else(|| Cost::leg(row.legs[peer], 0).map(|cost| (cost, stamp)))
            };
            let (first, first_stamp) = cost(left)?;
            let (second, second_stamp) = cost(right)?;
            (first, second, first_stamp.min(second_stamp))
        } else {
            let (first, first_stamp) = self.direct_cost(left, index, now)?;
            let (second, second_stamp) = self.direct_cost(right, index, now)?;
            (first, second, stamp.min(first_stamp).min(second_stamp))
        };
        Some(RankedDetour {
            relay, sum: first.total + second.total, transit: first.transit + second.transit,
            jitter_measured: first.jitter_measured && second.jitter_measured,
            spare: row.spare, stamp,
        })
    }

    fn detour_eligible(
        &self, evidence: &RelayRouteEvidence, pair: [usize; 2],
        relay: usize, now: u64, on_hub: bool,
    ) -> bool {
        self.detour_eligible_without(evidence, pair, relay, now, on_hub, None)
    }

    /// The latency detour in `freed` returns to direct for a pair without a direct leg when that is the
    /// only way to a place: through the loss-free drain, at once, independent of the latency thresholds.
    /// Its place is taken at a later step, after the drain.
    fn displace_detour(
        &mut self, evidence: &RelayRouteEvidence, [left, right]: [usize; 2], now: u64,
    ) -> Option<RelayRouteDecision> {
        let members = self.roster.members();
        let (slot, decision, _) = self.allocations.iter().enumerate().filter_map(|(slot, item)| {
            let item = item.as_ref().filter(|item| item.drain.is_none() && item.scope.room_routing())?;
            let ends = [members.binary_search(&item.scope.endpoints[0]).ok()?,
                members.binary_search(&item.scope.endpoints[1]).ok()?];
            let relay = members.binary_search(&item.scope.relay).ok()?;
            // Only an optional route: its own pair has a direct leg to return to.
            if evidence.hub_fallback(ends[0], ends[1]) || !evidence.direct(ends[0], ends[1])
                || !self.detour_eligible_without(evidence, [left, right], relay, now, true, Some(slot))
                // Only when the blocked pair then fits by bytes too (rig co3): a freed place alone does not
                // make room, and the detour would be ended for nothing.
                || !self.open_grants_fit(relay, now)
            {
                return None;
            }
            let route = self.detour_cost(left, right, relay, now).filter(|route| route.spare != 0)?;
            let decision = RelayRouteDecision {
                action: ROUTE_RETURN_DIRECT, endpoints: item.scope.endpoints, relay: item.scope.relay,
                serial: item.scope.serial,
            };
            Some((slot, decision, route.sum))
        }).min_by_key(|&(slot, _, sum)| (sum, slot))?;
        // Its copies drain before the pair goes direct. The return is marked (no route loss) only when the
        // caller acts on it (return_room_route -> mark_returning), not by this decision alone.
        if let Some(allocation) = self.allocations[slot].as_mut() {
            allocation.return_ready_at = Some(now);
        }
        Some(decision)
    }

    fn detour_eligible_without(
        &self, evidence: &RelayRouteEvidence, [left, right]: [usize; 2],
        relay: usize, now: u64, on_hub: bool, freed: Option<usize>,
    ) -> bool {
        let id = self.roster.members()[relay];
        let pair = pair_index(left, right);
        // A seat that reaches the creator through a helper or volunteer
        // never gets the creator as its intermediary: its copies would
        // cross that carrier's tunnel unasked (Ruling 1344 point 1).
        let carried = self.carried_creator_members & (1 << left | 1 << right) != 0;
        relay != left && relay != right && evidence.includes(relay)
            && !(carried && id == self.roster.coordinator())
            && !self.routing.as_ref().is_some_and(|state| state.pairs[pair].barred(relay, now))
            && !evidence.hub_fallback(left, relay) && !evidence.hub_fallback(right, relay)
            && (!on_hub || (id != self.roster.coordinator()
                && evidence.direct(left, relay) && evidence.direct(right, relay)))
            && self.allocations.iter().enumerate().filter(|&(slot, _)| Some(slot) != freed)
                .map(|(_, item)| item).chain(&self.standby).flatten()
                .filter(|allocation| allocation.scope.relay == id).count() < self.relay_places(relay, now)
    }

    fn choose_detour(
        &self, evidence: &RelayRouteEvidence, left: usize, right: usize, now: u64, on_hub: bool,
    ) -> Option<RankedDetour> {
        use std::cmp::Reverse;
        (0..self.roster.members().len()).filter_map(|relay| {
            if !self.detour_eligible(evidence, [left, right], relay, now, on_hub) {
                return None;
            }
            let choice = self.detour_cost(left, right, relay, now)?;
            (choice.spare != 0 && self.open_grants_fit(relay, now)).then_some(choice)
        }).min_by_key(|choice| (!spare_fits(choice.spare, self.pair_peak), choice.sum, Reverse(choice.spare), choice.relay))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Ruling 1366 (A): an older member still reports 0 (not willing) or a fixed 16,384; the second
    /// passes as before, so it never blocks a route or join that works today. A measured figure below
    /// one pair's peak (2,733 units of 32 B) is not chosen.
    #[test]
    fn an_older_members_spare_keeps_its_meaning() {
        assert!(spare_fits(16_384, 87_456) && !spare_fits(0, 87_456));
        assert!(!spare_fits(2_732, 87_456) && spare_fits(2_733, 87_456));
        assert!(spare_fits(1, 0), "without the caller's figure there is no preference");
    }

    #[test]
    fn only_a_committed_carried_creator_pair_can_route_without_a_direct_leg() {
        use super::super::{RelayLegSample, ROUTE_REPORT_V2_BYTES};
        use crate::secure::{
            control::Grant,
            member_control::{ActiveMembers, MemberControl, MemberSide, Roster},
            seats::SeatId,
        };
        use std::sync::{Arc, Mutex};

        let room = [17; 16];
        let [creator, guest, carrier] = [[1; 16], [2; 16], [3; 16]];
        let mut members = [[0; 16]; MAX_ROOM_MEMBERS];
        members[..3].copy_from_slice(&[creator, guest, carrier]);
        let term = 2;
        let generation = 8;
        let roster = Roster::new(generation, creator, members).unwrap();
        let mut pool = AllocationPool::new(roster, room, term, 4).unwrap();
        let mut active = ActiveMembers::default();
        active.seed_coordinator(creator);
        for member in [guest, carrier] {
            active.add(SeatId::from_raw(u64::from(member[0])).unwrap(), member, generation);
        }
        let active = Arc::new(Mutex::new(active));
        let now = 2_000;
        let mut creator_legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
        creator_legs[2].srtt_ms = 14;
        assert!(pool.observe_creator_pair_report(creator_legs, 0, now, now));
        for (member, remote_indices) in [(guest, &[2][..]), (carrier, &[0, 1][..])] {
            let grant = Grant {
                room, member, coordinator_generation: term, roster_generation: generation - 1,
                capacity: 4, transfer_policy: Default::default(),
            };
            let exporter = [member[0]; 32];
            let mut hub = MemberControl::new(grant, &exporter, MemberSide::Coordinator)
                .with_room_routing(true).with_creator_links(true);
            let mut peer = MemberControl::new(grant, &exporter, MemberSide::Member)
                .with_room_routing(true).with_creator_links(true);
            hub.bind(SeatId::from_raw(u64::from(member[0])).unwrap(), &active);
            let mut roster_frame = [0; 256];
            let len = hub.seal_roster(roster, &mut roster_frame).unwrap();
            assert_eq!(peer.open_roster(&roster_frame[..len]), Some(roster));

            let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
            for &remote in remote_indices {
                legs[remote].srtt_ms = 14;
            }
            let mut report = [0; ROUTE_REPORT_V2_BYTES];
            assert_eq!(peer.seal_route_report_v2(pool.consent(), legs, 2_048, 0, now, now, &mut report),
                Some(report.len()));
            assert!(pool.accept_route_report_v2(&mut hub, &report, now));
        }

        let mut evidence = RelayRouteEvidence {
            roster_generation: generation, capable: 0b111, ..Default::default()
        };
        evidence.proved[..3].copy_from_slice(&[0b100, 0b100, 0b011]);
        evidence.stranded[..3].copy_from_slice(&[0b010, 0b001, 0]);
        assert!(evidence.valid(3, generation));
        assert!(!pool.mutually_reported(0, 1, now));
        assert_eq!(pool.relay_route_step(&evidence, now), None, "ordinary creator pairs stay on the hub");

        assert!(pool.set_carried_creator_members(room, term, &[guest]));
        let expected = RelayRouteDecision {
            action: ROUTE_REQUEST_DETOUR, endpoints: [creator, guest], relay: carrier, serial: 0,
        };
        assert_eq!(pool.relay_route_step(&evidence, now), Some(expected));
        let mut entropy = |output: &mut [u8]| {
            output.fill(5);
            Ok(())
        };
        let slot = pool.allocate_room_route(&evidence, expected, now, &mut entropy).unwrap();
        assert!(pool.release(pool.allocation_serial(slot).unwrap()));

        // Old roster evidence and marks that name the wrong occupant cannot
        // promote a blocked creator pair. The next valid replacement owns no mark.
        let old = RelayRouteEvidence { roster_generation: generation - 1, ..evidence };
        assert_eq!(pool.relay_route_step(&old, now), None);
        assert!(!pool.set_carried_creator_members(room, term, &[guest, [4; 16]]));
        assert_eq!(pool.relay_route_step(&evidence, now), None);
        assert!(pool.set_carried_creator_members(room, term, &[guest]));
        assert!(!pool.set_carried_creator_members(room, term - 1, &[guest]));
        assert_eq!(pool.relay_route_step(&evidence, now), None);
    }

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
        let relay = LatencySample::Better([3; 16]);
        let mut policy = Qualification::default();
        assert!(!policy.sample(relay, 0, 0, true));
        assert!(!policy.sample(relay, 0, 2_000, true));
        assert!(!policy.sample(relay, 2_000, 2_000, true));
        assert!(policy.sample(relay, 4_000, 4_000, true));
        policy.switched(4_000);
        assert!(!policy.sample(relay, 6_000, 6_000, true));
        assert!(!policy.sample(relay, 8_000, 8_000, true));
        assert!(!policy.sample(relay, 10_000, 10_000, true));
        assert!(!policy.sample(relay, 10_000, 34_000, true));
        assert!(!policy.sample(relay, 30_000, 34_000, true));
        assert!(!policy.sample(relay, 32_000, 34_000, true));
        assert!(policy.sample(relay, 34_000, 34_000, true));
    }

    #[test]
    fn the_way_back_needs_three_reports_and_never_waits_for_the_latency_interval() {
        let direct = LatencySample::Better([0; 16]);
        let mut policy = Qualification::default();
        policy.switched(10_000);
        assert!(!policy.sample(direct, 12_000, 12_000, false));
        assert!(!policy.sample(direct, 14_000, 14_000, false));
        assert!(policy.sample(direct, 16_000, 16_000, false));
        assert!(!policy.sample(direct, 16_000, 16_000, true), "another detour still waits");
    }

    #[test]
    fn a_lost_route_bars_its_member_for_the_pair_and_a_requested_way_back_does_not() {
        let mut policy = Qualification::default();
        policy.started(Some(3), 1_000);
        policy.ended(5_000);
        assert!(policy.barred(3, 5_000) && policy.barred(3, 5_000 + RELAY_BAR_MS - 1));
        assert!(!policy.barred(3, 5_000 + RELAY_BAR_MS));
        assert!((0..MAX_ROOM_MEMBERS).all(|member| member == 3 || !policy.barred(member, 5_000)));
        assert_eq!(policy.last_switch, Some(1_000), "a lost route does not restart the latency interval");

        policy.started(Some(2), 6_000);
        policy.returning = true;
        policy.ended(9_000);
        assert!(!policy.barred(2, 9_000));
        assert_eq!(policy.last_switch, Some(9_000));
        // Without a known carrier nothing is barred.
        policy.started(None, 10_000);
        policy.ended(11_000);
        assert!((0..MAX_ROOM_MEMBERS).all(|member| member == 3 || !policy.barred(member, 11_000)));
    }

    #[test]
    fn unknown_is_neutral_but_expired_or_measured_worse_reports_do_not_count() {
        let relay = LatencySample::Better([3; 16]);
        let mut policy = Qualification::default();
        assert!(!policy.sample(relay, 2_000, 2_000, true));
        assert!(!policy.sample(relay, 4_000, 4_000, true));
        assert!(!policy.sample(LatencySample::Unknown, 6_000, 6_000, true));
        assert!(policy.sample(relay, 8_000, 8_000, true));
        assert!(!policy.sample(LatencySample::Unknown, 9_000, 9_000, true));
        assert!(policy.sample(relay, 10_000, 10_000, true));

        assert!(!policy.sample(LatencySample::NotBetter, 12_000, 12_000, true));
        assert!(!policy.sample(relay, 14_000, 14_000, true));
        assert!(!policy.sample(relay, 16_000, 16_000, true));
        assert!(policy.sample(relay, 18_000, 18_000, true));
        assert!(!policy.sample(relay, 16_000, 16_000, true), "a future report cannot qualify");
    }

    #[test]
    fn staggered_rows_inside_one_report_slot_count_as_one_report() {
        let relay = LatencySample::Better([3; 16]);
        let mut policy = Qualification::default();
        // Three members' rows 700 ms apart: the oldest stamp moves three times in 2 s.
        assert!(!policy.sample(relay, 0, 1_400, true));
        assert!(!policy.sample(relay, 700, 2_000, true));
        assert!(!policy.sample(relay, 1_400, 2_700, true));
        assert!(!policy.sample(relay, 2_000, 3_400, true));
        assert!(policy.sample(relay, 4_000, 5_400, true));
    }
}
