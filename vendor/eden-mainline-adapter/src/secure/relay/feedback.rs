//! Bounded ranking hints and exact-grant teardown on admitted room controls.

use std::cmp::Reverse;

use super::{
    AllocationPool, Consent, EndpointPath, FORWARD_LIMIT, Installed, MemberControl, MemberId, RelayForwarder, RouteOption,
    Scope,
};
use super::route_sample::UNKNOWN_LOSS;
use crate::secure::member_control::{CONTROL_OVERHEAD, MemberSide};
use crate::secure::roster_limits::MAX_ROOM_MEMBERS;

pub const ROUTE_REPORT_KIND: u8 = 15;
pub const RELAY_RELEASE_KIND: u8 = 16;
pub const RELAY_RETURN_KIND: u8 = 21;
pub(in crate::secure) const ROUTE_REPORT_BODY: usize = 26 + 2 * MAX_ROOM_MEMBERS;
pub(in crate::secure) const RELAY_RELEASE_BODY: usize = 40;
pub const ROUTE_REPORT_BYTES: usize = ROUTE_REPORT_BODY + CONTROL_OVERHEAD;
pub const RELAY_RELEASE_BYTES: usize = RELAY_RELEASE_BODY + CONTROL_OVERHEAD;
pub(in crate::secure) const MIN_INTERVAL_MS: u64 = 2_000;
const RELEASE_BURST: usize = 6;
// Each path's RTT sum represents a round trip over two legs. A one-frame
// one-way allowance is 33 ms on the round-trip totals.
const EXTRA_RELAY_RTT_MS: u32 = 33;
pub(super) const ROUTE_ROW_LIFETIME_MS: u64 = 2 * MIN_INTERVAL_MS;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
#[repr(C)]
pub struct RelayHubRtt {
    /// Existing ENet RTT samples to the two endpoints. Zero is unknown.
    pub hub_rtt_ms: [u16; 2],
    /// Lowest authenticated sum excluded by the RTT bound, or zero.
    pub rejected_sum_ms: u32,
    /// Authenticated sum of the allocated relay, or zero if absent.
    pub selected_sum_ms: u32,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(in crate::secure) struct RouteReport {
    pub term: u64,
    pub roster: u64,
    pub revision: u64,
    pub spare: u16,
    pub rtt: [u16; MAX_ROOM_MEMBERS],
}

impl RouteReport {
    pub fn encode(self) -> [u8; ROUTE_REPORT_BODY] {
        let mut out = [0; ROUTE_REPORT_BODY];
        out[..8].copy_from_slice(&self.term.to_be_bytes());
        out[8..16].copy_from_slice(&self.roster.to_be_bytes());
        out[16..24].copy_from_slice(&self.revision.to_be_bytes());
        out[24..26].copy_from_slice(&self.spare.to_be_bytes());
        let (slots, _) = out[26..].as_chunks_mut::<2>();
        for (slot, rtt) in slots.iter_mut().zip(self.rtt) {
            *slot = rtt.to_be_bytes();
        }
        out
    }

    pub fn decode(body: [u8; ROUTE_REPORT_BODY]) -> Self {
        let mut rtt = [0; MAX_ROOM_MEMBERS];
        let (slots, _) = body[26..].as_chunks::<2>();
        for (rtt, &slot) in rtt.iter_mut().zip(slots) {
            *rtt = u16::from_be_bytes(slot);
        }
        Self {
            term: word(&body[..8]),
            roster: word(&body[8..16]),
            revision: word(&body[16..24]),
            spare: u16::from_be_bytes(body[24..26].try_into().expect("capacity width")),
            rtt,
        }
    }

    pub fn valid_legs(self, own: usize, members: usize) -> bool {
        self.rtt[own] == 0 && self.rtt[members..].iter().all(|&rtt| rtt == 0)
            && self.spare <= FORWARD_LIMIT
    }

    pub fn changed(self, previous: Self) -> bool {
        (self.term, self.roster, self.revision) != (previous.term, previous.roster, previous.revision)
            || (self.spare == 0) != (previous.spare == 0)
            || self.spare.abs_diff(previous.spare) >= 1_024
            || self.rtt.iter().zip(previous.rtt).any(|(&new, old)| {
                (new == 0) != (old == 0) || new.abs_diff(old) >= 5
            })
    }
}

/// The extended admitted route report carries one delay-corrected gameplay
/// sample per authenticated roster slot. A zero RTT is an absent sample.
pub(in crate::secure) const ROUTE_REPORT_V2_BODY: usize = 28 + 6 * MAX_ROOM_MEMBERS;
pub const ROUTE_REPORT_V2_BYTES: usize = ROUTE_REPORT_V2_BODY + CONTROL_OVERHEAD;
const BASIS_POINTS: u16 = 10_000;
pub const UNKNOWN_ACK_DELAY_MS: u16 = u16::MAX;
const MAX_ACK_DELAY_MS: u16 = 100;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(C)]
pub struct RelayLegSample {
    pub srtt_ms: u16,
    pub rttvar_ms: u16,
    pub loss_basis_points: u16,
}

impl RelayLegSample {
    fn valid(self) -> bool {
        (self.loss_basis_points == UNKNOWN_LOSS
            || self.loss_basis_points <= BASIS_POINTS && self.loss_basis_points.is_multiple_of(10))
            && (self.srtt_ms != 0 || self.rttvar_ms == 0)
    }

    pub(super) fn high_loss(self) -> bool {
        const LOSS_CEILING_BASIS_POINTS: u16 = 100;
        self.loss_basis_points != UNKNOWN_LOSS && self.loss_basis_points > LOSS_CEILING_BASIS_POINTS
    }

    /// Known limit: the receiver's ACK delay is its own report and the
    /// detoured stream has no end-to-end timing to check it against, so an
    /// admitted member that misreports can make up to two pairs' links
    /// slower; it can never read or redirect them.
    pub(in crate::secure) fn cost(self, receiver_delay_ms: u16) -> Option<u32> {
        Some(self.transit(receiver_delay_ms)? + 2 * u32::from(self.rttvar_ms))
    }

    /// The cost without its jitter part.
    pub(in crate::secure) fn transit(self, receiver_delay_ms: u16) -> Option<u32> {
        if receiver_delay_ms > MAX_ACK_DELAY_MS || self.srtt_ms == 0 {
            return None;
        }
        // The receiver reports one mean over all its legs. A leg whose own
        // ACK came sooner than that mean (a probe answered at once beside
        // game legs that wait for the next frame) costs the minimum; it is
        // not a leg without a cost.
        Some(u32::from(self.srtt_ms.saturating_sub(receiver_delay_ms).max(1)))
    }

    /// A lane with one probe per report starts its estimate afresh at every
    /// sample (route_sample.rs): its variance is zero because none was
    /// measured, not because the path has no jitter.
    pub(in crate::secure) fn jitter_measured(self) -> bool {
        self.rttvar_ms != 0
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(in crate::secure) struct RouteReportV2 {
    pub term: u64,
    pub roster: u64,
    pub revision: u64,
    pub spare: u16,
    pub legs: [RelayLegSample; MAX_ROOM_MEMBERS],
    pub mean_ack_delay_ms: u16,
}

impl RouteReportV2 {
    pub fn encode(self) -> [u8; ROUTE_REPORT_V2_BODY] {
        let mut out = [0; ROUTE_REPORT_V2_BODY];
        out[..8].copy_from_slice(&self.term.to_be_bytes());
        out[8..16].copy_from_slice(&self.roster.to_be_bytes());
        out[16..24].copy_from_slice(&self.revision.to_be_bytes());
        out[24..26].copy_from_slice(&self.spare.to_be_bytes());
        let delay_offset = ROUTE_REPORT_V2_BODY - 2;
        out[delay_offset..].copy_from_slice(&self.mean_ack_delay_ms.to_be_bytes());
        let (slots, _) = out[26..delay_offset].as_chunks_mut::<6>();
        for (slot, sample) in slots.iter_mut().zip(self.legs) {
            slot[..2].copy_from_slice(&sample.srtt_ms.to_be_bytes());
            slot[2..4].copy_from_slice(&sample.rttvar_ms.to_be_bytes());
            slot[4..].copy_from_slice(&sample.loss_basis_points.to_be_bytes());
        }
        out
    }

    pub fn decode(body: [u8; ROUTE_REPORT_V2_BODY]) -> Self {
        let delay_offset = ROUTE_REPORT_V2_BODY - 2;
        let (slots, _) = body[26..delay_offset].as_chunks::<6>();
        let legs = std::array::from_fn(|index| {
            let [rtt_hi, rtt_lo, var_hi, var_lo, loss_hi, loss_lo] = slots[index];
            RelayLegSample {
                srtt_ms: u16::from_be_bytes([rtt_hi, rtt_lo]),
                rttvar_ms: u16::from_be_bytes([var_hi, var_lo]),
                loss_basis_points: u16::from_be_bytes([loss_hi, loss_lo]),
            }
        });
        Self {
            term: word(&body[..8]),
            roster: word(&body[8..16]),
            revision: word(&body[16..24]),
            spare: u16::from_be_bytes([body[24], body[25]]),
            legs,
            mean_ack_delay_ms: u16::from_be_bytes([body[delay_offset], body[delay_offset + 1]]),
        }
    }

    pub fn valid_legs(self, own: usize, members: usize) -> bool {
        own < members && members <= MAX_ROOM_MEMBERS
            && self.spare <= FORWARD_LIMIT
            && self.legs[own] == RelayLegSample::default()
            && self.legs[..members].iter().copied().all(RelayLegSample::valid)
            && self.legs[members..].iter().all(|leg| *leg == RelayLegSample::default())
    }
}

#[cfg(test)]
#[test]
fn live_report_keeps_legacy_scope_and_has_fixed_big_endian_slots() {
    let mut report = RouteReportV2 {
        term: 1, roster: 2, revision: 3, spare: 1_024,
        legs: [RelayLegSample::default(); MAX_ROOM_MEMBERS],
        mean_ack_delay_ms: 23,
    };
    report.legs[2] = RelayLegSample { srtt_ms: 50, rttvar_ms: 8, loss_basis_points: 100 };
    assert_eq!(ROUTE_REPORT_V2_BYTES, 108);
    let wire = report.encode();
    assert_eq!(wire[..26], RouteReport {
        term: 1, roster: 2, revision: 3, spare: 1_024, rtt: [0; MAX_ROOM_MEMBERS],
    }.encode()[..26]);
    assert_eq!(wire[38..44], [0, 50, 0, 8, 0, 100]);
    assert_eq!(RouteReportV2::decode(wire), report);
    assert!(report.valid_legs(1, 4));
    assert!(!report.valid_legs(2, 4));
    assert!(!report.valid_legs(1, 2));
    assert_eq!(wire[74..], [0, 23]);
    assert_eq!(report.legs[2].cost(23), Some(43));
    assert_eq!(report.legs[2].cost(UNKNOWN_ACK_DELAY_MS), None);
    report.legs[2].loss_basis_points += 10;
    assert!(report.legs[2].high_loss());
    report.legs[2].loss_basis_points = UNKNOWN_LOSS;
    assert!(!report.legs[2].high_loss());
    assert_eq!(report.encode()[42..44], [0xff; 2]);
}

fn word(bytes: &[u8]) -> u64 {
    u64::from_be_bytes(bytes.try_into().expect("control word width"))
}

#[derive(Default)]
pub(in crate::secure) struct ReleaseWindow {
    due: [u64; RELEASE_BURST],
    next: usize,
}

impl ReleaseWindow {
    pub fn available(&self, now: u64) -> bool {
        now >= self.due[self.next]
    }

    pub fn spend(&mut self, now: u64) {
        self.due[self.next] = now.saturating_add(MIN_INTERVAL_MS);
        self.next = (self.next + 1) % RELEASE_BURST;
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub struct ReleaseKey {
    term: u64,
    roster: u64,
    serial: u64,
    nonce: [u8; 16],
}

impl ReleaseKey {
    pub fn nonce(self) -> [u8; 16] { self.nonce }

    pub(in crate::secure) fn from_scope(scope: Scope) -> Self {
        Self { term: scope.term, roster: scope.roster, serial: scope.serial, nonce: scope.nonce }
    }

    pub(super) fn matches(self, scope: Scope) -> bool {
        self == Self::from_scope(scope)
    }

    pub(in crate::secure) fn encode(self) -> [u8; RELAY_RELEASE_BODY] {
        let mut out = [0; RELAY_RELEASE_BODY];
        out[..8].copy_from_slice(&self.term.to_be_bytes());
        out[8..16].copy_from_slice(&self.roster.to_be_bytes());
        out[16..24].copy_from_slice(&self.serial.to_be_bytes());
        out[24..].copy_from_slice(&self.nonce);
        out
    }

    pub(in crate::secure) fn decode(body: [u8; RELAY_RELEASE_BODY]) -> Self {
        Self {
            term: word(&body[..8]),
            roster: word(&body[8..16]),
            serial: word(&body[16..24]),
            nonce: body[24..].try_into().expect("grant nonce width"),
        }
    }
}

/// A coordinator-authenticated receive-only transition for one grant.
/// The receiver's monotonic time fixes the deadline on the first notice.
#[derive(Clone, Copy)]
pub struct ReturnNotice {
    key: ReleaseKey,
    received: u64,
    until: u64,
}

impl ReturnNotice {
    pub(in crate::secure) fn new(
        key: ReleaseKey, term: u64, roster: u64, now: u64,
    ) -> Option<Self> {
        if key.term != term || key.roster != roster || key.serial == 0 || key.nonce == [0; 16] {
            return None;
        }
        Some(Self { key, received: now, until: now.checked_add(super::RETURN_DRAIN_MS)? })
    }

    pub fn nonce(self) -> [u8; 16] { self.key.nonce() }

    pub fn deadline_ms(self) -> u64 { self.until }

    /// From the receiver's clock sample to the deadline. A clock that steps
    /// back leaves it, so a step cannot stretch the drain.
    pub(in crate::secure) fn open(self) -> std::ops::Range<u64> { self.received..self.until }

    pub(in crate::secure) fn matches(self, scope: Scope) -> bool {
        scope.room_routing() && self.key.matches(scope)
    }
}

pub struct ReleaseReceipt {
    kind: u8,
    key: ReleaseKey,
    room: [u8; 16],
    term: u64,
    roster: u64,
    participants: [MemberId; 3],
    notified: u8,
    own_return: Option<ReturnNotice>,
}

impl ReleaseReceipt {
    fn new(pool: &AllocationPool, scope: Scope, requester: Option<MemberId>) -> Self {
        let participants = [scope.endpoints[0], scope.endpoints[1], scope.relay];
        let notified = requester.and_then(|member| participants.iter().position(|id| *id == member))
            .map_or(0, |index| 1 << index);
        Self {
            kind: RELAY_RELEASE_KIND, key: ReleaseKey::from_scope(scope), room: pool.room, term: pool.term, roster: pool.roster.generation(),
            participants, notified, own_return: None,
        }
    }

    /// Seal once per affected control and keep the same bytes until queued.
    pub fn seal_notice(&mut self, control: &mut MemberControl, out: &mut [u8]) -> Option<usize> {
        let channel = control.relay_feedback_scope(MemberSide::Coordinator)?;
        let bit = 1 << self.participants.iter().position(|member| *member == channel.member)?;
        if (channel.room, channel.term, channel.roster.generation()) != (self.room, self.term, self.roster)
            || self.notified & bit != 0
        {
            return None;
        }
        let len = control.seal_relay_feedback(self.kind, &self.key.encode(), out)?;
        self.notified |= bit;
        Some(len)
    }
}

#[derive(Clone, Copy, Default)]
#[repr(C)]
pub struct FeedbackStats {
    pub report_throttled: u64,
    pub release_unapplied: u64,
    pub release_throttled: u64,
}

#[derive(Default)]
struct Source {
    report: Option<(u64, RouteReport)>,
    pending_report: Option<RouteReport>,
    routes: RouteRows,
    creator_links: bool,
    member_admission: bool,
    releases: ReleaseWindow,
}

#[derive(Default)]
struct RouteRows {
    report_v2: Option<(u64, RouteReportV2)>,
    pending_report_v2: Option<RouteReportV2>,
    /// When the row in `report_v2` and the pending row arrived (their stamps are report slots).
    arrived: u64,
    pending_arrived: u64,
}

impl RouteRows {
    fn promote_report_v2(&mut self, now: u64) {
        let Some((last, _)) = self.report_v2 else { return; };
        let due = last.saturating_add(MIN_INTERVAL_MS);
        if now < due { return; }
        if let Some(row) = self.pending_report_v2.take() {
            self.report_v2 = Some((due, row));
            self.arrived = self.pending_arrived;
        }
    }

    /// When the row that `effective_report_v2` returns arrived.
    fn effective_arrival(&self, now: u64) -> Option<u64> {
        let (stamp, _) = self.report_v2?;
        let due = stamp.saturating_add(MIN_INTERVAL_MS);
        Some(if self.pending_report_v2.is_some() && now >= due { self.pending_arrived } else { self.arrived })
    }

    fn effective_report_v2(&self, now: u64) -> Option<(u64, RouteReportV2)> {
        let (stamp, row) = self.report_v2?;
        if now < stamp { return None; }
        let due = stamp.saturating_add(MIN_INTERVAL_MS);
        Some(self.pending_report_v2.filter(|_| now >= due).map_or((stamp, row), |row| (due, row)))
    }
    fn store(&mut self, row: RouteReportV2, now: u64) -> bool {
        self.promote_report_v2(now);
        if self.report_v2.is_some_and(|(last, _)| now < last.saturating_add(MIN_INTERVAL_MS)) {
            self.pending_report_v2 = Some(row);
            self.pending_arrived = now;
            return false;
        }
        self.report_v2 = Some((now, row));
        self.arrived = now;
        true
    }
}

impl Source {
    fn promote_report(&mut self, now: u64) {
        let Some((last, _)) = self.report else { return };
        let due = last.saturating_add(MIN_INTERVAL_MS);
        if now < due { return; }
        if let Some(report) = self.pending_report.take() {
            self.report = Some((due, report));
        }
    }
}

#[derive(Default)]
pub(super) struct Feedback {
    sources: [Source; MAX_ROOM_MEMBERS],
    creator_pairs: RouteRows,
    stats: FeedbackStats,
}

impl Feedback {
    #[inline(never)]
    pub fn boxed() -> Box<Self> {
        Box::new(Self::default())
    }
}

impl AllocationPool {
    pub fn feedback_stats(&self) -> FeedbackStats {
        self.feedback.as_ref().map_or(FeedbackStats::default(), |state| state.stats)
    }

    /// Collect a member's own advisory row. The caller independently qualifies
    /// both direct legs before including a candidate in allocation options.
    pub fn accept_route_report(&mut self, control: &mut MemberControl, frame: &[u8], now: u64) -> bool {
        if control.room_routing() { return false; }
        let Some(channel) = control.relay_feedback_scope(MemberSide::Coordinator) else { return false };
        if (channel.room, channel.term, channel.roster) != (self.room, self.term, self.roster) {
            return false;
        }
        let Some(body) = control.open_relay_feedback::<ROUTE_REPORT_BODY>(frame, ROUTE_REPORT_KIND) else {
            return false;
        };
        let row = RouteReport::decode(body);
        let Ok(index) = self.roster.members().binary_search(&channel.member) else { return false };
        if (row.term, row.roster, row.revision) != (self.term, self.roster.generation(), self.consent.revision)
            || !row.valid_legs(index, self.roster.members().len())
            || row.spare != 0 && !self.consent.allows(&self.roster, channel.member)
        {
            return false;
        }
        let state = self.feedback.get_or_insert_with(Feedback::boxed);
        let source = &mut state.sources[index];
        source.promote_report(now);
        if source.report.is_some_and(|(last, _)| now < last.saturating_add(MIN_INTERVAL_MS)) {
            // An ordered, reliably delivered update can arrive close behind
            // its predecessor. Retain only the latest until its slot opens.
            source.pending_report = Some(row);
            state.stats.report_throttled = state.stats.report_throttled.saturating_add(1);
            return false;
        }
        source.report = Some((now, row));
        true
    }

    /// Open a v2 report only on this pool's negotiated, admitted control.
    pub fn accept_route_report_v2(&mut self, control: &mut MemberControl, frame: &[u8], now: u64) -> bool {
        if !control.room_routing() { return false; }
        let Some(channel) = control.relay_feedback_scope(MemberSide::Coordinator) else { return false; };
        if (channel.room, channel.term, channel.roster) != (self.room, self.term, self.roster) {
            return false;
        }
        let Some(body) = control.open_relay_feedback::<ROUTE_REPORT_V2_BODY>(frame, ROUTE_REPORT_KIND) else {
            return false;
        };
        let row = RouteReportV2::decode(body);
        let Ok(index) = self.roster.members().binary_search(&channel.member) else { return false; };
        if (row.term, row.roster, row.revision) != (self.term, self.roster.generation(), self.consent.revision)
            || !row.valid_legs(index, self.roster.members().len())
        {
            return false;
        }
        let feedback = self.feedback.get_or_insert_with(Feedback::boxed);
        let source = &mut feedback.sources[index];
        source.creator_links = control.creator_links();
        source.member_admission = control.member_admission();
        let stored = source.routes.store(row, now);
        if !stored { feedback.stats.report_throttled = feedback.stats.report_throttled.saturating_add(1); }
        stored
    }

    /// Record the coordinator's existing admitted-transport measurements.
    /// Their round trips use the transport's reliable acknowledgements.
    /// `spare` 0: the creator carries no routes. Any other value only says it is willing: the row carries
    /// the creator's measured headroom, as every 0.3.2 helper's does (readers of 3d24340).
    pub fn observe_local_route_report(
        &mut self, legs: [RelayLegSample; MAX_ROOM_MEMBERS], spare: u16,
        mean_ack_delay_ms: u16, sampled_at_ms: u64, now: u64,
    ) -> bool {
        let spare = if spare == 0 { 0 } else { self.creator_spare_units(now) };
        self.observe_local_row(legs, (spare, mean_ack_delay_ms), (sampled_at_ms, now), false)
    }

    /// What is left of the creator's one helper allowance (forward_chair_stream) beyond the routes it
    /// carries at the caller's pair figure and beyond what is in use now, in `SPARE_UNIT`s.
    fn creator_spare_units(&self, now: u64) -> u16 {
        let chair = self.roster.coordinator();
        let held = self.chair_stream.as_ref().map_or(0, |windows| windows.iter().map(|w| w.held(now)).sum());
        let carried = self.allocations.iter().chain(&self.standby).flatten()
            .filter(|allocation| allocation.scope.relay == chair && allocation.drain.is_none()).count();
        let taken = (carried * self.pair_peak).max(held);
        let free = (super::STREAM_FORWARD_LIMIT as usize).saturating_sub(taken) / super::SPARE_UNIT;
        u16::try_from(free).unwrap_or(u16::MAX).min(super::FORWARD_LIMIT)
    }

    /// Record the creator's datagram pair samples separately from the
    /// room transport, which supplies a fallback cost and spare capacity.
    pub fn observe_creator_pair_report(
        &mut self, legs: [RelayLegSample; MAX_ROOM_MEMBERS],
        mean_ack_delay_ms: u16, sampled_at_ms: u64, now: u64,
    ) -> bool {
        self.observe_local_row(legs, (0, mean_ack_delay_ms), (sampled_at_ms, now), true)
    }

    fn observe_local_row(
        &mut self, legs: [RelayLegSample; MAX_ROOM_MEMBERS], (spare, mean_ack_delay_ms): (u16, u16),
        (sampled_at_ms, now): (u64, u64), pairs: bool,
    ) -> bool {
        let members = self.roster.members();
        let Ok(index) = members.binary_search(&self.roster.coordinator()) else { return false; };
        if now.checked_sub(sampled_at_ms).is_none_or(|age| age > MIN_INTERVAL_MS) {
            return false;
        }
        let row = RouteReportV2 {
            term: self.term, roster: self.roster.generation(), revision: self.consent.revision,
            spare, legs, mean_ack_delay_ms,
        };
        if !row.valid_legs(index, members.len()) { return false; }
        let state = self.feedback.get_or_insert_with(Feedback::boxed);
        let rows = if pairs { &mut state.creator_pairs } else { &mut state.sources[index].routes };
        let stored = rows.store(row, now);
        if !stored { state.stats.report_throttled = state.stats.report_throttled.saturating_add(1); }
        stored
    }

    pub(super) fn creator_pair_capable(&self, guest: usize) -> bool {
        self.feedback.as_ref().and_then(|state| state.sources.get(guest))
            .is_some_and(|source| source.creator_links)
    }

    pub(super) fn room_grant_members_support_admission(&self, members: [MemberId; 3]) -> bool {
        let Some(feedback) = self.feedback.as_ref() else { return false; };
        let chair = self.roster.coordinator();
        members.into_iter().all(|member| {
            // The admitted controls record the intersection of the chair's
            // and guest's offers. When a chair is an endpoint, the other
            // two controls already prove its offer.
            member == chair || self.roster.members().binary_search(&member).ok()
                .is_some_and(|index| feedback.sources[index].member_admission)
        })
    }

    pub(super) fn creator_pair_row(&self, now: u64, window: u64) -> Option<(u64, RouteReportV2)> {
        let (stamp, row) = self.feedback.as_ref()?.creator_pairs.effective_report_v2(now)?;
        (row.revision == self.consent.revision && now.checked_sub(stamp)? <= window).then_some((stamp, row))
    }

    /// When the helper's current row actually arrived (Ruling 1366: the creator counts its grants from then).
    pub(super) fn route_row_arrival(&self, index: usize, now: u64) -> Option<u64> {
        self.feedback.as_ref()?.sources.get(index)?.routes.effective_arrival(now)
    }

    pub(super) fn current_route_row(&self, index: usize, now: u64) -> Option<(u64, RouteReportV2)> {
        let (stamp, row) = self.feedback.as_ref()?.sources.get(index)?.routes.effective_report_v2(now)?;
        (row.revision == self.consent.revision).then_some((stamp, row))
    }

    /// A row stays valid for two report slots, so a report that arrives a
    /// little after its slot does not leave a gap. A decision still needs
    /// advancing stamps: an old row never qualifies a switch by itself.
    pub(super) fn sampled_route_row(&self, index: usize, now: u64) -> Option<(u64, RouteReportV2)> {
        self.route_row_within(index, now, ROUTE_ROW_LIFETIME_MS)
    }

    pub(super) fn route_row_within(&self, index: usize, now: u64, window: u64) -> Option<(u64, RouteReportV2)> {
        let (stamp, row) = self.current_route_row(index, now)?;
        (now.checked_sub(stamp)? <= window).then_some((stamp, row))
    }

    pub(super) fn choose_reported(
        &mut self, endpoints: [MemberId; 2], candidates: &[RouteOption], now: u64,
        rtt: &mut RelayHubRtt,
    ) -> Option<(MemberId, u32)> {
        if let Some(state) = &mut self.feedback {
            for source in &mut state.sources {
                source.promote_report(now);
            }
        }
        let members = self.roster.members();
        let left = members.binary_search(&endpoints[0]).ok()?;
        let right = members.binary_search(&endpoints[1]).ok()?;
        let [first, second] = rtt.hub_rtt_ms;
        let limit = (first != 0 && second != 0)
            .then_some(u32::from(first) + u32::from(second) + EXTRA_RELAY_RTT_MS);
        candidates.iter().filter_map(|route| {
            let relay = members.binary_search(&route.relay).ok()?;
            if endpoints.contains(&route.relay) || !self.consent.allows(&self.roster, route.relay) {
                return None;
            }
            let rank = self.reported_rank([left, right], relay, now);
            let (unsampled, sum, _, _) = rank;
            if unsampled == 0 && limit.is_some_and(|limit| sum > limit) {
                if rtt.rejected_sum_ms == 0 || sum < rtt.rejected_sum_ms {
                    rtt.rejected_sum_ms = sum;
                }
                return None;
            }
            Some((rank, route.relay))
        }).min_by_key(|(rank, _)| *rank).map(|(rank, relay)| (relay, rank.1))
    }

    pub(super) fn reported_rank(
        &self, [left, right]: [usize; 2], relay: usize, now: u64,
    ) -> (u8, u32, Reverse<u16>, MemberId) {
        let member = self.roster.members()[relay];
        let report = self.feedback.as_ref().and_then(|state| {
            let source = &state.sources[relay];
            let (received, row) = source.report?;
            let row = source.pending_report
                .filter(|_| now >= received.saturating_add(MIN_INTERVAL_MS))
                .unwrap_or(row);
            // This read uses the same effective row allocation would promote.
            (now >= received && row.revision == self.consent.revision
                && row.spare != 0 && row.rtt[left] != 0 && row.rtt[right] != 0)
                .then_some((row.rtt[left], row.rtt[right], row.spare))
        }).or_else(|| {
            // A routing-capable volunteer sends only the extended row. Its
            // round trips rank it, and bound it, as an old row would.
            let (_, row) = self.current_route_row(relay, now)?;
            let (first, second) = (row.legs[left].srtt_ms, row.legs[right].srtt_ms);
            (row.spare != 0 && first != 0 && second != 0).then_some((first, second, row.spare))
        });
        match report {
            Some((first, second, spare)) => (0, u32::from(first) + u32::from(second), Reverse(spare), member),
            None => (1, 0, Reverse(0), member),
        }
    }

    /// Retire the exact grant from this pool and allow a notice to each admitted
    /// participant. Pass the issuing pool's scope and its allocation serial.
    /// Queue the notices in control order before issuing a replacement grant.
    pub fn release_with_notice(
        &mut self, room: [u8; 16], term: u64, roster_generation: u64, serial: u64,
    ) -> Option<ReleaseReceipt> {
        if (room, term, roster_generation) != (self.room, self.term, self.roster.generation()) {
            return None;
        }
        let scope = self.take_allocation(|scope| scope.serial == serial)?;
        Some(ReleaseReceipt::new(self, scope, None))
    }

    /// Apply the most recent explicit return decision at the same clock sample.
    /// Failed legs use immediate release. Only a qualified, healthy carrier
    /// can finish a drain, and its grant material is destroyed immediately.
    pub fn return_room_route(
        &mut self, room: [u8; 16], term: u64, roster_generation: u64, serial: u64, now: u64,
    ) -> Option<ReleaseReceipt> {
        if (room, term, roster_generation) != (self.room, self.term, self.roster.generation()) {
            return None;
        }
        let allocation = self.allocations.iter_mut().flatten().find(|allocation| {
            allocation.scope.serial == serial && allocation.scope.room_routing()
        })?;
        if allocation.drain.is_some() {
            return None;
        }
        let Some(until) = now.checked_add(super::RETURN_DRAIN_MS)
            .filter(|_| allocation.return_ready_at == Some(now))
        else { return self.release_with_notice(room, term, roster_generation, serial) };
        let unused = Default::default();
        let windows = self.chair_stream.as_deref().unwrap_or(&unused);
        allocation.drain = Some(super::ReturnDrain::new(until, now, Some(self.consent.revision), windows));
        allocation.secret = None;
        let scope = allocation.scope;
        self.mark_returning(scope.endpoints);
        let mut receipt = ReleaseReceipt::new(self, scope, None);
        receipt.kind = RELAY_RETURN_KIND;
        if scope.endpoints.contains(&self.roster.coordinator()) {
            receipt.own_return = ReturnNotice::new(receipt.key, term, roster_generation, now);
        }
        Some(receipt)
    }

    /// Release the coordinator's own participant route without a member
    /// control message to itself. If its carrier failed, bar it for this pair.
    pub fn release_own(&mut self, serial: u64, failed: bool, now: u64) -> Option<ReleaseReceipt> {
        let chair = self.roster.coordinator();
        let scope = self.take_allocation(|scope| {
            scope.serial == serial && scope.room_routing() && scope.endpoints.contains(&chair)
        })?;
        if failed { self.bar_released_route(scope, now); }
        Some(ReleaseReceipt::new(self, scope, Some(chair)))
    }

    pub fn accept_release(&mut self, control: &mut MemberControl, frame: &[u8], now: u64) -> Option<ReleaseReceipt> {
        let receipt = self.take_release(control, frame, now);
        if receipt.is_none() {
            let stats = &mut self.feedback.get_or_insert_with(Feedback::boxed).stats;
            stats.release_unapplied = stats.release_unapplied.saturating_add(1);
        }
        receipt
    }

    fn take_release(&mut self, control: &mut MemberControl, frame: &[u8], now: u64) -> Option<ReleaseReceipt> {
        let channel = control.relay_feedback_scope(MemberSide::Coordinator)?;
        if (channel.room, channel.term, channel.roster) != (self.room, self.term, self.roster) {
            return None;
        }
        let body = control.open_relay_feedback::<RELAY_RELEASE_BODY>(frame, RELAY_RELEASE_KIND)?;
        let key = ReleaseKey::decode(body);
        let member = channel.member;
        let index = self.roster.members().binary_search(&member).ok()?;
        let state = self.feedback.get_or_insert_with(Feedback::boxed);
        let window = &mut state.sources[index].releases;
        if !window.available(now) {
            state.stats.release_throttled = state.stats.release_throttled.saturating_add(1);
            return None;
        }
        window.spend(now);
        let scope = self.take_allocation(|scope| {
            key.matches(*scope) && (scope.relay == member || scope.endpoints.contains(&member))
        })?;
        self.bar_released_route(scope, now);
        Some(ReleaseReceipt::new(self, scope, Some(member)))
    }
}

impl EndpointPath {
    pub fn seal_release(&self, control: &mut MemberControl, now: u64, out: &mut [u8]) -> Option<usize> {
        let scope = self.carrier.scope;
        control.seal_relay_release(scope, scope.endpoints[usize::from(self.carrier.side)], self.promoted, now, out)
    }

    /// Stop sending immediately and keep this exact path for in-flight STREAM.
    pub fn begin_return_drain(&mut self, notice: ReturnNotice) -> bool {
        if self.return_drain.is_some() || !notice.matches(self.carrier.scope) {
            return false;
        }
        self.return_drain = Some((notice.open(), self.observed_consent));
        true
    }

    pub fn begin_own_return_drain(&mut self, receipt: &ReleaseReceipt) -> Option<u64> {
        let notice = receipt.own_return?;
        self.former_allocation.as_ref()?;
        self.begin_return_drain(notice).then_some(notice.until)
    }

    /// On match, the caller withdraws this path and rewinds its pair delivery.
    pub fn matches_release(&self, key: ReleaseKey) -> bool {
        key.matches(self.carrier.scope)
    }
}

impl RelayForwarder {
    pub fn seal_release(&self, control: &mut MemberControl, standby: bool, now: u64, out: &mut [u8]) -> Option<usize> {
        let carrier = if standby { self.standby.as_ref() } else { self.current.as_ref() }?;
        control.seal_relay_release(carrier.scope, self.local, carrier.promoted, now, out)
    }

    /// The existing release (EDMI 16) for a grant naming this member as relay
    /// that it received and did not install, so the coordinator frees the
    /// pair's slot. The grant is opened with the install checks; its material
    /// is neither installed nor committed. Once per grant: grants arrive in
    /// order on the admitted control, so a stamp at or below the last refused
    /// one, or a grant this forwarder holds, gets nothing.
    pub fn seal_refusal(
        &mut self, control: &mut MemberControl, consent: Consent, frame: &[u8], now: u64, out: &mut [u8],
    ) -> Option<usize> {
        let own = control.grant();
        if own.member != self.local {
            return None;
        }
        let (_, payload) = control.open_relay_material(frame)?;
        let Installed::Relay(carrier) = Installed::decode_for(
            &control.relay_roster()?, consent, (own.room, own.coordinator_generation, self.local), &payload, None,
            control.room_routing(), control.member_admission(),
        )? else { return None };
        let scope = carrier.scope;
        let held = self.current.iter().chain(&self.standby).chain(self.room_routes.iter().flatten())
            .any(|route| route.scope.nonce == scope.nonce);
        if scope.relay != self.local || held || scope.stamp() <= self.last_refusal {
            return None;
        }
        let len = control.seal_relay_release(scope, self.local, None, now, out)?;
        self.last_refusal = scope.stamp();
        Some(len)
    }

    /// Retain the exact stream carrier with the unspent credit at release.
    pub fn begin_return_drain(&mut self, notice: ReturnNotice) -> bool {
        let Some(carrier) = self.room_routes.iter_mut().flatten().find(|carrier| {
            notice.matches(carrier.scope) && carrier.drain.is_none()
        }) else { return false };
        carrier.drain = Some(super::ReturnDrain::new(
            notice.until, notice.received, carrier.observed_consent, &self.forwarding.stream.bytes,
        ));
        self.forwarding.queue.retain(|frame| frame.scope != carrier.scope.nonce);
        true
    }

    pub fn apply_release(&mut self, key: ReleaseKey) -> bool {
        if self.current.as_ref().is_some_and(|carrier| key.matches(carrier.scope)) {
            if let Some(carrier) = self.current.take() { carrier.purge(&mut self.forwarding); }
            return true;
        }
        if self.standby.as_ref().is_some_and(|carrier| key.matches(carrier.scope)) {
            self.clear_standby();
            return true;
        }
        let nonce = self.room_routes.iter().flatten().find(|carrier| key.matches(carrier.scope))
            .map(|carrier| carrier.scope.nonce);
        nonce.is_some_and(|nonce| self.clear_room_grant(nonce))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure::{control::Grant, member_control::{ActiveMembers, Roster}, pairs::PairIdentity, seats::SeatId};
    use std::{io, net::{Ipv4Addr, SocketAddrV4}, sync::{Arc, Mutex}};

    const ROOM: [u8; 16] = [8; 16];
    const CHAIR: MemberId = [1; 16];
    const A: MemberId = [2; 16];
    const B: MemberId = [3; 16];
    const C: MemberId = [4; 16];
    const D: MemberId = [5; 16];
    const ENDPOINTS: [MemberId; 2] = [A, B];

    struct Controls {
        hub: MemberControl,
        guest: MemberControl,
    }

    fn seat(member: MemberId) -> SeatId {
        SeatId::from_raw(u64::from(member[0])).unwrap()
    }

    fn fixture(capacity: u8) -> (AllocationPool, Vec<Controls>, Arc<Mutex<ActiveMembers>>) {
        fixture_with_routing(capacity, false)
    }

    fn fixture_with_routing(capacity: u8, routing: bool) -> (AllocationPool, Vec<Controls>, Arc<Mutex<ActiveMembers>>) {
        fixture_with_admission(capacity, routing, 0)
    }

    fn fixture_with_admission(capacity: u8, routing: bool, admission: u8) -> (AllocationPool, Vec<Controls>, Arc<Mutex<ActiveMembers>>) {
        let mut members = [CHAIR, A, B, C, D, [0; 16], [0; 16], [0; 16]];
        if capacity == 4 { members[4] = [0; 16]; }
        let roster = Roster::new(4, CHAIR, members).unwrap();
        let mut active = ActiveMembers::default();
        active.seed_coordinator(CHAIR);
        for &member in &roster.members()[1..] {
            active.add(seat(member), member, roster.generation());
        }
        let active = Arc::new(Mutex::new(active));
        let mut controls = Vec::new();
        for &member in &roster.members()[1..] {
            let grant = Grant {
                room: ROOM, member, coordinator_generation: 1, roster_generation: 2,
                capacity, transfer_policy: Default::default(),
            };
            let exporter = [member[0]; 32];
            let mut hub = MemberControl::new(grant, &exporter, MemberSide::Coordinator)
                .with_room_routing(routing).with_member_admission(admission & (1 << controls.len()) != 0);
            let mut guest = MemberControl::new(grant, &exporter, MemberSide::Member)
                .with_room_routing(routing).with_member_admission(admission & (1 << controls.len()) != 0);
            hub.bind(seat(member), &active);
            synchronize(&mut hub, &mut guest, roster);
            controls.push(Controls { hub, guest });
        }
        (AllocationPool::new(roster, ROOM, 1, capacity).unwrap(), controls, active)
    }

    fn synchronize(hub: &mut MemberControl, guest: &mut MemberControl, roster: Roster) {
        let mut wire = [0; 256];
        let size = hub.seal_roster(roster, &mut wire).unwrap();
        assert_eq!(guest.open_roster(&wire[..size]), Some(roster));
    }

    fn permit(pool: &mut AllocationPool, controls: &mut Controls, allow: bool) {
        let mut wire = [0; 64];
        let size = controls.guest.seal_relay_intent(allow, &mut wire).unwrap();
        assert_eq!(pool.record_intent(controls.hub.open_relay_intent(&wire[..size]).unwrap()), Some(true));
    }

    fn consent(pool: &AllocationPool, controls: &mut Controls) -> super::super::Consent {
        let mut wire = [0; 64];
        let size = controls.hub.seal_relay_consent(pool.consent(), &mut wire).unwrap();
        controls.guest.open_relay_consent(&wire[..size]).unwrap()
    }

    fn rtt(a: u16, b: u16) -> [u16; 8] {
        [0, a, b, 0, 0, 0, 0, 0]
    }

    fn sample(pool: &mut AllocationPool, controls: &mut Controls, a: u16, b: u16, spare: u16) {
        let snapshot = consent(pool, controls);
        let mut wire = [0; ROUTE_REPORT_BYTES];
        assert_eq!(controls.guest.seal_route_report(snapshot, rtt(a, b), spare, 0, &mut wire), Some(wire.len()));
        assert!(pool.accept_route_report(&mut controls.hub, &wire, 0));
    }

    fn routes() -> [RouteOption; 2] {
        // These numbers are never used to rank the reported choice.
        [RouteOption { relay: C, leg_rtt_ms: [1; 2], spare_bytes_per_second: u16::MAX },
         RouteOption { relay: D, leg_rtt_ms: [0; 2], spare_bytes_per_second: 0 }]
    }

    fn entropy(out: &mut [u8]) -> io::Result<()> {
        out.fill(7);
        Ok(())
    }

    fn selected(pool: &mut AllocationPool, options: &[RouteOption], now: u64) -> MemberId {
        let slot = pool.allocate_reported(ENDPOINTS, options, None, now, &mut entropy).unwrap();
        let allocation = pool.allocations[usize::from(slot)].as_ref().unwrap();
        let scope = allocation.scope;
        assert!(pool.release(scope.serial));
        scope.relay
    }

    #[test]
    fn delay_normalized_route_reports_choose_a_proved_detour_after_three_windows() {
        use super::super::{RelayRouteEvidence, ROUTE_REQUEST_DETOUR};
        let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
        let evidence = RelayRouteEvidence {
            roster_generation: 4, capable: 0b1111,
            ..RelayRouteEvidence::default()
        };
        let delay = [0, 12, 47, 18];
        let path = [[0, 0, 0, 0], [0, 0, 90, 10], [0, 90, 0, 12], [0, 10, 12, 0]];
        for window in 0..3 {
            let now = window * MIN_INTERVAL_MS;
            for (index, control) in controls.iter_mut().enumerate() {
                let own = index + 1;
                let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
                for (other, &rtt) in path[own].iter().enumerate() {
                    if rtt != 0 { legs[other].srtt_ms = rtt + delay[other]; }
                }
                let mut wire = [0; ROUTE_REPORT_V2_BYTES];
                assert_eq!(control.guest.seal_route_report_v2(
                    pool.consent(), legs, 2_048, delay[own], now, now, &mut wire,
                ), Some(wire.len()));
                assert!(pool.accept_route_report_v2(&mut control.hub, &wire, now));
                assert!(!pool.accept_route_report_v2(&mut control.hub, &wire, now));
            }
            let decision = pool.relay_route_step(&evidence, now);
            if window < 2 { assert_eq!(decision, None); } else {
                let decision = decision.unwrap();
                assert_eq!((decision.action, decision.endpoints, decision.relay), (ROUTE_REQUEST_DETOUR, ENDPOINTS, C));
            }
        }
        let mut stranded = evidence;
        stranded.stranded[1] = 1 << 2;
        stranded.stranded[2] = 1 << 1;
        let current = 2 * MIN_INTERVAL_MS;
        assert_eq!(pool.relay_route_step(&stranded, current), None);
        stranded.proved[1] = 1 << 3;
        stranded.proved[2] = 1 << 3;
        stranded.proved[3] = (1 << 1) | (1 << 2);
        assert_eq!(pool.relay_route_step(&stranded, current).unwrap().relay, C);
        // §1 (l): the creator's tick takes the stranded pair first, the same decision.
        assert_eq!(pool.stranded_first(&stranded, current).unwrap().relay, C);
        assert_eq!(pool.stranded_first(&evidence, current), None, "no stranded pair, nothing first");
        // A report one slot late leaves no gap; two slots without one do.
        assert_eq!(pool.relay_route_step(&stranded, current + MIN_INTERVAL_MS + 1).unwrap().relay, C);
        assert!(pool.relay_route_step(&stranded, current + ROUTE_ROW_LIFETIME_MS + 1).is_none());
    }

    #[test]
    fn a_member_whose_route_was_lost_is_not_asked_again_for_that_pair_within_the_bar() {
        use super::super::RelayRouteEvidence;
        let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
        let now: u64 = 0;
        let delay = [0, 12, 47, 18];
        let path = [[0, 0, 0, 0], [0, 0, 90, 10], [0, 90, 0, 12], [0, 10, 12, 0]];
        for (index, control) in controls.iter_mut().enumerate() {
            let own = index + 1;
            let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
            for (other, &rtt) in path[own].iter().enumerate() {
                if rtt != 0 { legs[other].srtt_ms = rtt + delay[other]; }
            }
            let mut wire = [0; ROUTE_REPORT_V2_BYTES];
            assert_eq!(control.guest.seal_route_report_v2(
                pool.consent(), legs, 2_048, delay[own], now, now, &mut wire,
            ), Some(wire.len()));
            assert!(pool.accept_route_report_v2(&mut control.hub, &wire, now));
        }
        // A and B have no direct route; both reach C.
        let mut stranded = RelayRouteEvidence {
            roster_generation: 4, capable: 0b1111, ..RelayRouteEvidence::default()
        };
        stranded.stranded[1] = 1 << 2;
        stranded.stranded[2] = 1 << 1;
        stranded.proved[1] = 1 << 3;
        stranded.proved[2] = 1 << 3;
        stranded.proved[3] = (1 << 1) | (1 << 2);
        let decision = pool.relay_route_step(&stranded, now).unwrap();
        assert_eq!(decision.relay, C);
        let slot = pool.allocate_room_route(&stranded, decision, now, &mut entropy).unwrap();
        let serial = pool.allocation_serial(slot).unwrap();

        let mut carried = stranded;
        carried.stranded = [0; MAX_ROOM_MEMBERS];
        carried.forwarding[1] = 1 << 2;
        carried.forwarding[2] = 1 << 1;
        assert_eq!(pool.relay_route_step(&carried, now + 100), None);

        // The route is lost: the grant goes and the pair is on the hub again.
        assert!(pool.release(serial));
        assert_eq!(pool.relay_route_step(&stranded, now + 400), None, "C is barred for this pair");
        assert_eq!(pool.relay_route_step(&stranded, now + 3_000), None);
    }

    #[test]
    fn a_steady_game_stream_reports_in_every_slot_and_its_slow_pair_gets_a_detour_after_three() {
        use super::super::{route_sample::RouteSamples, RelayRouteEvidence, ROUTE_REQUEST_DETOUR};
        const FRAME_MS: u64 = 16;
        let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
        let evidence = RelayRouteEvidence {
            roster_generation: 4, capable: 0b1111, ..RelayRouteEvidence::default()
        };
        // By roster index (chair 0, A 1, B 2, C 3): ten frames are in flight
        // between A and B, one on every other leg.
        let round_trip = |own: usize, other: usize| if own + other == 3 && own != 0 && other != 0 { 160 } else { FRAME_MS };
        let mut samplers: Vec<Vec<RouteSamples>> = (0..3)
            .map(|_| (0..4).map(|_| RouteSamples::default()).collect()).collect();
        let (mut sealed, mut decisions) = ([0; 3], Vec::new());
        for step in 0..=375u64 {
            let (now, sequence) = (step * FRAME_MS, step + 1);
            for (index, legs) in samplers.iter_mut().enumerate() {
                let own = index + 1;
                for (other, sampler) in legs.iter_mut().enumerate() {
                    if other == 0 || other == own { continue; }
                    let behind = round_trip(own, other) / FRAME_MS;
                    if sequence > behind { sampler.acknowledged(sequence - behind, now); }
                    sampler.dispatched(sequence, now);
                }
            }
            if now == 0 || !now.is_multiple_of(MIN_INTERVAL_MS) { continue; }
            for (index, control) in controls.iter_mut().enumerate() {
                let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
                let mut sampled_at = 0;
                for (other, sampler) in samplers[index].iter().enumerate() {
                    if let Some(sample) = sampler.live_report(now, Some(0)) {
                        legs[other] = sample.leg;
                        sampled_at = sampled_at.max(sample.sampled_at_ms);
                    }
                }
                let mut wire = [0; ROUTE_REPORT_V2_BYTES];
                if control.guest.seal_route_report_v2(pool.consent(), legs, 2_048, 0, sampled_at, now, &mut wire).is_some() {
                    sealed[index] += 1;
                    pool.accept_route_report_v2(&mut control.hub, &wire, now);
                }
            }
            decisions.push(pool.relay_route_step(&evidence, now));
        }
        assert_eq!(sealed, [3; 3], "one report per member in each of the three slots");
        assert_eq!(decisions[..2], [None, None]);
        let decision = decisions[2].unwrap();
        assert_eq!((decision.action, decision.endpoints, decision.relay), (ROUTE_REQUEST_DETOUR, ENDPOINTS, C));
    }

    /// One end of a pair in the healed-detour run: the pair's real stream state
    /// (replay window, direct lane with its sampler) and the lane of its relay path.
    struct StreamEnd {
        state: crate::secure::pair_stream::StreamState,
        relay: crate::secure::pair_stream::StreamLane,
        /// The last frame on the direct lane, for the feedback spacing.
        last_direct: Option<u64>,
    }

    struct Flight {
        at: u64,
        to: usize,
        sequence: u64,
        ackable: bool,
        probe: bool,
        ack: u64,
        direct: bool,
    }

    /// What `PairSession::write_stream` and the relay path's stream writer do
    /// to the lanes, without the sealing.
    fn stream_send(end: &mut StreamEnd, flights: &mut Vec<Flight>, to: usize, (data, probe, direct): (bool, bool, bool), (now, delay): (u64, u64)) {
        let sequence = end.state.next_sequence().unwrap();
        end.state.record_sent(sequence);
        let lane = if direct { &mut end.state.direct } else { &mut end.relay };
        let ack = u64::from_be_bytes(lane.watermark());
        lane.sent(sequence, data, probe, now);
        if direct {
            end.state.direct.note_route_dispatch(sequence, now);
            end.last_direct = Some(now);
        }
        flights.push(Flight { at: now + delay, to, sequence, ackable: data || probe, probe, ack, direct });
    }

    /// What the chair did in one healed-detour run.
    #[derive(Default)]
    struct DetourRun {
        /// When the chair asked for the detour of A-B.
        detoured: Option<u64>,
        /// When it asked for the way back to direct.
        returned: Option<u64>,
        /// When it asked for a detour of the pair again, and through whom.
        again: Option<(u64, MemberId)>,
        /// Reports of A or B during the detour that had no direct leg.
        absent: u32,
        /// A or B reported a mean ACK delay above the round trip of the healed leg.
        delay_above_round_trip: bool,
    }

    /// Virtual time in 1 ms steps until `until`. Guests A, B and C play at one
    /// frame per 16 ms on every pair. Every leg is `leg` ms one way but the
    /// direct path A-B, which is `direct(now, when the chair asked for the way
    /// back)`. The run ends early when the chair asks for a second detour.
    fn detour_run(leg: u64, until: u64, direct: impl Fn(u64, Option<u64>) -> u64) -> DetourRun {
        use super::super::{route_sample::StreamCarrier, RelayRouteEvidence, ROUTE_REQUEST_DETOUR, ROUTE_RETURN_DIRECT, TICK_MS};
        const FRAME_MS: u64 = 16;
        // By roster index (chair 0, A 1, B 2, C 3); end 2 * pair + side.
        const PAIRS: [[usize; 2]; 3] = [[1, 2], [1, 3], [2, 3]];
        let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
        let mut ends: Vec<StreamEnd> = (0..6).map(|_| {
            let mut state = crate::secure::pair_stream::StreamState::default();
            state.enable_route_sampling();
            StreamEnd { state, relay: Default::default(), last_direct: None }
        }).collect();
        let mut flights: Vec<Flight> = Vec::new();
        let mut evidence = RelayRouteEvidence {
            roster_generation: 4, capable: 0b1111, ..RelayRouteEvidence::default()
        };
        let mut run = DetourRun::default();
        let mut grant = None;
        // The newest direct sample A and B each put into a report.
        let mut reported = [0u64; 2];
        for now in 0..until {
            let between = direct(now, run.returned);
            let one_way = |pair: usize| if pair == 0 { between } else { leg };
            // What arrives now.
            let (due, rest): (Vec<Flight>, Vec<Flight>) = flights.drain(..).partition(|flight| flight.at == now);
            flights = rest;
            for flight in due {
                let end = &mut ends[flight.to];
                if !end.state.accepts(flight.sequence) { continue; }
                let carrier = if flight.direct { StreamCarrier::Direct } else { StreamCarrier::Relay };
                end.state.commit_receive(flight.sequence, carrier, Some(now));
                if flight.direct {
                    end.state.direct.received(flight.sequence, flight.ackable, flight.ack, Some(now));
                    if flight.probe { end.state.direct.probe_received(); }
                } else {
                    end.relay.received(flight.sequence, flight.ackable, flight.ack, Some(now));
                }
            }
            // One game frame per pair and direction.
            if now.is_multiple_of(FRAME_MS) {
                for (index, end) in ends.iter_mut().enumerate() {
                    let detour = grant.is_some() && index / 2 == 0;
                    if detour != end.state.room_detour {
                        // As `PairSession::mark_room_detour`, and as the first
                        // direct frame after the detour.
                        end.state.room_detour = detour;
                        end.state.direct.restart_wait();
                        end.state.reset_receive_loss();
                    }
                    let delay = if detour { 2 * leg } else { one_way(index / 2) };
                    stream_send(end, &mut flights, index ^ 1, (true, false, !detour), (now, delay));
                }
            }
            // The direct lane's feedback turn, as `PairSession::stream_ack`.
            for (index, end) in ends.iter_mut().enumerate() {
                if end.last_direct.is_some_and(|sent| now - sent < TICK_MS) && !end.state.direct.probe_waiting() { continue; }
                let probe = end.state.room_detour && end.state.direct.sampled_probe_due(now);
                if !probe && !end.state.direct.ack_due() { continue; }
                stream_send(end, &mut flights, index ^ 1, (false, probe, true), (now, one_way(index / 2)));
            }
            if now == 0 || !now.is_multiple_of(MIN_INTERVAL_MS) { continue; }
            // Each guest's report, built as the callers build it.
            for (guest, control) in controls.iter_mut().enumerate() {
                let own = guest + 1;
                let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
                let (mut sampled_at, mut delays, mut counted) = (0, 0u32, 0u32);
                let mut between = None;
                for (pair, members) in PAIRS.iter().enumerate() {
                    let Some(side) = members.iter().position(|&member| member == own) else { continue };
                    let Some(sample) = ends[2 * pair + side].state.sample(now) else {
                        if pair == 0 && grant.is_some() { run.absent += 1; }
                        continue;
                    };
                    legs[members[side ^ 1]] = sample.leg;
                    sampled_at = sampled_at.max(sample.sampled_at_ms);
                    if pair == 0 { between = Some(sample); }
                    if sample.mean_ack_delay_ms != UNKNOWN_ACK_DELAY_MS {
                        delays += u32::from(sample.mean_ack_delay_ms);
                        counted += 1;
                    }
                }
                let delay = delays.checked_div(counted).map_or(UNKNOWN_ACK_DELAY_MS, |mean| mean as u16);
                let mut wire = [0; ROUTE_REPORT_V2_BYTES];
                if control.guest.seal_route_report_v2(pool.consent(), legs, 2_048, delay, sampled_at, now, &mut wire).is_none() {
                    continue;
                }
                pool.accept_route_report_v2(&mut control.hub, &wire, now);
                if let Some(sample) = between {
                    // Three qualifying reports are three samples: no report
                    // carries the direct sample of an earlier one.
                    assert!(sample.sampled_at_ms > reported[guest], "the report at {now} repeats a direct sample");
                    reported[guest] = sample.sampled_at_ms;
                    run.delay_above_round_trip |= grant.is_some() && delay != UNKNOWN_ACK_DELAY_MS
                        && delay > sample.leg.srtt_ms;
                }
            }
            match pool.relay_route_step(&evidence, now) {
                Some(decision) if decision.action == ROUTE_REQUEST_DETOUR => {
                    assert!(grant.is_none() && decision.endpoints == ENDPOINTS);
                    if run.returned.is_some() {
                        run.again = Some((now, decision.relay));
                        return run;
                    }
                    assert_eq!(decision.relay, C);
                    let slot = pool.allocate_room_route(&evidence, decision, now, &mut entropy).unwrap();
                    grant = pool.allocation_serial(slot);
                    run.detoured = Some(now);
                    evidence.forwarding[1] = 1 << 2;
                    evidence.forwarding[2] = 1 << 1;
                }
                Some(decision) if decision.action == ROUTE_RETURN_DIRECT => {
                    assert!(run.returned.is_none() && decision.endpoints == ENDPOINTS);
                    assert!(pool.release(grant.take().expect("a way back from a detour")));
                    run.returned = Some(now);
                    evidence.forwarding = [0; MAX_ROOM_MEMBERS];
                }
                Some(decision) => panic!("unexpected route action {}", decision.action),
                None => {}
            }
        }
        run
    }

    struct QuietLobbyLeg {
        ends: [crate::secure::pair_session::PairSession; 2],
        addresses: [SocketAddrV4; 2],
        _live: Arc<()>,
    }

    impl QuietLobbyLeg {
        fn new(member: MemberId) -> Self {
            use crate::secure::{pair_session::{PairPacket, PairSession}, pairs::Transport};

            let live = Arc::new(());
            let identity = PairIdentity {
                room: ROOM, pair: member, coordinator_generation: 1,
                roster_generation: 4, members: [member, C],
            };
            let mut ends = identity.members.map(|own| {
                let mut session = PairSession::new(
                    identity, own, &[7; 32], own, 1_000, 1_000, Arc::downgrade(&live),
                ).unwrap();
                session.enable_route_sampling();
                session
            });
            let addresses = [41, 42].map(|port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
            let [left, right] = &mut ends;
            let probe = left.probe(1).unwrap();
            let answer = right.receive_probe(addresses[0], &probe, 2).unwrap().reply.unwrap();
            let confirm = left.receive_probe(addresses[1], &answer, 3).unwrap().reply.unwrap();
            let done = right.receive_probe(addresses[0], &confirm, 4).unwrap().reply.unwrap();
            left.receive_probe(addresses[1], &done, 5).unwrap();
            let (mut wire, mut plain) = ([0; 128], [0; 128]);
            let cutover = |sender: &mut PairSession, receiver: &mut PairSession, wire: &mut [u8], plain: &mut [u8]| {
                let n = sender.offer_direct(wire).unwrap();
                let Some(PairPacket::AcceptedOffer(offer)) = receiver.open(Transport::Hub, &wire[..n], plain)
                    else { panic!("lobby cutover offer declined") };
                let n = receiver.acknowledge_direct(offer, wire).unwrap();
                assert_eq!(sender.open(Transport::Hub, &wire[..n], plain), Some(PairPacket::DirectActive));
            };
            cutover(left, right, &mut wire, &mut plain);
            cutover(right, left, &mut wire, &mut plain);
            Self { ends, addresses, _live: live }
        }

        /// Two one-way flights at 7 ms per leg. The only sends here are
        /// what the real pair emits from the caller's feedback turn.
        fn feedback(&mut self, mut at: u64) {
            use crate::secure::{pair_session::{ACK_BYTES, PairPacket, STREAM_OVERHEAD}, pairs::Transport};

            for _ in 0..2 {
                let mut frames = [[0; STREAM_OVERHEAD]; 2];
                let sends: [bool; 2] = std::array::from_fn(|i| {
                    let Some((dst, size)) = self.ends[i].stream_ack(&mut frames[i], at) else { return false };
                    assert_eq!((dst, size), (self.addresses[i ^ 1], STREAM_OVERHEAD));
                    assert!(self.ends[i].note_route_stream_dispatch(&frames[i], at));
                    true
                });
                at += 7;
                for (i, sent) in sends.into_iter().enumerate() {
                    if sent {
                        assert_eq!(self.ends[i ^ 1].open_at(Transport::Direct(self.addresses[i]), &frames[i], &mut [0; ACK_BYTES], at),
                            Some(PairPacket::Stream(0)));
                    }
                }
            }
        }
    }

    type LobbyReportTrace = Vec<(u64, u16, u16)>;
    /// The native lobby sends fewer STREAM copies than reliable one-to-one
    /// frames. The delivery lane and its ACKs do not refresh the STREAM report.
    fn lobby_detour(omit_one_leg: bool, idle_carrier: bool) -> (Option<u64>, LobbyReportTrace) {
        use crate::secure::pair_delivery::Delivery;
        use super::super::{route_sample::StreamCarrier, RelayRouteEvidence, ROUTE_REQUEST_DETOUR, TICK_MS};

        const ONE_WAY_MS: u64 = 45;
        // Four copies in two seconds, with nonuniform gaps up to one second.
        const STREAM_AT: [u64; 4] = [11, 213, 559, 1559];
        // Thirteen reliable one-to-one sends in five seconds.
        const DATA_AT: [u64; 13] = [67, 308, 490, 710, 922, 1175, 1518, 2041, 2501, 2780, 3470, 3770, 4470];

        let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
        let mut idle = idle_carrier.then(|| [A, B].map(QuietLobbyLeg::new));
        let capable = if idle_carrier { 0b1111 } else { 0b111 };
        let evidence = RelayRouteEvidence { roster_generation: 4, capable, ..Default::default() };
        let mut ends: [StreamEnd; 2] = std::array::from_fn(|_| {
            let mut state = crate::secure::pair_stream::StreamState::default();
            state.enable_route_sampling();
            StreamEnd { state, relay: Default::default(), last_direct: None }
        });
        let mut data = [Delivery::new(), Delivery::new()];
        let mut reliable = Vec::<(u64, usize, u64, bool)>::new();
        let mut flights: Vec<Flight> = Vec::new();
        let mut report_trace = Vec::new();

        for now in 0..=10_000 {
            reliable.retain(|&(at, to, sequence, ack)| {
                if at != now { return true; }
                if ack {
                    assert!(data[to].acknowledge(sequence));
                } else {
                    assert!(data[to].receive(sequence, true));
                }
                false
            });
            let (due, rest): (Vec<_>, Vec<_>) = flights.drain(..).partition(|flight| flight.at == now);
            flights = rest;
            for flight in due {
                let end = &mut ends[flight.to];
                assert!(end.state.accepts(flight.sequence));
                end.state.commit_receive(flight.sequence, StreamCarrier::Direct, Some(now));
                end.state.direct.received(flight.sequence, flight.ackable, flight.ack, Some(now));
            }
            for (side, (end, lane)) in ends.iter_mut().zip(&mut data).enumerate() {
                let phase = now.saturating_sub(side as u64 * 43);
                if now >= side as u64 * 43 && DATA_AT.contains(&(phase % 5_000)) {
                    let sequence = lane.sent_through() + 1;
                    let frame = lane.reserve_direct(1).unwrap();
                    lane.sent(sequence, Some(frame));
                    reliable.push((now + ONE_WAY_MS, side ^ 1, sequence, false));
                }
                if let Some(ack) = lane.pending_ack() {
                    lane.ack_emitted();
                    reliable.push((now + ONE_WAY_MS, side ^ 1, ack, true));
                }
                if now >= side as u64 * 43 && STREAM_AT.contains(&(phase % 2_000)) {
                    stream_send(end, &mut flights, side ^ 1, (true, false, true), (now, ONE_WAY_MS));
                } else if end.state.direct.ack_due()
                    && end.last_direct.is_none_or(|last| now - last >= TICK_MS)
                {
                    stream_send(end, &mut flights, side ^ 1, (false, false, true), (now, ONE_WAY_MS));
                }
            }
            if now != 0 && now.is_multiple_of(MIN_INTERVAL_MS) {
                let mut chair = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
                // In the idle carrier arm the game's creator is not a
                // useful shortcut. Only C's two quiet legs can cut 90 ms.
                let chair_rtt = if idle_carrier { 80 } else { 14 };
                chair[1].srtt_ms = chair_rtt;
                chair[2].srtt_ms = chair_rtt;
                assert!(pool.observe_local_route_report(chair, 2_048, 0, now, now));
                if let Some(idle) = &mut idle {
                    for leg in idle.iter_mut() { leg.feedback(now - 100); }
                }
                for (side, (control, end)) in controls.iter_mut().zip(&ends).enumerate() {
                    let sample = end.state.sample(now).expect("lobby copies have current stream ACKs");
                    assert!(sample.leg.cost(sample.mean_ack_delay_ms).is_some(), "known ACK delay at {now}");
                    let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
                    // A partial report from B has an unknown A-B leg for one
                    // interval. All lobby traffic continues in this arm too.
                    if !(omit_one_leg && side == 1 && now == 6_000) {
                        legs[2 - side] = sample.leg;
                    }
                    if let Some(leg) = idle.as_ref().and_then(|idle| idle[side].ends[0].relay_stream_sample(now)) {
                        legs[3] = leg.leg;
                    }
                    report_trace.push((now, legs[2 - side].srtt_ms, sample.mean_ack_delay_ms));
                    let mut wire = [0; ROUTE_REPORT_V2_BYTES];
                    assert!(control.guest.seal_route_report_v2(
                        pool.consent(), legs, 2_048, sample.mean_ack_delay_ms,
                        sample.sampled_at_ms, now, &mut wire,
                    ).is_some());
                    assert!(pool.accept_route_report_v2(&mut control.hub, &wire, now));
                }
                if let Some(idle) = &idle {
                    let samples = idle.each_ref().map(|leg| leg.ends[1].relay_stream_sample(now));
                    if let [Some(a), Some(b)] = samples {
                        let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
                        legs[1] = a.leg;
                        legs[2] = b.leg;
                        let control = &mut controls[2];
                        let mut wire = [0; ROUTE_REPORT_V2_BYTES];
                        assert!(control.guest.seal_route_report_v2(
                            pool.consent(), legs, 2_048, 0, a.sampled_at_ms.max(b.sampled_at_ms), now, &mut wire,
                        ).is_some());
                        assert!(pool.accept_route_report_v2(&mut control.hub, &wire, now));
                    }
                }
            }
            if let Some(detour) = pool.relay_route_step(&evidence, now) {
                let carrier = if idle_carrier { C } else { CHAIR };
                assert_eq!((detour.action, detour.endpoints, detour.relay), (ROUTE_REQUEST_DETOUR, ENDPOINTS, carrier));
                assert!(data.iter().all(|lane| !lane.full()));
                return (Some(now), report_trace);
            }
        }
        (None, report_trace)
    }

    #[test]
    fn a_lobby_detours_with_one_unknown_report() {
        let steady = lobby_detour(false, false);
        assert_eq!(steady.0, Some(6_000), "{:?}", steady.1);
        let missing = lobby_detour(true, false);
        assert_eq!(missing.0, Some(8_000), "{:?}", missing.1);
    }

    #[test]
    fn a_lobby_can_detour_through_an_idle_member() {
        let run = lobby_detour(true, true);
        assert_eq!(run.0, Some(8_000), "{:?}", run.1);
    }
    /// The detour starts in the first seconds; the direct path changes here.
    const HEAL_AT: u64 = 16_000;

    #[test]
    fn a_healed_pair_leaves_its_detour_after_three_reports() {
        // One way: the rig's r5 (90 ms round trip healed to 14, legs 14 each)
        // and the first real run (160 ms healed to 10, legs 10 each). On the
        // third the members' mean ACK delay is above the healed round trip.
        for (slow, leg, delayed) in [(45, 7, false), (80, 5, false), (80, 2, true)] {
            let run = detour_run(leg, HEAL_AT + 20_000, |now, _| if now < HEAL_AT { slow } else { leg });
            assert!(run.detoured.is_some_and(|at| at < HEAL_AT), "{slow}/{leg}: the slow pair is detoured first");
            let after = run.returned.expect("the healed pair goes back to direct") - HEAL_AT;
            // Three reports of the healed path, each with its own sample.
            assert!((4_000..=8_000).contains(&after), "{slow}/{leg}: back to direct {after} ms after the heal");
            assert_eq!(run.absent, 0, "{slow}/{leg}: every report during the detour has the direct leg");
            assert!(run.delay_above_round_trip || !delayed, "{slow}/{leg}: the case has the delay above the round trip");
            assert!(run.again.is_none());
        }
    }

    #[test]
    fn a_flapping_direct_path_keeps_its_detour() {
        // After the heal the direct path is good for three seconds of every
        // eight: never for three reports in a row.
        let run = detour_run(5, HEAL_AT + 48_000, |now, _| {
            if now >= HEAL_AT && (now - HEAL_AT) % 8_000 < 3_000 { 5 } else { 80 }
        });
        assert!(run.detoured.is_some_and(|at| at < HEAL_AT));
        assert_eq!((run.returned, run.again), (None, None));
    }

    #[test]
    fn a_pair_back_on_direct_is_not_detoured_again_inside_the_start_limit() {
        // The direct path is slow again as soon as the pair is back on it.
        let run = detour_run(5, HEAL_AT + 60_000, |now, returned| {
            if now >= HEAL_AT && returned.is_none() { 5 } else { 80 }
        });
        let returned = run.returned.expect("the healed pair goes back to direct");
        let (again, relay) = run.again.expect("the slow pair is detoured again");
        assert!((30_000..=38_000).contains(&(again - returned)), "detoured again {} ms after the way back", again - returned);
        assert_eq!(relay, C, "a way back the chair asked for bars nobody");
    }

    #[test]
    fn a_receiver_delay_above_the_round_trip_costs_the_minimum() {
        let leg = RelayLegSample { srtt_ms: 10, ..RelayLegSample::default() };
        assert_eq!(leg.cost(14), Some(1));
        assert_eq!(leg.cost(10), Some(1));
        assert_eq!(leg.cost(4), Some(6));
        assert_eq!(leg.cost(MAX_ACK_DELAY_MS + 1), None, "an implausible delay is still no cost");
    }

    #[test]
    fn a_report_slot_without_a_carrier_leg_neither_counts_nor_restarts_the_run() {
        use super::super::{RelayRouteEvidence, ROUTE_REQUEST_DETOUR};
        let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
        let evidence = RelayRouteEvidence {
            roster_generation: 4, capable: 0b1111, ..RelayRouteEvidence::default()
        };
        // By roster index (chair 0, A 1, B 2, C 3): A-B is slow, both reach C fast.
        let path = [[0, 0, 0, 0], [0, 0, 90, 10], [0, 90, 0, 12], [0, 10, 12, 0]];
        let mut decided = Vec::new();
        for slot in 1..=4u64 {
            let now = slot * MIN_INTERVAL_MS;
            for (index, control) in controls.iter_mut().enumerate() {
                let own = index + 1;
                let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
                for (other, &rtt) in path[own].iter().enumerate() {
                    // In the second slot A has no sample of its leg to C.
                    if rtt != 0 && (slot, own, other) != (2, 1, 3) { legs[other].srtt_ms = rtt; }
                }
                let mut wire = [0; ROUTE_REPORT_V2_BYTES];
                assert_eq!(control.guest.seal_route_report_v2(
                    pool.consent(), legs, 2_048, 0, now, now, &mut wire,
                ), Some(wire.len()));
                assert!(pool.accept_route_report_v2(&mut control.hub, &wire, now));
            }
            decided.push(pool.relay_route_step(&evidence, now).map(|decision| (decision.action, decision.relay)));
        }
        // Three reports with the carrier measured, the unmeasured slot between them.
        assert_eq!(decided, [None, None, None, Some((ROUTE_REQUEST_DETOUR, C))]);
    }

    fn installed_room_grant_fixture(blocked: bool, legacy: Option<usize>) -> ([u8; 32], bool) {
        use sha2::{Digest, Sha256};
        use super::super::{GRANT_PAYLOAD, Installed, RelayRouteEvidence};
        let admission = legacy.map_or(0b111, |index| 0b111 & !(1 << index));
        let (mut pool, mut controls, _active) = fixture_with_admission(4, true, admission);
        let mut evidence = RelayRouteEvidence {
            roster_generation: 4, capable: 0b1111, ..Default::default()
        };
        evidence.proved = [0, 0b1000, 0b1000, 0b0110, 0, 0, 0, 0];
        if blocked {
            evidence.stranded[1] = 1 << 2;
            evidence.stranded[2] = 1 << 1;
        } else {
            evidence.proved[1] |= 1 << 2;
            evidence.proved[2] |= 1 << 1;
        }

        let mut decision = None;
        let slots = if blocked { 1 } else { 3 };
        let now = slots * MIN_INTERVAL_MS;
        for step in 1..=slots {
            let stamp = step * MIN_INTERVAL_MS;
            let slow = 90 + u16::try_from(step).unwrap() * 10;
            let path = [[0, 0, slow, 10], [0, slow, 0, 12], [0, 10, 12, 0]];
            for (index, sides) in controls.iter_mut().enumerate() {
                let legs = std::array::from_fn(|other| RelayLegSample {
                    srtt_ms: path[index].get(other).copied().unwrap_or_default(), ..Default::default()
                });
                let mut row = [0; ROUTE_REPORT_V2_BYTES];
                sides.guest.seal_route_report_v2(pool.consent(), legs, 2_048, 0, stamp, stamp, &mut row).unwrap();
                assert!(pool.accept_route_report_v2(&mut sides.hub, &row, stamp));
            }
            decision = pool.relay_route_step(&evidence, stamp);
        }
        let choice = decision.expect("room route qualified");
        assert_eq!((choice.endpoints, choice.relay), (ENDPOINTS, C));
        let slot = pool.allocate_room_route(&evidence, choice, now, &mut entropy).unwrap();
        let mut wire = [0; crate::secure::member_control::RELAY_GRANT_BYTES];
        for sides in &mut controls[..2] {
            let snapshot = consent(&pool, sides);
            assert_eq!(pool.seal_grant(slot, &mut sides.hub, &mut wire), Some(wire.len()));
            let (sequence, body) = sides.guest.open_relay_material(&wire).unwrap();
            let body: &[u8; GRANT_PAYLOAD] = &body;
            assert!(matches!(Installed::decode_for(&pool.roster, snapshot,
                (ROOM, pool.term, sides.guest.grant().member), body, None, true, sides.guest.member_admission()), Some(Installed::Endpoint(_))));
            sides.guest.commit_relay_material(sequence);
        }
        let mut sides = controls.pop().unwrap();
        let snapshot = consent(&pool, &mut sides);
        assert_eq!(pool.seal_grant(slot, &mut sides.hub, &mut wire), Some(wire.len()));
        let digest = Sha256::digest(wire).into();
        let mut forwarder = RelayForwarder::new(C);
        let nonce = forwarder.install_room_grant(&mut sides.guest, snapshot, &wire).unwrap();
        let reclaims = forwarder.room_grant_reclaims(&sides.guest, snapshot, nonce);
        let replay = forwarder.install_room_grant(&mut sides.guest, snapshot, &wire);
        assert!(replay.is_none(), "a replay did not install");

        assert!(forwarder.clear_room_grant(nonce));
        assert!(!forwarder.room_grant_reclaims(&sides.guest, snapshot, nonce));
        assert_eq!(pool.seal_grant(slot, &mut sides.hub, &mut wire), Some(wire.len()));
        assert!(forwarder.install_room_grant(&mut sides.guest, snapshot, &wire).is_none(),
            "a newer message carrying the old allocation did not reinstall");
        assert!(!forwarder.room_grant_reclaims(&sides.guest, snapshot, nonce));
        (digest, reclaims)
    }

    /// Ruling 1365, essential before optional: C, the blocked pair A-B's only usable helper, already
    /// carries four latency detours (every pair has a direct leg). The blocked pair returns one of them
    /// through the loss-free drain at once, and takes the freed place after the drain.
    #[test]
    fn a_blocked_pair_displaces_a_latency_detour_at_a_full_helper() {
        use super::super::{RelayRouteEvidence, ROUTE_REQUEST_DETOUR, ROUTE_RETURN_DIRECT, RETURN_DRAIN_MS};
        let (mut pool, mut controls, _active) = fixture_with_routing(8, true);
        // Roster indices: CHAIR 0, A 1, B 2, C 3, D 4; controls are A, B, C, D.
        let report = |pool: &mut AllocationPool, controls: &mut Vec<Controls>, stamp: u64| {
            // A and B have no leg to each other; D has no spare to carry anything.
            let path: [[u16; 5]; 4] = [[0, 0, 0, 10, 10], [0, 0, 0, 10, 10], [0, 10, 10, 0, 10], [0, 10, 10, 10, 0]];
            for (index, sides) in controls.iter_mut().enumerate() {
                let legs = std::array::from_fn(|other| RelayLegSample {
                    srtt_ms: path[index].get(other).copied().unwrap_or_default(), ..Default::default()
                });
                let spare = if index == 3 { 0 } else { 2_048 };
                let mut row = [0; ROUTE_REPORT_V2_BYTES];
                sides.guest.seal_route_report_v2(pool.consent(), legs, spare, 0, stamp, stamp, &mut row).unwrap();
                assert!(pool.accept_route_report_v2(&mut sides.hub, &row, stamp));
            }
        };
        let mut evidence = RelayRouteEvidence { roster_generation: 4, capable: 0b1_1111, ..Default::default() };
        evidence.proved = [0b1_0110, 0b1_1001, 0b1_1001, 0b1_0110, 0b0_1111, 0, 0, 0];
        evidence.stranded[1] = 1 << 2;
        evidence.stranded[2] = 1 << 1;
        // C's four places (the hard ceiling) all carry latency detours of pairs with a direct leg.
        let planted: Vec<(u8, [MemberId; 2])> = [[A, D], [B, D], [CHAIR, A], [CHAIR, B]].into_iter().map(|pair| {
            (pool.allocate_room_scope(pair, C, false, &mut entropy).expect("a latency detour on C"), pair)
        }).collect();
        evidence.forwarding[1] |= 1 << 4;
        evidence.forwarding[4] |= 1 << 1 | 1 << 2;
        evidence.forwarding[2] |= 1 << 4;

        let now = MIN_INTERVAL_MS;
        report(&mut pool, &mut controls, now);
        let decision = pool.relay_route_step(&evidence, now).expect("the blocked pair asks for a place");
        assert_eq!((decision.action, decision.relay), (ROUTE_RETURN_DIRECT, C), "a latency detour returns");
        let ends = planted.iter()
            .find(|&&(slot, _)| pool.allocation_serial(slot) == Some(decision.serial))
            .map(|&(_, pair)| pair)
            .expect("one of the four detours on C");
        assert_eq!(decision.endpoints, ends);
        let receipt = pool.return_room_route(ROOM, 1, 4, decision.serial, now).expect("returned");
        assert_eq!(receipt.kind, super::super::RELAY_RETURN_KIND, "the loss-free return drain, not a release");

        // After the drain the returned pair is direct and the blocked pair takes the place on C.
        // After the drain, and no sooner than the next report slot.
        let later = now + (RETURN_DRAIN_MS + 1).max(MIN_INTERVAL_MS);
        if ends == [A, D] { evidence.forwarding[1] &= !(1 << 4); evidence.forwarding[4] &= !(1 << 1); }
        if ends == [B, D] { evidence.forwarding[2] &= !(1 << 4); evidence.forwarding[4] &= !(1 << 2); }
        report(&mut pool, &mut controls, later);
        let decision = pool.relay_route_step(&evidence, later).expect("the blocked pair's route");
        assert_eq!((decision.action, decision.endpoints, decision.relay), (ROUTE_REQUEST_DETOUR, [A, B], C));
    }

    /// Ruling 1366 (rig rc-peak/rc-m8x2b on 3014190): the creator counts the grants it has dealt a helper
    /// since that helper's last report. C reports headroom for exactly two pairs; three blocked pairs need
    /// it; C is dealt two, and the third waits for C's next report instead of a grant C would refuse.
    #[test]
    fn the_creator_deals_a_helper_no_more_than_its_last_headroom_holds() {
        use super::super::{RelayRouteEvidence, ROUTE_REQUEST_DETOUR};
        const PAIR: u16 = (2 * 87_456_u32 / 32) as u16;
        let (mut pool, mut controls, _active) = fixture_with_routing(8, true);
        pool.set_peaks(87_456, 26_238);
        // Roster indices: CHAIR 0, A 1, B 2, C 3, D 4; controls are A, B, C, D. Only C reaches all three.
        let path: [[u16; 5]; 4] = [[0, 0, 0, 10, 0], [0, 0, 0, 10, 0], [0, 10, 10, 0, 10], [0, 0, 0, 10, 0]];
        let stamp = MIN_INTERVAL_MS;
        for (index, sides) in controls.iter_mut().enumerate() {
            let legs = std::array::from_fn(|other| RelayLegSample {
                srtt_ms: path[index].get(other).copied().unwrap_or_default(), ..Default::default()
            });
            let spare = if index == 2 { PAIR } else { 0 };
            let mut row = [0; ROUTE_REPORT_V2_BYTES];
            sides.guest.seal_route_report_v2(pool.consent(), legs, spare, 0, stamp, stamp, &mut row).unwrap();
            assert!(pool.accept_route_report_v2(&mut sides.hub, &row, stamp));
        }
        let mut evidence = RelayRouteEvidence { roster_generation: 4, capable: 0b1_1111, ..Default::default() };
        evidence.proved = [0, 0b0_1000, 0b0_1000, 0b1_0110, 0b0_1000, 0, 0, 0];
        evidence.stranded = [0, 0b1_0100, 0b1_0010, 0, 0b0_0110, 0, 0, 0];
        let now = stamp + 1;
        for expected in [[A, B], [A, D]] {
            let decision = pool.relay_route_step(&evidence, now).expect("a blocked pair asks for C");
            assert_eq!((decision.action, decision.endpoints, decision.relay), (ROUTE_REQUEST_DETOUR, expected, C));
            pool.allocate_room_route(&evidence, decision, now, &mut entropy).expect("dealt");
        }
        assert_eq!(pool.relay_route_step(&evidence, now), None,
            "C's last headroom holds two pairs: the third is not dealt before C reports again");
    }

    /// Rig co3 on 1221f1a: C's four places hold two blocked pairs and two latency detours, and its headroom
    /// beside them (a join tunnel and the two blocked pairs: 7 x 26,238 + 2 x 87,456 = 358,578 of 374,850 B)
    /// reports 508 units of 32 B. A third blocked pair would not fit there even with a place freed, so no
    /// latency detour is ended for it.
    #[test]
    fn a_detour_is_not_displaced_for_a_pair_that_would_not_fit_by_bytes() {
        use super::super::RelayRouteEvidence;
        let (mut pool, mut controls, _active) = fixture_with_routing(8, true);
        pool.set_peaks(87_456, 26_238);
        let headroom = ((374_850 - (7 * 26_238 + 2 * 87_456)) / 32) as u16;
        let path: [[u16; 5]; 4] = [[0, 0, 0, 10, 10], [0, 0, 0, 10, 10], [0, 10, 10, 0, 10], [0, 10, 10, 10, 0]];
        let stamp = MIN_INTERVAL_MS;
        for (index, sides) in controls.iter_mut().enumerate() {
            let legs = std::array::from_fn(|other| RelayLegSample {
                srtt_ms: path[index].get(other).copied().unwrap_or_default(), ..Default::default()
            });
            let spare = match index { 2 => headroom, 3 => 0, _ => 2_048 };
            let mut row = [0; ROUTE_REPORT_V2_BYTES];
            sides.guest.seal_route_report_v2(pool.consent(), legs, spare, 0, stamp, stamp, &mut row).unwrap();
            assert!(pool.accept_route_report_v2(&mut sides.hub, &row, stamp));
        }
        let mut evidence = RelayRouteEvidence { roster_generation: 4, capable: 0b1_1111, ..Default::default() };
        evidence.proved = [0b1_0110, 0b1_1001, 0b1_1001, 0b1_0110, 0b0_1111, 0, 0, 0];
        evidence.stranded[1] = 1 << 2;
        evidence.stranded[2] = 1 << 1;
        for (pair, blocked) in [([A, D], false), ([B, D], false), ([CHAIR, A], true), ([CHAIR, B], true)] {
            pool.allocate_room_scope(pair, C, blocked, &mut entropy).expect("C's four places");
        }
        evidence.forwarding[1] |= 1 << 4;
        evidence.forwarding[4] |= 1 << 1 | 1 << 2;
        evidence.forwarding[2] |= 1 << 4;
        assert_eq!(pool.relay_route_step(&evidence, stamp + 1), None,
            "no latency detour is ended for a pair that would not fit by bytes");
    }

    /// Mixed room (Ruling 1366 b): an older (0.3.1) helper reports its fixed willing value, the 16,384 cap.
    /// It still gets the detours it got in 0.3.1, and a 0.3.2 creator deals it no more than its old two
    /// places, whatever its value would read as in 32-byte units.
    #[test]
    fn an_older_helper_keeps_its_detours_and_its_two_places() {
        use super::super::{RelayRouteEvidence, ROUTE_REQUEST_DETOUR};
        let (mut pool, mut controls, _active) = fixture_with_routing(8, true);
        pool.set_peaks(87_456, 26_238);
        let path: [[u16; 5]; 4] = [[0, 0, 0, 10, 0], [0, 0, 0, 10, 0], [0, 10, 10, 0, 10], [0, 0, 0, 10, 0]];
        let stamp = MIN_INTERVAL_MS;
        for (index, sides) in controls.iter_mut().enumerate() {
            let legs = std::array::from_fn(|other| RelayLegSample {
                srtt_ms: path[index].get(other).copied().unwrap_or_default(), ..Default::default()
            });
            // The 0.3.1 products send u16::MAX when willing; the core caps it at 16,384.
            let spare = if index == 2 { u16::MAX } else { 0 };
            let mut row = [0; ROUTE_REPORT_V2_BYTES];
            sides.guest.seal_route_report_v2(pool.consent(), legs, spare, 0, stamp, stamp, &mut row).unwrap();
            assert!(pool.accept_route_report_v2(&mut sides.hub, &row, stamp));
        }
        let mut evidence = RelayRouteEvidence { roster_generation: 4, capable: 0b1_1111, ..Default::default() };
        evidence.proved = [0, 0b0_1000, 0b0_1000, 0b1_0110, 0b0_1000, 0, 0, 0];
        evidence.stranded = [0, 0b1_0100, 0b1_0010, 0, 0b0_0110, 0, 0, 0];
        let now = stamp + 1;
        for expected in [[A, B], [A, D]] {
            let decision = pool.relay_route_step(&evidence, now).expect("the older helper is still chosen");
            assert_eq!((decision.action, decision.endpoints, decision.relay), (ROUTE_REQUEST_DETOUR, expected, C));
            pool.allocate_room_route(&evidence, decision, now, &mut entropy).expect("dealt");
        }
        assert_eq!(pool.relay_route_step(&evidence, now), None, "an older helper keeps its two places");
    }

    /// Readers of 3d24340: the products pass the creator's own row a fixed willing value (16,384), which
    /// the creator would read as an older helper's (two places, no open-grant count). The creator's row
    /// carries its measured headroom instead, from the one helper allowance and the routes it carries.
    #[test]
    fn the_creators_own_row_carries_its_measured_headroom() {
        let (mut pool, _controls, _active) = fixture_with_routing(8, true);
        pool.set_peaks(87_456, 26_238);
        let legs = std::array::from_fn(|other| RelayLegSample {
            // Roster: CHAIR 0, A 1, B 2, C 3, D 4.
            srtt_ms: if (1..5).contains(&other) { 10 } else { 0 }, ..Default::default()
        });
        let chair = 0;
        let stamp = MIN_INTERVAL_MS;
        assert!(pool.observe_local_route_report(legs, 16_384, 0, stamp, stamp));
        let (_, row) = pool.sampled_route_row(chair, stamp).expect("the creator's row");
        assert_eq!(row.spare, (374_850 / 32) as u16, "an idle creator: the whole allowance");
        assert!(usize::from(row.spare) <= 374_850 / 32, "never read as an older helper's fixed value");
        for pair in [[A, B], [A, D], [B, D]] {
            pool.allocate_room_scope(pair, CHAIR, false, &mut entropy).expect("a detour on the creator");
        }
        let later = 2 * MIN_INTERVAL_MS;
        assert!(pool.observe_local_route_report(legs, 16_384, 0, later, later));
        let (_, row) = pool.sampled_route_row(chair, later).expect("the creator's row");
        assert_eq!(row.spare, ((374_850 - 3 * 87_456) / 32) as u16, "three carried pairs taken");
        // An unwilling creator still says so.
        let last = 3 * MIN_INTERVAL_MS;
        assert!(pool.observe_local_route_report(legs, 0, 0, last, last));
        assert_eq!(pool.sampled_route_row(chair, last).expect("the creator's row").1.spare, 0);
    }

    #[test]
    fn room_grant_reason_marks_only_a_blocked_pair_of_capable_members() {
        assert!(installed_room_grant_fixture(true, None).1, "blocked pair reclaims");
        assert!(!installed_room_grant_fixture(false, None).1, "latency detour leaves outside route in place");
    }

    #[test]
    fn room_grant_reason_keeps_the_legacy_frame_for_any_older_recipient() {
        for legacy in 0..3 {
            let (digest, reclaims) = installed_room_grant_fixture(true, Some(legacy));
            assert!(!reclaims, "an unspecified grant never reclaims");
            // SHA-256 of the intermediary frame sealed by 7b9d0c8 for these inputs.
            assert_eq!(digest, [
                0x2b, 0x53, 0x3e, 0x72, 0x86, 0x72, 0x55, 0x09, 0xb6, 0x57, 0xa9, 0xcc, 0x58, 0x37, 0x80, 0x88,
                0xab, 0xe6, 0xa0, 0x29, 0x02, 0x5e, 0x30, 0x8c, 0xa2, 0x6f, 0xf3, 0xb2, 0xd3, 0xcb, 0x2f, 0x76,
            ]);
        }
    }


    #[test]
    fn a_released_room_route_that_never_carried_is_not_granted_again_within_the_bar() {
        use super::super::RelayRouteEvidence;
        let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
        let now: u64 = 0;
        let delay = [0, 12, 47, 18];
        let path = [[0, 0, 0, 0], [0, 0, 90, 10], [0, 90, 0, 12], [0, 10, 12, 0]];
        for (index, control) in controls.iter_mut().enumerate() {
            let own = index + 1;
            let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
            for (other, &rtt) in path[own].iter().enumerate() {
                if rtt != 0 { legs[other].srtt_ms = rtt + delay[other]; }
            }
            let mut wire = [0; ROUTE_REPORT_V2_BYTES];
            assert_eq!(control.guest.seal_route_report_v2(
                pool.consent(), legs, 2_048, delay[own], now, now, &mut wire,
            ), Some(wire.len()));
            assert!(pool.accept_route_report_v2(&mut control.hub, &wire, now));
        }
        let mut stranded = RelayRouteEvidence {
            roster_generation: 4, capable: 0b1111, ..RelayRouteEvidence::default()
        };
        stranded.stranded[1] = 1 << 2;
        stranded.stranded[2] = 1 << 1;
        stranded.proved[1] = 1 << 3;
        stranded.proved[2] = 1 << 3;
        stranded.proved[3] = (1 << 1) | (1 << 2);
        let decision = pool.relay_route_step(&stranded, now).unwrap();
        assert_eq!(decision.relay, C);
        let slot = pool.allocate_room_route(&stranded, decision, now, &mut entropy).unwrap();
        let scope = pool.allocations[usize::from(slot)].as_ref().unwrap().scope;

        // The grant never proves, so the pair is never reported as forwarding.
        // Its endpoint gives the grant back.
        let route = endpoint(&pool, scope, A);
        let mut wire = [0; RELAY_RELEASE_BYTES];
        let a = &mut controls[0];
        assert_eq!(route.seal_release(&mut a.guest, now + 200, &mut wire), Some(wire.len()));
        assert!(pool.accept_release(&mut a.hub, &wire, now + 200).is_some());
        assert_eq!(pool.allocation_serial(slot), None);
        assert_eq!(pool.relay_route_step(&stranded, now + 400), None, "C is barred for this pair");
        assert_eq!(pool.relay_route_step(&stranded, now + 3_000), None);
    }

    #[test]
    fn a_lossy_detour_returns_after_three_loss_reports_and_never_on_one_stale_report() {
        use super::super::ROUTE_RETURN_DIRECT;
        for persistent in [false, true] {
            let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
            let slot = pool.allocate_room_scope(ENDPOINTS, CHAIR, false, &mut entropy).unwrap();
            let serial = pool.allocation_serial(slot).unwrap();
            let mut evidence = chair_carrier_evidence();
            evidence.forwarding[1] = 1 << 2;
            evidence.forwarding[2] = 1 << 1;

            for round in 0..3 {
                let now = round * MIN_INTERVAL_MS;
                let loss = if round == 0 || persistent { 5_000 } else { 0 };
                let pair = [leg(62, 0, loss), leg(62, 0, 0)];
                let room = carrier_legs([leg(15, 0, 0); 2]);
                assert!(pool.observe_local_route_report(room, 2_048, 0, now, now));
                submit_chair_pair_reports(&mut pool, &mut controls, pair, now);

                let decision = pool.relay_route_step(&evidence, now);
                if round == 2 && persistent {
                    let decision = decision.expect("three real pair losses must return to direct");
                    assert_eq!((decision.action, decision.endpoints, decision.relay, decision.serial),
                               (ROUTE_RETURN_DIRECT, ENDPOINTS, CHAIR, serial));
                    assert!(pool.allocations[usize::from(slot)].as_ref().unwrap().return_ready_at.is_none(),
                            "a lossy route cannot be released as a healthy return");
                } else {
                    assert_eq!(decision, None, "a single lost probe cannot end a detour");
                }
            }
        }
    }

    #[test]
    fn creator_pair_selects_another_proved_member_and_returns() {
        use super::super::RelayRouteEvidence;
        let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
        use crate::secure::pair_session::PairSession;
        for control in &mut controls {
            // Turn on the bit in the admitted fixture controls on both ends.
            control.hub.set_creator_links_for_fixture();
            control.guest.set_creator_links_for_fixture();
        }
        let mut evidence = RelayRouteEvidence {
            roster_generation: 4, capable: 0b1111, ..Default::default()
        };
        let pair = [CHAIR, A];
        let identity = PairIdentity {
            room: ROOM, pair: [6; 16], coordinator_generation: 1,
            roster_generation: pool.roster.generation(), members: pair,
        };
        let live = Arc::new(());
        let mut creator_pair = PairSession::new(identity, CHAIR, &[4; 32], [7; 16], 20_000, 10_000,
            Arc::downgrade(&live)).unwrap();
        let (mut serial, mut own_path) = (0, None);
        for round in 1..=6 {
            let now = round * MIN_INTERVAL_MS;
            let mut local = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
            let target = if round <= 3 { 140 } else { 12 };
            local[1].srtt_ms = target;
            local[2].srtt_ms = 18;
            let mut transport = local;
            // Reliable-transport RTT exists even when the creator never
            // proved the PAIR. It must not count as proof or endpoint cost.
            transport[1].srtt_ms = 800;
            assert!(pool.observe_local_route_report(transport, 2048, 0, now, now));
            for (control, legs) in controls.iter_mut().zip([[target, 0, 18, 0], [18, 18, 0, 0], [0; 4]]) {
                let mut samples = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
                for (sample, srtt_ms) in samples.iter_mut().zip(legs) { sample.srtt_ms = srtt_ms; }
                let mut wire = [0; ROUTE_REPORT_V2_BYTES];
                assert!(control.guest.seal_route_report_v2(
                    pool.consent(), samples, 2048, 0, now, now, &mut wire,
                ).is_some());
                assert!(pool.accept_route_report_v2(&mut control.hub, &wire, now));
            }
            if round == 1 {
                assert!(!pool.mutually_reported(0, 1, now),
                    "chair room RTT cannot prove the creator's PAIR leg");
            }
            assert!(pool.observe_creator_pair_report(local, 0, now, now));
            assert!(pool.mutually_reported(0, 1, now));
            let decision = pool.relay_route_step(&evidence, now);
            if round == 3 {
                let decision = decision.expect("the chair's slower pair gets a detour");
                assert_eq!((decision.action, decision.endpoints, decision.relay),
                    (super::super::ROUTE_REQUEST_DETOUR, pair, B));
                let slot = pool.allocate_room_route(&evidence, decision, now, &mut entropy).unwrap();
                serial = pool.allocation_serial(slot).unwrap();
                evidence.forwarding[0] = 1 << 1;
                evidence.forwarding[1] = 1 << 0;
                let path = pool.own_endpoint_path(slot, &mut creator_pair, now, &mut entropy).unwrap();
                assert!(pool.own_endpoint_path(slot, &mut creator_pair, now, &mut entropy).is_none(),
                    "the chair cannot reset the sending sequence of an issued path");
                own_path = Some(path);
            } else if round == 6 {
                let decision = decision.expect("the recovered chair pair returns");
                assert_eq!((decision.action, decision.endpoints, decision.serial),
                    (super::super::ROUTE_RETURN_DIRECT, pair, serial));
                let returned = pool.return_room_route(ROOM, 1, 4, serial, now).unwrap();
                let path = own_path.as_mut().unwrap();
                assert_eq!(path.begin_own_return_drain(&returned), Some(now + super::super::RETURN_DRAIN_MS));
                assert!(path.begin_own_return_drain(&returned).is_none());
                assert!(pool.release_own(serial, true, now + 1).is_some(),
                    "a subsequent confirmed loss ends the exact drain immediately");
                assert!(pool.release_own(serial, true, now + 1).is_none());
            } else {
                assert!(decision.is_none());
            }
        }
    }

    #[test]
    fn entry_qualification_without_carrier_churn() {
        use super::super::{RelayRouteEvidence, ROUTE_REQUEST_DETOUR};
        // When the chair is a carrier it competes with a guest. In the
        // other layout it is an endpoint. All costs come from fresh reports.
        for [endpoint, first] in [[CHAIR, B], [B, CHAIR]] {
            let endpoint_index = usize::from(endpoint[0] - CHAIR[0]);
            let first_index = usize::from(first[0] - CHAIR[0]);
            for (sums, spare, (grant_round, carrier), check_lost) in [
                ([(58, 61), (62, 58), (58, 59), (58, 59)], [2048; 4], (3, first), false),
                ([(58, 61), (62, 57), (62, 57), (62, 57)], [2048; 4], (3, first), false),
                ([(58, 61), (62, 56), (63, 56), (63, 56)], [2048; 4], (4, C), false),
                ([(58, 61), (58, 61), (58, 61), (58, 61)], [2048, 0, 0, 0], (4, C), false),
                ([(58, 61), (145, 144), (145, 144), (145, 144)], [2048; 4], (4, C), false),
                ([(58, 61), (62, 58), (60, 59), (60, 59)], [2048; 4], (3, first), true),
            ] {
                let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
                for control in &mut controls {
                    control.hub.set_creator_links_for_fixture();
                    control.guest.set_creator_links_for_fixture();
                }
                let mut endpoints = [endpoint, A];
                endpoints.sort_unstable();
                let evidence = RelayRouteEvidence {
                    roster_generation: 4, capable: 0b1111, ..Default::default()
                };
                for (index, (via_first, via_c)) in sums.into_iter().enumerate() {
                    let round = index + 1;
                    let now = round as u64 * MIN_INTERVAL_MS;
                    let mut rtts = [
                        [0, 185, 29, 30],
                        [185, 0, via_first - 29, via_c - 30],
                        [29, via_first - 29, 0, 0],
                        [30, via_c - 30, 0, 0],
                    ];
                    rtts.swap(0, endpoint_index);
                    for row in &mut rtts {
                        row.swap(0, endpoint_index);
                    }
                    let samples = rtts.map(|rtts| {
                        let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
                        for (sample, rtt) in legs.iter_mut().zip(rtts) {
                            sample.srtt_ms = rtt;
                        }
                        legs
                    });
                    let mut capacity = [2048; 4];
                    capacity[first_index] = spare[index];
                    assert!(pool.observe_local_route_report(samples[0], capacity[0], 0, now, now));
                    assert!(pool.observe_creator_pair_report(samples[0], 0, now, now));
                    for (member, control) in controls.iter_mut().enumerate() {
                        let mut wire = [0; ROUTE_REPORT_V2_BYTES];
                        assert!(control.guest.seal_route_report_v2(
                            pool.consent(), samples[member + 1], capacity[member + 1], 0, now, now, &mut wire,
                        ).is_some());
                        assert!(pool.accept_route_report_v2(&mut control.hub, &wire, now));
                    }
                    let decision = pool.relay_route_step(&evidence, now);
                    if round == grant_round {
                        let decision = decision.expect("three qualifying reports grant the selected carrier");
                        assert_eq!((decision.action, decision.endpoints, decision.relay),
                            (ROUTE_REQUEST_DETOUR, endpoints, carrier));
                        let mut current = evidence;
                        if check_lost {
                            current.capable &= !(1 << (carrier[0] - CHAIR[0]));
                        }
                        let slot = pool.allocate_room_route(&current, decision, now, &mut entropy);
                        assert_eq!(slot.is_none(), check_lost);
                        break;
                    }
                    assert_eq!(decision, None, "no grant before round {grant_round} (round {round})");
                }
            }
        }
    }

    #[test]
    fn creator_pool_consent_opens_the_same_proved_stream_as_guest_consent() {
        use crate::secure::{pair_session::{PairPacket, PairSession}, pairs::Transport, relay::MAX_FRAME};
        use std::net::{Ipv4Addr, SocketAddrV4};

        let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
        let [guest, carrier, ..] = controls.as_mut_slice() else { unreachable!() };
        guest.hub.set_creator_links_for_fixture();
        guest.guest.set_creator_links_for_fixture();
        let roster = pool.roster;
        let live = Arc::new(());
        let make_pair = |members: [MemberId; 2], nonce| {
            let id = PairIdentity { room: ROOM, pair: [nonce; 16], coordinator_generation: 1,
                roster_generation: roster.generation(), members };
            members.map(|member| PairSession::new(id, member, &[nonce; 32], member,
                1_000, 1_000, Arc::downgrade(&live)).unwrap())
        };
        let [mut chair, mut peer] = make_pair([CHAIR, A], 7);
        chair.mark_creator_pair();
        peer.mark_creator_pair();
        let [mut chair_leg, mut to_chair] = make_pair([CHAIR, B], 8);
        let [mut peer_leg, mut to_peer] = make_pair([A, B], 9);
        let [from, to, via] = [21, 22, 23].map(|port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        let direct = |left: &mut PairSession, right: &mut PairSession, addr| {
            let hello = left.probe(1).unwrap();
            let answer = right.receive_probe(addr, &hello, 2).unwrap().reply.unwrap();
            let confirm = left.receive_probe(via, &answer, 3).unwrap().reply.unwrap();
            let done = right.receive_probe(addr, &confirm, 4).unwrap().reply.unwrap();
            left.receive_probe(via, &done, 5).unwrap();
            let cutover = |sender: &mut PairSession, receiver: &mut PairSession| {
                let (mut wire, mut plain) = ([0; 128], [0; 64]);
                let n = sender.offer_direct(&mut wire).unwrap();
                let Some(PairPacket::AcceptedOffer(offer)) = receiver.open(Transport::Hub, &wire[..n], &mut plain)
                    else { panic!("cutover offer declined") };
                let n = receiver.acknowledge_direct(offer, &mut wire).unwrap();
                assert_eq!(sender.open(Transport::Hub, &wire[..n], &mut plain), Some(PairPacket::DirectActive));
            };
            cutover(left, right);
            cutover(right, left);
        };
        direct(&mut chair_leg, &mut to_chair, from);
        direct(&mut peer_leg, &mut to_peer, to);
        let (chair_leg, peer_leg) = (chair_leg.relay_leg().unwrap(), peer_leg.relay_leg().unwrap());
        let legs = [to_chair.relay_leg().unwrap(), to_peer.relay_leg().unwrap()];

        let chair_consent = pool.consent();
        let peer_consent = consent(&pool, guest);
        let carrier_consent = consent(&pool, carrier);
        let slot = pool.allocate_room_scope([CHAIR, A], B, false, &mut entropy).unwrap();
        let mut chair_path = pool.own_endpoint_path(slot, &mut chair, 10, &mut entropy).unwrap();
        let mut grant = [0; crate::secure::member_control::RELAY_GRANT_BYTES];
        pool.seal_grant(slot, &mut guest.hub, &mut grant).unwrap();
        let mut peer_path = peer.open_relay_grant(&mut guest.guest, peer_consent, &grant, 10, &mut entropy).unwrap();
        pool.seal_grant(slot, &mut carrier.hub, &mut grant).unwrap();
        let mut forwarder = RelayForwarder::new(B);
        let nonce = forwarder.install_room_grant(&mut carrier.guest, carrier_consent, &grant).unwrap();

        let (mut out, mut routed, mut scratch) = ([0; MAX_FRAME], [0; MAX_FRAME], [0; MAX_FRAME]);
        let (_, mut size) = chair_path.prove((&roster, chair_consent), chair_leg, 11, &mut out).unwrap();
        for flight in 0..4 {
            let (src, dst, path, state, leg) = if flight % 2 == 0 {
                (from, to, &mut peer_path, (&roster, peer_consent), peer_leg)
            } else {
                (to, from, &mut chair_path, (&roster, chair_consent), chair_leg)
            };
            assert!(forwarder.receive_room((&roster, carrier_consent), legs, src, &out[..size]));
            let n = forwarder.dispatch_room(nonce, (&roster, carrier_consent), legs, 12 + flight, &mut scratch, |ep, frame| {
                assert_eq!(ep, dst);
                routed[..frame.len()].copy_from_slice(frame);
                true
            }).unwrap();
            let reply = path.open_proof(state, leg, (via, &routed[..n]), 12 + flight, &mut out).unwrap();
            if flight < 3 { size = reply.unwrap(); } else { assert!(reply.is_none()); }
        }
        assert!(chair_path.proved() && peer_path.proved());

        let old_roster = Roster::new(roster.generation() - 1, CHAIR, [CHAIR, A, B, C, [0; 16], [0; 16], [0; 16], [0; 16]]).unwrap();
        let stale = AllocationPool::new(old_roster, ROOM, 1, 4).unwrap().consent();
        assert!(chair_path.seal_stream(&mut chair, (&roster, stale), chair_leg, b"copy", 20, &mut out).is_none());
        assert!(peer_path.seal_stream(&mut peer, (&roster, stale), peer_leg, b"copy", 20, &mut out).is_none());

        chair_path.heard_for_fixture();
        let (_, n) = chair_path.seal_stream(&mut chair, (&roster, chair_consent), chair_leg, b"copy", 20, &mut out).unwrap();
        let mut forward = |src, dst, size, now, wire: &[u8], routed: &mut [u8]| {
            forwarder.forward_room_stream((&roster, carrier_consent), legs, (src, &wire[..size]), now, &mut scratch, |ep, frame| {
                assert_eq!(ep, dst);
                routed[..frame.len()].copy_from_slice(frame);
                true
            }).unwrap()
        };
        let n = forward(from, to, n, 21, &out, &mut routed);
        let (mut inner, mut plain) = ([0; MAX_FRAME], [0; MAX_FRAME]);
        assert_eq!(peer_path.open_stream(&mut peer, (&roster, stale), peer_leg, (via, &routed[..n], 22),
            (&mut inner, &mut plain)), None);
        assert_eq!(peer_path.open_stream(&mut peer, (&roster, peer_consent), peer_leg, (via, &routed[..n], 22),
            (&mut inner, &mut plain)), Some(4));
        assert_eq!(&plain[..4], b"copy");
        let (_, n) = peer_path.stream_ack(&mut peer, (&roster, peer_consent), peer_leg, 23, &mut out).unwrap();
        let n = forward(to, from, n, 24, &out, &mut routed);
        assert_eq!(chair_path.open_stream(&mut chair, (&roster, stale), chair_leg, (via, &routed[..n], 25),
            (&mut inner, &mut plain)), None);
        assert_eq!(chair_path.open_stream(&mut chair, (&roster, chair_consent), chair_leg, (via, &routed[..n], 25),
            (&mut inner, &mut plain)), Some(0));
    }

    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Heard { BothNew, LostAnnouncement, LostAnswer, OlderFarEnd, OlderSilent, Replaced }

    /// Ruling 1345 (R34): an end sends game data over a new route only once it
    /// has heard the far end there; until then its copies keep the old way
    /// (seal declines), so none is dropped by a far end that is not proved yet.
    #[test]
    fn a_new_route_carries_game_data_only_after_each_end_heard_the_other() {
        use crate::secure::{pair_session::{PairPacket, PairSession}, pairs::Transport, relay::{MAX_FRAME, MAX_INNER, TICK_MS}};
        use std::net::{Ipv4Addr, SocketAddrV4};

        let cases = [Heard::BothNew, Heard::LostAnnouncement, Heard::LostAnswer, Heard::OlderFarEnd,
                     Heard::OlderSilent, Heard::Replaced];
        for (starter, case) in cases.into_iter().flat_map(|case| [(0, case), (1, case)]) {
            let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
            let [guest, carrier, ..] = controls.as_mut_slice() else { unreachable!() };
            guest.hub.set_creator_links_for_fixture();
            guest.guest.set_creator_links_for_fixture();
            let roster = pool.roster;
            let live = Arc::new(());
            let make_pair = |members: [MemberId; 2], nonce| {
                let id = PairIdentity { room: ROOM, pair: [nonce; 16], coordinator_generation: 1,
                    roster_generation: roster.generation(), members };
                members.map(|member| PairSession::new(id, member, &[nonce; 32], member,
                    1_000, 1_000, Arc::downgrade(&live)).unwrap())
            };
            let [mut chair, mut peer] = make_pair([CHAIR, A], 7);
            chair.mark_creator_pair();
            peer.mark_creator_pair();
            let [mut chair_leg, mut to_chair] = make_pair([CHAIR, B], 8);
            let [mut peer_leg, mut to_peer] = make_pair([A, B], 9);
            let [from, to, via] = [21, 22, 23].map(|port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
            let direct = |left: &mut PairSession, right: &mut PairSession, addr| {
                let hello = left.probe(1).unwrap();
                let answer = right.receive_probe(addr, &hello, 2).unwrap().reply.unwrap();
                let confirm = left.receive_probe(via, &answer, 3).unwrap().reply.unwrap();
                let done = right.receive_probe(addr, &confirm, 4).unwrap().reply.unwrap();
                left.receive_probe(via, &done, 5).unwrap();
                let cutover = |sender: &mut PairSession, receiver: &mut PairSession| {
                    let (mut wire, mut plain) = ([0; 128], [0; 64]);
                    let n = sender.offer_direct(&mut wire).unwrap();
                    let Some(PairPacket::AcceptedOffer(offer)) = receiver.open(Transport::Hub, &wire[..n], &mut plain)
                        else { panic!("cutover offer declined") };
                    let n = receiver.acknowledge_direct(offer, &mut wire).unwrap();
                    assert_eq!(sender.open(Transport::Hub, &wire[..n], &mut plain), Some(PairPacket::DirectActive));
                };
                cutover(left, right);
                cutover(right, left);
            };
            direct(&mut chair_leg, &mut to_chair, from);
            direct(&mut peer_leg, &mut to_peer, to);
            let ends = [chair_leg.relay_leg().unwrap(), peer_leg.relay_leg().unwrap()];
            let legs = [to_chair.relay_leg().unwrap(), to_peer.relay_leg().unwrap()];
            let addresses = [from, to];
            let states = [(&roster, pool.consent()), (&roster, consent(&pool, guest))];
            let carrier_consent = consent(&pool, carrier);
            let mut forwarder = RelayForwarder::new(B);
            let mut sessions = [chair, peer];

            // One stream frame from end `at` through B; what the far end opened, if anything.
            let deliver = |forwarder: &mut RelayForwarder, paths: &mut [EndpointPath; 2],
                           sessions: &mut [PairSession; 2], at: usize, wire: &[u8], now: u64| {
                let (mut inner, mut plain) = ([0; MAX_INNER], [0; MAX_FRAME]);
                let mut routed = [0; MAX_FRAME];
                let mut scratch = [0; MAX_FRAME];
                let n = forwarder.forward_room_stream((&roster, carrier_consent), legs, (addresses[at], wire), now,
                    &mut scratch, |_, frame| { routed[..frame.len()].copy_from_slice(frame); true })?;
                let far = at ^ 1;
                paths[far].open_stream(&mut sessions[far], states[far], ends[far], (via, &routed[..n], now),
                    (&mut inner, &mut plain))
            };

            // Replaced: the route is taken away while one end is proved and still unheard (its copies kept the
            // old way all along), and a new grant for the pair starts unheard at both ends.
            let rounds = if case == Heard::Replaced { 2 } else { 1 };
            let mut old: Option<(usize, [u8; 16])> = None;
            for round in 0..rounds {
                let base = 1_000 * round as u64;
                if let Some((slot, nonce)) = old.take() {
                    assert!(pool.release(pool.allocation_serial(slot as u8).unwrap()));
                    assert!(forwarder.clear_room_grant(nonce));
                }
                let slot = pool.allocate_room_scope([CHAIR, A], B, false, &mut entropy).unwrap();
                let chair_path = pool.own_endpoint_path(slot, &mut sessions[0], base + 10, &mut entropy).unwrap();
                let mut grant = [0; crate::secure::member_control::RELAY_GRANT_BYTES];
                pool.seal_grant(slot, &mut guest.hub, &mut grant).unwrap();
                let peer_path = sessions[1].open_relay_grant(&mut guest.guest, states[1].1, &grant, base + 10, &mut entropy)
                    .unwrap();
                pool.seal_grant(slot, &mut carrier.hub, &mut grant).unwrap();
                let nonce = forwarder.install_room_grant(&mut carrier.guest, carrier_consent, &grant).unwrap();
                old = Some((usize::from(slot), nonce));
                let mut paths = [chair_path, peer_path];

                // The proof, started by `starter`. After flight 2 the receiving end is proved and the other is not.
                let mut out = [0; MAX_FRAME];
                let (_, mut size) = paths[starter].prove(states[starter], ends[starter], base + 11, &mut out).unwrap();
                let mut sender = starter;
                let mut declined = 0;
                let mut proved_first = None;
                for flight in 0..8_u64 {
                    let receiver = sender ^ 1;
                    assert!(forwarder.receive_room((&roster, carrier_consent), legs, addresses[sender], &out[..size]));
                    let mut routed = [0; MAX_FRAME];
                    let mut scratch = [0; MAX_FRAME];
                    let n = forwarder.dispatch_room(nonce, (&roster, carrier_consent), legs, base + 12 + flight,
                        &mut scratch, |_, frame| { routed[..frame.len()].copy_from_slice(frame); true }).unwrap();
                    let reply = paths[receiver].open_proof(states[receiver], ends[receiver], (via, &routed[..n]),
                        base + 12 + flight, &mut out).unwrap();
                    if proved_first.is_none() && paths[0].proved() != paths[1].proved() {
                        // One end is proved and the other is not yet.
                        let first = usize::from(paths[1].proved());
                        proved_first = Some(first);
                        // Three passes of three copies: none goes over the route; each keeps the old way.
                        for pass in 0..3 {
                            let now = base + 100 + pass * TICK_MS;
                            for _ in 0..3 {
                                let mut wire = [0; MAX_FRAME];
                                if paths[first].seal_stream(&mut sessions[first], states[first], ends[first], b"game",
                                    now, &mut wire).is_none() {
                                    declined += 1;
                                } else {
                                    panic!("{case:?} starter {starter}: a copy went over the route before the far end was heard");
                                }
                            }
                            // The proved end announces itself; the unproved far end cannot open it yet.
                            let mut wire = [0; MAX_FRAME];
                            let (_, len) = paths[first].stream_ack(&mut sessions[first], states[first], ends[first], now,
                                &mut wire).expect("a proved end announces itself once per pass");
                            assert_eq!(deliver(&mut forwarder, &mut paths, &mut sessions, first, &wire[..len], now), None);
                        }
                    }
                    if case == Heard::Replaced && round == 0 && proved_first.is_some() {
                        break; // taken away here: nothing went over it, nothing is left half open
                    }
                    // The exchange ends when an end has nothing more to send.
                    let Some(next) = reply else { break };
                    size = next;
                    sender = receiver;
                }
                assert_eq!(declined, 9);
                if case == Heard::Replaced && round == 0 {
                    continue;
                }
                assert!(paths[0].proved() && paths[1].proved());
                let first = proved_first.expect("one end is proved before the other");
                let late = first ^ 1;

                let mut now = base + 400;
                let mut wire = [0; MAX_FRAME];
                let announce = |paths: &mut [EndpointPath; 2], sessions: &mut [PairSession; 2], at: u64| {
                    let mut wire = [0; MAX_FRAME];
                    let (_, len) = paths[first].stream_ack(&mut sessions[first], states[first], ends[first], at,
                        &mut wire).expect("announced on every pass until heard");
                    (wire, len)
                };
                match case {
                    Heard::BothNew | Heard::LostAnnouncement | Heard::LostAnswer | Heard::Replaced => {
                        let (sent, len) = announce(&mut paths, &mut sessions, now);
                        if case == Heard::LostAnnouncement {
                            now += TICK_MS; // lost on the way: the next pass announces again
                            let (again, len) = announce(&mut paths, &mut sessions, now);
                            assert_eq!(deliver(&mut forwarder, &mut paths, &mut sessions, first, &again[..len], now), Some(0));
                        } else {
                            assert_eq!(deliver(&mut forwarder, &mut paths, &mut sessions, first, &sent[..len], now), Some(0));
                        }
                        // The late end heard the first; its answer is due.
                        now += TICK_MS;
                        let (_, len) = paths[late].stream_ack(&mut sessions[late], states[late], ends[late], now,
                            &mut wire).expect("the late end answers");
                        if case == Heard::LostAnswer {
                            // The answer is lost: the first end announces again, and the answer is due again.
                            now += TICK_MS;
                            let (again, n) = announce(&mut paths, &mut sessions, now);
                            assert_eq!(deliver(&mut forwarder, &mut paths, &mut sessions, first, &again[..n], now), Some(0));
                            now += TICK_MS;
                            let (_, len) = paths[late].stream_ack(&mut sessions[late], states[late], ends[late], now,
                                &mut wire).expect("the late end answers again");
                            assert_eq!(deliver(&mut forwarder, &mut paths, &mut sessions, late, &wire[..len], now), Some(0));
                        } else {
                            assert_eq!(deliver(&mut forwarder, &mut paths, &mut sessions, late, &wire[..len], now), Some(0));
                        }
                    }
                    Heard::OlderFarEnd => {
                        // A 0.3.0/0.3.1 end announces nothing and sends game data once its end is proved.
                        paths[late].heard_for_fixture();
                        let (_, len) = paths[late].seal_stream(&mut sessions[late], states[late], ends[late], b"older",
                            now, &mut wire).unwrap();
                        assert_eq!(deliver(&mut forwarder, &mut paths, &mut sessions, late, &wire[..len], now), Some(5));
                    }
                    Heard::OlderSilent => {
                        // An older end that sends nothing: the first end's copies keep the old way, every pass.
                        for pass in 0..10 {
                            let at = now + pass * TICK_MS;
                            assert!(paths[first].seal_stream(&mut sessions[first], states[first], ends[first], b"game",
                                at, &mut wire).is_none());
                            let _ = announce(&mut paths, &mut sessions, at); // its announcements reach an end that never answers
                        }
                        continue;
                    }
                }
                // Both ways open now: every copy arrives.
                now += TICK_MS;
                for end in [first, late] {
                    for copy in 0..3_u8 {
                        let (_, len) = paths[end].seal_stream(&mut sessions[end], states[end], ends[end], &[copy + 1; 4],
                            now, &mut wire).unwrap_or_else(|| panic!("{case:?}: end {end} still declines"));
                        assert_eq!(deliver(&mut forwarder, &mut paths, &mut sessions, end, &wire[..len], now), Some(4));
                    }
                }
            }
        }
    }

    fn leg(srtt_ms: u16, rttvar_ms: u16, loss_basis_points: u16) -> RelayLegSample {
        RelayLegSample { srtt_ms, rttvar_ms, loss_basis_points }
    }

    fn carrier_legs(legs: [RelayLegSample; 2]) -> [RelayLegSample; MAX_ROOM_MEMBERS] {
        let mut row = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
        row[1..3].copy_from_slice(&legs);
        row
    }

    fn chair_carrier_evidence() -> super::super::RelayRouteEvidence {
        super::super::RelayRouteEvidence {
            roster_generation: 4, capable: 0b0111, ..Default::default()
        }
    }

    fn submit_chair_pair_reports(
        pool: &mut AllocationPool, controls: &mut [Controls], pair: [RelayLegSample; 2], now: u64,
    ) {
        // Guest ACK delay contributes to the creator's pair RTT. A slow ACK
        // is not transit, and the reciprocal guest sample is still used.
        assert!(pool.observe_creator_pair_report(carrier_legs(pair), 0, now, now));
        for (reporter, remote) in [(0, 2), (1, 1)] {
            let control = &mut controls[reporter];
            let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
            legs[0].srtt_ms = 12;
            legs[remote].srtt_ms = 110;
            let mut sealed = [0; ROUTE_REPORT_V2_BYTES];
            assert_eq!(control.guest.seal_route_report_v2(
                pool.consent(), legs, 2_048, 50, now, now, &mut sealed,
            ), Some(sealed.len()));
            assert!(pool.accept_route_report_v2(&mut control.hub, &sealed, now));
        }
    }

    #[test]
    fn chair_detour_uses_datagram_cost_and_ignores_enet_loss() {
        // Normalised A–B costs 60 ms. The pair rows make the creator legs
        // 12 ms each, enough for the existing threshold; the ENet rows do not.
        for room in [[leg(15, 0, 300); 2], [leg(15, 45, 0); 2]] {
            let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
            let mut evidence = chair_carrier_evidence();
            for round in 0..6 {
                let now = round * MIN_INTERVAL_MS;
                assert!(pool.observe_local_route_report(carrier_legs(room), 2_048, 0, now, now));
                submit_chair_pair_reports(&mut pool, &mut controls, [leg(62, 0, 0); 2], now);
                let decision = pool.relay_route_step(&evidence, now);
                if round == 2 {
                    let decision = decision.expect("fresh low-delay pair legs qualify the creator");
                    assert_eq!((decision.action, decision.endpoints, decision.relay),
                               (super::super::ROUTE_REQUEST_DETOUR, ENDPOINTS, CHAIR));
                    assert!(pool.allocate_room_route(&evidence, decision, now, &mut entropy).is_some());
                    evidence.forwarding[1] = 1 << 2;
                    evidence.forwarding[2] = 1 << 1;
                } else {
                    assert_eq!(decision, None);
                }
            }
        }
    }

    /// Ruling 1344 point 1: while A or B reaches the creator through a helper
    /// or volunteer, the creator is never their latency detour, either way.
    /// The same rows choose the creator at round 2 without the mark (above).
    #[test]
    fn a_carried_seat_never_gets_the_creator_as_its_detour() {
        for carried in [A, B] {
            let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
            let evidence = chair_carrier_evidence();
            for round in 0..6 {
                let now = round * MIN_INTERVAL_MS;
                assert!(pool.observe_local_route_report(carrier_legs([leg(15, 0, 0); 2]), 2_048, 0, now, now));
                submit_chair_pair_reports(&mut pool, &mut controls, [leg(62, 0, 0); 2], now);
                assert!(pool.set_carried_creator_members(ROOM, 1, &[carried]));
                let decision = pool.relay_route_step(&evidence, now);
                assert!(decision.is_none_or(|decision| decision.relay != CHAIR), "round {round}: {decision:?}");
                assert!(pool.set_carried_creator_members(ROOM, 1, &[]));
            }
        }
        // Unmarked, the same rows still choose the creator (direct and room ways unchanged).
        let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
        let evidence = chair_carrier_evidence();
        let mut chosen = None;
        for round in 0..6 {
            let now = round * MIN_INTERVAL_MS;
            assert!(pool.observe_local_route_report(carrier_legs([leg(15, 0, 0); 2]), 2_048, 0, now, now));
            submit_chair_pair_reports(&mut pool, &mut controls, [leg(62, 0, 0); 2], now);
            chosen = chosen.or(pool.relay_route_step(&evidence, now).map(|decision| decision.relay));
        }
        assert_eq!(chosen, Some(CHAIR));
    }

    /// One report round of a room of the creator, A and B: the creator's pair
    /// row (its mean ACK delay, its legs to A and B), then A's and B's own
    /// rows (the leg to the creator, the leg to the other guest).
    type RoomRows = ((u16, [RelayLegSample; 2]), [[RelayLegSample; 2]; 2]);

    const NO_LOSS_FIGURE: u16 = super::super::route_sample::UNKNOWN_LOSS;

    /// The same rows in every round: `between` ms round trip on the guests'
    /// direct leg and 15 ms on each creator leg, every lane with one probe
    /// per report, so no row carries a variance.
    fn probed_room(between: u16) -> RoomRows {
        ((0, [leg(15, 0, 0); 2]), [[leg(15, 0, NO_LOSS_FIGURE), leg(between, 0, NO_LOSS_FIGURE)]; 2])
    }

    /// One round every report interval. What the creator decided in each.
    fn chair_room_decisions(rounds: &[RoomRows]) -> Vec<Option<u32>> {
        let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
        let mut evidence = chair_carrier_evidence();
        let mut granted = None;
        rounds.iter().enumerate().map(|(round, &((creator_delay, creator), guests))| {
            let now = round as u64 * MIN_INTERVAL_MS;
            assert!(pool.observe_local_route_report(carrier_legs([leg(21, 4, 110); 2]), 2_048, 0, now, now));
            assert!(pool.observe_creator_pair_report(carrier_legs(creator), creator_delay, now, now));
            for (reporter, remote) in [(0, 2), (1, 1)] {
                let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
                (legs[0], legs[remote]) = (guests[reporter][0], guests[reporter][1]);
                let mut sealed = [0; ROUTE_REPORT_V2_BYTES];
                assert_eq!(controls[reporter].guest.seal_route_report_v2(
                    pool.consent(), legs, 2_048, 0, now, now, &mut sealed,
                ), Some(sealed.len()));
                assert!(pool.accept_route_report_v2(&mut controls[reporter].hub, &sealed, now));
            }
            let decision = pool.relay_route_step(&evidence, now)?;
            assert_eq!((decision.endpoints, decision.relay), (ENDPOINTS, CHAIR));
            if decision.action == super::super::ROUTE_REQUEST_DETOUR {
                let slot = pool.allocate_room_route(&evidence, decision, now, &mut entropy).unwrap();
                granted = pool.allocation_serial(slot);
                evidence.forwarding[1] = 1 << 2;
                evidence.forwarding[2] = 1 << 1;
            } else {
                assert!(pool.release(granted.take().unwrap()));
                evidence.forwarding = [0; MAX_ROOM_MEMBERS];
            }
            Some(decision.action)
        }).collect()
    }

    const DETOUR: Option<u32> = Some(super::super::ROUTE_REQUEST_DETOUR);
    const RETURN: Option<u32> = Some(super::super::ROUTE_RETURN_DIRECT);

    /// Ruling 1273, the rows of the S1 return (route trace of 2026-12-29):
    /// the guests' game streams to a creator that acknowledges at its own
    /// pace gave their creator legs a variance of 8 to 26 ms, while the
    /// detoured direct leg, with one probe per report, had none measured.
    #[test]
    fn a_chair_detour_is_not_ended_by_jitter_that_the_direct_leg_was_never_measured_for() {
        let unmeasured = |round_trip| leg(round_trip, 0, NO_LOSS_FIGURE);
        let traced: [RoomRows; 3] = [
            ((28, [leg(15, 0, 0); 2]), [[leg(48, 22, 0), unmeasured(92)], [leg(39, 26, 0), unmeasured(94)]]),
            ((17, [leg(15, 0, 0); 2]), [[leg(34, 19, 0), unmeasured(104)], [leg(35, 21, 0), unmeasured(90)]]),
            ((13, [leg(18, 0, 0), leg(15, 0, 0)]), [[leg(28, 8, 0), unmeasured(93)], [leg(35, 21, 0), unmeasured(90)]]),
        ];
        let mut rounds = vec![probed_room(95); 3];
        rounds.extend(traced);
        rounds.extend(traced);
        assert_eq!(chair_room_decisions(&rounds), [None, None, DETOUR, None, None, None, None, None, None]);

        // The same with frames twice as long: twice the hold and its variance.
        let slow_frames = ((40, [leg(15, 0, 0); 2]), [[leg(75, 44, 0), unmeasured(110)], [leg(70, 50, 0), unmeasured(96)]]);
        let mut rounds = vec![probed_room(95); 3];
        rounds.extend([slow_frames; 5]);
        assert_eq!(chair_room_decisions(&rounds)[3..], [None; 5]);
    }

    #[test]
    fn a_chair_detour_still_ends_when_direct_heals_or_a_leg_becomes_worse() {
        let ends_at_the_third = |worse: RoomRows| {
            let mut rounds = vec![probed_room(95); 3];
            rounds.extend([worse; 3]);
            assert_eq!(chair_room_decisions(&rounds), [None, None, DETOUR, None, None, RETURN]);
        };
        // The direct leg heals from 90 to 25 ms.
        ends_at_the_third(probed_room(25));
        // One creator leg gains real delay, seen from both of its ends.
        ends_at_the_third((
            (0, [leg(90, 0, 0), leg(15, 0, 0)]),
            [[leg(90, 0, NO_LOSS_FIGURE), leg(95, 0, NO_LOSS_FIGURE)], [leg(15, 0, NO_LOSS_FIGURE), leg(95, 0, NO_LOSS_FIGURE)]],
        ));
        // Jitter counts where both ways were measured for it: the direct leg
        // carries a variance too, and the legs' is far larger.
        ends_at_the_third((
            (0, [leg(15, 0, 0); 2]),
            [[leg(40, 30, 0), leg(95, 3, NO_LOSS_FIGURE)], [leg(40, 30, 0), leg(95, 3, NO_LOSS_FIGURE)]],
        ));
    }

    #[test]
    fn a_chair_detour_is_entered_on_the_same_basis_as_it_is_left() {
        // 45 ms each way between the guests, 7 ms on each creator leg: entered
        // with probes only, and in a match where every lane carries a variance.
        assert_eq!(chair_room_decisions(&[probed_room(95); 3]), [None, None, DETOUR]);
        let playing = |between| ((5, [leg(15, 0, 0); 2]), [[leg(20, 4, 0), leg(between, 5, NO_LOSS_FIGURE)]; 2]);
        assert_eq!(chair_room_decisions(&[playing(100); 3]), [None, None, DETOUR]);
        // 15 ms each way between the guests: never.
        assert_eq!(chair_room_decisions(&[probed_room(30); 5]), [None; 5]);
        assert_eq!(chair_room_decisions(&[playing(34); 5]), [None; 5]);
    }

    #[test]
    fn chair_detour_falls_back_to_enet_cost_without_a_pair_sample() {
        let absent = RelayLegSample::default();
        for (room, pair, expected) in [
            ([leg(4, 0, 300); 2], [absent; 2], true),
            // The guests' direct leg carries no variance here (one probe per
            // report), so the room legs' variance has nothing to be weighed
            // against (Ruling 1273): the transit decides.
            ([leg(4, 40, 0); 2], [absent; 2], true),
            ([leg(4, 0, 0), absent], [absent; 2], false),
            ([leg(4, 0, 0); 2], [leg(60, 0, 110), leg(60, 0, 0)], false),
        ] {
            let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
            let evidence = chair_carrier_evidence();
            for round in 0..3 {
                let now = round * MIN_INTERVAL_MS;
                assert!(pool.observe_local_route_report(carrier_legs(room), 2_048, 0, now, now));
                submit_chair_pair_reports(&mut pool, &mut controls, pair, now);
                let decision = pool.relay_route_step(&evidence, now);
                if round == 2 && expected {
                    let decision = decision.expect("a usable legacy room leg is qualified by cost");
                    assert_eq!((decision.endpoints, decision.relay), (ENDPOINTS, CHAIR));
                } else {
                    assert_eq!(decision, None);
                }
            }
        }
    }

    #[test]
    fn mixed_chair_legs_qualify_only_when_the_oldest_used_row_advances() {
        let absent = RelayLegSample::default();
        // A leg loses its pair sample for one slot. A fresh guest report at
        // that instant cannot advance the stamp of its reused ENet fallback.
        for missing_in_third_report in [false, true] {
            let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
            let evidence = chair_carrier_evidence();
            for round in 0..4 {
                let now = round * MIN_INTERVAL_MS;
                if round != 2 {
                    assert!(pool.observe_local_route_report(
                        carrier_legs([leg(4, 0, 0); 2]), 2_048, 0, now, now,
                    ));
                }
                let second = if round == 2 && missing_in_third_report { absent } else { leg(62, 0, 0) };
                submit_chair_pair_reports(&mut pool, &mut controls, [leg(62, 0, 0), second], now);
                let decision = pool.relay_route_step(&evidence, now);
                if round == if missing_in_third_report { 3 } else { 2 } {
                    assert_eq!(decision.unwrap().relay, CHAIR);
                    break;
                }
                assert_eq!(decision, None);
            }
        }
    }

    #[test]
    fn chair_carried_stream_is_pair_sealed_and_bound_to_current_grant() {
        exercise_chair_release(false);
    }

    #[test]
    fn healthy_return_drains_chair_stream_in_flight() {
        exercise_chair_release(true);
    }

    /// Supply distinct live reports on both sides of the recovering pair.
    fn qualify_healthy_return(
        pool: &mut AllocationPool, mut endpoints: [&mut Controls; 2], carrier: Option<&mut Controls>,
    ) -> u64 {
        use super::super::{RelayRouteEvidence, ROUTE_RETURN_DIRECT};
        let mut evidence = RelayRouteEvidence {
            roster_generation: pool.roster.generation(), capable: 0b1111,
            ..RelayRouteEvidence::default()
        };
        evidence.forwarding[1] = 1 << 2;
        evidence.forwarding[2] = 1 << 1;
        let mut carrier = carrier;
        let mut now = 0;
        for round in 1..=3 {
            now = round * MIN_INTERVAL_MS;
            let mut carrier_legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
            carrier_legs[1].srtt_ms = 35;
            carrier_legs[2].srtt_ms = 35;
            let mut wire = [0; ROUTE_REPORT_V2_BYTES];
            let snapshot = pool.consent();
            if let Some(control) = carrier.as_mut() {
                assert!(control.guest.seal_route_report_v2(snapshot,
                    carrier_legs, 2048, 0, now, now, &mut wire).is_some());
                assert!(pool.accept_route_report_v2(&mut control.hub, &wire, now));
            } else {
                assert!(pool.observe_local_route_report(carrier_legs, 2048, 0, now, now));
            }
            for (control, remote) in endpoints.iter_mut().zip([2, 1]) {
                let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
                legs[remote].srtt_ms = 15;
                if carrier.is_some() { legs[3].srtt_ms = 35; }
                assert!(control.guest.seal_route_report_v2(snapshot,
                    legs, 2048, 0, now, now, &mut wire).is_some());
                assert!(pool.accept_route_report_v2(&mut control.hub, &wire, now));
            }
            let decision = pool.relay_route_step(&evidence, now);
            if round == 3 {
                assert_eq!(decision.unwrap().action, ROUTE_RETURN_DIRECT);
            } else {
                assert!(decision.is_none());
            }
        }
        now
    }

    fn exercise_chair_release(healthy: bool) {
        use crate::secure::{pair_session::{PairPacket, PairSession}, pairs::Transport, relay::MAX_INNER};
        use std::net::{Ipv4Addr, SocketAddrV4};

        let (mut pool, mut peers, _active) = fixture_with_routing(4, true);
        let [a, b, other] = peers.as_mut_slice() else { panic!("fixture seats") };
        let live = Arc::new(());
        let id = PairIdentity {
            room: ROOM, pair: [7; 16], coordinator_generation: 1,
            roster_generation: pool.roster.generation(), members: ENDPOINTS,
        };
        let [mut a_pair, mut b_pair] = ENDPOINTS.map(|member| PairSession::new(
            id, member, &[7; 32], member, 1_000, 1_000, Arc::downgrade(&live),
        ).unwrap());
        let [a_addr, b_addr] = [1, 2].map(|part|
            SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, part), 20_000));
        let ping = a_pair.probe(1).unwrap();
        let answer = b_pair.receive_probe(a_addr, &ping, 2).unwrap().reply.unwrap();
        let confirm = a_pair.receive_probe(b_addr, &answer, 3).unwrap().reply.unwrap();
        let done = b_pair.receive_probe(a_addr, &confirm, 4).unwrap().reply.unwrap();
        a_pair.receive_probe(b_addr, &done, 5).unwrap();
        let cutover = |sender: &mut PairSession, receiver: &mut PairSession| {
            let mut frame = [0; 128];
            let mut plain = [0; 64];
            let size = sender.offer_direct(&mut frame).unwrap();
            let Some(PairPacket::AcceptedOffer(offer)) =
                receiver.open(Transport::Hub, &frame[..size], &mut plain)
            else { panic!("cutover offer"); };
            let size = receiver.acknowledge_direct(offer, &mut frame).unwrap();
            assert_eq!(sender.open(Transport::Hub, &frame[..size], &mut plain), Some(PairPacket::DirectActive));
        };
        cutover(&mut a_pair, &mut b_pair);
        cutover(&mut b_pair, &mut a_pair);

        let mut sealed_a = [0; crate::secure::member_control::RELAY_GRANT_BYTES];
        let mut sealed_b = [0; crate::secure::member_control::RELAY_GRANT_BYTES];
        let slot = pool.allocate_room_scope(ENDPOINTS, CHAIR, false, &mut entropy).unwrap();
        let serial = pool.allocation_serial(slot).unwrap();
        pool.seal_grant(slot, &mut a.hub, &mut sealed_a).unwrap();
        pool.seal_grant(slot, &mut b.hub, &mut sealed_b).unwrap();
        let consent = pool.consent();
        assert!(a_pair.open_relay_grant(&mut a.guest, consent, &sealed_a, 6, &mut entropy).is_none());
        let mut a_carried = a_pair.open_chair_grant(&mut a.guest, consent, &sealed_a).unwrap();
        let mut b_carried = b_pair.open_chair_grant(&mut b.guest, consent, &sealed_b).unwrap();
        assert_eq!(a_carried.grant_nonce(), b_carried.grant_nonce());

        let release_at = if healthy { qualify_healthy_return(&mut pool, [a, b], None) + 4 } else { 10 };
        let mut frame = [0; MAX_INNER];
        let mut plain = [0; MAX_INNER];
        // Ruling 1366: an unproved route carries probes only; gameplay stays on the working path until this
        // end has heard the far end over the route (so a grant the helper refuses costs no copy).
        assert!(a_carried.seal(&mut a_pair, &a.guest, b"too early", release_at - 6, &mut frame).is_none());
        let size = a_carried.seal(&mut a_pair, &a.guest, b"", release_at - 6, &mut frame).expect("a probe");
        assert_eq!(b_carried.open(&mut b_pair, &b.guest, &frame[..size], release_at - 6, &mut plain), Some(0));
        let size = b_carried.seal(&mut b_pair, &b.guest, b"", release_at - 6, &mut frame).expect("the far end's probe");
        assert_eq!(a_carried.open(&mut a_pair, &a.guest, &frame[..size], release_at - 5, &mut plain), Some(0));
        let size = a_carried.seal(&mut a_pair, &a.guest, b"carried", release_at - 4, &mut frame).unwrap();
        assert!(!pool.forward_chair_stream(&other.hub, &b.hub, &frame[..size], release_at - 3, |_| panic!("wrong sender")));
        assert!(pool.forward_chair_stream(&a.hub, &b.hub, &frame[..size], release_at - 3, |bytes| bytes == &frame[..size]));
        assert_eq!(b_pair.open_at(Transport::Direct(a_addr), &frame[..size], &mut plain, 8), None);
        assert_eq!(b_carried.open(&mut b_pair, &b.guest, &frame[..size], release_at - 2, &mut plain), Some(7));
        assert_eq!(&plain[..7], b"carried");
        assert_eq!(b_carried.open(&mut b_pair, &b.guest, &frame[..size], release_at - 1, &mut plain), None);

        let now = release_at;
        let size = a_carried.seal(&mut a_pair, &a.guest, b"retired grant", now, &mut frame).unwrap();
        if healthy {
            let mut receipt = pool.return_room_route(ROOM, 1, pool.roster.generation(), serial, now - 4).unwrap();
            assert!(pool.return_room_route(ROOM, 1, pool.roster.generation(), serial, now - 4).is_none());
            assert!(pool.seal_grant(slot, &mut a.hub, &mut sealed_a).is_none());
            let mut notice = [0; RELAY_RELEASE_BYTES];
            receipt.seal_notice(&mut a.hub, &mut notice).unwrap();
            let local = a.guest.open_relay_return_notice(&notice, now).unwrap();
            assert!(a_carried.begin_return_drain(local));
            assert!(!a_carried.begin_return_drain(local));
            assert!(a_carried.seal(&mut a_pair, &a.guest, b"no more", now, &mut sealed_a).is_none());
            receipt.seal_notice(&mut b.hub, &mut notice).unwrap();
            assert!(b.guest.open_relay_release_notice(&notice).is_none());
            let remote = b.guest.open_relay_return_notice(&notice, now).unwrap();
            assert!(b.guest.open_relay_return_notice(&notice, now + 1).is_none());
            assert!(b_carried.begin_return_drain(remote));
            assert!(pool.forward_chair_stream(&a.hub, &b.hub, &frame[..size], now + 1, |_| true),
                "a frame sent before a healthy return still has a forwarding opportunity");
            assert_eq!(b_carried.open(&mut b_pair, &b.guest, &frame[..size], now + 1, &mut plain), Some(13));
            assert!(b_carried.open(&mut b_pair, &b.guest, &frame[..size], now + 2, &mut plain).is_none());
            assert!(!pool.forward_chair_stream(&a.hub, &b.hub, &frame[..size], remote.deadline_ms(),
                |_| panic!("expired grant")));
            return;
        }
        let mut receipt = pool.release_with_notice(ROOM, 1, pool.roster.generation(), serial).unwrap();
        let mut notice = [0; RELAY_RELEASE_BYTES];
        receipt.seal_notice(&mut b.hub, &mut notice).unwrap();
        assert_eq!(b.guest.open_relay_release_notice(&notice).unwrap().nonce(), b_carried.grant_nonce());
        assert!(!pool.forward_chair_stream(&a.hub, &b.hub, &frame[..size], 11, |_| panic!("released")));
        let slot = pool.allocate_room_scope(ENDPOINTS, CHAIR, false, &mut entropy).unwrap();
        pool.seal_grant(slot, &mut b.hub, &mut sealed_b).unwrap();
        let mut next = b_pair.open_chair_grant(&mut b.guest, consent, &sealed_b).unwrap();
        assert_ne!(b_carried.grant_nonce(), next.grant_nonce());
        assert_eq!(next.open(&mut b_pair, &b.guest, &frame[..size], 12, &mut plain), None);
        assert_eq!(b_carried.open(&mut b_pair, &b.guest, &frame[..size], 12, &mut plain), None);
    }

    #[test]
    fn room_grants_open_without_volunteer_consent_and_release_only_the_named_grant() {
        let (mut pool, mut controls, _active) = fixture_with_routing(8, true);
        let mut relay = RelayForwarder::new(C);
        let mut wire = [0; crate::secure::member_control::RELAY_GRANT_BYTES];
        let first = pool.allocate_room_scope(ENDPOINTS, C, false, &mut entropy).unwrap();
        let (_, mut old_controls, _old_active) = fixture_with_routing(8, false);
        assert!(pool.seal_grant(first, &mut old_controls[0].hub, &mut wire).is_none());

        let forward = &mut controls[2];
        assert!(pool.seal_grant(first, &mut forward.hub, &mut wire).is_some());
        let first_nonce = relay.install_room_grant(&mut forward.guest, pool.consent(), &wire).unwrap();
        assert_eq!(relay.room_grant_members(first_nonce), Some(ENDPOINTS));
        assert!(relay.install_room_grant(&mut forward.guest, pool.consent(), &wire).is_none());

        let second = pool.allocate_room_scope([A, D], C, false, &mut entropy).unwrap();
        assert!(pool.seal_grant(second, &mut forward.hub, &mut wire).is_some());
        let second_nonce = relay.install_room_grant(&mut forward.guest, pool.consent(), &wire).unwrap();
        assert_eq!(relay.room_grant_members(second_nonce), Some([A, D]));
        assert_eq!(relay.room_grant_members(first_nonce), Some(ENDPOINTS));

        relay.set_consent(false);
        assert_eq!(relay.room_grant_members(first_nonce), Some(ENDPOINTS));
        let first_serial = pool.allocation_serial(first).unwrap();
        let mut released = pool.release_with_notice(ROOM, 1, 4, first_serial).unwrap();
        let mut notice = [0; RELAY_RELEASE_BYTES];
        assert!(released.seal_notice(&mut forward.hub, &mut notice).is_some());
        let key = forward.guest.open_relay_release_notice(&notice).unwrap();
        assert!(relay.apply_release(key));
        assert!(!relay.apply_release(key));
        assert!(relay.room_grant_members(first_nonce).is_none());
        assert_eq!(relay.room_grant_members(second_nonce), Some([A, D]));
    }

    #[test]
    fn healthy_return_retains_only_the_released_guest_carrier() {
        let (mut pool, mut controls, _active) = fixture_with_routing(8, true);
        let [a, b, c, ..] = controls.as_mut_slice() else { panic!("fixture seats") };
        let mut forwarder = RelayForwarder::new(C);
        let mut wire = [0; crate::secure::member_control::RELAY_GRANT_BYTES];
        let slot = pool.allocate_room_scope(ENDPOINTS, C, false, &mut entropy).unwrap();
        let serial = pool.allocation_serial(slot).unwrap();
        pool.seal_grant(slot, &mut c.hub, &mut wire).unwrap();
        let nonce = forwarder.install_room_grant(&mut c.guest, pool.consent(), &wire).unwrap();
        let now = qualify_healthy_return(&mut pool, [a, b], Some(c));
        let mut receipt = pool.return_room_route(ROOM, 1, pool.roster.generation(), serial, now).unwrap();
        let mut notice = [0; RELAY_RELEASE_BYTES];
        receipt.seal_notice(&mut c.hub, &mut notice).unwrap();
        let returned = c.guest.open_relay_return_notice(&notice, now).unwrap();
        assert!(forwarder.begin_return_drain(returned));
        assert_eq!(forwarder.room_grant_members(nonce), Some(ENDPOINTS),
            "a healthy return keeps the exact carrier for in-flight frames");
        assert!(pool.allocate_room_scope(ENDPOINTS, C, false, &mut entropy).is_none(),
            "the draining grant cannot overlap a replacement for the same pair");
        let mut lost = pool.release_with_notice(ROOM, 1, pool.roster.generation(), serial).unwrap();
        lost.seal_notice(&mut c.hub, &mut notice).unwrap();
        let key = c.guest.open_relay_release_notice(&notice).unwrap();
        assert!(forwarder.apply_release(key));
        assert!(forwarder.room_grant_members(nonce).is_none());
    }

    #[test]
    fn a_returned_guest_carrier_never_keeps_the_next_grant_out() {
        let (mut pool, mut controls, _active) = fixture_with_routing(8, true);
        let [a, b, c, ..] = controls.as_mut_slice() else { panic!("fixture seats") };
        let mut forwarder = RelayForwarder::new(C);
        let mut wire = [0; crate::secure::member_control::RELAY_GRANT_BYTES];
        let slot = pool.allocate_room_scope(ENDPOINTS, C, false, &mut entropy).unwrap();
        let serial = pool.allocation_serial(slot).unwrap();
        pool.seal_grant(slot, &mut c.hub, &mut wire).unwrap();
        let nonce = forwarder.install_room_grant(&mut c.guest, pool.consent(), &wire).unwrap();
        let now = qualify_healthy_return(&mut pool, [a, b], Some(c));
        let mut receipt = pool.return_room_route(ROOM, 1, pool.roster.generation(), serial, now).unwrap();
        let mut notice = [0; RELAY_RELEASE_BYTES];
        receipt.seal_notice(&mut c.hub, &mut notice).unwrap();
        // The notice reaches the carrier late, so its drain outlasts the coordinator's.
        let returned = c.guest.open_relay_return_notice(&notice, now + 100).unwrap();
        assert!(forwarder.begin_return_drain(returned));
        // The coordinator's drain is over, and nobody told the carrier to drop its own.
        assert_eq!(pool.relay_route_step(&Default::default(), now + super::super::RETURN_DRAIN_MS), None);
        let again = pool.allocate_room_scope(ENDPOINTS, C, false, &mut entropy).expect("the pair's place is free again");
        pool.seal_grant(again, &mut c.hub, &mut wire).unwrap();
        let next = forwarder.install_room_grant(&mut c.guest, pool.consent(), &wire)
            .expect("the next grant for the pair installs");
        assert_eq!(forwarder.room_grant_members(next), Some(ENDPOINTS));
        assert!(forwarder.room_grant_members(nonce).is_none(), "the returned route is gone");
    }

    #[test]
    fn a_replacement_carrier_keeps_the_other_return_drain() {
        let (mut pool, mut controls, _active) = fixture_with_routing(8, true);
        let c = &mut controls[2];
        let mut forwarder = RelayForwarder::new(C);
        let mut wire = [0; crate::secure::member_control::RELAY_GRANT_BYTES];
        let mut notice = [0; RELAY_RELEASE_BYTES];

        // Ruling 1365 row 11: four places (ROUTE_PLACES), so four draining routes fill the helper.
        let mut returned = Vec::new();
        for (members, t) in [(ENDPOINTS, 1_000), ([A, D], 1_050), ([CHAIR, A], 1_060), ([CHAIR, B], 1_070)] {
            let slot = pool.allocate_room_scope(members, C, false, &mut entropy).unwrap();
            let serial = pool.allocation_serial(slot).unwrap();
            pool.seal_grant(slot, &mut c.hub, &mut wire).unwrap();
            let nonce = forwarder.install_room_grant(&mut c.guest, pool.consent(), &wire).unwrap();
            pool.allocations[usize::from(slot)].as_mut().unwrap().return_ready_at = Some(t);
            let mut receipt = pool.return_room_route(ROOM, 1, pool.roster.generation(), serial, t).unwrap();
            receipt.seal_notice(&mut c.hub, &mut notice).unwrap();
            let drain = c.guest.open_relay_return_notice(&notice, t + 100).unwrap();
            assert!(forwarder.begin_return_drain(drain));
            returned.push(nonce);
        }

        // The coordinator can grant another pair before either carrier drain expires.
        assert_eq!(pool.relay_route_step(&Default::default(), 1_550), None);
        let slot = pool.allocate_room_scope([B, D], C, false, &mut entropy).unwrap();
        pool.seal_grant(slot, &mut c.hub, &mut wire).unwrap();
        let nonce = forwarder.install_room_grant(&mut c.guest, pool.consent(), &wire).unwrap();
        assert_eq!(forwarder.room_grant_members(nonce), Some([B, D]));
        assert_eq!(forwarder.room_grant_members(returned[0]), None, "the earliest drain gives its place");
        assert_eq!(forwarder.room_grant_members(returned[1]), Some([A, D]));
        assert_eq!(forwarder.room_grant_members(returned[2]), Some([CHAIR, A]));
        assert_eq!(forwarder.room_grant_members(returned[3]), Some([CHAIR, B]));
    }

    #[test]
    fn a_return_drain_is_not_stretched_by_a_clock_that_steps_back() {
        let drain = super::super::ReturnDrain::new(1_500, 1_000, None, &Default::default());
        assert!(drain.live(1_000, 0) && drain.live(1_499, 0));
        assert!(!drain.live(1_500, 0));
        assert!(!drain.live(999, 0), "before its own start the drain is over, not longer");
    }

    #[test]
    fn loopback_proof_times_alone_choose_the_reported_relay() {
        use crate::secure::{pair_session::{PairPacket, PairSession}, pairs::Transport};
        use std::net::{Ipv4Addr, SocketAddr, UdpSocket};

        // Real loopback datagrams with deterministic worker timestamps. Do
        // not make route ordering depend on the test machine's load.
        let bind = || {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            socket.set_read_timeout(Some(std::time::Duration::from_secs(2))).unwrap();
            socket
        };
        let left = bind();
        let right = bind();
        let flight = |tx: &UdpSocket, rx: &UdpSocket, bytes: &[u8]| {
            assert_eq!(tx.send_to(bytes, rx.local_addr().unwrap()).unwrap(), bytes.len());
            let mut wire = [0; 256];
            let (n, from) = rx.recv_from(&mut wire).unwrap();
            assert_eq!(from, tx.local_addr().unwrap());
            let SocketAddr::V4(peer) = from else { unreachable!() };
            (peer, wire[..n].to_vec())
        };
        let measure = |endpoint: MemberId, relay: MemberId, delay: u64| {
            let live = Arc::new(());
            let id = PairIdentity {
                room: ROOM, pair: [endpoint[0] + relay[0] * 8; 16],
                coordinator_generation: 1, roster_generation: 4, members: [endpoint, relay],
            };
            let make = |member, nonce| PairSession::new(
                id, member, &[7; 32], [nonce; 16], 1_000, 1_000, Arc::downgrade(&live),
            ).unwrap();
            let mut a = make(endpoint, 8);
            let mut b = make(relay, 9);
            let (src, probe) = flight(&left, &right, &a.probe(1).unwrap());
            let answer = b.receive_probe(src, &probe, 2).unwrap().reply.unwrap();
            let (dst, answer) = flight(&right, &left, &answer);
            let confirm = a.receive_probe(dst, &answer, 3).unwrap().reply.unwrap();
            let (src, confirm) = flight(&left, &right, &confirm);
            let done = b.receive_probe(src, &confirm, 2 + delay).unwrap().reply.unwrap();
            let (dst, done) = flight(&right, &left, &done);
            assert!(a.receive_probe(dst, &done, 3 + delay).unwrap().established.is_some());
            let cutover = |sender: &mut PairSession, receiver: &mut PairSession| {
                let mut wire = [0; 96];
                let mut plain = [0; 64];
                let n = sender.offer_direct(&mut wire).unwrap();
                let Some(PairPacket::AcceptedOffer(offer)) =
                    receiver.open(Transport::Hub, &wire[..n], &mut plain) else { panic!() };
                let n = receiver.acknowledge_direct(offer, &mut wire).unwrap();
                assert_eq!(sender.open(Transport::Hub, &wire[..n], &mut plain), Some(PairPacket::DirectActive));
            };
            cutover(&mut a, &mut b);
            cutover(&mut b, &mut a);
            let sample = b.relay_leg_rtt_ms();
            assert_eq!(u64::from(sample), delay);
            sample
        };
        let (mut pool, mut peers, _active) = fixture(6);
        permit(&mut pool, &mut peers[2], true);
        permit(&mut pool, &mut peers[3], true);
        let options = [C, D].map(|relay| RouteOption {
            relay, leg_rtt_ms: [0; 2], spare_bytes_per_second: 0,
        });
        assert_eq!(selected(&mut pool, &options, 0), C);
        for (peer, (candidate, ms)) in peers[2..4].iter_mut().zip([(C, 45), (D, 20)]) {
            let snapshot = consent(&pool, peer);
            let legs = rtt(measure(A, candidate, ms), measure(B, candidate, 25));
            let mut wire = [0; ROUTE_REPORT_BYTES];
            let n = peer.guest.seal_route_report(snapshot, legs, 2_048, 0, &mut wire).unwrap();
            let (_, report) = flight(&right, &left, &wire[..n]);
            assert!(pool.accept_route_report(&mut peer.hub, &report, 0));
        }
        assert_eq!(selected(&mut pool, &options, 60_000), D);
    }

    #[test]
    fn a_routing_capable_volunteer_ranks_and_is_bounded_by_its_extended_row() {
        let (mut pool, mut peers, _active) = fixture_with_routing(6, true);
        permit(&mut pool, &mut peers[2], true);
        permit(&mut pool, &mut peers[3], true);
        assert_eq!(selected(&mut pool, &routes(), 0), C);
        for (peer, first) in peers[2..4].iter_mut().zip([45, 20]) {
            let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
            legs[1].srtt_ms = first;
            legs[2].srtt_ms = 25;
            let mut wire = [0; ROUTE_REPORT_V2_BYTES];
            assert_eq!(peer.guest.seal_route_report_v2(
                pool.consent(), legs, 2_048, 0, 0, 0, &mut wire,
            ), Some(wire.len()));
            assert!(pool.accept_route_report_v2(&mut peer.hub, &wire, 0));
        }
        assert_eq!(selected(&mut pool, &routes(), 60_000), D);

        // Hub round trips 6 + 6 + 33: D at 45 is exactly allowed, C at 70 is not.
        let mut measured = RelayHubRtt { hub_rtt_ms: [6, 6], ..RelayHubRtt::default() };
        let slot = pool.allocate_reported_with_hub_rtt(
            ENDPOINTS, &routes(), None, 60_000, &mut measured, &mut entropy,
        ).unwrap();
        assert_eq!(pool.allocations[usize::from(slot)].as_ref().unwrap().scope.relay, D);
        assert_eq!((measured.rejected_sum_ms, measured.selected_sum_ms), (70, 45));
    }

    #[test]
    fn report_rtt_ranks_after_a_steady_minute_without_refresh() {
        let (mut pool, mut peers, _active) = fixture(6);
        permit(&mut pool, &mut peers[2], true);
        permit(&mut pool, &mut peers[3], true);
        assert_eq!(selected(&mut pool, &routes(), 0), C);
        sample(&mut pool, &mut peers[2], 45, 25, 16_384);
        sample(&mut pool, &mut peers[3], 20, 25, 2_048);
        let snapshot = consent(&pool, &mut peers[3]);
        let mut wire = [0; ROUTE_REPORT_BYTES];
        assert!(peers[3].guest.seal_route_report(snapshot, rtt(20, 25), 2_048, 60_000, &mut wire).is_none());
        assert_eq!(selected(&mut pool, &routes(), 60_000), D);
    }

    #[test]
    fn reported_hub_rtt_allows_exact_boundary_and_keeps_unsampled_volunteers() {
        let (mut pool, mut peers, _active) = fixture(6);
        permit(&mut pool, &mut peers[2], true);
        permit(&mut pool, &mut peers[3], true);
        sample(&mut pool, &mut peers[2], 55, 18, 16_384);
        let mut measured = RelayHubRtt { hub_rtt_ms: [20, 20], ..RelayHubRtt::default() };

        let slot = pool.allocate_reported_with_hub_rtt(
            ENDPOINTS, &routes(), None, 0, &mut measured, &mut entropy,
        ).unwrap();
        let scope = pool.allocations[usize::from(slot)].as_ref().unwrap().scope;
        assert_eq!(scope.relay, C);
        assert_eq!((measured.rejected_sum_ms, measured.selected_sum_ms), (0, 73));
        assert!(pool.release(scope.serial));

        measured.hub_rtt_ms = [20, 19];
        let slot = pool.allocate_reported_with_hub_rtt(
            ENDPOINTS, &routes(), None, 0, &mut measured, &mut entropy,
        ).unwrap();
        let scope = pool.allocations[usize::from(slot)].as_ref().unwrap().scope;
        assert_eq!(scope.relay, D);
        assert_eq!((measured.rejected_sum_ms, measured.selected_sum_ms), (73, 0));
        assert!(pool.release(scope.serial));

        // A missing hub leg leaves the sampled route ranked first.
        measured.hub_rtt_ms = [20, 0];
        let slot = pool.allocate_reported_with_hub_rtt(
            ENDPOINTS, &routes(), None, 0, &mut measured, &mut entropy,
        ).unwrap();
        let scope = pool.allocations[usize::from(slot)].as_ref().unwrap().scope;
        assert_eq!(scope.relay, C);
        assert_eq!((measured.rejected_sum_ms, measured.selected_sum_ms), (0, 73));
    }

    #[test]
    fn reported_hub_rtt_declines_all_slow_relays_without_reserving_a_slot() {
        let (mut pool, mut peers, _active) = fixture(6);
        permit(&mut pool, &mut peers[2], true);
        permit(&mut pool, &mut peers[3], true);
        sample(&mut pool, &mut peers[2], u16::MAX, u16::MAX, 8_192);
        sample(&mut pool, &mut peers[3], 39, 36, 8_192);
        let mut measured = RelayHubRtt { hub_rtt_ms: [20, 20], ..RelayHubRtt::default() };
        assert_eq!(pool.allocate_reported_with_hub_rtt(
            ENDPOINTS, &routes(), None, 0, &mut measured, &mut entropy,
        ), None);
        assert_eq!((measured.rejected_sum_ms, measured.selected_sum_ms), (75, 0));
        assert_eq!(pool.sequence, 0);
        assert_eq!(pool.free_slots().count(), pool.limit);
        // The old API retains its original selection.
        assert_eq!(selected(&mut pool, &routes(), 0), D);
    }

    #[test]
    fn report_delivered_in_a_burst_is_used_after_its_receive_slot_without_a_resend() {
        let (mut pool, mut peers, _active) = fixture(6);
        permit(&mut pool, &mut peers[2], true);
        permit(&mut pool, &mut peers[3], true);
        sample(&mut pool, &mut peers[2], 10, 11, 8_192);
        sample(&mut pool, &mut peers[3], 20, 25, 8_192);
        let snapshot = consent(&pool, &mut peers[3]);
        let mut wire = [0; ROUTE_REPORT_BYTES];
        peers[3].guest.seal_route_report(snapshot, rtt(1, 2), 8_192, 2_000, &mut wire).unwrap();
        assert!(!pool.accept_route_report(&mut peers[3].hub, &wire, 1_999));
        assert_eq!(selected(&mut pool, &routes(), 1_999), C);
        assert_eq!(selected(&mut pool, &routes(), 60_000), D);
        assert_eq!(pool.feedback_stats().report_throttled, 1);
    }

    #[test]
    fn report_capacity_breaks_rtt_tie_and_old_consent_falls_back_to_roster_order() {
        let (mut pool, mut peers, _active) = fixture(6);
        permit(&mut pool, &mut peers[2], true);
        permit(&mut pool, &mut peers[3], true);
        sample(&mut pool, &mut peers[2], 10, 20, 1_024);
        sample(&mut pool, &mut peers[3], 20, 10, 8_192);
        assert_eq!(selected(&mut pool, &routes(), 50), D);
        // Changing a third member's consent advances the scope without
        // removing either candidate or authorizing any endpoint as a relay.
        permit(&mut pool, &mut peers[0], true);
        assert_eq!(selected(&mut pool, &routes(), 51), C);
    }

    #[test]
    fn report_advice_cannot_forge_a_leg_or_survive_its_withdrawal() {
        let (mut pool, mut peers, _active) = fixture(6);
        permit(&mut pool, &mut peers[2], true);
        permit(&mut pool, &mut peers[3], true);
        sample(&mut pool, &mut peers[2], 10, 20, 16_384);
        let mut forged = RouteReport {
            term: 1, roster: 4, revision: pool.consent.revision,
            spare: 8_192, rtt: rtt(1, 1),
        };
        let mut wire = [0; ROUTE_REPORT_BYTES];
        forged.rtt[4] = 1;
        peers[3].guest.seal_relay_feedback(ROUTE_REPORT_KIND, &forged.encode(), &mut wire).unwrap();
        assert!(!pool.accept_route_report(&mut peers[3].hub, &wire, 0));
        assert_eq!(selected(&mut pool, &routes(), 0), C);

        sample(&mut pool, &mut peers[3], 1, 1, 8_192);
        assert_eq!(selected(&mut pool, &routes()[..1], 1), C);
        let snapshot = consent(&pool, &mut peers[3]);
        peers[3].guest.seal_route_report(snapshot, rtt(1, 0), 8_192, 2_000, &mut wire).unwrap();
        assert!(pool.accept_route_report(&mut peers[3].hub, &wire, 2_000));
        assert_eq!(selected(&mut pool, &routes(), 2_001), C);
    }

    #[test]
    fn report_sends_only_meaningful_changes_and_both_ends_enforce_pacing() {
        let (mut pool, mut peers, _active) = fixture(4);
        let c = &mut peers[2];
        permit(&mut pool, c, true);
        sample(&mut pool, c, 7, 14, 8_192);
        let snapshot = consent(&pool, c);
        let mut wire = [0; ROUTE_REPORT_BYTES];
        assert!(c.guest.seal_route_report(snapshot, rtt(12, 14), 8_192, 1_999, &mut wire).is_none());
        assert!(c.guest.seal_route_report(snapshot, rtt(11, 14), 9_215, 2_000, &mut wire).is_none());
        c.guest.seal_route_report(snapshot, rtt(12, 14), 8_192, 2_000, &mut wire).unwrap();
        assert!(!pool.accept_route_report(&mut c.hub, &wire, 1_999));
        assert_eq!(pool.feedback_stats().report_throttled, 1);
        assert!(!pool.accept_route_report(&mut c.hub, &wire, 2_000));
        permit(&mut pool, c, false);
        let snapshot = consent(&pool, c);
        c.guest.seal_route_report(snapshot, rtt(12, 14), u16::MAX, 4_000, &mut wire).unwrap();
        assert!(pool.accept_route_report(&mut c.hub, &wire, 4_000));
        let state = pool.feedback.as_ref().unwrap();
        assert_eq!(state.sources[3].report.unwrap().1.spare, 0);
    }

    fn grant(pool: &mut AllocationPool, c: &mut Controls) -> (u8, Scope, Box<RelayForwarder>) {
        let slot = pool.allocate_reported(ENDPOINTS, &routes(), None, 0, &mut entropy).unwrap();
        let scope = pool.allocations[usize::from(slot)].as_ref().unwrap().scope;
        let snapshot = consent(pool, c);
        let mut wire = [0; super::super::super::member_control::RELAY_GRANT_BYTES];
        pool.seal_grant(slot, &mut c.hub, &mut wire).unwrap();
        let mut forwarder = RelayForwarder::new(C);
        forwarder.set_consent(true);
        forwarder.install(&mut c.guest, snapshot, &wire).unwrap();
        (slot, scope, forwarder)
    }

    fn endpoint(pool: &AllocationPool, scope: Scope, member: MemberId) -> EndpointPath {
        use super::super::{GRANT_PAYLOAD, Installed};
        let mut body = [0; GRANT_PAYLOAD];
        let allocation = pool.allocations.iter().flatten().find(|item| item.scope == scope).unwrap();
        scope.material(member, allocation.secret.as_ref().unwrap(), &mut body).unwrap();
        // A room grant opens only for a member that negotiated room routing.
        let Installed::Endpoint(carrier) = Installed::decode_for(
            &pool.roster, pool.consent(), (ROOM, pool.term, member), &body, None, scope.room_routing(), true,
        ).unwrap() else { panic!("wrong grant role") };
        let identity = PairIdentity {
            room: ROOM, pair: [6; 16], coordinator_generation: pool.term,
            roster_generation: pool.roster.generation(), members: ENDPOINTS,
        };
        EndpointPath::start(carrier, identity, &[4; 32], 0, &mut entropy).unwrap()
    }


    #[test]
    fn a_failed_room_path_can_issue_one_release_and_a_moving_path_stays() {
        use crate::secure::timing::{ACK_STRIKES, ACK_WAIT_MS};

        for (prove, acknowledge) in [(false, false), (true, false), (true, true)] {
            let (mut pool, mut peers, _active) = fixture_with_routing(4, true);
            let slot = pool.allocate_room_scope(ENDPOINTS, C, false, &mut entropy).unwrap();
            let scope = pool.allocations[usize::from(slot)].as_ref().unwrap().scope;
            let mut path = endpoint(&pool, scope, A);
            let expiry = path.until;
            assert!(!path.room_route_failed(expiry - 1));
            if prove {
                let mut other = endpoint(&pool, scope, B);
                let probe = path.proof.probe(1).unwrap();
                let answer = other.proof.receive_carrier(scope.nonce, &probe, 2).unwrap().reply.unwrap();
                let confirm = path.proof.receive_carrier(scope.nonce, &answer, 3).unwrap().reply.unwrap();
                let confirmed = other.proof.receive_carrier(scope.nonce, &confirm, 4).unwrap().reply.unwrap();
                path.proof.receive_carrier(scope.nonce, &confirmed, 5).unwrap();
                assert!(path.proved() && other.proved());
                assert!(!path.room_route_failed(expiry));

                // The grant's proof remains live. Only gameplay ACK progress differs.
                for seq in 1..=u64::from(ACK_STRIKES) {
                    path.stream.sent(seq, true, false, expiry);
                    if acknowledge {
                        path.stream.received(seq, false, seq, Some(expiry));
                    }
                }
            }
            let at = if prove { expiry + ACK_WAIT_MS * u64::from(ACK_STRIKES) } else { expiry };
            assert_eq!(path.room_route_failed(at), !acknowledge);
            if path.room_route_failed(at) {
                let mut wire = [0; RELAY_RELEASE_BYTES];
                let a = &mut peers[0];
                assert_eq!(path.seal_release(&mut a.guest, at, &mut wire), Some(wire.len()));
                assert!(pool.accept_release(&mut a.hub, &wire, at).is_some());
                assert!(pool.accept_release(&mut a.hub, &wire, at).is_none());
                assert_eq!(pool.allocation_serial(slot), None);
            } else {
                assert_eq!(pool.allocation_serial(slot), Some(scope.serial));
            }
        }
    }

    #[test]
    fn older_pair_proves_only_its_current_standby_attempt_after_a_join() {
        use crate::secure::{
            member_control::{RELAY_GRANT_BYTES, RosterAddresses},
            pair_session::{PairPacket, PairSession},
            pairs::Transport,
            relay::{FrameClass, MAX_FRAME, Standby},
        };
        use std::net::{Ipv4Addr, SocketAddrV4};

        let (prior, mut controls, active) = fixture(6);
        let original = prior.roster.generation();
        let [candidate, follower, intermediary, other] = controls.as_mut_slice() else { panic!("fixture seats") };
        let live = Arc::new(());
        let make_pair = |members: [MemberId; 2], incarnation: u8, generation| {
            let id = PairIdentity { room: ROOM, pair: [incarnation; 16], coordinator_generation: 1,
                roster_generation: generation, members };
            members.map(|member| PairSession::new(id, member, &[incarnation; 32], member,
                1_000, 1_000, Arc::downgrade(&live)).unwrap())
        };
        let [mut sender, mut receiver] = make_pair(ENDPOINTS, 7, original);
        let [mut sender_leg, mut relay_sender] = make_pair([A, C], 8, original);
        let [mut receiver_leg, mut relay_receiver] = make_pair([B, C], 9, original);
        let [from, to, via] = [1, 2, 3].map(|label| SocketAddrV4::new(Ipv4Addr::LOCALHOST, label));
        let prove_direct = |left: &mut PairSession, right: &mut PairSession, left_addr, right_addr| {
            let probe = left.probe(1).unwrap();
            let answer = right.receive_probe(left_addr, &probe, 2).unwrap().reply.unwrap();
            let confirm = left.receive_probe(right_addr, &answer, 3).unwrap().reply.unwrap();
            let done = right.receive_probe(left_addr, &confirm, 4).unwrap().reply.unwrap();
            left.receive_probe(right_addr, &done, 5).unwrap();
            let cutover = |left: &mut PairSession, right: &mut PairSession| {
                let mut wire = [0; 128];
                let mut plain = [0; 64];
                let n = left.offer_direct(&mut wire).unwrap();
                let Some(PairPacket::AcceptedOffer(offer)) =
                    right.open(Transport::Hub, &wire[..n], &mut plain) else { panic!("cutover offer") };
                let n = right.acknowledge_direct(offer, &mut wire).unwrap();
                assert_eq!(left.open(Transport::Hub, &wire[..n], &mut plain), Some(PairPacket::DirectActive));
            };
            cutover(left, right);
            cutover(right, left);
        };
        prove_direct(&mut sender_leg, &mut relay_sender, from, via);
        prove_direct(&mut receiver_leg, &mut relay_receiver, to, via);

        const JOINED: MemberId = [6; 16];
        let generation = original + 1;
        active.lock().unwrap().add(seat(JOINED), JOINED, generation);
        let roster = Roster::new(generation, CHAIR, [CHAIR, A, B, C, D, JOINED, [0; 16], [0; 16]]).unwrap();
        for control in [&mut *candidate, &mut *follower, &mut *intermediary, &mut *other] {
            synchronize(&mut control.hub, &mut control.guest, roster);
        }
        let mut pool = AllocationPool::new(roster, ROOM, 1, 6).unwrap();
        permit(&mut pool, intermediary, true);
        let sender_consent = consent(&pool, candidate);
        let receiver_consent = consent(&pool, follower);
        let forward_consent = consent(&pool, intermediary);

        let standby = Standby { room: ROOM, term: 2, roster: generation, transfer: [13; 32], successor: A,
            snapshot: Arc::downgrade(&live), survivors: [Some(A), Some(B), Some(C), Some(D), Some(JOINED), None, None, None],
            staying: None };
        let wrong_attempt = Standby { room: ROOM, term: 2, roster: generation, transfer: [14; 32], successor: A,
            snapshot: Arc::downgrade(&live), survivors: standby.survivors, staying: None };
        let slot = pool.allocate_standby(ENDPOINTS, &routes()[..1], &standby, &mut entropy).unwrap();
        let mut grant = [0; RELAY_GRANT_BYTES];
        pool.seal_standby(slot, &mut candidate.hub, &mut grant).unwrap();
        assert!(sender.open_standby_relay(&mut candidate.guest, sender_consent, &grant, &wrong_attempt, 10, &mut entropy).is_none());
        let mut sender_path = sender.open_standby_relay(&mut candidate.guest, sender_consent, &grant, &standby, 10, &mut entropy).unwrap();
        assert!(sender.open_standby_relay(&mut candidate.guest, sender_consent, &grant, &standby, 10, &mut entropy).is_none());
        pool.seal_standby(slot, &mut follower.hub, &mut grant).unwrap();
        let [_, mut future] = make_pair(ENDPOINTS, 7, generation + 1);
        assert!(future.open_standby_relay(&mut follower.guest, receiver_consent, &grant, &standby, 10, &mut entropy).is_none());
        let mut receiver_path = receiver.open_standby_relay(&mut follower.guest, receiver_consent, &grant, &standby, 10, &mut entropy).unwrap();
        pool.seal_standby(slot, &mut intermediary.hub, &mut grant).unwrap();
        let mut forwarder = RelayForwarder::new(C);
        forwarder.set_consent(true);
        forwarder.install_standby(&mut intermediary.guest, forward_consent, &grant, &standby).unwrap();

        let mut out = [0; MAX_FRAME];
        let mut relayed = [0; MAX_FRAME];
        let mut scratch = [0; MAX_FRAME];
        let (_, mut size) = sender_path.prove((&roster, sender_consent), sender_leg.relay_leg().unwrap(), 11, &mut out).unwrap();
        let mut physical_sends = 0;
        for flight in 0..4 {
            let (source, destination, path, consent, leg) = if flight % 2 == 0 {
                (from, to, &mut receiver_path, receiver_consent, receiver_leg.relay_leg().unwrap())
            } else {
                (to, from, &mut sender_path, sender_consent, sender_leg.relay_leg().unwrap())
            };
            let legs = [relay_sender.relay_leg().unwrap(), relay_receiver.relay_leg().unwrap()];
            assert!(forwarder.receive((&roster, forward_consent), legs, source, &out[..size], true));
            physical_sends += 1;
            let n = forwarder.dispatch((&roster, forward_consent), legs, 11, &mut scratch, true, |endpoint, bytes| {
                assert_eq!(endpoint, destination);
                relayed[..bytes.len()].copy_from_slice(bytes);
                physical_sends += 1;
                true
            }).unwrap();
            let reply = path.open_proof((&roster, consent), leg, (via, &relayed[..n]), 11, &mut out).unwrap();
            if flight < 3 { size = reply.unwrap(); } else { assert!(reply.is_none()); }
        }
        assert_eq!(physical_sends, 8);
        assert_eq!(sender.identity().roster_generation, original);
        assert!(sender.standby_relay_route(&sender_path, (&roster, sender_consent), sender_leg.relay_leg().unwrap(), 12).is_some());
        assert!(receiver.standby_relay_route(&receiver_path, (&roster, receiver_consent), receiver_leg.relay_leg().unwrap(), 12).is_some());
        assert!(sender_path.wrap_frame(&sender, (&roster, sender_consent), sender_leg.relay_leg().unwrap(),
            FrameClass::Data, b"EDMT\x02\x01", &mut out).is_none());

        // A replacement can hold the same virtual and physical coordinates.
        // The old control and this path are still scoped to B's incarnation.
        const REPLACEMENT: MemberId = [7; 16];
        let replaced = Roster::new(generation + 1, CHAIR, [CHAIR, A, C, D, JOINED, REPLACEMENT, [0; 16], [0; 16]]).unwrap();
        let shared = Ipv4Addr::new(10, 0, 0, 8);
        let mut old_ips = [Ipv4Addr::UNSPECIFIED; 8];
        let mut next_ips = old_ips;
        old_ips[2] = shared;
        next_ips[5] = shared;
        let old_addresses = RosterAddresses { generation, addresses: old_ips };
        let next_addresses = RosterAddresses { generation: generation + 1, addresses: next_ips };
        assert_eq!(old_addresses.addresses[2], next_addresses.addresses[5]);
        assert!(sender.standby_relay_route(&sender_path, (&replaced, sender_consent), sender_leg.relay_leg().unwrap(), 12).is_none());
        assert!(sender_leg.fallback(&mut scratch).is_some());
        assert!(sender_leg.relay_leg().is_none());
    }

    #[test]
    fn current_relay_grant_keeps_only_the_live_pair_incarnation_across_rosters() {
        use crate::secure::{
            member_control::{RELAY_GRANT_BYTES, RosterAddresses},
            pair_session::{PairPacket, PairSession}, pairs::Transport,
            relay::{FrameClass, MAX_FRAME, MAX_INNER},
        };
        use std::net::{Ipv4Addr, SocketAddrV4};

        let (mut original, mut peers, active) = fixture(6);
        let [a, b, c, d] = peers.as_mut_slice() else { panic!("wrong fixture capacity") };
        let live = Arc::new(());
        let original_generation = original.roster.generation();
        let make = |members: [MemberId; 2], incarnation: u8, generation| {
            let identity = PairIdentity {
                room: ROOM, pair: [incarnation; 16], coordinator_generation: 1,
                roster_generation: generation, members,
            };
            [0, 1].map(|side| PairSession::new(
                identity, members[side], &[incarnation; 32], [side as u8 + 1; 16],
                1_000, 1_000, Arc::downgrade(&live),
            ).unwrap())
        };
        let [a_addr, b_addr, c_addr] = [1, 2, 3].map(|n|
            SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, n), 20_000));
        let prove_direct = |a: &mut PairSession, b: &mut PairSession, a_addr, b_addr| {
            let probe = a.probe(1).unwrap();
            let answer = b.receive_probe(a_addr, &probe, 2).unwrap().reply.unwrap();
            let confirm = a.receive_probe(b_addr, &answer, 3).unwrap().reply.unwrap();
            let done = b.receive_probe(a_addr, &confirm, 4).unwrap().reply.unwrap();
            a.receive_probe(b_addr, &done, 5).unwrap();
            let cutover = |a: &mut PairSession, b: &mut PairSession| {
                let mut wire = [0; 128];
                let mut plain = [0; 64];
                let n = a.offer_direct(&mut wire).unwrap();
                let Some(PairPacket::AcceptedOffer(offer)) =
                    b.open(Transport::Hub, &wire[..n], &mut plain) else { panic!("cutover offer") };
                let n = b.acknowledge_direct(offer, &mut wire).unwrap();
                assert_eq!(a.open(Transport::Hub, &wire[..n], &mut plain), Some(PairPacket::DirectActive));
            };
            cutover(a, b);
            cutover(b, a);
        };
        let [mut a_pair, mut b_pair] = make(ENDPOINTS, 7, original_generation);
        let [mut a_c, mut c_a] = make([A, C], 8, original_generation);
        let [mut b_c, mut c_b] = make([B, C], 9, original_generation);
        prove_direct(&mut a_pair, &mut b_pair, a_addr, b_addr);
        prove_direct(&mut a_c, &mut c_a, a_addr, c_addr);
        prove_direct(&mut b_c, &mut c_b, b_addr, c_addr);
        let old_identity = a_pair.identity();
        let mut wire = [0; RELAY_GRANT_BYTES];
        let mut game = [0; 128];
        let mut plain = [0; 128];
        let (transport, in_flight) = a_pair.seal_data(b"before roster", &mut game).unwrap();
        assert_eq!(transport, Transport::Direct(b_addr));

        permit(&mut original, c, true);
        let old_slot = original.allocate(ENDPOINTS, &routes(), &mut entropy).unwrap();
        let original_consent = consent(&original, a);
        let mut old_grant = [0; RELAY_GRANT_BYTES];
        original.seal_grant(old_slot, &mut a.hub, &mut old_grant).unwrap();
        let mut old_path = a_pair.open_relay_grant(&mut a.guest, original_consent, &old_grant, 6, &mut entropy).unwrap();

        const JOINED: MemberId = [6; 16];
        const REPLACEMENT: MemberId = [7; 16];
        active.lock().unwrap().add(seat(JOINED), JOINED, 5);
        let roster = Roster::new(5, CHAIR, [CHAIR, A, B, C, D, JOINED, [0; 16], [0; 16]]).unwrap();
        for control in [&mut *a, &mut *b, &mut *c, &mut *d] {
            synchronize(&mut control.hub, &mut control.guest, roster);
        }
        assert!(a_pair.identity() == old_identity);
        assert_eq!(b_pair.open(Transport::Direct(a_addr), &game[..in_flight], &mut plain),
            Some(PairPacket::Data(b"before roster".len())));
        let (transport, n) = a_pair.seal_data(b"after roster", &mut game).unwrap();
        assert_eq!(transport, Transport::Direct(b_addr));
        assert_eq!(b_pair.open(Transport::Direct(a_addr), &game[..n], &mut plain),
            Some(PairPacket::Data(b"after roster".len())));

        let mut pool = AllocationPool::new(roster, ROOM, 1, 6).unwrap();
        permit(&mut pool, c, true);
        let a_consent = consent(&pool, a);
        let b_consent = consent(&pool, b);
        let c_consent = consent(&pool, c);
        let mut outbound = [0; MAX_FRAME];
        assert!(old_path.prove((&roster, a_consent), a_c.relay_leg().unwrap(), 7, &mut outbound).is_none());
        assert!(a_pair.open_relay_grant(&mut a.guest, a_consent, &old_grant, 7, &mut entropy).is_none());
        assert!(original.seal_grant(old_slot, &mut a.hub, &mut wire).is_none());

        let n = a_pair.fallback(&mut game).unwrap();
        assert_eq!(b_pair.open(Transport::Hub, &game[..n], &mut plain), Some(PairPacket::Fallback));
        let slot = pool.allocate(ENDPOINTS, &routes(), &mut entropy).unwrap();
        pool.seal_grant(slot, &mut a.hub, &mut wire).unwrap();
        let mut a_path = a_pair.open_relay_grant(&mut a.guest, a_consent, &wire, 8, &mut entropy).unwrap();
        assert!(a_pair.open_relay_grant(&mut a.guest, a_consent, &wire, 8, &mut entropy).is_none());
        pool.seal_grant(slot, &mut b.hub, &mut wire).unwrap();
        for wrong in [
            PairIdentity { room: [42; 16], ..old_identity },
            PairIdentity { coordinator_generation: 2, ..old_identity },
            PairIdentity { roster_generation: 6, ..old_identity },
            PairIdentity { members: [B, C], ..old_identity },
        ] {
            let mut wrong = PairSession::new(wrong, B, &[7; 32], [10; 16], 1_000, 1_000, Arc::downgrade(&live)).unwrap();
            assert!(wrong.open_relay_grant(&mut b.guest, b_consent, &wire, 8, &mut entropy).is_none());
        }
        let mut b_path = b_pair.open_relay_grant(&mut b.guest, b_consent, &wire, 8, &mut entropy).unwrap();
        pool.seal_grant(slot, &mut c.hub, &mut wire).unwrap();
        let mut relay = RelayForwarder::new(C);
        relay.set_consent(true);
        relay.install(&mut c.guest, c_consent, &wire).unwrap();

        let mut forwarded = [0; MAX_FRAME];
        let mut scratch = [0; MAX_FRAME];
        let (_, mut len) = a_path.prove((&roster, a_consent), a_c.relay_leg().unwrap(), 9, &mut outbound).unwrap();
        for step in 0..4 {
            let (source, target, path, leg, snapshot) = if step % 2 == 0 {
                (a_addr, b_addr, &mut b_path, &mut b_c, b_consent)
            } else {
                (b_addr, a_addr, &mut a_path, &mut a_c, a_consent)
            };
            let legs = [c_a.relay_leg().unwrap(), c_b.relay_leg().unwrap()];
            assert!(relay.receive((&roster, c_consent), legs, source, &outbound[..len], false));
            let n = relay.dispatch((&roster, c_consent), legs, 10 + step, &mut scratch, false, |to, frame| {
                assert_eq!(to, target);
                forwarded[..frame.len()].copy_from_slice(frame);
                true
            }).unwrap();
            let reply = path.open_proof((&roster, snapshot), leg.relay_leg().unwrap(),
                (c_addr, &forwarded[..n]), 10 + step, &mut outbound).unwrap();
            if step == 3 { assert!(reply.is_none()); } else { len = reply.unwrap(); }
        }
        assert!(a_path.proved() && b_path.proved());
        pool.seal_grant(slot, &mut b.hub, &mut wire).unwrap();
        let [_, mut other_pair] = make(ENDPOINTS, 11, original_generation);
        other_pair.open_relay_grant(&mut b.guest, b_consent, &wire, 14, &mut entropy).unwrap();
        assert!(other_pair.relay_grant_matches(b_path.stamp()));
        assert!(!b_path.can_carry(&other_pair, &roster, b_consent, b_c.relay_leg().unwrap()));

        b_pair.stage_relay_data(b"surviving pair").unwrap();
        let (_, sealed) = b_pair.next_relay().unwrap();
        let (_, len) = b_path.wrap_frame(&b_pair, (&roster, b_consent), b_c.relay_leg().unwrap(),
            FrameClass::Data, sealed, &mut outbound).unwrap();
        let legs = [c_a.relay_leg().unwrap(), c_b.relay_leg().unwrap()];
        assert!(relay.receive((&roster, c_consent), legs, b_addr, &outbound[..len], false));
        let n = relay.dispatch((&roster, c_consent), legs, 15, &mut scratch, false, |to, frame| {
            assert_eq!(to, a_addr);
            forwarded[..frame.len()].copy_from_slice(frame);
            true
        }).unwrap();
        let mut inner = [0; MAX_INNER];
        let (class, len) = a_path.open_frame(&a_pair, (&roster, a_consent), a_c.relay_leg().unwrap(),
            c_addr, &forwarded[..n], &mut inner).unwrap();
        assert_eq!(class, FrameClass::Data);
        assert_eq!(a_pair.open(Transport::Hub, &inner[..len], &mut plain), Some(PairPacket::Data(b"surviving pair".len())));
        assert!(plain[..b"surviving pair".len()] == *b"surviving pair");

        permit(&mut pool, c, false);
        let revoked = consent(&pool, a);
        assert!(!a_path.can_carry(&a_pair, &roster, revoked, a_c.relay_leg().unwrap()));

        let addresses = |control: &mut Controls, roster: Roster| {
            let mut addresses = [Ipv4Addr::UNSPECIFIED; 8];
            for (address, id) in addresses.iter_mut().zip(roster.members()) {
                let slot = if *id == REPLACEMENT { B[0] } else { id[0] };
                *address = Ipv4Addr::new(10, 0, 0, slot);
            }
            let mut wire = [0; 256];
            let n = control.hub.seal_addresses(RosterAddresses { generation: roster.generation(), addresses }, &mut wire).unwrap();
            control.guest.open_addresses(&wire[..n]).unwrap().addresses
        };
        let old_addresses = addresses(a, roster);
        active.lock().unwrap().remove(seat(B), 6);
        let departed = Roster::new(6, CHAIR, [CHAIR, A, C, D, JOINED, [0; 16], [0; 16], [0; 16]]).unwrap();
        synchronize(&mut a.hub, &mut a.guest, departed);
        synchronize(&mut c.hub, &mut c.guest, departed);
        let mut without_b = AllocationPool::new(departed, ROOM, 1, 6).unwrap();
        permit(&mut without_b, c, true);
        let departed_consent = consent(&without_b, a);
        assert!(without_b.allocate(ENDPOINTS, &routes(), &mut entropy).is_none());
        assert!(!a_path.can_carry(&a_pair, &departed, departed_consent, a_c.relay_leg().unwrap()));

        active.lock().unwrap().add(seat(REPLACEMENT), REPLACEMENT, 7);
        let recycled = Roster::new(7, CHAIR, [CHAIR, A, C, D, JOINED, REPLACEMENT, [0; 16], [0; 16]]).unwrap();
        synchronize(&mut a.hub, &mut a.guest, recycled);
        synchronize(&mut c.hub, &mut c.guest, recycled);
        let reused_addresses = addresses(a, recycled);
        assert!(old_addresses[2] == reused_addresses[5]);
        let mut replacement_pool = AllocationPool::new(recycled, ROOM, 1, 6).unwrap();
        permit(&mut replacement_pool, c, true);
        let replacement_consent = consent(&replacement_pool, a);
        assert!(replacement_pool.allocate(ENDPOINTS, &routes(), &mut entropy).is_none());
        assert!(!a_path.can_carry(&a_pair, &recycled, replacement_consent, a_c.relay_leg().unwrap()));
        assert!(a_path.open_frame(&a_pair, (&recycled, replacement_consent), a_c.relay_leg().unwrap(),
            c_addr, &forwarded[..n], &mut inner).is_none());
        let slot = replacement_pool.allocate([A, REPLACEMENT], &routes(), &mut entropy).unwrap();
        replacement_pool.seal_grant(slot, &mut a.hub, &mut wire).unwrap();
        assert!(a_pair.open_relay_grant(&mut a.guest, replacement_consent, &wire, 16, &mut entropy).is_none());
        let [mut new_pair, _] = make([A, REPLACEMENT], 12, recycled.generation());
        assert!(new_pair.open_relay_grant(&mut a.guest, replacement_consent, &wire, 16, &mut entropy).is_some());
    }

    #[test]
    fn release_frees_one_slot_sends_exact_notices_and_ignores_duplicate() {
        let (mut pool, mut peers, _active) = fixture(4);
        let [a, b, c] = peers.as_mut_slice() else { panic!("wrong fixture capacity") };
        permit(&mut pool, c, true);
        let (slot, scope, mut forwarder) = grant(&mut pool, c);
        let a_path = endpoint(&pool, scope, A);
        let b_path = endpoint(&pool, scope, B);
        assert!(pool.allocate_reported(ENDPOINTS, &routes(), None, 0, &mut entropy).is_none());

        let mut wire = [0; RELAY_RELEASE_BYTES];
        a_path.seal_release(&mut a.guest, 0, &mut wire).unwrap();
        let mut receipt = pool.accept_release(&mut a.hub, &wire, 0).unwrap();
        assert!(pool.allocation_serial(slot).is_none());
        assert!(pool.accept_release(&mut a.hub, &wire, 0).is_none());
        let mut notice = [0; RELAY_RELEASE_BYTES];
        assert!(receipt.seal_notice(&mut a.hub, &mut notice).is_none());
        receipt.seal_notice(&mut b.hub, &mut notice).unwrap();
        let key = b.guest.open_relay_release_notice(&notice).unwrap();
        assert!(b_path.matches_release(key));
        assert!(b.guest.open_relay_release_notice(&notice).is_none());
        assert!(receipt.seal_notice(&mut b.hub, &mut notice).is_none());
        receipt.seal_notice(&mut c.hub, &mut notice).unwrap();
        let key = c.guest.open_relay_release_notice(&notice).unwrap();
        assert!(forwarder.apply_release(key));
        assert!(forwarder.forwarding_members(false).is_none());
        assert!(!forwarder.apply_release(key));

        let (_, replacement, _) = grant(&mut pool, c);
        assert_ne!(replacement.serial, scope.serial);
        a_path.seal_release(&mut a.guest, 1, &mut wire).unwrap();
        assert!(pool.accept_release(&mut a.hub, &wire, 1).is_none());
        assert_eq!(pool.allocation_serial(slot), Some(replacement.serial));
        assert_eq!(pool.feedback_stats().release_unapplied, 2);
    }

    #[test]
    fn coordinator_release_notifies_all_participants_and_spares_replacements() {
        let (mut pool, mut peers, _active) = fixture(6);
        let [a, b, c, other] = peers.as_mut_slice() else { panic!("wrong fixture capacity") };
        permit(&mut pool, c, true);
        permit(&mut pool, other, true);
        let (slot, scope, mut relay) = grant(&mut pool, c);
        let paths = [endpoint(&pool, scope, A), endpoint(&pool, scope, B)];
        let sibling_slot = pool.allocate_reported([A, C], &routes()[1..], None, 0, &mut entropy).unwrap();
        let sibling = pool.allocation_serial(sibling_slot).unwrap();

        assert!(pool.release_with_notice([9; 16], 1, 4, scope.serial).is_none());
        assert!(pool.release_with_notice(ROOM, 2, 4, scope.serial).is_none());
        assert!(pool.release_with_notice(ROOM, 1, 3, scope.serial).is_none());
        assert_eq!(pool.allocation_serial(slot), Some(scope.serial));

        let mut receipt = pool.release_with_notice(ROOM, 1, 4, scope.serial).unwrap();
        assert!(pool.allocation_serial(slot).is_none());
        assert!(pool.release_with_notice(ROOM, 1, 4, scope.serial).is_none());
        let (reused_slot, replacement, _) = grant(&mut pool, c);
        assert_eq!(reused_slot, slot);
        assert_ne!(scope.serial, replacement.serial);
        let next = endpoint(&pool, replacement, A);
        assert!(pool.release_with_notice(ROOM, 1, 4, scope.serial).is_none());
        assert_eq!(pool.allocation_serial(slot), Some(replacement.serial));
        assert_eq!(pool.allocation_serial(sibling_slot), Some(sibling));

        let mut wire = [0; RELAY_RELEASE_BYTES];
        assert!(receipt.seal_notice(&mut other.hub, &mut wire).is_none());
        assert!(receipt.seal_notice(&mut a.hub, &mut wire[..RELAY_RELEASE_BYTES - 1]).is_none());
        for (peer, path) in [a, b].into_iter().zip(paths) {
            assert_eq!(receipt.seal_notice(&mut peer.hub, &mut wire), Some(RELAY_RELEASE_BYTES));
            assert_eq!(&wire[..6], b"EDMI\x01\x10");
            let key = peer.guest.open_relay_release_notice(&wire).unwrap();
            assert!(path.matches_release(key));
            assert!(!next.matches_release(key));
            assert!(peer.guest.open_relay_release_notice(&wire).is_none());
            assert!(receipt.seal_notice(&mut peer.hub, &mut wire).is_none());
        }
        assert_eq!(receipt.seal_notice(&mut c.hub, &mut wire), Some(RELAY_RELEASE_BYTES));
        let key = c.guest.open_relay_release_notice(&wire).unwrap();
        assert!(relay.apply_release(key));
        assert!(relay.forwarding_members(false).is_none());
        assert!(receipt.seal_notice(&mut c.hub, &mut wire).is_none());
    }

    #[test]
    fn release_cannot_free_a_replacement_in_a_new_roster() {
        let (mut old, mut peers, active) = fixture(6);
        permit(&mut old, &mut peers[2], true);
        let (_, scope, _) = grant(&mut old, &mut peers[2]);
        let a = endpoint(&old, scope, A);
        let mut wire = [0; RELAY_RELEASE_BYTES];
        a.seal_release(&mut peers[0].guest, 0, &mut wire).unwrap();
        let next = Roster::new(5, CHAIR, [CHAIR, A, B, C, [0; 16], [0; 16], [0; 16], [0; 16]]).unwrap();
        active.lock().unwrap().remove(seat(D), next.generation());
        for peer in &mut peers[..3] {
            synchronize(&mut peer.hub, &mut peer.guest, next);
        }
        let mut pool = AllocationPool::new(next, ROOM, 1, 4).unwrap();
        permit(&mut pool, &mut peers[2], true);
        let (slot, current, _) = grant(&mut pool, &mut peers[2]);
        assert_eq!(scope.serial, current.serial);
        assert!(pool.release_with_notice(ROOM, 1, 4, scope.serial).is_none());
        assert!(pool.accept_release(&mut peers[0].hub, &wire, 0).is_none());
        let mut receipt = old.release_with_notice(ROOM, 1, 4, scope.serial).unwrap();
        assert!(receipt.seal_notice(&mut peers[0].hub, &mut wire).is_none());
        assert_eq!(pool.allocation_serial(slot), Some(current.serial));
        assert_eq!(pool.feedback_stats().release_unapplied, 1);
    }

    #[test]
    fn release_checks_sender_and_preserves_unrelated_allocations() {
        let (mut pool, mut peers, _active) = fixture(6);
        permit(&mut pool, &mut peers[2], true);
        permit(&mut pool, &mut peers[3], true);
        let (first, scope, forwarder) = grant(&mut pool, &mut peers[2]);
        let second = pool.allocate_reported([A, C], &routes()[1..], None, 0, &mut entropy).unwrap();
        let sibling = pool.allocation_serial(second).unwrap();
        let body = ReleaseKey::from_scope(scope).encode();
        let mut wire = [0; RELAY_RELEASE_BYTES];
        for _ in 0..RELEASE_BURST + 1 {
            peers[3].guest.seal_relay_feedback(RELAY_RELEASE_KIND, &body, &mut wire).unwrap();
            assert!(pool.accept_release(&mut peers[3].hub, &wire, 0).is_none());
        }
        assert_eq!(pool.allocation_serial(first), Some(scope.serial));
        assert_eq!(pool.feedback_stats().release_throttled, 1);
        forwarder.seal_release(&mut peers[2].guest, false, 0, &mut wire).unwrap();
        let mut receipt = pool.accept_release(&mut peers[2].hub, &wire, 0).unwrap();
        assert!(receipt.seal_notice(&mut peers[3].hub, &mut wire).is_none());
        assert_eq!(pool.allocation_serial(first), None);
        assert_eq!(pool.allocation_serial(second), Some(sibling));
    }

    /// A carrier's needed admission tunnel takes no room-route place: the
    /// room routes keep their own places beside it, on the same byte windows.
    mod carried_places {
        use super::*;
        use crate::secure::{
            admission_carrier::{encode_datagram, Carrier as Admission, VISITS},
            admission_tunnel::{Endpoint, EndpointRole, Scope as TunnelScope},
            admission_wire::{Datagram, Header as Edra, Kind, Nomination, NominationOp, RouteNotice},
            member_control::RELAY_GRANT_BYTES,
            pair_session::{CURRENT, STREAM, STREAM_OVERHEAD},
            relay::{seal, FrameClass, Header, MAX_FRAME, STREAM_FORWARD_LIMIT, TICK_MS},
            wire::{Context, Message, MEMBER_ADMISSION},
        };

        const NOW: u64 = 1_000;
        /// The measured busiest-window bytes of one routed pair on 207511a (Ruling 1366), as an application gives it.
        const PAIR_PEAK: usize = 87_456;
        /// The same run's join tunnel per other member (Smash's figure, Ruling 1366).
        const TUNNEL_PER_MEMBER: usize = 26_238;
        const GUEST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1_101);
        const MEMBER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1_102);
        const CREATOR: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1_103);
        /// The carried newcomer; C carries it. CHAIR is the creator.
        const NEWCOMER: MemberId = D;
        const CARRIER: usize = 2;

        struct Fixture {
            pool: AllocationPool,
            controls: Vec<Controls>,
            _active: Arc<Mutex<ActiveMembers>>,
            forwarder: Box<RelayForwarder>,
            /// Next stream sequence per room route and direction.
            sequences: [[u64; 2]; crate::secure::relay::ROUTE_PLACES],
        }

        struct Tunnel {
            _life: Arc<()>,
            guest: Endpoint,
            creator: Endpoint,
        }

        /// Bytes held in each allowance of the forwarder at `now`.
        #[derive(Clone, Copy, Debug, Default, PartialEq)]
        struct Spent {
            stream: [usize; 2],
            queued: usize,
        }

        impl Spent {
            fn of(forwarder: &RelayForwarder, now: u64) -> Self {
                let held = |bytes: &crate::secure::relay::Bytes| {
                    let mut live = bytes.clone();
                    assert!(live.spend(now, 0, u32::MAX));
                    live.rotations.iter().map(|&value| value as usize).sum()
                };
                let stream = &forwarder.forwarding.stream.bytes;
                Self { stream: [held(&stream[0]), held(&stream[1])], queued: held(&forwarder.forwarding.bytes) }
            }

            fn minus(self, before: Self) -> Self {
                Self {
                    stream: [self.stream[0] - before.stream[0], self.stream[1] - before.stream[1]],
                    queued: self.queued - before.queued,
                }
            }

            fn total(self) -> usize {
                self.stream[0] + self.stream[1] + self.queued
            }
        }

        impl Fixture {
            fn new() -> Self {
                let (pool, mut controls, _active) = fixture_with_admission(8, true, 1 << CARRIER);
                let mut forwarder = RelayForwarder::new(C);
                let admission = Admission::new(NOW, &mut controls[CARRIER].guest, CREATOR, &mut entropy)
                    .unwrap().expect("the carrier's admitted control");
                forwarder.admission = Some(Box::new(admission));
                // The application's figure for one routed pair (here the measured 207511a peak, R1366).
                forwarder.set_peaks(PAIR_PEAK as u32, TUNNEL_PER_MEMBER as u32);
                Self { pool, controls, _active, forwarder, sequences: [[0; 2]; crate::secure::relay::ROUTE_PLACES] }
            }

            /// The creator granted the newcomer's tunnel through C.
            fn tunnel(&mut self) -> Tunnel {
                let scope = TunnelScope::new(ROOM, 1, 1, [7; 16], [3; 8]).unwrap();
                let guest_hop = scope.guest_hop_key(&[5; 32]);
                let inner = scope.end_to_end_key(&[5; 32]);
                let admission = self.forwarder.admission.as_deref_mut().unwrap();
                assert!(admission.granted_for_fixture(NOW, NEWCOMER, GUEST, scope, [&*guest_hop, &[6; 32]]));
                let life = Arc::new(());
                let mut ends = [(EndpointRole::Guest, &*guest_hop), (EndpointRole::Creator, &[6; 32])].map(|(role, hop)| {
                    Endpoint::new(scope, role, MEMBER, (hop, &*inner), (NOW, NOW + 60_000), Arc::downgrade(&life)).unwrap()
                });
                assert!(ends.iter_mut().all(|end| end.attached(NOW)));
                assert!(self.forwarder.admission_occupied());
                let [guest, creator] = ends;
                Tunnel { _life: life, guest, creator }
            }

            /// One tunnel datagram; `up` is guest to creator. Returns whether
            /// it was forwarded and what it cost each allowance.
            fn through_tunnel(&mut self, tunnel: &mut Tunnel, up: bool, payload: &[u8], now: u64) -> (bool, Spent) {
                let (end, from, to) = if up {
                    (&mut tunnel.guest, GUEST, CREATOR)
                } else {
                    (&mut tunnel.creator, CREATOR, GUEST)
                };
                let mut wire = [0; MAX_FRAME];
                let mut out = [0; MAX_FRAME];
                let (member, len) = end.seal(now, payload, &mut wire).unwrap();
                assert_eq!(member, MEMBER);
                let before = Spent::of(&self.forwarder, now);
                let carrier = &mut self.controls[CARRIER];
                let sent = self.forwarder.admission_forward(&mut carrier.guest, now, (from, &wire[..len]), &mut out,
                    |target, _| target == to).is_some();
                (sent, Spent::of(&self.forwarder, now).minus(before))
            }

            /// One stream frame on room route `index` from its endpoint `direction`.
            fn through_route(&mut self, index: usize, direction: u8, payload: usize, now: u64) -> (bool, Spent) {
                let before = Spent::of(&self.forwarder, now);
                let RelayForwarder { room_routes, forwarding, .. } = &mut *self.forwarder;
                let route = room_routes[index].as_deref_mut().unwrap();
                let side = usize::from(direction);
                self.sequences[index][side] += 1;
                let size = STREAM_OVERHEAD + payload;
                let header = Header { direction, hop: 1, class: FrameClass::Stream, sequence: self.sequences[index][side], size };
                let mut wire = [0; MAX_FRAME];
                let mut out = [0; MAX_FRAME];
                let inner = &mut wire[48..48 + size];
                inner.fill(0x5a);
                inner[..CURRENT.len()].copy_from_slice(CURRENT);
                inner[5] = STREAM;
                let len = seal(header, route.scope, &route.receive[side], size, &mut wire).unwrap();
                let from = route.scope.endpoints[side];
                let sent = route.forward_stream(&mut forwarding.stream, from, &wire[..len], now, &mut out, |_| true).is_some();
                (sent, Spent::of(&self.forwarder, now).minus(before))
            }

            /// A real sealed room grant for `members` through C; a refused
            /// install also frees the coordinator's allocation.
            fn grant(&mut self, members: [MemberId; 2], blocked: bool) -> Option<[u8; 16]> {
                let slot = self.pool.allocate_room_scope(members, C, blocked, &mut entropy).expect("a free room allocation");
                let mut wire = [0; RELAY_GRANT_BYTES];
                let carrier = &mut self.controls[CARRIER];
                self.pool.seal_grant(slot, &mut carrier.hub, &mut wire).unwrap();
                let installed = self.forwarder.install_room_grant(&mut carrier.guest, self.pool.consent(), &wire);
                if installed.is_none() {
                    assert!(self.pool.release(self.pool.allocation_serial(slot).unwrap()));
                }
                installed
            }

            fn stands(&self, nonce: [u8; 16], members: [MemberId; 2]) -> bool {
                self.forwarder.room_grant_members(nonce) == Some(members)
            }

            /// The coordinator's loss-free healthy return of the pair's route.
            fn return_drain(&mut self, members: [MemberId; 2], at: u64) {
                let slot = self.pool.allocations.iter().position(|item| {
                    item.as_ref().is_some_and(|item| item.scope.endpoints == members)
                }).unwrap();
                let serial = self.pool.allocation_serial(slot as u8).unwrap();
                self.pool.allocations[slot].as_mut().unwrap().return_ready_at = Some(at);
                let generation = self.pool.roster.generation();
                let mut receipt = self.pool.return_room_route(ROOM, 1, generation, serial, at).unwrap();
                let mut notice = [0; RELAY_RELEASE_BYTES];
                let carrier = &mut self.controls[CARRIER];
                receipt.seal_notice(&mut carrier.hub, &mut notice).unwrap();
                let drain = carrier.guest.open_relay_return_notice(&notice, at + 100).unwrap();
                assert!(self.forwarder.begin_return_drain(drain));
            }
        }

        #[test]
        fn a_tunnel_holder_installs_both_needed_routes_of_its_newcomer() {
            let mut fixture = Fixture::new();
            let _tunnel = fixture.tunnel();
            let creator_pair = fixture.grant([CHAIR, NEWCOMER], true).expect("the first needed route");
            let third_pair = fixture.grant([A, NEWCOMER], true)
                .expect("the second needed route keeps its own place beside the tunnel");
            assert!(fixture.stands(creator_pair, [CHAIR, NEWCOMER]) && fixture.stands(third_pair, [A, NEWCOMER]));
            assert!(fixture.forwarder.admission_occupied(), "the tunnel stays");

            // Rule changed (Ruling 1365 row 11): four places, filled by bytes. A latency detour takes a
            // free place; a further needed pair does too while its peak fits (room of five: tunnel
            // 104,952 B + 3 x 87,456 B within 374,850 B). The ceiling refuses a fifth; no live route ends.
            let detour = fixture.grant([B, NEWCOMER], false).expect("a latency detour takes a free place");
            let fourth = fixture.grant([A, B], true).expect("a further needed pair that fits");
            assert!(fixture.grant([CHAIR, A], false).is_none(), "four places, not five");
            assert!(fixture.stands(creator_pair, [CHAIR, NEWCOMER]) && fixture.stands(third_pair, [A, NEWCOMER]));
            assert!(fixture.stands(detour, [B, NEWCOMER]) && fixture.stands(fourth, [A, B]));
        }

        #[test]
        fn a_latency_detour_beside_the_tunnel_gives_its_place_only_by_the_healthy_return() {
            let mut fixture = Fixture::new();
            let _tunnel = fixture.tunnel();
            // Rule changed (row 11): four places; the other three carry latency detours here.
            let needed = fixture.grant([CHAIR, NEWCOMER], true).expect("needed route");
            let detour = fixture.grant([B, NEWCOMER], false).expect("the free place may carry a latency detour");
            fixture.grant([A, B], false).expect("a second latency detour");
            fixture.grant([CHAIR, A], false).expect("a third latency detour");
            assert!(fixture.grant([A, NEWCOMER], true).is_none(), "a live route is never ended for another");
            assert!(fixture.stands(detour, [B, NEWCOMER]));

            fixture.return_drain([B, NEWCOMER], NOW);
            let second = fixture.grant([A, NEWCOMER], true).expect("the needed pair takes the returned detour's place");
            assert!(fixture.stands(needed, [CHAIR, NEWCOMER]) && fixture.stands(second, [A, NEWCOMER]));
            assert_eq!(fixture.forwarder.room_grant_members(detour), None);
        }

        #[test]
        /// Rule changed (rows 4 and 11): any pair may stand beside a tunnel; four places by bytes.
        fn when_the_tunnel_ends_its_routes_stand_and_its_bytes_are_free_again() {
            let mut fixture = Fixture::new();
            let _tunnel = fixture.tunnel();
            let creator_pair = fixture.grant([CHAIR, NEWCOMER], true).expect("first needed route");
            let third_pair = fixture.grant([A, NEWCOMER], true).expect("second needed route");
            let foreign = fixture.grant([A, B], true).expect("a foreign needed pair that fits beside the tunnel");
            assert!(fixture.grant([B, NEWCOMER], true).is_none(),
                "a fourth needed pair does not fit beside the tunnel (104,952 + 4 x 87,456 B)");

            fixture.forwarder.clear_member_admission();
            assert!(!fixture.forwarder.admission_occupied());
            assert!(fixture.stands(creator_pair, [CHAIR, NEWCOMER]) && fixture.stands(third_pair, [A, NEWCOMER])
                && fixture.stands(foreign, [A, B]), "the end of the tunnel ends no room route");
            let fourth = fixture.grant([B, NEWCOMER], true).expect("the tunnel's bytes are free again");
            assert!(fixture.grant([CHAIR, A], true).is_none(), "four places");
            assert!(fixture.stands(fourth, [B, NEWCOMER]));
        }

        /// One cookie-returned Hello at the carrier; true when it opened a visit.
        fn visit_opens(fixture: &mut Fixture) -> bool {
            let carrier = &mut fixture.controls[CARRIER];
            let term = carrier.hub.admission_scope().unwrap().1;
            let nomination = Nomination {
                op: NominationOp::Publish, term, serial: 1, epoch: 3, remaining_ms: 10_000, discovery: [4; 20],
            };
            let mut wire = [0; 256];
            let len = carrier.hub.seal_admission_nomination(nomination, &mut wire).unwrap();
            assert!(fixture.forwarder.admission_control(&mut carrier.guest, NOW, &wire[..len], |_, _| false));

            let mut context = Context::fresh(3, [9; 16]);
            context.guest_offer |= MEMBER_ADMISSION;
            let hello = context.packet(Message::Hello, &[1; 16]);
            let header = Edra { kind: Kind::Hello, nomination: 0, route: [7; 16], sequence: 0, cookie: [0; 8] };
            let len = encode_datagram(header, &hello, &[0; 16], &mut wire).unwrap();
            let mut reply = None;
            let answered = fixture.forwarder.admission_receive(&mut carrier.guest, NOW, (GUEST, &wire[..len]), |to, cookie| {
                assert_eq!(to, GUEST);
                reply = Some(cookie.to_vec());
                true
            }, |_| false);
            // No cookie when begin would refuse (row 3): the Hello itself is not answered.
            let Some(reply) = reply.filter(|_| answered) else { return false };
            let cookie = Datagram::decode(&reply).unwrap();
            let returned = Edra { kind: Kind::ReturnedHello, ..cookie.header };
            let tail = *cookie.tail;
            let len = encode_datagram(returned, &hello, &tail, &mut wire).unwrap();
            returned_hello(fixture, &wire[..len])
        }

        /// The Hello's cookie-returned copy at the carrier; true when it opened a visit.
        fn returned_hello(fixture: &mut Fixture, wire: &[u8]) -> bool {
            let carrier = &mut fixture.controls[CARRIER];
            fixture.forwarder.admission_receive(&mut carrier.guest, NOW + 1, (GUEST, wire),
                |_, _| panic!("no cookie for a returned Hello"), |_| true)
        }

        /// A cookie for one Hello, and that Hello's returned copy, not yet sent.
        fn cookie_returned_hello(fixture: &mut Fixture) -> Vec<u8> {
            let carrier = &mut fixture.controls[CARRIER];
            let term = carrier.hub.admission_scope().unwrap().1;
            let nomination = Nomination {
                op: NominationOp::Publish, term, serial: 1, epoch: 3, remaining_ms: 10_000, discovery: [4; 20],
            };
            let mut wire = [0; 256];
            let len = carrier.hub.seal_admission_nomination(nomination, &mut wire).unwrap();
            assert!(fixture.forwarder.admission_control(&mut carrier.guest, NOW, &wire[..len], |_, _| false));
            let mut context = Context::fresh(3, [9; 16]);
            context.guest_offer |= MEMBER_ADMISSION;
            let hello = context.packet(Message::Hello, &[1; 16]);
            let header = Edra { kind: Kind::Hello, nomination: 0, route: [7; 16], sequence: 0, cookie: [0; 8] };
            let len = encode_datagram(header, &hello, &[0; 16], &mut wire).unwrap();
            let mut reply = None;
            assert!(fixture.forwarder.admission_receive(&mut carrier.guest, NOW, (GUEST, &wire[..len]), |_, cookie| {
                reply = Some(cookie.to_vec());
                true
            }, |_| false), "the Hello gets its cookie while the join fits");
            let reply = reply.unwrap();
            let cookie = Datagram::decode(&reply).unwrap();
            let returned = Edra { kind: Kind::ReturnedHello, ..cookie.header };
            let tail = *cookie.tail;
            let len = encode_datagram(returned, &hello, &tail, &mut wire).unwrap();
            wire[..len].to_vec()
        }

        #[test]
        fn a_tunnel_begins_on_a_free_forwarder() {
            let mut free = Fixture::new();
            assert!(visit_opens(&mut free), "the fixture's visit opens on a free forwarder");
            assert!(free.forwarder.admission_occupied());
        }

        /// p23/core-join-beside-routes (a): a helper carrying one latency detour of another pair takes a join.
        #[test]
        fn a_join_begins_beside_a_latency_detour_of_another_pair() {
            let mut fixture = Fixture::new();
            let detour = fixture.grant([A, B], false).expect("a latency detour");
            assert!(visit_opens(&mut fixture), "the join takes no room-route place");
            assert!(fixture.forwarder.admission_occupied());
            assert!(fixture.stands(detour, [A, B]), "the existing route keeps running");
        }

        /// (b), rig rc-m8x2b's K at B: a helper carrying a blocked pair's route takes a join.
        #[test]
        fn a_join_begins_beside_a_blocked_pairs_route() {
            let mut fixture = Fixture::new();
            let blocked = fixture.grant([A, B], true).expect("a blocked pair's route");
            assert!(visit_opens(&mut fixture), "the join takes no room-route place");
            assert!(fixture.stands(blocked, [A, B]));
        }

        /// (c): room routes standing; the join begins too, on the same windows. Rule changed (row 4): a
        /// foreign pair's route may follow beside the join while its peak fits; one that does not fit is
        /// refused before it is installed.
        #[test]
        fn a_join_begins_beside_room_routes_and_a_foreign_route_follows_only_if_it_fits() {
            let mut fixture = Fixture::new();
            let first = fixture.grant([A, B], true).expect("first room route");
            let second = fixture.grant([CHAIR, NEWCOMER], false).expect("second room route");
            assert!(visit_opens(&mut fixture), "the join takes no room-route place");
            assert!(fixture.forwarder.admission_occupied());
            assert!(fixture.stands(first, [A, B]) && fixture.stands(second, [CHAIR, NEWCOMER]));
            let third = fixture.grant([CHAIR, A], true).expect("a foreign needed pair that fits beside the join");
            let fourth = fixture.grant([B, NEWCOMER], true).expect("one more that fits: 104,952 + 3 x 87,456 B");
            assert!(fixture.forwarder.clear_room_grant(second));
            assert!(fixture.grant([A, NEWCOMER], true).is_none(), "a fourth needed pair does not fit beside the join");
            assert!(fixture.stands(first, [A, B]) && fixture.stands(third, [CHAIR, A]) && fixture.stands(fourth, [B, NEWCOMER]));
        }

        /// Point 3: with the stream window full, a latency detour's copies are refused first; the join's
        /// tunnel goes on in the queued allowance (the tunnel is granted here beside the standing detour). (A squeezed detour then returns to direct by its loss
        /// reports and the loss-free drain: `a_lossy_detour_returns_after_three_loss_reports...`,
        /// `healthy_return_drains_chair_stream_in_flight`.)
        #[test]
        fn a_full_window_refuses_a_detours_copies_before_the_joins() {
            let mut fixture = Fixture::new();
            fixture.grant([A, B], false).expect("a latency detour");
            let mut tunnel = fixture.tunnel();
            let mut detour_refused = false;
            for _ in 0..10_000 {
                let (sent, _) = fixture.through_route(0, 0, 400, NOW);
                within_limits(&fixture, NOW);
                if !sent {
                    detour_refused = true;
                    break;
                }
            }
            assert!(detour_refused, "the detour fills the stream window and is then refused");
            let control = [0xc1; 64];
            let (sent, cost) = fixture.through_tunnel(&mut tunnel, true, &control, NOW);
            assert!(sent && cost.queued > 0, "the join's datagram passes in the queued allowance: {cost:?}");
            within_limits(&fixture, NOW);
        }

        /// Install the outside (consent) route the helper carries for another room.
        fn outside_route(fixture: &mut Fixture) {
            permit(&mut fixture.pool, &mut fixture.controls[CARRIER], true);
            fixture.forwarder.set_consent(true);
            let option = RouteOption { relay: C, leg_rtt_ms: [0; 2], spare_bytes_per_second: 1 };
            let slot = fixture.pool.allocate([A, NEWCOMER], &[option], &mut entropy).expect("a consent grant");
            let carrier = &mut fixture.controls[CARRIER];
            let snapshot = consent(&fixture.pool, carrier);
            let mut grant = [0; RELAY_GRANT_BYTES];
            fixture.pool.seal_grant(slot, &mut carrier.hub, &mut grant).unwrap();
            assert!(fixture.forwarder.install(&mut carrier.guest, snapshot, &grant).is_some(), "the outside route");
        }

        fn crowd(fixture: &mut Fixture, routes: usize) {
            for pair in [[A, B], [CHAIR, NEWCOMER], [CHAIR, A], [A, NEWCOMER]].into_iter().take(routes) {
                fixture.grant(pair, true).expect("a needed route that fits");
            }
        }

        /// Ruling 1366 (operator yes): an outside route and a join of the own room share the helper only
        /// when both fit. When they do not, a NEW join whose returned cookie proved itself is turned away
        /// and the helper asks the product to give the outside route back (own room first). A junk
        /// datagram, a Hello and a held join's own traffic never ask that.
        #[test]
        fn an_outside_route_and_an_own_join_share_the_helper_only_when_both_fit() {
            // Both fit: the join begins beside the outside route, and nothing is asked back.
            let mut fixture = Fixture::new();
            outside_route(&mut fixture);
            assert!(visit_opens(&mut fixture));
            assert!(!fixture.forwarder.admission_reclaims_outside(NOW + 1));

            // Crowded after the cookie: the proven join is turned away, and the outside route is asked back.
            let mut fixture = Fixture::new();
            outside_route(&mut fixture);
            let returned = cookie_returned_hello(&mut fixture);
            crowd(&mut fixture, 3);
            assert!(!returned_hello(&mut fixture, &returned), "no room beside the outside route");
            assert!(fixture.forwarder.admission_reclaims_outside(NOW + 2), "own room first");

            // Crowded: a junk datagram asks nothing back.
            let mut fixture = Fixture::new();
            outside_route(&mut fixture);
            crowd(&mut fixture, 3);
            let carrier = &mut fixture.controls[CARRIER];
            assert!(!fixture.forwarder.admission_receive(&mut carrier.guest, NOW, (GUEST, &[0x45; 200]),
                |_, _| panic!("nothing answers junk"), |_| false));
            assert!(!fixture.forwarder.admission_reclaims_outside(NOW + 1));
        }

        /// Reader's standing order (21:59Z): the helper is already full beside its outside route when the
        /// Hello arrives. The Hello still gets its cookie (the join fits without the outside route), the
        /// proven returned Hello is turned away once and asks the outside route back; after the product's
        /// close the guest's next copy of the same returned Hello begins the join.
        #[test]
        fn a_helper_full_beside_its_outside_route_gives_it_back_for_its_own_join() {
            let mut fixture = Fixture::new();
            outside_route(&mut fixture);
            crowd(&mut fixture, 3);
            let returned = cookie_returned_hello(&mut fixture);
            assert!(!returned_hello(&mut fixture, &returned), "turned away once");
            assert!(fixture.forwarder.admission_reclaims_outside(NOW + 2), "own room first");
            // The product's existing close path ends the outside route.
            fixture.forwarder.current = None;
            assert!(returned_hello(&mut fixture, &returned), "the guest's next copy begins the join");
            assert!(fixture.forwarder.admission_occupied());
        }

        /// Counter-case: full without an outside route, a Hello still gets no cookie and nothing is asked back.
        #[test]
        fn a_helper_full_without_an_outside_route_gives_no_cookie() {
            let mut fixture = Fixture::new();
            crowd(&mut fixture, 4);
            assert!(!visit_opens(&mut fixture), "no cookie when the join cannot fit");
            assert!(!fixture.forwarder.admission_reclaims_outside(NOW + 1));
        }

        /// A held join's own traffic never asks the outside route back, even when a further join would
        /// not fit (reader's honest case, rooms of seven or eight).
        #[test]
        fn a_held_joins_own_traffic_asks_nothing_back() {
            let mut fixture = Fixture::new();
            outside_route(&mut fixture);
            let returned = cookie_returned_hello(&mut fixture);
            assert!(returned_hello(&mut fixture, &returned), "the join begins beside the outside route");
            crowd(&mut fixture, 2);
            // Its own copy again goes to the held visit, not to begin.
            let _ = returned_hello(&mut fixture, &returned);
            assert!(!fixture.forwarder.admission_reclaims_outside(NOW + 2));
        }

        /// The visit table (Ruling 1366): each join on its own guest address and route.
        fn guest(index: usize) -> SocketAddrV4 {
            SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2 + index as u8), 1_104 + index as u16)
        }

        fn route(index: usize) -> [u8; 16] {
            [7 + index as u8; 16]
        }

        /// The carrier's nomination (serial 1, epoch 3), once per fixture.
        fn publish(fixture: &mut Fixture) {
            let carrier = &mut fixture.controls[CARRIER];
            let term = carrier.hub.admission_scope().unwrap().1;
            let nomination = Nomination {
                op: NominationOp::Publish, term, serial: 1, epoch: 3, remaining_ms: 10_000, discovery: [4; 20],
            };
            let mut wire = [0; 256];
            let len = carrier.hub.seal_admission_nomination(nomination, &mut wire).unwrap();
            assert!(fixture.forwarder.admission_control(&mut carrier.guest, NOW, &wire[..len], |_, _| false));
        }

        /// A Hello from `guest` on `route`; its cookie-returned copy if the carrier answered with a cookie.
        fn cookie_for(fixture: &mut Fixture, guest: SocketAddrV4, route: [u8; 16], now: u64) -> Option<Vec<u8>> {
            let mut context = Context::fresh(3, [route[0] ^ 0x5a; 16]);
            context.guest_offer |= MEMBER_ADMISSION;
            let hello = context.packet(Message::Hello, &[1; 16]);
            let header = Edra { kind: Kind::Hello, nomination: 0, route, sequence: 0, cookie: [0; 8] };
            let mut wire = [0; 256];
            let len = encode_datagram(header, &hello, &[0; 16], &mut wire).unwrap();
            let carrier = &mut fixture.controls[CARRIER];
            let mut reply = None;
            let answered = fixture.forwarder.admission_receive(&mut carrier.guest, now, (guest, &wire[..len]), |to, cookie| {
                assert_eq!(to, guest);
                reply = Some(cookie.to_vec());
                true
            }, |_| false);
            let reply = reply.filter(|_| answered)?;
            let cookie = Datagram::decode(&reply).unwrap();
            let returned = Edra { kind: Kind::ReturnedHello, ..cookie.header };
            let tail = *cookie.tail;
            let len = encode_datagram(returned, &hello, &tail, &mut wire).unwrap();
            Some(wire[..len].to_vec())
        }

        /// A cookie-returned Hello from `guest`; true when it opened (or continued) that guest's visit.
        fn returned_from(fixture: &mut Fixture, guest: SocketAddrV4, wire: &[u8], now: u64) -> bool {
            let carrier = &mut fixture.controls[CARRIER];
            fixture.forwarder.admission_receive(&mut carrier.guest, now, (guest, wire),
                |_, _| panic!("no cookie for a returned Hello"), |_| true)
        }

        /// The room size the carrier's `claim` uses (its roster).
        fn members(fixture: &Fixture) -> usize {
            fixture.controls[CARRIER].guest.relay_roster().map_or(MAX_ROOM_MEMBERS, |roster| roster.members().len())
        }

        fn joins_held(fixture: &Fixture) -> usize {
            fixture.forwarder.admission.as_deref().map_or(0, |carrier| carrier.joins_held())
        }

        /// Whether one more join fits the byte budget beside everything accepted.
        fn join_fits(fixture: &Fixture) -> bool {
            let n = members(fixture);
            fixture.forwarder.fits(n, fixture.forwarder.tunnel_peak(n))
        }

        /// Begin joins one after another while the budget and the table allow; returns their returned Hellos.
        fn fill(fixture: &mut Fixture) -> Vec<Vec<u8>> {
            let mut held = Vec::new();
            while held.len() < VISITS && join_fits(fixture) {
                let index = held.len();
                let now = NOW + 2 * index as u64;
                let wire = cookie_for(fixture, guest(index), route(index), now).expect("a cookie while the join fits");
                assert!(returned_from(fixture, guest(index), &wire, now + 1), "join {index} begins");
                held.push(wire);
            }
            assert_eq!(joins_held(fixture), held.len());
            held
        }

        /// Joins fill the table up to what the budget allows; one more gets no cookie and no held join is touched.
        #[test]
        fn joins_fill_the_table_to_the_budget_and_one_more_gets_no_cookie() {
            let mut fixture = Fixture::new();
            publish(&mut fixture);
            let held = fill(&mut fixture);
            assert!(held.len() > 1, "the budget takes more than one join here");
            let n = members(&fixture);
            assert_eq!(fixture.forwarder.committed(n), held.len() * fixture.forwarder.tunnel_peak(n), "each join is charged");
            let next = held.len();
            assert!(cookie_for(&mut fixture, guest(next), route(next), NOW + 100).is_none(), "no cookie for one more");
            assert_eq!(joins_held(&fixture), held.len());
            for (index, wire) in held.iter().enumerate() {
                assert!(returned_from(&mut fixture, guest(index), wire, NOW + 101), "join {index}'s own copy reaches its visit");
            }
        }

        /// Joins at once with one place left: every Hello fits and gets a cookie; the first proven one takes the
        /// place and the next is refused at begin, holding nothing.
        #[test]
        fn joins_at_once_with_one_place_left() {
            let mut fixture = Fixture::new();
            publish(&mut fixture);
            let held = fill(&mut fixture);
            // Free one place again (the creator closes the last join's route).
            let last = held.len() - 1;
            let carrier = &mut fixture.controls[CARRIER];
            let mut wire = [0; 256];
            let close = RouteNotice { nomination: 1, route: route(last), grant: None };
            let len = carrier.hub.seal_admission_route(&close, &mut wire).unwrap();
            assert!(fixture.forwarder.admission_control(&mut carrier.guest, NOW + 50, &wire[..len], |_, _| false));
            assert!(join_fits(&fixture));
            let (a, b) = (held.len(), held.len() + 1);
            let first = cookie_for(&mut fixture, guest(a), route(a), NOW + 60).expect("a cookie while one join fits");
            let second = cookie_for(&mut fixture, guest(b), route(b), NOW + 60).expect("a cookie while one join fits");
            assert!(returned_from(&mut fixture, guest(a), &first, NOW + 61), "the first proven join takes the place");
            assert!(!returned_from(&mut fixture, guest(b), &second, NOW + 61), "the next no longer fits");
            assert_eq!(joins_held(&fixture), held.len());
        }

        /// The give-back flag comes only from a NEW, proven join that does not fit beside the outside route; the
        /// held joins' own traffic never sets it.
        #[test]
        fn a_new_proven_join_that_does_not_fit_asks_the_outside_route_back() {
            let mut fixture = Fixture::new();
            outside_route(&mut fixture);
            publish(&mut fixture);
            let held = fill(&mut fixture);
            let next = held.len();
            let proven = cookie_for(&mut fixture, guest(next), route(next), NOW + 100);
            for (index, wire) in held.iter().enumerate() {
                assert!(returned_from(&mut fixture, guest(index), wire, NOW + 101), "join {index}'s own copy");
            }
            assert!(!fixture.forwarder.admission_reclaims_outside(NOW + 101), "held joins ask nothing back");
            let proven = proven.expect("the Hello gets its cookie when the join would fit without the outside route");
            assert!(!returned_from(&mut fixture, guest(next), &proven, NOW + 102), "no room beside the outside route");
            assert!(fixture.forwarder.admission_reclaims_outside(NOW + 102), "own room first for the new proven join");
        }

        /// Isolation: one join's returned cookie never opens or continues another's visit, and one guest or route
        /// never holds two visits.
        #[test]
        fn one_joins_cookie_and_route_never_serve_another() {
            let mut fixture = Fixture::new();
            publish(&mut fixture);
            let a = cookie_for(&mut fixture, guest(0), route(0), NOW).expect("the first join's cookie");
            assert!(returned_from(&mut fixture, guest(0), &a, NOW + 1));
            assert!(!returned_from(&mut fixture, guest(1), &a, NOW + 2), "a cookie from another address opens nothing");
            assert!(cookie_for(&mut fixture, guest(1), route(0), NOW + 3).is_none(), "no cookie for a held route");
            assert!(cookie_for(&mut fixture, guest(0), route(2), NOW + 4).is_none(), "no further visit for a held guest");
            assert_eq!(joins_held(&fixture), 1);
        }

        /// One carried join ends (the creator closes its route) and no other visit is touched; the helper leaving
        /// ends them all.
        #[test]
        fn one_join_ends_alone_and_the_helper_leaving_ends_all() {
            let mut fixture = Fixture::new();
            publish(&mut fixture);
            let held = fill(&mut fixture);
            let carrier = &mut fixture.controls[CARRIER];
            let mut wire = [0; 256];
            let close = RouteNotice { nomination: 1, route: route(0), grant: None };
            let len = carrier.hub.seal_admission_route(&close, &mut wire).unwrap();
            assert!(fixture.forwarder.admission_control(&mut carrier.guest, NOW + 50, &wire[..len], |_, _| false));
            assert_eq!(joins_held(&fixture), held.len() - 1, "the other joins are untouched");
            for (index, wire) in held.iter().enumerate().skip(1) {
                assert!(returned_from(&mut fixture, guest(index), wire, NOW + 51), "join {index}'s visit goes on");
            }
            fixture.forwarder.clear_member_admission();
            assert_eq!(joins_held(&fixture), 0);
            assert!(!fixture.forwarder.admission_occupied());
        }

        /// Ruling 1366, room of eight with the caller's figures: a tunnel (26,238 B per other member,
        /// 183,666 B) and two blocked pairs of 87,456 B fit in 374,850 B; a third pair or a second
        /// tunnel does not, and is refused before it is accepted. Without the caller's figure, bytes alone.
        #[test]
        fn a_full_budget_refuses_a_third_pair_or_a_second_tunnel_before_acceptance() {
            let mut fixture = Fixture::new();
            let tunnel = fixture.forwarder.tunnel_peak(8);
            assert_eq!(tunnel, TUNNEL_PER_MEMBER * 7);
            let _tunnel = fixture.tunnel();
            assert!(fixture.forwarder.fits(8, PAIR_PEAK));
            fixture.grant([A, B], true).expect("first blocked pair");
            assert!(fixture.forwarder.fits(8, PAIR_PEAK), "the second pair fits");
            fixture.grant([CHAIR, A], true).expect("second blocked pair");
            assert_eq!(fixture.forwarder.committed(8), tunnel + 2 * PAIR_PEAK);
            assert!(!fixture.forwarder.fits(8, PAIR_PEAK), "a third pair is refused");
            assert!(!fixture.forwarder.fits(8, tunnel), "a second tunnel is refused");
            // A latency detour needs no reservation: it still takes a free place and gives way first.
            assert!(fixture.grant([B, NEWCOMER], false).is_some());
            // Without the caller's figure nothing is reserved: the drop order alone applies.
            fixture.forwarder.set_peaks(0, 0);
            assert!(fixture.forwarder.fits(8, 0) && fixture.forwarder.committed(8) == 0);
        }
        /// Ruling 1366 (A): the spare a helper reports is its own headroom beyond what it has accepted.
        #[test]
        fn the_reported_spare_is_the_helpers_measured_headroom() {
            let mut fixture = Fixture::new();
            assert_eq!(fixture.forwarder.spare_units(8, NOW), (374_850 / 32) as u16);
            let _tunnel = fixture.tunnel();
            assert_eq!(fixture.forwarder.spare_units(8, NOW), ((374_850 - TUNNEL_PER_MEMBER * 7) / 32) as u16);
        }

        #[test]
        fn an_outside_route_gets_no_extra_room_route_place() {
            let mut fixture = Fixture::new();
            // A volunteer's outside route spends the same windows; it is not
            // an in-room tunnel and changes no room-route place.
            assert!(fixture.forwarder.volunteer_byte_window()[0].spend(NOW, 1_000, STREAM_FORWARD_LIMIT));
            assert!(!fixture.forwarder.admission_occupied());
            // Rule changed (row 11): four places, by bytes (4 x 87,456 B fits in 374,850 B).
            let first = fixture.grant([A, B], true).expect("first room route");
            let second = fixture.grant([CHAIR, NEWCOMER], true).expect("second room route");
            let third = fixture.grant([A, NEWCOMER], true).expect("third room route");
            let fourth = fixture.grant([B, NEWCOMER], true).expect("fourth room route");
            assert!(fixture.grant([CHAIR, A], false).is_none(), "four places");
            assert!(fixture.stands(first, [A, B]) && fixture.stands(second, [CHAIR, NEWCOMER]));
            assert!(fixture.stands(third, [A, NEWCOMER]) && fixture.stands(fourth, [B, NEWCOMER]));
        }

        const LIMIT: usize = STREAM_FORWARD_LIMIT as usize;
        const QUEUED: usize = crate::secure::relay::FORWARD_LIMIT as usize;

        /// Within one allowance window: the helper's one stream allowance (both
        /// directions together, Ruling 1346) and the queued one at or under their limits.
        fn within_limits(fixture: &Fixture, now: u64) -> Spent {
            let held = Spent::of(&fixture.forwarder, now);
            assert!(held.stream[0] + held.stream[1] <= LIMIT && held.queued <= QUEUED, "{held:?}");
            assert!(held.total() <= LIMIT + QUEUED);
            held
        }

        #[test]
        fn three_users_never_exceed_the_shared_allowances() {
            let mut fixture = Fixture::new();
            let mut tunnel = fixture.tunnel();
            fixture.grant([CHAIR, NEWCOMER], true).expect("first needed route");
            fixture.grant([A, NEWCOMER], true).expect("second needed route");

            let mut forwarded = [Spent::default(); 3];
            let mut costs = [0_usize; 3];
            let mut refused = [false; 3];
            let payload = [0x5a; 300];
            while refused.contains(&false) {
                for user in 0..3 {
                    let before = within_limits(&fixture, NOW);
                    let (sent, cost) = if user == 0 {
                        fixture.through_tunnel(&mut tunnel, true, &payload, NOW)
                    } else {
                        fixture.through_route(user - 1, 0, payload.len(), NOW)
                    };
                    within_limits(&fixture, NOW);
                    if sent {
                        assert!(cost.total() > 0 && cost.stream[1] == 0);
                        assert!(user == 0 || cost.queued == 0, "a room route never spends the queued allowance");
                        costs[user] = cost.total();
                        let f = &mut forwarded[user];
                        *f = Spent { stream: [f.stream[0] + cost.stream[0], 0], queued: f.queued + cost.queued };
                    } else {
                        assert_eq!(cost, Spent::default());
                        refused[user] = true;
                        // Refused only when the allowances it may use are full.
                        assert!(costs[user] != 0 && before.stream[0] + costs[user] > LIMIT, "{before:?}");
                        if user == 0 {
                            assert!(before.queued + costs[0] > QUEUED, "the tunnel may go on in the queued allowance: {before:?}");
                        }
                    }
                }
            }
            let held = within_limits(&fixture, NOW);
            assert_eq!(forwarded.iter().map(|f| f.stream[0]).sum::<usize>(), held.stream[0]);
            assert_eq!(forwarded[0].queued, held.queued, "only the tunnel spends the queued allowance");
            assert!(forwarded.iter().all(|f| f.stream[0] > 0), "all three share the stream window: {forwarded:?}");
            assert!(forwarded[0].queued > 0, "the tunnel went on in the queued allowance: {forwarded:?}");
        }

        /// Ruling 1336 point 2: the two routes keep both stream windows full
        /// for 30 s while the tunnel carries only control; every control
        /// datagram passes, in the queued allowance, and the routes lose nothing to it.
        #[test]
        fn tunnel_control_passes_while_routes_fill_the_stream_windows_for_30_s() {
            let mut fixture = Fixture::new();
            let mut tunnel = fixture.tunnel();
            fixture.grant([CHAIR, NEWCOMER], true).expect("first needed route");
            fixture.grant([A, NEWCOMER], true).expect("second needed route");

            let control = [0xc1; 64];
            let route_cost = crate::secure::relay::stream_wire_cost(STREAM_OVERHEAD + 400);
            let ticks = 30_000 / TICK_MS;
            let (mut offered, mut passed) = (0, 0);
            let mut route_bytes = [0_usize; 2];
            let mut tunnel_bytes = Spent::default();
            for tick in 0..ticks {
                let now = NOW + tick * TICK_MS;
                // Both routes, both directions, one frame each in turn until the one allowance is full.
                let mut open = [[true; 2]; 2];
                while open.iter().flatten().any(|&more| more) {
                    for direction in 0..2_u8 {
                        for (route, open_route) in open.iter_mut().enumerate() {
                            if !open_route[usize::from(direction)] {
                                continue;
                            }
                            let before = within_limits(&fixture, now);
                            let (sent, cost) = fixture.through_route(route, direction, 400, now);
                            if !sent {
                                assert!(before.stream[0] + before.stream[1] + route_cost > LIMIT,
                                    "a route is refused only on a full window");
                                open_route[usize::from(direction)] = false;
                                continue;
                            }
                            assert_eq!(cost.queued, 0);
                            route_bytes[usize::from(direction)] += cost.total();
                        }
                    }
                }
                for up in [true, false] {
                    offered += 1;
                    let (sent, cost) = fixture.through_tunnel(&mut tunnel, up, &control, now);
                    within_limits(&fixture, now);
                    if sent {
                        passed += 1;
                        tunnel_bytes = Spent {
                            stream: [tunnel_bytes.stream[0] + cost.stream[0], tunnel_bytes.stream[1] + cost.stream[1]],
                            queued: tunnel_bytes.queued + cost.queued,
                        };
                    }
                }
            }
            println!("30 s: tunnel control {passed}/{offered}, tunnel bytes {tunnel_bytes:?}, route bytes {route_bytes:?}");
            assert!(route_bytes.iter().all(|&bytes| bytes > 0));
            assert_eq!(passed, offered, "every control datagram passes; tunnel bytes {tunnel_bytes:?}");
            assert!(tunnel_bytes.queued > 0);
        }

        /// Frames already queued keep the queued allowance's bytes and their order.
        #[test]
        fn queued_frames_keep_their_bytes_before_a_tunnel_datagram() {
            for queued_frame in [false, true] {
                let mut fixture = Fixture::new();
                let mut tunnel = fixture.tunnel();
                fixture.grant([CHAIR, NEWCOMER], true).expect("first needed route");
                fixture.grant([A, NEWCOMER], true).expect("second needed route");
                let control = [0xc1; 64];
                let (sent, cost) = fixture.through_tunnel(&mut tunnel, true, &control, NOW);
                assert!(sent && cost.queued == 0, "with room in the stream window the tunnel spends that");
                let tunnel_cost = cost.stream[0];
                let held = Spent::of(&fixture.forwarder, NOW).stream[0];
                assert!(fixture.forwarder.forwarding.stream.bytes[0].spend(NOW, LIMIT - held, STREAM_FORWARD_LIMIT),
                    "the room routes' stream window is full");

                // One control frame waits for the queued allowance, which has
                // room for it or for the tunnel datagram, not for both.
                let size = 100;
                let frame_cost = size + 48 + 16 + 28;
                let left = tunnel_cost + frame_cost - 1;
                assert!(fixture.forwarder.forwarding.bytes.spend(NOW, QUEUED - left, u32::from(crate::secure::relay::FORWARD_LIMIT)));
                let RelayForwarder { room_routes, forwarding, .. } = &mut *fixture.forwarder;
                let route = room_routes[1].as_deref_mut().unwrap();
                if queued_frame {
                    let header = Header { direction: 0, hop: 1, class: FrameClass::Control, sequence: 1, size };
                    let mut wire = [0; MAX_FRAME];
                    wire[48..48 + size].fill(0);
                    wire[48..53].copy_from_slice(b"EDMI\x01");
                    let len = seal(header, route.scope, &route.receive[0], size, &mut wire).unwrap();
                    let from = route.scope.endpoints[0];
                    assert!(route.receive(forwarding, from, &wire[..len]).is_some());
                    assert_eq!(forwarding.queue.len(), 1);
                }
                let (sent, _) = fixture.through_tunnel(&mut tunnel, true, &control, NOW);
                assert_eq!(sent, !queued_frame, "the tunnel takes only what the queued frames leave");
                if queued_frame {
                    let RelayForwarder { room_routes, forwarding, .. } = &mut *fixture.forwarder;
                    let route = room_routes[1].as_deref_mut().unwrap();
                    let target = route.scope.endpoints[1];
                    let mut out = [0; MAX_FRAME];
                    assert!(route.dispatch(forwarding, NOW, target, &mut out, |_| true).is_some(), "the queued frame goes first");
                    assert!(forwarding.queue.is_empty());
                }
                within_limits(&fixture, NOW);
            }
        }

        /// Ruling 1343: a relay that installs a grant on no path releases it
        /// with the existing EDMI 16, once, and the coordinator frees the slot.
        #[test]
        fn a_refused_grant_is_released_once_and_frees_the_pairs_slot() {
            let mut fixture = Fixture::new();
            let _tunnel = fixture.tunnel();
            permit(&mut fixture.pool, &mut fixture.controls[CARRIER], true);
            fixture.forwarder.set_consent(true);
            let option = RouteOption { relay: C, leg_rtt_ms: [0; 2], spare_bytes_per_second: 1 };
            let slot = fixture.pool.allocate([A, NEWCOMER], &[option], &mut entropy).expect("a consent grant");
            let carrier = &mut fixture.controls[CARRIER];
            let snapshot = consent(&fixture.pool, carrier);
            let mut grant = [0; RELAY_GRANT_BYTES];
            fixture.pool.seal_grant(slot, &mut carrier.hub, &mut grant).unwrap();
            // As at R in st-m4-green: neither install path takes it while the tunnel is held.
            assert!(fixture.forwarder.install_room_grant(&mut carrier.guest, snapshot, &grant).is_none());
            assert!(fixture.forwarder.install(&mut carrier.guest, snapshot, &grant).is_none());

            let mut release = [0; RELAY_RELEASE_BYTES];
            let mut forged = grant;
            forged[60] ^= 1;
            assert!(fixture.forwarder.seal_refusal(&mut carrier.guest, snapshot, &forged, NOW, &mut release).is_none());
            assert!(fixture.forwarder.seal_refusal(&mut carrier.guest, snapshot, &grant, NOW, &mut release).is_some(),
                "the refused grant is released");
            let mut again = [0; RELAY_RELEASE_BYTES];
            assert!(fixture.forwarder.seal_refusal(&mut carrier.guest, snapshot, &grant, NOW + 1, &mut again).is_none(),
                "once per grant");
            assert!(fixture.pool.accept_release(&mut carrier.hub, &release, NOW).is_some());
            assert_eq!(fixture.pool.allocation_serial(slot), None, "the pair's slot is free at once");
            assert!(fixture.pool.accept_release(&mut carrier.hub, &release, NOW).is_none(), "a replayed release changes nothing");
        }

        #[test]
        fn only_a_grant_this_relay_did_not_take_is_released() {
            let mut fixture = Fixture::new();
            let mut wire = [0; RELAY_GRANT_BYTES];
            let mut release = [0; RELAY_RELEASE_BYTES];
            let slot = fixture.pool.allocate_room_scope([A, B], C, true, &mut entropy).unwrap();
            let carrier = &mut fixture.controls[CARRIER];
            fixture.pool.seal_grant(slot, &mut carrier.hub, &mut wire).unwrap();
            assert!(fixture.forwarder.install_room_grant(&mut carrier.guest, fixture.pool.consent(), &wire).is_some());
            assert!(fixture.forwarder.seal_refusal(&mut carrier.guest, fixture.pool.consent(), &wire, NOW, &mut release).is_none(),
                "an installed grant is not released");
            let slot = fixture.pool.allocate_room_scope([C, NEWCOMER], A, true, &mut entropy).unwrap();
            fixture.pool.seal_grant(slot, &mut carrier.hub, &mut wire).unwrap();
            assert!(fixture.forwarder.seal_refusal(&mut carrier.guest, fixture.pool.consent(), &wire, NOW, &mut release).is_none(),
                "a grant naming this member as an endpoint is not its to refuse");
        }

        /// Ruling 1346: one helper carries 350,000 B/s of gameplay, up and
        /// down. Measured peak: 69 copies/s per player and pair direction,
        /// payload 153 B (174 B with the room's framing on a route). A 4-player
        /// room: the carried newcomer's two pathless pairs on the routes. An
        /// 8-player room: two pairs on the routes, five more in the tunnel.
        /// Nothing is refused at peak; above the limit control still passes.
        fn carried_peak(tunnel_pairs: u32, scale_percent: u32) -> (u64, u64, u64) {
            let mut fixture = Fixture::new();
            let mut tunnel = fixture.tunnel();
            fixture.grant([CHAIR, NEWCOMER], true).expect("first needed route");
            fixture.grant([A, NEWCOMER], true).expect("second needed route");
            // Streams: (route index or none for the tunnel, direction).
            let mut streams: Vec<(Option<usize>, u8)> = vec![(Some(0), 0), (Some(0), 1), (Some(1), 0), (Some(1), 1)];
            for _ in 0..tunnel_pairs {
                streams.push((None, 0));
                streams.push((None, 1));
            }
            let per_tick = 69 * scale_percent * TICK_MS as u32; // copies x 100 x 1000 per tick
            let mut owed = vec![0_u32; streams.len()];
            let (mut sent, mut refused, mut control_refused) = (0, 0, 0);
            let game = [0x5a; 153];
            let control = [0xc1; 64];
            for tick in 0..3 * 17 {
                let now = NOW + tick * TICK_MS;
                for (index, &(route, direction)) in streams.iter().enumerate() {
                    owed[index] += per_tick;
                    while owed[index] >= 100_000 {
                        owed[index] -= 100_000;
                        let (ok, _) = match route {
                            Some(route) => fixture.through_route(route, direction, 174, now),
                            None => fixture.through_tunnel(&mut tunnel, direction == 0, &game, now),
                        };
                        within_limits(&fixture, now);
                        if ok { sent += 1 } else { refused += 1 }
                    }
                }
                for up in [true, false] {
                    if !fixture.through_tunnel(&mut tunnel, up, &control, now).0 {
                        control_refused += 1;
                    }
                }
            }
            (sent, refused, control_refused)
        }

        #[test]
        fn a_helper_carries_a_four_and_an_eight_player_room_at_the_measured_peak() {
            for (players, tunnel_pairs) in [(4, 0), (8, 5)] {
                let (sent, refused, control) = carried_peak(tunnel_pairs, 100);
                assert_eq!((refused, control), (0, 0), "{players} players: {sent} copies sent");
            }
            // Routes above the limit: some copies are refused, never the tunnel's control (it may spill into the
            // queued allowance). Game copies in the tunnel are held to their share at the ENet ends (Eden's
            // TunnelBudget), which this core case does not model.
            let (_, refused, control) = carried_peak(0, 500);
            assert!(refused > 0);
            assert_eq!(control, 0, "control passes when gameplay is at the limit");
        }

        /// Batch 2 red cases (DESIGN-paths.md).
        mod session_red;
    }
}
