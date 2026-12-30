//! Participant relay, plan step S6: route reports, relay selection, allocation and grants
//! (Rulings 801/804/806/807/808), with the shared core's seal, open and choice only. No
//! framing, figure, limit or timer of our own.
//!
//! Member: once its room snapshot names at least one consenting member, it tells the
//! coordinator its ROUTE REPORT (EDMI 15, 74 bytes): per roster member the core's frozen
//! direct-proof turnaround of its pair (`relay_leg_rtt_ms`, 0 without a live leg) and its
//! spare forwarding capacity (the core clamps it; 0 while its own row is Off). The core
//! decides when one is due (2 s minimum interval, 5 ms / 1 KiB/s change thresholds, no
//! refresh and no age-out); this only offers the pass. An all-Off room reports nothing.
//!
//! Coordinator: the core keeps each member's last report in the pool (`accept_route_report`).
//! For a pair that has no direct path, the candidates are the consenting members other
//! than the two endpoints whose direct legs to both endpoints are independently proved;
//! the core's `allocate_reported` ranks them (reported, then RTT sum, then spare, then roster
//! order) and allocates the room's one slot. The coordinator reads the allocation's serial
//! before it distributes the grant (EDMI 14) to the relay and both endpoints on their
//! admitted controls. No candidate, or no free slot: the pair stays on the creator hub as
//! today.
//!
//! Step S7: an endpoint whose pair is direct both ways again releases the grant (EDMI 16,
//! 72 bytes) on its control. The core frees the slot for that exact grant only, and its
//! receipt seals the same release once for each of the grant's other two members, which
//! the coordinator tells on their controls before any new grant. When the coordinator
//! itself drops a grant a member holds (changed evidence, a lost proved leg, a member no
//! longer current), the issuing pool's `release_with_notice` frees the slot and its receipt
//! seals the same notice once for each of the grant's three members, told the same way. A
//! consent change or a roster change drops every grant in the core already; the members
//! drop theirs with the snapshot or the roster they are told. A replaced pool's notices go
//! with it.
//!
//! Where the coordinator learns which pairs lack a direct path and which legs are proved
//! is the `Evidence` seam below. The core keeps the reports' rows to itself (it ranks, the
//! caller qualifies). R812 requires independent reachability and hub-fallback observations.
//!
//! Stranded (S6b, Ruling 812 (i)): the coordinator itself carries the pair's game data on
//! the hub after the pair's fallback (`Coordinator::carried`, from the room server's
//! forwarding of an authenticated member's frame). The pair frame's kind is read from its
//! plain header only; nothing is opened, counted or timed. A fallback also ends the proof
//! of that pair's own leg; an accept (one end lets direct packets in again) ends the
//! pair's fallback.
//!
//! Proved (S6c, Ruling 814): the core's own reachability collection (EDAE 9) and report
//! (EDAE 10) on the admitted controls (EDMI 7). Each NEW stranded observation asks for one
//! collection (a newer one replaces the open one), only when some stranded pair of current
//! seats has a consenting candidate. A stranded pair the hub still carries, without a grant,
//! asks again when its traffic resumes once the last collection is a steady window old (Ruling
//! 828 item 6: the candidates' legs may have been idle then; no keepalive). A member answers with the core's report built from
//! its own pairs' direct evidence; the coordinator files each report through the core and
//! adds the core's mutual-edge graph to `proved`. A proved leg goes with its own hub
//! fallback, and with the pool (roster, term) or its consent. Charged to the room's
//! reliable allowance like every control; no figure, timer or framing of our own.
use std::time::Instant;

use eden_mainline_adapter::secure::{
    authority_control::{Message, HEADER_BYTES as MESSAGE_HEADER, REACHABILITY_COLLECTION, REACHABILITY_REPORT},
    member_control::{MemberControl, Roster, CONTROL_OVERHEAD, RELAY_GRANT_BYTES},
    pair_session::{PairSession, PAIR_OVERHEAD},
    reachability::{Collection, Reports, CONTEXT_BYTES, REPORT_BYTES},
    relay::{AllocationPool, Consent, EndpointPath, RelayHubRtt, RelayLegSample, RelayRouteDecision, RelayRouteEvidence, RelayStreamSample, ReleaseReceipt, RouteOption,
        RELAY_RELEASE_BYTES, ROUTE_REPORT_BYTES, ROUTE_REPORT_V2_BYTES, ROUTE_REQUEST_DETOUR, ROUTE_RETURN_DIRECT,
        UNKNOWN_ACK_DELAY_MS},
    wire_view::{self, FrameView, MemberKind, PairKind},
};

use super::{member_header, RELEASE};

use super::{consent, Id};

/// A refused report can only be the head: we sealed it on an empty outbox.
/// No unsent measurement crosses a roster, consent or hand-over boundary.
pub(crate) fn discard_report(outbox: &mut std::collections::VecDeque<Box<[u8]>>) {
    if outbox.front().is_some_and(|frame| frame.starts_with(REPORT)) { outbox.pop_front(); }
}

/// The member-control header of a route report. The core opens the frame; this only routes.
const REPORT: &[u8; 6] = &member_header(MemberKind::RouteReport);

/// The most members a roster holds (the core's report has one RTT per roster index).
const MEMBERS: usize = 8;

/// The core's steady recovery window (`secure::wire_view::STEADY_WINDOW_MS`): the same
/// figure, not a new one. It paces re-collection for a stranded pair whose traffic resumed
/// (Ruling 828 item 6).
pub(crate) const STEADY_WINDOW_MS: u64 = wire_view::STEADY_WINDOW_MS;

/// The pair kinds the hub can see in a current pair frame's clear header
/// (`secure::wire_view::PairKind`). Wire values, read only.
const PAIR_DATA: u8 = PairKind::Data as u8;
const PAIR_ACCEPT: u8 = PairKind::Accept as u8;
pub(crate) const PAIR_FALLBACK: u8 = PairKind::Fallback as u8;

/// The member-control header of an authority message (EDMI 7). The core opens it.
const AUTHORITY: &[u8; 6] = &member_header(MemberKind::Authority);

/// A sealed collection (EDAE 9) and a sealed report (EDAE 10) on a member control: exact
/// lengths from the core's own sizes.
pub(crate) const COLLECTION_FRAME: usize = CONTROL_OVERHEAD + MESSAGE_HEADER + CONTEXT_BYTES;
pub(crate) const REACH_FRAME: usize = CONTROL_OVERHEAD + MESSAGE_HEADER + REPORT_BYTES;

/// A member's answer to the coordinator's reachability collection (Ruling 814): the core's
/// report from this member's own pairs' evidence for exactly `collection` (their direct
/// evidence, or an on-demand check's proof for that collection only, R846), sealed on its
/// control (exact length). None when the core builds no report for this roster (another
/// generation, or not a member of it).
#[inline(never)]
pub(crate) fn answer(control: &mut MemberControl, roster: &Roster, collection: Collection, pairs: &mut dyn Iterator<Item = &PairSession>, now: u64, out: &mut [u8]) -> Option<usize> {
    let report = collection.report_from_pairs(roster, control.grant().member, now, pairs)?;
    let mut body = [0; REPORT_BYTES];
    report.encode(&mut body)?;
    let mut wire = [0; MESSAGE_HEADER + REPORT_BYTES];
    let n = Message::encode(REACHABILITY_REPORT, &body, &mut wire)?;
    control.seal_authority_message(&wire[..n], out).filter(|n| *n == REACH_FRAME)
}

/// Whether `message` (an opened authority message) is a reachability collection.
pub(crate) fn collection(message: &[u8]) -> bool {
    Message::decode(message).is_some_and(|message| message.kind() == REACHABILITY_COLLECTION)
}

/// The collection `message` (an opened authority message) asks for, if it is one.
pub(crate) fn asked(message: &[u8]) -> Option<Collection> {
    Message::decode(message).filter(|message| message.kind() == REACHABILITY_COLLECTION).and_then(|message| Collection::decode(message.body()))
}

/// Only the endpoints can authenticate the encrypted body. Bind advisory observations
/// to the introduction and the ordered hub stream, never to a bare type prefix.
/// Keep both watermarks across consent changes and unrelated roster updates.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct ObservedPair {
    pub(crate) members: (Id, Id),
    pair: Id,
    term: u64,
    controls: [u64; 2],
    data: [u64; 2],
}

impl ObservedPair {
    pub(crate) fn new(members: (Id, Id), pair: Id, term: u64) -> Self {
        Self { members, pair, term, controls: [0; 2], data: [0; 2] }
    }

    pub(crate) fn observe(&mut self, from: &Id, frame: &[u8]) -> Option<u8> {
        let side = usize::from(*from == self.members.1);
        // The core's clear-header view: prefix, length bounds, kind, pair, sequence, term.
        let Some(FrameView::Pair(view)) = wire_view::classify(frame) else { return None };
        if usize::from(frame[6]) != side || *view.pair != self.pair || view.term != self.term { return None; }
        let last = match view.kind {
            PairKind::Data if frame[7] <= 1 => &mut self.data[side],
            PairKind::Offer | PairKind::Accept | PairKind::Fallback if frame[7] == 0 && frame.len() == PAIR_OVERHEAD + 16 => &mut self.controls[side],
            _ => return None,
        };
        if view.sequence <= *last { return None; }
        *last = view.sequence;
        Some(view.kind as u8)
    }
}

/// Whether some member of `roster` may relay under `consent`. An all-Off room: no report,
/// no grant.
pub(crate) fn anyone(roster: &Roster, consent: Consent) -> bool {
    roster.members().iter().any(|member| consent.allows(roster, *member))
}

/// A member's pass: the route report the core says is due, if any. `legs` are this
/// member's pairs: each other member and its pair's `relay_leg_rtt_ms`. `relay_on` is this
/// member's own row (Off reports zero spare under the matching snapshot).
/// Return the length of one sealed report. The caller owns its reliable handoff.
#[inline(never)]
#[allow(clippy::too_many_arguments)]
pub(crate) fn report(control: &mut MemberControl, roster: &Roster, consent: Option<Consent>, legs: &mut dyn Iterator<Item = (Id, u16)>, (relay_on, measured): (bool, u16), fence: consent::Fence, now: u64, scratch: &mut [u8]) -> Option<usize> {
    if fence.held || fence.queued { return None; }
    let consent = consent.filter(|consent| anyone(roster, *consent))?;
    let own = control.grant().member;
    // Our intent precedes this report on the same channel. Wait for the
    // corresponding snapshot instead of spending a slot on a stale revision.
    if relay_on != consent.allows(roster, own) { return None; }
    let mut rtt = [0; MEMBERS];
    for (member, ms) in legs {
        if member == own { continue; }
        if let Ok(index) = roster.members().binary_search(&member) { rtt[index] = ms; }
    }
    // Ruling 1366 (A): On reports the forwarder's measured headroom (`measured`, the
    // participant's `report_spare`), Off zero.
    let spare = if relay_on { measured } else { 0 };
    // The core declines an unchanged or early report: nothing is sealed then.
    control.seal_route_report(consent, rtt, spare, now, scratch).filter(|n| *n == ROUTE_REPORT_BYTES)
}

/// What the coordinator knows of the members' direct legs, by roster index: `proved[i]` bit
/// `j` when the leg between members `i` and `j` is independently proved live; `stranded[i]`
/// bit `j` for observed hub fallback. The hub's observations (`carried`) and the core's
/// reachability graph (`heard_reach`) fill it; tests of selection alone set it directly.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub(crate) struct Evidence {
    pub(crate) proved: [u8; MEMBERS],
    pub(crate) stranded: [u8; MEMBERS],
}

impl Evidence {
    fn bit(rows: &[u8; MEMBERS], a: usize, b: usize) -> bool { rows[a] & (1 << b) != 0 && rows[b] & (1 << a) != 0 }
    fn proved(&self, a: usize, b: usize) -> bool { Self::bit(&self.proved, a, b) }
    fn stranded(&self, a: usize, b: usize) -> bool { Self::bit(&self.stranded, a, b) && !self.proved(a, b) }
    fn set(rows: &mut [u8; MEMBERS], a: usize, b: usize, on: bool) {
        if on { rows[a] |= 1 << b; rows[b] |= 1 << a; } else { rows[a] &= !(1 << b); rows[b] &= !(1 << a); }
    }
}

/// One allocation the coordinator made: its pool slot and serial (read before any grant
/// went out), its pair, the candidates the core chose among, the relay once its grant was
/// sealed (the core names it only by sealing its material for it), and which of the three
/// were told (bit 0, 1: endpoints; bit 2: relay). `issued` is the issuing pool's scope (room,
/// term, roster generation) captured with the serial: a coordinator release names exactly it.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Granted {
    pub(crate) slot: u8,
    pub(crate) serial: u64,
    pub(crate) issued: ([u8; 16], u64, u64),
    pub(crate) endpoints: [Id; 2],
    pub(crate) candidates: [Option<Id>; MEMBERS],
    pub(crate) relay: Option<Id>,
    pub(crate) told: u8,
    room_route: bool,
}

impl Granted {
    /// Whether the room-route step made it (not the consent path).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn room_route(&self) -> bool { self.room_route }
}

pub(crate) const RELAY_BIT: u8 = 0b100;

/// The members of `granted` the coordinator tells by notice: all three but the coordinator
/// itself, whether it carries (the chair) or is an endpoint (Ruling 1250 Goal A).
fn recipients(granted: &Granted, coordinator: Id) -> u8 {
    let ends = granted.endpoints.iter().filter(|id| **id == coordinator).count();
    3 - u8::from(ends != 0 || granted.relay == Some(coordinator))
}

/// The spare figure of the chair's own route row. The core takes a row only up to its
/// forward limit (16 KiB/s): a member's sealed row is clamped to it by the core, the
/// chair's local row is not, and one above it is dropped whole.
const CHAIR_SPARE: u16 = 16 * 1024;

/// Seal the existing report slot with current gameplay measurements in roster order.
#[allow(clippy::too_many_arguments)]
#[inline(never)]
pub(crate) fn room_report(
    control: &mut MemberControl, roster: &Roster, consent: Option<Consent>,
    pairs: &mut dyn Iterator<Item = (Id, Option<RelayStreamSample>)>,
    member: &mut consent::Member, spare: u16, fence: consent::Fence, now: u64, out: &mut [u8],
) -> Option<usize> {
    if fence.held || fence.queued { return None; }
    let mut legs = [RelayLegSample::default(); MEMBERS];
    let (mut sampled_at, mut ack_sum, mut count) = (None::<u64>, 0u32, 0u16);
    for (id, sample) in pairs {
        let Ok(at) = roster.members().binary_search(&id) else { continue };
        let Some(sample) = sample else { continue };
        legs[at] = sample.leg;
        sampled_at = Some(sampled_at.map_or(sample.sampled_at_ms, |stamp| stamp.min(sample.sampled_at_ms)));
        if sample.mean_ack_delay_ms != UNKNOWN_ACK_DELAY_MS {
            ack_sum += u32::from(sample.mean_ack_delay_ms);
            count += 1;
        }
    }
    let delay = ack_sum.checked_div(u32::from(count)).map_or(UNKNOWN_ACK_DELAY_MS, |ms| ms as u16);
    let present = sampled_at.is_some();
    if !present && !member.reported_legs { return None; }
    let n = control.seal_route_report_v2(consent?, legs, spare, delay, sampled_at.unwrap_or(now), now, out)?;
    member.reported_legs = present;
    Some(n)
}

/// 0.3.2 step 4: how the coordinator selects and allocates a room route. With no member that
/// joined through a carrier, the pool's own selector (`PoolRoutes`). With one, the creator's
/// worker marks the carried members for that one decision (the core's
/// `admission_route_step` / `admission_allocate_route`), so a pair whose only path is blocked
/// may take the ordinary blocked fallback; everything else is the same selector.
pub(crate) trait RouteSelector {
    fn step(&mut self, pool: &mut AllocationPool, evidence: &RelayRouteEvidence, now: u64) -> Option<RelayRouteDecision>;
    fn allocate(&mut self, pool: &mut AllocationPool, evidence: &RelayRouteEvidence, decision: RelayRouteDecision, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> std::io::Result<()>) -> Option<u8>;
}

/// The pool's own selector, as before 0.3.2.
pub(crate) struct PoolRoutes;

impl RouteSelector for PoolRoutes {
    fn step(&mut self, pool: &mut AllocationPool, evidence: &RelayRouteEvidence, now: u64) -> Option<RelayRouteDecision> { pool.relay_route_step(evidence, now) }
    fn allocate(&mut self, pool: &mut AllocationPool, evidence: &RelayRouteEvidence, decision: RelayRouteDecision, now: u64, mut entropy: &mut dyn FnMut(&mut [u8]) -> std::io::Result<()>) -> Option<u8> {
        pool.allocate_room_route(evidence, decision, now, &mut entropy)
    }
}

/// 0.3.2 step 4: the creator's worker marks the members that joined through a carrier for each
/// decision (Ruling 1274): their seats are live on the worker's clock (`worker_now`); the pool
/// decides on its own clock (the `now` it is given). The two are separate in SSC.
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) struct WorkerRoutes<'a> {
    pub(crate) worker: &'a mut eden_mainline_adapter::secure::SecureRendezvous,
    pub(crate) worker_now: u64,
}

impl RouteSelector for WorkerRoutes<'_> {
    fn step(&mut self, pool: &mut AllocationPool, evidence: &RelayRouteEvidence, now: u64) -> Option<RelayRouteDecision> {
        self.worker.admission_route_step(pool, evidence, self.worker_now, now)
    }
    fn allocate(&mut self, pool: &mut AllocationPool, evidence: &RelayRouteEvidence, decision: RelayRouteDecision, now: u64, mut entropy: &mut dyn FnMut(&mut [u8]) -> std::io::Result<()>) -> Option<u8> {
        self.worker.admission_allocate_route(pool, evidence, decision, self.worker_now, now, &mut entropy)
    }
}

/// Ruling 1303 B: what the creator's own link to a member says of their leg, each pass.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum CreatorLeg {
    /// A direct own link that is live.
    Direct,
    /// An own link that is not (or not yet) direct.
    Down,
    /// The member joined through a carrier: no direct leg at all.
    Carried,
    /// The member's seat is gone.
    Gone,
}

/// The coordinator's S6 state beside its pool (on the heap inside `consent::Coordinator`).
pub(crate) struct Routes {
    pub(crate) evidence: Evidence,
    capable: u8,
    /// Pairs whose fallback the hub carried and whose return it has not (by roster index,
    /// both bits). Pair state, not evidence: it only says which hub-carried data counts.
    pub(crate) fallen: [u8; MEMBERS],
    /// Ruling 1303 B: (creator, member) pairs whose member joined through a carrier (both bits).
    pub(crate) carried: [u8; MEMBERS],
    /// Ruling 1342 3: carried members (by roster index) whose first live leg asked a collection.
    leg_asked: u8,
    /// Ruling 1343: route reports taken from each member (by roster index), and the grants a relay
    /// released without carrying them: (endpoints, relay, that relay's report count then). The
    /// same relay is not asked again for that pair until its reports change. Releases so noted.
    reported: [u32; MEMBERS],
    refused: [Option<([Id; 2], Id, u32)>; 3],
    pub(crate) refusals: u32,
    pub(crate) granted: [Option<Granted>; 3],
    clock: Instant,
    #[cfg(test)]
    pub(crate) fixed: Option<u64>,
    /// Reports the pool took, and report frames it did not (early, stale, malformed).
    pub(crate) reports: u32,
    pub(crate) unreported: u32,
    /// Pairs left on the hub for want of a candidate or a free slot, and grants made.
    pub(crate) hub: u32,
    pub(crate) grants: u32,
    /// The pool's room and term: a collection's scope (S6c).
    room: [u8; 16],
    term: u64,
    /// A new stranded observation since the last pass: a collection is due (S6c).
    wanted: bool,
    /// When the last collection opened, on this pool's clock (Ruling 828 item 6).
    opened: Option<u64>,
    /// The open collection; a newer one replaces it.
    asking: Option<Box<Asking>>,
    /// Collections opened, members asked, and reports the core filed for the open one.
    pub(crate) collections: u32,
    pub(crate) asked: u32,
    pub(crate) reached: u32,
    /// Step S7: releases the pool applied, and release frames it did not (duplicate, stale,
    /// early, malformed, a member of no such grant). The core counts its own reasons too.
    pub(crate) released: u32,
    pub(crate) unreleased: u32,
    /// The core's receipt of each applied release, with how many of the grant's members are
    /// still to be told (EDMI 16 notice): the other two after a member's release, all three
    /// after the coordinator's own.
    pub(super) notices: [Option<(ReleaseReceipt, u8)>; 3],
    /// Releases that found every notice place taken: its two members were not told.
    pub(crate) untold: u32,
    /// Ruling 1007 4: the creator's ENet round trip to each seated member, this pass (0:
    /// no sample). The core's hub-RTT bound reads the two endpoints' figures.
    hub_rtt: [(Id, u16); MEMBERS],
    /// Pairs left on the hub because every measured candidate was slower than the creator by
    /// more than the bound, and the last such pair's sums (refused, selected; 0 = none).
    pub(crate) rtt_refused: u32,
    pub(crate) rtt_sums: (u32, u32),
    /// The sums last written to the log (Ruling 1011 C3).
    rtt_shown: (u32, u32),
    /// Ruling 1250 Goal A: the receipt of a healthy return of a route the creator is an end
    /// of, until the hub applied its own end; its notice goes to the other two after that.
    own_return: Option<ReleaseReceipt>,
}

/// The open reachability collection (Ruling 814): the core's reports for it, and which
/// members (by roster index) were asked.
pub(crate) struct Asking {
    reports: Reports,
    asked: u8,
    // Reports::graph returns the entire collection, including rows filed before
    // a fallback. No later row in that collection may revive the lost edge.
    invalidated: [u8; MEMBERS],
}

impl Routes {
    pub(crate) fn new(room: [u8; 16], term: u64) -> Self {
        Self {
            evidence: Evidence::default(), capable: 0, fallen: [0; MEMBERS], carried: [0; MEMBERS], leg_asked: 0, reported: [0; MEMBERS], refused: [None; 3], refusals: 0, granted: [None; 3], clock: Instant::now(), #[cfg(test)] fixed: None,
            reports: 0, unreported: 0, hub: 0, grants: 0, room, term, wanted: false, opened: None, asking: None, collections: 0, asked: 0, reached: 0,
            released: 0, unreleased: 0, notices: [None, None, None], untold: 0, hub_rtt: [([0; 16], 0); MEMBERS], rtt_refused: 0, rtt_sums: (0, 0), rtt_shown: (0, 0), own_return: None,
        }
    }

    /// The open collection's scope, if one is open.
    pub(crate) fn asking(&self) -> Option<Collection> { self.asking.as_deref().map(|asking| asking.reports.collection()) }
    /// Monotonic milliseconds for the pool's report pacing (one clock per roster's pool).
    pub(crate) fn now(&self) -> u64 {
        #[cfg(test)]
        if let Some(now) = self.fixed { return now; }
        u64::try_from(self.clock.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

impl consent::Coordinator {
    /// A greeting and a later announcement of the same roster share one pool.
    pub(crate) fn covers(&self, roster: &Roster, room: Id, term: u64) -> bool {
        self.roster == *roster && self.routes.room == room && self.routes.term == term
    }

    /// A frame a member sent on its own control: a route report (EDMI 15), or not. Whether
    /// it was one, taken or not. Exact length before the core opens it.
    pub(crate) fn heard_report(&mut self, control: &mut MemberControl, frame: &[u8]) -> bool {
        if !frame.starts_with(REPORT) { return false; }
        let now = self.routes.now();
        let taken = match frame.len() {
            ROUTE_REPORT_BYTES => self.pool.accept_route_report(control, frame, now),
            ROUTE_REPORT_V2_BYTES => self.pool.accept_route_report_v2(control, frame, now),
            _ => false,
        };
        if taken { self.routes.reports = self.routes.reports.saturating_add(1); } else { self.routes.unreported = self.routes.unreported.saturating_add(1); }
        if taken {
            if let Ok(at) = self.roster.members().binary_search(&control.grant().member) { self.routes.reported[at] = self.routes.reported[at].wrapping_add(1); }
        }
        if taken && frame.len() == ROUTE_REPORT_V2_BYTES { self.leg_reported(&control.grant().member); }
        true
    }

    /// A frame a member sent on its own control: a release (EDMI 16, step S7), or not.
    /// Whether it was one, applied or not. Exact length before the core opens it. The core
    /// frees the slot only for the exact current grant (term, roster, serial, nonce) and
    /// only from one of its three members; a second release of it finds nothing.
    pub(crate) fn heard_release(&mut self, control: &mut MemberControl, frame: &[u8]) -> bool {
        if !frame.starts_with(RELEASE) { return false; }
        let releaser = control.grant().member;
        let now = self.routes.now();
        let before = self.routes.granted.map(|entry| entry.filter(|grant| {
            self.pool.allocation_serial(grant.slot) == Some(grant.serial)
        }));
        let receipt = (frame.len() == RELAY_RELEASE_BYTES).then(|| self.pool.accept_release(control, frame, now)).flatten();
        let Some(receipt) = receipt else {
            self.routes.unreleased = self.routes.unreleased.saturating_add(1);
            return true;
        };
        self.routes.released = self.routes.released.saturating_add(1);
        // The chair's own leg cannot receive a notice, and holds no local grant.
        let removed = before.iter().position(|entry| entry.is_some_and(|grant| {
            self.pool.allocation_serial(grant.slot) != Some(grant.serial)
        }));
        // The creator applies its own end locally (Ruling 1250 Goal A): one notice fewer.
        let released = removed.and_then(|at| self.routes.granted[at].take());
        // Ruling 1343: the grant's relay released it (it did not install it, or let it go):
        // the pair's slot is free now, and that relay is not asked again for the pair until its
        // reports change.
        if let Some(grant) = released { self.refused_by(&grant, &releaser); }
        let chair = released.is_some_and(|grant| recipients(&grant, self.roster.coordinator()) < 3);
        match self.routes.notices.iter_mut().find(|place| place.is_none()) {
            Some(place) => *place = Some((receipt, if chair { 1 } else { 2 })),
            None => self.routes.untold = self.routes.untold.saturating_add(1),
        }
        true
    }

    /// Ruling 1343: `grant` was released by `releaser`; note it when that is the grant's relay
    /// (or, before its grant was sealed, one of the candidates). A full list drops its oldest.
    fn refused_by(&mut self, grant: &Granted, releaser: &Id) {
        let relay = grant.relay.is_some_and(|relay| relay == *releaser)
            || grant.relay.is_none() && grant.candidates.contains(&Some(*releaser));
        let Ok(at) = self.roster.members().binary_search(releaser) else { return };
        if !relay { return; }
        let record = Some((grant.endpoints, *releaser, self.routes.reported[at]));
        let routes = &mut self.routes;
        match routes.refused.iter_mut().find(|place| place.is_none()) {
            Some(place) => *place = record,
            None => { routes.refused.rotate_left(1); routes.refused[2] = record; }
        }
        routes.refusals = routes.refusals.saturating_add(1);
    }

    /// Ruling 1343: route reports taken from `member` so far (tests).
    #[cfg(test)]
    pub(crate) fn reported_by(&self, member: &Id) -> u32 { self.roster.members().binary_search(member).map_or(0, |at| self.routes.reported[at]) }

    /// Ruling 1343: whether `relay` released a grant for the pair `ends` and has not reported since.
    fn refused(&self, ends: [Id; 2], relay: &Id) -> bool {
        let Ok(at) = self.roster.members().binary_search(relay) else { return false };
        self.routes.refused.iter().flatten().any(|(endpoints, by, reported)| {
            by == relay && *reported == self.routes.reported[at]
                && (*endpoints == ends || *endpoints == [ends[1], ends[0]])
        })
    }

    /// Release notices still to tell: their places.
    pub(crate) fn notices(&self) -> usize { self.routes.notices.len() }

    /// Whether notice `at` has a member left to tell.
    pub(crate) fn notice_pending(&self, at: usize) -> bool { self.routes.notices.get(at).is_some_and(Option::is_some) }

    /// Seal notice `at` for `control` (exact length). None when the control's member is not
    /// one of the grant's other two members, or was told already: the core seals nothing and
    /// spends nothing then.
    pub(crate) fn seal_notice(&mut self, at: usize, control: &mut MemberControl, out: &mut [u8]) -> Option<usize> {
        let place = self.routes.notices.get_mut(at)?;
        let (receipt, left) = place.as_mut()?;
        let n = receipt.seal_notice(control, out).filter(|n| *n == RELAY_RELEASE_BYTES)?;
        *left -= 1;
        if *left == 0 { *place = None; }
        Some(n)
    }

    /// The evidence seam: what an approved source says of the members' legs.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn evidence(&mut self, evidence: Evidence) { self.routes.evidence = evidence; }

    /// The room server carried a checked pair frame from authenticated member `from` to member `to`
    /// on the hub (Ruling 812 (i)). A fallback marks the pair fallen and ends its own leg's
    /// proof; game data carried while it is fallen strands it; an accept ends both (the
    /// pair is returning to direct, and a later loss sends a new fallback). Anything else,
    /// or a member outside this roster, changes nothing. Worker thread, no allocation.
    #[inline(never)]
    pub(crate) fn carried(&mut self, from: &Id, to: &Id, kind: u8) {
        let members = self.roster.members();
        let (Ok(a), Ok(b)) = (members.binary_search(from), members.binary_search(to)) else { return };
        if a == b { return; }
        let routes = &mut self.routes;
        match kind {
            PAIR_FALLBACK => {
                Evidence::set(&mut routes.fallen, a, b, true);
                Evidence::set(&mut routes.evidence.proved, a, b, false);
                if let Some(asking) = routes.asking.as_deref_mut() {
                    Evidence::set(&mut asking.invalidated, a, b, true);
                }
            }
            PAIR_DATA if Evidence::bit(&routes.fallen, a, b) => {
                // A new observation of a pair without a direct path asks for a collection (S6c).
                let new = !Evidence::bit(&routes.evidence.stranded, a, b);
                // Idle rooms (Ruling 828 item 6, no keepalive): the candidates' legs may have
                // been quiet past the core's evidence window when the last collection asked.
                // A pair still stranded, still carried here and without a grant asks again
                // when its traffic resumes, once that collection is a steady window old: at
                // most one more collection per STEADY_WINDOW_MS for the pool, none while idle.
                let again = !new && routes.evidence.stranded(a, b)
                    && routes.opened.is_some_and(|at| routes.now().saturating_sub(at) >= STEADY_WINDOW_MS)
                    && !routes.granted.iter().flatten().any(|granted| granted.endpoints.contains(from) || granted.endpoints.contains(to));
                routes.wanted |= new || again;
                Evidence::set(&mut routes.evidence.stranded, a, b, true);
            }
            PAIR_ACCEPT => {
                Evidence::set(&mut routes.fallen, a, b, false);
                Evidence::set(&mut routes.evidence.stranded, a, b, false);
            }
            _ => (),
        }
    }

    /// Ruling 1303 B (a0d9's answer): the creator's own legs enter the evidence, once per pass
    /// from `own_tick`, for each member of this roster but the coordinator. A direct, live own
    /// link proves (creator, member); one that is not clears that. A member that joined through
    /// a carrier has no direct leg from the start: (creator, member) is stranded both ways, and
    /// it asks for a collection as a new stranded guest pair does, or again under the guest
    /// pairs' existing rule (the last collection a steady window old, no grant naming either
    /// end): a first collection that came before the carrier's leg to the newcomer was proved is
    /// then followed by one that has it. A member whose seat is gone has both cleared.
    pub(crate) fn creator_legs(&mut self, leg: &dyn Fn(&Id) -> Option<CreatorLeg>) {
        let members = self.roster.members();
        let coordinator = self.roster.coordinator();
        let Ok(chair) = members.binary_search(&coordinator) else { return };
        let now = self.routes.now();
        let routes = &mut self.routes;
        for (at, member) in members.iter().enumerate() {
            if at == chair { continue; }
            let Some(state) = leg(member) else { continue };
            let carried = state == CreatorLeg::Carried;
            Evidence::set(&mut routes.carried, chair, at, carried);
            if !carried { routes.leg_asked &= !(1 << at); }
            match state {
                CreatorLeg::Direct | CreatorLeg::Down => Evidence::set(&mut routes.evidence.proved, chair, at, state == CreatorLeg::Direct),
                CreatorLeg::Carried => {
                    let new = !Evidence::bit(&routes.evidence.stranded, chair, at);
                    let again = !new && routes.opened.is_some_and(|opened| now.saturating_sub(opened) >= STEADY_WINDOW_MS)
                        && !routes.granted.iter().flatten().any(|granted| granted.endpoints.contains(&coordinator) || granted.endpoints.contains(member));
                    routes.wanted |= new || again;
                    Evidence::set(&mut routes.evidence.proved, chair, at, false);
                    Evidence::set(&mut routes.evidence.stranded, chair, at, true);
                }
                CreatorLeg::Gone => {
                    Evidence::set(&mut routes.evidence.proved, chair, at, false);
                    Evidence::set(&mut routes.evidence.stranded, chair, at, false);
                }
            }
        }
    }

    /// Ruling 1342 3: a member's route report was taken. A member seals one only once it has a live
    /// leg (`room_report`), so the first from a member that joined through a carrier, while its
    /// creator pair is stranded without a grant and no leg of it is proved yet, says that the
    /// carried seat's leg to a member has come through since its collection: a collection is due
    /// now, not at the next stranded pair or a steady window later. Once per carried seat.
    fn leg_reported(&mut self, member: &Id) {
        let members = self.roster.members();
        let (Ok(chair), Ok(at)) = (members.binary_search(&self.roster.coordinator()), members.binary_search(member)) else { return };
        let routes = &mut self.routes;
        if at == chair || !Evidence::bit(&routes.carried, chair, at) || routes.leg_asked & (1 << at) != 0 { return; }
        let proved = routes.evidence.proved[at] & !(1 << chair) != 0;
        let granted = routes.granted.iter().flatten().any(|granted| granted.endpoints.contains(member));
        if routes.evidence.stranded(chair, at) && !proved && !granted {
            routes.wanted = true;
            routes.leg_asked |= 1 << at;
        }
    }

    /// A new roster's pool keeps the fallen pairs of `old` whose members it still holds;
    /// no evidence crosses (their next hub-carried data strands them again).
    pub(crate) fn keep_fallen(&mut self, old: &consent::Coordinator) {
        let (before, now) = (old.roster.members(), self.roster.members());
        for (a, first) in before.iter().enumerate() {
            for (b, second) in before.iter().enumerate().skip(a + 1) {
                if !Evidence::bit(&old.routes.fallen, a, b) { continue; }
                if let (Ok(x), Ok(y)) = (now.binary_search(first), now.binary_search(second)) { Evidence::set(&mut self.routes.fallen, x, y, true); }
            }
        }
    }

    /// The pool's consent changed: no evidence outlives it, nor the collection it was asked
    /// under (the next stranded observation asks again).
    pub(crate) fn consent_changed(&mut self) {
        self.routes.evidence = Evidence::default();
        (self.routes.wanted, self.routes.asking) = (false, None);
    }

    /// Who can take a room grant, indexed by the currently acknowledged roster.
    pub(crate) fn room_capable(&mut self, guests: impl Iterator<Item = Id>) {
        let members = self.roster.members();
        let mut mask = 0;
        for guest in guests {
            if let Ok(index) = members.binary_search(&guest) { mask |= 1 << index; }
        }
        if mask != 0 {
            if let Ok(index) = members.binary_search(&self.roster.coordinator()) { mask |= 1 << index; }
        }
        self.routes.capable = mask;
    }

    /// The chair's own row for the core. Whether the core stored it as the current row
    /// (not when it is kept for the next report slot, or the room has no third capable
    /// member).
    pub(crate) fn chair_legs(&mut self, legs: impl Iterator<Item = (Id, RelayLegSample)>) -> bool {
        if self.routes.capable.count_ones() < 3 { return false; }
        let mut row = [RelayLegSample::default(); MEMBERS];
        for (id, sample) in legs {
            if let Ok(index) = self.roster.members().binary_search(&id) { row[index] = sample; }
        }
        let now = self.routes.now();
        self.pool.observe_local_route_report(row, CHAIR_SPARE, 0, now, now)
    }

    /// Whether some stranded pair of `seated` members (never the coordinator) has a
    /// consenting candidate: a seated member other than its endpoints and the coordinator.
    /// Ruling 1303 B: a creator pair whose far end joined through a carrier qualifies too.
    fn needed(&self, seated: &[Id]) -> bool {
        let (roster, consent) = (self.roster, self.pool.consent());
        let members = roster.members();
        let fit = |id: &Id| *id != roster.coordinator() && seated.contains(id);
        let ends = |a: usize, first: &Id, b: usize, second: &Id| (fit(first) && fit(second))
            || Evidence::bit(&self.routes.carried, a, b) && (fit(first) || fit(second));
        members.iter().enumerate().any(|(a, first)| members.iter().enumerate().skip(a + 1).any(|(b, second)| {
            ends(a, first, b, second) && self.routes.evidence.stranded(a, b)
                && members.iter().enumerate().any(|(c, relay)| {
                    if c == a || c == b || !fit(relay) { return false; }
                    let room = (1 << a) | (1 << b) | (1 << c);
                    self.routes.capable & room == room || consent.allows(&roster, *relay)
                })
        }))
    }

    /// Legacy volunteer collections reach every live member. With no volunteer,
    /// only members supporting room routing can contribute to the selection.
    pub(crate) fn collection_members(&self) -> impl Fn(Id) -> bool + use<> {
        let roster = self.roster;
        let mask = self.collection_mask();
        move |member| roster.members().binary_search(&member).is_ok_and(|at| mask & (1 << at) != 0)
    }

    fn collection_mask(&self) -> u8 {
        let consent = self.pool.consent();
        if self.roster.members().iter().any(|id| consent.allows(&self.roster, *id)) {
            return u8::MAX;
        }
        if self.routes.capable.count_ones() >= 3 { self.routes.capable } else { 0 }
    }

    /// The pass's collection (Ruling 814): after a new stranded observation, a new one with a
    /// fresh nonce replaces the open one, but only when a stranded pair of `seated` members
    /// has a consenting candidate (an all-Off room asks nothing). The open collection's
    /// scope, if one is open.
    #[inline(never)]
    pub(crate) fn collect(&mut self, seated: &[Id], entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> Option<Collection> {
        if self.routes.wanted {
            if !self.needed(seated) {
                // A full reliable budget can defer the consent snapshot. Do not
                // lose the sole observation while eligible seats wait for it.
                self.routes.wanted = self.needed(self.roster.members());
                return self.routes.asking();
            }
            let mut nonce = [0; 16];
            let collection = Collection { room: self.routes.room, term: self.routes.term, roster_generation: self.roster.generation(), nonce };
            // No entropy now: asked again on the next pass.
            if !entropy(&mut nonce) { return self.routes.asking(); }
            if let Some(reports) = Reports::new(Collection { nonce, ..collection }, self.roster) {
                self.routes.asking = Some(Box::new(Asking { reports, asked: 0, invalidated: [0; MEMBERS] }));
                (self.routes.wanted, self.routes.opened) = (false, Some(self.routes.now()));
                self.routes.collections = self.routes.collections.saturating_add(1);
            }
        }
        self.routes.asking()
    }

    /// Seal the open collection for `control`'s member, once per collection (exact length).
    /// None: no collection, already asked, not in this roster, or the control seals none now.
    pub(crate) fn seal_collection(&mut self, control: &mut MemberControl, out: &mut [u8]) -> Option<usize> {
        let asking = self.routes.asking.as_deref()?;
        let index = self.roster.members().binary_search(&control.grant().member).ok()?;
        if asking.asked & (1 << index) != 0 { return None; }
        let mut wire = [0; MESSAGE_HEADER + CONTEXT_BYTES];
        let n = Message::encode(REACHABILITY_COLLECTION, &asking.reports.collection().encode(), &mut wire)?;
        control.seal_authority_message(&wire[..n], out).filter(|n| *n == COLLECTION_FRAME)
    }

    /// The member `id` was asked the open collection (its frame is spent, sent or not).
    pub(crate) fn asked(&mut self, id: &Id) {
        let (Some(asking), Ok(index)) = (self.routes.asking.as_deref_mut(), self.roster.members().binary_search(id)) else { return };
        asking.asked |= 1 << index;
        self.routes.asked = self.routes.asked.saturating_add(1);
    }

    /// A frame a member sent on its own control: its report for the open collection (EDAE
    /// 10 on EDMI 7), or not. Exact length before the core opens it; the core checks the
    /// kind before it spends the control's sequence, so any other authority message is left
    /// whole for the hand-over's handlers. A report the core files adds the core's graph of
    /// mutual direct edges to the proved legs. Whether the core filed it. Worker thread.
    #[inline(never)]
    pub(crate) fn heard_reach(&mut self, control: &mut MemberControl, frame: &[u8]) -> bool {
        if frame.len() != REACH_FRAME || !frame.starts_with(AUTHORITY) { return false; }
        let Some(asking) = self.routes.asking.as_deref_mut() else { return false };
        let mut plain = [0; MESSAGE_HEADER + REPORT_BYTES];
        if !control.accept_reachability_report(frame, &mut asking.reports, &mut plain) { return false; }
        self.routes.reached = self.routes.reached.saturating_add(1);
        // Every roster place but the coordinator's is eligible: the graph has every member's row.
        let members = self.roster.members();
        let chair = members.binary_search(&self.roster.coordinator()).unwrap_or(MEMBERS);
        let eligible = (0..members.len()).filter(|index| *index != chair).fold(0u8, |mask, index| mask | 1 << index);
        if let Some(graph) = asking.reports.graph(eligible) {
            for ((row, edges), lost) in self.routes.evidence.proved.iter_mut().zip(graph.fields().0).zip(asking.invalidated) {
                *row |= edges & !lost;
            }
        }
        true
    }

    /// The allocations this coordinator holds.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn granted(&self) -> impl Iterator<Item = &Granted> { self.routes.granted.iter().flatten() }

    /// One pass's selection, on the pool of the latest roster and consent: drops what the
    /// core or the evidence no longer holds (consent change, lost leg: the slot is free
    /// again), then allocates for each stranded pair of `seated` members (the coordinator's
    /// admitted, current seats) without one. Never an endpoint, never the coordinator, never
    /// a non-consenting or half-proved member. How many allocations it made.
    #[inline(never)]
    pub(crate) fn select(&mut self, seated: &[Id], hub_rtt: &[(Id, u16)], routes: &mut dyn RouteSelector, entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> u32 {
        self.routes.hub_rtt = [([0; 16], 0); MEMBERS];
        for (slot, entry) in self.routes.hub_rtt.iter_mut().zip(hub_rtt) { *slot = *entry; }
        let roster = self.roster;
        let consent = self.pool.consent();
        let members = roster.members();
        let index = |id: &Id| members.binary_search(id).ok();
        let evidence = self.routes.evidence;
        for entry in self.routes.granted.iter_mut() {
            let Some(granted) = *entry else { continue };
            let live = self.pool.allocation_serial(granted.slot) == Some(granted.serial);
            let ends = (index(&granted.endpoints[0]), index(&granted.endpoints[1]));
            let qualified = |relay: &Id| match (ends, index(relay)) {
                ((Some(a), Some(b)), Some(c)) => seated.contains(relay) && evidence.proved(a, c) && evidence.proved(b, c) && consent.allows(&roster, *relay),
                _ => false,
            };
            // Before its grant is sealed the relay is one of the candidates: all must still hold.
            let legs = match granted.relay {
                Some(relay) => qualified(&relay),
                None => granted.candidates.iter().flatten().all(qualified),
            };
            let held = if granted.room_route {
                granted.relay.is_some_and(|relay| relay == roster.coordinator() || seated.contains(&relay))
            } else { legs };
            // Ruling 1250 Goal A: the creator is an endpoint of its own pairs.
            if live && held && granted.endpoints.iter().all(|id| seated.contains(id) || *id == roster.coordinator()) { continue; }
            if live && granted.told != 0 {
                // A grant a member holds: the issuing pool's own release, and the core's
                // notice to each of its three members, told in control order before any
                // replacement grant (`relay_grants`). With every notice place taken it stays
                // allocated until the next pass: no member keeps a grant the pool let go.
                let Some(place) = self.routes.notices.iter().position(Option::is_none) else { continue };
                let (room, term, generation) = granted.issued;
                if let Some(receipt) = self.pool.release_with_notice(room, term, generation, granted.serial) {
                    self.routes.notices[place] = Some((receipt, recipients(&granted, roster.coordinator())));
                    self.routes.released = self.routes.released.saturating_add(1);
                }
            } else if live {
                // Never sent to anyone: dropped in the pool alone.
                self.pool.release(granted.serial);
            }
            *entry = None;
        }
        let routed = self.select_room(routes, entropy);
        if !anyone(&roster, consent) { return routed; }
        let now = self.routes.now();
        let mut fill = |bytes: &mut [u8]| -> std::io::Result<()> { if entropy(bytes) { Ok(()) } else { Err(std::io::ErrorKind::Other.into()) } };
        let mut made = routed;
        for (a, first) in members.iter().enumerate() {
            for (b, second) in members.iter().enumerate().skip(a + 1) {
                if [first, second].iter().any(|id| **id == roster.coordinator() || !seated.contains(id)) || !evidence.stranded(a, b) { continue; }
                // Ruling 1342 1: a pair whose two ends take room routes gets its route from the room
                // step only, whatever a member's consent says. The consent path stays for a pair the
                // room step cannot serve (an end that speaks no room routing): a consent grant a relay
                // does not install would hold the pair's slot with nothing to free it.
                let both = (1 << a) | (1 << b);
                if self.routes.capable & both == both { continue; }
                // Each SSC endpoint has one current carrier. Its other slot is
                // standby, not a second current route for an overlapping pair.
                if self.routes.granted.iter().flatten().any(|g| g.endpoints.contains(first) || g.endpoints.contains(second)) { continue; }
                let mut options = [RouteOption { relay: [0; 16], leg_rtt_ms: [0; 2], spare_bytes_per_second: 0 }; MEMBERS];
                let mut candidates = [None; MEMBERS];
                let mut count = 0;
                for (c, relay) in members.iter().enumerate() {
                    if c == a || c == b || *relay == roster.coordinator() || !seated.contains(relay) || !consent.allows(&roster, *relay) || !evidence.proved(a, c) || !evidence.proved(b, c) { continue; }
                    if self.refused([*first, *second], relay) { continue; }
                    // Ranking comes from the relay's own report in the pool, not from here.
                    options[count].relay = *relay;
                    candidates[count] = Some(*relay);
                    count += 1;
                }
                // Ruling 1007 4: not slower than the creator by more than one frame one way.
                let rtt_of = |id: &Id| self.routes.hub_rtt.iter().find(|(member, _)| member == id).map_or(0, |(_, ms)| *ms);
                let mut rtt = RelayHubRtt { hub_rtt_ms: [rtt_of(first), rtt_of(second)], ..RelayHubRtt::default() };
                let chosen = (count > 0).then(|| self.pool.allocate_reported_with_hub_rtt([*first, *second], &options[..count], None, now, &mut rtt, &mut fill)).flatten();
                let Some(slot) = chosen else {
                    // The pair stays on the creator hub, exactly as without relaying.
                    self.routes.hub = self.routes.hub.saturating_add(1);
                    if rtt.rejected_sum_ms != 0 {
                        self.routes.rtt_refused = self.routes.rtt_refused.saturating_add(1);
                        self.routes.rtt_sums = (rtt.rejected_sum_ms, rtt.selected_sum_ms);
                    }
                    continue;
                };
                // The serial is read before any grant goes out.
                let (Some(serial), Some(free)) = (self.pool.allocation_serial(slot), self.routes.granted.iter().position(Option::is_none)) else {
                    if let Some(serial) = self.pool.allocation_serial(slot) { self.pool.release(serial); }
                    continue;
                };
                let issued = (self.routes.room, self.routes.term, roster.generation());
                self.routes.granted[free] = Some(Granted { slot, serial, issued, endpoints: [*first, *second], candidates, relay: None, told: 0, room_route: false });
                self.routes.grants = self.routes.grants.saturating_add(1);
                made += 1;
            }
        }
        made
    }

    /// The core selects one room-route action at a time in authenticated roster order, through
    /// `routes` (0.3.2 step 4: the creator's worker, while the room has carried members).
    #[inline(never)]
    fn select_room(&mut self, routes: &mut dyn RouteSelector, entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> u32 {
        let capable = self.routes.capable;
        if capable.count_ones() < 3 { return 0; }
        let roster = self.roster;
        let now = self.routes.now();
        let mut evidence = RelayRouteEvidence {
            roster_generation: roster.generation(), capable, proved: self.routes.evidence.proved,
            stranded: self.routes.evidence.stranded, forwarding: [0; MEMBERS],
        };
        for grant in self.routes.granted.iter().flatten().filter(|g| g.told & (3 | RELAY_BIT) == (3 | RELAY_BIT)) {
            let [left, right] = grant.endpoints;
            if let (Ok(a), Ok(b)) = (roster.members().binary_search(&left), roster.members().binary_search(&right)) {
                Evidence::set(&mut evidence.forwarding, a, b, true);
                Evidence::set(&mut evidence.stranded, a, b, false);
            }
        }
        for (proved, stranded) in evidence.proved.iter_mut().zip(evidence.stranded) {
            *proved &= !stranded;
        }
        // Ruling 1343: a relay that released a pair's grant without carrying it is no candidate
        // for that pair until its reports change: its legs to the pair's ends are left out of
        // this pass's step (for this pass only; the evidence itself is unchanged).
        for (ends, relay, _) in self.routes.refused.iter().flatten() {
            if !self.refused(*ends, relay) { continue; }
            let members = roster.members();
            if let (Ok(r), Ok(a), Ok(b)) = (members.binary_search(relay), members.binary_search(&ends[0]), members.binary_search(&ends[1])) {
                Evidence::set(&mut evidence.proved, a, r, false);
                Evidence::set(&mut evidence.proved, b, r, false);
            }
        }
        let Some(decision) = routes.step(&mut self.pool, &evidence, now) else { return 0; };
        if decision.action == ROUTE_RETURN_DIRECT {
            let Some(at) = self.routes.granted.iter().position(|entry| entry.is_some_and(|grant| {
                grant.room_route && grant.serial == decision.serial
            })) else { return 0; };
            let Some(notice) = self.routes.notices.iter_mut().find(|notice| notice.is_none()) else { return 0; };
            let grant = self.routes.granted[at].expect("selected live grant");
            // One creator return at a time: the hub applies its own end before the next.
            let own = grant.endpoints.contains(&roster.coordinator());
            if own && self.routes.own_return.is_some() { return 0; }
            let (room, term, generation) = grant.issued;
            // Ruling 1250 Goal B: a qualified healthy return keeps the scope draining in its
            // slot (EDMI 21 to its members); any other return releases at once (EDMI 16). The
            // same clock sample as the decision.
            if let Some(released) = self.pool.return_room_route(room, term, generation, grant.serial, now) {
                // The creator's own end drains from this receipt first (`take_own_return`).
                if own { self.routes.own_return = Some(released); } else { *notice = Some((released, recipients(&grant, roster.coordinator()))); }
                self.routes.released = self.routes.released.saturating_add(1);
                self.routes.granted[at] = None;
            }
            return 0;
        }
        if decision.action != ROUTE_REQUEST_DETOUR { return 0; }
        let Some(at) = self.routes.granted.iter().position(Option::is_none) else { return 0; };
        let mut fill = |bytes: &mut [u8]| -> std::io::Result<()> { if entropy(bytes) { Ok(()) } else { Err(std::io::ErrorKind::Other.into()) } };
        let Some(slot) = routes.allocate(&mut self.pool, &evidence, decision, now, &mut fill) else { return 0; };
        let Some(serial) = self.pool.allocation_serial(slot) else { return 0; };
        let issued = (self.routes.room, self.routes.term, roster.generation());
        let told = if decision.relay == roster.coordinator() { RELAY_BIT } else { 0 };
        self.routes.granted[at] = Some(Granted {
            slot, serial, issued, endpoints: decision.endpoints,
            candidates: [None; MEMBERS], relay: Some(decision.relay), told, room_route: true,
        });
        self.routes.grants = self.routes.grants.saturating_add(1);
        1
    }

    pub(crate) fn forward_chair(
        &mut self, from: &MemberControl, to: &MemberControl, frame: &[u8],
        submit: &mut dyn FnMut() -> bool,
    ) -> bool {
        let now = self.routes.now();
        self.pool.forward_chair_stream(from, to, frame, now, |_| submit())
    }

    /// The members allocation `at` still has to tell, with their bits: each endpoint, then
    /// (until its grant is sealed) every candidate as the possible relay.
    pub(crate) fn untold(&self, at: usize) -> [Option<(Id, u8)>; 2 + MEMBERS] {
        let mut out = [None; 2 + MEMBERS];
        let Some(granted) = self.routes.granted.get(at).copied().flatten() else { return out };
        for (end, slot) in out.iter_mut().take(2).enumerate() {
            let bit = 1 << end;
            if granted.told & bit == 0 { *slot = Some((granted.endpoints[end], bit)); }
        }
        if granted.told & RELAY_BIT == 0 {
            let relays = granted.relay.map_or(granted.candidates, |relay| { let mut one = [None; MEMBERS]; one[0] = Some(relay); one });
            for (slot, relay) in out[2..].iter_mut().zip(relays) { *slot = relay.map(|relay| (relay, RELAY_BIT)); }
        }
        out
    }

    /// Seal allocation `at`'s grant for `control` (exact length). None: not now, or the
    /// control's member is no party of it (the core seals no material for it, and the
    /// control's sequence is not spent). A relay-bit seal that succeeds names the relay.
    pub(crate) fn seal_grant(&mut self, at: usize, bit: u8, control: &mut MemberControl, out: &mut [u8]) -> Option<usize> {
        let granted = self.routes.granted.get_mut(at)?.as_mut()?;
        if self.pool.allocation_serial(granted.slot) != Some(granted.serial) { return None; }
        let member = control.grant().member;
        if bit != RELAY_BIT && granted.endpoints.contains(&member) || bit == RELAY_BIT && !granted.endpoints.contains(&member) {
            let n = self.pool.seal_grant(granted.slot, control, out).filter(|n| *n == RELAY_GRANT_BYTES)?;
            if bit == RELAY_BIT { granted.relay = Some(member); }
            return Some(n);
        }
        None
    }

    /// The member with `bit` of allocation `at` was told its grant.
    pub(crate) fn told(&mut self, at: usize, bit: u8) {
        if let Some(granted) = self.routes.granted.get_mut(at).and_then(Option::as_mut) { granted.told |= bit; }
    }

    /// The allocation slots in use (at most the pool's own three).
    pub(crate) fn allocations(&self) -> usize { self.routes.granted.len() }

    /// Ruling 1011 C3: the sums (lowest candidate sum the bound excluded, chosen sum) of the
    /// last pair the round-trip bound left on the creator's path, once per new pair of sums.
    pub(crate) fn hub_rtt_kept(&mut self) -> Option<(u32, u32)> {
        let sums = self.routes.rtt_sums;
        (sums != (0, 0) && sums != self.routes.rtt_shown).then(|| { self.routes.rtt_shown = sums; sums })
    }

    /// The roster this pool is for.
    pub(crate) fn roster(&self) -> Roster { self.roster }

    /// Ruling 1250 Goal A: the far end of allocation `at` when the creator is one of its
    /// endpoints and has not opened its own end yet.
    pub(crate) fn own_untold(&self, at: usize) -> Option<Id> {
        let granted = self.routes.granted.get(at).copied().flatten().filter(|granted| granted.room_route)?;
        let end = granted.endpoints.iter().position(|id| *id == self.roster.coordinator())?;
        (granted.told & (1 << end) == 0).then_some(granted.endpoints[1 - end])
    }

    /// The creator opens its own end of allocation `at` from material it owns, on the pair
    /// session it shares with the far end. Its endpoint bit is told on success.
    pub(crate) fn open_own(&mut self, at: usize, pair: &mut PairSession, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> Option<EndpointPath> {
        let granted = self.routes.granted.get_mut(at)?.as_mut()?;
        let end = granted.endpoints.iter().position(|id| *id == self.roster.coordinator())?;
        if self.pool.allocation_serial(granted.slot) != Some(granted.serial) { return None; }
        let mut fill = |bytes: &mut [u8]| -> std::io::Result<()> { if entropy(bytes) { Ok(()) } else { Err(std::io::ErrorKind::Other.into()) } };
        let path = self.pool.own_endpoint_path(granted.slot, pair, now, &mut fill)?;
        granted.told |= 1 << end;
        Some(path)
    }

    /// Whether the pool still holds a room route between the creator and `far`.
    pub(crate) fn own_live(&self, far: &Id) -> bool {
        let creator = self.roster.coordinator();
        self.routes.granted.iter().flatten().any(|granted| granted.room_route && granted.endpoints.contains(&creator) && granted.endpoints.contains(far))
    }

    /// The creator's own end of its route with `far` failed (`failed`: its carrier, barred
    /// for the pair) or is let go: the pool releases it and the other two are told. Whether
    /// a release was applied; with every notice place taken it waits for the next pass.
    pub(crate) fn release_own(&mut self, far: &Id, failed: bool) -> bool {
        let creator = self.roster.coordinator();
        let Some(at) = self.routes.granted.iter().position(|entry| entry.is_some_and(|granted| {
            granted.room_route && granted.endpoints.contains(&creator) && granted.endpoints.contains(far)
        })) else { return false };
        let Some(place) = self.routes.notices.iter().position(Option::is_none) else { return false };
        let Some(granted) = self.routes.granted[at].take() else { return false };
        let now = self.routes.now();
        if let Some(receipt) = self.pool.release_own(granted.serial, failed, now) {
            self.routes.notices[place] = Some((receipt, 2));
            self.routes.released = self.routes.released.saturating_add(1);
        }
        true
    }

    /// A healthy return of a creator route, for the hub to apply its own end first.
    pub(crate) fn take_own_return(&mut self) -> Option<ReleaseReceipt> { self.routes.own_return.take() }

    /// After the hub applied its own end: the return's notice for the other two members.
    pub(crate) fn own_returned(&mut self, receipt: ReleaseReceipt) {
        match self.routes.notices.iter_mut().find(|place| place.is_none()) {
            Some(place) => *place = Some((receipt, 2)),
            None => self.routes.untold = self.routes.untold.saturating_add(1),
        }
    }

    /// The creator's own pair samples for its endpoint links (not the chair's carrier row).
    pub(crate) fn creator_pairs(&mut self, pairs: &mut dyn Iterator<Item = (Id, RelayStreamSample)>) -> bool {
        let mut legs = [RelayLegSample::default(); MEMBERS];
        let (mut ack_sum, mut count, mut any) = (0u32, 0u32, false);
        for (id, sample) in pairs {
            let Ok(at) = self.roster.members().binary_search(&id) else { continue };
            legs[at] = sample.leg;
            any = true;
            if sample.mean_ack_delay_ms != UNKNOWN_ACK_DELAY_MS {
                ack_sum += u32::from(sample.mean_ack_delay_ms);
                count += 1;
            }
        }
        if !any { return false; }
        let delay = ack_sum.checked_div(count).map_or(UNKNOWN_ACK_DELAY_MS, |ms| ms as u16);
        let now = self.routes.now();
        self.pool.observe_creator_pair_report(legs, delay, now, now)
    }
}

#[cfg(test)]
impl consent::Coordinator {
    pub(crate) fn routes(&self) -> &Routes { &self.routes }
    pub(crate) fn routes_mut(&mut self) -> &mut Routes { &mut self.routes }
    /// Fix the pool clock at `now` (report pacing is the core's, on this clock).
    pub(crate) fn at(&mut self, now: u64) { self.routes.fixed = Some(now); }
}

/// 0.3.2 (core 799edd2): the creator's own route row, as `chair_legs` stores it with the willing
/// flag (`CHAIR_SPARE`), carries the pool's MEASURED headroom, not the 16,384 cap. The pool
/// exposes no reader for a stored row, so the row is read through the route decision it feeds:
/// the core holds a helper's measured spare (at most 374,850 B / 32 = 11,714 units) against the
/// pool's pair figure (`peaks`, given to the pool when it is made) and takes 16,384 as an older
/// helper's fixed value that always fits. Below the measured headroom the creator is the carried
/// pair's detour; above it never, where a stored 16,384 would still be.
#[cfg(test)]
mod creator_row {
    use super::super::consent::Coordinator;
    use eden_mainline_adapter::secure::{admission_fixture::carried_join, relay::{RelayLegSample, RelayRouteEvidence, ROUTE_REPORT_V2_BYTES}};

    /// Whether the pool took the creator as the carrier–guest pair's detour, with `pair` as the
    /// application's pair figure (None: no decision at all).
    fn creator_detour(pair: u32) -> Option<bool> {
        let mut join = carried_join();
        let roster = join.roster();
        let index = |id: [u8; 16]| roster.members().binary_search(&id).unwrap();
        let (carrier_id, guest_id) = (join.carrier_control.grant().member, join.guest_control.grant().member);
        let (chair, carrier, guest) = (index(roster.coordinator()), index(carrier_id), index(guest_id));
        let grant = join.guest_at_creator.grant();
        // `peaks` is process-wide: set only around the pool's creation, which reads it once.
        let was = crate::p2p::peaks::get();
        crate::p2p::peaks::set(pair, 0);
        let coordinator = Coordinator::new(roster, grant.room, grant.coordinator_generation, 4);
        crate::p2p::peaks::set(was.0, was.1);
        let mut coordinator = coordinator.expect("a pool for the room");
        coordinator.room_capable([carrier_id, guest_id].into_iter());
        let mut evidence = RelayRouteEvidence { roster_generation: roster.generation(), capable: 0b111, ..Default::default() };
        evidence.proved[chair] = (1 << carrier) | (1 << guest);
        evidence.proved[carrier] = (1 << chair) | (1 << guest);
        evidence.proved[guest] = (1 << chair) | (1 << carrier);
        let leg = |ms: u16| RelayLegSample { srtt_ms: ms, ..Default::default() };
        let mut chosen = None;
        for round in 0..8u64 {
            let now = 6 * 60 * 60 * 1_000 + round * 2_000;
            coordinator.at(now);
            // The creator's own row, through the product's call.
            assert!(coordinator.chair_legs([(carrier_id, leg(15)), (guest_id, leg(15))].into_iter()), "round {round}: the creator's row stored");
            for (member, at_creator, own) in [
                (&mut join.carrier_control, &mut join.carrier_at_creator, carrier),
                (&mut join.guest_control, &mut join.guest_at_creator, guest),
            ] {
                let mut legs = [RelayLegSample::default(); 8];
                legs[chair] = leg(15);
                legs[if own == carrier { guest } else { carrier }] = leg(62);
                let mut report = [0; ROUTE_REPORT_V2_BYTES];
                let len = member.seal_route_report_v2(coordinator.pool.consent(), legs, 2_048, 0, now, now, &mut report).expect("a report sealed");
                assert!(coordinator.pool.accept_route_report_v2(at_creator, &report[..len], now), "round {round}: a member's report taken");
            }
            if let Some(decision) = coordinator.pool.relay_route_step(&evidence, now) { chosen = chosen.or(Some(decision.relay == roster.coordinator())); }
        }
        chosen
    }

    #[test]
    fn the_creators_own_row_carries_the_measured_headroom_not_the_cap() {
        assert_eq!(creator_detour(0), Some(true), "no pair figure: the creator is the detour (the case is real)");
        assert_eq!(creator_detour(300_000), Some(true), "a pair figure below the measured headroom fits");
        assert_ne!(creator_detour(400_000), Some(true), "above the measured headroom (374,850 B) it never fits; a stored 16,384 always would");
    }
}