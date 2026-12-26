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
//! today. Step S7 adds the return to direct and the release notice (EDMI 16).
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
//! pair's fallback. Proved legs (Ruling 812 (ii)) have no SSC source yet: SSC runs no
//! reachability collection (its successor graph is empty), so `proved` stays empty in the
//! product and every stranded pair stays on the hub.
use std::time::Instant;

use eden_mainline_adapter::secure::{
    member_control::{MemberControl, Roster, RELAY_GRANT_BYTES},
    pair_session::{PAIR_OVERHEAD, PAIR_PAYLOAD_MAX},
    relay::{Consent, RouteOption, ROUTE_REPORT_BYTES},
};

use super::{consent, Id};

/// A refused report can only be the head: we sealed it on an empty outbox.
/// No unsent measurement crosses a roster, consent or hand-over boundary.
pub(crate) fn discard_report(outbox: &mut std::collections::VecDeque<Box<[u8]>>) {
    if outbox.front().is_some_and(|frame| frame.starts_with(REPORT)) { outbox.pop_front(); }
}

/// The member-control header of a route report. The core opens the frame; this only routes.
const REPORT: &[u8; 6] = b"EDMI\x01\x0f";

/// The most members a roster holds (the core's report has one RTT per roster index).
const MEMBERS: usize = 8;

/// The plain header of a current pair frame and the pair kinds the hub can see in it
/// (core `pair_session.rs`: `CURRENT`, `DATA`, `ACCEPT`, `FALLBACK`). Wire values, read only.
const PAIR: &[u8; 5] = b"EDMT\x02";
const PAIR_DATA: u8 = 1;
const PAIR_ACCEPT: u8 = 3;
const PAIR_FALLBACK: u8 = 4;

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
        if !(PAIR_OVERHEAD + 1..=PAIR_OVERHEAD + PAIR_PAYLOAD_MAX).contains(&frame.len())
            || !frame.starts_with(PAIR) || usize::from(frame[6]) != side
            || frame[8..24] != self.pair || frame[32..40] != self.term.to_be_bytes()
        { return None; }
        let last = match frame[5] {
            PAIR_DATA if frame[7] <= 1 => &mut self.data[side],
            2 | PAIR_ACCEPT | PAIR_FALLBACK if frame[7] == 0 && frame.len() == PAIR_OVERHEAD + 16 => &mut self.controls[side],
            _ => return None,
        };
        let sequence = u64::from_be_bytes(frame[24..32].try_into().ok()?);
        if sequence <= *last { return None; }
        *last = sequence;
        Some(frame[5])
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
pub(crate) fn report(control: &mut MemberControl, roster: &Roster, consent: Option<Consent>, legs: &mut dyn Iterator<Item = (Id, u16)>, relay_on: bool, fence: consent::Fence, now: u64, scratch: &mut [u8]) -> Option<usize> {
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
    let spare = if relay_on { u16::MAX } else { 0 };
    // The core declines an unchanged or early report: nothing is sealed then.
    control.seal_route_report(consent, rtt, spare, now, scratch).filter(|n| *n == ROUTE_REPORT_BYTES)
}

/// What the coordinator knows of the members' direct legs, by roster index: `proved[i]` bit
/// `j` when the leg between members `i` and `j` is independently proved live; `stranded[i]`
/// bit `j` for observed hub fallback. Only `Coordinator::evidence` fills it.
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
/// were told (bit 0, 1: endpoints; bit 2: relay).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Granted {
    pub(crate) slot: u8,
    pub(crate) serial: u64,
    pub(crate) endpoints: [Id; 2],
    pub(crate) candidates: [Option<Id>; MEMBERS],
    pub(crate) relay: Option<Id>,
    pub(crate) told: u8,
}

pub(crate) const RELAY_BIT: u8 = 0b100;

/// The coordinator's S6 state beside its pool (on the heap inside `consent::Coordinator`).
pub(crate) struct Routes {
    pub(crate) evidence: Evidence,
    /// Pairs whose fallback the hub carried and whose return it has not (by roster index,
    /// both bits). Pair state, not evidence: it only says which hub-carried data counts.
    pub(crate) fallen: [u8; MEMBERS],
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
}

impl Default for Routes {
    fn default() -> Self {
        Self { evidence: Evidence::default(), fallen: [0; MEMBERS], granted: [None; 3], clock: Instant::now(), #[cfg(test)] fixed: None, reports: 0, unreported: 0, hub: 0, grants: 0 }
    }
}

impl Routes {
    /// Monotonic milliseconds for the pool's report pacing (one clock per roster's pool).
    pub(crate) fn now(&self) -> u64 {
        #[cfg(test)]
        if let Some(now) = self.fixed { return now; }
        u64::try_from(self.clock.elapsed().as_millis()).unwrap_or(u64::MAX)
    }
}

impl consent::Coordinator {
    /// A frame a member sent on its own control: a route report (EDMI 15), or not. Whether
    /// it was one, taken or not. Exact length before the core opens it.
    pub(crate) fn heard_report(&mut self, control: &mut MemberControl, frame: &[u8]) -> bool {
        if !frame.starts_with(REPORT) { return false; }
        let now = self.routes.now();
        let taken = frame.len() == ROUTE_REPORT_BYTES && self.pool.accept_route_report(control, frame, now);
        if taken { self.routes.reports = self.routes.reports.saturating_add(1); } else { self.routes.unreported = self.routes.unreported.saturating_add(1); }
        true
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
            }
            PAIR_DATA if Evidence::bit(&routes.fallen, a, b) => Evidence::set(&mut routes.evidence.stranded, a, b, true),
            PAIR_ACCEPT => {
                Evidence::set(&mut routes.fallen, a, b, false);
                Evidence::set(&mut routes.evidence.stranded, a, b, false);
            }
            _ => (),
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

    /// The pool's consent changed: no evidence outlives it.
    pub(crate) fn consent_changed(&mut self) { self.routes.evidence = Evidence::default(); }

    /// The allocations this coordinator holds.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn granted(&self) -> impl Iterator<Item = &Granted> { self.routes.granted.iter().flatten() }

    /// One pass's selection, on the pool of the latest roster and consent: drops what the
    /// core or the evidence no longer holds (consent change, lost leg: the slot is free
    /// again), then allocates for each stranded pair of `seated` members (the coordinator's
    /// admitted, current seats) without one. Never an endpoint, never the coordinator, never
    /// a non-consenting or half-proved member. How many allocations it made.
    #[inline(never)]
    pub(crate) fn select(&mut self, seated: &[Id], entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> u32 {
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
            if live && legs && granted.endpoints.iter().all(|id| seated.contains(id)) { continue; }
            if live { self.pool.release(granted.serial); }
            *entry = None;
        }
        if !anyone(&roster, consent) { return 0; }
        let now = self.routes.now();
        let mut fill = |bytes: &mut [u8]| -> std::io::Result<()> { if entropy(bytes) { Ok(()) } else { Err(std::io::ErrorKind::Other.into()) } };
        let mut made = 0;
        for (a, first) in members.iter().enumerate() {
            for (b, second) in members.iter().enumerate().skip(a + 1) {
                if [first, second].iter().any(|id| **id == roster.coordinator() || !seated.contains(id)) || !evidence.stranded(a, b) { continue; }
                // Each SSC endpoint has one current carrier. Its other slot is
                // standby, not a second current route for an overlapping pair.
                if self.routes.granted.iter().flatten().any(|g| g.endpoints.contains(first) || g.endpoints.contains(second)) { continue; }
                let mut options = [RouteOption { relay: [0; 16], leg_rtt_ms: [0; 2], spare_bytes_per_second: 0 }; MEMBERS];
                let mut candidates = [None; MEMBERS];
                let mut count = 0;
                for (c, relay) in members.iter().enumerate() {
                    if c == a || c == b || *relay == roster.coordinator() || !seated.contains(relay) || !consent.allows(&roster, *relay) || !evidence.proved(a, c) || !evidence.proved(b, c) { continue; }
                    // Ranking comes from the relay's own report in the pool, not from here.
                    options[count].relay = *relay;
                    candidates[count] = Some(*relay);
                    count += 1;
                }
                let chosen = (count > 0).then(|| self.pool.allocate_reported([*first, *second], &options[..count], None, now, &mut fill)).flatten();
                let Some(slot) = chosen else {
                    // The pair stays on the creator hub, exactly as without relaying.
                    self.routes.hub = self.routes.hub.saturating_add(1);
                    continue;
                };
                // The serial is read before any grant goes out.
                let (Some(serial), Some(free)) = (self.pool.allocation_serial(slot), self.routes.granted.iter().position(Option::is_none)) else {
                    if let Some(serial) = self.pool.allocation_serial(slot) { self.pool.release(serial); }
                    continue;
                };
                self.routes.granted[free] = Some(Granted { slot, serial, endpoints: [*first, *second], candidates, relay: None, told: 0 });
                self.routes.grants = self.routes.grants.saturating_add(1);
                made += 1;
            }
        }
        made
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
}

#[cfg(test)]
impl consent::Coordinator {
    pub(crate) fn routes(&self) -> &Routes { &self.routes }
    /// Fix the pool clock at `now` (report pacing is the core's, on this clock).
    pub(crate) fn at(&mut self, now: u64) { self.routes.fixed = Some(now); }
}
