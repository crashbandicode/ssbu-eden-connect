//! Stage 3b (Ruling 730 option (a)): make-before-break for the members that stay when the
//! creator hands its room over. Each member that follows proves a replacement leg (a
//! shadow control) to the candidate, every surviving pair drains its old delivery prefix on
//! the replacement carrier, and only then does the member tell the creator it is installed.
//! The drained pairs are committed to the room-owned retained set only after the creator's
//! verified retirement, so a cancelled attempt leaves every link as it was.
//!
//! The adapter does every check. Its objects are reached through two seams, `Leg` (one
//! shadow control) and `Keep` (the retained owner and each pair's drain), because only a live
//! room under a planned freeze makes real ones; the host tests give their own.
//!
//! Nothing here may log an identity, an address or a key.

use eden_mainline_adapter::secure::{
    migration::MigrationState,
    pair_handover::RetainedPairs,
    pair_session::{HandoverFrame, PairSession},
    planned_handover::{PlannedHandover, Retirement, RETIREMENT_BYTES},
    shadow_control::{ShadowControl, ShadowPhase, SHADOW_FRAME_BYTES},
    wire_view,
};

use super::{Id, Link};

/// The first byte of a frame on the replacement carrier: what follows.
pub(crate) const LEG_READY: u8 = 1;
pub(crate) const LEG_INSTALLED: u8 = 2;
pub(crate) const DRAIN: u8 = 3;
/// A pair's sealed drain offer or acknowledgement: EDMT v2 header, 8-byte boundary, tag
/// (`secure::wire_view::DRAIN_FRAME_BYTES`).
pub(crate) const DRAIN_FRAME: usize = wire_view::DRAIN_FRAME_BYTES;
/// The largest frame `Stage` hands its carrier: the kind byte, then a drain or a shadow
/// frame (`secure::wire_view::CARRIED_FRAME_BYTES`).
pub(crate) const CARRIED: usize = wire_view::CARRIED_FRAME_BYTES;
// Refactor R2: equal to the replaced `PAIR_OVERHEAD + 8` and `1 + max(shadow, drain)`.
const _: () = assert!(DRAIN_FRAME == wire_view::PAIR_OVERHEAD + 8 && CARRIED == 1 + SHADOW_FRAME_BYTES && SHADOW_FRAME_BYTES > DRAIN_FRAME);

/// Where a frame of the hand-over goes. `Leg(member)`: on this member's replacement leg
/// to `member` (a follower's leg to the candidate, or the candidate's leg to a follower).
/// `Relay(member)`: through the candidate's standby hub to `member`, for a pair of two
/// members that both follow. `Via(member)` (step S8a): on this member's proved standby
/// relay path to `member` (the participant carrier's slot 1, through a consenting member),
/// for a leg and its pair whose direct route was given up. Only the guest itself sends
/// there (`Pairs::via_turn`); the standby host takes none.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Carrier<'a> {
    Leg(&'a Id),
    Relay(&'a Id),
    Via(&'a Id),
}

/// A bare frame on the standby relay path carries no tag byte: a drain frame and a shadow
/// frame differ by length, so the kind is re-derived from it.
const _: () = assert!(DRAIN_FRAME != SHADOW_FRAME_BYTES);

/// One replacement leg: the adapter's `ShadowControl`.
pub(crate) trait Leg {
    fn seal(&mut self, phase: ShadowPhase, boundary: [u8; 32], out: &mut [u8]) -> Option<usize>;
    fn queued(&mut self, phase: ShadowPhase) -> bool;
    fn open(&mut self, phase: ShadowPhase, boundary: [u8; 32], frame: &[u8]) -> bool;
    fn confirmed(&self, phase: ShadowPhase) -> bool;
    fn as_any(&self) -> &dyn std::any::Any;
}

impl Leg for ShadowControl {
    fn seal(&mut self, phase: ShadowPhase, boundary: [u8; 32], out: &mut [u8]) -> Option<usize> { ShadowControl::seal(self, phase, boundary, out) }
    fn queued(&mut self, phase: ShadowPhase) -> bool { ShadowControl::queued(self, phase) }
    fn open(&mut self, phase: ShadowPhase, boundary: [u8; 32], frame: &[u8]) -> bool { ShadowControl::open(self, phase, boundary, frame) }
    fn confirmed(&self, phase: ShadowPhase) -> bool { ShadowControl::confirmed(self, phase) }
    fn as_any(&self) -> &dyn std::any::Any { self }
}

/// The retained set of one member and the drain of each of its surviving pairs: the
/// adapter's `RetainedPairs` and the pair calls that take it.
pub(crate) trait Keep {
    /// The pair's old prefix starts to drain: new data waits for the boundary.
    fn begin(&mut self, session: &mut PairSession) -> bool;
    /// The pair's next drain frame (offer or acknowledgement), sealed into `out`. The
    /// caller keeps those exact bytes until `queued` records that the carrier took them.
    fn frame(&mut self, session: &mut PairSession, out: &mut [u8]) -> Option<usize>;
    fn queued(&mut self, session: &mut PairSession) -> bool;
    fn receive(&mut self, session: &mut PairSession, wire: &[u8]) -> bool;
    fn drained(&self, session: &PairSession) -> bool;
    /// Only before retirement: the pair stays in its old term as if nothing began.
    fn cancel(&mut self, session: &mut PairSession) -> bool;
    /// The creator's verified Retire of exactly this plan: the set may adopt pairs.
    fn retired(&mut self, state: &MigrationState, plan: &PlannedHandover<'_>, retirement: &[u8; RETIREMENT_BYTES]) -> bool;
    /// The drained pair moves into the retained set under the next term.
    fn install(&mut self, session: &mut PairSession) -> bool;
    /// The member left the room: its pairs are revoked.
    fn remove(&mut self, member: Id);
    /// The 32-byte delivery boundary of `pairs`, drained, that a leg's Ready and Installed
    /// and a member's Installed report carry (Ruling 756: the adapter's
    /// `RetainedPairs::shadow_boundary`). The caller has checked the inventory first.
    fn boundary(&self, pairs: &[&PairSession]) -> Option<[u8; 32]>;
}

/// The adapter's retained set, with the one sealed drain frame each pair may have in flight.
pub(crate) struct Owner {
    retained: RetainedPairs,
    tickets: Vec<([u8; 16], HandoverFrame)>,
}

impl Owner {
    pub(crate) fn new(retained: RetainedPairs) -> Self { Self { retained, tickets: Vec::new() } }
}

impl Keep for Owner {
    fn begin(&mut self, session: &mut PairSession) -> bool { session.begin_handover(&self.retained) }

    fn frame(&mut self, session: &mut PairSession, out: &mut [u8]) -> Option<usize> {
        let pair = session.identity().pair;
        if self.tickets.iter().any(|(known, _)| *known == pair) { return None; }
        let (ticket, n) = session.handover_frame(out)?;
        self.tickets.push((pair, ticket));
        Some(n)
    }

    fn queued(&mut self, session: &mut PairSession) -> bool {
        let pair = session.identity().pair;
        let Some(at) = self.tickets.iter().position(|(known, _)| *known == pair) else { return false };
        let (_, ticket) = self.tickets.swap_remove(at);
        session.handover_queued(ticket)
    }

    fn receive(&mut self, session: &mut PairSession, wire: &[u8]) -> bool { session.receive_handover(wire) }

    fn drained(&self, session: &PairSession) -> bool { session.handover_drained() }

    fn cancel(&mut self, session: &mut PairSession) -> bool {
        let pair = session.identity().pair;
        self.tickets.retain(|(known, _)| *known != pair);
        session.cancel_handover(&self.retained)
    }

    fn retired(&mut self, state: &MigrationState, plan: &PlannedHandover<'_>, retirement: &[u8; RETIREMENT_BYTES]) -> bool {
        self.retained.accept_retirement(state, plan, &Retirement::from_bytes(*retirement))
    }

    fn install(&mut self, session: &mut PairSession) -> bool { session.install_handover(&mut self.retained) }

    fn remove(&mut self, member: Id) { self.retained.remove(member) }

    fn boundary(&self, pairs: &[&PairSession]) -> Option<[u8; 32]> { self.retained.shadow_boundary(pairs) }
}

/// Whether a hand-over with members that follow stages at all: ON (Ruling 756, on the
/// adapter's boundary). Each member that follows drains its pairs and installs its legs, so
/// the creator's retiring window (Ruling 717) can end at the hand-over's completion; without
/// it the window only ever ended at the deadline. Off would start no drain and pause no
/// pair, and the creator would cancel at its deadline with the room serving on.
pub(crate) const BOUNDED: bool = true;

/// The most pairs one member keeps: the other seven of a room of eight.
pub(crate) const MAX_PAIRS: usize = 7;

/// The pair inventory a boundary call needs is not this stage's: the hand-over is declined.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) struct Incomplete;

/// One surviving pair of this member and where its drain frames go.
struct Pair {
    member: Id,
    /// Through the candidate's standby hub (a pair of two followers) rather than on a leg.
    relayed: bool,
    /// On this member's standby relay path (`Carrier::Via`): the pair of a leg that has one.
    via: bool,
    began: bool,
    /// A sealed frame the carrier did not take: offered again as it is, never resealed.
    pending: Option<Box<[u8]>>,
}

/// One leg, its sealed frames the carrier has yet to take, and what its peer sent before
/// this end knew the leg's boundary.
struct Staged {
    member: Id,
    leg: Box<dyn Leg>,
    /// Made on the standby relay path (`Carrier::Via`), not on a direct route.
    via: bool,
    ready: Option<Box<[u8]>>,
    sent: bool,
    installed: Option<Box<[u8]>>,
    installed_sent: bool,
    /// The peer's Ready and Installed, kept (one each) until this end's boundary is known.
    early: [Option<Box<[u8]>>; 2],
}

/// This member's part of the make-before-break: its legs and its pairs' drain. On the heap.
pub(crate) struct Stage {
    transfer: [u8; 32],
    /// The candidate's legs to each follower, or a follower's one leg to the candidate.
    legs: Vec<Staged>,
    keep: Box<dyn Keep>,
    pairs: Vec<Pair>,
    /// Installed went into the old control's outbox.
    pub(crate) reported: bool,
    /// Retire fences the creator, but authorization still needs the old pair identities.
    retired: bool,
    /// The route checks succeeded and the pairs now live in the next
    /// term, and the set is kept (until a later transfer installs its own) rather than
    /// cancelled.
    pub(crate) committed: bool,
    /// The adapter defines the boundary (`Witness::bounded`). Without it nothing starts.
    bounded: bool,
    /// The pair inventory did not fit a boundary call: every pair went back to its old
    /// term and nothing starts again (the hand-over is declined, the room kept).
    declined: bool,
}

/// The live session of this member's link to `member`.
fn session<'l>(links: &'l mut [Link], member: &Id) -> Option<&'l mut PairSession> {
    links.iter_mut().find(|link| link.member == *member).map(|link| &mut link.session)
}

/// The boundary of the leg to `member`: exactly their shared pair, present and drained.
/// None while that pair drains; `Incomplete` when the leg has no such pair.
fn leg_boundary(pairs: &[Pair], keep: &dyn Keep, links: &[Link], member: &Id) -> Result<Option<[u8; 32]>, Incomplete> {
    let pair = pairs.iter().find(|pair| pair.member == *member && !pair.relayed).ok_or(Incomplete)?;
    let live = links.iter().find(|link| link.member == *member).map(|link| &link.session).ok_or(Incomplete)?;
    if !pair.began || !keep.drained(live) { return Ok(None); }
    Ok(keep.boundary(&[live]))
}

fn slot(phase: ShadowPhase) -> usize {
    match phase { ShadowPhase::Ready => 0, ShadowPhase::Installed => 1 }
}

impl Stage {
    /// `legs`: the legs this member proved. `pairs`: the other members it keeps a link to,
    /// each with whether its drain goes through the candidate's standby hub. A leg made on
    /// the standby relay path (`true` beside it) carries its own frames and its pair's drain
    /// there (`Carrier::Via`).
    pub(crate) fn new(transfer: [u8; 32], legs: Vec<(Id, Box<dyn Leg>, bool)>, keep: Box<dyn Keep>, pairs: &[(Id, bool)], bounded: bool) -> Box<Self> {
        let via = |member: &Id| legs.iter().any(|(leg, _, via)| *via && leg == member);
        let pairs = pairs.iter().map(|&(member, relayed)| Pair { member, relayed, via: via(&member), began: false, pending: None }).collect();
        let legs = legs.into_iter().map(|(member, leg, via)| Staged { member, leg, via, ready: None, sent: false, installed: None, installed_sent: false, early: [None, None] }).collect();
        Box::new(Self { transfer, legs, keep, pairs, reported: false, retired: false, committed: false, bounded, declined: false })
    }

    /// The boundary of the leg to `member`; see `leg_boundary`.
    pub(crate) fn leg_boundary(&self, links: &[Link], member: &Id) -> Result<Option<[u8; 32]>, Incomplete> {
        leg_boundary(&self.pairs, &*self.keep, links, member)
    }

    /// The boundary of this member's Installed report: every pair it keeps, each present and
    /// drained, at most `MAX_PAIRS`. The empty set only where nothing is staged at all: the
    /// candidate that is the sole survivor (a member with a leg holds that leg's pair).
    /// None while a pair drains; `Incomplete` for any other inventory.
    pub(crate) fn report_boundary(&self, links: &[Link]) -> Result<Option<[u8; 32]>, Incomplete> {
        if self.pairs.len() > MAX_PAIRS || (self.pairs.is_empty() && !self.legs.is_empty()) { return Err(Incomplete); }
        if self.legs.iter().any(|staged| !self.pairs.iter().any(|pair| pair.member == staged.member)) { return Err(Incomplete); }
        let mut all = Vec::with_capacity(self.pairs.len());
        for pair in &self.pairs {
            let live = links.iter().find(|link| link.member == pair.member).map(|link| &link.session).ok_or(Incomplete)?;
            if !pair.began || !self.keep.drained(live) { return Ok(None); }
            all.push(live);
        }
        Ok(self.keep.boundary(&all))
    }

    /// The inventory did not fit: before retirement every pair goes back to its old term,
    /// no Installed is sent, and the creator cancels with the room serving. Once only.
    pub(crate) fn decline(&mut self, links: &mut [Link]) -> bool {
        if self.declined || self.retired || self.reported { return false; }
        self.cancel(links);
        self.declined = true;
        true
    }

    /// Only a begun drain blocks new data. Cancel clears began, install changes terms.
    pub(crate) fn draining(&self, member: &Id) -> bool {
        !self.committed && self.pairs.iter().any(|pair| pair.began && pair.member == *member)
    }

    pub(crate) fn transfer(&self) -> [u8; 32] { self.transfer }

    /// Whether this stage may start at all: only where the adapter defines the boundary.
    pub(crate) fn bounded(&self) -> bool { self.bounded }

    /// Start on the first carrier turn in either direction. A reliable offer may
    /// arrive before our first send. No leg sends anything on a partial start. The one
    /// place a drain begins: never without a defined boundary (Ruling 751), so without one
    /// no pair is paused, and never again after the stage declined.
    pub(crate) fn start(&mut self, links: &mut [Link]) -> bool {
        if self.retired || !self.bounded || self.declined { return false; }
        for pair in &mut self.pairs {
            if pair.began { continue; }
            if !session(links, &pair.member).is_some_and(|live| self.keep.begin(live)) {
                self.cancel(links);
                return false;
            }
            pair.began = true;
        }
        true
    }

    /// Once per worker pass: each pair's drain frames, each sent as sealed; then, on every
    /// leg whose pair has drained, the peer's early frames and this end's Ready, both with
    /// the leg's boundary (ANSWER R751: computed once drained, reused in Ready, Installed
    /// and the old control's report).
    /// `Incomplete` (nothing more sent) when a leg has no pair of its own to bound it.
    #[inline(never)]
    pub(crate) fn pump(&mut self, links: &mut [Link], send: &mut dyn FnMut(Carrier<'_>, &[u8]) -> bool) -> Result<(), Incomplete> {
        let mut out = [0u8; CARRIED];
        for pair in &mut self.pairs {
            let Some(live) = session(links, &pair.member) else { continue };
            if pair.pending.is_none() {
                out[0] = DRAIN;
                let Some(n) = self.keep.frame(live, &mut out[1..]) else { continue };
                pair.pending = Some(out[..1 + n].into());
            }
            let to = if pair.via { Carrier::Via(&pair.member) } else if pair.relayed { Carrier::Relay(&pair.member) } else { Carrier::Leg(&pair.member) };
            if pair.pending.as_deref().is_some_and(|frame| send(to, frame)) {
                self.keep.queued(live);
                pair.pending = None;
            }
        }
        for staged in &mut self.legs {
            let Some(at) = leg_boundary(&self.pairs, &*self.keep, links, &staged.member)? else { continue };
            for phase in [ShadowPhase::Ready, ShadowPhase::Installed] {
                // Opened once with the boundary; a frame that does not open is dropped.
                if let Some(frame) = staged.early[slot(phase)].take() { staged.leg.open(phase, at, &frame); }
            }
            if staged.sent { continue; }
            if staged.ready.is_none() {
                out[0] = LEG_READY;
                let Some(n) = staged.leg.seal(ShadowPhase::Ready, at, &mut out[1..]) else { continue };
                staged.ready = Some(out[..1 + n].into());
            }
            let to = if staged.via { Carrier::Via(&staged.member) } else { Carrier::Leg(&staged.member) };
            if staged.ready.as_deref().is_some_and(|frame| send(to, frame)) {
                staged.sent = staged.leg.queued(ShadowPhase::Ready);
                staged.ready = None;
            }
        }
        Ok(())
    }

    /// A frame of the replacement carrier from `from` (a leg's peer or, relayed, a member
    /// that follows), with that member's live link session and, once drained, the leg's
    /// boundary. Whether it was this stage's.
    #[inline(never)]
    pub(crate) fn heard(&mut self, from: &Id, frame: &[u8], session: Option<&mut PairSession>, boundary: Option<[u8; 32]>) -> bool {
        let Some((&tag, body)) = frame.split_first() else { return false };
        let leg = self.legs.iter_mut().find(|staged| staged.member == *from);
        let phase = match tag {
            LEG_READY => ShadowPhase::Ready,
            LEG_INSTALLED => ShadowPhase::Installed,
            DRAIN => {
                // After the retirement a pair's drain is over: only a leg's Installed is late.
                return !self.retired && self.pairs.iter().any(|pair| pair.member == *from && pair.began)
                    && session.is_some_and(|live| self.keep.receive(live, body));
            }
            _ => return false,
        };
        let Some(staged) = leg else { return false };
        match boundary {
            Some(at) => staged.leg.open(phase, at, body),
            // Before this end drained the leg's pair: kept, the first of each kind only.
            None => {
                let early = &mut staged.early[slot(phase)];
                if early.is_none() { *early = Some(body.into()); }
                true
            }
        }
    }

    /// Every leg saw Ready both ways and every pair drained: the member may report
    /// Installed (with the adapter's boundary over all its pairs, `report_boundary`).
    pub(crate) fn drained(&self, links: &mut [Link]) -> bool {
        self.legs.iter().all(|staged| staged.leg.confirmed(ShadowPhase::Ready))
            && self.pairs.iter().all(|pair| pair.began && session(links, &pair.member).is_some_and(|live| self.keep.drained(live)))
    }

    /// Installed on every leg, each sealed once with its leg's boundary and offered again
    /// as sealed. Whether every leg's carrier took it.
    #[inline(never)]
    pub(crate) fn install(&mut self, links: &[Link], send: &mut dyn FnMut(Carrier<'_>, &[u8]) -> bool) -> Result<bool, Incomplete> {
        let mut out = [0u8; CARRIED];
        let mut all = true;
        for staged in self.legs.iter_mut().filter(|staged| !staged.installed_sent) {
            if staged.installed.is_none() {
                out[0] = LEG_INSTALLED;
                let sealed = leg_boundary(&self.pairs, &*self.keep, links, &staged.member)?
                    .and_then(|at| staged.leg.seal(ShadowPhase::Installed, at, &mut out[1..]));
                let Some(n) = sealed else { all = false; continue };
                staged.installed = Some(out[..1 + n].into());
            }
            let to = if staged.via { Carrier::Via(&staged.member) } else { Carrier::Leg(&staged.member) };
            if staged.installed.as_deref().is_some_and(|frame| send(to, frame)) {
                staged.installed_sent = staged.leg.queued(ShadowPhase::Installed);
                staged.installed = None;
            }
            all &= staged.installed_sent;
        }
        Ok(all)
    }

    /// Every leg confirmed Installed both ways.
    pub(crate) fn confirmed(&self) -> bool {
        self.legs.iter().all(|staged| staged.leg.confirmed(ShadowPhase::Installed))
    }

    /// The leg to `member`, for a follower's `follow_staged`.
    pub(crate) fn leg(&self, member: &Id) -> Option<&dyn Leg> {
        self.legs.iter().find(|staged| staged.member == *member).map(|staged| staged.leg.as_ref())
    }

    /// The members this member's direct legs reach: whom its standby host hears. A leg on
    /// the standby relay path is not the standby host's.
    pub(crate) fn peers(&self) -> impl Iterator<Item = &Id> {
        self.legs.iter().filter(|staged| !staged.via).map(|staged| &staged.member)
    }

    /// The members this member's legs on the standby relay path reach (`Carrier::Via`).
    pub(crate) fn via_peers(&self) -> impl Iterator<Item = &Id> {
        self.legs.iter().filter(|staged| staged.via).map(|staged| &staged.member)
    }

    /// The next sealed frame for `member` that waits for the standby relay path, bare (no
    /// tag byte), copied into `out`: the pair's drain first, then the leg's Ready, then its
    /// Installed. `via_sent` records that the path took exactly this frame.
    pub(crate) fn via_next(&self, member: &Id, out: &mut [u8]) -> Option<usize> {
        if self.declined || self.retired { return None; }
        let frame = self.via_frame(member)?.get(1..)?;
        out.get_mut(..frame.len())?.copy_from_slice(frame);
        Some(frame.len())
    }

    fn via_frame(&self, member: &Id) -> Option<&[u8]> {
        let pair = self.pairs.iter().find(|pair| pair.via && pair.member == *member).and_then(|pair| pair.pending.as_deref());
        let staged = self.legs.iter().find(|staged| staged.via && staged.member == *member);
        pair.or_else(|| staged.and_then(|staged| staged.ready.as_deref().or(staged.installed.as_deref())))
    }

    /// The frame `via_next` gave went out on the standby relay path: used up as the other
    /// carriers' frames are when taken.
    pub(crate) fn via_sent(&mut self, links: &mut [Link], member: &Id) {
        if let Some(pair) = self.pairs.iter_mut().find(|pair| pair.via && pair.member == *member && pair.pending.is_some()) {
            if let Some(live) = session(links, member) { self.keep.queued(live); }
            pair.pending = None;
            return;
        }
        let Some(staged) = self.legs.iter_mut().find(|staged| staged.via && staged.member == *member) else { return };
        if staged.ready.take().is_some() {
            staged.sent = staged.leg.queued(ShadowPhase::Ready);
        } else if staged.installed.take().is_some() {
            staged.installed_sent = staged.leg.queued(ShadowPhase::Installed);
        }
    }

    /// Reject a frame on the wrong carrier before starting any pair's drain.
    pub(crate) fn accepts_carrier(&self, from: &Id, bytes: usize, bare: bool) -> bool {
        !self.declined && self.via_peers().any(|member| member == from) == bare
            && (!bare || matches!(bytes, DRAIN_FRAME | SHADOW_FRAME_BYTES))
    }

    /// A bare frame from `from` on the standby relay path: its kind re-derived from its
    /// length (a drain frame, else a shadow frame) and, for a shadow frame, by trial: the
    /// leg opens only the one phase it is waiting for, and the other is refused before any
    /// change. Before this end knows the leg's boundary only Ready can come (the peer seals
    /// Installed only once both Readys are confirmed). Whether this stage took it.
    pub(crate) fn heard_via(&mut self, from: &Id, frame: &[u8], session: Option<&mut PairSession>, boundary: Option<[u8; 32]>) -> bool {
        let mut tagged = [0u8; CARRIED];
        let Some(body) = tagged.get_mut(1..1 + frame.len()) else { return false };
        body.copy_from_slice(frame);
        if !self.legs.iter().any(|staged| staged.via && staged.member == *from) { return false; }
        match frame.len() {
            DRAIN_FRAME => {
                tagged[0] = DRAIN;
                self.heard(from, &tagged[..1 + frame.len()], session, boundary)
            }
            SHADOW_FRAME_BYTES => {
                let Some(at) = boundary else {
                    tagged[0] = LEG_READY;
                    return self.heard(from, &tagged[..1 + frame.len()], session, None);
                };
                let Some(staged) = self.legs.iter_mut().find(|staged| staged.member == *from) else { return false };
                staged.leg.open(ShadowPhase::Ready, at, frame) || staged.leg.open(ShadowPhase::Installed, at, frame)
            }
            _ => false,
        }
    }

    /// Whether any leg is on the standby relay path.
    pub(crate) fn has_via(&self) -> bool { self.legs.iter().any(|staged| staged.via) }

    /// The legs, for the successor's `authorize_staged`.
    pub(crate) fn legs(&self) -> Vec<&dyn Leg> {
        self.legs.iter().map(|staged| staged.leg.as_ref()).collect()
    }

    /// The old creator is fenced even if the last leg confirmation is still in flight.
    pub(crate) fn retire(&mut self, state: &MigrationState, plan: &PlannedHandover<'_>, retirement: &[u8; RETIREMENT_BYTES]) -> bool {
        self.retired = self.reported && self.keep.retired(state, plan, retirement);
        self.retired
    }

    /// Only after authorize_staged / follow_staged have checked the old term.
    pub(crate) fn commit(&mut self, links: &mut Vec<Link>) -> bool {
        if !self.retired || self.committed || !self.confirmed() { return false; }
        if self.pairs.iter().any(|pair| !pair.began || !links.iter().any(|link| link.member == pair.member)) { return false; }
        let before = links.len();
        self.keep_data(links);
        links.len() == before
    }

    /// No controller will be installed here. The signed Retire already required
    /// every survivor's Installed over the complete drain. Finish that data boundary
    /// even if a final shadow confirmation was lost. This never activates a leg.
    /// A pair the adapter cannot keep uses the normal no-link room route. Never
    /// leave a dead drain at the head of the game's one outbound queue.
    pub(crate) fn keep_data(&mut self, links: &mut Vec<Link>) {
        if self.committed { return; }
        links.retain_mut(|link| {
            if !self.pairs.iter().any(|pair| pair.member == link.member && pair.began) { return true; }
            let installed = self.retired && self.keep.install(&mut link.session);
            link.offer_after_install = installed && link.route.is_some() && !link.ended && !link.direct;
            if installed { link.clear_strike(); }
            installed
        });
        self.committed = true;
    }

    /// The attempt was cancelled before retirement: every pair that began stays in its old
    /// term, and the legs go with the stage.
    pub(crate) fn cancel(&mut self, links: &mut [Link]) {
        for pair in self.pairs.iter_mut().filter(|pair| pair.began) {
            if let Some(live) = session(links, &pair.member) { self.keep.cancel(live); }
            if let Some(link) = links.iter_mut().find(|link| link.member == pair.member) { link.clear_strike(); }
            (pair.began, pair.pending) = (false, None);
        }
    }

    /// A member left during the attempt: its pairs are revoked in the retained set.
    pub(crate) fn removed(&mut self, member: Id) {
        self.pairs.retain(|pair| pair.member != member);
        self.keep.remove(member);
    }
}
