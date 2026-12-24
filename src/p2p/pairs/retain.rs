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
    pair_session::{HandoverFrame, PairSession, PAIR_OVERHEAD},
    planned_handover::{PlannedHandover, Retirement, RETIREMENT_BYTES},
    shadow_control::{ShadowControl, ShadowPhase, SHADOW_FRAME_BYTES},
};

use super::{Id, Link};

/// The first byte of a frame on the replacement carrier: what follows.
pub(crate) const LEG_READY: u8 = 1;
pub(crate) const LEG_INSTALLED: u8 = 2;
pub(crate) const DRAIN: u8 = 3;
/// A pair's sealed drain offer or acknowledgement: EDMT v2 header, 8-byte boundary, tag.
pub(crate) const DRAIN_FRAME: usize = PAIR_OVERHEAD + 8;
/// The largest frame `Stage` hands its carrier.
pub(crate) const CARRIED: usize = 1 + if SHADOW_FRAME_BYTES > DRAIN_FRAME { SHADOW_FRAME_BYTES } else { DRAIN_FRAME };

/// Where a frame of the hand-over goes. `Leg(member)`: on this member's replacement leg
/// to `member` (a follower's leg to the candidate, or the candidate's leg to a follower).
/// `Relay(member)`: through the candidate's standby hub to `member`, for a pair of two
/// members that both follow.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Carrier<'a> {
    Leg(&'a Id),
    Relay(&'a Id),
}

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
}

/// The 32-byte delivery boundary of `pairs`, drained for `transfer`, that a member's
/// Installed and both ends of a leg carry. Ruling 751: the adapter defines it
/// (`RetainedPairs::shadow_boundary` in p2p-dht-libs' next pin, ANSWER R751). Until that pin
/// is ruled there is none, and nothing with a follower reports Installed: the creator
/// cancels at its deadline with the room serving (the stage 2 fail-safe). The single seam
/// for that value.
pub(crate) fn boundary_of(_transfer: [u8; 32], _pairs: &[&PairSession]) -> Option<[u8; 32]> {
    None
}

/// Whether the adapter defines `boundary_of` at all. False until the pin of Ruling 751: a
/// hand-over with members that follow then starts no drain and pauses no pair; the pairs
/// keep running and the creator cancels at its deadline with the room serving on.
pub(crate) const BOUNDED: bool = false;

/// The boundary of the pairs a seam is asked about, for this member's transfer.
pub(crate) type Boundary<'b> = &'b dyn Fn(&[&PairSession]) -> Option<[u8; 32]>;

/// One surviving pair of this member and where its drain frames go.
struct Pair {
    member: Id,
    /// Through the candidate's standby hub (a pair of two followers) rather than on a leg.
    relayed: bool,
    began: bool,
    /// A sealed frame the carrier did not take: offered again as it is, never resealed.
    pending: Option<Box<[u8]>>,
}

/// One leg, its sealed frames the carrier has yet to take, and what its peer sent before
/// this end knew the leg's boundary.
struct Staged {
    member: Id,
    leg: Box<dyn Leg>,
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
}

/// The live session of this member's link to `member`.
fn session<'l>(links: &'l mut [Link], member: &Id) -> Option<&'l mut PairSession> {
    links.iter_mut().find(|link| link.member == *member).map(|link| &mut link.session)
}

fn slot(phase: ShadowPhase) -> usize {
    match phase { ShadowPhase::Ready => 0, ShadowPhase::Installed => 1 }
}

impl Stage {
    /// `legs`: the legs this member proved. `pairs`: the other members it keeps a link to,
    /// each with whether its drain goes through the candidate's standby hub.
    pub(crate) fn new(transfer: [u8; 32], legs: Vec<(Id, Box<dyn Leg>)>, keep: Box<dyn Keep>, pairs: &[(Id, bool)], bounded: bool) -> Box<Self> {
        let legs = legs.into_iter().map(|(member, leg)| Staged { member, leg, ready: None, sent: false, installed: None, installed_sent: false, early: [None, None] }).collect();
        let pairs = pairs.iter().map(|&(member, relayed)| Pair { member, relayed, began: false, pending: None }).collect();
        Box::new(Self { transfer, legs, keep, pairs, reported: false, retired: false, committed: false, bounded })
    }

    pub(crate) fn transfer(&self) -> [u8; 32] { self.transfer }

    /// Whether this stage may start at all: only where the adapter defines the boundary.
    pub(crate) fn bounded(&self) -> bool { self.bounded }

    /// Start on the first carrier turn in either direction. A reliable offer may
    /// arrive before our first send. No leg sends anything on a partial start. The one
    /// place a drain begins: never without a defined boundary (Ruling 751), so until the
    /// adapter has one no pair is paused.
    pub(crate) fn start(&mut self, links: &mut [Link]) -> bool {
        if self.retired || !self.bounded { return false; }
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
    #[inline(never)]
    pub(crate) fn pump(&mut self, links: &mut [Link], boundary: Boundary<'_>, send: &mut dyn FnMut(Carrier<'_>, &[u8]) -> bool) {
        let mut out = [0u8; CARRIED];
        for pair in &mut self.pairs {
            let Some(live) = session(links, &pair.member) else { continue };
            if pair.pending.is_none() {
                out[0] = DRAIN;
                let Some(n) = self.keep.frame(live, &mut out[1..]) else { continue };
                pair.pending = Some(out[..1 + n].into());
            }
            let to = if pair.relayed { Carrier::Relay(&pair.member) } else { Carrier::Leg(&pair.member) };
            if pair.pending.as_deref().is_some_and(|frame| send(to, frame)) {
                self.keep.queued(live);
                pair.pending = None;
            }
        }
        for staged in &mut self.legs {
            let Some(at) = session(links, &staged.member).and_then(|live| boundary(&[&*live])) else { continue };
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
            if staged.ready.as_deref().is_some_and(|frame| send(Carrier::Leg(&staged.member), frame)) {
                staged.sent = staged.leg.queued(ShadowPhase::Ready);
                staged.ready = None;
            }
        }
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
    /// Installed (with the adapter's boundary over all its pairs, `boundary_of`).
    pub(crate) fn drained(&self, links: &mut [Link]) -> bool {
        self.legs.iter().all(|staged| staged.leg.confirmed(ShadowPhase::Ready))
            && self.pairs.iter().all(|pair| pair.began && session(links, &pair.member).is_some_and(|live| self.keep.drained(live)))
    }

    /// This member's sessions of every pair it keeps, for the boundary of its report.
    pub(crate) fn sessions<'l>(&self, links: &'l [Link]) -> Vec<&'l PairSession> {
        links.iter().filter(|link| self.pairs.iter().any(|pair| pair.member == link.member)).map(|link| &link.session).collect()
    }

    /// Installed on every leg, each sealed once with its leg's boundary and offered again
    /// as sealed. Whether every leg's carrier took it.
    #[inline(never)]
    pub(crate) fn install(&mut self, links: &mut [Link], boundary: Boundary<'_>, send: &mut dyn FnMut(Carrier<'_>, &[u8]) -> bool) -> bool {
        let mut out = [0u8; CARRIED];
        let mut all = true;
        for staged in self.legs.iter_mut().filter(|staged| !staged.installed_sent) {
            if staged.installed.is_none() {
                out[0] = LEG_INSTALLED;
                let sealed = session(links, &staged.member).and_then(|live| boundary(&[&*live]))
                    .and_then(|at| staged.leg.seal(ShadowPhase::Installed, at, &mut out[1..]));
                let Some(n) = sealed else { all = false; continue };
                staged.installed = Some(out[..1 + n].into());
            }
            if staged.installed.as_deref().is_some_and(|frame| send(Carrier::Leg(&staged.member), frame)) {
                staged.installed_sent = staged.leg.queued(ShadowPhase::Installed);
                staged.installed = None;
            }
            all &= staged.installed_sent;
        }
        all
    }

    /// Every leg confirmed Installed both ways.
    pub(crate) fn confirmed(&self) -> bool {
        self.legs.iter().all(|staged| staged.leg.confirmed(ShadowPhase::Installed))
    }

    /// The leg to `member`, for a follower's `follow_staged`.
    pub(crate) fn leg(&self, member: &Id) -> Option<&dyn Leg> {
        self.legs.iter().find(|staged| staged.member == *member).map(|staged| staged.leg.as_ref())
    }

    /// The members this member's legs reach: whom its standby host hears.
    pub(crate) fn peers(&self) -> impl Iterator<Item = &Id> {
        self.legs.iter().map(|staged| &staged.member)
    }

    /// The legs, for the successor's `authorize_staged`.
    pub(crate) fn legs(&self) -> Vec<&dyn Leg> {
        self.legs.iter().map(|staged| staged.leg.as_ref()).collect()
    }

    /// The old creator is fenced even if the last leg confirmation is still in flight.
    pub(crate) fn retire(&mut self, state: &MigrationState, plan: &PlannedHandover<'_>, retirement: &[u8; RETIREMENT_BYTES]) -> bool {
        self.retired = self.reported && self.keep.retired(state, plan, retirement);
        self.retired
    }

    /// Only after authorize_staged / follow_staged have checked the old term. From
    /// here on a failure ends the visit, never rolls back into a retired room.
    pub(crate) fn commit(&mut self, links: &mut [Link]) -> bool {
        if !self.retired || self.committed || !self.confirmed() { return false; }
        let mut all = true;
        for pair in &self.pairs {
            all &= session(links, &pair.member).is_some_and(|live| self.keep.install(live));
        }
        self.committed = all;
        all
    }

    /// The attempt was cancelled before retirement: every pair that began stays in its old
    /// term, and the legs go with the stage.
    pub(crate) fn cancel(&mut self, links: &mut [Link]) {
        for pair in self.pairs.iter_mut().filter(|pair| pair.began) {
            if let Some(live) = session(links, &pair.member) { self.keep.cancel(live); }
            (pair.began, pair.pending) = (false, None);
        }
    }

    /// A member left during the attempt: its pairs are revoked in the retained set.
    pub(crate) fn removed(&mut self, member: Id) {
        self.pairs.retain(|pair| pair.member != member);
        self.keep.remove(member);
    }
}
