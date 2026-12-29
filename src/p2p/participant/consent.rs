//! Participant relay, plan step S3: the consent exchange on the admitted member controls,
//! with the shared core's seal and open only (Ruling 797). No framing of our own.
//!
//! A member whose consent row is On tells the room's coordinator so with a relay intent
//! (EDMI 12, 49 bytes) once per roster generation, and withdraws it (the same kind, permit
//! 0) when the row goes Off. With the row Off and nothing said in this generation it sends
//! nothing. The coordinator records intents into the core's `AllocationPool` (one per roster
//! generation; the coordinator itself never relays) and tells every member the room's
//! consent snapshot (EDMI 13, 57 bytes) when it changed. Grant material (EDMI 14) is opened
//! by the endpoint path and the forwarder (steps S4, S5); allocation is step S6.
//!
//! Rules kept here: an intent counts as said only when the control sink took it, never
//! when sealed or queued; nothing is held back for a retry (a sealed frame the sink did not
//! take is dropped, which only leaves a gap in the control's sequence), so each pass decides
//! again from the current row, roster generation and fence; and an intent is sealed only
//! when nothing earlier is waiting in the member's outbox, so the coordinator's control
//! never sees it ahead of an older frame.
use eden_mainline_adapter::secure::{
    member_control::{MemberControl, Roster, CONTROL_OVERHEAD, RELAY_CONSENT_BYTES, RELAY_INTENT_BYTES},
    relay::{AllocationPool, Consent},
    wire_view::MemberKind,
};

use crate::p2p::pairs::Path;
use super::member_header;

/// The member-control header of a relay intent and of a consent snapshot: magic, version,
/// kind. The core opens the frame; this only routes it to the right opener.
const INTENT: &[u8; 6] = &member_header(MemberKind::RelayIntent);
const SNAPSHOT: &[u8; 6] = &member_header(MemberKind::RelayConsent);

/// A member's side of the exchange. On the heap inside its `Participant`.
#[derive(Default)]
pub(crate) struct Member {
    /// The last intent the control sink took: its roster generation and its permit.
    said: Option<(u64, bool)>,
    /// The coordinator's snapshot for this member's current roster, once one came.
    consent: Option<Consent>,
    /// Identifies just the most recently sealed reachability response in the
    /// ordered outbox. The prefix includes this control's unique send sequence.
    reach: Option<[u8; CONTROL_OVERHEAD]>,
    /// A nonempty room route report was last sealed for this roster.
    pub(super) reported_legs: bool,
    /// Intents the sink took (for the trace and the tests).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) sent: u32,
}

/// Why this member may not speak about consent now.
#[derive(Clone, Copy)]
pub(crate) struct Fence {
    /// It leaves, it follows or returns to a new host, or its creator hands the room over.
    pub(crate) held: bool,
    /// Something older it sealed for the host is still waiting.
    pub(crate) queued: bool,
}

impl Member {
    pub(crate) fn discard_reach(&mut self, outbox: &mut std::collections::VecDeque<Box<[u8]>>) {
        if let Some(prefix) = self.reach.take() {
            outbox.retain(|frame| !frame.starts_with(&prefix));
        }
    }

    /// Only the newest collection can still accept a report. A blocked sink
    /// must not grow the queue by one answer for each superseded collection.
    pub(crate) fn queue_reach(&mut self, outbox: &mut std::collections::VecDeque<Box<[u8]>>, frame: &[u8]) {
        self.discard_reach(outbox);
        self.reach = frame.get(..CONTROL_OVERHEAD).and_then(|prefix| prefix.try_into().ok());
        outbox.push_back(frame.into());
    }

    /// What this member should say now for `generation` with the row `on`: None, or the
    /// permit. A permit On is said once per generation; a withdrawal only when this
    /// generation's coordinator took an On from it. With the row Off and no On said,
    /// nothing (the coordinator's pool starts every generation with nobody consenting).
    pub(crate) fn due(&self, generation: u64, on: bool) -> Option<bool> {
        match self.said {
            Some((said, permit)) if said == generation => (permit != on).then_some(on),
            _ => on.then_some(true),
        }
    }

    /// One pass: seal and offer the intent due, if any. Whether the sink took one.
    #[inline(never)]
    pub(crate) fn turn(&mut self, control: &mut MemberControl, generation: Option<u64>, on: bool, fence: Fence, scratch: &mut [u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        let Some(generation) = generation.filter(|_| !fence.held && !fence.queued) else { return false };
        let Some(permit) = self.due(generation, on) else { return false };
        let Some(n) = control.seal_relay_intent(permit, scratch).filter(|n| *n == RELAY_INTENT_BYTES) else { return false };
        // Taken or not, this frame is spent: the next pass decides again and seals anew.
        if !send(Path::Host, &scratch[..n]) { return false; }
        self.said = Some((generation, permit));
        self.sent = self.sent.wrapping_add(1);
        true
    }

    /// A host control frame no other kind opened: the room's consent snapshot (EDMI 13).
    /// Whether it was one, valid or not.
    pub(crate) fn heard(&mut self, control: &mut MemberControl, frame: &[u8]) -> bool {
        if !frame.starts_with(SNAPSHOT) { return false; }
        if frame.len() == RELAY_CONSENT_BYTES {
            if let Some(consent) = control.open_relay_consent(frame) { self.consent = Some(consent); }
        }
        true
    }

    /// The room's roster changed: a snapshot belongs to one roster only. The intent said
    /// is kept by generation, so an On row is said again once under the new one.
    pub(crate) fn roster(&mut self) { (self.consent, self.reported_legs) = (None, false); }

    /// The control this was said on is gone (left, or replaced by a new host's): nothing
    /// said on it counts any more.
    pub(crate) fn clear(&mut self) { (self.said, self.consent, self.reach, self.reported_legs) = (None, None, None, false); }

    /// The coordinator's last snapshot for the current roster (step S5 reads it).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn consent(&self) -> Option<Consent> { self.consent }
}

/// The coordinator's side: the core's pool for the current roster generation. On the heap.
pub(crate) struct Coordinator {
    pub(super) pool: AllocationPool,
    /// The roster the pool is for (the core keeps its own copy private).
    pub(super) roster: Roster,
    /// Route reports, selection and the grants made (step S6, `allocate.rs`).
    pub(super) routes: super::allocate::Routes,
    /// Intent frames that did not count: another roster generation, a member the pool's
    /// roster does not hold, a malformed or replayed frame, or the coordinator itself.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) ignored: u32,
    /// An intent changed the pool's consent in this generation.
    changed: bool,
}

impl Coordinator {
    /// The pool for `roster`; None when the core takes no pool for it (capacity, room).
    pub(crate) fn new(roster: Roster, room: [u8; 16], term: u64, capacity: u8) -> Option<Box<Self>> {
        let mut pool = AllocationPool::new(roster, room, term, capacity)?;
        crate::p2p::peaks::pool(&mut pool);
        Some(Box::new(Self { pool, roster, routes: super::allocate::Routes::new(room, term), ignored: 0, changed: false }))
    }

    /// A frame a member sent on its own sealed control: a relay intent (EDMI 12), or not.
    /// Whether it was one, counted or not.
    pub(crate) fn heard(&mut self, control: &mut MemberControl, frame: &[u8]) -> bool {
        if !frame.starts_with(INTENT) { return false; }
        let counted = (frame.len() == RELAY_INTENT_BYTES)
            .then(|| control.open_relay_intent(frame)).flatten()
            .and_then(|intent| self.pool.record_intent(intent));
        match counted {
            None => self.ignored = self.ignored.saturating_add(1),
            Some(changed) => {
                // Selection evidence is scoped to the consent it was taken under (S6b).
                if changed { self.consent_changed(); }
                self.changed |= changed;
            }
        }
        true
    }

    /// The snapshot to tell the members: only once some member's intent changed it in this
    /// generation. The pool's first one (nobody consenting) tells a member nothing new: a
    /// member drops its snapshot with every roster.
    pub(crate) fn snapshot(&self, room_routing: bool) -> Option<Consent> {
        (self.changed || room_routing).then(|| self.pool.consent())
    }

    /// The pool (step S6 allocates from it).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn pool(&self) -> &AllocationPool { &self.pool }
}
