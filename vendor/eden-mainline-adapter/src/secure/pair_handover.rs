//! Planned transition of surviving pair links to room-scoped ownership.
use std::sync::{Arc, Weak, atomic::{AtomicBool, Ordering}};

use sha2::{Digest, Sha256};

use super::authority::MemberId;
use super::migration::MigrationState;
use super::pair_session::PairSession;
use super::pairs::PairIdentity;
use super::planned_handover::{PlannedHandover, Preparation, Retirement};
use super::roster_limits::{MAX_ROOM_MEMBERS, MAX_ROOM_PEERS};

const MAX_PAIRS: usize = MAX_ROOM_MEMBERS * MAX_ROOM_PEERS / 2;
pub(crate) const MAX_SHADOW_PAIRS: usize = MAX_ROOM_PEERS;

/// Identifies the same signed transfer on the retiring and successor controls.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Transfer {
    pub room: [u8; 16],
    pub term: u64,
    pub roster: u64,
    pub digest: [u8; 32],
}

struct Link {
    identity: PairIdentity,
    _live: Arc<()>,
}

/// Owned by the room dispatcher that receives the certified roster. Dropping
/// the owner or removing either member revokes the adopted links.
pub struct RetainedPairs {
    transfer: Transfer,
    survivors: [Option<MemberId>; MAX_ROOM_MEMBERS],
    links: Vec<Link>,
    boundary_life: Weak<()>,
    chair_stays: bool,
    candidate_slot: u8,
    retired: bool,
    retirement: Option<Arc<AtomicBool>>,
}

impl RetainedPairs {
    pub fn prepare(
        snapshot: &MigrationState, plan: &PlannedHandover<'_>, preparation: &Preparation,
    ) -> Option<Self> {
        if !snapshot.verifies_preparation(plan, preparation) {
            return None;
        }
        let (room, old_term, _) = snapshot.scope();
        let mut survivors = [None; MAX_ROOM_MEMBERS];
        for (slot, voter) in survivors.iter_mut().zip(plan.survivors.voters()) {
            *slot = Some(voter.member);
        }
        Some(Self {
            transfer: Transfer {
                room,
                term: old_term.checked_add(1)?,
                roster: plan.survivors.scope().1,
                digest: preparation.as_bytes()[32..64].try_into().ok()?,
            },
            survivors,
            links: Vec::new(),
            boundary_life: snapshot.lifetime()?,
            chair_stays: survivors.contains(&Some(snapshot.planned_chair?)),
            candidate_slot: survivors.iter().position(|id| *id == Some(plan.candidate))? as u8,
            retired: false,
            retirement: Some(Arc::new(AtomicBool::new(false))),
        })
    }

    /// Derive a transfer boundary from the caller's complete drained set.
    /// For a successor-follower shadow, each end supplies its local handle
    /// for their shared pair. For an Installed report on the old control,
    /// supply all the reporting member's retained pairs, including its pairs
    /// with other followers. A follower-follower pair does not enter either
    /// successor-follower shadow. Compute before installing the new term.
    /// A genuinely empty set uses the signed Prepare transfer digest.
    /// Check the required inventory before calling: only the caller knows
    /// whether this is a shared leg or a report, and whether the staying
    /// chair already holds a pair. Discard on snapshot or membership change.
    #[inline(never)]
    pub fn shadow_boundary(&self, pairs: &[&PairSession]) -> Option<[u8; 32]> {
        if pairs.len() > MAX_SHADOW_PAIRS || self.boundary_life.strong_count() == 0
            || !self.links.is_empty()
        {
            return None;
        }
        let Some(first) = pairs.first() else {
            // Departure with followers always has a successor-pair leg.
            // In stay mode the former chair may have only its admitted
            // control. The caller must check the actual leg inventory.
            return (self.chair_stays || self.survivors[1].is_none()).then_some(self.transfer.digest);
        };
        let mut ordered = [*first; MAX_SHADOW_PAIRS];
        let ordered = &mut ordered[..pairs.len()];
        ordered.copy_from_slice(pairs);
        ordered.sort_unstable_by_key(|session| session.identity().pair);

        let mut hash = Sha256::new();
        hash.update(b"multi/v6/shadow/drained-boundary");
        hash.update(self.transfer.digest);
        hash.update([ordered.len() as u8]);
        let mut previous = None;
        let mut local = None;
        let mut peers = 0u8;
        for session in ordered {
            let (identity, prefixes, side) = session.drained_prefixes(self)?;
            let member = identity.members[usize::from(side)];
            let other = identity.members[usize::from(side ^ 1)];
            let bit = 1u8 << self.survivors.iter().position(|id| *id == Some(other))?;
            if local.is_some_and(|id| id != member) || peers & bit != 0 {
                return None;
            }
            local = Some(member);
            peers |= bit;
            if previous == Some(identity.pair) {
                return None;
            }
            previous = Some(identity.pair);
            hash.update(identity.pair);
            hash.update(identity.coordinator_generation.to_be_bytes());
            hash.update(identity.roster_generation.to_be_bytes());
            hash.update(identity.members[0]);
            hash.update(identity.members[1]);
            for prefix in prefixes {
                hash.update(prefix.to_be_bytes());
            }
        }
        if !self.chair_stays && local != self.survivors[usize::from(self.candidate_slot)]
            && peers & (1u8 << self.candidate_slot) == 0
        {
            return None;
        }
        Some(hash.finalize().into())
    }

    pub fn accept_retirement(
        &mut self, snapshot: &MigrationState, plan: &PlannedHandover<'_>, retirement: &Retirement,
    ) -> bool {
        if self.retired || self.transfer.room != snapshot.scope().0
            || snapshot.scope().1.checked_add(1) != Some(self.transfer.term)
            || retirement.as_bytes()[32..64] != self.transfer.digest
            || !snapshot.verifies_planned(plan, retirement)
        {
            return false;
        }
        self.record_retirement();
        true
    }

    pub(super) fn accept_local_retirement(&mut self, retirement: &Retirement) -> bool {
        if self.retired || retirement.as_bytes()[32..64] != self.transfer.digest {
            return false;
        }
        self.record_retirement();
        true
    }

    fn record_retirement(&mut self) {
        self.retired = true;
        if let Some(witness) = &self.retirement {
            witness.store(true, Ordering::Relaxed);
        }
    }

    pub(super) fn retirement_witness(&self) -> Weak<AtomicBool> {
        self.retirement.as_ref().map_or_else(Weak::new, Arc::downgrade)
    }

    pub fn remove(&mut self, member: MemberId) {
        if let Some(slot) = self.survivors.iter_mut().find(|slot| **slot == Some(member)) {
            *slot = None;
            self.boundary_life = Weak::new();
            self.retirement = None;
            self.links.retain(|link| !link.identity.members.contains(&member));
        }
    }

    pub(super) fn transfer(&self, identity: PairIdentity, current_term: u64) -> Option<Transfer> {
        (identity.room == self.transfer.room
            && current_term.checked_add(1) == Some(self.transfer.term)
            && identity.members.iter().all(|member| self.survivors.contains(&Some(*member))))
            .then_some(self.transfer)
    }

    pub(super) fn retired(&self) -> bool { self.retired }

    pub(super) fn adopt(
        &mut self, identity: PairIdentity, current_term: u64, expected: Transfer,
    ) -> Option<Weak<()>> {
        if !self.retired || self.transfer(identity, current_term)? != expected || self.links.len() >= MAX_PAIRS
            || self.links.iter().any(|link| link.identity.members == identity.members)
        {
            return None;
        }
        self.links.try_reserve_exact(1).ok()?;
        let live = Arc::new(());
        let pair = Arc::downgrade(&live);
        self.links.push(Link { identity, _live: live });
        Some(pair)
    }
}

impl Drop for RetainedPairs {
    fn drop(&mut self) {
        // Revoke all installed pairs before releasing the rest of the room.
        self.links.clear();
    }
}

pub(super) struct Drain {
    pub transfer: Transfer,
    local: u64,
    remote: Option<u64>,
    offer_sent: bool,
    ack_sent: bool,
    ack_received: bool,
}

impl Drain {
    pub fn new(transfer: Transfer, last_sent: u64) -> Self {
        Self { transfer, local: last_sent, remote: None, offer_sent: false, ack_sent: false, ack_received: false }
    }

    pub fn offer(&self) -> Option<u64> {
        (!self.offer_sent).then_some(self.local)
    }

    pub fn offer_sent(&mut self) {
        self.offer_sent = true;
    }

    pub fn see_offer(&mut self, final_sequence: u64, delivered: u64) -> bool {
        if self.remote.is_some() || final_sequence < delivered {
            return false;
        }
        self.remote = Some(final_sequence);
        true
    }

    pub fn ack(&self, delivered: u64) -> Option<u64> {
        self.remote.filter(|&last| !self.ack_sent && delivered == last)
    }

    pub fn ack_sent(&mut self) {
        self.ack_sent = true;
    }

    pub fn see_ack(&mut self, final_sequence: u64) -> bool {
        if !self.offer_sent || self.ack_received || final_sequence != self.local {
            return false;
        }
        self.ack_received = true;
        true
    }

    pub fn local_boundary(&self) -> u64 { self.local }

    pub fn complete(&self) -> bool {
        self.offer_sent && self.ack_sent && self.ack_received
    }

    pub fn prefixes(&self, side: u8) -> Option<[u64; 2]> {
        if !self.complete() {
            return None;
        }
        let mut ordered = [self.local, self.remote?];
        if side == 1 {
            ordered.swap(0, 1);
        }
        Some(ordered)
    }

    pub fn allows_old(&self, sequence: u64) -> bool {
        self.remote.is_none_or(|last| sequence <= last)
    }

    pub fn allows_new(&self, sequence: u64) -> bool {
        self.ack_sent && self.remote.is_some_and(|last| sequence > last)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hub_ack_is_insufficient_and_future_delivery_needs_a_contiguous_boundary() {
        let mut drain = Drain::new(Transfer { room: [1; 16], term: 9, roster: 10, digest: [2; 32] }, 31);
        assert!(!drain.see_ack(31));
        assert_eq!(drain.offer(), Some(31));
        drain.offer_sent();
        assert!(drain.see_offer(42, 40));
        assert!(!drain.see_offer(43, 40));
        assert!(drain.allows_old(42));
        assert!(!drain.allows_old(43));
        assert!(drain.ack(40).is_none());
        assert!(!drain.allows_new(43));
        assert!(!drain.complete());
        assert!(!drain.see_ack(32));
        assert!(drain.see_ack(31));
        assert!(!drain.see_ack(31));
        assert_eq!(drain.ack(42), Some(42));
        drain.ack_sent();
        assert!(drain.allows_new(43));
        assert!(!drain.allows_new(42));
        assert!(drain.complete());
    }
}
