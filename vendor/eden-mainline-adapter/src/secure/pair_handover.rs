//! Planned transition of surviving pair links to room-scoped ownership.
use std::sync::{Arc, Weak};

use super::authority::MemberId;
use super::migration::MigrationState;
use super::pairs::PairIdentity;
use super::planned_handover::{PlannedHandover, Preparation, Retirement};

const MAX_PAIRS: usize = 28;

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
    survivors: [Option<MemberId>; 8],
    links: Vec<Link>,
    retired: bool,
}

impl RetainedPairs {
    pub fn prepare(
        snapshot: &MigrationState, plan: &PlannedHandover<'_>, preparation: &Preparation,
    ) -> Option<Self> {
        if !snapshot.verifies_preparation(plan, preparation) {
            return None;
        }
        let (room, old_term, _) = snapshot.scope();
        let mut survivors = [None; 8];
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
            retired: false,
        })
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
        self.retired = true;
        true
    }

    pub(super) fn accept_local_retirement(&mut self, retirement: &Retirement) -> bool {
        if self.retired || retirement.as_bytes()[32..64] != self.transfer.digest {
            return false;
        }
        self.retired = true;
        true
    }

    pub fn remove(&mut self, member: MemberId) {
        if let Some(slot) = self.survivors.iter_mut().find(|slot| **slot == Some(member)) {
            *slot = None;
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
