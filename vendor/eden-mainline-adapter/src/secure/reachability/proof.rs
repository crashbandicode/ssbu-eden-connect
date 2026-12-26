//! One on-demand check of an already-proved direct tuple.
//! Only the authenticated planned collection can open this proof.

use std::net::SocketAddrV4;
use std::sync::{Arc, Weak};

use super::{Collection, DIRECT_EVIDENCE_MS};
use crate::secure::pairs::{Flight, PairIdentity, ProbeKey, PROBE_LEN};
use crate::secure::recovery::RecoverySend;
use crate::secure::Entropy;

type Nonce = [u8; 16];

/// Keep alive until the collection has ended so peers can get their echoes. Dropping it
/// immediately disarms all checks that were opened for this collection.
pub struct HandoverAsk {
    pub(super) scope: Collection,
    pub(super) local: [u8; 16],
    incumbent: [u8; 16],
    members: Box<[[u8; 16]]>,
    pub(super) opened_ms: u64,
    pub(super) until_ms: u64,
    roster_lifetime: Weak<()>,
    alive: Arc<()>,
}

impl HandoverAsk {
    pub(crate) fn new(
        scope: Collection, local: [u8; 16], roster: &super::Roster, now_ms: u64,
        roster_lifetime: Weak<()>,
    ) -> Option<Self> {
        Some(Self {
            scope, local, incumbent: roster.coordinator(), members: roster.members().into(), opened_ms: now_ms,
            until_ms: now_ms.checked_add(DIRECT_EVIDENCE_MS)?,
            roster_lifetime, alive: Arc::new(()),
        })
    }

    pub fn collection(&self) -> Collection { self.scope }

    pub(in crate::secure) fn authorizes(
        &self, identity: PairIdentity, side: u8, now_ms: u64,
    ) -> bool {
        self.roster_lifetime.strong_count() != 0 && (self.opened_ms..self.until_ms).contains(&now_ms)
            && self.scope.room == identity.room && self.scope.term == identity.coordinator_generation
            && self.scope.roster_generation >= identity.roster_generation
            && identity.members[usize::from(side)] == self.local
            && identity.members.iter().all(|member| {
                *member != self.incumbent && self.members.binary_search(member).is_ok()
            })
    }
}

enum Opening {
    None,
    Queued(Nonce),
    Sent(Nonce),
    Proved(u64),
}

enum Answer {
    None,
    Queued(Nonce),
    Sent,
}

pub(in crate::secure) struct Check {
    scope: Collection,
    opened_ms: u64,
    until_ms: u64,
    ask: Weak<()>,
    roster_lifetime: Weak<()>,
    endpoint: SocketAddrV4,
    key: ProbeKey,
    opening: Opening,
    answer: Answer,
}

impl Check {
    pub(in crate::secure) fn new(
        ask: &HandoverAsk, identity: PairIdentity, side: u8, secret: &[u8; 32],
        endpoint: SocketAddrV4, stale: bool, entropy: &mut impl Entropy,
    ) -> Option<Self> {
        let opening = if stale {
            let mut nonce = [0; 16];
            entropy.fill(&mut nonce).ok()?;
            if nonce == [0; 16] {
                return None;
            }
            Opening::Queued(nonce)
        } else {
            Opening::None
        };
        Some(Self {
            scope: ask.scope, opened_ms: ask.opened_ms, until_ms: ask.until_ms,
            ask: Arc::downgrade(&ask.alive), roster_lifetime: ask.roster_lifetime.clone(),
            endpoint, key: ProbeKey::reachability(identity, side, secret, ask.scope),
            opening, answer: Answer::None,
        })
    }

    pub(in crate::secure) fn collection(&self) -> Collection { self.scope }

    pub(in crate::secure) fn revoke(&mut self) {
        self.until_ms = self.opened_ms;
    }

    pub(in crate::secure) fn accepts(
        &self, term: u64, roster: u64, endpoint: SocketAddrV4, now_ms: u64,
    ) -> bool {
        self.ask.strong_count() != 0 && self.roster_lifetime.strong_count() != 0
            && (self.opened_ms..self.until_ms).contains(&now_ms)
            && self.scope.term == term && self.scope.roster_generation >= roster && self.endpoint == endpoint
    }

    pub(in crate::secure) fn receive(&mut self, wire: &[u8], now_ms: u64) -> bool {
        let Some(proof) = self.key.verify(wire) else { return false };
        match (&self.opening, &self.answer, proof.flight) {
            (_, Answer::None, Flight::Probe) => {
                self.answer = Answer::Queued(proof.challenge);
                true
            }
            (Opening::Sent(nonce), _, Flight::Answer) if proof.echo == *nonce && proof.challenge == *nonce => {
                self.opening = Opening::Proved(now_ms);
                true
            }
            _ => false,
        }
    }

    pub(in crate::secure) fn awaiting_observation(&self) -> bool {
        matches!(self.opening, Opening::Queued(_) | Opening::Sent(_))
    }

    pub(in crate::secure) fn pending(&self) -> bool {
        matches!(self.opening, Opening::Queued(_)) || matches!(self.answer, Answer::Queued(_))
    }

    pub(in crate::secure) fn send(&mut self) -> Option<RecoverySend> {
        // Echo a peer that is already waiting before opening our own check.
        let packet: [u8; PROBE_LEN] = if let Answer::Queued(nonce) = self.answer {
            self.answer = Answer::Sent;
            self.key.encode(Flight::Answer, nonce, nonce)?
        } else if let Opening::Queued(nonce) = self.opening {
            self.opening = Opening::Sent(nonce);
            self.key.encode(Flight::Probe, nonce, [0; 16])?
        } else {
            return None;
        };
        Some(RecoverySend { peer: self.endpoint, packet })
    }

    pub(in crate::secure) fn observed_ms(&self) -> Option<u64> {
        match self.opening {
            Opening::Proved(at) => Some(at),
            _ => None,
        }
    }
}
