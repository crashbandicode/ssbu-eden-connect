//! Pace direct-path recovery using only spare physical send opportunities.

use std::net::SocketAddrV4;

use sha2::{Digest, Sha256};

use super::pairs::{Flight, PairIdentity, ProbeKey, RouteProof, PROBE_LEN, RECOVERY_MAGIC};
use super::Entropy;

const STEP_MS: [u64; 4] = [1_000, 2_000, 4_000, 8_000];
const WORKER_SPACING_MS: u64 = 200;
const STEADY_WINDOW_MS: u64 = 60_000;
const STEADY_SENDS: usize = 6;
const ROUND_SENDS: u8 = 3;
const STABLE_MS: u64 = 30_000;
const EVIDENCE_GAP_MS: u64 = 5_000;
pub(super) const PROOF_WINDOW_MS: u64 = 10_000;

/// Classify a recovery datagram for bounded dispatch by the room socket owner.
/// Authentication and replay checks happen on the matching pair.
pub fn is_direct_recovery(frame: &[u8]) -> bool {
    frame.len() == PROBE_LEN && frame.starts_with(RECOVERY_MAGIC)
}


/// One instance per physical room dispatcher, retained across role changes.
/// Existing gameplay/admission sends get the slot first. A denied send is retried
/// once a later opportunity exists, with no accumulated or catch-up quota.
#[derive(Default)]
pub struct RecoverySends {
    next: u64,
}

impl RecoverySends {
    pub fn new() -> Self {
        Self::default()
    }

    pub(super) fn available(&self, now_ms: u64) -> bool {
        now_ms >= self.next && now_ms.checked_add(WORKER_SPACING_MS).is_some()
    }

    pub(super) fn charge(&mut self, now_ms: u64) {
        debug_assert!(self.available(now_ms));
        self.next = now_ms + WORKER_SPACING_MS;
    }
}

/// A pair keeps these debits over a route change or a recovered fast phase.
/// The six-send window stays in force even when a deferred round crosses into
/// another minute. Fast and steady work share the room dispatch opportunity.
pub(super) struct Timing {
    next_round_ms: u64,
    opened: u64,
    fast_remaining: u8,
    remaining: u8,
    steady: bool,
    sent_in_steady: [Option<u64>; STEADY_SENDS],
}

impl Timing {
    pub(super) fn new(now_ms: u64) -> Self {
        Self {
            next_round_ms: now_ms.saturating_add(STEP_MS[0]),
            opened: 0,
            fast_remaining: STEP_MS.len() as u8,
            remaining: 0,
            steady: false,
            sent_in_steady: [None; STEADY_SENDS],
        }
    }

    pub(super) fn due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_round_ms && self.opened < u64::MAX
    }

    fn can_stage(&self, now_ms: u64) -> bool {
        self.opened < u64::MAX
            && self.next_round_ms < now_ms.saturating_add(PROOF_WINDOW_MS)
    }

    pub(super) fn open(&mut self, scope: Scope, now_ms: u64) -> bool {
        if !self.due(now_ms) {
            return false;
        }
        self.opened += 1;
        self.steady = self.fast_remaining == 0;
        self.fast_remaining = self.fast_remaining.saturating_sub(1);
        self.remaining = ROUND_SENDS;
        let wait = if self.fast_remaining == 0 {
            self.jitter(scope)
        } else {
            STEP_MS[STEP_MS.len() - usize::from(self.fast_remaining)]
        };
        self.next_round_ms = now_ms.saturating_add(wait);
        true
    }

    /// A failed or expired round makes the next opportunity relative to
    /// termination, so overlapping timeouts cannot stack recovery work.
    pub(super) fn ended(&mut self, scope: Scope, now_ms: u64) {
        let wait = if self.fast_remaining == 0 {
            self.jitter(scope)
        } else {
            STEP_MS[STEP_MS.len() - usize::from(self.fast_remaining)]
        };
        self.remaining = 0;
        self.next_round_ms = now_ms.saturating_add(wait);
    }

    pub(super) fn charge(&mut self, room: &mut RecoverySends, now_ms: u64) -> bool {
        if self.remaining == 0 || !room.available(now_ms) {
            return false;
        }
        if self.steady {
            let Some(slot) = self.sent_in_steady.iter_mut().find(|slot| {
                slot.is_none_or(|sent| now_ms.checked_sub(sent).is_some_and(|age| age >= STEADY_WINDOW_MS))
            }) else { return false; };
            *slot = Some(now_ms);
        }
        room.charge(now_ms);
        self.remaining -= 1;
        true
    }

    pub(super) fn reset_fast(&mut self, now_ms: u64) {
        self.fast_remaining = STEP_MS.len() as u8;
        self.remaining = 0;
        self.next_round_ms = now_ms.saturating_add(STEP_MS[0]);
    }

    fn jitter(&self, scope: Scope) -> u64 {
        let identity = scope.identity;
        let mut hash = Sha256::new();
        hash.update(b"multi/v6/pair/recovery-schedule");
        hash.update(identity.room);
        hash.update(identity.pair);
        hash.update(scope.term.to_be_bytes());
        hash.update(self.opened.to_be_bytes());
        hash.update([scope.side]);
        let mixed = u64::from_be_bytes(hash.finalize()[..8].try_into().expect("fixed digest"));
        30_000 + mixed % 30_001
    }
}

#[derive(Clone, Copy)]
pub struct RecoverySend {
    pub peer: SocketAddrV4,
    pub packet: [u8; PROBE_LEN],
}

#[derive(Clone, Copy)]
pub(super) struct Scope {
    pub identity: PairIdentity,
    pub side: u8,
    pub term: u64,
    pub roster: u64,
}

struct Attempt {
    round: u64,
    until: u64,
    proof: RouteProof,
    pending: Option<RecoverySend>,
    complete: bool,
    admitted: bool,
}

pub(super) struct DirectRecovery {
    timing: Timing,
    next_local: u64,
    last_remote: u64,
    attempt: Option<Box<Attempt>>,
    scope: Option<(u64, u64)>,
    direct_evidence: Option<(u64, u64)>,
    stable: bool,
    restart: bool,
}

impl DirectRecovery {
    pub fn new(now: u64) -> Self {
        Self {
            timing: Timing::new(now), next_local: 1, last_remote: 0, attempt: None,
            scope: None, direct_evidence: None, stable: false, restart: false,
        }
    }

    fn attempt(
        round: u64, key: ProbeKey, now: u64, entropy: &mut impl Entropy,
    ) -> Option<Box<Attempt>> {
        let until = now.checked_add(PROOF_WINDOW_MS)?;
        let mut challenge = [0; 16];
        entropy.fill(&mut challenge).ok()?;
        let proof = RouteProof::new(key, challenge, until)?;
        Some(Box::new(Attempt { round, until, proof, pending: None, complete: false, admitted: false }))
    }

    pub(super) fn expire(&mut self, scope: Scope, now: u64) -> bool {
        let context = (scope.term, scope.roster);
        let changed = self.scope.replace(context).is_some_and(|previous| previous != context);
        if std::mem::take(&mut self.restart) {
            if self.stable {
                self.timing.reset_fast(now);
            } else {
                self.timing.ended(scope, now);
            }
            self.stable = false;
        }
        if self.attempt.as_ref().is_some_and(|attempt| changed || now >= attempt.until) {
            if self.attempt.take().is_some_and(|attempt| attempt.admitted) {
                self.timing.ended(scope, now);
            }
            return true;
        }
        false
    }

    pub(super) fn proof(&self) -> Option<&RouteProof> {
        self.attempt.as_ref().filter(|attempt| attempt.complete).map(|attempt| &attempt.proof)
    }

    /// Clear completed proof state without discarding the existing schedule or
    /// the remote attempt watermark. The pair owns the installed route.
    pub(super) fn finish(&mut self) {
        self.attempt = None;
    }

    pub(super) fn next(
        &mut self, scope: Scope, secret: &[u8; 32], candidate: SocketAddrV4,
        room: &mut RecoverySends, now: u64, entropy: &mut impl Entropy,
    ) -> Option<RecoverySend> {
        self.expire(scope, now);
        if !room.available(now) {
            return None;
        }
        if self.attempt.is_none() {
            if candidate.port() == 0 || !self.timing.due(now) {
                return None;
            }
            let round = self.next_local.checked_mul(2)?.checked_add(u64::from(scope.side))?;
            let mut attempt = Self::attempt(
                round, ProbeKey::recovery(scope.identity, scope.side, secret, scope.term, scope.roster, round),
                now, entropy,
            )?;
            let packet = attempt.proof.probe(now)?;
            attempt.pending = Some(RecoverySend { peer: candidate, packet });
            self.next_local += 1;
            self.attempt = Some(attempt);
        }
        let attempt = self.attempt.as_mut()?;
        attempt.pending.as_ref()?;
        if !attempt.admitted {
            if !self.timing.open(scope, now) {
                return None;
            }
            attempt.admitted = true;
        }
        if !self.timing.charge(room, now) {
            return None;
        }
        let send = attempt.pending.take();
        if attempt.proof.route().is_some() {
            attempt.complete = true;
        }
        send
    }

    /// Authentication precedes allocating a candidate or adopting a new round.
    /// A competing valid opening may select the canonical member's round but
    /// can't replenish the current round's already-consumed send allowance.
    pub(super) fn receive(
        &mut self, scope: Scope, secret: &[u8; 32], from: SocketAddrV4,
        packet: &[u8], now: u64, entropy: &mut impl Entropy,
    ) -> Option<()> {
        self.expire(scope, now);
        if !is_direct_recovery(packet) || from.port() == 0 {
            return None;
        }
        let round = u64::from_be_bytes(packet[48..56].try_into().ok()?);
        if round < 2 {
            return None;
        }
        if !self.attempt.as_ref().is_some_and(|attempt| attempt.round == round) {
            let remote = 1 - scope.side;
            if round % 2 != u64::from(remote) || round <= self.last_remote {
                return None;
            }
            match self.attempt.as_ref() {
                Some(attempt) if attempt.complete || remote > scope.side
                    || attempt.round % 2 != u64::from(scope.side) => return None,
                None if !self.timing.can_stage(now) => return None,
                _ => {}
            }
            let key = ProbeKey::recovery(scope.identity, scope.side, secret, scope.term, scope.roster, round);
            if key.verify(packet)?.flight != Flight::Probe {
                return None;
            }
            let mut attempt = Self::attempt(round, key, now, entropy)?;
            if let Some(previous) = self.attempt.as_ref() {
                attempt.until = attempt.until.min(previous.until);
                attempt.admitted = previous.admitted;
            }
            // Retain one authenticated early probe. Its reply waits for the
            // already scheduled round and uses that round's ordinary debits.
            self.last_remote = round;
            self.attempt = Some(attempt);
        }
        let attempt = self.attempt.as_mut()?;
        if attempt.pending.is_some() || attempt.complete {
            return None;
        }
        let action = attempt.proof.receive(from, packet, now)?;
        attempt.pending = action.reply.map(|packet| RecoverySend { peer: from, packet });
        attempt.complete = action.established.is_some() && attempt.pending.is_none();
        Some(())
    }

    pub(super) fn record_direct(&mut self, now: u64) {
        let start = self.direct_evidence
            .filter(|&(_, latest)| now.checked_sub(latest).is_some_and(|gap| gap <= EVIDENCE_GAP_MS))
            .map_or(now, |(start, _)| start);
        self.direct_evidence = Some((start, now));
        self.stable |= now.saturating_sub(start) >= STABLE_MS;
    }

    pub(super) fn fell_back(&mut self) {
        self.attempt = None;
        self.direct_evidence = None;
        self.restart = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn identity() -> PairIdentity {
        PairIdentity {
            room: [1; 16], pair: [2; 16], coordinator_generation: 3,
            roster_generation: 4, members: [[5; 16], [6; 16]],
        }
    }

    #[test]
    fn recovery_in_the_new_term_can_prove_the_existing_pair() {
        use super::super::pairs::PairTransport;
        use std::net::Ipv4Addr;

        let id = identity();
        let scope = Scope { identity: id, side: 0, term: 4, roster: 5 };
        let remote = Scope { side: 1, ..scope };
        let old = Scope { term: 3, roster: 4, ..scope };
        let left_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
        let right_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        let secret = [9; 32];
        let mut left_entropy = |bytes: &mut [u8]| { bytes.fill(10); Ok(()) };
        let mut right_entropy = |bytes: &mut [u8]| { bytes.fill(11); Ok(()) };
        let mut left_room = RecoverySends::new();
        let mut right_room = RecoverySends::new();
        let mut left = DirectRecovery::new(0);
        let mut right = DirectRecovery::new(0);

        let stale = DirectRecovery::new(0)
            .next(old, &secret, right_addr, &mut RecoverySends::new(), 1_000, &mut left_entropy)
            .unwrap();
        assert!(right.receive(remote, &secret, left_addr, &stale.packet, 1_000, &mut right_entropy).is_none());

        let probe = left.next(scope, &secret, right_addr, &mut left_room, 1_000, &mut left_entropy).unwrap();
        assert!(right.receive(remote, &secret, left_addr, &probe.packet, 1_000, &mut right_entropy).is_some());
        let answer = right.next(remote, &secret, left_addr, &mut right_room, 1_000, &mut right_entropy).unwrap();
        assert!(left.receive(scope, &secret, right_addr, &answer.packet, 1_001, &mut left_entropy).is_some());
        let confirm = left.next(scope, &secret, right_addr, &mut left_room, 1_200, &mut left_entropy).unwrap();
        assert!(right.receive(remote, &secret, left_addr, &confirm.packet, 1_200, &mut right_entropy).is_some());
        assert!(right.proof().is_none());
        let confirmed = right.next(remote, &secret, left_addr, &mut right_room, 1_200, &mut right_entropy).unwrap();
        assert!(left.receive(scope, &secret, right_addr, &confirmed.packet, 1_201, &mut left_entropy).is_some());

        let mut left_route = PairTransport::new(id);
        let mut right_route = PairTransport::new(id);
        assert!(left_route.proved(left.proof().unwrap()));
        assert!(right_route.proved(right.proof().unwrap()));
        assert_eq!(left_route.endpoint(), Some(right_addr));
        assert_eq!(right_route.endpoint(), Some(left_addr));
    }

    #[test]
    fn early_authenticated_probe_waits_for_the_receivers_slot() {
        use std::net::Ipv4Addr;

        let scope = Scope { identity: identity(), side: 0, term: 4, roster: 5 };
        let remote = Scope { side: 1, ..scope };
        let left_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
        let right_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        let secret = [9; 32];
        let mut left_entropy = |bytes: &mut [u8]| { bytes.fill(10); Ok(()) };
        let mut right_entropy = |bytes: &mut [u8]| { bytes.fill(11); Ok(()) };
        let mut left_room = RecoverySends::new();
        let mut right_room = RecoverySends::new();
        let mut left = DirectRecovery::new(0);
        let mut right = DirectRecovery::new(400);

        let probe = left.next(scope, &secret, right_addr, &mut left_room, 1_000, &mut left_entropy).unwrap();
        let mut invalid = probe.packet;
        invalid[PROBE_LEN - 1] ^= 1;
        assert!(right.receive(remote, &secret, left_addr, &invalid, 1_001, &mut right_entropy).is_none());
        assert!(right.attempt.is_none());
        assert!(right.receive(remote, &secret, left_addr, &probe.packet, 1_001, &mut right_entropy).is_some());
        assert!(right.next(remote, &secret, left_addr, &mut right_room, 1_399, &mut right_entropy).is_none());
        let answer = right.next(remote, &secret, left_addr, &mut right_room, 1_400, &mut right_entropy).unwrap();
        assert!(left.receive(scope, &secret, right_addr, &answer.packet, 1_401, &mut left_entropy).is_some());
        let confirm = left.next(scope, &secret, right_addr, &mut left_room, 1_401, &mut left_entropy).unwrap();
        assert!(right.receive(remote, &secret, left_addr, &confirm.packet, 1_402, &mut right_entropy).is_some());
        let confirmed = right.next(remote, &secret, left_addr, &mut right_room, 1_600, &mut right_entropy).unwrap();
        assert!(left.receive(scope, &secret, right_addr, &confirmed.packet, 1_601, &mut left_entropy).is_some());
        assert!(left.proof().is_some() && right.proof().is_some());
    }

    #[test]
    fn new_rounds_back_off_and_never_borrow_the_worker_slot() {
        let mut room = RecoverySends::new();
        let mut left = Timing::new(0);
        let mut right = Timing::new(0);
        let scope = Scope { identity: identity(), side: 0, term: 4, roster: 5 };
        assert!(!left.open(scope, 999));
        for start in [1_000, 3_000, 7_000, 15_000] {
            assert!(left.open(scope, start));
            assert!(right.open(scope, start));
            for offset in [0, 200, 400] {
                assert!(left.charge(&mut room, start + offset));
                assert!(!right.charge(&mut room, start + offset));
            }
            assert!(!left.charge(&mut room, start + 600));
            assert!(right.charge(&mut room, start + 600));
        }
        assert!(!left.due(44_999));
        assert!(left.due(75_000));
        left.reset_fast(100_000);
        assert!(left.due(101_000));
    }

    #[test]
    fn only_sustained_evidence_rearms_fast_recovery_and_keeps_debits() {
        let scope = Scope { identity: identity(), side: 0, term: 4, roster: 5 };
        let mut state = DirectRecovery::new(0);
        state.timing.fast_remaining = 0;
        state.record_direct(100);
        state.record_direct(30_100);
        state.fell_back();
        state.expire(scope, 30_101);
        assert!(!state.timing.due(31_101));
        for i in 0..=6 {
            state.record_direct(70_000 + i * 5_000);
        }
        state.timing.sent_in_steady[0] = Some(69_999);
        state.fell_back();
        state.expire(scope, 100_001);
        assert!(!state.timing.due(101_000));
        assert!(state.timing.due(101_001));
        assert_eq!(state.timing.sent_in_steady[0], Some(69_999));
    }

    #[test]
    fn rolling_steady_limit_meters_deferred_replies_and_refills() {
        let mut room = RecoverySends::new();
        let mut timing = Timing::new(0);
        timing.fast_remaining = 0;
        let scope = Scope { identity: identity(), side: 0, term: 4, roster: 5 };
        for start in [1_000, 35_000] {
            // Put the round at a known due time to isolate the rolling debit
            // from the independently bounded jitter.
            timing.next_round_ms = start;
            assert!(timing.open(scope, start));
            for offset in [0, 200, 400] {
                assert!(timing.charge(&mut room, start + offset));
            }
        }
        timing.next_round_ms = 60_999;
        assert!(timing.open(scope, 60_999));
        assert!(!timing.charge(&mut room, 60_999));
        assert!(timing.charge(&mut room, 61_000));
        assert!(!timing.charge(&mut room, 61_199));
        assert!(timing.charge(&mut room, 61_200));
        timing.ended(scope, 61_201);
        assert!(!timing.charge(&mut room, 61_400));
        assert!(!timing.due(91_200));
        assert!(timing.due(121_201));
    }
}
