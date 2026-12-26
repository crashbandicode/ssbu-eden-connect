//! Pace direct-path recovery using only spare physical send opportunities.

use std::net::SocketAddrV4;

use sha2::{Digest, Sha256};

use super::pairs::{Flight, PairIdentity, ProbeKey, RouteProof, PROBE_LEN, RECOVERY_MAGIC};
use super::Entropy;

const STEP_MS: [u64; 5] = [1_000, 2_000, 4_000, 8_000, 16_000];
const WORKER_SPACING_MS: u64 = 200;
pub(super) const STEADY_WINDOW_MS: u64 = 60_000;
const STEADY_SENDS: usize = 6;
const ROUND_SENDS: u8 = 3;
// At most three local openings overlap at 1/3/7/15/31 s. Keep one slot
// for a matching authenticated peer opening without evicting a local proof.
const PROOF_SLOTS: usize = 4;
// All fast openings and their replies share this physical-send allowance.
const FAST_SENDS: u8 = 12;
const FAST_SPAN_MS: u64 = STEP_MS[1] + STEP_MS[2] + STEP_MS[3] + STEP_MS[4];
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

/// Probe scheduling and physical send debits are separate from proof expiry.
pub(super) struct Timing {
    first_probe_ms: u64,
    next_probe_ms: u64,
    opened: u64,
    steps_remaining: usize,
    fast_sends: u8,
    handover_debit_until: u64,
    // A stable spell can be shorter than a debit window. Never reset these on restart.
    fast_available_at: [u64; FAST_SENDS as usize],
    sent_in_steady: [Option<u64>; STEADY_SENDS],
}

impl Timing {
    pub(super) fn new(now_ms: u64) -> Self {
        let first_probe_ms = now_ms.saturating_add(STEP_MS[0]);
        Self {
            first_probe_ms,
            next_probe_ms: first_probe_ms,
            opened: 0,
            steps_remaining: STEP_MS.len(),
            fast_sends: FAST_SENDS,
            handover_debit_until: 0,
            fast_available_at: [0; FAST_SENDS as usize],
            sent_in_steady: [None; STEADY_SENDS],
        }
    }

    pub(super) fn due(&self, now_ms: u64) -> bool {
        now_ms >= self.next_probe_ms && self.opened < u64::MAX
    }

    fn fast_probe(&self) -> bool {
        self.steps_remaining != 0 && self.fast_sends != 0
    }

    fn fast_reply(&self, now_ms: u64) -> bool {
        // In the absence of a usable local candidate, incoming replies
        // still leave the fast phase after its nominal opening span.
        self.fast_probe() && now_ms.saturating_sub(self.first_probe_ms) <= FAST_SPAN_MS
    }

    fn sent_probe(&mut self, scope: Scope, now_ms: u64) {
        debug_assert!(self.due(now_ms));
        self.opened += 1;
        self.steps_remaining = self.steps_remaining.saturating_sub(1);
        let delay = if self.steps_remaining == 0 {
            self.jitter(scope)
        } else {
            STEP_MS[STEP_MS.len() - self.steps_remaining]
        };
        self.next_probe_ms = now_ms.saturating_add(delay);
    }

    fn credit(&self, fast: bool, now_ms: u64) -> bool {
        now_ms >= self.first_probe_ms && (!fast || self.fast_sends != 0)
            && ((fast && self.fast_available_at.iter().any(|&at| now_ms >= at))
                || self.sent_in_steady.iter().any(|slot| Self::expired_debit(*slot, now_ms)))
    }

    fn followup_credit(&self, fast: bool, now_ms: u64) -> bool {
        // Leave at least one physical debit for each pending fast opening.
        if !self.credit(fast, now_ms) || (fast && usize::from(self.fast_sends) <= self.steps_remaining) {
            return false;
        }
        // A stable restart resets phase credit but not the physical slots
        // spent by a collection. Count both pools an opening can draw on.
        if now_ms < self.handover_debit_until && self.fast_probe() {
            let fast_free = self.fast_available_at.iter().filter(|&&at| now_ms >= at).count();
            let steady_free = self.sent_in_steady.iter()
                .filter(|slot| Self::expired_debit(**slot, now_ms)).count();
            return fast_free + steady_free > self.steps_remaining;
        }
        true
    }

    fn expired_debit(sent: Option<u64>, now_ms: u64) -> bool {
        sent.is_none_or(|sent| now_ms.checked_sub(sent).is_some_and(|age| age >= STEADY_WINDOW_MS))
    }

    fn charge(&mut self, room: &mut RecoverySends, fast: bool, now_ms: u64) -> bool {
        if !room.available(now_ms) || !self.credit(fast, now_ms) {
            return false;
        }
        // Preserve the phase cap and opening reservations even when a renewed
        // fast phase must use steady credit to finish an exchange.
        if fast {
            self.fast_sends -= 1;
        }
        if let Some(slot) = self.fast_available_at.iter_mut().find(|at| fast && now_ms >= **at) {
            *slot = now_ms.saturating_add(STEADY_WINDOW_MS);
        } else if let Some(slot) = self.sent_in_steady.iter_mut()
            .find(|slot| Self::expired_debit(**slot, now_ms))
        {
            *slot = Some(now_ms);
        }
        room.charge(now_ms);
        true
    }

    fn charge_handover_proof(&mut self, room: &mut RecoverySends, now_ms: u64) -> bool {
        // Use the existing rolling fast pool. Keep one slot per fallback
        // opening and leave the steady pool and next fallback deadline alone.
        if !room.available(now_ms)
            || self.fast_available_at.iter().filter(|&&at| now_ms >= at).count() <= STEP_MS.len()
        {
            return false;
        }
        let slot = self.fast_available_at.iter_mut()
            .find(|at| now_ms >= **at).expect("available fast debit");
        *slot = now_ms.saturating_add(STEADY_WINDOW_MS);
        self.handover_debit_until = *slot;
        room.charge(now_ms);
        true
    }

    fn restart_fast(&mut self, now_ms: u64, stable: bool) {
        let first = now_ms.saturating_add(STEP_MS[0]);
        self.steps_remaining = STEP_MS.len();
        if stable {
            self.fast_sends = FAST_SENDS;
            self.first_probe_ms = first;
        } else {
            // A short direct spell restarts the cadence without pulling
            // forward a send or spending another burst on the same flap.
            self.fast_sends = 0;
            self.first_probe_ms = first.max(self.next_probe_ms);
        }
        self.next_probe_ms = self.first_probe_ms;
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
    measured_rtt_ms: u16,
    complete: bool,
    fast: bool,
    remaining: u8,
}

pub(super) struct DirectRecovery {
    timing: Timing,
    next_local: u64,
    last_remote: u64,
    attempts: [Option<Box<Attempt>>; PROOF_SLOTS],
    scope: Option<(u64, u64)>,
    direct_evidence: Option<(u64, u64)>,
    stable: bool,
    restart: bool,
}

impl DirectRecovery {
    pub fn new(now: u64) -> Self {
        Self {
            timing: Timing::new(now), next_local: 1, last_remote: 0, attempts: std::array::from_fn(|_| None),
            scope: None, direct_evidence: None, stable: false, restart: false,
        }
    }

    pub(super) fn for_proved_route(now_ms: u64) -> Self {
        // A direct pair which has never recovered still gets the ordinary
        // first fallback schedule when this state is materialized early.
        Self { stable: true, ..Self::new(now_ms) }
    }

    pub(super) fn charge_handover_proof(&mut self, room: &mut RecoverySends, now_ms: u64) -> bool {
        self.timing.charge_handover_proof(room, now_ms)
    }

    fn attempt(
        round: u64, key: ProbeKey, now: u64, fast: bool, entropy: &mut impl Entropy,
    ) -> Option<Box<Attempt>> {
        let until = now.checked_add(PROOF_WINDOW_MS)?;
        let mut challenge = [0; 16];
        entropy.fill(&mut challenge).ok()?;
        let proof = RouteProof::new(key, challenge, until)?;
        Some(Box::new(Attempt {
            round, until, proof, pending: None, measured_rtt_ms: 0, complete: false, fast, remaining: ROUND_SENDS,
        }))
    }

    pub(super) fn expire(&mut self, scope: Scope, now: u64) -> bool {
        let context = (scope.term, scope.roster);
        let changed = self.scope.replace(context).is_some_and(|previous| previous != context);
        if std::mem::take(&mut self.restart) {
            self.timing.restart_fast(now, std::mem::take(&mut self.stable));
        }
        let mut proved_route_expired = false;
        for slot in &mut self.attempts {
            if slot.as_ref().is_some_and(|attempt| changed || now >= attempt.until) {
                proved_route_expired |= slot.take().is_some_and(|attempt| attempt.complete);
            }
        }
        proved_route_expired
    }

    pub(super) fn proof(&self) -> Option<&RouteProof> {
        self.attempts.iter().flatten().find(|attempt| attempt.complete).map(|attempt| &attempt.proof)
    }

    pub(super) fn measured_rtt_ms(&self, endpoint: SocketAddrV4) -> u16 {
        self.attempts.iter().flatten()
            .find(|attempt| attempt.complete && attempt.proof.route() == Some(endpoint))
            .map_or(0, |attempt| attempt.measured_rtt_ms)
    }

    /// Clear proof state after ordered cutover. Preserve all send debits.
    pub(super) fn finish(&mut self) {
        self.attempts.fill_with(|| None);
    }

    pub(super) fn next(
        &mut self, scope: Scope, secret: &[u8; 32], candidate: SocketAddrV4,
        room: &mut RecoverySends, now: u64, entropy: &mut impl Entropy,
    ) -> Option<RecoverySend> {
        self.expire(scope, now);
        if !room.available(now) || self.proof().is_some() {
            return None;
        }
        // Reply to authenticated progress before starting an unrelated probe.
        // An exhausted round cannot use another round's remaining credits.
        for attempt in self.attempts.iter_mut().flatten() {
            if attempt.remaining != 0 && attempt.pending.is_some()
                && self.timing.followup_credit(attempt.fast, now)
                && self.timing.charge(room, attempt.fast, now)
            {
                attempt.remaining -= 1;
                attempt.complete = attempt.proof.route().is_some();
                let send = attempt.pending.take()?;
                attempt.proof.note_direct_dispatch(send.peer, &send.packet, now);
                return Some(send);
            }
        }
        if candidate.port() == 0 || !self.timing.due(now) {
            return None;
        }
        let slot = self.attempts.iter_mut().find(|slot| slot.is_none())?;
        let fast = self.timing.fast_probe();
        if !self.timing.credit(fast, now) {
            return None;
        }
        let round = self.next_local.checked_mul(2)?.checked_add(u64::from(scope.side))?;
        let key = ProbeKey::recovery(scope.identity, scope.side, secret, scope.term, scope.roster, round);
        let mut attempt = Self::attempt(round, key, now, fast, entropy)?;
        let packet = attempt.proof.probe(now)?;
        if !self.timing.charge(room, fast, now) {
            return None;
        }
        attempt.remaining -= 1;
        self.timing.sent_probe(scope, now);
        self.next_local += 1;
        *slot = Some(attempt);
        Some(RecoverySend { peer: candidate, packet })
    }

    /// Keep at most one peer-opened proof, which shares the pair's physical
    /// debit with local proofs. Valid progress on a live round can be answered
    /// immediately when the dispatcher has credit, independently of probe time.
    pub(super) fn receive(
        &mut self, scope: Scope, secret: &[u8; 32], from: SocketAddrV4,
        packet: &[u8], now: u64, entropy: &mut impl Entropy,
    ) -> Option<()> {
        self.expire(scope, now);
        if self.proof().is_some() || !is_direct_recovery(packet) || from.port() == 0 {
            return None;
        }
        let round = u64::from_be_bytes(packet[48..56].try_into().ok()?);
        if round < 2 {
            return None;
        }
        let slot = self.attempts.iter().position(|slot| {
            slot.as_ref().is_some_and(|attempt| attempt.round == round)
        });
        let slot = if let Some(slot) = slot {
            slot
        } else {
            let remote = u64::from(1 - scope.side);
            if round % 2 != remote || round <= self.last_remote
                || self.attempts.iter().flatten().any(|attempt| attempt.round % 2 == remote)
            {
                return None;
            }
            let slot = self.attempts.iter_mut().position(|slot| slot.is_none())?;
            let key = ProbeKey::recovery(scope.identity, scope.side, secret, scope.term, scope.roster, round);
            if key.verify(packet)?.flight != Flight::Probe {
                return None;
            }
            let fast = self.timing.fast_reply(now);
            self.attempts[slot] = Some(Self::attempt(round, key, now, fast, entropy)?);
            self.last_remote = round;
            slot
        };
        let attempt = self.attempts[slot].as_mut()?;
        if attempt.pending.is_some() {
            return None;
        }
        let action = attempt.proof.receive_carrier(from, packet, now)?;
        if action.established.is_some() {
            attempt.measured_rtt_ms = attempt.proof.measured_rtt_ms(now);
        }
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
        self.finish();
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
        assert!(right.attempts.iter().all(Option::is_none));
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
        let mut timing = Timing::new(0);
        let scope = Scope { identity: identity(), side: 0, term: 4, roster: 5 };
        let mut sends = 0;
        for start in [1_000, 3_000, 7_000, 15_000, 31_000] {
            assert!(!timing.due(start - 1));
            assert!(timing.due(start));
            assert!(timing.charge(&mut room, true, start));
            sends += 1;
            timing.sent_probe(scope, start);
            for offset in [200, 400] {
                let now = start + offset;
                if timing.followup_credit(true, now) {
                    assert!(!timing.charge(&mut room, true, now - 1));
                    assert!(timing.charge(&mut room, true, now));
                    sends += 1;
                }
            }
        }
        // A saturated sequence retains all five opening opportunities and
        // cannot spend more than the existing twelve physical fast debits.
        assert_eq!(sends, 12);
        assert!(!timing.charge(&mut room, true, 32_000));
        assert!(!timing.due(60_999));
        assert!(timing.due(91_000));
        timing.restart_fast(100_000, true);
        assert!(timing.due(101_000));
    }

    #[test]
    fn late_answer_to_an_older_opening_survives_new_opening_but_not_new_term() {
        use std::net::Ipv4Addr;

        let scope = Scope { identity: identity(), side: 0, term: 4, roster: 5 };
        let remote = Scope { side: 1, ..scope };
        let next_term = Scope { term: 5, roster: 6, ..scope };
        let a = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
        let b = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        let secret = [9; 32];
        let mut a_entropy = |bytes: &mut [u8]| { bytes.fill(10); Ok(()) };
        let mut b_entropy = |bytes: &mut [u8]| { bytes.fill(11); Ok(()) };
        let mut a_budget = RecoverySends::new();
        let mut b_budget = RecoverySends::new();
        let mut left = DirectRecovery::new(0);
        let mut right = DirectRecovery::new(0);
        let early = left.next(scope, &secret, b, &mut a_budget, 1_000, &mut a_entropy).unwrap();
        let retry = left.next(scope, &secret, b, &mut a_budget, 3_000, &mut a_entropy).unwrap();
        assert_ne!(&early.packet[48..56], &retry.packet[48..56]);

        // The reply and following proof flights still use the first opening.
        assert!(right.receive(remote, &secret, a, &early.packet, 6_500, &mut b_entropy).is_some());
        let answer = right.next(remote, &secret, a, &mut b_budget, 6_500, &mut b_entropy).unwrap();
        assert!(left.receive(scope, &secret, b, &answer.packet, 6_501, &mut a_entropy).is_some());
        let confirm = left.next(scope, &secret, b, &mut a_budget, 6_501, &mut a_entropy).unwrap();
        assert_eq!(&early.packet[48..56], &confirm.packet[48..56]);
        assert!(right.receive(remote, &secret, a, &confirm.packet, 6_502, &mut b_entropy).is_some());
        let confirmed = right.next(remote, &secret, a, &mut b_budget, 6_700, &mut b_entropy).unwrap();
        assert!(left.receive(scope, &secret, b, &confirmed.packet, 6_701, &mut a_entropy).is_some());
        assert!(left.proof().is_some());
        assert!(left.expire(next_term, 6_702));
        assert!(left.proof().is_none());
        assert!(left.receive(next_term, &secret, b, &confirmed.packet, 6_703, &mut a_entropy).is_none());
    }

    #[test]
    fn short_direct_spell_restarts_cadence_but_keeps_deadline_and_steady_debits() {
        let scope = Scope { identity: identity(), side: 0, term: 4, roster: 5 };
        let mut state = DirectRecovery::new(0);
        state.timing.steps_remaining = 0;
        state.timing.next_probe_ms = 50_000;
        state.timing.sent_in_steady[0] = Some(29_999);
        state.record_direct(100);
        state.record_direct(30_100);
        state.fell_back();
        state.expire(scope, 30_101);
        assert!(!state.timing.due(49_999));
        assert!(state.timing.due(50_000));
        assert!(!state.timing.credit(false, 49_999));
        assert!(!state.timing.fast_probe());
        assert_eq!(state.timing.sent_in_steady[0], Some(29_999));
        state.timing.sent_probe(scope, 50_000);
        assert!(!state.timing.due(51_999));
        assert!(state.timing.due(52_000));
    }

    #[test]
    fn sustained_direct_evidence_earns_fast_debits_for_the_next_fallback() {
        let scope = Scope { identity: identity(), side: 0, term: 4, roster: 5 };
        let mut state = DirectRecovery::new(0);
        state.timing.steps_remaining = 0;
        state.timing.fast_sends = 0;
        state.timing.next_probe_ms = 120_000;
        state.timing.sent_in_steady[0] = Some(69_999);
        for i in 0..=6 {
            state.record_direct(70_000 + i * 5_000);
        }
        state.fell_back();
        state.expire(scope, 100_001);
        assert!(!state.timing.due(101_000));
        assert!(state.timing.due(101_001));
        assert!(state.timing.fast_probe());
        assert_eq!(state.timing.fast_sends, FAST_SENDS);
        assert_eq!(state.timing.sent_in_steady[0], Some(69_999));
    }

    #[test]
    fn stable_restart_cannot_spend_two_bursts_in_one_minute() {
        use std::net::Ipv4Addr;

        let scope = Scope { identity: identity(), side: 0, term: 4, roster: 5 };
        let addresses = [1, 2].map(|port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        let secret = [9; 32];
        let mut entropy = |out: &mut [u8]| { out.fill(10); Ok(()) };
        let mut peers = [DirectRecovery::new(0), DirectRecovery::new(0)];
        let mut budgets = [RecoverySends::new(), RecoverySends::new()];
        let mut sent = [0usize; 2];

        // Cross probes and replies, drop the third flights, then change roster.
        // Skip the right side's third send at 7 s so it can finish the
        // unilateral proof at 15 s without borrowing a reserved opening.
        for (generation, start) in [1_000, 3_000, 7_000, 15_000, 47_000, 49_000, 53_000].into_iter().enumerate() {
            let scopes = [0, 1].map(|side| Scope { side, roster: scope.roster + generation as u64, ..scope });
            let success = start == 15_000;
            let flights = if success { 4 } else { 3 };
            for flight in 0..flights {
                let now = start + flight * WORKER_SPACING_MS;
                let mut packets = [None; 2];
                for side in 0..2 {
                    if (success && side != flight as usize % 2)
                        || (start == 7_000 && flight == 2 && side == 1)
                    {
                        continue;
                    }
                    packets[side] = peers[side].next(scopes[side], &secret, addresses[1 - side],
                        &mut budgets[side], now, &mut entropy);
                    sent[side] += usize::from(packets[side].is_some());
                }
                if success || flight < 2 {
                    for (side, packet) in packets.into_iter().enumerate() {
                        if let Some(send) = packet {
                            peers[1 - side].receive(scopes[1 - side], &secret, addresses[side],
                                &send.packet, now + 1, &mut entropy).unwrap();
                        }
                    }
                }
            }
            if success {
                assert_eq!(sent, [11, 10]);
                for (peer, current) in peers.iter_mut().zip(scopes) {
                    assert!(peer.proof().is_some());
                    peer.finish();
                    for i in 0..=STABLE_MS / EVIDENCE_GAP_MS {
                        peer.record_direct(16_000 + i * EVIDENCE_GAP_MS);
                    }
                    peer.fell_back();
                    peer.expire(current, 46_000);
                }
            }
            assert!(peers.iter().all(|peer| peer.proof().is_none()));
        }
        assert_eq!(sent, [usize::from(FAST_SENDS) + STEADY_SENDS; 2]);
        for peer in peers {
            assert!(!peer.timing.credit(true, 60_999));
            assert!(peer.timing.credit(true, 61_000));
        }
    }

    #[test]
    fn immediate_refallback_restarts_fast_steps_inside_the_rolling_steady_budget() {
        use std::collections::VecDeque;
        use std::net::Ipv4Addr;

        let scope = Scope { identity: identity(), side: 0, term: 4, roster: 5 };
        let scopes = [scope, Scope { side: 1, ..scope }];
        let addresses = [1, 2].map(|port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port));
        let no_candidate = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 0);
        let secret = [9; 32];
        let mut entropy = |out: &mut [u8]| { out.fill(10); Ok(()) };
        let mut recovery = [DirectRecovery::new(0), DirectRecovery::new(0)];
        let mut budgets = [RecoverySends::new(), RecoverySends::new()];
        let mut in_flight: VecDeque<(u64, usize, RecoverySend)> = VecDeque::new();
        let mut sends = [Vec::new(), Vec::new()];
        let mut proved_at = Vec::new();

        for now in (0..240_000).step_by(10) {
            while in_flight.front().is_some_and(|(at, _, _)| *at == now) {
                let (_, receiver, send) = in_flight.pop_front().unwrap();
                recovery[receiver].receive(
                    scopes[receiver], &secret, addresses[1 - receiver], &send.packet, now, &mut entropy,
                );
            }
            for (side, candidate) in [addresses[1], no_candidate].into_iter().enumerate() {
                if let Some(send) = recovery[side].next(
                    scopes[side], &secret, candidate, &mut budgets[side], now, &mut entropy,
                ) {
                    sends[side].push(now);
                    // The first recovery succeeds. After immediate failure,
                    // the opening at 3 s is still blackholed.
                    if !(1_240..4_000).contains(&now) {
                        in_flight.push_back((now + 20, 1 - side, send));
                    }
                }
            }
            if recovery.iter().all(|state| state.proof().is_some()) {
                proved_at.push(now);
                // No direct evidence accumulates between these recoveries.
                recovery.iter_mut().for_each(DirectRecovery::fell_back);
            }
        }

        // One healthy recovery finishes on the first fast opening. After
        // the flap, the old 3 s deadline holds, then the restarted 2 s gap
        // reaches the healed route at 5 s rather than the old 7 s opening.
        assert_eq!(&sends[0][..4], &[1_000, 1_200, 3_000, 5_000]);
        assert_eq!(&proved_at[..2], &[1_240, 5_240]);
        assert!(proved_at.len() > 4);
        for trace in sends {
            assert!(trace.windows(2).all(|gap| gap[1] - gap[0] >= WORKER_SPACING_MS));
            for (i, &at) in trace.iter().enumerate() {
                let minute = trace[i..].iter().take_while(|&&sent| sent < at + STEADY_WINDOW_MS);
                assert!(minute.clone().count() <= usize::from(FAST_SENDS) + STEADY_SENDS);
                assert!(minute.filter(|&&sent| sent > proved_at[0]).count() <= STEADY_SENDS);
            }
        }
    }

    #[test]
    fn handover_checks_share_fast_debits_without_taking_fallback_openings() {
        let mut room = RecoverySends::new();
        let mut timing = Timing::new(0);
        let now = 10_000;
        assert!(timing.charge_handover_proof(&mut room, now));
        assert!(!timing.charge_handover_proof(&mut room, now + WORKER_SPACING_MS - 1));
        for index in 1..FAST_SENDS as usize - STEP_MS.len() {
            assert!(timing.charge_handover_proof(&mut room, now + index as u64 * WORKER_SPACING_MS));
        }
        assert!(!timing.charge_handover_proof(&mut room, now + 2_000));
        assert_eq!(timing.next_probe_ms, STEP_MS[0]);
        assert_eq!(timing.fast_sends, FAST_SENDS);
        assert_eq!(timing.sent_in_steady, [None; STEADY_SENDS]);
        let fallback = now + 3_000;
        for index in 0..STEP_MS.len() + STEADY_SENDS {
            assert!(timing.charge(&mut room, true, fallback + index as u64 * WORKER_SPACING_MS));
        }
        assert!(!timing.charge(&mut room, true, fallback + 3_000));
        assert!(!timing.charge_handover_proof(&mut room, now + STEADY_WINDOW_MS - 1));
    }

    #[test]
    fn replies_cannot_borrow_the_openings_after_a_collection() {
        let scope = Scope { identity: identity(), side: 0, term: 4, roster: 5 };
        for spent in 0..=STEADY_SENDS {
            let mut room = RecoverySends::new();
            let mut timing = Timing::new(0);
            for index in 0..spent {
                assert!(timing.charge(&mut room, false, 1_000 + index as u64 * WORKER_SPACING_MS));
            }
            for index in 0..usize::from(FAST_SENDS) - STEP_MS.len() {
                assert!(timing.charge_handover_proof(&mut room, 4_000 + index as u64 * WORKER_SPACING_MS));
            }
            timing.restart_fast(6_000, true);
            let mut now = 6_000;
            let mut replies = 0;
            for step in STEP_MS {
                now += step;
                assert!(timing.due(now));
                assert!(timing.charge(&mut room, true, now));
                timing.sent_probe(scope, now);
                for offset in [WORKER_SPACING_MS, WORKER_SPACING_MS * 2] {
                    if timing.followup_credit(true, now + offset) {
                        assert!(timing.charge(&mut room, true, now + offset));
                        replies += 1;
                    }
                }
            }
            assert_eq!(replies, STEADY_SENDS - spent);
        }
    }

    #[test]
    fn rolling_steady_limit_meters_deferred_replies_and_refills() {
        let mut room = RecoverySends::new();
        let mut timing = Timing::new(0);
        for start in [1_000, 35_000] {
            for offset in [0, 200, 400] {
                assert!(timing.charge(&mut room, false, start + offset));
            }
        }
        assert!(!timing.charge(&mut room, false, 60_999));
        assert!(timing.charge(&mut room, false, 61_000));
        assert!(!timing.charge(&mut room, false, 61_199));
        assert!(timing.charge(&mut room, false, 61_200));
        assert!(!timing.charge(&mut room, false, 61_399));
        assert!(timing.charge(&mut room, false, 61_400));
    }
}
