//! 0.3.2 admission (Ruling 1333 C, as Eden's `tunnel_budget.h` at e3786b17e3): a room connection that
//! runs in a carrier's tunnel (a member's or an outside volunteer's) shares that carrier's byte
//! window in its direction. Everything on SSC's room connection is reliable ENet data, so under
//! overload the game's copies queue behind the window and the room's control waits behind them.
//! The ENet end that sends into the tunnel therefore mirrors its own direction of the window and
//! lets the game's room packets use it only up to a share; the rest stays for what must arrive:
//! room control, pair frames, ENet's acknowledgements and resends. A game packet that does not fit
//! is dropped before ENet takes it and counted, never queued or delayed: the newest one sent later
//! finds the room the dropped one would have taken. A connection without a tunnel never asks.
//! Nothing of the carrier changes: same window, same ceiling, no wire change.
//!
//! One owner thread (the room worker) uses it; the caller gives the time in milliseconds.

/// The carrier's allowance, as the core spends it (adapter relay.rs `Bytes::spend_shared`,
/// admission_tunnel.rs `forward`): 17 ticks of 63 ms, 374,850 B for everything one helper
/// carries, both directions together (Ruling 1346: 350,000 B/s up and down, headers included),
/// each forwarded datagram charged its sealed size plus IPv4/UDP's 28 B. Mirrored only; the core
/// pin with the limit (8d4cc0a or later) is needed. Names and numbers as Eden's `TunnelBudget`.
pub(crate) const TICK_MS: u64 = 63;
pub(crate) const TICKS: usize = 17;
pub(crate) const WINDOW: usize = 374_850;
pub(crate) const IP_UDP: usize = 28;
/// Each ENet end mirrors its own direction only, so it takes half of the helper's one allowance.
pub(crate) const DIRECTION: usize = WINDOW / 2;
/// Kept for room control, pair frames, acknowledgements and resends: 8,192 B per 1.071 s, as
/// before Ruling 1346.
pub(crate) const CONTROL_SHARE: usize = 8 * 1024;
/// What game packets may use of this direction: 179,233 B per 1.071 s.
pub(crate) const GAME_SHARE: usize = DIRECTION - CONTROL_SHARE;
const _: () = assert!(WINDOW == 350_000 * (TICKS * TICK_MS as usize) / 1_000 && GAME_SHARE == 179_233);/// A game packet's cost before ENet framed and sealed it: its message, ENet's reliable command
/// (12 B), the tunnel's inner seal (at most 56 B), EDRA (64 B) and IPv4/UDP (28 B). ENet may put
/// several into one datagram, so this is an upper estimate (Eden's `CopyOverhead`).
pub(crate) const COPY_OVERHEAD: usize = 12 + 56 + 64 + IP_UDP;

/// Counts only, for the existing trace line.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct GameCounts {
    /// Game packets handed on to ENet; dropped before ENet (the share was used) and their bytes.
    pub(crate) admitted: u32,
    pub(crate) dropped: u32,
    pub(crate) dropped_bytes: u64,
    /// The highest window sum seen of what this end sent (with IPv4/UDP), bytes.
    pub(crate) peak: u32,
}

/// One direction of a carrier's window, as the sending ENet end sees it.
#[derive(Clone, Debug, Default)]
pub(crate) struct TunnelBudget {
    rotations: [usize; TICKS],
    tick: u64,
    started: bool,
    /// Game packets admitted in the current tick, not yet sent in a datagram (estimated cost).
    pending: usize,
    pub(crate) counts: GameCounts,
}

impl TunnelBudget {
    /// A datagram of `wire_bytes` (sealed UDP payload) went into the tunnel in this direction.
    pub(crate) fn sent(&mut self, wire_bytes: usize, now: u64) {
        self.advance(now);
        let cost = wire_bytes + IP_UDP;
        self.rotations[(self.tick % TICKS as u64) as usize] += cost;
        // What was admitted and is now on its way is in this datagram: no longer pending.
        self.pending = self.pending.saturating_sub(cost);
        let sum = self.sum();
        self.counts.peak = self.counts.peak.max(u32::try_from(sum).unwrap_or(u32::MAX));
    }

    /// Whether a game packet of `message_bytes` may go to ENet now. False: drop it (counted).
    pub(crate) fn admit_game(&mut self, message_bytes: usize, now: u64) -> bool {
        self.advance(now);
        let cost = message_bytes + COPY_OVERHEAD;
        if self.sum() + self.pending + cost > GAME_SHARE {
            self.counts.dropped = self.counts.dropped.saturating_add(1);
            self.counts.dropped_bytes = self.counts.dropped_bytes.saturating_add(message_bytes as u64);
            return false;
        }
        self.pending += cost;
        self.counts.admitted = self.counts.admitted.saturating_add(1);
        true
    }

    fn advance(&mut self, now: u64) {
        let now_tick = now / TICK_MS;
        if !self.started {
            (self.started, self.tick) = (true, now_tick);
            return;
        }
        if now_tick <= self.tick { return; }
        // Eden 264b94c2ba: what was admitted in an earlier tick has gone out with ENet's next
        // service (or was not sent at all). From here only the datagrams actually sent count,
        // so an estimate above what was written never holds the share.
        self.pending = 0;
        if now_tick - self.tick >= TICKS as u64 {
            self.rotations = [0; TICKS];
        } else {
            for tick in self.tick + 1..=now_tick { self.rotations[(tick % TICKS as u64) as usize] = 0; }
        }
        self.tick = now_tick;
    }

    fn sum(&self) -> usize { self.rotations.iter().sum() }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Game packets take three quarters of the window and no more, counting what is admitted
    /// but not sent yet; the quarter left still takes what this end sends besides (control).
    #[test]
    fn game_packets_use_three_quarters_of_the_window_and_control_the_rest() {
        let mut budget = TunnelBudget::default();
        let cost = 190 + COPY_OVERHEAD;
        let fit = GAME_SHARE / cost;
        for _ in 0..fit {
            assert!(budget.admit_game(190, 1_000));
            // ENet sends it at once, one packet a datagram: its sealed size is the estimate's.
            budget.sent(cost - IP_UDP, 1_000);
        }
        assert!(!budget.admit_game(190, 1_000), "the share is used");
        assert_eq!((budget.counts.admitted, budget.counts.dropped, budget.counts.dropped_bytes), (fit as u32, 1, 190));
        // Control still goes: it is never asked, only charged.
        budget.sent(500, 1_000);
        assert!(budget.counts.peak as usize <= GAME_SHARE + 500 + IP_UDP);
        // Admitted but not yet sent counts too.
        let mut held = TunnelBudget::default();
        for _ in 0..fit { assert!(held.admit_game(190, 0)); }
        assert!(!held.admit_game(190, 0));
    }

    /// Review (Eden 264b94c2ba): ENet packs the room packets of one pass into one datagram, so
    /// what is written is less than the estimates (one seal per packet). The difference must
    /// not pile up: three 60 B packets a pass, 30 passes a second, write about 11.7 KB a window,
    /// under half the game share, and none of them may be dropped in 30 s.
    #[test]
    fn packed_datagrams_under_half_the_share_lose_nothing() {
        let mut budget = TunnelBudget::default();
        for pass in 0..900u64 {
            let now = pass * 33;
            for _ in 0..3 { assert!(budget.admit_game(60, now), "dropped in pass {pass} with {} B in the window", budget.sum()); }
            // One datagram: three reliable commands, one inner seal, one EDRA.
            budget.sent(3 * (60 + 12) + 56 + 64, now);
        }
        assert_eq!(budget.counts.dropped, 0);
        assert!((budget.counts.peak as usize) < GAME_SHARE / 2);
    }

    /// The window rolls by 63 ms ticks over 17 of them: a tick's bytes leave the sum 17 ticks
    /// later, and what was admitted but not sent is pending only within its own tick.
    #[test]
    fn the_window_rolls_over_seventeen_ticks_of_63_ms() {
        let mut budget = TunnelBudget::default();
        budget.sent(GAME_SHARE - IP_UDP, 0);
        assert!(!budget.admit_game(1, 16 * TICK_MS));
        assert!(budget.admit_game(1, 17 * TICK_MS), "the first tick's bytes left the window");
        // Admitted and never sent: pending within its own tick only (Eden 264b94c2ba).
        let mut idle = TunnelBudget::default();
        while idle.admit_game(190, 0) {}
        assert!(!idle.admit_game(190, TICK_MS - 1), "the same tick: still pending");
        assert!(idle.admit_game(190, TICK_MS), "the next tick: nothing pending");
    }
    /// Ruling 1346: the measured busiest window of a full room (69 game packets of 153 B per
    /// player in 1.071 s) through a carried seat's tunnel, every copy to or from the others in it:
    /// for 4 and for 8 players nothing is dropped by the gate, over ten windows, each packet sent
    /// as its own datagram (sealed: + 12 B ENet, + 120 B tunnel).
    #[test]
    fn a_full_room_at_the_measured_peak_loses_nothing_to_the_gate() {
        for players in [4u64, 8] {
            let mut budget = TunnelBudget::default();
            let per_window = (players - 1) * 69;
            let window_ms = TICKS as u64 * TICK_MS;
            for at in 0..per_window * 10 {
                let now = at * window_ms / per_window;
                assert!(budget.admit_game(153, now), "{players} players: packet {at} dropped at {now} ms");
                budget.sent(153 + 12 + 120, now);
            }
            assert_eq!(budget.counts.dropped, 0);
        }
    }
    /// Ruling 1346 with core 8d4cc0a: the helper spends one allowance for both directions, so the
    /// two ENet ends at their game share at once, each with its control part, fit in it.
    #[test]
    fn both_ends_at_their_share_fit_the_helpers_one_allowance() {
        assert!(2 * (GAME_SHARE + CONTROL_SHARE) <= WINDOW, "two ends offer {} B against {WINDOW} B", 2 * (GAME_SHARE + CONTROL_SHARE));
    }
}
