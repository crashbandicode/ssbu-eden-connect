use std::net::Ipv4Addr;

const IDLE_MS: u64 = 10 * 60_000;
const LIFETIME_MS: u64 = 60 * 60_000;
const SOURCE_CAPACITY: u64 = 3;
const SOURCE_REFILL_MS: u64 = 10_000;
const ROOM_CAPACITY: u64 = 12;
const ROOM_REFILL_MS: u64 = 1_000;
const SOURCE_TABLE: usize = 64;
// All source credit has returned by this point. The room budget bounds the
// number of new source entries still in this interval to at most 42.
const SOURCE_TTL_MS: u64 = SOURCE_CAPACITY * SOURCE_REFILL_MS;
pub(super) const PENDING_LIMIT: usize = 4;
pub(super) const CONFIRM_MS: u64 = 5_000;

#[derive(Clone, Copy)]
struct Budget {
    credit: u64,
    at: u64,
}

impl Budget {
    fn new(now: u64, burst: u64, interval: u64) -> Self {
        Self {
            credit: burst * interval,
            at: now,
        }
    }

    fn refresh(&mut self, now: u64, burst: u64, interval: u64) {
        self.credit = (burst * interval).min(self.credit.saturating_add(now - self.at));
        self.at = now;
    }
}

struct Source {
    ip: Ipv4Addr,
    budget: Budget,
    last_trial: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Availability {
    Open,
    Full,
    Paused,
    Expired,
    Closed,
}

pub(super) struct Admission {
    opened: u64,
    last_activity: u64,
    now: u64,
    state: Availability,
    inherited_until: Option<u64>,
    inherited_at: Option<u64>,
    room: Budget,
    // Allocate exactly once on the owned worker; no receive path grows it.
    sources: Vec<Source>,
}

impl Admission {
    pub(super) fn new(now: u64) -> std::io::Result<Self> {
        let mut sources = Vec::new();
        sources
            .try_reserve_exact(SOURCE_TABLE)
            .map_err(|_| std::io::ErrorKind::OutOfMemory)?;
        Ok(Self {
            opened: now,
            last_activity: now,
            now,
            state: Availability::Open,
            inherited_until: None,
            inherited_at: None,
            sources,
            room: Budget::new(now, ROOM_CAPACITY, ROOM_REFILL_MS),
        })
    }

    /// Take a conservative credit lower bound at handover. No source can
    /// regain spendable attempts earlier than it would under an empty bucket,
    /// and its credit recovers at the original refill rate.
    pub(super) fn inherit(&mut self, now: u64, until: u64) {
        self.inherited_until = Some(until);
        self.inherited_at = Some(now);
        self.room = Budget { credit: 0, at: now };
    }

    pub(super) fn deadline(&self) -> u64 {
        let normal = self.opened.saturating_add(LIFETIME_MS)
            .min(self.last_activity.saturating_add(IDLE_MS));
        self.inherited_until.map_or(normal, |until| normal.min(until))
    }

    pub(super) fn tick(&mut self, now: u64) -> Availability {
        self.now = self.now.max(now);
        if self.state == Availability::Open && self.now >= self.deadline() {
            self.state = Availability::Expired;
        }
        self.state
    }

    pub(super) fn local_activity(&mut self, now: u64) {
        if self.tick(now) == Availability::Open {
            self.last_activity = self.now;
        }
    }

    pub(super) fn reopen(&mut self, now: u64) -> bool {
        if self.tick(now) != Availability::Expired {
            return false;
        }
        self.opened = self.now;
        self.last_activity = self.now;
        self.inherited_until = None;
        self.state = Availability::Open;
        true
    }

    pub(super) fn activate_transferred_invites(&mut self, now: u64) {
        self.now = self.now.max(now);
        self.opened = self.now;
        self.last_activity = self.now;
        self.inherited_until = None;
        self.state = Availability::Open;
    }

    pub(super) fn close(&mut self) {
        self.state = Availability::Closed;
    }

    pub(super) fn fill(&mut self, now: u64) -> bool {
        if self.tick(now) != Availability::Open {
            return false;
        }
        self.state = Availability::Full;
        true
    }

    pub(super) fn reserve_trial(&mut self, ip: Ipv4Addr, now: u64) -> bool {
        if self.tick(now) != Availability::Open {
            return false;
        }
        let now = self.now;
        self.room.refresh(now, ROOM_CAPACITY, ROOM_REFILL_MS);
        if self.room.credit < ROOM_REFILL_MS {
            return false;
        }
        self.sources
            .retain(|source| now - source.last_trial < SOURCE_TTL_MS);
        let index = match self.sources.iter().position(|source| source.ip == ip) {
            Some(index) => index,
            None if self.sources.len() < SOURCE_TABLE => {
                let index = self.sources.len();
                let mut budget = Budget::new(now, SOURCE_CAPACITY, SOURCE_REFILL_MS);
                if let Some(since) = self.inherited_at {
                    budget.credit = budget.credit.min(now.saturating_sub(since));
                }
                self.sources.push(Source { ip, last_trial: now, budget });
                index
            }
            None => return false,
        };
        let source = &mut self.sources[index];
        source
            .budget
            .refresh(now, SOURCE_CAPACITY, SOURCE_REFILL_MS);
        if source.budget.credit < SOURCE_REFILL_MS {
            return false;
        }
        source.budget.credit -= SOURCE_REFILL_MS;
        source.last_trial = now;
        self.room.credit -= ROOM_REFILL_MS;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inherited_admission_preserves_deadline_and_never_refills_on_transfer() {
        let mut gate = Admission::new(5).unwrap();
        gate.inherit(5, 35_005);
        let first = Ipv4Addr::LOCALHOST;
        let second = Ipv4Addr::new(127, 0, 0, 2);
        assert!(!gate.reserve_trial(first, 1_005));
        assert!(!gate.reserve_trial(first, 10_004));
        assert!(gate.reserve_trial(first, 10_005));
        assert!(!gate.reserve_trial(first, 10_005));
        assert!(gate.reserve_trial(second, 10_005));
        gate.local_activity(35_004);
        assert_eq!(gate.tick(35_005), Availability::Expired);
        assert!(!gate.reserve_trial(first, 35_005));
    }

    #[test]
    fn failed_auth_is_bounded_per_source_and_room() {
        let mut gate = Admission::new(0).unwrap();
        let first = Ipv4Addr::LOCALHOST;
        for _ in 0..3 {
            assert!(gate.reserve_trial(first, 0));
        }
        assert!(!gate.reserve_trial(first, 0));
        for source in 2..=10 {
            assert!(gate.reserve_trial(Ipv4Addr::new(127, 0, 0, source), 0));
        }
        assert!(!gate.reserve_trial(Ipv4Addr::new(127, 0, 0, 11), 999));
        assert!(gate.reserve_trial(Ipv4Addr::new(127, 0, 0, 11), 1_000));
        assert!(!gate.reserve_trial(first, 9_999));
        assert!(gate.reserve_trial(first, 10_000));
    }

    #[test]
    fn fresh_sources_do_not_lock_out_the_next_guest() {
        let mut gate = Admission::new(0).unwrap();
        // Serial trials, each a full refill interval apart. Every one has room credit.
        for i in 1..=SOURCE_TABLE + 1 {
            let ip = Ipv4Addr::new(127, 0, 0, i as u8);
            assert!(gate.reserve_trial(ip, i as u64 * ROOM_REFILL_MS));
        }
    }

    #[test]
    fn exhausted_source_regains_only_earned_credit() {
        let mut gate = Admission::new(0).unwrap();
        let ip = Ipv4Addr::LOCALHOST;
        for _ in 0..SOURCE_CAPACITY {
            assert!(gate.reserve_trial(ip, 0));
        }
        let almost = SOURCE_CAPACITY * SOURCE_REFILL_MS - 1;
        for _ in 1..SOURCE_CAPACITY {
            assert!(gate.reserve_trial(ip, almost));
        }
        assert!(!gate.reserve_trial(ip, almost));
        assert!(gate.reserve_trial(ip, almost + 1));
    }

    #[test]
    fn explicit_reopen_preserves_trial_credit_and_terminal_close() {
        let mut gate = Admission::new(0).unwrap();
        let ip = Ipv4Addr::LOCALHOST;
        let before = IDLE_MS - 1;
        for _ in 0..SOURCE_CAPACITY {
            assert!(gate.reserve_trial(ip, before));
        }
        assert!(gate.reopen(IDLE_MS));
        assert!(!gate.reserve_trial(ip, IDLE_MS));
        assert!(gate.reserve_trial(ip, before + SOURCE_REFILL_MS));
        gate.close();
        assert!(!gate.reopen(IDLE_MS + LIFETIME_MS));
    }

    #[test]
    fn idle_and_absolute_lifetimes_are_independent() {
        let mut idle = Admission::new(0).unwrap();
        assert_eq!(idle.tick(IDLE_MS - 1), Availability::Open);
        assert_eq!(idle.tick(IDLE_MS), Availability::Expired);
        let mut active = Admission::new(0).unwrap();
        for step in (1..=7).map(|n| n * (IDLE_MS / 2)) {
            active.local_activity(step);
            assert_eq!(active.tick(step), Availability::Open);
        }
        for step in (8..=11).map(|n| n * (IDLE_MS / 2)) {
            active.local_activity(step);
            assert_eq!(active.tick(step), Availability::Open);
        }
        assert_eq!(active.tick(LIFETIME_MS), Availability::Expired);
    }
}
