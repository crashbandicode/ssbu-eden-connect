//! One explicit Online switch, from the L3 edge through actual admission.
use crate::dashboard_layout::BannerMode;
use std::sync::atomic::{
    AtomicU64,
    Ordering::{AcqRel, Acquire, Release},
};

// Existing Online admission allowance on the monotonic 19.2 MHz Horizon clock.
const DEADLINE: u64 = 12 * 19_200_000;

// The render/input path can refuse a request even if the worker is paused
// holding its short state lock. A late admission must win this same CAS.
pub(crate) struct Deadline(AtomicU64);
const ACTIVE: u64 = 1 << 63;
const REFUSED: u64 = 1;
const STEP_SHIFT: u32 = 61;
const TICK_MASK: u64 = (1 << STEP_SHIFT) - 1;

#[derive(Clone, Copy)]
pub(crate) enum Step {
    Arm = 1,
    NativeLogout,
    Open,
}
impl Deadline {
    pub(crate) const fn new() -> Self {
        Self(AtomicU64::new(0))
    }
    pub(crate) fn start(&self, now: u64) {
        self.0.store(ACTIVE | (now & TICK_MASK), Release);
    }
    pub(crate) fn refuse(&self) {
        self.0.store(REFUSED, Release);
    }
    fn current(&self, now: u64) -> u64 {
        let mut word = self.0.load(Acquire);
        loop {
            let elapsed = now.wrapping_sub(word) & TICK_MASK;
            // An older clock sample cannot expire a later request.
            if word & ACTIVE == 0 || !(DEADLINE..(1 << (STEP_SHIFT - 1))).contains(&elapsed) {
                return word;
            }
            match self.0.compare_exchange(word, REFUSED, AcqRel, Acquire) {
                Ok(_) => return REFUSED,
                // A racing operation on the same deadline can only advance three steps.
                Err(latest) => word = latest,
            }
        }
    }
    pub(crate) fn banner(&self, now: u64) -> Option<BannerMode> {
        match self.current(now) {
            0 => None,
            REFUSED => Some(BannerMode::Refused),
            _ => Some(BannerMode::Pending),
        }
    }
    pub(crate) fn allows_opening(&self, opening: u32, key: u32, now: impl FnOnce() -> u64) -> bool {
        opening == 0 || opening != key || !matches!(self.banner(now()), Some(BannerMode::Refused))
    }

    // An already-refused request cannot issue this operation, even if the editor
    // sampled the request before the deadline. Subsequent steps keep the original tick.
    fn commit(&self, now: u64, step: Step) -> bool {
        let old = self.current(now);
        let next = ACTIVE | ((step as u64) << STEP_SHIFT) | (old & TICK_MASK);
        old & ACTIVE != 0 && next > old && self.0.compare_exchange(old, next, AcqRel, Acquire).is_ok()
    }

    pub(crate) fn finish(&self, now: u64) -> bool {
        let word = self.current(now);
        word != REFUSED && self.0.compare_exchange(word, 0, AcqRel, Acquire).is_ok()
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Phase {
    Idle,
    Queued,
    Working,
    Opening(u32),
    Refused,
}

pub(crate) struct Request {
    id: u32,
    form: u32,
    pub(crate) phase: Phase,
}

impl Request {
    pub(crate) const fn new() -> Self {
        Self { id: 0, form: 0, phase: Phase::Idle }
    }

    pub(crate) fn start(&mut self, form: u32, tick: u64, clock: &Deadline) -> Option<u32> {
        if !matches!(self.phase, Phase::Idle | Phase::Refused) {
            return None;
        }
        self.id = self.id.wrapping_add(1).max(1);
        self.form = form;
        clock.start(tick);
        self.phase = Phase::Queued;
        Some(self.id)
    }

    pub(crate) fn claim(&mut self, id: u32, form: u32) -> bool {
        if self.id != id || self.form != form || self.phase != Phase::Queued {
            return false;
        }
        self.phase = Phase::Working;
        true
    }

    pub(crate) fn working(&self, id: u32) -> bool {
        self.id == id && self.phase == Phase::Working
    }

    pub(crate) fn commit(&self, id: u32, step: Step, now: u64, clock: &Deadline) -> bool {
        self.working(id) && clock.commit(now, step)
    }

    pub(crate) fn arm(&self, id: u32, tick: u64, clock: &Deadline,
        target: super::ServiceId, sticky: &std::sync::atomic::AtomicBool,
        retirement_ready: impl FnOnce() -> bool) -> Result<(), &'static str> {
        if !self.commit(id, Step::Arm, tick, clock) { return Err("Online switch closed"); }
        // restriction: INTERNAL-ONLINE
        if !retirement_ready() { return Err("Native Online retirement unavailable"); }
        if target != super::ServiceId::Nintendo { sticky.store(true, Release); }
        Ok(())
    }

    pub(crate) fn refuse(&mut self, id: u32, clock: &Deadline) -> bool {
        if self.id != id || self.phase == Phase::Idle {
            return false;
        }
        self.phase = Phase::Refused;
        clock.refuse();
        true
    }

    pub(crate) fn failed_open(&mut self, generation: u32, direct: bool, clock: &Deadline) -> bool {
        if self.phase != Phase::Opening(generation) && !(direct && self.phase == Phase::Idle) {
            return false;
        }
        self.phase = Phase::Refused;
        clock.refuse();
        true
    }

    pub(crate) fn admit(&mut self, generation: u32, tick: u64, clock: &Deadline) -> bool {
        if self.phase != Phase::Opening(generation) && self.phase != Phase::Idle {
            return false;
        }
        if !clock.finish(tick) {
            return false;
        }
        self.phase = Phase::Idle;
        true
    }

    pub(crate) fn expire(&mut self, tick: u64, clock: &Deadline) -> Option<(u32, Phase)> {
        if matches!(self.phase, Phase::Idle | Phase::Refused)
            || !matches!(clock.banner(tick), Some(BannerMode::Refused))
        {
            return None;
        }
        let old = self.phase;
        self.phase = Phase::Refused;
        Some((self.id, old))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::quickplay::{
        developer,
        service::{BoundService, ServiceId},
    };

    #[test]
    fn only_a_qualified_private_switch_activates_the_fence() {
        use std::sync::atomic::AtomicBool;
        for (target, retirement_ready) in [(ServiceId::Nintendo, true),
            (ServiceId::Internal, false), (ServiceId::Internal, true)] {
            let mut request = Request::new();
            let clock = Deadline::new();
            let sticky = AtomicBool::new(false);
            let id = request.start(7, 100, &clock).unwrap();
            assert!(request.arm(id, 101, &clock, target, &sticky, || panic!("unclaimed")).is_err());
            assert!(request.claim(id, 7));
            assert_eq!(request.arm(id, 102, &clock, target, &sticky, || retirement_ready).is_ok(), retirement_ready);
            assert_eq!(sticky.load(Acquire), retirement_ready && target != ServiceId::Nintendo);
        }
    }

    #[test]
    fn unserviced_request_expires_and_late_work_cannot_own_the_retry() {
        let mut s = Request::new();
        let clock = Deadline::new();
        let start = u64::MAX - 100;
        let id = s.start(8, start, &clock).unwrap();
        assert!(s.expire(start.wrapping_add(DEADLINE - 1), &clock).is_none());
        assert!(matches!(clock.banner(start.wrapping_add(DEADLINE)), Some(BannerMode::Refused)));
        assert!(matches!(s.expire(start.wrapping_add(DEADLINE),&clock),Some((i,Phase::Queued)) if i==id));
        assert!(matches!(clock.banner(2000), Some(BannerMode::Refused)));
        let retry = s.start(8, 1000, &clock).unwrap();
        assert!(matches!(clock.banner(999), Some(BannerMode::Pending)));
        assert!(!s.claim(id, 8));
        assert!(!s.refuse(id, &clock));
        assert!(s.claim(retry, 8));
        assert!(s.expire(1000 + DEADLINE - 1, &clock).is_none());
        s.phase = Phase::Opening(9);
        assert!(matches!(s.expire(1000 + DEADLINE, &clock), Some((_, Phase::Opening(9)))));
        assert!(!s.admit(9, 2000, &clock));
        let third = s.start(9, 2000, &clock).unwrap();
        assert!(s.claim(third, 9));
        assert!(!s.working(retry));
        s.phase = Phase::Opening(10);
        assert!(!s.failed_open(9, false, &clock));
        assert!(!s.admit(9, 2000, &clock));
        assert!(s.admit(10, 2000, &clock));
        assert!(clock.banner(2000).is_none());
    }

    #[test]
    fn a_paused_worker_cannot_issue_a_step_after_the_independent_banner_refusal() {
        for step in [Step::Arm, Step::NativeLogout, Step::Open] {
            let mut s = Request::new();
            let clock = Deadline::new();
            let id = s.start(7, 100, &clock).unwrap();
            assert!(s.claim(id, 7));
            assert!(s.working(id));
            // The UI can expire the clock while the editor still owns the state mutex.
            assert!(matches!(clock.banner(100 + DEADLINE), Some(BannerMode::Refused)));
            assert!(!s.commit(id, step, 100, &clock)); // even a stale clock sample
            assert!(s.expire(100 + DEADLINE, &clock).is_some());
            let next = s.start(7, 200 + DEADLINE, &clock).unwrap();
            assert!(s.claim(next, 7));
            assert!(!s.commit(id, step, 200 + DEADLINE, &clock));
            assert!(s.commit(next, step, 200 + DEADLINE, &clock));
        }
        let mut s = Request::new();
        let clock = Deadline::new();
        let id = s.start(8, 100, &clock).unwrap();
        assert!(s.claim(id, 8));
        assert!(s.commit(id, Step::Arm, 101, &clock));
        assert!(!s.commit(id, Step::Arm, 102, &clock));
        assert!(s.commit(id, Step::NativeLogout, 103, &clock));
        assert!(s.commit(id, Step::Open, 104, &clock));
        s.phase = Phase::Opening(8);
        assert!(!clock.allows_opening(8, 8, || 100 + DEADLINE));
        assert!(clock.allows_opening(8, 7, || panic!("admitted predecessor")));
        assert!(clock.allows_opening(0, 8, || panic!("already admitted")));
        assert!(!s.admit(8, 100 + DEADLINE, &clock));
    }

    #[test]
    fn missing_selected_settings_refuses_before_relay_or_native_entry() {
        let mut s = Request::new();
        let clock = Deadline::new();
        let id = s.start(1, 100, &clock).unwrap();
        assert!(s.claim(id, 1));
        let bound = BoundService { service: ServiceId::Internal, generation: 2.try_into().unwrap() };
        s.phase = Phase::Opening(2);
        let relay = developer::select_fixture::<(), std::io::Empty>(
            bound,
            || Some(bound),
            |path| {
                assert_eq!(path, developer::SETTINGS);
                Err(std::io::ErrorKind::NotFound.into())
            },
            [0; 8],
            crate::relay::name("owned"),
            None,
        );
        assert_eq!(relay.err().unwrap().kind(), std::io::ErrorKind::NotFound);
        assert!(s.failed_open(2, true, &clock));
        assert!(matches!(clock.banner(2000), Some(BannerMode::Refused)));
        assert!(!s.admit(2, 100, &clock));
    }
}
