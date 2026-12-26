//! Caller timing for pair setup, direct delivery and planned succession.

pub use super::wire_view::{DIRECT_WINDOW, PLANNED_TRANSFER_MS, STEADY_WINDOW_MS};

/// Direct delivery waits one interval before hedging and two before falling back.
pub const ACK_WAIT_MS: u64 = 250;
pub const ACK_STRIKES: u8 = 2;

/// Planned successor turn and re-ask spacing.
pub const SUCCESSOR_TURN_MS: u64 = 1_000;
pub const SUCCESSOR_ASK_AGAIN_MS: u64 = 2 * SUCCESSOR_TURN_MS;

/// Pair setup policy. Callers select their existing values explicitly.
/// Core recovery, replay and admission limits are independent of this policy.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct TimingConfig {
    probe_interval_ms: u32,
    introduction_lifetime_ms: u32,
}

impl TimingConfig {
    pub const EDEN: Self = Self {
        probe_interval_ms: 200,
        introduction_lifetime_ms: 10_000,
    };

    pub const SSC: Self = Self {
        probe_interval_ms: 500,
        introduction_lifetime_ms: 12_000,
    };

    /// Validate the complete caller profile. Mixing the faster interval with
    /// the longer lifetime can exceed either approved setup budget.
    pub const fn new(probe_interval_ms: u32, introduction_lifetime_ms: u32) -> Option<Self> {
        if probe_interval_ms == Self::EDEN.probe_interval_ms
            && introduction_lifetime_ms == Self::EDEN.introduction_lifetime_ms
        {
            Some(Self::EDEN)
        } else if probe_interval_ms == Self::SSC.probe_interval_ms
            && introduction_lifetime_ms == Self::SSC.introduction_lifetime_ms
        {
            Some(Self::SSC)
        } else {
            None
        }
    }

    pub const fn probe_interval_ms(self) -> u32 {
        self.probe_interval_ms
    }

    pub const fn introduction_lifetime_ms(self) -> u32 {
        self.introduction_lifetime_ms
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn existing_caller_profiles_and_fixed_windows_match() {
        assert_eq!(TimingConfig::new(200, 10_000), Some(TimingConfig::EDEN));
        assert_eq!(TimingConfig::new(500, 12_000), Some(TimingConfig::SSC));
        assert_eq!(ACK_WAIT_MS, 250);
        assert_eq!(ACK_STRIKES, 2);
        assert_eq!(SUCCESSOR_TURN_MS, 1_000);
        assert_eq!(SUCCESSOR_ASK_AGAIN_MS, 2_000);
        assert_eq!(PLANNED_TRANSFER_MS, 20_000);
        assert_eq!(STEADY_WINDOW_MS, 60_000);
        assert_eq!(DIRECT_WINDOW, 8);
    }

    #[test]
    fn only_bounded_setup_timings_are_accepted() {
        for (probe_ms, intro_ms) in [
            (0, 12_000),
            (199, 12_000),
            (200, 0),
            (500, 499),
            (200, 12_001),
            (200, 12_000),
            (500, 10_000),
            (500, 500),
            (201, 10_001),
            (u32::MAX, u32::MAX),
        ] {
            assert_eq!(TimingConfig::new(probe_ms, intro_ms), None);
        }
        for profile in [TimingConfig::EDEN, TimingConfig::SSC] {
            assert!(profile.introduction_lifetime_ms() <= crate::secure::member_control::MAX_LIFETIME_MS);
        }
    }
}
