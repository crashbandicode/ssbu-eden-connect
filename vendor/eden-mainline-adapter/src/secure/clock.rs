use std::time::Instant;

/// Same millisecond axis as the caller. Retain fractional time between ticks.
/// Slow work between samples counts even when the caller has not polled again.
pub(crate) struct WorkerClock {
    anchor: Instant,
    base: u64,
    #[cfg(any(test, all(
        feature = "host-test-fixtures",
        debug_assertions,
        any(target_os = "linux", target_os = "macos", target_os = "windows"),
    )))]
    pub(super) fixed: Option<u64>,
}

impl WorkerClock {
    pub(crate) fn new(base: u64) -> Self {
        Self::new_at(base, mainline::eden_now())
    }

    fn new_at(base: u64, anchor: Instant) -> Self {
        Self {
            anchor,
            base,
            #[cfg(any(test, all(
                feature = "host-test-fixtures",
                debug_assertions,
                any(target_os = "linux", target_os = "macos", target_os = "windows"),
            )))]
            fixed: None,
        }
    }

    pub(super) fn base_ms(&self) -> u64 {
        self.base
    }

    pub(super) fn now(&self) -> u64 {
        self.now_with(mainline::eden_now)
    }

    fn now_with(&self, sample: impl FnOnce() -> Instant) -> u64 {
        #[cfg(any(test, all(
            feature = "host-test-fixtures",
            debug_assertions,
            any(target_os = "linux", target_os = "macos", target_os = "windows"),
        )))]
        if let Some(value) = self.fixed {
            return value.max(self.base);
        }
        let elapsed = sample().saturating_duration_since(self.anchor);
        self.base
            .saturating_add(elapsed.as_millis().min(u128::from(u64::MAX)) as u64)
    }

    pub(super) fn observe(&mut self, supplied: u64) -> u64 {
        self.observe_with(supplied, mainline::eden_now)
    }

    fn observe_with(&mut self, supplied: u64, mut sample: impl FnMut() -> Instant) -> u64 {
        let measured = self.now_with(&mut sample);
        if supplied > measured {
            // The new base starts at the fresh sample taken on adoption.
            self.anchor = sample();
            self.base = supplied;
        }
        supplied.max(measured)
    }
}

/// The thread's time stands still until the test moves it, for the room's clock and the DHT requests alike:
/// the key derivations of a debug build on a busy machine must not use up a request's two seconds or a lease.
#[cfg(test)]
pub(crate) struct StillTime;

#[cfg(test)]
impl StillTime {
    pub(crate) fn new() -> Self {
        mainline::eden_set_test_time(Some(Instant::now()));
        Self
    }
}

#[cfg(test)]
impl Drop for StillTime {
    fn drop(&mut self) { mainline::eden_set_test_time(None); }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn measured_time_keeps_fractional_elapsed_across_observations() {
        let anchor = Instant::now();
        let mut clock = WorkerClock::new_at(100, anchor);
        let first = anchor + Duration::from_micros(750);
        let second = anchor + Duration::from_micros(1_250);

        assert_eq!(clock.observe_with(100, || first), 100);
        assert_eq!(clock.observe_with(99, || second), 101);
        assert_eq!(clock.base_ms(), 100);
    }

    #[test]
    fn ahead_caller_reanchors_at_the_second_native_sample() {
        let anchor = Instant::now();
        let mut clock = WorkerClock::new_at(100, anchor);
        let first = anchor + Duration::from_micros(500);
        let second = anchor + Duration::from_micros(1_250);
        let mut samples = [first, second].into_iter();

        assert_eq!(clock.observe_with(150, || samples.next().unwrap()), 150);
        assert_eq!(samples.next(), None);
        assert_eq!(clock.now_with(|| anchor + Duration::from_millis(2)), 150);
        assert_eq!(clock.now_with(|| second + Duration::from_millis(1)), 151);
    }

    #[test]
    fn elapsed_time_saturates_and_fixed_time_skips_native_reads() {
        let earlier = Instant::now();
        let anchor = earlier + Duration::from_millis(1);
        let mut clock = WorkerClock::new_at(u64::MAX - 1, anchor);

        assert_eq!(clock.now_with(|| earlier), u64::MAX - 1);
        assert_eq!(clock.now_with(|| anchor + Duration::from_millis(2)), u64::MAX);

        clock.fixed = Some(0);
        assert_eq!(
            clock.observe_with(u64::MAX - 1, || panic!("unexpected native clock read")),
            u64::MAX - 1,
        );
        let mut samples = [anchor].into_iter();
        assert_eq!(clock.observe_with(u64::MAX, || samples.next().unwrap()), u64::MAX);
        assert_eq!(samples.next(), None);
    }
}
