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
        Self {
            anchor: Instant::now(),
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
        #[cfg(any(test, all(
            feature = "host-test-fixtures",
            debug_assertions,
            any(target_os = "linux", target_os = "macos", target_os = "windows"),
        )))]
        if let Some(value) = self.fixed {
            return value.max(self.base);
        }
        self.base.saturating_add(
            self.anchor.elapsed().as_millis().min(u128::from(u64::MAX)) as u64,
        )
    }

    pub(super) fn observe(&mut self, supplied: u64) -> u64 {
        let measured = self.now();
        if supplied > measured {
            self.anchor = Instant::now();
            self.base = supplied;
        }
        supplied.max(measured)
    }
}
