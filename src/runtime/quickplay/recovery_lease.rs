//! Local silence begins after the editor has joined and dropped the old entry.
//! The relay decides when its seat expires. This receipt cannot observe that event.
use crate::relay::official::LEASE_MS;
use std::{sync::Mutex, time::Instant};

struct LocalSilence(Option<(u32, Instant)>);

impl LocalSilence {
    fn withdrawn(&mut self, key: u32, now: Instant) {
        if key != 0 && self.0.is_none() {
            self.0 = Some((key, now));
        }
    }

    fn expired(&self, key: u32, now: Instant) -> bool {
        self.0.is_some_and(|(owner, since)| {
            owner == key && now.saturating_duration_since(since).as_millis() > u128::from(LEASE_MS)
        })
    }

    fn consume(&mut self, key: u32, now: Instant, release: impl FnOnce() -> bool) -> bool {
        if !self.expired(key, now) || !release() {
            return false;
        }
        self.0 = None;
        true
    }
}

static SILENCE: Mutex<LocalSilence> = Mutex::new(LocalSilence(None));

// Only the single editor retires its matching Failed owner here. The dashboard
// consumes the receipt before the next admission, including reuse after wrap.
pub(crate) fn withdrawn(key: u32) {
    SILENCE.lock().unwrap_or_else(std::sync::PoisonError::into_inner).withdrawn(key, Instant::now());
}

pub(crate) fn consume(key: u32, release: impl FnOnce() -> bool) -> bool {
    SILENCE.try_lock().is_ok_and(|mut s| s.consume(key, Instant::now(), release))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn requires_join_and_a_full_local_lease_for_the_same_owner() {
        let mut s = LocalSilence(None);
        let start = Instant::now();
        let end = start + Duration::from_millis(LEASE_MS);
        let eligible = end + Duration::from_millis(1);

        s.withdrawn(0, start);
        assert!(!s.expired(0, eligible));
        assert!(!s.expired(7, eligible));
        s.withdrawn(7, start);
        s.withdrawn(7, end);
        assert!(!s.consume(7, end - Duration::from_millis(1), || true));
        assert!(!s.consume(7, end, || true));
        assert!(!s.expired(7, end + Duration::from_nanos(999_999)));
        assert!(!s.consume(8, eligible, || true));
        assert!(s.expired(7, eligible));
        assert!(!s.consume(7, eligible, || false));
        assert!(s.consume(7, eligible, || true));
        assert!(!s.consume(7, eligible, || true));
    }

    #[test]
    fn an_old_owner_cannot_replace_or_remove_a_new_receipt() {
        let mut s = LocalSilence(None);
        let a = Instant::now();
        let b = a + Duration::from_millis(LEASE_MS + 1);
        let c = b + Duration::from_millis(LEASE_MS + 1);
        s.withdrawn(u32::MAX, a);
        assert!(s.consume(u32::MAX, b, || true));

        s.withdrawn(1, b);
        s.withdrawn(u32::MAX, a);
        assert!(!s.expired(1, b));
        assert!(!s.consume(u32::MAX, c, || true));
        assert!(s.consume(1, c, || true));

        assert!(!s.expired(u32::MAX, c));
        s.withdrawn(u32::MAX, c);
        assert!(!s.expired(u32::MAX, c));
        assert!(s.consume(u32::MAX, c + Duration::from_millis(LEASE_MS + 1), || true));
    }

    #[test]
    fn dashboard_queries_return_immediately_while_the_editor_owns_the_slot() {
        withdrawn(7);
        let mut editor = SILENCE.lock().unwrap();
        assert_eq!(editor.0.map(|(owner, _)| owner), Some(7));
        assert!(!consume(7, || panic!("contended receipt was used")));
        editor.0 = None;
    }
}
