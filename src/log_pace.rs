//! When a counters line of `events.log` is due. A room runs for hours and its counts move all
//! the time, so a line every few seconds pushes out the lines about starting and joining. Now
//! it is one a minute, and one at once when a count of trouble rose. While trouble lasts, the
//! lines get rarer again: the counts are cumulative, so nothing is missing from the next one.

/// Between two lines while nothing gets worse.
pub(crate) const CALM_MS: u64 = 60_000;
/// The least time to a line about something worse, doubled with each such line in a row.
pub(crate) const WORSE_MS: u64 = 5_000;

#[derive(Debug, Default)]
pub(crate) struct Pace {
    last: Option<u64>,
    /// The wait for the next line about something worse; 0 is `WORSE_MS`.
    gap: u64,
}

impl Pace {
    /// As after a line at `now`.
    pub(crate) fn since(now: u64) -> Self { Self { last: Some(now), gap: 0 } }

    /// Whether the counts, which moved, are written at `now`. `worse`: a count of trouble rose
    /// since the last line.
    pub(crate) fn due(&mut self, worse: bool, now: u64) -> bool {
        let Some(last) = self.last else {
            self.last = Some(now);
            return true;
        };
        let age = now.saturating_sub(last);
        let gap = if age >= 2 * CALM_MS { WORSE_MS } else { self.gap.max(WORSE_MS) };
        if age < if worse { gap } else { CALM_MS } { return false; }
        self.last = Some(now);
        self.gap = if worse { (2 * gap).min(CALM_MS) } else { WORSE_MS };
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trouble_is_quick_again_after_a_quiet_minute() {
        let mut pace = Pace::since(0);
        assert!(!pace.due(true, 4_999) && pace.due(true, 5_000));
        assert!(!pace.due(true, 14_999) && pace.due(true, 15_000));
        assert!(!pace.due(false, 74_999) && pace.due(false, 75_000));
        assert!(pace.due(true, 80_000), "the quiet minute counts");
        // Nothing moved for two minutes: no line in between, and quick again too.
        assert!(!pace.due(true, 85_000));
        assert!(pace.due(true, 210_000) && pace.due(true, 220_000));
        // The first line of all comes at once and is no trouble.
        let mut first = Pace::default();
        assert!(first.due(true, 7) && !first.due(true, 5_006) && first.due(true, 5_007));
    }
}
