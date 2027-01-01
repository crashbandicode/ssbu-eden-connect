/// A role's table: the pause after the first send, after the second and so on (the last one repeats), and how many sends
/// one turn has.
#[derive(Debug)]
pub struct Pace {
    pub pauses: &'static [u64],
    pub sends: u8,
}

impl Pace {
    /// The pause after a send that had `before` sends before it.
    pub fn after(&self, before: u8) -> u64 {
        self.pauses[usize::from(before).min(self.pauses.len() - 1)]
    }
}

/// Where one turn stands in its table. A send that the role could not make is not told here and costs nothing.
#[derive(Clone, Copy, Debug)]
pub struct Retry {
    next: u64,
    sends: u8,
}

impl Retry {
    pub fn starting(at: u64) -> Self {
        Self { next: at, sends: 0 }
    }

    /// The same number of sends already used, the next one at `at`.
    pub fn carried_on(self, at: u64) -> Self {
        Self { next: at, ..self }
    }

    pub fn due(&self, pace: &Pace, now: u64) -> bool {
        !self.spent(pace) && now >= self.next
    }

    pub fn sent(&mut self, pace: &Pace, now: u64) {
        self.next = now.saturating_add(pace.after(self.sends));
        self.sends = self.sends.saturating_add(1);
    }

    pub fn sends(&self) -> u8 {
        self.sends
    }

    pub fn next(&self) -> u64 {
        self.next
    }

    pub fn spent(&self, pace: &Pace) -> bool {
        self.sends >= pace.sends
    }

    /// When the last send was, if the pace did not change since.
    pub fn last(&self, pace: &Pace) -> Option<u64> {
        self.sends.checked_sub(1).map(|before| self.next.saturating_sub(pace.after(before)))
    }

    /// The turn was over, and there is a reason for one more send.
    pub fn one_more(&mut self, pace: &Pace, now: u64) {
        if self.spent(pace) {
            *self = Self { next: now, sends: pace.sends - 1 };
        }
    }

    /// The next send at another time than the table says.
    pub fn move_to(&mut self, at: u64) {
        self.next = at;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_turn_keeps_its_pauses_and_ends() {
        let pace = Pace { pauses: &[150, 300], sends: 4 };
        let mut retry = Retry::starting(10);
        let mut at = Vec::new();
        for now in 0..5_000 {
            if retry.due(&pace, now) {
                at.push(now);
                retry.sent(&pace, now);
                assert_eq!(retry.last(&pace), Some(now));
            }
        }
        assert_eq!(at, [10, 160, 460, 760]);
        assert!(retry.spent(&pace) && !retry.due(&pace, u64::MAX));
        retry.one_more(&pace, 9_000);
        assert!(retry.due(&pace, 9_000));
        retry.sent(&pace, 9_000);
        assert!(retry.spent(&pace));
    }
}
