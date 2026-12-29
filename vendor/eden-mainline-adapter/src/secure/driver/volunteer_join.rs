//! One outside attempt, sharing the existing deadline with the preferred paths.

use super::JOIN_WINDOW_MS;

const SILENT_FALLBACK_MS: u64 = 6_000;

#[derive(Clone, Copy)]
pub(super) enum Path {
    Direct,
    Member,
}

#[derive(Clone, Copy)]
pub(super) enum Reply {
    None,
    Progress,
    RetryableFailure,
    FinalRefusal,
    Preferred(Path),
    OutsideConfirmed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Action {
    None,
    Start,
    Cancel,
    Accept,
}

#[derive(Default, PartialEq, Eq)]
enum Phase {
    #[default]
    Waiting,
    Outside,
    Finished,
}

#[derive(Default)]
pub(super) struct Join {
    phase: Phase,
}

impl Join {
    pub(super) fn active(&self) -> bool {
        self.phase == Phase::Outside
    }

    pub(super) fn poll(
        &mut self,
        start: u64,
        now: u64,
        hellos_exhausted: impl IntoIterator<Item = bool>,
        reply: Reply,
    ) -> Action {
        if self.phase == Phase::Finished {
            return Action::None;
        }
        let elapsed = now.saturating_sub(start);
        if now < start
            || elapsed >= JOIN_WINDOW_MS
            || matches!(
                reply,
                Reply::Preferred(Path::Direct | Path::Member) | Reply::FinalRefusal
            )
        {
            let was_active = self.active();
            self.phase = Phase::Finished;
            return if was_active {
                Action::Cancel
            } else {
                Action::None
            };
        }
        if self.active() {
            if matches!(reply, Reply::OutsideConfirmed) {
                self.phase = Phase::Finished;
                return Action::Accept;
            }
            return Action::None;
        }
        if matches!(reply, Reply::Progress | Reply::OutsideConfirmed) {
            return Action::None;
        }
        let mut hello = hellos_exhausted.into_iter().peekable();
        if matches!(reply, Reply::RetryableFailure)
            || elapsed >= SILENT_FALLBACK_MS
            || (hello.peek().is_some() && hello.all(|exhausted| exhausted))
        {
            self.phase = Phase::Outside;
            return Action::Start;
        }
        Action::None
    }
}

/// A caller supplies the existing publication opportunity. Check elapsed
/// time as well so repeated callbacks cannot spend two renewals in one turn.
pub(in crate::secure) struct MappingRefresh {
    last: u64,
}

impl MappingRefresh {
    pub(in crate::secure) fn new(now: u64) -> Self {
        Self { last: now }
    }

    pub(in crate::secure) fn take(&mut self, now: u64, live: bool, opportunity: bool) -> bool {
        if !live
            || !opportunity
            || now
                .checked_sub(self.last)
                .is_none_or(|age| u128::from(age) < crate::room::PUBLICATION_REFRESH.as_millis())
        {
            return false;
        }
        self.last = now;
        true
    }
}

#[cfg(test)]
#[path = "volunteer_join_fixtures.rs"]
mod fixtures;
