//! One outside attempt, sharing the existing deadline with the preferred paths.

use super::{JOIN_WINDOW_MS, SEARCH_MS, VOLUNTEER_STAGE_MS};

/// The latest start of the search beside the direct tries. Nineteen in twenty direct joins are done by 2.4 s (find rig);
/// a direct path that opens later still wins.
const SILENT_FALLBACK_MS: u64 = 3_000;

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
    /// Ruling 1407: when the volunteer stage started; the search then has its own limit.
    stage_start: u64,
    /// The room's own record was seen. Without it nobody is asked, so the search's limit does not apply.
    room_seen: bool,
}

impl Join {
    pub(super) fn active(&self) -> bool {
        self.phase == Phase::Outside
    }

    /// Ruling 1409: the join ended (admitted any way, refused, or out of time).
    pub(super) fn finished(&self) -> bool {
        self.phase == Phase::Finished
    }

    /// The room's record was seen (it stays seen).
    pub(super) fn room_seen(&mut self) {
        self.room_seen = true;
    }

    /// The volunteer search runs: the stage is open and there is a room to ask a volunteer for.
    pub(super) fn searching(&self) -> bool {
        self.active() && self.room_seen
    }

    /// The end of the join: VOLUNTEER_STAGE_MS after the volunteer stage started once the room's record was seen;
    /// SEARCH_MS after the join's start while it was not.
    pub(super) fn deadline(&self, start: u64) -> u64 {
        if self.searching() {
            self.stage_start.saturating_add(VOLUNTEER_STAGE_MS)
        } else if self.room_seen {
            start.saturating_add(JOIN_WINDOW_MS)
        } else {
            start.saturating_add(SEARCH_MS)
        }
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
            || now >= self.deadline(start)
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
            self.stage_start = now;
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
