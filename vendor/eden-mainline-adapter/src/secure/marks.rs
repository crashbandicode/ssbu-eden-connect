use std::{collections::VecDeque, io};

use crate::room::MAX_RAW_EVENTS;

/// Relative to the monotonic sample supplied to open/new. No session data.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StepMark {
    pub step: u32,
    pub elapsed_ms: u32,
}

/// Seat occupancy at an authenticated join's FULL decision.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RoomFullCounts {
    pub capacity: u8,
    pub members: u8,
    pub attaching: u8,
    pub reserved: u8,
    pub same_group: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RoomFullObservation {
    Counts(RoomFullCounts),
    Overflow(u32),
}

pub mod mark {
    pub const OVERFLOW: u32 = 0;
    pub const DERIVE: u32 = 1;
    pub const PUBLISHED: u32 = 2;
    pub const READY: u32 = 3;
    pub const PEER_SEEN: u32 = 4;
    pub const PUNCH_SENT: u32 = 5;
    pub const PUNCH_RECEIVED: u32 = 6;
    pub const CONFIRMED: u32 = 7;
    pub const NEXT_PREPARED: u32 = 8;
    pub const NEXT_ACK: u32 = 9;
    pub const NEXT_READY: u32 = 10;
    pub const REFRESHING: u32 = 11;
    pub const MAIN_TOKEN: u32 = 12;
    pub const MAIN_ANNOUNCE: u32 = 13;
    pub const MAIN_ACK: u32 = 14;
    pub const READY_SENT: u32 = 15;
    pub const READY_RECEIVED: u32 = 16;
    pub const HELLO_SENT: u32 = 17;
    pub const HELLO_DIRECT: u32 = 18;
    pub const HELLO_AFTER_READY: u32 = 19;
    pub const CHALLENGE_SENT: u32 = 20;
    pub const CHALLENGE_RECEIVED: u32 = 21;
    pub const HELLO_RETRY_ADVANCED: u32 = 22;
    pub const HELLO_RETRY_SENT: u32 = 29;
    pub const HELLO_RETRY_DEFERRED: u32 = 30;
    pub const HELLO_RETRY_REFUSED: u32 = 31;
    pub const LAN_SOLICIT_SENT: u32 = 32;
    pub const LAN_SOLICIT_REFUSED: u32 = 33;
    pub const LAN_SOLICIT_CHALLENGE: u32 = 34;
    pub const DUPLICATE_JOIN_GROUP: u32 = 35;
}

const LIMIT: usize = 32;

#[derive(Default)]
pub(crate) struct Observer {
    origin: u64,
    seen: u32,
    queue: VecDeque<StepMark>,
    overflow: Option<StepMark>,
    full: [RoomFullCounts; MAX_RAW_EVENTS],
    full_len: usize,
    full_dropped: u32,
}

impl Observer {
    pub(super) fn new(origin: u64) -> io::Result<Self> {
        let mut marks = Self { origin, ..Self::default() };
        marks.queue.try_reserve_exact(LIMIT).map_err(|_| io::ErrorKind::OutOfMemory)?;
        Ok(marks)
    }

    pub(super) fn push(&mut self, step: u32, now: u64) {
        if step <= mark::CONFIRMED
            || (mark::MAIN_TOKEN..=mark::HELLO_RETRY_ADVANCED).contains(&step)
            || (mark::HELLO_RETRY_SENT..=mark::HELLO_RETRY_REFUSED).contains(&step)
        {
            let bit = 1 << step;
            if self.seen & bit != 0 {
                return;
            }
            self.seen |= bit;
        }
        let elapsed_ms = u32::try_from(now.saturating_sub(self.origin)).unwrap_or(u32::MAX);
        if self.queue.len() == LIMIT || self.overflow.is_some() {
            self.overflow.get_or_insert(StepMark { step: mark::OVERFLOW, elapsed_ms });
        } else {
            self.queue.push_back(StepMark { step, elapsed_ms });
        }
    }

    pub(super) fn hello_received(&mut self, step: u32, now: u64) {
        let received = (1 << mark::HELLO_DIRECT) | (1 << mark::HELLO_AFTER_READY);
        if self.seen & received == 0 {
            self.push(step, now);
        }
    }

    pub(crate) fn pop(&mut self) -> Option<StepMark> {
        self.queue.pop_front().or_else(|| self.overflow.take())
    }

    pub(super) fn push_room_full(&mut self, counts: RoomFullCounts) {
        // Each raw event can produce at most one decision. A worker draining
        // after each tick has room for the entire raw queue.
        if self.full_len == self.full.len() || self.full_dropped != 0 {
            self.full_dropped = self.full_dropped.saturating_add(1);
            return;
        }
        self.full[self.full_len] = counts;
        self.full_len += 1;
    }

    pub(crate) fn pop_room_full(&mut self) -> Option<RoomFullObservation> {
        if self.full_len != 0 {
            let counts = self.full[0];
            self.full.copy_within(1..self.full_len, 0);
            self.full_len -= 1;
            return Some(RoomFullObservation::Counts(counts));
        }
        let dropped = std::mem::take(&mut self.full_dropped);
        (dropped != 0).then_some(RoomFullObservation::Overflow(dropped))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn full_observations_are_ordered_and_report_overflow_independently_of_marks() {
        let mut observer = Observer::new(50).unwrap();
        for same_group in 0..u8::try_from(MAX_RAW_EVENTS + 2).unwrap() {
            observer.push_room_full(RoomFullCounts { same_group, ..Default::default() });
        }
        observer.push(mark::DERIVE, 51);
        assert_eq!(observer.pop(), Some(StepMark { step: mark::DERIVE, elapsed_ms: 1 }));
        for same_group in 0..u8::try_from(MAX_RAW_EVENTS).unwrap() {
            let counts = RoomFullCounts { same_group, ..Default::default() };
            assert_eq!(observer.pop_room_full(), Some(RoomFullObservation::Counts(counts)));
        }
        assert_eq!(observer.pop_room_full(), Some(RoomFullObservation::Overflow(2)));
        assert_eq!(observer.pop_room_full(), None);
        let counts = RoomFullCounts { capacity: 4, members: 4, ..Default::default() };
        observer.push_room_full(counts);
        assert_eq!(observer.pop_room_full(), Some(RoomFullObservation::Counts(counts)));
    }

    #[test]
    fn ordered_zero_valid_sticky_events_repeating_rotations_and_overflow() {
        assert_eq!(std::mem::size_of::<StepMark>(), 8);
        let mut q = Observer::new(50).unwrap();
        q.push(mark::DERIVE, 50);
        q.push(mark::DERIVE, 51);
        assert_eq!(q.pop(), Some(StepMark { step: mark::DERIVE, elapsed_ms: 0 }));
        assert_eq!(q.pop(), None);
        for t in 0..LIMIT + 2 {
            q.push(mark::NEXT_READY, 100 + t as u64);
        }
        for t in 0..LIMIT {
            assert_eq!(q.pop(), Some(StepMark { step: mark::NEXT_READY, elapsed_ms: 50 + t as u32 }));
        }
        assert_eq!(q.pop().unwrap().step, mark::OVERFLOW);
        assert_eq!(q.pop(), None);
        q.push(mark::NEXT_READY, 200);
        assert_eq!(q.pop().unwrap().elapsed_ms, 150);
    }
}
