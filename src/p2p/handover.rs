//! A planned hand-over as a player meets it: the control that starts it, every text it
//! shows, and the switch for what a retiring creator still sends. All of it is here, so
//! that changing a button, a time or a wording is a change to this file alone.
use crate::model::Occupancy;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// The Left Stick button in a pad's button word.
pub const BUTTON: u64 = 1 << 4;
/// How long the creator holds it in the native waiting room.
pub const HOLD_MS: u64 = 1_000;
/// Samples further apart than this are not one hold: the waiting room was left between them.
const GAP_MS: u64 = 250;
/// How long a passing text stays before the room's usual line is back.
pub const SHOWN_MS: u64 = 3_000;

/// What a hand-over shows in the room's status line.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Notice {
    /// The creator's room is being handed over: to the creator and to every member.
    Running,
    /// The creator: a member has the room.
    Done,
    /// The creator: nobody took it.
    Failed,
    /// The creator: the room cannot be handed over right now. Passing.
    NotReady,
    /// The member that took the room. Passing; the host line without a code follows.
    Hosting,
    /// A member that follows the one that took it. Passing; its usual line follows.
    NewHost,
}

impl Notice {
    pub fn text(self) -> &'static str {
        match self {
            Self::Running => "Handing the room over… stay in the room",
            Self::Done => "Room handed over · you can leave",
            Self::Failed => "Hand-over did not finish · the room closes when you leave",
            Self::NotReady => "Not ready to hand over · try again in a moment",
            Self::Hosting => "You host this room now",
            Self::NewHost => "Room has a new host",
        }
    }

    /// The part that may reach `events.log`: the whole text, which names nobody.
    pub fn fixed(self) -> &'static str { self.text() }

    /// Whether the text gives way to the room's usual line after `SHOWN_MS`.
    pub fn passing(self) -> bool { matches!(self, Self::NotReady | Self::Hosting | Self::NewHost) }
}

/// The line of a host whose room was handed over to it: the room and no code.
pub fn host_line(room: Occupancy) -> String { format!("Room · {room}") }

/// A text and when it gives way: what a room's worker keeps of its last notice.
#[derive(Clone, Copy, Default)]
pub struct Showing(Option<(Notice, u64)>);

impl Showing {
    /// `notice` from `now` on. A passing one gives way after `SHOWN_MS`.
    pub fn set(&mut self, notice: Notice, now: u64) {
        self.0 = Some((notice, if notice.passing() { now + SHOWN_MS } else { u64::MAX }));
    }

    /// What the line shows at `now`, if a notice.
    pub fn at(&mut self, now: u64) -> Option<Notice> {
        if self.0.is_some_and(|(_, until)| now >= until) { self.0 = None; }
        self.0.map(|(notice, _)| notice)
    }
}

/// The creator's hold of the control. The game's frame samples the pad while the native
/// waiting room is drawn and the room worker takes the request: atomics only, no lock, so
/// neither waits for the other. A hold asks once; the button has to come up before it
/// can ask again.
pub struct Hold {
    /// When the button went down, on the worker's clock; 0 while it is up, `ASKED` once
    /// this hold has asked.
    since: AtomicU64,
    /// When the frame last sampled.
    last: AtomicU64,
    /// When a hold asked and the worker has not taken it; 0 for none.
    asked: AtomicU64,
}

const ASKED: u64 = u64::MAX;

impl Hold {
    pub const fn new() -> Self {
        Self { since: AtomicU64::new(0), last: AtomicU64::new(0), asked: AtomicU64::new(0) }
    }

    /// One frame of the native waiting room: whether the button is down at `now`.
    pub fn sample(&self, down: bool, now: u64) {
        let fresh = now.saturating_sub(self.last.swap(now, Relaxed)) > GAP_MS;
        if !down { return self.since.store(0, Relaxed); }
        match self.since.load(Relaxed) {
            ASKED if !fresh => (),
            since if since == 0 || fresh => self.since.store(now.max(1), Relaxed),
            since if now.saturating_sub(since) >= HOLD_MS => {
                self.since.store(ASKED, Relaxed);
                self.asked.store(now.max(1), Relaxed);
            }
            _ => (),
        }
    }

    /// The room worker of a hosted room by code, once per pass at `now`: whether a hold
    /// asked just now. A request nobody took when it was made is not kept for a later room.
    /// The worker remembers when this creator first had a guest. A press
    /// sampled while alone or on another visit cannot start a transfer.
    pub fn request(&self, eligible: bool, since: &mut Option<u64>, now: u64) -> bool {
        if !eligible { *since = None; }
        let asked = self.asked.swap(0, Relaxed);
        eligible && asked >= since.get_or_insert(now).saturating_add(HOLD_MS)
            && now.saturating_sub(asked) <= 2 * GAP_MS
    }

    #[cfg(test)]
    pub fn take(&self, now: u64) -> bool {
        let asked = self.asked.swap(0, Relaxed);
        asked != 0 && now.saturating_sub(asked) <= 2 * GAP_MS
    }
}

impl Default for Hold {
    fn default() -> Self { Self::new() }
}

pub static HOLD: Hold = Hold::new();

/// What a retiring creator may still send its room's members once its part is over: OFF.
/// With it off the creator's room sends nothing of the kind and the code that would is
/// not reached. Scope when on, and only then: the retiring room, to its members' own
/// addresses, control frames of the hand-over alone, for at most twenty seconds, ended at
/// once by a new room, by sleep or by leaving the game.
pub const RETIRING_TRAFFIC: bool = false;

/// How long a retiring creator's room may still send.
const RETIRING_MS: u64 = 20_000;

/// What a datagram of a retiring creator's room is.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Copy)]
pub enum Outgoing<'a> {
    /// A room message, as queued for a member.
    Room(&'a [u8]),
    /// The transport's own acknowledgement or keep-alive: no payload of the room's.
    Transport,
}

/// The whole of what a retiring creator's room may still send, for the room transport to
/// ask before each datagram once the creator's part is over. Nothing asks it yet: what
/// would carry such a datagram past the end of the creator's visit is not written, and
/// with the switch off `begin` gives nothing to ask.
#[cfg_attr(not(test), allow(dead_code))]
pub struct Retiring {
    until: u64,
    members: [Option<std::net::SocketAddrV4>; 7],
}

#[cfg_attr(not(test), allow(dead_code))]
impl Retiring {
    /// At the end of the creator's part, for the members' own addresses. None with the
    /// switch off.
    pub fn begin(members: impl Iterator<Item = std::net::SocketAddrV4>, now: u64) -> Option<Self> {
        Self::begin_if(RETIRING_TRAFFIC, members, now)
    }

    fn begin_if(on: bool, members: impl Iterator<Item = std::net::SocketAddrV4>, now: u64) -> Option<Self> {
        if !on { return None; }
        let mut kept = [None; 7];
        for (slot, member) in kept.iter_mut().zip(members) { *slot = Some(member); }
        Some(Self { until: now + RETIRING_MS, members: kept })
    }

    /// Whether `datagram` may go to `to` at `now`: only to a member's own address, only
    /// within the twenty seconds, and only a sealed control frame of the room or the
    /// transport's own acknowledgement or keep-alive. No room packet, no roster, no reply
    /// to a join, nothing to anybody else.
    pub fn permits(&self, to: std::net::SocketAddrV4, datagram: Outgoing<'_>, now: u64) -> bool {
        now < self.until && self.members.contains(&Some(to)) && match datagram {
            Outgoing::Room(message) => message.first() == Some(&crate::model::CONTROL_MESSAGE),
            Outgoing::Transport => true,
        }
    }

    /// A new room, sleep or leaving the game: over at once.
    pub fn end(&mut self) { self.until = 0; }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_press_cannot_move_between_rooms_or_across_the_first_guests_arrival() {
        let (hold, mut since) = (Hold::new(), None);
        for now in (100..1_200).step_by(10) { hold.sample(true, now); }
        assert!(!hold.request(true, &mut since, 1_200));
        hold.sample(false, 1_250);
        for now in (1_300..2_400).step_by(10) { hold.sample(true, now); }
        assert!(hold.request(true, &mut since, 2_400));
        assert!(!hold.request(true, &mut since, 2_401));
        assert!(!hold.request(false, &mut since, 2_402));
        assert!(since.is_none());
    }

    #[test]
    fn a_hold_of_one_second_in_the_waiting_room_asks_once_and_a_shorter_or_broken_one_does_not() {
        let hold = Hold::new();
        // Down for less than a second, then up: nothing.
        for now in (1_000..1_990).step_by(16) { hold.sample(true, now); }
        hold.sample(false, 1_990);
        assert!(!hold.take(1_990));
        // Down for a second: once, however long it stays down after.
        for now in (2_000..5_000).step_by(16) { hold.sample(true, now); }
        assert!(hold.take(3_100));
        assert!(!hold.take(3_100));
        for now in (5_000..7_000).step_by(16) { hold.sample(true, now); }
        assert!(!hold.take(7_000), "the same hold asks once");
        // Up and down again: a second time.
        hold.sample(false, 7_000);
        for now in (7_016..8_100).step_by(16) { hold.sample(true, now); }
        assert!(hold.take(8_100));
        // The waiting room was left with the button down and entered again later with it
        // down: the time between is not a hold.
        hold.sample(false, 8_200);
        hold.sample(true, 8_216);
        hold.sample(true, 60_000);
        assert!(!hold.take(60_000));
        for now in (60_016..60_900).step_by(16) { hold.sample(true, now); }
        assert!(!hold.take(60_900));
        for now in (60_900..61_100).step_by(16) { hold.sample(true, now); }
        assert!(hold.take(61_100));
        // A hold that asked, then the room was left and entered with the button still down.
        hold.sample(true, 90_000);
        assert!(!hold.take(90_000));
        // A hold that no hosted room took when it asked is not kept for a later room.
        hold.sample(false, 100_000);
        for now in (100_016..101_100).step_by(16) { hold.sample(true, now); }
        assert!(!hold.take(105_000));
        assert!(!hold.take(105_000));
        // The one the frame and the worker share starts with nothing asked.
        HOLD.sample(false, 0);
        assert!(!HOLD.take(0));
        assert_eq!((BUTTON, HOLD_MS), (0x10, 1_000));
    }

    #[test]
    fn every_text_of_a_hand_over_is_short_names_nobody_and_the_passing_ones_give_way() {
        let all = [Notice::Running, Notice::Done, Notice::Failed, Notice::NotReady, Notice::Hosting, Notice::NewHost];
        for notice in all {
            // The status line holds 95 bytes.
            assert!(notice.text().len() < 96, "{notice:?}");
            assert!(!notice.text().bytes().any(|byte| byte.is_ascii_digit()), "{notice:?}");
            assert_eq!(notice.fixed(), notice.text());
        }
        assert_eq!(all.map(Notice::passing), [false, false, false, true, true, true]);
        assert_eq!(host_line(Occupancy { members: 3, capacity: 4 }), "Room · 3/4");
        let mut showing = Showing::default();
        assert_eq!(showing.at(0), None);
        showing.set(Notice::Hosting, 1_000);
        assert_eq!((showing.at(1_000), showing.at(1_000 + SHOWN_MS - 1), showing.at(1_000 + SHOWN_MS)), (Some(Notice::Hosting), Some(Notice::Hosting), None));
        showing.set(Notice::Running, 5_000);
        assert_eq!(showing.at(u64::MAX - 1), Some(Notice::Running));
        showing.set(Notice::Done, 6_000);
        assert_eq!(showing.at(6_000), Some(Notice::Done));
    }

    #[test]
    fn a_retiring_creator_sends_nothing_with_the_switch_off_and_only_its_scope_with_it_on() {
        let [first, second, other]: [std::net::SocketAddrV4; 3] = ["203.0.113.5:4000", "198.51.100.7:4000", "192.0.2.9:4000"].map(|a| a.parse().unwrap());
        // Off in this build: there is nothing to ask, so nothing is sent.
        const { assert!(!RETIRING_TRAFFIC) };
        assert!(Retiring::begin([first, second].into_iter(), 1_000).is_none());
        assert!(Retiring::begin_if(false, [first, second].into_iter(), 1_000).is_none());
        // On: the members' own addresses, sealed control frames and the transport's own
        // acknowledgements, for twenty seconds.
        let mut retiring = Retiring::begin_if(true, [first, second].into_iter(), 1_000).unwrap();
        let control = [crate::model::CONTROL_MESSAGE, 1, 2, 3];
        assert!(retiring.permits(first, Outgoing::Room(&control), 1_000));
        assert!(retiring.permits(second, Outgoing::Transport, 20_999));
        // Not to anybody else, not a room packet, a roster, a forwarded pair frame or an
        // empty message, and not after the twenty seconds.
        assert!(!retiring.permits(other, Outgoing::Room(&control), 1_000));
        assert!(!retiring.permits(other, Outgoing::Transport, 1_000));
        for kind in [5, 6, 2, crate::model::PAIR_MESSAGE, crate::model::CHALLENGE_MESSAGE] {
            assert!(!retiring.permits(first, Outgoing::Room(&[kind, 1, 2, 3]), 1_000), "{kind}");
        }
        assert!(!retiring.permits(first, Outgoing::Room(&[]), 1_000));
        assert!(!retiring.permits(first, Outgoing::Room(&control), 21_000));
        assert!(!retiring.permits(first, Outgoing::Transport, 21_000));
        // A new room, sleep or leaving the game ends it at once.
        assert!(retiring.permits(first, Outgoing::Transport, 2_000));
        retiring.end();
        assert!(!retiring.permits(first, Outgoing::Transport, 2_000));
        assert!(!retiring.permits(first, Outgoing::Room(&control), 2_000));
    }
}
