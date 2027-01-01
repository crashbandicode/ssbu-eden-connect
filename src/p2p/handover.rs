//! A planned hand-over as a player meets it: every text it shows, and the switch for what
//! a retiring creator still sends. The control that starts it (a game's pad button and its
//! hold) is the game integration's: `game_integration::smash::handover_input`.
use crate::model::{Occupancy, RoomSeats};
use crate::p2p::pairs::{Handover, HAND_OVER_MS};

/// How long a passing text stays before the room's usual line is back.
pub const SHOWN_MS: u64 = 3_000;

/// Whether the creator of a room by code starts a hand-over by leaving its native room with a
/// guest inside: ON since 0.3.4 (PLAN-034; off from 2026-12-27 to 0.3.3). Every later host does
/// the same while everybody in the room can move again (`Hub::hands_on`). When nobody who stays
/// can take the room, or somebody cannot move again, the leaving ends it for every member.
pub const CREATOR_HANDS_OVER: bool = true;

/// Whether the Left Stick hold in the waiting room starts a hand-over as well: OFF. Leaving is
/// the one way (PLAN-034).
pub const HOLD_HANDS_OVER: bool = false;

/// The seats of a room this console took over, which held `held` and brings `kept` members.
/// A console holds four (PLAN-034 decision 2). An older creator that hands over more than that
/// does not know the rule: whoever stayed keeps the seat.
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) fn taken_seats(held: RoomSeats, kept: usize) -> RoomSeats {
    let seats = usize::from(held.get().min(RoomSeats::BY_CODE.get())).max(kept + 1);
    u8::try_from(seats).ok().and_then(RoomSeats::new).unwrap_or(held)
}

/// Whether a room of `seats` admits nobody more, although the adapter, which counts `members`
/// of `places`, still would.
// restriction: HANDOVER-FOUR
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) fn taken_full((members, places): (u8, u8), seats: RoomSeats) -> bool { places > seats.get() && members >= seats.get() }

/// 0.3.4: who may take a room over, in the order they are tried (bit i: roster place i), as
/// Eden's `HandOverPasses`. `survivors` stay; `hosts_eight` said in their join that they can host
/// eight. Eden keeps the room open whatever the game shows, so it comes first. A Switch, or an
/// older Eden, which cannot say it, holds four: when more stay and only such players could take
/// the room, nobody does and it closes for everyone (PLAN-034 decision 2).
pub(crate) fn passes(survivors: u8, hosts_eight: u8) -> [u8; 2] {
    let others = if survivors.count_ones() <= u32::from(RoomSeats::BY_CODE.get()) { survivors & !hosts_eight } else { 0 };
    [survivors & hosts_eight, others]
}

/// How long a host that leaves tries to begin its hand-over: somebody has just joined, or came
/// over from the host before and is not back yet (as Eden's `CertifiedWaitMs`).
pub const READY_MS: u64 = 3_000;

/// Whether a hand-over that could not begin is tried again on the next pass.
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) fn tries_on(since: u64, now: u64) -> bool { now.saturating_sub(since) < READY_MS }

/// A guest's line of a change of the host: Some(true) "Room has a new host" for a moment from
/// `since`, when it followed the last one; Some(false) while one runs (`pending`), also the next.
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) fn guest_line(since: Option<u64>, pending: bool, now: u64) -> Option<bool> {
    if pending { return Some(false); }
    since.is_some_and(|since| now.saturating_sub(since) < SHOWN_MS).then_some(true)
}

/// What the creator's leaving of its native room does to its room by code on one pass.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Exit {
    /// Nothing: no native room was left, or a hand-over that this leaving waits on runs.
    Stay,
    /// This leaving waits on a hand-over from now: the one that runs, or one to start.
    Begin,
    /// The room ends on this console. What the hand-over came to, for the log; empty when
    /// there was none.
    Leave(&'static str),
}

/// The creator of a room by code left its native room. `left`: that exit is on record for
/// this room and the Rooms List was drawn since, which is where a room without a hand-over
/// ends. `guests`: the room has a guest and may be handed on; with `CREATOR_HANDS_OVER`
/// off it ends all the same. `waiting`: this leaving
/// already waits on a hand-over. `state`: the hand-over of this room, if one began, by
/// whatever started it, and `began` when. A leaving that waits ends with its hand-over or
/// with the hand-over's own twenty seconds, which a second exit or the hold cannot start
/// again; another native room left meanwhile changes nothing.
pub(crate) fn exit(left: bool, guests: bool, waiting: bool, state: Option<Handover>, began: u64, now: u64) -> Exit {
    use Handover::{Done, Failed, Running};
    if waiting {
        return match state {
            Some(Done) => Exit::Leave("done"),
            Some(Running) if now.saturating_sub(began) <= HAND_OVER_MS => Exit::Stay,
            Some(Running) => Exit::Leave("timeout"),
            Some(Handover::Cancelled) => Exit::Leave("cancelled"),
            Some(Failed) | None => Exit::Leave("failed"),
        };
    }
    if !left { return Exit::Stay; }
    match state {
        // The hold started one and the creator backs out while it runs.
        Some(Running) => Exit::Begin,
        None if guests && CREATOR_HANDS_OVER => Exit::Begin,
        _ => Exit::Leave(""),
    }
}

/// A creator that leaves Local Wireless while its hand-over runs keeps its room for the
/// rest of the hand-over's twenty seconds, for the hand-over alone: ON. Scope: the
/// retiring room, to and from its members' own addresses, the sealed control frames of
/// the hand-over and the transport's own acknowledgements. Nobody is admitted, no game
/// packet or Local Wireless message is read, forwarded or sent, and nothing of the game
/// that was left is touched. It ends with the hand-over, at its deadline, and at once on a
/// new room, on sleep or on leaving the game.
pub const RETIRING_TRAFFIC: bool = true;

/// Whether the socket of a retiring room whose hand-over began at `began` may be used at `now`.
pub fn window(began: u64, now: u64) -> bool { RETIRING_TRAFFIC && now >= began && now - began <= HAND_OVER_MS }

/// Two passes of a retiring room further apart than this: the console slept between them.
const RETIRING_GAP_MS: u64 = 2_000;

/// Whether a room whose creator left Local Wireless is kept for its hand-over.
pub(crate) fn retires(state: Option<Handover>) -> bool { RETIRING_TRAFFIC && state == Some(Handover::Running) }

/// One pass of a retiring room: Ok to serve it, or why it ends now. `began`: when its
/// hand-over began; `last`: its last pass; `superseded`: this console asks for, looks for
/// or has another room; `io`: the worker may use the network at all.
pub(crate) fn retiring(state: Option<Handover>, began: u64, last: u64, now: u64, superseded: bool, io: bool) -> Result<(), &'static str> {
    if superseded { return Err("new_room"); }
    if !io { return Err("io"); }
    if now < last || now < began || now - last > RETIRING_GAP_MS { return Err("sleep"); }
    match state {
        Some(Handover::Done) => Err("done"),
        Some(Handover::Running) if now.saturating_sub(began) <= HAND_OVER_MS => Ok(()),
        Some(Handover::Running) => Err("timeout"),
        Some(Handover::Cancelled) => Err("cancelled"),
        Some(Handover::Failed) | None => Err("failed"),
    }
}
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
    /// The creator that stayed in its native room, and every member that stays with it,
    /// after a hand-over that nobody took: the room keeps its members and their links and
    /// admits nobody new. Stays until the room ends.
    Kept,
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
            // restriction: HANDOVER-KEPT
            Self::Kept => "This room can't take new players anymore. Create a new room to keep playing together.",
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

/// What the creator's line shows once its hand-over is `at`. `leaving`: the creator's own
/// exit from its native room waits on it, so its room ends with it. A creator that stayed
/// keeps the room for the members it has when nobody took it.
pub(crate) fn creator_notice(at: Handover, leaving: bool) -> Notice {
    match at {
        Handover::Running => Notice::Running,
        Handover::Done => Notice::Done,
        Handover::Failed if leaving => Notice::Failed,
        Handover::Failed => Notice::Kept,
        Handover::Cancelled => Notice::NotReady,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_creators_leaving_starts_a_hand_over_and_waits_for_its_end_and_no_longer() {
        use Handover::{Done, Failed, Running};
        // No native room was left: nothing, whatever else is true.
        assert_eq!(exit(false, true, false, None, 0, 0), Exit::Stay);
        assert_eq!(exit(false, true, false, Some(Running), 0, 0), Exit::Stay);
        // Left with a guest in the room: the room is handed over (0.3.4), by leaving alone.
        assert_eq!(exit(true, true, false, None, 0, 100), Exit::Begin);
        const { assert!(!HOLD_HANDS_OVER) };
        // Alone, or with somebody who cannot move again: the room ends at once.
        assert_eq!(exit(true, false, false, None, 0, 100), Exit::Leave(""));
        // The hold's hand-over runs and the creator backs out: its leaving waits on that
        // one, with the time that one has left.
        assert_eq!(exit(true, true, false, Some(Running), 40, 100), Exit::Begin);
        assert_eq!(exit(true, true, true, Some(Running), 40, 40 + HAND_OVER_MS), Exit::Stay);
        assert_eq!(exit(true, true, true, Some(Running), 40, 41 + HAND_OVER_MS), Exit::Leave("timeout"));
        // One that ended before the creator left is not waited on again.
        assert_eq!(exit(true, true, false, Some(Done), 40, 100), Exit::Leave(""));
        assert_eq!(exit(true, true, false, Some(Failed), 40, 100), Exit::Leave(""));
        // Waiting: a second native room left (on record again or not yet at the list) and
        // a guest that left meanwhile change nothing, and the deadline does not move.
        for (left, guests) in [(true, true), (false, true), (true, false), (false, false)] {
            assert_eq!(exit(left, guests, true, Some(Running), 100, 100 + HAND_OVER_MS), Exit::Stay);
            assert_eq!(exit(left, guests, true, Some(Done), 100, 5_000), Exit::Leave("done"));
            assert_eq!(exit(left, guests, true, Some(Failed), 100, 5_000), Exit::Leave("failed"));
            // Its time is over, as after a sleep that the clock ran through.
            assert_eq!(exit(left, guests, true, Some(Running), 100, 101 + HAND_OVER_MS), Exit::Leave("timeout"));
            assert_eq!(exit(left, guests, true, Some(Running), 100, 3_600_000), Exit::Leave("timeout"));
        }
        // A hand-over that is gone without an end counts as one that did not finish.
        assert_eq!(exit(true, true, true, None, 100, 200), Exit::Leave("failed"));
    }

    #[test]
    fn a_host_that_leaves_waits_three_seconds_for_those_who_are_not_back_yet() {
        assert!(tries_on(1_000, 1_000) && tries_on(1_000, 1_000 + READY_MS - 1));
        assert!(!tries_on(1_000, 1_000 + READY_MS));
    }

    #[test]
    fn a_guest_reads_of_every_change_of_the_host_not_only_of_the_first() {
        // The first: it runs, it is over, the line goes.
        assert_eq!(guest_line(None, false, 500), None);
        assert_eq!(guest_line(None, true, 500), Some(false));
        assert_eq!([1_000, 1_000 + SHOWN_MS - 1, 1_000 + SHOWN_MS].map(|now| guest_line(Some(1_000), false, now)), [Some(true), Some(true), None]);
        // The second, long after and right after the first.
        assert_eq!(guest_line(Some(1_000), true, 90_000), Some(false));
        assert_eq!(guest_line(Some(1_000), true, 1_100), Some(false));
        assert_eq!(guest_line(Some(90_500), false, 90_600), Some(true));
    }

    /// PLAN-034 package F: whoever took the room on a Switch holds four, also when the room held
    /// eight before; nobody who stayed is thrown out to make it fit.
    #[test]
    fn a_switch_that_took_a_room_over_holds_four_and_admits_nobody_from_four_on() {
        let seats = |n| RoomSeats::new(n).unwrap();
        // An Eden room of eight, with one to three members that follow; a room of four.
        for kept in 0..=3 { assert_eq!(taken_seats(seats(8), kept), RoomSeats::BY_CODE, "{kept} follow"); }
        assert_eq!(taken_seats(seats(4), 2), RoomSeats::BY_CODE);
        assert_eq!(taken_seats(seats(2), 1), seats(2));
        // An older creator does not know the rule: everyone it handed over keeps the seat.
        assert_eq!(taken_seats(seats(8), 5), seats(6));
        assert_eq!(taken_seats(seats(8), 7), seats(8));
        // The adapter still has eight places: from four on this host admits nobody.
        for (members, full) in [(1, false), (3, false), (4, true), (5, true)] {
            assert_eq!(taken_full((members, 8), RoomSeats::BY_CODE), full, "{members} members");
        }
        // A room the adapter itself holds to four answers a newcomer as before ("Room full").
        assert!(!taken_full((4, 4), RoomSeats::BY_CODE));
    }

    #[test]
    fn every_text_of_a_hand_over_is_short_names_nobody_and_the_passing_ones_give_way() {
        let all = [Notice::Running, Notice::Done, Notice::Failed, Notice::NotReady, Notice::Hosting, Notice::NewHost, Notice::Kept];
        for notice in all {
            // The status line holds 95 bytes.
            assert!(notice.text().len() < 96, "{notice:?}");
            assert!(!notice.text().bytes().any(|byte| byte.is_ascii_digit()), "{notice:?}");
            assert_eq!(notice.fixed(), notice.text());
        }
        assert_eq!(all.map(Notice::passing), [false, false, false, true, true, true, false]);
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
    fn a_creator_that_stayed_keeps_its_room_after_a_hand_over_nobody_took_and_a_leaving_one_ends_it() {
        use Handover::{Cancelled, Done, Failed, Running};
        // The operator's final wording, whole, on the creator's line.
        assert_eq!(Notice::Kept.text(), "This room can't take new players anymore. Create a new room to keep playing together.");
        // Stayed in its native room: the room is kept, and the text stays (not passing).
        assert_eq!(creator_notice(Failed, false), Notice::Kept);
        let mut showing = Showing::default();
        showing.set(creator_notice(Failed, false), 1_000);
        assert_eq!(showing.at(u64::MAX - 1), Some(Notice::Kept));
        // Admission stays stopped: the hand-over is not "none", so no new hold or hand-over
        // and no permit (`may_admit` needs no hand-over on record); a later exit of the
        // creator is a plain leave and the room ends, as a room whose host left.
        assert_eq!(exit(true, true, false, Some(Failed), 1_000, 90_000), Exit::Leave(""));
        assert_eq!(exit(false, true, false, Some(Failed), 1_000, 90_000), Exit::Stay);
        // A creator whose leaving waited on it: truly closed, as before.
        assert_eq!(creator_notice(Failed, true), Notice::Failed);
        assert_eq!(exit(true, true, true, Some(Failed), 1_000, 5_000), Exit::Leave("failed"));
        assert!(!retires(Some(Failed)));
        assert_eq!(retiring(Some(Failed), 1_000, 5_000, 5_010, false, true), Err("failed"));
        // The other states keep their texts.
        for leaving in [false, true] {
            assert_eq!([Running, Done, Cancelled].map(|at| creator_notice(at, leaving)), [Notice::Running, Notice::Done, Notice::NotReady]);
        }
    }

    #[test]
    fn a_retiring_room_is_kept_for_a_running_hand_over_alone_and_ends_at_once_on_everything_else() {
        use Handover::{Done, Failed, Running};
        const { assert!(RETIRING_TRAFFIC) };
        // The socket's own bound: the hand-over's twenty seconds and not one millisecond more.
        assert!(window(1_000, 1_000) && window(1_000, 1_000 + HAND_OVER_MS) && !window(1_000, 1_001 + HAND_OVER_MS));
        // Only a hand-over that runs keeps the room past the creator's visit.
        assert!(retires(Some(Running)));
        assert!(!retires(None) && !retires(Some(Done)) && !retires(Some(Failed)));
        // Served pass after pass until the hand-over's own deadline, and not past it.
        assert_eq!(retiring(Some(Running), 1_000, 1_000, 1_010, false, true), Ok(()));
        assert_eq!(retiring(Some(Running), 1_000, 20_990, 1_000 + HAND_OVER_MS, false, true), Ok(()));
        assert_eq!(retiring(Some(Running), 1_000, 20_990, 1_001 + HAND_OVER_MS, false, true), Err("timeout"));
        // Over with the hand-over, whichever way it went.
        assert_eq!(retiring(Some(Done), 1_000, 5_000, 5_010, false, true), Err("done"));
        assert_eq!(retiring(Some(Failed), 1_000, 5_000, 5_010, false, true), Err("failed"));
        assert_eq!(retiring(None, 1_000, 5_000, 5_010, false, true), Err("failed"));
        // A new room, leaving the game and sleep end it before anything else is looked at.
        assert_eq!(retiring(Some(Running), 1_000, 5_000, 5_010, true, true), Err("new_room"));
        assert_eq!(retiring(Some(Done), 1_000, 5_000, 5_010, true, false), Err("new_room"));
        assert_eq!(retiring(Some(Running), 1_000, 5_000, 5_010, false, false), Err("io"));
        assert_eq!(retiring(Some(Running), 1_000, 5_000, 4_999, false, true), Err("sleep"));
        assert_eq!(retiring(Some(Running), 1_000, 5_000, 5_000 + RETIRING_GAP_MS, false, true), Ok(()));
        assert_eq!(retiring(Some(Running), 1_000, 5_000, 5_001 + RETIRING_GAP_MS, false, true), Err("sleep"));
    }
}
