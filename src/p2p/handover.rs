//! A planned hand-over as a player meets it: the control that starts it, every text it
//! shows, and the switch for what a retiring creator still sends. All of it is here, so
//! that changing a button, a time or a wording is a change to this file alone.
use crate::model::Occupancy;
use crate::p2p::pairs::{Handover, HAND_OVER_MS};
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// The Left Stick button in a pad's button word.
pub const BUTTON: u64 = 1 << 4;
/// How long the creator holds it in the native waiting room.
pub const HOLD_MS: u64 = 1_000;
/// Samples further apart than this are not one hold: the waiting room was left between them.
const GAP_MS: u64 = 250;
/// How long a passing text stays before the room's usual line is back.
pub const SHOWN_MS: u64 = 3_000;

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
/// ends. `guests`: the room has a guest and was not taken over. `waiting`: this leaving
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
        None if guests => Exit::Begin,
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

/// A member's hand-over lapsed for `reason` (`Pairs::lapsed`). True when nobody was given
/// the room (`state`, `change`, `split`, `votes`, `route`): the member stays where it is,
/// with its existing links to the creator and to the others. When the creator is gone too
/// those links end the visit, as in any room whose host left. False when the votes gave
/// somebody the room and this member could neither take it (`restore`) nor follow it
/// (`follow`), and for anything else: its visit ends as before.
pub(crate) fn keeps(reason: &str) -> bool { matches!(reason, "state" | "change" | "split" | "votes" | "route") }

/// The member side of a kept room, for its status line: when the lapsed hand-over began
/// (`Pairs::began`, never zero here). A later room has no such hand-over and shows its
/// usual line. The worker alone writes and reads it.
pub struct Kept(AtomicU64);

impl Kept {
    /// This member keeps its room after the hand-over that began at `began`.
    pub fn keep(&self, began: u64) { self.0.store(began.max(1), Relaxed); }

    /// Whether the hand-over that began at `began` is the one this member's room was kept after.
    pub fn after(&self, began: Option<u64>) -> bool { began.is_some_and(|began| self.0.load(Relaxed) == began.max(1)) }
}

/// The one the room worker keeps.
#[cfg_attr(not(target_os = "switch"), allow(dead_code))]
pub static KEPT: Kept = Kept(AtomicU64::new(0));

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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_creators_leaving_starts_a_hand_over_and_waits_for_its_end_and_no_longer() {
        use Handover::{Done, Failed, Running};
        // No native room was left: nothing, whatever else is true.
        assert_eq!(exit(false, true, false, None, 0, 0), Exit::Stay);
        assert_eq!(exit(false, true, false, Some(Running), 0, 0), Exit::Stay);
        // Left with a guest in the room: a hand-over starts.
        assert_eq!(exit(true, true, false, None, 0, 100), Exit::Begin);
        // Alone, or in a room that was taken over: as before, the room ends.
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
    fn a_member_stays_when_nobody_was_given_the_room_and_leaves_when_somebody_was() {
        // Nobody was given the room: the member keeps its links and the room.
        for reason in ["state", "change", "split", "votes", "route"] { assert!(keeps(reason), "{reason}"); }
        // Somebody was given it and this member can neither take nor follow it: ends as before.
        for reason in ["restore", "follow", "retain", ""] { assert!(!keeps(reason), "{reason}"); }
        // The member's line shows the text for the hand-over it was kept after alone.
        let kept = Kept(AtomicU64::new(0));
        assert!(!kept.after(Some(5_000)) && !kept.after(None));
        kept.keep(5_000);
        assert!(kept.after(Some(5_000)));
        // A later room (no hand-over) and a later hand-over show their usual lines.
        assert!(!kept.after(None) && !kept.after(Some(9_000)));
        assert_eq!(Notice::Kept.text(), creator_notice(Handover::Failed, false).text());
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