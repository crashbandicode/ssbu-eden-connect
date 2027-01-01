use super::{Action, Join, Path, Reply};
use crate::secure::driver::{JOIN_WINDOW_MS, VOLUNTEER_STAGE_MS};

#[test]
/// The search's own limit needs the room's record: a mistyped or dead code asks no volunteer, so its join ends at
/// the join's window as before, not thirty seconds after the three-second point.
fn a_join_that_never_saw_the_room_ends_at_the_join_window() {
    let mut join = Join::default();
    assert_eq!(join.poll(0, 3_000, [], Reply::None), Action::Start);
    assert_eq!(join.deadline(0), JOIN_WINDOW_MS, "no record of the room, no longer wait");
    assert!(!join.searching());
    assert_eq!(join.poll(0, JOIN_WINDOW_MS - 1, [], Reply::None), Action::None);
    assert_eq!(join.poll(0, JOIN_WINDOW_MS, [], Reply::None), Action::Cancel);
    // Seen late, inside the window: the search then has its own limit.
    let mut join = Join::default();
    assert_eq!(join.poll(0, 3_000, [], Reply::None), Action::Start);
    join.room_seen();
    assert!(join.searching());
    assert_eq!(join.poll(0, JOIN_WINDOW_MS, [], Reply::None), Action::None);
    assert_eq!(join.poll(0, 3_000 + VOLUNTEER_STAGE_MS, [], Reply::None), Action::Cancel);
}

#[test]
/// Ruling 1407: the volunteer search then has its own limit, from the start of the stage.
fn silent_cold_join_opens_at_three_seconds_and_the_search_has_its_own_limit() {
    let mut join = Join::default();
    join.room_seen();
    assert_eq!(join.poll(0, 0, [], Reply::None), Action::None);
    assert_eq!(join.poll(0, 2_999, [], Reply::None), Action::None);
    assert_eq!(join.poll(0, 3_000, [], Reply::None), Action::Start);
    assert_eq!(join.poll(0, 3_100, [], Reply::None), Action::None);
    assert_eq!(join.poll(0, 3_000 + VOLUNTEER_STAGE_MS - 1, [], Reply::None), Action::None);
    assert_eq!(join.poll(0, 3_000 + VOLUNTEER_STAGE_MS, [], Reply::None), Action::Cancel);
    assert_eq!(join.poll(0, 3_000 + VOLUNTEER_STAGE_MS + 1, [], Reply::OutsideConfirmed), Action::None);
}

#[test]
fn healthy_direct_or_member_stops_without_outside_work() {
    for path in [Path::Direct, Path::Member] {
        let mut join = Join::default();
        assert_eq!(join.poll(0, 2_000, [], Reply::None), Action::None);
        assert_eq!(join.poll(0, 2_900, [false], Reply::None), Action::None);
        assert_eq!(join.poll(0, 2_950, [false], Reply::Preferred(path)), Action::None);
        assert_eq!(join.poll(0, 6_000, [true], Reply::None), Action::None);
    }
}

#[test]
fn preferred_path_cancels_the_live_outside_attempt_exactly_once() {
    let mut join = Join::default();
    assert_eq!(join.poll(0, 2_450, [true, false], Reply::None), Action::None);
    assert_eq!(join.poll(0, 2_850, [true, true], Reply::None), Action::Start);
    assert_eq!(join.poll(0, 4_100, [true, true], Reply::Preferred(Path::Direct)), Action::Cancel);
    assert_eq!(join.poll(0, 4_300, [], Reply::OutsideConfirmed), Action::None);

    let mut join = Join::default();
    assert_eq!(join.poll(0, 3_450, [true], Reply::None), Action::Start);
    assert_eq!(join.poll(0, 4_300, [], Reply::OutsideConfirmed), Action::Accept);
    assert_eq!(join.poll(0, 4_350, [], Reply::Preferred(Path::Member)), Action::None);
}

#[test]
fn final_refusal_stops_and_authenticated_progress_holds() {
    let mut join = Join::default();
    assert_eq!(join.poll(0, 1_000, [], Reply::FinalRefusal), Action::None);
    assert_eq!(join.poll(0, 6_000, [], Reply::RetryableFailure), Action::None);

    let mut join = Join::default();
    assert_eq!(join.poll(0, 6_000, [true], Reply::Progress), Action::None);
    assert_eq!(join.poll(0, 6_200, [true], Reply::RetryableFailure), Action::Start);
    assert_eq!(join.poll(0, 6_500, [], Reply::FinalRefusal), Action::Cancel);

    let mut join = Join::default();
    assert_eq!(join.poll(0, 1_400, [], Reply::RetryableFailure), Action::Start);
}

#[test]
fn mapping_renewal_preserves_a_thirty_second_mapping_for_five_minutes() {
    use super::MappingRefresh;
    let mut refresh = MappingRefresh::new(0);
    let mut mapping_expires = 30_000;
    let mut sent = 0;
    for now in 0..=300_000 {
        assert!(now < mapping_expires);
        if refresh.take(now, true, true) {
            sent += 1;
            mapping_expires = now + 30_000;
        }
    }
    assert_eq!(sent, 10);
}

#[test]
fn mapping_renewal_needs_a_live_ticket_and_the_explicit_opportunity() {
    use super::MappingRefresh;
    let mut refresh = MappingRefresh::new(0);
    assert!(!refresh.take(28_000, true, false));
    assert!(refresh.take(28_000, true, true));
    assert!(!refresh.take(28_000, true, true), "one renewal per opportunity");
    assert!(!refresh.take(56_000, false, true), "withdrawn ticket stays silent");
    assert!(!refresh.take(28_001, true, true), "a backward sample cannot mint credit");
}
