//! Ruling 835 rows: the creator names its successor by demonstrated reachability (the
//! survivors' reports for the attempt's collection, the core's mutual direct edges within its
//! evidence window) and cancels safely and at once when no survivor reaches every other one.
//! Real member controls and pair sessions; the stand-in checks and driver, which names the
//! core's candidate of the graph it is given, as the adapter's manifest does.

use super::*;
use eden_mainline_adapter::secure::reachability::DIRECT_EVIDENCE_MS;

/// The member's place in the room's roster.
fn place(room: &Room, at: usize) -> usize {
    room.members[0].pairs.roster.unwrap().members().binary_search(&room.members[at].id).unwrap()
}

/// The members in roster order (the creator is no member here).
fn in_roster_order(room: &Room) -> Vec<usize> {
    let mut order: Vec<usize> = (0..room.members.len()).collect();
    order.sort_by_key(|&at| place(room, at));
    order
}

/// Whether the member at `a` holds live direct evidence of its pair with `b`.
fn direct(room: &Room, a: usize, b: usize) -> bool {
    let far = room.members[b].id;
    room.members[a].pairs.links.iter().find(|link| link.member == far).is_some_and(|link| link.session.direct_evidence().is_some())
}

/// The pair of `a` and `b` loses its direct path both ways: a packet goes unacknowledged for
/// two ACK waits (pair-direct-hold) and the pair falls back to the hub, which carries it.
fn sever(room: &mut Room, a: usize, b: usize) {
    let (x, y) = (room.members[a].socket, room.members[b].socket);
    room.apart.extend([(x, y), (y, x)]);
    let packet = room.packet(a, b, b"lost");
    assert!(room.send(a, &packet));
    room.now += ACK_WAIT_MS;
    room.pass();
    // Ruling 1003 B2: the second strike needs a packet that went only straight.
    let packet = room.packet(a, b, b"lost, straight");
    assert!(room.send(a, &packet));
    room.now += ACK_WAIT_MS;
    room.pass();
    assert!(!direct(room, a, b) && !direct(room, b, a), "the pair fell back");
}

fn mask(room: &Room, members: &[usize]) -> u8 { members.iter().fold(0, |mask, &at| mask | 1 << place(room, at)) }

/// The attempt was cancelled on the creator's first pass, before any state or Prepare: the
/// room as it was, the creator still its host, every member still served.
fn cancelled_at_once(room: &mut Room, driver: &mut Driver) {
    let anchor = driver.frozen.unwrap();
    assert_eq!(room.lead(driver, &[]), Some(Handover::Cancelled));
    assert!(!driver.asked.contains(&"state") && !driver.asked.contains(&"prepare"), "{:?}", driver.asked);
    assert_eq!(driver.cancels, [anchor]);
    assert!(driver.frozen.is_none() && !driver.retired && driver.signed == 0);
    assert!(room.hub.transfer.is_none() && room.hub.retirement().is_none());
    assert_eq!(room.hub.stalled(), Some("reachability"));
    assert!(room.hub.seats.iter().all(|seat| !seat.retired), "nobody sent away");
}

/// (b) Every survivor direct to every other: the graph has every edge, every survivor is
/// eligible and the roster-first is named, as before. Three and four seats.
#[test]
fn with_every_survivor_direct_the_roster_first_survivor_is_named_as_before() {
    for guests in [2u8, 3] {
        let mut room = Room::planned(guests);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Running));
        let order = in_roster_order(&room);
        assert_eq!(driver.candidate, Some(room.members[order[0]].id), "{guests} guests");
        let all = mask(&room, &order);
        let (rows, eligible) = driver.graph.unwrap();
        assert_eq!(eligible, all);
        for &at in &order { assert_eq!(rows[place(&room, at)], all & !(1 << place(&room, at))); }
    }
}

/// (a) The roster-first survivor has no direct path to the second; the third reaches both:
/// the third is named, every survivor verifies that Prepare, and the hand-over completes to it.
#[test]
fn a_roster_first_survivor_that_does_not_reach_every_survivor_is_passed_over_and_the_other_takes_the_room() {
    let (mut room, _kept) = Room::staged(3, true, None);
    let order = in_roster_order(&room);
    sever(&mut room, order[0], order[1]);
    let mut driver = Driver::default();
    assert!(room.hand_over(&mut driver));
    assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Running));
    let named = room.members[order[2]].id;
    assert_eq!(driver.candidate, Some(named));
    assert_eq!(driver.graph.unwrap().1, mask(&room, &order[2..]), "only the universally reachable survivor is eligible");
    for at in 0..3 {
        assert!(room.succession(at).plan.as_deref().is_some_and(|plan| plan.candidate == named), "member {at} verified the plan");
    }
    room.run(&mut driver, |room| (0..3).any(|index| room.succession(index).lease.is_some()));
    assert!(room.succession(order[2]).lease.is_some(), "the named survivor holds the lease");
    assert!(room.takes(order[2], true));
    room.run(&mut driver, |room| [order[0], order[1]].iter().all(|&index| room.succession(index).host.is_some()));
    let now = room.now;
    for &index in &order[..2] {
        assert!(matches!(room.members[index].pairs.succession(now, 0), Some(Role::Guest { host, .. }) if host == named));
    }
}

/// The named successor is the shared core's direct Leave qualifier over the attempt's own
/// reports and next cohort, with every survivor eligible: the same member in a full mesh
/// and when the roster-first survivor misses an edge.
#[test]
fn the_named_successor_is_the_shared_cores_direct_leave_qualifier() {
    for severed in [false, true] {
        let mut room = Room::planned(3);
        let order = in_roster_order(&room);
        if severed { sever(&mut room, order[0], order[1]); }
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Running));
        let transfer = room.hub.transfer.as_deref().unwrap();
        let next = Hub::next_cohort(transfer).unwrap();
        let survivors = mask(&room, &order);
        let shared = transfer.reach.as_deref().unwrap().reports.direct_leave_qualifier(&next, survivors);
        assert_eq!(shared, Some(room.members[order[if severed { 2 } else { 0 }]].id));
        assert_eq!(driver.candidate, shared, "severed {severed}");
    }
}

/// (c) No survivor reaches every other (a disconnected topology: with at most three
/// survivors a connected one always has such a member). Four seats: the second reaches
/// nobody directly. Three seats: the two survivors do not reach each other. Cancelled on the
/// creator's first pass; the room serves on and a packet between members still arrives.
#[test]
fn with_no_universally_reachable_survivor_the_attempt_cancels_at_once_and_the_room_serves_on() {
    for guests in [2u8, 3] {
        let mut room = Room::planned(guests);
        let order = in_roster_order(&room);
        for &other in order.iter().filter(|&&at| at != order[1]) { sever(&mut room, order[1], other); }
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        cancelled_at_once(&mut room, &mut driver);
        // Gameplay is unaffected: a room packet still reaches its member (on the hub).
        let before = room.members[order[0]].got.len();
        let packet = room.packet(order[1], order[0], b"after the cancel");
        assert!(room.send(order[1], &packet));
        room.pass();
        assert!(room.members[order[0]].got.len() > before, "{guests} guests");
    }
}

/// (d) Evidence older than the core's window is not used: the room was idle past it, so no
/// report carries an edge and nobody qualifies; cancelled at once. A survivor that never
/// answers leaves the evidence absent: cancelled once the window passed, not at the deadline.
#[test]
fn evidence_older_than_the_window_or_never_given_is_not_used_and_the_attempt_cancels() {
    let mut room = Room::planned(3);
    room.now += DIRECT_EVIDENCE_MS + 1_000;
    let mut driver = Driver::default();
    assert!(room.hand_over(&mut driver));
    cancelled_at_once(&mut room, &mut driver);

    let mut room = Room::planned(3);
    let mut driver = Driver::default();
    // As if the third member's report never reached the creator: the fixture files every
    // report during `hand_over`, so the count is taken back by one, and that member hears
    // nothing more from the creator.
    let silent = room.members[2].id;
    assert!(room.hand_over(&mut driver));
    let reach = room.hub.transfer.as_deref_mut().and_then(|transfer| transfer.reach.as_deref_mut()).unwrap();
    assert_eq!(reach.heard, 3, "every survivor answered at once");
    reach.heard = 2;
    let began = room.now;
    let mut at = None;
    for _ in 0..80 {
        at = room.step(&mut driver, &[silent]);
        if at != Some(Handover::Running) { break; }
    }
    assert_eq!(at, Some(Handover::Cancelled));
    assert!(room.now - began > DIRECT_EVIDENCE_MS && room.now - began < HAND_OVER_MS, "within the window it waits, after it cancels");
    assert!(!driver.asked.contains(&"prepare") && driver.signed == 0);
}

/// (e) A link that falls back during the attempt. Before the Prepare its edge is lost for
/// the graph (a report filed earlier cannot revive it): the roster-first no longer qualifies
/// and the survivor that does is named, never the wrong one. After the Prepare, a pair of the
/// named candidate that falls back cancels before any Retire: the room as it was.
#[test]
fn a_link_that_falls_back_during_the_attempt_names_no_wrong_candidate_and_cancels_safely() {
    let mut room = Room::planned(3);
    let order = in_roster_order(&room);
    let mut driver = Driver::default();
    assert!(room.hand_over(&mut driver));
    sever(&mut room, order[0], order[1]);
    assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Running));
    assert_eq!(driver.candidate, Some(room.members[order[2]].id));

    let (mut room, _kept) = Room::staged(3, true, None);
    let order = in_roster_order(&room);
    let mut driver = Driver::default();
    assert!(room.hand_over(&mut driver));
    assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Running));
    assert_eq!(driver.candidate, Some(room.members[order[0]].id));
    sever(&mut room, order[0], order[1]);
    assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Cancelled));
    assert_eq!((driver.signed, driver.retired), (0, false));
    assert_eq!(room.hub.stalled(), Some("reachability"));
    assert_eq!(driver.cancels.len(), 1);
    assert!(room.hub.transfer.is_none() && room.hub.retirement().is_none());
    assert!(room.hub.seats.iter().all(|seat| !seat.retired));
}

/// R835: both reports are in when the unproved link expires. No fallback
/// during the attempt and no qualified successor from host-only traffic.
#[test]
fn first_proof_expiry_during_selection_cannot_make_a_never_direct_pair_eligible() {
    let mut room = Room::of(2);
    room.reach = false;
    room.settle();
    for member in &mut room.members { member.pairs.witness = Box::new(Checks); }
    let deadline = room.members.iter().map(|member| member.pairs.links[0].proof_until).min().unwrap();
    room.now = deadline - 1;
    let mut driver = Driver::default();
    assert!(room.hand_over(&mut driver));
    assert_eq!(room.hub.transfer.as_deref().unwrap().reach.as_deref().unwrap().heard, 2);
    room.now = deadline;
    room.pass();
    for member in &room.members {
        assert!(member.pairs.pending());
        let link = &member.pairs.links[0];
        assert!(link.route.is_none() && !link.ended);
    }
    cancelled_at_once(&mut room, &mut driver);
    let packet = room.packet(0, 1, b"still hosted");
    assert!(room.send(0, &packet));
    room.pass();
    assert_eq!(room.members[1].got, [packet]);
}

/// 0.3.4, PLAN-034 decision 2, as Eden's HandOverPasses: an Eden player that said it can host
/// eight comes first, then a Switch while at most four stay. The mask that found the successor
/// is the one the plan is sealed with. Nobody of a kind that may take it: cancelled at once.
#[test]
fn eden_takes_the_room_before_a_switch_and_a_switch_only_while_at_most_four_stay() {
    // (who stays, in roster order: which can host eight, who reaches nobody directly) -> who takes it.
    for (guests, eights, apart, takes) in [
        (3u8, vec![1usize], None, Some(1usize)),
        (2, vec![], None, Some(0)),
        (4, vec![], None, Some(0)),
        (4, vec![2, 3], None, Some(2)),
        (5, vec![], None, None),
        (5, vec![3], None, Some(3)),
        (5, vec![3], Some((3usize, 0usize)), None),
        // The Eden player does not reach every other one: the Switch that does takes it.
        (4, vec![3], Some((3, 0)), Some(1)),
    ] {
        let mut room = Room::planned_at(8, guests);
        let order = in_roster_order(&room);
        if let Some((a, b)) = apart { sever(&mut room, order[a], order[b]); }
        let mut driver = Driver { hosts_eight: eights.iter().map(|&at| room.members[order[at]].id).collect(), ..Default::default() };
        assert!(room.hand_over(&mut driver));
        let Some(takes) = takes else {
            cancelled_at_once(&mut room, &mut driver);
            continue;
        };
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Running), "{guests} stay, {eights:?}");
        assert_eq!(driver.candidate, Some(room.members[order[takes]].id), "{guests} stay, {eights:?}");
        let of_its_kind: Vec<usize> = (0..order.len()).filter(|at| eights.contains(at) == eights.contains(&takes) && !apart.is_some_and(|(a, b)| *at == a || *at == b)).map(|at| order[at]).collect();
        assert_eq!(driver.graph.unwrap().1, mask(&room, &of_its_kind), "the sealed mask is the one of its pass");
    }
}