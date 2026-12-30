//! Ruling 1407: the player who has the problem picks the volunteer; the creator keeps none of its own. Every seat
//! sits behind a restricted router (it hears only whom it sent to first).
use super::*;

/// Two blocked players, two volunteers. N1-V2, N2-V1, V1-V2, N1-N2 and both players to the creator are cut. Each
/// player finds the volunteer it reaches, the creator registers each through its own lane, and both get in.
#[test]
fn two_blocked_players_each_pick_the_volunteer_they_reach_and_both_join() {
    let began = Instant::now();
    let _restore = RestoreClock;
    let fabric = new_fabric(false, false);
    {
        let mut wire = fabric.lock().unwrap();
        wire.second_pair = true;
        for seat in [HOST, GUEST, VOLUNTEER, GUEST2, VOLUNTEER2] {
            wire.restricted.insert(seat);
        }
        for pair in [(GUEST, VOLUNTEER2), (GUEST2, VOLUNTEER), (VOLUNTEER, VOLUNTEER2), (GUEST, GUEST2)] {
            wire.pair_blocked.insert(pair);
        }
    }
    let (mut host_rng, mut volunteer_rng, mut volunteer2_rng) = (entropy(11), entropy(151), entropy(171));
    let (mut guest_rng, mut guest2_rng) = (entropy(81), entropy(91));
    advance(&fabric, began, 0);
    let activity = VolunteerActivity { opted_in: true, allow_new: true, ..VolunteerActivity::default() };
    let mut volunteers =
        [worker(&fabric, VOLUNTEER, 0, &mut volunteer_rng), worker(&fabric, VOLUNTEER2, 0, &mut volunteer2_rng)];
    let host_start = (0..6_000)
        .step_by(STEP as usize)
        .find(|&now| {
            advance(&fabric, began, now);
            volunteers[0].volunteer_service(now, activity, &mut volunteer_rng).unwrap();
            turn(&mut volunteers[0], now, &mut volunteer_rng);
            volunteers[1].volunteer_service(now, activity, &mut volunteer2_rng).unwrap();
            turn(&mut volunteers[1], now, &mut volunteer2_rng);
            let wire = fabric.lock().unwrap();
            [VOLUNTEER, VOLUNTEER2].iter().all(|&seat| {
                (0..CANDIDATES as u8)
                    .any(|ordinal| wire.record_exists(super::super::volunteer_discovery::directory(ordinal), seat))
            })
        })
        .expect("both volunteers publish a directory entry");
    let mut host = worker(&fabric, HOST, host_start, &mut host_rng);
    let start = host_start + 2 * STEP;
    advance(&fabric, began, start);
    let mut guests = [
        (worker(&fabric, GUEST, start, &mut guest_rng), VOLUNTEER, None),
        (worker(&fabric, GUEST2, start, &mut guest2_rng), VOLUNTEER2, None),
    ];
    for now in (start..start + VOLUNTEER_STAGE_MS + JOIN_WINDOW_MS).step_by(STEP as usize) {
        advance(&fabric, began, now);
        turn(&mut host, now, &mut host_rng);
        volunteers[0].volunteer_service(now, activity, &mut volunteer_rng).unwrap();
        turn(&mut volunteers[0], now, &mut volunteer_rng);
        volunteers[1].volunteer_service(now, activity, &mut volunteer2_rng).unwrap();
        turn(&mut volunteers[1], now, &mut volunteer2_rng);
        turn(&mut guests[0].0, now, &mut guest_rng);
        turn(&mut guests[1].0, now, &mut guest2_rng);
        for (guest, through, joined) in &mut guests {
            if joined.is_some() {
                continue;
            }
            let Some(handoff) = guest.take_handoff() else { continue };
            let mut admitted = handoff.authenticated;
            assert!(admitted.admission_tunneled(), "through a volunteer");
            let attach = host.next_outside_attachment(now).expect("its outside attachment");
            let proof = admitted.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
            assert!(host.verify_outside_attach(attach.seat, now, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof)));
            assert!(host.commit_outside(attach.seat, now));
            let mut endpoint = admitted.take_admission_endpoint().unwrap();
            let (mut sealed, payload) = ([0; ADMISSION_WIRE_MAX], [0x31; 16]);
            let (to, _) = endpoint.seal(now, &payload, &mut sealed).unwrap();
            assert_eq!(to, actor(*through), "each through the volunteer it reaches");
            *joined = Some(now - start);
        }
        if guests.iter().all(|(_, _, joined)| joined.is_some()) {
            break;
        }
    }
    let joined = guests.each_ref().map(|(_, _, joined)| *joined);
    let wire = fabric.lock().unwrap();
    assert!(
        joined.iter().all(Option::is_some),
        "both players must be in: joined after {joined:?} ms; restricted drops {:?}; N1 {} / N2 {}",
        wire.restricted_drops,
        guests[0].0.outside_view(),
        guests[1].0.outside_view(),
    );
}

/// Ruling 1407: a lane exists only while a player needs it. A lane whose visit is over (the player went away before
/// it attached, or its seat ended) is given up: it must not stay registered with that volunteer for ever and count
/// against the room's lanes, or a room that has seen a few such players takes no new volunteer any more.
#[test]
fn a_lane_whose_visit_is_over_is_given_up() {
    let began = Instant::now();
    let _restore = RestoreClock;
    let fabric = new_fabric(false, false);
    let (mut host_rng, mut volunteer_rng, mut guest_rng) = (entropy(11), entropy(151), entropy(81));
    advance(&fabric, began, 0);
    let activity = VolunteerActivity { opted_in: true, allow_new: true, ..VolunteerActivity::default() };
    let mut volunteer = worker(&fabric, VOLUNTEER, 0, &mut volunteer_rng);
    let host_start = (0..6_000)
        .step_by(STEP as usize)
        .find(|&now| {
            advance(&fabric, began, now);
            volunteer.volunteer_service(now, activity, &mut volunteer_rng).unwrap();
            turn(&mut volunteer, now, &mut volunteer_rng);
            let wire = fabric.lock().unwrap();
            (0..CANDIDATES as u8)
                .any(|ordinal| wire.record_exists(super::super::volunteer_discovery::directory(ordinal), VOLUNTEER))
        })
        .expect("the volunteer publishes its directory entry");
    let mut host = worker(&fabric, HOST, host_start, &mut host_rng);
    let start = host_start + 2 * STEP;
    advance(&fabric, began, start);
    let mut guest = worker(&fabric, GUEST, start, &mut guest_rng);
    let joined = (start..start + VOLUNTEER_STAGE_MS + JOIN_WINDOW_MS)
        .step_by(STEP as usize)
        .find(|&now| {
            advance(&fabric, began, now);
            turn(&mut host, now, &mut host_rng);
            volunteer.volunteer_service(now, activity, &mut volunteer_rng).unwrap();
            turn(&mut volunteer, now, &mut volunteer_rng);
            turn(&mut guest, now, &mut guest_rng);
            guest.take_handoff().is_some()
        })
        .unwrap_or_else(|| panic!("the player never got in through the volunteer: {}", guest.outside_view()));
    assert_eq!(host.outside_lanes(), 1, "the lane the player came through");
    // The player goes away before it attaches: its visit ends, and the lane must go with it.
    drop(guest);
    let gone = (joined..joined + 90_000).step_by(STEP as usize).find(|&now| {
        advance(&fabric, began, now);
        turn(&mut host, now, &mut host_rng);
        volunteer.volunteer_service(now, activity, &mut volunteer_rng).unwrap();
        turn(&mut volunteer, now, &mut volunteer_rng);
        host.outside_lanes() == 0
    });
    assert!(gone.is_some(), "the lane stays registered with its volunteer after its visit is over");
}