//! Ruling 1385 (operator, 12-29): "The party who can't connect should just find a volunteer who can connect to the
//! room maker." The creator keeps its two lanes with volunteers of its own choice. A newcomer that reaches neither
//! picks a volunteer from the public directory; that volunteer announces itself for the room, the creator finds it
//! and registers a lane with it, and the newcomer comes in through it, inside one join window.
use super::*;

const V1: usize = VOLUNTEER;
const V2: usize = VOLUNTEER2;
/// The third volunteer (an actor that is an ordinary seat in other tests).
const V3: usize = SEATED_MEMBER;

type Rng = Box<dyn FnMut(&mut [u8]) -> io::Result<()>>;

fn rng(seed: u8) -> Rng {
    let mut source = entropy(seed);
    Box::new(move |out: &mut [u8]| source.fill(out))
}

struct Room {
    fabric: Arc<Mutex<Fabric>>,
    began: Instant,
    host: Box<SecureRendezvous>,
    host_rng: Rng,
    volunteers: Vec<(usize, Box<SecureRendezvous>, Rng)>,
    readiness: [u8; 20],
    /// The newcomer's outside join, once a second, for diagnostics.
    views: Vec<String>,
}

impl Room {
    fn tick(&mut self, now: u64) {
        advance(&self.fabric, self.began, now);
        turn(&mut self.host, now, &mut self.host_rng);
        // As a product: the volunteer service on every worker pass.
        let activity = VolunteerActivity { opted_in: true, allow_new: true, ..VolunteerActivity::default() };
        for (_, volunteer, rng) in &mut self.volunteers {
            volunteer.volunteer_service(now, activity, rng).unwrap();
            turn(volunteer, now, rng);
        }
    }
}

/// Three volunteers publish in the directory; the creator opens its room and registers its two idle lanes. The
/// volunteer it did not pick, and the time.
fn open_room() -> (Room, usize, u64) {
    let began = Instant::now();
    let fabric = new_fabric(false, false);
    {
        let mut wire = fabric.lock().unwrap();
        wire.second_pair = true;
        wire.third_volunteer = true;
    }
    advance(&fabric, began, 0);
    let activity = VolunteerActivity { opted_in: true, allow_new: true, ..VolunteerActivity::default() };
    let mut volunteers = [(V1, 151), (V2, 171), (V3, 191)]
        .map(|(seat, seed)| {
            let mut rng = rng(seed);
            let mut worker = worker(&fabric, seat, 0, &mut rng);
            worker.volunteer_service(0, activity, &mut rng).unwrap();
            (seat, worker, rng)
        })
        .into_iter()
        .collect::<Vec<_>>();
    let host_start = (0..6_000)
        .step_by(STEP as usize)
        .find(|&now| {
            advance(&fabric, began, now);
            for (_, volunteer, rng) in &mut volunteers {
                turn(volunteer, now, rng);
            }
            let wire = fabric.lock().unwrap();
            [V1, V2, V3].iter().all(|&seat| {
                (0..CANDIDATES as u8).any(|ordinal| wire.record_exists(super::super::volunteer_discovery::directory(ordinal), seat))
            })
        })
        .expect("three volunteers publish a directory entry");
    let mut host_rng = rng(11);
    let host = worker(&fabric, HOST, host_start, &mut host_rng);
    let readiness = readiness_id(host.current.volunteer_readiness_seed());
    fabric.lock().unwrap().readiness = Some(readiness);
    let mut room = Room { fabric, began, host, host_rng, volunteers, readiness, views: Vec::new() };
    // Ruling 1407: the creator keeps no volunteer; any one of the three is the newcomer's own pick.
    room.tick(host_start);
    (room, V3, host_start + STEP)
}

/// A newcomer that reaches only `reach` among the volunteers (and not the creator) joins: the time it took.
fn join_through(room: &mut Room, actor_index: usize, reach: usize, start: u64, seed: u8) -> Option<u64> {
    {
        let mut wire = room.fabric.lock().unwrap();
        for seat in [V1, V2, V3].into_iter().filter(|&seat| seat != reach) {
            wire.pair_blocked.insert((actor_index, seat));
        }
    }
    advance(&room.fabric, room.began, start);
    let mut guest_rng = rng(seed);
    let mut guest = worker(&room.fabric, actor_index, start, &mut guest_rng);
    let joined = (start..start + JOIN_WINDOW_MS + VOLUNTEER_STAGE_MS).step_by(STEP as usize).find_map(|now| {
        room.tick(now);
        turn(&mut guest, now, &mut guest_rng);
        if (now - start).is_multiple_of(1_000) {
            room.views.push(format!("{} ms: {}", now - start, guest.outside_view()));
        }
        guest.take_handoff().map(|handoff| (now, handoff.authenticated))
    });
    let (now, admitted) = joined?;
    assert!(admitted.admission_tunneled(), "through a volunteer");
    let attach = room.host.next_outside_attachment(now).expect("its outside attachment");
    let proof = admitted.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
    assert!(room.host.verify_outside_attach(attach.seat, now, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof)));
    assert!(room.host.commit_outside(attach.seat, now));
    Some(now - start)
}

/// Test (a): the newcomer reaches neither of the creator's two volunteers, only a third one from the directory. It
/// comes in through that one inside its join window.
#[test]
fn a_newcomer_that_reaches_no_creator_picked_volunteer_joins_through_its_own() {
    let _restore = RestoreClock;
    let (mut room, free, start) = open_room();
    let took = join_through(&mut room, GUEST, free, start, 81);
    let wire = room.fabric.lock().unwrap();
    assert!(
        took.is_some(),
        "the newcomer never joined through its own volunteer (actor {free}); readiness published by {:?}; \
         volunteer join packets {}; wanted announced by it {}; delivered guest->it {:?}, it->guest {:?}, \
         creator->it {:?}, it->creator {:?}",
        [V1, V2, V3].into_iter().filter(|&seat| wire.record_exists(room.readiness, seat)).collect::<Vec<_>>(),
        wire.volunteer_join_packets,
        wire.record_exists(crate::secure::volunteer_ticket::wanted_id(room.readiness), free),
        wire.delivered.get(&(GUEST, free)), wire.delivered.get(&(free, GUEST)),
        wire.delivered.get(&(HOST, free)), wire.delivered.get(&(free, HOST)),
    );
}

/// Rig co14n: the same over a DHT that answers late (500 ms per reply, as a real one). The newcomer must not need a
/// fresh readiness lookup between the volunteers it passes; it still comes in inside its join window.
#[test]
fn a_newcomer_reaches_its_own_volunteer_in_time_over_a_slow_dht() {
    let _restore = RestoreClock;
    let (mut room, free, start) = open_room();
    room.fabric.lock().unwrap().dht_delay = 500;
    let took = join_through(&mut room, GUEST, free, start, 81);
    let wire = room.fabric.lock().unwrap();
    let at = |a: usize, b: usize| wire.first_at.get(&(a, b)).map(|t| t.saturating_sub(start));
    assert!(
        took.is_some(),
        "over a slow DHT the newcomer never joined through its own volunteer (actor {free}): guest->it {:?}, \
         it->guest {:?}, creator->it {:?}; outside join {:#?}",
        at(GUEST, free), at(free, GUEST), at(HOST, free), room.views,
    );
}
/// Coordinator (rig co14n): the newcomer's own directory lookups never delay an ordinary direct join. With the
/// creator reachable and a DHT that answers late (500 ms per reply), the direct join's time is the same with the
/// directory step as without it (it starts only after the join's own lookups, in free places).
#[test]
fn an_ordinary_direct_join_is_not_delayed_by_the_directory() {
    let _restore = RestoreClock;
    let (mut room, _, start) = open_room();
    {
        let mut wire = room.fabric.lock().unwrap();
        wire.dht_delay = 500;
        wire.direct = true;
    }
    advance(&room.fabric, room.began, start);
    let mut guest_rng = rng(81);
    let mut guest = worker(&room.fabric, GUEST, start, &mut guest_rng);
    let joined = (start..start + JOIN_WINDOW_MS).step_by(STEP as usize).find_map(|now| {
        room.tick(now);
        turn(&mut guest, now, &mut guest_rng);
        guest.take_handoff().map(|handoff| (now, handoff.authenticated))
    });
    let (now, admitted) = joined.expect("the direct join");
    assert!(!admitted.admission_tunneled(), "direct, not through a volunteer");
    let took = now - start;
    assert!(took < JOIN_WINDOW_MS, "direct join took {took} ms");
}
/// Rig co14n, in its shape: a room of eight (the newcomer's lookups name four creator routes and six members, none of
/// which it reaches), both creator-picked volunteers silent for it, a DHT that answers late (500 ms per reply). The
/// newcomer still comes in through its own volunteer inside one join window.
#[test]
fn co14n_shape_room_of_eight_joins_through_its_own_volunteer() {
    let _restore = RestoreClock;
    let (mut room, free, start) = open_room();
    let extra = (SEATED_ACTORS..SEATED_ACTORS + 3).collect::<Vec<_>>();
    let members = (SEATED_ACTORS + SILENT_ROUTES..SEATED_ACTORS + SILENT_ROUTES + SILENT_MEMBERS).collect::<Vec<_>>();
    advance(&room.fabric, room.began, start);
    let mut probe_rng = rng(81);
    let probe = worker(&room.fabric, GUEST, start, &mut probe_rng);
    {
        let mut wire = room.fabric.lock().unwrap();
        wire.silent = extra.iter().chain(&members).copied().collect();
        let route = probe.current.main_id(Side::Host);
        let nomination = probe.current.member_admission_id();
        let issuers: Vec<_> = wire.seeds.keys().copied().collect();
        for issuer in issuers {
            for &seat in &extra {
                wire.values.entry((issuer, route)).or_default().insert(actor(seat));
            }
            for &seat in &members {
                wire.values.entry((issuer, nomination)).or_default().insert(actor(seat));
            }
        }
        wire.dht_delay = 500;
    }
    drop(probe);
    let took = join_through(&mut room, GUEST, free, start, 81);
    assert!(
        took.is_some_and(|took| took < JOIN_WINDOW_MS + VOLUNTEER_STAGE_MS),
        "in the co14n shape the newcomer never joined through its own volunteer (took {took:?}); outside join {:#?}",
        room.views,
    );
}
/// Ruling 1405, kind 3: the volunteer the newcomer picks itself sits behind a restricted router. It must hear the
/// newcomer although it never sent to it and the creator has nothing to do with it.
#[test]
fn an_own_volunteer_behind_a_restricted_router_carries_the_newcomer() {
    let _restore = RestoreClock;
    let (mut room, free, start) = open_room();
    room.fabric.lock().unwrap().restricted.insert(free);
    let took = join_through(&mut room, GUEST, free, start, 81);
    let wire = room.fabric.lock().unwrap();
    assert!(
        took.is_some(),
        "the newcomer never joined through its own restricted volunteer (its router dropped {:?}); outside join {:#?}",
        wire.restricted_drops.get(&free), room.views,
    );
}
/// Coordinator (12-30), the ordinary blocked player: a newcomer on mobile data or a VPN (symmetric NAT), its own pick
/// behind an address-restricted home router, the creator port-restricted. The volunteer's knock never reaches the
/// newcomer (its DHT mapping takes nothing from the volunteer), so the newcomer passes it once; a later round of
/// the directory asks it again, and that Selector gets in through the hole the knock opened.
#[test]
fn a_symmetric_newcomer_asks_its_restricted_volunteer_again_and_joins() {
    let _restore = RestoreClock;
    let (mut room, free, start) = open_room();
    {
        let mut wire = room.fabric.lock().unwrap();
        wire.restricted.extend([free, HOST, GUEST]);
        wire.symmetric.insert(GUEST);
    }
    let took = join_through(&mut room, GUEST, free, start, 81);
    let wire = room.fabric.lock().unwrap();
    assert!(
        took.is_some(),
        "the symmetric newcomer never joined through its restricted volunteer (its router dropped {:?}); outside \
         join {:#?}",
        wire.restricted_drops.get(&free), room.views,
    );
}

/// Rig R1407b (run 3): the player's table is full and ordinary lookups take the places of its running directory
/// lookups. A lookup that lost its place starts again once one is free (the members' lookups give theirs at the
/// volunteer stage), and the player still finds its volunteer.
#[test]
fn a_directory_lookup_that_loses_its_place_starts_again() {
    let _restore = RestoreClock;
    let (mut room, free, start) = open_room();
    {
        let mut wire = room.fabric.lock().unwrap();
        for seat in [V1, V2, V3].into_iter().filter(|&seat| seat != free) {
            wire.pair_blocked.insert((GUEST, seat));
        }
    }
    advance(&room.fabric, room.began, start);
    let mut guest_rng = rng(81);
    let mut guest = worker(&room.fabric, GUEST, start, &mut guest_rng);
    let (mut filled, mut seen_at) = (None, None);
    let joined = (start..start + JOIN_WINDOW_MS + VOLUNTEER_STAGE_MS).step_by(STEP as usize).find_map(|now| {
        room.tick(now);
        turn(&mut guest, now, &mut guest_rng);
        if guest.progress().peer_record_seen {
            seen_at.get_or_insert(now);
        }
        // A few passes after the record was seen, when its directory lookups run.
        if filled.is_none() && seen_at.is_some_and(|at| now >= at + 3 * STEP) {
            // Fill every place: each ordinary lookup past the last free place takes an outside lookup's place.
            let generation = guest.generation;
            filled = Some((now, (0..64u8).take_while(|i| guest.dht.lookup([0xA0 ^ i; 20], generation)).count()));
        }
        // Two seconds later the ordinary lookups that took the places are gone again.
        if let Some((at, count)) = filled.filter(|(at, _)| now == at + 2_000) {
            let _ = at;
            for i in 0..count as u8 {
                guest.dht.0.stop_target([0xA0 ^ i; 20].into(), guest.generation);
            }
        }
        guest.take_handoff().map(|_| now - start)
    });
    assert!(
        joined.is_some(),
        "the player never found its volunteer after its directory lookups lost their places (filled {filled:?}); {}",
        guest.outside_view(),
    );
}

/// Rig R1407b, the creator's side: ordinary lookups fill the creator's table and take the place of its wanted(room)
/// lookup; once they are gone, that lookup starts again and the player's own volunteer is still registered.
#[test]
fn the_creators_wanted_lookup_that_loses_its_place_starts_again() {
    let _restore = RestoreClock;
    let (mut room, free, start) = open_room();
    let generation = room.host.generation;
    let fillers = (0..64u8).take_while(|i| room.host.dht.lookup([0xC0 ^ i; 20], generation)).count();
    room.tick(start);
    for i in 0..fillers as u8 {
        room.host.dht.0.stop_target([0xC0 ^ i; 20].into(), generation);
    }
    let took = join_through(&mut room, GUEST, free, start + STEP, 81);
    assert!(took.is_some(), "the creator never found the player's volunteer after its lookup lost its place (filled {fillers})");
}
