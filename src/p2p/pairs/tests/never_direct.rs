//! Ruling 835: a guest pair that was never direct gets a participant relay. Rows on the real
//! secure room (`Room::secure_apart`): the pair's direct datagrams are lost both ways from
//! before its introduction. Its first proof cannot complete by the introduction's deadline,
//! it gives the direct route up with the ordinary FALLBACK on the host path, and from there it
//! is a fallen pair: the hub's own observation strands it, the coordinator collects (EDAE
//! 9/10) and grants under the existing rules, and the adapter's recovery schedule keeps
//! trying the direct path. Every step carries game traffic on every guest pair, runs each
//! member's relay turn and forwarding turn, its worker pass and the host's announce pass.

use super::release::coordinator_mut;
use super::*;

/// Game traffic: every room packet sent, per (from, to), in order. Payloads are unique.
#[derive(Default)]
struct Traffic {
    sent: Vec<((usize, usize), Vec<u8>)>,
    n: u32,
}

/// Every ordered pair of the room's guests.
fn directions(guests: usize) -> Vec<(usize, usize)> {
    (0..guests).flat_map(|a| (0..guests).filter(move |b| *b != a).map(move |b| (a, b))).collect()
}

/// One step of `ms`: the members' game packets (each direction once when `send`), then every
/// member's relay turn and forwarding turn, its worker pass, and the host's announce pass.
fn step(room: &mut Room, traffic: &mut Traffic, ms: u64, send: bool) {
    room.now += ms;
    let now = room.now;
    coordinator_mut(room).at(now);
    if send {
        for (from, to) in directions(room.members.len()) {
            traffic.n += 1;
            let packet = room.packet(from, to, &traffic.n.to_be_bytes());
            assert!(room.send(from, &packet), "every game packet is taken");
            traffic.sent.push(((from, to), packet));
        }
    }
    // A real worker passes every few ms; a step stands for several, so what a relay forwards
    // and the acknowledgement it carries back arrive within the step, as they would.
    relay_rounds(room);
    room.pass();
    relay_rounds(room);
    room.announce();
}

/// Every member's relay turn and forwarding turn, three rounds at this moment.
fn relay_rounds(room: &mut Room) {
    for _ in 0..3 {
        for at in 0..room.members.len() {
            let (_, taken) = room.relay_turn(at, true);
            room.deliver(at, taken);
            let (now, mut sent) = (room.now, Vec::new());
            room.members[at].pairs.forward_transit(now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
            room.deliver(at, sent);
        }
    }
}

/// Steps without new game packets, so whatever is in flight arrives.
fn drain(room: &mut Room, traffic: &mut Traffic) {
    for _ in 0..10 { step(room, traffic, 100, false); }
}

/// Every member got exactly the packets sent to it by each other member, once and in order.
fn intact(room: &Room, traffic: &Traffic) {
    for (from, to) in directions(room.members.len()) {
        let sent: Vec<&Vec<u8>> = traffic.sent.iter().filter(|(way, _)| *way == (from, to)).map(|(_, packet)| packet).collect();
        let got: Vec<&Vec<u8>> = room.members[to].got.iter().filter(|got| sent.contains(got)).collect();
        assert_eq!(got.len(), sent.len(), "{from}->{to}: nothing lost or duplicated");
        assert_eq!(got, sent, "{from}->{to}: in order");
    }
}

fn link(room: &Room, at: usize, far: usize) -> &Link {
    let far = room.members[far].id;
    room.members[at].pairs.links.iter().find(|link| link.member == far).unwrap()
}

fn direct_both_ways(room: &Room, at: usize, far: usize) -> bool {
    let link = link(room, at, far);
    !link.ended && link.direct && link.inbound
}

fn roster_index(room: &Room, at: usize) -> usize {
    room.members[0].pairs.roster.unwrap().members().binary_search(&room.members[at].id).unwrap()
}

/// The hub's own state of the pair: (fallen, stranded).
fn hub_state(room: &Room, a: usize, b: usize) -> (bool, bool) {
    let routes = room.coordinator().routes();
    let (i, j) = (roster_index(room, a), roster_index(room, b));
    let bit = |rows: &[u8; 8]| rows[i] & (1 << j) != 0 && rows[j] & (1 << i) != 0;
    (bit(&routes.fallen), bit(&routes.evidence.stranded))
}

fn collections(room: &Room) -> u32 { room.coordinator().routes().collections }

fn grants(room: &Room) -> usize { room.coordinator().granted().count() }

fn nonce(room: &Room, at: usize) -> Nonce {
    room.members[at].pairs.participant.as_deref().map_or([0; 16], |party| party.nonces()[0])
}

/// The member's relay consent row, taken by the coordinator on its next pass.
fn row(room: &mut Room, at: usize, on: bool) {
    room.members[at].pairs.relay_consent(on);
    let (_, taken) = room.relay_turn(at, true);
    room.deliver(at, taken);
}

/// Steps with traffic until `done`, at most `limit` ms. The time it took.
fn until(room: &mut Room, traffic: &mut Traffic, ms: u64, limit: u64, done: &mut dyn FnMut(&mut Room) -> bool) -> u64 {
    let start = room.now;
    while !done(room) {
        assert!(room.now - start < limit, "not within {limit} ms");
        step(room, traffic, ms, true);
    }
    room.now - start
}

/// Recovery sends of member `at` in [from, to).
fn recoveries(room: &Room, at: usize, from: u64, to: u64) -> usize {
    room.recoveries.iter().filter(|(when, who)| *who == at && (from..to).contains(when)).count()
}

/// A four-seat room, B–D blocked from the start, C's row as given; game traffic until B–D gave
/// its direct route up (just after the first proof's deadline). The deadline.
fn blocked_b_d(c_consents: bool, traffic: &mut Traffic) -> (Room, u64) {
    let mut room = Room::secure_apart(3, &[(B, D)]);
    if c_consents { row(&mut room, C, true); }
    let (one, other) = (link(&room, B, D).proof_until, link(&room, D, B).proof_until);
    let deadline = one.max(other);
    // Until the first proof's deadline: never marked, the pair carried by the hub.
    while room.now + 100 < one.min(other) {
        step(&mut room, traffic, 100, true);
        assert!(!link(&room, B, D).ended && !link(&room, D, B).ended, "nothing before the deadline");
        assert_eq!(hub_state(&room, B, D), (false, false));
    }
    assert_eq!(collections(&room), 0);
    assert!(direct_both_ways(&room, B, C) && direct_both_ways(&room, C, D), "C's legs are direct");
    // The first pass at the deadline gives the route up; the hub sees the FALLBACK, and the
    // next game data it carries strands the pair.
    until(&mut room, traffic, 100, 1_000, &mut |room| link(room, B, D).ended && link(room, D, B).ended);
    assert!(room.now.saturating_sub(deadline) <= 200, "one pass after the deadline");
    step(&mut room, traffic, 100, true);
    assert_eq!(hub_state(&room, B, D), (true, true));
    (room, deadline)
}

/// Row (a): a consenting member with direct legs to both ends is granted, packets go through
/// it both ways, and the game gets everything once and in order.
fn relayed(traffic: &mut Traffic) -> (Room, u64) {
    let (mut room, deadline) = blocked_b_d(true, traffic);
    let took = until(&mut room, traffic, 100, 5_000, &mut |room| {
        grants(room) == 1 && [B, D].iter().all(|at| room.members[*at].pairs.participant.as_deref_mut().and_then(|party| party.carrier(0)).is_some_and(|carrier| carrier.proved()))
    });
    let granted = room.coordinator().granted().next().copied().unwrap();
    assert_eq!(granted.relay, Some(room.members[C].id), "the consenting third member, never the creator");
    assert_eq!(collections(&room), 1, "one collection for the new stranded pair");
    assert_eq!(room.members[C].pairs.relaying(), 2);
    assert!(nonce(&room, B) != [0; 16] && nonce(&room, B) == nonce(&room, D));
    // Fixture time from the deadline to a proved relay path on both ends.
    assert!(room.now.saturating_sub(deadline) <= 5_000, "relayed {took} ms after the strand");
    // Relayed both ways: once the frames handed over before the relay carried are settled, two
    // seconds of traffic with nothing through the host.
    for _ in 0..10 { step(&mut room, traffic, 100, true); }
    let acks = |room: &Room| [(B, D), (D, B)].map(|(at, far)| { let counts = &link(room, at, far).trace.counts; (counts.ack_out_hub, counts.ack_out_relay) });
    let (forwarded, before) = (room.forwarded, acks(&room));
    for _ in 0..20 { step(&mut room, traffic, 100, true); }
    assert_eq!(room.forwarded, forwarded, "no pair frame through the host while relayed; ACKs (hub, relay) {:?} -> {:?}", before, acks(&room));
    drain(&mut room, traffic);
    intact(&room, traffic);
    assert!(link(&room, B, D).ended && link(&room, D, B).ended, "still not direct");
    assert!(room.retired.is_empty() && room.ended.is_empty());
    (room, deadline)
}

#[test]
fn a_never_direct_pair_is_relayed_by_a_consenting_member_and_the_game_gets_everything_once_in_order() {
    let mut traffic = Traffic::default();
    relayed(&mut traffic);
}

/// Row (b): nobody consents. The pair stays on the hub: no collection, no grant, and its
/// direct-path recovery stays inside the core's schedule (fast openings, then at most six
/// sends in any 60 s).
#[test]
fn without_a_consenting_member_the_never_direct_pair_stays_on_the_hub_and_probes_only_on_schedule() {
    let mut traffic = Traffic::default();
    let (mut room, deadline) = blocked_b_d(false, &mut traffic);
    let end = deadline + 4 * 60_000;
    while room.now < end { step(&mut room, &mut traffic, 200, true); }
    drain(&mut room, &mut traffic);
    assert_eq!((collections(&room), grants(&room)), (0, 0));
    assert!(room.coordinator().routes().asking().is_none());
    assert!((0..3).all(|at| nonce(&room, at) == [0; 16]));
    intact(&room, &traffic);
    // Only B–D recovers (every other leg is direct): B's and D's recovery sends are its.
    assert_eq!(recoveries(&room, C, 0, end), 0);
    for at in [B, D] {
        let total = recoveries(&room, at, 0, end);
        assert!(total > 0 && total <= 12 + 6 * 5, "{total} recovery sends");
        // Past the fast phase: at most six in any rolling minute.
        for from in (deadline + 60_000..end - 60_000).step_by(1_000) {
            assert!(recoveries(&room, at, from, from + 60_000) <= 6);
        }
    }
    assert!(room.retired.is_empty() && room.ended.is_empty());
}

/// Row (c): the relay's consent turned Off mid-relay releases the grant everywhere and the
/// pair is carried by the hub again, nothing lost.
#[test]
fn consent_off_mid_relay_releases_the_grant_and_the_hub_carries_the_never_direct_pair() {
    let mut traffic = Traffic::default();
    let (mut room, _) = relayed(&mut traffic);
    let slot = room.coordinator().granted().next().unwrap().slot;
    row(&mut room, C, false);
    assert_eq!(room.members[C].pairs.relaying(), 0, "Off ends forwarding at once");
    let forwarded = room.forwarded;
    for _ in 0..10 { step(&mut room, &mut traffic, 100, true); }
    assert_eq!(grants(&room), 0);
    assert_eq!(room.coordinator().pool().allocation_serial(slot), None);
    assert_eq!((nonce(&room, B), nonce(&room, D)), ([0; 16], [0; 16]));
    assert!(room.forwarded > forwarded, "the hub carries the pair again");
    // No candidate left: nothing more is asked while the pair stays on the hub.
    let asked = collections(&room);
    for _ in 0..50 { step(&mut room, &mut traffic, 100, true); }
    assert_eq!((collections(&room), grants(&room)), (asked, 0));
    drain(&mut room, &mut traffic);
    intact(&room, &traffic);
    assert!(room.retired.is_empty() && room.ended.is_empty());
}

/// Row (d): the block lifts. The recovery schedule proves the direct path, the ordered cutover
/// moves the pair to direct, the grant is released, and later flaps return only after a fresh
/// recovery proof.
#[test]
fn when_the_block_lifts_the_never_direct_pair_returns_by_recovery_and_releases_its_grant_without_ping_pong() {
    let mut traffic = Traffic::default();
    let (mut room, _) = relayed(&mut traffic);
    let lifted = room.now;
    room.apart.clear();
    until(&mut room, &mut traffic, 100, 120_000, &mut |room| direct_both_ways(room, B, D) && direct_both_ways(room, D, B));
    assert!(recoveries(&room, B, lifted, room.now) + recoveries(&room, D, lifted, room.now) > 0, "a fresh recovery proof");
    until(&mut room, &mut traffic, 100, 5_000, &mut |room| grants(room) == 0 && nonce(room, B) == [0; 16] && nonce(room, D) == [0; 16]);
    assert_eq!(room.members[C].pairs.relaying(), 0);
    assert_eq!(hub_state(&room, B, D), (false, false), "the hub's ACCEPT ends the fall");
    // Flaps: each loss falls back, and the route comes back only after a recovery send of
    // this pair since that loss, never on its own.
    let (b, d) = (room.members[B].socket, room.members[D].socket);
    let mut returns = 0;
    for _ in 0..3 {
        // A direct spell long enough to count as stable.
        for _ in 0..320 { step(&mut room, &mut traffic, 100, true); }
        assert!(direct_both_ways(&room, B, D));
        room.apart.extend([(b, d), (d, b)]);
        let lost = room.now;
        until(&mut room, &mut traffic, 100, 5_000, &mut |room| link(room, B, D).ended || link(room, D, B).ended);
        for _ in 0..20 {
            step(&mut room, &mut traffic, 100, true);
            assert!(!direct_both_ways(&room, B, D) && !direct_both_ways(&room, D, B), "no return while blocked");
        }
        room.apart.clear();
        until(&mut room, &mut traffic, 100, 120_000, &mut |room| direct_both_ways(room, B, D) && direct_both_ways(room, D, B));
        assert!(recoveries(&room, B, lost, room.now) + recoveries(&room, D, lost, room.now) > 0);
        returns += 1;
    }
    assert_eq!(returns, 3);
    drain(&mut room, &mut traffic);
    intact(&room, &traffic);
    assert!(room.retired.is_empty() && room.ended.is_empty());
}

/// Row (e): three seats. No member can relay (the only other one is the creator): the pair
/// gives its route up at the deadline as before, the hub carries it, nothing is collected.
#[test]
fn in_a_three_seat_room_a_never_direct_pair_stays_on_the_hub_with_nothing_collected() {
    let mut traffic = Traffic::default();
    let mut room = Room::secure_apart(2, &[(0, 1)]);
    row(&mut room, 0, true);
    row(&mut room, 1, true);
    let deadline = link(&room, 0, 1).proof_until;
    while room.now < deadline + 3 * 60_000 { step(&mut room, &mut traffic, 200, true); }
    drain(&mut room, &mut traffic);
    assert!(link(&room, 0, 1).ended && link(&room, 1, 0).ended);
    assert_eq!(hub_state(&room, 0, 1), (true, true));
    assert_eq!((collections(&room), grants(&room)), (0, 0), "only the endpoints consent: no candidate");
    assert!(room.coordinator().routes().asking().is_none());
    intact(&room, &traffic);
    assert!(room.retired.is_empty() && room.ended.is_empty());
}

/// Row (f): capacity 4 and every guest pair never direct, everybody consenting. No leg is
/// proved, so nobody is granted; the room asks one collection for the new stranded pairs, then
/// at most one per steady window while their data crosses the hub, and each member's recovery
/// sends stay inside the core's per-pair schedule.
#[test]
fn a_room_where_every_guest_pair_is_never_direct_keeps_collection_and_probing_inside_the_bound() {
    use crate::p2p::participant::allocate::STEADY_WINDOW_MS;
    let mut traffic = Traffic::default();
    let mut room = Room::secure_apart(3, &[(B, C), (B, D), (C, D)]);
    for at in 0..3 { row(&mut room, at, true); }
    let deadline = link(&room, B, D).proof_until;
    let end = deadline + 5 * 60_000;
    let mut opened = Vec::new();
    while room.now < end {
        let before = collections(&room);
        step(&mut room, &mut traffic, 200, true);
        if collections(&room) != before { opened.push((room.now, collections(&room) - before)); }
    }
    drain(&mut room, &mut traffic);
    assert_eq!(grants(&room), 0, "no proved leg anywhere");
    assert!(opened.iter().all(|(_, n)| *n == 1), "one collection per pass at most");
    assert!(opened[0].0 >= deadline, "nothing before the deadline");
    // The new stranded pairs: one collection. Then one more per steady window, never sooner.
    for pair in opened.windows(2) {
        assert!(pair[1].0 - pair[0].0 >= STEADY_WINDOW_MS, "collections at {:?}", opened);
    }
    assert!(opened.len() as u64 <= 1 + (end - deadline) / STEADY_WINDOW_MS);
    // Recovery: two never-direct links per member; past the fast phase at most six sends per
    // link in any rolling minute.
    for at in 0..3 {
        assert!(recoveries(&room, at, 0, end) <= 2 * (12 + 6 * 6));
        for from in (deadline + 60_000..end - 60_000).step_by(1_000) {
            assert!(recoveries(&room, at, from, from + 60_000) <= 2 * 6);
        }
    }
    intact(&room, &traffic);
    assert!(room.retired.is_empty() && room.ended.is_empty());
}

/// Row (g): a pair whose first proof is only slow (its path opens while the first flight still
/// runs) proves in time and is never marked: no FALLBACK, nothing fallen or stranded at the
/// hub, no collection, and it stays direct past the deadline.
#[test]
fn a_pair_that_is_only_slow_to_prove_is_never_marked() {
    let mut traffic = Traffic::default();
    let mut room = Room::secure_apart(3, &[(B, D)]);
    row(&mut room, C, true);
    let deadline = link(&room, B, D).proof_until;
    let start = room.now;
    // Blocked for the first three seconds of the first flight, then open.
    while room.now < start + 3_000 { step(&mut room, &mut traffic, 100, true); }
    room.apart.clear();
    while room.now < deadline + 30_000 {
        step(&mut room, &mut traffic, 100, true);
        assert!(!link(&room, B, D).ended && !link(&room, D, B).ended, "never given up");
        assert_eq!(hub_state(&room, B, D), (false, false), "never marked");
    }
    assert!(direct_both_ways(&room, B, D) && direct_both_ways(&room, D, B));
    assert_eq!((collections(&room), grants(&room)), (0, 0));
    assert_eq!(recoveries(&room, B, 0, room.now) + recoveries(&room, D, 0, room.now), 0, "no recovery: it never fell back");
    drain(&mut room, &mut traffic);
    intact(&room, &traffic);
}

#[test]
fn expiry_waits_for_cancellation_and_never_fires_on_leave() {
    let mut room = Room::secure_apart(2, &[(0, 1)]);
    let now = link(&room, 0, 1).proof_until.max(link(&room, 1, 0).proof_until);
    let mut sent = 0;
    let mut take = |path: Path<'_>, _: &[u8]| {
        sent += usize::from(matches!(path, Path::Hub(_)));
        true
    };
    let pairs = &mut room.members[0].pairs;
    pairs.begin(now);
    pairs.tick(now, &mut take);
    assert!(!pairs.links[0].ended);
    pairs.end_attempt();
    pairs.tick(now, &mut take);
    assert!(pairs.links[0].ended);
    pairs.tick(now, &mut take);
    let leaving = &mut room.members[1].pairs;
    let _ = leaving.leave();
    leaving.tick(now, &mut take);
    assert!(!leaving.links[0].ended);
    assert_eq!(sent, 1);
}
