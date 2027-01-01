//! How far a joiner's opening datagrams go: behind one router, behind a second one (a provider's NAT, a box
//! of the provider at home), and with the host's router near by. The distances are those of the CGNAT rig.
use super::*;

struct Path {
    /// Routers from the guest to the last of its own that translates, and to the host's.
    own_end: u32,
    host_at: u32,
    /// The port the internet sees of the guest is not the one its socket has.
    moved: bool,
    /// The guest's own record is in the DHT from this time on: no host finds it before.
    stored_at: u64,
    /// The host's lookups find the guest at this time and every two seconds after it.
    found_at: u64,
}

/// When the guest has joined, and its openings as (time, hops).
fn join(path: Path) -> (Option<u64>, Vec<(u64, u32)>) {
    let public = public_pair();
    let wire = Arc::new(Mutex::new(Wire {
        at: public.map(|at| vec![at]), from: public.map(Some), outside_first_moves_the_port: true,
        own_routers_end: path.own_end, host_router_at: path.host_at, ..Wire::default()
    }));
    let mut entropy = entropy();
    let mut host = room(&wire, 0, public[0].port(), None, &mut entropy);
    let own = if path.moved { public[1].port() - 20_000 } else { public[1].port() };
    let mut guest = room(&wire, 1, own, None, &mut entropy);
    assert!(guest.let_host_go_first(6_000, Some(2)));
    guest.observe(&RendezvousEvent {
        observed: Some(public[1]), address: Some(SocketAddrV4::new(Ipv4Addr::new(51, 22, 1, 1), 6_881)), ..RendezvousEvent::default()
    }, 1).unwrap();
    let epoch = guest.current.epoch();
    let mut joined = None;
    for now in (10..JOIN_WINDOW_MS).step_by(10) {
        wire.lock().unwrap().now = now;
        if now == path.stored_at { guest.dht.0.fixture_ack(guest.routes.main.into(), guest.generation); }
        if now % 2_000 == 10 { guest.offer(public[0], epoch, now); }
        if now >= path.found_at && (now - path.found_at).is_multiple_of(2_000) { host.offer(public[1], epoch, now); }
        guest.tick(UTC, now, &mut entropy).unwrap();
        host.tick(UTC, now, &mut entropy).unwrap();
        if guest.progress().handoff_ready { joined = Some(now); break; }
    }
    let openings = wire.lock().unwrap().openings.iter().map(|&(at, _, hops)| (at, hops)).collect();
    (joined, openings)
}

/// Two customers of one provider: the host's router is the third or fourth from the guest. An opening
/// that reaches it is the fault the order repairs (ports rig: 0 of 50 with four hops).
#[test]
fn a_joiner_behind_one_router_opens_it_without_reaching_a_host_near_by() {
    for (host_at, found_at) in [(4, 300), (4, 1_000), (4, 2_000), (3, 300), (3, 1_000)] {
        let (joined, openings) = join(Path { own_end: 1, host_at, moved: false, stored_at: 10, found_at });
        assert!(joined.is_some_and(|at| at < found_at + 700), "host_at={host_at} found_at={found_at} {joined:?} {openings:?}");
    }
}

/// A provider's NAT gives the guest a port of its own choice. The openings get past a near one at once and past one some
/// routers further away later, so the host's Ready comes in.
#[test]
fn a_joiner_behind_a_providers_nat_opens_that_one_too() {
    for own_end in 2..=7 {
        for (stored_at, found_at) in [(10, 300), (10, 1_000), (1_060, 1_100), (1_060, 1_700)] {
            let (joined, openings) = join(Path { own_end, host_at: own_end + 7, moved: true, stored_at, found_at });
            let opened = if own_end < 4 { found_at } else { stored_at + 2_100 };
            assert!(joined.is_some_and(|at| at < opened + 1_300), "own_end={own_end} found_at={found_at} {joined:?} {openings:?}");
            assert!(openings.iter().all(|&(at, hops)| hops == if at < stored_at { 2 } else if at < stored_at + 2_100 { 4 } else { 8 }), "{openings:?}");
            assert!(openings.len() <= 8, "{openings:?}");
        }
    }
}

/// The host near by once more, and a guest whose router changes the port: a host that finds it in the usual time is heard.
#[test]
fn a_joiner_with_another_port_outside_does_not_reach_a_host_near_by_either() {
    for (host_at, found_at) in [(5, 300), (5, 1_000), (5, 2_000)] {
        let (joined, openings) = join(Path { own_end: 1, host_at, moved: true, stored_at: 10, found_at });
        assert!(joined.is_some_and(|at| at < found_at + 700), "host_at={host_at} found_at={found_at} {joined:?} {openings:?}");
    }
}

/// Two routers at home that keep the port (a provider's box and the player's own behind it).
#[test]
fn a_joiner_behind_two_routers_at_home_opens_both() {
    for found_at in [300, 1_000, 1_500] {
        let (joined, openings) = join(Path { own_end: 2, host_at: 10, moved: false, stored_at: 10, found_at });
        assert!(joined.is_some_and(|at| at < 2_500), "found_at={found_at} {joined:?} {openings:?}");
    }
}

/// Where no opening gets through (a provider's NAT far away), nothing is lost but the wait, and the number of
/// datagrams has an end.
#[test]
fn a_router_too_far_for_the_openings_costs_the_wait_and_no_more() {
    for (own_end, moved) in [(14, false), (14, true)] {
        let (joined, openings) = join(Path { own_end, host_at: 20, moved, stored_at: 10, found_at: 1_000 });
        assert!(joined.is_some_and(|at| (6_000..6_700).contains(&at)), "moved={moved} {joined:?} {openings:?}");
        assert!(openings.len() <= 11 && openings.windows(2).all(|pair| pair[0].1 < pair[1].1 || pair[0].1 == pair[1].1 && pair[1].0 >= pair[0].0 + 600), "{openings:?}");
    }
}