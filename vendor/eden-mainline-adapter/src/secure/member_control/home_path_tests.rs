use super::*;
use crate::secure::pairs::{ProbeKey, RouteProof};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Path {
    Hub,
    Public,
    Home,
}

struct GuestRoutes {
    observed: SocketAddrV4,
    local: SocketAddrV4,
}

fn no_hairpin_guests() -> [GuestRoutes; 2] {
    // Addresses describe the simulated router only. The fixture opens no sockets.
    let egress = Ipv4Addr::from(0x0b20_0021);
    [
        GuestRoutes {
            observed: SocketAddrV4::new(egress, 40_001),
            local: SocketAddrV4::new(Ipv4Addr::new(192, 168, 50, 11), 30_001),
        },
        GuestRoutes {
            observed: SocketAddrV4::new(egress, 40_002),
            local: SocketAddrV4::new(Ipv4Addr::new(192, 168, 50, 12), 30_002),
        },
    ]
}

fn introduce(pair: PairIdentity, owner: &GuestRoutes, other: &GuestRoutes) -> Introduction {
    let mut candidates = [None; PAIR_CANDIDATES_MAX];
    candidates[0] = Some(other.observed);
    candidates[1] = super::super::local_pair::candidate(
        owner.observed, other.observed, owner.local, other.local,
    ).filter(|candidate| super::super::local_pair::allows(
        *owner.local.ip(), Ipv4Addr::new(255, 255, 255, 0),
        Ipv4Addr::new(192, 168, 50, 1), *candidate,
    ));
    Introduction::new(pair, Zeroizing::new([0x55; 32]), 10_000, candidates).unwrap()
}

fn prove(
    pair: PairIdentity,
    routes: &[GuestRoutes; 2],
    hairpin: bool,
    shared_lan: bool,
    home_arrives_first: bool,
) -> Path {
    let [a, b] = routes;
    let introduction = introduce(pair, a, b);
    let mut initiator = RouteProof::new(
        ProbeKey::new(pair, pair.members[0], &introduction.secret, 10_000).unwrap(),
        [0x12; 16],
        10_000,
    ).unwrap();
    let mut responder = RouteProof::new(
        ProbeKey::new(pair, pair.members[1], &introduction.secret, 10_000).unwrap(),
        [0x34; 16],
        10_000,
    ).unwrap();
    let probe = initiator.probe(0).unwrap();
    // The send order remains the introduction order. Transit can deliver the
    // home copy before the public copy.
    let mut arrivals = introduction.candidates;
    if home_arrives_first {
        arrivals.swap(0, 1);
    }
    for to in arrivals.into_iter().flatten() {
        let (class, from_a, from_b) = if to == b.local && shared_lan {
            (Path::Home, a.local, b.local)
        } else if to == b.observed && hairpin {
            (Path::Public, a.observed, b.observed)
        } else {
            continue;
        };
        let reply = responder.receive(from_a, &probe, 1).unwrap().reply.unwrap();
        let confirm = initiator.receive(from_b, &reply, 2).unwrap().reply.unwrap();
        let final_ack = responder.receive(from_a, &confirm, 3).unwrap().reply.unwrap();
        initiator.receive(from_b, &final_ack, 4).unwrap();
        assert!(initiator.route() == Some(from_b) && responder.route() == Some(from_a));
        return class;
    }
    Path::Hub
}

fn pair() -> PairIdentity {
    PairIdentity {
        room: [1; 16],
        pair: [2; 16],
        coordinator_generation: 1,
        roster_generation: 2,
        members: [[3; 16], [4; 16]],
    }
}

#[test]
fn sh1_two_members_behind_one_non_looping_router_prove_the_home_path() {
    assert_eq!(prove(pair(), &no_hairpin_guests(), false, true, false), Path::Home);
}

#[test]
fn sh1_working_public_path_and_separate_lans_keep_their_classes() {
    assert_eq!(prove(pair(), &no_hairpin_guests(), true, true, false), Path::Public);
    assert_eq!(prove(pair(), &no_hairpin_guests(), false, false, false), Path::Hub);
}

#[test]
fn sh1_hairpin_and_home_can_complete_in_either_order() {
    let routes = no_hairpin_guests();
    assert_eq!(prove(pair(), &routes, true, true, false), Path::Public);
    assert_eq!(prove(pair(), &routes, true, true, true), Path::Home);
}

#[test]
fn sh1_introductions_with_different_egress_or_no_eligible_report_keep_their_bytes() {
    let [mut a, mut b] = no_hairpin_guests();
    let legacy_bytes = |peer: SocketAddrV4| {
        let mut candidates = [None; PAIR_CANDIDATES_MAX];
        candidates[0] = Some(peer);
        Introduction::new(pair(), Zeroizing::new([0x55; 32]), 10_000, candidates).unwrap().encode()
    };
    b.observed.set_ip(Ipv4Addr::from(0x0b20_0022));
    assert!(introduce(pair(), &a, &b).encode() == legacy_bytes(b.observed));

    // The coordinator is in the same house as one member, so it sees that
    // member's private tuple. The outside member still receives it in slot 0.
    a.observed = a.local;
    assert!(introduce(pair(), &a, &b).encode() == legacy_bytes(b.observed));
    assert!(introduce(pair(), &b, &a).encode() == legacy_bytes(a.observed));

    // An older guest has no report while its observed tuple remains public.
    a.observed.set_ip(*b.observed.ip());
    a.local.set_port(0);
    assert!(introduce(pair(), &a, &b).encode() == legacy_bytes(b.observed));
}
