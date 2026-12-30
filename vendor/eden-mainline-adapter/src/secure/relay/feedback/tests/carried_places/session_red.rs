//! Batch 2 (DESIGN-paths.md rev 3, Ruling 1366): red cases at the helper's forwarder.
//! Each test states the design rule it holds and fails today for that reason.
use super::*;

/// DESIGN §1 hard ceiling: four live paths per helper; the count is otherwise the byte account's.
const LIVE_PATHS_MAX: usize = 4;

/// Case a: a join beside two needed routes and one latency detour, all within the helper's bytes
/// (RESTRICTIONS row 11; batch 1's ROUTE_PLACES = 4 makes it green).
#[test]
fn a_third_route_fits_beside_a_join_and_two_needed_routes_when_the_bytes_fit() {
    let mut fixture = Fixture::new();
    let mut tunnel = fixture.tunnel();
    let creator_pair = fixture.grant([CHAIR, NEWCOMER], true).expect("first needed route");
    let third_pair = fixture.grant([A, NEWCOMER], true).expect("second needed route");
    let detour = fixture.grant([B, NEWCOMER], false);
    assert!(detour.is_some(), "an optional detour takes a third place while the bytes fit (ceiling {LIVE_PATHS_MAX})");
    let detour = detour.unwrap();
    assert!(fixture.stands(creator_pair, [CHAIR, NEWCOMER]) && fixture.stands(third_pair, [A, NEWCOMER]));

    // At the window cap the optional detour's copies are refused first; the needed routes and the
    // join's control still pass.
    let mut detour_refused = false;
    for _ in 0..10_000 {
        let (sent, _) = fixture.through_route(2, 0, 400, NOW);
        within_limits(&fixture, NOW);
        if !sent {
            detour_refused = true;
            break;
        }
    }
    assert!(detour_refused, "the detour fills the window and is then refused");
    // The needed routes' shares at a full window are batch 1's stream_reserve (its own tests).
    let (control, _) = fixture.through_tunnel(&mut tunnel, true, &[0xc1; 64], NOW);
    assert!(control, "the join's control passes");
    assert!(fixture.stands(detour, [B, NEWCOMER]));
}

const LIMIT_BYTES: usize = STREAM_FORWARD_LIMIT as usize;

/// The fixture roster's member count.
fn roster_members(fixture: &Fixture) -> usize {
    fixture.controls[CARRIER].guest.relay_roster().unwrap().members().len()
}

/// The consent (outside) route this member carries.
fn outside_route(fixture: &mut Fixture) {
    permit(&mut fixture.pool, &mut fixture.controls[CARRIER], true);
    fixture.forwarder.set_consent(true);
    let option = RouteOption { relay: C, leg_rtt_ms: [0; 2], spare_bytes_per_second: 1 };
    let slot = fixture.pool.allocate([A, NEWCOMER], &[option], &mut entropy).expect("a consent grant");
    let carrier = &mut fixture.controls[CARRIER];
    let snapshot = consent(&fixture.pool, carrier);
    let mut grant = [0; RELAY_GRANT_BYTES];
    fixture.pool.seal_grant(slot, &mut carrier.hub, &mut grant).unwrap();
    assert!(fixture.forwarder.install(&mut carrier.guest, snapshot, &grant).is_some(), "the outside route stands");
}

/// The nomination, then one Hello; the cookie reply, if any.
fn hello(fixture: &mut Fixture) -> Option<Vec<u8>> {
    let carrier = &mut fixture.controls[CARRIER];
    let term = carrier.hub.admission_scope().unwrap().1;
    let nomination = Nomination {
        op: NominationOp::Publish, term, serial: 1, epoch: 3, remaining_ms: 10_000, discovery: [4; 20],
    };
    let mut wire = [0; 256];
    let len = carrier.hub.seal_admission_nomination(nomination, &mut wire).unwrap();
    assert!(fixture.forwarder.admission_control(&mut carrier.guest, NOW, &wire[..len], |_, _| false));
    let len = encode_datagram(hello_header(), &hello_packet(), &[0; 16], &mut wire).unwrap();
    let mut cookie = None;
    fixture.forwarder.admission_receive(&mut carrier.guest, NOW, (GUEST, &wire[..len]), |_, reply| {
        cookie = Some(reply.to_vec());
        true
    }, |_| false);
    cookie
}

fn hello_packet() -> Vec<u8> {
    let mut context = Context::fresh(3, [9; 16]);
    context.guest_offer |= MEMBER_ADMISSION;
    context.packet(Message::Hello, &[1; 16]).to_vec()
}

fn hello_header() -> Edra {
    Edra { kind: Kind::Hello, nomination: 0, route: [7; 16], sequence: 0, cookie: [0; 8] }
}

/// Case c (RESTRICTIONS row 3) on batch 1's caller figures: a helper whose bytes cannot take the
/// join, with or without any outside route, sends no cookie.
#[test]
fn a_taken_place_sends_no_cookie() {
    let mut fixture = Fixture::new();
    let members = roster_members(&fixture);
    // Caller figures whose join peak alone exceeds the helper's allowance.
    let per_member = LIMIT_BYTES / (members - 1) + 1_000;
    fixture.forwarder.set_peaks(u32::try_from(LIMIT_BYTES / 4).unwrap(), u32::try_from(per_member).unwrap());
    assert!(!fixture.forwarder.fits(members, fixture.forwarder.tunnel_peak(members)), "precondition: the join does not fit");
    assert!(hello(&mut fixture).is_none(), "a helper whose place cannot take the join answers no Hello with a cookie");
}

/// Case b (RESTRICTIONS row 27) on batch 1's API: an own-room join that fits only without the
/// outside route gets a cookie, its returned Hello is refused for want of room, and the outside route
/// is asked back (own room first).
#[test]
fn an_own_room_join_that_does_not_fit_takes_the_outside_route_back() {
    let mut fixture = Fixture::new();
    let members = roster_members(&fixture);
    // Caller figures with: join peak <= allowance < join peak + one pair (the outside route).
    let per_member = LIMIT_BYTES * 8 / 10 / (members - 1);
    fixture.forwarder.set_peaks(u32::try_from(LIMIT_BYTES / 2).unwrap(), u32::try_from(per_member).unwrap());
    outside_route(&mut fixture);
    let peak = fixture.forwarder.tunnel_peak(members);
    assert!(peak <= LIMIT_BYTES && !fixture.forwarder.fits(members, peak), "precondition: fits only without the outside route");
    let cookie = hello(&mut fixture).expect("a cookie when the join would fit without the outside route");
    let cookie = Datagram::decode(&cookie).unwrap();
    let mut wire = [0; 256];
    let returned = Edra { kind: Kind::ReturnedHello, ..cookie.header };
    let len = encode_datagram(returned, &hello_packet(), cookie.tail, &mut wire).unwrap();
    let carrier = &mut fixture.controls[CARRIER];
    assert!(!fixture.forwarder.admission_receive(&mut carrier.guest, NOW + 1, (GUEST, &wire[..len]), |_, _| true, |_| true),
        "the returned Hello is refused for want of room");
    assert!(fixture.forwarder.admission_reclaims_outside(NOW + 1), "the outside route is asked back through its close path");
}
/// Case l (§1 recovery rule): a stranded Essential pair is decided at once with the current evidence,
/// for that pair only, even while another pair would come first in the route step's order.
#[test]
fn a_stranded_pair_is_acted_on_at_once() {
    use crate::secure::relay::RelayRouteEvidence;
    let (mut pool, mut controls, _active) = fixture_with_routing(4, true);
    let now: u64 = 0;
    let delay = [0, 12, 47, 18];
    let path = [[0, 0, 0, 0], [0, 0, 90, 10], [0, 90, 0, 12], [0, 10, 12, 0]];
    for (index, control) in controls.iter_mut().enumerate() {
        let own = index + 1;
        let mut legs = [RelayLegSample::default(); MAX_ROOM_MEMBERS];
        for (other, &rtt) in path[own].iter().enumerate() {
            if rtt != 0 { legs[other].srtt_ms = rtt + delay[other]; }
        }
        let mut wire = [0; ROUTE_REPORT_V2_BYTES];
        assert_eq!(control.guest.seal_route_report_v2(pool.consent(), legs, 2_048, delay[own], now, now, &mut wire), Some(wire.len()));
        assert!(pool.accept_route_report_v2(&mut control.hub, &wire, now));
    }
    // A and B have no direct route; both reach C.
    let mut stranded = RelayRouteEvidence { roster_generation: 4, capable: 0b1111, ..RelayRouteEvidence::default() };
    stranded.stranded[1] = 1 << 2;
    stranded.stranded[2] = 1 << 1;
    stranded.proved[1] = 1 << 3;
    stranded.proved[2] = 1 << 3;
    stranded.proved[3] = (1 << 1) | (1 << 2);
    let decision = pool.stranded_route_step(&stranded, [B, A], now).expect("decided at once for this pair");
    assert_eq!((decision.endpoints, decision.relay), ([A, B], C));
    assert_eq!(pool.stranded_route_step(&stranded, [A, A], now), None, "not a pair");
    assert_eq!(pool.stranded_route_step(&stranded, [A, [9; 16]], now), None, "not in the roster");
}
