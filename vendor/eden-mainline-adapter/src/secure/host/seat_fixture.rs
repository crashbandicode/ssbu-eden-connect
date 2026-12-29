use std::net::Ipv4Addr;

use super::super::wire::{join_group, JoinGroup, Nonce, CURRENT};
use super::super::{Guest, RoomCode, Workspace};
use super::*;

const INCUMBENT: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 10_000);

struct Visit {
    source: SocketAddrV4,
    guest: Guest,
    nonce: Nonce,
}

fn outbound(guest: &mut Guest, now: u64) -> Packet {
    let packet = *guest.outbound(now).expect("guest flight");
    guest.note_sent();
    packet
}

fn offer(
    host: &mut Host,
    keys: &EpochSecret,
    entropy: &mut impl Entropy,
    route: u8,
    group: JoinGroup,
    now: u64,
) -> Visit {
    offer_with_report(host, keys, entropy, route, group, now, false)
}

fn offer_with_report(
    host: &mut Host, keys: &EpochSecret, entropy: &mut impl Entropy,
    route: u8, group: JoinGroup, now: u64, local_report: bool,
) -> Visit {
    let source = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, route), 10_001);
    let mut guest = Guest::for_attempt(INCUMBENT, keys, CURRENT, now, group, entropy, u32::from(local_report) * super::super::wire::LOCAL_ENDPOINT_REPORT)
        .unwrap();
    let hello = outbound(&mut guest, now);
    let nonce = Frame::parse(&hello).unwrap().context.guest;
    let challenge = host.receive(source, &hello, keys, now, entropy).unwrap().unwrap();
    guest.receive(INCUMBENT, &challenge, keys, now, entropy).unwrap();
    let share = outbound(&mut guest, now);
    let reply = host.receive(source, &share, keys, now, entropy).unwrap().unwrap();
    guest.receive(INCUMBENT, &reply, keys, now, entropy).unwrap();
    assert_eq!(join_group(nonce), group);
    Visit { source, guest, nonce }
}

fn admit(
    host: &mut Host,
    keys: &EpochSecret,
    entropy: &mut impl Entropy,
    mut visit: Visit,
    now: u64,
) -> SeatId {
    let confirm = outbound(&mut visit.guest, now);
    let reply = host.receive(visit.source, &confirm, keys, now, entropy)
        .unwrap()
        .expect("HostConfirm for the confirming route");
    visit.guest.receive(INCUMBENT, &reply, keys, now, entropy).unwrap();
    let decision = host.control_reply(visit.source, &reply).expect("seat decision");
    visit.guest.receive(INCUMBENT, decision, keys, now, entropy).unwrap();
    let admitted = visit.guest.take_admitted().expect("authenticated seat Grant");
    let (seat, _) = host.take_confirmed_seat(visit.source, &reply).expect("attaching seat");
    let challenge = [1; 16];
    let join_fields = b"seat reservation fixture";
    let proof = admitted.attach_proof(&challenge, join_fields).unwrap();
    assert!(host.verify_attach(seat, visit.source, now, &challenge, join_fields, &proof));
    assert!(host.commit_seat(seat, now));
    seat
}

fn counts(host: &mut Host, capacity: u8, members: u8, reserved: u8, now: u64) {
    assert_eq!(host.occupancy(now), Some(SeatCounts { capacity, members, reserved, attaching: 0 }));
}

#[test]
fn second_route_claims_the_last_seat_reserved_by_its_join_group() {
    let code = RoomCode::parse([b'1'; 8]).unwrap();
    let keys = Workspace::allocate().unwrap().derive(&code, 10).unwrap();

    for capacity in [4, 8] {
        let mut seed = 0u8;
        let mut entropy = |bytes: &mut [u8]| {
            seed = seed.wrapping_add(1);
            bytes.fill(seed);
            Ok(())
        };
        let mut host = Host::with_capacity(0, &mut entropy, capacity).unwrap();
        let mut filler = None;
        for route in 2..capacity {
            let now = u64::from(route) * 1_000;
            let visit = offer(&mut host, &keys, &mut entropy, route, [route; 8], now);
            filler = Some(admit(&mut host, &keys, &mut entropy, visit, now));
        }

        let now = 8_000;
        counts(&mut host, capacity, capacity - 1, 0, now);
        let group = [80; 8];
        let mut original = offer(&mut host, &keys, &mut entropy, 10, group, now);
        counts(&mut host, capacity, capacity - 1, 1, now);
        let sibling = offer(&mut host, &keys, &mut entropy, 11, group, now + 1);
        assert!(original.source != sibling.source && original.nonce != sibling.nonce);
        counts(&mut host, capacity, capacity - 1, 1, now + 1);

        admit(&mut host, &keys, &mut entropy, sibling, now + 2);
        counts(&mut host, capacity, capacity, 0, now + 2);

        let confirm = outbound(&mut original.guest, now + 3);
        assert!(host.receive(original.source, &confirm, &keys, now + 3, &mut entropy).unwrap().is_none());
        counts(&mut host, capacity, capacity, 0, now + 3);

        assert!(host.release_seat(filler.unwrap()));
        let mut late = offer(&mut host, &keys, &mut entropy, 12, group, now + 4);
        counts(&mut host, capacity, capacity - 1, 0, now + 4);
        let confirm = outbound(&mut late.guest, now + 5);
        assert!(host.receive(late.source, &confirm, &keys, now + 5, &mut entropy).unwrap().is_none());
        counts(&mut host, capacity, capacity - 1, 0, now + 5);

        let fresh = offer(&mut host, &keys, &mut entropy, 13, [81; 8], now + 6);
        counts(&mut host, capacity, capacity - 1, 1, now + 6);
        admit(&mut host, &keys, &mut entropy, fresh, now + 7);
        counts(&mut host, capacity, capacity, 0, now + 7);
    }
}

#[test]
fn a_live_sibling_can_use_a_vacancy_after_the_owner_expires_or_fails() {
    let code = RoomCode::parse([b'1'; 8]).unwrap();
    let keys = Workspace::allocate().unwrap().derive(&code, 10).unwrap();
    for capacity in [4, 8] {
        for expired in [false, true] {
            let mut seed = 0u8;
            let mut entropy = |bytes: &mut [u8]| {
                seed = seed.wrapping_add(1);
                bytes.fill(seed);
                Ok(())
            };
            let mut host = Host::with_capacity(0, &mut entropy, capacity).unwrap();
            let group = [80; 8];
            let mut first = offer(&mut host, &keys, &mut entropy, 10, group, 0);
            let other = offer(&mut host, &keys, &mut entropy, 11, group, 100);
            counts(&mut host, capacity, 1, 1, 100);
            let now = if expired {
                CONFIRM_MS
            } else {
                let mut invalid = outbound(&mut first.guest, 101);
                invalid[71] ^= 1;
                assert!(matches!(
                    host.receive(first.source, &invalid, &keys, 101, &mut entropy),
                    Err(HandshakeError::InvalidProof)
                ));
                102
            };
            counts(&mut host, capacity, 1, 0, now);
            admit(&mut host, &keys, &mut entropy, other, now);
            counts(&mut host, capacity, 2, 0, now);
        }
    }
}

#[test]
fn a_late_sibling_cannot_take_a_new_hold_after_the_winner_leaves() {
    let code = RoomCode::parse([b'1'; 8]).unwrap();
    let keys = Workspace::allocate().unwrap().derive(&code, 10).unwrap();
    let mut seed = 0u8;
    let mut entropy = |bytes: &mut [u8]| {
        seed = seed.wrapping_add(1);
        bytes.fill(seed);
        Ok(())
    };
    let mut host = Host::with_capacity(0, &mut entropy, 2).unwrap();
    let group = [80; 8];
    let first = offer(&mut host, &keys, &mut entropy, 10, group, 0);
    let winner = admit(&mut host, &keys, &mut entropy, first, 1);
    let mut late = offer(&mut host, &keys, &mut entropy, 11, group, 2);
    assert!(host.release_seat(winner));
    let next = offer(&mut host, &keys, &mut entropy, 12, group, 3);
    let confirm = outbound(&mut late.guest, 4);
    assert!(host.receive(late.source, &confirm, &keys, 4, &mut entropy).unwrap().is_none());
    counts(&mut host, 2, 1, 1, 4);
    admit(&mut host, &keys, &mut entropy, next, 5);
    counts(&mut host, 2, 2, 0, 5);
}

#[test]
fn a_surviving_sibling_cannot_use_another_groups_reservation() {
    let code = RoomCode::parse([b'1'; 8]).unwrap();
    let keys = Workspace::allocate().unwrap().derive(&code, 10).unwrap();
    let mut seed = 0u8;
    let mut entropy = |bytes: &mut [u8]| {
        seed = seed.wrapping_add(1);
        bytes.fill(seed);
        Ok(())
    };
    let mut host = Host::with_capacity(0, &mut entropy, 2).unwrap();
    let group = [80; 8];
    let _owner = offer(&mut host, &keys, &mut entropy, 10, group, 0);
    let mut sibling = offer(&mut host, &keys, &mut entropy, 11, group, 100);
    let unrelated = offer(&mut host, &keys, &mut entropy, 12, [81; 8], CONFIRM_MS);
    let now = CONFIRM_MS + 1;
    let confirm = outbound(&mut sibling.guest, now);
    let reply = host.receive(sibling.source, &confirm, &keys, now, &mut entropy).unwrap().unwrap();
    sibling.guest.receive(INCUMBENT, &reply, &keys, now, &mut entropy).unwrap();
    let decision = host.control_reply(sibling.source, &reply).unwrap();
    sibling.guest.receive(INCUMBENT, decision, &keys, now, &mut entropy).unwrap();
    assert!(sibling.guest.full());
    assert_eq!(host.take_room_full(), Some(RoomFullCounts {
        capacity: 2, members: 1, attaching: 0, reserved: 1, same_group: 0,
    }));
    host.receive(sibling.source, &confirm, &keys, now, &mut entropy).unwrap();
    assert_eq!(host.take_room_full(), None);
    counts(&mut host, 2, 1, 1, now);
    admit(&mut host, &keys, &mut entropy, unrelated, now + 1);
    counts(&mut host, 2, 2, 0, now + 1);
}


/// The whole join against a persistent host of four seats: Hello, Challenge,
/// both shares, the confirmation, the seat grant and the attach. Room routing
/// is agreed only when the host enabled it and the guest offered it, and then
/// both ends' controls say so; otherwise neither does.
#[test]
fn room_routing_is_agreed_through_the_join_only_when_host_and_guest_both_offer_it() {
    use super::super::wire::ROOM_ROUTING;

    let code = RoomCode::parse([b'1'; 8]).unwrap();
    let keys = Workspace::allocate().unwrap().derive(&code, 10).unwrap();
    let source = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), 10_001);
    let attach_challenge = [5; 16];
    let join = b"room application fields";
    for (host_enabled, guest_enabled) in [(true, true), (false, true), (true, false), (false, false)] {
        let agreed = host_enabled && guest_enabled;
        let mut seed = 0u8;
        let mut entropy = |bytes: &mut [u8]| {
            seed = seed.wrapping_add(1);
            bytes.fill(seed);
            Ok(())
        };
        let mut host = Host::with_capacity(0, &mut entropy, 4).unwrap();
        if host_enabled {
            host.enable_room_routing();
        }
        let mut guest = Guest::for_attempt(
            INCUMBENT, &keys, CURRENT, 0, [3; 8], &mut entropy, u32::from(guest_enabled) * ROOM_ROUTING,
        ).unwrap();
        let hello = outbound(&mut guest, 0);
        assert_eq!(Frame::parse(&hello).unwrap().context.guest_offer & ROOM_ROUTING != 0, guest_enabled);
        let challenge = host.receive(source, &hello, &keys, 0, &mut entropy).unwrap().unwrap();
        // The host's offer carries the bit only as the answer to a guest that asked.
        assert_eq!(Frame::parse(&challenge).unwrap().context.host_offer & ROOM_ROUTING != 0, agreed);
        guest.receive(INCUMBENT, &challenge, &keys, 0, &mut entropy).unwrap();
        let share = outbound(&mut guest, 0);
        let reply = host.receive(source, &share, &keys, 0, &mut entropy).unwrap().unwrap();
        guest.receive(INCUMBENT, &reply, &keys, 0, &mut entropy).unwrap();
        let confirm = outbound(&mut guest, 0);
        let reply = host.receive(source, &confirm, &keys, 0, &mut entropy).unwrap().unwrap();
        guest.receive(INCUMBENT, &reply, &keys, 0, &mut entropy).unwrap();
        let grant = host.control_reply(source, &reply).unwrap();
        guest.receive(INCUMBENT, grant, &keys, 0, &mut entropy).unwrap();
        let mut admitted = guest.take_admitted().unwrap();
        let (seat, _) = host.take_confirmed_seat(source, &reply).unwrap();
        let proof = admitted.attach_proof(&attach_challenge, join).unwrap();
        assert!(host.verify_attach(seat, source, 0, &attach_challenge, join, &proof));
        assert!(host.commit_seat(seat, 0));
        let coordinator = host.take_seat_control(seat, 0).unwrap();
        let member = admitted.take_member_control().unwrap();
        assert_eq!((coordinator.room_routing(), member.room_routing()), (agreed, agreed));
    }
}

#[test]
fn sh1_local_report_is_required_only_when_negotiated_and_bound_to_the_attach() {
    let code = RoomCode::parse([b'1'; 8]).unwrap();
    let keys = Workspace::allocate().unwrap().derive(&code, 10).unwrap();
    let endpoint = SocketAddrV4::new(Ipv4Addr::new(192, 168, 50, 12), 30_001);
    let challenge = [5; 16];
    let base_join = b"room application fields";
    for (host_supports, guest_supports) in [(true, false), (false, true), (true, true)] {
        let mut seed = 0u8;
        let mut entropy = |bytes: &mut [u8]| {
            seed = seed.wrapping_add(1);
            bytes.fill(seed);
            Ok(())
        };
        let mut host = Host::with_capacity(0, &mut entropy, 4).unwrap();
        if host_supports {
            host.enable_local_endpoint_reports();
        }
        let mut visit = offer_with_report(&mut host, &keys, &mut entropy, 2, [3; 8], 0, guest_supports);
        let confirm = outbound(&mut visit.guest, 0);
        let reply = host.receive(visit.source, &confirm, &keys, 0, &mut entropy).unwrap().unwrap();
        visit.guest.receive(INCUMBENT, &reply, &keys, 0, &mut entropy).unwrap();
        let grant = host.control_reply(visit.source, &reply).unwrap();
        visit.guest.receive(INCUMBENT, grant, &keys, 0, &mut entropy).unwrap();
        let mut auth = visit.guest.take_admitted().unwrap();
        let (seat, _) = host.take_confirmed_seat(visit.source, &reply).unwrap();

        let required = host_supports && guest_supports;
        assert_eq!(auth.expects_local_endpoint_report(), required);
        let legacy_proof = auth.attach_proof(&challenge, base_join).unwrap();
        if !required {
            assert!(auth.seal_local_endpoint(endpoint).is_none());
            assert!(host.verify_attach(seat, visit.source, 0, &challenge, base_join, &legacy_proof));
            assert!(host.commit_seat(seat, 0));
            continue;
        }

        let report = auth.seal_local_endpoint(endpoint).unwrap();
        assert!(auth.seal_local_endpoint(endpoint).is_none());
        assert!(!host.verify_attach(seat, visit.source, 0, &challenge, base_join, &legacy_proof));
        let mut fields = base_join.to_vec();
        fields.extend_from_slice(&report);
        let proof = auth.attach_proof(&challenge, &fields).unwrap();
        assert!(host.verify_attach_with_local_endpoint(
            seat, visit.source, 0, &challenge, (&fields, report.len()), &legacy_proof,
        ).is_none());
        let last = fields.len() - 1;
        fields[last] ^= 1;
        let bad_proof = auth.attach_proof(&challenge, &fields).unwrap();
        assert!(host.verify_attach_with_local_endpoint(
            seat, visit.source, 0, &challenge, (&fields, report.len()), &bad_proof,
        ).is_none());
        fields[last] ^= 1;
        let seen = host.verify_attach_with_local_endpoint(
            seat, visit.source, 0, &challenge, (&fields, report.len()), &proof,
        );
        assert!(seen == Some(Some(endpoint)));
        assert!(host.verify_attach_with_local_endpoint(
            seat, visit.source, 0, &challenge, (&fields, report.len()), &proof,
        ).is_none());
        assert!(host.commit_seat(seat, 0));
        assert!(host.take_seat_control(seat, 0).is_some());
        assert!(auth.take_member_control().is_some());
    }
}
