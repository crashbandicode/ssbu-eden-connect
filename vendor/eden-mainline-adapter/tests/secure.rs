use eden_mainline_adapter::secure::{Availability, EpochSecret, Guest, Host, RoomCode, Workspace};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
};

fn deterministic() -> impl FnMut(&mut [u8]) -> io::Result<()> {
    let mut seed = 0u8;
    move |bytes| {
        seed = seed.wrapping_add(1);
        for (offset, byte) in bytes.iter_mut().enumerate() {
            *byte = seed.wrapping_add(offset as u8);
        }
        Ok(())
    }
}

fn keys(workspace: &mut Workspace, digit: u8, epoch: u64) -> EpochSecret {
    workspace
        .derive(&RoomCode::parse([digit; 8]).unwrap(), epoch)
        .unwrap()
}

fn addr(label: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, label)
}

#[test]
fn both_confirmations_required() {
    let mut crypto = deterministic();
    let key = keys(&mut Workspace::allocate().unwrap(), b'2', 24);
    let mut host = Host::new(0, &mut crypto).unwrap();
    let mut guest = Guest::new(addr(1), &key, 0, &mut crypto).unwrap();
    let hello = *guest.outbound(0).unwrap();
    let challenge = host
        .receive(addr(2), &hello, &key, 0, &mut crypto)
        .unwrap()
        .unwrap();
    assert!(host
        .receive(addr(2), &hello, &key, 0, &mut crypto)
        .unwrap()
        .is_some());
    guest
        .receive(addr(1), &challenge, &key, 0, &mut crypto)
        .unwrap();
    let share = *guest.outbound(0).unwrap();
    // A cookie for a different endpoint earns no access to PAKE work.
    assert!(host
        .receive(addr(3), &share, &key, 0, &mut crypto)
        .unwrap()
        .is_none());
    let reply = host
        .receive(addr(2), &share, &key, 0, &mut crypto)
        .unwrap()
        .unwrap();
    assert_eq!(
        host.receive(addr(2), &share, &key, 1, &mut crypto).unwrap(),
        Some(reply)
    );
    guest
        .receive(addr(1), &reply, &key, 1, &mut crypto)
        .unwrap();
    assert!(guest.take_admitted().is_none());
    assert_eq!(host.tick(1), Availability::Open);
    assert!(host.confirm_sent(addr(2), &reply, 1).is_none());

    let confirmation = *guest.outbound(1).unwrap();
    let closing = host
        .receive(addr(2), &confirmation, &key, 2, &mut crypto)
        .unwrap()
        .unwrap();
    guest
        .receive(addr(1), &closing, &key, 2, &mut crypto)
        .unwrap();
    assert!(guest.take_admitted().is_none());
    guest.note_sent();
    assert!(host.confirm_sent(addr(3), &closing, 2).is_none());
    let (host_key, mut repair) = host.confirm_sent(addr(2), &closing, 2).unwrap();
    assert!(host.confirm_sent(addr(2), &closing, 2).is_none());
    // Drop the first final response. The exact original request repairs it.
    assert!(repair.reply(addr(3), &confirmation, 3).is_none());
    let retransmit = *repair.reply(addr(2), &confirmation, 3).unwrap();
    guest
        .receive(addr(1), &retransmit, &key, 3, &mut crypto)
        .unwrap();
    let guest_key = guest.take_admitted().unwrap();
    assert!(*host_key.session_key() == *guest_key.session_key());
    assert!(guest.take_admitted().is_none());
    assert!(repair.reply(addr(2), &confirmation, 5_002).is_none());
    assert_eq!(host.tick(3), Availability::Full);
}

#[test]
fn wrong_code_context_and_replay_fail() {
    let mut crypto = deterministic();
    let mut arena = Workspace::allocate().unwrap();
    let host_keys = keys(&mut arena, b'3', 99);
    let wrong_keys = keys(&mut arena, b'4', 99);
    let next_keys = keys(&mut arena, b'3', 100);
    let mut host = Host::new(0, &mut crypto).unwrap();
    let mut guest = Guest::new(addr(1), &host_keys, 0, &mut crypto).unwrap();
    let hello = *guest.outbound(0).unwrap();
    assert!(host
        .receive(addr(2), &hello, &next_keys, 0, &mut crypto)
        .unwrap()
        .is_none());
    let response = host
        .receive(addr(2), &hello, &host_keys, 0, &mut crypto)
        .unwrap()
        .unwrap();
    let mut modified = response;
    modified[30] ^= 1;
    guest
        .receive(addr(1), &modified, &host_keys, 0, &mut crypto)
        .unwrap();
    let foreign_share = *guest.outbound(0).unwrap();
    assert!(host
        .receive(addr(2), &foreign_share, &host_keys, 0, &mut crypto)
        .unwrap()
        .is_none());
    let mut guest = Guest::new(addr(1), &wrong_keys, 10, &mut crypto).unwrap();
    let foreign_hello = *guest.outbound(10).unwrap();
    assert!(host
        .receive(addr(2), &foreign_hello, &host_keys, 10, &mut crypto)
        .unwrap()
        .is_none());
    // A matching routing tag still does not authenticate the peer.
    const ROOM_TAG: std::ops::Range<usize> = 71..87;
    let mut restarted = foreign_hello;
    restarted[ROOM_TAG].copy_from_slice(&hello[ROOM_TAG]);
    let mut challenge = host
        .receive(addr(2), &restarted, &host_keys, 10, &mut crypto)
        .unwrap()
        .unwrap();
    challenge[ROOM_TAG].copy_from_slice(&foreign_hello[ROOM_TAG]);
    guest
        .receive(addr(1), &challenge, &wrong_keys, 10, &mut crypto)
        .unwrap();
    let share = *guest.outbound(10).unwrap();
    let reply = host
        .receive(addr(2), &share, &host_keys, 10, &mut crypto)
        .unwrap()
        .unwrap();
    guest
        .receive(addr(1), &reply, &wrong_keys, 10, &mut crypto)
        .unwrap();
    let confirmation = *guest.outbound(10).unwrap();
    assert!(host
        .receive(addr(2), &confirmation, &host_keys, 10, &mut crypto)
        .is_err());
    assert!(host
        .receive(addr(2), &share, &host_keys, 10, &mut crypto)
        .unwrap()
        .is_none());
    assert!(guest.take_admitted().is_none());
    assert_eq!(host.tick(10), Availability::Open);
}

#[test]
fn stale_endpoints_cannot_admit() {
    let mut crypto = deterministic();
    let key = keys(&mut Workspace::allocate().unwrap(), b'5', 24);
    let mut host = Host::new(0, &mut crypto).unwrap();
    let mut guest = Guest::new(addr(1), &key, 0, &mut crypto).unwrap();
    let hello = *guest.outbound(0).unwrap();
    let challenge = host
        .receive(addr(2), &hello, &key, 0, &mut crypto)
        .unwrap()
        .unwrap();
    guest
        .receive(addr(1), &challenge, &key, 0, &mut crypto)
        .unwrap();
    let share = *guest.outbound(0).unwrap();
    let reply = host
        .receive(addr(2), &share, &key, 0, &mut crypto)
        .unwrap()
        .unwrap();
    guest
        .receive(addr(1), &reply, &key, 0, &mut crypto)
        .unwrap();
    let confirmation = *guest.outbound(0).unwrap();
    host.mark_full(1);
    assert!(host
        .receive(addr(2), &confirmation, &key, 1, &mut crypto)
        .unwrap()
        .is_none());
    assert!(host
        .receive(addr(3), &hello, &key, 1, &mut crypto)
        .unwrap()
        .is_none());

    let mut expired = Host::new(0, &mut crypto).unwrap();
    assert_eq!(expired.tick(600_000), Availability::Expired);
    assert!(expired
        .receive(addr(2), &hello, &key, 600_000, &mut crypto)
        .unwrap()
        .is_none());
}

#[test]
fn persistent_host_confirms_seven_joiners_without_resetting_reservations() {
    let mut crypto = deterministic();
    let mut workspace = Workspace::allocate().unwrap();
    let invite = keys(&mut workspace, b'2', 24);
    let mut host = Host::with_capacity(0, &mut crypto, 8).unwrap();
    let host_route = addr(1);
    let mut seats = Vec::new();

    for batch in [1..5, 5..8] {
        let mut pending = Vec::new();
        for number in batch {
            let peer = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, number), 2);
            let mut guest = Guest::new(host_route, &invite, 0, &mut crypto).unwrap();
            let hello = *guest.outbound(0).unwrap();
            let challenge = host.receive(peer, &hello, &invite, 0, &mut crypto).unwrap().unwrap();
            guest.receive(host_route, &challenge, &invite, 0, &mut crypto).unwrap();
            let guest_share = *guest.outbound(0).unwrap();
            let host_share = host.receive(peer, &guest_share, &invite, 0, &mut crypto).unwrap().unwrap();
            guest.receive(host_route, &host_share, &invite, 0, &mut crypto).unwrap();
            pending.push((peer, guest));
        }
        assert_eq!(host.occupancy(0).unwrap().reserved, pending.len() as u8);
        for (peer, mut guest) in pending {
            let proof = *guest.outbound(0).unwrap();
            guest.note_sent();
            let reply = host.receive(peer, &proof, &invite, 0, &mut crypto).unwrap().unwrap();
            let (seat, authenticated) = host.take_confirmed_seat(peer, &reply).unwrap();
            assert!(host.take_confirmed_seat(peer, &reply).is_none());
            let repeated = host.receive(peer, &proof, &invite, 0, &mut crypto).unwrap().unwrap();
            assert_eq!(reply, repeated);
            let grant = *host.control_reply(peer, &repeated).unwrap();
            if seat.get() % 2 == 0 {
                guest.receive(host_route, &grant, &invite, 0, &mut crypto).unwrap();
                assert!(guest.take_admitted().is_none());
                guest.receive(host_route, &repeated, &invite, 0, &mut crypto).unwrap();
            } else {
                guest.receive(host_route, &repeated, &invite, 0, &mut crypto).unwrap();
                assert!(guest.take_admitted().is_none());
                guest.receive(host_route, &grant, &invite, 0, &mut crypto).unwrap();
            }
            let mut guest_key = guest.take_admitted().unwrap();
            assert!(authenticated.session_key() == guest_key.session_key());
            assert_eq!(guest_key.grant().unwrap().capacity, 8);
            let challenge = [3; 16];
            let join = b"canonical join";
            let attach = guest_key.attach_proof(&challenge, join).unwrap();
            assert!(!host.commit_seat(seat, 0));
            assert!(!host.verify_attach(seat, host_route, 0, &challenge, join, &attach));
            assert!(host.verify_attach(seat, peer, 0, &challenge, join, &attach));
            assert!(!host.verify_attach(seat, peer, 0, &challenge, join, &attach));
            assert!(host.commit_seat(seat, 0));
            assert!(!host.commit_seat(seat, 0));
            if seats.is_empty() {
                use eden_mainline_adapter::secure::member_control::Roster;
                let mut host_control = host.take_seat_control(seat, 0).unwrap();
                let mut guest_control = guest_key.take_member_control().unwrap();
                assert!(host.take_seat_control(seat, 0).is_none());
                assert!(guest_key.take_member_control().is_none());
                let grant = host_control.grant();
                let coordinator = [0xf1; 16];
                let mut members = [[0; 16]; 8];
                members[..2].copy_from_slice(&[coordinator, grant.member]);
                members[..2].sort();
                let roster = Roster::new(grant.roster_generation + 1, coordinator, members).unwrap();
                let mut frame = [0; 512];
                let mut extra = members;
                extra[2] = [0xf2; 16];
                extra[..3].sort();
                let unadmitted = Roster::new(roster.generation(), coordinator, extra).unwrap();
                assert!(host_control.seal_roster(unadmitted, &mut frame).is_none());
                let len = host_control.seal_roster(roster, &mut frame).unwrap();
                assert_eq!(guest_control.open_roster(&frame[..len]), Some(roster));
            }
            seats.push(seat);
        }
    }

    assert_eq!(host.tick(6_000), Availability::Full);
    assert_eq!(host.occupancy(6_000).unwrap().members, 8);
    let outside = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 8), 2);
    let mut guest = Guest::new(host_route, &invite, 6_000, &mut crypto).unwrap();
    let hello = *guest.outbound(6_000).unwrap();
    let challenge = host.receive(outside, &hello, &invite, 6_000, &mut crypto).unwrap().unwrap();
    guest.receive(host_route, &challenge, &invite, 6_000, &mut crypto).unwrap();
    let share = *guest.outbound(6_000).unwrap();
    let host_share = host.receive(outside, &share, &invite, 6_000, &mut crypto).unwrap().unwrap();
    guest.receive(host_route, &host_share, &invite, 6_000, &mut crypto).unwrap();
    assert!(host.release_seat(seats[3]));
    let confirm = *guest.outbound(6_001).unwrap();
    guest.note_sent();
    let response = host.receive(outside, &confirm, &invite, 6_001, &mut crypto).unwrap().unwrap();
    let full = *host.control_reply(outside, &response).unwrap();
    guest.receive(host_route, &response, &invite, 6_001, &mut crypto).unwrap();
    guest.receive(host_route, &full, &invite, 6_001, &mut crypto).unwrap();
    assert!(guest.full());
    assert!(guest.take_admitted().is_none());
    assert!(host.take_confirmed_seat(outside, &response).is_none());
    assert_eq!(host.tick(6_001), Availability::Open);
    assert_eq!(host.occupancy(6_001).unwrap().members, 7);
    assert!(!host.release_seat(seats[3]));
}

#[test]
fn expiry_discards_uncollected_grants_and_replay() {
    let mut crypto = deterministic();
    let mut workspace = Workspace::allocate().unwrap();
    let invite = keys(&mut workspace, b'2', 24);
    let mut host = Host::with_capacity(0, &mut crypto, 4).unwrap();
    let end = 600_000;
    let now = end - 1;
    let mut guest = Guest::new(addr(1), &invite, now, &mut crypto).unwrap();
    for _ in 0..2 {
        let sent = *guest.outbound(now).unwrap();
        let reply = host.receive(addr(2), &sent, &invite, now, &mut crypto).unwrap().unwrap();
        guest.receive(addr(1), &reply, &invite, now, &mut crypto).unwrap();
    }
    let proof = *guest.outbound(now).unwrap();
    let reply = host.receive(addr(2), &proof, &invite, now, &mut crypto).unwrap().unwrap();
    assert!(host.control_reply(addr(2), &reply).is_some());
    assert_eq!(host.tick(end), Availability::Expired);
    assert!(host.next_attachment().is_none());
    assert!(host.control_reply(addr(2), &reply).is_none());
    assert!(host.receive(addr(2), &proof, &invite, end, &mut crypto).unwrap().is_none());
}

#[test]
fn verified_same_join_on_two_routes_retains_only_the_winner() {
    let mut crypto = deterministic();
    let mut workspace = Workspace::allocate().unwrap();
    let invite = keys(&mut workspace, b'2', 24);
    let mut host = Host::with_capacity(0, &mut crypto, 4).unwrap();
    let routes = [addr(2), addr(3)];
    let mut guests = routes.map(|peer| {
        let mut route_nonce = |bytes: &mut [u8]| {
            bytes[..8].fill(7);
            bytes[8..].fill(peer.port() as u8);
            Ok(())
        };
        let mut guest = Guest::new(addr(1), &invite, 0, &mut route_nonce).unwrap();
        let hello = *guest.outbound(0).unwrap();
        let challenge = host.receive(peer, &hello, &invite, 0, &mut crypto).unwrap().unwrap();
        guest.receive(addr(1), &challenge, &invite, 0, &mut crypto).unwrap();
        let share = *guest.outbound(0).unwrap();
        let reply = host.receive(peer, &share, &invite, 0, &mut crypto).unwrap().unwrap();
        guest.receive(addr(1), &reply, &invite, 0, &mut crypto).unwrap();
        guest
    });
    assert_eq!(host.occupancy(0).unwrap().reserved, 2);

    let valid = *guests[0].outbound(0).unwrap();
    let losing = *guests[1].outbound(0).unwrap();
    assert!(host.receive(routes[0], &valid, &invite, 0, &mut crypto).unwrap().is_some());
    assert_eq!(host.occupancy(0).unwrap().reserved, 0);
    assert_eq!(host.occupancy(0).unwrap().attaching, 1);
    assert!(host.receive(routes[1], &losing, &invite, 0, &mut crypto).unwrap().is_none());
    let attachment = host.next_attachment().unwrap();
    assert_eq!(attachment.peer, routes[0]);
    assert!(host.next_attachment().is_none());
    assert!(host.seat_live(attachment.seat, 1));
}
