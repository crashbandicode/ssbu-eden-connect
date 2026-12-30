use super::*;
use super::service::{BoundService, ServiceId};
use std::{
    cell::Cell,
    io::Cursor,
    net::{TcpListener, TcpStream},
    num::NonZeroU64,
    thread,
};

fn bound(service: ServiceId, generation: u32) -> BoundService {
    BoundService { service, generation: std::num::NonZeroU32::new(generation).unwrap() }
}

fn config() -> Vec<u8> {
    let synthetic = Ipv4Addr::new(172, 22, 99, 77);
    format!(r#"{{"service":"opensmash-internal-v060","host":"{synthetic}","port":39421,"code":"SeatPairCaseSensitive"}}"#).into_bytes()
}

fn visit(admission: u64) -> Visit {
    Visit {
        scene: NonZeroU64::new(1).unwrap(),
        admission: NonZeroU64::new(admission).unwrap(),
    }
}

fn endpoint() -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(172, 22, 99, 77), official::PORT)
}

fn session<S>() -> NativeRelay<S> {
    InternalService::parse(&config())
        .unwrap()
        .begin(
            OnlineMode::Internal(visit(2)),
            [3; 8],
            super::super::name("test"),
            &[(0x01020304, "Mod")],
        )
        .unwrap()
}

#[test]
fn regional_relay_is_signed_visit_bound_and_expires_without_fallback() {
    let game = profile::NativeProfile::visit(1).unwrap();
    let current = OnlineMode::Internal(game);
    let local = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1234);
    let ticket = b"issuer-fixture";
    let make = |visit, attempt, deadline| {
        let display = super::super::name("Regional fixture");
        let signed = official::Region::Europe
            .join_namespace(attempt, display, "smash", ticket)
            .unwrap();
        let identity =
            RegionalInstall::from_signed_account(&[1; 32], [1, 2], &display).unwrap();
        NativeRelay::<()>::regional(visit, signed, endpoint(), deadline, identity)
    };
    let live = Instant::now() + std::time::Duration::from_secs(30);
    let mut relay = make(game, [3; 8], live).unwrap();
    let owner = bound(ServiceId::OpenSmash, 1);
    let binding = relay.private_image_binding(owner, current).unwrap();
    assert!(binding != make(game, [4; 8], live).unwrap().private_image_binding(owner, current).unwrap());
    assert!(relay.private_image_binding(owner, OnlineMode::Internal(visit(2))).is_err());
    let crossed = Visit { scene: game.scene, admission: visit(2).admission };
    assert!(make(crossed, [3; 8], live).is_err());
    assert!(make(game, [3; 8], Instant::now()).is_err());
    assert!(!relay.confirmed(current, 0).unwrap());
    let mut outer = relay.split_outer().unwrap();
    let mut sent = 0;
    outer
        .tick(current, 0, local, |to, bytes| {
            assert_eq!(to, endpoint());
            assert_eq!(&bytes[12..17], b"smash");
            assert_eq!(&bytes[123..127], b"TK\0\x0e");
            assert_eq!(&bytes[127..127 + ticket.len()], ticket);
            assert!(bytes.ends_with(b"CV\0\x03"));
            sent += 1;
            Ok(())
        })
        .unwrap();
    assert_eq!(sent, 1);

    let mut welcome = [0; 26];
    welcome[..4].copy_from_slice(b"SN\x02\x02");
    welcome[4..12].fill(3);
    welcome[12..16].copy_from_slice(&[10, 13, 5, 9]);
    welcome[16..24].fill(6);
    welcome[24] = 1;
    outer.receive(current, 1, endpoint(), &welcome).unwrap();
    assert!(!relay.confirmed(current, 1).unwrap());

    let mut pending = make(game, [3; 8], live).unwrap();
    pending.tick(current, 0, local, |_, _| Ok(())).unwrap();
    pending.receive(current, 1, endpoint(), &welcome).unwrap();
    pending.ticket_deadline = Some(Instant::now());
    assert!(pending
        .tick(current, 2, local, |_, _| panic!("expired admission sent a packet"))
        .is_err());

    // A server refusal ends the visit and hands its reason byte to the caller once.
    for (code, message, banner) in [
        (6, "Mods don't match this server", "Mods don't match"),
        (8, "OpenSmash was updated. Update Smash Switch Connect.", "Update required"),
    ] {
        let mut editor = make(game, [3; 8], live).unwrap();
        let mut turned_away = editor.split_outer().unwrap();
        turned_away.tick(current, 0, local, |_, _| Ok(())).unwrap();
        let mut refuse = [0; 77];
        refuse[..4].copy_from_slice(b"SN\x02\x03");
        refuse[4..12].fill(3);
        refuse[12] = code;
        let mut reason = None;
        let error = turned_away.receive_reporting(current, 1, endpoint(), &refuse, |byte| {
            // At the publication point the editor must still see a pending admission.
            assert!(!editor.confirmed(current, 1).unwrap());
            reason = Some(byte);
        }).unwrap_err();
        assert!(editor.confirmed(current, 1).is_err());
        assert_eq!((error.kind(), reason), (io::ErrorKind::PermissionDenied, Some(code)));
        let shown = crate::relay::official::refusal_message(code, "OpenSmash Online closed");
        let cause = crate::relay::quickplay::service::switching::Cause::of(shown);
        assert_eq!((shown, cause.map(|cause| cause.label())), (message, Some(banner)));
        assert!(turned_away.receive_reporting(current, 2, endpoint(), &refuse,
            |_| panic!("a retired admission cannot publish another refusal")).is_err());
    }

    let mut pong = [0; 29];
    outer.tick(current, 2, local, |_, bytes| {
        assert_eq!(&bytes[..4], b"SN\x02\x04");
        pong[..4].copy_from_slice(b"SN\x02\x05");
        pong[4..12].copy_from_slice(&bytes[12..20]);
        pong[16] = 1;
        Ok(())
    }).unwrap();
    outer.receive(current, 3, endpoint(), &pong).unwrap();
    outer.ticket_deadline = Some(Instant::now());
    relay.ticket_deadline = outer.ticket_deadline;
    assert!(relay.confirmed(current, 3).unwrap());
    assert!(relay.confirmed_for_connect().unwrap()(current, 3));
    assert!(!relay.confirmed_for_connect().unwrap()(OnlineMode::Internal(visit(2)), 3));
    outer.tick(current, 1002, local, |_, bytes| {
        assert_eq!(&bytes[..4], b"SN\x02\x04");
        Ok(())
    }).unwrap();
    assert!(outer.tick(current, 20_000, local, |_, _| panic!("lost seat rejoined")).is_err());
    assert!(!relay.confirmed_for_connect().unwrap()(current, 20_000));
}

#[test]
fn regional_title_scope_is_per_account_and_installation() {
    let scope = |account, words, name| {
        RegionalInstall::from_signed_account(&[account; 32], words, &super::super::name(name))
            .unwrap()
            .image_scope(ServiceId::OpenSmash)
            .unwrap()
    };
    let original = scope(1, [4, 5], "First");
    assert_eq!(original, scope(1, [4, 5], "Renamed"));
    // Recreating the same numeric native ID never aliases the disk store.
    assert_ne!(original, scope(2, [4, 5], "First"));
    assert_ne!(original, scope(1, [6, 7], "First"));
}

fn welcome<S>(relay: &mut NativeRelay<S>) {
    let configured = relay.connection.as_ref().unwrap().endpoint();
    let current = OnlineMode::Internal(visit(2));
    let local = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1234);
    relay
        .tick(current, 0, local, |to, bytes| {
            assert_eq!(to, configured);
            assert_eq!(&bytes[4..12], &[3; 8]);
            assert_eq!(&bytes[12..33], b"SeatPairCaseSensitive");
            assert!(bytes[33..44].iter().all(|&b| b == 0));
            assert_eq!(
                &bytes[116..],
                b"WS\0\0\0\x05\x01\x01\x02\x03\x04\x03ModCV\0\x03"
            );
            Ok(())
        })
        .unwrap();
    let mut packet = vec![0; 62];
    packet[..4].copy_from_slice(b"SN\x02\x02");
    packet[4..12].fill(3);
    packet[12..16].copy_from_slice(&[10, 13, 0, 5]);
    packet[16..24].fill(17);
    packet[24..26].copy_from_slice(&[1, 1]);
    packet[26..30].copy_from_slice(&[10, 13, 0, 5]);
    relay.receive(current, 1, configured, &packet).unwrap();
    relay
        .tick(current, 2, local, |to, ping| {
            assert_eq!(to, configured);
            assert_eq!(&ping[20..28], &[17; 8]);
            assert_eq!(&ping[12..20], &2u64.to_be_bytes());
            Ok(())
        })
        .unwrap();
}

fn confirm<S>(relay: &mut NativeRelay<S>) {
    let configured = relay.connection.as_ref().unwrap().endpoint();
    let mut pong = [0; 17];
    pong[..4].copy_from_slice(b"SN\x02\x05");
    pong[4..12].copy_from_slice(&2u64.to_be_bytes());
    pong[16] = 1;
    relay
        .receive(OnlineMode::Internal(visit(2)), 3, configured, &pong)
        .unwrap();
}

#[test]
fn deliberate_outer_leave_uses_the_old_connection_once() {
    let current = OnlineMode::Internal(visit(2));
    let mut editor = session::<()>();
    let mut outer = editor.split_outer().unwrap();
    let destination = outer.connection.as_ref().unwrap().endpoint();
    welcome(&mut outer);
    confirm(&mut outer);
    assert_eq!(outer.take_leave(current, 4), Some((destination, crate::relay::leave([3; 8]))));
    assert!(editor.confirmed(current, 4).is_err());
    assert!(outer.take_leave(current, 5).is_none());
}

// A park frees the visit's seat on its relay: the LEAVE exists once the visit is
// admitted, taking it does not end the visit, and it is handed out a single time.
#[test]
fn an_admitted_visit_offers_its_relay_leave_once_and_stays_open() {
    let current = OnlineMode::Internal(visit(2));
    let mut editor = session::<()>();
    let mut outer = editor.split_outer().unwrap();
    assert_eq!(editor.take_departure(), None);
    welcome(&mut outer);
    // WELCOME alone is not a confirmed admission.
    assert_eq!(outer.take_departure(), None);
    confirm(&mut outer);
    assert!(editor.confirmed(current, 3).unwrap());
    let frame = editor.take_departure().unwrap();
    assert_eq!(frame, crate::relay::leave([3; 8]));
    assert_eq!(&frame[..4], b"SN\x02\x08");
    // Taking the frame neither retires the lease nor lets the worker take it again.
    assert!(editor.confirmed(current, 4).unwrap());
    assert!(outer.confirmed(current, 4).unwrap());
    assert_eq!(outer.take_departure(), None);
}

#[test]
fn an_immediate_stop_after_confirmation_keeps_one_leave_without_a_tick() {
    let current = OnlineMode::Internal(visit(2));
    let mut editor = session::<()>();
    let mut outer = editor.split_outer().unwrap();
    welcome(&mut outer);
    confirm(&mut outer);
    // The editor can fail its local setup and stop the worker before its next tick.
    assert!(editor.confirmed(current, 3).unwrap());
    assert_eq!(outer.take_departure(), Some(crate::relay::leave([3; 8])));
    assert_eq!(editor.take_departure(), None);
}

#[test]
fn split_outer_mirrors_only_accepted_pong_freshness() {
    let current = OnlineMode::Internal(visit(2));
    let local = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1234);
    let mut editor = session::<()>();
    let mut outer = editor.split_outer().unwrap();
    assert!(editor.split_outer().is_err());
    assert_eq!(outer.next_control_ms(current, 0).unwrap(), 0);
    welcome(&mut outer);
    assert!(!editor.confirmed(current, 2).unwrap());
    confirm(&mut outer);
    assert_eq!(outer.next_control_ms(current, 3).unwrap(), 1_002);

    outer.tick(current, 1_002, local, |_, _| Ok(())).unwrap();
    let mut pong = [0; 17];
    pong[..4].copy_from_slice(b"SN\x02\x05");
    pong[4..12].copy_from_slice(&1_002u64.to_be_bytes());
    pong[16] = 1;
    let endpoint = outer.connection.as_ref().unwrap().endpoint();
    outer.receive(current, 1_003, endpoint, &pong).unwrap();
    outer.tick(current, 2_002, local, |_, _| Ok(())).unwrap();
    pong[4..12].copy_from_slice(&2_002u64.to_be_bytes());
    let foreign = SocketAddrV4::new(*endpoint.ip(), endpoint.port() + 1);
    outer.receive(current, 2_003, foreign, &pong).unwrap();

    assert!(editor.confirmed(current, 11_003).unwrap());
    assert_eq!(editor.confirmed(current, 11_004).unwrap_err().kind(), io::ErrorKind::NotConnected);
    assert_eq!(outer.next_control_ms(current, 11_004).unwrap_err().kind(), io::ErrorKind::NotConnected);
}

#[test]
fn split_outer_rejects_stale_generation_and_cannot_reopen() {
    let mut editor = session::<()>();
    let mut outer = editor.split_outer().unwrap();
    welcome(&mut outer);
    confirm(&mut outer);

    assert!(editor.confirmed(OnlineMode::Internal(visit(3)), 4).is_err());
    assert!(outer.confirmed(OnlineMode::Internal(visit(2)), 4).is_err());
    assert!(outer.split_outer().is_err());
    assert!(editor.split_outer().is_err());
}

#[test]
fn split_outer_authorizes_detached_stream_then_revokes_on_close() {
    let current = OnlineMode::Internal(visit(2));
    let destination = SocketAddrV4::new(GAME_SERVICE, 60001);
    let mut editor = session::<Cursor<Vec<u8>>>();
    let mut outer = editor.split_outer().unwrap();

    assert!(editor.open_stream(7, 10432, destination, || (current, 0), |_, _| {
        panic!("connect before a confirmed PONG")
    }).is_err());
    welcome(&mut outer);
    confirm(&mut outer);

    let endpoint = outer.connection.as_ref().unwrap().endpoint();
    editor.open_stream(7, 10432, destination, || (current, 4), |to, _| {
        assert_eq!(to, endpoint);
        Ok(Cursor::new(Vec::new()))
    }).unwrap();
    assert_eq!(
        editor.streams[0].1.get_ref(),
        b"SSBUNEX1\x0a\x0d\0\x05\x28\xc0\xea\x61",
    );
    assert_eq!(editor.write(current, 5, 7, b"native").unwrap(), 6);
    outer.close_outer();
    assert_eq!(editor.write(current, 5, 7, b"native").unwrap_err().kind(), io::ErrorKind::NotConnected);
    assert!(editor.streams.is_empty());
}

#[test]
fn split_editor_datagrams_reach_net_peers_with_or_without_a_roster() {
    let current = OnlineMode::Internal(visit(2));
    let mut editor = session::<()>();
    let mut outer = editor.split_outer().unwrap();
    welcome(&mut outer);
    confirm(&mut outer);

    let endpoint = outer.connection.as_ref().unwrap().endpoint();
    let stranger = SocketAddrV4::new(*endpoint.ip(), endpoint.port() + 1);
    let own = Ipv4Addr::new(10, 13, 0, 5);
    let peer = Ipv4Addr::new(10, 13, 2, 8);
    let route = crate::proxy::Route {
        from: SocketAddrV4::new(own, 1234),
        to: SocketAddrV4::new(peer, 4321),
        broadcast: false,
    };
    let mut members = [0; 41];
    members[..5].copy_from_slice(b"SN\x02\x07\x01");
    members[5..9].copy_from_slice(&peer.octets());
    let empty = b"SN\x02\x07\0";
    let mut scratch = [0; 128];
    let reject = |editor: &mut NativeRelay<()>, scratch: &mut [u8], now, route| {
        editor.send_datagram(current, now, route, b"Pia", scratch, |_, _| panic!("invalid DATA sent"))
            .unwrap_err().kind()
    };
    // No roster (the official relay sends none): a unicast address of the relay's net is
    // reached, and only through the admitted listener (operator Ruling 275).
    outer.receive(current, 4, stranger, &members).unwrap();
    editor.send_datagram(current, 4, route, b"Pia", &mut scratch, |to, _| {
        assert_eq!(to, endpoint);
        Ok(())
    }).unwrap();
    // A peer outside the net goes the same way (operator order 2026-12-20, Ruling 502).
    let outside = crate::proxy::Route { to: SocketAddrV4::new(Ipv4Addr::new(10, 14, 2, 8), 4321), ..route };
    editor.send_datagram(current, 4, outside, b"Pia", &mut scratch, |to, _| {
        assert_eq!(to, endpoint);
        Ok(())
    }).unwrap();

    // With a roster (the mock sends one) the same peer is reached the same way.
    outer.receive(current, 5, endpoint, &members).unwrap();
    outer.receive(current, 6, stranger, empty).unwrap();
    let mut wire = Vec::new();
    let mut record = |to, packet: &[u8]| {
        assert_eq!(to, endpoint);
        wire.push(packet.to_vec());
        Ok(())
    };
    editor.send_datagram(current, 6, route, b"Pia", &mut scratch, &mut record).unwrap();
    outer.send_datagram(current, 6, route, b"Pia", &mut scratch, &mut record).unwrap();
    assert_eq!(wire.len(), 2);
    assert_eq!(wire[0], wire[1]);
    assert_eq!(super::super::read_data(&wire[0]).unwrap().1, b"Pia");

    let wrong_source = crate::proxy::Route { from: SocketAddrV4::new(peer, 1234), ..route };
    assert_eq!(reject(&mut editor, &mut scratch, 6, wrong_source), io::ErrorKind::InvalidInput);
    // A roster that empties again changes nothing either way.
    outer.receive(current, 7, endpoint, empty).unwrap();
    editor.send_datagram(current, 7, route, b"Pia", &mut scratch, |to, _| {
        assert_eq!(to, endpoint);
        Ok(())
    }).unwrap();
    editor.send_datagram(current, 7, outside, b"Pia", &mut scratch, |to, _| {
        assert_eq!(to, endpoint);
        Ok(())
    }).unwrap();

    let nat = crate::proxy::Route { to: SocketAddrV4::new(GAME_SERVICE, 10025), ..route };
    editor.send_datagram(current, 7, nat, b"Pia", &mut scratch, |to, _| {
        assert_eq!(to, endpoint);
        Ok(())
    }).unwrap();
    assert_eq!(reject(&mut editor, &mut scratch, 10_004, nat), io::ErrorKind::NotConnected);
}

#[test]
fn service_addresses_and_any_peer_are_reached_only_through_the_admitted_listener() {
    let current = OnlineMode::Internal(visit(2));
    let mut editor = session::<()>();
    let mut outer = editor.split_outer().unwrap();
    welcome(&mut outer);
    confirm(&mut outer);
    let endpoint = outer.connection.as_ref().unwrap().endpoint();
    let own = Ipv4Addr::new(10, 13, 0, 5);
    let second_nat = Ipv4Addr::new(10, 13, 255, 254);
    let peer = Ipv4Addr::new(10, 13, 2, 8);
    let stranger = Ipv4Addr::new(10, 13, 2, 9);
    let route = |to: Ipv4Addr, port: u16| crate::proxy::Route {
        from: SocketAddrV4::new(own, 1234),
        to: SocketAddrV4::new(to, port),
        broadcast: false,
    };
    let mut members = [0; 41];
    members[..5].copy_from_slice(b"SN\x02\x07\x01");
    members[5..9].copy_from_slice(&peer.octets());
    outer.receive(current, 4, endpoint, &members).unwrap();
    let mut scratch = [0; 128];
    let refused = |editor: &mut NativeRelay<()>, scratch: &mut [u8], route| {
        editor.send_datagram(current, 4, route, b"Pia", scratch, |_, _| panic!("refused DATA sent"))
            .unwrap_err().kind() == io::ErrorKind::InvalidInput
    };

    // Any port toward either service address goes out, and only to the admitted listener.
    let mut sent = 0u32;
    for port in 1..=u16::MAX {
        for service in [GAME_SERVICE, second_nat] {
            editor.send_datagram(current, 4, route(service, port), b"Pia", &mut scratch, |to, _| {
                assert_eq!(to, endpoint);
                sent += 1;
                Ok(())
            }).unwrap();
        }
    }
    assert_eq!(sent, 2 * u32::from(u16::MAX));

    // Reached, and still only through the admitted listener: any address outside the relay's
    // net, its network and broadcast addresses (operator order 2026-12-20, Ruling 502).
    let outside = [
        Ipv4Addr::new(10, 14, 2, 9), Ipv4Addr::new(10, 12, 255, 255), Ipv4Addr::new(192, 168, 1, 9),
        Ipv4Addr::new(203, 0, 113, 7), Ipv4Addr::new(10, 13, 0, 0), Ipv4Addr::new(10, 13, 255, 255),
        Ipv4Addr::BROADCAST, Ipv4Addr::UNSPECIFIED,
    ];
    for port in [10025, 10125, 33334, 33335, 60000] {
        for address in outside {
            editor.send_datagram(current, 4, route(address, port), b"Pia", &mut scratch, |to, wire| {
                assert_eq!(to, endpoint);
                assert_eq!(*super::super::read_data(wire).unwrap().0.to.ip(), address);
                Ok(())
            }).unwrap();
        }
        // Stays refused: the seat's own address.
        assert!(refused(&mut editor, &mut scratch, route(own, port)), "{port}");
    }
    // Reached: a unicast address of the net that no roster names (operator Ruling 275).
    editor.send_datagram(current, 4, route(stranger, 4321), b"Pia", &mut scratch, |to, _| {
        assert_eq!(to, endpoint);
        Ok(())
    }).unwrap();
    // Stays refused: port zero, even toward a service address.
    assert!(refused(&mut editor, &mut scratch, route(GAME_SERVICE, 0)));
    // Reached: broadcast, which DATA carries as its plain destination address.
    let broadcast = crate::proxy::Route { broadcast: true, ..route(Ipv4Addr::new(10, 13, 255, 255), 33334) };
    editor.send_datagram(current, 4, broadcast, b"Pia", &mut scratch, |to, _| {
        assert_eq!(to, endpoint);
        Ok(())
    }).unwrap();
    // Stays refused: a source that is not the seat's own address.
    let foreign = crate::proxy::Route { from: SocketAddrV4::new(peer, 1234), ..route(GAME_SERVICE, 33334) };
    assert!(refused(&mut editor, &mut scratch, foreign));
    // A current lobby member is still reached, as before.
    editor.send_datagram(current, 4, route(peer, 4321), b"Pia", &mut scratch, |to, _| {
        assert_eq!(to, endpoint);
        Ok(())
    }).unwrap();

    // Inbound: any sender on any port, but only from the admitted listener and never one
    // that claims the seat's own address.
    let elsewhere = SocketAddrV4::new(*endpoint.ip(), endpoint.port() + 1);
    let mut inbound = |source: SocketAddrV4, from: Ipv4Addr, port: u16| {
        let reply = crate::proxy::Route {
            from: SocketAddrV4::new(from, port),
            to: SocketAddrV4::new(own, 1234),
            broadcast: false,
        };
        let mut packet = [0; 128];
        let n = super::super::data(reply, b"Pia", &mut packet).unwrap();
        outer.receive_datagram(current, 4, source, &packet[..n]).is_some()
    };
    for port in [1, 10025, 33334, 33335, 60000, u16::MAX] {
        assert!(inbound(endpoint, GAME_SERVICE, port), "{port}");
        assert!(inbound(endpoint, second_nat, port), "{port}");
        assert!(inbound(endpoint, stranger, port), "{port}");
        for address in outside {
            assert!(inbound(endpoint, address, port), "{address}:{port}");
            assert!(!inbound(elsewhere, address, port), "{address}:{port}");
        }
        assert!(!inbound(endpoint, own, port), "{port}");
    }
    assert!(!inbound(elsewhere, stranger, 4321));
    assert!(inbound(endpoint, peer, 4321));
    assert!(!inbound(elsewhere, GAME_SERVICE, 33334));
}
#[test]
fn a_parked_visit_sends_nothing_and_the_next_relay_sends_through_its_own_listener() {
    let current = OnlineMode::Internal(visit(2));
    let peer = Ipv4Addr::new(10, 13, 2, 8);
    let route = crate::proxy::Route {
        from: SocketAddrV4::new(Ipv4Addr::new(10, 13, 0, 5), 1234),
        to: SocketAddrV4::new(peer, 4321),
        broadcast: false,
    };
    let mut members = [0; 41];
    members[..5].copy_from_slice(b"SN\x02\x07\x01");
    members[5..9].copy_from_slice(&peer.octets());
    let mut scratch = [0; 128];
    let mut sent = 0;

    // The first visit reaches its peer, then its transport is parked.
    let mut old_editor = session::<()>();
    let mut old_outer = old_editor.split_outer().unwrap();
    welcome(&mut old_outer);
    confirm(&mut old_outer);
    let endpoint = old_outer.connection.as_ref().unwrap().endpoint();
    old_outer.receive(current, 4, endpoint, &members).unwrap();
    old_editor.send_datagram(current, 4, route, b"Pia", &mut scratch, |_, _| { sent += 1; Ok(()) }).unwrap();
    old_outer.close_outer();
    assert_eq!(
        old_editor.send_datagram(current, 5, route, b"Pia", &mut scratch, |_, _| panic!("parked")).unwrap_err().kind(),
        io::ErrorKind::NotConnected,
    );

    // The parked editor stays closed; the next relay sends for itself, roster or not.
    let mut editor = session::<()>();
    let mut outer = editor.split_outer().unwrap();
    welcome(&mut outer);
    confirm(&mut outer);
    assert_eq!(
        old_editor.send_datagram(current, 5, route, b"Pia", &mut scratch, |_, _| panic!("parked")).unwrap_err().kind(),
        io::ErrorKind::NotConnected,
    );
    editor.send_datagram(current, 5, route, b"Pia", &mut scratch, |to, _| {
        assert_eq!(to, endpoint);
        sent += 1;
        Ok(())
    }).unwrap();
    assert_eq!(sent, 2);
}

#[test]
fn split_outer_retires_editor_on_a_control_send_error() {
    let current = OnlineMode::Internal(visit(2));
    let local = SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 1234);
    let mut editor = session::<()>();
    let mut outer = editor.split_outer().unwrap();
    welcome(&mut outer);
    confirm(&mut outer);

    assert!(outer.tick(current, 1_002, local, |_, _| Err(io::ErrorKind::BrokenPipe.into())).is_err());
    assert!(editor.confirmed(current, 1_002).is_err());
}

#[test]
fn invalid_config_cannot_construct_an_internal_session() {
    let good = String::from_utf8(config()).unwrap();
    let ip = endpoint().ip().to_string();
    for wrong in [
        String::new(),
        good.replace("opensmash-internal-v060", "official"),
        good.replace(&ip, "test.invalid"),
        good.replace(&ip, &Ipv4Addr::BROADCAST.to_string()),
        good.replace("39421", "0"),
        good.replace("39421", "65536"),
        good.replace("SeatPairCaseSensitive", "smash"),
        good.replace("SeatPairCaseSensitive", ""),
        good.replace("\"service\"", "\"service\":\"duplicate\",\"service\""),
    ] {
        assert!(InternalService::parse(wrong.as_bytes()).is_err());
    }
}

#[test]
fn private_listener_uses_its_configured_port_for_admission_and_heartbeat() {
    let port = official::PORT + 1;
    let bytes = String::from_utf8(config()).unwrap().replace("39421", &port.to_string());
    let mode = OnlineMode::Internal(visit(2));
    let mut relay = InternalService::parse(bytes.as_bytes()).unwrap()
        .begin::<()>(mode, [3; 8], super::super::name("test"), &[(0x01020304, "Mod")]).unwrap();
    assert_eq!(relay.connection.as_ref().unwrap().endpoint().port(), port);
    welcome(&mut relay);
    let mut pong = [0; 17];
    pong[..4].copy_from_slice(b"SN\x02\x05");
    pong[4..12].copy_from_slice(&2u64.to_be_bytes());
    pong[16] = 1;
    relay.receive(mode, 3, endpoint(), &pong).unwrap();
    assert!(!relay.confirmed(mode, 3).unwrap());
    confirm(&mut relay);
    assert!(relay.confirmed(mode, 3).unwrap());
}

#[test]
fn internal_bootstrap_binds_udp_and_both_native_streams() {
    let mut relay = session::<TcpStream>();
    let current = || (OnlineMode::Internal(visit(2)), 3);
    let auth = SocketAddrV4::new(GAME_SERVICE, 60000);
    let refused = |_, _| -> io::Result<TcpStream> { panic!("unauthorized TCP connect") };
    assert!(relay.open_stream(8, 4321, auth, current, refused).is_err());
    welcome(&mut relay);
    assert!(relay.open_stream(8, 4321, auth, current, refused).is_err());
    confirm(&mut relay);
    for target in [endpoint(), SocketAddrV4::new(GAME_SERVICE, 80)] {
        assert!(relay
            .open_stream(8, 4321, target, current, refused)
            .is_err());
    }

    let socket = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    let fixture_address = socket.local_addr().unwrap();
    let peer = thread::spawn(move || {
        for port in [60000u16, 60001] {
            let (mut client, _) = socket.accept().unwrap();
            client
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let mut input = [0; 20];
            client.read_exact(&mut input).unwrap();
            assert_eq!(&input[..8], b"SSBUNEX1");
            assert_eq!(&input[8..12], &[10, 13, 0, 5]);
            assert_eq!(&input[12..14], &4321u16.to_be_bytes());
            assert_eq!(&input[14..16], &port.to_be_bytes());
            assert_eq!(&input[16..], b"game");
            client.write_all(b"native").unwrap();
        }
    });
    for (fd, port) in [(8, 60000), (9, 60001)] {
        relay
            .open_stream(
                fd,
                4321,
                SocketAddrV4::new(GAME_SERVICE, port),
                current,
                |to, timeout| {
                    assert_eq!(to, endpoint());
                    let stream = TcpStream::connect_timeout(&fixture_address, timeout)?;
                    stream.set_read_timeout(Some(timeout))?;
                    Ok(stream)
                },
            )
            .unwrap();
        assert_eq!(
            relay
                .write(OnlineMode::Internal(visit(2)), 4, fd, b"game")
                .unwrap(),
            4
        );
        let mut response = [0; 6];
        let mut filled = 0;
        while filled < response.len() {
            let n = relay
                .read(
                    OnlineMode::Internal(visit(2)),
                    4,
                    fd,
                    &mut response[filled..],
                )
                .unwrap();
            assert_ne!(n, 0);
            filled += n;
        }
        assert_eq!(&response, b"native");
        relay.close_stream(fd);
        assert!(relay
            .write(OnlineMode::Internal(visit(2)), 4, fd, b"x")
            .is_err());
    }
    peer.join().unwrap();
}

#[test]
fn retired_admission_cannot_write_or_reopen_a_tunnel() {
    let target = SocketAddrV4::new(GAME_SERVICE, 60000);
    for (new_visit, now) in [
        (OnlineMode::Closed, 4),
        (OnlineMode::Nintendo, 4),
        (OnlineMode::OfficialRooms(visit(2)), 4),
        (OnlineMode::Internal(visit(3)), 4),
        (OnlineMode::Internal(visit(2)), 10_004),
    ] {
        let mut relay = session::<Cursor<Vec<u8>>>();
        welcome(&mut relay);
        confirm(&mut relay);
        relay
            .open_stream(
                1,
                4321,
                target,
                || (OnlineMode::Internal(visit(2)), 4),
                |_, _| Ok(Cursor::new(Vec::new())),
            )
            .unwrap();
        assert!(relay.write(new_visit, now, 1, b"stale").is_err());
        assert!(relay.streams.is_empty());
        assert!(relay
            .open_stream(
                2,
                4322,
                target,
                || (OnlineMode::Internal(visit(2)), now),
                |_, _| panic!("retired visit connected")
            )
            .is_err());
    }
    let mut relay = session::<Cursor<Vec<u8>>>();
    welcome(&mut relay);
    confirm(&mut relay);
    let owner = Cell::new(OnlineMode::Internal(visit(2)));
    assert!(relay
        .open_stream(
            3,
            4321,
            target,
            || (owner.get(), 4),
            |_, _| {
                owner.set(OnlineMode::Closed);
                Ok(Cursor::new(Vec::new()))
            }
        )
        .is_err());
    assert!(relay.streams.is_empty());
}

#[test]
fn pia_datagrams_preserve_endpoints_with_or_without_a_roster() {
    use crate::proxy::Route;
    let mut relay = session::<Cursor<Vec<u8>>>();
    welcome(&mut relay);
    confirm(&mut relay);
    let mode = OnlineMode::Internal(visit(2));
    let own = SocketAddrV4::new(Ipv4Addr::new(10, 13, 0, 5), 24567);
    let peer = SocketAddrV4::new(Ipv4Addr::new(10, 13, 0, 6), 24568);
    let nat = SocketAddrV4::new(GAME_SERVICE, 10025);
    let mut scratch = [0; 64];
    let route = |from, to| Route {
        from,
        to,
        broadcast: false,
    };
    let mut members = vec![0; 41];
    members[..5].copy_from_slice(b"SN\x02\x07\x01");
    members[5..9].copy_from_slice(&peer.ip().octets());
    let already_sent =
        |_: SocketAddrV4, _: &[u8]| -> io::Result<()> { panic!("unexpected UDP write") };
    // A peer outside the relay's net still goes to the admitted listener (Ruling 502).
    relay
        .send_datagram(
            mode,
            4,
            route(own, SocketAddrV4::new(Ipv4Addr::new(10, 14, 0, 6), 24568)),
            b"data",
            &mut scratch,
            |physical, _| {
                assert_eq!(physical, endpoint());
                Ok(())
            },
        )
        .unwrap();
    relay
        .send_datagram(mode, 4, route(own, peer), b"data", &mut scratch, |physical, _| {
            assert_eq!(physical, endpoint());
            Ok(())
        })
        .unwrap();
    relay.receive(mode, 4, endpoint(), &members).unwrap();
    for target in [nat, peer] {
        relay
            .send_datagram(
                mode,
                5,
                route(own, target),
                b"data",
                &mut scratch,
                |physical, wire| {
                    assert_eq!(physical, endpoint());
                    assert_eq!(
                        super::super::read_data(wire),
                        Some((route(own, target), &b"data"[..]))
                    );
                    Ok(())
                },
            )
            .unwrap();
    }
    assert!(relay
        .send_datagram(mode, 5, route(peer, nat), b"x", &mut scratch, already_sent)
        .is_err());
    let alt_nat = SocketAddrV4::new(Ipv4Addr::new(10, 13, 255, 254), 10125);
    for from in [peer, alt_nat] {
        let n = super::super::data(route(from, own), b"reply", &mut scratch).unwrap();
        assert_eq!(
            relay.receive_datagram(mode, 6, endpoint(), &scratch[..n]),
            Some((route(from, own), &b"reply"[..]))
        );
        assert!(relay
            .receive_datagram(mode, 6, peer, &scratch[..n])
            .is_none());
    }
    relay
        .receive(mode, 7, endpoint(), b"SN\x02\x07\x00")
        .unwrap();
    relay
        .send_datagram(mode, 8, route(own, peer), b"x", &mut scratch, |physical, _| {
            assert_eq!(physical, endpoint());
            Ok(())
        })
        .unwrap();
    assert!(relay
        .send_datagram(
            OnlineMode::Nintendo,
            8,
            route(own, nat),
            b"x",
            &mut scratch,
            already_sent
        )
        .is_err());
}

#[test]
fn developer_selection_requires_current_visit_and_measured_vector() {
    fn read_config(
        config: Vec<u8>,
        mode: impl Fn() -> OnlineMode,
    ) -> io::Result<NativeRelay<Cursor<Vec<u8>>>> {
        developer::select(
            mode,
            || Ok(Cursor::new(config)),
            [3; 8],
            super::super::name("test"),
        )
    }
    let plain = String::from_utf8(config()).unwrap();
    let injected = |vector: &str| {
        format!(r#"{},"mod_vector":"{vector}"}}"#, &plain[..plain.len() - 1]).into_bytes()
    };
    let mode = || OnlineMode::Internal(visit(2));
    assert!(read_config(config(), mode).is_err());
    for malformed in [
        "",
        "0",
        "zz",
        "01",
        "0101020304034d6f",
        "0000",
        "0101020304020041",
    ] {
        assert!(read_config(injected(malformed), mode).is_err());
    }
    for wrong in [
        OnlineMode::Nintendo,
        OnlineMode::OfficialRooms(visit(2)),
        OnlineMode::Closed,
    ] {
        let result = developer::select::<Cursor<Vec<u8>>, Cursor<Vec<u8>>>(
            || wrong,
            || panic!("developer settings read outside selected backend"),
            [3; 8],
            [0; 32],
        );
        assert!(result.is_err());
    }
    let changing = Cell::new(0);
    assert!(read_config(injected("00"), || {
        let before = changing.replace(1);
        if before == 0 {
            mode()
        } else {
            OnlineMode::Closed
        }
    })
    .is_err());
    let mut relay = read_config(injected("0101020304034d6f64"), mode).unwrap();
    welcome(&mut relay);
    confirm(&mut relay);
    assert!(relay.confirmed(mode(), 4).unwrap());
}

#[test]
fn native_cache_load_is_atomic_and_bound_to_an_admitted_installation() {
    let current = OnlineMode::Internal(visit(2));
    let nickname = super::super::name("Seat");
    let mut contents = [0xab; 160];
    let mut length = usize::MAX;
    let install = |id: &str| identity::Install::from_config(id.as_bytes(), &nickname);
    for bad in [
        r#""1234567890ABCDE0""#,
        r#""1234567890abcdef0""#,
        r#""12""#,
        "null",
    ] {
        assert!(install(bad).is_err());
    }
    let mut relay = session::<()>();
    welcome(&mut relay);
    confirm(&mut relay);
    assert!(relay
        .load_account_cache(current, 4, &mut contents, &mut length)
        .is_err());
    let mut id = [0; 8];
    assert!(relay.load_account_id(current, 4, &mut id).is_err());
    assert!(id == [0; 8]);
    let fixture = r#""0123456789abcdef""#;
    let mut relay = session::<()>();
    relay.identity = Some(install(fixture).unwrap());
    welcome(&mut relay);
    assert!(relay
        .load_account_cache(current, 2, &mut contents, &mut length)
        .is_err());
    confirm(&mut relay);
    let expected = [
        b"ssbu-port.1.".as_slice(),
        &fixture.as_bytes()[1..17],
        b".Seat",
    ]
    .concat();
    assert!(relay
        .load_account_cache(current, 4, &mut contents[..expected.len()], &mut length)
        .is_err());
    assert!(contents.iter().all(|b| *b == 0xab) && length == usize::MAX);
    relay
        .load_account_cache(current, 4, &mut contents, &mut length)
        .unwrap();
    relay.load_account_id(current, 4, &mut id).unwrap();
    assert!(u64::from_le_bytes(id) == 0x0123456789abcdef);
    assert!(length == expected.len() && contents[..length] == expected);
    assert!(contents[length] == 0 && contents[length + 1] == 0xab);
    contents.fill(0xab);
    assert!(relay
        .load_account_cache(
            OnlineMode::OfficialRooms(visit(2)),
            5,
            &mut contents,
            &mut length
        )
        .is_err());
    assert!(relay.identity.is_none() && contents.iter().all(|b| *b == 0xab));
}

#[test]
fn private_installation_and_live_lease_must_match_the_selected_visit() {
    let mut relay = session::<()>();
    let owner = OnlineMode::Internal(visit(2));
    assert!(relay.check_installation(owner).is_err());
    relay.identity = Some(identity::Install::from_config(br#""0000000000000001""#, &super::super::name("test")).unwrap());
    assert!(relay.check_installation(OnlineMode::Closed).is_err());
    assert!(relay.check_installation(OnlineMode::Internal(visit(3))).is_err());
    assert!(relay.check_installation(owner).is_ok());
    let endpoint = relay.prepared_endpoint().unwrap();
    assert!(relay.confirmed_for_connect().is_none());
    let mut outer = relay.split_outer().unwrap();
    assert_eq!(outer.prepared_endpoint(), Some(endpoint));
    assert_eq!(relay.prepared_endpoint(), Some(endpoint));
    let confirmed = relay.confirmed_for_connect().unwrap();
    assert!(!confirmed(owner, 0));
    welcome(&mut outer);
    confirm(&mut outer);
    assert!(confirmed(owner, 4));
    assert!(!confirmed(OnlineMode::Internal(visit(3)), 4));
    assert!(!confirmed(owner, u64::MAX));
    outer.close_outer();
    assert!(!confirmed(owner, 4));
}


#[test]
fn fixture_selection_loads_only_its_bound_settings_and_installation() {
    let owner = bound(ServiceId::Internal, 8);
    let eden = bound(ServiceId::EdenNso, 8);
    let official = bound(ServiceId::OpenSmash, 8);
    let endpoint = config();
    let plain = std::str::from_utf8(&endpoint).unwrap().trim_end_matches('}');
    let payload = format!(r#"{plain},"mod_vector":"00","install_identity":"0000000000000001"}}"#);
    let missing = format!(r#"{plain},"mod_vector":"00"}}"#);
    let label = super::super::name("Fixture");
    let settings = developer::fixture_settings(owner.service).unwrap();
    for foreign in [eden, official] {
        assert!(developer::fixture_settings(foreign.service).is_none());
        assert!(developer::select_fixture::<(), Cursor<&[u8]>>(
            foreign, || Some(foreign), |_| panic!("foreign service opened fixture credentials"),
            [3; 8], label, None,
        ).is_err());
        assert!(developer::select_fixture::<(), Cursor<&[u8]>>(
            owner, || Some(foreign), |_| panic!("wrong selection opened fixture credentials"),
            [3; 8], label, None,
        ).is_err());
    }
    let mut attempted = Vec::new();
    let absent = developer::select_fixture::<(), Cursor<&[u8]>>(
        owner,
        || Some(owner),
        |path| {
            attempted.push(path.to_owned());
            Err(io::ErrorKind::NotFound.into())
        },
        [3; 8], label, None,
    );
    assert_eq!(attempted, [settings.to_owned()]);
    assert_eq!(absent.err().unwrap().kind(), io::ErrorKind::NotFound);
    let open = |path: &std::ffi::CStr| {
        assert_eq!(path, settings);
    };
    let rejected = developer::select_fixture::<(), _>(
        owner, || Some(owner), |path| {
            open(path);
            Ok(Cursor::new(missing.as_bytes()))
        },
        [3; 8], label, None,
    );
    assert!(rejected.is_err());

    let current = Cell::new(owner);
    let interrupted = developer::select_fixture::<(), _>(
        owner, || Some(current.get()), |path| {
            open(path);
            current.set(eden);
            Ok(Cursor::new(payload.as_bytes()))
        },
        [3; 8], label, None,
    );
    assert_eq!(interrupted.err().unwrap().kind(), io::ErrorKind::Interrupted);
    let relay = developer::select_fixture::<(), _>(
        owner, || Some(owner), |path| {
            open(path);
            Ok(Cursor::new(payload.as_bytes()))
        },
        [3; 8], label, None,
    ).unwrap();
    let mode = OnlineMode::Internal(relay.visit);
    assert!(relay.private_image_binding(owner, mode).is_ok());
    assert!(relay.private_image_binding(eden, mode).is_err());
    assert!(relay.private_image_binding(official, mode).is_err());
}

#[test]
fn a_file_rows_endpoint_wins_over_the_settings_file_in_any_address_range() {
    use super::service::Endpoint;
    let mut settings = config();
    assert!(settings.pop() == Some(b'}'));
    settings.extend_from_slice(br#","mod_vector":"00","install_identity":"0000000000000001"}"#);
    let owner = bound(ServiceId::File1, 5);
    let nick = super::super::name("Fixture");
    let open = |endpoint: Option<Endpoint>| developer::select_fixture_at::<(), _>(
        owner, || Some(owner), |_| Ok(Cursor::new(&settings)), [3; 8], nick, None, endpoint,
    );
    let row = |host: Ipv4Addr, port: u16, code: &'static str| Some(Endpoint { host, port, code });

    let mut relay = open(row(Ipv4Addr::new(10, 1, 2, 3), 4242, "LabCode")).ok().unwrap();
    // The destination is the row's host and port, not the settings file's.
    assert_eq!(relay.connection.as_ref().unwrap().endpoint().ip(), &Ipv4Addr::new(10, 1, 2, 3));
    assert_eq!(relay.connection.as_ref().unwrap().endpoint().port(), 4242);
    // The join carries the row's code.
    let mode = OnlineMode::Internal(relay.visit);
    let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234);
    let mut joins = 0;
    relay.tick(mode, 0, local, |_, packet| {
        assert!(packet[12..19] == *b"LabCode");
        joins += 1;
        Ok(())
    }).unwrap();
    assert_eq!(joins, 1);

    // A public address is a destination like any other (operator order 2026-12-20, Ruling 502).
    let public = open(row(Ipv4Addr::new(203, 0, 113, 7), 4242, "LabCode")).ok().unwrap();
    assert_eq!(public.connection.as_ref().unwrap().endpoint(), SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 7), 4242));
    // An unspecified address, port zero, an empty code, or no endpoint at all for a file row is an error.
    for bad in [row(Ipv4Addr::UNSPECIFIED, 1, "c"), row(Ipv4Addr::new(10, 1, 2, 3), 0, "c"),
                row(Ipv4Addr::new(10, 1, 2, 3), 1, ""), None] {
        assert_eq!(open(bad).err().map(|error| error.kind()), Some(io::ErrorKind::PermissionDenied));
    }
    // The mock row without an override still reads its destination from the settings file.
    let mock = bound(ServiceId::Internal, 5);
    let plain = developer::select_fixture_at::<(), _>(
        mock, || Some(mock), |_| Ok(Cursor::new(&settings)), [3; 8], nick, None, None,
    ).ok().unwrap();
    assert_eq!(plain.connection.as_ref().unwrap().endpoint(), endpoint());
}

#[test]
fn explicit_solo_namespaces_share_the_room_join_encoder() {
    use super::solo::{Destination, Preferences};
    let mut settings = config();
    assert!(settings.pop() == Some(b'}'));
    settings.extend_from_slice(br#","mod_vector":"00","install_identity":"0000000000000001"}"#);
    let game = profile::NativeProfile::visit(7).unwrap();
    let mode = OnlineMode::Internal(game);
    let owner = bound(ServiceId::Internal, 7);
    let region = official::Region::Europe;
    let nick = super::super::name("Fixture");
    let local = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1234);
    for text in [None, Some(String::from("q")), Some("Ab".repeat(16))] {
        let choice = Preferences::new(Destination::InternalEndpoint, text).unwrap();
        let (_, code) = choice.fields();
        let namespace = code.unwrap_or("smash");
        let signed = region.join_namespace([1; 8], nick, namespace, b"x").unwrap();
        let mut mock: NativeRelay<()> = developer::select_fixture(
            owner, || Some(owner), |_| Ok(Cursor::new(&settings)), [1; 8], nick, Some(namespace),
        ).unwrap();
        let mut joins = 0;
        mock.tick(mode, 0, local, |_, packet| {
            assert!(packet[..122] == signed.bytes.bytes()[..122]);
            assert!(packet[12..12 + namespace.len()] == *namespace.as_bytes());
            assert!(packet[12 + namespace.len()..44].iter().all(|&b| b == 0));
            joins += 1;
            Ok(())
        }).unwrap();
        assert_eq!(joins, 1);
    }
}
