use super::*;
use std::{net::Ipv4Addr, num::NonZeroU32};

fn bound(id: ServiceId, generation: u32) -> BoundService {
    BoundService {
        service: id,
        generation: NonZeroU32::new(generation).unwrap(),
    }
}

fn entries() -> Vec<Destination> {
    let host = Ipv4Addr::new(192, 168, 88, 54);
    [
        (Role::Auth, "auth-lp1.example", 100),
        (Role::Secure, "secure.example", 101),
        (Role::NatPrimary, "nat1.example", 102),
        (Role::NatSecondary, "nat2.example", 103),
    ]
    .into_iter()
    .map(|(role, name, port)| Destination {
        role,
        name: name.into(),
        guest_port: port,
        tls_name: role.stream().then(|| std::ffi::CString::new(name).unwrap()),
        listener: SocketAddrV4::new(host, port + 1000),
    })
    .collect()
}

#[test]
fn only_declared_names_and_role_tuples_resolve() {
    let owner = bound(ServiceId::EdenNso, 4);
    let routes = Routes::new(owner, entries().into_boxed_slice(), Box::default()).unwrap();
    let listener = entries()[0].listener;
    for name in ["auth-lp1.example", "AUTH-LP1.EXAMPLE.", "auth-%.example"] {
        assert!(routes.resolve(owner, name) == Some(*listener.ip()));
    }
    for name in [
        "auth",
        "*.example",
        "auth-lp1.example..",
        "auth-%.%.example",
        "auth-lp1.example.invalid",
        "",
    ] {
        assert!(routes.resolve(owner, name).is_none());
    }
    let target = SocketAddrV4::new(*listener.ip(), 100);
    assert!(routes.redirect(owner, Role::Auth, target) == Some(listener));
    for role in [Role::Secure, Role::NatPrimary, Role::NatSecondary] {
        assert!(routes.redirect(owner, role, target).is_none());
    }
    assert!(routes
        .redirect(owner, Role::Auth, SocketAddrV4::new(*listener.ip(), 0))
        .is_none());
    for other in [bound(ServiceId::Internal, 4), bound(ServiceId::EdenNso, 5)] {
        assert!(routes.resolve(other, "auth-lp1.example").is_none());
        assert!(routes.redirect(other, Role::Auth, target).is_none());
    }
}

#[test]
fn ambiguous_or_incomplete_fixture_does_not_open() {
    let owner = bound(ServiceId::EdenNso, 1);
    for edit in 0..5 {
        let mut table = entries();
        match edit {
            0 => {
                table.pop();
            }
            1 => {
                table[1].name = "*.example".into();
            }
            2 => {
                table[1].guest_port = table[0].guest_port;
            }
            3 => {
                table[1].listener = table[0].listener;
            }
            _ => {
                table[1].listener.set_ip(Ipv4Addr::UNSPECIFIED);
            }
        }
        assert!(Routes::new(owner, table.into_boxed_slice(), Box::default()).is_err());
    }
    assert!(Routes::new(
        bound(ServiceId::Internal, 1),
        entries().into_boxed_slice(),
        Box::default()
    )
    .is_err());
}

#[test]
fn both_consumers_read_only_the_same_live_seat() {
    use super::seat::Seat;
    let owner = bound(ServiceId::EdenNso, 2);
    let value = [b'X'; 0xc00];
    let seat = Seat::new(owner, NonZeroU32::MIN, *b"US", &value).unwrap();
    let mut preflight = [0; 0xc00];
    let mut worker = [0xa5; 0xc01];
    assert_eq!(
        seat.read_preflight(owner, &mut preflight),
        Some(value.len())
    );
    assert!(matches!(
        seat.read_acquisition(owner, &mut worker),
        Some((0xc00, 1))
    ));
    assert!(worker[..value.len()] == preflight && preflight == value && worker[value.len()] == 0);
    assert!(seat.country(owner) == Some(*b"US\0\0"));
    let closed = |seat: &Seat, wrong: BoundService| {
        let mut sentinel = [0xa5; 0xc01];
        assert!(seat.country(wrong).is_none());
        assert!(seat.read_preflight(wrong, &mut sentinel).is_none());
        assert!(seat.read_acquisition(wrong, &mut sentinel).is_none());
        assert!(seat.native_login(wrong).is_none());
        assert!(seat.poll_preflight(wrong, 8, true).is_err());
        assert!(sentinel.iter().all(|byte| *byte == 0xa5));
    };
    for wrong in [bound(ServiceId::Internal, 2), bound(ServiceId::EdenNso, 3)] {
        closed(&seat, wrong);
    }
    let mut short = [0xa5; 0xc00];
    assert!(seat.read_acquisition(owner, &mut short).is_none());
    assert!(short.iter().all(|byte| *byte == 0xa5));
}

#[test]
fn seat_token_stays_the_visits_token_until_the_visit_is_retired() {
    use super::seat::Seat;
    let owner = bound(ServiceId::EdenNso, 2);
    let seat = Seat::new(owner, NonZeroU32::MIN, *b"US", b"visit-token").unwrap();
    // The title re-asks through a new account-cache task whenever it signs in
    // again. Every such round in the visit reads the same token; no clock is
    // an input to any read.
    for task in [8, 16, 24] {
        assert!(matches!(seat.poll_preflight(owner, task, true), Ok(None)));
        let ensured = seat.poll_preflight(owner, task, false).unwrap().unwrap();
        assert_eq!(ensured.to_bytes(), b"visit-token");
        let (number, login) = seat.native_login(owner).unwrap();
        assert_eq!((number, login.to_bytes()), (1, &b"visit-token"[..]));
        let mut preflight = [0; 16];
        assert_eq!(seat.read_preflight(owner, &mut preflight), Some(11));
        let mut worker = [0; 16];
        assert_eq!(seat.read_acquisition(owner, &mut worker), Some((11, 1)));
        assert_eq!(&preflight[..12], b"visit-token\0");
        assert_eq!(&worker[..12], b"visit-token\0");
        assert_eq!(seat.country(owner), Some(*b"US\0\0"));
        assert!(seat.available(owner));
    }
    // Withdrawal is the only end, and it ends every read at once.
    seat.retire();
    assert!(!seat.available(owner));
    assert!(seat.country(owner).is_none());
    assert!(seat.native_login(owner).is_none());
    assert!(seat.poll_preflight(owner, 32, true).is_err());
    let mut sentinel = [0xa5; 16];
    assert!(seat.read_preflight(owner, &mut sentinel).is_none());
    assert!(seat.read_acquisition(owner, &mut sentinel).is_none());
    assert!(sentinel.iter().all(|byte| *byte == 0xa5));
}

#[test]
fn failed_or_stale_handshake_cannot_publish_admission() {
    use std::cell::Cell;
    let owner = bound(ServiceId::EdenNso, 6);
    for fail in [Role::Auth, Role::Secure] {
        let routes = Routes::new(owner, entries().into_boxed_slice(), Box::default()).unwrap();
        let mut attempted = Vec::new();
        let result = routes.verify_roles(
            std::sync::Arc::from(&b"test CA"[..]),
            || Some(owner),
            |role, _| {
                let role = role.role;
                attempted.push(role);
                if role == fail {
                    Err(io::ErrorKind::PermissionDenied.into())
                } else {
                    Ok(())
                }
            },
        );
        assert!(result.is_err() && attempted.last() == Some(&fail));
    }
    for revoke in [Role::Auth, Role::Secure] {
        let routes = Routes::new(owner, entries().into_boxed_slice(), Box::default()).unwrap();
        let current = Cell::new(Some(owner));
        assert!(routes
            .verify_roles(
                std::sync::Arc::from(&b"test CA"[..]),
                || current.get(),
                |role, _| {
                    if role.role == revoke {
                        current.set(None);
                    }
                    Ok(())
                }
            )
            .is_err());
    }
}

pub(crate) fn peer_visit(owner: BoundService, peers: &[Ipv4Addr]) -> Admitted {
    Routes::new(owner, entries().into_boxed_slice(), peers.into())
        .unwrap()
        .verify_roles(std::sync::Arc::from(&b"test CA"[..]), || Some(owner), |_, _| Ok(()))
        .unwrap()
}

#[test]
fn matched_peer_is_a_listed_literal_of_this_visit_only_in_any_range() {
    let owner = bound(ServiceId::EdenNso, 6);
    let peer = Ipv4Addr::new(192, 168, 88, 60);
    let unconverted = Ipv4Addr::new(192, 168, 88, 61);
    let unlisted = Ipv4Addr::new(192, 168, 88, 62);
    let public = Ipv4Addr::new(203, 0, 113, 7);
    let visit = peer_visit(owner, &[peer, unconverted, public]);
    let at = SocketAddrV4::new;
    let others = [bound(ServiceId::EdenNso, 7), bound(ServiceId::Internal, 6)];

    // A listed peer is closed until the title converts its station literal.
    for inbound in [false, true] {
        assert!(visit.datagram(owner, at(peer, 50000), inbound).is_none());
    }
    // Nothing but an address on this visit's list is recorded.
    for literal in [unlisted, Ipv4Addr::LOCALHOST, Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST] {
        assert!(!visit.matched(owner, literal), "{literal}");
    }
    for other in others {
        assert!(!visit.matched(other, peer));
    }
    assert!(!visit.allows_peer(owner, at(peer, 50000)));

    assert!(visit.matched(owner, peer));
    for inbound in [false, true] {
        for port in [1, 50000, u16::MAX] {
            assert_eq!(visit.datagram(owner, at(peer, port), inbound), Some(at(peer, port)), "{port}");
        }
        assert!(visit.datagram(owner, at(peer, 0), inbound).is_none());
        for closed in [unconverted, unlisted, public, Ipv4Addr::LOCALHOST] {
            assert!(visit.datagram(owner, at(closed, 50000), inbound).is_none(), "{closed}");
        }
        for other in others {
            assert!(visit.datagram(other, at(peer, 50000), inbound).is_none());
        }
    }
    // Each listed peer is recorded on its own.
    assert!(visit.matched(owner, unconverted));
    assert!(visit.allows_peer(owner, at(unconverted, 50000)));
    // A listed peer outside the private ranges is admitted the same way (Ruling 502).
    assert!(visit.datagram(owner, at(public, 50000), false).is_none());
    assert!(visit.matched(owner, public));
    for inbound in [false, true] {
        assert_eq!(visit.datagram(owner, at(public, 50000), inbound), Some(at(public, 50000)));
        assert!(visit.datagram(owner, at(public, 0), inbound).is_none());
    }

    // The next visit starts with nobody matched.
    let next = bound(ServiceId::EdenNso, 7);
    let later = peer_visit(next, &[peer]);
    assert!(later.datagram(next, at(peer, 50000), false).is_none());
    assert!(!later.matched(owner, peer));
}

#[test]
fn nat_rows_still_translate_when_the_peer_seat_shares_the_listener_address() {
    let owner = bound(ServiceId::EdenNso, 6);
    let row = &entries()[2];
    let host = *row.listener.ip();
    let visit = peer_visit(owner, &[host]);
    let guest = SocketAddrV4::new(host, row.guest_port);
    assert!(visit.matched(owner, host));
    assert_eq!(visit.datagram(owner, guest, false), Some(row.listener));
    assert_eq!(visit.datagram(owner, row.listener, true), Some(guest));
    let pia = SocketAddrV4::new(host, 50000);
    assert_eq!(visit.datagram(owner, pia, false), Some(pia));
    assert_eq!(visit.datagram(owner, pia, true), Some(pia));
}

#[test]
fn only_a_literal_the_title_keeps_can_name_a_peer() {
    let literal = Ipv4Addr::new(192, 168, 88, 60);
    let listener = Ipv4Addr::new(192, 168, 88, 54);
    for (conversion, native, kept) in [
        (Conversion::Native, Some(literal), Some(literal)),
        // A peer seat on the listeners' machine: the route answer is its literal.
        (Conversion::Route(listener), Some(listener), Some(listener)),
        // A route name has no literal. A route answer never renames a literal.
        (Conversion::Route(listener), None, None),
        (Conversion::Route(listener), Some(literal), None),
        (Conversion::Refused, Some(literal), None),
        (Conversion::Refused, None, None),
    ] {
        assert_eq!(kept_literal(conversion, native), kept, "{conversion:?} {native:?}");
    }
    // The shipped rule keeps a peer's literal; the refusing rule names nobody.
    for (policy, kept) in [(STATION_LITERALS, Some(literal)), (Literals::Refuse, None)] {
        assert_eq!(kept_literal(station_conversion(policy, None, Some(literal)), Some(literal)), kept);
    }
}

pub(crate) fn admitted_fixture(owner: BoundService) -> Admitted {
    Routes::new(owner, entries().into_boxed_slice(), Box::default())
        .unwrap()
        .verify_roles(std::sync::Arc::from(&b"test CA"[..]), || Some(owner), |_, _| Ok(()))
        .unwrap()
}

#[test]
fn native_stream_lookup_keeps_tls_names_ports_and_visits_separate() {
    let owner = bound(ServiceId::EdenNso, 9);
    let visit = admitted_fixture(owner);
    let expected = *entries()[0].listener.ip();
    assert_eq!(visit.stream_address(owner, "AUTH-%.EXAMPLE", None), Some(expected));
    assert_eq!(visit.stream_address(owner, "secure.example", Some(101)), Some(expected));
    assert_eq!(visit.stream_address(owner, &expected.to_string(), Some(100)), Some(expected));
    assert!(visit.stream_address(owner, "secure.example", Some(100)).is_none());
    assert!(visit.stream_address(owner, "nat1.example", None).is_none());
    assert!(visit.stream_address(owner, "auth-lp1.example.invalid", Some(100)).is_none());
    assert!(visit.stream_address(bound(ServiceId::EdenNso, 10), "secure.example", None).is_none());
}

#[test]
fn station_conversion_keeps_routes_and_only_the_literals_its_rule_names() {
    use Conversion::{Native, Refused, Route};
    let owner = bound(ServiceId::EdenNso, 9);
    let visit = admitted_fixture(owner);
    let listener = *entries()[0].listener.ip();
    let stale = bound(ServiceId::EdenNso, 10);
    // (string the title converts, the visit asked) -> Refuse, Any.
    // The game's own conversion succeeds exactly when the string is a literal.
    let table: [(&str, BoundService, [Conversion; 2]); 14] = [
        ("auth-%.example", owner, [Route(listener); 2]),
        ("secure.example", owner, [Route(listener); 2]),
        ("192.168.88.54", owner, [Route(listener); 2]),
        // A stale visit has no route. The listener is then an ordinary literal.
        ("192.168.88.54", stale, [Refused, Native]),
        ("secure.example", stale, [Refused; 2]),
        // This seat's or a peer's station address, in any range (Ruling 502).
        ("192.168.88.77", owner, [Refused, Native]),
        ("10.0.0.9", owner, [Refused, Native]),
        ("172.16.0.1", owner, [Refused, Native]),
        ("172.31.255.254", owner, [Refused, Native]),
        ("169.254.7.7", owner, [Refused, Native]),
        ("172.32.0.1", owner, [Refused, Native]),
        ("203.0.113.7", owner, [Refused, Native]),
        ("127.0.0.1", owner, [Refused, Native]),
        // Names that are not stream routes never convert natively.
        ("nat1.example", owner, [Refused; 2]),
    ];
    for (text, asked, expected) in table {
        let route = visit.stream_address(asked, text, None);
        let native = text.parse::<Ipv4Addr>().ok();
        for (policy, expected) in [Literals::Refuse, Literals::Any].into_iter().zip(expected) {
            assert_eq!(station_conversion(policy, route, native), expected, "{text}");
        }
    }
    // A failed native conversion carries no address, whatever w8 held.
    assert_eq!(station_conversion(Literals::Any, None, None), Refused);
}

#[test]
fn pending_preflight_belongs_to_the_original_task_and_visit() {
    let current = bound(ServiceId::EdenNso, 8);
    let stale = bound(ServiceId::EdenNso, 7);
    let seat = seat::Seat::new(current, NonZeroU32::MIN, *b"CA", b"fixture").unwrap();
    assert!(seat.poll_preflight(current, 8, false).is_err());
    assert!(matches!(
        seat.poll_preflight(current, 8, true),
        Ok(None)
    ));
    assert!(seat.poll_preflight(stale, 8, false).is_err());
    assert!(seat.poll_preflight(current, 16, false).is_err());
    let token = seat
        .poll_preflight(current, 8, false)
        .unwrap()
        .unwrap();
    assert!(token.to_bytes() == b"fixture");
    assert!(seat.poll_preflight(current, 8, false).is_err());
}

#[test]
fn title_tls_uses_the_preflight_anchor_and_the_connected_roles_name() {
    let owner = bound(ServiceId::EdenNso, 1);
    let routes = Routes::new(owner, entries().into_boxed_slice(), Box::default()).unwrap();
    let anchor: std::sync::Arc<[u8]> = std::sync::Arc::from(&b"test CA"[..]);
    let visit = routes.verify_roles(anchor.clone(), || Some(owner), |_, ca| {
        assert!(std::ptr::eq(ca.as_ptr(), anchor.as_ptr()));
        Ok(())
    }).unwrap();
    let endpoints = entries();
    let auth = endpoints[0].listener;
    let secure = endpoints[1].listener;
    assert!(std::sync::Arc::ptr_eq(&anchor, &visit.stream_anchor(owner, auth).unwrap()));
    assert!(visit.verification_name(owner, secure, "secure.example") == endpoints[1].tls_name.as_deref());
    assert!(visit.verification_name(owner, secure, "auth-lp1.example").is_none());
    assert!(visit.stream_anchor(owner, endpoints[2].listener).is_none());
    assert!(visit.stream_anchor(bound(ServiceId::EdenNso, 2), secure).is_none());
}

#[test]
fn effective_websocket_url_requires_tls_and_its_exact_visit_authority() {
    let owner = bound(ServiceId::EdenNso, 1);
    let visit = admitted_fixture(owner);
    let ip = *entries()[1].listener.ip();
    let expected = Some(SocketAddrV4::new(ip, 101));
    assert_eq!(visit.stream_url(owner, "https://secure.example:101/path"), expected);
    assert_eq!(visit.stream_url(owner, &format!("https://{ip}:101/")), expected);
    for uri in [
        "http://secure.example:101/",
        "https://secure.example:100/",
        "https://secure.example/",
        "https://secure.example:101@foreign.example/",
        "https://foreign.example:101/secure.example",
        "https://secure.example:+101/",
        "https://nat1.example:101/",
    ] {
        assert!(visit.stream_url(owner, uri).is_none());
    }
    assert!(visit.stream_url(bound(ServiceId::EdenNso, 2), "https://secure.example:101/").is_none());
}

#[test]
fn udp_direction_preserves_the_declared_guest_and_listener_ports() {
    let owner = bound(ServiceId::EdenNso, 1);
    let visit = admitted_fixture(owner);
    let endpoints = entries();
    for e in &endpoints[2..4] {
        let guest = SocketAddrV4::new(*e.listener.ip(), e.guest_port);
        assert_eq!(visit.datagram(owner, guest, false), Some(e.listener));
        assert_eq!(visit.datagram(owner, e.listener, true), Some(guest));
        assert!(visit.datagram(bound(ServiceId::EdenNso, 2), guest, false).is_none());
    }
}

/// Ruling 176 on the Eden NSO path: the title's first NAT datagram goes to the
/// NatPrimary listener address on port 33334, which no row provisions.
#[test]
fn nat_listener_address_passes_on_any_nonzero_port_and_nothing_else_opens() {
    let owner = bound(ServiceId::EdenNso, 1);
    let visit = admitted_fixture(owner);
    let nat = *entries()[2].listener.ip();
    for port in [33334, 33335, 1, u16::MAX] {
        let to = SocketAddrV4::new(nat, port);
        assert_eq!(visit.datagram(owner, to, false), Some(to), "out {port}");
        assert_eq!(visit.datagram(owner, to, true), Some(to), "in {port}");
        assert!(visit.datagram(bound(ServiceId::EdenNso, 2), to, false).is_none());
        assert!(visit.datagram(bound(ServiceId::Internal, 1), to, true).is_none());
    }
    // Provisioned rows keep their translation ahead of the pass-through.
    let row = &entries()[2];
    assert_eq!(visit.datagram(owner, SocketAddrV4::new(nat, row.guest_port), false), Some(row.listener));
    // Port zero, a foreign private address, broadcast and the unspecified address stay refused.
    for to in [SocketAddrV4::new(nat, 0), SocketAddrV4::new(Ipv4Addr::new(192, 168, 88, 55), 33334),
               SocketAddrV4::new(Ipv4Addr::BROADCAST, 33334), SocketAddrV4::new(Ipv4Addr::UNSPECIFIED, 33334)] {
        assert!(visit.datagram(owner, to, false).is_none(), "{to}");
        assert!(visit.datagram(owner, to, true).is_none(), "{to}");
    }
}

/// A stream-only listener address is not made reachable for datagrams.
#[test]
fn stream_only_listener_address_stays_closed_to_datagrams() {
    let owner = bound(ServiceId::EdenNso, 1);
    let stream_host = Ipv4Addr::new(192, 168, 88, 60);
    let mut table = entries();
    for e in table.iter_mut().filter(|e| e.role.stream()) {
        e.listener = SocketAddrV4::new(stream_host, e.listener.port());
    }
    let routes = Routes::new(owner, table.into_boxed_slice(), Box::default()).unwrap();
    let visit = routes.verify_roles(std::sync::Arc::from(&b"ca"[..]), || Some(owner), |_, _| Ok(())).unwrap();
    for port in [33334, 1100, 100] {
        let to = SocketAddrV4::new(stream_host, port);
        assert!(visit.datagram(owner, to, false).is_none(), "out {port}");
        assert!(visit.datagram(owner, to, true).is_none(), "in {port}");
    }
}

#[test]
fn secure_handoff_rechecks_the_effective_role_before_even_a_valid_url_can_connect() {
    let owner = bound(ServiceId::EdenNso, 3);
    let visit = admitted_fixture(owner);
    let rows = entries();
    let auth = SocketAddrV4::new(*rows[0].listener.ip(), rows[0].guest_port);
    let secure = SocketAddrV4::new(*rows[1].listener.ip(), rows[1].guest_port);
    assert!(visit.station_listener(owner, auth).is_none());
    visit.station_handoff(owner, Role::Auth, Some(auth));
    assert_eq!(visit.station_listener(owner, auth), Some(rows[0].listener));
    visit.station_handoff(owner, Role::Secure, Some(auth));
    assert!(visit.station_listener(owner, auth).is_none());
    visit.station_handoff(owner, Role::Secure, Some(secure));
    assert_eq!(visit.station_listener(owner, secure), Some(rows[1].listener));
    assert!(visit.station_listener(owner, auth).is_none());
    visit.station_handoff(owner, Role::Secure, None);
    assert!(visit.station_listener(owner, secure).is_none());
}

#[test]
fn curl_resolves_only_the_published_tuple_on_the_owner_thread() {
    let owner = bound(ServiceId::EdenNso, 5);
    let visit = admitted_fixture(owner);
    let rows = entries();
    let auth = SocketAddrV4::new(*rows[0].listener.ip(), rows[0].guest_port);
    let secure = SocketAddrV4::new(*rows[1].listener.ip(), rows[1].guest_port);
    // Nothing published yet: even the owner thread refuses.
    assert!(visit.curl_owner_ip(owner, true, true, "auth-lp1.example", auth.port()).is_none());
    visit.station_handoff(owner, Role::Auth, Some(auth));
    // Owner thread, current generation, exact Auth name and guest port.
    assert_eq!(visit.curl_owner_ip(owner, true, true, "auth-lp1.example", auth.port()), Some(*auth.ip()));
    // Worker thread (no owner) refuses the same tuple.
    assert!(visit.curl_owner_ip(owner, false, true, "auth-lp1.example", auth.port()).is_none());
    // Stale or unpublished generation, or a different visit, refuses.
    assert!(visit.curl_owner_ip(owner, true, false, "auth-lp1.example", auth.port()).is_none());
    assert!(visit.curl_owner_ip(bound(ServiceId::EdenNso, 6), true, true, "auth-lp1.example", auth.port()).is_none());
    // Mismatched hostname or port refuses.
    for (host, port) in [("foreign.example", auth.port()), ("auth-lp1.example", secure.port()),
                         ("auth-lp1.example", 443), ("secure.example", secure.port()),
                         ("nat1.example", rows[2].guest_port), ("", auth.port())] {
        assert!(visit.curl_owner_ip(owner, true, true, host, port).is_none(), "{host}:{port}");
    }
    // After the Secure handoff only the Secure tuple resolves.
    visit.station_handoff(owner, Role::Secure, Some(secure));
    assert_eq!(visit.curl_owner_ip(owner, true, true, "secure.example", secure.port()), Some(*secure.ip()));
    assert!(visit.curl_owner_ip(owner, true, true, "auth-lp1.example", auth.port()).is_none());
    assert!(visit.curl_owner_ip(owner, false, true, "secure.example", secure.port()).is_none());
}

/// Retail 13.0.5 Main+0x27468..0x274e0: the NSD wrapper returns 0 on SDK
/// success, otherwise the Result description; curl (0x1d78c) restores its
/// input host only on a non-zero status.
fn retail_nsd_wrapper_status(result: u32) -> u32 {
    if result == 0 { 0 } else { (result >> 9) & 0x1fff }
}

#[test]
fn nsd_miss_keeps_curls_admitted_literal_host() {
    // The miss is an NSD-module failure the wrapper reports as an error.
    assert_eq!(NSD_MISS & 0x1ff, 141);
    assert_ne!(retail_nsd_wrapper_status(NSD_MISS), 0);
    // A bare 1 (the old miss value) has description 0 and read as success.
    assert_eq!(retail_nsd_wrapper_status(1), 0);
    let owner = bound(ServiceId::EdenNso, 5);
    let visit = admitted_fixture(owner);
    let rows = entries();
    let secure = SocketAddrV4::new(*rows[1].listener.ip(), rows[1].guest_port);
    let literal = secure.ip().to_string();
    // The Secure URL carries the admitted listener literal: NSD maps no
    // name for it, so the hook misses and curl keeps the literal.
    let mut out = [0x5au8; 256];
    assert!(!visit.resolve_fqdn(owner, &literal, &mut out));
    assert_eq!(retail_nsd_wrapper_status(nsd_miss(&mut out)), 1);
    assert_eq!(out, [0u8; 256]);
    // The kept literal then resolves only on the owner thread of the
    // published Secure station, by exact listener equality and guest port.
    visit.station_handoff(owner, Role::Secure, Some(secure));
    assert_eq!(visit.curl_owner_ip(owner, true, true, &literal, secure.port()), Some(*secure.ip()));
    assert!(visit.curl_owner_ip(owner, false, true, &literal, secure.port()).is_none());
    assert!(visit.curl_owner_ip(owner, true, true, &literal, 443).is_none());
    assert!(visit.curl_owner_ip(owner, true, true, "", secure.port()).is_none());
}

#[test]
fn serialized_auth_station_selects_only_the_current_auth_tuple() {
    let owner = bound(ServiceId::EdenNso, 3);
    let visit = admitted_fixture(owner);
    let rows = entries();
    let guest = SocketAddrV4::new(*rows[0].listener.ip(), rows[0].guest_port);
    let station = |host: &str, port: u16| format!("prudp:/address={host};port={port};stream=10;sid=1;type=2");
    let name = station("auth-lp1.example", guest.port());
    assert_eq!(visit.auth_station_guest(owner, &name), Some(guest));
    assert_eq!(visit.auth_station_guest(owner, &format!("{name};Uri=/auth")), Some(guest));
    assert_eq!(visit.auth_station_guest(owner, &station(&guest.ip().to_string(), guest.port())), Some(guest));
    assert!(visit.auth_station_guest(bound(ServiceId::EdenNso, 4), &name).is_none());
    assert!(visit.auth_station_guest(owner, &format!("{name};Uri=/auth;port=101")).is_none());
    for invalid in [station("foreign.example", guest.port()), station("secure.example", rows[1].guest_port),
                    station("auth-lp1.example", rows[1].guest_port)] {
        assert!(visit.auth_station_guest(owner, &invalid).is_none());
    }
    let marker = Ipv4Addr::from(1);
    let marker_guest = SocketAddrV4::new(marker, guest.port());
    assert!(visit.auth_station_guest(owner, &station(&marker.to_string(), guest.port())).is_none());
    assert!(visit.stream_address(owner, &marker.to_string(), None).is_none());
    assert!(visit.redirect(owner, Role::Auth, marker_guest).is_none());
    assert!(visit.datagram(owner, marker_guest, false).is_none());
}
