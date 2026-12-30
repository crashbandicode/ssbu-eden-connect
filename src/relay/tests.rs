use super::*;
use crate::client::State;

#[test]
fn private_admission_vectors() {
    let nonce = [0x34; 8];
    let nick = name("Guest");
    let w = join(nonce, nick);
    assert_eq!(&w[..12], b"SN\x02\x01\x34\x34\x34\x34\x34\x34\x34\x34");
    assert_eq!(&w[12..44], &name("smash"));
    assert_eq!(&w[44..76], &nick);
    assert_eq!(
        &w[76..],
        b"21450C647B8C5940ED5B68218EA128FD3C5D597DWS\0\0\0\x05\0CV\0\x03"
    );
    for n in 0..w.len() {
        assert!(admission(&w[..n]).is_none());
    }
    assert!(matches!(admission(&w),Some(Admission::Join(n,who)) if n==nonce && who==nick));
    for (at, code) in [(2, 2), (77, 3), (119, 6)] {
        let mut bad = w;
        bad[at] ^= 1;
        assert!(matches!(admission(&bad),Some(Admission::Refuse(n,why)) if n==nonce && why==code));
    }
    // The simulation number of OpenSmash 0.6.3 and SSC 0.3.2.
    let mut old = w;
    old[121] = 1;
    assert!(matches!(admission(&old),Some(Admission::Refuse(n,6)) if n==nonce));
    let mut other = w;
    other[12] = b'S';
    assert!(admission(&other).is_none());
    let mut welcome = [0; 98];
    let host = name("Host");
    assert_eq!(
        write_roster(
            &mut welcome,
            Some((nonce, virtual_ip(1))),
            [(HOST, &host), (virtual_ip(1), &nick)].into_iter()
        ),
        Some(98)
    );
    assert_eq!(
        &welcome[12..26],
        &[10, 13, 0, 3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]
    );
    assert_eq!(&welcome[26..34], b"\x0a\x0d\0\x02Host");
    assert_eq!(
        roster(&welcome, Some(nonce)),
        Some((Some(virtual_ip(1)), 3))
    );
    assert!(roster(&welcome, Some([0; 8])).is_none());
    assert!(roster(&welcome[..97], Some(nonce)).is_none());
    welcome[65] = 2;
    assert!(roster(&welcome, Some(nonce)).is_none());
}
#[test]
fn private_data_vectors() {
    let w = b"SN\x02\x06\x0a\x0d\0\x03\x0a\x0d\xff\xff\x12\x34\xab\xcd\0\xff";
    let (route, body) = read_data(w).unwrap();
    assert_eq!(route.from, "10.13.0.3:4660".parse().unwrap());
    assert_eq!(route.to, "10.13.255.255:43981".parse().unwrap());
    assert!(route.broadcast);
    assert_eq!(body, [0, 255]);
    let mut dst = [0; 18];
    assert_eq!(data(route, body, &mut dst), Some(w.len()));
    assert_eq!(&dst, w);
    assert!(read_data(&w[..15]).is_none());
    let mut wire = vec![0; 16 + MAX_PAYLOAD + 1];
    wire[..16].copy_from_slice(&w[..16]);
    assert_eq!(read_data(&wire[..16 + MAX_PAYLOAD]).unwrap().1.len(), MAX_PAYLOAD);
    assert!(read_data(&wire).is_none());
    assert!(data(route, &vec![0; MAX_PAYLOAD + 1], &mut wire).is_none());
}
#[test]
fn private_native_vectors() {
    let mut out = [0; 1172];
    let mut req = [0; 52];
    req[..16].fill(7);
    req[16..22].copy_from_slice(b"Player");
    req[48..50].copy_from_slice(&[0x34, 0x12]);
    let w = native(virtual_ip(1), HOST, 2, &req, &mut out).unwrap();
    assert_eq!(w.len(), 72);
    assert_eq!(&w[12..20], b"\xff\xe7\xff\xe7L\x02\0\0");
    assert_eq!(&w[68..], b"\x34\x12\0\0");
    let (r, p) = read_data(w).unwrap();
    assert_eq!(operation(r, p), Some((2, req.as_slice())));
    assert!(operation(r, &p[..53]).is_none());
    for (op, len) in [
        (1, 1152),
        (3, 1152),
        (4, 1),
        (5, 16),
        (6, 16),
        (7, 16),
        (8, 16),
    ] {
        let b = vec![0; len];
        let w = native(HOST, BROADCAST, op, &b, &mut out).unwrap();
        assert_eq!(w.len(), 20 + len);
        let (r, p) = read_data(w).unwrap();
        assert!(r.broadcast);
        assert_eq!(operation(r, p), Some((op, b.as_slice())));
    }
}
#[test]
fn private_session_pair() {
    let server = "192.0.2.10:39420".parse().unwrap();
    let client = "192.0.2.11:40400".parse().unwrap();
    let nonce = [7; 8];
    let mut host = room::Room::host(name("one"));
    let mut guest = room::Room::guest(server, nonce, name("two"));
    let mut sent = Vec::new();
    guest.tick(0, client, &mut |to, w| {
        assert_eq!(to, server);
        sent.push(w.to_vec());
        true
    });
    assert_eq!(sent[0].len(), 127);
    let mut replies = Vec::new();
    host.receive(0, client, &sent[0], &mut |to, w| {
        assert_eq!(to, client);
        replies.push(w.to_vec());
        true
    })
    .unwrap();
    assert_eq!(replies.iter().map(Vec::len).collect::<Vec<_>>(), [77, 98]);
    for w in &replies {
        guest.receive(0, client, w, &mut |_, _| panic!()).unwrap();
    }
    assert_eq!(guest.state, State::Connecting);
    for w in &replies {
        guest.receive(0, server, w, &mut |_, _| panic!()).unwrap();
    }
    assert_eq!(guest.state, State::Joined(virtual_ip(1)));
    assert_eq!(guest.members(), 2);
    let mut frames = Vec::new();
    guest.tick(1, client, &mut |_, w| {
        frames.push(w.to_vec());
        true
    });
    assert_eq!(frames[0].len(), 46);
    assert_eq!(&frames[0][42..], b"NP\0\0");
    host.receive(1, client, &frames[0], &mut |_, w| {
        assert_eq!(w.len(), 17);
        assert_eq!(&w[4..12], &1u64.to_be_bytes());
        true
    })
    .unwrap();
    let route = Route {
        from: SocketAddrV4::new(virtual_ip(1), 5),
        to: SocketAddrV4::new(HOST, 6),
        broadcast: false,
    };
    let mut buf = [0; 64];
    let n = data(route, b"payload", &mut buf).unwrap();
    assert!(host
        .receive(2, client, &buf[..n], &mut |_, _| panic!())
        .unwrap());
    buf[7] = 2;
    assert!(!host
        .receive(2, client, &buf[..n], &mut |_, _| panic!())
        .unwrap());
    host.receive(3, client, &leave(nonce), &mut |_, _| true)
        .unwrap();
    assert_eq!(host.members(), 1);
}

#[test]
fn private_retry_and_slot_reuse() {
    let a = "192.0.2.11:40001".parse().unwrap();
    let b = "192.0.2.12:40002".parse().unwrap();
    let migrated = "192.0.2.11:40003".parse().unwrap();
    let join_a = join([1; 8], name("first"));
    let mut host = room::Room::host(name("host"));
    host.receive(1, a, &join_a, &mut |_, _| true).unwrap();
    host.receive(2, b, &join([2; 8], name("second")), &mut |_, _| true).unwrap();
    for endpoint in [a, migrated] {
        let mut welcomes = 0;
        host.receive(3, endpoint, &join_a, &mut |to, packet| {
            assert_eq!(to, endpoint);
            assert_eq!(roster(packet, Some([1; 8])), Some((Some(virtual_ip(1)), 7)));
            welcomes += 1;
            true
        }).unwrap();
        assert_eq!(welcomes, 1);
    }
    // Stale endpoints cannot use the transferred slot.
    host.receive(4, a, &leave([1; 8]), &mut |_, _| panic!()).unwrap();
    let before = host.member_mask();
    assert_eq!(host.take_departed(before), 0);
    host.receive(5, migrated, &join([3; 8], name("replacement")), &mut |_, _| true).unwrap();
    assert_eq!(host.member_mask(), before);
    assert_eq!(host.take_departed(before), 1 << 1);
    assert_eq!(host.take_departed(before), 0);

    // A leave and a re-admission in one socket-drain batch still crosses a loss boundary.
    host.receive(6, migrated, &leave([3; 8]), &mut |_, _| true).unwrap();
    assert_eq!(host.take_departed(before), 1 << 1);
    let before = host.member_mask();
    host.receive(6, a, &join_a, &mut |_, _| true).unwrap();
    assert_eq!(host.member_mask(), 7);
    assert_eq!(host.take_departed(before), 0);
}

#[test]
fn private_host_rejects_unusable_return_endpoints_and_bounds_roster() {
    let mut host = room::Room::host(name("host"));
    let newcomer = join([9; 8], name("new"));
    for addr in ["192.0.2.1:0", "0.0.0.0:1234", "224.0.0.1:1234", "255.255.255.255:1234"] {
        let from = addr.parse().unwrap();
        assert!(!host.receive(0, from, &newcomer, &mut |_, _| panic!()).unwrap());
    }
    assert_eq!(host.members(), 1);
    for n in 1..8u8 {
        let from = SocketAddrV4::new(Ipv4Addr::LOCALHOST, u16::from(n));
        host.receive(1, from, &join([n; 8], name("peer")), &mut |_, _| true).unwrap();
    }
    let outsider = "127.0.0.1:9".parse().unwrap();
    let mut refused = false;
    host.receive(2, outsider, &newcomer, &mut |endpoint, packet| {
        assert_eq!(endpoint, outsider);
        assert_eq!(packet, &refusal([9; 8], 1)[..]);
        refused = true;
        true
    }).unwrap();
    assert!(refused);
    // Even knowing a member's nonce does not let an unrelated LEAVE evict it.
    host.receive(3, outsider, &leave([1; 8]), &mut |_, _| panic!()).unwrap();
    assert_eq!(host.members(), 8);
}

#[test]
fn a_roster_member_or_sender_outside_the_slot_table_is_admitted() {
    let nonce = [5; 8];
    let (host, seat, other) = (name("Host"), name("Guest"), name("Far"));
    let far = Ipv4Addr::new(203, 0, 113, 7);
    let mut welcome = [0; 26 + 36 * 3];
    // The outside member is skipped, not a reason to drop the roster (Ruling 502).
    let len = write_roster(&mut welcome, Some((nonce, virtual_ip(1))),
        [(HOST, &host), (virtual_ip(1), &seat), (far, &other)].into_iter()).unwrap();
    assert_eq!(roster(&welcome[..len], Some(nonce)), Some((Some(virtual_ip(1)), 3)));
    // A welcome still has to list the address it assigns, in the table or not.
    let len = write_roster(&mut welcome, Some((nonce, far)), [(HOST, &host)].into_iter()).unwrap();
    assert!(roster(&welcome[..len], Some(nonce)).is_none());
    let len = write_roster(&mut welcome, Some((nonce, far)), [(HOST, &host), (far, &other)].into_iter()).unwrap();
    assert_eq!(roster(&welcome[..len], Some(nonce)), Some((Some(far), 1)));
    // A wide roster still has to identify each member uniquely.
    let len = write_roster(&mut welcome, Some((nonce, far)), [(far, &host), (far, &other)].into_iter()).unwrap();
    assert!(roster(&welcome[..len], Some(nonce)).is_none());

    // A guest takes DATA from any sender its own server relays, but not its own address
    // and not a datagram for another seat.
    let server: SocketAddrV4 = "192.0.2.10:39420".parse().unwrap();
    let stranger: SocketAddrV4 = "192.0.2.99:39420".parse().unwrap();
    let mut guest = room::Room::guest(server, nonce, seat);
    let len = write_roster(&mut welcome, Some((nonce, virtual_ip(1))),
        [(HOST, &host), (virtual_ip(1), &seat)].into_iter()).unwrap();
    guest.receive(0, server, &welcome[..len], &mut |_, _| panic!()).unwrap();
    assert_eq!(guest.state, State::Joined(virtual_ip(1)));
    let mut buf = [0; 64];
    for (from, to, admitted) in [
        (far, virtual_ip(1), true),
        // A slot address that the roster does not list.
        (virtual_ip(5), virtual_ip(1), true),
        (far, BROADCAST, true),
        (virtual_ip(1), HOST, false),
        (far, virtual_ip(2), false),
    ] {
        let route = Route { from: SocketAddrV4::new(from, 5), to: SocketAddrV4::new(to, 6), broadcast: is_broadcast(to) };
        let n = data(route, b"x", &mut buf).unwrap();
        assert_eq!(guest.receive(1, server, &buf[..n], &mut |_, _| panic!()).unwrap(), admitted, "{from} {to}");
        assert!(!guest.receive(1, stranger, &buf[..n], &mut |_, _| panic!()).unwrap());
    }
}

#[test]
fn private_roster_writer_requires_space_and_one_to_eight_members() {
    let nick = name("host");
    let one = [(HOST, &nick)];
    let mut short = [0; 4];
    assert!(write_roster(&mut short, None, std::iter::empty()).is_none());
    let mut large = [0; 26 + 36 * 9];
    for welcome in [None, Some(([1; 8], HOST))] {
        assert!(write_roster(&mut large, welcome, std::iter::empty()).is_none());
        assert!(write_roster(&mut large, welcome, one.into_iter().cycle().take(9)).is_none());
        let len = if welcome.is_some() { 62 } else { 41 };
        assert_eq!(write_roster(&mut large[..len], welcome, one.into_iter()), Some(len));
        assert_eq!(roster(&large[..len], welcome.map(|v| v.0)), Some((welcome.map(|v| v.1), 1)));
        assert!(write_roster(&mut large[..len-1], welcome, one.into_iter()).is_none());
    }
}
