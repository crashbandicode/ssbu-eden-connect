use super::*;

fn generation(value: u32) -> NonZeroU32 {
    NonZeroU32::new(value).unwrap()
}

fn publication() -> Publication {
    let publication = Publication::default();
    publication.listeners.store(
        listener_word(generation(7), [31000, 31001]),
        Ordering::Release,
    );
    publication
}

#[test]
fn publish_only_the_loopback_port_for_the_live_visit_and_selected_service() {
    let publication = publication();
    assert!(publication
        .authorize(generation(6), Service::Auth, 30123)
        .is_none());
    assert!(publication
        .authorize(generation(7), Service::Auth, 0)
        .is_none());
    assert_eq!(
        publication.authorize(generation(7), Service::Auth, 30123),
        Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 31000))
    );
    assert_eq!(
        publication.authorize(generation(7), Service::Secure, 30124),
        Some(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 31001))
    );
    publication.listeners.store(0, Ordering::Release);
    assert!(publication
        .authorize(generation(7), Service::Auth, 30123)
        .is_none());
}

#[test]
fn worker_requires_the_one_shot_permit_for_the_actual_peer_port() {
    let publication = publication();
    assert!(!publication.consume(generation(7), Service::Auth, 30123));
    assert!(publication
        .authorize(generation(7), Service::Auth, 30123)
        .is_some());
    assert!(!publication.consume(generation(6), Service::Auth, 30123));
    assert!(!publication.consume(generation(7), Service::Secure, 30123));
    assert!(!publication.consume(generation(7), Service::Auth, 30124));
    assert!(publication.consume(generation(7), Service::Auth, 30123));
    assert!(!publication.consume(generation(7), Service::Auth, 30123));
}

#[test]
fn stale_connect_failure_cannot_cancel_a_new_permit() {
    let publication = publication();
    assert!(publication
        .authorize(generation(7), Service::Auth, 30123)
        .is_some());
    publication.listeners.store(
        listener_word(generation(8), [31002, 31003]),
        Ordering::Release,
    );
    assert!(publication
        .authorize(generation(8), Service::Auth, 30124)
        .is_some());
    publication.cancel(generation(7), Service::Auth, 30123);
    assert!(publication.consume(generation(8), Service::Auth, 30124));
}

#[test]
fn only_native_auth_and_secure_ports_map_to_the_loopback_services() {
    assert!(matches!(
        Service::from_native_port(60000),
        Some(Service::Auth)
    ));
    assert!(matches!(
        Service::from_native_port(60001),
        Some(Service::Secure)
    ));
    assert!(Service::from_native_port(60002).is_none());
}

fn tcp_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
    let (server, _) = listener.accept().unwrap();
    let timeout = Some(std::time::Duration::from_secs(1));
    client.set_read_timeout(timeout).unwrap();
    server.set_read_timeout(timeout).unwrap();
    (client, server)
}

#[test]
fn channel_forwards_both_directions_and_preserves_the_other_half_after_fin() {
    let (mut guest, proxy_guest) = tcp_pair();
    let (proxy_upstream, mut upstream) = tcp_pair();
    let mut channel = Channel::new(proxy_guest, Arc::new(proxy_upstream));

    guest.write_all(b"auth").unwrap();
    upstream.write_all(b"okay").unwrap();
    assert!(channel.pump(&mut || Ok(())).unwrap());
    let mut bytes = [0; 4];
    upstream.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"auth");
    guest.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"okay");

    guest.shutdown(Shutdown::Write).unwrap();
    upstream.write_all(b"done").unwrap();
    assert!(channel.pump(&mut || Ok(())).unwrap());
    assert_eq!(upstream.read(&mut bytes).unwrap(), 0);
    guest.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"done");

    upstream.shutdown(Shutdown::Write).unwrap();
    assert!(!channel.pump(&mut || Ok(())).unwrap());
    assert_eq!(guest.read(&mut bytes).unwrap(), 0);
}

#[test]
fn revocation_discards_tcp_partial_suffix() {
    let (_guest, proxy_guest) = tcp_pair();
    let (proxy_upstream, mut upstream) = tcp_pair();
    let mut channel = Channel::new(proxy_guest, Arc::new(proxy_upstream));
    channel.outbound.bytes[..3].copy_from_slice(b"abc");
    channel.outbound.start = 1;
    channel.outbound.end = 3;

    let mut checks = 0;
    let error = channel.pump(&mut || {
        checks += 1;
        if checks == 1 { Ok(()) } else { Err(io::ErrorKind::NotConnected.into()) }
    }).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    assert_eq!(checks, 2);
    drop(channel);

    let mut leaked = Vec::new();
    upstream.read_to_end(&mut leaked).unwrap();
    assert!(leaked.is_empty());
}

#[test]
fn parking_stock_blocks_a_buffered_write_after_its_read_permit_returns() {
    use crate::relay::park_transport::Registry;
    use crate::relay::quickplay::service::{BoundService, ServiceId};

    let registry = Registry::new();
    let stock = BoundService { service: ServiceId::Nintendo, generation: NonZeroU32::MIN };
    registry.activate(stock).unwrap();
    let (_guest, proxy_guest) = tcp_pair();
    let (proxy_upstream, mut upstream) = tcp_pair();
    let mut channel = Channel::new(proxy_guest, Arc::new(proxy_upstream));
    channel.outbound.bytes[..3].copy_from_slice(b"old");
    channel.outbound.end = 3;

    let mut calls = 0;
    let result = channel.pump(&mut || {
        calls += 1;
        if calls == 2 { registry.seal(stock).unwrap(); }
        registry.io_owner(stock).map_err(|_| io::ErrorKind::NotConnected.into())
    });
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotConnected);
    drop(channel);
    let mut leaked = Vec::new();
    upstream.read_to_end(&mut leaked).unwrap();
    assert!(leaked.is_empty());
    assert_eq!(registry.drained(stock), Ok(true));
}

#[test]
fn revocation_between_pipe_directions_blocks_guest_delivery() {
    let (mut guest, proxy_guest) = tcp_pair();
    let (proxy_upstream, mut upstream) = tcp_pair();
    let mut channel = Channel::new(proxy_guest, Arc::new(proxy_upstream));
    guest.write_all(b"sent").unwrap();
    upstream.write_all(b"held").unwrap();

    let mut checks = 0;
    let error = channel.pump(&mut || {
        checks += 1;
        if checks <= 2 { Ok(()) } else { Err(io::ErrorKind::NotConnected.into()) }
    }).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    assert_eq!(checks, 3);
    drop(channel);

    let mut received = [0; 4];
    upstream.read_exact(&mut received).unwrap();
    assert_eq!(&received, b"sent");
    assert_eq!(guest.read(&mut received).unwrap(), 0);
}

#[test]
fn eof_half_close_rechecks_the_owner() {
    let (guest, proxy_guest) = tcp_pair();
    let (proxy_upstream, _upstream) = tcp_pair();
    let mut channel = Channel::new(proxy_guest, Arc::new(proxy_upstream));
    guest.shutdown(Shutdown::Write).unwrap();

    let mut checks = 0;
    let error = channel.pump(&mut || {
        checks += 1;
        if checks == 1 { Ok(()) } else { Err(io::ErrorKind::NotConnected.into()) }
    }).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    assert_eq!(checks, 2);
    assert!(!channel.outbound.eof);
}

#[test]
fn connect_checks_current_owner_before_dial() {
    let listener = TcpListener::bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0)).unwrap();
    let SocketAddr::V4(address) = listener.local_addr().unwrap() else { unreachable!() };
    let visit = NativeProfile::visit(NativeProfile::OpenSmash.key(7)).unwrap();
    let error = connect_raw(
        address,
        Duration::from_secs(1),
        OnlineMode::Internal(visit),
        &|| (OnlineMode::Closed, 0),
    ).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    listener.set_nonblocking(true).unwrap();
    assert_eq!(listener.accept().unwrap_err().kind(), io::ErrorKind::WouldBlock);
}

#[test]
fn expired_visit_withdraws_listeners_and_closes_old_buffers() {
    use crate::relay::{name, quickplay::{InternalService, GAME_SERVICE}};

    let visit = NativeProfile::visit(NativeProfile::OpenSmash.key(7)).unwrap();
    let mode = OnlineMode::Internal(visit);
    let synthetic = Ipv4Addr::new(172, 22, 99, 77);
    let config = format!(
        r#"{{"service":"opensmash-internal-v060","host":"{synthetic}","port":39421,"code":"test"}}"#
    );
    let mut relay: Relay = InternalService::parse(config.as_bytes())
        .unwrap()
        .begin(mode, [3; 8], name("test"), &[])
        .unwrap();
    let mut outer = relay.split_outer().unwrap();
    let mut forward = TcpForward::bind(mode, GAME_SERVICE).unwrap();

    assert!(forward.drained());
    assert!(authorize(visit, Service::Secure, 30124).is_some());
    cancel(visit, Service::Secure, 30124);
    assert!(!forward.store.consume(forward.generation, Service::Secure, 30124));

    let (_guest, proxy_guest) = tcp_pair();
    let (proxy_upstream, mut upstream) = tcp_pair();
    let mut channel = Channel::new(proxy_guest, Arc::new(proxy_upstream));
    channel.outbound.bytes[0] = b'x';
    channel.outbound.end = 1;
    forward.channels[Service::Secure as usize] = Some(channel);
    outer.close_outer();

    let error = forward.service(&mut relay, || (mode, 42)).unwrap_err();
    assert_eq!(error.kind(), io::ErrorKind::NotConnected);
    assert!(forward.drained());
    assert!(authorize(visit, Service::Secure, 30124).is_none());
    assert_eq!(upstream.read(&mut [0]).unwrap(), 0);

    let next = NativeProfile::visit(NativeProfile::OpenSmash.key(8)).unwrap();
    let successor = TcpForward::<Relay>::bind(OnlineMode::Internal(next), GAME_SERVICE).unwrap();
    drop(forward);
    assert!(successor.drained());
    assert!(authorize(next, Service::Secure, 30124).is_some());
}

#[test]
fn revoked_stream_read_is_not_counted_as_forwarded() {
    let (mut guest, from) = tcp_pair();
    let (to, mut upstream) = tcp_pair();
    let mut pipe = Pipe::new();
    pipe.tap = 0;
    guest.write_all(b"test").unwrap();
    let mut checks = 0;
    let result = pipe.pump(&from, &to, &mut || {
        checks += 1;
        if checks == 1 { Ok(()) } else { Err(io::ErrorKind::NotConnected.into()) }
    });
    assert_eq!(result.unwrap_err().kind(), io::ErrorKind::NotConnected);
    assert!(pipe.end > 0);
    drop(to);
    assert_eq!(upstream.read(&mut [0; 4]).unwrap(), 0);
    crate::net_state::ARRIVALS.report(&mut Default::default(), 10_000, |line| {
        assert!(!line.contains("auth.out["), "{line}");
    });
}
