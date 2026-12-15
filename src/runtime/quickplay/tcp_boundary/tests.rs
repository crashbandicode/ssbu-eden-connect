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
    assert!(channel.pump().unwrap());
    let mut bytes = [0; 4];
    upstream.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"auth");
    guest.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"okay");

    guest.shutdown(Shutdown::Write).unwrap();
    upstream.write_all(b"done").unwrap();
    assert!(channel.pump().unwrap());
    assert_eq!(upstream.read(&mut bytes).unwrap(), 0);
    guest.read_exact(&mut bytes).unwrap();
    assert_eq!(&bytes, b"done");

    upstream.shutdown(Shutdown::Write).unwrap();
    assert!(!channel.pump().unwrap());
    assert_eq!(guest.read(&mut bytes).unwrap(), 0);
}
