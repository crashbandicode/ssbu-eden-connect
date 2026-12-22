use eden_mainline_adapter::{event_kind, DatagramSocket, Rendezvous};
use mainline::Dht;
use std::io::{self, ErrorKind};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::{Arc, atomic::{AtomicUsize, Ordering}};
use std::time::{Duration, Instant};

#[derive(Debug)]
struct CallerUdp {
    socket: UdpSocket,
    sends: Arc<AtomicUsize>,
}

impl DatagramSocket for CallerUdp {
    fn local_addr(&self) -> io::Result<SocketAddrV4> {
        match self.socket.local_addr()? {
            SocketAddr::V4(addr) => Ok(addr),
            _ => Err(ErrorKind::InvalidInput.into()),
        }
    }

    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
        if self.socket.send_to(bytes, to)? != bytes.len() {
            return Err(ErrorKind::WriteZero.into());
        }
        self.sends.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn recv_from(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        match self.socket.recv_from(bytes) {
            Ok((n, SocketAddr::V4(from))) => Ok(Some((from, n))),
            Ok((_, SocketAddr::V6(_))) => Err(ErrorKind::InvalidData.into()),
            Err(e) if e.kind() == ErrorKind::WouldBlock => Ok(None),
            Err(e) => Err(e),
        }
    }
}

fn open(seeds: &[SocketAddrV4]) -> (Rendezvous, UdpSocket, Arc<AtomicUsize>) {
    let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("fixture socket");
    socket.set_nonblocking(true).expect("nonblocking");
    let retain = socket.try_clone().expect("retain the caller's socket");
    let sends = Arc::new(AtomicUsize::new(0));
    let adapter = Rendezvous::with_lan(
        CallerUdp { socket, sends: Arc::clone(&sends) },
        seeds,
    ).expect("rendezvous");
    (adapter, retain, sends)
}

fn wait_until(mut check: impl FnMut() -> bool, window: Duration) {
    let deadline = Instant::now() + window;
    while !check() {
        assert!(Instant::now() < deadline, "fixture operation exceeded its window");
        std::thread::sleep(Duration::from_millis(2));
    }
}

#[test]
#[allow(deprecated)]
fn caller_socket_matches_bundle_policy() {
    let empty: [SocketAddrV4; 0] = [];
    let mut builder = Dht::builder();
    builder.bind_address(Ipv4Addr::LOCALHOST).port(0).server_mode().bootstrap(&empty);
    let server = builder.build().expect("loopback DHT server");
    let endpoint = server.info().local_addr();
    let silent = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0)).expect("silent seed");
    let SocketAddr::V4(silent_addr) = silent.local_addr().expect("silent address") else {
        panic!("expected IPv4 fixture");
    };
    let (mut host, retained, _) = open(&[endpoint, silent_addr]);
    let (mut guest, _, _) = open(&[endpoint, silent_addr]);
    let key = [57; 20];
    let bound = host.local_addr();
    assert_eq!(retained.local_addr().expect("caller address"), bound.into());
    assert!(guest.lookup(key, 2));

    wait_until(|| {
        guest.tick();
        std::iter::from_fn(|| guest.next_event()).any(|event| {
            assert_ne!(event.kind, event_kind::PEERS, "lookup starts before publication");
            event.kind == event_kind::TOKEN
        })
    }, Duration::from_millis(400));

    let publication_window = Duration::from_millis(1500);
    assert!(!host.announce(key, 1, Some(0)));
    assert!(host.announce(key, 1, None));
    let mut acked = false;
    let mut found = false;
    wait_until(|| {
        host.tick();
        guest.tick();
        acked |= std::iter::from_fn(|| host.next_event()).any(|event|
            event.kind == event_kind::ANNOUNCE_ACK && event.generation == 1
                && event.address == Some(endpoint));
        found |= std::iter::from_fn(|| guest.next_event()).any(|event|
            event.kind == event_kind::PEERS && event.generation == 2
                && event.values.contains(&bound));
        acked && found
    }, publication_window);

    let mut raw = [0; 40];
    raw[..6].copy_from_slice(b"EDP2\x01\x01");
    guest.send_raw(bound, &raw).expect("send EDP2");
    wait_until(|| {
        host.tick();
        std::iter::from_fn(|| host.next_event()).any(|event|
            event.kind == event_kind::RAW && event.bytes == raw
                && event.address == Some(guest.local_addr()))
    }, Duration::from_millis(500));

    drop(host);
    guest.send_raw(bound, &raw).expect("send EDP2 for caller");
    let mut received = [0; 64];
    wait_until(|| match retained.recv_from(&mut received) {
        Ok((n, from)) => n == raw.len() && received[..n] == raw && from == guest.local_addr().into(),
        Err(error) if error.kind() == ErrorKind::WouldBlock => false,
        other => panic!("unexpected socket result: {:?}", other.map(|(n, _)| n)),
    }, Duration::from_millis(500));

    let (mut burst, _, sends) = open(&[endpoint]);
    for n in 1..=16 {
        assert!(burst.lookup([n; 20], u64::from(n)));
    }
    let burst_start = Instant::now();
    while burst_start.elapsed() < Duration::from_millis(50) {
        burst.tick();
    }
    assert_eq!(sends.load(Ordering::Relaxed), 4, "the per-IP KRPC ceiling still applies");
}

