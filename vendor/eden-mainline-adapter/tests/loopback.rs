use eden_mainline_adapter::*;
use mainline::Dht;
use std::ffi::c_void;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::ptr;
use std::time::{Duration, Instant};

struct Seat(*mut c_void);

impl Seat {
    fn start(seed: Option<SocketAddrV4>) -> Self {
        let mut handle = ptr::null_mut();
        let config = Config {
            version: 1,
            size: std::mem::size_of::<Config>() as u32,
            bind: SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into(),
            lan: 1,
            reserved: 0,
        };
        let seeds: Vec<Endpoint> = seed.into_iter().map(Into::into).collect();
        assert_eq!(unsafe { eden_dht_start(&config, seeds.as_ptr(), seeds.len() as u32, &mut handle) }, 0);
        Self(handle)
    }

    fn bound(&self) -> SocketAddrV4 {
        let mut bound = Endpoint::default();
        assert_eq!(unsafe { eden_dht_bound(self.0, &mut bound) }, 0);
        bound.into()
    }

    fn poll(&self) -> Vec<(Event, Vec<Endpoint>, Vec<u8>)> {
        let mut events: [Event; 64] = std::array::from_fn(|_| Event::default());
        let mut values = [Endpoint::default(); 256];
        let mut raw = [0; 512];
        let mut result = Poll::default();
        let status = unsafe { eden_dht_poll(self.0, events.as_mut_ptr(), 64,
            values.as_mut_ptr(), 256, raw.as_mut_ptr(), 512, &mut result) };
        assert!(matches!(status, 0 | 4));
        events.into_iter().take(result.event_count as usize).map(|e| {
            let v = e.value_offset as usize;
            let r = e.raw_offset as usize;
            let batch = values[v..v + e.value_count as usize].to_vec();
            let bytes = raw[r..r + e.raw_count as usize].to_vec();
            (e, batch, bytes)
        }).collect()
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        assert_eq!(unsafe { eden_dht_stop(&mut self.0) }, 0);
    }
}

#[test]
#[allow(deprecated)]
fn publishes_before_traversal_timeout_and_guest_reads_then_raw_socket_reuses() {
    let empty: [SocketAddrV4; 0] = [];
    let mut builder = Dht::builder();
    builder.bind_address(Ipv4Addr::LOCALHOST).port(0).server_mode().bootstrap(&empty);
    let server = builder.build().expect("bind the loopback DHT fixture");
    let server_endpoint = server.info().local_addr();
    let host = Seat::start(None);
    let guest = Seat::start(Some(server_endpoint));
    let key = [23; 20];
    assert_eq!(unsafe { eden_dht_lookup(host.0, key.as_ptr(), 1) }, 0);
    assert_eq!(unsafe { eden_dht_announce(host.0, key.as_ptr(), 1, 0, 1) }, 0);
    let silent = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0)).expect("bind silent DHT fixture");
    let std::net::SocketAddr::V4(silent_address) = silent.local_addr().expect("address") else {
        panic!("expected IPv4 test fixture");
    };
    let seeds = [Endpoint::from(server_endpoint), Endpoint::from(silent_address)];
    assert_eq!(unsafe { eden_dht_seed(host.0, seeds.as_ptr(), 2) }, 0);
    let deadline = Instant::now() + Duration::from_millis(1500);
    let mut sent = false;
    let mut acked = false;
    while Instant::now() < deadline && !acked {
        let rows = host.poll();
        sent |= rows.iter().any(|(event, _, _)| event.kind == 5);
        acked |= rows.iter().any(|(event, _, _)| event.kind == 6 && event.generation == 1);
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(sent && acked, "publication completed within the fixture window");
    assert_eq!(unsafe { eden_dht_lookup(guest.0, key.as_ptr(), 2) }, 0);
    let deadline = Instant::now() + Duration::from_millis(1500);
    let mut found = false;
    let host_address = host.bound();
    while Instant::now() < deadline && !found {
        found = guest.poll().iter().any(|(event, values, _)|
            event.kind == 2 && event.generation == 2 && values.iter().copied()
                .map(SocketAddrV4::from).any(|value| value == host_address));
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(found, "guest receives the implied source endpoint");

    let mut probe = [0; 40];
    probe[..6].copy_from_slice(b"EDP2\x01\x01");
    assert_eq!(unsafe { eden_dht_send_raw(guest.0, host_address.into(), probe.as_ptr(), 40) }, 0);
    let deadline = Instant::now() + Duration::from_millis(1500);
    let mut got_raw = false;
    while Instant::now() < deadline && !got_raw {
        got_raw = host.poll().iter().any(|(event, _, raw)|
            event.kind == 3 && raw == &probe && SocketAddrV4::from(event.issuer) == guest.bound());
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(got_raw, "raw datagram arrived on the DHT socket");
    drop(host);
    UdpSocket::bind(host_address).expect("immediate rebind after synchronous stop");
}

#[test]
fn observed_raw_buffer_shortage_keeps_event_and_stop_clears_handle() {
    let mut seat = Seat::start(None);
    let sender = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).expect("bind sender");
    let mut probe = [0; 40];
    probe[..6].copy_from_slice(b"EDP2\x01\x01");
    sender.send_to(&probe, seat.bound()).expect("send fixture packet");
    let mut event = Event::default();
    let mut result = Poll::default();
    let deadline = Instant::now() + Duration::from_millis(500);
    loop {
        let status = unsafe { eden_dht_poll(seat.0, &mut event, 1,
            ptr::null_mut(), 0, ptr::null_mut(), 0, &mut result) };
        if status == 4 { break; }
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(result.need_raw, 40);
    assert_eq!(seat.poll()[0].2, probe);
    assert_eq!(unsafe { eden_dht_stop(&mut seat.0) }, 0);
    assert!(seat.0.is_null());
}

#[test]
#[allow(deprecated)]
fn guest_rechecks_an_empty_responder_during_the_initial_traversal() {
    let empty: [SocketAddrV4; 0] = [];
    let mut builder = Dht::builder();
    builder.bind_address(Ipv4Addr::LOCALHOST).port(0).server_mode().bootstrap(&empty);
    let server = builder.build().expect("bind loopback DHT fixture");
    let endpoint = server.info().local_addr();
    let guest = Seat::start(Some(endpoint));
    let host = Seat::start(Some(endpoint));
    let silent = UdpSocket::bind((Ipv4Addr::new(127, 0, 0, 2), 0)).expect("silent seed");
    let std::net::SocketAddr::V4(silent_addr) = silent.local_addr().expect("address")
        else { panic!("expected IPv4 fixture"); };
    assert_eq!(unsafe { eden_dht_seed(guest.0, &Endpoint::from(silent_addr), 1) }, 0);
    let key = [42; 20];

    let start = Instant::now();
    assert_eq!(unsafe { eden_dht_lookup(guest.0, key.as_ptr(), 2) }, 0);
    let mut empty_reply = false;
    while !empty_reply && start.elapsed() < Duration::from_millis(400) {
        let rows = guest.poll();
        assert!(rows.iter().all(|(event, _, _)| event.kind != 2));
        empty_reply = rows.iter().any(|(event, _, _)| event.kind == 4);
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(empty_reply, "guest saw an empty reply before host publication");

    assert_eq!(unsafe { eden_dht_announce(host.0, key.as_ptr(), 1, 0, 1) }, 0);
    let mut found = false;
    let mut acked = false;
    while !(found && acked) && start.elapsed() < Duration::from_millis(1500) {
        acked |= host.poll().iter().any(|(event, _, _)| event.kind == 6);
        found |= guest.poll().iter().any(|(event, values, _)| event.kind == 2
            && values.iter().copied().map(SocketAddrV4::from).any(|value| value == host.bound()));
        std::thread::sleep(Duration::from_millis(2));
    }
    assert!(acked && found, "expected publication and a value before traversal timeout, got acked={acked}, found={found}");
}
