//! A local nine-target reference run with shared seed/replica IPs and known XOR ranks.
//! No datagram leaves the fixture. Scope and KRPC limiter checks remain active.

use eden_mainline_adapter::{event_kind, DatagramSocket, Rendezvous};
use std::collections::VecDeque;
use std::io;
use std::sync::{Arc, Mutex};
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

const REPLICA_COUNT: u8 = 8;
const SEED_PORT: u16 = 1;
const REPLICA_PORT: u16 = 2;
const MAIN: [u8; 20] = [0; 20];
const ROUND_TRIP: Duration = Duration::from_millis(35);
const RUN_WINDOW: Duration = Duration::from_secs(8);

#[derive(Debug)]
struct Fixture {
    replies: VecDeque<(Instant, SocketAddrV4, Vec<u8>)>,
    timing: Arc<Mutex<Vec<Send>>>,
    started: Instant,
    split: bool,
}

#[derive(Debug)]
struct Send {
    ms: u128,
    main: bool,
    get_peers: bool,
    close: bool,
}

fn contact(index: u8, port: u16, split: bool) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(127, 1, u8::from(split && port == REPLICA_PORT), index), port)
}

fn issuer(address: SocketAddrV4) -> [u8; 20] {
    let label = address.ip().octets()[3];
    let mut id = [label; 20];
    if address.port() == REPLICA_PORT {
        id[..2].fill(0);
    }
    id
}

impl DatagramSocket for Fixture {
    fn local_addr(&self) -> io::Result<SocketAddrV4> {
        Ok(contact(0, SEED_PORT, self.split))
    }

    fn send_to(&mut self, request: &[u8], node: SocketAddrV4) -> io::Result<()> {
        let marker = b"1:t4:";
        let tid = request.windows(marker.len()).position(|bytes| bytes == marker)
            .map(|index| index + marker.len()).expect("a native KRPC transaction");
        let get_peers = request.windows(b"1:q9:get_peers".len()).any(|b| b == b"1:q9:get_peers");
        let hash_key = b"9:info_hash20:";
        let hash_position = request.windows(hash_key.len()).position(|bytes| bytes == hash_key);
        if let Some(start) = hash_position.map(|offset| offset + hash_key.len()) {
            self.timing.lock().expect("fixture timing lock").push(Send {
                ms: self.started.elapsed().as_millis(),
                main: request.get(start..start + MAIN.len()) == Some(&MAIN),
                get_peers,
                close: node.port() == REPLICA_PORT,
            });
        }
        let mut reply = b"d1:rd2:id20:".to_vec();
        reply.extend(issuer(node));
        if get_peers {
            if node.port() == SEED_PORT {
                reply.extend(b"5:nodes208:");
                for index in 1..=REPLICA_COUNT {
                    let close = contact(index, REPLICA_PORT, self.split);
                    reply.extend(issuer(close));
                    reply.extend(close.ip().octets());
                    reply.extend(close.port().to_be_bytes());
                }
            } else {
                reply.extend(b"5:nodes0:");
            }
            reply.extend(b"5:token1:x");
        }
        reply.extend(b"e1:t4:");
        reply.extend(&request[tid..tid + 4]);
        reply.extend(b"1:y1:re");
        self.replies.push_back((Instant::now() + ROUND_TRIP, node, reply));
        Ok(())
    }

    fn recv_from(&mut self, buffer: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        if self.replies.front().is_none_or(|(due, _, _)| *due > Instant::now()) {
            return Ok(None);
        }
        Ok(self.replies.pop_front().map(|(_, from, bytes)| {
            buffer[..bytes.len()].copy_from_slice(&bytes);
            (from, bytes.len())
        }))
    }
}

fn main() -> io::Result<()> {
    let targets: u8 = std::env::args().nth(1).expect("target count").parse().expect("integer");
    assert!(matches!(targets, 3 | 9));
    let split = std::env::args().nth(2).as_deref() == Some("split");
    let seeds: Vec<_> = (1..=REPLICA_COUNT).map(|index| contact(index, SEED_PORT, split)).collect();
    let timing = Arc::new(Mutex::new(Vec::new()));
    let started = Instant::now();
    let mut room = Rendezvous::with_lan(Fixture { replies: VecDeque::new(), timing: Arc::clone(&timing), started, split }, &seeds)?;
    assert!(room.announce(MAIN, 1, None));
    if targets == 9 {
        for label in 1..=3 {
            assert!(room.announce([label; 20], label.into(), Some(u16::from(label))));
        }
    }
    for label in 4..=if targets == 9 { 8 } else { 5 } {
        assert!(room.lookup([label; 20], label.into()));
    }

    let mut first_ack = None;
    let mut first_close_ack = None;
    let mut first_close_token = None;
    let mut main_close_tokens = [false; REPLICA_COUNT as usize];
    let mut close_ackers = [false; REPLICA_COUNT as usize];
    while started.elapsed() < RUN_WINDOW {
        room.tick();
        while let Some(event) = room.next_event() {
            if event.target.is_some_and(|id| id.as_bytes() == &MAIN) && event.kind == event_kind::TOKEN {
                if let Some(issuer) = event.issuer.filter(|id| id.as_bytes()[..2] == [0; 2]) {
                    first_close_token.get_or_insert(event.time_ms);
                    main_close_tokens[usize::from(issuer.as_bytes()[2] - 1)] = true;
                }
            }
            if event.kind != event_kind::ANNOUNCE_ACK || event.target.is_none_or(|id| id.as_bytes() != &MAIN) {
                continue;
            }
            first_ack.get_or_insert(event.time_ms);
            if let Some(node) = event.issuer.filter(|id| id.as_bytes()[..2] == [0; 2]) {
                first_close_ack.get_or_insert(event.time_ms);
                close_ackers[usize::from(node.as_bytes()[2] - 1)] = true;
            }
        }
        std::thread::park_timeout(Duration::from_millis(5));
    }
    let stats = room.stats();
    let timing = timing.lock().expect("fixture timing lock");
    let first_close_get = timing.iter().find(|s| s.main && s.get_peers && s.close).map(|s| s.ms);
    let first_close_send = timing.iter().find(|s| s.main && !s.get_peers && s.close).map(|s| s.ms);
    let far_main_before_close = timing.iter().filter(|s| s.main && !s.get_peers && !s.close
        && first_close_send.is_some_and(|cutoff| s.ms < cutoff)).count();
    println!("targets={targets} split_ip={split} first_close_get_ms={first_close_get:?} first_close_token_ms={first_close_token:?} first_close_send_ms={first_close_send:?} first_main_ack_ms={first_ack:?} first_main_close_ack_ms={first_close_ack:?} far_publishes_before_close={far_main_before_close} close_ackers={} close_token_issuers={} traversal_refusals={} room_send_deferrals={}",
        close_ackers.into_iter().filter(|present| *present).count(),
        main_close_tokens.into_iter().filter(|present| *present).count(), stats.traversal_refusals, stats.send_deferrals);
    Ok(())
}

