//! A local nine-target reference run with shared seed/replica IPs and known XOR ranks.
//! No datagram leaves the fixture. Scope and KRPC limiter checks remain active.

use eden_mainline_adapter::{event_kind, DatagramSocket, Rendezvous};
use std::collections::VecDeque;
use std::io;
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
}

fn contact(index: u8, port: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::new(127, 1, 0, index), port)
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
        Ok(contact(0, SEED_PORT))
    }

    fn send_to(&mut self, request: &[u8], node: SocketAddrV4) -> io::Result<()> {
        let marker = b"1:t4:";
        let tid = request.windows(marker.len()).position(|bytes| bytes == marker)
            .map(|index| index + marker.len()).expect("a native KRPC transaction");
        let get_peers = request.windows(b"1:q9:get_peers".len()).any(|b| b == b"1:q9:get_peers");
        let mut reply = b"d1:rd2:id20:".to_vec();
        reply.extend(issuer(node));
        if get_peers {
            if node.port() == SEED_PORT {
                reply.extend(b"5:nodes208:");
                for index in 1..=REPLICA_COUNT {
                    let close = contact(index, REPLICA_PORT);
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
    let seeds: Vec<_> = (1..=REPLICA_COUNT).map(|index| contact(index, SEED_PORT)).collect();
    let mut room = Rendezvous::with_lan(Fixture { replies: VecDeque::new() }, &seeds)?;
    let started = Instant::now();
    assert!(room.announce(MAIN, 1, None));
    for label in 1..=3 {
        assert!(room.announce([label; 20], label.into(), Some(u16::from(label))));
    }
    for label in 4..=8 {
        assert!(room.lookup([label; 20], label.into()));
    }

    let mut first_ack = None;
    let mut first_close_ack = None;
    let mut close_ackers = [false; REPLICA_COUNT as usize];
    while started.elapsed() < RUN_WINDOW {
        room.tick();
        while let Some(event) = room.next_event() {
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
    println!("targets=9 first_main_ack_ms={first_ack:?} first_main_close_ack_ms={first_close_ack:?} close_ackers={} traversal_refusals={} room_send_deferrals={}",
        close_ackers.into_iter().filter(|present| *present).count(), stats.traversal_refusals, stats.send_deferrals);
    Ok(())
}

