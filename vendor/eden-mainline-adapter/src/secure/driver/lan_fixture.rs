use super::*;
use crate::DatagramSocket;
use std::sync::{Arc, Mutex};

const HOST_A: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 10), HOST_LAN_PORT);
const HOST_B: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 11), HOST_LAN_PORT);
const GUEST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 12), GUEST_LAN_PORT);
const UTC: u64 = 37_800;

type Ingress = (SocketAddrV4, super::super::Packet);

#[derive(Debug, Default)]
struct Wire {
    inbox: [VecDeque<Ingress>; 2],
    wrong_confirm_delivered: bool,
    deferred_confirm: Option<Ingress>,
}

#[derive(Debug)]
struct LanSocket {
    wire: Arc<Mutex<Wire>>,
    guest: bool,
    split_source: bool,
}

impl DatagramSocket for LanSocket {
    fn local_addr(&self) -> io::Result<SocketAddrV4> {
        Ok(SocketAddrV4::new(
            Ipv4Addr::UNSPECIFIED,
            if self.guest { GUEST.port() } else { HOST_A.port() },
        ))
    }

    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
        let Some(frame) = Frame::parse(bytes) else { return Ok(()); };
        let packet: super::super::Packet = bytes.try_into().unwrap();
        let mut wire = self.wire.lock().unwrap();
        if self.guest {
            if to == HOST_A || to == HOST_B {
                wire.inbox[0].push_back((GUEST, packet));
            }
        } else if (to == GUEST || to.ip().is_broadcast()) && to.port() == GUEST.port() {
            let source = if self.split_source && frame.kind != Message::Ready { HOST_B } else { HOST_A };
            let wrong_port = SocketAddrV4::new(*HOST_B.ip(), HOST_B.port() + 1);
            if self.split_source && frame.kind == Message::Challenge {
                let wrong_subnet = SocketAddrV4::new(Ipv4Addr::new(192, 168, 13, 11), HOST_A.port());
                let public_source = SocketAddrV4::new(Ipv4Addr::new(23, 1, 1, 1), HOST_A.port());
                let mut unrelated = frame.context;
                unrelated.guest[0] ^= 1;
                wire.inbox[1].extend([
                    (wrong_subnet, packet),
                    (public_source, packet),
                    (wrong_port, packet),
                    (source, unrelated.packet(Message::Challenge, &[])),
                ]);
            }
            if self.split_source && frame.kind == Message::HostConfirm {
                wire.inbox[1].push_back((wrong_port, packet));
                wire.deferred_confirm = Some((source, packet));
            } else {
                wire.inbox[1].push_back((source, packet));
            }
        }
        Ok(())
    }

    fn recv_from(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        let mut wire = self.wire.lock().unwrap();
        Ok(wire.inbox[usize::from(self.guest)].pop_front().map(|(source, packet)| {
            bytes[..packet.len()].copy_from_slice(&packet);
            if self.guest && wire.deferred_confirm.is_some()
                && Frame::parse(&packet).is_some_and(|f| f.kind == Message::HostConfirm)
            {
                wire.wrong_confirm_delivered = true;
            }
            (source, packet.len())
        }))
    }
}

fn row(split_source: bool) {
    let wire = Arc::new(Mutex::new(Wire::default()));
    let mut next = 0u8;
    let mut entropy = |out: &mut [u8]| {
        next = next.wrapping_add(1);
        out.fill(next);
        Ok(())
    };
    let [mut host, mut guest] = [Side::Host, Side::Guest].map(|side| {
        let guest = matches!(side, Side::Guest);
        let socket = LanSocket { wire: wire.clone(), guest, split_source };
        let dht = Rendezvous::with_lan(socket, &[]).unwrap();
        let code = RoomCode::parse([b'1'; 8]).unwrap();
        let mut clock = WorkerClock::new(0);
        clock.fixed = Some(0);
        let lan = LanConfig::new(
            if guest { *GUEST.ip() } else { *HOST_A.ip() },
            Ipv4Addr::new(255, 255, 255, 0),
        );
        SecureRendezvous::new_timed(dht, side, code, lan, UTC, clock, &mut entropy).unwrap()
    });
    host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
    host.tick(UTC, 0, &mut entropy).unwrap();
    let mut checked_provisional = false;
    for now in (1..JOIN_WINDOW_MS).step_by(10) {
        guest.tick(UTC, now, &mut entropy).unwrap();
        {
            let mut wire = wire.lock().unwrap();
            if wire.wrong_confirm_delivered {
                assert!(!guest.progress().handoff_ready);
                if let Some(confirm) = wire.deferred_confirm.take() {
                    wire.inbox[1].push_back(confirm);
                }
                wire.wrong_confirm_delivered = false;
            }
        }
        if split_source && guest.provisional_used && !checked_provisional {
            assert_eq!(guest.candidates.len(), 2);
            assert!(guest.candidates[0].guest.as_ref().unwrap().waiting_for_challenge());
            assert!(guest.candidates[1].route.provisional);
            assert_eq!(guest.candidates[1].route.endpoint, HOST_B);
            assert!(!guest.progress().handoff_ready);
            checked_provisional = true;
        }
        host.tick(UTC, now, &mut entropy).unwrap();
        if guest.progress().handoff_ready {
            break;
        }
    }
    let marks: Vec<_> = std::iter::from_fn(|| guest.next_mark()).collect();
    let at = |kind| marks.iter().find(|step| step.step == kind).map(|step| step.elapsed_ms);
    eprintln!(
        "split_source={split_source} ready_ms={:?} hello_ms={:?} challenge_ms={:?} confirmed_ms={:?}",
        at(mark::READY_RECEIVED), at(mark::HELLO_SENT), at(mark::CHALLENGE_RECEIVED), at(mark::CONFIRMED)
    );
    assert!(at(mark::CONFIRMED).is_some_and(|ms| ms < 1_000), "no timely confirmed route");
    assert_eq!(checked_provisional, split_source);
    let guest = guest.take_handoff().unwrap().authenticated;
    let host = host.take_handoff().unwrap().authenticated;
    assert_eq!(guest.peer, if split_source { HOST_B } else { HOST_A });
    assert!(guest.session_key() == host.session_key());
}

#[test]
fn ready_and_challenge_from_different_lan_addresses() {
    row(false);
    row(true);
}
