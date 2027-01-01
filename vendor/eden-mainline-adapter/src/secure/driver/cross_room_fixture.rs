use super::*;
use crate::DatagramSocket;
use std::sync::{Arc, Mutex};

const UTC: u64 = 37_800;
const LAN_MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
const DIRECTED: Ipv4Addr = Ipv4Addr::new(192, 168, 12, 255);
type Packet = super::super::Packet;

fn endpoint(seat: usize) -> SocketAddrV4 {
    SocketAddrV4::new(
        Ipv4Addr::new(192, 168, 12, 10 + seat as u8),
        if seat == 2 { GUEST_LAN_PORT } else { HOST_LAN_PORT },
    )
}

#[derive(Debug, Default)]
struct Wire {
    inbox: [VecDeque<(SocketAddrV4, Packet)>; 3],
    guest_shares_to_foreign: usize,
    foreign_challenges: usize,
    solicit: bool,
    drop_current: bool,
    dropped: usize,
    ready_scope: Option<Ipv4Addr>,
    foreign_ready: Option<Packet>,
    first_hello: Option<Packet>,
    deliver_matching_ready: bool,
}

#[derive(Debug)]
struct Socket(Arc<Mutex<Wire>>, usize);

impl DatagramSocket for Socket {
    fn local_addr(&self) -> io::Result<SocketAddrV4> { Ok(endpoint(self.1)) }

    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
        let Some(frame) = Frame::parse(bytes) else { return Ok(()); };
        let packet: Packet = bytes.try_into().unwrap();
        let mut wire = self.0.lock().unwrap();
        if wire.drop_current && frame.kind == Message::Hello && frame.context.slot != PREVIOUS {
            wire.dropped += 1;
            return Ok(());
        }
        if frame.kind == Message::Ready {
            if Some(*to.ip()) != wire.ready_scope { return Ok(()); }
            if self.1 == 1 { wire.foreign_ready = Some(packet); }
            if !wire.solicit && (self.1 == 1 || wire.deliver_matching_ready) {
                wire.inbox[2].extend([(endpoint(self.1), packet); 2]);
            }
        } else if frame.kind == Message::Hello && *to.ip() == DIRECTED {
            wire.first_hello.get_or_insert(packet);
            wire.inbox[1].extend([(endpoint(2), packet); 2]);
            wire.inbox[0].push_back((endpoint(2), packet));
        } else if let Some(destination) = (0..3).find(|&seat| endpoint(seat) == to) {
            if self.1 == 1 && frame.kind == Message::Challenge { wire.foreign_challenges += 1; }
            if self.1 == 2 && destination == 1 && frame.kind == Message::GuestShare {
                wire.guest_shares_to_foreign += 1;
            }
            wire.inbox[destination].push_back((endpoint(self.1), packet));
        }
        Ok(())
    }

    fn recv_from(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        Ok(self.0.lock().unwrap().inbox[self.1].pop_front().map(|(source, packet)| {
            bytes[..packet.len()].copy_from_slice(&packet);
            (source, packet.len())
        }))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Arrival {
    Active,
    GraceSolicit,
    GraceRetry,
}

fn row(solicit: bool, scope: Ipv4Addr, arrival: Arrival) -> (bool, usize, usize, Option<u32>, bool) {
    let wire = Arc::new(Mutex::new(Wire { solicit, ready_scope: Some(scope), ..Wire::default() }));
    let mut count = 0u8;
    let mut entropy = |out: &mut [u8]| {
        count = count.wrapping_add(1);
        out.fill(count);
        Ok(())
    };
    let [mut host, mut foreign, mut guest] = [0, 1, 2].map(|seat| {
        let side = if seat == 2 { Side::Guest } else { Side::Host };
        let dht = Rendezvous::with_lan(Socket(wire.clone(), seat), &[]).unwrap();
        let code = RoomCode::parse([if seat == 1 { b'2' } else { b'1' }; 8]).unwrap();
        let mut clock = WorkerClock::new(0);
        clock.fixed = Some(0);
        SecureRendezvous::new_timed(
            dht, side, code, LanConfig::new(*endpoint(seat).ip(), LAN_MASK), UTC, clock, &mut entropy,
        ).unwrap()
    });
    for room in [&mut host, &mut foreign] {
        room.dht.0.fixture_ack(room.routes.main.into(), room.generation);
    }
    let offset = if arrival == Arrival::Active {
        0
    } else {
        host.tick(UTC, 0, &mut entropy).unwrap();
        host.tick(UTC + (DISPLAY_MS - PREVIEW_MS) / 1_000, DISPLAY_MS - PREVIEW_MS, &mut entropy).unwrap();
        let preview = host.rotation.as_ref().unwrap().prepared.as_ref().unwrap();
        host.dht.0.fixture_ack(preview.epoch.routes.main.into(), preview.epoch.generation);
        host.tick(UTC + DISPLAY_MS / 1_000, DISPLAY_MS, &mut entropy).unwrap();
        assert_ne!(host.current.room_tag(), guest.current.room_tag());
        assert!(host.rotation.as_ref().unwrap().grace.is_some());
        if arrival == Arrival::GraceRetry {
            // A retained ordinary route has no delivery until the previous-slot trial.
            wire.lock().unwrap().drop_current = true;
            guest.offer(endpoint(0), guest.current.epoch(), 0);
        }
        DISPLAY_MS
    };
    guest.lan_solicit_available = solicit;
    foreign.tick(UTC, 0, &mut entropy).unwrap();
    guest.tick(UTC, 0, &mut entropy).unwrap();
    let mut foreign_advanced = guest.candidates.iter().any(|c| c.route.endpoint == endpoint(1))
        || guest.turns.line().iter().any(|(route, _)| route.endpoint == endpoint(1));
    if solicit {
        foreign.tick(UTC, 1, &mut entropy).unwrap();
        let mut traffic = wire.lock().unwrap();
        if traffic.inbox[2].is_empty() {
            // Delayed Challenges from the other room arrive first, even for
            // the live solicit nonce. The foreign room previously answered
            // a Hello carrying its own routing label.
            let hello = Frame::parse(traffic.first_hello.as_ref().unwrap()).unwrap();
            let ready = Frame::parse(traffic.foreign_ready.as_ref().unwrap()).unwrap();
            let mut context = hello.context;
            context.host = [7; 16];
            context.cookie = [8; 16];
            let delayed = context.packet(Message::Challenge, ready.body);
            traffic.inbox[2].extend([(endpoint(1), delayed); 2]);
        }
        drop(traffic);
        guest.tick(UTC, 2, &mut entropy).unwrap();
        foreign_advanced |= guest.moved.moved() || guest.selected.is_some();
    }

    wire.lock().unwrap().deliver_matching_ready = true;
    let end = if arrival == Arrival::GraceRetry { 6_000 } else { 4_500 };
    for now in (10..end).step_by(10) {
        host.tick(UTC + offset / 1_000, offset + now, &mut entropy).unwrap();
        guest.tick(UTC, now, &mut entropy).unwrap();
        foreign.tick(UTC, now, &mut entropy).unwrap();
        if guest.progress().handoff_ready { break; }
    }
    let confirmed = std::iter::from_fn(|| guest.next_mark())
        .find(|m| m.step == mark::CONFIRMED).map(|m| m.elapsed_ms);
    let handoff = guest.take_handoff().zip(host.take_handoff());
    let matching = handoff.is_some_and(|(guest, host)| {
        guest.authenticated.peer == endpoint(0) && host.authenticated.peer == endpoint(2)
            && guest.authenticated.session_key() == host.authenticated.session_key()
    });
    let traffic = wire.lock().unwrap();
    if arrival == Arrival::GraceRetry {
        assert_eq!(traffic.dropped, 6);
        assert_eq!(guest.previous_trials.iter().flatten().count(), 1);
    } else {
        assert!(guest.previous_trials.iter().all(Option::is_none));
    }
    (
        foreign_advanced,
        traffic.foreign_challenges,
        traffic.guest_shares_to_foreign,
        confirmed,
        matching,
    )
}

#[test]
fn distinct_rooms_reject_foreign_ready_and_challenge_before_work() {
    let mut rows = Vec::new();
    for solicit in [false, true] {
        for (scope, name) in [(DIRECTED, "directed"), (Ipv4Addr::BROADCAST, "limited")] {
            let result = row(solicit, scope, Arrival::Active);
            eprintln!(
                "scope={name} solicit={solicit} foreign_advanced={} foreign_challenges={} foreign_shares={} confirmed_ms={:?} mutual={}",
                result.0, result.1, result.2, result.3, result.4,
            );
            rows.push(result);
        }
    }
    for (foreign_advanced, challenges, shares, confirmed, mutual) in rows {
        assert!(!foreign_advanced, "foreign control entered a route or started PAKE");
        assert_eq!((challenges, shares), (0, 0));
        assert!(confirmed.is_some_and(|ms| ms < 200) && mutual);
    }
}

#[test]
fn grace_solicit_reaches_only_the_matching_host_after_promotion() {
    let (advanced, challenges, shares, confirmed, mutual) = row(true, DIRECTED, Arrival::GraceSolicit);
    assert!(!advanced);
    assert_eq!((challenges, shares), (0, 0));
    assert!(confirmed.is_some_and(|ms| ms < 200) && mutual);
}

#[test]
fn lost_current_hellos_still_leave_one_previous_slot_retry() {
    let (advanced, challenges, shares, confirmed, mutual) = row(false, DIRECTED, Arrival::GraceRetry);
    assert!(!advanced);
    assert_eq!((challenges, shares), (0, 0));
    assert!(confirmed.is_some_and(|ms| (5_000..6_000).contains(&ms)) && mutual);
}
