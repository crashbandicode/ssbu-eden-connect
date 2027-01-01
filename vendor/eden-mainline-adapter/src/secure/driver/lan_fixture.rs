use super::*;
use crate::DatagramSocket;
use std::sync::{Arc, Mutex};

const HOST_A: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 10), HOST_LAN_PORT);
const HOST_B: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 11), HOST_LAN_PORT);
const GUEST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 12), GUEST_LAN_PORT);
const DIRECTED: Ipv4Addr = Ipv4Addr::new(192, 168, 12, 255);
const UTC: u64 = 37_800;

type Ingress = (SocketAddrV4, super::super::Packet);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum LostReady {
    #[default]
    None,
    Limited,
    Directed,
    Both,
}

#[derive(Debug, Default)]
struct Wire {
    inbox: [VecDeque<Ingress>; 2],
    directed_ready: usize,
    limited_ready: usize,
    lost_ready: LostReady,
    route_solicit: bool,
    split_guest: bool,
    unicast_hellos: usize,
    shares: usize,
    host_shares: usize,
    late_ready: Option<Ingress>,
    drop_first_unicast: bool,
    fresh_unicast_nonce: bool,
    solicit_sends: usize,
    solicit_packets: Vec<super::super::Packet>,
    defer_solicit: bool,
    refuse_solicit: bool,
    lose_first_solicit: bool,
    lose_first_challenge: bool,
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
        // The broadcast interface can differ from the OS unicast route.
        let mut broadcast_source = GUEST;
        if wire.split_guest {
            broadcast_source.set_ip(Ipv4Addr::from(u32::from(*GUEST.ip()) ^ 64));
        }
        if !self.guest && frame.kind == Message::HostShare {
            wire.host_shares += 1;
        }
        if !self.guest && frame.kind == Message::Ready {
            if wire.split_guest {
                wire.late_ready = Some((HOST_A, packet));
            }
            let directed = *to.ip() == DIRECTED;
            let limited = to.ip().is_broadcast();
            wire.directed_ready += usize::from(directed);
            wire.limited_ready += usize::from(limited);
            if limited && wire.lost_ready == LostReady::Limited {
                return Err(io::ErrorKind::AddrNotAvailable.into());
            }
            if (directed && wire.lost_ready == LostReady::Directed)
                || ((directed || limited) && wire.lost_ready == LostReady::Both)
            {
                return Ok(());
            }
        }
        if self.guest {
            if wire.route_solicit && frame.kind == Message::Hello
                && to == SocketAddrV4::new(DIRECTED, HOST_LAN_PORT)
            {
                if std::mem::take(&mut wire.defer_solicit) {
                    return Err(io::ErrorKind::WouldBlock.into());
                }
                if std::mem::take(&mut wire.refuse_solicit) {
                    return Err(io::ErrorKind::AddrNotAvailable.into());
                }
                wire.solicit_sends += 1;
                wire.solicit_packets.push(packet);
                if std::mem::take(&mut wire.lose_first_solicit) {
                    return Ok(());
                }
                wire.inbox[0].push_back((broadcast_source, packet));
            } else if to == HOST_A || to == HOST_B {
                if frame.kind == Message::Hello {
                    wire.unicast_hellos += 1;
                    if let Some(first) = wire.solicit_packets.first() {
                        let changed = Frame::parse(first).unwrap().context.guest != frame.context.guest;
                        wire.fresh_unicast_nonce |= changed;
                    }
                    if std::mem::take(&mut wire.drop_first_unicast) {
                        return Ok(());
                    }
                }
                if frame.kind == Message::GuestShare {
                    wire.shares += 1;
                }
                wire.inbox[0].push_back((GUEST, packet));
            }
        } else if (to == GUEST || to == broadcast_source || *to.ip() == DIRECTED || to.ip().is_broadcast())
            && to.port() == GUEST.port()
        {
            if frame.kind == Message::Challenge && std::mem::take(&mut wire.lose_first_challenge) {
                return Ok(());
            }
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
                    (source, unrelated.packet(Message::Challenge, frame.body)),
                ]);
            }
            if self.split_source && wire.route_solicit && frame.kind == Message::Challenge {
                wire.inbox[1].push_back((source, packet));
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

fn entropy() -> impl Entropy {
    let mut next = 0u8;
    move |out: &mut [u8]| {
        next = next.wrapping_add(1);
        out.fill(next);
        Ok(())
    }
}

fn pair(wire: &Arc<Mutex<Wire>>, split_source: bool, entropy: &mut impl Entropy) -> [Box<SecureRendezvous>; 2] {
    [Side::Host, Side::Guest].map(|side| {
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
        SecureRendezvous::new_timed(dht, side, code, lan, UTC, clock, entropy).unwrap()
    })
}

fn row(split_source: bool, lost_ready: LostReady) {
    let wire = Arc::new(Mutex::new(Wire { lost_ready, ..Wire::default() }));
    let mut entropy = entropy();
    let [mut host, mut guest] = pair(&wire, split_source, &mut entropy);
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
        if split_source && guest.moved.moved() && !checked_provisional {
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
        "split_source={split_source} lost_ready={lost_ready:?} ready_ms={:?} hello_ms={:?} challenge_ms={:?} confirmed_ms={:?}",
        at(mark::READY_RECEIVED), at(mark::HELLO_SENT), at(mark::CHALLENGE_RECEIVED), at(mark::CONFIRMED)
    );
    assert!(at(mark::CONFIRMED).is_some_and(|ms| ms < 1_000), "no timely confirmed route");
    let ready = wire.lock().unwrap();
    assert_eq!((ready.directed_ready, ready.limited_ready), (1, 1));
    drop(ready);
    assert_eq!(checked_provisional, split_source);
    let guest = guest.take_handoff().unwrap().authenticated;
    let host = host.take_handoff().unwrap().authenticated;
    assert_eq!(guest.peer, if split_source { HOST_B } else { HOST_A });
    assert!(guest.session_key() == host.session_key());
}

#[test]
fn ready_and_challenge_from_different_lan_addresses() {
    row(false, LostReady::None);
    row(true, LostReady::None);
}

#[test]
fn lan_ready_joins_when_directed_broadcast_is_not_delivered() {
    row(false, LostReady::Directed);
}

#[test]
fn lan_ready_joins_when_limited_broadcast_send_fails() {
    row(false, LostReady::Limited);
}

#[test]
fn guest_solicit_confirms_without_passive_ready() {
    for split_source in [false, true] {
        let wire = Arc::new(Mutex::new(Wire {
            lost_ready: LostReady::Both,
            route_solicit: true,
            defer_solicit: true,
            ..Wire::default()
        }));
        let mut entropy = entropy();
        let [mut host, mut guest] = pair(&wire, split_source, &mut entropy);
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(UTC, 0, &mut entropy).unwrap();
        for now in (1..600).step_by(10) {
            guest.tick(UTC, now, &mut entropy).unwrap();
            host.tick(UTC, now, &mut entropy).unwrap();
            if guest.progress().handoff_ready {
                break;
            }
            let deferred = wire.lock().unwrap().deferred_confirm.take();
            if let Some(confirm) = deferred {
                wire.lock().unwrap().inbox[1].push_back(confirm);
            }
        }
        let marks: Vec<_> = std::iter::from_fn(|| guest.next_mark()).collect();
        let at = |kind| marks.iter().find(|step| step.step == kind).map(|m| m.elapsed_ms);
        eprintln!("solicit split={split_source} ready={:?} challenge={:?} confirmed={:?}",
            at(mark::READY_RECEIVED), at(mark::CHALLENGE_RECEIVED), at(mark::CONFIRMED));
        assert_eq!(at(mark::READY_RECEIVED), None);
        assert!(at(mark::CONFIRMED).is_some_and(|ms| ms < 200), "no timely solicited confirmation");
        assert_eq!(wire.lock().unwrap().solicit_sends, 1);
        assert_eq!(marks.iter().filter(|m| m.step == mark::LAN_SOLICIT_SENT).count(), 1);
        assert_eq!(marks.iter().filter(|m| m.step == mark::LAN_SOLICIT_CHALLENGE).count(), 1);
        let guest = guest.take_handoff().unwrap().authenticated;
        let host = host.take_handoff().unwrap().authenticated;
        assert_eq!(guest.peer, if split_source { HOST_B } else { HOST_A });
        assert_eq!(host.peer, GUEST);
        assert!(guest.session_key() == host.session_key());
    }
}

#[test]
fn guest_solicit_reuses_hello_after_one_lost_frame_and_a_racing_hint() {
    for lose_reply in [false, true] {
        let wire = Arc::new(Mutex::new(Wire {
            lost_ready: LostReady::Both,
            route_solicit: true,
            lose_first_solicit: !lose_reply,
            lose_first_challenge: lose_reply,
            ..Wire::default()
        }));
        let mut entropy = entropy();
        let [mut host, mut guest] = pair(&wire, false, &mut entropy);
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(UTC, 0, &mut entropy).unwrap();
        for now in (1..600).step_by(10) {
            if now == 51 {
                let hint = SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, 20), HOST_LAN_PORT);
                guest.offer(hint, guest.current.epoch(), now);
            }
            guest.tick(UTC, now, &mut entropy).unwrap();
            host.tick(UTC, now, &mut entropy).unwrap();
            if guest.progress().handoff_ready {
                break;
            }
        }
        let marks: Vec<_> = std::iter::from_fn(|| guest.next_mark()).collect();
        let confirm = marks.iter().find(|m| m.step == mark::CONFIRMED).map(|m| m.elapsed_ms);
        let sends: Vec<_> = marks.iter().filter(|m| m.step == mark::LAN_SOLICIT_SENT)
            .map(|m| m.elapsed_ms).collect();
        eprintln!("solicit loss_reply={lose_reply} sends={sends:?} confirmed={confirm:?}");
        assert_eq!(sends, [1, 151]);
        assert!(confirm.is_some_and(|ms| ms < 250));
        assert_eq!(marks.iter().filter(|m| m.step == mark::LAN_SOLICIT_CHALLENGE).count(), 1);
        {
            let wire = wire.lock().unwrap();
            assert_eq!(wire.solicit_packets.len(), 2);
            assert!(wire.solicit_packets[0] == wire.solicit_packets[1]);
        }
        assert!(guest.take_handoff().unwrap().authenticated.session_key()
            == host.take_handoff().unwrap().authenticated.session_key());
    }
}

#[test]
fn guest_solicit_stops_on_an_accepted_ordinary_challenge() {
    let wire = Arc::new(Mutex::new(Wire {
        route_solicit: true,
        lose_first_solicit: true,
        ..Wire::default()
    }));
    let mut entropy = entropy();
    let [mut host, mut guest] = pair(&wire, false, &mut entropy);
    host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
    host.tick(UTC, 0, &mut entropy).unwrap();
    let mut accepted = false;
    for now in (1..100).step_by(10) {
        guest.tick(UTC, now, &mut entropy).unwrap();
        for mark in std::iter::from_fn(|| guest.next_mark()) {
            assert_ne!(mark.step, mark::LAN_SOLICIT_CHALLENGE);
            accepted |= mark.step == mark::CHALLENGE_RECEIVED;
        }
        if accepted {
            break;
        }
        host.tick(UTC, now, &mut entropy).unwrap();
    }
    assert!(accepted);
    assert!(!guest.progress().handoff_ready);
    assert!(guest.lan_solicit.is_none());
    guest.tick(UTC, 301, &mut entropy).unwrap();
    assert_eq!(wire.lock().unwrap().solicit_sends, 1);
}

#[test]
fn guest_solicit_shares_the_reserved_slot_and_bounds_no_reply_and_send_errors() {
    for refuse_solicit in [false, true] {
        let wire = Arc::new(Mutex::new(Wire {
            lost_ready: LostReady::Both,
            route_solicit: true,
            refuse_solicit,
            ..Wire::default()
        }));
        let mut entropy = entropy();
        let [_, mut guest] = pair(&wire, false, &mut entropy);
        let epoch = guest.current.epoch();
        for tail in 20..25 {
            guest.offer(SocketAddrV4::new(Ipv4Addr::new(192, 168, 12, tail), HOST_LAN_PORT), epoch, 0);
        }
        let mut sends = Vec::new();
        let mut refusals = 0;
        for now in 0..JOIN_WINDOW_MS {
            guest.tick(UTC + now / 1_000, now, &mut entropy).unwrap();
            assert!(guest.candidates.len() + usize::from(guest.lan_solicit.is_some()) <= CANDIDATES);
            if now == 0 {
                assert_eq!(guest.candidates.len(), CANDIDATES - 1);
                assert!(guest.lan_solicit.is_some());
            }
            for mark in std::iter::from_fn(|| guest.next_mark()) {
                match mark.step {
                    mark::LAN_SOLICIT_SENT => sends.push(mark.elapsed_ms),
                    mark::LAN_SOLICIT_REFUSED => refusals += 1,
                    _ => {}
                }
            }
        }
        assert_eq!(refusals, usize::from(refuse_solicit));
        let ordinary_schedule = [0, 150, 450, 1_050, 2_250, 4_850];
        assert_eq!(sends, ordinary_schedule[usize::from(refuse_solicit)..]);
        assert!(!guest.progress().handoff_ready);
    }
}

#[test]
fn guest_solicit_produces_no_challenge_for_unavailable_rooms() {
    for full in [false, true] {
        let wire = Arc::new(Mutex::new(Wire {
            lost_ready: LostReady::Both,
            route_solicit: true,
            ..Wire::default()
        }));
        let mut entropy = entropy();
        let [mut host, mut guest] = pair(&wire, false, &mut entropy);
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(UTC, 0, &mut entropy).unwrap();
        if full {
            host.mark_full(1);
        } else {
            host.close();
        }
        for now in (10..600).step_by(10) {
            guest.tick(UTC, now, &mut entropy).unwrap();
            host.tick(UTC, now, &mut entropy).unwrap();
        }
        assert_eq!(wire.lock().unwrap().solicit_sends, 3);
        assert!(!guest.moved.moved());
        assert!(!guest.progress().handoff_ready);
    }
}

#[test]
fn guest_lan_off_never_solicits() {
    let wire = Arc::new(Mutex::new(Wire {
        lost_ready: LostReady::Both,
        route_solicit: true,
        ..Wire::default()
    }));
    let mut entropy = entropy();
    let [_, mut guest] = pair(&wire, false, &mut entropy);
    guest.lan = None;
    for now in (1..600).step_by(10) {
        guest.tick(UTC, now, &mut entropy).unwrap();
    }
    assert!(guest.lan_solicit.is_none());
    assert_eq!(wire.lock().unwrap().solicit_sends, 0);
}

#[test]
fn lan_ready_broadcasts_share_the_original_slot() {
    let wire = Arc::new(Mutex::new(Wire { lost_ready: LostReady::Both, ..Wire::default() }));
    let mut entropy = entropy();
    let [mut host, _] = pair(&wire, false, &mut entropy);
    host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
    for (now, expected) in [(0, 1), (READY_MS - 1, 1), (READY_MS, 2)] {
        host.tick(UTC, now, &mut entropy).unwrap();
        let wire = wire.lock().unwrap();
        assert_eq!((wire.directed_ready, wire.limited_ready), (expected, expected));
    }
}

fn observation(guest: &mut SecureRendezvous, egress: Ipv4Addr, issuer: u8, now: u64) {
    guest.observe(&RendezvousEvent {
        observed: Some(SocketAddrV4::new(egress, GUEST.port())),
        address: Some(SocketAddrV4::new(Ipv4Addr::new(51, 22, 1, issuer), GUEST.port())),
        ..RendezvousEvent::default()
    }, now).unwrap();
}

fn values(guest: &mut SecureRendezvous, indexes: &[usize], generation: u64, egress: Ipv4Addr, now: u64) {
    let address = u32::from(*HOST_A.ip());
    let mask = guest.current.lan_masks(Side::Host);
    let plain = [(address >> 16) as u16, address as u16, HOST_A.port()];
    for &index in indexes {
        let encoded = plain[index] ^ mask[index];
        assert_ne!(encoded, 0);
        guest.offer_values(RendezvousEvent {
            generation,
            target: Some(guest.routes.peer_lan[index].into()),
            values: vec![SocketAddrV4::new(egress, encoded)],
            ..RendezvousEvent::default()
        }, now);
    }
}

#[test]
fn early_lan_words_join_without_waiting_for_our_close_ack() {
    let wire = Arc::new(Mutex::new(Wire { lost_ready: LostReady::Both, ..Wire::default() }));
    let mut entropy = entropy();
    let [mut host, mut guest] = pair(&wire, false, &mut entropy);
    let a = Ipv4Addr::new(23, 1, 1, 1);
    let b = Ipv4Addr::new(23, 1, 1, 2);
    let generation = guest.generation;
    host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
    host.tick(UTC, 0, &mut entropy).unwrap();
    values(&mut guest, &[0, 1], generation, a, 200);
    values(&mut guest, &[2], generation, b, 210);
    values(&mut guest, &[2], generation + 99, a, 220);
    observation(&mut guest, a, 1, 300);
    assert!(guest.turns.line().is_empty());
    values(&mut guest, &[2], generation, a, 400);
    assert!(guest.turns.line().is_empty());
    observation(&mut guest, a, 1, 410);
    assert!(guest.turns.line().is_empty());
    observation(&mut guest, a, 2, 500);

    for now in (501..JOIN_WINDOW_MS).step_by(10) {
        guest.tick(UTC, now, &mut entropy).unwrap();
        host.tick(UTC, now, &mut entropy).unwrap();
        if guest.progress().handoff_ready { break; }
    }
    let marks: Vec<_> = std::iter::from_fn(|| guest.next_mark()).collect();
    let at = |kind| marks.iter().find(|step| step.step == kind).map(|step| step.elapsed_ms);
    eprintln!("early_words hello_ms={:?} confirmed_ms={:?} published_ms={:?}",
        at(mark::HELLO_SENT), at(mark::CONFIRMED), at(mark::PUBLISHED));
    assert_eq!(at(mark::PUBLISHED), None);
    assert!(at(mark::CONFIRMED).is_some_and(|ms| ms < 700));
    assert_eq!(guest.take_handoff().unwrap().authenticated.peer, HOST_A);
}

#[test]
fn early_lan_words_expire_and_do_not_mix_sources_or_survive_egress_change() {
    let wire = Arc::new(Mutex::new(Wire::default()));
    let [_, mut guest] = pair(&wire, false, &mut entropy());
    let a = Ipv4Addr::new(23, 1, 1, 1);
    let b = Ipv4Addr::new(23, 1, 1, 2);
    let generation = guest.generation;
    // The first word says what every address on this network begins with; the other two are needed.
    values(&mut guest, &[1], generation, a, 100);
    values(&mut guest, &[1], generation, b, 105);
    values(&mut guest, &[2], generation, b, 110);
    observation(&mut guest, a, 1, 120);
    observation(&mut guest, a, 2, 130);
    assert!(guest.turns.line().is_empty());
    values(&mut guest, &[0, 2], generation, a, 100 + HINT_TTL_MS);
    assert!(guest.turns.line().is_empty());
    values(&mut guest, &[1], generation, a, 101 + HINT_TTL_MS);
    assert_eq!(guest.turns.line().len(), 1);
    observation(&mut guest, b, 1, 102 + HINT_TTL_MS);
    observation(&mut guest, b, 2, 103 + HINT_TTL_MS);
    guest.turns.clear();
    values(&mut guest, &[2], generation, b, 104 + HINT_TTL_MS);
    assert!(guest.turns.line().is_empty());
}

#[test]
fn shared_qualified_echo_from_another_issuer_never_marks_a_peer() {
    let wire = Arc::new(Mutex::new(Wire::default()));
    let mut entropy = entropy();
    let [_, mut guest] = pair(&wire, false, &mut entropy);
    let egress = Ipv4Addr::new(23, 1, 1, 1);
    let mine = SocketAddrV4::new(egress, GUEST.port());
    let other = SocketAddrV4::new(egress, HOST_A.port());
    let issuer = SocketAddrV4::new(Ipv4Addr::new(51, 22, 1, 3), GUEST.port());
    observation(&mut guest, egress, 1, 1);
    observation(&mut guest, egress, 2, 2);
    assert!(guest.qualified_egress && !guest.symmetric);
    let target = Some(guest.routes.peer.into());
    let generation = guest.generation;
    let page = |values| RendezvousEvent {
        target, generation, address: Some(issuer), values, ..RendezvousEvent::default()
    };
    guest.offer_values(page(vec![mine]), 3);
    assert!(!guest.progress.peer_record_seen && !guest.discovered && guest.turns.line().is_empty());
    guest.offer_values(page(vec![mine, other]), 4);
    assert_eq!(guest.turns.line().len(), 1);
    assert_eq!(guest.turns.line()[0].0.endpoint, other);
    assert!(guest.handoff.is_none());
}

#[test]
fn solicit_cookie_follows_the_unicast_guest_source() {
    for (split_host, late_ready) in [(false, false), (true, false), (true, true)] {
        let wire = Arc::new(Mutex::new(Wire {
            lost_ready: LostReady::Both,
            route_solicit: true,
            split_guest: true,
            drop_first_unicast: late_ready,
            ..Wire::default()
        }));
        let mut entropy = entropy();
        let [mut host, mut guest] = pair(&wire, split_host, &mut entropy);
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(UTC, 0, &mut entropy).unwrap();
        for now in (1..1_000).step_by(10) {
            if late_ready && now == 181 {
                let mut traffic = wire.lock().unwrap();
                let ready = traffic.late_ready.take().unwrap();
                traffic.inbox[1].push_back(ready);
            }
            guest.tick(UTC, now, &mut entropy).unwrap();
            assert!(guest.candidates.len() + usize::from(guest.lan_solicit.is_some()) <= CANDIDATES);
            host.tick(UTC, now, &mut entropy).unwrap();
            let mut traffic = wire.lock().unwrap();
            if let Some(reply) = traffic.deferred_confirm.take() {
                traffic.inbox[1].push_back(reply);
            }
            if guest.progress().handoff_ready {
                break;
            }
        }
        let marks: Vec<_> = std::iter::from_fn(|| guest.next_mark()).collect();
        let at = |kind| marks.iter().find(|m| m.step == kind).map(|m| m.elapsed_ms);
        let traffic = wire.lock().unwrap();
        eprintln!("split guest, split_host={split_host} late_ready={late_ready} unicast={} shares={} host_shares={} confirmed={:?}",
            traffic.unicast_hellos, traffic.shares, traffic.host_shares, at(mark::CONFIRMED));
        assert!(at(mark::LAN_SOLICIT_CHALLENGE).is_some());
        assert_eq!(at(mark::READY_RECEIVED).is_some(), late_ready);
        assert!(at(mark::CONFIRMED).is_some_and(|ms| ms < if late_ready { 800 } else { 200 }));
        assert_eq!(traffic.solicit_sends, 1);
        assert!(traffic.fresh_unicast_nonce);
        assert!(traffic.host_shares > 0);
        assert_eq!(guest.take_handoff().unwrap().authenticated.peer, if split_host { HOST_B } else { HOST_A });
        assert_eq!(host.take_handoff().unwrap().authenticated.peer, GUEST);
    }
}
