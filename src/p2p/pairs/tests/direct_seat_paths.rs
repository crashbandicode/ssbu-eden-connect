//! b4 (R19 step 4): a DIRECT seat at an SSC creator, in a room of four of a real
//! SecureRendezvous host. Eden's guest proves its own room tuple at every join (Eden
//! admission_guest.cpp:105-117 calls the core's `start_direct_proof`, the call used here), and
//! the creator must keep reaching it: ENet's datagrams to a direct seat go plain until the core
//! seals them (Eden's creator, hub.cpp:899-923), and sealed to the core's target once its path
//! really moved. The creator's pass is `Carried` as the product wires it (`Udp::send` asks
//! `routes`, the gate hands a seat-path frame to `offer_seat_path`, the room turn pumps).

use super::*;
use crate::p2p::carried::Carried;
use crate::p2p::tunnel::{GuestTunnel, SeatContext, TunnelRead};
use eden_mainline_adapter::secure::{member_control::ResumeLanes, SeatInbound, SeatSession};

type Writes = Vec<(SocketAddrV4, Vec<u8>)>;

/// One ENet datagram of the creator's (an acknowledgement and a room packet).
const ENET: &[u8] = b"\x80\x01\x02\x03 creator enet";

struct Direct {
    room: Room,
    carried: Carried,
    /// The creator's room tuple.
    creator: SocketAddrV4,
    /// Each guest's seat and the tuple it joined from (ENet's address for it in the product).
    seats: Vec<(u64, SocketAddrV4)>,
    sessions: Vec<Option<Box<SeatSession>>>,
}

/// A room of four with `guests` direct guests, each seated as the product seats a direct seat
/// (`add_direct` with the address it joined from, runtime/p2p.rs:2200).
fn direct_room(guests: u8) -> Direct {
    let mask = (1u8 << guests) - 1;
    let mut room = Room::secure_with_creator_links(guests, mask, mask);
    let secure = room.secure.as_deref_mut().unwrap();
    let creator = secure.worker.bound();
    let carried = Carried::default();
    let (mut seats, mut sessions) = (Vec::new(), Vec::new());
    for (seat, peer, session) in &mut secure.sessions {
        carried.add_direct(*seat, *peer);
        seats.push((*seat, *peer));
        assert!(session.is_some(), "a routing guest keeps its seat session");
        sessions.push(session.take());
    }
    Direct { room, carried, creator, seats, sessions }
}

impl Direct {
    /// The room turn's pass (`admission_turn`): what it wrote on the room socket.
    fn pass(&mut self, now: u64) -> Writes {
        let worker = &mut self.room.secure.as_deref_mut().unwrap().worker;
        let mut writes = Vec::new();
        self.carried.pump(worker, now, &mut |to, wire| { writes.push((to, wire.to_vec())); true });
        writes
    }

    /// The creator's ENet sends `bytes` to `to` as `Udp::send` does: through the pass when the
    /// queue routes it, otherwise written as it is. What reached the room socket.
    fn enet_send(&mut self, to: SocketAddrV4, bytes: &[u8], now: u64) -> Writes {
        if !self.carried.routes(to) { return vec![(to, bytes.to_vec())]; }
        assert!(self.carried.send_from_enet(to, bytes), "the queue takes ENet's datagram");
        self.pass(now)
    }

    /// The creator's gate reads a seat-path frame from `from`, and the pass runs.
    fn gate(&mut self, from: SocketAddrV4, wire: &[u8], now: u64) -> Writes {
        assert!(crate::p2p::tunnel::seat_path_frame(wire), "a seat-path frame");
        assert!(self.carried.offer_seat_path(from, wire), "the gate keeps it for the worker (p2p.rs:187)");
        self.pass(now)
    }

    /// The core's own last answer (cookie or challenge) to `to`, written through the worker's DHT socket.
    fn core_answer(&mut self, to: SocketAddrV4) -> Vec<u8> {
        let mut sent = self.room.secure.as_deref().unwrap().sent.lock().unwrap();
        let at = sent.iter().rposition(|(at, _)| *at == to).expect("the core answered that tuple");
        sent.remove(at).1
    }

    fn now(&mut self, after: u64) -> u64 { self.room.worker_now(self.room.now + after) }

    /// ENet's datagram to seat `index` reached it plain at the address it joined from.
    fn reaches_plain(&mut self, index: usize, now: u64) {
        let peer = self.seats[index].1;
        assert_eq!(self.enet_send(peer, ENET, now), vec![(peer, ENET.to_vec())], "the creator's ENet reaches the direct seat plain");
    }

    /// An Eden guest's proof of the creator's tuple (the core's 53 B empty data frame), from `from`.
    fn eden_proof(&mut self, index: usize, from: SocketAddrV4, now: u64) -> Option<Writes> {
        let mut wire = [0u8; 2_048];
        let creator = self.creator;
        let n = self.sessions[index].as_mut().unwrap().start_direct_proof(creator, now, &mut wire)?;
        Some(self.gate(from, &wire[..n], now))
    }

    /// An Eden guest at `moved` completes the creator's proof: cookie, then challenge, then echo,
    /// each answered by the core itself; the echo moves the seat's path at the creator.
    fn eden_moves(&mut self, index: usize, moved: SocketAddrV4, now: u64) {
        assert_eq!(self.eden_proof(index, moved, now), Some(Vec::new()), "a new tuple is answered by the core, not the pass");
        let creator = self.creator;
        let mut wire = [0u8; 2_048];
        for _ in 0..2 {
            let answer = self.core_answer(moved);
            let SeatInbound::Reply(n) = self.sessions[index].as_mut().unwrap().open_from(creator, now, &answer, &mut wire) else { panic!("a proof step") };
            assert_eq!(self.gate(moved, &wire[..n], now), Vec::new());
        }
    }
}

/// b4 RED (SSC creator, room of 4, direct Eden guest): right after the join the guest proves its
/// own tuple, which the core opens as empty data and answers nothing. The creator must go on
/// reaching the guest plain for longer than the guest's resume time, through Eden's repeated
/// proofs, and no empty datagram reaches ENet. At 2bea4c4 the creator went silent at once.
#[test]
fn an_eden_guests_proof_of_its_own_tuple_at_the_join_keeps_the_creator_reaching_it() {
    let mut room = direct_room(3);
    let peer = room.seats[0].1;
    let mut now = room.now(378);
    room.reaches_plain(0, now);
    assert_eq!(room.eden_proof(0, peer, now), Some(Vec::new()), "the core owes no answer on the seat's own tuple");
    let mut enet = [0; 1_400];
    assert!(room.carried.take_for_enet(&mut enet).is_none(), "an empty proof is no ENet datagram");
    // Every 50 ms for 12 s (Eden's resume time and its proof every second), ENet both ways.
    for step in 1..=240 {
        now = room.now(50);
        if step % 20 == 0 { let _ = room.eden_proof(0, peer, now); }
        room.reaches_plain(0, now);
        // The guest's own ENet datagrams are no seat-path frames: the gate leaves them to ENet.
        assert!(!room.carried.offer_seat_path(peer, b"\x80\x00guest enet"));
    }
    assert!(room.carried.take_for_enet(&mut enet).is_none());
    let counts = room.carried.counts().unwrap();
    assert_eq!((counts.unsealed, counts.unsent), (0, 0), "nothing dropped on the way");
    // The other seats were never touched.
    room.reaches_plain(1, now);
    room.reaches_plain(2, now);
}

/// A hiccup on the same port: the Eden guest stalls, proves the creator's tuple again from the
/// tuple it joined from, and gets no answer (the core moves nothing). The creator's datagrams keep
/// reaching it plain, before, during and after.
#[test]
fn an_eden_guests_hiccup_on_the_same_port_keeps_its_plain_path() {
    let mut room = direct_room(3);
    let peer = room.seats[0].1;
    let mut now = room.now(100);
    room.reaches_plain(0, now);
    // Three seconds of silence, then the proof of the creator's tuple from the same port.
    now = room.now(3_000);
    assert_eq!(room.eden_proof(0, peer, now), Some(Vec::new()));
    for _ in 0..30 {
        now = room.now(50);
        room.reaches_plain(0, now);
    }
    assert_eq!(room.carried.counts().map(|counts| counts.unsealed), Some(0));
}

/// A hiccup on a NEW port, two direct seats (an Eden guest each): seat 0 proves the creator's
/// tuple from its new port, the core answers it (cookie, challenge) and the echo moves its path.
/// From then on ENet's datagrams to seat 0 go sealed to the new tuple, never plain to the old
/// address, and its sealed datagrams reach ENet at the address ENet knows. Seat 1, whose path
/// never moved, is reached plain throughout. At 2bea4c4 the creator kept sending seat 0 plain to
/// its old address (the core's move gave the pass nothing).
#[test]
fn an_eden_guest_on_a_new_port_is_moved_by_the_core_and_stays_sealed() {
    let mut room = direct_room(2);
    let peer = room.seats[0].1;
    let moved = SocketAddrV4::new(*peer.ip(), peer.port() + 100);
    let mut now = room.now(100);
    room.reaches_plain(0, now);
    room.reaches_plain(1, now);
    now = room.now(3_000);
    room.eden_moves(0, moved, now);
    let creator = room.creator;
    let mut plain = [0u8; 2_048];
    for step in 0..20 {
        now = room.now(50);
        let writes = room.enet_send(peer, ENET, now);
        assert_eq!(writes.iter().map(|(to, _)| *to).collect::<Vec<_>>(), [moved], "sealed to the proven tuple, never the old address");
        let session = room.sessions[0].as_mut().unwrap();
        let read = session.open_from(creator, now, &writes[0].1, &mut plain);
        if step == 0 { assert_eq!(read, SeatInbound::Moved(ENET.len()), "the guest's end moves on it"); } else { assert_eq!(read, SeatInbound::Data(ENET.len())); }
        assert_eq!(&plain[..ENET.len()], ENET);
        // The guest's sealed ENet datagram from its new tuple reaches ENet at the seat's address.
        let n = session.seal(now, b"guest enet", &mut plain).unwrap();
        assert_eq!(room.gate(moved, &plain[..n], now), Vec::new());
        let mut enet = [0; 1_400];
        assert_eq!(room.carried.take_for_enet(&mut enet), Some((peer, 10)));
        // The seat that never moved: plain, as before.
        room.reaches_plain(1, now);
    }
    let counts = room.carried.counts().unwrap();
    assert_eq!((counts.unsealed, counts.unsent), (0, 0));
}

/// The same new-port hiccup with SSC's own guest (`GuestTunnel` on its plain path with its seat
/// session): its stall proves the creator's tuple, the core answers the new tuple, the echo moves
/// the creator's end, and the creator's next datagram moves the guest's. ENet's datagrams then go
/// sealed both ways, the same seat.
#[test]
fn an_ssc_guest_on_a_new_port_moves_and_rides_its_path_sealed() {
    let mut room = direct_room(1);
    let (seat, peer) = room.seats[0];
    let moved = SocketAddrV4::new(*peer.ip(), peer.port() + 100);
    let creator = room.creator;
    let session = room.sessions[0].take();
    let mut route = GuestTunnel::plain(creator).with_session(session);
    let context: Option<SeatContext> = {
        let grant = room.room.members[0].pairs.control.grant();
        let roster = room.room.secure.as_deref().unwrap().worker.roster_generation().unwrap();
        Some((grant.room, grant.coordinator_generation, roster, ResumeLanes::default()))
    };
    let mut now = room.now(100);
    room.reaches_plain(0, now);
    now = room.now(3_000);
    assert!(route.detect(Some(now - 1_000), now));
    let mut asked = Vec::new();
    route.resume_pass(now, (&[], context), &mut |bytes| { bytes.fill(0x77); true }, &mut |to, wire| { asked.push((to, wire.to_vec())); true });
    assert_eq!(asked.iter().map(|(to, _)| *to).collect::<Vec<_>>(), [creator], "the creator's tuple first");
    let mut enet = [0; 1_400];
    for step in 0..3 {
        let (_, wire) = asked.pop().expect("a proof step for the creator");
        assert_eq!(room.gate(moved, &wire, now), Vec::new(), "the core answers a new tuple itself");
        if step == 2 { break; }
        let answer = room.core_answer(moved);
        assert_eq!(route.receive(now, creator, &answer, &mut enet, &mut |to, wire| { asked.push((to, wire.to_vec())); true }), TunnelRead::Skip);
    }
    // The creator's ENet datagram goes sealed to the new tuple and moves the guest's end.
    now = room.now(10);
    let writes = room.enet_send(peer, ENET, now);
    assert_eq!(writes.iter().map(|(to, _)| *to).collect::<Vec<_>>(), [moved]);
    assert_eq!(route.receive(now, creator, &writes[0].1, &mut enet, &mut |_, _| panic!("no answer to room traffic")), TunnelRead::Deliver(ENET.len()));
    assert_eq!((route.carries(), route.direct(), route.take_switched()), (true, Some(creator), true));
    // Both ways sealed from now on, the same seat.
    for _ in 0..10 {
        now = room.now(50);
        let mut up = Vec::new();
        assert_eq!(route.send(now, b"guest enet", &mut |to, wire| { up.push((to, wire.to_vec())); true }), 10);
        assert_eq!(up.iter().map(|(to, _)| *to).collect::<Vec<_>>(), [creator]);
        assert_eq!(room.gate(moved, &up[0].1, now), Vec::new());
        assert_eq!(room.carried.take_for_enet(&mut enet), Some((peer, 10)));
        let writes = room.enet_send(peer, ENET, now);
        assert_eq!(writes.iter().map(|(to, _)| *to).collect::<Vec<_>>(), [moved], "never plain to the old address");
        assert_eq!(route.receive(now, creator, &writes[0].1, &mut enet, &mut |_, _| panic!("no answer")), TunnelRead::Deliver(ENET.len()));
    }
    assert_eq!(room.carried.seat_of(peer), None, "a direct seat has no local address");
    let _ = seat;
}
