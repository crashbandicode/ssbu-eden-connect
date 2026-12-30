//! The vendored rusty_enet's `Peer::resend_now` (FFI-CHANGES-paths row 8): after a silence,
//! reliable data waiting for its acknowledgement goes out at the next service instead of at
//! its doubled retransmission timeout, and the resend counts no loss.
use rusty_enet::{Event, Host, HostSettings, Packet, PacketReceived, Socket, MTU_MAX};
use std::{
    cell::{Cell, RefCell},
    collections::VecDeque,
    io,
    net::SocketAddr,
    rc::Rc,
    time::Duration,
};

type Queue = Rc<RefCell<VecDeque<Vec<u8>>>>;

struct Link {
    from: SocketAddr,
    input: Queue,
    output: Queue,
    /// While set, what this end sends is lost.
    cut: Rc<Cell<bool>>,
}

impl Socket for Link {
    type Address = SocketAddr;
    type Error = io::Error;
    fn send(&mut self, _: SocketAddr, data: &[u8]) -> io::Result<usize> {
        if !self.cut.get() { self.output.borrow_mut().push_back(data.to_vec()); }
        Ok(data.len())
    }
    fn receive(&mut self, data: &mut [u8; MTU_MAX]) -> io::Result<Option<(SocketAddr, PacketReceived)>> {
        Ok(self.input.borrow_mut().pop_front().map(|bytes| {
            data[..bytes.len()].copy_from_slice(&bytes);
            (self.from, PacketReceived::Complete(bytes.len()))
        }))
    }
}

struct Pair {
    a: Host<Link>,
    b: Host<Link>,
    clock: Rc<Cell<u64>>,
    cut: Rc<Cell<bool>>,
    to_b: SocketAddr,
}

fn settings(clock: &Rc<Cell<u64>>) -> HostSettings {
    let clock = clock.clone();
    HostSettings { peer_limit: 1, channel_limit: 1, time: Box::new(move || Duration::from_millis(clock.get())), seed: Some(7), ..Default::default() }
}

fn connected() -> Pair {
    let (a_at, b_at) = (SocketAddr::from(([127, 0, 0, 1], 1)), SocketAddr::from(([127, 0, 0, 1], 2)));
    let (to_a, to_b) = (Queue::default(), Queue::default());
    let clock = Rc::new(Cell::new(1_000));
    let cut = Rc::new(Cell::new(false));
    let a = Host::new(Link { from: b_at, input: to_a.clone(), output: to_b.clone(), cut: cut.clone() }, settings(&clock)).unwrap();
    let b = Host::new(Link { from: a_at, input: to_b, output: to_a, cut: Rc::new(Cell::new(false)) }, settings(&clock)).unwrap();
    let mut pair = Pair { a, b, clock, cut, to_b: b_at };
    pair.a.connect(pair.to_b, 1, 0).unwrap();
    let mut up = false;
    for _ in 0..50 {
        pair.step(10);
        while let Some(event) = pair.a.service().unwrap() { up |= matches!(event, Event::Connect { .. }); }
        if up { break; }
    }
    assert!(up, "the two hosts connect");
    pair
}

impl Pair {
    /// Time passes; B serves what reached it. Whether B received a packet.
    fn step(&mut self, ms: u64) -> bool {
        self.clock.set(self.clock.get() + ms);
        let mut received = false;
        while let Some(event) = self.b.service().unwrap() { received |= matches!(event, Event::Receive { .. }); }
        received
    }

    /// A sends one reliable packet into a cut that lasts `silence_ms`; A keeps serving.
    fn silence(&mut self, silence_ms: u64) {
        self.cut.set(true);
        let peer = self.a.peers_mut().next().unwrap();
        peer.send(0, &Packet::reliable(&b"after the silence"[..])).unwrap();
        for _ in 0..silence_ms / 10 {
            self.step(10);
            while self.a.service().unwrap().is_some() {}
        }
        self.cut.set(false);
    }

    /// After the path is back: A serves once (resending first if asked); whether B has the packet.
    fn first_service_delivers(&mut self, resend: bool) -> bool {
        if resend { self.a.peers_mut().next().unwrap().resend_now(); }
        self.clock.set(self.clock.get() + 1);
        while self.a.service().unwrap().is_some() {}
        self.step(0)
    }

    fn lost(&mut self) -> u32 { self.a.peers_mut().next().unwrap().packets_lost() }
}

#[test]
fn without_a_resend_the_first_copy_waits_for_its_doubled_timeout() {
    let mut pair = connected();
    pair.silence(2_500);
    assert!(!pair.first_service_delivers(false), "no copy is due right after the silence");
}

#[test]
fn a_resend_after_a_silence_delivers_at_the_next_service_and_counts_no_loss() {
    let mut pair = connected();
    pair.silence(2_500);
    let lost = pair.lost();
    assert!(lost > 0, "the silence cost retransmissions");
    assert!(pair.first_service_delivers(true));
    assert_eq!(pair.lost(), lost, "the resend is not counted as a loss");
    // Acknowledged: nothing is left to resend, and the peer stays connected.
    for _ in 0..20 { pair.step(10); while pair.a.service().unwrap().is_some() {} }
    pair.a.peers_mut().next().unwrap().resend_now();
    pair.clock.set(pair.clock.get() + 1);
    while pair.a.service().unwrap().is_some() {}
    assert!(!pair.step(0), "an acknowledged packet is not sent again");
    assert!(pair.a.peers_mut().next().unwrap().connected());
}

#[test]
fn a_resend_with_nothing_in_flight_changes_nothing() {
    let mut pair = connected();
    pair.a.peers_mut().next().unwrap().resend_now();
    assert!(!pair.first_service_delivers(false));
    assert!(pair.a.peers_mut().next().unwrap().connected());
}

/// The seat hold (model::SEAT_HOLD_MS, operator: 10-30 s), as both ends of a room by code set
/// it: the creator keeps a guest that went silent for 8 s (same connection, so the same seat
/// once it is heard again on any path), and frees it after a silence past the hold.
fn silence_drops(hold: Option<(u32, u32)>, silent_ms: u64) -> bool {
    let mut pair = connected();
    if let Some((min, max)) = hold {
        for peer in pair.a.peers_mut() { peer.set_timeout(0, min, max); }
        for peer in pair.b.peers_mut() { peer.set_timeout(0, min, max); }
    }
    // The guest (A) goes silent: nothing it sends arrives, so the creator's (B's) pings stay
    // unacknowledged.
    pair.cut.set(true);
    let mut dropped = false;
    for _ in 0..silent_ms / 50 {
        pair.clock.set(pair.clock.get() + 50);
        while let Some(event) = pair.b.service().unwrap() { dropped |= matches!(event, Event::Disconnect { .. }); }
        while pair.a.service().unwrap().is_some() {}
    }
    pair.cut.set(false);
    for _ in 0..20 {
        pair.clock.set(pair.clock.get() + 50);
        while let Some(event) = pair.b.service().unwrap() { dropped |= matches!(event, Event::Disconnect { .. }); }
        while pair.a.service().unwrap().is_some() {}
    }
    dropped || !pair.b.peers_mut().next().is_some_and(|peer| peer.connected())
}

#[test]
fn the_seat_hold_keeps_a_guest_silent_for_8_s_and_frees_one_silent_past_the_hold() {
    let hold = Some(crate::model::SEAT_HOLD_MS);
    assert!(!silence_drops(hold, 8_000), "8 s of silence: the seat is kept");
    assert!(silence_drops(hold, 31_000), "past the hold: the place is free");
}
/// Security read of the path rows: a volunteer lane switches the seat when its proof goes OUT, with
/// no word from the creator, and every switch resends (`resend_now`). The resend restarted the
/// transport's timeout clock, so a guest whose creator is gone, with one volunteer still answering
/// its cookie, switched every second or two and never timed out. A resend makes the copies go out
/// at once; it is no evidence that the peer lives, so the peer still ends at its hold.
#[test]
fn a_resend_every_two_seconds_never_keeps_a_dead_peer_alive() {
    let mut pair = connected();
    let (min, max) = crate::model::SEAT_HOLD_MS;
    for peer in pair.a.peers_mut() { peer.set_timeout(0, min, max); }
    // Nothing A sends arrives any more (its creator is gone); A has reliable data out.
    pair.cut.set(true);
    pair.a.peers_mut().next().unwrap().send(0, &Packet::reliable(&b"into the void"[..])).unwrap();
    let mut dropped = false;
    for tick in 0..(u64::from(max) + 10_000) / 50 {
        pair.clock.set(pair.clock.get() + 50);
        while let Some(event) = pair.a.service().unwrap() { dropped |= matches!(event, Event::Disconnect { .. }); }
        // A switch onto a lane that never answers, every 2 s.
        if tick % 40 == 39 && !dropped {
            if let Some(peer) = pair.a.peers_mut().next() { peer.resend_now(); }
        }
    }
    assert!(dropped || !pair.a.peers_mut().next().is_some_and(|peer| peer.connected()), "a dead peer ends at its hold, however often the seat resends");
}