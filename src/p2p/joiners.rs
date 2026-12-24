//! Two players that join one room from one address: two consoles behind one router, or two
//! emulators on one computer. The room's first player tells them apart by the port each
//! joined from and by the join identity each drew, never by the address alone.
//!
//! The adapter's handshake end to end, without sockets. Host tests only.
use eden_mainline_adapter::secure::{Guest, Host, RoomCode, SeatId, Workspace};
use std::{io, net::{Ipv4Addr, SocketAddrV4}};

const HOST: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 52_362);
/// The address both players join from.
const SHARED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 7);

/// What a generator seeded with `seed` gives, draw after draw.
fn fill(seed: &mut u32, bytes: &mut [u8]) {
    *seed += 1;
    let mut state = *seed ^ 0x9e37_79b9;
    for byte in bytes {
        state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        *byte = (state >> 24) as u8 | 1;
    }
}

struct Room {
    host: Host,
    seed: u32,
}

impl Room {
    fn open() -> Self {
        let mut seed = 0;
        let host = Host::with_capacity(0, &mut |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) }, 4).unwrap();
        Self { host, seed }
    }

    /// A player whose random bytes come from a generator seeded with `draws` joins from
    /// `port` of the shared address at `now`. How many of its three messages the host
    /// answered, and the seat it was given. A seated player joins the room's transport
    /// at once and keeps its seat.
    fn join(&mut self, port: u16, draws: u32, now: u64) -> (u8, Option<SeatId>) {
        let (mut own, mut seed) = (draws, self.seed);
        let mut guest_bytes = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut own, bytes); Ok(()) };
        let mut host_bytes = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) };
        let invite = Workspace::allocate().unwrap().derive(&RoomCode::parse([b'2'; 8]).unwrap(), 24).unwrap();
        let peer = SocketAddrV4::new(SHARED, port);
        let mut guest = Guest::new(HOST, &invite, now, &mut guest_bytes).unwrap();
        let (mut answered, mut seat) = (0, None);
        for _ in 0..3 {
            let message = *guest.outbound(now).unwrap();
            guest.note_sent();
            let Some(reply) = self.host.receive(peer, &message, &invite, now, &mut host_bytes).unwrap() else { break };
            answered += 1;
            guest.receive(HOST, &reply, &invite, now, &mut guest_bytes).unwrap();
            let Some((taken, _)) = self.host.take_confirmed_seat(peer, &reply) else { continue };
            let grant = *self.host.control_reply(peer, &reply).unwrap();
            guest.receive(HOST, &grant, &invite, now, &mut guest_bytes).unwrap();
            let proof = guest.take_admitted().unwrap().attach_proof(&[3; 16], b"join").unwrap();
            assert!(self.host.verify_attach(taken, peer, now, &[3; 16], b"join", &proof));
            assert!(self.host.commit_seat(taken, now));
            seat = Some(taken);
        }
        self.seed = seed;
        (answered, seat)
    }
}

#[test]
fn two_players_from_one_address_are_both_seated_whatever_the_time_between_them() {
    for gap in [0, 150, 8_400, 9_200, 25_000] {
        let mut room = Room::open();
        let (answered, first) = room.join(52_363, 1_000, 0);
        assert_eq!((answered, first.is_some()), (3, true));
        // The second could not have the first one's port.
        let (answered, second) = room.join(40_001, 2_000, gap);
        assert_eq!((answered, second.is_some()), (3, true), "{gap} ms after the first");
        assert_ne!(first, second);
    }
}

#[test]
fn a_player_that_draws_the_bytes_another_drew_is_taken_for_that_one_and_gets_no_seat() {
    // What two emulators that started in the same second did before their random bytes
    // were made their own: the second player's join identity is the first one's. The host
    // answers its first two messages and never its third, and says nothing.
    let mut room = Room::open();
    let (answered, first) = room.join(52_363, 1_000, 0);
    assert_eq!((answered, first.is_some()), (3, true));
    assert_eq!(room.join(40_001, 1_000, 9_200), (2, None));
    // With bytes of its own the same player is seated at once.
    let (answered, second) = room.join(40_001, 3_000, 9_400);
    assert_eq!((answered, second.is_some()), (3, true));
}