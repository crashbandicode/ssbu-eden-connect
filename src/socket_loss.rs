//! What an error of the room socket means. UDP promises nothing: a datagram that was refused,
//! a route that is gone or a network that is down costs that datagram, and the room goes on.
//! Only a descriptor that is no socket any more is replaced, by its owner (`runtime::BoundUdp`).
use std::io;
use std::sync::atomic::{AtomicI32, AtomicU64, Ordering::Relaxed};

/// How many errors in a row one read passes over. Winsock queues one per refused datagram.
pub const RIDDEN: usize = 8;

/// Whether the descriptor itself is gone: EBADF, or ENOTSOCK in the SDK's or a BSD's numbers.
pub fn dead(error: &io::Error) -> bool { matches!(error.raw_os_error(), Some(9 | 38 | 88)) }

/// Only the room worker replaces a socket. A dead number is no longer ours, even if the
/// last replacement was too recent to try another bind.
pub fn begin_replacement(fd: &AtomicI32, last: &AtomicU64, now: u64, unwatch: impl FnOnce(i32)) -> bool {
    let old = fd.swap(-1, Relaxed);
    if old >= 0 { unwatch(old); }
    if now.saturating_sub(last.load(Relaxed)) < 1_000 { return false; }
    last.store(now, Relaxed);
    true
}

/// One read of the room socket. Errors without a number are the caller's own (the visit is
/// over) and stay errors. `replace` gives a dead socket a new descriptor.
pub fn read<T>(mut read: impl FnMut() -> io::Result<Option<T>>, replace: impl FnOnce()) -> io::Result<Option<T>> {
    for _ in 0..RIDDEN {
        match read() {
            Err(error) if dead(&error) => { replace(); break; }
            Err(error) if error.raw_os_error().is_some() => (),
            done => return done,
        }
    }
    Ok(None)
}

/// One datagram of `len` bytes to the room socket. What the network did not take is lost, as
/// any datagram may be; the sender's own repeats deal with it.
pub fn sent(result: io::Result<usize>, len: usize) -> io::Result<usize> {
    match result {
        Err(error) if error.raw_os_error().is_some() => Ok(len),
        done => done,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::Cell;

    fn error(code: i32) -> io::Error { io::Error::from_raw_os_error(code) }

    /// Eden on Windows answers the read after a refused datagram with 104 (0.2.0, 2026-12-31).
    #[test]
    fn a_network_error_never_ends_a_read_and_what_is_queued_behind_it_arrives() {
        for code in [100, 101, 104, 111, 113, 107, 13, 5, 110] {
            let mut queue = vec![Err(error(code)), Ok(Some(7)), Ok(None)].into_iter();
            assert_eq!(read(|| queue.next().unwrap(), || panic!("replaced for {code}")).unwrap(), Some(7), "errno {code}");
            let calls = Cell::new(0);
            let lasting = read::<u8>(|| { calls.set(calls.get() + 1); Err(error(code)) }, || panic!("replaced for {code}"));
            assert_eq!((lasting.unwrap(), calls.get()), (None, RIDDEN), "an error that stays costs one bounded turn");
        }
    }

    #[test]
    fn only_a_descriptor_that_is_no_socket_any_more_is_replaced() {
        for code in [9, 88, 38] {
            let replaced = Cell::new(0);
            assert_eq!(read::<u8>(|| Err(error(code)), || replaced.set(replaced.get() + 1)).unwrap(), None);
            assert_eq!(replaced.get(), 1, "errno {code}");
        }
    }

    #[test]
    fn a_dead_room_socket_is_withdrawn_even_during_backoff() {
        let runtime = include_str!("runtime.rs");
        let replace = runtime.split_once("fn replace(&self)").unwrap().1.split_once("\n    }").unwrap().0;
        let unwatch = replace.find("crate::wake::horizon::before_close").unwrap();
        let bind = replace.find("Self::bind_socket(port)").unwrap();
        assert!(unwatch < bind && !replace[..unwatch].contains("LAST.load"),
            "a second EBADF inside the first second must not leave the old number available for sending, polling or closing");
        let ride = runtime.split_once("fn ride(").unwrap().1.split_once("\n    }").unwrap().0;
        assert!(ride.find("self.replace()").unwrap() < ride.find("self.read_unlogged").unwrap(),
            "retry a failed bind without ever calling recvfrom on the sentinel");
    }

    #[test]
    fn replacement_waits_but_surrender_does_not() {
        let fd = AtomicI32::new(27);
        let last = AtomicU64::new(0);
        let lost = |now, expected, may_bind| {
            let mut taken = None;
            let ready = begin_replacement(&fd, &last, now, |old| {
                assert_eq!(fd.load(Relaxed), -1);
                taken = Some(old);
            });
            assert_eq!((taken, ready, fd.load(Relaxed)), (expected, may_bind, -1));
        };
        lost(5_000, Some(27), true);
        fd.store(28, Relaxed);
        lost(5_001, Some(28), false);
        lost(5_999, None, false);
        lost(6_000, None, true);
        // The bind failed; no poll, close or read of 28 and no hot retries.
        lost(6_001, None, false);
        lost(7_000, None, true);
    }

    #[test]
    fn a_send_the_network_refused_is_a_lost_datagram() {
        for code in [100, 101, 104, 111, 113, 9, 90] { assert_eq!(sent(Err(error(code)), 40).unwrap(), 40); }
        assert_eq!(sent(Ok(0), 40).unwrap(), 0, "a full socket keeps its own answer");
        assert_eq!(sent(Ok(40), 40).unwrap(), 40);
    }

    /// The visit's end reaches the worker as an error without a number and still ends the room.
    #[test]
    fn the_end_of_the_visit_stays_an_error() {
        let over = || io::Error::from(io::ErrorKind::NotConnected);
        assert!(read::<u8>(|| Err(over()), || ()).is_err());
        assert!(sent(Err(over()), 40).is_err());
    }

    /// A room with a member, on a socket whose reads and sends fail in turn.
    #[test]
    fn a_room_goes_on_over_a_socket_that_reports_errors() {
        use rusty_enet::{Event, Host, HostSettings, MTU_MAX, PacketReceived, Socket};
        use std::{cell::RefCell, collections::VecDeque, net::SocketAddr, rc::Rc};
        type Queue = Rc<RefCell<VecDeque<Vec<u8>>>>;
        struct Link { from: SocketAddr, input: Queue, output: Queue, fails: Rc<Cell<bool>> }
        impl Socket for Link {
            type Address = SocketAddr;
            type Error = io::Error;
            fn send(&mut self, _: SocketAddr, data: &[u8]) -> io::Result<usize> {
                let result = if self.fails.get() { Err(error(101)) } else { self.output.borrow_mut().push_back(data.to_vec()); Ok(data.len()) };
                sent(result, data.len())
            }
            fn receive(&mut self, data: &mut [u8; MTU_MAX]) -> io::Result<Option<(SocketAddr, PacketReceived)>> {
                let (input, from, fails) = (self.input.clone(), self.from, self.fails.clone());
                read(|| if fails.get() { Err(error(104)) } else { Ok(input.borrow_mut().pop_front()) }, || ())
                    .map(|got| got.map(|bytes| { data[..bytes.len()].copy_from_slice(&bytes); (from, PacketReceived::Complete(bytes.len())) }))
            }
        }
        let (a, b) = (SocketAddr::from(([127, 0, 0, 1], 1)), SocketAddr::from(([127, 0, 0, 1], 2)));
        let (up, down, fails) = (Queue::default(), Queue::default(), Rc::new(Cell::new(false)));
        let settings = || HostSettings { peer_limit: 2, channel_limit: 1, ..Default::default() };
        let mut room = Host::new(Link { from: b, input: up.clone(), output: down.clone(), fails: fails.clone() }, settings()).unwrap();
        let mut guest = Host::new(Link { from: a, input: down, output: up, fails: Rc::new(Cell::new(false)) }, settings()).unwrap();
        guest.connect(a, 1, 0).unwrap();
        let (mut inside, mut left) = (false, false);
        for turn in 0..40 {
            fails.set((12..24).contains(&turn));
            while let Some(event) = room.service().expect("an error of the network ended the room") {
                inside |= matches!(event, Event::Connect { .. });
                left |= matches!(event, Event::Disconnect { .. });
            }
            while guest.service().unwrap().is_some() {}
            assert!(inside || turn < 12, "the member is in before the errors begin");
        }
        assert!(inside && !left);
    }

    /// The runtime reads and writes a room's socket only through these rules, the room by code's
    /// discovery included.
    #[test]
    fn the_room_socket_is_used_by_these_rules() {
        let runtime = include_str!("runtime.rs");
        let part = |from: &str| { let at = runtime.find(from).expect(from); &runtime[at..at + runtime[at..].find("\n    }").unwrap()] };
        assert!(part("fn ride(").contains("socket_loss::read(") && part("fn ride(").contains("self.replace("));
        let udp = &runtime[runtime.find("impl Udp {").unwrap()..];
        assert!(udp.contains("self.0.ride(wire)") && udp.contains("socket_loss::sent(self.0.write(to, bytes), bytes.len())"));
        let p2p = include_str!("runtime/p2p.rs");
        let shim = &p2p[p2p.find("impl DatagramSocket for Shim").unwrap()..];
        assert!(shim[..shim.find("\n}\n").unwrap()].contains("self.0.ride(bytes)"));
        // The core's questions from other ports (a host whose router opens late) need all three.
        for call in ["fn send_aside(", "fn recv_aside(", "fn close_aside("] { assert!(shim[..shim.find("\n}\n").unwrap()].contains(call), "{call}"); }
    }
}