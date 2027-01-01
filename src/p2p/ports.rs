//! The room socket's port, and who speaks first.
//!
//! Until 0.3.4 a host took UDP port 52362 and a guest 52363, so that a broadcast on the home
//! network found them. Now the system picks a new port for every room, on the one socket that
//! discovery, the handshake and the room share. Two players at home find each other by the
//! address and port each puts into the room's DHT records, masked with the code's keys.
//!
//! The second try of a join is the adapter's: after the host's turn ordinary punching runs until
//! the join ends, on the same socket, with what is known and with new addresses first. Only a
//! socket that takes no hop limit needs another port for it (`retry_due`).

use std::sync::atomic::{AtomicI32, AtomicU16, Ordering::Relaxed};

/// The old search on the home network: the fixed ports and the broadcasts to them.
pub const LAN_SEARCH: bool = false;

/// A guest first lets the host speak: for this long from the moment it knows the host's address,
/// or until the host is heard. A router without a firewall of its own, or with an "exposed host",
/// that is spoken to from outside first moves the host's packets to another port, and the two
/// never meet. A host can need four seconds to find the guest. Only with the short datagrams
/// below: a socket that cannot send them speaks at once, as until 0.3.3.
pub const HOST_FIRST_MS: u64 = 6_000;
/// Meanwhile the guest opens its own router with datagrams that live this many hops: just past it,
/// since one that reaches a host near by does the very harm. The adapter adds what a second
/// router at home and a provider's need.
pub const OPENING_HOPS: u32 = 2;

/// A guest whose socket takes no hop limit speaks at once. When the host, whose address it knows,
/// stays silent this long, it starts over once: on a new port, of which the host's router knows
/// nothing yet, and there the host speaks first. Not sooner: until 0.3.3 a join was over after
/// 12 s, and one that works late must not be cut off.
pub const RETRY_AFTER_MS: u64 = 12_500;
/// How long the host may speak first then. Its packet cannot get in yet; it opens the host's own
/// router, and the guest's first one is answered.
pub const SECOND_TURN_MS: u64 = 4_000;

/// The port of a join that found nobody, for the next join. The DHT keeps what the first one wrote for
/// half an hour or more. On another port the next join with the same code takes that for a host: it
/// knocks at itself, asks volunteers and ends after 45 s with the wrong reason. Once somebody was seen
/// the next join gets a new port, of which the host's router knows nothing.
pub struct Unused(AtomicU16);

impl Unused {
    pub const fn new() -> Self { Self(AtomicU16::new(0)) }
    /// A join ended. `seen`: some other player's record was there.
    pub fn ended(&self, port: u16, tries: u8, seen: bool) { self.0.store(if tries == 1 && !seen { port } else { 0 }, Relaxed); }
    /// For the next join, once; 0: none.
    pub fn take(&self) -> u16 { self.0.swap(0, Relaxed) }
}

/// The hop limit of one socket: the usual one while it could not be set back, else 0. Left at a few
/// hops, the socket would reach neither the DHT nor the other players.
#[derive(Default)]
pub struct HopLimit(AtomicI32);

impl HopLimit {
    /// Before an ordinary datagram. False: it would still die on the way.
    pub fn restore(&self, set: impl Fn(i32) -> Result<(), i32>) -> bool {
        let usual = self.0.load(Relaxed);
        if usual == 0 { return true; }
        let back = set(usual).is_ok();
        if back { self.0.store(0, Relaxed); }
        back
    }

    /// Runs `send` while the socket's datagrams die after `hops` routers, or says why it cannot and
    /// runs nothing. The value is read back first, for an emulator that only pretends to take it.
    pub fn short(&self, hops: i32, get: impl Fn() -> Result<i32, i32>, set: impl Fn(i32) -> Result<(), i32>, send: impl FnOnce()) -> Result<(), Refused> {
        if !self.restore(&set) { return Err(Refused::Stuck); }
        let usual = get().map_err(Refused::Get)?;
        // No number to go back to: leave the socket as it is.
        if usual <= hops { return Err(Refused::Value(usual)); }
        set(hops).map_err(Refused::Set)?;
        let taken = get() == Ok(hops);
        if taken { send(); }
        // Once more, then the next datagram does it.
        if set(usual).is_err() {
            self.0.store(usual, Relaxed);
            if !self.restore(&set) { return Err(Refused::Stuck); }
        }
        if taken { Ok(()) } else { Err(Refused::Ignored) }
    }
}

/// Whether a guest's join starts over on a new port now. `short`: the socket takes the hop limit.
/// `heard`: the host answered on this socket. `since`: milliseconds since the join began.
pub fn retry_due(short: bool, tries: u8, peer_seen: bool, heard: bool, since: u64) -> bool {
    !short && tries == 1 && peer_seen && !heard && since >= RETRY_AFTER_MS
}

/// Why this socket cannot send a datagram that dies on the way (the IP_TTL option), with the error number.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    /// The number could not be read, or not be set.
    Get(i32),
    Set(i32),
    /// It reads as this, which is no number to go back to.
    Value(i32),
    /// Set without an error and read back unchanged: an emulator that passes it on to nobody.
    Ignored,
    /// Set, and not set back yet.
    Stuck,
}

/// One line in `events.log` for every join as a guest: who speaks first, and if not the host, why.
pub fn order_line(short: Result<(), Refused>) -> String {
    match short {
        Ok(()) => format!("p2p order host_first=1 hops={OPENING_HOPS}"),
        Err(Refused::Get(code)) => format!("p2p order host_first=0 hop_limit refused at=get errno={code}"),
        Err(Refused::Set(code)) => format!("p2p order host_first=0 hop_limit refused at=set errno={code}"),
        Err(Refused::Value(value)) => format!("p2p order host_first=0 hop_limit refused at=value value={value}"),
        Err(Refused::Ignored) => "p2p order host_first=0 hop_limit refused at=readback".into(),
        Err(Refused::Stuck) => "p2p order host_first=0 hop_limit stuck".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_guest_starts_over_once_and_only_on_a_socket_without_a_hop_limit() {
        assert!(retry_due(false, 1, true, false, RETRY_AFTER_MS));
        assert!(!retry_due(false, 1, true, false, RETRY_AFTER_MS - 1) && !retry_due(false, 2, true, false, 60_000));
        // The host spoke first already.
        assert!(!retry_due(true, 1, true, false, 60_000));
        // Nobody to reach yet, or somebody who answers: a new port would lose the exchange.
        assert!(!retry_due(false, 1, false, false, 60_000) && !retry_due(false, 1, true, true, 60_000));
    }

    #[test]
    fn a_join_after_one_that_found_nobody_keeps_the_port_and_any_other_gets_a_new_one() {
        let port = Unused::new();
        assert_eq!(port.take(), 0);
        port.ended(50_001, 1, false);
        assert_eq!((port.take(), port.take()), (50_001, 0), "once");
        // A host was there: its router may know this port.
        for (tries, seen) in [(1, true), (2, false), (2, true)] {
            port.ended(50_001, 1, false);
            port.ended(50_002, tries, seen);
            assert_eq!(port.take(), 0, "{tries} {seen}");
        }
        let p2p = include_str!("../runtime/p2p.rs");
        let part = |from: &str, to: &str| { let at = p2p.find(from).expect(from); &p2p[at..at + p2p[at..].find(to).unwrap()] };
        assert!(part("impl Drop for Attempt {", "\n}\n").contains("UNUSED.ended("));
        assert!(part("fn room_socket(", "\n}\n").contains("UNUSED.take()"));
    }

    /// A socket whose limit reads `value`; `refuse` of its next changes fail after `after` more went through.
    struct Socket { value: std::cell::Cell<i32>, after: std::cell::Cell<usize>, refuse: std::cell::Cell<usize>, ignores: bool }
    impl Socket {
        fn new(after: usize, refuse: usize) -> Self { Self { value: 64.into(), after: after.into(), refuse: refuse.into(), ignores: false } }
        fn set(&self, value: i32) -> Result<(), i32> {
            if let Some(left) = self.after.get().checked_sub(1) { self.after.set(left); }
            else if let Some(left) = self.refuse.get().checked_sub(1) { self.refuse.set(left); return Err(55); }
            if !self.ignores { self.value.set(value); }
            Ok(())
        }
        fn short(&self, limit: &HopLimit) -> (Result<(), Refused>, Option<i32>) {
            let sent = std::cell::Cell::new(None);
            (limit.short(2, || Ok(self.value.get()), |value| self.set(value), || sent.set(Some(self.value.get()))), sent.get())
        }
    }

    /// The DHT, the room and the game use the same socket: no way out of `short` leaves it at a few hops.
    #[test]
    fn the_usual_hop_limit_is_back_before_the_next_ordinary_datagram() {
        let limit = HopLimit::default();
        let socket = Socket::new(0, 0);
        assert_eq!((socket.short(&limit), socket.value.get()), ((Ok(()), Some(2)), 64));
        // Refused, or accepted and ignored: nothing short is sent and nothing changed.
        let socket = Socket::new(0, 1);
        assert_eq!((socket.short(&limit), socket.value.get()), ((Err(Refused::Set(55)), None), 64));
        let socket = Socket { ignores: true, ..Socket::new(0, 0) };
        assert_eq!((socket.short(&limit), socket.value.get()), ((Err(Refused::Ignored), None), 64));
        // One refusal on the way back is made good at once.
        let socket = Socket::new(1, 1);
        assert_eq!((socket.short(&limit).0, socket.value.get()), (Ok(()), 64));
        // More of them: the next datagram sets it back first, and no short one goes before that.
        let socket = Socket::new(1, 4);
        assert_eq!((socket.short(&limit).0, socket.value.get()), (Err(Refused::Stuck), 2));
        assert_eq!((socket.short(&limit), socket.value.get()), ((Err(Refused::Stuck), None), 2));
        assert!(!limit.restore(|value| socket.set(value)) && socket.value.get() == 2);
        assert!(limit.restore(|value| socket.set(value)));
        assert_eq!(socket.value.get(), 64);
        assert_eq!(socket.short(&limit), (Ok(()), Some(2)));
        assert!(limit.restore(|_| panic!("nothing is owed")));
    }

    /// Every ordinary datagram of the socket, whoever writes it, goes through that.
    #[test]
    fn every_ordinary_datagram_sets_an_owed_hop_limit_back_first() {
        let runtime = include_str!("../runtime.rs");
        let write = &runtime[runtime.find("fn write_if<").unwrap()..];
        let write = &write[..write.find("\n    }\n").unwrap()];
        assert!(write.find("self.restore_hops()").expect("before the datagram") < write.find("libc::sendto(").unwrap());
    }

    /// The next run on a console reads the answer from this line.
    #[test]
    fn the_log_says_whether_the_host_speaks_first_and_why_not() {
        assert_eq!(order_line(Ok(())), "p2p order host_first=1 hops=2");
        for (why, line) in [
            (Refused::Get(42), "at=get errno=42"), (Refused::Set(22), "at=set errno=22"), (Refused::Value(0), "at=value value=0"),
            (Refused::Ignored, "at=readback"), (Refused::Stuck, "hop_limit stuck"),
        ] {
            let text = order_line(Err(why));
            assert!(text.starts_with("p2p order host_first=0 ") && text.ends_with(line), "{text}");
        }
    }
}
