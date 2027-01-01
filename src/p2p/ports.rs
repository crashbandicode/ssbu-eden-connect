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

/// The old search on the home network: the fixed ports and the broadcasts to them.
pub const LAN_SEARCH: bool = false;

/// A guest first lets the host speak: for this long from the moment it knows the host's address,
/// or until the host is heard. A router without a firewall of its own, or with an "exposed host",
/// that is spoken to from outside first moves the host's packets to another port, and the two
/// never meet. A host can need four seconds to find the guest. Only with the short datagrams
/// below: a socket that cannot send them speaks at once, as until 0.3.3.
pub const HOST_FIRST_MS: u64 = 6_000;
/// Meanwhile the guest opens its own router with datagrams that live this many hops: just past it,
/// since one that reaches a host near by does the very harm. The adapter adds some later, for a
/// second router at home and for a provider's.
pub const OPENING_HOPS: u32 = 2;

/// A guest whose socket takes no hop limit speaks at once. When the host, whose address it knows,
/// stays silent this long, it starts over once: on a new port, of which the host's router knows
/// nothing yet, and there the host speaks first. Not sooner: until 0.3.3 a join was over after
/// 12 s, and one that works late must not be cut off.
pub const RETRY_AFTER_MS: u64 = 12_500;
/// How long the host may speak first then. Its packet cannot get in yet; it opens the host's own
/// router, and the guest's first one is answered.
pub const SECOND_TURN_MS: u64 = 4_000;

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
    /// Set, and not set back.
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
