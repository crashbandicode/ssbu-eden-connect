//! The room socket's port, who speaks first, and a guest's second try on a new port.
//!
//! Until 0.3.4 a host took UDP port 52362 and a guest 52363, so that a broadcast on the home
//! network found them. Now the system picks a new port for every room, on the one socket that
//! discovery, the handshake and the room share. Two players at home find each other by the
//! address and port each puts into the room's DHT records, masked with the code's keys.

/// The old search on the home network: the fixed ports and the broadcasts to them.
pub const LAN_SEARCH: bool = false;

/// A guest that has the host's address and hears nothing from it for this long tries again on a
/// new socket. A join that works takes less (the ports rig's join times).
pub const RETRY_AFTER_MS: u64 = 6_000;
/// A guest first lets the host speak: for this long, or until the host is heard. A router without
/// a firewall of its own, or with an "exposed host", that is spoken to from outside first moves
/// the host's packets to another port, and the two never meet. Only with the short datagrams
/// below: without them a guest whose own router is of that kind would lose a join that works.
pub const HOST_FIRST_MS: u64 = 2_500;
/// Meanwhile the guest opens its own router with datagrams that live this many hops: past its own
/// router and a provider's, not as far as the host's.
pub const OPENING_HOPS: u32 = 4;
/// Sockets one join may use; 2 turns the second try on. Off: in the ports rig it joined nobody
/// whom the order above had not joined, and it puts off the search for a volunteer by 6 s. Each
/// writes one more record into the DHT.
pub const TRIES: u8 = 1;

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

/// Whether a guest's join starts over on a new port now, `tries` of `most` being used. `peer_seen`:
/// the room's record named the host. `heard`: the host answered on this socket. `since`: milliseconds on this socket.
pub fn retry_due(tries: u8, most: u8, peer_seen: bool, heard: bool, since: u64) -> bool {
    tries < most && peer_seen && !heard && since >= RETRY_AFTER_MS
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The next run on a console reads the answer from this line.
    #[test]
    fn the_log_says_whether_the_host_speaks_first_and_why_not() {
        assert_eq!(order_line(Ok(())), "p2p order host_first=1 hops=4");
        for (why, line) in [
            (Refused::Get(42), "at=get errno=42"), (Refused::Set(22), "at=set errno=22"), (Refused::Value(0), "at=value value=0"),
            (Refused::Ignored, "at=readback"), (Refused::Stuck, "hop_limit stuck"),
        ] {
            let text = order_line(Err(why));
            assert!(text.starts_with("p2p order host_first=0 ") && text.ends_with(line), "{text}");
        }
    }

    #[test]
    fn a_guest_tries_once_more_and_only_when_a_known_host_is_silent() {
        assert!(retry_due(1, 2, true, false, RETRY_AFTER_MS));
        assert!(!retry_due(1, 2, true, false, RETRY_AFTER_MS - 1));
        // Nobody to reach yet, or somebody who answers: a new port would lose the exchange.
        assert!(!retry_due(1, 2, false, false, RETRY_AFTER_MS) && !retry_due(1, 2, true, true, RETRY_AFTER_MS));
        assert!(!retry_due(2, 2, true, false, 60_000));
        // Switched off in the plugin.
        assert!(!retry_due(1, TRIES, true, false, 60_000));
    }
}
