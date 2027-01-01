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

/// Whether a guest's join starts over on a new port now, `tries` of `most` being used. `peer_seen`:
/// the room's record named the host. `heard`: the host answered on this socket. `since`: milliseconds on this socket.
pub fn retry_due(tries: u8, most: u8, peer_seen: bool, heard: bool, since: u64) -> bool {
    tries < most && peer_seen && !heard && since >= RETRY_AFTER_MS
}

/// An error a UDP socket gives for an earlier datagram that nobody took: the socket is fine and
/// what is queued behind it still counts. Windows reports each such refusal on the next read
/// (WSAECONNRESET), and Eden passes it on as errno 104; 111 is the same word from Linux.
pub fn refused_elsewhere(code: Option<i32>) -> bool { matches!(code, Some(104 | 111)) }

#[cfg(test)]
mod tests {
    use super::*;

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

    #[test]
    fn only_a_refused_earlier_datagram_is_passed_over() {
        assert!(refused_elsewhere(Some(104)) && refused_elsewhere(Some(111)));
        for code in [None, Some(9), Some(11), Some(32), Some(101), Some(107)] { assert!(!refused_elsewhere(code)); }
    }
}
