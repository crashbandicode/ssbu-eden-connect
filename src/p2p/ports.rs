//! The room socket's port, and who speaks first.
//!
//! Until 0.3.4 a host took UDP port 52362 and a guest 52363, so that a broadcast on the home
//! network found them. Now the system picks a new port for every room, on the one socket that
//! discovery, the handshake and the room share. Two players at home find each other by the
//! address and port each puts into the room's DHT records, masked with the code's keys.
//!
//! The second try of a join is the adapter's: after the host's turn ordinary punching runs until
//! the join ends, on the same socket, with what is known and with new addresses first. A second
//! port joined nobody more in the ports rig and would cost another record and a new search.

/// The old search on the home network: the fixed ports and the broadcasts to them.
pub const LAN_SEARCH: bool = false;

/// A guest first lets the host speak: for this long from the moment it knows the host's address,
/// or until the host is heard. A router without a firewall of its own, or with an "exposed host",
/// that is spoken to from outside first moves the host's packets to another port, and the two
/// never meet. A host can need four seconds to find the guest. Only with the short datagrams
/// below: a socket that cannot send them speaks at once, as until 0.3.3.
pub const HOST_FIRST_MS: u64 = 6_000;
/// Meanwhile the guest opens its own router with datagrams that live this many hops, and two more
/// every 1.5 s: past its own router and a provider's, as late as possible as far as the host's.
pub const OPENING_HOPS: u32 = 4;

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
}
