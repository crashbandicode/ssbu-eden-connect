//! Test seats only (Ruling 799; feature `test-block-direct`, off by default). One pair's direct
//! path is dropped inside the plugin so a relay row can run without any network change: the
//! seat's links never send or accept a route probe, a recovery probe or a direct pair
//! datagram for the named member. Relay envelopes, the hub path and the host's control channel
//! are untouched. A build with this feature is for Eden seats and never goes to a card; the
//! release gate proves the release NRO holds none of this code, its strings or the file name.
//!
//! The seat names the member by its room address (the address the room gives that member, the
//! one the game uses for it) in one line of a text file on the SD root, read when the seat's
//! links start, on the room worker.

use std::net::Ipv4Addr;

/// The seat's choice: one IPv4 room address, nothing else.
const FILE: &str = "sd:/ssc-test-block-direct.txt";

/// The member whose direct path this seat drops; None without the file or with a bad line.
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) fn peer() -> Option<Ipv4Addr> { parse(&std::fs::read_to_string(FILE).ok()?) }

/// One dotted IPv4 address, surrounding blanks allowed.
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) fn parse(text: &str) -> Option<Ipv4Addr> {
    text.trim().parse::<Ipv4Addr>().ok().filter(|ip| !ip.is_unspecified())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_file_names_one_room_address() {
        assert_eq!(parse("10.0.0.3\n"), Some(Ipv4Addr::new(10, 0, 0, 3)));
        assert_eq!(parse("  192.168.1.4  "), Some(Ipv4Addr::new(192, 168, 1, 4)));
        assert_eq!(parse("0.0.0.0"), None);
        assert_eq!(parse("10.0.0.3:4000"), None);
        assert_eq!(parse(""), None);
        // A host test has no SD card: no block.
        assert_eq!(peer(), None);
    }
}
