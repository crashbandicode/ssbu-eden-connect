//! How a room packet names its endpoints. The pair transport carries a guest's room packets
//! past the host and must know who a packet is from and for; the packet's layout is the
//! title's (its proxy dialect), not the room protocol's. Each title implements this in
//! `game_integration`, which also names the one the room worker uses
//! (`game_integration::RoomAddressing`). Static dispatch: no vtable, lock or allocation on
//! the packet path.
use crate::proxy::Route;

pub(crate) trait Addressing {
    /// The endpoints of a room packet: from, to and whether it is a broadcast. None for a
    /// datagram that is no room packet of this title's dialect.
    fn endpoints(wire: &[u8]) -> Option<Route>;
    /// Ruling 1002: the room packet `wire` with the destination address `to` and the
    /// broadcast flag `broadcast`, rewritten in place. False, and nothing changed, for a
    /// datagram that is no room packet of this title's dialect.
    fn readdress(wire: &mut [u8], to: std::net::Ipv4Addr, broadcast: bool) -> bool;
}
