use super::{NativeRelay, OnlineMode, GAME_SERVICE};
use crate::proxy::Route;
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
};

const ALTERNATE_NAT: Ipv4Addr = Ipv4Addr::new(10, 13, 255, 254);

// The service's own two virtual addresses, on any port (operator Ruling 176). The address is
// the fence: a port the title chooses toward its service is the service's to answer or drop.
fn native_service(address: SocketAddrV4) -> bool {
    matches!(*address.ip(), GAME_SERVICE | ALTERNATE_NAT)
}

// Another seat of the relay's virtual net (operator Ruling 275): any unicast address in it
// except the seat's own. The official relay publishes no roster, so a roster cannot be the
// test; the relay that admitted the visit delivers only inside the visit's own lobby.
fn net_peer(address: SocketAddrV4, own: Ipv4Addr) -> bool {
    crate::relay::relay_address(*address.ip()) && *address.ip() != own
}

impl<S> NativeRelay<S> {
    /// Keep the game’s source port and datagram boundary. The outer destination
    /// is always the listener that supplied this visit’s admission.
    pub fn send_datagram(
        &mut self,
        visit: OnlineMode,
        now_ms: u64,
        route: Route,
        payload: &[u8],
        scratch: &mut [u8],
        send: impl FnOnce(SocketAddrV4, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let (own, endpoint) = self.admission_route(visit, now_ms)?
            .ok_or(io::ErrorKind::NotConnected)?;
        if *route.from.ip() != own
            || route.from.port() == 0
            || route.to.port() == 0
            || route.broadcast
            || !(native_service(route.to) || net_peer(route.to, own))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let n = super::super::data(route, payload, scratch).ok_or(io::ErrorKind::InvalidInput)?;
        if self.admission.as_ref().is_some_and(|admission| {
            admission.through_ms.load(std::sync::atomic::Ordering::Acquire) == 0
        }) {
            self.retire();
            return Err(io::ErrorKind::NotConnected.into());
        }
        let result = send(endpoint, &scratch[..n]);
        if result.is_err() && self.admission.is_some() {
            self.retire();
        }
        result
    }

    /// The socket owner uses the original virtual destination port to deliver
    /// each payload to the native game socket that bound it.
    pub fn receive_datagram<'a>(
        &mut self,
        visit: OnlineMode,
        now_ms: u64,
        source: SocketAddrV4,
        packet: &'a [u8],
    ) -> Option<(Route, &'a [u8])> {
        let relay = self.active(visit, now_ms).ok()?;
        if source != relay.endpoint() {
            return None;
        }
        let (route, bytes) = super::super::read_data(packet)?;
        let own = relay.confirmed_address()?;
        if *route.to.ip() != own
            || route.to.port() == 0
            || route.from.port() == 0
            || !(native_service(route.from) || net_peer(route.from, own))
        {
            return None;
        }
        Some((route, bytes))
    }
}
