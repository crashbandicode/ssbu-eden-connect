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
        let peer = *route.to.ip();
        let known_peer = || {
            if let Some(relay) = &self.connection {
                relay.has_peer(peer)
            } else {
                self.admission.as_ref().is_some_and(|admission| admission.has_peer(peer))
            }
        };
        if *route.from.ip() != own
            || route.from.port() == 0
            || route.to.port() == 0
            || route.broadcast
            || !(native_service(route.to) || known_peer())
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
        if *route.to.ip() != relay.confirmed_address()?
            || route.to.port() == 0
            || route.from.port() == 0
            || !(native_service(route.from) || relay.has_peer(*route.from.ip()))
        {
            return None;
        }
        Some((route, bytes))
    }
}
