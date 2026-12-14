use super::{NativeRelay, OnlineMode, GAME_SERVICE};
use crate::proxy::Route;
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
};

const ALTERNATE_NAT: Ipv4Addr = Ipv4Addr::new(10, 13, 255, 254);

fn native_service(address: SocketAddrV4) -> bool {
    match address.port() {
        10025 | 10125 => matches!(*address.ip(), GAME_SERVICE | ALTERNATE_NAT),
        33335 => *address.ip() == GAME_SERVICE,
        _ => false,
    }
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
        let relay = self.active(visit, now_ms)?;
        let own = relay
            .confirmed_address()
            .ok_or(io::ErrorKind::NotConnected)?;
        if *route.from.ip() != own
            || route.from.port() == 0
            || route.to.port() == 0
            || route.broadcast
            || !(native_service(route.to) || relay.has_peer(*route.to.ip()))
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let n = super::super::data(route, payload, scratch).ok_or(io::ErrorKind::InvalidInput)?;
        send(relay.endpoint(), &scratch[..n])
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
