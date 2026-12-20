use super::{NativeRelay, OnlineMode};
use crate::proxy::Route;
use std::{io, net::SocketAddrV4};
#[cfg(any(test, target_os = "switch"))]
use {super::GAME_SERVICE, std::net::Ipv4Addr};

#[cfg(any(test, target_os = "switch"))]
const ALTERNATE_NAT: Ipv4Addr = Ipv4Addr::new(10, 13, 255, 254);

// The service's two virtual addresses and the other unicast seats of the relay's net: what
// Rulings 176 and 275 admitted. Since the operator order of 2026-12-20 (coordinator Ruling 502)
// any other inner peer the relay hands over is admitted as well and only counted. The fence
// toward Nintendo is the outer endpoint: every DATA frame goes to the relay that admitted
// this visit, whatever inner address it carries.
#[cfg(any(test, target_os = "switch"))]
fn in_net(ip: Ipv4Addr) -> bool {
    matches!(ip, GAME_SERVICE | ALTERNATE_NAT) || crate::relay::relay_address(ip)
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
            || *route.to.ip() == own
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let n = super::super::data(route, payload, scratch).ok_or(io::ErrorKind::InvalidInput)?;
        // DATA carries the inner destination as four plain bytes, so a broadcast is carried
        // like any other address and the relay fans it out.
        #[cfg(any(test, target_os = "switch"))]
        if route.broadcast || !in_net(*route.to.ip()) {
            crate::net_state::widened(crate::net_state::Wide::Send);
        }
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
            || *route.from.ip() == own
        {
            return None;
        }
        #[cfg(any(test, target_os = "switch"))]
        if !in_net(*route.from.ip()) {
            crate::net_state::widened(crate::net_state::Wide::Receive);
        }
        Some((route, bytes))
    }
}
