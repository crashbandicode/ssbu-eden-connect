//! A member's optional on-link pair candidate. The current interface must still
//! match the one whose tuple the member reported at admission.
use std::net::{Ipv4Addr, SocketAddrV4};
use eden_mainline_adapter::secure::{local_pair, LanConfig};

#[derive(Clone, Copy)]
pub(crate) struct Interface {
    scope: [Ipv4Addr; 3],
    current: fn() -> Option<[Ipv4Addr; 3]>,
}

impl Interface {
    pub(crate) fn new(current: fn() -> Option<[Ipv4Addr; 3]>) -> Option<Self> {
        let scope @ [own, mask, gateway] = current()?;
        LanConfig::new(own, mask)?;
        let mask = u32::from(mask);
        let gateway_host = u32::from(gateway) & !mask;
        (gateway.is_private() && own != gateway && u32::from(own) & mask == u32::from(gateway) & mask
            && gateway_host != 0 && gateway_host != !mask).then_some(Self { scope, current })
    }

    #[cfg(target_os = "switch")]
    pub(crate) fn endpoint(self, port: u16) -> Option<SocketAddrV4> {
        (port >= 1024 && (self.current)() == Some(self.scope)).then_some(SocketAddrV4::new(self.scope[0], port))
    }

    pub(crate) fn permits(self, candidate: SocketAddrV4) -> bool {
        let [own, mask, gateway] = self.scope;
        (self.current)() == Some(self.scope) && local_pair::allows(own, mask, gateway, candidate)
    }
}

pub(crate) struct Hint {
    pub(crate) endpoint: SocketAddrV4,
    pub(crate) proved: bool,
    interface: Interface,
}

impl Hint {
    pub(crate) fn new(interface: Interface, endpoint: SocketAddrV4) -> Self {
        Self { endpoint, proved: false, interface }
    }

    pub(crate) fn permits(&self, to: SocketAddrV4, recovering: bool) -> bool {
        to != self.endpoint || (!recovering || self.proved) && self.interface.permits(to)
    }
}
