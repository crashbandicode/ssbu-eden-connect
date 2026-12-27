use std::net::{Ipv4Addr, SocketAddrV4};

pub use super::member_control::LOCAL_ENDPOINT_REPORT_BYTES;

/// A local candidate is disclosed only to the other member of a pair
/// whose two observed endpoints share one public IPv4 address.
pub fn candidate(
    own_observed: SocketAddrV4,
    other_observed: SocketAddrV4,
    own_local: SocketAddrV4,
    other_local: SocketAddrV4,
) -> Option<SocketAddrV4> {
    (own_observed.ip() == other_observed.ip()
        && crate::room::public(own_observed)
        && crate::room::public(other_observed)
        && valid_endpoint(own_local)
        && valid_endpoint(other_local))
        .then_some(other_local)
}

pub(super) fn valid_endpoint(endpoint: SocketAddrV4) -> bool {
    endpoint.ip().is_private() && endpoint.port() >= 1024
}

/// Checks a candidate against the caller's current physical interface.
/// The caller also excludes its other local addresses and sends from the
/// same room socket. An eligible candidate still needs an authenticated
/// pair proof.
pub fn allows(
    own: Ipv4Addr,
    mask: Ipv4Addr,
    gateway: Ipv4Addr,
    endpoint: SocketAddrV4,
) -> bool {
    super::LanConfig::new(own, mask).is_some_and(|lan| {
        valid_endpoint(endpoint) && lan.permits(gateway) && lan.permits(*endpoint.ip())
            && *endpoint.ip() != gateway
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sh1_excludes_ineligible_local_destinations() {
        let own = Ipv4Addr::new(192, 168, 50, 2);
        let mask = Ipv4Addr::new(255, 255, 255, 0);
        let gateway = Ipv4Addr::new(192, 168, 50, 1);
        let peer = Ipv4Addr::new(192, 168, 50, 3);
        assert!(allows(own, mask, gateway, SocketAddrV4::new(peer, 1024)));
        assert!(!allows(own, mask, Ipv4Addr::UNSPECIFIED, SocketAddrV4::new(peer, 1024)));
        assert!(!allows(own, mask, gateway, SocketAddrV4::new(peer, 1023)));
        for ip in [
            own,
            gateway,
            Ipv4Addr::new(192, 168, 50, 0),
            Ipv4Addr::new(192, 168, 50, 255),
            Ipv4Addr::new(192, 168, 51, 3),
        ] {
            assert!(!allows(own, mask, gateway, SocketAddrV4::new(ip, 1024)));
        }
    }
}