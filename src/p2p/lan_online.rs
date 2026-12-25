//! The LAN Online notice is for a failed guest search (R761/R772). The host OS can
//! return network-unreachable for a directed broadcast too. Match Eden's automatic
//! NIFM profile before observing that error on this attempt's own room socket.
//! Nothing here changes the LAN supplied to the adapter or what the worker sends.
use crate::p2p::state::End;
use std::net::Ipv4Addr;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// The error Eden's LAN Online backend gives a destination it does not route.
pub(crate) const UNREACHABLE: i32 = 101;

/// Eden 72a001bb: NIFM GetCurrentIpConfigInfo returns the automatic transport's
/// two service resolvers only on that backend. Its guest range has no gateway.
/// An ordinary interface can have the same mask, even the same network number.
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) fn watched([own, mask, gateway, first, second]: [Ipv4Addr; 5]) -> Option<Ipv4Addr> {
    let [10, 253, a, b] = own.octets() else { return None };
    if matches!([a, b], [0, 0] | [255, 255])
        || mask != Ipv4Addr::new(255, 255, 0, 0) || !gateway.is_unspecified()
        || first != Ipv4Addr::new(10, 254, 0, 1) || second != Ipv4Addr::new(10, 254, 0, 2)
    {
        return None;
    }
    Some(Ipv4Addr::new(10, 253, 255, 255))
}

/// Whether a failed send is the signature: to the watched broadcast, with that error.
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) fn signature(watched: Option<Ipv4Addr>, to: Ipv4Addr, error: Option<i32>) -> bool {
    watched == Some(to) && error == Some(UNREACHABLE)
}

/// The visit whose room socket showed the signature; 0 for none. Atomics only: the worker
/// writes it from its own send path and reads it when the room ends.
static SEEN: AtomicU64 = AtomicU64::new(0);

#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) fn seen(visit: NonZeroU64) { SEEN.store(visit.get(), Relaxed); }

/// The worker ends the preceding attempt before starting the next one. The
/// outer Local Wireless visit can stay the same across several Join attempts.
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) fn begin() { SEEN.store(0, Relaxed); }

/// How a room of `visit` ends: an unanswered DHT is LAN Online only when this visit saw
/// the signature.
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) fn ending(end: End, visit: NonZeroU64) -> End {
    if end == End::DhtUnreachable && SEEN.load(Relaxed) == visit.get() { End::LanOnline } else { end }
}

#[cfg(test)]
mod tests {
    use super::*;

    const AUTOMATIC: [Ipv4Addr; 5] = [
        Ipv4Addr::new(10, 253, 7, 9), Ipv4Addr::new(255, 255, 0, 0), Ipv4Addr::UNSPECIFIED,
        Ipv4Addr::new(10, 254, 0, 1), Ipv4Addr::new(10, 254, 0, 2),
    ];
    const BROADCAST: Ipv4Addr = Ipv4Addr::new(10, 253, 255, 255);

    #[test]
    fn ordinary_directed_broadcast_errors_do_not_name_lan_online() {
        let ordinary = [
            Ipv4Addr::new(10, 13, 7, 9), AUTOMATIC[1], Ipv4Addr::UNSPECIFIED,
            Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(8, 8, 8, 8),
        ];
        assert!(!signature(watched(ordinary), Ipv4Addr::new(10, 13, 255, 255), Some(101)));
        for (field, value) in [
            (0, ordinary[0]), (0, Ipv4Addr::new(10, 253, 0, 0)), (0, BROADCAST),
            (1, Ipv4Addr::new(255, 255, 255, 0)), (2, Ipv4Addr::new(10, 253, 0, 1)),
            (3, ordinary[3]), (4, ordinary[4]),
        ] {
            let mut other = AUTOMATIC;
            other[field] = value;
            assert_eq!(watched(other), None);
        }
    }

    #[test]
    fn only_the_automatic_broadcast_with_error_101_on_this_visit_names_lan_online() {
        let watch = watched(AUTOMATIC);
        assert_eq!(watch, Some(BROADCAST));
        assert!(signature(watch, BROADCAST, Some(101)));
        assert!(!signature(watch, BROADCAST, Some(111)));
        assert!(!signature(watch, AUTOMATIC[0], Some(101)));
        assert!(!signature(None, BROADCAST, Some(101)));
        let (this, other) = (NonZeroU64::new(7).unwrap(), NonZeroU64::new(8).unwrap());
        assert_eq!(ending(End::DhtUnreachable, this), End::DhtUnreachable);
        seen(this);
        assert_eq!(ending(End::DhtUnreachable, this), End::LanOnline);
        // A later visit, and any other ending, keep their own text.
        assert_eq!(ending(End::DhtUnreachable, other), End::DhtUnreachable);
        assert_eq!(ending(End::NoRoom, this), End::NoRoom);
        begin();
        assert_eq!(ending(End::DhtUnreachable, this), End::DhtUnreachable);
    }
}
