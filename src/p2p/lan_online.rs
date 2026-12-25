//! Eden's automatic LAN Online transport, told apart exactly (Rulings 761 and 772). With it
//! active, Eden's NIFM hands the console a virtual address with a /16 mask, and Eden's own
//! LAN Online backend turns away the room's directed broadcast in that /16 with its
//! network-unreachable error (101) before any host socket is used (R755-CAUSE). A room by
//! code then never finds anybody. Only that exact pair, on this visit's own room socket,
//! changes the room's ending; a DHT that does not answer for any other reason keeps its
//! usual text. Nothing here changes what is sent or when.
use crate::p2p::state::End;
use std::net::Ipv4Addr;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};

/// The error Eden's LAN Online backend gives a destination it does not route.
pub(crate) const UNREACHABLE: i32 = 101;

/// The directed broadcast to watch: only with the /16 mask Eden gives in that mode.
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) fn watched(own: Ipv4Addr, mask: Ipv4Addr) -> Option<Ipv4Addr> {
    (mask == Ipv4Addr::new(255, 255, 0, 0)).then(|| Ipv4Addr::from(u32::from(own) | 0xffff))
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

/// How a room of `visit` ends: an unanswered DHT is LAN Online only when this visit saw
/// the signature.
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) fn ending(end: End, visit: NonZeroU64) -> End {
    if end == End::DhtUnreachable && SEEN.load(Relaxed) == visit.get() { End::LanOnline } else { end }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_slash_16_broadcast_with_error_101_on_this_visit_names_lan_online() {
        let own = Ipv4Addr::new(10, 13, 7, 9);
        let watch = watched(own, Ipv4Addr::new(255, 255, 0, 0));
        assert_eq!(watch, Some(Ipv4Addr::new(10, 13, 255, 255)));
        // An ordinary /24 LAN is never watched.
        assert_eq!(watched(own, Ipv4Addr::new(255, 255, 255, 0)), None);
        assert!(signature(watch, Ipv4Addr::new(10, 13, 255, 255), Some(101)));
        // Another error, another destination, or no LAN: not the signature.
        assert!(!signature(watch, Ipv4Addr::new(10, 13, 255, 255), Some(111)));
        assert!(!signature(watch, Ipv4Addr::new(67, 215, 246, 10), Some(101)));
        assert!(!signature(None, Ipv4Addr::new(10, 13, 255, 255), Some(101)));
        let (this, other) = (NonZeroU64::new(7).unwrap(), NonZeroU64::new(8).unwrap());
        assert_eq!(ending(End::DhtUnreachable, this), End::DhtUnreachable);
        seen(this);
        assert_eq!(ending(End::DhtUnreachable, this), End::LanOnline);
        // A later visit, and any other ending, keep their own text.
        assert_eq!(ending(End::DhtUnreachable, other), End::DhtUnreachable);
        assert_eq!(ending(End::NoRoom, this), End::NoRoom);
    }
}
