//! Our NAT class from what DHT nodes saw (BEP 42 `ip`; Eden PROTOCOL.md section 5). A sample is
//! a reply matched to our own query: the DHT layer does that matching.
use std::net::{Ipv4Addr, SocketAddrV4};

pub(crate) const UNKNOWN: u8 = 0;
pub(crate) const INDEPENDENT: u8 = 1;
/// Symmetric: each destination sees another mapping.
pub(crate) const DEPENDENT: u8 = 2;
pub(crate) const INCONSISTENT: u8 = 3;
const MAX_SAMPLES: usize = 64;

#[derive(Default)]
pub(crate) struct Samples(Vec<(SocketAddrV4, SocketAddrV4)>);

impl Samples {
    /// Only the first sample of a node endpoint counts, and at most 64 are kept.
    pub(crate) fn add(&mut self, node: SocketAddrV4, observed: SocketAddrV4) {
        if self.0.len() < MAX_SAMPLES && self.0.iter().all(|(known, _)| *known != node) {
            self.0.push((node, observed));
        }
    }

    pub(crate) fn count(&self) -> usize { self.0.len() }

    /// Any address a node has seen us at.
    pub(crate) fn seen_at(&self, ip: Ipv4Addr) -> bool { self.0.iter().any(|(_, observed)| *observed.ip() == ip) }

    /// At least three samples, and two thirds must agree: on the whole endpoint, or on the address.
    pub(crate) fn class(&self) -> u8 {
        let total = self.0.len();
        if total < 3 { return UNKNOWN; }
        let most = |same: &dyn Fn(&SocketAddrV4, &SocketAddrV4) -> bool| {
            self.0.iter().map(|(_, one)| self.0.iter().filter(|(_, other)| same(one, other)).count()).max().unwrap_or(0)
        };
        if most(&|a, b| a == b) * 3 >= total * 2 { INDEPENDENT }
        else if most(&|a, b| a.ip() == b.ip()) * 3 >= total * 2 { DEPENDENT }
        else { INCONSISTENT }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node(n: u8) -> SocketAddrV4 { SocketAddrV4::new(Ipv4Addr::new(198, 18, 0, n), 6881) }
    fn seen(last: u8, port: u16) -> SocketAddrV4 { SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, last), port) }
    fn class(observed: &[SocketAddrV4]) -> u8 {
        let mut samples = Samples::default();
        for (n, one) in observed.iter().enumerate() { samples.add(node(n as u8), *one); }
        samples.class()
    }

    #[test]
    fn the_nat_class_needs_three_samples_and_two_thirds_agreeing() {
        let (a, b, c) = (seen(1, 4000), seen(1, 4001), seen(1, 4002));
        assert_eq!(class(&[]), UNKNOWN);
        assert_eq!(class(&[a, a]), UNKNOWN);
        assert_eq!(class(&[a, a, a]), INDEPENDENT);
        assert_eq!(class(&[a, a, b]), INDEPENDENT, "two of three is two thirds");
        assert_eq!(class(&[a, b, c]), DEPENDENT, "same address, a port per destination");
        assert_eq!(class(&[a, a, b, c]), DEPENDENT, "two of four is not two thirds");
        assert_eq!(class(&[a, seen(2, 4000), seen(3, 4000)]), INCONSISTENT);
        assert_eq!(class(&[a, a, a, seen(2, 1), seen(3, 1)]), INCONSISTENT, "three of five on one address is not two thirds");
        assert_eq!(class(&[a, a, a, a, seen(2, 1), seen(3, 1)]), INDEPENDENT);
    }

    #[test]
    fn one_sample_per_node_and_at_most_sixty_four() {
        let mut samples = Samples::default();
        samples.add(node(1), seen(1, 1));
        samples.add(node(1), seen(9, 9));
        assert_eq!(samples.count(), 1);
        assert!(samples.seen_at(Ipv4Addr::new(192, 0, 2, 1)) && !samples.seen_at(Ipv4Addr::new(192, 0, 2, 9)));
        for n in 0..200u8 { samples.add(node(n), seen(1, 1)); }
        assert_eq!(samples.count(), 64);
    }
}