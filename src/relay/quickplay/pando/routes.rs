//! The addresses of one Pando visit, read by game hooks without a lock.
//!
//! The editor thread publishes the auth and NAT addresses at visit entry and clears them at
//! withdraw. The `secure_station` hook records the Secure station the auth stream hands over.
//! Every reader checks the visit's owner key before and after it reads a field, so a reader
//! racing `clear` or a later visit gets nothing rather than a mix. No reader locks, waits or
//! allocates, so all of them are safe inside native callbacks.
//!
//! Nothing owns this table yet: until a visit publishes, the owner stays 0 and every reader
//! answers None.
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicU8, Ordering::{AcqRel, Acquire, Release}};

use super::StationClass;
use crate::relay::quickplay::eden_nso::Conversion;

/// The auth host's port; the table stores only its address.
pub const AUTH_PORT: u16 = 443;

/// Most peer literals one visit admits. A full table refuses; it never evicts.
pub const MAX_PEERS: usize = 16;

/// A peer slot: its address and the generation it was admitted in. 0 is a free slot.
const fn peer_word(ip: Ipv4Addr, generation: u16) -> u64 {
    ((ip.to_bits() as u64) << 32) | generation as u64
}

/// The Secure station the auth stream handed over, within one station generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Secure {
    pub ip: Ipv4Addr,
    pub port: u16,
    /// The low 16 bits of the station generation it was recorded in.
    pub generation: u16,
}

impl Secure {
    const fn word(self) -> u64 {
        ((self.ip.to_bits() as u64) << 32) | ((self.port as u64) << 16) | self.generation as u64
    }

    const fn from_word(word: u64) -> Option<Self> {
        if word == 0 { return None; }
        Some(Self { ip: Ipv4Addr::from_bits((word >> 32) as u32), port: (word >> 16) as u16, generation: word as u16 })
    }
}

const fn class_code(class: StationClass) -> u8 {
    match class { StationClass::Public => 1, StationClass::Private => 2, StationClass::Loopback => 3, StationClass::Unusable => 4 }
}

const fn class_of_code(code: u8) -> Option<StationClass> {
    match code {
        1 => Some(StationClass::Public),
        2 => Some(StationClass::Private),
        3 => Some(StationClass::Loopback),
        4 => Some(StationClass::Unusable),
        _ => None,
    }
}

/// One visit's routes. `owner` is the visit's `BoundService` key; 0 means no visit.
pub struct PandoRoutes {
    owner: AtomicU64,
    auth: AtomicU32,
    nat: [AtomicU32; 2],
    secure: AtomicU64,
    class: AtomicU8,
    peers: [AtomicU64; MAX_PEERS],
}

impl PandoRoutes {
    pub const fn new() -> Self {
        Self {
            owner: AtomicU64::new(0),
            auth: AtomicU32::new(0),
            nat: [AtomicU32::new(0), AtomicU32::new(0)],
            secure: AtomicU64::new(0),
            class: AtomicU8::new(0),
            peers: [const { AtomicU64::new(0) }; MAX_PEERS],
        }
    }

    /// The visit `owner` holds the table now.
    pub fn owner_is(&self, owner: u64) -> bool { owner != 0 && self.owner.load(Acquire) == owner }

    /// `read` runs between two loads of the owner; a change in between, or no owner, gives None.
    fn read<T>(&self, owner: u64, read: impl FnOnce() -> Option<T>) -> Option<T> {
        if !self.owner_is(owner) { return None; }
        let value = read();
        self.owner_is(owner).then_some(value).flatten()
    }

    /// Editor thread, at visit entry: the fields first, the owner last. False, and nothing
    /// changes, for owner 0, an unspecified auth address, or while another visit holds the table.
    /// A NAT address of 0 stays unknown, and readers refuse it.
    pub fn publish(&self, owner: u64, auth: Ipv4Addr, nat: [Ipv4Addr; 2]) -> bool {
        if owner == 0 || auth.is_unspecified() || self.owner.load(Acquire) != 0 { return false; }
        self.zero_fields();
        self.auth.store(auth.to_bits(), Release);
        for (slot, address) in self.nat.iter().zip(nat) { slot.store(address.to_bits(), Release); }
        self.owner.store(owner, Release);
        true
    }

    /// At withdraw: the owner goes to 0 first, so every reader refuses from then on; then the
    /// rest is zeroed. False, and nothing changes, unless `owner` holds the table.
    pub fn clear(&self, owner: u64) -> bool {
        if owner == 0 || self.owner.compare_exchange(owner, 0, AcqRel, Acquire).is_err() { return false; }
        self.zero_fields();
        true
    }

    fn zero_fields(&self) {
        self.auth.store(0, Release);
        for slot in &self.nat { slot.store(0, Release); }
        self.secure.store(0, Release);
        self.class.store(0, Release);
        for slot in &self.peers { slot.store(0, Release); }
    }

    /// The `station_ip` hook, after the handoff: admits a peer literal of the current
    /// generation into the first free slot. False when `owner` does not hold the table, before
    /// the Secure station is known, for another generation, a non-unicast address, or when the
    /// table is full.
    pub fn admit_peer(&self, owner: u64, ip: Ipv4Addr, generation: u32) -> bool {
        if StationClass::of(ip) == StationClass::Unusable { return false; }
        let Some(secure) = self.secure(owner) else { return false };
        if secure.generation != generation as u16 { return false; }
        let word = peer_word(ip, secure.generation);
        if self.peers.iter().any(|slot| slot.load(Acquire) == word) { return true; }
        let Some(slot) = self.peers.iter().find(|slot| slot.compare_exchange(0, word, AcqRel, Acquire).is_ok()) else {
            return false;
        };
        if self.secure(owner).is_none_or(|now| now.generation != secure.generation) {
            // Cleared, replaced or moved to a new generation meanwhile: take the slot back.
            let _ = slot.compare_exchange(word, 0, AcqRel, Acquire);
            return false;
        }
        true
    }

    /// A datagram to or from `ip:port` belongs to this visit: a NAT address on any non-zero
    /// port, or a peer admitted in the current generation.
    pub fn admits_datagram(&self, owner: u64, ip: Ipv4Addr, port: u16) -> bool {
        if port == 0 || ip.is_unspecified() { return false; }
        self.read(owner, || {
            let bits = ip.to_bits();
            if self.nat.iter().any(|slot| slot.load(Acquire) == bits) { return Some(()); }
            let secure = Secure::from_word(self.secure.load(Acquire))?;
            let word = peer_word(ip, secure.generation);
            self.peers.iter().any(|slot| slot.load(Acquire) == word).then_some(())
        }).is_some()
    }

    /// The station literal hook: the auth, NAT and Secure addresses route; after the handoff,
    /// any other unicast literal routes once admitted as a peer. Everything else is refused.
    pub fn convert(&self, owner: u64, literal: Ipv4Addr) -> Conversion {
        if literal.is_unspecified() { return Conversion::Refused; }
        let bits = literal.to_bits();
        let known = self.read(owner, || {
            let secure = Secure::from_word(self.secure.load(Acquire));
            let route = self.auth.load(Acquire) == bits
                || self.nat.iter().any(|slot| slot.load(Acquire) == bits)
                || secure.is_some_and(|s| s.ip == literal);
            Some((route, secure))
        });
        match known {
            Some((true, _)) => Conversion::Route(literal),
            Some((false, Some(secure))) if self.admit_peer(owner, literal, u32::from(secure.generation)) => {
                Conversion::Route(literal)
            }
            _ => Conversion::Refused,
        }
    }

    /// The `secure_station` hook: records the Secure station once per generation, with its
    /// class. False when `owner` does not hold the table, for a port of 0 or a non-unicast
    /// address, or when this generation already recorded one.
    pub fn record_secure(&self, owner: u64, ip: Ipv4Addr, port: u16, generation: u32) -> bool {
        let class = StationClass::of(ip);
        if port == 0 || class == StationClass::Unusable || !self.owner_is(owner) { return false; }
        let secure = Secure { ip, port, generation: generation as u16 };
        let word = secure.word();
        let current = self.secure.load(Acquire);
        if Secure::from_word(current).is_some_and(|old| old.generation == secure.generation) { return false; }
        if self.secure.compare_exchange(current, word, AcqRel, Acquire).is_err() { return false; }
        self.class.store(class_code(class), Release);
        if !self.owner_is(owner) {
            // Cleared or replaced meanwhile: take back what this call wrote.
            let _ = self.secure.compare_exchange(word, 0, AcqRel, Acquire);
            return false;
        }
        true
    }

    /// The auth host's address (port `AUTH_PORT`).
    pub fn auth(&self, owner: u64) -> Option<Ipv4Addr> {
        self.read(owner, || Self::address(&self.auth))
    }

    /// NAT address `index` (0 primary, 1 secondary); an unknown one is None.
    pub fn nat(&self, owner: u64, index: usize) -> Option<Ipv4Addr> {
        let slot = self.nat.get(index)?;
        self.read(owner, || Self::address(slot))
    }

    /// The Secure station of the current generation, once the auth stream handed it over.
    pub fn secure(&self, owner: u64) -> Option<Secure> {
        self.read(owner, || Secure::from_word(self.secure.load(Acquire)))
    }

    /// The class of the recorded Secure station, for the visit's one class log line.
    pub fn class(&self, owner: u64) -> Option<StationClass> {
        self.read(owner, || class_of_code(self.class.load(Acquire)))
    }

    fn address(slot: &AtomicU32) -> Option<Ipv4Addr> {
        let bits = slot.load(Acquire);
        (bits != 0).then(|| Ipv4Addr::from_bits(bits))
    }
}

impl Default for PandoRoutes {
    fn default() -> Self { Self::new() }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER: u64 = 0x5a5a_0001;
    const AUTH: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 10);
    const NAT1: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 11);
    const NAT2: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 12);
    const SECURE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 20);

    fn published() -> PandoRoutes {
        let routes = PandoRoutes::new();
        assert!(routes.publish(OWNER, AUTH, [NAT1, NAT2]));
        routes
    }

    fn all_refuse(routes: &PandoRoutes, owner: u64) {
        assert!(!routes.owner_is(owner));
        assert_eq!(routes.auth(owner), None);
        assert_eq!(routes.nat(owner, 0), None);
        assert_eq!(routes.nat(owner, 1), None);
        assert_eq!(routes.secure(owner), None);
        assert_eq!(routes.class(owner), None);
    }

    #[test]
    fn routes_empty_refuse_everything() {
        let routes = PandoRoutes::new();
        for owner in [0, OWNER] { all_refuse(&routes, owner); }
        assert!(!routes.record_secure(OWNER, SECURE, 4433, 1));
        assert!(!routes.clear(OWNER) && !routes.clear(0));
        assert!(!routes.publish(0, AUTH, [NAT1, NAT2]), "owner 0 is no visit");
        assert!(!routes.publish(OWNER, Ipv4Addr::UNSPECIFIED, [NAT1, NAT2]));
        all_refuse(&routes, OWNER);
    }

    #[test]
    fn publish_then_read_matches_owner_only() {
        let routes = published();
        assert!(routes.owner_is(OWNER));
        assert_eq!(routes.auth(OWNER), Some(AUTH));
        assert_eq!(routes.nat(OWNER, 0), Some(NAT1));
        assert_eq!(routes.nat(OWNER, 1), Some(NAT2));
        assert_eq!(routes.nat(OWNER, 2), None);
        all_refuse(&routes, OWNER + 1);
        all_refuse(&routes, 0);
        // A second visit cannot take a held table.
        assert!(!routes.publish(OWNER + 1, NAT1, [NAT1, NAT2]));
        assert_eq!(routes.auth(OWNER), Some(AUTH));
    }

    #[test]
    fn clear_zeroes_owner_first() {
        let routes = published();
        assert!(routes.record_secure(OWNER, SECURE, 4433, 7));
        assert!(!routes.clear(OWNER + 1), "only the owner clears");
        assert!(routes.clear(OWNER));
        all_refuse(&routes, OWNER);
        assert!(!routes.clear(OWNER));
        assert!(!routes.record_secure(OWNER, SECURE, 4433, 8), "a cleared visit records nothing");
        // The next visit starts empty: nothing of the last one shows through.
        assert!(routes.publish(OWNER + 1, AUTH, [NAT1, Ipv4Addr::UNSPECIFIED]));
        assert_eq!(routes.secure(OWNER + 1), None);
        assert_eq!(routes.class(OWNER + 1), None);
        all_refuse(&routes, OWNER);
    }

    #[test]
    fn secure_records_once_per_generation() {
        let routes = published();
        assert!(routes.record_secure(OWNER, SECURE, 4433, 0x1_0005));
        let first = Secure { ip: SECURE, port: 4433, generation: 5 };
        assert_eq!(routes.secure(OWNER), Some(first));
        assert_eq!(routes.class(OWNER), Some(StationClass::Public));
        // The same generation keeps its first answer.
        assert!(!routes.record_secure(OWNER, Ipv4Addr::new(192, 168, 0, 2), 9000, 5));
        assert_eq!(routes.secure(OWNER), Some(first));
        // A new generation replaces it, with its class.
        assert!(routes.record_secure(OWNER, Ipv4Addr::new(192, 168, 0, 2), 9000, 6));
        assert_eq!(routes.secure(OWNER), Some(Secure { ip: Ipv4Addr::new(192, 168, 0, 2), port: 9000, generation: 6 }));
        assert_eq!(routes.class(OWNER), Some(StationClass::Private));
        // Wrong owner, port 0 or a non-unicast address never records.
        assert!(!routes.record_secure(OWNER + 1, SECURE, 4433, 9));
        assert!(!routes.record_secure(OWNER, SECURE, 0, 9));
        for bad in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::BROADCAST, Ipv4Addr::new(224, 0, 0, 1)] {
            assert!(!routes.record_secure(OWNER, bad, 4433, 9), "{bad}");
        }
        assert_eq!(routes.secure(OWNER).map(|s| s.generation), Some(6));
    }

    #[test]
    fn nat_secondary_zero_is_unknown() {
        let routes = PandoRoutes::new();
        assert!(routes.publish(OWNER, AUTH, [NAT1, Ipv4Addr::UNSPECIFIED]));
        assert_eq!(routes.nat(OWNER, 0), Some(NAT1));
        assert_eq!(routes.nat(OWNER, 1), None);
    }

    fn peer(i: u8) -> Ipv4Addr { Ipv4Addr::new(198, 51, 100, i) }

    #[test]
    fn peer_refused_before_secure() {
        let routes = published();
        assert!(!routes.admit_peer(OWNER, peer(1), 3));
        assert!(!routes.admits_datagram(OWNER, peer(1), 7000));
        assert!(routes.record_secure(OWNER, SECURE, 4433, 3));
        assert!(!routes.admit_peer(OWNER, peer(1), 4), "another generation");
        assert!(!routes.admit_peer(OWNER + 1, peer(1), 3), "another owner");
        assert!(!routes.admit_peer(OWNER, Ipv4Addr::BROADCAST, 3));
        assert!(routes.admit_peer(OWNER, peer(1), 3));
        assert!(routes.admit_peer(OWNER, peer(1), 3), "a repeat is the same slot");
    }

    #[test]
    fn peer_table_full_refuses_17th() {
        let routes = published();
        assert!(routes.record_secure(OWNER, SECURE, 4433, 1));
        for i in 1..=MAX_PEERS as u8 { assert!(routes.admit_peer(OWNER, peer(i), 1), "{i}"); }
        assert!(!routes.admit_peer(OWNER, peer(17), 1));
        assert_eq!(routes.convert(OWNER, peer(17)), Conversion::Refused);
        // Nobody was evicted; an admitted peer still matches.
        for i in 1..=MAX_PEERS as u8 { assert!(routes.admits_datagram(OWNER, peer(i), 7000), "{i}"); }
        assert_eq!(routes.convert(OWNER, peer(1)), Conversion::Route(peer(1)));
    }

    #[test]
    fn datagram_nat_any_port_peer_only_current_generation() {
        let routes = published();
        for port in [1, 10025, 10125, u16::MAX] {
            assert!(routes.admits_datagram(OWNER, NAT1, port) && routes.admits_datagram(OWNER, NAT2, port));
        }
        assert!(!routes.admits_datagram(OWNER, NAT1, 0));
        assert!(!routes.admits_datagram(OWNER + 1, NAT1, 10025));
        assert!(routes.record_secure(OWNER, SECURE, 4433, 5));
        assert!(routes.admit_peer(OWNER, peer(1), 5));
        assert!(routes.admits_datagram(OWNER, peer(1), 7000));
        assert!(!routes.admits_datagram(OWNER, peer(2), 7000), "never admitted");
        assert!(!routes.admits_datagram(OWNER, AUTH, 7000) && !routes.admits_datagram(OWNER, SECURE, 4433));
        // A new generation: the old peer no longer matches until admitted again.
        assert!(routes.record_secure(OWNER, SECURE, 4433, 6));
        assert!(!routes.admits_datagram(OWNER, peer(1), 7000));
        assert!(routes.admit_peer(OWNER, peer(1), 6));
        assert!(routes.admits_datagram(OWNER, peer(1), 7000));
    }

    #[test]
    fn convert_refuses_unknown_before_handoff() {
        let routes = PandoRoutes::new();
        assert_eq!(routes.convert(OWNER, AUTH), Conversion::Refused, "no visit");
        assert!(routes.publish(OWNER, AUTH, [NAT1, Ipv4Addr::UNSPECIFIED]));
        assert_eq!(routes.convert(OWNER, AUTH), Conversion::Route(AUTH));
        assert_eq!(routes.convert(OWNER, NAT1), Conversion::Route(NAT1));
        assert_eq!(routes.convert(OWNER + 1, AUTH), Conversion::Refused);
        for literal in [peer(1), SECURE, Ipv4Addr::UNSPECIFIED] {
            assert_eq!(routes.convert(OWNER, literal), Conversion::Refused, "{literal}");
        }
        assert!(!routes.admits_datagram(OWNER, peer(1), 7000), "convert admitted nothing");
        assert!(routes.record_secure(OWNER, SECURE, 4433, 2));
        assert_eq!(routes.convert(OWNER, SECURE), Conversion::Route(SECURE));
        assert_eq!(routes.convert(OWNER, peer(1)), Conversion::Route(peer(1)));
        assert!(routes.admits_datagram(OWNER, peer(1), 7000));
        assert_eq!(routes.convert(OWNER, Ipv4Addr::BROADCAST), Conversion::Refused);
        assert_eq!(routes.convert(OWNER, Ipv4Addr::UNSPECIFIED), Conversion::Refused);
    }

    #[test]
    fn clear_drops_peers() {
        let routes = published();
        assert!(routes.record_secure(OWNER, SECURE, 4433, 1));
        assert!(routes.admit_peer(OWNER, peer(1), 1));
        assert!(routes.clear(OWNER));
        assert!(!routes.admits_datagram(OWNER, peer(1), 7000));
        assert_eq!(routes.convert(OWNER, peer(1)), Conversion::Refused);
        // The same generation in the next visit does not inherit the peer.
        assert!(routes.publish(OWNER + 1, AUTH, [NAT1, NAT2]));
        assert!(routes.record_secure(OWNER + 1, SECURE, 4433, 1));
        assert!(!routes.admits_datagram(OWNER + 1, peer(1), 7000));
        for i in 1..=MAX_PEERS as u8 { assert!(routes.admit_peer(OWNER + 1, peer(i), 1), "{i}: a free slot"); }
    }
}
