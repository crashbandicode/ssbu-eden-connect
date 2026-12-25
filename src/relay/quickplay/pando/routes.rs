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
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::{AcqRel, Acquire, Release}};

use super::StationClass;
use crate::relay::quickplay::eden_nso::Conversion;

/// The auth host's port; the table stores only its address.
pub const AUTH_PORT: u16 = 443;

/// Most peer literals one live station generation admits. A full table refuses; it never evicts.
pub const MAX_PEERS: usize = 16;

// No BoundService key has all bits set. Neither this marker nor zero is a live owner.
const EDITING: u64 = u64::MAX;

// The low half of the revision is unique across stations AND visits. Keep it even
// in empty generations so a delayed insert cannot match a later visit's first station.
const fn peer_word(ip: Ipv4Addr, revision: u64) -> u64 {
    ((ip.to_bits() as u64) << 32) | (revision as u32 as u64)
}

/// The Secure station the auth stream handed over, within one station generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Secure {
    pub ip: Ipv4Addr,
    pub port: u16,
    pub generation: u32,
}

/// The station of the auth route's stream; Secure generations start at 1.
pub const AUTH_STREAM: u32 = 0;

/// One endpoint a visit's WebSocket may reach, with the station it belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stream {
    pub address: SocketAddrV4,
    /// `AUTH_STREAM`, or the Secure station generation this endpoint was recorded in.
    pub station: u32,
}

impl Stream {
    /// The endpoint only while it is still the station the running WebSocket pinned when it
    /// started: a later, revoked or repeated handoff (even to the same tuple) gives None, as
    /// does a WebSocket that pinned nothing.
    pub fn pinned(self, pinned: Option<u32>) -> Option<SocketAddrV4> {
        (pinned == Some(self.station)).then_some(self.address)
    }
}

/// One visit's routes. `owner` is the visit's `BoundService` key; 0 means no visit.
pub struct PandoRoutes {
    owner: AtomicU64,
    auth: AtomicU32,
    nat: [AtomicU32; 2],
    secure: AtomicU64,
    // Full station generation above a non-repeating sequence. Odd during a write.
    revision: AtomicU64,
    peers: [AtomicU64; MAX_PEERS],
}

impl PandoRoutes {
    pub const fn new() -> Self {
        Self {
            owner: AtomicU64::new(0),
            auth: AtomicU32::new(0),
            nat: [AtomicU32::new(0), AtomicU32::new(0)],
            secure: AtomicU64::new(0),
            revision: AtomicU64::new(0),
            peers: [const { AtomicU64::new(0) }; MAX_PEERS],
        }
    }

    /// The visit `owner` holds the table now.
    pub fn owner_is(&self, owner: u64) -> bool { owner != 0 && owner != EDITING && self.owner.load(Acquire) == owner }

    /// `read` runs between two loads of the owner; a change in between, or no owner, gives None.
    fn read<T>(&self, owner: u64, read: impl FnOnce() -> Option<T>) -> Option<T> {
        if !self.owner_is(owner) { return None; }
        let value = read();
        self.owner_is(owner).then_some(value).flatten()
    }

    /// Only a vacant table can be published. Take a new revision even for an empty
    /// station. An earlier hook paused before its CAS can no longer win it. If it
    /// already won, fail closed until it finishes, without waiting on the game.
    pub fn publish(&self, owner: u64, auth: Ipv4Addr, nat: [Ipv4Addr; 2]) -> bool {
        if owner == 0 || owner == EDITING || auth.is_unspecified()
            || self.owner.compare_exchange(0, EDITING, AcqRel, Acquire).is_err() { return false; }
        let Some(next) = self.begin_station(self.revision.load(Acquire), 0) else {
            self.owner.store(0, Release);
            return false;
        };
        self.zero_fields();
        self.auth.store(auth.to_bits(), Release);
        for (slot, address) in self.nat.iter().zip(nat) { slot.store(address.to_bits(), Release); }
        self.revision.store(next, Release);
        self.owner.store(owner, Release);
        true
    }

    /// Withdraw the owner first. Keep publishers out until the last field is clear.
    pub fn clear(&self, owner: u64) -> bool {
        if owner == 0 || owner == EDITING || self.owner.compare_exchange(owner, EDITING, AcqRel, Acquire).is_err() { return false; }
        self.zero_fields();
        self.owner.store(0, Release);
        true
    }

    fn zero_fields(&self) {
        self.auth.store(0, Release);
        for slot in &self.nat { slot.store(0, Release); }
        self.secure.store(0, Release);
        for slot in &self.peers { slot.store(0, Release); }
    }

    /// Only a peer supplied by this visit's service may be admitted. The shared
    /// StationURL parser cannot establish that provenance. The first-menu build
    /// has no authenticated peer-list source and leaves these slots empty.
    /// Admit once into the first expired or unused slot. No current peer can be
    /// displaced. A simultaneous insert can win the slot. Never spin in the hook.
    pub fn admit_peer(&self, owner: u64, ip: Ipv4Addr, generation: u32) -> bool {
        if StationClass::of(ip) == StationClass::Unusable || generation == 0 { return false; }
        self.read(owner, || {
            let revision = self.revision.load(Acquire);
            if revision & 1 != 0 || (revision >> 32) as u32 != generation || self.secure.load(Acquire) == 0 { return None; }
            let word = peer_word(ip, revision);
            let (slot, seen) = self.peers.iter().find_map(|slot| {
                let seen = slot.load(Acquire);
                (seen == word || seen as u32 != revision as u32).then_some((slot, seen))
            })?;
            if seen != word {
                // Check after loading the slot. Even if we are suspended here,
                // a newer insert changes the expected word and cannot be erased.
                if self.revision.load(Acquire) != revision || !self.owner_is(owner) { return None; }
                if slot.compare_exchange(seen, word, AcqRel, Acquire).is_err_and(|other| other != word) { return None; }
            }
            (self.revision.load(Acquire) == revision).then_some(())
        }).is_some()
    }

    // Called inside an owner-checked read. A replacement or a failed Secure
    // handoff changes the revision, so both parsing and UDP lose old peers.
    fn current_peer(&self, ip: Ipv4Addr) -> bool {
        let revision = self.revision.load(Acquire);
        if revision & 1 != 0 || revision >> 32 == 0 || self.secure.load(Acquire) == 0 { return false; }
        let word = peer_word(ip, revision);
        self.peers.iter().any(|slot| slot.load(Acquire) == word)
            && self.revision.load(Acquire) == revision
    }

    /// A datagram belongs to a NAT address or a peer admitted in the current generation.
    pub fn admits_datagram(&self, owner: u64, ip: Ipv4Addr, port: u16) -> bool {
        if port == 0 || ip.is_unspecified() { return false; }
        self.read(owner, || {
            (self.nat.iter().any(|slot| slot.load(Acquire) == ip.to_bits())
                || self.current_peer(ip)).then_some(())
        }).is_some()
    }

    /// The fixed datagram path, both directions: the address itself while `admits_datagram`
    /// holds (no translation, no name), else None. Auth and Secure are stream-only.
    pub fn datagram(&self, owner: u64, address: SocketAddrV4) -> Option<SocketAddrV4> {
        self.admits_datagram(owner, *address.ip(), address.port()).then_some(address)
    }

    /// Parsing a literal can recognize a route, never grant one. In particular,
    /// parsing the same address again after Secure proves nothing about its origin.
    pub fn convert(&self, owner: u64, literal: Ipv4Addr) -> Conversion {
        if literal.is_unspecified() { return Conversion::Refused; }
        let bits = literal.to_bits();
        self.read(owner, || {
            (self.auth.load(Acquire) == bits
                || self.nat.iter().any(|slot| slot.load(Acquire) == bits)
                || self.station().is_some_and(|s| s.ip == literal)
                || self.current_peer(literal)).then_some(Conversion::Route(literal))
        }).unwrap_or(Conversion::Refused)
    }

    /// Sample the revision before the owner. A later publish changes both, even
    /// when the next owner uses exactly the same address and station generation.
    pub fn record_secure(&self, owner: u64, ip: Ipv4Addr, port: u16, generation: u32) -> bool {
        let old = self.revision.load(Acquire);
        if port == 0 || StationClass::of(ip) == StationClass::Unusable
            || generation <= (old >> 32) as u32 || !self.owner_is(owner) { return false; }
        let Some(next) = self.begin_station(old, generation) else { return false };
        self.finish_station(owner, next, ip, port)
    }

    /// The `secure_station` hook: each handoff of this visit is the next station generation
    /// (the first is 1). Gives the generation it recorded; None while another write is in
    /// flight, at the last generation, or for an unusable endpoint. Never waits.
    /// A bad replacement ends the previous station. Advance the peer revision
    /// and keep the generation high-water mark so late peer inserts stay stale.
    pub fn record_handoff(&self, owner: u64, ip: Ipv4Addr, port: u16) -> Option<u32> {
        let old = self.revision.load(Acquire);
        if !self.owner_is(owner) { return None; }
        let previous = (old >> 32) as u32;
        let generation = previous.checked_add(1)
            .filter(|_| port != 0 && StationClass::of(ip) != StationClass::Unusable);
        let next = self.begin_station(old, generation.unwrap_or(previous))?;
        let Some(generation) = generation else {
            self.finish_station(owner, next, Ipv4Addr::UNSPECIFIED, 0);
            return None;
        };
        self.finish_station(owner, next, ip, port).then_some(generation)
    }

    /// A WebSocket host and port of this visit: the exact auth name on `AUTH_PORT` is the
    /// auth route, and only the IPv4 literal of the recorded Secure station on its recorded
    /// port is that station, with its generation. No other name, literal or address set
    /// (NAT, peers, the auth address) stands in; anything else is None.
    pub fn stream(&self, owner: u64, host: &str, port: u16) -> Option<Stream> {
        if port == AUTH_PORT && host.as_bytes() == super::AUTH_NAME.to_bytes() {
            return self.auth(owner).map(|ip| Stream { address: SocketAddrV4::new(ip, port), station: AUTH_STREAM });
        }
        let literal = host.parse::<Ipv4Addr>().ok()?;
        self.secure(owner).filter(|station| station.ip == literal && station.port == port)
            .map(|station| Stream { address: SocketAddrV4::new(station.ip, port), station: station.generation })
    }

    /// The NEX DNS check's station parser (P2 C16): the exact auth name (no case folding, no
    /// root dot) is the auth route's address, as long as this visit owns the table. Any other
    /// name, or no auth route, is None, and the game keeps its declined conversion.
    pub fn station_name(&self, owner: u64, host: &[u8]) -> Option<Ipv4Addr> {
        if host != super::AUTH_NAME.to_bytes() { return None; }
        self.auth(owner)
    }

    /// The visit's WebSocket URL (`https://host[:port]/…`), as `stream`.
    pub fn stream_url(&self, owner: u64, url: &str) -> Option<Stream> {
        self.stream_check(owner, url).ok()
    }

    /// `stream_url` with the class of a miss, for the `pando stream` line: not an https URL
    /// (`Url`); a host that is neither the auth name on `AUTH_PORT` nor an IPv4 literal
    /// (`Name`); the auth name with no auth route (`Route`); a literal that is not the current
    /// Secure station on its port (`Station`).
    pub fn stream_check(&self, owner: u64, url: &str) -> Result<Stream, super::visit::StreamNote> {
        use super::visit::StreamNote;
        let (host, port) = crate::relay::quickplay::eden_nso::https_authority(url).ok_or(StreamNote::Url)?;
        if port == AUTH_PORT && host.as_bytes() == super::AUTH_NAME.to_bytes() {
            return self.stream(owner, host, port).ok_or(StreamNote::Route);
        }
        if host.parse::<Ipv4Addr>().is_err() { return Err(StreamNote::Name); }
        self.stream(owner, host, port).ok_or(StreamNote::Station)
    }

    /// Whether the game's TLS setup on this thread may clear certificate verification: only
    /// the running WebSocket (`worker`, its visit key) of the selected Pando visit
    /// (`selected`), which owns this table, while the station it pinned at start is still
    /// current (`AUTH_STREAM` with the auth route published, or the current Secure
    /// generation). No visit, another service, another owner, no or a stale pin: false.
    pub fn clears_verification(&self, selected: Option<u64>, worker: Option<u64>, pinned: Option<u32>) -> bool {
        let (Some(owner), Some(pinned)) = (selected, pinned) else { return false };
        if worker != Some(owner) || !self.owner_is(owner) { return false; }
        if pinned == AUTH_STREAM { return self.auth(owner).is_some(); }
        self.secure(owner).is_some_and(|station| station.generation == pinned)
    }

    // No retries and no wrap. Only a successful writer touches the endpoint.
    fn begin_station(&self, old: u64, generation: u32) -> Option<u64> {
        if old & 1 != 0 { return None; }
        let sequence = (old as u32).checked_add(2)?;
        let next = (u64::from(generation) << 32) | u64::from(sequence);
        self.revision.compare_exchange(old, next - 1, AcqRel, Acquire).ok().map(|_| next)
    }

    fn finish_station(&self, owner: u64, next: u64, ip: Ipv4Addr, port: u16) -> bool {
        let endpoint = (u64::from(ip.to_bits()) << 32) | u64::from(port);
        self.secure.store(endpoint, Release);
        self.revision.store(next, Release);
        self.owner_is(owner)
    }

    fn station(&self) -> Option<Secure> {
        let revision = self.revision.load(Acquire);
        let generation = (revision >> 32) as u32;
        if revision & 1 != 0 || generation == 0 { return None; }
        let word = self.secure.load(Acquire);
        if word == 0 || self.revision.load(Acquire) != revision { return None; }
        Some(Secure { ip: Ipv4Addr::from_bits((word >> 32) as u32), port: word as u16, generation })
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
        self.read(owner, || self.station())
    }

    /// The class of the recorded Secure station, for the visit's one class log line.
    pub fn class(&self, owner: u64) -> Option<StationClass> {
        self.secure(owner).map(|station| StationClass::of(station.ip))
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

    /// P2 C17: a Secure station taken from the StationURL text is the same station as one from
    /// the numeric cache: its literal routes, its WebSocket maps, and a failed later handoff
    /// revokes it. Only this visit's owner records it.
    #[test]
    fn a_secure_station_from_the_station_text_routes_like_one_from_the_cache() {
        use super::super::{secure_endpoint, visit::StreamNote};
        let station = Ipv4Addr::new(203, 0, 114, 20);
        let routes = PandoRoutes::new();
        assert!(routes.publish(OWNER, AUTH, [NAT1, Ipv4Addr::UNSPECIFIED]));
        let (address, form) = secure_endpoint(None, Some(b"prudps:/address=203.0.114.20;port=60001;sid=1")).unwrap();
        assert_eq!(form, StreamNote::SecureText);
        assert_eq!(routes.record_handoff(OWNER + 1, *address.ip(), address.port()), None, "another visit");
        assert_eq!(routes.record_handoff(OWNER, *address.ip(), address.port()), Some(1));
        assert_eq!(routes.convert(OWNER, station), Conversion::Route(station));
        assert_eq!(routes.stream(OWNER, "203.0.114.20", 60001), Some(Stream { address, station: 1 }));
        assert_eq!(routes.stream(OWNER, "203.0.114.20", 60002), None, "only its port");
        // A later handoff with no usable station records nothing and revokes this one.
        let missed = secure_endpoint(None, Some(b"prudps:/address=secure.example;port=60001")).unwrap_err();
        assert_eq!(missed, StreamNote::SecureName);
        assert_eq!(routes.record_handoff(OWNER, Ipv4Addr::UNSPECIFIED, 0), None);
        assert_eq!(routes.stream(OWNER, "203.0.114.20", 60001), None);
        assert_eq!(routes.convert(OWNER, Ipv4Addr::new(203, 0, 114, 21)), Conversion::Refused, "no station, no peers");
    }

    trait Endpoints {
        fn stream_ip(&self, owner: u64, host: &str, port: u16) -> Option<Ipv4Addr>;
        fn url_address(&self, owner: u64, url: &str) -> Option<SocketAddrV4>;
    }

    impl Endpoints for PandoRoutes {
        fn stream_ip(&self, owner: u64, host: &str, port: u16) -> Option<Ipv4Addr> {
            self.stream(owner, host, port).map(|s| *s.address.ip())
        }
        fn url_address(&self, owner: u64, url: &str) -> Option<SocketAddrV4> {
            self.stream_url(owner, url).map(|s| s.address)
        }
    }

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
        assert!(routes.record_secure(OWNER, SECURE, 4433, 5));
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
    fn a_datagram_reaches_only_this_visits_nat_or_current_peers_unchanged() {
        let at = |ip, port| SocketAddrV4::new(ip, port);
        let routes = PandoRoutes::new();
        assert_eq!(routes.datagram(OWNER, at(NAT1, 10025)), None, "no visit");
        assert!(routes.publish(OWNER, AUTH, [NAT1, Ipv4Addr::UNSPECIFIED]));
        assert_eq!(routes.datagram(OWNER, at(NAT1, 10025)), Some(at(NAT1, 10025)));
        for (ip, port) in [(NAT1, 0), (Ipv4Addr::UNSPECIFIED, 10025), (AUTH, 443), (peer(1), 7000)] {
            assert_eq!(routes.datagram(OWNER, at(ip, port)), None, "{ip}:{port}");
        }
        for owner in [0, EDITING, OWNER + 1] { assert_eq!(routes.datagram(owner, at(NAT1, 10025)), None); }
        assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), Some(1));
        assert_eq!(routes.datagram(OWNER, at(SECURE, 4433)), None, "Secure is stream-only");
        assert_eq!(routes.convert(OWNER, peer(1)), Conversion::Refused);
        assert!(routes.admit_peer(OWNER, peer(1), 1));
        assert_eq!(routes.convert(OWNER, peer(1)), Conversion::Route(peer(1)));
        assert_eq!(routes.datagram(OWNER, at(peer(1), 7000)), Some(at(peer(1), 7000)));
        // A repeated handoff ends the peer's station; a revoked one routes no peer at all.
        assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), Some(2));
        assert_eq!(routes.datagram(OWNER, at(peer(1), 7000)), None, "stale station");
        assert_eq!(routes.convert(OWNER, peer(1)), Conversion::Refused);
        assert!(routes.admit_peer(OWNER, peer(1), 2));
        assert_eq!(routes.convert(OWNER, peer(1)), Conversion::Route(peer(1)));
        assert_eq!(routes.record_handoff(OWNER, Ipv4Addr::BROADCAST, 4433), None);
        assert_eq!(routes.datagram(OWNER, at(peer(1), 7000)), None, "revoked station");
        assert_eq!(routes.convert(OWNER, peer(2)), Conversion::Refused);
        assert_eq!(routes.datagram(OWNER, at(NAT1, 10025)), Some(at(NAT1, 10025)), "NAT outlives a station");
        assert!(routes.clear(OWNER));
        assert_eq!(routes.datagram(OWNER, at(NAT1, 10025)), None, "withdrawn visit");
    }

    #[test]
    fn reparsing_a_kept_literal_never_makes_it_a_network_destination() {
        let routes = published();
        let literal = Ipv4Addr::new(203, 0, 114, 42);
        assert!(super::super::global_unicast(literal));
        let target = SocketAddrV4::new(literal, 7000);
        let check = |owner| {
            assert_eq!(routes.convert(owner, literal), Conversion::Refused);
            assert_eq!(routes.stream(owner, "203.0.114.42", 7000), None);
            assert_eq!(routes.datagram(owner, target), None);
        };
        check(OWNER);
        assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), Some(1));
        check(OWNER);
        check(OWNER);
        assert_eq!(routes.record_handoff(OWNER, literal, 4433), Some(2));
        assert_eq!(routes.convert(OWNER, literal), Conversion::Route(literal));
        assert!(routes.stream(OWNER, "203.0.114.42", 4433).is_some());
        assert_eq!(routes.stream(OWNER, "203.0.114.42", 7000), None);
        assert_eq!(routes.datagram(OWNER, target), None);
        assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), Some(3));
        check(OWNER);
        assert!(routes.clear(OWNER));
        assert!(routes.publish(OWNER + 1, AUTH, [NAT1, NAT2]));
        assert_eq!(routes.record_handoff(OWNER + 1, SECURE, 4433), Some(1));
        check(OWNER);
        check(OWNER + 1);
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
        assert_eq!(routes.convert(OWNER, peer(1)), Conversion::Refused);
        assert!(routes.admit_peer(OWNER, peer(1), 2));
        assert_eq!(routes.convert(OWNER, peer(1)), Conversion::Route(peer(1)));
        assert!(routes.admits_datagram(OWNER, peer(1), 7000));
        assert_eq!(routes.convert(OWNER, Ipv4Addr::BROADCAST), Conversion::Refused);
        assert_eq!(routes.convert(OWNER, Ipv4Addr::UNSPECIFIED), Conversion::Refused);
    }

    #[test]
    fn the_station_parser_maps_only_the_exact_auth_name_of_the_owning_visit() {
        let name = super::super::AUTH_NAME.to_bytes();
        let routes = PandoRoutes::new();
        assert_eq!(routes.station_name(OWNER, name), None, "no visit");
        assert!(routes.publish(OWNER, AUTH, [NAT1, NAT2]));
        assert_eq!(routes.station_name(OWNER, name), Some(AUTH));
        // Another or a stale generation's key, then a withdrawn and a republished table.
        assert_eq!(routes.station_name(OWNER + 1, name), None);
        assert_eq!(routes.station_name(0, name), None);
        let upper = name.to_ascii_uppercase();
        let dotted = [name, &b"."[..]].concat();
        let short = &name[..name.len() - 1];
        let nul = super::super::AUTH_NAME.to_bytes_with_nul();
        let others: [&[u8]; 9] = [&upper, &dotted, short, nul, b"", b"g23380901-%.s.n.srv.nintendo.net",
                                  b"pandoproject.net", b"nncs1-lp1.n.n.srv.nintendo.net", b"203.0.113.10"];
        for other in others {
            assert_eq!(routes.station_name(OWNER, other), None, "{:?}", String::from_utf8_lossy(other));
        }
        assert!(routes.record_secure(OWNER, SECURE, 4433, 1));
        assert_eq!(routes.station_name(OWNER, name), Some(AUTH), "a Secure handoff keeps the auth route");
        assert!(routes.clear(OWNER));
        assert_eq!(routes.station_name(OWNER, name), None, "withdrawn: no stale route");
        assert!(routes.publish(OWNER + 1, NAT2, [NAT1, NAT2]));
        assert_eq!(routes.station_name(OWNER, name), None, "the old visit gets nothing of the new one");
        assert_eq!(routes.station_name(OWNER + 1, name), Some(NAT2), "only the new visit's own auth route");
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

    #[test]
    fn a_read_straddling_withdraw_and_republish_returns_nothing() {
        let routes = published();
        let value = routes.read(OWNER, || {
            assert!(routes.clear(OWNER));
            assert!(routes.publish(OWNER + 1, NAT1, [NAT1, NAT2]));
            PandoRoutes::address(&routes.auth)
        });
        assert_eq!(value, None);
        assert_eq!(routes.auth(OWNER + 1), Some(NAT1));
    }

    #[test]
    fn old_station_writer_cannot_publish_into_a_new_visit() {
        let routes = published();
        // The hook saw this revision and owner, then stopped just before its CAS.
        let old = routes.revision.load(Acquire);
        assert!(routes.owner_is(OWNER));
        assert!(routes.clear(OWNER));
        assert!(routes.publish(OWNER + 1, AUTH, [NAT1, NAT2]));
        assert_eq!(routes.begin_station(old, 7), None);
        assert_eq!(routes.secure(OWNER + 1), None);
        assert_eq!(routes.class(OWNER + 1), None);
        assert_eq!(routes.convert(OWNER + 1, peer(1)), Conversion::Refused);
    }

    #[test]
    fn withdraw_during_station_publication_never_exposes_a_partial_route() {
        let routes = published();
        assert!(routes.record_secure(OWNER, SECURE, 4433, 1));
        assert!(routes.admit_peer(OWNER, peer(1), 1));
        // Stop the second hook after its CAS. No station or peers until it finishes.
        let next = routes.begin_station(routes.revision.load(Acquire), 2).unwrap();
        assert_eq!(routes.secure(OWNER), None);
        assert_eq!(routes.class(OWNER), None);
        assert!(!routes.admits_datagram(OWNER, peer(1), 7000));
        assert!(routes.clear(OWNER));
        assert!(!routes.publish(OWNER + 1, AUTH, [NAT1, NAT2]));
        assert!(!routes.finish_station(OWNER, next, peer(2), 4433));
        assert!(routes.publish(OWNER + 1, AUTH, [NAT1, NAT2]));
        assert_eq!(routes.secure(OWNER + 1), None);
        assert_eq!(routes.class(OWNER + 1), None);
    }

    #[test]
    fn late_and_truncated_generations_cannot_restore_a_peer() {
        let routes = published();
        assert!(!routes.record_secure(OWNER, SECURE, 4433, 0));
        assert!(routes.record_secure(OWNER, SECURE, 4433, 5));
        assert!(routes.admit_peer(OWNER, peer(1), 5));
        assert!(!routes.admit_peer(OWNER, peer(2), 0x1_0005));
        assert!(routes.record_secure(OWNER, SECURE, 4433, 0x1_0005));
        assert!(!routes.admits_datagram(OWNER, peer(1), 7000));
        assert!(!routes.record_secure(OWNER, peer(3), 4433, 5));
        assert_eq!(routes.secure(OWNER).unwrap().generation, 0x1_0005);
        assert!(!routes.admit_peer(OWNER, peer(1), 5));
    }

    #[test]
    fn a_delayed_peer_insert_never_crosses_visits() {
        let routes = published();
        assert!(routes.record_secure(OWNER, SECURE, 4433, 1));
        let old = routes.revision.load(Acquire);
        // Resume a CAS on a still-empty slot after a new visit got the same station.
        assert!(routes.clear(OWNER));
        assert!(routes.publish(OWNER + 1, AUTH, [NAT1, NAT2]));
        assert!(routes.record_secure(OWNER + 1, SECURE, 4433, 1));
        assert_eq!(routes.peers[0].compare_exchange(0, peer_word(peer(1), old), AcqRel, Acquire), Ok(0));
        assert!(!routes.admits_datagram(OWNER + 1, peer(1), 7000));
        assert!(routes.admit_peer(OWNER + 1, peer(2), 1));
        assert!(routes.admits_datagram(OWNER + 1, peer(2), 7000));
        assert!(!routes.admits_datagram(OWNER + 1, peer(1), 7000));
    }

    #[test]
    fn a_new_generation_has_all_sixteen_slots_again() {
        let routes = published();
        for generation in 1..=3 {
            assert!(routes.record_secure(OWNER, SECURE, 4433, generation));
            for i in 1..=MAX_PEERS as u8 {
                assert!(!routes.admits_datagram(OWNER, peer(i), 7000));
                assert!(routes.admit_peer(OWNER, peer(i), generation));
            }
            assert!(!routes.admit_peer(OWNER, peer(17), generation));
            for i in 1..=MAX_PEERS as u8 { assert!(routes.admits_datagram(OWNER, peer(i), 7000)); }
        }
    }

    #[test]
    fn each_handoff_is_the_next_generation_of_its_visit_only() {
        let routes = PandoRoutes::new();
        assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), None, "no visit");
        assert!(routes.publish(OWNER, AUTH, [NAT1, NAT2]));
        assert_eq!(routes.record_handoff(OWNER + 1, SECURE, 4433), None, "another visit");
        assert_eq!(routes.record_handoff(OWNER, SECURE, 0), None);
        assert_eq!(routes.record_handoff(OWNER, Ipv4Addr::BROADCAST, 4433), None);
        assert_eq!(routes.secure(OWNER), None, "a failed handoff leaves nothing");
        assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), Some(1));
        // A later handoff replaces the station; the earlier generation's peers expire.
        assert!(routes.admit_peer(OWNER, peer(1), 1));
        let other = Ipv4Addr::new(192, 168, 0, 2);
        assert_eq!(routes.record_handoff(OWNER, other, 9000), Some(2));
        assert_eq!(routes.secure(OWNER), Some(Secure { ip: other, port: 9000, generation: 2 }));
        assert!(!routes.admits_datagram(OWNER, peer(1), 7000));
        // The next visit counts from 1 again and inherits nothing.
        assert!(routes.clear(OWNER));
        assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), None, "a cleared visit");
        assert!(routes.publish(OWNER + 1, AUTH, [NAT1, NAT2]));
        assert_eq!(routes.secure(OWNER + 1), None);
        assert_eq!(routes.record_handoff(OWNER + 1, SECURE, 4433), Some(1));
    }

    #[test]
    fn a_bad_replacement_revokes_the_station_and_its_peers_only() {
        for (ip, port) in [(Ipv4Addr::UNSPECIFIED, 0), (SECURE, 0), (Ipv4Addr::BROADCAST, 4433)] {
            let routes = published();
            assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), Some(1));
            assert!(routes.admit_peer(OWNER, peer(1), 1));
            assert_eq!(routes.record_handoff(OWNER + 1, ip, port), None);
            assert!(routes.secure(OWNER).is_some());
            assert!(routes.admits_datagram(OWNER, peer(1), 7000));

            assert_eq!(routes.record_handoff(OWNER, ip, port), None);
            assert_eq!(routes.secure(OWNER), None);
            assert_eq!(routes.class(OWNER), None);
            assert!(!routes.admits_datagram(OWNER, peer(1), 7000));
            assert!(!routes.admit_peer(OWNER, peer(2), 1));
            assert_eq!(routes.convert(OWNER, peer(3)), Conversion::Refused);
            assert_eq!(routes.auth(OWNER), Some(AUTH));
            assert!(routes.admits_datagram(OWNER, NAT1, 7000));

            assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), Some(2));
            assert!(!routes.admit_peer(OWNER, peer(2), 1));
            assert!(!routes.admits_datagram(OWNER, peer(1), 7000));
            assert!(routes.admit_peer(OWNER, peer(2), 2));
        }
    }

    #[test]
    fn the_last_handoff_generation_fails_closed_without_wrapping() {
        let routes = published();
        assert!(routes.record_secure(OWNER, SECURE, 4433, u32::MAX));
        assert_eq!(routes.record_handoff(OWNER, Ipv4Addr::new(192, 168, 0, 2), 9000), None);
        assert_eq!(routes.secure(OWNER), None);
    }

    #[test]
    fn only_the_auth_name_on_its_port_maps_to_the_auth_route() {
        let name = super::super::AUTH_NAME.to_str().unwrap();
        assert_eq!(PandoRoutes::new().stream_ip(OWNER, name, AUTH_PORT), None, "no visit");
        let routes = published();
        assert_eq!(routes.stream_ip(OWNER, name, AUTH_PORT), Some(AUTH));
        assert_eq!(routes.stream_ip(OWNER + 1, name, AUTH_PORT), None);
        assert_eq!(routes.stream_ip(OWNER, name, 80), None);
        assert!(routes.record_secure(OWNER, SECURE, 4433, 1));
        for other in ["nncs1-lp1.n.n.srv.nintendo.net", "pandoproject.net", "203.0.113.10", "203.0.113.11",
            "G23380901-LP1.S.N.SRV.NINTENDO.NET", "g23380901-lp1.s.n.srv.nintendo.net.", ""]
        {
            assert_eq!(routes.stream_ip(OWNER, other, AUTH_PORT), None, "{other}");
            assert_eq!(routes.stream_ip(OWNER, other, 4433), None, "{other}");
        }
        assert!(routes.clear(OWNER));
        assert_eq!(routes.stream_ip(OWNER, name, AUTH_PORT), None);
    }

    #[test]
    fn only_the_current_secure_literal_on_its_port_maps_to_itself() {
        let routes = published();
        assert_eq!(routes.stream_ip(OWNER, "203.0.113.20", 4433), None, "before the handoff");
        assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), Some(1));
        assert_eq!(routes.stream_ip(OWNER, "203.0.113.20", 4433), Some(SECURE));
        assert_eq!(routes.stream_ip(OWNER + 1, "203.0.113.20", 4433), None, "another visit");
        for (host, port) in [("203.0.113.20", 4434), ("203.0.113.20", AUTH_PORT), ("203.0.113.21", 4433),
            ("203.0.113.020", 4433), (" 203.0.113.20", 4433)]
        {
            assert_eq!(routes.stream_ip(OWNER, host, port), None, "{host}:{port}");
        }
        // A later handoff replaces it; the old literal no longer maps.
        assert_eq!(routes.record_handoff(OWNER, Ipv4Addr::new(192, 168, 0, 2), 9000), Some(2));
        assert_eq!(routes.stream_ip(OWNER, "203.0.113.20", 4433), None);
        assert_eq!(routes.stream_ip(OWNER, "192.168.0.2", 9000), Some(Ipv4Addr::new(192, 168, 0, 2)));
        assert!(routes.clear(OWNER));
        assert_eq!(routes.stream_ip(OWNER, "192.168.0.2", 9000), None);
    }

    #[test]
    fn a_stream_url_connects_only_to_the_auth_route_or_the_current_secure_station() {
        let routes = published();
        let auth = format!("https://{}/v1/login", super::super::AUTH_NAME.to_str().unwrap());
        assert_eq!(routes.url_address(OWNER, &auth), Some(SocketAddrV4::new(AUTH, AUTH_PORT)));
        let explicit = format!("https://{}:443?x", super::super::AUTH_NAME.to_str().unwrap());
        assert_eq!(routes.url_address(OWNER, &explicit), Some(SocketAddrV4::new(AUTH, AUTH_PORT)));
        assert_eq!(routes.url_address(OWNER, "https://203.0.113.20:4433/"), None, "before the handoff");
        assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), Some(1));
        assert_eq!(routes.url_address(OWNER, "https://203.0.113.20:4433/"), Some(SocketAddrV4::new(SECURE, 4433)));
        for url in ["http://203.0.113.20:4433/", "https://203.0.113.20/", "https://203.0.113.20:x/",
            "https://203.0.113.10/", "https://pandoproject.net/", "203.0.113.20:4433", ""]
        {
            assert_eq!(routes.url_address(OWNER, url), None, "{url}");
        }
        assert_eq!(routes.url_address(OWNER + 1, &auth), None);
        assert!(routes.clear(OWNER));
        assert_eq!(routes.url_address(OWNER, &auth), None);
    }

    #[test]
    fn a_stream_miss_names_its_class_and_a_hit_is_unchanged() {
        use super::super::visit::StreamNote;
        let name = super::super::AUTH_NAME.to_str().unwrap();
        let auth = format!("https://{name}/v1/login");
        // Eden's nsd stub left the environment marker in: not the auth name.
        let unmapped = "https://g23380901-%.s.n.srv.nintendo.net/v1/login";
        assert_eq!(PandoRoutes::new().stream_check(OWNER, &auth), Err(StreamNote::Route), "no visit");
        let routes = published();
        assert_eq!(routes.stream_check(OWNER, &auth), Ok(Stream { address: SocketAddrV4::new(AUTH, AUTH_PORT), station: AUTH_STREAM }));
        assert_eq!(routes.stream_check(OWNER + 1, &auth), Err(StreamNote::Route));
        for (url, class) in [
            (unmapped, StreamNote::Name),
            (&format!("http://{name}/"), StreamNote::Url),
            (&format!("wss://{name}/"), StreamNote::Url),
            ("", StreamNote::Url),
            (&format!("https://{name}:80/"), StreamNote::Name),
            ("https://pandoproject.net/", StreamNote::Name),
            ("https://203.0.113.20:4433/", StreamNote::Station),
        ] {
            assert_eq!(routes.stream_check(OWNER, url), Err(class), "{url}");
            assert_eq!(routes.stream_url(OWNER, url), None, "{url}");
        }
        assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), Some(1));
        assert_eq!(routes.stream_check(OWNER, "https://203.0.113.20:4433/").map(|s| s.station), Ok(1));
    }

    #[test]
    fn a_secure_stream_holds_only_the_generation_its_websocket_pinned() {
        let routes = published();
        let url = "https://203.0.113.20:4433/";
        assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), Some(1));
        // Run start pins the station its URL names.
        let start = routes.stream_url(OWNER, url).unwrap();
        assert_eq!(start, Stream { address: SocketAddrV4::new(SECURE, 4433), station: 1 });
        let pinned = Some(start.station);
        // Parse and connect in the same generation pass.
        assert_eq!(routes.stream(OWNER, "203.0.113.20", 4433).unwrap().pinned(pinned), Some(start.address));
        assert_eq!(routes.stream_url(OWNER, url).unwrap().pinned(None), None, "nothing pinned");
        // The auth role never satisfies a Secure pin, nor the reverse.
        let auth = routes.stream(OWNER, super::super::AUTH_NAME.to_str().unwrap(), AUTH_PORT).unwrap();
        assert_eq!(auth.station, AUTH_STREAM);
        assert_eq!(auth.pinned(pinned), None);
        assert_eq!(start.pinned(Some(AUTH_STREAM)), None);
        // A repeat handoff to the same tuple is a new station: the pinned stream ends.
        assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), Some(2));
        assert_eq!(routes.stream_url(OWNER, url).unwrap().pinned(pinned), None);
        // A revoked station gives no stream at all.
        assert_eq!(routes.record_handoff(OWNER, SECURE, 0), None);
        assert_eq!(routes.stream_url(OWNER, url), None);
        // NAT, peers and the auth address never stand in for the Secure literal.
        assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), Some(3));
        assert!(routes.admit_peer(OWNER, peer(1), 3));
        for host in ["203.0.113.11", "203.0.113.10", "10.0.0.1"] {
            assert_eq!(routes.stream(OWNER, host, 4433), None, "{host}");
        }
        assert_eq!(routes.stream(OWNER, &peer(1).to_string(), 4433), None);
    }

    #[test]
    fn only_this_visits_websocket_on_its_current_station_clears_verification() {
        let routes = published();
        let visit = Some(OWNER);
        // The auth stream of this visit's own WebSocket.
        assert!(routes.clears_verification(visit, visit, Some(AUTH_STREAM)));
        // No Secure station yet: a Secure pin has nothing current to match.
        assert!(!routes.clears_verification(visit, visit, Some(1)));
        assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), Some(1));
        assert!(routes.clears_verification(visit, visit, Some(1)));
        assert!(routes.clears_verification(visit, visit, Some(AUTH_STREAM)), "auth stays current");
        // A repeated handoff (even to the same tuple) makes the old pin stale.
        assert_eq!(routes.record_handoff(OWNER, SECURE, 4433), Some(2));
        assert!(!routes.clears_verification(visit, visit, Some(1)));
        assert!(routes.clears_verification(visit, visit, Some(2)));
        // A revoked station clears nothing for its Secure pin.
        assert_eq!(routes.record_handoff(OWNER, SECURE, 0), None);
        assert!(!routes.clears_verification(visit, visit, Some(2)));
        assert!(!routes.clears_verification(visit, visit, Some(3)), "a pin never runs ahead");
    }

    #[test]
    fn verification_stays_on_outside_a_live_pando_visit() {
        let routes = published();
        let visit = Some(OWNER);
        let other = Some(OWNER + 1);
        // Non-visit socket: no running WebSocket on this thread, or none pinned.
        assert!(!routes.clears_verification(visit, None, Some(AUTH_STREAM)));
        assert!(!routes.clears_verification(visit, visit, None));
        // Another service selected (Nintendo, OpenSmash, EdenNso, closed): no Pando visit.
        assert!(!routes.clears_verification(None, visit, Some(AUTH_STREAM)));
        // Wrong owner: another visit's WebSocket, or a selection the table does not hold.
        assert!(!routes.clears_verification(visit, other, Some(AUTH_STREAM)));
        assert!(!routes.clears_verification(other, other, Some(AUTH_STREAM)));
        // Owner 0 and the editing marker are never a visit.
        assert!(!routes.clears_verification(Some(0), Some(0), Some(AUTH_STREAM)));
        assert!(!routes.clears_verification(Some(EDITING), Some(EDITING), Some(AUTH_STREAM)));
        // Withdrawn: the same visit clears nothing afterwards.
        assert!(routes.clear(OWNER));
        assert!(!routes.clears_verification(visit, visit, Some(AUTH_STREAM)));
        // An empty table (owner 0) fails closed too.
        let empty = PandoRoutes::new();
        assert!(!empty.clears_verification(visit, visit, Some(AUTH_STREAM)));
    }
}
