//! The addresses of one Pando visit, read by game hooks without a lock.
//!
//! The editor thread publishes the auth and NAT addresses at visit entry and clears them at
//! withdraw. The `secure_station` hook records the Secure station the auth stream hands over.
//! Every reader checks the visit's owner key before and after it reads a field, so a reader
//! racing `clear` or a later visit gets nothing rather than a mix. No reader locks, waits or
//! allocates, so all of them are safe inside native callbacks.
//!
//! Until a visit publishes, the owner stays 0 and no route is usable.
use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering::{AcqRel, Acquire, Release}};

use super::StationClass;
use crate::relay::quickplay::eden_nso::Conversion;

/// The auth host's port; the table stores only its address.
pub const AUTH_PORT: u16 = 443;

/// The native Secure port (tcp_boundary::Service::Secure). P2 C19 (operator 2026-12-27): the
/// authenticated reply may name another non-zero port, taken only when the station's
/// destination is the visit's pinned host; elsewhere it ends the handoff. The auth port is
/// never a Secure port. Never substitute a port or try another listener.
pub const SECURE_PORT: u16 = 60001;

// No BoundService key has all bits set. Neither this marker nor zero is a live owner.
const EDITING: u64 = u64::MAX;

/// Why the fixed datagram path declined an address (P2 C21, operator 2026-12-27: the fence keeps
/// each service's data at its own service; it is not an allowlist for the game's own traffic).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatagramMiss {
    /// The table is not this visit's (no owner, another visit, withdrawn): parked or switched.
    Visit,
    /// Port 0 or the unspecified address: not a destination at all.
    Address,
}

/// The Secure station the auth stream handed over, within one station generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Secure {
    /// Where the station's streams go: the handed-over address, or for a mapped station the
    /// visit's published auth route address (P2 C18).
    pub ip: Ipv4Addr,
    /// The literal the game holds in the StationURL and puts in the Secure URL. Equal to `ip`
    /// unless the station is mapped.
    pub guest: Ipv4Addr,
    pub port: u16,
    pub generation: u32,
}

/// Bit 16 of the Secure word: the handed-over literal was a local address, and the station's
/// destination is the visit's auth route address (P2 C18).
const MAPPED: u64 = 1 << 16;

/// A unicast literal that is not global unicast names no public host: private, loopback,
/// link-local, shared, benchmark, documentation, reserved or "this network". It may name a
/// server behind NAT. This class alone does not authorize a destination: a mapped station's
/// destination is always the visit's pinned auth address.
///
/// P2 C20a: the C19 traced row's Secure literal was such a special-use literal (the row's
/// reducer counts these as local), not RFC 1918, so the narrower rule closed the handoff.
pub fn local(ip: Ipv4Addr) -> bool {
    !super::global_unicast(ip) && StationClass::of(ip) != StationClass::Unusable
}

/// Why the table did not record a Secure handoff (P2 C20b): each check has its own class, so
/// one traced row names the check that closed it. Every miss but `Visit` and `Busy` also
/// revokes the previous station.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandoffMiss {
    /// The table is not this visit's (no owner, another visit, or withdrawn meanwhile).
    Visit,
    /// No auth address is published for the visit.
    AuthRoute,
    /// A direct literal that is not the visit's pinned host.
    Host,
    /// Another station write is in flight; nothing is changed.
    Busy,
    /// No later generation or revision is left.
    Exhausted,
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
    // P2 C22: the external address the visit's NAT check observed (`OBSERVED` bit set), and up
    // to `MAPPINGS` (local port << 16 | external port) pairs. Cleared with the visit.
    external: AtomicU64,
    mappings: [AtomicU32; MAPPINGS],
    // The next mapping to overwrite when no slot is free (oldest first). Cleared with the visit.
    oldest: AtomicU32,
}

/// How many local-port mappings a visit keeps (Pia binds few sockets).
const MAPPINGS: usize = 4;
const OBSERVED: u64 = 1 << 32;

impl PandoRoutes {
    pub const fn new() -> Self {
        Self {
            owner: AtomicU64::new(0),
            auth: AtomicU32::new(0),
            nat: [AtomicU32::new(0), AtomicU32::new(0)],
            secure: AtomicU64::new(0),
            revision: AtomicU64::new(0),
            external: AtomicU64::new(0),
            mappings: [const { AtomicU32::new(0) }; MAPPINGS],
            oldest: AtomicU32::new(0),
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

    #[cfg(test)]
    pub(crate) fn publish(&self, owner: u64, auth: Ipv4Addr, nat: [Ipv4Addr; 2]) -> bool {
        self.publish_visit(owner, super::RouteSet::fixture(auth, nat))
    }

    /// Only a vacant table can be published. Take a new revision even for an empty
    /// station. An earlier hook paused before its CAS can no longer win it. If it
    /// already won, fail closed until it finishes, without waiting on the game.
    pub fn publish_visit(&self, owner: u64, routes: super::RouteSet) -> bool {
        let auth = routes.auth();
        let nat = routes.nat();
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
        self.external.store(0, Release);
        for slot in &self.mappings { slot.store(0, Release); }
        self.oldest.store(0, Release);
    }

    /// P2 C22 (reference row 8): a NAT-check reply from one of this visit's NAT addresses names
    /// the external address and the external port of the local port it reached. Lock-free.
    /// (Ruling 946 B: with the made-up secondary every reply comes from Pando's own server.)
    pub fn observe_nat(&self, owner: u64, from: Ipv4Addr, local: u16, external: SocketAddrV4) -> bool {
        let from = from.to_bits();
        // The alias never leaves the console, so nothing real answers from it.
        if from == 0 || from == super::NAT_ALIAS.to_bits() || external.ip().is_unspecified()
            || !self.owner_is(owner) || !self.nat.iter().any(|slot| slot.load(Acquire) == from) { return false; }
        self.external.store(OBSERVED | u64::from(external.ip().to_bits()), Release);
        let pair = u32::from(local) << 16 | u32::from(external.port());
        if local != 0 && external.port() != 0 {
            let same = self.mappings.iter().find(|slot| (slot.load(Acquire) >> 16) as u16 == local);
            let free = || self.mappings.iter().find(|slot| slot.compare_exchange(0, pair, AcqRel, Acquire).is_ok());
            // ADDENDUM 16:59Z: each NAT start probes from a new local port; with neither the same
            // port nor a free slot the oldest mapping gives way, so the newest is always kept.
            let oldest = || {
                let index = self.oldest.fetch_add(1, AcqRel) as usize % MAPPINGS;
                self.mappings[index].store(pair, Release);
            };
            match same { Some(slot) => slot.store(pair, Release), None => { if free().is_none() { oldest(); } } }
        }
        self.owner_is(owner)
    }

    /// The observed external address, while this visit owns the table.
    pub fn external(&self, owner: u64) -> Option<Ipv4Addr> {
        self.read(owner, || {
            let value = self.external.load(Acquire);
            (value & OBSERVED != 0).then(|| Ipv4Addr::from_bits(value as u32))
        })
    }

    /// The observed external port of a local port, while this visit owns the table.
    pub fn external_port(&self, owner: u64, local: u16) -> Option<u16> {
        self.read(owner, || self.mappings.iter().map(|slot| slot.load(Acquire))
            .find(|pair| *pair != 0 && (pair >> 16) as u16 == local).map(|pair| pair as u16))
    }

    /// The game supplies its own UDP endpoint. The caller holds the descriptor's I/O permit
    /// across the native call. The published owner keeps both directions within that visit.
    pub fn datagram_check(&self, owner: u64, address: SocketAddrV4) -> Result<SocketAddrV4, DatagramMiss> {
        if !self.owner_is(owner) { return Err(DatagramMiss::Visit); }
        if address.port() == 0 || address.ip().is_unspecified() { return Err(DatagramMiss::Address); }
        Ok(address)
    }

    /// `datagram_check` without its class.
    pub fn datagram(&self, owner: u64, address: SocketAddrV4) -> Option<SocketAddrV4> {
        self.datagram_check(owner, address).ok()
    }

    /// Ruling 946 B, send only: a datagram the game sends to the visit's made-up secondary NAT
    /// address (`NAT_ALIAS`) goes to the visit's primary NAT server on the SAME port; every other
    /// datagram is `datagram_check` unchanged. The alias itself never leaves the console: without
    /// a primary route it is refused as an unusable address. Replies need no translation (the
    /// game passes no source address to its NAT receive, Main+0xc8650, and files each reply by
    /// its own type word). Lock-free.
    pub fn outbound_check(&self, owner: u64, address: SocketAddrV4) -> Result<SocketAddrV4, DatagramMiss> {
        let address = self.datagram_check(owner, address)?;
        if *address.ip() != super::NAT_ALIAS { return Ok(address); }
        let primary = self.read(owner, || {
            (self.nat[1].load(Acquire) == super::NAT_ALIAS.to_bits()).then(|| Self::address(&self.nat[0])).flatten()
        });
        match primary {
            Some(primary) => Ok(SocketAddrV4::new(primary, address.port())),
            None if self.owner_is(owner) => Err(DatagramMiss::Address),
            None => Err(DatagramMiss::Visit),
        }
    }

    /// Parsing a literal can recognize one of the table's own routes; any other literal is the
    /// game's own and keeps its native conversion in the parser (no route, no gate).
    pub fn convert(&self, owner: u64, literal: Ipv4Addr) -> Conversion {
        if literal.is_unspecified() { return Conversion::Refused; }
        let bits = literal.to_bits();
        self.read(owner, || {
            (self.auth.load(Acquire) == bits
                || self.nat.iter().any(|slot| slot.load(Acquire) == bits)
                || self.station().is_some_and(|s| s.ip == literal || s.guest == literal)).then_some(Conversion::Route(literal))
        }).unwrap_or(Conversion::Refused)
    }
    /// Sample the revision before the owner. A later publish changes both, even
    /// when the next owner uses exactly the same address and station generation.
    #[cfg(test)]
    fn record_secure(&self, owner: u64, ip: Ipv4Addr, port: u16, generation: u32) -> bool {
        let old = self.revision.load(Acquire);
        if port == 0 || StationClass::of(ip) == StationClass::Unusable
            || generation <= (old >> 32) as u32 || !self.owner_is(owner) { return false; }
        let Some(next) = self.begin_station(old, generation) else { return false };
        self.finish_station(owner, next, ip, port, false)
    }

    /// A literal may request the visit host's Secure service only.
    /// The `secure_station` hook: each handoff of this visit is the next station generation
    /// (the first is 1). Gives the generation it recorded; None while another write is in
    /// flight, at the last generation, or for an unusable endpoint. Never waits.
    /// A bad replacement ends the previous station and keeps the generation high-water mark.
    /// A handoff never touches the game's own datagrams (P2 C21).
    pub fn record_handoff(&self, owner: u64, ip: Ipv4Addr, port: u16) -> Option<u32> {
        self.record(owner, ip, port, false).ok()
    }

    /// `record_handoff` with the class of a miss, for the hook's counted line (P2 C20b).
    pub fn record_handoff_checked(&self, owner: u64, ip: Ipv4Addr, port: u16) -> Result<u32, HandoffMiss> {
        self.record(owner, ip, port, false)
    }

    /// `record_mapped_handoff` with the class of a miss (P2 C20b).
    pub fn record_mapped_handoff_checked(&self, owner: u64, guest: Ipv4Addr, port: u16) -> Result<u32, HandoffMiss> {
        self.record(owner, guest, port, true)
    }

    /// A local handoff may use only the pinned address, on the reply's port (P2 C19).
    /// Keep the game's literal and port for comparison. The destination comes
    /// from the visit's published Auth field under the same owner. A bad
    /// replacement revokes the old station without rewriting the Auth field.
    pub fn record_mapped_handoff(&self, owner: u64, guest: Ipv4Addr, port: u16) -> Option<u32> {
        self.record(owner, guest, port, true).ok()
    }

    fn record(&self, owner: u64, ip: Ipv4Addr, port: u16, mapped: bool) -> Result<u32, HandoffMiss> {
        let old = self.revision.load(Acquire);
        if !self.owner_is(owner) { return Err(HandoffMiss::Visit); }
        let previous = (old >> 32) as u32;
        // P2 C22 (Ruling 890): identity is the only test. Both arms send only to the
        // pinned host; any port the host's own reply (or the title's own fallback,
        // Main+0x23ed0c) names is taken, as the reference client does.
        let auth = self.auth.load(Acquire);
        let miss = if auth == 0 { Some(HandoffMiss::AuthRoute) }
            else if !mapped && ip.to_bits() != auth { Some(HandoffMiss::Host) }
            else if previous.checked_add(1).is_none() { Some(HandoffMiss::Exhausted) }
            else { None };
        let generation = if miss.is_some() { previous } else { previous + 1 };
        let next = self.begin_station(old, generation).ok_or(
            if (old as u32).checked_add(2).is_none() { HandoffMiss::Exhausted } else { HandoffMiss::Busy })?;
        if let Some(miss) = miss {
            self.finish_station(owner, next, Ipv4Addr::UNSPECIFIED, 0, false);
            return Err(miss);
        }
        if self.finish_station(owner, next, ip, port, mapped) { Ok(generation) } else { Err(HandoffMiss::Visit) }
    }

    /// Undo only the handoff this callback actually published.
    pub fn revoke_handoff(&self, owner: u64, generation: u32) -> bool {
        let old = self.revision.load(Acquire);
        if !self.owner_is(owner) || generation == 0 || old >> 32 != u64::from(generation) { return false; }
        let Some(next) = self.begin_station(old, generation) else { return false };
        self.finish_station(owner, next, Ipv4Addr::UNSPECIFIED, 0, false)
    }

    /// The auth URL uses the auth route. A Secure URL reaches the recorded station on its
    /// handed-over port, by its literal or by a service name mapped to the pinned host.
    pub fn stream(&self, owner: u64, host: &str, port: u16) -> Option<Stream> {
        if port == AUTH_PORT && host.as_bytes() == super::AUTH_NAME.to_bytes() {
            return self.auth(owner).map(|ip| Stream { address: SocketAddrV4::new(ip, port), station: AUTH_STREAM });
        }
        let literal = host.parse::<Ipv4Addr>().ok().or_else(|| self.station_name(owner, host.as_bytes()))?;
        self.secure(owner).filter(|station| station.guest == literal && station.port == port)
            .map(|station| Stream { address: SocketAddrV4::new(station.ip, port), station: station.generation })
    }

    /// Resolve a Nintendo station name from the owning visit's pinned route. No DNS lookup.
    pub fn station_name(&self, owner: u64, host: &[u8]) -> Option<Ipv4Addr> {
        if !super::service_name(host) { return None; }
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
        if host.parse::<Ipv4Addr>().is_err() && !super::service_name(host.as_bytes()) { return Err(StreamNote::Name); }
        self.stream(owner, host, port).ok_or(StreamNote::Station)
    }

    /// Whether the game's TLS setup on this thread may clear certificate verification: only
    /// the running WebSocket (`worker`, its visit key) of the selected Pando visit
    /// (`selected`), which owns this table, while the station it pinned at start is still
    /// current (`AUTH_STREAM` with the auth route published, or the current Secure
    /// generation, on any port: its destination is always the pinned host, P2 C22).
    pub fn clears_verification(&self, selected: Option<u64>, worker: Option<u64>, pinned: Option<u32>) -> bool {
        let (Some(owner), Some(pinned)) = (selected, pinned) else { return false };
        if worker != Some(owner) || !self.owner_is(owner) { return false; }
        if pinned == AUTH_STREAM { return self.auth(owner).is_some(); }
        self.secure(owner).is_some_and(|station| station.generation == pinned)
    }

    // No retries and no wrap. Only a successful writer touches the endpoint.
    fn begin_station(&self, old: u64, generation: u32) -> Option<u64> {
        if old & 1 != 0 { return None; }
        let Some(sequence) = (old as u32).checked_add(2) else {
            // No further publication can complete. Latch the unreadable revision so
            // the last Secure station cannot survive a close.
            let _ = self.revision.compare_exchange(old, old | 1, AcqRel, Acquire);
            return None;
        };
        let next = (u64::from(generation) << 32) | u64::from(sequence);
        self.revision.compare_exchange(old, next - 1, AcqRel, Acquire).ok().map(|_| next)
    }

    fn finish_station(&self, owner: u64, next: u64, ip: Ipv4Addr, port: u16, mapped: bool) -> bool {
        let endpoint = (u64::from(ip.to_bits()) << 32) | if mapped { MAPPED } else { 0 } | u64::from(port);
        self.secure.store(endpoint, Release);
        self.revision.store(next, Release);
        self.owner_is(owner)
    }

    // Callers hold an owner-checked read; the auth route is fixed for the owner's lifetime.
    fn station(&self) -> Option<Secure> {
        let revision = self.revision.load(Acquire);
        let generation = (revision >> 32) as u32;
        if revision & 1 != 0 || generation == 0 { return None; }
        let word = self.secure.load(Acquire);
        if word == 0 || self.revision.load(Acquire) != revision { return None; }
        let guest = Ipv4Addr::from_bits((word >> 32) as u32);
        let ip = if word & MAPPED != 0 { Self::address(&self.auth)? } else { guest };
        Some(Secure { ip, guest, port: word as u16, generation })
    }

    /// The native TCP connect of the live visit (P2 C18 class only): the target is the current
    /// Secure station's literal on its port. Nothing is opened from this answer.
    pub fn secure_target(&self, owner: u64, target: SocketAddrV4) -> bool {
        self.secure(owner).is_some_and(|station| station.guest == *target.ip() && station.port == target.port())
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
        assert!(routes.publish(OWNER, station, [NAT1, Ipv4Addr::UNSPECIFIED]));
        let (address, form, handoff) = secure_endpoint(None, Some(b"prudps:/address=203.0.114.20;port=60001;sid=1"), |_| None).unwrap();
        assert_eq!((form, handoff), (StreamNote::SecureText, super::super::Handoff::Direct));
        assert_eq!(routes.record_handoff(OWNER + 1, *address.ip(), address.port()), None, "another visit");
        assert_eq!(routes.record_handoff(OWNER, *address.ip(), address.port()), Some(1));
        assert_eq!(routes.convert(OWNER, station), Conversion::Route(station));
        assert_eq!(routes.stream(OWNER, "203.0.114.20", 60001), Some(Stream { address, station: 1 }));
        assert_eq!(routes.stream(OWNER, "203.0.114.20", 60002), None, "only its port");
        // A later handoff with no usable station records nothing and revokes this one.
        let missed = secure_endpoint(None, Some(b"prudps:/address=secure.example;port=60001"), |_| None).unwrap_err();
        assert_eq!(missed, StreamNote::SecureName);
        assert_eq!(routes.record_handoff(OWNER, Ipv4Addr::UNSPECIFIED, 0), None);
        assert_eq!(routes.stream(OWNER, "203.0.114.20", 60001), None);
        assert_eq!(routes.convert(OWNER, Ipv4Addr::new(203, 0, 114, 21)), Conversion::Refused, "no station, no peers");
    }

    /// P2 C18: a local Secure literal (C17b's row) is a mapped station. The game keeps its
    /// literal and port; the WebSocket URL with that literal maps to the visit's own published
    /// auth address on the handed-over port, pinned to the station generation; the literal
    /// converts for the stream, while game datagrams keep their destination. Other
    /// literals or ports stay as they were.
    #[test]
    fn a_local_secure_literal_maps_only_to_the_visits_own_auth_address() {
        use super::super::{secure_endpoint, visit::StreamNote, Handoff};
        let routes = PandoRoutes::new();
        let guest = Ipv4Addr::new(10, 0, 5, 7);
        let (address, form, handoff) = secure_endpoint(None, Some(b"prudps:/address=10.0.5.7;port=60001;CID=1;PID=2;sid=1;stream=10;type=2"), |_| None).unwrap();
        assert_eq!((address, form, handoff), (SocketAddrV4::new(guest, 60001), StreamNote::SecureText, Handoff::Mapped));
        // No visit: nothing recorded.
        assert_eq!(routes.record_mapped_handoff(OWNER, guest, 60001), None);
        assert!(routes.publish(OWNER, AUTH, [NAT1, Ipv4Addr::UNSPECIFIED]));
        assert_eq!(routes.record_mapped_handoff(OWNER + 1, guest, 60001), None, "another visit");
        assert_eq!(routes.record_mapped_handoff(OWNER, guest, 60001), Some(1));
        assert_eq!(routes.secure(OWNER), Some(Secure { ip: AUTH, guest, port: 60001, generation: 1 }));
        assert_eq!(routes.class(OWNER), Some(StationClass::Public), "the destination's class");
        // The URL the game builds from the station holds the literal; the destination is AUTH.
        let secure = Stream { address: SocketAddrV4::new(AUTH, 60001), station: 1 };
        assert_eq!(routes.stream(OWNER, "10.0.5.7", 60001), Some(secure));
        assert_eq!(routes.stream_url(OWNER, "https://10.0.5.7:60001/"), Some(secure));
        assert_eq!(secure.pinned(Some(1)), Some(SocketAddrV4::new(AUTH, 60001)));
        assert_eq!(secure.pinned(Some(AUTH_STREAM)), None, "the auth run's pin does not carry over");
        assert_eq!(routes.stream(OWNER, "10.0.5.7", 60002), None, "only its port");
        assert_eq!(routes.stream(OWNER, "10.0.5.8", 60001), None, "only its literal");
        assert_eq!(routes.stream(OWNER, "203.0.113.10", 60001), None, "the auth address is not a URL host for Secure");
        assert!(routes.clears_verification(Some(OWNER), Some(OWNER), Some(1)), "the existing pin rule, unchanged");
        // The same numeric tuple can identify an independent game datagram.
        assert_eq!(routes.convert(OWNER, guest), Conversion::Route(guest));
        assert_eq!(routes.convert(OWNER, Ipv4Addr::new(10, 0, 5, 8)), Conversion::Refused);
        assert_eq!(routes.datagram_check(OWNER, SocketAddrV4::new(guest, 60001)), Ok(SocketAddrV4::new(guest, 60001)));
        let peer = SocketAddrV4::new(Ipv4Addr::new(203, 0, 114, 9), 3000);
        assert_eq!(routes.datagram_check(OWNER, peer), Ok(peer), "a peer passes");
        assert_eq!(routes.datagram(OWNER, SocketAddrV4::new(guest, 3000)), Some(SocketAddrV4::new(guest, 3000)));
        assert!(routes.secure_target(OWNER, SocketAddrV4::new(guest, 60001)));
        assert!(!routes.secure_target(OWNER, SocketAddrV4::new(AUTH, 60001)));
        // P2 C22: whatever literal the mapped arm is given, its destination is the pinned host.
        assert!(routes.record_mapped_handoff(OWNER, Ipv4Addr::new(100, 64, 0, 1), 60001).is_some());
        for (any, port) in [(Ipv4Addr::new(203, 0, 114, 7), 60001), (guest, 0)] {
            assert!(routes.record_mapped_handoff(OWNER, any, port).is_some(), "{any}:{port}");
            assert_eq!(routes.secure(OWNER).unwrap().ip, AUTH);
        }
        assert!(routes.record_mapped_handoff(OWNER, guest, 60001).is_some());
        // Withdrawal clears the mapping with everything else.
        assert!(routes.clear(OWNER));
        assert_eq!(routes.stream(OWNER, "10.0.5.7", 60001), None);
        assert!(!routes.secure_target(OWNER, SocketAddrV4::new(guest, 60001)));
    }

    /// P2 C18: a mapped station needs a published auth address; the destination is read from the
    /// table each time and is never an address from the reply.
    #[test]
    fn a_mapped_station_never_takes_its_destination_from_the_reply() {
        let routes = PandoRoutes::new();
        assert!(routes.publish(OWNER, AUTH, [NAT1, NAT2]));
        for guest in [Ipv4Addr::new(192, 168, 1, 2), Ipv4Addr::new(172, 16, 0, 1), Ipv4Addr::LOCALHOST, Ipv4Addr::new(169, 254, 1, 1)] {
            let generation = routes.record_mapped_handoff(OWNER, guest, 60001).unwrap();
            let station = routes.secure(OWNER).unwrap();
            assert_eq!((station.ip, station.guest, station.port, station.generation), (AUTH, guest, 60001, generation));
            assert_ne!(station.ip, guest);
        }
        // A direct (global) handoff afterwards is unmapped again.
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), Some(5));
        assert_eq!(routes.secure(OWNER), Some(Secure { ip: AUTH, guest: AUTH, port: 60001, generation: 5 }));
        assert_eq!(routes.stream(OWNER, "203.0.113.10", 60001).map(|s| s.address), Some(SocketAddrV4::new(AUTH, 60001)));
    }

    #[test]
    fn game_udp_keeps_its_destination_during_station_publication() {
        let routes = PandoRoutes::new();
        let host = Ipv4Addr::new(203, 0, 114, 20);
        let guest = Ipv4Addr::LOCALHOST;
        assert!(routes.publish(OWNER, host, [host, Ipv4Addr::UNSPECIFIED]));
        let port = 60002;
        let literal = SocketAddrV4::new(guest, port);
        let pinned = SocketAddrV4::new(host, port);
        assert_eq!(routes.record_mapped_handoff(OWNER, guest, port), Some(1));
        assert_eq!(routes.datagram(OWNER, literal), Some(literal));
        assert_eq!(routes.datagram(OWNER, pinned), Some(pinned), "the pinned host is Pando's own");

        // Pause the actual station writer between claim and publication.
        let next = routes.begin_station(routes.revision.load(Acquire), 2).unwrap();
        assert_eq!(routes.datagram(OWNER, literal), Some(literal));
        assert!(routes.finish_station(OWNER, next, guest, port, true));
        assert_eq!(routes.datagram(OWNER, literal), Some(literal));
        assert_eq!(routes.record_handoff(OWNER, Ipv4Addr::UNSPECIFIED, 0), None);
        assert_eq!(routes.datagram(OWNER, literal), Some(literal), "no station");
    }

    /// P2 C19 (operator 2026-12-27): the authenticated reply's own non-zero port is taken only
    /// where the station's destination is the visit's pinned host: a mapped local literal (its
    /// streams go to the auth route address) or the pinned public literal itself. Any other
    /// host closes and revokes. Port 0 and the auth port never become Secure.
    #[test]
    fn the_replys_port_is_taken_only_on_the_pinned_host() {
        let routes = PandoRoutes::new();
        // Option B publishes the same host for Auth and primary NAT.
        let host = Ipv4Addr::new(203, 0, 114, 20);
        let guest = Ipv4Addr::new(10, 0, 5, 7);
        let elsewhere = Ipv4Addr::new(203, 0, 114, 21);
        assert!(routes.publish(OWNER, host, [host, Ipv4Addr::UNSPECIFIED]));
        let mut generation = 0;
        for port in [1, 22, 80, 5000, 60000, 60002, u16::MAX] {
            generation += 1;
            assert_eq!(routes.record_mapped_handoff(OWNER, guest, port), Some(generation), "{port}");
            assert_eq!(routes.secure(OWNER), Some(Secure { ip: host, guest, port, generation }));
            let url = format!("https://10.0.5.7:{port}/");
            assert_eq!(routes.stream_url(OWNER, &url), Some(Stream { address: SocketAddrV4::new(host, port), station: generation }));
            assert_eq!(routes.stream(OWNER, "10.0.5.7", SECURE_PORT), None, "only the reply's port");
            assert!(routes.clears_verification(Some(OWNER), Some(OWNER), Some(generation)), "P2 C22: no port test");
            assert_eq!(routes.datagram_check(OWNER, SocketAddrV4::new(guest, port)), Ok(SocketAddrV4::new(guest, port)));
            // The pinned public literal on the reply's port is the same host.
            generation += 1;
            assert_eq!(routes.record_handoff(OWNER, host, port), Some(generation), "{port}");
            assert_eq!(routes.secure(OWNER), Some(Secure { ip: host, guest: host, port, generation }));
            assert!(routes.clears_verification(Some(OWNER), Some(OWNER), Some(generation)));
            // Any other host on the reply's port closes and revokes the station.
            assert_eq!(routes.record_handoff(OWNER, elsewhere, port), None);
            assert_eq!(routes.secure(OWNER), None);
            assert_eq!(routes.stream(OWNER, "203.0.114.21", port), None);
            assert!(!routes.clears_verification(Some(OWNER), Some(OWNER), Some(generation)));
            // A direct literal must be the pinned host itself.
            assert_eq!(routes.record_handoff(OWNER, guest, port), None);
            assert_eq!(routes.auth(OWNER), Some(host));
        }
        // P2 C22 (Ruling 890): port 0 and the auth port are the reply's own ports too.
        for port in [0, AUTH_PORT] {
            generation += 1;
            assert_eq!(routes.record_mapped_handoff(OWNER, guest, port), Some(generation), "{port}");
            assert_eq!(routes.secure(OWNER).unwrap().ip, host);
            generation += 1;
            assert_eq!(routes.record_handoff(OWNER, host, port), Some(generation), "{port}");
            assert!(routes.clears_verification(Some(OWNER), Some(OWNER), Some(generation)));
        }
        assert_eq!(routes.record_handoff(OWNER, Ipv4Addr::new(203, 0, 114, 21), 60001), None);
        assert_eq!(routes.record_handoff(OWNER, guest, 60001), None);
        assert_eq!(routes.record_handoff(OWNER, host, 60001), Some(generation + 1));
        let old = generation + 1;
        assert_eq!(routes.record_mapped_handoff(OWNER, guest, 60001), Some(old + 1));
        let mapped = routes.stream_url(OWNER, "https://10.0.5.7:60001/").unwrap();
        assert_eq!(mapped.pinned(Some(old)), None);
        assert_eq!(mapped.pinned(Some(old + 1)), Some(SocketAddrV4::new(host, 60001)));
        assert!(routes.clear(OWNER));
        let next = Ipv4Addr::new(203, 0, 114, 21);
        assert!(routes.publish(OWNER + 1, next, [next, Ipv4Addr::UNSPECIFIED]));
        assert_eq!(routes.record_mapped_handoff(OWNER, guest, 60001), None);
        assert_eq!(routes.record_handoff(OWNER + 1, host, 60001), None);
        assert_eq!(routes.record_mapped_handoff(OWNER + 1, guest, 60001), Some(1));
        assert_eq!(routes.secure(OWNER + 1).unwrap().ip, next);
    }

    #[test]
    fn the_pinned_host_is_pandos_own_on_every_port() {
        let routes = PandoRoutes::new();
        let guest = Ipv4Addr::LOCALHOST;
        assert!(routes.publish(OWNER, AUTH, [AUTH, Ipv4Addr::UNSPECIFIED]));
        let check = || {
            for port in [AUTH_PORT, 60001, 10025] {
                assert!(routes.datagram(OWNER, SocketAddrV4::new(AUTH, port)).is_some(), "{port}");
            }
            let addr = SocketAddrV4::new(guest, 60001);
            assert_eq!(routes.datagram(OWNER, addr), Some(addr));
        };
        check();
        assert_eq!(routes.record_mapped_handoff(OWNER, guest, 60001), Some(1));
        check();
        assert_eq!(routes.record_mapped_handoff(OWNER, guest, AUTH_PORT), Some(2));
        check();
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
        let first = Secure { ip: SECURE, guest: SECURE, port: 4433, generation: 5 };
        assert_eq!(routes.secure(OWNER), Some(first));
        assert_eq!(routes.class(OWNER), Some(StationClass::Public));
        // The same generation keeps its first answer.
        assert!(!routes.record_secure(OWNER, Ipv4Addr::new(192, 168, 0, 2), 9000, 5));
        assert_eq!(routes.secure(OWNER), Some(first));
        // A new generation replaces it, with its class.
        assert!(routes.record_secure(OWNER, Ipv4Addr::new(192, 168, 0, 2), 9000, 6));
        assert_eq!(routes.secure(OWNER), Some(Secure { ip: Ipv4Addr::new(192, 168, 0, 2), guest: Ipv4Addr::new(192, 168, 0, 2), port: 9000, generation: 6 }));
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

    /// P2 C21 (operator 2026-12-27): the game's own datagrams pass unchanged during the visit,
    /// to any number of peers with no admission, across Secure handoffs (also a failed one), and
    /// end only with the visit (park or switch).
    #[test]
    fn the_games_own_datagrams_pass_across_handoffs_and_end_with_the_visit() {
        let at = |ip, port| SocketAddrV4::new(ip, port);
        let routes = PandoRoutes::new();
        assert_eq!(routes.datagram_check(OWNER, at(peer(1), 7000)), Err(DatagramMiss::Visit), "no visit");
        assert!(routes.publish(OWNER, AUTH, [NAT1, Ipv4Addr::UNSPECIFIED]));
        for (ip, port) in [(NAT1, 0), (Ipv4Addr::UNSPECIFIED, 10025)] {
            assert_eq!(routes.datagram_check(OWNER, at(ip, port)), Err(DatagramMiss::Address), "{ip}:{port}");
        }
        for owner in [0, EDITING, OWNER + 1] {
            assert_eq!(routes.datagram_check(owner, at(peer(1), 7000)), Err(DatagramMiss::Visit));
        }
        let all = |routes: &PandoRoutes| {
            for i in 1..=200 { assert_eq!(routes.datagram(OWNER, at(peer(i), 7000)), Some(at(peer(i), 7000)), "{i}"); }
            for ip in [NAT1, AUTH, Ipv4Addr::new(192, 168, 4, 9), Ipv4Addr::BROADCAST] {
                assert_eq!(routes.datagram(OWNER, at(ip, 3000)), Some(at(ip, 3000)), "{ip}");
            }
        };
        all(&routes);
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), Some(1));
        all(&routes);
        // A second handoff mid-visit (matchmaking or a match) interrupts nothing.
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), Some(2));
        all(&routes);
        assert_eq!(routes.record_handoff(OWNER, Ipv4Addr::BROADCAST, 4433), None);
        all(&routes);
        assert!(routes.clear(OWNER));
        assert_eq!(routes.datagram_check(OWNER, at(peer(1), 7000)), Err(DatagramMiss::Visit), "withdrawn visit");
        assert_eq!(routes.datagram_check(OWNER, at(NAT1, 10025)), Err(DatagramMiss::Visit));
    }

    #[test]
    fn a_game_datagram_sharing_a_service_address_stays_on_its_own_transport() {
        use super::super::{visit_routes, Addresses, AUTH_NAME};
        let retail_ip = Ipv4Addr::new(198, 51, 101, 9);
        let pinned_ip = Ipv4Addr::new(203, 0, 114, 20);
        let mut retail = Addresses::default();
        retail.push(retail_ip);
        let mut pando = Addresses::default();
        pando.push(pinned_ip);
        let routes = PandoRoutes::new();
        assert!(routes.publish_visit(OWNER, visit_routes(&retail, &pando).unwrap()));
        let alias = SocketAddrV4::new(Ipv4Addr::new(10, 0, 5, 7), 60002);
        let game = SocketAddrV4::new(retail_ip, 7000);
        let generation = routes.record_mapped_handoff(OWNER, *alias.ip(), alias.port()).unwrap();
        assert_eq!(routes.station_name(OWNER, AUTH_NAME.to_bytes()), Some(pinned_ip));
        // Ruling 946 B: one Pando address → the secondary is the made-up alias, never the primary.
        assert_eq!(routes.nat(OWNER, 1), Some(super::super::NAT_ALIAS));
        assert_eq!(routes.stream_url(OWNER, "https://10.0.5.7:60002/").unwrap().pinned(Some(generation)),
                   Some(SocketAddrV4::new(pinned_ip, alias.port())));
        assert_eq!(routes.stream(OWNER, "198.51.101.9", 7000), None);
        assert_eq!([routes.datagram(OWNER, game), routes.datagram(OWNER, alias)], [Some(game), Some(alias)]);
        assert!(routes.clear(OWNER));
        assert_eq!([routes.datagram(OWNER, game), routes.datagram(OWNER, alias)], [None, None]);
    }

    #[test]
    fn reparsing_a_kept_literal_never_makes_it_a_route() {
        let routes = published();
        let literal = Ipv4Addr::new(203, 0, 114, 42);
        assert!(super::super::global_unicast(literal));
        let check = |owner| {
            assert_eq!(routes.convert(owner, literal), Conversion::Refused);
            assert_eq!(routes.stream(owner, "203.0.114.42", 7000), None);
        };
        check(OWNER);
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), Some(1));
        check(OWNER);
        assert_eq!(routes.record_handoff(OWNER, literal, 60001), None);
        check(OWNER);
        assert_eq!(routes.stream(OWNER, "203.0.114.42", 60001), None);
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), Some(2));
        check(OWNER);
        assert!(routes.clear(OWNER));
        assert!(routes.publish(OWNER + 1, AUTH, [NAT1, NAT2]));
        assert_eq!(routes.record_handoff(OWNER + 1, AUTH, 60001), Some(1));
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
        assert!(routes.record_secure(OWNER, SECURE, 4433, 2));
        assert_eq!(routes.convert(OWNER, SECURE), Conversion::Route(SECURE));
        assert_eq!(routes.convert(OWNER, peer(1)), Conversion::Refused, "the game's own literal, not a route");
        assert_eq!(routes.convert(OWNER, Ipv4Addr::BROADCAST), Conversion::Refused);
        assert_eq!(routes.convert(OWNER, Ipv4Addr::UNSPECIFIED), Conversion::Refused);
    }
    #[test]
    fn a_named_secure_station_reaches_only_the_current_visits_pinned_endpoint() {
        let routes = PandoRoutes::new();
        assert!(routes.publish(OWNER, AUTH, [NAT1, NAT2]));
        let generation = routes.record_handoff(OWNER, AUTH, 12345).unwrap();
        for name in ["s.nintendo.net", "nintendo.com", "s.nintendowifi.net", "s.nintendo.co.jp"] {
            let text = format!("prudps:/address={name};port=12345");
            let (endpoint, _, _) = super::super::secure_endpoint(None, Some(text.as_bytes()), |host| routes.station_name(OWNER, host)).unwrap();
            assert_eq!(endpoint, SocketAddrV4::new(AUTH, 12345));
            assert_eq!(routes.station_name(OWNER, name.as_bytes()), Some(AUTH));
            let stream = routes.stream(OWNER, name, 12345).unwrap();
            assert_eq!(stream.address, SocketAddrV4::new(AUTH, 12345));
            assert_eq!(stream.station, generation);
            assert_eq!(routes.stream_url(OWNER, &format!("https://{name}:12345/")), Some(stream));
            assert!(routes.stream(OWNER, name, 54321).is_none());
        }
        assert!(routes.station_name(OWNER, b"notnintendo.net").is_none());
        assert!(routes.clear(OWNER));
        assert!(routes.stream(OWNER, "s.nintendo.net", 12345).is_none());
    }

    #[test]
    fn the_station_parser_uses_the_owning_visits_pinned_address() {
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
                                  b"pandoproject.net", b"nintendo.net.example", b"203.0.113.10"];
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
        // Stop the second hook after its CAS. No station until it finishes; datagrams go on.
        let next = routes.begin_station(routes.revision.load(Acquire), 2).unwrap();
        assert_eq!(routes.secure(OWNER), None);
        assert_eq!(routes.class(OWNER), None);
        assert!(routes.datagram(OWNER, SocketAddrV4::new(peer(1), 7000)).is_some());
        assert!(routes.clear(OWNER));
        assert!(!routes.publish(OWNER + 1, AUTH, [NAT1, NAT2]));
        assert!(!routes.finish_station(OWNER, next, peer(2), 4433, false));
        assert!(routes.publish(OWNER + 1, AUTH, [NAT1, NAT2]));
        assert_eq!(routes.secure(OWNER + 1), None);
        assert_eq!(routes.class(OWNER + 1), None);
    }

    #[test]
    fn each_handoff_is_the_next_generation_of_its_visit_only() {
        let routes = PandoRoutes::new();
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), None, "no visit");
        assert!(routes.publish(OWNER, AUTH, [NAT1, NAT2]));
        assert_eq!(routes.record_handoff(OWNER + 1, AUTH, 60001), None, "another visit");
        assert_eq!(routes.record_handoff(OWNER, SECURE, 0), None);
        assert_eq!(routes.record_handoff(OWNER, Ipv4Addr::BROADCAST, 4433), None);
        assert_eq!(routes.secure(OWNER), None, "a failed handoff leaves nothing");
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), Some(1));
        // A later handoff replaces the station; the game's datagrams go on.
        let other = Ipv4Addr::new(192, 168, 0, 2);
        assert_eq!(routes.record_mapped_handoff(OWNER, other, 60001), Some(2));
        assert_eq!(routes.secure(OWNER), Some(Secure { ip: AUTH, guest: other, port: 60001, generation: 2 }));
        assert!(routes.datagram(OWNER, SocketAddrV4::new(peer(1), 7000)).is_some());
        // The next visit counts from 1 again and inherits nothing.
        assert!(routes.clear(OWNER));
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), None, "a cleared visit");
        assert!(routes.publish(OWNER + 1, AUTH, [NAT1, NAT2]));
        assert_eq!(routes.secure(OWNER + 1), None);
        assert_eq!(routes.record_handoff(OWNER + 1, AUTH, 60001), Some(1));
    }

    #[test]
    fn a_bad_replacement_revokes_the_station_only() {
        for (ip, port) in [(Ipv4Addr::UNSPECIFIED, 0), (SECURE, 0), (Ipv4Addr::BROADCAST, 4433)] {
            let routes = published();
            assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), Some(1));
            assert_eq!(routes.record_handoff(OWNER + 1, ip, port), None);
            assert!(routes.secure(OWNER).is_some());

            assert_eq!(routes.record_handoff(OWNER, ip, port), None);
            assert_eq!(routes.secure(OWNER), None);
            assert_eq!(routes.class(OWNER), None);
            assert!(routes.datagram(OWNER, SocketAddrV4::new(peer(1), 7000)).is_some(), "the game's own datagrams go on");
            assert_eq!(routes.convert(OWNER, peer(3)), Conversion::Refused);
            assert_eq!(routes.auth(OWNER), Some(AUTH));

            assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), Some(2));
            assert!(routes.datagram(OWNER, SocketAddrV4::new(peer(1), 7000)).is_some());
        }
    }

    #[test]
    fn the_last_handoff_generation_fails_closed_without_wrapping() {
        let routes = published();
        assert!(routes.record_secure(OWNER, SECURE, 4433, u32::MAX));
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), None);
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
        assert_eq!(routes.stream_ip(OWNER, "203.0.113.10", 60001), None, "before the handoff");
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), Some(1));
        assert_eq!(routes.stream_ip(OWNER, "203.0.113.10", 60001), Some(AUTH));
        assert_eq!(routes.stream_ip(OWNER + 1, "203.0.113.10", 60001), None, "another visit");
        for (host, port) in [("203.0.113.10", 4434), ("203.0.113.10", AUTH_PORT), ("203.0.113.21", 60001),
            ("203.0.113.010", 60001), (" 203.0.113.10", 60001)]
        {
            assert_eq!(routes.stream_ip(OWNER, host, port), None, "{host}:{port}");
        }
        // A later handoff replaces it; the old literal no longer maps.
        assert_eq!(routes.record_mapped_handoff(OWNER, Ipv4Addr::new(192, 168, 0, 2), 60001), Some(2));
        assert_eq!(routes.stream_ip(OWNER, "203.0.113.10", 60001), None);
        assert_eq!(routes.stream_ip(OWNER, "192.168.0.2", 60001), Some(AUTH));
        assert!(routes.clear(OWNER));
        assert_eq!(routes.stream_ip(OWNER, "192.168.0.2", 60001), None);
    }

    #[test]
    fn a_stream_url_connects_only_to_the_auth_route_or_the_current_secure_station() {
        let routes = published();
        let auth = format!("https://{}/v1/login", super::super::AUTH_NAME.to_str().unwrap());
        assert_eq!(routes.url_address(OWNER, &auth), Some(SocketAddrV4::new(AUTH, AUTH_PORT)));
        let explicit = format!("https://{}:443?x", super::super::AUTH_NAME.to_str().unwrap());
        assert_eq!(routes.url_address(OWNER, &explicit), Some(SocketAddrV4::new(AUTH, AUTH_PORT)));
        assert_eq!(routes.url_address(OWNER, "https://203.0.113.10:60001/"), None, "before the handoff");
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), Some(1));
        assert_eq!(routes.url_address(OWNER, "https://203.0.113.10:60001/"), Some(SocketAddrV4::new(AUTH, 60001)));
        for url in ["http://203.0.113.10:60001/", "https://203.0.113.10/", "https://203.0.113.10:x/",
            "https://203.0.113.21/", "https://pandoproject.net/", "203.0.113.10:60001", ""]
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
            // A Nintendo service name off the auth port is a Secure station lookup (C22 rv2).
            (&format!("https://{name}:80/"), StreamNote::Station),
            ("https://pandoproject.net/", StreamNote::Name),
            ("https://203.0.113.10:60001/", StreamNote::Station),
        ] {
            assert_eq!(routes.stream_check(OWNER, url), Err(class), "{url}");
            assert_eq!(routes.stream_url(OWNER, url), None, "{url}");
        }
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), Some(1));
        assert_eq!(routes.stream_check(OWNER, "https://203.0.113.10:60001/").map(|s| s.station), Ok(1));
    }

    #[test]
    fn a_secure_stream_holds_only_the_generation_its_websocket_pinned() {
        let routes = published();
        let url = "https://203.0.113.10:60001/";
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), Some(1));
        // Run start pins the station its URL names.
        let start = routes.stream_url(OWNER, url).unwrap();
        assert_eq!(start, Stream { address: SocketAddrV4::new(AUTH, 60001), station: 1 });
        let pinned = Some(start.station);
        // Parse and connect in the same generation pass.
        assert_eq!(routes.stream(OWNER, "203.0.113.10", 60001).unwrap().pinned(pinned), Some(start.address));
        assert_eq!(routes.stream_url(OWNER, url).unwrap().pinned(None), None, "nothing pinned");
        // The auth role never satisfies a Secure pin, nor the reverse.
        let auth = routes.stream(OWNER, super::super::AUTH_NAME.to_str().unwrap(), AUTH_PORT).unwrap();
        assert_eq!(auth.station, AUTH_STREAM);
        assert_eq!(auth.pinned(pinned), None);
        assert_eq!(start.pinned(Some(AUTH_STREAM)), None);
        // A repeat handoff to the same tuple is a new station: the pinned stream ends.
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), Some(2));
        assert_eq!(routes.stream_url(OWNER, url).unwrap().pinned(pinned), None);
        // A revoked station gives no stream at all.
        assert_eq!(routes.record_handoff(OWNER, SECURE, 0), None);
        assert_eq!(routes.stream_url(OWNER, url), None);
        // NAT, peers and other literals never stand in for the Secure literal.
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), Some(3));
        for host in ["203.0.113.11", "203.0.113.20", "10.0.0.1"] {
            assert_eq!(routes.stream(OWNER, host, 60001), None, "{host}");
        }
        assert_eq!(routes.stream(OWNER, &peer(1).to_string(), 60001), None);
    }

    #[test]
    fn only_this_visits_websocket_on_its_current_station_clears_verification() {
        let routes = published();
        let visit = Some(OWNER);
        // The auth stream of this visit's own WebSocket.
        assert!(routes.clears_verification(visit, visit, Some(AUTH_STREAM)));
        // No Secure station yet: a Secure pin has nothing current to match.
        assert!(!routes.clears_verification(visit, visit, Some(1)));
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), Some(1));
        assert!(routes.clears_verification(visit, visit, Some(1)));
        assert!(routes.clears_verification(visit, visit, Some(AUTH_STREAM)), "auth stays current");
        // A repeated handoff (even to the same tuple) makes the old pin stale.
        assert_eq!(routes.record_handoff(OWNER, AUTH, 60001), Some(2));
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

    /// P2 C21: a second Secure handoff mid-visit (matchmaking or a match) moves only the Secure
    /// stream's pin (C19 unchanged); opponents' datagrams carry on both ways without a pause.
    #[test]
    fn a_second_secure_handoff_moves_the_stream_pin_and_never_the_opponents() {
        let routes = PandoRoutes::new();
        let guest = Ipv4Addr::new(10, 0, 5, 7);
        let foes = [Ipv4Addr::new(198, 51, 101, 7), Ipv4Addr::new(192, 168, 4, 9), Ipv4Addr::new(100, 64, 1, 2)];
        let at = |ip, port| SocketAddrV4::new(ip, port);
        assert!(routes.publish(OWNER, AUTH, [AUTH, Ipv4Addr::UNSPECIFIED]));
        let first = routes.record_mapped_handoff(OWNER, guest, 60002).unwrap();
        let stream = routes.stream_url(OWNER, "https://10.0.5.7:60002/").unwrap();
        for foe in foes { assert_eq!(routes.datagram(OWNER, at(foe, 3000)), Some(at(foe, 3000))); }
        let next = routes.record_mapped_handoff(OWNER, guest, 60002).unwrap();
        assert_ne!(next, first);
        assert_eq!(stream.pinned(Some(first)), Some(SocketAddrV4::new(AUTH, 60002)), "pins are per generation");
        assert_eq!(routes.stream_url(OWNER, "https://10.0.5.7:60002/").unwrap().pinned(Some(first)), None);
        for foe in foes {
            for port in [1, 3000, 49152, u16::MAX] { assert_eq!(routes.datagram(OWNER, at(foe, port)), Some(at(foe, port))); }
        }
        // Game UDP to the same tuple is independent of the stream pin. Parking ends both.
        assert_eq!(routes.datagram_check(OWNER, at(guest, 60002)), Ok(at(guest, 60002)));
        assert!(routes.clear(OWNER));
        for foe in foes { assert_eq!(routes.datagram_check(OWNER, at(foe, 3000)), Err(DatagramMiss::Visit)); }
    }
    /// P2 C20b: every check that closes a Secure handoff gives its own class, and every class but
    /// `Visit` and `Busy` revokes the previous station. Nothing here carries an address.
    #[test]
    fn each_table_check_that_closes_a_secure_handoff_has_its_own_class() {
        let routes = PandoRoutes::new();
        let host = Ipv4Addr::new(203, 0, 114, 20);
        let guest = Ipv4Addr::new(10, 0, 5, 7);
        assert_eq!(routes.record_mapped_handoff_checked(OWNER, guest, 60002), Err(HandoffMiss::Visit), "no visit");
        assert!(routes.publish(OWNER, host, [host, Ipv4Addr::UNSPECIFIED]));
        assert_eq!(routes.record_mapped_handoff_checked(OWNER + 1, guest, 60002), Err(HandoffMiss::Visit));
        let mut generation = 0;
        let mut take = |routes: &PandoRoutes| {
            generation += 1;
            assert_eq!(routes.record_mapped_handoff_checked(OWNER, guest, 60002), Ok(generation));
        };
        for (mapped, ip, port, miss) in [
            (false, Ipv4Addr::new(203, 0, 114, 21), 60002, HandoffMiss::Host),
            (false, Ipv4Addr::new(203, 0, 114, 21), SECURE_PORT, HandoffMiss::Host),
            (false, guest, 60002, HandoffMiss::Host),
        ] {
            take(&routes);
            let got = if mapped { routes.record_mapped_handoff_checked(OWNER, ip, port) }
                else { routes.record_handoff_checked(OWNER, ip, port) };
            assert_eq!(got, Err(miss), "{mapped} {ip}:{port}");
            assert_eq!(routes.secure(OWNER), None, "{miss:?} revokes");
        }
        // A write in flight: nothing changes and the class is Busy.
        take(&routes);
        let held = routes.begin_station(routes.revision.load(Acquire), generation + 1).unwrap();
        assert_eq!(routes.record_mapped_handoff_checked(OWNER, guest, 60002), Err(HandoffMiss::Busy));
        assert!(routes.finish_station(OWNER, held, guest, 60002, true));
        assert!(!routes.revoke_handoff(OWNER, generation));
        assert_eq!(routes.secure(OWNER).unwrap().generation, generation + 1);
        assert!(routes.revoke_handoff(OWNER, generation + 1));
        assert_eq!(routes.secure(OWNER), None);
        // No auth route: a table whose auth field was never set (only reachable mid-clear).
        assert!(routes.clear(OWNER));
        let bare = PandoRoutes::new();
        bare.owner.store(OWNER, Release);
        assert_eq!(bare.record_mapped_handoff_checked(OWNER, guest, 60002), Err(HandoffMiss::AuthRoute));
        // The last generation is never passed.
        let last = PandoRoutes::new();
        assert!(last.publish(OWNER, host, [host, Ipv4Addr::UNSPECIFIED]));
        last.revision.store((u64::from(u32::MAX) << 32) | 2, Release);
        assert_eq!(last.record_handoff_checked(OWNER, host, SECURE_PORT), Err(HandoffMiss::Exhausted));
        // Exhaustion of the low revision word also ends any existing station.
        let exhausted = PandoRoutes::new();
        assert!(exhausted.publish(OWNER, host, [host; 2]));
        assert!(exhausted.record_mapped_handoff(OWNER, guest, 60002).is_some());
        exhausted.revision.store((1u64 << 32) | u64::from(u32::MAX - 1), Release);
        assert_eq!(exhausted.record_handoff_checked(OWNER, host, 60002), Err(HandoffMiss::Exhausted));
        assert_eq!(exhausted.secure(OWNER), None);
        // Every class has its own line, none with a digit, a dot or a colon.
        let lines: Vec<_> = [HandoffMiss::Visit, HandoffMiss::AuthRoute, HandoffMiss::Host, HandoffMiss::Busy,
            HandoffMiss::Exhausted]
            .map(|miss| super::super::visit::StreamNote::handoff_miss(miss).line()).into();
        for (i, line) in lines.iter().enumerate() {
            assert!(!lines[..i].contains(line), "{line}");
            assert!(!line.bytes().any(|b| b.is_ascii_digit()) && !line.contains('.') && !line.contains(':'));
        }
    }

    /// P2 C22 (Ruling 890, C20 boot G1): the title's own fallback hands over the pinned auth
    /// address on the auth port (Pando's Secure service shares that listener). Identity is the
    /// only test: the station is recorded, its literal WebSocket resolves to the pinned host on
    /// that port, and its TLS is handled as the auth stream's. Red at 17e10be (`AuthPort`).
    #[test]
    fn the_pinned_host_on_any_port_is_the_secure_station() {
        let routes = PandoRoutes::new();
        assert!(routes.publish(OWNER, AUTH, [NAT1, NAT2]));
        assert_eq!(routes.record_handoff_checked(OWNER, AUTH, AUTH_PORT), Ok(1));
        let literal = AUTH.to_string();
        let stream = routes.stream(OWNER, &literal, AUTH_PORT).unwrap();
        assert_eq!(stream, Stream { address: SocketAddrV4::new(AUTH, AUTH_PORT), station: 1 });
        assert!(routes.clears_verification(Some(OWNER), Some(OWNER), Some(1)));
        // A local literal on any port maps to the pinned host; port 0 is the reply's own value.
        let guest = Ipv4Addr::new(10, 0, 5, 7);
        for (generation, port) in [(2, 0), (3, AUTH_PORT), (4, 60002)] {
            assert_eq!(routes.record_mapped_handoff_checked(OWNER, guest, port), Ok(generation));
            assert_eq!(routes.secure(OWNER).unwrap().ip, AUTH);
            assert!(routes.clears_verification(Some(OWNER), Some(OWNER), Some(generation)));
        }
        // Identity still holds: another public host is never the station.
        assert_eq!(routes.record_handoff_checked(OWNER, SECURE, AUTH_PORT), Err(HandoffMiss::Host));
        assert_eq!(routes.secure(OWNER), None);
    }

    /// P2 C22 (reference row 8): the NAT check's observed external address and port mappings
    /// belong to the visit: learned only from its NAT addresses, read only by it, cleared with it.
    #[test]
    fn the_observed_external_address_is_the_visits_own_and_ends_with_it() {
        let routes = PandoRoutes::new();
        let seen = SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, 9), 61234);
        assert!(!routes.observe_nat(OWNER, NAT1, 50001, seen), "no visit");
        assert!(routes.publish(OWNER, AUTH, [NAT1, NAT2]));
        assert_eq!(routes.external(OWNER), None);
        assert!(!routes.observe_nat(OWNER, SECURE, 50001, seen), "not a NAT address of the visit");
        assert!(!routes.observe_nat(OWNER + 1, NAT1, 50001, seen), "another visit");
        assert_eq!(routes.external(OWNER), None);
        assert!(routes.observe_nat(OWNER, NAT1, 50001, seen));
        assert!(routes.observe_nat(OWNER, NAT2, 50002, SocketAddrV4::new(*seen.ip(), 50002)));
        assert_eq!(routes.external(OWNER), Some(*seen.ip()));
        assert_eq!(routes.external(OWNER + 1), None);
        assert_eq!(routes.external_port(OWNER, 50001), Some(61234));
        assert_eq!(routes.external_port(OWNER, 50002), Some(50002));
        assert_eq!(routes.external_port(OWNER, 50003), None);
        // A later reply for the same local port replaces its mapping; extra ports beyond the
        // table are not kept, and the address is still learned.
        assert!(routes.observe_nat(OWNER, NAT1, 50001, SocketAddrV4::new(*seen.ip(), 61000)));
        assert_eq!(routes.external_port(OWNER, 50001), Some(61000));
        // ADDENDUM 16:59Z: each NAT start probes from a new local port; with neither the same port
        // nor a free slot the OLDEST mapping is overwritten, so the newest one is always kept.
        for local in 50003..50010 { assert!(routes.observe_nat(OWNER, NAT1, local, seen)); }
        assert_eq!(routes.external_port(OWNER, 50009), Some(seen.port()), "the newest port is kept");
        for gone in [50001, 50002, 50003, 50004, 50005] { assert_eq!(routes.external_port(OWNER, gone), None, "{gone}"); }
        for kept in [50006, 50007, 50008] { assert_eq!(routes.external_port(OWNER, kept), Some(seen.port()), "{kept}"); }
        assert!(routes.clear(OWNER));
        assert!(routes.publish(OWNER + 1, AUTH, [NAT1, NAT2]));
        assert_eq!(routes.external(OWNER + 1), None, "a new visit starts with nothing observed");
        assert_eq!(routes.external_port(OWNER + 1, 50001), None);
    }

    /// Ruling 946 B, send only: a datagram to the made-up secondary goes to the primary NAT
    /// server on the SAME port (10025 stays 10025, 10125 stays 10125); everything else is
    /// unchanged; the alias is never sent as a destination.
    #[test]
    fn the_nat_alias_is_carried_to_the_primary_nat_server_on_the_same_port() {
        use super::super::NAT_ALIAS;
        let at = |ip, port| SocketAddrV4::new(ip, port);
        let routes = PandoRoutes::new();
        assert_eq!(routes.outbound_check(OWNER, at(NAT_ALIAS, 10025)), Err(DatagramMiss::Visit), "no visit");
        assert!(routes.publish(OWNER, AUTH, [NAT1, NAT_ALIAS]));
        for port in [10025, 10125] {
            assert_eq!(routes.outbound_check(OWNER, at(NAT_ALIAS, port)), Ok(at(NAT1, port)));
        }
        // Every other destination, the primary included, is the game's own and unchanged.
        for to in [at(NAT1, 10025), at(NAT1, 10125), at(AUTH, 7000), at(Ipv4Addr::new(198, 51, 100, 4), 7000)] {
            assert_eq!(routes.outbound_check(OWNER, to), Ok(to));
        }
        assert_eq!(routes.outbound_check(OWNER + 1, at(NAT_ALIAS, 10025)), Err(DatagramMiss::Visit), "another visit");
        assert_eq!(routes.outbound_check(OWNER, at(NAT_ALIAS, 0)), Err(DatagramMiss::Address));
        // Replies come from the primary server, which is one of the visit's NAT addresses.
        let seen = at(Ipv4Addr::new(198, 51, 100, 9), 61234);
        assert!(routes.observe_nat(OWNER, NAT1, 50001, seen));
        assert!(!routes.observe_nat(OWNER, Ipv4Addr::new(198, 51, 100, 77), 50001, seen), "not a NAT address");
        // The alias never leaves the console, so nothing real answers from it.
        assert!(!routes.observe_nat(OWNER, NAT_ALIAS, 50002, seen), "the alias is no reply source");
        assert!(routes.clear(OWNER));
        assert_eq!(routes.outbound_check(OWNER, at(NAT_ALIAS, 10025)), Err(DatagramMiss::Visit), "withdrawn");
    }

    /// Ruling 946 B: a visit with a real second Pando address never translates, and a visit
    /// without a primary route never sends to the alias.
    #[test]
    fn the_alias_is_never_sent_without_a_primary_route_or_beside_a_real_second_address() {
        use super::super::NAT_ALIAS;
        let at = |ip, port| SocketAddrV4::new(ip, port);
        let real = PandoRoutes::new();
        assert!(real.publish(OWNER, AUTH, [NAT1, NAT2]));
        assert_eq!(real.outbound_check(OWNER, at(NAT2, 10025)), Ok(at(NAT2, 10025)));
        assert_eq!(real.outbound_check(OWNER, at(NAT_ALIAS, 10025)), Err(DatagramMiss::Address));
        let alone = PandoRoutes::new();
        assert!(alone.publish(OWNER, AUTH, [Ipv4Addr::UNSPECIFIED, NAT_ALIAS]));
        assert_eq!(alone.outbound_check(OWNER, at(NAT_ALIAS, 10025)), Err(DatagramMiss::Address));
    }
}
