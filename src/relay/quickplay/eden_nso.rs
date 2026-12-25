//! Destination rules for the fixed LAN companion. The editor constructs these from
//! its private deployment record. The selector's enabled-services file is never a route.
pub mod seat;
pub mod descriptor;

use super::service::{BoundService, ServiceId};
use std::{
    ffi::CString,
    io,
    net::{Ipv4Addr, SocketAddrV4},
};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Auth,
    Secure,
    NatPrimary,
    NatSecondary,
}

impl Role {
    fn stream(self) -> bool {
        matches!(self, Self::Auth | Self::Secure)
    }
}

pub struct Destination {
    pub role: Role,
    /// Exact guest name after NSD substitution.
    pub name: Box<str>,
    /// Port requested by the title, before the fixture's port redirect.
    pub guest_port: u16,
    pub listener: SocketAddrV4,
    pub tls_name: Option<CString>,
}

pub struct Routes {
    leaf_digest: Option<[u8; 32]>,
    owner: BoundService,
    entries: Box<[Destination]>,
    allowed_peers: Box<[Ipv4Addr]>,
}

/// The Result `nn::nsd::ResolveEx` returns for a name this visit does not
/// map: NSD module 141 with a non-zero description. The title's wrapper
/// reports only the description (bits 9..22), and curl restores its input
/// host only when that is non-zero; a bare `1` (description 0) reads as
/// success and leaves curl an empty host.
#[cfg(any(test, target_os = "switch"))]
pub(crate) const NSD_MISS: u32 = 141 | (1 << 9);

/// Several retail ResolveEx callers consume the output without testing the Result.
#[cfg(any(test, target_os = "switch"))]
pub(crate) fn nsd_miss(out: &mut [u8; 256]) -> u32 {
    out.fill(0);
    NSD_MISS
}

/// What the hooked station-address conversion (Main+0x1bed38) does with a
/// string that is not one of this visit's stream routes. The game's own
/// conversion succeeds only for an IPv4 literal, so a name never reaches this
/// choice: it stays refused and falls to the GetAddrInfo fence.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Literals {
    /// Refuse every literal. This was the only rule up to e564f79b.
    Refuse,
    /// Keep the game's result for every literal, as the stock title does. A
    /// private-range variant was removed with Ruling 502 (2026-12-20).
    Any,
}

/// The one switch for the rule above. The operator chose `Any` on 2026-12-18
/// (docs/DECISIONS.md): refusing literals was the name resolver's default
/// branch, never a recorded restriction. A conversion is not a connection:
/// Connect, the curl connect, SendTo and both resolvers decide on their own.
pub const STATION_LITERALS: Literals = Literals::Any;

impl Literals {
    /// Whether the game's own literal is kept; no rule looks at the address any more.
    pub fn keeps(self) -> bool {
        self == Self::Any
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[cfg_attr(test, derive(Debug))]
pub enum Conversion {
    /// A stream route's name or listener literal: report its listener.
    Route(Ipv4Addr),
    /// A literal the rule keeps: leave the game's own result untouched.
    Native,
    Refused,
}

/// `route` is the visit's answer for the string (`Admitted::stream_address`).
/// `native` is the game's own result, present only when its conversion succeeded.
pub fn station_conversion(policy: Literals, route: Option<Ipv4Addr>, native: Option<Ipv4Addr>) -> Conversion {
    match (route, native) {
        (Some(listener), _) => Conversion::Route(listener),
        (None, Some(_)) if policy.keeps() => Conversion::Native,
        _ => Conversion::Refused,
    }
}

/// The IPv4 literal the title holds after `conversion`: its own result, or a
/// route answer equal to it (a peer seat on the listeners' machine). A name
/// has no native result and so no literal.
pub fn kept_literal(conversion: Conversion, native: Option<Ipv4Addr>) -> Option<Ipv4Addr> {
    match conversion {
        Conversion::Native => native,
        Conversion::Route(listener) => native.filter(|literal| *literal == listener),
        Conversion::Refused => None,
    }
}

/// The host and port of an `https://` WebSocket URL (port 443 when absent). Any other
/// scheme or a non-numeric port gives None.
pub fn https_authority(url: &str) -> Option<(&str, u16)> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    match authority.rsplit_once(':') {
        Some((host, port)) if port.bytes().all(|b| b.is_ascii_digit()) => Some((host, port.parse::<u16>().ok()?)),
        Some(_) => None,
        None => Some((authority, 443)),
    }
}

fn dns_name(name: &str) -> &str {
    name.strip_suffix('.').unwrap_or(name)
}

fn valid_name(name: &str) -> bool {
    let name = dns_name(name);
    !name.is_empty()
        && name.len() <= 253
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

/// The only NSD substitution in the explicit fixture is one "-%." region
/// marker. Compare against an exact provisioned name without allocating in a hook.
pub(crate) fn matches_name(query: &str, configured: &str) -> bool {
    let query = dns_name(query);
    let configured = dns_name(configured);
    if let Some((prefix, suffix)) = query.split_once("-%.") {
        let Some((before, rest)) = configured.split_at_checked(prefix.len()) else {
            return false;
        };
        let Some((region, after)) = rest.split_at_checked(5) else {
            return false;
        };
        before.eq_ignore_ascii_case(prefix)
            && region.eq_ignore_ascii_case("-lp1.")
            && after.eq_ignore_ascii_case(suffix)
    } else {
        query.eq_ignore_ascii_case(configured)
    }
}

impl Routes {
    pub fn new(
        owner: BoundService,
        entries: Box<[Destination]>,
        allowed_peers: Box<[Ipv4Addr]>,
    ) -> io::Result<Self> {
        if owner.service != ServiceId::EdenNso {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        for (index, entry) in entries.iter().enumerate() {
            let good_identity = match &entry.tls_name {
                Some(tls) => entry.role.stream() && tls.to_str().is_ok_and(valid_name),
                None => !entry.role.stream(),
            };
            if !good_identity
                || !valid_name(&entry.name)
                || entry.guest_port == 0
                || entry.listener.port() == 0
                // Any unicast listener, private range or not (Ruling 502).
                || !crate::relay::unicast(*entry.listener.ip())
            {
                return Err(io::ErrorKind::InvalidData.into());
            }
            // Resolver returns an IP without a role. Connect/send must still be able
            // to distinguish the role and its actual listener from the numeric tuple.
            for earlier in &entries[..index] {
                let same_name = dns_name(&earlier.name).eq_ignore_ascii_case(dns_name(&entry.name));
                if earlier.role == entry.role
                    && entry.role.stream()
                    && (entry.listener != earlier.listener || entry.tls_name != earlier.tls_name)
                {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if same_name && earlier.listener.ip() != entry.listener.ip() {
                    return Err(io::ErrorKind::InvalidData.into());
                }
                if (entry.role.stream() == earlier.role.stream()
                    && entry.listener.ip() == earlier.listener.ip()
                    && entry.guest_port == earlier.guest_port
                    && (entry.role != earlier.role || entry.listener != earlier.listener))
                    || (entry.role.stream() == earlier.role.stream()
                        && entry.role != earlier.role
                        && entry.listener == earlier.listener)
                {
                    return Err(io::ErrorKind::InvalidData.into());
                }
            }
        }
        for role in [
            Role::Auth,
            Role::Secure,
            Role::NatPrimary,
            Role::NatSecondary,
        ] {
            if !entries.iter().any(|entry| entry.role == role) {
                return Err(io::ErrorKind::InvalidData.into());
            }
        }
        #[cfg(any(test, target_os = "switch"))]
        for entry in &entries {
            if !entry.listener.ip().is_private() {
                crate::net_state::widened(crate::net_state::Wide::Host);
            }
        }
        Ok(Self {
            leaf_digest: None,
            owner,
            entries,
            allowed_peers,
        })
    }

    fn resolve(&self, current: BoundService, name: &str) -> Option<std::net::Ipv4Addr> {
        if current != self.owner {
            return None;
        }
        self.entries
            .iter()
            .find(|entry| matches_name(name, &entry.name))
            .map(|entry| *entry.listener.ip())
    }

    /// Numeric connect/send authorization is separate from DNS. A successful name
    /// lookup never authorizes a different port, stream role or service visit.
    fn redirect(
        &self,
        current: BoundService,
        role: Role,
        target: SocketAddrV4,
    ) -> Option<SocketAddrV4> {
        if current != self.owner {
            return None;
        }
        self.entries
            .iter()
            .find(|entry| {
                entry.role == role
                    && entry.listener.ip() == target.ip()
                    && entry.guest_port == target.port()
            })
            .map(|entry| entry.listener)
    }
}

/// A prepared routing table exposes no socket. Admission owns the table and
/// only publishes it after both role handshakes complete in this selection.
pub struct Admitted {
    routes: Routes,
    anchor: std::sync::Arc<[u8]>,
    station: std::sync::atomic::AtomicU64,
    /// One flag per `routes.allowed_peers` entry, set by `matched`. Allocated
    /// with the visit, so the title's hook only stores into it.
    matched: Box<[std::sync::atomic::AtomicBool]>,
}

impl Routes {
    #[cfg(target_os = "switch")]
    pub(crate) fn leaf_pin(&self) -> Option<[u8; 32]> { self.leaf_digest }

    #[cfg(target_os = "switch")]
    pub(crate) fn owner(&self) -> BoundService {
        self.owner
    }

    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn verify_roles(
        self,
        anchor: std::sync::Arc<[u8]>,
        current: impl Fn() -> Option<BoundService>,
        mut handshake: impl FnMut(&Destination, &[u8]) -> io::Result<()>,
    ) -> io::Result<Admitted> {
        if anchor.is_empty() { return Err(io::ErrorKind::InvalidData.into()); }
        for role in [Role::Auth, Role::Secure] {
            if current() != Some(self.owner) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            let endpoint = self
                .entries
                .iter()
                .find(|entry| entry.role == role)
                .ok_or(io::ErrorKind::InvalidData)?;
            handshake(endpoint, &anchor)?;
        }
        if current() != Some(self.owner) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        let matched = self.allowed_peers.iter()
            .map(|_| std::sync::atomic::AtomicBool::new(false)).collect();
        Ok(Admitted {
            routes: self,
            anchor,
            station: std::sync::atomic::AtomicU64::new(0),
            matched,
        })
    }
}

impl Admitted {
    pub fn owner(&self) -> BoundService {
        self.routes.owner
    }

    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn auth_listener(&self) -> Option<SocketAddrV4> {
        self.routes.entries.iter().find(|e| e.role == Role::Auth).map(|e| e.listener)
    }

    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn leaf_digest(&self, current: BoundService, peer: SocketAddrV4) -> Option<[u8; 32]> {
        (self.owner() == current && self.routes.entries.iter()
            .any(|role| role.role.stream() && role.listener == peer))
            .then_some(self.routes.leaf_digest).flatten()
    }

    /// Both the pre-entry handshakes and the title callback use these same
    /// public CA bytes. An admitted stream requires the connected peer tuple.
    pub fn stream_anchor(&self, current: BoundService, peer: SocketAddrV4) -> Option<std::sync::Arc<[u8]>> {
        if self.owner() != current { return None; }
        self.routes.entries.iter().any(|entry| entry.role.stream() && entry.listener == peer)
            .then(|| std::sync::Arc::clone(&self.anchor))
    }

    /// curl's URL host may be the mapped guest alias or its numeric form.
    /// Select the provisioned certificate identity for that same listener only.
    pub fn verification_name(&self, current: BoundService, peer: SocketAddrV4, host: &str) -> Option<&std::ffi::CStr> {
        if self.owner() != current { return None; }
        let numeric = host.parse::<Ipv4Addr>().ok();
        self.routes.entries.iter().find(|entry| {
            entry.role.stream() && entry.listener == peer
                && (matches_name(host, &entry.name) || numeric.as_ref() == Some(peer.ip()))
        })?.tls_name.as_deref()
    }

    pub fn resolve(&self, current: BoundService, name: &str) -> Option<Ipv4Addr> {
        self.routes.resolve(current, name)
    }

    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn resolve_fqdn(&self, current: BoundService, query: &str, output: &mut [u8]) -> bool {
        let Some(entry) = self.routes.entries.iter().find(|e| self.owner() == current && matches_name(query, &e.name))
            else { return false };
        let name = dns_name(&entry.name).as_bytes();
        let Some(out) = output.get_mut(..=name.len()) else { return false };
        out[..name.len()].copy_from_slice(name);
        out[name.len()] = 0;
        true
    }

    pub fn resolve_role(&self, current: BoundService, role: Role, name: &str) -> Option<Ipv4Addr> {
        if current != self.routes.owner { return None; }
        self.routes.entries.iter()
            .find(|entry| entry.role == role && matches_name(name, &entry.name))
            .map(|entry| *entry.listener.ip())
    }

    /// At the Auth handoff the title has serialized the StationURL, but has
    /// not populated its numeric cache. The optional Uri is checked at curl.
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn auth_station_guest(&self, current: BoundService, station: &str) -> Option<SocketAddrV4> {
        let fields = station.strip_prefix("prudp:/address=")?;
        let (host, rest) = fields.split_once(";port=")?;
        let (port, tail) = rest.split_once(";stream=10;sid=1;type=2")?;
        if !tail.is_empty() && !tail.strip_prefix(";Uri=").is_some_and(|uri| !uri.contains(';')) {
            return None;
        }
        if !port.bytes().all(|byte| byte.is_ascii_digit()) { return None; }
        let port = port.parse::<u16>().ok()?;
        let ip = self.stream_address(current, host, Some(port))?;
        let guest = SocketAddrV4::new(ip, port);
        self.redirect(current, Role::Auth, guest).map(|_| guest)
    }

    fn station_key(role: Role, guest: SocketAddrV4) -> u64 {
        let kind = match role { Role::Auth => 1, Role::Secure => 2, _ => return 0 };
        kind << 48 | u64::from(guest.port()) << 32 | u64::from(u32::from(*guest.ip()))
    }

    /// Both guarded title callers pass the final StationURL just before
    /// the native connector copies it. A bad handoff revokes the old role.
    pub fn station_handoff(&self, current: BoundService, role: Role, guest: Option<SocketAddrV4>) {
        if self.owner() != current { return; }
        let value = guest.filter(|to| self.redirect(current, role, *to).is_some())
            .map_or(0, |to| Self::station_key(role, to));
        self.station.store(value, std::sync::atomic::Ordering::Release);
    }

    pub fn station_listener(&self, current: BoundService, guest: SocketAddrV4) -> Option<SocketAddrV4> {
        let value = self.station.load(std::sync::atomic::Ordering::Acquire);
        [Role::Auth, Role::Secure].into_iter().find(|role| Self::station_key(*role, guest) == value)
            .and_then(|role| self.redirect(current, role, guest))
    }

    /// Retail converts WSS to HTTPS before setting CURLOPT_URL. Check that
    /// final authority after the secure StationURL fallback and reparse.
    pub fn stream_url(&self, current: BoundService, url: &str) -> Option<SocketAddrV4> {
        let (host, port) = https_authority(url)?;
        self.stream_address(current, host, Some(port))
            .map(|ip| SocketAddrV4::new(ip, port))
    }

    /// NEX first parses the station address without a port. curl also supplies
    /// its requested port. Neither result is a permit to open a socket.
    pub fn stream_address(&self, current: BoundService, host: &str, port: Option<u16>) -> Option<Ipv4Addr> {
        if current != self.routes.owner { return None; }
        let numeric = host.parse::<Ipv4Addr>().ok();
        self.routes.entries.iter().find(|entry| {
            entry.role.stream() && port.is_none_or(|port| port == entry.guest_port)
                && (matches_name(host, &entry.name) || numeric.as_ref() == Some(entry.listener.ip()))
        }).map(|entry| *entry.listener.ip())
    }

    /// curl's numeric fast path. Only the validated WebSocket thread of this
    /// visit (`owner`) with its published station generation may resolve, and
    /// only the exact published Auth or Secure name and guest port. A worker
    /// thread has no owner and refuses.
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn curl_owner_ip(
        &self, current: BoundService, owner: bool, published: bool, host: &str, port: u16,
    ) -> Option<Ipv4Addr> {
        if !owner || !published { return None; }
        let ip = self.stream_address(current, host, Some(port))?;
        self.station_listener(current, SocketAddrV4::new(ip, port)).map(|_| ip)
    }

    /// Input is a numeric tuple from the game's fd. Reverse translation returns
    /// the guest tuple corresponding to the actual UDP source.
    ///
    /// A provisioned NAT row's (guest, listener) pair is translated. Any other
    /// non-zero port on a provisioned NAT listener address passes unchanged in
    /// both directions (operator Ruling 176, as on the gateway path): the
    /// title's NAT keepalive goes to that address on port 33334/33335. The
    /// address is the fence; no other address becomes reachable.
    ///
    /// Last, any non-zero port on a matched peer (`matched`) passes unchanged
    /// in both directions (operator Ruling 215). The NAT rules come first: a
    /// peer seat may run on the machine that hosts the NAT listeners.
    pub fn datagram(&self, current: BoundService, address: SocketAddrV4, inbound: bool) -> Option<SocketAddrV4> {
        if self.owner() != current { return None; }
        let mut result = None;
        for entry in self.routes.entries.iter().filter(|e| !e.role.stream()) {
            let guest = SocketAddrV4::new(*entry.listener.ip(), entry.guest_port);
            let (from, to) = if inbound { (entry.listener, guest) } else { (guest, entry.listener) };
            if from == address {
                if result.is_some_and(|other| other != to) { return None; }
                result = Some(to);
            }
        }
        result.or_else(|| {
            (address.port() != 0
                && self.routes.entries.iter()
                    .any(|e| !e.role.stream() && e.listener.ip() == address.ip()))
            .then_some(address)
        }).or_else(|| self.allows_peer(current, address).then_some(address))
    }

    pub fn redirect(
        &self,
        current: BoundService,
        role: Role,
        target: SocketAddrV4,
    ) -> Option<SocketAddrV4> {
        self.routes.redirect(current, role, target)
    }

    // Any address on this visit's peer list, private range or not (operator order 2026-12-20,
    // coordinator Ruling 502): the list and the StationURL match are the session check.
    fn peer_flag(&self, current: BoundService, peer: Ipv4Addr) -> Option<&std::sync::atomic::AtomicBool> {
        if current != self.routes.owner { return None; }
        let index = self.routes.allowed_peers.iter().position(|allowed| *allowed == peer)?;
        self.matched.get(index)
    }

    /// The service names a seat's matched peer only as StationURL text on the
    /// Secure stream (the session's stations for a joiner, the probe request
    /// for a host), which this plugin carries and does not parse. The title's
    /// station-address conversion (Main+0x1bed38) is where that address
    /// reaches this visit, so its hook calls this for each IPv4 literal the
    /// title keeps. Only an address on the provisioned peer list is
    /// recorded, with one relaxed store, and it stays for this visit: no port
    /// and no session end are visible at that point.
    pub fn matched(&self, current: BoundService, peer: Ipv4Addr) -> bool {
        let Some(flag) = self.peer_flag(current, peer) else { return false };
        flag.store(true, std::sync::atomic::Ordering::Relaxed);
        true
    }

    pub fn allows_peer(&self, current: BoundService, peer: SocketAddrV4) -> bool {
        let allowed = peer.port() != 0 && self.peer_flag(current, *peer.ip())
            .is_some_and(|flag| flag.load(std::sync::atomic::Ordering::Relaxed));
        #[cfg(any(test, target_os = "switch"))]
        if allowed && !peer.ip().is_private() {
            crate::net_state::widened(crate::net_state::Wide::Nso);
        }
        allowed
    }
}

#[cfg(test)]
pub(crate) mod tests;
