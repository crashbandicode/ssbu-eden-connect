//! Game-service transport for an explicitly selected OpenSmash Online visit.
//! The native client owns PRUDP, login, secure tickets, and the bytes sent on each stream.
use super::{official, Name, Nonce};
use crate::https::{json, Scratch, Visit};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddrV4},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU32, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub(crate) const GAME_SERVICE: Ipv4Addr = Ipv4Addr::new(10, 13, 0, 1);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
#[cfg(any(target_os = "switch", test))]
pub(crate) use identity::Install as RegionalInstall;

/// Reported by the scene owner at each native I/O boundary. Scene and admission
/// counters alone can also exist while the regular Online or rooms route owns them.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum OnlineMode {
    Nintendo,
    OfficialRooms(Visit),
    Internal(Visit),
    Closed,
}

pub struct InternalService {
    endpoint: SocketAddrV4,
    code: Scratch,
}

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

impl InternalService {
    /// The rig provisions this developer config separately from the official account store.
    /// No caller passes account credentials or chooses a DNS fallback.
    pub fn parse(config: &[u8]) -> io::Result<Self> {
        let field = |key| json::field(config, key)?.ok_or_else(invalid);
        if field("service")? != r#""opensmash-internal-v060""# {
            return Err(invalid());
        }
        let host = json::string(field("host")?.as_bytes())?;
        let ip: Ipv4Addr = std::str::from_utf8(host.bytes())
            .ok()
            .and_then(|s| s.parse().ok())
            .filter(Ipv4Addr::is_private)
            .ok_or_else(invalid)?;
        let port = field("port")?.parse::<u16>().map_err(|_| invalid())?;
        let code = json::string(field("code")?.as_bytes())?;
        if port == 0
            || code.bytes().is_empty()
            || code.bytes().len() > 32
            || code.bytes() == b"smash"
            || code.bytes().contains(&0)
        {
            return Err(invalid());
        }
        Ok(Self {
            endpoint: SocketAddrV4::new(ip, port),
            code,
        })
    }

    /// Mod fingerprints and names are supplied by the active loader declaration.
    pub fn begin<S>(
        self,
        mode: OnlineMode,
        nonce: Nonce,
        nick: Name,
        mods: &[(u32, &str)],
    ) -> io::Result<NativeRelay<S>> {
        let OnlineMode::Internal(visit) = mode else {
            return Err(io::ErrorKind::PermissionDenied.into());
        };
        if mods.len() > 32 {
            return Err(invalid());
        }
        let mut entries = vec![mods.len() as u8];
        for &(hash, label) in mods {
            if label.len() > 31 || label.as_bytes().contains(&0) {
                return Err(invalid());
            }
            entries.extend_from_slice(&hash.to_be_bytes());
            entries.push(label.len() as u8);
            entries.extend_from_slice(label.as_bytes());
        }
        self.admit(visit, nonce, nick, &entries)
    }

    fn admit<S>(self, visit: Visit, nonce: Nonce, nick: Name, vector: &[u8]) -> io::Result<NativeRelay<S>> {
        let mut base = official::namespace_join(nonce, nick, self.code.bytes())?;
        let frame = Scratch::concat(&[&base[..122], vector, b"CV\0\x02"]);
        crate::https::wipe(&mut base);
        Ok(NativeRelay {
            visit,
            connection: Some(official::Connection::internal(frame, self.endpoint)),
            streams: Vec::new(),
            identity: None,
            admission: None,
            ticket_deadline: None,
        })
    }
}

pub struct NativeRelay<S> {
    visit: Visit,
    connection: Option<official::Connection>,
    streams: Vec<(i32, S)>,
    identity: Option<identity::Install>,
    admission: Option<Arc<Admission>>,
    ticket_deadline: Option<Instant>,
}

// Zero is terminal and one is pending. A confirmed lease always has a
// deadline of at least LEASE_MS; only the Connection owner can extend it.
struct Admission {
    endpoint: SocketAddrV4,
    assigned: OnceLock<Ipv4Addr>,
    through_ms: AtomicU64,
    peers_revision: AtomicU64,
    peers: [AtomicU32; official::RETAINED_PEERS],
}

impl Admission {
    // One writer. A reader overlapping an update rejects the peer datagram
    // instead of waiting for, or trusting a partial publication.
    fn publish_peers(&self, snapshot: [u32; official::RETAINED_PEERS]) {
        use Ordering::SeqCst;
        #[cfg(any(test, target_os = "switch"))]
        crate::net_state::TAPS.peers(snapshot.iter().filter(|ip| **ip != 0).count());
        if self.peers.iter().zip(snapshot).all(|(slot, ip)| slot.load(SeqCst) == ip) {
            return;
        }
        self.peers_revision.fetch_add(1, SeqCst);
        for (slot, ip) in self.peers.iter().zip(snapshot) {
            slot.store(ip, SeqCst);
        }
        self.peers_revision.fetch_add(1, SeqCst);
    }

    fn has_peer(&self, ip: Ipv4Addr) -> bool {
        use Ordering::SeqCst;
        let target = u32::from(ip);
        let revision = self.peers_revision.load(SeqCst);
        target != 0 && revision & 1 == 0
            && self.peers.iter().any(|slot| slot.load(SeqCst) == target)
            && self.peers_revision.load(SeqCst) == revision
    }

    fn sync_confirmed(&self, connection: &official::Connection) {
        if let (Some(address), Some(through)) =
            (connection.confirmed_address(), connection.lease_through_ms())
        {
            if self.assigned.get_or_init(|| address) != &address {
                self.through_ms.store(0, Ordering::Release);
                return;
            }
            self.publish_peers(connection.peer_snapshot());
            let _ = self.through_ms.fetch_update(Ordering::AcqRel, Ordering::Acquire, |old| {
                (old != 0 && through > old).then_some(through)
            });
        }
    }
}

impl<S> NativeRelay<S> {
    #[cfg(any(target_os = "switch", test))]
    pub(crate) fn regional(
        visit: Visit, join: official::RegionalJoin, endpoint: SocketAddrV4,
        ticket_deadline: Instant, identity: RegionalInstall,
    ) -> io::Result<Self> {
        if profile::NativeProfile::visit(visit.admission.get()) != Some(visit)
            || profile::NativeProfile::from_key(visit.admission.get()) != Some(profile::NativeProfile::OpenSmash)
        {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        let lifetime = ticket_deadline.checked_duration_since(Instant::now())
            .ok_or(io::ErrorKind::PermissionDenied)?;
        let ms = u64::try_from(lifetime.as_millis()).map_err(|_| invalid())?;
        if ms == 0 {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(Self {
            visit,
            connection: Some(official::Connection::new(join, endpoint, ms)?),
            streams: Vec::new(),
            identity: Some(identity),
            admission: None,
            ticket_deadline: Some(ticket_deadline),
        })
    }

    fn admission_authorized(&self) -> bool {
        self.ticket_deadline.is_none_or(|deadline| Instant::now() < deadline)
            || self.connection.as_ref().is_some_and(|connection| connection.confirmed_address().is_some())
            || self.admission.as_ref().is_some_and(|admission| admission.through_ms.load(Ordering::Acquire) > 1)
    }

    /// Immutable physical route chosen by this provider, before or after the worker split.
    pub fn prepared_endpoint(&self) -> Option<SocketAddrV4> {
        self.connection.as_ref().map(official::Connection::endpoint)
            .or_else(|| self.admission.as_ref().map(|a| a.endpoint))
    }

    pub fn check_installation(&self, mode: OnlineMode) -> io::Result<()> {
        if mode == OnlineMode::Internal(self.visit)
            && self.identity.is_some()
            && self.admission_authorized()
        {
            Ok(())
        } else {
            Err(io::ErrorKind::PermissionDenied.into())
        }
    }

    /// The nonblocking SDK connector retains this same split lease across poll and retry.
    pub fn confirmed_for_connect(&self) -> Option<impl Fn(OnlineMode, u64) -> bool + use<S>> {
        let admission = Arc::clone(self.admission.as_ref()?);
        let visit = self.visit;
        Some(move |mode, now| {
            let until = admission.through_ms.load(Ordering::Acquire);
            mode == OnlineMode::Internal(visit) && until > 1 && now <= until
                && admission.assigned.get().is_some()
        })
    }

    pub fn confirmed(&mut self, mode: OnlineMode, now_ms: u64) -> io::Result<bool> {
        Ok(self.confirmed_address(mode, now_ms)?.is_some())
    }

    pub fn confirmed_address(&mut self, mode: OnlineMode, now_ms: u64) -> io::Result<Option<Ipv4Addr>> {
        Ok(self.admission_route(mode, now_ms)?.map(|(assigned, _)| assigned))
    }

    /// Transfer the only wire connection to its worker. Both halves use
    /// elapsed milliseconds from the same visit clock.
    pub fn split_outer(&mut self) -> io::Result<NativeRelay<()>> {
        if self.admission.is_some() {
            return Err(io::ErrorKind::AlreadyExists.into());
        }
        let connection = self.connection.take().ok_or(io::ErrorKind::NotConnected)?;
        let admission = Arc::new(Admission {
            endpoint: connection.endpoint(),
            assigned: OnceLock::new(),
            through_ms: AtomicU64::new(1),
            peers_revision: AtomicU64::new(0),
            peers: [const { AtomicU32::new(0) }; official::RETAINED_PEERS],
        });
        admission.sync_confirmed(&connection);
        self.admission = Some(Arc::clone(&admission));
        Ok(NativeRelay {
            visit: self.visit,
            connection: Some(connection),
            streams: Vec::new(),
            identity: None,
            admission: Some(admission),
            ticket_deadline: self.ticket_deadline,
        })
    }

    /// Take the admitted nonce's final packet before withdrawing the old route.
    pub fn take_leave(&mut self, mode: OnlineMode, now: u64) -> Option<(SocketAddrV4, [u8; 12])> {
        let connection = self.active(mode, now).ok()?;
        connection.confirmed_address()?;
        let terminal = (connection.endpoint(), connection.terminal_packet()?);
        self.retire();
        Some(terminal)
    }

    /// Stop the split visit before retiring its sockets and streams.
    pub fn close_outer(&mut self) {
        self.retire();
    }

    pub fn next_control_ms(&mut self, current: OnlineMode, now_ms: u64) -> io::Result<u64> {
        Ok(self.active(current, now_ms)?.next_internal_control_ms(now_ms))
    }

    fn revoke_admission(&self) {
        if let Some(admission) = &self.admission {
            admission.through_ms.store(0, Ordering::Release);
        }
    }

    fn retire(&mut self) {
        self.revoke_admission();
        self.identity = None;
        self.streams.clear();
        self.connection = None;
    }

    fn admission_route(
        &mut self,
        current: OnlineMode,
        now_ms: u64,
    ) -> io::Result<Option<(Ipv4Addr, SocketAddrV4)>> {
        if !self.admission_authorized() {
            self.retire();
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        if self.connection.is_some() {
            let connection = self.active(current, now_ms)?;
            return Ok(connection.confirmed_address().map(|address| (address, connection.endpoint())));
        }
        if let Some(admission) = self.admission.as_ref()
            .filter(|_| current == OnlineMode::Internal(self.visit))
        {
            loop {
                let through = admission.through_ms.load(Ordering::Acquire);
                match through {
                    0 => break,
                    1 => return Ok(None),
                    _ if now_ms <= through => {
                        return Ok(admission.assigned.get().map(|&address| (address, admission.endpoint)));
                    }
                    _ => {
                        // An accepted PONG may have extended the lease after our read.
                        if admission.through_ms.compare_exchange(
                            through, 0, Ordering::AcqRel, Ordering::Acquire,
                        ).is_ok() {
                            break;
                        }
                    }
                }
            }
        }
        self.retire();
        Err(io::ErrorKind::NotConnected.into())
    }

    fn active(
        &mut self,
        current: OnlineMode,
        now_ms: u64,
    ) -> io::Result<&mut official::Connection> {
        if current != OnlineMode::Internal(self.visit)
            || !self.admission_authorized()
            || self.connection.as_ref().is_some_and(|c| c.expired(now_ms))
            || self.admission.as_ref().is_some_and(|a| a.through_ms.load(Ordering::Acquire) == 0)
        {
            self.retire();
        }
        self.connection
            .as_mut()
            .ok_or(io::ErrorKind::NotConnected.into())
    }

    /// Call on the visit's worker. A retired visit cannot rejoin with old descriptors.
    pub fn tick(
        &mut self,
        current: OnlineMode,
        now_ms: u64,
        local: SocketAddrV4,
        send: impl FnMut(SocketAddrV4, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        let result = self.active(current, now_ms)?.tick(now_ms, local, send);
        if result.is_err() {
            self.retire();
        }
        result
    }

    pub fn receive(
        &mut self,
        current: OnlineMode,
        now_ms: u64,
        from: SocketAddrV4,
        packet: &[u8],
    ) -> io::Result<()> {
        self.receive_refusable(current, now_ms, from, packet).map_err(|(error, _)| error)
    }

    /// As `receive`. When the server refused the admission, the error carries the
    /// reason byte of its reply, so the visit can say why it ended.
    pub fn receive_refusable(
        &mut self,
        current: OnlineMode,
        now_ms: u64,
        from: SocketAddrV4,
        packet: &[u8],
    ) -> Result<(), (io::Error, Option<u8>)> {
        let connection = self.active(current, now_ms).map_err(|error| (error, None))?;
        if let Err(reason) = connection.receive(from, packet, now_ms) {
            self.retire();
            return Err((io::ErrorKind::PermissionDenied.into(), Some(reason)));
        }
        if let (Some(admission), Some(connection)) = (&self.admission, &self.connection) {
            admission.sync_confirmed(connection);
        }
        Ok(())
    }

    pub fn close_stream(&mut self, fd: i32) {
        if let Some(i) = self.streams.iter().position(|(open, _)| *open == fd) {
            self.streams.swap_remove(i);
        }
    }
}

impl<S> Drop for NativeRelay<S> {
    fn drop(&mut self) {
        self.revoke_admission();
    }
}

impl<S: Read + Write> NativeRelay<S> {
    /// The caller supplies its socket implementation. Only this method selects its destination.
    /// Finish the preface before publishing the stream to the guest descriptor.
    pub fn open_stream(
        &mut self,
        fd: i32,
        source_port: u16,
        destination: SocketAddrV4,
        current: impl Fn() -> (OnlineMode, u64),
        connect: impl FnOnce(SocketAddrV4, Duration) -> io::Result<S>,
    ) -> io::Result<()> {
        let (visit, now) = current();
        let (assigned, endpoint) = self.admission_route(visit, now)?
            .ok_or(io::ErrorKind::NotConnected)?;
        if fd < 0
            || source_port == 0
            || *destination.ip() != GAME_SERVICE
            || !matches!(destination.port(), 60000 | 60001)
            || self.streams.iter().any(|(open, _)| *open == fd)
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut stream = connect(endpoint, CONNECT_TIMEOUT)?;
        let mut preface = *b"SSBUNEX1\0\0\0\0\0\0\0\0";
        preface[8..12].copy_from_slice(&assigned.octets());
        preface[12..14].copy_from_slice(&source_port.to_be_bytes());
        preface[14..].copy_from_slice(&destination.port().to_be_bytes());
        let mut remaining = preface.as_slice();
        while !remaining.is_empty() {
            let (visit, now) = current();
            self.admission_route(visit, now)?.ok_or(io::ErrorKind::NotConnected)?;
            match stream.write(remaining) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => remaining = &remaining[n..],
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        let (visit, now) = current();
        self.admission_route(visit, now)?.ok_or(io::ErrorKind::NotConnected)?;
        self.streams.push((fd, stream));
        Ok(())
    }

    fn stream(&mut self, visit: OnlineMode, now: u64, fd: i32) -> io::Result<&mut S> {
        self.admission_route(visit, now)?.ok_or(io::ErrorKind::NotConnected)?;
        self.streams
            .iter_mut()
            .find(|(open, _)| *open == fd)
            .map(|(_, stream)| stream)
            .ok_or(io::ErrorKind::NotConnected.into())
    }

    pub fn read(
        &mut self,
        visit: OnlineMode,
        now: u64,
        fd: i32,
        bytes: &mut [u8],
    ) -> io::Result<usize> {
        self.stream(visit, now, fd)?.read(bytes)
    }

    pub fn write(
        &mut self,
        visit: OnlineMode,
        now: u64,
        fd: i32,
        bytes: &[u8],
    ) -> io::Result<usize> {
        self.stream(visit, now, fd)?.write(bytes)
    }
}

mod datagrams;
mod identity;
#[cfg(any(test, target_os = "switch"))]
pub(crate) mod private_image;
pub mod developer;
pub mod eden_nso;
pub mod profile;
pub mod service;
#[cfg(any(test, target_os = "switch"))]
pub(crate) mod solo;

#[cfg(test)]
mod tests;
