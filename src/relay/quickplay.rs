//! Ticketless game-service transport for an explicitly selected internal Online visit.
//! The native client owns PRUDP, login, secure tickets, and the bytes sent on each stream.
use super::{join, official, Name, Nonce};
use crate::https::{json, Scratch, Visit};
use std::{
    io::{self, Read, Write},
    net::{Ipv4Addr, SocketAddrV4},
    time::Duration,
};

pub(crate) const GAME_SERVICE: Ipv4Addr = Ipv4Addr::new(10, 13, 0, 1);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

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
        Ok(self.admit(visit, nonce, nick, &entries))
    }

    fn admit<S>(self, visit: Visit, nonce: Nonce, nick: Name, vector: &[u8]) -> NativeRelay<S> {
        let mut base = join(nonce, nick);
        base[12..44].fill(0);
        base[12..12 + self.code.bytes().len()].copy_from_slice(self.code.bytes());
        let frame = Scratch::concat(&[&base[..122], vector, b"CV\0\x02"]);
        crate::https::wipe(&mut base);
        NativeRelay {
            visit,
            connection: Some(official::Connection::internal(frame, self.endpoint)),
            streams: Vec::new(),
            identity: None,
        }
    }
}

pub struct NativeRelay<S> {
    visit: Visit,
    connection: Option<official::Connection>,
    streams: Vec<(i32, S)>,
    identity: Option<identity::Install>,
}

impl<S> NativeRelay<S> {
    pub fn confirmed(&mut self, mode: OnlineMode, now_ms: u64) -> io::Result<bool> {
        Ok(self.confirmed_address(mode, now_ms)?.is_some())
    }

    pub fn confirmed_address(&mut self, mode: OnlineMode, now_ms: u64) -> io::Result<Option<Ipv4Addr>> {
        Ok(self.active(mode, now_ms)?.confirmed_address())
    }

    fn retire(&mut self) {
        self.identity = None;
        self.streams.clear();
        self.connection = None;
    }

    fn active(
        &mut self,
        current: OnlineMode,
        now_ms: u64,
    ) -> io::Result<&mut official::Connection> {
        if current != OnlineMode::Internal(self.visit)
            || self.connection.as_ref().is_some_and(|c| c.expired(now_ms))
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
        if self
            .active(current, now_ms)?
            .receive(from, packet, now_ms)
            .is_err()
        {
            self.retire();
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        Ok(())
    }

    pub fn close_stream(&mut self, fd: i32) {
        if let Some(i) = self.streams.iter().position(|(open, _)| *open == fd) {
            self.streams.swap_remove(i);
        }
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
        let connection = self.active(visit, now)?;
        let assigned = connection
            .confirmed_address()
            .ok_or(io::ErrorKind::NotConnected)?;
        let endpoint = connection.endpoint();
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
            self.active(visit, now)?;
            match stream.write(remaining) {
                Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                Ok(n) => remaining = &remaining[n..],
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => return Err(err),
            }
        }
        let (visit, now) = current();
        self.active(visit, now)?;
        self.streams.push((fd, stream));
        Ok(())
    }

    fn stream(&mut self, visit: OnlineMode, now: u64, fd: i32) -> io::Result<&mut S> {
        self.active(visit, now)?;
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
pub mod developer;
pub mod profile;

#[cfg(test)]
mod tests;
