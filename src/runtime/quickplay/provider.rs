//! Provider-specific regional datagrams and native account data for an explicit Online entry.
use super::{account, retail_udp, tcp_boundary, BoundUdp};
use crate::{
    https::Visit,
    relay::{
        name,
        quickplay::{developer, profile::NativeProfile, OnlineMode, GAME_SERVICE},
    },
};
use std::{fs::File, io, net::SocketAddrV4};

pub(in crate::runtime) trait EntryProvider: tcp_boundary::NexBackend {
    const PROFILE: NativeProfile;
    fn gateway(&self) -> std::net::Ipv4Addr;
    fn poll(
        &mut self,
        current: impl Fn() -> OnlineMode,
        ms: u64,
        socket: &mut BoundUdp,
        local: SocketAddrV4,
        udp: Option<&mut retail_udp::Forward>,
        scratch: &mut [u8],
    ) -> io::Result<()>;
    fn address(&mut self, mode: OnlineMode, ms: u64) -> io::Result<Option<std::net::Ipv4Addr>>;
    fn publish_identity(&mut self, visit: Visit, ms: u64) -> io::Result<()>;
    fn send(
        &mut self,
        mode: OnlineMode,
        ms: u64,
        route: crate::proxy::Route,
        bytes: &[u8],
        scratch: &mut [u8],
        send: impl FnOnce(SocketAddrV4, &[u8]) -> io::Result<()>,
    ) -> io::Result<()>;
}

impl EntryProvider for tcp_boundary::Relay {
    const PROFILE: NativeProfile = NativeProfile::OpenSmash;

    fn gateway(&self) -> std::net::Ipv4Addr {
        GAME_SERVICE
    }

    fn poll(
        &mut self,
        current: impl Fn() -> OnlineMode,
        ms: u64,
        socket: &mut BoundUdp,
        local: SocketAddrV4,
        mut udp: Option<&mut retail_udp::Forward>,
        scratch: &mut [u8],
    ) -> io::Result<()> {
        for _ in 0..16 {
            let Some((source, n)) = socket.read(scratch)? else {
                break;
            };
            if let Some(packet) = scratch.get(..n) {
                if let Some(forward) = udp.as_deref_mut() {
                    if let Some((route, bytes)) =
                        self.receive_datagram(current(), ms, source, packet)
                    {
                        forward.deliver(route, bytes);
                        continue;
                    }
                }
                self.receive(current(), ms, source, packet)?;
            }
        }
        self.tick(current(), ms, local, |to, packet| {
            if !matches!(current(), OnlineMode::Internal(_)) {
                return Err(io::ErrorKind::Interrupted.into());
            }
            match socket.write(to, packet)? {
                0 => Ok(()), // Nonblocking UDP; the next normal JOIN or heartbeat retries.
                n if n == packet.len() => Ok(()),
                _ => Err(io::ErrorKind::WriteZero.into()),
            }
        })?;
        Ok(())
    }

    fn address(&mut self, mode: OnlineMode, ms: u64) -> io::Result<Option<std::net::Ipv4Addr>> {
        self.confirmed_address(mode, ms)
    }

    fn publish_identity(&mut self, visit: Visit, ms: u64) -> io::Result<()> {
        let mode = OnlineMode::Internal(visit);
        // This isolated provider models the stock Utility 110/9 input.
        account::publish(visit, Some(*b"US\0\0"), |cache, length, id| {
            self.load_account_cache(mode, ms, cache, length)?;
            self.load_account_id(mode, ms, id)
        })
    }

    fn send(
        &mut self,
        mode: OnlineMode,
        ms: u64,
        route: crate::proxy::Route,
        bytes: &[u8],
        scratch: &mut [u8],
        send: impl FnOnce(SocketAddrV4, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        self.send_datagram(mode, ms, route, bytes, scratch, send)
    }
}

pub(in crate::runtime) fn opensmash(
    current: &dyn Fn() -> OnlineMode,
) -> io::Result<tcp_boundary::Relay> {
    let mut nonce = [0; 8];
    crate::entropy::fill(&mut nonce)?;
    developer::select(
        current,
        || {
            NativeProfile::OpenSmash
                .open_settings(current(), |path| File::open(path.to_str().unwrap()))
        },
        nonce,
        name("Smash Switch Connect"),
    )
}
