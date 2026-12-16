//! Provider-specific regional datagrams and native account data for an explicit Online entry.
use super::{account, lease::Lease, tcp_boundary, BoundUdp};
use crate::{
    https::Visit,
    relay::{
        name,
        quickplay::{developer, profile::NativeProfile, service::BoundService, OnlineMode, GAME_SERVICE},
    },
};
use std::{fs::File, io, net::SocketAddrV4, sync::Arc, time::Instant};

pub(in crate::runtime) trait EntryProvider: tcp_boundary::NexBackend {
    const PROFILE: NativeProfile;
    fn image_binding(&self, _bound: BoundService, _mode: OnlineMode) -> io::Result<crate::relay::quickplay::private_image::Binding> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn gateway(&self) -> std::net::Ipv4Addr;
    fn start_lease(&mut self, key: u64, start: Instant, socket: Arc<BoundUdp>) -> io::Result<Lease>;
    fn address(&mut self, mode: OnlineMode, ms: u64) -> io::Result<Option<std::net::Ipv4Addr>>;
    fn publish_identity(&mut self, _visit: Visit, _ms: u64) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
    fn publish_bound_identity(&mut self, _bound: BoundService, visit: Visit, ms: u64) -> io::Result<()> {
        self.publish_identity(visit, ms)
    }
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

    fn image_binding(&self, bound: BoundService, mode: OnlineMode) -> io::Result<crate::relay::quickplay::private_image::Binding> {
        self.private_image_binding(bound, mode)
    }

    fn gateway(&self) -> std::net::Ipv4Addr {
        GAME_SERVICE
    }

    fn start_lease(&mut self, key: u64, start: Instant, socket: Arc<BoundUdp>) -> io::Result<Lease> {
        self.check_installation(super::mode(key))?;
        Lease::start(key, start, socket, self.split_outer()?)
    }

    fn address(&mut self, mode: OnlineMode, ms: u64) -> io::Result<Option<std::net::Ipv4Addr>> {
        self.confirmed_address(mode, ms)
    }

    fn publish_bound_identity(&mut self, bound: BoundService, visit: Visit, ms: u64) -> io::Result<()> {
        let mode = OnlineMode::Internal(visit);
        // This isolated provider models the stock Utility 110/9 input.
        account::publish(bound, Some(*b"US\0\0"), |cache, length, id| {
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
    bound: BoundService,
    current: &dyn Fn() -> Option<BoundService>,
    namespace: Option<&str>,
) -> io::Result<tcp_boundary::Relay> {
    if !super::fixture_override() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let mut nonce = [0; 8];
    crate::entropy::fill(&mut nonce)?;
    developer::select_fixture(
        bound,
        current,
        |path| File::open(path.to_str().unwrap()),
        nonce,
        name("Smash Switch Connect"),
        namespace,
    )
}
