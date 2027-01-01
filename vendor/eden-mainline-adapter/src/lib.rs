//! Single-threaded IPv4 peer rendezvous using a caller-provided UDP socket.

#[cfg(not(target_os = "switch"))]
mod ffi;
mod ingress;
mod room;
pub mod secure;
#[cfg(not(target_os = "switch"))]
mod secure_ffi;

#[cfg(not(target_os = "switch"))]
pub use ffi::*;
pub use ingress::{Ingress, IngressDrops, IngressQueue};
pub use mainline::{AsidePorts, DatagramRead, DatagramSocket};
pub use room::{Event as RendezvousEvent, PublicationStats};

use std::io;
use std::net::SocketAddrV4;

use room::{Room, MAX_CONTACTS};

/// Event tags carried by a RendezvousEvent.
pub mod event_kind {
    pub use crate::room::{ANNOUNCE_ACK, ANNOUNCE_ERROR, ANNOUNCE_SENT, OBSERVED, PEERS, RAW, TOKEN};
}

#[derive(Clone, Copy, Debug)]
pub struct RendezvousStats {
    /// Retained for compatibility. The adapter uses receive backpressure.
    pub dropped_events: u32,
    /// Retained for compatibility. The adapter uses receive backpressure.
    pub dropped_raw: u32,
    pub send_deferrals: u32,
    /// Cumulative traversal dispatch attempts deferred by the send path.
    pub traversal_refusals: u32,
}

/// Owns rendezvous state. Drive from one caller thread outside game hooks.
/// Polling drains this socket, so hand reception back to the caller after
/// rendezvous before starting any other protocol reader on the descriptor.
pub struct Rendezvous(Room);

impl Rendezvous {
    /// Start with an already bound nonblocking IPv4 transport and up to 64
    /// numeric seed endpoints. The caller retains network admission control.
    pub fn new(socket: impl DatagramSocket + 'static, seeds: &[SocketAddrV4]) -> io::Result<Self> {
        Self::open(socket, seeds, false)
    }

    /// Enable room datagrams on private LAN endpoints. The caller must enforce
    /// local interface, subnet and visit policy and configure UDP broadcast if used.
    /// KRPC still uses public unicast destinations.
    pub fn with_lan(
        socket: impl DatagramSocket + 'static,
        seeds: &[SocketAddrV4],
    ) -> io::Result<Self> {
        Self::open(socket, seeds, true)
    }

    /// Start on the caller's send transport. Only the returned ingress
    /// queue supplies packets to the room.
    pub fn with_ingress(
        socket: impl DatagramSocket + 'static,
        seeds: &[SocketAddrV4],
        lan: bool,
    ) -> io::Result<(Self, IngressQueue)> {
        let ingress = IngressQueue::new()?;
        let transport = ingress::PushSocket { socket, ingress: ingress.clone() };
        Ok((Self::open(transport, seeds, lan)?, ingress))
    }

    fn open(
        socket: impl DatagramSocket + 'static,
        seeds: &[SocketAddrV4],
        lan: bool,
    ) -> io::Result<Self> {
        Self::check_contacts(seeds)?;
        Ok(Self(Room::with_datagram(socket, seeds, lan)?))
    }

    pub fn local_addr(&self) -> SocketAddrV4 {
        self.0.bound()
    }

    /// Add numeric bootstrap contacts or restore exported contacts.
    pub fn seed(&mut self, contacts: &[SocketAddrV4]) -> io::Result<()> {
        Self::check_contacts(contacts)?;
        self.0.bootstrap(contacts);
        Ok(())
    }

    pub fn contacts(&self) -> Vec<SocketAddrV4> {
        self.0.contacts()
    }

    /// Start or update a lookup. False indicates all target slots are occupied.
    pub fn lookup(&mut self, key: [u8; 20], generation: u64) -> bool {
        self.0.start(key.into(), generation, None)
    }

    /// Report a usable route selected by the caller. Cached DHT values alone
    /// leave the foreground lookup active. Clear this when the route is lost.
    pub fn set_lookup_usable(&mut self, key: [u8; 20], generation: u64, usable: bool) -> bool {
        self.0.set_usable_route(key.into(), generation, usable)
    }

    /// Start or update publication. None uses the socket's implied port.
    /// False indicates an invalid port or all target slots are occupied.
    pub fn announce(&mut self, key: [u8; 20], generation: u64, port: Option<u16>) -> bool {
        port != Some(0) && self.0.start(key.into(), generation, Some(port))
    }

    pub fn cancel(&mut self, generation: u64) {
        self.0.cancel(generation);
    }

    /// Service the transport without blocking. Drain events after each call so
    /// the next tick can receive more datagrams.
    pub fn tick(&mut self) {
        self.0.tick();
    }

    /// Return the next event in order. Pending ANNOUNCE_SENT and ANNOUNCE_ERROR
    /// diagnostics are coalesced independently to their latest respective events.
    pub fn next_event(&mut self) -> Option<RendezvousEvent> {
        self.0.events.pop_front()
    }

    /// Send a supported room-protocol frame through the rendezvous socket.
    pub fn send_raw(&mut self, to: SocketAddrV4, bytes: &[u8]) -> io::Result<()> {
        self.0.send_raw(to, bytes)
    }

    /// Return counts for the currently registered publication and generation.
    pub fn publication_stats(&self, key: [u8; 20], generation: u64) -> PublicationStats {
        self.0.publication_stats(key.into(), generation)
    }

    pub fn stats(&self) -> RendezvousStats {
        RendezvousStats {
            dropped_events: 0,
            dropped_raw: 0,
            send_deferrals: self.0.deferred,
            traversal_refusals: self.0.traversal_refusals(),
        }
    }

    fn check_contacts(contacts: &[SocketAddrV4]) -> io::Result<()> {
        if contacts.len() > MAX_CONTACTS {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(())
    }
}
