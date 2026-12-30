//! Opaque game-independent endpoint for one admitted ENet transport.
use super::admission_tunnel::{Endpoint, INNER_MAX};
use std::{net::SocketAddrV4, sync::Arc};

pub const ADMISSION_DATAGRAM_MAX: usize = super::admission_tunnel::DATAGRAM_MAX;
pub const ADMISSION_WIRE_MAX: usize = super::admission_tunnel::WIRE_MAX;

pub struct AdmissionEndpoint {
    inner: Endpoint,
    scratch: Box<[u8; INNER_MAX]>,
    // The creator instead owns its route on the carrying member's control.
    _guest_owner: Option<Arc<()>>,
}

impl AdmissionEndpoint {
    pub(super) fn new(inner: Endpoint, guest_owner: Option<Arc<()>>) -> Self {
        Self {
            inner,
            scratch: Box::new([0; INNER_MAX]),
            _guest_owner: guest_owner,
        }
    }

    /// DESIGN-paths §4a: the seat's end moves to a new lane (scope, hop root, carrier tuple and a lifetime of its
    /// own); the session's inner keys and sequences stay.
    #[allow(dead_code)] // DESIGN-paths §4a: the member and volunteer resume rows call this next
    pub(super) fn rebind(
        &mut self,
        scope: super::admission_tunnel::Scope,
        hop_root: &[u8; 32],
        carrier: SocketAddrV4,
        (now, deadline): (u64, u64),
    ) -> bool {
        let owner = Arc::new(());
        if !self.inner.rebind(scope, hop_root, carrier, (now, deadline), Arc::downgrade(&owner)) {
            return false;
        }
        self._guest_owner = Some(owner);
        self.inner.attached(now)
    }

    /// Ruling 1407: the volunteer carrying this seat, if a volunteer lane carries it.
    pub(in crate::secure) fn volunteer_carrier(&self) -> Option<SocketAddrV4> {
        self.inner.volunteer_carrier()
    }

    pub fn seal(
        &mut self,
        now: u64,
        plain: &[u8],
        out: &mut [u8],
    ) -> Option<(SocketAddrV4, usize)> {
        self.inner.seal(now, plain, out)
    }

    pub fn open(
        &mut self,
        now: u64,
        source: SocketAddrV4,
        wire: &[u8],
        out: &mut [u8],
    ) -> Option<usize> {
        self.inner
            .open(now, source, wire, &mut self.scratch[..], out)
    }

    /// Start one renewal on the existing refresh opportunity, and service its retries.
    pub fn seal_volunteer_renewal(
        &mut self,
        now: u64,
        opportunity: bool,
        out: &mut [u8],
    ) -> Option<(SocketAddrV4, usize)> {
        self.inner.seal_renewal(now, opportunity, out)
    }

    /// Consume an authenticated acknowledgement on the bound volunteer tuple.
    pub fn open_volunteer_renewal(&mut self, now: u64, source: SocketAddrV4, wire: &[u8]) -> bool {
        self.inner.open_renewal_ack(now, source, wire)
    }

    /// Call only after the ordinary authenticated application Join succeeds.
    pub fn attached(&mut self, now: u64) -> bool {
        self.inner.attached(now)
    }
}
