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
