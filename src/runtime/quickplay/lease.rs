//! Per-visit owner of the private outer UDP connection.
use super::{account, mode, native_scope, preparing_service, BoundService, BoundUdp, READY, SELECTED};
use crate::{
    datagram::Tag,
    https::Visit,
    outbox,
    proxy::Route,
    relay::quickplay::{profile::NativeProfile, NativeRelay, OnlineMode},
};
use crate::runtime::outer_lease::{self, Protocol, VisitScope, ADMISSION_MS, BATCH};
use std::{io, net::SocketAddrV4, sync::{atomic::{AtomicBool, Ordering}, Arc}, time::Instant};

pub(in crate::runtime) struct Scope {
    visit: Visit,
    bound: BoundService,
    tag: Tag,
    stopped: AtomicBool,
    endpoint: SocketAddrV4,
    // 0x100 | reason once the server refused this visit's admission; 0 otherwise.
    refused: std::sync::atomic::AtomicU16,
}

impl Scope {
    fn current(&self) -> io::Result<OnlineMode> {
        let current = mode(self.tag.session);
        if self.stopped.load(Ordering::Acquire) || current != OnlineMode::Internal(self.visit)
            || preparing_service(self.tag.session) != Some(self.bound) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(current)
    }

    fn data_ready(&self) -> bool {
        self.current().is_ok()
            && matches!(native_scope(), account::Scope::Internal(visit) if visit == self.visit)
    }

    fn revoke(&self) {
        // An explicit park is a local cut. Ordinary loss still goes through
        // Failed and retains the existing recovery evidence.
        if !crate::relay::park_transport::REGISTRY.parking(self.bound) {
            super::TEARDOWN.fail(self.tag.session);
        }
        self.stopped.store(true, Ordering::Release);
        for owner in [&READY, &SELECTED] {
            let _ =
                owner.compare_exchange(self.tag.session, 0, Ordering::AcqRel, Ordering::Acquire);
        }
        super::teardown_native::withdraw(self.tag.session);
        if NativeProfile::from_key(self.visit.admission.get()) == Some(NativeProfile::Arena) {
            account::withdraw(self.visit);
        } else {
            account::withdraw(self.bound);
        }
    }
}

impl VisitScope for Scope {
    fn stopped(&self) -> &AtomicBool { &self.stopped }
    fn live(&self) -> bool { self.current().is_ok() }
}

pub(in crate::runtime) type Lease = outer_lease::Lease<Scope>;

impl Lease {
    pub(super) fn start(
        key: u64,
        start: Instant,
        socket: Arc<BoundUdp>,
        outer: NativeRelay<()>,
    ) -> io::Result<Self> {
        let Some(visit) = NativeProfile::visit(key) else {
            return Err(io::ErrorKind::InvalidInput.into());
        };
        let bound = preparing_service(key).ok_or(io::ErrorKind::PermissionDenied)?;
        let scope = Arc::new(Scope {
            visit,
            bound,
            tag: Tag {
                fd: -1, // Only the visit tags cross the worker boundary.
                generation: visit.scene.get(),
                session: key,
            },
            stopped: AtomicBool::new(false),
            endpoint: outer.prepared_endpoint().ok_or(io::ErrorKind::NotConnected)?,
            refused: std::sync::atomic::AtomicU16::new(0),
        });
        Self::spawn(scope, start, |scope, incoming| Worker { scope, socket, outer, incoming })
    }

    pub(super) fn accepts_data(&self, endpoint: SocketAddrV4) -> bool {
        endpoint == self.scope.endpoint && self.scope.data_ready()
    }

    /// The reason byte of the server's refusal, if that is what ended this lease.
    pub(super) fn refusal(&self) -> Option<u8> {
        let word = self.scope.refused.load(Ordering::Acquire);
        (word & 0x100 != 0).then_some(word as u8)
    }

    pub(super) fn check(&self) -> io::Result<()> {
        self.scope.current().map(|_| ())
    }

    /// Frames are consumed only when delivered or refused; a Retry keeps the
    /// head queued within the [`outbox::HeadRetry`] bound.
    pub(super) fn drain(&mut self, counts: &outbox::Counts, delivery: impl FnMut(Route, &[u8]) -> outbox::Offer) {
        let scope = &self.scope;
        self.incoming.drain(
            BATCH,
            scope.tag.session,
            scope.tag.generation,
            &mut self.retry,
            counts,
            || scope.data_ready(),
            delivery,
            std::thread::yield_now,
        );
    }

}

struct Worker {
    scope: Arc<Scope>,
    socket: Arc<BoundUdp>,
    outer: NativeRelay<()>,
    incoming: outbox::Writer,
}

impl Protocol for Worker {
    fn socket(&self) -> &BoundUdp { &self.socket }
    fn begin(&mut self, _: u64) -> SocketAddrV4 { self.socket.local_endpoint() }
    fn deadline(&mut self, now: u64) -> Result<u64, &'static str> {
        self.outer.next_control_ms(self.scope.current().map_err(|_| "Visit ended")?, now)
            .map_err(|_| "Lease expired")
    }
    fn tick(&mut self, now: u64, local: SocketAddrV4) -> Result<(), &'static str> {
        let scope = &self.scope;
        let current = scope.current().map_err(|_| "Visit ended")?;
        if now >= ADMISSION_MS && !self.outer.confirmed(current, now).map_err(|_| "Lease expired")? {
            return Err("Admission timed out");
        }
        self.outer.tick(scope.current().map_err(|_| "Visit ended")?, now, local, |to, packet| {
            scope.current()?;
            if to != scope.endpoint { return Err(io::ErrorKind::PermissionDenied.into()); }
            let sent = self.socket.write_packet(to, packet);
            scope.current()?;
            sent
        }).map_err(|_| "Lease ended")
    }
    fn packet(&mut self, at: u64, from: SocketAddrV4, bytes: &[u8]) -> Result<(), &'static str> {
        let current = self.scope.current().map_err(|_| "Visit ended")?;
        if at >= ADMISSION_MS && !self.outer.confirmed(current, at).map_err(|_| "Lease expired")? {
            return Err("Admission timed out");
        }
        if let Some((route, payload)) = self.outer.receive_datagram(current, at, from, bytes) {
            if self.scope.data_ready() { let _ = self.incoming.send(self.scope.tag, route, payload); }
        } else {
            self.outer.receive_refusable(current, at, from, bytes).map_err(|(_, refused)| {
                // Keep the server's reason for the editor; the worker ends either way.
                if let Some(reason) = refused {
                    self.scope.refused.store(0x100 | u16::from(reason), Ordering::Release);
                }
                "Lease ended"
            })?;
        }
        Ok(())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.outer.close_outer();
        self.scope.revoke();
    }
}
