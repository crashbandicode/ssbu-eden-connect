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
        });
        Self::spawn(scope, start, |scope, incoming| Worker { scope, socket, outer, incoming, start })
    }

    pub(super) fn accepts_data(&self, endpoint: SocketAddrV4) -> bool {
        endpoint == self.scope.endpoint && self.scope.data_ready()
    }

    pub(super) fn check(&self) -> io::Result<()> {
        self.scope.current().map(|_| ())
    }

    pub(super) fn drain(&mut self, mut delivery: impl FnMut(Route, &[u8])) {
        let scope = &self.scope;
        for _ in 0..BATCH {
            if !scope.data_ready()
                || self
                    .incoming
                    .next_with(scope.tag.session, scope.tag.generation, |route, bytes| {
                        if scope.data_ready() {
                            delivery(route, bytes);
                        }
                        Some(0)
                    })
                    .is_none()
            {
                break;
            }
        }
    }

}

struct Worker {
    start: Instant,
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
            self.outer.receive(current, at, from, bytes).map_err(|_| "Lease ended")?;
        }
        Ok(())
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        let key = self.scope.tag.session;
        if super::TEARDOWN.owner(super::Phase::Leave).map(u64::from) == Some(key)
            && preparing_service(key) == Some(self.scope.bound) {
            let now = self.start.elapsed().as_millis() as u64;
            if let Some((to, bytes)) = self.outer.take_leave(mode(key), now) {
                if to == self.scope.endpoint && self.socket.write_packet(to, &bytes).is_ok() {
                    super::TEARDOWN.advance(key as u32, super::Phase::Leave, super::Phase::Left);
                }
            }
        }
        self.outer.close_outer();
        self.scope.revoke();
    }
}
