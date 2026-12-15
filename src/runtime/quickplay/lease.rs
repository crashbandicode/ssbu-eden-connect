//! Per-visit owner of the private outer UDP connection.
use super::{account, mode, native_scope, BoundUdp, READY, SELECTED};
use crate::{
    datagram::Tag,
    https::Visit,
    outbox,
    proxy::{Route, MAX_UDP},
    relay::quickplay::{profile::NativeProfile, NativeRelay, OnlineMode},
};
use skyline::nn;
use std::{
    io,
    net::SocketAddrV4,
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

const STACK_SIZE: usize = 32 * 1024;
const POLL_MS: u64 = 4;
const BATCH: usize = 16;
const ADMISSION_MS: u64 = 10_000;
const PRIORITY: i32 = 7;
const IDEAL_CORE: i32 = 1;
const CORE_MASK: u64 = 0x6;

unsafe extern "C" {
    #[link_name = "_ZN2nn2os26GetThreadAvailableCoreMaskEv"]
    fn available_cores() -> u64;
    #[link_name = "nnosSetThreadCoreMask"]
    fn set_core_mask(thread: *mut nn::os::ThreadType, ideal: i32, mask: u64);
    #[link_name = "nnosGetThreadCoreMask"]
    fn get_core_mask(ideal: *mut i32, mask: *mut u64, thread: *const nn::os::ThreadType);
    #[link_name = "nnosGetThreadCurrentPriority"]
    fn current_priority(thread: *const nn::os::ThreadType) -> i32;
}

fn configure_thread() -> io::Result<()> {
    let current = unsafe { nn::os::GetCurrentThread() };
    let allowed = unsafe { available_cores() };
    if current.is_null() || allowed & CORE_MASK != CORE_MASK {
        return Err(io::ErrorKind::Unsupported.into());
    }
    let mut ideal = -1;
    let mut mask = 0;
    unsafe {
        nn::os::ChangeThreadPriority(current, PRIORITY);
        set_core_mask(current, IDEAL_CORE, CORE_MASK);
        get_core_mask(&mut ideal, &mut mask, current);
    }
    let priority = unsafe { current_priority(current) };
    if ideal != IDEAL_CORE || mask != CORE_MASK || priority != PRIORITY {
        return Err(io::ErrorKind::Unsupported.into());
    }
    Ok(())
}

struct Scope {
    visit: Visit,
    tag: Tag,
    stopped: AtomicBool,
}

impl Scope {
    fn current(&self) -> io::Result<OnlineMode> {
        let current = mode(self.tag.session);
        if self.stopped.load(Ordering::Acquire) || current != OnlineMode::Internal(self.visit) {
            return Err(io::ErrorKind::Interrupted.into());
        }
        Ok(current)
    }

    fn data_ready(&self) -> bool {
        self.current().is_ok()
            && matches!(native_scope(), account::Scope::Internal(visit) if visit == self.visit)
    }

    fn revoke(&self) {
        self.stopped.store(true, Ordering::Release);
        for owner in [&READY, &SELECTED] {
            let _ =
                owner.compare_exchange(self.tag.session, 0, Ordering::AcqRel, Ordering::Acquire);
        }
        account::withdraw(self.visit);
    }
}

pub(in crate::runtime) struct Lease {
    scope: Arc<Scope>,
    incoming: outbox::Reader,
    worker: Option<JoinHandle<()>>,
}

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
        let scope = Arc::new(Scope {
            visit,
            tag: Tag {
                fd: -1, // Only the visit tags cross the worker boundary.
                generation: visit.scene.get(),
                session: key,
            },
            stopped: AtomicBool::new(false),
        });
        let (inbound, incoming) = outbox::channel();
        let mut owner = Worker {
            scope: Arc::clone(&scope),
            start,
            socket,
            outer,
            incoming: inbound,
        };
        let worker = thread::Builder::new()
            .name("ssc-lease".into())
            .stack_size(STACK_SIZE)
            .spawn(move || super::super::heap::on_lease_worker(move || {
                if let Ok(local) = owner.initialize() {
                    let _ = owner.run(local);
                }
            }))?;
        Ok(Self {
            scope,
            incoming,
            worker: Some(worker),
        })
    }

    pub(super) fn check(&self) -> io::Result<()> {
        self.scope.current().map(|_| ())
    }

    pub(super) fn data_ready(&self) -> bool {
        self.scope.data_ready()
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

    pub(super) fn stop(&mut self) {
        self.scope.stopped.store(true, Ordering::Release);
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.stop();
    }
}

struct Worker {
    scope: Arc<Scope>,
    start: Instant,
    socket: Arc<BoundUdp>,
    outer: NativeRelay<()>,
    incoming: outbox::Writer,
}

fn elapsed_ms(start: Instant) -> u64 {
    start.elapsed().as_millis() as u64
}

impl Worker {
    fn initialize(&self) -> io::Result<SocketAddrV4> {
        self.scope.current()?;
        configure_thread()?;
        self.scope.current()?;
        let local = self.socket.local_endpoint();
        self.scope.current()?;
        Ok(local)
    }

    fn run(&mut self, local: SocketAddrV4) -> io::Result<()> {
        let mut wire = vec![0; MAX_UDP];
        loop {
            let turn = elapsed_ms(self.start);
            let scope = &self.scope;
            if turn >= ADMISSION_MS && !self.outer.confirmed(scope.current()?, turn)? {
                return Err(io::ErrorKind::TimedOut.into());
            }
            self.outer
                .tick(scope.current()?, turn, local, |to, packet| {
                    scope.current()?;
                    let sent = self.socket.write_packet(to, packet);
                    scope.current()?;
                    sent
                })?;
            let deadline = self.receive(&mut wire, turn.saturating_add(POLL_MS))?;
            // Even a full or over-budget batch must give the loading threads a turn.
            let delay = deadline.saturating_sub(elapsed_ms(self.start)).clamp(1, POLL_MS);
            thread::sleep(Duration::from_millis(delay));
        }
    }

    fn receive(&mut self, wire: &mut [u8], batch_end: u64) -> io::Result<u64> {
        let mut deadline = self
            .outer
            .next_control_ms(self.scope.current()?, elapsed_ms(self.start))?;
        for _ in 0..BATCH {
            self.scope.current()?;
            if elapsed_ms(self.start) >= deadline.min(batch_end) {
                break;
            }
            let input = self.socket.read_unlogged(wire);
            let current = self.scope.current()?;
            let Some((source, len)) = input? else { break };
            let at = elapsed_ms(self.start);
            if at >= ADMISSION_MS && !self.outer.confirmed(current, at)? {
                return Err(io::ErrorKind::TimedOut.into());
            }
            if let Some((route, payload)) =
                self.outer
                    .receive_datagram(current, at, source, &wire[..len])
            {
                if self.scope.data_ready() {
                    let _ = self.incoming.send(self.scope.tag, route, payload);
                }
            } else {
                self.outer.receive(current, at, source, &wire[..len])?;
            }
            deadline = self
                .outer
                .next_control_ms(self.scope.current()?, elapsed_ms(self.start))?;
        }
        Ok(deadline)
    }
}

impl Drop for Worker {
    fn drop(&mut self) {
        self.outer.close_outer();
        self.scope.revoke();
    }
}
