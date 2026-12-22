//! One socket reader and one deadline loop per outer relay lease.
use super::{heap, BoundUdp};
use crate::{outbox, proxy::MAX_UDP};
use skyline::nn;
use crate::helper::Runner;
use std::{io, net::SocketAddrV4, sync::{Arc, Mutex, PoisonError, atomic::{AtomicBool, Ordering}},
    thread, time::{Duration, Instant}};

/// The lease loops run on helper threads kept for good: no thread ends with a lease.
static WORKERS: [Mutex<Runner<()>>; 4] = [const { Mutex::new(Runner::new()) }; 4];

const STACK_SIZE: usize = 32 * 1024;
const POLL_MS: u64 = 4;
pub(super) const BATCH: usize = 16;
pub(super) const ADMISSION_MS: u64 = 10_000;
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

pub(super) trait VisitScope: Send + Sync + 'static {
    fn stopped(&self) -> &AtomicBool;
    fn live(&self) -> bool;
}

pub(super) trait Protocol: Send + 'static {
    fn socket(&self) -> &BoundUdp;
    fn begin(&mut self, now: u64) -> SocketAddrV4;
    fn tick(&mut self, now: u64, local: SocketAddrV4) -> Result<(), &'static str>;
    fn deadline(&mut self, now: u64) -> Result<u64, &'static str>;
    fn packet(&mut self, at: u64, from: SocketAddrV4, bytes: &[u8]) -> Result<(), &'static str>;
    fn failed(&self, _reason: &'static str) {}
}

pub(super) struct Lease<S: VisitScope> {
    pub(super) scope: Arc<S>,
    pub(super) incoming: outbox::Reader,
    pub(super) retry: outbox::HeadRetry,
    /// The helper in `WORKERS` that runs this lease's loop.
    worker: Option<usize>,
}

impl<S: VisitScope> Lease<S> {
    pub(super) fn spawn<P: Protocol>(scope: Arc<S>, start: Instant,
        make: impl FnOnce(Arc<S>, outbox::Writer) -> P) -> io::Result<Self> {
        let (writer, incoming) = outbox::channel();
        let mut route = make(scope.clone(), writer);
        let active = scope.clone();
        let mut job = Some(move || heap::on_lease_worker(move || {
                if let Err(reason) = run(active.as_ref(), &mut route, start) {
                    route.failed(reason);
                }
                // Both readers end here. A Local Wireless room does not produce
                // Quickplay's Closed event. Lease::stop joins before replacement.
                crate::net_state::TAPS.withdraw_online();
            }));
        let mut worker = None;
        for (index, helper) in WORKERS.iter().enumerate() {
            let mut helper = helper.lock().unwrap_or_else(PoisonError::into_inner);
            if helper.is_none() {
                if job.take().is_some_and(|job| helper.start("ssc-lease", Some(STACK_SIZE), job)) { worker = Some(index); }
                break;
            }
        }
        let worker = worker.ok_or(io::ErrorKind::WouldBlock)?;
        Ok(Self { scope, incoming, retry: outbox::HeadRetry::default(), worker: Some(worker) })
    }

    pub(super) fn stop(&mut self) {
        self.scope.stopped().store(true, Ordering::Release);
        // As a join: wait for this lease's loop to end before anything replaces it.
        if let Some(worker) = self.worker.take() {
            let _ = WORKERS[worker].lock().unwrap_or_else(PoisonError::into_inner).wait();
        }
    }
}

impl<S: VisitScope> Drop for Lease<S> {
    fn drop(&mut self) { self.stop(); }
}

fn run(scope: &dyn VisitScope, route: &mut dyn Protocol, start: Instant) -> Result<(), &'static str> {
    let now = || start.elapsed().as_millis() as u64;
    if !scope.live() { return Ok(()); }
    configure_thread().map_err(|_| "Regional socket unavailable")?;
    if !scope.live() { return Ok(()); }
    let local = route.begin(now());
    let mut wire = vec![0; MAX_UDP];
    while scope.live() {
        let turn = now();
        route.tick(turn, local)?;
        let batch_end = turn.saturating_add(POLL_MS);
        for _ in 0..BATCH {
            let at = now();
            if !scope.live() || at >= batch_end.min(route.deadline(at)?) { break; }
            let input = route.socket().read_unlogged(&mut wire);
            if !scope.live() { return Ok(()); }
            let Some((from, len)) = input.map_err(|_| "Regional receive failed")? else { break };
            route.packet(now(), from, &wire[..len])?;
        }
        let at = now();
        let delay = route.deadline(at)?.saturating_sub(at).clamp(1, POLL_MS);
        thread::sleep(Duration::from_millis(delay));
    }
    Ok(())
}
