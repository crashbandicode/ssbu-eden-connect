//! Wakes the room worker early instead of letting a datagram wait out the forwarding period.
//!
//! The worker's end-of-pass sleep is a timed wait with the same timeout as the sleep it
//! replaces, so a worker that nobody wakes runs exactly as before. Two sources end the wait:
//! - the game's send hook, after it has queued a datagram in the outbox ([`Wake::sent`]);
//! - the room socket's readiness waiter, a plugin thread that blocks in `poll` on the room
//!   socket and never reads it ([`Wake::readable`]).
//!
//! The hook side is atomics only, plus one signal when the worker is actually waiting. The
//! signal never blocks and takes no lock (on the console: `nn::os::SignalConditionVariable`,
//! which is the kernel call `svcSignalProcessWideKey`; the hook never touches the mutex that
//! the worker waits with). A signal that lands between the worker's last check and the start
//! of its wait is lost: the worker then wakes at its timeout, which is today's behaviour.
//!
//! The waiter's own wait is an SDK condition variable on the console (no std `Condvar`, so
//! neither the 8-byte storage overrun nor the timed-wait deadline layout of this toolchain's
//! std applies), the waiter is an `nn::os` thread at the worker's priority (no std thread
//! object), and its `poll` timeout is only the bound on Leave, not a data poll.
use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU64, Ordering::SeqCst};
use std::time::{Duration, Instant};

/// The waiter's lock and wait: checks under the lock, waits with a timeout, wakes all.
pub trait Lot: Sync + Default {
    /// Waits while `blocked()` holds (checked under the lock), at most `limit`.
    fn wait_while(&self, limit: Duration, blocked: &dyn Fn() -> bool);
    /// Wakes every waiter. Takes the lock briefly so a waiter between check and wait is not missed.
    fn notify(&self);
}

/// Host stand-in (tests): std's mutex and condition variable.
#[derive(Default)]
pub struct StdLot { lock: std::sync::Mutex<()>, cv: std::sync::Condvar }
impl Lot for StdLot {
    fn wait_while(&self, limit: Duration, blocked: &dyn Fn() -> bool) {
        let end = Instant::now() + limit;
        let mut guard = self.lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
        while blocked() {
            let now = Instant::now();
            if now >= end { break; }
            guard = self.cv.wait_timeout(guard, end - now).unwrap_or_else(std::sync::PoisonError::into_inner).0;
        }
    }
    fn notify(&self) {
        drop(self.lock.lock().unwrap_or_else(std::sync::PoisonError::into_inner));
        self.cv.notify_all();
    }
}
#[cfg(target_os = "switch")]
pub type DefaultLot = horizon::Kernel;
#[cfg(not(target_os = "switch"))]
pub type DefaultLot = StdLot;

/// Shortest time between the starts of two passes woken by an event: at most 2,000 such
/// passes a second, whatever the game sends or the network delivers.
pub const FLOOR: Duration = Duration::from_micros(500);

/// A timer pass can fall between two event passes. It neither consumes an
/// event slot nor makes the next one available early. `event` is what woke the pass, not
/// whether it runs in full: an event pass that runs in full still takes a slot.
pub fn event_floor(previous: Option<Instant>, event: bool, start: Instant) -> Option<Instant> {
    if event { Some(start + FLOOR) } else { previous.filter(|until| *until > start) }
}

/// The worker's sleep after a pass, as before this module: 1 ms when the pass stopped reading
/// the room socket with datagrams still queued, else the forwarding period.
pub const fn period_ms(behind: bool, room_session: bool, native_forward: bool) -> u64 {
    if behind { 1 } else { crate::outbox::forward_period_ms(room_session, native_forward) }
}

/// The wait the worker sleeps in and the signal that ends it.
pub trait Signal: Sync {
    /// Ends a `wait` in progress. Never blocks and takes no lock. With nobody waiting the
    /// signal may be lost.
    fn signal(&self);
    /// Waits for at most `timeout`. It may return early without a signal.
    fn wait(&self, timeout: Duration);
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Woken {
    /// The deadline passed: the next pass is a full one.
    Timeout,
    /// The game queued a datagram or the room socket has data: a room-only pass.
    Event,
}

pub struct Wake<S, L = DefaultLot> {
    /// The worker is about to wait or waiting. Whoever clears it signals.
    armed: AtomicBool,
    /// The game queued a datagram since the current pass began.
    pending: AtomicBool,
    /// The room socket had data since the current pass began.
    ready: AtomicBool,
    pub rx: Rx<L>,
    signal: S,
}

impl<S: Signal> Wake<S> {
    pub fn new(signal: S) -> Self {
        Self { armed: AtomicBool::new(false), pending: AtomicBool::new(false), ready: AtomicBool::new(false), rx: Rx::default(), signal }
    }
}

impl<S: Signal, L: Lot> Wake<S, L> {
    /// Game thread, after a datagram was queued. Atomics only, and one signal when the
    /// worker waits. No lock, no allocation, no socket call, never waits.
    #[inline]
    pub fn sent(&self) {
        self.pending.store(true, SeqCst);
        self.poke();
    }
    /// Readiness waiter: the room socket has data to read.
    pub fn readable(&self) {
        self.ready.store(true, SeqCst);
        self.poke();
    }
    /// Worker: the outbox drain stopped at its batch bound with frames left.
    pub fn more(&self) { self.pending.store(true, SeqCst); }
    /// One signal, only when the worker waits; otherwise it is served when the worker next
    /// checks.
    #[inline]
    fn poke(&self) {
        if self.armed.swap(false, SeqCst) { self.signal.signal(); }
    }
    /// Worker, first thing in a pass: what woke it is served by this pass.
    pub fn begin(&self) {
        self.pending.store(false, SeqCst);
        self.ready.store(false, SeqCst);
        self.rx.begun.fetch_add(1, SeqCst);
    }
    fn woken(&self) -> bool { self.pending.load(SeqCst) || self.ready.load(SeqCst) }
    /// Worker, after a pass: waits until `deadline`, or until an event arrives. An event ends
    /// the wait no sooner than `not_before` (the [`FLOOR`] after a pass an event woke).
    #[inline(never)]
    pub fn wait(&self, deadline: Instant, not_before: Option<Instant>) -> Woken {
        if let Some(floor) = not_before {
            let now = Instant::now();
            if now < floor { std::thread::sleep(floor.min(deadline) - now); }
        }
        loop {
            let now = Instant::now();
            if now >= deadline { return Woken::Timeout; }
            // Armed before the check: a sender either sees the flag and signals, or its
            // datagram is already visible here.
            self.armed.store(true, SeqCst);
            if !self.woken() { self.signal.wait(deadline - now); }
            self.armed.store(false, SeqCst);
            // A lost signal leaves pending work at the timeout. The due full
            // pass also serves it, without slipping a light pass in first.
            if self.woken() {
                return if Instant::now() >= deadline { Woken::Timeout } else { Woken::Event };
            }
        }
    }
}

/// What the worker and the readiness waiter share. Plugin threads only: the game never
/// touches it.
pub struct Rx<L = DefaultLot> {
    /// The room socket the waiter watches; negative while there is none.
    target: AtomicI32,
    /// Descriptor claimed by the single poller. Never accessed by game hooks.
    polling: AtomicI32,
    /// Passes begun and passes finished.
    begun: AtomicU64,
    done: AtomicU64,
    /// Full passes finished.
    full: AtomicU64,
    /// The waiter waits on `lot` and wants to hear of every finished pass.
    waiting: AtomicBool,
    lot: L,
}

impl<L: Lot> Default for Rx<L> {
    fn default() -> Self {
        Self { target: AtomicI32::new(-1), polling: AtomicI32::new(-1), begun: AtomicU64::new(0), done: AtomicU64::new(0), full: AtomicU64::new(0), waiting: AtomicBool::new(false), lot: L::default() }
    }
}

impl<L: Lot> Rx<L> {
    /// Worker, after a pass: the socket to watch (negative: none) and that the pass ended.
    #[inline(never)]
    pub fn finished(&self, target: i32, full: bool) {
        let moved = self.target.swap(target, SeqCst) != target;
        self.done.store(self.begun.load(SeqCst), SeqCst);
        if full { self.full.fetch_add(1, SeqCst); }
        // The waiter holds the lock only to check and to start waiting, so this never waits
        // behind its poll.
        if moved || self.waiting.load(SeqCst) { self.lot.notify(); }
    }
    pub fn target(&self) -> i32 { self.target.load(SeqCst) }
    /// Single waiter only. Announce before rechecking: in the SeqCst order
    /// either close sees this claim or we see the revocation and skip poll.
    pub fn poll_once(&self, fd: i32, poll: impl FnOnce() -> Polled) -> Polled {
        self.polling.store(fd, SeqCst);
        let result = if fd >= 0 && self.target() == fd { poll() } else { Polled::Quiet };
        self.polling.store(-1, SeqCst);
        if self.target() != fd {
            self.lot.notify();
            Polled::Quiet
        } else {
            result
        }
    }
    /// Socket owner before close, including when a pass has already retargeted.
    /// Wait for at most the outstanding poll, never holding the lot across it.
    /// A timeout alone is not proof that the waiter has returned from the SDK.
    pub fn unwatch(&self, fd: i32) {
        if fd < 0 { return; }
        if self.target.compare_exchange(fd, -1, SeqCst, SeqCst).is_ok() {
            self.lot.notify();
        }
        let outstanding = || self.polling.load(SeqCst) == fd;
        while outstanding() {
            self.lot.wait_while(Duration::from_millis(POLL_MS as u64), &outstanding);
        }
    }
    /// Waiter: blocks until `until` holds, the watched socket changes, or `limit` passes.
    pub fn park(&self, limit: Duration, until: impl Fn(&Self) -> bool) {
        let fd = self.target();
        self.waiting.store(true, SeqCst);
        self.lot.wait_while(limit, &|| !until(self) && self.target() == fd);
        self.waiting.store(false, SeqCst);
    }
    /// The number of the pass now running (or the last one, between passes).
    pub fn begun(&self) -> u64 { self.begun.load(SeqCst) }
    /// A pass that began after pass `seen` has finished.
    pub fn passed(&self, seen: u64) -> bool { self.done.load(SeqCst) > seen }
    pub fn full_passes(&self) -> u64 { self.full.load(SeqCst) }
}

/// How long the readiness waiter blocks in one `poll` before it looks at the target again.
/// Data ends the poll at once; this is only the bound on how long it can watch a socket the
/// worker has given up (Leave, a new room) and the idle cost (4 returns a second, joined and
/// silent).
pub const POLL_MS: i32 = 250;
/// The longest the waiter waits for the worker to serve one wake.
pub const SERVE_LIMIT: Duration = Duration::from_millis(100);
/// The longest the waiter parks before it looks again without being told.
pub const PARK_LIMIT: Duration = Duration::from_secs(1);
/// The readiness waiter's stack, on the heap: its own chain is about 1.2 KiB (`poll`, one
/// signal, a condition-variable wait); the rest is the 16 KiB kept for SDK, libc and indirect
/// calls, as for the other plugin threads.
pub const WATCH_STACK: usize = 32 * 1024;

/// What the readiness waiter does after one `poll`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Polled {
    /// Nothing arrived in time.
    Quiet,
    /// The socket has data.
    Readable,
    /// An error, or a socket that is closed or replaced.
    Failed,
}

/// One turn of the readiness waiter, after its `poll` (`received` counts the worker's socket
/// reads). Never reads the socket.
pub fn watch_turn<S: Signal, L: Lot>(wake: &Wake<S, L>, polled: Polled, received: &dyn Fn() -> u64) {
    let rx = &wake.rx;
    match polled {
        Polled::Quiet => (),
        Polled::Failed => {
            // Not again before the worker's next full pass (or a new socket): no spin.
            let full = rx.full_passes();
            rx.park(SERVE_LIMIT, |rx| rx.full_passes() != full);
        }
        Polled::Readable => {
            let read = received();
            let seen = rx.begun();
            wake.readable();
            // Poll is level-triggered: wait until a pass that began after this wake has
            // read the socket before polling again.
            rx.park(SERVE_LIMIT, |rx| rx.passed(seen));
            if received() == read {
                // That pass read nothing (the socket is not the room transport's to read on
                // this pass): no new wake before the next full pass.
                let full = rx.full_passes();
                rx.park(SERVE_LIMIT, |rx| rx.full_passes() != full);
            }
        }
    }
}

#[cfg(target_os = "switch")]
pub mod horizon {
    //! The console signal: an `nn::os` condition variable that only the worker waits on, with
    //! a mutex that only the worker takes.
    use super::{Lot, Polled, Signal, Wake};
    use skyline::{libc, nn};
    use std::cell::UnsafeCell;
    use std::mem::MaybeUninit;
    use std::sync::atomic::{AtomicPtr, Ordering::Acquire, Ordering::Release};
    use std::time::{Duration, Instant};

    /// Room for an SDK object (`ConditionVariableType` is 8 bytes and `MutexType` 32 in this
    /// SDK; nnsdk 0.6 does not give the first one its real size). They never move once set up.
    #[repr(C, align(16))]
    struct Storage(UnsafeCell<[u8; 64]>);

    pub struct Kernel { cv: Storage, mutex: Storage }
    // The SDK objects are made for use from several threads.
    unsafe impl Sync for Kernel {}

    impl Kernel {
        fn empty() -> Self { Self { cv: Storage(UnsafeCell::new([0; 64])), mutex: Storage(UnsafeCell::new([0; 64])) } }
        fn cv(&self) -> *mut nn::os::ConditionVariableType { self.cv.0.get().cast() }
        fn mutex(&self) -> *mut nn::os::MutexType { self.mutex.0.get().cast() }
        /// In place, once, where the object stays.
        unsafe fn init(&self) {
            unsafe {
                nn::os::InitializeConditionVariable(self.cv());
                nn::os::InitializeMutex(self.mutex(), false, 0);
            }
        }
    }
    impl Default for Kernel { fn default() -> Self { Self::empty() } }

    fn span(d: Duration) -> nn::TimeSpan { nn::TimeSpan { nanoseconds: d.as_nanos().min(u128::from(u64::MAX)) as u64 } }

    /// The waiter's lot: SDK mutex + condition variable, timeout as an SDK `TimeSpan`
    /// (no timespec, no std condvar). Only plugin threads take this mutex: the waiter while it
    /// checks/waits, the worker for a moment in `notify`.
    impl Lot for Kernel {
        fn wait_while(&self, limit: Duration, blocked: &dyn Fn() -> bool) {
            let end = Instant::now() + limit;
            unsafe {
                nn::os::LockMutex(self.mutex());
                while blocked() {
                    let now = Instant::now();
                    if now >= end { break; }
                    nn::os::TimedWaitConditionVariable(self.cv(), self.mutex(), span(end - now));
                }
                nn::os::UnlockMutex(self.mutex());
            }
        }
        fn notify(&self) {
            unsafe {
                nn::os::LockMutex(self.mutex());
                nn::os::UnlockMutex(self.mutex());
                nn::os::BroadcastConditionVariable(self.cv());
            }
        }
    }

    impl Signal for Kernel {
        // `svcSignalProcessWideKey` through the SDK: it wakes a waiter or does nothing. The
        // caller never takes the mutex and never waits.
        #[inline]
        fn signal(&self) { unsafe { nn::os::SignalConditionVariable(self.cv()) } }
        fn wait(&self, timeout: Duration) {
            unsafe {
                nn::os::LockMutex(self.mutex());
                nn::os::TimedWaitConditionVariable(self.cv(), self.mutex(), span(timeout));
                nn::os::UnlockMutex(self.mutex());
            }
        }
    }

    static WAKE: AtomicPtr<Wake<Kernel>> = AtomicPtr::new(std::ptr::null_mut());
    static RECEIVED: AtomicPtr<()> = AtomicPtr::new(std::ptr::null_mut());

    /// Worker start (once): sets up the wake and starts the readiness waiter. `false` when the
    /// waiter could not start; the send wake works without it. The waiter is an `nn::os`
    /// thread created like the worker (same priority, cores from `thread_cores`), with a 32 KiB heap stack
    /// allocated once; no std thread object, so no std condvar anywhere on the wake path.
    pub fn install(received: fn() -> u64) -> (&'static Wake<Kernel>, bool) {
        let wake: &'static Wake<Kernel> = Box::leak(Box::new(Wake::new(Kernel::empty())));
        // In place, where they stay.
        unsafe { wake.signal.init(); wake.rx.lot.init(); }
        WAKE.store((wake as *const Wake<Kernel>).cast_mut(), Release);
        RECEIVED.store(received as *mut (), Release);
        let Ok(layout) = std::alloc::Layout::from_size_align(super::WATCH_STACK, 4096) else { return (wake, false) };
        let stack = unsafe { std::alloc::alloc(layout) };
        if stack.is_null() { return (wake, false); }
        let thread: &'static mut MaybeUninit<nn::os::ThreadType> = Box::leak(Box::new(MaybeUninit::uninit()));
        let started = unsafe {
            let t = thread.as_mut_ptr();
            let priority = nn::os::GetThreadPriority(nn::os::GetCurrentThread());
            let ok = nn::os::CreateThread(t, watch_entry, std::ptr::null_mut(), stack.cast(), super::WATCH_STACK, priority) == 0;
            if ok {
                nn::os::SetThreadNamePointer(t, c"ssc-room-wake".as_ptr().cast());
                crate::thread_cores::store(crate::thread_cores::WAITER, crate::thread_cores::apply(t));
                nn::os::StartThread(t);
            } else {
                std::alloc::dealloc(stack, layout);
            }
            ok
        };
        (wake, started)
    }

    extern "C" fn watch_entry(_: *mut libc::c_void) {
        let (Some(wake), received) = (unsafe { WAKE.load(Acquire).as_ref() }, RECEIVED.load(Acquire)) else { return };
        if received.is_null() { return; }
        // SAFETY: stored from a `fn() -> u64` in `install` before the thread started.
        let received: fn() -> u64 = unsafe { std::mem::transmute::<*mut (), fn() -> u64>(received) };
        watch(wake, received);
    }

    /// Game thread (the send hook), after a datagram was queued: one atomic load, then
    /// [`Wake::sent`].
    #[inline]
    pub fn sent() {
        if let Some(wake) = unsafe { WAKE.load(Acquire).as_ref() } { wake.sent(); }
    }

    /// Plugin socket owners only. Called before returning the descriptor to the OS.
    pub fn before_close(fd: i32) {
        if let Some(wake) = unsafe { WAKE.load(Acquire).as_ref() } { wake.rx.unwatch(fd); }
    }

    /// The readiness waiter. It polls the room socket and never reads it; the worker stays
    /// the socket's only reader and ENet stays on one thread. It never ends.
    fn watch(wake: &'static Wake<Kernel>, received: fn() -> u64) {
        let rx = &wake.rx;
        loop {
            let fd = rx.target();
            if fd < 0 {
                rx.park(super::PARK_LIMIT, |rx| rx.target() >= 0);
                continue;
            }
            let polled = rx.poll_once(fd, || {
                let mut p = libc::pollfd { fd, events: libc::POLLIN, revents: 0 };
                let n = unsafe { libc::poll(&mut p, 1, super::POLL_MS) };
                if n == 0 { Polled::Quiet }
                else if n > 0 && p.revents & libc::POLLIN != 0 { Polled::Readable }
                else { Polled::Failed }
            });
            super::watch_turn(wake, polled, &received);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Condvar, Mutex, mpsc};

    /// Counts signals; a signal ends no wait (as a signal lost before the wait began).
    #[derive(Default)]
    struct Lost { signals: AtomicU64, waits: AtomicU64 }
    impl Signal for Lost {
        fn signal(&self) { self.signals.fetch_add(1, SeqCst); }
        fn wait(&self, timeout: Duration) { self.waits.fetch_add(1, SeqCst); std::thread::sleep(timeout); }
    }

    /// A host stand-in for the console signal: the waiter takes the mutex, the signal does not.
    #[derive(Default)]
    struct Host { lock: Mutex<()>, cv: Condvar }
    impl Signal for Host {
        fn signal(&self) { self.cv.notify_one(); }
        fn wait(&self, timeout: Duration) {
            let guard = self.lock.lock().unwrap();
            drop(self.cv.wait_timeout(guard, timeout).unwrap());
        }
    }

    #[test]
    fn stale_sample_never_polls() {
        let rx = Rx::<StdLot>::default();
        rx.finished(3, true);
        let old = rx.target();
        rx.unwatch(old);
        rx.finished(4, true);
        assert_eq!(rx.poll_once(old, || panic!("stale poll")), Polled::Quiet);
        assert_eq!(rx.poll_once(4, || Polled::Readable), Polled::Readable);
        rx.unwatch(4);
        rx.finished(old, true);
        assert_eq!(rx.poll_once(old, || Polled::Readable), Polled::Readable);
    }

    #[test]
    fn close_drains_one_claim() {
        let rx = Arc::new(Rx::<StdLot>::default());
        rx.finished(3, true);
        let (entered, started) = mpsc::channel();
        let (release, resume) = mpsc::channel();
        let waiter = rx.clone();
        let poll = std::thread::spawn(move || waiter.poll_once(3, || {
            entered.send(()).unwrap();
            resume.recv_timeout(Duration::from_secs(5)).unwrap();
            Polled::Readable
        }));
        started.recv_timeout(Duration::from_secs(5)).unwrap();
        let owner = rx.clone();
        let close = std::thread::spawn(move || owner.unwatch(3));
        rx.lot.wait_while(Duration::from_secs(5), &|| rx.target() == 3);
        assert_eq!(rx.target(), -1);
        assert!(!close.is_finished());
        release.send(()).unwrap();
        assert_eq!(poll.join().unwrap(), Polled::Quiet);
        close.join().unwrap();
        assert_eq!(rx.polling.load(SeqCst), -1);
    }

    #[test]
    fn period_is_unchanged() {
        assert_eq!(period_ms(false, true, false), 5);
        assert_eq!(period_ms(false, false, true), 5);
        assert_eq!(period_ms(false, false, false), 100);
        assert_eq!(period_ms(true, true, false), 1);
    }

    #[test]
    fn a_send_signals_only_a_waiting_worker_and_once() {
        let wake = Wake::new(Lost::default());
        wake.sent();
        assert_eq!(wake.signal.signals.load(SeqCst), 0, "nobody waits: no signal");
        wake.armed.store(true, SeqCst);
        wake.sent();
        wake.sent();
        wake.readable();
        assert_eq!(wake.signal.signals.load(SeqCst), 1, "one signal per wait");
        assert!(!wake.armed.load(SeqCst));
    }

    #[test]
    fn idle_wait_lasts_the_whole_period() {
        let wake = Wake::new(Host::default());
        let start = Instant::now();
        assert_eq!(wake.wait(start + Duration::from_millis(100), None), Woken::Timeout);
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(100) && took < Duration::from_secs(2), "{took:?}");
    }

    #[test]
    fn work_queued_before_the_wait_ends_it_at_once() {
        let wake = Wake::new(Lost::default());
        wake.sent();
        let start = Instant::now();
        assert_eq!(wake.wait(start + Duration::from_secs(5), None), Woken::Event);
        assert!(start.elapsed() < Duration::from_secs(1));
        assert_eq!(wake.signal.waits.load(SeqCst), 0);
        wake.begin();
        assert_eq!(wake.wait(Instant::now() + Duration::from_millis(20), None), Woken::Timeout, "served by the pass");
    }

    /// A send in the window between the worker's check and its wait loses its signal; the
    /// worker still serves it within one timeout.
    #[test]
    fn a_lost_signal_is_served_within_one_timeout() {
        struct Racing { wake: std::sync::OnceLock<std::sync::Weak<Wake<Racing>>>, lost: AtomicU64 }
        impl Signal for Racing {
            fn signal(&self) { self.lost.fetch_add(1, SeqCst); }
            fn wait(&self, timeout: Duration) {
                // The game queues a datagram right before the wait starts; its signal is lost.
                if let Some(wake) = self.wake.get().and_then(std::sync::Weak::upgrade) { wake.sent(); }
                std::thread::sleep(timeout);
            }
        }
        let wake = Arc::new(Wake::new(Racing { wake: std::sync::OnceLock::new(), lost: AtomicU64::new(0) }));
        assert!(wake.signal.wake.set(Arc::downgrade(&wake)).is_ok());
        let start = Instant::now();
        let timeout = Duration::from_millis(50);
        assert_eq!(wake.wait(start + timeout, None), Woken::Timeout, "the full pass is due");
        assert!(wake.woken(), "the full pass still has the pending work");
        let took = start.elapsed();
        assert!(took >= timeout && took < timeout + Duration::from_secs(1), "{took:?}");
        assert_eq!(wake.signal.lost.load(SeqCst), 1);
    }

    #[test]
    fn a_send_wakes_a_waiting_worker() {
        let wake = Arc::new(Wake::new(Host::default()));
        let worker = { let wake = wake.clone(); std::thread::spawn(move || {
            let start = Instant::now();
            (wake.wait(start + Duration::from_secs(10), None), start.elapsed())
        }) };
        while !wake.armed.load(SeqCst) { std::thread::yield_now(); }
        std::thread::sleep(Duration::from_millis(20));
        wake.sent();
        let (woken, took) = worker.join().unwrap();
        assert_eq!(woken, Woken::Event);
        assert!(took < Duration::from_secs(5), "{took:?}");
    }

    /// The hook side never takes the worker's mutex: it returns while another thread holds it.
    #[test]
    fn the_send_path_takes_no_lock() {
        let wake = Arc::new(Wake::new(Host::default()));
        let held = wake.signal.lock.lock().unwrap();
        wake.armed.store(true, SeqCst);
        let (tx, rx) = mpsc::channel();
        let sender = { let wake = wake.clone(); std::thread::spawn(move || { wake.sent(); tx.send(()).unwrap(); }) };
        assert!(rx.recv_timeout(Duration::from_secs(5)).is_ok(), "sent() waited on the lock");
        drop(held);
        sender.join().unwrap();
        assert!(!wake.armed.load(SeqCst), "the send cleared the flag and signalled");
    }

    #[test]
    fn floor_spaces_event_passes() {
        let wake = Wake::new(Lost::default());
        wake.sent();
        let start = Instant::now();
        assert_eq!(wake.wait(start + Duration::from_secs(5), Some(start + FLOOR)), Woken::Event);
        assert!(start.elapsed() >= FLOOR);
    }

    #[test]
    fn a_full_pass_between_events_keeps_the_floor() {
        let event = Instant::now();
        let floor = event_floor(None, true, event);
        let timer = event + Duration::from_micros(100);
        let through_timer = event_floor(floor, false, timer);
        assert_eq!(through_timer, Some(event + FLOOR));
        assert_eq!(event_floor(through_timer, false, timer + Duration::from_micros(50)), floor);
        assert_eq!(event_floor(through_timer, false, event + FLOOR), None);
        assert_eq!(event_floor(floor, true, event + FLOOR), Some(event + FLOOR + FLOOR));
    }

    #[test]
    fn an_event_pass_run_in_full_still_takes_the_floor() {
        // A lost scene turns an event pass into a full one; the floor still follows the event.
        let start = Instant::now();
        assert_eq!(event_floor(None, true, start), Some(start + FLOOR));
        let later = start + Duration::from_micros(200);
        assert_eq!(event_floor(Some(start + FLOOR), true, later), Some(later + FLOOR));
    }

    #[test]
    fn floor_never_passes_the_deadline() {
        let wake = Wake::new(Lost::default());
        wake.sent();
        let start = Instant::now();
        assert_eq!(wake.wait(start, Some(start + Duration::from_secs(5))), Woken::Timeout);
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    #[test]
    fn readable_waits_for_a_pass_that_began_after_the_wake() {
        let wake = Arc::new(Wake::new(Lost::default()));
        let reads = Arc::new(AtomicU64::new(0));
        wake.rx.finished(3, true); // the waiter watches socket 3
        wake.begin(); // a pass is running when the data arrives
        let waiter = { let (wake, reads) = (wake.clone(), reads.clone()); std::thread::spawn(move || {
            let start = Instant::now();
            watch_turn(&wake, Polled::Readable, &|| reads.load(SeqCst));
            start.elapsed()
        }) };
        while !wake.ready.load(SeqCst) { std::thread::yield_now(); }
        std::thread::sleep(Duration::from_millis(10));
        wake.rx.finished(3, true); // the running pass ends: not enough
        std::thread::sleep(Duration::from_millis(10));
        assert!(!waiter.is_finished());
        wake.begin();
        reads.fetch_add(1, SeqCst);
        wake.rx.finished(3, false);
        let took = waiter.join().unwrap();
        assert!(took < SERVE_LIMIT, "{took:?}");
    }

    #[test]
    fn a_pass_that_reads_nothing_holds_the_waiter_until_a_full_pass() {
        let wake = Arc::new(Wake::new(Lost::default()));
        wake.rx.finished(3, true);
        let waiter = { let wake = wake.clone(); std::thread::spawn(move || watch_turn(&wake, Polled::Readable, &|| 0)) };
        while !wake.ready.load(SeqCst) { std::thread::yield_now(); }
        wake.begin();
        wake.rx.finished(3, false);
        std::thread::sleep(Duration::from_millis(20));
        assert!(!waiter.is_finished(), "a room-only pass that read nothing does not release it");
        wake.begin();
        wake.rx.finished(3, true);
        waiter.join().unwrap();
    }

    #[test]
    fn a_new_target_releases_a_parked_waiter() {
        let wake = Arc::new(Wake::new(Lost::default()));
        let waiter = { let wake = wake.clone(); std::thread::spawn(move || {
            let start = Instant::now();
            wake.rx.park(Duration::from_secs(10), |rx| rx.target() >= 0);
            start.elapsed()
        }) };
        std::thread::sleep(Duration::from_millis(20));
        wake.rx.finished(7, false);
        assert!(waiter.join().unwrap() < Duration::from_secs(5));
    }

    /// Leave: the pass that gave the room up ends with no target. A waiter held on the old
    /// socket is let go by that pass, not by its own limit, and its next turn finds nothing
    /// to poll, so the old socket is polled at most once more (one `POLL_MS`).
    #[test]
    fn leave_lets_a_waiter_held_on_the_old_socket_go_at_once() {
        let wake = Arc::new(Wake::new(Lost::default()));
        wake.rx.finished(3, true);
        let (tx, rx) = mpsc::channel();
        let waiter = { let wake = wake.clone(); std::thread::spawn(move || {
            tx.send(()).unwrap();
            let start = Instant::now();
            watch_turn(&wake, Polled::Failed, &|| 0);
            (start.elapsed(), wake.rx.target())
        }) };
        rx.recv().unwrap();
        while !wake.rx.waiting.load(SeqCst) { std::thread::yield_now(); }
        wake.rx.finished(-1, false);
        let (took, target) = waiter.join().unwrap();
        assert!(took < SERVE_LIMIT, "{took:?}");
        assert!(target < 0, "the next turn parks instead of polling");
        assert!(!wake.ready.load(SeqCst), "the waiter never reported the old socket");
    }
}
