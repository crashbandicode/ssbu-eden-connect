//! Private one-shot notification for the two synchronous station operations.
//! Never reuse an event between requests; the SDK state-change reader is separate.
use crate::ldn::CONNECTION_FAILED;
use std::{
    sync::atomic::{AtomicU32, Ordering},
    time::{Duration, Instant},
};

// One second of discovery and one second for worker scheduling and publication.
pub const SCAN_BOUND: Duration = Duration::from_secs(2);
// LANDiscovery::Connect in Eden 3c9c161a4a uses a one-second association window.
pub const CONNECT_BOUND: Duration = Duration::from_secs(1);
pub fn connect_bound(ip: Option<[u8;4]>) -> Duration {
    if ip.is_some_and(|ip|crate::relay::index(ip.into()).is_some()){Duration::from_secs(5)}else{CONNECT_BOUND}
}
const PENDING: u32 = u32::MAX;
/// Ruling 1062 B2: the request's time ran out (never an SDK result). A Scan answers it as
/// success with no rooms; every other reader sees CONNECTION_FAILED, as before.
pub const TIMED_OUT: u32 = u32::MAX - 1;
fn visible(rc: u32) -> u32 { if rc == TIMED_OUT { CONNECTION_FAILED } else { rc } }

pub trait Notify {
    fn signal(&self);
    fn wait(&self, remaining: Duration);
}

pub struct Completion<N> {
    id: (u32, u64),
    deadline: Instant,
    status: AtomicU32,
    event: N,
}

impl<N: Notify> Completion<N> {
    pub fn new(id: (u32, u64), deadline: Instant, event: N) -> Self {
        Self {
            id,
            deadline,
            status: AtomicU32::new(PENDING),
            event,
        }
    }
    fn finish(&self, rc: u32) -> bool {
        if rc == PENDING
            || self
                .status
                .compare_exchange(PENDING, rc, Ordering::AcqRel, Ordering::Acquire)
                .is_err()
        {
            return false;
        }
        self.event.signal();
        true
    }
    /// Reply bytes must already be in request-owned storage. No caller output
    /// pointer is needed on the worker, including when a waiter expires early.
    pub fn publish(&self, id: (u32, u64), now: Instant, rc: u32) -> bool {
        id == self.id
            && self.finish(if now >= self.deadline {
                TIMED_OUT
            } else {
                rc
            })
    }
    pub(crate) fn pending_at(&self, now: Instant) -> bool {
        now < self.deadline && self.result().is_none()
    }
    pub fn cancel(&self) {
        self.finish(CONNECTION_FAILED);
    }
    /// The worker found the request past its deadline: its time ran out, unless it ended first.
    pub fn expire(&self, now: Instant) {
        if now >= self.deadline { self.finish(TIMED_OUT); } else { self.cancel(); }
    }
    pub fn result(&self) -> Option<u32> {
        let rc = self.status.load(Ordering::Acquire);
        (rc != PENDING).then_some(visible(rc))
    }
    pub fn ran_out(&self) -> bool {
        self.status.load(Ordering::Acquire) == TIMED_OUT
    }
    /// Called by the sole LDN waiter. A signal which precedes wait is retained.
    pub fn wait(&self) -> u32 {
        visible(self.settle())
    }
    /// As `wait`, but a request whose time ran out reads TIMED_OUT.
    pub fn settle(&self) -> u32 {
        if self.status.load(Ordering::Acquire) == PENDING {
            let remaining = self.deadline.saturating_duration_since(Instant::now());
            if !remaining.is_zero() {
                self.event.wait(remaining);
            }
        }
        // Woken without a result: past the deadline its time ran out, before it a failure.
        let ended = if Instant::now() >= self.deadline { TIMED_OUT } else { CONNECTION_FAILED };
        match self.status.compare_exchange(PENDING, ended, Ordering::AcqRel, Ordering::Acquire) {
            Ok(_) => ended,
            Err(rc) => rc,
        }
    }
}

/// Ruling 1062 B2: the game's thread notes that a search ran out of time; the worker writes
/// one events.log line for the first one per boot. Hooks never write the log themselves.
pub struct RanOut {
    noted: std::sync::atomic::AtomicBool,
    logged: std::sync::atomic::AtomicBool,
}
impl RanOut {
    pub const fn new() -> Self {
        Self { noted: std::sync::atomic::AtomicBool::new(false), logged: std::sync::atomic::AtomicBool::new(false) }
    }
    pub fn note(&self) {
        self.noted.store(true, Ordering::Release);
    }
    /// True once per boot, on the worker pass after the first noted search.
    pub fn take_first(&self) -> bool {
        self.noted.swap(false, Ordering::AcqRel) && !self.logged.swap(true, Ordering::AcqRel)
    }
}
impl Default for RanOut {
    fn default() -> Self { Self::new() }
}

#[cfg(target_os = "switch")]
pub mod sdk {
    use super::*;
    use skyline::nn::{self, os};
    use std::{cell::UnsafeCell, mem::MaybeUninit};

    pub struct Event(Box<UnsafeCell<MaybeUninit<os::EventType>>>);
    // The allocation never moves. Its only concurrent users call the SDK's
    // thread-safe signal/wait operations, and finalization needs exclusive ownership.
    unsafe impl Sync for Event {}
    unsafe impl Send for Event {}
    impl Event {
        /// Worker only. No allocation or event initialization on a hook thread.
        pub fn prepare() -> Self {
            let e = Self(Box::new(UnsafeCell::new(MaybeUninit::uninit())));
            unsafe {
                os::InitializeEvent(
                    e.raw(),
                    false,
                    os::EventClearMode_EventClearMode_ManualClear,
                )
            };
            e
        }
        fn raw(&self) -> *mut os::EventType {
            self.0.get().cast()
        }
    }
    impl Notify for Event {
        fn signal(&self) {
            unsafe { os::SignalEvent(self.raw()) }
        }
        fn wait(&self, remaining: Duration) {
            unsafe {
                os::TimedWaitEvent(
                    self.raw(),
                    nn::TimeSpan {
                        nanoseconds: remaining.as_nanos().min(u128::from(u64::MAX)) as u64,
                    },
                )
            };
        }
    }
    impl Drop for Event {
        fn drop(&mut self) {
            unsafe { os::FinalizeEvent(self.raw()) }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Condvar, Mutex};
    #[derive(Default)]
    struct Event(Mutex<bool>, Condvar);
    impl Notify for Event {
        fn signal(&self) {
            *self.0.lock().unwrap() = true;
            self.1.notify_one();
        }
        fn wait(&self, d: Duration) {
            drop(
                self.1
                    .wait_timeout_while(self.0.lock().unwrap(), d, |v| !*v)
                    .unwrap(),
            );
        }
    }
    #[test]
    fn synchronous_request_lifetime() {
        let id = (1, 4);
        let now = Instant::now();
        let end = now + CONNECT_BOUND;
        let c = Completion::new(id, end, Event::default());
        assert!(!c.publish((2, 4), now, 0));
        assert!(!c.publish((1, 3), now, 0));
        assert!(c.publish(id, now, 0));
        assert_eq!(c.wait(), 0);
        let c = Completion::new(id, now, Event::default());
        assert_eq!(c.wait(), CONNECTION_FAILED);
        assert!(!c.publish(id, now, 0));
        let c = Completion::new(id, end, Event::default());
        assert!(c.publish(id, end, 0));
        assert_eq!(c.wait(), CONNECTION_FAILED);
    }
    #[test]
    fn a_search_that_ran_out_is_logged_once_per_boot() {
        let r = RanOut::new();
        assert!(!r.take_first());
        r.note();
        assert!(r.take_first());
        assert!(!r.take_first());
        r.note();
        assert!(!r.take_first());
    }
    /// A wake that is neither a result nor the deadline (a timer that fires early) must not
    /// end the request: before the deadline nothing has run out and nothing has failed.
    #[test]
    fn an_early_wake_without_a_result_waits_out_the_deadline() {
        struct Early(AtomicU32);
        impl Notify for Early {
            fn signal(&self) {}
            fn wait(&self, d: Duration) {
                if self.0.fetch_add(1, Ordering::SeqCst) != 0 { std::thread::sleep(d); }
            }
        }
        let end = Instant::now() + Duration::from_millis(30);
        let c = Completion::new((1, 2), end, Early(AtomicU32::new(0)));
        assert_eq!(c.settle(), TIMED_OUT, "an early wake ended the request as a failure");
        assert!(Instant::now() >= end);
        assert!(c.event.0.load(Ordering::SeqCst) >= 2);
    }
    #[test]
    fn teardown_releases_blocked_waiter() {
        use std::sync::mpsc::{sync_channel, SyncSender};
        struct Entered(Event, SyncSender<()>);
        impl Notify for Entered {
            fn wait(&self, d: Duration) {
                self.1.send(()).unwrap();
                self.0.wait(d)
            }
            fn signal(&self) {
                self.0.signal()
            }
        }
        let (tx, rx) = sync_channel(1);
        let c = Completion::new(
            (1, 2),
            Instant::now() + Duration::from_secs(5),
            Entered(Event::default(), tx),
        );
        std::thread::scope(|s| {
            let waiter = s.spawn(|| c.wait());
            rx.recv().unwrap();
            c.cancel();
            assert_eq!(waiter.join().unwrap(), CONNECTION_FAILED);
        });
        assert!(!c.publish((1, 2), Instant::now(), 0));
    }
}
