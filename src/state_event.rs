//! The worker owns the writable endpoint. The caller receives its own readable
//! endpoint and storage: no later signal accesses memory belonging to Smash.
use crate::ldn::State;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Worker deposits one owned handle. An older visit must never take a later
/// reader, even when the OS recycles exactly the same numeric handle.
pub struct Mailbox(AtomicU64);
impl Mailbox {
    pub const fn empty() -> Self {
        Self(AtomicU64::new(0))
    }
    fn pack(visit: std::num::NonZeroU32, handle: u32) -> u64 {
        (u64::from(visit.get()) << 32) | u64::from(handle)
    }
    pub fn offer(&self, visit: std::num::NonZeroU32, handle: u32) -> bool {
        self.0
            .compare_exchange(
                0,
                Self::pack(visit, handle),
                Ordering::Release,
                Ordering::Relaxed,
            )
            .is_ok()
    }
    pub fn take(&self, visit: std::num::NonZeroU32) -> Option<u32> {
        let old = self.0.load(Ordering::Acquire);
        if (old >> 32) as u32 != visit.get() {
            return None;
        }
        self.0
            .compare_exchange(old, 0, Ordering::AcqRel, Ordering::Relaxed)
            .ok()
            .map(|v| v as u32)
    }
}

pub struct Published(AtomicU32);
impl Published {
    pub const fn empty() -> Self {
        Self(AtomicU32::new(State::None as u32))
    }
    pub fn load(&self) -> u32 {
        self.0.load(Ordering::Acquire)
    }
    pub fn publish(&self, state: State, network_changed: bool, signal: impl FnOnce()) {
        let old = self.0.swap(state as u32, Ordering::Release);
        if old != state as u32 || network_changed {
            signal();
        }
    }
}

#[cfg(target_os = "switch")]
pub mod sdk {
    use super::*;
    use skyline::nn::os::{self, SystemEventClearMode, SystemEventType};
    use std::{mem::MaybeUninit, ptr::NonNull};

    unsafe extern "C" {
        #[link_name = "_ZN2nn2os33DetachReadableHandleOfSystemEventEPNS0_15SystemEventTypeE"]
        fn detach(event: *mut SystemEventType) -> u32;
        #[link_name = "_ZN2nn2os33AttachReadableHandleToSystemEventEPNS0_15SystemEventTypeEjbNS0_14EventClearModeE"]
        fn attach(
            event: *mut SystemEventType,
            handle: u32,
            managed: bool,
            clear: SystemEventClearMode,
        );
        #[link_name = "_ZN2nn2os17SignalSystemEventEPNS0_15SystemEventTypeE"]
        fn signal(event: *mut SystemEventType);
        #[link_name = "_ZN2nn2os17CloseNativeHandleEj"]
        fn close_handle(handle: u32);
    }

    // nnsdk's opaque byte array has byte alignment; SDK event objects include
    // pointers. The allocation is stable even if the owner moves on the worker.
    #[repr(C, align(8))]
    struct Storage(MaybeUninit<SystemEventType>);
    pub struct Writer(Box<Storage>);
    pub struct Reader(u32);

    impl Writer {
        /// Worker only, before the virtual visit is offered to the game.
        pub fn prepare() -> Result<(Self, Reader), u32> {
            let mut storage = Box::new(Storage(MaybeUninit::uninit()));
            let event = storage.0.as_mut_ptr();
            let rc = unsafe { os::CreateSystemEvent(event, SystemEventClearMode::Auto, true) };
            if rc != 0 {
                return Err(rc as u32);
            }
            let reader = Reader(unsafe { detach(event) });
            Ok((Self(storage), reader))
        }
        pub fn publish(&mut self, shared: &Published, state: State, network_changed: bool) {
            shared.publish(state, network_changed, || unsafe {
                signal(self.0 .0.as_mut_ptr())
            });
        }
    }
    impl Drop for Writer {
        fn drop(&mut self) {
            unsafe { os::DestroySystemEvent(self.0 .0.as_mut_ptr()) };
        }
    }
    impl Reader {
        /// Only an accepted offer gives the mailbox ownership of our handle.
        pub fn offer(self, mailbox: &Mailbox, visit: std::num::NonZeroU32) -> bool {
            let offered = mailbox.offer(visit, self.0);
            if offered {
                std::mem::forget(self);
            }
            offered
        }
        pub fn take(mailbox: &Mailbox, visit: std::num::NonZeroU32) -> Option<Self> {
            mailbox.take(visit).map(Self)
        }
        /// # Safety
        /// `out` must be the caller's valid, uninitialized SDK SystemEventType.
        pub unsafe fn install(self, out: NonNull<SystemEventType>) {
            // Matches the SDK attachment shape: readable, managed, auto-clear.
            unsafe { attach(out.as_ptr(), self.0, true, SystemEventClearMode::Auto) };
            std::mem::forget(self);
        }
    }
    impl Drop for Reader {
        fn drop(&mut self) {
            unsafe { close_handle(self.0) };
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reader_handoff_disjoint_across_handle_reuse() {
        use std::num::NonZeroU32;
        let m = Mailbox::empty();
        let first = NonZeroU32::new(1).unwrap();
        let second = NonZeroU32::new(2).unwrap();
        assert!(m.offer(first, 100));
        assert!(!m.offer(second, 200));
        assert_eq!(m.take(second), None);
        assert_eq!(m.take(first), Some(100));
        assert_eq!(m.take(first), None);
        assert!(m.offer(second, 100));
        assert_eq!(m.take(first), None);
        assert_eq!(m.take(second), Some(100));
    }
    #[test]
    fn wake_observes_published_state_and_same_state_network_updates() {
        let shared = Published::empty();
        shared.publish(State::Station, false, || {
            assert_eq!(shared.load(), State::Station as u32)
        });
        shared.publish(State::Station, false, || panic!("duplicate notification"));
        let mut signaled = false;
        shared.publish(State::Station, true, || signaled = true);
        assert!(signaled);
        shared.publish(State::None, false, || {
            assert_eq!(shared.load(), State::None as u32)
        });
    }
}
