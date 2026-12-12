//! The worker owns the writable endpoint. The caller receives its own readable
//! endpoint and storage: no later signal accesses memory belonging to Smash.
use crate::ldn::State;
use std::sync::atomic::{AtomicU32, Ordering};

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
    struct Storage(std::cell::UnsafeCell<MaybeUninit<SystemEventType>>);
    pub struct Writer(Box<Storage>);
    pub struct Reader(u32);
    // Shared for signaling only. SDK manages the event internals. Both endpoints
    // stay alive for the process, like the service-wide state stream.
    unsafe impl Sync for Writer {}

    impl Writer {
        /// Worker only, before the virtual visit is offered to the game.
        pub fn prepare() -> Result<(Self, Reader), u32> {
            let storage = Box::new(Storage(std::cell::UnsafeCell::new(MaybeUninit::uninit())));
            let event = storage.0.get().cast();
            let rc = unsafe { os::CreateSystemEvent(event, SystemEventClearMode::Auto, true) };
            if rc != 0 {
                return Err(rc as u32);
            }
            let reader = Reader(unsafe { detach(event) });
            Ok((Self(storage), reader))
        }
        pub fn publish(&self, shared: &Published, state: State, network_changed: bool) {
            shared.publish(state, network_changed, || unsafe {
                signal(self.0.0.get().cast())
            });
        }
    }
    impl Drop for Writer {
        fn drop(&mut self) {
            unsafe { os::DestroySystemEvent(self.0.0.get().cast()) };
        }
    }
    impl Reader {
        /// The caller owns its SystemEventType. Its handle is a borrow of the
        /// process-lifetime state reader, including when Attach is called twice.
        pub unsafe fn install(&self, out: NonNull<SystemEventType>) {
            unsafe { attach(out.as_ptr(), self.0, false, SystemEventClearMode::Auto) };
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
