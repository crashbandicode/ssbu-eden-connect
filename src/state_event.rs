//! Smash polls the virtual LDN notification. The worker never borrows game storage.
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

pub struct NoticeEvent {
    reader: AtomicUsize,
    pending: AtomicBool,
}

impl NoticeEvent {
    pub const fn empty() -> Self {
        Self { reader: AtomicUsize::new(0), pending: AtomicBool::new(false) }
    }

    pub fn begin(&self) {
        self.reader.store(0, Ordering::Release);
        self.pending.store(false, Ordering::Release);
    }

    pub fn signal(&self) {
        self.pending.store(true, Ordering::Release);
    }

    pub fn poll(&self, reader: usize) -> Option<bool> {
        if reader == 0 || self.reader.load(Ordering::Acquire) != reader {
            return None;
        }
        Some(self.pending.swap(false, Ordering::AcqRel))
    }

    #[cfg(target_os = "switch")]
    pub unsafe fn attach(&self, out: std::ptr::NonNull<skyline::nn::os::SystemEventType>) {
        use skyline::nn::os;
        // 13.0.5 SDK +0x32f9b4: the local SystemEvent contains an EventType at
        // zero and a one-byte local-kind tag immediately after it. A native
        // poll or finalizer after release thus receives a valid local event.
        const KIND: usize = 0x28;
        const _: () = assert!(std::mem::size_of::<os::SystemEventType>() == KIND + 1);
        unsafe {
            os::InitializeEvent(out.as_ptr().cast(), false, os::EventClearMode_EventClearMode_AutoClear);
            out.as_ptr().cast::<u8>().add(KIND).write(1);
        }
        self.reader.store(out.as_ptr() as usize, Ordering::Release);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_attached_reader_consumes_a_coalesced_wake() {
        let event = NoticeEvent::empty();
        event.signal();
        event.reader.store(17, Ordering::Release);
        event.signal();
        assert_eq!(event.poll(19), None);
        assert_eq!(event.poll(17), Some(true));
        assert_eq!(event.poll(17), Some(false));
        event.begin();
        assert_eq!(event.poll(17), None);
    }
}
