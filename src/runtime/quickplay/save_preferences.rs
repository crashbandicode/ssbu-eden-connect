//! Publish the native ten-byte Quickplay preference while the Main image owner is held.
use super::save_native;
use std::sync::atomic::{AtomicU8, Ordering::Acquire};

const INITIALIZED: usize = 0x53144d8;
const MANAGER: usize = 0x5314510;
const LIVE: usize = 0x5306970;
const RECORD: usize = 0x3b5168;
const SAVED: usize = RECORD + 0x10cb8;

pub(super) fn supported() -> bool {
    // The actual publisher and paired exit path that reads the initialized flag.
    save_native::windows_match(&[(0x2371b30, 0x5bcb4499), (0x2371bf4, 0x1335f118)])
}

pub(super) struct Frame {
    live: usize,
    saved_offset: usize,
}

impl Frame {
    pub(super) fn read_live(&self) -> [u8; 10] {
        let mut value = [0; 10];
        unsafe {
            value[..8].copy_from_slice(&(self.live as *const u64).read_volatile().to_le_bytes());
            value[8..].copy_from_slice(&((self.live + 8) as *const u16).read_volatile().to_le_bytes());
        }
        value
    }

    pub(super) fn project(&self, working: &[u8]) -> Option<[u8; 10]> {
        let mut value: [u8; 10] = working
            .get(self.saved_offset..self.saved_offset + 10)?
            .try_into()
            .ok()?;
        // The native load at +2371b58 masks the eighth byte before publication.
        value[7] = 0;
        Some(value)
    }

    pub(super) fn publish(&mut self, value: [u8; 10]) {
        let [a, b, c, d, e, f, g, h, i, j] = value;
        unsafe {
            (self.live as *mut u64).write_volatile(u64::from_le_bytes([a, b, c, d, e, f, g, h]));
            ((self.live + 8) as *mut u16).write_volatile(u16::from_le_bytes([i, j]));
        }
    }
}

unsafe fn load_pointer(cell: usize) -> Option<usize> {
    let address = unsafe { (cell as *const usize).read_volatile() };
    (address != 0 && address.is_multiple_of(8)).then_some(address)
}

/// The caller holds the validated native Main image and idle queue owner on the
/// Main thread, after `supported()` has qualified this retail image. The
/// borrowed frame cannot escape; the ordinary preference is a ten-byte value.
pub(super) unsafe fn with_frame<R>(
    base: usize,
    working: &mut [u8],
    apply: impl FnOnce(&mut [u8], &mut Frame) -> R,
) -> Option<R> {
    if unsafe { AtomicU8::from_ptr((base + INITIALIZED) as *mut u8) }.load(Acquire) & 1 == 0 {
        return None;
    }
    // Follow +2371b30..+2371b44 and require the source to belong to this frame's image.
    let manager = unsafe { load_pointer(load_pointer(base + MANAGER)?)? };
    let holder = unsafe { load_pointer(manager + 0x68)? };
    let record = unsafe { load_pointer(load_pointer(holder)? + 8)? };
    // +17b3d04/+17b3d60 bind this record to working+0x3b5168.
    if record != (working.as_ptr() as usize).checked_add(RECORD)? {
        return None;
    }
    working.get(SAVED..SAVED + 10)?;
    let mut frame = Frame {
        live: base + LIVE,
        saved_offset: SAVED,
    };
    Some(apply(working, &mut frame))
}
