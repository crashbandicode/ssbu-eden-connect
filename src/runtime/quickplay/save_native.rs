//! A synchronous, offline-only borrow of retail's system image and staging buffer.
use crate::relay::quickplay::private_image::visit::ImageBuffers;
use skyline::hooks::{getRegionAddress, InlineCtx, Region};
use std::{
    ffi::{c_char, c_void, CStr},
    slice,
    sync::atomic::{AtomicU64, Ordering::Acquire},
};

const IMAGE_LEN: usize = 0x5b4af8;
const STAGING_CAPACITY: usize = 0x5c0000;
const IMAGE_HOLDER: usize = 0x5314508;
const FS_HOLDER: usize = 0x593b218;
const SEQUENCE: usize = 0x53050f0;
const ONLINE: usize = 0x5307788;
const JOB: usize = 0x5b4b10;
const DIRTY: usize = 0x5b4de8;
const STAGING: usize = 0x5b4b00;
const QUEUE_COUNT: usize = 0x18;
const QUEUE_MUTEX: usize = 0x30;
const OUTSTANDING: usize = 0x50;

unsafe extern "C" {
    #[link_name = "_ZN2nn2os12TryLockMutexEPNS0_9MutexTypeE"]
    fn try_lock_mutex(lock: *mut c_void) -> bool;
    #[link_name = "_ZN2nn2os11UnlockMutexEPNS0_9MutexTypeE"]
    fn unlock_mutex(lock: *mut c_void);
    #[link_name = "_ZN2nn2os20GetThreadNamePointerEPKNS0_10ThreadTypeE"]
    fn thread_name(thread: *const skyline::nn::os::ThreadType) -> *const c_char;
}

struct QueueLock(*mut c_void);

impl Drop for QueueLock {
    fn drop(&mut self) {
        // This guard stays on the thread that acquired the native mutex.
        unsafe { unlock_mutex(self.0) }
    }
}

unsafe fn read<T: Copy>(address: usize) -> T {
    unsafe { (address as *const T).read_volatile() }
}

fn aligned(address: usize) -> bool {
    address != 0 && address.is_multiple_of(8)
}

fn developer_fixture() -> bool {
    super::FIXTURE_BOOT.load(Acquire) && super::super::FILE_AUTOMATION.load(Acquire)
}

#[skyline::hook(offset = 0x22d5864, inline)]
unsafe fn ssc_save_image_tick(ctx: &InlineCtx) {
    if !super::save_probe::pending() || !developer_fixture()
        || !super::super::local_scene::main_menu() || !super::save_probe::reserved()
    {
        return;
    }

    let base = unsafe { getRegionAddress(Region::Text) } as usize;
    let thread = unsafe { skyline::nn::os::GetCurrentThread() };
    if base == 0 || thread.is_null() {
        return;
    }

    unsafe {
        let name = thread_name(thread);
        if name.is_null() || CStr::from_ptr(name).to_bytes() != b"MainThread"
            || read::<u32>(base + SEQUENCE) != 0x01000000
            || read::<u32>(base + SEQUENCE + 4) != 0
            || read::<u8>(base + ONLINE) != 0
        {
            return;
        }

        // X19 is the image loaded by the native frame immediately before this
        // site. X8 still names the native pointer cell read to obtain X19.
        let image = ctx.registers[19].x() as usize;
        let image_holder = ctx.registers[8].x() as usize;
        let fs_holder = read::<usize>(base + FS_HOLDER);
        if !aligned(image) || !aligned(image_holder) || !aligned(fs_holder)
            || read::<usize>(base + IMAGE_HOLDER) != image_holder
            || read::<usize>(image_holder) != image
        {
            return;
        }
        let fs = read::<usize>(fs_holder);
        if !aligned(fs) || read::<u8>(fs) == 0 {
            return;
        }

        // The submitter and dispatch worker both lock worker+0x30. The worker
        // drops this lock during I/O, so its outstanding count must also be zero.
        let lock = (fs + QUEUE_MUTEX) as *mut c_void;
        if !try_lock_mutex(lock) {
            return;
        }
        let _lock = QueueLock(lock);
        if AtomicU64::from_ptr((fs + OUTSTANDING) as *mut u64).load(Acquire) != 0
            || read::<u64>(fs + QUEUE_COUNT) != 0
            || read::<u32>(image + JOB) != 0
            || read::<u64>(image + DIRTY) != 0
        {
            return;
        }

        let staging = read::<usize>(image + STAGING);
        if !aligned(staging) || ImageBuffers::new(image, staging).is_err()
            || read::<usize>(image + IMAGE_LEN) != STAGING_CAPACITY
            || read::<u32>(image) != IMAGE_LEN as u32
            || read::<u32>(image + 4) != 0x1b
            || !super::save_probe::reserved()
        {
            return;
        }

        // The round trip restores both byte spans before the game resumes.
        // It cannot call native producers, perform I/O or retain either slice.
        super::save_probe::round_trip(
            slice::from_raw_parts_mut(image as *mut u8, IMAGE_LEN),
            slice::from_raw_parts_mut(staging as *mut u8, IMAGE_LEN),
        );
    }
}

// Calculated from the clean retail 13.0.5 Main. These windows identify the
// image, staging buffer and native queue exclusion. The boot installer already
// qualifies the Online writer before it installs this probe.
const WINDOWS: [(usize, u32); 9] = [
    (0x22d5858, 0xab05d04e),
    (0x22bcf98, 0xcf2e6cd9),
    (0x17b362c, 0xc258c080),
    (0x17b3648, 0xfd7a3b64),
    (0x1976464, 0x2464d36b),
    (0x3722030, 0xaa7f5ffd),
    (0x37221f0, 0x3de7a88c),
    (0x37222b0, 0x43dd7db3),
    (0x37223d8, 0xa70efc0f),
];

pub(super) fn install() -> bool {
    if !developer_fixture() {
        return true;
    }
    let base = unsafe { getRegionAddress(Region::Text) } as usize;
    let rodata = unsafe { getRegionAddress(Region::Rodata) } as usize;
    if base == 0 || base >= rodata {
        return false;
    }
    let text = unsafe { slice::from_raw_parts(base as *const u8, rodata - base) };
    if !WINDOWS.iter().all(|&(offset, expected)| {
        text.get(offset..offset + 64).is_some_and(|bytes| {
            bytes.iter().fold(2166136261u32, |hash, &byte| {
                (hash ^ u32::from(byte)).wrapping_mul(16777619)
            }) == expected
        })
    }) {
        return false;
    }
    skyline::install_hooks!(ssc_save_image_tick);
    true
}
