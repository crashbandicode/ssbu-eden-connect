//! Bind the native system-image write before the title copies the destination.
use super::{save_native, save_view};
use crate::relay::quickplay::private_image::{
    visit::{ImageBuffers, NativeWrite, RESULT_OFFSET},
    IMAGE_SIZE,
};
use skyline::hooks::InlineCtx;
use std::{ffi::CStr, io, slice};

#[path = "save_writer_abi.rs"]
mod abi;
use abi::{Descriptor, Route};

const NATIVE_SUCCESS: u64 = 1;
const NATIVE_IO_ERROR: u64 = 8;

fn invalid() -> io::Error {
    io::ErrorKind::InvalidData.into()
}

#[skyline::hook(offset = 0x22d5a04, inline)]
unsafe fn ssc_bind_image_write(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if !save_view::owns_image() {
        return;
    }
    // Retail will copy X9, including its terminator, into its own request and
    // compute the hash before enqueue. Even a refused reservation stays private.
    ctx.registers[9].set_x(abi::UNBOUND.as_ptr() as u64);
    let working = ctx.registers[19].x() as usize;
    let request_buffer = ctx.registers[20].x() as usize;
    let offset = ctx.registers[24].x() as usize;
    let size = ctx.registers[21].x() as usize;
    let result = ctx.registers[10].x() as usize;
    let bound = (|| {
        let staging = request_buffer.checked_sub(offset).ok_or_else(invalid)?;
        let buffers = ImageBuffers::new(working, staging)?;
        save_view::with_writer(buffers, |visit, _| {
            let path = visit.submit_write(
                buffers,
                NativeWrite {
                    buffer: request_buffer,
                    offset,
                    size,
                    result,
                },
            )?;
            // Retail copies the visit's own immutable path into the queue node.
            Ok(path.as_ptr() as u64)
        })
    })();
    match bound {
        Ok(path) => ctx.registers[9].set_x(path),
        Err(_) => save_view::writer_failed(),
    }
}

unsafe fn dispatch_private(desc: &Descriptor, path: &CStr) -> io::Result<()> {
    if desc.op != 8
        || desc.commit != 1
        || desc.name_len as usize != path.to_bytes().len()
        || desc.size == 0
        || desc
            .offset
            .checked_add(desc.size)
            .is_none_or(|end| end > IMAGE_SIZE)
    {
        return Err(invalid());
    }
    let working = desc.result.checked_sub(RESULT_OFFSET).ok_or_else(invalid)?;
    let staging = desc.buffer.checked_sub(desc.offset).ok_or_else(invalid)?;
    let buffers = ImageBuffers::new(working, staging)?;
    save_view::with_writer(buffers, |visit, binding| {
        // Only the resident's matching, still-owned allocation is borrowable.
        // Retail pins this staging until it publishes its actual completion.
        let image = unsafe { slice::from_raw_parts(staging as *const u8, IMAGE_SIZE) };
        let request = NativeWrite {
            buffer: desc.buffer,
            offset: desc.offset,
            size: desc.size,
            result: desc.result,
        };
        visit.write_dispatched(path, request, image, || save_view::current_binding(binding))
    })
}

// The native file worker owns this descriptor until the call returns. Its
// original BLR at +37221d8 publishes our genuine status in the usual way.
unsafe extern "C" fn ssc_private_image_write(
    callable: usize,
    descriptor: *const Descriptor,
) -> u64 {
    let desc = unsafe { &*descriptor };
    if let Ok(path) = CStr::from_bytes_until_nul(&desc.name) {
        if unsafe { dispatch_private(desc, path) }.is_ok() {
            return NATIVE_SUCCESS;
        }
    }
    save_view::writer_failed();
    ssc_refuse_private_file(callable, descriptor)
}

extern "C" fn ssc_refuse_private_file(_callable: usize, _descriptor: *const Descriptor) -> u64 {
    // No native I/O ran. Refusing an ordinary leaf leaves the private writer intact.
    NATIVE_IO_ERROR
}

#[skyline::hook(offset = 0x37221d4, inline)]
unsafe fn ssc_route_native_file(ctx: &mut InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    // +37221cc/d0 loaded the registered target in X8. The original MOV X1,X20
    // and BLR X8 follow this hook, including the usual ABI and link register.
    let desc = unsafe { &*(ctx.registers[20].x() as *const Descriptor) };
    let target = match abi::route(
        desc.op,
        &desc.name,
        save_view::owns_image(),
        super::interrupted_boot(),
    ) {
        Route::Ordinary => return,
        Route::PrivateWrite => ssc_private_image_write as *const (),
        Route::Refuse => ssc_refuse_private_file as *const (),
    };
    ctx.registers[8].set_x(target as u64);
}

#[skyline::hook(offset = 0x22d5b60, inline)]
unsafe fn ssc_retire_image_write(ctx: &InlineCtx) {
    if !crate::runtime::quickplay::private_selected_this_boot() { return; }
    if !save_view::owns_image() {
        return;
    }
    // Only native state 2 gets here, after LDAR worker+0x50 saw zero. Retail
    // stored W0 at the origin result before unlink and the matching release.
    let working = ctx.registers[19].x() as usize;
    let staging_cell = ctx.registers[22].x() as *const usize;
    let staging = unsafe { staging_cell.read_volatile() };
    let retired = ImageBuffers::new(working, staging).and_then(|buffers| {
        save_view::with_writer(buffers, |visit, binding| {
            let result = working.checked_add(RESULT_OFFSET).ok_or_else(invalid)?;
            let success =
                unsafe { (result as *const u32).read_volatile() } == NATIVE_SUCCESS as u32;
            if visit.write_retired(result, binding, success, true) {
                Ok(())
            } else {
                Err(invalid())
            }
        })
    });
    if retired.is_err() {
        save_view::writer_failed();
    }
}

// Source/result, path/hash, copied span/descriptor, op8 dispatch, native
// queue/result retirement, registered handler, and actual native return values.
const WINDOWS: &[(usize, u32)] = &[
    (0x22d5990, 0x12ede376),
    (0x22d59e4, 0x9febbe63),
    (0x22d5a04, 0x915c238b),
    (0x22d5a7c, 0xb7f52a70),
    (0x22d5d34, 0x28901d99),
    (0x22d5b48, 0xd99017f0),
    (0x3744eb8, 0x7b941663),
    (0x37214c0, 0xf76bae3b),
    (0x3721570, 0x7a0587db),
    (0x37223c4, 0xe43a61c9),
    (0x3722184, 0xa9c17c00),
    (0x37221cc, 0xa33cd5ec),
    (0x37221f4, 0xfafc5510),
    (0x3722f64, 0xcab91a09),
    (0x37230dc, 0x3d5fcef5),
    (0x3723120, 0x8378c289),
];

pub(super) fn install() -> bool {
    if !save_native::windows_match(WINDOWS) {
        return false;
    }
    skyline::install_hooks!(
        ssc_bind_image_write,
        ssc_route_native_file,
        ssc_retire_image_write
    );
    true
}
