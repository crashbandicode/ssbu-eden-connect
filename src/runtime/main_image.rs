//! `main`'s BSS and image end from its own `MOD0` header (`crate::main_image`), as addresses: the loader-independent bound
//! that replaces `Region::Bss` (ozone panics on it). Plain reads of `main`'s read-only image, no lock and no allocation.
use crate::main_image::{bounds, header_at, Bounds, MOD0_LEN};
use skyline::hooks::{getRegionAddress, Region};

/// `main`'s text base and, when its header passes `crate::main_image::bounds`, the bounds as addresses.
pub(crate) fn main_image() -> (usize, Option<Bounds>) {
    // SAFETY: the Text lookup has no preconditions (ozone exports it too).
    let base = unsafe { getRegionAddress(Region::Text) } as usize;
    (base, read(base))
}

fn read(base: usize) -> Option<Bounds> {
    // SAFETY: the Data lookup has no preconditions (ozone exports it too).
    let data = (unsafe { getRegionAddress(Region::Data) } as usize).checked_sub(base)?;
    if base == 0 || data < 8 {
        return None;
    }
    // SAFETY: base+4 is the image header's second word, in `.text`; the header is read only where `header_at` placed it,
    // whole and before `.data`, inside the mapped read-only image.
    let word = unsafe { ((base + 4) as *const u32).read() };
    let at = header_at(word, data)?;
    let mut mod0 = [0u8; MOD0_LEN];
    unsafe { std::ptr::copy_nonoverlapping((base + at) as *const u8, mod0.as_mut_ptr(), MOD0_LEN) };
    bounds(word, &mod0, data)?.at(base)
}

/// The end of `main`'s image (its read-write mapping), Skyline's `Region::Bss` answer; `None` when the header was refused.
pub(crate) fn image_end() -> Option<usize> {
    main_image().1.map(|bounds| bounds.end)
}
