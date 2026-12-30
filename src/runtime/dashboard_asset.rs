//! Register the layouts SSC adds panes to on the resource loader.
use crate::dashboard_layout::{self, search::{self, FADE_CAPACITY, FADE_HASH}, CAPACITY, HASH40};
use skyline::nn;
use std::{ffi::CStr, sync::OnceLock};

type Load = unsafe extern "C" fn(u64, *mut u8, usize, *mut usize) -> bool;
type Register = unsafe extern "C" fn(u64, usize, Load);
static LOAD: OnceLock<Load> = OnceLock::new();

pub(crate) fn symbol(name: &CStr) -> Option<usize> {
    let mut address = 0usize;
    let result = unsafe { nn::ro::LookupSymbol(&mut address, name.as_ptr().cast()) };
    (result == 0 && address != 0).then_some(address)
}

pub(super) fn register() -> Option<()> {
    let load = symbol(c"arcrop_load_file")?;
    let register = symbol(c"arcrop_register_callback")?;
    LOAD.set(unsafe { std::mem::transmute::<usize, Load>(load) }).ok()?;
    let register = unsafe { std::mem::transmute::<usize, Register>(register) };
    unsafe {
        register(HASH40, CAPACITY, dashboard);
        register(dashboard_layout::LOCAL_HASH,dashboard_layout::LOCAL_CAPACITY,dashboard);
        register(FADE_HASH, FADE_CAPACITY, dashboard);
    }
    Some(())
}

unsafe extern "C" fn dashboard(hash: u64, buffer: *mut u8, len: usize, size: *mut usize) -> bool {
    let expected=match hash { HASH40=>CAPACITY, dashboard_layout::LOCAL_HASH=>dashboard_layout::LOCAL_CAPACITY, FADE_HASH=>FADE_CAPACITY, _=>return false };
    if len < expected || buffer.is_null() || size.is_null() {
        return false;
    }
    let Some(load) = LOAD.get() else { return false };
    let mut original = 0;
    if !unsafe { load(hash, buffer, len, &mut original) } || original > len {
        return false;
    }
    // ARCropolis supplies uninitialized Vec capacity. Initialize its tail before
    // passing the bounded slice to the layout editor.
    unsafe { buffer.add(original).write_bytes(0, len - original) };
    let bytes = unsafe { std::slice::from_raw_parts_mut(buffer, len) };
    let actual = if hash==HASH40 { dashboard_layout::add_button(bytes,original) }
        else if hash==FADE_HASH { search::add_search(bytes,original) }
        else { dashboard_layout::add_status(bytes,original) }.unwrap_or(original);
    unsafe { size.write(actual) };
    true
}
