//! The take exports' C ABI v1 (take.rs; Ruling 1328), looked up by the Bridge by name. Each reads or posts atomics
//! only: no lock, no hook, no allocation, no log. The room worker does the rest on its next pass.
use crate::take::{self, CodeV1, Facts};

fn facts() -> Facts {
    take::CONTEXT.facts(super::local_scene::MODE.visit())
}

/// The creator's current room code and its whole seconds left, into the caller's buffer. 0, or a take.rs result and
/// nothing written.
///
/// # Safety
/// `out` is null or points to a writable `CodeV1`.
#[no_mangle]
pub unsafe extern "C" fn ssc_take_code_v1(out: *mut CodeV1) -> i32 {
    if out.is_null() {
        return take::BAD_ARGUMENT;
    }
    match take::read_code(&facts(), &take::SLOT, super::mode_provider::now_ms()) {
        Ok((code, seconds_left)) => {
            // SAFETY: the caller's writable CodeV1.
            unsafe { out.write(CodeV1 { abi_version: take::ABI, seconds_left, code }) };
            take::OK
        }
        Err(result) => result,
    }
}

/// Join the room by code `code[..len]`, typed in any form the menu's keypad accepts. 0: the room worker joins on its
/// next pass (its progress is `ssc.p2p`); else a take.rs result.
///
/// # Safety
/// `code` is null or points to `len` readable bytes for the duration of the call.
#[no_mangle]
pub unsafe extern "C" fn ssc_take_join_v1(code: *const u8, len: usize) -> i32 {
    if code.is_null() || len == 0 {
        return take::BAD_ARGUMENT;
    }
    // SAFETY: the caller's `len` readable bytes, read during this call only.
    let typed = unsafe { std::slice::from_raw_parts(code, len.min(take::TYPED_MAX + 1)) };
    take::post_join(&facts(), &take::MAILBOX, typed)
}

/// Leave the room by code (or stop looking for one). 0: the room worker leaves on its next pass.
#[no_mangle]
pub extern "C" fn ssc_take_leave_v1() -> i32 {
    take::post_leave(&facts(), &take::MAILBOX)
}
