//! Native file worker descriptor and routing on the 64-bit retail ABI.
use std::ffi::CStr;

pub(super) const PREFIX: &[u8] = b"sscqp:/";
pub(super) const UNBOUND: &CStr = c"sscqp:/unbound";
const SYSTEM: &CStr = c"save:/save_data/system_data.bin";

#[repr(C)]
pub(super) struct Descriptor {
    pub op: u32,
    _hash: u32,
    pub name_len: u32,
    pub name: [u8; 260],
    pub buffer: usize,
    pub offset: usize,
    pub size: usize,
    _other: [usize; 5],
    pub result: usize,
    pub commit: u8,
}

#[derive(PartialEq, Eq)]
pub(super) enum Route {
    Ordinary,
    PrivateWrite,
    Refuse,
}

pub(super) fn route(op: u32, path: &[u8], attached: bool, interrupted_boot: bool) -> Route {
    if path.starts_with(PREFIX) {
        return match CStr::from_bytes_until_nul(path) {
            Ok(name) if op == 8 && name != UNBOUND => Route::PrivateWrite,
            _ => Route::Refuse,
        };
    }
    if (attached || (interrupted_boot && op != 7)) && path.starts_with(SYSTEM.to_bytes_with_nul()) {
        return Route::Refuse;
    }
    Route::Ordinary
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::mem::offset_of;

    #[test]
    fn descriptor_matches_retail_op8_callback_loads_and_native_reply() {
        assert_eq!(offset_of!(Descriptor, name), 0xc);
        assert_eq!(offset_of!(Descriptor, buffer), 0x110);
        assert_eq!(offset_of!(Descriptor, offset), 0x118);
        assert_eq!(offset_of!(Descriptor, size), 0x120);
        assert_eq!(offset_of!(Descriptor, result), 0x150);
        assert_eq!(offset_of!(Descriptor, commit), 0x158);
    }

    #[test]
    fn protected_reads_writes_and_deletes_never_reach_stock_while_attached() {
        for op in 0..=13 {
            assert!(route(op, SYSTEM.to_bytes_with_nul(), false, false) == Route::Ordinary);
            assert!(route(op, SYSTEM.to_bytes_with_nul(), true, false) == Route::Refuse);
            let cold = if op == 7 {
                Route::Ordinary
            } else {
                Route::Refuse
            };
            assert!(route(op, SYSTEM.to_bytes_with_nul(), false, true) == cold);
            for attached in [false, true] {
                for unrelated in [
                    c"save:/save_data/replay/index.bin",
                    c"cache:/cache_data/system_data.bin",
                ] {
                    assert!(
                        route(op, unrelated.to_bytes_with_nul(), attached, false)
                            == Route::Ordinary
                    );
                }
                let private = c"sscqp:/visit".to_bytes_with_nul();
                let expected = if op == 8 {
                    Route::PrivateWrite
                } else {
                    Route::Refuse
                };
                assert!(route(op, private, attached, false) == expected);
                assert!(route(op, UNBOUND.to_bytes_with_nul(), attached, false) == Route::Refuse);
                assert!(route(op, b"sscqp:/unterminated", attached, false) == Route::Refuse);
            }
        }
    }
}
