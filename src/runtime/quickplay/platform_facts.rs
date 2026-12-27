//! The three read-only facts behind "Shown on Pando as: Auto" (Ruling 1000). Read once, on the
//! Pando visit's helper thread, never on a game thread. The verdicts are in
//! `https::pando::presence`; no value read here is kept, logged or sent.
use crate::https::pando::presence::{fact_a, fact_b, fact_c, first_code_start, Fact, MESOSPHERE_META, NSD_QUERY};

/// The current process's pseudo-handle.
const CURRENT_PROCESS: u32 = 0xFFFF_8001;
/// `svcGetInfo` AslrRegionAddress.
const ASLR_REGION_ADDRESS: u32 = 12;

/// `svcGetInfo` (0x29): the value, or the kernel's result code.
fn get_info(id: u32, handle: u32, sub: u64) -> Result<u64, u32> {
    let rc: u32;
    let value: u64;
    // SAFETY: svc 0x29 reads only its register arguments and writes w0/x1.
    unsafe {
        core::arch::asm!("svc 0x29", lateout("w0") rc, inlateout("x1") u64::from(id) => value,
            in("w2") handle, in("x3") sub, clobber_abi("C"), options(nostack));
    }
    if rc == 0 { Ok(value) } else { Err(rc) }
}

/// The kernel's memory info record (`svc::MemoryInfo`).
#[repr(C)]
#[derive(Default)]
struct MemoryInfo { base: u64, size: u64, state: u32, _attribute: u32, _permission: u32, _ipc_count: u32, _device_count: u32, _padding: u32 }

/// `svcQueryMemory` (0x06): the mapping that holds `address` as (base, size, state).
fn query_memory(address: u64) -> Option<(u64, u64, u32)> {
    let mut info = MemoryInfo::default();
    let rc: u64;
    // SAFETY: svc 0x06 writes one MemoryInfo through x0, its result to w0 and the page info to w1.
    unsafe {
        core::arch::asm!("svc 0x06", inlateout("x0") &raw mut info as u64 => rc, lateout("w1") _,
            in("x2") address, clobber_abi("C"), options(nostack));
    }
    (rc as u32 == 0).then_some((info.base, info.size, info.state & 0xff))
}

/// A, B and C, each a verdict only.
pub(super) fn read() -> [Fact; 3] {
    let a = fact_a(super::retail_tcp::fixed_names::sdk_resolve(NSD_QUERY).as_ref());
    let b = fact_b(get_info(MESOSPHERE_META, 0, 0));
    let main = unsafe { skyline::hooks::getRegionAddress(skyline::hooks::Region::Text) } as u64;
    let code = (main != 0).then(|| first_code_start(main, query_memory)).flatten();
    let aslr = get_info(ASLR_REGION_ADDRESS, CURRENT_PROCESS, 0).ok();
    let c = match (code, aslr) { (Some(code), Some(aslr)) => fact_c(code, aslr), _ => Fact::Unknown };
    [a, b, c]
}
