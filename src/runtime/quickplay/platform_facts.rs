//! The read-only facts behind where Pando is told SSC runs (Rulings 1000, 1015 A), and whether the
//! account stores may use SSC's own id (Ruling 1307 B1). Read on SSC's worker before its first pass
//! and once on the Pando visit's helper thread, never on a game thread. The verdicts are in
//! `https::pando::presence`; no value read here is kept, logged or sent.
use crate::https::pando::presence::{fact_a, fact_b, fact_c, first_code_start, kernel_decides, Fact, MESOSPHERE_META, NSD_QUERY};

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

/// Fact D (Ruling 1015 A): `ctr_el0`, one instruction, no service call.
fn ctr_el0() -> u64 {
    let value: u64;
    // SAFETY: CTR_EL0 is readable at EL0 on the console and in both Eden CPUs.
    unsafe { core::arch::asm!("mrs {}, ctr_el0", out(reg) value, options(nomem, nostack, preserves_flags)); }
    value
}

/// A, B and C, and the place they give (D read only when they say Eden).
pub(super) fn read_place() -> ([Fact; 3], crate::https::pando::presence::Place) {
    let facts = read();
    (facts, crate::https::pando::presence::place(facts, ctr_el0))
}

/// Ruling 1062 C2: a real Switch for Nintendo's row, a positive finding from the hardware alone:
/// both kernel facts, B and C, say console (two kernel calls, no service call, never the ini).
/// Anything else, an emulator or a fact that could not be read, keeps the strict rule.
pub(super) fn console_by_hardware() -> bool {
    fact_b(get_info(MESOSPHERE_META, 0, 0)) == Fact::Console && code_fact() == Fact::Console
}

/// Fact C alone.
fn code_fact() -> Fact {
    let main = unsafe { skyline::hooks::getRegionAddress(skyline::hooks::Region::Text) } as u64;
    let code = (main != 0).then(|| first_code_start(main, query_memory)).flatten();
    let aslr = get_info(ASLR_REGION_ADDRESS, CURRENT_PROCESS, 0).ok();
    match (code, aslr) { (Some(code), Some(aslr)) => fact_c(code, aslr), _ => Fact::Unknown }
}
/// Ruling 1307 B1: the facts' verdict for the account stores' device key (Ruling 1000: an emulator
/// if any fact says so). Published, never logged as a value.
pub(super) fn store_host(facts: [Fact; 3]) -> crate::https::store::Host {
    crate::https::store::Host::of(facts.contains(&Fact::Emulator), facts.contains(&Fact::Console))
}

/// The facts now, for the account stores: SSC's worker before its first pass. Where the two
/// kernel facts already decide (a Switch, either Eden), nsd is not asked (Ruling 1322): nothing
/// new runs at start on a console. Otherwise nsd's fact is read too; it may not be readable
/// yet, and the Pando visit publishes its own read later.
pub(super) fn read_host() -> crate::https::store::Host {
    let (b, c) = (fact_b(get_info(MESOSPHERE_META, 0, 0)), code_fact());
    let a = if kernel_decides(b, c) { Fact::Unknown } else { fact_a(super::retail_tcp::fixed_names::sdk_resolve(NSD_QUERY).as_ref()) };
    store_host([a, b, c])
}

/// The emulator verdict for the birthday hook (Ruling 1308 A): set once any read says emulator.
static EMULATOR: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether a read of the facts said emulator. One relaxed load: game hooks may ask.
pub(super) fn emulator() -> bool { EMULATOR.load(std::sync::atomic::Ordering::Relaxed) }

/// Publish a verdict to the account stores and the birthday hook. Evidence only adds.
pub(super) fn publish(host: crate::https::store::Host) {
    if host == crate::https::store::Host::Emulator { EMULATOR.store(true, std::sync::atomic::Ordering::Release); }
    crate::https::store::set_host(host);
}

/// At plugin start, before any game code runs and so before the title's first account cache
/// load: the kernel facts B and C only (two kernel calls and a bounded memory walk, no
/// service; nsd's fact A is not up yet).
pub(super) fn publish_at_start() {
    publish(store_host([Fact::Unknown, fact_b(get_info(MESOSPHERE_META, 0, 0)), code_fact()]));
}

/// A, B and C, each a verdict only.
fn read() -> [Fact; 3] {
    let a = fact_a(super::retail_tcp::fixed_names::sdk_resolve(NSD_QUERY).as_ref());
    let b = fact_b(get_info(MESOSPHERE_META, 0, 0));
    [a, b, code_fact()]
}
