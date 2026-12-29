//! The game's own-address questions and its error paths during a relay visit
//! (coordinator Order R562; state and lines in `net_state::game_view`).
//!
//! Own address. Main has two readers of the system's address, one import each:
//! `GetCurrentPrimaryIpAddress` at Main+0x1cb7d4 (the peer library's local address,
//! its only caller Main+0x1bf3ac) and `GetCurrentIpConfigInfo` at Main+0x3705604 (the
//! title's network check, which keeps the result only). During a visit to a relay
//! service both run NIFM and replace successful answers while that visit remains live: the relay's
//! virtual address, mask and gateway. On Nintendo's service, parked, closed, and on a
//! service that plays over the LAN itself, the system's own answer passes through.
//! The third place, `GetSockName` at Main+0x1bd788, reads the bound port alone
//! (Main+0x1bd790) and stays as it is.
//!
//! Leaving. The title's network error queue (Main+0x167ebf0: w1 the code, w3 its type)
//! and the two error applet imports are observed, never changed: each stores one word
//! for the room worker and then runs as before. So is the fight's sync check where it
//! first finds a peer's frame record differing from this console's (Order R577).
use super::{save_native, service_scope, switch::CLOCK, ServiceScope, TEARDOWN};
use crate::relay::park_transport::REGISTRY;
use crate::{
    imports::{self, Import},
    net_state::{LeaveSource, GATEWAY, LEAVES, MASK, OWN},
};
use skyline::{
    hooks::{getRegionAddress, InlineCtx, Region},
    patching::Patch,
};
use std::{net::Ipv4Addr, sync::OnceLock};

type Primary = unsafe extern "C" fn(*mut u32) -> u32;
type Config = unsafe extern "C" fn(*mut u32, *mut u32, *mut u32, *mut u32, *mut u32) -> u32;
// nn::err::ErrorCode is a category and a number, 32 bits each, in one register.
type ShowCode = unsafe extern "C" fn(u64);
type ShowResult = unsafe extern "C" fn(u32);

const PRIMARY: Import = Import {
    plt: 0x39c1340,
    slot: 0x529f880,
    symbol: c"_ZN2nn4nifm26GetCurrentPrimaryIpAddressEP7in_addr",
};
const CONFIG: Import = Import {
    plt: 0x39c7760,
    slot: 0x52a2a90,
    symbol: c"_ZN2nn4nifm22GetCurrentIpConfigInfoEP7in_addrS2_S2_S2_S2_",
};
const SHOW_CODE: Import = Import {
    plt: 0x39c6000,
    slot: 0x52a1ee0,
    symbol: c"_ZN2nn3err9ShowErrorENS0_9ErrorCodeE",
};
const SHOW_RESULT: Import = Import {
    plt: 0x39c26b0,
    slot: 0x52a0238,
    symbol: c"_ZN2nn3err9ShowErrorENS_6ResultE",
};

const WINDOWS: &[(usize, u32)] = &[
    (0x1cb7c0, 0x86c56f0e),  // the peer library's local address: the import, then the setter
    (0x37055d0, 0x3d5e7445), // the title's network check: the config import, result kept
    (0x1bd770, 0xe5b90af7),  // GetSockName after Bind: the port alone is read
    (0x167ebf0, 0x5017e184), // the network error queue's entry: w1 code, w3 type
    (0x16cf2d0, 0xbfcf6673), // the fight's sync check: the two words compared, the flag set
];

struct Retail {
    primary: Primary,
    config: Config,
    show_code: ShowCode,
    show_result: ShowResult,
    base: usize,
    text: usize,
}
static RETAIL: OnceLock<Retail> = OnceLock::new();

// The system's "network unavailable" result (module 124, description 300); only
// reachable if an import ran before its original was recorded, which install prevents.
const UNAVAILABLE: u32 = (300 << 9) | 124;

/// Do not use the old route during teardown, including the pre-seal wait.
fn caller_scope() -> ServiceScope {
    if TEARDOWN.busy() { ServiceScope::Closed } else { service_scope() }
}

unsafe fn put(out: *mut u32, address: Ipv4Addr) {
    if !out.is_null() {
        // in_addr holds the address in network order.
        unsafe { out.write_unaligned(u32::from_ne_bytes(address.octets())) };
    }
}

unsafe extern "C" fn primary(out: *mut u32) -> u32 {
    let Some(retail) = RETAIL.get() else { return UNAVAILABLE };
    OWN.answer(
        &CLOCK, &REGISTRY,
        || if out.is_null() { ServiceScope::Closed } else { caller_scope() },
        || unsafe { (retail.primary)(out) },
        |address| unsafe { put(out, address) },
    )
}

unsafe extern "C" fn config(
    address: *mut u32, mask: *mut u32, gateway: *mut u32, first: *mut u32, second: *mut u32,
) -> u32 {
    let Some(retail) = RETAIL.get() else { return UNAVAILABLE };
    OWN.answer(
        &CLOCK, &REGISTRY, caller_scope,
        || unsafe { (retail.config)(address, mask, gateway, first, second) },
        |own| unsafe {
            put(address, own);
            put(mask, MASK);
            put(gateway, GATEWAY);
            put(first, GATEWAY);
            put(second, Ipv4Addr::UNSPECIFIED);
        },
    )
}

fn offset(retail: &Retail, caller: usize) -> usize {
    caller.checked_sub(retail.base).filter(|offset| *offset < retail.text).unwrap_or(0)
}

#[unsafe(naked)]
unsafe extern "C" fn show_code_entry() {
    core::arch::naked_asm!("mov x1,x30", "b {dispatch}", dispatch=sym show_code);
}

unsafe extern "C" fn show_code(code: u64, caller: usize) {
    let Some(retail) = RETAIL.get() else { return };
    let (category, number) = ((code as u32).min(0xffff), ((code >> 32) as u32).min(0xffff));
    LEAVES.note(LeaveSource::Applet, category << 16 | number, 0, offset(retail, caller));
    super::teardown_native::show_entry_error(|| unsafe { (retail.show_code)(code) });
}

#[unsafe(naked)]
unsafe extern "C" fn show_result_entry() {
    core::arch::naked_asm!("mov x1,x30", "b {dispatch}", dispatch=sym show_result);
}

unsafe extern "C" fn show_result(result: u32, caller: usize) {
    let Some(retail) = RETAIL.get() else { return };
    LEAVES.note(LeaveSource::AppletResult, result, 0, offset(retail, caller));
    super::teardown_native::show_entry_error(|| unsafe { (retail.show_result)(result) });
}

// The queue's entry, before its first instruction: x30 is still the caller's return.
#[skyline::hook(offset = 0x167ebf0, inline)]
unsafe fn ssc_leave_queue(ctx: &mut InlineCtx) {
    let Some(retail) = RETAIL.get() else { return };
    let (code, kind) = (ctx.registers[1].x() as u32, ctx.registers[3].x() as u8);
    let from = offset(retail, ctx.registers[30].x() as usize);
    LEAVES.note(LeaveSource::Queue, code, kind, from);
    // The same word for the repeating-notice worker (rating::repeat_notice): one store.
    super::rating::NOTICE.hand_over(code, kind, from);
    // No battle cut in this start of Smash: code 0 makes the queue return at once (.167ec68 -> .167ef08), so no
    // popup; state 15 still adds the game's own kind 0.
    if LEAVES.drop_notice(code, kind, from) {
        ctx.registers[1].set_x(0);
    }
}

// The fight's sync check (Main+0x16cf1d0: x0 the fight's net object, x1 the player slot,
// x2 the peer's record, its 16-bit frame first) reaches Main+0x16cf304 only when its
// 32-bit word and this console's for that frame are both set and differ; it then sets
// bit 0 of the object's byte +0x5f, which raises -990. Observed before that store, on
// the first mismatch only: the flag stays set afterwards.
#[skyline::hook(offset = 0x16cf304, inline)]
unsafe fn ssc_sync_mismatch(ctx: &InlineCtx) {
    let object = ctx.registers[0].x() as *const u8;
    let record = ctx.registers[2].x() as *const u16;
    if object.is_null() || record.is_null() || unsafe { object.add(0x5f).read() } & 1 != 0 {
        return;
    }
    LEAVES.mismatch(ctx.registers[1].x() as u8, unsafe { record.read_unaligned() });
}

pub(super) fn install() -> bool {
    let base = unsafe { getRegionAddress(Region::Text) } as usize;
    let rodata = unsafe { getRegionAddress(Region::Rodata) } as usize;
    if base == 0 || rodata <= base || !save_native::windows_match_or_report(WINDOWS, |offset| {
        super::super::event(&format!("Online own-address/leave guard mismatch at Main+{offset:#x}"));
    }) {
        return false;
    }
    let sites = [&PRIMARY, &CONFIG, &SHOW_CODE, &SHOW_RESULT];
    let hooks = [
        primary as *const () as usize,
        config as *const () as usize,
        show_code_entry as *const () as usize,
        show_result_entry as *const () as usize,
    ];
    let [Ok((a, pa)), Ok((b, pb)), Ok((c, pc)), Ok((d, pd))] = sites.map(imports::qualify) else {
        return false;
    };
    let previous = [pa, pb, pc, pd];
    if RETAIL
        .set(Retail {
            primary: unsafe { std::mem::transmute::<usize, Primary>(a) },
            config: unsafe { std::mem::transmute::<usize, Config>(b) },
            show_code: unsafe { std::mem::transmute::<usize, ShowCode>(c) },
            show_result: unsafe { std::mem::transmute::<usize, ShowResult>(d) },
            base,
            text: rodata - base,
        })
        .is_err()
    {
        return false;
    }
    for (index, site) in sites.iter().enumerate() {
        let live = (base + site.slot) as *const usize;
        if unsafe { live.read_volatile() } == previous[index]
            && Patch::in_text(site.slot).data(hooks[index]).is_ok()
            && unsafe { live.read_volatile() } == hooks[index]
        {
            continue;
        }
        for n in (0..=index).rev() {
            let slot = sites[n].slot;
            if unsafe { ((base + slot) as *const usize).read_volatile() } == hooks[n] {
                let _ = Patch::in_text(slot).data(previous[n]);
            }
        }
        return false;
    }
    skyline::install_hooks!(ssc_leave_queue, ssc_sync_mismatch);
    true
}
