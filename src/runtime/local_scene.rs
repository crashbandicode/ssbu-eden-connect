//! The outer Local Wireless parent is the one authority for room activation.
//! TrainingRooms' ldn_lifecycle identifies these two 13.0.5 virtual methods.
//! Patch the parent's slots so an existing hook on either method still runs.
use crate::local_mode::LocalMode;
use skyline::{hooks::{getRegionAddress, Region},patching::Patch};
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicBool,AtomicU64,AtomicUsize,Ordering::*};

pub(super) static MODE: LocalMode = LocalMode::new();
static OWNER: AtomicUsize = AtomicUsize::new(0);
static BASE: AtomicUsize = AtomicUsize::new(0);
static INSTALLED: AtomicBool = AtomicBool::new(false);
static EXITING: AtomicU64 = AtomicU64::new(0);
static RELEASE_TICK: AtomicU64 = AtomicU64::new(0);
// A successor cannot own this shutdown window. It ends even if the next
// destination is offline, when the native parent release returns.
pub(super) fn closing_window(visit: NonZeroU64) -> bool {
    let now=unsafe { skyline::nn::os::GetSystemTick() } as u64;
    crate::closing::window_open(EXITING.load(Acquire),visit.get(),RELEASE_TICK.load(Acquire),now)
}
static ROOM: AtomicU64 = AtomicU64::new(0);
const TABLE: usize = 0x50b8028;
const INITIALIZE: usize = 0x2336c90;
const RELEASE: usize = 0x2337330;
const WINDOW: [usize;8] = [
    0x22defb0,0x22df110,0x37238e0,0x22df170,0x22df180,INITIALIZE,RELEASE,0x23374b0,
];

pub(super) fn room_visit() -> Option<NonZeroU64> { NonZeroU64::new(ROOM.load(Acquire)) }
pub(super) fn bind(visit: NonZeroU64) { ROOM.store(visit.get(),Release); }
pub(super) fn clear() { ROOM.store(0,Release); }
pub(super) fn active() -> bool { MODE.permits(room_visit()) }

unsafe extern "C" fn enter(scene: usize) {
    let base=BASE.load(Acquire);
    let original:unsafe extern "C" fn(usize)=unsafe{std::mem::transmute(base+INITIALIZE)};
    if INSTALLED.load(Acquire) && scene!=0 && scene.is_multiple_of(8)
        && unsafe{(scene as *const usize).read()}==base+TABLE {
        OWNER.store(scene,Release);
        MODE.enter();
        if let Some(visit) = MODE.visit() { super::editor::entered_local(visit); }
    }
    unsafe{original(scene)};
}
unsafe extern "C" fn exit(scene: usize) {
    let base=BASE.load(Acquire);
    let owned=scene!=0 && OWNER.compare_exchange(scene,0,AcqRel,Acquire).is_ok();
    if owned {
        let visit=MODE.visit();
        RELEASE_TICK.store(unsafe { skyline::nn::os::GetSystemTick() } as u64,Release);
        EXITING.store(visit.map_or(0,NonZeroU64::get),Release);
        MODE.exit();
        super::game::passthrough();
    }
    let original:unsafe extern "C" fn(usize)=unsafe{std::mem::transmute(base+RELEASE)};
    unsafe{original(scene)};
    if owned { EXITING.store(0,Release); }
}

pub(super) fn install() -> bool {
    let base=unsafe{getRegionAddress(Region::Text)} as usize;
    let table=(base+TABLE+0x28) as *const usize;
    if !WINDOW.iter().enumerate().all(|(i,offset)|unsafe{table.add(i).read()}==base+offset) {return false;}
    BASE.store(base,Release);
    if Patch::in_text(TABLE+0x50).data(enter as *const () as usize).is_err(){return false;}
    if Patch::in_text(TABLE+0x58).data(exit as *const () as usize).is_err(){
        let _=Patch::in_text(TABLE+0x50).data(base+INITIALIZE);
        return false;
    }
    INSTALLED.store(true,Release);
    true
}
