//! The outer Local Wireless parent is the one authority for room activation.
//! The native room list owns this parent across its practice child.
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
pub(super) static OFFICIAL_DEPARTURE: crate::closing::OfficialDeparture = crate::closing::OfficialDeparture::new();
static ROOM_DEPARTURE: crate::closing::RoomDeparture = crate::closing::RoomDeparture::new();
static RELEASE_TICK: AtomicU64 = AtomicU64::new(0);
// A successor cannot own this shutdown window. It ends even if the next
// destination is offline, when the native parent release returns.
pub(super) fn closing_window(visit: NonZeroU64) -> bool {
    let now=unsafe { skyline::nn::os::GetSystemTick() } as u64;
    crate::closing::window_open(EXITING.load(Acquire),visit.get(),RELEASE_TICK.load(Acquire),now)
}
/// The departing visit's Eden room only: its socket's terminal commands (`Closing::terminal`).
pub(super) fn room_window(visit: NonZeroU64) -> bool {
    let now=unsafe { skyline::nn::os::GetSystemTick() } as u64;
    ROOM_DEPARTURE.open(MODE.current(visit).get(),RELEASE_TICK.load(Acquire),now)
}
pub(super) fn take_official_departure(epoch: u64) -> bool {
    let now = unsafe { skyline::nn::os::GetSystemTick() } as u64;
    OFFICIAL_DEPARTURE.take(epoch, RELEASE_TICK.load(Acquire), now)
}
// Worker reserves the next epoch only across the confirmed Local Wireless
// entry, while the parent still holds native Initialize for relay admission.
static NEXT_ADMISSION: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
pub(super) fn reserve_account(id: std::num::NonZeroU32) { NEXT_ADMISSION.store(id.get(), Release); }
static ROOM: AtomicU64 = AtomicU64::new(0);
const TABLE: usize = 0x50b7e78;
const INITIALIZE: usize = 0x23309d0;
const RELEASE: usize = 0x2330d30;
const WINDOW: [usize;8] = [
    0x22defb0,0x22df110,0x37238e0,0x22df170,0x22df180,INITIALIZE,RELEASE,0x2330d90,
];

pub(super) fn room_visit() -> Option<NonZeroU64> { NonZeroU64::new(ROOM.load(Acquire)) }
pub(super) fn account_visit() -> Option<crate::https::Visit> {
    let scene = room_visit()?;
    if !MODE.permits(Some(scene)) {
        return None;
    }
    Some(crate::https::Visit {
        scene,
        admission: NonZeroU64::new(u64::from(if super::editor::awaiting_admission(scene) && NEXT_ADMISSION.load(Acquire) != 0 {
            NEXT_ADMISSION.load(Acquire)
        } else { super::ADMISSION.epoch() }))?,
    })
}
pub(super) fn bind(visit: NonZeroU64) { NEXT_ADMISSION.store(0,Release); ROOM.store(visit.get(),Release); }
pub(super) fn clear() { ROOM.store(0,Release); }
/// The game is in the visit its room is bound to. Not `permits`: a kept room's socket outlives that.
pub(super) fn active() -> bool { room_visit().is_some_and(|room| MODE.visit() == Some(room)) }

unsafe extern "C" fn enter(scene: usize, context: usize) {
    super::parked::step(b'E', 0);
    let base=BASE.load(Acquire);
    let original:unsafe extern "C" fn(usize, usize)=unsafe{std::mem::transmute(base+INITIALIZE)};
    if INSTALLED.load(Acquire) && scene!=0 && scene.is_multiple_of(8)
        && unsafe{(scene as *const usize).read()}==base+TABLE {
        DIRECT.cancel();
        OWNER.store(scene,Release);
        begin_visit();
    }
    unsafe{original(scene, context)}
}
/// A visit begins: with its parent, or in the same parent on the straight way back.
fn begin_visit() {
    OFFICIAL_DEPARTURE.revoke();
    ROOM_DEPARTURE.revoke();
    super::dashboard::forget_scan();
    MODE.enter();
    if let Some(visit) = MODE.visit() {
        // A kept room goes on in a visit the player opened without asking for another room.
        // The parent waits for it, as for a new room, so the game's LDN starts on the room.
        let other = super::editor::pending_transition();
        super::editor::entered_local(visit);
        if other { MODE.kept.cut(); }
        else if MODE.kept.held() {
            super::editor::hold_native(visit);
            if !MODE.kept.enter(visit.get()) { super::editor::release_native(); }
        }
    }
}
unsafe extern "C" fn exit(scene: usize) {
    super::parked::step(b'X', 0);
    let base=BASE.load(Acquire);
    let owned=scene!=0 && OWNER.compare_exchange(scene,0,AcqRel,Acquire).is_ok();
    if owned { DIRECT.cancel(); end_visit(); }
    let original:unsafe extern "C" fn(usize)=unsafe{std::mem::transmute(base+RELEASE)};
    unsafe{original(scene)};
    if owned { EXITING.store(0,Release); }
}
/// The visit ends: with its parent, or in the same parent on the straight way back.
fn end_visit() {
    let visit=MODE.visit();
    RELEASE_TICK.store(unsafe { skyline::nn::os::GetSystemTick() } as u64,Release);
    EXITING.store(visit.map_or(0,NonZeroU64::get),Release);
    ROOM_DEPARTURE.begin(visit.map_or(0,NonZeroU64::get));
    if visit.is_some() { OFFICIAL_DEPARTURE.parent_exit(u64::from(super::ADMISSION.epoch())); }
    // Leaving Local Wireless ends the coordinator's permit to admit before the visit does.
    super::dashboard::forget_scan();
    super::dashboard::WAITING.revoked();
    MODE.kept.exit();
    MODE.exit();
    super::game::release_scene();
}

// 0.3.4: straight back to the Rooms List (`kept_room::Direct`). The parent's own state machine
// is [scene+0xe8]: the wanted state of each depth, the depth and the state that runs. These are
// the game's own states; SSC writes the next one only where the game itself stands between two.
pub(super) static DIRECT: crate::kept_room::Direct = crate::kept_room::Direct::new();
/// The game's own error ended a lobby and left the player in Local Wireless.
pub(super) static BROKEN: crate::kept_room::Broken = crate::kept_room::Broken::new();
/// Starts the local network, then opens the Rooms List; the main menu when it cannot.
const NETWORK_STATE: u32 = 3;
/// Stops the local network, then opens the main menu (`MENU_STATE`).
const LEAVE_STATE: u32 = 4;
/// Opens the main menu. The game goes there from its first state too (0x232b360), with neither
/// network nor scene started.
const MENU_STATE: u32 = 2;
const WANTED: usize = 0x140;
const DEPTH: usize = 0x18c;
const RUNNING: usize = 0x190;
const MESSAGE: usize = 0x2330ea0;
/// NetworkErrorMessage's own name for itself; its level is the byte at +8.
const NETWORK_ERROR: u64 = 0xc_7ba5_0f1d;
const NETWORK: usize = 0x52c4c58;
const NETWORK_STOP: usize = 0x16b4ab0;
const SESSION_SEAT: usize = 0x16f6340;

unsafe fn word(at: usize) -> usize { unsafe { (at as *const usize).read() } }
unsafe fn half(at: usize) -> u32 { unsafe { (at as *const u32).read() } }
unsafe fn wanted(machine: usize) -> Option<u32> {
    let depth = unsafe { half(machine + DEPTH) } as usize;
    (depth < 19).then(|| unsafe { half(machine + WANTED + 4 * depth) })
}
unsafe fn go_to(machine: usize, state: u32) {
    unsafe {
        ((machine + WANTED) as *mut u32).write(state);
        ((machine + DEPTH) as *mut u32).write(0);
    }
}
/// The first tests of the game's own way out (state 2, 0x232c72c): no scene of the lobby runs
/// or waits.
unsafe fn scenes_gone(scene: usize) -> bool {
    unsafe {
        let (queue, scenes) = (word(scene + 0x70), word(scene + 0x78));
        word(scenes + 0x60) == 0 && word(scenes + 0x30) == word(scenes + 0x38) && word(queue + 0x10) == 0
    }
}
/// The other ones: the network manager is idle and its session gone. Then its reset is done as
/// well (state 1, 0x232b5c4), and a local network that is still up is stopped as state 4 does.
unsafe fn quiet() -> bool {
    unsafe {
        let base = BASE.load(Acquire);
        let manager = word(word(base + NETWORK) + 8);
        let network = word(manager + 0x88);
        if word(network + 0x30) != 0 || half(network + 0x70) != 0 || word(network + 0x60) != 0 { return false; }
        let session = word(network + 0x9ff8);
        let seat: unsafe extern "C" fn(usize, usize) -> u32 = std::mem::transmute(base + SESSION_SEAT);
        if session != 0 && seat(network + 0xa010, session) as u8 != 0xff || word(manager + 0x50) != 0 { return false; }
        if half(network + 0x74) == 0 { return true; }
        let stop: unsafe extern "C" fn(usize) -> u32 = std::mem::transmute(base + NETWORK_STOP);
        stop(network);
        false
    }
}
// The parent's message handler. A network error of level 3 sends Local Wireless to the main
// menu; while the room is kept, SSC's frame takes the parent back to the Rooms List instead.
unsafe extern "C" fn message(scene: usize, context: usize, message: usize) -> usize {
    let base = BASE.load(Acquire);
    if OWNER.load(Acquire) == scene && scene != 0 && message != 0 {
        let name: unsafe extern "C" fn(usize) -> u64 = unsafe { std::mem::transmute(word(word(message) + 0x20)) };
        let machine = unsafe { word(scene + 0xe8) };
        if machine != 0 && unsafe { name(message) } == NETWORK_ERROR {
            let level = unsafe { ((message + 8) as *const u8).read() };
            BROKEN.message(level, super::dashboard::tick());
            let leaving = unsafe { half(machine + RUNNING) == MENU_STATE || matches!(wanted(machine), None | Some(MENU_STATE | LEAVE_STATE)) };
            if DIRECT.takes(level, leaving, MODE.kept.keeps_place(), super::mode_provider::now_ms()) { return 0; }
        }
    }
    let original: unsafe extern "C" fn(usize, usize, usize) -> usize = unsafe { std::mem::transmute(base + MESSAGE) };
    unsafe { original(scene, context, message) }
}

const MAIN_TABLE: usize = 0x50b8cf8;
static IN_MAIN: AtomicBool = AtomicBool::new(false);
pub(super) fn main_menu() -> bool { IN_MAIN.load(Acquire) }

// This is the common parent initializer's dispatch, immediately before loading
// the vtable. x20 is the parent and x19 is its native scene context.
#[skyline::hook(offset=0x22def08,inline)]
unsafe fn eden_connect_parent_entry(ctx:&skyline::hooks::InlineCtx) {
    #[cfg(feature = "diag")]
    super::parked::step(b'P', unsafe { (ctx.registers[20].x() as usize as *const usize).read() }.wrapping_sub(BASE.load(Acquire)) as u32);
    let pending = super::editor::pending_transition();
    let departing = OFFICIAL_DEPARTURE.departing();
    let room = ROOM_DEPARTURE.pending();
    if !pending && !departing && !room && !MODE.kept.held() {return;}
    let scene=ctx.registers[20].x() as usize;
    let base=BASE.load(Acquire);
    let table=unsafe{(scene as *const usize).read()};
    if departing && table != base + MAIN_TABLE { OFFICIAL_DEPARTURE.revoke(); }
    ROOM_DEPARTURE.next_parent(table == base + MAIN_TABLE);
    // Any other scene, Online first of all, opens without the kept room.
    MODE.kept.parent(table == base + MAIN_TABLE || table == base + TABLE, main_menu());
    if pending && table!=base+MAIN_TABLE && table!=base+TABLE {
        super::editor::close();
    }
}

#[skyline::hook(offset=0x2363750,inline)]
unsafe fn eden_connect_main_enter(_: &skyline::hooks::InlineCtx) {
    let sequence = unsafe { ((BASE.load(Acquire) + 0x53050f0) as *const u32).read_volatile() };
    super::parked::step(b'M', sequence);
    super::quickplay::main_transition(sequence);
    IN_MAIN.store(true,Release);
}

#[skyline::hook(offset=0x2363d50,inline)]
unsafe fn eden_connect_main_exit(_: &skyline::hooks::InlineCtx) {
    OFFICIAL_DEPARTURE.revoke();
    ROOM_DEPARTURE.revoke();
    let sequence = unsafe { ((BASE.load(Acquire) + 0x53050f0) as *const u32).read_volatile() };
    super::parked::step(b'm', sequence);
    // The tile already waits for a room that is kept or handed over; no other way opens over it.
    if sequence >> 24 == 7 { MODE.kept.silence(); }
    super::quickplay::main_transition(sequence);
    if super::editor::command_pending(){super::editor::close();}
    super::editor::BACK.left_main();
    IN_MAIN.store(false,Release);
    super::dashboard::retire_service_button();
    super::dashboard::clear_main_row();
}

/// The way back to the panel: a parent that has started nothing goes to the main menu.
unsafe fn leave_unstarted(scene: usize) {
    unsafe {
        let machine = ((scene + 0xe8) as *const usize).read();
        let half = |offset: usize| ((machine + offset) as *const u32).read();
        if machine != 0 && half(0x190) == u32::MAX && half(0x18c) == 0
            && ((machine + 0x50) as *const usize).read() == BASE.load(Acquire) + 0x232c700 {
            ((machine + 0x140) as *mut u32).write(MENU_STATE);
        } else { super::editor::BACK.left_main(); }
    }
}

// Native frames keep running. Only this parent's first state-machine step is
// deferred while its deliberate entry waits for the worker admission result.
unsafe extern "C" fn frame(scene:usize, context:usize) {
    if OWNER.load(Acquire)==scene && DIRECT.active() {
        use crate::kept_room::{Sight, Step};
        let visit = MODE.visit();
        let machine = unsafe { word(scene + 0xe8) };
        let sight = Sight {
            gone: unsafe { scenes_gone(scene) },
            quiet: unsafe { scenes_gone(scene) && quiet() },
            called: unsafe { matches!(wanted(machine), None | Some(MENU_STATE | LEAVE_STATE)) },
            room: MODE.kept.phase(),
            ready: super::parked::ready(),
            held: visit.is_some_and(super::editor::awaiting_admission),
            admitted: active(),
        };
        match DIRECT.step(sight, super::mode_provider::now_ms()) {
            Step::Stock => (),
            Step::Wait => return,
            Step::Leave => { end_visit(); EXITING.store(0,Release); return; }
            Step::Enter => { begin_visit(); return; }
            Step::Rooms => unsafe { go_to(machine, NETWORK_STATE) },
            Step::Main => { super::editor::release_native(); unsafe { go_to(machine, LEAVE_STATE) } }
        }
    } else if OWNER.load(Acquire)==scene {
        if let Some(visit)=MODE.visit() {
            if super::editor::awaiting_admission(visit) {
                if !super::editor::BACK.take(visit.get()) {
                    // A guest that looks for a room by code: B ends the search. Atomics only.
                    crate::p2p::cancel::CANCEL.poll(visit.get(), super::dashboard::b_down);
                    return;
                }
                // No room, and nothing of the attempt is left: the main menu, not the Rooms List.
                super::editor::release_native();
                unsafe { leave_unstarted(scene) };
            }
        }
    }
    let native:unsafe extern "C" fn(usize,usize)=unsafe{std::mem::transmute(BASE.load(Acquire)+WINDOW[7])};
    unsafe{native(scene,context)};
}

mod called;
const CALLED:[(usize,[u32;16]);3]=[
    (0x23309d0,[0xd10143ff,0xf9000bf7,0xa90257f6,0xa9034ff4,0xa9047bfd,0x910103fd,0xaa0003f3,0x91014015,0x5280d401,0x321c03e0,0x9457f626,0xaa0003f4,0xb5000260,0xd0018008,0xf9478100,0xb40001e0]),
    (0x2330d30,[0xf81e0ff3,0xa9017bfd,0x910043fd,0xf9407413,0xf900741f,0xb40001f3,0xf9400260,0x90017fc1,0x91252021,0x944fcc47,0xf940d260,0xf900d27f,0xb4000080,0xf9400008,0xf9400d08,0xd63f0100]),
    (0x2330d90,[0xa9be4ff4,0xa9017bfd,0x910043fd,0xf9407414,0xb9818e88,0x71004d1f,0x54000742,0x8b080a88,0xb9414108,0xb9419289,0xaa0103f3,0x6b08013f,0x54000280,0x7100451f,0xb9019a89,0xb9019288]),
];

pub(super) fn install() -> bool {
    let base=unsafe{getRegionAddress(Region::Text)} as usize;
    for (offset,stock) in &CALLED {
        let at=base+offset;
        if !called::called_entry(stock,unsafe{&*(at as *const [u32;16])},at as u64){return false;}
    }
    let table=(base+TABLE+0x28) as *const usize;
    if !WINDOW.iter().enumerate().all(|(i,offset)|unsafe{table.add(i).read()}==base+offset) {return false;}
    let main=(base+MAIN_TABLE+0x50) as *const usize;
    if unsafe{main.read()}!=base+0x2363730 || unsafe{main.add(1).read()}!=base+0x2363d50
        || ![(0x22def08, 0xd2e7011c), (0x2363750, 0xea2d5141), (0x2363d50, 0x18f752f8)]
            .into_iter().all(|(offset, expected)| {
                let bytes = unsafe { std::slice::from_raw_parts((base + offset) as *const u8, 64) };
                bytes.iter().fold(2166136261u32, |hash, byte| (hash ^ u32::from(*byte)).wrapping_mul(16777619)) == expected
            }) {return false;}
    BASE.store(base,Release);
    // The way back to the panel: state 2 and the frame that takes the wanted state.
    if ![(0x232c700, 0x27a5d74a), (0x232c768, 0x944c8103), (0x2330dac, 0x21e3ebe7)].into_iter().all(|(offset, expected)| {
        let bytes = unsafe { std::slice::from_raw_parts((base + offset) as *const u8, 64) };
        bytes.iter().fold(2166136261u32, |hash, byte| (hash ^ u32::from(*byte)).wrapping_mul(16777619)) == expected
    }) {
        super::editor::BACK.disable();
        super::event("room entry back=rooms_list cause=guard");
    }
    // The straight way back is by itself: without it a lost lobby ends at the main menu.
    let hash = |offset: usize| unsafe { std::slice::from_raw_parts((base + offset) as *const u8, 64) }
        .iter().fold(2166136261u32, |hash, byte| (hash ^ u32::from(*byte)).wrapping_mul(16777619));
    let direct = unsafe { word(base + TABLE + 0x70) } == base + MESSAGE
        && [(MESSAGE, 0xda52225d), (0x2330ee0, 0x67f9af01), (0x2330f20, 0xbeaa586b),
            (0x2330fb0, 0x508c976f), // level 3 writes state 4 and delegates
            (0x2330a30, 0x19147e13), // the machine's link to the parent
            (0x2330bb8, 0x5567ff9a), (0x2330bd8, 0x3f218b4e), // states 2 through 5
            (0x2330dac, 0x21e3ebe7), (0x2330e0c, 0x37495b67), // the frame changes state and resets its counter
            (0x232d100, 0x69ebea67), (0x232d140, 0xd8fd87a4), (0x232d1d8, 0x34c8557e), // state 3
            (0x232d220, 0x6f05012f), (0x232d240, 0x47dc8fc0), // state 4 stops the network and selects state 2
            (0x232c728, 0xb589437a), (0x232c768, 0x944c8103), // state 2's tests
            (0x232b5b0, 0x4fd20db5), // state 1's wait for the network's reset
            (NETWORK_STOP, 0x7a3a5154), (SESSION_SEAT, 0x4e7119ff)]
            .into_iter().all(|(offset, expected)| hash(offset) == expected);
    if Patch::in_text(TABLE+0x50).data(enter as *const () as usize).is_err(){return false;}
    if Patch::in_text(TABLE+0x58).data(exit as *const () as usize).is_err(){
        let _=Patch::in_text(TABLE+0x50).data(base+INITIALIZE);
        return false;
    }
    if Patch::in_text(TABLE+0x60).data(frame as *const () as usize).is_err(){
        let _=Patch::in_text(TABLE+0x50).data(base+INITIALIZE);
        let _=Patch::in_text(TABLE+0x58).data(base+RELEASE);
        return false;
    }
    if !direct || Patch::in_text(TABLE+0x70).data(message as *const () as usize).is_err() {
        super::event("rooms_list_direct=off reason=guard");
    }
    skyline::install_hooks!(eden_connect_parent_entry,eden_connect_main_enter,eden_connect_main_exit);
    INSTALLED.store(true,Release);
    true
}
