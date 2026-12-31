//! A visit is the lifetime of Smash's outer Local Wireless scene. Menus,
//! waiting, gameplay and results under that parent belong to the same visit.
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering::*};

#[derive(Default)]
pub struct LocalMode { visit: AtomicU64, pub kept: crate::kept_room::Lease }

impl LocalMode {
    pub const fn new() -> Self { Self { visit: AtomicU64::new(0), kept: crate::kept_room::Lease::new() } }
    // Native scene lifecycle callbacks are serialized on the game's scene thread.
    pub fn enter(&self) {
        let previous=self.visit.load(Relaxed);
        if let Some(next)=(previous & !1).checked_add(3) { self.visit.store(next, Release); }
    }
    pub fn exit(&self) { self.visit.fetch_and(!1,AcqRel); }
    pub fn visit(&self) -> Option<NonZeroU64> {
        let v=self.visit.load(Acquire);
        NonZeroU64::new(v).filter(|_|v&1==1)
    }
    pub fn permits(&self, session: Option<NonZeroU64>) -> bool {
        session.is_some_and(|room| self.kept.permits(room.get(), self.visit().map_or(0, NonZeroU64::get)))
    }
    /// The visit a room lives in: its own, or a later one it was kept for (`kept_room`).
    pub fn current(&self, room: NonZeroU64) -> NonZeroU64 { NonZeroU64::new(self.kept.current(room.get())).unwrap_or(room) }
}

/// Read directly by the import stubs. The low three bits select dispatch
/// and the high word identifies the admission. Retirement clears only LIVE.
#[derive(Default)]
#[repr(transparent)]
pub struct Ownership(AtomicU64);
const LIVE: u64 = 1;
const INITIALIZING: u64 = 2;
const OWNED: u64 = 4;
// Keep dispatch virtual until the initializer returns, even if Finalize won.
const FINALIZED_CLAIM: u64 = INITIALIZING | OWNED;

impl Ownership {
    pub const fn new() -> Self { Self(AtomicU64::new(0)) }
    pub fn snapshot(&self) -> u64 { self.0.load(Acquire) }
    pub fn admitted(word: u64) -> bool { word & LIVE != 0 }
    pub fn visit(word: u64) -> u64 { if word & (INITIALIZING | OWNED) != 0 { word >> 32 } else { 0 } }
    pub fn activate(&self, epoch: u32) {
        let word = self.snapshot();
        if word & 7 == 0 {
            let _ = self.0.compare_exchange(word, u64::from(epoch) << 32 | LIVE, AcqRel, Acquire);
        }
    }
    pub fn release(&self) { self.0.store(0, Release); }
    pub fn retire(&self) {
        // A simultaneous Initialize either wins the claim or sees retirement.
        let _ = self.0.fetch_update(AcqRel, Acquire, |word| {
            Self::admitted(word).then_some(word & !LIVE)
        });
    }
    pub fn begin(&self, word: u64) -> bool {
        word & 7 == LIVE && self.0.compare_exchange(
            word, word | INITIALIZING, AcqRel, Acquire
        ).is_ok()
    }
    fn finish(&self, epoch: u64, from: u64, to: u64) -> bool {
        // Only retirement can change this epoch's admission bit mid-call.
        for live in [LIVE, 0] {
            let base = epoch << 32 | live;
            if self.0.compare_exchange(base | from, base | to, AcqRel, Acquire).is_ok() { return true; }
        }
        false
    }
    pub fn initialized(&self, epoch: u64, success: bool) {
        if !self.finish(epoch, INITIALIZING, if success { OWNED } else { 0 }) {
            self.finish(epoch, FINALIZED_CLAIM, 0);
        }
    }
    pub fn finalize(&self, epoch: u64) {
        if !self.finish(epoch, INITIALIZING, FINALIZED_CLAIM) {
            self.finish(epoch, OWNED, 0);
        }
    }

    /// This decision runs before both the active and disconnected dispatch paths.
    pub fn claimed_reply(&self, word: u64, index: usize, gameplay_open: impl FnOnce() -> bool,
        state: impl FnOnce() -> u32, finalize: impl FnOnce() -> u32,
        disconnected: impl FnOnce() -> usize) -> Option<usize> {
        if word & INITIALIZING == 0 { return None; }
        Some(match index {
            0 => crate::ldn::CONNECTION_FAILED as usize,
            1 => {
                let rc = if word & OWNED == 0 { finalize() } else { 0 };
                self.finalize(word >> 32);
                rc as usize
            }
            2 => state() as usize,
            15 if gameplay_open() => disconnected(),
            15..=21 => return None, // Other fds retain their ordinary attribution.
            _ => crate::ldn::BAD_STATE as usize,
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
pub enum SdkRoute { Native, Active, Disconnected }

/// Transport role never selects an SDK implementation. Both participants
/// can change between station and access point within the same game visit.
pub fn sdk_route(index: usize, word: u64, admitted: bool, local: bool) -> SdkRoute {
    let owned = Ownership::visit(word) != 0;
    if admitted && (owned || index == 0) { SdkRoute::Active }
    else if local && owned { SdkRoute::Disconnected }
    else { SdkRoute::Native }
}

/// The virtual SDK remains initialized while its room is disconnected.
pub fn disconnected_reply(import: usize, state: &std::sync::atomic::AtomicU32) -> u32 {
    use crate::ldn::{State, BAD_STATE, CONNECTION_FAILED};
    match import {
        2 => state.load(Acquire),
        3 | 24 => 0,
        6 => 2, // nn::ldn::DisconnectReason::DisconnectedBySystem
        8 | 12 => {state.store(State::Station as u32,Release);0}
        9 | 23 => {state.store(State::Initialized as u32,Release);0}
        26 => {state.store(State::AccessPoint as u32,Release);0}
        0 | 11 | 22 | 25 => CONNECTION_FAILED,
        _ => BAD_STATE,
    }
}

/// Eden rooms carry ordinary LDN networks. A private migration has no
/// discoverable target, including while the outer Eden room is still live.
pub fn private_or_policy_reply(
    import: usize, state: crate::ldn::State, policy: impl FnOnce() -> usize,
    empty_scan: impl FnOnce() -> Result<(), u32>,
) -> u32 {
    use crate::ldn::{State, BAD_STATE, CONNECTION_FAILED};
    match import {
        28 | 30 => CONNECTION_FAILED,
        29 => empty_scan().err().unwrap_or(0),
        31 if matches!(state, State::Created | State::AccessPoint) && policy() == 0 => 0,
        _ => BAD_STATE,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lost_room_cannot_create_or_join_and_can_close_both_roles() {
        use crate::ldn::{State, CONNECTION_FAILED};
        let state=std::sync::atomic::AtomicU32::new(State::Station as u32);
        assert_eq!(disconnected_reply(8, &state), 0);
        for i in [11, 22, 25] {
            assert_eq!(disconnected_reply(i, &state), CONNECTION_FAILED);
            assert_eq!(disconnected_reply(2, &state), State::Station as u32);
        }
        for close in [9, 23] {
            assert_eq!(disconnected_reply(close, &state), 0);
            assert_eq!(disconnected_reply(2, &state), State::Initialized as u32);
        }
    }

    #[test]
    fn all_ldn_imports_follow_the_virtual_visit_for_both_transport_roles() {
        use crate::model::Command;
        for command in [Command::Host(24872, "", crate::model::RoomSeats::MAX), Command::Join("192.0.2.1:24872".parse().unwrap(), ""),Command::PrivateHost(39420),Command::PrivateJoin("192.0.2.1:39420".parse().unwrap()),Command::CodeHost,Command::CodeJoin("12345678")] {
            let owner = Ownership::new();
            let epoch = match command { Command::Host(..)|Command::PrivateHost(_)|Command::CodeHost => 1, Command::Join(..)|Command::PrivateJoin(_)|Command::CodeJoin(_) => 2, Command::OfficialJoin(..)|Command::SignIn { .. }|Command::Leave => unreachable!() };
            owner.activate(epoch);
            assert!(owner.begin(owner.snapshot()));
            owner.initialized(epoch.into(), true);
            let ldn_imports = || (0..crate::imports::COUNT).filter(|&i|
                crate::imports::site(i).symbol.to_bytes().starts_with(b"_ZN2nn3ldn"));
            assert_eq!(ldn_imports().count(), 25); // All stateful 13.0.5 main LDN imports.
            for import in ldn_imports() {
                assert_eq!(sdk_route(import, owner.snapshot(), true, true), SdkRoute::Active);
            }
            owner.retire();
            let disconnected = std::sync::atomic::AtomicU32::new(crate::ldn::State::Station as u32);
            assert_eq!(sdk_route(0, owner.snapshot(), false, true), SdkRoute::Disconnected);
            assert_eq!(disconnected_reply(0, &disconnected), crate::ldn::CONNECTION_FAILED);
            for import in ldn_imports() {
                assert_eq!(sdk_route(import, owner.snapshot(), false, true), SdkRoute::Disconnected);
            }
            owner.release();
            for import in ldn_imports() {
                assert_eq!(sdk_route(import, owner.snapshot(), false, false), SdkRoute::Native);
            }
        }
    }
    #[test]
    fn private_migration_after_station_exit_cannot_enter_the_native_sdk() {
        use crate::ldn::{State, BAD_STATE, CONNECTION_FAILED};
        let state = State::AccessPoint;
        for i in [28, 30] {
            assert_eq!(private_or_policy_reply(i, state, || panic!(), || panic!()), CONNECTION_FAILED);
        }
        let mut count = 7;
        assert_eq!(private_or_policy_reply(29, state, || panic!(), || {count = 0; Ok(())}), 0);
        assert_eq!(count, 0);
        assert_eq!(private_or_policy_reply(29, state, || panic!(), || Err(BAD_STATE)), BAD_STATE);
        assert_eq!(private_or_policy_reply(31, state, || 0, || panic!()), 0);
        assert_eq!(private_or_policy_reply(31, state, || 1, || panic!()), BAD_STATE);
        assert_eq!(private_or_policy_reply(32, state, || panic!(), || panic!()), BAD_STATE);
    }

    #[test]
    fn open_and_transmit_require_the_same_local_wireless_visit() {
        let mode=LocalMode::new();
        assert!(mode.visit().is_none());
        assert!(!mode.permits(None));
        mode.enter();
        let first=mode.visit();
        assert!(mode.permits(first));
        mode.exit();
        assert!(mode.visit().is_none());
        assert!(!mode.permits(first));
        mode.enter();
        assert!(!mode.permits(first));
    }

    #[test]
    fn native_visit_never_becomes_virtual_without_live_admission() {
        let owner = Ownership::new();
        for word in [0, 9 << 32] {
            assert!(!owner.begin(word));
            assert_eq!(owner.snapshot(), 0);
        }
    }
    #[test]
    fn finalize_relinquishes_only_the_matching_visit() {
        let owner = Ownership::new();
        owner.activate(12);
        assert!(owner.begin(owner.snapshot()));
        owner.initialized(12, true);
        owner.finalize(11);
        assert_eq!(Ownership::visit(owner.snapshot()), 12);
        owner.finalize(12);
        assert_eq!(Ownership::visit(owner.snapshot()), 0);
    }
    #[test]
    fn retirement_during_initialize_preserves_dispatch() {
        let owner = Ownership::new();
        owner.activate(9);
        assert!(owner.begin(owner.snapshot()));
        owner.retire(); // Action committed, Initialize has not returned yet.
        for (index, expected) in [(2, 3), (15, usize::MAX), (0, crate::ldn::CONNECTION_FAILED as usize),
                                  (1, 0), (0, crate::ldn::CONNECTION_FAILED as usize)] {
            assert_eq!(owner.claimed_reply(owner.snapshot(), index, || true, || 3, || 0,
                                           || usize::MAX), Some(expected));
        }
        assert_ne!(owner.snapshot() & 7, 0);
        owner.initialized(9, true);
        assert_eq!(owner.snapshot() & 7, 0); // Finalize cannot be undone by the late finish.
        owner.activate(12);
        assert!(owner.begin(owner.snapshot()));
        owner.retire();
        owner.initialized(12, true);
        assert_eq!(Ownership::visit(owner.snapshot()), 12);
        owner.finalize(12);
        owner.activate(10);
        let stale = owner.snapshot();
        owner.retire();
        assert!(!owner.begin(stale));
        owner.activate(11);
        assert!(owner.begin(owner.snapshot()));
        owner.initialized(11, false);
        assert_eq!(Ownership::visit(owner.snapshot()), 0);
    }

}

/// A native room ends at the next Rooms List frame. Official relay admission
/// belongs to the parent list and survives the end of either inner-room role.
/// The marker is the exit of the room it was seen in. That room can end first, when its
/// host closes it before the next Rooms List frame; the marker goes with it. The next
/// room is known by the old epoch until it is admitted and would otherwise be left the
/// moment it connects.
#[derive(Default)]
pub struct NativeExit(Option<(u64,u64)>,bool);
impl NativeExit {
    pub fn observe(&mut self, epoch:u64, index:usize, previous:crate::ldn::State, tick:u64) {
        use crate::ldn::State::{Connected,Created};
        if matches!((index,previous),(9|12|1,Connected)|(23|26|1,Created)) {
            self.0=Some((epoch,tick));
        }
    }
    /// What `should_leave` would say, with nothing taken: a creator whose leaving waits on
    /// a hand-over asks again on every pass.
    pub fn left(&mut self,admitted:bool,epoch:u64,list_tick:u64,official:bool)->bool {
        if !admitted { self.0=None; }
        !official && self.0.is_some_and(|(id,at)|id==epoch && list_tick>at)
    }
    /// The exit was acted on.
    pub fn clear(&mut self) { self.0=None; }
    /// A creator's leaving waits on its hand-over, or no longer does.
    pub fn hold(&mut self,waiting:bool) { self.1=waiting; }
    /// While it waits, the room that is being left takes no new native room: a Create or a
    /// Connect ends at once as one that did not connect.
    pub fn held(&self)->bool { self.1 }
    /// Native actions drain before the worker decides whether to start a hand-over.
    /// Include the first qualifying list frame. Never carry a hold into another room.
    pub fn blocks_start(&self, epoch:u64, list_tick:u64, creator_with_guest:bool)->bool {
        self.0.is_some_and(|(id,at)| id == epoch && (self.held() || creator_with_guest && list_tick > at))
    }
    /// `admitted`: a room is open and has been admitted, so `epoch` is its own.
    pub fn should_leave(&mut self,admitted:bool,epoch:u64,list_tick:u64,official:bool)->bool {
        if !admitted { self.0=None; return false; }
        if self.0.is_some_and(|(id,at)|id==epoch && list_tick>at) {
            self.0=None;!official
        }else{false}
    }
}
#[cfg(test)]
mod native_exit_tests {
    use super::NativeExit;
    use crate::ldn::State::*;
    #[test]
    fn official_host_and_guest_returns_consume_the_marker_and_keep_the_lobby() {
        for (import, previous) in [(26,Created),(23,Created),(1,Created),(12,Connected),(9,Connected),(1,Connected)] {
            let mut exit=NativeExit::default();
            exit.observe(5,import,previous,4);
            assert!(!exit.should_leave(true,5,5,true));
            assert!(!exit.should_leave(true,5,6,false)); // A later session cannot inherit the consumed exit.
        }
    }
    #[test]
    fn only_an_established_native_exit_followed_by_a_new_list_frame_leaves(){
        for (i,state) in [(12,Connected),(9,Connected),(23,Created),(26,Created),(1,Created)] {
            let mut exit=NativeExit::default();
            exit.observe(5,9,Station,2);
            assert!(!exit.should_leave(true,5,3,false));
            exit.observe(5,i,state,4);
            assert!(!exit.should_leave(true,5,4,false));
            assert!(!exit.should_leave(true,6,5,false));
            assert!(exit.should_leave(true,5,5,false));
            assert!(!exit.should_leave(true,5,6,false));
        }
    }
    #[test]
    fn a_waiting_creator_reads_its_exit_on_every_pass_and_a_guest_still_leaves_at_the_list() {
        let mut exit=NativeExit::default();
        assert!(!exit.left(true,5,9,false) && !exit.held());
        exit.observe(5,26,Created,4);
        // Not before the list was drawn, then as often as asked, and only for its own room.
        assert!(!exit.left(true,5,4,false));
        for _ in 0..3 { assert!(exit.left(true,5,5,false) && !exit.left(true,6,5,false) && !exit.left(true,5,5,true)); }
        // A second native room left in the same room: the record is the newer one.
        exit.observe(5,26,Created,9);
        assert!(!exit.left(true,5,5,false) && exit.left(true,5,10,false));
        exit.clear();
        assert!(!exit.left(true,5,10,false) && !exit.should_leave(true,5,11,false));
        // A room that is gone takes its record with it.
        exit.observe(5,26,Created,12);
        assert!(!exit.left(false,5,13,false) && !exit.left(true,5,13,false));
        // The wait is the worker's to set and to end.
        exit.hold(true); assert!(exit.held());
        exit.hold(false); assert!(!exit.held());
        // A member's own leaving is untouched: it leaves the room at the next list frame.
        exit.observe(7,12,Connected,20);
        assert!(!exit.should_leave(true,7,20,false));
        assert!(exit.should_leave(true,7,21,false));
    }
    #[test]
    fn a_new_native_room_cannot_inherit_a_creators_old_exit() {
        let mut exit=NativeExit::default();
        exit.observe(5,26,Created,10);
        assert!(!exit.blocks_start(5,10,true));
        // Even before the worker has called hold, the first list frame commits the exit.
        assert!(exit.blocks_start(5,11,true));
        assert!(!exit.blocks_start(5,11,false));
        exit.hold(true);
        assert!(exit.blocks_start(5,10,false));
        assert!(!exit.blocks_start(6,11,true));
        // A new native room accepted before the list replaces the old marker.
        exit.hold(false);
        exit.clear();
        assert!(!exit.left(true,5,11,false));
        assert!(!exit.blocks_start(5,11,true));
    }
    #[test]
    fn a_room_that_ended_before_the_next_list_frame_leaves_no_exit_for_the_next_room() {
        for (i,state) in [(12,Connected),(9,Connected),(1,Connected),(23,Created),(26,Created),(1,Created)] {
            // The native room was left in room 5 at frame 4; the room itself ended before
            // frame 5 was seen.
            let mut exit=NativeExit::default();
            exit.observe(5,i,state,4);
            assert!(!exit.should_leave(true,5,4,false));
            // No room, then the next room connecting: still epoch 5, later frames.
            assert!(!exit.should_leave(false,5,5,false));
            assert!(!exit.should_leave(false,5,9,false));
            // Admitted, the next room has its own epoch; asked with the old one, as on the
            // pass before its admission is noted, it stays too.
            assert!(!exit.should_leave(true,5,10,false));
            assert!(!exit.should_leave(true,6,11,false));
            // Its own native exit still ends it at the next list frame.
            exit.observe(6,i,state,12);
            assert!(exit.should_leave(true,6,13,false));
        }
    }
}

/// A temporary loss of the selector pointer cannot transfer an owned form
/// to the native dashboard. Independent dashboard instances still run.
pub fn native_input_on_miss(captured:usize,selector:Option<usize>)->bool {
    captured==0 || selector.is_some_and(|s|s!=captured)
}

#[cfg(test)]
mod form_tests {
    #[test]
    fn capture_survives_busy_navigation_and_missing_root() {
        use super::native_input_on_miss;
        for selector in [None,Some(7)] { assert!(!native_input_on_miss(7,selector)); }
        assert!(native_input_on_miss(7,Some(8)));
        assert!(native_input_on_miss(0,None));
    }
}
