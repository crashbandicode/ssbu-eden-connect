//! A visit is the lifetime of Smash's outer Local Wireless scene. Menus,
//! waiting, gameplay and results under that parent belong to the same visit.
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering::*};

#[derive(Default)]
pub struct LocalMode(AtomicU64);

impl LocalMode {
    pub const fn new() -> Self { Self(AtomicU64::new(0)) }
    // Native scene lifecycle callbacks are serialized on the game's scene thread.
    pub fn enter(&self) {
        let previous=self.0.load(Relaxed);
        if let Some(next)=(previous & !1).checked_add(3) { self.0.store(next, Release); }
    }
    pub fn exit(&self) { self.0.fetch_and(!1,AcqRel); }
    pub fn visit(&self) -> Option<NonZeroU64> {
        let v=self.0.load(Acquire);
        NonZeroU64::new(v).filter(|_|v&1==1)
    }
    pub fn permits(&self, session: Option<NonZeroU64>) -> bool {
        session.is_some() && self.visit()==session
    }
}

// Called before reading any game argument, observing an SDK call or handling
// a socket. Only an admitted Initialize can establish a virtual SDK visit.
pub fn hook_visit(active_room:bool, admission:u32, initialize:bool, visit:&AtomicU64) -> Option<u64> {
    if !active_room || admission==0 { return None; }
    let id=u64::from(admission);
    let current=visit.load(Acquire);
    if current==id {return Some(id);}
    if current!=0 || !initialize { return None; }
    match visit.compare_exchange(0,id,AcqRel,Acquire) {
        Ok(_) => Some(id), Err(other) => (other==id).then_some(id),
    }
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
        22 | 26 => {state.store(State::AccessPoint as u32,Release);0}
        11 | 25 => CONNECTION_FAILED,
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
        for (open,close,role,connect) in [(8,9,State::Station,11),(22,23,State::AccessPoint,25)] {
            assert_eq!(disconnected_reply(open,&state),0);
            assert_eq!(disconnected_reply(2,&state),role as u32);
            assert_eq!(disconnected_reply(connect,&state),CONNECTION_FAILED);
            assert_eq!(disconnected_reply(close,&state),0);
            assert_eq!(disconnected_reply(2,&state),State::Initialized as u32);
        }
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
    fn socket_dispatch_leaves_native_arguments_and_observations_alone() {
        let visit=AtomicU64::new(0);
        for (active,id) in [(false,0),(false,9),(true,0),(true,9)] {
            if hook_visit(active,id,false,&visit).is_some() {
                panic!("a native socket reached argument or telemetry dispatch");
            }
        }
    }

    #[test]
    fn inactive_initialize_performs_no_visit_write() {
        for previous in [0,77] {
            let visit=AtomicU64::new(previous);
            for (active,id) in [(false,0),(false,9),(true,0)] {
                assert_eq!(hook_visit(active,id,true,&visit),None);
                assert_eq!(visit.load(Relaxed),previous);
            }
        }
    }
}

/// One deliberate solo stick click. Opening a layout while the button is held
/// and using a modified click for TrainingRooms scrollback both remain inert.
#[derive(Default)]
pub struct LeaveButton {
    surface:usize,
    first:u64,
    last:u64,
    down:bool,
    solo:bool,
}
impl LeaveButton {
    pub fn sample(&mut self,surface:usize,tick:u64,held:u64)->bool {
        const RIGHT_STICK:u64=1<<5;
        let down=held&RIGHT_STICK!=0;
        if surface!=self.surface || tick.saturating_sub(self.last)>4_800_000 {
            *self=Self{surface,first:tick,last:tick,down,solo:false};
            return false;
        }
        self.last=tick;
        let leave=self.down && !down && self.solo && held==0;
        if down && !self.down {self.solo=tick.saturating_sub(self.first)>=9_600_000;}
        if held & !RIGHT_STICK!=0 || !down {self.solo=false;}
        self.down=down;
        leave
    }
}
#[cfg(test)]
mod leave_tests {
    use super::LeaveButton;
    #[test]
    fn leave_requires_one_unmodified_click_after_the_grace_on_the_same_surface(){
        let mut key=LeaveButton::default();
        for i in 0..=8 {assert!(!key.sample(1,i*1_600_000,if i<=6{32}else{0}));}
        assert!(!key.sample(1,14_400_000,32));
        assert!(!key.sample(1,16_000_000,32|4096));
        assert!(!key.sample(1,17_600_000,0));
        assert!(!key.sample(1,19_200_000,32));
        assert!(key.sample(1,20_800_000,0));
        assert!(!key.sample(1,22_400_000,0));
        assert!(!key.sample(1,24_000_000,32));
        assert!(!key.sample(2,25_600_000,0));
    }
}
