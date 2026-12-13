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
    Some(id)
}

pub fn finish_visit(visit:&AtomicU64,epoch:u64,index:usize,result:u32) {
    if index==0 && result==0 {
        let _=visit.compare_exchange(0,epoch,AcqRel,Acquire);
    } else if index==1 {
        let _=visit.compare_exchange(epoch,0,AcqRel,Acquire);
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
    fn virtual_visit_follows_successful_initialize_and_every_finalize() {
        let visit=AtomicU64::new(0);
        assert_eq!(hook_visit(true,9,true,&visit),Some(9));
        finish_visit(&visit,9,0,1);
        assert_eq!(visit.load(Acquire),0);
        finish_visit(&visit,9,0,0);
        assert_eq!(visit.load(Acquire),9);
        finish_visit(&visit,9,1,1);
        assert_eq!(visit.load(Acquire),0);
    }

    #[test]
    fn retirement_after_classification_cannot_forward_an_owned_socket() {
        let visit=AtomicU64::new(12);
        let admission=std::sync::atomic::AtomicU32::new(12);
        let classified=admission.load(Acquire);
        admission.store(0,Release);
        assert_eq!(hook_visit(true,classified,false,&visit),Some(12));
        let book=crate::socket_book::Book::new();book.admit(12);
        let tag=book.open_with(12,||5,|_|panic!()).unwrap();
        book.retire();
        assert!(book.tail_refuses(18,0,tag.fd));
        assert!(book.tail_refuses(15,crate::thread_gate::SOCKET_RETURN,0));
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

/// An inner room exit finishes at the native Rooms List. Match transitions and
/// failed admissions do not qualify. A different room cannot inherit an exit.
#[derive(Default)]
pub struct NativeExit(Option<(u64,u64)>);
impl NativeExit {
    pub fn observe(&mut self, epoch:u64, index:usize, previous:crate::ldn::State, tick:u64) {
        use crate::ldn::State::{Connected,Created};
        if matches!((index,previous),(9|12|1,Connected)|(23|26|1,Created)) {
            self.0=Some((epoch,tick));
        }
    }
    pub fn returned(&mut self,epoch:u64,list_tick:u64)->bool {
        if self.0.is_some_and(|(id,at)|id==epoch && list_tick>at) {
            self.0=None;true
        }else{false}
    }
}
#[cfg(test)]
mod native_exit_tests {
    use super::NativeExit;
    use crate::ldn::State::*;
    #[test]
    fn only_an_established_native_exit_followed_by_a_new_list_frame_leaves(){
        for (i,state) in [(12,Connected),(9,Connected),(23,Created),(26,Created),(1,Created)] {
            let mut exit=NativeExit::default();
            exit.observe(5,9,Station,2);
            assert!(!exit.returned(5,3));
            exit.observe(5,i,state,4);
            assert!(!exit.returned(5,4));
            assert!(!exit.returned(6,5));
            assert!(exit.returned(5,5));
            assert!(!exit.returned(5,6));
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
