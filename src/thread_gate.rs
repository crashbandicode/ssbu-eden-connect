//! Restrict the two blocking imports to the observed station worker. Record
//! SDK thread identities from this visit, never numeric IDs from a trace.
//! Return PCs are offsets from the verified 13.0.5 main text base.
use std::sync::atomic::{AtomicBool,AtomicU64,Ordering::SeqCst};
#[derive(Default)]
pub struct Threads{frame:AtomicU64,station:AtomicU64,ambiguous:AtomicBool}
pub const RESTRICTION_RETURN: usize = 0x16a5f34;
pub const OPEN_STATION_RETURN: usize = 0x16c074;
pub const OPEN_AP_RETURN: usize = 0x16c014;
pub const CREATE_RETURN:usize=0x16e5f0;
pub const SCAN_RETURN: usize = 0x16ed48;
pub const CONNECT_RETURN: usize = 0x16f1b4;
pub const SOCKET_RETURN: usize = 0xb9f98;
pub const BIND_RETURN: usize = 0xba168;
impl Threads {
    pub const fn new()->Self{Self{frame:AtomicU64::new(0),station:AtomicU64::new(0),ambiguous:AtomicBool::new(false)}}
    pub fn reset(&self){self.frame.store(0,SeqCst);self.station.store(0,SeqCst);self.ambiguous.store(false,SeqCst);}
    pub fn observe(&self,pc:usize,thread:u64){
        let slot=match pc{RESTRICTION_RETURN=>&self.frame,OPEN_STATION_RETURN|OPEN_AP_RETURN=>&self.station,_=>return};
        if thread==0 || slot.compare_exchange(0,thread,SeqCst,SeqCst).is_err_and(|old|old!=thread){self.ambiguous.store(true,SeqCst);}
    }
    pub fn station_call(&self,pc:usize,thread:u64)->bool{
        let frame=self.frame.load(SeqCst);
        !self.ambiguous.load(SeqCst) && frame!=0 && frame!=thread && thread!=0 && self.station.load(SeqCst)==thread
            && matches!(
                pc,
                CREATE_RETURN | SCAN_RETURN | CONNECT_RETURN | SOCKET_RETURN | BIND_RETURN
            )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn require_distinct_observed_threads_in_current_visit() {
        let t = Threads::default();
        t.observe(OPEN_STATION_RETURN, 714);
        assert!(!t.station_call(SCAN_RETURN, 714));
        t.observe(RESTRICTION_RETURN, 903);
        assert!(t.station_call(SCAN_RETURN, 714));
        assert!(!t.station_call(SCAN_RETURN, 903));
        assert!(!t.station_call(CONNECT_RETURN, 127));
        assert!(!t.station_call(SCAN_RETURN + 4, 714));
        t.observe(OPEN_STATION_RETURN, 903);
        assert!(!t.station_call(CONNECT_RETURN, 714));
        let next = Threads::default();
        next.observe(RESTRICTION_RETURN, 42);
        next.observe(OPEN_STATION_RETURN, 42);
        assert!(!next.station_call(CONNECT_RETURN, 42));
    }
}
