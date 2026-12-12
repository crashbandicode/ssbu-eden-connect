//! Restrict the two blocking imports to the observed station worker. Record
//! SDK thread identities from this visit, never numeric IDs from a trace.
//! Return PCs are offsets from the verified 13.0.5 main text base.
#[derive(Default)]
pub struct Threads {
    frame: Option<u64>,
    station: Option<u64>,
    ambiguous: bool,
}
pub const RESTRICTION_RETURN: usize = 0x16a5f34;
pub const OPEN_STATION_RETURN: usize = 0x16c074;
pub const OPEN_AP_RETURN: usize = 0x16c014;
pub const SCAN_RETURN: usize = 0x16ed48;
pub const CONNECT_RETURN: usize = 0x16f1b4;
pub const SOCKET_RETURN: usize = 0xb9f98;
pub const BIND_RETURN: usize = 0xba168;
impl Threads {
    pub fn observe(&mut self, pc: usize, thread: u64) {
        let slot = match pc {
            RESTRICTION_RETURN => &mut self.frame,
            OPEN_STATION_RETURN | OPEN_AP_RETURN => &mut self.station,
            _ => return,
        };
        if thread == 0 || slot.is_some_and(|id| id != thread) {
            self.ambiguous = true;
        } else {
            *slot = Some(thread);
        }
    }
    pub fn station_call(&self, pc: usize, thread: u64) -> bool {
        !self.ambiguous
            && self.frame.is_some_and(|id| id != thread)
            && self.station == Some(thread)
            && matches!(
                pc,
                SCAN_RETURN | CONNECT_RETURN | SOCKET_RETURN | BIND_RETURN
            )
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn require_distinct_observed_threads_in_current_visit() {
        let mut t = Threads::default();
        t.observe(OPEN_STATION_RETURN, 714);
        assert!(!t.station_call(SCAN_RETURN, 714));
        t.observe(RESTRICTION_RETURN, 903);
        assert!(t.station_call(SCAN_RETURN, 714));
        assert!(!t.station_call(SCAN_RETURN, 903));
        assert!(!t.station_call(CONNECT_RETURN, 127));
        assert!(!t.station_call(SCAN_RETURN + 4, 714));
        t.observe(OPEN_STATION_RETURN, 903);
        assert!(!t.station_call(CONNECT_RETURN, 714));
        let mut next = Threads::default();
        next.observe(RESTRICTION_RETURN, 42);
        next.observe(OPEN_STATION_RETURN, 42);
        assert!(!next.station_call(CONNECT_RETURN, 42));
    }
}
