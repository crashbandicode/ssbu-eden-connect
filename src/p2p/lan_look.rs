//! The console's LAN address can change while a room by code is open or a join searches: Wi-Fi to cable, another access
//! point, a new lease. A player in the same home finds the room by that address in its record, so the worker looks
//! again now and then and tells the adapter (`lan_now`), which publishes a change by itself.

/// Two system calls on the room worker; a new address is in use within seconds of the change all the same.
const EVERY_MS: u64 = 3_000;

#[derive(Default)]
pub(crate) struct LanLook { next: u64 }

impl LanLook {
    /// Whether to look now. `used`: a guest searches, or the host's room can be joined; never beside a match.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn due(&mut self, now: u64, used: bool) -> bool {
        if !used || now < self.next { return false; }
        self.next = now.saturating_add(EVERY_MS);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_look_every_three_seconds_and_none_beside_a_match() {
        let mut look = LanLook::default();
        let mut looks = |from: u64, used: bool| (from..from + 60_000).step_by(5).filter(|&now| look.due(now, used)).count();
        assert_eq!(looks(1_000, true), 20);
        assert_eq!(looks(61_000, false), 0);
        let mut look = LanLook::default();
        assert!(look.due(10, true));
        assert!(!look.due(2_000, true) && !look.due(90_000, false));
        assert!(look.due(90_005, true), "back on a screen that admits: at once");
    }

    /// The worker asks before its tick, for a guest and for a host that admits, and never logs the address.
    #[test]
    fn the_room_worker_tells_the_adapter_the_address_of_now() {
        let p2p = include_str!("../runtime/p2p.rs");
        let part = |from: &str| { let at = p2p.find(from).expect(from); &p2p[at..at + p2p[at..].find("\n    }").unwrap()] };
        let tick = part("fn tick(&mut self, utc: u64, now: u64, routing: &mut Routing");
        let (asks, ticks) = (tick.find("self.look.due(now, !self.host || admitting)"), tick.find("room.tick("));
        assert!(asks.is_some() && asks < ticks);
        let look = part("fn look_at_lan(&mut self)");
        assert!(look.contains("ip_config()") && look.contains("room.lan_now(lan)"));
        assert!(look.contains("event(\"p2p lan address changed\")") && !look.contains("format!"));
    }
}
