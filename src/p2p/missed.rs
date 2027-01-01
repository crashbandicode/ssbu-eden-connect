//! One `events.log` line for each player a host of a room by code missed: that player tried to
//! join and got no seat. The host sees it only in the join frames on its room socket, so this
//! reads their kind, in and out. Room worker only. A line holds a reason and a time: no
//! address, code, id or name. Refusals the host answers have their own lines already
//! (`p2p room full`, `room join declined`, `room connection turned`).
use std::net::{Ipv4Addr, SocketAddrV4};

/// A joiner searches directly, then through members, then through a volunteer, for about 45 s
/// in all. Only after that has the host missed it.
const WAIT_MS: u64 = 60_000;
/// When the room ends first: the direct part of the search is over.
const TRY_MS: u64 = 15_000;
/// One joiner shows up under several addresses, and its record can come after its seat.
const SAME_MS: u64 = 30_000;
const PLACES: usize = 16;

// The kinds of a join frame (`EDP3`, then a revision byte, then the kind).
const HELLO: u8 = 1;
const CHALLENGE: u8 = 2;
const GUEST_SHARE: u8 = 3;
const HOST_SHARE: u8 = 4;
const GUEST_CONFIRM: u8 = 5;
const HOST_CONFIRM: u8 = 6;
const READY: u8 = 7;

/// The kind of a join frame; None for every other datagram, after one compare.
pub(crate) fn kind(datagram: &[u8]) -> Option<u8> {
    datagram.starts_with(b"EDP3").then(|| datagram.get(5).copied()).flatten()
}

/// Whether the host takes players now.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) enum Door {
    #[default]
    Open,
    /// The host's game is not on a screen that takes players (a match, a menu).
    Screen,
    /// The room is being handed over, or was taken over and is full.
    Handover,
}

/// What the host last saw of a joiner.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Last {
    /// Its record was found and a Ready went to it; nothing came from it.
    Probed,
    /// Its frame came and has no answer yet.
    Heard,
    /// Its frame was answered.
    Answered,
    /// Its frame came while the host took nobody.
    Shut(Door),
    /// It has its seat or its line. Kept, so that its old record starts nothing new.
    Settled,
}

#[derive(Clone, Copy, Debug)]
struct Seen { peer: SocketAddrV4, since: u64, last: Last }

#[derive(Debug, Default)]
pub(crate) struct Missed {
    seen: [Option<Seen>; PLACES],
    seated: Option<u64>,
    door: Door,
    broadcast: Option<Ipv4Addr>,
}

impl Missed {
    pub(crate) const fn new() -> Self { Self { seen: [None; PLACES], seated: None, door: Door::Open, broadcast: None } }

    /// Same directed broadcast as the host's `LanConfig`, including subnets smaller than /24.
    pub(crate) fn lan(&mut self, own: Ipv4Addr, mask: Ipv4Addr) {
        self.broadcast = Some(Ipv4Addr::from(u32::from(own) | !u32::from(mask)));
    }

    pub(crate) fn door(&mut self, door: Door) { self.door = door; }

    /// The room socket read `datagram`, which is for discovery.
    pub(crate) fn heard(&mut self, from: SocketAddrV4, datagram: &[u8], now: u64) {
        let Some(kind @ (HELLO | GUEST_SHARE | GUEST_CONFIRM)) = kind(datagram) else { return };
        let last = if self.door == Door::Open { Last::Heard } else { Last::Shut(self.door) };
        match self.find(from) {
            // Only a Hello starts a new try.
            Some(seen) if seen.last == Last::Settled => if kind == HELLO { *seen = Seen { peer: from, since: now, last } },
            Some(seen) => seen.last = last,
            None => if kind == HELLO { self.add(Seen { peer: from, since: now, last }) },
        }
    }

    /// The host's search wrote `datagram`.
    pub(crate) fn sent(&mut self, to: SocketAddrV4, datagram: &[u8], now: u64) {
        let Some(kind) = kind(datagram) else { return };
        // A Ready to the whole own network looks for nobody in particular.
        if kind == READY && (to.ip().is_broadcast() || self.broadcast == Some(*to.ip())) { return; }
        let seen = self.find(to);
        match (kind, seen) {
            (READY, None) => self.add(Seen { peer: to, since: now, last: Last::Probed }),
            (CHALLENGE | HOST_SHARE, Some(seen)) if seen.last != Last::Settled => seen.last = Last::Answered,
            // It proved the code: it has a seat, or `p2p room full` has its line.
            (HOST_CONFIRM, Some(seen)) => seen.last = Last::Settled,
            _ => (),
        }
    }

    /// A joiner has a seat, by whatever way it came.
    pub(crate) fn seated(&mut self, now: u64) { self.seated = Some(now); }

    /// The lines that are due.
    pub(crate) fn service(&mut self, now: u64, line: &mut dyn FnMut(&str)) { self.lines(now, WAIT_MS, line); }

    /// The room is over: what is still open, then nothing of it is kept.
    pub(crate) fn end(&mut self, now: u64, line: &mut dyn FnMut(&str)) {
        self.lines(now, TRY_MS, line);
        *self = Self::new();
    }

    fn lines(&mut self, now: u64, wait: u64, line: &mut dyn FnMut(&str)) {
        for seen in self.seen.iter_mut().flatten() {
            let age = now.saturating_sub(seen.since);
            let reason = match seen.last {
                Last::Settled => continue,
                _ if age < wait => continue,
                Last::Probed => "no_packet",
                Last::Heard => "no_answer",
                Last::Answered => "no_reply",
                Last::Shut(Door::Handover) => "handover",
                Last::Shut(_) => "screen",
            };
            seen.last = Last::Settled;
            // Most likely the joiner that got in, by another address or through a carrier.
            if self.seated.is_some_and(|at| seen.since <= at.saturating_add(SAME_MS)) { continue; }
            line(&format!("p2p joiner missed reason={reason} seen_ms_ago={age}"));
        }
    }

    fn find(&mut self, peer: SocketAddrV4) -> Option<&mut Seen> { self.seen.iter_mut().flatten().find(|seen| seen.peer == peer) }

    /// In a free place, else in that of the oldest one that is settled. With none, a crowd is
    /// at the door already: not counted.
    fn add(&mut self, seen: Seen) {
        let free = self.seen.iter().position(Option::is_none).or_else(|| {
            let settled = self.seen.iter().enumerate().filter_map(|(at, seen)| seen.filter(|seen| seen.last == Last::Settled).map(|seen| (seen.since, at)));
            settled.min().map(|(_, at)| at)
        });
        if let Some(at) = free { self.seen[at] = Some(seen); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frame(kind: u8) -> [u8; 8] { [b'E', b'D', b'P', b'3', 6, kind, 0, 0] }
    fn peer(host: u8) -> SocketAddrV4 { SocketAddrV4::new(Ipv4Addr::new(198, 51, 100, host), 52_363) }

    fn due(missed: &mut Missed, now: u64) -> Vec<String> {
        let mut lines = Vec::new();
        missed.service(now, &mut |line| lines.push(line.to_owned()));
        lines
    }

    fn over(missed: &mut Missed, now: u64) -> Vec<String> {
        let mut lines = Vec::new();
        missed.end(now, &mut |line| lines.push(line.to_owned()));
        lines
    }

    #[test]
    fn the_frame_kinds_are_the_cores() {
        let wire = include_str!("../../vendor/eden-mainline-adapter/src/secure/wire.rs");
        let list = wire.split_once("enum Message {").unwrap().1.split_once('}').unwrap().0;
        let names: Vec<_> = list.split(',').map(str::trim).filter(|name| !name.is_empty()).collect();
        assert_eq!(names, ["Hello = 1", "Challenge", "GuestShare", "HostShare", "GuestConfirm", "HostConfirm", "Ready"]);
        assert_eq!([HELLO, CHALLENGE, GUEST_SHARE, HOST_SHARE, GUEST_CONFIRM, HOST_CONFIRM, READY], [1, 2, 3, 4, 5, 6, 7]);
        assert!(wire.contains("MAGIC: &[u8; 5] = b\"EDP3") && wire.contains("out[5] = kind as u8;"));
        assert_eq!(kind(&frame(READY)), Some(READY));
        assert_eq!((kind(b"EDP3\x06"), kind(b"d1:ad2:id20:"), kind(b"")), (None, None, None));
    }

    #[test]
    fn a_joiner_that_tries_while_the_host_is_in_a_match_gets_one_line() {
        let mut missed = Missed::new();
        missed.door(Door::Screen);
        for at in [1_000, 1_500, 2_500, 9_000] { missed.heard(peer(1), &frame(HELLO), at); }
        assert!(due(&mut missed, 60_999).is_empty(), "it may still get in");
        assert_eq!(due(&mut missed, 61_000), ["p2p joiner missed reason=screen seen_ms_ago=60000"]);
        assert!(due(&mut missed, 500_000).is_empty());
        // Its next try is another line.
        missed.heard(peer(1), &frame(HELLO), 600_000);
        assert_eq!(due(&mut missed, 660_000), ["p2p joiner missed reason=screen seen_ms_ago=60000"]);
        missed.door(Door::Handover);
        missed.heard(peer(1), &frame(HELLO), 700_000);
        assert_eq!(due(&mut missed, 760_000), ["p2p joiner missed reason=handover seen_ms_ago=60000"]);
    }

    #[test]
    fn a_joiner_that_was_found_and_never_heard_gets_one_line_and_its_old_record_no_other() {
        let mut missed = on_lan(Ipv4Addr::new(192, 168, 1, 2), Ipv4Addr::new(255, 255, 255, 0));
        missed.sent(peer(1), &frame(READY), 1_000);
        // The search on the own network is no joiner.
        missed.sent(SocketAddrV4::new(Ipv4Addr::BROADCAST, 52_363), &frame(READY), 1_000);
        missed.sent(SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 255), 52_363), &frame(READY), 1_000);
        assert_eq!(due(&mut missed, 61_000), ["p2p joiner missed reason=no_packet seen_ms_ago=60000"]);
        for at in [62_000, 200_000, 900_000] {
            missed.sent(peer(1), &frame(READY), at);
            assert!(due(&mut missed, at + 60_000).is_empty());
        }
    }

    fn on_lan(own: Ipv4Addr, mask: Ipv4Addr) -> Missed {
        assert!(eden_mainline_adapter::secure::LanConfig::new(own, mask).is_some());
        let mut missed = Missed::new();
        missed.lan(own, mask);
        missed
    }

    #[test]
    fn the_hosts_own_ready_broadcast_is_not_a_missed_joiner() {
        let mut missed = on_lan(Ipv4Addr::new(192, 168, 7, 2), Ipv4Addr::new(255, 255, 255, 240));
        for ip in [Ipv4Addr::BROADCAST, Ipv4Addr::new(192, 168, 7, 15)] {
            missed.sent(SocketAddrV4::new(ip, 52_363), &frame(READY), 1_000);
        }
        assert_eq!(due(&mut missed, 61_000), Vec::<String>::new());
    }

    #[test]
    fn a_ready_to_a_unicast_peer_ending_in_255_is_not_a_broadcast() {
        let mut missed = on_lan(Ipv4Addr::new(10, 7, 3, 2), Ipv4Addr::new(255, 255, 0, 0));
        missed.sent(SocketAddrV4::new(Ipv4Addr::new(10, 7, 3, 255), 52_363), &frame(READY), 1_000);
        assert_eq!(due(&mut missed, 61_000), ["p2p joiner missed reason=no_packet seen_ms_ago=60000"]);
    }

    #[test]
    fn an_answer_without_a_reply_and_a_packet_without_an_answer_are_told_apart() {
        let mut missed = Missed::new();
        missed.heard(peer(1), &frame(HELLO), 1_000);
        missed.sent(peer(1), &frame(CHALLENGE), 1_001);
        missed.sent(peer(1), &frame(READY), 1_600);
        missed.heard(peer(2), &frame(HELLO), 2_000);
        // The second flight answered, the third never came.
        missed.heard(peer(3), &frame(HELLO), 3_000);
        missed.sent(peer(3), &frame(CHALLENGE), 3_001);
        missed.heard(peer(3), &frame(GUEST_SHARE), 3_050);
        missed.sent(peer(3), &frame(HOST_SHARE), 3_051);
        assert_eq!(due(&mut missed, 63_000), [
            "p2p joiner missed reason=no_reply seen_ms_ago=62000",
            "p2p joiner missed reason=no_answer seen_ms_ago=61000",
            "p2p joiner missed reason=no_reply seen_ms_ago=60000",
        ]);
    }

    #[test]
    fn a_joiner_with_a_seat_gets_no_line_whichever_way_it_came() {
        let mut missed = Missed::new();
        // Heard on one address, probed in vain on the other, and once more after its seat.
        missed.sent(peer(1), &frame(READY), 1_000);
        for (at, inward, outward) in [(1_100, HELLO, CHALLENGE), (1_200, GUEST_SHARE, HOST_SHARE), (1_300, GUEST_CONFIRM, HOST_CONFIRM)] {
            missed.heard(peer(2), &frame(inward), at);
            missed.sent(peer(2), &frame(outward), at + 1);
        }
        missed.seated(1_400);
        missed.sent(peer(3), &frame(READY), 20_000);
        assert!(due(&mut missed, 500_000).is_empty());
        // Through a member or a volunteer, 40 s after its own packets led nowhere.
        missed.sent(peer(4), &frame(READY), 600_000);
        missed.seated(640_000);
        assert!(due(&mut missed, 700_000).is_empty());
        // The next one, while the others play on, has its line.
        missed.sent(peer(5), &frame(READY), 700_000);
        assert_eq!(due(&mut missed, 760_000), ["p2p joiner missed reason=no_packet seen_ms_ago=60000"]);
    }

    #[test]
    fn a_room_that_ends_writes_what_is_open_and_forgets_it() {
        let mut missed = Missed::new();
        missed.sent(peer(1), &frame(READY), 1_000);
        missed.sent(peer(2), &frame(READY), 10_000);
        assert_eq!(over(&mut missed, 20_000), ["p2p joiner missed reason=no_packet seen_ms_ago=19000"]);
        assert!(over(&mut missed, 90_000).is_empty() && due(&mut missed, 90_000).is_empty());
        // The next room starts anew.
        missed.sent(peer(1), &frame(READY), 100_000);
        assert_eq!(due(&mut missed, 160_000).len(), 1);
    }

    #[test]
    fn strangers_cannot_fill_the_log() {
        let mut missed = Missed::new();
        let mut lines = 0;
        for at in 0..3_600u64 {
            for host in 0..50 {
                let stranger = SocketAddrV4::new(Ipv4Addr::from(0xcb00_0000 + (at as u32) * 64 + host), 5_000);
                missed.heard(stranger, &frame(HELLO), at * 1_000);
            }
            lines += due(&mut missed, at * 1_000).len();
        }
        assert!((1..=PLACES * 60).contains(&lines), "{lines}");
        // Only words and counts.
        for line in over(&mut missed, 4_000_000) { assert!(!line.contains("203.") && !line.contains("5000"), "{line}"); }
    }
}
