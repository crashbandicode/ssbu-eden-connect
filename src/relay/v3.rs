//! Optional controls on an admitted regional socket (NETPLAY-SPEC, v0.6.0).
use super::{get, Name};
use crate::https::Scratch;
use std::net::Ipv4Addr;

pub const PAGE_SIZE: usize = 30;
const MAX_ROOMS: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomRow {
    pub host: Ipv4Addr,
    pub name: Name,
    pub players: u8,
    pub capacity: u8,
    pub flags: u8,
    pub compatible: bool,
}

impl RoomRow {
    pub fn preferred_host(&self) -> Option<Ipv4Addr> {
        (self.flags & 0x0b == 0x09 && self.compatible).then_some(self.host)
    }

    fn read(packet: &[u8], build: &[u8], simulation_and_mods: &[u8]) -> Option<Self> {
        if super::mod_vector_end(packet, 91)? != packet.len() {
            return None;
        }
        // A room's host may sit in any range (operator order 2026-12-20, coordinator Ruling 502).
        let host = Ipv4Addr::from(get::<4>(packet, 8)?);
        #[cfg(any(test, target_os = "switch"))]
        if !super::relay_address(host) {
            crate::net_state::widened(crate::net_state::Wide::Host);
        }
        Some(Self {
            host,
            name: packet[15..47].try_into().unwrap(),
            players: packet[12],
            capacity: packet[13],
            flags: packet[14],
            compatible: &packet[47..87] == build && &packet[87..] == simulation_and_mods,
        })
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BrowserStatus {
    #[default]
    Closed,
    Loading,
    Ready,
    Unanswered,
}

#[derive(Default)]
pub struct Browser {
    sequence: u32,
    deadline: u64,
    status: BrowserStatus,
    rows: Vec<RoomRow>,
}

impl Browser {
    pub fn status(&self) -> BrowserStatus {
        self.status
    }

    pub fn room_count(&self) -> usize {
        if self.status == BrowserStatus::Ready {
            self.rows.len()
        } else {
            0
        }
    }

    pub fn page(&self, page: usize) -> &[RoomRow] {
        if self.status != BrowserStatus::Ready {
            return &[];
        }
        self.rows.chunks(PAGE_SIZE).nth(page).unwrap_or_default()
    }

    pub fn refresh(&mut self, now: u64, cookie: &[u8]) -> Scratch {
        self.sequence = self.sequence.wrapping_add(1);
        self.rows.clear();
        self.status = BrowserStatus::Loading;
        self.deadline = now.saturating_add(3000);
        Scratch::concat(&[b"SN\x03\x11", cookie, &self.sequence.to_be_bytes()])
    }

    pub fn tick(&mut self, now: u64) {
        if self.status == BrowserStatus::Loading && now >= self.deadline {
            self.rows.clear();
            self.status = BrowserStatus::Unanswered;
        }
    }

    pub fn close(&mut self) {
        self.rows.clear();
        self.status = BrowserStatus::Closed;
    }

    pub fn receive(&mut self, packet: &[u8], now: u64, build: &[u8], sim_mods: &[u8]) {
        self.tick(now);
        if self.status != BrowserStatus::Loading
            || get(packet, 4) != Some(self.sequence.to_be_bytes())
        {
            return;
        }
        match packet.get(..4) {
            Some(b"SN\x03\x12") if self.rows.len() < MAX_ROOMS => {
                if let Some(row) = RoomRow::read(packet, build, sim_mods) {
                    self.rows.push(row);
                }
            }
            Some(b"SN\x03\x13") if packet.len() >= 9 => self.status = BrowserStatus::Ready,
            _ => {}
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NativeAction {
    Create,
    Prefer(Ipv4Addr),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum MatchStatus {
    #[default]
    Idle,
    Searching,
    Matched {
        role: NativeAction,
        name: Name,
        open: bool,
    },
    Cancelling,
    TimedOut,
    PeerLeft,
    Together,
    Expired,
}

#[derive(Default)]
pub struct Pairing {
    id: u32,
    status: MatchStatus,
    due: u64,
    cancels_sent: u8,
}

impl Pairing {
    pub fn status(&self) -> MatchStatus {
        self.status
    }

    pub fn start(&mut self, id: u32, now: u64) -> bool {
        if id & 1 == 0
            || id == self.id
            || matches!(
                self.status,
                MatchStatus::Searching | MatchStatus::Matched { .. } | MatchStatus::Cancelling
            )
        {
            return false;
        }
        self.id = id;
        self.status = MatchStatus::Searching;
        self.due = now;
        self.cancels_sent = 0;
        true
    }

    pub fn cancel(&mut self, now: u64) {
        if matches!(
            self.status,
            MatchStatus::Searching | MatchStatus::Matched { .. }
        ) {
            self.status = MatchStatus::Cancelling;
            self.due = now;
            self.cancels_sent = 0;
        }
    }

    pub fn outgoing(&mut self, now: u64, cookie: &[u8]) -> Option<Scratch> {
        if now < self.due {
            return None;
        }
        let op = match self.status {
            MatchStatus::Searching | MatchStatus::Matched { .. } => {
                self.due = now.saturating_add(2000);
                1
            }
            MatchStatus::Cancelling if self.cancels_sent < 3 => {
                self.cancels_sent += 1;
                self.due = now.saturating_add(300);
                0
            }
            MatchStatus::Cancelling => {
                self.status = MatchStatus::Idle;
                return None;
            }
            _ => return None,
        };
        Some(Scratch::concat(&[
            b"SN\x03\x14",
            cookie,
            &[op],
            &self.id.to_be_bytes(),
        ]))
    }

    pub fn receive(&mut self, packet: &[u8]) {
        if packet.len() < 53
            || packet.get(..4) != Some(b"SN\x03\x15")
            || get(packet, 4) != Some(self.id.to_be_bytes())
        {
            return;
        }
        match self.status {
            MatchStatus::Cancelling if packet[8] == 0 => self.status = MatchStatus::Idle,
            MatchStatus::Searching | MatchStatus::Matched { .. } => {
                self.status = match packet[8] {
                    0 => MatchStatus::Idle,
                    1 if self.status == MatchStatus::Searching => MatchStatus::Searching,
                    2 => {
                        let host = Ipv4Addr::from(get::<4>(packet, 11).unwrap());
                        let role = match packet[9] {
                            1 => NativeAction::Create,
                            // The matched host in any range (Ruling 502).
                            2 => {
                                #[cfg(any(test, target_os = "switch"))]
                                if !super::relay_address(host) {
                                    crate::net_state::widened(crate::net_state::Wide::Host);
                                }
                                NativeAction::Prefer(host)
                            }
                            _ => return,
                        };
                        MatchStatus::Matched {
                            role,
                            name: get(packet, 15).unwrap(),
                            open: packet[10] & 1 != 0,
                        }
                    }
                    3 => MatchStatus::TimedOut,
                    4 => MatchStatus::PeerLeft,
                    5 => MatchStatus::Together,
                    6 => MatchStatus::Expired,
                    _ => return,
                };
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::official::{Connection, Region, PORT};
    use std::net::SocketAddrV4;

    fn address(n: u8) -> Ipv4Addr {
        Ipv4Addr::new(10, 13, 0, n)
    }

    fn row(seq: u32) -> Vec<u8> {
        let mut packet = vec![0; 92];
        packet[..4].copy_from_slice(b"SN\x03\x12");
        packet[4..8].copy_from_slice(&seq.to_be_bytes());
        packet[8..12].copy_from_slice(&address(6).octets());
        packet[12..15].copy_from_slice(&[1, 2, 9]);
        packet[47..87].copy_from_slice(super::super::BUILD);
        packet[90] = 1;
        packet
    }

    #[test]
    fn browser_pages_and_rejects_stale() {
        let mut b = Browser::default();
        let q = b.refresh(0, &[7; 8]);
        assert_eq!(
            q.bytes(),
            b"SN\x03\x11\x07\x07\x07\x07\x07\x07\x07\x07\0\0\0\x01"
        );
        let build = super::super::BUILD;
        let sim = [0, 0, 0, 1, 0];
        let row = row(1);
        for n in 0..=512 {
            let mut r = row.clone();
            r[15..17].copy_from_slice(&(n as u16).to_be_bytes());
            b.receive(&r, 1, build, &sim);
        }
        assert!(b.page(0).is_empty());
        b.receive(b"SN\x03\x13\0\0\0\x02\0", 2, build, &sim);
        assert_eq!(b.status(), BrowserStatus::Loading);
        b.receive(b"SN\x03\x13\0\0\0\x01\xff", 2, build, &sim);
        assert_eq!(b.page(0).len(), 30);
        assert_eq!(b.page(17).len(), 2);
        assert_eq!(b.page(17)[1].preferred_host(), Some(address(6)));
        b.refresh(100, &[7; 8]);
        b.receive(&row, 101, build, &sim);
        b.receive(b"SN\x03\x13\0\0\0\x02\0", 101, build, &sim);
        assert!(b.page(0).is_empty());
        b.refresh(200, &[7; 8]);
        b.receive(b"SN\x03\x13\0\0\0\x03\0", 3200, build, &sim);
        assert_eq!(b.status(), BrowserStatus::Unanswered);
    }

    #[test]
    fn room_compatibility_uses_declared_mods_and_complete_records() {
        let mut p = row(5);
        p[91] = 1;
        p.extend_from_slice(b"abcd\x03xyz");
        let build = super::super::BUILD;
        assert!(RoomRow::read(&p[..98], build, &p[87..]).is_none());
        let local = p[87..].to_vec();
        assert_eq!(
            RoomRow::read(&p, build, &local).unwrap().preferred_host(),
            Some(address(6))
        );
        for offset in [47, 90, 92] {
            p[offset] ^= 1;
            assert!(!RoomRow::read(&p, build, &local).unwrap().compatible);
            p[offset] ^= 1;
        }
        p[14] |= 2;
        assert_eq!(
            RoomRow::read(&p, build, &local).unwrap().preferred_host(),
            None
        );
    }

    fn state(id: u32, status: u8, role: u8) -> [u8; 53] {
        let mut r = [0; 53];
        r[..4].copy_from_slice(b"SN\x03\x15");
        r[4..8].copy_from_slice(&id.to_be_bytes());
        r[8..11].copy_from_slice(&[status, role, 1]);
        r[11..15].copy_from_slice(&address(4).octets());
        r
    }

    #[test]
    fn pairing_renew_cancel_and_stale() {
        let mut p = Pairing::default();
        let cookie = [6; 8];
        assert!(!p.start(2, 0));
        assert!(p.start(3, 50));
        assert_eq!(
            p.outgoing(50, &cookie).unwrap().bytes(),
            b"SN\x03\x14\x06\x06\x06\x06\x06\x06\x06\x06\x01\0\0\0\x03"
        );
        assert!(p.outgoing(2049, &cookie).is_none());
        assert!(p.outgoing(2050, &cookie).is_some());
        p.receive(&state(1, 2, 2));
        assert_eq!(p.status(), MatchStatus::Searching);
        p.cancel(2100);
        for t in [2100, 2400, 2700] {
            assert_eq!(p.outgoing(t, &cookie).unwrap().bytes()[12], 0);
            assert!(p.outgoing(t + 1, &cookie).is_none());
            p.receive(&state(3, 2, 2));
            assert_eq!(p.status(), MatchStatus::Cancelling);
        }
        assert!(p.outgoing(3000, &cookie).is_none());
        assert!(p.start(5, 3010));
        p.cancel(3011);
        p.receive(&state(3, 0, 0));
        assert_eq!(p.status(), MatchStatus::Cancelling);
        p.receive(&state(5, 0, 0));
        assert_eq!(p.status(), MatchStatus::Idle);
        p.receive(&state(5, 2, 1));
        assert!(p.outgoing(4000, &cookie).is_none());
    }

    #[test]
    fn match_hands_off_native_role() {
        for (role, action) in [
            (1, NativeAction::Create),
            (2, NativeAction::Prefer(address(4))),
        ] {
            let mut p = Pairing::default();
            p.start(7, 0);
            p.receive(&state(7, 2, role));
            assert_eq!(
                p.status(),
                MatchStatus::Matched {
                    role: action,
                    open: true,
                    name: [0; 32]
                }
            );
            p.receive(&state(7, 5, 0));
            assert_eq!(p.status(), MatchStatus::Together);
            assert!(p.outgoing(5000, &[0; 8]).is_none());
        }
    }

    #[test]
    fn v3_join_features_and_version_refusal() {
        let ep = SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT);
        let mut welcome = [0; 26];
        welcome[..4].copy_from_slice(b"SN\x03\x02");
        welcome[4..12].fill(9);
        welcome[12..16].copy_from_slice(&address(8).octets());
        welcome[16..24].fill(7);
        for caps in [1, 5, 9, 13] {
            let join = Region::Europe
                .admission([9; 8], [0; 32], "fixture", b"synthetic")
                .unwrap();
            let mut c = Connection::new(join, ep, 20_000).unwrap().with_v3();
            c.tick(0, ep, |_, b| {
                assert_eq!(&b[..4], b"SN\x03\x01");
                assert_eq!(&b[116..], b"\0\0\0\x01\0TK\0\x09syntheticCV\0\x02");
                Ok(())
            })
            .unwrap();
            welcome[24] = caps;
            c.receive(ep, &welcome, 1).unwrap();
            assert!(c.admitted());
            assert_eq!(c.refresh_browser(1).is_some(), caps & 4 != 0);
            assert_eq!(c.pairing().is_some(), caps & 8 != 0);
            // Signing in and even v3 admission alone emit no ROOMS or MATCH.
            c.tick(1, ep, |_, b| {
                assert_eq!(&b[..4], b"SN\x03\x04");
                Ok(())
            })
            .unwrap();
        }
        let join = Region::Europe
            .admission([9; 8], [0; 32], "fixture", b"synthetic")
            .unwrap();
        let original = join.bytes.bytes().to_vec();
        let mut c = Connection::new(join, ep, 20_000).unwrap().with_v3();
        c.tick(0, ep, |_, _| Ok(())).unwrap();
        c.receive(ep, &super::super::refusal([9; 8], 2), 1).unwrap();
        c.tick(2, ep, |_, b| {
            assert_eq!(b, original);
            Ok(())
        })
        .unwrap();
        assert_eq!(c.receive(ep, &super::super::refusal([9; 8], 6), 3), Err(6));
    }
}
