//! Official JOIN uses the private v2 prefix and CV suffix. No socket is opened here.
use super::{join, Name, Nonce};
use crate::https::Scratch;
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
};

// NETPLAY-SPEC, official v2 / masked single-seat capture 08:42 UTC:
// Probes (three per region)      116 bytes out, 77-byte type 3 back; NA East won.
// JOIN / WELCOME                 284 bytes (153-byte TK); 26 bytes, lobby flag, no peers.
// Heartbeat                      46 / 29 bytes. No interpretation of the PONG extension.
// Native discovery / advertise   16-byte scan, 9-byte empty end; existing native op 1 is 1172 bytes.
// Source-only                    populated roster, coded refusal, expiry and type 8 leave.
// Ticket limit                   stock truncates; approved rule rejects empty or >319 bytes.
pub const PORT: u16 = 39421;
pub const JOIN_OVERHEAD: usize = 131;
pub const MAX_TICKET: usize = 319; // released client ticket staging capacity, excluding NUL

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Region {
    Europe,
    NorthAmericaEast,
    SouthAmerica,
}

impl Region {
    pub const ALL: [Self; 3] = [Self::Europe, Self::NorthAmericaEast, Self::SouthAmerica];
    pub fn endpoint(self) -> (&'static str, u16) {
        let host = match self {
            Self::Europe => "eu.lobby.opensmashultimate.com",
            Self::NorthAmericaEast => "na.lobby.opensmashultimate.com",
            Self::SouthAmerica => "sa.lobby.opensmashultimate.com",
        };
        (host, PORT)
    }

    pub fn probe(nonce: Nonce) -> [u8; 116] {
        let mut probe = [0; 116];
        let base = join(nonce, super::name("ping"));
        probe[..76].copy_from_slice(&base[..76]);
        probe
    }

    /// Only a rejection belonging to this probe contributes a measured RTT.
    pub fn probe_reply(
        endpoint: SocketAddrV4,
        source: SocketAddrV4,
        nonce: Nonce,
        packet: &[u8],
    ) -> bool {
        endpoint == source
            && endpoint.port() == PORT
            && packet.len() == 77
            && super::kind(packet) == Some(3)
            && packet[4..12] == nonce
    }

    /// Each region contributes up to three matching, same-endpoint samples in ms.
    pub fn auto(samples: [[Option<u16>; 3]; 3], previous: Option<Self>) -> Self {
        let medians = samples.map(|mut row| {
            row.sort_unstable();
            match row {
                [Some(_), Some(b), Some(_)] => Some(u32::from(b) * 2),
                [None, Some(a), Some(b)] => Some(u32::from(a) + u32::from(b)),
                [None, None, Some(b)] => Some(u32::from(b) * 2),
                _ => None,
            }
        });
        let mut measured = Self::ALL.into_iter().zip(medians);
        let Some((best, delay)) = measured
            .clone()
            .filter_map(|(r, t)| Some((r, t?)))
            .min_by_key(|p| p.1)
        else {
            return Self::Europe;
        };
        if let Some((region, Some(old))) = measured.find(|(r, _)| Some(*r) == previous) {
            if old < delay + 20 {
                return region;
            } // half-ms units, keep under a 10 ms gain
        }
        best
    }

    /// Return a packet bound to an official region; private Room never receives a ticket.
    pub(crate) fn admission(
        self,
        nonce: Nonce,
        nick: Name,
        code: &str,
        ticket: &[u8],
    ) -> io::Result<RegionalJoin> {
        if code.len() > 32
            || code.as_bytes().contains(&0)
            || ticket.is_empty()
            || ticket.len() > MAX_TICKET
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut base = join(nonce, nick);
        if !code.is_empty() {
            base[12..44].fill(0);
            base[12..12 + code.len()].copy_from_slice(code.as_bytes());
        }
        let len = (ticket.len() as u16).to_be_bytes();
        let bytes = Scratch::concat(&[&base[..123], b"TK", &len, ticket, &base[123..]]);
        Ok(RegionalJoin {
            region: self,
            bytes,
        })
    }
}

pub struct RegionalJoin {
    pub region: Region,
    pub bytes: Scratch,
}

/// The future worker supplies the resolved address for this region and the
/// observed UDP source. No credential-bearing packet is sent by this codec.
impl RegionalJoin {
    pub fn reply(
        &self,
        endpoint: SocketAddrV4,
        source: SocketAddrV4,
        packet: &[u8],
    ) -> Option<Decision> {
        if source != endpoint
            || endpoint.port() != PORT
            || packet.get(4..12)? != &self.bytes.bytes()[4..12]
        {
            return None;
        }
        match super::kind(packet)? {
            2 => {
                // Only the empty official WELCOME has been verified on this relay.
                if packet.len() != 26 || packet[25] != 0 {
                    return None;
                }
                let assigned = super::get::<4>(packet, 12)?;
                let cookie = &packet[16..24];
                if assigned[..2] != [10, 13] || cookie == [0; 8] || packet[24] & 1 == 0 {
                    return None;
                }
                Some(Decision::Welcome(Lobby {
                    assigned: assigned.into(),
                    cookie: Scratch::concat(&[cookie]),
                    endpoint,
                    nonce: super::get(packet, 4)?,
                    flags: packet[24],
                    members: 0,
                    last_ping: None,
                    awaiting_pong: false,
                    rtt: u16::MAX,
                    scan: None,
                }))
            }
            // The base refusal includes the full 64-byte diagnostic after the reason.
            3 if packet.len() >= 77 => Some(Decision::Refused(packet[12])),
            _ => None,
        }
    }
}

pub enum Decision {
    Welcome(Lobby),
    Refused(u8),
}

/// The assigned address belongs to us. The initial member count can be zero.
pub struct Lobby {
    pub assigned: Ipv4Addr,
    pub flags: u8,
    pub members: u8,
    endpoint: SocketAddrV4,
    cookie: Scratch,
    nonce: Nonce,
    last_ping: Option<u64>,
    awaiting_pong: bool,
    rtt: u16,
    scan: Option<u32>,
}

impl Lobby {
    pub fn ping(&mut self, now_ms: u64, local: SocketAddrV4) -> Option<Scratch> {
        if self
            .last_ping
            .is_some_and(|sent| now_ms.saturating_sub(sent) < 1000)
        {
            return None;
        }
        let mut base = super::ping(self.nonce, now_ms, local);
        base[28..30].copy_from_slice(&self.rtt.to_be_bytes());
        self.last_ping = Some(now_ms);
        self.awaiting_pong = true;
        Some(Scratch::concat(&[
            &base[..20],
            self.cookie.bytes(),
            &base[28..],
        ]))
    }

    pub fn accept_pong(&mut self, source: SocketAddrV4, packet: &[u8], now_ms: u64) -> bool {
        if source != self.endpoint
            || packet.len() != 29
            || super::kind(packet) != Some(5)
            || packet[16] & 1 == 0
            || !self.awaiting_pong
        {
            return false;
        }
        let stamp = u64::from_be_bytes(packet[4..12].try_into().unwrap());
        if Some(stamp) != self.last_ping || now_ms < stamp {
            return false;
        }
        self.rtt = u16::try_from(now_ms - stamp).unwrap_or(u16::MAX);
        self.awaiting_pong = false;
        true
    }

    pub fn scan(&mut self, sequence: u32) -> Scratch {
        self.scan = Some(sequence);
        Scratch::concat(&[b"SN\x02\x09", self.cookie.bytes(), &sequence.to_be_bytes()])
    }

    pub fn accept_empty_end(&mut self, source: SocketAddrV4, packet: &[u8]) -> bool {
        if source != self.endpoint
            || packet.len() != 9
            || super::kind(packet) != Some(11)
            || packet[8] != 0
            || !self
                .scan
                .is_some_and(|seq| packet[4..8] == seq.to_be_bytes())
        {
            return false;
        }
        self.scan = None;
        true
    }
}
