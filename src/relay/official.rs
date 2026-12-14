//! Official JOIN uses the private v2 prefix and CV suffix. No socket is opened here.
use super::{join, Name, Nonce};
use crate::https::Scratch;
use std::io;

// NETPLAY-SPEC "Official UDP 39421"       Evidence for the official route
// Regional endpoints and probe           release-source; no live RTTs
// v2 SN + nonce + namespace + name + ID  release-source; private prefix live-verified
// WS + simulation + mod count            release-source; shared private v2 encoder
// TK + u16 BE length + ticket + CV        release-source; official JOIN not captured
// Ticket staging (319 bytes)              stock truncates; 03:46Z ruling: reject empty or oversize,
//                                        clear session and report error before constructing JOIN
// WELCOME cookie, flags, 36-byte roster    release-source; private WELCOME has zero cookie/flags
// Actual regional admission              unverified; collector observed zero frames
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
        endpoint: std::net::SocketAddrV4,
        source: std::net::SocketAddrV4,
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
                let members = *packet.get(25)?;
                if packet.len() != 26 + usize::from(members) * 36 {
                    return None;
                }
                Some(Decision::Welcome {
                    assigned: std::net::Ipv4Addr::from(super::get::<4>(packet, 12)?),
                    cookie: Scratch::concat(&[packet.get(16..24)?]),
                    flags: packet[24],
                    members,
                })
            }
            // The base refusal includes the full 64-byte diagnostic after the reason.
            3 if packet.len() >= 77 => Some(Decision::Refused(packet[12])),
            _ => None,
        }
    }
}

pub enum Decision {
    Welcome {
        assigned: std::net::Ipv4Addr,
        cookie: Scratch,
        flags: u8,
        members: u8,
    },
    Refused(u8),
}
