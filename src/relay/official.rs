//! Official JOIN uses the private v2 prefix and CV suffix. The room worker owns the selected regional socket.
use super::{join, Name, Nonce};
use crate::https::Scratch;
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
};

// NETPLAY-SPEC, official v2 / masked single-seat capture 08:42 UTC:
// Probes (three per region)      116 bytes out, 77-byte type 3 back; NA East won.
// v0.6.0 JOIN / WELCOME          284/269 bytes (153/138-byte TK), CV 2; both rosters empty.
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

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub enum Choice {
    #[default]
    Auto,
    Fixed(Region),
}
impl Choice {
    pub fn next(self) -> Self {
        match self {
            Self::Auto => Self::Fixed(Region::Europe),
            Self::Fixed(Region::Europe) => Self::Fixed(Region::NorthAmericaEast),
            Self::Fixed(Region::NorthAmericaEast) => Self::Fixed(Region::SouthAmerica),
            Self::Fixed(Region::SouthAmerica) => Self::Auto,
        }
    }
    pub fn label(self) -> &'static str {
        match self {
            Self::Auto => "Region: Auto",
            Self::Fixed(Region::Europe) => "Region: Europe",
            Self::Fixed(Region::NorthAmericaEast) => "Region: NA East",
            Self::Fixed(Region::SouthAmerica) => "Region: South America",
        }
    }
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
        if code.is_empty()
            || code == "smash"
            || code.len() > 32
            || code.as_bytes().contains(&0)
            || ticket.is_empty()
            || ticket.len() > MAX_TICKET
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut base = join(nonce, nick);
        base[12..44].fill(0);
        base[12..12 + code.len()].copy_from_slice(code.as_bytes());
        let len = (ticket.len() as u16).to_be_bytes();
        // CV belongs to the client of this route. Private relay v0.5.9 keeps CV 1.
        let bytes = Scratch::concat(&[&base[..123], b"TK", &len, ticket, b"CV\0\x02"]);
        Ok(RegionalJoin {
            region: self,
            ticket_at: 125,
            bytes,
        })
    }
}

pub struct RegionalJoin {
    ticket_at: usize,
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
                let peers = peers(packet.get(25..)?)?;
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
                    peers,
                    last_ping: None,
                    awaiting_pong: false,
                    rtt: u16::MAX,
                    directory: Directory::default(),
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
    pub peers: Vec<(Ipv4Addr, Name)>,
    endpoint: SocketAddrV4,
    cookie: Scratch,
    nonce: Nonce,
    last_ping: Option<u64>,
    awaiting_pong: bool,
    rtt: u16,
    directory: Directory,
}

// Both recorded WELCOMEs were empty. The clean-room v0.6.0 table defines
// 36-byte entries and a retention limit of eight; validate the whole extent
// before replacing anything, including when the snapshot becomes empty.
fn peers(bytes: &[u8]) -> Option<Vec<(Ipv4Addr, Name)>> {
    let (&count, body) = bytes.split_first()?;
    if body.len() != usize::from(count) * 36 {
        return None;
    }
    Some(
        body.as_chunks::<36>()
            .0
            .iter()
            .take(8)
            .map(|r| {
                (
                    Ipv4Addr::from(<[u8; 4]>::try_from(&r[..4]).unwrap()),
                    r[4..].try_into().unwrap(),
                )
            })
            .collect(),
    )
}

impl Lobby {
    pub fn update_members(&mut self, source: SocketAddrV4, packet: &[u8]) -> bool {
        if source != self.endpoint || super::kind(packet) != Some(7) {
            return false;
        }
        let Some(snapshot) = peers(&packet[4..]) else {
            return false;
        };
        self.peers = snapshot;
        true
    }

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

    pub fn scan(&mut self, sequence: u32, now: u64) -> Scratch {
        self.directory.begin(sequence, now);
        Scratch::concat(&[b"SN\x02\x09", self.cookie.bytes(), &sequence.to_be_bytes()])
    }

    pub fn directory_packet(&mut self, source: SocketAddrV4, packet: &[u8], now: u64) -> bool {
        source == self.endpoint && self.directory.receive(packet, now)
    }
}

/// Native LIST entries are an ordered snapshot, independent of relay members.
/// A timed-out scan retains its eligible replies. A later empty end clears it.
#[derive(Default)]
struct Directory {
    pending: Option<(u32, u64)>,
    entries: Vec<crate::ldn::Network>,
}

impl Directory {
    fn begin(&mut self, sequence: u32, now: u64) {
        self.pending = Some((sequence, now.saturating_add(500)));
        self.entries.clear();
    }

    fn receive(&mut self, packet: &[u8], now: u64) -> bool {
        let Some((seq, deadline)) = self.pending else { return false };
        if now >= deadline {
            self.pending = None;
            return false;
        }
        if packet.get(4..8) != Some(&seq.to_be_bytes()) {
            return false;
        }
        match super::kind(packet) {
            Some(10) if packet.len() == 1164 && self.entries.len() < 24 => {
                let net: &crate::ldn::Network = packet[12..].try_into().unwrap();
                if !crate::ldn::valid_network(net) || packet[8..10] != [10, 13]
                    || !packet[8..12].iter().rev().eq(&net[0x68..0x6c]) {
                    return false;
                }
                self.entries.push(*net);
                true
            }
            Some(11) if packet.len() == 9 => {
                if packet[8] == 0 { self.entries.clear(); }
                self.pending = None;
                true
            }
            _ => false,
        }
    }
}

/// One regional UDP endpoint for the lifetime of a coded visit. The worker
/// supplies monotonic milliseconds and sends only through its visit-owned FD.
pub struct Connection {
    join: RegionalJoin,
    endpoint: SocketAddrV4,
    listing_received: bool,
    retry_at: u64,
    ticket_until: u64,
    renew_at: u64,
    last_seen: u64,
    lobby: Option<Lobby>,
}

fn refresh_delay(remaining_ms: u64) -> u64 {
    (remaining_ms / 2).clamp(30_000, 3_600_000)
}

impl Connection {
    pub fn new(join: RegionalJoin, endpoint: SocketAddrV4, ticket_until: u64) -> io::Result<Self> {
        if endpoint.port() != PORT {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self {
            join,
            endpoint,
            ticket_until,
            renew_at: refresh_delay(ticket_until),
            last_seen: 0,
            listing_received: false,
            retry_at: 0,
            lobby: None,
        })
    }

    pub fn endpoint(&self) -> SocketAddrV4 { self.endpoint }

    pub(crate) fn renewal_due(&mut self, now: u64) -> bool {
        if !self.admitted() || now < self.renew_at { return false; }
        self.renew_at = now.saturating_add(60_000);
        true
    }

    pub(crate) fn replace_ticket(&mut self, ticket: &[u8], remaining_ms: u64, now: u64) -> io::Result<()> {
        if ticket.is_empty() || ticket.len() > MAX_TICKET || remaining_ms == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let prefix = &self.join.bytes.bytes()[..self.join.ticket_at];
        self.join.bytes = Scratch::concat(&[prefix, &(ticket.len() as u16).to_be_bytes(), ticket, b"CV\0\x02"]);
        self.ticket_until = now.saturating_add(remaining_ms);
        self.renew_at = now.saturating_add(refresh_delay(remaining_ms));
        Ok(())
    }

    pub fn members(&self) -> u32 {
        self.lobby.as_ref().map_or(0, |l| 1 + l.peers.iter().filter(|(ip, _)| *ip != l.assigned).count() as u32)
    }

    pub fn new_listing(&self) -> Option<&crate::ldn::Network> {
        self.listing_received.then(|| self.lobby.as_ref()?.directory.entries.last()).flatten()
    }

    pub fn assigned(&self) -> Option<Ipv4Addr> {
        Some(self.lobby.as_ref()?.assigned)
    }

    pub fn start_scan(&mut self, sequence: u32, now: u64) -> Option<Scratch> {
        Some(self.lobby.as_mut()?.scan(sequence, now))
    }

    pub fn inbound_data(&self, source: SocketAddrV4, bytes: &[u8]) -> bool {
        if source != self.endpoint { return false; }
        let Some(ip) = self.assigned() else { return false };
        let Some((r, _)) = super::read_data(bytes) else { return false };
        let peer = *r.from.ip();
        super::relay_address(peer) && peer != ip && (r.broadcast || *r.to.ip() == ip)
    }

    pub fn admitted(&self) -> bool {
        self.lobby.is_some()
    }

    pub fn tick(
        &mut self,
        now: u64,
        local: SocketAddrV4,
        mut send: impl FnMut(SocketAddrV4, &[u8]) -> io::Result<()>,
    ) -> io::Result<()> {
        if self.admitted() && now.saturating_sub(self.last_seen) > 10_000 {
            self.lobby = None;
        }
        if let Some(room) = self.lobby.as_mut() {
            if let Some(ping) = room.ping(now, local) {
                send(self.endpoint, ping.bytes())?;
            }
        } else if now >= self.ticket_until {
            return Err(io::ErrorKind::PermissionDenied.into());
        } else if now >= self.retry_at {
            self.retry_at = now.saturating_add(500);
            send(self.endpoint, self.join.bytes.bytes())?;
        }
        Ok(())
    }

    /// A hard refusal ends this connection. Foreign, stale and malformed
    /// frames cannot reset its deadline or publish a different roster.
    pub fn receive(&mut self, source: SocketAddrV4, packet: &[u8], now: u64) -> Result<(), u8> {
        self.listing_received = false;
        if let Some(room) = self.lobby.as_mut() {
            if room.accept_pong(source, packet, now) {
                self.last_seen = now;
            } else if super::kind(packet) == Some(7) {
                room.update_members(source, packet);
            } else {
                self.listing_received = room.directory_packet(source, packet, now) && super::kind(packet) == Some(10);
            }
        } else if self.retry_at != 0 && now < self.ticket_until {
            match self.join.reply(self.endpoint, source, packet) {
                Some(Decision::Welcome(room)) => {
                    self.lobby = Some(room);
                    self.last_seen = now;
                }
                Some(Decision::Refused(reason)) => return Err(reason),
                None => (),
            }
        }
        Ok(())
    }

    pub fn leave(&mut self, send: impl FnOnce(SocketAddrV4, &[u8]) -> io::Result<()>) -> io::Result<()> {
        // A WELCOME can cross a deliberate cancel. Retire our pending nonce
        // too if a JOIN has been attempted.
        self.lobby = None;
        if std::mem::take(&mut self.retry_at) != 0 {
            send(
                self.endpoint,
                &super::leave(self.join.bytes.bytes()[4..12].try_into().unwrap()),
            )?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod directory_tests {
    use super::Directory;
    #[test]
    fn native_list_correlates_owner_sequence_bounds_and_empty_replacement() {
        let mut directory = Directory::default();
        let mut row = [0; 1164];
        row[..4].copy_from_slice(b"SN\x02\x0a");
        row[4..8].copy_from_slice(&7u32.to_be_bytes());
        row[8..12].copy_from_slice(&[10,13,17,200]);
        let n = &mut row[12..];
        n[0x66]=2; n[0x67]=1; n[0x73]=1;
        n[0x68..0x6c].copy_from_slice(&[200,17,13,10]);
        directory.begin(7, 100);
        assert!(!directory.receive(&row[..1163], 200));
        row[8] ^= 1;
        assert!(!directory.receive(&row, 200));
        row[8] ^= 1;
        for i in 0..24 {
            row[11] = i+1; row[12+0x68] = i+1;
            assert!(directory.receive(&row, 201));
        }
        assert!(!directory.receive(&row, 202));
        assert_eq!(directory.entries[23][0x68], 24);
        assert!(!directory.receive(b"SN\x02\x0b\0\0\0\x08\0", 300));
        assert!(directory.receive(b"SN\x02\x0b\0\0\0\x07\x18", 300));
        assert_eq!(directory.entries.len(), 24);
        directory.begin(8, 400);
        assert!(!directory.receive(&row, 401));
        row[7] = 8;
        assert!(directory.receive(&row, 401));
        assert!(directory.receive(b"SN\x02\x0b\0\0\0\x08\0", 402));
        assert!(directory.entries.is_empty());
        directory.begin(8, 500);
        assert!(!directory.receive(&row, 1000));
    }
}

#[cfg(test)]
#[test]
fn ticket_rotation_changes_only_the_credential_and_local_deadlines() {
    let nonce = [7;8];
    let endpoint = SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT);
    let join = Region::Europe.admission(nonce, super::name("fixture"), "Private", b"old").unwrap();
    let mut connection = Connection::new(join, endpoint, 180_000).unwrap();
    let mut first = Vec::new();
    connection.tick(0, endpoint, |_,p| {first.extend_from_slice(p);Ok(())}).unwrap();
    connection.replace_ticket(b"replacement", 150_000, 10_000).unwrap();
    let mut second = Vec::new();
    connection.tick(10_000, endpoint, |_,p| {second.extend_from_slice(p);Ok(())}).unwrap();
    assert_eq!(&first[..125], &second[..125]);
    assert_eq!(&second[125..], b"\x00\x0breplacementCV\x00\x02");
    assert_eq!(connection.ticket_until, 160_000);
    assert_eq!(connection.renew_at, 85_000);
    assert!(!connection.renewal_due(100_000), "no renewal before WELCOME");
    assert!(connection.replace_ticket(b"", 1, 1).is_err());
    assert_eq!(refresh_delay(200), 30_000);
    assert_eq!(refresh_delay(u64::MAX), 3_600_000);
}
