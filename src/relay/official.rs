//! Official JOIN uses the private v2 prefix and CV suffix. The room worker owns the selected regional socket.
use super::{join, kind_for, v3, Name, Nonce};
use crate::https::Scratch;
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
};

// NETPLAY-SPEC, official v2 / masked single-seat capture 08:42 UTC:
// Probes (three per region)      116 bytes out, 77-byte type 3 back; NA East won.
// v0.6.0 JOIN / WELCOME          284/269 bytes (153/138-byte TK), CV 2; both rosters empty.
// Heartbeat                      46 / 29 bytes. The PONG's counts are read (`pong_counts`); its `NA` tail is not.
// Native discovery / advertise   16-byte scan, 9-byte empty end; existing native op 1 is 1172 bytes.
// Source-only                    populated roster, coded refusal, expiry and type 8 leave.
// Ticket limit                   stock truncates; approved rule rejects empty or >319 bytes.
pub const PORT: u16 = 39421;
pub(crate) const MOD_MISMATCH: &str = "Mods don't match this server";
/// Reason 8: our online level is below the lobby's minimum. Provisional wording.
pub(crate) const UPDATE_NEEDED: &str = "OpenSmash was updated. Update Smash Switch Connect."; // restriction: CODED-RELAY

#[cfg(any(target_os = "switch", test))]
pub(crate) fn native_probe_io<T>(
    owner: crate::https::Visit,
    current: Option<crate::https::Visit>,
    operation: impl FnOnce() -> io::Result<T>,
) -> io::Result<T> {
    if current != Some(owner) {
        return Err(io::ErrorKind::NotConnected.into());
    }
    operation()
}

#[cfg(test)]
#[test]
fn native_probe_opens_on_its_exact_owner_without_a_room_and_refuses_stale_visits() {
    use std::num::NonZeroU64;
    let scene = NonZeroU64::new(7).unwrap();
    let visit = |admission| crate::https::Visit {
        scene,
        admission: NonZeroU64::new(admission).unwrap(),
    };
    let native = visit((1_u64 << 63) | 7);
    let successor = visit((1_u64 << 63) | 8);
    assert_eq!(native_probe_io(native, Some(native), || Ok("opened")).unwrap(), "opened");
    for current in [None, Some(visit(7)), Some(successor)] {
        let refused: io::Result<()> =
            native_probe_io(native, current, || panic!("stale socket opened"));
        assert_eq!(refused.unwrap_err().kind(), io::ErrorKind::NotConnected);
    }
}

pub(crate) fn refusal_message(reason: u8, fallback: &'static str) -> &'static str {
    match reason {
        6 => MOD_MISMATCH,
        8 => UPDATE_NEEDED,
        _ => fallback,
    }
}

/// The lobby's own words in a refusal (64 bytes after the reason, NUL padded), for the reasons
/// SSC has no text of its own for.
#[cfg(any(target_os = "switch", test))]
pub(crate) fn refusal_said(reason: u8, packet: &[u8]) -> Option<crate::service_notice::Notice> {
    if !refusal_message(reason, "").is_empty() { return None; }
    let words = packet.get(13..77)?;
    let end = words.iter().position(|b| *b == 0).unwrap_or(words.len());
    crate::service_notice::Notice::outside(&words[..end])
}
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

// The stock JOIN carries case-sensitive text in a zero-padded 32-byte slot.
fn fits_namespace(code: &[u8]) -> bool {
    !code.is_empty() && code.len() <= 32 && !code.contains(&0)
}

/// Common v2 JOIN prefix for ticketed regional and internal native services.
pub(super) fn namespace_join(nonce: Nonce, nick: Name, code: &[u8]) -> io::Result<[u8; 127]> {
    if !fits_namespace(code) {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut base = join(nonce, nick);
    base[12..44].fill(0);
    base[12..12 + code.len()].copy_from_slice(code);
    Ok(base)
}

pub(crate) fn partition(code: &str, public_enabled: bool) -> Result<Option<&str>, &'static str> {
    match code {
        "" if public_enabled => Ok(None),
        "smash" => Err("smash is the public lobby"),
        _ if fits_namespace(code.as_bytes()) => Ok(Some(code)),
        _ => Err("Use a private code of 1-32 bytes"),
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
        if code == "smash" {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.join_namespace(nonce, nick, code, ticket)
    }

    pub(crate) fn join_namespace(self, nonce: Nonce, nick: Name, code: &str, ticket: &[u8]) -> io::Result<RegionalJoin> {
        if ticket.is_empty() || ticket.len() > MAX_TICKET {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let mut base = namespace_join(nonce, nick, code.as_bytes())?;
        let len = (ticket.len() as u16).to_be_bytes();
        let bytes = Scratch::concat(&[&base[..123], b"TK", &len, ticket, &super::numbers::tail()]);
        crate::https::wipe(&mut base);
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
    pub fn set_mod_vector(&mut self, rows: &[u8]) -> io::Result<()> {
        if rows.first().is_none_or(|n| *n > 32) || super::mod_vector_end(rows,0) != Some(rows.len()) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        // V2 headers carry WS. In V3 the same payload follows the build directly.
        let count = if self.bytes.bytes()[2] == 2 { 122 } else { 120 };
        let old = self.bytes.bytes();
        self.bytes = Scratch::concat(&[&old[..count], rows, &old[self.ticket_at-2..]]);
        self.ticket_at = count + rows.len() + 2;
        Ok(())
    }

    pub fn reply(
        &self,
        endpoint: SocketAddrV4,
        source: SocketAddrV4,
        packet: &[u8],
    ) -> Option<Decision> {
        if endpoint.port() != PORT { return None; }
        admission_reply(self.bytes.bytes(), endpoint, source, packet)
    }
}

fn admission_reply(join: &[u8], endpoint: SocketAddrV4, source: SocketAddrV4, packet: &[u8]) -> Option<Decision> {
    if source != endpoint || packet.get(4..12)? != &join[4..12]
    {
        return None;
    }
    let version = join[2];
    let kind = kind_for(packet, version).or_else(|| {
        // A v2-only endpoint can report a wire-version refusal in v2.
        (version == 3 && super::kind(packet) == Some(3) && packet.get(12) == Some(&2)).then_some(3)
    })?;
    match kind {
        2 => {
            let peers = peers(packet.get(25..)?)?;
            let assigned = super::get::<4>(packet, 12)?;
            let cookie = &packet[16..24];
            if assigned[..2] != [10, 13] || cookie == [0; 8] || packet[24] & 1 == 0 {
                return None;
            }
            Some(Decision::Welcome(Box::new(Lobby {
                assigned: assigned.into(),
                cookie: Scratch::concat(&[cookie]),
                endpoint,
                heartbeat: Some(Heartbeat { endpoint, version, nonce: super::get(packet, 4)?, cookie: Scratch::concat(&[cookie]), last_seen: 0, last_ping: None, awaiting_pong: false, rtt: u16::MAX }),
                flags: packet[24],
                peers,
                confirmed: false,
                directory: Directory::default(),
                version,
                preference: None,
                browser: v3::Browser::default(),
                pairing: v3::Pairing::default(),
            })))
        }
        // The base refusal includes the full 64-byte diagnostic after the reason.
        3 if packet.len() >= 77 => Some(Decision::Refused(packet[12])),
        _ => None,
    }
}

pub enum Decision {
    Welcome(Box<Lobby>),
    Refused(u8),
}

/// The assigned address belongs to us. The initial member count can be zero.
pub struct Lobby {
    pub assigned: Ipv4Addr,
    pub flags: u8,
    pub peers: Vec<(Ipv4Addr, Name)>,
    endpoint: SocketAddrV4,
    cookie: Scratch,
    heartbeat: Option<Heartbeat>,
    confirmed: bool,
    directory: Directory,
    version: u8,
    preference: Option<Ipv4Addr>,
    browser: v3::Browser,
    pairing: v3::Pairing,
}

// Both recorded WELCOMEs were empty. The clean-room v0.6.0 table defines
// 36-byte entries and a retention limit of eight; validate the whole extent
// before replacing anything, including when the snapshot becomes empty.
pub(super) const RETAINED_PEERS: usize = 8;

fn peers(bytes: &[u8]) -> Option<Vec<(Ipv4Addr, Name)>> {
    let (&count, body) = bytes.split_first()?;
    if body.len() != usize::from(count) * 36 {
        return None;
    }
    Some(
        body.as_chunks::<36>()
            .0
            .iter()
            .take(RETAINED_PEERS)
            .map(|r| {
                (
                    Ipv4Addr::from(<[u8; 4]>::try_from(&r[..4]).unwrap()),
                    r[4..].try_into().unwrap(),
                )
            })
            .collect(),
    )
}

/// Moved to the sole socket reader after WELCOME. The room worker keeps
/// the V3 directory, pairing state and renewable ticket.
pub(crate) struct Heartbeat {
    endpoint: SocketAddrV4,
    version: u8,
    nonce: Nonce,
    cookie: Scratch,
    last_seen: u64,
    last_ping: Option<u64>,
    awaiting_pong: bool,
    rtt: u16,
}

const PING_INTERVAL_MS: u64 = 1_000;
pub(crate) const LEASE_MS: u64 = 10_000;

impl Heartbeat {
    pub(crate) fn expired(&self, now: u64) -> bool {
        now > self.last_seen.saturating_add(LEASE_MS)
    }

    pub(crate) fn next_control_ms(&self, now: u64) -> u64 {
        let ping = self.last_ping.map_or(now, |sent| sent.saturating_add(PING_INTERVAL_MS));
        ping.min(self.last_seen.saturating_add(LEASE_MS).saturating_add(1))
    }

    pub fn ping(&mut self, now_ms: u64, local: SocketAddrV4) -> Option<Scratch> {
        if self
            .last_ping
            .is_some_and(|sent| now_ms.saturating_sub(sent) < PING_INTERVAL_MS)
        {
            return None;
        }
        let mut base = super::ping(self.nonce, now_ms, local);
        base[2] = self.version;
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
            || !matches!(packet.len(), 17 | 21 | 29)
            || kind_for(packet, self.version) != Some(5)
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
        self.last_seen = now_ms;
        self.awaiting_pong = false;
        #[cfg(any(target_os = "switch", test))]
        {
            let (seats, rooms, regional) = pong_counts(packet, self.version);
            // Lease clocks start at each join. Use the UI clock for the age of a receipt.
            #[cfg(target_os = "switch")]
            let at_ms = crate::runtime::relay_clock_ms();
            #[cfg(not(target_os = "switch"))]
            let at_ms = now_ms;
            crate::net_state::TAPS.online(seats, rooms, regional, at_ms);
        }
        true
    }

}

/// The count fields of an accepted PONG (17, 21 or 29 bytes): seats on the relay
/// and rooms advertised, then for protocol 3 only the players searching and the
/// players in the partition. Any other form leaves the second pair unknown.
#[cfg(any(target_os = "switch", test))]
fn pong_counts(packet: &[u8], version: u8) -> (u16, u16, Option<(u16, u16)>) {
    let be16 = |at: usize| u16::from_be_bytes([packet[at], packet[at + 1]]);
    let regional = (version == 3 && packet.len() >= 21).then(|| (be16(17), be16(19)));
    (be16(12), be16(14), regional)
}

impl Lobby {
    pub fn update_members(&mut self, source: SocketAddrV4, packet: &[u8]) -> bool {
        if source != self.endpoint || kind_for(packet, self.version) != Some(7) {
            return false;
        }
        let Some(snapshot) = peers(&packet[4..]) else {
            return false;
        };
        self.peers = snapshot;
        true
    }

    pub fn ping(&mut self, now_ms: u64, local: SocketAddrV4) -> Option<Scratch> {
        self.heartbeat.as_mut()?.ping(now_ms, local)
    }

    pub fn accept_pong(&mut self, source: SocketAddrV4, packet: &[u8], now_ms: u64) -> bool {
        self.heartbeat.as_mut().is_some_and(|pulse| pulse.accept_pong(source, packet, now_ms))
    }

    pub fn scan(&mut self, sequence: u32, now: u64) -> Scratch {
        self.directory.begin(sequence, now);
        Scratch::concat(&[&[b'S', b'N', self.version, 9], self.cookie.bytes(), &sequence.to_be_bytes()])
    }

    pub fn directory_packet(&mut self, source: SocketAddrV4, packet: &[u8], now: u64) -> bool {
        source == self.endpoint && kind_for(packet, self.version).is_some() && self.directory.receive(packet, now)
    }
}

/// Native LIST replies share a sequence and deadline; UDP can deliver END first.
/// A timed-out scan retains its eligible replies. A later empty end clears it.
#[derive(Default)]
struct Directory {
    pending: Option<(u32, u64)>,
    announced: Option<u8>,
    entries: Vec<crate::ldn::Network>,
}

impl Directory {
    fn begin(&mut self, sequence: u32, now: u64) {
        self.pending = Some((sequence, now.saturating_add(500)));
        self.announced = None;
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
        match packet.get(3) {
            Some(10) if packet.len() == 1164 && self.entries.len() < 24 => {
                let net: &crate::ldn::Network = packet[12..].try_into().unwrap();
                // The listed host may sit in any range (operator order 2026-12-20, Ruling 502).
                if !crate::ldn::valid_network(net)
                    || !packet[8..12].iter().rev().eq(&net[0x68..0x6c]) {
                    return false;
                }
                #[cfg(any(test, target_os = "switch"))]
                if packet[8..10] != [10, 13] {
                    crate::net_state::widened(crate::net_state::Wide::Host);
                }
                self.entries.push(*net);
                if self.announced == Some(self.entries.len() as u8) { self.pending = None; }
                true
            }
            Some(11) if packet.len() == 9 && self.announced.is_none() => {
                let count = packet[8];
                if count == 0 { self.entries.clear(); }
                if self.entries.len() >= usize::from(count) { self.pending = None; }
                self.announced = Some(count);
                true
            }
            _ => false,
        }
    }
}

enum AdmissionFrame {
    Regional(RegionalJoin),
    Internal(Scratch),
}

impl AdmissionFrame {
    fn bytes(&self) -> &[u8] {
        match self {
            Self::Regional(join) => join.bytes.bytes(),
            Self::Internal(join) => join.bytes(),
        }
    }
}

/// One regional UDP endpoint for the lifetime of a coded visit. The worker
/// supplies monotonic milliseconds and sends only through its visit-owned FD.
pub struct Connection {
    join: AdmissionFrame,
    prefer_v3: bool,
    endpoint: SocketAddrV4,
    listing_received: bool,
    retry_at: u64,
    ticket_until: u64,
    renew_at: u64,
    lobby: Option<Box<Lobby>>,
}

fn refresh_delay(remaining_ms: u64) -> u64 {
    (remaining_ms / 2).clamp(30_000, 3_600_000)
}

impl Connection {
    pub fn new(join: RegionalJoin, endpoint: SocketAddrV4, ticket_until: u64) -> io::Result<Self> {
        if endpoint.port() != PORT {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self::from_frame(AdmissionFrame::Regional(join), endpoint, ticket_until))
    }

    pub(super) fn internal(join: Scratch, endpoint: SocketAddrV4) -> Self {
        Self::from_frame(AdmissionFrame::Internal(join), endpoint, u64::MAX)
    }

    fn from_frame(join: AdmissionFrame, endpoint: SocketAddrV4, ticket_until: u64) -> Self {
        Self {
            join,
            prefer_v3: false,
            endpoint,
            ticket_until,
            renew_at: refresh_delay(ticket_until),
            listing_received: false,
            retry_at: 0,
            lobby: None,
        }
    }


    /// Select v3 before sending the first JOIN. Keep the same ticket and partition.
    pub fn with_v3(mut self) -> Self {
        self.prefer_v3 = true;
        self.set_version(3);
        self
    }

    fn set_version(&mut self, version: u8) {
        let bytes = self.join.bytes();
        if version == bytes[2] {
            return;
        }
        let (extension, tail) = if version == 3 { (&[][..], 118) } else { (&b"WS"[..], 116) };
        let frame = Scratch::concat(&[b"SN", &[version], &bytes[3..116], extension, &bytes[tail..]]);
        match &mut self.join {
            AdmissionFrame::Regional(join) => {
                join.bytes = frame;
                if version == 3 { join.ticket_at -= 2; } else { join.ticket_at += 2; }
            }
            AdmissionFrame::Internal(join) => *join = frame,
        }
    }

    pub fn server_name(&self) -> &'static str {
        let AdmissionFrame::Regional(join) = &self.join else { return "Internal Online" };
        match join.region {
            Region::Europe => "OpenSmash EU",
            Region::NorthAmericaEast => "OpenSmash NA East",
            Region::SouthAmerica => "OpenSmash SA",
        }
    }

    pub fn requested_v3(&self) -> bool { self.prefer_v3 }

    pub fn version(&self) -> u8 {
        self.join.bytes()[2]
    }

    pub fn browser(&self) -> Option<&v3::Browser> {
        let room = self.lobby.as_ref()?;
        (room.version == 3 && room.flags & 4 != 0).then_some(&room.browser)
    }

    pub fn refresh_browser(&mut self, now: u64) -> Option<Scratch> {
        let room = self.lobby.as_mut()?;
        (room.version == 3 && room.flags & 4 != 0).then(|| room.browser.refresh(now, room.cookie.bytes()))
    }

    pub fn prefer_row(&mut self, page: usize, index: usize) -> Option<Ipv4Addr> {
        let host = self.browser()?.page(page).get(index)?.preferred_host()?;
        self.lobby.as_mut()?.preference = Some(host);
        self.close_browser();
        Some(host)
    }

    pub fn preferred_host(&self) -> Option<Ipv4Addr> {
        let room = self.lobby.as_ref()?;
        match room.pairing.status() {
            v3::MatchStatus::Matched { role: v3::NativeAction::Prefer(host), .. } => Some(host),
            _ => room.preference,
        }
    }

    pub fn close_browser(&mut self) {
        if let Some(room) = &mut self.lobby {
            room.browser.close();
        }
    }

    pub fn pairing(&mut self) -> Option<&mut v3::Pairing> {
        let room = self.lobby.as_mut()?;
        (room.version == 3 && room.flags & 8 != 0).then_some(&mut room.pairing)
    }

    #[cfg(any(test, target_os = "switch"))]
    pub(super) fn attempt(&self) -> Option<Nonce> {
        super::get(self.join.bytes(), 4)
    }

    pub fn endpoint(&self) -> SocketAddrV4 { self.endpoint }

    pub fn renewal_due(&mut self, now: u64) -> bool {
        if !matches!(self.join, AdmissionFrame::Regional(_)) || !self.admitted() || now < self.renew_at { return false; }
        self.renew_at = now.saturating_add(60_000);
        true
    }

    pub fn replace_ticket(&mut self, ticket: &[u8], remaining_ms: u64, now: u64) -> io::Result<()> {
        if ticket.is_empty() || ticket.len() > MAX_TICKET || remaining_ms == 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let AdmissionFrame::Regional(join) = &mut self.join else {
            return Err(io::ErrorKind::PermissionDenied.into());
        };
        let old = join.bytes.bytes();
        // A renewal keeps the level this visit was admitted with.
        let (prefix, level) = (&old[..join.ticket_at], &old[old.len() - 4..]);
        join.bytes = Scratch::concat(&[prefix, &(ticket.len() as u16).to_be_bytes(), ticket, level]);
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

    pub(super) fn expired(&self, now: u64) -> bool {
        self.lobby.as_ref().and_then(|room| room.heartbeat.as_ref()).is_some_and(|pulse| pulse.expired(now))
    }

    pub(super) fn lease_through_ms(&self) -> Option<u64> {
        Some(self.lobby.as_ref()?.heartbeat.as_ref()?.last_seen.saturating_add(LEASE_MS))
    }

    pub(super) fn next_internal_control_ms(&self, now: u64) -> u64 {
        self.lobby.as_ref().and_then(|room| room.heartbeat.as_ref())
            .map_or_else(|| self.next_join_ms(), |pulse| pulse.next_control_ms(now))
    }

    pub(super) fn confirmed_address(&self) -> Option<Ipv4Addr> {
        let room = self.lobby.as_ref()?;
        room.confirmed.then_some(room.assigned)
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
        let Some((r, _)) = super::read_data_for(bytes, self.version()) else { return false };
        let peer = *r.from.ip();
        if peer == ip || !(r.broadcast || *r.to.ip() == ip) { return false; }
        // A sender the relay hands over from outside its virtual net is admitted (operator
        // order 2026-12-20, coordinator Ruling 502); only the relay endpoint is checked above.
        #[cfg(any(test, target_os = "switch"))]
        if !super::relay_address(peer) {
            crate::net_state::widened(crate::net_state::Wide::RoomIn);
        }
        true
    }

    // Every announced peer but the seat itself, whatever its address (Ruling 502).
    #[cfg(any(test, target_os = "switch"))]
    fn peer_addresses(&self) -> impl Iterator<Item = Ipv4Addr> + '_ {
        self.lobby.iter().flat_map(|lobby| {
            lobby.peers.iter().map(|&(peer, _)| peer).filter(move |&peer| peer != lobby.assigned)
        })
    }

    // The roster the relay announced, for the Bridge readout only; it decides no send.
    #[cfg(any(test, target_os = "switch"))]
    pub(super) fn peer_count(&self) -> usize {
        self.peer_addresses().count()
    }

    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn take_heartbeat(&mut self) -> Option<Heartbeat> {
        self.lobby.as_mut()?.heartbeat.take()
    }

    pub(crate) fn next_join_ms(&self) -> u64 {
        self.retry_at.min(self.ticket_until)
    }

    pub(crate) fn terminal_packet(&self) -> Option<[u8; 12]> {
        if self.retry_at == 0 { return None; }
        let mut frame = super::leave(self.join.bytes()[4..12].try_into().unwrap());
        frame[2] = self.version();
        Some(frame)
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
        if self.expired(now) {
            self.lobby = None;
            if self.prefer_v3 { self.set_version(3); }
        }
        if let Some(room) = self.lobby.as_mut() {
            room.browser.tick(now);
            if let Some(request) = room.pairing.outgoing(now, room.cookie.bytes()) {
                send(self.endpoint, request.bytes())?;
            }
            if let Some(ping) = room.ping(now, local) {
                send(self.endpoint, ping.bytes())?;
            }
        } else if now >= self.ticket_until {
            return Err(io::ErrorKind::PermissionDenied.into());
        } else if now >= self.retry_at {
            self.retry_at = now.saturating_add(500);
            send(self.endpoint, self.join.bytes())?;
        }
        Ok(())
    }

    /// A hard refusal ends this connection. Foreign, stale and malformed
    /// frames cannot reset its deadline or publish a different roster.
    pub fn receive(&mut self, source: SocketAddrV4, packet: &[u8], now: u64) -> Result<(), u8> {
        self.listing_received = false;
        if let Some(room) = self.lobby.as_mut() {
            let extent_allowed = !matches!(self.join, AdmissionFrame::Internal(_)) || packet.len() == 17;
            if extent_allowed && room.accept_pong(source, packet, now) {
                room.confirmed = true;
            } else if source == self.endpoint && room.version == 3 && matches!(kind_for(packet, 3), Some(18 | 19)) && room.flags & 4 != 0 {
                let join = self.join.bytes();
                // The local admission builder supplies the length-delimited mod vector before TK.
                let mods_end = super::mod_vector_end(join, 120).expect("valid local JOIN");
                room.browser.receive(packet, now, &join[76..116], &join[116..mods_end]);
            } else if source == self.endpoint && room.version == 3 && kind_for(packet, 3) == Some(21) && room.flags & 8 != 0 {
                room.pairing.receive(packet);
            } else if kind_for(packet, room.version) == Some(7) {
                room.update_members(source, packet);
            } else {
                self.listing_received = room.directory_packet(source, packet, now) && kind_for(packet, room.version) == Some(10);
            }
        } else if self.retry_at != 0 && now < self.ticket_until {
            let decision = match &self.join {
                AdmissionFrame::Regional(join) => join.reply(self.endpoint, source, packet),
                AdmissionFrame::Internal(join) => {
                    admission_reply(join.bytes(), self.endpoint, source, packet)
                }
            };
            match decision {
                Some(Decision::Welcome(mut room)) => {
                    if let Some(pulse) = &mut room.heartbeat { pulse.last_seen = now; }
                    self.lobby = Some(room);
                }
                Some(Decision::Refused(2)) if self.version() == 3 => {
                    self.set_version(2);
                    self.retry_at = now.max(1);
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
        if let Some(frame) = self.terminal_packet() {
            self.retry_at = 0;
            send(self.endpoint, &frame)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod directory_tests {
    use super::{Decision, Directory, Region, PORT};
    use std::net::{Ipv4Addr, SocketAddrV4};

    #[test]
    fn only_the_mods_and_an_update_change_the_refusal_message() {
        for fallback in ["join_declined", "Official lobby refused admission"] {
            for reason in 0..=u8::MAX {
                assert_eq!(super::refusal_message(reason, fallback),
                    match reason {
                        6 => "Mods don't match this server",
                        8 => "OpenSmash was updated. Update Smash Switch Connect.",
                        _ => fallback,
                    });
            }
        }
    }
    #[test]
    fn the_lobbys_own_words_are_read_where_ssc_has_none() {
        let mut packet = [0u8; 77];
        packet[13..40].copy_from_slice(b"You are not allowed in here");
        assert_eq!(super::refusal_said(4, &packet).unwrap().as_str(), "You are not allowed in here");
        for own in [6, 8] { assert!(super::refusal_said(own, &packet).is_none(), "SSC's text says what to do"); }
        assert!(super::refusal_said(4, &packet[..76]).is_none() && super::refusal_said(4, &[0; 77]).is_none());
        packet[13..].fill(b'a');
        assert!(super::refusal_said(4, &packet).is_none(), "no line holds it");
    }
    #[test]
    fn counts_only_follow_an_accepted_pong_of_an_exact_length() {
        let endpoint = SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT);
        for version in [2, 3] {
            let mut pulse = super::Heartbeat {
                endpoint, version, nonce: [0; 8], cookie: super::Scratch::concat(&[&[1; 8]]),
                last_seen: 0, last_ping: Some(7), awaiting_pong: true, rtt: 0,
            };
            let mut reply = [0u8; 32];
            reply[..4].copy_from_slice(&[b'S', b'N', version, 5]);
            reply[4..12].copy_from_slice(&7u64.to_be_bytes());
            reply[16] = 1;
            for len in 0..=reply.len() {
                pulse.awaiting_pong = true;
                assert_eq!(pulse.accept_pong(endpoint, &reply[..len], 9), matches!(len, 17 | 21 | 29));
                assert!(!pulse.accept_pong(endpoint, &reply[..len], 9));
            }
        }
    }

    #[test]
    fn a_pong_gives_seats_and_rooms_and_only_the_v3_form_the_second_pair() {
        // 17 bytes: header, stamp, seats, rooms, flag.
        let mut pong = [0u8; 29];
        pong[12..17].copy_from_slice(&[0x01, 0x02, 0x00, 0x03, 1]);
        pong[17..21].copy_from_slice(&[0x00, 0x05, 0xff, 0xff]);
        for version in [2, 3] {
            assert_eq!(super::pong_counts(&pong[..17], version), (258, 3, None));
        }
        // The same four bytes mean searching and partition for protocol 3 alone.
        for len in [21, 29] {
            assert_eq!(super::pong_counts(&pong[..len], 3), (258, 3, Some((5, 65535))));
            assert_eq!(super::pong_counts(&pong[..len], 2), (258, 3, None));
        }
    }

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
        assert!(!directory.receive(&row, 403));
        assert!(directory.entries.is_empty());
    }

    #[test]
    fn reordered_listing_uses_admitted_sender_sequence_and_original_deadline() {
        let endpoint = SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT);
        let foreign = SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT - 1);
        let join = Region::Europe.admission([7;8], crate::relay::name("fixture"), "private", b"ticket").unwrap();
        let mut welcome = [0; 26];
        welcome[..4].copy_from_slice(b"SN\x02\x02");
        welcome[4..12].fill(7);
        welcome[12..16].copy_from_slice(&[10,13,0,1]);
        welcome[16..24].fill(9);
        welcome[24] = 1;
        let Some(Decision::Welcome(mut room)) = join.reply(endpoint, endpoint, &welcome) else { panic!("fixture WELCOME") };
        let mut row = [0; 1164];
        row[..8].copy_from_slice(b"SN\x02\x0a\0\0\0\x08");
        row[8..12].copy_from_slice(&[10,13,0,1]);
        row[12+0x66] = 2;
        row[12+0x67] = 1;
        row[12+0x73] = 1;
        row[12+0x68..12+0x6c].copy_from_slice(&[1,0,13,10]);
        let end = b"SN\x02\x0b\0\0\0\x08\x01";
        room.scan(8, 400);
        assert!(room.directory_packet(endpoint, end, 401));
        assert!(!room.directory_packet(foreign, &row, 402));
        row[2] = 3;
        assert!(!room.directory_packet(endpoint, &row, 402));
        row[2] = 2;
        row[7] = 9;
        assert!(!room.directory_packet(endpoint, &row, 402));
        row[7] = 8;
        assert!(room.directory_packet(endpoint, &row, 899));
        assert!(!room.directory_packet(endpoint, &row, 899));
        assert_eq!(room.directory.entries.len(), 1);
        room.scan(8, 1000);
        assert!(room.directory_packet(endpoint, end, 1499));
        assert!(!room.directory_packet(endpoint, &row, 1500));
        assert!(room.directory.entries.is_empty());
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
    assert_eq!(&second[125..], b"\x00\x0breplacementCV\x00\x03");
    assert_eq!(connection.ticket_until, 160_000);
    assert_eq!(connection.renew_at, 85_000);
    assert!(!connection.renewal_due(100_000), "no renewal before WELCOME");
    assert!(connection.replace_ticket(b"", 1, 1).is_err());
    assert_eq!(refresh_delay(200), 30_000);
    assert_eq!(refresh_delay(u64::MAX), 3_600_000);
}

#[test]
fn v3_ticket_rotation_preserves_the_active_declaration_across_fallback() {
    let mut join = Region::Europe.admission([1;8], super::name("fixture"), "Private", b"old").unwrap();
    let mut rows = vec![1];
    rows.extend_from_slice(&0x12345678u32.to_be_bytes());
    rows.push(b"Fixture patch".len() as u8);
    rows.extend_from_slice(b"Fixture patch");
    join.set_mod_vector(&rows).unwrap();
    let endpoint = SocketAddrV4::new(Ipv4Addr::LOCALHOST, PORT);
    let mut connection = Connection::new(join, endpoint, 180_000).unwrap().with_v3();
    connection.replace_ticket(b"rotated", 90_000, 1000).unwrap();
    for (version, at) in [(3,120), (2,122)] {
        connection.set_version(version);
        let bytes = connection.join.bytes();
        assert_eq!(&bytes[at..at+rows.len()], rows);
        assert_eq!(&bytes[at+rows.len()..], b"TK\x00\x07rotatedCV\x00\x03");
    }
}
