//! Private Eden room protocol v1. No game-state or platform dependencies.
use std::{fs, io, net::{Ipv4Addr, SocketAddrV4}, path::Path};

pub const SUBNET_MASK: u32 = 0xffff_ff00;
pub fn fake_ip(ip: [u8;4]) -> bool {
    matches!(ip, [192,168,1..=254,1..=254])
}
/// An Eden room may assign any address.
/// The console's LAN sits on the address's /24 (`SUBNET_MASK`, `directed_broadcast`), so only
/// that /24's network and broadcast octets, 0.0.0.0/8, loopback and multicast cannot be a host.
fn usable_assignment(ip: [u8;4]) -> bool {
    matches!(ip, [1..=126 | 128..=223, _, _, 1..=254])
}
pub fn directed_broadcast(ip:[u8;4], destination:[u8;4], relay:bool) -> bool {
    if relay {crate::relay::is_broadcast(destination.into())} else {destination == [ip[0],ip[1],ip[2],255]}
}
pub const SUPPORTED_VERSION: &str = "13.0.5";
/// Eden's guest BSD service translates Network::Errno::AGAIN to 11; physical BSD uses 35.
/// Same mapping as ssbu-hw-bridge's nonblocking send path.
pub fn would_block(code: Option<i32>) -> bool { matches!(code, Some(11 | 35)) }
/// A connected UDP socket was told that nobody listens at the port it sent to: 111 in Eden, 61 on physical BSD.
pub fn refused(code: Option<i32>) -> bool { matches!(code, Some(61 | 111)) }

/// nn::fs result: FS module (2), PathNotFound description (1). Other failures stay errors.
pub fn entry_present(result:u32)->io::Result<bool>{ match result {0=>Ok(true),0x202=>Ok(false),r=>Err(io::Error::from_raw_os_error(r as i32))} }

#[derive(Default)]
pub struct PollErrors(Option<(io::ErrorKind,Option<i32>)>);
impl PollErrors {
    pub fn update(&mut self, outcome: io::Result<bool>) -> Option<(io::ErrorKind,Option<i32>)> {
        let cause=outcome.err().map(|e|(e.kind(),e.raw_os_error()));
        let changed=self.0!=cause; self.0=cause; if changed {cause}else{None}
    }
}
/// Maximum consoles admitted to an Eden room, including its host.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RoomSeats(u8);
impl RoomSeats {
    pub const MAX: Self = Self(8);
    /// A room by code that this plugin hosts: the game on this console plus three guests.
    pub const BY_CODE: Self = Self(4);
    pub fn new(n: u8) -> Option<Self> { (2..=Self::MAX.0).contains(&n).then_some(Self(n)) }
    pub const fn get(self) -> u8 { self.0 }
    pub fn step(self, increase: bool) -> Self {
        Self(if increase { (self.0 + 1).min(Self::MAX.0) } else { (self.0 - 1).max(2) })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Occupancy { pub members: u32, pub capacity: u32 }
impl std::fmt::Display for Occupancy {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.members, self.capacity)
    }
}

pub enum Command<'a> { Join(SocketAddrV4, &'a str), Host(u16, &'a str, RoomSeats), PrivateHost(u16), PrivateJoin(SocketAddrV4), OfficialJoin(crate::relay::official::Choice, &'a str), SignIn { file: bool }, /** Create a room by code (adapter host, EDP3). */ CodeHost, /** Join a room by its typed code (adapter guest). */ CodeJoin(&'a str), Leave }

pub fn command(text: &str) -> Option<Command<'_>> {
    let text = text.strip_suffix('\n').unwrap_or(text);
    let text = text.strip_suffix('\r').unwrap_or(text);
    if text.contains(['\n', '\r', '\0']) { return None; }
    if text == "signin-file" { return Some(Command::SignIn { file: true }); }
    if text == "leave" { return Some(Command::Leave); }
    let (verb, tail) = text.split_once(' ')?;
    if verb == "official-join" {
        use crate::relay::official::{Choice, Region};
        let (region, code) = tail.split_once(' ')?;
        let region = match region {
            "auto" => Choice::Auto, "eu" => Choice::Fixed(Region::Europe),
            "na" => Choice::Fixed(Region::NorthAmericaEast), "sa" => Choice::Fixed(Region::SouthAmerica),
            _ => return None,
        };
        let code = crate::relay::official::partition(code, false).ok()??;
        return Some(Command::OfficialJoin(region, code));
    }
    if verb == "private-host" {return Some(Command::PrivateHost(tail.parse::<std::num::NonZeroU16>().ok()?.get()));}
    if verb == "private-join" {
        let (ip,port)=tail.split_once(' ')?;
        return Some(Command::PrivateJoin(SocketAddrV4::new(ip.parse().ok()?,port.parse::<std::num::NonZeroU16>().ok()?.get())));
    }
    let (ip, tail) = match verb {
        "join" => { let (host, tail) = tail.split_once(' ')?; (Some(host.parse::<Ipv4Addr>().ok()?), tail) }
        "host" => (None, tail),
        _ => return None,
    };
    let (port, password) = tail.split_once(' ')?;
    let port = port.parse::<std::num::NonZeroU16>().ok()?.get();
    Some(match ip { Some(ip) => Command::Join(SocketAddrV4::new(ip, port), password), None => Command::Host(port, password, RoomSeats::MAX) })
}

/// A producer publishes one complete file by rename. Never dispatch on read/unlink failure.
pub fn consume(path: &Path, run: impl FnOnce(Command<'_>)) -> io::Result<bool> {
    let mut file = match fs::File::open(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(false),
        other => other?,
    };
    // A command fits an IPv4 endpoint, the keyboard's 500 Unicode scalars, and separators.
    let read = crate::https::Scratch::read_limited(&mut file, 2049);
    fs::remove_file(path)?;
    let scratch = read?;
    let bytes = scratch.bytes();
    let cmd = (bytes.len() <= 2048).then(|| std::str::from_utf8(bytes).ok()).flatten().and_then(command)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "invalid command"))?;
    run(cmd);
    Ok(true)
}

fn string(out: &mut Vec<u8>, s: &str) { out.extend((s.len() as u32).to_be_bytes()); out.extend(s.bytes()); }
pub fn join_request(nick: &str, password: &str) -> Vec<u8> {
    let mut out = vec![1]; string(&mut out, nick); out.extend([255; 4]); out.extend(1u32.to_be_bytes());
    string(&mut out, password); string(&mut out, ""); out
}
/// The bytes of the challenge a room by code sends to a new connection.
pub const CHALLENGE: usize = 16;
/// The bytes of the proof a join request answers that challenge with.
pub const PROOF: usize = 32;
/// The room message that carries the challenge: this byte, then the challenge.
pub const CHALLENGE_MESSAGE: u8 = 0x19;
/// The bytes of a member's identity in a room by code.
pub const MEMBER_ID: usize = 16;
/// The room message by which the host hands a member its protected room control (the
/// roster, an introduction to another member): this byte, then the frame.
pub const CONTROL_MESSAGE: u8 = 0x1a;
/// A member's word on its own control channel that it leaves the room now (Ruling 754 step
/// 4): its seat is free at once, and its connection carries only its vote on the change of
/// the electorate that takes it out, for at most five seconds. The adapter has no sealed kind
/// for it; it is no weaker than the transport's disconnect, which frees the seat as well, and
/// the vote it lets through is sealed. No sealed frame is two bytes long.
pub const LEAVING: [u8; 2] = [CONTROL_MESSAGE, 0x4c];
/// The room message that carries a frame between two members by way of the host: this
/// byte, a member identity, then the frame. A member names the destination; the host
/// forwards the frame unread with the sender's identity in its place.
pub const PAIR_MESSAGE: u8 = 0x1b;
/// The reliable ENet channels a room by code negotiates: room data, joins and frames between
/// two members on 0, member control on `CONTROL_CHANNEL`.
pub const ROOM_CHANNELS: usize = 2;
/// The reliable ENet channel of member control after admission. A gap on the room
/// data channel does not hold it up. The return greeting, key and note are admission.
pub const CONTROL_CHANNEL: u8 = 1;
/// The ENet channel a room message goes on: `CONTROL_CHANNEL` for member control between
/// admitted members, 0 else. Admission stays on channel 0 in its own order (Ruling 732):
/// Join, Joined, and a returning member's note with the new host's word before it; their
/// senders put them on channel 0 themselves.
pub fn channel_of(message: &[u8]) -> u8 {
    if message.first() == Some(&CONTROL_MESSAGE) { CONTROL_CHANNEL } else { 0 }
}
/// The largest member control packet: its kind byte and the adapter's largest sealed
/// authority frame. The adapter is not linked into every build of this module; where it
/// is, the build fails unless this is exactly its size.
pub const CONTROL_PACKET_MAX: usize = 545;
#[cfg(any(test, target_os = "switch"))]
const _: () = assert!(CONTROL_PACKET_MAX == 1 + eden_mainline_adapter::secure::authority_control::PAYLOAD_MAX
    + eden_mainline_adapter::secure::member_control::CONTROL_OVERHEAD);
/// How many member control packets a guest holds that reached it on `CONTROL_CHANNEL`
/// before its Joined on channel 0 (Rulings 732 and 736): ENet orders each channel alone.
/// A newcomer's whole first burst fits: the roster, the map and one introduction for each
/// other member of a room by code at its capacity. Held in arrival order on the heap and
/// handed on once Joined. One more, or one over `CONTROL_PACKET_MAX`, ends the visit
/// (`control_gap`): a numbered channel with a gap in it never heals.
pub const fn early_control_packets(seats: RoomSeats) -> usize {
    2 + (seats.get() as usize - 1)
}
/// The largest frame two members exchange: 1,024 bytes of payload under the 40-byte EDMT v2
/// header and a 16-byte tag (1,080 bytes; the payload limit is unchanged).
pub const PAIR_FRAME_MAX: usize = 40 + 1_024 + 16;
/// 0.3.2 admission: the ENet datagram size a join through a carrying member offers before
/// CONNECT (the core's ADMISSION_DATAGRAM_MAX; checked where the adapter is built in).
pub const ADMISSION_MTU: u16 = 1_024;
/// The seat hold (operator: at least 10 s, at most 30 s): how long a room by code keeps a
/// silent seat. A seat resumes while its ENet peer still exists, so the hold is ENet's own
/// silence timeout, (minimum, maximum) in ms, on both ends of a by-code connection. ENet's
/// stock values (5 s, 30 s) stay for rooms by address. A leave still frees the place at once.
pub const SEAT_HOLD_MS: (u32, u32) = (10_000, 30_000);

/// The fixed sealed EDMI endpoint report after a code Join's empty token.
pub(crate) const LOCAL_REPORT_BYTES: usize = 38;
#[cfg(any(test, target_os = "switch"))]
const _: () = assert!(LOCAL_REPORT_BYTES == eden_mainline_adapter::secure::local_pair::LOCAL_ENDPOINT_REPORT_BYTES);

/// The join request of a room by code. `prove` is handed the bytes a proof covers, the
/// request from its nickname length to its version, and the proof it returns travels in the
/// password field as 64 lowercase hexadecimal characters. A room server can therefore check
/// exactly the bytes it parsed, and an Eden room server reads an ordinary join request.
pub fn proved_join(nick: &str, prove: impl FnOnce(&[u8]) -> Option<[u8; PROOF]>) -> Option<Vec<u8>> {
    proved_join_with_report(nick, &[], prove)
}

/// A negotiated report follows the original, still-empty token field. The proof
/// covers the old prefix followed by the entire sealed report.
pub fn proved_join_with_report(nick: &str, report: &[u8], prove: impl FnOnce(&[u8]) -> Option<[u8; PROOF]>) -> Option<Vec<u8>> {
    let mut request = join_request(nick, "");
    // Replace the empty password in place. The last length word stays zero.
    let start = request.len() - 8;
    let proof = if report.is_empty() {
        prove(&request[1..start])?
    } else {
        prove(&[&request[1..start], report].concat())?
    };
    let size = 2 * PROOF;
    request.resize(request.len() + size, 0);
    request[start..start + 4].copy_from_slice(&(size as u32).to_be_bytes());
    crate::https::login::hex_state(&proof, &mut request[start + 4..start + 4 + size]);
    request.extend_from_slice(report);
    Some(request)
}
/// The Join of a member that returns to its room after the room was handed over. It asks
/// for the room address it had, and its proof field is 64 zeros: such a member proves
/// itself on its sealed channel before this, not by the room's code.
pub fn returning_join(nick: &str, own: std::net::Ipv4Addr) -> Vec<u8> {
    let mut request = join_request(nick, &"0".repeat(2 * PROOF));
    let at = 1 + 4 + nick.len();
    request[at..at + 4].copy_from_slice(&own.octets());
    request
}
pub fn game_info() -> Vec<u8> {
    let mut out = vec![4]; string(&mut out, "Super Smash Bros. Ultimate");
    out.extend(0x01006a800016e000u64.to_be_bytes()); string(&mut out, SUPPORTED_VERSION); out
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Reply { Roster(Occupancy), Joined(Ipv4Addr), End(&'static str), Other }
struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> { let (v, rest) = self.0.split_at_checked(n)?; self.0 = rest; Some(v) }
    fn num(&mut self) -> Option<u32> { Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?)) }
    fn string(&mut self) -> Option<&'a [u8]> { let n = self.num()?; self.take(n as usize) }
}

/// A code-room assignment alone is not membership. Wait for this connection's
/// roster to name the same guest at the assigned address, in either packet order.
pub(crate) struct Membership {
    nick: String,
    listed: Option<Ipv4Addr>,
    assigned: Option<Ipv4Addr>,
}

impl Membership {
    pub fn new(nick: String) -> Self { Self { nick, listed: None, assigned: None } }

    pub fn observe(&mut self, packet: &[u8], roster: &mut Occupancy) -> Option<Reply> {
        match reply_for(packet, Some(self))? {
            Reply::Roster(seen) => *roster = seen,
            Reply::Joined(ip) => self.assigned = Some(ip),
            other => return Some(other),
        }
        match (self.assigned, self.listed) {
            (Some(ip), Some(listed)) if ip == listed => Some(Reply::Joined(ip)),
            (Some(_), Some(_)) => None,
            _ => Some(Reply::Other),
        }
    }
}

pub fn reply(packet: &[u8]) -> Option<Reply> { reply_for(packet, None) }

fn reply_for(packet: &[u8], mut waiting: Option<&mut Membership>) -> Option<Reply> {
    let (&id, body) = packet.split_first()?;
    Some(match id {
        2 | 24 => {
            let ip = <[u8;4]>::try_from(body).ok()?;
            if !usable_assignment(ip) { return Some(Reply::End("invalid_assignment")); }
            #[cfg(any(test, target_os = "switch"))]
            if !fake_ip(ip) { crate::net_state::widened(crate::net_state::Wide::Assign); }
            Reply::Joined(ip.into())
        },
        3 => {
            let mut r = Reader(body); r.string()?; r.string()?; let slots = r.num()?; r.take(2)?;
            r.string()?; r.string()?; let n = r.num()?; if n > slots || n > 254 { return None; }
            if let Some(target) = &mut waiting {
                if slots > u32::from(RoomSeats::MAX.get()) { return None; }
                target.listed = None;
            }
            for _ in 0..n {
                let nick = r.string()?;
                let ip = <[u8; 4]>::try_from(r.take(4)?).ok()?;
                if let Some(target) = &mut waiting {
                    if nick == target.nick.as_bytes() && target.listed.replace(ip.into()).is_some() { return None; }
                }
                r.string()?; r.take(8)?; for _ in 0..4 { r.string()?; }
            }
            if !r.0.is_empty() { return None; } Reply::Roster(Occupancy { members: n, capacity: slots })
        }
        8 => Reply::End("name_collision"), 9 => Reply::End("ip_collision"), 10 => Reply::End("version_mismatch"),
        11 => Reply::End("wrong_password"), 12 => Reply::End("room_closed"), 13 => Reply::End("room_full"),
        15 => Reply::End("kicked"), 16 => Reply::End("banned"), _ => Reply::Other,
    })
}

#[cfg(test)]
mod tests {
    #[test]
    // The SD event sink (runtime/event_log.rs) carries event lines
    // only, written by SSC's own threads. No file is ever read as a command.
    fn card_runtime_has_no_file_command() {
        let runtime = include_str!("runtime.rs");
        for removed in ["command.txt", "developer-automation", "model::consume("] {
            assert!(!runtime.contains(removed), "{removed}");
        }
        assert!(runtime.contains("skyline::logging::log(msg)"));
    }

    use super::*;
    #[test] fn command_idle_and_distinct_errors() {
        let mut reports=PollErrors::default();
        for _ in 0..2522 {assert!(reports.update(entry_present(0x202)).is_none());}
        assert!(reports.update(entry_present(0x402)).is_some());
        assert!(reports.update(entry_present(0x402)).is_none());
        assert!(reports.update(entry_present(0x602)).is_some());
        assert!(reports.update(Ok(true)).is_none());
        assert!(reports.update(entry_present(0x602)).is_some());
        assert!(would_block(Some(11)) && would_block(Some(35)) && !would_block(Some(9)));
    }
    #[test] fn join_wire_order() {
        assert_eq!(join_request("Name", "AB"), b"\x01\0\0\0\x04Name\xff\xff\xff\xff\0\0\0\x01\0\0\0\x02AB\0\0\0\0");
    }
    #[test]
    fn sh1_join_appends_the_report_after_the_empty_token_and_authenticates_it() {
        let report = [0x48; LOCAL_REPORT_BYTES];
        let mut old_fields = Vec::new();
        let old = proved_join("Guest", |fields| { old_fields.extend_from_slice(fields); Some([0xa5; PROOF]) }).unwrap();
        let extended = proved_join_with_report("Guest", &report, |fields| {
            assert_eq!(fields, [&old_fields[..], &report[..]].concat());
            Some([0xa5; PROOF])
        }).unwrap();
        assert_eq!(extended, [old.as_slice(), &report].concat());
        assert_eq!(proved_join_with_report("Guest", &[], |_| Some([0xa5; PROOF])), Some(old));
    }

    #[test] fn command_preserves_password() {
        let Some(Command::Join(a,p))=command("join 127.0.0.1 24872  a b  \r\n") else {panic!()};
        assert_eq!(a.port(),24872); assert_eq!(p," a b  "); assert!(command("leave\nleave").is_none());
    }
    #[test] fn one_shot_before_dispatch() {
        let p=std::env::temp_dir().join(format!("eden-connect-{}-cmd",std::process::id())); fs::write(&p,"leave").unwrap();
        assert!(consume(&p, |_| assert!(!p.exists())).unwrap()); assert!(!consume(&p, |_| panic!()).unwrap());
    }
    #[test]
    fn a_proved_join_carries_its_proof_as_hex_over_the_bytes_from_nickname_to_version() {
        let mut covered = Vec::new();
        let request = proved_join("Guest", |fields| { covered = fields.to_vec(); Some([0xa5; PROOF]) }).unwrap();
        assert_eq!(covered, [&[0, 0, 0, 5][..], &b"Guest"[..], &[255; 4][..], &[0, 0, 0, 1][..]].concat());
        let password = "a5".repeat(PROOF);
        assert_eq!(request, join_request("Guest", &password));
        // The request is the covered bytes between its type and the password's length.
        assert_eq!(request[0], 1);
        assert_eq!(&request[1..1 + covered.len()], &covered[..]);
        assert_eq!(&request[1 + covered.len()..][..4], &[0, 0, 0, 64]);
        assert_eq!(&request[request.len() - 4..], &[0; 4], "an empty token");
        assert_eq!(proved_join("Guest", |_| None), None);
        assert_eq!((CHALLENGE, PROOF, CHALLENGE_MESSAGE), (16, 32, 25));
        assert_eq!((MEMBER_ID, CONTROL_MESSAGE, PAIR_MESSAGE, PAIR_FRAME_MAX), (16, 26, 27, 1_080));
        assert_eq!((ROOM_CHANNELS, CONTROL_CHANNEL, CONTROL_PACKET_MAX, early_control_packets(RoomSeats::BY_CODE), early_control_packets(RoomSeats::MAX)), (2, 1, 545, 5, 9));
        assert_eq!([channel_of(&[CONTROL_MESSAGE, 1]), channel_of(&[PAIR_MESSAGE]), channel_of(&[5]), channel_of(&[])], [1, 0, 0, 0]);
    }
    #[test] fn any_host_address_is_assigned_on_its_own_subnet() {
        // An Eden room may assign outside 192.168/16.
        for ip in [[10,0,1,1],[192,168,0,1],[192,168,255,1],[203,0,113,7],[10,13,0,5]] {
            let mut p=vec![2];p.extend(ip);assert_eq!(reply(&p),Some(Reply::Joined(ip.into())));
        }
        // Not a host on its /24: network, broadcast, 0/8, loopback, multicast.
        for ip in [[192,168,1,0],[192,168,1,255],[0,1,2,3],[127,0,0,1],[224,0,0,5],[255,255,255,255]] {
            let mut p=vec![2];p.extend(ip);assert_eq!(reply(&p),Some(Reply::End("invalid_assignment")));
        }
        assert!(directed_broadcast([10,0,1,1],[10,0,1,255],false));
        assert!(directed_broadcast([192,168,1,2],[192,168,1,255],false));
        assert!(!directed_broadcast([192,168,1,2],[192,168,255,255],false));
    }
    #[test] fn admission_reply_order() {
        let mut roster=vec![3]; roster.extend([0;8]); roster.extend(8u32.to_be_bytes()); roster.extend([0;2+8+4]);
        assert_eq!(reply(&roster),Some(Reply::Roster(Occupancy { members: 0, capacity: 8 }))); assert_eq!(reply(&[2,192,168,1,2]),Some(Reply::Joined(Ipv4Addr::new(192,168,1,2))));
        roster.pop(); assert_eq!(reply(&roster),None);
    }
}


#[cfg(test)]
#[test]
fn file_sign_in_has_no_arguments() {
    assert!(matches!(command("signin-file\r\n"), Some(Command::SignIn { file: true })));
    for invalid in ["signin-file ", "signin-file /path", "signin-file\nleave"] {
        assert!(command(invalid).is_none());
    }
}
