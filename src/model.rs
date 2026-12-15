//! Private Eden room protocol v1. No game-state or platform dependencies.
use std::{fs, io, net::{Ipv4Addr, SocketAddrV4}, path::Path};

pub const SUBNET_MASK: u32 = 0xffff_ff00;
pub fn fake_ip(ip: [u8;4]) -> bool {
    matches!(ip, [192,168,1..=254,1..=254])
}
pub fn directed_broadcast(ip:[u8;4], destination:[u8;4]) -> bool {
    if crate::relay::relay_address(ip.into()) {crate::relay::is_broadcast(destination.into())} else {destination == [ip[0],ip[1],ip[2],255]}
}
pub const SUPPORTED_VERSION: &str = "13.0.5";
/// Eden's guest BSD service translates Network::Errno::AGAIN to 11; physical BSD uses 35.
/// Same mapping as ssbu-hw-bridge's nonblocking send path.
pub fn would_block(code: Option<i32>) -> bool { matches!(code, Some(11 | 35)) }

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
    pub fn new(n: u8) -> Option<Self> { (2..=Self::MAX.0).contains(&n).then_some(Self(n)) }
    pub fn get(self) -> u8 { self.0 }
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

pub enum Command<'a> { Join(SocketAddrV4, &'a str), Host(u16, &'a str, RoomSeats), PrivateHost(u16), PrivateJoin(SocketAddrV4), OfficialJoin(crate::relay::official::Choice, &'a str), SignIn { file: bool }, Leave, PrivateTeardown, PrivateStoreProbe }

pub fn command(text: &str) -> Option<Command<'_>> {
    let text = text.strip_suffix('\n').unwrap_or(text);
    let text = text.strip_suffix('\r').unwrap_or(text);
    if text.contains(['\n', '\r', '\0']) { return None; }
    if text == "signin-file" { return Some(Command::SignIn { file: true }); }
    if text == "private-store-probe" { return Some(Command::PrivateStoreProbe); }
    if text == "private-teardown" { return Some(Command::PrivateTeardown); }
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
pub fn game_info() -> Vec<u8> {
    let mut out = vec![4]; string(&mut out, "Super Smash Bros. Ultimate");
    out.extend(0x01006a800016e000u64.to_be_bytes()); string(&mut out, SUPPORTED_VERSION); out
}

#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum Reply { Roster(Occupancy), Joined(Ipv4Addr), End(&'static str), Other }
struct Reader<'a>(&'a [u8]);
impl Reader<'_> {
    fn take(&mut self, n: usize) -> Option<&[u8]> { let (v, rest) = self.0.split_at_checked(n)?; self.0 = rest; Some(v) }
    fn num(&mut self) -> Option<u32> { Some(u32::from_be_bytes(self.take(4)?.try_into().ok()?)) }
    fn string(&mut self) -> Option<()> { let n = self.num()?; self.take(n as usize)?; Some(()) }
}
pub fn reply(packet: &[u8]) -> Option<Reply> {
    let (&id, body) = packet.split_first()?;
    Some(match id {
        2 | 24 => {
            let ip = <[u8;4]>::try_from(body).ok()?;
            if fake_ip(ip) { Reply::Joined(ip.into()) } else { Reply::End("invalid_assignment") }
        },
        3 => {
            let mut r = Reader(body); r.string()?; r.string()?; let slots = r.num()?; r.take(2)?;
            r.string()?; r.string()?; let n = r.num()?; if n > slots || n > 254 { return None; }
            for _ in 0..n { r.string()?; r.take(4)?; r.string()?; r.take(8)?; for _ in 0..4 { r.string()?; } }
            if !r.0.is_empty() { return None; } Reply::Roster(Occupancy { members: n, capacity: slots })
        }
        8 => Reply::End("name_collision"), 9 => Reply::End("ip_collision"), 10 => Reply::End("version_mismatch"),
        11 => Reply::End("wrong_password"), 12 => Reply::End("room_closed"), 13 => Reply::End("room_full"),
        15 => Reply::End("kicked"), 16 => Reply::End("banned"), _ => Reply::Other,
    })
}

#[cfg(test)]
mod tests {
    // The runtime is Switch-only. Check the two actual SD call sites and their
    // boot opt-in together; host protocol tests do not compile this wiring.
    #[test]
    fn unmarked_boot_skips_command_probes_and_sd_event_writes() {
        let runtime = include_str!("runtime.rs");
        let install = runtime.split_once("fn install() {").unwrap().1;
        assert!(install.contains(r#"FILE_AUTOMATION.store(entry_exists(c"sd:/ultimate/smash-switch-connect/developer-automation").unwrap_or(false)"#));
        let event = runtime.split_once("fn event(msg: &str) {").unwrap().1.split_once("enum Session").unwrap().0;
        let (ordinary, opted_in) = event.split_once("if !FILE_AUTOMATION.load(Relaxed) { return; }").unwrap();
        assert!(ordinary.contains("skyline::logging::log(msg)"));
        assert!(!ordinary.contains("fs::"));
        assert!(opted_in.contains(".open(EVENTS)"));
        let worker = runtime.split_once("fn worker(").unwrap().1.split_once("#[repr(align").unwrap().0;
        let (start, poll) = worker.split_once("if file_automation && Instant::now() >= next {").unwrap();
        assert!(start.contains("let file_automation = FILE_AUTOMATION.load(Relaxed)"));
        assert!(!start.contains("GetEntryType"));
        let (poll, later) = poll.split_once("if session.is_none()").unwrap();
        assert!(poll.contains("GetEntryType"));
        assert!(poll.contains("model::consume(Path::new(CMD)"));
        assert!(!later.contains("GetEntryType"));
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
    #[test] fn command_preserves_password() {
        let Some(Command::Join(a,p))=command("join 127.0.0.1 24872  a b  \r\n") else {panic!()};
        assert_eq!(a.port(),24872); assert_eq!(p," a b  "); assert!(command("leave\nleave").is_none());
    }
    #[test] fn one_shot_before_dispatch() {
        let p=std::env::temp_dir().join(format!("eden-connect-{}-cmd",std::process::id())); fs::write(&p,"leave").unwrap();
        assert!(consume(&p, |_| assert!(!p.exists())).unwrap()); assert!(!consume(&p, |_| panic!()).unwrap());
    }
    #[test] fn stock_subnet_and_assignment() {
        for ip in [[10,0,1,1],[192,168,0,1],[192,168,255,1],[192,168,1,0],[192,168,1,255]] {
            let mut p=vec![2];p.extend(ip);assert_eq!(reply(&p),Some(Reply::End("invalid_assignment")));
        }
        assert!(directed_broadcast([192,168,1,2],[192,168,1,255]));
        assert!(!directed_broadcast([192,168,1,2],[192,168,255,255]));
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
