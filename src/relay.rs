//! Private OpenSmash UDP relay. Numeric fields outside the native LDN body are big endian.
use crate::proxy::Route;
use std::net::{Ipv4Addr, SocketAddrV4};

pub const MAX_PAYLOAD:usize=65000;
pub const PORT: u16 = 39420;
pub const CONTROL: u16 = 65511;
pub const HOST: Ipv4Addr = Ipv4Addr::new(10, 13, 0, 2);
pub const BROADCAST: Ipv4Addr = Ipv4Addr::new(10, 13, 255, 255);
const BUILD: &[u8; 40] = b"21450C647B8C5940ED5B68218EA128FD3C5D597D";
/// The two numbers of the newest OpenSmash, 0.6.5 (651a4cb6): `SIM_VERSION` in its
/// `runtime/sim_version.h` and `NET_CLIENT_LEVEL` in its `runtime/net.h`. OpenSmash pairs only
/// equal simulation numbers, and its official lobby refuses a lower level with reason 8. Every
/// JOIN of ours takes both from here. Compare the two files at each OpenSmash release.
const SIMULATION: [u8; 4] = 5u32.to_be_bytes();
const CLIENT_LEVEL: [u8; 2] = 3u16.to_be_bytes();
/// The end of every JOIN: `CV` and the online level.
pub(crate) const LEVEL: [u8; 4] = [b'C', b'V', CLIENT_LEVEL[0], CLIENT_LEVEL[1]];
pub type Nonce = [u8; 8];
pub type Name = [u8; 32];

fn get<const N: usize>(bytes: &[u8], at: usize) -> Option<[u8; N]> {
    bytes.get(at..at + N)?.try_into().ok()
}
/// Return the first byte after the count-prefixed mod records.
fn mod_vector_end(bytes: &[u8], count_at: usize) -> Option<usize> {
    let count = *bytes.get(count_at)?;
    let mut at = count_at + 1;
    for _ in 0..count {
        at += 5 + usize::from(*bytes.get(at + 4)?);
        bytes.get(..at)?;
    }
    Some(at)
}
pub fn name(s: &str) -> Name {
    let mut n = [0; 32];
    for (dst, src) in n[..31].iter_mut().zip(s.bytes().take_while(u8::is_ascii)) {
        *dst = src;
    }
    n
}
pub fn kind(w: &[u8]) -> Option<u8> {
    kind_for(w, 2)
}
fn kind_for(w: &[u8], version: u8) -> Option<u8> {
    (w.get(..3)? == [b'S', b'N', version])
        .then(|| w.get(3).copied())
        .flatten()
}
pub fn join(nonce: Nonce, nick: Name) -> [u8; 127] {
    let mut w = [0; 127];
    w[..4].copy_from_slice(b"SN\x02\x01");
    w[4..12].copy_from_slice(&nonce);
    w[12..17].copy_from_slice(b"smash");
    w[44..76].copy_from_slice(&nick);
    w[76..116].copy_from_slice(BUILD);
    w[116..118].copy_from_slice(b"WS");
    w[118..122].copy_from_slice(&SIMULATION);
    w[123..].copy_from_slice(&LEVEL);
    w
}
pub enum Admission {
    Join(Nonce, Name),
    Refuse(Nonce, u8),
}
pub fn admission(w: &[u8]) -> Option<Admission> {
    if w.get(..2)? != b"SN" || *w.get(3)? != 1 || w.len() < 76 {
        return None;
    }
    let nonce = get(w, 4)?;
    if w[2] != 2 {
        return Some(Admission::Refuse(nonce, 2));
    }
    if w[12..44] != name("smash") {
        return None;
    }
    let nick = get(w, 44)?;
    if w.get(76..116)? != BUILD {
        return Some(Admission::Refuse(nonce, 3));
    }
    if w.get(116..118)? != b"WS" {
        return None;
    }
    let sim = get::<4>(w, 118)?;
    let count = *w.get(122)? as usize;
    if count > 32 {
        return None;
    }
    let mut off = 123;
    for _ in 0..count {
        let len = *w.get(off + 4)? as usize;
        if len > 31 {
            return None;
        }
        w.get(off + 5..off + 5 + len)?;
        off += 5 + len;
    }
    if w.get(off..off + 2)? != b"CV" || w.len() != off + 4 {
        return None;
    }
    if sim != SIMULATION || count != 0 {
        return Some(Admission::Refuse(nonce, 6));
    }
    Some(Admission::Join(nonce, nick))
}
pub fn refusal(nonce: Nonce, reason: u8) -> [u8; 77] {
    let mut w = [0; 77];
    w[..4].copy_from_slice(b"SN\x02\x03");
    w[4..12].copy_from_slice(&nonce);
    w[12] = reason;
    w
}
pub fn leave(nonce: Nonce) -> [u8; 12] {
    let mut w = *b"SN\x02\x08\0\0\0\0\0\0\0\0";
    w[4..].copy_from_slice(&nonce);
    w
}
pub fn ping(nonce: Nonce, stamp: u64, local: SocketAddrV4) -> [u8; 46] {
    let mut w = [0; 46];
    w[..4].copy_from_slice(b"SN\x02\x04");
    w[4..12].copy_from_slice(&nonce);
    w[12..20].copy_from_slice(&stamp.to_be_bytes());
    w[28..30].fill(255);
    w[34..38].copy_from_slice(&local.ip().octets());
    w[38..40].copy_from_slice(&local.port().to_be_bytes());
    w[42..44].copy_from_slice(b"NP");
    w
}
pub fn pong(w: &[u8], members: usize) -> Option<[u8; 17]> {
    if kind(w) != Some(4) {
        return None;
    }
    let mut r = [0; 17];
    r[..4].copy_from_slice(b"SN\x02\x05");
    r[4..12].copy_from_slice(w.get(12..20)?);
    r[12..14].copy_from_slice(&(members as u16).to_be_bytes());
    Some(r)
}
pub fn virtual_ip(index: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 13, 0, 2 + index as u8)
}
pub fn relay_address(ip: Ipv4Addr) -> bool {
    ip.octets()[..2] == [10, 13] && ip != BROADCAST && ip != Ipv4Addr::new(10,13,0,0)
}
/// An address a datagram or stream can be sent to. Since the operator order of 2026-12-20
/// (coordinator Ruling 502) this is the only test a typed or provisioned non-Nintendo host
/// passes: any range, private or public, is allowed.
pub fn unicast(ip: Ipv4Addr) -> bool {
    !(ip.is_unspecified() || ip.is_broadcast() || ip.is_multicast())
}
pub fn index(ip: Ipv4Addr) -> Option<usize> {
    match ip.octets() {
        [10, 13, 0, n @ 2..=9] => Some(usize::from(n - 2)),
        _ => None,
    }
}
/// A relay DATA frame by its header alone, whatever its version or route.
pub fn data_header(w: &[u8]) -> bool {
    w.len() >= 4 && w[..2] == *b"SN" && w[3] == 6
}
pub fn is_broadcast(ip: Ipv4Addr) -> bool {
    ip == BROADCAST || ip == Ipv4Addr::BROADCAST
}
pub fn roster(w: &[u8], welcome: Option<Nonce>) -> Option<(Option<Ipv4Addr>, u8)> {
    let (assigned, at) = if let Some(nonce) = welcome {
        if kind(w) != Some(2) || get::<8>(w, 4)? != nonce || w.get(16..25)? != [0; 9] {
            return None;
        }
        (Some(Ipv4Addr::from(get::<4>(w, 12)?)), 25)
    } else {
        if kind(w) != Some(7) {
            return None;
        }
        (None, 4)
    };
    let n = *w.get(at)?;
    if !(1..=8).contains(&n) || w.len() != at + 1 + 36 * usize::from(n) {
        return None;
    }
    let mut mask = 0u8;
    let mut listed = assigned.is_none();
    let entries = w[at + 1..].as_chunks::<36>().0;
    for (i, member) in entries.iter().enumerate() {
        // The eight-bit mask cannot detect duplicates outside its slots.
        if entries[..i].iter().any(|prior| prior[..4] == member[..4]) {
            return None;
        }
        let ip = Ipv4Addr::from(get::<4>(member, 0)?);
        listed |= Some(ip) == assigned;
        if let Some(slot) = index(ip) {
            mask |= 1 << slot;
        }
    }
    // The welcome must list the address it assigns.
    if !listed {
        return None;
    }
    #[cfg(any(test, target_os = "switch"))]
    for _ in mask.count_ones()..u32::from(n) {
        crate::net_state::widened(crate::net_state::Wide::Seat);
    }
    Some((assigned, mask))
}
pub fn write_roster<'a>(
    w: &mut [u8],
    welcome: Option<(Nonce, Ipv4Addr)>,
    members: impl Iterator<Item = (Ipv4Addr, &'a Name)>,
) -> Option<usize> {
    let at = if let Some((nonce, ip)) = welcome {
        w.get_mut(..26)?.fill(0);
        w[..4].copy_from_slice(b"SN\x02\x02");
        w[4..12].copy_from_slice(&nonce);
        w[12..16].copy_from_slice(&ip.octets());
        25
    } else {
        w.get_mut(..5)?[..4].copy_from_slice(b"SN\x02\x07");
        4
    };
    let mut pos = at + 1;
    let mut count = 0;
    for (ip, name) in members {
        if count == 8 {
            return None;
        }
        count += 1;
        let dst = w.get_mut(pos..pos + 36)?;
        dst[..4].copy_from_slice(&ip.octets());
        dst[4..].copy_from_slice(name);
        pos += 36;
    }
    if count == 0 {
        return None;
    }
    w[at] = count;
    Some(pos)
}
pub fn data(route: Route, payload: &[u8], w: &mut [u8]) -> Option<usize> {
    let n = 16 + payload.len();
    if payload.len() > MAX_PAYLOAD {
        return None;
    }
    w.get_mut(16..n)?.copy_from_slice(payload);
    w[..4].copy_from_slice(b"SN\x02\x06");
    w[4..8].copy_from_slice(&route.from.ip().octets());
    w[8..12].copy_from_slice(&route.to.ip().octets());
    w[12..14].copy_from_slice(&route.from.port().to_be_bytes());
    w[14..16].copy_from_slice(&route.to.port().to_be_bytes());
    Some(n)
}
pub fn read_data(w: &[u8]) -> Option<(Route, &[u8])> {
    read_data_for(w, 2)
}
fn read_data_for(w: &[u8], version: u8) -> Option<(Route, &[u8])> {
    if kind_for(w, version) != Some(6) || w.len() > 16 + MAX_PAYLOAD {
        return None;
    }
    let from = SocketAddrV4::new(get::<4>(w, 4)?.into(), u16::from_be_bytes(get(w, 12)?));
    let to = SocketAddrV4::new(get::<4>(w, 8)?.into(), u16::from_be_bytes(get(w, 14)?));
    Some((
        Route {
            from,
            to,
            broadcast: is_broadcast(*to.ip()),
        },
        &w[16..],
    ))
}
pub fn native<'a>(
    from: Ipv4Addr,
    to: Ipv4Addr,
    op: u8,
    body: &[u8],
    out: &'a mut [u8],
) -> Option<&'a [u8]> {
    let route = Route {
        from: SocketAddrV4::new(from, CONTROL),
        to: SocketAddrV4::new(to, CONTROL),
        broadcast: is_broadcast(to),
    };
    data(route, &[b'L', op, 0, 0], out)?;
    out.get_mut(20..20 + body.len())?.copy_from_slice(body);
    Some(&out[..20 + body.len()])
}
pub fn operation(r: Route, p: &[u8]) -> Option<(u8, &[u8])> {
    if r.from.port() != CONTROL
        || r.to.port() != CONTROL
        || p.first() != Some(&b'L')
        || p.get(2..4)? != [0, 0]
    {
        return None;
    }
    let op = p[1];
    let body = &p[4..];
    match op {
        1 | 3 if body.len() == 0x480 => (),
        2 if body.len() >= 50 => (),
        4 if body.len() == 1 => (),
        5..=8 if body.len() == 16 => (),
        _ => return None,
    }
    Some((op, body))
}
pub mod official;
pub mod v3;
#[cfg(any(test, target_os = "switch"))]
pub mod park_transport;
pub mod quickplay;
pub mod room;
#[cfg(test)]
mod tests;
