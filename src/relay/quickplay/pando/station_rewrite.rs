//! P2 C22, reference row 8 (eden-nx `ssl/online_nat_rewrite.cpp`): in an outgoing visit
//! WebSocket frame that carries SecureConnection Register(1)/ReplaceURL(7) or MatchmakeExtension
//! 0x26/0x27/0x28, a `prudp:/` station whose address is private and whose `natf` is not 0 gets
//! the external address the NAT check observed, and its port the external port observed for
//! that local port. Everything else is left as it is. Pure: fixed buffers, no allocation.
use std::net::Ipv4Addr;

/// The largest frame payload rewritten; a larger frame is sent unchanged.
pub const PAYLOAD_MAX: usize = 3072;
/// The frame header (two bytes, a 16-bit length) and the mask key.
pub const HEADER_MAX: usize = 8;

const MARKER: &[u8] = b"prudp:/address=";
const SECURE_CONNECTION: u8 = 0x0b;
const MATCHMAKE_EXTENSION: u8 = 0x6d;

fn put(out: &mut [u8], len: &mut usize, bytes: &[u8]) -> Option<()> {
    out.get_mut(*len..*len + bytes.len())?.copy_from_slice(bytes);
    *len += bytes.len();
    Some(())
}

fn u16_le(b: &[u8], at: usize) -> Option<u16> { b.get(at..at + 2).map(|b| u16::from_le_bytes([b[0], b[1]])) }
fn u32_le(b: &[u8], at: usize) -> Option<u32> { b.get(at..at + 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]])) }

/// The reference's private class: 10/8, 192.168/16, 172.16/12, 100.64/10 (shared) and 127/8.
fn private(ip: Ipv4Addr) -> bool {
    matches!(ip.octets(), [10, ..] | [192, 168, ..] | [172, 16..=31, ..] | [100, 64..=127, ..] | [127, ..])
}

/// The value of `key=` in a station (up to `;`, the string's NUL or its end).
fn field<'a>(station: &'a [u8], key: &[u8]) -> Option<(usize, &'a [u8])> {
    let at = station.windows(key.len()).position(|w| w == key)? + key.len();
    let len = station[at..].iter().position(|&b| b == b';' || b == 0).unwrap_or(station.len() - at);
    Some((at, &station[at..at + len]))
}

fn needs_external(station: &[u8]) -> bool {
    let address = field(station, b"address=")
        .and_then(|(_, a)| std::str::from_utf8(a).ok()?.parse::<Ipv4Addr>().ok());
    address.is_some_and(private)
        && field(station, b"natf=").is_some_and(|(_, natf)| natf.first().is_some_and(|&b| b != b'0'))
}

/// Writes `station` with the external address (and mapped port) into `out`; its length.
fn substitute(station: &[u8], ip: Ipv4Addr, port: &dyn Fn(u16) -> Option<u16>, out: &mut [u8]) -> Option<usize> {
    let mut len = 0;
    let (at, address) = field(station, b"address=")?;
    let rest = &station[at + address.len()..];
    let mut text = [0u8; 15];
    let mut w = 0;
    for (i, octet) in ip.octets().into_iter().enumerate() {
        if i > 0 { text[w] = b'.'; w += 1; }
        let digits = [octet / 100, octet / 10 % 10, octet % 10];
        let skip = if octet >= 100 { 0 } else if octet >= 10 { 1 } else { 2 };
        for d in &digits[skip..] { text[w] = b'0' + d; w += 1; }
    }
    put(out, &mut len, &station[..at])?;
    put(out, &mut len, &text[..w])?;
    // The router's external port for Pia's local one, when it differs (reference: 2618-0513).
    let local = field(rest, b";port=").and_then(|(p, digits)| {
        let value = std::str::from_utf8(digits).ok()?.parse::<u16>().ok().filter(|&v| v > 0)?;
        Some((p, digits.len(), value))
    });
    match local.and_then(|(p, n, value)| port(value).filter(|&e| e != value).map(|e| (p, n, e))) {
        Some((p, n, external)) => {
            put(out, &mut len, &rest[..p])?;
            let mut digits = [0u8; 5];
            let mut d = 5;
            let mut v = external;
            loop { d -= 1; digits[d] = b'0' + (v % 10) as u8; v /= 10; if v == 0 { break; } }
            put(out, &mut len, &digits[d..])?;
            put(out, &mut len, &rest[p + n..])?;
        }
        None => put(out, &mut len, rest)?,
    }
    Some(len)
}

/// Why a frame was left as the title wrote it (counted per class by the write hook).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Skip {
    /// Not a station-carrying request: another opcode, protocol, method or a response (silent).
    Other,
    /// The buffer is not exactly one frame (a partial or merged buffer after a would-block),
    /// sent unchanged as in the reference.
    NotOneFrame,
    /// A station needs the external address, but the visit's NAT check has not observed it yet.
    NoExternal,
    /// A station-carrying request with no private `natf` station to fix.
    NoStation,
}

/// The two frame buffers of one rewrite: the unmasked payload and the rebuilt frame.
pub struct Buffers {
    pub out: [u8; HEADER_MAX + PAYLOAD_MAX],
    payload: [u8; PAYLOAD_MAX],
}

impl Buffers {
    pub const fn new() -> Self { Self { out: [0; HEADER_MAX + PAYLOAD_MAX], payload: [0; PAYLOAD_MAX] } }
}

impl Default for Buffers {
    fn default() -> Self { Self::new() }
}

/// Ruling 949 C: the frame buffers are static, so the NEX sending thread's stack carries none of
/// them. Senders at once: a Pando visit has one NEX WebSocket connection, whose sends are one at
/// a time; its other connections (HTTPS) never reach a claim, since only a binary WebSocket frame
/// does (`binary_frame`). Four slots leave three spare for any overlap. A claim is a single
/// atomic swap per slot, given back on drop: no lock, no allocation, no waiting.
pub const SLOTS: usize = 4;

pub struct Pool {
    claimed: [std::sync::atomic::AtomicBool; SLOTS],
    cells: [std::cell::UnsafeCell<Buffers>; SLOTS],
}

// A cell is reached only through the claim that owns its flag.
unsafe impl Sync for Pool {}

pub struct Claim<'a> {
    pool: &'a Pool,
    index: usize,
}

impl Pool {
    pub const fn new() -> Self {
        Self {
            claimed: [const { std::sync::atomic::AtomicBool::new(false) }; SLOTS],
            cells: [const { std::cell::UnsafeCell::new(Buffers::new()) }; SLOTS],
        }
    }

    /// A free slot, or None when all four are in use (the frame is then sent unchanged).
    pub fn claim(&self) -> Option<Claim<'_>> {
        use std::sync::atomic::Ordering::Acquire;
        let index = (0..SLOTS).find(|&index| !self.claimed[index].swap(true, Acquire))?;
        Some(Claim { pool: self, index })
    }
}

impl Default for Pool {
    fn default() -> Self { Self::new() }
}

impl Claim<'_> {
    pub fn buffers(&mut self) -> &mut Buffers {
        // The claim flag gives this caller the cell until it drops.
        unsafe { &mut *self.pool.cells[self.index].get() }
    }
}

impl Drop for Claim<'_> {
    fn drop(&mut self) {
        self.pool.claimed[self.index].store(false, std::sync::atomic::Ordering::Release);
    }
}

/// A final binary WebSocket frame, the only input `rewrite` can change: checked before a claim.
pub fn binary_frame(input: &[u8]) -> bool {
    input.first().is_some_and(|&first| first & 0x80 != 0 && first & 0x0f == 0x2)
}

/// The rewritten frame in `buffers.out` and its length; `Err` leaves the frame as the title wrote it.
pub fn rewrite(input: &[u8], ip: Option<Ipv4Addr>, port: &dyn Fn(u16) -> Option<u16>,
               buffers: &mut Buffers) -> Result<usize, Skip> {
    use Skip::{NoExternal, NoStation, NotOneFrame, Other};
    let Buffers { out, payload: scratch } = buffers;
    // WebSocket: one final binary frame, exactly this buffer.
    if !binary_frame(input) { return Err(Other); }
    let (&first, rest) = input.split_first().ok_or(Other)?;
    let (&second, mut rest) = rest.split_first().ok_or(NotOneFrame)?;
    let masked = second & 0x80 != 0;
    let payload_len = match second & 0x7f {
        126 => {
            let len = u16::from_be_bytes(rest.get(..2).ok_or(NotOneFrame)?.try_into().map_err(|_| NotOneFrame)?);
            rest = &rest[2..];
            usize::from(len)
        }
        127 => return Err(Other),
        len => usize::from(len),
    };
    let mask: [u8; 4] = if masked {
        let m = rest.get(..4).ok_or(NotOneFrame)?.try_into().map_err(|_| NotOneFrame)?;
        rest = &rest[4..];
        m
    } else { [0; 4] };
    if rest.len() != payload_len { return Err(NotOneFrame); }
    if payload_len > PAYLOAD_MAX { return Err(Other); }
    let payload = &mut scratch[..payload_len];
    for (i, (p, b)) in payload.iter_mut().zip(rest).enumerate() { *p = b ^ mask[i % 4]; }
    // PRUDP-Lite DATA packet.
    if payload.len() < 12 || payload[0] != 0x80 { return Err(Other); }
    let options = usize::from(payload[1]);
    let size = usize::from(u16_le(payload, 2).ok_or(Other)?);
    if u16_le(payload, 8).ok_or(Other)? & 0xf != 2 { return Err(Other); }
    if payload.len() != 12 + options + size { return Err(NotOneFrame); }
    let start = 12 + options;
    // RMC request of the two protocols and methods.
    let rmc = &payload[start..];
    if rmc.len() < 13 || u32_le(rmc, 0).ok_or(Other)? as usize != rmc.len() - 4 || rmc[4] & 0x80 == 0 { return Err(Other); }
    let method = u32_le(rmc, 9).ok_or(Other)?;
    match rmc[4] & 0x7f {
        SECURE_CONNECTION if matches!(method, 0x1 | 0x7) => {}
        MATCHMAKE_EXTENSION if matches!(method, 0x26..=0x28) => {}
        _ => return Err(Other),
    }
    let body = &rmc[13..];
    // A station that needs the external address before the NAT check observed it.
    let Some(ip) = ip else {
        let mut search = 0;
        while let Some(found) = body[search..].windows(MARKER.len()).position(|w| w == MARKER) {
            let marker = search + found;
            search = marker + MARKER.len();
            let Some(string) = marker.checked_sub(2).and_then(|at| u16_le(body, at)) else { continue };
            if let Some(station) = body.get(marker..marker + usize::from(string)) {
                if needs_external(station) { return Err(NoExternal); }
            }
        }
        return Err(NoStation);
    };
    let mut changed = false;
    let rebuilt = rebuild(out, payload, start, options, body, first, masked, mask, ip, port, &mut changed);
    match rebuilt {
        Some(written) => Ok(written),
        None if !changed => Err(NoStation),
        None => Err(Other),
    }
}

/// The rebuild half of `rewrite` (the frame is known to be one station-carrying request).
#[allow(clippy::too_many_arguments)]
fn rebuild(out: &mut [u8; HEADER_MAX + PAYLOAD_MAX], payload: &[u8], start: usize, options: usize, body: &[u8],
           first: u8, masked: bool, mask: [u8; 4], ip: Ipv4Addr, port: &dyn Fn(u16) -> Option<u16>,
           changed: &mut bool) -> Option<usize> {
    // Rebuild into `out` after the largest header; move it down once the header is known.
    let built = &mut out[HEADER_MAX..];
    let mut len = 0;
    put(built, &mut len, &payload[..start + 13])?;
    let (mut cursor, mut search) = (0, 0);
    while let Some(found) = body[search..].windows(MARKER.len()).position(|w| w == MARKER) {
        let marker = search + found;
        search = marker + MARKER.len();
        if marker < cursor + 2 { continue; }
        let string = usize::from(u16_le(body, marker - 2)?);
        if string < MARKER.len() { continue; }
        let Some(station) = body.get(marker..marker + string) else { continue };
        search = marker + string;
        if !needs_external(station) { continue; }
        put(built, &mut len, &body[cursor..marker - 2])?;
        let at = len;
        let written = substitute(station, ip, port, built.get_mut(at + 2..)?)?;
        built[at..at + 2].copy_from_slice(&u16::try_from(written).ok()?.to_le_bytes());
        len += 2 + written;
        cursor = marker + string;
        *changed = true;
    }
    if !*changed { return None; }
    put(built, &mut len, &body[cursor..])?;
    let new_payload = len;
    let rmc_len = u32::try_from(new_payload - start - 4).ok()?;
    built[start..start + 4].copy_from_slice(&rmc_len.to_le_bytes());
    built[2..4].copy_from_slice(&u16::try_from(new_payload - 12 - options).ok()?.to_le_bytes());
    for (i, b) in built[..new_payload].iter_mut().enumerate() { *b ^= mask[i % 4]; }
    // Header: the title's first byte, the length (16-bit form above 125), the same mask key.
    let mut header = [0u8; HEADER_MAX];
    header[0] = first;
    let mut h = 2;
    let flag = if masked { 0x80 } else { 0 };
    if new_payload <= 125 {
        header[1] = flag | new_payload as u8;
    } else {
        header[1] = flag | 126;
        header[2..4].copy_from_slice(&u16::try_from(new_payload).ok()?.to_be_bytes());
        h = 4;
    }
    if masked { header[h..h + 4].copy_from_slice(&mask); h += 4; }
    out.copy_within(HEADER_MAX..HEADER_MAX + new_payload, h);
    out[..h].copy_from_slice(&header[..h]);
    Some(h + new_payload)
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXTERNAL: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 77);

    fn nex_string(text: &str) -> Vec<u8> {
        let mut out = ((text.len() + 1) as u16).to_le_bytes().to_vec();
        out.extend(text.as_bytes());
        out.push(0);
        out
    }

    /// A captured-shape request: WebSocket binary frame (masked or not) around a PRUDP-Lite DATA
    /// packet (one option byte) around an RMC request with `body`.
    fn frame(protocol: u8, method: u32, body: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
        let mut rmc = Vec::new();
        rmc.extend(((body.len() + 9) as u32).to_le_bytes());
        rmc.push(0x80 | protocol);
        rmc.extend(7u32.to_le_bytes()); // call id
        rmc.extend(method.to_le_bytes());
        rmc.extend(body);
        let mut prudp = vec![0x80, 1];
        prudp.extend((rmc.len() as u16).to_le_bytes());
        prudp.extend([0x1f, 0x00, 0x00, 0x00]); // source/destination ports
        prudp.extend(0x0062u16.to_le_bytes()); // DATA, reliable, need ack
        prudp.extend([0x01, 0x00]); // session, substream
        prudp.push(0xaa); // options
        prudp.extend(rmc);
        ws(&prudp, mask)
    }

    fn ws(payload: &[u8], mask: Option<[u8; 4]>) -> Vec<u8> {
        let mut out = vec![0x82];
        let flag = if mask.is_some() { 0x80 } else { 0 };
        if payload.len() <= 125 { out.push(flag | payload.len() as u8); }
        else { out.push(flag | 126); out.extend((payload.len() as u16).to_be_bytes()); }
        let key = mask.unwrap_or([0; 4]);
        if mask.is_some() { out.extend(key); }
        out.extend(payload.iter().enumerate().map(|(i, b)| b ^ key[i % 4]));
        out
    }

    fn register(stations: &[&str]) -> Vec<u8> {
        let mut body = (stations.len() as u32).to_le_bytes().to_vec();
        for s in stations { body.extend(nex_string(s)); }
        body
    }

    fn run(input: &[u8], port: &dyn Fn(u16) -> Option<u16>) -> Option<Vec<u8>> {
        let mut buffers = Box::new(Buffers::new());
        rewrite(input, Some(EXTERNAL), port, &mut buffers).ok().map(|n| buffers.out[..n].to_vec())
    }

    fn skip(input: &[u8], ip: Option<Ipv4Addr>) -> Result<usize, Skip> {
        rewrite(input, ip, &|_| None, &mut Box::new(Buffers::new()))
    }

    /// Ruling 949 C: four static slots, each one sender's until it is given back.
    #[test]
    fn the_pool_gives_each_sender_its_own_slot_and_takes_it_back() {
        let pool = Box::new(Pool::new());
        let mut claims: Vec<_> = (0..SLOTS).map(|_| pool.claim().expect("a free slot")).collect();
        let indices: std::collections::BTreeSet<_> = claims.iter().map(|c| c.index).collect();
        assert_eq!(indices.len(), SLOTS);
        assert!(pool.claim().is_none(), "all four in use");
        claims[0].buffers().out[0] = 7;
        drop(claims.remove(0));
        let mut again = pool.claim().expect("the slot given back");
        assert_eq!(again.buffers().out[0], 7, "the same static cell");
        // Only a binary WebSocket frame takes a slot; HTTPS text and control frames never do.
        assert!(binary_frame(&[0x82, 0x00]) && !binary_frame(b"POST /") && !binary_frame(&[0x89, 0x00]) && !binary_frame(&[]));
    }

    /// Each outcome of a frame has its class, so one boot shows which case a frame took:
    /// rewritten, not exactly one frame (partial or merged buffer), no external address yet,
    /// or no private station; anything else is silent.
    #[test]
    fn each_rewrite_outcome_has_its_class() {
        let local = frame(0x0b, 1, &register(&[LOCAL]), Some([9, 8, 7, 6]));
        assert!(skip(&local, Some(EXTERNAL)).is_ok());
        assert_eq!(skip(&local, None), Err(Skip::NoExternal));
        assert_eq!(skip(&frame(0x0b, 1, &register(&[PUBLIC]), None), Some(EXTERNAL)), Err(Skip::NoStation));
        assert_eq!(skip(&frame(0x0b, 1, &register(&[PUBLIC]), None), None), Err(Skip::NoStation));
        assert_eq!(skip(&local[..local.len() - 1], Some(EXTERNAL)), Err(Skip::NotOneFrame), "partial");
        assert_eq!(skip(&[local.clone(), local.clone()].concat(), Some(EXTERNAL)), Err(Skip::NotOneFrame), "merged");
        assert_eq!(skip(&frame(0x0b, 2, &register(&[LOCAL]), None), Some(EXTERNAL)), Err(Skip::Other));
        assert_eq!(skip(&[0x89, 0x00], Some(EXTERNAL)), Err(Skip::Other), "ping");
    }

    const LOCAL: &str = "prudp:/address=192.168.1.20;port=50001;natf=1;natm=1;pmp=0;sid=15;type=3;upnp=0";
    const PUBLIC: &str = "prudp:/address=203.0.113.77;port=50001;natf=1;natm=1;pmp=0;sid=15;type=3;upnp=0";

    #[test]
    fn a_private_natf_station_gets_the_external_address_in_every_rewritten_method() {
        for mask in [Some([0x11, 0x22, 0x33, 0x44]), None] {
            for (protocol, method) in [(0x0b, 1), (0x0b, 7), (0x6d, 0x26), (0x6d, 0x27), (0x6d, 0x28)] {
                let input = frame(protocol, method, &register(&[LOCAL, "prudp:/address=10.0.0.5;port=50002;natf=0;natm=0;type=2"]), mask);
                let expected = frame(protocol, method, &register(&[PUBLIC, "prudp:/address=10.0.0.5;port=50002;natf=0;natm=0;type=2"]), mask);
                assert_eq!(run(&input, &|_| None), Some(expected), "{protocol:#x} {method:#x} {mask:?}");
            }
        }
    }

    #[test]
    fn the_routers_external_port_replaces_pias_local_one() {
        let input = frame(0x0b, 7, &[nex_string("prudp:/address=10.1.2.3;port=1"), nex_string(LOCAL)].concat(), None);
        let port = |local: u16| (local == 50001).then_some(61234u16);
        let expected = frame(0x0b, 7, &[nex_string("prudp:/address=10.1.2.3;port=1"),
            nex_string(&PUBLIC.replace("port=50001", "port=61234"))].concat(), None);
        assert_eq!(run(&input, &port), Some(expected));
        // The same port is left as it is; a station whose port is last keeps its NUL.
        let last = "prudp:/address=172.16.0.9;natf=2;port=50001";
        let input = frame(0x0b, 1, &register(&[last]), None);
        assert_eq!(run(&input, &|_| Some(50001)), Some(frame(0x0b, 1, &register(&["prudp:/address=203.0.113.77;natf=2;port=50001"]), None)));
        assert_eq!(run(&input, &port), Some(frame(0x0b, 1, &register(&["prudp:/address=203.0.113.77;natf=2;port=61234"]), None)));
    }

    #[test]
    fn a_frame_grows_into_the_sixteen_bit_length_form() {
        // A shorter private literal grows by four bytes; some padding crosses 125.
        let mut crossed = 0;
        for pad in 0..40 {
            let station = format!("prudp:/address=10.0.0.5;port=50001;natf=1;natm=1;type=3;x={}", "y".repeat(pad));
            let fixed = station.replace("10.0.0.5", "203.0.113.77");
            let input = frame(0x6d, 0x28, &register(&[station.as_str()]), Some([1, 2, 3, 4]));
            let out = run(&input, &|_| None).unwrap();
            assert_eq!(out, frame(0x6d, 0x28, &register(&[fixed.as_str()]), Some([1, 2, 3, 4])), "{pad}");
            if input[1] & 0x7f <= 125 && out[1] & 0x7f == 126 { crossed += 1; }
        }
        assert!(crossed > 0);
    }

    /// Read from the Switch-only hook sources: the rewrite rides the existing title TLS write hook
    /// and the existing fixed datagram receive; no new native hook, no lock or log text.
    #[test]
    fn the_rewrite_uses_the_existing_write_and_receive_hooks_only() {
        let io = include_str!("../../../runtime/quickplay/retail_tcp/park_io.rs");
        let write = &io[io.find("unsafe extern \"C\" fn ssl_write(").unwrap()..io.find("pub(super) fn note_close(").unwrap()];
        let permit = write.find("tls_io(conn as usize, caller, &[0x2700c])").unwrap();
        // Ruling 946 / ADDENDUM 16:59Z: data frames leave through 0x223d90 → curl_easy_send
        // (0x223e3c / 0x223ecc) on the NEX thread that sends, after WS_RUN returned; the decision
        // is the connection's owner from this permit, never the WebSocket thread.
        let rewrite = write.find("fixed_tls::pando_write(call, conn, data, count, len, owner)").unwrap();
        assert!(permit < write.find("let owner = permit.as_ref().map(|permit| permit.owner());").unwrap());
        assert!(permit < rewrite && rewrite < write.find("unsafe { call(conn, data, count, len) }").unwrap());
        let tls = include_str!("../../../runtime/quickplay/retail_tcp/fixed_tls.rs");
        let body = &tls[tls.find("pub(super) unsafe fn pando_write(").unwrap()..tls.find("unsafe extern \"C\" fn reject_context(").unwrap()];
        assert!(body.contains("owner != Some(bound)") && !body.contains("pando_websocket()"));
        for banned in ["lock(", "Vec", "String", "format!", "event("] { assert!(!body.contains(banned), "{banned}"); }
        // Ruling 949 C: the NEX sending thread's headroom is not shown, so no frame buffer sits on
        // its stack: both buffers come from the static pool, claimed only for a binary frame.
        let own = include_str!("station_rewrite.rs");
        let rewrite_body = &own[own.find("pub fn rewrite(").unwrap()..own.find("fn rebuild(").unwrap()];
        for stack in [body, rewrite_body] { assert!(!stack.contains("[0u8; "), "a frame buffer on the sender's stack"); }
        assert!(body.find("binary_frame(input)").unwrap() < body.find("STATION_POOL.claim()").unwrap());
        let udp = include_str!("../../../runtime/quickplay/retail_udp.rs");
        let receive = udp.find("let Some(from) = from else { return fail(11) };\n        if bound.service == ServiceId::Pando { pando_nat_reply(bound, fd, source, raw); }").unwrap();
        assert!(udp.find("pando_datagram(bound, source)").unwrap() < receive);
        let reply = &udp[udp.find("fn pando_nat_reply(").unwrap()..udp.find("unsafe extern \"C\" {").unwrap()];
        assert!(reply.contains("matches!(source.port(), 10025 | 10125)") && reply.contains("account::pando_observe_nat("));
        for banned in ["lock(", "Vec", "String", "format!", "event(", "send"] { assert!(!reply.contains(banned), "{banned}"); }
        assert_eq!(io.matches("#[skyline::hook(").count() + tls.matches("#[skyline::hook(").count()
            + udp.matches("#[skyline::hook(").count(), HOOKS_AT_17E10BE);
    }

    /// `#[skyline::hook(` attributes in park_io.rs, fixed_tls.rs and retail_udp.rs at 17e10be.
    const HOOKS_AT_17E10BE: usize = 10;

    #[test]
    fn a_station_marker_with_an_empty_declared_string_leaves_the_frame_alone() {
        let mut body = vec![0, 0];
        body.extend_from_slice(LOCAL.as_bytes());
        assert_eq!(run(&frame(0x0b, 1, &body, None), &|_| None), None);
    }

    #[test]
    fn everything_else_is_sent_as_the_title_wrote_it() {
        let station = register(&[LOCAL]);
        // Other protocols and methods, a response, public or natf=0 stations, no station.
        for input in [frame(0x0b, 2, &station, None), frame(0x6d, 0x29, &station, None), frame(0x0a, 1, &station, None),
                      frame(0x0b, 1, &register(&[PUBLIC]), None),
                      frame(0x0b, 1, &register(&["prudp:/address=192.168.1.20;port=50001;natf=0;natm=0"]), None),
                      frame(0x0b, 1, &register(&["prudp:/address=192.168.1.20;port=50001"]), None),
                      frame(0x0b, 1, &[0, 0, 0, 0], None)] {
            assert_eq!(run(&input, &|_| None), None);
        }
        let mut response = frame(0x0b, 1, &station, None);
        response[2 + 12 + 1 + 4] &= 0x7f;
        assert_eq!(run(&response, &|_| None), None, "a response");
        // Not one complete final binary frame, or not PRUDP-Lite DATA.
        let good = frame(0x0b, 1, &station, None);
        let mut text = good.clone();
        text[0] = 0x81;
        let mut partial = good.clone();
        partial[0] = 0x02;
        let mut ack = good.clone();
        ack[2 + 8] = 0x61;
        for input in [text, partial, ack, good[..good.len() - 1].to_vec(), [good.clone(), vec![0]].concat(), vec![], vec![0x82]] {
            assert_eq!(run(&input, &|_| None), None);
        }
        assert!(run(&good, &|_| None).is_some());
        // A payload over the bound is sent unchanged.
        let big = frame(0x0b, 1, &[register(&[LOCAL]), vec![0; PAYLOAD_MAX]].concat(), None);
        assert_eq!(run(&big, &|_| None), None);
    }
}
