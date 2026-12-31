//! Pando, stage P1 (Eden only): the row's texts, the redirect verdict and the fence rules.
//!
//! On an emulator that sends the retail Online path to Pando, the Nintendo row and the Pando
//! row reach the same servers. So the redirect verdict gates Nintendo: complete, disjoint
//! answers open Nintendo's row; a redirect, a pending, mixed or inconclusive lookup keeps it
//! closed. Pando always routes itself (C14a, provisional): its visit's routes come only from
//! SSC's own complete, public answer for Pando's host, never from the game's resolver, and a
//! game resolver that shows a redirect outside that set keeps the visit closed. SSC opens no
//! connection here.
//!
//! Written from public facts only. No code, structure or comment of any
//! GPL or AGPL Pando client is used.
pub mod console_tls;
pub mod key_pin;
pub mod routes;
pub mod station_rewrite;
pub mod visit;

use std::ffi::CStr;
use std::net::Ipv4Addr;
use std::sync::atomic::{AtomicU64, Ordering::{AcqRel, Acquire}};

/// The retail Online auth name the emulator redirects (a public fact of Pando's setup): the
/// selection checks it, and a live visit's WebSocket maps it to the visit's auth route.
pub const AUTH_NAME: &CStr = c"g23380901-lp1.s.n.srv.nintendo.net";

/// The nsd arm of a live Pando visit (P2 C15). The game asks nsd for its auth name with the
/// environment marker (`-%.`); the console's nsd answers `-lp1.`, but an emulator without its
/// own NSO configuration (Eden 72a001b, `nso_lan.cpp` ResolveServiceName) gives the marker
/// back unchanged, and no WebSocket route then matches. Only for that pattern,
/// write `AUTH_NAME` into the SDK's 256-byte output and answer true; anything else is
/// false and goes to nsd as before. A name only: what it connects to is still decided by the
/// visit's routes. No lock, no allocation.
pub fn auth_fqdn(query: &[u8], out: &mut [u8; 256]) -> bool {
    let Ok(query) = CStr::from_bytes_until_nul(query) else { return false };
    let Ok(query) = query.to_str() else { return false };
    let Ok(name) = AUTH_NAME.to_str() else { return false };
    // The shared matcher also accepts literal names. Leave those to the SDK.
    if !query.contains("-%.") || !crate::relay::quickplay::eden_nso::matches_name(query, name) { return false; }
    let name = AUTH_NAME.to_bytes_with_nul();
    out.fill(0);
    out[..name.len()].copy_from_slice(name);
    true
}

/// Every on-screen text of the Pando row, in one place. All are proposals awaiting the
/// operator's approval (DESIGN.md, "On-screen texts"); P1 shows the first, fourth and eighth,
/// plus `REDIRECTED`. The rest belong to the hardware stage.
pub mod text {
    /// Online card banner.
    pub const BANNER: &str = "Pando Online";
    /// No Pando session (cause).
    pub const NO_ACCOUNT: &str = "No Pando account";
    /// Pando not reachable.
    pub const UNREACHABLE: &str = "Pando unreachable";
    /// Pando answered that this account may not play now; its own words are in the panel and in
    /// Online Settings. Provisional (2026-12-30, the operator approves the wording).
    pub const NOT_ALLOWED: &str = "Pando: can't play"; // restriction: PANDO-ACCOUNT
    /// Pando not set up, or the emulator's redirect is missing.
    pub const NOT_SET_UP: &str = "Pando not set up";
    /// Open failed.
    pub const OPEN_FAILED: &str = "Pando open failed";
    /// Open timed out.
    pub const TIMED_OUT: &str = "Pando timed out";
    /// Status text behind "No Pando account".
    pub const SIGN_IN_FIRST: &str = "Sign in to Pando first";
    /// OpenSmash's status text behind "No OpenSmash account" (shared here, beside Pando's).
    pub const OPENSMASH_SIGN_IN_FIRST: &str = "Sign in to OpenSmash first";
    /// Status text behind "Pando not set up" on Eden.
    pub const NOT_ACTIVE: &str = "Pando Online is not active in this emulator";
    /// Not in the DESIGN table (added in P1, also a proposal): the Nintendo row's banner while
    /// the emulator sends the retail path to Pando, so Nintendo Online stays closed.
    pub const REDIRECTED: &str = "Redirected to Pando";
    /// Account page (P2 part 1): the Pando account's status lines. While the sign-in page is
    /// open the line is OpenSmash's own (`trial::LAN_MESSAGE`, Ruling 1252).
    pub const STATUS_SIGNED_IN: &str = "Pando: Signed in";
    pub const STATUS_THIS_BOOT: &str = "Pando: Signed in for this boot";
    pub const STATUS_SIGN_IN: &str = "Pando: Choose Sign in";
    pub const STATUS_STORAGE: &str = "Pando account storage error";
    pub const SIGNED_OUT: &str = "Signed out of Pando";
    pub const SIGN_IN_ENDED: &str = "Pando sign-in ended";
}

/// Most addresses one name's answer is compared on; a longer answer is not trusted.
pub const MAX_ADDRESSES: usize = 8;

/// The IPv4 addresses one lookup returned.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Addresses {
    list: [Option<Ipv4Addr>; MAX_ADDRESSES],
    overflow: bool,
}

impl Addresses {
    /// Adds one answer; past `MAX_ADDRESSES` the set is marked as overflowing.
    pub fn push(&mut self, address: Ipv4Addr) {
        if self.contains(address) { return; }
        match self.list.iter_mut().find(|slot| slot.is_none()) {
            Some(slot) => *slot = Some(address),
            None => self.overflow = true,
        }
    }

    /// One invalid or unvisited node invalidates the entire answer, including
    /// when duplicate records left the distinct-address table below its cap.
    pub fn incomplete(&mut self) { self.overflow = true; }

    pub fn contains(&self, address: Ipv4Addr) -> bool { self.list.contains(&Some(address)) }

    /// The first address the lookup returned, the one the SDK connects to first.
    pub fn first(&self) -> Option<Ipv4Addr> { self.list[0] }

    fn iter(&self) -> impl Iterator<Item = Ipv4Addr> + '_ { self.list.iter().flatten().copied() }

    fn is_empty(&self) -> bool { self.list[0].is_none() }
}

/// A partial overlap is ambiguous: the SDK could select either destination.
/// While the emulator controls the retail route, its redirect can still be active
/// when the provider lookup fails. Only complete answers prove disjointness.
pub fn classify(retail: &Addresses, pando: &Addresses) -> Verdict {
    if !usable(retail) || !usable(pando) { return Verdict::Unknown; }
    if retail.iter().all(|address| pando.contains(address)) { return Verdict::Active; }
    if retail.iter().any(|address| pando.contains(address)) { return Verdict::Unknown; }
    Verdict::Inactive
}

/// Require global unicast for every DNS record used to admit a Pando visit.
/// The Secure station's logging class alone also includes special-use networks.
fn public(set: &Addresses) -> bool {
    usable(set) && set.iter().all(global_unicast)
}

/// One address of `public`: global unicast only (no unspecified, loopback, broadcast,
/// multicast, private, link-local, documentation, shared, benchmark or reserved address).
/// The Secure station the game hands over must pass it too (P2 C17).
pub fn global_unicast(ip: Ipv4Addr) -> bool {
    !ip.is_unspecified() && !ip.is_loopback() && !ip.is_broadcast() && !ip.is_multicast()
        && !ip.is_private() && !ip.is_link_local() && !ip.is_documentation()
        && !matches!(ip.octets(),
            [0, ..] | [100, 64..=127, ..] | [192, 0, 0, 0..=8 | 11..=255]
            | [198, 18..=19, ..] | [240..=255, ..])
}

/// A complete numeric cache is authoritative even if its address subsequently fails validation.
/// Only an incomplete cache requires touching the native text pointer.
pub fn filled_cache(cache: Option<(Ipv4Addr, u16)>) -> Option<(Ipv4Addr, u16)> {
    cache.filter(|(ip, port)| !ip.is_unspecified() && *port != 0)
}

/// The Secure station at the game's Secure setup site (Main+0x23ef04, P2 C17), in whichever
/// form the StationURL holds it there: its numeric cache (`cache`, address and port, used only
/// when both are set), else its text (`text`, as the Auth role reads it at +0x60), else a cache
/// that holds only an address. Any IPv4 literal on any port is an endpoint, with the form it
/// came from (`SecureCache` or `SecureText`). A supported service name uses the verified visit route without a DNS lookup.
///
/// Any literal that is not global unicast requests a mapping: the table never takes a
/// transport destination from the reply (`PandoRoutes::record`).
pub fn secure_endpoint(
    cache: Option<(Ipv4Addr, u16)>, text: Option<&[u8]>,
    resolve_name: impl FnOnce(&[u8]) -> Option<Ipv4Addr>,
) -> Result<(std::net::SocketAddrV4, visit::StreamNote, Handoff), visit::StreamNote> {
    use visit::StreamNote as N;
    // P2 C22 (Ruling 890): no port or literal-class test. A public literal is direct (the table
    // takes it only when it is the pinned host); any other literal is mapped (its streams go to
    // the pinned host). Identity is the only check, and it is the table's.
    let checked = |ip: Ipv4Addr, port: u16, form| {
        let handoff = if global_unicast(ip) { Handoff::Direct } else { Handoff::Mapped };
        Ok((std::net::SocketAddrV4::new(ip, port), form, handoff))
    };
    if let Some((ip, port)) = filled_cache(cache) {
        return checked(ip, port, N::SecureCache);
    }
    match (text, cache) {
        (Some(text), _) => {
            let (ip, port) = station_text(text, resolve_name)?;
            checked(ip, port, N::SecureText)
        }
        (None, Some((ip, port))) if !ip.is_unspecified() => checked(ip, port, N::SecureCache),
        (None, _) => Err(N::SecureMissing),
    }
}

/// How a usable Secure handoff is recorded (P2 C18).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Handoff {
    /// A public literal must also equal the address pinned at visit entry.
    Direct,
    /// A local literal: the station keeps it as the game's literal, and its streams go to the
    /// visit's auth route address (`PandoRoutes::record_mapped_handoff`).
    Mapped,
}

// This class is a diagnostic only. An invalid dotted number must never
// suggest that adding a DNS lookup would fix the handoff.
fn station_name(address: &[u8]) -> bool {
    let name = address.strip_suffix(b".").unwrap_or(address);
    name.len() <= 253 && name.iter().any(u8::is_ascii_alphabetic)
        && name.split(|&b| b == b'.').all(|label| {
            (1..=63).contains(&label.len()) && !label.starts_with(b"-") && !label.ends_with(b"-")
                && label.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'-')
        })
}

/// Nintendo service families mapped by the reference resolver. Compare whole DNS labels.
fn service_name(host: &[u8]) -> bool {
    station_name(host) && [b"nintendo.net".as_slice(), b"nintendo.com", b"nintendowifi.net", b"nintendo.co.jp"]
        .iter().any(|&suffix| host == suffix || host.strip_suffix(suffix).is_some_and(|prefix| prefix.ends_with(b".")))
}

/// A StationURL text, `prudp:/` or `prudps:/` and then `;`-separated `key=value` fields in any
/// order: the `address` and `port` fields, each at most once. No `port` is port 0.
fn station_text(text: &[u8], resolve_name: impl FnOnce(&[u8]) -> Option<Ipv4Addr>) -> Result<(Ipv4Addr, u16), visit::StreamNote> {
    use visit::StreamNote as N;
    let fields = text.strip_prefix(b"prudps:/".as_slice())
        .or_else(|| text.strip_prefix(b"prudp:/".as_slice()))
        .ok_or(N::SecureMalformed)?;
    let (mut address, mut port) = (None, None);
    for field in fields.split(|&byte| byte == b';').filter(|field| !field.is_empty()) {
        let at = field.iter().position(|&byte| byte == b'=').ok_or(N::SecureMalformed)?;
        let slot = match &field[..at] { b"address" => &mut address, b"port" => &mut port, _ => continue };
        if slot.replace(&field[at + 1..]).is_some() { return Err(N::SecureMalformed); }
    }
    let address = address.filter(|address| !address.is_empty()).ok_or(N::SecureMissing)?;
    let port = match port {
        None => 0,
        Some(port) if (1..=5).contains(&port.len()) && port.iter().all(u8::is_ascii_digit) => {
            std::str::from_utf8(port).ok().and_then(|port| port.parse::<u16>().ok()).ok_or(N::SecureMalformed)?
        }
        Some(_) => return Err(N::SecureMalformed),
    };
    let ip = match std::str::from_utf8(address).ok().and_then(|address| address.parse::<Ipv4Addr>().ok()) {
        Some(ip) => ip,
        None if station_name(address) => resolve_name(address).ok_or(N::SecureName)?,
        None => return Err(N::SecureMalformed),
    };
    Ok((ip, port))
}

/// The game's resolver shows a redirect outside Pando's set: an answer that is neither empty
/// (no redirect seen), blocked (Ruling 1310 A), wholly inside Pando's set (an emulator redirect
/// to Pando) nor complete and wholly outside it (the retail servers). A mixed, private,
/// partly overlapping, unusable or incomplete answer keeps the visit closed. The retail answer
/// never becomes a route.
fn redirected_elsewhere(retail: &Addresses, pando: &Addresses) -> bool {
    *retail != Addresses::default() && !blocked(retail) && (!public(retail) || classify(retail, pando) == Verdict::Unknown)
}

/// Ruling 1310 A: Nintendo is blocked on this console (an Atmosphère hosts file or a DNS
/// sinkhole): a complete, non-empty answer whose every address is loopback or unspecified. It
/// sends nothing anywhere, so it does not stop a Pando visit. It never opens Nintendo's row.
fn blocked(retail: &Addresses) -> bool {
    !retail.is_empty() && !retail.overflow && retail.iter().all(|address| address.is_loopback() || address.is_unspecified())
}

/// The class of SSC's own answer for Pando's name, for the selection's log line.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OwnClass { Public, Empty, Unusable }

impl OwnClass {
    pub fn of(own: &Addresses) -> Self {
        if *own == Addresses::default() { Self::Empty } else if public(own) { Self::Public } else { Self::Unusable }
    }
    const fn word(self) -> &'static str {
        match self { Self::Public => "public", Self::Empty => "empty", Self::Unusable => "unusable" }
    }
}

/// The class of the game's resolver's answer for Nintendo's auth name, for the same line.
/// `mixed` is any answer that is neither wholly one class nor complete.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetailClass { Public, Blocked, Private, Mixed, Empty }

impl RetailClass {
    pub fn of(retail: &Addresses) -> Self {
        if *retail == Addresses::default() { Self::Empty }
        else if blocked(retail) { Self::Blocked }
        else if public(retail) { Self::Public }
        else if !retail.overflow && retail.iter().all(|address| !global_unicast(address)) { Self::Private }
        else { Self::Mixed }
    }
    const fn word(self) -> &'static str {
        match self { Self::Public => "public", Self::Blocked => "blocked", Self::Private => "private", Self::Mixed => "mixed", Self::Empty => "empty" }
    }
}

/// One events.log line per Pando selection (Ruling 1310 A5): classes only, no name or address.
pub fn selection_line(own: OwnClass, retail: RetailClass) -> String {
    format!("pando selection own={} nintendo={}", own.word(), retail.word())
}

/// Why a selection built no routes, as the player is told (Ruling 1310 A4): Pando's own name
/// without a public answer on a console is "Pando unreachable"; a redirect elsewhere, Eden, or
/// a missing hook stays "Pando not set up" (its status text `NOT_ACTIVE`).
pub fn refused_text(own: OwnClass, console: bool) -> &'static str {
    if console && own != OwnClass::Public { text::UNREACHABLE } else { text::NOT_ACTIVE }
}

/// The addresses a Pando visit routes: the auth host and the two NAT hosts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteSet {
    auth: Ipv4Addr,
    /// Primary, then secondary NAT host. Unspecified means unknown, and the routes then admit nothing there.
    nat: [Ipv4Addr; 2],
}

impl RouteSet {
    /// Verified destination for this visit's account service.
    pub const fn auth(&self) -> Ipv4Addr { self.auth }

    /// Primary and secondary NAT answers from the same verified lookup.
    pub const fn nat(&self) -> [Ipv4Addr; 2] { self.nat }

    #[cfg(test)]
    pub(crate) const fn fixture(auth: Ipv4Addr, nat: [Ipv4Addr; 2]) -> Self {
        Self { auth, nat }
    }
}

/// C14a (provisional, operator ruling pending): the routes of a visit, built only from SSC's
/// own answer for Pando's host. Auth and the primary NAT host are its first address (the one
/// the SDK connects to first). None when Pando's answer is not
/// `public`, or when `retail` (the game's resolver) shows a redirect outside Pando's set.
///
/// P2 C20d (fence rule: the fence is against Nintendo, not other servers): the secondary NAT
/// host is Pando's next distinct address in that same answer. No Nintendo answer ever becomes
/// a route.
///
/// Ruling 944 B / 946 B: Pia's two-server NAT start (Main+0xc64e0 → 0xcb4b0) needs the
/// secondary at a DIFFERENT address than the primary; the same address for both ends the start
/// with 0x10c08 (2618-0006) before any socket opens. With a single Pando address the secondary
/// is SSC's made-up `NAT_ALIAS`: it never leaves the console, because the visit's datagram
/// path carries it to Pando's own NAT server on send (`PandoRoutes::outbound_check`), as the
/// OpenSmash arm carries its second address to its one service. No NAT name ever goes to the
/// game's own lookup (operator 2026-12-27: nothing of the NAT check goes to Nintendo).
pub fn visit_routes(retail: &Addresses, pando: &Addresses) -> Option<RouteSet> {
    if !public(pando) || redirected_elsewhere(retail, pando) { return None; }
    let auth = pando.first()?;
    let secondary = pando.iter().find(|address| *address != auth).unwrap_or(NAT_ALIAS);
    Some(RouteSet { auth, nat: [auth, secondary] })
}

/// The made-up secondary NAT address of a single-address Pando visit (Ruling 946 B). TEST-NET-1
/// (RFC 5737): never routed, never a real host. Only the visit's datagram path knows it.
pub const NAT_ALIAS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 254);

/// How SSC answers one of Pia's two NAT-check names on a Pando visit.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum NatAnswer {
    /// The visit's own NAT route for this name.
    Route(Ipv4Addr),
    /// No answer: a NAT name without a route, or any other name. Nothing is looked up.
    Refused,
}

/// `index` is 0 for the primary NAT name, 1 for the secondary, None for any other name;
/// `primary` is the visit's primary NAT route and `route` its route for `index`. `NAT_ALIAS` is
/// answered only while the primary route exists: without it the send path has nowhere to carry
/// the alias, and the alias must never leave the console.
pub fn nat_answer(index: Option<usize>, primary: Option<Ipv4Addr>, route: Option<Ipv4Addr>) -> NatAnswer {
    match (index, route) {
        (Some(1), Some(NAT_ALIAS)) if primary.is_none() => NatAnswer::Refused,
        (Some(0 | 1), Some(ip)) => NatAnswer::Route(ip),
        _ => NatAnswer::Refused,
    }
}

/// The class of the Secure station address the auth server hands the title. Only the class is
/// ever logged, never the address.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StationClass { Public, Private, Loopback, Unusable }

impl StationClass {
    pub fn of(address: Ipv4Addr) -> Self {
        if address.is_loopback() { Self::Loopback }
        else if address.is_unspecified() || address.is_broadcast() || address.is_multicast() { Self::Unusable }
        else if address.is_private() || address.is_link_local() { Self::Private }
        else { Self::Public }
    }

    pub const fn name(self) -> &'static str {
        match self { Self::Public => "public", Self::Private => "private", Self::Loopback => "loopback", Self::Unusable => "unusable" }
    }
}

fn usable(set: &Addresses) -> bool {
    !set.is_empty() && !set.overflow
        && set.iter().all(|a| !a.is_unspecified() && !a.is_loopback() && !a.is_broadcast() && !a.is_multicast())
}

/// A complete, verified redirect.
pub fn redirected(retail: &Addresses, pando: &Addresses) -> bool {
    classify(retail, pando) == Verdict::Active
}

/// What a finished check found.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Verdict {
    /// The retail name resolves only to Pando's addresses.
    Active,
    /// Both names resolved, and the retail name is not redirected to Pando.
    Inactive,
    /// The lookup failed, was incomplete or could reach both services.
    Unknown,
}

impl Verdict {
    const fn code(self) -> u64 {
        match self { Verdict::Unknown => 0, Verdict::Active => 1, Verdict::Inactive => 2 }
    }
    const fn from_code(code: u64) -> Self {
        match code { 1 => Verdict::Active, 2 => Verdict::Inactive, _ => Verdict::Unknown }
    }
}

const PENDING: u64 = 1 << 2;
const SERIAL_SHIFT: u32 = 32;

/// The newest check and the last verdict, in one word so that a game hook reads it without a
/// lock: serial of the newest check (high 32 bits), whether it is still out (bit 2), and the
/// verdict last published (bits 0..2). Only the newest check may publish, so the answer of an
/// older check, however late, changes nothing.
pub struct Redirect(AtomicU64);

impl Redirect {
    pub const fn new() -> Self { Self(AtomicU64::new(0)) }

    /// Starts a new check and returns its serial (never 0). The old verdict
    /// remains available for display only until the new one is published.
    pub fn begin(&self) -> u32 {
        let mut serial = 0;
        let _ = self.0.fetch_update(AcqRel, Acquire, |word| {
            serial = ((word >> SERIAL_SHIFT) as u32).wrapping_add(1).max(1);
            Some((u64::from(serial) << SERIAL_SHIFT) | PENDING | (word & 0b11))
        });
        serial
    }

    /// Publishes the verdict of check `serial`. False, and nothing changes, unless it is the
    /// newest check and still out.
    pub fn publish(&self, serial: u32, verdict: Verdict) -> bool {
        let out = (u64::from(serial) << SERIAL_SHIFT) | PENDING;
        self.0.fetch_update(AcqRel, Acquire, |word| {
            (word & !0b11 == out).then_some((u64::from(serial) << SERIAL_SHIFT) | verdict.code())
        }).is_ok()
    }

    /// The verdict of check `serial`, once that check has published and no later one began.
    pub fn answer(&self, serial: u32) -> Option<Verdict> {
        let word = self.0.load(Acquire);
        ((word >> SERIAL_SHIFT) as u32 == serial && word & PENDING == 0).then(|| Verdict::from_code(word & 0b11))
    }

    /// The last published verdict is Active. Lock-free; game hooks may read it.
    pub fn active(&self) -> bool { Verdict::from_code(self.0.load(Acquire) & 0b11) == Verdict::Active }

    /// Never infer Nintendo from a missing redirect. Read pending and the
    /// verdict together so a check in flight cannot use a previous result.
    pub fn retail_open(&self, pando_selected: bool) -> bool {
        let word = self.0.load(Acquire);
        let needed = if pando_selected { Verdict::Active } else { Verdict::Inactive };
        word & PENDING == 0 && Verdict::from_code(word & 0b11) == needed
    }

    /// A check is out.
    pub fn pending(&self) -> bool { self.0.load(Acquire) & PENDING != 0 }

    /// Nothing definite is known: no check published Active or Inactive.
    pub fn unknown(&self) -> bool { Verdict::from_code(self.0.load(Acquire) & 0b11) == Verdict::Unknown }
}

impl Default for Redirect {
    fn default() -> Self { Self::new() }
}

/// Pando's admission at selection (C14a): the check made for this selection has finished (its
/// own answer, of any verdict) and built routes (`visit_routes`). The verdict itself gates
/// only Nintendo's row. It never reads any other service's state.
pub fn visit_admits(answer: Option<Verdict>, routes: bool) -> bool { answer.is_some() && routes }

/// The plugin's tick rate (`dashboard::tick`).
const TICKS_PER_SECOND: u64 = 19_200_000;
/// A check that found nothing definite is made again this long after.
pub const RETRY_TICKS: u64 = 10 * TICKS_PER_SECOND;
/// Ruling 1062 C3: the first this many retries come every `RETRY_TICKS`, then every
/// `SLOW_RETRY_TICKS`, without an end.
pub const FAST_RETRIES: u64 = 30;
pub const SLOW_RETRY_TICKS: u64 = 60 * TICKS_PER_SECOND;

/// The verdict a finished check publishes for Nintendo's row. `console` is a real Switch by the
/// hardware facts. Ruling 1062 C1, C2: `classify` stays as it is; this adds one arm. On a real
/// Switch, a complete and wholly public retail answer with no usable answer for Pando's name is
/// "not redirected": no redirect can be seen. A partial overlap, a private, loopback or
/// incomplete retail answer, Eden and an unknown platform keep the strict rule.
pub fn check_verdict(retail: &Addresses, pando: &Addresses, console: bool) -> Verdict {
    if console && public(retail) && !usable(pando) { return Verdict::Inactive; }
    classify(retail, pando)
}

/// The editor pass posts a new check of Nintendo's row: nothing definite is known, no check is
/// out, and `RETRY_TICKS` passed since the last one, but only at Main (`at_main`) with
/// Nintendo the selected row (`nintendo`), so no name is looked up while another service is
/// selected. Ruling 1061 B (b), 1062 C3: every 10 s for the first `FAST_RETRIES` tries (`retries`\n/// counts them), then every 60 s, without an end.
pub fn retry_due(redirect: &Redirect, retries: u64, since_last: u64, at_main: bool, nintendo: bool) -> bool {
    let step = if retries < FAST_RETRIES { RETRY_TICKS } else { SLOW_RETRY_TICKS };
    at_main && nintendo && redirect.unknown() && !redirect.pending() && since_last >= step
}
#[cfg(test)]
mod tests {
    use super::*;

    /// Ruling 1062 C5 (reviewer's rows): offline at boot, back after 6 minutes. The boot check
    /// and 30 retries at 10 s (5 minutes) find nothing; the 60 s retry at 6 minutes finds the
    /// answer and the row opens; then nothing more is asked.
    #[test]
    fn offline_at_boot_then_online_after_6_minutes_opens_the_row() {
        let redirect = Redirect::new();
        let (mut retries, mut last, mut now) = (0u64, 0u64, 0u64);
        let serial = redirect.begin();
        assert!(redirect.publish(serial, Verdict::Unknown), "boot: offline");
        while now < 6 * 60 * TICKS_PER_SECOND {
            now += TICKS_PER_SECOND;
            if retry_due(&redirect, retries, now - last, true, true) {
                let serial = redirect.begin();
                retries += 1;
                last = now;
                let online = now >= 6 * 60 * TICKS_PER_SECOND;
                assert!(redirect.publish(serial, if online { Verdict::Inactive } else { Verdict::Unknown }));
            }
        }
        assert_eq!(retries, FAST_RETRIES + 1, "30 tries at 10 s, then one at 60 s");
        assert!(redirect.retail_open(false), "online after 6 minutes: Nintendo opens");
        assert!(!retry_due(&redirect, retries, SLOW_RETRY_TICKS, true, true), "nothing more is asked");
    }

    /// Ruling 1062 C1, C2, C5: on a real Switch (both kernel facts), a public retail answer with no
    /// usable answer for Pando's name publishes "not redirected"; Eden keeps the strict rule; a
    /// partial overlap and a private, loopback or incomplete retail answer keep the row closed.
    #[test]
    fn pandos_name_empty_opens_nintendo_only_on_a_switch_with_a_public_retail_answer() {
        let retail = set(&[[203, 0, 112, 10]]);
        let mut broken = set(&[[198, 51, 100, 7]]);
        broken.incomplete();
        for pando in [Addresses::default(), broken] {
            assert_eq!(check_verdict(&retail, &pando, true), Verdict::Inactive, "Pando's name empty on a Switch");
            assert_eq!(check_verdict(&retail, &pando, false), Verdict::Unknown, "Pando's name empty in Eden");
        }
    }

    #[test]
    fn a_partial_overlap_or_a_private_retail_answer_keeps_nintendo_closed_on_a_switch() {
        let pando = set(&[[198, 51, 100, 7]]);
        assert_eq!(check_verdict(&set(&[[203, 0, 112, 10], [198, 51, 100, 7]]), &pando, true), Verdict::Unknown, "partial overlap");
        assert_eq!(check_verdict(&set(&[[203, 0, 112, 10]]), &set(&[[203, 0, 112, 10]]), true), Verdict::Active, "a seen redirect");
        for retail in [set(&[[192, 168, 1, 20]]), set(&[[127, 0, 0, 1]]), set(&[[0, 0, 0, 0]]), set(&[[10, 0, 0, 5], [203, 0, 112, 10]])] {
            // Pando's name empty: only a wholly public retail answer may open (with Pando's
            // answer present, `classify` decides as before).
            assert_ne!(check_verdict(&retail, &Addresses::default(), true), Verdict::Inactive, "{retail:?}");
        }
        let mut incomplete = set(&[[203, 0, 112, 10]]);
        incomplete.incomplete();
        assert_eq!(check_verdict(&incomplete, &Addresses::default(), true), Verdict::Unknown, "an incomplete retail answer");
        assert_eq!(check_verdict(&Addresses::default(), &Addresses::default(), true), Verdict::Unknown, "no retail answer");
    }

    /// Boot ssc032-int-sf1, finding B: "Nintendo selected" for the retry is Nintendo as the route
    /// AND as the player's choice. After a failed private pick the route stays on Nintendo while
    /// the private service is chosen; the retry must not ask Nintendo's name then. The start
    /// check (`boot`) and a Pando pick's own check (`select`) are Ruling 1330 D and stay.
    #[test]
    fn the_retry_follows_the_choice_as_well_as_the_route() {
        let runtime = include_str!("../../runtime/quickplay/pando.rs");
        let service = &runtime[runtime.find("pub(in crate::runtime) fn service(").unwrap()..runtime.find("pub(super) fn select(").unwrap()];
        assert!(service.contains("let nintendo = super::destination() == Some(super::ServiceId::Nintendo) && super::selection::nintendo_selected();"), "{service}");
        assert_eq!(service.matches("post(&mut helper").count(), 1, "one retry post, under that guard");
        assert!(service.find("let nintendo =").unwrap() < service.find("pando::retry_due(").unwrap());
        // No other caller posts a check: only `boot`, `service` and `select`.
        assert_eq!(runtime.matches("post(&mut helper").count(), 3);
    }

    /// Ruling 1061 B (b): a check without a definite answer is made again every 10 s, with no
    /// cap, but only at Main with Nintendo selected; never while a check is out or once an
    /// answer is definite.
    #[test]
    fn an_unknown_check_is_retried_every_10_s_at_main_on_nintendo_without_a_cap() {
        let redirect = Redirect::new();
        assert!(retry_due(&redirect, 0, RETRY_TICKS, true, true));
        assert!(!retry_due(&redirect, 0, RETRY_TICKS - 1, true, true), "the same 10 s step");
        for retries in [FAST_RETRIES, FAST_RETRIES + 1, 10_000] {
            assert!(!retry_due(&redirect, retries, RETRY_TICKS, true, true), "after {retries} tries: not every 10 s");
            assert!(retry_due(&redirect, retries, SLOW_RETRY_TICKS, true, true), "no cap: every 60 s after {retries} tries");
        }
        assert!(retry_due(&redirect, FAST_RETRIES - 1, RETRY_TICKS, true, true), "the 30th try still at 10 s");
        assert!(!retry_due(&redirect, 0, RETRY_TICKS, false, true), "only at Main");
        assert!(!retry_due(&redirect, 0, RETRY_TICKS, true, false), "only with Nintendo selected");
        assert!(!retry_due(&redirect, 0, RETRY_TICKS, false, false));
        let serial = redirect.begin();
        assert!(!retry_due(&redirect, 0, RETRY_TICKS, true, true), "a check is out");
        assert!(redirect.publish(serial, Verdict::Inactive));
        assert!(!retry_due(&redirect, 0, RETRY_TICKS, true, true), "a definite answer: open");
        let serial = redirect.begin();
        assert!(redirect.publish(serial, Verdict::Active));
        assert!(!retry_due(&redirect, 0, RETRY_TICKS, true, true), "a definite answer: redirected");
        let serial = redirect.begin();
        assert!(redirect.publish(serial, Verdict::Unknown));
        assert!(retry_due(&redirect, 500, SLOW_RETRY_TICKS, true, true), "unknown again: retried again");
    }

    #[test]
    fn nsd_gives_the_auth_name_only_for_its_environment_pattern() {
        let mut out = [0xaau8; 256];
        let query = |text: &str| { let mut q = [0u8; 256]; q[..text.len()].copy_from_slice(text.as_bytes()); q };
        for asked in ["g23380901-%.s.n.srv.nintendo.net", "G23380901-%.S.N.SRV.NINTENDO.NET"] {
            out.fill(0xaa);
            assert!(auth_fqdn(&query(asked), &mut out), "{asked}");
            assert_eq!(CStr::from_bytes_until_nul(&out).unwrap(), AUTH_NAME);
            assert!(out[AUTH_NAME.to_bytes().len()..].iter().all(|&b| b == 0), "the rest is cleared");
        }
        // Even the already-resolved spelling must preserve the SDK result and output.
        for other in [AUTH_NAME.to_str().unwrap(), "G23380901-LP1.S.N.SRV.NINTENDO.NET.",
                      "nncs1-%.n.n.srv.nintendo.net", "g23380901-%.n.n.srv.nintendo.net", "g23380902-%.s.n.srv.nintendo.net",
                      "g23380901-dd1.s.n.srv.nintendo.net", "pandoproject.net", "", "accounts.nintendo.com"] {
            out.fill(0xaa);
            assert!(!auth_fqdn(&query(other), &mut out), "{other}");
            assert!(out.iter().all(|&b| b == 0xaa), "untouched: {other}");
        }
        assert!(!auth_fqdn(&[b'g'; 256], &mut out), "no terminator");
    }

    #[test]
    fn only_one_live_attempt_can_supply_the_login_name() {
        let names = include_str!("../../runtime/quickplay/retail_tcp/fixed_names.rs");
        let arm = &names[names.find("Some(ServiceId::Pando) if !out").unwrap()..names.find("_ => return original(),").unwrap()];
        let captured = arm.find("let Some(bound) = pando_login()").unwrap();
        let mapped = arm.find("auth_fqdn(").unwrap();
        let rechecked = arm.find("pando_login() != Some(bound)").unwrap();
        assert!(captured < mapped && mapped < rechecked && rechecked < arm.find("copy_nonoverlapping(").unwrap());
        assert!(names.contains("PANDO_ATTEMPT.is(u64::from(bound.generation.get()))"));
        assert!(names.contains("account::pando_login_live(bound)"));
        assert!(include_str!("../../runtime/quickplay/retail_tcp.rs").contains("fixed_names::pando_login().is_some()"));
        let entry = include_str!("../../runtime/quickplay/pando_visit.rs");
        assert!(entry.find("STREAM_NOTES.snapshot()").unwrap() < entry.find("switch::publish_ready(").unwrap());
    }

    fn set(addresses: &[[u8; 4]]) -> Addresses {
        let mut out = Addresses::default();
        for a in addresses { out.push(Ipv4Addr::from(*a)); }
        out
    }

    #[test]
    fn the_redirect_holds_only_when_every_retail_address_is_one_of_pandos() {
        let pando = set(&[[203, 0, 113, 1], [203, 0, 113, 2]]);
        assert!(redirected(&set(&[[203, 0, 113, 1]]), &pando));
        assert!(redirected(&set(&[[203, 0, 113, 2], [203, 0, 113, 1]]), &pando));
        // One retail address elsewhere (the retail servers): not redirected.
        assert!(!redirected(&set(&[[203, 0, 113, 1], [198, 51, 100, 7]]), &pando));
        assert!(!redirected(&set(&[[198, 51, 100, 7]]), &pando));
        // A failed lookup on either side.
        assert!(!redirected(&Addresses::default(), &pando));
        assert!(!redirected(&set(&[[203, 0, 113, 1]]), &Addresses::default()));
        // Sinkholed or unusable answers are never a redirect, even when both agree.
        for bad in [[0, 0, 0, 0], [127, 0, 0, 1], [255, 255, 255, 255]] {
            assert!(!redirected(&set(&[bad]), &set(&[bad])), "{bad:?}");
        }
    }

    #[test]
    fn an_answer_longer_than_the_table_is_not_trusted() {
        let many: Vec<[u8; 4]> = (1..=MAX_ADDRESSES as u8 + 1).map(|n| [203, 0, 113, n]).collect();
        let pando = set(&many);
        assert!(!redirected(&set(&[[203, 0, 113, 1]]), &pando));
        assert!(!redirected(&pando, &pando));
        let mut twice = Addresses::default();
        for _ in 0..20 { twice.push(Ipv4Addr::new(203, 0, 113, 1)); }
        assert!(redirected(&twice, &twice), "a repeated address is one address");
    }

    #[test]
    fn a_late_verdict_from_an_older_check_does_not_admit() {
        let r = Redirect::new();
        assert!(!r.active() && r.unknown() && !r.pending());
        let old = r.begin();
        let new = r.begin();
        assert_ne!(old, new);
        assert!(!r.publish(old, Verdict::Active), "older check");
        assert!(!r.active());
        assert_eq!(r.answer(old), None);
        assert!(!visit_admits(r.answer(new), true), "still out");
        assert!(r.publish(new, Verdict::Inactive));
        assert_eq!(r.answer(new), Some(Verdict::Inactive));
        assert!(!r.publish(new, Verdict::Active), "published once");
        assert!(!r.publish(old, Verdict::Active));
        assert!(!r.active());
        let third = r.begin();
        assert!(r.publish(third, Verdict::Active));
        assert!(visit_admits(r.answer(third), true) && r.active());
        assert!(!visit_admits(r.answer(new), true), "an answer belongs to its own check");
    }

    #[test]
    fn the_last_verdict_holds_while_a_new_check_is_out() {
        let r = Redirect::new();
        let first = r.begin();
        assert!(r.publish(first, Verdict::Active));
        let second = r.begin();
        assert!(r.active() && r.pending(), "a check in flight does not reopen Nintendo");
        assert!(r.publish(second, Verdict::Unknown));
        assert!(!r.active() && r.unknown());
    }

    #[test]
    fn the_serial_skips_zero_when_it_wraps() {
        let r = Redirect(AtomicU64::new(u64::from(u32::MAX) << SERIAL_SHIFT));
        assert_eq!(r.begin(), 1);
    }

    #[test]
    fn only_a_complete_unambiguous_answer_opens_either_retail_row() {
        let own = set(&[[203, 0, 113, 1], [203, 0, 113, 2]]);
        let other = set(&[[198, 51, 100, 1]]);
        let both = set(&[[203, 0, 113, 2], [198, 51, 100, 1]]);
        let mut tail = set(&[[203, 0, 113, 1]]);
        // The SDK returned a longer list than we traversed. Duplicate
        // nodes cannot make a prefix decide the whole lookup.
        for _ in 0..MAX_ADDRESSES { tail.push(Ipv4Addr::new(203, 0, 113, 1)); }
        tail.incomplete();
        let bad = set(&[[0, 0, 0, 0]]);
        let full = set(&(1..=MAX_ADDRESSES as u8 + 1).map(|i| [203, 0, 113, i]).collect::<Vec<_>>());
        let empty = Addresses::default();
        for sample in [&both, &bad, &empty, &tail, &full] {
            assert_eq!(classify(sample, &own), Verdict::Unknown);
        }
        // A prefix alone cannot prove disjointness in either direction.
        for peers in [&bad, &empty, &tail, &full] {
            assert_eq!(classify(&other, peers), Verdict::Unknown);
        }
        // An incomplete Pando answer that does hold a retail address is still not trusted.
        assert_eq!(classify(&set(&[[203, 0, 113, 1]]), &tail), Verdict::Unknown);
        assert_eq!(classify(&own, &own), Verdict::Active);
        assert_eq!(classify(&other, &own), Verdict::Inactive);
        let r = Redirect::new();
        let open = || [r.retail_open(false), r.retail_open(true)];
        assert_eq!(open(), [false, false]);
        for (verdict, rows) in [
            (Verdict::Inactive, [true, false]),
            (Verdict::Active, [false, true]),
            (Verdict::Unknown, [false, false]),
        ] {
            let serial = r.begin();
            assert_eq!(open(), [false, false]);
            assert!(r.publish(serial, verdict));
            assert_eq!(open(), rows);
        }
    }

    #[test]
    fn a_missing_or_truncated_provider_lookup_cannot_reopen_redirected_retail_online() {
        let retail = set(&[[198, 51, 101, 1]]);
        let r = Redirect::new();
        let seen = r.begin();
        assert!(r.publish(seen, classify(&retail, &retail)));
        assert!(!r.retail_open(false) && r.retail_open(true));

        // The ninth entry is the redirected address. The retained prefix is disjoint.
        let mut truncated = set(&(1..=MAX_ADDRESSES as u8).map(|i| [203, 0, 114, i]).collect::<Vec<_>>());
        truncated.push(Ipv4Addr::new(198, 51, 101, 1));
        for provider in [truncated, Addresses::default()] {
            let serial = r.begin();
            assert!(r.publish(serial, classify(&retail, &provider)));
            assert!(r.unknown());
            assert!(!r.retail_open(false) && !r.retail_open(true));
            assert_eq!(visit_routes(&retail, &provider), None);
        }

        let complete = r.begin();
        assert!(r.publish(complete, classify(&retail, &set(&[[203, 0, 114, 1]]))));
        assert!(r.retail_open(false) && !r.retail_open(true));
    }

    #[test]
    fn routes_are_built_without_any_game_resolver_redirect() {
        let pando = set(&[[203, 0, 114, 1], [203, 0, 114, 2]]);
        let expected = [Ipv4Addr::new(203, 0, 114, 1), Ipv4Addr::new(203, 0, 114, 2)];
        // The game's resolver answered nothing (Eden refuses Nintendo's names), answered the
        // retail servers (no redirect, hardware), or redirected to Pando (eden-nx): the same routes.
        for retail in [Addresses::default(), set(&[[198, 51, 101, 9]]), set(&[[203, 0, 114, 2]])] {
            let routes = visit_routes(&retail, &pando).unwrap();
            assert_eq!((routes.auth, routes.nat), (expected[0], expected), "{retail:?}");
        }
        // The routes are always Pando's own: none of the retail answer is ever taken.
        let routes = visit_routes(&set(&[[203, 0, 114, 2]]), &pando).unwrap();
        assert!(pando.contains(routes.auth) && pando.contains(routes.nat[0]) && pando.contains(routes.nat[1]));
        assert_ne!(routes.nat[0], routes.nat[1]);
    }

    #[test]
    fn routes_fail_closed_on_an_empty_private_loopback_or_mixed_pando_answer() {
        let mut incomplete = set(&[[203, 0, 114, 1]]);
        incomplete.incomplete();
        let full = set(&(1..=MAX_ADDRESSES as u8 + 1).map(|i| [203, 0, 114, i]).collect::<Vec<_>>());
        for pando in [
            Addresses::default(), incomplete, full,
            set(&[[10, 0, 0, 2]]), set(&[[192, 168, 1, 2]]), set(&[[169, 254, 0, 1]]),
            set(&[[127, 0, 0, 1]]), set(&[[0, 0, 0, 0]]), set(&[[255, 255, 255, 255]]), set(&[[224, 0, 0, 1]]),
            set(&[[203, 0, 114, 1], [10, 0, 0, 2]]), set(&[[203, 0, 114, 1], [127, 0, 0, 1]]),
        ] {
            for retail in [Addresses::default(), set(&[[198, 51, 101, 9]])] {
                assert_eq!(visit_routes(&retail, &pando), None, "{pando:?}");
            }
        }
    }

    #[test]
    fn a_non_public_record_blocks_selection_even_in_a_disjoint_retail_answer() {
        // In-memory fixtures only. A complete public set must still succeed at the cap.
        let provider = set(&(1..=MAX_ADDRESSES as u8).map(|n| [203, 0, 114, n]).collect::<Vec<_>>());
        let outside = [198, 51, 101, 9];
        assert!(visit_routes(&set(&[outside]), &provider).is_some());
        for bad in [
            [10, 1, 2, 3], [172, 16, 0, 1], [192, 168, 1, 2], [169, 254, 1, 2],
            [0, 0, 0, 1], [100, 64, 0, 1], [100, 127, 0, 1], [192, 0, 0, 1],
            [198, 18, 0, 1], [198, 19, 0, 1], [203, 0, 113, 1], [240, 0, 0, 1],
        ] {
            for answer in [set(&[bad]), set(&[outside, bad])] {
                assert_eq!(visit_routes(&answer, &provider), None);
                assert_eq!(visit_routes(&Addresses::default(), &answer), None);
            }
        }
        let mut incomplete = Addresses::default();
        incomplete.incomplete();
        assert_eq!(visit_routes(&incomplete, &provider), None);
        assert!(visit_routes(&Addresses::default(), &provider).is_some());
    }

    #[test]
    fn the_sdk_caps_records_before_dedup_and_requires_the_station_hooks() {
        let runtime = include_str!("../../runtime/quickplay/pando.rs");
        let lookup = &runtime[runtime.find("fn lookup(").unwrap()..runtime.find("fn check(").unwrap()];
        // Even if a duplicate left a free slot, any ninth record invalidates the prefix.
        assert!(lookup.contains("for _ in 0..pando::MAX_ADDRESSES {"));
        assert!(lookup.contains("if !current.is_null() { found.incomplete(); }"));
        let select = &runtime[runtime.find("fn select(").unwrap()..runtime.find("fn carry(").unwrap()];
        let ready = select.find("if !super::retail_tcp::fixed_names::available() { return (None, None); }").unwrap();
        assert!(ready < select.find("post(&mut helper, now, true)").unwrap());
    }

    #[test]
    fn a_game_resolver_redirected_outside_pando_does_not_widen_routes() {
        let pando = set(&[[203, 0, 114, 1]]);
        let mut incomplete = set(&[[203, 0, 114, 1]]);
        incomplete.incomplete();
        let mut blocked_incomplete = set(&[[127, 0, 0, 1]]);
        blocked_incomplete.incomplete();
        // Mixed (part Pando, part elsewhere), private, blocked mixed with a real address,
        // unusable or incomplete: closed.
        for retail in [set(&[[203, 0, 114, 1], [198, 51, 101, 9]]), set(&[[192, 168, 1, 20]]), set(&[[10, 0, 0, 5], [127, 0, 0, 1]]),
                       set(&[[127, 0, 0, 1], [198, 51, 101, 9]]), set(&[[255, 255, 255, 255]]), incomplete, blocked_incomplete] {
            assert_eq!(visit_routes(&retail, &pando), None, "{retail:?}");
        }
        // Ruling 1310 A: Nintendo blocked (every address loopback or unspecified, complete) does
        // not stop the visit. Whatever the game's resolver says, a route is never outside Pando's set.
        for retail in [set(&[[198, 51, 101, 9]]), set(&[[203, 0, 114, 1]]), Addresses::default(),
                       set(&[[127, 0, 0, 1]]), set(&[[0, 0, 0, 0]]), set(&[[127, 0, 0, 1], [0, 0, 0, 0], [127, 1, 2, 3]])] {
            let routes = visit_routes(&retail, &pando).unwrap();
            for address in [routes.auth, routes.nat[0]] { assert!(pando.contains(address) && !retail_only(&retail, &pando, address)); }
        }
        fn retail_only(retail: &Addresses, pando: &Addresses, address: Ipv4Addr) -> bool { retail.contains(address) && !pando.contains(address) }
    }

    /// Ruling 1310 A: a console whose hosts file sends Nintendo's names to 127.0.0.1 signs in and
    /// selects Pando; its log line names the classes, and a refusal names its cause.
    #[test]
    fn a_console_that_blocks_nintendo_selects_pando_and_says_why_when_it_cannot() {
        let pando = set(&[[203, 0, 114, 1]]);
        let blocked = set(&[[127, 0, 0, 1]]);
        assert!(visit_routes(&blocked, &pando).is_some());
        assert_eq!(check_verdict(&blocked, &pando, true), Verdict::Unknown, "Nintendo's row stays closed");
        assert_eq!(selection_line(OwnClass::of(&pando), RetailClass::of(&blocked)), "pando selection own=public nintendo=blocked");
        let mut incomplete = set(&[[127, 0, 0, 1]]);
        incomplete.incomplete();
        for (retail, class) in [(Addresses::default(), "empty"), (set(&[[198, 51, 101, 9]]), "public"), (blocked, "blocked"),
                                (set(&[[0, 0, 0, 0], [127, 0, 0, 1]]), "blocked"), (set(&[[192, 168, 1, 20]]), "private"),
                                (set(&[[10, 0, 0, 5], [127, 0, 0, 1]]), "private"), (set(&[[127, 0, 0, 1], [198, 51, 101, 9]]), "mixed"),
                                (incomplete, "mixed")] {
            assert!(selection_line(OwnClass::Public, RetailClass::of(&retail)).ends_with(&format!(" nintendo={class}")), "{retail:?}");
        }
        for (own, class) in [(pando, "public"), (Addresses::default(), "empty"), (set(&[[10, 0, 0, 1]]), "unusable"), (blocked, "unusable")] {
            assert!(selection_line(OwnClass::of(&own), RetailClass::Empty).starts_with(&format!("pando selection own={class} ")));
        }
        // Pando's own name without a public answer on a console: "Pando unreachable".
        for own in [OwnClass::Empty, OwnClass::Unusable] {
            assert_eq!(refused_text(own, true), text::UNREACHABLE);
            assert_eq!(refused_text(own, false), text::NOT_ACTIVE, "Eden: not set up");
        }
        // A redirect elsewhere (own answer fine) stays "not set up".
        assert_eq!(refused_text(OwnClass::Public, true), text::NOT_ACTIVE);
        let line = selection_line(OwnClass::Unusable, RetailClass::Mixed);
        assert!(!line.chars().any(|c| c.is_ascii_digit()) && !line.contains("refus"));
    }

    /// P2 C17: every form the game's Secure StationURL can take at Main+0x23ef04, and every class.
    #[test]
    fn the_secure_endpoint_comes_from_the_numeric_cache_or_the_station_text() {
        use std::net::SocketAddrV4;
        use visit::StreamNote as N;
        let ip = Ipv4Addr::new(203, 0, 114, 7);
        let at = |port| SocketAddrV4::new(ip, port);
        let text = b"prudps:/address=203.0.114.7;port=60001;CID=1;PID=2;sid=1;stream=10;type=2".as_slice();
        // The numeric cache, when both its address and port are set, is used as before.
        let direct = Handoff::Direct;
        assert_eq!(secure_endpoint(Some((ip, 60001)), None, |_| None), Ok((at(60001), N::SecureCache, direct)));
        assert_eq!(secure_endpoint(Some((ip, 60001)), Some(b"prudps:/address=203.0.114.9;port=1"), |_| None),
                   Ok((at(60001), N::SecureCache, direct)), "a filled cache wins");
        // An empty cache (no object, zero address, or zero port) reads the text instead.
        for cache in [None, Some((Ipv4Addr::UNSPECIFIED, 0)), Some((Ipv4Addr::UNSPECIFIED, 60001)), Some((ip, 0))] {
            assert_eq!(secure_endpoint(cache, Some(text), |_| None), Ok((at(60001), N::SecureText, direct)), "{cache:?}");
        }
        for text in [b"prudp:/address=203.0.114.7;port=60001".as_slice(),
                     b"prudps:/port=60001;sid=1;address=203.0.114.7;", // any order, trailing ;
                     b"prudp:/address=203.0.114.7;port=60001;stream=10;sid=1;type=2;Uri=wss://a/b=c"] {
            assert_eq!(secure_endpoint(None, Some(text), |_| None), Ok((at(60001), N::SecureText, direct)));
        }
        // Classes of a miss.
        assert_eq!(secure_endpoint(None, None, |_| None), Err(N::SecureMissing));
        assert_eq!(secure_endpoint(Some((Ipv4Addr::UNSPECIFIED, 0)), None, |_| None), Err(N::SecureMissing));
        // P2 C22: a cache with an address and no port is the cache's own value (no port test).
        assert_eq!(secure_endpoint(Some((ip, 0)), None, |_| None), Ok((at(0), N::SecureCache, direct)));
        for (text, class) in [
            (b"".as_slice(), N::SecureMalformed),                         // empty or past the bound
            (b"address=203.0.114.7;port=1", N::SecureMalformed),          // no scheme
            (b"udp:/address=203.0.114.7;port=1", N::SecureMalformed),
            (b"prudps:/address=203.0.114.7;port=1;address=203.0.114.8", N::SecureMalformed),
            (b"prudps:/address=203.0.114.7;port=1;port=2", N::SecureMalformed),
            (b"prudps:/address=203.0.114.7;port", N::SecureMalformed),
            (b"prudps:/address=203.0.114.7;port=65536", N::SecureMalformed),
            (b"prudps:/address=203.0.114.7;port=+1", N::SecureMalformed),
            (b"prudps:/address=203.0.114.7;port=123456", N::SecureMalformed),
            (b"prudps:/address=203.0.114.7 ;port=1", N::SecureMalformed),
            (b"prudps:/port=60001", N::SecureMissing),
            (b"prudps:/address=;port=60001", N::SecureMissing),
            (b"prudps:/address=secure.example;port=60001", N::SecureName), // never looked up
            (b"prudps:/address=203.0.114.07;port=60001", N::SecureMalformed),
            (b"prudps:/address=999.0.0.1;port=60001", N::SecureMalformed),
            (b"prudps:/address=bad..name;port=60001", N::SecureMalformed),
            (b"prudps:/address=-bad.example;port=1", N::SecureMalformed),
            (b"prudps:/address=secure.example;port=65536", N::SecureMalformed),
            (b"prudps:/address=secure.example.;port=443", N::SecureName),
        ] {
            assert_eq!(secure_endpoint(None, Some(text), |_| None), Err(class), "{}", String::from_utf8_lossy(text));
        }
        for text in [b"prudps:/address=203.0.114.7".as_slice(), b"prudps:/address=203.0.114.7;port=0"] {
            assert_eq!(secure_endpoint(None, Some(text), |_| None), Ok((at(0), N::SecureText, direct)));
        }
        // P2 C18: a local literal (private, loopback, link-local) is a mapped endpoint, in
        // either form, with the game's literal and port; the address is never chosen here.
        for local in [[10, 0, 0, 1], [192, 168, 1, 2], [172, 16, 0, 1], [127, 0, 0, 1], [169, 254, 1, 1]] {
            let local = Ipv4Addr::from(local);
            assert!(!global_unicast(local) && routes::local(local), "{local}");
            let at = SocketAddrV4::new(local, 60001);
            assert_eq!(secure_endpoint(Some((local, 60001)), None, |_| None), Ok((at, N::SecureCache, Handoff::Mapped)));
            let text = format!("prudps:/address={local};port=60001;CID=1;PID=2;sid=1;stream=10;type=2");
            assert_eq!(secure_endpoint(None, Some(text.as_bytes()), |_| None), Ok((at, N::SecureText, Handoff::Mapped)));
            assert_eq!(secure_endpoint(None, Some(format!("prudps:/address={local}").as_bytes()), |_| None),
                       Ok((SocketAddrV4::new(local, 0), N::SecureText, Handoff::Mapped)));
        }
        // P2 C19: another non-zero port is classified with its form and handoff; whether it is
        // taken is the table's pinned-host decision. A complete cache still wins over the text.
        for other in [1, 22, 443, 5000, 60000, 60002, u16::MAX] {
            for (literal, handoff) in [(Ipv4Addr::LOCALHOST, Handoff::Mapped), (ip, Handoff::Direct)] {
                let at = SocketAddrV4::new(literal, other);
                assert_eq!(secure_endpoint(Some((literal, other)), Some(text), |_| None), Ok((at, N::SecureCache, handoff)));
                let station = format!("prudps:/address={literal};port={other}");
                assert_eq!(secure_endpoint(None, Some(station.as_bytes()), |_| None), Ok((at, N::SecureText, handoff)));
            }
        }
        // P2 C20a: every other unicast literal that is not global unicast (shared, benchmark,
        // documentation, reserved, "this network") is a mapped endpoint too, on any port.
        for special in SPECIAL_USE {
            let special = Ipv4Addr::from(special);
            assert!(!global_unicast(special) && routes::local(special), "{special}");
            for port in [1, 60001, 60002, u16::MAX] {
                let at = SocketAddrV4::new(special, port);
                assert_eq!(secure_endpoint(Some((special, port)), None, |_| None), Ok((at, N::SecureCache, Handoff::Mapped)));
                let text = format!("prudps:/address={special};port={port}");
                assert_eq!(secure_endpoint(None, Some(text.as_bytes()), |_| None), Ok((at, N::SecureText, Handoff::Mapped)));
            }
        }
        // P2 C22 (Ruling 890): a non-unicast literal is mapped as well (no class test); its
        // streams can only reach the pinned host.
        for other in [[224, 0, 0, 1], [239, 255, 255, 250], [255, 255, 255, 255], [0, 0, 0, 0]] {
            let other = Ipv4Addr::from(other);
            assert!(!global_unicast(other) && !routes::local(other), "{other}");
            for port in [1, 60001, 60002] {
                let text = format!("prudps:/address={other};port={port}");
                assert_eq!(secure_endpoint(None, Some(text.as_bytes()), |_| None),
                           Ok((SocketAddrV4::new(other, port), N::SecureText, Handoff::Mapped)), "{other}");
            }
            if !other.is_unspecified() {
                assert_eq!(secure_endpoint(Some((other, 60001)), None, |_| None),
                           Ok((SocketAddrV4::new(other, 60001), N::SecureCache, Handoff::Mapped)), "{other}");
            }
        }
        assert!(global_unicast(ip));
    }

    /// Unicast literals that are neither global unicast nor RFC 1918, loopback or link-local:
    /// the ranges the C19 row's reducer counts as `local` beyond those, plus shared space.
    pub(super) const SPECIAL_USE: [[u8; 4]; 9] = [[100, 64, 0, 1], [192, 0, 0, 1], [192, 0, 2, 1],
        [198, 18, 0, 1], [198, 19, 255, 254], [198, 51, 100, 1], [203, 0, 113, 1], [240, 0, 0, 1], [0, 1, 2, 3]];

    /// P2 C20a, the C19 traced row's real order: the visit publishes its routes at entry (option
    /// B: primary NAT is the auth host), the auth stream runs, and the Secure handoff arrives with
    /// an incomplete numeric cache (zero address, zero port) and a text literal of a special-use
    /// range on a port that differs from the native one. C19's tests used only RFC 1918 literals;
    /// the row's literal was outside them, so `secure_endpoint` closed it as `port` before the
    /// table was asked. Now it maps to the pinned host on the reply's port, and nothing else.
    #[test]
    fn the_c19_rows_special_use_literal_maps_to_the_pinned_host_on_the_replys_port() {
        use routes::{PandoRoutes, Stream, SECURE_PORT};
        use std::net::SocketAddrV4;
        const OWNER: u64 = 0x5a5a_c019;
        let host = Ipv4Addr::new(203, 0, 114, 20);
        let routes = PandoRoutes::new();
        assert!(routes.publish(OWNER, host, [host, Ipv4Addr::UNSPECIFIED]));
        assert_eq!(routes.station_name(OWNER, super::AUTH_NAME.to_bytes()), Some(host), "the auth leg ran first");
        let mut generation = 0;
        for special in SPECIAL_USE {
            let literal = Ipv4Addr::from(special);
            let port = SECURE_PORT + 7;
            let text = format!("prudps:/address={literal};port={port};CID=1;PID=2;sid=1;stream=10;type=2");
            let (address, form, handoff) = secure_endpoint(Some((Ipv4Addr::UNSPECIFIED, 0)), Some(text.as_bytes()), |_| None).unwrap();
            assert_eq!((address, form, handoff), (SocketAddrV4::new(literal, port), visit::StreamNote::SecureText, Handoff::Mapped));
            generation += 1;
            assert_eq!(routes.record_mapped_handoff(OWNER, literal, port), Some(generation), "{literal}");
            let url = format!("https://{literal}:{port}/");
            assert_eq!(routes.stream_url(OWNER, &url), Some(Stream { address: SocketAddrV4::new(host, port), station: generation }));
            assert_eq!(routes.convert(OWNER, literal), crate::relay::quickplay::eden_nso::Conversion::Route(literal));
            // P2 C22 (Ruling 890): the pinned host's Secure TLS is handled as the auth stream's
            // on any port.
            assert!(routes.clears_verification(Some(OWNER), Some(OWNER), Some(generation)));
            // Game datagrams keep their native destination even when a service uses the same tuple.
            assert!(routes.datagram(OWNER, SocketAddrV4::new(host, port)).is_some());
            assert_eq!(routes.datagram(OWNER, address), Some(address));
            // A direct Secure stream still cannot use the literal.
            assert_eq!(routes.record_handoff(OWNER, literal, port), None);
            assert!(routes.record_mapped_handoff(OWNER, literal, port).is_some());
            generation += 1;
        }
    }

    #[test]
    fn visit_routes_take_pandos_first_address_and_its_next_for_the_secondary_nat() {
        let pando = set(&[[203, 0, 114, 3], [203, 0, 114, 1], [203, 0, 114, 2]]);
        assert_eq!(visit_routes(&Addresses::default(), &pando), Some(RouteSet {
            auth: Ipv4Addr::new(203, 0, 114, 3),
            // P2 C20d: the secondary is Pando's next distinct address in its own answer.
            nat: [Ipv4Addr::new(203, 0, 114, 3), Ipv4Addr::new(203, 0, 114, 1)],
        }));
        // One Pando address (Ruling 946 B): the secondary is SSC's made-up `NAT_ALIAS`. It is
        // never the primary's address and never an address from the game's resolver (retail).
        let one = set(&[[203, 0, 114, 3]]);
        for retail in [Addresses::default(), set(&[[198, 51, 101, 9]]), set(&[[203, 0, 114, 3]])] {
            let routes = visit_routes(&retail, &one).unwrap();
            assert_eq!(routes.nat, [Ipv4Addr::new(203, 0, 114, 3), NAT_ALIAS], "{retail:?}");
        }
        assert_eq!(Addresses::default().first(), None);
        assert_eq!(pando.first(), Some(Ipv4Addr::new(203, 0, 114, 3)));
    }

    /// Ruling 944 B (red first): Pia's two-server NAT start (Main+0xc64e0 → 0xcb4b0) needs a
    /// secondary NAT server at a DIFFERENT address; one address for both gives 0x10c08
    /// (2618-0006) before any socket. With one Pando address the two answers must differ.
    #[test]
    fn with_one_pando_address_the_two_nat_answers_differ() {
        let one = set(&[[203, 0, 114, 3]]);
        let routes = visit_routes(&Addresses::default(), &one).unwrap();
        assert_ne!(routes.nat[0], routes.nat[1], "one address for both NAT names fails Pia's NAT start");
    }

    /// Ruling 946 B (red first): no Pando path hands a NAT name to the game's own lookup. With
    /// one Pando address the secondary is SSC's made-up `NAT_ALIAS`, which never leaves the
    /// console: the datagram path carries it to Pando's own NAT server.
    #[test]
    fn no_pando_nat_name_reaches_the_games_own_lookup() {
        let udp = include_str!("../../runtime/quickplay/retail_udp.rs");
        let arm = &udp[udp.find("ServiceScope::Private(bound) if bound.service == ServiceId::Pando => {").unwrap()..];
        let arm = &arm[..arm.find("        _ => match origin {").unwrap()];
        assert!(!arm.contains("resolve"), "the Pando arm never calls a resolver");
        assert!(!udp.contains("NatSecondaryNative") && !udp.contains("NatAnswer::Native"));
        let one = visit_routes(&Addresses::default(), &set(&[[203, 0, 114, 3]])).unwrap();
        assert_eq!(one.nat, [Ipv4Addr::new(203, 0, 114, 3), NAT_ALIAS]);
        assert_eq!(NAT_ALIAS.octets()[..3], [192, 0, 2], "TEST-NET-1 (RFC 5737): never routed");
    }

    /// Ruling 946 B: both NAT names take the visit's routes; anything without a route, and
    /// every other name, is refused. Nothing is looked up.
    #[test]
    fn both_nat_names_take_the_visits_routes_and_nothing_else_is_answered() {
        let pando = Ipv4Addr::new(203, 0, 114, 3);
        let second = Ipv4Addr::new(203, 0, 114, 4);
        let p = Some(pando);
        assert_eq!(nat_answer(Some(0), p, Some(pando)), NatAnswer::Route(pando));
        assert_eq!(nat_answer(Some(1), p, Some(second)), NatAnswer::Route(second));
        assert_eq!(nat_answer(Some(1), p, Some(NAT_ALIAS)), NatAnswer::Route(NAT_ALIAS));
        assert_eq!(nat_answer(Some(1), None, Some(NAT_ALIAS)), NatAnswer::Refused, "the alias needs a primary");
        assert_eq!(nat_answer(Some(1), p, None), NatAnswer::Refused);
        assert_eq!(nat_answer(Some(0), None, None), NatAnswer::Refused);
        assert_eq!(nat_answer(None, p, Some(pando)), NatAnswer::Refused, "any other name");
        assert_eq!(nat_answer(None, None, None), NatAnswer::Refused);
        assert_eq!(nat_answer(Some(2), p, Some(pando)), NatAnswer::Refused);
    }

    #[test]
    fn the_secure_station_is_logged_by_class_only() {
        for (address, class) in [
            ([203, 0, 113, 7], "public"), ([10, 0, 0, 2], "private"), ([192, 168, 1, 2], "private"),
            ([127, 0, 0, 1], "loopback"), ([0, 0, 0, 0], "unusable"), ([224, 0, 0, 1], "unusable"),
        ] {
            let name = StationClass::of(Ipv4Addr::from(address)).name();
            assert_eq!(name, class);
            assert!(!name.bytes().any(|b| b.is_ascii_digit()), "no address digits");
        }
    }

    #[test]
    fn a_pando_visit_needs_its_own_finished_check_and_pandos_own_routes() {
        // Any finished verdict of this selection's own check admits when routes were built:
        // the redirect no longer decides Pando.
        for answer in [Some(Verdict::Active), Some(Verdict::Inactive), Some(Verdict::Unknown)] {
            assert!(visit_admits(answer, true), "{answer:?}");
            assert!(!visit_admits(answer, false), "{answer:?}: no routes");
        }
        // Still out, or a later check began: never.
        assert!(!visit_admits(None, true));
        let r = Redirect::new();
        let old = r.begin();
        let new = r.begin();
        assert!(r.publish(new, Verdict::Unknown));
        assert!(!visit_admits(r.answer(old), true), "an answer belongs to its own check");
    }

    #[test]
    fn nintendos_row_keeps_the_redirect_verdict_unchanged() {
        // C13 and C14a give Nintendo the same answer for the same lookups, whether or not
        // Pando's routes could be built: only a finished, complete, disjoint check opens it.
        let pando = set(&[[203, 0, 114, 1]]);
        let r = Redirect::new();
        for (retail, open) in [
            (set(&[[198, 51, 101, 1]]), true),          // not redirected
            (set(&[[203, 0, 114, 1]]), false),          // redirected to Pando
            (set(&[[203, 0, 114, 1], [198, 51, 101, 1]]), false), // mixed
            (set(&[[127, 0, 0, 1]]), false),            // sinkholed or blocked: Nintendo stays closed
            (set(&[[0, 0, 0, 0]]), false),              // blocked by an unspecified answer
        ] {
            let serial = r.begin();
            assert!(!r.retail_open(false), "pending");
            assert!(r.publish(serial, classify(&retail, &pando)));
            assert_eq!(r.retail_open(false), open, "{retail:?}");
            // Building Pando's routes reads the verdict of nothing and changes nothing.
            let _ = visit_routes(&retail, &pando);
            assert_eq!(r.retail_open(false), open, "{retail:?}");
        }
        // No answer from the game's resolver (Eden): Unknown, Nintendo closed, yet Pando routes.
        let serial = r.begin();
        assert!(r.publish(serial, Verdict::Unknown));
        assert!(!r.retail_open(false) && visit_routes(&Addresses::default(), &pando).is_some());
    }

    #[test]
    fn the_runtime_check_only_looks_names_up_and_logs_no_name_or_address() {
        let runtime = include_str!("../../runtime/quickplay/pando.rs");
        for call in ["socket(", "connect(", "sendto(", "send(", "event(", "format!"] {
            assert!(!runtime.contains(call), "{call}");
        }
        assert_eq!(runtime.matches("getaddrinfo(").count(), 1);
        assert!(runtime.contains(r#"getaddrinfo(name.as_ptr().cast(), c"443""#));
        // C14a: the selection admits a visit only through Pando's own routes (`visit_routes`), and
        // the game's NAT names are never looked up: no resolver answer can become a NAT route.
        assert!(runtime.contains("pando::visit_routes(&retail, &own)") && runtime.contains("pando::visit_admits("));
        for name in ["nncs1-lp1.n.n.srv.nintendo.net", "nncs2-lp1.n.n.srv.nintendo.net", "lookup(NAT"] {
            assert!(!runtime.contains(name), "{name}");
        }
        assert_eq!(runtime.matches("lookup(PANDO)").count(), 1);
        assert_eq!(runtime.matches("lookup(RETAIL)").count(), 1);
        let switch = include_str!("../../runtime/quickplay/switch.rs");
        let logged: Vec<_> = switch.lines().filter(|l| l.contains("event(") && l.contains("Pando")).collect();
        assert_eq!(logged.len(), 1);
        for line in logged {
            assert!(!line.contains(".net") && !line.contains(".srv") && !line.to_ascii_lowercase().contains("refus"), "{line}");
        }
    }

    #[test]
    fn texts_fit_the_banner_and_say_nothing_of_refusal() {
        use text::*;
        for banner in [BANNER, NO_ACCOUNT, UNREACHABLE, NOT_ALLOWED, NOT_SET_UP, OPEN_FAILED, TIMED_OUT, REDIRECTED] {
            assert!(banner.len() <= 21, "{banner}");
        }
        for any in [BANNER, NO_ACCOUNT, UNREACHABLE, NOT_ALLOWED, NOT_SET_UP, OPEN_FAILED, TIMED_OUT, SIGN_IN_FIRST, NOT_ACTIVE, REDIRECTED,
                    STATUS_SIGNED_IN, STATUS_THIS_BOOT, STATUS_SIGN_IN, STATUS_STORAGE, SIGNED_OUT, SIGN_IN_ENDED] {
            assert!(!any.to_ascii_lowercase().contains("refus"), "{any}");
            assert!(any.contains("Pando"), "{any}");
        }
    }
}
