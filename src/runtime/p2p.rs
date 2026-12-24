//! A room by code on the room worker: the adapter's SecureRendezvous (R636: DHT discovery, EDP3,
//! its revision set by the adapter, SPAKE2 with mutual confirmation, the rotating code, its mark queue and room
//! password exporter) on the room socket it shares with the room transport afterwards. This
//! file and `p2p/code.rs` (the code's text rules) are SSC's only contact with the adapter's API. Reached only inside a Local Wireless visit
//! in Eden mode; every datagram in or out passes the same visit check as the room transport. No
//! game hook calls in here. Log lines carry classes, counts and times only: never the code, an
//! address, a port, an id, a nonce, a key or the password.
use super::{event, local_scene, mode_provider::now_ms, normal_io, room_status, BoundUdp};
use crate::p2p::{
    code::Code,
    gate::Admitted,
    routing_cache::{Cache, Routing, RoutingAdapter, RoutingStart, ROOT},
    state::{self, End, Marks, Shown, State, Step, Tally, View, P2P},
};
use eden_mainline_adapter::{
    secure::{mark, preferred_lan_port, Availability, CodeDisplay, ConfirmationReplay, LanConfig, Packet, RoomCode, SecureRendezvous, Side, PACKET_LEN},
    DatagramSocket, Rendezvous,
};
use skyline::libc;
use std::{
    ffi::CStr,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU64,
    path::Path,
    sync::Arc,
};
use crate::helper::{Helper, Poll};

/// What the room transport lets through on this socket.
pub(super) enum Gate {
    /// An ordinary room.
    Open,
    /// The adapter is the only reader: the room transport reads nothing.
    Rendezvous,
    /// Only the peers that proved the code reach the room transport, each from the address
    /// it proved the code from: the host on a guest, every other member on a host. On a
    /// host, the adapter's bounded repair answers a repeat of a guest's final confirmation
    /// until that guest is in the room.
    Members(Admitted<Box<ConfirmationReplay>>),
}

impl Gate {
    /// A guest's gate: the host it proved the code to.
    pub(super) fn host(peer: SocketAddrV4) -> Self {
        let mut gate = Self::Rendezvous;
        gate.admit(peer, None);
        gate
    }

    /// `peer` proved the code: its datagrams reach the room transport from here on. False
    /// when the gate holds as many peers as the largest room has other members.
    pub(super) fn admit(&mut self, peer: SocketAddrV4, replay: Option<Box<ConfirmationReplay>>) -> bool {
        if !matches!(self, Self::Members(_)) { *self = Self::Members(Admitted::default()); }
        matches!(self, Self::Members(admitted) if admitted.admit(peer, replay))
    }

    /// `peer` is in the room: nothing repairs its hand-off any more. True the first time.
    pub(super) fn seat(&mut self, peer: SocketAddrV4) -> bool {
        matches!(self, Self::Members(admitted) if admitted.seat(peer))
    }

    /// Whether the room transport may see a datagram from `from`.
    pub(super) fn passes(&self, from: SocketAddrV4) -> bool {
        match self {
            Self::Open => true,
            Self::Rendezvous => false,
            Self::Members(admitted) => admitted.passes(from),
        }
    }

    /// A datagram of an admitted peer before the room transport sees it: the exact reply the
    /// adapter keeps for a repeated final confirmation, if this is one. Everything else is
    /// the transport's, as the adapter's caller contract asks.
    pub(super) fn repair(&mut self, from: SocketAddrV4, datagram: &[u8]) -> Option<Packet> {
        let Self::Members(admitted) = self else { return None };
        if datagram.len() != PACKET_LEN { return None; }
        admitted.repair(from)?.reply(from, datagram, now_ms()).copied()
    }
}

/// The adapter's view of the room socket. It holds the socket only while the DHT node lives.
struct Shim(Arc<BoundUdp>, NonZeroU64);

impl std::fmt::Debug for Shim {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { f.write_str("room socket") }
}

// SAFETY: only the room worker creates, drives and drops the DHT node and this socket.
unsafe impl Send for Shim {}

impl Shim {
    fn permitted(&self) -> io::Result<()> {
        if normal_io() && local_scene::MODE.permits(Some(self.1)) { Ok(()) } else { Err(io::ErrorKind::NotConnected.into()) }
    }
}

impl DatagramSocket for Shim {
    fn local_addr(&self) -> io::Result<SocketAddrV4> { self.0.bound_address() }

    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
        self.permitted()?;
        // Zero bytes is a nonblocking socket that took nothing: unsent.
        match self.0.write_unlogged(to, bytes)? {
            n if n == bytes.len() => Ok(()),
            _ => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn recv_from(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        self.permitted()?;
        self.0.read_unlogged(bytes)
    }
}

const SEEDS: [(&CStr, u16); 4] = [
    (c"router.bittorrent.com", 6881), (c"dht.transmissionbt.com", 6881),
    (c"router.utorrent.com", 6881), (c"dht.libtorrent.org", 25401),
];

/// One outstanding SDK lookup across all visits, on one helper thread that the worker keeps
/// for good: no thread starts or ends per name. Cancellation never waits on a blocked call
/// or leaves the helper running more names.
pub(super) struct Resolver(Helper<(&'static CStr, u16, NonZeroU64), Vec<SocketAddrV4>>);

impl Default for Resolver {
    fn default() -> Self { Self(Helper::new("ssc-p2p-dns", Some(32 * 1024), lookup)) }
}

fn lookup((name, port, visit): (&'static CStr, u16, NonZeroU64)) -> Vec<SocketAddrV4> {
    if normal_io() && local_scene::MODE.permits(Some(visit)) { resolve(name, port) } else { Vec::new() }
}

/// A unicast address the public DHT can use: not private, shared, loopback, link-local,
/// documentation, benchmark, multicast or reserved.
fn public(ip: Ipv4Addr) -> bool {
    !matches!(ip.octets(),
        [0 | 10 | 127, ..] | [100, 64..=127, ..] | [169, 254, ..] | [172, 16..=31, ..] | [192, 168, ..]
        | [192, 0, 0 | 2, _] | [198, 18 | 19, ..] | [198, 51, 100, _] | [203, 0, 113, _] | [224..=255, ..])
}

fn resolve(name: &CStr, port: u16) -> Vec<SocketAddrV4> {
    let mut seeds = Vec::new();
    unsafe {
        let mut hints: libc::addrinfo = std::mem::zeroed();
        hints.ai_family = libc::AF_INET;
        hints.ai_socktype = libc::SOCK_DGRAM;
        let mut found = std::ptr::null_mut();
        if libc::getaddrinfo(name.as_ptr().cast(), std::ptr::null(), &hints, &mut found) != 0 || found.is_null() { return seeds; }
        // The adapter admits 64 public seeds. Bound both work and storage per name.
        let mut current = found;
        for _ in 0..64 {
            let Some(entry) = current.as_ref() else { break };
            current = entry.ai_next;
            if entry.ai_family != libc::AF_INET || entry.ai_addr.is_null()
                || (entry.ai_addrlen as usize) < size_of::<libc::sockaddr_in>() { continue; }
            let ip = Ipv4Addr::from((*entry.ai_addr.cast::<libc::sockaddr_in>()).sin_addr.s_addr.to_ne_bytes());
            let addr = SocketAddrV4::new(ip, port);
            if public(ip) && !seeds.contains(&addr) { seeds.push(addr); }
        }
        libc::freeaddrinfo(found);
    }
    seeds
}

/// The console's address and netmask, when the SDK of this boot has the call and the adapter
/// accepts them as a LAN. Worker only.
fn subnet() -> Option<LanConfig> {
    let own = room_status::lan_address()?;
    let address = super::dashboard_asset::symbol(c"_ZN2nn4nifm22GetCurrentIpConfigInfoEP7in_addrS2_S2_S2_S2_")?;
    let read = unsafe { std::mem::transmute::<usize, unsafe extern "C" fn(*mut u32, *mut u32, *mut u32, *mut u32, *mut u32) -> u32>(address) };
    let mut words = [0u32; 5];
    let [ip, mask, gateway, first, second] = &mut words;
    if unsafe { read(ip, mask, gateway, first, second) } != 0 { return None; }
    if Ipv4Addr::from(words[0].to_ne_bytes()) != own { return None; }
    LanConfig::new(own, Ipv4Addr::from(words[1].to_ne_bytes()))
}

/// UTC seconds for the adapter's hourly salt: read from the system clock at most once a
/// second, carried on the monotonic clock in between. Worker only.
#[derive(Default)]
struct Utc(Option<(u64, u64)>);

impl Utc {
    fn at(&mut self, now: u64) -> Option<u64> {
        if let Some((seconds, read)) = self.0.filter(|(_, read)| now.saturating_sub(*read) < 1_000) {
            return Some(seconds + (now - read) / 1_000);
        }
        let mut time = skyline::nn::time::PosixTime::default();
        let seconds = (skyline::nn::time::StandardUserSystemClock::GetCurrentTime(&mut time) == 0)
            .then_some(time.time).filter(|seconds| *seconds != 0);
        self.0 = seconds.map(|seconds| (seconds, now));
        seconds
    }
}

fn entropy(out: &mut [u8]) -> io::Result<()> { crate::entropy::fill(out) }

// R645: the adapter's own routing calls (candidate ca04d48), behind the seam the host tests fake.
impl RoutingAdapter for SecureRendezvous {
    fn routing_start(&mut self, flags: RoutingStart, cache: &[u8], utc_seconds: u64) -> io::Result<()> {
        SecureRendezvous::routing_start(self, flags, cache, utc_seconds)
    }
    fn routing_export(&mut self, out: &mut [u8], utc_seconds: u64) -> io::Result<Option<usize>> {
        SecureRendezvous::routing_export(self, out, utc_seconds)
    }
}

/// R645: the attempt's one routing snapshot, just before the adapter lets go of its table.
/// Worker only; the log line carries a class and a length.
#[inline(never)]
fn snapshot(routing: &mut Routing, cache: &mut Cache, room: &mut SecureRendezvous, utc: Option<u64>) {
    if let Some(line) = routing.release(cache, room, utc) { event(&line.to_string()); }
}

fn end_of(error: &io::Error) -> End {
    if error.kind() == io::ErrorKind::OutOfMemory { End::Memory } else { End::Stopped }
}

/// Verified: the peer, the room password, the time since SSC accepted Create or Join, and on a
/// host the adapter's bounded repair of the final reply.
pub(super) struct Connected {
    pub(super) peer: SocketAddrV4,
    /// 32 lowercase hex characters.
    pub(super) password: [u8; 32],
    pub(super) connect_ms: u64,
    pub(super) replay: Option<Box<ConfirmationReplay>>,
}

pub(super) enum Outcome { Running, Connected(Box<Connected>), Failed(End) }

pub(super) struct Attempt {
    visit: NonZeroU64,
    socket: Arc<BoundUdp>,
    host: bool,
    /// A guest's typed code until the worker opens the room; a host draws its own there.
    typed: Option<Code>,
    lan: Option<LanConfig>,
    port: &'static str,
    /// Built on the first worker pass, never in `start`: the keys and the 4 MiB workspace.
    room: Option<Box<SecureRendezvous>>,
    accepted: u64,
    utc: Utc,
    next_seed: usize,
    seeded: bool,
    /// Every seed name has been resolved.
    exhausted: bool,
    view: View,
    screen: Shown,
    phase: Option<State>,
    marks: Marks,
    /// R645: this attempt's use of the routing cache, decided after the room opens.
    cache: Cache,
    /// R662: the DHT demonstrably worked for this attempt (a token, an acknowledgement or a
    /// peer record was seen). Sticky.
    worked: bool,
    /// R680: a host answered this guest's Hello with its Challenge. Sticky.
    answered: bool,
}

/// The counts as the tail of a log line.
pub(super) struct Tail(pub(super) Tally);

impl std::fmt::Display for Tail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "acks={} published={} held={} peer_seen={} peer_sym_seen={} legacy={}", self.0.acks, self.0.published, self.0.held,
            u8::from(self.0.peer_seen), u8::from(self.0.peer_sym_seen), self.0.legacy)
    }
}

impl Attempt {
    /// Bind the room socket and note the LAN; nothing else. The keys, the DHT node and the
    /// handshake state are built by `service` on this worker, outside this frame.
    pub(super) fn start(host: bool, code: Option<Code>, visit: NonZeroU64) -> Result<Box<Self>, End> {
        let accepted = now_ms();
        P2P.begin(host, accepted);
        let fail = |end: End| { P2P.ended(end); end };
        if !normal_io() || !local_scene::MODE.permits(Some(visit)) || (!host && crate::p2p::cancel::CANCEL.requested()) { return Err(fail(End::Cancelled)); }
        // The role's LAN port lets the peer's broadcast find us; any port serves the rest.
        let side = if host { Side::Host } else { Side::Guest };
        let (socket, port) = match BoundUdp::bind_socket(preferred_lan_port(side)) {
            Ok(socket) => (socket, "lan"),
            Err(_) => (BoundUdp::bind_socket(0).map_err(|_| fail(End::Socket))?, "os"),
        };
        let on: i32 = 1;
        let broadcast = unsafe {
            libc::setsockopt(socket.0, libc::SOL_SOCKET, libc::SO_BROADCAST, (&on as *const i32).cast(), size_of::<i32>() as _)
        } == 0;
        Ok(Box::new(Self {
            visit, socket: Arc::new(socket), host, typed: code, lan: subnet().filter(|_| broadcast), port, room: None,
            accepted, utc: Utc::default(), next_seed: 0, seeded: false, exhausted: false,
            view: View::new(), screen: Shown::Refreshing, phase: None, marks: Marks::default(), cache: Cache::Off, worked: false, answered: false,
        }))
    }

    pub(super) fn visit(&self) -> NonZeroU64 { self.visit }
    /// The room socket, to hand to the room transport.
    pub(super) fn socket(&self) -> Arc<BoundUdp> { self.socket.clone() }
    /// For the host's screen only: the code of the adapter's last snapshot with its seconds
    /// left, or the refreshing state.
    pub(super) fn on_screen(&self) -> Shown { self.screen }

    /// Right after the worker stored the status line the game's frame draws from
    /// `on_screen()`: SSC's `p2p code_shown` mark when that line carries a new code.
    pub(super) fn line_stored(&mut self) {
        if !self.host { return; }
        if let Some(line) = self.marks.shown(self.screen, now_ms().saturating_sub(self.accepted)) { event(&line); }
    }

    /// The worker's first pass: derive the keys in the adapter's 4 MiB workspace (it stays
    /// until the room retires), start the DHT node on the room socket, open the room.
    #[inline(never)]
    fn open(&mut self, now: u64) -> Result<(), End> {
        let utc = self.utc.at(now).ok_or(End::Stopped)?;
        let shim = Shim(self.socket.clone(), self.visit);
        let dht = (if self.lan.is_some() { Rendezvous::with_lan(shim, &[]) } else { Rendezvous::new(shim, &[]) }).map_err(|_| End::Socket)?;
        let code = (match self.typed.take() {
            Some(code) => RoomCode::canonicalize(&code),
            None => RoomCode::generate(entropy),
        }).map_err(|error| end_of(&error))?;
        let side = if self.host { Side::Host } else { Side::Guest };
        let mut fill = entropy;
        // Sample after setup, immediately before the adapter starts its own clock.
        let origin = now_ms();
        self.room = Some(SecureRendezvous::new(dht, side, code, self.lan, utc, origin, &mut fill).map_err(|error| end_of(&error))?);
        self.marks = Marks::since(self.accepted, origin);
        Ok(())
    }

    /// Feed each result into the live traversals before resolving the next name. No stale
    /// result can cross an attempt: index zero means this attempt never started a lookup.
    fn bootstrap(&mut self, resolver: &mut Resolver) {
        if self.next_seed > SEEDS.len() { return; }
        match resolver.0.take() {
            Poll::Busy => return,
            Poll::Done(seeds) => if let Some(room) = self.room.as_mut().filter(|_| self.next_seed != 0 && !seeds.is_empty()) {
                let ok = room.seed(&seeds).is_ok();
                self.seeded |= ok;
                event(&format!("p2p seeds count={} ok={ok}", seeds.len()));
            },
            Poll::Idle | Poll::Lost => (),
        }
        if let Some(&(name, port)) = SEEDS.get(self.next_seed) {
            resolver.0.post((name, port, self.visit));
        } else {
            // Judged in `tick` on every pass from here on, after receiving replies.
            self.exhausted = true;
        }
        self.next_seed += 1;
    }

    /// R645: once, after the room is open and before its first tick, on this worker: the flags,
    /// unless opted out the stored contacts, handed to the adapter. Never waits on a name
    /// lookup: the resolver's answers are only polled in `bootstrap`, and this reads a local
    /// file of at most 2 KiB and makes one call that borrows the bytes.
    #[inline(never)]
    fn start_routing(&mut self, routing: &mut Routing, now: u64) {
        let (Some(room), Some(utc)) = (self.room.as_mut(), self.utc.at(now)) else { return };
        let (cache, line) = routing.start(Path::new(ROOT), &mut **room, utc);
        self.cache = cache;
        if let Some(line) = line { event(&line.to_string()); }
    }

    /// R645: a search that ends from outside (cancel, Leave, the visit ending) takes its routing
    /// snapshot before the room is dropped.
    #[inline(never)]
    pub(super) fn release(&mut self, routing: &mut Routing) {
        let Some(room) = self.room.as_mut() else { return };
        snapshot(routing, &mut self.cache, room, self.utc.at(now_ms()));
    }

    fn failed(&mut self, end: End, now: u64, routing: &mut Routing) -> Outcome {
        if let Some(room) = self.room.as_mut() {
            snapshot(routing, &mut self.cache, room, self.utc.at(now));
            room.close();
            Self::marks(room, &mut self.marks, &mut self.worked, &mut self.answered);
        }
        P2P.ended(end);
        event(&format!("p2p ended cause={} ms={} {} rust_heap_peak_bytes={}", end.token(), now.saturating_sub(self.accepted), Tail(P2P.tallied()), super::heap::reading().1));
        Outcome::Failed(end)
    }

    /// One worker pass: open the room on the first, then one adapter tick and what it shows.
    pub(super) fn service(&mut self, resolver: &mut Resolver, routing: &mut Routing) -> Outcome {
        // The first lookup runs while the keys are derived.
        self.bootstrap(resolver);
        let now = now_ms();
        if self.room.is_none() {
            if let Err(end) = self.open(now) { return self.failed(end, now_ms(), routing); }
            let opened = now_ms();
            self.view.opened = true;
            event(&format!("p2p start role={} lan={} port={} derive_ms={}", if self.host { "host" } else { "guest" },
                if self.lan.is_some() { "on" } else { "off" }, self.port, opened.saturating_sub(now)));
            if let Some(room) = self.room.as_mut() { Self::marks(room, &mut self.marks, &mut self.worked, &mut self.answered); }
            self.start_routing(routing, opened);
            return Outcome::Running;
        }
        let Some(utc) = self.utc.at(now) else { return self.failed(End::Stopped, now, routing) };
        match self.tick(utc, now, routing) {
            Ok(Some(done)) => Outcome::Connected(done),
            Ok(None) => Outcome::Running,
            Err(end) => self.failed(end, now_ms(), routing),
        }
    }

    /// The one place adapter progress becomes `p2p <step> ms=` lines (Ruling 636): the
    /// adapter's mark queue drained to empty, as milliseconds since SSC accepted Create or Join
    /// and the step name only. Called after the room is built and after every tick, the
    /// terminal one included, before the room is dropped.
    fn marks(room: &mut SecureRendezvous, marks: &mut Marks, worked: &mut bool, answered: &mut bool) {
        while let Some(record) = room.next_mark() {
            // R662: any of these shows the DHT answered this attempt.
            *worked |= matches!(record.step, mark::MAIN_TOKEN | mark::MAIN_ACK | mark::PEER_SEEN);
            *answered |= matches!(record.step, mark::CHALLENGE_RECEIVED | mark::LAN_SOLICIT_CHALLENGE);
            let step = match record.step {
                mark::OVERFLOW => Step::Overflow,
                mark::DERIVE => Step::Derive,
                mark::PUBLISHED => Step::Published,
                mark::READY => Step::Ready,
                mark::PEER_SEEN => Step::PeerSeen,
                mark::PUNCH_SENT => Step::PunchSent,
                mark::PUNCH_RECEIVED => Step::PunchReceived,
                mark::CONFIRMED => Step::Confirmed,
                mark::NEXT_PREPARED => Step::NextPrepared,
                mark::NEXT_ACK => Step::NextAck,
                mark::NEXT_READY => Step::NextReady,
                mark::REFRESHING => Step::Refreshing,
                mark::MAIN_TOKEN => Step::MainToken,
                mark::MAIN_ANNOUNCE => Step::MainAnnounce,
                mark::MAIN_ACK => Step::MainAck,
                mark::READY_SENT => Step::ReadySent,
                mark::READY_RECEIVED => Step::ReadyReceived,
                mark::HELLO_SENT => Step::HelloSent,
                mark::HELLO_DIRECT => Step::HelloDirect,
                mark::HELLO_AFTER_READY => Step::HelloAfterReady,
                mark::CHALLENGE_SENT => Step::ChallengeSent,
                mark::CHALLENGE_RECEIVED => Step::ChallengeReceived,
                mark::HELLO_RETRY_ADVANCED => Step::HelloRetryAdvanced,
                mark::HELLO_RETRY_SENT => Step::HelloRetrySent,
                mark::HELLO_RETRY_DEFERRED => Step::HelloRetryDeferred,
                mark::HELLO_RETRY_REFUSED => Step::HelloRetryFailed,
                mark::LAN_SOLICIT_SENT => Step::LanSolicitSent,
                mark::LAN_SOLICIT_REFUSED => Step::LanSolicitFailed,
                mark::LAN_SOLICIT_CHALLENGE => Step::LanSolicitChallenge,
                _ => Step::Other,
            };
            if let Some(line) = marks.line(step, record.elapsed_ms) { event(&line); }
        }
    }

    /// One adapter tick in its own frame, then the snapshot SSC shows, counts and marks.
    #[inline(never)]
    fn tick(&mut self, utc: u64, now: u64, routing: &mut Routing) -> Result<Option<Box<Connected>>, End> {
        let room = self.room.as_mut().ok_or(End::Stopped)?;
        let mut fill = entropy;
        let ticked = room.tick(utc, now, &mut fill);
        // Confirmation may occur inside this tick. Observe its outcome before
        // draining marks to the card, never at the tick's earlier input time.
        let elapsed = now_ms().saturating_sub(self.accepted);
        Self::marks(room, &mut self.marks, &mut self.worked, &mut self.answered);
        let progress = room.progress();
        self.worked |= progress.first_ack_ms.is_some() || progress.peer_record_seen;
        // R641: a handoff that became ready on a tick that also ended the room wins over the
        // end, so it is taken before the tick's own status is looked at. R645: the routing
        // snapshot comes first, while the adapter still owns its table.
        if progress.handoff_ready { snapshot(routing, &mut self.cache, room, Some(utc)); }
        let handoff = room.take_handoff();
        if handoff.is_none() { ticked.map_err(|error| end_of(&error))?; }
        self.view = View {
            opened: true,
            first_ack_ms: progress.first_ack_ms.map(|ms| self.marks.at(ms)),
            first_close_ack_ms: progress.first_close_ack_ms.map(|ms| self.marks.at(ms)),
            peer_seen: progress.peer_record_seen,
            display: match room.code_display() {
                CodeDisplay::Inactive => state::Display::Inactive,
                CodeDisplay::Refreshing => state::Display::Refreshing,
                CodeDisplay::Current { code, remaining_seconds } => state::Display::Current(*code, remaining_seconds),
            },
        };
        let stats = room.publications();
        let (held, deferrals) = (room.stats().traversal_refusals, room.stats().send_deferrals);
        let tally = Tally::new(stats.acks, stats.published, held, progress.peer_record_seen, progress.symmetric_peer_seen, room.incompatible_frames());
        let availability = match room.availability(now) {
            Availability::Open => state::Room::Open,
            Availability::Full => state::Room::Full,
            Availability::Expired => state::Room::Expired,
            Availability::Closed => state::Room::Closed,
        };
        P2P.tally(tally);
        if self.host {
            self.screen = Shown::of(self.view.display);
            P2P.shown(self.screen);
        }
        if let Some(handoff) = handoff {
            let peer = handoff.authenticated.peer;
            // The adapter has retired its DHT work; dropping it here leaves the socket to the
            // room transport alone and frees the workspace now.
            self.room = None;
            P2P.connected(elapsed);
            event(&format!("p2p connected ms={elapsed} route={} send_deferrals={deferrals} {} rust_heap_peak_bytes={}",
                if peer.ip().is_private() { "lan" } else { "public" }, Tail(tally), super::heap::reading().1));
            return Ok(Some(Box::new(Connected {
                peer, password: *handoff.authenticated.room_password(), connect_ms: elapsed,
                replay: handoff.final_reply.map(Box::new),
            })));
        }
        if let Some(end) = state::ended(self.host, availability, progress.final_send_pending, progress.peer_record_seen, self.answered, self.worked) {
            return Err(end);
        }
        // The last empty DNS result can coincide with a reply. Let this tick take its
        // handoff first, then use what the DHT showed and the cache activity together (R645,
        // R662: a token or a peer record counts like an ACK, for the rest of the attempt).
        if self.exhausted && state::unreachable(self.seeded, self.lan.is_some(),
            self.worked, progress.cache_bootstrap_active) {
            return Err(End::DhtUnreachable);
        }
        let phase = State::of(self.host, &self.view);
        P2P.progress(phase);
        if self.phase != Some(phase) {
            self.phase = Some(phase);
            event(&format!("p2p phase={phase:?} ms={elapsed} {}", Tail(tally)));
        }
        Ok(None)
    }
}
