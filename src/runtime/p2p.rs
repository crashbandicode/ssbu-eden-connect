//! A room by code on the room worker: the DHT node, the EDP2 session and the room socket they
//! share with the room transport afterwards. Reached only inside a Local Wireless visit in Eden
//! mode; every datagram in or out passes the same visit check as the room transport. No game
//! hook calls in here. Log lines carry classes, counts and times only: never the code, an
//! address, a port, an id or a nonce.
use super::{event, local_scene, mode_provider::now_ms, normal_io, room_status, BoundUdp};
use crate::p2p::{
    code::{self, Code, Keys, Role},
    session::{scope, Connected, Dht, Lan, Publish, Scope, Session, Step},
    state::{End, State, Tally, Watch, P2P},
};
use eden_mainline_adapter::{event_kind, DatagramSocket, Rendezvous};
use skyline::libc;
use std::{
    ffi::CStr,
    io,
    net::{Ipv4Addr, SocketAddrV4},
    num::NonZeroU64,
    sync::Arc,
    thread::JoinHandle,
};

/// What the room transport lets through on this socket.
pub(super) enum Gate {
    /// An ordinary room.
    Open,
    /// The DHT node is the only reader: the room transport reads nothing.
    Rendezvous,
    /// Only the verified peer reaches the room transport. Its EDP2 PROBE is answered here
    /// while the responder lives, and never reaches the transport.
    Peer(SocketAddrV4, Option<Box<crate::p2p::session::Responder>>),
}

impl Gate {
    /// The second member is in: nothing answers a PROBE any more.
    pub(super) fn retire(&mut self) {
        if let Self::Peer(_, responder) = self { *responder = None; }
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

struct Wire<'a>(&'a mut Rendezvous, &'a [[u8; 20]]);

impl Dht for Wire<'_> {
    fn search(&mut self, id: [u8; 20], publish: Publish) {
        // One generation per id for the whole attempt, as the adapter asks.
        let generation = 1 + self.1.iter().position(|known| *known == id).unwrap_or(self.1.len()) as u64;
        match publish {
            Publish::No => { self.0.lookup(id, generation); }
            Publish::Implied => { self.0.announce(id, generation, None); }
            Publish::Port(port) => { self.0.announce(id, generation, Some(port)); }
        }
    }

    fn send(&mut self, to: SocketAddrV4, bytes: &[u8]) -> bool { self.0.send_raw(to, bytes).is_ok() }
}

const SEEDS: [(&CStr, u16); 4] = [
    (c"router.bittorrent.com", 6881), (c"dht.transmissionbt.com", 6881),
    (c"router.utorrent.com", 6881), (c"dht.libtorrent.org", 25401),
];

/// One outstanding SDK lookup across all visits. The worker, not the attempt, owns its
/// handle. Cancellation never joins a blocked call or leaves a helper running more names.
#[derive(Default)]
pub(super) struct Resolver(Option<JoinHandle<Vec<SocketAddrV4>>>);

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
            if scope(ip) == Scope::Public && !seeds.contains(&addr) { seeds.push(addr); }
        }
        libc::freeaddrinfo(found);
    }
    seeds
}

/// The console's address and netmask, when the SDK of this boot has the call. Worker only.
fn subnet() -> Option<Lan> {
    let own = room_status::lan_address()?;
    let address = super::dashboard_asset::symbol(c"_ZN2nn4nifm22GetCurrentIpConfigInfoEP7in_addrS2_S2_S2_S2_")?;
    let read = unsafe { std::mem::transmute::<usize, unsafe extern "C" fn(*mut u32, *mut u32, *mut u32, *mut u32, *mut u32) -> u32>(address) };
    let mut words = [0u32; 5];
    let [ip, mask, gateway, first, second] = &mut words;
    if unsafe { read(ip, mask, gateway, first, second) } != 0 { return None; }
    if Ipv4Addr::from(words[0].to_ne_bytes()) != own { return None; }
    Lan::usable(own, Ipv4Addr::from(words[1].to_ne_bytes()))
}

pub(super) enum Outcome { Running, Connected(Box<Connected>), Failed(End) }

pub(super) struct Attempt {
    visit: NonZeroU64,
    socket: Arc<BoundUdp>,
    rendezvous: Rendezvous,
    session: Session,
    ids: Vec<[u8; 20]>,
    next_seed: usize,
    seeded: bool,
    code: Code,
    started: u64,
    shown: Option<State>,
    watch: Watch,
}

/// The counts as the tail of a log line.
pub(super) struct Tail(pub(super) Tally);

impl std::fmt::Display for Tail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "acks={} published={} held={} peer_values={} peer_sym={}", self.0.acks, self.0.published, self.0.held, self.0.peer_values, self.0.peer_sym)
    }
}

impl Attempt {
    /// Derive the keys (about 4 MiB for well under a second, on this worker), bind the room
    /// socket and start the DHT node. `code` is the typed code of a guest; a host draws one.
    pub(super) fn start(role: Role, code: Option<Code>, visit: NonZeroU64) -> Result<Box<Self>, End> {
        let host = role == Role::Host;
        P2P.begin(host);
        let started = now_ms();
        let fail = |end: End| { P2P.ended(end); end };
        let word = || {
            let mut bytes = [0; 4];
            crate::entropy::fill(&mut bytes).ok().map(|_| u32::from_ne_bytes(bytes))
        };
        let code = code.or_else(|| code::generate(word)).ok_or_else(|| fail(End::Socket))?;
        let keys = Keys::try_derive(&code, code::PRODUCTION).ok_or_else(|| fail(End::Memory))?;
        let derive_ms = now_ms().saturating_sub(started);
        if !normal_io() || !local_scene::MODE.permits(Some(visit)) || (!host && crate::p2p::cancel::CANCEL.requested()) { return Err(fail(End::Cancelled)); }
        let mut nonce = [0; 16];
        crate::entropy::fill(&mut nonce).map_err(|_| fail(End::Socket))?;
        // The role's LAN port lets the peer's broadcast find us; any port serves the rest.
        let (socket, port) = match BoundUdp::bind_socket(keys.lan_port(role)) {
            Ok(socket) => (socket, "lan"),
            Err(_) => (BoundUdp::bind_socket(0).map_err(|_| fail(End::Socket))?, "os"),
        };
        let socket = Arc::new(socket);
        let bound = socket.bound_address().map_err(|_| fail(End::Socket))?.port();
        let on: i32 = 1;
        let broadcast = unsafe {
            libc::setsockopt(socket.0, libc::SOL_SOCKET, libc::SO_BROADCAST, (&on as *const i32).cast(), size_of::<i32>() as _)
        } == 0;
        let lan = subnet().filter(|_| broadcast);
        let shim = Shim(socket.clone(), visit);
        let rendezvous = (if lan.is_some() { Rendezvous::with_lan(shim, &[]) } else { Rendezvous::new(shim, &[]) })
            .map_err(|_| fail(End::Socket))?;
        let ids = [Role::Host, Role::Guest].into_iter()
            .flat_map(|role| [keys.id(role, false), keys.id(role, true), keys.lan_id(role, 0), keys.lan_id(role, 1), keys.lan_id(role, 2)])
            .collect();
        event(&format!("p2p start role={} lan={} port={port} derive_ms={derive_ms}",
            if host { "host" } else { "guest" }, if lan.is_some() { "on" } else { "off" }));
        let session = Session::new(role, keys, nonce, lan.map(|lan| (lan, bound)), now_ms());
        Ok(Box::new(Self { visit, socket, rendezvous, session, ids, next_seed: 0, seeded: false, code, started, shown: None, watch: Watch::new(host) }))
    }

    pub(super) fn visit(&self) -> NonZeroU64 { self.visit }
    /// The room socket, to hand to the room transport.
    pub(super) fn socket(&self) -> Arc<BoundUdp> { self.socket.clone() }
    /// For the host's screen only: the code, and whether a DHT node has acknowledged an
    /// announce of our own id, so that a guest can find this room. This code does not change,
    /// so it has no seconds left.
    pub(super) fn on_screen(&self) -> crate::p2p::state::Shown {
        crate::p2p::state::Shown::Code(self.code, self.watch.published(), None)
    }

    /// The counts now. Publication and held-back sends are the adapter's own figures for
    /// our ordinary and second id; nothing here is an address.
    fn tally(&mut self, now: u64) -> Tail {
        let (mut acks, mut published) = (0u32, 0u32);
        for at in self.watch.own() {
            // The generation is the one `Wire::search` gave this id.
            let stats = self.rendezvous.publication_stats(self.ids[at], at as u64 + 1);
            acks = acks.saturating_add(stats.acks);
            published = published.saturating_add(stats.published);
        }
        if self.watch.publication(acks, published, self.rendezvous.stats().traversal_refusals) {
            event(&format!("p2p published ms={}", now.saturating_sub(self.started)));
        }
        Tail(self.watch.tallied())
    }
    /// Feed each result into the live traversals before resolving the next name. No stale
    /// result can cross an attempt: index zero means this attempt never started a lookup.
    fn bootstrap(&mut self, resolver: &mut Resolver) {
        if self.next_seed > SEEDS.len() { return; }
        if resolver.0.as_ref().is_some_and(|thread| !thread.is_finished()) { return; }
        if let Some(thread) = resolver.0.take() {
            let seeds = thread.join().unwrap_or_default();
            if self.next_seed != 0 && !seeds.is_empty() {
                let ok = self.rendezvous.seed(&seeds).is_ok();
                self.seeded |= ok;
                event(&format!("p2p seeds count={} ok={ok}", seeds.len()));
            }
        }
        if let Some(&(name, port)) = SEEDS.get(self.next_seed) {
            let visit = self.visit;
            resolver.0 = std::thread::Builder::new().name("ssc-p2p-dns".into()).stack_size(32 * 1024).spawn(move || {
                if normal_io() && local_scene::MODE.permits(Some(visit)) { resolve(name, port) }
                else { Vec::new() }
            }).ok();
        } else {
            self.session.bootstrap_finished(self.seeded);
        }
        self.next_seed += 1;
    }

    /// One worker pass: at most 32 datagrams and 64 events, then the session's timers.
    pub(super) fn service(&mut self, resolver: &mut Resolver) -> Outcome {
        self.bootstrap(resolver);
        let now = now_ms();
        self.rendezvous.tick();
        for _ in 0..64 {
            let Some(found) = self.rendezvous.next_event() else { break };
            if found.kind == event_kind::PEERS && !found.values.is_empty() {
                if let Some(at) = found.target.and_then(|id| self.ids.iter().position(|known| known == id.as_bytes())) { self.watch.values(at); }
            }
            match (found.kind, found.address) {
                (event_kind::TOKEN | event_kind::ANNOUNCE_ACK, Some(_)) => self.session.node_answered(now),
                (event_kind::OBSERVED, Some(node)) => {
                    if let Some(seen) = found.observed { self.session.observed(now, node, seen); }
                }
                (event_kind::PEERS, Some(node)) => {
                    if let Some(target) = found.target { self.session.values(now, *node.ip(), target.as_bytes(), &found.values); }
                }
                (event_kind::RAW, Some(from)) => self.session.datagram(&mut Wire(&mut self.rendezvous, &self.ids), now, from, &found.bytes),
                _ => (),
            }
        }
        let step = self.session.tick(&mut Wire(&mut self.rendezvous, &self.ids), now);
        let counts = self.session.counts();
        let elapsed = now.saturating_sub(self.started);
        let tail = self.tally(now);
        P2P.tally(tail.0);
        match step {
            Step::Running(phase) => {
                let state = State::from(phase);
                P2P.progress(state, self.session.nat_class(), counts.nodes, counts.pending + counts.active + counts.windows);
                if self.shown != Some(state) {
                    self.shown = Some(state);
                    event(&format!("p2p phase={state:?} ms={elapsed} nat={} nodes={} candidates={} {tail}",
                        self.session.nat_class(), counts.nodes, counts.pending + counts.active + counts.windows));
                }
                Outcome::Running
            }
            Step::Connected(done) => {
                P2P.connected(done.connect_ms);
                let stats = self.rendezvous.stats();
                event(&format!("p2p connected ms={} route={} nat={} nodes={} dropped_events={} dropped_raw={} send_deferrals={} {tail} rust_heap_peak_bytes={}",
                    done.connect_ms, if done.peer.ip().is_private() { "lan" } else { "public" }, self.session.nat_class(), counts.nodes,
                    stats.dropped_events, stats.dropped_raw, stats.send_deferrals, super::heap::reading().1));
                Outcome::Connected(done)
            }
            Step::Failed(cause) => {
                let end = End::from(cause);
                P2P.ended(end);
                event(&format!("p2p ended cause={} ms={elapsed} nat={} nodes={} heard={} {tail} rust_heap_peak_bytes={}", end.token(), self.session.nat_class(), counts.nodes, counts.heard, super::heap::reading().1));
                Outcome::Failed(end)
            }
        }
    }
}
