use crate::common::{
    AnnouncePeerRequestArguments, GetPeersRequestArguments, Message, MessageType, PutRequest,
    PutRequestSpecific, RequestSpecific, RequestTypeSpecific, ResponseSpecific,
};
use crate::{Id, Node};
use std::cmp::Reverse;
use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::{Duration, Instant};

use super::{config::Config, GetRequestSpecific, Rpc};

/// Transport owned by the caller's room loop.
pub struct EdenRpc {
    rpc: Rpc,
    traversal_refusals: u32,
    rate_ready: HashMap<Ipv4Addr, Instant>,
    last_priority: HashMap<Ipv4Addr, Instant>,
    routing_cache: Option<Box<RoutingCache>>,
}

struct RoutingCache {
    startup_target: Id,
    startup_dispatched: bool,
    had_blob: bool,
    hints: Vec<SavedContact>,
    seen: Vec<CheckedContact>,
}

struct SavedContact {
    id: Id,
    address: SocketAddrV4,
    seen: u64,
    misses: u8,
    probed: bool,
    outstanding: Option<u32>,
}

struct CheckedContact {
    id: Id,
    address: SocketAddrV4,
    seen: Instant,
    from_cache: bool,
}

const CACHE_CONTACTS_MAX: usize = 48;
const MATCHED_CONTACTS_MAX: usize = 96;

impl RoutingCache {
    fn record(&mut self, id: Id, address: SocketAddrV4, from_cache: bool) {
        let mut from_cache = from_cache;
        self.seen.retain(|old| {
            if old.address == address && old.id == id {
                from_cache |= old.from_cache;
            }
            old.address != address && old.id != id
        });
        if self.seen.len() == MATCHED_CONTACTS_MAX {
            self.seen.remove(0);
        }
        self.seen.push(CheckedContact { id, address, seen: crate::eden_now(), from_cache });
    }
}

/// One accepted datagram from the directly owned socket.
pub enum EdenPacket {
    /// An EDP2-shaped datagram. The caller authenticates its contents.
    Raw(SocketAddrV4, Vec<u8>),
    /// A response that matched a live KRPC transaction and destination.
    Reply(EdenReply),
}

impl std::fmt::Debug for EdenPacket {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self { Self::Raw(..) => "EDP2", Self::Reply(_) => "KRPC reply" })
    }
}

/// Match metadata and bounded peer values for an accepted response.
pub struct EdenReply {
    /// The issuer endpoint matched against the outgoing destination.
    pub from: SocketAddrV4,
    /// The issuer node identity carried by the reply.
    pub author: Option<Id>,
    /// The local public endpoint as reported by this issuer.
    pub observed: Option<SocketAddrV4>,
    /// The matched native KRPC transaction.
    pub transaction: u32,
    /// The originating get_peers target, when applicable.
    pub target: Option<Id>,
    /// True for a successful peer response, including an empty reply.
    pub peer_response: bool,
    /// True when the request was sent by the iterative peer traversal.
    pub traversal: bool,
    /// The monotonic send time of the original request.
    pub sent_at: Instant,
    /// A write token received via the matched get_peers request.
    pub token: Option<Vec<u8>>,
    /// Bounded peer endpoint values carried by a matched get_peers reply.
    pub values: Vec<SocketAddrV4>,
    /// True for the response shape used by an announce success.
    pub acknowledgement: bool,
    /// True for a matched KRPC error.
    pub error: bool,
}

impl EdenReply {
    pub(super) fn new(
        from: SocketAddrV4,
        message: &Message,
        target: Option<Id>,
        sent_at: Instant,
    ) -> Self {
        let eligible = target.is_some() && !message.read_only && matches!(
            &message.message_type,
            MessageType::Response(ResponseSpecific::GetPeers(_) | ResponseSpecific::NoValues(_))
        );
        let token = if eligible {
            message.get_token().and_then(|(_, token)|
                (!token.is_empty() && token.len() < 40).then(|| token.to_vec()))
        } else {
            None
        };
        let mut values = Vec::new();
        if eligible {
            if let MessageType::Response(ResponseSpecific::GetPeers(response)) = &message.message_type {
                values.extend(response.values.iter().copied().take(64));
            }
        }
        Self {
            from,
            author: message.get_author_id(),
            observed: if message.read_only { None } else { message.requester_ip },
            transaction: message.transaction_id,
            target,
            peer_response: eligible,
            traversal: false,
            sent_at,
            token,
            values,
            acknowledgement: !message.read_only &&
                matches!(&message.message_type, MessageType::Response(ResponseSpecific::Ping(_))),
            error: matches!(&message.message_type, MessageType::Error(_)),
        }
    }
}

/// Check the protocol shape of one bounded KRPC datagram. Reply correlation
/// is performed by RPC state when the packet is serviced.
pub fn is_krpc_datagram(bytes: &[u8]) -> bool {
    bytes.len() <= 2048 && crate::common::Message::from_bytes(bytes).is_ok()
}

pub(super) fn edp2_shape(bytes: &[u8]) -> bool {
    matches!(bytes, [b'E', b'D', b'P', b'2', 1, 1, ..] if bytes.len() == 40)
        || matches!(bytes, [b'E', b'D', b'P', b'2', 1, 2, ..] if bytes.len() == 56)
}

/// Length of a version 3 room handshake datagram.
pub const EDEN_V3_PACKET_LEN: usize = 136;

// Check lengths before the dispatcher copies a datagram. Admission state
// validates the inner frames, route scope and authentication.
fn admission_relay_shape(bytes: &[u8]) -> bool {
    const OVERHEAD: usize = 48 + 16;
    const TRANSPORT_MAX: usize = 1_024 + 56;
    let [b'E', b'D', b'R', b'A', 1, kind, 0, 0, ..] = bytes else { return false };
    let Some(body_len) = bytes.len().checked_sub(OVERHEAD) else { return false };
    match kind {
        1 | 3 => body_len == EDEN_V3_PACKET_LEN,
        2 => body_len == 0,
        4 => matches!(body_len, 99 | EDEN_V3_PACKET_LEN)
            || (body_len == 123 && bytes[48..].starts_with(b"EDVD\x01\0\0\0"))
            // DESIGN-paths §12: a resumed seat's sealed grant (magic, counter, the lane's term, tag).
            || (body_len == 36 && bytes[48..].starts_with(b"SEG1")),
        // Ruling 1407: a Selector names the id asked for and the creator's endpoint.
        6 => body_len == 26,
        // DESIGN-paths §4a: a held seat's ReturnedResume carries its 52-byte resume proof; through a
        // member it first asks for the cookie with an empty body (§12).
        7 => body_len == 52 || body_len == 0,
        5 => (1..=TRANSPORT_MAX).contains(&body_len),
        _ => false,
    }
}

fn volunteer_ticket_shape(bytes: &[u8]) -> bool {
    let [b'E', b'D', b'V', b'T', 1, kind, 0, 0, ..] = bytes else { return false };
    match kind {
        1 | 2 => bytes.len() == 64,
        3 => bytes.len() == 97,
        4 => bytes.len() == 81,
        22 => bytes.len() == 92,
        23 => (69..=204).contains(&bytes.len()),
        24 => bytes.len() == 148,
        // 27: a full room keeps a registration for its members' resumes (DESIGN-paths §4a, Ruling b').
        25..=27 => bytes.len() == 48,
        // 28: a helper's Knock (Ruling 1405): header only, opens its own router, every receiver drops it.
        28 => bytes.len() == 64,
        _ => false,
    }
}

pub(super) fn outbound_room_shape(bytes: &[u8]) -> bool {
    edp2_shape(bytes)
        || matches!(bytes, [b'E', b'D', b'P', b'3', 6, 1..=7, ..]
            if bytes.len() == EDEN_V3_PACKET_LEN)
        || matches!(bytes, [b'E', b'D', b'M', b'C', 6, 1 | 2, 0, 3 | 7, ..]
            if bytes.len() == 99)
        || admission_relay_shape(bytes)
        || volunteer_ticket_shape(bytes)
        || seat_path_shape(bytes)
}

/// A seat's own sealed path (the adapter's seat_path.rs, DESIGN-paths.md §2/§12): a sealed
/// datagram (header 36 + kind 1 + payload 0..=1080 + tag 16), its cookie reply (28) or challenge (36).
fn seat_path_shape(bytes: &[u8]) -> bool {
    match bytes {
        [b'S', b'E', b'A', b'1', ..] => (53..=36 + 1 + 1_080 + 16).contains(&bytes.len()),
        [b'S', b'E', b'C', b'1', ..] => bytes.len() == 28,
        [b'S', b'E', b'H', b'1', ..] => bytes.len() == 36,
        _ => false,
    }
}

// The previous guest sees this exact unicast-only marker as a version
// mismatch. No old Hello, Ready or handshake reply is sent by this version.
pub(super) fn room_update_shape(bytes: &[u8]) -> bool {
    bytes.len() == EDEN_V3_PACKET_LEN && bytes.starts_with(b"EDP3\x03\x02")
        && bytes[30..].iter().all(|&byte| byte == 0)
}

/// Recognize the same bounded protocol envelopes as the socket dispatcher.
pub fn is_room_datagram(bytes: &[u8]) -> bool {
    room_packet_shape(bytes)
}

pub(super) fn room_packet_shape(bytes: &[u8]) -> bool {
    outbound_room_shape(bytes)
        || matches!(bytes, [b'E', b'D', b'P', b'3', 1, 1..=7, ..] if bytes.len() == 128)
        || matches!(bytes, [b'E', b'D', b'P', b'3', 2..=5, 1..=7, ..]
            if bytes.len() == EDEN_V3_PACKET_LEN)
}

pub(super) fn discovery_shape(bytes: &[u8]) -> bool {
    edp2_shape(bytes)
        || (bytes.starts_with(b"EDP3") && outbound_room_shape(bytes) && matches!(bytes[5], 1 | 7))
}

#[cfg(test)]
#[test]
fn current_admission_control_accepts_both_policies_without_broadcast() {
    let mut data = [0u8; 99];
    data[..5].copy_from_slice(b"EDMC\x06");
    data[5] = 1;
    for capabilities in [3, 7] {
        data[7] = capabilities;
        assert!(outbound_room_shape(&data) && room_packet_shape(&data));
        assert!(!discovery_shape(&data));
    }
    data[7] = 11;
    assert!(!room_packet_shape(&data));
}

#[cfg(test)]
#[test]
fn only_current_direct_hello_and_ready_can_broadcast() {
    let mut data = [0u8; EDEN_V3_PACKET_LEN];
    data[..5].copy_from_slice(b"EDP3\x06");
    for kind in 1..=7 {
        data[5] = kind;
        assert!(room_packet_shape(&data) && outbound_room_shape(&data));
        assert_eq!(discovery_shape(&data), matches!(kind, 1 | 7));
    }
    assert!(!room_packet_shape(&data[..128]));
    for (rev, len) in [(1, 128), (2, EDEN_V3_PACKET_LEN), (3, EDEN_V3_PACKET_LEN), (4, EDEN_V3_PACKET_LEN), (5, EDEN_V3_PACKET_LEN)] {
        data[4] = rev;
        assert!(room_packet_shape(&data[..len]));
        assert!(!outbound_room_shape(&data[..len]));
        assert!(!discovery_shape(&data[..len]));
    }
}

#[cfg(test)]
#[test]
fn admission_relay_envelopes_are_bounded_and_unicast_only() {
    let mut data = [0u8; 1145];
    data[..5].copy_from_slice(b"EDRA\x01");
    for (kind, lengths) in [(1, &[200][..]), (2, &[64][..]), (3, &[200][..]), (4, &[163, 200][..]), (5, &[65, 1144][..])] {
        data[5] = kind;
        for &len in lengths {
            assert!(room_packet_shape(&data[..len]) && outbound_room_shape(&data[..len]));
            assert!(!discovery_shape(&data[..len]));
        }
    }
    assert!(!room_packet_shape(&data[..64]));
    assert!(!room_packet_shape(&data));
    data[6] = 1;
    assert!(!room_packet_shape(&data[..1144]));
}

/// Outcome of one nonblocking receive on a shared socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DatagramRead {
    /// No datagram was ready.
    Empty,
    /// A datagram was consumed without delivering its contents.
    Discarded,
    /// The source endpoint and the number of bytes written to the buffer.
    Packet(SocketAddrV4, usize),
}

/// The caller owns and configures the IPv4 UDP socket. All I/O must be
/// nonblocking and use the same bound endpoint throughout a rendezvous.
/// A transport retains all of the caller's network and visit admission checks.
pub trait DatagramSocket: std::fmt::Debug + Send {
    /// Return the actual socket binding, including its assigned port.
    fn local_addr(&self) -> io::Result<SocketAddrV4>;

    /// Send a complete datagram. Return WouldBlock if no bytes were sent.
    fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()>;

    /// Send with this many hops to live, for this one datagram: it opens the caller's own router
    /// and dies before the peer's. A socket that cannot do that sends nothing.
    fn send_short(&mut self, _bytes: &[u8], _to: SocketAddrV4, _hops: u32) -> std::io::Result<()> { Ok(()) }

    /// Whether `send_short` really sends with so few hops here.
    fn can_send_short(&mut self, _hops: u32) -> bool { false }

    /// Send from another port of the same interface, one for each destination, opened with the first call and connected
    /// to it (`AsidePorts`). A router that is spoken to from there learns nothing about this socket's own port. `hops`:
    /// as for `send_short`; a caller that cannot do that sends nothing and says `Unsupported`.
    fn send_aside(&mut self, _bytes: &[u8], _to: SocketAddrV4, _hops: Option<u32>) -> io::Result<()> { Err(io::ErrorKind::Unsupported.into()) }

    /// What came back to those ports. `ConnectionRefused` once for a destination that reported an unreachable port.
    fn recv_aside(&mut self, _bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> { Ok(None) }

    /// Those ports are not needed any more.
    fn close_aside(&mut self) {}

    /// Read one datagram into the supplied buffer or return None if empty.
    fn recv_from(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>>;

    /// Consume at most one datagram. A reader that filters packets reports
    /// each consumed packet as Discarded so the worker can charge its budget
    /// and continue reading while the socket still has data.
    fn read_datagram(&mut self, bytes: &mut [u8]) -> io::Result<DatagramRead> {
        Ok(match self.recv_from(bytes)? {
            Some((from, count)) => DatagramRead::Packet(from, count),
            None => DatagramRead::Empty,
        })
    }
}

/// The ports for `DatagramSocket::send_aside` over the system's own sockets.
#[derive(Debug, Default)]
pub struct AsidePorts(Vec<(SocketAddrV4, std::net::UdpSocket)>);

impl AsidePorts {
    /// `own`: the interface to send from.
    pub fn send(&mut self, own: std::net::Ipv4Addr, bytes: &[u8], to: SocketAddrV4, hops: Option<u32>) -> io::Result<()> {
        let index = match self.0.iter().position(|(peer, _)| *peer == to) {
            Some(index) => index,
            None => {
                let socket = std::net::UdpSocket::bind(SocketAddrV4::new(own, 0))?;
                socket.set_nonblocking(true)?;
                // Only a connected socket is told that the port is unreachable.
                socket.connect(to)?;
                self.0.push((to, socket));
                self.0.len() - 1
            }
        };
        let socket = &self.0[index].1;
        // These sockets have no other use: the limit stays until the next call.
        if let Some(hops) = hops { socket.set_ttl(hops)?; }
        socket.send(bytes).map(|_| ())
    }

    /// What came back to any of them. `ConnectionRefused`: its destination reported an unreachable port.
    pub fn recv(&mut self, bytes: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        for (peer, socket) in &self.0 {
            match socket.recv(bytes) {
                Ok(count) => return Ok(Some((*peer, count))),
                // Windows calls it a reset.
                Err(error) if matches!(error.kind(), io::ErrorKind::ConnectionRefused | io::ErrorKind::ConnectionReset) => {
                    return Err(io::ErrorKind::ConnectionRefused.into());
                }
                Err(_) => {}
            }
        }
        Ok(None)
    }

    /// Close them all.
    pub fn close(&mut self) { self.0.clear(); }
}

impl EdenRpc {
    /// Use an already bound IPv4 socket and numeric bootstrap contacts.
    pub fn with_datagram(
        socket: Box<dyn DatagramSocket>,
        bootstrap: Vec<SocketAddrV4>,
        lan: bool,
    ) -> io::Result<Self> {
        let config = Config::default();
        let socket = super::KrpcSocket::with_datagram(&config, socket)?;
        let mut rpc = Rpc::with_socket(config, socket, bootstrap);
        rpc.socket.enable_eden(lan)?;
        Ok(Self {
            rpc, traversal_refusals: 0, rate_ready: HashMap::new(), last_priority: HashMap::new(),
            routing_cache: None,
        })
    }

    /// Room datagrams may go to private addresses from now on.
    pub fn allow_lan(&mut self) -> io::Result<()> {
        self.rpc.socket.enable_eden(true)
    }

    /// Bootstrap addresses are supplied by the caller after DNS resolution.
    pub fn new(bind: SocketAddrV4, bootstrap: Vec<SocketAddrV4>, lan: bool) -> io::Result<Self> {
        let mut rpc = Rpc::new(Config {
            bind_address: Some(*bind.ip()),
            port: Some(bind.port()),
            bootstrap: Some(bootstrap),
            ..Default::default()
        })?;
        rpc.socket.enable_eden(lan)?;
        Ok(Self {
            rpc, traversal_refusals: 0, rate_ready: HashMap::new(), last_priority: HashMap::new(),
            routing_cache: None,
        })
    }

    /// Return the actual local UDP binding.
    pub fn local_addr(&self) -> SocketAddrV4 {
        self.rpc.local_addr()
    }

    /// Stop DHT I/O and return the original bound native socket, if owned.
    #[cfg(not(target_os = "switch"))]
    pub fn handoff_native_socket(
        &mut self, wrap: impl FnOnce(std::net::UdpSocket) -> Box<dyn crate::DatagramSocket>,
    ) -> std::io::Result<std::net::UdpSocket> {
        self.rpc.socket.handoff_native(wrap)
    }

    #[cfg(not(target_os = "switch"))]
    /// Take ownership of the original native socket and retire this node.
    pub fn into_native_socket(self) -> Option<std::net::UdpSocket> {
        self.rpc.socket.into_native()
    }

    /// Return the aggregate observation maintained by Mainline.
    pub fn public_address(&self) -> Option<SocketAddrV4> {
        self.rpc.public_address()
    }

    /// Stage bounded saved contacts for the current main traversal only.
    /// They remain hints until validated by an ordinary matched response.
    pub fn routing_start(
        &mut self, startup_target: Id, hints: Vec<(Id, SocketAddrV4, u64, u8)>, had_blob: bool,
    ) {
        let mut hints: Vec<_> = hints.into_iter().take(CACHE_CONTACTS_MAX)
            .map(|(id, address, seen, misses)| SavedContact {
                id, address, seen, misses, probed: false, outstanding: None,
            })
            .collect();
        hints.sort_unstable_by_key(|hint| (hint.misses, Reverse(hint.seen), hint.id.xor(&startup_target)));
        self.routing_cache = Some(Box::new(RoutingCache {
            startup_target, startup_dispatched: false, had_blob, hints, seen: Vec::new(),
        }));
    }

    #[doc(hidden)]
    #[cfg(feature = "eden-test-clock")]
    pub fn fixture_request_time(&mut self, now: Instant) {
        self.rpc.socket.fixture_request_time(now);
    }

    /// Report whether DNS failure alone would prematurely end cached startup.
    pub fn cache_bootstrap_active(&self) -> bool {
        self.routing_cache.as_ref().is_some_and(|cache| {
            (!cache.startup_dispatched && !cache.hints.is_empty())
                || self.rpc.iterative_queries.get(&cache.startup_target)
                .is_some_and(|query| query.eden_cache_active(&self.rpc.socket))
                || cache.seen.iter().any(|contact| contact.from_cache && self.is_current(contact))
        })
    }

    fn is_current(&self, contact: &CheckedContact) -> bool {
        self.rpc.routing_table().nodes().any(|node| {
            node.address() == contact.address && *node.id() == contact.id && !node.is_stale()
        })
    }

    /// Contacts with positive matched-response provenance, most recent first.
    /// A valid reply with peer values need not enter the Mainline routing table.
    pub fn routing_contacts(&self) -> impl Iterator<Item = (Id, SocketAddrV4, Instant)> + '_ {
        self.routing_cache.iter().flat_map(|cache| cache.seen.iter().rev())
            .map(|contact| (contact.id, contact.address, contact.seen))
    }

    /// Previous contacts still plausible after this attempt, newest first.
    /// A cache probe stays live on the socket when its traversal is cancelled.
    pub fn retained_contacts(&self) -> impl Iterator<Item = (Id, SocketAddrV4, u64, u8)> + '_ {
        self.routing_cache.iter().flat_map(|cache| &cache.hints).map(|hint| {
            let missed = hint.outstanding.is_some_and(|tid| !self.rpc.socket.inflight(tid));
            (hint.id, hint.address, hint.seen, hint.misses.saturating_add(u8::from(missed)))
        })
    }

    /// Whether export must replace a previously read blob, even with zero contacts.
    pub fn replaces_routing_blob(&self) -> bool {
        self.routing_cache.as_ref().is_some_and(|cache| cache.had_blob)
    }

    /// Start a traversal unless one is already collecting this target.
    pub fn get_peers(&mut self, target: Id) -> bool {
        let cache = self.routing_cache.as_mut().filter(|cache|
            cache.startup_target == target && cache.hints.iter().any(|hint| !hint.probed)
        );
        if self.rpc.iterative_queries.contains_key(&target)
            || (cache.is_none() && self.rpc.bootstrap.is_empty() && self.rpc.routing_table().size() == 0)
        {
            return false;
        }
        self.rpc.get(GetRequestSpecific::GetPeers(GetPeersRequestArguments { info_hash: target }), None);
        if let Some(cache) = cache {
            cache.startup_dispatched = true;
            // A completed live traversal can leave unsent hints behind. The
            // same no-value recovery may pick those up without re-probing
            // earlier hints or holding completion on stale work.
            let hints = cache.hints.iter().filter(|hint| !hint.probed).map(|hint| hint.address);
            if let Some(query) = self.rpc.iterative_queries.get_mut(&target) {
                query.queue_cache(hints.collect());
            }
        }
        true
    }

    /// Replace one overdue get_peers within the original traversal. Caller
    /// supplies nearest eligible responders and enforces the room retry budget.
    pub fn retry_token(&mut self, target: Id, alternatives: &[SocketAddrV4], now: Instant) -> bool {
        self.rpc.iterative_queries.get_mut(&target).is_some_and(|query| {
            query.retry_token(&mut self.rpc.socket, alternatives, now)
        })
    }

    /// Whether a GetPeers traversal for this target is still running.
    pub fn has_traversal(&self, target: Id) -> bool {
        self.rpc.iterative_queries.contains_key(&target)
    }

    /// Advance eligible traversal work after draining replies. A startup main
    /// visit learned from a real reply can overtake once per destination window.
    /// Everything else uses first-round priority and FIFO within each class.
    pub fn advance_traversals(&mut self, main: Option<Id>, paused: &[Id], secondary: &[Id]) {
        self.dispatch_visits(main, paused, secondary, false, None);
    }

    /// Dispatch only the preview's preferred visit per destination IP,
    /// sharing the main traversal's rolling overtake and wire limits.
    pub fn advance_preview(&mut self, target: Id) {
        self.dispatch_visits(Some(target), &[], &[], true, None);
    }

    /// Ruling 1407: let outside replies report this worker's address (a volunteer has no room traffic).
    pub fn set_outside_votes(&mut self, enabled: bool) {
        self.rpc.socket.set_outside_votes(enabled);
    }

    /// Mark the origin of requests so optional work neither consumes ordinary
    /// reserved turns nor contributes an observation to public mapping.
    pub fn set_outside(&mut self, target: Id, enabled: bool) {
        self.rpc.socket.set_outside(target, enabled);
    }

    /// Searches for where a room is announced: they go on when the other searches of this minute are spent.
    pub fn set_room_searches(&mut self, targets: Vec<Id>) { self.rpc.socket.set_room_searches(targets); }

    /// Give outside targets a turn only after all ordinary work was offered.
    pub fn advance_outside_traversals(&mut self, outside: &[Id]) {
        if !outside.is_empty() {
            self.dispatch_visits(None, &[], &[], false, Some(outside));
        }
    }

    fn dispatch_visits(&mut self, main: Option<Id>, paused: &[Id], secondary: &[Id],
                       preview: bool, outside: Option<&[Id]>) {
        let socket = &mut self.rpc.socket;
        let queries = &mut self.rpc.iterative_queries;
        let now = crate::eden_now();
        let window = Duration::from_secs(1);
        self.rate_ready.retain(|_, ready| *ready > now);
        self.last_priority.retain(|_, sent| now.duration_since(*sent) < window);

        let mut waiting = Vec::new();
        let mut priority = HashMap::new();
        for (&target, query) in queries.iter_mut() {
            if paused.contains(&target) || (preview && Some(target) != main)
                || outside.is_some_and(|ids| !ids.contains(&target))
            {
                continue;
            }
            query.queue_closest(socket, false);
            for &visit in query.eden_waiting() {
                if Some(target) == main && (preview || !visit.first_round)
                    && !self.last_priority.contains_key(visit.address.ip())
                    && (preview || query.eden_is_ranked(visit.address))
                {
                    priority.entry(*visit.address.ip()).or_insert(visit.order);
                }
                waiting.push((target, visit));
            }
        }
        let preferred = |visit: &super::iterative_query::EdenVisit| {
            priority.get(visit.address.ip()) == Some(&visit.order)
        };
        waiting.sort_unstable_by_key(|(target, visit)| {
            (!preferred(visit), secondary.contains(target), !visit.first_round, visit.order)
        });
        let mut blocked = HashSet::new();
        let mut spent = false;
        for (target, visit) in waiting {
            if spent && !socket.room_search(target) { continue; }
            if preview && !preferred(&visit) { continue; }
            let ip = *visit.address.ip();
            if blocked.contains(&ip) || self.rate_ready.contains_key(&ip) {
                continue;
            }
            let Some(query) = queries.get_mut(&target) else { continue; };
            match query.send_eden_visit(socket, visit) {
                super::iterative_query::EdenDispatch::Deferred => {
                    self.traversal_refusals = self.traversal_refusals.saturating_add(1);
                    if !spent && !socket.room_search(target) && socket.minute_spent() {
                        spent = true;
                        continue;
                    }
                    if !spent && socket.eden_global_limit() { break; }
                    if let Some(ready) = socket.eden_rate_ready_at(visit.address, crate::eden_now()) {
                        self.rate_ready.insert(ip, ready);
                    }
                    blocked.insert(ip);
                }
                super::iterative_query::EdenDispatch::Sent => {
                    if preferred(&visit) {
                        self.last_priority.insert(ip, crate::eden_now());
                    }
                    if let Some(cache) = self.routing_cache.as_mut().filter(|cache| cache.startup_target == target) {
                        if let Some(hint) = cache.hints.iter_mut().find(|hint| hint.address == visit.address) {
                            // A seed or live referral can do the first visit.
                            // Keep its lifecycle ordinary, including early retry.
                            hint.probed = true;
                        }
                    }
                }
                super::iterative_query::EdenDispatch::Rejected => {}
            }
        }
        if !preview && outside.is_none() {
            if let Some(cache) = &mut self.routing_cache {
                let target = cache.startup_target;
                if !paused.contains(&target) {
                    if let Some(query) = queries.get_mut(&target) {
                        let mut occupied: HashSet<_> = cache.hints.iter()
                            .filter(|hint| hint.outstanding.is_some_and(|tid| socket.inflight(tid)))
                            .map(|hint| *hint.address.ip())
                            .collect();
                        let refused = query.send_cache(socket, &mut occupied, |address, tid| {
                            if let Some(hint) = cache.hints.iter_mut().find(|hint| hint.address == address) {
                                debug_assert!(!hint.probed);
                                hint.probed = true;
                                hint.outstanding = Some(tid);
                            }
                        });
                        self.traversal_refusals = self.traversal_refusals.saturating_add(refused);
                    }
                }
            }
        }
    }

    /// Cumulative traversal dispatch attempts that returned WouldBlock.
    pub fn traversal_refusals(&self) -> u32 {
        self.traversal_refusals
    }

    /// Whether a pending or unanswered visit may still improve the current replicas.
    pub fn traversal_settle_blocked(&self, target: Id, farthest: Id) -> bool {
        self.rpc.iterative_queries.get(&target)
            .is_some_and(|query| query.eden_settle_blocked(&self.rpc.socket, farthest))
    }

    /// Borrow the traversal's referral order, including any repeated IDs
    /// across the secure and ordinary partitions. No transport side effects.
    pub fn traversal_referrals(&self, target: Id) -> Option<impl Iterator<Item = Id> + Clone + '_> {
        self.rpc.iterative_queries.get(&target).map(|query| {
            query.closest().nodes().iter().map(|node| *node.id())
        })
    }

    /// Retire a traversal for the given target.
    pub fn cancel(&mut self, target: Id) {
        if self.rpc.iterative_queries.get(&target).is_some_and(|query|
            matches!(query.request.request_type, RequestTypeSpecific::GetPeers(_)))
        {
            self.rpc.iterative_queries.remove(&target);
        }
    }

    /// Seed existing traversals as well as future ones.
    pub fn add_bootstrap(&mut self, contacts: &[SocketAddrV4]) -> Option<Id> {
        let first_numeric_bootstrap = self.rpc.bootstrap.is_empty();
        let mut seeds = self.rpc.bootstrap.to_vec();
        for contact in contacts {
            if seeds.len() >= 64 { break; }
            if !seeds.contains(contact) {
                seeds.push(*contact);
                for query in self.rpc.iterative_queries.values_mut() {
                    query.visit_seed(&mut self.rpc.socket, *contact);
                }
            }
        }
        self.rpc.bootstrap = seeds.into_boxed_slice();
        // If hints expired before the async resolver responded, the first
        // numeric contact is new evidence, not a no-value recovery round.
        self.routing_cache.as_ref().filter(|cache| {
            first_numeric_bootstrap && !self.rpc.bootstrap.is_empty()
                && cache.startup_dispatched && !self.has_traversal(cache.startup_target)
        }).map(|cache| cache.startup_target)
    }

    /// Send a get_peers request to a single issuer.
    pub fn direct_get_peers(&mut self, address: SocketAddrV4, target: Id) -> io::Result<u32> {
        let (transaction, result) = self.rpc.socket.try_request(address, RequestSpecific {
            requester_id: *self.rpc.id(),
            request_type: RequestTypeSpecific::GetPeers(GetPeersRequestArguments { info_hash: target }),
        });
        result.map(|()| transaction)
    }

    /// Next slot determined by the shared rolling KRPC limits, if rate-limited.
    pub fn rate_ready_at(&self, address: SocketAddrV4, now: Instant) -> Option<Instant> {
        self.rpc.socket.eden_rate_ready_at(address, now)
    }

    /// Send an accelerated get_peers if no other request to the endpoint is outstanding.
    pub fn fast_get_peers(&mut self, address: SocketAddrV4, target: Id) -> io::Result<u32> {
        let (transaction, result) = self.rpc.socket.try_fast_get_peers(address, RequestSpecific {
            requester_id: *self.rpc.id(),
            request_type: RequestTypeSpecific::GetPeers(GetPeersRequestArguments { info_hash: target }),
        });
        result.map(|()| transaction)
    }

    /// Send a standard BEP 5 publication to the issuer of the supplied token.
    pub fn announce(
        &mut self,
        address: SocketAddrV4,
        target: Id,
        port: Option<u16>,
        token: Box<[u8]>,
    ) -> io::Result<u32> {
        let (transaction, result) = self.rpc.socket.try_request(address, RequestSpecific {
            requester_id: *self.rpc.id(),
            request_type: RequestTypeSpecific::Put(PutRequest {
                token,
                put_request_type: PutRequestSpecific::AnnouncePeer(AnnouncePeerRequestArguments {
                    info_hash: target,
                    port: port.unwrap_or(0),
                    implied_port: port.is_none().then_some(true),
                }),
            }),
        });
        result.map(|()| transaction)
    }

    /// Transmit one EDP2 datagram through the selected binding.
    pub fn send_raw(&mut self, address: SocketAddrV4, data: &[u8]) -> io::Result<()> {
        self.rpc.socket.send_room_packet(address, data)
    }

    /// Send a room datagram that dies after this many routers.
    pub fn send_opening(&mut self, address: SocketAddrV4, data: &[u8], hops: u32) -> io::Result<()> {
        self.rpc.socket.send_room_opening(address, data, hops)
    }

    /// Whether this socket takes a hop limit for one datagram.
    pub fn can_send_short(&mut self, hops: u32) -> bool {
        self.rpc.socket.can_send_short(hops)
    }

    /// One room datagram from another port.
    pub fn send_aside(&mut self, address: SocketAddrV4, data: &[u8], hops: Option<u32>) -> io::Result<()> {
        self.rpc.socket.send_room_aside(address, data, hops)
    }

    /// One datagram that came back there; an error when the other side's router reported an unreachable port.
    pub fn recv_aside(&mut self) -> io::Result<Option<(SocketAddrV4, Vec<u8>)>> { self.rpc.socket.recv_aside() }

    /// Close those ports.
    pub fn close_aside(&mut self) { self.rpc.socket.close_aside(); }

    /// Run one nonblocking RPC tick and return whether a datagram was read.
    pub fn poll(&mut self) -> (bool, Option<EdenPacket>) {
        self.rpc.tick();
        let (received, mut packet) = self.rpc.socket.take_eden_packet();
        if let Some(EdenPacket::Reply(reply)) = &mut packet {
            let query = reply.target.and_then(|target| self.rpc.iterative_queries.get(&target));
            reply.traversal = query.is_some_and(|query| query.is_inflight_query_request(reply.transaction));
            let from_cache = query.is_some_and(|query| query.eden_from_cache(reply.transaction));
            if let Some(cache) = &mut self.routing_cache {
                if let Some(hint) = cache.hints.iter_mut().find(|hint| {
                    hint.address == reply.from && hint.outstanding == Some(reply.transaction)
                }) {
                    // A matched error or an invalid identity is not a renewal,
                    // but it also does not establish an unanswered probe.
                    hint.outstanding = None;
                }
                let validated = reply.author.filter(|id| id.is_valid_for_ip(*reply.from.ip()));
                if let Some(id) = validated.filter(|_| reply.peer_response) {
                    if from_cache && reply.traversal {
                        // GetPeers with values returns before Rpc's table update.
                        self.rpc.routing_table.add(Node::new(id, reply.from));
                    }
                    cache.record(id, reply.from, from_cache);
                } else if from_cache {
                    return (received, None);
                }
            }
        }
        (received, packet)
    }

    /// Iterate over nonstale routing contacts.
    pub fn contacts(&self) -> impl Iterator<Item = SocketAddrV4> + '_ {
        self.rpc.routing_table().nodes().filter(|node| !node.is_stale()).map(|node| node.address())
    }

    /// Apply Mainline's existing node identity validation.
    pub fn eligible_issuer(id: Id, from: SocketAddrV4) -> bool {
        Node::new(id, from).is_secure()
    }
}
