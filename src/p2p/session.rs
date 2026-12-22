//! One EDP2 session from the first DHT query to the hand-off (Eden PROTOCOL.md sections 4, 5, 7
//! and 8, V2 candidates, event hand-off). It owns no socket and no clock: the caller passes the
//! time in milliseconds, DHT results and datagrams in, and gets sends and searches out through
//! `Dht`. Nothing here logs; no value in it may be logged by the caller either.
use super::auth::{self, Handshake, Message, Nonce, Wire, PROBE_LEN};
use super::code::{Id, Keys, Role};
use super::nat::{self, Samples};
use std::net::{Ipv4Addr, SocketAddrV4};

/// What the session needs from the DHT node and the room socket.
pub(crate) trait Dht {
    /// Start a lookup of `id`, or keep the running one, and publish there as `publish` says.
    fn search(&mut self, id: Id, publish: Publish);
    /// False when nothing left the socket: zero bytes sent counts as unsent.
    fn send(&mut self, to: SocketAddrV4, bytes: &[u8]) -> bool;
}

/// What a search stores on the nodes closest to its id.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Publish {
    /// A lookup only.
    No,
    /// Our public mapping: the node stores the source address and port it sees.
    Implied,
    /// One masked LAN word, as the port.
    Port(u16),
}

const ANNOUNCE_MS: u64 = 30_000;
const LOOKUP_MS: u64 = 2_000;
const BROADCAST_MS: u64 = 500;
const PROBE_MS: u64 = 100;
const SETTLE_MS: u64 = 10_000;
const HOST_WAIT_MS: u64 = 900_000;
const GUEST_WAIT_MS: u64 = 90_000;
const NO_NODE_MS: u64 = 30_000;
const PENDING: usize = 64;
const ACTIVE: usize = 8;
const TRIED: usize = 64;
const FIRST_CREDITS: u64 = 8;
const FIRST_PER_S: u64 = 2;
const RETRY_CREDITS: u64 = 16;
const RETRY_PER_S: u64 = 1;
const RETRY_1_MS: u64 = 1_000;
const RETRY_2_MS: u64 = 3_000;
const HINT_LIFE_MS: u64 = 5_000;
/// A dropped endpoint that the DHT still reports is probed again after this rest.
const REST_MS: u64 = 5_000;
const WINDOW_MS: u64 = 10_000;
const WINDOWS: usize = 4;
const SEEN: usize = 256;
const OVERTAKES: u8 = 3;
const REPLIES_PER_S: usize = 40;
const REPLIES_PER_ENDPOINT_PER_S: usize = 10;
const RESPONDER_REPLIES: u8 = 20;
const RESPONDER_MS: u64 = 10_000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Scope { Loopback, Private, Special, Public }

pub(crate) fn scope(ip: Ipv4Addr) -> Scope {
    match ip.octets() {
        [127, ..] => Scope::Loopback,
        [10, ..] | [192, 168, ..] | [172, 16..=31, ..] | [100, 64..=127, ..] => Scope::Private,
        [0, ..] | [169, 254, ..] | [192, 0, 0 | 2, _] | [198, 18 | 19, ..] | [198, 51, 100, _] | [203, 0, 113, _]
        | [224..=255, ..] => Scope::Special,
        _ => Scope::Public,
    }
}

/// Our directly connected subnet, for local discovery and for private sources.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Lan { own: u32, mask: u32 }

impl Lan {
    /// Only an RFC 1918 address (not 100.64/10) with a contiguous prefix from /8 to /30.
    pub(crate) fn usable(own: Ipv4Addr, mask: Ipv4Addr) -> Option<Self> {
        let rfc_1918 = matches!(own.octets(), [10, ..] | [192, 168, ..] | [172, 16..=31, ..]);
        let mask = u32::from(mask);
        let prefix = mask.leading_ones();
        (rfc_1918 && prefix + mask.trailing_zeros() == 32 && (8..=30).contains(&prefix))
            .then_some(Self { own: u32::from(own), mask })
    }

    pub(crate) fn broadcast(&self) -> Ipv4Addr { Ipv4Addr::from(self.own | !self.mask) }

    /// On our subnet, and not its network address, its broadcast address or ourselves.
    pub(crate) fn holds(&self, ip: Ipv4Addr) -> bool {
        let ip = u32::from(ip);
        (ip & self.mask) == (self.own & self.mask) && ip != self.own && (ip & !self.mask) != 0 && (ip | self.mask) != u32::MAX
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Phase { Dht, Waiting, Punching }

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Cause { CodeExpired, NoRoom, NoDirectPath, DhtUnreachable }

/// Classes and counts only: safe to show and to log.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub(crate) struct Counts { pub(crate) nodes: usize, pub(crate) pending: usize, pub(crate) active: usize, pub(crate) windows: usize, pub(crate) heard: bool }

/// Answers the verified peer's PROBE after the hand-off, when the ACK it needed was lost. It
/// holds the only datagrams it can match and the one it can send, and no key.
pub(crate) struct Responder { peer: SocketAddrV4, probes: [Wire; 4], ack: Wire, left: u8, until: u64 }

impl Responder {
    pub(crate) fn expired(&self, now: u64) -> bool { self.left == 0 || now >= self.until }

    /// The ACK for a PROBE of the verified peer from its verified endpoint, at most 20 times
    /// and for 10 s.
    pub(crate) fn answer(&mut self, now: u64, from: SocketAddrV4, datagram: &[u8]) -> Option<Wire> {
        if self.expired(now) || from != self.peer || datagram.len() != PROBE_LEN { return None; }
        if !self.probes.iter().any(|probe| probe.as_slice() == datagram) { return None; }
        self.left -= 1;
        Some(self.ack)
    }
}

pub(crate) struct Connected {
    pub(crate) peer: SocketAddrV4,
    /// 32 lowercase hex characters.
    pub(crate) password: [u8; 32],
    pub(crate) connect_ms: u64,
    pub(crate) responder: Responder,
}

pub(crate) enum Step { Running(Phase), Connected(Box<Connected>), Failed(Cause) }

struct Bucket { milli: u64, at: u64 }

impl Bucket {
    fn refill(&mut self, credits: u64, per_s: u64, now: u64) {
        self.milli = (self.milli + now.saturating_sub(self.at) * per_s).min(credits * 1000);
        self.at = now;
    }
    fn take(&mut self) -> bool {
        let has = self.milli >= 1000;
        if has { self.milli -= 1000; }
        has
    }
}

#[derive(Clone, Copy)]
struct Hint { to: SocketAddrV4, issuer: Ipv4Addr, corroborated: bool, again: bool, seq: u32, probed: bool, first: u64, retries: u8 }

pub(crate) struct Session {
    role: Role,
    keys: Keys,
    hs: Handshake,
    lan: Option<Lan>,
    own_ids: [Id; 2],
    peer_ids: [Id; 2],
    lan_port: u16,
    /// Our LAN address and port as three masked words, when every word can be a port.
    own_words: Option<[u16; 3]>,
    own_word_ids: [Id; 3],
    peer_word_ids: [Id; 3],
    peer_masks: [u16; 3],
    peer_words: [Option<u16>; 3],
    started: u64,
    first_node: Option<u64>,
    samples: Samples,
    class: u8,
    settled: bool,
    next_announce: u64,
    next_lookup: u64,
    next_broadcast: u64,
    next_probe: u64,
    pending: Vec<Hint>,
    active: Vec<Hint>,
    /// Endpoints whose probes ended, with the time they ended.
    tried: Vec<(SocketAddrV4, u64)>,
    next_seq: u32,
    first_bucket: Bucket,
    retry_bucket: Bucket,
    overtakes: u8,
    windows: Vec<(SocketAddrV4, u64)>,
    seen: Vec<(SocketAddrV4, Nonce)>,
    replies: Vec<(SocketAddrV4, u64)>,
    /// The completing ACK that did not leave the socket yet.
    owed: Option<(SocketAddrV4, Wire)>,
    symmetric_seen: bool,
    heard: bool,
    failed: Option<Cause>,
}

impl Session {
    /// `lan` is our qualified subnet and the room socket's local port; without it there is
    /// no same-NAT path at all (no LAN words, no broadcast, no private source).
    pub(crate) fn new(role: Role, keys: Keys, nonce: Nonce, lan: Option<(Lan, u16)>, now: u64) -> Self {
        let own_ids = [keys.id(role, false), keys.id(role, true)];
        let peer_ids = [keys.id(role.peer(), false), keys.id(role.peer(), true)];
        let lan_port = keys.lan_port(role.peer());
        let own_masks = keys.lan_masks(role);
        // A word of 0 would be port 0, which DHT nodes refuse: then nothing is published.
        let own_words = lan.map(|(lan, port)| [(lan.own >> 16) as u16 ^ own_masks[0], lan.own as u16 ^ own_masks[1], port ^ own_masks[2]])
            .filter(|words| words.iter().all(|word| *word != 0));
        let lan = lan.map(|(lan, _)| lan);
        Self {
            role, hs: Handshake::new(role, nonce), lan, own_ids, peer_ids, lan_port, own_words,
            own_word_ids: [0, 1, 2].map(|word| keys.lan_id(role, word)),
            peer_word_ids: [0, 1, 2].map(|word| keys.lan_id(role.peer(), word)),
            peer_masks: keys.lan_masks(role.peer()), peer_words: [None; 3], keys,
            started: now, first_node: None, samples: Samples::default(), class: nat::UNKNOWN, settled: false,
            next_announce: now, next_lookup: now, next_broadcast: now, next_probe: now,
            pending: Vec::new(), active: Vec::new(), tried: Vec::new(), next_seq: 0,
            first_bucket: Bucket { milli: FIRST_CREDITS * 1000, at: now },
            retry_bucket: Bucket { milli: RETRY_CREDITS * 1000, at: now },
            overtakes: 0, windows: Vec::new(), seen: Vec::new(), replies: Vec::new(), owed: None,
            symmetric_seen: false, heard: false, failed: None,
        }
    }


    /// Unknown until the class settles.
    pub(crate) fn nat_class(&self) -> u8 { self.class }
    pub(crate) fn counts(&self) -> Counts {
        Counts { nodes: self.samples.count(), pending: self.pending.len(), active: self.active.len(), windows: self.windows.len(), heard: self.heard }
    }

    fn deadline(&self) -> u64 { self.started + if self.role == Role::Host { HOST_WAIT_MS } else { GUEST_WAIT_MS } }
    fn over(&self, now: u64) -> bool { self.failed.is_some() || now >= self.deadline() }

    fn in_scope(&self, ip: Ipv4Addr) -> bool {
        match scope(ip) {
            Scope::Public => true,
            Scope::Private => self.lan.is_some_and(|lan| lan.holds(ip)),
            Scope::Loopback | Scope::Special => false,
        }
    }

    /// No usable seed means there is no public route. Local discovery can still succeed.
    pub(crate) fn bootstrap_finished(&mut self, seeded: bool) {
        if !seeded && self.lan.is_none() && self.first_node.is_none() {
            self.failed = Some(Cause::DhtUnreachable);
        }
    }

    /// A valid reply can lack an address echo. It proves reachability, not a NAT mapping.
    pub(crate) fn node_answered(&mut self, now: u64) {
        self.first_node.get_or_insert(now);
    }

    /// A DHT node answered one of our own queries and reported where it saw us.
    pub(crate) fn observed(&mut self, now: u64, node: SocketAddrV4, observed: SocketAddrV4) {
        self.node_answered(now);
        self.samples.add(node, observed);
    }

    fn remember_tried(&mut self, endpoint: SocketAddrV4, now: u64) {
        self.tried.retain(|(tried, _)| *tried != endpoint);
        if self.tried.len() >= TRIED { self.tried.remove(0); }
        self.tried.push((endpoint, now));
    }

    /// Values a node at `issuer` returned for `id`. Each is an unverified hint: it is probed
    /// under the credit limits and proves nothing.
    pub(crate) fn values(&mut self, now: u64, issuer: Ipv4Addr, id: &Id, endpoints: &[SocketAddrV4]) {
        if self.over(now) || self.hs.peer().is_some() { return; }
        self.node_answered(now);
        if *id == self.peer_ids[1] {
            // A symmetric mapping differs per destination: recorded, never probed.
            self.symmetric_seen |= !endpoints.is_empty();
            return;
        }
        if let (Some(word), Some(lan)) = (self.peer_word_ids.iter().position(|known| known == id), self.lan) {
            // A LAN word counts only from a node entry with our own public address: the peer
            // is then behind the same NAT. Shared egress alone never makes us probe inside.
            // An empty or unrelated report must not promote the previous three words.
            let Some(entry) = endpoints.iter().rev().find(|entry| {
                entry.port() != 0 && scope(*entry.ip()) == Scope::Public && self.samples.seen_at(*entry.ip())
            }) else { return };
            self.peer_words[word] = Some(entry.port());
            let [Some(high), Some(low), Some(port)] = self.peer_words else { return };
            let [high, low, port] = [high ^ self.peer_masks[0], low ^ self.peer_masks[1], port ^ self.peer_masks[2]];
            let ip = Ipv4Addr::from(u32::from(high) << 16 | u32::from(low));
            if port != 0 && scope(ip) == Scope::Private && lan.holds(ip) { self.offer(SocketAddrV4::new(ip, port), issuer, now); }
            return;
        }
        if *id != self.peer_ids[0] { return; }
        for &to in endpoints {
            if scope(*to.ip()) == Scope::Public && to.port() != 0 { self.offer(to, issuer, now); }
        }
    }

    /// Queue an in-scope hint, or note a second issuer of a queued one. An endpoint whose
    /// probes ended is queued again once it has rested, for as long as the DHT reports it:
    /// the peer may have looked us up only after our first probes.
    fn offer(&mut self, to: SocketAddrV4, issuer: Ipv4Addr, now: u64) {
        if self.windows.iter().any(|(source, _)| *source == to) { return; }
        let again = match self.tried.iter().position(|(tried, _)| *tried == to) {
            Some(at) if now < self.tried[at].1 + REST_MS => return,
            Some(at) => { self.tried.remove(at); true }
            None => false,
        };
        if let Some(known) = self.pending.iter_mut().chain(self.active.iter_mut()).find(|hint| hint.to == to) {
            known.corroborated |= known.issuer != issuer;
            return;
        }
        if self.pending.len() >= PENDING {
            // The oldest hint that was never probed goes; it may be offered again.
            let unprobed = self.pending.iter().enumerate().filter(|(_, hint)| !hint.probed).min_by_key(|(_, hint)| hint.seq).map(|(at, _)| at);
            let at = unprobed.unwrap_or_else(|| {
                self.pending.iter().enumerate().max_by_key(|(_, hint)| (hint.retries, u64::MAX - hint.first)).map_or(0, |(at, _)| at)
            });
            let gone = self.pending.remove(at);
            if gone.probed { self.remember_tried(gone.to, now); }
        }
        self.pending.push(Hint { to, issuer, corroborated: false, again, seq: self.next_seq, probed: false, first: 0, retries: 0 });
        self.next_seq = self.next_seq.wrapping_add(1);
    }

    /// The peer itself spoke from `from`: probe it every 100 ms for 10 s.
    fn grant(&mut self, from: SocketAddrV4, now: u64) {
        self.pending.retain(|hint| hint.to != from);
        self.active.retain(|hint| hint.to != from);
        self.tried.retain(|(tried, _)| *tried != from);
        if let Some(window) = self.windows.iter_mut().find(|(source, _)| *source == from) {
            window.1 = now;
        } else {
            if self.windows.len() >= WINDOWS {
                let oldest = self.windows.iter().enumerate().min_by_key(|(_, (_, since))| *since).map_or(0, |(at, _)| at);
                let (gone, _) = self.windows.remove(oldest);
                self.remember_tried(gone, now);
            }
            self.windows.push((from, now));
        }
        self.next_probe = self.next_probe.min(now + PROBE_MS);
    }

    /// Rolling one-second ceilings. Until the peer is verified one slot under each stays
    /// free, so that the completing ACK always fits.
    fn allow_reply(&mut self, to: SocketAddrV4, now: u64) -> bool {
        self.replies.retain(|(_, at)| at + 1000 > now);
        let reserve = usize::from(self.hs.peer().is_none());
        let same = self.replies.iter().filter(|(endpoint, _)| *endpoint == to).count();
        if self.replies.len() + reserve >= REPLIES_PER_S || same + reserve >= REPLIES_PER_ENDPOINT_PER_S { return false; }
        self.replies.push((to, now));
        true
    }

    /// All replies, including retries of the completing ACK, share the rolling limits.
    fn reply(&mut self, dht: &mut impl Dht, now: u64, to: SocketAddrV4, wire: Wire) {
        if self.allow_reply(to, now) && dht.send(to, wire.as_slice()) {
            self.hs.ack_sent(to, &wire);
            if self.hs.complete() { self.owed = None; }
        } else if self.hs.peer().is_some() && !self.hs.complete() {
            self.owed = Some((to, wire));
        }
    }

    /// A datagram from the room socket. Anything that is not an authentic message of the peer
    /// role from an in-scope source is dropped without an answer.
    pub(crate) fn datagram(&mut self, dht: &mut impl Dht, now: u64, from: SocketAddrV4, bytes: &[u8]) {
        if self.over(now) || self.hs.complete() || from.port() == 0 || !self.in_scope(*from.ip()) { return; }
        let Some(message) = auth::parse(&self.keys, self.role, bytes) else { return };
        self.heard = true;
        // An ACK that echoes our nonce proves the return path. A PROBE may be a replay: it earns
        // a window only the first time its (source, nonce) pair is seen, and never at capacity.
        let fresh = match message {
            Message::Ack { echoed, .. } => echoed == *self.hs.nonce(),
            Message::Probe { nonce, .. } => {
                let new = self.seen.len() < SEEN && !self.seen.contains(&(from, nonce));
                if new { self.seen.push((from, nonce)); }
                new
            }
        };
        if fresh && self.hs.peer().is_none() { self.grant(from, now); }
        if let Some(reply) = self.hs.receive(&self.keys, self.class, from, message) {
            self.reply(dht, now, from, reply);
        }
    }

    fn connected(&self, now: u64) -> Option<Connected> {
        let peer = *self.hs.peer()?;
        let own = self.hs.nonce();
        let (host, guest) = if self.role == Role::Host { (own, &peer.nonce) } else { (&peer.nonce, own) };
        let probes = [0u8, 1, 2, 3].map(|class| auth::probe(&self.keys, self.role.peer(), class, &peer.nonce));
        Some(Connected {
            peer: peer.endpoint,
            password: self.keys.password(host, guest),
            connect_ms: now.saturating_sub(self.started),
            responder: Responder {
                peer: peer.endpoint, probes, ack: auth::ack(&self.keys, self.role, self.class, own, &peer.nonce),
                left: RESPONDER_REPLIES, until: now + RESPONDER_MS,
            },
        })
    }

    fn fail(&mut self, cause: Cause) -> Step {
        self.failed = Some(cause);
        Step::Failed(cause)
    }

    /// Call every few milliseconds. After `Connected` or `Failed` the session is finished: the
    /// caller stops the DHT and, when connected, hands the same local port to the room transport.
    pub(crate) fn tick(&mut self, dht: &mut impl Dht, now: u64) -> Step {
        if let Some(cause) = self.failed { return Step::Failed(cause); }
        if now >= self.deadline() {
            let cause = if self.role == Role::Host { Cause::CodeExpired }
                else if self.heard || (self.class == nat::DEPENDENT && self.symmetric_seen) { Cause::NoDirectPath }
                else if self.first_node.is_none() { Cause::DhtUnreachable }
                else { Cause::NoRoom };
            return self.fail(cause);
        }
        if let Some((to, wire)) = self.owed { self.reply(dht, now, to, wire); }
        if self.hs.complete() {
            if let Some(connected) = self.connected(now) { return Step::Connected(Box::new(connected)); }
        }
        // Never probe an alternative route after selecting a peer.
        if self.hs.peer().is_some() { return Step::Running(Phase::Punching); }
        if self.first_node.is_none() && self.lan.is_none() && now >= self.started + NO_NODE_MS {
            return self.fail(Cause::DhtUnreachable);
        }
        if !self.settled {
            let class = self.samples.class();
            if class != nat::UNKNOWN || self.first_node.is_some_and(|first| now >= first + SETTLE_MS) {
                self.settled = true;
                self.class = class;
                // A symmetric NAT announces on the other id, at once.
                if class == nat::DEPENDENT { self.next_announce = now; }
            }
        }
        if now >= self.next_announce {
            dht.search(self.own_ids[usize::from(self.class == nat::DEPENDENT)], Publish::Implied);
            for (id, word) in self.own_word_ids.into_iter().zip(self.own_words.into_iter().flatten()) { dht.search(id, Publish::Port(word)); }
            self.next_announce = now + ANNOUNCE_MS;
        }
        if now >= self.next_lookup {
            for id in self.peer_ids { dht.search(id, Publish::No); }
            if self.lan.is_some() {
                for id in self.peer_word_ids { dht.search(id, Publish::No); }
            }
            self.next_lookup = now + LOOKUP_MS;
        }
        let probe = self.hs.probe(&self.keys, self.class);
        if let Some(lan) = self.lan.filter(|_| now >= self.next_broadcast) {
            dht.send(SocketAddrV4::new(lan.broadcast(), self.lan_port), probe.as_slice());
            self.next_broadcast = now + BROADCAST_MS;
        }

        // Sources the peer spoke from: every 100 ms until their window ends.
        let mut ended = Vec::new();
        self.windows.retain(|(source, since)| {
            let live = now < since + WINDOW_MS;
            if !live { ended.push(*source); }
            live
        });
        for source in ended { self.remember_tried(source, now); }
        if !self.windows.is_empty() && now >= self.next_probe {
            for (source, _) in &self.windows { dht.send(*source, probe.as_slice()); }
            self.next_probe = now + PROBE_MS;
        }

        // Hints past their life rest: they return when the DHT reports them again after the
        // rest, or at once when the peer itself speaks from there.
        let mut rested = Vec::new();
        for list in [&mut self.active, &mut self.pending] {
            list.retain(|hint| {
                let live = !hint.probed || now < hint.first + HINT_LIFE_MS;
                if !live { rested.push(hint.to); }
                live
            });
        }
        for gone in rested { self.remember_tried(gone, now); }
        self.first_bucket.refill(FIRST_CREDITS, FIRST_PER_S, now);
        self.retry_bucket.refill(RETRY_CREDITS, RETRY_PER_S, now);
        // First probes never wait for a slot: the most retried active hint steps back.
        while self.first_bucket.milli >= 1000 {
            let oldest = |corroborated: bool| {
                // An endpoint that was never probed goes before one that returns.
                self.pending.iter().enumerate().filter(|(_, hint)| !hint.probed && hint.corroborated == corroborated)
                    .min_by_key(|(_, hint)| (hint.again, hint.seq)).map(|(at, _)| at)
            };
            let (corroborated, single) = (oldest(true), oldest(false));
            let pick = match (corroborated, single) {
                (Some(at), None) => { self.overtakes = self.overtakes.saturating_add(1); at }
                (Some(at), Some(_)) if self.overtakes < OVERTAKES => { self.overtakes += 1; at }
                (_, Some(at)) => { self.overtakes = 0; at }
                (None, None) => break,
            };
            self.first_bucket.milli -= 1000;
            let mut hint = self.pending.remove(pick);
            if self.active.len() >= ACTIVE {
                let back = self.active.iter().enumerate().max_by_key(|(_, hint)| (hint.retries, u64::MAX - hint.first)).map_or(0, |(at, _)| at);
                self.pending.push(self.active.remove(back));
            }
            hint.probed = true;
            hint.first = now;
            dht.send(hint.to, probe.as_slice());
            self.active.push(hint);
        }
        // Hints that stepped back return to free slots, oldest first.
        while self.active.len() < ACTIVE {
            let Some(at) = self.pending.iter().enumerate().filter(|(_, hint)| hint.probed).min_by_key(|(_, hint)| hint.seq).map(|(at, _)| at) else { break };
            self.active.push(self.pending.remove(at));
        }
        // Retries at 1 s and 3 s after the first probe, oldest first, from their own credits.
        self.active.sort_by_key(|hint| hint.seq);
        for hint in &mut self.active {
            let due = hint.first + if hint.retries == 0 { RETRY_1_MS } else { RETRY_2_MS };
            if hint.retries < 2 && now >= due && self.retry_bucket.take() {
                hint.retries += 1;
                dht.send(hint.to, probe.as_slice());
            }
        }
        Step::Running(if self.first_node.is_none() { Phase::Dht }
            else if self.windows.is_empty() && self.active.is_empty() && self.pending.is_empty() { Phase::Waiting }
            else { Phase::Punching })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::code::tests::{CODE, TEST_COST};

    #[derive(Default)]
    struct Fake { sent: Vec<(SocketAddrV4, Vec<u8>)>, searches: Vec<(Id, Publish)>, down: bool }

    impl Dht for Fake {
        fn search(&mut self, id: Id, publish: Publish) { self.searches.push((id, publish)); }
        fn send(&mut self, to: SocketAddrV4, bytes: &[u8]) -> bool {
            if !self.down { self.sent.push((to, bytes.to_vec())); }
            !self.down
        }
    }

    fn ip(text: &str) -> Ipv4Addr { text.parse().unwrap() }
    fn public(last: u8, port: u16) -> SocketAddrV4 { SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, last), port) }
    fn node(n: u8) -> SocketAddrV4 { SocketAddrV4::new(Ipv4Addr::new(8, 8, 4, n), 6881) }
    fn keys() -> Keys { Keys::derive(CODE, TEST_COST) }
    const HOST_NONCE: Nonce = [1; 16];
    const GUEST_NONCE: Nonce = [2; 16];
    fn nonce(role: Role) -> Nonce { if role == Role::Host { HOST_NONCE } else { GUEST_NONCE } }
    /// With a subnet the room socket is bound to the role's LAN port, as the runtime does.
    fn session(role: Role, lan: Option<Lan>) -> Session {
        Session::new(role, keys(), nonce(role), lan.map(|lan| (lan, keys().lan_port(role))), 0)
    }
    fn peer_id(role: Role) -> Id { keys().id(role.peer(), false) }
    fn destinations(fake: &mut Fake) -> Vec<SocketAddrV4> { fake.sent.drain(..).map(|(to, _)| to).collect() }
    fn running(step: Step) -> Option<Phase> { if let Step::Running(phase) = step { Some(phase) } else { None } }
    fn failed(step: Step) -> Option<Cause> { if let Step::Failed(cause) = step { Some(cause) } else { None } }
    fn connected(step: Step) -> Option<Box<Connected>> { if let Step::Connected(done) = step { Some(done) } else { None } }

    struct Side { session: Session, dht: Fake }
    fn side(role: Role, lan: Option<Lan>) -> Side { Side { session: session(role, lan), dht: Fake::default() } }

    /// Carry datagrams both ways until nobody has anything to send. `link(from_host, to)` is
    /// the source address the other side sees, or nothing when the datagram is lost.
    fn pump(now: u64, host: &mut Side, guest: &mut Side, link: &dyn Fn(bool, SocketAddrV4) -> Option<SocketAddrV4>) {
        for _ in 0..16 {
            if host.dht.sent.is_empty() && guest.dht.sent.is_empty() { return; }
            for (to, bytes) in std::mem::take(&mut host.dht.sent) {
                if let Some(source) = link(true, to) { guest.session.datagram(&mut guest.dht, now, source, &bytes); }
            }
            for (to, bytes) in std::mem::take(&mut guest.dht.sent) {
                if let Some(source) = link(false, to) { host.session.datagram(&mut host.dht, now, source, &bytes); }
            }
        }
        panic!("the exchange never settles");
    }

    #[test]
    fn address_scopes_follow_the_protocol_table() {
        for (text, want) in [
            ("127.0.0.1", Scope::Loopback), ("10.1.2.3", Scope::Private), ("172.16.0.1", Scope::Private),
            ("172.31.255.254", Scope::Private), ("172.32.0.1", Scope::Public), ("172.15.0.1", Scope::Public),
            ("192.168.1.1", Scope::Private), ("100.64.0.1", Scope::Private), ("100.127.255.254", Scope::Private),
            ("100.128.0.1", Scope::Public), ("100.63.0.1", Scope::Public), ("0.1.2.3", Scope::Special),
            ("169.254.1.1", Scope::Special), ("192.0.0.8", Scope::Special), ("192.0.2.1", Scope::Special),
            ("192.0.1.1", Scope::Public), ("198.18.0.1", Scope::Special), ("198.19.255.1", Scope::Special),
            ("198.20.0.1", Scope::Public), ("198.51.100.7", Scope::Special), ("203.0.113.9", Scope::Special),
            ("203.0.114.9", Scope::Public), ("224.0.0.1", Scope::Special), ("239.1.1.1", Scope::Special),
            ("240.0.0.1", Scope::Special), ("255.255.255.255", Scope::Special), ("8.8.8.8", Scope::Public),
            ("93.184.216.34", Scope::Public), ("223.255.255.1", Scope::Public),
        ] {
            assert_eq!(scope(ip(text)), want, "{text}");
        }
    }

    #[test]
    fn local_discovery_needs_an_rfc_1918_address_and_a_prefix_from_8_to_30() {
        let lan = Lan::usable(ip("192.168.1.20"), ip("255.255.255.0")).unwrap();
        assert_eq!(lan.broadcast(), ip("192.168.1.255"));
        assert!(lan.holds(ip("192.168.1.1")) && lan.holds(ip("192.168.1.254")));
        for outside in ["192.168.1.20", "192.168.1.0", "192.168.1.255", "192.168.2.1", "10.0.0.1"] { assert!(!lan.holds(ip(outside)), "{outside}"); }
        assert_eq!(Lan::usable(ip("10.200.3.4"), ip("255.0.0.0")).unwrap().broadcast(), ip("10.255.255.255"));
        assert_eq!(Lan::usable(ip("172.20.0.5"), ip("255.255.255.252")).unwrap().broadcast(), ip("172.20.0.7"));
        for (own, mask) in [
            ("100.64.0.5", "255.255.255.0"), ("93.184.216.1", "255.255.255.0"), ("169.254.3.4", "255.255.0.0"),
            ("10.0.0.5", "254.0.0.0"), ("10.0.0.5", "255.255.255.254"), ("10.0.0.5", "255.255.255.255"),
            ("10.0.0.5", "255.0.255.0"), ("10.0.0.5", "0.0.0.0"),
        ] {
            assert_eq!(Lan::usable(ip(own), ip(mask)), None, "{own} {mask}");
        }
    }

    #[test]
    fn the_session_announces_every_30_s_looks_up_both_peer_ids_every_2_s_and_moves_when_symmetric() {
        let keys = keys();
        let (mut host, mut dht) = (session(Role::Host, None), Fake::default());

        assert_eq!(running(host.tick(&mut dht, 0)), Some(Phase::Dht));
        let lookups = [(keys.id(Role::Guest, false), Publish::No), (keys.id(Role::Guest, true), Publish::No)];
        assert_eq!(dht.searches, [vec![(keys.id(Role::Host, false), Publish::Implied)], lookups.to_vec()].concat());
        dht.searches.clear();
        host.tick(&mut dht, 1_999);
        assert!(dht.searches.is_empty());
        host.tick(&mut dht, 2_000);
        assert_eq!(dht.searches, lookups);
        // Nothing waits for the class: until it settles we are punchable and say Unknown.
        assert_eq!(host.nat_class(), nat::UNKNOWN);
        host.observed(5_000, node(1), public(1, 4000));
        host.observed(5_000, node(2), public(1, 4001));
        assert_eq!(running(host.tick(&mut dht, 5_000)), Some(Phase::Waiting));
        assert_eq!(host.nat_class(), nat::UNKNOWN, "two samples settle nothing");
        host.observed(5_100, node(3), public(1, 4002));
        dht.searches.clear();
        host.tick(&mut dht, 5_100);
        assert_eq!(host.nat_class(), nat::DEPENDENT);
        assert_eq!(dht.searches, [(keys.id(Role::Host, true), Publish::Implied)], "the symmetric id at once");
        dht.searches.clear();
        host.tick(&mut dht, 35_099);
        assert!(dht.searches.iter().all(|(_, publish)| *publish == Publish::No));
        host.tick(&mut dht, 35_100);
        assert_eq!(dht.searches.last(), Some(&(keys.id(Role::Host, true), Publish::Implied)));
        // No sample ever: the class stays Unknown 10 s after the first node answer.
        let (mut guest, mut dht) = (session(Role::Guest, None), Fake::default());
        guest.values(1_000, ip("8.8.4.1"), &[0; 20], &[]);
        guest.tick(&mut dht, 11_000);
        for n in 1..=3 { guest.observed(11_050, node(n), public(1, u16::from(n))); }
        guest.tick(&mut dht, 11_100);
        assert_eq!(guest.nat_class(), nat::UNKNOWN, "settled as Unknown and stays");
        assert!(dht.searches.contains(&(keys.id(Role::Guest, false), Publish::Implied)) && !dht.searches.contains(&(keys.id(Role::Guest, true), Publish::Implied)));
    }

    #[test]
    fn a_hint_is_probed_at_once_retried_at_1_s_and_3_s_rests_and_returns_while_the_dht_reports_it() {
        let keys = keys();
        let (mut guest, mut dht) = (session(Role::Guest, None), Fake::default());
        let target = public(1, 5000);
        guest.values(0, ip("8.8.4.1"), &peer_id(Role::Guest), &[target]);
        assert_eq!(running(guest.tick(&mut dht, 0)), Some(Phase::Punching));
        assert_eq!(dht.sent, [(target, auth::probe(&keys, Role::Guest, 0, &GUEST_NONCE).as_slice().to_vec())]);
        dht.sent.clear();
        let mut at = Vec::new();
        for now in (100..=21_000).step_by(100) {
            // The same value comes back with every lookup. While the endpoint is probed or
            // rests it changes nothing; after the rest it starts the next three probes.
            guest.values(now, ip("8.8.4.1"), &peer_id(Role::Guest), &[target]);
            guest.tick(&mut dht, now);
            if !destinations(&mut dht).is_empty() { at.push(now); }
            if now == 6_000 { assert_eq!(guest.counts(), Counts { nodes: 0, pending: 0, active: 0, windows: 0, heard: false }); }
        }
        assert_eq!(at, [1_000, 3_000, 10_000, 11_000, 13_000, 20_000, 21_000], "one series every 10 s");
        // No longer reported: the endpoint is dropped and nothing brings it back but the peer.
        for now in (21_100..=40_000).step_by(100) {
            guest.tick(&mut dht, now);
            if !destinations(&mut dht).is_empty() { at.push(now); }
        }
        assert_eq!(at.last(), Some(&23_000));
        assert_eq!(running(guest.tick(&mut dht, 40_100)), Some(Phase::Waiting));
        // The peer itself speaks from there: its PROBE opens a 100 ms cadence at any time.
        guest.datagram(&mut dht, 41_000, target, auth::probe(&keys, Role::Host, 1, &HOST_NONCE).as_slice());
        assert_eq!(destinations(&mut dht), [target], "an unverified guest answers a PROBE with its PROBE");
        let mut probes = 0;
        for now in (41_100..=52_000).step_by(50) {
            guest.tick(&mut dht, now);
            probes += destinations(&mut dht).len();
        }
        assert_eq!(probes, 99, "every 100 ms for the 10 s window, then nothing");
        assert_eq!(guest.counts().windows, 0);
    }

    #[test]
    fn a_returning_endpoint_waits_behind_one_that_was_never_probed() {
        let (mut guest, mut dht) = (session(Role::Guest, None), Fake::default());
        let (old, new) = (public(1, 5000), public(2, 5000));
        guest.values(0, ip("8.8.4.1"), &peer_id(Role::Guest), &[old]);
        for now in (0..=5_000).step_by(100) { guest.tick(&mut dht, now); }
        dht.sent.clear();
        guest.values(9_999, ip("8.8.4.1"), &peer_id(Role::Guest), &[old]);
        assert_eq!(guest.counts().pending, 0, "still resting");
        guest.values(10_000, ip("8.8.4.1"), &peer_id(Role::Guest), &[old, new]);
        guest.tick(&mut dht, 10_000);
        assert_eq!(destinations(&mut dht), [new, old]);
    }

    #[test]
    fn hints_keep_64_pending_and_8_active_and_spend_separate_first_and_retry_credits() {
        let (mut guest, mut dht) = (session(Role::Guest, None), Fake::default());
        let id = peer_id(Role::Guest);
        let single = |n: u8| public(n, 4000);
        let all: Vec<_> = (0..70).map(single).collect();
        guest.values(0, ip("8.8.4.1"), &id, &all);
        // Out of scope, port 0 and another id are never queued.
        guest.values(0, ip("8.8.4.1"), &id, &[SocketAddrV4::new(ip("192.168.1.9"), 4000), SocketAddrV4::new(ip("203.0.113.5"), 4000), public(200, 0)]);
        guest.values(0, ip("8.8.4.1"), &[7; 20], &[public(201, 4000)]);
        assert_eq!(guest.counts().pending, 64, "the six oldest unprobed hints went");
        guest.tick(&mut dht, 0);
        assert_eq!(destinations(&mut dht), (6..14).map(single).collect::<Vec<_>>(), "eight first credits, oldest first");
        assert_eq!((guest.counts().pending, guest.counts().active), (56, 8));
        // An evicted hint was never tried: it can be offered again.
        guest.values(10, ip("8.8.4.1"), &id, &[single(0)]);
        assert_eq!(guest.counts().pending, 57);
        // A late hint that two issuers report overtakes the waiting singles.
        let honest = public(250, 6000);
        guest.values(400, ip("8.8.4.1"), &id, &[honest]);
        guest.values(400, ip("8.8.4.1"), &id, &[honest]);
        guest.tick(&mut dht, 499);
        assert!(destinations(&mut dht).is_empty(), "no credit yet");
        guest.values(450, ip("8.8.4.2"), &id, &[honest]);
        guest.tick(&mut dht, 500);
        assert_eq!(destinations(&mut dht), [honest], "one credit after half a second");
        assert_eq!(guest.counts().active, 8, "the first probe took a slot from the most retried hint");
        // Over ten seconds: at most two first probes a second, and retries from their own 16 + 1/s.
        let mut sends = 0;
        for now in (600..=10_500).step_by(100) {
            guest.tick(&mut dht, now);
            sends += destinations(&mut dht).len();
            assert!(guest.counts().active <= 8 && guest.counts().pending <= 64);
        }
        assert!(sends <= 20 + 16 + 10, "{sends}");
        assert!(sends >= 20, "{sends}");
    }

    #[test]
    fn at_most_three_corroborated_hints_go_before_a_waiting_single() {
        let (mut guest, mut dht) = (session(Role::Guest, None), Fake::default());
        let id = peer_id(Role::Guest);
        let singles: Vec<_> = (1..=3).map(|n| public(n, 4000)).collect();
        let pairs: Vec<_> = (11..=15).map(|n| public(n, 4000)).collect();
        guest.values(0, ip("8.8.4.1"), &id, &singles);
        guest.values(0, ip("8.8.4.1"), &id, &pairs);
        guest.values(0, ip("8.8.4.2"), &id, &pairs);
        guest.tick(&mut dht, 0);
        assert_eq!(destinations(&mut dht), [pairs[0], pairs[1], pairs[2], singles[0], pairs[3], pairs[4], singles[1], singles[2]]);
    }

    fn meet(host_first: bool) -> (Box<Connected>, Box<Connected>) {
        let (mut host, mut guest) = (side(Role::Host, None), side(Role::Guest, None));
        let (host_at, guest_at) = (public(1, 5000), public(2, 6000));
        let link = move |from_host: bool, to: SocketAddrV4| {
            if from_host { (to == guest_at).then_some(host_at) } else { (to == host_at).then_some(guest_at) }
        };
        if host_first { host.session.values(100, ip("8.8.4.1"), &peer_id(Role::Host), &[guest_at]); }
        else { guest.session.values(100, ip("8.8.4.1"), &peer_id(Role::Guest), &[host_at]); }
        assert!(running(host.session.tick(&mut host.dht, 100)).is_some());
        assert!(running(guest.session.tick(&mut guest.dht, 100)).is_some());
        pump(120, &mut host, &mut guest, &link);
        let host_done = connected(host.session.tick(&mut host.dht, 130)).expect("host connected");
        let guest_done = connected(guest.session.tick(&mut guest.dht, 140)).expect("guest connected");
        assert_eq!((host_done.peer, guest_done.peer), (guest_at, host_at));
        assert_eq!((host_done.connect_ms, guest_done.connect_ms), (130, 140));
        (host_done, guest_done)
    }

    #[test]
    fn two_sessions_meet_through_a_dht_hint_and_agree_on_the_password_whoever_probes_first() {
        let keys = keys();
        for host_first in [true, false] {
            let (host, guest) = meet(host_first);
            assert_eq!(host.password, guest.password);
            assert_eq!(host.password, keys.password(&HOST_NONCE, &GUEST_NONCE));
            assert!(host.password.iter().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte)));
        }
    }

    fn home() -> (Lan, Lan, SocketAddrV4, SocketAddrV4) {
        let keys = keys();
        let mask = ip("255.255.255.0");
        (Lan::usable(ip("192.168.1.10"), mask).unwrap(), Lan::usable(ip("192.168.1.20"), mask).unwrap(),
         SocketAddrV4::new(ip("192.168.1.10"), keys.lan_port(Role::Host)), SocketAddrV4::new(ip("192.168.1.20"), keys.lan_port(Role::Guest)))
    }

    #[test]
    fn two_sessions_on_one_subnet_meet_through_the_broadcast_alone() {
        let keys = keys();
        let (host_lan, guest_lan, host_at, guest_at) = home();
        // One side receiving the other's broadcast is enough: here only the guest's arrives.
        for (host_hears, guest_hears) in [(true, true), (true, false), (false, true)] {
            let (mut host, mut guest) = (side(Role::Host, Some(host_lan)), side(Role::Guest, Some(guest_lan)));
            let link = move |from_host: bool, to: SocketAddrV4| {
                let broadcast = *to.ip() == ip("192.168.1.255");
                if from_host { ((broadcast && guest_hears && to.port() == guest_at.port()) || to == guest_at).then_some(host_at) }
                else { ((broadcast && host_hears && to.port() == host_at.port()) || to == host_at).then_some(guest_at) }
            };
            host.session.tick(&mut host.dht, 0);
            guest.session.tick(&mut guest.dht, 0);
            assert_eq!(host.dht.sent[0].0, SocketAddrV4::new(ip("192.168.1.255"), keys.lan_port(Role::Guest)));
            assert_eq!(guest.dht.sent[0].0, SocketAddrV4::new(ip("192.168.1.255"), keys.lan_port(Role::Host)));
            pump(10, &mut host, &mut guest, &link);
            let host_done = connected(host.session.tick(&mut host.dht, 20)).expect("host connected");
            let guest_done = connected(guest.session.tick(&mut guest.dht, 20)).expect("guest connected");
            assert_eq!((host_done.peer, guest_done.peer, host_done.password), (guest_at, host_at, guest_done.password));
        }
        // The broadcast repeats every 500 ms and never goes to 255.255.255.255.
        let (mut host, mut dht) = (session(Role::Host, Some(host_lan)), Fake::default());
        let mut at = Vec::new();
        for now in (0..=1_200).step_by(100) {
            host.tick(&mut dht, now);
            for to in destinations(&mut dht) { assert_eq!(*to.ip(), ip("192.168.1.255")); at.push(now); }
        }
        assert_eq!(at, [0, 500, 1_000]);
        // Without a usable interface a private source is out of scope.
        let mut alone = side(Role::Host, None);
        alone.session.datagram(&mut alone.dht, 0, guest_at, auth::probe(&keys, Role::Guest, 0, &GUEST_NONCE).as_slice());
        assert!(alone.dht.sent.is_empty() && !alone.session.counts().heard);
    }

    #[test]
    fn the_main_id_is_registered_before_the_same_network_ids() {
        // The adapter serves publications in the order they were registered, one a second.
        let keys = keys();
        let (host_lan, ..) = home();
        let (mut host, mut dht) = (session(Role::Host, Some(host_lan)), Fake::default());
        for now in [0, 30_000, 60_000] {
            dht.searches.clear();
            host.tick(&mut dht, now);
            assert_eq!(dht.searches[0], (keys.id(Role::Host, false), Publish::Implied), "at {now}");
            let words = dht.searches.iter().position(|(_, publish)| matches!(publish, Publish::Port(_)));
            assert_eq!(words, Some(1), "the implied-port id first, then the words, at {now}");
            assert_eq!(dht.searches.iter().filter(|(_, publish)| matches!(publish, Publish::Port(_))).count(), 3);
        }
    }

    #[test]
    fn lan_words_are_published_masked_and_a_peer_endpoint_counts_only_from_our_egress_and_on_our_subnet() {
        let keys = keys();
        let (host_lan, guest_lan, host_at, _) = home();
        // 192.168.1.10 and the host's LAN port 55008 under the host masks of the test vectors.
        let (mut host, mut dht) = (session(Role::Host, Some(host_lan)), Fake::default());
        host.tick(&mut dht, 0);
        let words = [0xc0a8 ^ 0x1a36, 0x010a ^ 0xac8e, 55008 ^ 0x634b];
        let published: Vec<_> = (0..3).map(|word| (keys.lan_id(Role::Host, word), Publish::Port(words[usize::from(word)]))).collect();
        assert_eq!(dht.searches[1..4], published);
        assert_eq!(dht.searches[6..], [0, 1, 2].map(|word| (keys.lan_id(Role::Guest, word), Publish::No)));
        dht.searches.clear();
        host.tick(&mut dht, 30_000);
        assert_eq!(dht.searches[1..4], published, "with the public mapping, every 30 s");
        // A word that would be port 0 cannot be stored: then no word is published.
        let (mut odd, mut dht) = (Session::new(Role::Host, self::keys(), HOST_NONCE, Some((host_lan, 0x634b)), 0), Fake::default());
        odd.tick(&mut dht, 0);
        assert!(dht.searches.iter().all(|(_, publish)| !matches!(publish, Publish::Port(_))));
        // Without a qualified subnet: no words either way.
        let (mut plain, mut dht) = (session(Role::Host, None), Fake::default());
        plain.tick(&mut dht, 0);
        assert_eq!(dht.searches.len(), 3);

        let egress = ip("93.184.216.7");
        let entries = |ip: Ipv4Addr, words: [u16; 3]| words.map(|word| [SocketAddrV4::new(ip, word)]);
        let offer = |guest: &mut Session, from: Ipv4Addr, words: [u16; 3]| {
            for (word, entry) in entries(from, words).iter().enumerate() { guest.values(10, ip("8.8.4.1"), &keys.lan_id(Role::Host, word as u8), entry); }
        };
        let fresh = || {
            let mut guest = session(Role::Guest, Some(guest_lan));
            guest.observed(0, node(1), SocketAddrV4::new(egress, 40_000));
            guest
        };
        let encode = |ip: Ipv4Addr, port: u16| [(u32::from(ip) >> 16) as u16 ^ 0x1a36, u32::from(ip) as u16 ^ 0xac8e, port ^ 0x634b];
        // The host's words from a node entry with our own public address: one LAN hint.
        let (mut guest, mut dht) = (fresh(), Fake::default());
        offer(&mut guest, egress, words);
        assert_eq!(guest.counts().pending, 1);
        let second = *node(9).ip();
        assert!(!guest.pending[0].corroborated);
        guest.values(10, second, &keys.lan_id(Role::Host, 0), &[public(77, 1)]);
        assert!(!guest.pending[0].corroborated, "other egress cannot confirm a cached LAN hint");
        guest.tick(&mut dht, 10);
        assert!(destinations(&mut dht).contains(&host_at));
        // Two of three words are nothing yet; words under another public address never count.
        let mut guest = fresh();
        guest.values(10, ip("8.8.4.1"), &keys.lan_id(Role::Host, 0), &entries(egress, words)[0]);
        guest.values(10, ip("8.8.4.1"), &keys.lan_id(Role::Host, 2), &entries(egress, words)[2]);
        offer(&mut guest, ip("93.184.216.8"), words);
        assert_eq!(guest.counts().pending, 0);
        // Decoded addresses that are not another host of our own subnet are not probed.
        for (inside, port) in [("192.168.2.10", 55008), ("192.168.1.20", 55008), ("192.168.1.255", 55008), ("192.168.1.0", 55008), ("93.184.216.9", 55008), ("192.168.1.10", 0)] {
            let mut guest = fresh();
            offer(&mut guest, egress, encode(ip(inside), port));
            assert_eq!(guest.counts().pending, 0, "{inside}:{port}");
        }
        // No subnet of our own: the words are not even looked at.
        let mut guest = session(Role::Guest, None);
        guest.observed(0, node(1), SocketAddrV4::new(egress, 40_000));
        offer(&mut guest, egress, words);
        assert_eq!(guest.counts().pending, 0);
    }

    #[test]
    fn crossed_lan_and_public_routes_end_on_the_route_the_guest_selects() {
        let (host_lan, guest_lan, host_lan_at, guest_lan_at) = home();
        let (host_pub, guest_pub) = (public(1, 5000), public(1, 6000));
        let (mut host, mut guest) = (side(Role::Host, Some(host_lan)), side(Role::Guest, Some(guest_lan)));
        // The router hairpins: the host probes the guest's public mapping while the guest's
        // broadcast reaches the host over the LAN. Both routes carry authentic datagrams.
        let link = move |from_host: bool, to: SocketAddrV4| {
            if from_host {
                if to == guest_pub { Some(host_pub) } else { (to == guest_lan_at).then_some(host_lan_at) }
            } else if to == host_pub { Some(guest_pub) }
            else { (to == host_lan_at || *to.ip() == ip("192.168.1.255")).then_some(guest_lan_at) }
        };
        host.session.values(0, ip("8.8.4.1"), &peer_id(Role::Host), &[guest_pub]);
        host.session.tick(&mut host.dht, 0);
        guest.session.tick(&mut guest.dht, 0);
        pump(10, &mut host, &mut guest, &link);
        let host_done = connected(host.session.tick(&mut host.dht, 20)).expect("host connected");
        let guest_done = connected(guest.session.tick(&mut guest.dht, 20)).expect("guest connected");
        // One route on both ends: the one the guest's first verifying ACK arrived on.
        let pair = (host_done.peer, guest_done.peer);
        assert!(pair == (guest_pub, host_pub) || pair == (guest_lan_at, host_lan_at), "{pair:?}");
        assert_eq!(host_done.password, guest_done.password);
    }

    #[test]
    fn a_lost_final_ack_is_recovered_by_the_responder_and_only_for_the_verified_tuple() {
        let keys = keys();
        let (mut host, mut guest) = (side(Role::Host, None), side(Role::Guest, None));
        let (host_at, guest_at, elsewhere) = (public(1, 5000), public(2, 6000), public(3, 7000));
        guest.session.values(0, ip("8.8.4.1"), &peer_id(Role::Guest), &[host_at]);
        guest.session.tick(&mut guest.dht, 0);
        let (_, guest_probe) = guest.dht.sent.remove(0);
        host.session.datagram(&mut host.dht, 10, guest_at, &guest_probe);
        let (_, host_ack) = host.dht.sent.remove(0);
        guest.session.datagram(&mut guest.dht, 20, host_at, &host_ack);
        // The guest's completing ACK left the socket and is lost on the way.
        assert_eq!(destinations(&mut guest.dht), [host_at]);
        let mut done = connected(guest.session.tick(&mut guest.dht, 30)).expect("guest connected");
        assert!(running(host.session.tick(&mut host.dht, 110)).is_some(), "the host is not verified");
        // The host keeps probing the source the guest spoke from; the responder answers it.
        let (to, host_probe) = host.dht.sent.remove(0);
        assert_eq!(to, guest_at);
        assert_eq!(done.responder.answer(120, elsewhere, &host_probe), None, "another source");
        assert_eq!(done.responder.answer(120, host_at, auth::probe(&keys, Role::Host, 0, &[9; 16]).as_slice()), None, "another nonce");
        assert_eq!(done.responder.answer(120, host_at, &host_ack), None, "not a PROBE");
        assert_eq!(done.responder.answer(120, host_at, auth::probe(&keys, Role::Guest, 0, &HOST_NONCE).as_slice()), None, "our own role");
        let recovery = done.responder.answer(120, host_at, &host_probe).expect("the precomputed ACK");
        assert_eq!(recovery, auth::ack(&keys, Role::Guest, 0, &GUEST_NONCE, &HOST_NONCE));
        host.session.datagram(&mut host.dht, 130, guest_at, recovery.as_slice());
        let host_done = connected(host.session.tick(&mut host.dht, 140)).expect("host connected");
        assert_eq!((host_done.peer, host_done.password), (guest_at, done.password));
        // Twenty replies and ten seconds, whichever ends first.
        for _ in 0..19 { assert!(done.responder.answer(200, host_at, &host_probe).is_some()); }
        assert_eq!(done.responder.answer(200, host_at, &host_probe), None);
        assert!(done.responder.expired(200));
        let mut late = meet(true).1;
        assert!(late.responder.answer(140 + 9_999, public(1, 5000), auth::probe(&keys, Role::Host, 0, &HOST_NONCE).as_slice()).is_some());
        assert_eq!(late.responder.answer(140 + 10_000, public(1, 5000), auth::probe(&keys, Role::Host, 0, &HOST_NONCE).as_slice()), None);
    }

    #[test]
    fn a_probe_earns_one_window_per_source_and_nonce_and_a_replay_cannot_renew_it() {
        let keys = keys();
        let (mut host, mut dht) = (session(Role::Host, None), Fake::default());
        // This test runs past the no-node timeout, so model a live DHT.
        let source = public(9, 9000);
        host.observed(0, node(1), public(1, 1));
        let replay = auth::probe(&keys, Role::Guest, 0, &[5; 16]);
        host.datagram(&mut dht, 0, source, replay.as_slice());
        assert_eq!(host.counts().windows, 1);
        // The same datagram again and again: answered under the ceilings, the window still ends
        // 10 s after the first one.
        let mut probes = Vec::new();
        for now in (100..=12_000).step_by(100) {
            host.datagram(&mut dht, now, source, replay.as_slice());
            dht.sent.clear();
            host.tick(&mut dht, now);
            if destinations(&mut dht).contains(&source) { probes.push(now); }
        }
        assert_eq!(probes.last(), Some(&9_900));
        assert_eq!(host.counts().windows, 0);
        // Four sources at most; a fifth takes the place of the oldest.
        for n in 0..5u8 { host.datagram(&mut dht, 20_000 + u64::from(n), public(20 + n, 1), auth::probe(&keys, Role::Guest, 0, &[n; 16]).as_slice()); }
        assert_eq!(host.counts().windows, 4);
        dht.sent.clear();
        host.tick(&mut dht, 20_200);
        assert_eq!(destinations(&mut dht), (1..5).map(|n| public(20 + n, 1)).collect::<Vec<_>>());
        // At 256 remembered pairs a new PROBE is still answered but earns no window.
        let mut now = 40_000;
        for n in 0..300u16 {
            now += 200;
            host.tick(&mut dht, now);
            host.datagram(&mut dht, now, public(100, 1000 + n), auth::probe(&keys, Role::Guest, 0, &[7; 16]).as_slice());
        }
        host.tick(&mut dht, now + 11_000);
        assert_eq!(host.counts().windows, 0);
        dht.sent.clear();
        host.datagram(&mut dht, now + 12_000, public(101, 1), auth::probe(&keys, Role::Guest, 0, &[8; 16]).as_slice());
        assert_eq!(destinations(&mut dht), [public(101, 1)], "answered");
        assert_eq!(host.counts().windows, 0, "no fresh priority");
        // An ACK that echoes our nonce still completes at once.
        host.datagram(&mut dht, now + 12_100, public(102, 1), auth::ack(&keys, Role::Guest, 0, &GUEST_NONCE, &HOST_NONCE).as_slice());
        assert_eq!(connected(host.tick(&mut dht, now + 12_100)).map(|done| done.peer), Some(public(102, 1)));
    }

    #[test]
    fn replies_stay_under_10_per_endpoint_and_40_in_total_with_one_slot_kept_for_completion() {
        let keys = keys();
        let (mut host, mut dht) = (session(Role::Host, None), Fake::default());
        let noisy = public(50, 5000);
        for n in 0..30u8 { host.datagram(&mut dht, 1_000 + u64::from(n), noisy, auth::probe(&keys, Role::Guest, 0, &[n; 16]).as_slice()); }
        assert_eq!(destinations(&mut dht).len(), 9, "the tenth slot of an endpoint is kept");
        for n in 0..60u8 { host.datagram(&mut dht, 1_100, public(60 + n, 5000), auth::probe(&keys, Role::Guest, 0, &[n; 16]).as_slice()); }
        assert_eq!(destinations(&mut dht).len(), 30, "39 in the second");
        // The completing ACK takes the kept slot, even from the noisy endpoint.
        host.datagram(&mut dht, 1_200, noisy, auth::ack(&keys, Role::Guest, 0, &GUEST_NONCE, &HOST_NONCE).as_slice());
        assert_eq!(destinations(&mut dht), [noisy]);
        assert!(connected(host.tick(&mut dht, 1_200)).is_some());
        // The ceilings roll: a second later a fresh session answers again.
        let (mut host, mut dht) = (session(Role::Host, None), Fake::default());
        for n in 0..30u8 { host.datagram(&mut dht, 1_000, noisy, auth::probe(&keys, Role::Guest, 0, &[n; 16]).as_slice()); }
        host.datagram(&mut dht, 1_999, noisy, auth::probe(&keys, Role::Guest, 0, &[40; 16]).as_slice());
        assert_eq!(destinations(&mut dht).len(), 9);
        host.datagram(&mut dht, 2_000, noisy, auth::probe(&keys, Role::Guest, 0, &[41; 16]).as_slice());
        assert_eq!(destinations(&mut dht).len(), 1);
    }

    #[test]
    fn out_of_scope_sources_other_codes_our_own_role_and_symmetric_hints_change_nothing() {
        let keys = keys();
        let other = Keys::derive(b"87654321", TEST_COST);
        let (mut host, mut dht) = (session(Role::Host, None), Fake::default());
        let good = auth::probe(&keys, Role::Guest, 0, &GUEST_NONCE);
        for source in ["127.0.0.1", "192.168.1.5", "10.0.0.1", "100.64.0.9", "169.254.1.1", "203.0.113.5", "198.18.0.1", "224.0.0.251", "255.255.255.255", "0.0.0.0"] {
            host.datagram(&mut dht, 0, SocketAddrV4::new(ip(source), 4000), good.as_slice());
        }
        host.datagram(&mut dht, 0, public(1, 4000), auth::probe(&other, Role::Guest, 0, &GUEST_NONCE).as_slice());
        host.datagram(&mut dht, 0, public(1, 4000), auth::probe(&keys, Role::Host, 0, &GUEST_NONCE).as_slice());
        host.datagram(&mut dht, 0, public(1, 4000), auth::ack(&keys, Role::Guest, 0, &GUEST_NONCE, &[9; 16]).as_slice());
        host.datagram(&mut dht, 0, public(1, 4000), &good.as_slice()[..39]);
        host.datagram(&mut dht, 0, public(1, 4000), b"d1:ad2:id20:abcdefghij0123456789e1:q4:ping1:t2:aa1:y1:qe");
        assert!(dht.sent.is_empty());
        // A stale-echo ACK is authentic for the code but earns nothing.
        assert_eq!(host.counts(), Counts { nodes: 0, pending: 0, active: 0, windows: 0, heard: true });
        // Entries on the peer's symmetric id are telemetry: never probed.
        host.values(0, ip("8.8.4.1"), &keys.id(Role::Guest, true), &[public(7, 7000)]);
        assert_eq!(running(host.tick(&mut dht, 0)), Some(Phase::Waiting));
        assert!(dht.sent.is_empty());
    }

    #[test]
    fn exhausted_bootstrap_fails_immediately_only_without_lan_or_a_node() {
        let mut dht = Fake::default();
        for role in [Role::Host, Role::Guest] {
            let mut empty = session(role, None);
            empty.bootstrap_finished(false);
            assert_eq!(failed(empty.tick(&mut dht, 1)), Some(Cause::DhtUnreachable));
            assert!(dht.searches.is_empty());
            let lan = Lan::usable(Ipv4Addr::new(10, 0, 0, 2), Ipv4Addr::from(0xffffff00));
            let mut local = session(role, lan);
            local.bootstrap_finished(false);
            assert!(running(local.tick(&mut dht, 1)).is_some());
            let mut seeded = session(role, None);
            seeded.bootstrap_finished(true);
            assert!(running(seeded.tick(&mut dht, 1)).is_some());
            assert_eq!(failed(seeded.tick(&mut dht, NO_NODE_MS)), Some(Cause::DhtUnreachable));
            dht.searches.clear();
        }
    }

    #[test]
    fn a_valid_dht_token_reply_needs_no_ip_echo_to_prove_reachability() {
        let mut guest = session(Role::Guest, None);
        guest.node_answered(1);
        assert_eq!(guest.nat_class(), nat::UNKNOWN);
        assert_eq!(guest.counts().nodes, 0);
        let mut dht = Fake::default();
        assert!(running(guest.tick(&mut dht, NO_NODE_MS)).is_some());
        assert_eq!(failed(guest.tick(&mut dht, GUEST_WAIT_MS)), Some(Cause::NoRoom));
    }

    #[test]
    fn the_waiting_limits_give_code_expired_no_room_no_direct_path_and_dht_unreachable() {
        let keys = keys();
        let lan = Lan::usable(ip("192.168.1.10"), ip("255.255.255.0"));
        let mut dht = Fake::default();
        // The host waits 15 minutes whatever it has seen; hints never move the limit.
        let mut host = session(Role::Host, None);
        host.observed(0, node(1), public(1, 1));
        host.values(899_000, ip("8.8.4.1"), &peer_id(Role::Host), &[public(2, 2)]);
        assert!(running(host.tick(&mut dht, 899_999)).is_some());
        assert_eq!(failed(host.tick(&mut dht, 900_000)), Some(Cause::CodeExpired));
        assert_eq!(failed(host.tick(&mut dht, 900_001)), Some(Cause::CodeExpired));
        // The guest waits 90 s.
        let mut guest = session(Role::Guest, None);
        guest.observed(0, node(1), public(1, 1));
        assert!(running(guest.tick(&mut dht, 89_999)).is_some());
        assert_eq!(failed(guest.tick(&mut dht, 90_000)), Some(Cause::NoRoom));
        // Symmetric on both sides.
        let mut guest = session(Role::Guest, None);
        for n in 0..3 { guest.observed(0, node(n), public(1, 4000 + u16::from(n))); }
        guest.values(10, ip("8.8.4.1"), &keys.id(Role::Host, true), &[public(2, 2)]);
        assert!(running(guest.tick(&mut dht, 10)).is_some(), "a symmetric entry does not end discovery early");
        assert_eq!(failed(guest.tick(&mut dht, 90_000)), Some(Cause::NoDirectPath));
        // The room was there (its PROBE arrived) but no route completed.
        let mut guest = session(Role::Guest, None);
        guest.observed(0, node(1), public(1, 1));
        guest.datagram(&mut dht, 5, public(2, 2), auth::probe(&keys, Role::Host, 0, &HOST_NONCE).as_slice());
        assert_eq!(failed(guest.tick(&mut dht, 90_000)), Some(Cause::NoDirectPath));
        // No DHT node in 30 s and no local discovery; with local discovery the full wait.
        let mut guest = session(Role::Guest, None);
        assert_eq!(running(guest.tick(&mut dht, 29_999)), Some(Phase::Dht));
        assert_eq!(failed(guest.tick(&mut dht, 30_000)), Some(Cause::DhtUnreachable));
        let mut guest = session(Role::Guest, lan);
        assert!(running(guest.tick(&mut dht, 89_999)).is_some());
        assert_eq!(failed(guest.tick(&mut dht, 90_000)), Some(Cause::DhtUnreachable));
        let mut host = session(Role::Host, lan);
        assert!(running(host.tick(&mut dht, 899_999)).is_some());
        assert_eq!(failed(host.tick(&mut dht, 900_000)), Some(Cause::CodeExpired));
        // The limit is absolute at receive too: a valid ACK at the limit completes nothing.
        let mut guest = session(Role::Guest, None);
        dht.sent.clear();
        guest.datagram(&mut dht, 90_000, public(2, 2), auth::ack(&keys, Role::Host, 0, &HOST_NONCE, &GUEST_NONCE).as_slice());
        guest.values(90_000, ip("8.8.4.1"), &peer_id(Role::Guest), &[public(2, 2)]);
        assert!(dht.sent.is_empty());
        assert_eq!(guest.counts(), Counts::default());
        assert!(failed(guest.tick(&mut dht, 90_000)).is_some());
    }

    #[test]
    fn owed_ack_retries_respect_the_rolling_limit_and_the_selected_route() {
        let mut guest = session(Role::Guest, None);
        let mut dht = Fake::default();
        let host = public(1, 5678);
        let keys = keys();
        let probe = auth::probe(&keys, Role::Host, 1, &HOST_NONCE);
        for _ in 0..9 { guest.datagram(&mut dht, 0, host, probe.as_slice()); }
        assert_eq!(dht.sent.len(), 9);
        dht.down = true;
        guest.datagram(&mut dht, 0, host, auth::ack(&keys, Role::Host, 1, &HOST_NONCE, &GUEST_NONCE).as_slice());
        dht.down = false;
        assert_eq!(running(guest.tick(&mut dht, 999)), Some(Phase::Punching));
        assert_eq!(dht.sent.len(), 9);
        assert_eq!(connected(guest.tick(&mut dht, 1000)).unwrap().peer, host);
        assert_eq!(dht.sent.len(), 10);
    }

    #[test]
    fn a_writable_socket_at_expiry_cannot_rescue_an_owed_ack() {
        let mut guest = session(Role::Guest, None);
        let mut dht = Fake { down: true, ..Fake::default() };
        guest.observed(1, node(1), public(1, 1234));
        let ack = auth::ack(&keys(), Role::Host, 1, &HOST_NONCE, &GUEST_NONCE);
        guest.datagram(&mut dht, GUEST_WAIT_MS - 1, public(2, 5678), ack.as_slice());
        dht.down = false;
        assert_eq!(failed(guest.tick(&mut dht, GUEST_WAIT_MS)), Some(Cause::NoDirectPath));
        assert!(dht.sent.is_empty());
    }

    #[test]
    fn a_blocked_final_ack_does_not_duplicate_a_successful_reply_in_the_same_window() {
        let mut guest = session(Role::Guest, None);
        let mut dht = Fake { down: true, ..Fake::default() };
        let host = public(1, 1234);
        guest.datagram(&mut dht, 0, host, auth::ack(&keys(), Role::Host, 1, &HOST_NONCE, &GUEST_NONCE).as_slice());
        dht.down = false;
        let p = auth::probe(&keys(), Role::Host, 1, &HOST_NONCE);
        guest.datagram(&mut dht, 5, host, p.as_slice());
        assert!(connected(guest.tick(&mut dht, 5)).is_some());
        assert_eq!(dht.sent.len(), 1);
    }

    #[test]
    fn an_unsent_completing_ack_is_owed_and_connected_waits_until_it_left() {
        let keys = keys();
        let (mut guest, mut dht) = (session(Role::Guest, None), Fake::default());
        let host_at = public(1, 5000);
        dht.down = true;
        guest.datagram(&mut dht, 10, host_at, auth::ack(&keys, Role::Host, 0, &HOST_NONCE, &GUEST_NONCE).as_slice());
        assert!(running(guest.tick(&mut dht, 20)).is_some(), "verified, but the ACK never left");
        assert!(running(guest.tick(&mut dht, 30)).is_some());
        dht.down = false;
        let done = connected(guest.tick(&mut dht, 40)).expect("connected once the ACK left");
        assert_eq!(dht.sent, [(host_at, auth::ack(&keys, Role::Guest, 0, &GUEST_NONCE, &HOST_NONCE).as_slice().to_vec())]);
        assert_eq!((done.peer, done.connect_ms), (host_at, 40));
        // The limit still holds while the ACK is owed.
        let (mut guest, mut dht) = (session(Role::Guest, None), Fake { down: true, ..Fake::default() });
        guest.datagram(&mut dht, 10, host_at, auth::ack(&keys, Role::Host, 0, &HOST_NONCE, &GUEST_NONCE).as_slice());
        assert_eq!(failed(guest.tick(&mut dht, 90_000)), Some(Cause::NoDirectPath));
    }
}
