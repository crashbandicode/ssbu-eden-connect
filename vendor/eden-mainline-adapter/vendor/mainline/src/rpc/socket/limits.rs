//! How much one socket may ask the DHT, whoever it works for: a waiting host, a joining guest or a volunteer. Public
//! nodes drop or ban who asks too often: libtorrent shuts out for five minutes who sends 50 packets in ten seconds
//! (dos_blocker.cpp), and lets its own node send 8,000 bytes a second, about 4,000 of our requests a minute.
use std::{collections::HashMap, net::Ipv4Addr, time::{Duration, Instant}};

/// All requests of any sixty seconds.
pub const PER_MINUTE: u32 = 3_600;
/// The last of them go only to announces and to questions to the nodes that hold a room's record.
pub const KEPT_FOR_ROOMS: u32 = 600;
/// And the last of those to announces alone: without them every search was for nothing.
pub const KEPT_FOR_ANNOUNCES: u32 = 100;
/// One node: this many at once, and after that one a second.
pub const NODE_BURST: u32 = 30;
const NODE_SPACING: Duration = Duration::from_secs(1);
/// A node that left two requests unanswered is asked again after this long, then after twice as long each time.
const SILENT_AFTER: u8 = 2;
const SILENCE: Duration = Duration::from_secs(4);
const SILENCE_MAX: Duration = Duration::from_secs(64);
/// Nodes remembered before the ones that have nothing to remember are dropped.
const NODES: usize = 512;
/// One bucket a second, and one more: sixty seconds that begin inside a bucket touch the next one too.
const BUCKETS: usize = 61;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind {
    Announce,
    /// A question to a node that holds a room's record, or the search for where a room is announced.
    Room,
    Search,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) enum Refusal {
    /// Not now: the same request may go out at this time.
    Until(Instant),
    /// The node does not answer; the caller goes on without it.
    Silent,
}

#[derive(Debug)]
struct Node {
    /// When the burst is whole again.
    whole_at: Instant,
    unanswered: u8,
    quiet_until: Instant,
}

impl Node {
    fn ready_at(&self) -> Option<Instant> { self.whole_at.checked_sub(NODE_SPACING * (NODE_BURST - 1)) }
}

#[derive(Debug)]
pub(super) struct Limits {
    began: Instant,
    buckets: [u16; BUCKETS],
    second: u64,
    nodes: HashMap<Ipv4Addr, Node>,
    last_answer: Option<Instant>,
}

impl Limits {
    pub(super) fn new(now: Instant) -> Self {
        Self { began: now, buckets: [0; BUCKETS], second: 0, nodes: HashMap::new(), last_answer: None }
    }

    fn turn(&mut self, now: Instant) {
        let second = now.saturating_duration_since(self.began).as_secs();
        for passed in self.second + 1..=second.min(self.second + BUCKETS as u64) {
            self.buckets[(passed % BUCKETS as u64) as usize] = 0;
        }
        self.second = self.second.max(second);
    }

    /// When this node may be asked again, if it may not now.
    pub(super) fn node_ready_at(&self, node: Ipv4Addr, now: Instant) -> Option<Instant> {
        self.nodes.get(&node).and_then(Node::ready_at).filter(|ready| now < *ready)
    }

    fn asked(&self) -> u32 { self.buckets.iter().map(|count| u32::from(*count)).sum() }

    /// Whether ordinary searches have to wait.
    pub(super) fn minute_spent(&mut self, now: Instant) -> bool {
        self.turn(now);
        self.asked() >= PER_MINUTE - KEPT_FOR_ROOMS
    }

    pub(super) fn check(&mut self, node: Ipv4Addr, now: Instant, kind: Kind) -> Result<(), Refusal> {
        self.turn(now);
        if let Some(node) = self.nodes.get(&node) {
            if node.unanswered >= SILENT_AFTER && now < node.quiet_until { return Err(Refusal::Silent); }
            if let Some(ready) = node.ready_at().filter(|ready| now < *ready) { return Err(Refusal::Until(ready)); }
        }
        let limit = match kind {
            Kind::Announce => PER_MINUTE,
            Kind::Room => PER_MINUTE - KEPT_FOR_ANNOUNCES,
            Kind::Search => PER_MINUTE - KEPT_FOR_ROOMS,
        };
        if self.asked() >= limit {
            return Err(Refusal::Until(now + Duration::from_secs(1)));
        }
        Ok(())
    }

    pub(super) fn sent(&mut self, node: Ipv4Addr, now: Instant) {
        self.turn(now);
        let bucket = &mut self.buckets[(self.second % BUCKETS as u64) as usize];
        *bucket = bucket.saturating_add(1);
        if self.nodes.len() >= NODES && !self.nodes.contains_key(&node) {
            self.nodes.retain(|_, node| node.whole_at > now || (node.unanswered != 0 && now < node.quiet_until + SILENCE_MAX));
        }
        let node = self.nodes.entry(node).or_insert(Node { whole_at: now, unanswered: 0, quiet_until: now });
        node.whole_at = node.whole_at.max(now) + NODE_SPACING;
    }

    pub(super) fn answered(&mut self, node: Ipv4Addr, now: Instant) {
        self.last_answer = Some(now);
        if let Some(node) = self.nodes.get_mut(&node) { node.unanswered = 0; }
    }

    /// A request ran out. It counts only if somebody answered meanwhile: a player whose own network was away must not
    /// find every node shut afterwards.
    pub(super) fn ran_out(&mut self, node: Ipv4Addr, sent_at: Instant, now: Instant) {
        if self.last_answer.is_none_or(|at| at < sent_at) { return; }
        if let Some(node) = self.nodes.get_mut(&node) {
            node.unanswered = node.unanswered.saturating_add(1);
            if let Some(doubled) = node.unanswered.checked_sub(SILENT_AFTER) {
                node.quiet_until = now + (SILENCE * (1 << doubled.min(4))).min(SILENCE_MAX);
            }
        }
    }
}
