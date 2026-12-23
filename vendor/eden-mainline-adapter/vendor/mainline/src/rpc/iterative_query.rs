//! Manage iterative queries and their corresponding request/response.

use std::collections::HashMap;
use std::collections::HashSet;
use std::net::SocketAddrV4;
#[cfg(feature = "eden")]
use std::io::ErrorKind;

#[cfg(feature = "eden")]
const EDEN_SEED_LIMIT: usize = 64;

// Startup hints share the socket's existing admission limits. These requests
// never count as unresolved improving visits until a real node refers to them.
#[cfg(feature = "eden")]
#[derive(Debug)]
struct CacheVisits {
    waiting: Vec<SocketAddrV4>,
    sent: Vec<u32>,
    have_reply: bool,
}

#[cfg(feature = "eden")]
const CACHE_INFLIGHT: usize = 8;

#[cfg(feature = "eden")]
#[derive(Clone, Copy, Debug)]
pub(super) struct EdenVisit {
    pub address: SocketAddrV4,
    pub first_round: bool,
    pub order: u64,
    seed: bool,
}

#[cfg(feature = "eden")]
pub(super) enum EdenDispatch {
    Deferred,
    Sent,
    Rejected,
}

use tracing::{debug, trace};

use super::{socket::KrpcSocket, ClosestNodes};
use crate::common::{FindNodeRequestArguments, GetPeersRequestArguments, GetValueRequestArguments};
use crate::{
    common::{Id, Node, RequestSpecific, RequestTypeSpecific, MAX_BUCKET_SIZE_K},
    rpc::Response,
};

/// Aggregate diagnostics for a mutable GET query.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct GetMutableOutcome {
    /// Number of unique DHT nodes queried.
    pub queried: u32,
    /// Number of valid mutable values returned.
    pub values: u32,
    /// Number of `NoValues` responses returned.
    pub no_values: u32,
    /// Number of `NoMoreRecentValue` responses returned.
    pub no_more_recent: u32,
    /// Number of mutable value responses that failed validation.
    pub invalid_values: u32,
    /// Number of invalid response shapes returned.
    pub invalid_responses: u32,
    /// Number of KRPC error responses returned.
    pub krpc_errors: u32,
}

impl GetMutableOutcome {
    /// Return the number of nodes that returned a GET response before timing out.
    pub fn responded(&self) -> u32 {
        self.valid_responses() + self.invalid_values + self.invalid_responses + self.krpc_errors
    }

    /// Return the number of nodes that returned a valid GET response.
    pub fn valid_responses(&self) -> u32 {
        self.values + self.no_values + self.no_more_recent
    }

    /// Return the number of queried nodes that did not return a GET response before timeout.
    pub fn timed_out(&self) -> u32 {
        self.queried.saturating_sub(self.responded())
    }

    fn record_value(&mut self) {
        self.values += 1;
    }

    fn record_no_values(&mut self) {
        self.no_values += 1;
    }

    fn record_no_more_recent(&mut self) {
        self.no_more_recent += 1;
    }

    fn record_invalid_value(&mut self) {
        self.invalid_values += 1;
    }

    fn record_invalid_response(&mut self) {
        self.invalid_responses += 1;
    }

    fn record_krpc_error(&mut self) {
        self.krpc_errors += 1;
    }

    fn finish(mut self, queried: u32) -> Self {
        self.queried = queried;
        self
    }
}

/// An iterative process of concurrently sending a request to the closest known nodes to
/// the target, updating the routing table with closer nodes discovered in the responses, and
/// repeating this process until no closer nodes (that aren't already queried) are found.
#[derive(Debug)]
pub(crate) struct IterativeQuery {
    pub request: RequestSpecific,
    closest: ClosestNodes,
    responders: ClosestNodes,
    inflight_requests: Vec<u32>,
    query_requests: Vec<u32>,
    visited: HashSet<SocketAddrV4>,
    #[cfg(feature = "eden")]
    waiting: Vec<EdenVisit>,
    #[cfg(feature = "eden")]
    cache: Option<Box<CacheVisits>>,
    responses: Vec<Response>,
    mutable_outcome: GetMutableOutcome,
    public_address_votes: HashMap<SocketAddrV4, u16>,
}

#[derive(Debug)]
pub enum GetRequestSpecific {
    FindNode(FindNodeRequestArguments),
    GetPeers(GetPeersRequestArguments),
    GetValue(GetValueRequestArguments),
}

impl GetRequestSpecific {
    pub fn target(&self) -> &Id {
        match self {
            GetRequestSpecific::FindNode(args) => &args.target,
            GetRequestSpecific::GetPeers(args) => &args.info_hash,
            GetRequestSpecific::GetValue(args) => &args.target,
        }
    }
}

impl IterativeQuery {
    pub fn new(requester_id: Id, target: Id, request: GetRequestSpecific) -> Self {
        let request_type = match request {
            GetRequestSpecific::FindNode(s) => RequestTypeSpecific::FindNode(s),
            GetRequestSpecific::GetPeers(s) => RequestTypeSpecific::GetPeers(s),
            GetRequestSpecific::GetValue(s) => RequestTypeSpecific::GetValue(s),
        };

        trace!(?target, ?request_type, "New Query");

        Self {
            request: RequestSpecific {
                requester_id,
                request_type,
            },

            closest: ClosestNodes::new(target),
            responders: ClosestNodes::new(target),

            inflight_requests: Vec::new(),
            query_requests: Vec::new(),
            visited: HashSet::new(),
            #[cfg(feature = "eden")]
            waiting: Vec::new(),
            #[cfg(feature = "eden")]
            cache: None,

            responses: Vec::new(),
            mutable_outcome: GetMutableOutcome::default(),

            public_address_votes: HashMap::new(),
        }
    }

    // === Getters ===

    pub fn target(&self) -> Id {
        self.responders.target()
    }

    /// Closest nodes according to other nodes.
    pub fn closest(&self) -> &ClosestNodes {
        &self.closest
    }

    /// Return the closest responding nodes after the query is done.
    pub fn responders(&self) -> &ClosestNodes {
        &self.responders
    }

    pub fn responses(&self) -> &[Response] {
        &self.responses
    }

    pub fn mutable_outcome(&self) -> GetMutableOutcome {
        self.mutable_outcome
            .clone()
            .finish(self.visited.len() as u32)
    }

    pub fn best_address(&self) -> Option<SocketAddrV4> {
        let mut max = 0_u16;
        let mut best_addr = None;

        for (addr, count) in self.public_address_votes.iter() {
            if *count > max {
                max = *count;
                best_addr = Some(*addr);
            };
        }

        best_addr
    }

    // === Public Methods ===

    /// Force start query traversal by visiting closest nodes.
    pub fn start(&mut self, socket: &mut KrpcSocket) {
        #[cfg(feature = "eden")]
        if socket.eden_enabled() {
            self.queue_closest(socket, true);
            return;
        }
        self.visit_closest(socket);
    }

    /// Add a candidate node to query on next tick if it is among the closest nodes.
    pub fn add_candidate(&mut self, node: Node) {
        // ready for a ipv6 routing table?
        self.closest.add(node);
    }

    /// Add a vote for this node's address.
    pub fn add_address_vote(&mut self, address: SocketAddrV4) {
        self.public_address_votes
            .entry(address)
            .and_modify(|counter| *counter += 1)
            .or_insert(1);
    }

    /// Visit explicitly given addresses, and add them to the visited set.
    /// only used from the Rpc when calling bootstrapping nodes.
    pub fn visit(&mut self, socket: &mut KrpcSocket, address: SocketAddrV4) {
        #[cfg(feature = "eden")]
        if socket.eden_enabled() {
            self.queue_eden_visit(socket, address, true, true);
            return;
        }
        let tid = socket.request(address, self.request.clone());
        self.inflight_requests.push(tid);
        self.query_requests.push(tid);

        let tid = socket.request(
            address,
            RequestSpecific {
                requester_id: Id::random(),
                request_type: RequestTypeSpecific::Ping,
            },
        );
        self.inflight_requests.push(tid);

        self.visited.insert(address);
    }

    #[cfg(feature = "eden")]
    pub(super) fn visit_seed(&mut self, socket: &mut KrpcSocket, address: SocketAddrV4) {
        self.queue_eden_visit(socket, address, true, true);
    }

    #[cfg(feature = "eden")]
    fn queue_eden_visit(
        &mut self, socket: &mut KrpcSocket, address: SocketAddrV4, first_round: bool, seed: bool,
    ) {
        let limit = if seed { EDEN_SEED_LIMIT } else { MAX_BUCKET_SIZE_K };
        if self.visited.contains(&address)
            || self.waiting.iter().any(|item| item.address == address)
            || self.waiting.iter().filter(|item| item.seed == seed).count() == limit
        {
            return;
        }
        if let Some(cache) = &mut self.cache {
            cache.waiting.retain(|queued| *queued != address);
        }
        self.waiting.push(EdenVisit { address, first_round, order: socket.next_eden_visit(), seed });
    }

    #[cfg(feature = "eden")]
    pub(super) fn queue_closest(&mut self, socket: &mut KrpcSocket, first_round: bool) {
        let candidates = self.closest_candidates().filter(|address| !self.visited.contains(address))
            .collect::<Vec<_>>();
        for address in candidates {
            self.queue_eden_visit(socket, address, first_round, false);
        }
    }

    #[cfg(feature = "eden")]
    pub(super) fn eden_waiting(&self) -> &[EdenVisit] {
        &self.waiting
    }

    #[cfg(feature = "eden")]
    pub(super) fn eden_is_ranked(&self, address: SocketAddrV4) -> bool {
        self.closest_candidates().any(|candidate| candidate == address)
    }

    #[cfg(feature = "eden")]
    fn eden_has_pending(&self) -> bool {
        !self.waiting.is_empty() || self.closest_candidates().any(|address| !self.visited.contains(&address))
    }

    #[cfg(feature = "eden")]
    fn eden_counts_for_completion(&self, tid: u32, address: SocketAddrV4) -> bool {
        // A live referral independently promotes an already-sent hint.
        // Never wait on a saved address alone once useful traffic arrives.
        !self.eden_from_cache(tid) || self.closest.nodes().iter().any(|node| node.address() == address)
    }

    #[cfg(feature = "eden")]
    pub(super) fn eden_settle_blocked(&self, socket: &KrpcSocket, farthest: Id) -> bool {
        let cutoff = farthest.xor(&self.target());
        let could_improve = |address| {
            // An unknown seed can still return an improving responder.
            self.closest.nodes().iter().find(|node| node.address() == address)
                .is_none_or(|node| node.id().xor(&self.target()) <= cutoff)
        };
        self.waiting.iter().any(|visit| could_improve(visit.address))
            || self.closest_candidates().any(|address| !self.visited.contains(&address) && could_improve(address))
            || self.inflight_requests.iter().any(|tid| {
                socket.eden_inflight_destination(*tid).is_some_and(|address| {
                    self.eden_counts_for_completion(*tid, address) && could_improve(address)
                })
            })
    }

    // The queue and visited set are unchanged until a send succeeds or fails permanently.
    #[cfg(feature = "eden")]
    pub(super) fn send_eden_visit(&mut self, socket: &mut KrpcSocket, visit: EdenVisit) -> EdenDispatch {
        let (tid, result) = socket.try_request(visit.address, self.request.clone());
        if result.as_ref().is_err_and(|error| error.kind() == ErrorKind::WouldBlock) {
            return EdenDispatch::Deferred;
        }

        self.waiting.retain(|queued| queued.order != visit.order);
        self.visited.insert(visit.address);
        if result.is_ok() {
            self.inflight_requests.push(tid);
            self.query_requests.push(tid);
            EdenDispatch::Sent
        } else {
            EdenDispatch::Rejected
        }
    }

    #[cfg(feature = "eden")]
    pub(super) fn queue_cache(&mut self, mut candidates: Vec<SocketAddrV4>) {
        candidates.retain(|address| !self.visited.contains(address)
            && !self.waiting.iter().any(|visit| visit.address == *address));
        if candidates.len() > CACHE_INFLIGHT {
            // Hints are ordered by freshness, then distance. Keep half of the
            // first wave for the leading hints and spread the other slots over the rest,
            // so a silent nearest prefix need not block all useful probes.
            let nearest = CACHE_INFLIGHT / 2;
            let alternates = CACHE_INFLIGHT - nearest;
            let tail = candidates.len() - nearest;
            for index in 0..alternates {
                let from = nearest + ((index + 1) * tail).div_ceil(alternates) - 1;
                candidates[nearest + index..=from].rotate_right(1);
            }
        }
        if !candidates.is_empty() {
            self.cache = Some(Box::new(CacheVisits {
                waiting: candidates, sent: Vec::new(), have_reply: false,
            }));
        }
    }

    #[cfg(feature = "eden")]
    pub(super) fn send_cache(
        &mut self, socket: &mut KrpcSocket, occupied_ips: &mut HashSet<std::net::Ipv4Addr>,
        mut sent: impl FnMut(SocketAddrV4, u32),
    ) -> u32 {
        let Some(cache) = &mut self.cache else { return 0; };
        cache.sent.retain(|tid| socket.inflight(*tid));
        // Ordinary visits have already run. Keep a bounded number of hints
        // outstanding and preserve the remaining turns on each IP.
        let mut refused = 0u32;
        let mut index = 0;
        while index < cache.waiting.len() && occupied_ips.len() < CACHE_INFLIGHT
            && !socket.eden_global_limit()
        {
            let address = cache.waiting[index];
            if occupied_ips.contains(address.ip())
                || socket.eden_rate_ready_at(address, crate::eden_now()).is_some()
            {
                index += 1;
                continue;
            }
            let (tid, result) = socket.try_request(address, self.request.clone());
            if result.as_ref().is_err_and(|error| error.kind() == ErrorKind::WouldBlock) {
                refused = refused.saturating_add(1);
                index += 1;
                continue;
            }
            cache.waiting.remove(index);
            if result.is_ok() {
                self.visited.insert(address);
                self.inflight_requests.push(tid);
                self.query_requests.push(tid);
                cache.sent.push(tid);
                occupied_ips.insert(*address.ip());
                sent(address, tid);
            }
        }
        refused
    }

    #[cfg(feature = "eden")]
    pub(super) fn eden_from_cache(&self, tid: u32) -> bool {
        self.cache.as_ref().is_some_and(|cache| cache.sent.contains(&tid))
    }

    #[cfg(feature = "eden")]
    pub(super) fn eden_cache_active(&self, socket: &KrpcSocket) -> bool {
        self.cache.as_ref().is_some_and(|cache| !cache.waiting.is_empty()
            || cache.sent.iter().any(|tid| socket.inflight(*tid)))
    }

    #[cfg(feature = "eden")]
    pub(super) fn record_eden_peer_reply(&mut self) {
        if let Some(cache) = &mut self.cache {
            cache.have_reply = true;
        }
    }

    // Replace one overdue main get_peers, retaining this traversal and every
    // other request. No new visit to a queued or already queried alternate.
    #[cfg(feature = "eden")]
    pub(super) fn retry_token(
        &mut self, socket: &mut KrpcSocket, alternatives: &[SocketAddrV4], now: std::time::Instant,
    ) -> bool {
        let Some((old, original)) = self.query_requests.iter().find_map(|&tid| {
            if self.eden_from_cache(tid) { return None; }
            socket.eden_token_probe(tid, self.target(), now).map(|from| (tid, from))
        }) else { return false; };
        let address = alternatives.iter().copied().find(|candidate| {
            candidate.ip() != original.ip() && !self.visited.contains(candidate)
                && !self.waiting.iter().any(|visit| visit.address == *candidate)
                && socket.eden_rate_ready_at(*candidate, now).is_none()
        }).unwrap_or(original);
        let (tid, result) = socket.try_request(address, self.request.clone());
        if result.is_err() { return false; }
        socket.retire_eden_probe(old, original);
        self.visited.insert(address);
        self.inflight_requests.push(tid);
        self.query_requests.push(tid);
        true
    }

    /// Return true if a response (by transaction_id) is expected by this query.
    pub fn is_inflight(&self, tid: u32) -> bool {
        self.inflight_requests.contains(&tid)
    }

    /// Return true if the transaction belongs to the primary query request, not the liveness ping.
    pub fn is_inflight_query_request(&self, tid: u32) -> bool {
        self.query_requests.contains(&tid)
    }

    /// Add a node that responded with a token as a probable storage node.
    pub fn add_responding_node(&mut self, node: Node) {
        self.responders.add(node)
    }

    /// Store received response.
    pub fn response(&mut self, from: SocketAddrV4, response: Response) {
        let target = self.target();

        debug!(?target, ?response, ?from, "Query got response");

        self.responses.push(response.to_owned());
    }

    pub fn record_mutable_value(&mut self) {
        self.mutable_outcome.record_value();
    }

    pub fn record_no_values(&mut self) {
        self.mutable_outcome.record_no_values();
    }

    pub fn record_no_more_recent(&mut self) {
        self.mutable_outcome.record_no_more_recent();
    }

    pub fn record_invalid_response(&mut self) {
        self.mutable_outcome.record_invalid_response();
    }

    pub fn record_krpc_error(&mut self) {
        self.mutable_outcome.record_krpc_error();
    }

    pub fn record_invalid_mutable_value(&mut self) {
        self.mutable_outcome.record_invalid_value();
    }

    /// Query closest nodes for this query's target and message.
    ///
    /// Returns true if it is done.
    pub fn tick(&mut self, socket: &mut KrpcSocket) -> bool {
        #[cfg(feature = "eden")]
        if socket.eden_enabled() {
            if self.eden_has_pending() {
                return false;
            }
            if let Some(cache) = &self.cache {
                if !cache.have_reply && self.eden_cache_active(socket) {
                    return false;
                }
                if cache.have_reply {
                    return !self.inflight_requests.iter().any(|&tid| {
                        socket.eden_inflight_destination(tid)
                            .is_some_and(|address| self.eden_counts_for_completion(tid, address))
                    });
                }
            }
        } else {
            self.visit_closest(socket);
        }
        #[cfg(not(feature = "eden"))]
        self.visit_closest(socket);

        let done = !self
            .inflight_requests
            .iter()
            .any(|&tid| socket.inflight(tid));

        if done {
            debug!(id=?self.target(), closest = ?self.closest.len(), visited = ?self.visited.len(), responders = ?self.responders.len(), "Done query");
        };

        done
    }

    // === Private Methods ===

    fn closest_candidates(&self) -> impl Iterator<Item = SocketAddrV4> + '_ {
        self.closest.nodes().iter().take(MAX_BUCKET_SIZE_K).map(Node::address)
    }

    /// Visit the closest candidates and remove them as candidates
    fn visit_closest(&mut self, socket: &mut KrpcSocket) {
        let to_visit = self.closest_candidates().filter(|address| !self.visited.contains(address))
            .collect::<Vec<_>>();

        for address in to_visit {
            self.visit(socket, address);
        }
    }
}
