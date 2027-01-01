use std::collections::BTreeMap;
use std::net::SocketAddrV4;
use std::time::{Duration, Instant};

#[derive(Debug, Clone)]
pub struct InflightRequest {
    pub to: SocketAddrV4,
    pub sent_at: Instant,
    #[cfg(feature = "eden")]
    pub get_peers_target: Option<crate::Id>,
    #[cfg(feature = "eden")]
    fast_get_peers: bool,
    #[cfg(feature = "eden")]
    pub(super) outside: Option<crate::Id>,
}

impl InflightRequest {
    pub fn does_match(&self, socket: &SocketAddrV4) -> bool {
        if self.to.port() != socket.port() {
            return false;
        }

        if self.to.ip().is_unspecified() {
            return true;
        }

        self.to.ip() == socket.ip()
    }
}

#[derive(Debug)]
pub struct InflightRequests {
    // BTreeMap provides O(log n) lookup, insertion, and deletion keyed by transaction_id.
    requests: BTreeMap<u32, InflightRequest>,
    timeout: Duration,
    #[cfg(feature = "eden-test-clock")]
    fixture_time: Option<Instant>,
}

impl InflightRequests {
    pub fn new(timeout: Duration) -> Self {
        Self {
            requests: BTreeMap::new(),
            timeout,
            #[cfg(feature = "eden-test-clock")]
            fixture_time: None,
        }
    }

    #[cfg(feature = "eden-test-clock")]
    pub(super) fn set_fixture_time(&mut self, now: Instant) {
        self.fixture_time = Some(now);
    }

    fn now(&self) -> Instant {
        #[cfg(feature = "eden-test-clock")]
        if let Some(now) = self.fixture_time {
            return now;
        }
        crate::eden_now()
    }

    /// Add a new inflight request O(log n)
    pub fn add(&mut self, transaction_id: u32, to: SocketAddrV4) {
        self.requests.insert(
            transaction_id,
            InflightRequest {
                to,
                sent_at: self.now(),
                #[cfg(feature = "eden")]
                get_peers_target: None,
                #[cfg(feature = "eden")]
                fast_get_peers: false,
                #[cfg(feature = "eden")]
                outside: None,
            },
        );
    }

    #[cfg(feature = "eden")]
    pub fn mark_get_peers(&mut self, transaction_id: u32, target: crate::Id, fast: bool) {
        if let Some(request) = self.requests.get_mut(&transaction_id) {
            request.get_peers_target = Some(target);
            request.fast_get_peers = fast;
        }
    }

    #[cfg(feature = "eden")]
    pub(super) fn mark_outside(&mut self, transaction_id: u32, target: crate::Id) {
        if let Some(request) = self.requests.get_mut(&transaction_id) {
            request.outside = Some(target);
        }
    }

    #[cfg(feature = "eden")]
    pub(super) fn retire_outside(&mut self, target: crate::Id) {
        self.requests.retain(|_, request| request.outside != Some(target));
    }

    #[cfg(feature = "eden")]
    pub(super) fn retire_outside_at(&mut self, address: SocketAddrV4) {
        self.requests.retain(|_, request| request.to != address || request.outside.is_none());
    }

    /// An accelerated query and an ordinary request to the same endpoint cannot overlap.
    #[cfg(feature = "eden")]
    pub fn overlaps_fast_query(&self, address: SocketAddrV4, fast: bool) -> bool {
        let now = self.now();
        self.requests.values().any(|request| request.to == address &&
            now.saturating_duration_since(request.sent_at) < self.timeout &&
            ((fast && request.outside.is_none()) || request.fast_get_peers))
    }

    #[cfg(feature = "eden")]
    pub fn len(&self) -> usize {
        self.requests.len()
    }

    /// Check if a transaction_id is still inflight and not expired O(log n)
    pub fn contains(&self, transaction_id: u32) -> bool {
        self.live(transaction_id).is_some()
    }

    pub(super) fn live(&self, transaction_id: u32) -> Option<&InflightRequest> {
        self.requests.get(&transaction_id).filter(|request| {
            self.now().saturating_duration_since(request.sent_at) < self.timeout
        })
    }

    /// Remove inflight request by transaction_id if it exists and matches the address
    /// O(log n)
    pub fn remove(&mut self, transaction_id: u32, from: &SocketAddrV4) -> Option<InflightRequest> {
        let request = self.requests.get(&transaction_id)?;

        // Drop immediately if expired; avoid accepting late responses
        if self.now().saturating_duration_since(request.sent_at) >= self.timeout {
            self.requests.remove(&transaction_id);
            return None;
        }

        if !request.does_match(from) {
            return None;
        }

        self.requests.remove(&transaction_id)
    }

    /// Whether a request to this address ran out and was not cleaned up yet.
    #[cfg(feature = "eden")]
    pub fn ran_out_at(&self, address: &SocketAddrV4) -> bool {
        let now = self.now();
        self.requests.values().any(|request| request.to.ip() == address.ip() && now.saturating_duration_since(request.sent_at) >= self.timeout)
    }

    /// Cleanup expired requests based on timeout
    /// O(n) scans all requests to remove expired ones
    pub fn cleanup(&mut self, mut ran_out: impl FnMut(SocketAddrV4, Instant)) {
        let now = self.now();
        let cutoff = now - self.timeout;

        // Remove expired requests in a single pass using retain
        self.requests.retain(|_, request| {
            let live = request.sent_at > cutoff;
            if !live { ran_out(request.to, request.sent_at); }
            live
        });
    }
}
