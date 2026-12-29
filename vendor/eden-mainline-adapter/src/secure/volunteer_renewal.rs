//! Retry storage for the existing volunteer mapping-renewal opportunity.
//!
//! Cryptographic processing belongs to the callers for the first request and
//! first reply only. This module stores sealed frames and has no access to a
//! key, nonce generator, replay window or lease budget.
use std::net::SocketAddrV4;

const OPPORTUNITY_MS: u64 = crate::room::PUBLICATION_REFRESH.as_millis() as u64;
const RETRY_MS: u64 = mainline::DEFAULT_REQUEST_TIMEOUT.as_millis() as u64;
const MAX_COPIES: u8 = 3;

struct Frame<const MAX: usize> {
    bytes: [u8; MAX],
    len: usize,
}

impl<const MAX: usize> Frame<MAX> {
    fn from(wire: &[u8]) -> Option<Self> {
        if !(1..=MAX).contains(&wire.len()) {
            return None;
        }
        let mut bytes = [0; MAX];
        bytes[..wire.len()].copy_from_slice(wire);
        Some(Self {
            bytes,
            len: wire.len(),
        })
    }

    fn wire(&self) -> &[u8] {
        &self.bytes[..self.len]
    }
}

fn in_opportunity(now: u64, opening: u64) -> bool {
    now.checked_sub(opening)
        .is_some_and(|age| age < OPPORTUNITY_MS)
}

pub(super) struct Request<const MAX: usize> {
    frame: Frame<MAX>,
    opening: u64,
    last_attempt: u64,
    sequence: u64,
    copies: u8,
    acknowledged: bool,
}

impl<const MAX: usize> Request<MAX> {
    /// Call only for an already sealed and submitted opening request.
    pub(super) fn new(now: u64, sequence: u64, wire: &[u8]) -> Option<Self> {
        if sequence == 0 {
            return None;
        }
        Some(Self {
            frame: Frame::from(wire)?,
            opening: now,
            last_attempt: now,
            sequence,
            copies: 1,
            acknowledged: false,
        })
    }

    /// The normal capped submission path must accept each physical retry.
    /// A declined submission consumes this retry opportunity as well.
    pub(super) fn retry(&mut self, now: u64, submit: impl FnOnce(&[u8]) -> bool) -> bool {
        if self.acknowledged
            || self.copies >= MAX_COPIES
            || !in_opportunity(now, self.opening)
            || now
                .checked_sub(self.last_attempt)
                .is_none_or(|elapsed| elapsed < RETRY_MS)
        {
            return false;
        }
        self.last_attempt = now;
        self.copies += 1;
        submit(self.frame.wire())
    }

    /// Finish only when the caller has authenticated the exact echoed sequence.
    pub(super) fn acknowledge(&mut self, now: u64, echoed_sequence: u64) -> bool {
        if self.acknowledged
            || echoed_sequence != self.sequence
            || !in_opportunity(now, self.opening)
        {
            return false;
        }
        self.acknowledged = true;
        true
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum Repeat {
    Miss,
    /// The request was handled by the cache. Do not decode or renew it again.
    Known(bool),
}

struct Reply<const IN: usize, const OUT: usize> {
    peer: SocketAddrV4,
    opening: u64,
    request: Frame<IN>,
    response: Frame<OUT>,
    copies: u8,
}

/// One cache per current bound ticket or route endpoint direction.
pub(super) struct Replies<const IN: usize, const OUT: usize>(Option<Reply<IN, OUT>>);

impl<const IN: usize, const OUT: usize> Default for Replies<IN, OUT> {
    fn default() -> Self {
        Self(None)
    }
}

impl<const IN: usize, const OUT: usize> Replies<IN, OUT> {
    /// Remember only an authenticated new renewal and its successful reply.
    /// The caller has already committed that renewal and used its normal send budget.
    pub(super) fn remember(
        &mut self,
        now: u64,
        peer: SocketAddrV4,
        request: &[u8],
        reply: &[u8],
        initial_accepted: bool,
    ) -> bool {
        if self.0.as_ref().is_some_and(|previous| {
            now < previous.opening || (previous.peer == peer && previous.request.wire() == request)
        }) {
            return false;
        }
        let (Some(request), Some(response)) = (Frame::from(request), Frame::from(reply)) else {
            return false;
        };
        self.0 = Some(Reply {
            peer,
            opening: now,
            request,
            response,
            copies: u8::from(initial_accepted),
        });
        true
    }

    /// Handle one physical arrival. Exact repeats leave the lease and replay
    /// state alone. A miss must still pass the normal authentication and replay
    /// checks before it can replace this cache.
    pub(super) fn repeat(
        &mut self,
        now: u64,
        peer: SocketAddrV4,
        wire: &[u8],
        submit: impl FnOnce(&[u8]) -> bool,
    ) -> Repeat {
        let Some(cached) = self.0.as_mut().filter(|cached| {
            cached.peer == peer
                && cached.request.wire() == wire
                && in_opportunity(now, cached.opening)
        }) else {
            return Repeat::Miss;
        };
        if cached.copies >= MAX_COPIES || !submit(cached.response.wire()) {
            return Repeat::Known(false);
        }
        cached.copies += 1;
        Repeat::Known(true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    const LEASE: u64 = 60_000;
    const DELAY: u64 = 100;
    const LIVE_FOR: u64 = 300_000;

    fn source(port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)
    }

    #[test]
    fn renewal_survives_the_first_exchange_lost_and_one_whole_opportunity_lost() {
        for connected in [true, false] {
            let mut expiry = LEASE;
            let mut renew_at = OPPORTUNITY_MS;
            let mut request = None;
            let mut renewal_seq = 0u64;
            let mut copies = 0;
            let mut sealed = [0; 8];
            let mut lease = Replies::<8, 8>::default();
            let mut reply = None;
            let mut sealed_requests = 0;
            let mut sealed_replies = 0;
            for now in (0..=LIVE_FOR).step_by(DELAY as usize) {
                if now >= expiry {
                    assert!(!connected, "healthy lease ended at {now}");
                    assert_eq!(now, LEASE);
                    assert_eq!(sealed_requests, 2);
                    assert_eq!(sealed_replies, 0);
                    break;
                }
                let mut outgoing = None;
                if now == renew_at {
                    renew_at += OPPORTUNITY_MS;
                    renewal_seq += 1;
                    sealed_requests += 1;
                    copies = 1;
                    sealed = renewal_seq.to_be_bytes();
                    request = Request::<8>::new(now, renewal_seq, &sealed);
                    outgoing = Some(sealed);
                } else if let Some(request) = request.as_mut() {
                    request.retry(now, |wire| {
                        assert_eq!(wire, sealed);
                        copies += 1;
                        outgoing = Some(wire.try_into().unwrap());
                        true
                    });
                }
                if let Some(wire) = outgoing.filter(|_| connected && renewal_seq != 2) {
                    // Deliver every request but lose every first ACK. The
                    // second copy must work without another seal or refill.
                    let count = copies;
                    let capture = |bytes: &[u8]| {
                        assert_eq!(bytes, sealed);
                        if count > 1 {
                            reply = Some((now + DELAY, renewal_seq));
                        }
                        true
                    };
                    match lease.repeat(now, source(3100), &wire, capture) {
                        Repeat::Miss => {
                            sealed_replies += 1;
                            assert_eq!(copies, 1);
                            assert!(lease.remember(now, source(3100), &wire, &sealed, true));
                        }
                        Repeat::Known(true) => assert!(copies > 1),
                        Repeat::Known(false) => panic!("valid repeat was dropped"),
                    }
                }
                if let Some((arrives, sequence)) = reply.filter(|(at, _)| now == *at) {
                    let active = request.as_mut().unwrap();
                    assert!(active.acknowledge(arrives, sequence));
                    assert!(!active.acknowledge(arrives, sequence));
                    // The application retains its original proof-send anchor.
                    expiry = (renew_at - OPPORTUNITY_MS) + LEASE;
                    reply = None;
                }
                assert!(copies <= 3);
            }
            if connected {
                assert!(expiry > LIVE_FOR);
                assert_eq!(sealed_requests, 10);
                assert_eq!(sealed_replies, 9);
            }
        }
    }

    #[test]
    fn retry_budget_stops_on_matching_ack_and_does_not_reseal() {
        let mut pending = Request::<4>::new(10, 20, b"seal").unwrap();
        assert!(!pending.acknowledge(20, 19));
        assert!(!pending.retry(10 + RETRY_MS - 1, |_| panic!("before timeout")));
        assert!(pending.retry(10 + RETRY_MS, |wire| wire == b"seal"));
        assert!(!pending.retry(10 + RETRY_MS, |_| panic!("same tick")));
        assert!(pending.acknowledge(10 + RETRY_MS + 1, 20));
        assert!(!pending.retry(10 + 2 * RETRY_MS, |_| panic!("ACK already received")));
        assert!(!pending.acknowledge(10 + RETRY_MS + 1, 20));

        let mut silent = Request::<4>::new(10, 20, b"seal").unwrap();
        assert!(!silent.retry(8, |_| panic!("clock went backwards")));
        assert!(silent.retry(10 + RETRY_MS, |wire| wire == b"seal"));
        assert!(silent.retry(10 + 2 * RETRY_MS, |wire| wire == b"seal"));
        assert!(!silent.retry(10 + 3 * RETRY_MS, |_| panic!("exhausted")));
        assert!(!silent.acknowledge(10 + OPPORTUNITY_MS, 20));
    }

    #[test]
    fn reply_cache_requires_exact_bytes_and_proved_source_and_rejects_old_opportunities() {
        let mut cache = Replies::<4, 4>::default();
        let peer = source(4100);
        assert!(cache.remember(100, peer, b"rqst", b"rply", true));
        for (at, src, wire) in [
            (101, source(4101), b"rqst"),
            (101, peer, b"RQST"),
            (99, peer, b"rqst"),
        ] {
            assert_eq!(
                cache.repeat(at, src, wire, |_| panic!("unmatched tuple or frame")),
                Repeat::Miss,
            );
        }
        assert_eq!(
            cache.repeat(101, peer, b"rqst", |wire| wire == b"rply"),
            Repeat::Known(true)
        );
        assert_eq!(
            cache.repeat(102, peer, b"rqst", |wire| wire == b"rply"),
            Repeat::Known(true)
        );
        assert_eq!(
            cache.repeat(103, peer, b"rqst", |_| panic!("limit spent")),
            Repeat::Known(false),
        );
        assert_eq!(
            cache.repeat(100 + OPPORTUNITY_MS, peer, b"rqst", |_| panic!(
                "opportunity expired"
            )),
            Repeat::Miss,
        );
        assert!(cache.remember(100 + OPPORTUNITY_MS, peer, b"new!", b"ok!!", true));
        assert_eq!(
            cache.repeat(101 + OPPORTUNITY_MS, peer, b"rqst", |_| panic!(
                "earlier request"
            )),
            Repeat::Miss,
        );
        cache = Replies::default();
        assert_eq!(
            cache.repeat(101 + OPPORTUNITY_MS, peer, b"new!", |_| panic!(
                "after removal"
            )),
            Repeat::Miss,
        );
    }
}
