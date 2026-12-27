use super::replay::Replay;
use super::timing::{ACK_STRIKES, ACK_WAIT_MS};

#[derive(Default)]
pub(super) struct StreamState {
    replay: Replay,
    sent: u64,
    pub(super) direct: StreamLane,
    pub(super) relay_active: bool,
}

impl StreamState {
    pub(super) fn next_sequence(&self) -> Option<u64> {
        self.sent.checked_add(1)
    }

    pub(super) fn record_sent(&mut self, sequence: u64) {
        self.sent = sequence;
    }

    pub(super) fn accepts(&self, sequence: u64) -> bool {
        sequence != 0 && self.replay.might_accept(sequence)
    }

    pub(super) fn commit_receive(&mut self, sequence: u64) {
        self.replay.commit(sequence);
    }

    pub(super) fn key_used(&self) -> bool {
        self.sent != 0 || self.replay.used()
    }
}

/// Feedback and hold state belong to a physical route. A relayed receipt
/// cannot clear a direct strike, even though the pair shares a wire sequence.
#[derive(Default)]
pub(super) struct StreamLane {
    last_ackable_sent: u64,
    last_ackable_received: u64,
    announced: u64,
    peer_ack: u64,
    sends_without_progress: u8,
    wait_since: Option<u64>,
    last_progress: Option<u64>,
    hold_reported: bool,
}

impl StreamLane {
    pub(super) fn watermark(&self) -> [u8; 8] {
        self.last_ackable_received.to_be_bytes()
    }

    pub(super) fn sent(&mut self, sequence: u64, data: bool, probe: bool, now_ms: u64) {
        self.announced = self.last_ackable_received;
        if data || probe {
            self.last_ackable_sent = sequence;
        }
        if data && self.sends_without_progress < ACK_STRIKES {
            self.sends_without_progress += 1;
            if self.sends_without_progress == ACK_STRIKES {
                self.wait_since = Some(now_ms);
            }
        }
    }

    /// Update only after the stream tag has authenticated the header and body.
    pub(super) fn received(&mut self, sequence: u64, ackable: bool, ack: u64, now_ms: Option<u64>) {
        if ackable {
            self.last_ackable_received = self.last_ackable_received.max(sequence);
        }
        if ack > self.peer_ack && ack <= self.last_ackable_sent {
            self.peer_ack = ack;
            self.sends_without_progress = 0;
            self.wait_since = None;
            self.last_progress = now_ms;
            self.hold_reported = false;
        }
    }

    pub(super) fn last_progress(&self) -> Option<u64> {
        self.last_progress
    }

    pub(super) fn ack_due(&self) -> bool {
        self.announced < self.last_ackable_received
    }

    /// Report once, when a worker actually uses the hold.
    pub(super) fn enter_hold(&mut self, now_ms: u64) -> Option<bool> {
        self.holding(now_ms).then(|| !std::mem::replace(&mut self.hold_reported, true))
    }

    pub(super) fn holding(&self, now_ms: u64) -> bool {
        self.quiet_for(now_ms, ACK_WAIT_MS)
    }

    pub(super) fn stalled(&self, now_ms: u64) -> bool {
        self.quiet_for(now_ms, ACK_WAIT_MS * u64::from(ACK_STRIKES))
    }

    fn quiet_for(&self, now_ms: u64, wait_ms: u64) -> bool {
        self.wait_since.is_some_and(|since| now_ms.saturating_sub(since) >= wait_ms)
    }

    pub(super) fn end_route(&mut self) {
        // Keep the replay window and nonce sequence across recovery on the
        // same key. Old feedback cannot keep a new route's wait alive.
        self.restart_wait();
        self.announced = self.last_ackable_received;
    }

    pub(super) fn restart_wait(&mut self) {
        self.peer_ack = self.last_ackable_sent;
        self.sends_without_progress = 0;
        self.wait_since = None;
        self.last_progress = None;
        self.hold_reported = false;
    }

}
