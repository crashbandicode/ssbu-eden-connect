use super::relay::TICK_MS;
use super::replay::Replay;
use super::timing::{ACK_STRIKES, ACK_WAIT_MS};

#[derive(Default)]
pub(super) struct StreamState {
    replay: Replay,
    sent: u64,
    last_data_sent: u64,
    last_data_received: u64,
    announced: u64,
    peer_ack: u64,
    last_sent_at: Option<u64>,
    sends_without_progress: u8,
    wait_since: Option<u64>,
}

impl StreamState {
    pub(super) fn next_header(&self) -> Option<(u64, [u8; 8])> {
        Some((self.sent.checked_add(1)?, self.last_data_received.to_be_bytes()))
    }

    pub(super) fn sent(&mut self, sequence: u64, data: bool, now_ms: u64) {
        self.sent = sequence;
        self.announced = self.last_data_received;
        self.last_sent_at = Some(now_ms);
        if data {
            self.last_data_sent = sequence;
            if self.sends_without_progress < ACK_STRIKES {
                self.sends_without_progress += 1;
                if self.sends_without_progress == ACK_STRIKES {
                    self.wait_since = Some(now_ms);
                }
            }
        }
    }

    pub(super) fn accepts(&self, sequence: u64) -> bool {
        sequence != 0 && self.replay.might_accept(sequence)
    }

    /// Commit only after the stream tag has authenticated the header and body.
    pub(super) fn received(&mut self, sequence: u64, data: bool, ack: u64) {
        self.replay.commit(sequence);
        if data {
            self.last_data_received = self.last_data_received.max(sequence);
        }
        if ack > self.peer_ack && ack <= self.last_data_sent {
            self.peer_ack = ack;
            self.sends_without_progress = 0;
            self.wait_since = None;
        }
    }

    pub(super) fn ack_due(&self, now_ms: u64) -> bool {
        self.announced < self.last_data_received
            && self.last_sent_at.is_none_or(|sent| now_ms.saturating_sub(sent) >= TICK_MS)
    }

    pub(super) fn stalled(&self, now_ms: u64) -> bool {
        self.wait_since.is_some_and(|since| now_ms.saturating_sub(since) >= ACK_WAIT_MS)
    }

    pub(super) fn end_route(&mut self) {
        // Keep the replay window and nonce sequence across recovery on the
        // same key. Old feedback cannot keep a new route's wait alive.
        self.restart_wait();
        self.announced = self.last_data_received;
    }

    pub(super) fn restart_wait(&mut self) {
        self.peer_ack = self.last_data_sent;
        self.sends_without_progress = 0;
        self.wait_since = None;
    }

    pub(super) fn inherit_spacing(&mut self, old: &Self) {
        self.last_sent_at = old.last_sent_at;
    }
}
