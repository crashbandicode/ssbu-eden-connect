//! Fixed bounds for carrying reliable pair data across a route change.

use std::collections::VecDeque;
use std::io;

pub(super) const DIRECT_WINDOW: usize = 8;

struct Frame {
    sequence: u64,
    bytes: Box<[u8]>,
    relayed: bool,
}

/// The pair encrypts once. The same ciphertext is retained until the peer
/// cumulatively acknowledges plaintext delivery in sequence.
pub(super) struct Delivery {
    outstanding: VecDeque<Frame>,
    sent: u64,
    received: u64,
    acknowledged: u64,
    ack_due: bool,
}

impl Delivery {
    pub(super) fn new() -> Self {
        Self {
            outstanding: VecDeque::new(),
            sent: 0,
            received: 0,
            acknowledged: 0,
            ack_due: false,
        }
    }

    pub(super) fn full(&self) -> bool {
        self.outstanding.len() == DIRECT_WINDOW
    }

    pub(super) fn awaiting_ack(&self) -> bool {
        !self.outstanding.is_empty()
    }

    /// Ensure allocation cannot fail after the pair consumes a nonce.
    pub(super) fn reserve_direct(&mut self, size: usize) -> io::Result<Box<[u8]>> {
        if self.full() {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        if self.outstanding.capacity() < DIRECT_WINDOW {
            self.outstanding
                .try_reserve_exact(DIRECT_WINDOW - self.outstanding.len())
                .map_err(|_| io::ErrorKind::OutOfMemory)?;
        }
        let mut bytes = Vec::new();
        bytes
            .try_reserve_exact(size)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        bytes.resize(size, 0);
        Ok(bytes.into_boxed_slice())
    }

    pub(super) fn sent(&mut self, sequence: u64, direct: Option<Box<[u8]>>) {
        debug_assert_eq!(self.sent.checked_add(1), Some(sequence));
        self.sent = sequence;
        if let Some(bytes) = direct {
            self.outstanding.push_back(Frame {
                sequence,
                bytes,
                relayed: false,
            });
        }
    }

    pub(super) fn acknowledge(&mut self, sequence: u64) -> bool {
        if sequence < self.acknowledged || sequence > self.sent {
            return false;
        }
        self.acknowledged = sequence;
        while self
            .outstanding
            .front()
            .is_some_and(|first| first.sequence <= sequence)
        {
            self.outstanding.pop_front();
        }
        true
    }

    /// Gaps never reach the application. Keep the last contiguous watermark
    /// after an authenticated duplicate or gap to aid loss recovery.
    pub(super) fn receive(&mut self, sequence: u64, direct: bool) -> bool {
        self.ack_due |= direct || sequence <= self.received;
        if self.received.checked_add(1) != Some(sequence) {
            return false;
        }
        self.received = sequence;
        true
    }

    pub(super) fn sent_through(&self) -> u64 { self.sent }

    pub(super) fn acknowledged_through(&self) -> u64 { self.acknowledged }

    pub(super) fn received_through(&self) -> u64 { self.received }

    pub(super) fn pending_ack(&self) -> Option<u64> {
        self.ack_due.then_some(self.received)
    }

    pub(super) fn ack_emitted(&mut self) {
        self.ack_due = false;
    }

    pub(super) fn next_relay(&self) -> Option<(u64, &[u8])> {
        self.outstanding
            .iter()
            .find(|frame| !frame.relayed)
            .map(|frame| (frame.sequence, &*frame.bytes))
    }

    pub(super) fn rewind_relay(&mut self) {
        self.outstanding.iter_mut().for_each(|frame| frame.relayed = false);
    }

    /// Call only after the exact frame entered the ordered reliable hub
    /// queue. It remains retained until authenticated peer acknowledgment.
    pub(super) fn relay_queued(&mut self, sequence: u64) -> bool {
        let Some(first) = self.outstanding.iter_mut().find(|frame| !frame.relayed) else {
            return false;
        };
        if first.sequence != sequence {
            return false;
        }
        first.relayed = true;
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pressure_queues_the_oldest_immutable_frame_first_until_authenticated_ack() {
        let mut delivery = Delivery::new();
        for sequence in 1..=8 {
            let mut reserved = delivery.reserve_direct(1).unwrap();
            reserved[0] = sequence as u8;
            delivery.sent(sequence, Some(reserved));
        }
        assert_eq!(
            delivery.reserve_direct(1).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert!(!delivery.relay_queued(2));
        assert!(!delivery.acknowledge(9));
        assert_eq!(delivery.next_relay(), Some((1, &[1][..])));
        assert!(delivery.relay_queued(1));
        assert_eq!(delivery.next_relay(), Some((2, &[2][..])));
        assert!(delivery.full());
        assert!(delivery.acknowledge(1));
        assert!(!delivery.full());
        assert!(delivery.acknowledge(8));
        assert!(!delivery.acknowledge(7));
        assert!(!delivery.awaiting_ack());
    }

    #[test]
    fn reordered_and_duplicate_frames_cannot_advance_the_delivery_watermark() {
        let mut delivery = Delivery::new();
        assert!(!delivery.receive(2, true));
        assert_eq!(delivery.pending_ack(), Some(0));
        delivery.ack_emitted();
        assert_eq!(delivery.pending_ack(), None);
        assert!(delivery.receive(1, true));
        assert_eq!(delivery.pending_ack(), Some(1));
        assert!(delivery.receive(2, false));
        assert!(!delivery.receive(2, false));
        assert_eq!(delivery.pending_ack(), Some(2));
    }
}
