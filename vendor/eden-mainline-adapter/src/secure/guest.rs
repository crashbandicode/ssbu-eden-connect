use pakery_spake2::Spake2Output;
use std::net::SocketAddrV4;

use super::admission::CONFIRM_MS;
use super::crypto::{confirm, nonce, start_guest, Entropy, HandshakeError, StartGuest};
use super::host::Authenticated;
use super::keys::EpochSecret;
use super::wire::{Context, Frame, Message, Packet};

const MAX_STEP_SENDS: u8 = 6;
const HELLO_SPACING_MS: u64 = 150;

fn retry_delay(previous_sends: u8) -> u64 {
    HELLO_SPACING_MS << previous_sends.min(3)
}

enum Step {
    Challenge,
    HostShare(Box<StartGuest>),
    HostConfirm(Box<Spake2Output>),
    Closed,
}

/// Direct handshake for one candidate endpoint. Hold each object on the worker,
/// and select another candidate on failure or timeout.
pub struct Guest {
    peer: SocketAddrV4,
    context: Context,
    outbound: Packet,
    step: Step,
    admitted: Option<Authenticated>,
    until: u64,
    next_send: u64,
    sends: u8,
    sent_any: bool,
    confirmation_sent: bool,
}

impl Guest {
    #[inline(never)]
    pub fn new(
        peer: SocketAddrV4,
        epoch: u64,
        now_ms: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Self, HandshakeError> {
        Self::for_slot(peer, epoch, super::wire::CURRENT, now_ms, entropy)
    }

    pub(super) fn for_slot(
        peer: SocketAddrV4,
        epoch: u64,
        slot: u8,
        now_ms: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Self, HandshakeError> {
        let mut context = Context::fresh(epoch, nonce(entropy)?);
        context.slot = slot;
        Ok(Self {
            peer,
            context,
            outbound: context.packet(Message::Hello, &[]),
            step: Step::Challenge,
            admitted: None,
            until: now_ms.saturating_add(CONFIRM_MS),
            next_send: now_ms,
            sends: 0,
            sent_any: false,
            confirmation_sent: false,
        })
    }

    pub fn peer(&self) -> SocketAddrV4 {
        self.peer
    }

    pub(super) fn sent_any(&self) -> bool {
        self.sent_any
    }

    pub(super) fn sent_confirmation(&self) -> bool {
        self.confirmation_sent
    }

    pub(super) fn waiting_for_challenge(&self) -> bool {
        matches!(self.step, Step::Challenge)
    }

    pub fn awaiting_confirmation(&self) -> bool {
        matches!(self.step, Step::HostConfirm(_))
    }

    pub fn finished(&self) -> bool {
        matches!(self.step, Step::Closed)
    }

    pub(super) fn expired(&self, now: u64) -> bool {
        self.finished() || now >= self.until
    }

    // A matching Ready is a scheduling hint, not authentication. Keep the
    // original datagram, send count and deadline, and never compress spacing
    // below the shortest ordinary Hello retransmit interval.
    pub(super) fn advance_hello_retry(&mut self, now: u64) -> bool {
        if !self.waiting_for_challenge() || self.expired(now) || !self.sent_any
            || self.sends == 0 || self.sends >= MAX_STEP_SENDS
        {
            return false;
        }
        let last = self.next_send.saturating_sub(retry_delay(self.sends - 1));
        let earlier = now.max(last.saturating_add(HELLO_SPACING_MS));
        if earlier >= self.next_send || earlier >= self.until {
            return false;
        }
        self.next_send = earlier;
        true
    }

    pub(super) fn select(&mut self, now: u64) {
        self.next_send = now;
        self.until = self.until.min(now.saturating_add(2_600));
    }

    pub fn note_sent(&mut self) {
        self.sent_any = true;
        if self.awaiting_confirmation() {
            self.confirmation_sent = true;
        }
    }

    pub fn take_admitted(&mut self) -> Option<Authenticated> {
        self.admitted.take()
    }

    /// Retransmit the original packet when its bounded recovery slot arrives.
    pub fn outbound(&mut self, now_ms: u64) -> Option<&Packet> {
        if now_ms >= self.until {
            self.step = Step::Closed;
        }
        if self.finished() || now_ms < self.next_send || self.sends >= MAX_STEP_SENDS {
            return None;
        }
        self.next_send = now_ms.saturating_add(retry_delay(self.sends));
        self.sends += 1;
        Some(&self.outbound)
    }

    #[inline(never)]
    pub fn receive(
        &mut self,
        peer: SocketAddrV4,
        bytes: &[u8],
        keys: &EpochSecret,
        now_ms: u64,
        entropy: &mut impl Entropy,
    ) -> Result<(), HandshakeError> {
        if now_ms >= self.until {
            self.step = Step::Closed;
        }
        if peer != self.peer || keys.epoch() != self.context.epoch {
            return Ok(());
        }
        let Some(frame) = Frame::parse(bytes) else {
            return Ok(());
        };
        if frame.context.epoch != self.context.epoch
            || frame.context.guest != self.context.guest
            || frame.context.slot != self.context.slot
            || frame.context.guest_offer != self.context.guest_offer
        {
            return Ok(());
        }
        if matches!(self.step, Step::Challenge) && frame.kind == Message::Challenge {
            let (share, state) = start_guest(keys, frame.context, entropy)?;
            self.context = frame.context;
            self.prepare(
                Step::HostShare(Box::new(state)),
                Message::GuestShare,
                &share,
                now_ms,
            );
            return Ok(());
        }
        if self.context != frame.context {
            return Ok(());
        }
        if matches!(self.step, Step::HostShare(_)) && frame.kind == Message::HostShare {
            let Step::HostShare(state) = std::mem::replace(&mut self.step, Step::Closed) else {
                unreachable!("step checked above")
            };
            let output = state
                .finish(frame.body)
                .map_err(|_| HandshakeError::InvalidProof)?;
            let outbound = self
                .context
                .packet(Message::GuestConfirm, &output.confirmation_mac);
            self.step = Step::HostConfirm(Box::new(output));
            self.until = now_ms.saturating_add(CONFIRM_MS);
            self.outbound = outbound;
            self.next_send = now_ms;
            self.sends = 0;
        } else if matches!(self.step, Step::HostConfirm(_))
            && self.confirmation_sent
            && frame.kind == Message::HostConfirm
        {
            let Step::HostConfirm(output) = std::mem::replace(&mut self.step, Step::Closed) else {
                unreachable!("step checked above")
            };
            let key = confirm(*output, frame.body, keys, self.context)?;
            self.admitted = Some(Authenticated { peer, key });
        }
        Ok(())
    }

    fn prepare(&mut self, step: Step, kind: Message, body: &[u8], now_ms: u64) {
        self.step = step;
        self.outbound = self.context.packet(kind, body);
        self.next_send = now_ms;
        self.sends = 0;
    }
}
