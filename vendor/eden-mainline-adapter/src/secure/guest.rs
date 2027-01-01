use pakery_spake2::Spake2Output;
use std::{io, net::SocketAddrV4};

use super::admission::CONFIRM_MS;
use super::control::{self, Decision, FlightHash, GRANT_BYTES};
use super::crypto::{confirm, nonce, start_guest, Entropy, HandshakeError, StartGuest};
use super::host::Authenticated;
use super::keys::EpochSecret;
use super::traversal::{Evidence, Pace, Proven, Retry};
use super::wire::{capacity, join_group, Context, Frame, JoinGroup, Message, Nonce, Packet};

pub(super) const MAX_STEP_SENDS: u8 = 6;
const HELLO_SPACING_MS: u64 = 150;
/// The round for the code before this one: its five sends, and time for an answer. Most rooms do not answer it.
const PREVIOUS_MS: u64 = 2_600;
/// An exchange the host answered may go on this long.
const ANSWERED_MS: u64 = 2_600;
/// R1366 row 7: a Hello counts as unanswered once it is as old as the schedule's third send (0, 150, 450 ms), so a
/// distant member still has time to answer; no timing of its own.
pub(super) const UNANSWERED_AFTER_MS: u64 = HELLO_SPACING_MS + (HELLO_SPACING_MS << 1);

/// Every step of the exchange is sent so often and at this pace, whoever passes it on.
static HELLOS: Pace = Pace { pauses: &[HELLO_SPACING_MS, 300, 600, 1_200], sends: MAX_STEP_SENDS };
/// The same where no Ready can reach this side and call for the next Hello.
static STEADY: Pace = Pace { pauses: &[HELLO_SPACING_MS, 300, 600], sends: MAX_STEP_SENDS };

/// A Challenge with the number of a Hello of ours: whoever sent it got that Hello.
pub(super) struct ReturnedNonce {
    /// The driver found both addresses in this side's own home network, where one machine can have two.
    same_home: bool,
}

impl Evidence for ReturnedNonce {
    const MOVES: Option<u8> = Some(1);
    fn any_address(&self) -> bool { self.same_home }
}

impl ReturnedNonce {
    /// For a Hello that borrowed the turn of another one.
    pub(super) fn borrowed(hello: Context, tag: super::wire::RoomTag, source: SocketAddrV4, frame: &Frame<'_>) -> Option<Proven<Self>> {
        let returned = frame.context;
        (frame.kind == Message::Challenge && frame.body == tag
            && (returned.epoch, returned.guest, returned.guest_offer, returned.slot)
                == (hello.epoch, hello.guest, hello.guest_offer, hello.slot))
            .then(|| Proven::new(Self { same_home: false }, source))
    }
}

pub(super) enum ProbeSend {
    Sent,
    Deferred,
    Refused,
}

enum Step {
    Challenge,
    HostShare(Box<StartGuest>),
    HostConfirm(Box<Spake2Output>),
    Closed,
}

struct AwaitControl {
    flight: FlightHash,
    capacity: u8,
    verified: Option<Authenticated>,
    early: Option<(SocketAddrV4, [u8; GRANT_BYTES])>,
}

/// Direct handshake for one candidate endpoint. Hold each object on the worker,
/// and select another candidate on failure or timeout.
pub struct Guest {
    peer: SocketAddrV4,
    context: Context,
    outbound: Packet,
    step: Step,
    admitted: Option<Authenticated>,
    control: Option<Box<AwaitControl>>,
    full: bool,
    until: u64,
    retry: Retry,
    pace: &'static Pace,
    sent_any: bool,
    /// When this step's first datagram was spent (read only by `hello_unanswered`).
    first_send: Option<u64>,
    confirmation_sent: bool,
    alternate_confirmation_allowed: bool,
}

impl Guest {
    #[inline(never)]
    pub fn new(
        peer: SocketAddrV4,
        keys: &EpochSecret,
        now_ms: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Self, HandshakeError> {
        Self::for_slot(peer, keys, super::wire::CURRENT, now_ms, entropy)
    }

    pub(super) fn for_slot(
        peer: SocketAddrV4,
        keys: &EpochSecret,
        slot: u8,
        now_ms: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Self, HandshakeError> {
        Ok(Self::with_nonce(peer, keys, slot, now_ms, nonce(entropy)?, 0))
    }

    pub(super) fn for_attempt(
        peer: SocketAddrV4, keys: &EpochSecret, slot: u8, now: u64, group: JoinGroup,
        entropy: &mut impl Entropy, optional_offer: u32,
    ) -> Result<Self, HandshakeError> {
        let mut route_nonce = nonce(entropy)?;
        route_nonce[..group.len()].copy_from_slice(&group);
        Ok(Self::with_nonce(peer, keys, slot, now, route_nonce, optional_offer))
    }

    fn with_nonce(
        peer: SocketAddrV4, keys: &EpochSecret, slot: u8, now_ms: u64, value: Nonce,
        optional_offer: u32,
    ) -> Self {
        let mut context = Context::fresh(keys.epoch(), value);
        context.slot = slot;
        context.guest_offer |= optional_offer & super::wire::OPTIONAL_OFFER;
        Self {
            peer,
            context,
            outbound: context.packet(Message::Hello, &keys.room_tag()),
            step: Step::Challenge,
            admitted: None,
            control: None,
            full: false,
            until: now_ms.saturating_add(if slot == super::wire::PREVIOUS { PREVIOUS_MS } else { CONFIRM_MS }),
            retry: Retry::starting(now_ms),
            pace: &HELLOS,
            sent_any: false,
            first_send: None,
            confirmation_sent: false,
            alternate_confirmation_allowed: true,
        }
    }

    pub(super) fn matches_hello(&self, context: Context) -> bool {
        context.epoch == self.context.epoch
            && context.guest == self.context.guest
            && context.slot == self.context.slot
            && context.guest_offer == self.context.guest_offer
    }

    /// A Challenge from another address than the one asked that answers this Hello.
    pub(super) fn returned(
        &self, peer: SocketAddrV4, frame: &Frame<'_>, keys: &EpochSecret, now: u64, same_home: bool,
    ) -> Option<Proven<ReturnedNonce>> {
        (self.sent_any && !self.expired(now) && self.waiting_for_challenge()
            && peer != self.peer && frame.kind == Message::Challenge
            && self.matches_hello(frame.context) && keys.epoch() == frame.context.epoch
            && frame.body == keys.room_tag())
            .then(|| Proven::new(ReturnedNonce { same_home }, peer))
    }

    /// Broadcast and unicast may leave through different local addresses.
    /// Ask for a cookie on the share route. A fresh nonce excludes delayed
    /// broadcast replies even when both replies come from the same host tuple.
    pub(super) fn redirect_solicit(
        &self,
        peer: SocketAddrV4,
        frame: &Frame<'_>,
        keys: &EpochSecret,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Self, HandshakeError> {
        if self.retry.spent(self.pace) {
            // No Hello remains. Preserve the last same-source opportunity.
            return self.start_provisional_challenge(peer, frame, keys, now, entropy);
        }
        let mut direct = Self::for_attempt(
            peer, keys, self.context.slot, now, join_group(self.context.guest), entropy,
            self.context.guest_offer & super::wire::OPTIONAL_OFFER,
        )?;
        direct.retry = self.retry.carried_on(now);
        direct.until = self.until;
        direct.alternate_confirmation_allowed = false;
        Ok(direct)
    }

    /// The endpoint took the proof that this Challenge is (`returned`). Start a
    /// provisional exchange while keeping the original flight live.
    pub(super) fn start_provisional_challenge(
        &self,
        peer: SocketAddrV4,
        frame: &Frame<'_>,
        keys: &EpochSecret,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Self, HandshakeError> {
        let (share, state) = start_guest(keys, frame.context, entropy)?;
        Ok(Self {
            peer,
            context: frame.context,
            outbound: frame.context.packet(Message::GuestShare, &share),
            step: Step::HostShare(Box::new(state)),
            admitted: None,
            control: None,
            full: false,
            until: self.until.max(now.saturating_add(ANSWERED_MS)),
            retry: Retry::starting(now),
            pace: &HELLOS,
            sent_any: false,
            first_send: None,
            confirmation_sent: false,
            // An exchange opened at a second LAN address proves that exact tuple.
            alternate_confirmation_allowed: peer.ip() == self.peer.ip(),
        })
    }

    pub(super) fn epoch(&self) -> u64 {
        self.context.epoch
    }

    pub fn peer(&self) -> SocketAddrV4 {
        self.peer
    }

    /// A helper's cookie proved where it is (`Leg`), while no Challenge was taken: the handshake holds nothing tied to the
    /// address yet. The Hello has to go back with that cookie, also when this was the answer to the last one.
    pub(super) fn answered_by(&mut self, peer: SocketAddrV4, now: u64) -> bool {
        if !self.waiting_for_challenge() {
            return false;
        }
        self.peer = peer;
        self.retry.one_more(self.pace, now);
        true
    }

    /// Ask at a steady pace. True once every Hello of this turn went out and had time for an answer.
    pub(super) fn steady_turn_over(&mut self, now: u64) -> bool {
        self.pace = &STEADY;
        self.waiting_for_challenge() && self.retry.spent(self.pace) && now >= self.retry.next()
    }

    pub(super) fn sent_any(&self) -> bool {
        self.sent_any
    }

    pub(super) fn sent_confirmation(&self) -> bool {
        self.confirmation_sent
    }

    /// R1366 row 7, read only: still waiting for the Challenge and the first Hello is at least `UNANSWERED_AFTER_MS`
    /// old. A guest that has an answer, or whose first Hello is younger, still counts as able to help.
    pub(super) fn hello_unanswered(&self, now: u64) -> bool {
        self.hello_unanswered_for(now, UNANSWERED_AFTER_MS)
    }

    pub(super) fn hello_unanswered_for(&self, now: u64, age: u64) -> bool {
        self.waiting_for_challenge()
            && self.sent_any
            && self
                .first_send
                .is_some_and(|at| now.saturating_sub(at) >= age)
    }

    pub(super) fn verified_session_key(&self, now: u64) -> Option<&[u8; 32]> {
        if now >= self.until {
            return None;
        }
        Some(self.control.as_ref()?.verified.as_ref()?.session_key())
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

    // After five unanswered current-slot Hellos, keep the last ordinary
    // send available for a matching Ready. Leave a response interval even
    // if the peer cannot send Ready. Never defer a promoted retry or grace.
    pub(super) fn reserve_last_hello(&self, now: u64) -> bool {
        self.waiting_for_challenge() && !std::ptr::eq(self.pace, &STEADY)
            && self.context.slot == super::wire::CURRENT
            && self.retry.sends() == MAX_STEP_SENDS - 1
            && now.saturating_add(HELLO_SPACING_MS) < self.until
    }

    // A matching Ready is a scheduling hint, not authentication. Keep the
    // original datagram, send count and deadline, and never compress spacing
    // below the shortest ordinary Hello retransmit interval.
    pub(super) fn advance_hello_retry(&mut self, now: u64) -> bool {
        if !self.waiting_for_challenge() || self.expired(now) || !self.sent_any
            || self.retry.sends() == 0 || self.retry.spent(self.pace)
        {
            return false;
        }
        let earlier = self.next_hello_after_spacing(now);
        if earlier >= self.until || (earlier >= self.retry.next() && !self.reserve_last_hello(now)) {
            return false;
        }
        self.retry.move_to(earlier);
        true
    }

    fn next_hello_after_spacing(&self, now: u64) -> u64 {
        self.retry.last(self.pace).map_or(now, |last| now.max(last.saturating_add(HELLO_SPACING_MS)))
    }

    // Borrow one retry, retaining the original nonce for replies already in flight.
    pub(super) fn redirect_retry(
        &mut self, epoch: u64, now: u64, entropy: &mut impl Entropy,
    ) -> Result<Option<(Context, Context)>, HandshakeError> {
        if self.context.slot != super::wire::CURRENT || !self.sent_any
            || !self.waiting_for_challenge() || self.retry.spent(self.pace)
        {
            return Ok(None);
        }
        let next = self.next_hello_after_spacing(now);
        if next >= self.until {
            return Ok(None);
        }
        let mut value = nonce(entropy)?;
        let group = join_group(self.context.guest);
        value[..group.len()].copy_from_slice(&group);
        let mut hello = Context::fresh(epoch, value);
        hello.guest_offer = self.context.guest_offer;
        self.retry.move_to(next);
        Ok(Some((self.context, hello)))
    }

    pub(super) fn select(&mut self, now: u64) {
        self.retry.move_to(now);
        self.until = self.until.min(now.saturating_add(2_600));
    }

    pub fn note_sent(&mut self) {
        self.sent_any = true;
        if self.awaiting_confirmation() {
            self.confirmation_sent = true;
        }
    }

    pub fn full(&self) -> bool {
        self.full
    }

    pub(super) fn nonce(&self) -> Nonce { self.context.guest }

    pub fn take_admitted(&mut self) -> Option<Authenticated> {
        self.admitted.take()
    }

    /// Retransmit the original packet when its bounded recovery slot arrives.
    fn send_due(&mut self, now: u64) -> bool {
        if now >= self.until {
            self.step = Step::Closed;
        }
        !self.finished() && self.retry.due(self.pace, now)
    }

    fn spend_send(&mut self, now: u64) {
        self.first_send.get_or_insert(now);
        self.retry.sent(self.pace, now);
    }

    /// Ruling 1405: the Hello already sent, while it still waits for a Challenge within its window.
    pub(super) fn pending_hello(&self, now: u64) -> Option<&Packet> {
        (self.sent_any && self.waiting_for_challenge() && now < self.until).then_some(&self.outbound)
    }

    pub fn outbound(&mut self, now: u64) -> Option<&Packet> {
        if !self.send_due(now) {
            return None;
        }
        self.spend_send(now);
        Some(&self.outbound)
    }

    pub(super) fn transmit(
        &mut self, now: u64, send: impl FnOnce(&Packet) -> io::Result<()>,
    ) -> Option<ProbeSend> {
        if !self.send_due(now) {
            return None;
        }
        Some(match send(&self.outbound) {
            Ok(()) => {
                self.spend_send(now);
                self.note_sent();
                ProbeSend::Sent
            }
            Err(error) if matches!(error.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted) => {
                ProbeSend::Deferred
            }
            Err(_) => {
                // A hard error still uses the ordinary retry spacing and limit.
                self.spend_send(now);
                ProbeSend::Refused
            }
        })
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
        if bytes.starts_with(b"EDMC") {
            self.receive_control(peer, bytes, now_ms);
            return Ok(());
        }
        if now_ms >= self.until {
            self.step = Step::Closed;
        }
        if peer.ip() != self.peer.ip() || keys.epoch() != self.context.epoch {
            return Ok(());
        }
        let Some(frame) = Frame::parse(bytes) else {
            return Ok(());
        };
        let alternate = peer != self.peer;
        if !self.matches_hello(frame.context) || (alternate && frame.kind != Message::HostConfirm) {
            return Ok(());
        }
        if matches!(self.step, Step::Challenge) && frame.kind == Message::Challenge {
            if frame.body != keys.room_tag() {
                return Ok(());
            }
            let (share, state) = start_guest(keys, frame.context, entropy)?;
            self.context = frame.context;
            self.until = self.until.max(now_ms.saturating_add(ANSWERED_MS));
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
            if let Some(capacity) = capacity(self.context.host_offer) {
                self.control = Some(Box::new(AwaitControl {
                    flight: control::flight_hash(
                        &self.context.aad(&keys.v3_authentication_id()),
                        &self.outbound[71..],
                        frame.body,
                    ),
                    capacity,
                    verified: None,
                    early: None,
                }));
            }
            let outbound = self
                .context
                .packet(Message::GuestConfirm, &output.confirmation_mac);
            self.step = Step::HostConfirm(Box::new(output));
            self.until = now_ms.saturating_add(CONFIRM_MS);
            self.outbound = outbound;
            self.retry = Retry::starting(now_ms);
        } else if let Step::HostConfirm(output) = &self.step {
            if !self.confirmation_sent || frame.kind != Message::HostConfirm
                || self.control.as_ref().is_some_and(|control| control.verified.is_some())
            {
                return Ok(());
            }
            if alternate && !std::mem::take(&mut self.alternate_confirmation_allowed) {
                return Ok(());
            }
            let key = confirm(output, frame.body, keys, self.context);
            if let Some(control) = &mut self.control {
                control.verified = Some(Authenticated::new(peer, key?, self.context.local_endpoint_report())
                    .with_room_routing(self.context.room_routing())
                    .with_creator_links(self.context.creator_links())
                    .with_member_admission(self.context.member_admission()));
                if let Some((from, bytes)) = control.early.take() {
                    self.receive_control(from, &bytes, now_ms);
                }
            } else {
                if !alternate || key.is_ok() {
                    self.step = Step::Closed;
                }
                self.admitted = Some(Authenticated::new(peer, key?, false));
            }
        }
        Ok(())
    }

    pub(super) fn receive_control(&mut self, peer: SocketAddrV4, bytes: &[u8], now: u64) {
        if now >= self.until || self.finished() || !self.confirmation_sent || peer.ip() != self.peer.ip() {
            return;
        }
        let Some(control) = &mut self.control else { return; };
        let Some(verified) = &control.verified else {
            // A single early control record can follow the same recovery
            // flight even when UDP reorders the two datagrams.
            if control.early.is_none() && bytes.starts_with(b"EDMC\x06") {
                control.early = bytes.try_into().ok().map(|packet| (peer, packet));
            }
            return;
        };
        if verified.peer != peer {
            return;
        }
        let Some(decision) = control::open(bytes, verified.session_key(), &control.flight, control.capacity)
        else { return; };
        if let Decision::Grant(grant, proof) = decision {
            let mut authenticated = control.verified.take().expect("verified role");
            authenticated.grant = Some(Box::new((grant, proof)));
            self.admitted = Some(authenticated);
        } else {
            self.full = true;
        }
        self.control = None;
        self.step = Step::Closed;
    }

    fn prepare(&mut self, step: Step, kind: Message, body: &[u8], now_ms: u64) {
        self.step = step;
        self.outbound = self.context.packet(kind, body);
        self.retry = Retry::starting(now_ms);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fixture_keys() -> EpochSecret {
        let code = super::super::RoomCode::parse([b'1'; 8]).unwrap();
        super::super::Workspace::allocate().unwrap().derive(&code, 10).unwrap()
    }

    #[test]
    fn advanced_final_hello_is_not_spent_on_backpressure() {
        let mut entropy = |bytes: &mut [u8]| {
            bytes.fill(3);
            Ok(())
        };
        let mut guest = Guest::new(SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 1), &fixture_keys(), 0, &mut entropy).unwrap();
        let mut sent = Vec::new();
        for now in [0, 150, 450, 1_050, 2_250] {
            assert!(matches!(guest.transmit(now, |packet| {
                sent.push(*packet);
                Ok(())
            }), Some(ProbeSend::Sent)));
        }
        assert!(guest.advance_hello_retry(2_600));
        for (now, kind) in [(2_600, io::ErrorKind::WouldBlock), (2_601, io::ErrorKind::Interrupted)] {
            assert!(matches!(guest.transmit(now, |packet| {
                assert_eq!(packet, &sent[0]);
                Err(kind.into())
            }), Some(ProbeSend::Deferred)));
            assert_eq!(guest.retry.sends(), MAX_STEP_SENDS - 1);
        }
        assert!(matches!(guest.transmit(2_602, |packet| {
            assert_eq!(packet, &sent[0]);
            Ok(())
        }), Some(ProbeSend::Sent)));
        assert_eq!(guest.retry.sends(), MAX_STEP_SENDS);
        assert!(guest.transmit(4_000, |_| panic!("seventh wire send")).is_none());
        assert!(guest.transmit(CONFIRM_MS, |_| panic!("expired send")).is_none());
    }

    #[test]
    fn hard_send_error_keeps_existing_spacing_and_does_not_admit_a_reply() {
        let mut entropy = |bytes: &mut [u8]| {
            bytes.fill(3);
            Ok(())
        };
        let mut guest = Guest::new(SocketAddrV4::new(std::net::Ipv4Addr::LOCALHOST, 1), &fixture_keys(), 0, &mut entropy).unwrap();
        assert!(matches!(guest.transmit(0, |_| Err(io::ErrorKind::InvalidInput.into())),
                         Some(ProbeSend::Refused)));
        assert_eq!(guest.retry.sends(), 1);
        assert!(!guest.sent_any());
        assert!(guest.transmit(149, |_| panic!("spacing shortened")).is_none());
        assert!(matches!(guest.transmit(150, |_| Ok(())), Some(ProbeSend::Sent)));
        assert!(guest.sent_any());
    }
}