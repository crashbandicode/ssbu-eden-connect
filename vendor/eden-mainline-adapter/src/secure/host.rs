use pakery_spake2::Spake2Output;
use std::{io, net::SocketAddrV4};
use subtle::ConstantTimeEq;
use zeroize::{Zeroize, Zeroizing};

use super::admission::{Admission, Availability, CONFIRM_MS, PENDING_LIMIT};
use super::crypto::{confirm, cookie, nonce, start_host, Entropy, HandshakeError};
use super::keys::EpochSecret;
use super::wire::{Context, Frame, Message, Packet, CAPABILITIES};

const COOKIE_SLOT_MS: u64 = 5_000;
// Room burst plus one new trial per second across the two live cookie slots.
const REPLAY_LIMIT: usize = 22;
const HELLO_INTERVAL_MS: u64 = 31;
const HELLO_BURST: u64 = HELLO_INTERVAL_MS * 32;

struct Attempt {
    id: Identity,
    serial: u64,
    guest_share: [u8; 65],
    response: Packet,
    duplicate_replies: u8,
    alternate_confirmation_checked: bool,
    output: Spake2Output,
    deadline: u64,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Identity {
    source: SocketAddrV4,
    context: Context,
}

#[derive(Clone, Copy)]
pub(super) struct Invite<'a> {
    pub keys: &'a EpochSecret,
    pub serial: u64,
    pub until: u64,
}

struct Completion {
    id: Identity,
    replay: ConfirmationReplay,
    key: Option<Zeroizing<[u8; 32]>>,
}

/// The authenticated endpoint and one-use application session key.
pub struct Authenticated {
    pub peer: SocketAddrV4,
    pub(crate) key: Zeroizing<[u8; 32]>,
}

impl Authenticated {
    pub fn session_key(&self) -> &[u8; 32] {
        &self.key
    }

    /// Shared Eden and SSC application password, as 32 lowercase ASCII bytes.
    pub fn room_password(&self) -> Zeroizing<[u8; 32]> {
        super::keys::room_password(&self.key)
    }
}

/// Bounded recovery after the host socket has been handed to gameplay.
pub struct ConfirmationReplay {
    peer: SocketAddrV4,
    request: Packet,
    response: Packet,
    until_ms: u64,
    remaining: u8,
}

impl ConfirmationReplay {
    pub fn reply(&mut self, peer: SocketAddrV4, data: &[u8], now_ms: u64) -> Option<&Packet> {
        if now_ms >= self.until_ms
            || peer != self.peer
            || self.remaining == 0
            || !bool::from(self.request[..].ct_eq(data))
        {
            return None;
        }
        self.remaining -= 1;
        Some(&self.response)
    }
}

/// Host-side lifecycle and one authenticated guest seat. The caller runs its
/// DHT publication cancellation whenever this reports a terminal state.
pub struct Host {
    cookie_key: Zeroizing<[u8; 32]>,
    admission: Admission,
    pending: Vec<Attempt>,
    seen: Vec<(Identity, u64)>,
    completed: Option<Box<Completion>>,
    monotonic_ms: u64,
    hello_credit: u64,
}

impl Host {
    #[inline(never)]
    pub fn new(now_ms: u64, entropy: &mut impl Entropy) -> io::Result<Self> {
        let mut cookie_key = Zeroizing::new([0; 32]);
        entropy.fill(&mut cookie_key[..])?;
        let mut pending = Vec::new();
        let mut seen = Vec::new();
        pending
            .try_reserve_exact(PENDING_LIMIT)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        seen.try_reserve_exact(REPLAY_LIMIT)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        Ok(Self {
            cookie_key,
            admission: Admission::new(now_ms)?,
            pending,
            seen,
            completed: None,
            monotonic_ms: now_ms,
            hello_credit: HELLO_BURST,
        })
    }

    pub fn tick(&mut self, now_ms: u64) -> Availability {
        let now_ms = now_ms.max(self.monotonic_ms);
        self.hello_credit =
            HELLO_BURST.min(self.hello_credit.saturating_add(now_ms - self.monotonic_ms));
        self.monotonic_ms = now_ms;
        let state = self.admission.tick(now_ms);
        if state == Availability::Open {
            self.pending.retain(|attempt| now_ms < attempt.deadline);
            self.seen.retain(|&(_, deadline)| now_ms < deadline);
        } else {
            self.pending.clear();
            self.seen.clear();
        }
        if self
            .completed
            .as_ref()
            .is_some_and(|done| now_ms >= done.replay.until_ms)
        {
            // No final datagram ever made it onto the wire.
            self.close();
            return Availability::Closed;
        }
        if state == Availability::Expired {
            self.cookie_key.zeroize();
        }
        state
    }

    pub(super) fn final_send_pending(&self) -> bool {
        self.completed.is_some()
    }

    pub(super) fn exchange_deadline(&self) -> Option<u64> {
        self.pending.iter().map(|attempt| attempt.deadline).min()
    }

    pub(super) fn retire_generation(&mut self, serial: u64) {
        self.pending.retain(|attempt| attempt.serial != serial);
    }

    pub fn local_activity(&mut self, now_ms: u64) {
        self.tick(now_ms);
        self.admission.local_activity(self.monotonic_ms);
    }

    pub fn close(&mut self) {
        self.admission.close();
        self.pending.clear();
        self.seen.clear();
        self.completed = None;
        self.cookie_key.zeroize();
    }

    /// A caller can close admission when another local path occupies the seat.
    pub fn mark_full(&mut self, now_ms: u64) {
        self.tick(now_ms);
        if self.admission.fill(self.monotonic_ms) {
            self.pending.clear();
            self.seen.clear();
            self.cookie_key.zeroize();
        }
    }

    #[inline(never)]
    pub fn receive(
        &mut self,
        source: SocketAddrV4,
        bytes: &[u8],
        keys: &EpochSecret,
        now_ms: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Option<Packet>, HandshakeError> {
        self.receive_invites(source, bytes, [
            Some(Invite { keys, serial: 0, until: u64::MAX }), None
        ], now_ms, entropy)
    }

    #[inline(never)]
    pub(super) fn receive_invites(
        &mut self,
        source: SocketAddrV4,
        bytes: &[u8],
        invites: [Option<Invite<'_>>; 2],
        now_ms: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Option<Packet>, HandshakeError> {
        self.receive_timed(source, bytes, invites, now_ms, entropy, || now_ms)
    }

    #[inline(never)]
    pub(super) fn receive_timed(
        &mut self,
        source: SocketAddrV4,
        bytes: &[u8],
        mut invites: [Option<Invite<'_>>; 2],
        now_ms: u64,
        entropy: &mut impl Entropy,
        clock: impl FnOnce() -> u64,
    ) -> Result<Option<Packet>, HandshakeError> {
        let phase = self.tick(now_ms);
        let now = self.monotonic_ms;
        if phase == Availability::Full {
            return Ok(self
                .completed
                .as_mut()
                .and_then(|done| done.replay.reply(source, bytes, now))
                .copied());
        }
        let Some(frame) = Frame::parse(bytes) else {
            return Ok(None);
        };
        if phase != Availability::Open {
            return Ok(None);
        }
        for invite in &mut invites {
            *invite = invite.filter(|invite| {
                now < invite.until && invite.keys.epoch() == frame.context.epoch
            });
        }
        let id = Identity {
            source,
            context: frame.context,
        };
        match frame.kind {
            Message::Hello => {
                // The guest cannot know that the host rotated after the code
                // was copied. CURRENT may name either live invite by exact tag.
                // PREVIOUS can name only the grace invite. Keep the wire slot
                // unchanged and bind the cookie to the one matching serial.
                let Some(invite) = invites.into_iter().skip(usize::from(frame.context.slot))
                    .flatten().find(|invite| frame.body == invite.keys.room_tag())
                else {
                    return Ok(None);
                };
                if self.hello_credit < HELLO_INTERVAL_MS {
                    return Ok(None);
                }
                self.hello_credit -= HELLO_INTERVAL_MS;
                let mut context = frame.context;
                context.host = nonce(entropy)?;
                context.host_offer = CAPABILITIES;
                context.cookie = cookie(
                    &self.cookie_key, source, context, invite.serial, now / COOKIE_SLOT_MS,
                );
                Ok(Some(context.packet(Message::Challenge, &invite.keys.room_tag())))
            }
            Message::GuestShare => self.share(id, frame.body, invites, now, entropy),
            Message::GuestConfirm => self.finish(id, frame.body, invites, now, clock),
            _ => Ok(None),
        }
    }

    fn share(
        &mut self,
        id: Identity,
        guest_share: &[u8],
        invites: [Option<Invite<'_>>; 2],
        now: u64,
        entropy: &mut impl Entropy,
    ) -> Result<Option<Packet>, HandshakeError> {
        if let Some(pending) = self.pending.iter_mut().find(|row| row.id == id) {
            // Initial reply plus one reply per bounded guest retransmission.
            if !invites.iter().flatten().any(|invite| invite.serial == pending.serial)
                || pending.guest_share != guest_share
                || pending.duplicate_replies == 0
            {
                return Ok(None);
            }
            pending.duplicate_replies -= 1;
            return Ok(Some(pending.response));
        }
        let slot = now / COOKIE_SLOT_MS;
        let mut matched = None;
        for invite in invites.into_iter().flatten() {
            for cookie_slot in [slot, slot.saturating_sub(1)] {
                let expected = cookie(&self.cookie_key, id.source, id.context, invite.serial, cookie_slot);
                if bool::from(id.context.cookie.ct_eq(&expected)) {
                    matched = Some((invite, cookie_slot));
                }
            }
        }
        let Some((invite, cookie_slot)) = matched else { return Ok(None); };
        if self.pending.len() >= PENDING_LIMIT
            || self.seen.len() >= REPLAY_LIMIT
            || self.seen.iter().any(|&(seen, _)| id == seen)
            || !self.admission.reserve_trial(*id.source.ip(), now)
        {
            return Ok(None);
        }
        self.seen.push((
            id,
            cookie_slot.saturating_add(2).saturating_mul(COOKIE_SLOT_MS),
        ));
        let (host_share, output) = start_host(invite.keys, id.context, guest_share, entropy)?;
        let response = id.context.packet(Message::HostShare, &host_share);
        self.pending.push(Attempt {
            id,
            serial: invite.serial,
            guest_share: guest_share.try_into().expect("fixed share length"),
            response,
            duplicate_replies: 5,
            alternate_confirmation_checked: false,
            output,
            deadline: now.saturating_add(CONFIRM_MS).min(invite.until),
        });
        Ok(Some(response))
    }

    fn finish(
        &mut self,
        id: Identity,
        confirmation: &[u8],
        invites: [Option<Invite<'_>>; 2],
        now: u64,
        clock: impl FnOnce() -> u64,
    ) -> Result<Option<Packet>, HandshakeError> {
        let Some(index) = self.pending.iter().position(|row| {
            row.id.context == id.context && row.id.source.ip() == id.source.ip()
        }) else {
            return Ok(None);
        };
        let pending = &mut self.pending[index];
        let Some(invite) = invites.into_iter().flatten().find(|invite| invite.serial == pending.serial)
        else { return Ok(None); };
        let alternate = id.source != pending.id.source;
        if alternate && std::mem::replace(&mut pending.alternate_confirmation_checked, true) {
            return Ok(None);
        }
        let key = confirm(&pending.output, confirmation, invite.keys, id.context);
        if alternate && key.is_err() {
            return Err(HandshakeError::InvalidProof);
        }
        let pending = self.pending.swap_remove(index);
        let key = key?;
        let response = id
            .context
            .packet(Message::HostConfirm, &pending.output.confirmation_mac);
        // Recheck the selected invite and room after confirmation work.
        self.tick(now.max(clock()));
        let now = self.monotonic_ms;
        if now >= pending.deadline || now >= invite.until || !self.admission.fill(now) {
            return Ok(None);
        }
        self.pending.clear();
        self.seen.clear();
        self.cookie_key.zeroize();
        let replay = ConfirmationReplay {
            peer: id.source,
            request: id.context.packet(Message::GuestConfirm, confirmation),
            response,
            until_ms: now.saturating_add(CONFIRM_MS),
            remaining: 8,
        };
        self.completed = Some(Box::new(Completion {
            id,
            replay,
            key: Some(key),
        }));
        Ok(Some(response))
    }

    /// Report the successful UDP send of the final confirmation. Only that
    /// exact endpoint and message can consume the one-time host handoff.
    pub fn confirm_sent(
        &mut self,
        peer: SocketAddrV4,
        sent: &Packet,
        now_ms: u64,
    ) -> Option<(Authenticated, ConfirmationReplay)> {
        self.tick(now_ms);
        let done = self.completed.as_ref()?;
        if peer != done.id.source || *sent != done.replay.response {
            return None;
        }
        let mut done = self.completed.take()?;
        let authenticated = Authenticated {
            peer,
            key: done.key.take()?,
        };
        Some((authenticated, done.replay))
    }
}
