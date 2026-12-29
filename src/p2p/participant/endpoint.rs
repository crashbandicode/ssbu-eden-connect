//! Plan step S4: the endpoint side of a relayed pair. A member that holds a grant for one
//! of its pairs proves the path through the named relay, then carries the pair's frames
//! through it: the pair seals each frame end to end as it always does (the relay never
//! holds a pair key); the core's `EndpointPath` wraps that sealed frame for the one hop to
//! the relay, and opens what the relay forwards. Wire, limits and checks are the core's.
//!
//! Path choice: a link goes through the relay only while it is on the host path (its
//! direct route was given up) and this route is proved; the creator's hub stays beneath
//! it. The direct path never comes here. Return to direct is the existing recovery; once
//! the pair is direct both ways again, step S7 releases the grant (EDMI 16).

use std::net::SocketAddrV4;

use eden_mainline_adapter::secure::{
    member_control::{MemberControl, Roster},
    pair_session::PairSession,
    relay::{Consent, EndpointPath, FrameClass, ReleaseKey, ReleaseReceipt, ReturnNotice, Standby, MAX_FRAME, RELAY_RELEASE_BYTES},
    wire_view,
};

use super::{carriable, Carrier, Id, Nonce};

/// A pair's sealed delivery acknowledgement: the pair header and tag around one u64. The
/// core names this length for its drain frames (`wire_view::DRAIN_FRAME_BYTES` =
/// `PAIR_OVERHEAD` + the core's acknowledgement body).
pub(crate) const ACK_FRAME: usize = wire_view::DRAIN_FRAME_BYTES;

/// One relay route's two links on this member: the relayed pair's session, and the
/// session of this member's direct link to the relay (the leg).
pub(crate) struct Ends<'a> {
    pub(crate) pair: &'a PairSession,
    pub(crate) leg: &'a mut PairSession,
    pub(crate) roster: &'a Roster,
    pub(crate) consent: Consent,
}

/// What an envelope from the relay was.
#[derive(Debug, Eq, PartialEq)]
pub(crate) enum Opened {
    /// A path proof; its answer (in the carrier's buffer, this long) goes back to the relay.
    Reply(SocketAddrV4, usize),
    /// A path proof that needs no answer.
    Proof,
    /// A pair frame, now in `out` at this length, for the pair to open as from the host.
    Frame(usize),
}

/// A route through one consenting member of this room, over the core's `EndpointPath`.
/// Heap only: made when the grant arrives.
#[derive(Default)]
pub(crate) struct ParticipantCarrier {
    nonce: Nonce,
    /// The far endpoint of the relayed pair.
    member: Id,
    path: Option<Box<EndpointPath>>,
    /// A local loss stops all relay use immediately. Keep only the core capability
    /// to release the grant when older controls and the release window permit.
    pub(crate) release_only: bool,
    /// Envelopes are built here, up to the core's outer bound.
    out: Option<Box<[u8; MAX_FRAME]>>,
    /// The newest delivery acknowledgement for the far endpoint, for this pass's turn.
    ack: Option<(usize, [u8; ACK_FRAME])>,
    /// Start of the current no-progress interval and the acknowledged prefix at that point.
    pub(crate) waiting: Option<(u64, u64)>,
    /// Envelopes under this nonce that did not open: tampered, replayed, out of scope.
    pub(crate) rejected: u32,
    /// The successor roster generation the core promoted this route's standby grant into
    /// (a verified hand-over): such a route belongs to that roster, not the old pool. None for
    /// a grant of the roster it was issued in. Set only where the core's `EndpointPath::promote`
    /// is called (with the plan's survivor generation). Not called yet: in a room of four a
    /// standby always names the candidate, whose relayed follower has no carrier for its other
    /// drain (the open Via-follower gap), so no hand-over with one retires. Always None.
    promoted: Option<u64>,
    /// Ruling 1250 Goal B: a healthy return (EDMI 21) told this route's end; until then it
    /// only receives what was already on its way, and then it is dropped.
    drain_until: Option<u64>,
}

impl ParticipantCarrier {
    /// The far endpoint and the relay of the route held: None without a grant.
    pub(crate) fn route(&self) -> Option<(Id, Id)> {
        if self.release_only { return None; }
        self.path.as_deref().map(|path| (self.member, path.relay()))
    }

    pub(crate) fn member(&self) -> Option<Id> { self.path.as_ref().map(|_| self.member) }

    pub(crate) fn room_route(&self) -> bool { self.path.as_deref().is_some_and(EndpointPath::is_room_route) }

    pub(crate) fn room_route_failed(&self, now: u64) -> bool {
        self.path.as_deref().is_some_and(|path| path.room_route_failed(now))
    }

    pub(crate) fn proved(&self) -> bool { self.path.as_deref().is_some_and(EndpointPath::proved) }

    /// The route's path once proved and not withdrawn, for a hand-over's leg on it (step S8a).
    pub(crate) fn proved_path(&self) -> Option<&EndpointPath> {
        self.path.as_deref().filter(|path| !self.release_only && path.proved())
    }
    /// Keeps the newest acknowledgement for the far endpoint while the route is proved.
    pub(crate) fn hold_ack(&mut self, frame: &[u8]) -> bool {
        if !self.proved() || frame.len() > ACK_FRAME { return false; }
        let mut held = [0; ACK_FRAME];
        held[..frame.len()].copy_from_slice(frame);
        self.ack = Some((frame.len(), held));
        true
    }

    pub(crate) fn clone_ack(&self) -> Option<(usize, [u8; ACK_FRAME])> { self.ack }

    pub(crate) fn take_ack(&mut self) -> Option<(usize, [u8; ACK_FRAME])> { self.ack.take() }

    /// This route's release (EDMI 16, step S7) for the coordinator, sealed by the core on
    /// this member's control: exact length, or None when the core declines (no route, stale
    /// scope, its release window spent).
    pub(crate) fn seal_release(&self, control: &mut MemberControl, now: u64, out: &mut [u8]) -> Option<usize> {
        self.path.as_deref()?.seal_release(control, now, out).filter(|n| *n == RELAY_RELEASE_BYTES)
    }

    /// Whether a release the coordinator told this member names exactly this route's grant
    /// (term, roster, serial, nonce). An older grant's never does.
    pub(crate) fn released(&self, key: ReleaseKey) -> bool {
        self.path.as_deref().is_some_and(|path| path.matches_release(key))
    }

    /// A healthy return of exactly this route's grant (EDMI 21): the core stops every send on
    /// it at once and keeps receiving until the notice's deadline. Whether this route took it.
    pub(crate) fn begin_return_drain(&mut self, notice: ReturnNotice) -> bool {
        if self.release_only || self.drain_until.is_some() { return false; }
        let taken = self.path.as_deref_mut().is_some_and(|path| path.begin_return_drain(notice));
        if taken { self.drain_until = Some(notice.deadline_ms()); }
        taken
    }

    /// Ruling 1250 Goal A: the creator's own end of a room route, opened from its own pool.
    pub(crate) fn own(member: &Id, path: EndpointPath) -> Self {
        let mut carrier = Self::default();
        carrier.hold(member, path);
        carrier
    }

    /// A healthy return of the creator's own route: the creator applies its end locally from
    /// the return receipt (it is told no notice). Whether this route took it.
    pub(crate) fn begin_own_return_drain(&mut self, receipt: &ReleaseReceipt) -> bool {
        if self.release_only || self.drain_until.is_some() { return false; }
        let Some(until) = self.path.as_deref_mut().and_then(|path| path.begin_own_return_drain(receipt)) else { return false };
        self.drain_until = Some(until);
        true
    }

    /// Receiving only, until the drain's deadline.
    pub(crate) fn draining(&self) -> bool { self.drain_until.is_some() }

    /// The drain's deadline passed: nothing more opens on this route.
    pub(crate) fn drained(&self, now: u64) -> bool { self.drain_until.is_some_and(|until| now >= until) }

    /// See `promoted`: the roster generation this route was promoted into.
    pub(crate) fn promoted(&self) -> Option<u64> { self.promoted }

    pub(crate) fn withdraw(&mut self) {
        *self = Self { member: self.member, path: self.path.take(), release_only: true, rejected: self.rejected, ..Self::default() };
    }

    /// The proof answer `open` left in the buffer, this long.
    pub(crate) fn reply(&self, n: usize) -> Option<&[u8]> { self.out.as_deref()?.get(..n) }

    /// An envelope from the relay under this carrier's nonce.
    pub(crate) fn open(&mut self, ends: Ends<'_>, now: u64, from: SocketAddrV4, datagram: &[u8], out: &mut [u8]) -> Option<Opened> {
        let opened = self.open_inner(ends, now, from, datagram, out);
        if opened.is_none() { self.rejected = self.rejected.saturating_add(1); }
        opened
    }

    fn open_inner(&mut self, ends: Ends<'_>, now: u64, from: SocketAddrV4, datagram: &[u8], out: &mut [u8]) -> Option<Opened> {
        let (path, buffer) = (self.path.as_deref_mut()?, self.out.as_deref_mut()?);
        let room = (ends.roster, ends.consent);
        let leg = ends.leg.relay_leg()?;
        if datagram.get(6) == Some(&(FrameClass::Proof as u8)) {
            return match path.open_proof(room, leg, (from, datagram), now, buffer)? {
                Some(n) => Some(Opened::Reply(from, n)),
                None => Some(Opened::Proof),
            };
        }
        let (_, n) = path.open_frame(ends.pair, room, leg, from, datagram, out)?;
        Some(Opened::Frame(n))
    }

    /// Ruling 1006 A2: a gameplay copy sealed on the pair's stream lane and wrapped for the
    /// relay as class Stream, ready for `Path::Via`. None (proved route missing, held, over
    /// this end's allowance, fenced by the core): the copy goes by the hub.
    pub(crate) fn seal_stream(&mut self, (pair, leg): (&mut PairSession, &mut PairSession), state: (&Roster, Consent), packet: &[u8], now: u64) -> Option<(SocketAddrV4, &[u8])> {
        if self.release_only { return None; }
        let (path, buffer) = (self.path.as_deref_mut()?, self.out.as_deref_mut()?);
        let (to, n) = path.seal_stream(pair, state, leg.relay_leg()?, packet, now, &mut buffer[..])?;
        Some((to, &buffer[..n]))
    }

    /// Ruling 1007 6(c): the stream feedback (or the hold's probe) for frames that came by
    /// this volunteer, answered by it.
    pub(crate) fn stream_ack(&mut self, (pair, leg): (&mut PairSession, &mut PairSession), state: (&Roster, Consent), now: u64) -> Option<(SocketAddrV4, &[u8])> {
        if self.release_only { return None; }
        let (path, buffer) = (self.path.as_deref_mut()?, self.out.as_deref_mut()?);
        let (to, n) = path.stream_ack(pair, state, leg.relay_leg()?, now, &mut buffer[..])?;
        Some((to, &buffer[..n]))
    }

    /// A class Stream envelope from the relay: both layers authenticated and the inner frame
    /// opened on the pair (`inner`: the inner frame afterwards, header included). The room
    /// packet's length in `out`; 0 for feedback.
    pub(crate) fn open_stream(&mut self, (pair, leg): (&mut PairSession, &mut PairSession), state: (&Roster, Consent), (from, datagram, now): (SocketAddrV4, &[u8], u64), (inner, out): (&mut [u8], &mut [u8])) -> Option<usize> {
        if self.release_only { return None; }
        let path = self.path.as_deref_mut()?;
        let opened = path.open_stream(pair, state, leg.relay_leg()?, (from, datagram, now), (inner, out));
        if opened.is_none() { self.rejected = self.rejected.saturating_add(1); }
        opened
    }

    /// Copies this end did not seal because its own stream allowance was spent (R1007 2).
    pub(crate) fn stream_budget_dropped(&self) -> u64 { self.path.as_deref().map_or(0, EndpointPath::stream_budget_dropped) }

    #[cfg(test)]
    pub(crate) fn holding(nonce: Nonce) -> Self { Self { nonce, ..Self::default() } }

    /// What `promote` records once the core promoted the grant; host tests have no verified
    /// `Promotion` (the core's planned fixtures are its own).
    #[cfg(test)]
    pub(crate) fn mark_promoted(&mut self, generation: u64) { self.promoted = Some(generation); }

    /// The route of a grant the core opened, from now on.
    fn hold(&mut self, member: &Id, path: EndpointPath) {
        // The installed grant's routing hint (Ruling 808): the inbox keeps envelopes under it
        // from install on, before any proof. It authenticates nothing: every envelope still
        // opens only through the core's checks on the proved leg.
        let nonce = path.grant_nonce();
        // Straight onto the heap: no 1,144-byte frame on the worker's stack.
        let out = vec![0u8; MAX_FRAME].into_boxed_slice().try_into().ok();
        *self = Self { nonce, member: *member, path: Some(Box::new(path)), out, rejected: self.rejected, ..Self::default() };
    }

    /// Step S8a: a hand-over's standby grant (EDMI 14 for the next term) for this member's
    /// pair with `member`: the core's `open_standby_relay` under the signed transfer's
    /// `standby`. Whether this carrier holds it now; declined, it stays as it was.
    pub(crate) fn standby(&mut self, member: &Id, (pair, control): (&mut PairSession, &mut MemberControl), consent: Consent, (material, standby): (&[u8], &Standby), now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> bool {
        let mut fill = |bytes: &mut [u8]| -> std::io::Result<()> { if entropy(bytes) { Ok(()) } else { Err(std::io::ErrorKind::Other.into()) } };
        let Some(path) = pair.open_standby_relay(control, consent, material, standby, now, &mut fill) else { return false };
        self.hold(member, path);
        true
    }
}

impl Carrier for ParticipantCarrier {
    fn nonce(&self) -> Nonce { self.nonce }

    fn grant(&mut self, member: &Id, (pair, control): (&mut PairSession, &mut MemberControl), consent: Consent, material: &[u8], now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> bool {
        let mut fill = |bytes: &mut [u8]| -> std::io::Result<()> { if entropy(bytes) { Ok(()) } else { Err(std::io::ErrorKind::Other.into()) } };
        let Some(path) = pair.open_relay_grant(control, consent, material, now, &mut fill) else { return false };
        self.hold(member, path);
        true
    }

    fn prove(&mut self, ends: Ends<'_>, now: u64) -> Option<(SocketAddrV4, &[u8])> {
        let (path, buffer) = (self.path.as_deref_mut()?, self.out.as_deref_mut()?);
        let (to, n) = path.prove((ends.roster, ends.consent), ends.leg.relay_leg()?, now, buffer)?;
        Some((to, &buffer[..n]))
    }

    fn queue(&mut self, ends: Ends<'_>, class: FrameClass, inner: &[u8]) -> Option<(SocketAddrV4, &[u8])> {
        if !carriable(inner) { return None; }
        let (path, buffer) = (self.path.as_deref_mut()?, self.out.as_deref_mut()?);
        let (to, n) = path.wrap_frame(ends.pair, (ends.roster, ends.consent), ends.leg.relay_leg()?, class, inner, buffer)?;
        Some((to, &buffer[..n]))
    }

    fn invalidate(&mut self) { *self = Self { rejected: self.rejected, ..Self::default() }; }
}
