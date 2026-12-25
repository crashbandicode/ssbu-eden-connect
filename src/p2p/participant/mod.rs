//! Participant-assisted relay (Rulings 714/717/718; DESIGN F): a consenting, authenticated
//! member of the same room carries the sealed pair frames of two other members whose direct
//! route failed. One intermediary only; the relay never holds a pair key; the vendored
//! core (`secure::relay`) does every check and every seal.
//!
//! Plan step S1 (seams). This file holds the hooks the pair links and the room's host call,
//! and the carrier interface. Nothing here is live yet: no member builds a `Participant`
//! until the consent exchange (S3) does, so every hook is behind an `Option` that is `None`.
//! With no participant state the direct send and receive paths do no work here at all.
//!
//! Not `crate::relay`: that is the NEX relay (OpenSmash / Pando).
//! Log lines start `p2p via`; they carry counts only.

use std::net::SocketAddrV4;

use eden_mainline_adapter::secure::{member_control::MemberControl, relay::{self, FrameClass}};

use crate::model::MEMBER_ID;
use crate::p2p::pairs::{Inbox, Path};

type Id = [u8; MEMBER_ID];

/// A grant's route nonce: bytes 8..24 of every EDMR envelope under that grant.
pub(crate) type Nonce = [u8; 16];

/// The grants one member can be an endpoint of at a time: the current one and a standby
/// one during a hand-over (DESIGN F: "keep current and standby grants distinct").
pub(crate) const NONCES: usize = 2;

/// At least double since the previous log, with a single final line at saturation.
#[cfg(any(test, target_os = "switch"))]
pub(crate) fn log_drop(previous: u32, dropped: u32) -> bool {
    dropped > previous && dropped >= previous.saturating_mul(2)
}

/// The first bytes of a relay envelope. Any datagram that starts with them belongs to the
/// relay seam and never to the room transport, whatever else it holds.
const ENVELOPE: &[u8; 4] = b"EDMR";

/// Whether `datagram` claims to be a relay envelope (EDMR). Well-formed or not, the room
/// transport never sees it.
pub(crate) fn envelope(datagram: &[u8]) -> bool { datagram.starts_with(ENVELOPE) }

/// The grant nonce of a well-formed envelope. None for a malformed one or a zero nonce,
/// which no grant has.
pub(crate) fn nonce_of(datagram: &[u8]) -> Option<&[u8]> {
    relay::is_frame(datagram).then(|| &datagram[8..24]).filter(|nonce| nonce.iter().any(|&b| b != 0))
}

/// What a room socket's gate does with `datagram` when it is a relay envelope: None when
/// it is not one (the gate goes on as before); Some(true) when the room's participant queue
/// took it; Some(false) when it was dropped. In no case the room transport's. A host's gate
/// passes `queue` only for an admitted member's datagram.
pub(crate) fn gate(from: SocketAddrV4, datagram: &[u8], queue: Option<&Inbox>) -> Option<bool> {
    if !envelope(datagram) { return None; }
    Some(queue.is_some_and(|queue| queue.offer_relay(from, datagram)))
}

/// Whether `inner` may go inside an envelope at all: one hop only (an envelope is never
/// carried inside another; the core rejects that too), and not past the core's inner bound.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn carriable(inner: &[u8]) -> bool {
    !inner.is_empty() && inner.len() <= relay::MAX_INNER && !envelope(inner)
}

/// The carrier interface (DESIGN F :329): accepts a validated grant, proves the path,
/// queues one bounded sealed frame, and invalidates a route. The release implementation
/// (`ParticipantCarrier`) only accepts consenting current room members; a future,
/// separately approved provider could implement the same four operations. None exists.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) trait Carrier {
    /// The nonce this carrier's envelopes carry; zero while it holds no grant.
    fn nonce(&self) -> Nonce;
    /// A grant the core already opened and checked (step S4: `open_relay_grant`). Whether
    /// the carrier holds it now.
    fn grant(&mut self, material: &[u8], now: u64) -> bool;
    /// The next path proof due: where it goes, and its length in `out` (step S4).
    fn prove(&mut self, now: u64, out: &mut [u8]) -> Option<(SocketAddrV4, usize)>;
    /// One end-to-end sealed inner frame, wrapped for the relay: where it goes, and its
    /// length in `out`. None leaves the frame where it was (the hub path keeps it).
    fn queue(&mut self, class: FrameClass, inner: &[u8], out: &mut [u8]) -> Option<(SocketAddrV4, usize)>;
    /// The route is gone (leg lost, consent revoked, member left, term fenced).
    fn invalidate(&mut self);
}

/// A route through one consenting member of this room, over the core's `EndpointPath`
/// (step S4 fills it in). Today it holds no grant and carries nothing.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Default)]
pub(crate) struct ParticipantCarrier {
    nonce: Nonce,
}

impl Carrier for ParticipantCarrier {
    fn nonce(&self) -> Nonce { self.nonce }

    fn grant(&mut self, _material: &[u8], _now: u64) -> bool { false }

    fn prove(&mut self, _now: u64, _out: &mut [u8]) -> Option<(SocketAddrV4, usize)> { None }

    fn queue(&mut self, _class: FrameClass, inner: &[u8], _out: &mut [u8]) -> Option<(SocketAddrV4, usize)> {
        if !carriable(inner) || self.nonce == [0; 16] { return None; }
        // Step S4: the grant's `EndpointPath::wrap_frame` over the live leg to the relay.
        None
    }

    fn invalidate(&mut self) { self.nonce = [0; 16]; }
}

/// This member's part in participant relaying: the carriers it is an endpoint of, and (from
/// step S5) the forwarder when its consent is On. On the heap; `None` in `Pairs` and `Hub`
/// until step S3 builds it.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Default)]
pub(crate) struct Participant {
    carriers: [Option<Box<dyn Carrier>>; NONCES],
}

impl Participant {
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn new() -> Box<Self> { Box::default() }

    /// The grant nonces this member's inbox keeps envelopes for. Zero where it has none.
    pub(crate) fn nonces(&self) -> [Nonce; NONCES] {
        let mut nonces = [[0; 16]; NONCES];
        for (nonce, carrier) in nonces.iter_mut().zip(&self.carriers) {
            if let Some(carrier) = carrier { *nonce = carrier.nonce(); }
        }
        nonces
    }

    /// A relay envelope the inbox kept for one of this member's grant nonces, on the worker
    /// pass that read it. Whether a carrier or the forwarder took it (steps S4, S5).
    #[inline(never)]
    pub(crate) fn receive(&mut self, _from: SocketAddrV4, _datagram: &[u8]) -> bool {
        called();
        false
    }

    /// Once per worker pass, after gameplay, acknowledgements and hand-over work and before
    /// recovery: proofs due and the forwarder's dispatch (steps S4, S5).
    #[inline(never)]
    pub(crate) fn turn(&mut self, _now: u64, _send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        called();
    }

    /// A host control frame no existing kind opened: consent snapshot (EDMI 13) or grant
    /// material (EDMI 14), step S3. Whether it was one.
    #[inline(never)]
    pub(crate) fn control(&mut self, _control: &mut MemberControl, _frame: &[u8]) -> bool {
        called();
        false
    }

    /// The host: a frame a member sent on its sealed channel that is not its voting key, read
    /// before any hand-over's messages: a relay intent (EDMI 12), step S3. Whether it was one.
    #[inline(never)]
    pub(crate) fn hub_heard(&mut self, _member: &Id, _control: &mut MemberControl, _frame: &[u8]) -> bool {
        called();
        false
    }

    /// Every carrier drops its route (step S7 calls this on a roster or consent change).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn invalidate(&mut self) {
        for carrier in self.carriers.iter_mut().flatten() { carrier.invalidate(); }
    }
}

#[cfg(test)]
thread_local! {
    /// Calls into a participant hook on this test thread.
    static CALLS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
fn called() { CALLS.with(|calls| calls.set(calls.get() + 1)); }
#[cfg(not(test))]
#[inline(always)]
fn called() {}

/// Calls into a participant hook on this test thread so far.
#[cfg(test)]
pub(crate) fn calls() -> u32 { CALLS.with(std::cell::Cell::get) }

#[cfg(test)]
impl Participant {
    /// A participant whose first carrier holds `nonce` (the grant itself arrives in S4).
    pub(crate) fn holding(nonce: Nonce) -> Box<Self> {
        let mut participant = Self::new();
        participant.carriers[0] = Some(Box::new(ParticipantCarrier { nonce }));
        participant
    }
}

/// A well-formed envelope's shape (the core authenticates it; here only the shape counts).
#[cfg(test)]
pub(crate) fn envelope_with(nonce: Nonce, inner: usize) -> Vec<u8> {
    let mut frame = vec![0; 48 + inner + 16];
    frame[..5].copy_from_slice(b"EDMR\x01");
    frame[5] = 1;
    frame[6] = FrameClass::Data as u8;
    frame[8..24].copy_from_slice(&nonce);
    frame[24..32].copy_from_slice(&1u64.to_be_bytes());
    frame[32..40].copy_from_slice(&1u64.to_be_bytes());
    frame[40..42].copy_from_slice(&(inner as u16).to_be_bytes());
    frame
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn peer() -> SocketAddrV4 { SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 7), 40_000) }

    #[test]
    fn drop_log_stops_at_maximum() {
        assert!(!log_drop(0, 0) && log_drop(0, 1));
        assert!(!log_drop(2, 3) && log_drop(2, 4));
        assert!(log_drop(1 << 31, u32::MAX));
        assert!(!log_drop(u32::MAX, u32::MAX));
        assert!(!log_drop(u32::MAX, 0));
    }

    #[test]
    fn a_malformed_or_zero_nonce_envelope_has_no_grant() {
        assert_eq!(nonce_of(&envelope_with([7; 16], 40)), Some(&[7u8; 16][..]));
        assert_eq!(nonce_of(&envelope_with([0; 16], 40)), None);
        assert_eq!(nonce_of(b"EDMR\x01short"), None);
        assert_eq!(nonce_of(&envelope_with([7; 16], relay::MAX_INNER + 1)), None);
        assert!(envelope(b"EDMRx") && !envelope(b"EDMT\x02") && !envelope(b"EDMP\x01"));
    }

    #[test]
    fn the_gate_never_hands_an_envelope_to_the_room_transport() {
        // No queue: dropped, never None (None would let the gate pass it on).
        assert_eq!(gate(peer(), &envelope_with([7; 16], 40), None), Some(false));
        assert_eq!(gate(peer(), b"EDMR\x01short", None), Some(false));
        // Anything else is not the seam's.
        assert_eq!(gate(peer(), b"EDMT\x02\x01", None), None);
        assert_eq!(gate(peer(), &[0x80; 60], None), None);
    }

    #[test]
    fn a_nested_envelope_is_never_carried() {
        let mut carrier = ParticipantCarrier { nonce: [7; 16] };
        let mut out = [0; relay::MAX_FRAME];
        // Seams only: no grant is taken and no proof is due before step S4.
        assert!(!carrier.grant(&[], 0) && carrier.prove(0, &mut out).is_none());
        let nested = envelope_with([9; 16], 40);
        assert_eq!(carrier.queue(FrameClass::Data, &nested, &mut out), None);
        assert_eq!(carrier.queue(FrameClass::Control, &nested, &mut out), None);
        assert_eq!(carrier.queue(FrameClass::Data, &vec![0x41; relay::MAX_INNER + 1], &mut out), None);
        assert!(!carriable(&nested) && !carriable(b"EDMRx") && !carriable(&[]));
        assert!(carriable(b"EDMT\x02\x01 sealed pair frame") && carriable(&[0x41; relay::MAX_INNER]));
        carrier.invalidate();
        assert_eq!(carrier.nonce(), [0; 16]);
    }

    #[test]
    fn a_participant_watches_its_carriers_nonces_and_forgets_them_on_invalidate() {
        let mut participant = Participant::holding([7; 16]);
        assert_eq!(participant.nonces(), [[7; 16], [0; 16]]);
        participant.invalidate();
        assert_eq!(participant.nonces(), [[0; 16]; NONCES]);
        assert_eq!(Participant::new().nonces(), [[0; 16]; NONCES]);
    }
}
