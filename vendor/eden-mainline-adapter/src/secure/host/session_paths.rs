//! Batch 2 SIGNATURES ONLY (DESIGN-paths.md rev 3, Ruling 1366): the seat's side of a session
//! kept across paths. No behaviour yet: `take_seat_session` answers None. No product calls it.
#![allow(dead_code)] // signatures only until batch 2's code; used by the red cases

use std::net::SocketAddrV4;

use super::Authenticated;
use crate::secure::replay::Replay;
use crate::secure::seat_path::{self, Frame, KIND_DATA, KIND_ECHO};
use crate::secure::session_state::{SealLatch, SeatKeys};

/// The seat's end of its session across path changes (DESIGN §2-§4a).
pub struct SeatSession {
    keys: SeatKeys,
    nonce: [u8; 16],
    tx: u64,
    cookie: [u8; 8],
    /// Resume proofs written so far (their counter only ever grows).
    resumes: u64,
    /// The creator → seat direction's replay window and the seat end's latch (§11.5).
    rx: Replay,
    latch: SealLatch,
    /// Since when the transport has data the far end has not acknowledged (§12 requirement 5).
    stalled_since: Option<u64>,
    /// co11: the one proof of the creator's tuple started by the pair's completed direct cutover.
    proof: Option<DirectProof>,
    /// The creator's tuple this seat's room connection rides once a proof completed.
    direct: Option<SocketAddrV4>,
}

/// co11: one proof toward the creator's tuple; never repeated by itself (the next one comes only
/// with the pair's next completed cutover).
#[derive(Clone, Copy)]
struct DirectProof {
    to: SocketAddrV4,
    since: u64,
    echoed: bool,
    /// The challenge the echo answers, kept so a lost echo can be sent again (fresh sequence).
    challenge: Option<[u8; 16]>,
    /// Sends of the current step (first datagram, the one with the cookie, or the echo) and when
    /// the last one went out.
    sends: u8,
    sent_at: u64,
}

impl DirectProof {
    fn step(&mut self, now: u64) {
        self.sends = 1;
        self.sent_at = now;
    }
}

/// §12 timing table, coordinator decision: a new path not proven within 1 s is dropped; the old
/// one stays.
const PROOF_GIVE_UP_MS: u64 = 1_000;
/// §12 timing table: each step of a candidate is sent up to three times, 250 ms apart (the
/// existing ack wait), so one lost datagram does not cost the move.
const PROOF_SENDS: u8 = 3;
const PROOF_SPACING_MS: u64 = crate::secure::timing::ACK_WAIT_MS;

/// What a datagram from the creator's side meant to the seat.
#[derive(Debug, PartialEq, Eq)]
pub enum SeatInbound {
    /// Not for this session, or a proof step that is over.
    Nothing,
    /// A proof step: send these `len` bytes back to the source.
    Reply(usize),
    /// Room traffic for the seat (`len` payload bytes).
    Data(usize),
    /// The creator sent on the proven tuple: the seat's room connection rides it from now on; the
    /// product sends there (`direct_path`) and closes its tunnel endpoint. `len` payload bytes.
    Moved(usize),
}

/// §12 detection: the existing ack timing (2 × 250 ms).
const DETECTION_MS: u64 = crate::secure::timing::ACK_WAIT_MS * crate::secure::timing::ACK_STRIKES as u64;

impl SeatSession {
    /// The seat's transport has data the creator has not acknowledged since `since` (or `None`: all
    /// acknowledged). Reported by the product from its transport's own acknowledgements, so a
    /// one-way failure (the creator no longer hears the seat, the seat still hears the creator) is
    /// noticed at the seat without any message over the dead direction (§12 requirement 5).
    pub fn transport_unacked(&mut self, since: Option<u64>) {
        self.stalled_since = since;
    }

    /// §12: the seat's end of a lane's tunnel for a seat that has none yet (a direct seat moving to a
    /// member or volunteer): Guest role, `guest_hop_root` from `scope.guest_hop_key(&resume_hop_root(..))`,
    /// the inner root from `seat_inner_root`, the same the creator derives.
    pub(in crate::secure) fn lane_endpoint(
        &self, scope: crate::secure::admission_tunnel::Scope, guest_hop_root: &[u8; 32], carrier: SocketAddrV4,
        clocks: (u64, u64), owner: std::sync::Weak<()>,
    ) -> Option<crate::secure::admission_tunnel::Endpoint> {
        let inner = seat_path::seat_inner_root(&self.keys)?;
        crate::secure::admission_tunnel::Endpoint::new(
            scope, crate::secure::admission_tunnel::EndpointRole::Guest, carrier, (guest_hop_root, &inner), clocks, owner,
        )
    }

    /// The counter of the last resume proof written (for `resume_hop_root` at the seat's rebind).
    pub(in crate::secure) fn resume_counter(&self) -> u64 {
        self.resumes
    }

    /// The seat's keys (for `resume_hop_root` at a rebind).
    pub(in crate::secure) fn keys(&self) -> &SeatKeys {
        &self.keys
    }

    /// Whether the seat should start its resume now: unacknowledged data older than the detection
    /// time (§12 timing table).
    pub fn resume_due(&self, now: u64) -> bool {
        self.stalled_since.is_some_and(|since| now.saturating_sub(since) >= DETECTION_MS)
    }

    /// Seal `payload` for the creator (seat → creator key, the current path number and the last
    /// cookie the creator gave); the length written.
    pub fn seal(&mut self, _now: u64, payload: &[u8], out: &mut [u8]) -> Option<usize> {
        self.seal_kind(KIND_DATA, payload, out)
    }

    fn seal_kind(&mut self, kind: u8, payload: &[u8], out: &mut [u8]) -> Option<usize> {
        let sequence = self.tx.checked_add(1)?;
        let len = seat_path::seal(self.keys.to_creator()?, (&self.nonce, sequence, self.cookie), kind, payload, out)?;
        self.tx = sequence;
        Some(len)
    }

    /// Open a sealed datagram from the creator (creator → seat key); the payload length. Signature
    /// only in this red step.
    pub fn open(&mut self, wire: &[u8], out: &mut [u8]) -> Option<usize> {
        let Some(Frame::Data { nonce, sequence, .. }) = seat_path::parse(wire) else { return None };
        if nonce != self.nonce || !self.rx.might_accept(sequence) {
            return None;
        }
        let (kind, len) = seat_path::open(self.keys.to_seat()?, wire, out)?;
        self.rx.commit(sequence);
        self.latch.sealed_accepted();
        (kind == KIND_DATA).then_some(len)
    }

    /// Whether a clear datagram from the creator may still be accepted at the seat (§11.5: the latch
    /// in both directions).
    pub fn accepts_clear(&self) -> bool {
        self.latch.accepts_clear()
    }

    /// Take a cookie reply for this path; true when it was ours.
    pub fn accept_cookie(&mut self, wire: &[u8]) -> bool {
        match seat_path::parse(wire) {
            Some(Frame::Cookie { nonce, cookie }) if nonce == self.nonce => {
                self.cookie = cookie;
                true
            }
            _ => false,
        }
    }

    /// Answer a path challenge from the creator; the length of the sealed echo.
    pub fn echo(&mut self, challenge: &[u8], out: &mut [u8]) -> Option<usize> {
        let Some(Frame::Challenge { nonce, challenge }) = seat_path::parse(challenge) else { return None };
        if nonce != self.nonce {
            return None;
        }
        self.seal_kind(KIND_ECHO, &challenge, out)
    }

    /// co11: the seat's pair with the creator completed its direct cutover on `to` (the core's
    /// `DirectActive` / `take_direct_active`, not a product counter). Start ONE proof of that tuple
    /// for the room connection: the first sealed datagram, to send to `to`. Gameplay stays on the
    /// current path until `SeatInbound::Moved`. None while a proof is under way, or when the room
    /// connection already rides `to`. No timer of its own: a proof that does not complete within the
    /// give-up time changes nothing, and nothing starts another but the next cutover.
    pub fn start_direct_proof(&mut self, to: SocketAddrV4, now: u64, out: &mut [u8]) -> Option<usize> {
        // A proof whose echo is out stays open for the creator's datagram (`proof_live`), but past
        // the give-up time it no longer stands in the way of the next cutover's proof: if the echo
        // was lost, the creator never moved, and only a new proof can move the seat.
        let waiting = self.proof_live(now).is_some_and(|proof| now.saturating_sub(proof.since) < PROOF_GIVE_UP_MS);
        if self.direct == Some(to) || waiting {
            return None;
        }
        let len = self.seal_kind(KIND_DATA, &[], out)?;
        self.proof = Some(DirectProof { to, since: now, echoed: false, challenge: None, sends: 1, sent_at: now });
        Some(len)
    }

    /// §12 timing table: the proof's current step again, when its last send is 250 ms old and it
    /// went out fewer than three times; the destination and length. Called on the product's
    /// existing pass (no timer of its own). Each copy is sealed afresh (a new sequence, the same
    /// path number and cookie), so the creator's answers stay smaller than what came in.
    pub fn proof_resend(&mut self, now: u64, out: &mut [u8]) -> Option<(SocketAddrV4, usize)> {
        let proof = self.proof_live(now)?;
        if proof.sends >= PROOF_SENDS || now.saturating_sub(proof.sent_at) < PROOF_SPACING_MS {
            return None;
        }
        let len = match proof.challenge {
            Some(challenge) => self.seal_kind(KIND_ECHO, &challenge, out)?,
            None => self.seal_kind(KIND_DATA, &[], out)?,
        };
        let state = self.proof.as_mut()?;
        state.sends += 1;
        state.sent_at = now;
        Some((proof.to, len))
    }

    fn proof_live(&mut self, now: u64) -> Option<DirectProof> {
        // Given up only before the echo: once the echo is out the creator may already send on the
        // new tuple, and only its sealed datagram from there completes the seat's side.
        if self.proof.is_some_and(|proof| !proof.echoed && now.saturating_sub(proof.since) >= PROOF_GIVE_UP_MS) {
            self.proof = None;
        }
        self.proof
    }

    /// The creator's tuple the room connection rides after a completed proof.
    pub fn direct_path(&self) -> Option<SocketAddrV4> {
        self.direct
    }

    /// A datagram from `source` on the seat's own socket: a proof step (cookie, challenge) of the
    /// proof under way, or the creator's sealed room traffic. The first sealed datagram from the
    /// proof's tuple after the echo completes it.
    pub fn open_from(&mut self, source: SocketAddrV4, now: u64, wire: &[u8], out: &mut [u8]) -> SeatInbound {
        let proof = self.proof_live(now).filter(|proof| proof.to == source);
        match seat_path::parse(wire) {
            Some(Frame::Cookie { .. }) => {
                if proof.is_some_and(|proof| !proof.echoed) && self.accept_cookie(wire) {
                    if let Some(len) = self.seal_kind(KIND_DATA, &[], out) {
                        if let Some(state) = self.proof.as_mut() {
                            state.step(now);
                        }
                        return SeatInbound::Reply(len);
                    }
                }
                SeatInbound::Nothing
            }
            Some(Frame::Challenge { nonce, challenge }) => {
                if nonce != self.nonce || proof.is_none_or(|proof| proof.echoed) {
                    return SeatInbound::Nothing;
                }
                let Some(len) = self.seal_kind(KIND_ECHO, &challenge, out) else { return SeatInbound::Nothing };
                if let Some(state) = self.proof.as_mut() {
                    state.echoed = true;
                    state.challenge = Some(challenge);
                    state.step(now);
                }
                SeatInbound::Reply(len)
            }
            Some(Frame::Data { .. }) => match self.open(wire, out) {
                Some(len) if proof.is_some_and(|proof| proof.echoed) => {
                    self.direct = Some(source);
                    self.proof = None;
                    SeatInbound::Moved(len)
                }
                Some(len) => SeatInbound::Data(len),
                None => SeatInbound::Nothing,
            },
            _ => SeatInbound::Nothing,
        }
    }

    /// A resume proof for a volunteer to forward (DESIGN §4a, §8 row 1e), bound to the volunteer
    /// ticket's serial, its outside route nonce and the roster generation; the length written.
    pub fn resume_proof(&mut self, ticket: u64, route: [u8; 16], roster_generation: u64, out: &mut [u8]) -> Option<usize> {
        let counter = self.resumes.checked_add(1)?;
        let binding = seat_path::ResumeBinding { ticket, route, roster_generation };
        let len = seat_path::write_resume(&self.keys, &self.nonce, counter, binding, out)?;
        self.resumes = counter;
        Some(len)
    }
}

/// Tests only: a session on given keys (the C bridge's argument checks).
#[cfg(test)]
impl SeatSession {
    pub(crate) fn for_test(root: &[u8; 32], room: &[u8; 16], member: &[u8; 16]) -> Box<Self> {
        let keys = SeatKeys::derive(root, room, member);
        let nonce = seat_path::path_nonce(&keys, 0).expect("a path number");
        Box::new(Self {
            keys, nonce, tx: 0, cookie: [0; 8], resumes: 0, rx: Replay::default(), latch: SealLatch::default(), stalled_since: None,
            proof: None, direct: None,
        })
    }
}

impl Authenticated {
    /// The session kept for path changes; None while the seat key is not kept (DESIGN §2 point 1 b).
    pub fn take_seat_session(&mut self) -> Option<Box<SeatSession>> {
        // Exactly once: a second session would reuse the keys from sequence 0 (reader point 1).
        // Marked only when a session is really handed out: a call before the grant spends nothing.
        if self.seat_session_taken {
            return None;
        }
        let keys = self.seat_keys()?;
        let nonce = seat_path::path_nonce(&keys, 0)?;
        self.seat_session_taken = true;
        Some(Box::new(SeatSession {
            keys, nonce, tx: 0, cookie: [0; 8], resumes: 0, rx: Replay::default(), latch: SealLatch::default(), stalled_since: None,
            proof: None, direct: None,
        }))
    }

    /// The seat's derived session keys (§8 row 2d), from the join's key and grant; the root itself
    /// is not kept by the caller. None before the grant.
    pub(in crate::secure) fn seat_keys(&self) -> Option<crate::secure::session_state::SeatKeys> {
        let grant = self.grant()?;
        Some(crate::secure::session_state::SeatKeys::derive(&self.key, &grant.room, &grant.member))
    }
}

/// The creator's state of one seat's sealed path (§2): its path number, the tuple it is on, the
/// replay window of the seat → creator direction, its send counter and the clear/sealed latch.
pub(in crate::secure) struct SeatPath {
    seat: super::SeatId,
    nonce: [u8; 16],
    /// The tuple of the seat's own sealed path: its first tuple for a direct seat, none for a seat
    /// carried by a member or volunteer until a direct path is proven (§12 any path to any path).
    tuple: Option<SocketAddrV4>,
    /// The path moved to `tuple` by a proven echo; the seat's room connection now rides it.
    moved: bool,
    rx: Replay,
    tx: u64,
    latch: SealLatch,
    /// When the last datagram of this path opened; a silence of the existing ack timing before the
    /// next one raises "path restored" (§11.2).
    last_heard: Option<u64>,
    restored: bool,
    /// The seat's own room traffic opened on the moved path: the seat switched too, so the tunnel
    /// that carried it is closed (reader's point b).
    switched: bool,
    /// §12 parallel candidates: when the creator last accepted a resume proof for this seat.
    resumed_at: Option<u64>,
}

/// §11.2: the silence after which the next end-to-end datagram means "path restored": the existing
/// ack timing (2 × 250 ms), no new timer.
const RESTORE_SILENCE_MS: u64 = crate::secure::timing::ACK_WAIT_MS * crate::secure::timing::ACK_STRIKES as u64;

impl SeatPath {
    fn heard(&mut self, now: u64) {
        if self.last_heard.is_some_and(|at| now.saturating_sub(at) >= RESTORE_SILENCE_MS) {
            self.restored = true;
        }
        self.last_heard = Some(now);
    }
}

impl SeatPath {
    pub(in crate::secure) fn seat(&self) -> super::SeatId {
        self.seat
    }

    pub(in crate::secure) fn new(seat: super::SeatId, keys: &SeatKeys, tuple: Option<SocketAddrV4>) -> Option<Self> {
        Some(Self {
            seat, nonce: seat_path::path_nonce(keys, 0)?, tuple, moved: false, rx: Replay::default(), tx: 0,
            latch: SealLatch::default(), last_heard: None, restored: false, switched: false, resumed_at: None,
        })
    }
}

impl super::Host {
    /// §2: check a sealed datagram from `source`, cheapest step first. Unknown path number: dropped
    /// with no crypto. On the path's tuple: opened. From another tuple: first a stateless cookie
    /// (no AEAD, no state), then a stateless challenge (no AEAD either); only the sealed echo of that
    /// challenge is opened and moves the path. A candidate's payload is not delivered and its sequence
    /// not spent (§8 1a).
    pub(in crate::secure) fn open_seat(
        &mut self, source: SocketAddrV4, now: u64, wire: &[u8], out: &mut [u8],
    ) -> Option<crate::secure::driver::session_paths::SeatDatagram> {
        use crate::secure::driver::session_paths::SeatDatagram;
        let Some(Frame::Data { nonce, sequence, cookie }) = seat_path::parse(wire) else { return None };
        let index = self.seat_paths.iter().position(|path| path.nonce == nonce)?;
        let seat = self.seat_paths[index].seat;
        let keys = self.seat_keys.iter().find(|(held, _)| *held == seat).map(|(_, keys)| keys)?;
        let path = &mut self.seat_paths[index];
        if Some(source) == path.tuple {
            if !path.rx.might_accept(sequence) {
                return None;
            }
            let (kind, len) = seat_path::open(keys.to_creator()?, wire, out)?;
            path.rx.commit(sequence);
            path.latch.sealed_accepted();
            path.heard(now);
            path.switched |= path.moved && kind == KIND_DATA;
            return (kind == KIND_DATA).then_some(SeatDatagram::Opened { seat, len });
        }
        if !seat_path::cookie_valid(keys, source, &nonce, now, cookie) {
            let value = seat_path::cookie(keys, source, &nonce, now / super::COOKIE_SLOT_MS)?;
            let len = seat_path::write_cookie(&nonce, value, out)?;
            return Some(SeatDatagram::Cookie { to: source, len });
        }
        // From another tuple only the sealed echo can move the path, and it has one length. Any other
        // length is never opened: a candidate's payload is not delivered anyway, so the challenge (a
        // stateless MAC, smaller than what came in) is answered without AEAD work. The AEAD for a new
        // source is then always the small one, below the cookie MAC already paid before it, whatever
        // size the sender picks and however many proven sources it rotates.
        if wire.len() != seat_path::ECHO_LEN {
            let value = seat_path::challenge(keys, source, &nonce, now / super::COOKIE_SLOT_MS)?;
            let len = seat_path::write_challenge(&nonce, value, out)?;
            return Some(SeatDatagram::Candidate { seat, to: source, len });
        }
        // §11.6 order: path number, cookie, then this source's own credit, then the AEAD.
        if !self.source_credit.take(source, now) || !path.rx.might_accept(sequence) {
            return None;
        }
        // Opened into the caller's buffer only to read an echo; a candidate's payload is never
        // delivered (the result below carries no payload length).
        let (kind, len) = seat_path::open(keys.to_creator()?, wire, out)?;
        if kind == KIND_ECHO && seat_path::challenge_valid(keys, source, &nonce, now, &out[..len]) {
            path.tuple = Some(source);
            path.moved = true;
            path.rx.commit(sequence);
            path.latch.sealed_accepted();
            path.restored = true; // a moved path is a restored one
            path.last_heard = Some(now);
            return Some(SeatDatagram::Moved { seat });
        }
        let value = seat_path::challenge(keys, source, &nonce, now / super::COOKIE_SLOT_MS)?;
        let len = seat_path::write_challenge(&nonce, value, out)?;
        Some(SeatDatagram::Candidate { seat, to: source, len })
    }

    /// §11.2 "path restored": a seat whose first end-to-end datagram after a silence opened (or whose
    /// path moved). Raised once per restoration; never by a clear or hop-only datagram. The products
    /// then make their transport resend that peer's pending packets at once (FFI row 8).
    pub(in crate::secure) fn take_path_restored(&mut self) -> Option<super::SeatId> {
        let path = self.seat_paths.iter_mut().find(|path| path.restored)?;
        path.restored = false;
        Some(path.seat)
    }

    /// §4a: a resume proof a volunteer forwarded over ticket `ticket` and outside route `route`. Checked
    /// before any state changes: the seat is found by its path number, it must be HELD, the roster
    /// generation one of the seat's own time in the room, the counter newer than the last accepted one, and the tag valid under the
    /// seat's resume key for this ticket and route. Never an admission: no Hello, no seat reservation.
    pub(in crate::secure) fn open_resume(&mut self, proof: &[u8], (ticket, route): (u64, [u8; 16]), now: u64) -> Option<super::SeatId> {
        let (nonce, counter, stated) = seat_path::parse_resume(proof)?;
        let index = self.resume_ids.iter().position(|(_, id, ..)| *id == nonce)?;
        let (seat, _, last, admitted) = self.resume_ids[index];
        // The generation is the one the seat last knew: the leaving of its carrier raised the creator's,
        // and a seat without a path cannot have heard of that. Any generation of this seat's own time in
        // the room is taken, and the tag is checked with it; replay is stopped by the counter, the ticket,
        // the route and "held".
        if counter <= last || !(admitted..=self.roster_generation).contains(&stated) || !self.seat_held(seat, now) {
            return None;
        }
        let binding = seat_path::ResumeBinding { ticket, route, roster_generation: stated };
        let keys = self.seat_keys.iter().find(|(held, _)| *held == seat).map(|(_, keys)| keys)?;
        if !seat_path::resume_valid(keys, proof, binding) {
            return None;
        }
        self.resume_ids[index].2 = counter;
        if let Some(path) = self.seat_paths.iter_mut().find(|path| path.seat == seat) {
            path.resumed_at = Some(now);
        }
        Some(seat)
    }

    /// Whether `proof` names a seat of this room at all (its path number is one of the seats' resume ids).
    /// No key work. A proof that names none can never be accepted, whatever the seats' state: the lane that
    /// carried it is closed at once. A proof for a known seat that is not held yet may be accepted in a later copy.
    pub(in crate::secure) fn resume_names_a_seat(&self, proof: &[u8]) -> bool {
        seat_path::parse_resume(proof).is_some_and(|(nonce, ..)| self.resume_ids.iter().any(|(_, id, ..)| *id == nonce))
    }

    /// §5: the tuple the creator may probe for a carried seat's direct leg: its observed address,
    /// never the synthetic one (the core never holds a synthetic address).
    pub(in crate::secure) fn carried_direct_target(&self, seat: super::SeatId) -> Option<SocketAddrV4> {
        let seats = self.seats.as_ref()?;
        seats.carrier_of(seat)?;
        seats.carried_observed(seat).filter(|address| address.ip().octets()[..2] != [198, 18] && address.ip().octets()[..2] != [198, 19])
    }

    /// §2, §11.5: seal `payload` toward `seat` on its current path (creator → seat key, this path's
    /// send counter); the destination and the length written.
    pub(in crate::secure) fn seal_seat(&mut self, seat: super::SeatId, payload: &[u8], out: &mut [u8]) -> Option<(SocketAddrV4, usize)> {
        let keys = self.seat_keys.iter().find(|(held, _)| *held == seat).map(|(_, keys)| keys)?;
        let path = self.seat_paths.iter_mut().find(|path| path.seat == seat)?;
        let sequence = path.tx.checked_add(1)?;
        let len = seat_path::seal(keys.to_seat()?, (&path.nonce, sequence, [0; 8]), KIND_DATA, payload, out)?;
        path.tx = sequence;
        Some((path.tuple?, len))
    }

    /// §12: whether `seat`'s room connection rides its own sealed path now (moved there by a proven
    /// echo), so the creator sends on it instead of the carrier's tunnel.
    pub(in crate::secure) fn seat_moved(&self, seat: super::SeatId) -> bool {
        self.seat_paths.iter().any(|path| path.seat == seat && path.moved)
    }

    /// §12: `seat` resumed over a member's lane (`visit`): its room connection rides that lane's
    /// tunnel from now on, not a direct path it may have moved to before. Same seat, same keys.
    pub(in crate::secure) fn seat_resumed_over(&mut self, seat: super::SeatId, visit: super::CarriedVisit) -> bool {
        if !self.seats.as_mut().is_some_and(|seats| seats.resumed_over(seat, visit)) {
            return false;
        }
        if let Some(path) = self.seat_paths.iter_mut().find(|path| path.seat == seat) {
            path.moved = false;
            path.switched = false;
            // The move counts as heard: a new lane that never delivers makes the seat held again after
            // the usual detection time, and with it resumable elsewhere (§12; the first valid proof wins
            // meanwhile, because the seat is not held).
            path.last_heard = path.resumed_at;
        }
        self.seat_holds.retain(|(held, _)| *held != seat);
        true
    }

    /// §4a: `seat` resumed over a volunteer's lane (`visit`), the same reset as `seat_resumed_over`.
    pub(in crate::secure) fn seat_resumed_outside(&mut self, seat: super::SeatId, visit: super::OutsideVisit, now: u64) -> bool {
        if !self.seats.as_mut().is_some_and(|seats| seats.resumed_outside(seat, visit)) {
            return false;
        }
        if let Some(path) = self.seat_paths.iter_mut().find(|path| path.seat == seat) {
            path.moved = false;
            path.switched = false;
            // The silence clock starts at the resume: a lane that never delivers leaves the seat held again after
            // the usual silence, so the seat's next proof (through its next lane) is taken.
            path.last_heard = Some(now);
        }
        self.seat_holds.retain(|(held, _)| *held != seat);
        true
    }

    /// §12 detection: an end-to-end datagram of `seat` opened on its current path, whatever carries
    /// it (a member's or volunteer's tunnel; its own path records itself in `open_seat`).
    pub(in crate::secure) fn seat_heard(&mut self, seat: super::SeatId, now: u64) {
        if let Some(path) = self.seat_paths.iter_mut().find(|path| path.seat == seat) {
            path.heard(now);
        }
    }

    /// §12 detection (coordinator: "held" = the creator's own detection fired): nothing from `seat`
    /// on its current path for the existing ack timing (2 × 250 ms) since it was last heard.
    ///
    /// A seat never heard on a path the creator can see (a direct seat on its plain first path: its
    /// ENet datagrams are clear, never opened here) counts as silent: the creator cannot tell, and
    /// only the seat's own valid proof (its keys, a fresh counter, the lane) ever moves it. Otherwise
    /// such a seat could never resume.
    fn seat_silent(&self, seat: super::SeatId, now: u64) -> bool {
        self.seat_paths.iter().any(|path| {
            path.seat == seat
                && path.last_heard.is_none_or(|at| now.saturating_sub(at) >= RESTORE_SILENCE_MS)
        })
    }

    /// Whether some seat's own proven path is at `source` already.
    pub(in crate::secure) fn seat_path_on(&self, source: SocketAddrV4) -> bool {
        self.seat_paths.iter().any(|path| path.tuple == Some(source))
    }

    /// Reader's point (b): `seat` moved to its own path and its own room traffic has opened there,
    /// so the tunnel that carried it is closed at once (its helper gets its bytes back). Not at the
    /// echo itself: the seat's datagrams already on the tunnel still arrive until the seat switched.
    pub(in crate::secure) fn seat_left_tunnel(&self, seat: super::SeatId) -> bool {
        self.seat_paths.iter().any(|path| path.seat == seat && path.switched)
    }

    /// Whether a clear datagram of `seat` may still be accepted (§8 row 2a latch).
    pub(in crate::secure) fn seat_accepts_clear(&self, seat: super::SeatId) -> bool {
        self.seat_paths.iter().find(|path| path.seat == seat).is_none_or(|path| path.latch.accepts_clear())
    }
}

impl super::Host {
    /// Batch 2: the creator's derived keys for `seat`, while it is seated.
    pub(in crate::secure) fn seat_keys(&self, seat: super::SeatId) -> Option<&crate::secure::session_state::SeatKeys> {
        self.seat_keys.iter().find(|(held, _)| *held == seat).map(|(_, keys)| keys)
    }
}

impl super::Host {
    /// Whether `seat` has lost its path now: a carried seat whose carrier is no longer seated. A
    /// direct seat's path loss is reported by the path layer (later batch 2 step). A seat that
    /// moved to its own path (§12) no longer rides its carrier: that member's leaving is no loss
    /// for it, or the seat would be ended when the hold of a path it does not use runs out.
    ///
    /// §12 (coordinator: "held" = the creator's own detection fired): any seat, however carried
    /// (member, volunteer, its own path), whose current path has delivered nothing end to end for the
    /// existing ack timing is lost too. Only a valid proof moves a seat, whatever this says.
    fn path_lost(&self, seat: super::SeatId, now: u64) -> bool {
        let active = self.seats.as_ref().is_some_and(|seats| seats.active(seat));
        active && (self.seat_silent(seat, now) || !self.seat_moved(seat) && self.seats.as_ref().is_some_and(|seats| {
            seats.carrier_of(seat).is_some_and(|carrier| !seats.active(carrier))
        }))
    }

    /// Whether the creator has no observation of `seat` at all: never heard on a path it can see, and
    /// no carrier of it gone.
    fn seat_unseen(&self, seat: super::SeatId) -> bool {
        let carrier_left = !self.seat_moved(seat) && self.seats.as_ref().is_some_and(|seats| {
            seats.carrier_of(seat).is_some_and(|carrier| !seats.active(carrier))
        });
        !carrier_left && self.seat_paths.iter().any(|path| path.seat == seat && path.last_heard.is_none())
    }

    /// Ruling 1407: the want id of the seat whose member id a volunteer lane carries (for that seat's spare).
    pub(in crate::secure) fn member_want(&self, member: [u8; 16]) -> Option<[u8; 20]> {
        self.seat_keys.iter().find(|(seat, _)| self.seat_member(*seat) == Some(member)).map(|(_, keys)| keys.want())
    }

    /// Ruling 1407: the want ids of the seats on hold, whose own volunteer pick the creator looks for.
    pub(in crate::secure) fn held_wants(&self) -> Vec<[u8; 20]> {
        self.seat_holds.iter().filter_map(|(seat, _)| self.seat_keys(*seat).map(|keys| keys.want())).collect()
    }

    /// DESIGN §4: whether `seat` is held at `now` (seated, no path, hold not over). A hold that is
    /// over ends the seat here, exactly once.
    pub(in crate::secure) fn seat_held(&mut self, seat: super::SeatId, now: u64) -> bool {
        self.tick(now);
        if !self.path_lost(seat, now) {
            self.seat_holds.retain(|(held, _)| *held != seat);
            return false;
        }
        // A seat the creator cannot see (never heard, its carrier still seated) shows no loss to time. It
        // is resumable by its own valid proof, but asking about it starts no hold: its hold runs only from
        // its transport's end (`seat_transport_ended`). Otherwise the first question would start a hold
        // nothing clears, and the same question 30 s later would end a healthy seat.
        if self.seat_unseen(seat) && !self.seat_holds.iter().any(|(held, _)| *held == seat) {
            return true;
        }
        let index = match self.seat_holds.iter().position(|(held, _)| *held == seat) {
            Some(index) => index,
            None => {
                self.seat_holds.push((seat, crate::secure::session_state::SeatHold::default()));
                self.seat_holds.len() - 1
            }
        };
        self.seat_holds[index].1.path_lost(now);
        if self.seat_holds[index].1.ends(now) {
            self.seat_holds.swap_remove(index);
            self.release_seat(seat);
            return false;
        }
        true
    }

    /// The application's transport ended `seat`. A seat with a path ends at once (today's
    /// disconnect path); a held seat ends only once its hold allows it. True when the seat ended.
    pub(in crate::secure) fn seat_transport_ended(&mut self, seat: super::SeatId, now: u64) -> bool {
        let seated = self.seats.as_ref().is_some_and(|seats| seats.contains(seat));
        if !self.seat_held(seat, now) {
            // Not held: it ends here, or `seat_held` just ended it because its hold is over. Both are "the
            // seat ended"; a second release of the same seat alone would say false.
            let ended_by_hold = seated && !self.seats.as_ref().is_some_and(|seats| seats.contains(seat));
            return self.release_seat(seat) || ended_by_hold;
        }
        let index = match self.seat_holds.iter().position(|(held, _)| *held == seat) {
            Some(index) => index,
            None => {
                // An unseen seat's hold starts here, at its transport's end (`seat_held` starts none for it).
                let mut hold = crate::secure::session_state::SeatHold::default();
                hold.path_lost(now);
                self.seat_holds.push((seat, hold));
                self.seat_holds.len() - 1
            }
        };
        self.seat_holds[index].1.transport_ended();
        if self.seat_holds[index].1.ends(now) {
            self.seat_holds.swap_remove(index);
            return self.release_seat(seat);
        }
        false
    }
}