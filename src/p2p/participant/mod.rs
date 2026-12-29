//! Participant-assisted relay (Rulings 714/717/718; DESIGN F): a consenting, authenticated
//! member of the same room carries the sealed pair frames of two other members whose direct
//! route failed. One intermediary only; the relay never holds a pair key; the vendored
//! core (`secure::relay`) does every check and every seal.
//!
//! Plan steps S1 (seams), S3 (the consent exchange, `consent.rs`), S4 (the endpoint path,
//! `endpoint.rs`), S5 (the forwarder, `forward.rs`) and S6 (route reports, selection,
//! allocation and grants, `allocate.rs`) and S7 (return to direct and the release, EDMI 16,
//! in `allocate.rs` and the guest's pass). Step S3 builds a `Participant` on a
//! member at its first roster and on the coordinator at each roster generation. The direct
//! send and receive paths do no work here for a link on its direct route.
//!
//! Not `crate::relay`: that is the NEX relay (OpenSmash / Pando).
//! Log lines start `p2p via`; they carry counts only.

pub(crate) mod allocate;
pub(crate) mod consent;
pub(crate) mod endpoint;
pub(crate) mod forward;
pub(crate) mod standby;

use std::net::SocketAddrV4;

use eden_mainline_adapter::secure::{
    member_control::MemberControl,
    pair_session::PairSession,
    relay::{self, Consent, FrameClass, Standby},
    wire_view::MemberKind,
};

pub(crate) use forward::{Forward, Legs, FORWARD_SLOTS};

use crate::model::MEMBER_ID;
use crate::p2p::pairs::{Inbox, Path};
pub(crate) use endpoint::{Ends, Opened, ParticipantCarrier};

pub(crate) type Id = [u8; MEMBER_ID];

/// A grant's route nonce: bytes 8..24 of every EDMR envelope under that grant.
pub(crate) type Nonce = [u8; 16];

/// As a guest in an eight-seat Eden room this member can have six other guest
/// pairs. A hand-over holds a separate standby path.
pub(crate) const NONCES: usize = crate::model::RoomSeats::MAX.get() as usize - 1;
pub(crate) const STANDBY: usize = 1;

pub(crate) fn current_slots() -> impl Iterator<Item = usize> { (0..NONCES).filter(|&slot| slot != STANDBY) }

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
pub(crate) fn carriable(inner: &[u8]) -> bool {
    !inner.is_empty() && inner.len() <= relay::MAX_INNER && !envelope(inner)
}

/// The carrier interface (DESIGN F :329): accepts a validated grant, proves the path,
/// queues one bounded sealed frame, and invalidates a route. The release implementation
/// (`ParticipantCarrier`) only accepts consenting current room members; a future,
/// separately approved provider could implement the same operations. None exists.
pub(crate) trait Carrier {
    /// The nonce this carrier's envelopes carry, from the grant's install on (a routing hint
    /// only); zero while it holds no grant.
    fn nonce(&self) -> Nonce;
    /// Grant material (EDMI 14) for this member's pair with `member`: the core opens and
    /// checks it against the room's consent. Whether the carrier holds it now.
    fn grant(&mut self, member: &Id, ends: (&mut PairSession, &mut MemberControl), consent: Consent, material: &[u8], now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> bool;
    /// The next path proof due: where it goes, and the envelope.
    fn prove(&mut self, ends: Ends<'_>, now: u64) -> Option<(SocketAddrV4, &[u8])>;
    /// One end-to-end sealed inner frame, wrapped for the relay: where it goes, and the
    /// envelope. None leaves the frame where it was (the hub path keeps it).
    fn queue(&mut self, ends: Ends<'_>, class: FrameClass, inner: &[u8]) -> Option<(SocketAddrV4, &[u8])>;
    /// The route is gone (leg lost, consent revoked, member left, term fenced).
    fn invalidate(&mut self);
}

/// This member's part in participant relaying: the carriers it is an endpoint of (step S4),
/// and the forwarder from the first time its relay setting is On (step S5). On the heap;
/// `None` in `Pairs` and `Hub` until step S3 builds it.
pub(crate) struct Participant {
    /// The standby and all current routes have independent lifetimes.
    carriers: [Option<Box<ParticipantCarrier>>; NONCES],
    /// The room's relay consent as the host last told it: the snapshot the consent exchange
    /// (S3) opened, for the routes (S4) and the forwarder (S5).
    consent: Consent,
    forward: Option<Box<Forward>>,
    /// A member's side of the consent exchange (step S3).
    pub(crate) member: consent::Member,
    /// The coordinator's pool for the current roster (step S3); None on a member.
    pub(crate) coordinator: Option<Box<consent::Coordinator>>,
    /// Grants this member let go by a release (step S7): one it sent, or one the coordinator
    /// told it that named a grant it held. For the count-only `p2p via released=N` line.
    pub(crate) released: u32,
    /// R1263 C2: routes over a member that started or ended since the log last took them.
    notes: [Option<RouteNote>; NOTES],
    /// Tests only: this member installs no relay grant (as one whose places are taken).
    #[cfg(test)]
    pub(crate) declines: bool,
}

/// R1263 C2: one route over a member started (`Installed`: carried by a member or by the
/// creator) or ended (`Ended`: why). A word only: no address, no identity.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum RouteNote { Installed(&'static str), Ended(&'static str), /** Ruling 1343: a grant naming this member as relay that it did not install, released (why). */ Refused(&'static str) }

const NOTES: usize = 4;

impl Default for Participant {
    fn default() -> Self {
        Self { carriers: std::array::from_fn(|_| None), consent: Consent::disabled(), forward: None, member: consent::Member::default(), coordinator: None, released: 0, notes: [None; NOTES], #[cfg(test)] declines: false }
    }
}

/// The clear member-control header (EDMI v1) of a frame of `kind`. The kind byte is the
/// core's (`secure::wire_view::MemberKind`); the five-byte magic is private in the core and
/// spelled here. A routing hint only: the core opens the frame before anything is trusted.
pub(crate) const fn member_header(kind: MemberKind) -> [u8; 6] {
    let mut header = *b"EDMI\x01\0";
    header[5] = kind as u8;
    header
}

/// The member-control header of a release (EDMI 16, step S7): an endpoint's to the
/// coordinator, and the coordinator's notice to the grant's other two members. The core
/// opens it; this only routes.
pub(crate) const RELEASE: &[u8; 6] = &member_header(MemberKind::RelayRelease);

/// The member-control header of the coordinator's healthy-return notice (EDMI 21, Ruling
/// 1250 Goal B): the same 72 bytes as a release. The core opens it; this only routes.
pub(crate) const RETURN: &[u8; 6] = &member_header(MemberKind::RelayReturn);

impl Participant {
    pub(crate) fn new() -> Box<Self> { Box::default() }

    /// R1263 C2: keep a route note for the log. A full ring keeps its four; the count lines
    /// (`p2p via released`) still show every change.
    pub(crate) fn note(&mut self, note: RouteNote) {
        if let Some(place) = self.notes.iter_mut().find(|place| place.is_none()) { *place = Some(note); }
    }

    /// The oldest route note, for one log line.
    pub(crate) fn take_note(&mut self) -> Option<RouteNote> {
        let note = self.notes[0].take()?;
        self.notes.rotate_left(1);
        Some(note)
    }

    /// The member's own relay setting (steps S2/S3 call this from the setting, on the worker).
    /// On builds the forwarder the first time; Off clears its grants and queue at once.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn set_relay(&mut self, local: Id, on: bool) {
        match self.forward.as_deref_mut() {
            Some(forward) => forward.permit(on),
            None if on => {
                // A forwarder built after the snapshot starts from the room's current consent.
                let mut forward = Forward::new(local);
                if self.consent != Consent::disabled() { forward.room_consent(self.consent); }
                self.forward = Some(forward);
            }
            None => {}
        }
    }

    /// The two members this one forwards for; None while it forwards for nobody.
    pub(crate) fn forwarding(&self) -> Option<[Id; 2]> { self.forward.as_deref().and_then(Forward::members) }

    /// Each installed forwarding grant (current, then standby): its nonce and its two
    /// endpoints. The inbox keeps a transit envelope only under one of these nonces and from
    /// one of that grant's own endpoints (Ruling 808). A routing hint only: the core still
    /// checks roster, consent, live legs, sender, hop, replay and window on every envelope.
    pub(crate) fn forwarded(&self) -> [Option<(Nonce, [Id; 2])>; FORWARD_SLOTS] {
        self.forward.as_deref().map_or([None; FORWARD_SLOTS], Forward::slots)
    }

    /// How many distinct players this member routes for (0, or 2 to 4): `Status::Relaying(N)`.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn relaying(&self) -> u8 { self.forward.as_deref().map_or(0, Forward::relaying) }

    /// This member leaves: forwarding ends at once.
    pub(crate) fn stop(&mut self) {
        if let Some(forward) = self.forward.as_deref_mut() { forward.stop(); }
    }

    /// An envelope no carrier of this member took: the forwarder's, if it holds a grant whose
    /// endpoint sent it. Whether it was queued. A frame a carrier opened as an endpoint never
    /// comes here, so a relay never forwards what it unwrapped.
    #[inline(never)]
    pub(crate) fn forward(&mut self, links: &mut dyn Legs, from: SocketAddrV4, datagram: &[u8]) -> bool {
        self.forward.as_deref_mut().is_some_and(|forward| forward.receive(links, from, datagram))
    }

    /// Ruling 1006 C1: a class Stream envelope goes on at once (`Forward::forward_stream`).
    #[inline(never)]
    pub(crate) fn forward_stream(&mut self, links: &mut dyn Legs, from: SocketAddrV4, datagram: &[u8], now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        self.forward.as_deref_mut().is_some_and(|forward| forward.forward_stream(links, from, datagram, now, send))
    }

    /// 0.3.2 admission: the forwarder, whose transport allowance carries this member's one
    /// admission place; None while the member has none.
    pub(crate) fn forwarder(&mut self) -> Option<&mut Forward> { self.forward.as_deref_mut() }

    /// R1265 D: the admission place's counts; zero without a forwarder.
    pub(crate) fn admission_counts(&self) -> forward::AdmissionCounts { self.forward.as_deref().map(Forward::admission_counts).unwrap_or_default() }

    /// The forwarder's stream counts (forwarded, over the allowance, refused by the socket).
    pub(crate) fn stream_forwarded(&self) -> (u64, u64, u64) { self.forward.as_deref().map_or((0, 0, 0), Forward::stream_stats) }

    /// Ruling 1366 row 3b: stream copies the forwarder dropped because it holds no route for them.
    pub(crate) fn stream_unrouted(&self) -> u64 { self.forward.as_deref().map_or(0, Forward::stream_unrouted) }

    /// Ruling 1366 (A), rows 1 and 2: a route report's spare figure. `willing` is this member's
    /// flag (0 = not willing, stays 0); with a forwarder the core's measured headroom replaces
    /// it, as the FFI's seal does with a forwarder; without one the flag goes as before.
    pub(crate) fn report_spare(&self, control: &MemberControl, willing: u16, now: u64) -> u16 {
        match self.forward.as_deref() {
            // Without a roster the core's own room bound (MAX_ROOM_MEMBERS, 8), as its seal.
            Some(forward) if willing != 0 => forward.spare_units(control.relay_members().unwrap_or(8), now),
            _ => willing,
        }
    }

    /// After `turn`, before recovery: the forwarder's queued envelopes go on. How many were sent.
    #[inline(never)]
    pub(crate) fn relay_turn(&mut self, links: &mut dyn Legs, now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> usize {
        self.forward.as_deref_mut().map_or(0, |forward| forward.turn(links, now, send))
    }

    /// The grant nonces this member's inbox keeps envelopes for. Zero where it has none.
    pub(crate) fn nonces(&self) -> [Nonce; NONCES] {
        let mut nonces = [[0; 16]; NONCES];
        for (nonce, carrier) in nonces.iter_mut().zip(&self.carriers) {
            if let Some(carrier) = carrier { *nonce = carrier.nonce(); }
        }
        nonces
    }

    /// The room's consent snapshot (EDMI 13), once opened (step S3 calls this): the routes
    /// this member is an endpoint of (S4) and its forwarder (S5) both use it.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn consented(&mut self, consent: Consent) {
        self.consent = consent;
        if let Some(forward) = self.forward.as_deref_mut() { forward.room_consent(consent); }
    }

    pub(crate) fn consent(&self) -> Consent { self.consent }

    /// Grant material for the pair with `member` (step S4). Whether this member is an
    /// endpoint of it: the current carrier then holds the route.
    #[inline(never)]
    pub(crate) fn grant(&mut self, member: &Id, pair: &mut PairSession, control: &mut MemberControl, material: &[u8], now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> bool {
        let consent = self.consent;
        let Some(slot) = self.grant_slot(member, control.room_routing()) else { return false };
        let carrier = self.carriers[slot].get_or_insert_with(Box::default);
        let granted = carrier.grant(member, (pair, control), consent, material, now, entropy);
        if granted { self.note(RouteNote::Installed("member")); }
        granted
    }

    pub(crate) fn grant_slot(&self, member: &Id, room_routing: bool) -> Option<usize> {
        if !room_routing { return Some(0); }
        current_slots().find(|&slot| {
            self.carriers[slot].as_deref().and_then(ParticipantCarrier::member) == Some(*member)
        }).or_else(|| current_slots().find(|&slot| {
            self.carriers[slot].as_deref().and_then(ParticipantCarrier::member).is_none()
        }))
    }

    /// Step S8a: a hand-over's standby grant for the pair with `member`, under the signed
    /// transfer's `standby`: into the standby carrier (slot 1); the current one is untouched.
    /// Whether this member is an endpoint of it. A standby the core declines leaves slot 1
    /// as it was.
    #[inline(never)]
    pub(crate) fn grant_standby(&mut self, member: &Id, pair: &mut PairSession, control: &mut MemberControl, grant: (&[u8], &Standby), now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> bool {
        let consent = self.consent;
        let mut carrier = self.carriers[STANDBY].take().unwrap_or_default();
        let held = carrier.standby(member, (pair, control), consent, grant, now, entropy);
        if held || carrier.route().is_some() { self.carriers[STANDBY] = Some(carrier); }
        held
    }

    /// Step S8a: a hand-over's standby grant naming this member as the relay, under the
    /// signed transfer's `standby`: the forwarder's standby slot; its current grant stays.
    pub(crate) fn install_standby(&mut self, control: &mut MemberControl, frame: &[u8], standby: &Standby) -> bool {
        self.forward.as_deref_mut().is_some_and(|forward| forward.install_standby(control, frame, standby))
    }

    /// The carrier in `slot`, when it holds a route.
    pub(crate) fn carrier(&mut self, slot: usize) -> Option<&mut ParticipantCarrier> {
        self.carriers.get_mut(slot)?.as_deref_mut().filter(|carrier| carrier.route().is_some())
    }

    /// A release the coordinator told this member (step S7): the forwarder drops the grant
    /// it names, if it holds it. Whether it did.
    pub(crate) fn release_forwarding(&mut self, key: relay::ReleaseKey) -> bool {
        self.forward.as_deref_mut().is_some_and(|forward| forward.release(key))
    }

    /// No traffic can use this retired carrier, even if the leg recovers.
    pub(crate) fn withdrawn(&mut self, slot: usize) -> Option<&mut ParticipantCarrier> {
        self.carriers.get_mut(slot)?.as_deref_mut().filter(|carrier| carrier.release_only)
    }

    /// The slot whose route holds exactly the grant `key` names (step S7).
    pub(crate) fn released_slot(&self, key: relay::ReleaseKey) -> Option<usize> {
        self.carriers.iter().position(|carrier| carrier.as_deref().is_some_and(|carrier| carrier.released(key)))
    }

    /// The proved standby path (slot 1, step S8a) of the pair with `member`: a hand-over's leg
    /// may be made on it. Never an unproved or withdrawn one.
    pub(crate) fn standby_path(&self, member: &Id) -> Option<&relay::EndpointPath> {
        let carrier = self.carriers[STANDBY].as_deref()?;
        (carrier.route()?.0 == *member).then(|| carrier.proved_path()).flatten()
    }

    /// Abort, supersession or local expiry is enough. A release notice can be
    /// delayed behind other controls or never arrive.
    pub(crate) fn clear_standby(&mut self) {
        self.carriers[STANDBY] = None;
        if let Some(forward) = self.forward.as_deref_mut() { forward.clear_standby(); }
    }

    /// A healthy return (EDMI 21) told this member: the route it names, as an endpoint, and the
    /// scope it names, as a carrier, drain. The endpoint route's slot, if it held one.
    pub(crate) fn begin_return_drain(&mut self, notice: relay::ReturnNotice) -> Option<usize> {
        // Counted like a release told: the route returned, it was not lost.
        let carried = self.forward.as_deref_mut().is_some_and(|forward| forward.begin_return_drain(notice));
        let slot = current_slots().find(|&slot| self.carriers[slot].as_deref_mut().is_some_and(|carrier| carrier.begin_return_drain(notice)));
        self.released = self.released.saturating_add(u32::from(carried) + u32::from(slot.is_some()));
        if slot.is_some() { self.note(RouteNote::Ended("returned")); }
        slot
    }

    /// Ruling 1250 Goal A: the creator's own end of a room route with `member`, opened from
    /// its own pool, into the pair's current slot. Whether a slot took it.
    pub(crate) fn own_grant(&mut self, member: &Id, path: relay::EndpointPath) -> bool {
        let Some(slot) = self.grant_slot(member, true) else { return false };
        self.carriers[slot] = Some(Box::new(ParticipantCarrier::own(member, path)));
        self.note(RouteNote::Installed("member"));
        true
    }

    /// Ruling 1250 Goal A: a healthy return of the creator's own route, applied from the
    /// pool's receipt. The route's slot, if one took it; counted like a return told.
    pub(crate) fn own_return(&mut self, receipt: &relay::ReleaseReceipt) -> Option<usize> {
        let slot = current_slots().find(|&slot| self.carriers[slot].as_deref_mut().is_some_and(|carrier| carrier.begin_own_return_drain(receipt)));
        self.released = self.released.saturating_add(u32::from(slot.is_some()));
        if slot.is_some() { self.note(RouteNote::Ended("returned")); }
        slot
    }

    /// A current route carries gameplay once it proves both ways; never one that drains.
    pub(crate) fn carrying(&self, member: &Id) -> Option<usize> {
        current_slots().find(|&slot| {
            self.carriers[slot].as_deref().is_some_and(|carrier| {
                carrier.proved() && !carrier.draining() && carrier.route().is_some_and(|(far, _)| far == *member)
            })
        })
    }

    /// The slot whose route takes envelopes under the nonce of `datagram`.
    pub(crate) fn addressed(&self, datagram: &[u8]) -> Option<usize> {
        let nonce = datagram.get(8..24)?;
        self.carriers.iter().position(|carrier| carrier.as_deref().is_some_and(|carrier| {
            carrier.route().is_some() && carrier.nonce() != [0; 16] && carrier.nonce()[..] == *nonce
        }))
    }

    /// Envelopes the routes' carriers could not open, so far.
    pub(crate) fn rejected(&self) -> u32 {
        self.carriers.iter().flatten().fold(0, |sum, carrier| sum.saturating_add(carrier.rejected))
    }

    /// A relay envelope the inbox kept for one of this member's grant nonces that no route
    /// of its own takes, on the worker pass that read it: the forwarder's (step S5).
    #[inline(never)]
    pub(crate) fn receive(&mut self, _from: SocketAddrV4, _datagram: &[u8]) -> bool {
        called();
        false
    }

    /// Once per worker pass, after gameplay, acknowledgements and hand-over work and before
    /// recovery: the forwarder's dispatch (step S5). The routes' own turn runs just before.
    #[inline(never)]
    pub(crate) fn turn(&mut self, _now: u64, _send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        called();
    }

    /// A host control frame no existing kind opened and no route took: the room's consent
    /// snapshot (EDMI 13, step S3), which the routes and the forwarder then use, or the
    /// forwarder's grant material (EDMI 14, step S5). Whether it was one.
    #[inline(never)]
    pub(crate) fn control(&mut self, control: &mut MemberControl, frame: &[u8]) -> bool {
        called();
        if self.member.heard(control, frame) {
            if let Some(consent) = self.member.consent() { self.consented(consent); }
            return true;
        }
        #[cfg(test)]
        if self.declines && frame.starts_with(&member_header(MemberKind::RelayGrant)) { return false; }
        // Try the negotiated room scope before the separate volunteer scope.
        if control.room_routing() && frame.starts_with(&member_header(MemberKind::RelayGrant)) {
            if let Some(forward) = self.forward.as_deref_mut() {
                if forward.install_room(control, frame) { return true; }
            } else if let Some(consent) = self.member.consent() {
                let mut candidate = Forward::new(control.grant().member);
                candidate.permit(false);
                candidate.room_consent(consent);
                if candidate.install_room(control, frame) {
                    self.forward = Some(candidate);
                    return true;
                }
            }
        }
        self.forward.as_deref_mut().is_some_and(|forward| forward.install(control, frame))
    }

    /// Ruling 1343: grant material (EDMI 14) naming this member as the relay that no path
    /// installed: the existing release (EDMI 16) for that grant, sealed into out, so the
    /// coordinator frees the pair's slot. The core opens it with the install checks and seals
    /// once per grant; a grant it holds, one naming this member as an endpoint, a forged or an
    /// older one gets nothing. Its length.
    pub(crate) fn refuse(&mut self, control: &mut MemberControl, frame: &[u8], now: u64, out: &mut [u8]) -> Option<usize> {
        if let Some(forward) = self.forward.as_deref_mut() { return forward.refuse(control, frame, now, out); }
        // No forwarder yet: one for this answer only, under the snapshot this member holds; it
        // holds no grant, and grants arrive once each on the ordered control.
        let consent = self.member.consent()?;
        let mut candidate = Forward::new(control.grant().member);
        candidate.permit(false);
        candidate.room_consent(consent);
        candidate.refuse(control, frame, now, out)
    }

    /// The host: a frame a member sent on its sealed channel that is not its voting key, read
    /// before any hand-over's messages: a relay intent (EDMI 12, step S3). Whether it was one.
    /// The member is the seat's own: the core opens the intent under that seat's control.
    #[inline(never)]
    pub(crate) fn hub_heard(&mut self, _member: &Id, control: &mut MemberControl, frame: &[u8]) -> bool {
        called();
        // A relay intent (EDMI 12, step S3), a route report (EDMI 15, step S6), a release
        // (EDMI 16, step S7) or a reachability report for the open collection (EDAE 10 on
        // EDMI 7, step S6c).
        self.coordinator.as_deref_mut().is_some_and(|coordinator| coordinator.heard(control, frame) || coordinator.heard_report(control, frame) || coordinator.heard_release(control, frame) || coordinator.heard_reach(control, frame))
    }

    /// Every carrier drops its route (a test helper; the guest drops each route with its link).
    #[cfg(test)]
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
    /// A participant whose first carrier has the nonce `nonce` and no route.
    pub(crate) fn holding(nonce: Nonce) -> Box<Self> {
        let mut participant = Self::new();
        participant.carriers[0] = Some(Box::new(ParticipantCarrier::holding(nonce)));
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

    /// Refactor R2: every value SSC now takes from the core's wire view equals the literal
    /// it replaced. No wire byte, length or timer changed.
    #[test]
    fn the_core_wire_view_values_equal_the_literals_they_replaced() {
        use crate::p2p::pairs::HAND_OVER_MS;
        assert_eq!(RELEASE, b"EDMI\x01\x10");
        assert_eq!(member_header(MemberKind::RelayIntent), *b"EDMI\x01\x0c");
        assert_eq!(member_header(MemberKind::RelayConsent), *b"EDMI\x01\x0d");
        assert_eq!(member_header(MemberKind::RouteReport), *b"EDMI\x01\x0f");
        assert_eq!(member_header(MemberKind::Authority), *b"EDMI\x01\x07");
        assert_eq!(member_header(MemberKind::Certification), *b"EDMI\x01\x0b");
        assert_eq!(allocate::STEADY_WINDOW_MS, 60_000);
        assert_eq!(allocate::PAIR_FALLBACK, 4);
        assert_eq!(HAND_OVER_MS, 20_000);
        assert_eq!(endpoint::ACK_FRAME, eden_mainline_adapter::secure::pair_session::PAIR_OVERHEAD + 8);
        // The pre-R2 reads: kind at byte 5, pair at 8..24, sequence at 24..32, term at 32..40.
        for kind in 1..=4u8 {
            let mut frame = [0u8; 72];
            frame[..6].copy_from_slice(&[b'E', b'D', b'M', b'T', 2, kind]);
            frame[8..24].fill(0x2a);
            frame[24..32].copy_from_slice(&0x0102_0304_0506_0708u64.to_be_bytes());
            frame[32..40].copy_from_slice(&9u64.to_be_bytes());
            let view = eden_mainline_adapter::secure::wire_view::classify(&frame);
            assert!(matches!(view, Some(eden_mainline_adapter::secure::wire_view::FrameView::Pair(p))
                if p.kind as u8 == kind && *p.pair == [0x2a; 16] && p.sequence == 0x0102_0304_0506_0708 && p.term == 9), "{kind}");
        }
    }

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
    fn a_nested_or_oversize_frame_is_never_carried() {
        assert!(!carriable(&envelope_with([9; 16], 40)) && !carriable(b"EDMRx") && !carriable(&[]));
        assert!(!carriable(&vec![0x41; relay::MAX_INNER + 1]));
        assert!(carriable(b"EDMT\x02\x01 sealed pair frame") && carriable(&[0x41; relay::MAX_INNER]));
        // A carrier without a grant holds no route, carries nothing and has no proof due.
        let mut carrier = ParticipantCarrier::holding([7; 16]);
        assert!(carrier.route().is_none() && !carrier.proved() && !carrier.hold_ack(&[0; 8]));
        carrier.invalidate();
        assert_eq!(carrier.nonce(), [0; 16]);
    }

    #[test]
    fn a_participant_watches_its_carriers_nonces_and_forgets_them_on_invalidate() {
        let mut participant = Participant::holding([7; 16]);
        let mut nonces = [[0; 16]; NONCES];
        nonces[0] = [7; 16];
        assert_eq!(participant.nonces(), nonces);
        // A nonce without a route is no route's: the forwarder's (step S5).
        assert!(participant.addressed(&envelope_with([7; 16], 40)).is_none());
        assert!(participant.carrier(0).is_none() && participant.carrying(&[1; MEMBER_ID]).is_none());
        participant.invalidate();
        assert_eq!(participant.nonces(), [[0; 16]; NONCES]);
        assert_eq!(Participant::new().nonces(), [[0; 16]; NONCES]);
    }
}
