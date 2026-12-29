//! A member with an admitted forwarding grant carries sealed envelopes between its
//! two endpoints. Volunteer and automatic room routes share one forwarder. The
//! vendored core (`secure::relay::RelayForwarder`) does every check: the grant, the room
//! roster and consent, both legs live and proved, the sender is the endpoint it names, hop 1
//! only (an envelope the core already forwarded is never taken again), the replay window, the
//! queue (7 total, at most 4 per direction, at most 3 data per direction; six data
//! leave one shared control/proof place) and the byte window
//! (16 KiB per 17 x 63 ms). The relay opens only the outer hop: the inner frame stays sealed
//! end to end under the pair's keys, which the relay never holds, and goes out unchanged.
//!
//! Bounds here: the forwarder runs on the room worker, inside the pass's existing read budget
//! (the inbox keeps at most 32 datagrams a pass, envelopes included), after the pass's own
//! gameplay, acknowledgements and hand-over work, and sends at most `PER_PASS` forwarded
//! datagrams a pass for each grant. It never sends from the receive path, with one exception
//! (Ruling 1006 C1): a class Stream envelope goes on, unqueued, on the pass that read it
//! (`forward_stream`), within the core's own stream allowance.
//!
//! It stops at once and locally, whatever notice did or did not arrive: setting Off clears the
//! grant and the queue; a roster or consent the grant no longer matches, a leg that is no longer
//! live, or a member gone makes the core drop the grant on the next envelope or pass; this
//! member leaving clears it.

use std::net::SocketAddrV4;

use eden_mainline_adapter::secure::{
    member_control::{MemberControl, Roster},
    relay::{Consent, DirectLeg, RelayForwarder, ReleaseKey, ReturnNotice, Standby, MAX_FRAME},
};

use crate::model::MEMBER_ID;
use crate::p2p::pairs::Path;

type Id = [u8; MEMBER_ID];
pub(crate) const FORWARD_SLOTS: usize = 3;
type Grant = ([u8; 16], [Id; 2]);

/// Forwarded datagrams one worker pass sends at most, per grant (current, standby). The relay's
/// own room work went first on that pass; the core's byte window bounds the rest.
pub(crate) const PER_PASS: usize = 2;

/// What the forwarder needs of this member's links, on the pass that calls it.
pub(crate) trait Legs {
    /// The roster the host last told this member.
    fn roster(&self) -> Option<Roster>;
    /// The live, proved direct legs to `members`, in that order; None when either is not.
    fn legs(&mut self, members: [Id; 2]) -> Option<[DirectLeg<'_>; 2]>;
}

/// This member's forwarding state. Exists from the first time its relay setting is On; on the
/// heap, with its one scratch frame.
pub(crate) struct Forward {
    relay: Box<RelayForwarder>,
    /// The room's consent snapshot (step S3 gives it); None until the first one.
    consent: Option<Consent>,
    /// One forwarded envelope at a time, sealed for the other endpoint's leg.
    out: Box<[u8; MAX_FRAME]>,
    // Two active carriers share the current queue. A shadow keeps its own role.
    room_grants: [Option<[u8; 16]>; 2],
    /// Ruling 1250 Goal B: the deadline of a room grant that drains after a healthy return.
    room_drain: [Option<u64>; 2],
    permitted: bool,
    /// R1265 D: the admission place's counts and byte windows.
    admission: AdmissionCounts,
    /// Ruling 1292: a room grant for a blocked pair was installed; the volunteer's next pass
    /// tells the core to reclaim the place.
    reclaim: bool,
}

impl Forward {
    /// On, with no grant yet.
    #[inline(never)]
    pub(crate) fn new(local: Id) -> Box<Self> {
        let mut relay = RelayForwarder::new(local);
        // Row 3c: a member's forwarder exists from its join (`Pairs` builds it on the first
        // roster while the room setting is On), so its first route report carries the
        // measured headroom; its peaks are set here, as it is made.
        crate::p2p::peaks::forwarder(&mut relay);
        relay.set_consent(true);
        Box::new(Self { relay, consent: None, out: Box::new([0; MAX_FRAME]), room_grants: [None; 2], room_drain: [None; 2], permitted: true, admission: AdmissionCounts::default(), reclaim: false })
    }

    /// The member's own relay setting. Off clears the grants and every queued envelope at once.
    pub(crate) fn permit(&mut self, on: bool) {
        self.permitted = on;
        self.relay.set_consent(on);
    }

    fn clear_legacy(&mut self, standby: bool) {
        if standby { self.relay.clear_standby(); }
        else {
            self.relay.set_consent(false);
            self.relay.set_consent(self.permitted);
        }
    }

    /// The room's consent snapshot, as the member opened it (step S3).
    pub(crate) fn room_consent(&mut self, consent: Consent) { self.consent = Some(consent); }

    /// Grant material from the host (EDMI 14) that names this member as the relay. Whether the
    /// core installed it: On, a consent snapshot held, the grant's roster and consent current.
    #[inline(never)]
    pub(crate) fn install(&mut self, control: &mut MemberControl, frame: &[u8]) -> bool {
        let Some(consent) = self.consent else { return false };
        let installed = self.relay.install(control, consent, frame).is_some();
        // Ruling 1292 (Eden e152c9379d): the coordinator allocates a consent grant only for a
        // pair it saw stranded (participant/allocate.rs, the stranded check before
        // `allocate_reported_with_hub_rtt`), and every SSC guest consents (runtime/p2p.rs
        // `links`). Its install carries no marker to read and always serves a blocked pair of
        // this room: the same reclaim as a marked room grant.
        self.reclaim |= installed;
        installed
    }

    /// Ruling 1343: the release for a grant naming this member as relay that it did not install.
    pub(crate) fn refuse(&mut self, control: &mut MemberControl, frame: &[u8], now: u64, out: &mut [u8]) -> Option<usize> {
        let consent = self.consent?;
        self.relay.seal_refusal(control, consent, frame, now, out)
    }

    /// A negotiated automatic grant does not require the volunteer setting.
    pub(crate) fn install_room(&mut self, control: &mut MemberControl, frame: &[u8]) -> bool {
        let Some(consent) = self.consent else { return false };
        let Some(at) = self.room_grants.iter().position(|held| {
            held.is_none_or(|nonce| self.relay.room_grant_members(nonce).is_none())
        }).or_else(|| self.room_drain.iter().position(Option::is_some)) else { return false };
        let Some(nonce) = self.relay.install_room_grant(control, consent, frame) else { return false };
        (self.room_grants[at], self.room_drain[at]) = (Some(nonce), None);
        // Ruling 1292: only the coordinator's authenticated blocked-pair marker on this live,
        // just installed grant takes the forwarding place back from an outside route; a latency
        // detour, an older room's grant (no marker) or a stale one never does.
        self.reclaim |= self.relay.room_grant_reclaims(control, consent, nonce);
        true
    }

    /// Ruling 1292: a grant installed since the last read serves a blocked pair. Read once.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    /// Read once per volunteer pass. Ruling 1366 row 3 (own room first): also while a join of
    /// this member's own room found no room beside the route this forwarder carries, within the
    /// last Join window; the volunteer's existing reclaim then gives that route back, as Eden's
    /// call beside `room_reclaims`.
    pub(crate) fn take_reclaim(&mut self, now: u64) -> bool {
        std::mem::take(&mut self.reclaim) | self.relay.admission_reclaims_outside(now)
    }

    /// A healthy return (EDMI 21) of a room grant this member carries: the core forwards what
    /// is left of that scope within its remaining credit until the deadline, and nothing new.
    pub(crate) fn begin_return_drain(&mut self, notice: ReturnNotice) -> bool {
        let Some(at) = self.room_grants.iter().position(|held| *held == Some(notice.nonce())) else { return false };
        if self.room_drain[at].is_some() || !self.relay.begin_return_drain(notice) { return false; }
        self.room_drain[at] = Some(notice.deadline_ms());
        true
    }

    /// The drained room grants whose deadline passed end here, as a lost one would.
    fn end_drains(&mut self, now: u64) {
        for (held, drain) in self.room_grants.iter_mut().zip(self.room_drain.iter_mut()) {
            if drain.is_some_and(|until| now >= until) {
                if let Some(nonce) = held.take() { self.relay.clear_room_grant(nonce); }
                *drain = None;
            }
        }
    }

    fn room_slots(&self) -> [Option<Grant>; 2] {
        self.room_grants.map(|held| {
            let nonce = held?;
            Some((nonce, self.relay.room_grant_members(nonce)?))
        })
    }

    fn room_for(&self, datagram: &[u8]) -> Option<Grant> {
        let nonce = super::nonce_of(datagram)?;
        self.room_slots().into_iter().flatten().find(|(held, _)| held[..] == *nonce)
    }

    /// Step S8a: a hand-over's standby grant naming this member as the relay, under the signed
    /// transfer's `standby`: the core's `install_standby`, which keeps the current grant.
    pub(crate) fn install_standby(&mut self, control: &mut MemberControl, frame: &[u8], standby: &Standby) -> bool {
        let Some(consent) = self.consent else { return false };
        self.relay.install_standby(control, consent, frame, standby).is_some()
    }

    /// Drop only the abandoned transfer's grant and its queued transit.
    pub(crate) fn clear_standby(&mut self) { self.relay.clear_standby(); }

    /// The two members this one forwards for, current grant first; None while it holds none.
    pub(crate) fn members(&self) -> Option<[Id; 2]> {
        self.slots().into_iter().flatten().next().map(|(_, members)| members)
    }

    /// The installed grants, current then standby: the core's routing nonce and endpoints.
    pub(crate) fn slots(&self) -> [Option<Grant>; FORWARD_SLOTS] {
        let legacy = |standby| self.relay.grant_nonce(standby).zip(self.relay.forwarding_members(standby));
        let mut current = self.room_slots().into_iter().flatten();
        [legacy(false).or_else(|| current.next()), legacy(true), current.next()]
    }

    /// How many players this member routes for: the status line's N, the distinct players of
    /// the grants held (0, 2, or 3 or 4 with two room grants; a standby grant names the same pair).
    pub(crate) fn relaying(&self) -> u8 {
        let mut seen: [Option<Id>; 2 * FORWARD_SLOTS] = [None; 2 * FORWARD_SLOTS];
        let mut count = 0;
        for id in self.slots().into_iter().flatten().flat_map(|(_, members)| members) {
            if !seen[..count].contains(&Some(id)) {
                seen[count] = Some(id);
                count += 1;
            }
        }
        count as u8
    }

    /// A release the coordinator told this member (EDMI 16, step S7): the grant it names
    /// exactly, current or standby, ends with its queue. Whether one did; an older grant's
    /// release changes nothing.
    pub(crate) fn release(&mut self, key: ReleaseKey) -> bool { self.relay.apply_release(key) }

    /// Clears every grant and queued envelope (this member leaves).
    pub(crate) fn stop(&mut self) {
        (self.room_grants, self.room_drain) = ([None; 2], [None; 2]);
        self.relay.clear();
    }

    /// An envelope the inbox kept from one of the endpoints. Whether the core queued it; when
    /// not (another grant, an old one, replayed, second hop, queue full) the caller counts it.
    #[inline(never)]
    pub(crate) fn receive(&mut self, links: &mut dyn Legs, from: SocketAddrV4, datagram: &[u8]) -> bool {
        let (Some(consent), Some(roster)) = (self.consent, links.roster()) else { return false };
        if let Some((nonce, members)) = self.room_for(datagram) {
            let Some(legs) = links.legs(members) else {
                self.relay.clear_room_grant(nonce);
                return false;
            };
            return self.relay.receive_room((&roster, consent), legs, from, datagram);
        }
        for standby in [false, true] {
            let Some(members) = self.relay.forwarding_members(standby) else { continue };
            // A leg that is no longer live and proved ends the grant, as the core would.
            let Some(legs) = links.legs(members) else {
                self.clear_legacy(standby);
                return false;
            };
            if self.relay.receive((&roster, consent), legs, from, datagram, standby) { return true; }
        }
        false
    }

    /// Ruling 1006 B7/C1: a class Stream envelope from an endpoint of the current grant goes on
    /// to the other endpoint on the pass that read it: the core opens, charges its own stream
    /// allowance and re-seals it in one call, and nothing is queued. The one exception to
    /// "never sends from the receive path"; not counted in `PER_PASS`. Whether one went out.
    #[inline(never)]
    pub(crate) fn forward_stream(&mut self, links: &mut dyn Legs, from: SocketAddrV4, datagram: &[u8], now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        let (Some(consent), Some(roster)) = (self.consent, links.roster()) else { return false };
        if let Some((nonce, members)) = self.room_for(datagram) {
            let Some(legs) = links.legs(members) else {
                self.relay.clear_room_grant(nonce);
                return false;
            };
            let Self { relay, out, .. } = self;
            return relay.forward_room_stream((&roster, consent), legs, (from, datagram), now,
                &mut out[..], |to, frame| send(Path::Via(to), frame)).is_some();
        }
        let Some(members) = self.relay.forwarding_members(false) else { return false };
        // A leg that is no longer live and proved ends the grant, as the core would.
        let Some(legs) = links.legs(members) else {
            self.clear_legacy(false);
            return false;
        };
        let Self { relay, out, .. } = self;
        relay.forward_stream((&roster, consent), legs, (from, datagram), now, &mut out[..], |to, frame| send(Path::Via(to), frame)).is_some()
    }

    /// 0.3.2 admission (R1260): this member's one admission place, on this forwarder's own
    /// transport allowance, while its control agreed member admission. The core keeps a place
    /// it already holds for the same control; it makes a new one only for a new scope. Whether
    /// this member holds one now.
    pub(crate) fn admission_begin(&mut self, control: &mut MemberControl, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> bool {
        let mut fill = |bytes: &mut [u8]| -> std::io::Result<()> { if entropy(bytes) { Ok(()) } else { Err(std::io::ErrorKind::Other.into()) } };
        // Ruling 1285 D: a core error is counted; no place is held then.
        self.relay.admission_begin(control, now, &mut fill).unwrap_or_else(|_| { crate::p2p::carried::LOST.count(crate::p2p::carried::BEGIN_ERROR); false })
    }

    /// A creator's control for the admission place (a nomination, a route notice or a joiner's
    /// next flight): the core opens it under this member's control. A flight goes on to the
    /// joiner as a datagram. Whether the core took it.
    pub(crate) fn admission_control(&mut self, control: &mut MemberControl, now: u64, wire: &[u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        let Self { relay, admission, .. } = self;
        let taken = relay.admission_control(control, now, wire, |to, datagram| {
            let sent = send(Path::Direct(to), datagram);
            admission.record(sent, false, datagram.len(), now);
            sent
        });
        if taken { admission.controls += 1; } else { admission.declined += 1; }
        taken
    }

    /// A joiner's admission datagram (EDRA) from `from`: a tunnel datagram of the place's
    /// granted route goes on at once (to the creator, or from the creator to the joiner); any
    /// other is the joiner's handshake, which the core answers (its cookie) or seals for the
    /// creator on this member's control. Whether the core took it.
    pub(crate) fn admission_datagram(&mut self, control: &mut MemberControl, now: u64, (from, creator): (SocketAddrV4, Option<SocketAddrV4>), wire: &[u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        self.admission.received += 1;
        let down = creator == Some(from);
        let Self { relay, out, admission, .. } = self;
        let forwarded = relay.admission_forward(control, now, (from, wire), &mut out[..], |to, datagram| {
            let sent = send(Path::Via(to), datagram);
            admission.record(sent, down, datagram.len(), now);
            sent
        });
        if forwarded.is_some() {
            admission.forwarded += 1;
            return true;
        }
        // Two callbacks, never both on one datagram: the cookie goes back to the joiner, a
        // flight to the creator on the room connection.
        let taken = {
            let shared = std::cell::RefCell::new((send, &mut *admission));
            relay.admission_receive(control, now, (from, wire),
            |to, datagram| {
                let (send, admission) = &mut *shared.borrow_mut();
                let sent = send(Path::Direct(to), datagram);
                admission.record(sent, false, datagram.len(), now);
                sent
            },
            |frame| {
                let (send, admission) = &mut *shared.borrow_mut();
                let sent = send(Path::Host, frame);
                if !sent { admission.control_unsent += 1; }
                sent
            })
        };
        if taken { admission.handshakes += 1; } else { admission.dropped += 1; }
        taken
    }

    /// The core forwarder, for the member's own worker to sync the place's publication.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn relay_mut(&mut self) -> &mut RelayForwarder { &mut self.relay }

    /// R1265 D: what the admission place carried and refused so far.
    pub(crate) fn admission_counts(&self) -> AdmissionCounts { self.admission }

    /// The core's stream forwarding counts: forwarded, dropped over the allowance, dropped by
    /// the socket.
    /// Ruling 1366 row 3b: stream copies dropped for a route this helper does not hold.
    pub(crate) fn stream_unrouted(&self) -> u64 { self.relay.stream_unrouted() }

    /// Ruling 1366 (A): the measured headroom a route report carries, in the core's units.
    pub(crate) fn spare_units(&self, members: usize, now: u64) -> u16 { self.relay.spare_units(members, now) }

    pub(crate) fn stream_stats(&self) -> (u64, u64, u64) {
        let stats = self.relay.stream_stats();
        (stats.forwarded, stats.budget_dropped, stats.send_dropped)
    }

    /// Once per pass, after the member's own room work: up to `PER_PASS` queued envelopes of each
    /// grant go to the other endpoint as `Path::Via`, within the core's byte window. The core
    /// checks the grant first even with nothing queued, so a grant that no longer holds ends
    /// here on the same pass.
    #[inline(never)]
    pub(crate) fn turn(&mut self, links: &mut dyn Legs, now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> usize {
        self.end_drains(now);
        let roster = links.roster();
        let mut sent = 0;
        for (nonce, members) in self.room_slots().into_iter().flatten() {
            let state = roster.zip(self.consent);
            if let (Some((roster, consent)), Some(legs)) = (state, links.legs(members)) {
                let remaining = PER_PASS.saturating_sub(sent);
                for _ in 0..remaining {
                    if self.relay.dispatch_room(nonce, (&roster, consent), legs, now, &mut self.out[..],
                        |to, frame| send(Path::Via(to), frame)).is_none() { break; }
                    sent += 1;
                }
            } else {
                self.relay.clear_room_grant(nonce);
            }
        }
        for standby in [false, true] {
            let Some(members) = self.relay.forwarding_members(standby) else { continue };
            let Some(consent) = self.consent else { continue };
            let remaining = if standby { PER_PASS } else { PER_PASS.saturating_sub(sent) };
            for _ in 0..remaining {
                let (Some(roster), Some(legs)) = (roster, links.legs(members)) else {
                    self.clear_legacy(standby);
                    break;
                };
                let Self { relay, out, .. } = &mut *self;
                let forwarded = relay.dispatch((&roster, consent), legs, now, &mut out[..], standby, |to, frame| send(Path::Via(to), frame));
                if forwarded.is_none() { break; }
                sent += 1;
            }
        }
        sent
    }
}

/// R1265 D: the core's byte window, mirrored for the trace only: 17 bins of 63 ms.
const BIN_MS: u64 = 63;
const BINS: usize = 17;
/// IPv4 and UDP headers, charged once per datagram sent, as the load plan counts them.
const HEADERS: u64 = 28;

/// R1265 D: what a member's admission place carried and refused, for the existing trace path.
/// Counts and bytes only: no address, no identity.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct AdmissionCounts {
    /// Creator controls the core took (nominations, route notices, flights), and those it did not.
    pub(crate) controls: u32,
    pub(crate) declined: u32,
    /// Admission datagrams handed to the place; of those, handshakes the core took, tunnel
    /// datagrams it forwarded, and the rest (another scope, replayed, over the window, late).
    pub(crate) received: u32,
    pub(crate) handshakes: u32,
    pub(crate) forwarded: u32,
    pub(crate) dropped: u32,
    /// Datagrams the room socket did not take, and flights the room connection did not queue.
    pub(crate) udp_unsent: u32,
    pub(crate) control_unsent: u32,
    /// Charged bytes sent (payload and headers), towards the creator and towards the joiner,
    /// and the largest sum of any 17 x 63 ms window in each direction.
    pub(crate) bytes: [u64; 2],
    pub(crate) peak: [u64; 2],
    window: [[u32; BINS]; 2],
    bin: [u64; 2],
}

impl AdmissionCounts {
    /// One datagram the place sent (sent) or the socket refused; down towards the joiner.
    pub(crate) fn record(&mut self, sent: bool, down: bool, len: usize, now: u64) {
        if !sent {
            self.udp_unsent += 1;
            return;
        }
        let (side, charged, bin) = (usize::from(down), len as u64 + HEADERS, now / BIN_MS);
        let window = &mut self.window[side];
        // Bins the clock passed since the last datagram are empty.
        for gone in self.bin[side].saturating_add(1)..=bin.min(self.bin[side].saturating_add(BINS as u64)) {
            window[(gone % BINS as u64) as usize] = 0;
        }
        self.bin[side] = self.bin[side].max(bin);
        let at = (bin % BINS as u64) as usize;
        window[at] = window[at].saturating_add(charged as u32);
        self.bytes[side] = self.bytes[side].saturating_add(charged);
        self.peak[side] = self.peak[side].max(window.iter().map(|&b| u64::from(b)).sum());
    }
}