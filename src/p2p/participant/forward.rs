//! Participant relay, plan step S5: the forwarder on a consenting member (DESIGN F, Rulings
//! 714/717/718, 797).
//!
//! A member whose relay setting is On and that holds a forwarding grant takes the relay
//! envelopes its two endpoints send it, and sends each one on to the other endpoint. The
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
    relay::{Consent, DirectLeg, RelayForwarder, ReleaseKey, Standby, MAX_FRAME},
};

use crate::model::MEMBER_ID;
use crate::p2p::pairs::Path;

type Id = [u8; MEMBER_ID];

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
}

impl Forward {
    /// On, with no grant yet.
    #[inline(never)]
    pub(crate) fn new(local: Id) -> Box<Self> {
        let mut relay = RelayForwarder::new(local);
        relay.set_consent(true);
        Box::new(Self { relay, consent: None, out: Box::new([0; MAX_FRAME]) })
    }

    /// The member's own relay setting. Off clears the grants and every queued envelope at once.
    pub(crate) fn permit(&mut self, on: bool) { self.relay.set_consent(on); }

    /// The room's consent snapshot, as the member opened it (step S3).
    pub(crate) fn room_consent(&mut self, consent: Consent) { self.consent = Some(consent); }

    /// Grant material from the host (EDMI 14) that names this member as the relay. Whether the
    /// core installed it: On, a consent snapshot held, the grant's roster and consent current.
    #[inline(never)]
    pub(crate) fn install(&mut self, control: &mut MemberControl, frame: &[u8]) -> bool {
        let Some(consent) = self.consent else { return false };
        self.relay.install(control, consent, frame).is_some()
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
        self.relay.forwarding_members(false).or_else(|| self.relay.forwarding_members(true))
    }

    /// The installed grants, current then standby: the core's routing nonce and endpoints.
    pub(crate) fn slots(&self) -> [Option<([u8; 16], [Id; 2])>; 2] {
        [false, true].map(|standby| self.relay.grant_nonce(standby).zip(self.relay.forwarding_members(standby)))
    }

    /// How many players this member relays for: the status line's N (0 or 2).
    pub(crate) fn relaying(&self) -> u8 { if self.members().is_some() { 2 } else { 0 } }

    /// A release the coordinator told this member (EDMI 16, step S7): the grant it names
    /// exactly, current or standby, ends with its queue. Whether one did; an older grant's
    /// release changes nothing.
    pub(crate) fn release(&mut self, key: ReleaseKey) -> bool { self.relay.apply_release(key) }

    /// Clears every grant and queued envelope (this member leaves).
    pub(crate) fn stop(&mut self) { self.relay.clear(); }

    /// An envelope the inbox kept from one of the endpoints. Whether the core queued it; when
    /// not (another grant, an old one, replayed, second hop, queue full) the caller counts it.
    #[inline(never)]
    pub(crate) fn receive(&mut self, links: &mut dyn Legs, from: SocketAddrV4, datagram: &[u8]) -> bool {
        let (Some(consent), Some(roster)) = (self.consent, links.roster()) else { return false };
        for standby in [false, true] {
            let Some(members) = self.relay.forwarding_members(standby) else { continue };
            // A leg that is no longer live and proved ends the grant, as the core would.
            let Some(legs) = links.legs(members) else {
                self.relay.clear();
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
        let Some(members) = self.relay.forwarding_members(false) else { return false };
        // A leg that is no longer live and proved ends the grant, as the core would.
        let Some(legs) = links.legs(members) else {
            self.relay.clear();
            return false;
        };
        let Self { relay, out, .. } = self;
        relay.forward_stream((&roster, consent), legs, (from, datagram), now, &mut out[..], |to, frame| send(Path::Via(to), frame)).is_some()
    }

    /// The core's stream forwarding counts: forwarded, dropped over the allowance, dropped by
    /// the socket.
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
        let roster = links.roster();
        let mut sent = 0;
        for standby in [false, true] {
            let Some(members) = self.relay.forwarding_members(standby) else { continue };
            let Some(consent) = self.consent else { continue };
            for _ in 0..PER_PASS {
                let (Some(roster), Some(legs)) = (roster, links.legs(members)) else {
                    self.relay.clear();
                    return sent;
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
