//! One admission place on the forwarder's existing transport allowance.
use super::{super::admission_carrier::Carrier, Entropy, MemberControl, RelayForwarder};
use super::super::admission_wire::{Datagram, Kind};
use std::{io, net::SocketAddrV4};

/// Ruling 1366, operator yes: a helper holding an outside or consent route (current or standby) may also
/// carry a join of its own room, when both fit in its allowance.
const OUTSIDE_ROUTE_BESIDE_JOIN: bool = true;

/// Ruling 1366: joins one helper carries at once. The carrier holds one visit; a second needs a visit
/// table and the operator's yes.
const JOINS_PER_HELPER: usize = 1;
const _: () = assert!(JOINS_PER_HELPER == 1, "a second join per helper needs a visit table first");

impl RelayForwarder {
    pub fn admission_begin(
        &mut self,
        control: &mut MemberControl,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> io::Result<bool> {
        let Some(creator) = control
            .admission_peer()
            .filter(|_| control.grant().member == self.local)
        else {
            return Ok(false);
        };
        if self
            .admission
            .as_mut()
            .is_some_and(|carrier| carrier.authorized(now, control))
        {
            return Ok(true);
        }
        self.admission = Carrier::new(now, control, creator, entropy)?.map(Box::new);
        Ok(self.admission.is_some())
    }

    pub fn admission_control(
        &mut self,
        control: &mut MemberControl,
        now: u64,
        wire: &[u8],
        send_udp: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> bool {
        self.admission
            .as_mut()
            .is_some_and(|carrier| carrier.control(now, control, wire, send_udp))
    }

    pub fn admission_receive(
        &mut self,
        control: &mut MemberControl,
        now: u64,
        input: (SocketAddrV4, &[u8]),
        send_udp: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
        send_control: impl FnOnce(&[u8]) -> bool,
    ) -> bool {
        // The join's place is its own, beside the room-route places: routes already standing keep running
        // and every path spends the same byte windows. A new join is accepted only if its peak fits beside
        // everything already accepted (Ruling 1366); this is the helper's own recheck of the creator's
        // choice, whose report can be 2 s old. Beside an outside route only when both fit; otherwise the
        // own room comes first and the outside route is given back (`admission_reclaims_outside`).
        let members = control.relay_roster().map_or(super::MAX_ROOM_MEMBERS, |roster| roster.members().len());
        let peak = self.tunnel_peak(members);
        let fits = self.fits(members, peak);
        let outside = self.current.is_some() || self.standby.is_some();
        let place_free = fits && (OUTSIDE_ROUTE_BESIDE_JOIN || !outside);
        // Only a NEW join whose returned cookie proved itself asks `begin` for the place; a Hello, a junk
        // datagram or a held join's own flight never does (admission_carrier.rs receive/begin).
        let held = self.admission.as_deref().is_some_and(|carrier| carrier.joins_held() != 0);
        let kind = Datagram::decode(input.1).map(|frame| frame.header.kind);
        // Own room first: the join would fit without the outside route this member carries. Then a Hello
        // still gets its (stateless) cookie, so the returned Hello can prove itself; `begin` turns it away
        // once, the product gives the outside route back, and the guest's next copy is taken.
        let without_outside = self.committed(members)
            .saturating_sub(usize::from(self.current.is_some()) * self.pair_peak) + peak;
        let own_room_first = !held && self.current.is_some()
            && without_outside <= super::STREAM_FORWARD_LIMIT as usize;
        let answer_hello = place_free || (own_room_first && kind == Some(Kind::Hello));
        let mut refused = false;
        let taken = self.admission.as_mut().is_some_and(|carrier| {
            carrier.receive(now, input, control, || {
                let claim = if kind == Some(Kind::Hello) { answer_hello } else { place_free };
                refused = !claim;
                claim
            }, send_udp, send_control)
        });
        if refused && kind == Some(Kind::ReturnedHello) && own_room_first {
            self.join_waits = Some(now);
        }
        taken
    }

    pub fn admission_forward(
        &mut self,
        control: &mut MemberControl,
        now: u64,
        input: (SocketAddrV4, &[u8]),
        output: &mut [u8],
        send_udp: impl FnOnce(SocketAddrV4, &[u8]) -> bool,
    ) -> Option<usize> {
        let carrier = self.admission.as_mut()?;
        (carrier.authorized(now, control) && carrier.active_route(now).is_some()).then_some(())?;
        // A datagram that finds its stream window full may spend the queued
        // allowance beyond what the queued frames will need.
        let waiting = self.forwarding.waiting();
        let reserved = self.stream_reserve(now, None);
        let carrier = self.admission.as_mut()?;
        carrier.forward(
            now,
            input,
            output,
            (&mut self.forwarding.stream.bytes, Some((&mut self.forwarding.bytes, waiting)), reserved),
            send_udp,
        )
    }

    pub fn clear_member_admission(&mut self) {
        if let Some(mut carrier) = self.admission.take() {
            carrier.revoke();
        }
    }

    pub(in crate::secure) fn admission_publications(
        &mut self,
        control: &mut MemberControl,
        now: u64,
    ) -> [Option<super::super::admission_wire::Nomination>; 2] {
        let Some(carrier) = &mut self.admission else {
            return [None; 2];
        };
        if !carrier.authorized(now, control) {
            return [None; 2];
        }
        carrier.publications(now)
    }

    pub(super) fn admission_occupied(&mut self) -> bool {
        self.admission.as_deref().is_some_and(Carrier::occupied)
    }
}
