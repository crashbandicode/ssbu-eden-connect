//! One admission place on the forwarder's existing transport allowance.
use super::{super::admission_carrier::Carrier, Entropy, MemberControl, RelayForwarder};
use std::{io, net::SocketAddrV4};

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
        let place_free = self.current.is_none()
            && self.standby.is_none()
            && self.room_routes.iter().all(Option::is_none);
        self.admission.as_mut().is_some_and(|carrier| {
            carrier.receive(now, input, control, || place_free, send_udp, send_control)
        })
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
        carrier.forward(
            now,
            input,
            output,
            (&mut self.forwarding.stream.bytes, Some((&mut self.forwarding.bytes, waiting))),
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
