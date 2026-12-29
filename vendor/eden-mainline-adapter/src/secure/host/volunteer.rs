//! An authenticated volunteer ticket is not a member seat.
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(in crate::secure) struct OutsideVisit {
    pub endpoint: SocketAddrV4,
    pub term: u64,
    pub ticket: u64,
    pub route: [u8; 16],
}

#[derive(Clone, Copy)]
pub struct OutsideAttachment {
    pub seat: SeatId,
    pub(in crate::secure) visit: OutsideVisit,
    pub observed: Option<SocketAddrV4>,
    pub until_ms: u64,
}

pub(in crate::secure) struct OutsideDecision {
    pub decision: [u8; GRANT_BYTES],
    pub exporter: Zeroizing<[u8; 32]>,
    pub attachment: Option<OutsideAttachment>,
}

impl Host {
    fn outside_live(&self, visit: OutsideVisit) -> bool {
        self.persistent()
            && self.member_admission
            && visit.term == self.coordinator_generation
            && visit.ticket != 0
            && visit.route != [0; 16]
    }

    pub(super) fn outside_cookie(
        &self,
        visit: OutsideVisit,
        context: Context,
        serial: u64,
        slot: u64,
    ) -> Option<Cookie> {
        self.outside_live(visit).then_some(())?;
        let mut mac = Hmac::<Sha256>::new_from_slice(&self.cookie_key[..])
            .expect("HMAC permits any key length");
        mac.update(b"EDP3 outside invite reachability");
        mac.update(&self.room_id);
        mac.update(&visit.term.to_be_bytes());
        mac.update(&visit.ticket.to_be_bytes());
        mac.update(&visit.route);
        let scoped_key = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));
        Some(cookie(&scoped_key, visit.endpoint, context, serial, slot))
    }

    /// The caller has already opened the flight using the live ticket.
    pub(in crate::secure) fn receive_outside<const INVITES: usize>(
        &mut self,
        (visit, observed): (OutsideVisit, Option<SocketAddrV4>),
        bytes: &[u8],
        invites: [Option<Invite<'_>>; INVITES],
        now: u64,
        entropy: &mut impl Entropy,
        clock: impl FnOnce() -> u64,
    ) -> Result<Option<Packet>, HandshakeError> {
        if !self.outside_live(visit)
            || !Frame::parse(bytes).is_some_and(|frame| {
                frame.context.guest == visit.route
                    && frame.context.guest_offer & super::super::wire::MEMBER_ADMISSION != 0
                    && (observed.is_none() || frame.kind == Message::GuestConfirm)
            })
        {
            return Ok(None);
        }
        self.receive_from(
            (VisitPeer::Outside(visit), observed),
            bytes,
            invites,
            now,
            entropy,
            clock,
        )
    }

    pub(in crate::secure) fn outside_won_elsewhere(&self, visit: OutsideVisit) -> bool {
        let group = super::super::wire::join_group(visit.route);
        self.completed.iter().any(|done| {
            done.seat.is_some()
                && done.id.peer != VisitPeer::Outside(visit)
                && super::super::wire::join_group(done.id.context.guest) == group
        })
    }

    pub(in crate::secure) fn outside_decision(
        &mut self,
        visit: OutsideVisit,
        response: &Packet,
    ) -> Option<OutsideDecision> {
        self.outside_live(visit).then_some(())?;
        let done = self.completed.iter_mut().find(|done| {
            done.id.peer == VisitPeer::Outside(visit) && done.replay.response == *response
        })?;
        let decision = done.decision?;
        let exporter = done.key.take()?;
        let attach = done.seat.map(|seat| OutsideAttachment {
            seat,
            visit,
            observed: done.observed.map(|hint| hint.endpoint),
            until_ms: done.replay.until_ms,
        });
        Some(OutsideDecision {
            decision,
            exporter,
            attachment: attach,
        })
    }

    pub(in crate::secure) fn verify_outside_attach(
        &mut self,
        attachment: OutsideAttachment,
        now: u64,
        challenge: &[u8; 16],
        fields: &[u8],
        proof: &[u8; 32],
    ) -> bool {
        self.outside_live(attachment.visit)
            && self
                .verify_attach_from(
                    attachment.seat,
                    VisitPeer::Outside(attachment.visit),
                    now,
                    challenge,
                    (fields, 0),
                    proof,
                )
                .is_some()
    }

    pub(in crate::secure) fn revoke_outside(&mut self, visit: OutsideVisit) {
        self.cancel_visits(|peer| peer == VisitPeer::Outside(visit));
    }
}
