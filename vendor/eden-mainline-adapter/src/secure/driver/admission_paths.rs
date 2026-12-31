//! Creator room-worker entry points for carried admission.
use std::{io, net::SocketAddrV4};

use super::{Entropy, EpochWindow, SecureRendezvous};
use crate::secure::{admission_tunnel::INNER_MAX, host::CarriedAttachment, member_control::MemberControl, SeatId};

impl SecureRendezvous {
    pub fn admission_nominate(
        &mut self,
        carrier: SeatId,
        control: &mut MemberControl,
        (utc, now): (u64, u64),
        out: &mut [u8],
    ) -> Option<usize> {
        if utc == 0 || self.paused || !self.admission_dispatch_allowed(now) {
            return None;
        }
        let invites = Self::host_invites(
            self.rotation.as_deref(),
            &self.current,
            self.current.epoch(),
            EpochWindow::at(utc),
            now,
        );
        self.admission_creator.as_mut()?.nominate(
            self.host.as_mut()?,
            (carrier, control),
            invites.into_iter().flatten().next()?,
            now,
            out,
        )
    }

    pub fn admission_control(
        &mut self,
        carrier: (SeatId, &mut MemberControl),
        wire: &[u8],
        (utc, now): (u64, u64),
        entropy: &mut impl Entropy,
        submit: impl FnMut(&[u8]) -> bool,
    ) -> io::Result<bool> {
        if utc == 0 || self.paused || !self.admission_dispatch_allowed(now) {
            return Ok(false);
        }
        let (Some(admission), Some(host)) = (&mut self.admission_creator, &mut self.host) else {
            return Ok(false);
        };
        let window = EpochWindow::at(utc);
        let invites = |epoch| {
            Self::host_invites(self.rotation.as_deref(), &self.current, epoch, window, now)
        };
        // A seat a volunteer's lane carries keeps its end of the session there: a resume through a
        // member takes it from that lane (the member rows do not hold it).
        let outside = &mut self.outside_creator;
        admission
            .receive(
                host,
                carrier,
                wire,
                (invites, now),
                (entropy, || self.clock.now(), |seat| outside.as_mut().and_then(|lanes| lanes.take_seat(seat))),
                submit,
            )
            .map_err(super::entropy_error)
    }

    pub fn admission_service(
        &mut self,
        carrier: (SeatId, &mut MemberControl),
        now: u64,
        submit: impl FnMut(&[u8]) -> bool,
    ) {
        let allowed = !self.paused && self.admission_dispatch_allowed(now);
        if let (Some(admission), Some(host)) = (&mut self.admission_creator, &mut self.host) {
            admission.service(host, carrier, (allowed, now), submit);
        }
    }

    pub fn next_carried_attachment(&mut self, now: u64) -> Option<CarriedAttachment> {
        let mut attachment = self
            .admission_creator
            .as_mut()?
            .next_attachment(self.host.as_mut()?, now)?;
        attachment.observed = attachment
            .observed
            .filter(|&candidate| self.permits(candidate));
        Some(attachment)
    }

    pub fn verify_carried_attach(
        &mut self,
        seat: SeatId,
        now: u64,
        proof: (&[u8; 16], &[u8], &[u8; 32]),
    ) -> bool {
        if self.paused || !self.admission_dispatch_allowed(now) {
            return false;
        }
        let (Some(admission), Some(host)) = (&mut self.admission_creator, &mut self.host) else {
            return false;
        };
        admission
            .attachment(seat)
            .is_some_and(|attachment| admission.verify_attach(host, attachment, now, proof))
    }

    pub fn commit_carried(&mut self, seat: SeatId, now: u64) -> bool {
        if self.paused || !self.admission_dispatch_allowed(now) {
            return false;
        }
        let (Some(admission), Some(host)) = (&mut self.admission_creator, &mut self.host) else {
            return false;
        };
        if !admission.commit(host, seat, now) {
            return false;
        }
        self.queued.retain(|(route, _)| !host.suppresses_ready(route.ready_hint()));
        self.candidates.retain(|candidate| !host.suppresses_ready(candidate.route.ready_hint()));
        self.certification_changed();
        true
    }

    /// A retired planned hand-over keeps the seats' existing transport until its transfer deadline: the retirement
    /// itself, the removal and the successor's lease still have to reach a carried seat, whose transport is this
    /// tunnel or a volunteer's (a direct seat's never asks the core). It admits nobody and signs nothing. The
    /// deadline is the worker's, so the worker's clock counts, whatever time the caller gives.
    pub(super) fn carried_transport_ended(&mut self, now: u64) -> bool {
        self.authority_retired && {
            let now = self.sample().max(now);
            self.retired_control_until().is_none_or(|until| now >= until)
        }
    }

    pub fn seal_carried(
        &mut self,
        seat: SeatId,
        now: u64,
        plain: &[u8],
        out: &mut [u8],
    ) -> Option<(SocketAddrV4, usize)> {
        if self.carried_transport_ended(now) {
            return None;
        }
        // §12: a seat whose path moved to its own sealed path is sent there, whatever carried it in.
        if self.host.as_ref().is_some_and(|host| host.seat_moved(seat)) {
            return self.host.as_mut()?.seal_seat(seat, plain, out);
        }
        self.admission_creator
            .as_mut()?
            .endpoint(self.host.as_mut()?, seat, now)?
            .seal(now, plain, out)
    }

    pub fn open_carried(
        &mut self,
        source: SocketAddrV4,
        now: u64,
        wire: &[u8],
        scratch: &mut [u8],
        out: &mut [u8],
    ) -> Option<(SeatId, usize)> {
        if self.carried_transport_ended(now) || scratch.len() < INNER_MAX {
            return None;
        }
        let tunnel = self.admission_creator.as_mut().zip(self.host.as_mut())
            .and_then(|(admission, host)| admission.inbound_endpoint(host, wire, now))
            .and_then(|(seat, endpoint)| Some((seat, endpoint.open(now, source, wire, scratch, out)?)));
        if let Some((seat, len)) = tunnel {
            // §12 detection: the seat's current path delivered.
            if let Some(host) = self.host.as_mut() {
                host.seat_heard(seat, now);
            }
            return Some((seat, len));
        }
        // §12: any seat's own sealed path, through the same entry. A new tuple is answered by the
        // core itself (cookie, then challenge, each no larger than what came in); only the sealed
        // echo moves the path; payload is delivered only on the seat's proven tuple.
        use super::session_paths::SeatDatagram;
        // A retired creator keeps the paths there are and takes no new one.
        if self.authority_retired && !self.host.as_ref()?.seat_path_on(source) {
            return None;
        }
        match self.host.as_mut()?.open_seat(source, now, wire, out)? {
            SeatDatagram::Opened { seat, len } => Some((seat, len)),
            SeatDatagram::Cookie { to, len } | SeatDatagram::Candidate { to, len, .. } => {
                let _ = self.dht.send_raw(to, &out[..len]);
                None
            }
            SeatDatagram::Moved { .. } => None,
        }
    }
}

impl SecureRendezvous {
    /// Synchronize authenticated nominations on the original DHT worker.
    /// On leaving the room or closing the control, withdraw these targets
    /// before servicing any more discovery.
    pub fn sync_admission_publications(
        &mut self,
        forwarding: &mut crate::secure::relay::RelayForwarder,
        control: &mut MemberControl,
        now: u64,
    ) -> bool {
        if !self.member_admission || self.host.is_some() || self.advertised {
            // A handle that may not publish any more keeps nothing staged from
            // before: the worker's targets stop and admission_publishing is false.
            self.withdraw_admission_publications();
            return false;
        }
        let candidates = forwarding
            .admission_publications(control, now)
            .map(|nomination| {
                nomination.map(|nomination| (nomination.discovery, nomination.serial))
            });
        for previous in self.admission_publications.into_iter().flatten() {
            if !candidates.contains(&Some(previous)) {
                self.dht.0.stop_target(previous.0.into(), previous.1);
            }
        }
        let mut complete = true;
        self.admission_publications = candidates.map(|entry| {
            entry.filter(|&(target, generation)| {
                if self
                    .admission_publications
                    .contains(&Some((target, generation)))
                {
                    return true;
                }
                let admitted = self.dht.0.stage_publication(target.into(), generation);
                complete &= admitted;
                admitted
            })
        });
        complete
    }

    /// Whether the last synchronization left a nomination on the DHT worker.
    /// Synchronize before reading so expired or revoked nominations are removed.
    pub fn admission_publishing(&self) -> bool {
        self.admission_publications.iter().any(Option::is_some)
    }

    /// Stop publishing this member's admission targets on the original worker.
    pub fn withdraw_admission_publications(&mut self) {
        for (target, generation) in self.admission_publications.iter_mut().filter_map(Option::take) {
            self.dht.0.stop_target(target.into(), generation);
        }
        // Ruling 1405: no nomination, no lookups of the newcomer's announce.
        self.member_knock_lookups();
    }

    /// Hand the sole socket read to the caller and keep DHT state and tokens.
    /// The caller pushes only DHT packets onto the returned ingress.
    #[cfg(not(target_os = "switch"))]
    pub(crate) fn admission_native_handoff(
        &mut self,
    ) -> io::Result<(std::net::UdpSocket, crate::IngressQueue)> {
        if !self.member_admission
            || self.host.is_some()
            || self
                .handoff
                .as_ref()
                .is_none_or(|handoff| handoff.authenticated.grant().is_none())
        {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let ingress = crate::IngressQueue::new()?;
        let queued = ingress.clone();
        let socket = self.dht.0.handoff_native_socket(|socket| {
            Box::new(crate::ingress::PushSocket {
                socket: NativeSendSocket(socket),
                ingress: queued,
            })
        })?;
        Ok((socket, ingress))
    }
}

#[cfg(not(target_os = "switch"))]
#[derive(Debug)]
struct NativeSendSocket(std::net::UdpSocket);

#[cfg(not(target_os = "switch"))]
impl crate::DatagramSocket for NativeSendSocket {
    fn local_addr(&self) -> io::Result<SocketAddrV4> {
        match self.0.local_addr()? {
            std::net::SocketAddr::V4(endpoint) => Ok(endpoint),
            std::net::SocketAddr::V6(_) => Err(io::ErrorKind::InvalidInput.into()),
        }
    }

    fn send_to(&mut self, packet: &[u8], peer: SocketAddrV4) -> io::Result<()> {
        if self.0.send_to(packet, peer)? != packet.len() {
            return Err(io::ErrorKind::WriteZero.into());
        }
        Ok(())
    }
    fn recv_from(&mut self, _: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
        Ok(None)
    }
}

use crate::secure::relay::{AllocationPool, RelayRouteDecision, RelayRouteEvidence};

struct AdmissionMarks<'a> {
    pool: &'a mut AllocationPool,
    room: [u8; 16],
    term: u64,
}

impl Drop for AdmissionMarks<'_> {
    fn drop(&mut self) {
        let _ = self.pool.set_carried_creator_members(self.room, self.term, &[]);
    }
}

impl SecureRendezvous {
    fn with_admission_routes<T>(
        &mut self, pool: &mut AllocationPool, worker_now: u64, operation: impl FnOnce(&mut AllocationPool) -> Option<T>,
    ) -> Option<T> {
        if self.authority_retired { return None; }
        let outside = self.outside_carried_members(worker_now);
        let host = self.host.as_mut()?;
        let room = host.room_id();
        let term = host.coordinator_generation();
        if !pool.matches_admission_room(room, term, host.roster_generation()?) { return None; }
        let mut members = [[0; 16]; crate::secure::roster_limits::MAX_ROOM_PEERS];
        let mut count = self.admission_creator.as_ref().map_or(0, |admission| admission.carried_members(host, worker_now, &mut members));
        for member in outside {
            if !members[..count].contains(&member) {
                *members.get_mut(count)? = member;
                count += 1;
            }
        }
        if !pool.set_carried_creator_members(room, term, &members[..count]) { return None; }
        let marked = AdmissionMarks { pool, room, term };
        operation(marked.pool)
    }

    /// Apply the normal route selector, allowing blocked fallback for each
    /// current, authenticated guest whose room transport was carried.
    /// Use the worker clock for seat liveness and the pool clock for route timing.
    pub fn admission_route_step(
        &mut self, pool: &mut AllocationPool, evidence: &RelayRouteEvidence,
        worker_now: u64, pool_now: u64,
    ) -> Option<RelayRouteDecision> {
        // §1 recovery rule (l): the creator's own tick decides a stranded pair first, at once.
        self.with_admission_routes(pool, worker_now, |pool| {
            pool.stranded_first(evidence, pool_now).or_else(|| pool.relay_route_step(evidence, pool_now))
        })
    }

    /// Revalidate carried-seat eligibility at the actual grant allocation.
    pub fn admission_allocate_route(
        &mut self, pool: &mut AllocationPool, evidence: &RelayRouteEvidence,
        decision: RelayRouteDecision, worker_now: u64, pool_now: u64, entropy: &mut impl Entropy,
    ) -> Option<u8> {
        self.with_admission_routes(pool, worker_now, |pool| {
            pool.allocate_room_route(evidence, decision, pool_now, entropy)
        })
    }
}
