//! Integrate volunteer admission on the existing worker and admission clocks.
use std::{io, net::SocketAddrV4};

use zeroize::Zeroizing;

pub use super::volunteer_worker::VolunteerActivity;
use super::{
    super::{
        SeatId,
        admission_tunnel::INNER_MAX,
        admission_wire::{Flight, FlightDirection},
        host::OutsideAttachment,
        relay::RelayForwarder,
        volunteer_creator::VolunteerCreator,
        volunteer_ticket::{CONTROL_BODY_MAX, Kind, READINESS_MS, is_ticket_wire, readiness_id, wanted_id},
    },
    CANDIDATES, Entropy, EpochWindow, JOIN_WINDOW_MS, RendezvousEvent, SecureRendezvous, Side,
    admission_guest::Outcome,
    volunteer_discovery::{CreatorDiscovery, Invitation, Target, choose, directory},
    volunteer_guest::Visit,
    volunteer_join::{Action, Join, Path, Reply},
    volunteer_worker::Volunteering,
};
use crate::{Rendezvous, room::public};

#[derive(Default)]
pub(super) struct OutsideJoin {
    schedule: Join,
    had_progress: bool,
    issued: bool,
    targets: [Option<(Target, u64)>; 2],
    hint: Option<(SocketAddrV4, [u8; 20], u64)>,
    visit: Option<Box<Visit>>,
    /// R1366 row 6: volunteers this newcomer already visited without an answer; it does not ask them again.
    passed: Vec<SocketAddrV4>,
    /// Ruling 1385: the public volunteer directory, looked up beside the room's readiness, and the volunteers it named.
    directory: [Option<Target>; CANDIDATES],
    /// Rig co14n: directory ordinals already looked up (stopped once finished, so they free their lookup place).
    directory_done: [bool; CANDIDATES],
    /// Rig co14n: directory rounds that ended with no volunteer found.
    directory_rounds: u8,
    own: Vec<SocketAddrV4>,
    /// Rig co14n: every volunteer the readiness lookup named, with its id and epoch, so passing one moves on to the
    /// next (and then to an own pick) at once, without a fresh lookup; and whether a readiness lookup has finished.
    named: Vec<(SocketAddrV4, [u8; 20], u64)>,
    readiness_done: bool,
}

impl OutsideJoin {
    /// A volunteer was found but not yet visited.
    #[cfg(test)]
    pub(super) fn hint_waiting(&self) -> bool {
        self.hint.is_some() && !self.issued
    }

    /// The volunteer stage has begun and is not finished.
    #[cfg(test)]
    pub(super) fn stage_active(&self) -> bool {
        self.schedule.active()
    }

    fn stop(&mut self, dht: &mut Rendezvous) {
        for (target, _) in self.targets.iter_mut().filter_map(Option::take) {
            target.stop(dht);
        }
        for target in self.directory.iter_mut().filter_map(Option::take) {
            target.stop(dht);
        }
        self.visit = None;
        self.hint = None;
    }

    fn lookup(
        &mut self,
        dht: &mut Rendezvous,
        epochs: [Option<([u8; 20], u64)>; 2],
        generation: u64,
    ) {
        let next = epochs.map(|item| item.map(|(id, epoch)| (Target::new(id, generation), epoch)));
        for (target, epoch) in self.targets.into_iter().flatten() {
            if !next.contains(&Some((target, epoch))) {
                target.stop(dht);
            }
        }
        self.targets = next;
        for (target, _) in next.into_iter().flatten() {
            target.start(dht, false);
        }
    }

    fn record(&mut self, event: &RendezvousEvent, allow: impl Fn(SocketAddrV4) -> bool) {
        if self.directory.iter().flatten().any(|target| target.matches(event)) {
            for peer in event.values.iter().copied().filter(|&peer| allow(peer)) {
                if !self.own.contains(&peer) && self.own.len() < super::MAX_ROOM_PEERS {
                    self.own.push(peer);
                }
            }
            return;
        }
        if self.hint.is_some() || self.issued {
            return;
        }
        let Some((target, epoch)) = self
            .targets
            .into_iter()
            .flatten()
            .find(|(target, _)| target.matches(event))
        else {
            return;
        };
        for peer in event.values.iter().copied().filter(|&peer| allow(peer)) {
            if !self.named.iter().any(|(named, ..)| *named == peer) && self.named.len() < super::MAX_ROOM_PEERS {
                self.named.push((peer, target.id, epoch));
            }
        }
        let passed = &self.passed;
        self.hint = event
            .values
            .iter()
            .copied()
            .find(|&peer| allow(peer) && !passed.contains(&peer))
            .map(|peer| (peer, target.id, epoch));
    }
}

/// Rig co14: idle lanes the creator keeps registered, each with a different volunteer.
const IDLE_LANES: usize = 2;

/// R1366 row 6: one outside visit per newcomer, not per room. Each lane has its own volunteer ticket and tunnel, so
/// one volunteer still carries at most one route (row 9) and every proof stays bound to its own ticket. A new lane
/// opens while every lane is busy, or while fewer than `IDLE_LANES` wait idle and each lane holds its ticket (rig
/// co14), and the room is open (the room limit bounds them).
pub(super) struct OutsideCreator {
    lanes: Vec<Lane>,
    /// Ruling 1385: the lookup of this room's wanted id, and the volunteers it found (at most CANDIDATES).
    wanted: Option<Target>,
    asked: Vec<SocketAddrV4>,
}

struct Lane {
    discovery: CreatorDiscovery,
    tunnel: VolunteerCreator,
    /// Ruling 1385: a lane for a volunteer a newcomer asked, beside the idle ones: given up at this time unless a
    /// visit has started through it.
    asked_until: Option<u64>,
}

impl Lane {
    fn new(now: u64) -> Self {
        Self {
            discovery: CreatorDiscovery::new(now),
            tunnel: VolunteerCreator::default(),
            asked_until: None,
        }
    }

    fn asked(now: u64, peer: SocketAddrV4) -> Self {
        let mut lane = Self::new(now);
        lane.discovery.asked = Some(peer);
        lane.asked_until = Some(now.saturating_add(READINESS_MS));
        lane
    }

    /// Carries a newcomer's route, or a visit through this lane's ticket is still completing.
    fn busy(&mut self, host: &mut super::Host, now: u64) -> bool {
        self.tunnel.carried_member(host, now).is_some() || self.tunnel.control_deadline(host, now).is_some()
    }

    fn stop(&mut self, host: Option<&mut super::Host>, dht: &mut Rendezvous, now: u64) {
        if let Some(host) = host {
            let peer = self.discovery.ticket.as_ref().map(|ticket| ticket.peer());
            self.tunnel
                .cancel(host, self.discovery.ticket.as_mut(), now, |packet| {
                    peer.is_some_and(|peer| dht.send_raw(peer, packet).is_ok())
                });
        }
        self.discovery.stop(dht, now);
    }
}

impl OutsideCreator {
    fn new(now: u64) -> Self {
        Self {
            lanes: vec![Lane::new(now)],
            wanted: None,
            asked: Vec::new(),
        }
    }

    /// DESIGN-paths §4a: `seat`'s end of the session leaves the volunteer lane that carries it for a
    /// member's lane (its resume came over that member); the lane's visit then closes as usual.
    pub(super) fn take_seat(
        &mut self,
        seat: super::super::SeatId,
    ) -> Option<super::super::admission_creator::MovedEndpoint> {
        self.lanes.iter_mut().find_map(|lane| lane.tunnel.take_seat(seat))
    }

    /// The volunteers the lanes hold or are registering with: a new lane never registers with one of them.
    fn held(&self) -> Vec<SocketAddrV4> {
        self.lanes.iter().filter_map(|lane| lane.discovery.volunteer()).collect()
    }
}

impl SecureRendezvous {
    /// Enable the outside client and host transport hooks before the first tick.
    /// This does not offer a volunteering place.
    pub fn enable_volunteer_admission(&mut self, enabled: bool) -> bool {
        if self.ticked || self.volunteer_only || enabled && !self.member_admission {
            return false;
        }
        self.outside_guest = (enabled && matches!(self.side, Side::Guest)).then(Box::default);
        self.outside_creator =
            (enabled && self.host.is_some()).then(|| Box::new(OutsideCreator::new(self.monotonic)));
        true
    }

    /// Apply consent, local eligibility and the existing refresh opportunity.
    pub fn volunteer_service(
        &mut self,
        now: u64,
        activity: VolunteerActivity,
        entropy: &mut impl Entropy,
    ) -> io::Result<()> {
        // The worker's own clock can be a little ahead of the time the caller
        // read before its tick. The carrier treats time that goes back as a
        // restart and revokes itself for good, so it never sees one.
        let now = now.max(self.monotonic);
        self.volunteer_refresh |= activity.refresh;
        if !activity.opted_in {
            self.stop_volunteering();
            return Ok(());
        }
        if self.volunteering.is_none() {
            let generation = self
                .volunteer_generation
                .checked_add(1)
                .ok_or(io::ErrorKind::InvalidData)?;
            match Volunteering::new(now, generation, entropy) {
                Ok(worker) => {
                    self.volunteering = Some(Box::new(worker));
                    self.volunteer_generation = generation;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return Ok(()),
                Err(error) => return Err(error),
            }
        }
        if let Some(worker) = &mut self.volunteering {
            worker.service(&mut self.dht, now, activity);
        }
        Ok(())
    }

    pub(super) fn stop_volunteering(&mut self) {
        if let Some(mut worker) = self.volunteering.take() {
            worker.stop(&mut self.dht);
            let counts = worker.counts();
            self.volunteer_counts.0 = self.volunteer_counts.0.saturating_add(counts.busy);
            self.volunteer_counts.1 = self
                .volunteer_counts
                .1
                .saturating_add(counts.unused_tickets);
        }
    }

    pub fn volunteer_counts(&self) -> (u64, u64) {
        let mut counts = self.volunteer_counts;
        if let Some(worker) = &self.volunteering {
            let live = worker.counts();
            counts.0 = counts.0.saturating_add(live.busy);
            counts.1 = counts.1.saturating_add(live.unused_tickets);
        }
        counts
    }

    pub fn volunteer_forward(
        &mut self,
        relay: &mut RelayForwarder,
        now: u64,
        input: (SocketAddrV4, &[u8]),
        output: &mut [u8],
        send_udp: impl FnMut(SocketAddrV4, &[u8]) -> bool,
    ) -> Option<usize> {
        let now = now.max(self.monotonic);
        self.volunteering
            .as_mut()?
            .forward(relay, now, input, output, send_udp)
    }

    pub(super) fn outside_targets(&mut self, event: &RendezvousEvent) {
        let own = self.bound();
        let observed = self.observed;
        let allow = |peer: SocketAddrV4| {
            peer != own
                && Some(peer) != observed
                && (public(peer) || own.ip().is_loopback() && peer.ip().is_loopback())
        };
        if let Some(state) = &mut self.outside_creator {
            let held = state.held();
            if state.wanted.is_some_and(|target| target.matches(event)) {
                for peer in event.values.iter().copied().filter(|&peer| allow(peer) && !held.contains(&peer)) {
                    if !state.asked.contains(&peer) && state.asked.len() < CANDIDATES {
                        state.asked.push(peer);
                    }
                }
            }
            for lane in &mut state.lanes {
                lane.discovery.record(event, |peer| allow(peer) && !held.contains(&peer));
            }
        }
        if let Some(guest) = &mut self.outside_guest {
            guest.record(event, allow);
        }
    }

    pub(super) fn outside_incoming(
        &mut self,
        now: u64,
        window: EpochWindow,
        source: SocketAddrV4,
        wire: &[u8],
        entropy: &mut impl Entropy,
    ) -> io::Result<bool> {
        if self.outside_creator.is_none()
            && self.outside_guest.is_none()
            && self.volunteering.is_none()
            && self.seat_resume.is_none()
        {
            return Ok(false);
        }
        let own = self.bound();
        if source == own || !(public(source) || own.ip().is_loopback() && source.ip().is_loopback())
        {
            return Ok(false);
        }
        if is_ticket_wire(wire) {
            if self.creator_ticket(now, window, source, wire, entropy)? {
                return Ok(true);
            }
            if let Some(worker) = &mut self.volunteering {
                worker.control(&mut self.dht, now, source, wire, entropy)?;
            }
            return Ok(true);
        }
        if !wire.starts_with(b"EDRA") {
            return Ok(false);
        }
        // DESIGN-paths §4a: a volunteer's cookie for this seat's resume flight.
        if self.resume_cookie(source, wire) {
            return Ok(true);
        }
        if self
            .outside_guest
            .as_ref()
            .and_then(|join| join.visit.as_ref())
            .is_some_and(|visit| visit.matches(source, wire))
        {
            self.outside_guest_reply(now, window, wire, entropy);
            return Ok(true);
        }
        if let Some(worker) = &mut self.volunteering {
            return Ok(worker.guest(&mut self.dht, now, source, wire));
        }
        Ok(false)
    }
}

impl SecureRendezvous {
    pub(super) fn outside_probe(
        &mut self,
        now: u64,
        window: EpochWindow,
        entropy: &mut impl Entropy,
    ) -> io::Result<()> {
        let offer = self.optional_offer();
        // R1366 row 7: the members the creator named are all known only once their lookup has finished.
        let members_known = !self.member_admission
            || self.dht.0.lookup_finished(self.current.member_admission_id().into(), self.generation)
                && self.guest_edge.as_ref().is_none_or(|edge| {
                    self.dht.0.lookup_finished(edge.keys.member_admission_id().into(), edge.generation)
                });
        // Ruling 1385: only a newcomer that has seen the room's own record asks a volunteer of its own (a mistyped code
        // never makes a volunteer announce anything).
        let room_seen = self.progress.peer_record_seen;
        let Some(outside) = &mut self.outside_guest else {
            return Ok(());
        };
        // Ruling 1385, rig co14n: once the room's own record was seen (so a mistyped code asks no directory), the
        // directory is looked up beside the join, in free lookup places only: the join's own lookups came first, and
        // two places stay free for the room's readiness lookups (current and edge). An ordinal counts only when the DHT
        // took it; a finished one is stopped to free its place; once all are done with no volunteer found, again.
        // Only after the join's own lookups, which have the DHT's query credit first: the room's record seen and the room's
        // readiness lookup finished (the volunteers it named are then visited without any lookup).
        // Rig co14n: the room's readiness lookup counts as done once it named a volunteer or finished; a later refresh
        // never takes that back. (It starts with the volunteer stage, R1366 row 7: no volunteer lookup before.)
        if !outside.named.is_empty()
            || outside.targets.iter().flatten().next().is_some()
                && outside.targets.iter().flatten().all(|(target, _)| target.complete(&self.dht))
        {
            outside.readiness_done = true;
        }
        let directory_now = room_seen && outside.readiness_done;
        if directory_now && outside.own.is_empty() && outside.directory_done.iter().all(|&done| done) {
            outside.directory_done = [false; CANDIDATES];
            outside.directory_rounds = outside.directory_rounds.saturating_add(1);
        }
        for ordinal in (0..CANDIDATES).filter(|_| directory_now) {
            match outside.directory[ordinal] {
                Some(target) if target.complete(&self.dht) => {
                    target.stop(&mut self.dht);
                    outside.directory[ordinal] = None;
                    outside.directory_done[ordinal] = true;
                }
                None if !outside.directory_done[ordinal] => {
                    let target = Target::new(directory(ordinal as u8), self.generation);
                    if target.start(&mut self.dht, false) {
                        outside.directory[ordinal] = Some(target);
                    }
                }
                _ => {}
            }
        }
        let progress = self
            .candidates
            .iter()
            .filter_map(|c| c.guest.as_ref())
            .any(|g| g.verified_session_key(now).is_some())
            || self
                .admission_visit
                .as_ref()
                .is_some_and(|visit| visit.reply_in_progress(now));
        let reply = if progress {
            Reply::Progress
        } else if outside.had_progress {
            Reply::RetryableFailure
        } else {
            Reply::None
        };
        outside.had_progress = progress;
        // R1366 row 7: the volunteer stage starts on evidence that nothing inside the room can still help: the creator
        // and every nominated member had a Hello at least the schedule's third step old with no answer (a member's
        // begin refusal, row 3, will count the same). A path still answering, a named member not yet visited, a
        // queued candidate or an unfinished member lookup holds it. The 6 s point stays only as the latest start.
        let tried = self
            .candidates
            .iter()
            .filter_map(|c| c.guest.as_ref())
            .map(|guest| guest.hello_unanswered(now))
            .chain(
                self.admission_visit
                    .as_ref()
                    .map(|visit| visit.members_unanswered(now)),
            );
        let mut evidence = tried
            .clone()
            .chain(
                (!self.admission_hints.is_empty() && !self.admission_tried).then_some(false),
            )
            .chain(self.queued.front().map(|_| false))
            .chain(std::iter::once(members_known));
        let complete = tried.count() != 0 && evidence.all(|done| done);
        if outside.schedule.poll(self.started, now, [complete], reply) == Action::Cancel {
            outside.stop(&mut self.dht);
        }
        if !outside.schedule.active() {
            return Ok(());
        }
        if outside
            .visit
            .as_ref()
            .is_some_and(|visit| visit.expired(now) || !window.accepts(visit.epoch))
        {
            outside.stop(&mut self.dht);
        }
        // R1366 row 6: a volunteer that leaves the Hello unanswered may already carry another newcomer (one route per
        // volunteer, row 9). Pass on to the next one the readiness lookup names, one visit at a time; never back.
        if let Some(peer) = outside
            .visit
            .as_ref()
            .filter(|visit| visit.hello_unanswered(now))
            .map(|visit| visit.peer)
        {
            if outside.passed.len() < super::MAX_ROOM_PEERS {
                outside.passed.push(peer);
                outside.visit = None;
                outside.issued = false;
            }
        }
        // The same evidence rule as for the member visit: a direct attempt unanswered for `UNANSWERED_AFTER_MS`
        // holds no place (it stays, and a late answer still wins).
        let live = self.candidates.iter()
            .filter(|candidate| !candidate.guest.as_ref().is_some_and(|guest| guest.hello_unanswered(now)))
            .count();
        // Ruling 1385: the room's readiness lookup came back naming no volunteer this newcomer has not passed: it asks one
        // of its own from the directory (chosen at random, never one it passed), which then announces itself for the room.
        // Rig co14n: the next volunteer the readiness lookup already named, at once.
        if outside.hint.is_none() && outside.visit.is_none() && !outside.issued {
            outside.hint = outside.named.iter().copied().find(|(peer, ..)| !outside.passed.contains(peer));
        }
        let room = outside.named.first().map(|&(_, id, epoch)| (id, epoch))
            .or_else(|| outside.targets.iter().flatten().next().map(|(target, epoch)| (target.id, *epoch)));
        if room_seen
            && outside.hint.is_none()
            && outside.visit.is_none()
            && !outside.issued
            && outside.readiness_done
        {
            let free = outside.own.iter().copied().filter(|peer| !outside.passed.contains(peer)).collect::<Vec<_>>();
            if let (false, Some((id, epoch))) = (free.is_empty(), room) {
                match choose(entropy, free.len()) {
                    Ok(index) => outside.hint = Some((free[index], id, epoch)),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => return Err(error),
                }
            }
        }
        if !outside.issued
            && live + usize::from(self.admission_visit.is_some()) < CANDIDATES
        {
            if let Some((peer, id, epoch)) = outside.hint {
                let keys = if self.current.epoch() == epoch {
                    Some(&self.current)
                } else {
                    self.guest_edge
                        .as_ref()
                        .map(|edge| &edge.keys)
                        .filter(|keys| keys.epoch() == epoch)
                };
                if let Some(keys) = keys.filter(|keys| window.accepts(keys.epoch())) {
                    outside.visit = Some(Box::new(Visit::new(
                        peer,
                        keys,
                        id,
                        self.join_group,
                        now,
                        entropy,
                        offer,
                    )?));
                    outside.hint = None;
                    outside.issued = true;
                    for (target, _) in outside.targets.iter_mut().filter_map(Option::take) {
                        target.stop(&mut self.dht);
                    }
                } else {
                    outside.hint = None;
                }
            }
        }
        // Rig co14n: once the readiness lookup is done and every volunteer it named is passed, the own pick comes first: no
        // fresh readiness lookup stands in front of it (its places stay free for the directory) while an own volunteer
        // is left to ask or the directory round is still open.
        let own_open = outside.readiness_done
            && (outside.own.iter().any(|peer| !outside.passed.contains(peer))
                || outside.directory_rounds == 0 && !outside.directory_done.iter().all(|&done| done));
        if own_open && outside.hint.is_none() && outside.visit.is_none() {
            for (target, _) in outside.targets.iter_mut().filter_map(Option::take) {
                target.stop(&mut self.dht);
            }
        }
        if !outside.issued && !own_open {
            let readiness = |keys: &super::EpochSecret| {
                window
                    .accepts(keys.epoch())
                    .then(|| (readiness_id(keys.volunteer_readiness_seed()), keys.epoch()))
            };
            let targets = [
                readiness(&self.current),
                self.guest_edge
                    .as_ref()
                    .and_then(|edge| readiness(&edge.keys)),
            ];
            // Rig co13: with no volunteer to visit (none named yet, or only ones it passed), a finished readiness
            // lookup starts again, so a volunteer the creator registers later (its next lane) is found. One
            // lookup at a time; it restarts only after the previous one has finished.
            if outside.hint.is_none()
                && outside.targets.iter().flatten().next().is_some()
                && outside
                    .targets
                    .iter()
                    .flatten()
                    .all(|(target, _)| target.complete(&self.dht))
            {
                for (target, _) in outside.targets.iter_mut().filter_map(Option::take) {
                    target.stop(&mut self.dht);
                }
            }
            outside.lookup(&mut self.dht, targets, self.generation);
        }
        if let Some(visit) = &mut outside.visit {
            visit.send(&mut self.dht, now);
        }
        Ok(())
    }

    fn outside_guest_reply(
        &mut self,
        now: u64,
        window: EpochWindow,
        wire: &[u8],
        entropy: &mut impl Entropy,
    ) {
        if now.saturating_sub(self.started) >= JOIN_WINDOW_MS {
            return;
        }
        let Some(join) = &mut self.outside_guest else {
            return;
        };
        let Some(visit) = &mut join.visit else {
            return;
        };
        if !window.accepts(visit.epoch) {
            return;
        }
        let keys = if self.current.epoch() == visit.epoch {
            &self.current
        } else {
            let Some(edge) = self
                .guest_edge
                .as_ref()
                .filter(|edge| edge.keys.epoch() == visit.epoch)
            else {
                return;
            };
            &edge.keys
        };
        match visit.receive(wire, keys, now, entropy) {
            Outcome::Pending => {}
            Outcome::Full => {
                self.guest_full = true;
                self.retire();
            }
            Outcome::Admitted(mut authenticated) => {
                if join
                    .schedule
                    .poll(self.started, now, [], Reply::OutsideConfirmed)
                    != Action::Accept
                {
                    return;
                }
                self.observer.push(super::mark::CONFIRMED, now);
                self.give_creator_room(&mut authenticated);
                self.handoff = Some(super::Handoff {
                    authenticated: *authenticated,
                    final_reply: None,
                });
                self.retire();
            }
        }
    }

    pub(super) fn stop_outside_guest(&mut self, now: u64) {
        let Some(outside) = &mut self.outside_guest else {
            return;
        };
        let reply = if self.guest_full {
            Reply::FinalRefusal
        } else if self
            .handoff
            .as_ref()
            .is_some_and(|handoff| handoff.authenticated.admission_tunneled())
        {
            Reply::Preferred(Path::Member)
        } else {
            Reply::Preferred(Path::Direct)
        };
        let _ = outside.schedule.poll(self.started, now, [], reply);
        outside.stop(&mut self.dht);
    }

    pub(super) fn outside_slot(&self) -> usize {
        usize::from(
            self.outside_guest
                .as_ref()
                .is_some_and(|join| join.visit.is_some()),
        )
    }

    /// The outside join's state, for test diagnostics.
    #[cfg(test)]
    pub(super) fn outside_view(&self) -> String {
        self.outside_guest.as_ref().map_or_else(String::new, |join| {
            format!(
                "stage {} issued {} visit {:?} hint {:?} named {} passed {} own {} done {} room_seen {} targets {} dir {} dir_done {}",
                join.schedule.active(), join.issued, join.visit.as_ref().map(|visit| visit.peer),
                join.hint.map(|(peer, ..)| peer), join.named.len(), join.passed.len(), join.own.len(),
                join.readiness_done, self.progress.peer_record_seen, join.targets.iter().flatten().count(),
                join.directory.iter().flatten().count(), join.directory_done.iter().filter(|&&done| done).count(),
            )
        })
    }
}

impl SecureRendezvous {
    pub(super) fn stop_outside_creator(&mut self) {
        if let Some(mut state) = self.outside_creator.take() {
            let now = self.monotonic;
            for lane in &mut state.lanes {
                lane.stop(self.host.as_mut(), &mut self.dht, now);
            }
            if let Some(target) = state.wanted.take() {
                target.stop(&mut self.dht);
            }
        }
    }

    pub(super) fn outside_service(
        &mut self,
        now: u64,
        window: EpochWindow,
        dispatch: bool,
        entropy: &mut impl Entropy,
    ) -> io::Result<()> {
        let opportunity = std::mem::take(&mut self.volunteer_refresh);
        if self.authority_retired {
            self.stop_outside_creator();
            return Ok(());
        }
        let (Some(state), Some(host)) = (&mut self.outside_creator, &mut self.host) else {
            return Ok(());
        };
        let allowed = dispatch && !self.paused && self.waiting_eligible && self.advertised;
        let availability = host.tick(now);
        let room_open = availability == super::Availability::Open;
        // Ruling b': a full room keeps its lanes registered for its seated members' resumes only.
        let full = availability == super::Availability::Full;
        // R1366 row 6: a newcomer may come through a volunteer while a member carries another one, and while another
        // lane carries or completes its own visit. Open one more lane when every lane is busy and the room is open,
        // within the room's other seats.
        let others = host
            .occupancy(now)
            .map_or(0, |counts| usize::from(counts.capacity).saturating_sub(1));
        // Ruling 1385: a lane for an asked volunteer becomes an ordinary lane once a visit starts through it; one through
        // which none started is given up at the end of its readiness period (one false announcer holds nothing longer).
        let mut index = state.lanes.len();
        while index > 0 {
            index -= 1;
            if state.lanes[index].busy(host, now) {
                state.lanes[index].asked_until = None;
            } else if state.lanes[index].asked_until.is_some_and(|until| now >= until) {
                let mut lane = state.lanes.remove(index);
                lane.stop(Some(&mut *host), &mut self.dht, now);
            }
        }
        let busy = state
            .lanes
            .iter_mut()
            .map(|lane| lane.busy(host, now))
            .collect::<Vec<_>>();
        // Rig co14: up to IDLE_LANES idle lanes, each on its own volunteer, so a newcomer that cannot reach one
        // volunteer finds the room through another. A further idle lane opens only once every lane holds its ticket
        // (`held` then keeps its volunteer apart). Lanes for asked volunteers stand beside these and are not counted.
        let ordinary = |index: usize| state.lanes[index].asked_until.is_none();
        let idle = (0..busy.len()).filter(|&index| !busy[index] && ordinary(index)).count();
        let ticketed = (0..busy.len()).filter(|&index| ordinary(index)).all(|index| state.lanes[index].discovery.ticket.is_some());
        if allowed && (room_open || full) && (idle == 0 || idle < IDLE_LANES && ticketed) && state.lanes.len() < others {
            state.lanes.push(Lane::new(now));
        } else if idle > IDLE_LANES {
            let mut idle_lanes = (0..busy.len()).filter(|&index| !busy[index] && ordinary(index)).collect::<Vec<_>>();
            // The ones holding a ticket first; stable, so the oldest of each kind stays.
            idle_lanes.sort_by_key(|&index| state.lanes[index].discovery.ticket.is_none());
            let keep = &idle_lanes[..IDLE_LANES];
            let mut index = busy.len();
            while index > 0 {
                index -= 1;
                if !busy[index] && !keep.contains(&index) {
                    let mut lane = state.lanes.remove(index);
                    lane.stop(Some(&mut *host), &mut self.dht, now);
                }
            }
        }
        // Ruling 1385: look up this room's wanted id while the room is open (the same restart-after-finish rule as the
        // newcomer's readiness lookup), and give a volunteer that announced itself there its own lane, chosen at random
        // among those found, within the room's other seats. If the ceiling is reached it is not used.
        let wanted = Target::new(wanted_id(readiness_id(self.current.volunteer_readiness_seed())), self.generation);
        if allowed && room_open {
            match state.wanted {
                Some(target) if target == wanted => {
                    if target.complete(&self.dht) {
                        target.stop(&mut self.dht);
                        target.start(&mut self.dht, false);
                    }
                }
                _ => {
                    if let Some(old) = state.wanted.replace(wanted) {
                        old.stop(&mut self.dht);
                    }
                    state.asked.clear();
                    wanted.start(&mut self.dht, false);
                }
            }
            let held = state.held();
            state.asked.retain(|peer| !held.contains(peer));
            if !state.asked.is_empty() && state.lanes.len() < others {
                match super::volunteer_discovery::choose(entropy, state.asked.len()) {
                    Ok(index) => {
                        let peer = state.asked.swap_remove(index);
                        state.lanes.push(Lane::asked(now, peer));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => return Err(error),
                }
            }
        } else if let Some(old) = state.wanted.take() {
            old.stop(&mut self.dht);
            state.asked.clear();
        }
        let invite = if allowed && room_open {
            Self::host_invites(
                self.rotation.as_deref(),
                &self.current,
                self.current.epoch(),
                window,
                now,
            )[0]
            .map(|invite| Invitation {
                serial: invite.serial,
                epoch: invite.keys.epoch(),
                term: host.coordinator_generation(),
                seed: invite.keys.volunteer_readiness_seed(),
                until: invite.until,
            })
        } else {
            None
        };
        let mut holders = state.lanes.iter().map(|lane| lane.discovery.volunteer()).collect::<Vec<_>>();
        for (index, lane) in state.lanes.iter_mut().enumerate() {
            let others = holders.iter().enumerate()
                .filter_map(|(other, holder)| holder.filter(|_| other != index))
                .collect::<Vec<_>>();
            let active = lane.tunnel.carried_member(host, now).is_some();
            let invitable = !active && allowed;
            let open = invitable && room_open;
            // R1363 (rig rc-v8): a join through the volunteer that takes the room's last seat closes the invitation
            // before its own visit has completed. Like the member way, that visit keeps its nomination until it ends
            // or its route attaches; nothing new is published meanwhile. A pause or close still withdraws at once.
            let hold = invitable && !open && lane.tunnel.control_deadline(host, now).is_some();
            let invite = invite.filter(|_| open);
            let keep = invitable && full && !hold;
            let peer = lane.discovery.ticket.as_ref().map(|ticket| ticket.peer());
            lane.tunnel.service(
                host,
                lane.discovery.ticket.as_mut(),
                (allowed, now),
                |packet| peer.is_some_and(|peer| self.dht.send_raw(peer, packet).is_ok()),
            );
            let keep_ticket = lane
                .tunnel
                .control_deadline(host, now)
                .is_some_and(|deadline| {
                    lane.discovery
                        .ticket
                        .as_mut()
                        .is_some_and(|ticket| ticket.keep_route_until(now, Some(deadline)))
                });
            lane.discovery.service(
                &mut self.dht,
                now,
                (invite, hold, keep),
                active || keep_ticket,
                (opportunity, &others),
                entropy,
            )?;
            // A registration this lane started now holds its volunteer for the lanes after it in this pass.
            holders[index] = lane.discovery.volunteer();
        }
        // Ruling b': the lanes a seated member may resume through. A lane that carries someone (its volunteer
        // takes one route) is not one; a registration counts once its volunteer has acknowledged it.
        let lanes = super::super::member_control::ResumeLanes::new(state.lanes.iter_mut().filter_map(|lane| {
            if lane.tunnel.carried_member(host, now).is_some() {
                return None;
            }
            let discovery = &lane.discovery;
            let ticket = discovery.ticket.as_ref().filter(|ticket| ticket.live(now))?;
            (discovery.kept || discovery.nomination.is_some()).then(|| super::super::member_control::ResumeLane {
                volunteer: ticket.peer(),
                id: ticket.resume_id(),
            })
        }));
        host.set_resume_lanes(lanes);
        Ok(())
    }

    fn creator_ticket(
        &mut self,
        now: u64,
        window: EpochWindow,
        source: SocketAddrV4,
        wire: &[u8],
        entropy: &mut impl Entropy,
    ) -> io::Result<bool> {
        let (Some(state), Some(host)) = (&mut self.outside_creator, &mut self.host) else {
            return Ok(false);
        };
        if self.authority_retired {
            return Ok(false);
        }
        for lane in &mut state.lanes {
            if lane
                .discovery
                .registration_reply(&mut self.dht, now, source, wire, entropy)?
            {
                return Ok(true);
            }
        }
        // Each lane opens only its own ticket's datagrams (the ticket's peer and keys).
        let mut plaintext = Zeroizing::new([0; CONTROL_BODY_MAX]);
        let Some((index, opened)) = state.lanes.iter_mut().enumerate().find_map(|(index, lane)| {
            let ticket = lane.discovery.ticket.as_mut()?;
            let opened = ticket.open(now, source, wire, &mut plaintext[..])?;
            Some((index, opened))
        }) else {
            return Ok(false);
        };
        // The other lanes stay reachable: a resumed seat's Endpoint may still be in one of them.
        let (before, rest) = state.lanes.split_at_mut(index);
        let (lane, after) = rest.split_first_mut().expect("the lane that opened the datagram");
        let Some(ticket) = lane.discovery.ticket.as_mut() else {
            return Ok(false);
        };
        let body = &plaintext[..opened.length];
        match opened.kind {
            Kind::ReadyAck | Kind::Busy => lane.discovery.acknowledge(now, opened.kind, body),
            Kind::Flight if !self.paused && self.waiting_eligible => {
                let Some(flight) = Flight::decode_volunteer(body, FlightDirection::GuestToCreator)
                else {
                    return Ok(true);
                };
                // DESIGN-paths §4a: a held seat's resume proof is never an admission. Its Endpoint moves here
                // from the lane or member row that carried it (a direct seat has none).
                if super::super::admission_wire::is_resume_proof(flight.inner()) {
                    let admission = &mut self.admission_creator;
                    let _ = lane.tunnel.resume(
                        host,
                        ticket,
                        &flight,
                        |_, seat| {
                            before
                                .iter_mut()
                                .chain(after.iter_mut())
                                .find_map(|other| other.tunnel.take_seat(seat))
                                .or_else(|| admission.as_mut().and_then(|members| members.take_seat(seat)))
                        },
                        (now, entropy),
                        |packet| self.dht.send_raw(source, packet).is_ok(),
                    );
                    return Ok(true);
                }
                let rotation = self.rotation.as_deref();
                let root = &self.current;
                let clock = &self.clock;
                let _ = lane
                    .tunnel
                    .receive(
                        host,
                        ticket,
                        &flight,
                        lane.discovery.nomination,
                        (
                            |epoch| Self::host_invites(rotation, root, epoch, window, now),
                            now,
                        ),
                        (entropy, || clock.now()),
                        |packet| self.dht.send_raw(source, packet).is_ok(),
                    )
                    .map_err(super::entropy_error)?;
            }
            _ => {}
        }
        Ok(true)
    }
}

impl SecureRendezvous {
    pub fn next_outside_attachment(&mut self, now: u64) -> Option<OutsideAttachment> {
        if self.paused || !self.admission_dispatch_allowed(now) {
            return None;
        }
        let host = self.host.as_mut()?;
        let mut attach = self
            .outside_creator
            .as_mut()?
            .lanes
            .iter_mut()
            .find_map(|lane| lane.tunnel.next_attachment(host, now))?;
        attach.observed = attach.observed.filter(|&addr| self.permits(addr));
        Some(attach)
    }

    pub fn verify_outside_attach(
        &mut self,
        seat: SeatId,
        now: u64,
        proof: (&[u8; 16], &[u8], &[u8; 32]),
    ) -> bool {
        if self.paused || !self.admission_dispatch_allowed(now) {
            return false;
        }
        let (Some(host), Some(outside)) = (&mut self.host, &mut self.outside_creator) else {
            return false;
        };
        // Each lane answers only for its own seat (VolunteerCreator::verify_attach checks it first).
        outside
            .lanes
            .iter_mut()
            .any(|lane| lane.tunnel.verify_attach(host, seat, now, proof))
    }

    pub fn commit_outside(&mut self, seat: SeatId, now: u64) -> bool {
        if self.paused || !self.admission_dispatch_allowed(now) {
            return false;
        }
        let (Some(host), Some(outside)) = (&mut self.host, &mut self.outside_creator) else {
            return false;
        };
        let Some(index) = outside
            .lanes
            .iter_mut()
            .position(|lane| lane.tunnel.commit(host, seat, now))
        else {
            return false;
        };
        let lane = &mut outside.lanes[index];
        let deadline = lane
            .tunnel
            .endpoint(host, seat, now)
            .and_then(|endpoint| endpoint.volunteer_deadline(now));
        if let (Some(ticket), Some(deadline)) = (&mut lane.discovery.ticket, deadline) {
            lane.tunnel.keep_route_control(ticket, now, deadline);
        }
        self.certification_changed();
        true
    }

    pub fn seal_outside(
        &mut self,
        seat: SeatId,
        now: u64,
        plain: &[u8],
        out: &mut [u8],
    ) -> Option<(SocketAddrV4, usize)> {
        if self.authority_retired {
            return None;
        }
        let host = self.host.as_mut()?;
        self.outside_creator
            .as_mut()?
            .lanes
            .iter_mut()
            .find_map(|lane| lane.tunnel.endpoint(host, seat, now))?
            .seal(now, plain, out)
    }

    pub fn open_outside(
        &mut self,
        source: SocketAddrV4,
        now: u64,
        wire: &[u8],
        scratch: &mut [u8],
        out: &mut [u8],
    ) -> Option<(SeatId, usize)> {
        if self.authority_retired || scratch.len() < INNER_MAX {
            return None;
        }
        let host = self.host.as_mut()?;
        let (seat, endpoint) = self
            .outside_creator
            .as_mut()?
            .lanes
            .iter_mut()
            .find_map(|lane| lane.tunnel.inbound_endpoint(host, source, wire, now))?;
        let len = endpoint.open(now, source, wire, scratch, out)?;
        // §12 detection: the seat was heard end to end on its volunteer lane.
        host.seat_heard(seat, now);
        Some((seat, len))
    }

    pub fn seal_outside_renewal(
        &mut self,
        seat: SeatId,
        now: u64,
        opportunity: bool,
        out: &mut [u8],
    ) -> Option<(SocketAddrV4, usize)> {
        if self.authority_retired {
            return None;
        }
        let host = self.host.as_mut()?;
        self.outside_creator
            .as_mut()?
            .lanes
            .iter_mut()
            .find_map(|lane| lane.tunnel.endpoint(host, seat, now))?
            .seal_renewal(now, opportunity, out)
    }

    pub fn open_outside_renewal(&mut self, source: SocketAddrV4, now: u64, wire: &[u8]) -> bool {
        if self.authority_retired {
            return false;
        }
        let (Some(host), Some(outside)) = (&mut self.host, &mut self.outside_creator) else {
            return false;
        };
        let Some(index) = outside.lanes.iter_mut().position(|lane| {
            lane.tunnel
                .inbound_endpoint(host, source, wire, now)
                .is_some()
        }) else {
            return false;
        };
        let lane = &mut outside.lanes[index];
        let Some((_, endpoint)) = lane.tunnel.inbound_endpoint(host, source, wire, now) else {
            return false;
        };
        if !endpoint.open_renewal_ack(now, source, wire) {
            return false;
        }
        if let (Some(ticket), Some(deadline)) = (
            &mut lane.discovery.ticket,
            endpoint.volunteer_deadline(now),
        ) {
            lane.tunnel.keep_route_control(ticket, now, deadline);
        }
        true
    }

    /// The members volunteers carry for this room, one per lane (R1366 row 6).
    pub(super) fn outside_carried_members(&mut self, now: u64) -> Vec<[u8; 16]> {
        let (Some(state), Some(host)) = (&mut self.outside_creator, &mut self.host) else {
            return Vec::new();
        };
        state
            .lanes
            .iter_mut()
            .filter_map(|lane| lane.tunnel.carried_member(host, now))
            .collect()
    }
}
