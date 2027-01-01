//! Integrate volunteer admission on the existing worker and admission clocks.
use std::{collections::VecDeque, io, net::SocketAddrV4};

use zeroize::Zeroizing;

pub use super::volunteer_worker::VolunteerActivity;
use super::{
    super::{
        SeatId,
        admission::CONFIRM_MS,
        admission_tunnel::INNER_MAX,
        admission_wire::{Flight, FlightDirection},
        traversal::Words,
        host::OutsideAttachment,
        relay::RelayForwarder,
        volunteer_creator::VolunteerCreator,
        volunteer_ticket::{CONTROL_BODY_MAX, Kind, READINESS_MS, is_ticket_wire, readiness_id, wanted_id},
    },
    CANDIDATES, Entropy, EpochWindow, RendezvousEvent, SecureRendezvous, Side,
    admission_guest::Outcome,
    volunteer_discovery::{CreatorDiscovery, Invitation, Target, choose, directory},
    volunteer_guest::Visit,
    volunteer_join::{Action, Join, Path, Reply},
    volunteer_worker::Volunteering,
};
use crate::{Rendezvous, room::public};

/// Every joiner and every volunteer uses the same four public keys: one round through them takes this long at least.
const DIRECTORY_MS: u64 = 5_000;
/// Volunteers asked beside the one that is visited until somebody answers: one first datagram each and its repeat. A
/// volunteer that left stays in the directory for half an hour, and forty of those cost one join in two (find rig).
const SCOUTS: usize = 3;

#[derive(Default)]
pub(super) struct OutsideJoin {
    schedule: Join,
    had_progress: bool,
    issued: bool,
    hint: Option<(SocketAddrV4, [u8; 20], u64)>,
    visit: Option<Box<Visit>>,
    /// The others asked at the same time. The first that answers becomes the visit, and the rest is forgotten.
    scouts: Vec<Visit>,
    /// Waiting names that were asked that way and stayed silent. They keep their place in the line: one behind a
    /// restricted router can answer only after this player was announced to it.
    scouted: Vec<SocketAddrV4>,
    /// R1366 row 6: volunteers this newcomer already visited without an answer; it does not ask them again.
    passed: Vec<SocketAddrV4>,
    /// Ruling 1385: the public volunteer directory, looked up beside the join, and the volunteers it named.
    directory: [Option<Target>; CANDIDATES],
    /// Rig co14n: directory ordinals already looked up (stopped once finished, so they free their lookup place).
    directory_done: [bool; CANDIDATES],
    /// When the round through the directory that runs now began.
    round_since: u64,
    own: Vec<SocketAddrV4>,
    /// Volunteers that knocked from another port than the directory has: a visit asks there too.
    words: Words,
    /// Ruling 1409: the names in `own` that failed this player (silent or busy, or no grant in their visit), oldest
    /// first. Unlike `passed` never cleared for a new turn, so a new name can always take a failed one's place. True: it
    /// answered, but the creator had not registered with it when the visit ended.
    failed: Vec<(SocketAddrV4, bool)>,
    /// Ruling 1409: names (addresses only, at most `knock::MEMORY`) that wait for a place in `own`: first the ones never
    /// asked, then (true) the ones that lost their place, so the search goes on through everybody listed.
    waiting: VecDeque<(SocketAddrV4, bool)>,
    /// Ruling 1407: the room id and epoch the last visit asked for.
    asked_for: Option<([u8; 20], u64)>,
    /// Ruling 1407: the knock announcements for the volunteers the directory named (at most CANDIDATES), kept until
    /// the stage ends or their volunteer lost its place; each with the time it was staged.
    announced: Vec<(Target, u64)>,
}

impl OutsideJoin {
    /// Ruling 1407: when this join ends (the volunteer stage has its own limit).
    pub(super) fn deadline(&self, start: u64) -> u64 {
        self.schedule.deadline(start)
    }

    /// Ruling 1407: the volunteer stage runs.
    pub(super) fn searching(&self) -> bool {
        self.schedule.searching()
    }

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
        for target in self.directory.iter_mut().filter_map(Option::take) {
            target.stop(dht);
        }
        for (target, _) in self.announced.drain(..) {
            dht.0.stop_target(target.id.into(), target.generation);
        }
        self.visit = None;
        self.scouts.clear();
        self.hint = None;
    }

    /// Somebody answered: nobody else is asked. Until then the silent ones make room for the next names.
    fn service_scouts(&mut self, now: u64) {
        if self.visit.as_ref().is_none_or(|visit| visit.answered()) {
            self.scouts.clear();
            return;
        }
        if let Some(index) = self.scouts.iter().position(|scout| scout.answered()) {
            let scout = self.scouts.swap_remove(index);
            self.scouts.clear();
            let peer = scout.peer;
            if !self.own.contains(&peer) {
                self.waiting.retain(|&(name, _)| name != peer);
                if self.own.len() >= super::MAX_ROOM_PEERS {
                    // The last of them is not announced to.
                    self.waiting.extend(self.own.pop().map(|name| (name, true)));
                }
                self.own.push(peer);
            }
            self.passed.retain(|name| *name != peer);
            self.visit = Some(Box::new(scout));
            return;
        }
        let silent: Vec<_> = self.scouts.iter().filter(|scout| scout.expired(now) || scout.hello_unanswered(now)).map(|scout| scout.peer).collect();
        self.scouts.retain(|scout| !silent.contains(&scout.peer));
        for peer in silent {
            if self.own.contains(&peer) {
                if !self.passed.contains(&peer) { self.passed.push(peer); }
                if !self.failed.iter().any(|&(name, _)| name == peer) { self.failed.push((peer, false)); }
            } else {
                if self.scouted.len() == super::knock::MEMORY { self.scouted.remove(0); }
                self.scouted.push(peer);
            }
        }
    }

    /// The next name to ask beside the visit: one of the working set, then one that never was asked.
    fn next_scout(&self) -> Option<SocketAddrV4> {
        let asked = |peer: &SocketAddrV4| self.visit.as_deref().into_iter().chain(&self.scouts).any(|visit| visit.peer == *peer);
        self.own.iter().copied().find(|peer| !self.passed.contains(peer) && !asked(peer))
            .or_else(|| self.waiting.iter().find(|(peer, tried)| !tried && !asked(peer) && !self.scouted.contains(peer)).map(|&(peer, _)| peer))
    }

    /// Ruling 1405: the volunteer this newcomer asks knocked: its Selector once more. Ruling 1407: a volunteer it
    /// already passed on from (its router answered only after its lookup found the newcomer) is asked again, at
    /// once, as long as no other volunteer has answered.
    pub(super) fn knocked(&mut self, dht: &mut Rendezvous, now: u64, source: SocketAddrV4) -> bool {
        if self.visit.as_mut().is_some_and(|visit| visit.knocked(dht, now, source)) {
            return true;
        }
        if let Some(named) = self.other_port_of(source) {
            return self.noted(named, source);
        }
        // Any volunteer the directory named: asked next (Ruling 1407), also one that lost its place meanwhile.
        let named = self.own.contains(&source) || self.waiting.contains(&(source, true));
        let (Some((id, epoch)), true) = (self.asked_for, named) else { return false };
        if self.failed.contains(&(source, true)) {
            return false; // Ruling 1409: it answered before this knock; it is the creator that it does not reach.
        }
        // Its router is open for this player now, so its turn is not over.
        self.passed.retain(|peer| *peer != source);
        self.failed.retain(|(peer, _)| *peer != source);
        if self.visit.as_ref().is_some_and(|visit| visit.answered()) {
            self.hint.get_or_insert((source, id, epoch)); // Ruling 1409: asked when that visit ends.
            return false;
        }
        self.visit = None;
        self.issued = false;
        self.hint = Some((source, id, epoch));
        true
    }

    /// The volunteer, by its name, that this may be another port of.
    fn other_port_of(&self, source: SocketAddrV4) -> Option<SocketAddrV4> {
        let named = || self.own.iter().chain(self.waiting.iter().filter(|(_, asked)| *asked).map(|(name, _)| name));
        (!named().any(|name| *name == source)).then(|| named().find(|name| name.ip() == source.ip()).copied())?
    }

    /// It knocked from another port. That word is not proven, so it gets no answer of its own: it says where the next
    /// datagrams of its visit go, and its turn is not over.
    fn noted(&mut self, named: SocketAddrV4, source: SocketAddrV4) -> bool {
        self.words.note(named, source);
        if let Some(visit) = self.visit.as_deref_mut().filter(|visit| visit.peer == named) {
            visit.moved |= visit.word(source);
        } else if let Some(scout) = self.scouts.iter_mut().find(|scout| scout.peer == named) {
            scout.moved |= scout.word(source);
        } else if !self.failed.contains(&(named, true)) {
            self.passed.retain(|peer| *peer != named);
            self.failed.retain(|(peer, _)| *peer != named);
        }
        true
    }

    /// A visit to `peer`, which may have spoken from another port before.
    fn visit_to(&self, mut visit: Visit) -> Visit {
        if let Some(source) = self.words.of(visit.peer) { visit.word(source); }
        visit
    }

    /// The names one directory answer holds: into the working set while it has room, else they wait for a place.
    fn record(&mut self, event: &RendezvousEvent, allow: impl Fn(SocketAddrV4) -> bool) {
        if !self.directory.iter().flatten().any(|target| target.matches(event)) {
            return;
        }
        for peer in event.values.iter().copied().filter(|&peer| allow(peer)) {
            if self.own.contains(&peer) || self.waiting.iter().any(|&(held, _)| held == peer) {
                continue;
            }
            if self.own.len() < super::MAX_ROOM_PEERS {
                self.own.push(peer);
            } else {
                let at = self.waiting.iter().position(|&(_, asked)| asked).unwrap_or(self.waiting.len());
                self.waiting.insert(at, (peer, false));
                self.waiting.truncate(super::knock::MEMORY);
            }
        }
    }

    /// Ruling 1409: `own` is a working set of a fixed size. A waiting name takes the place of the oldest failed one that
    /// had its fair chance: this player was announced to it for as long as one visit lasts, so a volunteer behind a
    /// restricted router could find it and knock. The new name goes to the end, so the ones behind the first
    /// CANDIDATES are announced to next.
    fn replace_failed(&mut self, dht: &mut Rendezvous, now: u64) {
        while !self.waiting.is_empty() {
            let Some((old, key)) = self.failed.iter().find_map(|&(old, answered)| {
                let id = super::knock::volunteer_key(old);
                let key = self.announced.iter().position(|(target, since)| {
                    target.id == id && now >= since.saturating_add(CONFIRM_MS)
                })?;
                ((!answered || self.passed.contains(&old))
                    && self.hint.is_none_or(|(peer, ..)| peer != old)
                    && self.visit.as_ref().is_none_or(|visit| visit.peer != old)).then_some((old, key))
            }) else {
                return;
            };
            let (target, _) = self.announced.remove(key);
            dht.0.stop_target(target.id.into(), target.generation);
            self.own.retain(|&name| name != old);
            self.passed.retain(|&name| name != old);
            self.failed.retain(|&(name, _)| name != old);
            self.own.extend(self.waiting.pop_front().map(|(peer, _)| peer));
            self.waiting.push_back((old, true));
        }
    }

    /// Ruling 1409: the visit ended without a grant: the others get their turn first, and a new name may take this one's
    /// place. One that answered is asked once more before that: over a slow DHT the creator registers with it only about
    /// when its first visit ends. That second visit ends as soon as the volunteer shows that it still has no ticket.
    fn fail(&mut self) {
        let Some(visit) = self.visit.take() else { return };
        self.issued = false;
        let peer = visit.peer;
        if !self.own.contains(&peer) {
            return;
        }
        let known = self.failed.iter().position(|&(name, _)| name == peer);
        let first = visit.answered() && known.is_none_or(|index| !self.failed[index].1);
        match known {
            Some(index) => self.failed[index].1 |= first,
            None => self.failed.push((peer, first)),
        }
        // The port it speaks from was not known for most of this visit.
        if (first || visit.moved) && self.hint.is_none() {
            self.hint = self.asked_for.map(|(id, epoch)| (peer, id, epoch));
        } else if !first && !self.passed.contains(&peer) {
            self.passed.push(peer);
        }
    }
}

/// Ruling 1407: the creator keeps no volunteer of its own. A lane exists only for a volunteer a player asked, which
/// announced itself under the room's wanted id: one ticket and tunnel per lane, one route per volunteer (row 9).
pub(super) struct OutsideCreator {
    lanes: Vec<Lane>,
    /// Ruling 1385: the lookup of this room's wanted id, and the volunteers it found (at most CANDIDATES).
    wanted: Option<Target>,
    asked: Vec<SocketAddrV4>,
    /// Ruling 1407: the lookups of the held seats' want ids, and the volunteers found there (at most CANDIDATES).
    resumes: Vec<(Target, [u8; 20])>,
    resume_asked: Vec<(SocketAddrV4, [u8; 20])>,
}

struct Lane {
    discovery: CreatorDiscovery,
    tunnel: VolunteerCreator,
    /// Ruling 1385: given up at this time unless a visit has started through it.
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

    fn asked(now: u64, peer: SocketAddrV4, resume: Option<[u8; 20]>) -> Self {
        let mut lane = Self::new(now);
        lane.discovery.asked = Some(peer);
        lane.discovery.resume = resume;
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
    fn new() -> Self {
        Self {
            lanes: Vec::new(),
            wanted: None,
            asked: Vec::new(),
            resumes: Vec::new(),
            resume_asked: Vec::new(),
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
            (enabled && self.host.is_some()).then(|| Box::new(OutsideCreator::new()));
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
            if let Some(&(_, want)) = state.resumes.iter().find(|(target, _)| target.matches(event)) {
                for peer in event.values.iter().copied().filter(|&peer| allow(peer) && !held.contains(&peer)) {
                    if !state.resume_asked.contains(&(peer, want)) && state.resume_asked.len() < CANDIDATES {
                        state.resume_asked.push((peer, want));
                    }
                }
            }
            if state.wanted.is_some_and(|target| target.matches(event)) {
                for peer in event.values.iter().copied().filter(|&peer| allow(peer) && !held.contains(&peer)) {
                    if !state.asked.contains(&peer) && state.asked.len() < CANDIDATES {
                        state.asked.push(peer);
                    }
                }
            }
        }
        if let Some(guest) = &mut self.outside_guest {
            guest.record(event, allow);
        }
        // Ruling 1407: a held seat's own volunteer pick reads the same directory.
        if let Some(resume) = &mut self.seat_resume {
            resume.record(event, allow);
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
            self.outside_guest_reply(now, window, (source, wire), entropy);
            return Ok(true);
        }
        if let Some(scout) = self.outside_guest.as_mut()
            .and_then(|join| join.scouts.iter_mut().find(|scout| scout.matches(source, wire)))
        {
            // Before it is the visit only its cookie counts, and that needs no key.
            let _ = scout.receive(source, wire, &self.current, now, entropy);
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
        // Ruling 1409: once the join ended (admitted any way, refused, out of time) nothing of it stays.
        if outside.schedule.finished() {
            outside.stop(&mut self.dht);
            return Ok(());
        }
        if room_seen {
            outside.schedule.room_seen();
        }
        let stage = outside.schedule.active();
        // Ruling 1407: the player who has the problem picks the volunteer. Once the room's own record was seen (a
        // mistyped code asks nobody), it reads the public directory beside the join, as lookups only, in free lookup
        // places. A finished ordinal is stopped to free its place; once all are done with no volunteer found, again.
        // Coordinator (12-30): a volunteer passed once may answer now (its knock opened its router for this player,
        // whose own NAT took the knock nowhere). Once every volunteer named was passed, the directory is read again
        // (finding volunteers that came or got free); when that round has finished, the passed ones are asked again.
        // The lookup paces it; nothing new waits.
        if room_seen && outside.directory_done.iter().all(|&done| done) && now.saturating_sub(outside.round_since) >= DIRECTORY_MS {
            // The directory goes on in the background: it adds names that came or got free.
            outside.directory_done = [false; CANDIDATES];
            outside.round_since = now;
        }
        // Ruling 1407: announce under the keys of the volunteers named (at most CANDIDATES) at once, so each restricted
        // one can find this player before it is asked; kept until the stage ends. Again on every pass (a full table
        // gives a place later). Ruling 1409: nothing goes to or about a volunteer before the stage.
        outside.replace_failed(&mut self.dht, now);
        for &peer in outside.own.iter().take(CANDIDATES).filter(|_| stage) {
            let target = Target::new(super::knock::volunteer_key(peer), self.generation);
            if !outside.announced.iter().any(|(held, _)| *held == target) {
                outside.announced.push((target, now));
            }
            let _ = self.dht.0.stage_beside_main(target.id.into(), target.generation);
        }
        for ordinal in (0..CANDIDATES).filter(|_| room_seen) {
            match outside.directory[ordinal] {
                Some(target) if target.complete(&self.dht) => {
                    target.stop(&mut self.dht);
                    outside.directory[ordinal] = None;
                    outside.directory_done[ordinal] = true;
                }
                // Ruling 1409: before the stage the directory is read in the background until the working set is full,
                // one ordinal at a time, below every lookup of the room (it can take one LAN word's place, not more).
                None if !outside.directory_done[ordinal]
                    && (stage
                        || outside.own.len() < super::MAX_ROOM_PEERS && outside.directory.iter().all(Option::is_none)) =>
                {
                    let target = Target::new(directory(ordinal as u8), self.generation);
                    let class = if stage { crate::room::CLASS_ADMISSION } else { crate::room::CLASS_DISCOVERY };
                    if self.dht.0.start_outside_class(target.id.into(), target.generation, false, class) {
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
        // queued candidate or an unfinished member lookup holds it. The 3 s point stays only as the latest start.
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
            // One that had its turn already and is named again holds nothing.
            .chain(self.turns.fresh().then_some(false))
            .chain(std::iter::once(members_known));
        let complete = tried.count() != 0 && evidence.all(|done| done);
        if outside.schedule.poll(self.started, now, [complete], reply) == Action::Cancel {
            outside.stop(&mut self.dht);
        }
        if !outside.schedule.active() {
            return Ok(());
        }
        // Ruling 1407: the LAN tries are over; the room's scheduler lets the stage's lookups take those places.
        self.dht.0.demote_lan_words();
        let creator = self.creator_named();
        let Some(outside) = &mut self.outside_guest else {
            return Ok(());
        };
        // Ruling 1407: one visit keeps its own limits; the search goes on with a fresh one until the stage ends.
        // Ruling 1409: one that ended without the creator's grant (the creator out of the volunteer's reach) failed.
        // R1366 row 6: a volunteer that leaves the Hello unanswered may already carry another newcomer (one route per
        // volunteer, row 9): the next one named is asked, one visit at a time.
        if let Some(visit) = outside.visit.as_ref() {
            if !window.accepts(visit.epoch) {
                outside.visit = None;
                outside.issued = false;
            } else if visit.expired(now) || visit.hello_unanswered(now) {
                outside.fail();
            }
        }
        // The same evidence rule as for the member visit: a direct attempt unanswered for `UNANSWERED_AFTER_MS`
        // holds no place (it stays, and a late answer still wins).
        let live = self.candidates.iter()
            .filter(|candidate| !candidate.guest.as_ref().is_some_and(|guest| guest.hello_unanswered(now)))
            .count();
        // Ruling 1407: its own pick, at random among the volunteers the directory named, never one it passed. The
        // Selector names this room's readiness and the creator's endpoint from the room's record; the volunteer then
        // announces itself for the room and knocks at the creator (Ruling 1405), so the creator can register it.
        let room = window
            .accepts(self.current.epoch())
            .then(|| (readiness_id(self.current.volunteer_readiness_seed()), self.current.epoch()));
        if room_seen && outside.hint.is_none() && outside.visit.is_none() && !outside.issued {
            // Ruling 1407: passed does not mean gone. Once every volunteer named was asked, the next turn over them
            // starts at once (one visit at a time, 750 ms each); the directory only adds names.
            if outside.own.iter().all(|peer| outside.passed.contains(peer)) {
                outside.passed.clear();
            }
            let free = outside.own.iter().copied().filter(|peer| !outside.passed.contains(peer)).collect::<Vec<_>>();
            if let (false, Some((id, epoch))) = (free.is_empty(), room) {
                match choose(entropy, free.len()) {
                    Ok(index) => outside.hint = Some((free[index], id, epoch)),
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => return Err(error),
                }
            }
        }
        if !outside.issued && live + usize::from(self.admission_visit.is_some()) < CANDIDATES {
            if let Some((peer, id, epoch)) = outside.hint.take() {
                if let Some(keys) = (self.current.epoch() == epoch).then_some(&self.current) {
                    let mut visit = Visit::new(peer, keys, (id, creator), self.join_group, now, entropy, offer)?;
                    visit = outside.visit_to(visit);
                    visit.again = outside.failed.contains(&(peer, true));
                    outside.visit = Some(Box::new(visit));
                    outside.issued = true;
                    outside.asked_for = Some((id, epoch));
                }
            }
        }
        if let Some(outside) = self.outside_guest.as_mut() {
            outside.service_scouts(now);
            while outside.visit.as_ref().is_some_and(|visit| !visit.answered()) && outside.scouts.len() < SCOUTS {
                let (Some(peer), Some((id, epoch))) = (outside.next_scout(), room) else { break };
                if epoch != self.current.epoch() { break; }
                let scout = Visit::new(peer, &self.current, (id, creator), self.join_group, now, entropy, offer)?;
                let scout = outside.visit_to(scout);
                outside.scouts.push(scout);
            }
            for visit in outside.visit.as_deref_mut().into_iter().chain(&mut outside.scouts) {
                visit.send(&mut self.dht, now);
            }
        }
        Ok(())
    }
    fn outside_guest_reply(
        &mut self,
        now: u64,
        window: EpochWindow,
        (source, wire): (SocketAddrV4, &[u8]),
        entropy: &mut impl Entropy,
    ) {
        if now >= self.join_deadline() {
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
        match visit.receive(source, wire, keys, now, entropy) {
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

    /// The creator's volunteer lanes, for tests.
    #[cfg(test)]
    pub(super) fn outside_lanes(&self) -> usize {
        self.outside_creator.as_ref().map_or(0, |state| state.lanes.len())
    }

    /// The search's sizes, for tests: names remembered, volunteers announced to, visits.
    #[cfg(test)]
    pub(super) fn search_sizes(&self) -> [usize; 3] {
        self.outside_guest.as_ref().map_or([0; 3], |join| {
            [join.own.len(), join.announced.len(), usize::from(join.visit.is_some())]
        })
    }

    pub(super) fn asks_a_volunteer(&self) -> bool {
        self.outside_guest.as_ref().is_some_and(|join| join.visit.is_some())
    }

    /// The outside join's state, for test diagnostics.
    #[cfg(test)]
    pub(super) fn outside_view(&self) -> String {
        self.outside_guest.as_ref().map_or_else(String::new, |join| {
            format!(
                "stage {} issued {} visit {:?} hint {:?} passed {} own {} room_seen {} dir {} dir_done {}",
                join.schedule.active(), join.issued, join.visit.as_ref().map(|visit| visit.peer),
                join.hint.map(|(peer, ..)| peer), join.passed.len(), join.own.len(), self.progress.peer_record_seen,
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
            // A seat a volunteer carries hears the retirement through its lane; until then nothing of a lane changes.
            if self.carried_transport_ended(now) {
                self.stop_outside_creator();
            }
            return Ok(());
        }
        let (Some(state), Some(host)) = (&mut self.outside_creator, &mut self.host) else {
            return Ok(());
        };
        let allowed = dispatch && !self.paused && self.waiting_eligible && self.advertised;
        let availability = host.tick(now);
        let room_open = availability == super::Availability::Open;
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
            let spare = state.lanes[index].discovery.resume.is_some();
            if state.lanes[index].busy(host, now) || spare && state.lanes[index].discovery.kept {
                // A seat's spare whose volunteer acknowledged the Keep stays for as long as that seat needs it.
                state.lanes[index].asked_until = None;
            } else if state.lanes[index].asked_until.is_none_or(|until| now >= until) {
                // Also a lane whose visit is over (it was busy once and is not any more): a lane exists only while a
                // player needs it, and the next player's volunteer gets a fresh one.
                let mut lane = state.lanes.remove(index);
                lane.stop(Some(&mut *host), &mut self.dht, now);
            }
        }
        // Ruling 1385: look up this room's wanted id while the room is open (the same restart-after-finish rule as the
        // newcomer's readiness lookup), and give a volunteer that announced itself there its own lane, chosen at random
        // among those found, within the room's other seats. If the ceiling is reached it is not used.
        let wanted = Target::new(wanted_id(readiness_id(self.current.volunteer_readiness_seed())), self.generation);
        if allowed && room_open {
            match state.wanted {
                Some(target) if target == wanted => {
                    if target.due(&self.dht) {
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
            // 0.3.4 fault 3: a spare that carries nobody is no place in the room (at most one per carried seat).
            let places = state.lanes.iter_mut()
                .map(|lane| usize::from(lane.discovery.resume.is_none() || lane.busy(host, now)))
                .sum::<usize>();
            if !state.asked.is_empty() && places < others {
                match super::volunteer_discovery::choose(entropy, state.asked.len()) {
                    Ok(index) => {
                        let peer = state.asked.swap_remove(index);
                        state.lanes.push(Lane::asked(now, peer, None));
                    }
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                    Err(error) => return Err(error),
                }
            }
        } else if let Some(old) = state.wanted.take() {
            old.stop(&mut self.dht);
            state.asked.clear();
        }
        // Ruling 1407: a held seat picks its own volunteer under its want id (from its session keys); the creator
        // looks that id up while the seat is held, in a full room too, and gives a volunteer found there a lane kept
        // for that seat only. Nothing for anyone else.
        // A seat a volunteer carries keeps one spare of its own picking: its want is looked up too, until a lane
        // that carries nobody is kept for it.
        let mut needed = host.held_wants();
        let mut spares = Vec::new();
        for lane in &mut state.lanes {
            match (lane.tunnel.carried_member(host, now), lane.discovery.resume) {
                (Some(member), _) => needed.extend(host.member_want(member)),
                (None, Some(want)) => spares.push(want),
                _ => {}
            }
        }
        // A kept spare whose seat needs none any more (it left, or it is back on a path of its own) is given up.
        let mut index = state.lanes.len();
        while index > 0 {
            index -= 1;
            let lane = &mut state.lanes[index];
            if lane.asked_until.is_none()
                && lane.discovery.resume.is_some_and(|want| !needed.contains(&want))
                && lane.tunnel.carried_member(host, now).is_none()
            {
                let mut lane = state.lanes.remove(index);
                lane.stop(Some(&mut *host), &mut self.dht, now);
            }
        }
        let mut wants = if allowed { needed } else { Vec::new() };
        wants.sort_unstable();
        wants.dedup();
        wants.retain(|want| !spares.contains(want));
        state.resumes.retain(|(target, want)| {
            let keep = wants.contains(want);
            if !keep {
                target.stop(&mut self.dht);
            }
            keep
        });
        state.resume_asked.retain(|(_, want)| wants.contains(want));
        for &want in wants.iter().take(CANDIDATES) {
            match state.resumes.iter().find(|(_, held)| *held == want) {
                Some(&(target, _)) if target.complete(&self.dht) => {
                    target.stop(&mut self.dht);
                    target.start_recovery(&mut self.dht);
                }
                Some(_) => {}
                None => {
                    let target = Target::new(wanted_id(want), self.generation);
                    if target.start_recovery(&mut self.dht) {
                        state.resumes.push((target, want));
                    }
                }
            }
        }
        let held = state.held();
        state.resume_asked.retain(|(peer, _)| !held.contains(peer));
        while let Some((peer, want)) = state.resume_asked.pop() {
            if wants.contains(&want) && !state.lanes.iter().any(|lane| lane.discovery.resume == Some(want) && lane.asked_until.is_some()) {
                state.lanes.push(Lane::asked(now, peer, Some(want)));
            }
        }        let invite = if allowed && room_open {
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
            let invite = invite.filter(|_| open && lane.discovery.resume.is_none());
            // Ruling 1407: only a lane for a seat's own pick is kept, for that seat; also while the room is paused (a
            // match), so the spare is still there when the seat needs it.
            let keep = !active && lane.discovery.resume.is_some();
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
        Ok(())
    }

    /// Ruling 1407: a room that admits nobody (a match: paused, and on a Switch without a waiting visit) still serves
    /// its volunteer lanes: a seat's switch to its spare and the spare's keepalive ride the ticket control. Nothing
    /// else is read; without a lane, or once this creator may no longer lead, nothing at all.
    pub(super) fn serve_lanes(&mut self, now: u64, window: EpochWindow, entropy: &mut impl Entropy) -> io::Result<()> {
        if self.outside_creator.as_ref().is_none_or(|state| state.lanes.is_empty())
            || !matches!(self.planned_admission, super::PlannedAdmission::Serving)
            || !self.authority_allows(now)
        {
            return Ok(());
        }
        self.dht.tick();
        while let Some(event) = self.dht.next_event() {
            if let (crate::room::RAW, Some(source)) = (event.kind, event.address) {
                if is_ticket_wire(&event.bytes) {
                    let _ = self.outside_incoming(now, window, source, &event.bytes, entropy)?;
                }
            }
        }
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
        if super::knock::is_knock(wire) {
            for lane in &mut state.lanes {
                if lane.discovery.knocked(&mut self.dht, now, source, entropy)? {
                    break;
                }
            }
            return Ok(true);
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
            Kind::Flight => {
                let Some(flight) = Flight::decode_volunteer(body, FlightDirection::GuestToCreator)
                else {
                    return Ok(true);
                };
                // DESIGN-paths §4a: a held seat's resume proof is never an admission. Its Endpoint moves here
                // from the lane or member row that carried it (a direct seat has none).
                // Also while the room admits nobody (a match): the seat is the room's already.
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
                if self.paused || !self.waiting_eligible {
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
        if self.carried_transport_ended(now) {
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
        if self.carried_transport_ended(now) || scratch.len() < INNER_MAX {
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
