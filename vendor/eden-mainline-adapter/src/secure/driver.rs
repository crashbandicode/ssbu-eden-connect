use std::{
    collections::VecDeque,
    io,
    net::{Ipv4Addr, SocketAddrV4},
};

use super::{
    clock::WorkerClock,
    marks::{mark, Marks, StepMark},
    host::Invite,
    wire::{Context, Frame, Message, MAGIC, PREVIOUS},
    Authenticated, Availability, ConfirmationReplay, Entropy, EpochSecret, EpochWindow, Guest,
    HandshakeError, Host, RoomCode, Side, Workspace, PACKET_LEN,
};
use crate::{
    event_kind::{OBSERVED, PEERS, RAW},
    room::public,
    Rendezvous, RendezvousEvent, RendezvousStats,
};

const CANDIDATES: usize = 4;
const QUEUED_HINTS: usize = 16;
const MAX_READY_SENDS: u8 = 6;
const READY_TTL_MS: u64 = 4_000;
const HINT_TTL_MS: u64 = 8_000;
const AUTH_RECOVERY_MS: u64 = 2_000;
const JOIN_WINDOW_MS: u64 = 12_000;
const READY_MS: u64 = 600;
const DISPLAY_MS: u64 = 30_000;
const PREVIEW_MS: u64 = 8_000;
const GRACE_MS: u64 = 15_000;
const HOST_LAN_PORT: u16 = 52_362;
const GUEST_LAN_PORT: u16 = 52_363;

pub fn preferred_lan_port(side: Side) -> u16 {
    match side {
        Side::Host => HOST_LAN_PORT,
        Side::Guest => GUEST_LAN_PORT,
    }
}

#[derive(Clone, Copy)]
pub struct LanConfig {
    own: Ipv4Addr,
    mask: u32,
}

impl LanConfig {
    pub fn new(own: Ipv4Addr, mask: Ipv4Addr) -> Option<Self> {
        let mask = u32::from(mask);
        let host = u32::from(own) & !mask;
        (own.is_private()
            && mask.count_ones() >= 16
            && mask.count_ones() <= 30
            && mask.leading_ones() == mask.count_ones()
            && host != 0
            && host != !mask)
            .then_some(Self { own, mask })
    }

    fn permits(self, ip: Ipv4Addr) -> bool {
        let address = u32::from(ip);
        let own = u32::from(self.own);
        let local = address & !self.mask;
        ip.is_private()
            && address != own
            && address & self.mask == own & self.mask
            && local != 0
            && local != !self.mask
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Route {
    endpoint: SocketAddrV4,
    epoch: u64,
}

struct Candidate {
    route: Route,
    guest: Option<Guest>,
    until: u64,
    sent: u8,
}

struct Routes {
    main: [u8; 20],
    peer: [u8; 20],
    peer_symmetric: [u8; 20],
    peer_lan: [[u8; 20]; 3],
    lan_values: [Option<u16>; 3],
}

impl Routes {
    fn new(keys: &EpochSecret, side: Side, symmetric: bool) -> Self {
        let other = match side {
            Side::Host => Side::Guest,
            Side::Guest => Side::Host,
        };
        Self {
            main: if symmetric {
                keys.symmetric_id(side)
            } else {
                keys.main_id(side)
            },
            peer: keys.main_id(other),
            peer_symmetric: keys.symmetric_id(other),
            peer_lan: keys.lan_ids(other),
            lan_values: [None; 3],
        }
    }
}

struct RegisteredEpoch {
    keys: EpochSecret,
    routes: Routes,
    generation: u64,
}

struct Prepared {
    code: RoomCode,
    ack_marked: bool,
    serial: u64,
    epoch: RegisteredEpoch,
}

struct Grace {
    code: RoomCode,
    serial: u64,
    until: u64,
    primary: RegisteredEpoch,
    edge: Option<RegisteredEpoch>,
}

struct Rotation {
    serial: u64,
    next_serial: u64,
    generation: u64,
    display_until: Option<u64>,
    refresh_marked: bool,
    preview_wait_until: Option<u64>,
    depublished: bool,
    lan_words: bool,
    edge: Option<RegisteredEpoch>,
    prepared: Option<Prepared>,
    grace: Option<Grace>,
}

/// Local host UI state. Copy uses the code from the same snapshot as the countdown.
pub enum CodeDisplay<'a> {
    Inactive,
    Refreshing,
    Current { code: &'a [u8; 8], remaining_seconds: u32 },
}

/// An authenticated handoff also carries the host's bounded UDP repair reply.
/// The gameplay reader must check it before handing other datagrams to ENet.
pub struct Handoff {
    pub authenticated: Authenticated,
    pub final_reply: Option<ConfirmationReplay>,
}

/// Sticky publication timings and record evidence for this attempt.
#[derive(Clone, Copy, Default)]
pub struct Progress {
    /// Milliseconds since the attempt began, based on the caller's monotonic clock.
    pub first_ack_ms: Option<u64>,
    pub first_close_ack_ms: Option<u64>,
    /// An eligible ordinary, symmetric or reconstructed LAN value was received.
    pub peer_record_seen: bool,
    pub symmetric_peer_seen: bool,
    pub handoff_ready: bool,
    pub final_send_pending: bool,
}

/// Owns one v3 invitation and the associated DHT generation on its existing socket.
/// The calling worker owns clocks, entropy, rate-limited ticks and transport handoff.
pub struct SecureRendezvous {
    dht: Rendezvous,
    host: Option<Host>,
    rotation: Option<Box<Rotation>>,
    workspace: Option<Workspace>,
    side: Side,
    code: Option<RoomCode>,
    current: EpochSecret,
    previous: Option<EpochSecret>,
    previous_until: u64,
    generation: u64,
    advertised: bool,
    routes: Routes,
    lan: Option<LanConfig>,
    observed: Option<SocketAddrV4>,
    first_issuer: Option<Ipv4Addr>,
    changed_egress: Option<(SocketAddrV4, Ipv4Addr)>,
    qualified_egress: bool,
    symmetric: bool,
    candidates: Vec<Candidate>,
    queued: VecDeque<(Route, u64)>,
    selected: Option<Route>,
    pub(crate) marks: Marks,
    progress: Progress,
    handoff: Option<Handoff>,
    next_ready: u64,
    clock: WorkerClock,
    started: u64,
    anchor_epoch: u64,
    tried_adjacent: bool,
    // One previous-slot fallback per route. Silent probes cannot spend the
    // reserved opportunity for an exchange that actually sent confirmation.
    previous_trials: [Option<Route>; CANDIDATES + 1],
    discovered: bool,
    monotonic: u64,
    incompatible_frames: u32,
}

impl SecureRendezvous {
    #[inline(never)]
    pub fn new(
        dht: Rendezvous,
        side: Side,
        code: RoomCode,
        lan: Option<LanConfig>,
        utc_seconds: u64,
        now_ms: u64,
        entropy: &mut impl Entropy,
    ) -> io::Result<Box<Self>> {
        Self::new_timed(dht, side, code, lan, utc_seconds, WorkerClock::new(now_ms), entropy)
    }

    #[inline(never)]
    pub(crate) fn new_timed(
        dht: Rendezvous,
        side: Side,
        code: RoomCode,
        lan: Option<LanConfig>,
        utc_seconds: u64,
        clock: WorkerClock,
        entropy: &mut impl Entropy,
    ) -> io::Result<Box<Self>> {
        let now_ms = clock.base_ms();
        if utc_seconds == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let epoch = EpochWindow::at(utc_seconds).current;
        let mut workspace = Workspace::allocate()?;
        let mut marks = Marks::new(now_ms)?;
        let current = workspace.derive(&code, epoch)?;
        marks.push(mark::DERIVE, clock.now());
        let routes = Routes::new(&current, side, false);
        let host = match side {
            Side::Host => Some(Host::new(now_ms, entropy)?),
            Side::Guest => None,
        };
        let mut candidates = Vec::new();
        candidates
            .try_reserve_exact(CANDIDATES)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        let mut queued = VecDeque::new();
        queued
            .try_reserve_exact(QUEUED_HINTS)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        let rotation = host.as_ref().map(|_| Box::new(Rotation {
            serial: 1,
            next_serial: 1,
            generation: 1,
            display_until: None,
            refresh_marked: false,
            preview_wait_until: None,
            depublished: false,
            lan_words: false,
            edge: None,
            prepared: None,
            grace: None,
        }));
        let mut visit = Box::new(Self {
            dht,
            host,
            rotation,
            workspace: Some(workspace),
            side,
            code: Some(code),
            current,
            previous: None,
            previous_until: 0,
            generation: 0,
            advertised: false,
            routes,
            lan,
            observed: None,
            first_issuer: None,
            changed_egress: None,
            qualified_egress: false,
            symmetric: false,
            candidates,
            queued,
            selected: None,
            marks,
            progress: Progress::default(),
            handoff: None,
            next_ready: now_ms,
            clock,
            started: now_ms,
            anchor_epoch: epoch,
            tried_adjacent: false,
            previous_trials: [None; CANDIDATES + 1],
            discovered: false,
            monotonic: now_ms,
            incompatible_frames: 0,
        });
        visit.advertise()?;
        Ok(visit)
    }

    fn sample(&mut self) -> u64 {
        self.monotonic = self.monotonic.max(self.clock.now());
        self.monotonic
    }

    /// Drain on the worker after construction and each tick, including termination.
    /// An OVERFLOW record means this attempt has incomplete evidence.
    pub fn next_mark(&mut self) -> Option<StepMark> {
        self.marks.pop()
    }

    pub fn code_display(&self) -> CodeDisplay<'_> {
        let Some(rotation) = &self.rotation else { return CodeDisplay::Inactive; };
        let now = self.monotonic.max(self.clock.now());
        if let (Some(deadline), Some(code)) = (rotation.display_until, &self.code) {
            if now < deadline && self.dht.0.publication_close_acked(
                self.routes.main.into(), self.generation,
            ) {
                return CodeDisplay::Current {
                    code: code.digits(),
                    remaining_seconds: (deadline - now).div_ceil(1_000) as u32,
                };
            }
        }
        CodeDisplay::Refreshing
    }

    pub fn bound(&self) -> SocketAddrV4 {
        self.dht.local_addr()
    }

    pub fn seed(&mut self, seeds: &[SocketAddrV4]) -> io::Result<()> {
        self.dht.seed(seeds)
    }

    pub fn contacts(&self) -> Vec<SocketAddrV4> {
        self.dht.contacts()
    }

    pub fn incompatible_frames(&self) -> u32 {
        self.incompatible_frames
    }

    pub fn symmetric_peer_seen(&self) -> bool {
        self.progress.symmetric_peer_seen
    }

    pub fn progress(&self) -> Progress {
        Progress {
            handoff_ready: self.handoff.is_some(),
            final_send_pending: self.host.as_ref().is_some_and(Host::final_send_pending),
            ..self.progress
        }
    }

    pub fn stats(&self) -> RendezvousStats {
        self.dht.stats()
    }

    pub fn publications(&self) -> crate::PublicationStats {
        self.dht
            .publication_stats(self.routes.main, self.generation)
    }

    pub fn take_handoff(&mut self) -> Option<Handoff> {
        self.handoff.take()
    }

    pub fn availability(&mut self, now_ms: u64) -> Availability {
        self.host.as_mut().map_or(
            if self.advertised {
                Availability::Open
            } else {
                Availability::Closed
            },
            |host| host.tick(now_ms),
        )
    }

    pub fn activity(&mut self, now_ms: u64) {
        if let Some(host) = &mut self.host {
            host.local_activity(now_ms);
        }
    }

    pub fn close(&mut self) {
        if let Some(host) = &mut self.host {
            host.close();
        }
        self.retire();
        self.handoff = None;
    }

    pub fn mark_full(&mut self, now_ms: u64) {
        if let Some(host) = &mut self.host {
            host.mark_full(now_ms);
        }
        self.retire();
    }

    #[inline(never)]
    pub fn tick(
        &mut self,
        utc_seconds: u64,
        now_ms: u64,
        entropy: &mut impl Entropy,
    ) -> io::Result<()> {
        if utc_seconds == 0 {
            self.close();
            return Err(io::ErrorKind::InvalidInput.into());
        }
        let now = self.monotonic.max(self.clock.observe(now_ms));
        self.monotonic = now;
        if self.availability(now) != Availability::Open
            || (self.host.is_none() && now.saturating_sub(self.started) >= JOIN_WINDOW_MS)
        {
            self.retire();
        }
        let epoch = EpochWindow::at(utc_seconds);
        if self.advertised && self.host.is_some() {
            self.prepare_host_rotation(epoch, utc_seconds, now, entropy)?;
        } else if self.advertised && !epoch.accepts(self.current.epoch()) {
            // Retire an out-of-window guest publication before the next DHT tick.
            self.advance_epoch(epoch, now)?;
        }
        // KDF work may have crossed the display deadline. Stop old writes
        // before advancing the socket, even when the entry sample was valid.
        let now = self.sample();
        if self.rotation.as_ref().is_some_and(|r| {
            !r.depublished && r.display_until.is_some_and(|deadline| now >= deadline)
        }) {
            self.prepare_host_rotation(epoch, utc_seconds, now, entropy)?;
        }
        if self.availability(now) != Availability::Open
            || (self.host.is_none() && now.saturating_sub(self.started) >= JOIN_WINDOW_MS)
        {
            self.retire();
        }
        self.dht.tick();
        let now = self.sample();
        if self.advertised {
            let elapsed = now - self.started;
            if self.progress.first_ack_ms.is_none() && self.publications().acks > 0 {
                self.progress.first_ack_ms = Some(elapsed);
            }
            if self.progress.first_close_ack_ms.is_none()
                && self
                    .dht
                    .0
                    .publication_close_acked(self.routes.main.into(), self.generation)
            {
                self.progress.first_close_ack_ms = Some(elapsed);
                self.marks.push(mark::PUBLISHED, now);
            }
        }
        while let Some(event) = self.dht.next_event() {
            let now = self.sample();
            match event.kind {
                OBSERVED if self.advertised => self.observe(&event)?,
                PEERS if self.advertised => {
                    self.offer_values(event, now);
                    if self.progress.peer_record_seen {
                        self.marks.push(mark::PEER_SEEN, now);
                    }
                }
                RAW => {
                    if let Some(source) = event.address {
                        self.incoming(source, &event.bytes, epoch, now, entropy)?;
                    }
                }
                _ => {}
            }
        }
        if !self.advertised {
            return Ok(());
        }
        let now = self.sample();
        if self.host.is_none() {
            self.advance_epoch(epoch, now)?;
        } else {
            self.promote_ready(epoch, now)?;
        }
        let now = self.sample();
        self.send_probes(epoch, now, entropy)?;
        Ok(())
    }

    fn advertise(&mut self) -> io::Result<()> {
        self.dht.cancel(self.generation);
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(io::ErrorKind::InvalidData)?;
        self.routes = Routes::new(&self.current, self.side, self.symmetric);
        // The adapter recognizes the last implied publication and first two lookups
        // as foreground work. Optional LAN words follow these requests.
        let g = self.generation;
        let mut ok = self.dht.announce(self.routes.main, g, None);
        ok &= Self::register_peers(&mut self.dht, &self.routes, g);
        if self.host.is_none() {
            ok &= Self::register_lan(&mut self.dht, self.lan, &self.current, self.side, &self.routes, g);
        }
        if !ok {
            self.dht.cancel(g);
            self.advertised = false;
            return Err(io::Error::other("room target budget exhausted"));
        }
        self.advertised = true;
        Ok(())
    }

    fn register_lan(
        dht: &mut Rendezvous,
        lan: Option<LanConfig>,
        keys: &EpochSecret,
        side: Side,
        routes: &Routes,
        generation: u64,
    ) -> bool {
        let Some(lan) = lan else { return true; };
        let own = u32::from(lan.own);
        let words = [(own >> 16) as u16, own as u16, dht.local_addr().port()];
        let masks = keys.lan_masks(side);
        let values = std::array::from_fn::<_, 3, _>(|i| words[i] ^ masks[i]);
        let mut ok = true;
        if !values.contains(&0) {
            for (id, port) in keys.lan_ids(side).into_iter().zip(values) {
                ok &= dht.announce(id, generation, Some(port));
            }
        }
        for id in routes.peer_lan {
            ok &= dht.lookup(id, generation);
        }
        ok
    }

    fn register_peers(dht: &mut Rendezvous, routes: &Routes, generation: u64) -> bool {
        let ok = dht.lookup(routes.peer, generation) && dht.lookup(routes.peer_symmetric, generation);
        if ok {
            for id in [routes.peer, routes.peer_symmetric] {
                dht.0.sustain_lookup(id.into(), generation);
            }
        }
        ok
    }

    fn stage_epoch(
        &mut self, rotation: &mut Rotation, keys: EpochSecret, peers: bool,
    ) -> io::Result<RegisteredEpoch> {
        rotation.generation = rotation.generation.checked_add(1).ok_or(io::ErrorKind::InvalidData)?;
        let generation = rotation.generation;
        let routes = Routes::new(&keys, self.side, self.symmetric);
        if !self.dht.0.stage_publication(routes.main.into(), generation)
            || (peers && !Self::register_peers(&mut self.dht, &routes, generation))
        {
            self.dht.cancel(generation);
            return Err(io::Error::other("room target budget exhausted"));
        }
        Ok(RegisteredEpoch { keys, routes, generation })
    }

    fn use_host_epoch(&mut self, epoch: RegisteredEpoch) -> RegisteredEpoch {
        let old = RegisteredEpoch {
            keys: std::mem::replace(&mut self.current, epoch.keys),
            routes: std::mem::replace(&mut self.routes, epoch.routes),
            generation: std::mem::replace(&mut self.generation, epoch.generation),
        };
        self.dht.0.promote_publication(self.routes.main.into(), self.generation);
        self.dht.0.prioritize_lookups([self.routes.peer, self.routes.peer_symmetric], self.generation);
        old
    }

    fn drop_grace(&mut self, grace: Grace) {
        self.dht.cancel(grace.primary.generation);
        if let Some(edge) = grace.edge {
            self.dht.cancel(edge.generation);
        }
        if let Some(host) = &mut self.host {
            host.retire_generation(grace.serial);
        }
    }

    fn set_lan_words(&mut self, rotation: &mut Rotation, enabled: bool) -> io::Result<()> {
        let enabled = enabled && self.lan.is_some();
        if rotation.lan_words == enabled {
            return Ok(());
        }
        if enabled {
            let ok = Self::register_lan(
                &mut self.dht, self.lan, &self.current, self.side, &self.routes, self.generation,
            );
            if !ok {
                return Err(io::Error::other("room target budget exhausted"));
            }
        } else {
            for id in self.current.lan_ids(self.side).into_iter().chain(self.routes.peer_lan) {
                self.dht.0.stop_target(id.into(), self.generation);
            }
            self.routes.lan_values = [None; 3];
        }
        rotation.lan_words = enabled;
        Ok(())
    }

    fn prepare_host_rotation(
        &mut self, window: EpochWindow, utc: u64, now: u64, entropy: &mut impl Entropy,
    ) -> io::Result<()> {
        let mut rotation = self.rotation.take().expect("registered host");
        let result = self.prepare_rotation(&mut rotation, window, utc, now, entropy);
        self.rotation = Some(rotation);
        result
    }

    #[inline(never)]
    fn prepare_rotation(
        &mut self, rotation: &mut Rotation, window: EpochWindow, utc: u64, now: u64,
        entropy: &mut impl Entropy,
    ) -> io::Result<()> {
        if rotation.grace.as_ref().is_some_and(|grace| now >= grace.until) {
            self.drop_grace(rotation.grace.take().expect("expired grace"));
        }
        if let Some(deadline) = rotation.display_until {
            if now >= deadline && !rotation.depublished {
                self.dht.0.stop_target(self.routes.main.into(), self.generation);
                for id in self.current.lan_ids(self.side) {
                    self.dht.0.stop_target(id.into(), self.generation);
                }
                if let Some(edge) = &rotation.edge {
                    self.dht.0.stop_target(edge.routes.main.into(), edge.generation);
                }
                rotation.depublished = true;
                rotation.lan_words = false;
            }
            if now >= deadline.saturating_add(GRACE_MS) && self.code.take().is_some() {
                self.dht.cancel(self.generation);
                self.current.clear();
                if let Some(edge) = rotation.edge.take() {
                    self.dht.cancel(edge.generation);
                }
                self.host.as_mut().expect("registered host").retire_generation(rotation.serial);
            }
        }
        if rotation.edge.as_ref().is_some_and(|edge| !window.accepts(edge.keys.epoch())) {
            let edge = rotation.edge.take().expect("ineligible edge");
            self.dht.cancel(edge.generation);
        }
        if rotation.prepared.as_ref().is_some_and(|next| !window.accepts(next.epoch.keys.epoch())) {
            let next = rotation.prepared.take().expect("ineligible preview");
            self.dht.cancel(next.epoch.generation);
        }
        if window.adjacent.is_some() {
            if let Some(grace) = &rotation.grace {
                for target in grace.primary.routes.peer_lan {
                    self.dht.0.stop_target(target.into(), grace.primary.generation);
                }
            }
        }
        if !rotation.depublished {
            if !window.accepts(self.current.epoch()) {
                let next = if let Some(edge) = rotation.edge.take() {
                    edge
                } else {
                    let code = self.code.as_ref().expect("published host code");
                    let keys = self.workspace.as_mut().expect("host workspace").derive(code, window.current)?;
                    self.dht.cancel(self.generation);
                    self.stage_epoch(rotation, keys, true)?
                };
                let old = self.use_host_epoch(next);
                self.dht.cancel(old.generation);
                rotation.lan_words = false;
                return Ok(());
            }
            self.set_lan_words(rotation, window.adjacent.is_none())?;
            if let Some(other) = window.adjacent.filter(|_| rotation.edge.is_none()) {
                let adjacent = if self.current.epoch() == window.current { other } else { window.current };
                let code = self.code.as_ref().expect("published host code");
                let keys = self.workspace.as_mut().expect("host workspace").derive(code, adjacent)?;
                rotation.edge = Some(self.stage_epoch(rotation, keys, true)?);
                return Ok(());
            }
        }
        let Some(deadline) = rotation.display_until else { return Ok(()); };
        let promote_hour = EpochWindow::at(utc.saturating_add(deadline.saturating_sub(now).div_ceil(1_000))).current;
        if now < deadline.saturating_sub(PREVIEW_MS) || rotation.prepared.is_some() {
            return Ok(());
        }
        let pending = self.host.as_ref().and_then(Host::exchange_deadline);
        let wait_until = rotation.preview_wait_until.get_or_insert(pending.unwrap_or(now));
        if pending.is_some() && now < *wait_until {
            return Ok(());
        }
        let mut generated = None;
        for _ in 0..16 {
            let code = RoomCode::generate(|bytes| entropy.fill(bytes))?;
            if self.code.as_ref().is_none_or(|old| old.digits() != code.digits())
                && rotation.grace.as_ref().is_none_or(|old| old.code.digits() != code.digits())
            {
                generated = Some(code);
                break;
            }
        }
        let code = generated.ok_or_else(|| io::Error::other("room code entropy source repeated"))?;
        let keys = self.workspace.as_mut().expect("host workspace").derive(&code, promote_hour)?;
        rotation.next_serial = rotation.next_serial.checked_add(1).ok_or(io::ErrorKind::InvalidData)?;
        let epoch = self.stage_epoch(rotation, keys, false)?;
        rotation.prepared = Some(Prepared { code, serial: rotation.next_serial, epoch, ack_marked: false });
        self.marks.push(mark::NEXT_PREPARED, self.clock.now());
        Ok(())
    }

    fn promote_ready(&mut self, window: EpochWindow, now: u64) -> io::Result<()> {
        let mut rotation = self.rotation.take().expect("registered host");
        let now = self.sample().max(now);
        let result = self.promote_rotation(&mut rotation, window, now);
        self.rotation = Some(rotation);
        result
    }

    fn promote_rotation(&mut self, rotation: &mut Rotation, window: EpochWindow, now: u64) -> io::Result<()> {
        if let Some(next) = rotation.prepared.as_mut() {
            if !next.ack_marked && window.accepts(next.epoch.keys.epoch())
                && self.dht.0.publication_close_acked(
                    next.epoch.routes.main.into(), next.epoch.generation,
                )
            {
                self.marks.push(mark::NEXT_ACK, now);
                next.ack_marked = true;
            }
        }
        if !rotation.depublished {
            if rotation.display_until.is_none() && window.accepts(self.current.epoch())
                && self.dht.0.publication_close_acked(self.routes.main.into(), self.generation)
            {
                rotation.display_until = Some(now.saturating_add(DISPLAY_MS));
                self.marks.push(mark::READY, now);
            }
            return Ok(());
        }
        let ready = rotation.prepared.as_ref().is_some_and(|next| {
            window.accepts(next.epoch.keys.epoch()) && self.dht.0.publication_close_acked(
                next.epoch.routes.main.into(), next.epoch.generation,
            )
        });
        if !ready {
            if !rotation.refresh_marked {
                self.marks.push(mark::REFRESHING, now);
                rotation.refresh_marked = true;
            }
            return Ok(());
        }
        let prepared = rotation.prepared.take().expect("acknowledged preview");
        if !Self::register_peers(&mut self.dht, &prepared.epoch.routes, prepared.epoch.generation) {
            self.dht.cancel(prepared.epoch.generation);
            return Err(io::Error::other("room target budget exhausted"));
        }
        let primary = self.use_host_epoch(prepared.epoch);
        let expired = self.code.replace(prepared.code);
        let edge = rotation.edge.take();
        let until = rotation.display_until.expect("departing display").saturating_add(GRACE_MS);
        if let Some(old) = rotation.grace.take() {
            self.drop_grace(old);
        }
        if let Some(code) = expired.filter(|_| now < until) {
            rotation.grace = Some(Grace { code, serial: rotation.serial, until, primary, edge });
        } else {
            self.dht.cancel(primary.generation);
            if let Some(edge) = edge {
                self.dht.cancel(edge.generation);
            }
        }
        rotation.serial = prepared.serial;
        rotation.display_until = Some(now.saturating_add(DISPLAY_MS));
        rotation.refresh_marked = false;
        self.marks.push(mark::NEXT_READY, now);
        rotation.preview_wait_until = None;
        rotation.depublished = false;
        Ok(())
    }

    fn retire(&mut self) {
        if self.advertised {
            self.dht.cancel(self.generation);
        }
        self.advertised = false;
        if let Some(rotation) = self.rotation.take() {
            if let Some(edge) = rotation.edge {
                self.dht.cancel(edge.generation);
            }
            if let Some(prepared) = rotation.prepared {
                self.dht.cancel(prepared.epoch.generation);
            }
            if let Some(grace) = rotation.grace {
                self.dht.cancel(grace.primary.generation);
                if let Some(edge) = grace.edge {
                    self.dht.cancel(edge.generation);
                }
            }
        }
        self.code = None;
        self.workspace = None;
        self.previous = None;
        self.current.clear();
        self.candidates.clear();
        self.queued.clear();
        self.selected = None;
    }

    fn advance_epoch(&mut self, window: EpochWindow, now: u64) -> io::Result<()> {
        if self
            .previous
            .as_ref()
            .is_some_and(|old| now >= self.previous_until || !window.accepts(old.epoch()))
        {
            self.previous = None;
        }
        let current = self.current.epoch();
        let next = if self.host.is_none() && !window.accepts(current) {
            if !self.tried_adjacent || window.current != self.anchor_epoch {
                self.close();
                return Err(io::ErrorKind::InvalidInput.into());
            }
            // A previous-hour fallback aged out during the join window.
            Some(window.current)
        } else if !self.tried_adjacent && self.anchor_epoch == current && self.handoff.is_none() {
            let no_route = !self.discovered
                && !self.progress.symmetric_peer_seen
                && self
                    .dht
                    .0
                    .lookup_finished(self.routes.peer.into(), self.generation);
            if no_route || now.saturating_sub(self.started) >= AUTH_RECOVERY_MS {
                if window.current != current && window.accepts(current) {
                    Some(window.current)
                } else if window.current == current {
                    window.adjacent
                } else {
                    None
                }
            } else {
                None
            }
        } else {
            None
        };
        let Some(next) = next else { return Ok(()) };
        let next_root = if let Some(stashed) = self.previous.take().filter(|keys| keys.epoch() == next) {
            stashed
        } else {
            let code = self.code.as_ref().ok_or(io::ErrorKind::NotConnected)?;
            self.workspace.as_mut().ok_or(io::ErrorKind::NotConnected)?.derive(code, next)?
        };
        let previous = std::mem::replace(&mut self.current, next_root);
        if window.accepts(previous.epoch()) {
            self.previous_until = now.saturating_add(HINT_TTL_MS);
            self.previous = Some(previous);
        }
        self.tried_adjacent = true;
        // Rotate only the target group. An already selected exchange keeps its
        // exact endpoint, old epoch and transcript through the recovery seam.
        self.next_ready = now;
        self.advertise()
    }

    fn reset_main_route(
        dht: &mut Rendezvous, keys: &EpochSecret, routes: &mut Routes, generation: u64,
        symmetric: bool, foreground: bool,
    ) -> io::Result<()> {
        dht.0.stop_target(routes.main.into(), generation);
        routes.main = if symmetric { keys.symmetric_id(Side::Host) } else { keys.main_id(Side::Host) };
        if !dht.0.stage_publication(routes.main.into(), generation) {
            return Err(io::Error::other("room target budget exhausted"));
        }
        if foreground {
            dht.0.promote_publication(routes.main.into(), generation);
        }
        Ok(())
    }

    fn observe(&mut self, event: &RendezvousEvent) -> io::Result<()> {
        let (Some(observed), Some(issuer)) = (event.observed, event.address) else {
            return Ok(());
        };
        let issuer = *issuer.ip();
        let (Some(first), Some(first_issuer)) = (self.observed, self.first_issuer) else {
            self.observed = Some(observed);
            self.first_issuer = Some(issuer);
            return Ok(());
        };
        let mut changed = false;
        if observed.ip() == first.ip() {
            if issuer != first_issuer {
                self.qualified_egress = true;
                if first.port() != observed.port() && !self.symmetric {
                    self.symmetric = true;
                    changed = true;
                }
            }
        } else if let Some((candidate, candidate_issuer)) = self.changed_egress.filter(|(candidate, _)| {
            candidate.ip() == observed.ip()
        }) {
            if candidate_issuer != issuer {
                self.observed = Some(candidate);
                self.first_issuer = Some(candidate_issuer);
                self.qualified_egress = true;
                self.symmetric = candidate.port() != observed.port();
                self.changed_egress = None;
                changed = true;
            }
        } else {
            self.changed_egress = Some((observed, issuer));
        }
        if !changed || !self.advertised {
            return Ok(());
        }
        if let Some(rotation) = &mut self.rotation {
            if !rotation.depublished {
                Self::reset_main_route(&mut self.dht, &self.current, &mut self.routes,
                    self.generation, self.symmetric, true)?;
                if let Some(edge) = &mut rotation.edge {
                    Self::reset_main_route(&mut self.dht, &edge.keys, &mut edge.routes,
                        edge.generation, self.symmetric, false)?;
                }
            }
            if let Some(prepared) = &mut rotation.prepared {
                prepared.ack_marked = false;
                let epoch = &mut prepared.epoch;
                Self::reset_main_route(&mut self.dht, &epoch.keys, &mut epoch.routes,
                    epoch.generation, self.symmetric, false)?;
            }
        } else {
            self.advertise()?;
        }
        Ok(())
    }

    fn offer_values(&mut self, event: RendezvousEvent, now: u64) {
        let Some(target) = event.target.map(|id| *id.as_bytes()) else { return; };
        let selected = if event.generation == self.generation {
            Some((&mut self.routes, &self.current))
        } else if let Some(rotation) = &mut self.rotation {
            if let Some(edge) = rotation.edge.as_mut().filter(|edge| edge.generation == event.generation) {
                Some((&mut edge.routes, &edge.keys))
            } else if let Some(grace) = rotation.grace.as_mut().filter(|grace| now < grace.until) {
                if grace.primary.generation == event.generation {
                    Some((&mut grace.primary.routes, &grace.primary.keys))
                } else {
                    grace.edge.as_mut().filter(|edge| edge.generation == event.generation)
                        .map(|edge| (&mut edge.routes, &edge.keys))
                }
            } else {
                None
            }
        } else {
            None
        };
        let Some((routes, keys)) = selected else { return; };
        let epoch = keys.epoch();
        if target == routes.peer {
            let loopback = self.dht.local_addr().ip().is_loopback();
            for value in event.values {
                if public(value) || (loopback && value.ip().is_loopback()) {
                    self.progress.peer_record_seen = true;
                    self.offer(value, epoch, now);
                }
            }
        } else if target == routes.peer_symmetric {
            let symmetric = event.values.iter().any(|&value| public(value));
            self.progress.symmetric_peer_seen |= symmetric;
            self.progress.peer_record_seen |= symmetric;
        } else if let Some(index) = routes.peer_lan.iter().position(|id| *id == target) {
            let Some(lan) = self.lan else { return; };
            let Some(egress) = self.observed.filter(|_| self.qualified_egress) else { return; };
            let Some(value) = event.values.iter().find(|value| value.ip() == egress.ip() && value.port() != 0)
            else { return; };
            routes.lan_values[index] = Some(value.port());
            let [Some(high), Some(low), Some(port)] = routes.lan_values else { return; };
            let other = match self.side {
                Side::Host => Side::Guest,
                Side::Guest => Side::Host,
            };
            let mask = keys.lan_masks(other);
            let ip = Ipv4Addr::from((u32::from(high ^ mask[0]) << 16) | u32::from(low ^ mask[1]));
            if lan.permits(ip) {
                self.progress.peer_record_seen = true;
                self.offer(SocketAddrV4::new(ip, port ^ mask[2]), epoch, now);
            }
        }
    }

    fn permits(&self, endpoint: SocketAddrV4) -> bool {
        endpoint.port() != 0
            && (public(endpoint)
                || (self.bound().ip().is_loopback() && endpoint.ip().is_loopback())
                || self.lan.is_some_and(|lan| lan.permits(*endpoint.ip())))
    }

    fn offer(&mut self, endpoint: SocketAddrV4, epoch: u64, now: u64) {
        let route = Route { endpoint, epoch };
        if !self.permits(endpoint)
            || self
                .candidates
                .iter()
                .any(|candidate| candidate.route == route)
            || self.queued.iter().any(|&(queued, _)| queued == route)
        {
            return;
        }
        if self.queued.len() >= QUEUED_HINTS {
            self.queued.pop_front();
        }
        self.queued
            .push_back((route, now.saturating_add(HINT_TTL_MS)));
        self.discovered = true;
    }

    fn keys_for(&self, epoch: u64, window: EpochWindow, now: u64) -> Option<&EpochSecret> {
        if !window.accepts(epoch) {
            return None;
        }
        if self.current.epoch() == epoch {
            return Some(&self.current);
        }
        self.previous
            .as_ref()
            .filter(|old| old.epoch() == epoch && now < self.previous_until)
    }

    fn host_invites<'a>(
        rotation: Option<&'a Rotation>, current: &'a EpochSecret, epoch: u64,
        window: EpochWindow, now: u64,
    ) -> [Option<Invite<'a>>; 2] {
        let Some(rotation) = rotation else { return [None, None]; };
        let Some(deadline) = rotation.display_until else { return [None, None]; };
        if !window.accepts(epoch) {
            return [None, None];
        }
        let current = Some(current).filter(|key| key.epoch() == epoch).or_else(|| {
            rotation.edge.as_ref().filter(|edge| edge.keys.epoch() == epoch).map(|edge| &edge.keys)
        }).map(|keys| Invite { keys, serial: rotation.serial, until: deadline.saturating_add(GRACE_MS) })
          .filter(|invite| now < invite.until);
        if now >= deadline {
            return [None, current];
        }
        let previous = rotation.grace.as_ref().filter(|grace| now < grace.until).and_then(|grace| {
            Some(&grace.primary.keys).filter(|keys| keys.epoch() == epoch).or_else(|| {
                grace.edge.as_ref().filter(|edge| edge.keys.epoch() == epoch).map(|edge| &edge.keys)
            }).map(|keys| Invite { keys, serial: grace.serial, until: grace.until })
        });
        [current, previous]
    }

    fn incoming(
        &mut self,
        source: SocketAddrV4,
        bytes: &[u8],
        window: EpochWindow,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> io::Result<()> {
        if !self.permits(source) {
            return Ok(());
        }
        if bytes.starts_with(b"EDP2")
            || (bytes.starts_with(b"EDP3") && bytes.get(4).is_some_and(|revision| *revision != MAGIC[4]))
        {
            self.incompatible_frames = self.incompatible_frames.saturating_add(1);
            return Ok(());
        }
        if bytes.len() != PACKET_LEN {
            return Ok(());
        }
        let Some(frame) = Frame::parse(bytes) else {
            return Ok(());
        };
        if let Some(host) = &mut self.host {
            let invites = Self::host_invites(self.rotation.as_deref(), &self.current, frame.context.epoch, window, now);
            let clock = &self.clock;
            match host.receive_timed(source, bytes, invites, now, entropy, || clock.now()) {
                Ok(Some(reply)) => {
                    if frame.kind == Message::Hello {
                        self.marks.push(mark::PUNCH_RECEIVED, now);
                    }
                    if self.dht.send_raw(source, &reply).is_ok() {
                        let now = now.max(self.clock.now());
                        self.marks.push(mark::PUNCH_SENT, now);
                        if let Some((authenticated, final_reply)) =
                            host.confirm_sent(source, &reply, now)
                        {
                            self.marks.push(mark::CONFIRMED, now);
                            self.handoff = Some(Handoff {
                                authenticated,
                                final_reply: Some(final_reply),
                            });
                        }
                    }
                    if host.tick(now) != Availability::Open {
                        self.retire();
                    }
                }
                Ok(None) | Err(HandshakeError::InvalidProof) => {}
                Err(error) => return Err(entropy_error(error)),
            }
            return Ok(());
        }
        if !self.advertised || self.keys_for(frame.context.epoch, window, now).is_none() {
            return Ok(());
        }
        let route = Route {
            endpoint: source,
            epoch: frame.context.epoch,
        };
        if frame.kind == Message::Ready {
            self.offer(source, route.epoch, now);
            return Ok(());
        }
        let keys = if self.current.epoch() == route.epoch {
            &self.current
        } else {
            self.previous.as_ref().expect("checked previous epoch")
        };
        let Some(guest) = self
            .candidates
            .iter_mut()
            .find(|candidate| candidate.route == route)
            .and_then(|candidate| candidate.guest.as_mut())
        else {
            return Ok(());
        };
        let awaiting = guest.waiting_for_challenge();
        match guest.receive(source, bytes, keys, now, entropy) {
            Ok(()) => {}
            Err(HandshakeError::InvalidProof) => return Ok(()),
            Err(error) => return Err(entropy_error(error)),
        }
        if awaiting && !guest.waiting_for_challenge() && !guest.finished() {
            self.marks.push(mark::PUNCH_RECEIVED, now);
        }
        if let Some(authenticated) = guest.take_admitted() {
            if self.selected == Some(route)
                && self.sample().saturating_sub(self.started) < JOIN_WINDOW_MS
            {
                self.marks.push(mark::CONFIRMED, self.monotonic);
                self.handoff = Some(Handoff {
                    authenticated,
                    final_reply: None,
                });
                self.retire();
            }
        }
        Ok(())
    }

    fn send_probes(
        &mut self,
        window: EpochWindow,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> io::Result<()> {
        let current = self.current.epoch();
        let previous = self
            .previous
            .as_ref()
            .filter(|_| now < self.previous_until)
            .map(EpochSecret::epoch);
        let rotation = self.rotation.as_deref();
        let root = &self.current;
        let accepts = |route: Route| {
            if self.host.is_some() {
                rotation.is_some_and(|rotation| {
                    rotation.display_until.is_none()
                        && window.accepts(route.epoch)
                        && route.epoch == current
                        || Self::host_invites(Some(rotation), root, route.epoch, window, now)
                            .into_iter().any(|invite| invite.is_some())
                })
            } else {
                window.accepts(route.epoch) && (route.epoch == current || Some(route.epoch) == previous)
            }
        };
        if self.host.is_none() && now.saturating_sub(self.started) < JOIN_WINDOW_MS {
            // Prefer the selected exchange when its confirmation timed out.
            // While the host refreshes, even the real current-slot Hello can
            // be silent. Probe the previous slot fairly for those routes too.
            for candidate in &mut self.candidates {
                let Some(guest) = candidate.guest.as_ref() else { continue; };
                let route = candidate.route;
                if !guest.expired(now) || !accepts(route)
                    || self.previous_trials.contains(&Some(route))
                {
                    continue;
                }
                let selected = self.selected == Some(route) && guest.sent_confirmation();
                let index = if selected && self.previous_trials[0].is_none() {
                    0
                } else {
                    let Some(free) = self.previous_trials[1..].iter().position(Option::is_none)
                    else { continue; };
                    free + 1
                };
                let retry = Guest::for_slot(route.endpoint, route.epoch, PREVIOUS, now, entropy)
                    .map_err(entropy_error)?;
                self.previous_trials[index] = Some(route);
                if self.selected == Some(route) {
                    self.selected = None;
                }
                candidate.guest = Some(retry);
            }
        }
        self.candidates.retain(|candidate| {
            accepts(candidate.route)
                && if let Some(guest) = &candidate.guest {
                    !guest.expired(now)
                } else {
                    candidate.sent < MAX_READY_SENDS && now < candidate.until
                }
        });
        if self.selected.is_some_and(|selected| {
            !self
                .candidates
                .iter()
                .any(|candidate| candidate.route == selected)
        }) {
            self.selected = None;
        }
        // A silent retry yields immediately to fresh queued work, never
        // evicting a responsive exchange or the reserved confirmation retry.
        self.queued.retain(|(route, expiry)| now < *expiry && accepts(*route));
        let mut demand = self.queued.len().min(CANDIDATES)
            .saturating_sub(CANDIDATES - self.candidates.len());
        if demand > 0 {
            self.candidates.retain(|c| {
                let Some(guest) = c.guest.as_ref() else { return true; };
                if demand == 0 || !guest.waiting_for_challenge() {
                    return true;
                }
                let Some(reservation) = self.previous_trials[1..].iter_mut()
                    .find(|entry| **entry == Some(c.route))
                else { return true; };
                // Release only unsent work. A successful send always spends
                // the route allowance even if its answer has not arrived.
                if !guest.sent_any() {
                    *reservation = None;
                }
                demand -= 1;
                false
            });
        }
        while self.candidates.len() < CANDIDATES {
            let Some((route, expiry)) = self.queued.pop_front() else {
                break;
            };
            if now >= expiry || !accepts(route) {
                continue;
            }
            let guest = if self.host.is_none() {
                Some(Guest::new(route.endpoint, route.epoch, now, entropy).map_err(entropy_error)?)
            } else {
                None
            };
            self.candidates.push(Candidate {
                route,
                guest,
                until: now.saturating_add(READY_TTL_MS),
                sent: 0,
            });
        }
        if self.host.is_some() {
            if now >= self.next_ready {
                self.next_ready = now.saturating_add(READY_MS);
                for candidate in &mut self.candidates {
                    let hint =
                        Context::fresh(candidate.route.epoch, [0; 16]).packet(Message::Ready, &[]);
                    if self.dht.send_raw(candidate.route.endpoint, &hint).is_ok() {
                        self.marks.push(mark::PUNCH_SENT, self.clock.now());
                    }
                    candidate.sent += 1;
                }
                if self.lan.is_some() && window.accepts(current) {
                    let hint = Context::fresh(current, [0; 16]).packet(Message::Ready, &[]);
                    let _ = self.dht.send_raw(
                        SocketAddrV4::new(Ipv4Addr::BROADCAST, GUEST_LAN_PORT),
                        &hint,
                    );
                }
            }
        } else {
            if self.selected.is_none() {
                if let Some((route, guest)) = self.candidates.iter_mut().find_map(|candidate| {
                    candidate
                        .guest
                        .as_mut()
                        .filter(|guest| guest.awaiting_confirmation())
                        .map(|guest| (candidate.route, guest))
                }) {
                    self.selected = Some(route);
                    guest.select(now);
                }
            }
            for candidate in &mut self.candidates {
                let Some(guest) = &mut candidate.guest else {
                    continue;
                };
                if guest.awaiting_confirmation() && self.selected != Some(candidate.route) {
                    continue;
                }
                if let Some(packet) = guest.outbound(now) {
                    if self.dht.send_raw(candidate.route.endpoint, packet).is_ok() {
                        self.marks.push(mark::PUNCH_SENT, self.clock.now());
                        guest.note_sent();
                    }
                }
            }
        }
        Ok(())
    }
}

fn entropy_error(error: HandshakeError) -> io::Error {
    match error {
        HandshakeError::Entropy(error) => error,
        HandshakeError::InvalidProof => io::ErrorKind::InvalidData.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::UdpSocket;

    fn random(bytes: &mut [u8]) -> io::Result<()> {
        bytes.fill(0x91);
        Ok(())
    }

    fn setup(side: Side, seconds: u64) -> Box<SecureRendezvous> {
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let dht = Rendezvous(crate::room::Room::new(bind, &[], false).unwrap());
        let code = RoomCode::parse([b'1'; 8]).unwrap();
        let mut clock = WorkerClock::new(0);
        clock.fixed = Some(0);
        SecureRendezvous::new_timed(dht, side, code, None, seconds, clock, &mut random).unwrap()
    }

    fn socket_addr(socket: &UdpSocket) -> SocketAddrV4 {
        let std::net::SocketAddr::V4(address) = socket.local_addr().unwrap() else {
            unreachable!()
        };
        address
    }

    fn packet(socket: &UdpSocket) -> super::super::Packet {
        let mut packet = [0; PACKET_LEN];
        let received = socket.recv(&mut packet).unwrap();
        assert_eq!(received, PACKET_LEN);
        packet
    }

    #[test]
    fn revision_three_completes_through_udp_demux() {
        let time = 36_500;
        let mut host = setup(Side::Host, time);
        let mut guest = setup(Side::Guest, time);
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(time, 0, &mut random).unwrap();
        guest.offer(host.bound(), EpochWindow::at(time).current, 1);
        for now in 1..=30 {
            guest.tick(time, now, &mut random).unwrap();
            host.tick(time, now, &mut random).unwrap();
            if guest.progress().handoff_ready && host.progress().handoff_ready {
                break;
            }
        }
        for room in [&mut host, &mut guest] {
            let marks: Vec<_> = std::iter::from_fn(|| room.next_mark()).collect();
            assert!(marks.windows(2).all(|m| m[0].elapsed_ms <= m[1].elapsed_ms));
            for step in [mark::DERIVE, mark::PUNCH_SENT, mark::PUNCH_RECEIVED, mark::CONFIRMED] {
                assert_eq!(marks.iter().filter(|m| m.step == step).count(), 1);
            }
            assert!(room.next_mark().is_none());
        }
        let guest = guest.take_handoff().expect("guest verified host through UDP");
        let host = host.take_handoff().expect("host verified guest through UDP");
        assert!(guest.authenticated.session_key() == host.authenticated.session_key());
        assert!(guest.authenticated.room_password()[..] == host.authenticated.room_password()[..]);
    }

    #[test]
    fn stale_hints_cannot_spend_the_live_grace_exchange() {
        let time = 36_500;
        let epoch = EpochWindow::at(time).current;
        for (promote, count) in [(true, 3), (false, 3), (true, 4), (false, 4)] {
            let mut host = setup(Side::Host, time);
            host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
            host.tick(time, 0, &mut random).unwrap();
            host.tick(time + 22, 22_000, &mut random).unwrap();
            if promote {
                let preview = host.rotation.as_ref().unwrap().prepared.as_ref().unwrap();
                host.dht.0.fixture_ack(preview.epoch.routes.main.into(), preview.epoch.generation);
            }
            host.tick(time + 30, 30_000, &mut random).unwrap();
            let mut guest = setup(Side::Guest, time + 30);
            let silent: Vec<_> = (0..count).map(|_| {
                UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
            }).collect();
            for socket in &silent {
                guest.offer(socket_addr(socket), epoch, 0);
            }
            guest.tick(time + 30, 0, &mut random).unwrap();
            let live = host.bound();
            guest.offer(live, epoch, 4_900);
            assert!(guest.queued.iter().any(|(r, _)| r.endpoint == live));
            guest.tick(time + 34, 4_900, &mut random).unwrap();
            // The stale probes expire before the live challenge arrives.
            guest.tick(time + 35, 5_001, &mut random).unwrap();
            assert!(guest.candidates.iter().any(|c| c.route.endpoint == live));
            assert_eq!(guest.previous_trials[1..].iter().flatten().count(), 3);
            assert!(guest.previous_trials[0].is_none());
            for now in (5_002..11_950).step_by(50) {
                let wall = time + 30 + now / 1_000;
                host.tick(wall, 30_000 + now, &mut random).unwrap();
                guest.tick(wall, now, &mut random).unwrap();
                if guest.progress().handoff_ready {
                    break;
                }
            }
            let tried: Vec<_> = guest.previous_trials.iter().flatten().collect();
            assert_eq!(tried.iter().filter(|r| r.endpoint == live).count(), 1);
            if promote {
                assert!(guest.previous_trials[0].is_some_and(|r| r.endpoint == live));
            }
            let g = guest.take_handoff().expect("old code admitted within grace");
            let h = host.take_handoff().expect("one admission");
            assert!(g.authenticated.session_key() == h.authenticated.session_key());
            assert!(host.take_handoff().is_none());
        }
    }

    #[test]
    fn hourly_overlap_keeps_both_old_code_roots_through_promotion() {
        let time = 39_596;
        let mut host = setup(Side::Host, time);
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(time, 0, &mut random).unwrap();
        let rotation = host.rotation.as_ref().unwrap();
        assert_eq!(host.current.epoch(), 10);
        assert_eq!(rotation.edge.as_ref().unwrap().keys.epoch(), 11);
        assert!(!rotation.lan_words);
        host.tick(time + 22, 22_000, &mut random).unwrap();
        let preview = host.rotation.as_ref().unwrap().prepared.as_ref().unwrap();
        assert_eq!(preview.epoch.keys.epoch(), 11);
        host.dht.0.fixture_ack(preview.epoch.routes.main.into(), preview.epoch.generation);
        host.tick(time + 30, 30_000, &mut random).unwrap();
        let window = EpochWindow::at(time + 31);
        let rotation = host.rotation.as_deref();
        for epoch in [10, 11] {
            let rules = SecureRendezvous::host_invites(rotation, &host.current, epoch, window, 31_000);
            assert!(rules[1].is_some(), "both old-code publications are eligible during grace");
        }
        let window = EpochWindow::at(39_720);
        assert!(SecureRendezvous::host_invites(rotation, &host.current, 10, window, 124_000)
            .into_iter().all(|invite| invite.is_none()));
    }

    #[test]
    fn display_samples_clock_without_another_poll() {
        let mut room = setup(Side::Host, 36_500);
        room.dht.0.fixture_ack(room.routes.main.into(), room.generation);
        room.clock.fixed = Some(400);
        room.tick(36_500, 0, &mut random).unwrap();
        room.clock.fixed = Some(30_399);
        assert!(matches!(room.code_display(), CodeDisplay::Current { remaining_seconds: 1, .. }));
        room.clock.fixed = Some(30_400);
        assert!(matches!(room.code_display(), CodeDisplay::Refreshing));
    }

    #[test]
    fn delayed_preview_ack_keeps_absolute_grace_and_restarts_display() {
        let time = 36_500;
        let window = EpochWindow::at(time);
        let mut host = setup(Side::Host, time);
        assert!(matches!(host.code_display(), CodeDisplay::Refreshing));
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(time, 0, &mut random).unwrap();
        assert!(matches!(host.code_display(), CodeDisplay::Current { remaining_seconds: 30, .. }));
        host.tick(time + 22, 22_000, &mut random).unwrap();
        let preview = host.rotation.as_ref().unwrap().prepared.as_ref().unwrap();
        let (key, generation) = (preview.epoch.routes.main, preview.epoch.generation);
        assert_ne!(host.generation, generation);
        host.tick(time + 30, 30_000, &mut random).unwrap();
        assert!(matches!(host.code_display(), CodeDisplay::Refreshing));
        let invites = SecureRendezvous::host_invites(
            host.rotation.as_deref(), &host.current, window.current, window, 30_000,
        );
        assert!(invites[0].is_none() && invites[1].is_some());
        host.dht.0.fixture_ack(key.into(), generation);
        host.tick(time + 34, 34_000, &mut random).unwrap();
        assert!(matches!(host.code_display(), CodeDisplay::Current { remaining_seconds: 30, .. }));
        let marks: Vec<_> = std::iter::from_fn(|| host.next_mark())
            .map(|m| (m.step, m.elapsed_ms)).collect();
        assert!(marks.contains(&(mark::READY, 0)));
        assert!(marks.contains(&(mark::NEXT_PREPARED, 22_000)));
        assert!(marks.contains(&(mark::REFRESHING, 30_000)));
        assert!(marks.contains(&(mark::NEXT_ACK, 34_000)));
        assert!(marks.contains(&(mark::NEXT_READY, 34_000)));
        assert_eq!(host.generation, generation);
        assert_eq!(host.rotation.as_ref().unwrap().grace.as_ref().unwrap().until, 45_000);
        for (now, good) in [(44_999, true), (45_000, false)] {
            let invites = SecureRendezvous::host_invites(
                host.rotation.as_deref(), &host.current, window.current, window, now,
            );
            assert!(invites[0].is_some());
            assert_eq!(invites[1].is_some(), good);
        }
    }

    #[test]
    fn before_rollover_cookie_survives_promotion_but_final_obeys_grace() {
        let time = 36_500;
        let window = EpochWindow::at(time);
        for (final_at, verified_at, allowed) in [
            (44_999, 44_999, true),
            (44_999, 45_000, false), // entered in grace, clock crossed during proof
            (45_000, 45_000, false),
        ] {
            let mut entropy = |out: &mut [u8]| {
                // Different from the locally injected initial digits. Fixture only.
                out.fill(0x54);
                Ok(())
            };
            let mut room = setup(Side::Host, time);
            room.dht.0.fixture_ack(room.routes.main.into(), room.generation);
            room.tick(time, 0, &mut entropy).unwrap();
            room.tick(time + 22, 22_000, &mut entropy).unwrap();
            let preview = room.rotation.as_ref().unwrap().prepared.as_ref().unwrap();
            let (key, generation) = (preview.epoch.routes.main, preview.epoch.generation);
            room.dht.0.fixture_ack(key.into(), generation);

            let host_addr = room.bound();
            let guest_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
            let mut guest = Guest::new(host_addr, window.current, 29_900, &mut entropy).unwrap();
            let phase = |room: &SecureRendezvous, now| -> [bool; 2] {
                SecureRendezvous::host_invites(room.rotation.as_deref(), &room.current, window.current, window, now)
                    .map(|invite| invite.is_some())
            };
            assert_eq!(phase(&room, 29_900), [true, false]);
            let hello = *guest.outbound(29_900).unwrap();
            let invites = SecureRendezvous::host_invites(
                room.rotation.as_deref(), &room.current, window.current, window, 29_900,
            );
            let challenge = room.host.as_mut().unwrap().receive_invites(
                guest_addr, &hello, invites, 29_900, &mut entropy,
            ).unwrap().unwrap();
            guest.receive(host_addr, &challenge, &room.current, 29_901, &mut entropy).unwrap();

            room.tick(time + 30, 30_000, &mut entropy).unwrap();
            assert_eq!(phase(&room, 30_000), [true, true]);
            let invites = SecureRendezvous::host_invites(
                room.rotation.as_deref(), &room.current, window.current, window, 30_001,
            );
            let guest_share = *guest.outbound(30_001).unwrap();
            let answer = room.host.as_mut().unwrap().receive_invites(
                guest_addr, &guest_share, invites, 30_001, &mut entropy,
            ).unwrap().unwrap();
            guest.receive(host_addr, &answer, invites[1].unwrap().keys, 30_002, &mut entropy).unwrap();

            // An independent previous-slot attempt near cutoff can reach key confirmation.
            let start = final_at - 3;
            let mut guest = Guest::for_slot(guest_addr, window.current, PREVIOUS, start, &mut entropy).unwrap();
            let invites = SecureRendezvous::host_invites(
                room.rotation.as_deref(), &room.current, window.current, window, start,
            );
            let hello = *guest.outbound(start).unwrap();
            let host = room.host.as_mut().unwrap();
            let challenge = host.receive_invites(
                guest_addr, &hello, invites, start, &mut entropy,
            ).unwrap().unwrap();
            let old_keys = invites[1].unwrap().keys;
            guest.receive(guest_addr, &challenge, old_keys, start + 1, &mut entropy).unwrap();
            let offer = guest.outbound(start + 1).unwrap();
            let share = host.receive_invites(
                guest_addr, offer, invites, start + 1, &mut entropy,
            ).unwrap().unwrap();
            guest.receive(guest_addr, &share, old_keys, start + 2, &mut entropy).unwrap();
            let confirmation = *guest.outbound(start + 2).unwrap();
            guest.note_sent();
            let invites = SecureRendezvous::host_invites(
                room.rotation.as_deref(), &room.current, window.current, window, final_at,
            );
            let reply = host.receive_timed(
                guest_addr, &confirmation, invites, final_at, &mut entropy, || verified_at,
            ).unwrap();
            assert_eq!(reply.is_some(), allowed);
            if let Some(reply) = reply {
                guest.receive(guest_addr, &reply, old_keys, final_at, &mut entropy).unwrap();
                let (host_key, _) = host.confirm_sent(guest_addr, &reply, final_at).unwrap();
                assert!(host_key.session_key() == guest.take_admitted().unwrap().session_key());
            }
        }
    }

    #[test]
    fn guest_leaves_previous_epoch_at_skew_cutoff() {
        let start = 36_116;
        let mut guest = setup(Side::Guest, start);
        guest
            .advance_epoch(EpochWindow::at(start + 2), AUTH_RECOVERY_MS)
            .unwrap();
        assert_eq!(guest.current.epoch(), 9);
        let generation = guest.generation;
        guest.tick(start + 4, 4_000, &mut random).unwrap();
        assert_eq!(guest.current.epoch(), 10);
        assert_eq!(guest.generation, generation + 1);
        assert!(guest.advertised && guest.tried_adjacent);
        assert!(guest.previous.is_none());
        guest.tick(start + 5, 5_000, &mut random).unwrap();
        assert_eq!(guest.generation, generation + 1);
    }

    #[test]
    fn lost_final_survives_adjacent_recovery_at_both_edges() {
        let host_udp = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        host_udp
            .set_read_timeout(Some(std::time::Duration::from_millis(400)))
            .unwrap();
        let endpoint = socket_addr(&host_udp);
        for (time, adjacent) in [(36_000, 9), (39_599, 11)] {
            let window = EpochWindow::at(time);
            let mut guest = setup(Side::Guest, time);
            let code = RoomCode::parse([b'1'; 8]).unwrap();
            let old = Workspace::allocate()
                .unwrap()
                .derive(&code, window.current)
                .unwrap();
            let mut host = Host::new(0, &mut random).unwrap();
            let guest_addr = guest.bound();
            guest.offer(endpoint, window.current, 0);
            guest.send_probes(window, 0, &mut random).unwrap();

            let hello = packet(&host_udp);
            let challenge = host
                .receive(guest_addr, &hello, &old, 10, &mut random)
                .unwrap()
                .unwrap();
            guest
                .incoming(endpoint, &challenge, window, 20, &mut random)
                .unwrap();
            guest.send_probes(window, 20, &mut random).unwrap();
            let share = packet(&host_udp);
            let host_share = host
                .receive(guest_addr, &share, &old, 30, &mut random)
                .unwrap()
                .unwrap();
            guest
                .incoming(endpoint, &host_share, window, 40, &mut random)
                .unwrap();
            guest.send_probes(window, 40, &mut random).unwrap();
            let proof = packet(&host_udp);
            let final_packet = host
                .receive(guest_addr, &proof, &old, 50, &mut random)
                .unwrap()
                .unwrap();
            let (host_key, mut replay) = host.confirm_sent(guest_addr, &final_packet, 50).unwrap();
            let first_gen = guest.generation;

            guest.advance_epoch(window, AUTH_RECOVERY_MS).unwrap();
            assert_eq!(guest.current.epoch(), adjacent);
            assert_ne!(guest.generation, first_gen);
            assert_eq!(guest.selected.unwrap().epoch, window.current);
            guest
                .send_probes(window, AUTH_RECOVERY_MS, &mut random)
                .unwrap();
            let recovered = *replay
                .reply(guest_addr, &packet(&host_udp), AUTH_RECOVERY_MS)
                .unwrap();
            guest
                .incoming(
                    endpoint,
                    &recovered,
                    window,
                    AUTH_RECOVERY_MS + 1,
                    &mut random,
                )
                .unwrap();
            let admitted = guest.take_handoff().unwrap();
            assert!(admitted.authenticated.session_key() == host_key.session_key());
            assert!(!guest.advertised);
        }
    }

    #[test]
    fn stale_ready_hints_turn_over_and_later_candidate_runs() {
        let mut host = setup(Side::Host, 36_500);
        let window = EpochWindow::at(36_500);
        let endpoint = |index| SocketAddrV4::new(Ipv4Addr::LOCALHOST, index);
        for index in 1..=5 {
            host.offer(endpoint(index), window.current, 0);
        }
        host.send_probes(window, 0, &mut random).unwrap();
        assert_eq!(host.candidates.len(), 4);
        assert!(host
            .candidates
            .iter()
            .all(|candidate| candidate.route.endpoint != endpoint(5)));
        host.send_probes(window, READY_TTL_MS, &mut random).unwrap();
        assert_eq!(host.candidates.len(), 1);
        assert_eq!(host.candidates[0].route.endpoint, endpoint(5));
    }

    #[test]
    fn ordinary_values_cannot_promote_private_or_symmetric_routes() {
        let mut guest = setup(Side::Guest, 36_500);
        let private = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 3), 1000);
        guest.lan = LanConfig::new(
            Ipv4Addr::new(192, 168, 1, 2),
            Ipv4Addr::new(255, 255, 255, 0),
        );
        guest.offer_values(
            RendezvousEvent {
                target: Some(guest.routes.peer.into()),
                generation: guest.generation,
                values: vec![private],
                ..RendezvousEvent::default()
            },
            0,
        );
        assert!(guest.queued.is_empty());
        let public = SocketAddrV4::new(Ipv4Addr::new(23, 1, 2, 3), 1000);
        guest.offer_values(
            RendezvousEvent {
                target: Some(guest.routes.peer_symmetric.into()),
                generation: guest.generation,
                values: vec![public],
                ..RendezvousEvent::default()
            },
            0,
        );
        assert!(guest.symmetric_peer_seen());
        assert!(guest.queued.is_empty());
        guest.close();
        assert!(guest.progress().peer_record_seen);
        assert!(guest.progress().symmetric_peer_seen);
    }
}
