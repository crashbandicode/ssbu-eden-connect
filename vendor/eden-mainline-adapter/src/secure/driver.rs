use std::{
    collections::VecDeque,
    io,
    net::{Ipv4Addr, SocketAddrV4},
};

use super::{
    clock::WorkerClock,
    guest::{ProbeSend, ReturnedNonce},
    marks::{mark, Observer, RoomFullObservation, StepMark},
    roster_limits::{MAX_ROOM_MEMBERS, MAX_ROOM_PEERS},
    host::Invite,
    seats::ReadyHint,
    traversal::{Endpoint, Pace, Retry, Turns},
    wire::{Context, Frame, Message, CURRENT, PREVIOUS},
    Authenticated, Availability, ConfirmationReplay, Entropy, EpochSecret, EpochWindow, Guest,
    HandshakeError, Host, RoomCode, Side, Workspace, PACKET_LEN,
};
use crate::{
    event_kind::{OBSERVED, PEERS, RAW},
    room::public,
    Rendezvous, RendezvousEvent, RendezvousStats,
};

mod admission_guest;
mod admission_paths;
mod host_first;
mod knock;
mod lan_move;
mod lan_words;
mod resume_step;
pub use resume_step::ResumeStep;
mod volunteer;
mod volunteer_discovery;
#[cfg(test)]
mod volunteer_fixtures;
mod volunteer_guest;
#[cfg(test)]
pub(in crate::secure) use volunteer_guest::selector_body;
mod volunteer_resume;
mod volunteer_join;
mod volunteer_worker;
/// Batch 2 signatures only (DESIGN-paths.md).
pub mod session_paths;
pub use volunteer::VolunteerActivity;
use lan_words::LanWords;

const CANDIDATES: usize = 4;
const QUEUED_HINTS: usize = 16;
/// The host's Ready to one address.
static READYS: Pace = Pace { pauses: &[READY_MS], sends: 6 };
const READY_TTL_MS: u64 = 4_000;
const HINT_TTL_MS: u64 = 8_000;
const AUTH_RECOVERY_MS: u64 = 2_000;
pub(super) const JOIN_WINDOW_MS: u64 = 12_000;
/// The second try of a join that has not seen the room's record: through the DHT again after these times. A node that
/// holds the record and was silent for some seconds is asked no more by the running questions, only by a new search; the
/// later one is for nodes that were silent at the first one as well, after their pause (`limits.rs`).
const SEARCH_AGAIN_MS: [u64; 2] = [6_000, 16_000];
/// And its end. Of 1,380 searches for a record written up to 15 s late, with losses and with a slow DHT, one without the
/// second try needed longer (find rig). Once the record was seen the join has its own end (`join_deadline`).
pub(super) const SEARCH_MS: u64 = 18_000;
/// DHT nodes whose report of our port is kept, in the order of the first contact.
const PORT_REPORTS: usize = 256;
/// The newest of them say which port somebody new sees.
const NEWEST_REPORTS: usize = 4;
/// Addresses remembered as tried without an answer.
const TRIED: usize = 64;
/// How long an address keeps its place without an answer while others wait: four Hellos.
const HELLO_TURN_MS: u64 = 1_000;
/// Ruling 1407 (operator, 12-30: "30s is fine"): the volunteer search, counted from the start of the volunteer stage.
/// Direct and members keep JOIN_WINDOW_MS from the start of the join.
pub(super) const VOLUNTEER_STAGE_MS: u64 = 30_000;
const READY_MS: u64 = 600;
pub(super) const DISPLAY_MS: u64 = 300_000;
const PREVIEW_MS: u64 = 8_000;
/// A player at home looks for the host's address under the hour its own clock shows, which may be this much off.
const HOME_CLOCK_SECONDS: u64 = 60;
pub(super) const GRACE_MS: u64 = 60_000;
/// A code stays this long before the host's own request may replace it.
const NEW_CODE_GAP_MS: u64 = 10_000;
const HOST_LAN_PORT: u16 = 52_362;
const GUEST_LAN_PORT: u16 = 52_363;

pub fn preferred_lan_port(side: Side) -> u16 {
    match side {
        Side::Host => HOST_LAN_PORT,
        Side::Guest => GUEST_LAN_PORT,
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LanConfig {
    own: Ipv4Addr,
    mask: u32,
    /// Look for the peer on the LAN itself, by broadcast to the two fixed ports.
    broadcast: bool,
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
            .then_some(Self { own, mask, broadcast: true })
    }

    /// No search on the LAN itself: nothing goes to a broadcast address and no port is fixed.
    /// A peer behind the same router still learns this side's address and port from the room's
    /// DHT records, masked with keys only the room code gives.
    pub fn without_broadcast(self) -> Self {
        Self { broadcast: false, ..self }
    }

    fn broadcast(self) -> Ipv4Addr {
        Ipv4Addr::from(u32::from(self.own) | !self.mask)
    }

    pub(super) fn permits(self, ip: Ipv4Addr) -> bool {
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
    room_tag: super::wire::RoomTag,
    // A provisional exchange can share an address with a separately
    // advertised route. Keep their selection and confirmation distinct.
    provisional: bool,
}

impl Route {
    fn ready_hint(self) -> ReadyHint {
        ReadyHint { endpoint: self.endpoint, epoch: self.epoch, room_tag: self.room_tag }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ReadyRetry {
    Unused,
    Pending,
    Used,
}

struct ReadyTurn {
    original: Context,
    route: Route,
    hello: Context,
    sent: bool,
}

struct Candidate {
    route: Route,
    guest: Option<Guest>,
    until: u64,
    ready: Retry,
    ready_sent: bool,
    ready_retry: ReadyRetry,
}

impl Candidate {
    fn new(route: Route, guest: Option<Guest>, now: u64) -> Self {
        Self {
            route,
            guest,
            until: now.saturating_add(READY_TTL_MS),
            ready: Retry::starting(now),
            ready_sent: false,
            ready_retry: ReadyRetry::Unused,
        }
    }
}

/// Whether the clock of a player at home can show this hour now.
fn hour_at_home(epoch: u64, utc: u64) -> bool {
    (EpochWindow::at(utc.saturating_sub(HOME_CLOCK_SECONDS)).current
        ..=EpochWindow::at(utc.saturating_add(HOME_CLOCK_SECONDS)).current).contains(&epoch)
}

struct Routes {
    main: [u8; 20],
    peer: [u8; 20],
    peer_symmetric: [u8; 20],
    peer_lan: [[u8; 20]; 3],
    lan_values: Option<Box<LanWords>>,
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
            lan_values: None,
        }
    }
}

struct RegisteredEpoch {
    keys: EpochSecret,
    routes: Routes,
    generation: u64,
    /// A host's neighbouring hour: its address at home is published under this one too.
    at_home: bool,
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
    display_ended: bool,
    lan_words: bool,
    lan_publications: bool,
    edge: Option<RegisteredEpoch>,
    prepared: Option<Prepared>,
    preview_code: Option<RoomCode>,
    grace: Option<Grace>,
    inherited_grace: Option<Box<Grace>>,
    transferred_until: Option<u64>,
}

impl Rotation {
    fn new(serial: u64) -> Self {
        Self {
            serial, next_serial: serial, generation: 1, display_until: None,
            refresh_marked: false, preview_wait_until: None, display_ended: false,
            lan_words: false, lan_publications: false, edge: None, prepared: None,
            preview_code: None, grace: None, inherited_grace: None, transferred_until: None,
        }
    }

    fn current_invite_until(&self, display_until: u64) -> u64 {
        let grace_until = display_until.saturating_add(GRACE_MS);
        self.transferred_until.map_or(grace_until, |until| until.min(grace_until))
    }

    fn aliases(&self) -> impl Iterator<Item = &Grace> {
        self.grace.iter().chain(self.inherited_grace.as_deref())
    }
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
    /// A cached contact is pending, or replied and remains in routing.
    pub cache_bootstrap_active: bool,
    /// Milliseconds since the attempt began, based on the caller's monotonic clock.
    pub first_ack_ms: Option<u64>,
    pub first_close_ack_ms: Option<u64>,
    /// An eligible ordinary, symmetric or reconstructed LAN value was received.
    pub peer_record_seen: bool,
    pub symmetric_peer_seen: bool,
    pub handoff_ready: bool,
    pub final_send_pending: bool,
    /// Ruling 1407: the volunteer search runs ("Looking for a volunteer").
    pub volunteer_search: bool,
}

/// Detached derivation work for a host that already has gameplay to service.
/// Run it away from the socket worker, then return the result to that worker.
pub struct HostDerivation {
    owner: std::sync::Weak<()>,
    revision: u64,
    room: [u8; 16],
    code: RoomCode,
    epoch: u64,
    workspace: Workspace,
}

/// A fresh invitation prepared after an explicit local reopen action.
pub struct HostReopen {
    owner: std::sync::Weak<()>,
    revision: u64,
    room: [u8; 16],
    code: RoomCode,
    epoch: u64,
}

impl HostReopen {
    pub fn run(self) -> HostDerived {
        match Workspace::allocate() {
            Ok(workspace) => HostDerivation {
                owner: self.owner, revision: self.revision, room: self.room, code: self.code, epoch: self.epoch, workspace,
            }.run(),
            Err(error) => HostDerived {
                owner: self.owner, revision: self.revision, room: self.room, code: self.code, epoch: self.epoch,
                workspace: None, keys: Err(error),
            },
        }
    }
}

pub struct HostDerived {
    owner: std::sync::Weak<()>,
    revision: u64,
    room: [u8; 16],
    code: RoomCode,
    epoch: u64,
    workspace: Option<Workspace>,
    keys: io::Result<EpochSecret>,
}

impl HostDerivation {
    pub fn run(mut self) -> HostDerived {
        let keys = self.workspace.derive(&self.code, self.epoch);
        HostDerived {
            owner: self.owner, revision: self.revision, room: self.room, code: self.code, epoch: self.epoch,
            workspace: Some(self.workspace), keys,
        }
    }
}

/// Owns one invitation and its DHT generations on the bound socket.
/// The calling worker owns clocks, entropy, rate-limited ticks and transport handoff.
pub(super) const PLANNED_TRANSFER_MS: u64 = 20_000;

struct PrivateFreeze {
    prior: [u8; 32],
    live: [u8; 32],
    manifest_sealed: bool,
}

struct FrozenAdmission {
    manifest: [u8; 32],
    attempt: [u8; 32],
    until: u64,
    snapshot: Option<Box<super::migration::MigrationState>>,
    proof_life: std::sync::Arc<()>,
    prepared: Option<super::planned_handover::Preparation>,
    private: Option<PrivateFreeze>,
}

struct StandbyAdmission {
    manifest: [u8; 32],
    snapshot: std::sync::Weak<()>,
    private_deadline: Option<u64>,
    routes: [Option<StandbyRoute>; MAX_ROOM_PEERS],
}

struct StandbyRoute {
    seat: super::SeatId,
    member: std::sync::Weak<()>,
    route: std::sync::Weak<()>,
    relay: Option<std::sync::Weak<()>>,
}

struct RetiredAdmission {
    manifest: [u8; 32],
    receipt: super::planned_handover::Retirement,
    until: u64,
    former_chair: Option<std::sync::Arc<()>>,
    survivors: [u8; 32],
    private_install: Option<([u8; 32], [u8; 32])>,
}

enum PlannedAdmission {
    Serving,
    Frozen(Box<FrozenAdmission>),
    Retired(Box<RetiredAdmission>),
    Standby(Box<StandbyAdmission>),
}

#[path = "driver/certification.rs"]
mod certification;

pub struct SecureRendezvous {
    dht: Rendezvous,
    routing_started: bool,
    ticked: bool,
    host: Option<Host>,
    rotation: Option<Box<Rotation>>,
    workspace: Option<Workspace>,
    queued_derivation: Option<Box<HostDerivation>>,
    kdf_running: Option<u64>,
    derived: Option<Box<(RoomCode, u64, EpochSecret)>>,
    // Room and revision can both recur on a successor. A late callback
    // must not even clear the next worker's in-flight job.
    worker_owner: std::sync::Arc<()>,
    admission_revision: u64,
    authority_lease: Option<Box<super::authority::Lease>>,
    authority_retired: bool,
    certification: Option<Box<super::certification::Certification>>,
    planned_admission: PlannedAdmission,
    waiting_eligible: bool,
    reopen_on_waiting_edge: bool,
    paused: bool,
    reopening: bool,
    searched_again: usize,
    side: Side,
    code: Option<RoomCode>,
    current: EpochSecret,
    guest_edge: Option<RegisteredEpoch>,
    generation: u64,
    advertised: bool,
    routes: Routes,
    lan: Option<LanConfig>,
    lan_move: lan_move::LanMove,
    observed: Option<SocketAddrV4>,
    first_issuer: Option<Ipv4Addr>,
    changed_egress: Option<(SocketAddrV4, Ipv4Addr)>,
    qualified_egress: bool,
    symmetric: bool,
    /// The port each node saw us at, at the current public address, in the order of the first contact.
    reports: VecDeque<(Ipv4Addr, u16)>,
    candidates: Vec<Candidate>,
    /// The one address this join may take up because a Hello of ours came back from there.
    moved: Endpoint<ReturnedNonce>,
    ready_turn: Option<ReadyTurn>,
    /// The addresses of the other side that wait for their turn.
    turns: Turns<Route>,
    selected: Option<Route>,
    pub(crate) observer: Observer,
    progress: Progress,
    handoff: Option<Handoff>,
    next_lan_ready: u64,
    lan_solicit: Option<Box<Guest>>,
    lan_solicit_available: bool,
    host_first: host_first::HostFirst,
    ready_slots: [u64; CANDIDATES],
    clock: WorkerClock,
    started: u64,
    tried_adjacent: bool,
    join_group: super::wire::JoinGroup,
    // One previous-slot fallback per route. Silent probes cannot spend the
    // reserved opportunity for an exchange that actually sent confirmation.
    previous_trials: [Option<Route>; CANDIDATES + 1],
    guest_full: bool,
    grant_required: bool,
    local_endpoint_reports: bool,
    room_routing: bool,
    creator_links: bool,
    member_admission: bool,
    /// 0.3.4: what this player's join says (`wire::CLAIMS`).
    claims: u32,
    /// Batch 2 capability bit (DESIGN-paths.md §6), set before the first tick like member admission.
    session_paths: bool,
    /// Nominated members from the member lookup before the visit: every distinct filtered value, at most the room's
    /// other members (R1316 A, R1320, R37). The visit holds four at a time.
    admission_hints: Vec<(SocketAddrV4, u64)>,
    /// Members of the room that nominations named to this joiner.
    room_members: Vec<SocketAddrV4>,
    /// co11: the creator's room endpoints the current generation's room record gave, in its order
    /// (at most a pair's candidate count), for a carried seat's handoff. A new generation replaces them.
    creator_room: Option<(u64, Vec<SocketAddrV4>)>,
    /// The first of them, kept when the join ends in a seat: the seat's own volunteer pick names the creator to the
    /// volunteer it asks, as the join does, so a volunteer behind a restricted router can knock there (Ruling 1407).
    seat_creator: Option<SocketAddrV4>,
    admission_visit: Option<Box<admission_guest::Visit>>,
    admission_creator: Option<Box<super::admission_creator::CreatorAdmission>>,
    admission_tried: bool,
    admission_publications: [Option<([u8; 20], u64)>; 2],
    /// Ruling 1405: a live member's lookup of the newcomers' announce (key, generation), and what it knocked.
    member_knock: knock::Lookups,
    knocks: knock::Knocks,
    openings: Vec<knock::Opening>,
    /// Knocks that no visit knew what to do with, the last ones.
    early_knocks: VecDeque<SocketAddrV4>,
    outside_guest: Option<Box<volunteer::OutsideJoin>>,
    outside_creator: Option<Box<volunteer::OutsideCreator>>,
    /// DESIGN-paths §4a: a held seat's resume through a volunteer (the seat's side).
    seat_resume: Option<Box<volunteer_resume::SeatResume>>,
    volunteering: Option<Box<volunteer_worker::Volunteering>>,
    volunteer_only: bool,
    volunteer_refresh: bool,
    volunteer_generation: u64,
    volunteer_counts: (u64, u64),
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
        Self::open(dht, (side, None), Some(code), lan, utc_seconds, clock, entropy)
    }

    /// Open a worker with no room code, room targets or KDF workspace.
    /// The volunteer service remains disabled until explicitly opted in.
    pub fn new_volunteer(
        dht: Rendezvous, utc_seconds: u64, now_ms: u64, entropy: &mut impl Entropy,
    ) -> io::Result<Box<Self>> {
        let mut worker = Self::open(
            dht, (Side::Guest, None), None, None, utc_seconds, WorkerClock::new(now_ms), entropy,
        )?;
        worker.volunteer_only = true;
        // Rig R1407b: its only traffic may be its directory entry (outside work); those replies tell it its address.
        worker.dht.0.set_outside_votes(true);
        Ok(worker)
    }

    /// Start persistent host admission on the same transport as the room.
    #[inline(never)]
    pub fn new_host(
        dht: Rendezvous,
        capacity: u8,
        code: RoomCode,
        lan: Option<LanConfig>,
        utc_seconds: u64,
        now_ms: u64,
        entropy: &mut impl Entropy,
    ) -> io::Result<Box<Self>> {
        Self::new_host_with_policy(dht, (capacity, super::TransferPolicy::Strict),
            code, lan, utc_seconds, now_ms, entropy)
    }

    /// Choose the room's immutable planned-transfer policy at creation.
    #[inline(never)]
    pub fn new_host_with_policy(
        dht: Rendezvous, (capacity, policy): (u8, super::TransferPolicy), code: RoomCode,
        lan: Option<LanConfig>, utc_seconds: u64, now_ms: u64, entropy: &mut impl Entropy,
    ) -> io::Result<Box<Self>> {
        let mut room = Self::open(dht, (Side::Host, Some(capacity)), Some(code), lan, utc_seconds,
            WorkerClock::new(now_ms), entropy)?;
        room.host.as_mut().expect("persistent host").set_transfer_policy(policy);
        Ok(room)
    }

    /// Build the successor away from gameplay service. The caller must lend
    /// the already-bound gameplay socket and install the returned active
    /// seats in its transport before ticking the new coordinator.
    #[inline(never)]
    pub fn new_successor(
        dht: Rendezvous,
        next: super::migration::Successor,
        lan: Option<LanConfig>,
        clocks: (u64, u64),
        entropy: &mut impl Entropy,
    ) -> io::Result<super::migration::RestoredHost> {
        let (now_mono, utc_ms) = clocks;
        let super::migration::Successor {
            room, coordinator, capacity, roster_generation, members, lease, invite, transfer_policy,
            sampled_utc_ms, sampled_monotonic_ms, current_snapshot, planned, private_deadline,
        } = next;
        if current_snapshot.strong_count() == 0 || private_deadline.is_some_and(|end| now_mono >= end) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let elapsed = now_mono.checked_sub(sampled_monotonic_ms)
            .ok_or(io::ErrorKind::InvalidInput)?;
        let utc_ms = if sampled_utc_ms == 0 || utc_ms == 0 { 0 }
            else { utc_ms.max(sampled_utc_ms.saturating_add(elapsed)) };
        let remaining = |deadline: u64| {
            (utc_ms != 0).then(|| deadline.checked_sub(utc_ms)).flatten()
                .filter(|value| *value > 0)
                .and_then(|value| now_mono.checked_add(value))
        };
        let active = invite.and_then(|invite| {
            let original_display = remaining(invite.display_until_ms)
                .filter(|until| until - now_mono <= DISPLAY_MS);
            let expires = remaining(invite.deadline_ms)?;
            if planned.is_some() {
                let cutoff = remaining(invite.display_until_ms.saturating_add(GRACE_MS))
                    .map(|until| until.min(expires));
                // Promotion produces the first visible code in this term.
                Some((invite, now_mono, expires, Some(cutoff?)))
            } else {
                Some((invite, original_display?, expires, None))
            }
        });
        let display_until = active.as_ref().map(|(_, until, _, _)| *until);
        let expires = active.as_ref().map_or(now_mono, |(_, _, expires, _)| *expires);
        let (code, previous, transferred_until) = active.map_or((None, None, None), |(invite, _, _, cutoff)| {
            (Some(invite.current), invite.previous, cutoff)
        });
        // An absent or expired invitation needs no KDF or discovery target.
        let derive_utc = (utc_ms / 1_000).max(1);
        let mut next = Self::open(dht, (Side::Host, Some(capacity)), code, lan, derive_utc,
            WorkerClock::new(now_mono), entropy)?;
        let host = next.host.as_mut().expect("persistent successor");
        host.restore(room, coordinator, roster_generation, now_mono, expires);
        host.set_transfer_policy(transfer_policy);
        let mut seats = [const { None }; MAX_ROOM_PEERS];
        for (slot, mut member) in seats.iter_mut().zip(members.into_iter().flatten()) {
            if !member.live() {
                return Err(io::ErrorKind::NotConnected.into());
            }
            let seat = if member.relay.is_some() {
                host.restore_relayed(member.member.member, &mut member.control)
            } else {
                host.restore_active(member.endpoint, member.member.member, &mut member.control)
            }.ok_or(io::ErrorKind::InvalidData)?;
            host.say(seat, member.claims);
            *slot = Some(super::migration::RestoredSeat { seat, route: member });
        }
        host.seed_cohort(lease.cohort(), lease.chair.verification_key);
        let mut rotation = next.rotation.take().expect("persistent successor");
        rotation.display_until = display_until;
        rotation.transferred_until = transferred_until.or_else(|| planned.and(display_until));
        if let Some((code, expiry)) = previous {
            if let Some(until) = remaining(expiry).map(|end| end.min(expires)).filter(|_| expires > now_mono) {
                let window = EpochWindow::at(derive_utc);
                let keys = next.workspace.as_mut().expect("successor workspace")
                    .derive(&code, window.current)?;
                let primary = next.stage_epoch(&mut rotation, keys, true)?;
                next.dht.0.demote_publication(primary.routes.main.into(), primary.generation);
                let edge = if let Some(other) = window.adjacent {
                    let keys = next.workspace.as_mut().expect("successor workspace")
                        .derive(&code, other)?;
                    let edge = next.stage_epoch(&mut rotation, keys, true)?;
                    next.dht.0.demote_publication(edge.routes.main.into(), edge.generation);
                    Some(edge)
                } else {
                    None
                };
                rotation.grace = Some(Grace { code, serial: rotation.serial, until, primary, edge });
                rotation.serial = rotation.serial.checked_add(1).ok_or(io::ErrorKind::InvalidData)?;
                rotation.next_serial = rotation.serial;
            }
        }
        next.rotation = Some(rotation);
        let finished = next.sample();
        if current_snapshot.strong_count() == 0 || seats.iter().flatten().any(|seat| !seat.route.live()) {
            return Err(io::ErrorKind::NotConnected.into());
        }
        if !next.install_authority(lease, finished) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // On planned transfer the synthetic display boundary is immediate.
        // Keep the actual admission deadline until activation. Ticking an
        // expired standby wipes its cookie key, so it must reopen normally.
        if planned.is_none() && display_until.is_some_and(|until| finished >= until) {
            next.host.as_mut().expect("persistent successor")
                .restore(room, coordinator, roster_generation, finished, finished);
        }
        if let Some(manifest) = planned {
            let mut routes = [const { None }; MAX_ROOM_PEERS];
            for (slot, seat) in routes.iter_mut().zip(seats.iter().flatten()) {
                let (member, route) = seat.route.lifetimes();
                *slot = Some(StandbyRoute { seat: seat.seat, member, route, relay: seat.route.relay_lifetime() });
            }
            next.planned_admission = PlannedAdmission::Standby(Box::new(StandbyAdmission {
                manifest, snapshot: current_snapshot, routes, private_deadline,
            }));
            next.waiting_eligible = false;
            next.dht.0.set_publication_enabled(false);
        } else {
            next.update_admission(finished);
        }
        Ok(super::migration::RestoredHost { driver: next, seats })
    }

    /// Seal the live invitation state against this channel's committed map.
    pub fn seal_live_migration(
        &mut self,
        control: &mut super::member_control::MemberControl,
        utc_ms: u64,
        now_ms: u64,
        output: &mut [u8],
    ) -> Option<usize> {
        let (roster, mapping) = control.migration_binding()?;
        let mut members = [None; MAX_ROOM_MEMBERS];
        for ((slot, member), virtual_ip) in members.iter_mut().zip(roster.members()).zip(mapping.addresses) {
            *slot = Some(super::migration::MemberRoute { member: *member, virtual_ip });
        }
        if let PlannedAdmission::Frozen(frozen) = &self.planned_admission {
            if now_ms >= frozen.until {
                return None;
            }
            if let Some(snapshot) = &frozen.snapshot {
                if snapshot.scope().2 != roster.generation()
                    || !snapshot.members().iter().flatten().eq(members.iter().flatten())
                {
                    return None;
                }
                return control.seal_migration(snapshot, output);
            }
        }
        let snapshot = self.migration_snapshot(&roster, members, utc_ms, now_ms)?;
        let written = control.seal_migration(&snapshot, output)?;
        if let PlannedAdmission::Frozen(frozen) = &mut self.planned_admission {
            frozen.snapshot = Some(Box::new(snapshot));
        }
        Some(written)
    }

    /// Collect live invitation deadlines for an admitted member control
    /// channel. The caller supplies the committed member-to-virtual-IP map.
    pub fn migration_snapshot(
        &mut self,
        roster: &super::member_control::Roster,
        members: [Option<super::migration::MemberRoute>; MAX_ROOM_MEMBERS],
        utc_ms: u64,
        now_ms: u64,
    ) -> Option<super::migration::MigrationState> {
        let planned_only = self.authority_lease.is_none();
        if planned_only && (!matches!(&self.planned_admission,
            PlannedAdmission::Frozen(frozen) if now_ms < frozen.until)
            || self.host.as_ref()?.unarmed_cohort().is_none())
        {
            return None;
        }
        if !self.authority_allows(now_ms) {
            return None;
        }
        let host = self.host.as_mut()?;
        let occupancy = host.occupancy(now_ms)?;
        let expiry = host.admission_deadline();
        let room = host.room_id();
        let term = host.coordinator_generation();
        if host.roster_generation() != Some(roster.generation())
            || usize::from(occupancy.members) != roster.members().len()
            || !members.iter().flatten().map(|member| member.member).eq(roster.members().iter().copied())
        {
            return None;
        }
        let frozen = matches!(self.planned_admission, PlannedAdmission::Frozen(_));
        let invite = (utc_ms != 0 && (!self.paused || frozen) && now_ms < expiry).then(|| {
            let rotation = self.rotation.as_ref()?;
            let display_until = rotation.display_until?;
            if now_ms >= display_until && (!frozen || now_ms >= rotation.current_invite_until(display_until))
            {
                return None;
            }
            let utc_deadline = |until: u64| {
                if until >= now_ms { utc_ms.checked_add(until - now_ms) }
                else { utc_ms.checked_sub(now_ms - until) }
            };
            let current = RoomCode::parse(*self.code.as_ref()?.as_bytes()).ok()?;
            let previous = rotation.grace.as_ref().filter(|grace| grace.until > now_ms)
                .and_then(|grace| Some((RoomCode::parse(*grace.code.as_bytes()).ok()?,
                    utc_deadline(grace.until)?)));
            Some(super::migration::MigrationInvite {
                deadline_ms: utc_deadline(expiry)?,
                display_until_ms: utc_deadline(display_until)?,
                current, previous,
            })
        }).flatten();
        let mut snapshot = super::migration::MigrationState::new(
            (room, term, roster.generation()), occupancy.capacity, invite, members,
        )?;
        snapshot.set_transfer_policy(host.transfer_policy());
        snapshot.carry_claims(roster.coordinator(), host.claim_mask(roster, super::wire::MOVES_AGAIN),
            host.claim_mask(roster, super::wire::HOSTS_EIGHT));
        if planned_only {
            let PlannedAdmission::Frozen(frozen) = &self.planned_admission else { return None; };
            snapshot.restrict_to_planned();
            if frozen.private.is_some() {
                snapshot.mark_private_transfer();
                snapshot.bind_private_window(now_ms, frozen.until);
            }
            snapshot.bind_planned_attempt(frozen.attempt);
            snapshot.planned_chair = Some(roster.coordinator());
            snapshot.bind_cohort(host.unarmed_cohort()?.0, std::sync::Arc::downgrade(&frozen.proof_life));
        }
        Some(snapshot)
    }

    #[inline(never)]
    fn open(
        dht: Rendezvous,
        (side, capacity): (Side, Option<u8>),
        code: Option<RoomCode>,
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
        let mut observer = Observer::new(now_ms)?;
        let (workspace, current) = if let Some(code) = &code {
            let mut workspace = Workspace::allocate()?;
            let current = workspace.derive(code, epoch)?;
            observer.push(mark::DERIVE, clock.now());
            (Some(workspace), current)
        } else {
            (None, EpochSecret::inactive())
        };
        let routes = Routes::new(&current, side, false);
        let host = match side {
            Side::Host => Some(match capacity {
                Some(capacity) => Host::with_capacity(now_ms, entropy, capacity)?,
                None => Host::new(now_ms, entropy)?,
            }),
            Side::Guest => None,
        };
        let mut candidates = Vec::new();
        candidates
            .try_reserve_exact(CANDIDATES)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        let turns = Turns::reserved(QUEUED_HINTS, TRIED).map_err(|_| io::ErrorKind::OutOfMemory)?;
        let rotation = host.as_ref().map(|_| Box::new(Rotation::new(1)));
        let mut visit = Box::new(Self {
            dht,
            routing_started: false,
            ticked: false,
            host,
            rotation,
            workspace,
            queued_derivation: None,
            kdf_running: None,
            derived: None,
            worker_owner: std::sync::Arc::default(),
            admission_revision: 1,
            authority_lease: None,
            authority_retired: false,
            certification: None,
            planned_admission: PlannedAdmission::Serving,
            waiting_eligible: true,
            reopen_on_waiting_edge: false,
            paused: false,
            reopening: false,
            searched_again: 0,
            side,
            code,
            current,
            guest_edge: None,
            generation: 0,
            advertised: false,
            routes,
            lan,
            lan_move: lan_move::LanMove::default(),
            observed: None,
            first_issuer: None,
            changed_egress: None,
            qualified_egress: false,
            symmetric: false,
            reports: VecDeque::new(),
            candidates,
            moved: Endpoint::new(None),
            ready_turn: None,
            turns,
            selected: None,
            observer,
            progress: Progress::default(),
            handoff: None,
            next_lan_ready: now_ms,
            lan_solicit: None,
            lan_solicit_available: true,
            host_first: host_first::HostFirst::default(),
            ready_slots: [now_ms; CANDIDATES],
            clock,
            started: now_ms,
            tried_adjacent: false,
            join_group: {
                let mut group = [0; 8];
                if matches!(side, Side::Guest) {
                    entropy.fill(&mut group)?;
                }
                group
            },
            previous_trials: [None; CANDIDATES + 1],
            guest_full: false,
            grant_required: false,
            local_endpoint_reports: false,
            room_routing: false,
            creator_links: false,
            member_admission: false,
            claims: 0,
            session_paths: false,
            admission_hints: Vec::new(),
            room_members: Vec::new(),
            creator_room: None,
            seat_creator: None,
            admission_visit: None,
            admission_creator: None,
            admission_tried: false,
            admission_publications: [None; 2],
            member_knock: knock::Lookups::default(),
            knocks: knock::Knocks::default(),
            openings: Vec::new(),
            early_knocks: VecDeque::new(),
            outside_guest: None,
            outside_creator: None,
            seat_resume: None,
            volunteering: None,
            volunteer_only: false,
            volunteer_refresh: false,
            volunteer_generation: 0,
            volunteer_counts: (0, 0),
            discovered: false,
            monotonic: now_ms,
            incompatible_frames: 0,
        });
        if matches!(side, Side::Guest) {
            visit.dht.0.prefer_peer_issuers();
        }
        if visit.code.is_some() {
            visit.advertise()?;
        }
        Ok(visit)
    }

    fn sample(&mut self) -> u64 {
        self.monotonic = self.monotonic.max(self.clock.now());
        self.monotonic
    }

    /// Drain on the worker after construction and each tick, including termination.
    /// An OVERFLOW record means this attempt has incomplete evidence.
    pub fn next_mark(&mut self) -> Option<StepMark> {
        self.observer.pop()
    }

    /// Drain after each tick. Log the copied values outside the room worker's locks.
    pub fn next_room_full(&mut self) -> Option<RoomFullObservation> {
        self.observer.pop_room_full()
    }

    /// The host asks for a new code now. From here on it is the timer's own renewal, brought
    /// forward: this code leaves the display and keeps its grace, and the next one appears once
    /// it is published. Only the replaced code keeps grace; one replaced before it ends.
    /// False, and nothing changes, while no code is displayed (a renewal is running), during
    /// NEW_CODE_GAP_MS after a code appeared, and while a guest's exchange is open.
    pub fn request_new_code(&mut self) -> bool {
        let now = self.sample();
        if !matches!(self.code_display(), CodeDisplay::Current { .. })
            || self.host.as_ref().is_none_or(|host| host.exchange_deadline().is_some())
        {
            return false;
        }
        let Some(mut rotation) = self.rotation.take() else { return false; };
        let taken = rotation.display_until.is_some_and(|until| until.saturating_sub(now) <= DISPLAY_MS - NEW_CODE_GAP_MS);
        if taken {
            // A timed renewal starts with no grace left, and the target table is sized for that.
            // Only a successor's first renewal carries the grace it was handed.
            if rotation.transferred_until.is_none() {
                for old in rotation.grace.take().into_iter().chain(rotation.inherited_grace.take().map(|old| *old)) {
                    self.drop_grace(old);
                }
            }
            rotation.display_until = Some(now);
        }
        self.rotation = Some(rotation);
        taken
    }

    pub fn code_display(&self) -> CodeDisplay<'_> {
        let now = self.monotonic.max(self.clock.now());
        if self.paused || !self.waiting_eligible
            || !matches!(self.planned_admission, PlannedAdmission::Serving)
            || self.host.as_ref().is_some_and(|host| {
            self.authority_lease.as_ref().map_or_else(|| host.requires_lease(), |lease| {
                host.cohort() != Some(lease.cohort()) || !lease.valid_for(host.room_id(), now)
            })
        }) {
            return CodeDisplay::Inactive;
        }
        let Some(rotation) = &self.rotation else { return CodeDisplay::Inactive; };
        if let (Some(deadline), Some(code)) = (rotation.display_until, &self.code) {
            if now < deadline && self.dht.0.publication_close_acked(
                self.routes.main.into(), self.generation,
            ) {
                return CodeDisplay::Current {
                    code: code.as_bytes(),
                    remaining_seconds: (deadline - now).div_ceil(1_000) as u32,
                };
            }
        }
        CodeDisplay::Refreshing
    }

    pub fn bound(&self) -> SocketAddrV4 {
        self.dht.local_addr()
    }

    #[cfg(not(target_os = "switch"))]
    pub(crate) fn into_native_socket(self) -> Option<std::net::UdpSocket> {
        self.dht.0.into_native_socket()
    }

    /// Opt into routing persistence, or force cold, once before the first tick.
    pub fn routing_start(
        &mut self, flags: super::RoutingStart, cache: &[u8], utc_seconds: u64,
    ) -> io::Result<()> {
        if self.routing_started || self.ticked || utc_seconds == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.routing_started = true;
        if flags == super::RoutingStart::UseCache && self.advertised {
            self.dht.0.routing_start(
                self.routes.main.into(), super::routing::decode(cache, utc_seconds), !cache.is_empty(),
            );
        }
        Ok(())
    }

    #[cfg(test)]
    pub(super) fn fixture_request_time(&mut self, now: std::time::Instant) {
        self.dht.0.fixture_request_time(now);
    }

    /// Merge recently checked and still-plausible saved contacts while the worker owns the room.
    pub fn routing_export(&self, out: &mut [u8], utc_seconds: u64) -> io::Result<Option<usize>> {
        if utc_seconds == 0 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        self.dht.0.routing_export(out, utc_seconds)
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
            cache_bootstrap_active: self.dht.0.cache_bootstrap_active(),
            handoff_ready: self.handoff.is_some(),
            final_send_pending: self.host.as_ref().is_some_and(Host::final_send_pending),
            volunteer_search: self.handoff.is_none() && self.outside_guest.as_ref().is_some_and(|outside| outside.searching()),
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

    pub fn take_host_derivation(&mut self) -> Option<Box<HostDerivation>> {
        let work = self.queued_derivation.take()?;
        self.kdf_running = Some(work.revision);
        Some(work)
    }

    pub fn complete_host_derivation(&mut self, work: HostDerived) -> io::Result<bool> {
        if !work.owner.ptr_eq(&std::sync::Arc::downgrade(&self.worker_owner))
            || self.kdf_running != Some(work.revision)
            || self.host.as_ref().map(Host::room_id) != Some(work.room)
        {
            return Ok(false);
        }
        self.kdf_running = None;
        if work.revision != self.admission_revision || self.paused || !self.advertised {
            // A freeze revokes the derived result but retains the one workspace.
            // The next serving tick can reuse it after a cancelled transfer.
            if !self.authority_retired && !self.paused && self.advertised {
                self.workspace = work.workspace;
            }
            return Ok(false);
        }
        self.workspace = work.workspace;
        self.derived = Some(Box::new((work.code, work.epoch, work.keys?)));
        Ok(true)
    }

    /// Enable authority fencing for a persistent room or install a renewal.
    /// An expired room remains paused until its existing resume path succeeds.
    pub fn install_authority(&mut self, mut lease: super::authority::Lease, now_ms: u64) -> bool {
        if self.authority_retired || matches!(self.planned_admission, PlannedAdmission::Standby(_))
            || matches!(&self.planned_admission, PlannedAdmission::Frozen(frozen) if frozen.private.is_some())
        {
            return false;
        }
        let Some(host) = self.host.as_mut().filter(|host| host.persistent()) else { return false; };
        let Some(member) = host.coordinator_member() else { return false; };
        let Some(generation) = host.roster_generation() else { return false; };
        if !lease.bound_to(member, generation)
            || host.cohort() != Some(lease.cohort())
            || self.authority_lease.as_ref().is_some_and(|old| !lease.supersedes(old))
        {
            return false;
        }
        let Some(term) = lease.allow_room(host.room_id(), now_ms) else { return false; };
        if !host.set_coordinator_generation(term) {
            return false;
        }
        self.authority_lease = Some(Box::new(lease));
        true
    }

    /// Call when the worker cannot prove continuity of its monotonic clock.
    pub fn suspend_authority(&mut self, now_ms: u64) {
        if self.host.as_ref().is_some_and(|host| host.transfer_policy() == super::TransferPolicy::PrivateVoluntary) {
            self.set_waiting_eligible(false, now_ms);
        }
        if let Some(lease) = &mut self.authority_lease {
            lease.invalidate();
            self.pause_admission(now_ms);
        }
    }

    /// Permanently fence this coordinator instance for an orderly handover.
    /// The caller keeps the existing transport until the successor is ready.
    /// The expected term protects a newer instance from a stale UI callback.
    pub fn retire_coordinator(&mut self, expected_term: u64, now_ms: u64) -> bool {
        matches!(self.planned_admission, PlannedAdmission::Serving)
            && self.fence_leased_coordinator(expected_term, now_ms)
    }

    fn fence_leased_coordinator(&mut self, expected_term: u64, now_ms: u64) -> bool {
        let Some(host) = self.host.as_ref().filter(|host| host.persistent()) else { return false; };
        if self.authority_lease.is_none() || expected_term != host.coordinator_generation() {
            return false;
        }
        if !self.authority_retired {
            self.authority_retired = true;
            self.suspend_authority(now_ms);
        }
        true
    }

    /// Freeze admissions at the socket owner while leaving existing room routes live.
    pub fn freeze_planned(&mut self, manifest: [u8; 32], now: u64) -> bool {
        let now = self.sample().max(now);
        let Some(host) = self.host.as_mut().filter(|host| host.persistent()) else { return false; };
        if manifest == [0; 32] || self.authority_retired
            || !matches!(self.planned_admission, PlannedAdmission::Serving)
            || host.requires_lease() || self.authority_lease.is_some()
            || self.rotation.as_ref().is_some_and(|rotation| rotation.transferred_until.is_some())
        {
            return false;
        }
        let (Some(until), Some(revision)) = (now.checked_add(PLANNED_TRANSFER_MS),
            self.admission_revision.checked_add(1))
        else { return false; };
        // The room's last state names the present code and one before it. The code before that one, which the host
        // before this one had replaced, ends here: a room whose host changes again within its minute goes on.
        if let Some(older) = self.rotation.as_mut().and_then(|rotation| rotation.inherited_grace.take()) {
            self.drop_grace(*older);
        }
        self.revoke_waiting(now, revision);
        self.planned_admission = PlannedAdmission::Frozen(Box::new(FrozenAdmission {
            manifest, attempt: manifest, until, snapshot: None,
            proof_life: std::sync::Arc::new(()), prepared: None, private: None,
        }));
        true
    }

    /// Seal the probe-authorizing ask while the corresponding planned
    /// collection is frozen. Ordinary reachability collection never arms it.
    pub fn seal_handover_reachability(
        &mut self, control: &mut super::member_control::MemberControl,
        scope: super::reachability::Collection, now_ms: u64, out: &mut [u8],
    ) -> Option<usize> {
        let now_ms = self.sample().max(now_ms);
        let host = self.host.as_ref()?;
        let PlannedAdmission::Frozen(frozen) = &self.planned_admission else { return None };
        if self.authority_retired || now_ms >= frozen.until || frozen.prepared.is_some()
            || !host.owns_control(control)
            || frozen.attempt != super::planned_handover::Manifest::freeze_anchor(scope.nonce)
            || scope.room != host.room_id() || scope.term != host.coordinator_generation()
            || Some(scope.roster_generation) != host.roster_generation()
        {
            return None;
        }
        control.seal_handover_reachability(scope, host.coordinator_member()?, out)
    }

    /// Freeze a single exceptional attempt. The adapter determines which
    /// matching certified voters are still reachable through live membership
    /// and eligible graceful departure. The caller cannot supply that count.
    pub fn freeze_private_transfer(
        &mut self, chair: &super::authority::Voter, now: u64, entropy: &mut impl Entropy,
    ) -> Option<[u8; 16]> {
        use sha2::{Digest, Sha256};

        let now = self.sample().max(now);
        let host = self.host.as_ref()?;
        if host.transfer_policy() != super::TransferPolicy::PrivateVoluntary
            || !self.certification_allowed()
        {
            return None;
        }
        let live = host.certification_roster(chair)?;
        let prior = self.certification.as_ref()?.unavailable_predecessor(&live, now)?;
        if !chair.may_retire_unarmed(prior, now) {
            return None;
        }
        let private = PrivateFreeze { prior: prior.fingerprint(), live: live.fingerprint(), manifest_sealed: false };
        let mut randomness = [0; 16];
        entropy.fill(&mut randomness).ok()?;
        let digest = Sha256::new().chain_update(b"multi/v6/private-freeze")
            .chain_update(randomness).chain_update(host.room_id())
            .chain_update(host.coordinator_generation().to_be_bytes())
            .chain_update(self.admission_revision.to_be_bytes()).finalize();
        let nonce = digest[..16].try_into().ok()?;
        let anchor = super::planned_handover::Manifest::freeze_anchor(nonce);
        if !self.freeze_planned(anchor, now) {
            return None;
        }
        let PlannedAdmission::Frozen(frozen) = &mut self.planned_admission else { unreachable!() };
        frozen.private = Some(private);
        Some(nonce)
    }

    fn invalidate_private_attempt(&mut self) {
        if let Some(lease) = self.authority_lease.as_mut().filter(|_| {
            matches!(&self.planned_admission, PlannedAdmission::Standby(standby)
                if standby.private_deadline.is_some())
        }) {
            lease.invalidate();
        }
        if matches!(&self.planned_admission, PlannedAdmission::Frozen(frozen) if frozen.private.is_some()) {
            self.planned_admission = PlannedAdmission::Serving;
        }
    }

    // Keep the worker's workspace on short scene edges. Explicit pause
    // remains available to release it on a longer resource suspension.
    fn revoke_waiting(&mut self, now: u64, revision: u64) {
        self.waiting_eligible = false;
        self.reopen_on_waiting_edge = false;
        self.admission_revision = revision;
        self.host.as_mut().expect("persistent host").pause(now);
        self.reopening = false;
        if let Some(queued) = self.queued_derivation.take() {
            self.workspace = Some(queued.workspace);
        }
        self.derived = None;
        self.turns.clear();
        self.candidates.clear();
        self.dht.0.set_publication_enabled(false);
    }

    pub fn cancel_planned(&mut self, manifest: [u8; 32]) -> bool {
        if !matches!(&self.planned_admission, PlannedAdmission::Frozen(frozen)
            if frozen.manifest == manifest)
        {
            return false;
        }
        self.planned_admission = PlannedAdmission::Serving;
        self.authority_lease = None;
        if let Some(host) = &mut self.host {
            host.disarm_planned_successor(0, false);
        }
        true
    }

    /// Bind voters on the live admitted controls during an unarmed planned freeze.
    /// This changes neither ordinary dispatch nor the legacy lease-backed path.
    pub fn seal_planned_voter_roster(
        &mut self,
        control: &mut super::member_control::MemberControl,
        voters: &super::authority::AuthorityRoster,
        coordinator: &super::authority::Voter,
        now_ms: u64,
        output: &mut [u8],
    ) -> Option<usize> {
        let now = self.sample().max(now_ms);
        let PlannedAdmission::Frozen(frozen) = &self.planned_admission else { return None };
        if self.authority_retired || self.authority_lease.is_some()
            || now >= frozen.until || frozen.snapshot.is_some()
        {
            return None;
        }
        self.host.as_ref()?.seal_planned_voter_roster(control, voters, coordinator, frozen.attempt, output)
    }

    fn may_sign_planned(
        host: &Host, lease: Option<&super::authority::Lease>, private: Option<&PrivateFreeze>,
        snapshot: &super::migration::MigrationState, voter: &super::authority::Voter,
        plan: &super::planned_handover::PlannedHandover<'_>, now: u64,
    ) -> bool {
        let chair = voter.identity();
        let (room, term, generation) = snapshot.scope();
        let cohort = plan.predecessor.fingerprint();
        host.room_id() == room && host.coordinator_generation() == term
            && host.roster_generation() == Some(generation)
            && host.coordinator_member() == Some(chair.member)
            && match lease {
                Some(lease) => !snapshot.planned_only()
                    && lease.owned_by(voter) && lease.valid_for(room, now) && lease.cohort() == cohort,
                None => snapshot.planned_only()
                    && host.unarmed_cohort() == Some((cohort, chair.verification_key))
                    && match private {
                        Some(private) => snapshot.private_transfer() && private.manifest_sealed
                            && cohort == private.live && voter.may_retire_with_pin(private.prior, now)
                            && host.transfer_policy() == super::TransferPolicy::PrivateVoluntary,
                        None => !snapshot.private_transfer() && voter.may_retire_unarmed(plan.predecessor, now),
                    },
            }
    }

    /// Sign an exact live snapshot before the successor prepares its transport.
    pub fn prepare_planned(
        &mut self, plan: &super::planned_handover::PlannedHandover<'_>,
        voter: &super::authority::Voter, now: u64,
    ) -> Option<&super::planned_handover::Preparation> {
        let now = self.sample().max(now);
        let PlannedAdmission::Frozen(frozen) = &mut self.planned_admission else { return None; };
        let snapshot = frozen.snapshot.as_ref()?;
        if frozen.manifest != plan.manifest || now >= frozen.until
            || !Self::may_sign_planned(self.host.as_ref()?, self.authority_lease.as_deref(),
                frozen.private.as_ref(), snapshot, voter, plan, now)
        {
            return None;
        }
        let body = plan.retirement_body(snapshot, voter)?;
        let prepared = frozen.prepared.get_or_insert_with(|| {
            super::planned_handover::Preparation::sign(body, voter)
        });
        (prepared.as_bytes()[..80] == body).then_some(prepared)
    }

    /// Bind the candidate graph after capturing the frozen roster. The
    /// freeze anchor and final manifest both carry the same unique nonce.
    pub fn seal_frozen_manifest(
        &mut self, collection: super::reachability::Collection,
        cohorts: [&super::authority::AuthorityRoster; 3],
        roster: &super::member_control::Roster, graph: super::reachability::Reachability,
        turn: usize,
    ) -> Option<super::planned_handover::Manifest> {
        use super::planned_handover::Manifest;
        let PlannedAdmission::Frozen(frozen) = &mut self.planned_admission else { return None };
        let snapshot = frozen.snapshot.as_ref()?;
        let nonce = collection.nonce;
        if snapshot.scope() != (collection.room, collection.term, collection.roster_generation)
            || frozen.manifest != Manifest::freeze_anchor(nonce) || frozen.prepared.is_some()
        {
            return None;
        }
        if let Some(private) = &frozen.private {
            if private.prior != cohorts[0].fingerprint() || private.live != cohorts[1].fingerprint() {
                return None;
            }
        }
        let manifest = Manifest::build(snapshot, cohorts, roster, graph, turn, nonce)?;
        if let Some(private) = &mut frozen.private {
            private.manifest_sealed = true;
        }
        frozen.manifest = manifest.digest();
        Some(manifest)
    }

    pub fn planned_survivors(
        &mut self, plan: &super::planned_handover::PlannedHandover<'_>,
        voter: &super::authority::Voter, now: u64,
    ) -> Option<super::shadow_control::InstalledSurvivors> {
        let prepared = self.prepare_planned(plan, voter, now)?;
        Some(super::shadow_control::InstalledSurvivors::from_prepared(plan, prepared))
    }

    /// Authorize standby allocation only for the host's signed, live freeze.
    pub fn plan_relay_standby(
        &mut self, plan: &super::planned_handover::PlannedHandover<'_>,
        prepared: &super::planned_handover::Preparation, now: u64,
    ) -> Option<super::relay::Standby> {
        let now = self.sample().max(now);
        let PlannedAdmission::Frozen(frozen) = &self.planned_admission else { return None; };
        if now >= frozen.until || frozen.prepared.as_ref()?.as_bytes() != prepared.as_bytes() {
            return None;
        }
        super::relay::Standby::verify(frozen.snapshot.as_ref()?, plan, prepared)
    }

    /// Stage the old coordinator's replacement transport while the existing
    /// control is still live. The signed preparation binds both roles.
    pub fn begin_former_chair(
        &mut self, control: &mut super::member_control::MemberControl,
        plan: &super::planned_handover::PlannedHandover<'_>,
        prepared: &super::planned_handover::Preparation, now: u64, entropy: &mut impl Entropy,
    ) -> Option<Box<super::former_chair::FormerChairProbe>> {
        let now = self.sample().max(now);
        let PlannedAdmission::Frozen(frozen) = &self.planned_admission else { return None; };
        if now >= frozen.until || frozen.prepared.as_ref()?.as_bytes() != prepared.as_bytes() {
            return None;
        }
        if !self.host.as_ref()?.owns_control(control) {
            return None;
        }
        control.check_live_coordinator()?;
        super::former_chair::FormerChairProbe::new(
            frozen.snapshot.as_ref()?, control, plan, prepared, now, entropy,
        )
    }

    /// End the old authority only after each authenticated control reports
    /// installation of its replacement leg and delivery boundary.
    pub fn retire_planned_ready(
        &mut self, plan: &super::planned_handover::PlannedHandover<'_>,
        voter: &super::authority::Voter, now: u64, installed: &super::shadow_control::InstalledSurvivors,
    ) -> Option<&super::planned_handover::Retirement> {
        self.commit_planned_retirement(plan, voter, now, Some((installed, None)), None)
    }

    /// As above, with the old coordinator's own authenticated installation
    /// on the replacement leg as well as every remote Installed report.
    pub fn retire_planned_staying(
        &mut self, plan: &super::planned_handover::PlannedHandover<'_>,
        voter: &super::authority::Voter, now: u64,
        installed: &super::shadow_control::InstalledSurvivors, former: &super::shadow_control::ShadowControl,
    ) -> Option<&super::planned_handover::Retirement> {
        self.commit_planned_retirement(plan, voter, now, Some((installed, Some(former))), None)
    }

    /// Retry only. Initial signing always requires retire_planned_ready,
    /// including when the caller supplied a precomputed manifest.
    pub fn retire_planned(
        &mut self, plan: &super::planned_handover::PlannedHandover<'_>,
        voter: &super::authority::Voter, now: u64,
    ) -> Option<&super::planned_handover::Retirement> {
        self.commit_planned_retirement(plan, voter, now, None, None)
    }

    /// Vote on the current private attempt when the incumbent is staying as
    /// a member. This vote neither retires the worker nor grants authority.
    pub fn vote_private_staying(
        &mut self, voter: &super::authority::Voter,
        plan: &super::planned_handover::PlannedHandover<'_>, now: u64,
    ) -> Option<super::authority::Ballot> {
        let now = self.sample().max(now);
        let PlannedAdmission::Frozen(frozen) = &self.planned_admission else { return None; };
        let snapshot = frozen.snapshot.as_ref()?;
        let prepared = frozen.prepared.as_ref()?;
        if now >= frozen.until || frozen.manifest != plan.manifest
            || plan.disposition(voter.identity().member)? != super::planned_handover::Disposition::Stay
            || !voter.may_approve_private(plan.survivors, now)
            || !Self::may_sign_planned(self.host.as_ref()?, self.authority_lease.as_deref(),
                frozen.private.as_ref(), snapshot, voter, plan, now)
            || !snapshot.private_transfer()
        {
            return None;
        }
        Some(super::planned_handover::PrivateApproval::sign(prepared, voter))
    }

    /// Same retirement fence as an ordinary planned transfer, with a strict
    /// successor majority in place of the unavailable predecessor quorum.
    pub fn retire_private_transfer(
        &mut self, plan: &super::planned_handover::PlannedHandover<'_>,
        voter: &super::authority::Voter, now: u64,
        installed: &super::shadow_control::InstalledSurvivors,
        former: Option<&super::shadow_control::ShadowControl>,
        votes: &[super::authority::Ballot],
    ) -> Option<&super::planned_handover::Retirement> {
        self.commit_planned_retirement(plan, voter, now, Some((installed, former)), Some(votes))
    }

    fn commit_planned_retirement(
        &mut self, plan: &super::planned_handover::PlannedHandover<'_>,
        voter: &super::authority::Voter, now: u64,
        installed: Option<(&super::shadow_control::InstalledSurvivors, Option<&super::shadow_control::ShadowControl>)>,
        private_votes: Option<&[super::authority::Ballot]>,
    ) -> Option<&super::planned_handover::Retirement> {
        let now = self.sample().max(now);
        if self.retired_control_until().is_some_and(|until| now >= until) {
            self.finish_retired_control();
        }
        if !matches!(self.planned_admission, PlannedAdmission::Retired(..)) {
            let PlannedAdmission::Frozen(frozen) = &self.planned_admission else { return None; };
            let snapshot = frozen.snapshot.as_ref()?;
            let prepared = frozen.prepared.as_ref()?;
            let private_install = match private_votes {
                Some(votes) if snapshot.private_transfer() => {
                    let approval = super::planned_handover::PrivateApproval::check(prepared, plan.survivors, votes)?;
                    Some((plan.predecessor.fingerprint(), approval.digest()))
                }
                None if !snapshot.private_transfer() => None,
                _ => return None,
            };
            let chair = voter.identity().member;
            let staying = plan.disposition(chair)? == super::planned_handover::Disposition::Stay;
            if !installed.is_some_and(|(installed, former)| {
                if staying {
                    // The physical witness may still be allocated after direct_leg
                    // has expired. Never retire onto a carrier we cannot promote.
                    former.is_some_and(|former| {
                        (former.route.relay.is_none()
                            || former.route.admitted_leg_until.is_some_and(|until| now < until))
                            && installed.verifies_with_chair(prepared, plan, former, chair, snapshot.scope())
                    })
                } else {
                    former.is_none() && installed.verifies(prepared, plan)
                }
            }) {
                return None;
            }
            if frozen.manifest != plan.manifest || now >= frozen.until
                || !Self::may_sign_planned(self.host.as_ref()?, self.authority_lease.as_deref(),
                    frozen.private.as_ref(), snapshot, voter, plan, now)
            {
                return None;
            }
            let body = plan.retirement_body(snapshot, voter)?;
            let until = frozen.until;
            let former_chair = staying.then(|| frozen.proof_life.clone());
            if prepared.as_bytes()[..80] != body {
                return None;
            }
            if snapshot.planned_only() {
                self.authority_retired = true;
            } else if !self.fence_leased_coordinator(snapshot.scope().1, now) {
                return None;
            }
            self.retire();
            self.planned_admission = PlannedAdmission::Retired(Box::new(RetiredAdmission {
                manifest: plan.manifest, receipt: super::planned_handover::Retirement::sign(body, voter),
                until, former_chair, survivors: plan.survivors.fingerprint(), private_install,
            }));
        }
        match &self.planned_admission {
            PlannedAdmission::Retired(retired)
                if retired.manifest == plan.manifest && now < retired.until => Some(&retired.receipt),
            _ => None,
        }
    }

    /// The caller may keep only the previously authenticated migration
    /// control carrier until this existing transfer deadline.
    pub fn retired_control_until(&self) -> Option<u64> {
        match &self.planned_admission {
            PlannedAdmission::Retired(retired) if retired.until != 0 => Some(retired.until),
            _ => None,
        }
    }

    pub fn finish_retired_control(&mut self) {
        if let PlannedAdmission::Retired(retired) = &mut self.planned_admission {
            retired.until = 0;
            retired.former_chair = None;
        }
    }

    /// The outgoing chair may also own pairs retained from an earlier
    /// hand-over. Stage them from the same authenticated frozen snapshot.
    pub fn prepare_staying_pairs(
        &mut self, plan: &super::planned_handover::PlannedHandover<'_>, now: u64,
    ) -> Option<super::pair_handover::RetainedPairs> {
        let now = self.sample().max(now);
        let PlannedAdmission::Frozen(frozen) = &self.planned_admission else { return None; };
        let snapshot = frozen.snapshot.as_ref()?;
        if now >= frozen.until || plan.manifest != frozen.manifest
            || plan.disposition(snapshot.planned_chair?)? != super::planned_handover::Disposition::Stay
        {
            return None;
        }
        super::pair_handover::RetainedPairs::prepare(snapshot, plan, frozen.prepared.as_ref()?)
    }

    /// Commit only this worker's irrevocably retired attempt, in the old
    /// control window. A caller cannot supply a retirement receipt here.
    pub fn commit_staying_pairs(&mut self, pairs: &mut super::pair_handover::RetainedPairs, now: u64) -> bool {
        let now = self.sample().max(now);
        let PlannedAdmission::Retired(retired) = &self.planned_admission else { return false; };
        now < retired.until && retired.former_chair.is_some() && pairs.accept_local_retirement(&retired.receipt)
    }

    /// The old chair can vote in the replacement term only after it has
    /// retired and locked the exact installed standby route.
    pub fn install_private_former_chair(
        &mut self, voter: &mut super::authority::Voter,
        plan: &super::planned_handover::PlannedHandover<'_>, now: u64,
        staged: &super::shadow_control::ShadowControl,
    ) -> bool {
        let now = self.sample().max(now);
        let PlannedAdmission::Retired(retired) = &self.planned_admission else { return false; };
        let (Some(life), Some((previous, reference))) = (&retired.former_chair, retired.private_install)
        else { return false; };
        if now >= retired.until || plan.manifest != retired.manifest
            || plan.predecessor.fingerprint() != previous || plan.survivors.fingerprint() != retired.survivors
            || plan.candidate != retired.receipt.as_bytes()[64..80]
            || staged.transfer != retired.receipt.as_bytes()[32..64] || !staged.belongs_to(life)
            || !staged.installed_former_chair(voter.identity().member)
        {
            return false;
        }
        voter.install_retired_private(plan.predecessor, plan.survivors,
            (staged.control.grant().coordinator_generation, plan.candidate, reference), now)
    }

    /// Consume the old coordinator's one remaining follower attach. The old
    /// authority has already been fenced. Retry of Retire remains independent.
    pub fn follow_former_chair(
        &mut self, voter: &mut super::authority::Voter,
        plan: &super::planned_handover::PlannedHandover<'_>,
        certificate: (super::authority::LeaseRequest, &[super::authority::Ballot]),
        now: u64, staged: &super::shadow_control::ShadowControl,
    ) -> Option<Box<super::member_control::MemberControl>> {
        if staged.relay_binding().is_some() {
            return None;
        }
        self.attach_former_chair(voter, plan, certificate, now, staged)
    }

    /// The former chair activates a proved one-hop carrier only together
    /// with its own irrevocable retirement and the live successor quorum.
    pub fn follow_former_chair_relay(
        &mut self, voter: &mut super::authority::Voter,
        plan: &super::planned_handover::PlannedHandover<'_>,
        certificate: (super::authority::LeaseRequest, &[super::authority::Ballot]),
        now: u64, staged: &super::shadow_control::ShadowControl,
        (path, leg): (&mut super::relay::EndpointPath, &mut super::relay::AdmittedRelayLeg),
    ) -> Option<Box<super::member_control::MemberControl>> {
        let now = self.sample().max(now);
        if !path.can_activate_former(leg, staged, now) {
            return None;
        }
        let control = self.attach_former_chair(voter, plan, certificate, now, staged)?;
        path.activate_former(leg, plan.survivors.generation());
        Some(control)
    }

    fn attach_former_chair(
        &mut self, voter: &mut super::authority::Voter,
        plan: &super::planned_handover::PlannedHandover<'_>,
        certificate: (super::authority::LeaseRequest, &[super::authority::Ballot]),
        now: u64, staged: &super::shadow_control::ShadowControl,
    ) -> Option<Box<super::member_control::MemberControl>> {
        let now = self.sample().max(now);
        let PlannedAdmission::Retired(retired) = &mut self.planned_admission else { return None; };
        let life = retired.former_chair.as_ref()?;
        let grant = staged.control.grant();
        let (request, votes) = certificate;
        if now >= retired.until || plan.manifest != retired.manifest
            || plan.survivors.fingerprint() != retired.survivors
            || plan.candidate != retired.receipt.as_bytes()[64..80]
            || staged.transfer != retired.receipt.as_bytes()[32..64] || !staged.belongs_to(life)
            || !staged.installed_former_chair(voter.identity().member)
            || grant.coordinator_generation != request.term || request.coordinator != plan.candidate
            || voter.predecessor != Some(plan.predecessor.fingerprint())
            || retired.private_install.is_some_and(|(_, reference)| !voter.has_private_install(request.term, reference))
        {
            return None;
        }
        voter.accept_certificate(plan.survivors, request, votes, now)?;
        let context = super::migration::active_context(&retired.receipt, request.digest());
        let control = staged.route.member_control(&context, grant, staged.side);
        retired.former_chair = None;
        Some(control)
    }

    /// Commit the previously staged instance after the caller installs every
    /// returning control. Admission still requires a fresh waiting-scene edge.
    pub fn activate_planned(
        &mut self, manifest: [u8; 32], installed: &[super::SeatId], now: u64,
    ) -> bool {
        let now = self.sample().max(now);
        let PlannedAdmission::Standby(standby) = &self.planned_admission else { return false; };
        let Some(host) = self.host.as_mut() else { return false; };
        let Some(lease) = &self.authority_lease else { return false; };
        let phase = host.tick(now);
        if standby.manifest != manifest || standby.snapshot.strong_count() == 0
            || standby.private_deadline.is_some_and(|end| now >= end)
            || phase == Availability::Closed
            || !host.coordinator_member().zip(host.roster_generation())
                .is_some_and(|(member, generation)| lease.bound_to(member, generation))
            || installed.len() != standby.routes.iter().flatten().count()
            || standby.routes.iter().flatten().any(|binding| {
                !installed.contains(&binding.seat) || !host.seat_live(binding.seat, now)
                    || binding.member.strong_count() == 0
                    || binding.route.strong_count() == 0
                    || binding.relay.as_ref().is_some_and(|live| live.strong_count() == 0)
            })
            || !self.authority_allows(now)
        {
            return false;
        }
        let has_invites = self.code.is_some() && phase == Availability::Open;
        if !has_invites {
            self.retire();
        }
        self.host.as_mut().expect("staged host").disarm_planned_successor(now, has_invites);
        self.authority_lease = None;
        self.planned_admission = PlannedAdmission::Serving;
        self.reopen_on_waiting_edge = true;
        true
    }

    /// The caller must revoke this permit on every transition out of its
    /// current waiting-room visit, before dispatching any more socket work.
    pub fn set_waiting_eligible(&mut self, eligible: bool, now: u64) -> bool {
        if !self.host.as_ref().is_some_and(Host::persistent)
            || (eligible && !matches!(self.planned_admission, PlannedAdmission::Serving))
            || self.authority_retired
        {
            return false;
        }
        // A freeze or standby has already cleared the permit. An explicit
        // scene exit still has to cancel that attempt before the next dispatch.
        if !eligible {
            self.invalidate_private_attempt();
        }
        if self.waiting_eligible != eligible {
            if eligible {
                self.waiting_eligible = true;
                self.reopen_on_waiting_edge = true;
            } else {
                let Some(revision) = self.admission_revision.checked_add(1) else { return false; };
                self.revoke_waiting(now, revision);
            }
        }
        true
    }

    /// A coalesced transition may request one off-worker reopen task when the
    /// current invite has expired and the room can accept another member.
    pub fn automatic_reopen_due(&mut self, now: u64) -> bool {
        if !self.admission_dispatch_allowed(now) {
            return false;
        }
        // Querying a paused room must not retire a still-valid invite.
        if self.availability(now) != Availability::Expired {
            self.reopen_on_waiting_edge = false;
            return false;
        }
        self.reopen_on_waiting_edge && self.kdf_running.is_none() && self.has_vacancy(now)
    }

    fn has_vacancy(&mut self, now: u64) -> bool {
        self.host.as_mut().and_then(|host| host.occupancy(now))
            .is_some_and(|seats| seats.members < seats.capacity)
    }

    fn admission_dispatch_allowed(&mut self, now: u64) -> bool {
        self.waiting_eligible
            && matches!(self.planned_admission, PlannedAdmission::Serving)
            && self.authority_allows(now)
    }

    fn authority_allows(&mut self, now_ms: u64) -> bool {
        if self.authority_retired {
            return false;
        }
        let Some(host) = &self.host else { return true; };
        if self.authority_lease.as_mut().map_or_else(|| !host.requires_lease(), |lease| {
            host.cohort() == Some(lease.cohort()) && lease.allow_room(host.room_id(), now_ms).is_some()
        }) {
            return true;
        }
        if !self.paused || self.reopening {
            self.pause_admission(now_ms);
        }
        false
    }

    /// Suspend admission without touching the shared gameplay transport.
    /// Call once per exit from the waiting scene, even if a previous
    /// resume is still allocating. Each exit invalidates that result.
    pub fn pause_admission(&mut self, now: u64) -> Option<u64> {
        self.invalidate_private_attempt();
        let host = self.host.as_mut().filter(|host| host.persistent())?;
        self.admission_revision = self.admission_revision.checked_add(1)?;
        if !self.paused || self.reopening {
            host.pause(now);
            self.reopening = false;
            self.paused = true;
            self.workspace = None;
            self.queued_derivation = None;
            self.derived = None;
            self.dht.0.set_publication_enabled(false);
        }
        Some(self.admission_revision)
    }

    /// The caller can allocate the workspace away from socket service.
    pub fn resume_admission(&mut self, revision: u64, workspace: Workspace, now: u64) -> bool {
        if !self.admission_dispatch_allowed(now) || !self.paused || revision != self.admission_revision
            || self.kdf_running.is_some() {
            return false;
        }
        let Some(host) = &mut self.host else { return false; };
        let phase = host.tick(now);
        if matches!(phase, Availability::Expired | Availability::Closed) {
            return false;
        }
        self.paused = false;
        self.workspace = Some(workspace);
        self.update_admission(now);
        true
    }

    pub fn begin_reopen(
        &mut self, utc: u64, now: u64, entropy: &mut impl Entropy,
    ) -> io::Result<Option<HostReopen>> {
        if !self.admission_dispatch_allowed(now) || utc == 0 || self.kdf_running.is_some()
            || self.availability(now) != Availability::Expired || !self.has_vacancy(now)
            || !self.host.as_ref().is_some_and(Host::persistent)
        {
            return Ok(None);
        }
        self.retire();
        let code = RoomCode::generate(|out| entropy.fill(out))?;
        self.admission_revision = self.admission_revision.checked_add(1)
            .ok_or(io::ErrorKind::InvalidData)?;
        self.reopen_on_waiting_edge = false;
        self.reopening = true;
        self.kdf_running = Some(self.admission_revision);
        Ok(Some(HostReopen {
            owner: std::sync::Arc::downgrade(&self.worker_owner),
            revision: self.admission_revision,
            room: self.host.as_ref().expect("persistent host").room_id(),
            code,
            epoch: EpochWindow::at(utc).current,
        }))
    }

    pub fn finish_reopen(
        &mut self, prepared: HostDerived, utc: u64, now: u64, entropy: &mut impl Entropy,
    ) -> io::Result<bool> {
        if !prepared.owner.ptr_eq(&std::sync::Arc::downgrade(&self.worker_owner))
            || self.kdf_running != Some(prepared.revision)
            || self.host.as_ref().map(Host::room_id) != Some(prepared.room)
        {
            return Ok(false);
        }
        self.kdf_running = None;
        if !self.admission_dispatch_allowed(now) || !std::mem::take(&mut self.reopening) || prepared.revision != self.admission_revision
            || utc == 0 || EpochWindow::at(utc).current != prepared.epoch || !self.has_vacancy(now)
        {
            return Ok(false);
        }
        let keys = prepared.keys?;
        let Some(host) = self.host.as_mut() else { return Ok(false); };
        if !host.reopen(now, entropy)? {
            return Ok(false);
        }
        self.current = keys;
        self.code = Some(prepared.code);
        self.workspace = prepared.workspace;
        self.rotation = Some(Box::new(Rotation::new(self.admission_revision)));
        self.paused = false;
        self.update_admission(now);
        self.advertise()?;
        Ok(true)
    }

    /// A member of the room, or a volunteer, is being asked to carry this join right now. It knows this socket.
    pub fn asks_a_carrier(&self) -> bool { self.admission_visit.is_some() || self.asks_a_volunteer() }

    /// Select the persistent-room contract before the guest's first tick.
    /// A missing capacity must never select the one-shot handshake path.
    pub fn require_grant(&mut self) {
        self.grant_required = true;
    }

    pub fn guest_full(&self) -> bool {
        self.guest_full
    }

    /// Current committed roster generation for a persistent host.
    pub fn roster_generation(&self) -> Option<u64> {
        self.host.as_ref()?.roster_generation()
    }

    pub fn next_attachment(&mut self) -> Option<super::Attachment> {
        self.host.as_mut()?.next_attachment()
    }

    pub fn occupancy(&mut self, now: u64) -> Option<super::SeatCounts> {
        self.host.as_mut()?.occupancy(now)
    }

    pub fn seat_live(&mut self, seat: super::SeatId, now: u64) -> bool {
        self.host.as_mut().is_some_and(|host| host.seat_live(seat, now))
    }

    pub fn verify_attach(
        &mut self, seat: super::SeatId, peer: SocketAddrV4, now: u64,
        challenge: &[u8; 16], join_fields: &[u8], proof: &[u8; 32],
    ) -> bool {
        self.admission_dispatch_allowed(now) && !self.paused
            && self.host.as_mut().is_some_and(|host| host.verify_attach(seat, peer, now, challenge, join_fields, proof))
    }

    /// Offer authenticated in-room routing capability before the first tick.
    pub fn enable_room_routing(&mut self) -> bool {
        if self.ticked {
            return false;
        }
        self.room_routing = true;
        if let Some(host) = &mut self.host {
            host.enable_room_routing();
        }
        true
    }

    /// Offer creator-pair support only when in-room routing is also enabled.
    /// Both options are frozen after the first worker tick.
    pub fn enable_creator_links(&mut self, enabled: bool) -> bool {
        if self.ticked { return false; }
        self.creator_links = enabled;
        if let Some(host) = &mut self.host { host.enable_creator_links(enabled); }
        true
    }

    /// Enable this optional handshake before the first worker tick.
    /// False also reports that no spare discovery target fits on the guest.
    pub fn enable_member_admission(&mut self, enabled: bool) -> bool {
        if self.ticked { return false; }
        if matches!(self.side, Side::Guest) && self.advertised && enabled != self.member_admission {
            let target = self.current.member_admission_id();
            if enabled {
                if !self.dht.lookup(target, self.generation) {
                    return false;
                }
            } else {
                self.dht.0.stop_target(target.into(), self.generation);
            }
            self.announce_for_member_knock(target, self.generation, enabled);
        }
        self.member_admission = enabled;
        if let Some(host) = &mut self.host {
            host.enable_member_admission(enabled);
            self.admission_creator = enabled.then(Box::default);
        }
        true
    }

    /// 0.3.4: say in this player's join that it could hold a room of eight as its host. Before the first tick; it
    /// changes nothing on a creator's worker. Off by default.
    pub fn enable_hosts_eight(&mut self, enabled: bool) -> bool {
        self.enable_claim(super::wire::HOSTS_EIGHT, enabled)
    }

    /// 0.3.4: say in this player's join that it follows or takes a room more than once in one stay. As
    /// `enable_hosts_eight`.
    pub fn enable_moves_again(&mut self, enabled: bool) -> bool {
        self.enable_claim(super::wire::MOVES_AGAIN, enabled)
    }

    fn enable_claim(&mut self, claim: u32, enabled: bool) -> bool {
        if self.ticked { return false; }
        if enabled { self.claims |= claim; } else { self.claims &= !claim; }
        true
    }

    /// 0.3.4, on the creator: the members of `roster` that said they can host eight, one bit per place in the
    /// roster's order (the order of the eligibility mask). A claim, never a proof. Zero on any other worker.
    pub fn hosts_eight_mask(&self, roster: &super::member_control::Roster) -> u8 {
        self.host.as_ref().map_or(0, |host| host.claim_mask(roster, super::wire::HOSTS_EIGHT))
    }

    /// 0.3.4: as `hosts_eight_mask`, the members that said they can move again. A host that took its room over keeps
    /// what they said when everybody who stayed said it, and nothing otherwise.
    pub fn moves_again_mask(&self, roster: &super::member_control::Roster) -> u8 {
        self.host.as_ref().map_or(0, |host| host.claim_mask(roster, super::wire::MOVES_AGAIN))
    }

    fn optional_offer(&self) -> u32 {
        use super::wire::{CREATOR_LINKS, LOCAL_ENDPOINT_REPORT, MEMBER_ADMISSION, ROOM_ROUTING};
        (u32::from(self.local_endpoint_reports) * LOCAL_ENDPOINT_REPORT)
            | (u32::from(self.room_routing) * ROOM_ROUTING)
            | (u32::from(self.room_routing && self.creator_links) * CREATOR_LINKS)
            | (u32::from(self.member_admission) * MEMBER_ADMISSION)
            | self.claims
    }

    /// Enable the optional attached-member report before the first tick.
    /// The coordinator may broker it without a local interface of its own.
    pub fn enable_local_endpoint_reports(&mut self) -> bool {
        if self.ticked {
            return false;
        }
        self.local_endpoint_reports = true;
        if let Some(host) = &mut self.host {
            host.enable_local_endpoint_reports();
        }
        true
    }

    /// Validate the original Join proof over the old fields followed by the
    /// complete optional sealed trailer. Report errors cannot consume a seat
    /// attachment or commit a control sequence.
    pub fn verify_attach_with_local_endpoint(
        &mut self, seat: super::SeatId, peer: SocketAddrV4, now: u64,
        challenge: &[u8; 16], join: (&[u8], usize), proof: &[u8; 32],
    ) -> Option<Option<SocketAddrV4>> {
        if self.paused || !self.admission_dispatch_allowed(now) {
            return None;
        }
        self.host.as_mut()?.verify_attach_with_local_endpoint(seat, peer, now, challenge, join, proof)
    }

    pub fn take_seat_control(&mut self, seat: super::SeatId, now: u64)
        -> Option<Box<super::member_control::MemberControl>>
    {
        self.host.as_mut()?.take_seat_control(seat, now)
    }

    pub fn attached(&mut self, seat: super::SeatId, now: u64) -> bool {
        let attached = self.admission_dispatch_allowed(now) && !self.paused
            && self.host.as_mut().is_some_and(|host| host.commit_seat(seat, now));
        if attached {
            self.certification_changed();
        }
        attached
    }

    pub fn release(&mut self, seat: super::SeatId) -> bool {
        let released = self.host.as_mut().is_some_and(|host| host.release_seat(seat));
        self.reopen_on_waiting_edge |= released;
        if released {
            self.certification_changed();
        }
        released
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
            |host| match host.tick(now_ms) {
                Availability::Open | Availability::Full if self.paused => Availability::Paused,
                phase => phase,
            },
        )
    }

    pub fn activity(&mut self, now_ms: u64) {
        if let Some(host) = &mut self.host {
            host.local_activity(now_ms);
        }
    }

    pub fn close(&mut self) {
        self.stop_volunteering();
        self.stop_outside_creator();
        self.withdraw_admission_publications();
        self.admission_creator = None;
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
        self.ticked = true;
        let now = self.monotonic.max(self.clock.observe(now_ms));
        self.monotonic = now;
        if self.volunteer_only && self.volunteering.is_none() { return Ok(()); }
        // Ruling 1407: a volunteer keeps looking where players announce for it, on every pass.
        let (own, router) = (self.observed, self.own_router());
        if let Some(worker) = self.volunteering.as_mut() {
            worker.knock_tick(&mut self.dht, now, own, router);
        }
        self.step_openings(now);
        let epoch = EpochWindow::at(utc_seconds);
        let admitting = self.admission_dispatch_allowed(now);
        if !admitting || self.paused {
            if admitting {
                self.availability(now);
            }
            self.outside_service(now, epoch, false, entropy)?;
            return self.serve_lanes(now, epoch, entropy);
        }
        self.update_admission(now);
        if self.advertised && self.host.is_some() {
            self.prepare_host_rotation(epoch, utc_seconds, now, entropy)?;
        } else if self.advertised && (!epoch.accepts(self.current.epoch())
            || self.guest_edge.as_ref().is_some_and(|edge| !epoch.accepts(edge.keys.epoch())))
        {
            // Retire an out-of-window guest publication before the next DHT tick.
            self.advance_epoch(epoch, now)?;
        }
        // KDF work can cross a display or grace deadline without a socket tick.
        let now = self.sample();
        if self.rotation.as_ref().is_some_and(|r| {
            r.aliases().any(|grace| now >= grace.until)
                || r.display_until.is_some_and(|deadline| {
                    (!r.display_ended && now >= deadline)
                        || (self.code.is_some() && now >= r.current_invite_until(deadline))
                })
        }) {
            self.prepare_host_rotation(epoch, utc_seconds, now, entropy)?;
        }
        self.update_admission(now);
        self.follow_lan(now);
        if let Some(rotation) = &self.rotation {
            let preview = rotation.prepared.as_ref()
                .map(|next| (next.epoch.routes.main.into(), next.epoch.generation));
            let due_in = rotation.display_until.filter(|_| !rotation.display_ended && preview.is_none())
                .map(|deadline| std::time::Duration::from_millis(
                    deadline.saturating_sub(PREVIEW_MS).saturating_sub(now)
                ));
            self.dht.0.plan_preview(due_in, preview);
        }
        let now = self.sample();
        let dispatch = self.admission_dispatch_allowed(now);
        self.outside_service(now, epoch, dispatch, entropy)?;
        if !dispatch { return Ok(()); }
        self.member_knock_lookups();
        self.dht.tick();
        let now = self.sample();
        if self.advertised {
            let (token, announced) = self.dht.0.publication_steps(self.routes.main.into(), self.generation);
            if token {
                self.observer.push(mark::MAIN_TOKEN, now);
            }
            if announced {
                self.observer.push(mark::MAIN_ANNOUNCE, now);
            }
            let elapsed = now - self.started;
            if self.progress.first_ack_ms.is_none() && self.publications().acks > 0 {
                self.progress.first_ack_ms = Some(elapsed);
                self.observer.push(mark::MAIN_ACK, now);
            }
            if self.progress.first_close_ack_ms.is_none()
                && self
                    .dht
                    .0
                    .publication_close_acked(self.routes.main.into(), self.generation)
            {
                self.progress.first_close_ack_ms = Some(elapsed);
                self.observer.push(mark::PUBLISHED, now);
            }
        }
        while let Some(event) = self.dht.next_event() {
            let now = self.sample();
            if !self.admission_dispatch_allowed(now) {
                return Ok(());
            }
            let had_peer = self.progress.peer_record_seen;
            match event.kind {
                // Ruling 1407: a volunteer learns its own mapping too; whoever asks it announces under that key.
                OBSERVED if self.advertised || self.volunteering.is_some() => self.observe(&event, now)?,
                PEERS => {
                    self.outside_targets(&event);
                    self.member_knock_answer(&event);
                    self.volunteer_knock_answer(&event);
                    if self.advertised { self.offer_values(event, now); }
                }
                RAW => {
                    if let Some(source) = event.address {
                        if knock::is_knock(&event.bytes) && self.visit_knocked(source, now) {
                            // Ruling 1405: a held member knocked; its Hello went out again.
                        } else if !self.outside_incoming(now, epoch, source, &event.bytes, entropy)? {
                            self.incoming(source, &event.bytes, epoch, now, entropy)?;
                        }
                    }
                }
                _ => {}
            }
            if !had_peer && self.progress.peer_record_seen {
                self.observer.push(mark::PEER_SEEN, now);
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
        if self.admission_dispatch_allowed(now) && self.availability(now) == Availability::Open {
            self.send_probes(epoch, now, entropy)?;
        }
        Ok(())
    }

    /// Ruling 1407: a guest's join ends JOIN_WINDOW_MS after its start, unless the volunteer stage runs. What it
    /// waited for the host to speak first is added: ordinary punching keeps its whole time.
    pub(super) fn join_deadline(&self) -> u64 {
        self.outside_guest.as_ref().map_or(
            self.started.saturating_add(JOIN_WINDOW_MS).saturating_add(self.host_first.order.waited(self.started)),
            |outside| outside.deadline(self.started),
        )
    }

    /// The second try (operator, 2026-12-31): a search that found no room goes through the DHT again by itself.
    fn search_again(&mut self, now: u64) {
        if self.host.is_none() && !self.progress.peer_record_seen && self.advertised
            && SEARCH_AGAIN_MS.get(self.searched_again).is_some_and(|at| now.saturating_sub(self.started) >= *at)
        {
            self.searched_again += 1;
            let edge = self.guest_edge.as_ref().map_or(self.generation, |edge| edge.generation);
            self.dht.0.search_again(&[self.generation, edge]);
        }
    }

    fn update_admission(&mut self, now: u64) {
        self.search_again(now);
        let phase = self.availability(now);
        let full = phase == Availability::Full && self.host.as_ref().is_some_and(Host::persistent);
        self.dht.0.set_publication_enabled(!full);
        if (!full && phase != Availability::Open)
            || (self.host.is_none() && now >= self.join_deadline())
        {
            self.retire();
        } else {
            // An open publication has satisfied the edge. Idle expiry alone
            // cannot mint a new invitation every ten minutes.
            self.reopen_on_waiting_edge = false;
        }
    }

    fn advertise(&mut self) -> io::Result<()> {
        self.dht.cancel(self.generation);
        self.generation = self
            .generation
            .checked_add(1)
            .ok_or(io::ErrorKind::InvalidData)?;
        self.routes = Routes::new(&self.current, self.side, self.symmetric);
        // The main publication and ordinary peer lookups keep their existing
        // budgets. Current LAN words can start with them.
        let g = self.generation;
        let mut ok = self.dht.announce(self.routes.main, g, None);
        ok &= Self::register_peers(&mut self.dht, &self.routes, g);
        if self.host.is_none() {
            ok &= Self::register_lan(&mut self.dht, self.lan, &self.current, self.side, &self.routes, g);
            if self.lan.is_some() { self.dht.0.search_alone(self.routes.peer); }
        }
        if !ok {
            self.dht.cancel(g);
            self.advertised = false;
            return Err(io::Error::other("room target budget exhausted"));
        }
        if let Some(rotation) = &mut self.rotation {
            // A reopened primary must not share its cancellation generation
            // with the next adjacent-hour or preview registration.
            rotation.generation = rotation.generation.max(g);
        }
        self.advertised = true;
        if self.host.is_none() && self.member_admission {
            // Optional discovery can share spare target slots only.
            self.dht.lookup(self.current.member_admission_id(), g);
            self.announce_for_member_knock(self.current.member_admission_id(), g, true);
        }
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
        Self::register_lan_publications(dht, lan, keys, side, generation)
            & Self::register_lan_lookups(dht, routes, generation)
    }

    fn register_lan_publications(
        dht: &mut Rendezvous, lan: LanConfig, keys: &EpochSecret, side: Side, generation: u64,
    ) -> bool {
        let own = u32::from(lan.own);
        let words = [(own >> 16) as u16, own as u16, dht.local_addr().port()];
        let masks = keys.lan_masks(side);
        let values = std::array::from_fn::<_, 3, _>(|i| words[i] ^ masks[i]);
        let mut ok = true;
        if !values.contains(&0) {
            for (id, port) in keys.lan_ids(side).into_iter().zip(values) {
                ok &= match side {
                    Side::Host => dht.0.register_host_lan_word(id.into(), generation, port),
                    Side::Guest => dht.0.register_lan_word(id.into(), generation, Some(port)),
                };
            }
        } else {
            // A masked word of zero cannot be told; the words of an earlier address must not stay alone.
            for id in keys.lan_ids(side) {
                dht.0.stop_target(id.into(), generation);
            }
        }
        ok
    }

    fn register_lan_lookups(dht: &mut Rendezvous, routes: &Routes, generation: u64) -> bool {
        let mut ok = true;
        for id in routes.peer_lan {
            ok &= dht.0.register_lan_word(id.into(), generation, None);
        }
        ok
    }

    fn stop_lan_publications(
        dht: &mut Rendezvous, keys: &EpochSecret, side: Side, generation: u64, installed: &mut bool,
    ) {
        if std::mem::take(installed) {
            for id in keys.lan_ids(side) {
                dht.0.stop_target(id.into(), generation);
            }
        }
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
        Ok(RegisteredEpoch { keys, routes, generation, at_home: false })
    }

    fn use_host_epoch(&mut self, epoch: RegisteredEpoch, foreground: bool) -> RegisteredEpoch {
        let old = RegisteredEpoch {
            keys: std::mem::replace(&mut self.current, epoch.keys),
            routes: std::mem::replace(&mut self.routes, epoch.routes),
            generation: std::mem::replace(&mut self.generation, epoch.generation),
            at_home: false,
        };
        if foreground {
            self.dht.0.promote_publication(self.routes.main.into(), self.generation);
            self.dht.0.prioritize_lookups([self.routes.peer, self.routes.peer_symmetric], self.generation);
        }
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

    fn ensure_lan_words(&mut self, rotation: &mut Rotation, allow_publication: bool, utc: u64) -> io::Result<()> {
        let Some(lan) = self.lan else { return Ok(()); };
        if !rotation.lan_words && rotation.inherited_grace.is_none() {
            if !Self::register_lan_lookups(&mut self.dht, &self.routes, self.generation) {
                return Err(io::Error::other("room target budget exhausted"));
            }
            rotation.lan_words = true;
        }
        if !allow_publication || rotation.inherited_grace.is_some() { return Ok(()); }
        let edge = rotation.edge.as_mut().filter(|edge| edge.at_home || hour_at_home(edge.keys.epoch(), utc));
        // Once no clock shows the code's first hour any more, the neighbouring one alone is enough.
        let present = edge.is_none() || hour_at_home(self.current.epoch(), utc);
        for (keys, generation, published) in present
            .then_some((&self.current, self.generation, &mut rotation.lan_publications)).into_iter()
            .chain(edge.map(|edge| (&edge.keys, edge.generation, &mut edge.at_home)))
        {
            if !*published && !Self::register_lan_publications(&mut self.dht, lan, keys, self.side, generation) {
                return Err(io::Error::other("room target budget exhausted"));
            }
            *published = true;
        }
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
        if rotation.inherited_grace.as_ref().is_some_and(|grace| now >= grace.until) {
            self.drop_grace(*rotation.inherited_grace.take().expect("expired transferred grace"));
        }
        if let Some(deadline) = rotation.display_until {
            if now >= deadline && !rotation.display_ended {
                // Keep public writes alive under the same credit budget during
                // grace. The next invite owns the foreground publication.
                self.dht.0.demote_publication(self.routes.main.into(), self.generation);
                Self::stop_lan_publications(&mut self.dht, &self.current, self.side,
                    self.generation, &mut rotation.lan_publications);
                rotation.display_ended = true;
                rotation.lan_words = false;
            }
            if now >= rotation.current_invite_until(deadline) && self.code.take().is_some() {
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
        if let Some(grace) = &mut rotation.grace {
            if grace.edge.as_ref().is_some_and(|edge| !window.accepts(edge.keys.epoch())) {
                self.dht.cancel(grace.edge.take().expect("ineligible grace edge").generation);
            }
            if !window.accepts(grace.primary.keys.epoch()) {
                if let Some(edge) = grace.edge.take() {
                    let old = std::mem::replace(&mut grace.primary, edge);
                    self.dht.cancel(old.generation);
                } else {
                    self.drop_grace(rotation.grace.take().expect("out-of-window grace"));
                }
            }
        }
        if let Some(grace) = &mut rotation.inherited_grace {
            if grace.edge.as_ref().is_some_and(|edge| !window.accepts(edge.keys.epoch())) {
                self.dht.cancel(grace.edge.take().expect("ineligible inherited edge").generation);
            }
            if !window.accepts(grace.primary.keys.epoch()) {
                if let Some(edge) = grace.edge.take() {
                    let old = std::mem::replace(&mut grace.primary, edge);
                    self.dht.cancel(old.generation);
                }
            }
        }
        if window.adjacent.is_some() {
            // Keep current LAN reads. The previous invite's optional LAN
            // lookups yield while both invites have public hour variants.
            if let Some(grace) = &rotation.grace {
                for target in grace.primary.routes.peer_lan {
                    self.dht.0.stop_target(target.into(), grace.primary.generation);
                }
            }
        }
        let dual_grace = rotation.grace.as_ref().is_some_and(|grace| grace.edge.is_some());
        let allow_lan_publication = !(self.symmetric && dual_grace && window.adjacent.is_some());
        let edge_at_home = rotation.edge.as_ref().is_some_and(|edge| edge.at_home);
        if !allow_lan_publication || edge_at_home && !hour_at_home(self.current.epoch(), utc) {
            Self::stop_lan_publications(&mut self.dht, &self.current, self.side,
                self.generation, &mut rotation.lan_publications);
        }
        if let Some(edge) = rotation.edge.as_mut().filter(|edge| !allow_lan_publication
            || rotation.display_ended || !hour_at_home(edge.keys.epoch(), utc))
        {
            Self::stop_lan_publications(&mut self.dht, &edge.keys, self.side, edge.generation, &mut edge.at_home);
        }
        if self.code.is_some() {
            if !window.accepts(self.current.epoch()) {
                let next = if let Some(edge) = rotation.edge.take() {
                    edge
                } else {
                    let code = RoomCode::parse(*self.code.as_ref().expect("published host code").as_bytes())
                        .expect("stored canonical code");
                    let Some(keys) = self.host_keys(code, window.current)? else { return Ok(()); };
                    self.dht.cancel(self.generation);
                    self.stage_epoch(rotation, keys, true)?
                };
                let old = self.use_host_epoch(next, !rotation.display_ended);
                self.dht.cancel(old.generation);
                rotation.lan_words = false;
                rotation.lan_publications = false;
                return Ok(());
            }
            if !rotation.display_ended {
                self.ensure_lan_words(rotation, allow_lan_publication, utc)?;
            }
            if let Some(other) = window.adjacent.filter(|_| rotation.edge.is_none()) {
                let adjacent = if self.current.epoch() == window.current { other } else { window.current };
                let code = RoomCode::parse(*self.code.as_ref().expect("published host code").as_bytes())
                    .expect("stored canonical code");
                let Some(keys) = self.host_keys(code, adjacent)? else { return Ok(()); };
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
        if rotation.preview_code.is_none() {
            rotation.preview_code = Some(self.generate_preview(rotation, entropy)?);
        }
        let code = RoomCode::parse(*rotation.preview_code.as_ref().expect("preview code").as_bytes())
            .expect("stored canonical code");
        let Some(keys) = self.host_keys(code, promote_hour)? else { return Ok(()); };
        let code = rotation.preview_code.take().expect("derived preview");
        rotation.next_serial = rotation.next_serial.checked_add(1).ok_or(io::ErrorKind::InvalidData)?;
        let epoch = self.stage_epoch(rotation, keys, false)?;
        rotation.prepared = Some(Prepared { code, serial: rotation.next_serial, epoch, ack_marked: false });
        let prepared_at = self.sample();
        self.observer.push(mark::NEXT_PREPARED, prepared_at);
        Ok(())
    }

    fn generate_preview(&self, rotation: &Rotation, entropy: &mut impl Entropy) -> io::Result<RoomCode> {
        for _ in 0..16 {
            let code = RoomCode::generate(|bytes| entropy.fill(bytes))?;
            if self.code.as_ref().is_none_or(|old| old.as_bytes() != code.as_bytes())
                && rotation.aliases().all(|old| old.code.as_bytes() != code.as_bytes())
            {
                return Ok(code);
            }
        }
        Err(io::Error::other("room code entropy source repeated"))
    }

    fn host_keys(&mut self, code: RoomCode, epoch: u64) -> io::Result<Option<EpochSecret>> {
        if let Some(result) = self.derived.take() {
            let (prepared, prepared_epoch, keys) = *result;
            if prepared_epoch == epoch && prepared.as_bytes() == code.as_bytes() {
                return Ok(Some(keys));
            }
        }
        let Some(mut workspace) = self.workspace.take() else { return Ok(None); };
        if let Some(host) = self.host.as_ref().filter(|host| host.persistent()) {
            self.queued_derivation = Some(Box::new(HostDerivation {
                owner: std::sync::Arc::downgrade(&self.worker_owner),
                revision: self.admission_revision, room: host.room_id(), code, epoch, workspace,
            }));
            return Ok(None);
        }
        let result = workspace.derive(&code, epoch);
        self.workspace = Some(workspace);
        result.map(Some)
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
                self.observer.push(mark::NEXT_ACK, now);
                next.ack_marked = true;
            }
        }
        if !rotation.display_ended {
            let visible = window.accepts(self.current.epoch())
                && self.dht.0.publication_close_acked(self.routes.main.into(), self.generation);
            if rotation.display_until.is_none() && visible {
                rotation.display_until = Some(now.saturating_add(DISPLAY_MS));
                self.observer.push(mark::READY, now);
            } else if rotation.display_until.is_some() {
                // Replacing a live publication after a mapping or epoch
                // change hides the code until the new close ACK. Preserve
                // its original deadline and mark each loss of visibility.
                if !visible && !rotation.refresh_marked {
                    self.observer.push(mark::REFRESHING, now);
                }
                rotation.refresh_marked = !visible;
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
                self.observer.push(mark::REFRESHING, now);
                rotation.refresh_marked = true;
            }
            return Ok(());
        }
        let prepared = rotation.prepared.take().expect("acknowledged preview");
        if !Self::register_peers(&mut self.dht, &prepared.epoch.routes, prepared.epoch.generation) {
            self.dht.cancel(prepared.epoch.generation);
            return Err(io::Error::other("room target budget exhausted"));
        }
        let primary = self.use_host_epoch(prepared.epoch, true);
        self.dht.0.retire_lan_words(primary.generation);
        let expired = self.code.replace(prepared.code);
        let edge = rotation.edge.take();
        let until = rotation.current_invite_until(rotation.display_until.expect("departing display"));
        if let Some(old) = rotation.grace.take() {
            if rotation.transferred_until.is_some() && now < old.until {
                rotation.inherited_grace = Some(Box::new(old));
            } else {
                self.drop_grace(old);
            }
        }
        rotation.transferred_until = None;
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
        self.observer.push(mark::NEXT_READY, now);
        rotation.preview_wait_until = None;
        rotation.display_ended = false;
        Ok(())
    }

    fn retire(&mut self) {
        self.stop_outside_guest(self.monotonic);
        if self.advertised {
            self.dht.cancel(self.generation);
        }
        self.advertised = false;
        if let Some(rotation) = self.rotation.take() {
            // Preserve the high-water mark, including cancelled previews.
            self.generation = self.generation.max(rotation.generation);
            if let Some(edge) = rotation.edge {
                self.dht.cancel(edge.generation);
            }
            if let Some(prepared) = rotation.prepared {
                self.dht.cancel(prepared.epoch.generation);
            }
            for grace in rotation.grace.into_iter().chain(rotation.inherited_grace.map(|alias| *alias)) {
                self.dht.cancel(grace.primary.generation);
                if let Some(edge) = grace.edge {
                    self.dht.cancel(edge.generation);
                }
            }
        }
        self.lan_solicit = None;
        self.admission_visit = None;
        self.admission_hints.clear();
        if self.handoff.is_some() {
            if let Some(creator) = self.creator_named() { self.seat_creator = Some(creator); }
        }
        self.creator_room = None;
        self.room_members.clear();
        self.code = None;
        self.workspace = None;
        self.queued_derivation = None;
        self.derived = None;
        if let Some(edge) = self.guest_edge.take() {
            self.dht.cancel(edge.generation);
        }
        self.current.clear();
        self.candidates.clear();
        self.turns.clear();
        self.selected = None;
    }

    fn advance_epoch(&mut self, window: EpochWindow, now: u64) -> io::Result<()> {
        if !window.accepts(self.current.epoch()) {
            self.close();
            return Err(io::ErrorKind::InvalidInput.into());
        }
        if self.guest_edge.as_ref().is_some_and(|edge| !window.accepts(edge.keys.epoch())) {
            if let Some(edge) = self.guest_edge.take() {
                self.dht.cancel(edge.generation);
                self.dht.0.prioritize_lookups([self.routes.peer, self.routes.peer_symmetric], self.generation);
            }
        }
        if self.tried_adjacent || self.handoff.is_some() || !self.advertised
            || now.saturating_sub(self.started) >= JOIN_WINDOW_MS
        {
            return Ok(());
        }
        let next = if window.current != self.current.epoch() {
            window.current
        } else if let Some(other) = window.adjacent {
            other
        } else {
            return Ok(());
        };
        let no_route = !self.discovered && !self.progress.symmetric_peer_seen
            && self.dht.0.lookup_finished(self.routes.peer.into(), self.generation);
        if !no_route && now.saturating_sub(self.started) < AUTH_RECOVERY_MS {
            return Ok(());
        }

        // The Join clock, primary publication, pending replies and selected
        // exchange all survive the fallback. At most nine original targets
        // plus one auxiliary main and two peer searches, no second LAN set.
        let generation = self.generation.checked_add(1).ok_or(io::ErrorKind::InvalidData)?;
        let code = self.code.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        let keys = self.workspace.as_mut().ok_or(io::ErrorKind::NotConnected)?.derive(code, next)?;
        if self.sample().max(now).saturating_sub(self.started) >= JOIN_WINDOW_MS {
            self.retire();
            return Ok(());
        }
        let routes = Routes::new(&keys, self.side, self.symmetric);
        if !self.dht.0.stage_publication(routes.main.into(), generation)
            || !Self::register_peers(&mut self.dht, &routes, generation)
        {
            self.dht.cancel(generation);
            return Err(io::Error::other("room target budget exhausted"));
        }
        // The same two foreground slots and global budgets, one normal
        // lookup per hour. Both symmetric lookups remain sustained.
        self.dht.0.prioritize_lookups([routes.peer], generation);
        self.dht.0.prioritize_lookups([self.routes.peer], self.generation);
        if self.member_admission {
            self.dht.lookup(keys.member_admission_id(), generation);
            self.announce_for_member_knock(keys.member_admission_id(), generation, true);
        }
        self.guest_edge = Some(RegisteredEpoch { keys, routes, generation, at_home: false });
        self.tried_adjacent = true;
        Ok(())
    }

    fn reset_main_route(
        dht: &mut Rendezvous, keys: &EpochSecret, routes: &mut Routes, generation: u64,
        symmetric: bool, foreground: bool, side: Side,
    ) -> io::Result<()> {
        dht.0.stop_publication(routes.main.into(), generation);
        routes.main = if symmetric { keys.symmetric_id(side) } else { keys.main_id(side) };
        if !dht.0.stage_publication(routes.main.into(), generation) {
            return Err(io::Error::other("room target budget exhausted"));
        }
        if foreground {
            dht.0.promote_publication(routes.main.into(), generation);
        }
        Ok(())
    }

    fn observe(&mut self, event: &RendezvousEvent, now: u64) -> io::Result<()> {
        let (Some(observed), Some(issuer)) = (event.observed, event.address) else {
            return Ok(());
        };
        let issuer = *issuer.ip();
        let (Some(first), Some(first_issuer)) = (self.observed, self.first_issuer) else {
            self.observed = Some(observed);
            self.first_issuer = Some(issuer);
            self.reports.push_back((issuer, observed.port()));
            return Ok(());
        };
        let was_qualified = self.qualified_egress;
        let mut changed = false;
        if observed.ip() == first.ip() {
            if issuer != first_issuer {
                self.qualified_egress = true;
            }
            changed = self.report_port(issuer, observed);
        } else if let Some((candidate, candidate_issuer)) = self.changed_egress.filter(|(candidate, _)| {
            candidate.ip() == observed.ip()
        }) {
            if candidate_issuer != issuer {
                self.observed = Some(candidate);
                self.first_issuer = Some(candidate_issuer);
                self.qualified_egress = true;
                self.symmetric = false;
                self.reports = VecDeque::from([(candidate_issuer, candidate.port())]);
                self.report_port(issuer, observed);
                self.changed_egress = None;
                changed = true;
            }
        } else {
            if first_issuer == issuer {
                self.dht.0.set_own_mapping(None);
            }
            self.changed_egress = Some((observed, issuer));
        }
        if self.qualified_egress && self.advertised {
            let verified = *self.observed.expect("qualified observation").ip();
            if !was_qualified {
                self.replay_lan_words(verified, now);
            } else if verified != *first.ip() {
                self.clear_lan_words();
            }
        }
        if !changed || !self.advertised {
            return Ok(());
        }
        if let Some(rotation) = &mut self.rotation {
            if self.symmetric && rotation.edge.is_some()
                && rotation.grace.as_ref().is_some_and(|grace| grace.edge.is_some())
            {
                Self::stop_lan_publications(&mut self.dht, &self.current, self.side,
                    self.generation, &mut rotation.lan_publications);
            }
            if self.code.is_some() {
                Self::reset_main_route(&mut self.dht, &self.current, &mut self.routes,
                    self.generation, self.symmetric, !rotation.display_ended, self.side)?;
                if let Some(edge) = &mut rotation.edge {
                    Self::reset_main_route(&mut self.dht, &edge.keys, &mut edge.routes,
                        edge.generation, self.symmetric, false, self.side)?;
                }
            }
            for grace in rotation.grace.iter_mut().chain(rotation.inherited_grace.as_deref_mut()) {
                for epoch in std::iter::once(&mut grace.primary).chain(grace.edge.as_mut()) {
                    Self::reset_main_route(&mut self.dht, &epoch.keys, &mut epoch.routes,
                        epoch.generation, self.symmetric, false, self.side)?;
                }
            }
            if let Some(prepared) = &mut rotation.prepared {
                prepared.ack_marked = false;
                let epoch = &mut prepared.epoch;
                Self::reset_main_route(&mut self.dht, &epoch.keys, &mut epoch.routes,
                    epoch.generation, self.symmetric, false, self.side)?;
            }
        } else {
            // Changing mapping class replaces only our publications. Neither
            // search generation can be recycled while its replies are live.
            Self::reset_main_route(&mut self.dht, &self.current, &mut self.routes,
                self.generation, self.symmetric, true, self.side)?;
            if let Some(edge) = &mut self.guest_edge {
                Self::reset_main_route(&mut self.dht, &edge.keys, &mut edge.routes,
                    edge.generation, self.symmetric, false, self.side)?;
            }
        }
        Ok(())
    }

    /// One node's report of our port, at the known public address. True when the router's class changed.
    /// A home router keeps our port until another device at home uses the same one with the same node. That node then
    /// sees another port, and so does everybody we speak to for the first time afterwards, the other player too, while
    /// the nodes from before keep the old one (measured on a home router, 2026-12-31). So the newest first contacts
    /// say where a new peer finds us, and a few different ports do not make the router symmetric. A symmetric one
    /// gives each of them its own port.
    fn report_port(&mut self, issuer: Ipv4Addr, observed: SocketAddrV4) -> bool {
        let report = (issuer, observed.port());
        if !self.reports.contains(&report) {
            self.reports.retain(|(node, _)| *node != issuer);
            if self.reports.len() == PORT_REPORTS { self.reports.pop_front(); }
            self.reports.push_back(report);
        }
        let newest = || self.reports.iter().rev().take(NEWEST_REPORTS).map(|(_, port)| *port);
        let votes = |port| newest().filter(|seen| *seen == port).count();
        // The last of the equals wins, so the newest goes last.
        let port = newest().collect::<Vec<_>>().into_iter().rev().max_by_key(|port| votes(*port))
            .filter(|port| votes(*port) >= if self.symmetric { NEWEST_REPORTS - 1 } else { 2 });
        let (was, known) = (self.symmetric, self.reports.len());
        if let Some(port) = port {
            let mixed = self.reports.iter().any(|(_, seen)| *seen != port);
            let here = SocketAddrV4::new(*observed.ip(), port);
            self.symmetric = false;
            self.observed = Some(here);
            self.first_issuer = self.reports.iter().find(|(_, seen)| *seen == port).map(|(node, _)| *node);
            self.dht.0.set_public_port(mixed.then_some(port));
            self.dht.0.set_own_mapping(Some(here));
        } else if known > 1 {
            self.symmetric |= known > 2;
            self.dht.0.set_public_port(None);
            self.dht.0.set_own_mapping(None);
        }
        was != self.symmetric
    }

    /// Our own record at an earlier port: two nodes saw us there. One node's word alone suppresses nothing.
    fn earlier_own_port(&self, value: SocketAddrV4) -> bool {
        self.observed.is_some_and(|own| own.ip() == value.ip())
            && self.reports.iter().filter(|(_, port)| *port == value.port()).count() > 1
    }

    fn clear_lan_words(&mut self) {
        self.routes.lan_values = None;
        if let Some(grace) = self.rotation.as_mut().and_then(|rotation| rotation.grace.as_mut()) {
            grace.primary.routes.lan_values = None;
        }
    }

    fn replay_lan_words(&mut self, verified: Ipv4Addr, now: u64) {
        let Some(lan) = self.lan else { return; };
        let other = self.other_side();
        let replay = |routes: &mut Routes, keys: &EpochSecret| {
            let words = routes.lan_values.as_mut()?;
            words.keep_verified(verified);
            Some((words.endpoints(verified, lan, keys, other, now), keys.epoch(), keys.room_tag()))
        };
        let current = replay(&mut self.routes, &self.current);
        let grace = self.rotation.as_mut().and_then(|rotation| rotation.grace.as_mut())
            .filter(|grace| now < grace.until)
            .and_then(|grace| replay(&mut grace.primary.routes, &grace.primary.keys));
        for (endpoints, epoch, room_tag) in [current, grace].into_iter().flatten() {
            for endpoint in endpoints.into_iter().flatten() {
                self.progress.peer_record_seen = true;
                self.offer_tagged(endpoint, epoch, room_tag, now);
            }
        }
    }

    /// The other side in this home, as far as its record tells now.
    fn home_endpoints(&self, now: u64) -> [Option<SocketAddrV4>; lan_words::VALUES] {
        let (Some(lan), Some(observed), Some(words)) =
            (self.lan, self.observed.filter(|_| self.qualified_egress), &self.routes.lan_values)
        else { return [None; lan_words::VALUES]; };
        words.endpoints(*observed.ip(), lan, &self.current, self.other_side(), now)
    }

    fn other_side(&self) -> Side {
        match self.side {
            Side::Host => Side::Guest,
            Side::Guest => Side::Host,
        }
    }

    fn offer_values(&mut self, event: RendezvousEvent, now: u64) {
        let other = self.other_side();
        let Some(target) = event.target.map(|id| *id.as_bytes()) else { return; };
        let selected = if event.generation == self.generation {
            Some((&mut self.routes, &self.current))
        } else if let Some(edge) = self.guest_edge.as_mut().filter(|edge| edge.generation == event.generation) {
            Some((&mut edge.routes, &edge.keys))
        } else if let Some(rotation) = &mut self.rotation {
            if let Some(edge) = rotation.edge.as_mut().filter(|edge| edge.generation == event.generation) {
                Some((&mut edge.routes, &edge.keys))
            } else {
                rotation.grace.iter_mut().chain(rotation.inherited_grace.as_deref_mut())
                    .filter(|grace| now < grace.until)
                    .find_map(|grace| {
                        if grace.primary.generation == event.generation {
                            Some((&mut grace.primary.routes, &grace.primary.keys))
                        } else {
                            grace.edge.as_mut().filter(|edge| edge.generation == event.generation)
                                .map(|edge| (&mut edge.routes, &edge.keys))
                        }
                    })
            }
        } else {
            None
        };
        let Some((routes, keys)) = selected else { return; };
        let epoch = keys.epoch();
        let room_tag = keys.room_tag();
        if self.member_admission && self.host.is_none() && target == keys.member_admission_id() {
            // R1316 A: every nominated member of the answer, filtered as before, not only the first. Before the
            // visit they are kept in answer order; a running visit takes them into its rotation until one answers.
            let bound = self.bound();
            let observed = self.observed;
            for value in event.values.into_iter().filter(|&value| {
                value != bound && Some(value) != observed
                    && (public(value) || bound.ip().is_loopback() && value.ip().is_loopback())
            }) {
                if self.room_members.len() < MAX_ROOM_PEERS && !self.room_members.contains(&value) {
                    self.room_members.push(value);
                }
                if let Some(visit) = self.admission_visit.as_mut().filter(|visit| visit.epoch == epoch) {
                    visit.offer(value);
                } else if !self.admission_tried
                    && self.admission_hints.len() < MAX_ROOM_PEERS
                    && !self.admission_hints.contains(&(value, epoch))
                {
                    self.admission_hints.push((value, epoch));
                }
            }
            return;
        }
        let symmetric = target == routes.peer_symmetric;
        if target == routes.peer || symmetric {
            let bound = self.dht.local_addr();
            let loopback = bound.ip().is_loopback();
            let own_mapping = self.dht.0.own_mapping();
            let issuer_mapping = event.observed.or_else(|| {
                let issuer = *event.address?.ip();
                if self.first_issuer == Some(issuer) { self.observed }
                else { self.changed_egress.filter(|(_, source)| *source == issuer).map(|(value, _)| value) }
            });
            let values: Vec<_> = event.values.into_iter().filter(|value| !self.earlier_own_port(*value)).collect();
            for value in values {
                // Exact local tuples are definite echoes. A public report
                // matching the issuer's own observation is ambiguous and
                // cannot suppress this endpoint in any other issuer's reply.
                if value == bound || Some(value) == issuer_mapping || Some(value) == own_mapping {
                    continue;
                }
                if public(value) || (loopback && value.ip().is_loopback()) {
                    if event.generation == self.generation {
                        self.remember_creator_room(event.generation, value);
                    }
                    self.progress.peer_record_seen = true;
                    self.progress.symmetric_peer_seen |= symmetric;
                    self.offer_tagged(value, epoch, room_tag, now);
                    self.dht.0.peer_found();
                    let here = self.observed.is_some_and(|own| own.ip() == value.ip());
                    if here && self.host.is_none() && self.lan.is_some() && !self.symmetric && event.generation == self.generation {
                        self.dht.0.home_first(self.routes.peer_lan, self.generation);
                    }
                }
            }
        } else if let Some(index) = routes.peer_lan.iter().position(|id| *id == target) {
            let Some(lan) = self.lan else { return; };
            let observed = self.observed.map(|address| *address.ip());
            let words = routes.lan_values.get_or_insert_with(Box::default);
            words.remember(index, &event.values, observed, self.qualified_egress, now);
            let found = observed.filter(|_| self.qualified_egress)
                .map(|egress| words.endpoints(egress, lan, keys, other, now));
            for endpoint in found.into_iter().flatten().flatten() {
                self.progress.peer_record_seen = true;
                self.offer_tagged(endpoint, epoch, room_tag, now);
            }
        }
    }

    /// co11: keep the creator's room endpoint from the current generation's record, in the record's
    /// order, up to a pair's candidate count; a new generation replaces the list.
    /// Behind a symmetric NAT this player's own other ports are in the record too: one of them gives its place to
    /// another address when there is none left.
    fn remember_creator_room(&mut self, generation: u64, value: SocketAddrV4) {
        let own = self.observed.map(|own| *own.ip());
        if self.creator_room.as_ref().is_none_or(|(held, _)| *held != generation) {
            self.creator_room = Some((generation, Vec::new()));
        }
        if let Some((_, endpoints)) = &mut self.creator_room {
            let full = endpoints.len() == super::member_control::PAIR_CANDIDATES_MAX;
            if full && own != Some(*value.ip()) && !endpoints.contains(&value) {
                if let Some(mine) = endpoints.iter().position(|held| own == Some(*held.ip())) { endpoints.remove(mine); }
            }
            if endpoints.len() < super::member_control::PAIR_CANDIDATES_MAX && !endpoints.contains(&value) {
                endpoints.push(value);
            }
        }
    }

    /// The creator's endpoint as a volunteer is told it, to open its own router for the creator. Every player of the
    /// room writes the same record: the first one in its order that is no nominated member and not at this player's
    /// own address, when there is such a one.
    pub(super) fn creator_named(&self) -> Option<SocketAddrV4> { self.creator_places().first().copied() }

    /// The room's record of this generation, the creator's address as near to the front as is known: nominated members
    /// and this player's own address come last, otherwise the record's order stays. A player takes the first ones for
    /// its direct tries to the creator; which node answered first must not decide whom it tries.
    fn creator_places(&self) -> Vec<SocketAddrV4> {
        let own = self.observed.map(|own| *own.ip());
        let mut places = self.creator_room.as_ref().filter(|(generation, _)| *generation == self.generation)
            .map_or_else(Vec::new, |(_, endpoints)| endpoints.clone());
        places.sort_by_key(|at| (self.room_members.contains(at), Some(*at.ip()) == own));
        places
    }

    /// co11: hand a carried seat the creator's room endpoints of the room it joined (this generation's).
    pub(super) fn give_creator_room(&self, authenticated: &mut super::Authenticated) {
        authenticated.set_creator_room(&self.creator_places());
    }

    fn permits(&self, endpoint: SocketAddrV4) -> bool {
        endpoint.port() != 0
            && endpoint != self.bound()
            && (public(endpoint)
                || (self.bound().ip().is_loopback() && endpoint.ip().is_loopback())
                || self.lan.is_some_and(|lan| lan.permits(*endpoint.ip())))
    }

    #[cfg(any(test, all(
        feature = "host-test-fixtures",
        debug_assertions,
        any(target_os = "linux", target_os = "macos", target_os = "windows")
    )))]
    pub(crate) fn offer(&mut self, endpoint: SocketAddrV4, epoch: u64, now: u64) {
        let room_tag = if let Some(edge) = self.guest_edge.as_ref()
            .filter(|edge| edge.keys.epoch() == epoch)
        {
            edge.keys.room_tag()
        } else {
            self.current.room_tag()
        };
        self.offer_tagged(endpoint, epoch, room_tag, now);
    }

    fn offer_tagged(
        &mut self, endpoint: SocketAddrV4, epoch: u64, room_tag: super::wire::RoomTag, now: u64,
    ) {
        let route = Route { endpoint, epoch, room_tag, provisional: false };
        if !self.permits(endpoint)
            || self.host.as_ref().is_some_and(|host| host.suppresses_ready(route.ready_hint()))
            || self
                .candidates
                .iter()
                .any(|candidate| candidate.route == route)
        {
            return;
        }
        // One that never had its turn goes before those that did and stayed silent, and before the many addresses of
        // our own that a router with a port for every DHT node leaves in the record.
        let own = self.observed.filter(|_| self.symmetric).map(|own| *own.ip());
        if self.turns.offer(route, now.saturating_add(HINT_TTL_MS), |route| own == Some(*route.endpoint.ip())) {
            self.discovered = true;
        }
    }

    // A tagged Ready can move one unfamiliar route ahead of lookup hints.
    // It does not authenticate the sender or replace a responsive exchange.
    fn promote_guest_ready(
        &mut self, route: Route, now: u64, entropy: &mut impl Entropy,
    ) -> io::Result<bool> {
        if self.ready_turn.is_some() || self.selected.is_some() || self.moved.moved()
            || now >= self.join_deadline()
            || self.candidates.len() < CANDIDATES - usize::from(!self.moved.moved())
        {
            return Ok(false);
        }
        for candidate in self.candidates.iter_mut().rev() {
            if candidate.route.provisional || candidate.ready_retry != ReadyRetry::Unused {
                continue;
            }
            let Some(guest) = candidate.guest.as_mut() else { continue; };
            if let Some((original, hello)) = guest.redirect_retry(route.epoch, now, entropy)
                .map_err(entropy_error)?
            {
                self.ready_turn = Some(ReadyTurn { original, route, hello, sent: false });
                candidate.ready_retry = ReadyRetry::Pending;
                self.observer.push(mark::HELLO_RETRY_ADVANCED, now);
                self.turns.remove(&route);
                self.discovered = true;
                return Ok(true);
            }
        }
        Ok(false)
    }

    fn install_provisional(&mut self, route: Route, guest: Guest, now: u64) {
        self.observer.push(mark::PUNCH_RECEIVED, now);
        if !guest.waiting_for_challenge() {
            self.observer.push(mark::CHALLENGE_RECEIVED, now);
        }
        self.lan_solicit = None;
        self.lan_solicit_available = false;
        self.candidates.push(Candidate {
            route: Route { provisional: true, ..route },
            guest: Some(guest),
            until: 0,
            ready: Retry::starting(0),
            ready_sent: false,
            // Provisional routes have already spent their Hello opportunity.
            ready_retry: ReadyRetry::Used,
        });
    }

    fn keys_for(&self, epoch: u64, window: EpochWindow) -> Option<&EpochSecret> {
        if !window.accepts(epoch) {
            return None;
        }
        if self.current.epoch() == epoch {
            return Some(&self.current);
        }
        self.guest_edge.as_ref().map(|edge| &edge.keys).filter(|keys| keys.epoch() == epoch)
    }

    fn host_invites<'a>(
        rotation: Option<&'a Rotation>, current: &'a EpochSecret, epoch: u64,
        window: EpochWindow, now: u64,
    ) -> [Option<Invite<'a>>; 4] {
        let Some(rotation) = rotation else { return [None; 4]; };
        let Some(deadline) = rotation.display_until else { return [None; 4]; };
        if !window.accepts(epoch) {
            return [None; 4];
        }
        let current = Some(current).filter(|key| key.epoch() == epoch).or_else(|| {
            rotation.edge.as_ref().filter(|edge| edge.keys.epoch() == epoch).map(|edge| &edge.keys)
        }).map(|keys| Invite { keys, serial: rotation.serial, until: rotation.current_invite_until(deadline) })
          .filter(|invite| now < invite.until);
        let alias = |grace: &'a Grace| {
            if now >= grace.until {
                return None;
            }
            Some(&grace.primary.keys).filter(|keys| keys.epoch() == epoch).or_else(|| {
                grace.edge.as_ref().filter(|edge| edge.keys.epoch() == epoch).map(|edge| &edge.keys)
            }).map(|keys| Invite { keys, serial: grace.serial, until: grace.until })
        };
        let previous = rotation.grace.as_ref().and_then(alias);
        let inherited = rotation.inherited_grace.as_deref().and_then(alias);
        if now >= deadline {
            [None, current, previous, inherited]
        } else {
            [current, previous, inherited, None]
        }
    }

    fn incoming(
        &mut self,
        source: SocketAddrV4,
        bytes: &[u8],
        window: EpochWindow,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> io::Result<()> {
        if !self.admission_dispatch_allowed(now) || self.paused || !self.permits(source) {
            return Ok(());
        }
        if bytes.starts_with(b"EDRA") {
            self.receive_admission(source, bytes, window, now, entropy);
            return Ok(());
        }
        if bytes.starts_with(b"EDMC") {
            if let Some(route) = self.selected {
                if let Some(guest) = self.candidates.iter_mut()
                    .find(|candidate| candidate.route == route)
                    .and_then(|candidate| candidate.guest.as_mut())
                {
                    guest.receive_control(source, bytes, now);
                    let admitted = guest.take_admitted();
                    let full = guest.full();
                    self.guest_result(route, admitted, full);
                }
            }
            return Ok(());
        }
        if let Some(previous) = Frame::previous_hint(bytes) {
            self.observe_previous(source, &previous, window, now);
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
            let before = host.duplicate_join_groups();
            let outcome = host.receive_timed(source, bytes, invites, now, entropy, || clock.now());
            if let Some(counts) = host.take_room_full() {
                self.observer.push_room_full(counts);
            }
            if host.duplicate_join_groups() != before {
                self.observer.push(mark::DUPLICATE_JOIN_GROUP, now.max(clock.now()));
            }
            match outcome {
                Ok(Some(reply)) => {
                    if frame.kind == Message::Hello {
                        self.turns.forget(|route| route.endpoint == source);
                        self.observer.push(mark::PUNCH_RECEIVED, now);
                        let after_ready = self.candidates.iter().any(|candidate| {
                            candidate.ready_sent && candidate.route.endpoint == source
                                && candidate.route.epoch == frame.context.epoch
                                && candidate.route.room_tag == frame.body
                        });
                        let step = if after_ready {
                            mark::HELLO_AFTER_READY
                        } else {
                            mark::HELLO_DIRECT
                        };
                        self.observer.hello_received(step, now);
                    }
                    if self.dht.send_raw(source, &reply).is_ok() {
                        let now = now.max(self.clock.now());
                        self.observer.push(mark::PUNCH_SENT, now);
                        if frame.kind == Message::Hello {
                            self.observer.push(mark::CHALLENGE_SENT, now);
                        }
                        if let Some((authenticated, final_reply)) =
                            host.confirm_sent(source, &reply, now)
                        {
                            self.observer.push(mark::CONFIRMED, now);
                            self.handoff = Some(Handoff {
                                authenticated,
                                final_reply: Some(final_reply),
                            });
                        }
                    }
                    if let Some(decision) = host.control_reply(source, &reply) {
                        let _ = self.dht.send_raw(source, decision);
                    }
                    self.update_admission(now);
                }
                Ok(None) | Err(HandshakeError::InvalidProof) => {}
                Err(error) => return Err(entropy_error(error)),
            }
            return Ok(());
        }
        let Some(room_tag) = self.keys_for(frame.context.epoch, window).map(EpochSecret::room_tag)
        else { return Ok(()); };
        if !self.advertised || (matches!(frame.kind, Message::Ready | Message::Challenge)
            && frame.body != room_tag)
        {
            return Ok(());
        }
        let route = Route {
            endpoint: source,
            epoch: frame.context.epoch,
            room_tag,
            provisional: false,
        };
        if frame.kind == Message::Challenge
            && super::wire::capacity(frame.context.host_offer).is_none()
            && (self.grant_required || frame.context.host_offer != super::wire::CAPABILITIES)
        {
            return Ok(());
        }
        if frame.kind == Message::Ready {
            // Whoever sent this has the code: the host spoke, so the guest may.
            self.host_first.order.heard();
            self.observer.push(mark::READY_RECEIVED, now);
            if let Some(candidate) = self.candidates.iter_mut().find(|candidate| candidate.route == route) {
                if candidate.ready_retry == ReadyRetry::Unused
                    && candidate.guest.as_mut().is_some_and(|guest| guest.advance_hello_retry(now))
                {
                    candidate.ready_retry = ReadyRetry::Pending;
                    self.observer.push(mark::HELLO_RETRY_ADVANCED, now);
                }
            } else if !self.promote_guest_ready(route, now, entropy)? {
                // It reached us, so it is the address to try next.
                self.turns.forget(|tried| *tried == route);
                self.offer_tagged(source, route.epoch, room_tag, now);
                self.turns.first(route);
            }
            return Ok(());
        }
        let keys = if self.current.epoch() == route.epoch {
            &self.current
        } else {
            &self.guest_edge.as_ref().expect("checked adjacent epoch").keys
        };
        // Match the sent Hello as well as the endpoint. Another candidate
        // on this port can carry a different nonce (Ready raced a reply).
        // A correlated reply to the borrowed Hello can start a provisional
        // exchange. Correlation alone cannot replace the original flight.
        if frame.kind == Message::Challenge && self.selected.is_none()
            && !self.moved.moved() && self.candidates.len() + self.outside_slot() < CANDIDATES
        {
            let proof = self.ready_turn.as_ref().filter(|turn| turn.sent && turn.route == route)
                .and_then(|turn| ReturnedNonce::borrowed(turn.hello, room_tag, source, &frame).map(|proof| (turn, proof)));
            if let Some((turn, proof)) = proof {
                if !self.candidates.iter().any(|c| c.route == route) {
                    let original = self.candidates.iter().filter_map(|candidate| candidate.guest.as_ref())
                        .find(|guest| guest.matches_hello(turn.original)
                            && guest.waiting_for_challenge() && !guest.expired(now));
                    if let Some(original) = original.filter(|_| self.moved.accept([route.endpoint], proof)) {
                        let guest = original.start_provisional_challenge(source, &frame, keys, now, entropy)
                            .map_err(entropy_error)?;
                        self.turns.remove(&route);
                        self.install_provisional(route, guest, now);
                        return Ok(());
                    }
                }
            }
        }
        let exact = self.candidates.iter().position(|candidate| {
            candidate.route.endpoint == source && candidate.route.epoch == route.epoch
                && candidate.guest.as_ref().is_some_and(|g| g.matches_hello(frame.context))
        });
        if frame.kind == Message::Challenge && exact.is_none() {
            // At most one alternate Challenge per join, sharing the existing
            // candidate cap. No extra previous-slot retry or PAKE admission.
            if !self.moved.moved() && self.candidates.len() + self.outside_slot() < CANDIDATES {
                let lan = self.lan;
                let at_home = |address: SocketAddrV4| lan.is_some_and(|lan| lan.permits(*address.ip()));
                let normal = self.candidates.iter().filter_map(|candidate| candidate.guest.as_ref())
                    .map(|original| (original, false));
                let solicit = self.lan_solicit.as_deref().filter(|_| {
                    source.port() == HOST_LAN_PORT && at_home(source)
                }).map(|original| (original, true));
                for (original, from_solicit) in normal.chain(solicit) {
                    let asked = original.peer();
                    let same_home = from_solicit || source.port() == asked.port() && at_home(asked) && at_home(source);
                    let Some(proof) = original.returned(source, &frame, keys, now, same_home) else { continue; };
                    if !self.moved.accept([asked], proof) { continue; }
                    let guest = if from_solicit {
                        original.redirect_solicit(source, &frame, keys, now, entropy)
                    } else {
                        original.start_provisional_challenge(source, &frame, keys, now, entropy)
                    }.map_err(entropy_error)?;
                    self.install_provisional(route, guest, now);
                    if from_solicit {
                        self.observer.push(mark::LAN_SOLICIT_CHALLENGE, now);
                    }
                    break;
                }
            }
            return Ok(());
        }
        // Only the selected exchange sent a GuestConfirm. A same-IP
        // alternate source may prove that exact exchange once.
        let index = if frame.kind == Message::HostConfirm {
            self.candidates.iter().position(|candidate| Some(candidate.route) == self.selected)
        } else {
            exact
        };
        let Some(candidate) = index.and_then(|index| self.candidates.get_mut(index)) else {
            return Ok(());
        };
        let selected_route = candidate.route;
        let Some(guest) = candidate.guest.as_mut() else {
            return Ok(());
        };
        let awaiting = guest.waiting_for_challenge();
        if awaiting && selected_route.provisional && !guest.sent_any() {
            return Ok(());
        }
        match guest.receive(source, bytes, keys, now, entropy) {
            Ok(()) => {}
            Err(HandshakeError::InvalidProof) => return Ok(()),
            Err(error) => return Err(entropy_error(error)),
        }
        if awaiting && !guest.waiting_for_challenge() && !guest.finished() {
            self.lan_solicit = None;
            self.lan_solicit_available = false;
            self.observer.push(mark::PUNCH_RECEIVED, now);
            self.observer.push(mark::CHALLENGE_RECEIVED, now);
        }
        let admitted = guest.take_admitted();
        let full = guest.full();
        self.guest_result(selected_route, admitted, full);
        Ok(())
    }

    fn observe_previous(&mut self, source: SocketAddrV4, frame: &Frame<'_>, window: EpochWindow, now: u64) {
        if !self.advertised {
            return;
        }
        if let Some(host) = &mut self.host {
            let invites = Self::host_invites(
                self.rotation.as_deref(), &self.current, frame.context.epoch, window, now,
            );
            if frame.kind == Message::Hello && invites.iter().flatten().any(|invite| {
                now < invite.until && invite.keys.room_tag() == frame.body
            }) && host.take_hello_credit(now) {
                self.incompatible_frames = self.incompatible_frames.saturating_add(1);
                let _ = self.dht.send_raw(source, &super::wire::previous_update(frame));
            }
        } else if frame.kind == Message::Ready && self.keys_for(frame.context.epoch, window)
            .is_some_and(|keys| keys.room_tag() == frame.body)
            && (self.lan.is_some_and(|lan| lan.permits(*source.ip()))
                || self.candidates.iter().any(|candidate| {
                    candidate.route.endpoint == source && candidate.route.epoch == frame.context.epoch
                })
                || self.turns.line().iter().any(|(route, expiry)| {
                    route.endpoint == source && route.epoch == frame.context.epoch && now < *expiry
                }))
        {
            // Advisory only. A real v5 response can still complete this join.
            self.incompatible_frames = self.incompatible_frames.saturating_add(1);
        }
    }

    fn guest_result(&mut self, route: Route, admitted: Option<Authenticated>, full: bool) {
        if self.selected != Some(route) || self.sample() >= self.join_deadline() {
            return;
        }
        if let Some(authenticated) = admitted {
            if self.grant_required && authenticated.grant().is_none() {
                return;
            }
            self.observer.push(mark::CONFIRMED, self.monotonic);
            self.handoff = Some(Handoff { authenticated, final_reply: None });
            self.retire();
        } else if full {
            self.guest_full = true;
            self.retire();
        }
    }

    fn send_probes(
        &mut self,
        window: EpochWindow,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> io::Result<()> {
        self.open_own_router(now, entropy)?;
        let optional_offer = self.optional_offer();
        let current = self.current.epoch();
        let adjacent = self.guest_edge.as_ref().map(|edge| &edge.keys);
        let rotation = self.rotation.as_deref();
        let root = &self.current;
        let guest_keys = |route: Route| {
            [Some(root), adjacent].into_iter().flatten()
                .find(|keys| keys.epoch() == route.epoch && keys.room_tag() == route.room_tag)
        };
        let accepts = |route: Route| {
            if self.host.is_some() {
                rotation.is_some_and(|rotation| {
                    rotation.display_until.is_none()
                        && window.accepts(route.epoch)
                        && route.epoch == current
                        && route.room_tag == root.room_tag()
                        || Self::host_invites(Some(rotation), root, route.epoch, window, now)
                            .into_iter().flatten().any(|invite| invite.keys.room_tag() == route.room_tag)
                })
            } else {
                window.accepts(route.epoch) && guest_keys(route).is_some()
            }
        };
        if self.host.is_none() && now < self.join_deadline() {
            // Prefer the selected exchange when its confirmation timed out.
            // While the host refreshes, even the real current-slot Hello can
            // be silent. Probe the previous slot fairly for those routes too.
            for candidate in &mut self.candidates {
                let Some(guest) = candidate.guest.as_ref() else { continue; };
                let route = candidate.route;
                if candidate.route.provisional || !guest.expired(now) || !accepts(route)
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
                let keys = guest_keys(route).expect("eligible guest route");
                let retry = Guest::for_attempt(route.endpoint, keys, PREVIOUS, now, self.join_group, entropy, optional_offer)
                    .map_err(entropy_error)?;
                self.previous_trials[index] = Some(route);
                if self.selected == Some(route) {
                    self.selected = None;
                }
                candidate.guest = Some(retry);
                if candidate.ready_retry == ReadyRetry::Pending {
                    candidate.ready_retry = ReadyRetry::Used;
                }
            }
        }
        let turns = &mut self.turns;
        self.candidates.retain(|candidate| {
            let live = if let Some(guest) = &candidate.guest {
                !guest.expired(now)
            } else {
                !candidate.ready.spent(&READYS) && now < candidate.until
            };
            if !live { turns.silent(candidate.route); }
            live && accepts(candidate.route)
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
        self.turns.retain(|route, expiry| now < expiry && accepts(*route));
        // Reserve one of four active guest slots for one correlated
        // Challenge from a changed endpoint. Never evict a live exchange or
        // restart a Hello budget to admit it. Hosts keep all four slots.
        let outside_slot = self.outside_slot();
        let limit = CANDIDATES - usize::from(self.host.is_none() && !self.moved.moved() && outside_slot == 0)
            - outside_slot
            - usize::from(self.admission_visit.is_some());
        // While the host goes first a public address takes no place, and none from an address at home.
        let host_first = self.host_first.order.waits(now, self.symmetric);
        let may_go = self.turns.line().iter().filter(|(route, _)| !host_first || route.endpoint.ip().is_private()).count();
        let mut demand = may_go.min(limit)
            .saturating_sub(limit.saturating_sub(self.candidates.len()));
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
        // More addresses than places: those that had a turn and did not answer make room. The lookups name them again,
        // so every address keeps its turns, at the packet rate of the places.
        let mut waiting = may_go.saturating_sub(limit.saturating_sub(self.candidates.len()));
        if self.host.is_some() {
            // The host keeps them until the next Ready may go out, so that a new address takes that one.
            waiting = waiting.min(self.ready_slots.iter().filter(|slot| now >= **slot).count());
        }
        let (selected, turns) = (self.selected, &mut self.turns);
        self.candidates.retain(|candidate| {
            let silent = match &candidate.guest {
                None => candidate.ready.sends() != 0,
                Some(guest) => !candidate.route.provisional && selected != Some(candidate.route)
                    && candidate.ready_retry != ReadyRetry::Pending && guest.hello_unanswered_for(now, HELLO_TURN_MS),
            };
            if waiting == 0 || !silent { return true; }
            waiting -= 1;
            turns.silent(candidate.route);
            false
        });
        if self.symmetric && self.host.is_none() {
            let (turns, selected) = (&mut self.turns, self.selected);
            self.candidates.retain_mut(|candidate| {
                let route = candidate.route;
                let over = !route.provisional && !route.endpoint.ip().is_private() && selected != Some(route)
                    && candidate.ready_retry != ReadyRetry::Pending
                    && candidate.guest.as_mut().is_some_and(|guest| guest.steady_turn_over(now));
                // The next turn begins at once, behind the addresses that wait for theirs.
                if over { turns.again(route, now.saturating_add(HINT_TTL_MS)); }
                !over
            });
        }
        while self.candidates.len() < limit {
            let Some((route, expiry)) = self.turns.take(|route| !host_first || route.endpoint.ip().is_private())
            else {
                break;
            };
            if now >= expiry || !accepts(route) {
                continue;
            }
            let guest = if self.host.is_none() {
                let keys = guest_keys(route).expect("eligible guest route");
                Some(Guest::for_attempt(route.endpoint, keys, CURRENT, now, self.join_group, entropy, optional_offer)
                    .map_err(entropy_error)?)
            } else {
                None
            };
            self.candidates.push(Candidate::new(route, guest, now));
        }
        if self.host.is_some() {
            self.send_ready(now);
            if let Some(lan) = self.lan.filter(|lan| lan.broadcast && window.accepts(current) && now >= self.next_lan_ready) {
                self.next_lan_ready = now.saturating_add(READY_MS);
                let hint = Context::fresh(current, [0; 16]).packet(Message::Ready, &self.current.room_tag());
                // Different LAN backends deliver different broadcast scopes.
                // Keep the legacy limited send and independently try the subnet.
                for destination in [Ipv4Addr::BROADCAST, lan.broadcast()] {
                    let _ = self.dht.send_raw(SocketAddrV4::new(destination, GUEST_LAN_PORT), &hint);
                }
            }
        } else {
            self.send_lan_solicit(window, now, entropy)?;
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
                if candidate.ready_retry == ReadyRetry::Unused && guest.reserve_last_hello(now) {
                    continue;
                }
                let hello = guest.waiting_for_challenge();
                let advanced = hello && candidate.ready_retry == ReadyRetry::Pending;
                let endpoint = candidate.route.endpoint;
                let turn = self.ready_turn.as_mut().filter(|turn| {
                    advanced && !turn.sent && !self.moved.moved()
                        && guest.matches_hello(turn.original)
                        && window.accepts(turn.route.epoch) && self.selected.is_none()
                });
                match guest.transmit(now, |packet| {
                    if let Some(turn) = turn {
                        let hello = turn.hello.packet(Message::Hello, &turn.route.room_tag);
                        let result = self.dht.send_raw(turn.route.endpoint, &hello);
                        turn.sent = result.is_ok();
                        result
                    } else {
                        self.dht.send_raw(endpoint, packet)
                    }
                }) {
                    Some(ProbeSend::Sent) => {
                        let sent = self.clock.now();
                        self.observer.push(mark::PUNCH_SENT, sent);
                        if hello {
                            self.observer.push(mark::HELLO_SENT, sent);
                        }
                        if advanced {
                            candidate.ready_retry = ReadyRetry::Used;
                            self.observer.push(mark::HELLO_RETRY_SENT, sent);
                        }
                    }
                    Some(ProbeSend::Deferred) if advanced => {
                        self.observer.push(mark::HELLO_RETRY_DEFERRED, now);
                    }
                    Some(ProbeSend::Refused) if advanced => {
                        candidate.ready_retry = ReadyRetry::Used;
                        self.observer.push(mark::HELLO_RETRY_REFUSED, now);
                    }
                    _ => {}
                }
            }
            self.send_member_admission(window, now, entropy)?;
            self.outside_probe(now, window, entropy)?;
        }
        Ok(())
    }

    #[inline(never)]
    fn send_lan_solicit(
        &mut self,
        window: EpochWindow,
        now: u64,
        entropy: &mut impl Entropy,
    ) -> io::Result<()> {
        if self.moved.moved() || self.selected.is_some() || self.lan_solicit.as_ref()
            .is_some_and(|guest| guest.expired(now) || !window.accepts(guest.epoch()))
        {
            self.lan_solicit = None;
        }
        if self.moved.moved() || self.selected.is_some() {
            return Ok(());
        }
        let epoch = self.current.epoch();
        let Some(lan) = self.lan.filter(|lan| lan.broadcast && window.accepts(epoch)) else { return Ok(()); };
        let destination = SocketAddrV4::new(lan.broadcast(), HOST_LAN_PORT);
        if self.lan_solicit_available {
            self.lan_solicit_available = false;
            self.lan_solicit = Some(Box::new(Guest::for_attempt(destination, &self.current, CURRENT, now, self.join_group, entropy, self.optional_offer())
                .map_err(entropy_error)?));
        }
        let Some(guest) = self.lan_solicit.as_mut() else {
            return Ok(());
        };
        // Use the reserved fourth slot until a Challenge is accepted. The
        // ordinary three candidates keep their own Hello schedules.
        if guest.reserve_last_hello(now) {
            return Ok(());
        }
        match guest.transmit(now, |packet| self.dht.send_raw(destination, packet)) {
            Some(ProbeSend::Sent) => {
                let sent = self.clock.now();
                self.observer.push(mark::PUNCH_SENT, sent);
                self.observer.push(mark::HELLO_SENT, sent);
                self.observer.push(mark::LAN_SOLICIT_SENT, sent);
            }
            Some(ProbeSend::Refused) => {
                self.observer.push(mark::LAN_SOLICIT_REFUSED, self.clock.now());
            }
            _ => {}
        }
        Ok(())
    }

    fn send_ready(&mut self, now: u64) {
        // One turn per available room slot, with fresh routes ahead of
        // recovery sends. Each slot is spent for the whole rolling interval.
        for first_send in [true, false] {
            let candidates = self.candidates.iter_mut().filter(|candidate| {
                (candidate.ready.sends() == 0) == first_send && candidate.ready.due(&READYS, now)
            });
            for candidate in candidates {
                let Some(slot) = self.ready_slots.iter_mut().find(|slot| now >= **slot) else {
                    return;
                };
                *slot = now.saturating_add(READY_MS);
                candidate.ready.sent(&READYS, now);
                let hint = Context::fresh(candidate.route.epoch, [0; 16])
                    .packet(Message::Ready, &candidate.route.room_tag);
                if self.dht.send_raw(candidate.route.endpoint, &hint).is_ok() {
                    candidate.ready_sent = true;
                    let sent = self.clock.now();
                    self.observer.push(mark::PUNCH_SENT, sent);
                    self.observer.push(mark::READY_SENT, sent);
                }
            }
        }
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
    use std::net::{SocketAddr, UdpSocket};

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
    fn elected_successor_keeps_the_room_routes_and_original_invite_windows() {
        // The lease runs for four seconds, and the keys of two codes are derived while it does.
        let _still = crate::secure::clock::StillTime::new();
        use super::super::authority::{AuthorityRoster, LeaseAttempt, Voter};
        use super::super::migration::{MemberRoute, MigrationInvite, MigrationState};
        use super::super::pair_session::PairSession;
        use super::super::pairs::PairIdentity;

        let room = [1; 16];
        let mut first = Voter::new(room, [2; 16], &mut random).unwrap();
        let mut second = Voter::new(room, [3; 16], &mut |out: &mut [u8]| {
            out.fill(0x29);
            Ok(())
        }).unwrap();
        let voters = AuthorityRoster::new(room, 3, &[first.identity(), second.identity()]).unwrap();
        assert!(first.register(&voters) && second.register(&voters));
        let attempt = LeaseAttempt::begin(&voters, &second, 5, 1, 0, &mut random).unwrap();
        let request = attempt.request();
        let ballots = [
            first.vote(&voters, request, 1).unwrap(),
            second.vote(&voters, request, 1).unwrap(),
        ];
        let lease = attempt.finish(&voters, &ballots, 2).unwrap();
        let wall = 38_000_000;
        let mut members = [None; 8];
        members[0] = Some(MemberRoute { member: [2; 16], virtual_ip: Ipv4Addr::new(10, 0, 0, 2) });
        members[1] = Some(MemberRoute { member: [3; 16], virtual_ip: Ipv4Addr::new(10, 0, 0, 3) });
        let snapshot_owner = std::sync::Arc::new(());
        let snapshot = || {
            let mut state = MigrationState::new((room, 4, 3), 4, Some(MigrationInvite {
            deadline_ms: wall + 45_000,
            display_until_ms: wall + 30_000,
            current: RoomCode::parse([b'1'; 8]).unwrap(),
            previous: Some((RoomCode::parse([b'2'; 8]).unwrap(), wall + 15_000)),
        }), members).unwrap();
            state.bind_cohort(voters.fingerprint(), std::sync::Arc::downgrade(&snapshot_owner));
            state
        };
        let a_socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let dht = Rendezvous(crate::room::Room::new(bind, &[], false).unwrap());
        let endpoint = socket_addr(&a_socket);
        let live = std::sync::Arc::new(());
        let identity = PairIdentity {
            room, pair: [9; 16], coordinator_generation: 4, roster_generation: 2,
            members: [[2; 16], [3; 16]],
        };
        let mut member_pair = PairSession::new(identity, [2; 16], &[0x9a; 32], [1; 16], 40,
            40, std::sync::Arc::downgrade(&live)).unwrap();
        let mut successor_pair = PairSession::new(identity, [3; 16], &[0x9a; 32], [2; 16], 40,
            40, std::sync::Arc::downgrade(&live)).unwrap();
        assert!(snapshot().follow(&mut first, &voters, (request, &ballots), &mut member_pair, 2).is_none());
        let successor_endpoint = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 19);
        let probe = member_pair.probe(6).unwrap();
        let answer = successor_pair.receive_probe(endpoint, &probe, 7).unwrap().reply.unwrap();
        let confirm = member_pair.receive_probe(successor_endpoint, &answer, 8).unwrap().reply.unwrap();
        let confirmed = successor_pair.receive_probe(endpoint, &confirm, 9).unwrap().reply.unwrap();
        assert_eq!(member_pair.receive_probe(successor_endpoint, &confirmed, 10).unwrap().established, Some(successor_endpoint));
        let mut follower = snapshot().follow(&mut first, &voters, (request, &ballots), &mut member_pair, 10).unwrap();
        assert!(snapshot().follow(&mut first, &voters, (request, &ballots), &mut member_pair, 10).is_none());
        let next = snapshot().authorize(lease, &voters, [3; 16], 5, (10, wall),
            &[successor_pair.successor_route().unwrap()]).unwrap();
        let result = SecureRendezvous::new_successor(dht, next, None, (10, wall), &mut random).unwrap();
        let mut driver = result.driver;
        let host = driver.host.as_ref().unwrap();
        assert_eq!(host.room_id(), room);
        assert_eq!(host.coordinator_generation(), 5);
        assert_eq!(host.admission_deadline(), 45_010);
        let mut seats = result.seats.into_iter().flatten();
        let mut member = seats.next().unwrap();
        assert!(seats.next().is_none());
        assert_eq!(member.route.endpoint, endpoint);
        assert!(driver.seat_live(member.seat, 3));
        let rotation = driver.rotation.as_ref().unwrap();
        assert_eq!(rotation.display_until, Some(30_010));
        assert_eq!(rotation.grace.as_ref().unwrap().until, 15_010);
        let mut ids = [[0; 16]; 8];
        ids[0] = [2; 16];
        ids[1] = [3; 16];
        let roster = super::super::member_control::Roster::new(3, [3; 16], ids).unwrap();
        use super::super::member_control::MemberSide;
        let grant = member.route.control.grant();
        let mut wrong = successor_pair.successor_route().unwrap()
            .member_control(&[0; 32], grant, MemberSide::Member);
        let mut output = [0; 200];
        let len = member.route.control.seal_roster(roster, &mut output).unwrap();
        assert!(wrong.open_roster(&output[..len]).is_none());
        assert_eq!(follower.open_roster(&output[..len]).unwrap().members(), roster.members());
        assert!(follower.open_roster(&output[..len]).is_none());
        use super::super::authority_control::{Message, SUCCESSOR_ATTACHED};
        let mut attached = [0; 40];
        let len = Message::encode(SUCCESSOR_ATTACHED, &request.digest(), &mut attached).unwrap();
        let sealed = follower.seal_authority_message(&attached[..len], &mut output).unwrap();
        let mut opened = [0; 40];
        assert_eq!(member.route.control.open_authority_message(&output[..sealed], &mut opened), Some(len));
        assert_eq!(opened, attached);
        assert!(member.route.control.open_authority_message(&output[..sealed], &mut opened).is_none());
        let sampled = driver.sample();
        assert!(driver.migration_snapshot(&roster, members, wall, sampled).is_some());
        assert!(driver.pause_admission(sampled).is_some());
        let paused_wire = driver.migration_snapshot(&roster, members, wall, sampled).unwrap().encode();
        assert_eq!(paused_wire[40..80], [0; 40]);
        assert!(!driver.retire_coordinator(4, sampled));
        assert!(driver.retire_coordinator(5, sampled));
        assert!(driver.retire_coordinator(5, sampled));
        assert!(!driver.authority_allows(sampled));
        assert!(driver.seat_live(member.seat, sampled));
        driver.tick(wall / 1_000 + 4, 4_000, &mut random).unwrap();
        assert!(matches!(driver.code_display(), CodeDisplay::Inactive));
        assert_eq!(driver.occupancy(4_000).unwrap().members, 2);
        assert!(!driver.attached(member.seat, 4_000));
        assert!(driver.release(member.seat));
        let remaining = AuthorityRoster::new(room, 4, &[second.identity()]).unwrap();
        assert_eq!(driver.host.as_ref().unwrap().cohort(), Some(remaining.fingerprint()));
        assert!(!driver.authority_allows(4_001));

        let dht = Rendezvous(crate::room::Room::new(bind, &[], false).unwrap());
        let attempt = LeaseAttempt::begin(&voters, &second, 5, 2, 11, &mut random).unwrap();
        let (a, b) = (
            first.vote(&voters, attempt.request(), 12).unwrap(),
            second.vote(&voters, attempt.request(), 12).unwrap(),
        );
        let dormant_lease = attempt.finish(&voters, &[a, b], 13).unwrap();
        assert!(dormant_lease.bound_to([3; 16], 3));
        assert!(!dormant_lease.bound_to([2; 16], 3));
        assert!(!dormant_lease.bound_to([3; 16], 4));
        let mut paused = MigrationState::new((room, 4, 3), 4, None, members).unwrap();
        paused.bind_cohort(voters.fingerprint(), std::sync::Arc::downgrade(&snapshot_owner));
        let mut orphan = Voter::new(room, [3; 16], &mut random).unwrap();
        let singleton = AuthorityRoster::new(room, 4, &[orphan.identity()]).unwrap();
        assert!(orphan.register(&singleton));
        let solo = LeaseAttempt::begin(&singleton, &orphan, 6, 1, 11, &mut random).unwrap();
        let vote = orphan.vote(&singleton, solo.request(), 12).unwrap();
        let forged = solo.finish(&singleton, &[vote], 13).unwrap();
        assert!(paused.authorize(forged, &singleton, [3; 16], 6, (13, wall), &[]).is_none());
        let next = paused.authorize(dormant_lease, &voters, [3; 16], 5, (13, wall),
            &[successor_pair.successor_route().unwrap()]).unwrap();
        let mut dormant = SecureRendezvous::new_successor(dht, next, None, (13, wall), &mut random)
            .unwrap().driver;
        assert_eq!(dormant.occupancy(13).unwrap().members, 2);
        assert_eq!(dormant.availability(13), Availability::Expired);
        assert!(matches!(dormant.code_display(), CodeDisplay::Inactive));
        assert!(!dormant.advertised);
        assert!(dormant.workspace.is_none() && dormant.code.is_none());
    }

    #[test]
    fn previous_revision_hint_is_room_bound_and_never_admits() {
        let wall = 37_800;
        let window = EpochWindow::at(wall);
        let mut host = setup(Side::Host, wall);
        host.rotation.as_mut().unwrap().display_until = Some(10_000);
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        receiver.set_nonblocking(true).unwrap();
        let source = socket_addr(&receiver);
        let mut old_context = Context::fresh(window.current, [5; 16]);
        old_context.guest_offer = 0;
        let mut hello = old_context.packet(Message::Hello, &[0; 16]);
        hello[4] = 4;
        host.incoming(source, &hello, window, 0, &mut random).unwrap();
        assert_eq!(host.incompatible_frames(), 0);
        assert_eq!(receiver.recv(&mut [0; PACKET_LEN]).unwrap_err().kind(), io::ErrorKind::WouldBlock);

        hello[71..87].copy_from_slice(&host.current.room_tag());
        host.incoming(source, &hello, window, 0, &mut random).unwrap();
        let marker = packet(&receiver);
        assert_eq!(&marker[..6], b"EDP3\x03\x02");
        assert_eq!(&marker[6..30], &hello[6..30]);
        assert!(marker[30..].iter().all(|&byte| byte == 0));
        assert_eq!(host.incompatible_frames(), 1);
        assert!(host.take_handoff().is_none());
        assert!(host.next_attachment().is_none());

        let mut guest = setup(Side::Guest, wall);
        let mut ready = old_context.packet(Message::Ready, &guest.current.room_tag());
        ready[4] = 4;
        guest.incoming(source, &ready, window, 0, &mut random).unwrap();
        assert_eq!(guest.incompatible_frames(), 0);
        guest.offer(source, window.current, 0);
        guest.incoming(source, &ready, window, 0, &mut random).unwrap();
        assert_eq!(guest.incompatible_frames(), 1);
        assert_eq!(guest.availability(0), Availability::Open);
        assert!(guest.take_handoff().is_none());
    }

    #[test]
    fn duplicate_join_group_is_counted_only_after_confirmation() {
        let time = 37_800;
        let window = EpochWindow::at(time);
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        for committed in [false, true] {
            let dht = Rendezvous(crate::room::Room::new(bind, &[], false).unwrap());
            let code = RoomCode::parse([b'1'; 8]).unwrap();
            let mut room = SecureRendezvous::new_host(dht, 4, code, None, time, 0, &mut random).unwrap();
            room.clock.fixed = Some(0);
            room.dht.0.fixture_ack(room.routes.main.into(), room.generation);
            room.tick(time, 0, &mut random).unwrap();
            let host_route = room.bound();
            // The first eight bytes identify the Join. Distinct suffixes
            // establish distinct PAKE exchanges using that same Join group.
            for (route, authenticated) in [(1, true), (2, false), (3, true)] {
                let socket = UdpSocket::bind(bind).unwrap();
                socket.set_read_timeout(Some(std::time::Duration::from_secs(1))).unwrap();
                let peer = socket_addr(&socket);
                let mut route_entropy = |out: &mut [u8]| {
                    out[..8].fill(7);
                    out[8..].fill(route);
                    Ok(())
                };
                let mut guest = Guest::new(host_route, &room.current, 0, &mut route_entropy).unwrap();
                for _ in 0..2 {
                    let sent = *guest.outbound(0).unwrap();
                    room.incoming(peer, &sent, window, 0, &mut random).unwrap();
                    guest.receive(host_route, &packet(&socket), &room.current, 0, &mut random).unwrap();
                }
                let mut proof = *guest.outbound(0).unwrap();
                guest.note_sent();
                if !authenticated {
                    proof[71] ^= 1;
                }
                room.incoming(peer, &proof, window, 0, &mut random).unwrap();
                if route == 1 {
                    guest.receive(host_route, &packet(&socket), &room.current, 0, &mut random).unwrap();
                    let mut grant = [0; 256];
                    let size = socket.recv(&mut grant).unwrap();
                    guest.receive(host_route, &grant[..size], &room.current, 0, &mut random).unwrap();
                    let session = guest.take_admitted().unwrap();
                    if committed {
                        let attachment = room.next_attachment().unwrap();
                        let challenge = [8; 16];
                        let fields = b"fixture join";
                        let response = session.attach_proof(&challenge, fields).unwrap();
                        assert!(room.verify_attach(attachment.seat, peer, 0, &challenge, fields, &response));
                        assert!(room.attached(attachment.seat, 0));
                    }
                } else {
                    socket.set_read_timeout(None).unwrap();
                    socket.set_nonblocking(true).unwrap();
                    let mut buf = [0; 256];
                    assert_eq!(socket.recv(&mut buf).unwrap_err().kind(), io::ErrorKind::WouldBlock);
                    // The consumed exchange cannot add another mark on replay.
                    room.incoming(peer, &proof, window, 0, &mut random).unwrap();
                }
                let count = std::iter::from_fn(|| room.next_mark())
                    .filter(|mark| mark.step == mark::DUPLICATE_JOIN_GROUP)
                    .count();
                assert_eq!(count, usize::from(route == 3));
                assert_eq!(room.host.as_ref().unwrap().duplicate_join_groups(), u32::from(route == 3));
            }
            let occupancy = room.occupancy(0).unwrap();
            assert_eq!(occupancy.members, if committed { 2 } else { 1 });
            assert_eq!(occupancy.attaching, u8::from(!committed));
            assert_eq!(occupancy.reserved, 0);
        }
    }

    #[test]
    fn mutual_confirmation_completes_through_udp_demux() {
        let time = 37_800;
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
        let time = 37_800;
        let epoch = EpochWindow::at(time).current;
        for (promote, count) in [(true, 3), (false, 3), (true, 4), (false, 4)] {
            let mut host = setup(Side::Host, time);
            host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
            host.tick(time, 0, &mut random).unwrap();
            host.tick(time + (DISPLAY_MS - PREVIEW_MS) / 1_000, DISPLAY_MS - PREVIEW_MS, &mut random).unwrap();
            if promote {
                let preview = host.rotation.as_ref().unwrap().prepared.as_ref().unwrap();
                host.dht.0.fixture_ack(preview.epoch.routes.main.into(), preview.epoch.generation);
            }
            host.tick(time + DISPLAY_MS / 1_000, DISPLAY_MS, &mut random).unwrap();
            let mut guest = setup(Side::Guest, time + DISPLAY_MS / 1_000);
            let silent: Vec<_> = (0..count).map(|_| {
                UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap()
            }).collect();
            for socket in &silent {
                guest.offer(socket_addr(socket), epoch, 0);
            }
            guest.tick(time + DISPLAY_MS / 1_000, 0, &mut random).unwrap();
            let live = host.bound();
            guest.offer(live, epoch, 4_900);
            assert!(guest.turns.line().iter().any(|(r, _)| r.endpoint == live));
            guest.tick(time + DISPLAY_MS / 1_000 + 4, 4_900, &mut random).unwrap();
            // The stale probes expire before the live challenge arrives.
            guest.tick(time + DISPLAY_MS / 1_000 + 5, 5_001, &mut random).unwrap();
            assert!(guest.candidates.iter().any(|c| c.route.endpoint == live));
            // Only three ordinary slots. Fresh queued routes, including
            // the live peer, displace unsent silent retries, never refunding
            // a sent trial. One slot is still available for changed ports.
            assert_eq!(guest.previous_trials[1..].iter().flatten().count(), 5 - count);
            assert_eq!(guest.candidates.len(), CANDIDATES - 1);
            assert!(guest.previous_trials[0].is_none());
            for now in (5_002..11_950).step_by(50) {
                let wall = time + DISPLAY_MS / 1_000 + now / 1_000;
                host.tick(wall, DISPLAY_MS + now, &mut random).unwrap();
                guest.tick(wall, now, &mut random).unwrap();
                if guest.progress().handoff_ready {
                    break;
                }
            }
            let tried: Vec<_> = guest.previous_trials.iter().flatten().collect();
            // A labelled CURRENT Hello now identifies the live grace invite
            // immediately, both before and after the preview is promoted.
            assert!(!tried.iter().any(|r| r.endpoint == live));
            assert!(guest.previous_trials[0].is_none());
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
        host.tick(time + (DISPLAY_MS - PREVIEW_MS) / 1_000, DISPLAY_MS - PREVIEW_MS, &mut random).unwrap();
        let preview = host.rotation.as_ref().unwrap().prepared.as_ref().unwrap();
        assert_eq!(preview.epoch.keys.epoch(), 11);
        host.dht.0.fixture_ack(preview.epoch.routes.main.into(), preview.epoch.generation);
        host.tick(time + DISPLAY_MS / 1_000, DISPLAY_MS, &mut random).unwrap();
        let window = EpochWindow::at(time + DISPLAY_MS / 1_000 + 1);
        let rotation = host.rotation.as_deref();
        for epoch in [10, 11] {
            let rules = SecureRendezvous::host_invites(rotation, &host.current, epoch, window, DISPLAY_MS + 1_000);
            assert!(rules[1].is_some(), "both old-code publications are eligible during grace");
        }
        let window = EpochWindow::at(time + (DISPLAY_MS + GRACE_MS) / 1_000);
        assert!(SecureRendezvous::host_invites(rotation, &host.current, 10, window, DISPLAY_MS + GRACE_MS)
            .into_iter().all(|invite| invite.is_none()));
    }

    #[test]
    fn room_open_before_the_hour_keeps_rotating_and_serving_invites_beyond_overlap() {
        let time = 39_595;
        let mut host = setup(Side::Host, time);
        host.lan = LanConfig::new(
            Ipv4Addr::new(192, 168, 1, 11),
            Ipv4Addr::new(255, 255, 255, 0),
        );
        let mut sample = 0_u32;
        let mut entropy = |bytes: &mut [u8]| {
            sample += 1;
            let pattern = sample.to_le_bytes();
            for (byte, value) in bytes.iter_mut().zip(pattern.iter().cycle()) {
                *byte = *value;
            }
            Ok(())
        };
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(time, 0, &mut entropy).unwrap();
        let initial = *host.code.as_ref().unwrap().as_bytes();
        host.tick(time + 6, 6_000, &mut entropy).unwrap();
        assert!(*host.code.as_ref().unwrap().as_bytes() == initial);
        let window = EpochWindow::at(time + 6);
        let rotation = host.rotation.as_deref();
        for epoch in [10, 11] {
            assert!(SecureRendezvous::host_invites(rotation, &host.current, epoch, window, 6_000)
                [0].is_some());
        }
        assert!(rotation.unwrap().lan_words);

        let display_seconds = DISPLAY_MS / 1_000;
        for elapsed in (0..=2 * display_seconds).step_by(display_seconds as usize) {
            let due = elapsed + (DISPLAY_MS - PREVIEW_MS) / 1_000;
            host.activity(due * 1_000);
            host.tick(time + due, due * 1_000, &mut entropy).unwrap();
            let next = host.rotation.as_ref().unwrap().prepared.as_ref().unwrap();
            host.dht.0.fixture_ack(next.epoch.routes.main.into(), next.epoch.generation);
            let rotated = elapsed + display_seconds;
            host.tick(time + rotated, rotated * 1_000, &mut entropy).unwrap();
            let resumed = rotated + 1;
            host.tick(time + resumed, resumed * 1_000, &mut entropy).unwrap();
            assert!(matches!(host.code_display(), CodeDisplay::Current { .. }));
            assert!(host.rotation.as_ref().unwrap().lan_words);
        }
        let rotation = host.rotation.as_deref();
        let window = EpochWindow::at(time + 3 * display_seconds + 1);
        assert_eq!(window.adjacent, None);
        assert!(rotation.unwrap().edge.is_none());
        assert_eq!(host.current.epoch(), 11);
        assert!(SecureRendezvous::host_invites(rotation, &host.current, 11, window, 3 * DISPLAY_MS + 1_000)[0].is_some());
        assert!(SecureRendezvous::host_invites(rotation, &host.current, 10, window, 3 * DISPLAY_MS + 1_000)
            .into_iter().all(|invite| invite.is_none()));
    }

    #[test]
    fn display_samples_clock_without_another_poll() {
        let mut room = setup(Side::Host, 37_800);
        room.dht.0.fixture_ack(room.routes.main.into(), room.generation);
        room.clock.fixed = Some(400);
        room.tick(37_800, 0, &mut random).unwrap();
        assert!(matches!(room.code_display(), CodeDisplay::Current { remaining_seconds: 300, .. }));
        room.clock.fixed = Some(400 + DISPLAY_MS - 1);
        assert!(matches!(room.code_display(), CodeDisplay::Current { remaining_seconds: 1, .. }));
        room.clock.fixed = Some(400 + DISPLAY_MS);
        assert!(matches!(room.code_display(), CodeDisplay::Refreshing));
    }

    #[test]
    fn replacement_publication_marks_refresh_without_extending_the_invite() {
        let start = 37_800;
        let mut host = setup(Side::Host, start);
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(start, 0, &mut random).unwrap();
        for second in [12, 15] {
            SecureRendezvous::reset_main_route(&mut host.dht, &host.current, &mut host.routes,
                host.generation, second == 12, true, Side::Host).unwrap();
            host.tick(start + second, second * 1000, &mut random).unwrap();
            host.tick(start + second, second * 1000 + 5, &mut random).unwrap();
            assert!(matches!(host.code_display(), CodeDisplay::Refreshing));
            host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
            host.tick(start + second + 1, second * 1000 + 1000, &mut random).unwrap();
            assert!(matches!(host.code_display(), CodeDisplay::Current { .. }));
            assert_eq!(host.rotation.as_ref().unwrap().display_until, Some(DISPLAY_MS));
        }
        let losses: Vec<_> = std::iter::from_fn(|| host.next_mark())
            .filter(|m| m.step == mark::REFRESHING).map(|m| m.elapsed_ms).collect();
        assert_eq!(losses, [12_000, 15_000]);
    }

    #[test]
    fn late_preview_after_three_minutes_across_the_hour_never_revives_the_old_invite() {
        let start = 39_275;
        let mut host = setup(Side::Host, start);
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(start, 0, &mut random).unwrap();
        host.tick(start + (DISPLAY_MS - PREVIEW_MS) / 1_000, DISPLAY_MS - PREVIEW_MS, &mut random).unwrap();
        let preview = host.rotation.as_ref().unwrap().prepared.as_ref().unwrap();
        let (key, generation) = (preview.epoch.routes.main, preview.epoch.generation);
        for elapsed in [300, 324, 325, 326, 360, 480] {
            let utc = start + elapsed;
            let now = elapsed * 1_000;
            host.tick(utc, now, &mut random).unwrap();
            assert!(matches!(host.code_display(), CodeDisplay::Refreshing));
            if elapsed * 1_000 >= DISPLAY_MS + GRACE_MS {
                assert!(host.code.is_none());
                for epoch in [10, 11] {
                    let invites = SecureRendezvous::host_invites(
                        host.rotation.as_deref(), &host.current, epoch, EpochWindow::at(utc), now,
                    );
                    assert!(invites.into_iter().all(|invite| invite.is_none()));
                }
            }
        }
        host.dht.0.fixture_ack(key.into(), generation);
        host.tick(start + 481, 481_000, &mut random).unwrap();
        assert_eq!(host.generation, generation);
        assert!(host.rotation.as_ref().unwrap().grace.is_none());
        assert!(matches!(host.code_display(), CodeDisplay::Current { remaining_seconds: 300, .. }));
        let marks: Vec<_> = std::iter::from_fn(|| host.next_mark())
            .map(|m| (m.step, m.elapsed_ms)).collect();
        assert_eq!(marks.iter().filter(|(s, _)| *s == mark::REFRESHING).count(), 1);
        assert!(marks.contains(&(mark::NEXT_READY, 481_000)));
    }

    #[test]
    fn delayed_preview_ack_keeps_absolute_grace_and_restarts_display() {
        let time = 37_800;
        let window = EpochWindow::at(time);
        let mut host = setup(Side::Host, time);
        assert!(matches!(host.code_display(), CodeDisplay::Refreshing));
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(time, 0, &mut random).unwrap();
        assert!(matches!(host.code_display(), CodeDisplay::Current { remaining_seconds: 300, .. }));
        host.tick(time + (DISPLAY_MS - PREVIEW_MS) / 1_000, DISPLAY_MS - PREVIEW_MS, &mut random).unwrap();
        let preview = host.rotation.as_ref().unwrap().prepared.as_ref().unwrap();
        let (key, generation) = (preview.epoch.routes.main, preview.epoch.generation);
        assert_ne!(host.generation, generation);
        host.tick(time + DISPLAY_MS / 1_000, DISPLAY_MS, &mut random).unwrap();
        assert!(matches!(host.code_display(), CodeDisplay::Refreshing));
        let invites = SecureRendezvous::host_invites(
            host.rotation.as_deref(), &host.current, window.current, window, DISPLAY_MS,
        );
        assert!(invites[0].is_none() && invites[1].is_some());
        host.dht.0.fixture_ack(key.into(), generation);
        host.tick(time + DISPLAY_MS / 1_000 + 4, DISPLAY_MS + 4_000, &mut random).unwrap();
        assert!(matches!(host.code_display(), CodeDisplay::Current { remaining_seconds: 300, .. }));
        let marks: Vec<_> = std::iter::from_fn(|| host.next_mark())
            .map(|m| (m.step, m.elapsed_ms)).collect();
        assert!(marks.contains(&(mark::READY, 0)));
        assert!(marks.contains(&(mark::NEXT_PREPARED, (DISPLAY_MS - PREVIEW_MS) as u32)));
        assert!(marks.contains(&(mark::REFRESHING, DISPLAY_MS as u32)));
        assert!(marks.contains(&(mark::NEXT_ACK, (DISPLAY_MS + 4_000) as u32)));
        assert!(marks.contains(&(mark::NEXT_READY, (DISPLAY_MS + 4_000) as u32)));
        assert_eq!(host.generation, generation);
        assert_eq!(host.rotation.as_ref().unwrap().grace.as_ref().unwrap().until, DISPLAY_MS + GRACE_MS);
        for (now, good) in [(DISPLAY_MS + GRACE_MS - 1, true), (DISPLAY_MS + GRACE_MS, false)] {
            let invites = SecureRendezvous::host_invites(
                host.rotation.as_deref(), &host.current, window.current, window, now,
            );
            assert!(invites[0].is_some());
            assert_eq!(invites[1].is_some(), good);
        }
    }

    /// Ticks the host to its next displayed code by acknowledging what it staged; the time then.
    fn show_next_code(host: &mut SecureRendezvous, start: u64, now: u64) -> u64 {
        host.tick(start + now / 1_000, now, &mut random).unwrap();
        let next = host.rotation.as_ref().unwrap().prepared.as_ref().expect("the next code is prepared at once");
        let (key, generation) = (next.epoch.routes.main, next.epoch.generation);
        host.dht.0.fixture_ack(key.into(), generation);
        let shown = now + 1_000;
        host.clock.fixed = Some(shown);
        host.tick(start + shown / 1_000, shown, &mut random).unwrap();
        shown
    }

    fn displayed(host: &SecureRendezvous) -> Option<([u8; 8], u32)> {
        match host.code_display() {
            CodeDisplay::Current { code, remaining_seconds } => Some((*code, remaining_seconds)),
            _ => None,
        }
    }

    #[test]
    fn a_requested_code_is_the_timers_renewal_brought_forward() {
        let start = 37_800;
        let window = EpochWindow::at(start);
        let mut host = setup(Side::Host, start);
        assert!(!host.request_new_code(), "no code is displayed yet");
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(start, 0, &mut random).unwrap();
        let (first, _) = displayed(&host).unwrap();
        host.clock.fixed = Some(100_000);
        host.tick(start + 100, 100_000, &mut random).unwrap();
        assert!(host.request_new_code());
        assert!(matches!(host.code_display(), CodeDisplay::Refreshing), "the code leaves the display at once");
        // Held or hammered: one renewal.
        for _ in 0..50 { assert!(!host.request_new_code()); }
        assert_eq!(show_next_code(&mut host, start, 100_000), 101_000);
        let (second, left) = displayed(&host).unwrap();
        assert_eq!(left, 300);
        assert_ne!(first, second);
        // The old code keeps the grace of a timed renewal, counted from the request.
        for (now, good) in [(101_000, true), (100_000 + GRACE_MS - 1, true), (100_000 + GRACE_MS, false)] {
            let invites = SecureRendezvous::host_invites(host.rotation.as_deref(), &host.current, window.current, window, now);
            assert!(invites[0].is_some());
            assert_eq!(invites[1].is_some(), good, "{now}");
        }
        let steps: Vec<_> = std::iter::from_fn(|| host.next_mark()).map(|m| m.step).collect();
        for step in [mark::NEXT_PREPARED, mark::REFRESHING, mark::NEXT_ACK, mark::NEXT_READY] {
            assert_eq!(steps.iter().filter(|s| **s == step).count(), 1, "{step}");
        }
        // The timer goes on from the new code.
        host.clock.fixed = Some(101_000 + DISPLAY_MS);
        assert!(matches!(host.code_display(), CodeDisplay::Refreshing));
    }

    #[test]
    fn a_requested_code_waits_for_the_gap_and_for_an_open_exchange_and_is_the_hosts_alone() {
        let start = 37_800;
        let mut host = setup(Side::Host, start);
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(start, 0, &mut random).unwrap();
        for now in [0, 1, NEW_CODE_GAP_MS - 1] {
            host.clock.fixed = Some(now);
            assert!(!host.request_new_code(), "{now}");
        }
        assert_eq!(displayed(&host).unwrap().1, 291);

        // A guest between its Hello and the end of its exchange.
        let now = 20_000;
        host.clock.fixed = Some(now);
        host.tick(start + 20, now, &mut random).unwrap();
        let window = EpochWindow::at(start + 20);
        let (host_addr, guest_addr) = (host.bound(), SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2));
        let mut guest = Guest::new(host_addr, &host.current, now, &mut random).unwrap();
        for _ in 0..2 {
            let frame = *guest.outbound(now).unwrap();
            let invites = SecureRendezvous::host_invites(host.rotation.as_deref(), &host.current, window.current, window, now);
            let answer = host.host.as_mut().unwrap()
                .receive_invites(guest_addr, &frame, invites, now, &mut random).unwrap().unwrap();
            guest.receive(host_addr, &answer, &host.current, now, &mut random).unwrap();
        }
        let until = host.host.as_ref().unwrap().exchange_deadline().expect("an open exchange");
        assert!(!host.request_new_code());
        assert!(displayed(&host).is_some(), "the refused request changed nothing");
        host.clock.fixed = Some(until);
        host.tick(start + until.div_ceil(1_000), until, &mut random).unwrap();
        assert!(host.host.as_ref().unwrap().exchange_deadline().is_none());
        assert!(host.request_new_code());

        let mut guest = setup(Side::Guest, start);
        guest.tick(start, 0, &mut random).unwrap();
        guest.clock.fixed = Some(6_000);
        assert!(!guest.request_new_code());
    }

    /// The C call: 0 taken, 6 refused, 1 without a handle; the display call shows the renewal at once.
    #[test]
    fn the_c_call_for_a_new_code_gives_the_answer_of_the_request() {
        use crate::secure_ffi::{SecureDisplay, eden_room_v3_display, eden_room_v3_request_new_code, test_handle};
        let start = 37_800;
        let mut host = setup(Side::Host, start);
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(start, 0, &mut random).unwrap();
        let handle = test_handle::wrap(host, None);
        let state = || {
            let mut shown = SecureDisplay::default();
            assert_eq!(unsafe { eden_room_v3_display(handle, &mut shown) }, 0);
            shown.state
        };
        unsafe {
            assert_eq!(eden_room_v3_request_new_code(std::ptr::null_mut()), 1);
            assert_eq!((eden_room_v3_request_new_code(handle), state()), (6, 2), "the code is new");
            test_handle::room(handle).clock.fixed = Some(NEW_CODE_GAP_MS);
            assert_eq!((eden_room_v3_request_new_code(handle), state()), (0, 1));
            assert_eq!((eden_room_v3_request_new_code(handle), state()), (6, 1), "one renewal");
        }
        test_handle::free(handle);
    }

    /// A player at home finds the host by the address in the current code's LAN words alone, since nothing is broadcast.
    /// The previous code's words must not hold their places until its grace ends: joins at home failed for a minute
    /// after every new code (Eden, 2027-01-01).
    #[test]
    fn a_new_code_names_the_address_at_home_while_the_old_one_still_works() {
        let start = 37_800;
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let dht = Rendezvous(crate::room::Room::new(bind, &[], false).unwrap());
        let lan = LanConfig::new(Ipv4Addr::new(192, 168, 1, 2), Ipv4Addr::new(255, 255, 255, 0)).map(LanConfig::without_broadcast);
        let mut clock = WorkerClock::new(0);
        clock.fixed = Some(0);
        let mut host = SecureRendezvous::new_timed(dht, Side::Host, RoomCode::parse([b'1'; 8]).unwrap(), lan, start, clock, &mut random).unwrap();
        assert!(host.enable_member_admission(true) && host.enable_volunteer_admission(true));
        let named = |host: &SecureRendezvous| {
            let ids = host.current.lan_ids(Side::Host).map(mainline::Id::from);
            host.dht.0.fixture_targets().1.iter().filter(|(id, publish)| *publish && ids.contains(id)).count()
        };
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(start, 0, &mut random).unwrap();
        // What a creator's other searches take of the table: as many optional targets as find a place.
        for n in 0..8 { host.dht.0.start_outside(mainline::Id::from([0xa0 + n; 20]), 1, false); }
        host.clock.fixed = Some(100_000);
        host.tick(start + 100, 100_000, &mut random).unwrap();
        assert_eq!(named(&host), 3, "the first code's");
        assert!(host.request_new_code());
        let now = show_next_code(&mut host, start, 100_000);
        for later in [1, 2, 3] {
            host.clock.fixed = Some(now + later * 100);
            host.tick(start + 101, now + later * 100, &mut random).unwrap();
        }
        assert!(host.rotation.as_ref().unwrap().grace.is_some(), "the old code still works");
        assert_eq!(named(&host), 3, "the new code's, at once: {:?}", host.dht.0.fixture_targets().0);
    }

    /// The fullest target table: a symmetric host on a LAN with both hours at once. A request
    /// whenever one is taken leaves the room running, with one displayed and one previous code.
    #[test]
    fn requests_one_after_another_at_the_hour_keep_the_room_within_its_targets() {
        let start = 39_300;
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let dht = Rendezvous(crate::room::Room::new(bind, &[], false).unwrap());
        let lan = LanConfig::new(Ipv4Addr::new(192, 168, 1, 2), Ipv4Addr::new(255, 255, 255, 0));
        assert!(lan.is_some());
        let mut clock = WorkerClock::new(0);
        clock.fixed = Some(0);
        // Every code differs, as from a real source.
        let mut seed = 1u32;
        let mut entropy = move |out: &mut [u8]| {
            for byte in out {
                seed = seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
                *byte = (seed >> 24) as u8;
            }
            Ok(())
        };
        let code = RoomCode::parse([b'1'; 8]).unwrap();
        let mut host = SecureRendezvous::new_timed(dht, Side::Host, code, lan, start, clock, &mut entropy).unwrap();
        host.symmetric = true;
        host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
        host.tick(start, 0, &mut entropy).unwrap();
        let (mut now, mut renewals, mut codes) = (0, 0u64, vec![displayed(&host).unwrap().0]);
        while now < 900_000 {
            now += 500;
            host.clock.fixed = Some(now);
            host.activity(now);
            renewals += u64::from(host.request_new_code());
            host.tick(start + now / 1_000, now, &mut entropy).expect("the room goes on");
            let next = host.rotation.as_ref().unwrap().prepared.as_ref()
                .map(|next| (next.epoch.routes.main, next.epoch.generation));
            for (key, generation) in next.into_iter().chain([(host.routes.main, host.generation)]) {
                host.dht.0.fixture_ack(key.into(), generation);
            }
            assert!(host.rotation.as_ref().unwrap().aliases().count() <= 1);
            if let Some((code, _)) = displayed(&host) {
                if codes.last() != Some(&code) { codes.push(code); }
            }
        }
        // At most one in a gap: a button held down or hammered is no flood.
        assert!((60..=900_000 / NEW_CODE_GAP_MS).contains(&renewals), "{renewals}");
        assert!(codes.len() as u64 >= renewals, "{} codes from {renewals} requests", codes.len());
    }

    #[test]
    fn before_rollover_cookie_survives_promotion_but_final_obeys_grace() {
        let time = 37_800;
        let window = EpochWindow::at(time);
        for (final_at, verified_at, allowed) in [
            (DISPLAY_MS + GRACE_MS - 1, DISPLAY_MS + GRACE_MS - 1, true),
            (DISPLAY_MS + GRACE_MS - 1, DISPLAY_MS + GRACE_MS, false), // entered in grace, clock crossed during proof
            (DISPLAY_MS + GRACE_MS, DISPLAY_MS + GRACE_MS, false),
        ] {
            let mut entropy = |out: &mut [u8]| {
                // Different from the locally injected initial digits. Fixture only.
                out.fill(0x54);
                Ok(())
            };
            let mut room = setup(Side::Host, time);
            room.dht.0.fixture_ack(room.routes.main.into(), room.generation);
            room.tick(time, 0, &mut entropy).unwrap();
            room.tick(time + (DISPLAY_MS - PREVIEW_MS) / 1_000, DISPLAY_MS - PREVIEW_MS, &mut entropy).unwrap();
            let preview = room.rotation.as_ref().unwrap().prepared.as_ref().unwrap();
            let (key, generation) = (preview.epoch.routes.main, preview.epoch.generation);
            room.dht.0.fixture_ack(key.into(), generation);

            let host_addr = room.bound();
            let guest_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
            let mut guest = Guest::new(host_addr, &room.current, DISPLAY_MS - 100, &mut entropy).unwrap();
            let phase = |room: &SecureRendezvous, now| -> [bool; 2] {
                let invites = SecureRendezvous::host_invites(
                    room.rotation.as_deref(), &room.current, window.current, window, now,
                );
                [invites[0].is_some(), invites[1].is_some()]
            };
            assert_eq!(phase(&room, DISPLAY_MS - 100), [true, false]);
            let hello = *guest.outbound(DISPLAY_MS - 100).unwrap();
            let invites = SecureRendezvous::host_invites(
                room.rotation.as_deref(), &room.current, window.current, window, DISPLAY_MS - 100,
            );
            let challenge = room.host.as_mut().unwrap().receive_invites(
                guest_addr, &hello, invites, DISPLAY_MS - 100, &mut entropy,
            ).unwrap().unwrap();
            guest.receive(host_addr, &challenge, &room.current, DISPLAY_MS - 99, &mut entropy).unwrap();

            room.tick(time + DISPLAY_MS / 1_000, DISPLAY_MS, &mut entropy).unwrap();
            assert_eq!(phase(&room, DISPLAY_MS), [true, true]);
            let invites = SecureRendezvous::host_invites(
                room.rotation.as_deref(), &room.current, window.current, window, DISPLAY_MS + 1,
            );
            let guest_share = *guest.outbound(DISPLAY_MS + 1).unwrap();
            let answer = room.host.as_mut().unwrap().receive_invites(
                guest_addr, &guest_share, invites, DISPLAY_MS + 1, &mut entropy,
            ).unwrap().unwrap();
            guest.receive(host_addr, &answer, invites[1].unwrap().keys, DISPLAY_MS + 2, &mut entropy).unwrap();

            // An independent previous-slot attempt near cutoff can reach key confirmation.
            let start = final_at - 3;
            let invites = SecureRendezvous::host_invites(
                room.rotation.as_deref(), &room.current, window.current, window, start,
            );
            let mut guest = Guest::for_slot(guest_addr, invites[1].unwrap().keys, PREVIOUS, start, &mut entropy).unwrap();
            let hello = *guest.outbound(start).unwrap();
            let host = room.host.as_mut().unwrap();
            // PREVIOUS cannot reach the new current invite.
            let mut wrong = hello;
            wrong[71..87].copy_from_slice(&invites[0].unwrap().keys.room_tag());
            let mut unlabelled = hello;
            unlabelled[71..87].fill(0);
            let mut old = unlabelled;
            old[4] = 3;
            for rejected in [wrong, unlabelled, old] {
                assert!(host.receive_invites(
                    guest_addr, &rejected, invites, start, &mut entropy,
                ).unwrap().is_none());
            }
            let challenge = host.receive_invites(
                guest_addr, &hello, invites, start, &mut entropy,
            ).unwrap().unwrap();
            let old_keys = invites[1].unwrap().keys;
            assert_eq!(Frame::parse(&challenge).unwrap().body, old_keys.room_tag());
            assert_ne!(old_keys.room_tag(), room.current.room_tag());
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
        let start = 36_000 + super::super::EPOCH_SKEW_SECONDS - 4;
        let mut guest = setup(Side::Guest, start);
        let generation = guest.generation;
        let main = guest.routes.main;
        guest.dht.0.fixture_ack(main.into(), generation);
        guest.advance_epoch(EpochWindow::at(start + 2), AUTH_RECOVERY_MS).unwrap();
        let edge = guest.guest_edge.as_ref().unwrap();
        assert_eq!(edge.keys.epoch(), 9);
        let edge_id = edge.routes.main.into();
        let edge_generation = edge.generation;
        guest.dht.0.fixture_ack(edge_id, edge_generation);
        guest.tick(start + 4, 4_000, &mut random).unwrap();
        assert_eq!(guest.current.epoch(), 10);
        assert_eq!(guest.generation, generation);
        assert!(guest.advertised && guest.tried_adjacent);
        assert!(guest.guest_edge.is_none());
        assert!(!guest.dht.0.publication_close_acked(edge_id, edge_generation));
        assert!(guest.dht.0.publication_close_acked(main.into(), generation));
        guest.tick(start + 5, 5_000, &mut random).unwrap();
        assert_eq!(guest.generation, generation);
    }

    #[test]
    fn late_primary_and_adjacent_values_share_one_join_deadline() {
        let mut guest = setup(Side::Guest, 35_999);
        let window = EpochWindow::at(36_001);
        let original = (guest.routes.main, guest.routes.peer, guest.generation);
        guest.dht.0.fixture_ack(original.0.into(), original.2);
        guest.advance_epoch(window, AUTH_RECOVERY_MS).unwrap();
        let edge = guest.guest_edge.as_ref().unwrap();
        let second = (edge.routes.main, edge.routes.peer, edge.generation);
        assert_ne!(original.2, second.2);
        guest.dht.0.fixture_ack(second.0.into(), second.2);
        let endpoint = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
        for (main, peer, generation) in [original, second] {
            assert!(guest.dht.0.publication_close_acked(main.into(), generation));
            guest.offer_values(RendezvousEvent {
                target: Some(peer.into()), generation, values: vec![endpoint],
                ..RendezvousEvent::default()
            }, JOIN_WINDOW_MS - 1);
        }
        assert_eq!(guest.turns.line().len(), 2);
        for hour in [9, 10] {
            assert!(guest.turns.line().iter().any(|(route, _)| route.epoch == hour));
            assert!(guest.keys_for(hour, window).is_some());
        }
        guest.tick(36_011, JOIN_WINDOW_MS, &mut random).unwrap();
        assert!(!guest.advertised && guest.guest_edge.is_none());
        for (main, _, generation) in [original, second] {
            assert!(!guest.dht.0.publication_close_acked(main.into(), generation));
        }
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
            assert_eq!(guest.current.epoch(), window.current);
            assert_eq!(guest.guest_edge.as_ref().unwrap().keys.epoch(), adjacent);
            assert_eq!(guest.generation, first_gen);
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
    fn new_ready_routes_send_immediately_with_a_room_wide_rolling_limit() {
        let window = EpochWindow::at(37_800);
        let mut host = setup(Side::Host, 37_800);
        let receivers = std::array::from_fn::<_, { CANDIDATES + 1 }, _>(|_| {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            socket.set_nonblocking(true).unwrap();
            socket
        });
        host.send_probes(window, 0, &mut random).unwrap();
        for socket in receivers.iter().take(CANDIDATES) {
            let SocketAddr::V4(addr) = socket.local_addr().unwrap() else { unreachable!() };
            host.offer(addr, window.current, 1);
        }
        host.send_probes(window, 1, &mut random).unwrap();
        for socket in receivers.iter().take(CANDIDATES) {
            assert_eq!(Frame::parse(&packet(socket)).unwrap().kind, Message::Ready);
        }
        host.candidates.clear();
        let socket = receivers.last().unwrap();
        let SocketAddr::V4(addr) = socket.local_addr().unwrap() else { unreachable!() };
        host.offer(addr, window.current, 2);
        host.send_probes(window, READY_MS, &mut random).unwrap();
        let mut empty = [0; PACKET_LEN];
        assert_eq!(socket.recv(&mut empty).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        host.send_probes(window, READY_MS + 1, &mut random).unwrap();
        assert_eq!(Frame::parse(&packet(socket)).unwrap().kind, Message::Ready);
    }

    #[test]
    fn late_ready_after_five_probes_reaches_current_before_fallback() {
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Debug, Default)]
        struct Sink(Arc<Mutex<Vec<Vec<u8>>>>);

        impl crate::DatagramSocket for Sink {
            fn local_addr(&self) -> io::Result<SocketAddrV4> {
                Ok(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1))
            }

            fn send_to(&mut self, bytes: &[u8], _: SocketAddrV4) -> io::Result<()> {
                self.0.lock().unwrap().push(bytes.to_vec());
                Ok(())
            }

            fn recv_from(&mut self, _: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
                Ok(None)
            }
        }

        let window = EpochWindow::at(37_800);
        let mut results = Vec::new();
        // YC2, YC4 and YC6 offsets from first Hello, with Ready repeated
        // at the ordinary cadence. The fresh host has no previous slot.
        for opened in [4_214u64, 4_750, 3_192, 11_000] {
            let sink = Sink::default();
            let dht = Rendezvous::new(sink.clone(), &[]).unwrap();
            let code = RoomCode::parse([b'1'; 8]).unwrap();
            let mut clock = WorkerClock::new(0);
            clock.fixed = Some(0);
            let mut guest = SecureRendezvous::new_timed(
                dht, Side::Guest, code, None, 37_800, clock, &mut random,
            ).unwrap();
            let hint = Context::fresh(window.current, [0; 16])
                .packet(Message::Ready, &guest.current.room_tag());
            let addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2);
            guest.offer(addr, window.current, 0);
            let mut first = None;
            let mut current = 0;
            let mut previous = 0;
            let mut arrived = None;
            let mut ticks: Vec<_> = (0..=11_000).step_by(10).chain((opened..11_000).step_by(600)).collect();
            ticks.sort_unstable();
            ticks.dedup();
            for now in ticks {
                if (opened..11_000).step_by(600).any(|t| t == now) {
                    guest.incoming(addr, &hint, window, now, &mut random).unwrap();
                }
                guest.send_probes(window, now, &mut random).unwrap();
                for bytes in sink.0.lock().unwrap().drain(..) {
                    let frame = Frame::parse(&bytes).unwrap();
                    assert_eq!(frame.kind, Message::Hello);
                    if frame.context.slot == PREVIOUS {
                        previous += 1;
                        if opened == 11_000 {
                            assert_eq!(now, 5_000);
                            assert_eq!(current, 6);
                            arrived = Some(now);
                        }
                    } else {
                        current += 1;
                        if now < 5_000 {
                            assert_eq!(first.get_or_insert_with(|| bytes.clone()), &bytes);
                        }
                        if now >= opened {
                            arrived = Some(now);
                        }
                    }
                }
                if arrived.is_some() {
                    break;
                }
            }
            eprintln!("ready={opened} arrival={arrived:?} current={current} previous={previous}");
            if opened == 11_000 {
                assert_eq!(arrived, Some(5_000));
            } else {
                results.push((arrived == Some(opened), current <= 6 && previous == 0));
            }
        }
        assert_eq!(results, [(true, true); 3]);
    }

    #[test]
    fn fresh_ready_gets_a_turn_before_silent_discovery_routes_expire() {
        use std::sync::{Arc, Mutex};

        #[derive(Clone, Debug, Default)]
        struct Sink(Arc<Mutex<Vec<SocketAddrV4>>>);
        impl crate::DatagramSocket for Sink {
            fn local_addr(&self) -> io::Result<SocketAddrV4> {
                Ok(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1))
            }

            fn send_to(&mut self, bytes: &[u8], endpoint: SocketAddrV4) -> io::Result<()> {
                assert_eq!(Frame::parse(bytes).unwrap().kind, Message::Hello);
                self.0.lock().unwrap().push(endpoint);
                Ok(())
            }

            fn recv_from(&mut self, _: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> {
                Ok(None)
            }
        }

        let sink = Sink::default();
        let window = EpochWindow::at(37_800);
        let mut clock = WorkerClock::new(0);
        clock.fixed = Some(0);
        let mut guest = SecureRendezvous::new_timed(
            Rendezvous::new(sink.clone(), &[]).unwrap(), Side::Guest,
            RoomCode::parse([b'1'; 8]).unwrap(), None, 37_800, clock, &mut random,
        ).unwrap();
        let endpoint = |n| SocketAddrV4::new(Ipv4Addr::LOCALHOST, n);
        let live = endpoint(6);
        let another = endpoint(7);
        let displaced = endpoint(4);
        let mut invalid = guest.current.room_tag();
        invalid[0] ^= 1;
        let wrong_ready = Context::fresh(window.current, [0; 16]).packet(Message::Ready, &invalid);
        let ready = Context::fresh(window.current, [0; 16])
            .packet(Message::Ready, &guest.current.room_tag());
        let mut first = None;
        let mut moved_slot_sends = Vec::new();
        let mut second_promoted = false;
        for now in 0..JOIN_WINDOW_MS {
            if now % 300 == 0 {
                for n in 2..=5 {
                    guest.offer(endpoint(n), window.current, now);
                }
            }
            if now == 200 {
                guest.incoming(live, &wrong_ready, window, now, &mut random).unwrap();
            }
            if now >= 225 && (now - 225) % 600 == 0 {
                guest.incoming(live, &ready, window, now, &mut random).unwrap();
            }
            if now == 375 {
                guest.incoming(another, &ready, window, now, &mut random).unwrap();
            }
            guest.send_probes(window, now, &mut random).unwrap();
            assert!(guest.candidates.len() < CANDIDATES);
            for sent in sink.0.lock().unwrap().drain(..) {
                // One Ready goes at once. Another source has to wait for the end of a turn.
                if now < HELLO_TURN_MS {
                    if sent == displaced || sent == live {
                        moved_slot_sends.push(now);
                    }
                    second_promoted |= sent == another;
                }
                if sent == live && first.is_none() {
                    first = Some(now);
                }
            }
        }
        eprintln!("first tagged-route Hello: {first:?} ms");
        assert!(matches!(first, Some(225..=375)));
        assert!(!second_promoted);
        assert!(moved_slot_sends.len() <= 6);
        assert!(moved_slot_sends.windows(2).all(|pair| pair[1] - pair[0] >= 150));
    }

    #[test]
    fn one_ready_turn_preserves_the_original_hello_and_accepts_either_answer() {
        for answer in [0, 1, 2] {
            let window = EpochWindow::at(37_800);
            let mut guest = setup(Side::Guest, 37_800);
            let mut host = Host::new(0, &mut random).unwrap();
            let mut alternate = Host::new(0, &mut random).unwrap();
            let mut draw = 1;
            let mut distinct = |bytes: &mut [u8]| -> io::Result<()> {
                bytes.fill(draw);
                draw += 1;
                Ok(())
            };
            let sockets: Vec<_> = (0..CANDIDATES).map(|_| {
                let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
                socket.set_nonblocking(true).unwrap();
                socket
            }).collect();
            let addr = |i: usize| {
                let SocketAddr::V4(addr) = sockets[i].local_addr().unwrap() else { unreachable!() };
                addr
            };
            let old = CANDIDATES - 2;
            let new = old + 1;
            for i in 0..=old { guest.offer(addr(i), window.current, 0); }
            guest.send_probes(window, 0, &mut distinct).unwrap();
            let original = packet(&sockets[old]);
            guest.send_probes(window, 150, &mut random).unwrap();
            assert_eq!(packet(&sockets[old]), original);
            let hint = Context::fresh(window.current, [0; 16])
                .packet(Message::Ready, &guest.current.room_tag());
            guest.incoming(addr(new), &hint, window, 225, &mut distinct).unwrap();
            guest.send_probes(window, 300, &mut random).unwrap();
            let redirected = packet(&sockets[new]);
            assert_ne!(original, redirected);
            guest.send_probes(window, 1_000, &mut random).unwrap();
            assert_eq!(packet(&sockets[old]), original);
            let mut empty = [0; PACKET_LEN];
            assert_eq!(sockets[new].recv(&mut empty).unwrap_err().kind(), io::ErrorKind::WouldBlock);

            if answer == 2 {
                // A live alternate can reach GuestConfirm and then stall.
                // Keep the original flight available after the sole
                // confirmation turn times out.
                let challenge = alternate.receive(guest.bound(), &redirected, &guest.current, 1_001, &mut random)
                    .unwrap().unwrap();
                guest.incoming(addr(new), &challenge, window, 1_002, &mut random).unwrap();
                guest.send_probes(window, 1_002, &mut random).unwrap();
                let share = alternate.receive(guest.bound(), &packet(&sockets[new]), &guest.current, 1_003, &mut random)
                    .unwrap().unwrap();
                guest.incoming(addr(new), &share, window, 1_004, &mut random).unwrap();
                guest.send_probes(window, 1_004, &mut random).unwrap();
                assert_eq!(Frame::parse(&packet(&sockets[new])).unwrap().kind, Message::GuestConfirm);
            }
            let (target, hello) = if answer == 1 { (new, redirected) } else { (old, original) };
            let challenge = host.receive(guest.bound(), &hello, &guest.current, 1_005, &mut random)
                .unwrap().unwrap();
            guest.incoming(addr(target), &challenge, window, 1_006, &mut random).unwrap();
            guest.send_probes(window, 1_006, &mut random).unwrap();
            let share = packet(&sockets[target]);
            assert_eq!(Frame::parse(&share).unwrap().kind, Message::GuestShare);
            let host_share = host.receive(guest.bound(), &share, &guest.current, 1_007, &mut random)
                .unwrap().unwrap();
            guest.incoming(addr(target), &host_share, window, 1_008, &mut random).unwrap();
            guest.send_probes(window, 1_008, &mut random).unwrap();
            if answer == 2 {
                let mut empty = [0; PACKET_LEN];
                assert_eq!(sockets[old].recv(&mut empty).unwrap_err().kind(), io::ErrorKind::WouldBlock);
                guest.send_probes(window, 3_604, &mut random).unwrap();
            }
            assert_eq!(Frame::parse(&packet(&sockets[target])).unwrap().kind, Message::GuestConfirm);
        }
    }

    #[test]
    fn matching_ready_can_advance_one_live_hello_without_resetting_spacing() {
        let window = EpochWindow::at(37_800);
        let mut guest = setup(Side::Guest, 37_800);
        let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        socket.set_nonblocking(true).unwrap();
        let SocketAddr::V4(addr) = socket.local_addr().unwrap() else { unreachable!() };
        let mut empty = [0; PACKET_LEN];
        guest.offer(addr, window.current, 0);
        guest.send_probes(window, 0, &mut random).unwrap();
        let hello = packet(&socket);
        guest.send_probes(window, 150, &mut random).unwrap();
        assert_eq!(packet(&socket), hello);

        let hint = Context::fresh(window.current, [0; 16])
            .packet(Message::Ready, &guest.current.room_tag());
        let other = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let SocketAddr::V4(other_addr) = other.local_addr().unwrap() else { unreachable!() };
        guest.incoming(other_addr, &hint, window, 200, &mut random).unwrap();
        guest.send_probes(window, 300, &mut random).unwrap();
        assert_eq!(socket.recv(&mut empty).unwrap_err().kind(), io::ErrorKind::WouldBlock);

        guest.incoming(addr, &hint, window, 320, &mut random).unwrap();
        guest.send_probes(window, 320, &mut random).unwrap();
        assert_eq!(packet(&socket), hello);
        guest.incoming(addr, &hint, window, 470, &mut random).unwrap();
        guest.send_probes(window, 470, &mut random).unwrap();
        assert_eq!(socket.recv(&mut empty).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        guest.send_probes(window, 920, &mut random).unwrap();
        assert_eq!(packet(&socket), hello);
    }

    #[test]
    fn stale_ready_hints_turn_over_and_later_candidate_runs() {
        let mut host = setup(Side::Host, 37_800);
        let window = EpochWindow::at(37_800);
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
    fn scoped_symmetric_record_reaches_probe_queue_without_promoting_private_words() {
        let mut guest = setup(Side::Guest, 37_800);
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
        assert!(guest.turns.line().is_empty());
        let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_read_timeout(Some(std::time::Duration::from_secs(1))).unwrap();
        let endpoint = socket_addr(&listener);
        let window = EpochWindow::at(37_800);
        guest.offer_values(
            RendezvousEvent {
                target: Some(guest.routes.peer_symmetric.into()),
                generation: guest.generation,
                values: vec![private, endpoint],
                ..RendezvousEvent::default()
            },
            0,
        );
        assert!(guest.symmetric_peer_seen());
        assert_eq!(guest.turns.line().len(), 1);
        guest.send_probes(window, 0, &mut random).unwrap();
        assert_eq!(Frame::parse(&packet(&listener)).unwrap().kind, Message::Hello);
        guest.close();
        assert!(guest.progress().peer_record_seen);
        assert!(guest.progress().symmetric_peer_seen);
    }

    #[test]
    fn shared_self_echo_does_not_hide_another_port_or_a_later_independent_hint() {
        let mut guest = setup(Side::Guest, 37_800);
        let local = guest.bound();
        let target = guest.routes.peer.into();
        let generation = guest.generation;
        let liar = SocketAddrV4::new(Ipv4Addr::new(127, 1, 0, 1), 1);
        let honest = SocketAddrV4::new(Ipv4Addr::new(127, 1, 0, 2), 1);
        let reported = SocketAddrV4::new(*local.ip(), 1234);
        let peer = SocketAddrV4::new(*local.ip(), 1235);
        guest.offer_values(RendezvousEvent {
            target: Some(target), generation, address: Some(liar), observed: Some(reported),
            values: vec![local, reported, reported], ..RendezvousEvent::default()
        }, 1);
        assert!(guest.turns.line().is_empty() && !guest.discovered && !guest.progress.peer_record_seen);
        assert!(guest.previous_trials.iter().all(Option::is_none));
        guest.offer_values(RendezvousEvent {
            target: Some(target), generation, address: Some(honest), observed: Some(local),
            values: vec![peer, reported, peer], ..RendezvousEvent::default()
        }, 2);
        assert!(guest.progress.peer_record_seen);
        assert_eq!(guest.turns.line().len(), 2);
        assert_eq!(guest.turns.line()[0].0.endpoint, peer);
        assert_eq!(guest.turns.line()[1].0.endpoint, reported);
        assert!(guest.handoff.is_none());
    }

    #[test]
    fn shared_public_self_evidence_follows_egress_and_keeps_distinct_symmetric_ports() {
        let mut host = setup(Side::Host, 37_800);
        let issuer = |n| SocketAddrV4::new(Ipv4Addr::new(127, 3, 0, n), 1);
        let observed = |n, port| SocketAddrV4::new(Ipv4Addr::new(127, 2, 0, n), port);
        let observe = |host: &mut SecureRendezvous, n, mapping, now| {
            host.observe(&RendezvousEvent {
                address: Some(issuer(n)), observed: Some(mapping), ..RendezvousEvent::default()
            }, now).unwrap()
        };
        let old = observed(1, 1300);
        observe(&mut host, 1, old, 1);
        assert_eq!(host.dht.0.own_mapping(), None);
        observe(&mut host, 2, old, 2);
        assert_eq!(host.dht.0.own_mapping(), Some(old));
        host.offer_values(RendezvousEvent {
            target: Some(host.routes.peer.into()), generation: host.generation,
            address: Some(issuer(3)), values: vec![old], ..RendezvousEvent::default()
        }, 3);
        assert!(!host.progress.peer_record_seen);

        let moved = observed(2, 1300);
        observe(&mut host, 1, moved, 4);
        assert_eq!(host.dht.0.own_mapping(), None);
        observe(&mut host, 2, moved, 5);
        assert_eq!(host.dht.0.own_mapping(), Some(moved));
        let other_port = observed(2, 1301);
        observe(&mut host, 2, other_port, 6);
        assert!(!host.symmetric, "one node against one");
        observe(&mut host, 3, observed(2, 1302), 6);
        assert!(host.symmetric);
        assert_eq!(host.dht.0.own_mapping(), None);
        host.offer_values(RendezvousEvent {
            target: Some(host.routes.peer_symmetric.into()), generation: host.generation,
            address: Some(issuer(2)), observed: Some(other_port),
            values: vec![moved, other_port], ..RendezvousEvent::default()
        }, 7);
        assert!(host.progress.symmetric_peer_seen);
        assert_eq!(host.turns.line().len(), 1);
        assert_eq!(host.turns.line()[0].0.endpoint, moved);
    }

    #[test]
    fn shared_value_flood_stays_bounded_and_keeps_a_fresh_tail_hint() {
        let mut host = setup(Side::Host, 37_800);
        let local = host.bound();
        let target = host.routes.peer.into();
        let generation = host.generation;
        let peer = SocketAddrV4::new(*local.ip(), 1300);
        let mut values: Vec<_> = (1200..1240).flat_map(|port| {
            let value = SocketAddrV4::new(*local.ip(), port);
            [local, value, value]
        }).collect();
        values.push(peer);
        host.offer_values(RendezvousEvent {
            target: Some(target), generation, observed: Some(local), values,
            ..RendezvousEvent::default()
        }, 0);
        assert_eq!(host.turns.line().len(), QUEUED_HINTS);
        assert_eq!(host.turns.line().back().unwrap().0.endpoint, peer);
        assert!(host.handoff.is_none());
    }

    #[test]
    fn shared_class_switch_then_rotation_keeps_reads_until_grace_expires() {
        let utc = 37_800;
        let mut host = setup(Side::Host, utc);
        let generation = host.generation;
        let normal = host.routes.peer.into();
        let symmetric = host.routes.peer_symmetric.into();
        let state = |host: &SecureRendezvous, id| host.dht.0.fixture_shared_intents(id, generation);
        assert_eq!(state(&host, normal), Some((true, true)));
        assert_eq!(state(&host, symmetric), Some((true, false)));
        host.dht.0.fixture_ack(normal, generation);
        host.tick(utc, 0, &mut random).unwrap();
        for n in [1, 2, 3] {
            host.observe(&RendezvousEvent {
                observed: Some(SocketAddrV4::new(Ipv4Addr::new(127, 2, 0, 1), 1300 + u16::from(n))),
                address: Some(SocketAddrV4::new(Ipv4Addr::new(127, 3, 0, n), 1)),
                ..RendezvousEvent::default()
            }, 1).unwrap();
        }
        assert!(host.symmetric);
        assert_eq!(state(&host, normal), Some((true, false)));
        assert_eq!(state(&host, symmetric), Some((true, true)));
        host.dht.0.fixture_ack(symmetric, generation);
        host.tick(utc + (DISPLAY_MS - PREVIEW_MS) / 1_000, DISPLAY_MS - PREVIEW_MS, &mut random).unwrap();
        let preview = &host.rotation.as_ref().unwrap().prepared.as_ref().unwrap().epoch;
        host.dht.0.fixture_ack(preview.routes.main.into(), preview.generation);
        host.tick(utc + DISPLAY_MS / 1_000, DISPLAY_MS, &mut random).unwrap();
        assert_eq!(state(&host, normal), Some((true, false)));
        assert_eq!(state(&host, symmetric), Some((true, true)));
        assert!(host.rotation.as_ref().unwrap().grace.is_some());
        host.tick(utc + (DISPLAY_MS + GRACE_MS) / 1_000, DISPLAY_MS + GRACE_MS, &mut random).unwrap();
        assert_eq!(state(&host, normal), None);
        assert_eq!(state(&host, symmetric), None);
    }

    #[test]
    fn changed_port_challenge_keeps_the_live_hello_and_is_only_provisional() {
        let utc = 37_800;
        let window = EpochWindow::at(utc);
        let mut guest = setup(Side::Guest, utc);
        let initial = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let reflexive = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let unused = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        for socket in [&initial, &reflexive] {
            socket.set_read_timeout(Some(std::time::Duration::from_secs(1))).unwrap();
        }
        let initial_addr = socket_addr(&initial);
        let reflexive_addr = socket_addr(&reflexive);
        let guest_addr = guest.bound();
        guest.offer(initial_addr, window.current, 0);
        guest.send_probes(window, 0, &mut random).unwrap();
        let hello = packet(&initial);
        let mut host = Host::new(0, &mut random).unwrap();
        let challenge = host.receive(guest_addr, &hello, &guest.current, 10, &mut random)
            .unwrap().unwrap();

        let other_ip = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), reflexive_addr.port());
        guest.incoming(other_ip, &challenge, window, 11, &mut random).unwrap();
        let mut wrong = Frame::parse(&challenge).unwrap().context;
        wrong.guest[0] ^= 1;
        let wrong = wrong.packet(Message::Challenge, Frame::parse(&challenge).unwrap().body);
        guest.incoming(reflexive_addr, &wrong, window, 12, &mut random).unwrap();
        assert_eq!(guest.candidates.len(), 1);
        assert!(!guest.moved.moved());
        assert!(guest.candidates[0].guest.as_ref().unwrap().returned(
            reflexive_addr, &Frame::parse(&challenge).unwrap(), &guest.current, 5_000, false,
        ).is_none());

        guest.incoming(reflexive_addr, &challenge, window, 13, &mut random).unwrap();
        guest.incoming(socket_addr(&unused), &challenge, window, 14, &mut random).unwrap();
        assert_eq!(guest.candidates.len(), 2);
        assert!(guest.candidates[0].guest.as_ref().unwrap().waiting_for_challenge());
        assert!(guest.candidates[1].route.provisional);
        assert!(guest.take_handoff().is_none());

        guest.send_probes(window, 15, &mut random).unwrap();
        let share = packet(&reflexive);
        let invalid_source = SocketAddrV4::new(*guest_addr.ip(), guest_addr.port() ^ 1);
        assert!(host.receive(invalid_source, &share, &guest.current, 16, &mut random)
            .unwrap().is_none());
        let host_share = host.receive(guest_addr, &share, &guest.current, 17, &mut random)
            .unwrap().unwrap();
        guest.incoming(reflexive_addr, &host_share, window, 18, &mut random).unwrap();
        guest.send_probes(window, 18, &mut random).unwrap();
        let guest_confirm = packet(&reflexive);
        let host_confirm = host.receive(guest_addr, &guest_confirm, &guest.current, 19, &mut random)
            .unwrap().unwrap();
        let (host_key, _) = host.confirm_sent(guest_addr, &host_confirm, 19).unwrap();
        guest.incoming(reflexive_addr, &host_confirm, window, 20, &mut random).unwrap();
        let proof = guest.take_handoff().unwrap().authenticated;
        assert_eq!(proof.peer, reflexive_addr);
        assert!(proof.session_key() == host_key.session_key());
    }

    #[test]
    fn changed_port_challenge_with_full_hints_and_a_competing_hello_on_that_port() {
        let utc = 37_800;
        let window = EpochWindow::at(utc);
        let mut guest = setup(Side::Guest, utc);
        let sockets = std::array::from_fn::<_, CANDIDATES, _>(|_| {
            let socket = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
            socket.set_read_timeout(Some(std::time::Duration::from_secs(1))).unwrap();
            guest.offer(socket_addr(&socket), window.current, 0);
            socket
        });
        let mut counter = 0u8;
        guest.send_probes(window, 0, &mut |bytes: &mut [u8]| {
            counter = counter.wrapping_add(1);
            bytes.fill(counter);
            Ok(())
        }).unwrap();
        let initial = packet(&sockets[0]);
        let other = packet(&sockets[1]);
        assert!(Frame::parse(&initial).unwrap().context.guest != Frame::parse(&other).unwrap().context.guest);
        let source = socket_addr(&sockets[1]);
        let peer = guest.bound();
        let mut host = Host::new(0, &mut random).unwrap();
        let challenge = host.receive(peer, &initial, &guest.current, 10, &mut random).unwrap().unwrap();
        guest.incoming(source, &challenge, window, 11, &mut random).unwrap();
        guest.send_probes(window, 12, &mut random).unwrap();
        assert_eq!(guest.candidates.len(), CANDIDATES);
        assert_eq!(guest.turns.line().len(), 1);
        assert!(guest.candidates[..2].iter().all(|c| c.guest.as_ref().unwrap().waiting_for_challenge()));
        assert!(guest.take_handoff().is_none());
        let host_share = host.receive(peer, &packet(&sockets[1]), &guest.current, 13, &mut random)
            .unwrap().unwrap();
        guest.incoming(source, &host_share, window, 14, &mut random).unwrap();
        guest.send_probes(window, 15, &mut random).unwrap();
        assert!(guest.selected.unwrap().provisional);
        let reply = host.receive(peer, &packet(&sockets[1]), &guest.current, 16, &mut random)
            .unwrap().unwrap();
        guest.incoming(source, &reply, window, 17, &mut random).unwrap();
        let admitted = guest.take_handoff().unwrap().authenticated;
        assert_eq!(admitted.peer, source);
        assert!(host.confirm_sent(peer, &reply, 18).unwrap().0.session_key() == admitted.session_key());
    }

    #[test]
    fn invalid_alternate_confirm_preserves_original_and_valid_alternate_is_adopted_once() {
        let utc = 37_800;
        let room = setup(Side::Guest, utc);
        let keys = &room.current;
        let endpoint = |port| SocketAddrV4::new(Ipv4Addr::LOCALHOST, port);
        let (host_addr, guest_addr, reflexive_host, reflexive_guest) =
            (endpoint(1), endpoint(2), endpoint(3), endpoint(4));

        for valid_alternate in [false, true] {
            let mut guest = Guest::new(host_addr, keys, 0, &mut random).unwrap();
            let mut host = Host::new(0, &mut random).unwrap();
            let hello = *guest.outbound(0).unwrap();
            guest.note_sent();
            let challenge = host.receive(guest_addr, &hello, keys, 1, &mut random)
                .unwrap().unwrap();
            guest.receive(host_addr, &challenge, keys, 2, &mut random).unwrap();
            let share = *guest.outbound(2).unwrap();
            let host_share = host.receive(guest_addr, &share, keys, 3, &mut random)
                .unwrap().unwrap();
            guest.receive(host_addr, &host_share, keys, 4, &mut random).unwrap();
            let proof = *guest.outbound(4).unwrap();
            guest.note_sent();
            let mut bad_context = Frame::parse(&proof).unwrap().context;
            bad_context.slot = PREVIOUS;
            let wrong = bad_context.packet(Message::GuestConfirm, &[0; 32]);
            assert!(host.receive(reflexive_guest, &wrong, keys, 5, &mut random).unwrap().is_none());
            if !valid_alternate {
                let bad = Frame::parse(&proof).unwrap().context.packet(Message::GuestConfirm, &[0; 32]);
                assert!(matches!(host.receive(reflexive_guest, &bad, keys, 5, &mut random),
                    Err(HandshakeError::InvalidProof)));
                assert!(host.receive(reflexive_guest, &proof, keys, 6, &mut random).unwrap().is_none());
            }
            let from_guest = if valid_alternate { reflexive_guest } else { guest_addr };
            let final_packet = host.receive(from_guest, &proof, keys, 7, &mut random)
                .unwrap().unwrap();
            let from_host = if valid_alternate { reflexive_host } else { host_addr };
            let wrong_ip = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), from_host.port());
            guest.receive(wrong_ip, &final_packet, keys, 8, &mut random).unwrap();
            assert!(guest.take_admitted().is_none());
            if !valid_alternate {
                let bad = Frame::parse(&final_packet).unwrap().context.packet(Message::HostConfirm, &[0; 32]);
                assert!(matches!(guest.receive(reflexive_host, &bad, keys, 8, &mut random),
                    Err(HandshakeError::InvalidProof)));
                guest.receive(reflexive_host, &final_packet, keys, 9, &mut random).unwrap();
                assert!(guest.take_admitted().is_none());
            }
            guest.receive(from_host, &final_packet, keys, 10, &mut random).unwrap();
            let admitted = guest.take_admitted().unwrap();
            let (host_key, mut replay) = host.confirm_sent(from_guest, &final_packet, 10).unwrap();
            assert_eq!(host_key.peer, from_guest);
            assert_eq!(admitted.peer, from_host);
            assert!(host_key.session_key() == admitted.session_key());
            guest.receive(from_host, &final_packet, keys, 11, &mut random).unwrap();
            assert!(guest.take_admitted().is_none());
            assert!(replay.reply(endpoint(5), &proof, 11).is_none());
            assert!(replay.reply(from_guest, &proof, 11).is_some());
            assert!(replay.reply(from_guest, &proof, 5_011).is_none());
        }
    }

    #[test]
    fn taking_native_socket_preserves_binding_and_queued_gameplay() {
        let room = setup(Side::Guest, 37_800);
        let binding = room.bound();
        let peer = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        peer.send_to(b"pending", binding).unwrap();
        let socket = room.into_native_socket().unwrap();
        assert_eq!(socket_addr(&socket), binding);
        assert!(UdpSocket::bind(binding).is_err());
        socket.set_nonblocking(false).unwrap();
        socket.set_read_timeout(Some(std::time::Duration::from_secs(1))).unwrap();
        let mut bytes = [0; 8];
        let (len, source) = socket.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..len], b"pending");
        assert_eq!(source, peer.local_addr().unwrap());
        drop(socket);
        assert!(UdpSocket::bind(binding).is_ok());
    }
}

#[cfg(test)]
#[path = "driver/nat_fixture.rs"]
mod nat_fixture;

#[cfg(test)]
#[path = "driver/lan_fixture.rs"]
mod lan_fixture;
#[cfg(test)]
#[path = "driver/hour_fixture.rs"]
mod hour_fixture;
#[cfg(test)]
#[path = "driver/ports_fixture.rs"]
mod ports_fixture;
#[cfg(test)]
#[path = "driver/find_fixture.rs"]
mod find_fixture;
#[cfg(test)]
mod cross_room_fixture;

#[cfg(test)]
mod cold_gate;

#[cfg(all(
    feature = "host-test-fixtures",
    debug_assertions,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
pub mod witness_fixture;

#[cfg(test)]
mod planned_fixtures;

#[cfg(test)]
mod admission_fixtures;

/// Ruling 1267: the carried-join fixture for product host tests.
#[cfg(any(test, all(
    feature = "host-test-fixtures",
    debug_assertions,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
)))]
pub mod admission_fixture;

#[cfg(any(test, all(
    feature = "host-test-fixtures",
    debug_assertions,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
)))]
pub mod recertification_fixture;

#[cfg(any(test, all(
    feature = "host-test-fixtures",
    debug_assertions,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
)))]
pub mod private_transfer_fixture;
