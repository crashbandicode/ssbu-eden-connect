//! Direct links between the guests of a room by code.
//!
//! The host stays every guest's way into the room. It also tells each guest, over that
//! guest's sealed control channel, who is in the room (the roster) and which room address
//! each member has (the map), and gives every two guests one secret between them (an
//! introduction). With it the two seal the room packets they send each other, so the host
//! forwards those unread, and they try to prove a route straight to each other. Once both
//! proved it, packets travel that route; a packet the other end does not acknowledge goes
//! through the host again, the very same sealed bytes, in order, and the link stays on the
//! host until the route is proved again. The adapter paces that recovery (Ruling 747:
//! probes 1, 3, 7, 15 and 31 s after the loss, then one every 30 to 60 s, within its
//! room send limits); a proved route takes the packets back by the same ordered cutover.
//!
//! The adapter owns the keys, the proof, the sequence numbers and the acknowledgement.
//! This module decides when to probe, when to give a route up, and what is sent where.
//! Nothing here may log an identity, an address or a key.

use eden_mainline_adapter::secure::{
    member_control::{Introduction, MemberControl, MemberSide, Roster, RosterAddresses, CONTROL_OVERHEAD, PAIR_CANDIDATES_MAX, RELAY_CONSENT_BYTES, RELAY_GRANT_BYTES},
    relay::{Consent, EndpointPath, RelayLegSample, Standby, RELAY_RELEASE_BYTES},
    pair_session::{PairPacket, PairSession, PAIR_OVERHEAD, PAIR_PAYLOAD_MAX},
    authority::{AuthorityRoster, Ballot, Lease, RosterTransition, Voter, VoterIdentity},
    certification::{CertificationMember, DepartureVote},
    planned_handover::{Manifest, PlannedHandover, Preparation, Retirement, PREPARATION_BYTES, PREPARE_MESSAGE_BYTES, RETIREMENT_BYTES},
    reachability::{Collection, HandoverAsk, Reachability, Reports, CONTEXT_BYTES, DIRECT_EVIDENCE_MS, REPORT_BYTES},
    pair_handover::RetainedPairs,
    shadow_control::{installed_report, InstalledSurvivors, ShadowControl},
    authority_control::{Message, HEADER_BYTES as MESSAGE_HEADER, LEASE_CERTIFICATE, LEASE_VOTE, PLANNED_ABORT, PLANNED_PREPARE, PLANNED_RETIRE, PRIOR_COHORT, PRIVATE_TRANSFER_CERTIFICATE, PRIVATE_TRANSFER_VOTE, REACHABILITY_COLLECTION, REQUEST, SUCCESSOR_ATTACHED, TRANSITION_CERTIFICATE, TRANSITION_PROPOSAL, TRANSITION_VOTE},
    migration::{MigrationState, Successor, SNAPSHOT_BYTES},
    pairs::{Flight, PairIdentity, Transport, PROBE_LEN},
    recovery::{is_direct_recovery, RecoverySends},
    timing::TimingConfig,
    relay::FrameClass,
    wire_view::{self, FrameView, MemberKind, PairKind},
};
use std::{
    collections::VecDeque,
    net::{Ipv4Addr, SocketAddrV4},
    sync::{atomic::{AtomicU32, Ordering::Relaxed}, Arc, Mutex},
};
use zeroize::Zeroizing;

use crate::model::{CONTROL_MESSAGE, MEMBER_ID};
use crate::p2p::participant::{self, allocate::{self, RELAY_BIT}, consent, Carrier as _, Nonce, Opened, Participant, FORWARD_SLOTS, NONCES, STANDBY};
use crate::p2p::authority::{half_of, kind, prior, prior_of, same, without, Candidacy, Change, Elector, MESSAGE_MAX};
use crate::p2p::addressing::Addressing;
use crate::game_integration::RoomAddressing;
use crate::proxy::Route;

type Id = [u8; MEMBER_ID];

/// Stage 3b: replacement legs, pair drain and the retained set (Ruling 730 option (a)).
mod retain;
pub(crate) mod standby;
/// Ruling 754's exception: the private voluntary transfer.
mod private;
/// R828 ACK-path trace: counters and lines only, read by no decision.
mod ack_trace;
/// Ruling 1250 Goal A: the creator's own pair links.
mod own;
/// 0.3.4: a pair's first packets, until its introduction is there.
mod early;
use ack_trace::{bump, AckTrace, StreamTrace};
use own::Own;
use early::Early;
use private::Private;
use retain::{Keep, Leg, Owner, Stage, BOUNDED};
pub(crate) use retain::Carrier;

/// The other guests one guest can have a link to.
const LINKS: usize = 7;
/// SSC's existing pair setup profile, selected through the core's whole-profile check
/// (Ruling 855): 500 ms between probes, 12 s per introduction. A crossed or changed pair is
/// no profile, and the build stops here.
const TIMING: TimingConfig = match TimingConfig::new(500, 12_000) {
    Some(profile) => profile,
    None => panic!("SSC setup timing is not a core profile"),
};
/// How long two introduced guests may take to prove a route. The adapter's upper bound.
const PROVE_MS: u32 = TIMING.introduction_lifetime_ms();
/// The time between two probes of one link. The adapter allows twelve per introduction.
const PROBE_EVERY_MS: u64 = TIMING.probe_interval_ms() as u64;
// The values the profile replaced, unchanged.
const _: () = assert!(PROVE_MS == 12_000 && PROBE_EVERY_MS == 500);
/// Maximum interval without cumulative ACK progress while data is outstanding.
/// Direct falls back. Relay use of this shared value is pending operator approval
/// (R807). A slow two-leg round trip can trigger an ordered hub copy of the
/// retained prefix. It does not revoke the relay or restart direct recovery.
const ACK_WAIT_MS: u64 = 250;
/// Approved by the operator 2026-12-26 (Ruling 828, pair-direct-hold): the ACK_WAIT_MS
/// timeouts in a row, with no evidence that the direct route carries, that give a direct
/// link up. Each earlier one sends the unacknowledged frames through the host as well and
/// keeps the route; a frame acknowledged that went only straight, or a repeated
/// acknowledgement, starts the count again. Bound (Ruling 828 condition): one host copy
/// per timeout of at most DIRECT_WINDOW frames, one hedge per return to direct, and the
/// return itself stays with the adapter's recovery schedule.
const ACK_STRIKES: u8 = 2;
/// The adapter's direct window (`secure::wire_view::DIRECT_WINDOW`): `send_blocked` never
/// lets a link have more frames out straight and unacknowledged.
const DIRECT_WINDOW: usize = wire_view::DIRECT_WINDOW;
// Refactor R2: the core's values equal the literals they replaced.
const _: () = assert!(DIRECT_WINDOW == 8 && HAND_OVER_MS == 20_000);
/// The pair datagrams one worker pass keeps for the links: the socket's read budget.
pub(crate) const HELD: usize = 32;
/// Ruling 1285 C: the held places admission datagrams may take at most.
const ADMISSION_HELD: usize = HELD / 2;
/// The largest control frame: a roster.
const ROSTER_FRAME: usize = 8 + MEMBER_ID + 8 * MEMBER_ID + CONTROL_OVERHEAD;
/// 0.3.2 admission (R1259 F): the largest control the creator seals for a carrying member, an
/// admission flight (EDMI 23), on the wire. Replaced by the core's own maximum with its ABI.
pub(crate) const ADMISSION_FRAME_MAX: usize = 196;
const _: () = assert!(crate::model::ADMISSION_MTU as usize == eden_mainline_adapter::secure::ADMISSION_DATAGRAM_MAX);
const _: () = assert!(ADMISSION_FRAME_MAX == eden_mainline_adapter::secure::ADMISSION_CONTROL_MAX);
/// The largest control the creator seals for one member: a roster, or an admission flight.
const CONTROL_FRAME: usize = if ADMISSION_FRAME_MAX > ROSTER_FRAME { ADMISSION_FRAME_MAX } else { ROSTER_FRAME };
/// R7: a roster frame's header (control magic, version 1, roster kind 2). A frame of this kind
/// the core opens to no new roster is a lane-list refresh it already took.
const ROSTER_HEADER: &[u8; 6] = b"EDMI\x01\x02";
/// The largest pair frame.
pub(crate) const PAIR_FRAME: usize = PAIR_OVERHEAD + PAIR_PAYLOAD_MAX;
/// The first byte of a room packet, the only thing a pair frame carries.
const PACKET: u8 = 5;
/// Ruling 1002 C4 (G1 contract): the largest room packet a stream frame carries, after its
/// 8-byte feedback figure, within the pair's 1,024-byte plaintext.
const STREAM_PAYLOAD_MAX: usize = PAIR_PAYLOAD_MAX - 8;
/// How long a hand-over may take, from the cohort's first message to the note of the
/// member that took the room. A member's vote for the creator's lease holds five seconds,
/// and it votes the creator out only after that. The core's planned-transfer window
/// (`secure::wire_view::PLANNED_TRANSFER_MS`): a member accepts a planned transfer only that
/// long. SSC's succession and joint-vote windows use the same figure (unchanged).
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) const HAND_OVER_MS: u64 = wire_view::PLANNED_TRANSFER_MS;
/// The largest sealed authority message.
const AUTHORITY_FRAME: usize = MESSAGE_MAX + CONTROL_OVERHEAD;
/// The member-control headers of an authority message (EDMI 7) and of a certification
/// frame (EDMI 11). Routing hints only; the member control opens the frame.
const AUTHORITY_HEADER: &[u8; 6] = &participant::member_header(MemberKind::Authority);
const CERTIFICATION: &[u8; 6] = &participant::member_header(MemberKind::Certification);
/// The room's last state, sealed for one member.
#[cfg_attr(not(test), allow(dead_code))]
const STATE_FRAME: usize = SNAPSHOT_BYTES + CONTROL_OVERHEAD;
/// How long a member that stays waits, per place before it in the cohort, until it asks
/// for the room's lease itself. The first in line asks at once.
const TURN_MS: u64 = 1_000;
/// How long a member waits for the votes on its request before it asks again.
const ASK_AGAIN_MS: u64 = 2 * TURN_MS;
/// While the vote is open the same sealed request goes again this often to whoever did not
/// answer, and a majority alone closes it only after `VOTE_WAIT_MS`. A member that never
/// voted follows nobody: with three that stay, one lost datagram left the third behind.
const REQUEST_AGAIN_MS: u64 = 100;
const VOTE_WAIT_MS: u64 = 1_000;
/// The authority messages of other members one pass keeps.
const MAIL: usize = 16;

/// What the room's creator does to its own room while it hands it over. The room worker
/// gives the adapter's driver; nothing here reaches it otherwise.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) trait Chair {
    /// The room stops admitting for the planned transfer `manifest`: no new handshake,
    /// reservation, attach or publication; installed seats and forwarding go on.
    fn freeze(&mut self, manifest: [u8; 32], now: u64) -> bool;
    /// The frozen transfer `manifest` is given up before retirement: the room serves under
    /// its creator again. Admission comes back only with a fresh positive waiting visit.
    fn cancel(&mut self, manifest: [u8; 32]) -> bool;
    /// The attempt's voter roster (EDMI kind 10: the cohort and the frozen attempt's
    /// digest) sealed for the member of `control`, before any state of the attempt: the
    /// adapter's `seal_planned_voter_roster`. The creator holds no lease and asks no vote.
    fn roster(&mut self, control: &mut MemberControl, cohort: &AuthorityRoster, voter: &Voter, now: u64, out: &mut [u8]) -> Option<usize>;
    /// The room's last state, sealed for the member of `control`: its length in `out`.
    fn state(&mut self, control: &mut MemberControl, now: u64, out: &mut [u8]) -> Option<usize>;
    /// The attempt's manifest over the state just sealed (the frozen attempt is the one of
    /// `collection`, its graph `graph`), and the creator's signed commitment to it: the
    /// Prepare (EDAE 11) for every survivor and the collector of their Installed reports.
    /// Set `cancel` as soon as the seal replaces the freeze anchor. Signing and collecting
    /// can still fail after that, and the adapter now accepts only the new digest.
    fn prepare(&mut self, collection: Collection, cohorts: [&AuthorityRoster; 3], graph: (&Roster, Reachability), voter: &Voter, now: u64, cancel: &mut [u8; 32]) -> Option<Box<Prepared>>;
    /// The creator fences itself for good, then signs its retirement: the adapter's
    /// `retire_planned_ready`, which checks the exact authenticated Installed set itself.
    /// The same receipt again on a later call.
    fn retire(&mut self, plan: &PlannedHandover<'_>, voter: &Voter, now: u64, installed: &dyn Installed) -> Option<[u8; RETIREMENT_BYTES]>;
    /// Step S8a: the permission for standby relay grants of the signed, live freeze of
    /// `plan` and `prepared`: the adapter's `plan_relay_standby`. A room without it grants
    /// no standby.
    fn relay_standby(&mut self, _plan: &PlannedHandover<'_>, _prepared: &Prepared, _now: u64) -> Option<Standby> { None }
    /// R846: the on-demand reachability ask (EDAE 19) of the frozen attempt's `collection`,
    /// sealed for the member of `control` on its admitted control: the adapter's
    /// `seal_handover_reachability`. None leaves that member's report on its standing direct
    /// evidence, as before.
    fn reach_ask(&mut self, _control: &mut MemberControl, _collection: Collection, _now: u64, _out: &mut [u8]) -> Option<usize> { None }

    /// 0.3.4: the members of the frozen `roster` that said they can host eight, one bit per
    /// place in it: the adapter's `hosts_eight_mask`. A Switch and an older Eden say nothing.
    fn hosts_eight(&self, _roster: &Roster) -> u8 { 0 }

    // The private voluntary transfer (Ruling 754's exception): the adapter's
    // `freeze_private_transfer` and `retire_private_transfer`. Strict by default: a room
    // without them declines a lost majority as before.

    /// The room freezes for a private transfer by its live coordinator `voter`: the
    /// attempt's collection nonce. None unless the room's policy is private-voluntary and
    /// the adapter finds the certified electorate's majority unavailable.
    fn freeze_private(&mut self, _voter: &Voter, _now: u64, _entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> Option<[u8; 16]> { None }
    /// As `retire`, against a strict majority of the survivors' `votes` (by member).
    fn retire_private(&mut self, _plan: &PlannedHandover<'_>, _voter: &Voter, _now: u64, _installed: &dyn Installed, _votes: &[Ballot]) -> Option<[u8; RETIREMENT_BYTES]> { None }

    // Background certification of the live electorate (Ruling 754): the adapter's
    // `certification_genesis_room`, `enable_certification`, `poll_certification`,
    // `send_certification`, `receive_certification`, `current_certification` and
    // `certified_predecessor`. Nothing here waits; a room without it answers none.

    /// The room id for the creator's genesis electorate, before any reservation.
    fn genesis(&self) -> Option<[u8; 16]> { None }
    /// Certification starts on `certified`: the genesis electorate or a successor's exact
    /// restored cohort.
    fn enable_certification(&mut self, _voter: &mut Voter, _certified: AuthorityRoster) -> bool { false }
    /// The chair's own share of a pass: ballots collected, a certificate installed.
    fn poll_certification(&mut self, _voter: &mut Voter, _now: u64) -> bool { false }
    /// At most one sealed certification frame for the member of `control`, given to
    /// `submit` (the bounded reliable queue). The adapter commits it only when queued.
    fn send_certification(&mut self, _control: &mut MemberControl, _now: u64, _submit: &mut dyn FnMut(&[u8]) -> bool) -> bool { false }
    /// A frame the member of `control` sent: its vote or its install acknowledgement.
    fn receive_certification(&mut self, _control: &mut MemberControl, _now: u64, _frame: &[u8]) -> bool { false }
    /// The certified electorate when it is the live one; None while a change is open.
    fn current_certification(&self) -> Option<AuthorityRoster> { None }
    /// The electorate certified last, even while the live roster is ahead of it.
    fn certified_predecessor(&self) -> Option<AuthorityRoster> { None }
    /// A member of `seat` said it leaves: the seat is free at once (the adapter's
    /// `release_for_certification`). Some while its old `control` may carry its vote on
    /// the change that takes it out, for five seconds at most.
    fn release_for_certification(&mut self, _seat: u64, _control: &MemberControl, _now: u64) -> Option<Departure> { None }
    /// At most one sealed frame of that exchange for the member that left.
    fn send_departure(&mut self, _control: &mut MemberControl, _departure: &mut Departure, _now: u64, _submit: &mut dyn FnMut(&[u8]) -> bool) -> bool { false }
    /// The vote of the member that left, on its old control. True once it counted.
    fn receive_departure(&mut self, _control: &mut MemberControl, _departure: &Departure, _now: u64, _frame: &[u8]) -> bool { false }
}

/// One certification frame for `member` behind the control byte, queued by `send` like any
/// sealed control message, and counted.
fn queue_for(message: &mut [u8], member: &Id, frame: &[u8], send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool, done: &mut Certifying) -> bool {
    let Some(out) = message.get_mut(..1 + frame.len()) else { return false };
    out[0] = CONTROL_MESSAGE;
    out[1..].copy_from_slice(frame);
    let queued = send(member, Some(out));
    if queued {
        done.frames += 1;
        done.bytes += out.len() as u32;
    }
    queued
}

/// How long a member that left may still give its vote: the adapter's departure token.
pub(crate) const LINGER_MS: u64 = 5_000;

/// The adapter's token for one graceful departure (Ruling 754 step 4). A test chair's
/// stands in without one.
pub(crate) struct Departure(Option<DepartureVote>);

impl Departure {
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn of(vote: DepartureVote) -> Self { Self(Some(vote)) }
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn vote(&mut self) -> Option<&mut DepartureVote> { self.0.as_mut() }
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn get(&self) -> Option<&DepartureVote> { self.0.as_ref() }
    #[cfg(test)]
    pub(crate) fn stand_in() -> Self { Self(None) }
}

/// A member that left and may still give its vote: its old control, until `until`.
struct Departed {
    member: Id,
    control: Box<MemberControl>,
    departure: Departure,
    until: u64,
}

/// What one certification pass sent, for the log and the traffic rows.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Certifying {
    pub(crate) frames: u32,
    pub(crate) bytes: u32,
    pub(crate) installed: bool,
}

/// Where a hand-over is.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum Handover {
    Running,
    /// A member that stays has the room. The creator's part is over.
    Done,
    /// The creator retired without confirmation in time. This alone does not
    /// establish whether the successor installed the room.
    Failed,
    /// Given up before the creator retired: the room goes on under its creator.
    Cancelled,
}

/// The collector of one prepared transfer's Installed reports (EDAE 13), one per survivor,
/// the new coordinator included: the adapter's `InstalledSurvivors`. It grants nothing.
pub(crate) trait Installed {
    /// A frame from the survivor's own old control. True only for that survivor's first
    /// authenticated report for this transfer; any other frame is left to the next handler
    /// with the control's receive sequence unspent.
    fn accept(&mut self, control: &mut MemberControl, frame: &[u8], workspace: &mut [u8]) -> bool;
    fn as_any(&self) -> &dyn std::any::Any;
}

impl Installed for InstalledSurvivors {
    fn accept(&mut self, control: &mut MemberControl, frame: &[u8], workspace: &mut [u8]) -> bool {
        control.accept_installed_survivor(frame, self, workspace)
    }

    fn as_any(&self) -> &dyn std::any::Any { self }
}

/// A signed Prepare, on the heap.
pub(crate) struct Prepared {
    /// The survivor the manifest's graph names.
    pub(crate) candidate: Id,
    /// The transfer digest every Installed report begins with.
    pub(crate) transfer: [u8; 32],
    /// The EDAE 11 authority message: manifest, then the signed receipt.
    pub(crate) message: Vec<u8>,
    pub(crate) installed: Box<dyn Installed>,
    /// What a survivor's ballot of a private transfer names: the adapter's reference over
    /// the signed receipt.
    pub(crate) reference: [u8; 32],
    /// The signed preparation receipt itself (step S8a: the standby is bound to it). Read
    /// by the console's driver only; the host tests' driver grants no standby.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) preparation: [u8; PREPARATION_BYTES],
}

/// One advisory on the old room control channel, like the leave notice
/// but never a leave, vote or receipt. No transfer data goes on the wire.
const STAYED: &[u8] = b"K";

/// The creator's side of a hand-over. On the heap: none of it is on the worker's frame.
#[cfg_attr(not(test), allow(dead_code))]
struct Transfer {
    /// The creator's own vote. Back in the hub when the attempt is cancelled: a retry
    /// registers the same cohort with the same key on the same controls.
    chair: Box<Elector>,
    /// The term the creator hosts under.
    term: u64,
    since: u64,
    /// What the room is frozen for: the freeze anchor of `nonce` until the Prepare, then
    /// the sealed manifest's digest. A cancel names it.
    manifest: [u8; 32],
    /// The attempt's collection nonce.
    nonce: [u8; 16],
    /// The live roster the attempt froze.
    roster: Roster,
    /// The joint change that moves the chair's certified electorate to the live cohort
    /// before anything else of the attempt (Ruling 737), until it is certified. None when
    /// the chair's cohort already is the live one.
    joint: Option<Box<Change>>,
    /// The chair gave its own vote for that change.
    joint_voted: bool,
    /// A private transfer (Ruling 754's exception) instead of a joint change: the
    /// certified electorate stays the chair's, the survivors approve.
    private: Option<Box<Private>>,
    /// The creator's signed Prepare, once the state was sealed for every member.
    prepared: Option<Box<Prepared>>,
    /// Installed reports accepted for it: one per survivor at most.
    reports: usize,
    /// The signed Retire, cached: a resend is these bytes and no others.
    retirement: Option<Box<[u8; RETIREMENT_BYTES]>>,
    /// The change that takes the creator out, once it is retired.
    change: Option<Box<Change>>,
    /// The creator gave its own vote for the change.
    voted: bool,
    /// The joint or private certificate was issued. A member can now have taken the room.
    certified: bool,
    attached: bool,
    /// Display hint only, from the candidate on its existing room connection.
    stayed: bool,
    failed: bool,
    /// Step S8a: the standby relay grant asked for once after the Prepare, and the one the
    /// pool made (None: no relayed pair of the candidate, or the core declined).
    standby_asked: bool,
    standby: Option<Box<participant::standby::Held>>,
    /// Ruling 835: the attempt's reachability collection (EDAE 9 with the attempt's nonce),
    /// asked of every survivor with the attempt's roster when two or more stay. None with one
    /// survivor: it reaches every other survivor by definition.
    reach: Option<Box<Reach>>,
    /// Distinguish missing or lost direct evidence from a manifest or install failure.
    reach_failed: bool,
}

// One row per bit in the core graph mask. The live roster below determines
// membership and eligibility, independently of the product seat limit.
type EdgeRows = [u8; u8::BITS as usize];

/// The survivors' reports for the attempt's collection (Ruling 835): the core files each
/// once, from its own member; `heard` counts them. `lost` are the pairs (by roster index,
/// both bits) whose fallback the hub carried since it asked: a report filed before cannot
/// revive that edge.
struct Reach {
    reports: Reports,
    heard: usize,
    lost: EdgeRows,
    /// When it was asked: the evidence window runs from here.
    asked: u64,
}

/// What one turn of the host's sealed control channels did.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct Announced {
    /// Members that were told the roster and the map.
    pub(crate) rosters: u8,
    /// Pairs that were introduced to each other.
    pub(crate) introductions: u8,
    /// Members that could not be told and leave the room.
    pub(crate) failed: u8,
    /// Relay grants (EDMI 14) told to an endpoint or a relay (participant relay, step S6).
    pub(crate) grants: u8,
}

/// A returning member can move its admission to a second ENet connection. The roster
/// and map are sealed once on its control and sent unchanged to that connection.
struct ReturnGreeting {
    generation: u64,
    roster: Box<[u8]>,
    addresses: Option<Box<[u8]>>,
}

struct Seat {
    seat: u64,
    member: Id,
    /// Where the host's room transport hears this member.
    address: SocketAddrV4,
    /// The sealed endpoint report belongs to this admission alone.
    local: Option<SocketAddrV4>,
    /// Its address in the room.
    room: Ipv4Addr,
    control: Box<MemberControl>,
    /// The host could not tell this member something. It was sent away and is passed over
    /// until its seat is released.
    retired: bool,
    /// The voting key it registered. Kept for a hand-over; an ordinary room asks no votes.
    voter: Option<VoterIdentity>,
    /// A member that stayed when the room was handed over to this host: it has yet to
    /// come back from the address it had and say that it follows.
    away: bool,
    /// A member that stayed, away or back: its seat came with the room, not by the code.
    kept: bool,
    /// A valid return note reserves the Join, but does not create an ENet member.
    proved: bool,
    /// Do not spend a roster twice when CONNECT and Join land on different turns.
    greeted: u64,
    return_greeting: Option<Box<ReturnGreeting>>,
    /// The relay consent snapshot this member was last told (participant relay, step S3).
    consent: Option<Consent>,
    /// Ruling 1007 4: the room transport's round trip to this member, as ENet keeps it (0:
    /// no sample yet).
    rtt_ms: u16,
    rtt_variance_ms: u16,
    loss_basis_points: u16,
    /// 0.3.2 admission (R1260 A): false for a member whose room connection runs through a
    /// carrying member. Its transport address is then the carrier's and is never a candidate.
    direct: bool,
    /// The guest's own observed address the carrier reported (R1259 B): an untrusted hint, only
    /// for the introductions to the other members.
    hint: Option<SocketAddrV4>,
}

/// The host's side: one control channel per guest that joined the room.
pub(crate) struct Hub {
    /// The host's own identity in the roster, drawn for the first roster and fixed for
    /// the room.
    creator: Option<Id>,
    /// The roster generation the members were last told.
    announced: u64,
    /// The seats the adapter committed.
    committed: Vec<u64>,
    seats: Vec<Seat>,
    /// The pairs that hold an introduction. A pair is introduced once; a later roster
    /// leaves its link as it is.
    introduced: Vec<allocate::ObservedPair>,
    /// The hand-over this room's creator began. A room has one, and no roster after it.
    transfer: Option<Box<Transfer>>,
    /// The creator's vote between attempts: kept from a cancelled attempt (its cohort is
    /// registered for planned transfers only), or this host's own vote from when it was a
    /// member, for a room handed over to it. Its cohort is the electorate certified last; a
    /// later attempt over a changed live cohort moves it by a joint change (Ruling 737),
    /// unless at most half of it remains.
    chair: Option<Box<Elector>>,
    /// Where the last cancelled hand-over stood, for the log. A later attempt may begin.
    cancelled: Option<&'static str>,
    /// Why the last call to begin a hand-over began nothing although every member was
    /// ready, for the log; and how many times the chair's certified
    /// electorate lacked a majority (Ruling 738 item 2: declined before anything, the room serves on).
    declined: Option<&'static str>,
    majority_lost: u32,
    /// A room that was handed over to this host: what the note of a member that follows
    /// reads once opened.
    proof: Option<Box<[u8]>>,
    /// When this host took the room. The members that stayed have twenty seconds from here.
    taken: Option<u64>,
    /// The room was handed over to this host by a planned transfer, which the adapter
    /// activated unarmed: it admits and hands over like any room by code.
    activated: bool,
    /// Members that said they leave and may still give their vote on the change that
    /// takes them out (Ruling 754 step 4): each seat is free already. Five seconds at most.
    departed: Vec<Departed>,
    /// The coordinator's part in participant relaying (DESIGN F): the allocation pool and
    /// consent snapshot from step S3. None until then; the coordinator itself never relays.
    participant: Option<Box<Participant>>,
    /// Ruling 1250 Goal A: the creator's own links to the members that agreed creator links.
    own: Option<Box<Own>>,
    /// The invitations of this host to the members that stayed, when they last went and how
    /// often they still go (`invite`).
    invited: (Vec<Invitation>, u64, u8),
}

/// A new host's sealed lease certificate for one member that stayed, and its proved endpoint.
pub(crate) type Invitation = (Id, SocketAddrV4, Box<[u8]>);

/// A member misses the new host for good without its invitation, and one datagram can be lost:
/// it goes again this often, this many times, until the member is back.
const INVITE_EVERY_MS: u64 = 100;
const INVITE_TIMES: u8 = 10;

impl Hub {
    pub(crate) fn new() -> Self {
        Self { creator: None, announced: 0, committed: Vec::new(), seats: Vec::new(), introduced: Vec::new(), transfer: None, chair: None, cancelled: None, declined: None, majority_lost: 0, proof: None, taken: None, activated: false, departed: Vec::new(), participant: None, own: None, invited: Default::default() }
    }

    /// Why the last hand-over that the members were ready for began nothing, and how many
    /// were declined because the certified electorate lacked a majority.
    pub(crate) fn declined(&self) -> (Option<&'static str>, u32) { (self.declined, self.majority_lost) }

    /// The host's side of a room that was handed over to this console, a guest of it until
    /// now: it is in the roster under the identity it had, and keeps the vote it had, whose
    /// cohort the members that stayed certified: its own hand-over later is asked of them.
    pub(crate) fn taken(own: Id, proof: Box<[u8]>, chair: Option<Box<Elector>>, now: u64) -> Self {
        Self { creator: Some(own), proof: Some(proof), taken: Some(now), chair, ..Self::new() }
    }

    pub(crate) fn restored(&self) -> bool { self.taken.is_some() && !self.activated }

    /// Whether this host may hand its room to somebody who stays. The room's creator always. A
    /// host that took the room over only while everybody in it can move to a new host once more
    /// (`moves_again`: who said so in the join, one bit per place in the roster). An older
    /// version cannot: it would let this host retire and then never vote for the next one.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn hands_on(&self, generation: Option<u64>, moves_again: &dyn Fn(&Roster) -> u8) -> bool {
        if self.taken.is_none() { return true; }
        let (Some(creator), Some(generation)) = (self.creator, generation) else { return false };
        let Some((roster, _)) = Self::told(&self.seats, generation, creator, Ipv4Addr::UNSPECIFIED) else { return false };
        let can = moves_again(&roster);
        roster.members().iter().enumerate().all(|(place, member)| *member == creator || can & 1 << place != 0)
    }

    /// The adapter activated the planned transfer this host took the room by.
    pub(crate) fn activated(&mut self) { self.activated = true; }

    /// This host invited the members that stayed (`Pairs::report`) at `now`: `invite_again`
    /// repeats the same sealed bytes to each that is not back yet.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn invite(&mut self, invited: Vec<Invitation>, now: u64) { self.invited = (invited, now, INVITE_TIMES); }

    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn invite_again(&mut self, now: u64, send: &mut dyn FnMut(SocketAddrV4, &[u8])) {
        let Self { invited: (invited, last, left), seats, .. } = self;
        if invited.is_empty() || now.saturating_sub(*last) < INVITE_EVERY_MS { return; }
        (*last, *left) = (now, left.saturating_sub(1));
        invited.retain(|(member, ..)| seats.iter().any(|seat| seat.member == *member && seat.away && !seat.retired));
        for (_, to, frame) in invited.iter() { send(*to, frame); }
        if *left == 0 { invited.clear(); }
    }

    /// The room can already be activated while the old client still owns the
    /// shared socket for its final report. Do not give both a read turn.
    pub(crate) fn hold_socket(&self, reporting: bool) -> bool {
        reporting || self.restored()
    }

    /// The member whose seat came with the room, away or back, and the room address it
    /// keeps. None for a seat that a
    /// player holds by the code.
    pub(crate) fn keeps(&self, seat: u64) -> Option<(Id, Ipv4Addr)> {
        self.seats.iter().find(|held| held.seat == seat && held.kept).map(|held| (held.member, held.room))
    }

    /// The Join on the connection of `seat`, from its nickname's length to its version.
    /// None for a seat held by the code: there the code's proof decides. For the seat of a
    /// member that stayed, whether that member is back and asks for the room address it
    /// had, which follows the nickname. It gets no other, and nobody else gets that one.
    pub(crate) fn rejoins(&self, seat: u64, join: &[u8]) -> Option<bool> {
        let held = self.seats.iter().find(|held| held.seat == seat && held.kept)?;
        let asked = join.get(..4).and_then(|size| join.get(4 + u32::from_be_bytes(size.try_into().ok()?) as usize..)?.get(..4));
        Some(held.proved && asked == Some(&held.room.octets()[..]))
    }

    /// Until the Join succeeds the server has no member to send introductions to.
    pub(crate) fn rejoined(&mut self, seat: u64) -> bool {
        let Some(held) = self.seats.iter_mut().find(|held| held.seat == seat && held.kept && held.away && held.proved) else { return false };
        held.away = false;
        held.return_greeting = None;
        if held.greeted != self.announced { self.announced = 0; }
        true
    }

    pub(crate) fn accepting_returns(&self, now: u64) -> bool {
        self.taken.is_some_and(|at| now.saturating_sub(at) <= HAND_OVER_MS)
    }

    /// The seat of a member that stayed and has not come back twenty seconds after this
    /// host took the room, for the caller to let go of. One per call.
    pub(crate) fn absent(&self, now: u64) -> Option<u64> {
        if now.saturating_sub(self.taken?) <= HAND_OVER_MS { return None; }
        self.seats.iter().find(|held| held.away).map(|held| held.seat)
    }

    /// The first word to a member that stayed, for the connection that comes from the
    /// address it had: the roster under this host and the map, each as a room message
    /// sealed for that member alone. Once per member; the others get theirs the same way,
    /// so the room's ordinary roster turn has nothing left to tell at `generation`.
    pub(crate) fn greet(&mut self, seat: u64, generation: Option<u64>, own: Ipv4Addr) -> Option<[Box<[u8]>; 2]> {
        let (creator, generation) = (self.creator?, generation?);
        let (roster, map) = Self::told(&self.seats, generation, creator, own)?;
        let held = self.seats.iter_mut().find(|held| held.seat == seat && held.away && !held.retired)?;
        let mut message = [0; 1 + CONTROL_FRAME];
        message[0] = CONTROL_MESSAGE;
        if held.return_greeting.as_ref().is_none_or(|old| old.generation != generation) {
            let n = held.control.seal_roster(roster, &mut message[1..])?;
            held.return_greeting = Some(Box::new(ReturnGreeting {
                generation,
                roster: message[..1 + n].into(),
                addresses: None,
            }));
        }
        let cached = held.return_greeting.as_mut()?;
        if cached.addresses.is_none() {
            let n = held.control.seal_addresses(map, &mut message[1..])?;
            cached.addresses = Some(message[..1 + n].into());
        }
        let greeting = [cached.roster.clone(), cached.addresses.as_ref()?.clone()];
        held.greeted = generation;
        // CONNECT, Join and the first intent can all precede the next full worker pass.
        self.ensure_pool(roster);
        Some(greeting)
    }

    /// One empty pool per live scope. A follower greeted before a roster change
    /// can force a catch-up announcement after others already sent their intent.
    /// That reannouncement must not erase their rows or restart the revision.
    fn ensure_pool(&mut self, roster: Roster) {
        if self.restored() { return; }
        let Some(seat) = self.seats.first() else { return };
        let grant = seat.control.grant();
        let party = self.participant.get_or_insert_with(Participant::new);
        if party.coordinator.as_deref().is_some_and(|old| old.covers(&roster, grant.room, grant.coordinator_generation)) { return; }
        let mut pool = consent::Coordinator::new(roster, grant.room, grant.coordinator_generation, grant.capacity);
        // Pairs still on the hub stay fallen; no selection evidence crosses (S6b).
        if let (Some(pool), Some(old)) = (pool.as_deref_mut(), party.coordinator.as_deref()) { pool.keep_fallen(old); }
        party.coordinator = pool;
    }

    /// A sealed frame from the connection that came from the address of a member that
    /// stayed, before it is a member again. Its voting key is kept. True for its note
    /// that it follows this host, once: from then on the connection is that member.
    pub(crate) fn returning(&mut self, seat: u64, frame: &[u8]) -> bool {
        let (Some(proof), Some(held)) = (self.proof.as_deref(), self.seats.iter_mut().find(|held| held.seat == seat && held.away && !held.proved)) else { return false };
        if let Some(voter) = held.control.open_voter_key(frame) {
            held.voter = Some(voter);
            return true; // Consumed key, still away until proof and Join.
        }
        if held.voter.is_none() { return false; }
        let mut plain = [0; 64];
        let back = held.control.open_authority_message(frame, &mut plain).is_some_and(|n| plain[..n] == *proof);
        held.proved = back;
        back
    }

    /// The roster of `generation` under `creator`, and the room address of each in it.
    fn told(seats: &[Seat], generation: u64, creator: Id, own: Ipv4Addr) -> Option<(Roster, RosterAddresses)> {
        let mut members = [[0; MEMBER_ID]; 8];
        members[0] = creator;
        for (slot, seat) in members[1..].iter_mut().zip(seats) { *slot = seat.member; }
        members[..seats.len() + 1].sort_unstable();
        let roster = Roster::new(generation, creator, members)?;
        let mut map = RosterAddresses { generation, addresses: [Ipv4Addr::UNSPECIFIED; 8] };
        for (slot, member) in map.addresses.iter_mut().zip(roster.members()) {
            *slot = seats.iter().find(|seat| seat.member == *member).map_or(own, |seat| seat.room);
        }
        Some((roster, map))
    }

    /// A member that stayed in a room that was handed over: the seat the adapter restored
    /// for it, where it is heard, the room address it keeps and its channel to this host.
    /// The links the members had to each other ended with their creator's channels: every
    /// two of them are introduced again, once both are back.
    pub(crate) fn kept(&mut self, seat: u64, address: SocketAddrV4, room: Ipv4Addr, control: Box<MemberControl>) -> Option<Id> {
        let member = self.seated(seat, address, room, control)?;
        self.committed(seat);
        if let Some(held) = self.seats.last_mut() { (held.away, held.kept) = (true, true); }
        Some(member)
    }

    /// The adapter committed `seat`.
    pub(crate) fn committed(&mut self, seat: u64) {
        if !self.committed.contains(&seat) { self.committed.push(seat); }
    }

    /// The member in `seat` joined the room from `address` and was given the room address
    /// `room`; `control` is its channel.
    pub(crate) fn seated(&mut self, seat: u64, address: SocketAddrV4, room: Ipv4Addr, control: Box<MemberControl>) -> Option<Id> {
        self.seated_with_report(seat, address, room, control, None)
    }

    pub(crate) fn seated_with_report(&mut self, seat: u64, address: SocketAddrV4, room: Ipv4Addr, control: Box<MemberControl>, local: Option<SocketAddrV4>) -> Option<Id> {
        if self.seats.len() == LINKS || self.seats.iter().any(|held| held.seat == seat) { return None; }
        let member = control.grant().member;
        self.seats.push(Seat { seat, member, address, local, room, control, retired: false, voter: None, away: false, kept: false, proved: false, greeted: 0, return_greeting: None, consent: None, rtt_ms: 0, rtt_variance_ms: 0, loss_basis_points: 0, direct: true, hint: None });
        Some(member)
    }

    /// 0.3.2 admission: a member whose room connection runs through a carrying member, heard at
    /// `address` (its logical route), with the observed `hint` the carrier reported.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn seated_tunneled(&mut self, seat: u64, address: SocketAddrV4, room: Ipv4Addr, control: Box<MemberControl>, hint: Option<SocketAddrV4>) -> Option<Id> {
        let member = self.seated_with_report(seat, address, room, control, None)?;
        if let Some(held) = self.seats.last_mut() { (held.direct, held.hint) = (false, hint); }
        Some(member)
    }

    /// The room server forwarded pair `frame` from member `from` to member `to` (step S6b):
    /// the coordinator's own observation of a pair on the hub. Nothing without relay state.
    pub(crate) fn carried(&mut self, from: &Id, to: &Id, frame: &[u8]) {
        let coordinator = self.participant.as_deref_mut().and_then(|party| party.coordinator.as_deref_mut());
        // Ruling 835: a hand-over under way hears the pair's fallback too.
        if coordinator.is_none() && self.transfer.is_none() { return; }
        let members = if from < to { (*from, *to) } else { (*to, *from) };
        let Some(pair) = self.introduced.iter_mut().find(|held| held.members == members) else { return };
        let Some(kind) = pair.observe(from, frame) else { return };
        if kind == allocate::PAIR_FALLBACK {
            if let Some(transfer) = self.transfer.as_deref_mut() { Self::fell_back(transfer, from, to); }
        }
        if let Some(coordinator) = coordinator { coordinator.carried(from, to, kind); }
    }

    /// A pair's sealed STREAM copy. Both controls must still be current and the core
    /// must accept the chair grant before the ordinary room transport sees this copy.
    #[inline(never)]
    pub(crate) fn forward_chair(&mut self, from: &Id, to: &Id, frame: &[u8], submit: &mut dyn FnMut() -> bool) -> bool {
        if self.transfer.is_some() { return false; }
        let Self { seats, participant, .. } = self;
        let control = |member: &Id| seats.iter().find(|seat| {
            &seat.member == member && !seat.retired && !seat.away && seat.control.room_routing()
        }).map(|seat| &*seat.control);
        let (Some(from), Some(to), Some(pool)) = (control(from), control(to),
            participant.as_deref_mut().and_then(|party| party.coordinator.as_deref_mut())) else { return false };
        pool.forward_chair(from, to, frame, submit)
    }

    /// A frame a member sent the host on its sealed channel: its voting key, once. The
    /// adapter takes it only from the member's own committed seat. Off the admission path:
    /// nothing waits for it.
    pub(crate) fn heard(&mut self, member: &Id, frame: &[u8]) -> bool {
        let Some(seat) = self.seats.iter_mut().find(|seat| seat.member == *member && !seat.retired) else { return false };
        if let Some(voter) = seat.control.open_voter_key(frame) {
            seat.voter = Some(voter);
            return true;
        }
        // Ruling 835: a survivor's report for the attempt's collection, before the relay pool
        // looks: the core checks the kind before it spends the control's sequence, so any
        // other frame is left whole. Only until the Prepare.
        let open = self.transfer.as_deref_mut().filter(|transfer| !transfer.failed && transfer.prepared.is_none()).and_then(|transfer| transfer.reach.as_deref_mut());
        if let Some(reach) = open.filter(|_| frame.len() == allocate::REACH_FRAME) {
            let mut plain = [0; MESSAGE_HEADER + REPORT_BYTES];
            if seat.control.accept_reachability_report(frame, &mut reach.reports, &mut plain) {
                reach.heard += 1;
                return true;
            }
        }
        // A relay intent (step S3), before the hand-over's early return below.
        if let Some(party) = self.participant.as_deref_mut() {
            if party.hub_heard(member, &mut seat.control, frame) { return true; }
        }
        // During a hand-over, the member's votes and the note of the member that took the
        // room. Each is its sender's own; none of them alone moves anything.
        let Some(transfer) = self.transfer.as_deref_mut() else { return false };
        // This connection can have only one retirement. The advisory changes
        // no authority or timer, and can never override a sealed completion.
        let candidate = transfer.prepared.as_ref().is_some_and(|p| p.candidate == *member);
        if frame == STAYED {
            if !candidate || transfer.retirement.is_none() || transfer.attached { return false; }
            transfer.stayed = true;
            return true;
        }
        let mut plain = vec![0; MESSAGE_MAX];
        // The typed collector first: an Installed report spends the control's receive
        // sequence only there, and any other frame is left whole for the handler below.
        if !transfer.failed && transfer.retirement.is_none() {
            if let Some(prepared) = transfer.prepared.as_deref_mut() {
                if prepared.installed.accept(&mut seat.control, frame, &mut plain) {
                    transfer.reports += 1;
                    return true;
                }
            }
        }
        let Some(n) = seat.control.open_authority_message(frame, &mut plain) else { return false };
        let message = &plain[..n];
        match kind(message) {
            // The joint change of the electorate while it is open, else the change that
            // takes the creator out. Each checks the vote's reference itself.
            Some(TRANSITION_VOTE) => {
                let Transfer { chair, change, joint, .. } = transfer;
                match joint.as_mut() {
                    Some(joint) => joint.vote(chair, member, message),
                    None => change.as_mut().is_some_and(|change| change.vote(chair, member, message)),
                }
            }
            // A survivor's approval of the private transfer: before the retirement, for the
            // signed Prepare only, its own and once.
            Some(PRIVATE_TRANSFER_VOTE) => {
                let Transfer { private, prepared, retirement, failed, .. } = transfer;
                match (private.as_deref_mut(), prepared.as_deref()) {
                    (Some(private), Some(prepared)) if !*failed && retirement.is_none() => private.ballot(&prepared.reference, member, message),
                    _ => false,
                }
            }
            // Only the candidate named by this certified Prepare can report success.
            // A late report changes no authority and cannot reopen admission.
            Some(SUCCESSOR_ATTACHED) => {
                let stays = candidate && transfer.certified && match transfer.private.as_deref() {
                    Some(private) => private.next.voters().any(|voter| voter.member == *member),
                    None => transfer.change.as_ref().is_some_and(|change| change.next().voters().any(|voter| voter.member == *member)),
                };
                transfer.attached |= stays;
                stays
            }
            _ => false,
        }
    }

    /// A new room by code, before its first reservation: the creator's identity and vote
    /// are drawn here, and the adapter certifies the creator alone as generation one of
    /// the room's electorate (Ruling 754). From here every change of the live roster is
    /// certified in the background. False leaves the room as it was without it.
    #[inline(never)]
    pub(crate) fn certify_genesis(&mut self, driver: &mut dyn Chair, entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> bool {
        if self.creator.is_some() || self.chair.is_some() { return false; }
        let Some(room) = driver.genesis() else { return false };
        let mut creator = [0; MEMBER_ID];
        if !entropy(&mut creator) { return false; }
        let Some(mut chair) = Elector::new(room, creator, entropy) else { return false };
        let Some(genesis) = AuthorityRoster::new(room, 1, &[chair.identity()]) else { return false };
        let Some(copy) = copy_of(&genesis) else { return false };
        if !driver.enable_certification(chair.voter_mut(), copy) { return false; }
        chair.adopt(genesis);
        (self.creator, self.chair) = (Some(creator), Some(chair));
        true
    }

    /// A room handed over to this host, right after the adapter activated it: the exact
    /// cohort the members that stayed certified goes on being certified from here.
    #[inline(never)]
    pub(crate) fn certify_successor(&mut self, driver: &mut dyn Chair) -> bool {
        let Some(chair) = self.chair.as_deref_mut() else { return false };
        let Some(copy) = chair.cohort().and_then(copy_of) else { return false };
        driver.enable_certification(chair.voter_mut(), copy)
    }

    /// One certification pass after the room server's turn and the roster: the chair's
    /// own share, then at most one frame per member on its own control, queued by `send`
    /// like any sealed control message (a member it cannot be queued for is sent away, as
    /// the control numbers what it seals). Nothing while a hand-over runs.
    #[inline(never)]
    pub(crate) fn certification_pass(&mut self, now: u64, driver: &mut dyn Chair, send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> Certifying {
        let mut done = Certifying::default();
        self.departed.retain(|gone| now < gone.until);
        if self.transfer.is_some() { return done; }
        let Some(chair) = self.chair.as_deref_mut() else { return done };
        done.installed = driver.poll_certification(chair.voter_mut(), now);
        // The chair's vote follows what the adapter certified for it: a later hand-over
        // starts from that electorate (Ruling 737/754).
        if let Some(certified) = driver.certified_predecessor() {
            if !chair.cohort().is_some_and(|cohort| same(cohort, &certified)) { chair.adopt(certified); }
        }
        let mut message = vec![0; 1 + AUTHORITY_FRAME];
        for seat in self.seats.iter_mut().filter(|seat| !seat.retired && !seat.away) {
            let Seat { control, member, retired, .. } = seat;
            driver.send_certification(control, now, &mut |frame| {
                let queued = queue_for(&mut message, member, frame, send, &mut done);
                *retired |= !queued;
                queued
            });
        }
        // A member that left: only the exchange of its vote, on its old control.
        for gone in &mut self.departed {
            let Departed { control, member, departure, .. } = gone;
            driver.send_departure(control, departure, now, &mut |frame| queue_for(&mut message, member, frame, send, &mut done));
        }
        done
    }

    /// The member `member` said it leaves (Ruling 754 step 4). Its seat is freed at once,
    /// as at a disconnect; while no hand-over runs, its old control is kept for its vote on
    /// the change that takes it out, five seconds at most. The seat, and whether the vote
    /// is still awaited. None when it holds no seat here.
    #[inline(never)]
    pub(crate) fn depart(&mut self, member: &Id, now: u64, driver: &mut dyn Chair) -> Option<(u64, bool)> {
        let index = self.seats.iter().position(|seat| seat.member == *member && !seat.retired && !seat.away)?;
        let seat = self.seats[index].seat;
        let departure = driver.release_for_certification(seat, &self.seats[index].control, now);
        let Seat { control, .. } = self.seats.swap_remove(index);
        self.introduced.retain(|held| held.members.0 != *member && held.members.1 != *member);
        self.released(seat);
        let Some(departure) = departure.filter(|_| self.transfer.is_none() && self.departed.len() < LINKS) else { return Some((seat, false)) };
        self.departed.push(Departed { member: *member, control, departure, until: now.saturating_add(LINGER_MS) });
        Some((seat, true))
    }

    /// A disconnect or deadline ends the old carrier, even on an idle room.
    pub(crate) fn retain_voters(&mut self, live: &dyn Fn(&Id) -> bool) {
        self.departed.retain(|gone| live(&gone.member));
    }

    /// The members that left and may still give their vote.
    #[cfg(test)]
    pub(crate) fn lingering(&self) -> usize { self.departed.len() }

    #[inline(never)]
    pub(crate) fn departure_vote(&mut self, member: &Id, frame: &[u8], now: u64, driver: &mut dyn Chair) -> bool {
        if self.transfer.is_some() { return false; }
        // A member that left: its vote, once, and then its control is let go.
        if let Some(index) = self.departed.iter().position(|gone| gone.member == *member) {
            let gone = &mut self.departed[index];
            let counted = now < gone.until && driver.receive_departure(&mut gone.control, &gone.departure, now, frame);
            if counted { self.departed.swap_remove(index); }
            return counted;
        }
        false
    }

    /// A certification frame a member sent on its own control: its vote or its install
    /// acknowledgement. False leaves the frame whole for `heard`.
    #[inline(never)]
    pub(crate) fn certification(&mut self, member: &Id, frame: &[u8], now: u64, driver: &mut dyn Chair) -> bool {
        if self.transfer.is_some() { return false; }
        let Some(seat) = self.seats.iter_mut().find(|seat| seat.member == *member && !seat.retired) else { return false };
        driver.receive_certification(&mut seat.control, now, frame)
    }

    /// How many of the seated members have registered a voting key.
    pub(crate) fn enrolled(&self) -> usize {
        self.seats.iter().filter(|seat| seat.voter.is_some()).count()
    }

    /// The adapter let go of `seat`.
    pub(crate) fn released(&mut self, seat: u64) {
        // Only losing a committed voter before the joint certificate aborts the change.
        if let Some(transfer) = self.transfer.as_deref_mut() {
            // Cancelling an uncommitted reservation is part of freezing admission.
            transfer.failed |= !transfer.certified && self.committed.contains(&seat);
        }
        self.committed.retain(|held| *held != seat);
        if let Some(index) = self.seats.iter().position(|held| held.seat == seat) {
            let gone = self.seats.swap_remove(index).member;
            self.introduced.retain(|held| held.members.0 != gone && held.members.1 != gone);
        }
    }

    /// One authority message for every member, each on its own channel. False when a
    /// member could not be told; that member is sent away.
    #[cfg_attr(not(test), allow(dead_code))]
    fn say(seats: &mut [Seat], payload: &[u8], send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> bool {
        let mut message = vec![0; 1 + AUTHORITY_FRAME];
        message[0] = CONTROL_MESSAGE;
        let mut all = true;
        for seat in seats.iter_mut().filter(|seat| !seat.retired) {
            let told = match seat.control.seal_authority_message(payload, &mut message[1..]) {
                Some(n) => send(&seat.member, Some(&message[..1 + n])),
                None => {
                    send(&seat.member, None);
                    false
                }
            };
            seat.retired |= !told;
            all &= told;
        }
        all
    }

    /// The creator begins to hand its room over. It holds no lease and asks no vote, now or
    /// later. Every member must have registered its key and been told the roster of
    /// `generation`; every two members must have been introduced. The room stops admitting
    /// first; then each member is told, on its own control, the cohort (the creator and
    /// every member with its key) bound to this attempt, before any state of the attempt
    /// is sealed. False when nothing was begun and the room goes on as it was: nothing was
    /// frozen, or the freeze was undone before anybody was told. Once begun, a hand-over
    /// ends as `transfer` says. A cancelled one may be begun again on the same controls
    /// with the same cohort: a fresh attempt, and a fresh roster to every member.
    #[cfg_attr(not(test), allow(dead_code))]
    #[inline(never)]
    pub(crate) fn hand_over(&mut self, generation: Option<u64>, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool, driver: &mut dyn Chair, send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> bool {
        self.declined = None;
        let (Some(generation), Some(creator)) = (generation, self.creator) else { return false };
        if self.transfer.is_some() || self.announced != generation || self.seats.is_empty() || self.seats.len() != self.committed.len()
            || self.seats.iter().any(|seat| seat.retired || seat.voter.is_none())
            // Every two members that stay were given their link: they choose among themselves.
            || self.introduced.len() != self.seats.len() * (self.seats.len() - 1) / 2
        {
            return false;
        }
        let grant = self.seats[0].control.grant();
        let Some(mut chair) = self.chair.take().or_else(|| Elector::new(grant.room, creator, entropy)) else { return false };
        // A locally installed change is already the predecessor, even between the
        // two certificate halves. Freezing it then would stop the very exchange
        // the members still need before they can accept the planned roster.
        let current = driver.current_certification();
        let pending = current.is_none();
        let certified = current.or_else(|| driver.certified_predecessor());
        let certifying = pending && certified.is_some();
        if let Some(certified) = certified {
            if !chair.cohort().is_some_and(|cohort| same(cohort, &certified)) { chair.adopt(certified); }
        }
        let mut voters = [chair.identity(); 8];
        for (slot, seat) in voters[1..].iter_mut().zip(&self.seats) {
            if let Some(voter) = seat.voter { *slot = voter; }
        }
        let count = self.seats.len() + 1;
        voters[..count].sort_unstable_by_key(|voter| voter.member);
        let Some(cohort) = AuthorityRoster::new(grant.room, generation, &voters[..count]).map(Box::new) else {
            self.chair = Some(chair);
            return false;
        };
        // The chair's certified electorate is kept apart from the live cohort (Ruling 737).
        // The same cohort (a retry, or no member came or went since it was certified) or a
        // first one (an unarmed creator) is registered for planned transfers only. A cohort
        // that changed since is never registered: the attempt moves the electorate to it by
        // a joint change before anything else.
        let mut private = None;
        let joint = match chair.cohort() {
            Some(certified) if certifying || !same(certified, &cohort) => {
                // Both majorities are needed. When at most half of the certified electorate
                // remains, its majority cannot be had: declined before anything is frozen,
                // counted, and the room serves on (Ruling 738 item 2). The one exception is a
                // private room's voluntary transfer (Ruling 754), which the adapter freezes
                // only for its policy; the chair is not enrolled in the live cohort.
                if private::majority_lost(certified, &cohort) {
                    private = Self::private(&chair, certified, &cohort, creator, now, entropy, driver);
                    if private.is_none() {
                        (self.declined, self.majority_lost) = (Some("majority_lost"), self.majority_lost.saturating_add(1));
                        self.chair = Some(chair);
                        return false;
                    }
                    None
                } else {
                // Do not start a competing joint change over an adapter draft. A
                // room without proactive certification keeps the planned joint path.
                if certifying {
                    self.declined = Some("certifying");
                    self.chair = Some(chair);
                    return false;
                }
                // The adapter moves an electorate only forward in the room's generations.
                let Some(next) = copy_of(&cohort).filter(|next| RosterTransition::new(certified, next).is_some()) else {
                    self.declined = Some("generation");
                    self.chair = Some(chair);
                    return false;
                };
                Some(Change::to(next))
                }
            }
            _ => {
                if !copy_of(&cohort).is_some_and(|copy| chair.enroll(copy)) {
                    self.declined = Some("cohort");
                    self.chair = Some(chair);
                    return false;
                }
                None
            }
        };
        // One attempt, one nonce: the room freezes for its anchor, and the manifest sealed
        // later carries the same nonce.
        let mut nonce = [0; 16];
        let mut members = [[0; MEMBER_ID]; 8];
        members[0] = creator;
        for (slot, seat) in members[1..].iter_mut().zip(&self.seats) { *slot = seat.member; }
        members[..count].sort_unstable();
        let roster = Roster::new(generation, creator, members);
        // Admission stops at the socket owner before anybody is told anything. The adapter
        // froze a private transfer itself, with its own nonce.
        let frozen = match &private {
            Some((drawn, _)) => {
                nonce = *drawn;
                roster.is_some()
            }
            None => entropy(&mut nonce) && nonce != [0; 16] && roster.is_some() && driver.freeze(Manifest::freeze_anchor(nonce), now),
        };
        let manifest = Manifest::freeze_anchor(nonce);
        let (true, Some(roster)) = (frozen, roster) else {
            if private.is_some() { driver.cancel(manifest); }
            self.chair = Some(chair);
            return false;
        };
        let private = private.map(|(_, private)| private);
        let mut transfer = Box::new(Transfer {
            chair, term: grant.coordinator_generation, since: now, manifest, nonce, roster, joint, joint_voted: false, private, prepared: None, reports: 0, retirement: None,
            change: None, voted: false, certified: false, attached: false, stayed: false, failed: false, standby_asked: false, standby: None, reach: None, reach_failed: false,
        });
        // For a joint change or a private transfer, the certified electorate (EDAE 8) first:
        // a member that has none of it can vote the change the roster below asks for, and
        // a member of a private transfer sees for itself that its majority is gone.
        let recertified = transfer.joint.is_some() || transfer.private.is_some();
        let mut electorate = vec![0; MESSAGE_MAX];
        let electorate = match transfer.chair.cohort() {
            Some(certified) if recertified => prior(certified, &mut electorate).map(|n| { electorate.truncate(n); electorate }),
            _ => None,
        };
        if recertified && electorate.is_none() {
            driver.cancel(manifest);
            self.chair = Some(transfer.chair);
            return false;
        }
        // The attempt's roster (EDMI kind 10) for every member before any state is sealed:
        // it binds the voters to this attempt, and makes any state of an earlier one void.
        let mut message = vec![0; 1 + AUTHORITY_FRAME];
        message[0] = CONTROL_MESSAGE;
        let mut told = 0;
        for seat in &mut self.seats {
            if let Some(electorate) = &electorate {
                let sealed = seat.control.seal_authority_message(electorate, &mut message[1..]);
                match sealed {
                    Some(n) if send(&seat.member, Some(&message[..1 + n])) => {}
                    None if told == 0 => {
                        driver.cancel(manifest);
                        self.chair = Some(transfer.chair);
                        return false;
                    }
                    _ => {
                        seat.retired = true;
                        transfer.failed = true;
                        break;
                    }
                }
            }
            let sealed = driver.roster(&mut seat.control, &cohort, transfer.chair.voter(), now, &mut message[1..]);
            match sealed {
                Some(n) if send(&seat.member, Some(&message[..1 + n])) => told += 1,
                // Nobody was told anything yet: the freeze is undone at once.
                None if told == 0 => {
                    driver.cancel(manifest);
                    self.chair = Some(transfer.chair);
                    return false;
                }
                _ => {
                    seat.retired = true;
                    transfer.failed = true;
                    break;
                }
            }
        }
        // Ruling 835: the attempt's reachability collection behind each roster, unless a joint
        // change comes first (its members begin the attempt only with its certificate; asked
        // then, by `advance`).
        if !transfer.failed && transfer.joint.is_none() && !Self::ask_reach(&mut transfer, &mut self.seats, now, driver, send) { transfer.failed = true; }
        self.transfer = Some(transfer);
        true
    }

    /// A private transfer by the live coordinator (Ruling 754's exception): the adapter's
    /// freeze and nonce, with the certified, live and surviving cohorts. None leaves the
    /// room as it was: the adapter froze nothing.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn private(chair: &Elector, certified: &AuthorityRoster, cohort: &AuthorityRoster, creator: Id, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool, driver: &mut dyn Chair) -> Option<([u8; 16], Box<Private>)> {
        let (prior, live, next) = (copy_of(certified)?, copy_of(cohort)?, without(cohort, &creator)?);
        let nonce = driver.freeze_private(chair.voter(), now, entropy)?;
        Some((nonce, Box::new(Private { prior, live, next, ballots: Vec::new(), certified: false })))
    }

    /// Whether the hand-over under way is a private transfer.
    pub(crate) fn private_transfer(&self) -> bool { self.transfer.as_deref().is_some_and(|transfer| transfer.private.is_some()) }

    /// Only a live private freeze needs the scene-loss edge, once and before Retire.
    #[cfg(target_os = "switch")]
    pub(crate) fn private_pending(&self) -> bool {
        self.transfer.as_deref().is_some_and(|t| t.private.is_some() && !t.failed && t.retirement.is_none())
    }

    /// Once per worker pass while the creator hands over. In this order, and each step
    /// only after the one before it: the creator's lease from a majority of the cohort;
    /// the lease's certificate and the room's last state for every member; the creator's
    /// retirement; the proposal that the cohort go on without the creator; the creator's
    /// own vote for it; the change's certificate, once a majority of the old cohort and
    /// one of those that stay voted. Then the room is the members' own, and the first of
    /// them that leases it says so.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn transfer(&mut self, now: u64, driver: &mut dyn Chair, budget: &crate::reliable::Budget, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> Option<Handover> {
        let transfer = self.transfer.as_deref_mut()?;
        if transfer.attached { return Some(Handover::Done); }
        let coordinator = self.participant.as_deref_mut().and_then(|party| party.coordinator.as_deref_mut());
        if !transfer.failed {
            transfer.failed = now.saturating_sub(transfer.since) > HAND_OVER_MS || !Self::advance(transfer, &mut self.seats, now, driver, send);
            if !transfer.failed {
                if let Some(coordinator) = coordinator { Self::standby(transfer, coordinator, &mut self.seats, now, driver, budget, entropy, send); }
            }
        }
        if transfer.failed && transfer.retirement.is_none() {
            // Not retired: the creator takes its room back and serves it, with the current
            // digest (the anchor, or the digest as soon as sealed). The attempt's
            // Prepare and Installed reports go with it; the chair and its registered
            // cohort stay for a later attempt on the same controls, with a new nonce.
            let (manifest, stood) = (transfer.manifest, Self::stood(transfer));
            // Every survivor hears it first (Ruling 780); the creator's own cancel follows.
            Self::abort(&transfer.nonce, &transfer.manifest, &mut self.seats, budget, send);
            // Step S8a: the standby grant goes alone, its notice to its three members on the
            // relay pass after the attempt (step S7's path); the active grant carries on.
            if let Some(held) = transfer.standby.take() {
                if let Some(coordinator) = self.participant.as_deref_mut().and_then(|party| party.coordinator.as_deref_mut()) { coordinator.cancel_standby(&held); }
            }
            driver.cancel(manifest);
            self.chair = self.transfer.take().map(|transfer| transfer.chair);
            self.cancelled = Some(stood);
            return Some(Handover::Cancelled);
        }
        Some(if transfer.failed { Handover::Failed } else { Handover::Running })
    }

    /// The attempt's Prepare from the driver: its collection; the prior certified, live and
    /// surviving cohorts (no cohort was certified before this one, so the live cohort
    /// stands for the prior); and `graph`, the survivors' demonstrated direct edges with
    /// only the universally reachable survivors eligible (Ruling 835, `reachable`). The
    /// creator's own links play no part: it leaves.
    #[cfg_attr(not(test), allow(dead_code))]
    #[inline(never)]
    fn prepare(transfer: &mut Transfer, graph: Reachability, now: u64, driver: &mut dyn Chair) -> Option<Box<Prepared>> {
        // A private transfer: the certified electorate, the live cohort it froze, and the
        // live cohort without the creator. Otherwise the chair's cohort is the live one.
        let survivors = Self::next_cohort(transfer)?;
        let (prior, cohort) = match transfer.private.as_deref() {
            Some(private) => (&private.prior, &private.live),
            None => (transfer.chair.cohort()?, transfer.chair.cohort()?),
        };
        let (room, roster_generation) = cohort.scope();
        let collection = Collection { room, term: transfer.term, roster_generation, nonce: transfer.nonce };
        driver.prepare(collection, [prior, cohort, &survivors], (&transfer.roster, graph), transfer.chair.voter(), now, &mut transfer.manifest)
    }

    /// The authenticated Abort (EDAE 18, Ruling 780) of the frozen attempt, on the old
    /// control of every member still served, before the creator cancels it: best effort, one
    /// try per member in the queue that carries the attempt's other messages. A lost one ends
    /// at that member's own expiry. Before Retire only: the caller never gets here after it.
    /// How many were queued.
    #[inline(never)]
    fn abort(nonce: &[u8; 16], manifest: &[u8; 32], seats: &mut [Seat], budget: &crate::reliable::Budget, send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> usize {
        let mut message = [0; 1 + CONTROL_OVERHEAD + 8 + 1 + 32];
        message[0] = CONTROL_MESSAGE;
        let mut queued = 0;
        for seat in seats.iter_mut().filter(|seat| !seat.retired) {
            // Only this worker adds charges. A full queue after sealing would
            // disconnect a member for a best-effort notice. Leave it to expiry
            // instead, without spending a sequence or bypassing the shared cap.
            if !budget.fits(message.len()) { break; }
            let Some(n) = abort_frame(&mut seat.control, nonce, manifest, &mut message[1..]) else { continue };
            if send(&seat.member, Some(&message[..1 + n])) { queued += 1; }
        }
        queued
    }

    /// Ruling 835: the attempt's reachability collection (the
    /// core's EDAE 9 with the attempt's nonce) on every member's control, once, in the
    /// ordered channel behind what the attempt already told it. A member answers with the
    /// core's report from its own pairs' direct evidence; the Prepare waits for every
    /// survivor's. The room's last state goes ahead of it: an Eden survivor takes a collection
    /// only after the state, and a Prepare only after its report, also when it stays alone.
    /// False when a member could not be told
    /// (it was sent away) or the core opens no collection: the attempt is cancelled.
    /// R846: ahead of the collection, on the same control, the core's on-demand ask (EDAE 19)
    /// when the adapter seals it for this frozen attempt: each member then proves its existing
    /// direct legs once for this collection instead of offering evidence that an idle room let
    /// age. Without it the member reports its standing evidence, as before.
    #[inline(never)]
    fn ask_reach(transfer: &mut Transfer, seats: &mut [Seat], now: u64, driver: &mut dyn Chair, send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> bool {
        let Some(room) = seats.first().map(|seat| seat.control.grant().room) else { return false };
        let collection = Collection { room, term: transfer.term, roster_generation: transfer.roster.generation(), nonce: transfer.nonce };
        let Some(reports) = Reports::new(collection, transfer.roster) else { return false };
        transfer.reach = Some(Box::new(Reach { reports, heard: 0, lost: EdgeRows::default(), asked: now }));
        let mut wire = [0; MESSAGE_HEADER + CONTEXT_BYTES];
        let Some(n) = Message::encode(REACHABILITY_COLLECTION, &collection.encode(), &mut wire) else { return false };
        let mut message = [0; 1 + allocate::COLLECTION_FRAME];
        message[0] = CONTROL_MESSAGE;
        let mut state = vec![0; 1 + STATE_FRAME];
        state[0] = CONTROL_MESSAGE;
        for seat in seats.iter_mut() {
            let Some(size) = driver.state(&mut seat.control, now, &mut state[1..]) else { return false };
            if !send(&seat.member, Some(&state[..1 + size])) {
                seat.retired = true;
                return false;
            }
            if let Some(size) = driver.reach_ask(&mut seat.control, collection, now, &mut message[1..]) {
                if !send(&seat.member, Some(&message[..1 + size])) {
                    seat.retired = true;
                    return false;
                }
            }
            let sealed = seat.control.seal_authority_message(&wire[..n], &mut message[1..]);
            if !sealed.is_some_and(|size| send(&seat.member, Some(&message[..1 + size]))) {
                seat.retired = true;
                return false;
            }
        }
        true
    }

    /// Ruling 835: the attempt's graph from the survivors' reports, once every survivor's is
    /// in. The successor is the shared core's direct Leave qualifier: the first survivor in
    /// roster order with a demonstrated direct edge to every other survivor, asked of the Eden
    /// players first and then of the others (`handover::passes`, 0.3.4). Three checks stay
    /// here, outside the core: the evidence's age, edges lost after a report was filed (a
    /// survivor that lost one is not eligible), and (in `fell_back`) the candidate's pair lost
    /// before Retire. The sealed graph keeps every universally reachable survivor of that kind
    /// eligible for later turns; its first candidate is the qualifier's. Err when none qualifies, or the
    /// evidence is absent or older than the core's direct evidence window (DIRECT_EVIDENCE_MS
    /// since the collection was asked): the attempt is cancelled. Ok(None) while reports are
    /// still due within that window. With one survivor there is nothing to demonstrate: its
    /// report is waited for, but not needed.
    #[inline(never)]
    fn reachable(transfer: &Transfer, driver: &dyn Chair, now: u64) -> Result<Option<Reachability>, ()> {
        let roster = &transfer.roster;
        let members = roster.members();
        let chair = members.binary_search(&roster.coordinator()).map_err(|_| ())?;
        let survivors = (0..members.len()).filter(|index| *index != chair).fold(0u8, |mask, index| mask | 1 << index);
        let Some(reach) = transfer.reach.as_deref() else { return Err(()) };
        if survivors.count_ones() == 1 {
            let due = reach.heard == 0 && now.saturating_sub(reach.asked) <= DIRECT_EVIDENCE_MS;
            return if due { Ok(None) } else { Reachability::new(roster, EdgeRows::default(), survivors).map(Some).ok_or(()) };
        }
        if now.saturating_sub(reach.asked) > DIRECT_EVIDENCE_MS { return Err(()); }
        if reach.heard < survivors.count_ones() as usize { return Ok(None); }
        let lost = (0..members.len()).filter(|&index| reach.lost[index] & survivors & !(1 << index) != 0).fold(0u8, |mask, index| mask | 1 << index);
        let next = Self::next_cohort(transfer).ok_or(())?;
        let passes = crate::p2p::handover::passes(survivors, driver.hosts_eight(roster));
        let (kind, successor) = passes.into_iter().find_map(|kind| Some((kind, reach.reports.direct_leave_qualifier(&next, kind & !lost)?))).ok_or(())?;
        let (mut rows, _) = reach.reports.graph(survivors).ok_or(())?.fields();
        for (row, lost) in rows.iter_mut().zip(reach.lost) { *row &= !lost; }
        let universal = (0..members.len()).filter(|&index| survivors & (1 << index) != 0 && (rows[index] | 1 << index) & survivors == survivors).fold(0u8, |mask, index| mask | 1 << index);
        let graph = Reachability::new(roster, rows, universal & kind).ok_or(())?;
        // The same member by construction; never seal a graph that names another.
        if graph.candidate(0).map(|index| members[index]) != Some(successor) { return Err(()); }
        Ok(Some(graph))
    }

    /// The survivors' next cohort: a private transfer's live cohort without the creator,
    /// otherwise the chair's cohort without the chair.
    fn next_cohort(transfer: &Transfer) -> Option<AuthorityRoster> {
        match transfer.private.as_deref() {
            Some(private) => copy_of(&private.next),
            None => transfer.chair.without(&transfer.chair.identity().member),
        }
    }

    /// Ruling 835: the hub carried a pair's fallback during the attempt. Before the Prepare
    /// the edge is lost for the attempt's graph; after it and before the Retire, a lost pair
    /// of the named candidate means it no longer qualifies: the attempt is cancelled.
    fn fell_back(transfer: &mut Transfer, from: &Id, to: &Id) {
        if transfer.failed || transfer.retirement.is_some() { return; }
        match transfer.prepared.as_deref() {
            None => {
                let members = transfer.roster.members();
                let (Ok(a), Ok(b), Some(reach)) = (members.binary_search(from), members.binary_search(to), transfer.reach.as_deref_mut()) else { return };
                reach.lost[a] |= 1 << b;
                reach.lost[b] |= 1 << a;
            }
            Some(prepared) if prepared.candidate == *from || prepared.candidate == *to => {
                transfer.reach_failed = true;
                transfer.failed = true;
            }
            Some(_) => {}
        }
    }

    /// Step S8a, once the Prepare was told and before Retire: the standby relay grant for the
    /// candidate's relayed pair (asked for once; the adapter checks the signed, live freeze),
    /// then each of its three members told on its control, like a grant, to members that
    /// hold the pool's current snapshot and as the allowance fits. How many were told.
    #[inline(never)]
    #[allow(clippy::too_many_arguments)]
    fn standby(transfer: &mut Transfer, coordinator: &mut consent::Coordinator, seats: &mut [Seat], now: u64, driver: &mut dyn Chair, budget: &crate::reliable::Budget, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> u32 {
        let Some(prepared) = transfer.prepared.as_deref() else { return 0 };
        if transfer.retirement.is_some() { return 0; }
        let consent = coordinator.pool().consent();
        let current = |seat: &Seat| !seat.retired && !seat.away && seat.consent == Some(consent);
        if !transfer.standby_asked {
            transfer.standby_asked = true;
            let survivors = Self::next_cohort(transfer);
            let predecessor = match transfer.private.as_deref() {
                Some(private) => copy_of(&private.live),
                None => transfer.chair.cohort().and_then(copy_of),
            };
            let (Some(survivors), Some(predecessor)) = (survivors, predecessor) else { return 0 };
            let plan = PlannedHandover { predecessor: &predecessor, survivors: &survivors, candidate: prepared.candidate, manifest: transfer.manifest };
            let Some(standby) = driver.relay_standby(&plan, prepared, now) else { return 0 };
            let (mut seated, mut count) = ([[0; MEMBER_ID]; LINKS], 0);
            for seat in seats.iter().filter(|seat| current(seat)) {
                seated[count] = seat.member;
                count += 1;
            }
            transfer.standby = coordinator.allocate_standby(standby, &prepared.candidate, &seated[..count], entropy);
        }
        let Some(held) = transfer.standby.as_deref_mut() else { return 0 };
        let (mut message, mut told) = (None::<Box<[u8]>>, 0);
        for (member, bit) in held.untold().into_iter().flatten() {
            let Some(seat) = seats.iter_mut().find(|seat| seat.member == member && current(seat)) else { continue };
            if !budget.fits(1 + RELAY_GRANT_BYTES) { break; }
            let message = message.get_or_insert_with(|| {
                let mut message = vec![0; 1 + RELAY_GRANT_BYTES].into_boxed_slice();
                message[0] = CONTROL_MESSAGE;
                message
            });
            let Some(n) = coordinator.seal_standby(held, &mut seat.control, &mut message[1..]) else { continue };
            if send(&seat.member, Some(&message[..1 + n])) { held.told(bit); told += 1; } else { seat.retired = true; }
        }
        told
    }

    fn stood(transfer: &Transfer) -> &'static str {
        // Told apart for the log: a survivor that never reported, and nobody who reaches everybody.
        if transfer.reach_failed {
            let missing = transfer.reach.as_deref().is_some_and(|reach| reach.heard + 1 < transfer.roster.members().len());
            return if missing { "reports" } else { "reachability" };
        }
        if let Some(private) = transfer.private.as_deref() {
            let reported = transfer.reports >= private.next.voters().count();
            return if private.certified { "taker" } else if transfer.prepared.is_none() { "prepare" } else if reported && !private.approved() { "ballots" } else { "installed" };
        }
        if transfer.joint.is_some() { "certify" } else if transfer.certified { "taker" } else if transfer.change.is_some() { "change" } else if transfer.prepared.is_some() { "installed" } else { "prepare" }
    }

    /// Before the change certificate there can be no taker. Afterwards only
    /// the candidate knows whether its installation failed. Silence, including
    /// loss of its completion report, is not evidence of that failure.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn terminal(&self) -> bool {
        self.transfer.as_deref().is_some_and(|t| t.failed && t.retirement.is_some()
            && !t.attached && (!t.certified || t.stayed))
    }

    /// Where a hand-over that failed or was cancelled stood, for the log: before the
    /// creator's signed `prepare`, waiting for every survivor's report that it is `installed`,
    /// before the `change` that takes the creator out, or with the room the members' own
    /// and no `taker` among them.
    pub(crate) fn stalled(&self) -> Option<&'static str> {
        if let Some(transfer) = self.transfer.as_deref().filter(|transfer| transfer.failed) { return Some(Self::stood(transfer)); }
        self.cancelled
    }

    /// The transfer digest of the signed Prepare: what each Installed report begins with.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn prepared(&self) -> Option<[u8; 32]> {
        self.transfer.as_deref()?.prepared.as_deref().map(|prepared| prepared.transfer)
    }

    /// The signed Retire, for a resend over retained control: the cached bytes, never a
    /// second signature.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn retirement(&self) -> Option<&[u8; RETIREMENT_BYTES]> {
        self.transfer.as_deref()?.retirement.as_deref()
    }

    /// The caller lost what the hand-over needs (the creator's waiting scene) before the
    /// creator retired: the next `transfer` cancels it with the current digest and the
    /// room serves on. After retirement this changes nothing: the creator never resumes.
    pub(crate) fn abandon(&mut self) {
        if let Some(transfer) = self.transfer.as_deref_mut().filter(|transfer| transfer.retirement.is_none()) { transfer.failed = true; }
    }

    /// False when the hand-over cannot go on.
    #[cfg_attr(not(test), allow(dead_code))]
    #[inline(never)]
    fn advance(transfer: &mut Transfer, seats: &mut [Seat], now: u64, driver: &mut dyn Chair, send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> bool {
        if transfer.joint.is_some() { return Self::certify(transfer, seats, now, send); }
        if transfer.prepared.is_none() {
            // Ruling 835: the candidate only by demonstrated reachability. Wait for every
            // survivor's report within the core's evidence window; none qualifies, or the
            // evidence is absent or stale: cancelled, the room as it was. After a joint change
            // the collection is asked here, once its members began the attempt.
            if transfer.reach.is_none() { return Self::ask_reach(transfer, seats, now, driver, send); }
            let graph = match Self::reachable(transfer, &*driver, now) {
                Ok(Some(graph)) => graph,
                Ok(None) => return true,
                Err(()) => {
                    transfer.reach_failed = true;
                    return false;
                }
            };
            // Every member has the attempt's roster and the room's last state (`ask_reach`, in
            // the same ordered channel ahead of this): the signed Prepare over it.
            // The manifest and the signed commitment over the state just sealed, sent to
            // every survivor on its own control (EDAE 11).
            let Some(prepared) = Self::prepare(transfer, graph, now, driver) else { return false };
            let told = Self::say(seats, &prepared.message, send);
            transfer.prepared = Some(prepared);
            return told;
        }
        if transfer.private.is_some() { return Self::retire_private(transfer, seats, now, driver, send); }
        let mut message = vec![0; MESSAGE_MAX];
        if transfer.retirement.is_none() {
            let Some(prepared) = transfer.prepared.as_deref() else { return true };
            // No retirement without every survivor's Installed report: one each, counted
            // as the adapter accepted them, and the adapter checks the exact set again.
            let Some(survivors) = transfer.chair.without(&transfer.chair.identity().member) else { return false };
            if transfer.reports < survivors.voters().count() { return true; }
            let Some(cohort) = transfer.chair.cohort() else { return false };
            let plan = PlannedHandover { predecessor: cohort, survivors: &survivors, candidate: prepared.candidate, manifest: transfer.manifest };
            // A declined retirement left the creator unfenced: the caller cancels.
            let Some(retired) = driver.retire(&plan, transfer.chair.voter(), now, &*prepared.installed) else { return false };
            transfer.retirement = Some(Box::new(retired));
            // The cached Retire (EDAE 14) to every survivor. The certified change that the
            // M3a successor still needs follows it.
            let mut wire = [0; 8 + RETIREMENT_BYTES];
            let Some(n) = Message::encode(PLANNED_RETIRE, &retired, &mut wire) else { return false };
            if !Self::say(seats, &wire[..n], send) { return false; }
            let Some(change) = Change::open(&transfer.chair) else { return false };
            let Some(n) = transfer.chair.propose(change.next(), &mut message) else { return false };
            transfer.change = Some(change);
            return Self::say(seats, &message[..n], send);
        }
        let Some(change) = transfer.change.as_mut() else { return true };
        if !transfer.voted {
            // Tried on each pass until the creator's voter gives it.
            if let Some(n) = transfer.chair.change(change.next(), now, &mut message) {
                let own = transfer.chair.identity().member;
                transfer.voted = change.vote(&transfer.chair, &own, &message[..n]);
            }
        }
        if !transfer.certified {
            let mut new = vec![0; MESSAGE_MAX];
            if let Some((old, fresh)) = change.certificate(&transfer.chair, &mut message, &mut new) {
                transfer.certified = true;
                return Self::say(seats, &message[..old], send) && Self::say(seats, &new[..fresh], send);
            }
        }
        true
    }

    /// A private transfer once its Prepare went out: no retirement without every survivor's
    /// Installed report and ballot; then the retirement against a strict majority of the
    /// ballots, the cached Retire (EDAE 14) and the certificate (EDAE 17) to every survivor.
    /// No change of the electorate follows: each survivor installs the exact successor
    /// electorate from the certificate itself. False when the hand-over cannot go on.
    #[inline(never)]
    fn retire_private(transfer: &mut Transfer, seats: &mut [Seat], now: u64, driver: &mut dyn Chair, send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> bool {
        let Transfer { private, prepared, retirement, chair, manifest, reports, certified, .. } = transfer;
        let (Some(private), Some(prepared)) = (private.as_deref_mut(), prepared.as_deref()) else { return false };
        if retirement.is_some() || *reports < private.next.voters().count() || !private.approved() { return true; }
        let reference = prepared.reference;
        let (live, next) = (copy_of(&private.live), copy_of(&private.next));
        let (Some(live), Some(next)) = (live, next) else { return false };
        let votes = private.votes();
        let plan = PlannedHandover { predecessor: &live, survivors: &next, candidate: prepared.candidate, manifest: *manifest };
        // Form the certificate before the irreversible call. Once the adapter retires,
        // mark the fence before any operation that can fail, including a queue submission.
        let mut certificate = vec![0; private::CERTIFICATE_MESSAGE];
        let Some(n) = private::certificate(&reference, votes, &mut certificate) else { return false };
        let Some(retired) = driver.retire_private(&plan, chair.voter(), now, &*prepared.installed, votes) else { return false };
        *retirement = Some(Box::new(retired));
        let mut wire = [0; 8 + RETIREMENT_BYTES];
        let Some(retire) = Message::encode(PLANNED_RETIRE, &retired, &mut wire) else { return false };
        if !Self::say(seats, &wire[..retire], send) { return false; }
        // As on the joint path, a follower can disconnect after the candidate
        // got the certificate. Losing that seat no longer cancels the hand-over.
        *certified = true;
        private.certified = true;
        Self::say(seats, &certificate[..n], send)
    }

    /// The joint change of the electorate, before any state of the attempt (Ruling 737): the
    /// chair's own vote, tried on each pass until its voter gives it (a lease vote of its
    /// own still holding); then, once a majority of the certified electorate and one of the
    /// live cohort voted and every vote verifies, the chair installs the live cohort and
    /// every member is sent both halves of the certificate. The next pass seals the states.
    /// False when the hand-over cannot go on; it is cancelled, and a certificate the chair
    /// installed stays installed for a later attempt.
    #[inline(never)]
    fn certify(transfer: &mut Transfer, seats: &mut [Seat], now: u64, send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> bool {
        let Transfer { chair, joint, joint_voted, .. } = transfer;
        let Some(change) = joint.as_mut() else { return true };
        let mut message = vec![0; MESSAGE_MAX];
        if !*joint_voted {
            // A vote binds the chair to this exact change until it installs. Keep it free
            // to retry if a newcomer leaves before the other votes arrive.
            if !change.ready_for_chair(chair) { return true; }
            if let Some(n) = chair.change(change.next(), now, &mut message) {
                let own = chair.identity().member;
                *joint_voted = change.vote(chair, &own, &message[..n]);
            }
        }
        let mut new = vec![0; MESSAGE_MAX];
        let Some((old, fresh)) = change.certificate(chair, &mut message, &mut new) else { return true };
        let Some(next) = copy_of(change.next()) else { return false };
        if !chair.install(next, &message[..old], &new[..fresh]) { return false; }
        *joint = None;
        // The chair already installed the certificate. A failed queue retires that seat,
        // but every other seat must get both halves even when the transfer cancels.
        let sent_old = Self::say(seats, &message[..old], send);
        let sent_new = Self::say(seats, &new[..fresh], send);
        sent_old && sent_new
    }

    /// One sealed message for one member. A member the host cannot seal for, or whose
    /// queue does not take the message, is sent away: `send` with no message does that.
    /// Its seat's release then gives the others a corrected roster.
    /// 0.3.2 admission: every current, directly joined seat whose control agreed member admission
    /// (bit 4), with its seat, identity and control, for the creator's nomination and service.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn admission_carriers(&mut self) -> impl Iterator<Item = (u64, Id, &mut MemberControl)> {
        self.seats.iter_mut()
            .filter(|seat| !seat.retired && !seat.away && seat.direct && seat.control.member_admission())
            .map(|seat| (seat.seat, seat.member, &mut *seat.control))
    }

    /// 0.3.2 admission (Ruling 1285 B): a hand-over ends member admission for this room. From
    /// the start of a transfer, and in a room taken over, the creator nominates nobody.
    pub(crate) fn nominates(&self) -> bool { self.transfer.is_none() && self.taken.is_none() }

    /// 0.3.2 admission, the creator's turn for its carriers: a nomination for each, then each
    /// one's revocations and closes. Ruling 1295 B: every capable carrier is asked on every pass,
    /// also one nominated before. The core revokes a nomination by itself (room full, admission
    /// paused, invite over) and gives no second one while it holds one, so after a full room has
    /// a vacancy again under the same code a member is nominated again; nothing here remembers a
    /// nomination. A nomination needs the wall clock (`utc`, Ruling 1285 E) and room for the
    /// whole frame (`fits`); `send` queues one sealed control message for a member. Whether the
    /// room has a carrier.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn admission_pass(&mut self, worker: &mut eden_mainline_adapter::secure::SecureRendezvous, (utc, now): (Option<u64>, u64), fits: &dyn Fn(usize) -> bool, send: &mut dyn FnMut(&Id, &[u8]) -> bool) -> bool {
        use eden_mainline_adapter::secure::{SeatId, ADMISSION_CONTROL_MAX};
        // Ruling 1285 B: from the start of a hand-over, and in a room taken over, nobody.
        let nominates = self.nominates();
        let mut message = [0u8; 1 + ADMISSION_CONTROL_MAX];
        message[0] = crate::model::CONTROL_MESSAGE;
        let mut carriers = false;
        for (seat, member, control) in self.admission_carriers() {
            carriers = true;
            let Some(id) = SeatId::from_raw(seat) else { continue };
            if let Some(utc) = utc.filter(|_| nominates && fits(message.len())) {
                if let Some(n) = worker.admission_nominate(id, control, (utc, now), &mut message[1..]) {
                    send(&member, &message[..1 + n]);
                }
            }
            worker.admission_service((id, control), now, |wire| {
                let mut sealed = Vec::with_capacity(1 + wire.len());
                sealed.push(crate::model::CONTROL_MESSAGE);
                sealed.extend_from_slice(wire);
                fits(sealed.len()) && send(&member, &sealed)
            });
        }
        carriers
    }

    /// 0.3.2 admission: the seat and control of `member` when it may carry joins.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn admission_carrier(&mut self, member: &Id) -> Option<(u64, &mut MemberControl)> {
        self.admission_carriers().find(|(_, id, _)| id == member).map(|(seat, _, control)| (seat, control))
    }

    /// 0.3.2 admission (R1259 E): an optional control for a member, sealed only when the room
    /// connection's reliable queue has room for it. One that does not fit is not sealed, so the
    /// control's order stays whole and the member keeps its seat. Whether it was sent.
    #[cfg_attr(not(test), allow(dead_code))]
    fn tell_if_room(seat: &mut Seat, budget: &crate::reliable::Budget, len: usize, message: &mut [u8; 1 + CONTROL_FRAME], send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool, seal: impl FnOnce(&mut MemberControl, &mut [u8]) -> Option<usize>) -> bool {
        if !budget.fits(1 + len) { return false; }
        // A control the core declines to seal is no refusal: nothing was spent.
        let Some(n) = seal(&mut seat.control, &mut message[1..]) else { return false };
        let told = send(&seat.member, Some(&message[..1 + n]));
        // Sealed and still not queued (an ENet failure): its order has a gap, today's rule.
        seat.retired |= !told;
        told
    }

    fn tell(seat: &mut Seat, message: &mut [u8; 1 + CONTROL_FRAME], send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool, seal: impl FnOnce(&mut MemberControl, &mut [u8]) -> Option<usize>) -> bool {
        let told = match seal(&mut seat.control, &mut message[1..]) {
            Some(n) => send(&seat.member, Some(&message[..1 + n])),
            None => {
                send(&seat.member, None);
                false
            }
        };
        seat.retired |= !told;
        told
    }

    /// Once per worker pass, with the adapter's roster generation and the host's own room
    /// address. After the room's members changed, every member is told the roster and then
    /// the map of room addresses; every two members that have no link yet are introduced.
    /// `send` queues one message for one member on the room's reliable channel, in the
    /// order given, and sends that member away when it cannot, or when it is given none.
    /// Ruling 1007 4: the room transport's current round trip to each seated member, by the
    /// address the host hears it at (0: none), for the coordinator's next relay pass.
    /// Ruling 1011 C3: see `Coordinator::hub_rtt_kept`; None without a coordinator.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn hub_rtt_kept(&mut self) -> Option<(u32, u32)> {
        self.participant.as_deref_mut()?.coordinator.as_deref_mut()?.hub_rtt_kept()
    }

    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn round_trips(&mut self, sample: &mut dyn FnMut(SocketAddrV4, bool) -> RelayLegSample) {
        for seat in &mut self.seats {
            // 0.3.2 (R1260 A): a room connection through a carrier is no direct leg to measure.
            let sample = if seat.direct { sample(seat.address, seat.control.room_routing()) } else { RelayLegSample::default() };
            (seat.rtt_ms, seat.rtt_variance_ms, seat.loss_basis_points) =
                (sample.srtt_ms, sample.rttvar_ms, sample.loss_basis_points);
        }
    }

    pub(crate) fn announce(&mut self, budget: &crate::reliable::Budget, generation: Option<u64>, own: Ipv4Addr, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> Announced {
        self.announce_routed(budget, (generation, own), &mut allocate::PoolRoutes, entropy, send)
    }

    /// 0.3.2 admission: whether a member of this room joined through a carrier.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn carried_members(&self) -> bool { self.seats.iter().any(|seat| !seat.direct && !seat.retired) }

    /// `announce`, with the room routes selected through `routes` (0.3.2 step 4).
    pub(crate) fn announce_routed(&mut self, budget: &crate::reliable::Budget, (generation, own): (Option<u64>, Ipv4Addr), routes: &mut dyn allocate::RouteSelector, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> Announced {
        let mut done = Announced::default();
        // The cohort of a hand-over is the room's last roster under this creator.
        if self.transfer.is_some() { return done; }
        let Some(generation) = generation else { return done };
        // Every committed seat has handed over its channel; until then the roster would
        // name a member the adapter does not let this host speak for.
        if self.seats.is_empty() || self.seats.len() != self.committed.len() { return done; }
        let mut message = [0; 1 + CONTROL_FRAME];
        message[0] = CONTROL_MESSAGE;
        if self.announced != generation {
            let creator = match self.creator {
                Some(creator) => creator,
                None => {
                    let mut creator = [0; MEMBER_ID];
                    // Tried again on the next pass.
                    if !entropy(&mut creator) { return done; }
                    *self.creator.insert(creator)
                }
            };
            let Some((roster, map)) = Self::told(&self.seats, generation, creator, own) else { return done };
            self.announced = generation;
            self.ensure_pool(roster);
            // A returning member has no ENet identity until its Join. Its CONNECT
            // greeting, not a regular worker turn, must seal the first roster.
            for seat in self.seats.iter_mut().filter(|seat| !seat.retired && !seat.away && seat.greeted != generation) {
                let told = Self::tell(seat, &mut message, send, |control, out| control.seal_roster(roster, out))
                    && Self::tell(seat, &mut message, send, |control, out| control.seal_addresses(map, out));
                if told { seat.greeted = generation; done.rosters += 1; } else { done.failed += 1; }
            }
        }
        for first in 0..self.seats.len() {
            for second in first + 1..self.seats.len() {
                let (low, high) = if self.seats[first].member < self.seats[second].member { (first, second) } else { (second, first) };
                let pair = (self.seats[low].member, self.seats[high].member);
                if [first, second].iter().any(|at| self.seats[*at].retired || self.seats[*at].away) || self.introduced.iter().any(|held| held.members == pair) { continue; }
                let grant = self.seats[low].control.grant();
                let (mut id, mut secret) = ([0; MEMBER_ID], Zeroizing::new([0; 32]));
                // Tried again on the next pass.
                if !entropy(&mut id) || !entropy(&mut secret[..]) { continue; }
                let identity = PairIdentity {
                    room: grant.room,
                    pair: id,
                    coordinator_generation: grant.coordinator_generation,
                    roster_generation: generation,
                    members: [pair.0, pair.1],
                };
                // The second is given the secret only when the first has it: neither may
                // send the other a frame it cannot open.
                let mut both = true;
                for (to, other) in [(low, high), (high, low)] {
                    if !both { break; }
                    let mut candidates = [None; PAIR_CANDIDATES_MAX];
                    let (ours, theirs) = (&self.seats[to], &self.seats[other]);
                    // 0.3.2 (R1259 B, R1260 A4): a member that joined through a carrier is offered
                    // by its observed hint; its transport address is the carrier's.
                    candidates[0] = if theirs.direct { Some(theirs.address) } else { theirs.hint };
                    candidates[1] = ours.local.zip(theirs.local).and_then(|(mine, peer)| {
                        eden_mainline_adapter::secure::local_pair::candidate(ours.address, theirs.address, mine, peer)
                    });
                    // An address the adapter does not take as a candidate: the two keep
                    // their link on the host path.
                    let introduction = Introduction::new(identity, secret.clone(), PROVE_MS, candidates)
                        .or_else(|| Introduction::new(identity, secret.clone(), PROVE_MS, [None; PAIR_CANDIDATES_MAX]));
                    both = Self::tell(&mut self.seats[to], &mut message, send, |control, out| control.seal_introduction(&introduction?, out));
                }
                if both {
                    self.introduced.push(allocate::ObservedPair::new(pair, id, identity.coordinator_generation));
                    done.introductions += 1;
                } else { done.failed += 1; }
            }
        }
        // The room's relay consent, to every member told this roster, once per change. Like
        // every control message, on the room's reliable channel and its allowance.
        if let Some(coordinator) = self.participant.as_deref_mut().and_then(|party| party.coordinator.as_deref_mut()) {
            for seat in self.seats.iter_mut().filter(|seat| !seat.retired && !seat.away && seat.greeted == generation) {
                let Some(snapshot) = coordinator.snapshot(seat.control.room_routing()) else { continue };
                if seat.consent == Some(snapshot) { continue; }
                // Optional work comes after introductions and shares the existing budget.
                if !budget.fits(1 + RELAY_CONSENT_BYTES) { break; }
                let Some(n) = seat.control.seal_relay_consent(snapshot, &mut message[1..]).filter(|n| *n == RELAY_CONSENT_BYTES) else { continue };
                if send(&seat.member, Some(&message[..1 + n])) { seat.consent = Some(snapshot); } else { seat.retired = true; }
            }
            let snapshot = coordinator.pool().consent();
            let eligible = |seat: &&Seat| !seat.retired && !seat.away && seat.consent == Some(snapshot) && seat.control.room_routing();
            coordinator.room_capable(self.seats.iter().filter(eligible).map(|seat| seat.member));
            coordinator.chair_legs(self.seats.iter().filter(eligible).map(|seat| {
                (seat.member, RelayLegSample {
                    srtt_ms: seat.rtt_ms, rttvar_ms: seat.rtt_variance_ms,
                    loss_basis_points: seat.loss_basis_points,
                })
            }));
            Self::reach(&mut self.seats, coordinator, budget, entropy, send);
        }
        if let Some(party) = self.participant.as_deref_mut().filter(|party| party.coordinator.is_some()) {
            done.grants = u8::try_from(Self::relay_grants(&mut self.seats, party, budget, routes, entropy, send)).unwrap_or(u8::MAX);
        }
        done
    }

    /// The coordinator's reachability collection (step S6c, Ruling 814): the core's collection
    /// (EDAE 9) on each current member's control, once per collection. Only members that hold
    /// the pool's current snapshot are asked, as for grants. Charged to the room's reliable
    /// allowance like every control; what does not fit waits for the next pass. How many
    /// members were asked.
    #[inline(never)]
    fn reach(seats: &mut [Seat], coordinator: &mut consent::Coordinator, budget: &crate::reliable::Budget, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> u32 {
        let consent = coordinator.pool().consent();
        let included = coordinator.collection_members();
        let current = |seat: &Seat| {
            !seat.retired && !seat.away && seat.consent == Some(consent) && included(seat.member)
        };
        let (mut seated, mut count) = ([[0; MEMBER_ID]; LINKS], 0);
        for seat in seats.iter().filter(|seat| current(seat)) {
            seated[count] = seat.member;
            count += 1;
        }
        if coordinator.collect(&seated[..count], entropy).is_none() { return 0; }
        let (mut message, mut asked) = ([0; 1 + allocate::COLLECTION_FRAME], 0);
        message[0] = CONTROL_MESSAGE;
        for seat in seats.iter_mut().filter(|seat| current(seat)) {
            if !budget.fits(1 + allocate::COLLECTION_FRAME) { break; }
            let Some(n) = coordinator.seal_collection(&mut seat.control, &mut message[1..]) else { continue };
            if !send(&seat.member, Some(&message[..1 + n])) { seat.retired = true; }
            coordinator.asked(&seat.member);
            asked += 1;
        }
        asked
    }

    /// The coordinator's relay pass (step S6). Only members that hold the pool's current
    /// snapshot take part, so a grant never reaches a member ahead of the consent it is
    /// scoped to. A grant is charged to the room's reliable allowance like every control and
    /// waits for the next pass when it does not fit. How many grants went out.
    #[inline(never)]
    fn relay_grants(seats: &mut [Seat], party: &mut Participant, budget: &crate::reliable::Budget, routes: &mut dyn allocate::RouteSelector, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(&Id, Option<&[u8]>) -> bool) -> u32 {
        let Some(coordinator) = party.coordinator.as_deref_mut() else { return 0 };
        let consent = coordinator.pool().consent();
        let current = |seat: &Seat| !seat.retired && !seat.away && seat.consent == Some(consent);
        let (mut message, mut told) = (None::<Box<[u8]>>, 0);
        // One heap buffer for notices and grants (a grant is the larger).
        fn buffer(message: &mut Option<Box<[u8]>>) -> &mut [u8] {
            message.get_or_insert_with(|| {
                let mut message = vec![0; 1 + RELAY_GRANT_BYTES].into_boxed_slice();
                message[0] = CONTROL_MESSAGE;
                message
            })
        }
        let (mut seated, mut rtt, mut count) = ([[0; MEMBER_ID]; LINKS], [([0; MEMBER_ID], 0); LINKS], 0);
        for seat in seats.iter().filter(|seat| current(seat)) {
            (seated[count], rtt[count]) = (seat.member, (seat.member, seat.rtt_ms));
            count += 1;
        }
        // Selection first: a grant it drops that a member holds is released in the pool and
        // leaves a notice for all three of its members (the coordinator's own release).
        coordinator.select(&seated[..count], &rtt[..count], routes, entropy);
        // Ruling 1250 Goal A: a healthy return of a route the creator is an end of. Its own
        // end drains from the receipt now; the other two are told like any return, below.
        if let Some(receipt) = coordinator.take_own_return() {
            party.own_return(&receipt);
            if let Some(coordinator) = party.coordinator.as_deref_mut() { coordinator.own_returned(receipt); }
        }
        let Some(coordinator) = party.coordinator.as_deref_mut() else { return 0 };
        // Step S7: the releases the pool applied (a member's, told to the grant's other two;
        // the coordinator's, told to all three), sealed before any grant of this pass, so on
        // each ordered control a release comes before any newer grant. A notice that does not
        // fit is not sealed: it holds every grant back to the next pass and is sealed once then.
        for at in 0..coordinator.notices() {
            for seat in seats.iter_mut().filter(|seat| !seat.retired && !seat.away) {
                if !coordinator.notice_pending(at) { break; }
                if !budget.fits(1 + RELAY_RELEASE_BYTES) { return told; }
                let message = buffer(&mut message);
                // A member of no such grant, or one told already: nothing sealed or spent.
                let Some(n) = coordinator.seal_notice(at, &mut seat.control, &mut message[1..]) else { continue };
                if !send(&seat.member, Some(&message[..1 + n])) { seat.retired = true; }
            }
        }
        for at in 0..coordinator.allocations() {
            for (member, bit) in coordinator.untold(at).into_iter().flatten() {
                let Some(seat) = seats.iter_mut().find(|seat| seat.member == member && current(seat)) else { continue };
                if !budget.fits(1 + RELAY_GRANT_BYTES) { return told; }
                let message = buffer(&mut message);
                // A candidate the core did not choose gets nothing, and its control is not spent.
                let Some(n) = coordinator.seal_grant(at, bit, &mut seat.control, &mut message[1..]) else { continue };
                if send(&seat.member, Some(&message[..1 + n])) { coordinator.told(at, bit); told += 1; } else { seat.retired = true; }
                if bit == RELAY_BIT { break; }
            }
        }
        told
    }
}

struct Queue {
    pairs: [Id; LINKS],
    /// The grant nonces of the relay routes this member is an endpoint of (zero: none).
    nonces: [Nonce; NONCES],
    /// While this member forwards for two others (step S5): each installed forwarding grant
    /// (current, standby), its nonce and the proved addresses of its two endpoints.
    forwarded: Forwarded,
    /// Source-only candidates. Shared HELD bound, always displaced by our own packets.
    transit: VecDeque<(SocketAddrV4, Box<[u8]>)>,
    room_routing: bool,
    held: VecDeque<(SocketAddrV4, Box<[u8]>)>,
    /// 0.3.2 admission: this member holds an admission place, so a joiner's admission
    /// datagrams (EDRA) are kept for it, from any address, within the same bound.
    admission: bool,
    /// 0.3.2 admission (R1270 A3): the kept DHT worker's gate and the DHT classifier; DHT
    /// datagrams from unknown nodes go there, only while the gate is open.
    dht: Option<KeptDht>,
    /// 0.3.2 volunteering (Ruling 1295 C): the places of this pass that an outside route's
    /// datagrams took on this member's forwarder, until the pass's own datagrams are used up.
    outside: usize,
}

impl Queue {
    /// The places this pass leaves for the member's own datagrams: the outside route's take theirs.
    fn places(&self) -> usize { HELD.saturating_sub(self.outside) }
}

/// Per forwarding grant slot (current, standby): its nonce and its endpoints' proved addresses.
type Forwarded = [Option<(Nonce, [Option<SocketAddrV4>; 2])>; FORWARD_SLOTS];

struct Shared {
    queue: Mutex<Queue>,
    /// Relay envelopes (EDMR) dropped: malformed, under no grant nonce of this member, or
    /// past the pass's budget. Counted without the lock.
    dropped: AtomicU32,
    /// R828 trace: pair datagrams dropped because the lock was taken, or because the pass
    /// already held HELD. Counted as `dropped` is; read by no decision.
    busy: AtomicU32,
    full: AtomicU32,
}

/// The pair datagrams a guest's room socket read, for its links to take on the same worker
/// pass. The socket's gate fills it; it keeps only datagrams that name a pair this guest
/// has, or a relay envelope under one of its grant nonces, and no more than one pass reads.
#[derive(Clone)]
pub(crate) struct Inbox(Arc<Shared>);

/// R1270 A3: the kept DHT worker's gate and what classifies a DHT datagram.
type KeptDht = (crate::p2p::member_dht::DhtGate, fn(&[u8]) -> bool);

/// 0.3.2 admission: the member-control headers of the creator's controls for a member's
/// admission place (EDMI 22 nomination, 23 flight, 24 route). The core opens them; this routes.
const ADMISSION_CONTROLS: [[u8; 6]; 3] = [
    participant::member_header(MemberKind::AdmissionNomination),
    participant::member_header(MemberKind::AdmissionFlight),
    participant::member_header(MemberKind::AdmissionRoute),
];

impl Inbox {
    fn new() -> Self {
        let queue = Queue { pairs: [[0; MEMBER_ID]; LINKS], nonces: [[0; 16]; NONCES], forwarded: [None; FORWARD_SLOTS], transit: VecDeque::new(), room_routing: false, held: VecDeque::new(), admission: false, dht: None, outside: 0 };
        Self(Arc::new(Shared { queue: Mutex::new(queue), dropped: AtomicU32::new(0), busy: AtomicU32::new(0), full: AtomicU32::new(0) }))
    }

    /// Whether the relay envelope `datagram` was kept for this member's participant: a
    /// well-formed one under a grant nonce it is an endpoint of, or under a forwarding grant's
    /// nonce from one of that grant's two endpoints, while the pass has room. Any other
    /// envelope is dropped and counted. Never the room transport's either way. A nonce only
    /// routes: the core authenticates every envelope it is handed.
    pub(crate) fn offer_relay(&self, from: SocketAddrV4, datagram: &[u8]) -> bool {
        let kept = participant::nonce_of(datagram).is_some_and(|nonce| {
            // Only the room worker uses the queue; a lock it cannot take drops the datagram.
            let Ok(mut queue) = self.0.queue.try_lock() else { return false };
            if queue.nonces.iter().any(|held| held == nonce) {
                return self.keep_own(&mut queue, from, datagram);
            }
            let transit = queue.forwarded.iter().flatten().any(|(grant, sources)| grant[..] == *nonce && sources.contains(&Some(from)));
            if !transit || queue.held.len() + queue.transit.len() >= queue.places() {
                return false;
            }
            // Ruling 1006 C1: gameplay a volunteer carries goes on with the pass's own reads
            // (`direct`), not on the spare pass that serves the transit lane.
            if !queue.room_routing && datagram.get(6) == Some(&(FrameClass::Stream as u8)) {
                queue.held.push_back((from, datagram.into()));
                return true;
            }
            queue.transit.push_back((from, datagram.into()));
            true
        });
        if !kept { self.0.dropped.fetch_add(1, Relaxed); }
        kept
    }

    fn keep_own(&self, queue: &mut Queue, from: SocketAddrV4, datagram: &[u8]) -> bool {
        if queue.held.len() >= queue.places() {
            // Ruling 1006 C1 keeps the gameplay envelopes this member carries in this lane.
            // They stay source-only candidates: our own packet takes the newest one's place.
            let (held, nonces) = (&mut queue.held, &queue.nonces);
            let Some(at) = held.iter().rposition(|(_, kept)| Self::carried(nonces, kept)) else { return false };
            let _ = held.remove(at);
            self.missed();
        }
        if queue.held.len() + queue.transit.len() >= queue.places() {
            let _ = queue.transit.pop_back();
            self.missed();
        }
        queue.held.push_back((from, datagram.into()));
        true
    }

    /// Whether kept is a class Stream envelope held for forwarding: one under a grant this
    /// member is no endpoint of.
    fn carried(nonces: &[Nonce; NONCES], kept: &[u8]) -> bool {
        kept.get(6) == Some(&(FrameClass::Stream as u8))
            && participant::nonce_of(kept).is_some_and(|nonce| !nonces.iter().any(|known| known[..] == *nonce))
    }

    fn transit(&self) -> Option<(SocketAddrV4, Box<[u8]>)> {
        self.0.queue.try_lock().ok()?.transit.pop_front()
    }

    /// A kept envelope that neither a carrier nor the forwarder took: counted with the others.
    fn missed(&self) { self.0.dropped.fetch_add(1, Relaxed); }

    /// The forwarding grants this member holds (current, standby): each one's nonce and its
    /// endpoints' proved addresses; None for a slot without a grant. A change (install,
    /// withdrawal, promotion, a new address) drops the transit lane, counted.
    fn relay_from(&self, forwarded: Forwarded) {
        if let Ok(mut queue) = self.0.queue.try_lock() {
            if queue.forwarded != forwarded {
                self.0.dropped.fetch_add(queue.transit.len() as u32, Relaxed);
                queue.transit.clear();
                queue.forwarded = forwarded;
            }
        }
    }

    /// The relay envelopes dropped so far.
    pub(crate) fn relay_dropped(&self) -> u32 { self.0.dropped.load(Relaxed) }

    /// R828 trace: pair datagrams dropped for a taken lock, and for a full pass.
    fn drops(&self) -> (u32, u32) { (self.0.busy.load(Relaxed), self.0.full.load(Relaxed)) }

    /// Whether `datagram` is a pair's and not the room transport's. It is kept when it
    /// names a pair of this guest and the pass has room for it.
    pub(crate) fn offer(&self, from: SocketAddrV4, datagram: &[u8]) -> bool {
        // A route probe (1), a recovery probe (2) or an on-demand check (3, R846): the pair is
        // at the same place in all three.
        let pair = if datagram.starts_with(b"EDMP\x01") || datagram.starts_with(b"EDMP\x02") || datagram.starts_with(b"EDMP\x03") {
            // A proved NAT mapping may differ from the introduction, but a probe
            // must not solicit a reply to a source excluded as a route candidate.
            let ip = from.ip();
            if from.port() == 0 || ip.is_unspecified() || ip.is_loopback() || ip.is_link_local() || ip.octets()[0] >= 224 {
                return true;
            }
            (datagram.len() == PROBE_LEN).then(|| &datagram[24..40])
        } else if datagram.starts_with(b"EDMT\x02") {
            (PAIR_OVERHEAD + 1..=PAIR_FRAME).contains(&datagram.len()).then(|| &datagram[8..24])
        } else if participant::envelope(datagram) {
            // A relay envelope (EDMR): this member's participant's or nobody's.
            self.offer_relay(from, datagram);
            return true;
        } else if datagram.starts_with(b"EDRA") {
            // 0.3.2 admission: a joiner's or the creator's datagram for this member's admission
            // place, kept only while it holds one; never the room transport's either way.
            self.offer_admission(from, datagram);
            return true;
        } else {
            // R1270 A3: a DHT datagram for the kept worker while a nomination is published.
            return self.offer_dht(from, datagram);
        };
        // Only the room worker uses the queue; a lock it cannot take drops the datagram.
        let lock = self.0.queue.try_lock();
        let Some(pair) = pair else { return true };
        // R828 trace: the two drops are counted, nothing else changes.
        let Ok(mut queue) = lock else { self.0.busy.fetch_add(1, Relaxed); return true };
        if pair != [0; MEMBER_ID] && queue.pairs.iter().any(|known| known == pair) && !self.keep_own(&mut queue, from, datagram) {
            self.0.full.fetch_add(1, Relaxed);
        }
        true
    }

    /// 0.3.2 admission: whether `datagram` (EDRA) was kept for the admission place: only while
    /// this member holds one, and while the pass has room (the bound of its own datagrams).
    fn offer_admission(&self, from: SocketAddrV4, datagram: &[u8]) -> bool {
        let Ok(mut queue) = self.0.queue.try_lock() else { self.0.busy.fetch_add(1, Relaxed); return false };
        if !queue.admission || datagram.len() > eden_mainline_adapter::secure::ADMISSION_WIRE_MAX { return false; }
        // Ruling 1285 C: the member's own game goes first: admission datagrams take at most
        // half of the held places, the rest stays for its pair frames.
        let admission = queue.held.iter().filter(|(_, kept)| kept.starts_with(b"EDRA")).count();
        if admission >= ADMISSION_HELD || queue.held.len() + queue.transit.len() >= queue.places() {
            self.0.full.fetch_add(1, Relaxed);
            return false;
        }
        queue.held.push_back((from, datagram.into()));
        true
    }

    /// R1270 A3: whether `datagram` was a DHT datagram the kept worker's open gate took.
    fn offer_dht(&self, from: SocketAddrV4, datagram: &[u8]) -> bool {
        let Some((gate, dht)) = self.0.queue.try_lock().ok().and_then(|queue| queue.dht.clone()) else { return false };
        gate.offer(from, datagram, dht)
    }

    /// 0.3.2 admission: the kept DHT worker's gate, and what classifies a DHT datagram.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn keep_dht(&self, gate: crate::p2p::member_dht::DhtGate, dht: fn(&[u8]) -> bool) {
        if let Ok(mut queue) = self.0.queue.try_lock() { queue.dht = Some((gate, dht)); }
    }

    /// 0.3.2 admission: this member holds an admission place (true) or no longer does.
    pub(crate) fn admit(&self, on: bool) {
        if let Ok(mut queue) = self.0.queue.try_lock() {
            queue.admission = on;
            if !on { queue.held.retain(|(_, datagram)| !datagram.starts_with(b"EDRA")); }
        }
    }

    fn watch(&self, pairs: [Id; LINKS], nonces: [Nonce; NONCES], room_routing: bool) {
        if let Ok(mut queue) = self.0.queue.try_lock() {
            (queue.pairs, queue.nonces, queue.room_routing) = (pairs, nonces, room_routing);
            let forwarded = queue.forwarded;
            queue.held.retain(|(_, datagram)| {
                // 0.3.2 admission: `admit` decides about these.
                if datagram.starts_with(b"EDRA") { return true; }
                if participant::envelope(datagram) {
                    // An endpoint's own envelope, or a Stream envelope kept for forwarding.
                    let keep = nonces.iter().any(|known| *known != [0; 16] && known[..] == datagram[8..24])
                        || forwarded.iter().flatten().any(|(grant, _)| grant[..] == datagram[8..24]);
                    if !keep { self.0.dropped.fetch_add(1, Relaxed); }
                    return keep;
                }
                let pair = if datagram.len() == PROBE_LEN && datagram.starts_with(b"EDMP") { &datagram[24..40] } else { &datagram[8..24] };
                pairs.iter().any(|known| known == pair)
            });
        }
    }

    fn take(&self) -> Option<(SocketAddrV4, Box<[u8]>)> {
        let mut queue = self.0.queue.try_lock().ok()?;
        let next = queue.held.pop_front();
        // The pass's own datagrams are used up: its outside places end with it.
        if next.is_none() { queue.outside = 0; }
        next
    }

    /// 0.3.2 volunteering (Ruling 1295 C): whether an outside route's datagram may take one of
    /// this pass's places: only while at least as many places are left after it as outside
    /// datagrams already took (Eden's rule, review/eden-0.3.2-volunteer d2b3a2ce89). An outside
    /// burst that comes first so takes at most half of the pass, and the member's own datagrams
    /// of that pass still find theirs. No number of its own: the pass's existing `HELD`.
    fn outside_may(&self) -> bool {
        let Ok(queue) = self.0.queue.try_lock() else { return false };
        let used = queue.held.len() + queue.transit.len() + queue.outside;
        used < HELD && HELD - used > queue.outside
    }

    /// An outside route's datagram took one of this pass's places.
    fn outside_took(&self) {
        if let Ok(mut queue) = self.0.queue.try_lock() { queue.outside += 1; }
    }
}

/// Whether `datagram` can be a pair's or an admission tunnel's at all: a route or recovery probe
/// (EDMP), a pair frame (EDMT), a relay envelope (EDMR) or an admission datagram (EDRA) all start
/// alike. One prefix compare, so a gate can keep
/// every ordinary game datagram at that cost before any member lookup (Ruling 1250 Goal A).
#[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
pub(crate) fn pair_prefix(datagram: &[u8]) -> bool {
    // 0.3.2: admission datagrams (EDRA) share the two-byte stem and differ in the third byte only.
    datagram.get(..2) == Some(&b"ED"[..]) && matches!(datagram.get(2), Some(b'M' | b'R'))
}

/// A guest's links as the relay forwarder sees them (step S5): the roster and the proved,
/// live direct legs to the two members it forwards for.
struct LinkLegs<'a> {
    links: &'a mut [Link],
    roster: Option<Roster>,
}

impl participant::Legs for LinkLegs<'_> {
    fn roster(&self) -> Option<Roster> { self.roster }

    fn legs(&mut self, [first, second]: [Id; 2]) -> Option<[eden_mainline_adapter::secure::relay::DirectLeg<'_>; 2]> {
        let at = |member: Id| self.links.iter().position(|link| link.member == member);
        let (i, j) = (at(first)?, at(second)?);
        if i == j { return None; }
        let (low, high) = self.links.split_at_mut(i.max(j));
        let (lower, higher) = (&mut low[i.min(j)], &mut high[0]);
        let (a, b) = if i < j { (lower, higher) } else { (higher, lower) };
        if [&*a, &*b].iter().any(|link| link.route.is_some_and(|to| !link.permits(to, false))) { return None; }
        Some([a.session.relay_leg()?, b.session.relay_leg()?])
    }
}

/// Where a link's frame goes.
pub(crate) enum Path<'a> {
    /// To the host, for it to forward to this member.
    Hub(&'a Id),
    /// Straight to the member's proved address.
    Direct(SocketAddrV4),
    /// To the host itself, on this guest's sealed channel.
    Host,
    /// A relay envelope, to the proved address of the member that relays it (participant
    /// relay, steps S4/S5). The same socket write as `Direct`.
    #[cfg_attr(not(test), allow(dead_code))]
    Via(SocketAddrV4),
    /// A room packet for the host to route as any other (Ruling 1002 C1: a guest's
    /// addressed copy of its game broadcast, for the creator or a member not direct).
    Room,
}

struct Link {
    member: Id,
    /// The member's room address, from the host's map.
    address: Option<Ipv4Addr>,
    session: PairSession,
    chair_stream: Option<Box<eden_mainline_adapter::secure::pair_session::ChairStream>>,
    /// Ruling 1250 Goal B: the chair stream drains after a healthy return until this time,
    /// then it is dropped. It sends nothing meanwhile.
    chair_drain: Option<u64>,
    /// One opaque hub offer can arrive before the last proof datagram. It grants
    /// nothing until the adapter opens it again on the proved route.
    early_offer: Option<[u8; PAIR_OVERHEAD + 16]>,
    offer_after_install: bool,
    candidates: [Option<SocketAddrV4>; PAIR_CANDIDATES_MAX],
    local: Option<super::local_pair::Hint>,
    probe_at: u64,
    /// The first proof's deadline: the introduction's own (`ReceivedIntroduction::until_ms`,
    /// PROVE_MS after it arrived). From then on the core takes no first-flight datagram.
    proof_until: u64,
    /// Since when the oldest packet sent directly has waited while the member
    /// acknowledged nothing new.
    waiting: Option<u64>,
    /// The last packet the member acknowledged.
    delivered: u64,
    /// This guest's packets go straight to the member.
    direct: bool,
    /// The member's packets may come straight to this guest: this end acknowledged its
    /// offer. Only read while the link recovers.
    inbound: bool,
    /// The direct route was given up. The link stays on the host path until the route is
    /// proved again and both directions have moved back to it.
    ended: bool,
    /// The member's mutually proved endpoint, also observed on opened direct
    /// packets. An idle member need not send game data before a hand-over.
    route: Option<SocketAddrV4>,
    /// Pair-direct-hold (Ruling 828): this end's copies of the frames sent straight and not
    /// acknowledged, oldest first, as sealed. The adapter keeps its own for a fall-back.
    sent: VecDeque<Box<[u8]>>,
    /// ACK timeouts since the last evidence that the direct route carries.
    strikes: u8,
    /// The newest frame a timeout put on the host path as well.
    hedged: u64,
    /// Ruling 1003 B2/B3, 1004 A1: when the wait that gave the first strike began.
    struck: u64,
    /// R828 ACK-path trace: written here, read by no decision.
    trace: AckTrace,
    /// Ruling 1002 C6: this link's game broadcast stream counts.
    stream: StreamTrace,
    /// Ruling 1250 Goal A: a link between the creator and a guest. Its one candidate is the
    /// room connection's own address, and no other source or destination is ever used.
    /// co11/R6: a tunneled guest's are the creator's endpoints from the room record instead.
    room_only: bool,
    /// co11: the creator's link to a carried seat, until its route is proved: the carrier's
    /// tuple (the seat's room transport address), never the seat's. The link has no candidate;
    /// the pair's own authenticated proof names the seat's tuple (`may_learn`, `learn_route`).
    carried: Option<SocketAddrV4>,
    /// co11/R5: this end's direction completed a direct cutover (`direct_again`) since the product
    /// last asked (`Pairs::take_creator_direct`). Only the creator link's is ever taken.
    cut_over: bool,
}

/// The sequence of a pair frame this end sealed, from the core's clear-header view.
fn sequence_of(frame: &[u8]) -> u64 {
    match wire_view::classify(frame) { Some(FrameView::Pair(view)) => view.sequence, _ => 0 }
}

impl Link {
    #[allow(clippy::too_many_arguments)]
    fn new(member: Id, address: Option<Ipv4Addr>, session: PairSession, candidates: [Option<SocketAddrV4>; PAIR_CANDIDATES_MAX], local: Option<super::local_pair::Hint>, now: u64, proof_until: u64, room_only: bool) -> Self {
        Self { member, address, session, chair_stream: None, chair_drain: None, early_offer: None, offer_after_install: false, candidates, local, probe_at: now, proof_until, waiting: None, delivered: 0, direct: false, inbound: false, ended: false, route: None, sent: VecDeque::new(), strikes: 0, hedged: 0, struck: 0, trace: AckTrace::default(), stream: StreamTrace::default(), room_only, carried: None, cut_over: false }
    }

    fn permits(&self, to: SocketAddrV4, recovering: bool) -> bool {
        // The core cannot know the room address: SSC holds a creator link to it (R1251).
        // co11/R6: a tunneled guest's creator link holds the record's creator endpoints.
        if self.room_only { return self.candidates.contains(&Some(to)); }
        self.local.as_ref().is_none_or(|hint| hint.permits(to, recovering))
    }

    fn send_direct(&self, to: SocketAddrV4, frame: &[u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        self.permits(to, false) && send(Path::Direct(to), frame)
    }

    /// co11: the creator's link to a carried seat with no proved route yet may hand the core a
    /// proof datagram from `from` (never the carrier's tuple) and send the core's own proof
    /// reply there. The core answers only what the pair's key authenticated, within its bounded
    /// source tuples, so an unproven datagram gets nothing.
    fn may_learn(&self, from: SocketAddrV4) -> bool {
        self.candidates[0].is_none() && self.carried.is_some_and(|carrier| carrier != from)
    }

    /// co11: the route the pair's own proof established becomes the carried seat's one candidate.
    fn learn_route(&mut self) {
        if let Some(route) = self.route.filter(|route| self.may_learn(*route)) {
            self.candidates[0] = Some(route);
            self.carried = None;
        }
    }

    /// A proof flight the core produced for `to`: to a permitted address, or (co11) to the source
    /// of an authenticated proof datagram on a carried seat's link.
    fn send_proof(&self, to: SocketAddrV4, packet: &[u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        (self.permits(to, false) || self.may_learn(to)) && send(Path::Direct(to), packet)
    }

    /// A data frame that goes straight: copied until the member acknowledges it. Only
    /// frames of the current traffic term are kept.
    fn keep_sent(&mut self, frame: &[u8]) {
        let term = frame.get(32..40);
        self.sent.retain(|kept| kept.get(32..40) == term);
        if self.sent.len() >= DIRECT_WINDOW { self.sent.pop_front(); }
        self.sent.push_back(frame.into());
    }

    /// The hold ends with the fallback: the timeouts and the copies start over. The
    /// fallback resends every unacknowledged frame, hedged ones included: the member
    /// may have acknowledged a hedge copy only on the dead direct leg, and the resend
    /// through the host is what brings that acknowledgement back on the host path.
    fn finish_hold(&mut self) {
        self.sent.clear();
        (self.strikes, self.hedged) = (0, 0);
    }

    /// An ACK timeout short of ACK_STRIKES: what went straight and is unacknowledged also
    /// goes through the host, unchanged and oldest first, and the route stays. The
    /// member's delivery watermark drops whichever copy arrives second. A copy the host's
    /// queue does not take ends the copies; a fall-back resends everything anyway.
    ///
    /// Ruling 1003 B2 / 1004 A: the wait stops here; only a frame that then goes straight,
    /// and only straight, starts it again (`route`), or a window still full at the next
    /// deadline (`tick`). A round copies only frames above `hedged`: the host's ordered
    /// channel already carries the earlier ones. `since` is when the wait began.
    fn hedge(&mut self, since: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        let (delivered, floor) = (self.delivered, self.delivered.max(self.hedged));
        (self.strikes, self.hedged, self.struck, self.waiting) = (self.strikes.saturating_add(1), floor, since, None);
        self.sent.retain(|kept| sequence_of(kept) > delivered);
        for kept in self.sent.iter().filter(|kept| sequence_of(kept) > floor) {
            if !send(Path::Hub(&self.member), &kept[..]) { break; }
            self.hedged = sequence_of(kept);
        }
    }

    /// During a drain: what went straight and is unacknowledged also goes through the host, once,
    /// oldest first. Nothing new is sealed then, so a packet that was lost would be missing for
    /// good, and the drain, which ends with the last packet of the match, would never end. The
    /// route stays and no strike counts. What the host's queue does not take is tried again.
    fn send_rest(&mut self, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        let (delivered, floor) = (self.delivered, self.delivered.max(self.hedged));
        self.sent.retain(|kept| sequence_of(kept) > delivered);
        for kept in self.sent.iter().filter(|kept| sequence_of(kept) > floor) {
            if !send(Path::Hub(&self.member), &kept[..]) { break; }
            self.hedged = sequence_of(kept);
        }
        self.waiting = None;
    }

    /// Ruling 1004 A4: a hand-over that installs or cancels starts the strikes over.
    pub(super) fn clear_strike(&mut self) {
        (self.strikes, self.hedged, self.struck, self.waiting) = (0, 0, 0, None);
    }


    /// The frames that were sent directly and not acknowledged go through the host, oldest
    /// first, as they were sealed. False when the host's queue did not take one: that one
    /// stays the link's next, and nothing newer may pass it.
    fn flush(&mut self, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        while let Some((sequence, frame)) = self.session.next_relay() {
            if !send(Path::Hub(&self.member), frame) { return false; }
            self.session.relay_queued(sequence);
        }
        true
    }

    /// Back to the host path, and the member is told to do the same, until the route is
    /// proved again. A link that recovers falls back the same way once its packets go
    /// straight again in either direction. False when the host's queue did not take all of it.
    fn fall_back(&mut self, frame: &mut [u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        if !self.ended || self.direct || self.inbound {
            self.early_offer = None;
            (self.ended, self.direct, self.inbound, self.waiting) = (true, false, false, None);
            let fallback = self.session.fallback(frame);
            self.finish_hold();
            if let Some(n) = fallback {
                if !send(Path::Hub(&self.member), &frame[..n]) { return false; }
            }
        }
        self.flush(send)
    }

    /// This guest's packets for the member go through the host.
    fn on_host(&self) -> bool { self.ended && !self.direct }

    /// The first part of a link's turn on a worker pass, for any owner of links (a guest's
    /// `Pairs`, the creator's own links): route probes, the first proof's deadline, a fallback
    /// prefix still pending, and this end's acknowledgements. `hold`: whether a relay route of
    /// the pair keeps the acknowledgement for its own turn. False: the host's queue refused,
    /// and the pass ends here.
    fn turn_head(
        &mut self, now: u64, (quiet, room_routing): (bool, bool),
        #[cfg(feature = "test-block-direct")] peer: Option<Ipv4Addr>,
        frame: &mut [u8], hold: &mut dyn FnMut(&Id, &[u8]) -> bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool,
    ) -> bool {
        let link = self;
        if !quiet && !link.ended && now >= link.probe_at && (link.candidates.iter().any(Option::is_some) || link.local.as_ref().is_some_and(|hint| hint.permits(hint.endpoint, false))) {
            if let Some(probe) = link.session.probe(now) {
                // The second slot holds a candidate only on a tunneled guest's creator link (co11/R6:
                // the record's endpoints in order); elsewhere it became the local hint.
                for candidate in link.candidates[..2].iter().flatten().copied()
                    .chain(link.local.as_ref().map(|hint| hint.endpoint))
                    .chain(link.candidates[2..].iter().flatten().copied()) {
                    // Test seats only: no route probe to the dropped pair.
                    #[cfg(feature = "test-block-direct")]
                    if link.blocked(peer) { break; }
                    link.send_direct(candidate, &probe[..], send);
                }
            }
            link.probe_at = now + PROBE_EVERY_MS;
        }
        // Ruling 835 (never-direct pairs): a link whose first proof never completed by
        // its deadline can no longer complete it (the core takes no first-flight datagram
        // from then on). It gives the direct route up the way a route that failed does:
        // the same FALLBACK on the host path, which the creator's hub observes, so the pair
        // can be collected and relayed like a fallen pair, and the adapter's recovery
        // schedule (`recover`) keeps trying the direct path. A proof that completed in
        // time never comes here.
        if !quiet && !link.ended && link.route.is_none() && now >= link.proof_until && !link.fall_back(frame, send) { return false; }
        // A full reliable queue can leave a fallback prefix pending even
        // after its carrier disappeared. Retry it before any newer data.
        if link.on_host() && link.session.next_relay().is_some() && !link.flush(send) { return false; }
        if let Some((path, n)) = link.session.delivery_ack(frame) {
            // The acknowledgement is sealed once. One the direct route did not take
            // goes through the host, which takes it as it is.
            let direct = match path {
                Transport::Direct(to) => link.send_direct(to, &frame[..n], send),
                Transport::Hub => false,
            };
            // On the host path, a pair with a proved relay route has it carried on the
            // relay's turn this pass (step S4). R828 trace: the same calls in the same
            // order, each outcome counted.
            if direct {
                bump(&mut link.trace.counts.ack_out_direct);
            } else if hold(&link.member, &frame[..n]) {
                bump(&mut link.trace.counts.ack_out_relay);
            } else if send(Path::Hub(&link.member), &frame[..n]) {
                bump(&mut link.trace.counts.ack_out_hub);
            } else {
                return false;
            }
        }
        // Ruling 1002 C4: the stream's feedback goes straight or not at all, and stream
        // copies the member stopped confirming (the core's reading) send the pair back to
        // the host path by the same fallback as a route that failed. The drain's fence
        // holds for it as for the ACK wait below: a hand-over's leg is not revoked.
        if let Some((to, n)) = link.session.stream_ack(frame, now) {
            bump(&mut link.stream.counts.acks);
            if link.send_direct(to, &frame[..n], send) && room_routing {
                link.session.note_route_stream_dispatch(&frame[..n], now);
            }
        }
        true
    }

    /// The rest of a link's turn: a stalled stream, the strikes and the ACK wait. `draining`:
    /// a hand-over's drain holds this link. False: the host's queue refused, and the pass ends.
    fn turn_tail(&mut self, now: u64, draining: bool, frame: &mut [u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        let link = self;
        let on_host = link.on_host();
        if !link.ended && link.session.stream_stalled(now) && !draining {
            bump(&mut link.stream.counts.stalls);
            return link.fall_back(frame, send);
        }
        // Ruling 1003 B3: stream progress since the struck wait began shows that the pair
        // carries both ways (the figure is clamped to what this end sent): no strike.
        if link.strikes != 0 && link.session.stream_last_progress().is_some_and(|at| at >= link.struck) {
            (link.strikes, link.waiting) = (0, None);
        }
        // Ruling 1004 A1: a window still full at the deadline after the first is the
        // second strike, timed from the first deadline.
        let full = link.strikes != 0 && link.direct && !link.ended && link.session.send_blocked() && !link.session.handover_pending();
        if full && link.waiting.is_none() { link.waiting = Some(link.struck.saturating_add(ACK_WAIT_MS)); }
        // Ruling 1003 B2: otherwise, after a strike only a frame that went straight and
        // only straight (sent after the copy round) can earn the second; with none
        // outstanding the wait stops and the strike stays for the next such frame.
        let straight = link.strikes == 0 || full || link.sent.iter().any(|kept| sequence_of(kept) > link.hedged);
        // The drain owns delivery progress until install or cancellation, ahead of all of
        // the above (Ruling 1004 A4). Keep acknowledging old data, but a delayed ACK
        // cannot revoke its route.
        if draining && !on_host && link.session.awaiting_delivery() {
            if now.saturating_sub(*link.waiting.get_or_insert(now)) >= ACK_WAIT_MS { link.send_rest(send); }
        } else if on_host || !straight || (link.strikes == 0 && !link.session.awaiting_delivery()) || draining {
            link.waiting = None;
        } else if now.saturating_sub(*link.waiting.get_or_insert(now)) >= ACK_WAIT_MS {
            // Pair-direct-hold (Ruling 828): the last timeout of ACK_STRIKES gives the
            // route up as before; an earlier one copies through the host and keeps it.
            // Anchor the second timeout to the first deadline, not the
            // worker pass that noticed it. Never send a late catch-up hedge.
            let deadline = link.waiting.unwrap_or(now).saturating_add(ACK_WAIT_MS);
            let hedge = link.strikes.saturating_add(1) < ACK_STRIKES && now.saturating_sub(deadline) < ACK_WAIT_MS;
            // R828 trace: what the wait looked like, before the hedge or fallback acts.
            link.trace.waited(!hedge, link.delivered, link.waiting.unwrap_or(now), now);
            if hedge {
                let since = link.waiting.unwrap_or(now);
                link.hedge(since, send);
            } else if !link.fall_back(frame, send) {
                return false;
            }
        }
        true
    }

    /// Test seats only: this link's direct path is the one the seat drops.
    #[cfg(feature = "test-block-direct")]
    fn blocked(&self, peer: Option<Ipv4Addr>) -> bool { peer.is_some() && self.address == peer }

    /// The adapter completes a recovery proof by accepting Confirmed or by
    /// handing us its own Confirmed to send. Only those two paths call here.
    /// Keep the proved peer for standby even when no game packet follows. The
    /// two directions must cut over on this proof, never on an expired one.
    fn proof_flight(&mut self, peer: SocketAddrV4, flight: u8) {
        if flight == Flight::Confirmed as u8 {
            self.route = Some(peer);
            (self.direct, self.inbound) = (false, false);
        }
    }

    /// A link that recovers is direct again once both directions are: the member's
    /// packets may come straight and this guest's go straight.
    fn recovered(&mut self) {
        if self.ended && self.direct && self.inbound {
            // The outgoing direction may have started sending before the peer's
            // offer arrived. Do not discard those frames or restart their deadline.
            self.ended = false;
        }
    }

    /// This end's direction is direct again: the core's DirectActive (the peer's ACCEPT), or
    /// a completion on the peer's direct stream (FFI-CHANGES-batch1 row 5). One place for
    /// both, as Eden's case 3 (15c4ef2db9). A relay route still waiting for this pair gives
    /// its prefix back to the ordered hub at once, since a fallback can come before the next
    /// relay turn; then the link recovers when both directions are direct.
    fn direct_again(&mut self, party: Option<&mut Participant>) {
        if let Some(party) = party {
            if let Some(slot) = party.carrying(&self.member) {
                if party.carrier(slot).and_then(|carrier| carrier.waiting.take()).is_some() { self.session.relay_lost(); }
            }
        }
        self.direct = true;
        // co11/R5: the core's completed cutover (never a product counter), for the seat's room
        // connection to prove the same tuple once.
        self.cut_over = true;
        self.recovered();
    }

    /// After an opened direct stream frame: the core says once (`take_direct_active`) when
    /// that frame finished this end's return to direct, the peer's ACCEPT being lost or late.
    pub(super) fn stream_completed(&mut self, party: Option<&mut Participant>) {
        if self.ended && self.session.take_direct_active() { self.direct_again(party); }
    }

    /// After this end proved the route again: a member's offer that came first is
    /// answered now, and this end makes its own offer when the adapter allows one.
    fn reoffer(&mut self, packet: &mut [u8], own: Option<Ipv4Addr>, now: u64, frame: &mut [u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        // An offer the adapter cannot take yet (this end's proof is not complete) is kept.
        if let Some(early) = self.early_offer {
            match self.session.open(Transport::Hub, &early, packet) {
                Some(opened @ PairPacket::AcceptedOffer(_)) => {
                    self.early_offer = None;
                    self.opened(None, opened, packet, own, now, frame, send);
                    return;
                }
                Some(_) => self.early_offer = None,
                None => (),
            }
        }
        if let Some(n) = self.session.offer_direct(frame) {
            send(Path::Hub(&self.member), &frame[..n]);
        }
    }

    /// A signed authority message for this member: straight to it where the route is
    /// proved, through the host otherwise. Whether it was sent.
    fn say(&mut self, payload: &[u8], frame: &mut [u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        let Some((path, n)) = self.session.seal_authority(payload, frame) else { return false };
        match path {
            Transport::Direct(to) => self.send_direct(to, &frame[..n], send) || send(Path::Hub(&self.member), &frame[..n]),
            Transport::Hub => send(Path::Hub(&self.member), &frame[..n]),
        }
    }

    /// What an opened frame asks for. The length of a room packet that `out` now holds for
    /// the room: one from the room address the host's map gives this member, to this
    /// guest's own address and no other. A member cannot speak for another's address over
    /// its own link, nor to everybody.
    #[allow(clippy::too_many_arguments)]
    fn opened(&mut self, party: Option<&mut Participant>, packet: PairPacket, out: &[u8], own: Option<Ipv4Addr>, now: u64, frame: &mut [u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<usize> {
        match packet {
            PairPacket::Data(n) => {
                let wire = out.get(..n).filter(|wire| wire.first() == Some(&PACKET))?;
                let route = RoomAddressing::endpoints(wire)?;
                (!route.broadcast && self.address == Some(*route.from.ip()) && own == Some(*route.to.ip())).then_some(())?;
                // The old ACCEPT may have been in flight at install. Data proves the peer
                // installed too. The core excludes a pending or already active cutover.
                if std::mem::take(&mut self.offer_after_install) && self.route.is_some() && !self.ended && !self.direct {
                    if let Some(n) = self.session.offer_direct(frame) {
                        send(Path::Hub(&self.member), &frame[..n]);
                    }
                }
                Some(n)
            }
            PairPacket::AcceptedOffer(offer) => {
                if let Some(n) = self.session.acknowledge_direct(offer, frame) {
                    self.inbound = true;
                    send(Path::Hub(&self.member), &frame[..n]);
                }
                // The member offered, so it has proved the route: this end's own offer
                // cannot reach it before that. An offer that did would be lost for good.
                if let Some(n) = self.session.offer_direct(frame) {
                    send(Path::Hub(&self.member), &frame[..n]);
                }
                self.recovered();
                None
            }
            PairPacket::DirectActive => {
                self.direct_again(party);
                None
            }
            PairPacket::Fallback => {
                self.early_offer = None;
                self.finish_hold();
                (self.ended, self.direct, self.inbound, self.waiting) = (true, false, false, None);
                self.flush(send);
                None
            }
            // Only an acknowledgement of something new restarts the wait. One that repeats
            // the last says a later packet arrived and an earlier one did not.
            PairPacket::DeliveryAcknowledged(delivered) => {
                bump(if delivered > self.delivered { &mut self.trace.counts.ack_in_adv } else { &mut self.trace.counts.ack_in_same });
                if delivered > self.delivered {
                    self.delivered = delivered;
                    while self.sent.front().is_some_and(|kept| sequence_of(kept) <= delivered) { self.sent.pop_front(); }
                    // A frame that went only straight arrived: the direct route carries. One
                    // a timeout also put on the host path proves nothing about it.
                    if delivered > self.hedged { self.strikes = 0; }
                    // An ACK covering only the hedge cannot postpone the second
                    // strike, even when it temporarily empties the window.
                    if self.strikes == 0 {
                        self.waiting = (!self.on_host() && self.session.awaiting_delivery()).then_some(now);
                    }
                } else if delivered == self.delivered && delivered == self.hedged && self.strikes != 0 {
                    // A repeat: the member had a frame twice, or one across a gap. The host
                    // carries each copy once and in order, so one of them came straight.
                    self.strikes = 0;
                    if !self.session.awaiting_delivery() { self.waiting = None; }
                }
                None
            }
            // A signed authority message from this member: its readers keep it before
            // this is called.
            PairPacket::Authority(_) => None,
            // Stream frames open only on the direct route (`streamed`).
            PairPacket::Stream(_) => None,
        }
    }

    /// Ruling 1002 C5/C6: a stream frame from this member opened from `datagram` into
    /// `packet`, `n` bytes of it a room packet (0: feedback only, nothing for the room). The
    /// length of the room packet to hand on: one from the room address the host's map gives
    /// this member, to this guest's own address and no other, unflagged as it was sent. The
    /// room takes it as any addressed packet: the socket's broadcast option is not applied
    /// to a copy on either route (Ruling 1004 C).
    fn streamed(&mut self, datagram: &[u8], packet: &[u8], n: usize, own: Option<Ipv4Addr>) -> Option<usize> {
        // The authenticated clear header: sequence at 24..32, term at 32..40.
        let field = |at: usize| datagram.get(at..at + 8).and_then(|bytes| bytes.try_into().ok()).map(u64::from_be_bytes);
        if let (Some(sequence), Some(term)) = (field(24), field(32)) { self.stream.opened(sequence, term, n != 0); }
        let wire = packet.get(..n).filter(|wire| wire.first() == Some(&PACKET))?;
        let route = RoomAddressing::endpoints(wire)?;
        (!route.broadcast && self.address == Some(*route.from.ip()) && own == Some(*route.to.ip())).then_some(())?;
        bump(&mut self.stream.counts.received);
        Some(n)
    }
}

/// The link of a relayed pair (with `far`) and this guest's link to its relay, both
/// borrowed (participant relay, step S4). None when either is gone or they are the same.
fn ends<'l>(links: &'l mut [Link], far: &Id, relay: &Id) -> Option<(&'l mut Link, &'l mut Link)> {
    let pair = links.iter().position(|link| link.member == *far)?;
    let leg = links.iter().position(|link| link.member == *relay)?;
    if pair == leg { return None; }
    let (low, high) = links.split_at_mut(pair.max(leg));
    let (first, second) = (&mut low[pair.min(leg)], &mut high[0]);
    Some(if pair < leg { (first, second) } else { (second, first) })
}

/// The route in `slot` is gone (leg lost, path no longer valid): its carrier drops it, and
/// what the pair sent through it and has no acknowledgement for goes through the host
/// now, as it was sealed. The member's watermark drops what already arrived.
fn relay_lost(party: &mut Participant, slot: usize, pair: Option<&mut Link>, why: &'static str, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
    // R1263 C2: one event-log line per route that ends, with `why`.
    if slot != STANDBY && party.carrier(slot).is_some() { party.note(participant::RouteNote::Ended(why)); }
    let ack = party.carrier(slot).and_then(|carrier| {
        let ack = carrier.take_ack();
        carrier.withdraw();
        ack
    });
    // The standby owns no gameplay prefix or ACK. Losing its leg must
    // never rewind a packet already handed to the active carrier.
    if slot == STANDBY { return; }
    if let Some(link) = pair {
        link.session.relay_lost();
        link.flush(send);
        // An acknowledgement held for the relay goes through the host instead.
        if let Some((n, ack)) = ack { send(Path::Hub(&link.member), &ack[..n]); }
    }
}

/// Step S8a: grant material (EDMI 14) that no current opener took. A hand-over's standby
/// grant (next term, the signed transfer's digest) opens only under the core's `Standby`,
/// which this member verifies from its own state and the attempt's plan and Prepare. An
/// endpoint takes it into the standby carrier, the relay into its forwarder's standby slot;
/// the current route stays as it is. The core's typed openers reject a current grant, a
/// stale one or another pair's without any change. Whether either took it.
#[inline(never)]
fn standby_grant(party: &mut Participant, links: &mut [Link], control: &mut MemberControl, (state, succession): (Option<&MigrationState>, Option<&Succession>), frame: &[u8], now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> bool {
    if frame.len() != RELAY_GRANT_BYTES { return false; }
    let (Some(state), Some(plan)) = (state, succession.and_then(|succession| succession.plan.as_deref())) else { return false };
    let Some(standby) = Standby::verify(state, &plan.handover(), &Preparation::from_bytes(plan.prepared)) else { return false };
    links.iter_mut().any(|link| party.grant_standby(&link.member, &mut link.session, control, (frame, &standby), now, entropy))
        || party.install_standby(control, frame, &standby)
}

/// The route in `slot` ends by a release (step S7), sent or told. A pair on the host path
/// loses it as a lost route (the host beneath it takes over, nothing lost or doubled); a pair
/// already direct both ways keeps going straight: what it handed the relay and has no
/// acknowledgement for becomes its oldest again, for its next fallback, as on leaving the
/// host path (step S4).
fn released_route(party: &mut Participant, slot: usize, pair: Option<&mut Link>, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
    party.released = party.released.saturating_add(1);
    // A standby route (slot 1, step S8a) carries no gameplay before its promotion: only it
    // goes; the pair and its current route are not touched.
    if slot == STANDBY {
        if let Some(carrier) = party.carrier(slot) { carrier.invalidate(); }
        return;
    }
    let link = match pair {
        Some(link) if !link.on_host() => link,
        pair => {
            relay_lost(party, slot, pair, "released", send);
            if let Some(carrier) = party.withdrawn(slot) { carrier.invalidate(); }
            return;
        }
    };
    if party.carrier(slot).is_some() { party.note(participant::RouteNote::Ended("released")); }
    let Some(carrier) = party.carrier(slot) else { return };
    if carrier.waiting.take().is_some() { link.session.relay_lost(); }
    let ack = carrier.take_ack();
    carrier.invalidate();
    if let Some((n, ack)) = ack { send(Path::Hub(&link.member), &ack[..n]); }
}

/// Every route this guest holds ends with its roster or the room's consent (step S7): the
/// core dropped every grant of the old pool with it. Each pair goes back to the host at once.
/// One exception, at a new roster (`kept`) only (step S8a, for S8c): a route the core
/// promoted into exactly that roster's generation by a verified hand-over, with its far end
/// and its relay both still members, is that roster's, not the old pool's; it carries on (the
/// core's release rule takes the same promoted generation). A consent change drops it too.
fn drop_routes(party: &mut Participant, links: &mut [Link], kept: Option<&Roster>, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
    for slot in 0..NONCES {
        if kept.is_none() && party.carrier(slot).is_some_and(|carrier| carrier.room_route()) { continue; }
        if let Some((far, relay)) = party.carrier(slot).and_then(|carrier| carrier.route()) {
            let promoted = party.carrier(slot).and_then(|carrier| carrier.promoted());
            let carries_on = kept.is_some_and(|roster| {
                promoted == Some(roster.generation()) && [far, relay].iter().all(|member| roster.members().contains(member))
            });
            if carries_on { continue; }
            relay_lost(party, slot, links.iter_mut().find(|link| link.member == far), if kept.is_some() { "roster" } else { "consent" }, send);
        }
        if let Some(carrier) = party.withdrawn(slot) {
            // A room grant outlives a consent change (above): its release is still owed.
            if kept.is_none() && carrier.room_route() { continue; }
            carrier.invalidate();
        }
    }
}

/// The frames the pair with the route in `slot` has sealed for the host path and not yet
/// handed on, through the relay, oldest first; then the acknowledgement held for it. A
/// frame the route does not take ends the route; one the socket does not take goes
/// through the host at once. False when the route ended.
fn relay_flush(party: &mut Participant, slot: usize, roster: &Roster, (pair, leg): (&mut Link, &mut Link), now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
    let consent = party.consent();
    let Some(carrier) = party.carrier(slot) else { return false };
    while let Some((sequence, inner)) = pair.session.next_relay() {
        let ends = participant::Ends { pair: &pair.session, leg: &mut leg.session, roster, consent };
        let Some((to, wire)) = carrier.queue(ends, FrameClass::Data, inner) else {
            relay_lost(party, slot, Some(pair), "lost", send);
            return false;
        };
        if !leg.permits(to, false) || !send(Path::Via(to), wire) {
            carrier.waiting = None;
            pair.session.relay_lost();
            pair.flush(send);
            return true;
        }
        pair.session.relay_queued(sequence);
        carrier.waiting.get_or_insert((now, pair.delivered));
    }
    if let Some((n, ack)) = carrier.take_ack() {
        let ends = participant::Ends { pair: &pair.session, leg: &mut leg.session, roster, consent };
        let carried = carrier.queue(ends, FrameClass::Control, &ack[..n]).is_some_and(|(to, wire)| leg.permits(to, false) && send(Path::Via(to), wire));
        if !carried { send(Path::Hub(&pair.member), &ack[..n]); }
    }
    true
}

/// A guest's side: its control channel from the host and its links to the other guests.
pub(crate) struct Pairs {
    control: Box<MemberControl>,
    /// Who is in the room, as the host last told.
    roster: Option<Roster>,
    /// The members' room addresses, as the host last told.
    map: Vec<(Id, Ipv4Addr)>,
    links: Vec<Link>,
    /// What came through the host on a pair it has yet to introduce to this guest.
    early: Early,
    /// This guest's vote in the room, made at the first roster.
    elector: Option<Box<Elector>>,
    /// This guest's part in the host's background certification (Ruling 754): the one
    /// exact draft it holds, kept apart from any planned attempt.
    certification: Box<CertificationMember>,
    /// This guest said it leaves (Ruling 754 step 4): its control carries the host's
    /// certification exchange only, read as a leaving voter's, and nothing else of the
    /// room is read or sent. `answered`: it sealed its answer in that exchange.
    leaving: bool,
    answered: bool,
    /// What this guest sealed for the host and the host's queue has yet to take, in the
    /// order sealed: the host takes nothing that comes after a gap.
    outbox: VecDeque<Box<[u8]>>,
    inbox: Inbox,
    /// One sealed frame at a time.
    frame: Box<[u8; PAIR_FRAME]>,
    /// The room packet a frame carried, until the room has taken it.
    packet: Box<[u8; PAIR_PAYLOAD_MAX]>,
    /// The room's last state under its creator, from the creator. The member that takes
    /// the room restores it from this, and the others follow it with this.
    #[allow(dead_code)]
    state: Option<Box<MigrationState>>,
    /// This guest holds the room's last state.
    snapshot: bool,
    /// The creator hands the room over: where this guest is in that.
    succession: Option<Box<Succession>>,
    /// The authority messages other members sent this guest, until its next pass.
    mail: VecDeque<(Id, Box<[u8]>)>,
    /// What checks the creator's planned transfer: the adapter.
    witness: Box<dyn Witness>,
    /// The joint change of the electorate the coordinator asked for on its planned
    /// transfer, until this guest installed it.
    joint: Option<Box<Joint>>,
    /// The retained set of the last transfer this guest followed or took: the pairs it kept
    /// live under it until a later transfer installs its own (Ruling 730).
    retained: Option<Box<Stage>>,
    /// Why this guest declined its part of a hand-over (its pair inventory did not fit a
    /// boundary call, Ruling 756), until the log took it. The room is kept.
    declined: Option<&'static str>,
    /// The room socket's recovery send slots, shared by every link (Ruling 747): the
    /// adapter spaces and meters every recovery datagram this guest sends with it.
    recovery: RecoverySends,
    local: Option<super::local_pair::Interface>,
    /// This guest's part in participant relaying (DESIGN F). None until the consent
    /// exchange (step S3) builds it; while None no pass does any relay work.
    participant: Option<Box<Participant>>,
    /// This console's relay consent row (step S2), handed over by the room worker that owns
    /// both the row and this guest on every pass: no other thread reads or writes it.
    relay_on: bool,
    /// Ruling 1002 C6: the copies to the creator and to members without a link, and the
    /// broadcasts sent once through the hub.
    stream: StreamTrace,
    /// The last counts lines of links that went, until the next `ack_trace`.
    last_counts: Vec<String>,
    /// Ruling 1250 Goal A: the room connection's remote address, the only candidate of this
    /// guest's link to the creator. None: such a link stays on the hub path.
    host: Option<SocketAddrV4>,
    /// 0.3.2 admission (R1260 A): this guest's room connection runs through a carrying member.
    /// `host` is never set (it would be the carrier): see `creator_room`.
    tunneled: bool,
    /// co11/R6: a tunneled guest's creator endpoints from the room record it searched, in record
    /// order, Somes first. Its creator link's direct candidates, never the carrier's tuple. All
    /// None: that link has no direct leg and starts on the room connection (R1260 A).
    creator_room: [Option<SocketAddrV4>; PAIR_CANDIDATES_MAX],
    /// Test seats only (feature `test-block-direct`, Ruling 799): the room address of the
    /// member whose direct path this guest drops.
    #[cfg(feature = "test-block-direct")]
    blocked: Option<Ipv4Addr>,
}

/// A guest's part in the joint change that moves the coordinator's certified electorate to
/// the room's live cohort before a planned transfer (Ruling 737). On the heap.
struct Joint {
    /// First authenticated prior cohort. An abandoned vote cannot hold consent forever.
    since: u64,
    /// The electorate the coordinator certified last (EDAE 8).
    prior: AuthorityRoster,
    /// The live cohort the attempt's roster named, once it came.
    next: Option<AuthorityRoster>,
    /// This guest's vote went into its outbox.
    voted: bool,
    /// The halves of the change's certificate: the prior electorate's votes, the live one's.
    halves: [Option<Box<[u8]>>; 2],
}

/// A planned transfer as a member verified it from the creator's signed Prepare: on the
/// heap, nothing of it on the room worker's frame.
pub(crate) struct Plan {
    /// The manifest digest the Prepare and the Retire bind.
    pub(crate) manifest: [u8; 32],
    /// The member the manifest names to take the room.
    pub(crate) candidate: Id,
    /// The creator's signed commitment.
    pub(crate) prepared: [u8; PREPARATION_BYTES],
    /// The cohort that hands over, the creator in it.
    pub(crate) predecessor: AuthorityRoster,
    /// The cohort that stays: the creator's cohort without it.
    pub(crate) survivors: AuthorityRoster,
}

impl Plan {
    /// The transfer digest every Installed report of this plan begins with.
    pub(crate) fn transfer(&self) -> [u8; 32] {
        let mut transfer = [0; 32];
        transfer.copy_from_slice(&self.prepared[32..64]);
        transfer
    }

    pub(crate) fn handover(&self) -> PlannedHandover<'_> {
        PlannedHandover { predecessor: &self.predecessor, survivors: &self.survivors, candidate: self.candidate, manifest: self.manifest }
    }
}

/// What a member checks of its creator's planned transfer, against the room's last state
/// the creator sealed for it on its own control. The adapter does every check; the host
/// tests give their own, because only a live room under a planned freeze seals such a state.
pub(crate) trait Witness {
    /// The creator's Prepare (EDAE 11 body): the plan, when it is the creator's signed
    /// commitment to exactly this member's state, cohort and roster.
    /// `cohorts` are the electorate certified last and the live cohort the attempt froze:
    /// the same cohort twice unless the transfer is private.
    fn prepare(&self, state: &MigrationState, body: &[u8], cohorts: [&AuthorityRoster; 2], survivors: AuthorityRoster, roster: &Roster) -> Option<Box<Plan>>;
    /// This survivor's ballot for the private transfer `plan`: the adapter's
    /// `vote_private_transfer`. None by default, and in any room not private-voluntary.
    fn vote_private(&self, _state: &MigrationState, _voter: &Voter, _plan: &Plan, _now: u64) -> Option<Ballot> { None }
    /// The exact successor electorate of the private transfer `plan` into `voter`, from
    /// the verified retirement and the survivors' certificate: the adapter's
    /// `install_private_transfer`. False by default.
    fn install_private(&self, _state: &MigrationState, _voter: &mut Voter, _plan: &Plan, _retirement: &[u8; RETIREMENT_BYTES], _ballots: &[Ballot], _now: u64) -> bool { false }
    /// The creator's Retire (EDAE 14 body) for `plan`: true only for its own retirement of
    /// exactly that plan.
    fn retired(&self, state: &MigrationState, plan: &Plan, body: &[u8]) -> bool;
    /// The room for the candidate, on its own successor lease, after a verified retirement:
    /// with no member to follow it, or over `legs`, one installed leg to each member that
    /// follows.
    fn authorize(&self, state: &MigrationState, lease: Lease, voter: &Voter, receipts: (&Plan, &[u8; RETIREMENT_BYTES]), clocks: (u64, u64), legs: &[&dyn Leg]) -> Option<Successor>;
    /// This member's replacement leg for `plan` on the proved route of its pair `session`:
    /// a follower's own (`member` itself, `MemberSide::Member`) to the candidate, or the
    /// candidate's to the follower `member` (`MemberSide::Coordinator`).
    fn shadow(&self, state: &MigrationState, plan: &Plan, member: Id, side: MemberSide, session: &mut PairSession) -> Option<Box<dyn Leg>>;
    /// As `shadow`, on a pair whose direct route was given up (step S8a): the leg on its
    /// proved standby relay path, `ends` being the pair's session and this member's session to
    /// the relay. None without such a path, as in the host tests' own witnesses.
    fn shadow_via(&self, _state: &MigrationState, _plan: &Plan, _member: Id, _side: MemberSide, _ends: StandbyEnds<'_>) -> Option<Box<dyn Leg>> { None }
    /// This member's retained set for `plan`, with each surviving pair's drain.
    fn retained(&self, state: &MigrationState, plan: &Plan) -> Option<Box<dyn Keep>>;
    /// Whether the boundary (`Keep::boundary`) is defined at all: without it a stage never starts.
    fn bounded(&self) -> bool { BOUNDED }
    /// A member that follows: its control to the candidate from the lease certificate, over
    /// its installed leg to it.
    fn follow(&self, elector: &mut Elector, state: &MigrationState, receipts: (&Plan, &[u8; RETIREMENT_BYTES]), certified: (&[u8], u64), pair: &mut PairSession, leg: &dyn Leg) -> Option<Box<MemberControl>>;
}

/// The adapter's checks.
pub(crate) struct Adapter;

impl Witness for Adapter {
    #[inline(never)]
    fn prepare(&self, state: &MigrationState, body: &[u8], [prior, cohort]: [&AuthorityRoster; 2], survivors: AuthorityRoster, roster: &Roster) -> Option<Box<Plan>> {
        let input: &[u8; PREPARE_MESSAGE_BYTES] = body.try_into().ok()?;
        // No collection reports reach the members' side; the creator seals turn 0.
        let (manifest, prepared) = Manifest::verify(input, state, [prior, cohort, &survivors], roster, 0)?;
        let (digest, candidate) = manifest.plan(cohort, &survivors).map(|plan| (plan.manifest, plan.candidate))?;
        Some(Box::new(Plan { manifest: digest, candidate, prepared: *prepared.as_bytes(), predecessor: copy_of(cohort)?, survivors }))
    }

    #[inline(never)]
    fn vote_private(&self, state: &MigrationState, voter: &Voter, plan: &Plan, now: u64) -> Option<Ballot> {
        state.vote_private_transfer(voter, &plan.handover(), &Preparation::from_bytes(plan.prepared), now)
    }

    #[inline(never)]
    fn install_private(&self, state: &MigrationState, voter: &mut Voter, plan: &Plan, retirement: &[u8; RETIREMENT_BYTES], ballots: &[Ballot], now: u64) -> bool {
        let receipts = (&Preparation::from_bytes(plan.prepared), &Retirement::from_bytes(*retirement));
        state.install_private_transfer(voter, &plan.handover(), receipts, ballots, now)
    }

    #[inline(never)]
    fn retired(&self, state: &MigrationState, plan: &Plan, body: &[u8]) -> bool {
        let Ok(receipt) = <[u8; RETIREMENT_BYTES]>::try_from(body) else { return false };
        state.verifies_planned(&plan.handover(), &Retirement::from_bytes(receipt))
    }

    #[inline(never)]
    fn authorize(&self, state: &MigrationState, lease: Lease, voter: &Voter, (plan, retirement): (&Plan, &[u8; RETIREMENT_BYTES]), clocks: (u64, u64), legs: &[&dyn Leg]) -> Option<Successor> {
        let receipts = (&Preparation::from_bytes(plan.prepared), &Retirement::from_bytes(*retirement));
        if legs.is_empty() { return state.authorize_planned(lease, voter, &plan.handover(), receipts, clocks, &[]); }
        let staged = legs.iter().map(|leg| leg.as_any().downcast_ref::<ShadowControl>()).collect::<Option<Vec<_>>>()?;
        state.authorize_staged(lease, voter, &plan.handover(), receipts, clocks, &staged)
    }

    #[inline(never)]
    fn shadow(&self, state: &MigrationState, plan: &Plan, member: Id, side: MemberSide, session: &mut PairSession) -> Option<Box<dyn Leg>> {
        let route = session.successor_route()?;
        let leg = state.prepare_shadow(&plan.handover(), &Preparation::from_bytes(plan.prepared), member, side, route)?;
        Some(Box::new(leg))
    }

    #[inline(never)]
    fn shadow_via(&self, state: &MigrationState, plan: &Plan, member: Id, side: MemberSide, via: StandbyEnds<'_>) -> Option<Box<dyn Leg>> {
        // The core checks the path itself: proved, unexpired, the next term of this pair,
        // this transfer, the member's live snapshot allowing the relay, the leg to the relay live.
        let route = via.pair.standby_relay_route(via.path, (via.roster, via.consent), via.leg.relay_leg()?, via.now)?;
        let leg = state.prepare_shadow(&plan.handover(), &Preparation::from_bytes(plan.prepared), member, side, route)?;
        Some(Box::new(leg))
    }

    #[inline(never)]
    fn retained(&self, state: &MigrationState, plan: &Plan) -> Option<Box<dyn Keep>> {
        let set = RetainedPairs::prepare(state, &plan.handover(), &Preparation::from_bytes(plan.prepared))?;
        Some(Box::new(Owner::new(set)))
    }

    #[inline(never)]
    fn follow(&self, elector: &mut Elector, state: &MigrationState, (plan, retirement): (&Plan, &[u8; RETIREMENT_BYTES]), certified: (&[u8], u64), pair: &mut PairSession, leg: &dyn Leg) -> Option<Box<MemberControl>> {
        let staged = leg.as_any().downcast_ref::<ShadowControl>()?;
        let receipts = (&Preparation::from_bytes(plan.prepared), &Retirement::from_bytes(*retirement));
        elector.follow_staged(state, certified, pair, &plan.handover(), receipts, staged)
    }
}

/// The two links of a pair whose leg goes on its proved standby relay path (step S8a): the
/// pair's session and this member's session to the relay, with that path and what the core
/// checks it against (this member's roster and live consent snapshot, the time).
pub(crate) struct StandbyEnds<'a> {
    pair: &'a mut PairSession,
    leg: &'a mut PairSession,
    path: &'a EndpointPath,
    roster: &'a Roster,
    consent: Consent,
    now: u64,
}

/// What a relay envelope may hand on, besides the pair: the mail for authority messages,
/// and this guest's hand-over and its declined note for a stage frame (step S8a).
type Inbound<'a> = (&'a mut VecDeque<(Id, Box<[u8]>)>, &'a mut Option<Box<Succession>>, &'a mut Option<&'static str>);

/// A member's stage for `plan` (stage 3b): the candidate makes a leg to each member that
/// follows, a follower its one leg to the candidate, each on the proved route of their pair;
/// every pair with another member that stays drains, a pair of two followers through the
/// candidate's standby hub. None unless every leg and the retained set could be made.
/// Step S8a: a leg whose pair gave its direct route up is made on the pair's proved standby
/// relay path instead (`standby`: this guest's participant and roster, and the time), never on
/// an unproved one.
#[inline(never)]
fn staged(witness: &dyn Witness, state: &MigrationState, plan: &Plan, own: Id, creator: &Id, links: &mut [Link], standby: Option<(&Participant, &Roster, u64)>) -> Option<Box<Stage>> {
    let keep = witness.retained(state, plan)?;
    let candidate = plan.candidate == own;
    let (mut legs, mut pairs) = (Vec::new(), Vec::new());
    let peers: Vec<Id> = links.iter().map(|link| link.member).filter(|peer| peer != creator && plan.survivors.voters().any(|voter| voter.member == *peer)).collect();
    for peer in peers {
        pairs.push((peer, !candidate && peer != plan.candidate));
        let (member, side) = if candidate { (peer, MemberSide::Coordinator) } else if peer == plan.candidate { (own, MemberSide::Member) } else { continue };
        let session = &mut links.iter_mut().find(|link| link.member == peer)?.session;
        if let Some(leg) = witness.shadow(state, plan, member, side, session) {
            legs.push((peer, leg, false));
            continue;
        }
        let (party, roster, now) = standby?;
        let path = party.standby_path(&peer)?;
        let (pair, leg) = ends(links, &peer, &path.relay())?;
        let ends = StandbyEnds { pair: &mut pair.session, leg: &mut leg.session, path, roster, consent: party.consent(), now };
        legs.push((peer, witness.shadow_via(state, plan, member, side, ends)?, true));
    }
    let needed = if candidate { plan.survivors.voters().count() - 1 } else { 1 };
    (legs.len() == needed).then(move || Stage::new(plan.transfer(), legs, keep, &pairs, witness.bounded()))
}

/// A guest's part in a hand-over, from the cohort the creator told it.
#[derive(Default)]
struct Succession {
    /// The creator's signed Prepare, as this guest verified it.
    plan: Option<Box<Plan>>,
    /// Step S8a: the stage was tried once more on a proved standby relay path (`restage`).
    restaged: bool,
    /// The cohort without the creator, as the creator proposed it.
    next: Option<AuthorityRoster>,
    /// The creator's Retire of exactly that plan, verified: it is fenced for good. Without
    /// it a creator that cancelled still serves this guest.
    retired: bool,
    /// That Retire, as received.
    retirement: Option<Box<[u8; RETIREMENT_BYTES]>>,
    /// This guest voted for that change.
    voted: bool,
    /// The halves of the change's certificate: the old cohort's votes, the new one's.
    halves: [Option<Box<[u8]>>; 2],
    /// Since when this guest's cohort is without the creator.
    installed: Option<u64>,
    sequence: u64,
    /// This guest's open request for the room's lease, and when it asked.
    asking: Option<(Box<Candidacy>, u64)>,
    /// That request as sealed for each member it went straight to, and when it last went.
    requests: (Vec<Invitation>, u64),
    /// This guest's lease of the room: it is the one that takes it.
    lease: Option<Lease>,
    /// Sealed on the old term, released to followers only after local install.
    invitations: Vec<(Id, Transport, Box<[u8]>)>,
    /// The member that took the room with this guest's vote, and its certificate.
    host: Option<(Id, Box<[u8]>)>,
    /// N9 (Ruling 1077 B): the member this guest followed, kept once `host` is taken.
    following: Option<Id>,
    /// This guest's part is over: it took the room, follows the member that did, or
    /// could do neither.
    settled: bool,
    /// A terminal loss on the old connection. No more authority work in this visit.
    kept: bool,
    /// When the creator told this guest the cohort. A hand-over has twenty seconds from here.
    since: u64,
    /// The first member that asked for the room once the creator was out, this guest
    /// included.
    first: Option<Id>,
    /// Another member asked for it as well, in the same term. A member's vote stays with
    /// the first it answered for the whole term, so two that each hold a part of the
    /// votes are never one that holds a majority, and asking again changes nothing.
    split: bool,
    /// This guest follows the room's new host and has yet to tell it so.
    owed: bool,
    /// This guest took the room and has yet to tell the creator that it is installed.
    report: bool,
    /// That note (kind 7), made when it took the room: its vote went with the room.
    attached: Option<Box<[u8]>>,
    /// Why this guest, chosen or with a host to follow, could do neither: for the log.
    lost: Option<&'static str>,
    /// This guest's legs and pairs' drain for a plan with members that follow (stage 3b).
    stage: Option<Box<Stage>>,
    /// A private transfer (Ruling 754's exception): the electorate the coordinator
    /// certified last, whose majority is gone, and the live cohort of the attempt. This
    /// guest casts no joint-change vote and registers no cohort; it approves the Prepare.
    private: Option<Box<(AuthorityRoster, AuthorityRoster)>>,
    /// R846: the creator's on-demand ask for this attempt's collection, opened on this guest's
    /// admitted control. Dropped with the attempt (abort, expiry, replacement) and at its
    /// Prepare or Retire; dropping it disarms every check it armed.
    asked: Option<Box<Asked>>,
}

/// The core's on-demand ask (EDAE 19), its local start and whether a report
/// is waiting for echoes or the filing cutoff.
struct Asked {
    ask: HandoverAsk,
    opened: u64,
    owed: bool,
}

impl Asked {
    // The chair started its evidence window before the ask reached us. Reserve
    // one existing SSC probe interval for transit and filing. A missing echo
    // between two followers must not hide both their edges to the candidate.
    // This only bounds waiting for evidence. The core still ages each proof
    // and the chair still rejects late collections at its original deadline.
    fn waiting(&self, links: &[Link], now: u64) -> bool {
        now.saturating_sub(self.opened) < DIRECT_EVIDENCE_MS.saturating_sub(PROBE_EVERY_MS)
            && links.iter().any(|link| link.session.handover_reachability_pending(&self.ask, now))
    }
}

impl Succession {
    /// Step S8c: after the creator's verified Retire this guest followed the member that took
    /// the room, over the control that member's certificate gave it, and its note that it
    /// follows has gone to it. Not for the member that took the room, one that could do
    /// neither, or a kept room.
    fn followed(&self) -> bool {
        self.retired && self.settled && !self.owed && !self.kept && self.lost.is_none() && self.lease.is_none() && self.attached.is_none()
    }
}

/// What a guest becomes when its room's creator has handed the room over.
#[allow(dead_code)]
pub(crate) enum Role {
    /// It took the room: what the adapter restores the room's host from, and the note
    /// each member that follows will send it, as it reads before it is sealed.
    /// `manifest` is the planned transfer the adapter activates the room for once, and
    /// `chair` this guest's vote, whose cohort the members that stay certified.
    Host { successor: Box<Successor>, note: Box<[u8]>, manifest: [u8; 32], chair: Option<Box<Elector>> },
    /// Another member took it: that member and where it is reached. This guest's channel
    /// is the one to that member from here.
    Guest { host: Id, to: SocketAddrV4 },
}

/// The Abort (EDAE 18) of a frozen attempt, sealed on one member's old control: tag 0 and
/// the collection nonce while the room is frozen for the nonce's anchor, tag 1 and the
/// manifest digest once the seal replaced it. None unless the control carries that attempt.
fn abort_frame(control: &mut MemberControl, nonce: &[u8; 16], manifest: &[u8; 32], out: &mut [u8]) -> Option<usize> {
    let mut body = [0; 1 + 32];
    let len = if *manifest == Manifest::freeze_anchor(*nonce) {
        body[1..17].copy_from_slice(nonce);
        17
    } else {
        body[0] = 1;
        body[1..].copy_from_slice(manifest);
        33
    };
    let mut message = [0; 8 + 1 + 32];
    let n = Message::encode(PLANNED_ABORT, &body[..len], &mut message)?;
    control.seal_authority_message(&message[..n], out)
}

/// The manifest digest of a held plan against an Abort's, in time that does not depend on
/// where they differ.
fn same_digest(held: &[u8; 32], named: &[u8]) -> bool {
    if named.len() != held.len() { return false; }
    let mut difference = 0;
    for (&a, &b) in held.iter().zip(named) { difference |= std::hint::black_box(a ^ b); }
    difference == 0
}

/// The same cohort again: the adapter's roster is not Clone.
pub(crate) fn copy_of(cohort: &AuthorityRoster) -> Option<AuthorityRoster> {
    let (room, generation) = cohort.scope();
    let mut voters = [cohort.voters().next()?; 8];
    let mut count = 0;
    for (slot, voter) in voters.iter_mut().zip(cohort.voters()) {
        *slot = voter;
        count += 1;
    }
    AuthorityRoster::new(room, generation, &voters[..count])
}

/// Test seats only: a route probe, recovery probe or direct pair datagram of the link the seat
/// drops. Never a relay envelope.
#[cfg(feature = "test-block-direct")]
fn blocked_datagram(peer: Option<Ipv4Addr>, links: &[Link], datagram: &[u8]) -> bool {
    if peer.is_none() || participant::envelope(datagram) { return false; }
    let pair = if datagram.len() == PROBE_LEN && datagram.starts_with(b"EDMP") { datagram.get(24..40) } else { datagram.get(8..24) };
    pair.is_some_and(|pair| links.iter().any(|link| link.blocked(peer) && link.session.identity().pair[..] == *pair))
}

fn address_of(map: &[(Id, Ipv4Addr)], member: &Id) -> Option<Ipv4Addr> {
    map.iter().find(|(known, _)| known == member).map(|(_, address)| *address)
}

/// The links `gone` picks are about to go: their counts not written yet, for the next `ack_trace`.
fn links_end(links: &mut [Link], inbox: &Inbox, last_counts: &mut Vec<String>, gone: impl Fn(&Link) -> bool) {
    let mut keep = |text: &str| last_counts.push(text.to_owned());
    for (index, link) in links.iter_mut().enumerate().filter(|(_, link)| gone(link)) {
        link.trace.last(index, inbox.drops(), &mut keep);
        link.stream.counts.holds = u32::try_from(link.session.stream_holds()).unwrap_or(u32::MAX);
        link.stream.last(Some(index), &mut keep);
    }
}

impl Pairs {
    pub(crate) fn new(control: Box<MemberControl>) -> Self {
        Self { control, roster: None, map: Vec::new(), links: Vec::new(), early: Early::default(), elector: None, certification: Box::default(), leaving: false, answered: false, outbox: VecDeque::new(), inbox: Inbox::new(), frame: Box::new([0; PAIR_FRAME]), packet: Box::new([0; PAIR_PAYLOAD_MAX]), state: None, snapshot: false, succession: None, mail: VecDeque::new(), witness: Box::new(Adapter), joint: None, retained: None, declined: None, recovery: RecoverySends::new(), local: None, participant: None, relay_on: false, stream: StreamTrace::default(), last_counts: Vec::new(), host: None, tunneled: false, creator_room: [None; PAIR_CANDIDATES_MAX], #[cfg(feature = "test-block-direct")] blocked: None }
    }

    /// Ruling 1250 Goal A: where this guest's room connection reaches the creator.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn set_host(&mut self, host: SocketAddrV4) { self.host = Some(host); }

    /// 0.3.2 admission (R1260 A): this guest's room connection runs through a carrying member.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn set_tunneled(&mut self) { self.tunneled = true; }

    /// co11/R6: the creator's room endpoints from the record of the room this guest joined
    /// (core `Authenticated::creator_room()`), in record order. A tunneled guest's creator link
    /// takes them as its direct candidates: nothing it did not already know from the record.
    /// The caller leaves out the room connection's address (for a tunneled guest the carrier's).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn set_creator_room(&mut self, endpoints: [Option<SocketAddrV4>; 4]) {
        let mut kept = [None; PAIR_CANDIDATES_MAX];
        for (slot, endpoint) in kept.iter_mut().zip(endpoints.into_iter().flatten()) { *slot = Some(endpoint); }
        self.creator_room = kept;
    }

    /// co11/R5: the creator's tuple once this guest's pair with the creator completed a direct
    /// cutover (the core's `DirectActive`, or a completion on its direct stream), once per
    /// cutover. The seat proves that tuple for its room connection (`GuestTunnel::cut_over`).
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn take_creator_direct(&mut self) -> Option<SocketAddrV4> {
        let creator = self.roster?.coordinator();
        let link = self.links.iter_mut().find(|link| link.member == creator && link.cut_over)?;
        link.cut_over = false;
        link.route.filter(|_| link.direct && !link.ended)
    }

    /// §12: what this seat last knew for its resume: the room, the grant's coordinator
    /// generation, the roster generation, and the creator's volunteer lanes from its last roster
    /// frame (`MemberControl::resume_lanes`).
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn seat_context(&self) -> Option<([u8; 16], u64, u64, eden_mainline_adapter::secure::member_control::ResumeLanes)> {
        let grant = self.control.grant();
        Some((grant.room, grant.coordinator_generation, self.roster?.generation(), self.control.resume_lanes()))
    }

    /// §12: the other members' proved tuples (never the creator's), each a member lane a held
    /// seat may resume through (`MemberResume`).
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn resume_members(&self) -> Vec<SocketAddrV4> {
        let creator = self.roster.map(|roster| roster.coordinator());
        self.links.iter().filter(|link| Some(link.member) != creator).filter_map(|link| link.route).collect()
    }

    /// Test seats only (feature `test-block-direct`): drop the direct path to the member at
    /// room address `peer`, chosen when the seat's links start.
    #[cfg(feature = "test-block-direct")]
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn block_direct(&mut self, peer: Option<Ipv4Addr>) { self.blocked = peer; }

    /// For the room socket's gate.
    pub(crate) fn set_local_interface(&mut self, local: Option<super::local_pair::Interface>) {
        self.local = local;
    }

    pub(crate) fn inbox(&self) -> Inbox { self.inbox.clone() }

    /// R828 ACK-path trace: each link's due lines (see `ack_trace`). Worker only.
    pub(crate) fn ack_trace(&mut self, now: u64, line: &mut dyn FnMut(&str)) {
        for text in self.last_counts.drain(..) { line(&text); }
        let inbox = self.inbox.drops();
        for (index, link) in self.links.iter_mut().enumerate() {
            link.trace.lines(index, inbox, now, line);
            link.stream.counts.holds = u32::try_from(link.session.stream_holds()).unwrap_or(u32::MAX);
            link.stream.line(Some(index), now, line);
        }
        self.stream.line(None, now, line);
    }

    /// The room is over for this guest: the counts of each link not written yet.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn ack_trace_end(&mut self, line: &mut dyn FnMut(&str)) {
        links_end(&mut self.links, &self.inbox, &mut self.last_counts, |_| true);
        for text in self.last_counts.drain(..) { line(&text); }
        self.stream.last(None, line);
    }

    /// Ruling 1006 B8: this guest's forwarder's stream counts (forwarded, over the allowance,
    /// refused by the socket).
    pub(crate) fn stream_forwarded(&self) -> (u64, u64, u64) {
        self.participant.as_deref().map_or((0, 0, 0), Participant::stream_forwarded)
    }

    /// Ruling 1366 row 3b: stream copies this guest's forwarder dropped for a route it does
    /// not hold (refused, released, never granted).
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn stream_unrouted(&self) -> u64 {
        self.participant.as_deref().map_or(0, Participant::stream_unrouted)
    }

    /// The relay envelopes this guest's inbox dropped so far.
    /// Relay envelopes dropped: by the inbox, and those a route's carrier could not open.
    pub(crate) fn relay_dropped(&self) -> u32 {
        self.inbox.relay_dropped().saturating_add(self.participant.as_deref().map_or(0, Participant::rejected))
    }

    /// This guest's identity in the room.
    pub(crate) fn member(&self) -> Id { self.control.grant().member }

    /// The authenticated room size is available even before Joined and the first roster.
    pub(crate) fn capacity(&self) -> u8 { self.control.grant().capacity }

    /// The creator hands the room over and this guest's part in that is not over.
    pub(crate) fn pending(&self) -> bool { self.succession.as_ref().is_some_and(|succession| !succession.settled) }

    /// This guest stayed in its original room after verified retirement.
    pub(crate) fn kept(&self) -> bool { self.succession.as_deref().is_some_and(|s| s.kept) }

    /// A hand-over holds this guest's relay consent and reachability answers (step S8c):
    /// from the attempt's start until it followed the member that took the room and its
    /// note went to it. A kept room (a local failure after the Retire) stays held.
    fn handing_over(&self) -> bool { self.succession.as_deref().is_some_and(|s| !s.followed()) }

    /// When the creator told this guest that it hands the room over.
    pub(crate) fn began(&self) -> Option<u64> { self.succession.as_ref().map(|succession| succession.since) }

    /// The links this guest has, and how many of them send straight to the member.
    pub(crate) fn links(&self) -> (usize, usize) {
        (self.links.len(), self.links.iter().filter(|link| link.direct && !link.ended).count())
    }

    /// This guest's own room address in the host's map.
    fn own(&self) -> Option<Ipv4Addr> {
        address_of(&self.map, &self.control.grant().member)
    }

    fn watch(&self) {
        let mut pairs = [[0; MEMBER_ID]; LINKS];
        for (slot, link) in pairs.iter_mut().zip(&self.links) { *slot = link.session.identity().pair; }
        let nonces = self.participant.as_deref().map_or([[0; 16]; NONCES], Participant::nonces);
        Self::watch_forwarded(&self.inbox, &self.links, self.participant.as_deref());
        self.inbox.watch(pairs, nonces, self.control.room_routing());
    }

    /// Each forwarding grant watches only its own endpoints. This never touches
    /// the local gameplay queue or changes which endpoint grants we hold.
    fn watch_forwarded(inbox: &Inbox, links: &[Link], party: Option<&Participant>) {
        let slots = party.map_or([None; FORWARD_SLOTS], Participant::forwarded);
        let address = |member: Id| links.iter().find(|link| link.member == member).and_then(|link| link.route);
        inbox.relay_from(slots.map(|slot| slot.map(|(nonce, members)| (nonce, members.map(&address)))));
    }

    /// A frame of the host's control channel: the roster, the map of room addresses, or an
    /// introduction. A roster takes the links to members that left with it. `own` is the
    /// room address the host gave this guest when it joined, and `entropy` fills a new
    /// link's route proof and this guest's voting key. An error ends the visit: the host and the
    /// other guests go on as if this guest had what the frame gave it, and nothing sent
    /// again would change that.
    pub(crate) fn control(&mut self, frame: &[u8], own: Ipv4Addr, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Result<(), &'static str> {
        // A retired creator cannot issue another electorate, roster or introduction.
        if self.kept() { return Ok(()); }
        // A guest that leaves reads the host's certification exchange and nothing else.
        if self.leaving {
            if !self.answered { self.background_certification(frame, now); }
            return Ok(());
        }
        // 0.3.2 admission (R1260): the creator's controls for this member's admission place.
        if ADMISSION_CONTROLS.iter().any(|header| frame.starts_with(header)) {
            self.admission_control(frame, now, entropy, send);
            return Ok(());
        }
        // Once its Retire is verified the creator has no say in who is in the room. Eden tells a
        // roster without the member that took it as soon as that one leaves, which can be read
        // before that member's invitation: the pair the invitation comes on has to stay. The new
        // host tells its own roster on the control that follows.
        if frame.starts_with(ROSTER_HEADER) && self.succession.as_deref().is_some_and(|s| s.retired && !s.settled) { return Ok(()); }
        if let Some(roster) = self.control.open_roster(frame) {
            self.left(roster.members());
            // Who is not in the roster yet may be in the next one, which is on its way.
            if let Some(before) = &self.roster {
                for gone in before.members().iter().filter(|member| !roster.members().contains(member)) { self.early.left(gone); }
            }
            links_end(&mut self.links, &self.inbox, &mut self.last_counts, |link| !roster.members().contains(&link.member));
            self.links.retain(|link| roster.members().contains(&link.member));
            self.roster = Some(roster);
            // A member of the room takes part in its relay consent (step S3); a snapshot
            // belongs to one roster only.
            let member = self.member();
            let party = self.participant.get_or_insert_with(Participant::new);
            allocate::discard_report(&mut self.outbox);
            // A grant is the old roster's pool's (step S7): every route goes now, to the host
            // beneath it, whoever left (a relay that departed included). Only a route promoted
            // into exactly this roster by a verified hand-over carries on (step S8a).
            drop_routes(party, &mut self.links, Some(&roster), send);
            for link in &mut self.links { link.chair_stream = None; }
            party.member.discard_reach(&mut self.outbox);
            party.member.roster();
            // The row was On before this member had any relay state: its forwarder (S5).
            if self.relay_on { party.set_relay(member, true); }
            self.watch();
            // A member of the room has a vote in it. The host is told the key once; a
            // guest that cannot make one stays, without a vote.
            let grant = self.control.grant();
            if self.elector.is_none() { self.elector = Elector::new(grant.room, grant.member, entropy); }
            let sealed = self.elector.as_ref().and_then(|elector| self.control.seal_voter_key(elector.voter(), &mut self.frame[..]));
            if let Some(n) = sealed { self.outbox.push_back(self.frame[..n].into()); }
            if !self.succession.as_ref().is_some_and(|s| s.owed) { self.post(send); }
            return Ok(());
        }
        // R7: a roster frame that opened to no new roster is the creator's lane-list refresh (the
        // same roster with a new list, taken by the core for `resume_lanes`), or one the core
        // refused. Either way nothing to apply here, nothing counted, and no other kind's
        // handler sees it.
        if frame.starts_with(ROSTER_HEADER) { return Ok(()); }
        if let Some(map) = self.control.open_addresses(frame) {
            let Some(roster) = self.roster else { return Ok(()) };
            self.map.clear();
            self.map.extend(roster.members().iter().copied().zip(map.addresses));
            // Before any packet is taken under it: a map that gives this guest another
            // address than the host did at the join is not used at all.
            if self.own() != Some(own) {
                self.map.clear();
                for link in &mut self.links { link.address = None; }
                return Err("protocol_error");
            }
            for link in &mut self.links { link.address = address_of(&self.map, &link.member); }
            // On a return, wait for the matching address map before sending even the voter key.
            if self.succession.as_ref().is_some_and(|s| s.owed) { self.post(send); }
            return Ok(());
        }
        // The creator hands the room over: the cohort, the creator and every member with
        // its key. Until this frame a guest has a key and no vote.
        if let Some(cohort) = self.elector.as_ref().and_then(|elector| self.control.open_voter_roster(elector.voter(), frame)) {
            allocate::discard_report(&mut self.outbox);
            if let Some(party) = self.participant.as_deref_mut() { party.member.discard_reach(&mut self.outbox); }
            self.attempt(cohort, now);
            return Ok(());
        }
        if let Some(state) = self.control.open_migration_at(frame, now) {
            (self.state, self.snapshot) = (Some(Box::new(state)), true);
            return Ok(());
        }
        if self.background_certification(frame, now) {
            self.post(send);
            return Ok(());
        }
        // R846: the creator's on-demand ask (EDAE 19). The core opens it only from the admitted
        // incumbent, bound to this control's accepted freeze anchor, and once per nonce.
        if self.succession.is_some() {
            if let Some(ask) = self.control.open_handover_reachability(frame, now) {
                self.asked(ask, now, entropy);
                return Ok(());
            }
        }
        if self.succession.is_some() || self.elector.is_some() || self.participant.is_some() {
            let mut plain = vec![0; MESSAGE_MAX];
            if let Some(n) = self.control.open_authority_message(frame, &mut plain) {
                let message = &plain[..n];
                if allocate::collection(message) {
                    // The coordinator's reachability collection (step S6c): this member's
                    // report from its own pairs' direct evidence, in order behind anything
                    // older for the host. Nothing while a hand-over runs, except the attempt's
                    // own collection (Ruling 835): the creator asks no other once it sent the
                    // attempt's roster, so a collection between that roster and its Prepare is it.
                    let voting = self.joint.as_deref().is_some_and(|joint| now.saturating_sub(joint.since) <= HAND_OVER_MS);
                    let attempt = self.succession.as_deref().is_some_and(|s| s.plan.is_none() && !s.retired && !s.kept);
                    if attempt || (!self.handing_over() && !voting) {
                        if let Some(collection) = allocate::asked(message) {
                            // R846: the attempt's own collection waits while a check of its ask
                            // still waits for an echo; `check_reach` files it then.
                            let links = &self.links;
                            let waits = attempt && self.succession.as_deref_mut().and_then(|s| s.asked.as_deref_mut())
                                .filter(|asked| asked.ask.collection() == collection)
                                .is_some_and(|asked| {
                                    asked.owed = asked.waiting(links, now);
                                    asked.owed
                                });
                            if !waits { self.file_reach(collection, now); }
                        }
                    }
                } else if (self.succession.is_some() || self.elector.is_some()) && !self.recertifying(message, now) && self.succession.is_some() { self.host_said(message, now); }
                self.post(send);
                return Ok(());
            }
        }
        let Some(introduction) = self.control.open_introduction(frame, now) else {
            // After every existing kind: relay consent and grant material (steps S3, S4, S5).
            if let Some(party) = self.participant.as_deref_mut() {
                // A healthy return the coordinator tells (EDMI 21, Ruling 1250 Goal B): every
                // end of the grant it names stops sending on it at once and only receives what
                // is on its way until the notice's deadline. Reliable data and acknowledgements
                // the route held go back to the pair at once, as on a release.
                if frame.starts_with(participant::RETURN) {
                    let notice = (frame.len() == RELAY_RELEASE_BYTES).then(|| self.control.open_relay_return_notice(frame, now)).flatten();
                    if let Some(notice) = notice {
                        for link in &mut self.links {
                            if link.chair_drain.is_none() && link.chair_stream.as_deref_mut().is_some_and(|chair| chair.begin_return_drain(notice)) {
                                link.chair_drain = Some(notice.deadline_ms());
                                party.note(participant::RouteNote::Ended("returned"));
                            }
                        }
                        if let Some(slot) = party.begin_return_drain(notice) {
                            let carrier = party.carrier(slot);
                            let far = carrier.as_deref().and_then(|carrier| carrier.route()).map(|(far, _)| far);
                            if let (Some(carrier), Some(link)) = (carrier, self.links.iter_mut().find(|link| Some(link.member) == far)) {
                                if carrier.waiting.take().is_some() { link.session.relay_lost(); }
                                if let Some((n, ack)) = carrier.take_ack() { send(Path::Hub(&link.member), &ack[..n]); }
                            }
                        }
                        self.watch();
                    }
                    return Ok(());
                }
                // A release the coordinator tells (EDMI 16, step S7): the route or forwarding
                // grant it names exactly ends here; an older grant's release changes nothing.
                if frame.starts_with(participant::RELEASE) {
                    let key = (frame.len() == RELAY_RELEASE_BYTES).then(|| self.control.open_relay_release_notice(frame)).flatten();
                    if let Some(key) = key {
                        for link in &mut self.links {
                            if link.chair_stream.as_deref().is_some_and(|chair| chair.grant_nonce() == key.nonce()) {
                                link.chair_stream = None;
                                party.note(participant::RouteNote::Ended("released"));
                            }
                        }
                        if party.release_forwarding(key) { party.released = party.released.saturating_add(1); }
                        if let Some(slot) = party.released_slot(key) {
                            let far = party.carrier(slot).and_then(|carrier| carrier.route()).map(|(far, _)| far);
                            let pair = self.links.iter_mut().find(|link| Some(link.member) == far);
                            released_route(party, slot, pair, send);
                        }
                        self.watch();
                    }
                    return Ok(());
                }
                // Room chair material and participant material authenticate separately.
                // An open for a different recipient or role leaves the sequence alone.
                let snapshot = party.member.consent();
                let mut granted = false;
                if frame.starts_with(&participant::member_header(wire_view::MemberKind::RelayGrant)) {
                    let room_routing = self.control.room_routing();
                    for link in &mut self.links {
                        if room_routing {
                            if let Some(chair) = link.session.open_chair_grant(&mut self.control, party.consent(), frame) {
                                (link.chair_stream, link.chair_drain) = (Some(chair), None);
                                party.note(participant::RouteNote::Installed("creator"));
                                granted = true;
                                break;
                            }
                        }
                        let old = party.grant_slot(&link.member, room_routing).and_then(|slot| party.carrier(slot))
                            .and_then(|c| Some((c.route()?.0, c.waiting.is_some(), c.clone_ack())));
                        if party.grant(&link.member, &mut link.session, &mut self.control, frame, now, entropy) {
                            if room_routing { link.chair_stream = None; }
                            // Flush an old carrier only after its replacement authenticated.
                            if let Some((far, pending, ack)) = old {
                                if let Some(old) = self.links.iter_mut().find(|link| link.member == far) {
                                    if pending { old.session.relay_lost(); old.flush(send); }
                                    if let Some((n, bytes)) = ack { send(Path::Hub(&old.member), &bytes[..n]); }
                                }
                            }
                            granted = true;
                            break;
                        }
                    }
                }
                if granted {
                    self.watch();
                } else if party.control(&mut self.control, frame) {
                    if party.member.consent() != snapshot {
                        allocate::discard_report(&mut self.outbox);
                        party.member.discard_reach(&mut self.outbox);
                        // A new consent snapshot (a member's row Off or On): the core dropped
                        // every grant with it (step S7). Each relayed pair is on the host now.
                        drop_routes(party, &mut self.links, None, send);
                    }
                    // Grant material naming this member as the relay (step S5): a grant taken
                    // changes what the inbox keeps.
                    self.watch();
                } else if standby_grant(party, &mut self.links, &mut self.control, (self.state.as_deref(), self.succession.as_deref()), frame, now, entropy) {
                    // A standby grant (step S8a): its nonce is watched beside the current one.
                    self.watch();
                } else if frame.len() == RELAY_GRANT_BYTES && frame.starts_with(&participant::member_header(wire_view::MemberKind::RelayGrant)) {
                    // Ruling 1343: a grant naming this member as the relay that no path installed
                    // (its places are taken): the existing release for it, once, so the creator
                    // frees the pair's slot and tries the next way.
                    let mut release = [0; RELAY_RELEASE_BYTES];
                    if let Some(n) = party.refuse(&mut self.control, frame, now, &mut release) {
                        party.note(participant::RouteNote::Refused("not installed"));
                        if !send(Path::Host, &release[..n]) { self.outbox.push_back(release[..n].into()); }
                    }
                }
            }
            return Ok(());
        };
        let (identity, mut candidates, proof_until) = (introduction.identity(), *introduction.candidates(), introduction.until_ms());
        let own = self.control.grant().member;
        let member = identity.members[usize::from(identity.members[0] == own)];
        // Ruling 1250 Goal A: an introduction naming the creator carries no candidates; the
        // link's only one is where the room connection reaches the creator, no local hint.
        // co11/R6: a tunneled guest's room connection reaches the carrier, never the creator: its
        // candidates are the creator's endpoints from the room record it searched, in that order.
        let room_only = self.roster.is_some_and(|roster| roster.coordinator() == member);
        if room_only {
            let mut connection = [None; PAIR_CANDIDATES_MAX];
            connection[0] = self.host;
            candidates = if self.tunneled { self.creator_room } else { connection };
        }
        let hinted = if room_only { None } else { candidates[1].take() };
        let local = self.local.filter(|_| !room_only).zip(hinted.filter(|candidate| Some(*candidate) != candidates[0]))
            .map(|(interface, endpoint)| super::local_pair::Hint::new(interface, endpoint));
        // The host introduces a pair once and the other guest has its end by now.
        let mut challenge = [0; 16];
        let Some(session) = entropy(&mut challenge).then(|| introduction.into_session(now, challenge)).flatten() else { return Err("link_setup") };
        links_end(&mut self.links, &self.inbox, &mut self.last_counts, |link| link.member == member);
        self.links.retain(|link| link.member != member);
        if self.links.len() < LINKS {
            let address = address_of(&self.map, &member);
            let mut link = Link::new(member, address, session, candidates, local, now, proof_until, room_only);
            // No direct leg (R1260 A) without a creator endpoint from the record: the pair starts
            // blocked, on the room connection. With one it proves there first (co11).
            link.ended = room_only && self.tunneled && link.candidates[0].is_none();
            self.links.push(link);
        }
        self.watch();
        Ok(())
    }

    /// A frame of the host's background certification (Ruling 754): the prior cohort, a
    /// proposal or a certificate. This guest's answer, if it gives one, goes into its
    /// outbox for the host. False leaves the frame whole for the other readers: a frame of
    /// another kind spends no receive sequence here.
    #[inline(never)]
    fn background_certification(&mut self, frame: &[u8], now: u64) -> bool {
        let Some(elector) = self.elector.as_deref_mut() else { return false };
        let mut scratch = vec![0; AUTHORITY_FRAME];
        if !self.control.receive_certification(&mut self.certification, elector.voter_mut(), self.leaving, now, frame, &mut scratch) {
            return false;
        }
        let (mut out, mut plain) = (vec![0; AUTHORITY_FRAME], vec![0; AUTHORITY_FRAME]);
        let outbox = &mut self.outbox;
        let answered = self.control.send_certification(&mut self.certification, &mut out, &mut plain, &mut scratch, |sealed| {
            outbox.push_back(sealed.into());
            true
        });
        self.answered |= self.leaving && answered;
        true
    }

    /// This guest leaves the room (Ruling 754 step 4). From here it reads only the host's
    /// certification exchange, as a leaving voter, and sends only its answer: whatever it
    /// sealed for the host before is dropped (the host's control takes later frames after a
    /// gap). Whether it has a vote the host may still ask for.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    /// 0.3.2 admission (R1260): a nomination, route notice or flight from the creator, for the
    /// admission place on this member's forwarder. Only a directly joined member whose control
    /// agreed member admission holds one; the core keeps the place it already has.
    fn admission_control(&mut self, frame: &[u8], now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        // Ruling 1285 B: nothing new for the place once a hand-over began.
        if self.succession.is_some() { self.inbox.admit(false); return; }
        let Self { participant, control, inbox, tunneled, .. } = self;
        // A member that joined through a carrier never carries a join itself.
        let forward = participant.as_deref_mut().and_then(Participant::forwarder).filter(|_| !*tunneled && control.member_admission());
        let Some(forward) = forward else { return };
        let held = forward.admission_begin(control, now, entropy);
        inbox.admit(held);
        if held { forward.admission_control(control, now, frame, send); }
    }

    /// R1270 A: the member's kept worker syncs its place's publication: `sync` gets the
    /// forwarder and this member's control; nothing without a forwarder or after leaving.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn admission_sync(&mut self, sync: impl FnOnce(&mut eden_mainline_adapter::secure::relay::RelayForwarder, &mut MemberControl)) {
        // Ruling 1285 B: a hand-over ends member admission; the worker is dropped as on leave.
        if self.leaving || self.tunneled || self.succession.is_some() { return; }
        let Self { participant, control, .. } = self;
        if let Some(forward) = participant.as_deref_mut().and_then(Participant::forwarder) { sync(forward.relay_mut(), control); }
    }

    /// 0.3.2 volunteering (CONTRACT-volunteer.md line 45, Ruling 1295 C): an outside route's
    /// datagram on this member's forwarder, so it spends the same byte window as the room's
    /// grants, and one of this pass's places. `forward` gets the forwarder and whether the pass
    /// still has a place for it (false: it must send nothing); it says whether a datagram went
    /// out. None while this member has no live forwarder (leaving, in a hand-over, joined
    /// through a carrier, or never given one): the volunteer then uses its own.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn outside_forward(&mut self, forward: &mut dyn FnMut(&mut eden_mainline_adapter::secure::relay::RelayForwarder, bool) -> bool) -> Option<bool> {
        if self.leaving || self.tunneled || self.succession.is_some() { return None; }
        let Self { participant, inbox, .. } = self;
        let relay = participant.as_deref_mut().and_then(Participant::forwarder)?.relay_mut();
        let allow = inbox.outside_may();
        let sent = forward(relay, allow);
        if sent { inbox.outside_took(); }
        Some(sent)
    }

    /// Ruling 1292: a room grant this member installed serves a blocked pair of its room, so
    /// an outside route must give the forwarding place back. Read once.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn take_reclaim(&mut self, now: u64) -> bool {
        self.participant.as_deref_mut().and_then(Participant::forwarder).is_some_and(|forward| forward.take_reclaim(now))
    }

    /// R1265 D: what this member's admission place carried and refused so far.
    pub(crate) fn admission_counts(&self) -> participant::forward::AdmissionCounts {
        self.participant.as_deref().map(Participant::admission_counts).unwrap_or_default()
    }

    pub(crate) fn leave(&mut self) -> bool {
        self.leaving = true;
        self.outbox.clear();
        self.early.clear();
        // 0.3.2 admission: the place ends with forwarding below; nothing more is kept for it.
        self.inbox.admit(false);
        // Nothing more about consent (step S3); forwarding for others ends at once, whatever
        // the host hears (step S5).
        if let Some(party) = self.participant.as_deref_mut() {
            party.member.clear();
            party.stop();
            self.watch();
        }
        self.elector.is_some() && !self.kept()
    }

    /// A guest that leaves: its answer is sealed and the host's queue took all of it.
    /// Offers the host what is left of it first.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn voted(&mut self, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        if !self.leaving { return false; }
        self.flush_control(true, send);
        self.answered && self.outbox.is_empty()
    }

    /// The cohort of a planned attempt, as the creator's roster for it named it: a new
    /// attempt, or the same cohort again after a cancel. Whatever this guest held of an
    /// earlier attempt (its state, plan and report) is void; the adapter opens no state of
    /// it any more. A cohort other than the one this guest is registered in begins nothing.
    ///
    /// When the coordinator first named the electorate it certified last (EDAE 8) and that
    /// differs from `cohort`, this guest does not register `cohort`: it votes the joint
    /// change from that electorate to `cohort` (Ruling 737), and the attempt is its own only
    /// once it installed the certified change.
    fn attempt(&mut self, cohort: AuthorityRoster, now: u64) {
        // At most half of that electorate is in `cohort`: no joint change can be certified.
        // Only a private transfer can follow (the adapter refuses its ballot in any other
        // room): no vote, no registration, and the attempt begins at once.
        let lost = self.joint.as_deref().filter(|joint| joint.next.is_none() && !same(&joint.prior, &cohort) && private::majority_lost(&joint.prior, &cohort));
        if let Some(prior) = lost.and_then(|joint| copy_of(&joint.prior)) {
            self.joint = None;
            self.begin(now);
            if let Some(succession) = self.succession.as_deref_mut() { succession.private = Some(Box::new((prior, cohort))); }
            return;
        }
        if let Some(joint) = self.joint.as_deref_mut().filter(|joint| joint.next.is_none() && !same(&joint.prior, &cohort)) {
            joint.next = Some(cohort);
            // An earlier attempt's state and plan are void as for any new attempt.
            self.end_attempt();
            (self.state, self.snapshot) = (None, false);
            self.recertify(now);
            return;
        }
        self.joint = None;
        if self.elector.as_mut().is_some_and(|elector| elector.enroll(cohort)) {
            self.begin(now);
        }
    }

    /// The current attempt's part ends: before a verified retirement its stage cancels and
    /// every pair it began stays in its old term as it was. A stage that retirement
    /// committed is kept for the pairs it holds until a later transfer installs its own.
    #[inline(never)]
    fn end_attempt(&mut self) {
        let Some(succession) = self.succession.take() else { return };
        if !succession.retired {
            // Abort, expiry and replacement all invalidate the snapshot and anything
            // still queued for this election. The old control accepts later sequence
            // numbers. Keep its voter key and background certification (EDMI 5/11),
            // the admitted links and all gameplay. Only EDMI 7 carries our attempt replies.
            (self.state, self.snapshot) = (None, false);
            self.mail.clear();
            self.outbox.retain(|frame| !frame.starts_with(AUTHORITY_HEADER));
            if let Some(party) = self.participant.as_deref_mut() {
                party.clear_standby();
                self.watch();
            }
        }
        let Some(mut stage) = succession.stage else { return };
        if stage.committed { self.retained = Some(stage); } else if !succession.retired { stage.cancel(&mut self.links); }
    }

    /// This guest's part in a planned attempt begins.
    fn begin(&mut self, now: u64) {
        self.end_attempt();
        (self.state, self.snapshot) = (None, false);
        self.succession = Some(Box::new(Succession { since: now, ..Default::default() }));
    }

    /// R846: the creator's on-demand ask for the live attempt's collection arms a check on
    /// each of this guest's pairs that holds a proved direct tuple (the core decides which,
    /// and whether its evidence is fresh enough to need none). Outside the live attempt (a
    /// Prepare verified, retired, kept) the ask is dropped at once: nothing is armed.
    #[inline(never)]
    fn asked(&mut self, ask: HandoverAsk, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool) {
        let Self { links, succession, .. } = self;
        let Some(s) = succession.as_deref_mut().filter(|s| s.plan.is_none() && !s.retired && !s.kept
            && now.saturating_sub(s.since) <= HAND_OVER_MS) else { return };
        let mut fill = |bytes: &mut [u8]| -> std::io::Result<()> { if entropy(bytes) { Ok(()) } else { Err(std::io::ErrorKind::Other.into()) } };
        for link in links.iter_mut() { link.session.arm_handover_reachability(&ask, now, &mut fill); }
        s.asked = Some(Box::new(Asked { ask, opened: now, owed: false }));
    }

    /// The report (EDAE 10) for `collection` into the outbox: the core's sample of every
    /// pair's evidence for exactly that collection (a check's proof counts only there).
    #[inline(never)]
    fn file_reach(&mut self, collection: Collection, now: u64) {
        let (Some(roster), Some(party)) = (self.roster, self.participant.as_deref_mut()) else { return };
        let mut pairs = self.links.iter().map(|link| &link.session);
        if let Some(n) = allocate::answer(&mut self.control, &roster, collection, &mut pairs, now, &mut self.frame[..]) {
            party.member.queue_reach(&mut self.outbox, &self.frame[..n]);
        }
    }

    /// R846, on the worker pass: each check's one challenge or echo on the room's shared
    /// recovery slots, then the report once no check still waits (an echo, or the ask's
    /// reporting cutoff). A Prepare, Retire or kept room ends the collection and drops the ask. With no
    /// ask, nothing.
    #[inline(never)]
    fn check_reach(&mut self, now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        let Some(s) = self.succession.as_deref_mut().filter(|s| s.asked.is_some()) else { return };
        if s.plan.is_some() || s.retired || s.kept || now.saturating_sub(s.since) > HAND_OVER_MS {
            s.asked = None;
            return;
        }
        #[cfg(feature = "test-block-direct")]
        let peer = self.blocked;
        let Self { links, recovery, succession, .. } = self;
        let Some(asked) = succession.as_deref_mut().and_then(|s| s.asked.as_deref_mut()) else { return };
        for link in links.iter_mut() {
            // Test seats only: the dropped pair's check is not sent.
            #[cfg(feature = "test-block-direct")]
            if link.blocked(peer) { continue; }
            if let Some(check) = link.session.poll_handover_reachability(recovery, now) {
                link.send_direct(check.peer, &check.packet[..], send);
            }
        }
        if !asked.owed || asked.waiting(links, now) { return; }
        asked.owed = false;
        let collection = asked.ask.collection();
        self.file_reach(collection, now);
        self.post(send);
    }

    /// This guest's vote for the joint change, into its outbox for the coordinator: once,
    /// tried on each pass until its voter gives it (a lease vote of its own still holding).
    #[inline(never)]
    fn recertify(&mut self, now: u64) {
        let (Some(joint), Some(elector)) = (self.joint.as_deref_mut(), self.elector.as_mut()) else { return };
        let Some(next) = joint.next.as_ref().filter(|_| !joint.voted) else { return };
        let mut message = vec![0; MESSAGE_MAX];
        let Some(n) = elector.recertify(&joint.prior, next, now, &mut message) else { return };
        if let Some(sealed) = self.control.seal_authority_message(&message[..n], &mut self.frame[..]) {
            self.outbox.push_back(self.frame[..sealed].into());
            joint.voted = true;
        }
    }

    /// An authority message of the coordinator that belongs to the joint change of its
    /// electorate: the prior electorate (EDAE 8), or a half of the change's certificate
    /// while this guest waits for it. True when it was one of those.
    #[inline(never)]
    fn recertifying(&mut self, message: &[u8], now: u64) -> bool {
        match kind(message) {
            Some(PRIOR_COHORT) => {
                let room = self.control.grant().room;
                allocate::discard_report(&mut self.outbox);
                if let Some(party) = self.participant.as_deref_mut() { party.member.discard_reach(&mut self.outbox); }
                self.joint = prior_of(room, message).map(|prior| Box::new(Joint { since: now, prior, next: None, voted: false, halves: [None, None] }));
                true
            }
            Some(TRANSITION_CERTIFICATE) if self.joint.as_ref().is_some_and(|joint| joint.next.is_some()) => {
                let (Some(joint), Some(elector)) = (self.joint.as_deref_mut(), self.elector.as_mut()) else { return true };
                if let Some(new) = half_of(message) { joint.halves[usize::from(new)] = Some(message.into()); }
                let [Some(old), Some(new)] = &joint.halves else { return true };
                let installed = joint.next.as_ref().and_then(copy_of).is_some_and(|next| elector.recertified(&joint.prior, next, old, new));
                joint.halves = [None, None];
                if installed {
                    self.joint = None;
                    self.begin(now);
                }
                true
            }
            _ => false,
        }
    }

    /// An authority message of the room's creator, during its hand-over. The creator is
    /// answered on this guest's channel to it. Nothing the creator says makes this guest
    /// the room's host or names one: that is for the members that stay.
    #[inline(never)]
    fn host_said(&mut self, message: &[u8], now: u64) {
        let (Some(elector), Some(succession), Some(roster)) = (self.elector.as_mut(), self.succession.as_mut(), self.roster) else { return };
        let creator = roster.coordinator();
        let body = Message::decode(message).map(|message| message.body());
        let mut aborted = false;
        match (kind(message), body) {
            // The creator gave this attempt up before its Retire (Ruling 780): the same
            // rollback as this guest's own expiry, at once. Tag 0 names the collection nonce,
            // which the adapter already matched to this control's attempt; tag 1 names the
            // manifest of the plan held. After a verified Retire, or for another manifest or
            // none held, the attempt stays as it is.
            (Some(PLANNED_ABORT), Some(body)) => {
                if succession.retired {
                    self.declined = Some("abort_retired");
                    return;
                }
                aborted = match body {
                    [0, ..] => true,
                    [1, digest @ ..] => succession.plan.as_deref().is_some_and(|plan| same_digest(&plan.manifest, digest)),
                    _ => false,
                };
            }
            // The creator's signed commitment, checked against the state it sealed for
            // this guest after the attempt's roster: once per attempt.
            (Some(PLANNED_PREPARE), Some(body)) if succession.plan.is_none() && !succession.retired => {
                let Some(state) = self.state.as_deref() else { return };
                // A private transfer: the certified electorate and the live cohort, which
                // stays without the creator. Otherwise this guest's registered cohort.
                let (cohorts, survivors) = match succession.private.as_deref() {
                    Some((prior, live)) => ([prior, live], without(live, &creator)),
                    None => {
                        let Some(cohort) = elector.cohort() else { return };
                        ([cohort, cohort], elector.without(&creator))
                    }
                };
                let Some(survivors) = survivors else { return };
                let Some(plan) = self.witness.prepare(state, body, cohorts, survivors, &roster) else { return };
                succession.asked = None;
                // A survivor of a private transfer approves exactly this Prepare (EDAE 16),
                // ahead of its Installed report on the same ordered control.
                if succession.private.is_some() {
                    let mut vote = [0; private::VOTE_MESSAGE];
                    let ballot = self.witness.vote_private(state, elector.voter(), &plan, now);
                    let sealed = ballot.and_then(|ballot| private::vote(&private::reference(&plan.prepared), &ballot, &mut vote))
                        .and_then(|n| self.control.seal_authority_message(&vote[..n], &mut self.frame[..]));
                    match sealed {
                        Some(n) => self.outbox.push_back(self.frame[..n].into()),
                        None => { self.declined = Some("ballot"); return; }
                    }
                }
                // A survivor reports Installed (EDAE 13) on its old control once its
                // replacement legs are ready. The candidate of a room that nobody else
                // stays in has no leg to make and no retained pair to drain: its boundary is
                // the signed Prepare's transfer digest (p2p-dht-libs ANSWER 16:58:19Z).
                // A member that follows, or a candidate with members to follow it, sends
                // none until it has drained the retained pairs and staged every required leg.
                let own = elector.identity().member;
                if plan.candidate == own && plan.survivors.voters().count() == 1 {
                    let mut report = [0; 8 + 64];
                    let transfer = plan.transfer();
                    let sealed = installed_report(transfer, transfer, &mut report).and_then(|n| self.control.seal_authority_message(&report[..n], &mut self.frame[..]));
                    if let Some(n) = sealed { self.outbox.push_back(self.frame[..n].into()); }
                }
                // With members that follow: this member's legs and its pairs' drain, all or
                // nothing. Without them it reports nothing and the creator cancels.
                if plan.survivors.voters().count() > 1 && self.witness.bounded() {
                    // The creator starts only after introducing every pair. Check
                    // against its signed cohort, not just the links that arrived:
                    // a follower can have its leg but lack another follower's pair.
                    if plan.survivors.voters().any(|v| v.member != own && !self.links.iter().any(|l| l.member == v.member)) {
                        self.declined = Some("inventory");
                    } else {
                        let standby = self.participant.as_deref().map(|party| (party, &roster, now));
                        succession.stage = staged(self.witness.as_ref(), state, &plan, own, &creator, &mut self.links, standby);
                    }
                }
                succession.plan = Some(plan);
            }
            // The creator's retirement of exactly the plan this guest verified: it is fenced
            // for good. Any other Retire, or one before a Prepare, is nothing.
            (Some(PLANNED_RETIRE), Some(body)) if !succession.retired => {
                let (Some(state), Some(plan)) = (self.state.as_deref(), succession.plan.as_deref()) else { return };
                if !self.witness.retired(state, plan, body) { return; }
                let mut receipt = Box::new([0; RETIREMENT_BYTES]);
                receipt.copy_from_slice(body);
                // Accept the retirement now. Leave each drained pair on the old term
                // through the election and the adapter's check of the prepared route.
                if succession.stage.as_deref_mut().is_some_and(|stage| !stage.retire(state, &plan.handover(), &receipt)) {
                    (succession.settled, succession.lost) = (true, Some("retain"));
                }
                (succession.retired, succession.retirement) = (true, Some(receipt));
            }
            // Only after its verified retirement, and only with the room's last state in
            // hand: without it nobody that stays could take the room.
            (Some(TRANSITION_PROPOSAL), _) if succession.retired && self.snapshot && succession.next.is_none() && succession.installed.is_none() && succession.private.is_none() => {
                succession.next = elector.proposed(&creator, message);
            }
            // The survivors' approval of a private transfer, after its verified retirement:
            // the exact successor electorate, installed once. Before the Retire, for another
            // Prepare, or again: nothing.
            (Some(PRIVATE_TRANSFER_CERTIFICATE), _) if succession.private.is_some() && succession.retired && succession.installed.is_none() => {
                let (Some(state), Some(plan), Some(retirement)) = (self.state.as_deref(), succession.plan.as_deref(), succession.retirement.as_deref()) else { return };
                let Some((ballots, count)) = private::certificate_of(&private::reference(&plan.prepared), message) else { return };
                if !self.witness.install_private(state, elector.voter_mut(), plan, retirement, &ballots[..count], now) { return; }
                let Some(next) = copy_of(&plan.survivors) else { return };
                elector.adopt(next);
                succession.installed = Some(now);
            }
            (Some(TRANSITION_CERTIFICATE), _) if succession.installed.is_none() && succession.private.is_none() => {
                if let Some(new) = half_of(message) { succession.halves[usize::from(new)] = Some(message.into()); }
                let [Some(old), Some(new)] = &succession.halves else { return };
                let Some(next) = succession.next.take() else { return };
                if elector.install(next, old, new) { succession.installed = Some(now); }
                succession.halves = [None, None];
            }
            _ => {}
        }
        if aborted {
            self.end_attempt();
            self.declined = Some("aborted");
        }
    }

    /// Once per worker pass during a hand-over: this guest's vote for the change that
    /// takes the creator out, once its vote for the creator's lease has run out; then,
    /// among the members that stay, the votes for the one that takes the room. The first
    /// in the cohort's order asks at once, each later one a turn after the one before it,
    /// and only a member with a proved route to every other asks at all. A member's vote
    /// holds for the first that asked it.
    #[cfg_attr(not(test), allow(dead_code))]
    #[inline(never)]
    pub(crate) fn succeed(&mut self, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        // Service runs before moved/lapsed on the worker. Do not cast a
        // final vote on the first pass after the original attempt expired.
        if self.succession.as_deref().is_some_and(|s| s.kept || now.saturating_sub(s.since) > HAND_OVER_MS) {
            self.mail.clear();
            return;
        }
        self.recertify(now);
        self.elect(now, entropy, send);
        self.post(send);
    }

    /// Once the members that stay have chosen: what this guest is from here, at most once.
    /// The guest that holds the lease takes the room, from the room's last state and its
    /// proved routes to every other member, and tells the creator on the channel it still
    /// has to it. A guest whose vote helped another to the lease gets its channel to that
    /// member, which the adapter gives only within the five seconds its vote holds. `now`
    /// is the worker's clock, `utc_ms` the wall clock, never ahead of the real one.
    #[allow(dead_code)]
    #[inline(never)]
    pub(crate) fn succession(&mut self, now: u64, utc_ms: u64) -> Option<Role> {
        let Self { control, links, elector: held, succession, state, outbox, witness, inbox, last_counts, .. } = self;
        let (elector, succession, state) = (held.as_mut()?, succession.as_mut()?, state.as_ref()?);
        // Installed on the replacement transport can trail the certificate on the
        // old one. Keep the result until every leg confirms or the attempt lapses.
        if succession.settled || now.saturating_sub(succession.since) > HAND_OVER_MS
            || succession.stage.as_deref().is_some_and(|stage| !stage.confirmed()) { return None; }
        if let Some(lease) = succession.lease.take() {
            (succession.settled, succession.lost) = (true, Some("restore"));
            // Only the manifest's candidate, after the creator's verified retirement.
            let (Some(plan), Some(retirement)) = (succession.plan.as_deref(), succession.retirement.as_deref()) else { return None };
            // With members that follow: only over an installed leg to each of them.
            let legs = succession.stage.as_deref().map(|stage| stage.legs()).unwrap_or_default();
            if legs.len() + 1 != plan.survivors.voters().count() { return None; }
            let successor = witness.authorize(state, lease, elector.voter(), (plan, retirement), (now, utc_ms), &legs)?;
            if let Some(stage) = succession.stage.as_deref_mut() {
                if !stage.commit(links) { succession.lost = Some("retain"); return None; }
                self.retained = None;
            }
            let mut note = [0; 64];
            let n = elector.attached(&mut note)?;
            // The creator hears of it only once this console has installed the room: see
            // `report`. A room that could not be installed is reported to nobody.
            (succession.lost, succession.report, succession.attached) = (None, true, Some(note[..n].into()));
            let manifest = plan.manifest;
            // The certified cohort's vote goes with the room: this console's own hand-over
            // later is asked of the same members under the same key.
            let chair = held.take();
            return Some(Role::Host { successor: Box::new(successor), note: note[..n].into(), manifest, chair });
        }
        let (host, certificate) = succession.host.take()?;
        (succession.settled, succession.lost) = (true, Some("follow"));
        let at = links.iter().position(|link| link.member == host)?;
        let to = links[at].route?;
        // follow_staged checks the old identity against the route frozen at
        // Prepare. Installing the new term first would invalidate that proof.
        let kept = succession.stage.is_some();
        let fresh = if let Some(stage) = succession.stage.as_deref_mut() {
            let receipts = (succession.plan.as_deref()?, succession.retirement.as_deref()?);
            let next = witness.follow(elector, state, receipts, (&certificate, now), &mut links[at].session, stage.leg(&host)?)?;
            if !stage.commit(links) { succession.lost = Some("retain"); return None; }
            // N9 (Ruling 1077 B, as Eden's pair engine): the pair with the member that took
            // the room ends here, its entry in the retained set included. That member is this
            // guest's host from now on; a packet for it is an ordinary room packet.
            stage.removed(host);
            links_end(links, inbox, last_counts, |link| link.member == host);
            links.retain(|link| link.member != host);
            self.retained = None;
            next
        } else {
            // The adapter refuses plain follow on a planned-only snapshot.
            elector.follow(state, &certificate, &mut links[at].session, now)?
        };
        // From here the member that took the room is this guest's host: its word comes
        // over the new channel. The links this guest had lived by the creator's channel
        // and end with it; the new host introduces the members to each other again, and
        // until then their packets go through it. Nothing this guest sealed for the
        // creator is of use to anybody now. The new channel carries this guest's note
        // only after the new host's roster came over it.
        (succession.owed, succession.lost, succession.following) = (true, None, Some(host));
        *control = fresh;
        // A new membership control has its own certification exchange. The
        // voter's installed roster and pins remain with the same Elector.
        *self.certification = Default::default();
        self.map.clear();
        self.roster = None;
        // Nothing of the old host's room is introduced any more.
        self.early.clear();
        // The links its retained set adopted live on under the next term (Ruling 730).
        if !kept {
            links_end(links, inbox, last_counts, |_| true);
            links.clear();
        }
        outbox.clear();
        // Relay consent said on the creator's control does not carry to the new one.
        if let Some(party) = self.participant.as_deref_mut() { party.member.clear(); }
        self.watch();
        Some(Role::Guest { host, to })
    }

    /// The guest that took the room, once its own room and transport are installed: its
    /// note to the creator on the channel it still has to it. To the creator that is word
    /// from a member that stays, that the room is installed somewhere; it says nothing of
    /// the members that follow. Whether the host's queue took it; once.
    pub(crate) fn report(&mut self, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        let Some(succession) = self.succession.as_mut().filter(|succession| succession.report) else { return false };
        // A follower that verifies the lease gives up its old connection.
        // Only an installed server may invite it to do so. The same sealed bytes go straight and
        // through the creator, ahead of the note that lets the creator end the old room (as
        // Eden's successor does); the follower's pair opens them once. An SSC creator that left
        // Local Wireless forwards nothing: see `Hub::invite`.
        for (member, path, frame) in &succession.invitations {
            if let Transport::Direct(to) = path {
                if let Some(link) = self.links.iter().find(|link| link.member == *member) { link.send_direct(*to, frame, send); }
            }
            send(Path::Hub(member), frame);
        }
        let sealed = succession.attached.as_deref().and_then(|note| self.control.seal_authority_message(note, &mut self.frame[..]));
        let Some(n) = sealed else { return false };
        // A sealed frame is used up: one the queue does not take is not offered again.
        succession.report = false;
        send(Path::Host, &self.frame[..n])
    }

    /// The invitations `report` sent straight, for the room this guest now hosts to repeat
    /// (`Hub::invite`): each member, where it is reached, and the sealed bytes. Once.
    pub(crate) fn invited(&mut self) -> Vec<Invitation> {
        let Self { succession, links, .. } = self;
        succession.as_deref_mut().filter(|succession| !succession.report).map(|succession| std::mem::take(&mut succession.invitations)).unwrap_or_default()
            .into_iter().filter_map(|(member, path, frame)| match path {
                Transport::Direct(to) if links.iter().any(|link| link.member == member && link.permits(to, false)) => Some((member, to, frame)),
                _ => None,
            }).collect()
    }

    /// While this guest stages a hand-over with members that follow (stage 3b): the proved
    /// endpoints of its legs' peers, whom its standby host on the room socket hears. No partial
    /// route set is usable.
    pub(crate) fn staging(&self) -> Option<Vec<SocketAddrV4>> {
        let stage = self.succession.as_deref().filter(|s| !s.settled)?.stage.as_deref().filter(|stage| stage.bounded())?;
        stage.peers().map(|member| self.links.iter().find(|link| link.member == *member)?.route).collect()
    }

    /// While this guest stages a hand-over with members that follow (stage 3b), for its
    /// standby host: whether it is the plan's candidate, and each leg's peer with its proved
    /// endpoint. All or none.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn standing(&self) -> Option<(bool, Vec<(Id, SocketAddrV4)>)> {
        let succession = self.succession.as_deref().filter(|s| !s.settled)?;
        let stage = succession.stage.as_deref().filter(|stage| stage.bounded())?;
        let candidate = succession.plan.as_deref().is_some_and(|plan| plan.candidate == self.member());
        let peers = stage.peers().map(|member| Some((*member, self.links.iter().find(|link| link.member == *member)?.route?))).collect::<Option<_>>()?;
        Some((candidate, peers))
    }

    /// A roster without some member this guest has a link to (stage 3b): that member left,
    /// and its pairs are revoked in the retained set of the last transfer and in a staged
    /// one before its links go. (An SSC creator tells no roster while it hands over, and a
    /// retired creator's is not read, so in the product this is the new host's roster after the
    /// retained set was committed, or an Eden creator's before it retires.)
    #[inline(never)]
    fn left(&mut self, members: &[Id]) {
        let Self { links, succession, retained, declined, .. } = self;
        let mut staged = succession.as_deref_mut().and_then(|succession| succession.stage.as_deref_mut());
        // Cancel the original inventory before revoking a live pair. A
        // follower-follower pair has no leg whose absence could catch this.
        if links.iter().any(|link| !members.contains(&link.member))
            && staged.as_deref_mut().is_some_and(|stage| stage.decline(links)) {
            *declined = Some("inventory");
        }
        for stage in staged.into_iter().chain(retained.as_deref_mut()) {
            for link in links.iter().filter(|link| !members.contains(&link.member)) { stage.removed(link.member); }
        }
    }

    /// Once per worker pass during a hand-over with members that follow (stage 3b), until
    /// the creator's verified retirement: this guest's drain and legs on the replacement
    /// carrier; then, with every leg Ready both ways and every pair drained, Installed on
    /// each leg and on the old control to the creator, each with the adapter's boundary and
    /// never without it (Ruling 751), asked for only over a complete inventory (Ruling 756).
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    #[inline(never)]
    pub(crate) fn carry(&mut self, send: &mut dyn FnMut(Carrier<'_>, &[u8]) -> bool) {
        let Self { links, succession, control, frame, outbox, declined, .. } = self;
        let Some(stage) = succession.as_deref_mut().filter(|s| !s.retired).and_then(|s| s.stage.as_deref_mut()) else { return };
        if !stage.start(links) { return; }
        let transfer = stage.transfer();
        // The boundary is asked for only over a complete inventory (Ruling 756); any other
        // declines the hand-over before Installed, with the room kept.
        let turn = stage.pump(links, send).and_then(|()| {
            if stage.reported || !stage.drained(links) { return Ok(None); }
            let Some(all) = stage.report_boundary(links)? else { return Ok(None) };
            Ok(stage.install(links, send)?.then_some(all))
        });
        let all = match turn {
            Ok(Some(all)) => all,
            Ok(None) => return,
            Err(_) => {
                if stage.decline(links) { *declined = Some("inventory"); }
                return;
            }
        };
        let mut report = [0; 8 + 64];
        let sealed = installed_report(transfer, all, &mut report).and_then(|n| control.seal_authority_message(&report[..n], &mut frame[..]));
        if let Some(n) = sealed {
            outbox.push_back(frame[..n].into());
            stage.reported = true;
        }
    }

    /// Once: why this guest declined its part of a hand-over, for the log.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn declined(&mut self) -> Option<&'static str> { self.declined.take() }

    /// A frame of the replacement carrier from the member `from` (stage 3b). Whether this
    /// guest's stage took it.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    #[inline(never)]
    pub(crate) fn standby(&mut self, from: &Id, frame: &[u8]) -> bool {
        let Self { links, succession, declined, .. } = self;
        staged_heard(links, succession, declined, from, frame, false)
    }
}

/// A frame of the replacement carrier from the member `from` (stage 3b): tagged from the
/// standby host, or bare (`bare`) from the standby relay path (step S8a), whose kind the stage
/// re-derives. Whether this guest's stage took it.
#[inline(never)]
fn staged_heard(links: &mut [Link], succession: &mut Option<Box<Succession>>, declined: &mut Option<&'static str>, from: &Id, frame: &[u8], bare: bool) -> bool {
        let Some(succession) = succession.as_deref_mut().filter(|s| !s.settled) else { return false };
        let Some(stage) = succession.stage.as_deref_mut() else { return false };
        if frame.is_empty() || frame.len() > retain::CARRIED || !stage.accepts_carrier(from, frame.len(), bare) { return false; }
        let Some(index) = links.iter().position(|link| link.member == *from) else { return false };
        if !succession.retired && !stage.start(links) { return false; }
        // A relayed drain frame's sender has no leg here: only a leg's peer is bounded.
        let boundary = if stage.leg(from).is_some() {
            match stage.leg_boundary(links, from) {
                Ok(boundary) => boundary,
                Err(_) => {
                    if stage.decline(links) { *declined = Some("inventory"); }
                    return false;
                }
            }
        } else { None };
        let session = Some(&mut links[index].session);
        if bare { stage.heard_via(from, frame, session, boundary) } else { stage.heard(from, frame, session, boundary) }
}

impl Pairs {
    /// Once, when the room's new host has told this guest the roster on their channel:
    /// this guest's sealed note that it follows it. The new host takes the guest for its
    /// member on this note and on nothing before it. The adapter seals nothing of the
    /// kind on a channel that has no roster yet.
    pub(crate) fn returned(&mut self) -> Option<Box<[u8]>> {
        // Only the new host's own map, checked against our unchanged address,
        // permits the note. A pending key must stay ahead of it on channel zero.
        if self.own().is_none() || !self.outbox.is_empty() { return None; }
        let succession = self.succession.as_mut().filter(|succession| succession.owed)?;
        let mut note = [0; 64];
        let n = self.elector.as_ref()?.attached(&mut note)?;
        let n = self.control.seal_authority_message(&note[..n], &mut self.frame[..])?;
        succession.owed = false;
        Some(self.frame[..n].into())
    }

    /// A local failure after verified Retire cannot give the creator its authority
    /// back. Keep the live room connection and finish only the drained data links.
    /// Never use this to roll back an already installed successor or a new control.
    #[inline(never)]
    pub(crate) fn keep_room(&mut self) -> bool {
        let Some(s) = self.succession.as_deref_mut().filter(|s| s.retired && !s.owed) else { return false };
        if s.kept { return true; }
        s.kept = true;
        s.settled = true;
        s.report = false;
        s.invitations.clear();
        s.attached = None;
        self.outbox.clear();
        self.mail.clear();
        if s.plan.as_deref().is_some_and(|plan| plan.candidate == self.control.grant().member) {
            self.outbox.push_back(STAYED.into());
        }
        if let Some(stage) = s.stage.as_deref_mut() { stage.keep_data(&mut self.links); }
        // No promotion follows this local failure. The retired coordinator
        // stays fenced and only the existing gameplay routes carry on.
        if let Some(party) = self.participant.as_deref_mut() { party.clear_standby(); }
        self.watch();
        true
    }

    /// Once, why the attempt ended here. Only a verified retirement can leave
    /// this guest in a kept room. A pre-retirement timeout cancels normally.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn lapsed(&mut self, now: u64) -> Option<&'static str> {
        let succession = self.succession.as_mut()?;
        if let Some(lost) = succession.lost.take() {
            self.keep_room();
            return Some(lost);
        }
        if succession.settled || now.saturating_sub(succession.since) <= HAND_OVER_MS { return None; }
        if !succession.retired {
            // The creator never retired: it cancelled, and this guest stays its member.
            self.end_attempt();
            return None;
        }
        let reason = if !self.snapshot {
            "state"
        } else if succession.installed.is_none() {
            "change"
        } else if succession.split {
            "split"
        } else if succession.first.is_some() {
            "votes"
        } else {
            "route"
        };
        self.keep_room();
        Some(reason)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    fn elect(&mut self, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        let Self { control, links, elector, succession, mail, outbox, frame, .. } = self;
        let (Some(elector), Some(succession)) = (elector.as_mut(), succession.as_mut()) else {
            // An ordinary room: no member has anything to ask another.
            mail.clear();
            return;
        };
        let mut message = vec![0; MESSAGE_MAX];
        if let (Some(next), false) = (succession.next.as_ref(), succession.voted) {
            let sealed = elector.change(next, now, &mut message).and_then(|n| control.seal_authority_message(&message[..n], &mut frame[..]));
            if let Some(n) = sealed {
                outbox.push_back(frame[..n].into());
                succession.voted = true;
            }
        }
        for (from, said) in std::mem::take(mail) {
            // While the creator is in the cohort, no member asks and none is answered. A
            // request that came early waits for the pass after the creator is out.
            if succession.installed.is_none() {
                if kind(&said) == Some(REQUEST) && mail.len() < MAIL { mail.push_back((from, said)); }
                continue;
            }
            match kind(&said) {
                // Only the manifest's candidate may take the room: no other request is answered.
                Some(REQUEST) if succession.plan.as_ref().is_some_and(|plan| plan.candidate == from) => {
                    succession.split |= *succession.first.get_or_insert(from) != from;
                    let Some(n) = elector.answer(&from, &said, now, &mut message) else { continue };
                    if let Some(link) = links.iter_mut().find(|link| link.member == from) { link.say(&message[..n], &mut frame[..], send); }
                }
                Some(LEASE_VOTE) => {
                    if let Some((asking, _)) = succession.asking.as_mut() { asking.vote(&from, &said); }
                }
                // Kept for the move to that member; its votes are checked there.
                Some(LEASE_CERTIFICATE) if succession.lease.is_none() && succession.host.is_none() && elector.names(&from, &said) => {
                    succession.host = Some((from, said));
                }
                _ => {}
            }
        }
        if succession.installed.is_none() { return; }
        if succession.settled || succession.lease.is_some() || succession.host.is_some() { return; }
        let own = elector.identity().member;
        if succession.asking.as_ref().is_some_and(|(_, asked)| now.saturating_sub(*asked) >= ASK_AGAIN_MS) { succession.asking = None; }
        if succession.asking.is_none() {
            // The manifest names the one member that asks, at once; no other asks at all.
            if !succession.plan.as_ref().is_some_and(|plan| plan.candidate == own) { return; }
            let routed = elector.members().filter(|member| *member != own)
                .all(|member| links.iter_mut().any(|link| link.member == member && link.session.successor_route().is_some()));
            if !routed { return; }
            let term = control.grant().coordinator_generation + 1;
            // A change of cohort leaves a vote standing: a member whose vote for the
            // creator's lease still holds cannot ask yet. It has its turn and tries on
            // every pass after it; a request that was never made uses no sequence up.
            let Some((asking, n)) = Candidacy::open(elector, term, succession.sequence + 1, now, entropy, &mut message) else { return };
            succession.sequence += 1;
            succession.split |= *succession.first.get_or_insert(own) != own;
            succession.asking = Some((asking, now));
            // Every other member gets the request on its link, and the certificate after it
            // on the same link: a link delivers in the order sealed. A member follows only
            // on a certificate for the very request it voted for.
            succession.requests = (Vec::new(), now);
            for link in links.iter_mut().filter(|link| elector.votes_with(&link.member)) {
                let Some((path, n)) = link.session.seal_authority(&message[..n], &mut frame[..]) else { continue };
                if let Transport::Direct(to) = path {
                    succession.requests.0.push((link.member, to, frame[..n].into()));
                    if link.send_direct(to, &frame[..n], send) { continue; }
                }
                send(Path::Hub(&link.member), &frame[..n]);
            }
        } else if let Some((asking, _)) = succession.asking.as_ref().filter(|_| now.saturating_sub(succession.requests.1) >= REQUEST_AGAIN_MS) {
            succession.requests.1 = now;
            for (member, to, sealed) in succession.requests.0.iter().filter(|(member, ..)| !asking.answered(member)) {
                if let Some(link) = links.iter().find(|link| link.member == *member && link.permits(*to, false)) { link.send_direct(*to, sealed, send); }
            }
        }
        if succession.asking.as_ref().is_some_and(|(asking, asked)| asking.decided(elector)
            && (elector.members().all(|member| member == own || asking.answered(&member)) || now.saturating_sub(*asked) >= VOTE_WAIT_MS)) {
            let Some((asking, _)) = succession.asking.take() else { return };
            // A vote that does not verify gives no lease: asked again on the next pass.
            let Some((lease, n)) = asking.close(elector, now, &mut message) else { return };
            succession.lease = Some(lease);
            for link in links.iter_mut().filter(|link| elector.votes_with(&link.member)) {
                if succession.stage.is_none() {
                    link.say(&message[..n], &mut frame[..], send);
                } else if let Some((path, len)) = link.session.seal_authority(&message[..n], &mut frame[..]) {
                    // One per follower, while the old pair identity is still valid.
                    succession.invitations.push((link.member, path, frame[..len].into()));
                }
            }
        }
    }

    /// Offers the host what this guest sealed for it, oldest first, as far as the host's
    /// queue takes it. Nothing of it is urgent: what is left goes on a later pass.
    fn post(&mut self, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        self.flush_control(false, send);
    }

    /// Responses can bunch up when the other voters already make a majority.
    /// Only the once-per-pass tick spends a certification slot. A full queue
    /// retains the sealed frame and everything after it, in sequence order.
    fn flush_control(&mut self, mut certification: bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        while let Some(frame) = self.outbox.front() {
            if frame.starts_with(CERTIFICATION) && !std::mem::take(&mut certification) { break; }
            if !send(Path::Host, frame) { break; }
            self.outbox.pop_front();
        }
    }

    /// A frame another member sent through the host: that member's identity as the host
    /// wrote it, then the frame. The room packet it carried, if it carried one.
    pub(crate) fn relayed(&mut self, body: &[u8], now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<&[u8]> {
        let (member, sealed) = body.split_first_chunk::<MEMBER_ID>()?;
        let own = self.own();
        let Self { links, early, frame, packet, mail, control, participant: party, .. } = self;
        // The introduction of this pair may still be on its way, on the other ENet channel: its
        // packets wait for it, and no newer one passes those that wait (`direct` opens them).
        if let Some(FrameView::Pair(view)) = wire_view::classify(sealed).filter(|view| matches!(view, FrameView::Pair(view) if view.kind == PairKind::Data)) {
            let known = links.iter().any(|link| link.member == *member && link.session.identity().pair == *view.pair);
            if (!known || early.holds(member, view.pair)) && early.keep(member, &view, sealed, now) { return None; }
        }
        let link = links.iter_mut().find(|link| link.member == *member)?;
        if control.room_routing() && matches!(wire_view::classify(sealed),
            Some(FrameView::Pair(view)) if view.kind == PairKind::Stream)
        {
            let n = link.chair_stream.as_deref_mut()?.open(&mut link.session, control, sealed, now, &mut packet[..])?;
            // A bare feedback frame (n == 0) still takes its place in the trace's sequence.
            let n = link.streamed(sealed, &packet[..], n, own)?;
            bump(&mut link.stream.counts.via_received);
            return Some(&packet[..n]);
        }
        let Some(opened) = link.session.open(Transport::Hub, sealed, &mut packet[..]) else {
            // EDMT v2 Offer (two u64s). These public fields only select what to
            // retain for this link. Proof and acceptance both stay in the adapter. A link
            // that recovers keeps one too: the member may prove the route first again.
            if !link.direct && sealed.len() == PAIR_OVERHEAD + 16
                && matches!(wire_view::classify(sealed), Some(FrameView::Pair(view))
                    if view.kind == PairKind::Offer && *view.pair == link.session.identity().pair)
            {
                link.early_offer = sealed.try_into().ok();
            }
            return None;
        };
        if let PairPacket::Authority(n) = &opened {
            if mail.len() < MAIL { mail.push_back((*member, packet[..*n].into())); }
            return None;
        }
        if matches!(opened, PairPacket::Data(_)) { link.trace.received(sealed); }
        let n = link.opened(party.as_deref_mut(), opened, &packet[..], own, now, &mut frame[..], send)?;
        Some(&packet[..n])
    }

    /// The pair datagrams the socket read on this pass, up to the first that carried a
    /// room packet: that packet. None when the pass's datagrams are used up.
    pub(crate) fn direct(&mut self, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<&[u8]> {
        let (own, quiet) = (self.own(), self.recovery_held(now));
        #[cfg(feature = "test-block-direct")]
        let peer = self.blocked;
        let Self { links, early, frame, inbox, packet, mail, participant: party, roster, succession, declined, control, host, .. } = self;
        // What waited for its introduction goes first. The session judges it like a fresh frame.
        while let Some((member, sealed)) = early.next(|member, pair| links.iter().any(|link| link.member == *member && link.session.identity().pair == *pair)) {
            let Some(link) = links.iter_mut().find(|link| link.member == member) else { continue };
            let Some(opened) = link.session.open(Transport::Hub, sealed, &mut packet[..]) else { continue };
            link.trace.received(sealed);
            if let Some(n) = link.opened(party.as_deref_mut(), opened, &packet[..], own, now, &mut frame[..], send) { return Some(&packet[..n]); }
        }
        while let Some((from, datagram)) = inbox.take() {
            // 0.3.2 admission: a joiner's datagram, or the creator's for the joiner, for this
            // member's admission place; the core checks scope, source, window and replay.
            if datagram.starts_with(b"EDRA") {
                if let Some(forward) = party.as_deref_mut().and_then(Participant::forwarder) {
                    forward.admission_datagram(control, now, (from, *host), &datagram, send);
                }
                continue;
            }
            // Test seats only: the named member's probes and direct pair datagrams are dropped
            // as a lossy network would; relay envelopes are not.
            #[cfg(feature = "test-block-direct")]
            if blocked_datagram(peer, links, &datagram) { continue; }
            // R846: a check of the creator's on-demand ask, only while this guest holds one and
            // only on its pair's existing proved tuple (the core checks the sender). Taken even
            // while the hand-over holds recovery: the collection is that hand-over's.
            if datagram.len() == PROBE_LEN && datagram.starts_with(b"EDMP\x03") {
                if succession.as_deref().is_some_and(|s| s.asked.is_some() && now.saturating_sub(s.since) <= HAND_OVER_MS) {
                    if let Some(link) = links.iter_mut().find(|link| link.session.identity().pair == datagram[24..40] && link.permits(from, false)) {
                        link.session.receive_handover_reachability(from, &datagram, now);
                    }
                }
                continue;
            }
            if is_direct_recovery(&datagram) {
                // A recovery probe of a link on the host path: the adapter checks it and
                // answers on the link's next recovery slot. None while a hand-over holds it.
                let Some(link) = links.iter_mut().find(|link| link.session.identity().pair == datagram[24..40]).filter(|link| !quiet && link.permits(from, true)) else { continue };
                let mut fill = |bytes: &mut [u8]| -> std::io::Result<()> { if entropy(bytes) { Ok(()) } else { Err(std::io::ErrorKind::Other.into()) } };
                // Poll and reoffer only after the worker has drained its game packets.
                if link.session.receive_direct_recovery(from, &datagram, now, &mut fill) {
                    link.proof_flight(from, datagram[5]);
                }
            } else if datagram.len() == PROBE_LEN && datagram.starts_with(b"EDMP") {
                if quiet { continue; }
                for link in links.iter_mut() {
                    if !link.permits(from, false) { continue; }
                    let Some(action) = link.session.receive_probe(from, &datagram, now) else { continue };
                    if let Some(reply) = action.reply { link.send_direct(from, &reply[..], send); }
                    let Some(endpoint) = action.established else { break };
                    if let Some(hint) = link.local.as_mut().filter(|hint| hint.endpoint == endpoint) {
                        hint.proved = true;
                    }
                    link.route = Some(endpoint);
                    let offered = link.early_offer.take().and_then(|early| link.session.open(Transport::Hub, &early, &mut packet[..]));
                    if let Some(opened @ PairPacket::AcceptedOffer(_)) = offered {
                        link.opened(party.as_deref_mut(), opened, &packet[..], own, now, &mut frame[..], send);
                        break;
                    }
                    // Each end offers the route for its own packets, over the host. The end
                    // whose proof ends with a datagram still on its way to the member waits
                    // for the member's offer: the host's channel may be the faster one.
                    if action.reply.is_none() {
                        if let Some(n) = link.session.offer_direct(&mut frame[..]) {
                            send(Path::Hub(&link.member), &frame[..n]);
                        }
                    }
                    break;
                }
            } else if participant::envelope(&datagram) {
                // Local nonce: endpoint only (step S4). A rejected frame is never tried as
                // transit; transit waits in its own lane for `forward_transit` (step S5).
                let Some(party) = party.as_deref_mut() else { inbox.missed(); continue };
                if party.addressed(&datagram).is_some() {
                    if let Some(n) = Self::relay_in(party, roster.as_ref(), links, (from, &datagram), (&mut frame[..], &mut packet[..]), (mail, succession, declined), (own, now), send) {
                        return Some(&packet[..n]);
                    }
                } else if datagram.get(6) == Some(&(FrameClass::Stream as u8)) {
                    // Ruling 1006 C1: a volunteer forwards gameplay on the pass that read it;
                    // what the core refuses is counted there.
                    party.forward_stream(&mut LinkLegs { links: &mut links[..], roster: *roster }, from, &datagram, now, send);
                } else if !party.receive(from, &datagram) {
                    inbox.missed();
                }
            } else if let Some(link) = links.iter_mut().find(|link| link.session.identity().pair == datagram[8..24]) {
                // With the time: the adapter counts direct packets as evidence of a route
                // that holds, the only thing that restores the fast recovery probes.
                if !link.permits(from, false) { continue; }
                let opened = link.session.open_at(Transport::Direct(from), &datagram, &mut packet[..], now);
                if opened.is_some() { link.route = Some(from); }
                link.trace.direct(&datagram, matches!(opened, Some(PairPacket::Data(_))), opened.is_some(), now);
                // Ruling 1002 C5: a stream copy is handed on like a hub packet, on this pass.
                if let Some(PairPacket::Stream(n)) = opened {
                    link.stream_completed(party.as_deref_mut());
                    if let Some(n) = link.streamed(&datagram, &packet[..], n, own) { return Some(&packet[..n]); }
                    continue;
                }
                if let Some(PairPacket::Authority(n)) = &opened {
                    if mail.len() < MAIL { mail.push_back((link.member, packet[..*n].into())); }
                    continue;
                }
                let carried = opened.and_then(|opened| link.opened(party.as_deref_mut(), opened, &packet[..], own, now, &mut frame[..], send));
                if let Some(n) = carried { return Some(&packet[..n]); }
            }
        }
        None
    }

    /// Check before taking a proxy datagram. During a drain the adapter deliberately
    /// blocks new data. Falling back would revoke the leg's proved route, and trying
    /// to seal anyway would end the visit. The worker keeps servicing the carrier.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn holds(&self, route: Route) -> bool {
        if route.broadcast { return false; }
        let Some(stage) = self.succession.as_deref().and_then(|s| s.stage.as_deref()) else { return false };
        self.links.iter().any(|link| link.address == Some(*route.to.ip()) && stage.draining(&link.member))
    }

    /// A room packet this guest sends. None only when it is no link's: it is not a room
    /// packet for one other guest that has a link. The packet then goes to the host as it
    /// is; one too large for a pair frame does too, once everything the link sent before
    /// it and has no acknowledgement for is on its way through the host. Otherwise whether
    /// it was sent. A frame the host's queue did not take is never passed by a newer one.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn route(&mut self, wire: &[u8], now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<bool> {
        self.route_within(wire, now, &|_, _| true, send)
    }

    /// As `route`. `room(count, len)`: whether the host's reliable queue keeps room for
    /// `count` more packets of `len` bytes within half of its budget (Ruling 1005 B).
    pub(crate) fn route_within(&mut self, wire: &[u8], now: u64, room: &dyn Fn(usize, usize) -> bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<bool> {
        if wire.first() != Some(&PACKET) { return None; }
        let route = RoomAddressing::endpoints(wire)?;
        if route.broadcast { return self.stream(wire, now, room, send); }
        let index = self.links.iter().position(|link| link.address == Some(*route.to.ip()))?;
        // A link on the host path whose pair holds a proved relay route (step S4). A link
        // on its direct route never takes this branch.
        if self.links[index].on_host() {
            let before = self.participant.as_deref().map(Participant::nonces);
            let routed = Self::via(self.participant.as_deref_mut(), self.roster.as_ref(), &mut self.links, index, wire, now, send);
            if before != self.participant.as_deref().map(Participant::nonces) { self.watch(); }
            if routed.is_some() { return routed; }
        }
        #[cfg(feature = "test-block-direct")]
        let peer = self.blocked;
        let draining = self.succession.as_deref().and_then(|s| s.stage.as_deref()).is_some_and(|stage| stage.draining(&self.links[index].member));
        // A direct pair with an automatic room detour uses the same stream route for
        // either game packet class. Any frames already on the reliable lane finish there.
        let link = &self.links[index];
        if link.direct && !link.ended && !draining && self.control.room_routing()
            && !self.handing_over() && !self.leaving
        {
            if let Some(roster) = self.copies(wire.len()) {
                let Self { links, frame, participant, control, .. } = self;
                if Self::via_room_stream((links, index), participant.as_deref_mut(), (&roster, control), wire, now, &mut frame[..], send) {
                    return Some(true);
                }
            }
        }
        let Self { links, frame, .. } = self;
        let link = &mut links[index];
        if link.on_host() && link.session.next_relay().is_some() && !link.flush(send) {
            return Some(false);
        }
        if wire.len() > PAIR_PAYLOAD_MAX {
            if link.session.awaiting_delivery() && !link.fall_back(&mut frame[..], send) { return Some(false); }
            return None;
        }
        // Ruling 1004 B: a ninth and later packet while eight wait for an acknowledgement on
        // a direct path goes on the pair's stream lane, sealed, straight and once; the path
        // stays direct and no order is promised (UDP to the game). One the lane does not take
        // (hold, stall) is dropped and counted, as a UDP packet may be. A hand-over's send
        // block and a drain keep the fall-back, as does a prefix the host has yet to take.
        if link.session.send_blocked() && link.direct && !link.ended && !draining && !link.session.handover_pending() {
            let Some((to, n)) = link.session.seal_stream(wire, &mut frame[..], now) else {
                bump(&mut link.trace.counts.window_dropped);
                return Some(true);
            };
            bump(&mut link.trace.counts.window_streamed);
            #[cfg(feature = "test-block-direct")]
            if link.blocked(peer) { return Some(true); }
            if link.send_direct(to, &frame[..n], send) && self.control.room_routing() {
                link.session.note_route_stream_dispatch(&frame[..n], now);
            }
            return Some(true);
        }
        if link.session.send_blocked() && !link.fall_back(&mut frame[..], send) { return Some(false); }
        let Some((path, n)) = link.session.seal_data(wire, &mut frame[..]) else { return Some(false) };
        Some(match path {
            Transport::Hub => send(Path::Hub(&link.member), &frame[..n]),
            Transport::Direct(to) => {
                if link.waiting.is_none() { link.waiting = Some(now); }
                link.keep_sent(&frame[..n]);
                // Test seats only: the dropped pair never sends directly (its route is never
                // proved; this holds even if it were).
                #[cfg(feature = "test-block-direct")]
                if link.blocked(peer) { return Some(link.fall_back(&mut frame[..], send)); }
                // The link keeps the frame until it is acknowledged. One the socket did
                // not take goes through the host at once, and the link with it.
                // R828 trace: the same send, then the same fall-back when it was not taken.
                if link.send_direct(to, &frame[..n], send) {
                    link.trace.wrote(&frame[..n], now);
                    true
                } else {
                    link.fall_back(&mut frame[..], send)
                }
            }
        })
    }

    /// Ruling 1002 C2: the roster a game broadcast of `len` bytes is copied for, or None for
    /// the one broadcast through the host: no pair is direct, the packet is too large for the
    /// stream lane, or the host's map does not cover the roster. Also None from a verified
    /// Retire until this guest follows the member that took the room and the roster names
    /// that member: until then the creator is changing under the copies.
    fn copies(&self, len: usize) -> Option<Roster> {
        let roster = self.roster?;
        if len > STREAM_PAYLOAD_MAX || self.own().is_none() { return None; }
        let creator = roster.coordinator();
        let changing = |s: &Succession| s.retired && !(s.followed() && s.following == Some(creator));
        if self.succession.as_deref().is_some_and(changing) { return None; }
        if !roster.members().iter().all(|member| address_of(&self.map, member).is_some()) { return None; }
        self.links.iter().any(|link| {
            let on_route = (link.direct && !link.ended) || self.control.room_routing()
                && self.participant.as_deref().and_then(|party| party.carrying(&link.member)).is_some();
            // Ruling 1250 Goal A: a link to the creator exists only with creator links; it
            // splits the broadcast like any other.
            on_route && roster.members().contains(&link.member)
        }).then_some(roster)
    }

    /// Ruling 1002 C1: this guest's own game broadcast as one addressed copy per other member
    /// of the roster, each by exactly one route: sealed on the pair's stream lane straight to a
    /// member whose pair is direct, otherwise through the host as an ordinary room packet (the
    /// creator's own copy too). Never through a participant relay. A copy is the broadcast
    /// with the member's room address and the flag cleared. None leaves the broadcast to the
    /// host as it is, once (`copies`). Otherwise whether the host's queue took every hub copy;
    /// a stream copy the socket did not take is lost like a lost datagram.
    ///
    /// Ruling 1005 B: decided before the first copy is sealed or queued, so a frame is never
    /// half split: it is split only while the host's queue, with a hub copy for every other
    /// member added (the most the frame can take: a held pair's copy goes through the host
    /// too), stays within half of its budget (`room`). Otherwise it is the one broadcast. A
    /// hub copy the queue refuses ends the visit, as the broadcast it replaces would.
    #[inline(never)]
    fn stream(&mut self, wire: &[u8], now: u64, room: &dyn Fn(usize, usize) -> bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<bool> {
        let split = self.copies(wire.len()).filter(|roster| room(roster.members().len().saturating_sub(1), wire.len()));
        let Some(roster) = split else {
            bump(&mut self.stream.counts.single);
            for link in &mut self.links { bump(&mut link.stream.counts.single); }
            return None;
        };
        #[cfg(feature = "test-block-direct")]
        let peer = self.blocked;
        let me = self.member();
        // Ruling 1006 A2: a volunteer carries only outside a hand-over and a leave (the fence).
        let fenced = self.handing_over() || self.leaving;
        let Self { links, map, frame, packet, stream, participant: party, control, .. } = self;
        let room_routing = control.room_routing();
        for member in roster.members().iter().filter(|member| **member != me) {
            // `copies` checked the map and the packet; neither fails here.
            let (Some(address), Some(copy)) = (address_of(map, member), packet.get_mut(..wire.len())) else { return Some(false) };
            copy.copy_from_slice(wire);
            if !RoomAddressing::readdress(copy, address, false) { return Some(false); }
            let Some(index) = links.iter().position(|link| link.member == *member) else {
                if !send(Path::Room, copy) { return Some(false); }
                bump(&mut stream.counts.hub);
                continue;
            };
            if room_routing && !fenced
                && Self::via_room_stream((links, index), party.as_deref_mut(), (&roster, control), copy, now, &mut frame[..], send)
            { continue; }
            let link = &mut links[index];
            if link.direct && !link.ended {
                if let Some((to, n)) = link.session.seal_stream(copy, &mut frame[..], now) {
                    bump(&mut link.stream.counts.sent);
                    // Test seats only: the dropped pair's copy is lost like a dropped datagram.
                    #[cfg(feature = "test-block-direct")]
                    if link.blocked(peer) { continue; }
                    if link.send_direct(to, &frame[..n], send) && room_routing {
                        link.session.note_route_stream_dispatch(&frame[..n], now);
                    }
                    continue;
                }
            }
            // Ruling 1006 A2: otherwise the pair's existing proved volunteer route.
            if !fenced && party.as_deref_mut().is_some_and(|party| Self::via_stream(party, &roster, links, member, copy, now, send)) { continue; }
            if !send(Path::Room, copy) { return Some(false); }
            bump(&mut links[index].stream.counts.hub);
        }
        Some(true)
    }

    /// The automatic room route already chosen for a pair. A successful seal owns this
    /// datagram, including when sending it loses the copy. A failed seal leaves the
    /// caller's fallback available.
    fn via_room_stream(
        (links, index): (&mut [Link], usize),
        party: Option<&mut Participant>,
        (roster, control): (&Roster, &MemberControl),
        copy: &[u8],
        now: u64,
        frame: &mut [u8],
        send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool,
    ) -> bool {
        let link = &mut links[index];
        let member = link.member;
        let carried = link.chair_stream.as_deref_mut()
            .filter(|chair| !chair.stalled(now))
            .and_then(|chair| chair.seal(&mut link.session, control, copy, now, frame));
        if let Some(n) = carried {
            bump(&mut link.stream.counts.sent);
            bump(&mut link.stream.counts.via_sent);
            send(Path::Hub(&member), &frame[..n]);
            return true;
        }
        party.is_some_and(|party| {
            party.carrying(&member).and_then(|slot| party.carrier(slot)).is_some_and(|carrier| carrier.room_route())
                && Self::via_stream(party, roster, links, &member, copy, now, send)
        })
    }

    /// Ruling 1006 A2 / C1: a gameplay copy for `member` through the pair's existing
    /// participant-relay route, sealed on its stream lane and wrapped as class Stream. Whether
    /// the core sealed it: then that is the copy's one route (a socket that does not take it
    /// loses it). Not when the route is not proved and carrying, the core holds it, or this
    /// end's allowance is spent: the copy then goes by the hub.
    fn via_stream(party: &mut Participant, roster: &Roster, links: &mut [Link], member: &Id, copy: &[u8], now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        let consent = party.consent();
        let Some(carrier) = party.carrying(member).and_then(|slot| party.carrier(slot)) else { return false };
        if carrier.room_route_failed(now) { return false; }
        let Some((far, relay)) = carrier.route().filter(|(far, _)| far == member) else { return false };
        let Some((pair, leg)) = ends(links, &far, &relay) else { return false };
        let Some((to, wire)) = carrier.seal_stream((&mut pair.session, &mut leg.session), (roster, consent), copy, now) else { return false };
        // A copy by the volunteer is a stream copy sent, as in Eden's line: counted in both.
        bump(&mut pair.stream.counts.sent);
        bump(&mut pair.stream.counts.via_sent);
        if leg.permits(to, false) { send(Path::Via(to), wire); }
        true
    }

    /// Ruling 1007 6(c): the stream feedback for frames that came by a volunteer goes back by
    /// it, after the pass's sends (the core spaces it and sends the hold's probes).
    fn via_stream_ack(party: &mut Participant, roster: Option<Roster>, links: &mut [Link], now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        let (consent, Some(roster)) = (party.consent(), roster) else { return };
        for slot in participant::current_slots() {
            let Some(carrier) = party.carrier(slot) else { continue };
            let Some((far, relay)) = carrier.route() else { continue };
            let Some((pair, leg)) = ends(links, &far, &relay) else { continue };
            pair.stream.counts.via_budget = u32::try_from(carrier.stream_budget_dropped()).unwrap_or(u32::MAX);
            let Some((to, wire)) = carrier.stream_ack((&mut pair.session, &mut leg.session), (&roster, consent), now) else { continue };
            bump(&mut pair.stream.counts.acks);
            if leg.permits(to, false) { send(Path::Via(to), wire); }
        }
    }

    /// A room packet for the link at `index`, on the host path: sealed once and kept by the
    /// pair until acknowledged, then through the relay when the pair holds a proved route
    /// (step S4). None leaves the packet to the host path as before.
    #[inline(never)]
    fn via(party: Option<&mut Participant>, roster: Option<&Roster>, links: &mut [Link], index: usize, wire: &[u8], now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<bool> {
        let (party, roster) = (party?, roster?);
        let slot = party.carrying(&links[index].member)?;
        let carrier = party.carrier(slot)?;
        if carrier.room_route_failed(now) {
            let pair = &mut links[index];
            relay_lost(party, slot, Some(pair), "failed", send);
            return if pair.session.next_relay().is_none() { None } else { Some(false) };
        }
        let (far, relay) = carrier.route()?;
        let Some((pair, leg)) = ends(links, &far, &relay) else {
            relay_lost(party, slot, links.get_mut(index), "lost", send);
            return None;
        };
        if pair.session.stage_relay_data(wire).is_none() {
            // The next hub packet is not retained. Put the entire missing prefix
            // onto that same ordered channel before it can overtake a lost copy.
            if party.carrier(slot)?.waiting.take().is_some() { pair.session.relay_lost(); }
            return if pair.flush(send) { None } else { Some(false) };
        }
        relay_flush(party, slot, roster, (pair, leg), now, send);
        Some(true)
    }

    /// Once per worker pass, after the pass's datagrams: routes are probed, received
    /// packets are acknowledged, and a link whose oldest direct packet waited too long
    /// goes back to the host.
    pub(crate) fn tick(&mut self, now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        self.early.expire(now);
        self.flush_control(true, send);
        // Stop carrying before this pass's feedback; the exact release can wait on control order.
        if let Some(party) = self.participant.as_deref_mut() {
            let before = party.nonces();
            for slot in participant::current_slots() {
                let far = party.carrier(slot).filter(|carrier| carrier.room_route_failed(now))
                    .and_then(|carrier| carrier.route()).map(|(far, _)| far);
                if let Some(far) = far {
                    let pair = self.links.iter_mut().find(|link| link.member == far);
                    relay_lost(party, slot, pair, "failed", send);
                }
                // Ruling 1250 Goal B: a drained route ends at its deadline. Nothing it held is
                // owed: the return already gave its data and acknowledgement back.
                if party.carrier(slot).is_some_and(|carrier| carrier.drained(now)) {
                    if let Some(carrier) = party.carrier(slot) { carrier.invalidate(); }
                }
            }
            if party.nonces() != before { self.watch(); }
        }
        let quiet = self.recovery_held(now);
        #[cfg(feature = "test-block-direct")]
        let peer = self.blocked;
        let roster = self.roster;
        let Self { links, frame, participant: party, control, outbox, succession, .. } = self;
        let room_routing = control.room_routing();
        for link in links.iter_mut() {
            let mut hold = |member: &Id, ack: &[u8]| Self::hold_ack(party.as_deref_mut(), member, ack);
            #[cfg(feature = "test-block-direct")]
            let head = link.turn_head(now, (quiet, room_routing), peer, &mut frame[..], &mut hold, send);
            #[cfg(not(feature = "test-block-direct"))]
            let head = link.turn_head(now, (quiet, room_routing), &mut frame[..], &mut hold, send);
            if !head { return; }
            if let Some(until) = link.chair_drain {
                // Ruling 1250 Goal B: no feedback, no release while it drains; gone after.
                if now >= until { (link.chair_stream, link.chair_drain) = (None, None); }
            } else if let Some(chair) = link.chair_stream.as_deref_mut() {
                if chair.stalled(now) || !link.direct || link.ended {
                    if outbox.is_empty() {
                        if let Some(n) = chair.seal_release(control, now, &mut frame[..]) {
                            if !send(Path::Host, &frame[..n]) { outbox.push_back(frame[..n].into()); }
                            let why = if chair.stalled(now) { "stalled" } else { "direct_lost" };
                            if let Some(party) = party.as_deref_mut() { party.note(participant::RouteNote::Ended(why)); }
                            link.chair_stream = None;
                        }
                    }
                } else if let Some(n) = chair.seal(&mut link.session, control, &[], now, &mut frame[..]) {
                    send(Path::Hub(&link.member), &frame[..n]);
                }
            }
            let draining = succession.as_deref().and_then(|s| s.stage.as_deref()).is_some_and(|stage| stage.draining(&link.member));
            if !link.turn_tail(now, draining, &mut frame[..], send) { return; }
        }
        // Ruling 1007 6(c): feedback for what a volunteer carried, by that volunteer.
        if let Some(party) = party.as_deref_mut() { Self::via_stream_ack(party, roster, links, now, send); }
    }

    /// After the pass's datagrams, acknowledgements and hand-over work, before recovery: the
    /// participant relay's turn: the consent intent due (step S3), then carrying and
    /// forwarding (steps S4/S5). Nothing while this guest has no participant.
    pub(crate) fn participate(&mut self, now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        // EDAE 8 starts the joint vote before a Succession exists. Its vote can
        // already have left the outbox while the certificate is still outstanding.
        let voting = self.joint.as_deref().is_some_and(|joint| now.saturating_sub(joint.since) <= HAND_OVER_MS);
        let handing_over = self.handing_over();
        let Self { participant, control, frame, roster, leaving, outbox, relay_on, links, .. } = self;
        let Some(party) = participant.as_deref_mut() else { return };
        // Nothing about consent while this guest leaves or its creator hands the room over
        // (from the attempt's start, through a follow, until this guest's note reached the new
        // host: step S8c moves consent onto that host's control there, never before; a kept
        // room's retired creator is never told again). An older sealed frame goes first.
        let fence = consent::Fence { held: *leaving || voting || handing_over, queued: !outbox.is_empty() };
        party.member.turn(control, roster.map(|roster| roster.generation()), *relay_on, fence, &mut frame[..], send);
        // The route report the core says is due (step S6): only the core's frozen leg RTT of
        // each pair, nothing measured here. Nothing in an all-Off room.
        if let Some(roster) = roster.as_ref() {
            let snapshot = party.member.consent();
            // Ruling 1366 (A): the spare a report carries is the forwarder's measured headroom.
            let spare = party.report_spare(control, u16::MAX, now);
            let reported = if control.room_routing() {
                let mut legs = links.iter().map(|link| (link.member, link.session.relay_stream_sample(now)));
                allocate::room_report(control, roster, snapshot, &mut legs, &mut party.member, spare, fence, now, &mut frame[..])
            } else {
                let mut legs = links.iter().map(|link| (link.member, link.session.relay_leg_rtt_ms()));
                allocate::report(control, roster, snapshot, &mut legs, (*relay_on, spare), fence, now, &mut frame[..])
            };
            if let Some(n) = reported {
                // The core marks the measurement reported at seal time. Keep
                // exactly this head on backpressure; unchanged rows never reseal.
                if !send(Path::Host, &frame[..n]) { outbox.push_back(frame[..n].into()); }
            }
        }
        let before = party.nonces();
        // Step S7: a route whose pair is direct both ways again, or whose leg to the relay
        // was lost, is released to the coordinator first, then dropped here.
        for slot in 0..NONCES { Self::release(party, slot, control, links, fence.held, outbox, now, &mut frame[..], send); }
        if let Some(roster) = roster.as_ref() {
            for slot in 0..NONCES { Self::relay_turn(party, slot, roster, links, now, send); }
        }
        party.turn(now, send);
        // Endpoint work only (step S4); what this guest forwards for others waits for
        // `forward_transit` after the gameplay drain (step S5).
        // A route the turn dropped (leg lost, path invalid) takes its nonce out of the inbox.
        if party.nonces() != before { self.watch(); }
        self.via_turn(now, send);
    }

    /// Step S8a, once per pass after the relay turns: a hand-over this guest could not stage
    /// at its Prepare because a leg's pair had given its direct route up is staged once that
    /// pair's standby relay path has proved (`restage`); then the stage's frames for such a
    /// leg and its pair's drain go on that path as bare Control frames, one per leg at the
    /// pair's own route-probe cadence: the relay keeps the standby's envelopes in the same
    /// queue as the route that carries gameplay, so nothing goes there every pass.
    #[inline(never)]
    fn via_turn(&mut self, now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        let Some(s) = self.succession.as_deref() else { return };
        if s.settled || s.retired || now.saturating_sub(s.since) > HAND_OVER_MS { return; }
        self.restage(now);
        let open = self.succession.as_deref().and_then(|s| s.stage.as_deref());
        let Some(stage) = open.filter(|stage| stage.has_via()) else { return };
        // Nothing before a leg's turn on its path is due: the stage starts (and its drain holds
        // the pair's new data) on that turn, not on the pass the path proved.
        if !stage.via_peers().any(|peer| self.links.iter().any(|link| link.member == *peer && now >= link.probe_at)) { return; }
        // Seals what is due; the standby host, where there is one, takes its own frames.
        self.carry(&mut |_, _| false);
        let Self { links, succession, participant, roster, .. } = self;
        let (Some(party), Some(roster)) = (participant.as_deref_mut(), roster.as_ref()) else { return };
        let Some(stage) = succession.as_deref_mut().and_then(|s| s.stage.as_deref_mut()) else { return };
        let consent = party.consent();
        let peers: Vec<Id> = stage.via_peers().copied().collect();
        let mut bare = [0u8; retain::CARRIED];
        for peer in peers {
            let Some(carrier) = party.carrier(1) else { return };
            let Some((far, relay)) = carrier.route().filter(|(far, _)| *far == peer) else { continue };
            if !carrier.proved() { continue; }
            let Some((pair, leg)) = ends(links, &far, &relay) else { continue };
            if now < pair.probe_at { continue; }
            let Some(n) = stage.via_next(&peer, &mut bare) else { continue };
            let ends = participant::Ends { pair: &pair.session, leg: &mut leg.session, roster, consent };
            // The core checks the path on every frame: proved, the snapshot still allowing
            // the relay, both legs live. One it refuses stays sealed for the next turn.
            // Spend the turn even under backpressure. Only acceptance consumes the inner frame.
            pair.probe_at = now + PROBE_EVERY_MS;
            let Some((to, wire)) = carrier.queue(ends, FrameClass::Control, &bare[..n]) else { continue };
            if !leg.permits(to, false) || !send(Path::Via(to), wire) { continue; }
            stage.via_sent(links, &peer);
        }
    }

    /// Step S8a: the stage `staged` could not make at the Prepare (a leg's pair had no direct
    /// route), tried once more when a standby relay path of this guest has proved. Only
    /// before the Retire, and only over the inventory the Prepare already allowed.
    #[inline(never)]
    fn restage(&mut self, now: u64) {
        let own = self.member();
        let Self { links, succession, participant, roster, state, witness, .. } = self;
        let (Some(s), Some(party), Some(roster), Some(state)) = (succession.as_deref_mut(), participant.as_deref(), roster.as_ref(), state.as_deref()) else { return };
        if s.settled || s.retired || s.restaged || s.stage.is_some() { return; }
        let Some(plan) = s.plan.as_deref() else { return };
        if plan.survivors.voters().count() < 2 || !witness.bounded() { return; }
        if plan.survivors.voters().any(|v| v.member != own && !links.iter().any(|l| l.member == v.member)) { return; }
        if !links.iter().any(|link| party.standby_path(&link.member).is_some()) { return; }
        s.restaged = true;
        let creator = roster.coordinator();
        s.stage = staged(&**witness, state, plan, own, &creator, links, Some((party, roster, now)));
    }

    /// Step S7: the release of the route in `slot` (EDMI 16) when its pair no longer needs it:
    /// the pair is direct both ways again (recovery proved it and both ends cut over, so the
    /// direct path already carries: make before break), or this end's leg to the relay is
    /// gone. Sealed only on an empty outbox, so the coordinator reads it in order; a frame
    /// the host's queue does not take stays at the head of the outbox, sealed once, never
    /// sealed again. The route is then dropped here; the coordinator tells the other two.
    /// Whether one was sealed.
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn release(party: &mut Participant, slot: usize, control: &mut MemberControl, links: &mut [Link], held: bool, outbox: &mut VecDeque<Box<[u8]>>, now: u64, scratch: &mut [u8], send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> bool {
        if held || !outbox.is_empty() { return false; }
        if let Some(carrier) = party.withdrawn(slot) {
            let Some(n) = carrier.seal_release(control, now, scratch) else { return false };
            if !send(Path::Host, &scratch[..n]) { outbox.push_back(scratch[..n].into()); }
            carrier.invalidate();
            party.released = party.released.saturating_add(1);
            return true;
        }
        let Some((far, relay)) = party.carrier(slot).and_then(|carrier| carrier.route()) else { return false };
        // Without the pair's link (its member left) the roster drops the route.
        let Some(direct) = links.iter().find(|link| link.member == far).map(|pair| !pair.ended && pair.direct && pair.inbound) else { return false };
        // The same leg check as the route's own turn.
        let leg = links.iter_mut().find(|link| link.member == relay).is_some_and(|leg| leg.session.relay_leg().is_some());
        let Some(carrier) = party.carrier(slot) else { return false };
        if leg && (!direct || carrier.room_route()) {
            return false;
        }
        let Some(n) = carrier.seal_release(control, now, scratch) else { return false };
        if !send(Path::Host, &scratch[..n]) { outbox.push_back(scratch[..n].into()); }
        released_route(party, slot, links.iter_mut().find(|link| link.member == far), send);
        true
    }

    /// One relay route's part of the pass (step S4): while unproved, its path proof when
    /// one is due; once proved, the pair's frames for the host path and the acknowledgement
    /// held for it, through the relay. A lost leg, or frames the relay left unacknowledged
    /// for as long as a direct route gets, puts them on the host path in this same pass.
    #[inline(never)]
    fn relay_turn(party: &mut Participant, slot: usize, roster: &Roster, links: &mut [Link], now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        let consent = party.consent();
        let Some((far, relay)) = party.carrier(slot).and_then(|carrier| carrier.route()) else { return };
        let Some((pair, leg)) = ends(links, &far, &relay) else {
            let pair = links.iter_mut().find(|link| link.member == far);
            return relay_lost(party, slot, pair, "left", send);
        };
        if leg.session.relay_leg().is_none() { return relay_lost(party, slot, Some(pair), "leg", send); }
        let Some(carrier) = party.carrier(slot) else { return };
        // Ruling 1250 Goal B: a route that drains only receives.
        if carrier.draining() { return; }
        if !carrier.proved() {
            // A standby path (slot 1, step S8a) proves beside a route that carries: the relay
            // holds both grants' envelopes in one queue, so a proof every pass from both ends
            // (and the answers to each) fills it and the carrying route's gameplay finds no
            // room. Its proof keeps the pair's own route-probe cadence instead.
            if slot == STANDBY && now < pair.probe_at { return; }
            let ends = participant::Ends { pair: &pair.session, leg: &mut leg.session, roster, consent };
            if let Some((to, wire)) = carrier.prove(ends, now) {
                if leg.permits(to, false) { send(Path::Via(to), wire); }
                if slot == STANDBY { pair.probe_at = now + PROBE_EVERY_MS; }
            }
            return;
        }
        // A proved standby is for shadow traffic, never a second copy of
        // the active pair's delivery machinery.
        if slot == STANDBY { return; }
        if !pair.on_host() || !pair.session.awaiting_delivery() {
            // Frames handed to the relay and not yet acknowledged stay the pair's oldest: a
            // pair that leaves the host path with them must resend them on its next fallback,
            // before anything newer, so they are no longer counted as handed on.
            if carrier.waiting.take().is_some() { pair.session.relay_lost(); }
        } else if let Some((since, prefix)) = carrier.waiting {
            // Only a newly authenticated contiguous prefix resets the wait.
            if pair.delivered > prefix {
                carrier.waiting = Some((now, pair.delivered));
            } else if now.saturating_sub(since) >= ACK_WAIT_MS {
                carrier.waiting = None;
                pair.session.relay_lost();
                if !pair.flush(send) { return; }
            }
        }
        relay_flush(party, slot, roster, (pair, leg), now, send);
    }

    /// A sealed acknowledgement for `member` on the host path, held for the relay's turn
    /// when the pair holds a proved route. Whether it was held.
    fn hold_ack(party: Option<&mut Participant>, member: &Id, frame: &[u8]) -> bool {
        let Some(party) = party else { return false };
        party.carrying(member).and_then(|slot| party.carrier(slot)).is_some_and(|carrier| carrier.hold_ack(frame))
    }

    /// An envelope under one of this guest's route nonces (step S4): a path proof (its
    /// answer goes back through the relay), or a pair frame the pair opens as one from the
    /// host. The length of the room packet it carried, in `packet`. Envelopes under no
    /// route of this guest are the forwarder's (step S5).
    #[allow(clippy::too_many_arguments)]
    #[inline(never)]
    fn relay_in(party: &mut Participant, roster: Option<&Roster>, links: &mut [Link], (from, datagram): (SocketAddrV4, &[u8]), (frame, packet): (&mut [u8], &mut [u8]), (mail, succession, declined): Inbound<'_>, (own, now): (Option<Ipv4Addr>, u64), send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) -> Option<usize> {
        let slot = party.addressed(datagram)?;
        let consent = party.consent();
        let carrier = party.carrier(slot)?;
        let (far, relay) = carrier.route()?;
        let (roster, (pair, leg)) = (roster?, ends(links, &far, &relay)?);
        // Ruling 1006 B3: gameplay through the volunteer, only on the current grant (never an
        // unpromoted standby); handed on like a stream copy that came straight. Its receipt is
        // no direct evidence (the core's rule).
        if datagram.get(6) == Some(&(FrameClass::Stream as u8)) {
            if slot == STANDBY {
                carrier.rejected = carrier.rejected.saturating_add(1);
                return None;
            }
            let n = carrier.open_stream((&mut pair.session, &mut leg.session), (roster, consent), (from, datagram, now), (&mut frame[..], &mut packet[..]))?;
            let n = pair.streamed(&frame[..], packet, n, own)?;
            bump(&mut pair.stream.counts.via_received);
            return Some(n);
        }
        let ends = participant::Ends { pair: &pair.session, leg: &mut leg.session, roster, consent };
        let opened = carrier.open(ends, now, from, datagram, frame)?;
        // Step S8a: what the standby path opened is a hand-over's bare shadow or drain frame,
        // authenticated by the core on the proved path, for this guest's stage only. Never ordinary pair
        // traffic: one the stage does not take is rejected, as by the guard below.
        if let (Opened::Frame(n), true) = (&opened, slot == STANDBY) {
            if !staged_heard(links, succession, declined, &far, &frame[..*n], true) { carrier.rejected = carrier.rejected.saturating_add(1); }
            return None;
        }
        match opened {
            Opened::Reply(to, n) => {
                if let Some(reply) = carrier.reply(n).filter(|_| leg.permits(to, false)) { send(Path::Via(to), reply); }
                None
            }
            Opened::Proof => None,
            // A standby envelope must never be treated as ordinary pair traffic,
            // even when its sender labelled the inner datagram as control.
            Opened::Frame(_) if slot == STANDBY => {
                carrier.rejected = carrier.rejected.saturating_add(1);
                None
            }
            Opened::Frame(n) => {
                let Some(opened) = pair.session.open(Transport::Hub, &frame[..n], packet) else {
                    carrier.rejected = carrier.rejected.saturating_add(1);
                    return None;
                };
                if let PairPacket::Authority(n) = &opened {
                    if mail.len() < MAIL { mail.push_back((pair.member, packet[..*n].into())); }
                    return None;
                }
                if matches!(opened, PairPacket::Data(_)) { pair.trace.received(&frame[..n]); }
                pair.opened(Some(&mut *party), opened, packet, own, now, frame, send)
            }
        }
    }

    /// Defer even outer authentication of source-only traffic until after
    /// the local player's gameplay, ACKs and hand-over work.
    fn read_transit(&mut self, now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        let Some(party) = self.participant.as_deref_mut() else { return };
        if party.forwarding().is_none() { return; }
        // A proof may have moved one leg since the last spare pass. Invalidate
        // queued transit before the core sees even the unchanged leg's frames.
        Self::watch_forwarded(&self.inbox, &self.links, Some(party));
        let mut legs = LinkLegs { links: &mut self.links, roster: self.roster };
        while let Some((from, datagram)) = self.inbox.transit() {
            let accepted = if datagram.get(6) == Some(&(FrameClass::Stream as u8)) {
                party.forward_stream(&mut legs, from, &datagram, now, send)
            } else {
                party.forward(&mut legs, from, &datagram)
            };
            if !accepted { self.inbox.missed(); }
        }
        if party.forwarding().is_none() { self.inbox.relay_from([None; FORWARD_SLOTS]); }
    }

    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn forward_transit(&mut self, now: u64, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        if self.leaving { return; }
        self.read_transit(now, send);
        let Some(party) = self.participant.as_deref_mut() else { return };
        if party.forwarding().is_none() { return; }
        party.relay_turn(&mut LinkLegs { links: &mut self.links, roster: self.roster }, now, send);
        // Dispatch itself can revoke a stale grant. Keep the remaining slot.
        Self::watch_forwarded(&self.inbox, &self.links, Some(party));
    }

    /// Update the guest's local forwarding state and the envelopes its inbox accepts.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn set_relay(&mut self, on: bool) {
        let member = self.member();
        if let Some(party) = self.participant.as_deref_mut() {
            party.set_relay(member, on);
            self.watch();
        }
    }

    /// How many players this guest routes for, as shown on its room status line.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn relaying(&self) -> u8 { self.participant.as_deref().map_or(0, Participant::relaying) }

    /// Relay grants this guest let go so far (step S7): released by it, or told released.
    pub(crate) fn released(&self) -> u32 { self.participant.as_deref().map_or(0, |party| party.released) }

    /// R1263 C2: the oldest note of a route over a member that started or ended.
    #[cfg_attr(not(any(test, target_os = "switch")), allow(dead_code))]
    pub(crate) fn take_route_note(&mut self) -> Option<participant::RouteNote> { self.participant.as_deref_mut()?.take_note() }

    /// Set the in-room forwarding offer. Off withdraws the offer and ends forwarding.
    #[cfg_attr(not(target_os = "switch"), allow(dead_code))]
    pub(crate) fn relay_consent(&mut self, on: bool) {
        if std::mem::replace(&mut self.relay_on, on) != on {
            allocate::discard_report(&mut self.outbox);
            self.set_relay(on);
        }
    }

    /// No recovery while a hand-over is under way, its frozen window and drain included,
    /// or once this guest said it leaves.
    fn recovery_held(&self, now: u64) -> bool {
        // A joint vote starts before begin(), and its queue may already be empty.
        // Bound an abandoned vote exactly as for participant consent. A follower
        // also waits until it has handed back its note on the replacement control.
        self.leaving || self.pending() || self.succession.as_deref().is_some_and(|s| s.owed)
            || self.joint.as_deref().is_some_and(|joint| now.saturating_sub(joint.since) <= HAND_OVER_MS)
    }

    /// Last in the worker pass, after the room's packets, their acknowledgements and the
    /// hand-over's own work: each link on the host path may send one recovery probe when
    /// the adapter's schedule and the room's recovery slots allow it (Ruling 747). A probe
    /// the socket does not take is not sent again: the adapter counted its slot. A route
    /// proved again is offered to the member over the host.
    pub(crate) fn recover(&mut self, now: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool, send: &mut dyn FnMut(Path<'_>, &[u8]) -> bool) {
        // R846: a hand-over holds recovery, never the checks of its own collection.
        self.check_reach(now, send);
        if self.recovery_held(now) || !self.outbox.is_empty() { return; }
        let own = self.own();
        #[cfg(feature = "test-block-direct")]
        let peer = self.blocked;
        let Self { links, frame, packet, recovery, .. } = self;
        let mut fill = |bytes: &mut [u8]| -> std::io::Result<()> { if entropy(bytes) { Ok(()) } else { Err(std::io::ErrorKind::Other.into()) } };
        for link in links.iter_mut().filter(|link| link.ended) {
            // Test seats only: no recovery probe to the dropped pair.
            #[cfg(feature = "test-block-direct")]
            if link.blocked(peer) { continue; }
            // The adapter owns the last endpoint that completed cutover. A link that never
            // proved a route has none: its openings go to the introduction's candidate, as its
            // first flight did (Ruling 835).
            let candidate = match link.route {
                Some(route) if link.permits(route, true) => None,
                _ => link.candidates[0],
            };
            if let Some(probe) = link.session.poll_direct_recovery(recovery, candidate, now, &mut fill) {
                if link.permits(probe.peer, true) {
                    link.proof_flight(probe.peer, probe.packet[5]);
                    link.send_direct(probe.peer, &probe.packet[..], send);
                }
            }
            link.reoffer(&mut packet[..], own, now, &mut frame[..], send);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use eden_mainline_adapter::secure::{authority_control::PLANNED_INSTALLED, migration::{MemberRoute, VerifiedRoute}, shadow_control::ShadowPhase, Guest, Host, RoomCode, SeatId, SecureRendezvous, Workspace};
    use eden_mainline_adapter::{DatagramSocket, Rendezvous};
    use std::io;

    /// The host's own room address.
    const HOST: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);

    enum Wire {
        Hub(Id, Vec<u8>),
        Direct(SocketAddrV4, Vec<u8>),
        Host(Vec<u8>),
        /// A room packet for the host to route (Ruling 1002 copies).
        Room(Vec<u8>),
    }

    fn wire_of(path: Path<'_>, frame: &[u8]) -> Wire {
        match path {
            Path::Hub(to) => Wire::Hub(*to, frame.to_vec()),
            // A relay envelope is a datagram to an address like a direct one.
            Path::Direct(to) | Path::Via(to) => Wire::Direct(to, frame.to_vec()),
            Path::Host => Wire::Host(frame.to_vec()),
            Path::Room => Wire::Room(frame.to_vec()),
        }
    }

    struct Member {
        id: Id,
        /// Where the others reach this member's socket.
        socket: SocketAddrV4,
        /// Its address in the room.
        room: Ipv4Addr,
        pairs: Pairs,
        got: Vec<Vec<u8>>,
    }

    struct Room {
        host: Host,
        hub: Hub,
        /// The adapter's roster generation: one more for every seat it committed and for
        /// every committed seat it released.
        generation: u64,
        seats: Vec<u64>,
        members: Vec<Member>,
        seed: u32,
        now: u64,
        /// The members' candidate addresses reach each other.
        reach: bool,
        /// Direct datagrams still to lose.
        lose: usize,
        /// Which of the direct datagrams still to come is lost, whatever it is.
        skip: Option<usize>,
        /// Direct datagrams carried.
        direct: usize,
        /// Frames the host forwarded.
        forwarded: usize,
        /// A member, and how many more messages the host's queue takes for it.
        mute: Option<(Id, usize)>,
        /// The members the host sent away.
        retired: Vec<Id>,
        /// A member that gets no entropy for a link.
        dry: Option<Id>,
        /// The host's queue takes nothing a guest seals for the host itself.
        deaf: bool,
        /// The members whose visit a control frame ended, and why.
        ended: Vec<(Id, &'static str)>,
        /// The creator's channel that the room's last state came over, while it is open:
        /// with it a member is given a real last state where the stand-in driver gave a mark.
        live: Option<Arc<()>>,
        /// A member whose announced control frames are held back, not delivered: for a
        /// frame that arrives late.
        held: Option<(Id, Vec<Vec<u8>>)>,
        /// Observed and socket tuples for each guest in the SH1 network model.
        topology: Option<[(SocketAddrV4, SocketAddrV4, Option<SocketAddrV4>); 2]>,
        /// The recovery probes the members' passes sent: when, and which member.
        recoveries: Vec<(u64, usize)>,
        /// The socket takes no recovery probe.
        refuse_recovery: bool,
        /// Direct datagrams from the first socket to the second are lost (one way each).
        apart: Vec<(SocketAddrV4, SocketAddrV4)>,
        /// Step S8a: the real SecureRendezvous host that admitted and certified the members
        /// (`tests/secure_room.rs`); None in a room of the plain host.
        secure: Option<Box<secure_room::Secure>>,
        /// R846: the on-demand check datagrams the members sent, carried or lost.
        checks: usize,
        /// Ruling 1002: the room packets the host routed to its own game.
        host_got: Vec<Vec<u8>>,
        /// Ruling 1003/1006 operator row: direct datagrams take `lag` ms one way, plus up to
        /// `jitter` ms, and `loss` per mille are lost (0: delivered at once, as before).
        lag: u64,
        jitter: u64,
        loss: u32,
        /// Datagrams on their way: when they land, who sent them, where to.
        late: Vec<(u64, usize, SocketAddrV4, Vec<u8>)>,
        /// The lag's own pseudo-random state.
        dice: u32,
        /// Ruling 1250 Goal A: where the guests' room connections reach the host's socket.
        host_socket: SocketAddrV4,
        /// R1332 5: members' room connections through a carrier's tunnel, with its limits (one tunnel each).
        tunnels: Vec<tunnel_limits::Tunnel>,
        /// co11: direct datagrams to a socket no member or creator holds: who sent them, where to.
        strays: Vec<(SocketAddrV4, SocketAddrV4)>,
        /// Some: what a member sent is kept here and not carried, for a test's own network.
        captured: Option<Vec<(usize, Vec<Wire>)>>,
    }

    /// The host as the sender of what `carry` carries (its own links' frames and datagrams).
    const CREATOR: usize = usize::MAX;

    /// Entropy for a test's recovery probes: never the same bytes twice in a thread.
    fn noise(bytes: &mut [u8]) -> bool {
        thread_local!(static SEED: std::cell::Cell<u32> = const { std::cell::Cell::new(77_000) });
        SEED.with(|seed| {
            let mut next = seed.get();
            fill(&mut next, bytes);
            seed.set(next);
        });
        true
    }

    fn fill(seed: &mut u32, bytes: &mut [u8]) {
        *seed += 1;
        let mut state = *seed ^ 0x9e37_79b9;
        for byte in bytes {
            state = state.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            *byte = (state >> 24) as u8 | 1;
        }
    }

    impl Room {
        /// A hosted room with `guests` members that proved the code and joined.
        fn of(guests: u8) -> Self { Self::seated(4, guests) }

        /// A hosted room of `capacity` seats (the creator included) with `guests` members.
        fn seated(capacity: u8, guests: u8) -> Self {
            let mut seed = 0u32;
            let mut crypto = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) };
            let host = Host::with_capacity(0, &mut crypto, capacity).unwrap();
            let mut room = Self {
                host, hub: Hub::new(), generation: 0, seats: Vec::new(), members: Vec::new(), seed: 1_000, now: 1_000,
                reach: true, lose: 0, skip: None, direct: 0, forwarded: 0, mute: None, retired: Vec::new(), dry: None, deaf: false, ended: Vec::new(), live: None, held: None,
                topology: None, tunnels: Vec::new(), recoveries: Vec::new(), refuse_recovery: false, apart: Vec::new(), secure: None, checks: 0, host_got: Vec::new(), lag: 0, jitter: 0, loss: 0, late: Vec::new(), dice: 0x2545_f491,
                host_socket: SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 200), 4_000), strays: Vec::new(), captured: None,
            };
            for number in 1..=guests { room.join(number); }
            assert!(room.members.iter().all(|member| member.pairs.capacity() == capacity));
            room
        }

        /// One more guest proves the code, joins, and the host announces the change.
        fn join(&mut self, number: u8) -> Announced { self.join_with_voter(number, None) }

        fn join_with_voter(&mut self, number: u8, seed_for_vote: Option<[u8; 32]>) -> Announced {
            let mut seed = self.seed;
            let mut crypto = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) };
            let mut workspace = Workspace::allocate().unwrap();
            let invite = workspace.derive(&RoomCode::parse([b'2'; 8]).unwrap(), 24).unwrap();
            let host_route = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 1);
            let peer = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, number), 2);
            let mut guest = Guest::new(host_route, &invite, 0, &mut crypto).unwrap();
            let hello = *guest.outbound(0).unwrap();
            let challenge = self.host.receive(peer, &hello, &invite, 0, &mut crypto).unwrap().unwrap();
            guest.receive(host_route, &challenge, &invite, 0, &mut crypto).unwrap();
            let share = *guest.outbound(0).unwrap();
            let host_share = self.host.receive(peer, &share, &invite, 0, &mut crypto).unwrap().unwrap();
            guest.receive(host_route, &host_share, &invite, 0, &mut crypto).unwrap();
            let proof = *guest.outbound(0).unwrap();
            guest.note_sent();
            let reply = self.host.receive(peer, &proof, &invite, 0, &mut crypto).unwrap().unwrap();
            let (seat, _) = self.host.take_confirmed_seat(peer, &reply).unwrap();
            let grant = *self.host.control_reply(peer, &reply).unwrap();
            guest.receive(host_route, &reply, &invite, 0, &mut crypto).unwrap();
            guest.receive(host_route, &grant, &invite, 0, &mut crypto).unwrap();
            let mut admitted = guest.take_admitted().unwrap();
            let attach = admitted.attach_proof(&[3; 16], b"join").unwrap();
            assert!(self.host.verify_attach(seat, peer, 0, &[3; 16], b"join", &attach));
            assert!(self.host.commit_seat(seat, 0));
            self.seed = seed;
            self.generation += 1;
            self.hub.committed(seat.get());
            let socket = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, number), 4000 + u16::from(number));
            let (observed, socket, local) = self.topology.map_or((socket, socket, None), |tuples| tuples[usize::from(number - 1)]);
            let address = Ipv4Addr::new(10, 0, 0, 1 + number);
            let id = self.hub.seated_with_report(seat.get(), observed, address, self.host.take_seat_control(seat, 0).unwrap(), local).unwrap();
            self.seats.push(seat.get());
            let mut pairs = Pairs::new(admitted.take_member_control().unwrap());
            if let Some(scope) = local.and_then(|_| super::super::local_pair::Interface::new(if number == 1 { sh1_a } else { sh1_b })) {
                pairs.set_local_interface(Some(scope));
            }
            if let Some(seed) = seed_for_vote {
                pairs.elector = Elector::new(pairs.control.grant().room, id, &mut |bytes| { bytes.copy_from_slice(&seed); true });
            }
            self.members.push(Member { id, socket, room: address, pairs, got: Vec::new() });
            self.announce()
        }

        /// The member at `index` leaves, and the host announces the change.
        fn leave(&mut self, index: usize) -> Announced {
            let seat = self.seats.remove(index);
            assert!(self.host.release_seat(SeatId::from_raw(seat).unwrap()));
            self.generation += 1;
            self.hub.released(seat);
            self.members.remove(index);
            self.announce()
        }

        fn announce(&mut self) -> Announced {
            let (mut seed, mut messages, mut mute, mut retired) = (self.seed, Vec::new(), self.mute, Vec::new());
            let mut send = |to: &Id, message: Option<&[u8]>| {
                let taken = match &mut mute {
                    Some((member, left)) if *member == *to => {
                        let taken = *left > 0;
                        *left = left.saturating_sub(1);
                        taken
                    }
                    _ => true,
                };
                match message {
                    Some(message) if taken => { messages.push((*to, message.to_vec())); true }
                    _ => { retired.push(*to); false }
                }
            };
            let done = self.hub.announce(&crate::reliable::Budget::default(), Some(self.generation), HOST, &mut |bytes| { fill(&mut seed, bytes); true }, &mut send);
            // Ruling 1250 Goal A: the creator's own introductions follow on the same pass.
            self.hub.own_introductions(self.now, HOST, &mut |bytes| { fill(&mut seed, bytes); true }, &mut send);
            (self.seed, self.mute) = (seed, mute);
            self.retired.extend(retired);
            for (to, message) in messages {
                assert_eq!(message[0], CONTROL_MESSAGE);
                // R1332 5: room control for a tunneled member waits in its tunnel.
                let Some(message) = self.tunnel_control(to, message) else { continue };
                if let Some((_, held)) = self.held.as_mut().filter(|(member, _)| *member == to) {
                    held.push(message);
                    continue;
                }
                let (now, dry, deaf, member) = (self.now, self.dry == Some(to), self.deaf, self.members.iter_mut().find(|member| member.id == to).unwrap());
                let mut sent = Vec::new();
                let done = member.pairs.control(&message[1..], member.room, now, &mut |bytes| {
                    fill(&mut seed, bytes);
                    !dry
                }, &mut |path, frame| {
                    if deaf && matches!(path, Path::Host) { return false; }
                    sent.push(wire_of(path, frame));
                    true
                });
                if let Err(reason) = done { self.ended.push((to, reason)); }
                let from = self.members.iter().position(|member| member.id == to).unwrap();
                self.deliver(from, sent);
            }
            self.seed = seed;
            done
        }

        /// Carries what `from` sent: frames for the host to forward, and direct datagrams.
        /// The identity and socket of `from` (a member's index, or `CREATOR`).
        fn origin(&self, from: usize) -> (Id, SocketAddrV4) {
            if from == CREATOR { (self.hub.creator.unwrap_or_default(), self.host_socket) } else { (self.members[from].id, self.members[from].socket) }
        }

        /// A direct datagram from `socket` lands on `to`'s socket and is read on its pass:
        /// the receiver and what it sent in answer.
        fn arrive(&mut self, socket: SocketAddrV4, to: SocketAddrV4, frame: &[u8]) -> Option<(usize, Vec<Wire>)> {
            let (now, mut replies) = (self.now, Vec::new());
            if to == self.host_socket {
                let inbox = self.hub.own_inbox()?;
                self.direct += 1;
                assert!(inbox.offer(socket, frame));
                while let Some(got) = self.hub.own_direct(now, &mut noise, &mut |path, frame| { replies.push(wire_of(path, frame)); true }).map(<[u8]>::to_vec) {
                    self.host_got.push(got);
                }
                return Some((CREATOR, replies));
            }
            let index = self.members.iter().position(|member| member.socket == to)?;
            self.direct += 1;
            let member = &mut self.members[index];
            assert!(member.pairs.inbox().offer(socket, frame));
            while let Some(got) = member.pairs.direct(now, &mut noise, &mut |path, frame| { replies.push(wire_of(path, frame)); true }).map(<[u8]>::to_vec) {
                member.got.push(got);
            }
            Some((index, replies))
        }

        fn carry(&mut self, from: usize, sent: Vec<Wire>) -> Vec<(usize, Vec<Wire>)> {
            let (id, socket) = self.origin(from);
            let mut next = Vec::new();
            for sent in sent {
                // R1332 5: what crosses a tunneled member's room connection waits for the tunnel.
                let Some(sent) = self.tunnel_take(from, sent) else { continue };
                let mut replies = Vec::new();
                match sent {
                    Wire::Host(frame) => { self.hub.heard(&id, &frame); }
                    Wire::Room(packet) => self.routed(from, packet),
                    // A member's pair frame for the creator itself: its own end opens it.
                    Wire::Hub(to, frame) if from != CREATOR && self.hub.creator == Some(to) => {
                        self.forwarded += 1;
                        let now = self.now;
                        let got = self.hub.own_relayed(&id, &frame, now, &mut |path, frame| { replies.push(wire_of(path, frame)); true }).map(<[u8]>::to_vec);
                        self.host_got.extend(got);
                        next.push((CREATOR, replies));
                    }
                    Wire::Hub(to, frame) => {
                        self.forwarded += 1;
                        let Some(index) = self.members.iter().position(|member| member.id == to) else { continue };
                        if from == CREATOR {
                            // The creator's own frame: nothing for the server to observe.
                        } else if matches!(wire_view::classify(&frame), Some(wire_view::FrameView::Pair(view)) if view.kind == wire_view::PairKind::Stream) {
                            if !self.hub.forward_chair(&id, &to, &frame, &mut || true) { continue; }
                        } else {
                            self.hub.carried(&id, &to, &frame);
                        }
                        let (now, member) = (self.now, &mut self.members[index]);
                        let body = [&id[..], &frame[..]].concat();
                        let got = member.pairs.relayed(&body, now, &mut |path, frame| { replies.push(wire_of(path, frame)); true }).map(<[u8]>::to_vec);
                        member.got.extend(got);
                        next.push((index, replies));
                    }
                    Wire::Direct(to, frame) => {
                        // The core's check datagram: its probe length and reachability magic.
                        if frame.len() == PROBE_LEN && frame.starts_with(b"EDMP\x03") { self.checks += 1; }
                        let known = to == self.host_socket || self.members.iter().any(|member| member.socket == to);
                        if !known { self.strays.push((socket, to)); }
                        if !known || !self.reach || self.apart.contains(&(socket, to)) { continue; }
                        if let Some(skip) = self.skip {
                            self.skip = skip.checked_sub(1);
                            if skip == 0 { continue; }
                        }
                        if self.lose > 0 && frame.starts_with(b"EDMT") {
                            self.lose -= 1;
                            continue;
                        }
                        if self.lag != 0 {
                            let (roll, wobble) = (self.roll(), self.roll());
                            if roll % 1_000 < self.loss { continue; }
                            let at = self.now + self.lag + u64::from(wobble) % (self.jitter + 1);
                            self.late.push((at, from, to, frame));
                            continue;
                        }
                        next.extend(self.arrive(socket, to, &frame));
                    }
                }
            }
            next
        }

        /// Carries what `from` sent, and everything sent in answer.
        fn deliver(&mut self, from: usize, sent: Vec<Wire>) {
            if let Some(captured) = self.captured.as_mut() { captured.push((from, sent)); return; }
            // In the order sent: the host's channel is an ordered one.
            let mut work = VecDeque::from([(from, sent)]);
            while let Some((from, sent)) = work.pop_front() { work.extend(self.carry(from, sent)); }
        }

        /// One member's worker pass. Whether it had nothing to send.
        fn turn(&mut self, index: usize) -> bool {
            let (now, deaf, member, mut sent) = (self.now, self.deaf, &mut self.members[index], Vec::new());
            member.pairs.tick(now, &mut |path, frame| {
                if deaf && matches!(path, Path::Host) { return false; }
                sent.push(wire_of(path, frame));
                true
            });
            let (refuse, mut probes) = (self.refuse_recovery, 0);
            member.pairs.recover(now, &mut noise, &mut |path, frame| {
                if is_direct_recovery(frame) {
                    probes += 1;
                    if refuse { return false; }
                } else if deaf && matches!(path, Path::Host) {
                    return false;
                }
                sent.push(wire_of(path, frame));
                true
            });
            self.recoveries.extend(std::iter::repeat_n((now, index), probes));
            let quiet = sent.is_empty();
            self.deliver(index, sent);
            quiet
        }

        /// The next pseudo-random number of the lag.
        fn roll(&mut self) -> u32 {
            let mut x = self.dice;
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            self.dice = x;
            x
        }

        /// The datagrams whose time has come land, each read on its receiver's pass as the
        /// socket's gate would keep it; what they cause goes out with the lag again.
        fn land(&mut self) {
            let now = self.now;
            let (due, rest): (Vec<_>, Vec<_>) = std::mem::take(&mut self.late).into_iter().partition(|(at, ..)| *at <= now);
            self.late = rest;
            for (_, from, to, frame) in due {
                let (_, socket) = self.origin(from);
                let Some((index, replies)) = self.arrive(socket, to, &frame) else { continue };
                self.deliver(index, replies);
            }
        }

        /// The host's own worker turn for its creator links (Ruling 1250 Goal A). Whether it
        /// had nothing to send; a hub without creator links has no turn.
        fn host_turn(&mut self) -> bool {
            if self.hub.own.is_none() { return true; }
            let (now, mut sent) = (self.now, Vec::new());
            self.hub.own_tick(now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
            self.hub.own_recover(now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
            let quiet = sent.is_empty();
            self.deliver(CREATOR, sent);
            quiet
        }

        /// Every member's worker pass at this moment. Whether none had anything to send.
        fn pass(&mut self) -> bool {
            self.land();
            self.tunnel_turn();
            let mut quiet = true;
            for index in 0..self.members.len() { quiet &= self.turn(index); }
            quiet &= self.host_turn();
            quiet
        }

        /// Since core 9be3592 (Ruling 1366) a chair route carries probes only until each end has
        /// heard the far end over it; gameplay stays on the path that works until then. The
        /// passes that exchange those probes, before a test's first copy on a new route.
        fn hear_routes(&mut self) {
            for _ in 0..4 {
                self.now += 50;
                self.pass();
            }
        }

        /// Worker passes until nobody has anything left to send.
        fn settle(&mut self) {
            for _ in 0..40 {
                if self.pass() { return; }
                self.now += 1;
            }
            panic!("the room did not settle");
        }

        /// One room packet each way on every pair, then a pass: the game's own traffic, which
        /// keeps each pair's direct evidence inside the core's window (Ruling 835).
        fn chatter(&mut self) {
            for from in 0..self.members.len() {
                for to in (0..self.members.len()).filter(|to| *to != from) {
                    let packet = self.packet(from, to, b"chatter");
                    self.send(from, &packet);
                }
            }
            self.pass();
        }

        /// A room packet from the member at `from` to the member at `to`.
        fn packet(&self, from: usize, to: usize, payload: &[u8]) -> Vec<u8> {
            self.addressed(from, self.members[to].room, payload)
        }

        /// A room packet from the member at `from` to the room address `to`.
        fn addressed(&self, from: usize, to: Ipv4Addr, payload: &[u8]) -> Vec<u8> {
            let route = Route { from: SocketAddrV4::new(self.members[from].room, 30_000), to: SocketAddrV4::new(to, 30_000), broadcast: false };
            let mut wire = [0; 2048];
            let n = route.encode(payload, &mut wire).unwrap();
            wire[..n].to_vec()
        }

        /// The member at `from` sends the room packet `wire`; false when no link took it.
        fn send(&mut self, from: usize, wire: &[u8]) -> bool {
            let (now, mut sent) = (self.now, Vec::new());
            let routed = self.members[from].pairs.route(wire, now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
            self.deliver(from, sent);
            routed == Some(true)
        }

        /// What the member at `to` makes of `wire` when the member at `from` seals it on
        /// their link and the host forwards it.
        fn sealed(&mut self, from: usize, to: usize, wire: &[u8]) -> Option<Vec<u8>> {
            let (id, target, now) = (self.members[from].id, self.members[to].id, self.now);
            let link = self.members[from].pairs.links.iter_mut().find(|link| link.member == target).unwrap();
            let mut frame = [0; PAIR_FRAME];
            let (_, n) = link.session.seal_data(wire, &mut frame).unwrap();
            let body = [&id[..], &frame[..n]].concat();
            self.members[to].pairs.relayed(&body, now, &mut |_, _| true).map(<[u8]>::to_vec)
        }

        fn links(&self) -> Vec<(usize, usize)> {
            self.members.iter().map(|member| member.pairs.links()).collect()
        }

        /// A room packet the member at `from` gave the host, routed as the room server's
        /// `route` does: flagged to everybody else, named to the host's own game, or named to
        /// the member that holds the address.
        fn routed(&mut self, from: usize, packet: Vec<u8>) {
            // R1332 5: a tunneled member's room packets cross its tunnel both ways.
            let Some(packet) = self.tunnel_routed(from, packet) else { return };
            let route = RoomAddressing::endpoints(&packet).unwrap();
            if route.broadcast {
                if from != CREATOR { self.host_got.push(packet.clone()); }
                let tunneled: Vec<usize> = self.tunnels.iter().filter(|tunnel| !tunnel.releasing).map(|tunnel| tunnel.member).collect();
                for (at, member) in self.members.iter_mut().enumerate() {
                    if at != from && !tunneled.contains(&at) { member.got.push(packet.clone()); }
                }
            } else if *route.to.ip() == HOST {
                self.host_got.push(packet);
            } else if let Some(member) = self.members.iter_mut().find(|member| member.room == *route.to.ip()) {
                member.got.push(packet);
            }
        }

        /// The game broadcast `payload` from the member at `from`, flagged, to the limited
        /// broadcast address.
        fn broadcast(&self, from: usize, payload: &[u8]) -> Vec<u8> {
            let route = Route { from: SocketAddrV4::new(self.members[from].room, 30_000), to: SocketAddrV4::new(Ipv4Addr::BROADCAST, 30_000), broadcast: true };
            let mut wire = [0; 2048];
            let n = route.encode(payload, &mut wire).unwrap();
            wire[..n].to_vec()
        }

        /// The member at `from` sends the game broadcast `wire` as the worker does: through
        /// its links, and as it is to the host when they leave it to the host. What the links
        /// said.
        fn stream(&mut self, from: usize, wire: &[u8]) -> Option<bool> {
            let (now, mut sent) = (self.now, Vec::new());
            let routed = self.members[from].pairs.route(wire, now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
            self.deliver(from, sent);
            if routed.is_none() { self.routed(from, wire.to_vec()); }
            routed
        }

        /// A room packet `from` → `to` (room addresses), flagged as a broadcast when asked.
        fn encoded(from: Ipv4Addr, to: Ipv4Addr, broadcast: bool, payload: &[u8]) -> Vec<u8> {
            let route = Route { from: SocketAddrV4::new(from, 30_000), to: SocketAddrV4::new(to, 30_000), broadcast };
            let mut wire = [0; 2048];
            let n = route.encode(payload, &mut wire).unwrap();
            wire[..n].to_vec()
        }

        /// A room packet from the host's own game to the member at `to`.
        fn host_packet(&self, to: usize, payload: &[u8]) -> Vec<u8> { Self::encoded(HOST, self.members[to].room, false, payload) }

        /// A room packet from the member at `from` to the host's own game.
        fn packet_to_host(&self, from: usize, payload: &[u8]) -> Vec<u8> { self.addressed(from, HOST, payload) }

        /// The host's own game broadcast.
        fn host_broadcast(&self, payload: &[u8]) -> Vec<u8> { Self::encoded(HOST, Ipv4Addr::BROADCAST, true, payload) }

        /// The host's game sends `wire` as the worker does: through the creator's own links,
        /// else as it is through the room server. What the links said.
        fn host_send(&mut self, wire: &[u8]) -> Option<bool> {
            let (now, mut sent) = (self.now, Vec::new());
            let routed = self.hub.own_route(wire, now, &|_, _| true, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
            self.deliver(CREATOR, sent);
            if routed.is_none() { self.routed(CREATOR, wire.to_vec()); }
            routed
        }

        /// The host's game broadcast, as `host_send`.
        fn host_stream(&mut self, wire: &[u8]) -> Option<bool> { self.host_send(wire) }

        /// The host's room code is renewed (an hour later on the adapter's clock), as on a
        /// long-lived room. Whether the adapter took the turn.
        fn renew_code(&mut self) -> bool {
            let mut seed = self.seed;
            let mut crypto = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) };
            let now = self.now;
            let renewed = self.secure.as_deref_mut().is_some_and(|secure| secure.worker.tick(secure_room::UTC + 3_600, now, &mut crypto).is_ok());
            self.seed = seed;
            renewed
        }
    }

    #[test]
    fn the_host_tells_every_member_the_roster_and_introduces_each_pair_once() {
        let mut room = Room::of(0);
        // One guest: a roster and its map, nobody to introduce.
        assert_eq!(room.join(1), Announced { rosters: 1, introductions: 0, failed: 0, grants: 0 });
        assert_eq!(room.join(2), Announced { rosters: 2, introductions: 1, failed: 0, grants: 0 });
        // The third guest meets the two; their own link is not made again.
        assert_eq!(room.join(3), Announced { rosters: 3, introductions: 2, failed: 0, grants: 0 });
        assert_eq!(room.links().iter().map(|links| links.0).collect::<Vec<_>>(), [2, 2, 2]);
        // Every member has every other's room address from the host, and its own.
        for member in &room.members {
            assert_eq!(member.pairs.own(), Some(member.room));
            assert!(member.pairs.links.iter().all(|link| link.address.is_some()));
            assert_eq!(address_of(&member.pairs.map, &room.hub.creator.unwrap()), Some(HOST));
        }
        // Nothing changed: nothing is said.
        assert_eq!(room.announce(), Announced::default());
        assert!(room.retired.is_empty());
    }

    #[test]
    fn a_member_the_host_cannot_tell_leaves_and_the_others_get_a_corrected_roster() {
        let mut room = Room::of(2);
        // The second member's queue takes the roster and the map of the next change, and
        // not its introduction to the third.
        let muted = room.members[1].id;
        room.mute = Some((muted, 2));
        assert_eq!(room.join(3), Announced { rosters: 3, introductions: 1, failed: 1, grants: 0 });
        assert_eq!(room.retired, [muted]);
        // It is passed over from here on.
        assert_eq!(room.announce(), Announced::default());
        // Its seat's release tells the two others who is left; their link stays.
        assert_eq!(room.leave(1), Announced { rosters: 2, introductions: 0, failed: 0, grants: 0 });
        assert_eq!(room.links().iter().map(|links| links.0).collect::<Vec<_>>(), [1, 1]);
        let kept = room.packet(0, 1, b"still here");
        assert!(room.send(0, &kept));
        assert_eq!(room.members[1].got, [kept]);

        // A member that cannot be told the roster itself is not introduced to anybody.
        let mut room = Room::of(2);
        let muted = room.members[0].id;
        room.mute = Some((muted, 0));
        assert_eq!(room.join(3), Announced { rosters: 2, introductions: 1, failed: 1, grants: 0 });
        assert_eq!(room.retired, [muted]);
        assert_eq!(room.links().iter().map(|links| links.0).collect::<Vec<_>>(), [1, 2, 1]);
    }

    #[test]
    fn two_members_seal_their_packets_and_the_host_forwards_them_unread() {
        let mut room = Room::of(2);
        room.reach = false;
        room.settle();
        let (there, back) = (room.packet(0, 1, b"to the other guest"), room.packet(1, 0, b"and back"));
        let before = room.forwarded;
        assert!(room.send(0, &there) && room.send(1, &back));
        assert_eq!((room.members[1].got.as_slice(), room.members[0].got.as_slice()), (&[there.clone()][..], &[back][..]));
        // Nothing answers at the candidates of this room, so both went through the host.
        assert_eq!((room.forwarded - before, room.direct), (2, 0));
        // These stay with the host: a packet too large for a pair frame, one to everybody,
        // one to an address no guest has, and a message that is no room packet.
        let all = Route { from: SocketAddrV4::new(room.members[0].room, 1), to: SocketAddrV4::new(Ipv4Addr::BROADCAST, 1), broadcast: true };
        let mut wire = [0; 64];
        let n = all.encode(b"all", &mut wire).unwrap();
        let large = room.packet(0, 1, &[7; PAIR_PAYLOAD_MAX]);
        let elsewhere = room.addressed(0, Ipv4Addr::new(10, 0, 0, 99), b"nobody");
        for stays in [&large[..], &wire[..n], &elsewhere[..], &[6, 1, 2][..]] {
            let now = room.now;
            assert_eq!(room.members[0].pairs.route(stays, now, &mut |_, _| panic!("no link's packet")), None);
        }
        // A member cannot send under an address that is not its own in the host's map,
        // nor to an address that is not the receiver's, nor to everybody's.
        let got = room.members[1].got.len();
        let forged = room.packet(1, 1, b"as somebody else");
        let stray = room.addressed(0, Ipv4Addr::new(10, 0, 0, 99), b"to somebody else");
        let everybody = room.addressed(0, Ipv4Addr::new(10, 0, 0, 255), b"to everybody");
        assert!(room.sealed(0, 1, &forged).is_none() && room.sealed(0, 1, &stray).is_none() && room.sealed(0, 1, &everybody).is_none());
        assert_eq!(room.members[1].got.len(), got);
        assert_eq!(room.sealed(0, 1, &there), Some(there));
    }

    #[test]
    fn every_guest_registers_its_voting_key_with_the_host_once() {
        let mut room = Room::of(3);
        assert_eq!(room.hub.enrolled(), 3);
        let keys: Vec<_> = room.hub.seats.iter().map(|seat| seat.voter.unwrap()).collect();
        assert!(keys.iter().all(|key| room.members.iter().any(|member| member.id == key.member)));
        // A later roster brings no second key, and a member cannot register for another.
        assert_eq!(room.leave(2), Announced { rosters: 2, introductions: 0, failed: 0, grants: 0 });
        assert_eq!(room.hub.enrolled(), 2);
        let first = room.members[0].id;
        let mut frame = [0; PAIR_FRAME];
        let pairs = &mut room.members[0].pairs;
        assert!(pairs.control.seal_voter_key(pairs.elector.as_ref().unwrap().voter(), &mut frame).is_none());
        let other = Elector::new(pairs.control.grant().room, first, &mut |bytes| { bytes.fill(7); true }).unwrap();
        assert!(pairs.control.seal_voter_key(other.voter(), &mut frame).is_none());
        // The room asked nobody for a vote: the guests have a key and no cohort.
        assert!(room.retired.is_empty() && room.ended.is_empty());
    }

    #[test]
    fn a_key_the_hosts_queue_does_not_take_is_kept_and_registers_once() {
        let mut room = Room::of(0);
        room.deaf = true;
        room.join(1);
        room.join(2);
        // Both guests are in the room with their link, and neither visit ended.
        assert_eq!((room.hub.enrolled(), room.ended.len()), (0, 0));
        assert_eq!(room.links().iter().map(|links| links.0).collect::<Vec<_>>(), [1, 1]);
        // One member's own registration, sent under the other's name, registers nobody.
        let captured = room.members[0].pairs.outbox.front().unwrap().clone();
        let other = room.members[1].id;
        assert!(!room.hub.heard(&other, &captured));
        room.pass();
        assert_eq!(room.hub.enrolled(), 0);
        // The queue has room again: each key goes once, and the other member's is its own.
        room.deaf = false;
        room.pass();
        assert_eq!(room.hub.enrolled(), 2);
        assert!(room.members.iter().all(|member| member.pairs.outbox.is_empty()));
        room.pass();
        assert_eq!(room.hub.enrolled(), 2);
        assert!(room.ended.is_empty());
    }

    #[test]
    fn a_guest_that_cannot_set_its_end_of_a_link_up_ends_its_visit() {
        let mut room = Room::of(1);
        let dry = room.members[0].id;
        room.dry = Some(dry);
        // The host made the introduction, once, and the new guest has its end of the link.
        assert_eq!(room.join(2), Announced { rosters: 2, introductions: 1, failed: 0, grants: 0 });
        assert_eq!(room.links(), [(0, 0), (1, 0)]);
        assert_eq!(room.ended, [(dry, "link_setup")]);
    }

    #[test]
    fn a_map_that_gives_a_guest_another_address_than_its_join_did_is_not_used() {
        let mut room = Room::of(2);
        room.reach = false;
        // The next map names the room's broadcast address for the second member.
        let (wronged, everybody) = (room.members[1].id, Ipv4Addr::new(10, 0, 0, 255));
        room.hub.seats.iter_mut().find(|seat| seat.member == wronged).unwrap().room = everybody;
        room.join(3);
        assert_eq!(room.ended, [(wronged, "protocol_error")]);
        // Nothing a member seals on that pass reaches its room: not under the map's
        // address, which the room would take for a packet to everybody, nor under its own.
        let (to_all, to_it) = (room.addressed(0, everybody, b"to the map's address"), room.packet(0, 1, b"to its own"));
        assert!(room.sealed(0, 1, &to_all).is_none() && room.sealed(0, 1, &to_it).is_none());
        assert!(room.members[1].got.is_empty());
    }

    /// Two members whose candidates reach each other: the route is proved and offered.
    fn direct() -> Room {
        let mut room = Room::of(2);
        room.settle();
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
        room
    }

    fn sh1_a() -> Option<[Ipv4Addr; 3]> {
        Some([Ipv4Addr::new(192, 168, 42, 2), Ipv4Addr::new(255, 255, 255, 0), Ipv4Addr::new(192, 168, 42, 1)])
    }

    fn sh1_b() -> Option<[Ipv4Addr; 3]> {
        sh1_a().map(|mut scope| { scope[0] = Ipv4Addr::new(192, 168, 42, 3); scope })
    }

    #[test]
    fn sh1_other_topologies_keep_the_existing_path_class() {
        let local = [SocketAddrV4::new(sh1_a().unwrap()[0], 4101), SocketAddrV4::new(sh1_b().unwrap()[0], 4102)];
        let home = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 10), 8101);
        let wan = SocketAddrV4::new(Ipv4Addr::new(93, 184, 216, 11), 8102);
        let equal = SocketAddrV4::new(*home.ip(), wan.port());
        let rows = [
            ("all on LAN", local, local, false, true),
            ("VPN and home", [home, wan], [home, wan], false, true),
            ("S21 Wi-Fi", local, local, false, true),
            ("S21 mobile", [wan, home], [wan, home], false, true),
            ("namespace EIF", [home, wan], [home, wan], false, true),
            ("namespace ADF", [home, wan], [home, wan], false, true),
            ("namespace APDF fixed", [home, wan], [home, wan], false, true),
            ("namespace APDF random", [home, wan], [home, wan], true, false),
            ("equal exit with overlapping isolated subnets", [home, equal], local, true, false),
            ("never direct", [home, wan], [home, wan], true, false),
        ];
        for (name, observed, wire, blocked, direct) in rows {
            for report in [false, true] {
                let mut room = Room::of(0);
                room.topology = Some(std::array::from_fn(|n| (observed[n], wire[n], report.then_some(local[n]))));
                if blocked { room.apart.extend([(wire[0], wire[1]), (wire[1], wire[0])]); }
                room.join(1);
                room.join(2);
                room.settle();
                let route = room.members[0].pairs.links[0].route;
                assert!(room.links() == [(1, usize::from(direct)), (1, usize::from(direct))], "{name}");
                assert!(route == direct.then_some(observed[1]), "{name}");
            }
        }
    }

    #[test]
    fn sh1_unproved_hint_stays_out_of_recovery() {
        let a = SocketAddrV4::new(sh1_a().unwrap()[0], 4101);
        let b = SocketAddrV4::new(sh1_b().unwrap()[0], 4102);
        let home = Ipv4Addr::new(93, 184, 216, 10);
        let public = [SocketAddrV4::new(home, 8101), SocketAddrV4::new(home, 8102)];
        let mut room = Room::of(0);
        room.topology = Some([(public[0], a, Some(a)), (public[1], b, Some(b))]);
        room.apart.extend([(a, b), (b, a)]);
        room.join(1);
        room.join(2);
        room.settle();
        room.now += u64::from(PROVE_MS) + 1;
        room.settle();
        assert_eq!(room.links(), [(1, 0), (1, 0)]);
        let mut sent = 0;
        for (from, member) in room.members.iter_mut().enumerate() {
            for dt in [1_000, 3_000, 7_000] {
                member.pairs.recover(room.now + dt, &mut noise, &mut |path, frame| {
                    if is_direct_recovery(frame) {
                        assert!(matches!(path, Path::Direct(to) if to == public[1 - from]));
                        sent += 1;
                    }
                    true
                });
            }
        }
        assert!(sent > 0);
    }

    /// In-memory topology: the occupied local tuples are reachable, while traffic to the
    /// public tuples does not loop back through this router.
    #[test]
    fn sh1_same_router_without_hairpin_uses_mutually_proved_local_route() {
        let home = Ipv4Addr::new(93, 184, 216, 10);
        let a = SocketAddrV4::new(Ipv4Addr::new(192, 168, 42, 2), 4101);
        let b = SocketAddrV4::new(Ipv4Addr::new(192, 168, 42, 3), 4102);
        let mut room = Room::of(0);
        room.topology = Some([(SocketAddrV4::new(home, 8101), a, Some(a)), (SocketAddrV4::new(home, 8102), b, Some(b))]);
        room.join(1);
        room.join(2);
        room.settle();
        assert!(room.links() == [(1, 1), (1, 1)], "non-hairpin router must go direct");
        assert!(room.members[0].pairs.links[0].route == Some(b));
        assert!(room.members[1].pairs.links[0].route == Some(a));
    }

    fn early_offer(corrupt: bool) -> (Room, usize) {
        let mut room = Room::of(2);
        let a = usize::from(room.members[0].id > room.members[1].id);
        let b = 1 - a;
        let probe = room.members[a].pairs.links[0].session.probe(room.now).unwrap();
        let mut flight = vec![Wire::Direct(room.members[b].socket, probe.to_vec())];
        // Leave the responder's final confirmation in flight.
        for from in [a, b, a] {
            let mut replies = room.carry(from, flight);
            assert_eq!(replies.len(), 1);
            flight = replies.pop().unwrap().1;
        }
        // A peer that offers as soon as it proves the path can beat the confirmation.
        let mut offer = [0; PAIR_FRAME];
        let n = room.members[b].pairs.links[0].session.offer_direct(&mut offer).unwrap();
        if corrupt { offer[n - 1] ^= 1; }
        let early = Wire::Hub(room.members[a].id, offer[..n].to_vec());
        let held = room.carry(b, vec![early]);
        assert_eq!(held.len(), 1);
        assert!(held[0].1.is_empty());
        assert_eq!(room.links(), [(1, 0), (1, 0)]);
        room.deliver(b, flight);
        (room, b)
    }

    #[test]
    fn an_offer_that_beats_the_last_proof_waits_for_the_proved_route() {
        let (room, _) = early_offer(false);
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
    }

    #[test]
    fn proof_alone_does_not_accept_a_damaged_early_offer() {
        let (room, responder) = early_offer(true);
        assert_eq!(room.members[responder].pairs.links(), (1, 0));
        assert_eq!(room.members[1 - responder].pairs.links(), (1, 1));
    }

    #[test]
    fn a_lost_datagram_of_the_route_proof_still_ends_with_both_ends_direct() {
        // Whichever datagram it is, the last of the proof too: the end that waits for it
        // has not proved the route yet, so SSC waits to make its own offer.
        for lost in 0..6 {
            let mut room = Room::of(2);
            room.skip = Some(lost);
            for _ in 0..3 {
                room.settle();
                room.now += PROBE_EVERY_MS;
            }
            room.settle();
            assert_eq!(room.links(), [(1, 1), (1, 1)], "datagram {lost}");
        }
    }

    #[test]
    fn a_proved_route_carries_the_packets_and_each_is_acknowledged() {
        let mut room = direct();
        let (forwarded, carried) = (room.forwarded, room.direct);
        let packets: Vec<_> = (0..20u8).map(|n| room.packet(0, 1, &[n])).collect();
        for packet in &packets {
            assert!(room.send(0, packet));
            room.settle();
        }
        assert_eq!(room.members[1].got, packets);
        // Nothing of it went through the host: twenty packets and their acknowledgements.
        assert_eq!((room.forwarded, room.direct - carried), (forwarded, 40));
        assert_eq!(room.members[0].pairs.links(), (1, 1));
        // A large packet for the same member finds nothing owed, and the link stays.
        let (large, now) = (room.packet(0, 1, &[7; PAIR_PAYLOAD_MAX]), room.now);
        assert_eq!(room.members[0].pairs.route(&large, now, &mut |_, _| panic!("nothing is owed")), None);
        assert_eq!(room.members[0].pairs.links(), (1, 1));
    }

    #[test]
    fn a_packet_lost_on_the_direct_route_arrives_through_the_host_in_order() {
        let mut room = direct();
        let packets: Vec<_> = (0..5u8).map(|n| room.packet(0, 1, &[n])).collect();
        room.lose = 1;
        for packet in &packets { assert!(room.send(0, packet)); }
        // The first was lost; the four behind it are not handed on across the gap.
        assert!(room.members[1].got.is_empty());
        room.settle();
        assert!(room.members[1].got.is_empty());
        room.now += ACK_WAIT_MS;
        room.settle();
        assert_eq!(room.members[1].got, packets);
        // Pair-direct-hold: the first timeout copied the five through the host
        // and kept the route; the next packets go straight both ways.
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
        let (forwarded, there, back) = (room.forwarded, room.packet(0, 1, &[9]), room.packet(1, 0, &[8]));
        assert!(room.send(0, &there) && room.send(1, &back));
        assert_eq!((room.members[1].got.last(), room.members[0].got.as_slice(), room.forwarded), (Some(&there), &[back][..], forwarded));
    }

    /// The step of the recovery tests' worker passes.
    const STEP_MS: u64 = 50;

    /// A room of `guests`, every link direct, then every member's direct route lost at
    /// once: member 0 sends to each other member, nothing arrives, and its wait ends.
    /// Returns the room and the moment the routes were given up.
    fn lost(guests: u8) -> (Room, u64) {
        let mut room = Room::of(guests);
        room.settle();
        let all = usize::from(guests) - 1;
        assert!(room.links().iter().all(|&links| links == (all, all)));
        room.reach = false;
        for to in 1..usize::from(guests) {
            let packet = room.packet(0, to, b"lost");
            assert!(room.send(0, &packet));
        }
        // Pair-direct-hold: the first timeout copies through the host and
        // keeps the routes; the second, with no direct evidence, gives them up. Ruling 1003
        // B2: the second needs a packet that went only straight after the copy round.
        room.now += ACK_WAIT_MS;
        room.pass();
        assert_eq!(room.members[0].pairs.links(), (all, all));
        for to in 1..usize::from(guests) {
            let packet = room.packet(0, to, b"lost again");
            assert!(room.send(0, &packet));
        }
        room.now += ACK_WAIT_MS;
        let at = room.now;
        room.pass();
        assert_eq!(room.members[0].pairs.links(), (all, 0));
        (room, at)
    }

    /// Worker passes every STEP_MS until `until`.
    fn run_until(room: &mut Room, until: u64) {
        while room.now + STEP_MS <= until {
            room.now += STEP_MS;
            room.pass();
        }
    }

    /// The moments member `index` sent a recovery probe, from `from` on, relative to `from`.
    fn probes_of(room: &Room, index: usize, from: u64) -> Vec<u64> {
        room.recoveries.iter().filter(|&&(at, member)| member == index && at >= from).map(|&(at, _)| at - from).collect()
    }

    #[test]
    fn a_pending_hand_over_or_leave_stops_initial_probes_too() {
        let mut room = Room::of(2);
        let now = room.now;
        let pairs = &mut room.members[0].pairs;
        pairs.succession = Some(Box::new(Succession { since: now, ..Default::default() }));
        let mut sent = Vec::new();
        pairs.tick(now, &mut |path, bytes| { sent.push(wire_of(path, bytes)); true });
        assert!(!sent.iter().any(|wire| matches!(wire, Wire::Direct(..))));
        pairs.succession = None;
        pairs.tick(now, &mut |path, bytes| { sent.push(wire_of(path, bytes)); true });
        assert!(sent.iter().any(|wire| matches!(wire, Wire::Direct(..))));
        pairs.leave();
        pairs.tick(now + PROBE_EVERY_MS, &mut |path, _| { assert!(!matches!(path, Path::Direct(_))); true });
    }

    #[test]
    fn recovery_waits_for_member_control_and_stops_at_leave() {
        let (mut room, at) = lost(2);
        let pairs = &mut room.members[0].pairs;
        pairs.outbox.push_back(STAYED.into());
        pairs.recover(at + 1_000, &mut noise, &mut |_, _| panic!("control still waiting"));
        pairs.flush_control(true, &mut |_, _| true);
        let mut probes = 0;
        pairs.recover(at + 1_000, &mut noise, &mut |_, wire| { probes += usize::from(is_direct_recovery(wire)); true });
        assert_eq!(probes, 1);
        pairs.leave();
        pairs.recover(at + 3_000, &mut noise, &mut |_, _| panic!("already left"));
    }

    #[test]
    fn recovery_probes_follow_the_frozen_schedule_and_never_run_out() {
        let (mut room, at) = lost(2);
        // Half an hour of passes with the direct route still blocked.
        run_until(&mut room, at + 30 * 60_000);
        for member in 0..2 {
            let probes = probes_of(&room, member, at);
            // Ruling 747: 1, 3, 7, 15 and 31 s after the loss.
            assert_eq!(&probes[..5], &[1_000, 3_000, 7_000, 15_000, 31_000], "member {member}");
            assert_eq!(probes.iter().filter(|&&probe| probe < 60_000).count(), 5);
            // Then one every 30 to 60 s, jittered (the passes' step on top), without end.
            let gaps: Vec<u64> = probes.windows(2).skip(4).map(|pair| pair[1] - pair[0]).collect();
            assert!(gaps.len() >= 29, "member {member}: {} slow probes", gaps.len());
            assert!(gaps.iter().all(|gap| (30_000..60_000 + STEP_MS).contains(gap)), "member {member}: {gaps:?}");
            assert!(gaps.iter().any(|&gap| gap != gaps[0]), "the gaps are jittered");
            assert!(at + 30 * 60_000 - (at + probes.last().unwrap()) < 60_000 + STEP_MS);
        }
        // The host path never stopped carrying.
        let packet = room.packet(0, 1, b"still here");
        assert!(room.send(0, &packet));
        assert_eq!(room.members[1].got.last(), Some(&packet));
        assert_eq!(room.links(), [(1, 0), (1, 0)]);
    }

    #[test]
    fn recovery_sends_share_the_room_spacing_and_a_refused_one_is_not_queued() {
        let (mut room, at) = lost(3);
        room.refuse_recovery = true;
        run_until(&mut room, at + 32_000);
        // Two lost links, one room: never two recovery probes within 200 ms, each link
        // its five fast probes, and no refused probe sent again.
        let probes = probes_of(&room, 0, at);
        assert_eq!(probes.len(), 10, "{probes:?}");
        assert!(probes.windows(2).all(|pair| pair[1] - pair[0] >= 200), "{probes:?}");
        assert_eq!(room.links()[0], (2, 0));
    }

    #[test]
    fn a_failed_probe_leaves_the_host_path_carrying() {
        let (mut room, at) = lost(2);
        let mut packets = Vec::new();
        for step in 1..=40u8 {
            run_until(&mut room, at + u64::from(step) * 1_000);
            let packet = room.packet(0, 1, &[step]);
            assert!(room.send(0, &packet));
            packets.push(packet);
        }
        // Every probe went unanswered; every packet came through the host, in order.
        assert_eq!(probes_of(&room, 0, at).len(), 5);
        assert_eq!(&room.members[1].got[2..], &packets[..]);
        assert_eq!(room.links(), [(1, 0), (1, 0)]);
    }

    /// Runs passes until both members are direct again, sending a packet each way every
    /// 100 ms. The moment it happened, and the packets each sent.
    fn heal(room: &mut Room, until: u64) -> (u64, Vec<Vec<u8>>, Vec<Vec<u8>>) {
        let (mut there, mut back, mut n) = (Vec::new(), Vec::new(), 0u16);
        while room.now < until {
            let next = room.now + 2 * STEP_MS;
            run_until(room, next);
            n += 1;
            let (a, b) = (room.packet(0, 1, &n.to_be_bytes()), room.packet(1, 0, &n.to_be_bytes()));
            assert!(room.send(0, &a) && room.send(1, &b));
            there.push(a);
            back.push(b);
            if room.links() == [(1, 1), (1, 1)] { return (room.now, there, back); }
        }
        panic!("the route did not come back");
    }

    #[test]
    fn a_recovered_route_carries_packets_again_in_order() {
        let (mut room, at) = lost(2);
        let (got_there, got_back) = (room.members[1].got.len(), room.members[0].got.len());
        run_until(&mut room, at + 1_500);
        room.reach = true;
        // The probe at 3 s proves the route again; both ends move back by the cutover.
        let (healed, there, back) = heal(&mut room, at + 4_000);
        assert!((at + 3_000..at + 4_000).contains(&healed), "{}", healed - at);
        // Nothing sent through the host or straight was lost, doubled or reordered.
        assert_eq!(&room.members[1].got[got_there..], &there[..]);
        assert_eq!(&room.members[0].got[got_back..], &back[..]);
        // And from now on packets go straight, not through the host.
        let (forwarded, packet) = (room.forwarded, room.packet(0, 1, b"straight"));
        assert!(room.send(0, &packet));
        room.settle();
        assert_eq!((room.members[1].got.last(), room.forwarded), (Some(&packet), forwarded));
    }

    #[test]
    fn an_idle_pair_keeps_the_reproved_port_for_a_hand_over() {
        // Either member may be the one whose mapping changed. No game data
        // or delivery ACK on the new route is needed before a transfer.
        for changed in 0..2 {
            let (mut room, at) = lost(2);
            room.members[changed].socket.set_port(5000);
            room.reach = true;
            run_until(&mut room, at + 8_000);
            assert_eq!(room.links(), [(1, 1), (1, 1)]);
            for (member, peer) in [(0, 1), (1, 0)] {
                let link = &room.members[member].pairs.links[0];
                assert_eq!(link.route, Some(room.members[peer].socket));
            }
        }
    }

    #[test]
    fn losing_the_route_again_after_recovery_falls_back_and_probes_again() {
        let (mut room, at) = lost(2);
        run_until(&mut room, at + 1_500);
        room.reach = true;
        let (healed, ..) = heal(&mut room, at + 4_000);
        // Lost again a second later: the host path takes over at once, and probing goes on.
        run_until(&mut room, healed + 1_000);
        room.reach = false;
        let packet = room.packet(0, 1, b"again");
        assert!(room.send(0, &packet));
        // Two timeouts (pair-direct-hold): a copy through the host, then back once a packet
        // that went only straight is unanswered as well (Ruling 1003 B2).
        room.now += ACK_WAIT_MS;
        room.pass();
        let packet = room.packet(0, 1, b"again, straight");
        assert!(room.send(0, &packet));
        room.now += ACK_WAIT_MS;
        room.pass();
        assert_eq!(room.links(), [(1, 0), (1, 0)]);
        assert_eq!(room.members[1].got.last(), Some(&packet));
        let again = room.now;
        run_until(&mut room, again + 60_000);
        assert!(!probes_of(&room, 0, again).is_empty());
        // Back once the route is.
        room.reach = true;
        let until = room.now + 61_000;
        heal(&mut room, until);
    }

    #[test]
    fn only_sustained_direct_traffic_rearms_the_fast_probes() {
        for held in [1_000, 5_000, 31_000] {
            let (mut room, at) = lost(2);
            run_until(&mut room, at + 1_500);
            room.reach = true;
            let (healed, ..) = heal(&mut room, at + 4_000);
            // Short spells on either side of the previous opening deadline,
            // then a spell long enough to earn a fresh fast phase.
            while room.now < healed + held {
                let next = room.now + 1_000;
                run_until(&mut room, next);
                let packet = room.packet(0, 1, b"tick");
                assert!(room.send(0, &packet));
            }
            room.reach = false;
            let packet = room.packet(0, 1, b"lost");
            assert!(room.send(0, &packet));
            // Two timeouts (pair-direct-hold): a copy through the host, then back once a
            // packet that went only straight is unanswered as well (Ruling 1003 B2).
            room.now += ACK_WAIT_MS;
            room.pass();
            let packet = room.packet(0, 1, b"lost, straight");
            assert!(room.send(0, &packet));
            room.now += ACK_WAIT_MS;
            let again = room.now;
            room.pass();
            assert_eq!(room.links(), [(1, 0), (1, 0)]);
            run_until(&mut room, again + 40_000);
            let probes = probes_of(&room, 0, again);
            // Member 0 opened at 3 s, so its next opening was due at 7 s.
            // Short spells keep that floor and spend steady debits. No peer
            // replies here, so all five openings fit even in the steady budget.
            let first = if held == 31_000 { 1_000 } else { (at + 7_000).max(again + 1_000) - again };
            assert_eq!(probes, [first, first + 2_000, first + 6_000, first + 14_000, first + 30_000],
                "direct spell {held} ms");
        }
    }

    #[test]
    fn recovery_waits_while_a_hand_over_is_pending_and_resumes_after() {
        let (mut room, at) = lost(2);
        room.reach = true;
        // The creator hands the room over: member 0's part is not over for 40 s.
        room.members[0].pairs.succession = Some(Box::new(Succession { since: at, ..Default::default() }));
        run_until(&mut room, at + 40_000);
        assert!(probes_of(&room, 0, at).is_empty());
        // Member 1 probed, but member 0 answered nothing: still on the host path.
        assert!(!probes_of(&room, 1, at).is_empty());
        assert_eq!(room.links(), [(1, 0), (1, 0)]);
        // Over: the probe that was due goes out on the next pass, and the route comes back.
        room.members[0].pairs.succession = None;
        let resumed = room.now;
        heal(&mut room, resumed + 61_000);
        assert!(probes_of(&room, 0, resumed).first().is_some_and(|&first| first <= STEP_MS));
    }

    #[test]
    fn a_member_that_left_takes_its_recovery_schedule_with_it() {
        let (mut room, at) = lost(3);
        room.leave(2);
        assert_eq!(room.members[0].pairs.links(), (1, 0));
        run_until(&mut room, at + 32_000);
        // Only the remaining link probes: its five fast probes, nothing for the member gone.
        assert_eq!(probes_of(&room, 0, at), [1_000, 3_000, 7_000, 15_000, 31_000]);
    }

    #[test]
    fn an_acknowledgement_read_on_the_pass_the_wait_ends_keeps_the_route() {
        let mut room = direct();
        let (sent, packet) = (room.now, room.packet(0, 1, b"in time"));
        assert!(room.send(0, &packet));
        // The member's acknowledgement reaches the sender on the very pass its wait would
        // end. It is read before the wait is judged.
        room.now = sent + ACK_WAIT_MS;
        assert!(!room.turn(1));
        room.turn(0);
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
        assert!(room.members[0].pairs.links[0].waiting.is_none());
    }

    #[test]
    fn an_acknowledgement_of_nothing_new_does_not_restart_the_wait() {
        let mut room = direct();
        room.now += ACK_WAIT_MS + 1;
        let (sent, packets) = (room.now, [room.packet(0, 1, &[0]), room.packet(0, 1, &[1])]);
        // The first is lost and the second arrives: the member acknowledges what it had
        // before, which is nothing.
        room.lose = 1;
        assert!(room.send(0, &packets[0]) && room.send(0, &packets[1]));
        room.now = sent + ACK_WAIT_MS - 2;
        assert!(!room.turn(1));
        assert_eq!(room.members[0].pairs.links[0].waiting, Some(sent));
        room.now = sent + ACK_WAIT_MS - 1;
        room.pass();
        assert_eq!((room.links(), room.members[1].got.len()), (vec![(1, 1), (1, 1)], 0));
        room.now = sent + ACK_WAIT_MS;
        room.pass();
        assert_eq!(room.members[1].got, packets);
        // Pair-direct-hold: the wait ended once, so both went through the host
        // as well and the route stays.
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
    }

    /// Pair-direct-hold, test 1: one late acknowledgement. The frame goes through
    /// the host as well, the route stays, the member takes it once, and the next packet goes
    /// straight again without any recovery round.
    #[test]
    fn one_late_acknowledgement_copies_through_the_host_and_keeps_the_route() {
        let mut room = direct();
        let (recoveries, first, second) = (room.recoveries.len(), room.packet(0, 1, b"late"), room.packet(0, 1, b"straight"));
        assert!(room.send(0, &first));
        assert_eq!(room.members[1].got.len(), 1);
        // The member's acknowledgement is lost, as late as one after the wait.
        room.lose = 1;
        room.turn(1);
        let forwarded = room.forwarded;
        room.now += ACK_WAIT_MS;
        room.turn(0);
        // One copy through the host. The member already had it and does not take it again.
        assert_eq!(room.forwarded - forwarded, 1);
        assert_eq!(room.members[1].got.len(), 1);
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
        assert_eq!(room.members[0].pairs.links[0].strikes, 1);
        // The copy is acknowledged; that alone does not show the direct route carries.
        room.turn(1);
        assert_eq!(room.members[0].pairs.links[0].strikes, 1);
        // Ruling 1003 B2: nothing went straight since the copy round, so nothing is timed.
        assert_eq!(room.members[0].pairs.links[0].waiting, None);
        // The next packet goes straight, is acknowledged straight, and the count starts over.
        let (forwarded, carried) = (room.forwarded, room.direct);
        assert!(room.send(0, &second));
        room.turn(1);
        assert_eq!(room.members[1].got, [first, second]);
        assert_eq!(room.forwarded, forwarded);
        assert!(room.direct - carried >= 2);
        assert_eq!(room.members[0].pairs.links[0].strikes, 0);
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
        assert_eq!(room.recoveries.len(), recoveries);
    }

    /// Pair-direct-hold, tests 2 to 4: a dead direct route. The first timeout
    /// copies through the host, the second, with no direct evidence between, falls back as
    /// before: within two waits, nothing lost and nothing taken twice.
    #[test]
    fn a_dead_direct_route_falls_back_on_the_second_timeout_without_loss_or_duplicate() {
        let mut room = direct();
        room.reach = false;
        let sent = room.now;
        let packets: Vec<_> = (0..3u8).map(|n| room.packet(0, 1, &[n])).collect();
        for packet in &packets { assert!(room.send(0, packet)); }
        assert!(room.members[1].got.is_empty());
        room.now = sent + ACK_WAIT_MS - 1;
        room.pass();
        assert!(room.members[1].got.is_empty());
        room.now = sent + ACK_WAIT_MS;
        room.pass();
        assert_eq!(room.members[1].got, packets);
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
        // Its acknowledgements go straight and are lost: no evidence, but nothing that went
        // only straight is outstanding, so the strike stays and nothing is timed.
        room.now = sent + 3 * ACK_WAIT_MS;
        room.pass();
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
        // Ruling 1003 B2: a packet that went only straight, unanswered for a whole wait.
        let (straight, sent) = (room.packet(0, 1, b"straight"), room.now);
        assert!(room.send(0, &straight));
        room.now = sent + ACK_WAIT_MS - 1;
        room.pass();
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
        room.now = sent + ACK_WAIT_MS;
        room.pass();
        assert_eq!(room.links(), [(1, 0), (1, 0)]);
        // The fall-back resent what was unacknowledged through the host; the member took
        // each once.
        let mut expected = packets.clone();
        expected.push(straight);
        assert_eq!(room.members[1].got, expected);
        let after = room.packet(0, 1, b"after");
        assert!(room.send(0, &after));
        assert_eq!(room.members[1].got.len(), 5);
        assert_eq!(room.members[1].got.last(), Some(&after));
    }

    /// Pair-direct-hold: what counts as evidence that the direct route carries.
    #[test]
    fn only_an_acknowledgement_past_the_copies_or_a_repeated_one_clears_the_strike() {
        let mut room = direct();
        let now = room.now;
        let link = &mut room.members[0].pairs.links[0];
        let mut frame = [0; PAIR_FRAME];
        let mut ack = |link: &mut Link, delivered: u64| {
            link.opened(None, PairPacket::DeliveryAcknowledged(delivered), &[], None, now, &mut frame, &mut |_, _| true);
            link.strikes
        };
        (link.strikes, link.hedged, link.delivered) = (1, 3, 2);
        // Progress over frames the host also carried: no evidence.
        assert_eq!(ack(link, 3), 1);
        // A repeat: the member had a frame twice or across a gap.
        assert_eq!(ack(link, 3), 0);
        (link.strikes, link.hedged) = (1, 3);
        // A frame that went only straight arrived.
        assert_eq!(ack(link, 4), 0);
    }

    /// Ruling 828 condition (a): acknowledgements late over and over on a route that still
    /// carries. Each timeout sends one copy of each unacknowledged frame through the host,
    /// never more than the adapter's window, the route stays, and nothing probes.
    #[test]
    fn late_acknowledgements_over_and_over_copy_once_per_timeout_within_the_window() {
        let mut room = direct();
        let (recoveries, mut expected) = (room.recoveries.len(), Vec::new());
        for round in 1..=2 * DIRECT_WINDOW {
            // Up to a window of frames go straight and arrive; the member's acknowledgement is lost.
            let unacknowledged = (round - 1) % DIRECT_WINDOW + 1;
            for n in 0..unacknowledged {
                let packet = room.packet(0, 1, &[round as u8, n as u8]);
                assert!(room.send(0, &packet));
                expected.push(packet);
            }
            room.lose = 1;
            room.turn(1);
            room.now += ACK_WAIT_MS;
            let mut sent = Vec::new();
            room.members[0].pairs.tick(room.now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
            let copies = sent.iter().filter(|wire| matches!(wire, Wire::Hub(..))).count();
            assert_eq!(copies, unacknowledged, "round {round}");
            assert!(copies <= DIRECT_WINDOW);
            room.deliver(0, sent);
            // The same moment again: no second copy.
            let mut again = 0;
            room.members[0].pairs.tick(room.now, &mut |path, _| { again += usize::from(matches!(path, Path::Hub(_))); true });
            assert_eq!(again, 0, "round {round}");
            assert_eq!(room.members[0].pairs.links[0].strikes, 1);
            room.turn(1);
            // The next packet goes straight and is acknowledged straight: the count starts over.
            let packet = room.packet(0, 1, &[round as u8, 0xff]);
            assert!(room.send(0, &packet));
            expected.push(packet);
            room.turn(1);
            assert_eq!(room.members[0].pairs.links[0].strikes, 0, "round {round}");
            assert_eq!(room.links(), [(1, 1), (1, 1)], "round {round}");
        }
        // Each packet arrived once and in order; the host's copies were dropped as repeats.
        assert_eq!(room.members[1].got, expected);
        assert_eq!(room.recoveries.len(), recoveries);
    }

    /// Ruling 828 condition (b): a dead outbound route (the way back still carries) is not
    /// kept "direct" by the hedge. The first timeout copies, the second falls back, the link
    /// changes route once, and with only one way open it never comes back or alternates.
    #[test]
    fn a_dead_outbound_route_falls_back_once_and_does_not_alternate() {
        let mut room = direct();
        room.apart.push((room.members[0].socket, room.members[1].socket));
        let (start, mut changes, mut last) = (room.now, Vec::new(), room.links());
        let (mut there, mut back, mut n) = (Vec::new(), Vec::new(), 0u16);
        while room.now < start + 120_000 {
            if (room.now - start).is_multiple_of(2 * STEP_MS) {
                n += 1;
                let (a, b) = (room.packet(0, 1, &n.to_be_bytes()), room.packet(1, 0, &n.to_be_bytes()));
                assert!(room.send(0, &a) && room.send(1, &b));
                there.push(a);
                back.push(b);
            }
            room.now += STEP_MS;
            room.pass();
            let links = room.links();
            if links != last { changes.push((room.now - start, links.clone())); last = links; }
        }
        assert_eq!(changes.len(), 1, "{changes:?}");
        let (at, links) = &changes[0];
        assert_eq!(links, &[(1, 0), (1, 0)]);
        // Not on the first timeout; by the wait of the first packet sent only straight after
        // it (Ruling 1003 B2), one traffic interval later at most.
        assert!((2 * ACK_WAIT_MS..=2 * ACK_WAIT_MS + 4 * STEP_MS).contains(at), "{at}");
        // Nothing lost, doubled or reordered either way.
        assert_eq!(room.members[1].got, there);
        assert_eq!(room.members[0].got, back);
    }

    #[test]
    fn a_hedge_ack_cannot_extend_the_second_deadline_even_if_traffic_stops() {
        for more in [false, true] {
            let mut room = direct();
            room.apart.push((room.members[0].socket, room.members[1].socket));
            let start = room.now;
            let first = room.packet(0, 1, b"one way");
            assert!(room.send(0, &first));
            room.now = start + ACK_WAIT_MS + 1;
            room.turn(0);
            assert_eq!(room.members[1].got, [first]);
            if more {
                let next = room.packet(0, 1, b"still down");
                assert!(room.send(0, &next));
            }
            // The packet sent after the copy round is timed from its send (Ruling 1003 B2):
            // still direct at the old second deadline; without it nothing is timed at all.
            room.now = start + 2 * ACK_WAIT_MS;
            room.turn(1);
            room.turn(0);
            assert_eq!(room.links(), [(1, 1), (1, 1)]);
            room.now += 1;
            room.turn(1);
            room.turn(0);
            assert_eq!(room.links(), if more { [(1, 0), (1, 0)] } else { [(1, 1), (1, 1)] });
            assert_eq!(room.members[1].got.len(), 1 + usize::from(more));
            if !more { assert_eq!((room.members[0].pairs.links[0].strikes, room.members[0].pairs.links[0].waiting), (1, None)); }
        }
    }

    /// Ruling 1004 A1/B: a ninth packet after the copy round goes sealed on the stream lane
    /// (lost here), nothing through the host; the window still full at the next deadline
    /// is the second strike, and the fall-back puts nothing through the host twice.
    #[test]
    fn a_ninth_frame_after_a_hedge_goes_on_the_stream_lane_and_the_full_window_is_the_second_strike() {
        let mut room = direct();
        room.reach = false;
        let start = room.now;
        let packets: Vec<_> = (0..=DIRECT_WINDOW).map(|n| room.packet(0, 1, &[n as u8])).collect();
        for packet in &packets[..DIRECT_WINDOW] { assert!(room.send(0, packet)); }
        room.now = start + ACK_WAIT_MS;
        room.turn(0);
        let before = room.forwarded;
        assert!(room.send(0, &packets[DIRECT_WINDOW]));
        assert_eq!(room.forwarded, before);
        assert_eq!(room.members[0].pairs.links[0].trace.counts.window_streamed, 1);
        assert_eq!(room.members[1].got, packets[..DIRECT_WINDOW]);
        room.now = start + 2 * ACK_WAIT_MS - 1;
        room.pass();
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
        room.now = start + 2 * ACK_WAIT_MS;
        room.pass();
        assert_eq!(room.links(), [(1, 0), (1, 0)]);
        // The ninth was a lost datagram; the eight arrived once.
        assert_eq!(room.members[1].got, packets[..DIRECT_WINDOW]);
    }

    /// Ruling 828 conditions (b) and (c): a route that flaps. Each loss is one hedge, then a
    /// normal fallback on the second timeout; each return waits for the recovery schedule
    /// (an opening after the fall), and the openings stay inside the adapter's budget:
    /// the fast sends, then the steady sends per steady window (vendor recovery.rs). The
    /// steady debits can hold a return back; it still comes within two steady windows.
    #[test]
    fn a_flapping_route_returns_only_on_the_recovery_schedule() {
        const FAST_SENDS: usize = 12;
        const STEADY_SENDS: usize = 6;
        let steady = crate::p2p::participant::allocate::STEADY_WINDOW_MS;
        let (mut room, at) = lost(2);
        let (mut fall, mut gaps, mut n) = (at, Vec::new(), 0u16);
        for cycle in 0..6 {
            room.reach = true;
            let until = room.now + 2 * steady + 1_000;
            let healed = loop {
                assert!(room.now < until, "cycle {cycle}: no return within two steady windows; earlier returns after {gaps:?} ms");
                let next = room.now + 2 * STEP_MS;
                run_until(&mut room, next);
                n += 1;
                let (a, b) = (room.packet(0, 1, &n.to_be_bytes()), room.packet(1, 0, &n.to_be_bytes()));
                assert!(room.send(0, &a) && room.send(1, &b));
                if room.links() == [(1, 1), (1, 1)] { break room.now; }
            };
            gaps.push(healed - fall);
            let opened = probes_of(&room, 0, fall).into_iter().chain(probes_of(&room, 1, fall)).filter(|&probe| fall + probe <= healed).count();
            assert!(opened > 0, "cycle {cycle}: a return without a recovery opening");
            room.reach = false;
            let packet = room.packet(0, 1, b"flap");
            assert!(room.send(0, &packet));
            room.now += ACK_WAIT_MS;
            room.pass();
            assert_eq!(room.links(), [(1, 1), (1, 1)], "cycle {cycle}: one timeout keeps the route");
            // Ruling 1003 B2: the second strike needs a packet that went only straight.
            let packet = room.packet(0, 1, b"flap, straight");
            assert!(room.send(0, &packet));
            room.now += ACK_WAIT_MS;
            room.pass();
            assert_eq!(room.links(), [(1, 0), (1, 0)], "cycle {cycle}");
            assert_eq!(room.members[1].got.last(), Some(&packet));
            fall = room.now;
        }
        let span = usize::try_from((room.now - at).div_ceil(steady)).unwrap();
        for member in 0..2 {
            let openings = probes_of(&room, member, at).len();
            assert!(openings <= FAST_SENDS + STEADY_SENDS * span, "member {member}: {openings} openings in {span} windows; returns after {gaps:?} ms");
        }    }

    /// Ruling 1004 B: with eight unacknowledged the ninth goes sealed on the pair's stream
    /// lane, straight and once, and the path stays direct.
    #[test]
    fn eight_unacknowledged_packets_send_the_ninth_on_the_stream_lane_and_keep_the_path() {
        let mut room = direct();
        let packets: Vec<_> = (0..9u8).map(|n| room.packet(0, 1, &[n])).collect();
        room.lose = DIRECT_WINDOW;
        for packet in &packets[..8] { assert!(room.send(0, packet)); }
        room.pass();
        assert_eq!((room.members[0].pairs.links(), room.members[1].got.len()), ((1, 1), 0));
        let (now, mut sent) = (room.now, Vec::new());
        assert_eq!(room.members[0].pairs.route(&packets[8], now, &mut |path, frame| { sent.push(wire_of(path, frame)); true }), Some(true));
        assert!(matches!(sent.as_slice(), [Wire::Direct(..)]), "one sealed datagram straight");
        room.deliver(0, sent);
        assert_eq!(room.members[1].got, packets[8..]);
        assert_eq!(room.members[0].pairs.links(), (1, 1));
        let counts = room.members[0].pairs.links[0].trace.counts;
        assert_eq!((counts.window_streamed, counts.window_dropped), (1, 0));
    }

    #[test]
    fn a_frame_the_host_cannot_queue_stays_the_links_next() {
        let mut room = direct();
        let packets: Vec<_> = (0..9u8).map(|n| room.packet(0, 1, &[n])).collect();
        room.lose = usize::MAX;
        for packet in &packets[..8] { assert!(room.send(0, packet)); }
        // A packet too large for a pair frame sends the link back to the host (Ruling 1004
        // B: a ninth no longer does). The host's queue takes the word of that and the first
        // of the eight, and not the second.
        let large = room.packet(0, 1, &[7; PAIR_PAYLOAD_MAX]);
        let (now, mut sent, mut asked) = (room.now, Vec::new(), 0);
        let routed = room.members[0].pairs.route(&large, now, &mut |path, frame| {
            asked += 1;
            if asked < 3 { sent.push(wire_of(path, frame)); }
            asked < 3
        });
        // Nothing was tried behind the one that was not taken, and the large one was not
        // sent on any path.
        assert_eq!((routed, asked, sent.len()), (Some(false), 3, 2));
        room.deliver(0, sent);
        assert_eq!(room.members[1].got, packets[..1]);
        // It does not pass the seven on a second try either.
        assert_eq!(room.members[0].pairs.route(&large, now, &mut |_, _| false), Some(false));
        // Once the queue takes frames again, the seven go first, as they were sealed, and the
        // large one goes to the host as it is.
        let mut sent = Vec::new();
        assert_eq!(room.members[0].pairs.route(&large, now, &mut |path, frame| { sent.push(wire_of(path, frame)); true }), None);
        room.deliver(0, sent);
        room.routed(0, large.clone());
        assert_eq!(room.members[1].got, [&packets[..8], &[large][..]].concat());
    }

    #[test]
    fn a_large_packet_waits_behind_what_the_link_still_owes() {
        let mut room = direct();
        let (small, large) = (room.packet(0, 1, b"first"), room.packet(0, 1, &[7; PAIR_PAYLOAD_MAX]));
        room.lose = 1;
        assert!(room.send(0, &small));
        assert!(room.members[1].got.is_empty());
        // The large one goes to the host as it is, behind the lost one's sealed bytes.
        let (now, mut sent) = (room.now, Vec::new());
        assert_eq!(room.members[0].pairs.route(&large, now, &mut |path, frame| { sent.push(wire_of(path, frame)); true }), None);
        assert!(sent.iter().all(|wire| matches!(wire, Wire::Hub(..))));
        room.deliver(0, sent);
        assert_eq!(room.members[1].got, [small]);
        assert_eq!(room.links(), [(1, 0), (1, 0)]);
    }

    /// Participant relay consent (plan step S3): one member's relay turn; `sink` says
    /// whether the host's queue takes a frame. What it offered, and what was taken.
    impl Room {
        fn relay_turn(&mut self, index: usize, sink: bool) -> (Vec<Vec<u8>>, Vec<Wire>) {
            let (now, member) = (self.now, &mut self.members[index]);
            let (mut offered, mut taken) = (Vec::new(), Vec::new());
            member.pairs.participate(now, &mut |path, frame| {
                offered.push(frame.to_vec());
                if sink { taken.push(wire_of(path, frame)); }
                sink
            });
            (offered, taken)
        }

        fn coordinator(&self) -> &consent::Coordinator {
            self.hub.participant.as_deref().and_then(|party| party.coordinator.as_deref()).unwrap()
        }

        /// The coordinator's pool allows the member at `index` to relay.
        fn pooled(&self, index: usize) -> bool {
            let roster = self.members[index].pairs.roster.unwrap();
            self.coordinator().pool().consent().allows(&roster, self.members[index].id)
        }

        /// The snapshot the member at `index` holds allows the member at `of` to relay.
        fn snapshot_of(&self, index: usize, of: usize) -> Option<bool> {
            let pairs = &self.members[index].pairs;
            let consent = pairs.participant.as_deref()?.member.consent()?;
            Some(consent.allows(&pairs.roster?, self.members[of].id))
        }
    }

    fn intent(wire: &Wire) -> bool {
        matches!(wire, Wire::Host(frame) if frame.len() == eden_mainline_adapter::secure::member_control::RELAY_INTENT_BYTES && frame.starts_with(b"EDMI\x01\x0c"))
    }

    #[test]
    fn relay_consent_is_off_by_default_and_sends_nothing() {
        let mut room = Room::of(3);
        room.settle();
        // Every member took part from its first roster, and the coordinator holds a pool.
        assert!(room.members.iter().all(|member| member.pairs.participant.is_some()));
        assert!(room.hub.participant.as_deref().is_some_and(|party| party.coordinator.is_some()));
        for _ in 0..3 {
            for index in 0..3 { assert_eq!(room.relay_turn(index, true).0, Vec::<Vec<u8>>::new()); }
            room.now += 1_000;
        }
        // Nobody consents and nobody is told a snapshot.
        assert_eq!(room.announce(), Announced::default());
        assert!((0..3).all(|index| !room.pooled(index) && room.snapshot_of(index, index).is_none()));
    }

    #[test]
    fn a_full_reliable_budget_defers_a_snapshot_without_retiring_any_member() {
        let mut room = Room::of(2);
        room.settle();
        room.members[0].pairs.relay_consent(true);
        let (_, taken) = room.relay_turn(0, true);
        room.deliver(0, taken);
        assert!(room.pooled(0));
        let budget = crate::reliable::Budget::default();
        let full = budget.packet(&vec![0; 1024 * 1024]).unwrap();
        assert!(!budget.fits(1 + RELAY_CONSENT_BYTES));
        room.hub.announce(&budget, Some(room.generation), HOST, &mut |_| true,
            &mut |_, _| panic!("a full queue must not reach send_member"));
        assert!(room.hub.seats.iter().all(|seat| !seat.retired && seat.consent.is_none()));
        drop(full);
        room.announce();
        assert!((0..2).all(|i| room.snapshot_of(i, 0) == Some(true)));
    }

    #[test]
    fn an_on_row_says_one_intent_and_off_one_withdrawal() {
        let mut room = Room::of(3);
        room.settle();
        room.members[0].pairs.relay_consent(true);
        let (offered, taken) = room.relay_turn(0, true);
        assert_eq!(offered.len(), 1);
        assert!(taken.len() == 1 && intent(&taken[0]), "one 49-byte kind-12 frame on the member control");
        // Said once: nothing more in this generation.
        assert!(room.relay_turn(0, true).0.is_empty());
        room.deliver(0, taken);
        assert!(room.pooled(0) && !room.pooled(1));
        // Every member is told the room's snapshot once.
        room.announce();
        assert!((0..3).all(|index| room.snapshot_of(index, 0) == Some(true) && room.snapshot_of(index, 1) == Some(false)));
        assert!(room.hub.seats.iter().all(|seat| seat.consent.is_some()));
        // The coordinator never consents for itself.
        let roster = room.members[0].pairs.roster.unwrap();
        assert!(!room.coordinator().pool().consent().allows(&roster, roster.coordinator()));
        // Off: one explicit withdrawal of what the coordinator took.
        room.members[0].pairs.relay_consent(false);
        let (offered, taken) = room.relay_turn(0, true);
        // The old revision would already be stale behind this withdrawal.
        assert!(offered.len() == 1 && intent(&taken[0]));
        assert!(room.relay_turn(0, true).0.is_empty());
        room.deliver(0, taken);
        assert!(!room.pooled(0));
        room.announce();
        assert!((0..3).all(|index| room.snapshot_of(index, 0) == Some(false)));
        assert_eq!(room.coordinator().ignored, 0);
    }

    #[test]
    fn an_intent_the_sink_did_not_take_is_decided_again_and_a_revoked_one_never_goes_out() {
        let mut room = Room::of(2);
        room.settle();
        room.members[0].pairs.relay_consent(true);
        // The host's queue is full: offered, not taken, not counted as said.
        assert_eq!(room.relay_turn(0, false).0.len(), 1);
        assert_eq!(room.members[0].pairs.participant.as_deref().unwrap().member.sent, 0);
        // Revoked before the next pass: nothing goes out, now or later.
        room.members[0].pairs.relay_consent(false);
        for _ in 0..3 { assert!(room.relay_turn(0, true).0.is_empty()); }
        assert!(!room.pooled(0));
        // On again, and the queue takes it: one intent, freshly sealed, and it counts.
        room.members[0].pairs.relay_consent(true);
        let (offered, taken) = room.relay_turn(0, true);
        assert_eq!(offered.len(), 1);
        room.deliver(0, taken);
        assert!(room.pooled(0) && room.coordinator().ignored == 0);
    }

    #[test]
    fn the_coordinator_counts_stale_replayed_and_malformed_intents_and_a_new_roster_is_told_once_more() {
        let mut room = Room::of(2);
        room.settle();
        room.members[0].pairs.relay_consent(true);
        let (_, stale) = room.relay_turn(0, true);
        let copy = match &stale[0] { Wire::Host(frame) => frame.clone(), _ => unreachable!() };
        // A third member joins before the intent arrives: it names the old generation.
        room.join(3);
        room.deliver(0, stale);
        assert!(!room.pooled(0));
        assert_eq!(room.coordinator().ignored, 1);
        // The new roster: said once more under it, and counted.
        let (offered, taken) = room.relay_turn(0, true);
        assert_eq!(offered.len(), 1);
        room.deliver(0, taken);
        assert!(room.pooled(0) && room.relay_turn(0, true).0.is_empty());
        // The stale frame again and a malformed one: ignored, counted.
        let mut malformed = copy.clone();
        malformed.pop();
        room.deliver(0, vec![Wire::Host(copy), Wire::Host(malformed)]);
        assert_eq!(room.coordinator().ignored, 3);
        assert!(room.pooled(0));
    }

    #[test]
    fn returning_intent_survives_the_full_pass_and_an_older_greeting_catching_up() {
        // Use live admitted controls for the pool. Model two returning seats after
        // the note checks, one greeted before a departure and one greeted after it.
        let mut room = Room::of(3);
        room.settle();
        room.hub.taken = Some(room.now);
        room.hub.activated();
        for seat in &mut room.hub.seats[..2] {
            seat.kept = true;
            seat.away = true;
            seat.proved = true;
        }
        let gone = room.seats.pop().unwrap();
        assert!(room.host.release_seat(SeatId::from_raw(gone).unwrap()));
        room.hub.released(gone);
        room.members.pop().unwrap();
        room.generation += 1;

        // No full announce pass yet. The new greeting must already have a pool
        // that takes this generation's one authenticated On intent.
        let greeting = room.hub.greet(room.seats[0], Some(room.generation), HOST).unwrap();
        let member = &mut room.members[0];
        for frame in greeting {
            member.pairs.control(&frame[1..], member.room, room.now, &mut noise, &mut |_, _| true).unwrap();
        }
        assert!(room.hub.rejoined(room.seats[0]));
        member.pairs.relay_consent(true);
        let (_, sent) = room.relay_turn(0, true);
        assert_eq!(sent.iter().filter(|wire| intent(wire)).count(), 1);
        room.deliver(0, sent);
        assert!(room.pooled(0));
        let snapshot = room.coordinator().pool().consent();
        room.announce();
        assert_eq!(room.snapshot_of(0, 0), Some(true));

        // The other Join is late. Catch it up without resetting that same pool.
        assert!(room.hub.rejoined(room.seats[1]));
        assert_eq!(room.hub.announced, 0);
        room.announce();
        assert!(room.coordinator().pool().consent() == snapshot);
        assert_eq!(room.snapshot_of(1, 0), Some(true));
    }

    #[test]
    fn nothing_about_consent_is_sent_while_handing_over_queued_or_leaving() {
        let mut room = Room::of(2);
        room.settle();
        room.members[0].pairs.relay_consent(true);
        // The creator hands the room over (or this guest follows a new host): held.
        let now = room.now;
        room.members[0].pairs.succession = Some(Box::new(Succession { since: now, ..Default::default() }));
        assert!(room.relay_turn(0, true).0.is_empty());
        room.members[0].pairs.succession = None;
        // Something older for the host still waits: it goes first.
        room.members[0].pairs.outbox.push_back(STAYED.into());
        assert!(room.relay_turn(0, true).0.is_empty());
        room.members[0].pairs.outbox.clear();
        // Taken once, then the guest leaves: nothing more, not even a withdrawal.
        let (_, taken) = room.relay_turn(0, true);
        assert_eq!(taken.len(), 1);
        room.members[0].pairs.leave();
        room.members[0].pairs.relay_consent(false);
        assert!(room.relay_turn(0, true).0.is_empty());
        room.members[0].pairs.relay_consent(true);
        assert!(room.relay_turn(0, true).0.is_empty());
    }

    /// Participant relay seams (plan step S1): a guest's relay envelope from `nonce`.
    fn envelope(nonce: Nonce) -> Vec<u8> { participant::envelope_with(nonce, 40) }

    fn stranger() -> SocketAddrV4 { SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 9), 40_000) }

    /// Step S5: the forwarder on real rooms, and the test-only direct block.
    mod forward;

    /// Step S6: route reports, selection, allocation and grants on real rooms.
    mod allocate;

    /// Step S6c (Ruling 814): proved legs from the core's reachability collection.
    mod reach;

    /// Step S7: return to direct, departure, consent Off and the release (EDMI 16).
    mod release;

    /// Step S8a: a four-seat SecureRendezvous room whose B–D pair is relayed through C, for
    /// standby grants under a real freeze and Prepare.
    mod secure_room;

    /// R828 ACK-path trace: the per-link counters and lines on real rooms.
    mod ack_counters;

    /// Ruling 835: a guest pair that was never direct is relayed like a fallen pair.
    mod never_direct;

    /// Ruling 835: the successor by demonstrated reachability, and the safe cancel.
    mod successor;

    /// R846: the on-demand reachability ask on the real secure room.
    mod on_demand;

    /// Ruling 1002 (G2): a guest's game broadcast, once per member by one route.
    mod stream;

    /// N9 (Ruling 1077 B): a guest that follows the member that took the room, through the
    /// real hand-over and the new host's roster and map.
    mod handover_follower;

    /// 0.3.4, console take B2: the new host's invitation against the retired creator's roster.
    mod handover_order;

    /// 0.3.4: the same four players through one change of the host after the other.
    mod rehost;

    /// Rulings 1003 B and 1004 A/B: loss and delay keep a healthy direct path.
    mod loss_rules;

    /// Ruling 1006 (G7): gameplay through a consenting guest.
    mod relay_stream;

    /// Ruling 1250 Goal B: a healthy return drains the copies already on their way.
    mod return_drain;

    /// FFI-CHANGES-batch1 row 5: a return to direct by a late ACCEPT or by the peer's stream.
    mod direct_again;

    /// Ruling 1250 Goal A: the creator's own pair links.
    mod creator_links;

    /// 0.3.2: joining through a room member (no direct leg, control buffer, refused control).
    mod admission;

    /// co11: a carried member's direct creator pair on the creator's room tuple.
    mod carried_creator_direct;

    /// b4: a direct seat at an SSC creator: ENet's datagrams plain until the core seals them.
    mod direct_seat_paths;

    /// R1332 5: a tunneled member's room connection with the tunnel's limits.
    mod tunnel_limits;

    /// Ruling 1342: room pairs from the room-route step only; a carried seat's collection.
    mod room_step;

    /// 0.3.2 volunteering: the pass's outside places, nominations after a full room, reclaim.
    mod volunteer;

    /// Ruling 808: both forwarding grant slots are watched, each by its own nonce and only from
    /// its own endpoints; a promotion moves the standby slot to current, a withdrawal clears.
    /// (No SSC caller installs a standby grant before plan step S8a, so the slots are set as
    /// `Pairs::watch` derives them from `RelayForwarder::grant_nonce(false/true)`.)
    #[test]
    fn both_forwarding_slots_are_watched_by_nonce_and_endpoints_and_follow_promotion_and_withdrawal() {
        let at = |last: u8| SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, last), 40_000);
        let (x, y, z) = (at(1), at(2), at(3));
        let (current, standby) = ([5; 16], [6; 16]);
        let inbox = Inbox::new();
        inbox.relay_from([Some((current, [Some(x), Some(y)])), Some((standby, [Some(x), Some(z)])), None]);
        assert!(inbox.offer_relay(y, &envelope(current)), "current grant, its endpoint");
        assert!(inbox.offer_relay(z, &envelope(standby)), "standby grant registered before any envelope");
        assert!(!inbox.offer_relay(z, &envelope(current)), "an endpoint of the other grant only");
        assert!(!inbox.offer_relay(y, &envelope(standby)));
        assert!(!inbox.offer_relay(x, &envelope([7; 16])), "an endpoint's address alone keeps nothing");
        assert!(!inbox.offer_relay(stranger(), &envelope(current)), "a nonce alone keeps nothing");
        assert_eq!(inbox.relay_dropped(), 4);
        assert!(inbox.take().is_none(), "transit never enters the own lane");
        // Promotion: the standby grant is now current, the old current grant is gone. What the
        // transit lane held under the old slots is dropped and counted.
        inbox.relay_from([Some((standby, [Some(x), Some(z)])), None, None]);
        assert_eq!(inbox.relay_dropped(), 6);
        assert!(inbox.transit().is_none());
        assert!(inbox.offer_relay(z, &envelope(standby)));
        assert!(!inbox.offer_relay(y, &envelope(current)));
        // Withdrawal: both slots clear; nothing more is kept and the lane is emptied.
        inbox.relay_from([None, None, None]);
        assert_eq!(inbox.relay_dropped(), 8);
        assert!(!inbox.offer_relay(z, &envelope(standby)));
        assert!(inbox.transit().is_none() && inbox.take().is_none());
    }

    /// Ruling 1006 C1: the gameplay envelopes this member carries wait in the pass's own lane,
    /// and stay what transit always was there: our own packets take their place, never the
    /// reverse.
    #[test]
    fn a_volunteers_own_packets_displace_the_gameplay_it_carries() {
        let at = |last: u8| SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, last), 40_000);
        let (x, y) = (at(1), at(2));
        let (grant, own) = ([5; 16], [7; 16]);
        let inbox = Inbox::new();
        let mut nonces = [[0; 16]; NONCES];
        nonces[0] = own;
        inbox.watch([[0; MEMBER_ID]; LINKS], nonces, false);
        inbox.relay_from([Some((grant, [Some(x), Some(y)])), None, None]);
        let mut carried = envelope(grant);
        carried[6] = FrameClass::Stream as u8;
        for _ in 0..HELD { assert!(inbox.offer_relay(x, &carried)); }
        assert!(!inbox.offer_relay(x, &carried), "the pass is full for what it carries");
        let dropped = inbox.relay_dropped();
        // Our own envelope still gets in; one carried envelope makes room for it, counted.
        assert!(inbox.offer_relay(stranger(), &envelope(own)), "carried gameplay kept our own packet out");
        assert_eq!(inbox.relay_dropped(), dropped + 1);
        let mut kept = Vec::new();
        while let Some((_, datagram)) = inbox.take() { kept.push(datagram.to_vec()); }
        assert_eq!(kept.len(), HELD);
        assert_eq!(kept.iter().filter(|datagram| **datagram == envelope(own)).count(), 1);
    }

    #[test]
    fn room_routing_keeps_our_gameplay_ahead_of_a_full_forwarding_queue() {
        let at = |last| SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, last), 40_000);
        let inbox = Inbox::new();
        let grant = [5; 16];
        let own = [7; 16];
        let mut nonces = [[0; 16]; NONCES];
        nonces[0] = own;
        inbox.watch([[0; MEMBER_ID]; LINKS], nonces, true);
        inbox.relay_from([Some((grant, [Some(at(1)), Some(at(2))])), None, None]);
        let mut carried = envelope(grant);
        carried[6] = FrameClass::Stream as u8;
        for _ in 0..HELD { assert!(inbox.offer_relay(at(1), &carried)); }
        assert!(inbox.offer_relay(at(3), &envelope(own)));
        assert_eq!(inbox.take().unwrap().1.as_ref(), envelope(own));
        assert!(inbox.take().is_none(), "no forwarded packets ahead of own work");
        assert_eq!(std::iter::from_fn(|| inbox.transit()).count(), HELD - 1);
        assert_eq!(inbox.relay_dropped(), 1);
    }

    #[test]
    fn a_relay_envelope_under_an_unknown_nonce_is_dropped_and_counted() {
        let inbox = Inbox::new();
        // Every envelope is the seam's, well-formed or not: offer says so, and the gate
        // then leaves it out of the room transport.
        assert!(inbox.offer(stranger(), &envelope([7; 16])));
        assert!(inbox.offer(stranger(), b"EDMR\x01short"));
        assert!(inbox.offer(stranger(), &envelope([0; 16])));
        assert!(inbox.take().is_none());
        assert_eq!(inbox.relay_dropped(), 3);
        // Under a watched grant nonce it is kept for the participant; another is not.
        let mut nonces = [[0; 16]; NONCES];
        nonces[0] = [7; 16];
        inbox.watch([[0; MEMBER_ID]; LINKS], nonces, false);
        assert!(inbox.offer(stranger(), &envelope([7; 16])));
        assert!(inbox.offer(stranger(), &envelope([8; 16])));
        assert_eq!(inbox.relay_dropped(), 4);
        assert_eq!(inbox.take().map(|(_, datagram)| datagram.to_vec()), Some(envelope([7; 16])));
        // A nonce no longer watched takes what is still held with it.
        assert!(inbox.offer(stranger(), &envelope([7; 16])));
        inbox.watch([[0; MEMBER_ID]; LINKS], [[0; 16]; NONCES], false);
        assert!(inbox.take().is_none());
        assert_eq!(inbox.relay_dropped(), 5, "revoked queued envelope counted once");
        // The room transport's own datagrams are still not the inbox's.
        assert!(!inbox.offer(stranger(), &[0x80; 60]));
        assert_eq!(participant::gate(stranger(), &envelope([8; 16]), Some(&inbox)), Some(false));
        assert_eq!(participant::gate(stranger(), &[0x80; 60], Some(&inbox)), None);
    }

    #[test]
    fn relay_envelopes_and_pair_datagrams_share_one_pass_of_thirty_two() {
        let inbox = Inbox::new();
        let pair = [5; MEMBER_ID];
        let mut pairs = [[0; MEMBER_ID]; LINKS];
        pairs[0] = pair;
        let mut nonces = [[0; 16]; NONCES];
        nonces[0] = [7; 16];
        inbox.watch(pairs, nonces, false);
        let mut data = vec![0; PAIR_OVERHEAD + 8];
        data[..5].copy_from_slice(b"EDMT\x02");
        data[8..24].copy_from_slice(&pair);
        for _ in 0..20 { assert!(inbox.offer(stranger(), &data)); }
        for _ in 0..20 { assert!(inbox.offer(stranger(), &envelope([7; 16]))); }
        let mut held = 0;
        while inbox.take().is_some() { held += 1; }
        assert_eq!(held, HELD);
        // The eight envelopes past the budget are counted, never queued.
        assert_eq!(inbox.relay_dropped(), 8);
    }

    #[test]
    fn the_direct_path_is_byte_for_byte_the_same_and_never_calls_into_a_participant() {
        // Two identical rooms; in the second both guests hold participant state.
        let (mut plain, mut party) = (direct(), direct());
        // Since step S3 every member holds participant state from its first roster: the
        // first room drops it, so the comparison is still with and without.
        for member in &mut plain.members { member.pairs.participant = None; }
        for member in &mut party.members {
            member.pairs.participant = Some(Participant::holding([7; 16]));
            member.pairs.watch();
        }
        let before = participant::calls();
        // What was sent (on the Direct arm?) and what the other guest read.
        type Seen = (Vec<(bool, Vec<u8>)>, Vec<Vec<u8>>);
        let mut seen: Vec<Seen> = Vec::new();
        for room in [&mut plain, &mut party] {
            let (packet, now) = (room.packet(0, 1, b"direct and unchanged"), room.now);
            let mut sent = Vec::new();
            let routed = room.members[0].pairs.route(&packet, now, &mut |path, frame| {
                sent.push((matches!(path, Path::Direct(_)), frame.to_vec()));
                true
            });
            assert_eq!(routed, Some(true));
            assert!(sent.iter().all(|(direct, _)| *direct), "the Direct arm only");
            // The other guest reads them on the direct path.
            let (from, member) = (room.members[0].socket, &mut room.members[1]);
            for (_, frame) in &sent { assert!(member.pairs.inbox().offer(from, frame)); }
            let mut got = Vec::new();
            while let Some(packet) = member.pairs.direct(now, &mut noise, &mut |_, _| true) { got.push(packet.to_vec()); }
            assert_eq!(got, std::slice::from_ref(&packet));
            room.members[0].pairs.tick(now, &mut |_, _| true);
            seen.push((sent, got));
        }
        assert_eq!(participant::calls(), before, "no participant call on route, direct or tick");
        assert_eq!(seen[0], seen[1], "the same bytes with or without participant state");
        // The counter does count: an envelope under the held nonce reaches the participant.
        let member = &mut party.members[1];
        assert!(member.pairs.inbox().offer(stranger(), &envelope([7; 16])));
        assert!(member.pairs.direct(party.now, &mut noise, &mut |_, _| true).is_none());
        assert_eq!(participant::calls(), before + 1);
        // The pass's relay turn: a call with participant state, none without it.
        member.pairs.participate(party.now, &mut |_, _| true);
        plain.members[1].pairs.participate(plain.now, &mut |_, _| true);
        assert_eq!(participant::calls(), before + 2);
        // Step S5: an envelope the inbox kept but no carrier and no forwarder took is counted.
        assert_eq!((party.members[1].pairs.relay_dropped(), plain.members[1].pairs.relay_dropped()), (1, 0));
        // A relay envelope leaves like a direct datagram (the room's carry writes both alike).
        assert!(matches!(wire_of(Path::Via(stranger()), b"EDMR"), Wire::Direct(to, _) if to == stranger()));
    }

    /// Participant relay, step S4: members 0 (B) and 2 (D) whose direct route is given up,
    /// and member 1 (C) relaying for them with the core's own forwarder as the pass-through
    /// fixture (the product forwarder is step S5). Consent and grants come from the core's
    /// pool through the host's real sealed seat channels; B's and D's grants arrive through
    /// `Pairs::control` as any host control frame does.
    struct Relayed {
        room: Room,
        forwarder: Box<relay::RelayForwarder>,
        roster: Roster,
        consent: relay::Consent,
        /// The relay's two legs, in the grant's endpoint order.
        endpoints: [Id; 2],
    }

    use eden_mainline_adapter::secure::relay;
    const B: usize = 0;
    const C: usize = 1;
    const D: usize = 2;

    /// Three settled members, then B's link to D gives its direct route up (the socket
    /// takes nothing for it): both ends go to the host path. The packet that did it is
    /// delivered through the host.
    fn hub_pair() -> Room { give_up_direct(Room::of(3)) }

    /// As `hub_pair`, in a room of three members already joined.
    fn give_up_direct(mut room: Room) -> Room {
        room.settle();
        assert!(room.members.iter().all(|member| member.pairs.links.iter().all(|link| !link.ended)));
        let d_room = room.members[D].room;
        let (packet, now, mut sent) = (room.addressed(B, d_room, b"direct given up"), room.now, Vec::new());
        assert_eq!(room.members[B].pairs.route(&packet, now, &mut |path, frame| match path {
            Path::Direct(_) | Path::Via(_) | Path::Host | Path::Room => false,
            Path::Hub(_) => { sent.push(wire_of(path, frame)); true }
        }), Some(true));
        room.deliver(B, sent);
        assert_eq!(room.members[D].got, [packet]);
        room.members[D].got.clear();
        let (b, d) = (room.members[B].id, room.members[D].id);
        assert!(room.members[B].pairs.links.iter().any(|link| link.member == d && link.on_host()));
        assert!(room.members[D].pairs.links.iter().any(|link| link.member == b && link.on_host()));
        room
    }

    fn seat_control<'r>(room: &'r mut Room, member: &Id) -> &'r mut MemberControl {
        &mut room.hub.seats.iter_mut().find(|seat| seat.member == *member).unwrap().control
    }

    impl Relayed {
        fn new(mut room: Room) -> Self {
            let mut wire = vec![0; 1024];
            let roster = room.members[B].pairs.roster.unwrap();
            let grant = room.members[B].pairs.control.grant();
            let mut pool = relay::AllocationPool::new(roster, grant.room, grant.coordinator_generation, 4).unwrap();
            let [b, c, d] = [B, C, D].map(|index| room.members[index].id);
            // C consents (EDMI 12 on its sealed channel); every member opens the snapshot (13).
            let n = room.members[C].pairs.control.seal_relay_intent(true, &mut wire).unwrap();
            let intent = seat_control(&mut room, &c).open_relay_intent(&wire[..n]).unwrap();
            assert_eq!(pool.record_intent(intent), Some(true));
            let mut consents = Vec::new();
            for index in [B, C, D] {
                let id = room.members[index].id;
                let n = seat_control(&mut room, &id).seal_relay_consent(pool.consent(), &mut wire).unwrap();
                consents.push(room.members[index].pairs.control.open_relay_consent(&wire[..n]).unwrap());
            }
            let options = [relay::RouteOption { relay: c, leg_rtt_ms: [5, 5], spare_bytes_per_second: 16_000 }];
            let mut seed = 5u32;
            let slot = pool.allocate([b, d], &options, &mut |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) }).unwrap();
            // B and D: the grant arrives as a host control frame (EDMI 14).
            for (index, consent) in [(B, consents[0]), (D, consents[2])] {
                let id = room.members[index].id;
                let n = pool.seal_grant(slot, seat_control(&mut room, &id), &mut wire).unwrap();
                let (own, now, member) = (room.members[index].room, room.now, &mut room.members[index]);
                let mut party = Participant::new();
                party.consented(consent);
                member.pairs.participant = Some(party);
                assert_eq!(member.pairs.control(&wire[..n], own, now, &mut noise, &mut |_, _| panic!("a grant sends nothing")), Ok(()));
                let far = if index == B { d } else { b };
                let party = member.pairs.participant.as_deref_mut().unwrap();
                assert_eq!(party.carrier(0).and_then(|carrier| carrier.route()), Some((far, c)));
            }
            // C: the pass-through fixture takes its own copy.
            let n = pool.seal_grant(slot, seat_control(&mut room, &c), &mut wire).unwrap();
            let mut forwarder = relay::RelayForwarder::new(c);
            forwarder.set_consent(true);
            assert!(forwarder.install(&mut room.members[C].pairs.control, consents[1], &wire[..n]).is_some());
            let mut endpoints = [b, d];
            endpoints.sort_unstable();
            Self { room, forwarder, roster, consent: consents[1], endpoints }
        }

        fn index_of(&self, socket: SocketAddrV4) -> usize { self.room.members.iter().position(|member| member.socket == socket).unwrap() }

        /// The relay's hop: what reached C from `from` (envelopes to C's socket) is
        /// forwarded; None when the forwarder did not take it. Every forwarded envelope.
        fn hop(&mut self, from: usize, envelope: &[u8]) -> Vec<(usize, Vec<u8>)> {
            let (source, now) = (self.room.members[from].socket, self.room.now);
            let (roster, consent, [e0, e1]) = (self.roster, self.consent, self.endpoints);
            let (first, second) = ends(&mut self.room.members[C].pairs.links, &e0, &e1).unwrap();
            let legs = [first.session.relay_leg().unwrap(), second.session.relay_leg().unwrap()];
            if !self.forwarder.receive((&roster, consent), legs, source, envelope, false) { return Vec::new(); }
            let (mut scratch, mut out) = (vec![0; relay::MAX_FRAME], Vec::new());
            while self.forwarder.dispatch((&roster, consent), legs, now, &mut scratch, false, |to, frame| { out.push((to, frame.to_vec())); true }).is_some() {}
            out.into_iter().map(|(to, frame)| (self.index_of(to), frame)).collect()
        }

        /// An envelope from C at the member `to`: its inbox, then its pass's datagrams.
        /// What it sent in answer.
        fn arrive(&mut self, to: usize, envelope: &[u8]) -> Vec<Wire> {
            let (c, now, mut sent) = (self.room.members[C].socket, self.room.now, Vec::new());
            let member = &mut self.room.members[to];
            assert!(member.pairs.inbox().offer(c, envelope));
            while let Some(got) = member.pairs.direct(now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true }).map(<[u8]>::to_vec) {
                member.got.push(got);
            }
            sent
        }

        /// What `from` sent: envelopes to C go through the relay to their endpoint (and
        /// what that sends back, until nothing is left); the rest is counted and returned.
        fn carry(&mut self, from: usize, sent: Vec<Wire>) -> Vec<(usize, Wire)> {
            let c = self.room.members[C].socket;
            let (mut work, mut other) = (VecDeque::from([(from, sent)]), Vec::new());
            while let Some((from, sent)) = work.pop_front() {
                for wire in sent {
                    match wire {
                        Wire::Direct(to, frame) if to == c && frame.starts_with(b"EDMR") => {
                            assert!(frame.starts_with(b"EDMR\x01") && frame.len() <= relay::MAX_FRAME);
                            for (to, frame) in self.hop(from, &frame) { work.push_back((to, self.arrive(to, &frame))); }
                        }
                        wire => other.push((from, wire)),
                    }
                }
            }
            other
        }

        /// Both endpoints' relay turns until their paths are proved.
        fn prove(&mut self) {
            for _ in 0..8 {
                // Both turns first (each end watches its nonce from install on).
                let mut turns = Vec::new();
                for index in [D, B] {
                    let (now, mut sent) = (self.room.now, Vec::new());
                    self.room.members[index].pairs.participate(now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
                    turns.push((index, sent));
                }
                for (index, sent) in turns { assert!(self.carry(index, sent).is_empty(), "proofs go through the relay only"); }
                if [B, D].iter().all(|&index| self.proved(index)) { return; }
                self.room.now += 1;
            }
            panic!("the relay path was not proved");
        }

        fn proved(&mut self, index: usize) -> bool {
            self.room.members[index].pairs.participant.as_deref_mut().and_then(|party| party.carrier(0)).is_some_and(|carrier| carrier.proved())
        }

        /// D acknowledges the packet that moved the pair to the host (`hub_pair`): B's
        /// delivery window toward D starts empty.
        fn acknowledged(&mut self) {
            let ack = self.turn(D);
            for (from, wire) in self.carry(D, ack) { self.room.deliver(from, vec![wire]); }
            let d = self.room.members[D].id;
            assert!(self.room.members[B].pairs.links.iter().any(|link| link.member == d && !link.session.awaiting_delivery()));
        }

        /// The member at `from` sends `payload` to the member at `to`: what it sent.
        fn send(&mut self, from: usize, to: usize, payload: &[u8]) -> (Option<bool>, Vec<Wire>) {
            let (packet, now, mut sent) = (self.room.packet(from, to, payload), self.room.now, Vec::new());
            let routed = self.room.members[from].pairs.route(&packet, now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
            (routed, sent)
        }

        /// One pass of tick and relay turn at the member at `index`: what was sent.
        fn turn(&mut self, index: usize) -> Vec<Wire> {
            let (now, mut sent) = (self.room.now, Vec::new());
            let member = &mut self.room.members[index];
            member.pairs.tick(now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
            member.pairs.participate(now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
            sent
        }
    }

    fn envelopes(sent: &[Wire]) -> Vec<Vec<u8>> {
        sent.iter().filter_map(|wire| match wire { Wire::Direct(_, frame) if frame.starts_with(b"EDMR") => Some(frame.clone()), _ => None }).collect()
    }

    fn hub_frames(sent: &[Wire]) -> usize { sent.iter().filter(|wire| matches!(wire, Wire::Hub(..))).count() }

    /// Ruling 808: an endpoint watches its grant's nonce from install on, so the far end's
    /// first proof is answered even when it arrives before this end sent any.
    #[test]
    fn an_endpoint_watches_its_grant_nonce_from_install_before_its_first_proof() {
        let mut relayed = Relayed::new(hub_pair());
        let nonce = |relayed: &Relayed, index: usize| relayed.room.members[index].pairs.participant.as_deref().unwrap().nonces()[0];
        assert_ne!(nonce(&relayed, B), [0; 16], "registered at install");
        assert_eq!(nonce(&relayed, B), nonce(&relayed, D), "one grant, one nonce");
        let dropped = relayed.room.members[B].pairs.relay_dropped();
        // Only D turns: its first proof reaches B, which has sent nothing yet.
        let (now, mut sent) = (relayed.room.now, Vec::new());
        relayed.room.members[D].pairs.participate(now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
        let proofs = envelopes(&sent);
        assert_eq!(proofs.len(), 1);
        let forwarded = relayed.hop(D, &proofs[0]);
        assert_eq!(forwarded.len(), 1);
        assert_eq!(forwarded[0].0, B);
        let answer = relayed.arrive(B, &forwarded[0].1);
        assert_eq!(envelopes(&answer).len(), 1, "B answers through the relay");
        assert_eq!(relayed.room.members[B].pairs.relay_dropped(), dropped, "nothing dropped for an unknown nonce");
        // The answer goes on through the relay as before; proving does not change the nonce.
        let before = nonce(&relayed, B);
        assert!(relayed.carry(B, answer).is_empty(), "proof flights go through the relay only");
        assert_eq!(nonce(&relayed, B), before);
    }

    #[test]
    fn a_relayed_pair_carries_sealed_frames_end_to_end_through_the_relay_and_not_the_host() {
        let mut relayed = Relayed::new(hub_pair());
        relayed.prove();
        // Both nonces are watched now; the host saw nothing of the proof.
        for index in [B, D] { assert_ne!(relayed.room.members[index].pairs.participant.as_deref().unwrap().nonces()[0], [0; 16]); }
        let dropped = [B, D].map(|index| relayed.room.members[index].pairs.relay_dropped());
        let packet = relayed.room.packet(B, D, b"through the relay");
        let (routed, sent) = relayed.send(B, D, b"through the relay");
        assert_eq!(routed, Some(true));
        assert_eq!((hub_frames(&sent), envelopes(&sent).len()), (0, 1), "the relay, not the host");
        // The relay reads only the pair's sealed frame: the room packet is not in its clear.
        let envelope = envelopes(&sent).remove(0);
        assert!(!envelope.windows(17).any(|bytes| bytes == b"through the relay"));
        assert_eq!(hub_frames(&relayed.carry(B, sent).into_iter().map(|(_, wire)| wire).collect::<Vec<_>>()), 0);
        assert_eq!(relayed.room.members[D].got, std::slice::from_ref(&packet));
        // D's acknowledgement goes back through the relay too, on its turn.
        let sent = relayed.turn(D);
        assert_eq!(hub_frames(&sent), 0);
        assert_eq!(hub_frames(&relayed.carry(D, sent).into_iter().map(|(_, wire)| wire).collect::<Vec<_>>()), 0);
        let d = relayed.room.members[D].id;
        assert!(!relayed.room.members[B].pairs.links.iter().find(|link| link.member == d).unwrap().session.awaiting_delivery());
        // The other way as well.
        let (routed, sent) = relayed.send(D, B, b"and back");
        assert_eq!((routed, hub_frames(&sent)), (Some(true), 0));
        assert_eq!(hub_frames(&relayed.carry(D, sent).into_iter().map(|(_, wire)| wire).collect::<Vec<_>>()), 0);
        assert_eq!(relayed.room.members[B].got, [relayed.room.packet(D, B, b"and back")]);
        assert_eq!([B, D].map(|index| relayed.room.members[index].pairs.relay_dropped()), dropped, "nothing dropped on the way");
    }

    #[test]
    fn replayed_tampered_out_of_scope_or_foreign_envelopes_are_dropped_and_counted() {
        let mut relayed = Relayed::new(hub_pair());
        relayed.prove();
        let (_, sent) = relayed.send(B, D, b"once only");
        let forwarded = relayed.hop(B, &envelopes(&sent)[0]);
        let ((to, envelope), dropped) = (forwarded[0].clone(), relayed.room.members[D].pairs.relay_dropped());
        assert_eq!(to, D);
        relayed.arrive(D, &envelope);
        assert_eq!(relayed.room.members[D].got.len(), 1);
        // The same envelope again: the core's replay window.
        relayed.arrive(D, &envelope);
        // One bit changed: the tag no longer holds.
        let mut tampered = envelope.clone();
        *tampered.last_mut().unwrap() ^= 1;
        relayed.arrive(D, &tampered);
        // Another term under the same nonce: out of the grant's scope.
        let mut term = envelope.clone();
        term[31] ^= 1;
        relayed.arrive(D, &term);
        // Another grant's nonce: the inbox keeps none of it.
        let mut foreign = envelope.clone();
        foreign[8] ^= 1;
        relayed.arrive(D, &foreign);
        assert_eq!(relayed.room.members[D].got.len(), 1, "nothing delivered twice or forged");
        assert_eq!(relayed.room.members[D].pairs.relay_dropped(), dropped + 4);
        // An envelope sent straight from B (not from the relay's proved address) opens nothing.
        let n = relayed.room.members[D].pairs.relay_dropped();
        let (b, member) = (relayed.room.members[B].socket, &mut relayed.room.members[D]);
        assert!(member.pairs.inbox().offer(b, &envelope));
        assert!(member.pairs.direct(relayed.room.now, &mut noise, &mut |_, _| true).is_none());
        assert_eq!(relayed.room.members[D].pairs.relay_dropped(), n + 1);
    }

    #[test]
    fn an_oversize_frame_is_refused_locally_and_a_large_packet_stays_on_the_host_path() {
        let mut relayed = Relayed::new(hub_pair());
        relayed.prove();
        let (roster, d) = (relayed.roster, relayed.room.members[D].id);
        let c = relayed.room.members[C].id;
        let pairs = &mut relayed.room.members[B].pairs;
        let consent = pairs.participant.as_deref().unwrap().consent();
        let (pair, leg) = ends(&mut pairs.links, &d, &c).unwrap();
        let carrier = pairs.participant.as_deref_mut().unwrap().carrier(0).unwrap();
        let ends = participant::Ends { pair: &pair.session, leg: &mut leg.session, roster: &roster, consent };
        assert!(carrier.queue(ends, FrameClass::Data, &vec![0x41; relay::MAX_INNER + 1]).is_none());
        // A room packet past the pair frame goes to the host as it is, never to the relay.
        let (routed, sent) = relayed.send(B, D, &vec![0x42; PAIR_PAYLOAD_MAX + 1]);
        assert_eq!((routed, envelopes(&sent).len()), (None, 0));
    }

    #[test]
    fn a_full_participant_window_flushes_the_prefix_before_the_ninth_packet() {
        let mut relayed = Relayed::new(hub_pair());
        relayed.prove();
        relayed.acknowledged();
        let mut expected = Vec::new();
        for i in 0..9 {
            expected.push(relayed.room.packet(B, D, &[i]));
            let (routed, sent) = relayed.send(B, D, &[i]);
            assert_eq!(routed, Some(true));
            if i < 8 {
                assert_eq!(envelopes(&sent).len(), 1);
                // Lose every relay copy, including the very first frame.
            } else {
                assert_eq!(hub_frames(&sent), 9);
                relayed.room.deliver(B, sent);
            }
        }
        assert_eq!(relayed.room.members[D].got, expected);
    }

    #[test]
    fn an_advancing_relay_ack_restarts_the_silence_interval() {
        let mut relayed = Relayed::new(hub_pair());
        relayed.prove();
        let (_, first) = relayed.send(B, D, b"one");
        relayed.carry(B, first);
        let (_, lost) = relayed.send(B, D, b"two");
        assert_eq!(envelopes(&lost).len(), 1);
        relayed.room.now += ACK_WAIT_MS - 1;
        let ack = relayed.turn(D);
        relayed.carry(D, ack);
        assert_eq!(hub_frames(&relayed.turn(B)), 0);
        relayed.room.now += ACK_WAIT_MS - 1;
        assert_eq!(hub_frames(&relayed.turn(B)), 0);
        relayed.room.now += 1;
        let replay = relayed.turn(B);
        assert_eq!(hub_frames(&replay), 1);
        relayed.room.deliver(B, replay);
        assert_eq!(relayed.room.members[D].got.len(), 2);
    }

    #[test]
    fn a_pair_that_leaves_the_host_path_keeps_its_unacknowledged_relay_frames_for_the_next_fallback() {
        let mut relayed = Relayed::new(hub_pair());
        relayed.prove();
        relayed.acknowledged();
        let d = relayed.room.members[D].id;
        let expected = relayed.room.packet(B, D, b"lost on the relay");
        let (_, lost) = relayed.send(B, D, b"lost on the relay");
        assert_eq!(envelopes(&lost).len(), 1);
        // The member says its packets go straight again (DirectActive): the pair leaves the
        // host path with the relay's copy unacknowledged. What this pass sends is lost too.
        let direct = |relayed: &mut Relayed, on: bool| {
            relayed.room.members[B].pairs.links.iter_mut().find(|link| link.member == d).unwrap().direct = on;
        };
        direct(&mut relayed, true);
        drop(relayed.turn(B));
        // The direct route fails before any acknowledgement: back on the host path, the
        // frame the relay lost still goes through the host once the wait runs out.
        direct(&mut relayed, false);
        relayed.room.now += ACK_WAIT_MS;
        let replay = relayed.turn(B);
        assert_eq!(hub_frames(&replay), 1);
        relayed.room.deliver(B, replay);
        assert_eq!(relayed.room.members[D].got, [expected]);
    }

    #[test]
    fn a_lost_leg_puts_the_pair_back_on_the_host_without_loss_or_duplicate() {
        let mut relayed = Relayed::new(hub_pair());
        relayed.prove();
        let packet = relayed.room.packet(B, D, b"lost on the relay");
        let (_, sent) = relayed.send(B, D, b"lost on the relay");
        // The relay never forwards it; then B's leg to C gives its direct route up.
        let late = envelopes(&sent);
        let c = relayed.room.members[C].id;
        let mut frame = [0; PAIR_FRAME];
        let link = relayed.room.members[B].pairs.links.iter_mut().find(|link| link.member == c).unwrap();
        assert!(link.session.fallback(&mut frame).is_some());
        let sent = relayed.turn(B);
        assert!(envelopes(&sent).is_empty(), "the route is gone");
        assert!(hub_frames(&sent) >= 1, "the unacknowledged frame goes through the host, as sealed");
        relayed.room.deliver(B, sent);
        assert_eq!(relayed.room.members[D].got, std::slice::from_ref(&packet));
        // The relay's copy arriving late is not delivered again (the delivery watermark).
        let forwarded = relayed.hop(B, &late[0]);
        for (to, frame) in forwarded { relayed.arrive(to, &frame); }
        assert_eq!(relayed.room.members[D].got, [packet]);
        // B has no route any more: its next packet to D goes through the host.
        let (_, sent) = relayed.send(B, D, b"host again");
        assert_eq!((envelopes(&sent).len(), hub_frames(&sent)), (0, 1));
    }

    #[test]
    fn the_relay_is_chosen_only_with_a_proved_grant_and_the_direct_route_down() {
        // Direct route down, no grant: the host path.
        let mut room = hub_pair();
        let (packet, now, mut sent) = (room.packet(B, D, b"no grant"), room.now, Vec::new());
        assert_eq!(room.members[B].pairs.route(&packet, now, &mut |path, frame| { sent.push(wire_of(path, frame)); true }), Some(true));
        assert_eq!((hub_frames(&sent), envelopes(&sent).len()), (1, 0));
        // A grant whose path is not proved yet: still the host path.
        let mut relayed = Relayed::new(room);
        let (_, sent) = relayed.send(B, D, b"not proved");
        assert_eq!((hub_frames(&sent), envelopes(&sent).len()), (1, 0));
        relayed.prove();
        // Proved and the direct route down: the relay.
        let (_, sent) = relayed.send(B, D, b"proved");
        assert_eq!((hub_frames(&sent), envelopes(&sent).len()), (0, 1));
        // A pair on its direct route (B and C) never uses it, grant or not.
        let (_, sent) = relayed.send(B, C, b"direct");
        assert!(matches!(&sent[..], [Wire::Direct(to, frame)] if *to == relayed.room.members[C].socket && frame.starts_with(b"EDMT")));
    }

    #[test]
    fn a_direct_pair_sends_the_same_bytes_and_calls_nothing_while_another_pair_is_relayed() {
        // Two identical rooms; in the second B and D hold a proved relay route through C.
        let (mut plain, mut relayed) = (hub_pair(), Relayed::new(hub_pair()));
        relayed.prove();
        let before = participant::calls();
        let mut seen = Vec::new();
        for room in [&mut plain, &mut relayed.room] {
            let (packet, now) = (room.packet(B, C, b"the direct pair"), room.now);
            let mut sent = Vec::new();
            assert_eq!(room.members[B].pairs.route(&packet, now, &mut |path, frame| { sent.push((matches!(path, Path::Direct(_)), frame.to_vec())); true }), Some(true));
            assert!(sent.iter().all(|(direct, _)| *direct), "the Direct arm only");
            let (from, member) = (room.members[B].socket, &mut room.members[C]);
            for (_, frame) in &sent { assert!(member.pairs.inbox().offer(from, frame)); }
            let mut got = Vec::new();
            while let Some(packet) = member.pairs.direct(now, &mut noise, &mut |_, _| true) { got.push(packet.to_vec()); }
            assert_eq!(got, std::slice::from_ref(&packet));
            seen.push((sent, got));
        }
        assert_eq!(participant::calls(), before, "no participant call on the direct pair's route or receive");
        assert_eq!(seen[0], seen[1], "the same bytes with or without a relayed pair beside it");
    }

    #[test]
    fn a_datagram_the_socket_does_not_take_goes_through_the_host_at_once() {
        let mut room = direct();
        let (packet, now, mut sent) = (room.packet(0, 1, b"not on the wire"), room.now, Vec::new());
        let routed = room.members[0].pairs.route(&packet, now, &mut |path, frame| match path {
            Path::Direct(_) | Path::Via(_) | Path::Host | Path::Room => false,
            Path::Hub(_) => { sent.push(wire_of(path, frame)); true }
        });
        assert_eq!(routed, Some(true));
        room.deliver(0, sent);
        assert_eq!(room.members[1].got, [packet]);
        assert_eq!(room.links(), [(1, 0), (1, 0)]);
    }

    #[test]
    fn a_member_that_left_takes_its_links_with_it() {
        let mut room = Room::of(3);
        room.settle();
        assert_eq!(room.links(), [(2, 2), (2, 2), (2, 2)]);
        let gone = room.packet(0, 2, b"to the one that leaves");
        assert!(room.send(0, &gone));
        let (left, from) = (room.members[2].id, room.members[2].socket);
        let pair = room.members[0].pairs.links.iter().find(|link| link.member == left).unwrap().session.identity().pair;
        assert_eq!(room.leave(2), Announced { rosters: 2, introductions: 0, failed: 0, grants: 0 });
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
        // No link takes a packet for the member that left, and the socket keeps no
        // datagram of the pair it had with it.
        assert!(!room.send(0, &gone));
        let mut probe = [0; PROBE_LEN];
        probe[..5].copy_from_slice(b"EDMP\x01");
        probe[24..40].copy_from_slice(&pair);
        let inbox = room.members[0].pairs.inbox();
        assert!(inbox.offer(from, &probe) && inbox.take().is_none());
        // The two that stayed keep their link as it was.
        let kept = room.packet(0, 1, b"still here");
        assert!(room.send(0, &kept));
        assert_eq!(room.members[1].got.last(), Some(&kept));
        // A new guest in the freed seat is introduced to both.
        assert_eq!(room.join(4), Announced { rosters: 3, introductions: 2, failed: 0, grants: 0 });
    }

    /// Address reuse between guests (Ruling 734 item 4, Ruling 736 item 3), the worst case:
    /// the replacement gets the room address AND the socket of the member that left. A
    /// pair frame is bound to its pair session (pair identity and keys of that incarnation),
    /// and a host-forwarded one to the sender's member identity, never to an address; the
    /// address is looked up only for what the game sends now, among the current links. A
    /// roster is bound to the host's numbered control channel.
    #[test]
    fn a_replacement_with_the_address_and_socket_of_the_member_before_it_gets_nothing_of_that_member() {
        let mut room = Room::of(2);
        room.settle();
        let (old, address, socket) = (room.members[1].id, room.members[1].room, room.members[1].socket);
        let pair = room.members[0].pairs.links[0].session.identity().pair;
        // Sealed before the leave, delivered after it: a frame of the member that leaves for
        // the one that stays, one of the one that stays for it, and the stayer's roster.
        let seal = |room: &mut Room, from: usize, to: usize| {
            let (id, target, wire) = (room.members[from].id, room.members[to].id, room.packet(from, to, b"late"));
            let link = room.members[from].pairs.links.iter_mut().find(|link| link.member == target).unwrap();
            let mut frame = [0; PAIR_FRAME];
            let (_, n) = link.session.seal_data(&wire, &mut frame).unwrap();
            [&id[..], &frame[..n]].concat()
        };
        let (from_old, to_old) = (seal(&mut room, 1, 0), seal(&mut room, 0, 1));
        // The roster and map that tell the stayer of the leave arrive only after those that
        // tell it of the replacement.
        let stayer = room.members[0].id;
        room.held = Some((stayer, Vec::new()));
        room.leave(1);
        let (_, late) = room.held.take().unwrap();
        assert_eq!(late.len(), 2);
        assert_eq!(room.join(2), Announced { rosters: 2, introductions: 1, failed: 0, grants: 0 });
        room.settle();
        let new = room.members[1].id;
        assert!(new != old && room.members[1].room == address && room.members[1].socket == socket);
        let now = room.now;
        let got = room.members[0].got.len();
        // The old member's frame, forwarded under its identity: no link to that identity.
        assert!(room.members[0].pairs.relayed(&from_old, now, &mut |_, _| true).is_none());
        // Even under the replacement's identity it opens under no session of the replacement.
        let mut forged = from_old.clone();
        forged[..MEMBER_ID].copy_from_slice(&new);
        assert!(room.members[0].pairs.relayed(&forged, now, &mut |_, _| true).is_none());
        // The stayer's frame for the old member reaches the replacement as nothing.
        assert!(room.members[1].pairs.relayed(&to_old, now, &mut |_, _| true).is_none());
        // A direct datagram from the reused socket for the old pair is not kept.
        let mut probe = [0; PROBE_LEN];
        probe[..5].copy_from_slice(b"EDMP\x01");
        probe[24..40].copy_from_slice(&pair);
        let inbox = room.members[0].pairs.inbox();
        assert!(inbox.offer(socket, &probe) && inbox.take().is_none());
        // The leave's roster and map, late: not taken, and the replacement keeps its link.
        let before = room.members[0].pairs.roster.unwrap();
        let (own, member) = (room.members[0].room, &mut room.members[0]);
        for frame in &late { member.pairs.control(&frame[1..], own, now, &mut |_| true, &mut |_, _| true).unwrap(); }
        assert_eq!(member.pairs.roster.unwrap().members(), before.members());
        assert_eq!(member.pairs.links().0, 1);
        assert!(before.members().contains(&new) && !before.members().contains(&old));
        assert_eq!(room.members[0].got.len(), got);
        // What the game sends to that address now goes to the replacement, on its own link.
        let fresh = room.packet(0, 1, b"now");
        assert!(room.send(0, &fresh));
        assert_eq!(room.members[1].got.last(), Some(&fresh));
    }

    #[test]
    fn probes_may_change_ports_but_their_sources_must_be_usable_candidates() {
        let mut room = Room::of(2);
        let a = usize::from(room.members[0].id > room.members[1].id);
        let probe = room.members[a].pairs.links[0].session.probe(room.now).unwrap();
        let pairs = &mut room.members[1 - a].pairs;
        let inbox = pairs.inbox();
        for ip in [Ipv4Addr::UNSPECIFIED, Ipv4Addr::LOCALHOST, Ipv4Addr::BROADCAST,
            Ipv4Addr::new(169, 254, 1, 2), Ipv4Addr::new(224, 0, 0, 1), Ipv4Addr::new(240, 0, 0, 1)] {
            assert!(inbox.offer(SocketAddrV4::new(ip, 9), &probe));
            assert!(pairs.direct(room.now, &mut noise, &mut |_, _| panic!("no reply to an invalid source")).is_none());
        }
        let mut mapped = room.members[a].socket;
        mapped.set_port(0);
        assert!(inbox.offer(mapped, &probe) && inbox.take().is_none());
        mapped.set_port(9);
        assert!(inbox.offer(mapped, &probe));
        let mut answered = false;
        let _ = room.members[1 - a].pairs.direct(room.now, &mut noise, &mut |path, _| {
            answered = matches!(path, Path::Direct(to) if to == mapped);
            true
        });
        assert!(answered);
    }

    #[test]
    fn the_socket_keeps_only_datagrams_of_a_pair_the_guest_has() {
        let room = Room::of(2);
        let (inbox, from) = (room.members[0].pairs.inbox(), SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 9), 9));
        // The room transport's datagram is not taken.
        assert!(!inbox.offer(from, &[0x80, 0, 1, 2]));
        // A pair datagram is, whoever sent it; one that names no pair of this guest is dropped.
        let mut probe = [0; PROBE_LEN];
        probe[..5].copy_from_slice(b"EDMP\x01");
        assert!(inbox.offer(from, &probe) && inbox.take().is_none());
        probe[24..40].copy_from_slice(&[7; 16]);
        assert!(inbox.offer(from, &probe) && inbox.take().is_none());
        let pair = room.members[0].pairs.links[0].session.identity().pair;
        probe[24..40].copy_from_slice(&pair);
        for _ in 0..HELD + 4 { assert!(inbox.offer(from, &probe)); }
        // No more than one pass reads.
        assert_eq!(std::iter::from_fn(|| inbox.take()).count(), HELD);
        // A pair frame of a wrong size is the pairs' and dropped.
        assert!(inbox.offer(from, b"EDMT\x02") && inbox.take().is_none());
    }

    /// What the stand-in driver hands out in place of the room's last state.
    const STATE: [u8; 4] = [0xee; 4];
    /// What the stand-in driver hands out in place of an attempt's voter roster (kind 10).
    const ROSTER: [u8; 4] = [0xdd; 4];
    /// The marks of the stand-in Prepare and Retire receipts.
    const PREPARED: u8 = 0x11;
    const RETIRED: u8 = 0x22;

    /// The creator's driver: what was asked of it, in order. It signs nothing real: the
    /// adapter's own fixtures prove the receipts; this proves the order the hub keeps.
    #[derive(Default)]
    struct Driver {
        asked: Vec<&'static str>,
        /// The graph the hub gave the Prepare (Ruling 835): rows and eligible survivors.
        graph: Option<(EdgeRows, u8)>,
        /// The digest the room is frozen for, until it was cancelled.
        frozen: Option<[u8; 32]>,
        /// What each cancel named.
        cancels: Vec<[u8; 32]>,
        /// The candidate the signed Prepare named.
        candidate: Option<Id>,
        /// The retirement is declined once: the worker could not fence.
        decline: bool,
        /// The deadline fell after the adapter sealed the manifest but before signing.
        decline_prepare: bool,
        /// Each retirement signed: a resend must not add one.
        signed: usize,
        /// Once retired the room never serves again under this creator.
        retired: bool,
        /// The digest of the sealed manifest, once prepared.
        sealed: Option<[u8; 32]>,
        /// The adapter's background certification, as the rows need it (see Recert).
        cert: Option<Box<Recert>>,
        /// The room's policy is private-voluntary: the adapter freezes a private transfer.
        private: bool,
        /// How often a private freeze was asked (outside `asked`: a strict room asks it
        /// and declines with nothing else asked).
        private_asked: usize,
        /// The ballots of the private retirement, as given.
        votes: Vec<Id>,
        /// 0.3.4: the members that said in their join that they can host eight.
        hosts_eight: Vec<Id>,
    }

    // The new survivor in majority_lost_room registers this synthetic voter's real key.
    const PRIVATE_TEST_SEED: [u8; 32] = [0xb4; 32];

    fn stand_in_ballot(member: Id, reference: &[u8; 32]) -> Ballot {
        use ed25519_dalek::{Signer, SigningKey};
        let signature = SigningKey::from_bytes(&PRIVATE_TEST_SEED).sign(reference).to_bytes();
        Ballot { member, signature }
    }

    /// The stand-in receipt: the room and the transfer digest in their places, `mark`
    /// around them (a Prepare or Retire body begins with its room).
    fn receipt(room: [u8; 16], transfer: [u8; 32], mark: u8) -> [u8; RETIREMENT_BYTES] {
        let mut bytes = [mark; RETIREMENT_BYTES];
        bytes[..16].copy_from_slice(&room);
        bytes[32..64].copy_from_slice(&transfer);
        bytes
    }

    /// The stand-in collector: the first EDAE 13 of each survivor on its own old control,
    /// with this transfer and a nonzero boundary. It opens the frame (the real collector
    /// leaves a frame of another kind unopened); only reports reach it in these rooms.
    struct Reports {
        transfer: [u8; 32],
        survivors: Vec<Id>,
        seen: Vec<Id>,
    }

    impl Installed for Reports {
        fn accept(&mut self, control: &mut MemberControl, frame: &[u8], workspace: &mut [u8]) -> bool {
            let member = control.grant().member;
            // The real collector leaves a frame of another kind unopened. The stand-in tells
            // a private ballot (the one other kind before retirement) by its length.
            if frame.len() >= private::VOTE_MESSAGE + CONTROL_OVERHEAD { return false; }
            let Some(n) = control.open_authority_message(frame, workspace) else { return false };
            let Some(message) = Message::decode(&workspace[..n]).filter(|message| message.kind() == PLANNED_INSTALLED) else { return false };
            let body = message.body();
            let fits = body.len() == 64 && body[..32] == self.transfer && body[32..] != [0; 32];
            if !fits || !self.survivors.contains(&member) || self.seen.contains(&member) { return false; }
            self.seen.push(member);
            true
        }

        fn as_any(&self) -> &dyn std::any::Any { self }
    }

    impl Chair for Driver {
        fn hosts_eight(&self, roster: &Roster) -> u8 {
            roster.members().iter().enumerate().filter(|(_, id)| self.hosts_eight.contains(id)).fold(0, |mask, (at, _)| mask | 1 << at)
        }
        fn genesis(&self) -> Option<[u8; 16]> { self.cert.as_ref().filter(|cert| cert.current.is_none()).map(|cert| cert.room) }
        fn enable_certification(&mut self, voter: &mut Voter, certified: AuthorityRoster) -> bool {
            let Some(cert) = self.cert.as_deref_mut() else { return false };
            let (genesis, successor) = (certified.scope() == (cert.room, 1) && certified.voters().eq([voter.identity()]), cert.restored.as_ref().is_some_and(|restored| same(restored, &certified)));
            if cert.current.is_some() || !(genesis || successor) { return false; }
            if genesis && !voter.register_planned(&certified) { return false; }
            cert.enabled += 1;
            (cert.current, cert.predecessor) = (copy_of(&certified), Some(certified));
            true
        }
        fn poll_certification(&mut self, _: &mut Voter, _: u64) -> bool {
            self.cert.as_deref_mut().is_some_and(|cert| { cert.polls += 1; std::mem::take(&mut cert.installed) })
        }
        fn send_certification(&mut self, _: &mut MemberControl, _: u64, submit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            let Some(cert) = self.cert.as_deref_mut().filter(|cert| cert.queued > 0) else { return false };
            cert.queued -= 1;
            submit(&[0xc5; RECERT_FRAME])
        }
        fn receive_certification(&mut self, _: &mut MemberControl, _: u64, frame: &[u8]) -> bool {
            self.cert.as_deref_mut().is_some_and(|cert| frame.first() == Some(&0xc6) && { cert.heard += 1; true })
        }
        fn current_certification(&self) -> Option<AuthorityRoster> { self.cert.as_ref()?.current.as_ref().and_then(copy_of) }
        fn certified_predecessor(&self) -> Option<AuthorityRoster> { self.cert.as_ref()?.predecessor.as_ref().and_then(copy_of) }
        fn release_for_certification(&mut self, _: u64, _: &MemberControl, _: u64) -> Option<Departure> {
            let cert = self.cert.as_deref_mut()?;
            cert.departures += 1;
            Some(Departure::stand_in())
        }
        fn send_departure(&mut self, _: &mut MemberControl, _: &mut Departure, _: u64, submit: &mut dyn FnMut(&[u8]) -> bool) -> bool {
            let Some(cert) = self.cert.as_deref_mut().filter(|cert| cert.departure_queued > 0) else { return false };
            cert.departure_queued -= 1;
            submit(&[0xc7; RECERT_FRAME])
        }
        fn receive_departure(&mut self, _: &mut MemberControl, _: &Departure, _: u64, frame: &[u8]) -> bool {
            self.cert.as_deref_mut().is_some_and(|cert| frame.first() == Some(&0xc8) && { cert.departure_votes += 1; true })
        }
        fn freeze(&mut self, manifest: [u8; 32], _: u64) -> bool {
            self.asked.push("freeze");
            !self.retired && self.frozen.is_none() && self.frozen.replace(manifest).is_none()
        }

        fn cancel(&mut self, manifest: [u8; 32]) -> bool {
            self.asked.push("cancel");
            self.cancels.push(manifest);
            !self.retired && self.frozen.take_if(|frozen| *frozen == manifest).is_some()
        }

        fn roster(&mut self, _: &mut MemberControl, _: &AuthorityRoster, _: &Voter, _: u64, out: &mut [u8]) -> Option<usize> {
            self.asked.push("roster");
            self.frozen?;
            out[..ROSTER.len()].copy_from_slice(&ROSTER);
            Some(ROSTER.len())
        }

        fn state(&mut self, _: &mut MemberControl, _: u64, out: &mut [u8]) -> Option<usize> {
            self.asked.push("state");
            self.frozen?;
            out[..STATE.len()].copy_from_slice(&STATE);
            Some(STATE.len())
        }

        fn prepare(&mut self, collection: Collection, cohorts: [&AuthorityRoster; 3], (roster, graph): (&Roster, Reachability), _: &Voter, _: u64, cancel: &mut [u8; 32]) -> Option<Box<Prepared>> {
            self.asked.push("prepare");
            self.graph = Some(graph.fields());
            if self.frozen != Some(Manifest::freeze_anchor(collection.nonce)) { return None; }
            // The sealed manifest: another digest than the anchor, as the adapter's is.
            let mut manifest = Manifest::freeze_anchor(collection.nonce);
            manifest[0] ^= 0xff;
            (self.frozen, self.sealed) = (Some(manifest), Some(manifest));
            *cancel = manifest;
            if std::mem::take(&mut self.decline_prepare) { return None; }
            // The adapter's manifest names the core's candidate of the graph (turn 0).
            let candidate = roster.members()[graph.candidate(0)?];
            self.candidate = Some(candidate);
            let mut transfer = manifest;
            transfer[1] ^= 0xff;
            // The adapter's Prepare body length (the carrier refuses any other): the room
            // first, as the real manifest begins; the stand-in fields after it.
            let mut body = vec![0; PREPARE_MESSAGE_BYTES];
            body[..16].copy_from_slice(&collection.room);
            body[16..48].copy_from_slice(&manifest);
            body[48..64].copy_from_slice(&candidate);
            body[64..96].copy_from_slice(&transfer);
            let mut message = vec![0; MESSAGE_MAX];
            let n = Message::encode(PLANNED_PREPARE, &body, &mut message)?;
            message.truncate(n);
            let survivors = cohorts[2].voters().map(|voter| voter.member).collect();
            // The members' stand-in Prepare receipt (`Checks::prepare`) is what ballots name.
            let reference = private::reference(&receipt(collection.room, transfer, PREPARED));
            Some(Box::new(Prepared { candidate, transfer, message, installed: Box::new(Reports { transfer, survivors, seen: Vec::new() }), reference, preparation: [0; PREPARATION_BYTES] }))
        }

        fn freeze_private(&mut self, _: &Voter, _: u64, entropy: &mut dyn FnMut(&mut [u8]) -> bool) -> Option<[u8; 16]> {
            self.private_asked += 1;
            let mut nonce = [0; 16];
            if !self.private || self.retired || self.frozen.is_some() || !entropy(&mut nonce) { return None; }
            self.frozen = Some(Manifest::freeze_anchor(nonce));
            Some(nonce)
        }

        fn retire_private(&mut self, plan: &PlannedHandover<'_>, _: &Voter, _: u64, installed: &dyn Installed, votes: &[Ballot]) -> Option<[u8; RETIREMENT_BYTES]> {
            self.asked.push("retire");
            let reports = installed.as_any().downcast_ref::<Reports>()?;
            let complete = plan.survivors.voters().all(|voter| reports.seen.contains(&voter.member));
            let majority = votes.len() * 2 > plan.survivors.voters().count() && votes.iter().all(|ballot| plan.survivors.voters().any(|voter| voter.member == ballot.member));
            if std::mem::take(&mut self.decline) || !self.private || !complete || !majority || self.frozen != Some(plan.manifest) { return None; }
            self.votes = votes.iter().map(|ballot| ballot.member).collect();
            self.signed += 1;
            self.retired = true;
            Some(receipt(plan.predecessor.scope().0, reports.transfer, RETIRED))
        }

        fn retire(&mut self, plan: &PlannedHandover<'_>, _: &Voter, _: u64, installed: &dyn Installed) -> Option<[u8; RETIREMENT_BYTES]> {
            self.asked.push("retire");
            let reports = installed.as_any().downcast_ref::<Reports>()?;
            let complete = plan.survivors.voters().all(|voter| reports.seen.contains(&voter.member));
            if std::mem::take(&mut self.decline) || !complete || self.frozen != Some(plan.manifest) { return None; }
            self.signed += 1;
            self.retired = true;
            Some(receipt(plan.predecessor.scope().0, reports.transfer, RETIRED))
        }
    }

    /// The members' stand-in checks: the stand-in Prepare and Retire, and the room for the
    /// candidate from the real last state of the host tests (`bind_for_host_test`) on its
    /// real election lease, as the adapter's ordinary restore gives it.
    struct Checks;

    impl Witness for Checks {
        fn prepare(&self, _: &MigrationState, body: &[u8], [_, cohort]: [&AuthorityRoster; 2], survivors: AuthorityRoster, _: &Roster) -> Option<Box<Plan>> {
            if body.len() != PREPARE_MESSAGE_BYTES || body[..16] != cohort.scope().0 || body[96..].iter().any(|byte| *byte != 0) { return None; }
            let manifest: [u8; 32] = body[16..48].try_into().ok()?;
            let candidate: Id = body[48..64].try_into().ok()?;
            let transfer: [u8; 32] = body[64..96].try_into().ok()?;
            survivors.voters().any(|voter| voter.member == candidate).then_some(())?;
            Some(Box::new(Plan { manifest, candidate, prepared: receipt(cohort.scope().0, transfer, PREPARED), predecessor: copy_of(cohort)?, survivors }))
        }

        fn retired(&self, _: &MigrationState, plan: &Plan, body: &[u8]) -> bool {
            body == receipt(plan.predecessor.scope().0, plan.transfer(), RETIRED)
        }

        /// The stand-in ballot: this survivor's, marked with the Prepare's reference.
        fn vote_private(&self, _: &MigrationState, voter: &Voter, plan: &Plan, _: u64) -> Option<Ballot> {
            let member = voter.identity().member;
            plan.survivors.voters().any(|voter| voter.member == member).then(|| stand_in_ballot(member, &private::reference(&plan.prepared)))
        }

        /// The adapter's check as a stand-in: a strict majority of distinct survivors'
        /// ballots for this Prepare. The successor electorate is registered as the voter's
        /// own (the stand-in for the adapter's private install; a fresh voter only).
        fn install_private(&self, _: &MigrationState, voter: &mut Voter, plan: &Plan, retirement: &[u8; RETIREMENT_BYTES], ballots: &[Ballot], _: u64) -> bool {
            let reference = private::reference(&plan.prepared);
            let survivors = plan.survivors.voters().count();
            let valid = ballots.iter().all(|ballot| plan.survivors.voters().any(|voter| voter.member == ballot.member) && ballot.signature == stand_in_ballot(ballot.member, &reference).signature)
                && ballots.windows(2).all(|pair| pair[0].member < pair[1].member);
            *retirement == receipt(plan.predecessor.scope().0, plan.transfer(), RETIRED) && valid && ballots.len() * 2 > survivors && voter.register_planned(&plan.survivors)
        }

        fn authorize(&self, state: &MigrationState, lease: Lease, voter: &Voter, (plan, _): (&Plan, &[u8; RETIREMENT_BYTES]), clocks: (u64, u64), _: &[&dyn Leg]) -> Option<Successor> {
            let (_, term, _) = state.scope();
            state.authorize(lease, &plan.survivors, voter.identity().member, term + 1, clocks, &[])
        }

        /// No leg and no retained set: a room with members that follow stays at stage 2.
        fn shadow(&self, _: &MigrationState, _: &Plan, _: Id, _: MemberSide, _: &mut PairSession) -> Option<Box<dyn Leg>> { None }

        fn retained(&self, _: &MigrationState, _: &Plan) -> Option<Box<dyn Keep>> { None }

        fn follow(&self, elector: &mut Elector, state: &MigrationState, _: (&Plan, &[u8; RETIREMENT_BYTES]), (certificate, now): (&[u8], u64), pair: &mut PairSession, _: &dyn Leg) -> Option<Box<MemberControl>> {
            elector.follow(state, certificate, pair, now)
        }
    }

    /// What the stand-in retained sets did, over every member of a room.
    #[derive(Default)]
    struct Kept {
        /// The members whose pairs a retained set revoked, one entry per set that did.
        removed: Vec<Id>,
        /// Each pair end that began to drain, by pair, in order.
        began: Vec<[u8; 16]>,
        /// Drain frames sealed and drain frames received, over all ends.
        sealed: usize,
        received: usize,
        cancelled: Vec<[u8; 16]>,
        retired: usize,
        installed: usize,
        /// Each boundary call's pairs, by pair id, in order.
        asked: Vec<Vec<[u8; 16]>>,
    }

    /// A stand-in leg: Ready and Installed carry the phase and the boundary in the clear.
    #[derive(Default)]
    struct FakeLeg {
        queued: [bool; 2],
        opened: [bool; 2],
        /// The proved route of the leg's pair, for the stand-in successor.
        route: Option<VerifiedRoute>,
    }

    fn phase_of(phase: ShadowPhase) -> usize {
        match phase { ShadowPhase::Ready => 0, ShadowPhase::Installed => 1 }
    }

    impl Leg for FakeLeg {
        fn seal(&mut self, phase: ShadowPhase, boundary: [u8; 32], out: &mut [u8]) -> Option<usize> {
            out[0] = phase_of(phase) as u8;
            out[1..33].copy_from_slice(&boundary);
            Some(33)
        }
        fn queued(&mut self, phase: ShadowPhase) -> bool { self.queued[phase_of(phase)] = true; true }
        fn open(&mut self, phase: ShadowPhase, boundary: [u8; 32], frame: &[u8]) -> bool {
            let fits = frame.len() == 33 && usize::from(frame[0]) == phase_of(phase) && frame[1..] == boundary;
            self.opened[phase_of(phase)] |= fits;
            fits
        }
        fn confirmed(&self, phase: ShadowPhase) -> bool { self.queued[phase_of(phase)] && self.opened[phase_of(phase)] }
        fn as_any(&self) -> &dyn std::any::Any { self }
    }

    /// A stand-in retained set: one drain frame (the pair's id) each way per pair.
    struct FakeKeep {
        kept: Arc<Mutex<Kept>>,
        /// Per pair: a frame sealed and not yet taken, one taken, one received.
        pairs: Vec<([u8; 16], bool, bool, bool)>,
        transfer: [u8; 32],
        /// A stand-in boundary at all.
        boundary: bool,
    }

    impl FakeKeep {
        fn at(&mut self, session: &PairSession) -> Option<&mut ([u8; 16], bool, bool, bool)> {
            let pair = session.identity().pair;
            self.pairs.iter_mut().find(|known| known.0 == pair)
        }
    }

    impl Keep for FakeKeep {
        fn begin(&mut self, session: &mut PairSession) -> bool {
            let pair = session.identity().pair;
            self.kept.lock().unwrap().began.push(pair);
            self.pairs.push((pair, false, false, false));
            true
        }
        fn frame(&mut self, session: &mut PairSession, out: &mut [u8]) -> Option<usize> {
            let kept = self.kept.clone();
            let pair = self.at(session).filter(|pair| !pair.1 && !pair.2)?;
            pair.1 = true;
            out[..16].copy_from_slice(&pair.0);
            kept.lock().unwrap().sealed += 1;
            Some(16)
        }
        fn queued(&mut self, session: &mut PairSession) -> bool {
            let Some(pair) = self.at(session).filter(|pair| pair.1) else { return false };
            (pair.1, pair.2) = (false, true);
            true
        }
        fn receive(&mut self, session: &mut PairSession, wire: &[u8]) -> bool {
            let kept = self.kept.clone();
            let Some(pair) = self.at(session).filter(|pair| wire == pair.0 && !pair.3) else { return false };
            pair.3 = true;
            kept.lock().unwrap().received += 1;
            true
        }
        fn drained(&self, session: &PairSession) -> bool {
            let pair = session.identity().pair;
            self.pairs.iter().any(|known| known.0 == pair && known.2 && known.3)
        }
        fn cancel(&mut self, session: &mut PairSession) -> bool {
            let pair = session.identity().pair;
            self.pairs.retain(|known| known.0 != pair);
            self.kept.lock().unwrap().cancelled.push(pair);
            true
        }
        fn retired(&mut self, _: &MigrationState, _: &PlannedHandover<'_>, _: &[u8; RETIREMENT_BYTES]) -> bool {
            self.kept.lock().unwrap().retired += 1;
            true
        }
        fn install(&mut self, _: &mut PairSession) -> bool {
            self.kept.lock().unwrap().installed += 1;
            true
        }
        fn remove(&mut self, member: Id) { self.kept.lock().unwrap().removed.push(member); }
        /// The transfer with each pair's id folded in, and the inventory it was asked over.
        fn boundary(&self, pairs: &[&PairSession]) -> Option<[u8; 32]> {
            self.kept.lock().unwrap().asked.push(pairs.iter().map(|pair| pair.identity().pair).collect());
            let mut at = self.transfer;
            for pair in pairs { for (byte, id) in at.iter_mut().zip(pair.identity().pair) { *byte ^= id; } }
            at[31] |= 1;
            self.boundary.then_some(at)
        }
    }

    /// The stand-in checks with stage 3b's seams: stand-in legs and retained sets, and,
    /// with `boundary`, a stand-in boundary in each retained set (`FakeKeep::boundary`).
    struct Staged {
        kept: Arc<Mutex<Kept>>,
        boundary: bool,
        /// A member that can make no leg.
        refuse: Option<Id>,
        /// The adapter defines a boundary at all (false: the product until Ruling 751's pin).
        bounded: bool,
    }

    impl Witness for Staged {
        fn prepare(&self, state: &MigrationState, body: &[u8], cohorts: [&AuthorityRoster; 2], survivors: AuthorityRoster, roster: &Roster) -> Option<Box<Plan>> {
            Checks.prepare(state, body, cohorts, survivors, roster)
        }
        fn retired(&self, state: &MigrationState, plan: &Plan, body: &[u8]) -> bool { Checks.retired(state, plan, body) }
        fn authorize(&self, state: &MigrationState, lease: Lease, voter: &Voter, receipts: (&Plan, &[u8; RETIREMENT_BYTES]), clocks: (u64, u64), legs: &[&dyn Leg]) -> Option<Successor> {
            // The stand-in successor, over the proved route of each installed leg's pair.
            let routes = legs.iter().map(|leg| leg.as_any().downcast_ref::<FakeLeg>().filter(|leg| leg.confirmed(ShadowPhase::Installed))?.route.clone()).collect::<Option<Vec<_>>>()?;
            let (_, term, _) = state.scope();
            state.authorize(lease, &receipts.0.survivors, voter.identity().member, term + 1, clocks, &routes)
        }
        fn shadow(&self, _: &MigrationState, _: &Plan, member: Id, _: MemberSide, session: &mut PairSession) -> Option<Box<dyn Leg>> {
            (self.refuse != Some(member)).then(|| Box::new(FakeLeg { route: session.successor_route(), ..FakeLeg::default() }) as Box<dyn Leg>)
        }
        fn retained(&self, _: &MigrationState, plan: &Plan) -> Option<Box<dyn Keep>> {
            Some(Box::new(FakeKeep { kept: self.kept.clone(), pairs: Vec::new(), transfer: plan.transfer(), boundary: self.boundary }))
        }
        fn bounded(&self) -> bool { self.bounded }
        fn follow(&self, elector: &mut Elector, state: &MigrationState, receipts: (&Plan, &[u8; RETIREMENT_BYTES]), certified: (&[u8], u64), pair: &mut PairSession, leg: &dyn Leg) -> Option<Box<MemberControl>> {
            leg.confirmed(ShadowPhase::Installed).then_some(())?;
            Checks.follow(elector, state, receipts, certified, pair, leg)
        }
    }

    /// The room's last state as its creator seals it for a member: the cohort that hands
    /// over, the creator in it, each at its room address, bound to the creator's channel.
    fn last_state(pairs: &Pairs, rooms: &[(Id, Ipv4Addr)], live: &Arc<()>, frozen: Option<&AuthorityRoster>) -> Box<MigrationState> {
        let (grant, cohort) = (pairs.control.grant(), frozen.or(pairs.elector.as_ref().and_then(|elector| elector.cohort())).unwrap());
        let mut members = [None; 8];
        for (slot, member) in members.iter_mut().zip(cohort.voters().map(|voter| voter.member)) {
            *slot = Some(MemberRoute { member, virtual_ip: address_of(rooms, &member).unwrap_or(HOST) });
        }
        let state = MigrationState::new((grant.room, grant.coordinator_generation, cohort.scope().1), grant.capacity, None, members).unwrap();
        Box::new(state.bind_for_host_test(cohort, live).unwrap())
    }

    impl Room {
        /// A room of `guests` with the stand-in checks and the room's real last state.
        fn planned(guests: u8) -> Self { Self::planned_at(4, guests) }

        fn planned_at(capacity: u8, guests: u8) -> Self {
            let mut room = Room::seated(capacity, guests);
            room.live = Some(Arc::new(()));
            room.settle();
            for member in &mut room.members { member.pairs.witness = Box::new(Checks); }
            room
        }

        /// Carries what the host queued for its members, and everything sent in answer.
        fn told(&mut self, messages: Vec<(Id, Vec<u8>)>) {
            for (to, message) in messages {
                let (now, mut seed) = (self.now, self.seed);
                let Some(from) = self.members.iter().position(|member| member.id == to) else { continue };
                let rooms: Vec<_> = self.members.iter().map(|member| (member.id, member.room)).collect();
                if message[1..] == ROSTER {
                    // The attempt's live cohort: the private transfer's, the joint change's, or
                    // the chair's own.
                    let cohort = self.hub.transfer.as_ref().and_then(|transfer| {
                        transfer.private.as_ref().map(|private| &private.live).or(transfer.joint.as_ref().map(|joint| joint.next())).or(transfer.chair.cohort())
                    }).and_then(copy_of).unwrap();
                    self.members[from].pairs.attempt(cohort, now);
                    continue;
                }
                // Any other state is over the member's own registered cohort. The stand-in
                // state of a private transfer is over its survivors: the stand-in install
                // cannot pin the lineage (live cohort to survivors) the adapter's private
                // install gives the voter, which the real state checks at authorization.
                let frozen = self.hub.transfer.as_ref().and_then(|transfer| transfer.private.as_ref()).and_then(|private| copy_of(&private.next));
                let member = &mut self.members[from];
                if message[1..] == STATE {
                    member.pairs.snapshot = true;
                    if let Some(live) = &self.live { member.pairs.state = Some(last_state(&member.pairs, &rooms, live, frozen.as_ref())); }
                    continue;
                }
                let mut sent = Vec::new();
                member.pairs.control(&message[1..], member.room, now, &mut |bytes| { fill(&mut seed, bytes); true }, &mut |path, frame| { sent.push(wire_of(path, frame)); true }).unwrap();
                self.seed = seed;
                self.deliver(from, sent);
            }
        }

        /// The creator begins to hand the room over.
        fn hand_over(&mut self, driver: &mut Driver) -> bool {
            let (mut seed, mut messages, now) = (self.seed, Vec::new(), self.now);
            let began = self.hub.hand_over(Some(self.generation), now, &mut |bytes| { fill(&mut seed, bytes); true }, driver, &mut |to, message| {
                message.is_some_and(|message| { messages.push((*to, message.to_vec())); true })
            });
            self.seed = seed;
            self.told(messages);
            began
        }

        /// One pass of the creator's hand-over, and what it sent is carried, except to the
        /// members in `deaf`.
        fn lead(&mut self, driver: &mut Driver, deaf: &[Id]) -> Option<Handover> {
            let (mut messages, now) = (Vec::new(), self.now);
            let at = self.hub.transfer(now, driver, &crate::reliable::Budget::default(), &mut |_| true, &mut |to, message| {
                message.is_some_and(|message| { messages.push((*to, message.to_vec())); true })
            });
            messages.retain(|(to, _)| !deaf.contains(to));
            self.told(messages);
            at
        }

        /// One member's pass of the hand-over: what it sent, not yet carried.
        fn succeed(&mut self, index: usize) -> Vec<Wire> {
            let (mut seed, mut sent, now) = (self.seed, Vec::new(), self.now);
            self.members[index].pairs.succeed(now, &mut |bytes| { fill(&mut seed, bytes); true }, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
            self.seed = seed;
            sent
        }

        /// One pass of the creator's hand-over, then one of every member; 100 ms pass.
        fn step(&mut self, driver: &mut Driver, deaf: &[Id]) -> Option<Handover> {
            let at = self.lead(driver, deaf);
            for index in 0..self.members.len() {
                let sent = self.succeed(index);
                self.deliver(index, sent);
            }
            self.standby_pass(None);
            self.now += 100;
            at
        }

        /// One pass of every member's replacement carrier (stage 3b): each frame goes to the
        /// member it names, a relayed one through the candidate's standby hub as it is.
        /// With `offered`, the carriers refuse every other frame offered, counted across passes.
        fn standby_pass(&mut self, mut offered: Option<&mut usize>) {
            let mut frames = Vec::new();
            for index in 0..self.members.len() {
                let from = self.members[index].id;
                self.members[index].pairs.carry(&mut |to, frame| {
                    if let Some(offered) = offered.as_deref_mut() {
                        *offered += 1;
                        if *offered % 2 == 1 { return false; }
                    }
                    let (Carrier::Leg(to) | Carrier::Relay(to) | Carrier::Via(to)) = to;
                    frames.push((from, *to, frame.to_vec()));
                    true
                });
            }
            for (from, to, frame) in frames {
                if let Some(member) = self.members.iter_mut().find(|member| member.id == to) { member.pairs.standby(&from, &frame); }
            }
        }

        /// A planned room of `guests` on the stand-in seams of stage 3b, and what their
        /// retained sets did.
        fn staged(guests: u8, boundary: bool, refuse: Option<usize>) -> (Self, Arc<Mutex<Kept>>) {
            Self::staged_at(4, guests, boundary, refuse)
        }

        fn staged_at(capacity: u8, guests: u8, boundary: bool, refuse: Option<usize>) -> (Self, Arc<Mutex<Kept>>) {
            let mut room = Room::planned_at(capacity, guests);
            let kept = Arc::new(Mutex::new(Kept::default()));
            let refuse = refuse.map(|index| room.members[index].id);
            for member in &mut room.members { member.pairs.witness = Box::new(Staged { kept: kept.clone(), boundary, refuse, bounded: true }); }
            (room, kept)
        }

        /// Each member's links, by the member they reach.
        fn linked(&self) -> Vec<Vec<Id>> {
            self.members.iter().map(|member| member.pairs.links.iter().map(|link| link.member).collect()).collect()
        }

        /// Steps until `done`, for 25 seconds at most. What the creator's side said last.
        fn run(&mut self, driver: &mut Driver, done: impl Fn(&Self) -> bool) -> Option<Handover> {
            let mut at = None;
            for _ in 0..250 {
                at = self.step(driver, &[]);
                if done(self) { break; }
            }
            at
        }

        fn succession(&self, index: usize) -> &Succession {
            self.members[index].pairs.succession.as_ref().unwrap()
        }

        /// The member that took the room tells the creator, on the channel it still has.
        fn takes(&mut self, index: usize, carried: bool) -> bool {
            let now = self.now;
            let Some(Role::Host { .. }) = self.members[index].pairs.succession(now, 1_000_000) else { return false };
            let mut sent = Vec::new();
            assert!(self.members[index].pairs.report(&mut |path, frame| { sent.push(wire_of(path, frame)); true }));
            if carried { self.deliver(index, sent); }
            true
        }
    }

    #[test]
    fn a_two_member_room_is_handed_over_unarmed_and_the_guest_takes_it_once_the_creator_retired() {
        let mut room = Room::planned(1);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        // One at a time, and no roster after it began.
        assert!(!room.hand_over(&mut driver));
        assert_eq!(room.announce(), Announced::default());
        // Frozen before anybody is told; the attempt's roster to every member before any
        // state; no lease, no vote asked of the members for the creator.
        assert_eq!(driver.asked, ["freeze", "roster", "state"]);
        assert_eq!(room.step(&mut driver, &[]), Some(Handover::Running));
        assert_eq!(driver.asked[2..], ["state", "prepare"]);
        assert_eq!(driver.candidate, Some(room.members[0].id));
        // The candidate reports Installed on its old control; then the creator retires.
        assert_eq!(room.step(&mut driver, &[]), Some(Handover::Running));
        assert_eq!(driver.asked[4..], ["retire"]);
        assert!(room.succession(0).retired && room.succession(0).retirement.is_some());
        room.run(&mut driver, |room| room.succession(0).lease.is_some());
        assert!(room.succession(0).installed.is_some());
        assert!(room.takes(0, true));
        assert_eq!(room.step(&mut driver, &[]), Some(Handover::Done));
        assert_eq!((driver.signed, driver.cancels.len()), (1, 0));
    }

    #[test]
    fn bunched_certification_responses_wait_in_order_for_separate_worker_passes() {
        let mut room = Room::of(1);
        let pairs = &mut room.members[0].pairs;
        let vote = b"EDMI\x01\x0bvote";
        let installed = b"EDMI\x01\x0binstalled";
        let later = b"EDMI\x01\x07later";
        pairs.outbox.extend([&vote[..], &installed[..], &later[..]].map(Box::from));
        pairs.tick(1, &mut |_, _| false);
        assert_eq!(pairs.outbox.len(), 3);
        let mut sent = Vec::new();
        pairs.tick(2, &mut |_, frame| { sent.push(frame.to_vec()); true });
        pairs.post(&mut |_, _| panic!("a second response overtook the worker budget"));
        assert_eq!(sent, [vote.to_vec()]);
        pairs.tick(3, &mut |_, frame| { sent.push(frame.to_vec()); true });
        assert_eq!(sent, [vote.to_vec(), installed.to_vec(), later.to_vec()]);
    }

    /// Use the adapter's own admission, host certification and planned roster. All
    /// datagrams stay in memory. The member side is the same Pairs as on the console.
    #[test]
    fn real_certification_reaches_the_member_and_the_next_planned_roster() {
        real_exchange(false, false, None);
    }

    #[test]
    fn departing_member_votes_on_the_old_control_after_its_seat_is_free() {
        real_exchange(true, false, None);
    }

    #[test]
    fn private_freeze_survives_the_worker_gate_but_not_a_scene_exit() {
        real_exchange(false, true, None);
    }

    fn real_exchange(depart: bool, private: bool, abort: Option<Abort>) {
        type Queries = Arc<Mutex<Vec<(SocketAddrV4, Vec<u8>)>>>;
        #[derive(Debug)]
        struct Capture(Arc<Mutex<VecDeque<Vec<u8>>>>, Queries);
        impl DatagramSocket for Capture {
            fn local_addr(&self) -> io::Result<SocketAddrV4> { Quiet.local_addr() }
            fn send_to(&mut self, bytes: &[u8], to: SocketAddrV4) -> io::Result<()> {
                if to == PEER { self.0.lock().unwrap().push_back(bytes.to_vec()); }
                else { self.1.lock().unwrap().push((to, bytes.to_vec())); }
                Ok(())
            }
            fn recv_from(&mut self, _: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> { Ok(None) }
        }

        const PEER: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4_001);
        const UTC: u64 = 24 * 3600 + 900;
        let _time = secure_room::TestTime::new();
        let replies = Arc::new(Mutex::new(VecDeque::new()));
        let queries = Arc::new(Mutex::new(Vec::new()));
        let seed_addr = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 2), 4_002);
        let referral = SocketAddrV4::new(Ipv4Addr::new(127, 0, 0, 3), 4_003);
        let (dht, ingress) = Rendezvous::with_ingress(Capture(replies.clone(), queries.clone()), &[seed_addr], true).unwrap();
        let mut seed = 0;
        let mut crypto = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) };
        let code = RoomCode::parse([b'2'; 8]).unwrap();
        let invite = Workspace::allocate().unwrap().derive(&code, 24).unwrap();
        let policy = if private { crate::p2p::transfer_policy::BY_CODE } else { Default::default() };
        let mut room = SecureRendezvous::new_host_with_policy(dht, (4, policy), code, None, UTC, 0, &mut crypto).unwrap();
        let scope = room.certification_genesis_room().unwrap();
        let mut chair = Voter::new(scope, [1; 16], &mut crypto).unwrap();
        let creator = chair.identity().member;
        let genesis = AuthorityRoster::new(scope, 1, &[chair.identity()]).unwrap();
        assert!(room.enable_certification(&mut chair, genesis));
        // In-memory DHT seed and one referred responder so that the real host
        // observes publication before receiving the guest's first datagram.
        for _ in 0..12 {
            room.tick(UTC, 0, &mut crypto).unwrap();
            if room.progress().first_close_ack_ms.is_some() { break; }
            for (to, packet) in queries.lock().unwrap().drain(..) {
                let at = packet.windows(5).rposition(|w| w == b"1:t4:").unwrap() + 5;
                let mut reply = b"d1:rd2:id20:".to_vec();
                reply.extend([if to == seed_addr { 2 } else { 3 }; 20]);
                if packet.windows(9).any(|w| w == b"get_peers") {
                    if to == seed_addr {
                        reply.extend(b"5:nodes26:");
                        reply.extend([3; 20]);
                        reply.extend(referral.ip().octets());
                        reply.extend(referral.port().to_be_bytes());
                    } else { reply.extend(b"5:nodes0:"); }
                    reply.extend(b"5:token1:x");
                }
                reply.extend(b"e1:t4:");
                reply.extend(&packet[at..at + 4]);
                reply.extend(b"1:y1:re");
                ingress.ingest(to, &reply);
            }
        }
        assert!(room.progress().first_close_ack_ms.is_some());
        let route = room.bound();
        let mut guest = Guest::new(route, &invite, 0, &mut crypto).unwrap();
        for flight in 0..3 {
            let packet = *guest.outbound(0).unwrap();
            if flight == 2 { guest.note_sent(); }
            ingress.ingest(PEER, &packet);
            room.tick(UTC, 0, &mut crypto).unwrap();
            for _ in 0..=usize::from(flight == 2) {
                let reply = replies.lock().unwrap().pop_front().expect("handshake reply");
                guest.receive(route, &reply, &invite, 0, &mut crypto).unwrap();
            }
        }
        let mut admitted = guest.take_admitted().unwrap();
        let seat = room.next_attachment().unwrap().seat;
        let proof = admitted.attach_proof(&[3; 16], b"join").unwrap();
        assert!(room.verify_attach(seat, PEER, 0, &[3; 16], b"join", &proof));
        assert!(room.attached(seat, 0));
        assert_eq!(room.roster_generation(), Some(2));
        let mut pairs = Pairs::new(admitted.take_member_control().unwrap());
        let mut hub = Hub::new();
        hub.creator = Some(creator);
        hub.committed(seat.get());
        let own = Ipv4Addr::new(10, 0, 0, 2);
        let id = hub.seated(seat.get(), PEER, own, room.take_seat_control(seat, 0).unwrap()).unwrap();
        let mut messages = Vec::new();
        let mut random = |bytes: &mut [u8]| crypto(bytes).is_ok();
        hub.announce(&crate::reliable::Budget::default(), room.roster_generation(), HOST, &mut random, &mut |_, data| {
            messages.push(data.unwrap().to_vec());
            true
        });
        for message in messages {
            pairs.control(&message[1..], own, 1, &mut random, &mut |path, frame| {
                assert!(matches!(path, Path::Host));
                hub.heard(&id, frame)
            }).unwrap();
        }
        assert_eq!(hub.enrolled(), 1);
        let control = &mut hub.seats[0].control;
        let (mut wire, mut plain, mut scratch) = ([0; AUTHORITY_FRAME], [0; AUTHORITY_FRAME], [0; AUTHORITY_FRAME]);
        let mut answers = Vec::new();
        for now in 2..6 {
            room.poll_certification(&mut chair, now);
            let mut queued = Vec::new();
            assert!(room.send_certification(control, None, now, &mut wire, &mut plain, &mut scratch, |frame| {
                queued.extend_from_slice(frame);
                true
            }));
            assert!(queued.starts_with(b"EDMI\x01\x0b"));
            pairs.control(&queued, own, now, &mut random, &mut |_, _| panic!("before worker turn")).unwrap();
            if now == 4 {
                // The chair installed locally, the member received only one half.
                let local = room.certified_predecessor().unwrap();
                assert_eq!(local.scope(), (scope, 2));
                assert!(room.current_certification().is_none());
                assert!(!pairs.elector.as_mut().unwrap().enroll(copy_of(local).unwrap()));
            }
            pairs.tick(now, &mut |path, response| {
                assert!(matches!(path, Path::Host) && response.starts_with(b"EDMI\x01\x0b"));
                answers.push(response.to_vec());
                true
            });
            assert!(answers.len() <= 1);
            for answer in answers.drain(..) {
                assert!(room.receive_certification(control, None, now, &answer, &mut scratch));
            }
        }
        let live = copy_of(room.current_certification().unwrap()).unwrap();
        assert_eq!(live.scope(), (scope, 2));
        if private {
            // Exercise the adapter boundary directly. Of the two real certified
            // voters only the creator remains. No leave carrier holds a vote.
            assert!(room.freeze_private_transfer(&chair, 6, &mut crypto).is_none());
            assert!(room.release(seat));
            let nonce = room.freeze_private_transfer(&chair, 7, &mut crypto).unwrap();
            let mut paused = None;
            crate::p2p::transfer_policy::after_freeze(&mut room, true, 7, &mut paused);
            assert!(!room.set_waiting_eligible(true, 7));
            assert!(room.cancel_planned(Manifest::freeze_anchor(nonce)));
            assert!(room.set_waiting_eligible(true, 8));
            let next = room.freeze_private_transfer(&chair, 9, &mut crypto).unwrap();
            assert_ne!(next, nonce);
            room.suspend_authority(10);
            assert!(!room.cancel_planned(Manifest::freeze_anchor(next)));
            return;
        }
        if depart {
            assert!(pairs.leave());
            let mut token = room.release_for_certification(seat, control, 6).unwrap();
            assert!(!room.seat_live(seat, 6));
            assert_eq!(room.roster_generation(), Some(3));
            for now in 6..8 {
                room.poll_certification(&mut chair, now);
                let mut proposal = Vec::new();
                assert!(room.send_certification(control, Some(&mut token), now, &mut wire, &mut plain, &mut scratch, |frame| {
                    proposal.extend_from_slice(frame);
                    true
                }));
                pairs.control(&proposal, own, now, &mut random, &mut |_, _| panic!("before vote turn")).unwrap();
                let mut refused = Vec::new();
                assert!(!pairs.voted(&mut |path, frame| {
                    assert!(matches!(path, Path::Host));
                    refused.extend_from_slice(frame);
                    false
                }));
                if now == 6 {
                    assert!(refused.is_empty());
                    continue;
                }
                assert!(refused.starts_with(b"EDMI\x01\x0b"));
                assert!(pairs.voted(&mut |_, frame| {
                    assert_eq!(frame, refused);
                    true
                }));
                assert!(room.receive_certification(control, Some(&token), now, &refused, &mut scratch));
                assert!(!room.receive_certification(control, Some(&token), now, &refused, &mut scratch));
            }
            room.poll_certification(&mut chair, 8);
            assert_eq!(room.current_certification().unwrap().scope(), (scope, 3));
            return;
        }
        const NONCE: [u8; 16] = [0x4e; 16];
        let anchor = if abort.is_some() { Manifest::freeze_anchor(NONCE) } else { [5; 32] };
        assert!(room.freeze_planned(anchor, 6));
        let n = room.seal_planned_voter_roster(control, &live, &chair, 6, &mut wire).unwrap();
        pairs.control(&wire[..n], own, 6, &mut random, &mut |_, _| true).unwrap();
        assert!(pairs.succession.is_some());
        if let Some(case) = abort { real_abort(case, &mut hub, &mut pairs, &live, own, NONCE, &mut random); }
    }

    /// The Abort cases of Ruling 780 on the real controls of `real_exchange`.
    #[derive(Clone, Copy, Debug, PartialEq)]
    enum Abort { Collection, Digest, Stale, NoPlan, NoAttempt, Retired, Lost, Full }

    /// The guest holds the attempt (since 6) whose EDMI 10 named the anchor of `nonce`; the
    /// creator's hub gives it up on its cancel path (`Hub::transfer`), which sends the Abort
    /// on the guest's old control. `Digest`, `Stale` and `Retired` give the guest a verified
    /// plan first (its Prepare is the adapter's, proven in its own fixtures).
    fn real_abort(case: Abort, hub: &mut Hub, pairs: &mut Pairs, live: &AuthorityRoster, own: Ipv4Addr, nonce: [u8; 16], random: &mut dyn FnMut(&mut [u8]) -> bool) {
        const DIGEST: [u8; 32] = [0x6d; 32];
        let creator = hub.creator.unwrap();
        let guest = pairs.control.grant().member;
        let anchor = Manifest::freeze_anchor(nonce);
        let manifest = if case == Abort::Collection || case == Abort::Lost || case == Abort::NoAttempt { anchor } else { DIGEST };
        if matches!(case, Abort::Digest | Abort::Stale | Abort::Retired) {
            let held = if case == Abort::Stale { [0x6e; 32] } else { DIGEST };
            let succession = pairs.succession.as_deref_mut().unwrap();
            succession.plan = Some(Box::new(Plan {
                manifest: held, candidate: guest, prepared: [0; PREPARATION_BYTES],
                predecessor: copy_of(live).unwrap(), survivors: without(live, &creator).unwrap(),
            }));
            succession.retired = case == Abort::Retired;
        }
        if case == Abort::NoAttempt { pairs.end_attempt(); }
        let mut members = [[0; MEMBER_ID]; 8];
        (members[0], members[1]) = (creator.min(guest), creator.max(guest));
        let (generation, room) = (live.scope().1, live.scope().0);
        hub.transfer = Some(Box::new(Transfer {
            chair: Elector::new(room, creator, random).unwrap(), term: 1, since: 6, manifest, nonce,
            roster: Roster::new(generation, creator, members).unwrap(), joint: None, joint_voted: false, private: None,
            prepared: None, reports: 0, retirement: (case == Abort::Retired).then(|| Box::new([0; RETIREMENT_BYTES])), change: None,
            voted: false, certified: false, attached: false, stayed: false, failed: true, standby_asked: false, standby: None, reach: None, reach_failed: false,
        }));
        let mut driver = Driver::default();
        let mut sent = Vec::new();
        let budget = crate::reliable::Budget::default();
        // The same live charge the worker sees, held for this entire pass. Compare
        // sequence numbers on either side to catch a seal even without a send.
        let seq = |control: &mut MemberControl| {
            let mut wire = [0; AUTHORITY_FRAME];
            abort_frame(control, &nonce, &manifest, &mut wire).unwrap();
            u64::from_be_bytes(wire[8..16].try_into().unwrap())
        };
        let full = (case == Abort::Full).then(|| {
            let held = budget.packet(&vec![0; 1024 * 1024]).unwrap();
            (held, seq(&mut hub.seats[0].control))
        });
        let at = hub.transfer(7, &mut driver, &budget, &mut |_| true, &mut |to, message| {
            assert_eq!(*to, guest);
            sent.push(message.unwrap().to_vec());
            true
        });
        if let Some((_held, before)) = full {
            assert_eq!(at, Some(Handover::Cancelled));
            assert_eq!(driver.cancels, [manifest]);
            assert!(sent.is_empty() && !hub.seats[0].retired);
            assert_eq!(seq(&mut hub.seats[0].control), before + 1);
            return;
        }
        if case == Abort::Retired {
            // The creator never gives up a retired attempt: no Abort, no cancel.
            assert_eq!((at, sent.len(), driver.cancels.len()), (Some(Handover::Failed), 0, 0));
            // Both tags anyway, authenticated on the same old control: the guest keeps it all.
            let mut frame = vec![0; 1 + AUTHORITY_FRAME];
            for named in [anchor, DIGEST] {
                let n = abort_frame(&mut hub.seats[0].control, &nonce, &named, &mut frame).unwrap();
                pairs.control(&frame[..n], own, 7, random, &mut |_, _| true).unwrap();
                let succession = pairs.succession.as_deref().unwrap();
                assert!(succession.retired && succession.plan.is_some());
                assert_eq!(pairs.declined(), Some("abort_retired"));
            }
            return;
        }
        assert_eq!((at, sent.len(), driver.cancels.as_slice()), (Some(Handover::Cancelled), 1, [manifest].as_slice()));
        // Tag 0 and the nonce before the seal; tag 1 and the digest after it. Sealed: 57 and 73.
        assert_eq!(sent[0].len(), 1 + if manifest == anchor { 57 } else { 73 });
        if case == Abort::Lost {
            // Never delivered: the guest's own expiry still ends the attempt, at 20 s.
            assert_eq!(pairs.lapsed(6 + HAND_OVER_MS), None);
            assert!(pairs.succession.is_some());
            assert_eq!(pairs.lapsed(6 + HAND_OVER_MS + 1), None);
            assert!(pairs.succession.is_none());
            return;
        }
        pairs.control(&sent[0][1..], own, 7, random, &mut |_, _| true).unwrap();
        match case {
            // Rolled back at once, long before the guest's own expiry.
            Abort::Collection | Abort::Digest => {
                assert!(pairs.succession.is_none());
                assert_eq!(pairs.declined(), Some("aborted"));
            }
            // Another manifest: the attempt and its plan stay; nothing rolled back.
            Abort::Stale => {
                assert!(pairs.succession.as_deref().unwrap().plan.as_deref().is_some_and(|plan| plan.manifest == [0x6e; 32]));
                assert_eq!(pairs.declined(), None);
            }
            Abort::NoPlan => {
                assert!(pairs.succession.as_ref().unwrap().plan.is_none());
                assert_eq!(pairs.declined(), None);
            }
            Abort::NoAttempt => {
                assert!(pairs.succession.is_none());
                assert_eq!(pairs.declined(), None);
            }
            Abort::Retired | Abort::Lost | Abort::Full => unreachable!(),
        }
    }

    #[test]
    fn abort_during_collection_rolls_the_survivor_back_at_once() { real_exchange(false, false, Some(Abort::Collection)); }

    #[test]
    fn abort_with_the_attempts_digest_rolls_the_survivor_back() { real_exchange(false, false, Some(Abort::Digest)); }

    #[test]
    fn abort_with_a_stale_digest_leaves_the_attempt_intact() { real_exchange(false, false, Some(Abort::Stale)); }

    #[test]
    fn digest_abort_without_a_plan_is_ignored() { real_exchange(false, false, Some(Abort::NoPlan)); }

    #[test]
    fn abort_without_an_attempt_is_ignored() { real_exchange(false, false, Some(Abort::NoAttempt)); }

    #[test]
    fn abort_after_a_verified_retire_is_never_sent_and_is_ignored() { real_exchange(false, false, Some(Abort::Retired)); }

    #[test]
    fn a_full_reliable_budget_skips_abort_without_spending_control() { real_exchange(false, false, Some(Abort::Full)); }

    #[test]
    fn a_lost_abort_still_ends_at_the_survivors_expiry() { real_exchange(false, false, Some(Abort::Lost)); }

    /// A valid private Prepare on the survivor's real control. Keep an Installed
    /// report in the worker queue to exercise cancellation under backpressure.
    /// The room comes back too: the creator's control seals only while the worker's
    /// active-member table it points at is alive.
    #[cfg(debug_assertions)]
    fn abort_survivor(retire: bool) -> (Pairs, Box<MemberControl>, u64, eden_mainline_adapter::secure::private_transfer_fixture::PrivateRoom) {
        let (mut room, mut visit, plan, now) = crate::p2p::private_rows::abort_fixture();
        let mut frame = [0; AUTHORITY_FRAME];
        let retirement = retire.then(|| {
            visit.report_installed();
            room.set_time(now + 1);
            visit.retire(&mut room, now + 1).unwrap()
        });
        let (scope, _, generation) = visit.snapshot.scope();
        let mut members = [[0; MEMBER_ID]; 8];
        for (slot, v) in members.iter_mut().zip(visit.live.voters()) { *slot = v.member; }
        let mut pairs = Pairs::new(visit.guest.member);
        let mut host = visit.guest.host;
        let mut elector = Elector::new(scope, plan.candidate, &mut |bytes| { bytes.fill(31); true }).unwrap();
        *elector.voter_mut() = visit.guest.voter;
        pairs.elector = Some(elector);
        pairs.roster = Some(Roster::new(generation, room.voter.identity().member, members).unwrap());
        pairs.begin(now);
        pairs.state = Some(Box::new(visit.snapshot));
        pairs.snapshot = true;
        let transfer = plan.transfer();
        let succession = pairs.succession.as_deref_mut().unwrap();
        succession.private = Some(Box::new((visit.prior, visit.live)));
        succession.plan = Some(plan);
        if let Some(receipt) = retirement {
            let mut message = [0; 8 + RETIREMENT_BYTES];
            let n = Message::encode(PLANNED_RETIRE, receipt.as_bytes(), &mut message).unwrap();
            let n = host.seal_authority_message(&message[..n], &mut frame).unwrap();
            pairs.control(&frame[..n], HOST, now + 1, &mut |_| false, &mut |_, _| false).unwrap();
            assert!(pairs.succession.as_ref().unwrap().retired);
        } else {
            let mut message = [0; 72];
            let n = installed_report(transfer, transfer, &mut message).unwrap();
            let n = pairs.control.seal_authority_message(&message[..n], &mut frame).unwrap();
            pairs.outbox.push_back(frame[..n].into());
            pairs.mail.push_back((members[0], Box::from(&b"old election"[..])));
            pairs.post(&mut |_, _| false);
            assert_eq!(pairs.outbox.len(), 1);
        }
        (pairs, host, now, room)
    }

    #[cfg(debug_assertions)]
    fn deliver_abort(pairs: &mut Pairs, host: &mut MemberControl, now: u64) {
        let digest = pairs.succession.as_ref().unwrap().plan.as_ref().unwrap().manifest;
        let mut frame = [0; AUTHORITY_FRAME];
        let n = abort_frame(host, &[19; 16], &digest, &mut frame).unwrap();
        pairs.control(&frame[..n], HOST, now + 2, &mut |_| false, &mut |_, _| panic!("stale response")).unwrap();
    }

    #[cfg(debug_assertions)]
    #[test]
    fn aborted_attempt_discards_only_attempt_work() {
        let (mut pairs, mut host, now, _room) = abort_survivor(false);
        // A certification response behind Installed is unrelated and keeps its turn.
        let certificate = &b"EDMI\x01\x0bcert"[..];
        pairs.outbox.push_back(certificate.into());
        deliver_abort(&mut pairs, &mut host, now);
        assert_eq!(pairs.declined(), Some("aborted"));
        assert!(pairs.succession.is_none() && pairs.state.is_none() && !pairs.snapshot);
        assert!(pairs.mail.is_empty() && pairs.outbox.len() == 1);
        assert_eq!(&*pairs.outbox[0], certificate);
    }

    #[cfg(debug_assertions)]
    #[test]
    fn lost_abort_and_replacement_drop_the_same_attempt_work() {
        for replace in [false, true] {
            let (mut pairs, _, now, _room) = abort_survivor(false);
            if replace { pairs.begin(now + 1); }
            else { assert!(pairs.lapsed(now + HAND_OVER_MS + 1).is_none()); }
            assert_eq!(pairs.succession.is_some(), replace);
            assert!(pairs.state.is_none() && !pairs.snapshot);
            assert!(pairs.outbox.is_empty() && pairs.mail.is_empty());
        }
    }

    #[cfg(debug_assertions)]
    #[test]
    fn real_retirement_survives_late_abort() {
        let (mut pairs, mut host, now, _room) = abort_survivor(true);
        deliver_abort(&mut pairs, &mut host, now);
        assert_eq!(pairs.declined(), Some("abort_retired"));
        let succession = pairs.succession.as_ref().unwrap();
        assert!(succession.retired && succession.retirement.is_some() && succession.plan.is_some());
        assert!(pairs.snapshot && pairs.state.is_some());
    }

    /// The tag follows the room's frozen digest; nothing is sealed without the attempt.
    #[test]
    fn same_digest_compares_whole_digests_only() {
        assert!(same_digest(&[3; 32], &[3; 32]));
        let mut last = [3; 32];
        last[31] = 4;
        assert!(!same_digest(&[3; 32], &last));
        assert!(!same_digest(&[3; 32], &[3; 31]));
        assert!(!same_digest(&[3; 32], &[3; 33]));
    }

    /// A room socket that nothing is sent on and nothing arrives at.
    #[derive(Debug)]
    struct Quiet;

    impl DatagramSocket for Quiet {
        fn local_addr(&self) -> io::Result<SocketAddrV4> { Ok(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 4_000)) }
        fn send_to(&mut self, _: &[u8], _: SocketAddrV4) -> io::Result<()> { Ok(()) }
        fn recv_from(&mut self, _: &mut [u8]) -> io::Result<Option<(SocketAddrV4, usize)>> { Ok(None) }
    }

    /// Members that follow report Installed only with a drained shadow leg (stage 3b): the
    /// test gives the creator each survivor's report as that stage will, sealed on the
    /// survivor's own old control with the signed Prepare's transfer and a nonzero boundary.
    fn installed_by_all(room: &mut Room) {
        let transfer = room.hub.prepared().unwrap();
        for index in 0..room.members.len() {
            let (id, pairs) = (room.members[index].id, &mut room.members[index].pairs);
            let mut report = [0; 8 + 64];
            let n = installed_report(transfer, [0x5a; 32], &mut report).unwrap();
            let mut frame = [0; 1 + AUTHORITY_FRAME];
            let n = pairs.control.seal_authority_message(&report[..n], &mut frame).unwrap();
            assert!(room.hub.heard(&id, &frame[..n]));
            assert!(!room.hub.heard(&id, &frame[..n]), "one report per survivor");
        }
    }

    /// A room of three guests, every survivor's Installed given as stage 3b will, up to the
    /// pass after the candidate leased it. The candidate's place among the members.
    fn retired_with_followers(driver: &mut Driver) -> (Room, usize) {
        let mut room = Room::planned(3);
        assert!(room.hand_over(driver));
        assert_eq!(room.step(driver, &[]), Some(Handover::Running));
        // Followers report nothing of their own on this stage: the creator waits.
        assert_eq!(room.step(driver, &[]), Some(Handover::Running));
        assert_eq!(driver.signed, 0);
        installed_by_all(&mut room);
        room.run(driver, |room| (0..3).any(|index| room.succession(index).lease.is_some()));
        assert_eq!(driver.signed, 1);
        assert_eq!(room.step(driver, &[]), Some(Handover::Running));
        let first = room.members.iter().position(|member| Some(member.id) == driver.candidate).unwrap();
        (room, first)
    }

    #[test]
    fn a_candidate_with_members_to_follow_takes_nothing_before_their_drained_legs() {
        let mut driver = Driver::default();
        let (mut room, first) = retired_with_followers(&mut driver);
        let now = room.now;
        assert!(room.members[first].pairs.succession(now, 0).is_none());
        assert_eq!(room.succession(first).lost, Some("restore"));
        // The creator retired: it never resumes, and the attempt ends failed, not cancelled.
        let began = room.now;
        assert_eq!(room.run(&mut driver, |room| room.now > began + HAND_OVER_MS), Some(Handover::Failed));
        assert!(driver.cancels.is_empty() && driver.retired);
    }

    #[test]
    fn the_successor_restores_the_room_and_each_member_that_follows_returns_to_it() {
        let mut driver = Driver::default();
        let (mut room, first) = retired_with_followers(&mut driver);
        let (taker, now) = (room.members[first].id, room.now);
        let term = room.members[first].pairs.control.grant().coordinator_generation + 1;
        // Each of the others: its channel to the candidate, in the room's next term, once.
        for index in (0..3).filter(|index| *index != first) {
            let (own, reached) = (room.members[index].id, room.members[first].socket);
            let pairs = &mut room.members[index].pairs;
            assert!(pairs.pending());
            let Some(Role::Guest { host, to }) = pairs.succession(now, 0) else { panic!("no channel to the member that took the room") };
            assert_eq!((host, to), (taker, reached));
            assert_eq!(pairs.control.grant().coordinator_generation, term);
            assert_eq!(pairs.member(), own);
            assert!(pairs.began().is_some_and(|began| began <= now));
            assert!(!pairs.pending());
            assert!(pairs.links.is_empty());
            assert!(pairs.returned().is_none());
        }
        // The candidate: `succession` gives no room with members to follow until stage 3b
        // drains their legs (the row above). What 3b's candidate will be given is built
        // here from the same lease, plan and verified Retire, so that the successor's side
        // of their return runs on the room the adapter restores.
        let pairs = &mut room.members[first].pairs;
        let (lease, voter) = (pairs.succession.as_mut().unwrap().lease.take().unwrap(), pairs.elector.as_ref().unwrap().voter());
        let succession = pairs.succession.as_deref().unwrap();
        let plan = succession.plan.as_deref().unwrap();
        assert!(succession.retired && succession.retirement.is_some());
        // Each member that follows over its direct link's proved route (3b: its drained leg).
        let routes: Vec<_> = pairs.links.iter_mut().filter_map(|link| link.session.successor_route()).collect();
        assert_eq!(routes.len(), 2);
        let state = pairs.state.as_ref().unwrap();
        let successor = state.authorize(lease, &plan.survivors, voter.identity().member, state.scope().1 + 1, (now, 0), &routes).unwrap();
        let mut note = [0; 64];
        let n = pairs.elector.as_ref().unwrap().attached(&mut note).unwrap();
        let (note, chair): (Box<[u8]>, _) = (note[..n].into(), pairs.elector.take());
        let mut seed = room.seed;
        let mut crypto = |bytes: &mut [u8]| -> io::Result<()> { fill(&mut seed, bytes); Ok(()) };
        let restored = SecureRendezvous::new_successor(Rendezvous::new(Quiet, &[]).unwrap(), successor, None, (now, 0), &mut crypto).unwrap();
        // The successor's own room: a seat for each member that stayed, at the address it
        // is reached at, under the room address it had, with the channel its note opens.
        let own = room.members[first].room;
        drop(room.members.remove(first));
        let mut hub = Hub::taken(taker, note, chair, now);
        assert!(hub.restored());
        let mut seats = Vec::new();
        for seat in restored.seats.into_iter().flatten() {
            let (id, control) = (seat.route.member.member, seat.route.control);
            let member = room.members.iter().find(|member| member.id == id).unwrap();
            assert_eq!((seat.route.endpoint, seat.route.member.virtual_ip), (member.socket, member.room));
            assert_eq!(hub.kept(seat.seat.get(), seat.route.endpoint, seat.route.member.virtual_ip, control), Some(id));
            seats.push((seat.seat.get(), id));
        }
        assert_eq!(seats.len(), 2);
        let generation = restored.driver.roster_generation();
        // A member that has not come back keeps its seat for twenty seconds and no longer.
        assert!(hub.accepting_returns(now + HAND_OVER_MS) && !hub.accepting_returns(now + HAND_OVER_MS + 1));
        assert_eq!(hub.absent(now + HAND_OVER_MS), None);
        assert_eq!(hub.absent(now + HAND_OVER_MS + 1), Some(seats[0].0));
        for (seat, id) in seats {
            // The first connection stayed silent. Only the replacement receives the frames.
            let first = hub.greet(seat, generation, own).unwrap();
            let greeting = hub.greet(seat, generation, own).expect("replacement gets the return greeting");
            assert_eq!(greeting, first);
            let member = room.members.iter_mut().find(|member| member.id == id).unwrap();
            let mut answers = Vec::new();
            for message in greeting.iter() {
                assert_eq!(message[0], CONTROL_MESSAGE);
                member.pairs.control(&message[1..], member.room, now, &mut |_| true, &mut |path, frame| { answers.push(wire_of(path, frame)); true }).unwrap();
            }
            assert_eq!(member.pairs.roster.unwrap().coordinator(), taker);
            let [Wire::Host(key)] = &answers[..] else { panic!("one frame, for the host") };
            assert!(hub.returning(seat, key));
            // Its Join is taken only once its note is in, and only for the address it had.
            let join = |room: Ipv4Addr| [&4u32.to_be_bytes()[..], b"Nick", &room.octets()[..], &1u32.to_be_bytes()[..]].concat();
            assert_eq!(hub.keeps(seat), Some((id, member.room)));
            assert_eq!(hub.rejoins(seat, &join(member.room)), Some(false));
            // Step S8c: an On row says nothing on the new control before the note went.
            member.pairs.relay_consent(true);
            let mut said = Vec::new();
            member.pairs.participate(now, &mut |path, frame| { said.push(wire_of(path, frame)); true });
            assert!(!said.iter().any(intent) && member.pairs.handing_over(), "no consent before the note");
            let note = member.pairs.returned().unwrap();
            assert!(member.pairs.returned().is_none());
            assert!(!hub.returning(seat + 1, &note));
            assert!(hub.returning(seat, &note) && !hub.returning(seat, &note));
            assert_eq!(hub.rejoins(seat, &join(member.room)), Some(true));
            assert!(hub.rejoined(seat) && !hub.rejoined(seat));
            assert!(hub.greet(seat, generation, own).is_none());
            assert_eq!(hub.rejoins(seat, &join(own)), Some(false));
        }
        assert_eq!(hub.absent(now + HAND_OVER_MS + 1), None);
        // Activated for the planned transfer: the room is the successor's own from here.
        assert!(hub.hold_socket(false));
        hub.activated();
        assert!(!hub.restored());
        // Activation precedes the report in Attempt::taken. The old client
        // must still get polled, even on its last (ACK or timeout) pass.
        assert!(hub.hold_socket(true));
        assert!(!hub.hold_socket(false));
        // Step S8c: consent moves onto the successor's control. The activated room keeps a
        // consent pool from its first roster, nobody consenting; nothing of the creator's
        // pool is carried. Each member that followed and sent its note says its own row once
        // on the new control: the On row its intent, a row that went Off during the hand-over
        // nothing, so it is not in the successor's consent. Not here: the adapter opens an
        // intent only on the activated room's live authority, and this fixture's restored
        // room is not activated by the adapter (`activate_planned` declines it), so the
        // successor's count of the intent is not exercised; the member side is.
        hub.announce(&crate::reliable::Budget::default(), generation, own, &mut |_| true, &mut |_, _| true);
        let pool = |hub: &Hub| hub.participant.as_deref().and_then(|party| party.coordinator.as_deref()).map(|c| c.pool().consent());
        let roster = room.members[0].pairs.roster.unwrap();
        let ids = [room.members[0].id, room.members[1].id];
        assert!(pool(&hub).is_some_and(|consent| ids.iter().all(|id| !consent.allows(&roster, *id))), "the successor's own pool, nobody consenting");
        room.members[1].pairs.relay_consent(false);
        let mut intents = Vec::new();
        for member in &mut room.members {
            assert!(!member.pairs.handing_over(), "followed and its note sent");
            let mut said = Vec::new();
            member.pairs.participate(now, &mut |path, frame| { said.push(wire_of(path, frame)); true });
            intents.push(said.into_iter().filter(intent).collect::<Vec<_>>());
        }
        assert_eq!(intents.iter().map(Vec::len).collect::<Vec<_>>(), [1, 0], "the On row once, the Off row nothing");
        // Said once in this generation.
        let mut again = Vec::new();
        room.members[0].pairs.participate(now, &mut |path, frame| { again.push(wire_of(path, frame)); true });
        assert!(!again.iter().any(intent));
    }

    #[test]
    fn a_member_votes_nobody_out_before_the_creators_verified_retirement() {
        let mut room = Room::planned(1);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        // The Prepare reaches the member, its Installed report does not count yet: the
        // creator has not retired, so a proposal to take it out is nothing.
        let member = room.members[0].id;
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Running));
        let (mut proposal, mut frame) = ([0; MESSAGE_MAX], [0; 1 + AUTHORITY_FRAME]);
        let transfer = room.hub.transfer.as_deref_mut().unwrap();
        let next = transfer.chair.without(&transfer.chair.identity().member).unwrap();
        let n = transfer.chair.propose(&next, &mut proposal).unwrap();
        let seat = room.hub.seats.iter_mut().find(|seat| seat.member == member).unwrap();
        frame[0] = CONTROL_MESSAGE;
        let n = seat.control.seal_authority_message(&proposal[..n], &mut frame[1..]).unwrap();
        room.told(vec![(member, frame[..1 + n].to_vec())]);
        assert!(!room.succession(0).retired && room.succession(0).next.is_none());
        // A Retire for another plan is nothing either.
        let mut wire = [0; 8 + RETIREMENT_BYTES];
        let n = Message::encode(PLANNED_RETIRE, &receipt(room.hub.seats[0].control.grant().room, [9; 32], RETIRED), &mut wire).unwrap();
        let seat = room.hub.seats.iter_mut().find(|seat| seat.member == member).unwrap();
        let sealed = seat.control.seal_authority_message(&wire[..n], &mut frame[1..]).unwrap();
        room.told(vec![(member, frame[..1 + sealed].to_vec())]);
        assert!(!room.succession(0).retired);
    }

    #[test]
    fn a_room_with_a_member_to_follow_is_never_retired_and_cancels_at_the_deadline_serving_on() {
        let mut room = Room::planned(2);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        let began = room.now;
        // Until the attempt ends: after a cancel the hub has no transfer to report on.
        let at = room.run(&mut driver, |room| room.hub.transfer.is_none());
        // Without a drained shadow leg nobody reports Installed: no retirement, and the
        // creator cancels with the sealed manifest's digest, not the anchor, at the
        // deadline and not before it.
        assert_eq!(at, Some(Handover::Cancelled));
        assert!(room.now > began + HAND_OVER_MS);
        assert_eq!(driver.signed, 0);
        assert_eq!(driver.cancels.len(), 1);
        assert!(driver.frozen.is_none() && Some(driver.cancels[0]) == driver.sealed);
        assert_eq!(room.hub.stalled(), Some("installed"));
        // The members stay its members once the deadline passed without a Retire.
        for index in 0..2 { assert_eq!(room.members[index].pairs.lapsed(room.now), None); }
        assert!(room.members.iter().all(|member| member.pairs.succession.is_none()));
    }

    #[test]
    fn a_declined_signature_after_sealing_cancels_the_manifest_and_allows_a_retry() {
        let mut room = Room::planned(1);
        let mut driver = Driver { decline_prepare: true, ..Driver::default() };
        assert!(room.hand_over(&mut driver));
        let anchor = driver.frozen.unwrap();
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Cancelled));
        let manifest = driver.sealed.unwrap();
        assert_ne!(anchor, manifest);
        assert_eq!(driver.cancels, [manifest]);
        assert!(driver.frozen.is_none() && !driver.retired);
        assert!(room.hand_over(&mut driver));
        room.run(&mut driver, |room| room.succession(0).lease.is_some());
        assert!(room.takes(0, true));
    }

    #[test]
    fn a_cancelled_hand_over_is_begun_again_on_the_same_controls_and_then_succeeds() {
        let mut room = Room::planned(1);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        // The Prepare never arrives, nor a report: the creator cancels at the deadline.
        let member = room.members[0].id;
        let began = room.now;
        while room.now <= began + HAND_OVER_MS + 200 {
            let at = room.lead(&mut driver, &[member]);
            room.now += 100;
            if at == Some(Handover::Cancelled) { break; }
        }
        assert!(room.hub.transfer.is_none() && room.hub.chair.is_some() && driver.frozen.is_none());
        // A second attempt: same chair, same cohort, a fresh freeze and a fresh roster.
        let first = driver.cancels[0];
        assert!(room.hand_over(&mut driver));
        assert_ne!(driver.frozen, Some(first));
        room.run(&mut driver, |room| room.succession(0).lease.is_some());
        assert!(room.takes(0, true));
        assert_eq!(room.step(&mut driver, &[]), Some(Handover::Done));
        assert_eq!(driver.signed, 1);
    }

    impl Room {
        /// The room of the member at `index`, the one that took this room: the same room (the
        /// host tests' rooms all draw the same room id), hosted by that member under its own
        /// identity with its vote as the chair, and `guests` newcomers admitted by code. Its
        /// clock goes on from this room's, past any vote of its still holding, and its roster
        /// generations go on from the electorate its chair was certified in.
        fn next(&self, index: usize, chair: Box<Elector>, guests: u8) -> Room {
            let mut room = Room::of(0);
            let (_, generation) = chair.cohort().unwrap().scope();
            (room.now, room.seed, room.live) = (self.now + 10_000, self.seed + 50_000, Some(Arc::new(())));
            (room.hub.creator, room.hub.chair) = (Some(self.members[index].id), Some(chair));
            // A restored room goes on from the generations of the room it was; a fresh test
            // host starts at none, and counts a join and a leave each.
            while room.generation < generation {
                room.join(200);
                room.leave(0);
            }
            for number in 1..=guests { room.join(number); }
            room.settle();
            for member in &mut room.members { member.pairs.witness = Box::new(Checks); }
            room
        }

        /// The guest at 0 takes a two-member room handed over to it, tells the creator, and
        /// the creator's side ends Done: the taker's vote, the chair of its room.
        fn handed_to_first(&mut self, driver: &mut Driver) -> Box<Elector> {
            assert!(self.hand_over(driver));
            self.taken_by_first(driver)
        }

        /// As `handed_to_first`, for a hand-over already begun.
        fn taken_by_first(&mut self, driver: &mut Driver) -> Box<Elector> {
            self.run(driver, |room| room.members[0].pairs.succession.as_ref().is_some_and(|succession| succession.lease.is_some()));
            let now = self.now;
            let Some(Role::Host { chair: Some(chair), .. }) = self.members[0].pairs.succession(now, 1_000_000) else { panic!("the guest did not take the room") };
            let mut sent = Vec::new();
            assert!(self.members[0].pairs.report(&mut |path, frame| { sent.push(wire_of(path, frame)); true }));
            self.deliver(0, sent);
            assert_eq!(self.step(driver, &[]), Some(Handover::Done));
            assert_eq!(driver.signed, 1);
            chair
        }

        /// The members of the chair's certified electorate, in order.
        fn electorate(&self) -> Vec<Id> {
            let chair = self.hub.chair.as_ref().or(self.hub.transfer.as_ref().map(|transfer| &transfer.chair)).unwrap();
            chair.members().collect()
        }
    }

    fn sorted(mut members: Vec<Id>) -> Vec<Id> {
        members.sort_unstable();
        members
    }

    #[test]
    fn consent_waits_for_the_joint_vote_even_after_the_outbox_drains() {
        let mut first = Room::planned(1);
        let chair = first.handed_to_first(&mut Driver::default());
        let mut second = first.next(0, chair, 1);
        assert!(second.hand_over(&mut Driver::default()));
        let pairs = &mut second.members[0].pairs;
        let joint = pairs.joint.as_deref().unwrap();
        assert!(joint.voted && pairs.succession.is_none());
        let deadline = joint.since + HAND_OVER_MS;
        // No other outgoing frame or succession can mask a missing joint fence.
        pairs.outbox.clear();
        assert!(pairs.recovery_held(second.now));
        assert!(pairs.recovery_held(deadline));
        assert!(!pairs.recovery_held(deadline + 1));
        pairs.relay_consent(true);
        assert!(second.relay_turn(0, true).0.is_empty());
        second.now = deadline;
        assert!(second.relay_turn(0, true).0.is_empty());
        second.now += 1;
        let (_, taken) = second.relay_turn(0, true);
        assert!(taken.len() == 1 && intent(&taken[0]));
    }

    #[test]
    fn each_coordinator_recertifies_its_electorate_before_it_hands_over_a_to_b_to_c_to_d() {
        // A hands over to B: the first electorate, registered as it is.
        let mut first = Room::planned(1);
        let b = first.members[0].id;
        let chair = first.handed_to_first(&mut Driver::default());
        // B's electorate is B alone, certified by the change that took A out.
        assert_eq!(chair.members().collect::<Vec<_>>(), [b]);
        // B admits C, then hands over to C: the electorate moves from B alone to B and C
        // by a joint change before any state, and only then is the Prepare sealed.
        let mut second = first.next(0, chair, 1);
        let c = second.members[0].id;
        let mut driver = Driver::default();
        assert!(second.hand_over(&mut driver));
        assert_eq!(driver.asked, ["freeze", "roster"]);
        assert_eq!(second.hub.declined(), (None, 0));
        // C got B's electorate (EDAE 8) before the roster and voted; nothing of the
        // attempt is C's until the change is certified.
        assert!(second.members[0].pairs.joint.as_ref().is_some_and(|joint| joint.voted && joint.next.is_some()));
        assert!(second.members[0].pairs.succession.is_none());
        // The chair votes on its pass and C's vote, posted on C's pass, is counted; the
        // creator's next pass certifies.
        assert_eq!(second.step(&mut driver, &[]), Some(Handover::Running));
        assert_eq!(second.electorate(), [b]);
        assert_eq!(second.step(&mut driver, &[]), Some(Handover::Running));
        // Certified: the chair and C hold B and C; no state was sealed on those passes.
        assert_eq!(second.electorate(), sorted(vec![b, c]));
        assert_eq!(sorted(second.members[0].pairs.elector.as_ref().unwrap().members().collect()), sorted(vec![b, c]));
        assert!(second.members[0].pairs.joint.is_none() && second.members[0].pairs.succession.is_some());
        assert_eq!(driver.asked, ["freeze", "roster"]);
        let chair = second.taken_by_first(&mut driver);
        assert_eq!(driver.asked[2..4], ["state", "prepare"]);
        assert_eq!(chair.members().collect::<Vec<_>>(), [c]);
        // C admits D and hands over to D the same way.
        let mut third = second.next(0, chair, 1);
        let d = third.members[0].id;
        let mut driver = Driver::default();
        assert!(third.hand_over(&mut driver));
        for _ in 0..2 { assert_eq!(third.step(&mut driver, &[]), Some(Handover::Running)); }
        assert_eq!(third.electorate(), sorted(vec![c, d]));
        let chair = third.taken_by_first(&mut driver);
        assert_eq!(chair.members().collect::<Vec<_>>(), [d]);
        assert_eq!(driver.cancels.len(), 0);
    }

    /// B's room after A handed it over: C and E admitted, an attempt that certified B, C
    /// and E and then cancelled at its deadline (nobody to follow reports Installed before
    /// stage 3b). The certificate stays: the chair and both members hold B, C and E.
    fn certified_three_then_cancelled() -> Room {
        let mut first = Room::planned(1);
        let chair = first.handed_to_first(&mut Driver::default());
        let mut room = first.next(0, chair, 2);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        assert_eq!(room.run(&mut driver, |room| room.hub.transfer.is_none()), Some(Handover::Cancelled));
        assert_eq!(room.hub.stalled(), Some("installed"));
        assert_eq!(room.electorate().len(), 3);
        for member in &room.members { assert_eq!(member.pairs.elector.as_ref().unwrap().members().count(), 3); }
        room
    }

    #[test]
    fn a_full_queue_for_one_member_does_not_strand_another_with_half_a_certificate() {
        let mut first = Room::planned(1);
        let chair = first.handed_to_first(&mut Driver::default());
        let mut room = first.next(0, chair, 2);
        let (kept, gone) = (room.members[0].id, room.members[1].id);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        assert_eq!(room.step(&mut driver, &[]), Some(Handover::Running));

        // One queue rejects the first half after the chair has committed. That member
        // leaves. The other still needs both halves before the next change can succeed.
        let mut messages = Vec::new();
        let mut failures = 0;
        let result = room.hub.transfer(room.now, &mut driver, &crate::reliable::Budget::default(), &mut |_| true, &mut |to, message| {
            if *to == gone { failures += 1; return false; }
            assert_eq!(*to, kept);
            messages.push((*to, message.unwrap().to_vec()));
            true
        });
        assert_eq!(result, Some(Handover::Cancelled));
        assert_eq!(failures, 1);
        assert_eq!(driver.signed, 0);
        room.told(messages);
        let member = &room.members[0].pairs;
        assert!(member.joint.is_none());
        assert!(same(room.hub.chair.as_ref().unwrap().cohort().unwrap(), member.elector.as_ref().unwrap().cohort().unwrap()));
        room.leave(1);
        let chair = room.handed_to_first(&mut driver);
        assert_eq!(chair.members().collect::<Vec<_>>(), [kept]);
    }

    #[test]
    fn a_joiner_leaving_before_its_vote_does_not_pin_the_chair_to_the_lost_roster() {
        let mut first = Room::planned(1);
        let chair = first.handed_to_first(&mut Driver::default());
        let mut room = first.next(0, chair, 1);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        // The chair has run but has not received the newcomer's vote. That member
        // leaves and the chair keeps serving under its original electorate.
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Running));
        room.leave(0);
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Cancelled));
        assert_eq!(room.electorate(), [room.hub.creator.unwrap()]);
        assert_eq!(room.join(9).rosters, 1);
        room.settle();
        room.members[0].pairs.witness = Box::new(Checks);
        let chair = room.handed_to_first(&mut driver);
        assert_eq!(chair.members().collect::<Vec<_>>(), [room.members[0].id]);
    }

    /// A stand-in certification frame, the size of the adapter's largest (a certificate
    /// with eight ballots fits the authority frame; Ruling 754 adds no larger kind).
    const RECERT_FRAME: usize = AUTHORITY_FRAME;

    /// The adapter's background certification as the host rows need it: SSC's copy of
    /// what `admit_voter`, `sync_live_cohort` and `exchange_certification` in the adapter's
    /// planned_fixtures.rs do. Replace with those once the adapter exports them under its
    /// host-test feature (asked for a later pin).
    #[derive(Default)]
    struct Recert {
        room: [u8; 16],
        current: Option<AuthorityRoster>,
        predecessor: Option<AuthorityRoster>,
        restored: Option<AuthorityRoster>,
        installed: bool,
        enabled: usize,
        polls: usize,
        heard: usize,
        queued: usize,
        /// Graceful departures given a token, frames still to send on a departed member's
        /// old control (0xc7), and departure votes counted (0xc8).
        departures: usize,
        departure_queued: usize,
        departure_votes: usize,
    }

    impl Room {
        /// Background certification already running on the chair's certified electorate.
        fn certifying(&self) -> Driver {
            let cohort = self.hub.chair.as_ref().unwrap().cohort().unwrap();
            let cert = Recert { room: cohort.scope().0, current: copy_of(cohort), predecessor: copy_of(cohort), ..Default::default() };
            Driver { cert: Some(Box::new(cert)), ..Default::default() }
        }

        /// One background exchange to the live cohort: every voter of the electorate
        /// certified last that is still here votes the change, and the chair and every live
        /// member install it. False when the old majority is not here: nothing changes.
        fn recertify(&mut self, driver: &mut Driver) -> bool { self.recertify_with(driver, &mut []) }

        /// As `recertify`, with the votes of members that left gracefully: each votes on
        /// its old control for the old half only and installs nothing.
        fn recertify_with(&mut self, driver: &mut Driver, departed: &mut [Member]) -> bool {
            let cert = driver.cert.as_deref_mut().unwrap();
            let old = copy_of(cert.predecessor.as_ref().unwrap()).unwrap();
            let chair = self.hub.chair.as_deref_mut().unwrap();
            let mut keys = vec![chair.identity()];
            keys.extend(self.members.iter().filter_map(|member| member.pairs.elector.as_ref().map(|elector| elector.identity())));
            keys.sort_unstable_by_key(|key| key.member);
            let Some(next) = AuthorityRoster::new(old.scope().0, self.generation, &keys) else { return false };
            if same(&old, &next) { return true; }
            // Until certified, the live roster is ahead: no current certification.
            cert.current = None;
            let Some(transition) = RosterTransition::new(&old, &next) else { return false };
            let mut voters: Vec<&mut Voter> = vec![chair.voter_mut()];
            voters.extend(self.members.iter_mut().filter_map(|member| member.pairs.elector.as_deref_mut().map(Elector::voter_mut)));
            let (mut olds, mut news) = (Vec::new(), Vec::new());
            for voter in &mut voters {
                let Some(ballot) = voter.vote_transition(&transition, self.now) else { continue };
                if old.voters().any(|key| key == voter.identity()) { olds.push(ballot); }
                news.push(ballot);
            }
            for gone in departed.iter_mut() {
                let Some(voter) = gone.pairs.elector.as_deref_mut().map(Elector::voter_mut) else { continue };
                let Some(ballot) = voter.vote_transition(&transition, self.now) else { continue };
                if old.voters().any(|key| key == voter.identity()) { olds.push(ballot); }
            }
            let Some(joint) = transition.commit(&olds, &news) else { return false };
            for voter in voters { assert!(voter.install_transition(joint)); }
            (cert.current, cert.predecessor, cert.installed) = (copy_of(&next), Some(next), true);
            true
        }

        /// The member at `index` says it leaves: the hub frees its seat at once (the adapter
        /// releases it, as `release_for_certification` does) and keeps its old control for
        /// its vote. The member's own side, its vote with it, goes to the row.
        fn depart(&mut self, index: usize, driver: &mut Driver) -> Member {
            let seat = self.seats.remove(index);
            let member = self.members.remove(index);
            assert_eq!(self.hub.depart(&member.id, self.now, driver), Some((seat, true)));
            assert!(self.host.release_seat(SeatId::from_raw(seat).unwrap()));
            self.generation += 1;
            self.announce();
            member
        }

        /// One certification pass of the host's worker: what it queued, per member.
        fn certification_pass(&mut self, driver: &mut Driver, refuse: Option<Id>) -> (Certifying, Vec<(Id, Vec<u8>)>) {
            let mut queued = Vec::new();
            let done = self.hub.certification_pass(self.now, driver, &mut |to, message| {
                let Some(message) = message.filter(|_| refuse != Some(*to)) else { return false };
                queued.push((*to, message.to_vec()));
                true
            });
            (done, queued)
        }
    }

    #[test]
    fn the_creator_is_certified_alone_before_any_reservation_and_a_successor_on_its_restored_cohort() {
        let mut seed = 0u32;
        let mut driver = Driver { cert: Some(Box::new(Recert { room: [4; 16], ..Default::default() })), ..Default::default() };
        let mut hub = Hub::new();
        assert!(hub.certify_genesis(&mut driver, &mut |bytes| { fill(&mut seed, bytes); true }));
        let creator = hub.creator.unwrap();
        let chair = hub.chair.as_ref().unwrap();
        assert_eq!(chair.members().collect::<Vec<_>>(), [creator]);
        assert_eq!(chair.cohort().unwrap().scope(), ([4; 16], 1));
        // Once: a second start, or one on a room that already began, does nothing.
        assert!(!hub.certify_genesis(&mut driver, &mut |bytes| { fill(&mut seed, bytes); true }));
        assert_eq!(driver.cert.as_ref().unwrap().enabled, 1);
        // Without the adapter's genesis scope nothing starts and the room is as it was.
        let mut plain = Hub::new();
        assert!(!plain.certify_genesis(&mut Driver::default(), &mut |bytes| { fill(&mut seed, bytes); true }));
        assert!(plain.creator.is_none() && plain.chair.is_none());
        // A successor goes on from the exact cohort the members that stayed certified.
        let voters: Vec<_> = (1..=2u8).map(|n| Elector::new([4; 16], [n; 16], &mut |bytes| { fill(&mut seed, bytes); true }).unwrap()).collect();
        let identities: Vec<_> = voters.iter().map(|voter| voter.identity()).collect();
        let cohort = AuthorityRoster::new([4; 16], 7, &identities).unwrap();
        let mut chair = voters.into_iter().next().unwrap();
        assert!(chair.enroll(copy_of(&cohort).unwrap()));
        let mut driver = Driver { cert: Some(Box::new(Recert { room: [4; 16], restored: copy_of(&cohort), ..Default::default() })), ..Default::default() };
        let mut taken = Hub::taken([1; 16], Box::new([]), Some(chair), 0);
        assert!(taken.certify_successor(&mut driver));
        assert!(same(driver.current_certification().as_ref().unwrap(), &cohort));
        // Any other cohort is not this room's restored one.
        let other = AuthorityRoster::new([4; 16], 8, &identities).unwrap();
        let mut driver = Driver { cert: Some(Box::new(Recert { room: [4; 16], restored: Some(other), ..Default::default() })), ..Default::default() };
        let mut taken = Hub::taken([1; 16], Box::new([]), taken.chair.take(), 0);
        assert!(!taken.certify_successor(&mut driver));
    }

    #[test]
    fn a_certification_pass_queues_at_most_one_bounded_frame_per_member_and_nothing_during_a_hand_over() {
        let mut room = certified_three_then_cancelled();
        let mut driver = room.certifying();
        driver.cert.as_mut().unwrap().queued = 16;
        let (done, queued) = room.certification_pass(&mut driver, None);
        // One frame for each of the two members, on the sealed control (CONTROL_MESSAGE),
        // each within the control's authority frame.
        assert_eq!((done.frames, queued.len()), (2, 2));
        assert_eq!(done.bytes as usize, 2 * (1 + RECERT_FRAME));
        assert!(queued.iter().all(|(_, message)| message[0] == CONTROL_MESSAGE && message.len() <= 1 + AUTHORITY_FRAME));
        assert_eq!(sorted(queued.iter().map(|(to, _)| *to).collect()), sorted(room.members.iter().map(|member| member.id).collect()));
        // A member's answer is taken by the certification reader; any other frame is left
        // whole for the hub's own reader.
        let c = room.members[0].id;
        assert!(room.hub.certification(&c, &[0xc6; 8], room.now, &mut driver));
        assert!(!room.hub.certification(&c, &[0x01; 8], room.now, &mut driver));
        assert!(!room.hub.certification(&[0xee; MEMBER_ID], &[0xc6; 8], room.now, &mut driver));
        assert_eq!(driver.cert.as_ref().unwrap().heard, 1);
        // A frame that could not be queued sends that member away, as for any sealed control
        // message; the other member is served.
        let (done, _) = room.certification_pass(&mut driver, Some(c));
        assert_eq!(done.frames, 1);
        assert!(room.hub.seats.iter().any(|seat| seat.member == c && seat.retired));
        // While a hand-over runs, certification is the adapter's to hold: nothing is sent.
        let mut room = certified_three_then_cancelled();
        let mut driver = room.certifying();
        assert!(room.hand_over(&mut driver));
        driver.cert.as_mut().unwrap().queued = 16;
        let polls = driver.cert.as_ref().unwrap().polls;
        let (done, queued) = room.certification_pass(&mut driver, None);
        assert_eq!((done, queued.len(), driver.cert.as_ref().unwrap().polls), (Certifying::default(), 0, polls));
        let c = room.members[0].id;
        assert!(!room.hub.certification(&c, &[0xc6; 8], room.now, &mut driver));
    }

    #[test]
    fn graceful_leaves_one_at_a_time_keep_the_room_certified_and_the_hand_over_needs_no_joint_change() {
        let mut room = certified_three_then_cancelled();
        let mut driver = room.certifying();
        // E leaves, D joins, C leaves: without certification in between, B and D of B, C and
        // E are short of the old majority (the row below). Certified after each change, the
        // electorate follows the live roster.
        room.leave(1);
        assert!(room.recertify(&mut driver));
        room.join(9);
        room.settle();
        assert!(room.recertify(&mut driver));
        room.leave(0);
        room.settle();
        assert!(room.recertify(&mut driver));
        let (done, _) = room.certification_pass(&mut driver, None);
        assert!(done.installed);
        let live = sorted(vec![room.hub.creator.unwrap(), room.members[0].id]);
        assert_eq!(sorted(room.electorate()), live);
        // The attempt takes the live certified electorate: no EDAE 8, no joint change.
        driver.asked.clear();
        assert!(room.hand_over(&mut driver));
        assert_eq!(room.hub.declined(), (None, 0));
        assert_eq!(driver.asked, ["freeze", "roster", "state"]);
        assert!(room.members[0].pairs.joint.is_none() && room.members[0].pairs.succession.is_some());
    }

    #[test]
    fn a_proactive_change_cannot_be_overtaken_by_a_planned_freeze() {
        let mut room = certified_three_then_cancelled();
        let mut driver = room.certifying();
        // The chair has installed the change locally. Neither the two halves nor
        // the member acknowledgements are guaranteed yet.
        driver.cert.as_mut().unwrap().current = None;
        assert!(!room.hand_over(&mut driver));
        assert_eq!(room.hub.declined(), (Some("certifying"), 0));
        assert!(driver.asked.is_empty() && room.hub.transfer.is_none());
        // A newer generation does not allow a second joint vote over the first.
        room.leave(1);
        assert!(!room.hand_over(&mut driver));
        assert_eq!(room.hub.declined(), (Some("certifying"), 0));
        assert!(driver.asked.is_empty() && room.hub.transfer.is_none());
        assert!(room.recertify(&mut driver));
        assert!(room.hand_over(&mut driver));
        assert!(room.hub.transfer.as_ref().unwrap().joint.is_none());
    }

    #[test]
    fn an_abrupt_loss_of_the_majority_still_declines_with_the_room_kept_and_nobody_sent_away() {
        let mut room = certified_three_then_cancelled();
        let mut driver = room.certifying();
        let electorate = room.electorate();
        // C and E are gone together, before any certification could run: B alone cannot
        // certify the change, and D joins.
        room.leave(1);
        room.leave(0);
        assert!(!room.recertify(&mut driver));
        room.join(9);
        room.settle();
        assert!(!room.recertify(&mut driver));
        room.certification_pass(&mut driver, None);
        assert!(driver.current_certification().is_none());
        assert!(!room.hand_over(&mut driver));
        assert_eq!(room.hub.declined(), (Some("majority_lost"), 1));
        assert!(driver.asked.is_empty() && room.hub.transfer.is_none());
        assert_eq!(room.electorate(), electorate);
        assert_eq!(room.hub.seats.len(), 1);
        assert!(room.hub.seats.iter().all(|seat| !seat.retired));
    }

    /// B's room after C and E left together and D joined (the row above): B, C and E are
    /// certified, B and D are live, and the certified majority is gone. `private`: the
    /// room's policy is private-voluntary.
    fn majority_lost_room(private: bool) -> (Room, Driver) {
        let mut room = certified_three_then_cancelled();
        let mut driver = room.certifying();
        driver.private = private;
        room.leave(1);
        room.leave(0);
        // The background change B alone cannot certify; D's voter stays out of it (the
        // stand-in private install registers a voter with no open transition only).
        assert!(!room.recertify(&mut driver));
        room.join_with_voter(9, Some(PRIVATE_TEST_SEED));
        room.settle();
        room.certification_pass(&mut driver, None);
        assert!(driver.current_certification().is_none());
        for member in &mut room.members { member.pairs.witness = Box::new(Checks); }
        (room, driver)
    }

    /// The stand-in EDAE 17 of `member` for the plan member `index` verified.
    fn private_certificate(room: &Room, index: usize) -> Vec<u8> {
        let plan = room.succession(index).plan.as_deref().unwrap();
        let reference = private::reference(&plan.prepared);
        let mut out = vec![0; private::CERTIFICATE_MESSAGE];
        let n = private::certificate(&reference, &[stand_in_ballot(room.members[index].id, &reference)], &mut out).unwrap();
        out.truncate(n);
        out
    }

    #[test]
    fn a_private_room_hands_over_by_its_live_coordinator_when_the_certified_majority_is_gone() {
        let (mut room, mut driver) = majority_lost_room(true);
        let (electorate, d) = (room.electorate(), room.members[0].id);
        // Only the live coordinator, for the roster generation it announced last.
        let (now, mut seed) = (room.now, room.seed);
        assert!(!room.hub.hand_over(Some(room.generation + 1), now, &mut |bytes| { fill(&mut seed, bytes); true }, &mut driver, &mut |_, _| true));
        assert_eq!(driver.private_asked, 0);
        assert!(room.hand_over(&mut driver));
        assert!(room.hub.private_transfer());
        assert_eq!((room.hub.declined(), driver.private_asked), ((None, 0), 1));
        // The adapter froze the room itself; no joint change, and the chair was not enrolled
        // in the live cohort: its electorate is the certified one.
        assert_eq!(driver.asked, ["roster", "state"]);
        assert!(room.hub.transfer.as_ref().unwrap().joint.is_none());
        assert_eq!(room.electorate(), electorate);
        // D saw for itself that the certified majority is gone: no joint vote, no cohort
        // registered, and the attempt is its own at once.
        let member = &room.members[0].pairs;
        assert!(member.joint.is_none() && member.elector.as_ref().unwrap().cohort().is_none());
        assert!(room.succession(0).private.is_some());
        // State and Prepare; D's ballot and Installed report; then the retirement against
        // D's ballot, the Retire and the certificate.
        assert_eq!(room.step(&mut driver, &[]), Some(Handover::Running));
        assert_eq!(driver.asked[1..], ["state", "prepare"]);
        // A certificate before the verified Retire installs nothing.
        let early = private_certificate(&room, 0);
        let now = room.now;
        room.members[0].pairs.host_said(&early, now);
        assert!(room.succession(0).installed.is_none());
        let transfer = room.hub.transfer.as_deref().unwrap();
        assert_eq!((transfer.reports, transfer.private.as_ref().unwrap().ballots.len()), (1, 1), "ballot and report");
        assert_eq!(room.step(&mut driver, &[]), Some(Handover::Running));
        assert_eq!((driver.signed, room.succession(0).retired), (1, true), "retired");
        assert!(room.succession(0).installed.is_some(), "installed");
        room.run(&mut driver, |room| room.succession(0).lease.is_some());
        assert!(room.succession(0).lease.is_some(), "lease");
        assert_eq!(driver.asked[3..], ["retire"]);
        assert_eq!((driver.votes.clone(), driver.signed), (vec![d], 1));
        let installed = room.succession(0).installed;
        assert!(installed.is_some() && room.succession(0).next.is_none() && !room.succession(0).voted);
        assert_eq!(room.members[0].pairs.elector.as_ref().unwrap().members().collect::<Vec<_>>(), [d]);
        // The same certificate again changes nothing.
        let again = private_certificate(&room, 0);
        let now = room.now + 1;
        room.members[0].pairs.host_said(&again, now);
        assert_eq!(room.succession(0).installed, installed);
        // D took the room and said so; the creator's part is over, and it begins nothing.
        assert!(room.takes(0, true));
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Done));
        assert!(!room.hand_over(&mut driver));
        assert_eq!(driver.private_asked, 1);
    }

    #[test]
    fn a_private_certificate_keeps_the_retirement_fence_across_a_late_completion() {
        let (mut room, mut driver) = majority_lost_room(true);
        assert!(room.hand_over(&mut driver));
        room.run(&mut driver, |room| room.succession(0).lease.is_some());
        assert!(room.hub.transfer.as_ref().unwrap().certified);
        let pairs = &mut room.members[0].pairs;
        assert!(matches!(pairs.succession(room.now, 1_000_000), Some(Role::Host { .. })));
        let mut sent = Vec::new();
        assert!(pairs.report(&mut |path, frame| { sent.push(wire_of(path, frame)); true }));
        room.now += HAND_OVER_MS + 1;
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Failed));
        room.deliver(0, sent);
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Done));
        assert!(driver.retired && driver.cancels.is_empty());
        assert!(!room.hand_over(&mut driver));
    }

    #[test]
    fn a_strict_room_with_the_certified_majority_gone_still_declines_exactly_as_before() {
        let (mut room, mut driver) = majority_lost_room(false);
        assert!(!room.hand_over(&mut driver));
        assert_eq!(room.hub.declined(), (Some("majority_lost"), 1));
        // The adapter was asked and froze nothing; nothing else was asked or sent.
        assert_eq!(driver.private_asked, 1);
        assert!(driver.asked.is_empty() && driver.frozen.is_none() && room.hub.transfer.is_none() && !room.hub.private_transfer());
        assert!(room.members[0].pairs.succession.is_none() && room.members[0].pairs.joint.is_none());
        assert!(!room.hand_over(&mut driver));
        assert_eq!(room.hub.declined(), (Some("majority_lost"), 2));
    }

    #[test]
    fn a_private_room_with_its_certified_majority_present_takes_the_ordinary_joint_path() {
        let mut room = certified_three_then_cancelled();
        let mut driver = room.certifying();
        driver.private = true;
        room.leave(1);
        assert!(room.hand_over(&mut driver));
        assert_eq!(driver.private_asked, 0);
        assert_eq!(driver.asked, ["freeze", "roster"]);
        assert!(room.hub.transfer.as_ref().unwrap().joint.is_some() && !room.hub.private_transfer());
        assert!(room.members[0].pairs.joint.as_ref().is_some_and(|joint| joint.voted));
        assert!(room.members[0].pairs.succession.is_none());
    }

    #[test]
    fn a_failed_private_retirement_cancels_and_a_retry_yields_one_coordinator() {
        let (mut room, mut driver) = majority_lost_room(true);
        let electorate = room.electorate();
        driver.decline = true;
        assert!(room.hand_over(&mut driver));
        let at = room.run(&mut driver, |room| room.hub.transfer.is_none());
        // Not retired: the creator serves on under its certified electorate; nobody took
        // the room or installed anything.
        assert_eq!(at, Some(Handover::Cancelled));
        assert_eq!((driver.signed, driver.frozen, room.electorate()), (0, None, electorate));
        assert!(room.succession(0).installed.is_none() && room.succession(0).lease.is_none() && !room.succession(0).retired);
        // A retry is a fresh private attempt; the first attempt's state is void.
        assert!(room.hand_over(&mut driver));
        assert_eq!(driver.private_asked, 2);
        assert!(room.succession(0).plan.is_none());
        room.run(&mut driver, |room| room.succession(0).lease.is_some());
        assert!(room.takes(0, true));
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Done));
        assert_eq!(driver.signed, 1);
    }

    #[test]
    fn the_retirement_fence_holds_on_the_private_path_and_no_member_takes_the_room_without_it() {
        let (mut room, mut driver) = majority_lost_room(true);
        let d = room.members[0].id;
        assert!(room.hand_over(&mut driver));
        // D hears the attempt but neither the Retire nor the certificate.
        assert_eq!(room.step(&mut driver, &[]), Some(Handover::Running));
        assert_eq!(room.step(&mut driver, &[d]), Some(Handover::Running));
        assert!(driver.retired && room.hub.retirement().is_some());
        let at = room.run(&mut driver, |room| room.hub.transfer.as_ref().is_some_and(|transfer| transfer.failed));
        // Retired, nobody took the room: it fails and is never cancelled back to the creator.
        assert_eq!(at, Some(Handover::Failed));
        room.hub.abandon();
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Failed));
        assert!(driver.cancels.is_empty() && driver.frozen.is_some());
        assert!(!room.hand_over(&mut driver));
        // With no verified retirement and no certificate, D installs nothing and asks for no
        // lease: no member takes a private room without its coordinator's retirement.
        assert!(!room.succession(0).retired && room.succession(0).installed.is_none());
        assert!(room.succession(0).lease.is_none() && room.succession(0).asking.is_none());
    }

    #[test]
    fn two_near_simultaneous_graceful_leaves_keep_the_room_certified_and_a_hand_over_then_begins() {
        let mut room = certified_three_then_cancelled();
        let mut driver = room.certifying();
        // C and E say they leave together, before any certification could run (the row
        // above loses the majority that way). Both seats are free at once; each old
        // control is kept for its member's vote alone.
        let mut gone = vec![room.depart(1, &mut driver)];
        gone.push(room.depart(0, &mut driver));
        assert_eq!((room.hub.lingering(), room.hub.seats.len(), driver.cert.as_ref().unwrap().departures), (2, 0, 2));
        // The pass sends each of them the exchange of its vote, on its old control, and
        // nothing else; nobody is sent away.
        driver.cert.as_mut().unwrap().departure_queued = 8;
        let (done, queued) = room.certification_pass(&mut driver, None);
        assert_eq!(done.frames, 2);
        assert_eq!(sorted(queued.iter().map(|(to, _)| *to).collect()), sorted(gone.iter().map(|member| member.id).collect()));
        assert!(queued.iter().all(|(_, message)| message[0] == CONTROL_MESSAGE && message[1] == 0xc7));
        // Each vote counts once, and lets its control go; nothing else is heard of them.
        for member in &gone {
            assert!(!room.hub.departure_vote(&member.id, &[0x01; 8], room.now, &mut driver));
            assert!(room.hub.departure_vote(&member.id, &[0xc8; 8], room.now, &mut driver));
            assert!(!room.hub.departure_vote(&member.id, &[0xc8; 8], room.now, &mut driver));
            assert!(!room.hub.heard(&member.id, &[0xc8; 8]));
        }
        assert_eq!((room.hub.lingering(), driver.cert.as_ref().unwrap().departure_votes), (0, 2));
        // With their votes the old majority certifies the change: the room stays certified,
        // D joins, and a hand-over then begins on the live electorate with no joint change.
        assert!(room.recertify_with(&mut driver, &mut gone));
        room.join(9);
        room.settle();
        assert!(room.recertify(&mut driver));
        assert!(room.certification_pass(&mut driver, None).0.installed);
        assert_eq!(sorted(room.electorate()), sorted(vec![room.hub.creator.unwrap(), room.members[0].id]));
        driver.asked.clear();
        assert!(room.hand_over(&mut driver));
        assert_eq!(room.hub.declined(), (None, 0));
        assert_eq!(driver.asked, ["freeze", "roster", "state"]);
    }

    #[test]
    fn losing_the_old_connection_drops_its_vote_even_without_a_certification_pass() {
        let mut room = certified_three_then_cancelled();
        let mut driver = room.certifying();
        let gone = room.depart(0, &mut driver);
        assert_eq!(room.hub.lingering(), 1);
        room.hub.retain_voters(&|id| id != &gone.id);
        assert_eq!(room.hub.lingering(), 0);
        assert!(!room.hub.departure_vote(&gone.id, &[0xc8; 8], room.now, &mut driver));
    }

    #[test]
    fn a_departed_members_vote_is_awaited_five_seconds_at_most_and_its_seat_is_reused_meanwhile() {
        let mut room = certified_three_then_cancelled();
        room.join(8);
        room.settle();
        let mut driver = room.certifying();
        // A full room (the creator and three members): one says it leaves, and a new member
        // takes the freed seat while the old control still waits for that vote.
        assert_eq!(room.members.len(), 3);
        let (gone, left_at) = (room.depart(2, &mut driver), room.now);
        room.join(9);
        room.settle();
        assert_eq!((room.members.len(), room.hub.seats.len(), room.hub.lingering()), (3, 3, 1));
        assert!(room.members.iter().all(|member| member.id != gone.id));
        // Up to the deadline the exchange goes on; at it the control is let go, and a late
        // vote counts for nothing.
        driver.cert.as_mut().unwrap().departure_queued = 8;
        room.now = left_at + LINGER_MS - 1;
        let (_, queued) = room.certification_pass(&mut driver, None);
        assert!(queued.iter().any(|(to, message)| *to == gone.id && message[1] == 0xc7));
        room.now += 1;
        let (_, queued) = room.certification_pass(&mut driver, None);
        assert!(queued.iter().all(|(to, _)| *to != gone.id));
        assert_eq!(room.hub.lingering(), 0);
        assert!(!room.hub.departure_vote(&gone.id, &[0xc8; 8], room.now, &mut driver));
        assert_eq!(driver.cert.as_ref().unwrap().departure_votes, 0);
        // During a hand-over a member that says it leaves is out at once and owes nothing.
        let mut room = certified_three_then_cancelled();
        let mut driver = room.certifying();
        assert!(room.hand_over(&mut driver));
        let c = room.members[0].id;
        assert!(matches!(room.hub.depart(&c, room.now, &mut driver), Some((_, false))));
        assert_eq!(room.hub.lingering(), 0);
        // And a member the hub does not hold frees nothing.
        assert_eq!(room.hub.depart(&[0xee; MEMBER_ID], room.now, &mut driver), None);
    }

    #[test]
    fn rotation_and_readmission_keep_the_certified_electorate_equal_to_the_live_roster() {
        let mut room = certified_three_then_cancelled();
        let mut driver = room.certifying();
        // E leaves; D joins; E's console comes back as a new member; C leaves.
        room.leave(1);
        assert!(room.recertify(&mut driver));
        for number in [9, 11] {
            room.join(number);
            room.settle();
            assert!(room.recertify(&mut driver));
        }
        room.leave(0);
        room.settle();
        assert!(room.recertify(&mut driver));
        room.certification_pass(&mut driver, None);
        let mut live: Vec<Id> = room.members.iter().map(|member| member.id).collect();
        live.push(room.hub.creator.unwrap());
        assert_eq!(sorted(room.electorate()), sorted(live));
        assert!(same(&driver.current_certification().unwrap(), room.hub.chair.as_ref().unwrap().cohort().unwrap()));
        assert!(room.hand_over(&mut driver));
        assert_eq!(room.hub.declined(), (None, 0));
        assert!(room.members.iter().all(|member| member.pairs.joint.is_none()));
    }
    #[test]
    fn a_member_of_the_electorate_leaves_and_the_next_hand_over_recertifies_the_rest() {
        let mut room = certified_three_then_cancelled();
        let (b, c) = (room.hub.creator.unwrap(), room.members[0].id);
        // E leaves: B and C are still a majority of B, C and E, and the live cohort is B, C.
        room.leave(1);
        let mut driver = Driver::default();
        let chair = room.handed_to_first(&mut driver);
        assert_eq!(room.hub.declined(), (None, 0));
        assert_eq!(chair.members().collect::<Vec<_>>(), [c]);
        assert_eq!(driver.cancels.len(), 0);
        assert!(b != c);
    }

    #[test]
    fn a_hand_over_after_most_of_the_electorate_left_is_declined_counted_and_the_room_serves_on() {
        let mut room = certified_three_then_cancelled();
        let electorate = room.electorate();
        // C and E leave and D joins: B alone is one of three, short of the old majority.
        room.leave(1);
        room.leave(0);
        room.join(9);
        room.settle();
        let mut driver = Driver::default();
        assert!(!room.hand_over(&mut driver));
        // Declined before anything: no freeze, nobody told, the chair and its certified
        // electorate as they were, counted; a later try is declined and counted again.
        assert!(driver.asked.is_empty() && room.hub.transfer.is_none());
        assert_eq!(room.hub.declined(), (Some("majority_lost"), 1));
        assert_eq!(room.electorate(), electorate);
        assert!(room.members[0].pairs.joint.is_none() && room.members[0].pairs.succession.is_none());
        assert!(!room.hand_over(&mut driver));
        assert_eq!(room.hub.declined(), (Some("majority_lost"), 2));
        // The room serves on: another guest is admitted and told the roster.
        assert_eq!(room.join(10).rosters, 2);
    }

    #[test]
    fn the_prior_electorate_message_carries_exactly_the_cohort() {
        let mut seed = 7;
        let voters: Vec<_> = (1..=3u8).map(|n| Elector::new([4; 16], [n; 16], &mut |bytes| { fill(&mut seed, bytes); true }).unwrap().identity()).collect();
        let cohort = AuthorityRoster::new([4; 16], 6, &voters).unwrap();
        let mut message = [0; MESSAGE_MAX];
        let n = prior(&cohort, &mut message).unwrap();
        assert!(prior_of([4; 16], &message[..n]).is_some_and(|opened| same(&opened, &cohort)));
        // Another room's electorate, a cut message or another kind are nothing.
        assert!(prior_of([5; 16], &message[..n]).is_none_or(|opened| !same(&opened, &cohort)));
        assert!(prior_of([4; 16], &message[..n - 1]).is_none());
        let mut proposal = [0; MESSAGE_MAX];
        let m = Message::encode(TRANSITION_PROPOSAL, &message[8..n], &mut proposal).unwrap();
        assert!(prior_of([4; 16], &proposal[..m]).is_none());
    }

    #[test]
    fn the_retire_is_signed_once_and_resent_as_the_same_bytes() {
        let mut room = Room::planned(1);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        // The Retire is lost on its way to the member.
        let member = room.members[0].id;
        room.step(&mut driver, &[]);
        room.step(&mut driver, &[member]);
        assert_eq!(driver.signed, 1);
        assert!(!room.succession(0).retired);
        let cached = *room.hub.retirement().unwrap();
        room.step(&mut driver, &[]);
        assert_eq!(*room.hub.retirement().unwrap(), cached);
        // Sent again, the same bytes: the member verifies them and goes on to Done.
        let mut wire = [0; 8 + RETIREMENT_BYTES];
        let n = Message::encode(PLANNED_RETIRE, &cached, &mut wire).unwrap();
        let mut frame = [0; 1 + AUTHORITY_FRAME];
        frame[0] = CONTROL_MESSAGE;
        let seat = room.hub.seats.iter_mut().find(|seat| seat.member == member).unwrap();
        let sealed = seat.control.seal_authority_message(&wire[..n], &mut frame[1..]).unwrap();
        room.told(vec![(member, frame[..1 + sealed].to_vec())]);
        assert!(room.succession(0).retired);
        // The proposal it missed comes again with the next change message it gets.
        let transfer = room.hub.transfer.as_deref_mut().unwrap();
        let next = transfer.chair.without(&transfer.chair.identity().member).unwrap();
        let mut proposal = [0; MESSAGE_MAX];
        let n = transfer.chair.propose(&next, &mut proposal).unwrap();
        let seat = room.hub.seats.iter_mut().find(|seat| seat.member == member).unwrap();
        let sealed = seat.control.seal_authority_message(&proposal[..n], &mut frame[1..]).unwrap();
        room.told(vec![(member, frame[..1 + sealed].to_vec())]);
        room.run(&mut driver, |room| room.succession(0).lease.is_some());
        assert!(room.takes(0, true));
        assert_eq!(room.step(&mut driver, &[]), Some(Handover::Done));
        assert_eq!(driver.signed, 1);
    }

    #[test]
    fn a_lost_completion_note_never_brings_the_creator_back() {
        let mut room = Room::planned(1);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        room.run(&mut driver, |room| room.succession(0).lease.is_some());
        // The guest took the room; its note to the creator is lost.
        assert!(room.takes(0, false));
        let began = room.now;
        let at = room.run(&mut driver, |room| room.now > began + HAND_OVER_MS);
        assert_eq!(at, Some(Handover::Failed));
        assert!(driver.cancels.is_empty() && driver.retired);
        assert!(!room.hub.terminal(), "a lost report alone cannot prove failure");
        room.hub.abandon();
        assert_eq!(room.step(&mut driver, &[]), Some(Handover::Failed));
        assert!(driver.cancels.is_empty());
    }

    #[test]
    fn a_successor_lost_after_the_retirement_leaves_the_room_without_a_coordinator() {
        let mut room = Room::planned(1);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        room.step(&mut driver, &[]);
        room.step(&mut driver, &[]);
        assert_eq!(driver.signed, 1);
        // The candidate leaves after the creator retired: no cancel, no resume.
        let seat = room.seats[0];
        room.hub.released(seat);
        let began = room.now;
        let at = room.run(&mut driver, |room| room.now > began + HAND_OVER_MS);
        assert_eq!(at, Some(Handover::Failed));
        assert!(driver.cancels.is_empty() && driver.retired);
    }

    #[test]
    fn losing_the_scene_before_the_retirement_cancels_and_the_room_serves_on() {
        let mut room = Room::planned(1);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        let member = room.members[0].id;
        // Prepared, the report not yet in: the caller lost the waiting scene.
        room.step(&mut driver, &[member]);
        room.hub.abandon();
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Cancelled));
        assert_eq!(driver.signed, 0);
        assert!(driver.frozen.is_none() && driver.cancels.len() == 1);
        assert!(room.hub.transfer.is_none() && room.hub.chair.is_some());
    }

    /// Every member's part of the attempt ends once its deadline passed without a Retire.
    fn lapse_all(room: &mut Room) {
        room.now += HAND_OVER_MS + 1_000;
        let now = room.now;
        for member in &mut room.members { assert_eq!(member.pairs.lapsed(now), None); }
        assert!(room.members.iter().all(|member| member.pairs.succession.is_none()));
    }

    fn in_order(mut pairs: Vec<[u8; 16]>) -> Vec<[u8; 16]> {
        pairs.sort_unstable();
        pairs
    }

    #[test]
    fn a_follower_that_cannot_install_cancels_at_the_deadline_with_the_room_kept_and_nobody_ejected() {
        let (mut room, kept) = Room::staged(3, true, Some(2));
        let mut driver = Driver::default();
        let links = room.linked();
        assert!(room.hand_over(&mut driver));
        assert_ne!(driver.candidate, Some(room.members[2].id));
        let began = room.now;
        let at = room.run(&mut driver, |room| room.hub.transfer.is_none());
        assert_eq!(at, Some(Handover::Cancelled));
        assert!(room.now > began + HAND_OVER_MS);
        assert_eq!(driver.signed, 0);
        assert_eq!(room.hub.stalled(), Some("installed"));
        lapse_all(&mut room);
        // The follower with its leg began to drain; every pair that began is back in its
        // old term, none moved, and every member keeps every link it had.
        let kept = kept.lock().unwrap();
        assert!(!kept.began.is_empty());
        assert_eq!(in_order(kept.cancelled.clone()), in_order(kept.began.clone()));
        assert_eq!((kept.retired, kept.installed), (0, 0));
        assert_eq!(room.linked(), links);
        assert!(room.hub.chair.is_some());
    }

    /// A leg whose pair left the stage: its end makes no boundary call over that pair,
    /// declines once, and the creator cancels at its deadline with every link kept.
    fn a_leg_without_its_pair_declines(candidate_side: bool) {
        let (mut room, kept) = Room::staged(3, true, None);
        let mut driver = Driver::default();
        let links = room.linked();
        assert!(room.hand_over(&mut driver));
        // The creator's first pass: the state and the Prepare, which makes every stage.
        room.lead(&mut driver, &[]);
        assert!(kept.lock().unwrap().began.is_empty());
        let candidate = driver.candidate.unwrap();
        let at_candidate = room.members.iter().position(|member| member.id == candidate).unwrap();
        let follower = (0..3).find(|&index| index != at_candidate).unwrap();
        let (decliner, gone) = if candidate_side { (at_candidate, follower) } else { (follower, at_candidate) };
        let shared = room.members[decliner].pairs.links.iter().find(|link| link.member == room.members[gone].id).unwrap().session.identity().pair;
        // Before any drain: the stage of `decliner` loses the pair of its leg to `gone`.
        let stays: Vec<Id> = room.members.iter().map(|member| member.id).filter(|id| *id != room.members[gone].id).collect();
        room.members[decliner].pairs.left(&stays);
        let began = room.now;
        let at = room.run(&mut driver, |room| room.hub.transfer.is_none());
        assert_eq!(at, Some(Handover::Cancelled));
        assert!(room.now > began + HAND_OVER_MS);
        assert_eq!(driver.signed, 0);
        assert_eq!(room.members[decliner].pairs.declined(), Some("inventory"));
        assert_eq!(room.members[decliner].pairs.declined(), None);
        assert!((0..3).filter(|&index| index != decliner).all(|index| room.members[index].pairs.declined().is_none()));
        lapse_all(&mut room);
        let kept = kept.lock().unwrap();
        // No boundary was asked over the shared pair, by either end.
        assert!(kept.asked.iter().all(|asked| !asked.contains(&shared)));
        assert_eq!(in_order(kept.cancelled.clone()), in_order(kept.began.clone()));
        assert_eq!((kept.retired, kept.installed), (0, 0));
        // Nobody removed or ejected: every member keeps every link, the creator its room.
        assert_eq!(room.linked(), links);
        assert!(room.hub.chair.is_some());
    }

    #[test]
    fn a_follower_whose_leg_has_no_pair_declines_without_a_boundary_call_and_the_room_is_kept() {
        a_leg_without_its_pair_declines(false);
    }

    #[test]
    fn a_candidate_whose_leg_has_no_pair_declines_without_a_boundary_call_and_the_room_is_kept() {
        a_leg_without_its_pair_declines(true);
    }

    #[test]
    fn a_follower_never_reports_a_short_inventory_even_with_its_candidate_leg() {
        for lost_before_prepare in [true, false] {
            let (mut room, _) = Room::staged(3, true, None);
            let mut driver = Driver::default();
            assert!(room.hand_over(&mut driver));
            let roster = room.members[0].pairs.roster.unwrap();
            let candidate = *roster.members().iter().find(|id| **id != roster.coordinator()).unwrap();
            let mut followers = room.members.iter().filter(|m| m.id != candidate);
            let (a, b) = (followers.next().unwrap().id, followers.next().unwrap().id);
            if !lost_before_prepare {
                room.lead(&mut driver, &[]);
                room.standby_pass(None);
            }
            let pairs = &mut room.members.iter_mut().find(|m| m.id == a).unwrap().pairs;
            if !lost_before_prepare { pairs.left(&[a, candidate]); }
            pairs.links.retain(|link| link.member != b);
            assert_eq!(pairs.links[0].member, candidate);
            let at = room.run(&mut driver, |room| room.hub.transfer.is_none());
            assert_eq!(driver.candidate, Some(candidate));
            assert_eq!(at, Some(Handover::Cancelled));
            assert_eq!(driver.signed, 0);
            let pairs = &mut room.members.iter_mut().find(|m| m.id == a).unwrap().pairs;
            assert_eq!(pairs.declined(), Some("inventory"));
            assert_eq!(pairs.declined(), None);
            assert!(!pairs.succession.as_ref().unwrap().stage.as_ref().is_some_and(|s| s.reported));
        }
    }

    #[test]
    fn a_sole_survivor_reports_installed_without_any_boundary_call() {
        let (mut room, kept) = Room::staged(1, true, None);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        room.run(&mut driver, |room| room.succession(0).lease.is_some());
        assert_eq!(driver.signed, 1);
        assert!(kept.lock().unwrap().asked.is_empty());
    }

    #[test]
    fn a_roster_without_a_member_revokes_its_pairs_in_the_staged_set() {
        let (mut room, kept) = Room::staged(3, false, None);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        for _ in 0..5 {
            room.lead(&mut driver, &[]);
            for index in 0..3 {
                let sent = room.succeed(index);
                room.deliver(index, sent);
            }
            room.standby_pass(None);
            room.now += 100;
        }
        assert!(!kept.lock().unwrap().began.is_empty());
        // Every member stages: its standby host has the peers of its legs.
        // No game packets have passed. The proof itself supplies every endpoint.
        for member in &room.members {
            let (_, peers) = member.pairs.standing().unwrap();
            assert!(!peers.is_empty());
            assert_eq!(member.pairs.staging().unwrap().len(), peers.len());
            for (id, endpoint) in peers {
                assert!(room.members.iter().any(|other| other.id == id && other.socket == endpoint));
            }
        }
        // A creator tells no roster while it hands over; a roster without a member (here
        // applied directly) revokes that member's pairs in the staged set, once.
        let (stays, gone) = ([room.members[0].id, room.members[1].id], room.members[2].id);
        room.members[0].pairs.left(&stays);
        assert_eq!(kept.lock().unwrap().removed, vec![gone]);
    }

    #[test]
    fn without_the_adapters_boundary_a_hand_over_with_followers_starts_no_drain_and_pauses_no_pair() {
        // As in the product until Ruling 751's pin: the adapter defines no boundary at all.
        let (mut room, kept) = Room::staged(3, false, None);
        for member in &mut room.members { member.pairs.witness = Box::new(Staged { kept: kept.clone(), boundary: false, refuse: None, bounded: false }); }
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        let followers: Vec<usize> = (0..3).filter(|&index| Some(room.members[index].id) != driver.candidate).collect();
        for _ in 0..5 { room.step(&mut driver, &[]); }
        // There is no transfer work to allocate without an adapter boundary.
        assert!(room.members.iter().all(|member| member.pairs.succession.as_deref().is_some_and(|succession| succession.stage.is_none())));
        {
            let kept = kept.lock().unwrap();
            assert!(kept.began.is_empty());
            assert_eq!((kept.sealed, kept.received), (0, 0));
        }
        assert!(room.members.iter().all(|member| member.pairs.staging().is_none()));
        // The pair of two followers keeps carrying room packets in the middle of the attempt.
        let (a, b) = (followers[0], followers[1]);
        let packet = room.packet(a, b, b"still running");
        let got = room.members[b].got.len();
        assert!(room.send(a, &packet));
        assert_eq!(room.members[b].got[got..], [packet]);
        // The creator cancels at its deadline with the room serving on; nothing ever began.
        let at = room.run(&mut driver, |room| room.hub.transfer.is_none());
        assert_eq!(at, Some(Handover::Cancelled));
        assert!(kept.lock().unwrap().began.is_empty());
    }

    #[test]
    fn a_cancelled_attempt_loses_and_repeats_no_drain_frame_and_leaves_every_pair_as_it_was() {
        // No boundary, as in the product until the adapter's pin: drained, never Installed.
        let (mut room, kept) = Room::staged(3, false, None);
        let mut driver = Driver::default();
        let links = room.linked();
        assert!(room.hand_over(&mut driver));
        let (mut at, mut offered) = (None, 0);
        for _ in 0..250 {
            at = room.lead(&mut driver, &[]);
            for index in 0..3 {
                let sent = room.succeed(index);
                room.deliver(index, sent);
            }
            // Every other frame offered is refused: it is offered again as it was sealed.
            room.standby_pass(Some(&mut offered));
            room.now += 100;
            if room.hub.transfer.is_none() { break; }
        }
        assert_eq!(at, Some(Handover::Cancelled));
        assert_eq!(driver.signed, 0);
        lapse_all(&mut room);
        {
            let kept = kept.lock().unwrap();
            // Three members, two pairs each: one drain frame per pair end, each received once.
            assert_eq!(kept.began.len(), 6);
            assert_eq!((kept.sealed, kept.received), (6, 6));
            assert_eq!(in_order(kept.cancelled.clone()), in_order(kept.began.clone()));
            assert_eq!((kept.retired, kept.installed), (0, 0));
        }
        assert_eq!(room.linked(), links);
        // The next attempt begins every pair again from its old term. The room was idle past
        // the core's evidence window: the game's traffic first (Ruling 835).
        room.chatter();
        assert!(room.hand_over(&mut driver));
        room.step(&mut driver, &[]);
        assert_eq!(kept.lock().unwrap().began.len(), 12);
    }

    #[test]
    fn losing_the_scene_with_members_to_follow_cancels_every_drain_before_the_retirement() {
        let (mut room, kept) = Room::staged(3, false, None);
        let mut driver = Driver::default();
        let links = room.linked();
        assert!(room.hand_over(&mut driver));
        for _ in 0..5 { room.step(&mut driver, &[]); }
        assert_eq!(kept.lock().unwrap().began.len(), 6);
        room.hub.abandon();
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Cancelled));
        assert_eq!(driver.signed, 0);
        lapse_all(&mut room);
        let kept = kept.lock().unwrap();
        assert_eq!(in_order(kept.cancelled.clone()), in_order(kept.began.clone()));
        assert_eq!((kept.retired, kept.installed), (0, 0));
        assert_eq!(room.linked(), links);
    }

    #[test]
    fn the_first_drain_can_arrive_before_the_receivers_first_worker_pass() {
        let (mut room, kept) = Room::staged(2, true, None);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        room.lead(&mut driver, &[]);
        let from = room.members[0].id;
        let mut wire = Vec::new();
        room.members[0].pairs.carry(&mut |_, frame| { wire.push(frame.to_vec()); true });
        let drain = wire.iter().find(|frame| frame[0] == retain::DRAIN).unwrap();
        assert!(room.members[1].pairs.standby(&from, drain));
        assert_eq!(kept.lock().unwrap().received, 1);
        // A new attempt cancels both ends, even if the return frame was refused.
        let mut attempts = Vec::new();
        for _ in 0..2 {
            room.members[1].pairs.carry(&mut |_, frame| { attempts.push(frame.to_vec()); false });
        }
        let drains: Vec<_> = attempts.iter().filter(|frame| frame[0] == retain::DRAIN).collect();
        assert_eq!(drains.len(), 2);
        assert_eq!(drains[0], drains[1]);
        for member in &mut room.members { member.pairs.begin(room.now); }
        let kept = kept.lock().unwrap();
        assert_eq!(kept.sealed, 2);
        assert_eq!(in_order(kept.cancelled.clone()), in_order(kept.began.clone()));
    }

    #[test]
    fn an_installed_leg_can_arrive_after_the_lease_without_spending_it() {
        let (mut room, kept) = Room::staged(2, true, None);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        let mut late = None;
        for _ in 0..50 {
            room.lead(&mut driver, &[]);
            for index in 0..2 {
                let sent = room.succeed(index);
                room.deliver(index, sent);
            }
            let mut frames = Vec::new();
            for member in &mut room.members {
                member.pairs.carry(&mut |to, frame| {
                    let Carrier::Leg(to) = to else { panic!() };
                    if Some(*to) == driver.candidate && frame[0] == retain::LEG_INSTALLED {
                        late = Some((member.id, frame.to_vec()));
                    } else {
                        frames.push((member.id, *to, frame.to_vec()));
                    }
                    true
                });
            }
            for (from, to, frame) in frames {
                room.members.iter_mut().find(|member| member.id == to).unwrap().pairs.standby(&from, &frame);
            }
            room.now += 100;
            if (0..2).any(|i| room.succession(i).lease.is_some()) { break; }
        }
        let first = (0..2).find(|&i| room.succession(i).lease.is_some()).unwrap();
        assert!(!room.takes(first, true));
        assert!(room.succession(first).lease.is_some());
        let (from, frame) = late.unwrap();
        assert!(room.members[first].pairs.standby(&from, &frame));
        assert!(room.takes(first, true));
        assert_eq!(kept.lock().unwrap().installed, 1);
    }

    #[test]
    fn retained_pair_offers_once_on_first_peer_data_after_install() {
        // Ruling 1088: three members. The first takes the room; the pair of the two followers
        // is the retained pair that lives on (a follower's pair with the member that took the
        // room ends where it follows: `handover_follower::a_follower_ends_its_pair_with_the_member_that_took_the_room_and_keeps_the_other`).
        // Start that pair with neither direction active, then prove the path and switch only B to A.
        let host = 0;
        let mut room = Room::secure_apart(3, &[(1, 2)]);
        room.apart.clear();
        let a = if room.members[1].id > room.members[2].id { 2 } else { 1 };
        let b = 3 - a;
        let (a_id, b_id) = (room.members[a].id, room.members[b].id);
        let at = |room: &Room, at: usize, far: Id| room.members[at].pairs.links.iter().position(|link| link.member == far).unwrap();
        let (to_b, to_a) = (at(&room, a, b_id), at(&room, b, a_id));
        let probe = room.members[a].pairs.links[to_b].session.probe(room.now).unwrap();
        let mut flight = vec![Wire::Direct(room.members[b].socket, probe.to_vec())];
        for from in [a, b, a] {
            flight = room.carry(from, flight).pop().unwrap().1;
        }
        let Wire::Direct(_, confirmed) = flight.pop().unwrap() else { panic!("expected confirmation") };
        let source = room.members[b].socket;
        let mut offer = [0; PAIR_FRAME];
        let n = room.members[b].pairs.links[to_a].session.offer_direct(&mut offer).unwrap();
        let link = &mut room.members[a].pairs.links[to_b];
        link.route = link.session.receive_probe(source, &confirmed, room.now).unwrap().established;
        assert_eq!(link.route, Some(source));
        let mut plain = [0; PAIR_FRAME];
        let Some(PairPacket::AcceptedOffer(cut)) = link.session.open(Transport::Hub, &offer[..n], &mut plain)
            else { panic!("expected offer") };
        let n = link.session.acknowledge_direct(cut, &mut offer).unwrap();
        link.inbound = true;
        room.deliver(a, vec![Wire::Hub(b_id, offer[..n].to_vec())]);

        secure_room::install_followers(&mut room, host);
        // Each follower keeps only the pair with the other follower.
        assert_eq!(room.members[a].pairs.links(), (1, 0));
        assert_eq!(room.members[b].pairs.links(), (1, 1));
        let forwarded = room.forwarded;
        let data = room.packet(b, a, b"after install");
        assert!(room.send(b, &data));
        assert_eq!([room.members[a].pairs.links(), room.members[b].pairs.links()], [(1, 1), (1, 1)]);
        assert!(room.send(b, &data));
        assert_eq!(room.forwarded - forwarded, 2); // one OFFER and its ACCEPT
        assert_eq!(room.members[a].got, [data.clone(), data]);
    }

    /// Ruling 1091 B: a room of two whose only pair is one-way (B sends straight to A, A
    /// still through the host), with the real adapter. The hand-over's leg runs over that
    /// pair: A takes the room, B stages and follows, and B's pair with A ends there (N9).
    /// B's packet for the new host is then an ordinary room packet, never a pair frame.
    #[test]
    fn a_follower_whose_pair_with_the_candidate_is_one_way_follows_and_ends_that_pair() {
        // As the retained pair above was set up before Ruling 1088 moved it to two followers.
        let mut room = Room::secure_apart(2, &[(0, 1)]);
        room.apart.clear();
        let a = usize::from(room.members[0].id > room.members[1].id);
        let b = 1 - a;
        let probe = room.members[a].pairs.links[0].session.probe(room.now).unwrap();
        let mut flight = vec![Wire::Direct(room.members[b].socket, probe.to_vec())];
        for from in [a, b, a] {
            flight = room.carry(from, flight).pop().unwrap().1;
        }
        let Wire::Direct(_, confirmed) = flight.pop().unwrap() else { panic!("expected confirmation") };
        let source = room.members[b].socket;
        let mut offer = [0; PAIR_FRAME];
        let n = room.members[b].pairs.links[0].session.offer_direct(&mut offer).unwrap();
        let link = &mut room.members[a].pairs.links[0];
        link.route = link.session.receive_probe(source, &confirmed, room.now).unwrap().established;
        assert_eq!(link.route, Some(source));
        let mut plain = [0; PAIR_FRAME];
        let Some(PairPacket::AcceptedOffer(cut)) = link.session.open(Transport::Hub, &offer[..n], &mut plain)
            else { panic!("expected offer") };
        let n = link.session.acknowledge_direct(cut, &mut offer).unwrap();
        link.inbound = true;
        room.deliver(a, vec![Wire::Hub(room.members[b].id, offer[..n].to_vec())]);
        // One-way: only B's end sends straight.
        assert_eq!([room.members[a].pairs.links(), room.members[b].pairs.links()], [(1, 0), (1, 1)]);

        // A takes the room; B's leg to it runs over the one-way pair.
        secure_room::install_followers(&mut room, a);
        let taker = room.members[a].id;
        assert_eq!(room.members[b].pairs.links(), (0, 0));
        assert!(room.members[b].pairs.links.iter().all(|link| link.member != taker), "no pair with the new host");
        // The follower's packet for the new host is left to the room transport.
        let data = room.packet(b, a, b"to the new host");
        let (now, mut sent) = (room.now, Vec::new());
        let routed = room.members[b].pairs.route(&data, now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
        assert_eq!(routed, None, "left to the room transport, once");
        assert!(sent.is_empty(), "{} frames sealed for the new host", sent.len());
        // A pass later nothing for the new host falls back through the hub as a pair frame.
        room.now += 2 * ACK_WAIT_MS;
        let now = room.now;
        room.members[b].pairs.tick(now, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
        assert!(sent.iter().all(|wire| !matches!(wire, Wire::Hub(..))), "a pair frame for the new host through the hub");
    }

    #[test]
    fn three_members_hand_over_with_followers_over_installed_legs_and_keep_their_pairs() {
        let (mut room, kept) = Room::staged(3, true, None);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        room.run(&mut driver, |room| (0..3).any(|index| room.succession(index).lease.is_some()));
        assert_eq!(driver.signed, 1);
        {
            let kept = kept.lock().unwrap();
            assert_eq!((kept.began.len(), kept.sealed, kept.received), (6, 6, 6));
            // The verified retirement fenced the creator. Route verification still
            // needs the *old* pair identities on every member.
            assert_eq!((kept.retired, kept.installed), (3, 0));
            assert!(kept.cancelled.is_empty());
            // Each boundary was asked over a complete inventory: a leg over its one shared
            // pair, a member's Installed report over both of its pairs.
            assert!(kept.asked.iter().all(|asked| (1..=2).contains(&asked.len())));
            assert!(kept.asked.iter().filter(|asked| asked.len() == 2).count() >= 3);
        }
        assert!(room.members.iter_mut().all(|member| member.pairs.declined().is_none()));
        let first = room.members.iter().position(|member| Some(member.id) == driver.candidate).unwrap();
        let taker = room.members[first].id;
        assert!(room.takes(first, true));
        assert_eq!(kept.lock().unwrap().installed, 2);
        room.run(&mut driver, |room| (0..3).filter(|index| *index != first).all(|index| room.succession(index).host.is_some()));
        let now = room.now;
        for index in (0..3).filter(|index| *index != first) {
            let pairs = &mut room.members[index].pairs;
            assert!(matches!(pairs.succession(now, 0), Some(Role::Guest { host, .. }) if host == taker));
            // The new client still owns the links. Its next turn must not open
            // a second ENet client to its own new host.
            assert!(pairs.staging().is_none() && pairs.standing().is_none());
            // Its retained pair with the other follower lives on under the next term; the
            // pair with the member that took the room ended where it followed it (N9).
            assert_eq!(pairs.links.len(), 1);
            assert!(pairs.links.iter().all(|link| link.member != taker));
        }
        assert_eq!(kept.lock().unwrap().installed, 6);
    }

    #[test]
    fn with_the_boundary_on_the_retiring_window_closes_at_once_when_the_hand_over_completes() {
        use crate::p2p::handover::retiring;
        // The product's own checks stage a hand-over with members that follow.
        assert!(Adapter.bounded() && Checks.bounded());
        let (mut room, _kept) = Room::staged(3, true, None);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        let began = room.now;
        room.run(&mut driver, |room| (0..3).any(|index| room.succession(index).lease.is_some()));
        let first = room.members.iter().position(|member| Some(member.id) == driver.candidate).unwrap();
        assert!(room.takes(first, true));
        // Up to here the creator's retiring room is served; on completion it ends that pass.
        assert_eq!(retiring(Some(Handover::Running), began, room.now, room.now, false, true), Ok(()));
        let at = room.step(&mut driver, &[]);
        assert_eq!(at, Some(Handover::Done));
        assert!(room.now - began < HAND_OVER_MS);
        assert_eq!(retiring(at, began, room.now, room.now, false, true), Err("done"));
    }

    #[test]
    fn with_the_boundary_on_a_hand_over_that_never_installs_ends_its_window_at_twenty_seconds() {
        use crate::p2p::handover::retiring;
        // Every stage runs and drains, but no boundary is had: nobody reports Installed.
        let (mut room, kept) = Room::staged(3, false, None);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        let began = room.now;
        let at = room.run(&mut driver, |room| room.hub.transfer.is_none());
        assert_eq!(at, Some(Handover::Cancelled));
        assert!(room.now > began + HAND_OVER_MS && room.now <= began + HAND_OVER_MS + 1_000);
        assert!(!kept.lock().unwrap().began.is_empty());
        assert_eq!(driver.signed, 0);
        // A retiring room is served to the deadline and not a pass beyond it.
        let deadline = began + HAND_OVER_MS;
        assert_eq!(retiring(Some(Handover::Running), began, deadline - 100, deadline, false, true), Ok(()));
        assert_eq!(retiring(Some(Handover::Running), began, deadline, deadline + 100, false, true), Err("timeout"));
    }

    #[test]
    fn a_retired_room_with_no_change_keeps_its_data_paths_without_another_election() {
        let (mut room, kept) = Room::staged(3, true, None);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        room.run(&mut driver, |room| room.succession(0).retired);
        assert!(driver.retired);
        let route = Route::read(&room.packet(0, 1, b"waiting")).unwrap().0;
        assert!(room.members[0].pairs.holds(route));
        // Withhold the change certificate. No creator may be restored and
        // none of these members can take the room on a later pass.
        room.now += HAND_OVER_MS + 1;
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Failed));
        assert!(room.hub.terminal(), "the change was never certified");
        assert_eq!(room.announce(), Announced::default());
        for member in &mut room.members {
            let pairs = &mut member.pairs;
            assert_eq!(pairs.lapsed(room.now), Some("change"));
            assert!(pairs.kept() && !pairs.pending());
            assert_eq!(pairs.lapsed(room.now + 1), None);
            assert!(pairs.succession(room.now + 1, 0).is_none());
            assert!(pairs.staging().is_none());
            pairs.succeed(room.now + 2, &mut |_| panic!("new election"), &mut |_, _| panic!("late vote"));
        }
        assert!(!room.members[0].pairs.holds(route));
        assert_eq!(kept.lock().unwrap().installed, 6);
        assert!(kept.lock().unwrap().cancelled.is_empty());
        for (a, b) in [(0, 1), (1, 0), (2, 1), (1, 2), (0, 2), (2, 0)] {
            let packet = room.packet(a, b, b"still playing");
            assert!(room.send(a, &packet));
            assert_eq!(room.members[b].got.last(), Some(&packet));
        }
        assert!(driver.cancels.is_empty());
    }

    /// Live and in the chain of hosts: with three that stay, two votes are a majority. The third
    /// must not be left behind because the one request to it was lost.
    #[test]
    fn a_request_for_the_room_that_was_lost_goes_again_and_everybody_follows() {
        let (mut room, _) = Room::staged(3, true, None);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        let (mut lost, mut asked) = (None, None);
        for _ in 0..250 {
            room.lead(&mut driver, &[]);
            for index in 0..3 {
                let mut sent = room.succeed(index);
                if lost.is_none() {
                    if let Some(at) = sent.iter().position(|wire| matches!(wire, Wire::Direct(_, frame) if frame.starts_with(b"EDMT") && frame[5] == 6)) {
                        let Wire::Direct(to, _) = sent.remove(at) else { unreachable!() };
                        (lost, asked) = (room.members.iter().position(|member| member.socket == to), Some(room.now));
                    }
                }
                room.deliver(index, sent);
            }
            room.standby_pass(None);
            room.now += 100;
            if (0..3).any(|index| room.succession(index).lease.is_some()) { break; }
        }
        let (lost, asked) = (lost.unwrap(), asked.unwrap());
        assert!(room.now - asked < VOTE_WAIT_MS, "the vote waits for everybody, and not long");
        let taker = (0..3).find(|&index| room.succession(index).lease.is_some()).unwrap();
        assert_ne!(taker, lost);
        assert!(room.takes(taker, true));
        for index in (0..3).filter(|index| *index != taker) {
            let sent = room.succeed(index);
            room.deliver(index, sent);
            assert!(room.succession(index).host.is_some(), "player {index} follows, {lost} was not asked at first");
        }
    }

    #[test]
    fn a_failed_local_install_never_reports_or_retries_and_does_not_freeze_the_data_queue() {
        let (mut room, kept) = Room::staged(2, true, None);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        room.run(&mut driver, |room| (0..2).any(|i| room.succession(i).lease.is_some()));
        let first = (0..2).find(|&i| room.succession(i).lease.is_some()).unwrap();
        // The follower cannot abandon its old room on a lease alone.
        room.step(&mut driver, &[]);
        assert!(room.succession(1 - first).host.is_none());
        assert_eq!(room.succession(first).invitations.len(), 1);
        let route = Route::read(&room.packet(first, 1 - first, b"waiting")).unwrap().0;
        let pairs = &mut room.members[first].pairs;
        assert!(matches!(pairs.succession(room.now, 1_000_000), Some(Role::Host { .. })));
        assert!(pairs.handing_over(), "the member that took the room says no consent as a guest");
        // The Switch caller fails in Attempt::taken, before it owns the server.
        assert!(pairs.keep_room() && pairs.kept());
        // Step S8c: a kept room's retired creator is never told consent again.
        assert!(pairs.handing_over());
        assert!(pairs.succession.as_ref().unwrap().invitations.is_empty());
        assert!(!pairs.report(&mut |_, _| panic!("false completion")));
        assert!(!pairs.holds(route));
        assert!(pairs.succession(room.now + 1, 0).is_none());
        assert_eq!(kept.lock().unwrap().installed, 1);
        room.now += HAND_OVER_MS + 1;
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Failed));
        assert!(!room.hub.terminal());
        assert!(!room.hub.heard(&room.members[1 - first].id, STAYED));
        assert!(!room.hub.terminal());
        room.turn(first);
        assert!(room.hub.terminal());
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Failed));
        assert!(driver.retired && driver.cancels.is_empty());
    }

    #[test]
    fn a_late_lease_cannot_move_a_member_on_the_worker_pass_that_notices_expiry() {
        let mut room = Room::planned(1);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        room.run(&mut driver, |room| room.succession(0).lease.is_some());
        let now = room.succession(0).since + HAND_OVER_MS + 1;
        let pairs = &mut room.members[0].pairs;
        pairs.succeed(now, &mut |_| panic!("late election"), &mut |_, _| panic!("late vote"));
        assert!(pairs.succession(now, 1_000_000).is_none());
        assert!(pairs.succession.as_ref().unwrap().lease.is_some());
        assert_eq!(pairs.lapsed(now), Some("votes"));
        assert!(pairs.kept() && !pairs.pending());
    }

    #[test]
    fn a_late_sealed_completion_corrects_only_the_old_display() {
        let mut room = Room::planned(1);
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        let member = room.members[0].id;
        assert!(!room.hub.heard(&member, STAYED));
        room.run(&mut driver, |room| room.succession(0).lease.is_some());
        let pairs = &mut room.members[0].pairs;
        assert!(matches!(pairs.succession(room.now, 1_000_000), Some(Role::Host { .. })));
        let mut sent = Vec::new();
        assert!(pairs.report(&mut |path, frame| { sent.push(wire_of(path, frame)); true }));
        room.now += HAND_OVER_MS + 1;
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Failed));
        assert!(!room.hub.terminal());
        room.deliver(0, sent);
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Done));
        assert!(!room.hub.heard(&member, STAYED));
        assert!(!room.hub.terminal() && driver.retired && driver.cancels.is_empty());
        assert!(!room.hand_over(&mut driver));
    }

    #[test]
    fn a_drain_holds_the_guest_datagram_in_the_worker_fifo_until_cancel() {
        let (mut room, _) = Room::staged(2, false, None);
        let mut driver = Driver::default();
        let packets = [room.packet(0, 1, b"first"), room.packet(0, 1, b"second")];
        let route = Route::read(&packets[0]).unwrap().0;
        let (writer, mut reader) = crate::outbox::channel();
        let tag = crate::datagram::Plane::default().open(1, 2).unwrap();
        assert!(room.hand_over(&mut driver));
        room.step(&mut driver, &[]);
        assert!(!room.members[0].pairs.holds(Route { broadcast: true, ..route }));
        assert!(writer.send(tag, route, b"first"));
        assert!(writer.send(tag, route, b"second"));
        for _ in 0..2 {
            assert_eq!(reader.next_unless(tag.session, tag.generation,
                |r| room.members[0].pairs.holds(r), |_, _| panic!("draining")), None);
        }
        room.hub.abandon();
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Cancelled));
        lapse_all(&mut room);
        let mut wire = [0; 128];
        for packet in &packets {
            let n = reader.next_unless(tag.session, tag.generation,
                |r| room.members[0].pairs.holds(r), |r, bytes| r.encode(bytes, &mut wire)).unwrap().unwrap();
            assert_eq!(&wire[..n], packet.as_slice());
            assert!(room.send(0, &wire[..n]));
        }
        assert_eq!(room.members[1].got, packets);
    }

    #[test]
    fn a_late_delivery_ack_during_drain_does_not_revoke_the_prepared_route() {
        let (mut room, _) = Room::staged(2, true, None);
        let mut driver = Driver::default();
        let packet = room.packet(0, 1, b"waiting for ack");
        assert!(room.send(0, &packet));
        assert!(room.members[0].pairs.links[0].session.awaiting_delivery());
        assert!(room.hand_over(&mut driver));
        room.step(&mut driver, &[]);
        room.now += ACK_WAIT_MS + 1;
        room.turn(0);
        assert!(room.members[0].pairs.links[0].session.successor_route().is_some());
        room.turn(1);
        assert!(!room.members[0].pairs.links[0].session.awaiting_delivery());
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
    }

    #[test]
    fn a_packet_lost_right_before_the_drain_reaches_the_member_through_the_host() {
        let (mut room, _) = Room::staged(2, true, None);
        let mut driver = Driver::default();
        let (packet, got) = (room.packet(0, 1, b"the last one of the match"), room.members[1].got.len());
        room.captured = Some(Vec::new());
        assert!(room.send(0, &packet));
        room.captured = None; // lost
        assert!(room.hand_over(&mut driver));
        room.step(&mut driver, &[]);
        room.turn(0);
        assert_eq!(room.members[1].got.len(), got);
        room.now += ACK_WAIT_MS + 1;
        room.turn(0);
        assert_eq!(room.members[1].got[got..], [packet]);
        // Once, and the route the hand-over needs stays.
        room.now += ACK_WAIT_MS + 1;
        room.turn(0);
        assert_eq!(room.members[1].got.len(), got + 1);
        assert!(room.members[0].pairs.links[0].session.successor_route().is_some());
        assert_eq!(room.links(), [(1, 1), (1, 1)]);
    }

    #[test]
    fn with_the_boundary_on_a_cancel_before_retire_leaves_the_old_room_carrying_traffic_both_ways() {
        let (mut room, kept) = Room::staged(3, false, None);
        let mut driver = Driver::default();
        let links = room.linked();
        assert!(room.hand_over(&mut driver));
        for _ in 0..5 { room.step(&mut driver, &[]); }
        assert_eq!(kept.lock().unwrap().began.len(), 6);
        room.hub.abandon();
        assert_eq!(room.lead(&mut driver, &[]), Some(Handover::Cancelled));
        assert_eq!(driver.signed, 0);
        lapse_all(&mut room);
        {
            let kept = kept.lock().unwrap();
            assert_eq!(in_order(kept.cancelled.clone()), in_order(kept.began.clone()));
            assert_eq!((kept.retired, kept.installed), (0, 0));
        }
        assert_eq!(room.linked(), links);
        // Every pair of members carries room packets again, in both directions.
        for (a, b) in [(0, 1), (1, 0), (0, 2), (2, 0), (1, 2), (2, 1)] {
            let packet = room.packet(a, b, b"after the cancel");
            let got = room.members[b].got.len();
            assert!(room.send(a, &packet));
            assert_eq!(room.members[b].got[got..], [packet]);
        }
    }

    #[test]
    fn a_declined_retirement_cancels_and_nothing_is_signed() {
        let mut room = Room::planned(1);
        let mut driver = Driver { decline: true, ..Driver::default() };
        assert!(room.hand_over(&mut driver));
        room.step(&mut driver, &[]);
        assert_eq!(room.step(&mut driver, &[]), Some(Handover::Cancelled));
        assert_eq!((driver.signed, driver.cancels.len()), (0, 1));
    }

    /// Ruling 1285 B: a hand-over ends member admission for the room. The creator nominates
    /// nobody from the start of the transfer, and a member in the hand-over syncs no
    /// publication any more (its kept worker goes as on leave).
    #[test]
    fn a_hand_over_ends_member_admission_on_both_sides() {
        let mut room = Room::planned(3);
        for member in &mut room.members { member.pairs.relay_consent(true); }
        assert!(room.hub.nominates());
        let mut synced = false;
        room.members[0].pairs.admission_sync(|_, _| synced = true);
        assert!(synced, "before the hand-over the member's worker syncs");
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        assert!(!room.hub.nominates(), "the creator nominates nobody once the transfer began");
        room.run(&mut driver, |room| room.members[0].pairs.succession.is_some());
        let mut synced = false;
        room.members[0].pairs.admission_sync(|_, _| synced = true);
        assert!(!synced, "a member in the hand-over syncs nothing");
        // A room taken over by a successor nominates nobody either.
        assert!(!Hub::taken([7; MEMBER_ID], Box::from(&b"note"[..]), None, 1).nominates());
    }

    /// Ruling 1285 C: a flood of admission datagrams takes at most half of the held places; the
    /// member's own pair frames still get theirs.
    #[test]
    fn an_admission_flood_leaves_the_members_own_pair_frames_their_places() {
        let inbox = Inbox::new();
        let pair = [0x5a; MEMBER_ID];
        let mut pairs = [[0; MEMBER_ID]; LINKS];
        pairs[0] = pair;
        inbox.watch(pairs, [[0; 16]; NONCES], false);
        inbox.admit(true);
        let joiner = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 9), 9);
        let mut flood = [0; 64];
        flood[..6].copy_from_slice(b"EDRA\x01\x01");
        for _ in 0..HELD { assert!(inbox.offer(joiner, &flood)); }
        let mut frame = vec![0; PAIR_OVERHEAD + 1];
        frame[..5].copy_from_slice(b"EDMT\x02");
        frame[8..24].copy_from_slice(&pair);
        let peer = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 5), 5);
        for _ in 0..HELD - ADMISSION_HELD { assert!(inbox.offer(peer, &frame)); }
        let kept: Vec<_> = std::iter::from_fn(|| inbox.take()).collect();
        assert_eq!(kept.iter().filter(|(_, datagram)| datagram.starts_with(b"EDRA")).count(), ADMISSION_HELD);
        assert_eq!(kept.iter().filter(|(_, datagram)| datagram.starts_with(b"EDMT")).count(), HELD - ADMISSION_HELD, "every own pair frame kept");
    }

    /// Live and peak heap bytes of the thread that turned counting on (host tests only).
    struct Counting;
    thread_local! { static HEAP: std::cell::Cell<(usize, usize, bool)> = const { std::cell::Cell::new((0, 0, false)) }; }
    fn account(grow: usize, shrink: usize) {
        let _ = HEAP.try_with(|heap| {
            let (live, peak, on) = heap.get();
            if on { let live = (live + grow).saturating_sub(shrink); heap.set((live, peak.max(live), on)); }
        });
    }
    use std::alloc::{GlobalAlloc, Layout, System};
    unsafe impl GlobalAlloc for Counting {
        unsafe fn alloc(&self, layout: Layout) -> *mut u8 { account(layout.size(), 0); unsafe { System.alloc(layout) } }
        unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 { account(layout.size(), 0); unsafe { System.alloc_zeroed(layout) } }
        unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, size: usize) -> *mut u8 { account(size, layout.size()); unsafe { System.realloc(ptr, layout, size) } }
        unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) { account(0, layout.size()); unsafe { System.dealloc(ptr, layout) } }
    }
    #[global_allocator]
    static COUNTING: Counting = Counting;

    /// The heap a stage 3b hand-over adds at capacity 4 (the creator and three members, two
    /// of them following), on top of the room it starts from, up to the candidate's lease:
    /// every member's stage and retained set, with the harness's own traffic counted too
    /// (an upper bound). The standby queues are bounded apart, one full queue per console:
    /// at most `STANDBY_BYTES` (16 KiB) of datagrams and 16 slots each.
    const STAGED_HEAP_AT_FOUR: usize = 24 * 1024;

    #[test]
    fn a_staged_hand_over_at_capacity_four_stays_within_its_heap_budget() {
        let (mut room, _kept) = Room::staged(3, true, None);
        HEAP.with(|heap| heap.set((0, 0, true)));
        let mut driver = Driver::default();
        assert!(room.hand_over(&mut driver));
        room.run(&mut driver, |room| (0..3).any(|index| room.succession(index).lease.is_some()));
        assert_eq!(driver.signed, 1);
        // The stages and retained sets of all four, with the harness's own traffic.
        let (live, staged, _) = HEAP.with(|heap| heap.get());
        HEAP.with(|heap| heap.set((live, live, true)));
        // Each member's standby queue at its bound: datagrams of the largest size offered
        // until its byte cap drops them.
        let old = crate::p2p::gate::Admitted::default();
        let queues: Vec<_> = room.members.iter().map(|member| {
            let peers: Vec<SocketAddrV4> = member.pairs.staging().unwrap();
            let standby = crate::p2p::gate::Standby::new(&peers).unwrap();
            for _ in 0..crate::p2p::gate::STANDBY_HELD { assert!(standby.offer(&old, peers[0], &[7; rusty_enet::MTU_MAX + 1])); }
            standby
        }).collect();
        let (_, peak, _) = HEAP.with(|heap| heap.replace((0, 0, false)));
        drop(queues);
        let queued = peak - live;
        eprintln!("stage 3b heap at capacity 4: staged peak {staged} bytes, three full standby queues {queued} bytes, peak {peak} bytes");
        assert!(staged <= STAGED_HEAP_AT_FOUR, "staged peak {staged} bytes");
        // One full queue per console: its bytes, each datagram at its own length, and the
        // queue's own slots.
        assert!(queued <= 3 * (crate::p2p::gate::STANDBY_BYTES + 1024), "queues {queued} bytes");
    }

    /// One staged hand-over at `capacity` seats with `guests` members, all of it on this thread's
    /// counter (every console's stage, retained set and links, and the harness's own traffic: an
    /// upper bound for the room). Returns the peak up to the candidate's lease (the window of
    /// `STAGED_HEAP_AT_FOUR`), the peak until every other member follows the successor (its
    /// server's peers and stream state included), and the bytes of one full standby queue per
    /// member.
    fn staged_heap(capacity: u8, guests: u8) -> (usize, usize, usize) {
        let members = usize::from(guests);
        let (mut room, _kept) = Room::staged_at(capacity, guests, true, None);
        // More than four stay only behind a player that can host eight (`handover::passes`).
        let hosts_eight = room.members.iter().map(|member| member.id).collect();
        HEAP.with(|heap| heap.set((0, 0, true)));
        let mut driver = Driver { hosts_eight, ..Default::default() };
        assert!(room.hand_over(&mut driver));
        room.run(&mut driver, |room| (0..members).any(|index| room.succession(index).lease.is_some()));
        assert_eq!(driver.signed, 1);
        let (live, staged, _) = HEAP.with(|heap| heap.get());
        // Each member's standby queue at its bound, while the stages hold (as at four).
        HEAP.with(|heap| heap.set((live, live, true)));
        let old = crate::p2p::gate::Admitted::default();
        let queues: Vec<_> = room.members.iter().map(|member| {
            let peers: Vec<SocketAddrV4> = member.pairs.staging().unwrap();
            let standby = crate::p2p::gate::Standby::new(&peers).unwrap();
            for _ in 0..crate::p2p::gate::STANDBY_HELD { assert!(standby.offer(&old, peers[0], &[7; rusty_enet::MTU_MAX + 1])); }
            standby
        }).collect();
        let (_, queued_peak, _) = HEAP.with(|heap| heap.get());
        drop(queues);
        // Then the successor takes the room and every other member follows it.
        HEAP.with(|heap| heap.set((live, staged, true)));
        let host = (0..members).find(|&index| room.succession(index).lease.is_some()).unwrap();
        assert!(room.takes(host, true));
        room.run(&mut driver, |room| (0..members).filter(|&index| index != host).all(|index| room.succession(index).host.is_some()));
        assert!((0..members).filter(|&index| index != host).all(|index| room.succession(index).host.is_some()), "every member follows");
        let (_, followed, _) = HEAP.with(|heap| heap.replace((0, 0, false)));
        (staged, followed, (queued_peak - live) / members)
    }

    /// Ruling 1011 (R1): an SSC console can be a member, and the successor, of an Eden room of
    /// eight seats (`runtime.rs` passes the room's own capacity). The same measurement as at four,
    /// at eight: seven pairs, every stage and retained set, the successor's server with seven
    /// followers and the stream state of core ebb6135. The counter sees the whole room, so the
    /// share per console is calculated (room peak / seats); one standby queue is measured.
    #[test]
    fn a_staged_hand_over_at_capacity_eight_stays_within_256_kib_of_the_four_seat_host_per_console() {
        let (staged4, followed4, queue4) = staged_heap(4, 3);
        let (staged8, followed8, queue8) = staged_heap(8, 7);
        let four = followed4.max(staged4) / 4 + queue4;
        let eight = followed8.max(staged8) / 8 + queue8;
        eprintln!("hand-over heap at 4: staged {staged4} B, until followed {followed4} B, one standby queue {queue4} B, per console {four} B");
        eprintln!("hand-over heap at 8: staged {staged8} B, until followed {followed8} B, one standby queue {queue8} B, per console {eight} B");
        assert!(staged4 <= STAGED_HEAP_AT_FOUR, "four-seat staged peak {staged4} bytes");
        assert!(eight <= four + 256 * 1024, "per console at eight {eight} B against {four} B at four");
        // And if the whole room's heap sat on the successor's console (the counter cannot split it).
        let (whole4, whole8) = (followed4.max(staged4) + queue4, followed8.max(staged8) + queue8);
        assert!(whole8 <= whole4 + 256 * 1024, "whole room at eight {whole8} B against {whole4} B at four");
    }}
