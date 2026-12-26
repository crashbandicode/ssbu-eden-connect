//! Make-before-break controls contain no admission authority.
use std::sync::atomic::{AtomicU64, Ordering};

use super::authority::MemberId;
use super::authority_control::{Message, PLANNED_INSTALLED};
use super::member_control::{MemberControl, MemberSide};
use super::migration::{MigrationState, VerifiedRoute};
use super::planned_handover::{PlannedHandover, Preparation};
use super::roster_limits::MAX_ROOM_MEMBERS;

#[derive(Default)]
pub(super) struct ShadowNonces {
    pub sent: AtomicU64,
    pub seen: AtomicU64,
}

pub const SHADOW_PAYLOAD_BYTES: usize = 64;
pub const SHADOW_FRAME_BYTES: usize = super::member_control::CONTROL_OVERHEAD + SHADOW_PAYLOAD_BYTES;

#[derive(Clone, Copy, Eq, PartialEq)]
pub enum ShadowPhase {
    Ready,
    Installed,
}

/// Both endpoints retain this control through activation. Route liveness
/// belongs to the proved pair, while this owned connection holds its sequence.
pub struct ShadowControl {
    pub(super) route: VerifiedRoute,
    snapshot: std::sync::Weak<()>,
    pub(super) control: Box<MemberControl>,
    pub(super) side: MemberSide,
    pub(super) member: MemberId,
    pub(super) transfer: [u8; 32],
    local: u8,
    remote: u8,
    pending: bool,
}

impl ShadowControl {
    pub(super) fn new(
        route: VerifiedRoute, control: Box<MemberControl>, side: MemberSide, member: MemberId,
        transfer: [u8; 32], snapshot: std::sync::Weak<()>,
    ) -> Self {
        Self { route, snapshot, control, side, member, transfer, local: 0, remote: 0, pending: false }
    }

    pub(super) fn belongs_to(&self, live: &std::sync::Arc<()>) -> bool {
        self.snapshot.ptr_eq(&std::sync::Arc::downgrade(live))
    }

    pub(super) fn installed_former_chair(&self, member: MemberId) -> bool {
        self.member == member && self.side == MemberSide::Member
            && self.route.former_chair == Some(self.transfer)
            && self.confirmed(ShadowPhase::Installed)
    }

    /// Logical relay routing key for the admitted replacement connection.
    pub fn relay_binding(&self) -> Option<super::relay::RouteBinding> {
        self.live().then_some(self.route.relay).flatten()
    }

    fn live(&self) -> bool {
        self.snapshot.strong_count() != 0 && self.route.live()
    }

    /// Seal the next message. Keep these exact bytes across backpressure;
    /// call `queued` only after the reliable transport accepts the frame.
    pub fn seal(
        &mut self, phase: ShadowPhase, boundary: [u8; 32], output: &mut [u8],
    ) -> Option<usize> {
        let code = phase as u8 + 1;
        if !self.live() || self.pending || self.local.checked_add(1) != Some(code)
            || phase == ShadowPhase::Installed && (self.remote < 1 || boundary == [0; 32])
        {
            return None;
        }
        let counter = &self.route.shadow_nonces.sent;
        let reserved = counter.load(Ordering::Relaxed);
        counter.compare_exchange(reserved, reserved.checked_add(1)?, Ordering::Relaxed, Ordering::Relaxed).ok()?;
        let len = self.control.seal_shadow(code, reserved, &self.transfer, &boundary, output)?;
        self.pending = true;
        Some(len)
    }

    /// Record enqueue, independently of encrypting or receiving a frame.
    pub fn queued(&mut self, phase: ShadowPhase) -> bool {
        let code = phase as u8 + 1;
        if !self.live() || !self.pending || self.local.checked_add(1) != Some(code) {
            return false;
        }
        self.pending = false;
        self.local = code;
        true
    }

    pub fn open(&mut self, phase: ShadowPhase, boundary: [u8; 32], frame: &[u8]) -> bool {
        let code = phase as u8 + 1;
        if !self.live() || self.remote.checked_add(1) != Some(code)
            || phase == ShadowPhase::Installed && (self.local < 1 || boundary == [0; 32])
        {
            return false;
        }
        let floor = self.route.shadow_nonces.seen.load(Ordering::Relaxed);
        let Some(sequence) = self.control.open_shadow(code, floor, &self.transfer, &boundary, frame) else {
            return false;
        };
        if self.route.shadow_nonces.seen.fetch_max(sequence, Ordering::Relaxed) >= sequence {
            return false;
        }
        self.remote = code;
        true
    }

    pub fn confirmed(&self, phase: ShadowPhase) -> bool {
        let code = phase as u8 + 1;
        self.live() && self.remote >= code && self.local >= code
    }
}

/// Collect authenticated Installed reports on the *old* controls. This
/// object does not grant authority. It checks that every sealed survivor,
/// including the new coordinator, reported its replacement leg ready.
pub struct InstalledSurvivors {
    transfer: [u8; 32],
    names: [Option<MemberId>; MAX_ROOM_MEMBERS],
    seen: u8,
    all: u8,
}

impl InstalledSurvivors {
    pub fn new(
        snapshot: &MigrationState, plan: &PlannedHandover<'_>, prepared: &Preparation,
    ) -> Option<Self> {
        if !snapshot.verifies_preparation(plan, prepared) {
            return None;
        }
        Some(Self::from_prepared(plan, prepared))
    }

    pub(super) fn from_prepared(plan: &PlannedHandover<'_>, prepared: &Preparation) -> Self {
        let mut names = [None; MAX_ROOM_MEMBERS];
        let mut all = 0;
        for (index, voter) in plan.survivors.voters().enumerate() {
            names[index] = Some(voter.member);
            all |= 1 << index;
        }
        Self { transfer: prepared.as_bytes()[32..64].try_into().expect("fixed digest"), names, seen: 0, all }
    }

    pub(super) fn record(&mut self, member: MemberId, body: &[u8]) -> bool {
        let Some(index) = self.names.iter().position(|slot| *slot == Some(member)) else {
            return false;
        };
        let bit = 1 << index;
        if self.seen & bit != 0 || body.len() != SHADOW_PAYLOAD_BYTES
            || body[..32] != self.transfer || body[32..] == [0; 32]
        {
            return false;
        }
        self.seen |= bit;
        true
    }

    pub(super) fn verifies_with_chair(
        &self, prepared: &Preparation, plan: &PlannedHandover<'_>, former: &ShadowControl,
        chair: MemberId, scope: ([u8; 16], u64, u64),
    ) -> bool {
        let Some(index) = self.names.iter().position(|slot| *slot == Some(chair)) else {
            return false;
        };
        let chair_bit = 1 << index;
        self.seen & chair_bit == 0 && self.seen | chair_bit == self.all
            && former.transfer == self.transfer && former.installed_former_chair(chair)
            && former.route.matches(scope.0, scope.1, scope.2, chair, plan.candidate)
            && prepared.as_bytes()[32..64] == self.transfer
            && self.names.iter().flatten().copied().eq(plan.survivors.members())
    }

    pub(super) fn verifies(&self, prepared: &Preparation, plan: &PlannedHandover<'_>) -> bool {
        self.seen == self.all && self.all != 0 && prepared.as_bytes()[32..64] == self.transfer
            && self.names.iter().flatten().copied().eq(plan.survivors.members())
    }
}

/// Encode the survivor's report for transmission on its previous admitted control.
pub fn installed_report(transfer: [u8; 32], boundary: [u8; 32], out: &mut [u8]) -> Option<usize> {
    if transfer == [0; 32] || boundary == [0; 32] {
        return None;
    }
    let mut body = [0; SHADOW_PAYLOAD_BYTES];
    body[..32].copy_from_slice(&transfer);
    body[32..].copy_from_slice(&boundary);
    Message::encode(PLANNED_INSTALLED, &body, out)
}
