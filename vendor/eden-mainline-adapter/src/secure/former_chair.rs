//! Prove the old coordinator's replacement leg on the existing room socket.
use std::net::SocketAddrV4;
use std::sync::{Arc, Weak};

use zeroize::Zeroizing;

use super::{
    Entropy, Grant,
    member_control::{MemberControl, MemberSide},
    migration::{MigrationState, VerifiedRoute},
    pairs::{PairIdentity, ProbeAction, ProbeKey, RouteProof, PROBE_LEN},
    planned_handover::{Disposition, PlannedHandover, Preparation},
    shadow_control::{ShadowControl, ShadowNonces},
};

const PROOF_MS: u32 = 10_000;

pub struct FormerChairProbe {
    pair: PairIdentity,
    local: usize,
    grant: Grant,
    side: MemberSide,
    transfer: [u8; 32],
    secret: Zeroizing<[u8; 32]>,
    proof: RouteProof,
    snapshot: Weak<()>,
    route: Arc<()>,
    nonces: Arc<ShadowNonces>,
    until: u64,
    shadowed: bool,
}

impl FormerChairProbe {
    #[inline(never)]
    pub(super) fn new(
        snapshot: &MigrationState, control: &mut MemberControl, plan: &PlannedHandover<'_>,
        prepared: &Preparation, now_ms: u64, entropy: &mut impl Entropy,
    ) -> Option<Box<Self>> {
        let chair = snapshot.planned_chair?;
        if plan.disposition(chair)? != Disposition::Stay || !snapshot.verifies_preparation(plan, prepared) {
            return None;
        }
        let scope = snapshot.scope();
        let grant = snapshot.migrated_grant(chair, scope.1.checked_add(1)?, plan.survivors.generation())?;
        let transfer: [u8; 32] = prepared.as_bytes()[32..64].try_into().ok()?;
        let mut members = [chair, plan.candidate];
        members.sort_unstable();
        let pair = PairIdentity {
            room: scope.0, pair: transfer[..16].try_into().ok()?, coordinator_generation: scope.1,
            roster_generation: scope.2, members,
        };
        let until = now_ms.checked_add(u64::from(PROOF_MS))?;
        let mut challenge = [0; 16];
        entropy.fill(&mut challenge).ok()?;
        if challenge == [0; 16] || pair.pair == [0; 16] {
            return None;
        }
        let (old_side, secret) = control.former_chair_key(
            scope, (chair, plan.candidate), snapshot.planned_attempt()?, transfer,
        )?;
        let (local_member, side) = match old_side {
            MemberSide::Coordinator => (chair, MemberSide::Member),
            MemberSide::Member => (plan.candidate, MemberSide::Coordinator),
        };
        let local = usize::from(local_member != members[0]);
        let key = ProbeKey::new(pair, local_member, &secret, PROOF_MS)?;
        let proof = RouteProof::new(key, challenge, until)?;
        Some(Box::new(Self {
            pair, local, grant, side, transfer, secret, proof, snapshot: snapshot.lifetime()?,
            route: Arc::new(()), nonces: Arc::default(), until, shadowed: false,
        }))
    }

    pub fn pair(&self) -> PairIdentity {
        self.pair
    }

    pub fn endpoint(&self, now_ms: u64) -> Option<SocketAddrV4> {
        (now_ms < self.until && self.snapshot.strong_count() != 0).then(|| self.proof.route()).flatten()
    }

    pub fn probe(&mut self, now_ms: u64) -> Option<[u8; PROBE_LEN]> {
        if self.snapshot.strong_count() == 0 {
            return None;
        }
        self.proof.probe(now_ms)
    }

    pub fn receive(&mut self, from: SocketAddrV4, frame: &[u8], now_ms: u64) -> Option<ProbeAction> {
        if self.snapshot.strong_count() == 0 {
            return None;
        }
        self.proof.receive(from, frame, now_ms)
    }

    /// The caller keeps the proof and binds the replacement transport to this
    /// proved endpoint, then performs both shadow flights on that transport.
    #[inline(never)]
    pub fn shadow(&mut self, now_ms: u64) -> Option<Box<ShadowControl>> {
        if self.shadowed || now_ms >= self.until || self.snapshot.strong_count() == 0 {
            return None;
        }
        let mut route = VerifiedRoute::new(
            self.pair, self.local, self.proof.route()?, self.snapshot.clone(),
            Arc::downgrade(&self.route), self.secret.clone(), self.nonces.clone(),
        );
        route.former_chair = Some(self.transfer);
        let control = route.control_in_domain(
            &self.transfer, self.grant, self.side, b"multi/v6/former-chair/standby",
        );
        self.shadowed = true;
        Some(Box::new(ShadowControl::new(
            route, control, self.side, self.grant.member, self.transfer, self.snapshot.clone(),
        )))
    }
}
