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
    relay::{Consent, DirectLeg, EndpointCarrier, EndpointPath, Installed, Standby},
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
    relay_started: bool,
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
            route: Arc::new(()), nonces: Arc::default(), until, shadowed: false, relay_started: false,
        }))
    }

    pub fn pair(&self) -> PairIdentity {
        self.pair
    }

    pub(super) fn local_member(&self) -> super::authority::MemberId {
        self.pair.members[self.local]
    }

    pub(super) fn start_relay(
        &mut self, carrier: Box<EndpointCarrier>, now: u64, entropy: &mut impl Entropy,
    ) -> Option<Box<EndpointPath>> {
        if self.relay_started || self.shadowed || now >= self.until || self.snapshot.strong_count() == 0
            || !carrier.fits_former(self.local_member(), self.transfer)
        {
            return None;
        }
        let mut path = EndpointPath::start(carrier, self.pair, &self.secret, now, entropy)?;
        path.set_former_owner(Arc::downgrade(&self.route));
        self.relay_started = true;
        Some(Box::new(path))
    }

    /// On the successor, consume only an authenticated allocation carried
    /// over the same current connection as the planned snapshot.
    pub fn open_relay(
        &mut self, control: &mut MemberControl, consent: Consent, frame: &[u8],
        standby: &Standby, now: u64, entropy: &mut impl Entropy,
    ) -> Option<Box<EndpointPath>> {
        if self.side != MemberSide::Coordinator || !control.owns_snapshot(&self.snapshot) {
            return None;
        }
        let (sequence, payload) = control.open_relay_material(frame)?;
        let Installed::Endpoint(carrier) = standby.open(control, consent, &payload)? else { return None };
        let path = self.start_relay(carrier, now, entropy)?;
        control.commit_relay_material(sequence);
        Some(path)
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
        let route = VerifiedRoute::new(
            self.pair, self.local, self.proof.route()?, self.snapshot.clone(),
            Arc::downgrade(&self.route), self.secret.clone(), self.nonces.clone(),
        );
        Some(self.shadow_for(route))
    }

    pub fn shadow_relay(
        &mut self, path: &mut EndpointPath, roster: &super::member_control::Roster,
        consent: Consent, leg: DirectLeg<'_>, now: u64,
    ) -> Option<Box<ShadowControl>> {
        if self.shadowed || !self.relay_started || now >= self.until || self.snapshot.strong_count() == 0 {
            return None;
        }
        let (binding, endpoint) = path.former_binding((self.pair, self.transfer, Arc::downgrade(&self.route)), leg, (roster, consent), now)?;
        let mut secret = Zeroizing::new([0; 32]);
        hkdf::Hkdf::<sha2::Sha256>::new(Some(&binding.nonce), &self.secret[..])
            .expand(b"multi/v6/former-chair/relay-control", &mut secret[..]).ok()?;
        let mut route = VerifiedRoute::new(
            self.pair, self.local, endpoint, self.snapshot.clone(),
            Arc::downgrade(&path.lifetime), secret, self.nonces.clone(),
        );
        route.relay = Some(binding);
        route.relay_live = Some(leg.lifetime()?);
        route.standby_allocation = path.former_allocation.clone();
        route.admitted_leg_until = leg.admitted_until();
        path.bind_former();
        Some(self.shadow_for(route))
    }

    fn shadow_for(&mut self, mut route: VerifiedRoute) -> Box<ShadowControl> {
        route.former_chair = Some(self.transfer);
        let control = route.control_in_domain(
            &self.transfer, self.grant, self.side, b"multi/v6/former-chair/standby",
        );
        self.shadowed = true;
        Box::new(ShadowControl::new(
            route, control, self.side, self.grant.member, self.transfer, self.snapshot.clone(),
        ))
    }
}
