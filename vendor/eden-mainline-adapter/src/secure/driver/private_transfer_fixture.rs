//! Desktop debug fixtures for real private transfers over admitted controls.

use super::recertification_fixture::{
    admit_voter, exchange_certification, sync_live_cohort, AdmittedVoter,
};
use super::{Entropy, Ipv4Addr, Rendezvous, RoomCode, SecureRendezvous, SocketAddrV4};
use crate::secure::{
    authority::{AuthorityRoster, Ballot, Voter},
    member_control::Roster,
    migration::{MigrationState, Successor},
    planned_handover::{Manifest, Preparation, Retirement, PREPARE_MESSAGE_BYTES},
    reachability::{Collection, Reachability},
    shadow_control::{installed_report, InstalledSurvivors},
    TransferPolicy,
};

/// UTC offset for the explicit monotonic millisecond values in this fixture.
pub const FIXTURE_UTC_MS: u64 = 38_000_000;
const UTC: u64 = FIXTURE_UTC_MS;

fn entropy(seed: u8) -> impl Entropy {
    move |bytes: &mut [u8]| {
        bytes.fill(seed);
        Ok(())
    }
}

fn dht() -> Rendezvous {
    let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    Rendezvous(crate::room::Room::new(bind, &[], false).unwrap())
}

/// Inspect the actual admission dispatch gate for a fixture worker.
pub fn admission_dispatch_allowed(room: &mut SecureRendezvous, now: u64) -> bool {
    room.admission_dispatch_allowed(now)
}

/// Bind an authorized successor to a fresh loopback socket. It remains in
/// standby until the caller supplies the activation evidence.
pub fn open_successor(authorized: Successor, now: u64) -> Box<SecureRendezvous> {
    let mut worker = SecureRendezvous::new_successor(
        dht(),
        authorized,
        None,
        (now, UTC + now),
        &mut entropy(55),
    )
    .unwrap()
    .driver;
    worker.clock.fixed = Some(now);
    worker
}

#[cfg(all(
    test,
    feature = "host-test-fixtures",
    debug_assertions,
    any(target_os = "linux", target_os = "macos", target_os = "windows")
))]
pub(crate) fn publish_for_leave_fixture(room: &mut SecureRendezvous, now: u64) {
    publish_for_cohort_fixture(room, now);
}

pub(super) fn publish_for_cohort_fixture(room: &mut SecureRendezvous, now: u64) {
    let utc = (UTC + now) / 1_000;
    room.clock.fixed = Some(now);
    room.tick(utc, now, &mut entropy(50)).unwrap();
    if room.automatic_reopen_due(now) {
        let reopen = room
            .begin_reopen(utc, now, &mut entropy(51))
            .unwrap()
            .unwrap();
        assert!(room
            .finish_reopen(reopen.run(), utc, now, &mut entropy(52))
            .unwrap());
    }
    room.dht
        .0
        .fixture_ack(room.routes.main.into(), room.generation);
    room.tick(utc, now, &mut entropy(53)).unwrap();
    assert!(room.admission_dispatch_allowed(now));
    assert!(!room.paused);
    assert!(room.authority_lease.is_none());
}

pub(super) fn deliver_prior_cohort(guest: &mut AdmittedVoter, prior: &AuthorityRoster) {
    use crate::secure::authority_control::{Message, PAYLOAD_MAX, PRIOR_COHORT};
    let mut body = prior.scope().1.to_be_bytes().to_vec();
    body.push(prior.voters().count() as u8);
    for key in prior.voters() {
        body.extend_from_slice(&key.member);
        body.extend_from_slice(&key.verification_key);
    }
    let mut message = [0; PAYLOAD_MAX];
    let len = Message::encode(PRIOR_COHORT, &body, &mut message).unwrap();
    let mut wire = [0; 544];
    let sealed = guest
        .host
        .seal_authority_message(&message[..len], &mut wire)
        .unwrap();
    let mut decoded = [0; PAYLOAD_MAX];
    assert_eq!(
        guest
            .member
            .open_authority_message(&wire[..sealed], &mut decoded),
        Some(len)
    );
    let opened = Message::decode(&decoded[..len]).unwrap();
    assert_eq!(opened.kind(), PRIOR_COHORT);
    assert_eq!(opened.body(), &body);
}

/// A loopback-only room with a chair and real admission and certification state.
pub struct PrivateRoom {
    pub worker: Box<SecureRendezvous>,
    pub voter: Voter,
}

impl PrivateRoom {
    /// Start a four- or eight-seat room with the requested transfer policy.
    pub fn new(capacity: u8, policy: TransferPolicy) -> Self {
        assert!(matches!(capacity, 4 | 8));
        let code = RoomCode::parse([b'1'; 8]).unwrap();
        let mut worker = SecureRendezvous::new_host_with_policy(
            dht(),
            (capacity, policy),
            code,
            None,
            UTC / 1_000,
            0,
            &mut entropy(11),
        )
        .unwrap();
        worker.clock.fixed = Some(0);
        let room = worker.certification_genesis_room().unwrap();
        let mut voter = Voter::new(room, [2; 16], &mut entropy(2)).unwrap();
        let genesis = AuthorityRoster::new(room, 1, &[voter.identity()]).unwrap();
        assert!(worker.enable_certification(&mut voter, genesis));
        Self { worker, voter }
    }

    /// Earliest time after the three admissions, relative to their start.
    /// Non-Linux runners space joins from their single loopback source.
    pub const AFTER_LAST_ADMISSION: u64 = if cfg!(target_os = "linux") {
        160
    } else {
        20_120
    };

    /// Admit three real guests and certify the resulting four-voter roster.
    /// Use disjoint label ranges for successive cohorts in the same test.
    pub fn admit_and_certify(&mut self, now: u64, label: u8) -> [AdmittedVoter; 3] {
        publish_for_cohort_fixture(&mut self.worker, now);
        let spacing = if cfg!(target_os = "linux") {
            20
        } else {
            10_000
        };
        assert!((1..=157).contains(&label));
        let first = now + 100;
        let second = first + spacing;
        let third = second + spacing;
        let mut a = admit_voter(&mut self.worker, (UTC + first, first), label);
        let mut b = admit_voter(&mut self.worker, (UTC + second, second), label + 1);
        let mut c = admit_voter(&mut self.worker, (UTC + third, third), label + 2);
        sync_live_cohort(&self.worker, &self.voter, &mut [&mut a, &mut b, &mut c]);
        exchange_certification(
            &mut self.worker,
            &mut self.voter,
            &mut [&mut a, &mut b, &mut c],
            None,
            now + 101 + 2 * spacing,
        );
        assert_eq!(
            self.worker
                .current_certification()
                .unwrap()
                .voters()
                .count(),
            4
        );
        [a, b, c]
    }

    /// Advance the fixture worker clock without changing admission state.
    pub fn set_time(&mut self, now: u64) {
        self.worker.clock.fixed = Some(now);
    }

    /// Request a private freeze through the same entry point as the products.
    pub fn freeze(&mut self, now: u64) -> Option<[u8; 16]> {
        self.set_time(now);
        self.worker
            .freeze_private_transfer(&self.voter, now, &mut entropy(19))
    }
}

/// Material for a private transfer after the other two seats have departed.
/// The remaining guest holds its original admitted control and voter key.
pub struct PrivateVisit {
    pub guest: AdmittedVoter,
    pub snapshot: MigrationState,
    pub prior: AuthorityRoster,
    pub live: AuthorityRoster,
    pub next: AuthorityRoster,
    pub manifest: Manifest,
    pub prepared: Preparation,
    pub installed: InstalledSurvivors,
    pub ballot: Ballot,
}

impl PrivateVisit {
    /// Bind the only surviving guest to the current live roster. Retrying the
    /// same transfer may reuse an already committed roster on that control.
    pub fn bind_survivor(source: &PrivateRoom, guest: &mut AdmittedVoter) -> AuthorityRoster {
        if guest.member.migration_binding().is_some_and(|(roster, _)| {
            source.worker.roster_generation() == Some(roster.generation())
        }) {
            source
                .worker
                .host
                .as_ref()
                .unwrap()
                .certification_roster(&source.voter)
                .unwrap()
        } else {
            sync_live_cohort(&source.worker, &source.voter, &mut [guest])
        }
    }

    #[cfg(test)]
    pub(super) fn prepare(
        source: &mut PrivateRoom,
        mut guest: AdmittedVoter,
        stay: bool,
        now: u64,
    ) -> Self {
        let live = Self::bind_survivor(source, &mut guest);
        let nonce = source.freeze(now).unwrap();
        Self::prepare_frozen(source, guest, live, nonce, stay, now)
    }

    /// Seal the prior cohort, voter roster, snapshot and preparation on the
    /// surviving admitted control after a real private freeze. This opens a
    /// ballot and an empty Installed collector, leaving retirement to the caller.
    pub fn prepare_frozen(
        source: &mut PrivateRoom,
        mut guest: AdmittedVoter,
        live: AuthorityRoster,
        nonce: [u8; 16],
        stay: bool,
        now: u64,
    ) -> Self {
        let prior = source.worker.certified_predecessor().unwrap().clone();
        assert_eq!(prior.voters().count(), 4);
        deliver_prior_cohort(&mut guest, &prior);
        let mut wire = [0; 544];
        let len = source
            .worker
            .seal_planned_voter_roster(&mut guest.host, &live, &source.voter, now, &mut wire)
            .unwrap();
        assert_eq!(
            guest
                .member
                .open_voter_roster(&guest.voter, &wire[..len])
                .unwrap()
                .fingerprint(),
            live.fingerprint()
        );
        let len = source
            .worker
            .seal_live_migration(&mut guest.host, UTC + now, now, &mut wire)
            .unwrap();
        assert!(guest.member.open_migration(&wire[..len]).is_none());
        let snapshot = guest.member.open_migration_at(&wire[..len], now).unwrap();
        assert!(snapshot.private_transfer());
        assert!(guest
            .member
            .open_migration_at(&wire[..len], now + 1)
            .is_none());
        let (room, term, roster_generation) = snapshot.scope();
        let survivors = live
            .voters()
            .filter(|voter| stay || voter.member != source.voter.identity().member);
        let next =
            AuthorityRoster::new(room, roster_generation + 1, &survivors.collect::<Vec<_>>())
                .unwrap();
        let mut members = [[0; 16]; 8];
        for (slot, member) in members.iter_mut().zip(live.members()) {
            *slot = member;
        }
        let candidate = members
            .iter()
            .position(|member| *member == guest.voter.identity().member)
            .unwrap();
        let roster =
            Roster::new(roster_generation, source.voter.identity().member, members).unwrap();
        let graph = Reachability::new(&roster, [0; 8], 1 << candidate).unwrap();
        let collection = Collection {
            room,
            term,
            roster_generation,
            nonce,
        };
        let cohorts = [&prior, &live, &next];
        let manifest = source
            .worker
            .seal_frozen_manifest(collection, cohorts, &roster, graph, 0)
            .unwrap();
        let plan = manifest.plan(&live, &next).unwrap();
        let prepared = Preparation::from_bytes(
            *source
                .worker
                .prepare_planned(&plan, &source.voter, now)
                .unwrap()
                .as_bytes(),
        );
        let mut payload = [0; PREPARE_MESSAGE_BYTES];
        assert_eq!(
            manifest.encode(&prepared, &mut payload),
            Some(payload.len())
        );
        assert!(Manifest::verify(&payload, &snapshot, cohorts, &roster, 0).is_some());
        #[cfg(test)]
        crate::secure_ffi::check_planned_survivors_roster(&payload, &snapshot, roster, &prior, &live, &next);
        let installed = source
            .worker
            .planned_survivors(&plan, &source.voter, now)
            .unwrap();
        let ballot = snapshot
            .vote_private_transfer(&guest.voter, &plan, &prepared, now)
            .unwrap();
        Self {
            guest,
            snapshot,
            prior,
            live,
            next,
            manifest,
            prepared,
            installed,
            ballot,
        }
    }

    /// Send the real authenticated Installed report for the no-retained-pair case.
    pub fn report_installed(&mut self) {
        let mut report = [0; 72];
        let boundary = self.prepared.as_bytes()[32..64].try_into().unwrap();
        let len = installed_report(boundary, boundary, &mut report).unwrap();
        let mut frame = [0; 544];
        let len = self
            .guest
            .member
            .seal_authority_message(&report[..len], &mut frame)
            .unwrap();
        assert!(self.guest.host.accept_installed_survivor(
            &frame[..len],
            &mut self.installed,
            &mut [0; 72]
        ));
        assert!(!self.guest.host.accept_installed_survivor(
            &frame[..len],
            &mut self.installed,
            &mut [0; 72]
        ));
    }

    /// Retire using the single guest's ballot and no former-chair leg.
    pub fn retire(&self, source: &mut PrivateRoom, now: u64) -> Option<Retirement> {
        let plan = self.manifest.plan(&self.live, &self.next).unwrap();
        source
            .worker
            .retire_private_transfer(
                &plan,
                &source.voter,
                now,
                &self.installed,
                None,
                &[self.ballot],
            )
            .map(|receipt| Retirement::from_bytes(*receipt.as_bytes()))
    }
}
