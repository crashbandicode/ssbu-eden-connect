//! Native debug-only loopback producer for caller tests of planned transfers.

use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

use super::*;
use crate::secure::{
    authority::{AuthorityRoster, Voter},
    member_control::{MemberControl, Roster, RosterAddresses},
    planned_handover::Manifest,
    reachability::Collection,
};

/// A real admitted connection and a frozen live roster. The consumer seals
/// and verifies the snapshot, manifest and retirement on these controls.
pub struct PlannedPair {
    pub host: Box<SecureRendezvous>,
    pub host_control: Box<MemberControl>,
    pub member_control: Box<MemberControl>,
    pub chair: Voter,
    pub member: Voter,
    pub roster: Roster,
    pub electorate: AuthorityRoster,
    pub collection: Collection,
    pub now_ms: u64,
    pub utc_ms: u64,
    _member_socket: UdpSocket,
}

fn fixture_error() -> io::Error {
    io::Error::other("planned loopback fixture setup failed")
}

/// Open a loopback-only room with one committed guest and freeze its exact
/// live roster. Bootstrap and external publication are absent from this test.
#[inline(never)]
pub fn planned_pair_for_host_test(
    capacity: u8,
    random: &mut impl Entropy,
) -> io::Result<PlannedPair> {
    const UTC_SECONDS: u64 = 38_000;
    let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    let dht = Rendezvous(crate::room::Room::new(bind, &[], false)?);
    // Keep the downstream's explicit test times on the same axis as
    // the worker, even when the runner is descheduled between calls.
    let mut clock = WorkerClock::new(0);
    clock.fixed = Some(0);
    let code = RoomCode::parse([b'1'; 8]).map_err(|_| fixture_error())?;
    let mut host = SecureRendezvous::open(
        dht, (Side::Host, Some(capacity)), Some(code), None, UTC_SECONDS, clock, random,
    )?;
    let now = host.sample();
    host.tick(UTC_SECONDS, now, random)?;
    host.dht.0.fixture_ack(host.routes.main.into(), host.generation);
    let now = host.sample();
    host.tick(UTC_SECONDS, now, random)?;

    let socket = UdpSocket::bind(bind)?;
    socket.set_read_timeout(Some(Duration::from_secs(1)))?;
    let SocketAddr::V4(peer) = socket.local_addr()? else { return Err(fixture_error()); };
    let endpoint = host.bound();
    let now = host.sample();
    let window = EpochWindow::at(UTC_SECONDS);
    let mut guest = Guest::new(endpoint, &host.current, now, random).map_err(|_| fixture_error())?;
    let mut handshake = [0; 256];
    for _ in 0..2 {
        let request = *guest.outbound(now).ok_or_else(fixture_error)?;
        host.incoming(peer, &request, window, now, random)?;
        let len = socket.recv(&mut handshake)?;
        guest.receive(endpoint, &handshake[..len], &host.current, now, random).map_err(|_| fixture_error())?;
    }
    let proof = *guest.outbound(now).ok_or_else(fixture_error)?;
    guest.note_sent();
    host.incoming(peer, &proof, window, now, random)?;
    for _ in 0..2 {
        let len = socket.recv(&mut handshake)?;
        guest.receive(endpoint, &handshake[..len], &host.current, now, random).map_err(|_| fixture_error())?;
    }

    let mut admitted = guest.take_admitted().ok_or_else(fixture_error)?;
    let attachment = host.next_attachment().ok_or_else(fixture_error)?;
    let mut challenge = [0; 16];
    random.fill(&mut challenge)?;
    let fields = b"loopback planned witness";
    let proof = admitted.attach_proof(&challenge, fields).ok_or_else(fixture_error)?;
    if !host.verify_attach(attachment.seat, peer, now, &challenge, fields, &proof)
        || !host.attached(attachment.seat, now)
    {
        return Err(fixture_error());
    }
    let mut member_control = admitted.take_member_control().ok_or_else(fixture_error)?;
    let mut host_control = host.take_seat_control(attachment.seat, now).ok_or_else(fixture_error)?;
    let grant = member_control.grant();
    let mut coordinator = [0; 16];
    random.fill(&mut coordinator)?;
    let chair = Voter::new(grant.room, coordinator, random)?;
    let member = Voter::new(grant.room, grant.member, random)?;
    let mut keys = [chair.identity(), member.identity()];
    keys.sort_unstable_by_key(|key| key.member);
    let generation = host.roster_generation().ok_or_else(fixture_error)?;
    let electorate = AuthorityRoster::new(grant.room, generation, &keys).ok_or_else(fixture_error)?;
    let mut members = [[0; 16]; 8];
    let mut addresses = [Ipv4Addr::UNSPECIFIED; 8];
    for (index, key) in keys.iter().enumerate() {
        members[index] = key.member;
        addresses[index] = Ipv4Addr::new(10, 0, 0, (index + 1) as u8);
    }
    let roster = Roster::new(generation, coordinator, members).ok_or_else(fixture_error)?;
    let map = RosterAddresses { generation, addresses };
    let mut wire = [0; 544];
    let len = host_control.seal_roster(roster, &mut wire).ok_or_else(fixture_error)?;
    if member_control.open_roster(&wire[..len]) != Some(roster) {
        return Err(fixture_error());
    }
    let len = host_control.seal_addresses(map, &mut wire).ok_or_else(fixture_error)?;
    if member_control.open_addresses(&wire[..len]) != Some(map) {
        return Err(fixture_error());
    }
    let len = member_control.seal_voter_key(&member, &mut wire).ok_or_else(fixture_error)?;
    if host_control.open_voter_key(&wire[..len]) != Some(member.identity()) {
        return Err(fixture_error());
    }

    let mut nonce = [0; 16];
    random.fill(&mut nonce)?;
    let collection = Collection {
        room: grant.room,
        term: grant.coordinator_generation,
        roster_generation: generation,
        nonce,
    };
    let now = host.sample();
    if !host.freeze_planned(Manifest::freeze_anchor(nonce), now) {
        return Err(fixture_error());
    }
    Ok(PlannedPair {
        host, host_control, member_control, chair, member, roster, electorate, collection,
        now_ms: now, utc_ms: UTC_SECONDS * 1000, _member_socket: socket,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::secure::{
        authority::{LeaseAttempt, RosterTransition},
        planned_handover::{Preparation, Retirement, PREPARE_MESSAGE_BYTES},
        reachability::Reachability,
        shadow_control::installed_report,
    };

    #[test]
    fn witness_uses_signed_prepare_retire_and_actual_admission_controls() {
        let mut seed = 1u8;
        let mut entropy = |bytes: &mut [u8]| {
            bytes.fill(seed);
            seed = seed.wrapping_add(1);
            Ok(())
        };
        let mut fixture = planned_pair_for_host_test(4, &mut entropy).unwrap();
        let now = fixture.now_ms;
        let utc = fixture.utc_ms;
        let old = &fixture.electorate;
        let position = fixture.roster.members().iter()
            .position(|member| *member == fixture.member.identity().member).unwrap();
        let live = AuthorityRoster::new(
            fixture.collection.room, fixture.collection.roster_generation + 1,
            &[fixture.member.identity()],
        ).unwrap();
        let graph = Reachability::new(&fixture.roster, [0; 8], 1 << position).unwrap();
        let mut wire = [0; 544];
        let len = fixture.host.seal_planned_voter_roster(
            &mut fixture.host_control, old, &fixture.chair, now, &mut wire,
        ).unwrap();
        let opened = fixture.member_control.open_voter_roster(&fixture.member, &wire[..len]).unwrap();
        assert!(fixture.chair.register_planned(old) && fixture.member.register_planned(&opened));
        let len = fixture.host.seal_live_migration(&mut fixture.host_control, utc, now, &mut wire).unwrap();
        let snapshot = fixture.member_control.open_migration(&wire[..len]).unwrap();
        let cohorts = [old, old, &live];
        let manifest = fixture.host.seal_frozen_manifest(fixture.collection, cohorts, &fixture.roster, graph, 0).unwrap();
        let plan = manifest.plan(old, &live).unwrap();
        let prepare = Preparation::from_bytes(
            *fixture.host.prepare_planned(&plan, &fixture.chair, now).unwrap().as_bytes(),
        );
        let mut body = [0; PREPARE_MESSAGE_BYTES];
        manifest.encode(&prepare, &mut body).unwrap();
        body[PREPARE_MESSAGE_BYTES - 1] ^= 1;
        assert!(Manifest::verify(&body, &snapshot, cohorts, &fixture.roster, 0).is_none());
        manifest.encode(&prepare, &mut body).unwrap();
        assert!(Manifest::verify(&body, &snapshot, cohorts, &fixture.roster, 0).is_some());

        let mut installed = fixture.host.planned_survivors(&plan, &fixture.chair, now).unwrap();
        assert!(fixture.host.retire_planned_ready(&plan, &fixture.chair, now, &installed).is_none());
        let mut report = [0; 72];
        let transfer = prepare.as_bytes()[32..64].try_into().unwrap();
        let len = installed_report(transfer, transfer, &mut report).unwrap();
        let len = fixture.member_control.seal_authority_message(&report[..len], &mut wire).unwrap();
        assert!(fixture.host_control.accept_installed_survivor(&wire[..len], &mut installed, &mut report));
        let retired = Retirement::from_bytes(
            *fixture.host.retire_planned_ready(&plan, &fixture.chair, now, &installed).unwrap().as_bytes(),
        );
        assert!(!snapshot.verifies_planned(&plan, &Retirement::from_bytes(*prepare.as_bytes())));
        assert!(snapshot.verifies_planned(&plan, &retired));
        let joint = RosterTransition::new(old, &live).unwrap();
        let a = fixture.chair.vote_transition(&joint, now + 1).unwrap();
        let b = fixture.member.vote_transition(&joint, now + 1).unwrap();
        assert!(fixture.member.install_transition(joint.commit(&[a, b], &[b]).unwrap()));
        let term = fixture.collection.term + 1;
        let lease = LeaseAttempt::begin(&live, &fixture.member, term, 1, now + 2, &mut entropy).unwrap();
        let vote = fixture.member.vote(&live, lease.request(), now + 3).unwrap();
        let lease = lease.finish(&live, &[vote], now + 4).unwrap();
        let adopted = snapshot.authorize_planned(
            lease, &fixture.member, &plan, (&prepare, &retired), (now + 4, utc + 4), &[],
        ).unwrap();
        let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
        let dht = Rendezvous(crate::room::Room::new(bind, &[], false).unwrap());
        let mut successor = SecureRendezvous::new_successor(
            dht, adopted, None, (now + 4, utc + 4), &mut entropy,
        ).unwrap();
        assert!(successor.driver.activate_planned(plan.manifest, &[], now + 4));
        assert!(!fixture.host.admission_dispatch_allowed(now + 4));
    }
}
