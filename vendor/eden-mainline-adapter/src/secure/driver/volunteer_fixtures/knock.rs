//! Ruling 1405 (operator, 12-30): helpers hole punch like the creator. A helper behind an address-restricted (or
//! port-restricted) router gets nothing from a newcomer it never sent to; it must send first. The newcomer reaches
//! neither the creator nor anyone but the helper under test.
use super::*;

/// Kind 1: a member of the room carries the newcomer, behind a restricted router. Its worker keeps running after
/// its own join, as in a product, and its carrier takes what arrives on that worker's socket.
#[test]
fn a_member_behind_a_restricted_router_carries_a_newcomer() {
    a_member_carries_a_newcomer(|wire| { wire.restricted.insert(SEATED_MEMBER); });
}

/// The port the DHT has for this member leads nowhere. It knocks from another one; the Hello goes there, and the cookie
/// proves it.
#[test]
fn a_member_with_a_port_for_each_peer_carries_a_newcomer() {
    for hop_limits in [true, false] {
        a_member_carries_a_newcomer(|wire| {
            wire.routers = BTreeMap::from([(SEATED_MEMBER, Router::PerPeer), (GUEST, Router::ByAddress)]);
            wire.hop_limits = hop_limits;
        });
    }
}

/// The newcomer's router may be one that answers whoever spoke first from another port: the member lets it speak first.
#[test]
fn a_member_behind_a_strict_router_carries_a_newcomer_whose_router_takes_unasked_packets() {
    a_member_carries_a_newcomer(|wire| {
        wire.routers = BTreeMap::from([(SEATED_MEMBER, Router::Strict), (GUEST, Router::Open)]);
        wire.hop_limits = true;
    });
}

fn a_member_carries_a_newcomer(routers: impl FnOnce(&mut Fabric)) {
    let began = Instant::now();
    let _restore = RestoreClock;
    let fabric = new_fabric(false, false);
    let (mut host_rng, mut guest_rng, mut volunteer_rng) = (entropy(11), entropy(81), entropy(151));
    let (mut host, mut volunteer, mut start) = ready_room(&fabric, began, &mut host_rng, &mut volunteer_rng);
    let mut member_rng = entropy(101);
    advance(&fabric, began, start);
    let mut member = worker(&fabric, SEATED_MEMBER, start, &mut member_rng);
    let (now, mut handoff) = (start..start + JOIN_WINDOW_MS)
        .step_by(STEP as usize)
        .find_map(|now| {
            advance(&fabric, began, now);
            turn(&mut host, now, &mut host_rng);
            turn(&mut volunteer, now, &mut volunteer_rng);
            turn(&mut member, now, &mut member_rng);
            member.take_handoff().map(|handoff| (now, handoff))
        })
        .expect("a real direct join seats the member");
    let proof = handoff.authenticated.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
    let attach = host.next_attachment().expect("authenticated member attachment");
    assert!(host.verify_attach(attach.seat, attach.peer, now, &ATTACH_CHALLENGE, ATTACH_FIELDS, &proof));
    assert!(host.attached(attach.seat, now));
    let mut at_creator = host.take_seat_control(attach.seat, now).unwrap();
    let mut own = handoff.authenticated.take_member_control().unwrap();
    let creator_id = [1; 16];
    let mut ids = [[0; 16]; MAX_ROOM_MEMBERS];
    ids[0] = creator_id;
    ids[1] = at_creator.grant().member;
    ids[..2].sort_unstable();
    let roster = Roster::new(host.roster_generation().unwrap(), creator_id, ids).unwrap();
    let mut roster_wire = [0; 256];
    let len = at_creator.seal_roster(roster, &mut roster_wire).unwrap();
    assert_eq!(own.open_roster(&roster_wire[..len]), Some(roster));
    let mut carrier_rng = entropy(0x92);
    let mut forwarder = RelayForwarder::new(own.grant().member);
    start = now + STEP;
    assert!(forwarder.admission_begin(&mut own, start, &mut carrier_rng).unwrap());
    let mut nomination = [0; crate::secure::ADMISSION_CONTROL_MAX];
    let len = host
        .admission_nominate(attach.seat, &mut at_creator, (UTC + start / 1_000, start), &mut nomination)
        .unwrap();
    assert!(forwarder.admission_control(&mut own, start, &nomination[..len], |_, _| false));
    // Point 4: a member looks for newcomers only while its nomination is live.
    assert!(member.member_knock.live().is_none(), "no lookup before the nomination");
    member.sync_admission_publications(&mut forwarder, &mut own, start);
    assert!(member.admission_publishing(), "the member's nomination is live on its worker");
    {
        // From now on the member sits behind its router, and the newcomer reaches only the member.
        let mut wire = fabric.lock().unwrap();
        routers(&mut wire);
        wire.guest_blocked.insert(VOLUNTEER);
    }
    advance(&fabric, began, start);
    let mut guest = worker(&fabric, GUEST, start, &mut guest_rng);
    {
        let mut wire = fabric.lock().unwrap();
        let nomination = guest.current.member_admission_id();
        let issuers: Vec<_> = wire.seeds.keys().copied().collect();
        for issuer in issuers {
            wire.values.entry((issuer, nomination)).or_default().insert(actor(SEATED_MEMBER));
        }
    }
    let admitted = (start..start + JOIN_WINDOW_MS).step_by(STEP as usize).find_map(|now| {
        advance(&fabric, began, now);
        turn(&mut host, now, &mut host_rng);
        // As a product wires it: the carrier takes the room's datagrams, the worker's tick the rest.
        while let Some((source, udp)) = next_raw_keeping(&mut member) {
            let mut sealed = None;
            forwarder.admission_receive(
                &mut own,
                now,
                (source, &udp),
                |to, wire| to.ip() == actor(GUEST).ip() && member.dht.send_raw(to, wire).is_ok(),
                |wire| {
                    sealed = Some(wire.to_vec());
                    true
                },
            );
            let Some(sealed) = sealed else { continue };
            let mut responses = Vec::new();
            host.admission_control((attach.seat, &mut at_creator), &sealed, (UTC + now / 1_000, now), &mut carrier_rng, |wire| {
                responses.push(wire.to_vec());
                true
            })
            .unwrap();
            for response in responses {
                forwarder.admission_control(&mut own, now, &response, |to, wire| {
                    to.ip() == actor(GUEST).ip() && member.dht.send_raw(to, wire).is_ok()
                });
            }
        }
        turn(&mut member, now, &mut member_rng);
        turn(&mut guest, now, &mut guest_rng);
        turn(&mut volunteer, now, &mut volunteer_rng);
        guest.take_handoff().map(|handoff| (now, handoff.authenticated))
    });
    let detail = diag(&fabric, &guest, &member);
    let wire = fabric.lock().unwrap();
    let Some((_, admitted)) = admitted else {
        panic!(
            "the newcomer never joined through the restricted member (its router dropped {:?}, guest->it {:?}; \
             member looks up {:?}, newcomer announced {}, member knocked {}; from {start}: {:#?}; {detail})",
            wire.restricted_drops.get(&SEATED_MEMBER), wire.delivered.get(&(GUEST, SEATED_MEMBER)),
            member.member_knock.live().map(|(_, generation)| generation),
            wire.record_exists(super::super::knock::knock_id(&guest.current.member_admission_id()), GUEST),
            wire.opened.contains(&(SEATED_MEMBER, actor(GUEST))), wire.between([GUEST, SEATED_MEMBER]),
        );
    };
    drop(wire);
    assert!(admitted.admission_tunneled(), "through the member");
    // Ruling 1409: admitted through a member, nothing of the volunteer search is left.
    let left = (0..CANDIDATES as u8).map(super::super::volunteer_discovery::directory)
        .chain([super::super::knock::volunteer_key(actor(VOLUNTEER))])
        .filter(|&key| guest.dht.0.fixture_wanted(key.into())).count();
    assert_eq!((left, guest.search_sizes()[1..].to_vec()), (0, vec![0, 0]), "the volunteer search ended with the join");
    // Point 4: the nomination withdrawn, the lookup and the knock memory go with it.
    member.withdraw_admission_publications();
    assert!(member.member_knock.live().is_none(), "no lookup after the nomination");
}

/// Hand the member's carrier the next datagram; the worker's other events (its lookups) stay for its tick.
fn next_raw_keeping(worker: &mut SecureRendezvous) -> Option<(SocketAddrV4, Vec<u8>)> {
    worker.dht.tick();
    let index = worker.dht.0.events.iter().position(|event| event.kind == crate::room::RAW)?;
    let event = worker.dht.0.events.remove(index)?;
    Some((event.address.unwrap(), event.bytes))
}

fn diag(fabric: &Arc<Mutex<Fabric>>, guest: &SecureRendezvous, member: &SecureRendezvous) -> String {
    let wire = fabric.lock().unwrap();
    format!(
        "same keys {}, same discovery {}, guest announced own main {}, member publications {:?}, member advertised {}, \
         member discovery matches {}, guest targets {}, guest holds the knock target {:?}",
        guest.current.main_id(Side::Guest) == member.current.main_id(Side::Guest),
        guest.current.member_admission_id() == member.current.member_admission_id(),
        wire.record_exists(guest.routes.main, GUEST),
        member.admission_publications.iter().flatten().map(|(_, g)| *g).collect::<Vec<_>>(),
        member.advertised,
        member.admission_publications.iter().flatten().any(|(id, _)| *id == guest.current.member_admission_id()),
        guest.dht.0.fixture_targets().0,
        {
            let key: Id = super::super::knock::knock_id(&guest.current.member_admission_id()).into();
            guest.dht.0.fixture_targets().1.iter().find(|(id, _)| *id == key).map(|(_, publish)| *publish)
        },
    )
}
