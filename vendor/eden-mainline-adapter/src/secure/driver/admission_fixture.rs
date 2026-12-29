//! Host test fixture for products (Ruling 1267): one completed join through an admitted
//! member, with every real object handed to the caller. It runs the same steps as
//! `admission_fixtures::carried_visit(Join)` and stops at the committed carried seat.
//! Only discovery is scripted; UDP uses the workers' own rendezvous sockets.
use super::super::{
    member_control::{MemberControl, Roster},
    relay::RelayForwarder,
    AdmissionEndpoint, SeatId,
};
use super::*;

const WALL: u64 = 37_800;
/// The carried join starts at this monotonic time; the direct member joined before it.
pub const NEXT_JOIN: u64 = 200;
const ATTACH_CHALLENGE: [u8; 16] = [8; 16];
const ATTACH_FIELDS: &[u8] = b"room admission fixture";

/// The three workers of one carried join and every object a product wires.
pub struct CarriedJoin {
    /// The creator's worker, with the carried seat committed.
    pub creator: Box<SecureRendezvous>,
    /// The carrying member's worker (its room socket).
    pub member: Box<SecureRendezvous>,
    /// The joining guest's worker (its room socket).
    pub guest: Box<SecureRendezvous>,
    /// The carrier's seat at the creator, the creator's control for it, and its own control.
    pub carrier_seat: SeatId,
    pub carrier_at_creator: Box<MemberControl>,
    pub carrier_control: Box<MemberControl>,
    /// The carrier's forwarder after `admission_begin` and the nomination.
    pub forwarder: Box<RelayForwarder>,
    /// The carried guest's seat at the creator, with its observed address.
    pub seat: SeatId,
    pub observed: Option<SocketAddrV4>,
    /// The guest's tunnel endpoint, attached; the creator's control for the guest; the
    /// guest's own control.
    pub endpoint: Box<AdmissionEndpoint>,
    pub guest_at_creator: Box<MemberControl>,
    pub guest_control: Box<MemberControl>,
    /// Where each worker's socket is bound.
    pub creator_addr: SocketAddrV4,
    pub member_addr: SocketAddrV4,
    pub guest_addr: SocketAddrV4,
    /// The monotonic time the join completed.
    pub joined_at: u64,
}

/// Which worker's socket.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Side3 { Creator, Member, Guest }

impl CarriedJoin {
    fn worker(&mut self, side: Side3) -> &mut SecureRendezvous {
        match side { Side3::Creator => &mut self.creator, Side3::Member => &mut self.member, Side3::Guest => &mut self.guest }
    }

    /// Send `bytes` from that worker's socket to `to`.
    pub fn send_raw(&mut self, from: Side3, to: SocketAddrV4, bytes: &[u8]) -> bool {
        self.worker(from).dht.send_raw(to, bytes).is_ok()
    }

    /// The next raw datagram that worker's socket received, with its source.
    pub fn next_raw(&mut self, side: Side3) -> Option<(SocketAddrV4, Vec<u8>)> {
        next_raw(self.worker(side))
    }

    /// The roster of the three, sealed by the creator for the carrier and for the guest.
    pub fn roster(&mut self) -> Roster {
        let guest = self.guest_control.grant().member;
        let roster = synchronize_carrier_roster(&self.creator, &mut self.carrier_at_creator, &mut self.carrier_control, Some(guest));
        let mut wire = [0; 256];
        let len = self.guest_at_creator.seal_roster(roster, &mut wire).unwrap();
        assert_eq!(self.guest_control.open_roster(&wire[..len]), Some(roster));
        roster
    }
}

fn worker(side: Side, now: u64, draw: u8, admission: bool) -> Box<SecureRendezvous> {
    let bind = SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0);
    let dht = Rendezvous(crate::room::Room::new(bind, &[], false).unwrap());
    let code = RoomCode::parse([b'1'; 8]).unwrap();
    let mut clock = WorkerClock::new(now);
    clock.fixed = Some(now);
    let mut entropy = |bytes: &mut [u8]| {
        bytes.fill(draw);
        Ok(())
    };
    if matches!(side, Side::Host) {
        let mut creator = SecureRendezvous::new_host(dht, 4, code, None, WALL, now, &mut entropy).unwrap();
        assert!(creator.enable_room_routing());
        assert!(creator.enable_creator_links(true));
        assert!(creator.enable_local_endpoint_reports());
        assert!(creator.enable_member_admission(admission));
        creator.clock = clock;
        creator.dht.0.fixture_ack(creator.routes.main.into(), creator.generation);
        creator.tick(WALL, now, &mut entropy).unwrap();
        creator
    } else {
        let mut guest = SecureRendezvous::new_timed(dht, side, code, None, WALL, clock, &mut entropy).unwrap();
        assert!(guest.enable_room_routing());
        assert!(guest.enable_creator_links(true));
        assert!(guest.enable_member_admission(admission));
        guest
    }
}

fn turn(worker: &mut SecureRendezvous, now: u64, draw: u8) {
    worker.clock.fixed = Some(now);
    worker.tick(WALL + now / 1_000, now, &mut |bytes: &mut [u8]| {
        bytes.fill(draw);
        Ok(())
    }).unwrap();
}

fn next_raw(worker: &mut SecureRendezvous) -> Option<(SocketAddrV4, Vec<u8>)> {
    worker.dht.tick();
    while let Some(event) = worker.dht.next_event() {
        if event.kind == RAW {
            return Some((event.address.unwrap(), event.bytes));
        }
    }
    None
}

fn synchronize_carrier_roster(
    creator: &SecureRendezvous, at_creator: &mut MemberControl, own: &mut MemberControl, joined: Option<[u8; 16]>,
) -> Roster {
    let creator_id = [1; 16];
    let mut ids = [[0; 16]; MAX_ROOM_MEMBERS];
    ids[0] = creator_id;
    ids[1] = at_creator.grant().member;
    if let Some(joined) = joined { ids[2] = joined; }
    let count = if joined.is_some() { 3 } else { 2 };
    ids[..count].sort_unstable();
    let roster = Roster::new(creator.roster_generation().unwrap(), creator_id, ids).unwrap();
    let mut wire = [0; 256];
    let len = at_creator.seal_roster(roster, &mut wire).unwrap();
    assert_eq!(own.open_roster(&wire[..len]), Some(roster));
    roster
}

/// One completed join through an admitted member: the direct member joins first, is
/// nominated, carries the guest's handshake, and the creator commits the carried seat.
pub fn carried_join() -> CarriedJoin {
    let mut creator = worker(Side::Host, 0, 0x91, true);
    // The direct member.
    let mut member = worker(Side::Guest, 0, 0x31, true);
    member.offer(creator.bound(), EpochWindow::at(WALL).current, 1);
    let mut direct = None;
    for now in 1..NEXT_JOIN {
        turn(&mut member, now, 0x31);
        turn(&mut creator, now, 0x91);
        let Some(handoff) = member.take_handoff() else { continue };
        let mut guest = handoff.authenticated;
        let attachment = creator.next_attachment().expect("creator issued a seat");
        let proof = guest.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
        assert!(creator.verify_attach(attachment.seat, attachment.peer, now, &ATTACH_CHALLENGE, ATTACH_FIELDS, &proof));
        assert!(creator.attached(attachment.seat, now));
        let at_creator = creator.take_seat_control(attachment.seat, now).unwrap();
        let own = guest.take_member_control().unwrap();
        direct = Some((attachment.seat, at_creator, own));
        break;
    }
    let (carrier_seat, mut carrier_at_creator, mut carrier_control) = direct.expect("direct control member admitted");
    synchronize_carrier_roster(&creator, &mut carrier_at_creator, &mut carrier_control, None);

    let mut entropy = |bytes: &mut [u8]| {
        bytes.fill(0x92);
        Ok(())
    };
    let mut forwarder = RelayForwarder::new(carrier_control.grant().member);
    assert!(forwarder.admission_begin(&mut carrier_control, NEXT_JOIN, &mut entropy).unwrap());
    let mut nomination = [0; super::super::ADMISSION_CONTROL_MAX];
    let len = creator.admission_nominate(carrier_seat, &mut carrier_at_creator, (WALL, NEXT_JOIN), &mut nomination).unwrap();
    assert!(forwarder.admission_control(&mut carrier_control, NEXT_JOIN, &nomination[..len], |_, _| false));

    let (member_addr, creator_addr) = (member.bound(), creator.bound());
    let mut guest = worker(Side::Guest, NEXT_JOIN, 0x53, true);
    assert!(guest.enable_local_endpoint_reports());
    let guest_addr = guest.bound();
    guest.admission_hint = Some((member_addr, EpochWindow::at(WALL).current));
    let mut joined = None;
    for now in (NEXT_JOIN..NEXT_JOIN + JOIN_WINDOW_MS).step_by(10) {
        turn(&mut guest, now, 0x53);
        creator.clock.fixed = Some(now);
        if let Some((source, udp)) = next_raw(&mut member) {
            let mut sealed = None;
            assert!(forwarder.admission_receive(
                &mut carrier_control, now, (source, &udp),
                |to, wire| to == guest_addr && member.dht.send_raw(to, wire).is_ok(),
                |wire| { sealed = Some(wire.to_vec()); true },
            ));
            if let Some(sealed) = sealed {
                let mut responses = Vec::new();
                creator.admission_control((carrier_seat, &mut carrier_at_creator), &sealed, (WALL, now), &mut entropy, |wire| {
                    responses.push(wire.to_vec());
                    true
                }).unwrap();
                for response in responses {
                    assert!(forwarder.admission_control(&mut carrier_control, now, &response,
                        |to, wire| to == guest_addr && member.dht.send_raw(to, wire).is_ok()));
                }
            }
        }
        if let Some(handoff) = guest.take_handoff() {
            joined = Some((now, handoff.authenticated));
            break;
        }
    }
    let (joined_at, mut authenticated) = joined.expect("the admitted member carried the join");
    let attach = creator.next_carried_attachment(joined_at).expect("typed carried attachment");
    let proof = authenticated.attach_proof(&ATTACH_CHALLENGE, ATTACH_FIELDS).unwrap();
    assert!(creator.verify_carried_attach(attach.seat, joined_at, (&ATTACH_CHALLENGE, ATTACH_FIELDS, &proof)));
    assert!(creator.commit_carried(attach.seat, joined_at));
    let mut endpoint = authenticated.take_admission_endpoint().expect("the guest's tunnel endpoint");
    assert!(endpoint.attached(joined_at));
    let guest_at_creator = creator.take_seat_control(attach.seat, joined_at).unwrap();
    let guest_control = authenticated.take_member_control().unwrap();
    CarriedJoin {
        creator, member, guest, carrier_seat, carrier_at_creator, carrier_control, forwarder,
        seat: attach.seat, observed: attach.observed, endpoint, guest_at_creator, guest_control,
        creator_addr, member_addr, guest_addr, joined_at,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exported_carried_join_has_a_live_seat_and_three_worker_sockets() {
        let mut room = carried_join();
        let roster = room.roster();
        let carrier = room.carrier_control.grant().member;
        let guest = room.guest_control.grant().member;
        assert_ne!(room.carrier_seat, room.seat);
        assert_ne!(carrier, guest);
        assert!(roster.members().contains(&carrier));
        assert!(roster.members().contains(&guest));
        assert_eq!(room.observed, Some(room.guest_addr));
        assert!((NEXT_JOIN..NEXT_JOIN + JOIN_WINDOW_MS).contains(&room.joined_at));
        assert_eq!(room.creator.bound(), room.creator_addr);
        assert_eq!(room.member.bound(), room.member_addr);
        assert_eq!(room.guest.bound(), room.guest_addr);
        assert_eq!(room.creator.occupancy(room.joined_at).unwrap().members, 3);

        let now = room.joined_at;
        let payload = b"fixture";
        let mut wire = [0; super::super::super::ADMISSION_WIRE_MAX];
        let (destination, len) = room.endpoint.seal(now, payload, &mut wire).unwrap();
        assert_eq!(destination, room.member_addr);
        assert!(room.send_raw(Side3::Guest, destination, &wire[..len]));
        let (source, packet) = room.next_raw(Side3::Member).unwrap();
        assert_eq!(source, room.guest_addr);
        let mut forwarded = [0; super::super::super::ADMISSION_WIRE_MAX];
        let len = room.forwarder.admission_forward(
            &mut room.carrier_control,
            now,
            (source, &packet),
            &mut forwarded,
            |to, _| to == room.creator_addr,
        ).unwrap();
        assert!(room.send_raw(Side3::Member, room.creator_addr, &forwarded[..len]));
        let (source, packet) = room.next_raw(Side3::Creator).unwrap();
        assert_eq!(source, room.member_addr);
        let mut scratch = [0; super::super::super::admission_tunnel::INNER_MAX];
        let mut opened = [0; super::super::super::ADMISSION_DATAGRAM_MAX];
        assert_eq!(
            room.creator.open_carried(source, now, &packet, &mut scratch, &mut opened),
            Some((room.seat, payload.len()))
        );
        assert_eq!(&opened[..payload.len()], payload);
    }
}
