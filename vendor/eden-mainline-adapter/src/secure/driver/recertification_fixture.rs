//! Loopback admissions and authenticated recertification for desktop debug tests.

use std::net::{Ipv4Addr, UdpSocket};

use super::{Entropy, EpochWindow, Guest, SecureRendezvous};
use crate::secure::{
    SeatId,
    authority::{AuthorityRoster, Voter},
    certification::{CertificationMember, DepartureVote},
    member_control::{MemberControl, Roster, RosterAddresses},
};

fn entropy(seed: u8) -> impl Entropy {
    move |bytes: &mut [u8]| {
        bytes.fill(seed);
        Ok(())
    }
}

pub struct AdmittedVoter {
    _socket: UdpSocket,
    pub seat: SeatId,
    pub host: Box<MemberControl>,
    pub member: Box<MemberControl>,
    pub voter: Voter,
    pub certification: CertificationMember,
}

/// Drive a real loopback handshake and attachment on the supplied room.
/// The clocks describe the same instant. Each guest uses a unique label in 1..=159.
pub fn admit_voter(room: &mut SecureRendezvous, clocks: (u64, u64), label: u8) -> AdmittedVoter {
    let (utc_ms, now) = clocks;
    assert!((1..=159).contains(&label));
    let source = if cfg!(target_os = "linux") {
        // Separate loopback sources exercise the room-wide burst without
        // intentionally exhausting one source's admission credit.
        let mut octets = Ipv4Addr::LOCALHOST.octets();
        octets[3] = label;
        Ipv4Addr::from(octets)
    } else {
        Ipv4Addr::LOCALHOST
    };
    let socket = UdpSocket::bind((source, 0)).unwrap();
    socket
        .set_read_timeout(Some(std::time::Duration::from_secs(1)))
        .unwrap();
    let std::net::SocketAddr::V4(peer) = socket.local_addr().unwrap() else {
        unreachable!()
    };
    let route = room.bound();
    let window = EpochWindow::at(utc_ms / 1_000);
    let mut guest = Guest::new(route, &room.current, now, &mut entropy(label + 64)).unwrap();
    let mut wire = [0; 256];
    for _ in 0..2 {
        let sent = *guest.outbound(now).unwrap();
        room.incoming(peer, &sent, window, now, &mut entropy(label))
            .unwrap();
        let len = socket.recv(&mut wire).unwrap();
        guest
            .receive(
                route,
                &wire[..len],
                &room.current,
                now,
                &mut entropy(label + 64),
            )
            .unwrap();
    }
    let proof = *guest.outbound(now).unwrap();
    guest.note_sent();
    room.incoming(peer, &proof, window, now, &mut entropy(label))
        .unwrap();
    for flight in 0..2 {
        let len = socket.recv(&mut wire).unwrap_or_else(|error| {
            panic!("guest fixture label {label}, time {now}, confirm flight {flight}: {error}")
        });
        guest
            .receive(
                route,
                &wire[..len],
                &room.current,
                now,
                &mut entropy(label + 64),
            )
            .unwrap();
    }
    let mut admitted = guest.take_admitted().unwrap();
    let attach = room.next_attachment().unwrap();
    let challenge = [7; 16];
    let fields = b"cohort fixture attach";
    let proof = admitted.attach_proof(&challenge, fields).unwrap();
    assert!(room.verify_attach(attach.seat, peer, now, &challenge, fields, &proof));
    assert!(room.attached(attach.seat, now));
    let member = admitted.take_member_control().unwrap();
    let grant = member.grant();
    let voter = Voter::new(grant.room, grant.member, &mut entropy(label + 96)).unwrap();
    let host = room.take_seat_control(attach.seat, now).unwrap();
    AdmittedVoter {
        _socket: socket,
        seat: attach.seat,
        host,
        member,
        voter,
        certification: Default::default(),
    }
}

/// Seal and open the committed roster, address map and voter-key controls.
pub fn sync_live_cohort(
    room: &SecureRendezvous,
    chair: &Voter,
    guests: &mut [&mut AdmittedVoter],
) -> AuthorityRoster {
    let mut keys = vec![chair.identity()];
    keys.extend(guests.iter().map(|guest| guest.voter.identity()));
    keys.sort_by_key(|key| key.member);
    let generation = room.roster_generation().unwrap();
    let room_id = room.host.as_ref().unwrap().room_id();
    if guests.is_empty() {
        return AuthorityRoster::new(room_id, generation.max(1), &keys).unwrap();
    }
    let mut members = [[0; 16]; 8];
    let mut addresses = [Ipv4Addr::UNSPECIFIED; 8];
    for (index, ((member, ip), key)) in members
        .iter_mut()
        .zip(&mut addresses)
        .zip(&keys)
        .enumerate()
    {
        *member = key.member;
        *ip = Ipv4Addr::new(10, 0, 0, index as u8 + 1);
    }
    let roster = Roster::new(generation, chair.identity().member, members).unwrap();
    let map = RosterAddresses {
        generation,
        addresses,
    };
    let mut wire = [0; 544];
    for guest in guests {
        let len = guest.host.seal_roster(roster, &mut wire).unwrap();
        assert_eq!(guest.member.open_roster(&wire[..len]), Some(roster));
        let len = guest.host.seal_addresses(map, &mut wire).unwrap();
        assert_eq!(guest.member.open_addresses(&wire[..len]), Some(map));
        if let Some(len) = guest.member.seal_voter_key(&guest.voter, &mut wire) {
            assert!(guest.host.open_voter_key(&wire[..len]) == Some(guest.voter.identity()));
        }
    }
    AuthorityRoster::new(room_id, generation, &keys).unwrap()
}

#[derive(Default)]
pub struct CertificationReceipt {
    pub frames: usize,
    pub bytes: usize,
    pub peak_frame: usize,
}

impl CertificationReceipt {
    pub(super) fn count(&mut self, frame: &[u8]) {
        self.frames += 1;
        self.bytes += frame.len();
        self.peak_frame = self.peak_frame.max(frame.len());
    }
}

/// Run the real reliable certification exchange, including one refused queue
/// submission and replay checks. An optional departed member can vote only
/// for the old electorate on its retained control.
pub fn exchange_certification(
    room: &mut SecureRendezvous,
    chair: &mut Voter,
    guests: &mut [&mut AdmittedVoter],
    mut leaving: Option<(&mut AdmittedVoter, DepartureVote)>,
    now: u64,
) -> CertificationReceipt {
    let mut receipt = CertificationReceipt::default();
    if room.current_certification().is_some() {
        return receipt;
    }
    let mut blocked = false;
    for step in 0..12 {
        if room.current_certification().is_some() {
            assert!(receipt.frames == 0 || blocked);
            return receipt;
        }
        room.poll_certification(chair, now + step);
        for (guest, mut departure) in guests
            .iter_mut()
            .map(|g| (&mut **g, None))
            .chain(leaving.iter_mut().map(|(g, d)| (&mut **g, Some(d))))
        {
            let mut wire = [0; 544];
            let mut plain = [0; 504];
            let mut scratch = [0; 504];
            let mut accepted = 0;
            let sent = room.send_certification(
                &mut guest.host,
                departure.as_deref_mut(),
                now + step,
                &mut wire,
                &mut plain,
                &mut scratch,
                |frame| {
                    if !blocked {
                        blocked = true;
                        return false;
                    }
                    receipt.count(frame);
                    accepted = frame.len();
                    true
                },
            );
            if sent {
                // Planned authority and proactive certification share the
                // channel but trying the other parser cannot spend sequence.
                assert!(
                    guest
                        .member
                        .open_authority_message(&wire[..accepted], &mut scratch)
                        .is_none()
                );
                assert!(guest.member.receive_certification(
                    &mut guest.certification,
                    &mut guest.voter,
                    departure.is_some(),
                    now + step,
                    &wire[..accepted],
                    &mut scratch,
                ));
                assert!(!guest.member.receive_certification(
                    &mut guest.certification,
                    &mut guest.voter,
                    departure.is_some(),
                    now + step,
                    &wire[..accepted],
                    &mut scratch,
                ));
            }
            let sent = guest.member.send_certification(
                &mut guest.certification,
                &mut wire,
                &mut plain,
                &mut scratch,
                |frame| {
                    receipt.count(frame);
                    accepted = frame.len();
                    true
                },
            );
            if sent {
                assert!(
                    guest
                        .host
                        .open_authority_message(&wire[..accepted], &mut scratch)
                        .is_none()
                );
                // A late response from a non-quorum voter can arrive
                // after the chair already installed the exact certificate.
                // The required votes and installs are checked by convergence
                // to the expected roster, while no response may replay.
                room.receive_certification(
                    &mut guest.host,
                    departure.as_deref(),
                    now + step,
                    &wire[..accepted],
                    &mut scratch,
                );
                assert!(!room.receive_certification(
                    &mut guest.host,
                    departure.as_deref(),
                    now + step,
                    &wire[..accepted],
                    &mut scratch,
                ));
            }
        }
    }
    panic!("cohort did not converge after all reliable controls were serviced")
}
