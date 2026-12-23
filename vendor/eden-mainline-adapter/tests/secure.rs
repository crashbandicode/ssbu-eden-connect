use eden_mainline_adapter::secure::{Availability, EpochSecret, Guest, Host, RoomCode, Workspace};
use std::{
    io,
    net::{Ipv4Addr, SocketAddrV4},
};

fn deterministic() -> impl FnMut(&mut [u8]) -> io::Result<()> {
    let mut seed = 0u8;
    move |bytes| {
        seed = seed.wrapping_add(1);
        for (offset, byte) in bytes.iter_mut().enumerate() {
            *byte = seed.wrapping_add(offset as u8);
        }
        Ok(())
    }
}

fn keys(workspace: &mut Workspace, digit: u8, epoch: u64) -> EpochSecret {
    workspace
        .derive(&RoomCode::parse([digit; 8]).unwrap(), epoch)
        .unwrap()
}

fn addr(label: u16) -> SocketAddrV4 {
    SocketAddrV4::new(Ipv4Addr::LOCALHOST, label)
}

#[test]
fn both_confirmations_required() {
    let mut crypto = deterministic();
    let key = keys(&mut Workspace::allocate().unwrap(), b'2', 24);
    let mut host = Host::new(0, &mut crypto).unwrap();
    let mut guest = Guest::new(addr(1), &key, 0, &mut crypto).unwrap();
    let hello = *guest.outbound(0).unwrap();
    let challenge = host
        .receive(addr(2), &hello, &key, 0, &mut crypto)
        .unwrap()
        .unwrap();
    assert!(host
        .receive(addr(2), &hello, &key, 0, &mut crypto)
        .unwrap()
        .is_some());
    guest
        .receive(addr(1), &challenge, &key, 0, &mut crypto)
        .unwrap();
    let share = *guest.outbound(0).unwrap();
    // A cookie for a different endpoint earns no access to PAKE work.
    assert!(host
        .receive(addr(3), &share, &key, 0, &mut crypto)
        .unwrap()
        .is_none());
    let reply = host
        .receive(addr(2), &share, &key, 0, &mut crypto)
        .unwrap()
        .unwrap();
    assert_eq!(
        host.receive(addr(2), &share, &key, 1, &mut crypto).unwrap(),
        Some(reply)
    );
    guest
        .receive(addr(1), &reply, &key, 1, &mut crypto)
        .unwrap();
    assert!(guest.take_admitted().is_none());
    assert_eq!(host.tick(1), Availability::Open);
    assert!(host.confirm_sent(addr(2), &reply, 1).is_none());

    let confirmation = *guest.outbound(1).unwrap();
    let closing = host
        .receive(addr(2), &confirmation, &key, 2, &mut crypto)
        .unwrap()
        .unwrap();
    guest
        .receive(addr(1), &closing, &key, 2, &mut crypto)
        .unwrap();
    assert!(guest.take_admitted().is_none());
    guest.note_sent();
    assert!(host.confirm_sent(addr(3), &closing, 2).is_none());
    let (host_key, mut repair) = host.confirm_sent(addr(2), &closing, 2).unwrap();
    assert!(host.confirm_sent(addr(2), &closing, 2).is_none());
    // Drop the first final response. The exact original request repairs it.
    assert!(repair.reply(addr(3), &confirmation, 3).is_none());
    let retransmit = *repair.reply(addr(2), &confirmation, 3).unwrap();
    guest
        .receive(addr(1), &retransmit, &key, 3, &mut crypto)
        .unwrap();
    let guest_key = guest.take_admitted().unwrap();
    assert!(*host_key.session_key() == *guest_key.session_key());
    assert!(guest.take_admitted().is_none());
    assert!(repair.reply(addr(2), &confirmation, 5_002).is_none());
    assert_eq!(host.tick(3), Availability::Full);
}

#[test]
fn wrong_code_context_and_replay_fail() {
    let mut crypto = deterministic();
    let mut arena = Workspace::allocate().unwrap();
    let host_keys = keys(&mut arena, b'3', 99);
    let wrong_keys = keys(&mut arena, b'4', 99);
    let next_keys = keys(&mut arena, b'3', 100);
    let mut host = Host::new(0, &mut crypto).unwrap();
    let mut guest = Guest::new(addr(1), &host_keys, 0, &mut crypto).unwrap();
    let hello = *guest.outbound(0).unwrap();
    assert!(host
        .receive(addr(2), &hello, &next_keys, 0, &mut crypto)
        .unwrap()
        .is_none());
    let response = host
        .receive(addr(2), &hello, &host_keys, 0, &mut crypto)
        .unwrap()
        .unwrap();
    let mut modified = response;
    modified[30] ^= 1;
    guest
        .receive(addr(1), &modified, &host_keys, 0, &mut crypto)
        .unwrap();
    let foreign_share = *guest.outbound(0).unwrap();
    assert!(host
        .receive(addr(2), &foreign_share, &host_keys, 0, &mut crypto)
        .unwrap()
        .is_none());
    let mut guest = Guest::new(addr(1), &wrong_keys, 10, &mut crypto).unwrap();
    let foreign_hello = *guest.outbound(10).unwrap();
    assert!(host
        .receive(addr(2), &foreign_hello, &host_keys, 10, &mut crypto)
        .unwrap()
        .is_none());
    // A matching routing tag still does not authenticate the peer.
    const ROOM_TAG: std::ops::Range<usize> = 71..87;
    let mut restarted = foreign_hello;
    restarted[ROOM_TAG].copy_from_slice(&hello[ROOM_TAG]);
    let mut challenge = host
        .receive(addr(2), &restarted, &host_keys, 10, &mut crypto)
        .unwrap()
        .unwrap();
    challenge[ROOM_TAG].copy_from_slice(&foreign_hello[ROOM_TAG]);
    guest
        .receive(addr(1), &challenge, &wrong_keys, 10, &mut crypto)
        .unwrap();
    let share = *guest.outbound(10).unwrap();
    let reply = host
        .receive(addr(2), &share, &host_keys, 10, &mut crypto)
        .unwrap()
        .unwrap();
    guest
        .receive(addr(1), &reply, &wrong_keys, 10, &mut crypto)
        .unwrap();
    let confirmation = *guest.outbound(10).unwrap();
    assert!(host
        .receive(addr(2), &confirmation, &host_keys, 10, &mut crypto)
        .is_err());
    assert!(host
        .receive(addr(2), &share, &host_keys, 10, &mut crypto)
        .unwrap()
        .is_none());
    assert!(guest.take_admitted().is_none());
    assert_eq!(host.tick(10), Availability::Open);
}

#[test]
fn stale_endpoints_cannot_admit() {
    let mut crypto = deterministic();
    let key = keys(&mut Workspace::allocate().unwrap(), b'5', 24);
    let mut host = Host::new(0, &mut crypto).unwrap();
    let mut guest = Guest::new(addr(1), &key, 0, &mut crypto).unwrap();
    let hello = *guest.outbound(0).unwrap();
    let challenge = host
        .receive(addr(2), &hello, &key, 0, &mut crypto)
        .unwrap()
        .unwrap();
    guest
        .receive(addr(1), &challenge, &key, 0, &mut crypto)
        .unwrap();
    let share = *guest.outbound(0).unwrap();
    let reply = host
        .receive(addr(2), &share, &key, 0, &mut crypto)
        .unwrap()
        .unwrap();
    guest
        .receive(addr(1), &reply, &key, 0, &mut crypto)
        .unwrap();
    let confirmation = *guest.outbound(0).unwrap();
    host.mark_full(1);
    assert!(host
        .receive(addr(2), &confirmation, &key, 1, &mut crypto)
        .unwrap()
        .is_none());
    assert!(host
        .receive(addr(3), &hello, &key, 1, &mut crypto)
        .unwrap()
        .is_none());

    let mut expired = Host::new(0, &mut crypto).unwrap();
    assert_eq!(expired.tick(600_000), Availability::Expired);
    assert!(expired
        .receive(addr(2), &hello, &key, 600_000, &mut crypto)
        .unwrap()
        .is_none());
}
