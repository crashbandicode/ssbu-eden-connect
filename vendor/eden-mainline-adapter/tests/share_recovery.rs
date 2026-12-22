use eden_mainline_adapter::secure::{Availability, Guest, Host, RoomCode, Workspace};
use std::net::{Ipv4Addr, SocketAddrV4};

#[test]
fn duplicate_share_budget_does_not_spend_confirmation_or_reopen_room() {
    // Test-only deterministic fixture. No sockets, external input or secret logging.
    let mut n = 0u8;
    let mut entropy = |out: &mut [u8]| -> std::io::Result<()> {
        n = n.checked_add(1).unwrap();
        out.fill(n);
        Ok(())
    };
    let code = RoomCode::generate(&mut entropy).unwrap();
    let keys = Workspace::allocate().unwrap().derive(&code, 1).unwrap();
    let host_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, u16::MAX);
    let guest_addr = SocketAddrV4::new(Ipv4Addr::LOCALHOST, u16::MAX - 1);
    let mut host = Host::new(0, &mut entropy).unwrap();
    let mut guest = Guest::new(host_addr, keys.epoch(), 0, &mut entropy).unwrap();
    let hello = *guest.outbound(0).unwrap();
    let challenge = host
        .receive(guest_addr, &hello, &keys, 1, &mut entropy)
        .unwrap()
        .unwrap();
    guest
        .receive(host_addr, &challenge, &keys, 2, &mut entropy)
        .unwrap();
    let share = *guest.outbound(2).unwrap();
    let answer = host
        .receive(guest_addr, &share, &keys, 3, &mut entropy)
        .unwrap()
        .unwrap();
    let mut corrupt = share;
    corrupt[100] ^= 1;
    assert!(host
        .receive(guest_addr, &corrupt, &keys, 4, &mut entropy)
        .unwrap()
        .is_none());
    for t in 4..9 {
        assert!(
            host.receive(guest_addr, &share, &keys, t, &mut entropy)
                .unwrap()
                == Some(answer)
        );
    }
    assert!(host
        .receive(guest_addr, &share, &keys, 9, &mut entropy)
        .unwrap()
        .is_none());
    assert_eq!(host.tick(10), Availability::Open);
    guest
        .receive(host_addr, &answer, &keys, 11, &mut entropy)
        .unwrap();
    assert!(guest.take_admitted().is_none());
    let request = *guest.outbound(11).unwrap();
    guest.note_sent();
    let reply = host
        .receive(guest_addr, &request, &keys, 12, &mut entropy)
        .unwrap()
        .unwrap();
    assert_eq!(host.tick(13), Availability::Full);
    assert!(host.confirm_sent(host_addr, &reply, 14).is_none());
    let (h, mut cache) = host.confirm_sent(guest_addr, &reply, 15).unwrap();
    assert!(host.confirm_sent(guest_addr, &reply, 16).is_none());
    assert!(host
        .receive(guest_addr, &hello, &keys, 17, &mut entropy)
        .unwrap()
        .is_none());
    // Lose the final datagram, then recover via the transferred responder.
    let retry = *guest.outbound(161).unwrap();
    assert!(cache.reply(host_addr, &retry, 162).is_none());
    let recovered = *cache.reply(guest_addr, &retry, 163).unwrap();
    assert!(recovered == reply);
    guest
        .receive(host_addr, &recovered, &keys, 164, &mut entropy)
        .unwrap();
    let g = guest.take_admitted().unwrap();
    assert!(h.session_key() == g.session_key());
    assert!(guest.take_admitted().is_none());
    assert!(cache.reply(guest_addr, &retry, 5012).is_none());
}
