//! co11 (0.3.2): a member that joined the room through a carrier (a member or a volunteer)
//! proves a direct pair with the creator on the creator's room tuple, the one in the room record
//! it searched. Never on the room connection's address: for a carried member that is the
//! carrier's tuple (R1260 A). The creator learns the member's end only from what the pair's own
//! proof authenticated, never from an unproven datagram. The existing offer, accept and
//! acknowledgement cut the pair over at the existing probe pace; a silent tuple leaves the pair on
//! the room connection, as before.

use super::secure_room::{CarriedDirect, CARRIER, RECORD_SECOND};
use super::*;

const ALL: u8 = (1 << B) | (1 << C) | (1 << D);

fn creator(room: &Room) -> Id { room.hub.creator.unwrap() }

fn guest_link(room: &Room, at: usize) -> &Link {
    let creator = creator(room);
    room.members[at].pairs.links.iter().find(|link| link.member == creator).expect("the guest holds its link to the creator")
}

fn own_link(room: &Room, at: usize) -> &Link {
    let member = room.members[at].id;
    room.hub.own.as_deref().and_then(|own| own.links.iter().find(|link| link.member == member)).expect("the creator holds its link to the guest")
}

/// Both ends of the creator pair with B send straight.
fn direct(room: &Room) -> bool {
    let (own, guest) = (own_link(room, B), guest_link(room, B));
    own.direct && !own.ended && guest.direct && !guest.ended
}

/// One room packet each way between the creator's game and B's, numbered `n`, kept in `sent`.
fn play(room: &mut Room, n: u32, sent: &mut Vec<(Vec<u8>, Vec<u8>)>) {
    let down = room.host_packet(B, format!("down {n}").as_bytes());
    let up = room.packet_to_host(B, format!("up {n}").as_bytes());
    room.host_send(&down);
    room.send(B, &up);
    sent.push((down, up));
}

/// The packets of `sent` that did not arrive exactly once.
fn not_once(room: &Room, sent: &[(Vec<u8>, Vec<u8>)]) -> Vec<String> {
    let mut wrong = Vec::new();
    for (n, (down, up)) in sent.iter().enumerate() {
        let got_down = room.members[B].got.iter().filter(|got| *got == down).count();
        let got_up = room.host_got.iter().filter(|got| *got == up).count();
        if got_down != 1 || got_up != 1 { wrong.push(format!("#{n}: down {got_down}, up {got_up}")); }
    }
    wrong
}

/// No direct datagram of anybody ever went to the carrier's tuple.
fn nothing_to_the_carrier(room: &Room) {
    assert!(!room.strays.iter().any(|(_, to)| *to == CARRIER), "a direct datagram went to the carrier's tuple: {:?}", room.strays);
}

fn step(room: &mut Room) {
    room.now += PROBE_EVERY_MS;
    room.pass();
}

/// (a) The tunneled guest's creator pair has the creator's room tuple as its one candidate,
/// never the carrier's address; the creator's end never takes the carrier's tuple either, and no
/// datagram of the pair is ever sent there.
#[test]
fn a_carried_guest_takes_the_creators_room_tuple_never_the_carriers() {
    let mut room = Room::secure_carried_direct(3, ALL, ALL, 1 << B, CarriedDirect { silent: false });
    let host = room.host_socket;
    let guest = guest_link(&room, B);
    assert_eq!(guest.candidates, [Some(host), Some(RECORD_SECOND), None, None], "the room record's creator endpoints, in record order, and nothing else");
    assert!(guest.local.is_none(), "no local hint");
    assert!(!guest.candidates.contains(&Some(CARRIER)), "never the carrier's tuple");
    assert!(guest.permits(host, false) && guest.permits(RECORD_SECOND, false), "each record endpoint may carry the pair's proof");
    for recovering in [false, true] {
        assert!(!guest.permits(CARRIER, recovering));
        assert!(!own_link(&room, B).permits(CARRIER, recovering));
    }
    for _ in 0..40 {
        step(&mut room);
        let (own, guest) = (own_link(&room, B), guest_link(&room, B));
        assert!(!own.candidates.contains(&Some(CARRIER)) && !guest.candidates.contains(&Some(CARRIER)));
        assert!(own.route != Some(CARRIER) && guest.route != Some(CARRIER));
        nothing_to_the_carrier(&room);
    }
    assert!(room.retired.is_empty() && room.ended.is_empty());
}

/// (b) The creator's tuple answers only after 10 s: until then nothing is direct; then the pair
/// proves on it, the creator's end takes B's proved tuple (never the carrier's), and both ends cut
/// over to direct. Every game packet each way, before, across and after the switch, arrives once.
#[test]
fn a_tuple_that_answers_after_ten_seconds_cuts_the_creator_pair_over() {
    let mut room = Room::secure_carried_direct(3, ALL, ALL, 1 << B, CarriedDirect { silent: true });
    let (host, b_socket) = (room.host_socket, room.members[B].socket);
    let (mut sent, mut n) = (Vec::new(), 0);
    let opens = room.now + 10_000;
    while room.now < opens {
        play(&mut room, n, &mut sent);
        n += 1;
        step(&mut room);
        let (own, guest) = (own_link(&room, B), guest_link(&room, B));
        assert!(!own.direct && !guest.direct, "nothing goes straight while the tuple is silent");
        assert!(own.candidates[0].is_none(), "the creator learned nothing from a silent tuple");
    }
    room.apart.retain(|&(from, to)| (from, to) != (b_socket, host) && (from, to) != (host, b_socket));
    let (opened, carried_before) = (room.now, room.direct);
    let mut held = 0;
    let mut proved_at = None;
    // Each change of the two ends' (direct, inbound, ended) flags after the tuple opened: whether
    // the cutover never starts, stops half-way, or flaps.
    let flags = |room: &Room| {
        let (own, guest) = (own_link(room, B), guest_link(room, B));
        [own.direct, own.inbound, own.ended, guest.direct, guest.inbound, guest.ended]
    };
    let mut changes = vec![(0, flags(&room))];
    // Game pace from here: one packet each way every 100 ms, a worker pass between, as the
    // never-direct rows do. Half-second passes with game data in flight leave each straight
    // frame unacknowledged past two ACK waits (250 ms each), which falls a direct pair back on
    // every pass (the 409f1cf gate's flapping); a real worker passes every few ms.
    for _ in 0..1_200 {
        play(&mut room, n, &mut sent);
        n += 1;
        room.now += 100;
        room.pass();
        if proved_at.is_none() && own_link(&room, B).route.is_some() && guest_link(&room, B).route.is_some() { proved_at = Some(room.now - opened); }
        let now = flags(&room);
        if changes.last().is_none_or(|(_, last)| *last != now) { changes.push((room.now - opened, now)); }
        held = if direct(&room) { held + 1 } else { 0 };
        // Two seconds straight at both ends: no fallback after the cutover.
        if held >= 20 { break; }
    }
    let shown = changes.len().saturating_sub(16);
    let changes = format!("{} flag changes [own direct, inbound, ended, guest direct, inbound, ended], last ones: {:?}", changes.len(), &changes[shown..]);
    // Where it stopped, if it did: B's recovery sends and the direct datagrams carried since the
    // tuple opened, the proof (both routes), then the cutover.
    let (own, guest) = (own_link(&room, B), guest_link(&room, B));
    let state = format!(
        "B recovery sends {}, direct datagrams carried {}, proved after {proved_at:?} ms; own direct {} inbound {} ended {} route {:?} candidates {:?}; guest direct {} inbound {} ended {} route {:?}",
        room.recoveries.iter().filter(|(when, who)| *who == B && *when >= opened).count(), room.direct - carried_before,
        own.direct, own.inbound, own.ended, own.route, own.candidates, guest.direct, guest.inbound, guest.ended, guest.route);
    assert!(proved_at.is_some(), "the pair proved on the creator's tuple: {state}");
    assert!(held >= 20, "the proved pair cut over to direct at both ends and stayed: {state}; {changes}");
    let (own, guest) = (own_link(&room, B), guest_link(&room, B));
    assert_eq!(own.candidates[0], Some(b_socket), "the creator's end is B's proved tuple");
    assert_eq!(own.route, Some(b_socket));
    assert_eq!(guest.route, Some(host));
    // R5: the completed cutover is the product's trigger for the room connection's proof of the
    // creator's room tuple, handed over once (never the carrier's tuple). The proof itself, the
    // room connection's move and the helper's tunnel carrying 0 B afterwards run on the core's
    // carried-join fixture: tunnel.rs `r5_the_creator_pairs_cutover_moves_the_room_connection_off_the_tunnel`.
    assert_eq!(room.members[B].pairs.take_creator_direct(), Some(host), "the cutover hands the creator's room tuple to the room connection");
    assert_eq!(room.members[B].pairs.take_creator_direct(), None, "once per cutover");
    // §12: what B's resume would use: its room and roster generation, and member lanes that are
    // never the creator's tuple nor the carrier's.
    assert_eq!(room.members[B].pairs.seat_context().map(|(_, _, generation, _)| generation), Some(room.generation));
    assert!(room.members[B].pairs.resume_members().iter().all(|tuple| *tuple != host && *tuple != CARRIER));
    let wrong = not_once(&room, &sent);
    assert!(wrong.is_empty(), "game packets lost or doubled at the switch: {wrong:?}");
    nothing_to_the_carrier(&room);
    assert!(room.retired.is_empty() && room.ended.is_empty());
}

/// (c) The creator's tuple stays silent: nothing changes. The pair never goes straight, the
/// creator learns no address, both ends are on the room connection after the first proof's
/// lifetime as before this change, and every game packet arrives once on it.
#[test]
fn a_silent_tuple_leaves_the_creator_pair_on_the_room_connection() {
    let mut room = Room::secure_carried_direct(3, ALL, ALL, 1 << B, CarriedDirect { silent: true });
    let host = room.host_socket;
    let mut sent = Vec::new();
    for n in 0..80 {
        play(&mut room, n, &mut sent);
        step(&mut room);
        let (own, guest) = (own_link(&room, B), guest_link(&room, B));
        assert!(!own.direct && !guest.direct, "nothing goes straight");
        assert_eq!(own.candidates, [None; PAIR_CANDIDATES_MAX], "the creator learned nothing");
        assert_eq!(guest.candidates[0], Some(host));
    }
    let (own, guest) = (own_link(&room, B), guest_link(&room, B));
    assert!(own.on_host() && guest.on_host(), "the pair stays on the room connection");
    let wrong = not_once(&room, &sent);
    assert!(wrong.is_empty(), "game packets lost or doubled: {wrong:?}");
    nothing_to_the_carrier(&room);
    assert!(room.retired.is_empty() && room.ended.is_empty());
}

/// (d) An unproven datagram teaches the creator nothing. A stranger's forged route probe, recovery
/// probe or check naming B's pair reaches the creator's link and is neither answered nor taken as
/// B's end, in the first proof's lifetime and after the fallback (recovery armed). A datagram of
/// no probe kind never reaches the pair inbox at all.
#[test]
fn an_unproven_probe_teaches_the_creator_no_address() {
    let mut room = Room::secure_carried_direct(3, ALL, ALL, 1 << B, CarriedDirect { silent: true });
    let stranger = SocketAddrV4::new(Ipv4Addr::new(203, 0, 113, 66), 6_066);
    let pair = own_link(&room, B).session.identity().pair;
    let forged = |kind: u8| {
        let mut forged = [0x5a; PROBE_LEN];
        forged[..4].copy_from_slice(b"EDMP");
        forged[4] = kind;
        // Every probe kind names its pair here (`Inbox::offer`).
        forged[24..40].copy_from_slice(&pair);
        forged
    };
    let inbox = room.hub.own_inbox().expect("the creator reads its links' datagrams");
    assert!(!inbox.offer(stranger, &forged(4)), "a datagram of no probe kind is refused at the gate");
    for fallen in [false, true] {
        if fallen {
            for _ in 0..30 { step(&mut room); }
            assert!(own_link(&room, B).on_host(), "past the first proof's lifetime the creator's end fell back");
        }
        for kind in 1..=3u8 {
            let inbox = room.hub.own_inbox().expect("the creator reads its links' datagrams");
            assert!(inbox.offer(stranger, &forged(kind)), "a probe kind naming a held pair is the creator's to judge");
            let (now, mut sent) = (room.now, Vec::new());
            assert!(room.hub.own_direct(now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true }).is_none());
            room.hub.own_recover(now, &mut noise, &mut |path, frame| { sent.push(wire_of(path, frame)); true });
            assert!(!sent.iter().any(|wire| matches!(wire, Wire::Direct(to, _) if *to == stranger)), "nothing answers an unproven probe (kind {kind}, fallen {fallen})");
            let own = own_link(&room, B);
            assert_eq!(own.candidates, [None; PAIR_CANDIDATES_MAX], "an unproven datagram is no candidate");
            assert!(own.route.is_none());
        }
    }
}
