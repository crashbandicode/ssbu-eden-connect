//! Plan step S5 host tests: the participant relay forwarder on real rooms (real host, member
//! controls, pair sessions and core grants), and the test-only direct block.
//!
//! The relay is guest 0; the endpoints are guests 1 and 2, whose pair the host introduced
//! under the current roster (a grant binds the pair's roster generation). The endpoints'
//! side is the core's `EndpointPath`, driven here as step S4 will drive it in the product.

use super::*;
use eden_mainline_adapter::secure::relay::{AllocationPool, Consent, EndpointPath, FrameClass, RouteOption, MAX_FRAME, MAX_INNER};
use crate::p2p::participant::forward::PER_PASS;

const RELAY: usize = 0;
const ENDS: [usize; 2] = [1, 2];

fn random(out: &mut [u8]) -> io::Result<()> {
    out.fill(19);
    Ok(())
}

/// The host's channel to the member at `at`.
fn seat(room: &mut Room, at: usize) -> &mut MemberControl {
    let id = room.members[at].id;
    &mut room.hub.seats.iter_mut().find(|seat| seat.member == id).unwrap().control
}

/// Two distinct links of one guest, to `first` and `second`.
fn two(links: &mut [Link], first: Id, second: Id) -> (&mut Link, &mut Link) {
    let (i, j) = (links.iter().position(|l| l.member == first).unwrap(), links.iter().position(|l| l.member == second).unwrap());
    let (low, high) = links.split_at_mut(i.max(j));
    let (lower, higher) = (&mut low[i.min(j)], &mut high[0]);
    if i < j { (lower, higher) } else { (higher, lower) }
}

/// A data frame as the pair seals it: the core checks only its class prefix at the relay.
fn inner(len: usize, fill: u8) -> Vec<u8> {
    let mut frame = vec![fill; len];
    frame[..6].copy_from_slice(b"EDMT\x02\x01");
    frame
}

struct Relayed {
    room: Room,
    roster: Roster,
    /// Each guest's consent snapshot, by guest index.
    consent: [Consent; 3],
    /// The endpoints' paths, in `ENDS` order.
    paths: [EndpointPath; 2],
}

impl Relayed {
    /// Guest 0's setting On, the host's pool grants 1–2 through it, and both endpoints prove the
    /// path through it.
    fn new() -> Self {
        let mut room = Room::of(3);
        room.settle();
        assert_eq!(room.links(), [(2, 2); 3]);
        let roster = room.members[RELAY].pairs.roster.unwrap();
        let grant = room.members[RELAY].pairs.control.grant();
        let mut pool = AllocationPool::new(roster, grant.room, grant.coordinator_generation, 4).unwrap();
        let mut wire = [0; 1024];
        // The relay's intent (EDMI 12) and every guest's consent snapshot (EDMI 13).
        let n = room.members[RELAY].pairs.control.seal_relay_intent(true, &mut wire).unwrap();
        let intent = seat(&mut room, RELAY).open_relay_intent(&wire[..n]).unwrap();
        assert_eq!(pool.record_intent(intent), Some(true));
        let consent = [0, 1, 2].map(|at| {
            let n = seat(&mut room, at).seal_relay_consent(pool.consent(), &mut wire).unwrap();
            room.members[at].pairs.control.open_relay_consent(&wire[..n]).unwrap()
        });
        let ends = ENDS.map(|at| room.members[at].id);
        let options = [RouteOption { relay: room.members[RELAY].id, leg_rtt_ms: [8, 9], spare_bytes_per_second: 16_000 }];
        let slot = pool.allocate(ends, &options, &mut random).unwrap();
        // The relay member's setting is On and it holds the room's consent.
        let mut party = Participant::new();
        party.set_relay(room.members[RELAY].id, true);
        party.consented(consent[RELAY]);
        room.members[RELAY].pairs.participant = Some(party);
        let now = room.now;
        let paths = [0, 1].map(|end| {
            let (at, other) = (ENDS[end], room.members[ENDS[1 - end]].id);
            let n = pool.seal_grant(slot, seat(&mut room, at), &mut wire).unwrap();
            let Pairs { control, links, .. } = &mut room.members[at].pairs;
            let link = links.iter_mut().find(|link| link.member == other).unwrap();
            link.session.open_relay_grant(control, consent[at], &wire[..n], now, &mut random).unwrap()
        });
        // The relay takes its grant as any host control frame (EDMI 14).
        let n = pool.seal_grant(slot, seat(&mut room, RELAY), &mut wire).unwrap();
        let member = &mut room.members[RELAY];
        assert_eq!(member.pairs.relaying(), 0);
        member.pairs.control(&wire[..n], member.room, now, &mut noise, &mut |_, _| true).unwrap();
        assert_eq!(member.pairs.relaying(), 2, "The guest carries both endpoints");
        let mut relayed = Self { room, roster, consent, paths };
        relayed.prove();
        relayed
    }

    fn socket(&self, at: usize) -> SocketAddrV4 { self.room.members[at].socket }

    /// Both endpoints prove the path through the relay (class Proof, four flights).
    fn prove(&mut self) {
        let now = self.room.now;
        let mut out = [0; MAX_FRAME];
        let relay = self.socket(RELAY);
        let consent = self.consent[ENDS[0]];
        let (to, mut size) = self.paths[0].prove((&self.roster, consent), leg_of(&mut self.room, ENDS[0]), now, &mut out).unwrap();
        assert_eq!(to, relay);
        for step in 0..4 {
            let (from, to) = if step % 2 == 0 { (0, 1) } else { (1, 0) };
            let sent = self.through(ENDS[from], &out[..size]);
            assert_eq!(sent.len(), 1);
            assert_eq!(sent[0].0, self.socket(ENDS[to]));
            let consent = self.consent[ENDS[to]];
            let leg = leg_of(&mut self.room, ENDS[to]);
            let reply = self.paths[to].open_proof((&self.roster, consent), leg, (relay, &sent[0].1), now + step, &mut out).unwrap();
            if step < 3 { size = reply.unwrap(); } else { assert!(reply.is_none()); }
        }
        assert!(self.paths[0].proved() && self.paths[1].proved());
    }

    /// What endpoint `end` sends the relay for `frame` of `class`.
    fn wrap(&mut self, end: usize, class: FrameClass, frame: &[u8]) -> Vec<u8> {
        let (at, other, relay) = (ENDS[end], self.room.members[ENDS[1 - end]].id, self.room.members[RELAY].id);
        let consent = self.consent[at];
        let (pair, leg) = two(&mut self.room.members[at].pairs.links, other, relay);
        let mut out = vec![0; MAX_FRAME];
        let (_, n) = self.paths[end].wrap_frame(&pair.session, (&self.roster, consent), leg.session.relay_leg().unwrap(), class, frame, &mut out).unwrap();
        out.truncate(n);
        out
    }

    /// What endpoint `end` opens of `wire` from the relay: its class and inner frame.
    fn open(&mut self, end: usize, wire: &[u8]) -> Option<(FrameClass, Vec<u8>)> {
        let (at, other, relay, source) = (ENDS[end], self.room.members[ENDS[1 - end]].id, self.room.members[RELAY].id, self.socket(RELAY));
        let consent = self.consent[at];
        let (pair, leg) = two(&mut self.room.members[at].pairs.links, other, relay);
        let mut out = vec![0; MAX_INNER];
        let (class, n) = self.paths[end].open_frame(&pair.session, (&self.roster, consent), leg.session.relay_leg().unwrap(), source, wire, &mut out)?;
        Some((class, out[..n].to_vec()))
    }

    /// The relay reads `wire` from guest `from` on its pass; nothing is sent from that path.
    fn offer(&mut self, from: usize, wire: &[u8]) {
        let (socket, now) = (self.socket(from), self.room.now);
        let relay = &mut self.room.members[RELAY].pairs;
        assert!(relay.inbox().offer(socket, wire));
        let mut early = 0;
        assert!(relay.direct(now, &mut noise, &mut |_, _| { early += 1; true }).is_none());
        assert_eq!(early, 0, "nothing is sent while the pass reads");
        // Model the post-gameplay admission phase separately from dispatch.
        relay.read_transit(0, &mut |_, _| false);
    }

    /// The relay's turn: the relay datagrams it sent (anything else fails the test).
    fn turn(&mut self) -> Vec<(SocketAddrV4, Vec<u8>)> {
        let now = self.room.now;
        let mut sent = Vec::new();
        self.room.members[RELAY].pairs.forward_transit(now, &mut |path, frame| match path {
            Path::Via(to) => { sent.push((to, frame.to_vec())); true }
            _ => panic!("the forwarder sends relay datagrams only"),
        });
        sent
    }

    fn through(&mut self, from: usize, wire: &[u8]) -> Vec<(SocketAddrV4, Vec<u8>)> {
        self.offer(from, wire);
        self.turn()
    }

    fn dropped(&self) -> u32 { self.room.members[RELAY].pairs.relay_dropped() }
}

/// Guest `at`'s live leg to the relay.
fn leg_of(room: &mut Room, at: usize) -> eden_mainline_adapter::secure::relay::DirectLeg<'_> {
    let relay = room.members[RELAY].id;
    room.members[at].pairs.links.iter_mut().find(|link| link.member == relay).unwrap().session.relay_leg().unwrap()
}

#[test]
fn a_consenting_member_forwards_both_ways_and_the_inner_frame_arrives_unchanged() {
    let mut relayed = Relayed::new();
    for (from, to, fill) in [(0, 1, 0x41), (1, 0, 0x42), (0, 1, 0x43)] {
        let frame = inner(900, fill);
        let wire = relayed.wrap(from, FrameClass::Data, &frame);
        let sent = relayed.through(ENDS[from], &wire);
        assert_eq!(sent.len(), 1);
        assert_eq!(sent[0].0, relayed.socket(ENDS[to]), "to the other endpoint");
        assert_ne!(sent[0].1, wire, "a new outer hop");
        assert_eq!(relayed.open(to, &sent[0].1), Some((FrameClass::Data, frame)), "the inner frame untouched");
    }
    // Control frames are forwarded too (one entry stays free for them).
    let control = b"EDMI\x01 sealed member control".to_vec();
    let wire = relayed.wrap(1, FrameClass::Control, &control);
    let sent = relayed.through(ENDS[1], &wire);
    assert_eq!(relayed.open(0, &sent[0].1), Some((FrameClass::Control, control)));
    assert_eq!(relayed.dropped(), 0);
}

#[test]
fn a_foreign_replayed_or_second_hop_envelope_is_dropped_and_counted() {
    let mut relayed = Relayed::new();
    let wire = relayed.wrap(0, FrameClass::Data, &inner(64, 1));
    let forwarded = relayed.through(ENDS[0], &wire);
    assert_eq!(forwarded.len(), 1);
    let before = relayed.dropped();
    // Replayed: the core's window takes each sequence once.
    assert!(relayed.through(ENDS[0], &wire).is_empty());
    assert_eq!(relayed.dropped(), before + 1);
    // Another grant's envelope from an endpoint: kept by its source, refused by the core.
    assert!(relayed.through(ENDS[0], &participant::envelope_with([9; 16], 40)).is_empty());
    assert_eq!(relayed.dropped(), before + 2);
    // A stranger's envelope never even reaches the forwarder.
    let relay = &relayed.room.members[RELAY].pairs;
    assert!(relay.inbox().offer(stranger(), &wire));
    assert_eq!(relayed.dropped(), before + 3);
    // Second hop: what the relay sent (hop 0) offered back to it from the endpoint is not
    // forwarded again.
    assert!(relayed.through(ENDS[1], &forwarded[0].1).is_empty());
    assert_eq!(relayed.dropped(), before + 4);
    // Nested: an envelope inside an envelope is not even carriable.
    assert!(!participant::carriable(&wire));
    assert_eq!(relayed.room.members[RELAY].pairs.relaying(), 2, "the grant itself holds");
}

#[test]
fn the_byte_window_and_queue_hold_and_the_relays_own_packets_are_not_delayed() {
    let mut relayed = Relayed::new();
    // Read without turns: at most 3 data frames wait in one direction (a fourth place is
    // kept for control); the rest are dropped and counted.
    let before = relayed.dropped();
    for n in 0..6 {
        let wire = relayed.wrap(0, FrameClass::Data, &inner(1_000, n));
        relayed.offer(ENDS[0], &wire);
    }
    assert_eq!(relayed.dropped(), before + 3);
    // The relay's own packet to an endpoint goes out on its own call, straight, while the
    // queue is full: forwarding never runs on that path.
    let (now, packet) = (relayed.room.now, relayed.room.packet(RELAY, ENDS[1], b"the relay's own play"));
    let mut own = Vec::new();
    let routed = relayed.room.members[RELAY].pairs.route(&packet, now, &mut |path, frame| { own.push((matches!(path, Path::Direct(_)), frame.len())); true });
    assert_eq!(routed, Some(true));
    assert_eq!(own.len(), 1);
    assert!(own[0].0, "the Direct arm");
    // A turn sends at most PER_PASS.
    assert_eq!(relayed.turn().len(), PER_PASS);
    // At one instant the byte window (16 KiB, plus 28 B per datagram) runs out.
    let mut bytes = 0;
    let mut sent = 0;
    for n in 0..40 {
        for out in relayed.turn() {
            bytes += out.1.len() + 28;
            sent += 1;
        }
        let wire = relayed.wrap(0, FrameClass::Data, &inner(1_000, n));
        relayed.offer(ENDS[0], &wire);
    }
    let first = PER_PASS * (1_000 + 64 + 28);
    assert!(first + bytes <= 16 * 1024, "{} B in one window", first + bytes);
    assert!(sent < 20, "the window stopped forwarding ({sent} sent)");
    assert!(relayed.turn().is_empty(), "nothing more in this window");
    // A full window later forwarding resumes.
    relayed.room.now += 17 * 63;
    assert!(!relayed.turn().is_empty());
}

#[test]
fn a_changed_far_leg_discards_old_transit_before_the_first_spare_pass() {
    let mut relayed = Relayed::new();
    let wire = relayed.wrap(0, FrameClass::Data, &inner(64, 1));
    let source = relayed.socket(ENDS[0]);
    let inbox = relayed.room.members[RELAY].pairs.inbox();
    // Model the previous pass's watch. The source is still right. Only the
    // other endpoint has moved to the live address already proved in the room.
    inbox.relay_from([Some((relayed.paths[0].grant_nonce(), [Some(source), Some(stranger())])), None, None]);
    let before = relayed.dropped();
    assert!(inbox.offer_relay(source, &wire));
    assert!(relayed.turn().is_empty());
    assert_eq!(relayed.dropped(), before + 1);
    // Neither admission nor replay state consumed the discarded ciphertext.
    let sent = relayed.through(ENDS[0], &wire);
    assert_eq!(sent.len(), 1);
    assert_eq!(relayed.open(1, &sent[0].1), Some((FrameClass::Data, inner(64, 1))));
}

#[test]
fn a_full_transit_inbox_yields_to_the_relays_own_input() {
    let mut relayed = Relayed::new();
    let source = relayed.socket(ENDS[0]);
    // Under the grant's nonce (the inbox keeps transit only under it, Ruling 808); forged
    // all the same, so the core drops every one.
    let forged = participant::envelope_with(relayed.paths[0].grant_nonce(), 40);
    let inbox = relayed.room.members[RELAY].pairs.inbox();
    for _ in 0..HELD { assert!(inbox.offer_relay(source, &forged)); }
    let packet = relayed.room.packet(ENDS[0], RELAY, b"own input");
    let now = relayed.room.now;
    let routed = relayed.room.members[ENDS[0]].pairs.route(&packet, now, &mut |path, frame| {
        assert!(matches!(path, Path::Direct(_)));
        inbox.offer(source, frame)
    });
    assert_eq!(routed, Some(true));
    let before = relayed.dropped();
    let got = relayed.room.members[RELAY].pairs.direct(now, &mut noise, &mut |_, _| true);
    assert_eq!(got, Some(&packet[..]));
    assert_eq!(relayed.dropped(), before, "source-only traffic still deferred");
    assert!(relayed.turn().is_empty());
    assert_eq!(relayed.dropped(), before + HELD as u32 - 1);
}

#[test]
fn saturated_directions_share_the_last_control_slot_and_retry_in_order() {
    let mut relayed = Relayed::new();
    let before = relayed.dropped();
    for n in 0..3 {
        for (side, from) in ENDS.into_iter().enumerate() {
            let wire = relayed.wrap(side, FrameClass::Data, &inner(64, n));
            relayed.offer(from, &wire);
        }
    }
    let control = b"EDMI sealed member control";
    let first = relayed.wrap(0, FrameClass::Control, control);
    let second = relayed.wrap(1, FrameClass::Control, control);
    relayed.offer(ENDS[0], &first);
    assert_eq!(relayed.dropped(), before);
    relayed.offer(ENDS[1], &second);
    assert_eq!(relayed.dropped(), before + 1);
    // A busy socket cannot discard the head. The next turn serves control first.
    let now = relayed.room.now;
    let mut refused = 0;
    relayed.room.members[RELAY].pairs.forward_transit(now, &mut |_, _| {
        refused += 1;
        false
    });
    assert_eq!(refused, 1);
    let sent = relayed.turn();
    assert_eq!(sent.len(), PER_PASS);
    assert_eq!(relayed.open(1, &sent[0].1), Some((FrameClass::Control, control.to_vec())));
    assert_eq!(relayed.open(1, &sent[1].1), Some((FrameClass::Data, inner(64, 0))));
    // A full queue did not commit the rejected envelope's replay sequence.
    relayed.offer(ENDS[1], &second);
    let sent = relayed.turn();
    assert_eq!(sent.len(), PER_PASS);
    assert_eq!(relayed.open(0, &sent[0].1), Some((FrameClass::Control, control.to_vec())));
    assert_eq!(relayed.open(0, &sent[1].1), Some((FrameClass::Data, inner(64, 0))));
    assert_eq!(relayed.dropped(), before + 1);
}

#[test]
fn setting_off_stops_forwarding_at_once_even_with_envelopes_queued() {
    let mut relayed = Relayed::new();
    let wire = relayed.wrap(0, FrameClass::Data, &inner(64, 7));
    relayed.offer(ENDS[0], &wire);
    relayed.room.members[RELAY].pairs.set_relay(false);
    assert_eq!(relayed.room.members[RELAY].pairs.relaying(), 0, "the line clears at once");
    assert!(relayed.turn().is_empty(), "the queued envelope went with the grant");
    let before = relayed.dropped();
    let wire = relayed.wrap(0, FrameClass::Data, &inner(64, 8));
    relayed.offer(ENDS[0], &wire);
    assert_eq!(relayed.dropped(), before + 1);
    assert!(relayed.turn().is_empty());
}

#[test]
fn a_roster_change_or_an_endpoint_leaving_stops_forwarding_without_any_notice() {
    let mut relayed = Relayed::new();
    let wire = relayed.wrap(0, FrameClass::Data, &inner(64, 7));
    let later = relayed.wrap(0, FrameClass::Data, &inner(64, 8));
    relayed.offer(ENDS[0], &wire);
    // Endpoint 2 leaves: the host's new roster reaches the relay; no relay notice exists.
    relayed.room.leave(ENDS[1]);
    assert!(relayed.turn().is_empty(), "the queued envelope is not sent to a member gone");
    assert_eq!(relayed.room.members[RELAY].pairs.relaying(), 0);
    let before = relayed.dropped();
    let socket = relayed.socket(ENDS[0]);
    assert!(relayed.room.members[RELAY].pairs.inbox().offer(socket, &later));
    assert_eq!(relayed.dropped(), before + 1, "the inbox no longer keeps them");
}

/// Ruling 808: the relay's inbox keeps a transit envelope only under the installed grant's
/// nonce (`RelayForwarder::grant_nonce`) and from one of that grant's endpoints; withdrawal
/// clears the slot. The nonce routes only: the core still checks every envelope it is handed.
#[test]
fn the_relay_watches_its_grants_nonce_from_its_endpoints_and_forgets_it_on_withdrawal() {
    let mut relayed = Relayed::new();
    let nonce = relayed.paths[0].grant_nonce();
    assert_eq!(nonce, relayed.paths[1].grant_nonce());
    let ends = ENDS.map(|at| relayed.room.members[at].id);
    let [current, standby, _] = relayed.room.members[RELAY].pairs.participant.as_deref().unwrap().forwarded();
    let (watched, members) = current.expect("the installed grant is watched");
    assert_eq!(watched, nonce);
    assert!(members == ends || members == [ends[1], ends[0]]);
    assert!(standby.is_none());
    let (source, before) = (relayed.socket(ENDS[0]), relayed.dropped());
    // From an endpoint under another nonce, or under the nonce from anywhere else: dropped.
    let mut other = relayed.wrap(0, FrameClass::Data, &inner(64, 1));
    other[8] ^= 1;
    assert!(relayed.room.members[RELAY].pairs.inbox().offer(source, &other));
    let wire = relayed.wrap(0, FrameClass::Data, &inner(64, 2));
    assert!(relayed.room.members[RELAY].pairs.inbox().offer(stranger(), &wire));
    assert_eq!(relayed.dropped(), before + 2);
    // The real one is forwarded as before.
    let sent = relayed.through(ENDS[0], &wire);
    assert_eq!(sent.len(), 1);
    assert_eq!(relayed.open(1, &sent[0].1), Some((FrameClass::Data, inner(64, 2))));
    // Withdrawal: both slots clear at once and the inbox keeps nothing more for them.
    relayed.room.members[RELAY].pairs.set_relay(false);
    assert_eq!(relayed.room.members[RELAY].pairs.participant.as_deref().unwrap().forwarded(), [None; FORWARD_SLOTS]);
    let (wire, before) = (relayed.wrap(0, FrameClass::Data, &inner(64, 3)), relayed.dropped());
    assert!(relayed.room.members[RELAY].pairs.inbox().offer(source, &wire));
    assert_eq!(relayed.dropped(), before + 1);
}

/// The join of S3 with S5: the console's row (handed over by the worker) builds the
/// forwarder, the consent snapshot opened on the member control (EDMI 13) reaches it, and the
/// grant (EDMI 14) then installs; the row Off ends it at once.
#[test]
fn the_row_and_the_opened_snapshot_reach_the_forwarder_through_the_member_controls() {
    let mut room = Room::of(3);
    room.settle();
    let roster = room.members[RELAY].pairs.roster.unwrap();
    let grant = room.members[RELAY].pairs.control.grant();
    let mut pool = AllocationPool::new(roster, grant.room, grant.coordinator_generation, 4).unwrap();
    let mut wire = [0; 1024];
    let n = room.members[RELAY].pairs.control.seal_relay_intent(true, &mut wire).unwrap();
    let intent = seat(&mut room, RELAY).open_relay_intent(&wire[..n]).unwrap();
    assert_eq!(pool.record_intent(intent), Some(true));
    room.members[RELAY].pairs.relay_consent(true);
    let (own, now) = (room.members[RELAY].room, room.now);
    let n = seat(&mut room, RELAY).seal_relay_consent(pool.consent(), &mut wire).unwrap();
    room.members[RELAY].pairs.control(&wire[..n], own, now, &mut noise, &mut |_, _| true).unwrap();
    let ends = ENDS.map(|at| room.members[at].id);
    let options = [RouteOption { relay: room.members[RELAY].id, leg_rtt_ms: [8, 9], spare_bytes_per_second: 16_000 }];
    let slot = pool.allocate(ends, &options, &mut random).unwrap();
    let n = pool.seal_grant(slot, seat(&mut room, RELAY), &mut wire).unwrap();
    room.members[RELAY].pairs.control(&wire[..n], own, now, &mut noise, &mut |_, _| true).unwrap();
    assert_eq!(room.members[RELAY].pairs.relaying(), 2, "installed with the snapshot S3 opened");
    room.members[RELAY].pairs.relay_consent(false);
    assert_eq!(room.members[RELAY].pairs.relaying(), 0);
    assert_eq!(room.members[RELAY].pairs.participant.as_deref().unwrap().forwarded(), [None; FORWARD_SLOTS]);
}

#[test]
fn the_relay_leaving_stops_forwarding_at_once() {
    let mut relayed = Relayed::new();
    let wire = relayed.wrap(0, FrameClass::Data, &inner(64, 7));
    relayed.offer(ENDS[0], &wire);
    let _ = relayed.room.members[RELAY].pairs.leave();
    assert_eq!(relayed.room.members[RELAY].pairs.relaying(), 0);
    assert!(relayed.turn().is_empty());
}

#[test]
fn relaying_leaves_the_relays_direct_path_byte_for_byte_the_same() {
    // A room whose guest 0 relays, and the same room without any relay.
    let mut relayed = Relayed::new();
    let wire = relayed.wrap(0, FrameClass::Data, &inner(500, 3));
    relayed.offer(ENDS[0], &wire);
    let mut plain = Room::of(3);
    plain.settle();
    let before = participant::calls();
    let mut seen = Vec::new();
    for room in [&mut relayed.room, &mut plain] {
        let (packet, now) = (room.packet(RELAY, ENDS[1], b"direct and unchanged"), room.now);
        let mut sent = Vec::new();
        assert_eq!(room.members[RELAY].pairs.route(&packet, now, &mut |path, frame| { sent.push((matches!(path, Path::Direct(_)), frame.to_vec())); true }), Some(true));
        room.members[RELAY].pairs.tick(now, &mut |path, frame| { sent.push((matches!(path, Path::Direct(_)), frame.to_vec())); true });
        seen.push(sent);
    }
    assert_eq!(participant::calls(), before, "route and tick make no participant call");
    assert_eq!(seen[0], seen[1], "the same datagrams with and without relaying");
}

#[cfg(not(feature = "test-block-direct"))]
#[test]
fn without_the_test_feature_every_pair_proves_its_direct_path() {
    // The release build has no block at all (the gate checks the NRO holds none of it).
    let mut room = Room::of(3);
    room.settle();
    assert_eq!(room.links(), [(2, 2); 3]);
}

#[cfg(feature = "test-block-direct")]
#[test]
fn the_test_block_drops_only_the_named_pairs_direct_datagrams() {
    let mut room = Room::of(3);
    let peer = room.members[1].room;
    room.members[0].pairs.block_direct(Some(peer));
    room.settle();
    // Guest 0 never proves 0–1; every other pair goes direct.
    assert_eq!(room.links(), [(2, 1), (2, 1), (2, 2)]);
    // The hub carries 0–1 as before.
    let packet = room.packet(0, 1, b"through the host");
    assert!(room.send(0, &packet));
    assert!(room.members[1].got.contains(&packet));
    // Relay envelopes from the blocked member still reach the participant.
    room.members[0].pairs.participant = Some(Participant::holding([7; 16]));
    room.members[0].pairs.watch();
    let before = participant::calls();
    let from = room.members[1].socket;
    let member = &mut room.members[0];
    assert!(member.pairs.inbox().offer(from, &participant::envelope_with([7; 16], 40)));
    assert!(member.pairs.direct(room.now, &mut noise, &mut |_, _| true).is_none());
    assert_eq!(participant::calls(), before + 1);
    // A route probe from the blocked member is read and dropped: no answer.
    let probe = room.members[1].pairs.links.iter_mut().find(|link| link.address == Some(Ipv4Addr::new(10, 0, 0, 2))).unwrap().session.probe(room.now + 10_000);
    if let Some(probe) = probe {
        let member = &mut room.members[0];
        assert!(member.pairs.inbox().offer(from, &probe[..]));
        let mut answered = 0;
        let _ = member.pairs.direct(room.now, &mut noise, &mut |_, _| { answered += 1; true });
        assert_eq!(answered, 0);
    }
}
