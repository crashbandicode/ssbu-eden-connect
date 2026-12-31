//! R846 rows: the creator's on-demand reachability ask (the core's EDAE 19) on the real secure
//! room (`Room::secure_apart`): a SecureRendezvous host that admitted, attached and certified
//! three guests, the product Hub on its seat controls and the product Pairs on the guests'
//! admitted controls. The chair below freezes the real host, seals the real voter roster and
//! the real ask; only the Prepare and Retire stay with the stand-in driver, which records the
//! graph the hub's own qualifier gave it. Every check datagram is a real frame on the room's
//! direct paths, counted as carried or lost.

use super::*;
use eden_mainline_adapter::secure::reachability::DIRECT_EVIDENCE_MS;

/// The real host for freeze, voter roster and ask; the stand-in driver for the rest. `ask`
/// off is the room before R846: the chair seals no ask.
struct Real<'a> {
    stand: &'a mut Driver,
    worker: &'a mut SecureRendezvous,
    chair: &'a Voter,
    live: AuthorityRoster,
    ask: bool,
    /// Each ask sealed: the member and the frame as sent (control byte first).
    asks: Vec<(Id, Vec<u8>)>,
}

impl Chair for Real<'_> {
    fn freeze(&mut self, manifest: [u8; 32], now: u64) -> bool { self.worker.freeze_planned(manifest, now) && self.stand.freeze(manifest, now) }
    fn cancel(&mut self, manifest: [u8; 32]) -> bool {
        self.worker.cancel_planned(manifest);
        self.stand.cancel(manifest)
    }
    fn roster(&mut self, control: &mut MemberControl, _: &AuthorityRoster, _: &Voter, now: u64, out: &mut [u8]) -> Option<usize> {
        self.stand.asked.push("roster");
        self.worker.seal_planned_voter_roster(control, &self.live, self.chair, now, out)
    }
    fn state(&mut self, control: &mut MemberControl, now: u64, out: &mut [u8]) -> Option<usize> { self.stand.state(control, now, out) }
    fn prepare(&mut self, collection: Collection, cohorts: [&AuthorityRoster; 3], graph: (&Roster, Reachability), voter: &Voter, now: u64, cancel: &mut [u8; 32]) -> Option<Box<Prepared>> {
        self.stand.prepare(collection, cohorts, graph, voter, now, cancel)
    }
    fn retire(&mut self, plan: &PlannedHandover<'_>, voter: &Voter, now: u64, installed: &dyn Installed) -> Option<[u8; RETIREMENT_BYTES]> {
        self.stand.retire(plan, voter, now, installed)
    }
    fn reach_ask(&mut self, control: &mut MemberControl, collection: Collection, now: u64, out: &mut [u8]) -> Option<usize> {
        if !self.ask { return None; }
        let n = self.worker.seal_handover_reachability(control, collection, now, out)?;
        let mut frame = vec![CONTROL_MESSAGE];
        frame.extend_from_slice(&out[..n]);
        self.asks.push((control.grant().member, frame));
        Some(n)
    }
}

/// What the creator's side did on one call, and the asks it sealed.
struct Led {
    began: bool,
    at: Option<Handover>,
    asks: Vec<(Id, Vec<u8>)>,
}

/// One call of the creator's hand-over (`begin`: its start; else one pass) with the real
/// chair; what it sent is carried, except the asks to `lose_ask` and everything to `deaf`.
fn lead(room: &mut Room, stand: &mut Driver, ask: bool, begin: bool, lose_ask: Option<Id>) -> Led {
    let mut secure = room.secure.take().unwrap();
    let live = copy_of(secure.worker.current_certification().unwrap()).unwrap();
    let parts = &mut *secure;
    let mut real = Real { stand, worker: &mut parts.worker, chair: &parts.chair, live, ask, asks: Vec::new() };
    let (mut seed, mut messages, now, generation) = (room.seed, Vec::new(), room.now, room.generation);
    let mut send = |to: &Id, message: Option<&[u8]>| message.is_some_and(|message| { messages.push((*to, message.to_vec())); true });
    let (began, at) = if begin {
        (room.hub.hand_over(Some(generation), now, &mut |bytes| { fill(&mut seed, bytes); true }, &mut real, &mut send), None)
    } else {
        (false, room.hub.transfer(now, &mut real, &crate::reliable::Budget::default(), &mut |_| true, &mut send))
    };
    let asks = std::mem::take(&mut real.asks);
    drop(real);
    room.seed = seed;
    room.secure = Some(secure);
    messages.retain(|(to, message)| !(Some(*to) == lose_ask && asks.iter().any(|(_, ask)| ask == message)));
    room.told(messages);
    Led { began, at, asks }
}

/// A four-seat secure room (`apart` pairs lost both ways from the start) whose guests proved
/// every other pair direct, then stayed idle past the core's direct evidence window.
fn idle_room(apart: &[(usize, usize)]) -> Room {
    let mut room = Room::secure_apart(3, apart);
    for _ in 0..3 {
        room.chatter();
        room.now += 50;
    }
    for a in 0..3 {
        for b in (0..3).filter(|b| *b != a) {
            let far = room.members[b].id;
            let link = room.members[a].pairs.links.iter().find(|link| link.member == far).unwrap();
            assert_eq!(link.session.direct_evidence().is_some(), !apart.contains(&(a.min(b), a.max(b))), "{a}-{b} direct before the idle time");
        }
    }
    room.now += DIRECT_EVIDENCE_MS + 1_000;
    room
}

/// The creator's passes and the members' worker passes, 100 ms apart, until the hub stops
/// running or the stand-in was asked for its Prepare. What the creator's side said last.
fn until_decided(room: &mut Room, stand: &mut Driver, ask: bool) -> Option<Handover> {
    let mut at = None;
    for _ in 0..(HAND_OVER_MS / 100) {
        at = lead(room, stand, ask, false, None).at;
        if at != Some(Handover::Running) || stand.asked.contains(&"prepare") { break; }
        room.pass();
        room.now += 100;
    }
    at
}

fn cancelled_for_reachability(room: &Room, stand: &Driver) {
    assert!(!stand.asked.contains(&"prepare") && stand.signed == 0 && !stand.retired, "{:?}", stand.asked);
    assert_eq!(stand.cancels.len(), 1);
    assert!(room.hub.transfer.is_none() && room.hub.retirement().is_none());
    assert_eq!(room.hub.stalled(), Some("reachability"));
    assert!(room.hub.seats.iter().all(|seat| !seat.retired), "nobody sent away");
}

/// An idle room (no game data for longer than the core's window) with every pair direct: on
/// standing evidence the attempt cancels at once (the room before R846); with the ask each
/// survivor proves its legs once and the hub's own qualifier names the roster-first survivor
/// with every edge. Exactly one ask per survivor, ahead of its collection; 12 check datagrams
/// for three pairs (one challenge and one echo per end, 4 per pair, every end stale).
#[test]
fn an_idle_room_with_direct_paths_hands_over_by_the_ask_where_standing_evidence_cancels() {
    let mut room = idle_room(&[]);
    let mut stand = Driver::default();
    let led = lead(&mut room, &mut stand, false, true, None);
    assert!(led.began && led.asks.is_empty());
    assert_eq!(until_decided(&mut room, &mut stand, false), Some(Handover::Cancelled));
    cancelled_for_reachability(&room, &stand);
    assert_eq!(room.checks, 0, "no ask, no check");

    let mut room = idle_room(&[]);
    let mut stand = Driver::default();
    let led = lead(&mut room, &mut stand, true, true, None);
    assert!(led.began);
    let mut asked: Vec<Id> = led.asks.iter().map(|(member, _)| *member).collect();
    asked.sort_unstable();
    let mut seated: Vec<Id> = room.members.iter().map(|member| member.id).collect();
    seated.sort_unstable();
    assert_eq!(asked, seated, "one ask per survivor");
    assert!(room.members.iter().all(|member| member.pairs.succession.as_deref().is_some_and(|s| s.asked.is_some())), "every survivor holds the ask");
    assert_eq!(until_decided(&mut room, &mut stand, true), Some(Handover::Running));
    assert!(stand.asked.contains(&"prepare"), "{:?}", stand.asked);
    let roster = room.members[0].pairs.roster.unwrap();
    let place = |at: usize| roster.members().binary_search(&room.members[at].id).unwrap();
    let all = (0..3).fold(0u8, |mask, at| mask | 1 << place(at));
    let (rows, eligible) = stand.graph.unwrap();
    assert_eq!(eligible, all, "every survivor reaches every other");
    for at in 0..3 { assert_eq!(rows[place(at)], all & !(1 << place(at))); }
    assert_eq!(room.checks, 12, "4 per pair, 12 per Leave at four seats");
    // Every check is answered: nothing more is sent while the ask lives.
    for _ in 0..10 {
        room.pass();
        room.now += 100;
    }
    assert_eq!(room.checks, 12);
}

/// A lost follower edge leaves a universal candidate. Even with a worker
/// turn of transit the two incomplete rows must arrive before the chair ages
/// the collection. The old hold waited until every proved edge expired.
#[test]
fn a_lost_follower_edge_does_not_hide_the_universal_candidate() {
    let mut room = idle_room(&[]);
    let (a, b) = (room.members[0].socket, room.members[1].socket);
    room.apart.extend([(a, b), (b, a)]);
    let mut stand = Driver::default();
    let began = room.now;
    assert!(lead(&mut room, &mut stand, true, true, None).began);
    assert_eq!(until_decided(&mut room, &mut stand, true), Some(Handover::Running));
    assert!(stand.asked.contains(&"prepare"));
    assert!(room.now - began < DIRECT_EVIDENCE_MS);
    let roster = room.members[0].pairs.roster.unwrap();
    let place = |i: usize| roster.members().binary_search(&room.members[i].id).unwrap();
    let (rows, eligible) = stand.graph.unwrap();
    assert_eq!(eligible, 1 << place(2));
    assert_eq!(rows[place(2)], (1 << place(0)) | (1 << place(1)));
    assert_eq!(rows[place(0)], 1 << place(2));
    assert_eq!(rows[place(1)], 1 << place(2));
    assert!(room.checks <= 12);
}

/// A survivor truly blocked from both others (its direct datagrams lost both ways after the
/// pairs proved direct): its checks are lost, no survivor reaches every other, and the
/// attempt cancels before any Prepare or Retire with `at=reachability`. Still at most 4 check
/// datagrams per pair.
#[test]
fn a_truly_blocked_survivor_cancels_before_retire_for_reachability() {
    let mut room = idle_room(&[]);
    let blocked = 1;
    let sockets: Vec<SocketAddrV4> = room.members.iter().map(|member| member.socket).collect();
    for other in [0, 2] {
        room.apart.extend([(sockets[blocked], sockets[other]), (sockets[other], sockets[blocked])]);
    }
    let mut stand = Driver::default();
    assert!(lead(&mut room, &mut stand, true, true, None).began);
    let began = room.now;
    assert_eq!(until_decided(&mut room, &mut stand, true), Some(Handover::Cancelled));
    cancelled_for_reachability(&room, &stand);
    assert!(room.now - began < HAND_OVER_MS);
    assert!(room.checks <= 12, "{}", room.checks);
}

/// The ask to one survivor is lost: it arms nothing and answers no check, so neither other
/// survivor proves its edge to it within the ask's life, and the attempt cancels for
/// reachability, never on evidence the lost ask could have given.
#[test]
fn a_lost_ask_leaves_its_pairs_unqualified_and_the_attempt_cancels() {
    let mut room = idle_room(&[]);
    let mut stand = Driver::default();
    let lost = room.members[2].id;
    let led = lead(&mut room, &mut stand, true, true, Some(lost));
    assert!(led.began && led.asks.iter().any(|(member, _)| *member == lost));
    assert!(room.members[2].pairs.succession.as_deref().is_some_and(|s| s.asked.is_none()), "the lost ask armed nothing");
    assert_eq!(until_decided(&mut room, &mut stand, true), Some(Handover::Cancelled));
    cancelled_for_reachability(&room, &stand);
    assert!(room.checks <= 12, "{}", room.checks);
}

/// The creator aborts mid-collection (after the members' first checks went out): the Abort
/// ends each member's attempt, its ask with it. No check is sent after it, and a report for
/// that collection afterwards carries no edge: the proofs the checks began are never used.
#[test]
fn an_abort_mid_collection_drops_the_ask_and_no_late_evidence_is_used() {
    let mut room = idle_room(&[]);
    let mut stand = Driver::default();
    assert!(lead(&mut room, &mut stand, true, true, None).began);
    let transfer = room.hub.transfer.as_deref().unwrap();
    let grant = room.hub.seats[0].control.grant();
    let collection = Collection { room: grant.room, term: transfer.term, roster_generation: transfer.roster.generation(), nonce: transfer.nonce };
    room.pass();
    let before = room.checks;
    assert!(before > 0, "the first challenges went out");
    room.hub.abandon();
    assert_eq!(lead(&mut room, &mut stand, true, false, None).at, Some(Handover::Cancelled));
    assert!(room.members.iter().all(|member| member.pairs.succession.as_deref().is_none_or(|s| s.asked.is_none())), "the Abort dropped every ask");
    for _ in 0..20 {
        room.pass();
        room.now += 100;
    }
    assert_eq!(room.checks, before, "nothing sent after the Abort");
    let roster = room.members[0].pairs.roster.unwrap();
    // Each member's report for that collection is byte for byte the report of no evidence.
    for member in &room.members {
        let (mut sampled, mut empty) = ([0; REPORT_BYTES], [0; REPORT_BYTES]);
        collection.report_from_pairs(&roster, member.id, room.now, member.pairs.links.iter().map(|link| &link.session)).unwrap().encode(&mut sampled).unwrap();
        collection.report(&roster, member.id, room.now, std::iter::empty()).unwrap().encode(&mut empty).unwrap();
        assert_eq!(sampled, empty, "no late evidence");
    }
}

/// Ruling 855: SSC's setup timing is the core's SSC profile, and the values it replaced are
/// unchanged.
#[test]
fn the_core_timing_profile_values_equal_the_literals_they_replaced() {
    assert_eq!(TIMING, TimingConfig::SSC);
    assert_eq!(PROBE_EVERY_MS, 500);
    assert_eq!(PROVE_MS, 12_000);
    assert_eq!(TimingConfig::new(500, 12_000), Some(TIMING));
}

/// What an Eden survivor takes, in its own order (pair_engine.cpp: OnSnapshot, OnCollection,
/// OnPrepare): the collection only after the attempt's roster and the frozen state, the Prepare
/// only after it reported. Anything earlier is ignored, for good.
#[derive(Default, Debug)]
struct EdenSurvivor { roster: bool, state: bool, reported: bool, ignored: Vec<&'static str> }

impl EdenSurvivor {
    fn hears(&mut self, message: &[u8], control: &mut MemberControl) {
        if message[1..] == ROSTER { *self = Self { roster: true, ..Self::default() }; return; }
        if message[1..] == STATE { self.state |= self.roster; return; }
        let mut plain = vec![0; MESSAGE_MAX];
        let Some(n) = control.open_authority_message(&message[1..], &mut plain) else { return };
        if kind(&plain[..n]) == Some(REACHABILITY_COLLECTION) {
            if self.state { self.reported = true; } else { self.ignored.push("collection"); }
        } else if kind(&plain[..n]) == Some(PLANNED_PREPARE) && !self.reported { self.ignored.push("prepare"); }
    }
}

/// Live, 2026-12-31: the Eden survivor of an SSC creator logged "collection ignored" in the
/// millisecond it was asked, never reported, and the hand-over was cancelled at=reachability.
#[test]
fn an_eden_survivor_can_take_an_ssc_creators_hand_over_in_the_order_it_is_sent() {
    for guests in 1..=3u8 {
        let mut room = Room::planned(guests);
        let mut driver = Driver::default();
        let mut eden = EdenSurvivor::default();
        let member = room.members[0].id;
        let mut hear = |room: &mut Room, messages: &[(Id, Vec<u8>)]| {
            for (_, message) in messages.iter().filter(|(to, _)| *to == member) { eden.hears(message, &mut room.members[0].pairs.control); }
        };
        let (mut seed, mut sent, now, generation) = (room.seed, Vec::new(), room.now, room.generation);
        assert!(room.hub.hand_over(Some(generation), now, &mut |bytes| { fill(&mut seed, bytes); true }, &mut driver, &mut |to, message| {
            message.is_some_and(|message| { sent.push((*to, message.to_vec())); true })
        }));
        room.seed = seed;
        hear(&mut room, &sent);
        for _ in 0..3 {
            let (mut sent, now) = (Vec::new(), room.now);
            let at = room.hub.transfer(now, &mut driver, &crate::reliable::Budget::default(), &mut |_| true, &mut |to, message| {
                message.is_some_and(|message| { sent.push((*to, message.to_vec())); true })
            });
            assert_eq!(at, Some(Handover::Running));
            hear(&mut room, &sent);
            room.now += 100;
        }
        assert!(eden.ignored.is_empty() && eden.reported, "{guests} stay: {eden:?}");
        // The creator waits for the reports it asked for, with one member as with more.
        assert!(!driver.asked.contains(&"prepare"), "{guests} stay: {:?}", driver.asked);
    }
}
