//! R828 ACK-path trace on real rooms (two members, direct both ways): the per-link counters
//! move as specified for a clean exchange, a lost data frame, a lost ACK, a duplicate, a
//! hedge then recovery, and a fallback; the gate's two drop counts; and the lines.

use super::*;
use super::super::ack_trace::{wait_line, AckCounts, AckWait};
use crate::log_pace::WORSE_MS;

fn counts(room: &Room, member: usize) -> AckCounts { room.members[member].pairs.links[0].trace.counts }

fn wait(room: &Room, member: usize) -> Option<AckWait> { room.members[member].pairs.links[0].trace.wait }

/// The sealed direct frame member 0's link writes for `packet`, not delivered.
fn written(room: &mut Room, packet: &[u8]) -> (SocketAddrV4, Vec<u8>) {
    let (now, mut sent) = (room.now, Vec::new());
    assert_eq!(room.members[0].pairs.route(packet, now, &mut |path, frame| { sent.push(wire_of(path, frame)); true }), Some(true));
    let [Wire::Direct(to, frame)] = &sent[..] else { panic!("one direct frame") };
    (*to, frame.clone())
}

#[test]
fn a_clean_exchange_counts_one_frame_each_way_and_its_ack() {
    let mut room = direct();
    let (before, after) = (counts(&room, 0), counts(&room, 1));
    let packet = room.packet(0, 1, b"clean");
    assert!(room.send(0, &packet));
    room.settle();
    assert_eq!(room.members[1].got, [packet]);
    assert_eq!(counts(&room, 0), AckCounts { data_out: before.data_out + 1, ack_in_adv: before.ack_in_adv + 1, ..before });
    assert_eq!(counts(&room, 1), AckCounts { open_new: after.open_new + 1, ack_out_direct: after.ack_out_direct + 1, ..after });
    assert_eq!((wait(&room, 0), wait(&room, 1)), (None, None));
}

#[test]
fn a_lost_data_frame_shows_as_a_gap_an_ack_of_nothing_new_and_a_hedge() {
    let mut room = direct();
    let (before, after, acked) = (counts(&room, 0), counts(&room, 1), room.members[0].pairs.links[0].delivered);
    let (start, packets) = (room.now, [room.packet(0, 1, &[0]), room.packet(0, 1, &[1])]);
    room.lose = 1;
    assert!(room.send(0, &packets[0]));
    room.now = start + 10;
    assert!(room.send(0, &packets[1]));
    // The member had the second across a gap, and acknowledges what it had before.
    room.turn(1);
    assert!(room.members[1].got.is_empty());
    room.now = start + ACK_WAIT_MS;
    room.turn(0);
    assert_eq!(room.members[1].got, packets);
    assert_eq!(counts(&room, 1), AckCounts { open_gap: after.open_gap + 1, ack_out_direct: after.ack_out_direct + 1, ..after });
    assert_eq!(counts(&room, 0), AckCounts { data_out: before.data_out + 2, ack_in_same: before.ack_in_same + 1, hedges: before.hedges + 1, ..before });
    assert_eq!(wait(&room, 0), Some(AckWait {
        fallback: false, sent: acked + 2, acked, out_ms: Some(ACK_WAIT_MS - 10), in_ms: Some(ACK_WAIT_MS - 10), newer_out: true, age_ms: ACK_WAIT_MS,
    }));
}

#[test]
fn a_lost_ack_hedges_then_the_route_recovers_on_the_next_direct_ack() {
    let mut room = direct();
    let (before, after, acked) = (counts(&room, 0), counts(&room, 1), room.members[0].pairs.links[0].delivered);
    let (start, first, second) = (room.now, room.packet(0, 1, b"late"), room.packet(0, 1, b"straight"));
    assert!(room.send(0, &first));
    // The member's ACK is written and lost.
    room.lose = 1;
    room.turn(1);
    room.now = start + ACK_WAIT_MS;
    room.turn(0);
    assert_eq!(counts(&room, 1), AckCounts { open_new: after.open_new + 1, ack_out_direct: after.ack_out_direct + 1, ..after });
    assert_eq!(counts(&room, 0), AckCounts { data_out: before.data_out + 1, hedges: before.hedges + 1, ..before });
    let hedge = wait(&room, 0).unwrap();
    assert_eq!((hedge.fallback, hedge.sent, hedge.acked, hedge.out_ms, hedge.newer_out, hedge.age_ms), (false, acked + 1, acked, Some(ACK_WAIT_MS), false, ACK_WAIT_MS));
    // Recovery: the copy's ACK, then the next frame straight and its ACK straight.
    room.turn(1);
    assert!(room.send(0, &second));
    room.turn(1);
    assert_eq!(room.members[1].got, [first, second]);
    assert_eq!(room.members[0].pairs.links[0].strikes, 0);
    assert_eq!(room.links(), [(1, 1), (1, 1)]);
    assert_eq!(counts(&room, 0), AckCounts { data_out: before.data_out + 2, ack_in_adv: before.ack_in_adv + 2, hedges: before.hedges + 1, ..before });
    assert_eq!(counts(&room, 1), AckCounts { open_new: after.open_new + 2, ack_out_direct: after.ack_out_direct + 3, ..after });
}

#[test]
fn a_duplicate_direct_frame_is_counted_once_new_and_once_repeated() {
    let mut room = direct();
    let (before, after) = (counts(&room, 0), counts(&room, 1));
    let packet = room.packet(0, 1, b"twice");
    let (to, frame) = written(&mut room, &packet);
    room.deliver(0, vec![Wire::Direct(to, frame.clone()), Wire::Direct(to, frame)]);
    room.settle();
    assert_eq!(room.members[1].got, [packet]);
    assert_eq!(counts(&room, 1), AckCounts { open_new: after.open_new + 1, open_dup: after.open_dup + 1, ack_out_direct: after.ack_out_direct + 1, ..after });
    assert_eq!(counts(&room, 0), AckCounts { data_out: before.data_out + 1, ack_in_adv: before.ack_in_adv + 1, ..before });
}

#[test]
fn a_dead_route_hedges_then_falls_back_with_one_wait_line_each() {
    let mut room = direct();
    let (before, after, acked) = (counts(&room, 0), counts(&room, 1), room.members[0].pairs.links[0].delivered);
    let start = room.now;
    room.reach = false;
    let packet = room.packet(0, 1, b"dead");
    assert!(room.send(0, &packet));
    room.now = start + ACK_WAIT_MS;
    room.pass();
    let mut lines = Vec::new();
    room.members[0].pairs.ack_trace(room.now, &mut |line| lines.push(line.to_owned()));
    assert!(lines[0].starts_with("p2p links ack_wait link=0 at=hedge "), "{lines:?}");
    // Ruling 1003 B2: the second strike needs a packet that went only straight after the hedge.
    let next = room.packet(0, 1, b"dead too");
    assert!(room.send(0, &next));
    room.now = start + 2 * ACK_WAIT_MS;
    room.pass();
    assert_eq!(room.links(), [(1, 0), (1, 0)]);
    assert_eq!(room.members[1].got, [packet, next]);
    let fallback = AckWait { fallback: true, sent: acked + 2, acked, out_ms: Some(ACK_WAIT_MS), in_ms: wait(&room, 0).unwrap().in_ms, newer_out: false, age_ms: ACK_WAIT_MS };
    assert_eq!(wait(&room, 0), Some(fallback));
    let now = counts(&room, 0);
    assert_eq!((now.data_out, now.hedges, now.fallbacks), (before.data_out + 2, before.hedges + 1, before.fallbacks + 1));
    // The member opened nothing straight; its ACKs were written straight and lost.
    let member = counts(&room, 1);
    assert_eq!(member.open_new, after.open_new);
    assert!(member.ack_out_direct > after.ack_out_direct);
    // Report the wait once, then the cumulative counts at the next interval.
    lines.clear();
    room.members[0].pairs.ack_trace(room.now, &mut |line| lines.push(line.to_owned()));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0], wait_line(0, &fallback));
    room.members[0].pairs.ack_trace(room.now + WORSE_MS, &mut |line| lines.push(line.to_owned()));
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert!(lines[1].starts_with("p2p links ack link=0 data_out="), "{}", lines[1]);
    assert!(lines[1].ends_with(&format!("hedges={} fallbacks={} window_streamed={} window_dropped={}", now.hedges, now.fallbacks, now.window_streamed, now.window_dropped)), "{}", lines[1]);
    assert_eq!(wait(&room, 0), None);
}

#[test]
fn the_gate_counts_a_full_pass_and_a_taken_lock_on_every_link_line() {
    let mut room = direct();
    let packet = room.packet(0, 1, b"held");
    let (_, frame) = written(&mut room, &packet);
    let (inbox, from) = (room.members[1].pairs.inbox(), room.members[0].socket);
    for _ in 0..HELD + 3 { assert!(inbox.offer(from, &frame)); }
    assert_eq!(inbox.drops(), (0, 3));
    {
        let _taken = inbox.0.queue.lock().unwrap();
        assert!(inbox.offer(from, &frame));
    }
    assert_eq!(inbox.drops(), (1, 3));
    let mut lines = Vec::new();
    room.members[1].pairs.ack_trace(room.now, &mut |line| lines.push(line.to_owned()));
    assert!(lines.iter().any(|line| line.contains(" inbox_busy=1 inbox_full=3 ")), "{lines:?}");
}

fn trace(room: &mut Room, member: usize) -> Vec<String> {
    let (now, mut lines) = (room.now, Vec::new());
    room.members[member].pairs.ack_trace(now, &mut |line| lines.push(line.to_owned()));
    lines
}

#[test]
fn the_last_counts_of_a_link_are_written_when_its_room_or_its_player_goes() {
    let mut room = Room::of(3);
    room.settle();
    let talk = |room: &mut Room| {
        for to in [1, 2] {
            let packet = room.packet(0, to, b"late");
            assert!(room.send(0, &packet));
        }
        room.settle();
    };
    talk(&mut room);
    assert_eq!(trace(&mut room, 0).len(), 2, "the first line of each link comes at once");
    talk(&mut room);
    assert_eq!(trace(&mut room, 0), [""; 0], "nothing got worse and the minute is not over");
    // The player of link 1 leaves: its counts, once, on the next turn.
    let gone = room.members[0].pairs.links.iter().position(|link| link.member == room.members[2].id).unwrap();
    room.leave(2);
    let lines = trace(&mut room, 0);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with(&format!("p2p links ack link={gone} data_out=")), "{lines:?}");
    assert!(trace(&mut room, 0).is_empty());
    // The room ends for this guest: the other link, once.
    let end = |room: &mut Room| {
        let mut lines = Vec::new();
        room.members[0].pairs.ack_trace_end(&mut |line| lines.push(line.to_owned()));
        lines
    };
    let lines = end(&mut room);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with("p2p links ack link=0 data_out="), "{lines:?}");
    assert!(end(&mut room).is_empty());
}
