//! Rulings 1003 B and 1004 A/B: loss and delay must not end a healthy direct path. Rows on
//! real rooms: one lost one-to-one packet at 2/s, with and without the stream; a burst of 20
//! on a healthy path and into a cut one; the copy round only above `hedged`; a cut under the
//! stream (hub by about 270 ms, the direct path ended by about 520 ms).

use super::*;
use super::super::ack_trace::AckCounts;

fn counts(room: &Room, at: usize) -> AckCounts { room.members[at].pairs.links[0].trace.counts }

/// What of `sent` the member at `at` got, in the order it got it.
fn got_of(room: &Room, at: usize, sent: &[Vec<u8>]) -> Vec<Vec<u8>> {
    room.members[at].got.iter().filter(|wire| sent.contains(wire)).cloned().collect()
}

/// Ten one-to-one packets at 2/s from 0 to 1, the third lost on the direct path; with the
/// stream, member 0's game broadcast every 16 ms as well. Passes every 16 ms throughout.
fn one_loss_at_two_per_second(stream: bool) {
    let mut room = direct();
    let mut sent = Vec::new();
    for n in 0..10u8 {
        // 32 passes of 16 ms: a packet about every half second, each after the pass that
        // judged the previous wait.
        for _ in 0..32 {
            room.now += 16;
            room.pass();
            if stream {
                let frame = room.broadcast(0, &[0x5a, n]);
                assert_eq!(room.stream(0, &frame), Some(true));
            }
        }
        let packet = room.packet(0, 1, &[0xa0, n]);
        if n == 2 { room.lose = 1; }
        assert!(room.send(0, &packet));
        sent.push(packet);
    }
    for _ in 0..40 { room.now += 16; room.pass(); }
    assert_eq!(counts(&room, 0).fallbacks, 0, "stream {stream}");
    assert_eq!(room.links(), [(1, 1), (1, 1)], "stream {stream}");
    assert_eq!(got_of(&room, 1, &sent), sent, "stream {stream}");
}

#[test]
fn one_lost_one_to_one_packet_at_two_per_second_keeps_the_path_without_the_stream() {
    one_loss_at_two_per_second(false);
}

#[test]
fn one_lost_one_to_one_packet_at_two_per_second_keeps_the_path_with_the_stream() {
    one_loss_at_two_per_second(true);
}

#[test]
fn a_burst_of_twenty_on_a_healthy_path_goes_straight_and_keeps_the_path() {
    let mut room = direct();
    let burst: Vec<_> = (0..20u8).map(|n| room.packet(0, 1, &[0xb0, n])).collect();
    for packet in &burst { assert!(room.send(0, packet)); }
    for _ in 0..20 { room.now += 16; room.pass(); }
    let mut got = got_of(&room, 1, &burst);
    got.sort();
    let mut all = burst.clone();
    all.sort();
    assert_eq!(got, all, "every packet once");
    let c = counts(&room, 0);
    assert_eq!((c.fallbacks, c.window_streamed, c.window_dropped), (0, 12, 0));
    assert_eq!(room.links(), [(1, 1), (1, 1)]);
}

#[test]
fn a_burst_of_twenty_into_a_cut_path_without_the_stream_falls_back_at_the_second_deadline() {
    let mut room = direct();
    room.reach = false;
    let start = room.now;
    let burst: Vec<_> = (0..20u8).map(|n| room.packet(0, 1, &[0xc0, n])).collect();
    for packet in &burst { assert!(room.send(0, packet)); }
    // The ninth and later went sealed on the stream lane, not back to the host.
    assert_eq!(room.links(), [(1, 1), (1, 1)]);
    assert_eq!(counts(&room, 0).window_streamed, 12);
    room.now = start + ACK_WAIT_MS;
    room.pass();
    assert_eq!(room.links(), [(1, 1), (1, 1)]);
    room.now = start + 2 * ACK_WAIT_MS - 1;
    room.pass();
    assert_eq!(room.links(), [(1, 1), (1, 1)]);
    room.now = start + 2 * ACK_WAIT_MS;
    room.pass();
    assert_eq!(room.links(), [(1, 0), (1, 0)]);
    // The eight sealed on the reliable lane arrived once, through the host.
    assert_eq!(got_of(&room, 1, &burst), burst[..DIRECT_WINDOW]);
    // One fall-back: the full window's second strike or, at the same deadline, the stall of
    // the stream copies the ninth and later packets took (whichever the pass reads first).
    let link = &room.members[0].pairs.links[0];
    assert_eq!(link.trace.counts.fallbacks + link.stream.counts.stalls, 1);
}

#[test]
fn a_copy_round_puts_no_frame_through_the_host_twice() {
    let mut room = direct();
    let packets: Vec<_> = (0..3u8).map(|n| room.packet(0, 1, &[0xd0, n])).collect();
    for packet in &packets { assert!(room.send(0, packet)); }
    // The member's acknowledgement is lost.
    room.lose = 1;
    room.turn(1);
    let forwarded = room.forwarded;
    room.now += ACK_WAIT_MS;
    room.turn(0);
    assert_eq!(room.forwarded - forwarded, 3);
    // Something clears the strike (stream progress, Ruling 1003 B3) and the wait runs out
    // again with nothing new: no frame goes through the host a second time.
    let link = &mut room.members[0].pairs.links[0];
    (link.strikes, link.waiting) = (0, Some(room.now));
    let forwarded = room.forwarded;
    room.now += ACK_WAIT_MS;
    room.turn(0);
    assert_eq!(room.forwarded, forwarded);
    assert_eq!(room.members[1].got, packets);
}

#[test]
fn a_cut_under_the_stream_moves_it_to_the_host_by_270_ms_and_ends_the_path_by_520_ms() {
    let mut room = direct();
    let (a, b) = (room.members[0].socket, room.members[1].socket);
    let start = room.now;
    let cut = start + 200;
    let (mut frames, mut hub_at, mut ended_at, mut n) = (Vec::new(), None, None, 0u32);
    while room.now < start + 3_000 {
        room.now += 16;
        if room.now >= cut && room.apart.is_empty() { room.apart.extend([(a, b), (b, a)]); }
        n += 1;
        // Once the only guest pair is no longer direct, the frame is the one broadcast.
        let frame = room.broadcast(0, &n.to_be_bytes());
        room.stream(0, &frame);
        frames.push(frame);
        if n.is_multiple_of(16) {
            let packet = room.packet(0, 1, &[&[0xee][..], &n.to_be_bytes()[..]].concat());
            assert!(room.send(0, &packet));
        }
        room.pass();
        let link = &room.members[0].pairs.links[0];
        if hub_at.is_none() && room.now >= cut && (link.stream.counts.hub > 0 || link.stream.counts.single > 0) { hub_at = Some(room.now - cut); }
        if ended_at.is_none() && link.ended { ended_at = Some(room.now - cut); }
    }
    let (hub_at, ended_at) = (hub_at.unwrap(), ended_at.unwrap());
    assert!(hub_at <= 290, "hub after {hub_at} ms");
    assert!((250..=540).contains(&ended_at), "ended after {ended_at} ms");
    // Each frame reached the member at most once; the creator got every one once.
    for frame in &frames {
        let (from, payload) = Route::read(frame).map(|(route, body)| (route.from, body.to_vec())).unwrap();
        let count = |got: &Vec<Vec<u8>>| got.iter().filter(|wire| Route::read(wire).is_some_and(|(route, body)| route.from == from && body == payload)).count();
        assert!(count(&room.members[1].got) <= 1);
        assert_eq!(count(&room.host_got), 1);
    }
}

/// How often each game frame (by its unique body) reached the room packets in `got`.
fn tally(got: &[Vec<u8>]) -> std::collections::HashMap<Vec<u8>, usize> {
    let mut seen = std::collections::HashMap::new();
    for wire in got {
        if let Some((_, body)) = Route::read(wire) { *seen.entry(body.to_vec()).or_insert(0) += 1; }
    }
    seen
}

/// The operator's case (Ruling 1003, 1006): a 300 ms round trip with 24 ms of jitter and
/// 0.5 % loss on every direct path, every guest streaming at 62/s and sending one-to-one
/// packets at 4/s, for a minute of clock time: no fall-back, no frame twice.
#[test]
fn a_300_ms_round_trip_with_jitter_and_loss_keeps_every_path_direct_for_a_minute() {
    let mut room = Room::of(3);
    room.settle();
    assert_eq!(room.links(), [(2, 2), (2, 2), (2, 2)]);
    (room.lag, room.jitter, room.loss) = (150, 12, 5);
    let start = room.now;
    let (mut frames, mut one_to_one, mut n) = (Vec::new(), Vec::new(), 0u32);
    while room.now < start + 60_000 {
        room.now += 16;
        n += 1;
        for from in 0..3 {
            let frame = room.broadcast(from, &[&[0x5a, from as u8][..], &n.to_be_bytes()[..]].concat());
            room.stream(from, &frame);
            frames.push((from, frame));
        }
        if n.is_multiple_of(16) {
            for (from, to) in [(0, 1), (1, 2), (2, 0)] {
                let packet = room.packet(from, to, &[&[0xee, from as u8][..], &n.to_be_bytes()[..]].concat());
                assert!(room.send(from, &packet));
                one_to_one.push((to, packet));
            }
        }
        room.pass();
    }
    for _ in 0..60 { room.now += 16; room.pass(); }
    for member in &room.members {
        for link in &member.pairs.links {
            assert_eq!((link.trace.counts.fallbacks, link.stream.counts.stalls), (0, 0), "{:?} {:?}", link.trace.counts, link.stream.counts);
        }
    }
    assert_eq!(room.links(), [(2, 2), (2, 2), (2, 2)]);
    let seen: Vec<_> = room.members.iter().map(|member| tally(&member.got)).collect();
    for (from, frame) in &frames {
        let body = Route::read(frame).unwrap().1.to_vec();
        for (at, seen) in seen.iter().enumerate().filter(|(at, _)| at != from) {
            assert!(seen.get(&body).copied().unwrap_or(0) <= 1, "member {at} got a frame of {from} twice");
        }
    }
    // One-to-one packets are reliable: each exactly once.
    for (to, packet) in &one_to_one {
        assert_eq!(room.members[*to].got.iter().filter(|wire| *wire == packet).count(), 1);
    }
}
