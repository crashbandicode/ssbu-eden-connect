//! R7 (Ruling b'): the creator's volunteer lane list rides the roster frame. Once per pass, after
//! the pass's own roster sends, the hub asks each seated member's control to reseal its roster
//! when only the list changed (`MemberControl::reseal_lanes`) and sends what it wrote on the
//! control channel, as a roster. A member's control takes such a frame and opens no new roster:
//! nothing to apply, and no refusal.
//!
//! The core changes a creator's lane list only through its own volunteer lanes (its
//! `set_resume_lanes` is crate-private), so a list-only frame cannot be made here. The member's
//! side is driven with the frame kind that takes the same branch: a roster frame the core opens
//! to no new roster (its last roster frame again).

use super::*;

/// What the hub's lane-list pass sent: each member and its message.
fn pass(room: &mut Room, reseal: &mut dyn FnMut(&mut MemberControl, &mut [u8]) -> Option<usize>) -> (usize, Vec<(Id, Vec<u8>)>) {
    let mut sent = Vec::new();
    let told = room.hub.reseal_lanes(reseal, &mut |to, message| {
        if let Some(message) = message { sent.push((*to, message.to_vec())); }
        true
    });
    (told, sent)
}

/// The member at `at` reads `frame` on its control channel: its answer, and what it sent.
fn read(room: &mut Room, at: usize, frame: &[u8]) -> (Result<(), &'static str>, usize) {
    let (now, member, mut sent) = (room.now, &mut room.members[at], 0);
    let done = member.pairs.control(frame, member.room, now, &mut noise, &mut |_, _| { sent += 1; true });
    (done, sent)
}

#[test]
fn the_lane_pass_reaches_the_members_and_a_roster_frame_with_no_new_roster_is_no_refusal() {
    let mut room = Room::of(3);
    // The lane list did not change: the product's pass sends nothing, at no cost.
    assert_eq!(pass(&mut room, &mut |control, out| control.reseal_lanes(out)), (0, Vec::new()));

    // B's roster frame of the next change, kept as it went out (the room's held channel).
    let b = room.members[1].id;
    room.held = Some((b, Vec::new()));
    room.leave(2);
    let (_, frames) = room.held.take().unwrap();
    let roster = frames.iter().map(|message| message[1..].to_vec()).find(|frame| frame.starts_with(ROSTER_HEADER)).expect("B's roster frame");
    for message in &frames { assert_eq!(read(&mut room, 1, &message[1..]).0, Ok(())); }
    let (generation, links) = (room.members[1].pairs.roster.map(|roster| roster.generation()), room.links());

    // The hub's pass: a frame from a member's control goes out to that member on the control
    // channel, as a roster; none from the others' controls, none to them.
    let (told, sent) = pass(&mut room, &mut |control, out| {
        (control.grant().member == b).then(|| { out[..roster.len()].copy_from_slice(&roster); roster.len() })
    });
    assert_eq!(told, 1);
    assert_eq!(sent.len(), 1);
    let (to, message) = &sent[0];
    assert_eq!((*to, message[0]), (b, CONTROL_MESSAGE), "to that member, on the control channel");
    assert!(message[1..].starts_with(ROSTER_HEADER), "the roster frame's kind");

    // B reads it: no new roster, so nothing applied, nothing sent, no refusal, nothing ended.
    let message = message.clone();
    assert_eq!(read(&mut room, 1, &message[1..]), (Ok(()), 0), "no refusal and nothing sent");
    assert_eq!(room.members[1].pairs.roster.map(|roster| roster.generation()), generation, "the roster stands");
    assert_eq!(room.links(), links, "every link stands");
    assert!(room.ended.is_empty() && room.retired.is_empty());
    // A retired seat is asked nothing.
    for seat in &mut room.hub.seats { seat.retired = true; }
    assert_eq!(pass(&mut room, &mut |_, _| panic!("a retired seat's control is not asked")).0, 0);
}
