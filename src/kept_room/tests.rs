use super::*;
use crate::ldn::State;
use crate::local_mode::{LocalMode, NativeExit};
use crate::model::CONTROL_MESSAGE;
use eden_mainline_adapter::secure::wire_view::PairKind;
use std::num::NonZeroU64;

/// The scene hook's order: the worker armed the room on its last pass, and the hook keeps it
/// before the visit ends. The socket is usable at every step.
fn leave(mode: &LocalMode, room: Option<NonZeroU64>) {
    mode.kept.arm(room.map(|room| (room.get(), false)));
    assert!(mode.permits(room));
    mode.kept.exit();
    assert!(mode.permits(room));
    mode.exit();
    assert!(mode.permits(room));
}

/// A room in Local Wireless whose visit just ended, kept.
fn kept() -> (LocalMode, Option<NonZeroU64>) {
    let mode = LocalMode::new();
    mode.enter();
    let room = mode.visit();
    leave(&mode, room);
    (mode, room)
}

#[test]
fn a_kept_room_uses_its_socket_at_the_main_menu_and_goes_on_in_the_next_visit() {
    let (mode, room) = kept();
    assert!(mode.permits(room) && mode.kept.held() && mode.visit().is_none());
    mode.enter();
    let next = mode.visit().unwrap();
    assert!(mode.kept.enter(next.get()) && !mode.kept.enter(next.get()));
    assert!(mode.permits(room) && mode.permits(Some(next)) && !mode.kept.held());
    assert_eq!(mode.current(room.unwrap()), next);
    // That visit ends like any other. The room can then be kept once more.
    leave(&mode, room);
    mode.enter();
    let third = mode.visit().unwrap();
    assert!(mode.kept.enter(third.get()) && mode.permits(room) && !mode.permits(Some(next)));
    // Not armed, it ends with the visit.
    mode.kept.arm(None);
    mode.kept.exit();
    mode.exit();
    assert!(!mode.permits(room) && !mode.permits(Some(third)) && !mode.kept.held());
    // Its last visit is still known, for the good-bye that the end of a visit allows.
    assert_eq!(mode.current(room.unwrap()), third);
}

#[test]
fn another_choice_lets_the_room_say_good_bye_and_another_scene_silences_it_at_once() {
    let (mode, room) = kept();
    mode.kept.ask();
    assert!(mode.permits(room) && mode.kept.held() && mode.kept.phase() == Phase::Asked);
    mode.kept.cut();
    assert!(!mode.permits(room) && mode.kept.held() && mode.kept.phase() == Phase::Cut);
    // No visit takes a room that is ending, and only its closing ends the hold.
    mode.enter();
    assert!(!mode.kept.enter(mode.visit().unwrap().get()) && !mode.permits(room));
    assert!(!mode.kept.free() && !mode.kept.held() && !mode.permits(room));
    // One that ended while the next visit already waited for it says so.
    let (mode, room) = kept();
    mode.enter();
    assert!(mode.kept.enter(mode.visit().unwrap().get()) && mode.kept.free() && !mode.permits(room));
    // Without a kept room the hooks change nothing.
    mode.kept.ask();
    mode.kept.cut();
    assert_eq!(mode.kept.phase(), Phase::Free);
}

#[test]
fn a_closing_room_is_neither_returnable_nor_free_for_online() {
    let (mode, room) = kept();
    assert!(!mode.kept.close(|| {
        assert!(mode.kept.held() && mode.permits(room), "the good-bye may go out");
        mode.enter();
        assert!(!mode.kept.enter(mode.visit().unwrap().get()));
        assert!(mode.kept.held() && !mode.permits(room), "the next parent stops the drain");
    }));
    assert!(!mode.kept.held() && !mode.permits(room));

    // If the parent got there first, the worker still owes it exactly one release.
    let (mode, room) = kept();
    mode.enter();
    assert!(mode.kept.enter(mode.visit().unwrap().get()));
    assert!(mode.kept.close(|| assert_eq!(mode.kept.phase(), Phase::Bound)));
    assert!(!mode.kept.free() && !mode.permits(room));
}

/// The scene calls as Eden logged them on 2026-12-31 (seat keep034-xp1a): Local Wireless ends, the
/// main menu's parent, the main menu is up, and 45 ms later the parent 0x50b7a78, which follows
/// every main menu, at boot too. It is no choice of the player's. Leaving starts with the main
/// menu's own end.
#[test]
fn the_parent_that_follows_every_main_menu_does_not_end_a_kept_room() {
    #[derive(Clone, Copy)]
    enum Call { MainParent, MainUp, MainLeft, Companion, LocalParent, OtherParent }
    use Call::*;
    let play = |calls: &[Call]| {
        let (mode, room) = kept();
        let mut at_main = false;
        for call in calls {
            match call {
                MainParent | LocalParent => mode.kept.parent(true, at_main),
                Companion | OtherParent => mode.kept.parent(false, at_main),
                MainUp => at_main = true,
                MainLeft => at_main = false,
            }
        }
        (mode.permits(room), mode.kept.phase())
    };
    assert_eq!(play(&[MainParent, MainUp, Companion]), (true, Phase::Kept));
    assert_eq!(play(&[MainParent, MainUp, Companion, MainLeft, LocalParent]), (true, Phase::Kept));
    assert_eq!(play(&[MainParent, MainUp, Companion, MainLeft, OtherParent]), (false, Phase::Cut));
    // Another scene in the main menu's place.
    assert_eq!(play(&[OtherParent]), (false, Phase::Cut));
}

#[test]
fn every_rule_that_ends_a_kept_room() {
    let end = |phase, last, now, other, io| ended(phase, 1_000, last, now, other, io);
    assert_eq!(end(Phase::Kept, 60_900, 60_999, false, true), None);
    assert_eq!(end(Phase::Kept, 60_900, 61_000, false, true), Some("timeout"));
    assert_eq!(end(Phase::Bound, 60_900, 61_000, false, true), Some("timeout"));
    assert_eq!(end(Phase::Kept, 5_000, 7_000, false, true), None);
    assert_eq!(end(Phase::Kept, 5_000, 7_001, false, true), Some("sleep"));
    assert_eq!(end(Phase::Kept, 5_000, 4_999, false, true), Some("sleep"));
    assert_eq!(end(Phase::Kept, 5_000, 5_010, true, true), Some("new_room"));
    assert_eq!(end(Phase::Kept, 5_000, 5_010, false, false), Some("io"));
    for phase in [Phase::Asked, Phase::Cut] { assert_eq!(end(phase, 5_000, 5_010, false, true), Some("menu")); }
}

#[test]
fn only_a_lost_lobby_keeps_the_room() {
    // Joined, never in a lobby: the player went back to the main menu.
    let mut lobby = Lobby::default();
    lobby.observe(false, 10, 9);
    assert!(!lobby.lost());
    // In a lobby, then the game's error and the main menu: the last list is older.
    lobby.observe(true, 20, 9);
    lobby.observe(false, 30, 9);
    assert!(lobby.lost());
    // Left by choice: the Rooms List was drawn since.
    lobby.observe(true, 40, 9);
    lobby.observe(false, 50, 45);
    assert!(!lobby.lost());
}

/// The plan's open question: the exit of the lost lobby does not end the kept room at the first
/// Rooms List frame. The room is out of the session meanwhile, and comes back as a new admission.
#[test]
fn the_lost_lobbys_exit_does_not_follow_the_room_into_the_next_visit() {
    use crate::ldn::State::{Connected, Created};
    for (import, state) in [(12, Connected), (1, Connected), (26, Created), (1, Created)] {
        let mut exit = NativeExit::default();
        exit.observe(5, import, state, 4);
        // Even without a pass in between, the new epoch is not the old one's.
        assert!(!exit.should_leave(true, 6, 9, false));
        assert!(!exit.should_leave(false, 5, 9, false));
        assert!(!exit.should_leave(true, 5, 10, false));
    }
}

#[test]
fn a_kept_host_drops_the_games_messages_and_no_control() {
    let pair = |kind: PairKind| {
        let mut message = vec![0; 1 + MEMBER_ID + 40];
        (message[0], message[1 + MEMBER_ID + 5]) = (PAIR_MESSAGE, kind as u8);
        message
    };
    assert_eq!(PairKind::Stream as u8, STREAM);
    assert!(game(&[5, 0]) && game(&[6, 1]) && game(&pair(PairKind::Stream)));
    // Hand-over votes, paths and acknowledgements between two members go on. `Data` is
    // numbered: a gap would end that pair for good.
    for kind in [PairKind::Data, PairKind::Offer, PairKind::Accept, PairKind::DeliveryAck, PairKind::Authority, PairKind::DrainAck] {
        assert!(!game(&pair(kind)), "{}", kind as u8);
    }
    assert!(!game(&[1]) && !game(&[CONTROL_MESSAGE, 1]) && !game(&[]));
}

#[test]
fn the_text_fits_the_panel_over_the_main_menu() {
    assert_eq!(crate::service_notice::Notice::own(TEXT).as_str(), TEXT);
}

fn part<'a>(source: &'a str, from: &str, to: &str) -> &'a str {
    let rest = &source[source.find(from).unwrap_or_else(|| panic!("{from}"))..];
    &rest[..rest.find(to).unwrap_or_else(|| panic!("{to}"))]
}

/// The coordinator's decision of 2026-12-31, for the operator's hand-over: a creator that leaves
/// its lobby and goes on to the main menu, or further, does not end the hand-over it waits on.
#[test]
fn a_leaving_creators_hand_over_goes_on_outside_local_wireless_and_holds_online_back() {
    let mode = LocalMode::new();
    mode.enter();
    let room = mode.visit();
    mode.kept.arm(room.map(|room| (room.get(), true)));
    mode.kept.exit();
    mode.exit();
    assert!(mode.permits(room) && mode.kept.held() && mode.kept.phase() == Phase::Leaving);
    // A tile, an offline scene and Local Wireless again change nothing; no visit takes the room.
    mode.kept.ask();
    mode.kept.cut();
    mode.enter();
    assert!(!mode.kept.enter(mode.visit().unwrap().get()));
    assert!(mode.permits(room) && mode.kept.held() && mode.kept.phase() == Phase::Leaving);
    // Its end lets a service open. Online itself never opens over it.
    mode.kept.silence();
    assert!(!mode.permits(room) && mode.kept.phase() == Phase::Cut);
    assert!(!mode.kept.free() && !mode.kept.held());
    // Bounded by the hand-over's own twenty seconds, and here by the kept room's minute.
    use crate::p2p::{handover::{exit, Exit}, pairs::{Handover, HAND_OVER_MS}};
    let waits = |state, now| exit(false, true, true, Some(state), 1_000, now);
    assert_eq!(waits(Handover::Running, 1_000 + HAND_OVER_MS), Exit::Stay);
    assert_eq!(waits(Handover::Running, 1_001 + HAND_OVER_MS), Exit::Leave("timeout"));
    assert_eq!(waits(Handover::Done, 1_100), Exit::Leave("done"));
    assert_eq!(waits(Handover::Cancelled, 1_100), Exit::Leave("cancelled"));
    assert_eq!(ended(Phase::Leaving, 1_000, 5_000, 5_010, false, true), None);
    assert_eq!(ended(Phase::Leaving, 1_000, 60_990, 61_000, false, true), Some("timeout"));
    assert_eq!(ended(Phase::Leaving, 1_000, 5_000, 5_010, true, true), Some("new_room"));
}

#[test]
fn the_runtime_carries_a_leaving_creators_hand_over_to_its_end() {
    let parked = include_str!("../runtime/parked.rs");
    let arm = part(parked, "fn arm(", "\n}\n");
    assert!(arm.contains("(crate::p2p::handover::retires(search.handing().0), search.waiting(), "));
    // The same exit rule as at the Rooms List, after the room's own turn.
    let served = part(parked, "fn service(", "\n    }\n");
    assert!(served.find("room_turn(search, server);").unwrap() < served.find("search.exit(true, ").unwrap());
    // The attempt is abandoned only where the room's socket may not be used.
    let transfer = part(include_str!("../runtime/p2p.rs"), "fn transfer(", "\n    }\n");
    assert!(transfer.contains("if !local_scene::MODE.permits(Some(self.visit)) {"));
    let scene = include_str!("../runtime/local_scene.rs");
    assert!(part(scene, "unsafe fn eden_connect_main_exit(", "\n}\n").contains("if sequence >> 24 == 7 { MODE.kept.silence(); }"));
    let input = part(include_str!("../runtime/dashboard.rs"), "unsafe fn eden_connect_selector_input(", "\n}\n");
    assert!(input.find("super::parked::handing()").unwrap() < input.find("allow_online_decision(").unwrap());
}

/// 0.3.4: the creator went from the Rooms List to the main menu without a Smash lobby. The room
/// is handed over there as after a lobby exit.
#[test]
fn a_creator_that_leaves_with_a_member_in_the_room_hands_it_over_without_a_lobby() {
    // (lobby lost, hand-over running, leaving waits on it, a member could take the room)
    for (case, kept) in [
        ((false, false, false, true), Some(true)),
        // Nobody in the room, a guest that backs out, somebody in it who cannot move again.
        ((false, false, false, false), None),
        // Out of a lost lobby the room keeps its player's place, also its creator's.
        ((true, false, false, true), Some(false)),
        ((true, false, false, false), Some(false)),
        // One hand-over: the leaving that waits goes on with it.
        ((false, true, true, true), Some(true)),
        ((true, true, true, true), Some(true)),
        ((true, true, false, true), None),
    ] {
        let (lost, running, waiting, heirs) = case;
        assert_eq!(keeps(lost, running, waiting, heirs), kept, "{case:?}");
    }
    // It begins on the kept room's first pass, by the exit rule of the Rooms List.
    use crate::p2p::{handover::{exit, Exit}, pairs::Handover};
    assert_eq!(exit(true, true, false, None, 0, 1_000), Exit::Begin);
    // Everybody left in between: nothing to hand over, the room closes.
    assert_eq!(exit(true, false, false, None, 0, 1_000), Exit::Leave(""));
    assert_eq!(exit(true, true, true, Some(Handover::Running), 1_000, 2_000), Exit::Stay);
    let parked = include_str!("../runtime/parked.rs");
    let arm = part(parked, "fn arm(", "\n}\n");
    assert!(arm.contains("search.hands_over(server.member_count() > 1)") && arm.contains("kept_room::keeps("));
    assert!(part(parked, "fn service(", "\n    }\n").contains("search.exit(true, guests, "));
}

/// The runtime only builds for the Switch: its use of these rules, by source.
#[test]
fn the_runtime_keeps_the_room_by_these_rules() {
    let scene = include_str!("../runtime/local_scene.rs");
    // The parent waits before the room is taken, so the worker's release cannot come first.
    let enter = part(scene, "fn begin_visit(", "\n}\n");
    assert!(enter.find("hold_native(visit)").unwrap() < enter.find("MODE.kept.enter(").unwrap());
    let parent = part(scene, "unsafe fn eden_connect_parent_entry(", "\n}\n");
    assert!(parent.contains("MODE.kept.parent(table == base + MAIN_TABLE || table == base + TABLE, main_menu());"));
    let panel = include_str!("../runtime/dashboard.rs");
    assert!(part(panel, "unsafe fn eden_connect_selector_input(", "\n}\n").contains("super::parked::ask();"));
    assert!(part(panel, "fn open_picker(", "\n}\n").contains("super::parked::ask();"));
    // No online service opens before the room is closed.
    let switch = include_str!("../runtime/quickplay/switch.rs");
    assert!(part(switch, "fn start() -> bool {", "\n}\n").contains("|| super::super::parked::held()"));
    // A creator that is back admits again in its new visit.
    let admit = part(include_str!("../runtime/p2p.rs"), "fn may_admit(", "\n    }\n");
    assert!(admit.contains("MODE.current(self.visit)") && !admit.contains("self.visit.get()"));
    let parked = include_str!("../runtime/parked.rs");
    let exit = part(scene, "fn end_visit(", "\n}\n");
    assert!(exit.find("MODE.kept.exit();").unwrap() < exit.find("MODE.exit();").unwrap());
    // The worker sees the end of the visit although the room's socket stays usable.
    assert!(scene.contains("fn active() -> bool { room_visit().is_some_and(|room| MODE.visit() == Some(room)) }"));
    let served = part(parked, "fn service(", "\n    }\n");
    assert!(served.contains("client.tick_room(normal_io, |_, _| None)") && !served.contains("forward_transit"));
    let worker = include_str!("../runtime.rs");
    // The good-bye of a creator whose search is gone does not wait in that search's queue.
    let good_bye = part(worker, "fn close_creator(", "\n}\n");
    assert!(good_bye.find("stop_discovery()").unwrap() < good_bye.find("server.close_ordered(").unwrap());
    assert!(worker.find("parked::keep(").unwrap() < worker.find("parked::turn(").unwrap());
    assert!(worker.contains("let p2p_failure = if full && kept.is_none() {"));
}

/// What the parent sees while everything goes well: the lobby closes, the room is kept and
/// ready, the worker admits it.
fn sight(room: Phase) -> Sight { Sight { gone: true, quiet: true, called: false, room, ready: true, held: false, admitted: true } }

#[test]
fn direct_guards_cover_the_native_decision_and_restart() {
    let scene = include_str!("../runtime/local_scene.rs");
    let guards = part(scene, "let direct = ", ".into_iter()");
    let offsets: Vec<_> = guards.split("(0x").skip(1).map(|entry|
        usize::from_str_radix(entry.split_once(',').unwrap().0, 16).unwrap()).collect();
    for site in [0x2330fc0, 0x2330fc4, 0x2330a4c, 0x2330bb8, 0x2330bf4, 0x2330c0c, 0x2330e0c, 0x232d258, 0x232d270] {
        assert!(offsets.iter().any(|&start| (start..start + 64).contains(&site)), "unguarded native decision at {site:#x}");
    }
    assert!(guards.contains("TABLE + 0x70") && guards.contains("base + MESSAGE"));
}

#[test]
fn direct_words_stay_off_between_lobby_pages() {
    let way = Direct::new();
    assert!(way.takes(3, false, true, 0));
    let pages = Sight { gone: false, quiet: false, ..sight(Phase::Free) };
    for now in [16, 32, 8_000, 20_000] {
        assert_eq!(way.step(pages, now), Step::Wait);
        assert!(!way.words(), "a fully black fade between two Results pages is not the return");
    }
    assert_eq!(way.step(Sight { quiet: false, ..sight(Phase::Free) }, 20_016), Step::Wait);
    assert!(way.words(), "the lobby has gone; the session may still be closing");
    assert_eq!(way.step(sight(Phase::Free), 20_032), Step::Leave);
    assert!(way.words());
    way.cancel();
    assert!(!way.words());
}

#[test]
fn a_lost_lobby_goes_straight_back_to_the_rooms_list() {
    let way = Direct::new();
    assert_eq!(way.step(sight(Phase::Free), 0), Step::Stock);
    // The game is told to leave for the main menu, in a visit whose room is kept.
    assert!(way.takes(3, false, true, 1_000) && way.active() && way.words());
    assert!(way.takes(3, false, false, 1_010), "the same error again");
    // Not before the lobby's scenes, session and network are gone.
    assert_eq!(way.step(Sight { quiet: false, ..sight(Phase::Free) }, 2_000), Step::Wait);
    assert_eq!(way.step(sight(Phase::Free), 3_000), Step::Leave);
    assert!(way.words() && way.active());
    // A member on its way to the new host has its seat again first.
    assert_eq!(way.step(Sight { ready: false, ..sight(Phase::Kept) }, 3_100), Step::Wait);
    assert_eq!(way.step(sight(Phase::Kept), 3_500), Step::Enter);
    assert_eq!(way.step(Sight { held: true, admitted: false, ..sight(Phase::Bound) }, 3_600), Step::Wait);
    assert_eq!(way.step(sight(Phase::Bound), 3_700), Step::Rooms);
    // The parent is the game's again; the words stay until the list is drawn.
    assert!(!way.active() && way.words() && way.step(sight(Phase::Bound), 3_800) == Step::Stock);
    way.landed();
    assert!(!way.words());
    assert_eq!((way.told(), way.told()), (Some((true, 2_700)), None));
    // And again.
    assert!(way.takes(3, false, true, 9_000) && way.step(sight(Phase::Free), 9_100) == Step::Leave);
}

#[test]
fn only_a_kept_rooms_way_to_the_main_menu_is_taken() {
    // (level, the parent already leaves, the room is kept)
    for case in [(3, false, false), (2, false, true), (1, false, true), (0, false, true), (3, true, true)] {
        let way = Direct::new();
        assert!(!way.takes(case.0, case.1, case.2, 1_000) && !way.active() && !way.words(), "{case:?}");
        assert_eq!(way.step(sight(Phase::Free), 1_100), Step::Stock);
    }
    // Only the worker's word for a lost lobby counts, not a creator's own leaving.
    let mode = LocalMode::new();
    mode.enter();
    let room = mode.visit().unwrap().get();
    assert!(!mode.kept.keeps_place());
    mode.kept.arm(Some((room, true)));
    assert!(!mode.kept.keeps_place());
    mode.kept.arm(Some((room, false)));
    assert!(mode.kept.keeps_place());
    mode.kept.arm(None);
    assert!(!mode.kept.keeps_place());
}

/// The same room through three changes of its host: each time the game loses its lobby, the room
/// is kept and the player is straight back at the Rooms List.
#[test]
fn the_way_straight_back_works_after_every_change_of_the_host() {
    let (mode, way) = (LocalMode::new(), Direct::new());
    mode.enter();
    let room = mode.visit();
    for (round, heirs) in [(1u64, false), (2, true), (3, false)] {
        let at = round * 100_000;
        // A guest, or the host of a room it took over, in a lobby that is lost.
        let leaving = keeps(true, false, false, heirs).unwrap();
        mode.kept.arm(Some((room.unwrap().get(), leaving)));
        assert!(mode.kept.keeps_place(), "{round}");
        assert!(way.takes(3, false, mode.kept.keeps_place(), at));
        assert_eq!(way.step(sight(Phase::Free), at + 100), Step::Leave);
        mode.kept.exit();
        mode.exit();
        assert!(mode.permits(room) && mode.kept.phase() == Phase::Kept);
        assert_eq!(way.step(sight(mode.kept.phase()), at + 200), Step::Enter);
        mode.enter();
        assert!(mode.kept.enter(mode.visit().unwrap().get()) && mode.permits(room));
        assert_eq!(way.step(Sight { held: false, admitted: true, ..sight(Phase::Bound) }, at + 300), Step::Rooms);
        way.landed();
        assert_eq!(way.told().map(|(list, _)| list), Some(true), "{round}");
        assert!(!way.active() && !way.words());
    }
}

#[test]
fn the_black_screen_always_ends() {
    let after = |stage: u8| {
        let way = Direct::new();
        assert!(way.takes(3, false, true, 1_000));
        if stage > 0 { assert_eq!(way.step(sight(Phase::Free), 1_100), Step::Leave); }
        if stage > 1 { assert_eq!(way.step(sight(Phase::Kept), 1_200), Step::Enter); }
        way
    };
    let waits = |stage| match stage {
        0 => Sight { quiet: false, ..sight(Phase::Free) },
        1 => Sight { ready: false, ..sight(Phase::Kept) },
        _ => Sight { held: true, admitted: false, ..sight(Phase::Bound) },
    };
    for stage in 0..3 {
        let way = after(stage);
        for now in (1_200..1_000 + DIRECT_MS).step_by(100) { assert_eq!(way.step(waits(stage), now), Step::Wait, "{stage}"); }
        assert_eq!(way.step(waits(stage), 1_000 + DIRECT_MS), Step::Main, "{stage}");
        assert!(!way.active() && !way.words() && way.told() == Some((false, DIRECT_MS)));
        assert_eq!(way.step(sight(Phase::Free), 20_000), Step::Stock);
        // The game asked for another scene itself.
        assert_eq!(after(stage).step(Sight { called: true, ..waits(stage) }, 1_300), Step::Main, "{stage}");
    }
    // The room ended while it was kept, or was not kept at all.
    for room in [Phase::Free, Phase::Asked, Phase::Cut, Phase::Leaving] { assert_eq!(after(1).step(sight(room), 1_300), Step::Main); }
    // The worker let the visit go without the room.
    assert_eq!(after(2).step(Sight { admitted: false, ..sight(Phase::Free) }, 1_300), Step::Main);
    // The error window stays up as long as the player likes: the time counts from OK.
    let way = after(0);
    assert_eq!(way.step(waits(0), 90_000), Step::Wait);
    assert_eq!(way.step(waits(0), 91_000), Step::Wait);
    assert_eq!((way.step(sight(Phase::Free), 92_000), way.step(sight(Phase::Free), 92_016)), (Step::Leave, Step::Main));
    assert_eq!(way.told(), Some((false, 2_016)));
    // At Results the lobby's own pages stay until the player has seen them: no black screen yet.
    let way = after(0);
    let pages = Sight { gone: false, quiet: false, ..sight(Phase::Free) };
    for now in (1_100..60_000).step_by(100) { assert_eq!(way.step(pages, now), Step::Wait); }
    assert_eq!(way.step(waits(0), 60_100), Step::Wait);
    assert_eq!((way.step(sight(Phase::Free), 60_200), way.told()), (Step::Leave, None));
    let way = after(1);
    way.cancel();
    assert!(!way.active() && !way.words());
}

/// The scene side by source: one more slot of the parent's own table and no lock; the visit ends
/// and begins by the functions the main menu's way uses; the game goes on in its own states.
#[test]
fn the_parent_takes_the_straight_way_by_these_rules() {
    let scene = include_str!("../runtime/local_scene.rs");
    assert_eq!(scene.matches("#[skyline::hook(").count(), 3, "no new code hook");
    let message = part(scene, "unsafe extern \"C\" fn message(", "\n}\n");
    assert!(message.contains("DIRECT.takes(") && message.contains("MODE.kept.keeps_place()"));
    let frame = part(scene, "unsafe extern \"C\" fn frame(", "\n}\n");
    for (step, does) in [("Wait", "return"), ("Leave", "{ end_visit(); EXITING.store(0,Release); return; }"), ("Enter", "{ begin_visit(); return; }"), ("Rooms", "unsafe { go_to(machine, NETWORK_STATE) }")] {
        assert!(frame.contains(&format!("Step::{step} => {does}")), "{step}");
    }
    assert!(part(scene, "unsafe extern \"C\" fn enter(", "\n}\n").contains("begin_visit();"));
    assert!(part(scene, "unsafe extern \"C\" fn exit(", "\n}\n").contains("end_visit();"));
    assert!(!message.contains("lock") && !frame.contains("lock"));
    // The seat is ready only while the worker holds this kept room, not from an earlier return.
    let turn = part(include_str!("../runtime/parked.rs"), "fn turn(", "\n}\n");
    assert!(turn.find("let Some(room) = kept.take()").unwrap() < turn.find("READY.store(false, Release);").unwrap());
}

/// 2026-12-31, on a Switch: a three-player match did not start, every console showed "A
/// communication error has occurred.", and the host's Close closed its room by code for
/// everybody. The game goes to the Rooms List after such an error, as after Leave, and the room
/// took the one for the other.
#[test]
fn a_lobby_the_game_ends_by_an_error_is_not_left_by_its_player() {
    let (host, guest) = ((26, State::Created), (12, State::Connected));
    for (role, (import, state)) in [("host", host), ("guest", guest)] {
        let (mut lobby, mut exit, broken) = (Lobby::default(), NativeExit::default(), Broken::new());
        lobby.observe(true, 100, 50);
        lobby.observe(true, 900, 50);
        // The game gives the match up, tells its scenes, and after Close draws the Rooms List.
        exit.observe(5, import, state, 1_000);
        broken.message(2, 1_010);
        lobby.observe(false, 1_020, 50);
        assert!(!exit.left(true, 5, 50, false), "{role}: not before the list");
        assert!(exit.left(true, 5, 2_000, false), "{role}: looks like a leaving");
        assert!(lobby.broke(broken.at()), "{role}: but the game ended it");
        // The next lobby of the same room, left by the player.
        lobby.observe(false, 2_010, 2_000);
        lobby.observe(true, 3_000, 2_900);
        exit.observe(5, import, state, 4_000);
        assert!(exit.left(true, 5, 5_000, false) && !lobby.broke(broken.at()), "{role}: a real leaving");
    }
    // The error that sends Local Wireless to the main menu is the kept room's.
    let (mut lobby, broken) = (Lobby::default(), Broken::new());
    lobby.observe(true, 100, 50);
    broken.message(3, 200);
    assert!(!lobby.broke(broken.at()));
}

#[test]
fn the_runtime_asks_for_the_games_error_before_it_takes_a_leaving() {
    let scene = include_str!("../runtime/local_scene.rs");
    assert!(part(scene, "extern \"C\" fn message(", "\n}\n").contains("BROKEN.message(level, super::dashboard::tick());"));
    let leave = part(include_str!("../runtime.rs"), "fn native_leave(", "\n}\n");
    let asks = leave.find("lobby.broke(local_scene::BROKEN.at())").expect("asks");
    assert!(asks < leave.find("search.exit(").unwrap() && asks < leave.find("should_leave(").unwrap());
    // Only a room by code: one by address ends with its lobby, as before.
    assert!(leave.contains("Session::by_code"));
}
