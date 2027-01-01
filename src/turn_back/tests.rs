use super::*;

/// Cancelled or failed, and the attempt closed.
fn ended(visit: u64) -> TurnBack {
    let back = TurnBack::new();
    back.hold(visit);
    assert!(back.refuse());
    back.settle();
    back
}

#[test]
fn a_cancelled_entry_goes_to_the_main_menu_and_opens_the_panel_once() {
    let back = ended(7);
    assert!(back.take(7) && !back.take(7), "the parent leaves once");
    // The main menu fades in: the game does not let a panel open yet.
    assert!(!back.wants_open(false, 1_000) && !back.wants_open(false, 1_900));
    assert!(back.wants_open(true, 2_000));
    back.opening(2_000);
    assert!(!back.wants_open(true, 2_016), "one command");
    assert!(back.land() && !back.land(), "the page is chosen once");
    // The player closes the panel: it stays closed.
    assert!(!back.wants_open(true, 9_000) && !back.land());
    assert!(!back.idle(), "the typed code is still there for the next press");
    // He joins again, and cancels again.
    back.left_main();
    assert!(back.idle());
    back.hold(8);
    assert!(back.refuse());
    back.settle();
    assert!(back.take(8) && back.wants_open(true, 20_000));
    back.opening(20_000);
    assert!(back.land());
}

#[test]
fn the_parent_leaves_only_after_the_attempt_is_over() {
    let back = TurnBack::new();
    back.hold(7);
    back.settle();
    assert!(!back.take(7), "the search still runs");
    assert!(back.refuse() && back.refuse() && back.refused());
    assert!(!back.take(7), "its sockets are still open");
    back.settle();
    assert!(!back.refused() && !back.take(8), "another visit");
    assert!(back.take(7));
}

#[test]
fn a_room_that_came_about_never_leads_back() {
    let back = TurnBack::new();
    back.hold(7);
    back.release();
    // The room closes later, or the connection is lost, in the Rooms List or in a lobby.
    assert!(!back.refuse() && !back.refused() && back.idle());
    back.settle();
    assert!(!back.take(7) && !back.wants_open(true, 1_000) && !back.land());
    // No entry of the panel: a kept room, or Local Wireless opened by the player.
    assert!(!TurnBack::new().refuse());
}

#[test]
fn a_menu_that_does_not_let_the_panel_open_is_left_alone() {
    let back = ended(7);
    assert!(back.take(7));
    assert!(!back.wants_open(false, 5_000));
    assert!(!back.wants_open(false, 5_000 + GIVE_UP_MS) && back.idle());
    assert!(!back.wants_open(true, 5_001 + GIVE_UP_MS) && !back.land());
    // The panel took the command and did not open.
    let back = ended(7);
    assert!(back.take(7) && back.wants_open(true, 5_000));
    back.opening(5_000);
    assert!(!back.wants_open(true, 4_999 + OPENING_MS) && !back.idle());
    assert!(!back.wants_open(true, 5_000 + OPENING_MS) && back.idle() && !back.land());
    // The player chose a tile first.
    let back = ended(7);
    assert!(back.take(7) && !back.wants_open(false, 5_000));
    back.left_main();
    assert!(!back.wants_open(true, 5_100) && !back.land() && back.idle());
}

/// He was faster and opened the panel himself.
#[test]
fn a_panel_the_player_opened_first_shows_the_same_page() {
    let back = ended(7);
    assert!(back.take(7) && back.land() && !back.wants_open(true, 1_000));
}

#[test]
fn an_unknown_game_keeps_the_rooms_list() {
    let back = TurnBack::new();
    back.disable();
    back.hold(7);
    assert!(!back.refuse() && !back.take(7) && back.idle());
}

fn part<'a>(source: &'a str, from: &str, to: &str) -> &'a str {
    let rest = &source[source.find(from).unwrap_or_else(|| panic!("{from}"))..];
    &rest[..rest.find(to).unwrap()]
}

/// The runtime only builds for the Switch: its use of these rules, by source.
#[test]
fn the_runtime_goes_back_by_these_rules() {
    let editor = include_str!("../runtime/editor.rs");
    // Only the panel's own entries; a kept room holds its parent by another way.
    assert!(part(editor, "fn entered_local(", "\n}\n").contains("BACK.hold(visit.get());"));
    assert!(!part(editor, "fn hold_native(", "\n").contains("BACK"));
    assert!(part(editor, "fn release_native(", "\n}\n").contains("BACK.release();"));
    // B is no longer read, and the parent still waits.
    let refuse = part(editor, "fn refuse_native(", "\n}\n");
    assert!(refuse.contains("if BACK.refuse() { crate::p2p::cancel::CANCEL.disarm(); } else { release_native(); }"));
    // The words are in the panel before the parent goes.
    let turn = part(editor, "fn turn_back(", "\n    }\n");
    assert!(turn.find("self.set_labels(").unwrap() < turn.find("BACK.settle();").unwrap());

    let worker = include_str!("../runtime.rs");
    assert!(part(worker, "fn room_error(", "\n}\n").contains("editor::refuse_native();"));
    assert!(worker.contains("if let Some(reason)=failure { editor::refuse_native(); room_status::publish(Status::Failed(reason)); }"));
    let over = "if session.is_none() && attempt.is_none() && editor.turn_back() {";
    assert!(worker.find("c.leave(); }").unwrap() < worker.find(over).unwrap());

    let scene = include_str!("../runtime/local_scene.rs");
    let frame = part(scene, "unsafe extern \"C\" fn frame(", "\n}\n");
    assert!(frame.find("BACK.take(visit.get())").unwrap() < frame.find("CANCEL.poll(").unwrap());
    let install = part(scene, "pub(super) fn install()", "\n}\n");
    assert!(install.contains("(0x232c700, 0x27a5d74a)") && install.contains("super::editor::BACK.disable();"));
    assert!(part(scene, "unsafe fn eden_connect_main_exit(", "\n}\n").contains("super::editor::BACK.left_main();"));

    // The panel: the hooks it had, and no lock or press beyond them.
    let panel = include_str!("../runtime/dashboard.rs");
    let open = part(panel, "unsafe fn open_by_itself(", "\n}\n");
    assert!(open.contains("wants_open(") && open.contains("PICK.load(") && !open.contains("lock"));
    let hook = part(panel, "unsafe fn eden_connect_dashboard_frame(", "\n}\n");
    assert!(hook.contains("open_by_itself(") && hook.contains("editor::BACK.land()"));
    assert!(include_str!("../../CHANGELOG.md").contains("**A join you cancel, or one that fails, brings you back to Smash Switch Connect**"));
}

/// The Bridge can end a search whose parent is held. Nothing else would let that parent go.
#[test]
fn a_search_ended_by_the_take_export_lets_the_held_parent_go() {
    let take = part(include_str!("../runtime.rs"), "crate::take::MAILBOX.take() {", "\n        }\n");
    assert!(take.contains("let search = matches!(op, crate::take::Op::Leave) && facts.room == crate::take::Room::CodeSearch;"));
    let back = take.find("if search && attempt.is_none() { editor::refuse_native(); }").expect("the parent goes back");
    assert!(take.find("take_op(op,").unwrap() < back);
}

/// The service's steps write the message under the reason; the panel's own frame ends the reason.
#[test]
fn the_runtime_keeps_the_reason_by_these_rules() {
    let editor = include_str!("../runtime/editor.rs");
    let turn = part(editor, "fn turn_back(", "\n    }\n");
    assert!(turn.find("self.reason = room_status::failure();").unwrap() < turn.find("self.set_labels(").unwrap());
    assert!(turn.contains("needs_player("), "an error the service reported meanwhile is kept");
    assert_eq!(editor.matches("self.reason = ").count(), 1, "nothing of the service writes it");
    assert!(part(editor, "fn set_labels(", "\n    }\n").contains("message, reason: self.reason,"));
    assert!(part(editor, "fn leave_page(", "\n}\n").contains("BACK.page_left();"));

    let panel = include_str!("../runtime/dashboard.rs");
    assert!(part(panel, "unsafe fn paint_status(", "\n}\n").contains("model::line(page, rows.get(index), view, &editor::BACK, now)"));
    let hook = part(panel, "unsafe fn eden_connect_dashboard_frame(", "\n}\n");
    let press = hook.find("if edge&(A|B|UP|DOWN|LEFT|RIGHT)!=0 {editor::BACK.pressed();}").unwrap();
    assert!(press < hook.find("editor::BACK.land()").unwrap());
}

/// Why a room ended stands on the Rooms List and in the waiting room, in the room worker's own line.
#[test]
fn a_rooms_end_reason_has_a_line_of_its_own() {
    let room = include_str!("../runtime/room_status.rs");
    assert!(part(room, "pub(super) fn screen_line(", "\n}\n").contains("LINE.try_lock()"));
    assert_eq!(room.matches("*guard = ").count(), 1);
    // The service's messages go to the panel's labels only.
    let editor = include_str!("../runtime/editor.rs");
    for writer in ["fn publish(", "fn set_labels(", "fn open_quickplay(", "fn open_failed("] {
        assert!(!part(editor, writer, "\n    }\n").contains("room_status::"), "{writer}");
    }
}

/// A service that connects again renews the form under the open page. The typed code is for the next
/// **Join Room** there: only leaving the page forgets it, as the room or the main menu does below.
#[test]
fn a_service_that_connects_again_keeps_the_typed_code() {
    let editor = include_str!("../runtime/editor.rs");
    let renewed = part(editor, "if self.visit!=visit {", "\n        }\n");
    let (every, left) = renewed.split_once("_ if LEAVE.swap(false, Ordering::AcqRel) => {").expect("the page is left");
    let (left, kept) = left.split_once("Form::Settings =>").unwrap();
    assert!(!every.contains("self.tried"), "a renewed form keeps the code");
    assert!(left.contains("erase(&mut self.tried);"), "leaving the page forgets it");
    assert!(!kept.contains("self.tried"));
    assert!(every.contains("erase(&mut self.password);"), "no password outlives its form");
    assert!(editor.contains("if !self.submitted && !self.tried.is_empty() && BACK.idle() { erase(&mut self.tried); }"));
}
