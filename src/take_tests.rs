use super::*;

const VISIT: u64 = 7;

fn visit(v: u64) -> Option<NonZeroU64> {
    NonZeroU64::new(v)
}

fn facts(room: Room) -> Facts {
    Facts { visit: visit(VISIT), online: false, room }
}

/// The non-test part of a source file.
fn product(source: &str) -> &str {
    source.split_once("#[cfg(test)]").map_or(source, |(head, _)| head)
}

#[test]
fn only_a_published_creator_code_is_readable_and_its_seconds_count_down() {
    let slot = Slot::new();
    assert_eq!(slot.read(1_000, visit(VISIT)).err(), Some(NO_CODE), "nothing published yet");
    slot.publish(*b"ABCD2345", 30, VISIT, 10_000);
    assert_eq!(slot.read(10_000, visit(VISIT)).ok(), Some((*b"ABCD2345", 30)));
    assert_eq!(slot.read(10_999, visit(VISIT)).ok(), Some((*b"ABCD2345", 29)), "whole seconds left");
    assert_eq!(slot.read(38_999, visit(VISIT)).ok(), Some((*b"ABCD2345", 1)));
    assert_eq!(slot.read(39_001, visit(VISIT)).err(), Some(NO_CODE), "under one second left: the code is about to change");
    assert_eq!(slot.read(50_000, visit(VISIT)).err(), Some(NO_CODE), "expired");
    assert_eq!(slot.read(10_000, visit(VISIT + 2)).err(), Some(NO_CODE), "another Local Wireless visit");
    assert_eq!(slot.read(10_000, None).err(), Some(NO_CODE));
    // The next line of the countdown refreshes it; any other line withdraws it.
    slot.publish(*b"ABCD2345", 29, VISIT, 11_000);
    assert_eq!(slot.read(11_000, visit(VISIT)).ok(), Some((*b"ABCD2345", 29)));
    slot.clear();
    assert_eq!(slot.read(11_000, visit(VISIT)).err(), Some(NO_CODE));
    slot.publish(*b"ABCD2345", 0, VISIT, 11_000);
    assert_eq!(slot.read(11_000, visit(VISIT)).err(), Some(NO_CODE), "no seconds: no valid code");
    slot.publish(*b"ABCD2345", 30, 0, 11_000);
    assert_eq!(slot.read(11_000, visit(VISIT)).err(), Some(NO_CODE), "no visit: no valid code");
    // A read that meets a write in progress does not wait: it says busy.
    slot.publish(*b"ABCD2345", 30, VISIT, 11_000);
    slot.seq.fetch_add(1, SeqCst);
    assert_eq!(slot.read(11_000, visit(VISIT)).err(), Some(BUSY));
    assert!(SLOT.read(0, visit(VISIT)).is_err(), "the export's slot starts empty");
}

#[test]
fn reading_the_code_needs_the_creator_in_local_wireless_with_no_online_service() {
    let slot = Slot::new();
    slot.publish(*b"ABCD2345", 30, VISIT, 0);
    assert_eq!(read_code(&facts(Room::CodeHost), &slot, 0).ok(), Some((*b"ABCD2345", 30)));
    for (room, result) in [(Room::CodeGuest, NO_CODE), (Room::CodeSearch, NO_CODE), (Room::None, NO_CODE), (Room::Other, NO_CODE), (Room::Service, ONLINE_SERVICE)] {
        assert_eq!(read_code(&facts(room), &slot, 0).err(), Some(result), "{room:?}");
    }
    assert_eq!(read_code(&Facts { online: true, ..facts(Room::CodeHost) }, &slot, 0).err(), Some(ONLINE_SERVICE));
    assert_eq!(read_code(&Facts { visit: None, ..facts(Room::CodeHost) }, &slot, 0).err(), Some(NOT_LOCAL_WIRELESS));
}

#[test]
fn take_ops_need_local_wireless_and_no_online_service() {
    use Room::*;
    for room in [None, CodeHost, CodeGuest, CodeSearch] {
        assert_eq!(gate_join(&facts(room)), Ok(()), "{room:?}");
    }
    assert_eq!(gate_join(&facts(Other)), Err(OTHER_ROOM));
    assert_eq!(gate_join(&facts(Service)), Err(ONLINE_SERVICE));
    for room in [CodeHost, CodeGuest, CodeSearch] {
        assert_eq!(gate_leave(&facts(room)), Ok(()), "{room:?}");
    }
    for room in [None, Other] {
        assert_eq!(gate_leave(&facts(room)), Err(NO_CODE_ROOM), "{room:?}");
    }
    assert_eq!(gate_leave(&facts(Service)), Err(ONLINE_SERVICE));
    for gate in [gate_code, gate_join, gate_leave] {
        assert_eq!(gate(&Facts { visit: Option::None, ..facts(CodeHost) }), Err(NOT_LOCAL_WIRELESS));
        assert_eq!(gate(&Facts { online: true, ..facts(CodeHost) }), Err(ONLINE_SERVICE));
    }
    // What the worker publishes is what the exports read, with the visit they read themselves.
    let context = Context::new();
    assert_eq!(context.facts(visit(VISIT)), Facts { visit: visit(VISIT), online: false, room: None });
    for room in [None, CodeHost, CodeGuest, CodeSearch, Other, Service] {
        context.publish(&Facts { visit: visit(1), online: true, room });
        assert_eq!(context.facts(visit(VISIT)), Facts { visit: visit(VISIT), online: true, room });
    }
    assert_eq!(CONTEXT.facts(Option::None).room, None, "the export's context starts empty");
}

#[test]
fn a_join_posts_the_canonical_code_once() {
    let mailbox = Mailbox::new();
    assert!(mailbox.take().is_none());
    assert_eq!(post_join(&facts(Room::None), &mailbox, b"abcd-2345"), OK);
    assert_eq!(post_join(&facts(Room::None), &mailbox, b"WXYZ-6789"), BUSY, "one waits already");
    assert_eq!(mailbox.post_leave(), BUSY);
    match mailbox.take() {
        Some(Op::Join(code)) => assert_eq!(&code, b"ABCD2345"),
        _ => panic!("no join"),
    }
    assert!(mailbox.take().is_none(), "taken once");
    assert_eq!(mailbox.code.load(SeqCst), 0, "the slot's copy is wiped");
    for bad in [&b""[..], b"ABCD234", b"ABCD-2345-6", b"ABCD_2345", &[0xffu8; 8], &[b'A'; TYPED_MAX + 1]] {
        assert_eq!(post_join(&facts(Room::None), &mailbox, bad), BAD_CODE, "{bad:?}");
    }
    assert_eq!(post_join(&facts(Room::Other), &mailbox, b"ABCD2345"), OTHER_ROOM);
    assert_eq!(post_join(&Facts { visit: Option::None, ..facts(Room::None) }, &mailbox, b"ABCD2345"), NOT_LOCAL_WIRELESS);
    assert!(mailbox.take().is_none(), "nothing was posted by a declined join");
    assert!(MAILBOX.take().is_none(), "the export's mailbox starts empty");
}

#[test]
fn leave_posts_once() {
    let mailbox = Mailbox::new();
    assert_eq!(post_leave(&facts(Room::CodeGuest), &mailbox), OK);
    assert_eq!(post_leave(&facts(Room::CodeGuest), &mailbox), BUSY);
    assert!(matches!(mailbox.take(), Some(Op::Leave)));
    assert!(mailbox.take().is_none());
    assert_eq!(post_leave(&facts(Room::None), &mailbox), NO_CODE_ROOM);
    assert!(mailbox.take().is_none());
}

#[test]
fn take_code_v1_layout_is_sixteen_bytes() {
    assert_eq!(std::mem::size_of::<CodeV1>(), 16);
    assert_eq!(std::mem::offset_of!(CodeV1, abi_version), 0);
    assert_eq!(std::mem::offset_of!(CodeV1, seconds_left), 4);
    assert_eq!(std::mem::offset_of!(CodeV1, code), 8);
    assert_eq!(ABI, 1);
    let mut code = CodeV1 { abi_version: ABI, seconds_left: 3, code: *b"ABCD2345" };
    wipe(&mut code.code);
    assert_eq!(code.code, [0; 8]);
}

#[test]
fn result_tokens_are_fixed_and_say_no_refusal() {
    let tokens: Vec<_> = (0..=9).map(token).collect();
    assert_eq!(tokens, ["ok", "not_local_wireless", "online_service", "no_code", "bad_code", "busy", "no_code_room", "bad_argument", "other_room", "unknown"]);
    assert!(tokens.iter().all(|token| !token.contains("refus")));
}

#[test]
fn exports_take_no_lock_and_write_no_log() {
    let exports = include_str!("runtime/take_exports.rs");
    let pure = product(include_str!("take.rs"));
    for source in [exports, pure] {
        for never in ["lock(", "Mutex", "RwLock", "event(", "log_only", "skyline::logging", "println", "format!", "String", "Vec<", "Box", "skyline::hook", "fs::", "{:?}"] {
            assert!(!source.contains(never), "{never}");
        }
    }
    for export in ["ssc_take_code_v1(out: *mut CodeV1) -> i32", "ssc_take_join_v1(code: *const u8, len: usize) -> i32", "ssc_take_leave_v1() -> i32"] {
        assert!(exports.contains(export), "{export}");
    }
    assert_eq!(exports.matches("#[no_mangle]").count(), 3);
    // The code reaches the caller's buffer and nothing else.
    assert_eq!(exports.matches("out.write(").count(), 1);
}

#[test]
fn the_worker_hands_take_ops_to_dispatch() {
    let runtime = include_str!("runtime.rs");
    let worker = runtime.split_once("extern \"C\" fn worker(").unwrap().1;
    let service = worker.find("editor.service(&mut scratch").unwrap();
    let publish = worker.find("crate::take::CONTEXT.publish(&facts);").unwrap();
    let take = worker.find("crate::take::MAILBOX.take()").unwrap();
    assert!(service < publish && publish < take);
    let op = runtime.split_once("fn take_op(").unwrap().1.split_once("\n}\n").unwrap().0;
    assert!(op.find("crate::take::gate_join(facts)").unwrap() < op.find("dispatch(Command::CodeJoin(text))").unwrap());
    assert!(op.find("crate::take::gate_leave(facts)").unwrap() < op.find("dispatch(Command::Leave)").unwrap());
    assert!(op.find("dispatch(Command::CodeJoin(text))").unwrap() < op.find("crate::take::wipe(&mut code)").unwrap());
    // No line of the worker's holds the code: only fixed words and a result token.
    for call in op.split("event(").skip(1) {
        let call = call.split_once('\n').unwrap().0;
        assert!(call.starts_with("\"take ") || call.starts_with("&format!(\"take "), "{call}");
        assert!(!call.contains("code") && !call.contains("text") && !call.contains("refus"), "{call}");
    }
    // Not the menu page: no editor call on this path.
    assert!(!op.contains("editor::"));
    // The creator's code is published from the status line it is shown on, before the lock and the log.
    let status = include_str!("runtime/room_status.rs");
    let store = status.split_once("pub(super) fn store(value: Status)").unwrap().1;
    assert!(store.find("take_slot(value);").unwrap() < store.find("LINE.lock()").unwrap());
    let slot = status.split_once("fn take_slot(value: Status)").unwrap().1.split_once("\n}\n").unwrap().0;
    assert!(slot.contains("Status::ByCode(Some(Shown::Code(code, true, Some(seconds))), _, true)"));
    assert!(!slot.contains("event(") && !slot.contains("log"));
}
