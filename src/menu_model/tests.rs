//! One test per table of the operator's design (MENU-FINAL-operator.md, 2026-12-29, and its
//! Addition 1), plus its navigation rules.
use super::*;

fn view() -> View {
    let mut v = View { port: 24872, region: "Auto", ..View::default() };
    v.entries[..3].copy_from_slice(&[
        Entry { name: "OpenSmash", status: Status::SignedIn },
        Entry { name: "Pando", status: Status::SignedOut },
        Entry { name: "Nintendo", status: Status::Unknown },
    ]);
    v.entry_count = 3;
    v.selected = Some(0);
    v
}

/// The page's rows as the player reads them.
fn shown(page: Page, v: &View) -> Vec<String> {
    rows(page, v).as_slice().iter().map(|row| {
        let mut buf = [0; 256];
        text(*row, v, Glyphs::FULL, &mut buf).to_owned()
    }).collect()
}

/// Design 1, "Main menu": the two columns, and Connect by changes the rows.
#[test]
fn main_menu_table() {
    let mut v = view();
    assert_eq!(shown(Page::Main, &v), ["Connect by: ◀ Room Code ▶", "Create Room", "Join Room", "Volunteering: Off", "Online Settings ›"]);
    v.connect = ConnectBy::Ip;
    assert_eq!(shown(Page::Main, &v), ["Connect by: ◀ IP Address ▶", "Room Type: ◀ Eden ▶", "Create Room", "Join Room", "Online Settings ›"]);
    // Room Type cycles Eden, OpenSmash, OpenSmash (Yuzu Room), both ways.
    let mut seen = vec![];
    for _ in 0..3 {
        let mut buf = [0; 128];
        seen.push(text(Row::RoomType, &v, Glyphs::FULL, &mut buf).to_owned());
        v.room_type = v.room_type.step(true);
    }
    assert_eq!(seen, ["Room Type: ◀ Eden ▶", "Room Type: ◀ OpenSmash ▶", "Room Type: ◀ OpenSmash (Yuzu Room) ▶"]);
    for t in [RoomType::Eden, RoomType::OpenSmash, RoomType::YuzuRoom] {
        assert_eq!(t.step(true).step(false), t);
        assert_eq!(RoomType::from_key(t.key()), Some(t));
    }
    v.connect = ConnectBy::Code;
    v.volunteering = true;
    assert_eq!(shown(Page::Main, &v)[3], "Volunteering: On");
}

/// Design 2, "Connect by IP": Create and Join; the password row goes with an OpenSmash room.
#[test]
fn connect_by_ip_table() {
    let mut v = view();
    v.address[..9].copy_from_slice(b"192.0.2.5");
    assert_eq!(shown(Page::Ip, &v), ["Your IP: 192.0.2.5", "Port: 24872", "Password", "Create"]);
    v.form = IpForm::Join;
    v.has_password = true;
    assert_eq!(shown(Page::Ip, &v), ["Host IP: 192.0.2.5", "Port: 24872", "Password: ••••", "Join"]);
    // The password row per room type.
    for (t, has) in [(RoomType::Eden, true), (RoomType::OpenSmash, false), (RoomType::YuzuRoom, true)] {
        v.room_type = t;
        assert_eq!(rows(Page::Ip, &v).as_slice().contains(&Row::Password), has, "{t:?}");
        assert_eq!(t.has_password(), has);
    }
    v.room_type = RoomType::OpenSmash;
    v.address = [0; 16];
    v.port = 39420;
    assert_eq!(shown(Page::Ip, &v), ["Host IP: not set", "Port: 39420", "Join"]);
    v.form = IpForm::Create;
    assert_eq!(shown(Page::Ip, &v)[0], "Your IP: LAN IP unknown");
    // Your IP is not editable.
    assert_eq!(press(Page::Ip, Row::YourIp, Key::A, &v), Act::None);
}

/// Design 3, "Online Settings / Signed out": Pando, and OpenSmash by QR code. Sign in via Email
/// is off until the operator decides (coordinator 13:3xZ): OpenSmash signed out shows Sign In only,
/// whatever the saved choice; its rows stay in the model behind `EMAIL_SIGN_IN`.
#[test]
fn settings_signed_out_table() {
    let mut v = view();
    v.service = Service::Pando;
    assert_eq!(shown(Page::Settings, &v)[1..], ["Service: ◀ Pando ▶", "Sign In"]);
    v.service = Service::OpenSmash;
    for via in [SignInVia::Qr, SignInVia::Email] {
        v.via = via;
        if EMAIL_SIGN_IN {
            assert_eq!(shown(Page::Settings, &v)[2], "Sign in via: ◀ QR Code ▶".replace("QR Code", if via == SignInVia::Qr { "QR Code" } else { "Email" }));
        } else {
            assert_eq!(shown(Page::Settings, &v)[1..], ["Service: ◀ OpenSmash ▶", "Sign In"]);
        }
    }
    // The design's email column, as it would read when switched on.
    let mut buf = [0; 128];
    v.via = SignInVia::Email;
    assert_eq!(text(Row::SignInVia, &v, Glyphs::FULL, &mut buf), "Sign in via: ◀ Email ▶");
    assert_eq!(text(Row::AccountPassword, &v, Glyphs::FULL, &mut buf), "Password");
}

/// The approved volunteering text shows whole in the message box while the cursor is on the
/// row: 256 units, wrapped at 17 x 24 inside the height under the Room Code page's last row.
#[test]
fn the_volunteering_text_fits_the_message_box_whole() {
    let v = view();
    let text = message(Page::Main, Some(Row::Volunteering), &v);
    assert_eq!(text, crate::p2p::volunteer::SETTING_TEXT);
    assert!(text.encode_utf16().count() <= MESSAGE_UNITS);
    assert_eq!(message(Page::Main, Some(Row::JoinRoom), &v), "");
    let mut out = [0; 2 * MESSAGE_UNITS];
    let (wrapped, lines) = crate::signin_page::wrap(text, STATUS_EM, &mut out);
    assert_eq!(wrapped.replace('\n', " "), text, "nothing is cut");
    for line in wrapped.lines() { assert!(crate::signin_page::width(line.trim_end()) <= STATUS_EM, "{line}"); }
    let rows = rows(Page::Main, &v).len();
    let (top, bottom) = crate::dashboard_layout::message_box(rows);
    assert!(lines as f32 * 24.0 <= top - bottom, "{lines} lines in {}", top - bottom);
    assert!(bottom >= crate::dashboard_layout::HELP_BAR_TOP);
}
/// Design 3, "Online Settings / Signed in", and Private revealing the room code.
#[test]
fn settings_signed_in_table() {
    let mut v = view();
    v.signed_in = true;
    v.service = Service::Pando;
    assert_eq!(shown(Page::Settings, &v)[1..], ["Service: ◀ Pando ▶", "Account: Signed in", "Sign Out"]);
    v.service = Service::OpenSmash;
    v.account = Name::new("Player");
    assert_eq!(shown(Page::Settings, &v)[1..],
        ["Service: ◀ OpenSmash ▶", "Account: Player", "Region: ◀ Auto ▶", "Room: ◀ Public ▶", "Browse Rooms", "Sign Out"]);
    v.private = true;
    assert_eq!(shown(Page::Settings, &v)[1..],
        ["Service: ◀ OpenSmash ▶", "Account: Player", "Region: ◀ Auto ▶", "Room: ◀ Private ▶", "Room Code: not set", "Browse Rooms", "Sign Out"]);
    v.code_set = true;
    assert_eq!(shown(Page::Settings, &v)[5], "Room Code: ••••••••");
    // The longest page: eight rows under the title.
    assert_eq!(rows(Page::Settings, &v).len(), MAX_ROWS);
}

/// Addition 1: Selected Service on top, unchanged while another service's settings are shown;
/// A opens the picker; the picker lists every service with its dot and words, the selected one
/// marked, and its cursor starts there.
#[test]
fn selected_service_and_picker_table() {
    let mut v = view();
    assert_eq!(shown(Page::Settings, &v)[0], "Selected Service: OpenSmash\nSigned in");
    v.service = Service::Pando;
    assert_eq!(shown(Page::Settings, &v)[0], "Selected Service: OpenSmash\nSigned in");
    assert_eq!(press(Page::Settings, Row::SelectedService, Key::A, &v), Act::Picker);
    assert_eq!(dot(Row::SelectedService, &v), Some(Status::SignedIn));
    assert_eq!(shown(Page::Picker, &v), ["OpenSmash  Signed in", "Pando  Signed out", "Nintendo  Unknown"]);
    assert!(marked(Row::Entry(0), &v) && !marked(Row::Entry(1), &v));
    assert_eq!(dot(Row::Entry(1), &v), Some(Status::SignedOut));
    v.selected = Some(1);
    assert_eq!(start(Page::Picker, &v), 1);
    assert_eq!(press(Page::Picker, Row::Entry(2), Key::A, &v), Act::Choose(2));
    assert_eq!(press(Page::Picker, Row::Entry(2), Key::Left, &v), Act::None);
    // A file row has no sign-in: no dot and no words.
    v.entries[3] = Entry { name: "Club", status: Status::NoSignIn };
    v.entry_count = 4;
    v.selected = Some(3);
    assert_eq!(shown(Page::Picker, &v)[3], "Club");
    assert_eq!(dot(Row::Entry(3), &v), None);
    assert_eq!(shown(Page::Settings, &v)[0], "Selected Service: Club");
    assert_eq!(dot(Row::SelectedService, &v), None);
    // Up to nine services (OpenSmash, Pando, four files, companion, mock, Nintendo).
    v.entry_count = MAX_ENTRIES as u8;
    assert_eq!(rows(Page::Picker, &v).len(), MAX_ENTRIES);
    assert_eq!(title(Page::Picker, &v), "SELECT ONLINE SERVICE");
}

/// Navigation: Left/Right change a value at once and never leave the page; A activates,
/// edits or cycles; B goes back one screen.
#[test]
fn left_and_right_never_leave_the_page() {
    let mut v = view();
    for (page, signed_in, private, connect) in [
        (Page::Main, false, false, ConnectBy::Code), (Page::Main, false, false, ConnectBy::Ip), (Page::Ip, false, false, ConnectBy::Ip),
        (Page::Settings, false, false, ConnectBy::Code), (Page::Settings, true, true, ConnectBy::Code), (Page::Picker, false, false, ConnectBy::Code),
    ] {
        (v.signed_in, v.private, v.connect) = (signed_in, private, connect);
        for row in rows(page, &v).as_slice() {
            for key in [Key::Left, Key::Right] {
                let act = press(page, *row, key, &v);
                assert!(matches!(act, Act::None | Act::Post(_)), "{page:?} {row:?} {key:?} {act:?}");
            }
        }
    }
    // The value rows change with Left, Right and A alike.
    for row in [Row::ConnectBy, Row::Volunteering, Row::Service, Row::SignInVia, Row::Room] {
        let a = press(Page::Settings, row, Key::A, &v);
        assert!(matches!(a, Act::Post(_)) && a == press(Page::Settings, row, Key::Left, &v) && a == press(Page::Settings, row, Key::Right, &v), "{row:?}");
    }
    assert_eq!(press(Page::Main, Row::RoomType, Key::Left, &v), Act::Post(Action::RoomTypePrev));
    assert_eq!(press(Page::Main, Row::RoomType, Key::Right, &v), Act::Post(Action::RoomTypeNext));
    assert_eq!(press(Page::Settings, Row::Region, Key::Left, &v), Act::Post(Action::RegionPrev));
    // A: by code, Create Room starts at once and Join Room opens the keypad; by IP both open page 2.
    v.connect = ConnectBy::Code;
    assert_eq!(press(Page::Main, Row::CreateRoom, Key::A, &v), Act::Post(Action::CodeCreate));
    assert_eq!(press(Page::Main, Row::JoinRoom, Key::A, &v), Act::Post(Action::CodeJoin));
    v.connect = ConnectBy::Ip;
    assert_eq!(press(Page::Main, Row::CreateRoom, Key::A, &v), Act::Open(Page::Ip, Action::IpCreate));
    assert_eq!(press(Page::Main, Row::JoinRoom, Key::A, &v), Act::Open(Page::Ip, Action::IpJoin));
    assert_eq!(press(Page::Main, Row::OnlineSettings, Key::A, &v), Act::Open(Page::Settings, Action::Settings));
    // B.
    assert_eq!(back(Page::Main, None), None);
    assert_eq!(back(Page::Ip, None), Some(Page::Main));
    assert_eq!(back(Page::Settings, None), Some(Page::Main));
    assert_eq!(back(Page::Picker, Some(Page::Settings)), Some(Page::Settings));
    assert_eq!(back(Page::Picker, None), None);
}

/// The cursor stays on the row the player changed; if that row went, on the nearest one.
#[test]
fn the_cursor_follows_the_row_or_the_nearest() {
    let mut v = view();
    // Connect by: the row stays first on both pages.
    let before = rows(Page::Main, &v);
    v.connect = ConnectBy::Ip;
    assert_eq!(follow(rows(Page::Main, &v).as_slice(), before.get(0), 0), 0);
    // Volunteering is not on the IP page: the nearest row, the same place.
    v.connect = ConnectBy::Code;
    let at = rows(Page::Main, &v).as_slice().iter().position(|r| *r == Row::Volunteering).unwrap();
    v.connect = ConnectBy::Ip;
    assert_eq!(follow(rows(Page::Main, &v).as_slice(), Some(Row::Volunteering), at), at);
    // Service on Settings: the row stays where it is although the rest of the page changes.
    v.signed_in = true;
    v.service = Service::OpenSmash;
    v.service = v.service.other();
    assert_eq!(follow(rows(Page::Settings, &v).as_slice(), Some(Row::Service), 1), 1);
    // Room: Private reveals the code below; the cursor stays on Room.
    v.service = Service::OpenSmash;
    let room = rows(Page::Settings, &v).as_slice().iter().position(|r| *r == Row::Room).unwrap();
    v.private = true;
    assert_eq!(follow(rows(Page::Settings, &v).as_slice(), Some(Row::Room), room), room);
    // Private to Public on Room Code's row: the code row goes, the nearest row (Browse Rooms) takes it.
    let code = rows(Page::Settings, &v).as_slice().iter().position(|r| *r == Row::RoomCode).unwrap();
    v.private = false;
    assert_eq!(rows(Page::Settings, &v).get(follow(rows(Page::Settings, &v).as_slice(), Some(Row::RoomCode), code)), Some(Row::BrowseRooms));
    // Last row gone: the new last row.
    assert_eq!(follow(&[Row::ConnectBy, Row::CreateRoom], Some(Row::OnlineSettings), 4), 1);
}

/// A sign-in or sign-out while the page is open changes the page; the cursor follows.
#[test]
fn signing_in_or_out_changes_the_open_page() {
    let mut v = view();
    let before = rows(Page::Settings, &v);
    let sign_in = before.as_slice().iter().position(|r| *r == Row::SignIn).unwrap();
    v.signed_in = true;
    let after = rows(Page::Settings, &v);
    assert!(!after.as_slice().contains(&Row::SignIn) && after.as_slice().contains(&Row::SignOut));
    assert_eq!(after.get(follow(after.as_slice(), Some(Row::SignIn), sign_in)), Some(Row::Account));
    let out = after.as_slice().iter().position(|r| *r == Row::SignOut).unwrap();
    v.signed_in = false;
    let signed_out = rows(Page::Settings, &v);
    assert_eq!(signed_out.get(follow(signed_out.as_slice(), Some(Row::SignOut), out)), Some(Row::SignIn));
}

/// A long account name is cut with an ellipsis; no row overflows the panes' 96 units.
#[test]
fn long_names_are_cut_and_no_row_overflows() {
    let mut v = view();
    v.signed_in = true;
    v.private = true;
    v.code_set = true;
    v.account = Name::new("ABCDEFGHIJKLMNOPQRSTUVWXYZ");
    let mut buf = [0; 256];
    assert_eq!(text(Row::Account, &v, Glyphs::FULL, &mut buf), "Account: ABCDEFGHIJKLMNOPQ…");
    v.account = Name::new("名前名前名前名前名前名前名前名前名前名前名前名前名前名前名前名前");
    assert_eq!(text(Row::Account, &v, Glyphs::FULL, &mut buf).chars().count(), "Account: ".len() + NAME_CHARS + 1);
    v.account = Name::new("Exactly17chars...");
    assert_eq!(text(Row::Account, &v, Glyphs::FULL, &mut buf), "Account: Exactly17chars...");
    // Control characters never reach a pane; a name is never longer than its buffer.
    assert_eq!(Name::new("a\nb\u{7}c").as_str(), "abc");
    assert!(Name::new(&"é".repeat(200)).as_str().len() <= NAME_BYTES);
    assert!(!format!("{:?}", Name::new("Secret")).contains("Secret"), "a name is never printed");
    v.room_type = RoomType::YuzuRoom;
    v.region = "Auto (South America)";
    v.message = "";
    for page in [Page::Main, Page::Ip, Page::Settings, Page::Picker] {
        for connect in [ConnectBy::Code, ConnectBy::Ip] {
            v.connect = connect;
            for row in rows(page, &v).as_slice() {
                for g in [Glyphs::FULL, Glyphs::CHINESE] {
                    let mut buf = [0; 512];
                    let line = text(*row, &v, g, &mut buf);
                    assert!(!line.is_empty() && line.encode_utf16().count() <= TEXT_UNITS, "{row:?}");
                }
            }
            assert!(title(page, &v).encode_utf16().count() <= TEXT_UNITS);
        }
    }
}

/// The two Chinese font sets lack ◀ ▶ ›: their arrows are ASCII and the › goes.
#[test]
fn chinese_font_sets_get_ascii_arrows() {
    for code in [&b"en-US\0\0\0"[..], b"ja\0\0\0\0\0\0", b"ko\0\0\0\0\0\0", b"fr\0\0\0\0\0\0"] { assert_eq!(Glyphs::for_language(code), Glyphs::FULL); }
    for code in [&b"zh-CN\0\0\0"[..], b"zh-Hans\0", b"zh-TW\0\0\0", b"zh-Hant\0"] { assert_eq!(Glyphs::for_language(code), Glyphs::CHINESE); }
    let mut v = view();
    v.email_set = true;
    let mut buf = [0; 128];
    assert_eq!(text(Row::ConnectBy, &v, Glyphs::CHINESE, &mut buf), "Connect by: < Room Code >");
    assert_eq!(text(Row::OnlineSettings, &v, Glyphs::CHINESE, &mut buf), "Online Settings");
    assert_eq!(text(Row::Email, &v, Glyphs::CHINESE, &mut buf), "Email · set");
}
/// Every row has one Bridge name; codes round-trip.
#[test]
fn every_row_has_one_name() {
    let all = [Row::ConnectBy, Row::RoomType, Row::CreateRoom, Row::JoinRoom, Row::Volunteering, Row::OnlineSettings,
        Row::YourIp, Row::HostIp, Row::Port, Row::Password, Row::Create, Row::Join, Row::SelectedService, Row::Service,
        Row::SignInVia, Row::SignIn, Row::Email, Row::AccountPassword, Row::Account, Row::SignOut, Row::Region, Row::Room,
        Row::RoomCode, Row::BrowseRooms];
    let mut names = std::collections::BTreeSet::new();
    for row in all.into_iter().chain((0..MAX_ENTRIES as u8).map(Row::Entry)) {
        let name = Row::name_of(row.code()).unwrap();
        assert!(names.insert(name), "{name}");
    }
    assert_eq!(names.len(), Row::names().count());
    assert_eq!(Row::name_of(0), None);
}

/// Ruling 1322: the title always stays; every message goes to the status line under the rows,
/// wrapped inside the panel. Every text that can be shown there fits its box: the date text and
/// every literal message of the editor, the account jobs and Pando's texts.
#[test]
fn the_title_stays_and_every_status_text_fits_its_box() {
    let mut v = view();
    v.message = "Keyboard unavailable";
    for page in [Page::Main, Page::Ip, Page::Settings, Page::Picker] { assert_ne!(title(page, &v), v.message); }
    assert_eq!(message(Page::Settings, Some(Row::Service), &v), "Keyboard unavailable");
    let sources = [
        include_str!("../runtime/editor.rs"), include_str!("../runtime/https_probe/trial.rs"),
        include_str!("../runtime/https_probe/pando_account.rs"), include_str!("../relay/quickplay/pando.rs"),
        include_str!("../relay/official.rs"),
    ];
    let mut texts = vec![crate::https::failure::CONSOLE_DATE_TEXT];
    for source in sources {
        // String literals that read as a player text: a capital first, no format braces.
        for (i, part) in source.split('"').enumerate() {
            if i % 2 == 1 && part.len() >= 4 && part.starts_with(|c: char| c.is_ascii_uppercase())
                && !part.contains(['{', '\\', '_', '/']) && part.contains(' ') {
                texts.push(part);
            }
        }
    }
    assert!(texts.len() > 40, "{}", texts.len());
    let longest = texts.iter().map(|t| t.len()).max().unwrap();
    assert!(longest >= crate::https::failure::CONSOLE_DATE_TEXT.len());
    for text in texts {
        let mut out = [0; 2 * crate::signin_page::LINE_BYTES];
        assert!(text.len() < crate::signin_page::LINE_BYTES, "{text}");
        let (wrapped, lines) = crate::signin_page::wrap(text, STATUS_EM, &mut out);
        assert!(lines <= STATUS_LINES, "{text}: {lines} lines");
        for line in wrapped.lines() { assert!(crate::signin_page::width(line.trim_end()) <= STATUS_EM, "{line}"); }
        assert!(wrapped.encode_utf16().count() <= TEXT_UNITS);
    }
}

/// Addition 1: green signed in, red signed out, gray checking or unknown, always with words;
/// a service without a sign-in has neither. A name is wiped on sign-out.
#[test]
fn status_dots_are_green_red_gray_with_words() {
    assert_eq!((Status::SignedIn.rgb(), Status::SignedIn.words()), ([40, 200, 70], "Signed in"));
    assert_eq!((Status::SignedOut.rgb(), Status::SignedOut.words()), ([230, 50, 50], "Signed out"));
    for gray in [Status::Checking, Status::Unknown] { assert_eq!(gray.rgb(), [150, 150, 150]); assert!(!gray.words().is_empty()); }
    assert_eq!(Status::NoSignIn.words(), "");
    // The dot and the mark are the font's U+25CF and U+221A (in all four sets of font 0).
    assert_eq!((DOT, MARK), ("\u{25CF}", "\u{221A}"));
    let mut name = Name::new("Player");
    name.clear();
    assert_eq!(name.as_str(), "");
}

/// The picker's input on a frame that finds no published view (the editor holds the labels for
/// its publication): the cursor is not moved and nothing is chosen; only B closes. A default
/// view has no entries and would put the cursor on the first one.
#[test]
fn a_frame_without_the_view_keeps_the_pickers_cursor() {
    let frame = include_str!("../runtime/dashboard.rs");
    let input = &frame[frame.find("fn picker_input(").unwrap()..];
    let input = &input[..input.find("\n}\n").unwrap()];
    assert!(!input.contains("unwrap_or_default()"));
    let none = &input[input.find("let Some(view) = editor::labels().map(|l| l.view) else {").expect("no view")..];
    let none = &none[..none.find("};").unwrap()];
    assert!(none.contains("if edge & B != 0 { PICK.store(0, Ordering::Release); return true; }"));
    assert!(none.contains("return false;") && !none.contains("PICK_CURSOR.store") && !none.contains("choose("));
    assert!(input.find("};").unwrap() < input.find("PICK_CURSOR.store(").unwrap());
}
/// Ruling 1330 B (review findings 4 and 5): the picker opened on a frame without a published view
/// waits for one before it places its cursor on the selected service; a pick the switch could not
/// take yet stays pending and the picker stays open until it is taken.
#[test]
fn the_picker_waits_for_its_view_and_keeps_an_untaken_pick() {
    let frame = include_str!("../runtime/dashboard.rs");
    let open = &frame[frame.find("fn open_picker(").unwrap()..];
    let open = &open[..open.find("\n}\n").unwrap()];
    assert!(open.contains("PICK_CURSOR.store(UNSET, Ordering::Relaxed);") && !open.contains("labels()"));
    let cursor = &frame[frame.find("fn picker_cursor(").unwrap()..];
    assert!(cursor[..cursor.find("\n}\n").unwrap()].contains("UNSET => model::start(model::Page::Picker, view),"));
    let input = &frame[frame.find("fn picker_input(").unwrap()..];
    let input = &input[..input.find("\n}\n").unwrap()];
    let chosen = &input[input.find("if let model::Act::Choose(i)").unwrap()..];
    assert!(chosen.contains("if super::menu_view::choose(usize::from(i)) || !super::menu_view::pick_waits() { PICK.store(0, Ordering::Release); return true; }"));
    assert!(chosen.contains("PICK_PENDING.store(i + 1, Ordering::Relaxed);"), "an untaken pick is kept");
    let pending = &input[input.find("let pending = PICK_PENDING.load(").unwrap()..input.find("let count = ").unwrap()];
    assert!(pending.contains("super::menu_view::choose(usize::from(pending - 1)) || !super::menu_view::pick_waits()") && pending.contains("return false;"));
    // A pick stays pending only while waiting can help: a switch or a teardown runs. One that
    // cannot be taken at all (hooks not ready, an interrupted start) closes the picker.
    let entry = include_str!("../runtime/quickplay.rs");
    let waits = &entry[entry.find("pub(super) fn pick_waits()").unwrap()..];
    assert!(waits[..waits.find("\n}\n").unwrap()].contains("!interrupted_boot() && (switch::running() || TEARDOWN.busy() || save_view::busy())"));
    let switch = include_str!("../runtime/quickplay/switch.rs");
    assert!(switch.contains("pub(in crate::runtime) fn running() -> bool { ui_state().is_none_or(|s| !s.idle()) }"));
    // The cursor shown is the same rule.
    let draw = &frame[frame.find("unsafe fn draw_picker(").unwrap()..];
    assert!(draw[..draw.find("\n}\n").unwrap()].contains("let cursor = picker_cursor(view);"));
}

/// Ruling 1330 B (review finding 2, and the coordinator for the IP page): a switch that renews the
/// form generation under an open page keeps it and reads its rows again; only leaving the page
/// (B, the panel closing) forgets it.
#[test]
fn a_switch_under_open_settings_keeps_the_page() {
    let editor = include_str!("../runtime/editor.rs");
    let renew = &editor[editor.find("if self.visit!=visit {").unwrap()..];
    let renew = &renew[..renew.find("\n        }\n").unwrap()];
    assert!(renew.contains("_ if LEAVE.swap(false, Ordering::AcqRel) => {"));
    assert!(renew.contains("Form::Settings => self.open_settings(false),"));
    assert!(renew.contains("Form::Ip => self.open_ip(self.menu.ip_form == crate::menu_model::IpForm::Create),"), "the IP page too");
    let frame = include_str!("../runtime/dashboard.rs");
    let back = &frame[frame.find("} else if nav.page.menu().is_some() && edge&B!=0 {").unwrap()..];
    assert!(back[..1 + back[1..].find("} else if").unwrap()].contains("editor::leave_page();"));
    // Re-reading keeps the service shown; only opening defaults to the selected one.
    let open = &editor[editor.find("fn open_settings(&mut self, opening: bool)").unwrap()..];
    assert!(open[..open.find("\n    }\n").unwrap()].contains("_ if !opening => (),"));
}

/// Ruling 1330 C: a private choice held without a row this start: the picker marks nothing and
/// Selected Service says "Private Online unavailable" with no dot; never Nintendo.
#[test]
fn an_unnamed_private_choice_is_never_shown_as_nintendo() {
    let mut v = view();
    v.selected = None;
    v.unnamed = true;
    let mut buf = [0; 128];
    assert_eq!(text(Row::SelectedService, &v, Glyphs::FULL, &mut buf), "Selected Service:\nPrivate Online unavailable");
    assert_eq!(dot(Row::SelectedService, &v), None);
    assert!((0..3).all(|i| !marked(Row::Entry(i), &v)));
    assert_eq!(start(Page::Picker, &v), 0);
}
