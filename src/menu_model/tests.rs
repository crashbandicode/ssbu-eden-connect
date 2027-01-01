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
    assert_eq!(shown(Page::Main, &v), ["Connect by: ◀ Room Code ▶", "Create Room", "Join Room", "Volunteering: Off", "Refresh code button: ◀ L3 ▶", "Online Settings ›"]);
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
    // Finding D: drawn as it is wrapped, one 96-unit pane per line, word for word, in a box under
    // Main's rows.
    let panes = message_lines(wrapped);
    let shown: Vec<&str> = panes.iter().map_while(|line| *line).collect();
    assert_eq!(shown.join(" "), text, "every word, in order");
    assert!(crate::dashboard_layout::message_layout(rows, shown.len()).is_some(), "{} lines fit under Main", shown.len());
}

/// The no-network text with where to turn it off in an emulator: each place on its own line, whole,
/// under the rows of every page the message can stand on, and in the panel over the main menu.
#[test]
fn the_airplane_mode_tip_fits_every_place_whole() {
    use crate::{dashboard_layout::{message_layout, notice_layout, HELP_BAR_TOP, MESSAGE_LINES}, https::failure::NO_NETWORK_EMULATOR_TEXT as TEXT, service_notice::{Notice, PANEL_EM}};
    assert_eq!(TEXT.lines().count(), 3);
    assert!(TEXT.lines().nth(1).unwrap().contains("Emulation > Configure > System > Network"), "the PC first");
    assert!(TEXT.encode_utf16().count() <= MESSAGE_UNITS);
    // The lines as they are drawn, one pane each: nothing is cut and no two places share a line.
    let drawn = |text: &str, em: u32| {
        let mut out = [0; 2 * MESSAGE_UNITS];
        let (wrapped, lines) = crate::signin_page::wrap(text, em, &mut out);
        let shown: Vec<String> = message_lines(wrapped).iter().map_while(|line| line.map(str::to_owned)).collect();
        assert_eq!(shown.len(), lines);
        assert!(lines <= MESSAGE_LINES);
        assert_eq!(shown.join(" "), text.replace('\n', " "), "every word, in order");
        for line in &shown { assert!(crate::signin_page::width(line.trim_end()) <= em, "{line}"); }
        for part in text.lines() { assert!(shown.iter().any(|line| part.starts_with(line.trim_end())), "{part}"); }
        lines
    };
    let mut v = view();
    v.message = TEXT;
    v.signed_in = false;
    for service in [Service::Pando, Service::OpenSmash] {
        for via in [SignInVia::Qr, SignInVia::Email] {
            for connect in [ConnectBy::Code, ConnectBy::Ip] {
                for page in [Page::Settings, Page::Main, Page::Ip] {
                    (v.service, v.via, v.connect) = (service, via, connect);
                    let rows = rows(page, &v).len();
                    let text = message(page, None, &v);
                    assert_eq!(text, TEXT);
                    let (y, height, _) = message_layout(rows, drawn(text, STATUS_EM)).expect("room under the rows");
                    assert!(y - height / 2.0 >= HELP_BAR_TOP, "{page:?}");
                }
            }
        }
    }
    let notice = Notice::own(TEXT);
    assert_eq!(notice.as_str(), TEXT);
    assert!(-notice_layout(drawn(notice.as_str(), PANEL_EM)).height / 2.0 > HELP_BAR_TOP);
    // The QR page: its frames hide the message box and never paint it.
    let frame = include_str!("../runtime/dashboard.rs");
    let signing = &frame[frame.find("        if signing {\n            // A frame that finds the line busy").unwrap()..];
    let signing = &signing[..signing.find("return draw_rows(root, nav, &labels, true);").unwrap()];
    assert!(signing.contains("hide_message(root);") && !signing.contains("paint_status("));
}

/// The refresh button's row: its values, for a GameCube controller its own, each inside the row's
/// text box, its keys, and what it says under the rows, whole.
#[test]
fn the_refresh_button_row_names_every_choice_and_explains_itself() {
    let mut v = view();
    let mut seen = vec![];
    for gamecube in [false, true] {
        for refresh in RefreshButton::ALL {
            (v.refresh, v.gamecube) = (refresh, gamecube);
            let mut buf = [0; 128];
            let line = text(Row::RefreshButton, &v, Glyphs::FULL, &mut buf).to_owned();
            // The longest row, measured: 36 letters are 570 units.
            assert!(line.chars().count() <= 36, "{line}");
            if !seen.contains(&line) { seen.push(line); }
        }
    }
    assert_eq!(seen, ["Refresh code button: ◀ L3 ▶", "Refresh code button: ◀ R3 ▶", "Refresh code button: ◀ L3+R3 ▶",
        "Refresh code button: ◀ Off ▶", "Refresh code button: ◀ Hold X+Y ▶"]);
    assert_eq!(press(Page::Main, Row::RefreshButton, Key::Left, &v), Act::Post(Action::RefreshPrev));
    for key in [Key::Right, Key::A] { assert_eq!(press(Page::Main, Row::RefreshButton, key, &v), Act::Post(Action::RefreshNext)); }
    // An address room has no code.
    v.connect = ConnectBy::Ip;
    assert!(!rows(Page::Main, &v).as_slice().contains(&Row::RefreshButton));
    v.connect = ConnectBy::Code;
    let text = message(Page::Main, Some(Row::RefreshButton), &v);
    assert_eq!(text, new_code_input::SETTING_TEXT);
    let mut out = [0; 2 * MESSAGE_UNITS];
    let (wrapped, _) = crate::signin_page::wrap(text, STATUS_EM, &mut out);
    let lines: Vec<&str> = message_lines(wrapped).iter().map_while(|line| *line).collect();
    assert_eq!(lines.join(" "), text, "every word, in order");
    assert!(crate::dashboard_layout::message_layout(rows(Page::Main, &v).len(), lines.len()).is_some());
}

/// Finding D: the idle texts and the other messages fit the box on every page they show on.
#[test]
fn every_message_fits_its_box() {
    let v = view();
    for (page, text) in [(Page::Main, "Not connected"), (Page::Ip, "Not connected"), (Page::Settings, "Switch account")] {
        let mut out = [0; 2 * MESSAGE_UNITS];
        let (wrapped, _) = crate::signin_page::wrap(text, STATUS_EM, &mut out);
        let n = message_lines(wrapped).iter().map_while(|line| *line).count();
        assert_eq!(n, 1);
        assert!(crate::dashboard_layout::message_layout(rows(page, &v).len(), n).is_some(), "{page:?}");
    }
    // A text the panes cannot hold is not drawn in part.
    assert_eq!(message_lines("a\nb\nc\nd\ne\nf\ng\nh\ni"), [None; crate::dashboard_layout::MESSAGE_LINES]);
    assert_eq!(message_lines(&"x".repeat(96)), [None; crate::dashboard_layout::MESSAGE_LINES]);
    assert_eq!(message_lines(""), [None; crate::dashboard_layout::MESSAGE_LINES]);
}

/// Pando's own words stand under the rows after a sign-in and after a refused visit, whole; the
/// other messages keep their place, and so does each service's page.
#[test]
fn a_services_own_words_stand_in_the_message_box() {
    use crate::{relay::quickplay::pando::text, service_notice::Notice};
    let words = "Your linked Discord account is too new to play online. It needs to be at least 3 days old; try again later.";
    let mut v = view();
    v.service = Service::Pando;
    v.signed_in = true;
    assert_eq!(message(Page::Settings, None, &v), v.message, "nothing was said");
    v.notice = Notice::outside(words.as_bytes()).unwrap();
    for shown in ["", text::STATUS_SIGNED_IN, text::STATUS_THIS_BOOT, text::SIGN_IN_ENDED, text::NOT_ALLOWED] {
        v.message = shown;
        assert_eq!(message(Page::Settings, Some(Row::Account), &v), words, "{shown}");
    }
    for kept in [text::STATUS_STORAGE, text::UNREACHABLE, "Keyboard unavailable"] {
        v.message = kept;
        assert_eq!(message(Page::Settings, None, &v), kept);
    }
    // On the other pages only while the short text is up; what volunteering means stays.
    v.message = text::NOT_ALLOWED;
    for page in [Page::Main, Page::Ip] { assert_eq!(message(page, None, &v), words); }
    assert_eq!(message(Page::Main, Some(Row::Volunteering), &v), crate::p2p::volunteer::SETTING_TEXT);
    v.message = "";
    assert_eq!(message(Page::Main, None, &v), "");
    // The longest page has three lines: a text that does not fit there leaves the message.
    v.service = Service::OpenSmash;
    v.private = true;
    v.message = "Sign-in ended";
    assert_eq!(rows(Page::Settings, &v).len(), MAX_ROWS);
    assert_eq!(message(Page::Settings, None, &v), words);
    v.notice = Notice::outside("more words ".repeat(26).as_bytes()).unwrap();
    assert_eq!(message(Page::Settings, None, &v), "Sign-in ended");
}

/// Finding C: B on the IP page (and on Online Settings) goes back to Main with the cursor on the
/// row that opened it ("Preserve cursor position").
#[test]
fn back_returns_to_the_row_that_opened_the_page() {
    let mut v = view();
    for connect in [ConnectBy::Code, ConnectBy::Ip] {
        v.connect = connect;
        let main = rows(Page::Main, &v);
        for opener in [Row::CreateRoom, Row::JoinRoom, Row::OnlineSettings] {
            assert_eq!(back(Page::Ip, None), Some(Page::Main));
            let row = back_row(Some(opener));
            assert_eq!(main.get(follow(main.as_slice(), row, 0)), Some(opener), "{connect:?} {opener:?}");
        }
    }
    assert_eq!(back_row(None), None);
    assert_eq!(back_row(Some(Row::Port)), None, "only a row that opens a page");
    let dashboard = include_str!("../runtime/dashboard.rs");
    let b = &dashboard[dashboard.find("// B: one screen back").unwrap()..];
    let b = &b[..b.find("} else if").unwrap()];
    assert!(b.contains("nav.row=nav.page.menu().and_then(|_| model::back_row(nav.opener.take()));"), "{b}");
    assert!(dashboard.contains("nav.opener = Some(asked.row); nav.page = Page::of(asked.next);"));
}

/// Picture 4: the picker shows up to eight entries, the cursor always among them, and its frame
/// ends under the last one shown.
#[test]
fn the_picker_shows_up_to_eight_and_scrolls() {
    assert_eq!(pick_window(3, 0), (0, 3));
    assert_eq!(pick_window(3, 2), (0, 3));
    assert_eq!(pick_window(8, 7), (0, 8));
    for cursor in 0..9 {
        let (first, shown) = pick_window(9, cursor);
        assert_eq!(shown, PICK_VISIBLE);
        assert!((first..first + shown).contains(&cursor) && first + shown <= 9, "cursor {cursor}");
    }
    let dashboard = include_str!("../runtime/dashboard.rs");
    let picker = &dashboard[dashboard.find("unsafe fn draw_picker(").unwrap()..];
    let picker = &picker[..picker.find("\n}\n").unwrap()];
    assert!(picker.contains("let (first, shown) = model::pick_window(rows.len(), cursor);"));
    assert!(picker.contains("let bottom = pick_y(shown.max(1)) - ROW_HEIGHT / 2.0 - 6.0;"));
    assert!(picker.contains("rows.get(first + i - 1)"));
}

/// Picture 2: the closed button shows only the button: no row, label or dot of the page behind it.
#[test]
fn the_closed_button_draws_no_rows() {
    let dashboard = include_str!("../runtime/dashboard.rs");
    let draw = &dashboard[dashboard.find("unsafe fn draw(root").unwrap()..dashboard.find("unsafe fn draw_rows(").unwrap()];
    let closed = &draw[draw.find("if !form {\n").expect("the closed branch")..];
    let closed = &closed[..closed.find("return true;").unwrap()];
    assert!(closed.contains("NAMES[1..].iter().chain(LABELS[1..].iter()).chain([PANEL_DOT].iter())") && closed.contains("show(pane,false)"));
    assert!(draw.find("if !form {\n").unwrap() < draw.find("draw_rows(root, nav, &labels, signing)").unwrap());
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
        Row::RoomCode, Row::BrowseRooms, Row::RefreshButton];
    let mut names = std::collections::BTreeSet::new();
    for row in all.into_iter().chain((0..MAX_ENTRIES as u8).map(Row::Entry)) {
        let name = Row::name_of(row.code()).unwrap();
        assert!(names.insert(name), "{name}");
    }
    assert_eq!(names.len(), Row::names().count());
    assert_eq!(Row::name_of(0), None);
}

/// Ruling 1322: the title always stays; every message goes to the status line under the rows,
/// wrapped inside the panel. Every text that can be shown there fits its box: the date and network texts and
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
    let mut texts = vec![crate::https::failure::CONSOLE_DATE_TEXT, crate::https::failure::NO_NETWORK_TEXT];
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
    assert_eq!(Status::SignedIn.words(), "Signed in");
    assert_eq!(Status::SignedOut.words(), "Signed out");
    for gray in [Status::Checking, Status::Unknown] { assert_eq!(gray.rgb(false), Status::Unknown.rgb(false)); assert!(!gray.words().is_empty()); }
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
    assert!(waits[..waits.find("\n}\n").unwrap()].contains("!interrupted_boot() && (switch::running() || TEARDOWN.busy() || save_view::busy() || super::parked::held())"));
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

/// Boot ssc032-int-sf1, picture 5: signed out is a clear red, signed in green, unknown gray, each
/// readable on the dark row and on the cyan focus bar (WCAG contrast at least 3:1 on screen), and
/// the colours the UI is given are the linear form of those on screen (the old red showed salmon).
#[test]
fn status_dots_are_clear_and_readable_on_both_backgrounds() {
    fn channel(c: u8) -> f64 { let x = f64::from(c) / 255.0; if x <= 0.04045 { x / 12.92 } else { ((x + 0.055) / 1.055).powf(2.4) } }
    fn luminance([r, g, b]: [u8; 3]) -> f64 { 0.2126 * channel(r) + 0.7152 * channel(g) + 0.0722 * channel(b) }
    fn contrast(a: [u8; 3], b: [u8; 3]) -> f64 { let (x, y) = (luminance(a), luminance(b)); (x.max(y) + 0.05) / (x.min(y) + 0.05) }
    // The row (linear 3,3,3) and the focus bar as they measure on screen.
    let (row, bar) = ([34, 34, 34], [0, 222, 255]);
    for status in [Status::SignedIn, Status::SignedOut, Status::Checking, Status::Unknown] {
        assert!(contrast(status.rgb(false), row) >= 3.0, "{status:?} on the row");
        assert!(contrast(status.rgb(true), bar) >= 3.0, "{status:?} on the focus bar");
        for focused in [false, true] {
            let expected = status.rgb(focused).map(|c| ((f64::from(c) / 255.0).powf(2.2) * 255.0 + 0.5) as u8);
            assert_eq!(status.linear(focused), expected, "{status:?} focused={focused}");
        }
    }
    for focused in [false, true] {
        let [r, g, b] = Status::SignedOut.rgb(focused);
        assert!(r >= 150 && g <= 50 && b <= 50, "a clear red, not salmon");
        let [r, g, b] = Status::SignedIn.rgb(focused);
        assert!(g > 2 * r && g > 2 * b, "green");
        let [r, g, b] = Status::Unknown.rgb(focused);
        assert!(r == g && g == b, "gray");
    }
}

/// Which service's own words stand in the message box: Pando's wherever its short text is up, else
/// the ones of the service the page shows; none for SSC's own texts.
#[test]
fn the_message_box_knows_whose_words_it_shows() {
    use crate::{relay::quickplay::pando::text, service_notice::Notice};
    let notice = Notice::outside(b"Your linked Discord account is too new to play online.").unwrap();
    for service in [Service::OpenSmash, Service::Pando] {
        for page in [Page::Main, Page::Settings] {
            let mut view = View { service, signed_in: true, notice, message: "Signed in", ..View::default() };
            let shown = message(page, None, &view);
            assert_eq!(words_of(shown, &view), (page == Page::Settings).then_some(service));
            view.message = text::NOT_ALLOWED;
            assert_eq!(words_of(message(page, None, &view), &view), Some(Service::Pando));
            view.message = "Sign-in busy";
            assert_eq!(words_of(message(page, None, &view), &view), None);
            view.notice = Notice::NONE;
            view.message = "";
            assert_eq!(words_of(message(page, None, &view), &view), None);
        }
    }
}

/// The runtime's side of `form_input::{Hold, route, after}` (Switch-only sources). The live fault
/// of 2026-12-30: OpenSmash admitted at Main, Settings requests dropped without a word, and the
/// panel on a page the editor had never opened.
mod admitted_at_main {
    const EDITOR: &str = include_str!("../runtime/editor.rs");
    const PANEL: &str = include_str!("../runtime/dashboard.rs");
    const ENTRY: &str = include_str!("../runtime/quickplay.rs");
    const SWITCH: &str = include_str!("../runtime/quickplay/switch.rs");
    const TEARDOWN: &str = include_str!("../runtime/quickplay/teardown.rs");

    fn body<'a>(source: &'a str, from: &str, to: &str) -> &'a str {
        let rest = &source[source.find(from).unwrap_or_else(|| panic!("{from}"))..];
        &rest[..rest.find(to).unwrap_or(rest.len())]
    }

    #[test]
    fn the_editor_asks_who_holds_online_and_says_why_it_refuses() {
        let service = body(EDITOR, "    pub(super) fn service(&mut self", "\n    }\n}");
        assert!(service.contains("match crate::form_input::route(action, super::quickplay::hold(), "));
        let refused = body(service, "Route::Refused => {", "return;");
        assert!(refused.contains("REQUEST.finished(generation);") && refused.contains("PAGES.answer(generation, Answer::Refused);"));
        assert!(refused.contains("self.publish(super::quickplay::refusal());"), "never without a word");
        // An attached save view alone is no visit; a recorded Back is not a teardown.
        let hold = body(ENTRY, "pub(super) fn hold()", "\n}\n");
        assert!(hold.contains("save_view: save_view::busy()") && hold.contains("armed: SELECTED.load(Ordering::Acquire) != 0"));
        assert!(hold.contains("retiring: TEARDOWN.busy() && teardown::back_owner().is_none()"));
        assert!(hold.contains("back: teardown::whole_at_main()"));
        assert!(!ENTRY.contains("fn private_visit_open"));
        // Reading it records nothing and takes nothing.
        let whole = body(TEARDOWN, "fn whole_at_main()", "\n    }\n");
        assert!(whole.contains("teardown_native::at_main()") && whole.contains("old_at_main(key)"));
        assert!(!whole.contains("readmit") && !whole.contains("request("));
    }

    /// Sign Out: park, wait for the save and the transport, then the account. A park that fails
    /// keeps the sign-in and says so.
    #[test]
    fn a_sign_in_ends_only_after_its_visit() {
        let waits = body(EDITOR, "    fn after_visit(&mut self)", "\n    }\n");
        let act = waits.find("After::Act =>").unwrap();
        assert!(waits[..act].contains("After::Park => self.switching = Some(super::quickplay::switch::Change::park()?),"));
        assert!(waits[act..].contains("self.sign_out(service);") && waits.contains("self.online.is_some()"));
        assert_eq!(EDITOR.matches("self.trial.sign_out()").count(), 1);
        assert_eq!(EDITOR.matches("pando_account().sign_out()").count(), 1);
        let failed = body(EDITOR, "let current = super::quickplay::switch::reject(change.id);", "\n                }\n");
        assert!(failed.contains("self.waiting = None;"));
        // The park is the switch's own: the same limits, witnesses and save restore, the choice kept.
        let park = body(SWITCH, "pub(in crate::runtime) fn park()", "\n    }\n");
        assert!(park.contains("teardown::switchable_at_main()") && park.contains("teardown::request_park(id)"));
        assert!(park.contains("Step::Park") && !park.contains("SELECTION.choose") && !park.contains("save_view::"));
    }

    /// No room leaves for Local Wireless before the player's own save is back.
    #[test]
    fn a_room_waits_for_the_players_own_save() {
        let entry = body(EDITOR, "pub(super) fn take_native_entry()", "\n}\n");
        let save = entry.find("if super::quickplay::save_view::busy() { return false; }").expect("the save");
        assert!(save < entry.find("SUBMITTED.compare_exchange(").unwrap());
    }

    #[test]
    fn the_panel_turns_the_page_on_the_editors_answer() {
        let open = body(PANEL, "model::Act::Open(next, action) =>", "\n");
        assert!(open.contains("nav.asked = editor::ask_page(action)") && !open.contains("nav.page ="), "{open}");
        let asked = body(PANEL, "if let Some(asked) = nav.asked {", "\n        } else {");
        assert!(asked.contains("Answer::Opened => { nav.asked = None; nav.opener = Some(asked.row); nav.page = Page::of(asked.next);"));
        assert!(asked.contains("Answer::Refused => nav.asked = None,"));
        assert_eq!(EDITOR.matches("PAGES.answer(generation, Answer::Opened);").count(), 2, "the IP page and Online Settings");
    }
}

/// 0.3.4: a join that failed says why on the page it came from, in the words of the Rooms List.
#[test]
fn the_reason_of_a_failed_room_fits_every_page_it_can_come_from() {
    let source = include_str!("../runtime/room_status.rs").split_once("fn failure_text(").unwrap().1.split_once("\n}\n").unwrap().0;
    let texts: Vec<&str> = source.lines().filter_map(|line| line.split_once("=> \"")?.1.strip_suffix("\",")).collect();
    assert!(texts.len() > 25 && texts.contains(&"Cancelled") && texts.contains(&"Room connection failed"));
    let mut v = view();
    for text in texts {
        for page in [Page::Main, Page::Ip, Page::Settings] {
            for form in [IpForm::Create, IpForm::Join] {
                v.form = form;
                assert!(fits_under(page, text, &v), "{page:?} {text}");
            }
        }
        v.reason = text;
        assert_eq!(line(Page::Main, Some(Row::JoinRoom), &v, &turned_back(), 1_000), text);
    }
}

/// A join came to nothing, and the panel is open on its page again.
fn turned_back() -> crate::turn_back::TurnBack {
    let back = crate::turn_back::TurnBack::new();
    back.hold(7);
    assert!(back.refuse());
    back.settle();
    assert!(back.take(7) && back.land());
    back
}

/// What the chosen service writes while it connects again behind the panel, in its order.
const CONNECTS: [&str; 5] = ["", "Preparing OpenSmash sign-in", "Opening private save", "OpenSmash Online", "OpenSmash Online closed"];

#[test]
fn the_reason_stays_while_the_service_connects_again() {
    for reason in ["Cancelled", "Room not found. Check code and version.", "Could not connect. Check code, version and network.", "Host unreachable"] {
        for (page, row) in [(Page::Main, Row::JoinRoom), (Page::Ip, Row::Join), (Page::Settings, Row::BrowseRooms)] {
            let back = turned_back();
            let mut v = view();
            v.reason = reason;
            for (i, message) in CONNECTS.into_iter().enumerate() {
                v.message = message;
                for now in [5_000 + 900 * i as u64, 60_000 * (i as u64 + 1)] {
                    assert_eq!(line(page, Some(row), &v, &back, now), reason, "{page:?} {message} at {now}");
                }
            }
            // The player presses something: the service's present status, as ever.
            back.pressed();
            for message in CONNECTS {
                v.message = message;
                assert_eq!(line(page, Some(row), &v, &back, 400_000), message);
            }
        }
    }
}

#[test]
fn an_error_that_needs_the_player_shows_after_the_reason() {
    use crate::{relay::{official::{MOD_MISMATCH, UPDATE_NEEDED}, quickplay::pando::text}, turn_back::READ_MS};
    for error in [UPDATE_NEEDED, MOD_MISMATCH, text::OPENSMASH_SIGN_IN_FIRST, text::SIGN_IN_FIRST, text::NOT_ALLOWED, "Sign-in ended", "Private save not set up for this service",
        crate::https::failure::NO_NETWORK_TEXT, crate::https::failure::NO_NETWORK_EMULATOR_TEXT] {
        let back = turned_back();
        let mut v = view();
        v.reason = "Cancelled";
        v.message = error;
        let shown = |v: &View, now| line(Page::Main, Some(Row::JoinRoom), v, &back, now).to_owned();
        // Ten seconds from the first frame that drew it, however long the way back took.
        assert_eq!(shown(&v, 70_000), "Cancelled", "{error}");
        assert_eq!(shown(&v, 69_999 + READ_MS), "Cancelled", "{error}");
        assert_eq!(shown(&v, 70_000 + READ_MS), error);
        assert_eq!(shown(&v, 70_001 + READ_MS), error, "the reason does not come back");
        // A press shows it at once.
        let back = turned_back();
        assert_eq!(line(Page::Main, None, &v, &back, 70_000), "Cancelled");
        back.pressed();
        assert_eq!(line(Page::Main, None, &v, &back, 70_001), error);
    }
    assert_eq!(READ_MS, 10_000);
}

#[test]
fn the_reason_ends_with_a_press_the_page_or_another_attempt() {
    let mut v = view();
    v.reason = "Cancelled";
    let says = |back: &crate::turn_back::TurnBack| line(Page::Main, None, &v, back, 9_000) == "Cancelled";
    // A press before the page was drawn is not an answer to it.
    let back = turned_back();
    back.pressed();
    assert!(says(&back) && says(&back));
    use crate::turn_back::TurnBack;
    let ends: [fn(&TurnBack); 4] = [TurnBack::pressed, TurnBack::page_left, TurnBack::left_main, |back: &TurnBack| back.hold(8)];
    for end in ends {
        let back = turned_back();
        assert!(says(&back));
        end(&back);
        assert!(!says(&back));
    }
    // No join came to nothing, or its room came about.
    let back = crate::turn_back::TurnBack::new();
    assert!(!says(&back));
    back.hold(7);
    back.release();
    back.settle();
    assert!(!says(&back));
    // The form is gone and the parent goes on into Local Wireless: nothing is said later.
    let back = TurnBack::new();
    back.hold(7);
    assert!(back.refuse());
    back.settle();
    back.release();
    assert!(!says(&back));
    // The panel did not open by itself: the reason waits for the player who opens it.
    let back = crate::turn_back::TurnBack::new();
    back.hold(7);
    assert!(back.refuse());
    back.settle();
    assert!(back.take(7) && !back.wants_open(false, 1_000) && !back.wants_open(false, 1_000 + crate::turn_back::GIVE_UP_MS) && back.idle());
    back.pressed();
    assert!(says(&back));
}
