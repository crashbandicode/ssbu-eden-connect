//! The side panel's menu (SSC 0.3.2, the operator's design of 2026-12-29 and its Addition 1,
//! Rulings 1315 and 1319): which rows a page has, what a key does on a row, where the cursor
//! goes when the rows change, and every row's text. Pure: the frame hook draws and takes
//! input from this one model, the editor acts on its actions, `form_state` names its rows.
use crate::form_input::Action;
use crate::game_integration::smash::new_code_input::{self, RefreshButton};

/// The most rows under a page's title: Settings, OpenSmash signed in with a private room.
pub(crate) const MAX_ROWS: usize = 8;
// The panel's archive has a pane for the title and each of them, and the picker one per service.
const _: () = assert!(crate::dashboard_layout::PANEL_ROWS == MAX_ROWS && crate::dashboard_layout::PICK_ENTRIES == MAX_ENTRIES);
/// The most services the picker lists: OpenSmash, Pando, four file rows, the companion, the
/// mock and Nintendo (`selection::Offered`).
pub(crate) const MAX_ENTRIES: usize = 9;
/// An account name is cut to this many characters and an ellipsis (every glyph counted one
/// em wide: the widest of the panel font's Latin letters is 0.97 em).
pub(crate) const NAME_CHARS: usize = 17;
/// Bytes kept of an account name: RAM only, never logged or published.
pub(crate) const NAME_BYTES: usize = 72;
/// A row's text fits the panes' reserved 96 UTF-16 units.
pub(crate) const TEXT_UNITS: usize = 96;
/// The message box under the rows has its own capacity: the approved volunteering text fits whole.
pub(crate) const MESSAGE_UNITS: usize = crate::dashboard_layout::MESSAGE_UNITS;
/// Sign in via Email waits for the operator (coordinator, 13:3xZ): without a real email sign-in
/// the branch would lead to the QR panel anyway. Its rows stay in the model, switched off.
pub(crate) const EMAIL_SIGN_IN: bool = false;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Page {
    /// Connect by, the room rows, Online Settings.
    #[default]
    Main,
    /// Connect by IP: Create Room or Join Room.
    Ip,
    /// Online Settings.
    Settings,
    /// SELECT ONLINE SERVICE.
    Picker,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum ConnectBy { #[default] Code, Ip }

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum RoomType {
    /// An Eden room (`Players: Eden` before).
    #[default]
    Eden,
    /// OpenSmash's own private host (the "private host" pages before): its port, no password.
    OpenSmash,
    /// The Eden-type room with the OpenSmash profile (`Players: OpenSmash` before).
    YuzuRoom,
}

impl RoomType {
    pub(crate) const fn step(self, forward: bool) -> Self {
        match (self, forward) {
            (Self::Eden, true) | (Self::YuzuRoom, false) => Self::OpenSmash,
            (Self::OpenSmash, true) | (Self::Eden, false) => Self::YuzuRoom,
            (Self::YuzuRoom, true) | (Self::OpenSmash, false) => Self::Eden,
        }
    }
    pub(crate) const fn label(self) -> &'static str {
        match self { Self::Eden => "Eden", Self::OpenSmash => "OpenSmash", Self::YuzuRoom => "OpenSmash (Yuzu Room)" }
    }
    /// Password rows exist for the Eden-type rooms only.
    pub(crate) const fn has_password(self) -> bool { !matches!(self, Self::OpenSmash) }
    /// The settings file's word.
    pub(crate) const fn key(self) -> &'static str {
        match self { Self::Eden => "eden", Self::OpenSmash => "opensmash", Self::YuzuRoom => "yuzu" }
    }
    pub(crate) fn from_key(word: &str) -> Option<Self> {
        [Self::Eden, Self::OpenSmash, Self::YuzuRoom].into_iter().find(|t| t.key() == word)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum IpForm { #[default] Create, Join }

/// Whose settings Online Settings shows (not the service Online uses).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Service { #[default] OpenSmash, Pando }

impl Service {
    pub(crate) const fn label(self) -> &'static str { match self { Self::OpenSmash => "OpenSmash", Self::Pando => "Pando" } }
    pub(crate) const fn other(self) -> Self { match self { Self::OpenSmash => Self::Pando, Self::Pando => Self::OpenSmash } }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum SignInVia { #[default] Qr, Email }


/// A service's account state, shown as a coloured dot with its words.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Status {
    SignedIn,
    SignedOut,
    #[default]
    Checking,
    /// Nintendo never seen signed in or out.
    Unknown,
    /// A service without a sign-in (file rows, the companion, the mock): no dot, no words.
    NoSignIn,
}

impl Status {
    pub(crate) const fn words(self) -> &'static str {
        match self { Self::SignedIn => "Signed in", Self::SignedOut => "Signed out", Self::Checking => "Checking", Self::Unknown => "Unknown", Self::NoSignIn => "" }
    }
    /// The dot's colour as seen on screen (sRGB): green, red, gray; on the cyan focus bar a darker
    /// shade of each, so that it stands out from both backgrounds (boot ssc032-int-sf1, picture 5:
    /// the old values went through as linear and showed salmon, and gray faded on the bar).
    pub(crate) const fn rgb(self, focused: bool) -> [u8; 3] {
        match (self, focused) {
            (Self::SignedIn, false) => [60, 210, 90],
            (Self::SignedIn, true) => [0, 110, 40],
            (Self::SignedOut, false) => [240, 40, 40],
            (Self::SignedOut, true) => [170, 0, 0],
            (Self::Checking | Self::Unknown | Self::NoSignIn, false) => [160, 160, 160],
            (Self::Checking | Self::Unknown | Self::NoSignIn, true) => [70, 70, 70],
        }
    }

    /// `rgb` as the UI's colours take it: linear, (c / 255)^2.2 (the stock focus fill, linear
    /// 0,186,255, measures sRGB 0,222,255 on screen). A test checks it against `rgb`.
    pub(crate) const fn linear(self, focused: bool) -> [u8; 3] {
        match (self, focused) {
            (Self::SignedIn, false) => [11, 166, 26],
            (Self::SignedIn, true) => [0, 40, 4],
            (Self::SignedOut, false) => [223, 4, 4],
            (Self::SignedOut, true) => [105, 0, 0],
            (Self::Checking | Self::Unknown | Self::NoSignIn, false) => [91, 91, 91],
            (Self::Checking | Self::Unknown | Self::NoSignIn, true) => [15, 15, 15],
        }
    }
}

/// One service in the picker.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Entry { pub(crate) name: &'static str, pub(crate) status: Status }

/// An account name, RAM only.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct Name { bytes: [u8; NAME_BYTES], len: u8 }

impl Default for Name { fn default() -> Self { Self { bytes: [0; NAME_BYTES], len: 0 } } }

impl core::fmt::Debug for Name {
    // Never printed: a name is not evidence.
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result { write!(f, "Name({} bytes)", self.len) }
}

impl Name {
    /// The service's name without control characters, cut at a character boundary.
    pub(crate) fn new(text: &str) -> Self {
        let mut name = Self::default();
        let mut len = 0;
        for c in text.trim().chars().filter(|c| !c.is_control()) {
            let n = c.len_utf8();
            if len + n > NAME_BYTES { break; }
            c.encode_utf8(&mut name.bytes[len..len + n]);
            len += n;
        }
        name.len = len as u8;
        name
    }
    pub(crate) fn as_str(&self) -> &str { core::str::from_utf8(&self.bytes[..usize::from(self.len)]).unwrap_or("") }
    pub(crate) fn clear(&mut self) { self.bytes.fill(0); self.len = 0; }
}

/// Everything the rows show, published by the editor after every change.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct View {
    pub(crate) connect: ConnectBy,
    pub(crate) room_type: RoomType,
    pub(crate) volunteering: bool,
    /// The host's button for a new room code, and whether the pad in use is a GameCube controller.
    pub(crate) refresh: RefreshButton,
    pub(crate) gamecube: bool,
    pub(crate) form: IpForm,
    /// The dotted address: the console's own on Create, the host's on Join; empty if none.
    pub(crate) address: [u8; 16],
    pub(crate) port: u16,
    pub(crate) has_password: bool,
    pub(crate) service: Service,
    pub(crate) signed_in: bool,
    pub(crate) via: SignInVia,
    pub(crate) email_set: bool,
    pub(crate) account_password_set: bool,
    pub(crate) account: Name,
    /// The region's value: "Auto", "Auto (Europe)", "Europe", ...
    pub(crate) region: &'static str,
    pub(crate) private: bool,
    pub(crate) code_set: bool,
    pub(crate) entries: [Entry; MAX_ENTRIES],
    pub(crate) entry_count: u8,
    /// The service Online uses, an index into `entries`.
    pub(crate) selected: Option<u8>,
    /// A private choice is held without a row this start (Ruling 1330 C): nothing is marked and
    /// Selected Service says so; never Nintendo.
    pub(crate) unnamed: bool,
    pub(crate) message: &'static str,
    /// Why the last join came to nothing: over `message` while `turn_back` says so.
    pub(crate) reason: &'static str,
    /// Why the service the page shows does not let the account play, in its own words.
    pub(crate) notice: crate::service_notice::Notice,
}

impl View {
    pub(crate) fn entries(&self) -> &[Entry] { &self.entries[..usize::from(self.entry_count).min(MAX_ENTRIES)] }
    pub(crate) fn selected_entry(&self) -> Option<Entry> { self.entries().get(usize::from(self.selected?)).copied() }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Row {
    ConnectBy, RoomType, CreateRoom, JoinRoom, Volunteering, OnlineSettings,
    YourIp, HostIp, Port, Password, Create, Join,
    SelectedService, Service, SignInVia, SignIn, Email, AccountPassword, Account, SignOut,
    Region, Room, RoomCode, BrowseRooms, RefreshButton,
    Entry(u8),
}

const NAMED: [(Row, &str); 25] = [
    (Row::ConnectBy, "connect_by"), (Row::RoomType, "room_type"), (Row::CreateRoom, "create_room"),
    (Row::JoinRoom, "join_room"), (Row::Volunteering, "volunteering"), (Row::OnlineSettings, "online_settings"),
    (Row::YourIp, "your_ip"), (Row::HostIp, "host_ip"), (Row::Port, "port"), (Row::Password, "password"),
    (Row::Create, "create"), (Row::Join, "join"), (Row::SelectedService, "selected_service"),
    (Row::Service, "service"), (Row::SignInVia, "sign_in_via"), (Row::SignIn, "sign_in"), (Row::Email, "email"),
    (Row::AccountPassword, "account_password"), (Row::Account, "account"), (Row::SignOut, "sign_out"),
    (Row::Region, "region"), (Row::Room, "room"), (Row::RoomCode, "room_code"), (Row::BrowseRooms, "browse_rooms"),
    (Row::RefreshButton, "refresh_code_button"),
];
const ENTRY_NAMES: [&str; MAX_ENTRIES] = ["entry_1", "entry_2", "entry_3", "entry_4", "entry_5", "entry_6", "entry_7", "entry_8", "entry_9"];

impl Row {
    /// One byte for `form_state`: 1..=25 the rows, 32.. the picker's entries; 0 is none.
    pub(crate) fn code(self) -> u8 {
        match self {
            Self::Entry(i) => 32 + i.min(MAX_ENTRIES as u8 - 1),
            row => NAMED.iter().position(|(r, _)| *r == row).map_or(0, |i| i as u8 + 1),
        }
    }
    /// The row's name for the Bridge and the harness.
    pub(crate) fn name_of(code: u8) -> Option<&'static str> {
        match code {
            1..=25 => Some(NAMED[usize::from(code) - 1].1),
            32..=40 => Some(ENTRY_NAMES[usize::from(code - 32)]),
            _ => None,
        }
    }
    #[cfg(test)]
    pub(crate) fn names() -> impl Iterator<Item = &'static str> { NAMED.iter().map(|(_, n)| *n).chain(ENTRY_NAMES) }
}

/// A page's rows, in order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Rows { rows: [Row; MAX_ENTRIES], len: usize }

impl Rows {
    fn of(list: &[Row]) -> Self {
        let mut rows = [Row::ConnectBy; MAX_ENTRIES];
        let len = list.len().min(MAX_ENTRIES);
        rows[..len].copy_from_slice(&list[..len]);
        Self { rows, len }
    }
    pub(crate) fn as_slice(&self) -> &[Row] { &self.rows[..self.len] }
    pub(crate) fn get(&self, index: usize) -> Option<Row> { self.as_slice().get(index).copied() }
    pub(crate) fn len(&self) -> usize { self.len }
}

/// The rows of `page` for this view.
pub(crate) fn rows(page: Page, v: &View) -> Rows {
    // The rows by a short name; the three that share a name with a value type are spelt out.
    use Row::{Account, AccountPassword, BrowseRooms, Create, CreateRoom, Email, HostIp, Join, JoinRoom, OnlineSettings,
        Password, Port, Region, Room, RoomCode, SelectedService, SignIn, SignOut, Volunteering, YourIp};
    let (connect, service, via, room_type) = (Row::ConnectBy, Row::Service, Row::SignInVia, Row::RoomType);
    match page {
        Page::Main => match v.connect {
            ConnectBy::Code => Rows::of(&[connect, CreateRoom, JoinRoom, Volunteering, Row::RefreshButton, OnlineSettings]),
            ConnectBy::Ip => Rows::of(&[connect, room_type, CreateRoom, JoinRoom, OnlineSettings]),
        },
        Page::Ip => {
            let (first, last) = match v.form { IpForm::Create => (YourIp, Create), IpForm::Join => (HostIp, Join) };
            if v.room_type.has_password() { Rows::of(&[first, Port, Password, last]) } else { Rows::of(&[first, Port, last]) }
        }
        Page::Settings => match (v.service, v.signed_in, v.via) {
            (Service::Pando, false, _) => Rows::of(&[SelectedService, service, SignIn]),
            (Service::Pando, true, _) => Rows::of(&[SelectedService, service, Account, SignOut]),
            (Service::OpenSmash, false, _) if !EMAIL_SIGN_IN => Rows::of(&[SelectedService, service, SignIn]),
            (Service::OpenSmash, false, SignInVia::Qr) => Rows::of(&[SelectedService, service, via, SignIn]),
            (Service::OpenSmash, false, SignInVia::Email) => Rows::of(&[SelectedService, service, via, Email, AccountPassword, SignIn]),
            (Service::OpenSmash, true, _) if v.private => Rows::of(&[SelectedService, service, Account, Region, Room, RoomCode, BrowseRooms, SignOut]),
            (Service::OpenSmash, true, _) => Rows::of(&[SelectedService, service, Account, Region, Room, BrowseRooms, SignOut]),
        },        Page::Picker => {
            let mut list = [Row::Entry(0); MAX_ENTRIES];
            let n = v.entries().len();
            for (i, slot) in list[..n].iter_mut().enumerate() { *slot = Row::Entry(i as u8); }
            Rows::of(&list[..n])
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Key { Left, Right, A }

/// What a key on a row does. Left and Right never leave the page.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Act {
    None,
    /// A request to the editor; the page stays.
    Post(Action),
    /// A request to the editor, then this page once it is taken.
    Open(Page, Action),
    /// The service picker over this page.
    Picker,
    /// Select the picker's entry and close the picker.
    Choose(u8),
}

pub(crate) fn press(page: Page, row: Row, key: Key, v: &View) -> Act {
    use {Key::*, Row as R};
    let a = key == A;
    let value = |forward: Action, back: Action| match key { Left => Act::Post(back), Right | A => Act::Post(forward) };
    match row {
        R::ConnectBy => Act::Post(Action::ConnectBy),
        R::RoomType => value(Action::RoomTypeNext, Action::RoomTypePrev),
        R::Volunteering => Act::Post(Action::Volunteer),
        R::RefreshButton => value(Action::RefreshNext, Action::RefreshPrev),
        R::Service => Act::Post(Action::Service),
        R::SignInVia => Act::Post(Action::SignInVia),
        R::Region => value(Action::RegionNext, Action::RegionPrev),
        R::Room => Act::Post(Action::RoomPrivacy),
        _ if !a => Act::None,
        R::CreateRoom => match v.connect { ConnectBy::Code => Act::Post(Action::CodeCreate), ConnectBy::Ip => Act::Open(Page::Ip, Action::IpCreate) },
        R::JoinRoom => match v.connect { ConnectBy::Code => Act::Post(Action::CodeJoin), ConnectBy::Ip => Act::Open(Page::Ip, Action::IpJoin) },
        R::OnlineSettings => Act::Open(Page::Settings, Action::Settings),
        R::YourIp | R::Account => Act::None,
        R::HostIp => Act::Post(Action::Address),
        R::Port => Act::Post(Action::Port),
        R::Password => Act::Post(Action::Password),
        R::Create | R::Join => Act::Post(Action::Submit),
        R::SelectedService => Act::Picker,
        R::SignIn => Act::Post(Action::SignIn),
        R::Email => Act::Post(Action::Email),
        R::AccountPassword => Act::Post(Action::AccountPassword),
        R::SignOut => Act::Post(Action::SignOut),
        R::RoomCode => Act::Post(Action::LobbyCode),
        R::BrowseRooms => Act::Post(Action::Browse),
        R::Entry(i) if page == Page::Picker => Act::Choose(i),
        R::Entry(_) => Act::None,
    }
}

/// B: the page one screen back. None leaves the panel's pages (Main goes back to the button).
/// The picker goes back to where it was opened: `from` (None when L3 opened it on the tiles).
pub(crate) fn back(page: Page, from: Option<Page>) -> Option<Page> {
    match page {
        Page::Main => None,
        Page::Ip | Page::Settings => Some(Page::Main),
        Page::Picker => from,
    }
}

/// The picker shows up to this many entries; a longer list scrolls with its cursor.
pub(crate) const PICK_VISIBLE: usize = 8;

/// The picker's entries on screen: (first, count), the cursor always among them; its frame is
/// sized to `count` (boot ssc032-int-sf1, picture 4).
pub(crate) fn pick_window(entries: usize, cursor: usize) -> (usize, usize) {
    let shown = entries.min(PICK_VISIBLE);
    (cursor.saturating_sub(shown.saturating_sub(1)).min(entries - shown), shown)
}

/// The row the cursor goes back to on the page B returned to: the row that opened the page left
/// ("Preserve cursor position"); `follow` puts the cursor on it, or on the first row if it is gone.
pub(crate) fn back_row(opener: Option<Row>) -> Option<Row> {
    opener.filter(|row| matches!(row, Row::CreateRoom | Row::JoinRoom | Row::OnlineSettings))
}

/// The cursor after the rows changed: on the row the player was on if it is still there,
/// else on the nearest one (the same place, or the last row).
pub(crate) fn follow(rows: &[Row], last: Option<Row>, index: usize) -> usize {
    if let Some(at) = last.and_then(|row| rows.iter().position(|r| *r == row)) { return at; }
    index.min(rows.len().saturating_sub(1))
}

/// Where a page's cursor starts: the picker on the selected service, the rest on the first row.
pub(crate) fn start(page: Page, v: &View) -> usize {
    match page { Page::Picker => usize::from(v.selected.unwrap_or(0)).min(v.entries().len().saturating_sub(1)), _ => 0 }
}

/// The arrows the game's font has for its language set. The panes use pallet_menu's font 0,
/// `FOT-RodinNTLGPro-B64`; in the 13.0.5 fonts its two Chinese sets (DFHeiGB-W9, DFNHei-W9) lack
/// ◀ ▶ › and have · ● √; Rodin B and AsiaKGDU have all six.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Glyphs { pub(crate) left: &'static str, pub(crate) right: &'static str, pub(crate) more: &'static str, pub(crate) dot: &'static str }

impl Glyphs {
    pub(crate) const FULL: Self = Self { left: "◀", right: "▶", more: " ›", dot: "·" };
    pub(crate) const CHINESE: Self = Self { left: "<", right: ">", more: "", dot: "·" };
    /// From the application's desired language code (`nn::oe::GetDesiredLanguage`).
    pub(crate) fn for_language(code: &[u8]) -> Self {
        let code = code.split(|b| *b == 0).next().unwrap_or_default();
        if code.starts_with(b"zh") { Self::CHINESE } else { Self::FULL }
    }
}

/// The picker's mark beside the selected service (U+221A, in all four font sets).
pub(crate) const MARK: &str = "√";
/// The status dot (U+25CF, in all four font sets), in its own pane.
pub(crate) const DOT: &str = "●";
pub(crate) const PICKER_TITLE: &str = "SELECT ONLINE SERVICE";
pub(crate) const MAIN_TITLE: &str = "Smash Switch\nConnect";

/// A page's title row. It always stays: messages go to the status line under the rows
/// (Ruling 1322).
pub(crate) fn title(page: Page, v: &View) -> &'static str {
    match page {
        Page::Picker => PICKER_TITLE,
        Page::Main => MAIN_TITLE,
        Page::Ip => match v.form { IpForm::Create => "Create Room", IpForm::Join => "Join Room" },
        Page::Settings => "Online Settings",
    }
}

/// The message box under the rows: on the volunteering row what volunteering means, word for
/// word (Ruling 1283; the coordinator's answer of 13:3xZ), on the refresh button's what it does,
/// else the editor's message. A service's
/// own words (operator, 2026-12-30) stand in for the messages that only say "signed in" or
/// "ended": on Online Settings for the service it shows, elsewhere while Pando's short text is up.
pub(crate) fn message(page: Page, focus: Option<Row>, v: &View) -> &str {
    use crate::relay::quickplay::pando::text::{NOT_ALLOWED, SIGN_IN_ENDED, STATUS_SIGNED_IN, STATUS_THIS_BOOT};
    const YIELD: [&str; 8] = ["", STATUS_SIGNED_IN, STATUS_THIS_BOOT, SIGN_IN_ENDED,
        "Signed in", "Signed in for this boot", "Sign-in ended", "OpenSmash Online closed"];
    if page == Page::Main && focus == Some(Row::Volunteering) { return crate::p2p::volunteer::SETTING_TEXT; }
    if page == Page::Main && focus == Some(Row::RefreshButton) { return new_code_input::SETTING_TEXT; }
    let yields = v.message == NOT_ALLOWED || page == Page::Settings && YIELD.contains(&v.message);
    if yields && !v.notice.is_empty() && fits_under(page, v.notice.as_str(), v) { return v.notice.as_str(); }
    v.message
}

/// What the message box says now: why the join came to nothing while that is up, else `message`.
pub(crate) fn line<'a>(page: Page, focus: Option<Row>, v: &'a View, back: &crate::turn_back::TurnBack, now: u64) -> &'a str {
    if !v.reason.is_empty() && back.says(now, needs_player(v.message)) { return v.reason; }
    message(page, focus, v)
}

/// A service's message that only the player can answer: the reason of a join gives way to it.
pub(crate) fn needs_player(message: &str) -> bool {
    use crate::{https::failure::{NO_NETWORK_EMULATOR_TEXT, NO_NETWORK_TEXT}, relay::quickplay::service::switching::Cause};
    Cause::of(message).is_some_and(Cause::needs_player) || [NO_NETWORK_TEXT, NO_NETWORK_EMULATOR_TEXT].contains(&message)
}

/// The service whose own words `message` gave for `v`, if it did.
pub(crate) fn words_of(message: &str, v: &View) -> Option<Service> {
    if v.notice.is_empty() || message != v.notice.as_str() { return None; }
    Some(if v.message == crate::relay::quickplay::pando::text::NOT_ALLOWED { Service::Pando } else { v.service })
}

/// `text` has room under this page's rows: drawn whole or not at all.
fn fits_under(page: Page, text: &str, v: &View) -> bool {
    let mut out = [0; 2 * MESSAGE_UNITS];
    let (wrapped, _) = crate::signin_page::wrap(text, STATUS_EM, &mut out);
    let lines = message_lines(wrapped).iter().take_while(|line| line.is_some()).count();
    crate::dashboard_layout::message_layout(rows(page, v).len(), lines).is_some()
}

/// The message box's lines, one pane each (`dashboard_layout::MESSAGE_LINES`, 96 units a pane),
/// from a text `signin_page::wrap` already broke. All None when it does not fit them: more lines
/// than panes, or a line of 96 units or more.
pub(crate) fn message_lines(text: &str) -> [Option<&str>; crate::dashboard_layout::MESSAGE_LINES] {
    let mut out = [None; crate::dashboard_layout::MESSAGE_LINES];
    if text.is_empty() { return out; }
    for (i, line) in text.split('\n').enumerate() {
        if i >= out.len() || line.encode_utf16().count() >= TEXT_UNITS { return [None; crate::dashboard_layout::MESSAGE_LINES]; }
        out[i] = Some(line);
    }
    out
}

/// The status line under the rows: its box (the panel's width at font 17 x 24) takes this many
/// hundredths of an em per line (`signin_page::em_hundredths`) and this many lines.
pub(crate) const STATUS_EM: u32 = 3_300;
pub(crate) const STATUS_LINES: usize = 3;

/// Text built into a caller's buffer; nothing is cut.
pub(crate) struct Line<'a> { buf: &'a mut [u8], len: usize, whole: bool }

impl<'a> Line<'a> {
    pub(crate) fn new(buf: &'a mut [u8]) -> Self { Self { buf, len: 0, whole: true } }
    fn push(&mut self, part: &str) -> &mut Self {
        match self.buf.get_mut(self.len..self.len + part.len()) {
            Some(room) => { room.copy_from_slice(part.as_bytes()); self.len += part.len(); }
            None => self.whole = false,
        }
        self
    }
    /// The text, or "" when it did not fit the buffer.
    pub(crate) fn text(self) -> &'a str {
        let Self { buf, len, whole } = self;
        let buf: &'a [u8] = buf;
        if !whole { return ""; }
        core::str::from_utf8(&buf[..len]).unwrap_or("")
    }
}

/// `name` cut to `NAME_CHARS` characters and an ellipsis when it is longer.
pub(crate) fn fit_name(name: &str) -> (&str, bool) {
    match name.char_indices().nth(NAME_CHARS) {
        Some((at, _)) => (&name[..at], true),
        None => (name, false),
    }
}

/// A row's text. The picker's entries are their name and status words; the mark and the dot
/// are panes of their own.
pub(crate) fn text<'a>(row: Row, v: &View, g: Glyphs, buf: &'a mut [u8]) -> &'a str {
    let mut line = Line::new(buf);
    let value = |line: &mut Line<'_>, label: &str, value: &str| { line.push(label).push(g.left).push(" ").push(value).push(" ").push(g.right); };
    match row {
        Row::ConnectBy => value(&mut line, "Connect by: ", match v.connect { ConnectBy::Code => "Room Code", ConnectBy::Ip => "IP Address" }),
        Row::RoomType => value(&mut line, "Room Type: ", v.room_type.label()),
        Row::CreateRoom => { line.push("Create Room"); }
        Row::JoinRoom => { line.push("Join Room"); }
        Row::Volunteering => { line.push(if v.volunteering { "Volunteering: On" } else { "Volunteering: Off" }); }
        Row::RefreshButton => value(&mut line, "Refresh code button: ", v.refresh.label(v.gamecube)),
        Row::OnlineSettings => { line.push("Online Settings").push(g.more); }
        Row::YourIp => { line.push("Your IP: ").push(address(v).unwrap_or("LAN IP unknown")); }
        Row::HostIp => { line.push("Host IP: ").push(address(v).unwrap_or("not set")); }
        Row::Port => { port(&mut line, v.port); }
        Row::Password => { line.push(if v.has_password { "Password: ••••" } else { "Password" }); }
        Row::Create => { line.push("Create"); }
        Row::Join => { line.push("Join"); }
        // restriction: INTERNAL-ONLINE
        Row::SelectedService if v.unnamed => { line.push("Selected Service:\nPrivate Online unavailable"); }
        Row::SelectedService => match v.selected_entry() {
            Some(entry) => {
                line.push("Selected Service: ").push(entry.name);
                if entry.status != Status::NoSignIn { line.push("\n").push(entry.status.words()); }
            }
            None => { line.push("Selected Service: ").push(Status::Checking.words()); }
        },
        Row::Service => value(&mut line, "Service: ", v.service.label()),
        Row::SignInVia => value(&mut line, "Sign in via: ", match v.via { SignInVia::Qr => "QR Code", SignInVia::Email => "Email" }),
        Row::SignIn => { line.push("Sign In"); }
        Row::Email => { if v.email_set { line.push("Email ").push(g.dot).push(" set"); } else { line.push("Email"); } }
        Row::AccountPassword => { if v.account_password_set { line.push("Password ").push(g.dot).push(" set"); } else { line.push("Password"); } }
        Row::Account => {
            line.push("Account: ");
            match fit_name(v.account.as_str()) {
                ("", _) => { line.push("Signed in"); }
                (name, cut) => { line.push(name); if cut { line.push("…"); } }
            }
        }
        Row::SignOut => { line.push("Sign Out"); }
        Row::Region => value(&mut line, "Region: ", v.region),
        Row::Room => value(&mut line, "Room: ", if v.private { "Private" } else { "Public" }),
        Row::RoomCode => { line.push(if v.code_set { "Room Code: ••••••••" } else { "Room Code: not set" }); }
        Row::BrowseRooms => { line.push("Browse Rooms"); }
        Row::Entry(i) => {
            if let Some(entry) = v.entries().get(usize::from(i)) {
                line.push(entry.name);
                if entry.status != Status::NoSignIn { line.push("  ").push(entry.status.words()); }
            }
        }
    }
    line.text()
}

fn address(v: &View) -> Option<&str> {
    let end = v.address.iter().position(|b| *b == 0).unwrap_or(v.address.len());
    core::str::from_utf8(&v.address[..end]).ok().filter(|s| !s.is_empty())
}

fn port(line: &mut Line<'_>, port: u16) {
    let mut digits = [0u8; 5];
    let mut n = port;
    let mut at = digits.len();
    loop {
        at -= 1;
        digits[at] = b'0' + (n % 10) as u8;
        n /= 10;
        if n == 0 { break; }
    }
    line.push("Port: ").push(core::str::from_utf8(&digits[at..]).unwrap_or(""));
}

/// The dot's status on a row, if the row has one: Selected Service and the picker's entries.
pub(crate) fn dot(row: Row, v: &View) -> Option<Status> {
    match row {
        Row::SelectedService if v.unnamed => None,
        Row::SelectedService => Some(v.selected_entry().map_or(Status::Checking, |e| e.status)).filter(|s| *s != Status::NoSignIn),
        Row::Entry(i) => v.entries().get(usize::from(i)).map(|e| e.status).filter(|s| *s != Status::NoSignIn),
        _ => None,
    }
}

/// Whether the picker marks this entry as the selected service.
pub(crate) fn marked(row: Row, v: &View) -> bool { matches!(row, Row::Entry(i) if v.selected == Some(i)) }

#[cfg(test)]
mod tests;
