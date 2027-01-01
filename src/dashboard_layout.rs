//! Add a sibling to the stock Local Wireless row while its SARC is loading.
//! Both the archive directory and layout are pinned to the 13.0.5 assets.
//! The existing parts keep their order, names, animation groups and contents.
const ARCHIVE_SIZE: usize = 203132;
const DATA: usize = 4096;
const NODE: usize = 144;
const LAYOUT: usize = DATA + 2064;
const BFLYT_SIZE: usize = 8592;
const WIRELESS: usize = 4672;
const ROW_SIZE: usize = 700;
// Sibling of the native clipping pane, in the same animated dashboard panel.
const INSERT: usize = 7528;
/// The RootPane's own closing `pae1`: the service picker's panes are its last children, drawn
/// over the main menu whether the side panel is open or not.
const ROOT_END: usize = 8128;
const CLOCK_LABEL: usize = 3172;
// 96 UTF-16 units: a sign-in's lines and the longest approved message fit whole.
const LABEL_SIZE: usize = 168 + 192;
/// A one-glyph pane (the status dot, the picker's mark): eight UTF-16 units.
const SMALL_SIZE: usize = 168 + 16;
/// The button, the title and the eight rows of the longest page (Online Settings, signed in,
/// private room: Ruling 1319).
const LABEL_NAMES: [&[u8]; 10] = [b"eden_label0", b"eden_label1", b"eden_label2", b"eden_label3", b"eden_label4", b"eden_label5", b"eden_label6", b"eden_label7", b"eden_label8", b"eden_label9"];
/// Rows under the title (the button and the title are the first two panes).
#[cfg(any(test, target_os = "switch"))]
pub(crate) const PANEL_ROWS: usize = ROW_NAMES.len() - 2;
const ROW_NAMES: [&[u8]; 10] = [b"eden_btn", b"eden_title", b"eden_field_1", b"eden_field_2", b"eden_field_3", b"eden_field_4", b"eden_field_5", b"eden_field_6", b"eden_field_7", b"eden_field_8"];
const BACKGROUND:usize = 2892;
const BACKGROUND_SIZE:usize = 136;
/// The message box: 320 UTF-16 units, so a service's own words (`service_notice`) fit whole.
#[cfg(any(test, target_os = "switch"))]
pub(crate) const MESSAGE_UNITS: usize = 320;
/// The message box is one 96-unit text pane per line, the reserve every other panel text pane
/// has. A single pane with a 256-unit reserve (a5e5efd) was never drawn on the boot of
/// ssc032-int-sf1, while the 96-unit status line of 573e615 was.
const FORM_STATUS_SIZE:usize=LABEL_SIZE;
/// The message box's lines, each its own plain pane. The status pane (`eden_form_status`) holds
/// only a sign-in's lines: it is moved and restored by the sign-in, and as a message line its
/// line went missing (smoke boot aa5df7d).
pub(crate) const MESSAGE_LINES: usize = 8;
const MESSAGE_NAMES: [&[u8]; MESSAGE_LINES] = [b"eden_msg_0", b"eden_msg_1", b"eden_msg_2", b"eden_msg_3", b"eden_msg_4", b"eden_msg_5", b"eden_msg_6", b"eden_msg_7"];
const CUSTOM_SIZE: usize = BACKGROUND_SIZE + LABEL_SIZE;
const REPLACEMENT: usize = ARCHIVE_SIZE.next_multiple_of(16);

/// The panel's rows (layout units, the side panel's own space; y grows upwards). The game's help
/// bar starts at y -425 (the 13.0.5 main menu still, 1080 rows: its top at row 965) and the stock
/// panel's own lowest row ends at -447; the side menu starts at x -167. The rows are 600 wide to
/// the left of it, the longest row ("Room Type: ◀ OpenSmash (Yuzu Room) ▶", 570 units at font 26)
/// fits, and title + 8 rows + the status line stay above -425 at 720p and 1080p alike (the
/// layout is 1920 x 1080 units at either resolution).
/// The rows end `BORDER_CLEAR` left of the side menu: its border leans left towards the top
/// (boot ssc032-int-sf1: the longest row's ▶ sat on it at 1080).
pub(crate) const ROW_X: f32 = -532.0;
pub(crate) const ROW_WIDTH: f32 = 640.0;
#[cfg(test)]
const BORDER_CLEAR: f32 = 45.0;
/// A row's text box: 20 units inside the row on each side.
pub(crate) const ROW_TEXT_WIDTH: f32 = ROW_WIDTH - 40.0;
pub(crate) const ROW_HEIGHT: f32 = 78.0;
pub(crate) const ROW_STEP: f32 = 82.0;
pub(crate) const TITLE_Y: f32 = 365.5;
pub(crate) const ROW_FONT: (f32, f32) = (26.0, 30.0);
/// The status dots: the font's dot is wider than high (26 x 16 px at 30 x 30), so a narrower x scale makes it round (for the operator's word).
const DOT_FONT: (f32, f32) = (18.0, 30.0);
/// The status line under the rows: three lines at 17 x 24 (`menu_model::STATUS_LINES`).
pub(crate) const STATUS_Y: f32 = -377.0;
pub(crate) const STATUS_SIZE: (f32, f32) = (580.0, 88.0);
pub(crate) const STATUS_FONT: (f32, f32) = (17.0, 24.0);
#[cfg(any(test, target_os = "switch"))]
/// The message box of a page with `rows` rows under its title: all the height between its last
/// row and the help bar (top, bottom). The longest page leaves the status line's own box.
pub(crate) fn message_box(rows: usize) -> (f32, f32) {
    (row_y(rows.max(1) + 1) - ROW_HEIGHT / 2.0 - 4.0, HELP_BAR_TOP + 4.0)
}

/// The space above and below the message box's lines, inside its backing.
#[cfg(any(test, target_os = "switch"))]
pub(crate) const MESSAGE_PAD: f32 = 6.0;

/// The message box for `lines` lines under a page of `rows` rows: its backing's centre and height,
/// and the centre of each line, from the top. None when there is no line, more lines than panes,
/// or they do not fit above the help bar.
#[cfg(any(test, target_os = "switch"))]
pub(crate) fn message_layout(rows: usize, lines: usize) -> Option<(f32, f32, [f32; MESSAGE_LINES])> {
    if lines == 0 || lines > MESSAGE_LINES { return None; }
    let (top, bottom) = message_box(rows);
    let height = lines as f32 * STATUS_FONT.1 + 2.0 * MESSAGE_PAD;
    if top - height < bottom { return None; }
    let first = top - MESSAGE_PAD - STATUS_FONT.1 / 2.0;
    Some((top - height / 2.0, height, core::array::from_fn(|i| first - i as f32 * STATUS_FONT.1)))
}

/// The help bar's top and the side menu's left edge.
#[cfg(any(test, target_os = "switch"))]
pub(crate) const HELP_BAR_TOP: f32 = -425.0;
#[cfg(test)]
const SIDE_MENU_LEFT: f32 = -167.0;
/// The Selected Service row's dot, at the left end of the first row under the title.
const PANEL_DOT: (f32, f32) = (ROW_X - ROW_WIDTH / 2.0 + 30.0, TITLE_Y - ROW_STEP);

/// The service picker (RootPane space: the screen's centre is 0, 0): a backdrop, its title and
/// nine entries, each with its mark (√) and its status dot.
pub(crate) const PICK_ENTRIES: usize = 9;
pub(crate) const PICK_TITLE_Y: f32 = 390.0;
const PICK_ROW_NAMES: [&[u8]; 10] = [b"ssc_pick_0", b"ssc_pick_1", b"ssc_pick_2", b"ssc_pick_3", b"ssc_pick_4", b"ssc_pick_5", b"ssc_pick_6", b"ssc_pick_7", b"ssc_pick_8", b"ssc_pick_9"];
const PICK_LABEL_NAMES: [&[u8]; 10] = [b"ssc_pick_text0", b"ssc_pick_text1", b"ssc_pick_text2", b"ssc_pick_text3", b"ssc_pick_text4", b"ssc_pick_text5", b"ssc_pick_text6", b"ssc_pick_text7", b"ssc_pick_text8", b"ssc_pick_text9"];
const PICK_MARK_NAMES: [&[u8]; 9] = [b"ssc_pick_mark1", b"ssc_pick_mark2", b"ssc_pick_mark3", b"ssc_pick_mark4", b"ssc_pick_mark5", b"ssc_pick_mark6", b"ssc_pick_mark7", b"ssc_pick_mark8", b"ssc_pick_mark9"];
const PICK_DOT_NAMES: [&[u8]; 9] = [b"ssc_pick_dot1", b"ssc_pick_dot2", b"ssc_pick_dot3", b"ssc_pick_dot4", b"ssc_pick_dot5", b"ssc_pick_dot6", b"ssc_pick_dot7", b"ssc_pick_dot8", b"ssc_pick_dot9"];
const PICK_ADDED: usize = BACKGROUND_SIZE + CUSTOM_SIZE * PICK_ROW_NAMES.len() + 2 * SMALL_SIZE * PICK_ENTRIES;
const PICK_SECTIONS: usize = 1 + 2 * PICK_ROW_NAMES.len() + 2 * PICK_ENTRIES;
/// The picker's columns: its mark, its dot, then its text from the left.
const PICK_MARK_X: f32 = -270.0;
const PICK_DOT_X: f32 = -232.0;
pub(crate) const PICK_TEXT: (f32, f32) = (45.0, 490.0);

/// A service's words in the picker's own panes, over the middle of the main menu: the title row,
/// the lines, then the row that closes it.
#[cfg(any(test, target_os = "switch"))]
pub(crate) const NOTICE_FONT: (f32, f32) = (20.0, 28.0);
#[cfg(any(test, target_os = "switch"))]
pub(crate) const NOTICE_LINE: f32 = 32.0;
#[cfg(any(test, target_os = "switch"))]
const NOTICE_PAD: f32 = 16.0;
#[cfg(any(test, target_os = "switch"))]
pub(crate) struct NoticeLayout { pub height: f32, pub title: f32, pub lines: [f32; MESSAGE_LINES], pub close: f32 }
/// Around y 0; `lines` lines, at most the panes there are.
#[cfg(any(test, target_os = "switch"))]
pub(crate) fn notice_layout(lines: usize) -> NoticeLayout {
    let text = lines.min(MESSAGE_LINES) as f32 * NOTICE_LINE + 2.0 * NOTICE_PAD;
    let height = 2.0 * ROW_HEIGHT + text + 12.0;
    let title = height / 2.0 - 6.0 - ROW_HEIGHT / 2.0;
    let first = title - ROW_HEIGHT / 2.0 - NOTICE_PAD - NOTICE_LINE / 2.0;
    NoticeLayout { height, title, lines: core::array::from_fn(|i| first - i as f32 * NOTICE_LINE), close: -title }
}

const PANEL_ADDED: usize = ROW_SIZE + CUSTOM_SIZE * ROW_NAMES.len() + BACKGROUND_SIZE + FORM_STATUS_SIZE + QR_SIZE + SMALL_SIZE
    + LABEL_SIZE * MESSAGE_NAMES.len();
// Ruling 1307 B2: the QR code of a main-menu sign-in follows the form status line.
pub const CAPACITY: usize = REPLACEMENT + BFLYT_SIZE + PANEL_ADDED + PICK_ADDED;
/// Where the panel's QR code sits: under the title row, centred on the rows.
pub(crate) const PANEL_QR: (f32, f32) = (ROW_X, 40.0);
/// The panel rows' material: untextured, so the vertex colours give white and black.
const PANEL_MATERIAL: u16 = 3;
pub const HASH40: u64 = 0x313cbe0d89;

fn signature(bytes: &[u8]) -> u32 {
    bytes.iter().fold(2166136261u32, |h, byte| (h ^ u32::from(*byte)).wrapping_mul(16777619))
}

/// A pane's user data in its pan1 header, after its 24-byte name.
const USER_DATA: std::ops::Range<usize> = 36..44;

fn put32(bytes: &mut [u8], at: usize, value: usize) {
    bytes[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
}

fn putf(bytes: &mut [u8], at: usize, value: f32) { bytes[at..at + 4].copy_from_slice(&value.to_le_bytes()); }

// Use the same ForceAssignTextLength recipe as TrainingRooms' layout builder.
fn reserve_text(text: &mut [u8]) {
    const FORCE_ASSIGN_TEXT_LENGTH: u16 = 2;
    let bytes = (text.len() - 168) as u16;
    text[84..86].copy_from_slice(&bytes.to_le_bytes());
    text[86..88].copy_from_slice(&bytes.to_le_bytes());
    let flags = u16::from_le_bytes([text[94], text[95]]) | FORCE_ASSIGN_TEXT_LENGTH;
    text[94..96].copy_from_slice(&flags.to_le_bytes());
    put32(text, 128, 0);
    text[168..].fill(0);
}

/// A hidden row picture `name` at (x, y), `w` x `h`, from the stock panel background.
fn row_picture(buffer: &mut [u8], at: usize, name: &[u8], (x, y): (f32, f32), (w, h): (f32, f32)) {
    buffer.copy_within(LAYOUT + BACKGROUND..LAYOUT + BACKGROUND + BACKGROUND_SIZE, at);
    let row = &mut buffer[at..at + BACKGROUND_SIZE];
    row[8] &= !1;
    row[9] = 0;
    row[12..36].fill(0);
    row[USER_DATA].fill(0);
    row[12..12 + name.len()].copy_from_slice(name);
    putf(row, 44, x);
    putf(row, 48, y);
    // Stock dashboard title material, untextured with a white endpoint.
    row[100..102].copy_from_slice(&PANEL_MATERIAL.to_le_bytes());
    putf(row, 76, w);
    putf(row, 80, h);
}

/// A hidden text pane `name` of `size` bytes at (x, y), `w` x `h`, from the stock clock label.
/// `left` aligns its text to the box's left edge, else it is centred.
fn text_pane(buffer: &mut [u8], (at, size): (usize, usize), name: &[u8], (x, y): (f32, f32), (w, h): (f32, f32), font: (f32, f32), left: bool) {
    buffer.copy_within(LAYOUT + CLOCK_LABEL..LAYOUT + CLOCK_LABEL + 168, at);
    let label = &mut buffer[at..at + size];
    put32(label, 4, size);
    label[8] &= !1;
    label[12..36].fill(0);
    // The pane's user data (pan1 +36..44) is ours, not the clock label's: the runtime keeps flags
    // there (`PANEL_MOVED` on the status line). Carried over, it read "moved" and every frame put
    // back geometry never saved, so the status line never showed (boot ssc032-fix-xp1, finding D).
    label[USER_DATA].fill(0);
    label[12..12 + name.len()].copy_from_slice(name);
    putf(label, 44, x);
    putf(label, 48, y);
    putf(label, 76, w);
    putf(label, 80, h);
    putf(label, 112, font.0);
    putf(label, 116, font.1);
    label[88..90].copy_from_slice(&3u16.to_le_bytes());
    label[90..92].copy_from_slice(&0u16.to_le_bytes());
    if left {
        // ui2d text position (horizontal left, vertical centre) and line alignment left.
        label[92] = 1;
        label[93] = 1;
    }
    reserve_text(label);
}

/// The y of the panel's `index`-th row pane: the button, the title, then the rows.
pub(crate) fn row_y(index: usize) -> f32 {
    if index == 0 { 65.5 } else { TITLE_Y - (index - 1) as f32 * ROW_STEP }
}

/// The y of the picker's `index`-th row: its title, then its entries.
pub(crate) fn pick_y(index: usize) -> f32 { PICK_TITLE_Y - index as f32 * ROW_STEP }

/// Returns the new archive length. A different layout remains byte-for-byte intact.
pub fn add_button(buffer: &mut [u8], actual: usize) -> Option<usize> {
    if actual != ARCHIVE_SIZE || buffer.len() < CAPACITY
        || signature(&buffer[..DATA]) != 0x750c82f4
        || signature(&buffer[LAYOUT..LAYOUT+BFLYT_SIZE]) != 0xfe0aa332 {
        return None;
    }
    buffer[actual..REPLACEMENT].fill(0);
    // The stock layout in three parts around the two insertions, from the back.
    buffer.copy_within(LAYOUT + ROOT_END..LAYOUT + BFLYT_SIZE, REPLACEMENT + ROOT_END + PANEL_ADDED + PICK_ADDED);
    buffer.copy_within(LAYOUT + INSERT..LAYOUT + ROOT_END, REPLACEMENT + INSERT + PANEL_ADDED);
    buffer.copy_within(LAYOUT..LAYOUT + INSERT, REPLACEMENT);
    let mut at = REPLACEMENT + INSERT;
    for (index, name) in ROW_NAMES.iter().enumerate() {
        let y = row_y(index);
        if index == 0 {
            // The button keeps its place beside the stock rows, with its icon.
            row_picture(buffer, at, name, (-367.0, y), (400.0, 143.0));
            at += BACKGROUND_SIZE;
            buffer.copy_within(LAYOUT+WIRELESS..LAYOUT+WIRELESS+ROW_SIZE, at);
            let icon=&mut buffer[at..at+ROW_SIZE];
            icon[12..36].fill(0);
            icon[12..21].copy_from_slice(b"eden_icon");
            icon[8]&=!1;
            putf(icon, 44, -525.0);
            putf(icon, 68, 0.70);
            putf(icon, 72, 0.70);
            at += ROW_SIZE;
            text_pane(buffer, (at, LABEL_SIZE), LABEL_NAMES[index], (-327.0, y), (310.0, 60.0), (32.0, 38.0), false);
        } else {
            row_picture(buffer, at, name, (ROW_X, y), (ROW_WIDTH, ROW_HEIGHT));
            at += BACKGROUND_SIZE;
            text_pane(buffer, (at, LABEL_SIZE), LABEL_NAMES[index], (ROW_X, y), (ROW_TEXT_WIDTH, ROW_HEIGHT - 2.0), ROW_FONT, false);
        }
        at += LABEL_SIZE;
    }
    // The message box's backing first, so its lines draw over it.
    row_picture(buffer, at, b"eden_msg_bg", (ROW_X, STATUS_Y), (ROW_WIDTH, STATUS_SIZE.1));
    at += BACKGROUND_SIZE;
    text_pane(buffer, (at, FORM_STATUS_SIZE), b"eden_form_status", (ROW_X, STATUS_Y), STATUS_SIZE, STATUS_FONT, false);
    at += FORM_STATUS_SIZE;
    // The QR tree right after the status line: `ssc_qr` is its next sibling, as on the Rooms List.
    qr_tree(&mut buffer[at..at + QR_SIZE], PANEL_MATERIAL, PANEL_QR);
    at += QR_SIZE;
    text_pane(buffer, (at, SMALL_SIZE), b"eden_dot", PANEL_DOT, (40.0, 40.0), DOT_FONT, false);
    at += SMALL_SIZE;
    for name in MESSAGE_NAMES {
        text_pane(buffer, (at, LABEL_SIZE), name, (ROW_X, STATUS_Y), (STATUS_SIZE.0, STATUS_FONT.1 + 2.0), STATUS_FONT, false);
        at += LABEL_SIZE;
    }
    debug_assert_eq!(at, REPLACEMENT + INSERT + PANEL_ADDED);
    // The picker, the RootPane's last children.
    let mut at = REPLACEMENT + ROOT_END + PANEL_ADDED;
    let top = pick_y(0) + ROW_HEIGHT / 2.0 + 6.0;
    let bottom = pick_y(PICK_ENTRIES) - ROW_HEIGHT / 2.0 - 6.0;
    row_picture(buffer, at, b"ssc_pick_bg", (0.0, (top + bottom) / 2.0), (ROW_WIDTH + 24.0, top - bottom));
    at += BACKGROUND_SIZE;
    for (index, (row, label)) in PICK_ROW_NAMES.iter().zip(PICK_LABEL_NAMES).enumerate() {
        let y = pick_y(index);
        row_picture(buffer, at, row, (0.0, y), (ROW_WIDTH, ROW_HEIGHT));
        at += BACKGROUND_SIZE;
        let (x, w, left) = if index == 0 { (0.0, ROW_TEXT_WIDTH, false) } else { (PICK_TEXT.0, PICK_TEXT.1, true) };
        text_pane(buffer, (at, LABEL_SIZE), label, (x, y), (w, ROW_HEIGHT - 2.0), ROW_FONT, left);
        at += LABEL_SIZE;
    }
    for (index, (mark, dot)) in PICK_MARK_NAMES.iter().zip(PICK_DOT_NAMES).enumerate() {
        let y = pick_y(index + 1);
        text_pane(buffer, (at, SMALL_SIZE), mark, (PICK_MARK_X, y), (36.0, 40.0), ROW_FONT, false);
        at += SMALL_SIZE;
        text_pane(buffer, (at, SMALL_SIZE), dot, (PICK_DOT_X, y), (36.0, 40.0), DOT_FONT, false);
        at += SMALL_SIZE;
    }
    debug_assert_eq!(at, REPLACEMENT + ROOT_END + PANEL_ADDED + PICK_ADDED);
    let layout=&mut buffer[REPLACEMENT..CAPACITY];
    put32(layout,12,BFLYT_SIZE+PANEL_ADDED+PICK_ADDED);
    let sections = 45 + 2 * ROW_NAMES.len() + 1 + QR_RUNS + 3 + 1 + MESSAGE_NAMES.len() + PICK_SECTIONS;
    layout[16..18].copy_from_slice(&(sections as u16).to_le_bytes());
    // All other SARC members stay in place with their original alignment.
    put32(buffer, NODE+8, REPLACEMENT - DATA);
    put32(buffer, NODE+12, CAPACITY - DATA);
    put32(buffer, 8, CAPACITY);
    Some(CAPACITY)
}
// local_top.bflyt, from the stock room-list SARC. Give its RootPane an
// independent textbox. The Deluxe-native device counter remains in its own tree.
pub const LOCAL_HASH:u64=0x2db57f2c97;
const LOCAL_ARCHIVE:usize=1_244_060;
const LOCAL_DATA:usize=8192;
const LOCAL_LAYOUT:usize=126624;
const LOCAL_LEN:usize=22064;
const LOCAL_NEW:usize=LOCAL_ARCHIVE.next_multiple_of(16);
const LOCAL_TEXT:usize=168+192;
/// The room's status line on the Rooms List and in the waiting room: width and font x size.
pub(crate) const LIST_LINE:(f32,f32)=(860.0,26.0);
pub(crate) const WAITING_LINE:(f32,f32)=(910.0,28.0);
const LIST_Y:f32=362.0;
const WAITING_Y:f32=425.0;
/// The line's centre and font on the Rooms List (`list`) or in the waiting room. The host's code
/// with its button under it (`code`) is two lines in a larger font: on the list between the title
/// and **Create a Room**, in the waiting room from where the one line stands downwards.
#[cfg(any(test, target_os = "switch"))]
pub(crate) const fn screen_line(list:bool,code:bool)->(f32,(f32,f32)) {
    match (list,code) {
        (true,false)=>(LIST_Y,(LIST_LINE.1,38.0)),
        (true,true)=>(LIST_Y,(LIST_LINE.1,38.0)),
        (false,false)=>(WAITING_Y,(WAITING_LINE.1,34.0)),
        (false,true)=>(WAITING_Y,(WAITING_LINE.1,34.0)),
    }
}
// A solid Picture can cover one horizontal run. Version 3 has at most
// fifteen disjoint runs per row. Hidden children belong to one native parent.
pub(crate) const QR_RUNS: usize = 29 * 15;
const PICTURE: usize = 104;
const QR_SIZE: usize = PICTURE * (1 + QR_RUNS) + 16; // parent, pas1, children, pae1
pub const LOCAL_CAPACITY:usize=LOCAL_NEW+LOCAL_LEN+LOCAL_TEXT+QR_SIZE;

/// The backing Picture at `at`, its `pas1`, the hidden strips and `pae1`.
fn qr_tree(qr: &mut [u8], material: u16, at: (f32, f32)) {
    qr_picture(&mut qr[..PICTURE], material, true);
    qr[..PICTURE][44..48].copy_from_slice(&at.0.to_le_bytes());
    qr[..PICTURE][48..52].copy_from_slice(&at.1.to_le_bytes());
    qr[PICTURE..PICTURE+8].copy_from_slice(b"pas1\x08\0\0\0");
    for strip in qr[PICTURE+8..QR_SIZE-8].as_chunks_mut::<PICTURE>().0 {
        qr_picture(strip, material, false);
    }
    qr[QR_SIZE-8..].copy_from_slice(b"pae1\x08\0\0\0");
}

fn qr_picture(dst: &mut [u8], material: u16, backing: bool) {
    dst.fill(0);
    dst[..4].copy_from_slice(b"pic1");
    put32(dst, 4, PICTURE);
    dst[10] = 255;
    let name: &[u8] = if backing { b"ssc_qr" } else { b"qr_run" };
    dst[12..12+name.len()].copy_from_slice(name);
    for at in [68,72] { dst[at..at+4].copy_from_slice(&1f32.to_le_bytes()); }
    if backing {
        dst[48..52].copy_from_slice(&100f32.to_le_bytes());
        for at in [76,80] { dst[at..at+4].copy_from_slice(&296f32.to_le_bytes()); }
        dst[84..100].fill(255);
    } else {
        for at in [87,91,95,99] { dst[at] = 255; }
    }
    dst[100..102].copy_from_slice(&material.to_le_bytes());
}

pub fn add_status(buffer:&mut [u8],actual:usize)->Option<usize> {
    if actual!=LOCAL_ARCHIVE || buffer.len()<LOCAL_CAPACITY
        || signature(&buffer[..LOCAL_DATA])!=0xdff77221
        || signature(&buffer[LOCAL_LAYOUT..LOCAL_LAYOUT+LOCAL_LEN])!=0x2e88b036 {return None;}
    const INSERT:usize=19644; // last child of RootPane, above the native backgrounds
    buffer[actual..LOCAL_NEW].fill(0);
    buffer.copy_within(LOCAL_LAYOUT..LOCAL_LAYOUT+INSERT,LOCAL_NEW);
    buffer.copy_within(LOCAL_LAYOUT+19452..LOCAL_LAYOUT+19452+168,LOCAL_NEW+INSERT);
    buffer.copy_within(LOCAL_LAYOUT+INSERT..LOCAL_LAYOUT+LOCAL_LEN,LOCAL_NEW+INSERT+LOCAL_TEXT+QR_SIZE);
    let layout=&mut buffer[LOCAL_NEW..LOCAL_CAPACITY];
    put32(layout,12,LOCAL_LEN+LOCAL_TEXT+QR_SIZE);
    layout[16..18].copy_from_slice(&(149u16 + QR_RUNS as u16 + 3).to_le_bytes());
    let t=&mut layout[INSERT..INSERT+LOCAL_TEXT];
    put32(t,4,LOCAL_TEXT);
    t[8] &= !1;
    t[12..36].fill(0);t[12..23].copy_from_slice(b"eden_status");
    t[44..48].copy_from_slice(&(-480f32).to_le_bytes());t[48..52].copy_from_slice(&LIST_Y.to_le_bytes());
    t[76..80].copy_from_slice(&LIST_LINE.0.to_le_bytes());t[80..84].copy_from_slice(&58f32.to_le_bytes());
    t[112..116].copy_from_slice(&LIST_LINE.1.to_le_bytes());t[116..120].copy_from_slice(&38f32.to_le_bytes());
    t[93]=0; // two lines are centred under each other
    reserve_text(t);
    // The status TextBox's native material already supplies the solid endpoints.
    let material = u16::from_le_bytes([t[88], t[89]]);
    qr_tree(&mut layout[INSERT+LOCAL_TEXT..INSERT+LOCAL_TEXT+QR_SIZE], material, (0.0, 100.0));
    put32(buffer,832+8,LOCAL_NEW-LOCAL_DATA);
    put32(buffer,832+12,LOCAL_CAPACITY-LOCAL_DATA);
    put32(buffer,8,LOCAL_CAPACITY);
    Some(LOCAL_CAPACITY)
}

mod waiting;
#[cfg(any(test, target_os = "switch"))]
pub(crate) mod search;

#[cfg(any(test, target_os = "switch"))]
pub(crate) enum BannerMode {
    Nintendo,
    Private(&'static str),
    Pending,
    Refused,
    /// A switch or open that did not finish, named by its cause.
    Cause(&'static str),
    /// A cause on a file-defined service: the text around the service's name.
    Named { before: &'static str, name: &'static str, after: &'static str },
    RestartForSwitch,
    RecoveryClosed,
}

/// Bytes the banner text may have.
#[cfg(any(test, target_os = "switch"))]
pub(crate) const BANNER_BYTES: usize = 21;

#[cfg(any(test, target_os = "switch"))]
impl BannerMode {
    fn restart_prompt(enabled: bool) -> &'static str {
        if enabled { "Restart: L3 / GC X+Y" } else { "Restart Smash then L3" }
    }

    pub(crate) fn label(self) -> &'static str {
        match self {
            // Nintendo's own Online has no banner: nothing is painted.
            Self::Nintendo => "",
            Self::Private(label) | Self::Cause(label) => label,
            Self::Pending => "Parking and switching...",
            // A named cause has no fixed text; `text` builds it.
            Self::Refused | Self::Named { .. } => "Switch failed",
            // "GC X+Y" is the hold for a GameCube controller; named only while it is on.
            Self::RestartForSwitch => Self::restart_prompt(crate::relay::quickplay::service::gc_switch()),
            Self::RecoveryClosed => "Save recovery failed",
        }
    }

    /// The banner text. A named cause shows the service's own name when the
    /// whole text fits the banner and the word "service" when it does not.
    pub(crate) fn text(self, buffer: &mut [u8; BANNER_BYTES]) -> &str {
        let Self::Named { before, name, after } = self else { return self.label() };
        let name = if !name.is_empty() && before.len() + name.len() + after.len() <= BANNER_BYTES { name }
            else if before.is_empty() { "Service" } else { "service" };
        let mut length = 0;
        for part in [before, name, after] {
            let Some(room) = buffer.get_mut(length..length + part.len()) else { return Self::Refused.label() };
            room.copy_from_slice(part.as_bytes());
            length += part.len();
        }
        std::str::from_utf8(&buffer[..length]).unwrap_or(Self::Refused.label())
    }

    /// What the UI pass does with the banner pane: paint this text and show
    /// the pane, or with `None` hide the pane.
    pub(crate) fn painted(self, buffer: &mut [u8; BANNER_BYTES]) -> Option<&str> {
        Some(self.text(buffer)).filter(|text| !text.is_empty())
    }
}

/// The count text a relay service's banner alternates with: "12 online, 3 rooms",
/// or the players alone when both do not fit the banner.
#[cfg(any(test, target_os = "switch"))]
pub(crate) fn count_text(online: crate::net_state::Online, buffer: &mut [u8; BANNER_BYTES]) -> &str {
    use std::io::Write;
    let rooms = if online.rooms == 1 { "room" } else { "rooms" };
    let mut length = 0;
    for both in [true, false] {
        let mut room = &mut buffer[..];
        let written = if both { write!(room, "{} online, {} {rooms}", online.seats, online.rooms) }
            else { write!(room, "{} online", online.seats) };
        length = BANNER_BYTES - room.len();
        if written.is_ok() { break; }
    }
    std::str::from_utf8(&buffer[..length]).unwrap_or("")
}

/// Room for our menu's Pando line.
#[cfg(any(test, target_os = "switch"))]
pub(crate) const MENU_LINE_BYTES: usize = 64;

/// Pando's card text in one banner turn (Ruling 987 C drafts, the operator decides): the
/// total "33 online", or with `split` "27 Eden, 6 Switch"; the total when the split does not
/// fit the banner or is not known.
#[cfg(any(test, target_os = "switch"))]
pub(crate) fn pando_card_text(counts: crate::net_state::PandoCounts, split: bool, buffer: &mut [u8; BANNER_BYTES]) -> &str {
    use std::io::Write;
    let divided = counts.split.filter(|_| split);
    let mut length = 0;
    for pair in [divided, None] {
        let mut room = &mut buffer[..];
        let written = match pair {
            Some((eden, switch)) => write!(room, "{eden} Eden, {switch} Switch"),
            None => write!(room, "{} online", counts.total),
        };
        length = BANNER_BYTES - room.len();
        if written.is_ok() { break; }
    }
    std::str::from_utf8(&buffer[..length]).unwrap_or("")
}

/// Pando's line on our menu page: "33 playing now: 27 on Eden, 6 on Switch", or the total
/// alone ("33 playing now") without the split.
#[cfg(any(test, target_os = "switch"))]
pub(crate) fn pando_menu_text(counts: crate::net_state::PandoCounts, buffer: &mut [u8; MENU_LINE_BYTES]) -> &str {
    use std::io::Write;
    let mut room = &mut buffer[..];
    let written = match counts.split {
        Some((eden, switch)) => write!(room, "{} playing now: {eden} on Eden, {switch} on Switch", counts.total),
        None => write!(room, "{} playing now", counts.total),
    };
    let length = MENU_LINE_BYTES - room.len();
    // At most 50 bytes with 15-bit counts; a line that did not fit is never cut.
    if written.is_err() { return ""; }
    std::str::from_utf8(&buffer[..length]).unwrap_or("")
}

// Commit only after the directory, pane tree and all copy ranges have been validated.
pub fn add_waiting_status(archive: &mut [u8]) -> bool {
    let Some(edit) = waiting::plan(archive) else { return false; };
    insert_status(archive, edit, None);
    true
}

/// Add a hidden text sibling to the shared Main card. Only the Online instance
/// is shown by the UI pass; its native focused and unfocused captions stay intact.
pub fn add_mode_banner(archive: &mut [u8]) -> bool {
    let Some(edit) = waiting::main_button(archive) else { return false; };
    let source = edit.data + edit.layout.start + edit.source;
    let anchor = |at| f32::from_le_bytes(archive[at..at + 4].try_into().unwrap());
    let (x, y) = (anchor(source + 44), anchor(source + 48));
    if !x.is_finite() || !y.is_finite() { return false; }
    // Beside the globe on the same card, above the stock caption and help bar.
    insert_status(archive, edit, Some((x + 234.0, y + 120.0)));
    true
}

fn insert_status(archive: &mut [u8], edit: waiting::Edit, banner: Option<(f32, f32)>) {
    let data = edit.data;
    if let Some((node, old, dest)) = edit.move_help {
        archive.copy_within(data + old.start..data + old.end, data + dest);
        put32(archive, node + 8, dest);
        put32(archive, node + 12, dest + old.len());
    }
    let original = edit.layout.len();
    let (insert, source) = (edit.insert, edit.source);
    put32(archive, edit.node + 12, edit.layout.end + LOCAL_TEXT);
    let layout = &mut archive[data + edit.layout.start..data + edit.layout.end + LOCAL_TEXT];
    layout.copy_within(insert..original,insert+LOCAL_TEXT);
    // A banner is inserted before its source, so the same native parent
    // supplies the caption's transform and clipping bounds.
    let source = source + usize::from(source >= insert) * LOCAL_TEXT;
    layout.copy_within(source..source+168,insert);
    put32(layout,12,original+LOCAL_TEXT);
    let count=u16::from_le_bytes(layout[16..18].try_into().unwrap());
    layout[16..18].copy_from_slice(&(count+1).to_le_bytes());
    let pane=&mut layout[insert..insert+LOCAL_TEXT];
    put32(pane,4,LOCAL_TEXT);
    pane[8]&=!1;
    pane[9]=0;
    if banner.is_some() { pane[10] = 255; }
    pane[12..36].fill(0);
    pane[12..23].copy_from_slice(b"eden_status");
    let (x, y) = banner.unwrap_or((480.0, WAITING_Y));
    pane[44..48].copy_from_slice(&x.to_le_bytes());
    pane[48..52].copy_from_slice(&y.to_le_bytes());
    pane[68..72].copy_from_slice(&1f32.to_le_bytes());
    pane[72..76].copy_from_slice(&1f32.to_le_bytes());
    let (width, height, font_x, font_y): (f32, f32, f32, f32) =
        if banner.is_some() { (300.0, 42.0, 21.0, 26.0) } else { (WAITING_LINE.0, 58.0, WAITING_LINE.1, 34.0) };
    pane[76..80].copy_from_slice(&width.to_le_bytes());
    pane[80..84].copy_from_slice(&height.to_le_bytes());
    pane[112..116].copy_from_slice(&font_x.to_le_bytes());
    pane[116..120].copy_from_slice(&font_y.to_le_bytes());
    reserve_text(pane);
    // The Online tile's banner: its source caption's shadow (offset for the caption's large font)
    // drew the small text a second time a few pixels away (boot ssc032-int-sf1, picture 1).
    if banner.is_some() { clear_shadow(pane); } else { pane[93] = 0; }
}

/// The txt1 flag word (beside ForceAssignTextLength, bit 1): bit 0 draws the text's shadow.
fn clear_shadow(pane: &mut [u8]) {
    const SHADOW_ENABLED: u16 = 1;
    let flags = u16::from_le_bytes([pane[94], pane[95]]) & !SHADOW_ENABLED;
    pane[94..96].copy_from_slice(&flags.to_le_bytes());
}

#[cfg(test)]
mod qr_tests {
    use super::*;

    fn f32_at(bytes: &[u8], at: usize) -> f32 { f32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) }

    #[test]
    fn the_panel_qr_tree_is_the_rooms_list_tree_at_its_own_place() {
        let mut panel = vec![0xaa; QR_SIZE];
        let mut local = vec![0xaa; QR_SIZE];
        qr_tree(&mut panel, PANEL_MATERIAL, PANEL_QR);
        qr_tree(&mut local, 7, (0.0, 100.0));
        // The backing: named ssc_qr, hidden until a sign-in shows it, at its place.
        assert_eq!(&panel[..4], b"pic1");
        assert!(panel[12..].starts_with(b"ssc_qr\0"));
        assert_eq!(panel[8] & 1, 0);
        assert_eq!((f32_at(&panel, 44), f32_at(&panel, 48)), PANEL_QR);
        assert_eq!((f32_at(&local, 44), f32_at(&local, 48)), (0.0, 100.0), "the Rooms List's place is unchanged");
        // Its children: one hidden strip per run, between pas1 and pae1.
        assert_eq!(&panel[PICTURE..PICTURE + 4], b"pas1");
        assert_eq!(&panel[QR_SIZE - 8..QR_SIZE - 4], b"pae1");
        let strips = |tree: &[u8]| tree[PICTURE + 8..QR_SIZE - 8].as_chunks::<PICTURE>().0.to_vec();
        assert_eq!(strips(&panel).len(), QR_RUNS);
        assert!(strips(&panel).iter().all(|s| s.starts_with(b"pic1") && s[12..].starts_with(b"qr_run\0") && s[8] & 1 == 0
            && u16::from_le_bytes([s[100], s[101]]) == PANEL_MATERIAL));
        // The two trees differ only in the backing's place and in the material.
        let differ = |a: &[u8], b: &[u8]| a.iter().zip(b).enumerate().filter(|(_, (x, y))| x != y).map(|(i, _)| i).collect::<Vec<_>>();
        assert!(differ(&panel[..PICTURE], &local[..PICTURE]).iter().all(|i| (44..52).contains(i) || (100..102).contains(i)));
        assert_eq!(panel[PICTURE..PICTURE + 8], local[PICTURE..PICTURE + 8]);
        for (p, l) in strips(&panel).iter().zip(strips(&local)) {
            assert!(differ(p, &l).iter().all(|i| (100..102).contains(i)));
        }
    }

    /// Both lines of the host's code: on the Rooms List under the title (its lower edge 467 units
    /// above the screen's centre) and above the Create a Room button (322), in the waiting room
    /// under the game's own "Waiting..." (451). The code stands where the one line did.
    #[test]
    fn the_code_and_its_button_fit_between_the_games_own_parts() {
        let lines = |list| { let (y, (_, font)) = screen_line(list, true); [y + font, y, y - font] };
        let [top, _, bottom] = lines(true);
        // A letter's ink ends at least 0.2 of the font above its cell's lower edge.
        assert!(top <= 467.0 && bottom + 0.2 * 42.0 >= 322.0, "{top} {bottom}");
        let [top, middle, _] = lines(false);
        assert!(top <= 451.0);
        assert_eq!((top + middle) / 2.0, screen_line(false, false).0);
        // The largest writing on either line of text: larger than the line without a button.
        for list in [true, false] {
            let ((_, code), (_, plain)) = (screen_line(list, true), screen_line(list, false));
            assert!(code.0 > plain.0 && code.1 > plain.1);
        }
        assert_eq!(screen_line(true, true).0, screen_line(true, false).0, "the sign-in's own move of this pane looks at its place");
    }

    #[test]
    fn the_panel_archive_has_room_for_its_qr_and_96_unit_lines() {
        const { assert!(CAPACITY == REPLACEMENT + BFLYT_SIZE + ROW_SIZE + CUSTOM_SIZE * ROW_NAMES.len() + BACKGROUND_SIZE
            + FORM_STATUS_SIZE + QR_SIZE + SMALL_SIZE + LABEL_SIZE * MESSAGE_LINES + PICK_ADDED) };
        const { assert!((LABEL_SIZE - 168) / 2 == 96) };
        const { assert!(crate::signin_page::LINE_BYTES <= 96) };
        assert!(crate::https::failure::CONSOLE_DATE_TEXT.encode_utf16().count() < 96);
        // Boot ssc032-int-sf1, picture 4: every message line is a 96-unit pane, as the status line
        // that was drawn on 573e615; the lines together hold the longest message.
        assert_eq!(FORM_STATUS_SIZE, LABEL_SIZE, "the status line keeps the drawn 96-unit reserve");
        const { assert!(MESSAGE_LINES * 95 >= crate::menu_model::MESSAGE_UNITS) };
        const { assert!((LABEL_SIZE - 168) / 2 == crate::menu_model::TEXT_UNITS) };
    }

    /// Every page's title and eight rows, the status line and the picker stay above the game's
    /// help bar and left of its side menu, with the same row height on every page; the longest
    /// page fits (Rulings 1315, 1319).
    #[test]
    fn rows_status_and_picker_stay_clear_of_the_help_bar_and_side_menu() {
        assert_eq!(ROW_NAMES.len() - 2, crate::menu_model::MAX_ROWS, "title + the longest page");
        const { assert!(ROW_HEIGHT < ROW_STEP, "rows never overlap") };
        for index in 1..ROW_NAMES.len() {
            let y = row_y(index);
            assert!(y - ROW_HEIGHT / 2.0 > STATUS_Y + STATUS_SIZE.1 / 2.0, "row {index} above the status line");
        }
        const {
            assert!(STATUS_Y - STATUS_SIZE.1 / 2.0 >= HELP_BAR_TOP, "status line above the help bar");
            // Picture 3: clear space between the rows and the side menu's border.
            assert!(ROW_X + ROW_WIDTH / 2.0 <= SIDE_MENU_LEFT - BORDER_CLEAR && ROW_X - ROW_WIDTH / 2.0 >= -960.0);
            assert!(STATUS_SIZE.0 <= ROW_WIDTH);
            // Three status lines at 24 fit the box.
            assert!(crate::menu_model::STATUS_LINES as f32 * STATUS_FONT.1 <= STATUS_SIZE.1);
            // The status box takes `STATUS_EM` hundredths of an em per line at font 17 (0.97 units per
            // em-unit, measured on the still).
            assert!(crate::menu_model::STATUS_EM as f32 / 100.0 * STATUS_FONT.0 * 0.97 <= STATUS_SIZE.0);
            assert!(PICK_ENTRIES == crate::menu_model::MAX_ENTRIES);
            assert!(PICK_MARK_X > -ROW_WIDTH / 2.0 && PICK_TEXT.0 - PICK_TEXT.1 / 2.0 > PICK_DOT_X && PICK_TEXT.0 + PICK_TEXT.1 / 2.0 <= ROW_WIDTH / 2.0);
            assert!(PANEL_DOT.0 > ROW_X - ROW_WIDTH / 2.0);
        }
        // The picker: title and nine entries between the top ticker (y 440) and the help bar.
        assert!(pick_y(0) + ROW_HEIGHT / 2.0 + 6.0 < 440.0);
        assert!(pick_y(PICK_ENTRIES) - ROW_HEIGHT / 2.0 - 6.0 > HELP_BAR_TOP);
        // The panel's dot sits in the first row under the title.
        assert_eq!(PANEL_DOT.1.to_bits(), row_y(2).to_bits());
        // The message box of the longest page is the status line's box; every page's stays above the help bar.
        let (top, bottom) = message_box(crate::menu_model::MAX_ROWS);
        assert!(top <= STATUS_Y + STATUS_SIZE.1 / 2.0 && bottom >= HELP_BAR_TOP && top - bottom >= crate::menu_model::STATUS_LINES as f32 * STATUS_FONT.1);
        // The QR code (296 units) stays inside the rows and above the status line.
        assert!(PANEL_QR.1 - 148.0 > STATUS_Y + STATUS_SIZE.1 / 2.0 + 24.0 * 3.0);
    }

    /// Picture 4 / finding D: the message box under every page's rows. Three lines fit under the
    /// longest page, all five under Main; the box starts under the last row and ends above the
    /// help bar; its lines lie inside its backing, one font line apart.
    #[test]
    fn the_message_box_fits_under_every_page() {
        for rows in 1..=crate::menu_model::MAX_ROWS {
            let last_row_bottom = row_y(rows + 1) - ROW_HEIGHT / 2.0;
            for lines in 1..=MESSAGE_LINES {
                let Some((y, h, at)) = message_layout(rows, lines) else {
                    assert!(rows > 5, "{lines} lines under {rows} rows");
                    continue;
                };
                assert!(y + h / 2.0 < last_row_bottom && y - h / 2.0 >= HELP_BAR_TOP, "{rows} rows, {lines} lines");
                for (i, line) in at[..lines].iter().enumerate() {
                    assert!(line + STATUS_FONT.1 / 2.0 <= y + h / 2.0 && line - STATUS_FONT.1 / 2.0 >= y - h / 2.0);
                    if i > 0 { assert_eq!(at[i - 1] - line, STATUS_FONT.1); }
                }
            }
            assert!(message_layout(rows, crate::menu_model::STATUS_LINES).is_some(), "the status line's three lines under {rows} rows");
        }
        assert!(message_layout(5, 0).is_none() && message_layout(5, MESSAGE_LINES + 1).is_none());
    }

    /// The panel with a service's words: its lines lie between the title and the closing row,
    /// inside the backing, over the middle of the main menu and clear of the help bar; each has
    /// a pane of its own, and font 20 keeps `PANEL_EM` inside the rows' text width.
    #[test]
    fn a_services_words_fit_the_panel_over_the_main_menu() {
        const { assert!(MESSAGE_LINES < PICK_LABEL_NAMES.len() - 1, "a title, the lines, the closing row") };
        for lines in 1..=MESSAGE_LINES {
            let at = notice_layout(lines);
            assert!(at.height / 2.0 < 390.0 && -at.height / 2.0 > HELP_BAR_TOP, "{lines}");
            assert!(at.title + ROW_HEIGHT / 2.0 < at.height / 2.0 && at.close - ROW_HEIGHT / 2.0 > -at.height / 2.0);
            assert!(at.lines[0] + NOTICE_LINE / 2.0 <= at.title - ROW_HEIGHT / 2.0);
            assert!(at.lines[lines - 1] - NOTICE_LINE / 2.0 >= at.close + ROW_HEIGHT / 2.0, "{lines}");
            for pair in at.lines.windows(2) { assert_eq!(pair[0] - pair[1], NOTICE_LINE); }
        }
        const { assert!(NOTICE_FONT.1 <= NOTICE_LINE) };
        assert!(crate::service_notice::PANEL_EM as f32 / 100.0 * NOTICE_FONT.0 * 0.97 <= ROW_TEXT_WIDTH);
    }

    /// Boot ssc032-fix-xp1, finding D: the status line (the message box's first line) was the one
    /// line not drawn. Every pane SSC adds starts with its own zero user data, never the cloned
    /// clock label's or background's, so the runtime's flag byte there (`PANEL_MOVED`) starts clear.
    #[test]
    fn added_panes_start_with_zero_user_data() {
        let mut buffer = vec![0xa5u8; LAYOUT + BFLYT_SIZE + 2 * FORM_STATUS_SIZE];
        let at = LAYOUT + BFLYT_SIZE;
        text_pane(&mut buffer, (at, FORM_STATUS_SIZE), b"eden_form_status", (ROW_X, STATUS_Y), STATUS_SIZE, STATUS_FONT, false);
        assert!(buffer[at + 36..at + 44].iter().all(|b| *b == 0), "text pane user data");
        assert!(buffer[at + 12..].starts_with(b"eden_form_status\0"));
        let at = at + FORM_STATUS_SIZE;
        row_picture(&mut buffer, at, b"eden_msg_bg", (ROW_X, STATUS_Y), (ROW_WIDTH, STATUS_SIZE.1));
        assert!(buffer[at + 36..at + 44].iter().all(|b| *b == 0), "picture user data");
    }

    /// Boot ssc032-text-sfB (Surface, aa5df7d), the failing view read from memory: the status pane had
    /// x 0, width 0, font width 0, and stale heap bytes in its user data (the game copies the
    /// layout's user data up to its first NUL only). `menu_qr` took a nonzero byte there as "moved"
    /// and restored a geometry it had never saved (zeros). Its moved state is now its own, kept with
    /// the pane it moved; nothing reads a pane's user data as a flag.
    #[test]
    fn the_sign_in_move_is_not_read_from_pane_user_data() {
        let runtime = include_str!("runtime/dashboard.rs");
        let menu_qr = &runtime[runtime.find("unsafe fn menu_qr(").unwrap()..runtime.find("unsafe fn paint_qr(").unwrap()];
        assert!(!menu_qr.contains("user_data"), "menu_qr reads or writes pane user data");
        assert!(menu_qr.contains("MOVED_PANE.load(Relaxed) == status as usize"), "moved means: this pane was moved and saved");
    }

    /// Smoke boot aa5df7d (Surface): every message's first line was missing, the lines below it
    /// drawn. The first line was the sign-in's status pane (`eden_form_status`), which the sign-in
    /// moves and restores (`menu_qr`); the four lines that drew are plain panes. Every message line
    /// is now its own plain pane; the status pane serves the sign-in only.
    #[test]
    fn message_lines_are_plain_panes_not_the_sign_in_status() {
        let expected: [&[u8]; 8] = [b"eden_msg_0", b"eden_msg_1", b"eden_msg_2", b"eden_msg_3", b"eden_msg_4", b"eden_msg_5", b"eden_msg_6", b"eden_msg_7"];
        assert_eq!(&MESSAGE_NAMES[..], &expected[..]);
        let runtime = include_str!("runtime/dashboard.rs");
        let panes = &runtime[runtime.find("const MESSAGE_PANES").unwrap()..];
        let panes = &panes[..panes.find(";\n").unwrap()];
        assert!(!panes.contains("eden_form_status") && panes.contains("c\"eden_msg_0\""), "{panes}");
        let status = &runtime[runtime.find("unsafe fn paint_status(").unwrap()..runtime.find("unsafe fn draw(root").unwrap()];
        assert!(!status.contains("Some(status)"), "the status pane carries no message line");
    }

    /// Picture 1: the Online tile's banner has no shadow, which drew it twice; the flag word keeps
    /// its other bits (ForceAssignTextLength).
    #[test]
    fn the_banner_is_drawn_once() {
        let mut pane = [0u8; LOCAL_TEXT];
        pane[94..96].copy_from_slice(&0x0013u16.to_le_bytes());
        clear_shadow(&mut pane);
        assert_eq!(u16::from_le_bytes([pane[94], pane[95]]), 0x0012);
        let source = include_str!("dashboard_layout.rs");
        let insert = &source[source.find("fn insert_status(").unwrap()..source.find("fn clear_shadow(").unwrap()];
        assert!(insert.contains("if banner.is_some() { clear_shadow(pane); }"));
    }
}