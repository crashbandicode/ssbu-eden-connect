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
const CLOCK_LABEL: usize = 3172;
// 96 UTF-16 units: a sign-in's two lines and the longest approved message fit whole.
const LABEL_SIZE: usize = 168 + 192;
const LABEL_NAMES: [&[u8]; 7] = [b"eden_label0", b"eden_label1", b"eden_label2", b"eden_label3", b"eden_label4", b"eden_label5", b"eden_label6"];
// Seven sibling rows, each with room for a worker-formatted address or prompt.
const ROW_NAMES: [&[u8];7] = [b"eden_btn",b"eden_title",b"eden_field_1",b"eden_field_2",b"eden_field_3",b"eden_field_4",b"eden_field_5"];
const BACKGROUND:usize = 2892;
const BACKGROUND_SIZE:usize = 136;
const FORM_STATUS_SIZE:usize=LABEL_SIZE;
const CUSTOM_SIZE: usize = BACKGROUND_SIZE + LABEL_SIZE;
const REPLACEMENT: usize = ARCHIVE_SIZE.next_multiple_of(16);
// Ruling 1307 B2: the QR code of a main-menu sign-in follows the form status line.
pub const CAPACITY: usize = REPLACEMENT + BFLYT_SIZE + ROW_SIZE + CUSTOM_SIZE * ROW_NAMES.len() + FORM_STATUS_SIZE + QR_SIZE;
/// Where the panel's QR code sits: under the title row, centred on the rows.
const PANEL_QR: (f32, f32) = (-367.0, 40.0);
/// The panel rows' material: untextured, so the vertex colours give white and black.
const PANEL_MATERIAL: u16 = 3;
pub const HASH40: u64 = 0x313cbe0d89;

fn signature(bytes: &[u8]) -> u32 {
    bytes.iter().fold(2166136261u32, |h, byte| (h ^ u32::from(*byte)).wrapping_mul(16777619))
}

fn put32(bytes: &mut [u8], at: usize, value: usize) {
    bytes[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
}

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

/// Returns the new archive length. A different layout remains byte-for-byte intact.
pub fn add_button(buffer: &mut [u8], actual: usize) -> Option<usize> {
    if actual != ARCHIVE_SIZE || buffer.len() < CAPACITY
        || signature(&buffer[..DATA]) != 0x750c82f4
        || signature(&buffer[LAYOUT..LAYOUT+BFLYT_SIZE]) != 0xfe0aa332 {
        return None;
    }
    buffer[actual..REPLACEMENT].fill(0);
    let added = ROW_SIZE + CUSTOM_SIZE * ROW_NAMES.len() + FORM_STATUS_SIZE + QR_SIZE;
    buffer.copy_within(LAYOUT..LAYOUT + INSERT, REPLACEMENT);
    buffer.copy_within(LAYOUT + INSERT..LAYOUT + BFLYT_SIZE, REPLACEMENT + INSERT + added);
    for (index, name) in ROW_NAMES.iter().enumerate() {
        let start = REPLACEMENT + INSERT + index * CUSTOM_SIZE + usize::from(index != 0)*ROW_SIZE;
        buffer.copy_within(LAYOUT + BACKGROUND..LAYOUT + BACKGROUND + BACKGROUND_SIZE, start);
        let icon_size = if index == 0 { ROW_SIZE } else { 0 };
        if icon_size != 0 {
            let at=start+BACKGROUND_SIZE;
            buffer.copy_within(LAYOUT+WIRELESS..LAYOUT+WIRELESS+ROW_SIZE,at);
            let icon=&mut buffer[at..at+ROW_SIZE];
            icon[12..36].fill(0);
            icon[12..21].copy_from_slice(b"eden_icon");
            icon[8]&=!1;
            icon[44..48].copy_from_slice(&(-525f32).to_le_bytes());
            icon[68..72].copy_from_slice(&0.70f32.to_le_bytes());
            icon[72..76].copy_from_slice(&0.70f32.to_le_bytes());
        }
        let label_start=start+BACKGROUND_SIZE+icon_size;
        buffer.copy_within(LAYOUT + CLOCK_LABEL..LAYOUT + CLOCK_LABEL + 168, label_start);
        let (prefix, tail)=buffer.split_at_mut(label_start);
        let row=&mut prefix[start..start+BACKGROUND_SIZE];
        let label=&mut tail[..LABEL_SIZE];
        let y = if index == 0 { 65.5 } else { 365.5 - (index - 1) as f32 * 110.0 };
        for (pane, name) in [(&mut *row, *name), (&mut *label, LABEL_NAMES[index])] {
            pane[8] &= !1;
            pane[12..36].fill(0);
            pane[12..12 + name.len()].copy_from_slice(name);
            pane[44..48].copy_from_slice(&(-367f32).to_le_bytes());
            pane[48..52].copy_from_slice(&y.to_le_bytes());
        }
        row[9]=0;
        // Stock dashboard title material, untextured with a white endpoint.
        row[100..102].copy_from_slice(&3u16.to_le_bytes());
        row[76..80].copy_from_slice(&400f32.to_le_bytes());
        let height = if index==0 {143f32} else {108f32};
        row[80..84].copy_from_slice(&height.to_le_bytes());
        put32(label, 4, LABEL_SIZE);
        let center=if index==0 {-327f32} else {-367f32};
        label[44..48].copy_from_slice(&center.to_le_bytes());
        label[76..80].copy_from_slice(&310f32.to_le_bytes());
        label[112..116].copy_from_slice(&32f32.to_le_bytes());
        label[116..120].copy_from_slice(&38f32.to_le_bytes());
        label[88..90].copy_from_slice(&3u16.to_le_bytes());
        label[90..92].copy_from_slice(&0u16.to_le_bytes());
        reserve_text(label);
    }
    let status=REPLACEMENT+INSERT+added-FORM_STATUS_SIZE-QR_SIZE;
    let title=REPLACEMENT+INSERT+CUSTOM_SIZE+ROW_SIZE+BACKGROUND_SIZE;
    buffer.copy_within(title..title+LABEL_SIZE,status);
    let pane=&mut buffer[status..status+LABEL_SIZE];
    pane[12..36].fill(0);
    pane[12..28].copy_from_slice(b"eden_form_status");
    pane[48..52].copy_from_slice(&318f32.to_le_bytes());
    pane[112..116].copy_from_slice(&22f32.to_le_bytes());
    pane[116..120].copy_from_slice(&31f32.to_le_bytes());
    // The QR tree right after the status line: `ssc_qr` is its next sibling, as on the Rooms List.
    qr_tree(&mut buffer[status+FORM_STATUS_SIZE..status+FORM_STATUS_SIZE+QR_SIZE], PANEL_MATERIAL, PANEL_QR);
    let layout=&mut buffer[REPLACEMENT..CAPACITY];
    put32(layout,12,BFLYT_SIZE+added);
    layout[16..18].copy_from_slice(&(45+2*ROW_NAMES.len() as u16 + QR_RUNS as u16 + 3).to_le_bytes());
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
    t[44..48].copy_from_slice(&(-480f32).to_le_bytes());t[48..52].copy_from_slice(&362f32.to_le_bytes());
    t[76..80].copy_from_slice(&860f32.to_le_bytes());t[80..84].copy_from_slice(&58f32.to_le_bytes());
    t[112..116].copy_from_slice(&26f32.to_le_bytes());t[116..120].copy_from_slice(&38f32.to_le_bytes());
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
    let (x, y) = banner.unwrap_or((560.0, 425.0));
    pane[44..48].copy_from_slice(&x.to_le_bytes());
    pane[48..52].copy_from_slice(&y.to_le_bytes());
    pane[68..72].copy_from_slice(&1f32.to_le_bytes());
    pane[72..76].copy_from_slice(&1f32.to_le_bytes());
    let (width, height, font_x, font_y): (f32, f32, f32, f32) =
        if banner.is_some() { (300.0, 42.0, 21.0, 26.0) } else { (745.0, 58.0, 28.0, 34.0) };
    pane[76..80].copy_from_slice(&width.to_le_bytes());
    pane[80..84].copy_from_slice(&height.to_le_bytes());
    pane[112..116].copy_from_slice(&font_x.to_le_bytes());
    pane[116..120].copy_from_slice(&font_y.to_le_bytes());
    reserve_text(pane);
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

    #[test]
    fn the_panel_archive_has_room_for_its_qr_and_96_unit_lines() {
        const { assert!(CAPACITY == REPLACEMENT + BFLYT_SIZE + ROW_SIZE + CUSTOM_SIZE * ROW_NAMES.len() + FORM_STATUS_SIZE + QR_SIZE) };
        const { assert!((LABEL_SIZE - 168) / 2 == 96) };
        const { assert!(crate::signin_page::LINE_BYTES <= 96) };
        assert!(crate::https::failure::CONSOLE_DATE_TEXT.encode_utf16().count() < 96);
    }
}