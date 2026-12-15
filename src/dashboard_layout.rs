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
const LABEL_SIZE: usize = 168 + 128;
const LABEL_NAMES: [&[u8]; 7] = [b"eden_label0", b"eden_label1", b"eden_label2", b"eden_label3", b"eden_label4", b"eden_label5", b"eden_label6"];
// Seven sibling rows, each with room for a worker-formatted address or prompt.
const ROW_NAMES: [&[u8];7] = [b"eden_btn",b"eden_title",b"eden_field_1",b"eden_field_2",b"eden_field_3",b"eden_field_4",b"eden_field_5"];
const BACKGROUND:usize = 2892;
const BACKGROUND_SIZE:usize = 136;
const FORM_STATUS_SIZE:usize=LABEL_SIZE;
const CUSTOM_SIZE: usize = BACKGROUND_SIZE + LABEL_SIZE;
const REPLACEMENT: usize = ARCHIVE_SIZE.next_multiple_of(16);
pub const CAPACITY: usize = REPLACEMENT + BFLYT_SIZE + ROW_SIZE + CUSTOM_SIZE * ROW_NAMES.len() + FORM_STATUS_SIZE;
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
    let added = ROW_SIZE + CUSTOM_SIZE * ROW_NAMES.len() + FORM_STATUS_SIZE;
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
    let status=REPLACEMENT+INSERT+added-FORM_STATUS_SIZE;
    let title=REPLACEMENT+INSERT+CUSTOM_SIZE+ROW_SIZE+BACKGROUND_SIZE;
    buffer.copy_within(title..title+LABEL_SIZE,status);
    let pane=&mut buffer[status..status+LABEL_SIZE];
    pane[12..36].fill(0);
    pane[12..28].copy_from_slice(b"eden_form_status");
    pane[48..52].copy_from_slice(&318f32.to_le_bytes());
    pane[112..116].copy_from_slice(&22f32.to_le_bytes());
    pane[116..120].copy_from_slice(&31f32.to_le_bytes());
    let layout=&mut buffer[REPLACEMENT..CAPACITY];
    put32(layout,12,BFLYT_SIZE+added);
    layout[16..18].copy_from_slice(&(45+2*ROW_NAMES.len() as u16).to_le_bytes());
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
    let qr = &mut layout[INSERT+LOCAL_TEXT..INSERT+LOCAL_TEXT+QR_SIZE];
    qr_picture(&mut qr[..PICTURE], material, true);
    qr[PICTURE..PICTURE+8].copy_from_slice(b"pas1\x08\0\0\0");
    for strip in qr[PICTURE+8..QR_SIZE-8].as_chunks_mut::<PICTURE>().0 {
        qr_picture(strip, material, false);
    }
    qr[QR_SIZE-8..].copy_from_slice(b"pae1\x08\0\0\0");
    put32(buffer,832+8,LOCAL_NEW-LOCAL_DATA);
    put32(buffer,832+12,LOCAL_CAPACITY-LOCAL_DATA);
    put32(buffer,8,LOCAL_CAPACITY);
    Some(LOCAL_CAPACITY)
}

// The game has already copied this SARC, including TrainingRooms' optional
// waiting HUD. Relocate one intact key-help layout into the padding before
// the shader. Its old span makes room for one additional native TextBox.
pub fn add_waiting_status(archive: &mut [u8]) -> bool {
    const DATA:usize=12288;
    const LAYOUT_NODE:usize=32+54*16;
    const HELP_NODE:usize=LAYOUT_NODE+16;
    let (directory,layout_hash,start,end,help,spare,insert,source) = match archive.len() {
        1_284_116 => (0x011b059e,0x7390d5c1,93248,109384,109392,25472,14376,8952),
        1_836_932 => (0x6df1deb6,0xaffb84ba,93160,378892,378896,25344,283972,88064),
        // TrainingRooms' current info_waiting.tra1 output. Keep both signatures exact.
        1_914_756 => (0x795e6b4a,0xfa99335c,93160,389860,389864,25344,294940,88176),
        _=>return false,
    };
    if signature(&archive[..DATA])!=directory || signature(&archive[DATA+start..DATA+end])!=layout_hash {
        return false;
    }
    const HELP_SIZE:usize=2432;
    archive.copy_within(DATA+help..DATA+help+HELP_SIZE,DATA+spare);
    put32(archive,HELP_NODE+8,spare);
    put32(archive,HELP_NODE+12,spare+HELP_SIZE);
    put32(archive,LAYOUT_NODE+12,end+LOCAL_TEXT);
    let layout=&mut archive[DATA+start..DATA+end+LOCAL_TEXT];
    let original=end-start;
    layout.copy_within(insert..original,insert+LOCAL_TEXT);
    layout.copy_within(source..source+168,insert);
    put32(layout,12,original+LOCAL_TEXT);
    let count=u16::from_le_bytes(layout[16..18].try_into().unwrap());
    layout[16..18].copy_from_slice(&(count+1).to_le_bytes());
    let pane=&mut layout[insert..insert+LOCAL_TEXT];
    put32(pane,4,LOCAL_TEXT);
    pane[8]&=!1;
    pane[9]=0;
    pane[12..36].fill(0);
    pane[12..23].copy_from_slice(b"eden_status");
    pane[44..48].copy_from_slice(&560f32.to_le_bytes());
    pane[48..52].copy_from_slice(&425f32.to_le_bytes());
    pane[68..72].copy_from_slice(&1f32.to_le_bytes());
    pane[72..76].copy_from_slice(&1f32.to_le_bytes());
    pane[76..80].copy_from_slice(&745f32.to_le_bytes());
    pane[80..84].copy_from_slice(&58f32.to_le_bytes());
    pane[112..116].copy_from_slice(&28f32.to_le_bytes());
    pane[116..120].copy_from_slice(&34f32.to_le_bytes());
    reserve_text(pane);
    true
}
