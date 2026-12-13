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
const TEXT: usize = 508;
const CUSTOM_SIZE: usize = ROW_SIZE + 4;
const REPLACEMENT: usize = ARCHIVE_SIZE.next_multiple_of(16);
pub const CAPACITY: usize = REPLACEMENT + BFLYT_SIZE + CUSTOM_SIZE;
pub const HASH40: u64 = 0x313cbe0d89;

fn signature(bytes: &[u8]) -> u32 {
    bytes.iter().fold(2166136261u32, |h, byte| (h ^ u32::from(*byte)).wrapping_mul(16777619))
}

fn put32(bytes: &mut [u8], at: usize, value: usize) {
    bytes[at..at + 4].copy_from_slice(&(value as u32).to_le_bytes());
}

/// Returns the new archive length. A different layout remains byte-for-byte intact.
pub fn add_button(buffer: &mut [u8], actual: usize) -> Option<usize> {
    if actual != ARCHIVE_SIZE || buffer.len() < CAPACITY
        || signature(&buffer[..DATA]) != 0x750c82f4
        || signature(&buffer[LAYOUT..LAYOUT+BFLYT_SIZE]) != 0xfe0aa332 {
        return None;
    }
    buffer[actual..REPLACEMENT].fill(0);
    let after = WIRELESS + ROW_SIZE;
    buffer.copy_within(LAYOUT..LAYOUT + after, REPLACEMENT);
    buffer.copy_within(LAYOUT + WIRELESS..LAYOUT + after, REPLACEMENT + after);
    buffer.copy_within(LAYOUT + after..LAYOUT + BFLYT_SIZE, REPLACEMENT + after + CUSTOM_SIZE);
    let layout = &mut buffer[REPLACEMENT..CAPACITY];
    put32(layout, 12, BFLYT_SIZE + CUSTOM_SIZE);
    layout[16..18].copy_from_slice(&44u16.to_le_bytes());
    let row = &mut layout[after..after + CUSTOM_SIZE];
    put32(row, 4, CUSTOM_SIZE);
    row[12..36].fill(0);
    row[12..20].copy_from_slice(b"eden_btn");
    // Original row centre x=127 in panel coordinates. Both share y and parent.
    row[44..48].copy_from_slice(&(-537.0_f32).to_le_bytes());
    // Hidden until the foreground dashboard and both control bindings qualify.
    row[8] &= !1;
    let text = &mut row[TEXT..];
    put32(text, 4, CUSTOM_SIZE - TEXT);
    let title = "Eden Connect";
    let length = (title.len() + 1) as u16 * 2;
    text[84..86].copy_from_slice(&length.to_le_bytes());
    text[86..88].copy_from_slice(&length.to_le_bytes());
    put32(text, 128, 0); // no localized message ID for this independent textbox
    text[168..].fill(0);
    for (slot, ch) in text[168..].as_chunks_mut::<2>().0.iter_mut().zip(title.encode_utf16()) {
        slot.copy_from_slice(&ch.to_le_bytes());
    }
    // All other SARC members stay in place with their original alignment.
    put32(buffer, NODE+8, REPLACEMENT - DATA);
    put32(buffer, NODE+12, CAPACITY - DATA);
    put32(buffer, 8, CAPACITY);
    Some(CAPACITY)
}
