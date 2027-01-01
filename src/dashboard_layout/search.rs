//! "Searching for room" on the black screen of a join by code, and "Becoming host" or "Loading
//! Rooms List" on the one between a lost lobby and the Rooms List. While SSC holds the
//! Local Wireless parent the game draws one layout, `fade`: a black picture over the screen,
//! with no text box and no font. The words are plain white pictures added to that layout,
//! hidden until `eden_connect_status_frame` shows them.
use super::{put32, putf, signature};

/// ui/layout/system/fade/fade/layout.arc of 13.0.5.
pub(crate) const FADE_HASH: u64 = 0x255d184b77;
const ARCHIVE: usize = 17160;
const DATA: usize = 4096;
/// The SARC node of blyt/fade.bflyt, and that member.
const NODE: usize = 80;
const LAYOUT: usize = DATA + 1136;
const LAYOUT_LEN: usize = 1000;
/// Its material list (one material, 84 bytes at +16), the black picture and the end of the
/// pane `fade`, which closes that pane's children.
const MATERIALS: usize = 300;
const MATERIAL: usize = 84;
const PICTURE_AT: usize = 584;
const PICTURE: usize = 136;
const INSERT: usize = 720;
const PANE_AT: usize = 492;
const PANE: usize = 84;

/// The words, one character a cell.
type Art<const W: usize> = [&'static [u8; W]; 9];
const ART: Art<96> = [
    b".###........................#.....#...................##........................................",
    b"#...#.......................#........................#..........................................",
    b"#......###...###..#.##..###.#.##..#.#.##...####.....###...###..#.##.....#.##..###...###..###.##.",
    b".###..#...#.....#.##...#....##..#.#.##..#.#...#......#...#...#.##.......##...#...#.#...#.#..#..#",
    b"....#.#####..####.#....#....#...#.#.#...#.#...#......#...#...#.#........#....#...#.#...#.#..#..#",
    b"#...#.#.....#...#.#....#....#...#.#.#...#.#...#......#...#...#.#........#....#...#.#...#.#..#..#",
    b".###...###...####.#.....###.#...#.#.#...#..####......#....###..#........#.....###...###..#..#..#",
    b"..............................................#.................................................",
    b"...........................................###..................................................",
];
const HOST: Art<70> = [
    b"####..........................#.................#..................#..",
    b"#...#...........................................#..................#..",
    b"#...#..###...####..###..####..#.#.##...####.....#.##...###...####.###.",
    b"####..#...#.#.....#...#.#.#.#.#.##..#.#...#.....##..#.#...#.#......#..",
    b"#...#.#####.#.....#...#.#.#.#.#.#...#.#...#.....#...#.#...#..###...#..",
    b"#...#.#.....#.....#...#.#.#.#.#.#...#.#...#.....#...#.#...#.....#..#..",
    b"####...###...####..###..#.#.#.#.#...#..####.....#...#..###..####...##.",
    b"..........................................#...........................",
    b".......................................###............................",
];
const ROOMS: Art<94> = [
    b"#.....................#.#.................####..............................#.....#........#..",
    b"#.....................#...................#...#.............................#..............#..",
    b"#......###...###...##.#.#.#.##...####.....#...#..###...###..####...####.....#.....#..####.###.",
    b"#.....#...#.....#.#..##.#.##..#.#...#.....####..#...#.#...#.#.#.#.#.........#.....#.#......#..",
    b"#.....#...#..####.#...#.#.#...#.#...#.....#.#...#...#.#...#.#.#.#..###......#.....#..###...#..",
    b"#.....#...#.#...#.#...#.#.#...#.#...#.....#..#..#...#.#...#.#.#.#.....#.....#.....#.....#..#..",
    b"#####..###...####..####.#.#...#..####.....#...#..###...###..#.#.#.####......#####.#.####...##.",
    b"....................................#.........................................................",
    b".................................###..........................................................",
];
/// Whether the game's black covers the screen, by the alpha of its pane `fade`.
pub(crate) fn black(alpha: u8) -> bool { alpha >= 250 }

/// A cell in layout units (the screen is 1920 x 1080): 6 pixels in handheld mode, 9 docked.
const CELL: f32 = 9.0;
const TOP: f32 = 33.0;
/// The moving dots behind the words: their row and first column.
pub(crate) const DOTS: usize = 3;
const DOT_NAMES: [&[u8]; DOTS] = [b"ssc_search_dot0", b"ssc_search_dot1", b"ssc_search_dot2"];
const DOT_ROW: usize = 6;

/// One white rectangle of the words, in cells.
#[derive(Clone, Copy)]
struct Bar { column: usize, row: usize, width: usize, height: usize }

const MOST: usize = 96;
/// One line of words: its hidden group's name, its rectangles and its width in cells.
struct Words { group: &'static [u8], bars: [Bar; MOST], count: usize, width: usize }

/// The words as rectangles that do not overlap: from each free cell the longer of the run to
/// the right and the run down.
const fn words<const W: usize>(group: &'static [u8], art: &Art<W>) -> Words {
    let mut bars = [Bar { column: 0, row: 0, width: 0, height: 0 }; MOST];
    let mut used = [[false; W]; 9];
    let (mut count, mut row) = (0, 0);
    while row < 9 {
        let mut column = 0;
        while column < W {
            if art[row][column] == b'#' && !used[row][column] {
                let (mut width, mut height) = (1, 1);
                while column + width < W && art[row][column + width] == b'#' && !used[row][column + width] { width += 1; }
                while row + height < 9 && art[row + height][column] == b'#' && !used[row + height][column] { height += 1; }
                if width >= height { height = 1; } else { width = 1; }
                let mut cell = 0;
                while cell < width * height { used[row + cell / width][column + cell % width] = true; cell += 1; }
                bars[count] = Bar { column, row, width, height };
                count += 1;
            }
            column += 1;
        }
        row += 1;
    }
    Words { group, bars, count, width: W }
}
static ALL: [Words; 3] = [words(b"ssc_search", &ART), words(b"ssc_host", &HOST), words(b"ssc_rooms", &ROOMS)];
const PICTURES: usize = {
    let all = [words(b"", &ART).count, words(b"", &HOST).count, words(b"", &ROOMS).count];
    all[0] + all[1] + all[2] + 3 * DOTS
};
impl Words { fn left(&self) -> f32 { -(self.width as f32) / 2.0 * CELL } }

const ADDED_MATERIAL: usize = 4 + MATERIAL;
const ADDED: usize = ADDED_MATERIAL + 3 * (PANE + 8 + 8) + PICTURES * PICTURE;
const REPLACEMENT: usize = ARCHIVE.next_multiple_of(16);
pub(crate) const FADE_CAPACITY: usize = REPLACEMENT + LAYOUT_LEN + ADDED;

fn picture(stock: &[u8; PICTURE], pane: &mut [u8], name: &[u8], left: f32, bar: Bar) {
    pane.copy_from_slice(stock);
    pane[12..36].fill(0);
    pane[12..12 + name.len()].copy_from_slice(name);
    putf(pane, 44, left + (bar.column as f32 + bar.width as f32 / 2.0) * CELL);
    putf(pane, 48, TOP - (bar.row as f32 + bar.height as f32 / 2.0) * CELL);
    putf(pane, 76, bar.width as f32 * CELL);
    putf(pane, 80, bar.height as f32 * CELL);
    pane[100..102].copy_from_slice(&1u16.to_le_bytes());
}

/// Returns the new archive length. A different layout remains byte-for-byte intact.
pub(crate) fn add_search(buffer: &mut [u8], actual: usize) -> Option<usize> {
    if actual != ARCHIVE || buffer.len() < FADE_CAPACITY
        || signature(&buffer[..DATA]) != 0xb30a7dba
        || signature(&buffer[LAYOUT..LAYOUT + LAYOUT_LEN]) != 0xbf96f32b { return None; }
    insert(buffer)
}

/// The checked archive's edit.
fn insert(buffer: &mut [u8]) -> Option<usize> {
    let stock: [u8; LAYOUT_LEN] = buffer[LAYOUT..LAYOUT + LAYOUT_LEN].try_into().ok()?;
    let bar: &[u8; PICTURE] = stock[PICTURE_AT..PICTURE_AT + PICTURE].try_into().ok()?;
    buffer[ARCHIVE..REPLACEMENT].fill(0);
    let layout = &mut buffer[REPLACEMENT..FADE_CAPACITY];
    let materials = MATERIALS + 16 + MATERIAL;
    layout[..materials].copy_from_slice(&stock[..materials]);
    // A second material, white where the game's own is black. Its own name, so that the
    // layout's colour animations find only the game's.
    layout.copy_within(MATERIALS + 16..materials, MATERIALS + 20);
    put32(layout, MATERIALS + 4, 16 + MATERIAL + ADDED_MATERIAL);
    layout[MATERIALS + 8..MATERIALS + 10].copy_from_slice(&2u16.to_le_bytes());
    put32(layout, MATERIALS + 12, 20);
    put32(layout, MATERIALS + 16, 20 + MATERIAL);
    let white = MATERIALS + 20 + MATERIAL;
    layout.copy_within(MATERIALS + 20..white, white);
    layout[white..white + 28].fill(0);
    layout[white..white + 10].copy_from_slice(b"ssc_search");
    layout[white + 40..white + 44].fill(255);
    layout[materials + ADDED_MATERIAL..INSERT + ADDED_MATERIAL].copy_from_slice(&stock[materials..INSERT]);
    let mut at = INSERT + ADDED_MATERIAL;
    // One hidden group for each line of words.
    for words in &ALL {
        let group = &mut layout[at..at + PANE];
        group.copy_from_slice(&stock[PANE_AT..PANE_AT + PANE]);
        group[8] &= !1;
        group[12..36].fill(0);
        group[12..12 + words.group.len()].copy_from_slice(words.group);
        at += PANE;
        layout[at..at + 8].copy_from_slice(b"pas1\x08\0\0\0");
        at += 8;
        let dots = DOT_NAMES.iter().enumerate().map(|(i, name)| (*name, Bar { column: words.width + 1 + 2 * i, row: DOT_ROW, width: 1, height: 1 }));
        for (name, place) in words.bars[..words.count].iter().map(|place| (&b"ssc_search_bar"[..], *place)).chain(dots) {
            picture(bar, &mut layout[at..at + PICTURE], name, words.left(), place);
            at += PICTURE;
        }
        layout[at..at + 8].copy_from_slice(b"pae1\x08\0\0\0");
        at += 8;
    }
    layout[at..].copy_from_slice(&stock[INSERT..]);
    put32(layout, 12, LAYOUT_LEN + ADDED);
    let sections = u16::from_le_bytes([stock[16], stock[17]]) + 3 * 3 + PICTURES as u16;
    layout[16..18].copy_from_slice(&sections.to_le_bytes());
    // All other SARC members stay in place with their original alignment.
    put32(buffer, NODE + 8, REPLACEMENT - DATA);
    put32(buffer, NODE + 12, FADE_CAPACITY - DATA);
    put32(buffer, 8, FADE_CAPACITY);
    Some(FADE_CAPACITY)
}

/// Whether the words are up: from the frame the main menu is gone. `join` is the form generation whose entry is a join by code (zero
/// for every other entry), `departing` the generation on its way from the main menu, `held` the
/// Local Wireless parent waiting for the search. The game's black comes up over the main menu
/// (`main`) for a fifth of a second; the words wait for it.
pub(crate) fn searching(join: u32, generation: u32, departing: u32, held: bool, main: bool) -> bool {
    !main && join != 0 && join == generation && (departing == join || held)
}

/// How many dots are up: one more every half second, then none.
pub(crate) fn dots(now_ms: u64) -> usize { (now_ms / 500) as usize % (DOTS + 1) }

#[cfg(test)]
mod tests;
