//! "Searching for room" on the black screen of a join by code. While the search holds the
//! Local Wireless parent the game draws one layout, `fade`: a black picture over the screen,
//! with no text box and no font. The words are plain white pictures added to that layout,
//! hidden until `eden_connect_status_frame` shows them. They are children of the pane `fade`
//! and take its alpha, so they come up with the black and never cover a visible picture.
use super::{put32, putf, signature};

/// ui/layout/system/fade/fade/layout.arc of 13.0.5.
pub const FADE_HASH: u64 = 0x255d184b77;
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
const ART: [&[u8; 96]; 9] = [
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
/// A cell in layout units (the screen is 1920 x 1080): 6 pixels in handheld mode, 9 docked.
const CELL: f32 = 9.0;
const LEFT: f32 = -(ART[0].len() as f32) / 2.0 * CELL;
const TOP: f32 = 33.0;
/// The moving dots behind the words: their row and first column.
pub(crate) const DOTS: usize = 3;
const DOT_NAMES: [&[u8]; DOTS] = [b"ssc_search_dot0", b"ssc_search_dot1", b"ssc_search_dot2"];
const DOT_ROW: usize = 6;
const DOT_COLUMN: usize = ART[0].len() + 1;

/// One white rectangle of the words, in cells.
#[derive(Clone, Copy)]
struct Bar { column: usize, row: usize, width: usize, height: usize }

/// The words as rectangles that do not overlap: from each free cell the longer of the run to
/// the right and the run down.
const fn bars() -> ([Bar; ART[0].len()], usize) {
    let mut bars = [Bar { column: 0, row: 0, width: 0, height: 0 }; ART[0].len()];
    let mut used = [[false; ART[0].len()]; ART.len()];
    let (mut count, mut row) = (0, 0);
    while row < ART.len() {
        let mut column = 0;
        while column < ART[0].len() {
            if ART[row][column] == b'#' && !used[row][column] {
                let (mut width, mut height) = (1, 1);
                while column + width < ART[0].len() && ART[row][column + width] == b'#' && !used[row][column + width] { width += 1; }
                while row + height < ART.len() && ART[row + height][column] == b'#' && !used[row + height][column] { height += 1; }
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
    (bars, count)
}
const BARS: ([Bar; ART[0].len()], usize) = bars();
const PICTURES: usize = BARS.1 + DOTS;

const ADDED_MATERIAL: usize = 4 + MATERIAL;
const ADDED: usize = ADDED_MATERIAL + PANE + 8 + PICTURES * PICTURE + 8;
const REPLACEMENT: usize = ARCHIVE.next_multiple_of(16);
pub const FADE_CAPACITY: usize = REPLACEMENT + LAYOUT_LEN + ADDED;

fn picture(stock: &[u8; PICTURE], pane: &mut [u8], name: &[u8], bar: Bar) {
    pane.copy_from_slice(stock);
    pane[12..36].fill(0);
    pane[12..12 + name.len()].copy_from_slice(name);
    putf(pane, 44, LEFT + (bar.column as f32 + bar.width as f32 / 2.0) * CELL);
    putf(pane, 48, TOP - (bar.row as f32 + bar.height as f32 / 2.0) * CELL);
    putf(pane, 76, bar.width as f32 * CELL);
    putf(pane, 80, bar.height as f32 * CELL);
    pane[100..102].copy_from_slice(&1u16.to_le_bytes());
}

/// Returns the new archive length. A different layout remains byte-for-byte intact.
pub fn add_search(buffer: &mut [u8], actual: usize) -> Option<usize> {
    if actual != ARCHIVE || buffer.len() < FADE_CAPACITY
        || signature(&buffer[..DATA]) != 0xb30a7dba
        || signature(&buffer[LAYOUT..LAYOUT + LAYOUT_LEN]) != 0xbf96f32b { return None; }
    insert(buffer)
}

fn insert(_: &mut [u8]) -> Option<usize> { None }

/// Whether the words are up. `join` is the form generation whose entry is a join by code (zero
/// for every other entry), `departing` the generation on its way from the main menu, `held` the
/// Local Wireless parent waiting for the search.
#[cfg(any(test, target_os = "switch"))]
pub(crate) fn searching(join: u32, generation: u32, departing: u32, held: bool) -> bool {
    let _ = (join, generation, departing, held);
    false
}

/// How many dots are up: one more every half second, then none.
#[cfg(any(test, target_os = "switch"))]
pub(crate) fn dots(now_ms: u64) -> usize { let _ = now_ms; 0 }

#[cfg(test)]
mod tests;
