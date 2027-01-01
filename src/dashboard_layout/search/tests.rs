use super::*;

fn u16_at(b: &[u8], at: usize) -> usize { u16::from_le_bytes(b[at..at + 2].try_into().unwrap()) as usize }
fn u32_at(b: &[u8], at: usize) -> usize { u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize }
fn f32_at(b: &[u8], at: usize) -> f32 { f32::from_le_bytes(b[at..at + 4].try_into().unwrap()) }
fn name(section: &[u8]) -> &[u8] { section[12..36].split(|c| *c == 0).next().unwrap() }

/// An archive with the shape of the game's: the same sections at the same places, other bytes
/// filled so that a write outside the edit shows. Nothing of the game's file is in the tree.
fn fixture() -> Vec<u8> {
    let mut a: Vec<u8> = (0..FADE_CAPACITY).map(|i| (i % 251) as u8).collect();
    let mut layout = vec![0; LAYOUT_LEN];
    layout[..12].copy_from_slice(b"FLYT\xff\xfe\x14\0\0\0\0\x09");
    put32(&mut layout, 12, LAYOUT_LEN);
    let mut at = 20;
    let sections: [(&[u8; 4], &[u8], usize); 17] = [(b"lyt1", b"", 36), (b"usd1", b"", 212), (b"txl1", b"", 32), (b"mat1", b"", 100),
        (b"pan1", b"RootPane", 84), (b"pas1", b"", 8), (b"pan1", b"fade", 84), (b"pas1", b"", 8), (b"pic1", b"set_bg", 136),
        (b"pae1", b"", 8), (b"pae1", b"", 8), (b"grp1", b"", 44), (b"grs1", b"", 8), (b"grp1", b"", 68), (b"grp1", b"", 68), (b"grp1", b"", 68), (b"gre1", b"", 8)];
    put32(&mut layout, 16, sections.len());
    for (tag, name, len) in sections {
        let s = &mut layout[at..at + len];
        s[..4].copy_from_slice(tag);
        put32(s, 4, len);
        s[8..].iter_mut().enumerate().for_each(|(i, b)| *b = (i % 7) as u8);
        match tag {
            b"mat1" => { put32(s, 8, 1); put32(s, 12, 16); s[16..22].copy_from_slice(b"set_bg"); s[56..60].copy_from_slice(&[0, 0, 0, 255]); }
            b"pan1" | b"pic1" => { s[8] = 1; s[10] = 255; s[12..36].fill(0); s[12..12 + name.len()].copy_from_slice(name); }
            _ => (),
        }
        at += len;
    }
    assert_eq!(at, LAYOUT_LEN);
    a[LAYOUT..LAYOUT + LAYOUT_LEN].copy_from_slice(&layout);
    a
}

fn sections(layout: &[u8]) -> Vec<&[u8]> {
    let mut at = 20;
    let all = (0..u16_at(layout, 16)).map(|_| { let s = &layout[at..at + u32_at(layout, at + 4)]; at += s.len(); s }).collect();
    assert_eq!((at, u32_at(layout, 12)), (layout.len(), layout.len()));
    all
}

fn edited(a: &[u8]) -> &[u8] {
    let (start, end) = (u32_at(a, NODE + 8), u32_at(a, NODE + 12));
    assert_eq!((start % 16, u32_at(a, 8)), (0, DATA + end));
    &a[DATA + start..DATA + end]
}

fn check(stock: &[u8]) {
    let mut a = stock.to_vec();
    assert_eq!(insert(&mut a), Some(FADE_CAPACITY));
    let (old, new) = (sections(&stock[LAYOUT..LAYOUT + LAYOUT_LEN]), edited(&a));
    let new = sections(new);
    // The game's own sections keep their order and bytes, the material list apart.
    let close = old.iter().position(|s| s.starts_with(b"pae1")).unwrap();
    let added = new.len() - old.len();
    for (i, s) in old.iter().enumerate() {
        if !s.starts_with(b"mat1") { assert_eq!(*s, new[if i < close { i } else { i + added }], "section {i}"); }
    }
    let materials = |s: &[u8]| (0..u16_at(s, 8)).map(|i| s[u32_at(s, 12 + 4 * i)..][..MATERIAL].to_vec()).collect::<Vec<_>>();
    let (own, both) = (materials(old[3]), materials(new[3]));
    assert_eq!((both.len(), &both[0]), (2, &own[0]));
    assert!(both[1].starts_with(b"ssc_search\0") && both[1][40..44] == [255; 4]);
    assert_eq!((&both[1][28..40], &both[1][44..]), (&own[0][28..40], &own[0][44..]));
    // Three hidden groups, the last children of `fade`, over its black picture.
    let mut own = new[close..close + added].iter();
    for (words, art) in ALL.iter().zip([ART.map(|row| &row[..]), HOST.map(|row| &row[..]), ROOMS.map(|row| &row[..])]) {
        let head = own.next().unwrap();
        assert!(head.starts_with(b"pan1") && name(head) == words.group && head[8] & 1 == 0);
        assert!(own.next().unwrap().starts_with(b"pas1"));
        // Its pictures are the words and three dots, each cell once, whole pixels in both modes.
        let mut grid = vec![vec![0u8; words.width]; art.len()];
        let mut dots = Vec::new();
        for bar in own.by_ref().take(words.count + DOTS) {
            assert!(bar.starts_with(b"pic1") && bar.len() == PICTURE && u16_at(bar, 100) == 1 && bar[8] & 1 == 1);
            let (w, h) = (f32_at(bar, 76), f32_at(bar, 80));
            let (left, top) = (f32_at(bar, 44) - w / 2.0, f32_at(bar, 48) + h / 2.0);
            assert!([left, top, w, h].iter().all(|edge| edge % 3.0 == 0.0), "{left} {top} {w} {h}");
            let cell = |v: f32| { assert_eq!(v % CELL, 0.0); (v / CELL) as usize };
            let (column, row) = (cell(left - words.left()), cell(TOP - top));
            if let Some(i) = DOT_NAMES.iter().position(|n| *n == name(bar)) { dots.push((i, column, row, cell(w), cell(h))); continue; }
            for line in &mut grid[row..row + cell(h)] { for c in &mut line[column..column + cell(w)] { *c += 1; } }
        }
        assert_eq!(dots, [0, 1, 2].map(|i| (i, words.width + 1 + 2 * i, 6, 1, 1)));
        for (row, art) in grid.iter().zip(art) { assert_eq!(*row, art.iter().map(|c| u8::from(*c == b'#')).collect::<Vec<_>>()); }
        assert!(own.next().unwrap().starts_with(b"pae1"));
    }
    assert!(own.next().is_none());
    // The other members and their directory entries are untouched.
    for i in (0..ARCHIVE).filter(|i| !(8..12).contains(i) && !(NODE + 8..NODE + 16).contains(i)) { assert_eq!(a[i], stock[i], "byte {i}"); }
}

#[test]
fn the_words_are_added_hidden_over_the_black_picture_and_nothing_else_changes() {
    check(&fixture());
}

/// The game's own file, when `SSC_FADE_ARC` names a copy of it.
#[test]
fn the_games_own_archive_takes_the_words() {
    let Some(path) = std::env::var_os("SSC_FADE_ARC") else { return };
    let mut a = std::fs::read(path).unwrap();
    assert_eq!(a.len(), ARCHIVE);
    a.resize(FADE_CAPACITY, 0);
    check(&a);
    assert_eq!(add_search(&mut a, ARCHIVE), Some(FADE_CAPACITY));
    assert_eq!(add_search(&mut a, FADE_CAPACITY), None, "once");
}

/// The loader's name for the file: its path's length over the CRC-32 of the path.
#[test]
fn the_hash_names_the_games_black_screen_layout() {
    let path = b"ui/layout/system/fade/fade/layout.arc";
    let crc = !path.iter().fold(!0u32, |c, b| (0..8).fold(c ^ u32::from(*b), |c, _| c >> 1 ^ if c & 1 != 0 { 0xedb8_8320 } else { 0 }));
    assert_eq!(FADE_HASH, (path.len() as u64) << 32 | u64::from(crc));
}

#[test]
fn another_fade_layout_stays_as_it_is() {
    let stock = fixture();
    let mut a = stock.clone();
    assert_eq!(add_search(&mut a, ARCHIVE), None);
    assert_eq!(add_search(&mut a, ARCHIVE - 1), None);
    assert_eq!(add_search(&mut a[..ARCHIVE], ARCHIVE), None);
    assert_eq!(a, stock);
}

#[test]
fn the_words_are_up_from_the_departure_to_the_end_of_a_search_by_code_only() {
    // On the way from the main menu, then held.
    assert!(searching(7, 7, 7, false, false));
    assert!(searching(7, 7, 0, true, false));
    // The main menu is still behind the black (run si-words: six frames).
    assert!(!searching(7, 7, 7, false, true));
    // Released: joined, failed or cancelled.
    assert!(!searching(7, 7, 0, false, false));
    // Any other held or departing entry: a created room, an address, a service, the stock row.
    assert!(!searching(0, 7, 7, false, false) && !searching(0, 7, 0, true, false));
    // A closed form renews the generation.
    assert!(!searching(7, 8, 7, false, false) && !searching(7, 8, 0, true, false) && !searching(7, 8, 8, true, false));
    assert!(!searching(0, 0, 0, false, false));
}

/// The game fades its black in and out by the alpha of the pane `fade`, over up to 30 frames. The
/// words do not take that alpha: seen live, they stood over the character select for a second.
#[test]
fn the_words_wait_for_the_full_black() {
    assert!([0, 2, 128, 246].iter().all(|alpha| !black(*alpha)));
    // The last key is 255.0; the curve may end a rounding step below.
    assert!(black(254) && black(255));
    let frame = include_str!("../../runtime/dashboard.rs");
    let draw = &frame[frame.find("unsafe fn draw_search(").unwrap()..];
    assert!(draw.find("find(root, c\"fade\")").unwrap() < draw.find("show(group, up)").unwrap());
}

#[test]
fn the_dots_move_twice_a_second() {
    assert_eq!([0, 499, 500, 1000, 1500, 1999, 2000].map(dots), [0, 0, 1, 2, 3, 3, 0]);
}

/// The frame side: the existing layout hook, no other; no lock on the black screen's path; the
/// words are taken down on the first black frame after the search, whatever scene that is; and
/// every handoff says whether it joins by code.
#[test]
fn the_existing_layout_hook_shows_the_words_without_a_lock() {
    let frame = include_str!("../../runtime/dashboard.rs");
    assert_eq!(frame.matches("#[skyline::hook(").count(), 6);
    let draw = &frame[frame.find("unsafe fn draw_search(").unwrap()..];
    let draw = &draw[..draw.find("    if !super::local_scene::main_menu() && ").unwrap()];
    assert!(!draw.contains("lock") && draw.contains("if words.is_some() || SEARCH_SHOWN.load("));
    let editor = include_str!("../../runtime/editor.rs");
    assert_eq!(editor.matches("SUBMITTED.store(visit").count(), 1);
    assert!(editor.contains("CODE_JOIN.store(if self.code == Some(false) { visit } else { 0 }, Ordering::Release);\n        SUBMITTED.store(visit"));
}
