//! SSC's version as a line of its own on the title screen (Ruling 1016 A, item V1).
//!
//! The game draws the title screen's version with its set-text function; ARCropolis hooks that
//! function's entry and hands on `Smash Ver. 13.0.5\nARCropolis Ver. ..` for a string that
//! starts with "Ver.". SSC reads the string inside the function, after its prologue has copied
//! the pointer and beyond what an entry hook relocates (`runtime::title_version`), so whatever
//! ARCropolis left is there whichever plugin loaded first, and appends one line. Everything
//! here is plain bytes: no allocation, lock, log or file access.

/// The line SSC appends, the version from Cargo.
pub(crate) const LINE: &str = concat!("\nSmash Switch Connect Ver. ", env!("CARGO_PKG_VERSION"));

/// What a string already holding SSC's line contains: it is never appended twice.
const MARK: &[u8] = b"Smash Switch Connect Ver.";

/// The longest string handed on, its NUL included. The game converts at most 0x7fe
/// characters of it; a longer one is passed through unchanged.
pub(crate) const CAPACITY: usize = 256;

/// Whether `first`, the string's first byte, can begin a version string at all: the cheap
/// test every other text of the game leaves by.
#[inline(always)]
pub(crate) fn may_be_version(first: u8) -> bool { first == b'V' || first == b'S' }

/// The string at `string`, copied into `buf` without its NUL: its length. None for a null
/// pointer, a first byte no version string starts with (one load, the ordinary path), or no
/// NUL within `CAPACITY` bytes. Reads stop at the NUL.
///
/// # Safety
/// `string` is null or points to a NUL-terminated string (the set-text function's argument).
pub(crate) unsafe fn read(string: *const u8, buf: &mut [u8; CAPACITY]) -> Option<usize> {
    if string.is_null() || !may_be_version(unsafe { *string }) { return None; }
    for (at, slot) in buf.iter_mut().enumerate() {
        let byte = unsafe { *string.add(at) };
        if byte == 0 { return Some(at); }
        *slot = byte;
    }
    None
}

/// The version string `text` (its bytes, no NUL) with SSC's line appended, NUL-terminated, in
/// `out`: its length with the NUL. None, and `text` passes unchanged, unless it starts with
/// "Ver." or "Smash Ver.", does not hold SSC's line yet, and fits.
pub(crate) fn compose(text: &[u8], out: &mut [u8; CAPACITY]) -> Option<usize> {
    if !(text.starts_with(b"Ver.") || text.starts_with(b"Smash Ver.")) { return None; }
    if text.windows(MARK.len()).any(|window| window == MARK) { return None; }
    let length = text.len() + LINE.len();
    if length + 1 > CAPACITY { return None; }
    out[..text.len()].copy_from_slice(text);
    out[text.len()..length].copy_from_slice(LINE.as_bytes());
    out[length] = 0;
    Some(length + 1)
}

/// The title layout's version text box (`title_lct_bg_00.bflyt`, the pane the title passes to
/// the set-text function). Only this pane is ever moved.
const PANE: &[u8] = b"set_txt_vernum";

/// Whether a ui2d pane's 25-byte name field names the title's version text box exactly.
pub(crate) fn is_version_pane(name: &[u8; 25]) -> bool { name.starts_with(PANE) && name[PANE.len()] == 0 }

/// How many lines `text` (no NUL) has.
pub(crate) fn lines(text: &[u8]) -> usize { 1 + text.iter().filter(|byte| **byte == b'\n').count() }

/// Ruling 1025 A: where the version pane goes for `lines` lines. The text box centres its lines
/// vertically (`text_position` 0x2 in both regions' `title_lct_bg_00.bflyt`: right, centre), so
/// each line beyond two lifts the first line by half a line height: the pane moves down (ui2d y
/// grows upwards) by that much from its `original` y, and the first lines stay where two lines
/// put them. None, and nothing moves, for one or two lines or a line height outside 1..=200.
pub(crate) fn moved_y(original: f32, lines: usize, line_height: f32) -> Option<f32> {
    let extra = lines.checked_sub(2).filter(|extra| *extra > 0)?;
    let sane = original.is_finite() && line_height.is_finite() && (1.0..=200.0).contains(&line_height);
    sane.then(|| original - line_height * extra as f32 / 2.0)
}

/// The pane's original y: what it holds now, unless it still holds the y this hook last wrote
/// to the same pane (`last`: original, written), when the move is not added again.
pub(crate) fn original_y(current: f32, last: Option<(f32, f32)>) -> f32 {
    match last {
        Some((original, written)) if written.to_bits() == current.to_bits() => original,
        _ => current,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(text: &[u8]) -> Option<Vec<u8>> {
        let mut out = [0xaa; CAPACITY];
        compose(text, &mut out).map(|n| out[..n].to_vec())
    }

    fn line(text: &str) -> Vec<u8> { format!("{text}\nSmash Switch Connect Ver. {}\0", env!("CARGO_PKG_VERSION")).into_bytes() }

    #[test]
    fn with_arcropolis_the_line_comes_third() {
        let arcropolis = "Smash Ver. 13.0.5\nARCropolis Ver. 4.1.2-patched.6";
        assert_eq!(run(arcropolis.as_bytes()), Some(line(arcropolis)));
    }

    #[test]
    fn without_arcropolis_the_line_comes_second() {
        assert_eq!(run(b"Ver. 13.0.5"), Some(line("Ver. 13.0.5")));
    }

    #[test]
    fn a_string_that_holds_the_line_already_and_any_other_text_pass_unchanged() {
        let once = line("Ver. 13.0.5");
        assert_eq!(run(&once[..once.len() - 1]), None);
        for other in [&b""[..], b"V", b"Ver", b"Smash", b"Smash Ver", b"Version", b"Settings", b"ver. 13.0.5", b" Ver. 13.0.5"] {
            assert_eq!(run(other), None, "{other:?}");
        }
        assert!(may_be_version(b'V') && may_be_version(b'S'));
        assert!(!(0..=255u8).filter(|byte| *byte != b'V' && *byte != b'S').any(may_be_version));
    }

    #[test]
    fn an_over_long_string_passes_unchanged_and_the_longest_that_fits_is_terminated() {
        let room = CAPACITY - 1 - LINE.len();
        let mut fits = b"Ver. ".to_vec();
        fits.resize(room, b'9');
        let made = run(&fits).unwrap();
        assert_eq!((made.len(), made.last()), (CAPACITY, Some(&0)));
        fits.push(b'9');
        assert_eq!(run(&fits), None);
    }

    #[test]
    fn a_null_pointer_other_text_and_an_unterminated_run_are_not_read_further() {
        let mut buf = [0; CAPACITY];
        assert_eq!(unsafe { read(std::ptr::null(), &mut buf) }, None);
        // One load for a first byte no version string starts with; "Settings" is read, and
        // `compose` leaves it unchanged.
        assert_eq!(unsafe { read(c"Options".as_ptr().cast(), &mut buf) }, None);
        assert_eq!(unsafe { read(c"Settings".as_ptr().cast(), &mut buf) }, Some(8));
        assert_eq!(compose(&buf[..8], &mut [0; CAPACITY]), None);
        assert_eq!(unsafe { read(c"Ver. 13.0.5".as_ptr().cast(), &mut buf) }, Some(11));
        assert_eq!(&buf[..11], b"Ver. 13.0.5");
        let mut long = vec![b'V'; CAPACITY];
        long.push(0);
        assert_eq!(unsafe { read(long.as_ptr(), &mut buf) }, None);
        long[CAPACITY - 1] = 0;
        assert_eq!(unsafe { read(long.as_ptr(), &mut buf) }, Some(CAPACITY - 1));
    }

    #[test]
    fn the_pane_moves_down_half_a_line_per_line_beyond_two_and_never_twice() {
        // The layout's figures: y 446, font height 40.66, line space 0.
        let height = 40.66_f32;
        assert_eq!(lines(b"Ver. 13.0.5"), 1);
        let three = line("Smash Ver. 13.0.5\nARCropolis Ver. 4.1.4-patched.7");
        assert_eq!(lines(&three[..three.len() - 1]), 3);
        assert_eq!(moved_y(446.0, 1, height), None);
        assert_eq!(moved_y(446.0, 2, height), None);
        assert_eq!(moved_y(446.0, 3, height), Some(446.0 - height / 2.0));
        assert_eq!(moved_y(446.0, 4, height), Some(446.0 - height));
        for bad in [0.0, -1.0, 500.0, f32::NAN, f32::INFINITY] { assert_eq!(moved_y(446.0, 3, bad), None); }
        assert_eq!(moved_y(f32::NAN, 3, height), None);
        // Set again on the same pane: the original is kept, the move not added twice.
        let moved = moved_y(446.0, 3, height).unwrap();
        assert_eq!(original_y(moved, Some((446.0, moved))), 446.0);
        assert_eq!(moved_y(original_y(moved, Some((446.0, moved))), 3, height), Some(moved));
        // A new layout (or a pane at a y this hook did not write) is its own original.
        assert_eq!(original_y(446.0, Some((446.0, moved))), 446.0);
        assert_eq!(original_y(300.0, None), 300.0);
    }

    #[test]
    fn only_the_title_version_pane_is_moved() {
        let field = |name: &[u8]| { let mut field = [0u8; 25]; field[..name.len()].copy_from_slice(name); field };
        assert!(is_version_pane(&field(b"set_txt_vernum")));
        for other in [&b"set_txt_vernum0"[..], b"set_txt_vernu", b"set_txt_version", b""] {
            assert!(!is_version_pane(&field(other)), "{other:?}");
        }
    }

    #[test]
    fn the_line_names_ssc_and_its_cargo_version_and_nothing_else() {
        assert_eq!(LINE, format!("\nSmash Switch Connect Ver. {}", env!("CARGO_PKG_VERSION")));
        assert!(!LINE.contains("refus"));
    }
}
