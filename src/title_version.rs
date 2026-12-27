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
    fn the_line_names_ssc_and_its_cargo_version_and_nothing_else() {
        assert_eq!(LINE, format!("\nSmash Switch Connect Ver. {}", env!("CARGO_PKG_VERSION")));
        assert!(!LINE.contains("refus"));
    }
}
