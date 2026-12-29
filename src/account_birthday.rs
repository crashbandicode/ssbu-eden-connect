//! The empty Nintendo Account birthday on an emulator (Rulings 1307 B3 and 1308 A).
//!
//! Stock Eden answers the account cache (IManagerForApplication 130) with zeros. The title then
//! reads an empty birthday through `CachedNintendoAccountInfo::GetBirthday`, splits it at '-'
//! and throws `std::out_of_range` (Main+0x172a658). Right after the cache is loaded, on an
//! emulator only, an empty birthday becomes the neutral `2000-01-01`, as our Eden's own
//! account service answers. Nothing else in the record changes; a console never takes this.

/// The neutral birthday, with its terminator.
pub(crate) const NEUTRAL: &[u8; 11] = b"2000-01-01\0";

/// The bytes of the SDK's `CachedNintendoAccountInfo` inside the title's 0xcc0-byte account
/// record: from +0xc54 to the next record.
pub(crate) const OBJECT: usize = 0xcc0 - 0xc54;

/// Where the record keeps the SDK object.
pub(crate) const OBJECT_AT: usize = 0xc54;

/// The birthday's offset in the object from `GetBirthday`'s pointer, if its whole field lies
/// inside the object there. A null pointer or one outside is None.
pub(crate) fn offset(object: usize, pointer: usize) -> Option<usize> {
    pointer.checked_sub(object).filter(|at| at.checked_add(FIELD).is_some_and(|end| end <= OBJECT))
}

/// The birthday field of the account base the SDK returns: the date at its start, the country
/// at +0x20 (our Eden's `online_cached_account_info.h`). The eleven bytes written stay inside it.
pub(crate) const FIELD: usize = 0x20;

/// A birthday the title can compute with: `YYYY-MM-DD` and its terminator, digits with '-' at 4
/// and 7, a month 1 to 12 and a day 1 to 31.
fn well_formed(field: &[u8]) -> bool {
    let number = |range: std::ops::Range<usize>| field[range].iter().map(|b| u32::from(b - b'0')).fold(0, |n, d| n * 10 + d);
    field.len() == NEUTRAL.len() && field[10] == 0
        && field[..10].iter().enumerate().all(|(i, b)| if i == 4 || i == 7 { *b == b'-' } else { b.is_ascii_digit() })
        && (1..=12).contains(&number(5..7)) && (1..=31).contains(&number(8..10))
}

/// Write the neutral birthday into `object` at `birthday` when the cache load succeeded
/// (`result` 0), the host is known as an emulator and the field does not hold a well-formed
/// date: empty, or junk (Eden 72a001b leaves the SDK object's own bytes there; seat
/// sscmenu-xp1, 2026-12-29: first byte 0x10, the title threw out_of_range). True if written.
pub(crate) fn fill(object: &mut [u8], birthday: Option<usize>, result: u32, emulator: bool) -> bool {
    if result != 0 || !emulator { return false; }
    let Some(field) = birthday.and_then(|at| object.get_mut(at..at.checked_add(NEUTRAL.len())?)) else { return false };
    if well_formed(field) { return false; }
    field.copy_from_slice(NEUTRAL);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_empty_birthday_on_an_emulator_becomes_the_neutral_date_and_nothing_else_changes() {
        let mut object = [0u8; OBJECT];
        object[0x20] = b'J';
        assert!(fill(&mut object, Some(0), 0, true));
        assert_eq!(&object[..11], NEUTRAL);
        assert!(object[11..].iter().enumerate().all(|(i, b)| *b == if i + 11 == 0x20 { b'J' } else { 0 }));
        // The title's own reading: two '-', each part non-empty.
        let text = std::ffi::CStr::from_bytes_until_nul(&object).unwrap().to_str().unwrap();
        assert_eq!(text.split('-').map(str::len).collect::<Vec<_>>(), [4, 2, 2]);
    }

    /// Seat sscmenu-xp1 (Eden 72a001b, 2026-12-29): the field held the SDK object's own bytes.
    #[test]
    fn a_junk_birthday_on_an_emulator_becomes_the_neutral_date() {
        let mut object = [0u8; OBJECT];
        object[..16].copy_from_slice(&[0x10, 0, 0, 0, 0x04, 0x5a, 0xf2, 0x83, 0, 0, 0, 0, 0, 0, 0x1a, 0x81]);
        assert!(fill(&mut object, Some(0), 0, true));
        assert_eq!(&object[..11], NEUTRAL);
        assert_eq!(&object[11..16], &[0, 0, 0, 0x1a, 0x81], "only the eleven bytes of the date change");
        const { assert!(NEUTRAL.len() <= FIELD) };
        for junk in [*b"2000-1-01\0\0", *b"2000/01/01\0", *b"20000101000", *b"2000-01-01x", *b"2000-00-10\0",
                     *b"2000-13-10\0", *b"2000-01-00\0", *b"2000-01-32\0"] {
            let mut object = [0u8; OBJECT];
            object[..11].copy_from_slice(&junk);
            assert!(fill(&mut object, Some(0), 0, true), "{junk:?}");
            assert_eq!(&object[..11], NEUTRAL);
        }
        // A console never takes it, junk or not.
        let mut object = [0x10u8; OBJECT];
        assert!(!fill(&mut object, Some(0), 0, false));
    }

    #[test]
    fn nothing_is_written_otherwise() {
        let empty = [0u8; OBJECT];
        let mut real = empty;
        real[4..14].copy_from_slice(b"1990-05-17");
        let mut ours = empty;
        ours[..11].copy_from_slice(NEUTRAL);
        let mut edges = empty;
        edges[..11].copy_from_slice(b"1999-12-31\0");
        for (object, at, result, emulator, why) in [
            (empty, Some(0), 0, false, "a console, or a host not known as an emulator"),
            (empty, Some(0), 0x7c, true, "the load failed"),
            (empty, None, 0, true, "no birthday pointer"),
            (real, Some(4), 0, true, "a real birthday is kept"),
            (ours, Some(0), 0, true, "our Eden's neutral birthday is kept"),
            (edges, Some(0), 0, true, "month 12 and day 31 are well-formed"),
            (empty, Some(OBJECT - 10), 0, true, "the date would not fit"),
        ] {
            let mut copy = object;
            assert!(!fill(&mut copy, at, result, emulator), "{why}");
            assert_eq!(copy, object, "{why}");
        }
    }

    #[test]
    fn the_pointer_must_leave_room_for_the_date_inside_the_object() {
        // The object ends where the title's next 0xcc0-byte record starts.
        assert_eq!(OBJECT_AT + OBJECT, 0xcc0);
        let object = 0x1000;
        assert_eq!(offset(object, object), Some(0));
        assert_eq!(offset(object, object + OBJECT - FIELD), Some(OBJECT - FIELD));
        assert_eq!(offset(object, object + OBJECT - FIELD + 1), None, "the field would end past the object");
        assert_eq!(offset(object, object - 1), None);
        assert_eq!(offset(object, 0), None);
        assert_eq!(offset(object, usize::MAX), None);
    }
}
