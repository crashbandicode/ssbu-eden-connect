//! The eight-symbol room code as typed. It may not be logged or published. The room password
//! the two verified peers share comes from the adapter's exporter (R636).
//!
//! The alphabet, what typed input is accepted and how a code is shown are the adapter's
//! (Ruling 675): this file only calls them, so SSC and Eden cannot differ. Besides
//! `runtime/p2p.rs` it is the only place that touches the adapter's API.
use eden_mainline_adapter::secure::RoomCode;

/// The canonical form: eight symbols of the adapter's alphabet.
pub(crate) type Code = [u8; 8];

/// Typed input in any accepted form (lower case, with or without the hyphen, O for 0, I or L
/// for 1) as the canonical eight symbols, or none. No socket and no room are involved.
pub(crate) fn normalise(input: &str) -> Option<Code> {
    RoomCode::canonicalize(input.as_bytes()).ok().map(|code| *code.as_bytes())
}

/// A canonical code as the host shows it, `XXXX-XXXX`; empty for bytes that are not a code.
pub(crate) fn shown(code: &Code) -> String {
    RoomCode::canonicalize(code).ok().and_then(|code| String::from_utf8(code.display().to_vec()).ok()).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_accepted_way_of_typing_a_code_gives_the_same_eight_symbols() {
        for typed in ["ABCD-EFGH", "abcd-efgh", "ABCDEFGH", "abcdefgh", " abcd efgh ", "a-b-c-d-e-f-g-h"] {
            assert_eq!(normalise(typed), Some(*b"ABCDEFGH"), "{typed:?}");
        }
        assert_eq!(normalise("O0o0-IiLl"), Some(*b"00001111"), "O reads as 0, I and L as 1");
        assert_eq!(normalise("1234-5678"), Some(*b"12345678"));
        assert_eq!(normalise("zzzz-zzzz"), Some(*b"ZZZZZZZZ"));
    }

    #[test]
    fn input_that_is_not_eight_symbols_of_the_alphabet_is_no_code() {
        for bad in ["", "ABCDEFG", "ABCDEFGHJ", "ABCD-EFGU", "abcd_efgh", "ABCD.EFGH", "ABCDEFG\n", "ＡＢＣＤＥＦＧＨ", "+ABCDEFG", "ABCD EFG!"] {
            assert_eq!(normalise(bad), None, "{bad:?}");
        }
    }

    /// The vector the adapter's own test `base32_known_answer_is_shared_by_eden_and_ssc` pins
    /// for Eden's C entry: a code typed into SSC derives the same discovery id.
    #[test]
    fn a_code_typed_into_ssc_derives_the_known_answer_shared_with_eden() {
        use eden_mainline_adapter::secure::{Side, Workspace};
        let mut workspace = Workspace::allocate().unwrap();
        for typed in ["abcd-efgh", "ABCDEFGH", " ABCD EFGH"] {
            let code = RoomCode::canonicalize(&normalise(typed).unwrap()).unwrap();
            assert_eq!(workspace.derive(&code, 100).unwrap().main_id(Side::Host), [
                0xf5, 0x72, 0xf4, 0x02, 0xa8, 0xec, 0xb7, 0x9a, 0x45, 0x85,
                0x9e, 0xae, 0xce, 0x63, 0x29, 0x16, 0xa9, 0x28, 0x84, 0xa7,
            ], "{typed:?}");
        }
    }

    #[test]
    fn a_code_is_shown_in_two_groups_with_a_hyphen() {
        assert_eq!(shown(b"ABCDEFGH"), "ABCD-EFGH");
        assert_eq!(shown(b"0123456Z"), "0123-456Z");
        assert_eq!(shown(b"abcdefgU"), "", "not a canonical code: nothing is shown");
    }
}