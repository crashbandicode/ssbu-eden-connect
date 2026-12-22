//! The eight-digit room code as typed. It may not be logged or published. The room password
//! the two verified peers share comes from the adapter's exporter (R636).

pub(crate) type Code = [u8; 8];

/// Typed input: spaces and hyphens are dropped, anything else that is not a digit is refused,
/// and exactly eight digits must remain.
pub(crate) fn normalise(input: &str) -> Option<Code> {
    let mut code = [0u8; 8];
    let mut count = 0;
    for byte in input.bytes() {
        match byte {
            b' ' | b'-' => {}
            b'0'..=b'9' if count < 8 => { code[count] = byte; count += 1; }
            _ => return None,
        }
    }
    (count == 8).then_some(code)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_typed_code_loses_spaces_and_hyphens_and_must_be_eight_digits() {
        assert_eq!(normalise(" 1234-5678 "), Some(*b"12345678"));
        assert_eq!(normalise("00000000"), Some(*b"00000000"));
        assert_eq!(normalise("1 2 3 4 - 5 6 7 8"), Some(*b"12345678"));
        for bad in ["", "1234567", "123456789", "1234567a", "1234_5678", "12345678\n", "１２３４５６７８", "1234.5678", "+12345678"] {
            assert_eq!(normalise(bad), None, "{bad:?}");
        }
    }
}
