//! The eight-digit room code as typed, and the room password the two verified peers share.
//! Neither the code nor the password may be logged or published.
use super::blake2b::blake2b;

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

/// The room password both sides give the room transport at the hand-off: 32 lowercase hex
/// characters, BLAKE2b-128 keyed with the confirmed session key over the label "room password"
/// (the EDP2 label form: its length, then the label). The key itself never leaves this.
/// Provisional: the adapter (R635) exports the key but no password label yet.
pub(crate) fn password(session_key: &[u8; 32]) -> [u8; 32] {
    const LABEL: &str = "room password";
    let mut raw = [0; 16];
    blake2b(&mut raw, session_key, &[&[LABEL.len() as u8], LABEL.as_bytes()]);
    let mut text = [0; 32];
    for (pair, byte) in text.as_chunks_mut::<2>().0.iter_mut().zip(raw) {
        pair[0] = b"0123456789abcdef"[usize::from(byte >> 4)];
        pair[1] = b"0123456789abcdef"[usize::from(byte & 15)];
    }
    text
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::blake2b::hex;

    #[test]
    fn a_typed_code_loses_spaces_and_hyphens_and_must_be_eight_digits() {
        assert_eq!(normalise(" 1234-5678 "), Some(*b"12345678"));
        assert_eq!(normalise("00000000"), Some(*b"00000000"));
        assert_eq!(normalise("1 2 3 4 - 5 6 7 8"), Some(*b"12345678"));
        for bad in ["", "1234567", "123456789", "1234567a", "1234_5678", "12345678\n", "１２３４５６７８", "1234.5678", "+12345678"] {
            assert_eq!(normalise(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn the_room_password_is_hex_of_a_labelled_hash_of_the_session_key_and_not_the_key() {
        let key: [u8; 32] = core::array::from_fn(|i| i as u8);
        let text = password(&key);
        assert!(text.iter().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)));
        let mut raw = [0; 16];
        blake2b(&mut raw, &key, &[b"\x0droom password"]);
        assert_eq!(&text[..], hex(&raw).as_bytes());
        assert!(!hex(&key).as_bytes().windows(32).any(|window| window == text), "the password is not part of the key");
        let mut other = key;
        other[31] ^= 1;
        assert_ne!(password(&other), text, "each session key gives its own password");
    }
}
