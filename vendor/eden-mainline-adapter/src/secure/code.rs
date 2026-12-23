use std::io;
use zeroize::Zeroizing;

const ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// An eight-symbol canonical ASCII invite. Display copies are for local UI only.
pub struct RoomCode(Zeroizing<[u8; 8]>);

impl RoomCode {
    /// Normalize Crockford input. Only ASCII spaces and hyphens are separators.
    pub fn canonicalize(input: &[u8]) -> io::Result<Self> {
        let invalid = || io::Error::from(io::ErrorKind::InvalidInput);
        let mut code = Zeroizing::new([0; 8]);
        let mut len = 0;
        for &byte in input {
            let symbol = match byte.to_ascii_uppercase() {
                b' ' | b'-' => continue,
                b'O' => b'0',
                b'I' | b'L' => b'1',
                c if ALPHABET.contains(&c) => c,
                _ => return Err(invalid()),
            };
            *code.get_mut(len).ok_or_else(invalid)? = symbol;
            len += 1;
        }
        if len != code.len() {
            return Err(invalid());
        }
        Ok(Self(code))
    }

    /// The fixed-width entry point applies the same validation.
    pub fn parse(bytes: [u8; 8]) -> io::Result<Self> {
        let bytes = Zeroizing::new(bytes);
        Self::canonicalize(&bytes[..])
    }

    /// Draw eight independent five-bit symbols from the caller's OS source.
    pub fn generate(mut fill: impl FnMut(&mut [u8]) -> io::Result<()>) -> io::Result<Self> {
        let mut entropy = Zeroizing::new([0; 5]);
        fill(&mut entropy[..])?;
        let bits = Zeroizing::new(u64::from_be_bytes([
            0, 0, 0, entropy[0], entropy[1], entropy[2], entropy[3], entropy[4],
        ]));
        Ok(Self(Zeroizing::new(std::array::from_fn(|index| {
            ALPHABET[((*bits >> (5 * (7 - index))) & 31) as usize]
        }))))
    }

    pub fn as_bytes(&self) -> &[u8; 8] {
        &self.0
    }

    /// Local display as four symbols, a hyphen, and four more symbols.
    pub fn display(&self) -> Zeroizing<[u8; 9]> {
        let mut text = Zeroizing::new([b'-'; 9]);
        let (left, right) = self.0.split_at(4);
        text[..4].copy_from_slice(left);
        text[5..].copy_from_slice(right);
        text
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_chacha::ChaCha20Rng;
    use rand_core::{Rng, SeedableRng};

    #[test]
    fn accepts_normalized_code_and_keeps_leading_zeroes() {
        for input in [b"abcd-efgh".as_slice(), b"ABCDEFGH", b" A-bC --DE FgH "] {
            let code = RoomCode::canonicalize(input).unwrap();
            assert!(code.as_bytes() == b"ABCDEFGH");
            assert!(*code.display() == *b"ABCD-EFGH");
        }
        for input in [b"0OI1lLzZ".as_slice(), b"0oI1-LlZZ", b"001111ZZ"] {
            assert!(RoomCode::canonicalize(input).unwrap().as_bytes() == b"001111ZZ");
        }
        assert!(RoomCode::parse(*b"oooo1111").unwrap().as_bytes() == b"00001111");
        assert!(RoomCode::canonicalize(b"0O1I-LlZZ").unwrap().as_bytes()[0] == b'0');
    }

    #[test]
    fn rejects_content_outside_the_ascii_alphabet_or_wrong_length() {
        let invalid: &[&[u8]] = &[
            b"", b" ---- ", b"ABCDEFG", b"ABCDEFGHI", b"ABCDEF-GJK",
            b"ABCDEFGU", b"ABCDEFGu", b"ABCDEF_G", b"ABCDEF/G",
            b"ABCD\tEFGH", b"ABCD\nEFGH", b"ABCD\0EFGH", b"ABCDEF\xffG",
            "ABCD\u{00a0}EFGH".as_bytes(), "ABCD\u{2013}EFGH".as_bytes(),
        ];
        for input in invalid {
            assert!(RoomCode::canonicalize(input).is_err());
        }
    }

    #[test]
    fn generator_maps_all_symbols_from_exactly_five_bytes_and_propagates_errors() {
        assert!(ALPHABET == b"0123456789ABCDEFGHJKMNPQRSTVWXYZ");
        let mut calls = 0;
        for expected in 0..32 {
            let value = (0..8).fold(0u64, |v, _| (v << 5) | expected);
            let code = RoomCode::generate(|out| {
                assert!(out.len() == 5);
                calls += 1;
                out.copy_from_slice(&value.to_be_bytes()[3..]);
                Ok(())
            }).unwrap();
            assert!(code.as_bytes().iter().all(|b| *b == ALPHABET[expected as usize]));
        }
        assert_eq!(calls, 32);
        assert!(RoomCode::generate(|_| Err(io::ErrorKind::Interrupted.into())).is_err());
    }

    #[test]
    fn generator_has_no_visible_position_bias_in_seeded_smoke() {
        let mut rng = ChaCha20Rng::from_seed([19; 32]);
        let mut counts = [[0u32; 32]; 8];
        for _ in 0..8_192 {
            let code = RoomCode::generate(|out| {
                rng.fill_bytes(out);
                Ok(())
            }).unwrap();
            for (at, symbol) in code.as_bytes().iter().enumerate() {
                let slot = ALPHABET.iter().position(|candidate| candidate == symbol).unwrap();
                counts[at][slot] += 1;
            }
        }
        // A smoke test seeded for reproducibility. Exhaustive symbol mapping
        // and the five-bit construction establish the exact selection rule.
        assert!(counts.iter().flatten().all(|count| count.abs_diff(256) <= 96));
    }
}
