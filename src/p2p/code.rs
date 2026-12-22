//! The eight-digit room code and everything derived from it (Eden PROTOCOL.md sections 2 and 3).
//! Neither the code nor anything in `Keys` may be logged or published.
use super::{argon2id::argon2id, blake2b::blake2b};

pub(crate) type Code = [u8; 8];
pub(crate) type Id = [u8; 20];

/// Argon2id cost as (memory KiB, passes). Eden's head uses 4 MiB and 8 passes; another cost
/// gives other ids and the two sides never meet.
pub(crate) const PRODUCTION: (u32, u32) = (4096, 8);
const SALT: &[u8] = b"eden-p2p-room-v1";

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Role { Host = 0, Guest = 1 }

impl Role {
    pub(crate) fn peer(self) -> Self { if self == Self::Host { Self::Guest } else { Self::Host } }
    fn word(self) -> &'static str { if self == Self::Host { "host" } else { "guest" } }
}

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

/// A uniform code from 32-bit random words: words of 4 200 000 000 and above are drawn again.
pub(crate) fn generate(mut random: impl FnMut() -> Option<u32>) -> Option<Code> {
    loop {
        let word = random()?;
        if word >= 4_200_000_000 { continue; }
        let mut value = word % 100_000_000;
        let mut code = [b'0'; 8];
        for digit in code.iter_mut().rev() {
            *digit = b'0' + (value % 10) as u8;
            value /= 10;
        }
        return Some(code);
    }
}

pub(crate) struct Keys { secret: [u8; 32] }

impl Drop for Keys {
    fn drop(&mut self) {
        for byte in &mut self.secret { unsafe { core::ptr::write_volatile(byte, 0) }; }
    }
}

impl Keys {
    /// About 4 MiB of work area for the production cost, allocated and freed inside.
    pub(crate) fn try_derive(code: &Code, (memory_kib, passes): (u32, u32)) -> Option<Self> {
        Some(Self { secret: argon2id(code, SALT, memory_kib, passes)? })
    }

    #[cfg(test)]
    pub(crate) fn derive(code: &Code, cost: (u32, u32)) -> Self {
        Self::try_derive(code, cost).expect("test workspace")
    }

    /// KH(label, data, n) with n = `out.len()`.
    fn kh(&self, label: &str, data: &[u8], out: &mut [u8]) {
        blake2b(out, &self.secret, &[&[label.len() as u8], label.as_bytes(), data]);
    }

    fn labelled(&self, prefix: &str, role: Role, suffix: &str, data: &[u8], out: &mut [u8]) {
        let mut label = String::with_capacity(32);
        label.push_str(prefix);
        label.push_str(role.word());
        label.push_str(suffix);
        self.kh(&label, data, out);
    }

    /// The id a side announces on: by its role and whether its NAT is symmetric.
    pub(crate) fn id(&self, role: Role, symmetric: bool) -> Id {
        let mut id = [0; 20];
        self.labelled("dht ", role, if symmetric { " symmetric" } else { " punchable" }, &[], &mut id);
        id
    }

    /// The id the role publishes its LAN word `word` (0, 1 or 2) on: the same-NAT path.
    pub(crate) fn lan_id(&self, role: Role, word: u8) -> Id {
        let mut id = [0; 20];
        self.labelled("dht ", role, " lan word", &[word], &mut id);
        id
    }

    /// The role's three LAN masks: its address and port are published as words XOR these.
    pub(crate) fn lan_masks(&self, role: Role) -> [u16; 3] {
        let mut raw = [0; 6];
        self.labelled("lan mask ", role, "", &[], &mut raw);
        [0, 2, 4].map(|at| u16::from_be_bytes([raw[at], raw[at + 1]]))
    }

    /// The role's preferred local port, 49152..=65535.
    pub(crate) fn lan_port(&self, role: Role) -> u16 {
        let mut word = [0; 2];
        self.labelled("lan port ", role, "", &[], &mut word);
        49152 + u16::from_be_bytes(word) % 16384
    }

    pub(crate) fn mac(&self, body: &[u8]) -> [u8; 16] {
        let mut mac = [0; 16];
        self.kh("handshake mac", body, &mut mac);
        mac
    }

    /// The room password both sides use at the hand-off: 32 lowercase hex characters.
    pub(crate) fn password(&self, host_nonce: &[u8; 16], guest_nonce: &[u8; 16]) -> [u8; 32] {
        let mut nonces = [0; 32];
        nonces[..16].copy_from_slice(host_nonce);
        nonces[16..].copy_from_slice(guest_nonce);
        let mut raw = [0; 16];
        self.kh("room password", &nonces, &mut raw);
        let mut text = [0; 32];
        for (pair, byte) in text.as_chunks_mut::<2>().0.iter_mut().zip(raw) {
            pair[0] = b"0123456789abcdef"[usize::from(byte >> 4)];
            pair[1] = b"0123456789abcdef"[usize::from(byte & 15)];
        }
        text
    }

    #[cfg(test)]
    pub(crate) fn secret_hex(&self) -> String { super::blake2b::hex(&self.secret) }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::p2p::blake2b::hex;

    pub(crate) const TEST_COST: (u32, u32) = (64, 1);
    pub(crate) const CODE: &Code = b"12345678";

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
    fn a_new_code_is_eight_digits_with_leading_zeros_and_rejects_the_biased_tail() {
        let mut words = [4_200_000_000u32, u32::MAX, 4_199_999_999, 7].into_iter();
        assert_eq!(generate(|| words.next()), Some(*b"99999999"));
        assert_eq!(generate(|| words.next()), Some(*b"00000007"));
        assert_eq!(generate(|| words.next()), None, "no randomness: no code");
        assert_eq!(generate(|| Some(123_456_789)), Some(*b"23456789"));
        assert_eq!(generate(|| Some(0)), Some(*b"00000000"));
    }

    #[test]
    fn the_derived_values_match_the_reference_vectors_for_both_costs() {
        // tmp-p23/r582/ref/vectors-4m8.txt (independent Python) and PROTOCOL.md section 9.
        let (host_nonce, guest_nonce): ([u8; 16], [u8; 16]) = (core::array::from_fn(|i| i as u8), core::array::from_fn(|i| 16 + i as u8));
        let test = Keys::derive(CODE, TEST_COST);
        assert_eq!(test.secret_hex(), "fd294285bf9bf201a31749bebe7d8b5fcaedb2c5ec75db68f199bcb191ad19f6");
        assert_eq!(hex(&test.id(Role::Host, false)), "3e3e3e0c540ce616935ab53f173191fa98f51dd9");
        assert_eq!(hex(&test.id(Role::Host, true)), "5b3aa0877d628a8ffeddae637511b91ac459c59c");
        assert_eq!(hex(&test.id(Role::Guest, false)), "8577c1aea0d13ff67dbfbbb649eb81a1ad8982c1");
        assert_eq!(hex(&test.id(Role::Guest, true)), "37ff44851d121030e879f549507a977700ef89c2");
        assert_eq!((test.lan_port(Role::Host), test.lan_port(Role::Guest)), (55008, 58275));
        assert_eq!(&test.password(&host_nonce, &guest_nonce), b"d0f1bb87764f570dc3a5c2eb58677314");
        let lan_ids = |keys: &Keys, role| [0, 1, 2].map(|word| hex(&keys.lan_id(role, word)));
        assert_eq!(lan_ids(&test, Role::Host), ["8e6e3d2f5a42e65ebed8e6ca363e17a5c98ee96d", "a340d729a31e4862f083862844716ead75e5e29b", "4ebf82dc7077de4b8c1eeb18bd1b262a34fbc177"]);
        assert_eq!(lan_ids(&test, Role::Guest), ["6c257505660a4f0a78a6d069f07c9da6f75e26d0", "1e7bce3283670310ab3d9f910ab7c4b1c258868b", "62ac874783eb01cd5867d5cef96c7c0b7f6d7f45"]);
        assert_eq!((test.lan_masks(Role::Host), test.lan_masks(Role::Guest)), ([0x1a36, 0xac8e, 0x634b], [0x0341, 0xc8b6, 0x3df9]));
        let production = Keys::derive(CODE, PRODUCTION);
        assert_eq!(production.secret_hex(), "809acb70ae266ebc5a0c19489065ab6504d317af3234726db47bf6d4de0685f3");
        assert_eq!(hex(&production.id(Role::Host, false)), "e3d523cf5b6916333fe8b1a66551bc36d402beb7");
        assert_eq!(hex(&production.id(Role::Host, true)), "f1ef426f6d19cc5ab5cc289659409be604624ad3");
        assert_eq!(hex(&production.id(Role::Guest, false)), "86700286c0e67fab00b1a12c5b8500ae0b5778b7");
        assert_eq!(hex(&production.id(Role::Guest, true)), "2cb7b73a96214fc29ab92c8189e56acfb4bcda21");
        assert_eq!((production.lan_port(Role::Host), production.lan_port(Role::Guest)), (59876, 52005));
        assert_eq!(&production.password(&host_nonce, &guest_nonce), b"8107df533627470c678900d1b29662a3");
        assert_eq!(lan_ids(&production, Role::Host), ["569ae13084fe20c115af7e244ee371968192eaa9", "0faabee4266302b27a97b076051ed4543e3bd157", "b8a319a89cc2ab3fce5cbc8733ae19929813adec"]);
        assert_eq!(lan_ids(&production, Role::Guest), ["620eb80c0c2d80befacdb60de321dab7101bbba4", "410119a85e2f5c267bf41cdbe1577dbe2548c747", "e944157046a212f68b4f1261ac7e7a73ed357437"]);
        assert_eq!((production.lan_masks(Role::Host), production.lan_masks(Role::Guest)), ([0x3038, 0xc0e8, 0xd73a], [0xcd35, 0x56ba, 0x79e5]));
        // The password is the same whichever side derives it, and depends on the order.
        assert_ne!(production.password(&guest_nonce, &host_nonce), production.password(&host_nonce, &guest_nonce));
    }
}
