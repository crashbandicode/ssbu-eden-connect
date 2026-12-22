//! BLAKE2b (RFC 7693), keyed or not, with a digest of 1 to 64 bytes. Our own code: the room
//! protocol needs nothing else from a hash crate.
const IV: [u64; 8] = [
    0x6a09e667f3bcc908, 0xbb67ae8584caa73b, 0x3c6ef372fe94f82b, 0xa54ff53a5f1d36f1,
    0x510e527fade682d1, 0x9b05688c2b3e6c1f, 0x1f83d9abfb41bd6b, 0x5be0cd19137e2179,
];
const SIGMA: [[usize; 16]; 12] = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
    [11, 8, 12, 0, 5, 2, 15, 13, 10, 14, 3, 6, 7, 1, 9, 4],
    [7, 9, 3, 1, 13, 12, 11, 14, 2, 6, 5, 10, 4, 0, 15, 8],
    [9, 0, 5, 7, 2, 4, 10, 15, 14, 1, 11, 12, 6, 8, 3, 13],
    [2, 12, 6, 10, 0, 11, 8, 3, 4, 13, 7, 5, 15, 14, 1, 9],
    [12, 5, 1, 15, 14, 13, 4, 10, 0, 7, 6, 3, 9, 2, 8, 11],
    [13, 11, 7, 14, 12, 1, 3, 9, 5, 0, 15, 4, 8, 6, 2, 10],
    [6, 15, 14, 9, 11, 3, 0, 8, 12, 2, 13, 7, 1, 4, 10, 5],
    [10, 2, 8, 4, 7, 6, 1, 5, 15, 11, 9, 14, 3, 12, 13, 0],
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15],
    [14, 10, 4, 8, 9, 15, 13, 6, 1, 12, 0, 2, 11, 7, 5, 3],
];

struct State {
    h: [u64; 8],
    block: [u8; 128],
    filled: usize,
    total: u128,
}

impl State {
    fn new(digest: usize, key: &[u8]) -> Self {
        let mut h = IV;
        h[0] ^= 0x0101_0000 ^ ((key.len() as u64) << 8) ^ digest as u64;
        let mut state = Self { h, block: [0; 128], filled: 0, total: 0 };
        if !key.is_empty() {
            state.block[..key.len()].copy_from_slice(key);
            state.filled = 128;
        }
        state
    }

    fn compress(&mut self, last: bool) {
        let mut m = [0u64; 16];
        for (word, bytes) in m.iter_mut().zip(self.block.chunks_exact(8)) {
            *word = u64::from_le_bytes(bytes.try_into().unwrap());
        }
        let mut v = [0u64; 16];
        v[..8].copy_from_slice(&self.h);
        v[8..].copy_from_slice(&IV);
        v[12] ^= self.total as u64;
        v[13] ^= (self.total >> 64) as u64;
        if last { v[14] = !v[14]; }
        for s in &SIGMA {
            let mut g = |a: usize, b: usize, c: usize, d: usize, x: u64, y: u64| {
                v[a] = v[a].wrapping_add(v[b]).wrapping_add(x);
                v[d] = (v[d] ^ v[a]).rotate_right(32);
                v[c] = v[c].wrapping_add(v[d]);
                v[b] = (v[b] ^ v[c]).rotate_right(24);
                v[a] = v[a].wrapping_add(v[b]).wrapping_add(y);
                v[d] = (v[d] ^ v[a]).rotate_right(16);
                v[c] = v[c].wrapping_add(v[d]);
                v[b] = (v[b] ^ v[c]).rotate_right(63);
            };
            g(0, 4, 8, 12, m[s[0]], m[s[1]]);
            g(1, 5, 9, 13, m[s[2]], m[s[3]]);
            g(2, 6, 10, 14, m[s[4]], m[s[5]]);
            g(3, 7, 11, 15, m[s[6]], m[s[7]]);
            g(0, 5, 10, 15, m[s[8]], m[s[9]]);
            g(1, 6, 11, 12, m[s[10]], m[s[11]]);
            g(2, 7, 8, 13, m[s[12]], m[s[13]]);
            g(3, 4, 9, 14, m[s[14]], m[s[15]]);
        }
        for (i, word) in self.h.iter_mut().enumerate() { *word ^= v[i] ^ v[i + 8]; }
    }

    fn update(&mut self, mut data: &[u8]) {
        while !data.is_empty() {
            // A full block is compressed only when more input follows: the last block is special.
            if self.filled == 128 {
                self.total += 128;
                self.compress(false);
                self.filled = 0;
            }
            let take = data.len().min(128 - self.filled);
            self.block[self.filled..self.filled + take].copy_from_slice(&data[..take]);
            self.filled += take;
            data = &data[take..];
        }
    }

    fn finish(mut self, out: &mut [u8]) {
        self.total += self.filled as u128;
        self.block[self.filled..].fill(0);
        self.compress(true);
        let mut bytes = [0u8; 64];
        for (chunk, word) in bytes.chunks_exact_mut(8).zip(self.h) { chunk.copy_from_slice(&word.to_le_bytes()); }
        out.copy_from_slice(&bytes[..out.len()]);
    }
}

/// `out` is the digest (1..=64 bytes); `key` is empty or up to 64 bytes; the message is the parts
/// in order.
pub(crate) fn blake2b(out: &mut [u8], key: &[u8], parts: &[&[u8]]) {
    assert!((1..=64).contains(&out.len()) && key.len() <= 64);
    let mut state = State::new(out.len(), key);
    for part in parts { state.update(part); }
    state.finish(out);
}

#[cfg(test)]
pub(crate) fn hex(bytes: &[u8]) -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() }

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blake2b_matches_the_rfc_7693_vector_and_known_answers() {
        // RFC 7693 appendix A: BLAKE2b-512("abc").
        let mut out = [0u8; 64];
        blake2b(&mut out, &[], &[b"abc"]);
        assert_eq!(hex(&out), "ba80a53f981c4d0d6a2797b69f12f6e94c212f14685ac4b74b12bb6fdbffa2d1\
7d87c5392aab792dc252d5de4533cc9518d38aa8dbf1925ab92386edd4009923");
        // The empty message, 512 bits.
        blake2b(&mut out, &[], &[]);
        assert_eq!(hex(&out), "786a02f742015903c6c6fd852552d272912f4740e15847618a86e217f71f5419\
d25e1031afee585313896444934eb04b903a685b1448b755d56f701afe9be2ce");
        // Parts are one message, across the block boundary.
        let long = [0x5au8; 300];
        let (mut whole, mut split) = ([0u8; 32], [0u8; 32]);
        blake2b(&mut whole, b"key", &[&long]);
        blake2b(&mut split, b"key", &[&long[..1], &long[1..128], &long[128..129], &long[129..]]);
        assert_eq!(whole, split);
        // A message of exactly one block is its own last block; keyed, the key block is not.
        let (mut one, mut other) = ([0u8; 20], [0u8; 20]);
        blake2b(&mut one, &[], &[&long[..128]]);
        blake2b(&mut other, &[], &[&long[..64], &long[64..128]]);
        assert_eq!(one, other);
    }
}
