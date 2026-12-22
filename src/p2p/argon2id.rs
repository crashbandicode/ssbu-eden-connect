//! Argon2id (RFC 9106, version 0x13) with one lane, no secret key and no associated data: all
//! the room protocol uses. The work area is one allocation, freed on return.
use super::blake2b::blake2b;

const WORDS: usize = 128;
type Block = [u64; WORDS];

/// H' of RFC 9106 section 3.3 for a 1024-byte or a 32-byte output.
fn long_hash(out: &mut [u8], input: &[&[u8]]) {
    let length = (out.len() as u32).to_le_bytes();
    // The initial blocks take three slices and the final block one. Avoid an
    // infallible second allocation while the 4 MiB workspace is live.
    let mut buffers: [&[u8]; 4] = [&length; 4];
    buffers[1..=input.len()].copy_from_slice(input);
    let parts = &buffers[..=input.len()];
    if out.len() <= 64 {
        blake2b(out, &[], parts);
        return;
    }
    let mut v = [0u8; 64];
    blake2b(&mut v, &[], parts);
    let mut at = 0;
    while out.len() - at > 64 {
        out[at..at + 32].copy_from_slice(&v[..32]);
        at += 32;
        let previous = v;
        if out.len() - at > 64 {
            blake2b(&mut v, &[], &[&previous]);
        } else {
            let rest = out.len() - at;
            blake2b(&mut out[at..at + rest], &[], &[&previous]);
            return;
        }
    }
}

fn permute(v: &mut [u64; 16]) {
    fn g(v: &mut [u64; 16], a: usize, b: usize, c: usize, d: usize) {
        let mix = |x: u64, y: u64| x.wrapping_add(y).wrapping_add(2u64.wrapping_mul((x as u32 as u64).wrapping_mul(y as u32 as u64)));
        v[a] = mix(v[a], v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(32);
        v[c] = mix(v[c], v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(24);
        v[a] = mix(v[a], v[b]);
        v[d] = (v[d] ^ v[a]).rotate_right(16);
        v[c] = mix(v[c], v[d]);
        v[b] = (v[b] ^ v[c]).rotate_right(63);
    }
    g(v, 0, 4, 8, 12);
    g(v, 1, 5, 9, 13);
    g(v, 2, 6, 10, 14);
    g(v, 3, 7, 11, 15);
    g(v, 0, 5, 10, 15);
    g(v, 1, 6, 11, 12);
    g(v, 2, 7, 8, 13);
    g(v, 3, 4, 9, 14);
}

/// The compression function G: P over the rows and then the columns of X xor Y, xor X xor Y.
fn compress(x: &Block, y: &Block) -> Block {
    let mut r = *x;
    for (word, other) in r.iter_mut().zip(y) { *word ^= other; }
    let mut z = r;
    for row in 0..8 {
        let mut v: [u64; 16] = z[16 * row..16 * row + 16].try_into().unwrap();
        permute(&mut v);
        z[16 * row..16 * row + 16].copy_from_slice(&v);
    }
    for column in 0..8 {
        let mut v = [0u64; 16];
        for i in 0..8 {
            v[2 * i] = z[2 * column + 16 * i];
            v[2 * i + 1] = z[2 * column + 16 * i + 1];
        }
        permute(&mut v);
        for i in 0..8 {
            z[2 * column + 16 * i] = v[2 * i];
            z[2 * column + 16 * i + 1] = v[2 * i + 1];
        }
    }
    for (word, other) in z.iter_mut().zip(r) { *word ^= other; }
    z
}

/// The 32-byte tag. `memory_kib` below 8 counts as 8 and `passes` of 0 as 1, as in Eden.
pub(crate) fn argon2id(password: &[u8], salt: &[u8], memory_kib: u32, passes: u32) -> Option<[u8; 32]> {
    let (memory_kib, passes) = (memory_kib.max(8), passes.max(1));
    let blocks = (memory_kib / 4 * 4) as usize;
    let segment = blocks / 4;
    let le = |value: u32| value.to_le_bytes();
    let mut h0 = [0u8; 64];
    blake2b(&mut h0, &[], &[
        &le(1), &le(32), &le(memory_kib), &le(passes), &le(0x13), &le(2),
        &le(password.len() as u32), password, &le(salt.len() as u32), salt, &le(0), &le(0),
    ]);
    let mut memory = workspace(blocks)?;
    for first in 0..2u32 {
        let mut bytes = [0u8; 1024];
        long_hash(&mut bytes, &[&h0, &le(first), &le(0)]);
        for (word, chunk) in memory[first as usize].iter_mut().zip(bytes.as_chunks::<8>().0) {
            *word = u64::from_le_bytes(*chunk);
        }
    }
    let zero = [0u64; WORDS];
    for pass in 0..passes as usize {
        for slice in 0..4 {
            let independent = pass == 0 && slice < 2;
            let mut input = [0u64; WORDS];
            input[..6].copy_from_slice(&[pass as u64, 0, slice as u64, blocks as u64, u64::from(passes), 2]);
            let mut addresses = zero;
            let start = if pass == 0 && slice == 0 { 2 } else { 0 };
            for index in start..segment {
                if independent && (index % WORDS == 0 || index == start) {
                    input[6] += 1;
                    addresses = compress(&zero, &compress(&zero, &input));
                }
                let current = slice * segment + index;
                let previous = if current == 0 { blocks - 1 } else { current - 1 };
                let random = if independent { addresses[index % WORDS] } else { memory[previous][0] };
                let area = if pass == 0 { slice * segment + index - 1 } else { blocks - segment + index - 1 } as u64;
                let j1 = random & 0xffff_ffff;
                let x = (j1 * j1) >> 32;
                let relative = area - 1 - ((area * x) >> 32);
                let origin = if pass == 0 { 0 } else { (slice + 1) * segment % blocks };
                let reference = (origin + relative as usize) % blocks;
                let mut next = compress(&memory[previous], &memory[reference]);
                if pass > 0 {
                    for (word, old) in next.iter_mut().zip(memory[current]) { *word ^= old; }
                }
                memory[current] = next;
            }
        }
    }
    let mut last = [0u8; 1024];
    for (chunk, word) in last.as_chunks_mut::<8>().0.iter_mut().zip(memory[blocks - 1]) { chunk.copy_from_slice(&word.to_le_bytes()); }
    // Do not leave the work area's content behind in freed memory.
    for word in memory.iter_mut().flatten() {
        // SAFETY: word is an exclusively borrowed, aligned u64 in the live allocation.
        unsafe { core::ptr::write_volatile(word, 0) };
    }
    let mut tag = [0u8; 32];
    long_hash(&mut tag, &[&last]);
    Some(tag)
}

fn workspace(blocks: usize) -> Option<Vec<Block>> {
    let mut memory = Vec::new();
    memory.try_reserve_exact(blocks).ok()?;
    memory.resize(blocks, [0; WORDS]);
    Some(memory)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::p2p::blake2b::hex;

    #[test]
    fn an_unavailable_workspace_refuses_derivation_without_panicking() {
        assert!(workspace(usize::MAX).is_none());
    }

    #[test]
    fn argon2id_gives_the_reference_secrets_for_the_test_and_production_cost() {
        // tmp-p23/r582/ref/vectors-4m8.txt: an independent Python Argon2id that was checked
        // against the RFC 9106 vector; PROTOCOL.md section 9.
        assert_eq!(hex(&argon2id(b"12345678", b"eden-p2p-room-v1", 64, 1).unwrap()),
                   "fd294285bf9bf201a31749bebe7d8b5fcaedb2c5ec75db68f199bcb191ad19f6");
        assert_eq!(hex(&argon2id(b"12345678", b"eden-p2p-room-v1", 4096, 8).unwrap()),
                   "809acb70ae266ebc5a0c19489065ab6504d317af3234726db47bf6d4de0685f3");
        // The clamps Eden applies.
        assert_eq!(argon2id(b"12345678", b"eden-p2p-room-v1", 0, 0), argon2id(b"12345678", b"eden-p2p-room-v1", 8, 1));
        assert_ne!(argon2id(b"12345679", b"eden-p2p-room-v1", 64, 1), argon2id(b"12345678", b"eden-p2p-room-v1", 64, 1));
    }
}
