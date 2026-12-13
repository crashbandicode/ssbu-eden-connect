// Called-function classifier adapted from gsp-visualizer src/chain.rs.
const WORDS:usize=16;
/// Skyline's far jump, `ldr x17, #8; br x17`, then the 8-byte target; a
/// `nop` comes first where the target would not be 8-byte aligned.
pub const FAR_JUMP: [u32; 2] = [0x5800_0051, 0xd61f_0220];
pub const NOP: u32 = 0xd503_201f;

/// Words a Skyline far jump at `address` takes (the most a hook replaces).
pub fn hooked_words(address: u64) -> usize {
    if address.is_multiple_of(8) {
        4
    } else {
        5
    }
}

/// A Skyline far jump at the start of `words` (the first one at `address`):
/// its length in words and, when all of it is in `words`, its target.
pub fn far_jump(words: &[u32], address: u64) -> Option<(usize, Option<u64>)> {
    let start = hooked_words(address) - 4;
    if start == 1 && words.first() != Some(&NOP) {
        return None;
    }
    if words.get(start..start + 2)? != FAR_JUMP {
        return None;
    }
    let target = words
        .get(start + 2..start + 4)
        .map(|w| u64::from(w[0]) | (u64::from(w[1]) << 32));
    Some((start + 4, target))
}

/// The target of a `b` at `address`.
pub fn branch(word: u32, address: u64) -> Option<u64> {
    (word & 0xfc00_0000 == 0x1400_0000)
        .then(|| address.wrapping_add_signed(i64::from(((word << 6) as i32) >> 4)))
}

/// A far jump of `len` words at `address` to `target` that could be a hook:
/// to code, and not into the jump itself.
fn jumps_out(target: u64, address: u64, len: usize) -> bool {
    target != 0 && target.is_multiple_of(4) && !(address..address + 4 * len as u64).contains(&target)
}

/// Whether `words[i..]` (word `i` at `address + 4·i`) holds only the 13.0.5
/// instructions and other plugins' hooks; a partial jump cannot qualify.
pub(super) fn called_entry(
    stock: &[u32; WORDS],
    words: &[u32; WORDS],
    address: u64,
) -> bool {
    let mut i=0;
    while i < WORDS {
        let at = address + 4 * i as u64;
        if words[i] == stock[i] {
            i += 1;
        } else if let Some((len, target)) = far_jump(&words[i..], at) {
            if target.is_none_or(|t| !jumps_out(t, at, len)) {
                return false;
            }
            i += len;
        } else if branch(words[i], at).is_some_and(|t|jumps_out(t,at,1)) {
            i += 1;
        } else {
            return false;
        }
    }
    true
}

