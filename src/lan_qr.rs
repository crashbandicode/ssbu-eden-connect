//! QR Model 2, version 3-L, byte mode, mask 0. One 55-byte data block and 15 parity bytes.
pub const SIDE: usize = 29;
pub type Rows = [u32; SIDE];

fn product(mut a: u8, mut b: u8) -> u8 {
    let mut value = 0;
    while b != 0 {
        if b & 1 != 0 { value ^= a; }
        a = (a << 1) ^ if a & 0x80 != 0 { 0x1d } else { 0 };
        b >>= 1;
    }
    value
}

fn codewords(input: &[u8]) -> Option<[u8; 70]> {
    if input.len() > 53 { return None; }
    let mut words = [0u8; 70];
    words[0] = 0x40 | (input.len() >> 4) as u8;
    words[1] = (input.len() << 4) as u8;
    for (i, &b) in input.iter().enumerate() {
        words[i + 1] |= b >> 4;
        words[i + 2] = b << 4;
    }
    for (i, slot) in words[input.len() + 2..55].iter_mut().enumerate() {
        *slot = if i & 1 == 0 { 0xec } else { 0x11 };
    }
    // Coefficients of (x - alpha^0) ... (x - alpha^14) over GF(256).
    const DIVISOR: [u8; 15] = [29, 196, 111, 163, 112, 74, 10, 105, 105, 139, 132, 151, 32, 134, 26];
    for i in 0..55 {
        let factor = words[i] ^ words[55];
        words.copy_within(56..70, 55);
        words[69] = 0;
        for (slot, coefficient) in words[55..].iter_mut().zip(DIVISOR) {
            *slot ^= product(factor, coefficient);
        }
    }
    Some(words)
}

pub fn encode(input: &[u8]) -> Option<Rows> {
    let words = codewords(input)?;
    let mut fixed = [0u32; SIDE];
    let mut dark = [0u32; SIDE];
    let mut set = |x: usize, y: usize, on: bool| {
        let bit = 1 << x;
        fixed[y] |= bit;
        if on { dark[y] |= bit; } else { dark[y] &= !bit; }
    };
    for n in 0..SIDE {
        set(6, n, n & 1 == 0);
        set(n, 6, n & 1 == 0);
    }
    for (cx, cy) in [(3usize,3usize),(25,3),(3,25),(22,22)] {
        let alignment = cx == 22;
        let radius = if alignment { 2 } else { 4 };
        for y in cy.saturating_sub(radius)..=(cy + radius).min(SIDE - 1) {
            for x in cx.saturating_sub(radius)..=(cx + radius).min(SIDE - 1) {
                let distance = x.abs_diff(cx).max(y.abs_diff(cy));
                set(x, y, if alignment { distance != 1 } else { distance != 2 && distance != 4 });
            }
        }
    }
    for i in 0..15 {
        let on = (0x77c4 >> i) & 1 != 0;
        let (x, y) = match i {
            0..=5 => (8, i), 6 => (8, 7), 7 => (8, 8), 8 => (7, 8), _ => (14-i, 8),
        };
        set(x, y, on);
        if i < 8 { set(SIDE-1-i, 8, on); } else { set(8, SIDE-15+i, on); }
    }
    set(8, SIDE-8, true);
    let mut bit = 0;
    let mut right = SIDE-1;
    let mut upwards = true;
    while right > 0 {
        if right == 6 { right = 5; }
        for n in 0..SIDE {
            let y = if upwards { SIDE-1-n } else { n };
            for x in [right,right-1] {
                if fixed[y] & (1 << x) != 0 { continue; }
                let data = bit < words.len()*8 && words[bit/8] & (0x80 >> (bit%8)) != 0;
                if data ^ ((x+y)&1 == 0) { dark[y] |= 1 << x; }
                bit += 1;
            }
        }
        if right <= 2 { break; }
        right -= 2;
        upwards = !upwards;
    }
    Some(dark)
}

#[cfg(test)]
mod tests {
    use super::*;

    // Independent Segno 1.6.6 matrices, byte mode, version 3-L, mask 0.
    #[test]
    fn byte_vectors_match_the_reference() {
        assert_eq!(encode(b"http://192.0.2.1:54321/acdefhjk").unwrap(), [
            0x1fdf327f, 0x105ddc41, 0x1751775d, 0x175cee5d, 0x175c445d,
            0x104a2241, 0x1fd5557f, 0x77700, 0x462cdf7, 0x12e2cc2f,
            0x1d262354, 0xae688af, 0x1ac31062, 0x16c3b912, 0x1851d9cd,
            0xb7b730c, 0x1843cf57, 0x14e2c828, 0x1a212479, 0xafe8886,
            0x1f3177d, 0x1d12bb00, 0x1b5a5f7f, 0x131a7341, 0xbf3cb5d,
            0x3394e5d, 0x1725275d, 0xa320941, 0x1a73957f,
        ]);
        assert_eq!(encode(b"ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ").unwrap(), [
            0x1fc2227f, 0x10488841, 0x175ddd5d, 0x1757765d, 0x1742225d,
            0x10488841, 0x1fd5557f, 0x22300, 0x46889f7, 0x61ddd07,
            0x18177746, 0x19e2228d, 0x7e88c47, 0x61dd895, 0x181770fe,
            0x19e22106, 0x7e888f8, 0x61dd816, 0x181771f1, 0x19e222be,
            0x7f88869, 0x715df00, 0x1957777f, 0x1122341, 0x1ff08d5d,
            0x161dda5d, 0x11e7775d, 0x9e22341, 0x1e188f7f,
        ]);
        assert!(encode(&[0;54]).is_none());
    }
}
