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

    // libqrencode 4.1.1. Force QR_MODE_8, version 3-L and mask zero.
    #[test]
    fn byte_vectors_match_the_reference() {
        assert_eq!(encode(b"abc").unwrap(), [
            0x1fc4447f, 0x10422241, 0x1748895d, 0x1753325d, 0x1753325d,
            0x105ddc41, 0x1fd5557f, 0x88900, 0x47111f7, 0xd3bbb04,
            0x105dddd3, 0x151777b6, 0x15cccd43, 0x1a8ccf0a, 0x1fa2237b,
            0x1ae88f3c, 0x17311576, 0x1d3bbda6, 0x185dda49, 0x517760a,
            0x15fccced, 0x1b14c900, 0x1f52257f, 0x13188b41, 0x17f1135d,
            0xc23bc5d, 0x1175df5d, 0xc4f7541, 0x1d0ccf7f,
        ]);
        assert_eq!(encode(&[b'X'; 53]).unwrap(), [
            0x1fc2227f, 0x104aaa41, 0x1755555d, 0x1757765d, 0x1742225d,
            0x104aaa41, 0x1fd5557f, 0xaab00, 0x46889f7, 0x61ddd2a,
            0x1d155558, 0x9aaab00, 0x7e88c43, 0x61ddb04, 0x1d1557f4,
            0x9aaad29, 0x7e88b7e, 0x61dd916, 0x1d155779, 0x9aaa98e,
            0x7f88f69, 0x715d900, 0x1d55517f, 0x112ab41, 0x1ff08b5d,
            0x160dda5d, 0x15e5535d, 0x8e2ab41, 0x1e588d7f,
        ]);
        assert!(encode(&[0; 54]).is_none());
    }
}
