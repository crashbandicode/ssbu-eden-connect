//! `main`'s image bounds from its own `MOD0` header, read at run time (ozone port, step 1).
//!
//! Skyline's `getRegionAddress(Region::Bss)` is the first mapped region after `main`'s read-write block (`memNextMap` of
//! `.data`, skyline `source/skyline/utils/cpputils.cpp`); ozone 1.1.3 panics on it. A Nintendo SDK image starts with a branch
//! and, at +4, the 32-bit offset of its `MOD0` header, whose BSS offsets are relative to the header itself. `.data` and `.bss`
//! share one read-write mapping, so the image ends at the BSS end rounded up to a page: the same bound under either loader,
//! read from the game's own bytes (no stored file, nothing learned, no fixed offset).

/// The header bytes read: `MOD0`, then the dynamic, BSS start, BSS end, eh_frame_hdr start and end, and module object offsets.
pub const MOD0_LEN: usize = 28;
/// The mapping granule.
pub const PAGE: usize = 0x1000;

/// Offsets from the image base, or addresses once [`Bounds::at`] has added it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bounds {
    pub bss_start: usize,
    pub bss_end: usize,
    /// `bss_end` rounded up to a page: the end of `main`'s read-write mapping, Skyline's `Region::Bss` answer.
    pub end: usize,
}

impl Bounds {
    /// The same bounds as addresses of an image loaded at `base`.
    pub fn at(self, base: usize) -> Option<Bounds> {
        Some(Bounds { bss_start: base.checked_add(self.bss_start)?, bss_end: base.checked_add(self.bss_end)?, end: base.checked_add(self.end)? })
    }
}

/// Where the header lies, from the word at base+4, when it lies whole after the image header and before `.data` (`data`, its
/// offset from the base), so reading it stays inside the read-only image.
pub fn header_at(word: u32, data: usize) -> Option<usize> {
    let at = word as usize;
    (at >= 8 && at.is_multiple_of(4) && at.checked_add(MOD0_LEN)? <= data).then_some(at)
}

/// The bounds the header at `word` names. `None` unless the magic is `MOD0`, the header lies where [`header_at`] allows, and
/// the BSS starts at or after `.data` and does not end before it starts.
pub fn bounds(word: u32, mod0: &[u8; MOD0_LEN], data: usize) -> Option<Bounds> {
    let at = header_at(word, data)?;
    let field = |i: usize| i32::from_le_bytes([mod0[i], mod0[i + 1], mod0[i + 2], mod0[i + 3]]) as isize;
    let bss_start = at.checked_add_signed(field(8))?;
    let bss_end = at.checked_add_signed(field(12))?;
    if mod0[..4] != *b"MOD0" || bss_start < data || bss_end < bss_start {
        return None;
    }
    Some(Bounds { bss_start, bss_end, end: bss_end.checked_add(PAGE - 1)? & !(PAGE - 1) })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn header(dynamic: i32, bss_start: i32, bss_end: i32) -> [u8; MOD0_LEN] {
        let mut out = [0u8; MOD0_LEN];
        out[..4].copy_from_slice(b"MOD0");
        for (i, value) in [dynamic, bss_start, bss_end].into_iter().enumerate() {
            out[4 + 4 * i..8 + 4 * i].copy_from_slice(&value.to_le_bytes());
        }
        out
    }

    /// A header in `.text` whose BSS ends mid-page: the end is the next page, and `at` adds the base.
    #[test]
    fn bounds_round_the_bss_end_up_to_a_page() {
        let data = 0x5000;
        let got = bounds(0x80, &header(0x4f00, 0x5f80, 0x7a10), data).unwrap();
        assert_eq!(got, Bounds { bss_start: 0x6000, bss_end: 0x7a90, end: 0x8000 });
        assert_eq!(got.at(0x80_0400_0000), Some(Bounds { bss_start: 0x80_0400_6000, bss_end: 0x80_0400_7a90, end: 0x80_0400_8000 }));
        assert_eq!(bounds(0x80, &header(0, 0x5f80, 0x7f80), data).unwrap().end, 0x8000, "a page-aligned end stays");
        assert_eq!(bounds(0x80, &header(0, 0x5f80, 0x5f80), data).unwrap().end, 0x6000, "an empty BSS");
    }

    /// 13.0.5's own header (main-13.0.5.elf, sha256 0789f0a4…36c2): the word at +4 is 8, `.data` starts at 0x4f17000, and the
    /// BSS ends where the read-write segment does (0x7447100); the image ends at the next page.
    #[test]
    fn the_13_0_5_header_gives_the_read_write_segment_end() {
        let got = bounds(8, &header(0x529e740, 0x52a9ff8, 0x74470f8), 0x4f17000).unwrap();
        assert_eq!(got, Bounds { bss_start: 0x52aa000, bss_end: 0x7447100, end: 0x7448000 });
        // R107 (eden-connect, BSS-EQUIVALENCE.md): Skyline's getRegionAddress(Region::Bss) answered main+0x7448000 on
        // 13.0.5 at both SSC callers. The MOD0 end must be that same address, so normal Skyline behaves exactly as before.
        const SKYLINE_REGION_BSS_13_0_5: usize = 0x7448000;
        assert_eq!(got.end, SKYLINE_REGION_BSS_13_0_5);
    }

    /// Anything that is not a whole, consistent header before `.data` is refused, never guessed.
    #[test]
    fn a_header_that_does_not_fit_or_disagrees_is_refused() {
        let data = 0x5000;
        let good = header(0, 0x5f80, 0x7a10);
        let mut magic = good;
        magic[0] = b'N';
        assert_eq!(bounds(0x80, &magic, data), None, "magic");
        assert_eq!(bounds(0, &good, data), None, "inside the image header");
        assert_eq!(bounds(0x82, &good, data), None, "unaligned");
        assert_eq!(header_at((data - MOD0_LEN) as u32, data), Some(data - MOD0_LEN), "the last whole place before .data");
        assert_eq!(header_at((data - MOD0_LEN + 4) as u32, data), None, "runs into .data");
        assert_eq!(bounds(0x80, &header(0, 0x4000, 0x7a10), data), None, "BSS before .data");
        assert_eq!(bounds(0x80, &header(0, 0x5f80, 0x5f00), data), None, "BSS end before its start");
        assert_eq!(bounds(0x80, &header(0, -0x100, 0x10), data), None, "BSS before the base");
        assert_eq!(Bounds { bss_start: 0, bss_end: 0, end: 1 }.at(usize::MAX), None, "address overflow");
    }
}
