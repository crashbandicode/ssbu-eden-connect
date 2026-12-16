//! Validate native text windows before installing Skyline hooks.

/// Locate the first invalid Main text window in installation order.
pub(crate) fn first_window_mismatch(text: &[u8], windows: &[(usize, u32)]) -> Option<usize> {
    windows.iter().find_map(|&(offset, expected)| {
        let matches = text
            .get(offset..)
            .and_then(|tail| tail.get(..64))
            .is_some_and(|bytes| {
                bytes.iter().fold(2166136261u32, |hash, &byte| {
                    (hash ^ u32::from(byte)).wrapping_mul(16777619)
                }) == expected
            });
        (!matches).then_some(offset)
    })
}
