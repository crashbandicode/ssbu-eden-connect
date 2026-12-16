//! Native hook guards and decisions shared with the main-import dispatcher.
use std::num::NonZeroU32;

pub fn visit_epoch(admission:Option<(NonZeroU32,[u8;4])>)->u64 {
    admission.map_or(u64::MAX,|(id,_)|u64::from(id.get()))
}
pub fn ipv4_address(ip:[u8;4])->(u32,u32) {
    (u32::from_be_bytes(ip),if crate::relay::relay_address(ip.into()){0xffff0000}else{crate::model::SUBNET_MASK})
}
/// Locate the first invalid Main text window in installation order.
#[cfg(any(target_os = "switch", test))]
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_and_admitted_dispatch() {
        assert_eq!(visit_epoch(None),u64::MAX);
        assert_eq!(visit_epoch(Some((NonZeroU32::MIN,[192,168,1,3]))),1);
        assert_eq!(ipv4_address([192,168,1,3]),(0xc0a80103,0xffffff00));
    }

    #[test]
    fn ipv4_mask_follows_virtual_network() {
        for (ip, mask) in [
            ([10, 13, 0, 2], 0xffff0000),
            ([10, 13, 42, 7], 0xffff0000),
            ([192, 168, 1, 3], 0xffffff00),
        ] {
            assert_eq!(ipv4_address(ip), (u32::from_be_bytes(ip), mask));
        }
    }
}
