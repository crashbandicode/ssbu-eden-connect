//! Decisions shared with the main-import dispatcher.
use std::num::NonZeroU32;

pub fn visit_epoch(admission:Option<(NonZeroU32,[u8;4])>)->u64 {
    admission.map_or(u64::MAX,|(id,_)|u64::from(id.get()))
}
pub fn ipv4_address(ip:[u8;4])->(u32,u32) {
    (u32::from_be_bytes(ip),if crate::relay::index(ip.into()).is_some(){0xffff0000}else{crate::model::SUBNET_MASK})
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
}
