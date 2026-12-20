//! Decisions shared with the main-import dispatcher.
use std::num::NonZeroU32;

pub fn visit_epoch(admission:Option<(NonZeroU32,[u8;4])>)->u64 {
    admission.map_or(u64::MAX,|(id,_)|u64::from(id.get()))
}
pub fn ipv4_address(ip:[u8;4],relay:bool)->(u32,u32) {
    (u32::from_be_bytes(ip),if relay{0xffff0000}else{crate::model::SUBNET_MASK})
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn native_and_admitted_dispatch() {
        assert_eq!(visit_epoch(None),u64::MAX);
        assert_eq!(visit_epoch(Some((NonZeroU32::MIN,[192,168,1,3]))),1);
        assert_eq!(ipv4_address([192,168,1,3],false),(0xc0a80103,0xffffff00));
    }

    #[test]
    fn eden_assignment_in_relay_range_keeps_the_eden_subnet() {
        let ip = [10, 13, 42, 7];
        assert!(matches!(crate::model::reply(&[2, 10, 13, 42, 7]), Some(crate::model::Reply::Joined(_))));
        let records = crate::session_record::Store::new();
        for (epoch, relay) in [(1, false), (2, true)] {
            assert!(records.admit(NonZeroU32::new(epoch).unwrap(), ip, relay));
            let (id, assigned, on_relay) = records.transport().unwrap();
            assert_eq!((id.get(), assigned, on_relay), (epoch, ip, relay));
            let mask = ipv4_address(assigned, on_relay).1;
            assert_eq!(mask, if relay { 0xffff0000 } else { crate::model::SUBNET_MASK });
            assert_eq!(crate::model::directed_broadcast(assigned, [10, 13, 42, 255], on_relay), !relay);
        }
    }

    #[test]
    fn ipv4_mask_follows_virtual_network() {
        for (ip, relay, mask) in [
            ([10, 13, 0, 2], true, 0xffff0000),
            ([10, 13, 42, 7], true, 0xffff0000),
            ([192, 168, 1, 3], false, 0xffffff00),
        ] {
            assert_eq!(ipv4_address(ip,relay), (u32::from_be_bytes(ip), mask));
        }
    }
}
