//! Smash main's 13.0.5 import table. Each guard checks four complete 16-byte
//! PLT stubs, including their GOT references. The SDK's own symbols stay intact.
use std::ffi::CStr;

pub struct Import {
    pub plt: usize,
    pub slot: usize,
    pub symbol: &'static CStr,
}
impl Import {
    pub fn guarded(&self, live: &[u32; 16]) -> bool {
        live.as_chunks::<4>().0.iter().enumerate().all(|(i, w)| {
            let pc = self.plt + 16 * i;
            let slot = self.slot + 8 * i;
            let pages = ((slot >> 12) as i64 - (pc >> 12) as i64) as u32;
            let imm = (slot & 0xfff) as u32;
            *w == [
                0x90000010 | ((pages & 3) << 29) | (((pages >> 2) & 0x7ffff) << 5),
                0xf9400211 | ((imm >> 3) << 10),
                0x91000210 | (imm << 10),
                0xd61f0220,
            ]
        })
    }
}
macro_rules! import {
    ($p:literal,$g:literal,$s:literal) => {
        Import {
            plt: $p,
            slot: $g,
            symbol: $s,
        }
    };
}
pub const GUEST:[Import;22]=[
    import!(0x39c7730,0x52a2a78,c"_ZN2nn3ldn10InitializeEv"),
    import!(0x39c7710,0x52a2a68,c"_ZN2nn3ldn8FinalizeEv"),
    import!(0x39c0e70,0x529f618,c"_ZN2nn3ldn8GetStateEv"),
    import!(0x39c5fd0,0x52a1ec8,c"_ZN2nn3ldn32SetWirelessControllerRestrictionENS0_29WirelessControllerRestrictionE"),
    import!(0x39c0e90,0x529f628,c"_ZN2nn3ldn22AttachStateChangeEventEPNS_2os15SystemEventTypeE"),
    import!(0x39c0ed0,0x529f648,c"_ZN2nn3ldn14GetNetworkInfoEPNS0_11NetworkInfoE"),
    import!(0x39c1040,0x529f700,c"_ZN2nn3ldn19GetDisconnectReasonEv"),
    import!(0x39c0e80,0x529f620,c"_ZN2nn3ldn14GetIpv4AddressEPNS0_11Ipv4AddressEPNS0_10SubnetMaskE"),
    import!(0x39c0f00,0x529f660,c"_ZN2nn3ldn11OpenStationEv"),
    import!(0x39c0f10,0x529f668,c"_ZN2nn3ldn12CloseStationEv"),
    import!(0x39c0fd0,0x529f6c8,c"_ZN2nn3ldn4ScanEPNS0_11NetworkInfoEPiiRKNS0_10ScanFilterEi"),
    import!(0x39c0fe0,0x529f6d0,c"_ZN2nn3ldn7ConnectERKNS0_11NetworkInfoERKNS0_14SecurityConfigERKNS0_10UserConfigEiNS0_13ConnectOptionE"),
    import!(0x39c1000,0x529f6e0,c"_ZN2nn3ldn10DisconnectEv"),
    import!(0x39c0ff0,0x529f6d8,c"_ZN2nn3ldn16GetNetworkConfigEPNS0_13NetworkConfigE"),
    import!(0x39c0f60,0x529f690,c"_ZN2nn3ldn20GetSecurityParameterEPNS0_17SecurityParameterE"),
    import!(0x39c0b00,0x529f460,c"_ZN2nn6socket6SocketENS0_6FamilyENS0_4TypeENS0_8ProtocolE"),
    import!(0x39c0b30,0x529f478,c"_ZN2nn6socket4BindEiPKNS0_8SockAddrEj"),
    import!(0x39c0b40,0x529f480,c"_ZN2nn6socket10SetSockOptEiNS0_5LevelENS0_6OptionEPKvj"),
    import!(0x39c0b60,0x529f490,c"_ZN2nn6socket6SendToEiPKvmNS0_7MsgFlagEPKNS0_8SockAddrEj"),
    import!(0x39c0b50,0x529f488,c"_ZN2nn6socket8RecvFromEiPvmNS0_7MsgFlagEPNS0_8SockAddrEPj"),
    import!(0x39c0b10,0x529f468,c"_ZN2nn6socket12GetLastErrnoEv"),
    import!(0x39c0b20,0x529f470,c"_ZN2nn6socket5CloseEi"),
];

#[cfg(target_os = "switch")]
pub fn qualify() -> Result<[usize; 22], &'static CStr> {
    use skyline::{
        hooks::{getRegionAddress, Region},
        nn,
    };
    let base = unsafe { getRegionAddress(Region::Text) } as usize;
    let mut originals = [0; 22];
    for (site, original) in GUEST.iter().zip(&mut originals) {
        let words = unsafe { &*((base + site.plt) as *const [u32; 16]) };
        if !site.guarded(words) {
            return Err(site.symbol);
        }
        unsafe { nn::ro::LookupSymbol(original, site.symbol.as_ptr().cast()) };
        if *original == 0
            || unsafe { ((base + site.slot) as *const usize).read_volatile() } != *original
        {
            return Err(site.symbol);
        }
    }
    Ok(originals)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn get_state_window_rejects_each_mutated_bit() {
        let s = GUEST.iter().find(|s| s.plt == 0x39c0e70).unwrap();
        let mut words = [
            0xf000c6f0, 0xf9430e11, 0x91186210, 0xd61f0220, 0xf000c6f0, 0xf9431211, 0x91188210,
            0xd61f0220, 0xf000c6f0, 0xf9431611, 0x9118a210, 0xd61f0220, 0xf000c6f0, 0xf9431a11,
            0x9118c210, 0xd61f0220,
        ];
        assert!(s.guarded(&words));
        for bit in 0..512 {
            words[bit / 32] ^= 1 << (bit % 32);
            assert!(!s.guarded(&words));
            words[bit / 32] ^= 1 << (bit % 32);
        }
    }
}
