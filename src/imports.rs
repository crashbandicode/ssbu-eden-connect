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
        live.iter()
            .enumerate()
            .all(|(i, w)| *w == self.expected_word(i))
    }
    fn expected_word(&self, index: usize) -> u32 {
        let pc = self.plt + 16 * (index / 4);
        let slot = self.slot + 8 * (index / 4);
        let pages = ((slot >> 12) as i64 - (pc >> 12) as i64) as u32;
        let imm = (slot & 0xfff) as u32;
        [
            0x90000010 | ((pages & 3) << 29) | (((pages >> 2) & 0x7ffff) << 5),
            0xf9400211 | ((imm >> 3) << 10),
            0x91000210 | (imm << 10),
            0xd61f0220,
        ][index % 4]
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

#[derive(Debug, PartialEq)]
pub enum Rejected {
    Window {
        word: usize,
        expected: u32,
        found: u32,
    },
    Lookup {
        rc: u32,
    },
    Slot {
        expected: usize,
        found: usize,
    },
}
impl Import {
    // Preserve the order: qualify code before resolving or accessing the slot.
    pub fn target(
        &self,
        main: usize,
        words: &[u32; 16],
        resolve: impl FnOnce() -> (u32, usize),
        load: impl FnOnce() -> usize,
    ) -> Result<(usize, usize), Rejected> {
        if !self.guarded(words) {
            let i = (0..16)
                .find(|&i| words[i] != self.expected_word(i))
                .unwrap();
            return Err(Rejected::Window {
                word: i,
                expected: self.expected_word(i),
                found: words[i],
            });
        }
        let (rc, target) = resolve();
        if rc != 0 || target == 0 {
            return Err(Rejected::Lookup { rc });
        }
        let found = load();
        if found != target && main.checked_add(0x39c0020) != Some(found) {
            return Err(Rejected::Slot {
                expected: target,
                found,
            });
        }
        Ok((target, found))
    }
}
pub const HOST: [Import; 5] = [
    import!(0x39c0ee0,0x529f650,c"_ZN2nn3ldn15OpenAccessPointEv"),
    import!(0x39c0ef0,0x529f658,c"_ZN2nn3ldn16CloseAccessPointEv"),
    import!(0x39c0f40,0x529f680,c"_ZN2nn3ldn16SetAdvertiseDataEPKvm"),
    import!(0x39c0f80,0x529f6a0,c"_ZN2nn3ldn13CreateNetworkERKNS0_13NetworkConfigERKNS0_14SecurityConfigERKNS0_10UserConfigE"),
    import!(0x39c0fc0,0x529f6c0,c"_ZN2nn3ldn14DestroyNetworkEv"),
];
pub const COUNT: usize = GUEST.len() + HOST.len();
pub fn site(i: usize) -> &'static Import {
    if i < GUEST.len() { &GUEST[i] } else { &HOST[i-GUEST.len()] }
}
pub const GUEST_ROLE: u8 = 1;
pub const HOST_ROLE: u8 = 2;
pub fn roles(i: usize) -> u8 {
    match i {
        11 | 12 => GUEST_ROLE,
        22.. => HOST_ROLE,
        _ => GUEST_ROLE | HOST_ROLE,
    }
}
pub fn qualified_roles(qualified: &[bool; COUNT]) -> u8 {
    qualified.iter().enumerate().fold(GUEST_ROLE | HOST_ROLE, |mask,(i,&ok)| {
        if ok {mask} else {mask & !roles(i)}
    })
}
#[cfg(target_os = "switch")]
pub fn qualify(site: &Import) -> Result<(usize, usize), Rejected> {
    use skyline::{
        hooks::{getRegionAddress, Region},
        nn,
    };
    let base = unsafe { getRegionAddress(Region::Text) } as usize;

        let words = unsafe { &*((base + site.plt) as *const [u32; 16]) };
        site
            .target(
                base,
                words,
                || {
                    let mut addr = 0;
                    let rc =
                        unsafe { nn::ro::LookupSymbol(&mut addr, site.symbol.as_ptr().cast()) };
                    (rc as u32, addr)
                },
                || unsafe { ((base + site.slot) as *const usize).read_volatile() },
            )

}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refused_host_import_preserves_guest() {
        for i in GUEST.len()..COUNT {
            let mut good=[true;COUNT];good[i]=false;
            assert_eq!(qualified_roles(&good),GUEST_ROLE);
        }
    }
    #[test]
    fn refused_guest_only_import_preserves_host() {
        for i in [11,12] {
            let mut good=[true;COUNT];good[i]=false;
            assert_eq!(qualified_roles(&good),HOST_ROLE);
        }
    }
    /// Replay input is extracted from the owned 13.0.5 main and SDK, never
    /// included in a distributed NRO or a public test fixture.
    #[test]
    #[ignore = "requires private dump stream; run explicitly on gate host"]
    fn replay_stock_imports() {
        use std::io::Read;
        let mut input = Vec::new();
        std::io::stdin().read_to_end(&mut input).unwrap();
        assert_eq!(input.len(), GUEST.len() * 96);
        for (site, row) in GUEST.iter().zip(input.as_chunks::<96>().0) {
            let q = |n: usize| u64::from_le_bytes(row[n..n + 8].try_into().unwrap()) as usize;
            assert_eq!((q(0), q(8)), (site.plt, site.slot));
            let sdk = q(16);
            let unbound = q(24);
            let w: [u32; 16] = std::array::from_fn(|n| {
                u32::from_le_bytes(row[32 + 4 * n..36 + 4 * n].try_into().unwrap())
            });
            let base = 0x806ac000;
            let lazy = base + unbound;
            assert_eq!(site.target(base, &w, || (0, sdk), || sdk), Ok((sdk,sdk)));
            assert_eq!(site.target(base, &w, || (0, sdk), || lazy), Ok((sdk,lazy)));
            for foreign in [0, unbound, lazy - 4, lazy + 4, sdk + 4] {
                assert_eq!(site.target(base, &w, || (0, sdk), || foreign), Err(Rejected::Slot { expected:sdk, found:foreign }));
            }
            assert_eq!(
                site.target(base,&w, || (91, 0), || panic!()),
                Err(Rejected::Lookup { rc: 91 })
            );
            for i in 0..16 {
                let mut bad = w;
                bad[i] ^= 1;
                assert_eq!(
                    site.target(base,&bad, || panic!(), || panic!()),
                    Err(Rejected::Window {
                        word: i,
                        expected: w[i],
                        found: bad[i]
                    })
                );
            }
        }
        println!("22 dump windows; 22 SDK and 22 relocated resolver slots accepted; 110 foreign slots, 22 unresolved lookups and 352 window mutations rejected");
    }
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
