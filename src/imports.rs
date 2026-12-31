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
const POLL: Import = import!(0x39c0ec0,0x529f640,c"_ZN2nn2os18TryWaitSystemEventEPNS0_15SystemEventTypeE");
const PRIVATE_AND_POLICY: [Import; 5] = [
    import!(0x39c1010,0x529f6e8,c"_ZN2nn3ldn20CreateNetworkPrivateERKNS0_13NetworkConfigERKNS0_14SecurityConfigERKNS0_17SecurityParameterERKNS0_10UserConfigEiPKNS0_12AddressEntryE"),
    import!(0x39c1020,0x529f6f0,c"_ZN2nn3ldn11ScanPrivateEPNS0_11NetworkInfoEPiiRKNS0_10ScanFilterEi"),
    import!(0x39c1030,0x529f6f8,c"_ZN2nn3ldn14ConnectPrivateERKNS0_13NetworkConfigERKNS0_14SecurityConfigERKNS0_17SecurityParameterERKNS0_10UserConfigEiNS0_13ConnectOptionE"),
    import!(0x39c0f20,0x529f670,c"_ZN2nn3ldn22SetStationAcceptPolicyENS0_12AcceptPolicyE"),
    import!(0x39c0f30,0x529f678,c"_ZN2nn3ldn6RejectENS0_11Ipv4AddressE"),
];
/// nnSdk has one socket library for the whole process, and closing it aborts Smash at the next
/// socket call of anyone. SSC's sockets need it open, so Smash's calls to close it end in SSC.
const LIBRARY: Import = import!(0x39c7720,0x52a2a70,c"_ZN2nn6socket8FinalizeEv");
pub const COUNT: usize = GUEST.len() + HOST.len() + 1 + PRIVATE_AND_POLICY.len() + 1;
pub fn site(i: usize) -> &'static Import {
    match i {
        0..=21 => &GUEST[i],
        22..=26 => &HOST[i - GUEST.len()],
        27 => &POLL,
        28..=32 => &PRIVATE_AND_POLICY[i - 28],
        _ => &LIBRARY,
    }
}
pub fn all_qualified(qualified: &[bool; COUNT]) -> bool {
    qualified.iter().all(|&ok| ok)
}
// SHA-256 of each 64-byte stock window starting at its BL instruction.
// The first field binds a caller failure to the same role set as its import.
#[cfg(target_os="switch")]
const CALLERS:&[(usize,usize,[u8;32])]=&[
    (27,0x16bc50,[0xea,0x19,0x6c,0x1e,0xd6,0x95,0xde,0x27,0x60,0x5f,0xd6,0x1c,0x18,0x25,0xf0,0xe6,0xbf,0x2c,0xe8,0x1a,0x6f,0x60,0xfd,0xab,0x61,0xf1,0x3f,0xa3,0xc6,0x97,0xd6,0xd4]),
    (3,0x16a5f30,[0xf6,0xd9,0x84,0x45,0x48,0x5a,0xa2,0x62,0xe5,0xda,0xb3,0xec,0xd1,0xa3,0x6,0xc6,0x60,0xb0,0xed,0xe7,0x99,0x41,0x5b,0x14,0x49,0x72,0x9a,0x1b,0xd2,0x44,0x83,0x14]),
    (8,0x16c070,[0x72,0xcf,0x77,0x77,0xe8,0xdf,0x5,0xac,0x28,0xf4,0xb1,0x86,0x7a,0xb7,0x76,0xa9,0xd2,0xf7,0x76,0xb3,0xef,0x29,0x20,0x8a,0xc6,0x3a,0x8e,0x69,0x22,0x5,0x2c,0xd0]),
    (10,0x16ed44,[0x86,0xe0,0xcc,0x8c,0xc3,0xa4,0x7c,0xbb,0x1a,0x91,0x68,0xe6,0x9b,0x75,0xff,0x5a,0x44,0x60,0x15,0x90,0xe0,0x2d,0xab,0xe3,0x4b,0x74,0x2d,0x4a,0x47,0x84,0x79,0xe2]),
    (11,0x16f1b0,[0x6e,0x92,0xd5,0xbe,0xa1,0x25,0x6d,0x95,0x63,0x15,0x8c,0xef,0xa7,0xac,0xd9,0xe0,0xc2,0xfb,0xfb,0xdf,0x86,0xe3,0xe9,0xf1,0xc7,0xc,0x4,0x14,0x4d,0xc9,0xba,0x4e]),
    (15,0xb9f94,[0x25,0x9c,0xdc,0x97,0x10,0x1b,0x7e,0xe8,0x18,0x9a,0x7e,0x59,0xb0,0xb0,0x48,0xd0,0x51,0x70,0x9d,0xa5,0xd1,0xeb,0x45,0x60,0xff,0x33,0x42,0xda,0xf5,0x74,0x7,0x3a]),
    (16,0xba164,[0xc1,0x59,0x6,0xef,0x0,0x60,0xfb,0x12,0x9e,0x26,0x6,0x57,0xe4,0x43,0x29,0x7,0x57,0x38,0xf9,0xb2,0x2c,0x95,0xb3,0xcf,0x3d,0x37,0xc9,0x9d,0x1a,0x23,0xe5,0xd]),
    (25,0x16e5ec,[0x80,0x13,0x81,0x1c,0x54,0x9b,0x71,0x88,0xef,0x6d,0xc6,0xfd,0x10,0x33,0x3,0x4,0xe,0xe8,0x42,0x49,0xa4,0x8e,0x8d,0xc0,0x8b,0x39,0x43,0x54,0xca,0x9f,0xbc,0x40]),
    (22,0x16c010,[0x44,0x71,0xad,0xc4,0xf9,0x59,0xe4,0xf5,0x82,0x6,0x3,0x8a,0x65,0x44,0x8d,0xca,0x78,0x7a,0xe8,0x12,0x5a,0x46,0x56,0x3d,0x98,0x4,0x2b,0x40,0xb7,0x9c,0xa6,0xf4]),
];
#[cfg(target_os="switch")]
pub fn callers(index:usize,base:usize)->bool{
    CALLERS.iter().filter(|(i,_,_)|*i==index).all(|(_,start,expected)|{
        let mut digest=[0;32];
        unsafe {skyline::nn::crypto::GenerateSha256Hash(digest.as_mut_ptr(),32,(base+start) as *const u8,64);}
        digest==*expected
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
    fn either_transport_role_requires_every_import() {
        let mut ready = [true; COUNT];
        assert!(all_qualified(&ready));
        for i in 0..COUNT {
            ready[i] = false;
            assert!(!all_qualified(&ready));
            ready[i] = true;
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
    /// nnSdk's socket library is one for the whole process, and every call into it aborts Smash once
    /// it is closed. Smash closes it on every way out of Local Wireless, while the room worker still
    /// uses its sockets. Skyline drops that call, ozone lets it through (Jadyx, 2026-12-30: abort in
    /// `nn::socket::detail::RecvFrom` under `BoundUdp::read_unlogged`). So the call must end here.
    #[test]
    fn the_game_cannot_close_the_socket_library_under_a_room() {
        let finalize: Vec<usize> = (0..COUNT).filter(|&i| site(i).symbol == c"_ZN2nn6socket8FinalizeEv").collect();
        assert_eq!(finalize.len(), 1, "main's one import of nn::socket::Finalize is ours");
        // Main's own four stubs at that address, 13.0.5.
        let mut words = [
            0xf000c6d0, 0xf9453a11, 0x9129c210, 0xd61f0220, 0xf000c6d0, 0xf9453e11, 0x9129e210, 0xd61f0220,
            0xf000c6d0, 0xf9454211, 0x912a0210, 0xd61f0220, 0xf000c6d0, 0xf9454611, 0x912a2210, 0xd61f0220,
        ];
        let s = site(finalize[0]);
        assert!(s.guarded(&words));
        for bit in 0..512 {
            words[bit / 32] ^= 1 << (bit % 32);
            assert!(!s.guarded(&words));
            words[bit / 32] ^= 1 << (bit % 32);
        }
        // It answers success and calls nothing: no SDK, no lock, no Rust frame on the game's thread.
        let game = include_str!("runtime/game.rs");
        let table = &game[game.find("let funcs: [").unwrap()..];
        let table = &table[table.find("= [").unwrap() + 3..table.find("];").unwrap()];
        assert_eq!(table.split(',').map(str::trim).filter(|f| !f.is_empty()).nth(finalize[0]), Some("keep_library"));
        assert!(game.contains("unsafe extern \"C\" fn keep_library() { core::arch::naked_asm!(\"mov x0,xzr\", \"ret\") }"));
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
