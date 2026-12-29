use argon2::{Algorithm, Argon2, Block, Params, Version};
use blake2::{
    digest::{common::KeyInit, consts::U16, FixedOutput, Update},
    Blake2bMac,
};
use hkdf::Hkdf;
use sha2::{Digest, Sha256};

use super::{code::RoomCode, wire::RoomTag};
use std::io;
use zeroize::{Zeroize, Zeroizing};

pub const EPOCH_SECONDS: u64 = 3_600;
/// Accept the nearest neighbouring hour for up to ten minutes at either edge.
pub const EPOCH_SKEW_SECONDS: u64 = 600;
pub const MEMORY_KIB: u32 = 4_096;
pub const PASSES: u32 = 8;
// A numeric-only Base32 draw must never join a legacy digit room. Separate
// the root salt by code format while retaining the same UTC and purpose domains.
const SALT_DOMAIN: &[u8; 16] = b"EDEN-SSC-ROOM-B3";

/// One UTC publication epoch and the sole eligible fallback at an edge.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct EpochWindow {
    pub current: u64,
    pub adjacent: Option<u64>,
}

impl EpochWindow {
    pub fn at(unix_seconds: u64) -> Self {
        let current = unix_seconds / EPOCH_SECONDS;
        let offset = unix_seconds % EPOCH_SECONDS;
        let adjacent = if offset < EPOCH_SKEW_SECONDS {
            current.checked_sub(1)
        } else if offset >= EPOCH_SECONDS - EPOCH_SKEW_SECONDS {
            Some(current + 1)
        } else {
            None
        };
        Self { current, adjacent }
    }

    pub fn accepts(self, epoch: u64) -> bool {
        epoch == self.current || self.adjacent == Some(epoch)
    }
}

pub(crate) fn room_password(key: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut hash = Blake2bMac::<U16>::new_from_slice(key)
        .expect("32 bytes is a valid BLAKE2b key");
    hash.update(b"\x0droom password");
    let mut digest = hash.finalize_fixed();
    let mut password = Zeroizing::new([0; 32]);
    let (pairs, _) = password.as_chunks_mut::<2>();
    for (byte, pair) in digest.iter().zip(pairs) {
        pair[0] = HEX[usize::from(byte >> 4)];
        pair[1] = HEX[usize::from(byte & 0x0f)];
    }
    digest[..].zeroize();
    password
}

/// One full arena can be reused serially for current and edge derivations.
/// After initial open, move allocation and derivation to the host helper.
pub struct Workspace(Vec<Block>);

/// Keep the wipe with the only mutable borrow that can dirty the arena.
/// A returned workspace is clean even on error, so pausing or discarding
/// a late result never walks four MiB again on the socket worker.
struct WorkingBlocks<'a>(&'a mut [Block]);

impl AsMut<[Block]> for WorkingBlocks<'_> {
    fn as_mut(&mut self) -> &mut [Block] {
        self.0
    }
}

impl Drop for WorkingBlocks<'_> {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(Zeroize::zeroize);
    }
}

impl Workspace {
    #[inline(never)]
    pub fn allocate() -> io::Result<Self> {
        let mut blocks = Vec::new();
        blocks
            .try_reserve_exact(MEMORY_KIB as usize)
            .map_err(|_| io::ErrorKind::OutOfMemory)?;
        blocks.resize_with(MEMORY_KIB as usize, Block::new);
        Ok(Self(blocks))
    }

    #[inline(never)]
    pub fn derive(&mut self, code: &RoomCode, epoch: u64) -> io::Result<EpochSecret> {
        let params = Params::new(MEMORY_KIB, PASSES, 1, Some(32))
            .map_err(|_| io::ErrorKind::InvalidInput)?;
        let mut salt = [0; 24];
        salt[..16].copy_from_slice(SALT_DOMAIN);
        salt[16..].copy_from_slice(&epoch.to_be_bytes());
        let mut root = Zeroizing::new([0u8; 32]);
        let result = Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
            .hash_password_into_with_memory(
                &code.as_bytes()[..], &salt, &mut root[..], WorkingBlocks(&mut self.0),
            );
        result.map_err(|_| io::ErrorKind::InvalidData)?;
        let mut keys = EpochSecret { epoch, root, room_tag: [0; 16] };
        let mut digest = Sha256::new();
        Digest::update(&mut digest, b"EDEN-SSC-P2P-v3 room route v1");
        Digest::update(&mut digest, keys.main_id(Side::Host));
        keys.room_tag.copy_from_slice(&digest.finalize()[..16]);
        Ok(keys)
    }
}

#[derive(Clone, Copy)]
pub enum Side {
    Host,
    Guest,
}

/// The private root and a public epoch number; the root has no caller accessor.
pub struct EpochSecret {
    pub(super) epoch: u64,
    root: Zeroizing<[u8; 32]>,
    room_tag: RoomTag,
}

impl EpochSecret {
    pub(super) fn inactive() -> Self {
        Self { epoch: 0, root: Zeroizing::new([0; 32]), room_tag: [0; 16] }
    }

    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    /// A routing hint computable from the shared public discovery ID.
    pub(super) fn room_tag(&self) -> RoomTag {
        self.room_tag
    }

    // The original v3 transcript uses the legacy host-normal bytes in
    // both PAKE AAD and transport HKDF, regardless of discovery placement.
    pub(super) fn v3_authentication_id(&self) -> [u8; 20] {
        let mut id = [0; 20];
        self.expand(&[b"DHT route", b"normal", &[Side::Host as u8, 0]], &mut id);
        id
    }

    pub fn main_id(&self, side: Side) -> [u8; 20] {
        self.route(b"normal", side, 0)
    }

    pub fn symmetric_id(&self, side: Side) -> [u8; 20] {
        self.route(b"symmetric", side, 0)
    }

    pub(super) fn member_admission_id(&self) -> [u8; 20] {
        let mut id = [0; 20];
        self.expand(&[b"DHT route", b"admission member"], &mut id);
        id
    }

    pub(super) fn volunteer_readiness_seed(&self) -> [u8; 20] {
        let mut id = [0; 20];
        self.expand(&[b"DHT route", b"volunteer readiness seed"], &mut id);
        id
    }

    pub fn lan_ids(&self, side: Side) -> [[u8; 20]; 3] {
        std::array::from_fn(|index| self.route(b"LAN word", side, index as u8))
    }

    pub fn lan_masks(&self, side: Side) -> [u16; 3] {
        let role = [side as u8];
        let mut bytes = [0; 6];
        self.expand(&[b"LAN masks", &role], &mut bytes);
        std::array::from_fn(|index| u16::from_be_bytes([bytes[2 * index], bytes[2 * index + 1]]))
    }

    pub(super) fn clear(&mut self) {
        self.root.zeroize();
        self.room_tag.zeroize();
    }

    pub(super) fn password_material(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0; 64]);
        self.expand(&[b"RFC9382 P256 password"], &mut out[..]);
        out
    }

    fn route(&self, label: &[u8], side: Side, index: u8) -> [u8; 20] {
        let mut id = [0; 20];
        // Keep the selected C2 namespaces byte-for-byte.
        if label == b"LAN word" {
            self.expand(&[b"DHT trial LAN", label, &[side as u8, index]], &mut id);
        } else {
            self.expand(&[b"DHT trial shared", label], &mut id);
        }
        id
    }

    fn expand(&self, info: &[&[u8]], out: &mut [u8]) {
        let mut parts: [&[u8]; 4] = [b"EDEN-SSC-P2P-v3", &[], &[], &[]];
        parts[1..=info.len()].copy_from_slice(info);
        // Every caller uses at most 64 bytes, below HKDF's 255-block limit.
        Hkdf::<Sha256>::new(None, &self.root[..])
            .expand_multi_info(&parts, out)
            .expect("fixed HKDF output length");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hour_boundary_selects_one_adjacent_epoch() {
        assert_eq!(EpochWindow::at(3_600).adjacent, Some(0));
        assert_eq!(EpochWindow::at(4_199).adjacent, Some(0));
        assert_eq!(EpochWindow::at(4_200).adjacent, None);
        assert_eq!(EpochWindow::at(6_599).adjacent, None);
        assert_eq!(EpochWindow::at(6_600).adjacent, Some(2));
        assert!(!EpochWindow::at(6_600).accepts(0));
        assert_eq!(EpochWindow::at(0).adjacent, None);
    }

    #[test]
    fn epoch_changes_ids() {
        let code = RoomCode::parse([b'0'; 8]).unwrap();
        let mut workspace = Workspace::allocate().unwrap();
        let first = workspace.derive(&code, 100).unwrap();
        assert!(workspace.0.iter().all(|block| block.as_ref().iter().all(|&word| word == 0)));
        let second = workspace.derive(&code, 101).unwrap();
        // Even an identical numeric string uses a different room namespace.
        assert!(first.room_tag() != [
            0x56, 0x24, 0xa1, 0xd3, 0xaf, 0x07, 0xa2, 0x36,
            0x7f, 0xbc, 0x6a, 0xe2, 0x10, 0x39, 0xe5, 0x17,
        ]);
        assert!(first.room_tag() == [
            0xd8, 0x1e, 0x77, 0x5c, 0xab, 0x6a, 0x07, 0x33,
            0xb1, 0xbf, 0x0c, 0x0e, 0x98, 0xed, 0x3b, 0xac,
        ]);
        assert_ne!(first.room_tag(), second.room_tag());
        assert_ne!(first.main_id(Side::Host), second.main_id(Side::Host));
        assert_eq!(first.main_id(Side::Host), first.main_id(Side::Guest));
        assert_eq!(first.symmetric_id(Side::Host), first.symmetric_id(Side::Guest));
        assert_ne!(first.lan_ids(Side::Host), first.lan_ids(Side::Guest));
        assert_ne!(first.main_id(Side::Host), first.symmetric_id(Side::Host));
        assert_ne!(first.main_id(Side::Host), first.lan_ids(Side::Host)[0]);
        assert_eq!(
            workspace.derive(&code, 100).unwrap().main_id(Side::Host),
            first.main_id(Side::Host)
        );
    }


    #[test]
    fn base32_known_answer_is_shared_by_eden_and_ssc() {
        use crate::secure_ffi::eden_room_code_canonicalize;
        let mut workspace = Workspace::allocate().unwrap();
        for input in [b"abcd-efgh".as_slice(), b"ABCDEFGH"] {
            let rust = RoomCode::canonicalize(input).unwrap();
            let mut eden = Zeroizing::new([0; 8]);
            assert_eq!(unsafe {
                eden_room_code_canonicalize(input.as_ptr(), input.len(), &mut *eden)
            }, 0);
            assert!(rust.as_bytes() == &*eden);
            let eden = RoomCode::parse(*eden).unwrap();
            let keys = workspace.derive(&eden, 100).unwrap();
            let ssc = workspace.derive(&rust, 100).unwrap();
            assert!(keys.main_id(Side::Host) == ssc.main_id(Side::Guest));
            assert!(*keys.password_material() == *ssc.password_material());
            // Independent libargon2 and HKDF-SHA256 for the published B3 salt.
            assert!(keys.main_id(Side::Host) == [
            0xf5, 0x72, 0xf4, 0x02, 0xa8, 0xec, 0xb7, 0x9a,
            0x45, 0x85, 0x9e, 0xae, 0xce, 0x63, 0x29, 0x16,
            0xa9, 0x28, 0x84, 0xa7,
            ]);
            assert!(Sha256::digest(&keys.password_material()[..])[..] == [
            0x6b, 0xd6, 0x2e, 0xe2, 0x77, 0x57, 0xfe, 0x44,
            0x84, 0x24, 0x89, 0x0b, 0xf6, 0xee, 0xb3, 0x55,
            0x44, 0x72, 0x6d, 0x21, 0x5f, 0x6f, 0x6b, 0xce,
            0x83, 0xbf, 0xb8, 0xd7, 0x96, 0x71, 0x17, 0x34,
            ]);
        }
        let alternate = RoomCode::canonicalize(b"oOii-lLzz").unwrap();
        let canonical = RoomCode::canonicalize(b"001111ZZ").unwrap();
        let alias_keys = workspace.derive(&alternate, 100).unwrap();
        let canonical_keys = workspace.derive(&canonical, 100).unwrap();
        assert!(alias_keys.main_id(Side::Host) == canonical_keys.main_id(Side::Guest));
        assert!(*alias_keys.password_material() == *canonical_keys.password_material());
    }

    #[test]
    fn shared_discovery_is_disjoint_from_legacy_without_changing_lan_masks() {
        let mut workspace = Workspace::allocate().unwrap();
        let code = RoomCode::parse([b'0'; 8]).unwrap();
        for epoch in [100, 101] {
            let keys = workspace.derive(&code, epoch).unwrap();
            for side in [Side::Host, Side::Guest] {
                let trial = [keys.main_id(side), keys.symmetric_id(side),
                    keys.lan_ids(side)[0], keys.lan_ids(side)[1], keys.lan_ids(side)[2]];
                for (label, index) in [(b"normal".as_slice(), 0), (b"symmetric", 0),
                    (b"LAN word", 0), (b"LAN word", 1), (b"LAN word", 2)]
                {
                    let mut legacy = [0; 20];
                    keys.expand(&[b"DHT route", label, &[side as u8, index]], &mut legacy);
                    assert!(!trial.contains(&legacy));
                }
                let mut mask_bytes = [0; 6];
                keys.expand(&[b"LAN masks", &[side as u8]], &mut mask_bytes);
                let legacy_masks = std::array::from_fn(|i|
                    u16::from_be_bytes([mask_bytes[2 * i], mask_bytes[2 * i + 1]])
                );
                assert_eq!(keys.lan_masks(side), legacy_masks);
            }
        }
    }

    #[test]
    fn shared_discovery_preserves_v3_confirmation_and_transport_in_both_roles() {
        use super::super::{crypto, wire::Context};
        use pakery_core::crypto::CpaceGroup;
        use pakery_crypto::{P256Group, Spake2P256};
        use pakery_spake2::{PartyA, PartyB};
        use rand_chacha::ChaCha20Rng;
        use rand_core::SeedableRng;

        let mut workspace = Workspace::allocate().unwrap();
        let code = RoomCode::parse([b'0'; 8]).unwrap();
        let keys = workspace.derive(&code, 100).unwrap();
        let mut context = Context::fresh(keys.epoch(), [1; 16]);
        context.host = [2; 16];
        context.cookie = [3; 16];

        // Reconstruct the original 9adf114 caller independently of discovery.
        let mut legacy = [0; 20];
        keys.expand(&[b"DHT route", b"normal", &[Side::Host as u8, 0]], &mut legacy);
        let aad = context.aad(&legacy);
        let scalar = Zeroizing::new(
            P256Group::scalar_from_wide_bytes(&keys.password_material()[..]).unwrap(),
        );
        let mut entropy = |out: &mut [u8]| {
            out.fill(4);
            Ok(())
        };
        let mut rng = ChaCha20Rng::from_seed([5; 32]);
        let (offer, guest) = crypto::start_guest(&keys, context, &mut entropy).unwrap();
        let (reply, host) = PartyB::<Spake2P256>::start(
            &scalar, b"EDP3-guest", b"EDP3-host", &aad, &mut rng,
        ).unwrap();
        let first = (guest.finish(&reply).unwrap(), host.finish(&offer).unwrap());

        let (offer, guest) = PartyA::<Spake2P256>::start(
            &scalar, b"EDP3-guest", b"EDP3-host", &aad, &mut rng,
        ).unwrap();
        let (reply, host) = crypto::start_host(&keys, context, &offer, &mut entropy).unwrap();
        let second = (host, guest.finish(&reply).unwrap());
        for (current, reference) in [first, second] {
            assert!(reference.verify_peer_confirmation(&current.confirmation_mac).is_ok());
            let actual = crypto::confirm(&current, &reference.confirmation_mac, &keys, context).unwrap();
            let mut expected = Zeroizing::new([0; 32]);
            Hkdf::<Sha256>::new(None, reference.session_key.as_bytes())
                .expand_multi_info(&[b"EDP3 game transport", &aad], &mut expected[..]).unwrap();
            assert!(actual[..] == expected[..]);
        }
    }
}
