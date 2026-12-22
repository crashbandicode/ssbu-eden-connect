use argon2::{Algorithm, Argon2, Block, Params, Version};
use blake2::{
    digest::{common::KeyInit, consts::U16, FixedOutput, Update},
    Blake2bMac,
};
use hkdf::Hkdf;
use sha2::Sha256;
use std::io;
use zeroize::{Zeroize, Zeroizing};

pub const EPOCH_SECONDS: u64 = 3_600;
/// Accept the nearest neighbouring hour for up to ten minutes at either edge.
pub const EPOCH_SKEW_SECONDS: u64 = 600;
pub const MEMORY_KIB: u32 = 4_096;
pub const PASSES: u32 = 8;
const SALT_DOMAIN: &[u8; 16] = b"EDEN-SSC-ROOM-V3";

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

/// Secret canonical eight-digit ASCII invite. Callers display it locally.
pub struct RoomCode(Zeroizing<[u8; 8]>);

impl RoomCode {
    pub fn parse(bytes: [u8; 8]) -> io::Result<Self> {
        let bytes = Zeroizing::new(bytes);
        if !bytes.iter().all(u8::is_ascii_digit) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        Ok(Self(bytes))
    }

    pub fn generate(mut fill: impl FnMut(&mut [u8]) -> io::Result<()>) -> io::Result<Self> {
        const SPACE: u32 = 100_000_000;
        const LIMIT: u32 = u32::MAX - u32::MAX % SPACE;
        for _ in 0..16 {
            let mut bytes = Zeroizing::new([0; 4]);
            fill(&mut bytes[..])?;
            let mut number = u32::from_le_bytes(*bytes);
            if number >= LIMIT {
                number.zeroize();
                continue;
            }
            number %= SPACE;
            let mut digits = Zeroizing::new([b'0'; 8]);
            for digit in digits.iter_mut().rev() {
                *digit += (number % 10) as u8;
                number /= 10;
            }
            number.zeroize();
            return Ok(Self(digits));
        }
        Err(io::Error::other("random draw limit reached"))
    }

    pub fn digits(&self) -> &[u8; 8] {
        &self.0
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
/// Allocate and derive on the existing networking worker, outside game hooks.
pub struct Workspace(Vec<Block>);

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
            .hash_password_into_with_memory(&code.digits()[..], &salt, &mut root[..], &mut self.0);
        self.0.iter_mut().for_each(Zeroize::zeroize);
        result.map_err(|_| io::ErrorKind::InvalidData)?;
        Ok(EpochSecret { epoch, root })
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        self.0.iter_mut().for_each(Zeroize::zeroize);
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
}

impl EpochSecret {
    pub fn epoch(&self) -> u64 {
        self.epoch
    }

    pub fn main_id(&self, side: Side) -> [u8; 20] {
        self.route(b"normal", side, 0)
    }

    pub fn symmetric_id(&self, side: Side) -> [u8; 20] {
        self.route(b"symmetric", side, 0)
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
    }

    pub(super) fn password_material(&self) -> Zeroizing<[u8; 64]> {
        let mut out = Zeroizing::new([0; 64]);
        self.expand(&[b"RFC9382 P256 password"], &mut out[..]);
        out
    }

    fn route(&self, label: &[u8], side: Side, index: u8) -> [u8; 20] {
        let mut id = [0; 20];
        self.expand(&[b"DHT route", label, &[side as u8, index]], &mut id);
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
    fn room_code_preserves_leading_zero_and_rng_errors() {
        let code = RoomCode::generate(|bytes| {
            bytes.copy_from_slice(&7u32.to_le_bytes());
            Ok(())
        })
        .unwrap();
        assert_eq!(code.digits()[..7], [b'0'; 7]);
        assert_eq!(code.digits()[7], b'7');
        assert!(RoomCode::generate(|_| Err(io::ErrorKind::Interrupted.into())).is_err());
        assert!(RoomCode::generate(|out| {
            out.fill(255);
            Ok(())
        })
        .is_err());
        assert!(RoomCode::parse([b'?'; 8]).is_err());
    }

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
        let second = workspace.derive(&code, 101).unwrap();
        assert_ne!(first.main_id(Side::Host), second.main_id(Side::Host));
        assert_ne!(first.main_id(Side::Host), first.main_id(Side::Guest));
        assert_ne!(first.main_id(Side::Host), first.symmetric_id(Side::Host));
        assert_ne!(first.main_id(Side::Host), first.lan_ids(Side::Host)[0]);
        assert_eq!(
            workspace.derive(&code, 100).unwrap().main_id(Side::Host),
            first.main_id(Side::Host)
        );
    }
}
