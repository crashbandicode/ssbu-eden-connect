//! The native scene counter is shared by the UI. Its admission belongs to one provider.
use crate::https::Visit;
use std::{ffi::CStr, num::NonZeroU64};

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum NativeProfile {
    OpenSmash = 0,
    Arena = 1,
}

impl NativeProfile {
    pub fn key(self, generation: u32) -> u64 {
        if generation == 0 {
            return 0;
        }
        ((self as u64) << 32) | u64::from(generation)
    }

    pub fn from_key(key: u64) -> Option<Self> {
        if key as u32 == 0 {
            return None;
        }
        match key >> 32 {
            0 => Some(Self::OpenSmash),
            1 => Some(Self::Arena),
            _ => None,
        }
    }

    pub fn visit(key: u64) -> Option<Visit> {
        Self::from_key(key)?;
        Some(Visit {
            scene: NonZeroU64::new(u64::from(key as u32))?,
            admission: NonZeroU64::new(key)?,
        })
    }

    pub fn owns_mounted_save(
        self,
        mut exists: impl FnMut(&CStr) -> std::io::Result<bool>,
    ) -> std::io::Result<bool> {
        let other = match self {
            Self::OpenSmash => Self::Arena,
            Self::Arena => Self::OpenSmash,
        };
        Ok(exists(self.save_marker())? && !exists(other.save_marker())?)
    }

    pub fn save_marker(self) -> &'static CStr {
        match self {
            Self::OpenSmash => c"save:/ssc-internal-fixture",
            Self::Arena => c"save:/ssc-arena-fixture",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn mounted_save_requires_exactly_one_matching_owner() {
        for opensmash in [false, true] {
            for arena in [false, true] {
                let exists = |name: &CStr| Ok(if name == NativeProfile::OpenSmash.save_marker() {
                    opensmash
                } else {
                    arena
                });
                assert_eq!(NativeProfile::OpenSmash.owns_mounted_save(exists).unwrap(), opensmash && !arena);
                assert_eq!(NativeProfile::Arena.owns_mounted_save(exists).unwrap(), arena && !opensmash);
            }
        }
        assert!(NativeProfile::Arena.owns_mounted_save(|_| Err(std::io::ErrorKind::Other.into())).is_err());
    }

    #[test]
    fn providers_use_distinct_saves_and_admissions_in_the_same_scene() {
        let a = NativeProfile::OpenSmash;
        let b = NativeProfile::Arena;
        assert_ne!(a.save_marker(), b.save_marker());
        for generation in [1, u32::MAX] {
            let first = NativeProfile::visit(a.key(generation)).unwrap();
            let second = NativeProfile::visit(b.key(generation)).unwrap();
            assert_eq!(first.scene, first.admission);
            assert_eq!(first.scene, second.scene);
            assert_ne!(first.admission, second.admission);
        }
        assert!(NativeProfile::visit(b.key(0)).is_none());
        assert!(NativeProfile::visit(2u64 << 32 | 1).is_none());
    }
}
