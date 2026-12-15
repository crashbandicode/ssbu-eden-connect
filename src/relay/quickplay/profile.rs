//! The native scene counter is shared by the UI. Its admission belongs to one provider.
use super::OnlineMode;
use crate::https::Visit;
use std::{ffi::CStr, num::NonZeroU64};

/// Provision this empty marker first, before writing either private provider's settings.
pub const ISOLATED_BOOT: &CStr = c"sd:/ultimate/smash-switch-connect/isolated-online";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Boot {
    Ordinary,
    Isolated,
}

impl Boot {
    pub fn detect(exists: impl FnOnce(&CStr) -> std::io::Result<bool>) -> std::io::Result<Self> {
        Ok(if exists(ISOLATED_BOOT)? {
            Self::Isolated
        } else {
            Self::Ordinary
        })
    }

    pub fn before_selection(self) -> OnlineMode {
        match self {
            Self::Ordinary => OnlineMode::Nintendo,
            Self::Isolated => OnlineMode::Closed,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
#[repr(u32)]
pub enum NativeProfile {
    OpenSmash = 0,
    Arena = 1,
}

impl NativeProfile {
    pub const fn settings(self) -> &'static CStr {
        match self {
            Self::OpenSmash => c"sd:/ultimate/smash-switch-connect/opensmash/internal-qp.json",
            Self::Arena => c"sd:/ultimate/smash-switch-connect/arena/service.json",
        }
    }

    /// Only the provider selected for this complete visit can open its store.
    pub fn open_settings<R>(
        self,
        mode: OnlineMode,
        open: impl FnOnce(&CStr) -> std::io::Result<R>,
    ) -> std::io::Result<R> {
        if let OnlineMode::Internal(visit) = mode {
            let key = visit.admission.get();
            if Self::from_key(key) == Some(self) && Self::visit(key) == Some(visit) {
                return open(self.settings());
            }
        }
        Err(std::io::ErrorKind::PermissionDenied.into())
    }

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
    fn ordinary_and_interrupted_boots_consult_only_the_neutral_marker() {
        for (files, expected) in [
            (vec![], OnlineMode::Nintendo),
            (vec![ISOLATED_BOOT], OnlineMode::Closed),
            (
                vec![ISOLATED_BOOT, NativeProfile::Arena.settings()],
                OnlineMode::Closed,
            ),
            (
                vec![ISOLATED_BOOT, NativeProfile::OpenSmash.settings()],
                OnlineMode::Closed,
            ),
        ] {
            let boot = Boot::detect(|path| {
                assert_eq!(path, ISOLATED_BOOT);
                Ok(files.contains(&path))
            })
            .unwrap();
            assert!(boot.before_selection() == expected);
            for provider in [NativeProfile::OpenSmash, NativeProfile::Arena] {
                assert!(provider
                    .open_settings::<()>(boot.before_selection(), |_| {
                        panic!("opened a provider store before selection")
                    })
                    .is_err());
            }
        }
        assert!(Boot::detect(|_| Err(std::io::ErrorKind::PermissionDenied.into())).is_err());
    }

    #[test]
    fn explicit_selection_reads_only_its_own_store_even_if_provisioning_is_incomplete() {
        for (selected, other) in [
            (NativeProfile::OpenSmash, NativeProfile::Arena),
            (NativeProfile::Arena, NativeProfile::OpenSmash),
        ] {
            let visit = NativeProfile::visit(selected.key(7)).unwrap();
            let active = OnlineMode::Internal(visit);
            assert!(other
                .open_settings::<()>(active, |_| panic!("opened the other store"))
                .is_err());
            let mut reads = Vec::new();
            for present in [false, true] {
                let result = selected.open_settings(active, |path| {
                    reads.push(path.to_owned());
                    present
                        .then_some(())
                        .ok_or(std::io::ErrorKind::NotFound.into())
                });
                assert_eq!(result.is_ok(), present);
            }
            assert_eq!(
                reads,
                [
                    selected.settings().to_owned(),
                    selected.settings().to_owned()
                ]
            );
        }
    }

    #[test]
    fn mounted_save_requires_exactly_one_matching_owner() {
        for opensmash in [false, true] {
            for arena in [false, true] {
                let exists = |name: &CStr| {
                    Ok(if name == NativeProfile::OpenSmash.save_marker() {
                        opensmash
                    } else {
                        arena
                    })
                };
                assert_eq!(
                    NativeProfile::OpenSmash.owns_mounted_save(exists).unwrap(),
                    opensmash && !arena
                );
                assert_eq!(
                    NativeProfile::Arena.owns_mounted_save(exists).unwrap(),
                    arena && !opensmash
                );
            }
        }
        assert!(NativeProfile::Arena
            .owns_mounted_save(|_| Err(std::io::ErrorKind::Other.into()))
            .is_err());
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
