//! The native scene counter is shared by the UI. Its admission belongs to one provider.
use super::OnlineMode;
use crate::https::Visit;
use std::{ffi::CStr, num::NonZeroU64};

/// A neutral crash journal is the only Quickplay path inspected at startup.
pub(crate) const PENDING: &CStr = c"sd:/ultimate/smash-switch-connect/online-visit.pending";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Boot {
    Ordinary,
    Interrupted,
}

impl Boot {
    pub fn detect(exists: impl FnOnce(&CStr) -> std::io::Result<bool>) -> std::io::Result<Self> {
        Ok(if exists(PENDING)? { Self::Interrupted } else { Self::Ordinary })
    }

    #[cfg(any(target_os = "switch", test))]
    pub(crate) fn after_restart(self, recover: impl FnOnce() -> std::io::Result<()>) -> Self {
        if self == Self::Interrupted && recover().is_err() {
            Self::Interrupted
        } else {
            Self::Ordinary
        }
    }

    pub fn before_selection(self) -> OnlineMode {
        match self {
            Self::Ordinary => OnlineMode::Nintendo,
            Self::Interrupted => OnlineMode::Closed,
        }
    }
}

#[cfg(any(test, target_os = "switch"))]
impl Boot {
    // Only the residual Interrupted outcome of after_restart needs this fence.
    // Continue running the title while keeping the unresolved image off stock routes.
    pub(crate) fn fence_recovery(self, sticky: &std::sync::atomic::AtomicBool,
        prepare: impl FnOnce() -> bool) -> bool {
        if self == Self::Interrupted {
            if !prepare() { return false; }
            sticky.store(true, std::sync::atomic::Ordering::Release);
        }
        true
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

    /// The key the Online decision is taken for. A visit that owns native keeps its own
    /// key: closing the settings form starts a new form generation, and with the form's
    /// key the decision would find nothing selected. Without such a visit the open form's
    /// generation names the selection, as before. No other profile's visit is ever named.
    pub fn decision_key(self, native: u64, form_generation: u32) -> u64 {
        if Self::from_key(native) == Some(self) { native } else { self.key(form_generation) }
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

    /// True for a profile whose visit plays on the save the title has mounted. An OpenSmash
    /// visit attaches its service's private image before any transport opens and the mounted
    /// system image is refused while it is attached, so it never plays on the mounted save.
    pub const fn plays_on_mounted_save(self) -> bool {
        match self {
            Self::OpenSmash => false,
            Self::Arena => true,
        }
    }

    /// Check the selection before opening settings or constructing a JOIN. Arena requires
    /// exclusive ownership. Private-image fixtures still refuse a save marked for Arena.
    pub fn prepare_visit<T>(
        self,
        selected: OnlineMode,
        fixture_settings: bool,
        mut exists: impl FnMut(&CStr) -> std::io::Result<bool>,
        prepare: impl FnOnce() -> std::io::Result<T>,
    ) -> std::io::Result<T> {
        let OnlineMode::Internal(visit) = selected else {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        };
        let key = visit.admission.get();
        if Self::from_key(key) != Some(self) || Self::visit(key) != Some(visit) {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        let allowed = if self.plays_on_mounted_save() {
            self.owns_mounted_save(exists)?
        } else {
            !fixture_settings || !exists(Self::Arena.save_marker())?
        };
        if !allowed {
            return Err(std::io::ErrorKind::PermissionDenied.into());
        }
        prepare()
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
    fn a_visit_that_owns_native_keeps_its_key_after_the_settings_form_is_closed() {
        let profile = NativeProfile::OpenSmash;
        let owner = profile.key(7);
        // Closing the form adds one to the generation. The form's key then names no visit:
        // this is the key the Online decision used, and why the tile stopped answering.
        assert_ne!(profile.key(8), owner);
        assert_eq!(profile.decision_key(owner, 8), owner);
        assert_eq!(profile.decision_key(owner, 7), owner);
        // Without a visit that owns native, only the open form's selection is named.
        assert_eq!(profile.decision_key(0, 8), profile.key(8));
        assert_eq!(profile.decision_key(0, 0), 0);
        // Another profile's visit is never taken for this one.
        let arena = NativeProfile::Arena.key(7);
        assert_eq!(profile.decision_key(arena, 8), profile.key(8));
        assert_eq!(NativeProfile::Arena.decision_key(owner, 8), NativeProfile::Arena.key(8));
    }

    #[test]
    fn failed_cold_recovery_activates_the_fence() {
        use std::sync::atomic::{AtomicBool, Ordering::Acquire};
        let sticky = AtomicBool::new(false);
        let boot = Boot::detect(|path| { assert_eq!(path, PENDING); Ok(true) }).unwrap()
            .after_restart(|| Err(std::io::ErrorKind::InvalidData.into()));
        assert!(boot.before_selection() == OnlineMode::Closed);
        assert_eq!(crate::dashboard_layout::BannerMode::RecoveryClosed.label(), "Save recovery failed");
        assert!(!boot.fence_recovery(&sticky, || false));
        assert!(!sticky.load(Acquire));
        assert!(boot.fence_recovery(&sticky, || true));
        assert!(sticky.load(Acquire));
    }

    #[test]
    fn ordinary_and_successfully_recovered_boots_keep_the_fence_cold() {
        use std::sync::atomic::{AtomicBool, Ordering::Acquire};
        for present in [false, true] {
            let sticky = AtomicBool::new(false);
            let mut recovered = false;
            let boot = Boot::detect(|_| Ok(present)).unwrap().after_restart(|| {
                recovered = true;
                Ok(())
            });
            assert_eq!(recovered, present);
            assert!(boot.before_selection() == OnlineMode::Nintendo);
            assert!(boot.fence_recovery(&sticky, || panic!("cold boot warmed private hooks")));
            assert!(!sticky.load(Acquire));
        }
    }

    #[test]
    fn unselected_boot_checks_only_the_neutral_journal_once() {
        for (present, expected) in [(false, Boot::Ordinary), (true, Boot::Interrupted)] {
            let mut paths = Vec::new();
            let boot = Boot::detect(|path| {
                paths.push(path.to_owned());
                Ok(present)
            }).unwrap();
            assert_eq!(paths, [PENDING.to_owned()]);
            assert_eq!(boot, expected);
            for provider in [NativeProfile::OpenSmash, NativeProfile::Arena] {
                assert!(provider.open_settings::<()>(boot.before_selection(), |_| {
                    panic!("opened provider storage before selection")
                }).is_err());
            }
        }
        assert!(Boot::detect(|_| Err(std::io::ErrorKind::PermissionDenied.into())).is_err());
    }

    #[test]
    fn cold_recovery_requires_positive_evidence_and_returns_to_stock_only_on_success() {
        assert_eq!(Boot::Ordinary.after_restart(|| panic!("ordinary boot opened private storage")),
                   Boot::Ordinary);
        assert!(Boot::Interrupted.after_restart(|| Ok(())).before_selection() == OnlineMode::Nintendo);
        assert!(Boot::Interrupted.after_restart(|| Err(std::io::ErrorKind::InvalidData.into()))
                   .before_selection() == OnlineMode::Closed);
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
    fn admission_checks_selection_and_exclusive_mount_before_opening_settings() {
        let profile = NativeProfile::Arena;
        assert!(profile.plays_on_mounted_save());
        let selected = OnlineMode::Internal(NativeProfile::visit(profile.key(3)).unwrap());
        for mode in [OnlineMode::Nintendo, OnlineMode::Closed,
                     OnlineMode::Internal(NativeProfile::visit(NativeProfile::OpenSmash.key(3)).unwrap())] {
            assert!(profile.prepare_visit::<()>(
                mode, false, |_| panic!("wrong provider probed storage"), || panic!("opened provider"),
            ).is_err());
        }
        for (own, other) in [(false, false), (false, true), (true, true), (true, false)] {
            let mut prepared = false;
            let result = profile.prepare_visit(selected, false,
                |path| Ok(if path == profile.save_marker() { own } else { other }),
                || { prepared = true; Ok(()) });
            assert_eq!(result.is_ok(), own && !other);
            assert_eq!(prepared, own && !other);
        }
        assert!(profile.prepare_visit::<()>(selected, false,
            |_| Err(std::io::ErrorKind::InvalidData.into()), || panic!("opened after FS error")).is_err());
    }

    #[test]
    fn signed_opensmash_checks_its_selection_and_never_probes_the_mounted_save() {
        let fixture = crate::relay::quickplay::service::ServiceId::OpenSmash.descriptor().fixture_settings;
        let profile = NativeProfile::OpenSmash;
        assert!(!profile.plays_on_mounted_save());
        let selected = OnlineMode::Internal(NativeProfile::visit(profile.key(3)).unwrap());
        for mode in [OnlineMode::Nintendo, OnlineMode::Closed,
                     OnlineMode::Internal(NativeProfile::visit(NativeProfile::Arena.key(3)).unwrap())] {
            for is_fixture in [false, true] {
                assert!(profile.prepare_visit::<()>(
                    mode, is_fixture, |_| panic!("probed the mounted save"), || panic!("opened provider"),
                ).is_err());
            }
        }
        // Neither marker, either marker, or an unreadable save: the outcome is the provider's own.
        let mut prepared = 0;
        assert!(profile.prepare_visit(selected, fixture, |_| panic!("probed the mounted save"),
            || { prepared += 1; Ok(()) }).is_ok());
        let refused = profile.prepare_visit::<()>(selected, fixture, |_| panic!("probed the mounted save"),
            || { prepared += 1; Err(std::io::ErrorKind::NotFound.into()) });
        assert_eq!(refused.err().unwrap().kind(), std::io::ErrorKind::NotFound);
        assert_eq!(prepared, 2);
    }

    #[test]
    fn fixture_rows_refuse_an_arena_save_before_opening_settings() {
        use crate::relay::quickplay::service::ServiceId;
        let profile = NativeProfile::OpenSmash;
        let selected = OnlineMode::Internal(NativeProfile::visit(profile.key(3)).unwrap());
        for row in [ServiceId::Internal, ServiceId::File1, ServiceId::File2,
                    ServiceId::File3, ServiceId::File4] {
            let fixture = row.descriptor().fixture_settings;
            assert!(fixture);
            for arena in [false, true] {
                let mut probes = 0;
                let mut prepared = false;
                let result = profile.prepare_visit(selected, fixture, |path| {
                    assert_eq!(path, NativeProfile::Arena.save_marker());
                    probes += 1;
                    Ok(arena)
                }, || { prepared = true; Ok(()) });
                assert_eq!(probes, 1);
                assert_eq!(prepared, !arena);
                assert_eq!(result.err().map(|e| e.kind()), arena.then_some(std::io::ErrorKind::PermissionDenied));
            }
            let failed = profile.prepare_visit::<()>(selected, fixture,
                |_| Err(std::io::ErrorKind::InvalidData.into()), || panic!("opened after FS error"));
            assert_eq!(failed.unwrap_err().kind(), std::io::ErrorKind::InvalidData);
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
