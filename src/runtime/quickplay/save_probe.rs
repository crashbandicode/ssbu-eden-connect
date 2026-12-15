//! A developer command at offline Main. The editor owns all allocations and disk I/O.
use super::{
    editor, local_scene, opensmash, save_native, teardown_native, FIXTURE_BOOT, NATIVE, READY,
    SELECTED, TEARDOWN,
};
use crate::relay::quickplay::{
    private_image::{
        resident::{Preparation, Resident},
        visit::before_private_selection,
        Binding,
    },
    profile::NativeProfile,
    OnlineMode,
};
use std::{
    io,
    sync::{
        atomic::{AtomicBool, Ordering::*},
        Mutex, OnceLock,
    },
};

// No provider's real visit key can equal this reservation.
pub(super) const OFFLINE: u64 = u64::MAX;
static PENDING: AtomicBool = AtomicBool::new(false);
static HOOK: OnceLock<bool> = OnceLock::new();
static WORK: Mutex<Option<Box<Probe>>> = Mutex::new(None);

struct Probe {
    generation: u32,
    binding: Binding,
    resident: Resident<'static>,
    observed: Option<bool>,
}

fn at_offline_main(generation: u32) -> bool {
    generation != 0
        && editor::form_generation() == generation
        && FIXTURE_BOOT.load(Acquire)
        && crate::runtime::FILE_AUTOMATION.load(Acquire)
        && local_scene::main_menu()
        && teardown_native::at_main()
        && !editor::pending_transition()
        && !TEARDOWN.busy()
        && NATIVE.load(Acquire) == 0
        && READY.load(Acquire) == 0
}

pub(super) fn pending() -> bool {
    PENDING.load(Acquire)
}

pub(super) fn reserved() -> bool {
    SELECTED.load(Acquire) == OFFLINE && READY.load(Acquire) == 0 && NATIVE.load(Acquire) == 0
}

fn release() {
    let _ = SELECTED.compare_exchange(OFFLINE, 0, AcqRel, Acquire);
}

fn prepare(generation: u32) -> io::Result<Box<Probe>> {
    let profile = NativeProfile::OpenSmash;
    let visit = NativeProfile::visit(profile.key(generation)).ok_or(io::ErrorKind::InvalidInput)?;
    let mode = || {
        if SELECTED.load(Acquire) == OFFLINE && at_offline_main(generation) {
            OnlineMode::Internal(visit)
        } else {
            OnlineMode::Closed
        }
    };
    // Preparing the provider only parses the mounted fixture. No socket, lease or
    // native account is opened. The unsent relay retires here before any image is attached.
    let binding = profile.prepare_on_mounted_save(mode(), crate::runtime::entry_exists, || {
        before_private_selection()?;
        let relay = opensmash(&mode)?;
        relay.private_image_binding(mode())
    })?;
    match Resident::prepare(binding, || {
        (mode() == OnlineMode::Internal(visit)).then_some(binding)
    })? {
        Preparation::Ready(resident) => Ok(Box::new(Probe {
            generation,
            binding,
            resident,
            observed: None,
        })),
        Preparation::Missing(mut reservation) => {
            reservation.finish(binding, binding)?;
            Err(io::ErrorKind::NotFound.into())
        }
    }
}

/// Called only by the marked automation consumer. A second explicit command
/// collects the result and clears the neutral intent after the real restoration.
pub(in crate::runtime) fn command() {
    let mut work = WORK
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Some(active) = work.take() {
        // The editor and the one-shot game callback take the same lock; at this
        // point a pending request has made zero native writes and may be cancelled.
        PENDING.store(false, Release);
        let Probe {
            observed,
            resident,
            binding,
            ..
        } = *active;
        if resident.retire(binding).is_err() {
            crate::runtime::event("Offline store retirement unresolved");
            return;
        }
        release();
        crate::runtime::event(match observed {
            Some(true) => "Offline private store witnessed; original buffers restored",
            Some(false) => "Offline store restored; fixture buffers not distinguishable",
            // restriction: INTERNAL-ONLINE
            None => "Offline store probe refused",
        });
        return;
    }
    let generation = editor::form_generation();
    if !at_offline_main(generation)
        || SELECTED
            .compare_exchange(0, OFFLINE, AcqRel, Acquire)
            .is_err()
    {
        return;
    }
    if *HOOK.get_or_init(save_native::install) {
        if let Ok(probe) = prepare(generation) {
            *work = Some(probe);
            PENDING.store(true, Release);
            return;
        }
    }
    release();
    // restriction: INTERNAL-ONLINE
    crate::runtime::event("Offline store preparation refused");
}

/// The native caller owns both disjoint views and the empty file queue until return.
pub(super) fn round_trip(working: &mut [u8], staging: &mut [u8]) {
    let Ok(mut work) = WORK.try_lock() else {
        return;
    };
    if let Some(active) = work.as_mut() {
        if PENDING.swap(false, AcqRel) {
            let current = (at_offline_main(active.generation) && SELECTED.load(Acquire) == OFFLINE)
                .then_some(active.binding);
            active.observed = active
                .resident
                .round_trip(current, true, working, staging)
                .ok()
                .map(|receipt| receipt.working_changed && receipt.staging_changed);
        }
    }
}
