//! OpenSmash selection owns the title image until both native storage and transport retire.
use super::preparation_mode;
use crate::relay::quickplay::{
    private_image::{
        resident::Resident,
        visit::{ImageBuffers, ReservedVisit},
        Binding,
    },
    OnlineMode,
};
use std::{
    io,
    sync::{
        atomic::{AtomicU64, AtomicU8, Ordering::*},
        Mutex,
    },
};

const IDLE: u8 = 0;
const PREPARED: u8 = 1;
const ATTACHED: u8 = 2;
const RETURNING: u8 = 3;
const RESTORED: u8 = 4;
const UNCERTAIN: u8 = 5;
const REFUSED: u8 = 6;

static PHASE: AtomicU8 = AtomicU8::new(IDLE);
static OWNER: AtomicU64 = AtomicU64::new(0);
static VIEW: Mutex<Option<Box<View>>> = Mutex::new(None);

struct View {
    binding: Binding,
    resident: Resident<'static>,
    ordinary_preferences: [u8; 10],
    ordinary_ratings: super::rating::OrdinaryRatings,
    rating_visit: u64,
}

pub(super) fn busy() -> bool {
    PHASE.load(Acquire) != IDLE
}

pub(in crate::runtime) fn returning() -> bool {
    busy()
        && super::SELECTED.load(Acquire) == 0
        && super::TEARDOWN.owner(super::Phase::Failed).is_none()
}

pub(super) fn owns_image() -> bool {
    matches!(PHASE.load(Acquire), ATTACHED | RETURNING | UNCERTAIN)
}

pub(super) fn needs_frame() -> bool {
    matches!(PHASE.load(Acquire), PREPARED | RETURNING)
}

pub(super) fn attached(key: u64) -> io::Result<bool> {
    if PHASE.load(Acquire) == REFUSED {
        return Err(io::ErrorKind::InvalidData.into());
    }
    if OWNER.load(Acquire) != key || PHASE.load(Acquire) == UNCERTAIN {
        return Err(io::ErrorKind::Interrupted.into());
    }
    Ok(PHASE.load(Acquire) == ATTACHED)
}

pub(super) fn open(key: u64, binding: Binding) -> io::Result<()> {
    let current = || {
        matches!(preparation_mode(key), OnlineMode::Internal(v) if v.admission.get() == key)
            .then_some(binding)
    };
    if busy() || current().is_none() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let resident = Resident::prepare(binding, current, super::default_image::initialize)?;
    let mut slot = VIEW
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if slot.is_some() {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    *slot = Some(Box::new(View {
        binding,
        resident,
        ordinary_preferences: [0; 10],
        ordinary_ratings: super::rating::OrdinaryRatings::new(),
        rating_visit: 0,
    }));
    OWNER.store(key, Release);
    PHASE.store(PREPARED, Release);
    Ok(())
}

/// Called only under the actual native file mutex on an idle, settled Main frame.
pub(super) fn frame(
    working: &mut [u8],
    staging: &mut [u8],
    prefs: &mut super::save_preferences::Frame,
) {
    let Ok(mut slot) = VIEW.try_lock() else {
        return;
    };
    let Some(view) = slot.as_mut() else { return };
    let key = OWNER.load(Acquire);
    let binding = Some(view.binding);
    match PHASE.load(Acquire) {
        PREPARED if matches!(preparation_mode(key), OnlineMode::Internal(v) if v.admission.get() == key) =>
        {
            // The native queue is locked and empty across both copies.
            match super::rating::claim(key, &mut view.ordinary_ratings) {
                Ok(visit) => view.rating_visit = visit,
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                Err(_) => {
                    PHASE.store(REFUSED, Release);
                    return;
                }
            }
            view.ordinary_preferences = prefs.read_live();
            let result = view
                .resident
                .attach(binding, true, working, staging)
                .and_then(|()| {
                    let private = prefs.project(working).ok_or(io::ErrorKind::InvalidData)?;
                    prefs.publish(private);
                    Ok(())
                });
            PHASE.store(if result.is_ok() { ATTACHED } else { UNCERTAIN }, Release);
        }
        RETURNING if super::NATIVE.load(Acquire) == 0 && !super::TEARDOWN.busy() => {
            if view.rating_visit != 0 {
                match super::rating::retire(view.rating_visit, &mut view.ordinary_ratings) {
                    Ok(()) => view.rating_visit = 0,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                    Err(_) => {
                        PHASE.store(UNCERTAIN, Release);
                        return;
                    }
                }
            }
            match view.resident.restore(binding, true, working, staging) {
                Ok(()) => {
                    prefs.publish(view.ordinary_preferences);
                    let _ = PHASE.compare_exchange(RETURNING, RESTORED, AcqRel, Acquire);
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                Err(_) => PHASE.store(UNCERTAIN, Release),
            }
        }
        _ => (),
    }
}

/// Old staging may still belong to a real pending job after the dashboard closes.
/// Keep the original storage binding through native result publication and unlink.
pub(super) fn current_binding(binding: Binding) -> Option<Binding> {
    (binding.owner() == OWNER.load(Acquire) && matches!(PHASE.load(Acquire), ATTACHED | RETURNING))
        .then_some(binding)
}

pub(super) fn with_writer<R>(
    buffers: ImageBuffers,
    action: impl FnOnce(&mut ReservedVisit<'_>, Binding) -> io::Result<R>,
) -> io::Result<R> {
    let mut slot = VIEW.try_lock().map_err(|_| io::ErrorKind::WouldBlock)?;
    let view = slot.as_mut().ok_or(io::ErrorKind::NotConnected)?;
    let binding = view.binding;
    let writer = view.resident.writer(current_binding(binding), buffers)?;
    action(writer, binding)
}

pub(super) fn writer_failed() {
    let _ = PHASE.fetch_update(AcqRel, Acquire, |p| {
        matches!(p, ATTACHED | RETURNING).then_some(UNCERTAIN)
    });
}

/// The editor invokes this after the old transport has stopped. A selection
/// held before its first socket has no transport to drain.
pub(super) fn retired(key: u64) {
    if key == 0 || OWNER.load(Acquire) != key {
        return;
    }
    let _view = VIEW
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    match PHASE.load(Acquire) {
        PREPARED | REFUSED => PHASE.store(RESTORED, Release),
        ATTACHED => PHASE.store(RETURNING, Release),
        _ => (),
    }
}

/// This is a one-time disk settlement by the editor after the frame restored
/// both ordinary originals. The idle worker never probes a file here.
pub(in crate::runtime) fn settle() {
    if PHASE.load(Acquire) != RESTORED {
        return;
    }
    let mut slot = VIEW
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(view) = slot.take() else { return };
    if view.resident.retire(view.binding).is_err() {
        PHASE.store(UNCERTAIN, Release);
        return;
    }
    OWNER.store(0, Release);
    PHASE.store(IDLE, Release);
}
