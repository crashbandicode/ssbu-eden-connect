//! Admission reserves a private image. Only an Online decision lends it to the title.
use super::{preparation_mode, preparing_service};
use crate::relay::quickplay::{
    private_image::{
        resident::Resident,
        visit::{ImageBuffers, ReservedVisit},
        Binding,
    },
    service::BoundService,
    OnlineMode,
};
use std::{
    io,
    sync::{
        atomic::{AtomicU64, AtomicU8, Ordering::*},
        Mutex,
    },
};

mod phase;
use phase::*;

static PHASE: AtomicU8 = AtomicU8::new(IDLE);
static OWNER: AtomicU64 = AtomicU64::new(0);
static DECISION: Decision = Decision::new();
static VIEW: Mutex<Option<Box<View>>> = Mutex::new(None);

struct View {
    binding: Binding,
    resident: Resident<'static>,
    ordinary_preferences: [u8; 10],
    ordinary_ratings: super::rating::OrdinaryRatings,
    rating_visit: u64,
}

pub(in crate::runtime) fn busy() -> bool {
    PHASE.load(Acquire) != IDLE
}

pub(in crate::runtime) fn returning() -> bool {
    busy()
        && super::SELECTED.load(Acquire) == 0
        && super::TEARDOWN.owner(super::Phase::Failed).is_none()
}

pub(in crate::runtime) fn can_resume_park() -> bool {
    returning_with_native(PHASE.load(Acquire), super::NATIVE.load(Acquire) != 0)
}

pub(super) fn owns_image() -> bool {
    owns_image_in(PHASE.load(Acquire))
}

pub(super) fn needs_frame() -> bool {
    let phase = PHASE.load(Acquire);
    needs_frame_in(phase) && (phase != PREPARED || DECISION.owner() != 0)
}

pub(super) fn prepared(bound: BoundService) -> io::Result<bool> {
    if OWNER.load(Acquire) != bound.key() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    match PHASE.load(Acquire) {
        REFUSED => Err(io::ErrorKind::InvalidData.into()),
        UNCERTAIN => Err(io::ErrorKind::Interrupted.into()),
        phase => Ok(reservation_ready(phase)),
    }
}

pub(super) fn attached(bound: BoundService) -> bool {
    OWNER.load(Acquire) == bound.key() && PHASE.load(Acquire) == ATTACHED
}

pub(super) fn request_entry(bound: BoundService) {
    if OWNER.load(Acquire) == bound.key() && PHASE.load(Acquire) == PREPARED {
        DECISION.request(bound.key(), super::super::dashboard::tick());
    }
}

pub(in crate::runtime) fn entry_pending() -> bool {
    DECISION.owner() != 0 || (super::NATIVE.load(Acquire) == 0 && owns_image())
}

pub(super) fn cancel_entry() { DECISION.cancel(); }

pub(super) fn resume_entry(live: Option<BoundService>) -> Option<bool> {
    DECISION.resume(live.map(|bound| bound.key()), PHASE.load(Acquire), super::super::dashboard::tick())
}

fn preparing(key: u64, binding: Binding) -> bool {
    binding.owner() == key
        && preparing_service(key) == Some(binding.service())
        && matches!(preparation_mode(key), OnlineMode::Internal(v) if v.admission.get() == key)
}

pub(super) fn open(key: u64, binding: Binding) -> io::Result<()> {
    let current = || preparing(key, binding).then_some(binding);
    if busy() || current().is_none() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let resident = Resident::prepare(binding, current, |image| {
        super::default_image::initialize(binding.service().service, image)
    })?;
    let phase = if resident.awaiting_seed() { SEEDING } else { PREPARED };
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
    OWNER.store(binding.service().key(), Release);
    PHASE.store(phase, Release);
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
    if OWNER.load(Acquire) != view.binding.service().key() {
        return;
    }
    let key = view.binding.owner();
    let binding = Some(view.binding);
    match PHASE.load(Acquire) {
        phase if wants_attach(phase, view.binding.service().key(), DECISION.owner()) && preparing(key, view.binding) =>
        {
            // Do not lend ratings or claim a private writer for an invalid ordinary pair.
            if !Resident::native_pair_valid(working, staging) {
                PHASE.store(REFUSED, Release);
                return;
            }
            // The native queue is locked and empty across both copies.
            match super::rating::claim(view.binding.service(), view.binding.scope(), &mut view.ordinary_ratings) {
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
        // One copy of the ordinary working image; neither working nor staging is written.
        SEEDING if preparing(key, view.binding) => {
            let taken = view.resident.take_seed(working).is_ok();
            PHASE.store(if taken { SEED_TAKEN } else { REFUSED }, Release);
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
    (binding.service().key() == OWNER.load(Acquire) && matches!(PHASE.load(Acquire), ATTACHED | RETURNING))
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
pub(super) fn retired(bound: BoundService) {
    if OWNER.load(Acquire) != bound.key() {
        return;
    }
    let _view = VIEW
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if OWNER.load(Acquire) != bound.key() {
        return;
    }
    match PHASE.load(Acquire) {
        PREPARED | SEEDING | SEED_TAKEN | REFUSED => PHASE.store(RESTORED, Release),
        ATTACHED => PHASE.store(RETURNING, Release),
        _ => (),
    }
}

/// The editor commits the first image after the frame took its copy. The file is durable and reopened
/// before the next idle frame attaches it, and no hook ever touches the file.
pub(in crate::runtime) fn seed() {
    if PHASE.load(Acquire) != SEED_TAKEN {
        return;
    }
    let mut slot = VIEW
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let Some(view) = slot.as_mut() else { return };
    if OWNER.load(Acquire) != view.binding.service().key() || PHASE.load(Acquire) != SEED_TAKEN {
        return;
    }
    let key = view.binding.owner();
    let binding = view.binding;
    let current = || preparing(key, binding).then_some(binding);
    match view.resident.commit_seed(super::default_image::new_uuid, current) {
        Ok(seeded) => {
            crate::runtime::event(if seeded {
                "Private save started from your save"
            } else {
                "Private save started from the default: ordinary save unreadable"
            });
            PHASE.store(PREPARED, Release);
        }
        Err(_) => PHASE.store(REFUSED, Release),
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
    let awaiting_seed = view.resident.awaiting_seed();
    let settled = view.resident.retire(view.binding).is_ok();
    if settlement_phase(awaiting_seed, settled) == UNCERTAIN {
        PHASE.store(UNCERTAIN, Release);
        return;
    }
    if !settled {
        crate::runtime::event("Private save setup failed before attach. Recovery pending.");
    }
    OWNER.store(0, Release);
    PHASE.store(IDLE, Release);
}
