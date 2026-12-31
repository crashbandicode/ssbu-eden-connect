//! Admission reserves a private image. Only an Online decision lends it to the title, and back at
//! the settled Main the title has its own again, while the visit lives on.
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
        atomic::{fence, AtomicBool, AtomicU64, AtomicU8, Ordering::*},
        Mutex,
    },
};

mod phase;
use phase::*;

static PHASE: AtomicU8 = AtomicU8::new(IDLE);
static OWNER: AtomicU64 = AtomicU64::new(0);
static DECISION: Decision = Decision::new();
static BACK: CameBack = CameBack::new();
/// A frame is giving the image back this instant.
static GIVING: AtomicBool = AtomicBool::new(false);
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

/// The title has both of its own images, but the visit still owes its ratings and transport.
pub(in crate::runtime) fn releasing() -> bool { PHASE.load(Acquire) == RELEASING }

pub(in crate::runtime) fn owns_image() -> bool {
    owns_image_in(PHASE.load(Acquire))
}

pub(in crate::runtime) fn private_online_menu() -> bool {
    let phase = PHASE.load(Acquire);
    phase == ATTACHED && private_online_menu_in(phase, OWNER.load(Acquire), super::NATIVE.load(Acquire),
                                               super::park::owner(), super::teardown_native::online_active())
}

pub(super) fn needs_frame() -> bool {
    let phase = PHASE.load(Acquire);
    needs_frame_in(phase) && (phase != PREPARED || DECISION.owner() != 0)
        || phase == SUSPENDED && DECISION.owner() != 0 || own_save_due_in(phase)
}

/// The visit is back at Main and the title still has the service's image: the own one is due.
fn own_save_due_in(phase: u8) -> bool {
    given_back_in(phase).is_some() && DECISION.owner() == 0 && BACK.is(super::NATIVE.load(Acquire))
}

/// Main takes no input for the few frames until the title has its own save back. Hooks call it.
pub(in crate::runtime) fn holds_main() -> bool {
    let phase = PHASE.load(Acquire);
    own_save_due_in(phase) || super::NATIVE.load(Acquire) == 0 && matches!(phase, ATTACHED | RETURNING)
}

/// The service's image could not be settled: the own one cannot come back before a restart.
pub(in crate::runtime) fn stuck() -> bool { PHASE.load(Acquire) == UNCERTAIN }

/// The visit enters Online now: from here no frame gives the image back.
pub(super) fn entered() { BACK.entered(); }

/// No frame is giving the image back. After `entered` the phase then stands: the frame announces
/// itself before it looks at `BACK` once more. No lock: the title's own save job may need `VIEW`.
pub(super) fn unborrowed() -> bool {
    fence(SeqCst);
    !GIVING.load(Acquire)
}

/// `visit` is in Online, left Main, or its entry ended with the title's own error.
pub(super) fn away(visit: u64) { BACK.away(visit); }

fn lent_visit() -> Option<u64> {
    Some(super::NATIVE.load(Acquire)).filter(|visit| *visit != 0 && DECISION.owner() == 0
        && given_back_in(PHASE.load(Acquire)).is_some())
}

/// A frame of Main's top. `free`: settled, nothing chosen or over it; read only when it matters.
pub(in crate::runtime) fn at_top(free: impl FnOnce() -> bool) {
    if let Some(visit) = lent_visit() { BACK.at_top(visit, free()); }
}

/// A frame of the side panel at Main.
pub(in crate::runtime) fn panel_up() {
    if let Some(visit) = lent_visit().filter(|_| super::teardown_native::at_main()) { BACK.panel_up(visit); }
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

/// The visit entered Online before and is at Main, or in an offline mode, on the title's own save.
pub(super) fn suspended(bound: BoundService) -> bool {
    OWNER.load(Acquire) == bound.key() && PHASE.load(Acquire) == SUSPENDED
}

pub(super) fn request_entry(bound: BoundService) {
    if OWNER.load(Acquire) == bound.key() && matches!(PHASE.load(Acquire), PREPARED | SUSPENDED) {
        DECISION.request(bound.key(), super::super::dashboard::tick());
    }
}

pub(in crate::runtime) fn entry_pending() -> bool {
    DECISION.owner() != 0 || holds_main()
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
                // A visit that was in Online keeps its ratings to give back: only the press ends.
                if phase == SUSPENDED { DECISION.cancel(); } else { PHASE.store(REFUSED, Release); }
                return;
            }
            // The native queue is locked and empty across both copies. The ratings stay lent from
            // the visit's first entry to its end.
            if view.rating_visit == 0 {
                match super::rating::claim(view.binding.service(), view.binding.scope(), &mut view.ordinary_ratings) {
                    Ok(visit) => view.rating_visit = visit,
                    Err(error) if error.kind() == io::ErrorKind::WouldBlock => return,
                    Err(_) => {
                        PHASE.store(REFUSED, Release);
                        return;
                    }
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
            BACK.entered();
            PHASE.store(if result.is_ok() { ATTACHED } else { UNCERTAIN }, Release);
        }
        // Back from Online: the title's own image and preferences before anything offline starts.
        phase if own_save_due_in(phase) => {
            GIVING.store(true, Release);
            fence(SeqCst);
            // Online was pressed this instant: the title keeps the service's image for it.
            if !own_save_due_in(phase) { GIVING.store(false, Release); return; }
            match view.resident.suspend(binding, true, working, staging) {
                Ok(()) => {
                    prefs.publish(view.ordinary_preferences);
                    if let Some(next) = given_back_in(phase) { PHASE.store(next, Release); }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => (),
                Err(_) => PHASE.store(UNCERTAIN, Release),
            }
            GIVING.store(false, Release);
        }
        // One copy of the ordinary working image; neither working nor staging is written.
        SEEDING if preparing(key, view.binding) => {
            let taken = view.resident.take_seed(working).is_ok();
            PHASE.store(if taken { SEED_TAKEN } else { REFUSED }, Release);
        }
        phase @ (RETURNING | RELEASING) if super::NATIVE.load(Acquire) == 0 && !super::TEARDOWN.busy() => {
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
            // The image went back when the visit came back.
            if phase == RELEASING {
                let _ = PHASE.compare_exchange(RELEASING, RESTORED, AcqRel, Acquire);
                return;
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
    if let Some(next) = retired_in(PHASE.load(Acquire)) { PHASE.store(next, Release); }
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
