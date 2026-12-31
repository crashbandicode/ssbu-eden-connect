//! What the menu model needs from the running game, built on the editor's thread: the font's
//! glyph set for the game's language, read once, and the picker's services from
//! ssc-service-select's lock-free calls (quickplay::selection, Ruling 1319).
use super::quickplay::selection;
use crate::menu_model::{Entry, Glyphs, Status, View, MAX_ENTRIES};
use crate::relay::quickplay::service::ServiceId;
use std::sync::atomic::{AtomicU8, Ordering::Relaxed};

/// 0 not read; 1 the full set; 2 the Chinese sets.
static GLYPHS: AtomicU8 = AtomicU8::new(0);

/// The glyphs for the game's language: `nn::oe::GetDesiredLanguage` once, on this thread.
pub(super) fn glyphs() -> Glyphs {
    let set = match GLYPHS.load(Relaxed) {
        0 => {
            let code = unsafe { skyline::nn::oe::GetDesiredLanguage() }.code;
            let set = if Glyphs::for_language(&code) == Glyphs::CHINESE { 2 } else { 1 };
            GLYPHS.store(set, Relaxed);
            set
        }
        n => n,
    };
    if set == 2 { Glyphs::CHINESE } else { Glyphs::FULL }
}

/// The design's short names: "OpenSmash", "Pando", "Nintendo", a file row's own name.
pub(super) fn short_name(id: ServiceId) -> &'static str {
    match id {
        ServiceId::Nintendo => "Nintendo",
        ServiceId::OpenSmash => "OpenSmash",
        ServiceId::Pando => "Pando",
        other => { let banner = other.banner(); banner.strip_suffix(" Online").unwrap_or(banner) }
    }
}

/// File rows, the companion and the mock have no sign-in: no dot and no words (Ruling 1321).
fn status(id: ServiceId) -> Status {
    if !matches!(id, ServiceId::Nintendo | ServiceId::OpenSmash | ServiceId::Pando) { return Status::NoSignIn; }
    match selection::status(id) {
        selection::Status::SignedIn => Status::SignedIn,
        selection::Status::SignedOut => Status::SignedOut,
        selection::Status::Checking => Status::Checking,
        selection::Status::Unknown => Status::Unknown,
    }
}

/// The picker's services and the selected one into `v`.
pub(super) fn entries(v: &mut View) {
    let offered = selection::offered();
    let ids = offered.as_slice();
    let n = ids.len().min(MAX_ENTRIES);
    for (slot, id) in v.entries.iter_mut().zip(&ids[..n]) {
        *slot = Entry { name: short_name(*id), status: status(*id) };
    }
    v.entry_count = n as u8;
    // Ruling 1330 C: an unnamed private choice marks no row (`selected` reads Nintendo for it).
    let selected = selection::selected();
    v.unnamed = selected.is_none();
    v.selected = selected.and_then(|id| offered.position(id)).filter(|i| *i < n).map(|i| i as u8);
}

/// Whether `id`'s account is signed in, from service-select's status (no store read).
pub(super) fn signed_in(id: ServiceId) -> bool { selection::status(id) == selection::Status::SignedIn }

/// The selected service (the settings selector opens on it); None while an unnamed private choice
/// is held (Ruling 1330 C).
pub(super) fn selected() -> Option<ServiceId> { selection::selected() }

/// A press of A on the picker's `index`-th entry: true when the choice was taken. Lock-free: the
/// frame or input hook calls it.
pub(super) fn choose(index: usize) -> bool {
    selection::offered().as_slice().get(index).is_some_and(|id| selection::select(*id))
}

/// A pick that was not taken may be taken on a later frame (a switch or a teardown runs).
pub(super) fn pick_waits() -> bool { super::quickplay::pick_waits() }

/// A short stamp of what the picker and the services' own words show, so the editor republishes when it changes.
pub(super) fn stamp() -> u64 {
    let offered = selection::offered();
    let start = selection::selected().map_or(u64::MAX, |id| id as u64) ^ u64::from(crate::service_notice::stamp()) << 32;
    offered.as_slice().iter().fold(start, |acc, id| acc.wrapping_mul(31).wrapping_add(((*id as u64) << 4) | status(*id) as u64))
}
