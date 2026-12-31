//! The service picker's four calls (Ruling 1319) and the stored choice (Ruling 1321).
//!
//! `offered`, `selected`, `status` and `select` are safe on the UI thread: they read or write
//! atomics only (no file, no lookup, no lock, no allocation). The file is read once by
//! `quickplay::install` on the plugin thread and written by SSC's worker after a change.
use super::ServiceId;
use crate::relay::quickplay::service::{selection as rules, EnabledServices};
use std::io::{Read, Write};

pub(in crate::runtime) use rules::{Offered, Status};

pub(super) static SELECTION: rules::Selection = rules::Selection::new();

/// 1. The rows the console offers, in display order (OpenSmash, Pando, file rows, companion,
///    mock, Nintendo last).
#[allow(dead_code)] // The picker (lane ssc-menu-v2) calls it.
pub(in crate::runtime) fn offered() -> Offered { SELECTION.offered() }

/// 2. The SELECTED service (what Online should use), not the one in charge. `None` while a stored
///    private choice that is no row this start is held (Ruling 1330 C): no row is checked in the
///    picker, Nintendo is closed, and Online shows "Private Online unavailable". Any pick ends it.
pub(in crate::runtime) fn selected() -> Option<ServiceId> {
    if SELECTION.unnamed() { None } else { Some(SELECTION.selected()) }
}

/// 3. A row's sign-in status for the picker.
#[allow(dead_code)] // The picker (lane ssc-menu-v2) calls it.
pub(in crate::runtime) fn status(id: ServiceId) -> Status { SELECTION.status(id) }

/// 4. The picker's A: true when the choice was taken (and its switch posted where one is needed).
#[allow(dead_code)] // The picker (lane ssc-menu-v2) calls it.
pub(in crate::runtime) fn select(id: ServiceId) -> bool { super::switch::select(id) }

pub(super) fn nintendo_selected() -> bool { SELECTION.nintendo_selected() }

/// The chosen service is not in charge: the route names another row, or the chosen private
/// route holds no admitted visit.
pub(super) fn needs_take_up() -> bool {
    // An unnamed private choice has no row to take up: it waits for the player's pick.
    if SELECTION.unnamed() { return false; }
    let chosen = SELECTION.selected();
    match super::destination() {
        Some(route) if route == chosen => chosen != ServiceId::Nintendo && !super::native_ready(),
        _ => true,
    }
}

/// `install`, plugin thread, before the game's own code: the stored choice and Nintendo's status.
/// A missing or damaged file: Nintendo. A row the list does not offer now: that row (its switch
/// holds it). `true` beside it: the file names a private choice that is no row this start, or
/// could not be read; it is kept and, with the fence, held unnamed (Ruling 1330 C).
pub(super) fn read_stored() -> (ServiceId, bool) {
    let enabled = EnabledServices::load(super::switch::SERVICE_LIST.as_ref());
    SELECTION.publish_offered(enabled);
    let (stored, kept) = match read_file() {
        File::Missing => (rules::Stored::NONE, false),
        // A file that is there but could not be read is not a damaged one: Nintendo for this
        // start, and nothing is written over it.
        File::Unreadable => (rules::Stored::NONE, true),
        File::Read(bytes) => rules::parse_kept(&bytes, enabled, rules::by_token),
    };
    if kept { SELECTION.keep_file(); }
    SELECTION.restore_nintendo(stored.nintendo);
    (stored.service, kept)
}

/// `install`, after the fence is up: a stored private choice that is no row this start (R1330 C).
pub(super) fn hold_unnamed() { SELECTION.hold_unnamed(); }

/// `install`: the stored private choice is not taken at this start (the hooks are not ready,
/// Ruling 1321-3). The file stays as it is until the player chooses in the picker.
pub(super) fn keep_file() { SELECTION.keep_file(); }

/// `install`, after the fence is up: the stored private choice, taken up at the first Main.
pub(super) fn adopt(stored: ServiceId) { SELECTION.adopt(stored); }

/// Nintendo's status from the existing hooks, while Nintendo is in charge. Atomic stores only.
pub(super) fn nintendo_seen(signed_in: bool) {
    SELECTION.set_status(ServiceId::Nintendo, if signed_in { Status::SignedIn } else { Status::SignedOut });
}

/// The stock login step's result on Nintendo's own route (`account::hooks::login_account`).
pub(super) fn stock_login(result: u32) {
    if let Some(status) = rules::after_stock_login(result) { SELECTION.set_status(ServiceId::Nintendo, status); }
}

/// The editor pass of an account with a sign-in (OpenSmash, Pando). Plugin threads only.
pub(in crate::runtime) fn account_pass(id: ServiceId, running: bool, has_session: impl FnOnce() -> bool) {
    // The text that said there is no account ends here, not with the next highlight of Online.
    if SELECTION.account_pass(id, running, has_session) { super::switch::settle(); }
}

/// The chosen private service is not in charge, nothing runs and nothing was refused: it waits for
/// Online to be highlighted. UI pass; atomics and try_lock.
pub(super) fn waits() -> bool {
    !SELECTION.nintendo_selected() && needs_take_up() && super::switch::banner().is_none()
        && rules::waits(SELECTION.take_up_wanted(), super::destination() == Some(ServiceId::Nintendo), super::switch::cause().is_some())
}

/// After a sign-out on the account page. Plugin threads only.
pub(in crate::runtime) fn signed_out(id: ServiceId) { SELECTION.set_status(id, Status::SignedOut); }

/// SSC worker only: after a change, write the file (staged, synced, renamed) and give the
/// events.log line, by class only: no token, name or account data.
#[inline(never)]
pub(super) fn worker_turn() -> Option<&'static str> {
    if !SELECTION.take_dirty() { return None; }
    // One read of the choice. An unnamed private choice (a pick was just put back, Ruling 1330 C)
    // has no token: nothing is written, so its file never comes to read `nintendo`.
    let chosen = SELECTION.named()?;
    let text = rules::render(chosen.token(), SELECTION.status(ServiceId::Nintendo));
    // A failed write is not retried by itself (no repeated lines): the next change writes again.
    if write(text.as_bytes()).is_err() { return Some("service choice not saved"); }
    Some(if chosen == ServiceId::Nintendo { "service choice saved nintendo" } else { "service choice saved private" })
}

/// The previous file while a write replaces it; read when the live one is missing.
const PREVIOUS: &str = "selected-service.prev";
const STAGED: &str = "selected-service.tmp";

/// As the account stores write: staged (exclusive-created and sized first, as the Switch SD
/// needs), synced, the old file moved aside, renamed, then the old one removed.
fn write(bytes: &[u8]) -> std::io::Result<()> {
    use crate::https::store::{remove, reserve, sync_directory};
    let live = std::path::Path::new(rules::FILE);
    let root = live.parent().ok_or(std::io::ErrorKind::NotFound)?;
    std::fs::create_dir_all(root)?;
    let (staged, previous) = (root.join(STAGED), root.join(PREVIOUS));
    remove(&staged)?;
    let mut file = reserve(&staged, bytes.len())?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    if live.try_exists()? {
        remove(&previous)?;
        std::fs::rename(live, &previous)?;
        sync_directory(root)?;
    }
    std::fs::rename(&staged, live)?;
    sync_directory(root)?;
    remove(&previous)?;
    sync_directory(root)
}

/// What `read_file` found.
enum File {
    /// Neither the live file nor a previous one exists.
    Missing,
    /// A file exists (or that could not be asked) and its bytes could not be read.
    Unreadable,
    Read(Vec<u8>),
}

/// The live file, else the previous one a write had moved aside.
fn read_file() -> File {
    let live = std::path::Path::new(rules::FILE);
    let Some(root) = live.parent() else { return File::Missing };
    let previous = root.join(PREVIOUS);
    // The Switch reports a missing read-only open as `Other`: absence is asked first.
    let path = match (live.try_exists(), previous.try_exists()) {
        (Ok(true), _) => live.to_path_buf(),
        (Ok(false), Ok(true)) => previous,
        (Ok(false), Ok(false)) => return File::Missing,
        _ => return File::Unreadable,
    };
    let mut bytes = Vec::new();
    let read = std::fs::File::open(path).and_then(|file| file.take(rules::MAX_FILE_BYTES as u64 + 1).read_to_end(&mut bytes));
    if read.is_ok() { File::Read(bytes) } else { File::Unreadable }
}
