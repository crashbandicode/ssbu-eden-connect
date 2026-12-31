//! The player's choice of Online service (Rulings 1319 and 1321).
//!
//! SELECTED is what the player chose in the picker; it is kept on the card. IN CHARGE is the
//! route (`runtime::quickplay::destination`) and its admitted visit. The two differ while a
//! switch runs, before the start-up take-up and after a private service could not open: the
//! choice then stays, Online is turned away with the existing text, and Nintendo's row stays
//! closed. Nintendo's row may be Stock only while Nintendo is SELECTED.
//!
//! Everything a game hook or the UI pass reads here is an atomic: no lock, no allocation.
use super::{EnabledServices, ServiceId, SERVICES};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU8, Ordering::{AcqRel, Acquire, Release}};

/// Beside `online-services.txt`. Two lines: `service=<token>` and, once seen, `nintendo=in|out`.
pub(crate) const FILE: &str = "sd:/ultimate/smash-switch-connect/selected-service.txt";
/// A longer file is damaged: the longest valid one is `service=` + a 24-byte token + `nintendo=out`.
pub(crate) const MAX_FILE_BYTES: usize = 64;

/// A row's sign-in, as the picker shows it. Nintendo's is the last result SSC saw while it was in
/// charge; the rows without a sign-in (file rows, companion, mock) are always `Unknown`.
#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Status {
    Unknown = 0,
    Checking = 1,
    SignedIn = 2,
    SignedOut = 3,
}

impl Status {
    fn from_code(code: u8) -> Self {
        match code {
            1 => Self::Checking,
            2 => Self::SignedIn,
            3 => Self::SignedOut,
            _ => Self::Unknown,
        }
    }
}

/// The picker's order: OpenSmash, Pando, the file rows in file order, the companion and the mock,
/// Nintendo last. Only rows the list enables are offered.
pub(crate) const DISPLAY: [ServiceId; SERVICES.len()] = [
    ServiceId::OpenSmash, ServiceId::Pando, ServiceId::File1, ServiceId::File2, ServiceId::File3,
    ServiceId::File4, ServiceId::EdenNso, ServiceId::Internal, ServiceId::Nintendo,
];

/// The rows the console offers, in display order.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Offered {
    rows: [ServiceId; SERVICES.len()],
    len: u8,
}

impl Offered {
    pub(crate) fn of(enabled: EnabledServices) -> Self {
        let mut offered = Self { rows: [ServiceId::Nintendo; SERVICES.len()], len: 0 };
        for id in DISPLAY.into_iter().filter(|id| *id == ServiceId::Nintendo || enabled.includes(*id)) {
            offered.rows[usize::from(offered.len)] = id;
            offered.len += 1;
        }
        offered
    }

    pub(crate) fn as_slice(&self) -> &[ServiceId] { &self.rows[..usize::from(self.len)] }

    /// Row of `id` in the list, for the cursor default.
    pub(crate) fn position(&self, id: ServiceId) -> Option<usize> { self.as_slice().iter().position(|row| *row == id) }

    pub(crate) fn contains(&self, id: ServiceId) -> bool { self.position(id).is_some() }
}

/// What the file holds once read. A missing or damaged file, or a service the console no
/// longer offers, is Nintendo, as before the picker.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Stored {
    pub(crate) service: ServiceId,
    pub(crate) nintendo: Status,
}

impl Stored {
    pub(crate) const NONE: Self = Self { service: ServiceId::Nintendo, nintendo: Status::Unknown };
}

/// The file's text. `by_token` names a row by its stable token (built-in or file row).
#[cfg(test)]
pub(crate) fn parse(bytes: &[u8], enabled: EnabledServices, by_token: impl Fn(&str) -> Option<ServiceId>) -> Stored {
    parse_kept(bytes, enabled, by_token).0
}

/// `parse`, and whether the file names a private service that is no row this start (a file row
/// the boot table does not hold, e.g. a list that could not be read at boot). Such a file is the
/// player's choice: it is left as it is until the player chooses again (`Selection::keep_file`),
/// and the runtime holds it as an unnamed private choice when it can fence (Ruling 1330 C). A
/// row the list does not offer now is returned as the choice itself; it stays selected and its
/// switch holds it. A damaged file is not kept.
pub(crate) fn parse_kept(bytes: &[u8], enabled: EnabledServices, by_token: impl Fn(&str) -> Option<ServiceId>) -> (Stored, bool) {
    const DAMAGED: (Stored, bool) = (Stored::NONE, false);
    if bytes.len() > MAX_FILE_BYTES { return DAMAGED; }
    let Ok(text) = std::str::from_utf8(bytes) else { return DAMAGED };
    let (mut service, mut nintendo) = (None, None);
    for line in text.split_terminator('\n') {
        let line = line.strip_suffix('\r').unwrap_or(line);
        match line.split_once('=') {
            Some(("service", token)) if service.is_none() => service = Some(token),
            Some(("nintendo", "in")) if nintendo.is_none() => nintendo = Some(Status::SignedIn),
            Some(("nintendo", "out")) if nintendo.is_none() => nintendo = Some(Status::SignedOut),
            _ => return DAMAGED,
        }
    }
    let Some(token) = service else { return DAMAGED };
    // Ruling 1330 C: a row the list does not offer now stays the choice (its switch holds it).
    let _ = enabled;
    let named = by_token(token);
    let stored = Stored { service: named.unwrap_or(ServiceId::Nintendo), nintendo: nintendo.unwrap_or(Status::Unknown) };
    (stored, named.is_none() && !token.is_empty())
}

/// The file's text for a choice. Nintendo's status is kept as in/out only; unknown is left out.
pub(crate) fn render(token: &str, nintendo: Status) -> String {
    match nintendo {
        Status::SignedIn => format!("service={token}\nnintendo=in\n"),
        Status::SignedOut => format!("service={token}\nnintendo=out\n"),
        Status::Unknown | Status::Checking => format!("service={token}\n"),
    }
}

/// A built-in row by its compiled token, else the file row the boot table holds under it.
pub(crate) fn by_token(token: &str) -> Option<ServiceId> {
    by_token_in(token, ServiceId::from_journal_token)
}

fn by_token_in(token: &str, file_row: impl Fn(&str) -> Option<ServiceId>) -> Option<ServiceId> {
    if token.is_empty() { return None; }
    SERVICES[..super::BUILT_IN_ROWS].iter().find(|row| row.token == token).map(|row| row.id)
        .or_else(|| file_row(token))
}

/// Nintendo's status after the native login step `stock_login` returned `result` on Nintendo's
/// own route (13.0.5, 0x370ff20): 2 = the account helpers failed, 3 = the user has no network
/// service account (0x370ffb8). 0 only means the job moved on to its next step: no change.
pub(crate) fn after_stock_login(result: u32) -> Option<Status> {
    matches!(result, 2 | 3).then_some(Status::SignedOut)
}

/// The chosen private service is not in charge, no switch runs and none was refused: whether it
/// only waits for its take-up. `asked`: a take-up was asked for. `on_nintendo`: the route stands on
/// Nintendo's closed row. `cause`: why it is not in charge is known and shown.
pub(crate) fn waits(asked: bool, on_nintendo: bool, cause: bool) -> bool {
    !cause && (asked || on_nintendo)
}

/// What the Online tile says while the chosen service `waits`: nothing runs then.
#[cfg(any(test, target_os = "switch"))]
pub(crate) fn waiting_banner(id: ServiceId, status: Status) -> crate::dashboard_layout::BannerMode {
    use crate::{dashboard_layout::BannerMode, relay::quickplay::service::switching::Cause};
    match (id, status) {
        (ServiceId::OpenSmash, Status::SignedOut) => Cause::NoAccount.banner(None),
        (ServiceId::Pando, Status::SignedOut) => Cause::PandoNoAccount.banner(None),
        _ => BannerMode::Private(id.banner()),
    }
}

/// The choice, the offered rows and the statuses. One static instance in the runtime.
pub(crate) struct Selection {
    choice: AtomicU8,
    /// The enabled mask last read from the list; 0 before the first read (Nintendo's bit is
    /// always set in a real mask).
    offered: AtomicU16,
    status: [AtomicU8; SERVICES.len()],
    /// The choice or Nintendo's status changed: the worker writes the file.
    dirty: AtomicBool,
    /// A switch toward the choice is due (start, a parked re-arm, a sign-in).
    take_up: AtomicBool,
    /// The file holds a choice this start did not take (the hooks were not ready, R1321-3; the
    /// row is not offered; the file could not be read): nothing is written over it until the
    /// player chooses.
    kept: AtomicBool,
    /// The choice that `choose` replaced was the unnamed private one: `restore` puts that back.
    unnamed_before: AtomicBool,
}

/// The choice byte of a stored private choice that names no row this start (Ruling 1330 C).
const UNNAMED: u8 = u8::MAX;

impl Selection {
    pub(crate) const fn new() -> Self {
        const U: u8 = Status::Unknown as u8;
        const C: u8 = Status::Checking as u8;
        // OpenSmash (row 3) and Pando (row 4) read their own stores on the worker's first pass.
        const _: () = assert!(ServiceId::OpenSmash as usize == 3 && ServiceId::Pando as usize == 4);
        let status = [AtomicU8::new(U), AtomicU8::new(U), AtomicU8::new(U), AtomicU8::new(C), AtomicU8::new(C),
                      AtomicU8::new(U), AtomicU8::new(U), AtomicU8::new(U), AtomicU8::new(U)];
        Self { choice: AtomicU8::new(ServiceId::Nintendo as u8), offered: AtomicU16::new(0), status,
               dirty: AtomicBool::new(false), take_up: AtomicBool::new(false), kept: AtomicBool::new(false),
               unnamed_before: AtomicBool::new(false) }
    }

    /// The file's choice was not taken at this start: it stays untouched (Ruling 1321-3) until
    /// the player chooses in the picker. Nintendo's status alone never writes over it.
    pub(crate) fn keep_file(&self) { self.kept.store(true, Release); }

    pub(crate) fn selected(&self) -> ServiceId {
        SERVICES.get(usize::from(self.choice.load(Acquire))).map_or(ServiceId::Nintendo, |row| row.id)
    }

    /// Nintendo itself is chosen: never while an unnamed private choice is held.
    pub(crate) fn nintendo_selected(&self) -> bool { self.choice.load(Acquire) == ServiceId::Nintendo as u8 }

    /// `install` with the fence up: the file names a private service that is no row this start, or
    /// could not be read. It stays a private choice: Nintendo's row stays closed, the file is kept,
    /// and nothing is opened until the player chooses (Ruling 1330 C). `selected` reads Nintendo
    /// for it; `unnamed` tells the two apart.
    pub(crate) fn hold_unnamed(&self) {
        self.choice.store(UNNAMED, Release);
        self.kept.store(true, Release);
    }

    /// An unnamed private choice is held (`hold_unnamed`).
    pub(crate) fn unnamed(&self) -> bool { self.choice.load(Acquire) == UNNAMED }

    /// The stored choice, taken up at start. Not written back: it came from the file.
    pub(crate) fn adopt(&self, stored: ServiceId) {
        self.choice.store(stored as u8, Release);
        if stored != ServiceId::Nintendo { self.take_up.store(true, Release); }
    }

    /// The player's choice. Only an offered row; returns the previous choice.
    pub(crate) fn choose(&self, id: ServiceId) -> Option<ServiceId> {
        if !self.offered().contains(id) { return None; }
        let previous = self.selected();
        let before = self.choice.swap(id as u8, AcqRel);
        self.unnamed_before.store(before == UNNAMED, Release);
        // A kept file gives way to the player's own choice, also when that is the row already
        // in effect (Nintendo, on a start that did not take the file's choice).
        let kept = self.kept.swap(false, AcqRel);
        if previous != id || kept { self.dirty.store(true, Release); }
        Some(previous)
    }

    /// Put back a choice whose switch could not be started.
    /// A later choice is never overwritten. The worker may already have written the choice
    /// that is taken back here, so the file is written once more.
    /// An unnamed private choice comes back as itself, its file kept again: never as Nintendo.
    pub(crate) fn restore(&self, previous: ServiceId, chosen: ServiceId) {
        let unnamed = self.unnamed_before.load(Acquire);
        let back = if unnamed { UNNAMED } else { previous as u8 };
        // The file is kept before the unnamed choice is back: the worker never finds it both
        // unnamed and writable (it would write Nintendo's token for it).
        if unnamed { self.kept.store(true, Release); }
        if self.choice.compare_exchange(chosen as u8, back, AcqRel, Acquire).is_ok() {
            if !unnamed { self.dirty.store(true, Release); }
        } else if unnamed {
            // A later choice stands: its file is written as usual.
            self.kept.store(false, Release);
        }
    }

    /// The choice as the file names it, in one read: None while an unnamed private choice is
    /// held. The worker writes only this, never `selected()`'s Nintendo for an unnamed choice.
    pub(crate) fn named(&self) -> Option<ServiceId> {
        match self.choice.load(Acquire) {
            UNNAMED => None,
            row => Some(SERVICES.get(usize::from(row)).map_or(ServiceId::Nintendo, |entry| entry.id)),
        }
    }

    /// The row a switch goes to: `Ok` with the choice while the list offers it. A choice the
    /// list does not offer now (the row was taken out, or the list could not be read this time,
    /// which reads as the built-in rows only) is `Err` with that choice: it stays chosen and the
    /// switch does not open it. The choice never becomes Nintendo by itself (Ruling 1319): only
    /// the player's pick moves it.
    pub(crate) fn target(&self, enabled: EnabledServices) -> Result<ServiceId, ServiceId> {
        self.publish_offered(enabled);
        let choice = self.selected();
        // An unnamed private choice is no row: held, never opened (and never Nintendo's row).
        if self.unnamed() { return Err(choice); }
        if self.offered().contains(choice) { Ok(choice) } else { Err(choice) }
    }

    pub(crate) fn publish_offered(&self, enabled: EnabledServices) { self.offered.store(enabled.mask(), Release); }

    pub(crate) fn offered(&self) -> Offered {
        match self.offered.load(Acquire) {
            0 => Offered::of(EnabledServices::default()),
            mask => Offered::of(EnabledServices::from_mask(mask)),
        }
    }

    pub(crate) fn status(&self, id: ServiceId) -> Status { Status::from_code(self.status[id as usize].load(Acquire)) }

    /// Only Nintendo, OpenSmash and Pando have a status; Nintendo's change is written to the file.
    pub(crate) fn set_status(&self, id: ServiceId, status: Status) {
        if !matches!(id, ServiceId::Nintendo | ServiceId::OpenSmash | ServiceId::Pando) { return; }
        let old = self.status[id as usize].swap(status as u8, AcqRel);
        if id == ServiceId::Nintendo && old != status as u8 { self.dirty.store(true, Release); }
    }

    /// Nintendo's status as read from the file at start; not written back.
    pub(crate) fn restore_nintendo(&self, status: Status) {
        self.status[ServiceId::Nintendo as usize].store(status as u8, Release);
    }

    /// True once per change: the worker writes the file now. Never while the file is kept.
    pub(crate) fn take_dirty(&self) -> bool { !self.kept.load(Acquire) && self.dirty.swap(false, AcqRel) }

    pub(crate) fn request_take_up(&self) { self.take_up.store(true, Release); }

    /// True once per request: the caller posts the switch now, or requests again.
    pub(crate) fn take_up_due(&self) -> bool { self.take_up.swap(false, AcqRel) }

    /// A take-up is asked for and not yet begun. Only reads.
    pub(crate) fn take_up_wanted(&self) -> bool { self.take_up.load(Acquire) }

    /// The editor pass of an account with a sign-in: `running` while its sign-in job runs. The
    /// first pass and the pass after a job read the store once (`has_session`). True when the chosen
    /// service has a sign-in now: an earlier "no account" is over.
    pub(crate) fn account_pass(&self, id: ServiceId, running: bool, has_session: impl FnOnce() -> bool) -> bool {
        if running {
            self.set_status(id, Status::Checking);
        } else if self.status(id) == Status::Checking {
            let signed_in = has_session();
            self.set_status(id, if signed_in { Status::SignedIn } else { Status::SignedOut });
            // A sign-in of the chosen service takes it up again.
            if signed_in && self.selected() == id { self.request_take_up(); return true; }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{dashboard_layout::BannerMode, relay::quickplay::service::switching::{Cause, Deadline, Request}};
    use ServiceId::*;

    fn enabled(text: &str) -> EnabledServices { EnabledServices::read(text.as_bytes()) }

    fn built_in(token: &str) -> Option<ServiceId> { by_token_in(token, |_| None) }

    fn file_rows(token: &str) -> Option<ServiceId> {
        by_token_in(token, |t| match t { "aa" => Some(File1), "bb" => Some(File2), _ => None })
    }

    #[test]
    fn the_offered_list_is_opensmash_pando_file_rows_companion_mock_then_nintendo() {
        assert_eq!(Offered::of(EnabledServices::default()).as_slice(), [OpenSmash, Pando, Nintendo]);
        assert_eq!(Offered::of(enabled("eden-nso\nopensmash-mock")).as_slice(),
                   [OpenSmash, Pando, EdenNso, Internal, Nintendo]);
        let mask = EnabledServices::default().mask() | 1 << File1 as u8 | 1 << File3 as u8;
        assert_eq!(Offered::of(EnabledServices::from_mask(mask)).as_slice(), [OpenSmash, Pando, File1, File3, Nintendo]);
        let offered = Offered::of(EnabledServices::default());
        assert_eq!(offered.position(Nintendo), Some(2));
        assert_eq!(offered.position(EdenNso), None);
        for entry in &SERVICES { assert_eq!(DISPLAY.iter().filter(|id| **id == entry.id).count(), 1, "{:?}", entry.id); }
    }

    #[test]
    fn the_stored_choice_is_read_back_by_its_token() {
        let set = enabled("eden-nso");
        for (id, token) in [(OpenSmash, "opensmash-official"), (Pando, "pando"), (Nintendo, "nintendo"), (EdenNso, "eden-nso")] {
            let text = render(token, Status::Unknown);
            assert_eq!(parse(text.as_bytes(), set, built_in), Stored { service: id, nintendo: Status::Unknown }, "{text}");
            assert_eq!(id.token(), token);
        }
        // Nintendo's status rides along as in/out only.
        assert_eq!(parse(render("pando", Status::SignedIn).as_bytes(), set, built_in),
                   Stored { service: Pando, nintendo: Status::SignedIn });
        assert_eq!(parse(render("pando", Status::SignedOut).as_bytes(), set, built_in).nintendo, Status::SignedOut);
        assert_eq!(render("pando", Status::Checking), "service=pando\n");
        assert_eq!(parse(b"service=pando\r\nnintendo=in\r\n", set, built_in), Stored { service: Pando, nintendo: Status::SignedIn });
        // The longest valid file fits the limit.
        let longest = render(&"a".repeat(super::super::MAX_TOKEN_BYTES), Status::SignedOut);
        assert!(longest.len() <= MAX_FILE_BYTES, "{}", longest.len());
        assert!(FILE.starts_with("sd:/ultimate/smash-switch-connect/") && FILE.ends_with("/selected-service.txt"));
        // The global lookup knows the built-in tokens without a boot table.
        assert_eq!(by_token("pando"), Some(Pando));
        assert_eq!(by_token(""), None);
    }

    #[test]
    fn a_missing_or_damaged_file_is_nintendo() {
        let set = EnabledServices::default();
        for bad in [&b""[..], b"pando", b"service=", b"service=unknown", b"service=pando\nservice=pando",
                    b"service=pando\nnintendo=maybe", b"service=pando\nnintendo=in\nnintendo=in",
                    b"service=pando\nextra=1", b"\xffservice=pando", b"nintendo=in", b"service =pando",
                    &[b'x'; MAX_FILE_BYTES + 1]] {
            assert_eq!(parse(bad, set, built_in), Stored::NONE, "{bad:?}");
        }
        // Over the limit, even when it starts right.
        let long = format!("service=pando\n{}", "\n".repeat(MAX_FILE_BYTES));
        assert_eq!(parse(long.as_bytes(), set, built_in), Stored::NONE);
    }

    /// Was `a_removed_file_row_or_a_row_the_list_no_longer_enables_is_nintendo`. Ruling 1330 C: at
    /// start, a stored row the list does not offer stays the choice (its switch holds it with
    /// "Private Online unavailable"); a token that names no row this start is kept, and the runtime
    /// holds it as an unnamed private choice. Neither reads Nintendo.
    #[test]
    fn a_stored_row_the_list_does_not_offer_stays_the_choice() {
        let both = EnabledServices::from_mask(EnabledServices::default().mask() | 1 << File1 as u8 | 1 << File2 as u8);
        assert_eq!(parse(b"service=bb", both, file_rows).service, File2);
        // The row is gone from the boot table (the token names no row): kept, not taken.
        assert_eq!(parse_kept(b"service=cc", both, file_rows), (Stored::NONE, true));
        // The row is defined but the list no longer enables it: still the choice, status kept.
        let first = EnabledServices::from_mask(EnabledServices::default().mask() | 1 << File1 as u8);
        assert_eq!(parse_kept(b"service=bb\nnintendo=out", first, file_rows),
                   (Stored { service: File2, nintendo: Status::SignedOut }, false));
        // A development row the list does not name: still the choice.
        assert_eq!(parse(b"service=opensmash-mock", EnabledServices::default(), built_in).service, Internal);
        assert_eq!(parse(b"service=opensmash-mock", enabled("opensmash-mock"), built_in).service, Internal);
    }

    /// Ruling 1330 C: an unnamed private choice held at start is private (Nintendo's row stays
    /// closed), is never opened, keeps its file, and comes back as itself when a pick is put back.
    #[test]
    fn an_unnamed_stored_choice_is_held_private_and_never_becomes_nintendo() {
        let selection = Selection::new();
        selection.publish_offered(EnabledServices::default());
        selection.hold_unnamed();
        assert!(selection.unnamed() && !selection.nintendo_selected());
        assert_eq!(selection.target(EnabledServices::default()), Err(Nintendo), "held, not opened");
        assert!(!selection.nintendo_selected());
        // Nintendo's status does not write over the file.
        selection.set_status(Nintendo, Status::SignedIn);
        assert!(!selection.take_dirty());
        // A pick whose switch could not be posted is put back: the unnamed choice again.
        let previous = selection.choose(Pando).unwrap();
        assert!(!selection.unnamed() && selection.take_dirty());
        selection.restore(previous, Pando);
        assert!(selection.unnamed() && !selection.nintendo_selected() && !selection.take_dirty());
        // The player's own pick of Nintendo is the only way to Nintendo.
        assert_eq!(selection.choose(Nintendo), Some(Nintendo));
        assert!(selection.nintendo_selected() && !selection.unnamed() && selection.take_dirty());
    }

    /// Ruling 1330 C: the file of an unnamed private choice never comes to read `nintendo`.
    /// `selected()` reads Nintendo for an unnamed choice, so the worker writes `named()` (one read
    /// of the choice, None while unnamed), and a pick that is put back keeps the file before the
    /// unnamed choice returns: at no moment is the choice unnamed with a writable file.
    #[test]
    fn the_worker_never_writes_nintendo_for_an_unnamed_choice() {
        let selection = Selection::new();
        selection.publish_offered(EnabledServices::default());
        assert_eq!(selection.named(), Some(Nintendo));
        selection.hold_unnamed();
        assert_eq!((selection.named(), selection.selected()), (None, Nintendo));
        // A pick the worker has not written yet (still dirty) is put back.
        let previous = selection.choose(Pando).unwrap();
        assert_eq!(selection.named(), Some(Pando));
        selection.restore(previous, Pando);
        assert!(selection.unnamed() && selection.named().is_none());
        assert!(!selection.take_dirty(), "kept: nothing to write");
        // A later pick stands against an older restore, and its file is written.
        let previous = selection.choose(Pando).unwrap();
        selection.choose(OpenSmash);
        selection.restore(previous, Pando);
        assert_eq!(selection.named(), Some(OpenSmash));
        assert!(selection.take_dirty());

        let source = include_str!("selection.rs");
        let restore = &source[source.find("pub(crate) fn restore(").unwrap()..];
        let restore = &restore[..restore.find("\n    }\n").unwrap()];
        assert!(restore.find("if unnamed { self.kept.store(true, Release); }").expect("kept first")
                < restore.find("self.choice.compare_exchange(").unwrap());
        let runtime = include_str!("../../../runtime/quickplay/selection.rs");
        let turn = &runtime[runtime.find("pub(super) fn worker_turn()").unwrap()..];
        let turn = &turn[..turn.find("\n}\n").unwrap()];
        assert!(turn.contains("let chosen = SELECTION.named()?;") && !turn.contains("SELECTION.selected()"));
    }

    /// Ruling 1330 A: a service disarmed at Main (B, a room, a change to its own account) stays
    /// chosen and is taken up again at the next settled Main: `revoke` asks for the take-up, and
    /// only when it cleared an armed selection while a private service is chosen.
    #[test]
    fn a_disarmed_service_is_taken_up_again_at_the_next_settled_main() {
        let entry = include_str!("../../../runtime/quickplay.rs");
        let revoke = &entry[entry.find("pub(super) fn revoke()").unwrap()..];
        let revoke = &revoke[..revoke.find("\n}\n").unwrap()];
        assert!(revoke.contains("let armed = SELECTED.swap(0, Ordering::AcqRel) != 0;"));
        assert!(revoke.contains("if armed && !selection::nintendo_selected() { selection::SELECTION.request_take_up(); }"));
        assert!(!revoke.contains("PRIVATE_BOOT"), "the fence is not touched by a disarm");
        let switch = include_str!("../../../runtime/quickplay/switch.rs");
        let auto = &switch[switch.find("pub(in crate::runtime) fn auto_request()").unwrap()..];
        assert!(auto[..auto.find("\n}\n").unwrap()].contains("SELECTION.take_up_due()"));
    }

    /// Eden and Switch, 2026-12-31: after Online, Back and a changed region the park of Online
    /// Settings ends on Nintendo's closed row. It clears the selection itself, so nothing asks for
    /// the take-up: the state alone says that the chosen service waits.
    #[test]
    fn a_choice_parked_by_online_settings_waits_for_its_take_up() {
        for (way, asked, on_nintendo, cause, expected) in [
            ("Region, Room or Room Code after Back", false, true, false, true),
            ("the same without a visit before", true, false, false, true),
            ("Sign Out: the tile says that there is no account", false, true, true, false),
            ("a sign-in after it", true, true, false, true),
            ("an open that failed", false, true, true, false),
            ("a visit that ended by itself on its own route", false, false, false, false),
        ] {
            assert_eq!(waits(asked, on_nintendo, cause), expected, "{way}");
        }
        // Every row of Online Settings that uses that park.
        use crate::form_input::{after, route, Action, After, Hold, Route};
        for action in [Action::RegionNext, Action::RegionPrev, Action::RoomPrivacy, Action::LobbyCode, Action::SignOut, Action::SignIn] {
            assert_eq!(route(action as u8, Hold::Back, true), Route::Later, "{action:?}");
            assert_eq!((after(action as u8, Hold::Back), after(action as u8, Hold::Free)), (After::Park, After::Act), "{action:?}");
        }
    }

    /// Nothing runs while the choice waits, so the tile does not say "Parking and switching...".
    #[test]
    fn a_waiting_choice_is_named_and_never_pending() {
        for id in [OpenSmash, Pando, File1] {
            for status in [Status::SignedIn, Status::Checking, Status::Unknown] {
                assert_eq!(waiting_banner(id, status).label(), id.banner());
            }
        }
        assert_eq!(waiting_banner(OpenSmash, Status::SignedOut).label(), Cause::NoAccount.label());
        assert_eq!(waiting_banner(Pando, Status::SignedOut).label(), Cause::PandoNoAccount.label());
    }

    /// The sign-in of the chosen service ends "No OpenSmash account" at once; another one does not.
    #[test]
    fn a_sign_in_ends_the_old_no_account_text() {
        let selection = Selection::new();
        selection.publish_offered(EnabledServices::default());
        selection.choose(OpenSmash);
        assert!(!selection.account_pass(OpenSmash, false, || false));
        assert!(!selection.account_pass(OpenSmash, true, || unreachable!()));
        assert!(selection.account_pass(OpenSmash, false, || true));
        assert!(!selection.account_pass(OpenSmash, false, || unreachable!()));
        assert!(!selection.account_pass(Pando, false, || true));
        let (clock, mut s) = (Deadline::new(), Request::new());
        let id = s.start(1, 10, &clock).unwrap();
        assert!(s.claim(id, 1) && s.refuse(id, &clock) && s.settle(&clock) && clock.banner(11).is_none());
    }

    /// The runtime's side (Switch-only sources): one reading starts the take-up and words the tile.
    #[test]
    fn the_runtime_takes_up_what_waits_and_paints_it() {
        fn body<'a>(source: &'a str, from: &str) -> &'a str {
            let rest = &source[source.find(from).unwrap_or_else(|| panic!("{from}"))..];
            &rest[..rest.find("\n}\n").unwrap()]
        }
        let auto = body(include_str!("../../../runtime/quickplay/switch.rs"), "pub(in crate::runtime) fn auto_request()");
        assert!(auto.contains("let waits = super::selection::waits();") && auto.contains("if !asked && !waits { return false; }"));
        let calls = include_str!("../../../runtime/quickplay/selection.rs");
        let waits = body(calls, "pub(super) fn waits()");
        assert!(waits.contains("needs_take_up()") && waits.contains("super::switch::banner().is_none()"));
        assert!(waits.contains("rules::waits(SELECTION.take_up_wanted(), super::destination() == Some(ServiceId::Nintendo), super::switch::cause().is_some())"));
        assert!(body(calls, "pub(in crate::runtime) fn account_pass(").contains("{ super::switch::settle(); }"));
        let banner = body(include_str!("../../../runtime/quickplay.rs"), "fn banner_mode()");
        assert!(banner.contains("selection::waits()") && banner.contains("waiting_banner(id, selection::status(id))"));
        assert!(!banner.contains("BannerMode::Pending"), "pending is only a running switch's own");
    }

    /// Ruling 1330 C, in the Switch-only sources: at start only "hooks not ready" reads Nintendo;
    /// any stored private choice, offered or not, named or not, raises the fence first.
    #[test]
    fn at_start_only_hooks_not_ready_reads_nintendo() {
        let entry = include_str!("../../../runtime/quickplay.rs");
        let install = &entry[entry.find("pub(super) fn install(").unwrap()..entry.find("\nfn warm_preinstalled(").unwrap()];
        let private = &install[install.find("if stored != ServiceId::Nintendo || held {").expect("held counts as private")..];
        let fence = private.find("PRIVATE_BOOT.store(true, Ordering::Release);").unwrap();
        let hold = private.find("selection::hold_unnamed();").expect("the unnamed choice is held");
        let adopt = private.find("selection::adopt(stored);").unwrap();
        assert!(fence < hold && fence < adopt);
        assert!(private[hold..].contains("switch::note(\"Private Online unavailable\");") || private[..hold].contains("switch::note(\"Private Online unavailable\");"));
        let runtime = include_str!("../../../runtime/quickplay/selection.rs");
        assert!(runtime.contains("File::Unreadable => (rules::Stored::NONE, true),"), "an unreadable file is held, not Nintendo");
        let mode = include_str!("../../../runtime/mode_provider.rs");
        assert!(mode.contains("selection::selected().map_or(\"none\", ServiceId::token)"), "the Bridge does not report an unnamed choice as nintendo");
        let calls = include_str!("../../../runtime/quickplay/selection.rs");
        assert!(calls.contains("if SELECTION.unnamed() { None } else { Some(SELECTION.selected()) }"), "the picker sees no row selected");
    }

    #[test]
    fn a_signed_out_or_unreachable_choice_stays_selected() {
        let selection = Selection::new();
        selection.publish_offered(EnabledServices::default());
        assert_eq!(selection.choose(Pando), Some(Nintendo));
        assert!(selection.take_dirty() && !selection.take_dirty());
        // The switch toward it is refused (no account, or not reachable): nothing moves the choice.
        assert_eq!(selection.target(EnabledServices::default()), Ok(Pando));
        assert_eq!(selection.selected(), Pando);
        assert!(!selection.nintendo_selected());
        // Not offered: not taken.
        assert_eq!(selection.choose(EdenNso), None);
        assert_eq!(selection.selected(), Pando);
    }

    /// Ruling 1319: nothing goes to Nintendo until the player picks Nintendo. A list that does
    /// not offer the chosen row at a switch (the row was taken out, or the file could not be
    /// read this once and so reads as the built-in rows) leaves the choice where it is: the
    /// switch gets no target, nothing is written, and Nintendo is not selected.
    #[test]
    fn a_choice_the_list_does_not_offer_now_stays_chosen() {
        let selection = Selection::new();
        let with_row = EnabledServices::from_mask(EnabledServices::default().mask() | 1 << File1 as u8);
        selection.publish_offered(with_row);
        assert_eq!(selection.choose(File1), Some(Nintendo));
        assert!(selection.take_dirty());
        // The list read as the built-in rows only.
        assert_eq!(selection.target(EnabledServices::default()), Err(File1));
        assert_eq!(selection.selected(), File1);
        assert!(!selection.nintendo_selected() && !selection.take_dirty(), "not moved, not written");
        assert!(!selection.offered().contains(File1), "the picker lists what the list offers now");
        // The list is back: the same choice opens, with no new pick.
        assert_eq!(selection.target(with_row), Ok(File1));
        // Nintendo is always offered, and only the player's pick selects it.
        assert_eq!(selection.choose(Nintendo), Some(File1));
        assert_eq!(selection.target(EnabledServices::default()), Ok(Nintendo));

        // The switch holds such a choice with the existing text and never targets Nintendo's
        // open row for it.
        let switch = include_str!("../../../runtime/quickplay/switch.rs");
        let begin = &switch[switch.find("pub(in crate::runtime) fn begin(").unwrap()..switch.find("fn pando_admitted(").unwrap()];
        let hold = begin.find("if !offered {").expect("the hold");
        assert!(begin.find("Err(row) => (row, false),").unwrap() < hold);
        assert!(hold < begin.find("} else if !session {").unwrap());
        let held = &begin[hold..begin.find("} else if !session {").unwrap()];
        assert!(held.contains("held = Some(\"Private Online unavailable\");") && !held.contains("ServiceId::Nintendo"));
        assert!(begin.contains("_ if !offered => true,"), "no account store is read for a row that is not offered");
    }

    #[test]
    fn the_stored_choice_is_taken_up_at_start_once() {
        let selection = Selection::new();
        assert!(selection.nintendo_selected(), "before the file is read: Nintendo");
        selection.adopt(OpenSmash);
        assert_eq!(selection.selected(), OpenSmash);
        assert!(!selection.take_dirty(), "the file is not written back");
        assert!(selection.take_up_wanted() && selection.take_up_wanted(), "reading it begins nothing");
        assert!(selection.take_up_due() && !selection.take_up_due() && !selection.take_up_wanted());
        // A stored Nintendo needs no take-up.
        let nintendo = Selection::new();
        nintendo.adopt(Nintendo);
        assert!(!nintendo.take_up_due());
    }

    /// Ruling 1321-3: a start that cannot close Nintendo takes no private choice, and the file
    /// stays untouched. Nintendo Online on that start changes Nintendo's status; that alone
    /// must not write `service=nintendo` over the player's stored choice. The same holds for a
    /// file whose row is not offered now and for one that could not be read.
    #[test]
    fn a_choice_the_start_did_not_take_is_not_written_over() {
        let selection = Selection::new();
        selection.publish_offered(EnabledServices::default());
        selection.restore_nintendo(Status::Unknown);
        selection.keep_file();
        assert!(selection.nintendo_selected(), "no private choice is claimed");
        // Nintendo Online works on this start: signed in, later signed out.
        selection.set_status(Nintendo, Status::SignedIn);
        assert!(!selection.take_dirty(), "the worker writes nothing");
        selection.set_status(Nintendo, Status::SignedOut);
        assert!(!selection.take_dirty());
        // A switch that reads the list changes nothing either.
        assert_eq!(selection.target(EnabledServices::default()), Ok(Nintendo));
        assert!(!selection.take_dirty());
        // The player chooses, here the row already in effect: that is written, with the status.
        assert_eq!(selection.choose(Nintendo), Some(Nintendo));
        assert!(selection.take_dirty() && !selection.take_dirty());
        assert_eq!(selection.status(Nintendo), Status::SignedOut);
        // From then on a status change is written as on any start.
        selection.set_status(Nintendo, Status::SignedIn);
        assert!(selection.take_dirty());
        // Without a kept file, choosing the row already chosen writes nothing.
        assert_eq!(selection.choose(Nintendo), Some(Nintendo));
        assert!(!selection.take_dirty());

        // Which files are kept: well-formed, naming a service this start does not take.
        let set = EnabledServices::default();
        for (text, kept) in [
            ("service=cc\n", true),                         // a file row that is gone
            ("service=opensmash-mock\nnintendo=in\n", false), // a row the list does not enable: the choice (R1330 C)
            ("service=pando\n", false),                     // taken
            ("service=nintendo\nnintendo=out\n", false),    // Nintendo itself
            ("", false), ("service=", false), ("service=pando\nextra=1", false), ("pando", false), // damaged
        ] {
            let bytes = text.as_bytes();
            let (stored, was_kept) = parse_kept(bytes, set, file_rows);
            assert_eq!(was_kept, kept, "{text:?}");
            assert_eq!(stored, parse(bytes, set, file_rows));
            if kept { assert_eq!(stored.service, Nintendo, "not taken: Nintendo for this start"); }
        }
        // The runtime keeps the file in all three cases, and `install` where the hooks are missing.
        let runtime = include_str!("../../../runtime/quickplay/selection.rs");
        assert!(runtime.contains("File::Unreadable => (rules::Stored::NONE, true),"));
        assert!(runtime.contains("File::Read(bytes) => rules::parse_kept(&bytes, enabled, rules::by_token),"));
        assert!(runtime.contains("if kept { SELECTION.keep_file(); }"));
        let entry = include_str!("../../../runtime/quickplay.rs");
        let install = &entry[entry.find("pub(super) fn install(").unwrap()..entry.find("\nfn warm_preinstalled(").unwrap()];
        let unfenced = &install[install.find("if fenceable {").unwrap()..];
        // The outer `else` of `if fenceable` (eight spaces in), not the one that holds an unnamed choice.
        let unfenced = &unfenced[unfenced.find("\n        } else {").unwrap()..];
        assert!(unfenced.contains("selection::keep_file();") && !unfenced.contains("selection::adopt("));
    }

    #[test]
    fn a_choice_whose_switch_could_not_start_is_put_back() {
        let selection = Selection::new();
        let previous = selection.choose(Pando).unwrap();
        // The worker wrote the choice before it was taken back.
        assert!(selection.take_dirty());
        selection.restore(previous, Pando);
        assert_eq!(selection.selected(), Nintendo);
        assert!(selection.take_dirty(), "the file is written again, with the choice that stands");
        // A later choice is not overwritten by an older restore.
        let previous = selection.choose(Pando).unwrap();
        selection.choose(OpenSmash);
        assert!(selection.take_dirty());
        selection.restore(previous, Pando);
        assert_eq!(selection.selected(), OpenSmash);
        assert!(!selection.take_dirty(), "a restore that changed nothing writes nothing");
    }

    #[test]
    fn statuses_follow_signing_in_and_out() {
        let selection = Selection::new();
        assert_eq!(selection.status(OpenSmash), Status::Checking, "until the first pass reads the store");
        assert_eq!(selection.status(Pando), Status::Checking);
        for id in [Nintendo, EdenNso, Internal, File1, File4] { assert_eq!(selection.status(id), Status::Unknown, "{id:?}"); }
        // First pass: the store has no session.
        selection.account_pass(OpenSmash, false, || false);
        assert_eq!(selection.status(OpenSmash), Status::SignedOut);
        // No second read while nothing changed.
        selection.account_pass(OpenSmash, false, || panic!("read again"));
        // A sign-in job runs, then ends with a session.
        selection.account_pass(OpenSmash, true, || panic!("no read while running"));
        assert_eq!(selection.status(OpenSmash), Status::Checking);
        selection.account_pass(OpenSmash, false, || true);
        assert_eq!(selection.status(OpenSmash), Status::SignedIn);
        // Sign-out.
        selection.set_status(OpenSmash, Status::SignedOut);
        assert_eq!(selection.status(OpenSmash), Status::SignedOut);
        // The rows without a sign-in never get one.
        selection.set_status(File1, Status::SignedIn);
        assert_eq!(selection.status(File1), Status::Unknown);
        // Nintendo's status is written to the file when it changes, and only then.
        assert!(!selection.take_dirty());
        selection.set_status(Nintendo, Status::SignedIn);
        assert!(selection.take_dirty());
        selection.set_status(Nintendo, Status::SignedIn);
        assert!(!selection.take_dirty());
        // Restored from the file at start: not written back.
        selection.restore_nintendo(Status::SignedOut);
        assert_eq!(selection.status(Nintendo), Status::SignedOut);
        assert!(!selection.take_dirty());
    }

    #[test]
    fn a_sign_in_of_the_chosen_service_takes_it_up_again() {
        let selection = Selection::new();
        selection.publish_offered(EnabledServices::default());
        selection.choose(Pando);
        selection.account_pass(Pando, false, || false);
        assert!(!selection.take_up_due());
        selection.account_pass(Pando, true, || unreachable!());
        selection.account_pass(Pando, false, || true);
        assert!(selection.take_up_due());
        // Another account's sign-in does not.
        selection.account_pass(OpenSmash, false, || true);
        assert!(!selection.take_up_due());
    }

    /// The Switch-only sources (none of them runs on the host): while a private service is
    /// SELECTED nothing of the game goes to Nintendo, in every state of the accepted design (2b).
    #[test]
    fn nothing_goes_to_nintendo_while_a_private_service_is_selected() {
        fn between<'a>(source: &'a str, from: &str, to: &str) -> &'a str {
            let start = source.find(from).unwrap_or_else(|| panic!("{from}"));
            let length = source[start..].find(to).unwrap_or_else(|| panic!("{to}"));
            &source[start..start + length]
        }
        let entry = include_str!("../../../runtime/quickplay.rs");
        // The one Stock rule: Nintendo's row needs Nintendo chosen, wherever its route stands.
        let scope = between(entry, "fn service_scope()", "fn native_scope()");
        let stock = between(scope, "if destination()", "ServiceScope::Stock");
        assert!(stock.contains("selection::nintendo_selected()"));
        assert_eq!(scope.matches("ServiceScope::Stock").count(), 1);
        // From the first game instruction: the fence goes up in `install` before the choice is taken.
        let install = between(entry, "pub(super) fn install(", "\nfn warm_preinstalled(");
        let fence = install.rfind("PRIVATE_BOOT.store(true, Ordering::Release);").expect("the start fence");
        let adopt = install.find("selection::adopt(stored);").expect("the stored choice");
        assert!(install.find("let (stored, held) = selection::read_stored();").unwrap() < fence && fence < adopt);
        assert!(between(install, "if stored != ServiceId::Nintendo || held {", "\n    }\n").contains("if fenceable {"),
                "without the hooks no private choice (R1321-3)");
        // Reports and mesh history: closed while a private service is chosen, not only owned.
        let fenced = between(entry, "fn nintendo_fenced()", "\n}\n");
        assert!(fenced.contains("private_owner_present() || !selection::nintendo_selected()"));
        for source in [include_str!("../../../runtime/quickplay/play_report.rs"),
                       include_str!("../../../runtime/quickplay/friends_history.rs")] {
            assert_eq!(source.matches("nintendo_fenced()").count(), 3);
            assert!(!source.contains("private_owner_present()"));
        }
        // An Online press: only the chosen service opens; one not in charge is taken up again.
        let decision = between(entry, "fn allow_online_decision(", "fn take_native_for(");
        assert!(decision.contains("if !open && selection::needs_take_up() { let _ = switch::request(); }"));
        assert!(decision.contains("Some(route) => selection::selected() == Some(route) && owns_input"));
        // The banner names the cause, never Nintendo's check, while a private service is chosen.
        let banner = between(entry, "fn banner_mode()", "fn allow_online_decision(");
        assert!(banner.find("!selection::nintendo_selected()").unwrap() < banner.find("Cause::nintendo_check_banner(").unwrap());

        let switch = include_str!("../../../runtime/quickplay/switch.rs");
        // The picker: the fence goes up before a private choice is taken, and only with the hooks.
        let select = between(switch, "pub(in crate::runtime) fn select(", "\nfn start()");
        let guard = select.find("if !super::fenceable() {").expect("hooks first");
        let fence = select.find("PRIVATE_BOOT.store(true, Release);").expect("the fence");
        assert!(guard < fence && fence < select.find("SELECTION.choose(id)").unwrap());
        // A choice that cannot open stays chosen; another private service in charge is parked.
        let begin = between(switch, "pub(in crate::runtime) fn begin(", "fn pando_admitted(");
        assert!(begin.contains("super::selection::SELECTION.target(enabled)"));
        assert!(begin.contains("Some(text) => { note(text); ServiceId::Nintendo }"));
        assert!(!begin.contains("pass_through") && !begin.contains("next_service"));
        // A failed open still drains the private service; the choice is not touched there.
        let fall_back = between(switch, "pub(in crate::runtime) fn fall_back(", "pub(in crate::runtime) fn advance(");
        assert!(!fall_back.contains("SELECTION") && !fall_back.contains("after_fallback"));
    }

    /// Nintendo's status comes from hooks that exist: the stock login step and Nintendo's own
    /// Secure session. Atomic stores only; no account data.
    #[test]
    fn nintendos_status_comes_from_the_existing_hooks() {
        let hooks = include_str!("../../../runtime/quickplay/account/hooks.rs");
        assert_eq!(hooks.matches("crate::runtime::quickplay::selection::stock_login(result);").count(), 2);
        let native = include_str!("../../../runtime/quickplay/teardown_native.rs");
        let attach = &native[native.find("fn ssc_secure_attach(").unwrap()..native.find("pub(super) fn withdraw(").unwrap()];
        let nintendo = &attach[attach.find("if super::destination() == Some(super::ServiceId::Nintendo) {").unwrap()..];
        let nintendo = &nintendo[..nintendo.find("return;").unwrap()];
        assert!(nintendo.contains("if linked { super::selection::nintendo_seen(true); }"));
        let runtime = include_str!("../../../runtime/quickplay/selection.rs");
        for line in runtime.lines().filter(|line| line.contains("Some(\"")) {
            assert!(!line.to_ascii_lowercase().contains("refus") && !line.contains("token"), "{line}");
        }
    }

    #[test]
    fn only_a_failed_or_accountless_stock_login_says_signed_out() {
        assert_eq!(after_stock_login(2), Some(Status::SignedOut));
        assert_eq!(after_stock_login(3), Some(Status::SignedOut));
        for moved_on in [0, 1, 4] { assert_eq!(after_stock_login(moved_on), None); }
    }
}
