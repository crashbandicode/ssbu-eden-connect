//! The participant-relay consent row of the Room by code page (plan M3b, step S2).
//!
//! Consent is explicit and Off by default: an empty file `p2p-relay-on` in SSC's card folder
//! (beside `p2p-routing.bin`) means On; no file, or one that cannot be checked, means Off.
//! The editor reads it when the page opens, at a room's start and on each toggle, and writes
//! it only on a toggle: all on the room worker, never from a game hook. The frame sees the
//! value only through the editor's labels, read with `try_lock`.
//!
//! The room worker hands the value to the guest's links on every pass (`Links::relay_consent`,
//! steps S3-S5). With it On and a grant from the room's coordinator, this console forwards one
//! other pair's frames: their one-to-one packets and, since Ruling 1006 (G7), their gameplay
//! stream.
//!
//! The two player-facing texts are the approved ones, word for word; SSC's wording is the
//! reference for Eden's. Ruling 803 approves the state suffix and passing status.
use std::{fs, io, path::Path};

/// The approved setting text, once.
macro_rules! setting { () => { "Let other players in this room connect through me" } }

/// The row with its state (Ruling 803: the setting followed by `: On` / `: Off`).
pub(crate) const ROW_ON: &str = concat!(setting!(), ": On");
pub(crate) const ROW_OFF: &str = concat!(setting!(), ": Off");

/// The persisted consent: readable empty file = On. Kept across boots (the 12-24 answer, plan Q5).
pub(crate) const FLAG: &str = "p2p-relay-on";

pub(crate) const fn row(on: bool) -> &'static str { if on { ROW_ON } else { ROW_OFF } }

/// What the card holds. Off unless the flag is a file that could be checked.
pub(crate) fn stored(root: &Path) -> bool {
    let path = root.join(FLAG);
    fs::metadata(&path).is_ok_and(|meta| meta.is_file() && meta.len() == 0)
        && fs::File::open(path).is_ok()
}

/// Write `on` to the card: create the empty flag, or remove it.
fn store(root: &Path, on: bool) -> io::Result<()> {
    let path = root.join(FLAG);
    if on {
        fs::OpenOptions::new().create_new(true).write(true).open(&path).map(drop)
    } else {
        crate::https::store::remove(&path)
    }
}

/// Flip the stored consent. Returns what the card holds afterwards, which is what the row
/// shows, and whether the write went through.
pub(crate) fn toggle(root: &Path) -> (bool, io::Result<()>) {
    let written = store(root, !stored(root));
    (stored(root), written)
}

/// The approved status text of a console that relays (plan Q6: a passing line, like the
/// hand-over notices). At SSC capacity `players` is always 2.
pub(crate) fn status_text(players: u8) -> String { format!("Relaying for {players} players") }

/// The count-only `events.log` line that goes with the status text.
pub(crate) fn status_event(players: u8) -> String { format!("p2p via relaying={players}") }

/// The `events.log` line of a toggle: the value the card holds afterwards.
pub(crate) const fn consent_event(on: bool) -> &'static str {
    if on { "p2p via consent=on" } else { "p2p via consent=off" }
}

/// The `events.log` line of a toggle whose write failed.
pub(crate) const WRITE_FAILED: &str = "p2p via consent write=error";

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    const SETTING: &str = setting!();

    fn root(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("ssc-relay-consent-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    #[test]
    fn consent_is_off_without_a_file() {
        let root = root("default");
        assert!(!stored(&root));
        assert_eq!(row(stored(&root)), ROW_OFF);
        // An unreadable folder counts as Off too.
        assert!(!stored(&root.join("missing")));
        // A folder under the flag's name is no consent.
        fs::create_dir(root.join(FLAG)).unwrap();
        assert!(!stored(&root));
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn invalid_flag_is_never_consent() {
        let root = root("invalid");
        let path = root.join(FLAG);
        fs::write(&path, b"off").unwrap();
        assert!(!stored(&root));
        let (enabled, write) = toggle(&root);
        assert!(!enabled && write.is_err());
        assert_eq!(fs::read(path).unwrap(), b"off");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn a_toggle_round_trips_through_the_card() {
        let root = root("toggle");
        let (on, written) = toggle(&root);
        assert!(on && written.is_ok() && stored(&root));
        assert_eq!(fs::metadata(root.join(FLAG)).unwrap().len(), 0);
        assert_eq!(row(on), ROW_ON);
        assert_eq!(consent_event(on), "p2p via consent=on");
        // Read again, as at the next boot or room start: the value persists.
        assert!(stored(&root));
        let (on, written) = toggle(&root);
        assert!(!on && written.is_ok() && !stored(&root));
        assert!(!root.join(FLAG).exists());
        assert_eq!(row(on), ROW_OFF);
        assert_eq!(consent_event(on), "p2p via consent=off");
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_failed_write_reports_what_the_card_holds() {
        let base = root("unwritable");
        let (on, written) = toggle(&base.join("missing"));
        assert!(!on && written.is_err());
        fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn texts_are_the_approved_strings() {
        assert_eq!(SETTING, "Let other players in this room connect through me");
        assert_eq!(status_text(2), "Relaying for 2 players");
        assert_eq!(status_event(2), "p2p via relaying=2");
        for (text, state) in [(ROW_ON, ": On"), (ROW_OFF, ": Off")] {
            assert_eq!(text.strip_prefix(SETTING), Some(state));
        }
        // Each fits a dashboard row (paint_text takes at most 96 UTF-16 units).
        for text in [ROW_ON, ROW_OFF] { assert!(text.encode_utf16().count() < 97); }
        assert!(status_text(u8::MAX).len() < 96);
    }

    #[test]
    fn no_new_string_says_refus() {
        for text in [SETTING, ROW_ON, ROW_OFF, FLAG, WRITE_FAILED, consent_event(true), consent_event(false),
                     status_text(2).as_str(), status_event(2).as_str()] {
            assert!(!text.to_ascii_lowercase().contains("refus"), "{text}");
        }
    }
}
