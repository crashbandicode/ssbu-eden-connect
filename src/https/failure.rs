//! Why a sign-in failed, for events.log (Ruling 1308 B): the step it was in and the number the
//! SDK, the socket layer or the server gave. Never an address, a host's answer, a token, a code
//! or a body: a step word, one number and the error's kind.
use std::{fmt::Write, io};

/// The step a sign-in's network work was in when it ended.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Step {
    /// Nothing network-side had started.
    #[default]
    None,
    /// The console's own address and the LAN page's listener.
    Listen,
    /// The name lookup.
    Lookup,
    /// The TCP connect.
    Connect,
    /// The TLS context and connection set-up.
    Setup,
    /// The TLS handshake.
    Handshake,
    /// Sending the request and reading the answer.
    Exchange,
    /// The server answered; its status did not grant.
    Answer,
}

impl Step {
    pub(crate) fn word(self) -> &'static str {
        match self {
            Self::None => "none", Self::Listen => "listen", Self::Lookup => "lookup", Self::Connect => "connect",
            Self::Setup => "setup", Self::Handshake => "handshake", Self::Exchange => "exchange", Self::Answer => "answer",
        }
    }
}

/// The number behind a failed step.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Code {
    #[default]
    None,
    /// An SDK result (nn::Result).
    Sdk(u32),
    /// A socket errno.
    Errno(i32),
    /// getaddrinfo's own code.
    Lookup(i32),
    /// The HTTP status.
    Status(u16),
    /// The console has no address of its own. Not a number: the event line says so by its kind.
    NoAddress,
}

/// The last step a sign-in's thread began, and the number its failure gave.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Note {
    pub(crate) step: Step,
    pub(crate) code: Code,
}

/// No console running this build has a correct clock before this day (2026-12-29 00:00 UTC).
/// Raise it with each release.
pub(crate) const CLOCK_FLOOR_UNIX: i64 = 1_798_502_400;

/// The operator's approved text for a sign-in whose certificate check failed on the date
/// (2026-12-29), for Pando and OpenSmash.
pub(crate) const CONSOLE_DATE_TEXT: &str = "The console's date is wrong. Set it in System Settings, then try again.";

/// The socket layer's errno for "network is down": the console, or an emulator, has its network
/// turned off.
const NETWORK_DOWN: i32 = 100;
/// Eden's Airplane Mode refuses every new TCP socket with "not connected". Opening a listener gives
/// it for no other reason.
const NOT_CONNECTED: i32 = 107;
/// Provisional text (2026-12-30, the operator approves the wording) for a sign-in page that could
/// not open because there is no network, for Pando and OpenSmash.
pub(crate) const NO_NETWORK_TEXT: &str = "No network. Turn off Airplane or Offline mode.";
/// The same in an emulator, with the way to Eden's setting (operator, 2026-12-31), in the words on
/// its screens: `configure_dialog.cpp` and `configure_network.ui` on a PC, `SettingsFragmentPresenter.kt`
/// on Android. Both ways, the PC's first: no fact tells a PC from a phone for certain
/// (`pando::presence::EDEN_CTR`, known limits).
pub(crate) const NO_NETWORK_EMULATOR_TEXT: &str = "No network. Turn off Airplane or Offline mode.\n\
    In Eden go to: Emulation > Configure > System > Network and untick Enable Airplane Mode.\n\
    On Android: Settings > Advanced settings > Applets and turn off Airplane Mode.";

/// Why a sign-in failed, as far as the player is told.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Cause {
    /// The TLS handshake failed while the console's clock read a day before this build: the
    /// certificate check failed on the date (a certificate not valid yet at that date).
    ConsoleDate,
    /// The sign-in page did not open: the network is down, or the console has no address.
    NoNetwork,
    /// Anything else: today's texts.
    Other,
}

/// The cause of a failure noted at `note`, with the console's clock (`None`: not readable).
/// Only a handshake the SDK itself failed (its result is the note's number) under a clock
/// before `CLOCK_FLOOR_UNIX` is the date; other TLS, lookup and network failures are not, nor
/// is a handshake that the player closed or that ran out of time (no SDK result).
pub(crate) fn cause(note: Note, clock: Option<i64>) -> Cause {
    if note.step == Step::Listen && matches!(note.code, Code::Errno(NETWORK_DOWN | NOT_CONNECTED) | Code::NoAddress) { return Cause::NoNetwork; }
    let failed_handshake = note.step == Step::Handshake && matches!(note.code, Code::Sdk(_));
    if failed_handshake && clock.is_some_and(|now| now < CLOCK_FLOOR_UNIX) { Cause::ConsoleDate } else { Cause::Other }
}

/// The mark a sign-in's error carries when the player is told its cause. Its kind stays.
#[derive(Debug)]
struct Marked(Cause);
impl std::fmt::Display for Marked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result { write!(f, "{:?}", self.0) }
}
impl std::error::Error for Marked {}

/// The job's error with its cause: marked when the player is told it, unchanged otherwise.
pub(crate) fn classify(cause: Cause, error: io::Error) -> io::Error {
    match cause { Cause::Other => error, known => io::Error::new(error.kind(), Marked(known)) }
}

fn marked(error: &io::Error) -> Cause {
    error.get_ref().and_then(|inner| inner.downcast_ref::<Marked>()).map_or(Cause::Other, |mark| mark.0)
}

/// What the player is shown for a failed sign-in: the text of a cause that has one, otherwise the
/// text the service shows today (`ended`). `emulator`: a fact read said that SSC runs in one.
pub(crate) fn shown(ended: &'static str, error: &io::Error, emulator: bool) -> &'static str {
    match marked(error) {
        Cause::ConsoleDate => CONSOLE_DATE_TEXT,
        Cause::NoNetwork if emulator => NO_NETWORK_EMULATOR_TEXT,
        Cause::NoNetwork => NO_NETWORK_TEXT,
        Cause::Other => ended,
    }
}

/// The words of an error kind the sign-in paths give.
fn kind(error: &io::Error) -> &'static str {
    use io::ErrorKind::*;
    match error.kind() {
        TimedOut => "timed_out",
        Interrupted => "interrupted",
        NotConnected => "not_connected",
        AddrNotAvailable => "addr_not_available",
        PermissionDenied => "permission_denied",
        InvalidData => "invalid_data",
        WouldBlock => "would_block",
        ConnectionRefused => "connection_declined",
        ConnectionReset => "connection_reset",
        ConnectionAborted => "connection_aborted",
        NetworkUnreachable => "network_unreachable",
        HostUnreachable => "host_unreachable",
        OutOfMemory => "out_of_memory",
        _ => "other",
    }
}

/// `<service> sign-in failed step=<step> <code> kind=<kind> [cause=console_date]`: class words
/// and one number.
pub(crate) fn line(service: &str, note: Note, error: &io::Error) -> String {
    let mut out = format!("{service} sign-in failed step={}", note.step.word());
    let _ = match note.code {
        Code::None | Code::NoAddress => Ok(()),
        Code::Sdk(result) => write!(out, " sdk={result:#x}"),
        Code::Errno(errno) => write!(out, " errno={errno}"),
        Code::Lookup(code) => write!(out, " lookup={code}"),
        Code::Status(status) => write!(out, " status={status}"),
    };
    let _ = write!(out, " kind={}", kind(error));
    if marked(error) == Cause::ConsoleDate { out.push_str(" cause=console_date"); }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_failed_sign_in_names_its_step_and_number_only() {
        let e = |k| io::Error::from(k);
        let cases = [
            (Note { step: Step::Handshake, code: Code::Sdk(0x1987b) }, e(io::ErrorKind::Other),
                "pando sign-in failed step=handshake sdk=0x1987b kind=other"),
            (Note { step: Step::Connect, code: Code::Errno(65) }, e(io::ErrorKind::HostUnreachable),
                "pando sign-in failed step=connect errno=65 kind=host_unreachable"),
            (Note { step: Step::Lookup, code: Code::Lookup(-2) }, e(io::ErrorKind::AddrNotAvailable),
                "pando sign-in failed step=lookup lookup=-2 kind=addr_not_available"),
            (Note { step: Step::Answer, code: Code::Status(503) }, e(io::ErrorKind::NotConnected),
                "pando sign-in failed step=answer status=503 kind=not_connected"),
            (Note { step: Step::Listen, code: Code::None }, e(io::ErrorKind::AddrNotAvailable),
                "pando sign-in failed step=listen kind=addr_not_available"),
            (Note::default(), e(io::ErrorKind::TimedOut), "pando sign-in failed step=none kind=timed_out"),
            (Note { step: Step::Setup, code: Code::Sdk(0x1c87b) }, e(io::ErrorKind::Other),
                "pando sign-in failed step=setup sdk=0x1c87b kind=other"),
        ];
        for (note, error, expected) in cases {
            let line = line("pando", note, &error);
            assert_eq!(line, expected);
            assert!(!line.contains("refus"));
        }
        assert_eq!(line("opensmash", Note { step: Step::Exchange, code: Code::Sdk(0x2a7b) }, &e(io::ErrorKind::Interrupted)),
            "opensmash sign-in failed step=exchange sdk=0x2a7b kind=interrupted");
        // A server that turns the connection down: the kind's own name holds the word no log
        // line may carry.
        let turned_down = line("pando", Note { step: Step::Connect, code: Code::Errno(111) }, &e(io::ErrorKind::ConnectionRefused));
        assert_eq!(turned_down, "pando sign-in failed step=connect errno=111 kind=connection_declined");
        assert!(!turned_down.contains("refus"));
    }

    /// The operator's emuMMC (2026-12-29): the console shows 17 July 2026, Pando's certificate
    /// is valid only from 2026-12-16, so its TLS check fails "not yet valid". Both sign-ins name
    /// the date in events.log and show the approved text; today's text stays for the rest.
    #[test]
    fn a_certificate_not_valid_yet_at_the_console_date_is_named_and_shown_for_both_services() {
        const CONSOLE: i64 = 1_784_289_600; // 2026-07-17 12:00 UTC
        const PANDO_NOT_BEFORE: i64 = 1_797_379_200; // 2026-12-16 00:00 UTC
        const { assert!(CONSOLE < PANDO_NOT_BEFORE && PANDO_NOT_BEFORE < CLOCK_FLOOR_UNIX) };
        let handshake = Note { step: Step::Handshake, code: Code::Sdk(0x5e7b) };
        for (service, today) in [("pando", "Pando unreachable"), ("opensmash", "Sign-in ended")] {
            let error = classify(cause(handshake, Some(CONSOLE)), io::Error::from(io::ErrorKind::NotConnected));
            assert_eq!(error.kind(), io::ErrorKind::NotConnected, "the kind stays");
            for emulator in [false, true] { assert_eq!(shown(today, &error, emulator), CONSOLE_DATE_TEXT, "{service}"); }
            assert_eq!(line(service, handshake, &error),
                format!("{service} sign-in failed step=handshake sdk=0x5e7b kind=not_connected cause=console_date"));
        }
    }

    /// The sign-in page's listener under an emulator's switched-off network: Jadyx answers 100 and
    /// Eden's Airplane Mode 107 (both read in a run, 2026-12-30). Both services say what to do, in an
    /// emulator also where; the event line stays.
    #[test]
    fn a_sign_in_page_without_a_network_says_so_for_both_services() {
        for errno in [100, 107] {
        let note = Note { step: Step::Listen, code: Code::Errno(errno) };
        for (service, today) in [("pando", "Pando sign-in ended"), ("opensmash", "Sign-in ended")] {
            for clock in [None, Some(CLOCK_FLOOR_UNIX - 1), Some(CLOCK_FLOOR_UNIX)] {
                let error = classify(cause(note, clock), io::Error::from_raw_os_error(errno));
                assert_eq!(shown(today, &error, false), "No network. Turn off Airplane or Offline mode.");
                assert_eq!(shown(today, &error, true), "No network. Turn off Airplane or Offline mode.\n\
                    In Eden go to: Emulation > Configure > System > Network and untick Enable Airplane Mode.\n\
                    On Android: Settings > Advanced settings > Applets and turn off Airplane Mode.");
                assert!(line(service, note, &error).starts_with(&format!("{service} sign-in failed step=listen errno={errno} kind=")));
                assert!(!line(service, note, &error).contains("cause="));
            }
            // No address (Airplane mode on a Switch): the same text, and the event line of before.
            let note = Note { step: Step::Listen, code: Code::NoAddress };
            let error = classify(cause(note, None), io::Error::from(io::ErrorKind::AddrNotAvailable));
            assert_eq!(shown(today, &error, false), NO_NETWORK_TEXT);
            assert_eq!(shown(today, &error, true), NO_NETWORK_EMULATOR_TEXT);
            assert_eq!(line(service, note, &error), format!("{service} sign-in failed step=listen kind=addr_not_available"));
        }
        }
        // Both sign-ins note a missing address as such.
        for job in [include_str!("../runtime/https_probe/trial.rs"), include_str!("../runtime/https_probe/pando_account.rs")] {
            assert_eq!(job.matches(".ok_or_else(sdk::no_address)?").count(), 1);
            assert_eq!(job.matches("https::failure::shown(").count(), job.matches(", error, crate::runtime::quickplay::emulator())").count());
        }
    }

    #[test]
    fn other_failures_keep_todays_text() {
        let today = "Pando unreachable";
        let console_date = 1_784_289_600;
        for (note, clock) in [
            // A handshake failure under a right clock: another TLS failure.
            (Note { step: Step::Handshake, code: Code::Sdk(0x5e7b) }, Some(CLOCK_FLOOR_UNIX + 86_400)),
            // The clock could not be read.
            (Note { step: Step::Handshake, code: Code::Sdk(0x5e7b) }, None),
            // A wrong clock, but the failure was not the certificate check.
            // The page was closed, or the time ran out, during the handshake: no SDK result.
            (Note { step: Step::Handshake, code: Code::None }, Some(console_date)),
            (Note { step: Step::Lookup, code: Code::Lookup(-2) }, Some(console_date)),
            (Note { step: Step::Connect, code: Code::Errno(65) }, Some(console_date)),
            (Note { step: Step::Setup, code: Code::Sdk(0x1c87b) }, Some(console_date)),
            (Note { step: Step::Answer, code: Code::Status(503) }, Some(console_date)),
            // The page was closed or ran out of time, its port was taken, or the network went later.
            (Note { step: Step::Listen, code: Code::None }, Some(console_date)),
            (Note { step: Step::Listen, code: Code::Errno(98) }, Some(console_date)),
            (Note { step: Step::Connect, code: Code::Errno(NETWORK_DOWN) }, Some(console_date)),
            (Note { step: Step::Exchange, code: Code::Errno(NOT_CONNECTED) }, Some(console_date)),
        ] {
            assert_eq!(cause(note, clock), Cause::Other, "{note:?} {clock:?}");
            let error = classify(cause(note, clock), io::Error::from(io::ErrorKind::NotConnected));
            for emulator in [false, true] { assert_eq!(shown(today, &error, emulator), today); }
            assert!(!line("pando", note, &error).contains("cause="));
        }
    }
}
