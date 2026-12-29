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
}

/// The last step a sign-in's thread began, and the number its failure gave.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Note {
    pub(crate) step: Step,
    pub(crate) code: Code,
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
        ConnectionRefused => "connection_refused",
        ConnectionReset => "connection_reset",
        ConnectionAborted => "connection_aborted",
        NetworkUnreachable => "network_unreachable",
        HostUnreachable => "host_unreachable",
        OutOfMemory => "out_of_memory",
        _ => "other",
    }
}

/// `<service> sign-in failed step=<step> <code> kind=<kind>`: class words and one number.
pub(crate) fn line(service: &str, note: Note, error: &io::Error) -> String {
    let mut out = format!("{service} sign-in failed step={}", note.step.word());
    let _ = match note.code {
        Code::None => Ok(()),
        Code::Sdk(result) => write!(out, " sdk={result:#x}"),
        Code::Errno(errno) => write!(out, " errno={errno}"),
        Code::Lookup(code) => write!(out, " lookup={code}"),
        Code::Status(status) => write!(out, " status={status}"),
    };
    let _ = write!(out, " kind={}", kind(error));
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
    }
}
