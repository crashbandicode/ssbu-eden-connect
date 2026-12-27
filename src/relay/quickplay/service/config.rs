//! Parser for `online-services.txt`, the card file that enables built-in services and
//! defines service instances. Pure: bytes in, a borrowed value or one error out. Bare token
//! lines enable development rows at each L3; defining lines are read once at boot into the
//! file rows (stage 2b) and matched against that boot table at each L3.
//!
//! Grammar, one entry per line (`\n` or `\r\n`, split exactly like the existing list reader):
//!   * `token`                                   enables the built-in with that token;
//!   * `token = opensmash, banner, host, port, code`  defines an OpenSmash-compatible instance;
//!   * `token = nso, banner`                           defines an NSO-style stand-in;
//!   * `gc-switch-off`                      switches the X and Y hold off (read at boot).
//!
//! Any other line, including an empty one, is an error. Any error rejects the whole file.
use super::{ServiceId, BUILT_IN_ROWS, SERVICES};
use std::net::Ipv4Addr;

/// The compiled-in rows; the file rows after them have no text of their own.
fn built_ins() -> &'static [super::Descriptor] { &SERVICES[..BUILT_IN_ROWS] }

/// Defined instances per file.
pub(super) const MAX_INSTANCES: usize = 4;
/// Defined tokens are 1..=24 bytes: the longest built-in token is 18 and the rest is headroom.
pub(super) const MAX_TOKEN: usize = 24;
/// The banner pane stores 95 UTF-16 units; the longest built-in banner is stricter and is used.
const BANNER_DISPLAY_UNITS: usize = 95;
/// Same limit as `InternalService`.
pub(super) const MAX_CODE: usize = 32;
/// The most any one defined line can need is 117 bytes plus its line end; this is a round
/// per-line budget that also leaves room for blanks around the separators.
const LINE_BUDGET: usize = 162;
/// The bare line that switches off the GameCube-reachable service switch (hold X and Y).
/// Without it, and without a file, the hold is on (coordinator Order R589).
pub(super) const GC_SWITCH_OFF: &str = "gc-switch-off";

/// Keep the old limit on service rows. The extra bytes are only for the setting.
fn max_row_bytes() -> usize {
    built_ins().iter().map(|entry| entry.token.len() + 2).sum::<usize>() + MAX_INSTANCES * LINE_BUDGET
}

pub(super) fn max_file_bytes() -> usize {
    max_row_bytes() + GC_SWITCH_OFF.len() + 2
}

/// Longest banner a defined instance may show: the longest built-in banner, never more than
/// the banner pane holds.
pub(super) fn max_banner() -> usize {
    built_ins().iter().map(|entry| entry.banner.len()).max().unwrap_or(0).min(BANNER_DISPLAY_UNITS)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Kind<'a> {
    /// `token = opensmash, banner, host, port, code`: an OpenSmash-compatible service at an
    /// IPv4 endpoint in any range with a namespace code.
    OpenSmash { host: Ipv4Addr, port: u16, code: &'a str },
    /// `token = nso, banner`: an NSO-style stand-in; its endpoint comes from its own
    /// companion data, not from this file.
    Nso,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Error {
    TooLarge,
    NotUtf8,
    /// A line without `=` that is not a built-in token (includes an empty line).
    UnknownToken,
    DuplicateBuiltin,
    /// The `gc-switch-off` line twice.
    DuplicateSetting,
    TooManyInstances,
    /// The part after `=` holds the wrong number of comma-separated fields for its kind
    /// (five for `opensmash`, two for `nso`).
    FieldCount,
    BadToken,
    /// A defined token equals a built-in token.
    TokenIsBuiltin,
    DuplicateToken,
    /// More than one NSO-style service: two `nso` defining lines, or one together with the bare
    /// `eden-nso` line. The stand-in's companion, fixed names and TLS code are single-instance.
    SecondNso,
    UnknownKind,
    BadBanner,
    BadHost,
    BadPort,
    BadCode,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Instance<'a> {
    pub token: &'a str,
    pub banner: &'a str,
    pub kind: Kind<'a>,
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Config<'a> {
    builtins: [ServiceId; BUILT_IN_ROWS],
    builtin_count: usize,
    instances: [Option<Instance<'a>>; MAX_INSTANCES],
    instance_count: usize,
    gc_switch_off: bool,
}

impl<'a> Config<'a> {
    /// The file carries the `gc-switch-off` line.
    pub(super) fn gc_switch_off(&self) -> bool { self.gc_switch_off }

    /// Built-in services named in the file, in file order. Nintendo is not added here.
    pub(super) fn builtins(&self) -> &[ServiceId] { &self.builtins[..self.builtin_count] }

    pub(super) fn instances(&self) -> impl Iterator<Item = &Instance<'a>> {
        self.instances[..self.instance_count].iter().flatten()
    }

    /// One bit per row named by a bare token line (any row, whatever its origin).
    pub(super) fn named_mask(&self) -> u8 {
        self.builtins().iter().fold(0, |mask, id| mask | 1 << *id as u8)
    }
}

pub(super) fn parse(bytes: &[u8]) -> Result<Config<'_>, Error> {
    if bytes.len() > max_file_bytes() { return Err(Error::TooLarge); }
    let text = std::str::from_utf8(bytes).map_err(|_| Error::NotUtf8)?;
    let mut config = Config {
        builtins: [ServiceId::Nintendo; BUILT_IN_ROWS],
        builtin_count: 0,
        instances: [None; MAX_INSTANCES],
        instance_count: 0,
        gc_switch_off: false,
    };
    let mut seen = 0u8;
    let mut row_bytes = bytes.len();
    for raw in text.split_inclusive('\n') {
        let line = raw.lines().next().unwrap_or_default();
        if let Some((token, rest)) = line.split_once('=') {
            if config.instance_count == MAX_INSTANCES { return Err(Error::TooManyInstances); }
            let instance = instance(token, rest)?;
            if built_ins().iter().any(|entry| entry.token == instance.token) {
                return Err(Error::TokenIsBuiltin);
            }
            if config.instances().any(|other| other.token == instance.token) {
                return Err(Error::DuplicateToken);
            }
            config.instances[config.instance_count] = Some(instance);
            config.instance_count += 1;
        } else if line == GC_SWITCH_OFF {
            if config.gc_switch_off { return Err(Error::DuplicateSetting); }
            config.gc_switch_off = true;
            row_bytes -= raw.len();
            // An appended final setting without a newline owns the separator before it.
            if !raw.ends_with('\n') {
                let before = &text[..row_bytes];
                row_bytes -= if before.ends_with("\r\n") { 2 } else { usize::from(!before.is_empty()) };
            }
        } else {
            let entry = built_ins().iter().find(|entry| entry.token == line).ok_or(Error::UnknownToken)?;
            let bit = 1 << entry.id as u8;
            if seen & bit != 0 { return Err(Error::DuplicateBuiltin); }
            seen |= bit;
            config.builtins[config.builtin_count] = entry.id;
            config.builtin_count += 1;
        }
    }
    if row_bytes > max_row_bytes() { return Err(Error::TooLarge); }
    // Checked after the loop so every per-line error keeps its own reason.
    let nso_lines = config.instances().filter(|one| matches!(one.kind, Kind::Nso)).count();
    let bare_nso = seen & (1 << ServiceId::EdenNso as u8) != 0;
    if nso_lines > 1 || (nso_lines == 1 && bare_nso) { return Err(Error::SecondNso); }
    Ok(config)
}

/// Blanks around `=`, around each comma and at the line ends are ignored; only space and tab.
fn blank(text: &str) -> &str { text.trim_matches(|c| c == ' ' || c == '\t') }

fn instance<'a>(token: &'a str, rest: &'a str) -> Result<Instance<'a>, Error> {
    let mut fields = rest.split(',').map(blank);
    let kind = fields.next().unwrap_or_default();
    let (banner, tail) = match kind {
        "opensmash" => {
            let (Some(banner), Some(host), Some(port), Some(code), None) =
                (fields.next(), fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return Err(Error::FieldCount);
            };
            (banner, Some((host, port, code)))
        }
        "nso" => {
            let (Some(banner), None) = (fields.next(), fields.next()) else {
                return Err(Error::FieldCount);
            };
            (banner, None)
        }
        _ => return Err(Error::UnknownKind),
    };
    let token = blank(token);
    if token.is_empty()
        || token.len() > MAX_TOKEN
        || !token.bytes().all(|b| b.is_ascii_lowercase() || b == b'-')
        || token.starts_with('-')
        || token.ends_with('-')
    {
        return Err(Error::BadToken);
    }
    if banner.is_empty()
        || banner.len() > max_banner()
        || !banner.bytes().all(|b| (0x20..=0x7e).contains(&b) && b != b',')
    {
        return Err(Error::BadBanner);
    }
    let Some((host, port, code)) = tail else {
        return Ok(Instance { token, banner, kind: Kind::Nso });
    };
    let host = service_host(host).ok_or(Error::BadHost)?;
    if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) { return Err(Error::BadPort); }
    let port = port.parse::<u16>().ok().filter(|port| *port != 0).ok_or(Error::BadPort)?;
    if code.is_empty()
        || code.len() > MAX_CODE
        || code == "smash"
        || !code.bytes().all(|b| (0x21..=0x7e).contains(&b))
    {
        return Err(Error::BadCode);
    }
    Ok(Instance { token, banner, kind: Kind::OpenSmash { host, port, code } })
}

/// The same rule as `InternalService::parse` (src/relay/quickplay.rs): a dotted IPv4 unicast
/// address in any range (operator order 2026-12-20, coordinator Ruling 502). A name never
/// parses, so no Nintendo name can become a relay host. A test pins both to the same answers.
fn service_host(text: &str) -> Option<Ipv4Addr> {
    text.parse::<Ipv4Addr>().ok().filter(|ip| crate::relay::unicast(*ip))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::relay::quickplay::InternalService;
    use super::super::EnabledServices;

    const LINE: &str = "lab = opensmash, Lab Online, 10.0.0.7, 39421, LabCode";

    fn ok(text: &str) -> Config<'_> { parse(text.as_bytes()).unwrap() }
    fn err(text: &str) -> Error { parse(text.as_bytes()).unwrap_err() }
    /// Rows 0..5 are Nintendo, Eden NSO, mock OpenSmash, OpenSmash, Pando; the built-ins are
    /// bits 0, 3 and 4.
    const BUILT_INS: u16 = 0b1_1001;
    fn enabled(bytes: &[u8]) -> u16 { EnabledServices::read(bytes).0 }
    /// Independent oracle for a file of bare tokens: the built-ins plus each named development row.
    fn expected(text: &str) -> Option<u16> {
        let mut mask = BUILT_INS;
        let mut seen = Vec::new();
        for line in text.lines() {
            let bit = match line {
                "nintendo" => 0b0001, "eden-nso" => 0b0010, "opensmash-mock" => 0b0100,
                "opensmash-official" => 0b1000, "pando" => 0b1_0000, _ => return None,
            };
            if seen.contains(&line) { return None; }
            seen.push(line);
            mask |= bit & !BUILT_INS;
        }
        Some(mask)
    }

    #[test]
    fn a_defined_instance_is_read_with_every_field() {
        let config = ok(LINE);
        let all: Vec<_> = config.instances().copied().collect();
        assert_eq!(all, [Instance {
            token: "lab", banner: "Lab Online",
            kind: Kind::OpenSmash { host: Ipv4Addr::new(10, 0, 0, 7), port: 39421, code: "LabCode" },
        }]);
        assert!(config.builtins().is_empty());
    }

    #[test]
    fn an_nso_instance_has_a_token_and_a_banner_only() {
        let config = ok("dev-nso = nso, Dev NSO");
        let all: Vec<_> = config.instances().copied().collect();
        assert_eq!(all, [Instance { token: "dev-nso", banner: "Dev NSO", kind: Kind::Nso }]);
        assert_eq!(ok("dev-nso=nso,Dev NSO\r\n").instances().count(), 1);
        assert_eq!(ok(" dev-nso \t= nso ,\t Dev NSO ").instances().next().unwrap().banner, "Dev NSO");
        // Both kinds in one file, in file order, counted together against the limit.
        let both = ok("a = nso, A\nb = opensmash, B, 10.0.0.7, 1, c\nc = opensmash, C, 10.0.0.7, 1, c\nd = opensmash, D, 10.0.0.7, 1, c");
        let kinds: Vec<_> = both.instances().map(|i| matches!(i.kind, Kind::Nso)).collect();
        assert_eq!(kinds, [true, false, false, false]);
        assert_eq!(err("a = nso, A\nb = nso, B\nc = nso, C\nd = nso, D\ne = nso, E"), Error::TooManyInstances);
        assert_eq!(err("a = nso, A\nb = nso, B\nc = nso, C\nd = opensmash, D, 10.0.0.7, 1, c\ne = nso, E"),
                   Error::TooManyInstances);
    }

    #[test]
    fn nso_and_opensmash_lines_need_exactly_their_own_fields() {
        for text in ["a = nso", "a = nso, A, 10.0.0.7", "a = nso, A, 10.0.0.7, 1, c", "a = nso, A,", "a = nso, , ",
                     "a = opensmash, A", "a = opensmash, A, 10.0.0.7, 1", "a = opensmash, A, 10.0.0.7, 1, c,"] {
            assert_eq!(err(text), Error::FieldCount, "{text:?}");
        }
        for text in ["a = , A", "a = NSO, A", "a = nso2, A", "a =", "a = eden-nso, A"] {
            assert_eq!(err(text), Error::UnknownKind, "{text:?}");
        }
        // The kind is read first, so a bad token on an nso line still fails on the token.
        assert_eq!(err("A = nso, A"), Error::BadToken);
        assert_eq!(err("a = nso, "), Error::BadBanner);
        let long = "B".repeat(22);
        assert_eq!(err(&format!("a = nso, {long}")), Error::BadBanner);
        assert_eq!(err("a = nso, A\u{e9}"), Error::BadBanner);
    }
    #[test]
    fn nso_tokens_cannot_repeat_a_built_in_or_another_definition() {
        for builtin in ["nintendo", "eden-nso", "opensmash-mock", "opensmash-official"] {
            assert_eq!(err(&format!("{builtin} = nso, B")), Error::TokenIsBuiltin, "{builtin}");
            assert_eq!(err(&format!("{builtin}\n{builtin} = nso, B")), Error::TokenIsBuiltin, "{builtin}");
        }
        assert_eq!(err("a = nso, A\na = nso, B"), Error::DuplicateToken);
        assert_eq!(err("a = nso, A\na = opensmash, B, 10.0.0.7, 1, c"), Error::DuplicateToken);
        assert_eq!(err("a = opensmash, B, 10.0.0.7, 1, c\na = nso, A"), Error::DuplicateToken);
    }

    #[test]
    fn at_most_one_nso_style_service_per_file() {
        // Two nso lines, in any position among other lines.
        for text in ["a = nso, A\nb = nso, B", "a = nso, A\nb = opensmash, B, 10.0.0.7, 1, c\nc = nso, C",
                     "a = nso, A\nnintendo\nb = nso, B"] {
            assert_eq!(err(text), Error::SecondNso, "{text:?}");
        }
        // One nso line together with the bare eden-nso line, either order.
        for text in ["eden-nso\na = nso, A", "a = nso, A\neden-nso", "a = nso, A\nopensmash-mock\neden-nso"] {
            assert_eq!(err(text), Error::SecondNso, "{text:?}");
        }
        // One nso line alone, or with other bare tokens and opensmash lines, is fine; so is the
        // bare line alone and many opensmash lines.
        for text in ["a = nso, A", "a = nso, A\nopensmash-mock\nnintendo", "a = nso, A\nb = opensmash, B, 10.0.0.7, 1, c",
                     "eden-nso\nb = opensmash, B, 10.0.0.7, 1, c"] {
            ok(text);
        }
        // Per-line errors keep their own reason.
        assert_eq!(err("a = nso, A\nb = nso, "), Error::BadBanner);
        assert_eq!(err("a = nso, A\na = nso, B"), Error::DuplicateToken);
    }

    #[test]
    fn built_ins_keep_file_order_and_mix_with_instances_in_any_order() {
        let text = format!("opensmash-official\n{LINE}\nnintendo\r\neden-nso\nlab-two = opensmash, B, 192.168.1.2, 1, c\n");
        let config = ok(&text);
        assert_eq!(config.builtins(), [ServiceId::OpenSmash, ServiceId::Nintendo, ServiceId::EdenNso]);
        let tokens: Vec<_> = config.instances().map(|i| i.token).collect();
        assert_eq!(tokens, ["lab", "lab-two"]);
        assert!(ok("").builtins().is_empty());
        assert_eq!(ok("").named_mask(), 0);
    }

    #[test]
    fn blanks_around_equals_and_commas_are_ignored_and_nowhere_else() {
        for text in [
            "lab=opensmash,Lab Online,10.0.0.7,39421,LabCode",
            "  lab \t=\t opensmash ,  Lab Online  ,\t10.0.0.7 , 39421 ,LabCode  \r\n",
        ] {
            let config = ok(text);
            let one = config.instances().next().unwrap();
            assert_eq!((one.token, one.banner), ("lab", "Lab Online"));
        }
        // Inside a field a blank stays: two words in a banner keep their space.
        assert_eq!(ok("lab = opensmash, A  B, 10.0.0.7, 1, c").instances().next().unwrap().banner, "A  B");
        // Built-in lines get no blank handling, as before.
        for text in [" nintendo", "nintendo ", "eden-nso\t"] { assert_eq!(err(text), Error::UnknownToken); }
        // A tab inside a banner is a control character.
        assert_eq!(err("lab = opensmash, A\tB, 10.0.0.7, 1, c"), Error::BadBanner);
        // An inner blank in the token, host, port or code is refused.
        assert_eq!(err("a b = opensmash, B, 10.0.0.7, 1, c"), Error::BadToken);
        assert_eq!(err("lab = opensmash, B, 10.0.0.7, 1 2, c"), Error::BadPort);
        assert_eq!(err("lab = opensmash, B, 10.0.0.7, 1, c d"), Error::BadCode);
    }

    #[test]
    fn line_endings_and_blank_lines_follow_the_existing_reader() {
        // `str::lines`: LF or CRLF, a final line end is optional, a bare CR is not one.
        for text in ["lab = opensmash, B, 10.0.0.7, 1, c", "lab = opensmash, B, 10.0.0.7, 1, c\n",
                     "lab = opensmash, B, 10.0.0.7, 1, c\r\n"] {
            assert_eq!(ok(text).instances().count(), 1);
        }
        assert_eq!(err("lab = opensmash, B, 10.0.0.7, 1, c\r"), Error::BadCode);
        for text in ["\n", "nintendo\n\n", "\nnintendo", "nintendo\n\neden-nso", "nintendo\r\n\r\n",
                     "lab = opensmash, B, 10.0.0.7, 1, c\n\n"] {
            assert_eq!(err(text), Error::UnknownToken, "{text:?}");
        }
        assert_eq!(err("nintendo\reden-nso"), Error::UnknownToken);
    }

    #[test]
    fn every_error_reason_is_reachable() {
        assert_eq!(parse(&[b'n'; 4096]), Err(Error::TooLarge));
        assert_eq!(parse(b"nintendo\n\xff"), Err(Error::NotUtf8));
        assert_eq!(err("unknown"), Error::UnknownToken);
        assert_eq!(err("nintendo\nnintendo"), Error::DuplicateBuiltin);
        let four = ["a", "b", "c", "d", "e"].map(|t| format!("{t} = opensmash, B, 10.0.0.7, 1, c\n")).concat();
        assert_eq!(err(&four), Error::TooManyInstances);
        for text in ["lab = opensmash, B, 10.0.0.7, 1", "lab = opensmash, B, 10.0.0.7, 1, c, d",
                     "lab = opensmash, B, C, 10.0.0.7, 1, c"] {
            assert_eq!(err(text), Error::FieldCount, "{text:?}");
        }
        let long = "a".repeat(MAX_TOKEN + 1);
        for token in ["", "Lab", "lab1", "-lab", "lab-", "la_b", "l\u{e9}b", long.as_str()] {
            assert_eq!(err(&format!("{token} = opensmash, B, 10.0.0.7, 1, c")), Error::BadToken, "{token:?}");
        }
        assert_eq!(err("nintendo = opensmash, B, 10.0.0.7, 1, c"), Error::TokenIsBuiltin);
        assert_eq!(err("lab = opensmash, B, 10.0.0.7, 1, c\nlab = opensmash, B, 10.0.0.8, 2, d"), Error::DuplicateToken);
        for kind in ["", "OpenSmash", "eden", "opensmash2"] {
            assert_eq!(err(&format!("lab = {kind}, B, 10.0.0.7, 1, c")), Error::UnknownKind, "{kind:?}");
        }
        assert_eq!(err("lab = opensmash, , 10.0.0.7, 1, c"), Error::BadBanner);
        assert_eq!(err("lab = opensmash, B, lab.example, 1, c"), Error::BadHost);
        assert_eq!(err("lab = opensmash, B, 10.0.0.7, 0, c"), Error::BadPort);
        assert_eq!(err("lab = opensmash, B, 10.0.0.7, 1, "), Error::BadCode);
    }

    #[test]
    fn duplicates_are_refused_in_every_pairing() {
        // built-in / built-in
        assert_eq!(err("eden-nso\neden-nso"), Error::DuplicateBuiltin);
        // built-in / defined, whichever comes first, and a defined token equal to a built-in
        // even when that built-in is not listed.
        for text in ["opensmash-mock = opensmash, B, 10.0.0.7, 1, c", "eden-nso\neden-nso = opensmash, B, 10.0.0.7, 1, c",
                     "opensmash-official = opensmash, B, 10.0.0.7, 1, c\nopensmash-official"] {
            assert_eq!(err(text), Error::TokenIsBuiltin, "{text:?}");
        }
        // defined / defined, also when only their other fields differ
        assert_eq!(err("a = opensmash, X, 10.0.0.7, 1, c\na = opensmash, Y, 10.0.0.9, 2, d"), Error::DuplicateToken);
        // Same endpoint and banner under two tokens is a different instance: not refused here.
        assert_eq!(ok("a = opensmash, X, 10.0.0.7, 1, c\nb = opensmash, X, 10.0.0.7, 1, c").instances().count(), 2);
    }

    #[test]
    fn limits_hold_at_the_boundary_and_fail_one_past() {
        let line = |token: &str, banner: &str, port: &str, code: &str| format!("{token} = opensmash, {banner}, 10.0.0.7, {port}, {code}");
        // token
        let token = "a".repeat(MAX_TOKEN);
        ok(&line(&token, "B", "1", "c"));
        assert_eq!(err(&line(&format!("{token}a"), "B", "1", "c")), Error::BadToken);
        // banner: the longest built-in banner is the limit, one past is refused
        let longest = built_ins().iter().map(|entry| entry.banner.len()).max().unwrap();
        assert_eq!((max_banner(), longest), (21, 21));
        ok(&line("t", &"B".repeat(21), "1", "c"));
        assert_eq!(err(&line("t", &"B".repeat(22), "1", "c")), Error::BadBanner);
        assert!(max_banner() <= BANNER_DISPLAY_UNITS);
        // port
        ok(&line("t", "B", "1", "c"));
        ok(&line("t", "B", "65535", "c"));
        assert_eq!(err(&line("t", "B", "65536", "c")), Error::BadPort);
        assert_eq!(err(&line("t", "B", "0", "c")), Error::BadPort);
        // code
        ok(&line("t", "B", "1", &"c".repeat(MAX_CODE)));
        assert_eq!(err(&line("t", "B", "1", &"c".repeat(MAX_CODE + 1))), Error::BadCode);
        // instances
        let n = |count: usize| (0..count).map(|i| format!("{} = opensmash, B, 10.0.0.7, 1, c\n", ["a", "b", "c", "d", "e"][i])).collect::<String>();
        assert_eq!(ok(&n(MAX_INSTANCES)).instances().count(), 4);
        assert_eq!(err(&n(MAX_INSTANCES + 1)), Error::TooManyInstances);
        // file size: the exact bound is accepted, one byte more is not
        let bound = max_file_bytes();
        // The built-in lines grew by "pando\r\n" (7 bytes) when Pando became a built-in row.
        assert_eq!(bound, 63 + 15 + 4 * 162);
        let mut padded = b"nintendo\n".to_vec();
        padded.resize(bound, b' ');
        assert_eq!(parse(&padded), Err(Error::UnknownToken)); // read in full, refused for its content
        padded.push(b' ');
        assert_eq!(parse(&padded), Err(Error::TooLarge));
        // A full file of maximal lines fits the bound.
        let maximal = format!("{}\n", line(&token, &"B".repeat(21), "65535", &"c".repeat(MAX_CODE)));
        let everything = format!("nintendo\r\neden-nso\r\nopensmash-mock\r\nopensmash-official\r\npando\r\ngc-switch-off\r\n{}", maximal.clone()
            + &maximal.replace(&token, &"b".repeat(MAX_TOKEN))
            + &maximal.replace(&token, &"c".repeat(MAX_TOKEN))
            + &maximal.replace(&token, &"d".repeat(MAX_TOKEN)));
        assert!(everything.len() <= bound);
        let config = ok(&everything);
        assert_eq!((config.builtins().len(), config.instances().count()), (5, 4));
        assert!(config.gc_switch_off());
    }

    #[test]
    fn the_gc_switch_line_is_a_setting_and_enables_no_service() {
        // Absent: the hold stays on. Present once, anywhere, with either line end: off.
        for text in ["", "nintendo", "eden-nso\nopensmash-mock", LINE] {
            assert!(!ok(text).gc_switch_off(), "{text:?}");
        }
        for text in ["gc-switch-off", "gc-switch-off\r\n", "eden-nso\ngc-switch-off\n",
                     "gc-switch-off\neden-nso", "lab = nso, Lab\ngc-switch-off"] {
            assert!(ok(text).gc_switch_off(), "{text:?}");
        }
        // It names no row and changes no row a file enables.
        assert_eq!(ok("gc-switch-off").named_mask(), 0);
        assert!(ok("gc-switch-off").builtins().is_empty());
        assert_eq!(enabled(b"gc-switch-off"), BUILT_INS);
        assert_eq!(enabled(b"eden-nso\ngc-switch-off"), enabled(b"eden-nso"));
        // Exact text only, once, and never a token for a defined instance's kind.
        assert_eq!(err("gc-switch-off\ngc-switch-off"), Error::DuplicateSetting);
        for text in ["gc-switch-on", " gc-switch-off", "gc-switch-off ", "Gc-Switch-Off"] {
            assert_eq!(err(text), Error::UnknownToken, "{text:?}");
        }
        assert_eq!(err("lab = gc-switch-off, A"), Error::UnknownKind);
    }

    #[test]
    fn a_preexisting_instance_named_like_the_setting_is_still_a_service() {
        let row = "gc-switch-off = nso, A";
        let old = ok(row);
        assert!(!old.gc_switch_off());
        assert_eq!(old.instances().next().unwrap().token, "gc-switch-off");
        let both = format!("{row}\ngc-switch-off");
        let accepted = ok(&both);
        assert!(accepted.gc_switch_off());
        assert!(accepted.instances().eq(old.instances()));
    }

    #[test]
    fn the_setting_does_not_let_a_previously_oversize_file_enable_a_service() {
        // The row limit (56 + 4 * 162 before Pando's built-in line, 63 + 4 * 162 since).
        let old_limit = max_row_bytes();
        assert_eq!(old_limit, 63 + 4 * 162);
        let mut text = format!("eden-nso\n{LINE}");
        text.push_str(&" ".repeat(old_limit - text.len()));
        assert!(parse(text.as_bytes()).is_ok());
        for separator in ["\n", "\r\n"] {
            assert!(ok(&format!("{text}{separator}gc-switch-off")).gc_switch_off());
            assert!(ok(&format!("gc-switch-off{separator}{text}")).gc_switch_off());
        }
        text.push(' ');
        assert_eq!(enabled(text.as_bytes()), BUILT_INS);
        assert_eq!(enabled(format!("gc-switch-off\n{text}").as_bytes()), BUILT_INS);
    }

    #[test]
    fn banner_rejects_commas_controls_and_non_ascii() {
        for banner in ["A\u{1}B", "A\u{7f}B", "Caf\u{e9}", "A\u{0}B", "A\u{200b}B"] {
            assert_eq!(err(&format!("lab = opensmash, {banner}, 10.0.0.7, 1, c")), Error::BadBanner, "{banner:?}");
        }
        // a comma splits the field: six fields, refused as a field-count error
        assert_eq!(err("lab = opensmash, A,B, 10.0.0.7, 1, c"), Error::FieldCount);
        ok("lab = opensmash, A-b_c (1)!, 10.0.0.7, 1, c");
    }

    #[test]
    fn port_is_plain_digits_and_code_is_printable() {
        for port in ["+80", "-1", "8 0", "0x50", "", "1e3", "٣"] {
            assert_eq!(err(&format!("lab = opensmash, B, 10.0.0.7, {port}, c")), Error::BadPort, "{port:?}");
        }
        assert!(matches!(ok("lab = opensmash, B, 10.0.0.7, 0080, c").instances().next().unwrap().kind, Kind::OpenSmash { port: 80, .. }));
        for code in ["smash", "a\u{0}b", "a\u{1}b", "caf\u{e9}"] {
            assert_eq!(err(&format!("lab = opensmash, B, 10.0.0.7, 1, {code}")), Error::BadCode, "{code:?}");
        }
        // Case matters and only the exact namespace literal is refused, as in InternalService.
        ok("lab = opensmash, B, 10.0.0.7, 1, Smash");
        ok("lab = opensmash, B, 10.0.0.7, 1, smash2");
    }

    fn internal_accepts(host: &str, port: &str, code: &str) -> bool {
        let config = format!(r#"{{"service":"opensmash-internal-v060","host":"{host}","port":{port},"code":"{code}"}}"#);
        InternalService::parse(config.as_bytes()).is_ok()
    }

    #[test]
    fn the_host_rule_gives_the_same_answers_as_internal_service() {
        let hosts = [
            // private IPv4
            "10.0.0.1", "10.255.255.254", "172.16.0.1", "172.31.255.255", "192.168.0.1", "192.168.255.255",
            // public, special and reserved IPv4: accepted by both too since Ruling 502, except
            // the unspecified, broadcast and multicast addresses nothing can be sent to
            "9.255.255.255", "11.0.0.1", "172.15.255.255", "172.32.0.1", "192.167.255.255", "192.169.0.1",
            "8.8.8.8", "1.1.1.1", "127.0.0.1", "169.254.1.1", "0.0.0.0", "255.255.255.255", "100.64.0.1",
            "224.0.0.1", "192.0.2.1", "198.51.100.1", "203.0.113.1",
            // forms that are not a plain dotted quad
            "010.0.0.1", "10.0.0", "10.0.0.1.1", "10.0.0.256", "10.0.0.1:80", "0xa.0.0.1", "167772161",
            "10.0.0.1 ", " 10.0.0.1", "", "10.0.0.-1", "+10.0.0.1",
            // hostnames and IPv6
            "localhost", "lab.example", "example.com", "::1", "::", "fe80::1", "fd00::1",
            "::ffff:10.0.0.1", "::ffff:192.168.1.1", "[::1]", "2001:db8::1",
        ];
        for host in hosts {
            let mine = service_host(host).is_some();
            assert_eq!(mine, internal_accepts(host, "1", "c"), "{host:?}");
            // And the same answer through the whole line.
            let trimmed = host.trim_matches(|c| c == ' ' || c == '\t');
            let whole = parse(format!("lab = opensmash, B, {host}, 1, c").as_bytes()).is_ok();
            assert_eq!(whole,service_host(trimmed).is_some() && !host.contains(','), "{host:?}");
        }
        // Any range is a host (operator order 2026-12-20, Ruling 502).
        for host in ["8.8.8.8", "203.0.113.1", "127.0.0.1", "169.254.1.1", "100.64.0.1"] {
            assert!(service_host(host).is_some(), "{host}");
        }
        // Reject classes, named: not a dotted IPv4 literal, or nothing can be sent to it.
        for host in ["localhost", "lab.example", "::1", "::ffff:10.0.0.1", "10.0.0.256", "0.0.0.0",
                     "255.255.255.255", "224.0.0.1"] {
            assert_eq!(err(&format!("lab = opensmash, B, {host}, 1, c")), Error::BadHost, "{host}");
        }
    }

    #[test]
    fn port_and_code_never_accept_what_internal_service_refuses() {
        for port in ["0", "1", "80", "65535", "65536", "99999", "-1", "+80", "1.5", "", "٣"] {
            let line = parse(format!("lab = opensmash, B, 10.0.0.7, {port}, c").as_bytes()).is_ok();
            if line { assert!(internal_accepts("10.0.0.7", port, "c"), "port {port:?}"); }
        }
        let (at, past) = ("c".repeat(32), "c".repeat(33));
        for code in ["a", "smash", "Smash", at.as_str(), past.as_str(), "a b", "caf\u{e9}", ""] {
            let line = parse(format!("lab = opensmash, B, 10.0.0.7, 1, {code}").as_bytes()).is_ok();
            if line { assert!(internal_accepts("10.0.0.7", "1", code), "code {code:?}"); }
        }
        // Where the two agree on the plain cases.
        for (port, code, same) in [("1", "c", true), ("0", "c", false), ("1", "smash", false), ("65536", "c", false)] {
            let line = parse(format!("lab = opensmash, B, 10.0.0.7, {port}, {code}").as_bytes()).is_ok();
            assert_eq!((line, internal_accepts("10.0.0.7", port, code)), (same, same));
        }
    }

    #[test]
    fn a_file_of_bare_tokens_enables_the_built_ins_plus_the_named_development_rows() {
        let valid: [&[u8]; 14] = [
            b"", b"nintendo", b"nintendo\n", b"eden-nso", b"opensmash-mock\n", b"opensmash-official\r\n",
            b"opensmash-official\r\nnintendo\r\nopensmash-mock\r\neden-nso", b"eden-nso\nopensmash-mock\n",
            b"opensmash-mock\nopensmash-official\nnintendo\neden-nso\n", b"nintendo\r\neden-nso\r\n",
            b"opensmash-mock\r\n", b"eden-nso\r\nopensmash-official", b"nintendo\nopensmash-official\n",
            b"opensmash-official\nopensmash-mock\neden-nso\nnintendo\r\n",
        ];
        for bytes in valid {
            let config = parse(bytes).unwrap_or_else(|e| panic!("{bytes:?}: {e:?}"));
            let text = std::str::from_utf8(bytes).unwrap();
            assert_eq!(enabled(bytes), expected(text).unwrap(), "{bytes:?}");
            assert!(enabled(bytes) & BUILT_INS == BUILT_INS, "{bytes:?}");
            assert_eq!(config.instances().count(), 0);
        }
    }

    #[test]
    fn a_refused_file_leaves_the_built_ins_only() {
        let invalid: [&[u8]; 18] = [
            b"opensmash-mock\nunknown", b"eden-nso\neden-nso", b"eden-nso\n\nopensmash-mock", b"eden-nso\n\xff",
            &[b'x'; 256], b"\n", b" nintendo", b"nintendo \n", b"NINTENDO", b"nintendo\nnintendo",
            b"nintendo\reden-nso", b"nintendo\n\n", b"\nnintendo", b"nintendo,eden-nso", b"nintendo\0",
            b"opensmash-official\nopensmash-official", b"eden-nso\r\r\n", b"opensmash\n",
        ];
        for bytes in invalid {
            assert!(parse(bytes).is_err(), "{bytes:?}");
            assert_eq!(enabled(bytes), BUILT_INS, "{bytes:?}");
        }
        // Every file of only bare token lines: accepted exactly when the oracle accepts it.
        let tokens = ["nintendo", "eden-nso", "opensmash-mock", "opensmash-official", "bogus", ""];
        for a in tokens { for b in tokens { for c in tokens {
            for separator in ["\n", "\r\n"] {
                let text = format!("{a}{separator}{b}{separator}{c}");
                match (parse(text.as_bytes()), expected(&text)) {
                    (Ok(_), Some(mask)) => assert_eq!(enabled(text.as_bytes()), mask, "{text:?}"),
                    (Err(_), None) => assert_eq!(enabled(text.as_bytes()), BUILT_INS, "{text:?}"),
                    (parsed, oracle) => panic!("{text:?}: {parsed:?} vs {oracle:?}"),
                }
            }
        }}}
    }

    #[test]
    fn built_ins_are_always_enabled_and_a_bare_built_in_line_changes_nothing() {
        assert_eq!(enabled(b"eden-nso"), BUILT_INS | 0b0010);
        assert_eq!(ok("eden-nso").named_mask(), 0b0010);
        assert_eq!(ok(LINE).named_mask(), 0);
        assert_eq!(enabled(LINE.as_bytes()), BUILT_INS);
        for bare in ["nintendo", "opensmash-official", "nintendo\nopensmash-official"] {
            assert_eq!(enabled(bare.as_bytes()), BUILT_INS, "{bare:?}");
        }
    }
}
