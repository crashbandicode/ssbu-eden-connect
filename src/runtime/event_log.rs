//! Appends SSC event lines to `sd:/ultimate/smash-switch-connect/events.log`, so a run leaves a
//! record that Eden does not keep. Only the install entry and SSC's own threads may call
//! `append`: it opens a file, so it never runs inside a game hook or on a game thread.
use std::{
    fs::OpenOptions,
    io::{self, Write},
    path::Path,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

/// Maximum file length, including the next line.
pub(super) const CAP: u64 = 256 * 1024;

/// A line that fits exactly stays in the file.
pub(super) fn start_over(len: u64, incoming: u64) -> bool {
    len.saturating_add(incoming) > CAP
}

/// Writes `[ms since boot] text\n` into `buf`, cutting the text to fit and turning line breaks
/// into spaces. Returns the byte count, or 0 when not even the stamp fits.
pub(super) fn format_line(buf: &mut [u8], ms: u64, msg: &str) -> usize {
    let mut cursor = io::Cursor::new(&mut *buf);
    if write!(cursor, "[{ms:>8}] ").is_err() {
        return 0;
    }
    let head = cursor.position() as usize;
    if head >= buf.len() {
        return 0;
    }
    let mut n = msg.len().min(buf.len() - head - 1);
    while !msg.is_char_boundary(n) {
        n -= 1;
    }
    buf[head..head + n].copy_from_slice(&msg.as_bytes()[..n]);
    for byte in &mut buf[head..head + n] {
        if matches!(*byte, b'\n' | b'\r') {
            *byte = b' ';
        }
    }
    buf[head + n] = b'\n';
    head + n + 1
}

/// Start over before writing a line that would cross the cap.
/// The Switch handle grows only when opened with write (the std there adds append).
pub(super) fn append_to(path: &Path, line: &[u8]) -> io::Result<()> {
    let incoming = line.len() as u64;
    if incoming > CAP {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    if start_over(file.metadata()?.len(), incoming) {
        drop(file);
        file = OpenOptions::new().create(true).write(true).truncate(true).open(path)?;
    }
    file.write_all(line)
}

/// `visit_closed kind=<ErrorKind>` plus ` os=<code>` for an OS error. No message text.
pub(super) fn visit_closed(kind: io::ErrorKind, os: Option<i32>) -> String {
    io_line("visit_closed", kind, os)
}

/// `open_failed kind=<ErrorKind>` plus ` os=<code>`: the error behind a private open's status text.
pub(super) fn open_failed(kind: io::ErrorKind, os: Option<i32>) -> String {
    io_line("open_failed", kind, os)
}

/// What a park still waited for when the switch limit ran out. `phase` is the park
/// phase number, `inventory` the old owner's census (sends sealed, sockets, TLS
/// objects, clients), `native` the owner tick's witness bits (0: the tick took no sample).
pub(super) fn park_timeout(
    phase: u32, inventory: Option<(bool, usize, usize, usize)>, workers_drained: bool, native: u32,
) -> String {
    let workers = u8::from(workers_drained);
    match inventory {
        Some((sealed, sockets, tls, clients)) => format!(
            "park_timeout phase={phase} sealed={} sockets={sockets} tls={tls} clients={clients} workers={workers} native={native:#x}",
            u8::from(sealed)
        ),
        None => format!("park_timeout phase={phase} inventory=unknown workers={workers} native={native:#x}"),
    }
}

fn io_line(event: &str, kind: io::ErrorKind, os: Option<i32>) -> String {
    match os {
        Some(code) => format!("{event} kind={kind:?} os={code}"),
        None => format!("{event} kind={kind:?}"),
    }
}

// The last status text that was logged, as an FNV-1a hash (0 until the first one).
static LAST_STATUS: AtomicU64 = AtomicU64::new(0);

fn changed(last: &AtomicU64, text: &str) -> bool {
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    for byte in text.bytes() {
        hash = (hash ^ u64::from(byte)).wrapping_mul(0x0100_0000_01b3);
    }
    last.swap(hash, Relaxed) != hash
}

/// True when `text` differs from the status text logged last.
pub(super) fn status_changed(text: &str) -> bool {
    changed(&LAST_STATUS, text)
}

/// The socket calls whose errors are counted.
const CALLS: [&str; 5] = ["socket", "bind", "sendto", "recvfrom", "close"];
/// Distinct (call, code) pairs kept per visit; errors past that are counted together.
const PAIRS: usize = 8;

/// Socket errors since the last summary. The first of each (call, code) pair becomes one line,
/// later ones are only counted, and `summary` gives the counts when a visit ends. `record` is
/// a few atomic steps, so any thread may call it; the other two are for the worker.
pub(super) struct SocketErrors {
    // 0 is empty; else bit 40 set, the call index in bits 32..40 and the code in the low 32.
    keys: [AtomicU64; PAIRS],
    counts: [AtomicU64; PAIRS],
    // One bit for each slot whose first line was written.
    written: AtomicU64,
    more: AtomicU64,
}

impl SocketErrors {
    pub(super) const fn new() -> Self {
        Self {
            keys: [const { AtomicU64::new(0) }; PAIRS],
            counts: [const { AtomicU64::new(0) }; PAIRS],
            written: AtomicU64::new(0),
            more: AtomicU64::new(0),
        }
    }

    pub(super) fn record(&self, call: &str, code: Option<i32>) {
        let Some(call) = CALLS.iter().position(|known| *known == call) else { return };
        let key = 1 << 40 | (call as u64) << 32 | u64::from(code.unwrap_or(0) as u32);
        for (slot, count) in self.keys.iter().zip(&self.counts) {
            let held = match slot.compare_exchange(0, key, Relaxed, Relaxed) {
                Ok(_) => key,
                Err(held) => held,
            };
            if held == key {
                count.fetch_add(1, Relaxed);
                return;
            }
        }
        self.more.fetch_add(1, Relaxed);
    }

    fn name(key: u64) -> (&'static str, i32) {
        (CALLS.get((key >> 32 & 0xff) as usize).copied().unwrap_or("?"), key as u32 as i32)
    }

    /// Calls `line` once for each pair that has no line yet.
    pub(super) fn first_lines(&self, mut line: impl FnMut(&str)) {
        for (index, slot) in self.keys.iter().enumerate() {
            let key = slot.load(Relaxed);
            let bit = 1 << index;
            if key != 0 && self.written.fetch_or(bit, Relaxed) & bit == 0 {
                let (call, code) = Self::name(key);
                line(&format!("socket_error call={call} errno={code}"));
            }
        }
    }

    /// `socket_errors call/code=count ...` for this visit, or `None` when there were none.
    /// The table is empty afterwards. An error recorded during this call may be counted in
    /// the next summary instead.
    pub(super) fn summary(&self) -> Option<String> {
        let mut text = String::new();
        for (slot, count) in self.keys.iter().zip(&self.counts) {
            let key = slot.swap(0, Relaxed);
            let n = count.swap(0, Relaxed);
            if key != 0 {
                let (call, code) = Self::name(key);
                text.push_str(&format!(" {call}/{code}={n}"));
            }
        }
        let more = self.more.swap(0, Relaxed);
        if more != 0 {
            text.push_str(&format!(" more={more}"));
        }
        self.written.store(0, Relaxed);
        (!text.is_empty()).then(|| format!("socket_errors{text}"))
    }
}

#[cfg(target_os = "switch")]
pub(super) use card::append;

#[cfg(target_os = "switch")]
mod card {
    use std::{sync::atomic::{AtomicBool, Ordering::{Acquire, Relaxed, Release}}, time::Duration};

    const PATH: &str = "sd:/ultimate/smash-switch-connect/events.log";
    const LINE_MAX: usize = 512;

    // Appends from different plugin threads must not interleave or race the cap.
    static BUSY: AtomicBool = AtomicBool::new(false);
    struct Turn;
    impl Turn {
        fn take() -> Self {
            // Sleep, not spin: the holder is in an SD write and may share this core.
            while BUSY.compare_exchange(false, true, Acquire, Relaxed).is_err() {
                std::thread::sleep(Duration::from_millis(1));
            }
            Turn
        }
    }
    impl Drop for Turn {
        fn drop(&mut self) {
            BUSY.store(false, Release);
        }
    }

    /// Milliseconds since the console booted (system tick at 19.2 MHz).
    fn now_ms() -> u64 {
        (unsafe { skyline::nn::os::GetSystemTick() } as u64) / 19_200
    }

    /// Plugin threads only. A failed open or write is dropped without a trace.
    pub(in crate::runtime) fn append(msg: &str) {
        let mut line = [0u8; LINE_MAX];
        let n = super::format_line(&mut line, now_ms(), msg);
        if n == 0 {
            return;
        }
        let _turn = Turn::take();
        let _ = super::append_to(std::path::Path::new(PATH), &line[..n]);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, path::PathBuf};

    fn temp(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("ssc-events-log-{}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();
        let path = dir.join(name);
        let _ = fs::remove_file(&path);
        path
    }

    fn line(ms: u64, msg: &str) -> Vec<u8> {
        let mut buf = [0u8; 512];
        let n = format_line(&mut buf, ms, msg);
        buf[..n].to_vec()
    }

    #[test]
    fn line_has_a_stamp_the_text_and_one_newline() {
        assert_eq!(line(123_456, "leave"), b"[  123456] leave\n");
        assert_eq!(line(7, "join"), b"[       7] join\n");
        assert_eq!(line(123_456_789, "x"), b"[123456789] x\n");
    }

    #[test]
    fn line_is_cut_to_the_buffer_and_keeps_one_line() {
        let mut small = [0u8; 16];
        let n = format_line(&mut small, 1, "abcdefghijklmnop");
        assert_eq!(&small[..n], b"[       1] abcd\n");
        assert_eq!(n, 16);
        // A multi-byte character is never cut in half.
        let n = format_line(&mut small, 1, "abc\u{e9}\u{e9}");
        assert_eq!(&small[..n], "[       1] abc\n".as_bytes());
        // Line breaks inside the text become spaces.
        assert_eq!(line(1, "a\r\nb"), b"[       1] a  b\n");
        // No room even for the stamp.
        let mut tiny = [0u8; 5];
        assert_eq!(format_line(&mut tiny, 1, "x"), 0);
        let mut stamp_only = [0u8; 11];
        assert_eq!(format_line(&mut stamp_only, 1, "x"), 0);
    }

    #[test]
    fn cap_decision_at_the_boundary() {
        assert_eq!(CAP, 262_144);
        assert!(!start_over(0, CAP));
        assert!(!start_over(CAP - 1, 1));
        assert!(start_over(CAP - 1, 2));
        assert!(start_over(CAP, 1));
        assert!(start_over(u64::MAX, 1));
    }

    #[test]
    fn append_adds_below_the_cap() {
        let path = temp("below.log");
        fs::write(&path, vec![b'a'; 262_140]).unwrap();
        append_to(&path, b"new\n").unwrap();
        let text = fs::read(&path).unwrap();
        assert_eq!(text.len(), CAP as usize);
        assert_eq!(&text[262_140..], b"new\n");
    }

    #[test]
    fn an_oversize_line_is_rejected_without_replacing_the_file() {
        let path = temp("oversize.log");
        fs::write(&path, b"kept\n").unwrap();
        let result = append_to(&path, &vec![b'a'; CAP as usize + 1]);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::InvalidInput);
        assert_eq!(fs::read(&path).unwrap(), b"kept\n");
    }

    #[test]
    fn append_across_the_cap_starts_over_with_exactly_the_new_line() {
        for size in [262_140_usize, 262_143, 262_144, 262_145, 1_000_000] {
            let path = temp("over.log");
            fs::write(&path, vec![b'a'; size]).unwrap();
            append_to(&path, b"only\n").unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"only\n");
            append_to(&path, b"second\n").unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"only\nsecond\n");
        }
    }

    #[test]
    fn append_creates_the_file_and_a_missing_folder_is_only_an_error() {
        let path = temp("new.log");
        append_to(&path, b"one\n").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"one\n");
        let missing = path.parent().unwrap().join("no-such-folder").join("x.log");
        assert!(append_to(&missing, b"lost\n").is_err());
    }

    #[test]
    fn status_logs_only_when_it_differs_from_the_last_one() {
        let last = AtomicU64::new(0);
        assert!(changed(&last, "Connection pending"));
        assert!(!changed(&last, "Connection pending"));
        assert!(changed(&last, "Room closed"));
        assert!(changed(&last, ""));
        assert!(!changed(&last, ""));
        assert!(changed(&last, "Connection pending"));
        // The shared state behaves the same way.
        assert!(status_changed("Left the room"));
        assert!(!status_changed("Left the room"));
    }

    #[test]
    fn socket_errors_log_the_first_of_each_pair_and_sum_up_at_visit_end() {
        let errors = SocketErrors::new();
        let lines = |errors: &SocketErrors| {
            let mut lines = Vec::new();
            errors.first_lines(|line| lines.push(line.to_owned()));
            lines
        };
        assert!(lines(&errors).is_empty());
        assert_eq!(errors.summary(), None);
        for _ in 0..37 {
            errors.record("sendto", Some(11));
        }
        errors.record("recvfrom", Some(104));
        errors.record("not a call", Some(1));
        assert_eq!(lines(&errors), ["socket_error call=sendto errno=11", "socket_error call=recvfrom errno=104"]);
        // Nothing more for a pair that already has its line.
        errors.record("sendto", Some(11));
        assert!(lines(&errors).is_empty());
        errors.record("close", None);
        assert_eq!(lines(&errors), ["socket_error call=close errno=0"]);
        assert_eq!(errors.summary().unwrap(), "socket_errors sendto/11=38 recvfrom/104=1 close/0=1");
        // The next visit starts empty and logs a first line again.
        assert_eq!(errors.summary(), None);
        errors.record("sendto", Some(11));
        assert_eq!(lines(&errors), ["socket_error call=sendto errno=11"]);
        // Past eight distinct pairs the rest is one count.
        for code in 0..10 {
            errors.record("bind", Some(code));
        }
        let summary = errors.summary().unwrap();
        assert!(summary.starts_with("socket_errors sendto/11=1 bind/0=1 "), "{summary}");
        assert!(summary.ends_with(" bind/6=1 more=3"), "{summary}");
    }

    #[test]
    fn park_timeout_names_the_phase_the_census_and_the_native_witnesses() {
        assert_eq!(
            park_timeout(1, Some((false, 3, 1, 2)), false, 0x8000_0080),
            "park_timeout phase=1 sealed=0 sockets=3 tls=1 clients=2 workers=0 native=0x80000080"
        );
        assert_eq!(
            park_timeout(8, Some((true, 0, 0, 0)), true, 0),
            "park_timeout phase=8 sealed=1 sockets=0 tls=0 clients=0 workers=1 native=0x0"
        );
        assert_eq!(park_timeout(2, None, true, 1), "park_timeout phase=2 inventory=unknown workers=1 native=0x1");
    }

    #[test]
    fn visit_closed_names_the_kind_and_an_os_code_only() {
        assert_eq!(visit_closed(io::ErrorKind::InvalidData, None), "visit_closed kind=InvalidData");
        assert_eq!(visit_closed(io::ErrorKind::Other, Some(5)), "visit_closed kind=Other os=5");
        assert_eq!(open_failed(io::ErrorKind::NotFound, None), "open_failed kind=NotFound");
        assert_eq!(open_failed(io::ErrorKind::Other, Some(2)), "open_failed kind=Other os=2");
        let error = io::Error::new(io::ErrorKind::TimedOut, "message text stays out");
        assert_eq!(visit_closed(error.kind(), error.raw_os_error()), "visit_closed kind=TimedOut");
        let os = io::Error::from_raw_os_error(2);
        assert_eq!(
            visit_closed(os.kind(), os.raw_os_error()),
            format!("visit_closed kind={:?} os=2", os.kind())
        );
    }
}
