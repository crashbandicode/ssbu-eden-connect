//! Appends SSC event lines to `sd:/ultimate/smash-switch-connect/events.log`, so a run leaves a
//! record that Eden does not keep. Only the install entry and SSC's own threads may call
//! `append`: it opens a file, so it never runs inside a game hook or on a game thread.
use crate::log_pace::Pace;
use std::{
    fs::OpenOptions,
    io::{self, Write},
    path::Path,
    sync::atomic::{AtomicU64, Ordering::Relaxed},
};

/// Maximum file length, including the next line. A full file is kept as `PREVIOUS`.
pub(super) const CAP: u64 = 256 * 1024;
const PREVIOUS: &str = "events.previous.log";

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

/// Before a line that would cross the cap, the full file becomes `PREVIOUS` in place of the
/// older one, and a new file starts: the last `CAP` bytes are always there, in two files at
/// most. Without power in between, the full file is there under one of its two names, and the
/// next line goes on from that. If the card refuses the change, the file starts over.
/// The Switch handle grows only when opened with write (the std there adds append).
pub(super) fn append_to(path: &Path, line: &[u8]) -> io::Result<()> {
    let incoming = line.len() as u64;
    if incoming > CAP {
        return Err(io::ErrorKind::InvalidInput.into());
    }
    let mut file = OpenOptions::new().create(true).append(true).open(path)?;
    if start_over(file.metadata()?.len(), incoming) {
        // The Switch renames neither an open file nor onto an existing one.
        drop(file);
        let previous = path.with_file_name(PREVIOUS);
        let _ = std::fs::remove_file(&previous);
        let kept = std::fs::rename(path, &previous).is_ok();
        file = OpenOptions::new().create(true).write(true).truncate(!kept).open(path)?;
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
/// objects, clients), `workers_drained` whether its transport workers drained (1: none
/// left), `native` the owner tick's witness bits (0: the tick took no sample).
pub(super) fn park_timeout(
    phase: u32, inventory: Option<(bool, usize, usize, usize)>, workers_drained: bool, native: u32,
) -> String {
    let drained = u8::from(workers_drained);
    match inventory {
        Some((sealed, sockets, tls, clients)) => format!(
            "park_timeout phase={phase} sealed={} sockets={sockets} tls={tls} clients={clients} workers_drained={drained} native={native:#x}",
            u8::from(sealed)
        ),
        None => format!("park_timeout phase={phase} inventory=unknown workers_drained={drained} native={native:#x}"),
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

/// Datagrams by direction and room kind: 5 is game UDP, 6 is the Local Wireless message.
const KIND_NAMES: [&str; 4] = ["out kind=5", "in kind=5", "out kind=6", "in kind=6"];
/// Why a received game datagram was not handed to the game, or a sent one not queued.
const LOSS_NAMES: [&str; 8] = [
    "pre_network", "no_socket", "unreadable", "port", "not_mine", "decode", "ingress_full",
    "outbound_stale",
];
const HOST_NAMES: [&str; 8] = [
    "failures", "partial", "expired", "rejected", "subnet_broadcast", "limited_broadcast",
    "unknown_dst", "spoofed",
];

/// What the room worker counted for one joined room (Eden room as host or guest, or a relay
/// room). Counts and classes only: no address, port, name or id (coordinator Ruling 501).
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) struct RoomCounts {
    pub role: &'static str,
    pub epoch: u32,
    pub members: u32,
    /// In `KIND_NAMES` order.
    pub kinds: [u64; 4],
    /// In `LOSS_NAMES` order.
    pub loss: [u64; 8],
    /// The host's delivery counts, in `HOST_NAMES` order.
    pub host: [u64; 8],
    /// Members that left a hosted room, and the transport's code of the newest one.
    pub left: u64,
    pub left_code: u32,
    /// Join requests a hosted room answered with a refusal, and the newest reply code.
    pub refused: u64,
    pub refusal: u8,
    /// The transport's code when the host disconnected this guest.
    pub end_code: Option<u32>,
    /// Connections and frames a hosted room turned away or let go, by class
    /// (`server::TURNED_NAMES` order).
    pub turned: [u64; crate::server::TURNED],
}

struct OpenRoom {
    since_ms: u64,
    pace: Pace,
    base: RoomCounts,
    last: RoomCounts,
    shown: RoomCounts,
}

/// `events.log` lines for a room: its start, each member change, the first datagram of each
/// kind each way, counters while they move (`log_pace`) and at the end. Room worker only.
#[derive(Default)]
pub(super) struct RoomLog {
    open: Option<OpenRoom>,
}

fn bracket(text: &mut String, name: &str, names: &[&str], now: &[u64], then: &[u64]) {
    let mut open = false;
    for ((key, now), then) in names.iter().zip(now).zip(then) {
        let delta = now.wrapping_sub(*then);
        if delta != 0 {
            if open {
                text.push(',');
            } else {
                text.push(' ');
                text.push_str(name);
                text.push('[');
            }
            text.push_str(&format!("{key}={delta}"));
            open = true;
        }
    }
    if open {
        text.push(']');
    }
}

fn room_counters(word: &str, now: &RoomCounts, base: &RoomCounts, age_ms: u64) -> String {
    let kind = |slot: usize| now.kinds[slot].wrapping_sub(base.kinds[slot]);
    let mut text = format!(
        "room link {word} s={} out5={} in5={} out6={} in6={}",
        age_ms / 1_000, kind(0), kind(1), kind(2), kind(3)
    );
    bracket(&mut text, "loss", &LOSS_NAMES, &now.loss, &base.loss);
    bracket(&mut text, "host", &HOST_NAMES, &now.host, &base.host);
    text
}

/// Whether a loss or a failed delivery was counted since `then`. The two broadcast counts of
/// the host are ordinary traffic.
fn worse(now: &RoomCounts, then: &RoomCounts) -> bool {
    now.loss != then.loss || HOST_NAMES.iter().zip(now.host).zip(then.host)
        .any(|((name, now), then)| now != then && !name.ends_with("_broadcast"))
}

// ENet disconnect data is an arbitrary peer-controlled word.
fn disconnect(value: Option<u32>) -> &'static str {
    match value {
        None => "none",
        Some(0) => "zero",
        Some(_) => "nonzero",
    }
}

impl RoomLog {
    /// The counts of this pass for the joined room.
    pub(super) fn service(&mut self, now: &RoomCounts, now_ms: u64, mut line: impl FnMut(&str)) {
        if self.open.as_ref().is_some_and(|open| open.base.epoch != now.epoch) {
            self.close(now_ms, &mut line);
        }
        if self.open.is_none() {
            line(&format!("room open role={} members={}", now.role, now.members));
            // Only loss totals survive a room. The host can process a datagram on
            // its very first tick, before this snapshot is taken.
            let base = RoomCounts {
                role: now.role, epoch: now.epoch, members: now.members, loss: now.loss,
                ..Default::default()
            };
            self.open = Some(OpenRoom {
                since_ms: now_ms,
                pace: Pace::since(now_ms),
                base,
                last: base,
                shown: base,
            });
        }
        let Some(open) = &mut self.open else { return };
        let then = core::mem::replace(&mut open.last, *now);
        let age_ms = now_ms.saturating_sub(open.since_ms);
        if now.members != then.members {
            line(&format!("room members={}", now.members));
        }
        if now.left != then.left {
            line(&format!("room member left n={} disconnect={}", now.left.wrapping_sub(then.left), disconnect(Some(now.left_code))));
        }
        if now.refused != then.refused {
            let reason = match now.refusal {
                8 => "name", 9 => "address", 10 => "version", 11 => "password", 13 => "full",
                _ => "other",
            };
            line(&format!("room join declined n={} reason={reason}", now.refused.wrapping_sub(then.refused)));
        }
        // Each connection or frame the host turned away or let go, by class alone (C15).
        for ((name, now_n), then_n) in crate::server::TURNED_NAMES.iter().zip(now.turned).zip(then.turned) {
            if now_n != then_n {
                line(&format!("room connection turned class={name} n={}", now_n.wrapping_sub(then_n)));
            }
        }
        for (slot, name) in KIND_NAMES.iter().enumerate() {
            if then.kinds[slot] == open.base.kinds[slot] && now.kinds[slot] != open.base.kinds[slot] {
                line(&format!("room first {name} after_ms={age_ms}"));
            }
        }
        // A quiet room writes nothing between its start and its end.
        let moved = (now.kinds, now.loss, now.host) != (open.shown.kinds, open.shown.loss, open.shown.host);
        if moved && open.pace.due(worse(now, &open.shown), now_ms) {
            open.shown = *now;
            line(&room_counters("live", now, &open.base, age_ms));
        }
    }

    /// The room is over: one line with its whole counts. Nothing when no room was open.
    pub(super) fn close(&mut self, now_ms: u64, mut line: impl FnMut(&str)) {
        if let Some(open) = self.open.take() {
            let age_ms = now_ms.saturating_sub(open.since_ms);
            let text = room_counters("end", &open.last, &open.base, age_ms);
            line(&format!("{text} members={} disconnect={}", open.last.members, disconnect(open.last.end_code)));
        }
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
    use crate::log_pace::WORSE_MS;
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

    /// A log in a folder of its own, and the name its full file gets.
    fn own_folder(name: &str) -> (PathBuf, PathBuf) {
        let dir = std::env::temp_dir().join(format!("ssc-events-log-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        (dir.join("events.log"), dir.join("events.previous.log"))
    }

    #[test]
    fn a_full_file_becomes_the_previous_one_and_a_new_one_starts() {
        for size in [262_140_usize, 262_143, 262_144, 262_145] {
            let (path, previous) = own_folder("over");
            fs::write(&path, vec![b'a'; size]).unwrap();
            fs::write(&previous, b"older\n").unwrap();
            append_to(&path, b"first\n").unwrap();
            assert_eq!(fs::read(&previous).unwrap(), vec![b'a'; size], "the older one is replaced");
            assert_eq!(fs::read(&path).unwrap(), b"first\n");
            append_to(&path, b"second\n").unwrap();
            assert_eq!(fs::read(&path).unwrap(), b"first\nsecond\n");
            assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 2);
        }
    }

    #[test]
    fn the_last_256_kib_are_always_there_in_at_most_two_files() {
        let (path, previous) = own_folder("last");
        let mut all = Vec::new();
        for number in 0..60_000u64 {
            let next = line(number, "status \"Connection pending\"");
            append_to(&path, &next).unwrap();
            all.extend(next);
            if number % 1_777 == 0 || number > 59_990 {
                let mut kept = fs::read(&previous).unwrap_or_default();
                kept.extend(fs::read(&path).unwrap());
                assert!(kept.len() as u64 <= 2 * CAP);
                assert!(kept.len() >= all.len().min(CAP as usize - 512) && all.ends_with(&kept));
            }
        }
        assert!(all.len() as u64 > 8 * CAP);
        assert_eq!(fs::read_dir(path.parent().unwrap()).unwrap().count(), 2);
    }

    #[test]
    fn a_power_loss_at_any_step_of_the_change_loses_no_file() {
        let full = vec![b'a'; CAP as usize];
        // Lost before the full file has its new name: the next line does it.
        let (path, previous) = own_folder("power");
        fs::write(&path, &full).unwrap();
        append_to(&path, b"next\n").unwrap();
        assert_eq!((fs::read(&previous).unwrap(), fs::read(&path).unwrap()), (full.clone(), b"next\n".to_vec()));
        // Lost after it, before the new file is there.
        fs::remove_file(&path).unwrap();
        append_to(&path, b"after\n").unwrap();
        assert_eq!((fs::read(&previous).unwrap(), fs::read(&path).unwrap()), (full, b"after\n".to_vec()));
    }

    #[test]
    fn a_full_file_that_cannot_be_kept_starts_over_and_stays_bounded() {
        let (path, previous) = own_folder("stuck");
        fs::write(&path, vec![b'a'; CAP as usize]).unwrap();
        // A folder in the way that cannot be removed as a file.
        fs::create_dir(&previous).unwrap();
        fs::write(previous.join("x"), b"x").unwrap();
        append_to(&path, b"only\n").unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"only\n");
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
        // A text of several lines goes to the log as one: its first.
        let source = include_str!("../runtime.rs");
        let log = &source[source.find("fn log_status(").unwrap()..source.find("enum Session {").unwrap()];
        assert!(log.contains("text.lines().next()"), "{log}");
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

    fn room_lines(log: &mut RoomLog, counts: &RoomCounts, now_ms: u64) -> Vec<String> {
        let mut lines = Vec::new();
        log.service(counts, now_ms, |line| lines.push(line.to_owned()));
        lines
    }

    #[test]
    fn a_hosted_room_names_each_connection_it_turned_away_by_class_only() {
        use crate::server::Turned;
        let mut log = RoomLog::default();
        let start = RoomCounts { role: "host", epoch: 1, members: 1, ..Default::default() };
        room_lines(&mut log, &start, 0);
        let mut now = start;
        now.turned[Turned::SeatClaimed as usize] = 1;
        now.turned[Turned::Expired as usize] = 2;
        let lines = room_lines(&mut log, &now, 100);
        assert_eq!(lines, ["room connection turned class=seat_claimed n=1", "room connection turned class=expired n=2"]);
        // Only what changed since the last pass, and never a word that names a refusal.
        assert!(room_lines(&mut log, &now, 200).is_empty());
        now.turned[Turned::Superseded as usize] = 1;
        assert_eq!(room_lines(&mut log, &now, 300), ["room connection turned class=superseded n=1"]);
        assert!(crate::server::TURNED_NAMES.iter().all(|name| !name.contains("refus")));
    }

    #[test]
    fn first_host_turn_is_not_a_previous_room_baseline() {
        let mut log = RoomLog::default();
        let mut start = RoomCounts { role: "host", epoch: 1, members: 1, ..Default::default() };
        start.host[6] = 1;
        room_lines(&mut log, &start, 0);
        let lines = room_lines(&mut log, &start, WORSE_MS);
        assert!(lines.iter().any(|line| line.contains("unknown_dst=1")));
    }

    #[test]
    fn a_room_logs_its_start_member_changes_first_datagrams_counters_and_end() {
        let mut log = RoomLog::default();
        // Counts carried in from before this room are its base, not its own.
        let mut counts = RoomCounts { role: "host", epoch: 3, members: 1, loss: [9; 8], ..Default::default() };
        assert_eq!(room_lines(&mut log, &counts, 1_000), ["room open role=host members=1"]);
        assert!(room_lines(&mut log, &counts, 1_010).is_empty());
        counts.members = 2;
        assert_eq!(room_lines(&mut log, &counts, 2_000), ["room members=2"]);
        // The first datagram of each kind each way is one line; later ones are only counted.
        counts.kinds = [0, 0, 1, 2];
        assert_eq!(room_lines(&mut log, &counts, 2_500),
                   ["room first out kind=6 after_ms=1500", "room first in kind=6 after_ms=1500"]);
        counts.kinds = [7, 5, 3, 2];
        counts.loss[4] += 2;
        counts.loss[6] += 1;
        counts.host[0] += 1;
        assert_eq!(room_lines(&mut log, &counts, 3_000),
                   ["room first out kind=5 after_ms=2000", "room first in kind=5 after_ms=2000"]);
        assert!(room_lines(&mut log, &counts, 1_000 + WORSE_MS - 1).is_empty());
        assert_eq!(room_lines(&mut log, &counts, 1_000 + WORSE_MS), [
            "room link live s=5 out5=7 in5=5 out6=3 in6=2 loss[not_mine=2,ingress_full=1] host[failures=1]",
        ]);
        // Nothing while the counts stand still, however long.
        assert!(room_lines(&mut log, &counts, 60_000).is_empty());
        counts.refused = 1;
        counts.refusal = 11;
        assert_eq!(room_lines(&mut log, &counts, 61_000), ["room join declined n=1 reason=password"]);
        counts.members = 1;
        counts.left = 1;
        counts.left_code = 0;
        assert_eq!(room_lines(&mut log, &counts, 62_000), ["room members=1", "room member left n=1 disconnect=zero"]);
        let mut lines = Vec::new();
        log.close(63_000, |line| lines.push(line.to_owned()));
        assert_eq!(lines, [
            "room link end s=62 out5=7 in5=5 out6=3 in6=2 loss[not_mine=2,ingress_full=1] host[failures=1] members=1 disconnect=none",
        ]);
        // Closed once; a second close and a close with no room write nothing.
        log.close(64_000, |_| panic!("a second end line"));
        RoomLog::default().close(0, |_| panic!("an end line with no room"));
    }

    /// The `room link live` lines of `minutes`, with `change` called on every pass of 100 ms.
    fn live_lines(minutes: u64, mut change: impl FnMut(&mut RoomCounts, u64)) -> Vec<u64> {
        let mut log = RoomLog::default();
        let mut counts = RoomCounts { role: "host", epoch: 1, members: 2, ..Default::default() };
        let mut at = Vec::new();
        for now in (0..minutes * 60_000).step_by(100) {
            counts.kinds[0] += 6;
            counts.kinds[1] += 6;
            change(&mut counts, now);
            log.service(&counts, now, |line| if line.starts_with("room link live") { at.push(now); });
        }
        at
    }

    #[test]
    fn a_match_that_loses_nothing_has_one_counters_line_a_minute() {
        assert_eq!(live_lines(5, |_, _| ()), [60_000, 120_000, 180_000, 240_000]);
        // Broadcasts are traffic, not trouble.
        assert_eq!(live_lines(3, |counts, _| counts.host[4] += 1), [60_000, 120_000]);
    }

    #[test]
    fn a_loss_is_written_at_once_and_a_lasting_one_ever_more_rarely() {
        let once = |counts: &mut RoomCounts, now| if now == 90_000 { counts.loss[6] += 1; };
        assert_eq!(live_lines(4, once), [60_000, 90_000, 150_000, 210_000]);
        let failed = |counts: &mut RoomCounts, now| if now == 90_000 { counts.host[0] += 1; };
        assert_eq!(live_lines(4, failed), [60_000, 90_000, 150_000, 210_000]);
        // It loses on every pass from 90 s on.
        let lasting = live_lines(30, |counts, now| if now >= 90_000 { counts.loss[4] += 1; });
        assert_eq!(lasting[..6], [60_000, 90_000, 100_000, 120_000, 160_000, 220_000]);
        assert!(lasting.windows(2).skip(5).all(|two| two[1] - two[0] == 60_000), "{lasting:?}");
    }

    #[test]
    fn a_new_room_epoch_ends_the_old_room_first_and_a_guest_end_carries_the_transport_code() {
        // Carry only the class. The actual peer-controlled word must never be printed.
        let mut log = RoomLog::default();
        let first = RoomCounts { role: "guest", epoch: 1, members: 2, ..Default::default() };
        assert_eq!(room_lines(&mut log, &first, 0), ["room open role=guest members=2"]);
        let ended = RoomCounts { end_code: Some(7), kinds: [1, 0, 0, 0], ..first };
        assert_eq!(room_lines(&mut log, &ended, 500), ["room first out kind=5 after_ms=500"]);
        let next = RoomCounts { role: "relay", epoch: 2, members: 1, ..Default::default() };
        assert_eq!(room_lines(&mut log, &next, 2_000), [
            "room link end s=2 out5=1 in5=0 out6=0 in6=0 members=2 disconnect=nonzero",
            "room open role=relay members=1",
        ]);
        // No line holds an address: only words and counts.
        for line in room_lines(&mut log, &RoomCounts { members: 4, ..next }, 3_000) {
            assert!(!line.split([' ', '=']).any(|word| word.parse::<std::net::Ipv4Addr>().is_ok()), "{line}");
        }
    }

    #[test]
    fn park_timeout_names_the_phase_the_census_and_the_native_witnesses() {
        assert_eq!(
            park_timeout(1, Some((false, 3, 1, 2)), false, 0x8000_0080),
            "park_timeout phase=1 sealed=0 sockets=3 tls=1 clients=2 workers_drained=0 native=0x80000080"
        );
        // C24: the field is whether the transport workers drained, not a count of live
        // workers; C23's `workers=1` (drained) was read as one live worker.
        assert_eq!(
            park_timeout(8, Some((true, 0, 0, 0)), true, 0),
            "park_timeout phase=8 sealed=1 sockets=0 tls=0 clients=0 workers_drained=1 native=0x0"
        );
        assert_eq!(park_timeout(2, None, true, 1), "park_timeout phase=2 inventory=unknown workers_drained=1 native=0x1");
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
