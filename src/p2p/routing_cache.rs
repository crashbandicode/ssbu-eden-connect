//! The DHT routing contacts the room adapter exports (Ruling 645 part D): SSC only stores them.
//! One plugin-private file on the SD card, read once per room after it opens and replaced at
//! most once a minute at a room's end, both on the plugin worker; never from a game hook.
//!
//! On by default (Ruling 655). A file `p2p-routing-off` beside it turns the store off: the
//! adapter is not called and nothing is read or written. An empty file `p2p-cold` wins over
//! both and keeps every room cold: no read, no import, no export, no write, and a snapshot an
//! earlier room left waiting is dropped.
//!
//! The bytes are public DHT node addresses, ports, ids and reply times. Nothing of them goes to
//! `events.log` or the Bridge: a log line carries a class and a length. The SD card has no
//! confidentiality, so the file itself discloses which public DHT nodes answered and when. SSC
//! does not parse the blob; the adapter validates it, SSC checks only its size.
use std::{
    fmt, fs,
    io::{self, Read, Write},
    path::Path,
};
use crate::https::store::{remove, reserve, sync_directory};

/// The adapter's own R645 items (the host tests link the same vendored crate).
pub(crate) use eden_mainline_adapter::secure::{RoutingStart, ROUTING_CACHE_MAX};

/// The seam to the adapter: exactly its two calls. `runtime::p2p` forwards them to
/// `SecureRendezvous`; the tests use a fake.
pub(crate) trait RoutingAdapter {
    fn routing_start(&mut self, flags: RoutingStart, cache: &[u8], utc_seconds: u64) -> io::Result<()>;
    fn routing_export(&mut self, out: &mut [u8], utc_seconds: u64) -> io::Result<Option<usize>>;
}

/// SSC's folder on the card, where `events.log` is.
pub(crate) const ROOT: &str = "sd:/ultimate/smash-switch-connect";
const LIVE: &str = "p2p-routing.bin";
const TMP: &str = "p2p-routing.tmp";
const PREV: &str = "p2p-routing.prev";
/// The opt-out: with this entry present nothing is read or written.
pub(crate) const OFF_FLAG: &str = "p2p-routing-off";
/// The permanent cold switch; wins over the default and the opt-out.
pub(crate) const COLD_FLAG: &str = "p2p-cold";
/// At most one write in this long, for the whole process.
pub(crate) const WRITE_GAP_MS: u64 = 60_000;
/// Handed over in place of a file that was there and is no blob (zero-length or oversized), so
/// the adapter can tell it from no file (an empty slice) and answer with a valid export that
/// replaces it (Ruling 664). Its content is never read from the card.
const REJECTED: [u8; 1] = [0];

/// What a read, an export or a write came to, for one log line without contents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Class { Cold, None, Ok, Pending, Zero, Oversize, Error }

impl Class {
    fn token(self) -> &'static str {
        match self { Self::Cold => "cold", Self::None => "none", Self::Ok => "ok", Self::Pending => "pending", Self::Zero => "zero", Self::Oversize => "oversize", Self::Error => "error" }
    }
}

/// One `events.log` line: `p2p routing <read|export|write>=<class> len=N`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Line { what: &'static str, class: Class, len: usize }

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "p2p routing {}={} len={}", self.what, self.class.token(), self.len)
    }
}

/// One attempt's use of the cache, decided once after its room opens.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Cache {
    /// Opted out: the adapter is not called and nothing is read or written.
    #[default]
    Off,
    /// The cold flag: the adapter was started cold; nothing is exported or written.
    Cold,
    /// Started with the stored blob (or none); one snapshot is still to be taken.
    Warm,
    /// The snapshot was taken (or the start failed): nothing more for this attempt.
    Released,
}

/// The mode the flags ask for. A folder whose cold flag cannot be checked counts as cold, and
/// one whose opt-out cannot be checked as off: never warm by accident.
fn mode(root: &Path) -> Cache {
    if !matches!(root.join(COLD_FLAG).try_exists(), Ok(false)) { return Cache::Cold; }
    if matches!(root.join(OFF_FLAG).try_exists(), Ok(false)) { Cache::Warm } else { Cache::Off }
}

/// A replacement that stopped between its two renames left the last good blob only under the
/// previous name: put it back. One that stopped after both left a complete new file and the
/// old one: drop the old one. A staged file is never read as the blob.
fn recover(root: &Path) -> io::Result<()> {
    let (live, prev) = (root.join(LIVE), root.join(PREV));
    if prev.try_exists()? {
        if fs::metadata(&live).is_ok_and(|meta| meta.is_file()) { remove(&prev)?; } else { fs::rename(&prev, &live)?; }
        sync_directory(root)?;
    }
    remove(&root.join(TMP))
}

// Skyline's read-only open maps a missing entry to Other. Its metadata probe
// distinguishes a missing path from an I/O failure. Probe only on that error.
fn missing_after_open(path: &Path, kind: io::ErrorKind) -> bool {
    kind == io::ErrorKind::NotFound
        || (kind == io::ErrorKind::Other && matches!(path.try_exists(), Ok(false)))
}

/// The stored blob, whole, at most `ROUTING_CACHE_MAX` bytes, on the heap; empty with a class
/// for anything else. Never an error to the caller: the room starts without a cache instead.
fn load(root: &Path) -> (Vec<u8>, Class) {
    let read = || -> io::Result<(Vec<u8>, Class)> {
        recover(root)?;
        let live = root.join(LIVE);
        let mut file = match fs::File::open(&live) {
            Err(error) if missing_after_open(&live, error.kind()) => return Ok((Vec::new(), Class::None)),
            file => file?,
        };
        // Skyline can open a directory with a null file handle. Never try to read it.
        if !file.metadata()?.is_file() { return Ok((Vec::new(), Class::Error)); }
        // One byte past the cap tells an oversized file from a full one without trusting the
        // length the file system reports.
        let mut bytes = Vec::with_capacity(ROUTING_CACHE_MAX + 1);
        (&mut file).take(ROUTING_CACHE_MAX as u64 + 1).read_to_end(&mut bytes)?;
        Ok(match bytes.len() {
            0 => (Vec::new(), Class::Zero),
            n if n > ROUTING_CACHE_MAX => (Vec::new(), Class::Oversize),
            _ => (bytes, Class::Ok),
        })
    };
    read().unwrap_or((Vec::new(), Class::Error))
}

/// Stage a complete file beside the old one, then swap it in with two renames (the SD card's
/// rename does not replace). A stop at any point leaves the last good blob under the live or
/// the previous name, and `recover` restores it before the next read.
fn replace(root: &Path, bytes: &[u8]) -> io::Result<()> {
    fs::create_dir_all(root)?;
    recover(root)?;
    let (tmp, live, prev) = (root.join(TMP), root.join(LIVE), root.join(PREV));
    let mut file = reserve(&tmp, bytes.len())?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    if live.try_exists()? {
        fs::rename(&live, &prev)?;
        sync_directory(root)?;
    }
    fs::rename(&tmp, &live)?;
    sync_directory(root)?;
    remove(&prev)?;
    sync_directory(root)
}

#[derive(Default)]
struct Saver {
    /// The newest snapshot waiting for a room's end.
    pending: Option<Vec<u8>>,
    /// What the file holds as far as this process knows; a snapshot equal to it is not written.
    written: Option<Vec<u8>>,
    /// When the last write was tried (monotonic ms).
    last: Option<u64>,
    /// Only a successful warm start arms the next idle transition.
    armed: bool,
}

impl Saver {
    #[inline(never)]
    #[cold]
    fn commit(&mut self, root: &Path, now_ms: u64) -> Option<Line> {
        self.pending.as_ref()?;
        // The flags are read again: a cold flag or the opt-out set since the snapshot
        // was taken drops it.
        if mode(root) != Cache::Warm { self.pending = None; return None; }
        // Inside the gap the snapshot waits for the next room's end.
        if self.last.is_some_and(|last| now_ms.saturating_sub(last) < WRITE_GAP_MS) { return None; }
        let snapshot = self.pending.take()?;
        self.last = Some(now_ms);
        let len = snapshot.len();
        // A failed write leaves the last good file, and the snapshot is dropped.
        let class = if replace(root, &snapshot).is_ok() { self.written = Some(snapshot); Class::Ok } else { Class::Error };
        Some(Line { what: "write", class, len })
    }
}

/// The worker's routing-cache state for the whole process. Nothing is allocated until a room
/// starts warm.
#[derive(Default)]
pub(crate) struct Routing(Option<Box<Saver>>);

impl Routing {
    /// Once per attempt, on the worker, after the room is open and before its first tick: read
    /// the flags, and unless opted out the file, and hand the bytes to the adapter. Nothing here
    /// waits on a name lookup or any network result: the read is a bounded local file read and
    /// the hand-over a single call that only borrows the bytes.
    pub(crate) fn start<A: RoutingAdapter + ?Sized>(&mut self, root: &Path, room: &mut A, utc_seconds: u64) -> (Cache, Option<Line>) {
        let selected = mode(root);
        if selected != Cache::Warm {
            // Opting out or forcing cold discards old contacts but keeps the process write limit.
            if let Some(saver) = self.0.as_mut() {
                saver.pending = None;
                saver.written = None;
                saver.armed = false;
            }
        }
        match selected {
            Cache::Cold => {
                let class = if room.routing_start(RoutingStart::Cold, &[], utc_seconds).is_ok() { Class::Cold } else { Class::Error };
                (Cache::Cold, Some(Line { what: "read", class, len: 0 }))
            }
            Cache::Warm => {
                // A snapshot still waiting for its write is newer than the file: the room starts
                // from it, so what the last room learned is not lost to the write limit.
                // Only while the file is still the one this process last read or wrote: a file
                // changed, removed or made unusable since then wins and the waiting snapshot is
                // dropped. A read error decides nothing: the snapshot stays for a later room.
                let (disk, disk_class) = load(root);
                let waiting = self.0.as_mut().and_then(|saver| match disk_class {
                    Class::Error => None,
                    Class::Ok | Class::None if (disk_class == Class::Ok).then_some(&disk[..]) == saver.written.as_deref() => saver.pending.clone(),
                    _ => { saver.pending = None; None }
                });
                let from_disk = waiting.is_none() && disk_class != Class::Error;
                let (bytes, class) = waiting.map_or((disk, disk_class), |bytes| (bytes, Class::Pending));
                let len = bytes.len();
                let handed: &[u8] = if matches!(class, Class::Zero | Class::Oversize) { &REJECTED } else { &bytes };
                // A file that could not be read may still be good: this room neither exports nor
                // writes, so a passing read error never replaces it.
                let started = room.routing_start(RoutingStart::UseCache, handed, utc_seconds).is_ok() && class != Class::Error;
                let saver = self.0.get_or_insert_with(Box::default);
                saver.armed = started;
                if from_disk { saver.written = (class == Class::Ok).then_some(bytes); }
                let class = if started { class } else { Class::Error };
                (if started { Cache::Warm } else { Cache::Released }, Some(Line { what: "read", class, len }))
            }
            Cache::Off | Cache::Released => (Cache::Off, None),
        }
    }

    /// Just before the adapter lets go of its routing table (before `take_handoff`, close or
    /// drop): one snapshot per warm attempt, kept in memory for the room's end. An empty,
    /// failed or oversized export, or one equal to the file, is dropped.
    pub(crate) fn release<A: RoutingAdapter + ?Sized>(&mut self, cache: &mut Cache, room: &mut A, utc_seconds: Option<u64>) -> Option<Line> {
        if *cache != Cache::Warm { return None; }
        *cache = Cache::Released;
        let mut out = vec![0u8; ROUTING_CACHE_MAX];
        let exported = utc_seconds.map(|utc| room.routing_export(&mut out, utc));
        let (class, len) = match exported {
            Some(Ok(Some(n))) if (1..=ROUTING_CACHE_MAX).contains(&n) => {
                out.truncate(n);
                let saver = self.0.get_or_insert_with(Box::default);
                // The latest successful export wins, even if it cancels a deferred change.
                saver.pending = (saver.written.as_deref() != Some(&out[..])).then_some(out);
                (Class::Ok, n)
            }
            Some(Ok(None | Some(0))) => (Class::None, 0),
            _ => (Class::Error, 0),
        };
        Some(Line { what: "export", class, len })
    }

    /// Every worker pass: `busy` while a search or a room runs. When the last one ends, a
    /// waiting snapshot is written if the minute since the last write has passed.
    pub(crate) fn service(&mut self, busy: bool, root: &Path, now_ms: u64) -> Option<Line> {
        let saver = self.0.as_mut()?;
        if !busy && std::mem::take(&mut saver.armed) { saver.commit(root, now_ms) } else { None }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn dir(name: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("ssc-routing-{}-{name}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        fs::create_dir_all(&root).unwrap();
        root
    }

    fn flag(root: &Path, name: &str) { fs::write(root.join(name), b"").unwrap(); }

    /// The adapter as the design describes it, recording what SSC hands over.
    #[derive(Default)]
    struct Fake { starts: Vec<(RoutingStart, Vec<u8>)>, table: Option<Vec<u8>>, exports: usize, fail_start: bool }

    impl RoutingAdapter for Fake {
        fn routing_start(&mut self, flags: RoutingStart, cache: &[u8], _: u64) -> io::Result<()> {
            self.starts.push((flags, cache.to_vec()));
            if self.fail_start { Err(io::ErrorKind::InvalidInput.into()) } else { Ok(()) }
        }
        fn routing_export(&mut self, out: &mut [u8], _: u64) -> io::Result<Option<usize>> {
            self.exports += 1;
            Ok(self.table.as_ref().map(|table| { out[..table.len()].copy_from_slice(table); table.len() }))
        }
    }

    /// One attempt from open to its room's end, as the worker runs it.
    fn attempt(routing: &mut Routing, root: &Path, table: Option<&[u8]>, end_ms: u64) -> (Fake, Vec<Line>) {
        let mut fake = Fake { table: table.map(<[u8]>::to_vec), ..Fake::default() };
        let mut lines = Vec::new();
        assert!(routing.service(true, root, end_ms).is_none(), "nothing is written while a room runs");
        let (mut cache, line) = routing.start(root, &mut fake, 1_800_000_000);
        lines.extend(line);
        lines.extend(routing.release(&mut cache, &mut fake, Some(1_800_000_060)));
        assert!(routing.release(&mut cache, &mut fake, Some(1_800_000_061)).is_none(), "one snapshot per attempt");
        assert!(routing.service(true, root, end_ms).is_none());
        lines.extend(routing.service(false, root, end_ms));
        (fake, lines)
    }

    fn line(what: &'static str, class: Class, len: usize) -> Line { Line { what, class, len } }

    #[test]
    fn skyline_other_on_open_means_missing_only_when_the_path_is_absent() {
        let root = dir("open");
        let live = root.join(LIVE);
        assert!(missing_after_open(&live, io::ErrorKind::Other));
        assert!(!missing_after_open(&live, io::ErrorKind::PermissionDenied));
        fs::write(&live, b"saved").unwrap();
        assert!(!missing_after_open(&live, io::ErrorKind::Other));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_routing_file_is_read_whole_up_to_its_cap_and_anything_else_starts_without_a_cache() {
        let root = dir("read");
        assert_eq!(load(&root), (Vec::new(), Class::None), "no file");
        fs::write(root.join(LIVE), b"").unwrap();
        assert_eq!(load(&root), (Vec::new(), Class::Zero), "an empty file");
        fs::write(root.join(LIVE), vec![7; ROUTING_CACHE_MAX]).unwrap();
        assert_eq!(load(&root), (vec![7; ROUTING_CACHE_MAX], Class::Ok), "a full file, whole");
        fs::write(root.join(LIVE), vec![7; ROUTING_CACHE_MAX + 1]).unwrap();
        assert_eq!(load(&root), (Vec::new(), Class::Oversize), "one byte more");
        fs::remove_file(root.join(LIVE)).unwrap();
        fs::create_dir(root.join(LIVE)).unwrap();
        assert_eq!(load(&root), (Vec::new(), Class::Error), "unreadable");
        // A file that cannot be read may still be good: the room starts without it and neither
        // exports nor writes (Ruling 664).
        let mut routing = Routing::default();
        let mut fake = Fake { table: Some(b"table".to_vec()), ..Fake::default() };
        let (mut cache, read) = routing.start(&root, &mut fake, 0);
        assert_eq!((cache, read), (Cache::Released, Some(line("read", Class::Error, 0))));
        assert_eq!(fake.starts, [(RoutingStart::UseCache, Vec::new())]);
        assert!(routing.release(&mut cache, &mut fake, Some(1)).is_none() && fake.exports == 0);
        assert!(routing.service(false, &root, 10 * WRITE_GAP_MS).is_none());
        // Each class hands the adapter what was read; nothing for no file; and one byte that is
        // no blob for a file that was there and is not one, so its export can replace it.
        fs::remove_dir(root.join(LIVE)).unwrap();
        for (bytes, class) in [(None, Class::None), (Some(Vec::new()), Class::Zero), (Some(vec![9; ROUTING_CACHE_MAX + 1]), Class::Oversize), (Some(vec![9; 34]), Class::Ok)] {
            if let Some(bytes) = &bytes { fs::write(root.join(LIVE), bytes).unwrap(); }
            let mut fake = Fake::default();
            let (cache, read) = Routing::default().start(&root, &mut fake, 0);
            let (handed, len) = match class { Class::Ok => (vec![9; 34], 34), Class::None => (Vec::new(), 0), _ => (REJECTED.to_vec(), 0) };
            assert_eq!((cache, read), (Cache::Warm, Some(line("read", class, len))));
            assert_eq!(fake.starts, [(RoutingStart::UseCache, handed)]);
        }
        // A rejected file is replaced by the room's export, even one with no contact in it.
        fs::write(root.join(LIVE), vec![9; ROUTING_CACHE_MAX + 1]).unwrap();
        let envelope = [7u8; 16];
        let (_, lines) = attempt(&mut Routing::default(), &root, Some(&envelope), 0);
        assert_eq!(lines, [line("read", Class::Oversize, 0), line("export", Class::Ok, 16), line("write", Class::Ok, 16)]);
        assert_eq!(fs::read(root.join(LIVE)).unwrap(), envelope);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_interrupted_replacement_keeps_the_last_good_blob_and_the_next_read_recovers_it() {
        let root = dir("replace");
        replace(&root, b"first").unwrap();
        assert_eq!(load(&root), (b"first".to_vec(), Class::Ok));
        // Stopped after staging: the old file is still the live one; the staged one is dropped.
        fs::write(root.join(TMP), b"half").unwrap();
        assert_eq!(load(&root), (b"first".to_vec(), Class::Ok));
        assert!(!root.join(TMP).exists());
        // Stopped between the two renames: only the previous name holds the blob.
        fs::rename(root.join(LIVE), root.join(PREV)).unwrap();
        fs::write(root.join(TMP), b"second, complete").unwrap();
        assert_eq!(load(&root), (b"first".to_vec(), Class::Ok));
        assert!(!root.join(PREV).exists() && !root.join(TMP).exists());
        // Stopped after both renames: the new file is complete; the old one is dropped.
        fs::write(root.join(PREV), b"first").unwrap();
        fs::write(root.join(LIVE), b"second").unwrap();
        assert_eq!(load(&root), (b"second".to_vec(), Class::Ok));
        assert!(!root.join(PREV).exists());
        // A restore that fails: the room starts without a cache and the blob stays for the
        // next read, which restores it.
        fs::rename(root.join(LIVE), root.join(PREV)).unwrap();
        fs::create_dir(root.join(LIVE)).unwrap();
        fs::write(root.join(LIVE).join("in the way"), b"").unwrap();
        assert_eq!(load(&root), (Vec::new(), Class::Error));
        assert_eq!(fs::read(root.join(PREV)).unwrap(), b"second");
        fs::remove_dir_all(root.join(LIVE)).unwrap();
        assert_eq!(load(&root), (b"second".to_vec(), Class::Ok));
        // A write that fails before the swap keeps the last good file.
        fs::create_dir(root.join(TMP)).unwrap();
        fs::write(root.join(TMP).join("in the way"), b"").unwrap();
        assert!(replace(&root, b"third").is_err());
        fs::remove_dir_all(root.join(TMP)).unwrap();
        assert_eq!(load(&root), (b"second".to_vec(), Class::Ok));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn one_changed_snapshot_is_written_per_minute_at_a_room_end_and_an_unchanged_one_writes_nothing() {
        let root = dir("saver");
        let mut routing = Routing::default();
        // No file yet: the room starts without a cache; its snapshot is written at its end.
        let (fake, lines) = attempt(&mut routing, &root, Some(b"one"), 1_000);
        assert_eq!(fake.starts, [(RoutingStart::UseCache, Vec::new())]);
        assert_eq!(lines, [line("read", Class::None, 0), line("export", Class::Ok, 3), line("write", Class::Ok, 3)]);
        assert_eq!(fs::read(root.join(LIVE)).unwrap(), b"one");
        // The next room reads it; an equal snapshot writes nothing, even after the gap.
        let (fake, lines) = attempt(&mut routing, &root, Some(b"one"), 1_000 + 2 * WRITE_GAP_MS);
        assert_eq!(fake.starts, [(RoutingStart::UseCache, b"one".to_vec())]);
        assert_eq!(lines, [line("read", Class::Ok, 3), line("export", Class::Ok, 3)]);
        // A changed snapshot inside the minute waits; a newer one replaces it; one write at the
        // first room end after the minute.
        let (_, lines) = attempt(&mut routing, &root, Some(b"two"), 1_000 + WRITE_GAP_MS - 1);
        assert_eq!(lines.last(), Some(&line("export", Class::Ok, 3)), "inside the gap");
        assert_eq!(fs::read(root.join(LIVE)).unwrap(), b"one");
        let (_, lines) = attempt(&mut routing, &root, None, 1_000 + WRITE_GAP_MS - 1);
        assert_eq!(lines.last(), Some(&line("export", Class::None, 0)), "an empty export offers nothing");
        let (_, lines) = attempt(&mut routing, &root, Some(b"three"), 1_000 + WRITE_GAP_MS);
        assert_eq!(lines.last(), Some(&line("write", Class::Ok, 5)), "the newest one, once");
        assert_eq!(fs::read(root.join(LIVE)).unwrap(), b"three");
        // A room end with nothing new writes nothing.
        assert!(routing.service(true, &root, 10 * WRITE_GAP_MS).is_none());
        assert!(routing.service(false, &root, 10 * WRITE_GAP_MS).is_none());
        // A failed write keeps the last good file and drops that snapshot.
        // (The card fails after the read: a room whose read fails does not write at all.)
        let mut fake = Fake { table: Some(b"four".to_vec()), ..Fake::default() };
        let (mut cache, read) = routing.start(&root, &mut fake, 0);
        assert_eq!((cache, read), (Cache::Warm, Some(line("read", Class::Ok, 5))));
        assert_eq!(routing.release(&mut cache, &mut fake, Some(1)), Some(line("export", Class::Ok, 4)));
        fs::create_dir(root.join(TMP)).unwrap();
        fs::write(root.join(TMP).join("in the way"), b"").unwrap();
        assert_eq!(routing.service(false, &root, 20 * WRITE_GAP_MS), Some(line("write", Class::Error, 4)));
        // With the staging name still blocked the next room cannot read: no export, no write.
        let (fake, lines) = attempt(&mut routing, &root, Some(b"five"), 30 * WRITE_GAP_MS);
        assert_eq!((fake.exports, lines), (0, vec![line("read", Class::Error, 0)]));
        fs::remove_dir_all(root.join(TMP)).unwrap();
        assert!(routing.service(true, &root, 40 * WRITE_GAP_MS).is_none() && routing.service(false, &root, 40 * WRITE_GAP_MS).is_none());
        assert_eq!(fs::read(root.join(LIVE)).unwrap(), b"three");
        // An adapter that does not take the start gets no export call.
        let mut fake = Fake { fail_start: true, table: Some(b"five".to_vec()), ..Fake::default() };
        let (mut cache, read) = routing.start(&root, &mut fake, 0);
        assert_eq!((cache, read), (Cache::Released, Some(line("read", Class::Error, 5))));
        assert!(routing.release(&mut cache, &mut fake, Some(0)).is_none() && fake.exports == 0);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn an_export_matching_disk_supersedes_an_older_deferred_change() {
        let root = dir("supersede");
        let mut routing = Routing::default();
        attempt(&mut routing, &root, Some(b"current"), 0);
        attempt(&mut routing, &root, Some(b"older"), 1);
        let (_, lines) = attempt(&mut routing, &root, Some(b"current"), WRITE_GAP_MS);
        assert_eq!(lines, [line("read", Class::Pending, 5), line("export", Class::Ok, 7)]);
        assert_eq!(fs::read(root.join(LIVE)).unwrap(), b"current");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_snapshot_still_waiting_for_its_write_is_what_the_next_room_starts_from() {
        let root = dir("carry");
        let mut routing = Routing::default();
        attempt(&mut routing, &root, Some(b"first"), 0);
        // Inside the minute the second room's snapshot waits; the file still holds the first.
        let (fake, lines) = attempt(&mut routing, &root, Some(b"second"), 40_000);
        assert_eq!(fake.starts, [(RoutingStart::UseCache, b"first".to_vec())]);
        assert_eq!(lines, [line("read", Class::Ok, 5), line("export", Class::Ok, 6)]);
        assert_eq!(fs::read(root.join(LIVE)).unwrap(), b"first");
        // The third room starts from the waiting snapshot, not from the older file, and its
        // own snapshot is the one written once the minute has passed.
        let (fake, lines) = attempt(&mut routing, &root, Some(b"third"), WRITE_GAP_MS);
        assert_eq!(fake.starts, [(RoutingStart::UseCache, b"second".to_vec())]);
        assert_eq!(lines, [line("read", Class::Pending, 6), line("export", Class::Ok, 5), line("write", Class::Ok, 5)]);
        assert_eq!(fs::read(root.join(LIVE)).unwrap(), b"third");
        // A room that exports nothing keeps the waiting snapshot, and it is still written.
        attempt(&mut routing, &root, Some(b"fourth"), WRITE_GAP_MS + 1);
        let (fake, lines) = attempt(&mut routing, &root, None, 2 * WRITE_GAP_MS);
        assert_eq!(fake.starts, [(RoutingStart::UseCache, b"fourth".to_vec())]);
        assert_eq!(lines, [line("read", Class::Pending, 6), line("export", Class::None, 0), line("write", Class::Ok, 6)]);
        assert_eq!(fs::read(root.join(LIVE)).unwrap(), b"fourth");
        // A read error decides nothing: the room neither exports nor writes, and the waiting
        // snapshot is still there for the room after it.
        attempt(&mut routing, &root, Some(b"fifth"), 2 * WRITE_GAP_MS + 1);
        fs::create_dir(root.join(TMP)).unwrap();
        fs::write(root.join(TMP).join("in the way"), b"").unwrap();
        let (fake, lines) = attempt(&mut routing, &root, Some(b"unused"), 2 * WRITE_GAP_MS + 2);
        assert_eq!((fake.starts, fake.exports), (vec![(RoutingStart::UseCache, Vec::new())], 0));
        assert_eq!(lines, [line("read", Class::Error, 0)]);
        fs::remove_dir_all(root.join(TMP)).unwrap();
        let (fake, _) = attempt(&mut routing, &root, None, 2 * WRITE_GAP_MS + 3);
        assert_eq!(fake.starts, [(RoutingStart::UseCache, b"fifth".to_vec())]);
        // A file replaced from outside wins over the waiting snapshot, which is dropped.
        fs::write(root.join(LIVE), b"outside").unwrap();
        let (fake, lines) = attempt(&mut routing, &root, None, 2 * WRITE_GAP_MS + 4);
        assert_eq!(fake.starts, [(RoutingStart::UseCache, b"outside".to_vec())]);
        assert_eq!(lines, [line("read", Class::Ok, 7), line("export", Class::None, 0)]);
        assert!(routing.service(false, &root, 10 * WRITE_GAP_MS).is_none());
        assert_eq!(fs::read(root.join(LIVE)).unwrap(), b"outside");
        // So does a file removed from outside: the next room starts with nothing.
        attempt(&mut routing, &root, Some(b"sixth"), 10 * WRITE_GAP_MS);
        attempt(&mut routing, &root, Some(b"seventh"), 10 * WRITE_GAP_MS + 1);
        fs::remove_file(root.join(LIVE)).unwrap();
        let (fake, _) = attempt(&mut routing, &root, None, 10 * WRITE_GAP_MS + 2);
        assert_eq!(fake.starts, [(RoutingStart::UseCache, Vec::new())]);
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn only_a_warm_attempt_can_flush_a_waiting_snapshot() {
        let root = dir("opt-out");
        let mut routing = Routing::default();
        // On by default; the old opt-in name means nothing; any entry under the opt-out name,
        // whatever it is or holds, turns the store off.
        assert_eq!(mode(&root), Cache::Warm);
        flag(&root, "p2p-routing-on");
        assert_eq!(mode(&root), Cache::Warm);
        let off = root.join(OFF_FLAG);
        fs::create_dir(&off).unwrap();
        assert_eq!(mode(&root), Cache::Off);
        fs::remove_dir(&off).unwrap();
        fs::write(&off, b"any content").unwrap();
        assert_eq!(mode(&root), Cache::Off);
        fs::remove_file(&off).unwrap();
        attempt(&mut routing, &root, Some(b"first"), 0);
        attempt(&mut routing, &root, Some(b"pending"), 1);
        // An unrelated room ended after the gap. Only a warm attempt can spend the write.
        assert!(routing.service(true, &root, WRITE_GAP_MS).is_none());
        assert!(routing.service(false, &root, WRITE_GAP_MS).is_none());
        // An off attempt stays off even if the opt-out is removed before it ends.
        flag(&root, OFF_FLAG);
        let mut fake = Fake::default();
        assert_eq!(routing.start(&root, &mut fake, 1), (Cache::Off, None));
        fs::remove_file(&off).unwrap();
        assert!(routing.service(true, &root, WRITE_GAP_MS).is_none());
        assert!(routing.service(false, &root, WRITE_GAP_MS).is_none());
        attempt(&mut routing, &root, None, WRITE_GAP_MS + 1);
        assert_eq!(fs::read(root.join(LIVE)).unwrap(), b"first");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn the_cold_flag_neither_reads_nor_exports_nor_writes_and_drops_an_earlier_rooms_snapshot() {
        let root = dir("cold");
        fs::write(root.join(LIVE), b"stored").unwrap();
        let mut routing = Routing::default();
        // A warm room inside the minute after a write leaves its snapshot waiting.
        attempt(&mut routing, &root, Some(b"one"), 0);
        let (_, lines) = attempt(&mut routing, &root, Some(b"pending"), 1);
        assert_eq!(lines.last(), Some(&line("export", Class::Ok, 7)));
        // The cold flag wins over the default: started cold with nothing, no export, no write,
        // and the earlier room's snapshot is not committed under the cold room.
        flag(&root, COLD_FLAG);
        let (fake, lines) = attempt(&mut routing, &root, Some(b"cold table"), 10 * WRITE_GAP_MS);
        assert_eq!(fake.starts, [(RoutingStart::Cold, Vec::new())]);
        assert_eq!((fake.exports, lines), (0, vec![line("read", Class::Cold, 0)]));
        assert_eq!(fs::read(root.join(LIVE)).unwrap(), b"one");
        fs::remove_file(root.join(COLD_FLAG)).unwrap();
        assert!(routing.service(true, &root, 20 * WRITE_GAP_MS).is_none() && routing.service(false, &root, 20 * WRITE_GAP_MS).is_none(), "dropped, not deferred");
        // Set the flag after export while the warm room is still open.
        let mut fake = Fake { table: Some(b"late".to_vec()), ..Fake::default() };
        let (mut cache, _) = routing.start(&root, &mut fake, 1);
        assert_eq!(routing.release(&mut cache, &mut fake, Some(2)), Some(line("export", Class::Ok, 4)));
        assert!(routing.service(true, &root, 30 * WRITE_GAP_MS).is_none());
        flag(&root, COLD_FLAG);
        assert!(routing.service(false, &root, 30 * WRITE_GAP_MS).is_none());
        fs::remove_file(root.join(COLD_FLAG)).unwrap();
        attempt(&mut routing, &root, None, 31 * WRITE_GAP_MS);
        assert_eq!(fs::read(root.join(LIVE)).unwrap(), b"one");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn with_the_opt_out_nothing_is_read_exported_or_written_and_the_adapter_is_not_called() {
        let root = dir("off");
        fs::write(root.join(LIVE), b"stored").unwrap();
        flag(&root, OFF_FLAG);
        let mut routing = Routing::default();
        let (fake, lines) = attempt(&mut routing, &root, Some(b"table"), 10 * WRITE_GAP_MS);
        assert!(fake.starts.is_empty() && fake.exports == 0 && lines.is_empty());
        assert!(routing.0.is_none(), "nothing is even allocated");
        assert_eq!(fs::read(root.join(LIVE)).unwrap(), b"stored");
        let mut names: Vec<_> = fs::read_dir(&root).unwrap().map(|entry| entry.unwrap().file_name()).collect();
        names.sort();
        assert_eq!(names, [std::ffi::OsString::from(OFF_FLAG), std::ffi::OsString::from(LIVE)]);
        // The cold flag wins over the opt-out too.
        flag(&root, COLD_FLAG);
        let (fake, lines) = attempt(&mut routing, &root, Some(b"table"), 20 * WRITE_GAP_MS);
        assert_eq!(fake.starts, [(RoutingStart::Cold, Vec::new())]);
        assert_eq!((fake.exports, lines), (0, vec![line("read", Class::Cold, 0)]));
        assert_eq!(fs::read(root.join(LIVE)).unwrap(), b"stored");
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn routing_log_lines_carry_a_class_and_a_length_only() {
        let root = dir("lines");
        // A blob as the adapter would write it: magic, then an address, a port and an id.
        let blob: Vec<u8> = b"EDRC".iter().chain(&[1, 0, 34, 0, 1, 0, 0, 0, 0, 0, 0, 0]).chain(&[203, 0, 113, 7, 0x1a, 0xe1]).chain(&[0xab; 28]).copied().collect();
        fs::write(root.join(LIVE), &blob).unwrap();
        let mut routing = Routing::default();
        let mut table = blob.clone();
        table[16] = 198;
        let (_, lines) = attempt(&mut routing, &root, Some(&table), 0);
        let text: Vec<String> = lines.iter().map(ToString::to_string).collect();
        assert_eq!(text, ["p2p routing read=ok len=50", "p2p routing export=ok len=50", "p2p routing write=ok len=50"]);
        for class in [Class::Cold, Class::None, Class::Ok, Class::Pending, Class::Zero, Class::Oversize, Class::Error] {
            for what in ["read", "export", "write"] {
                let text = line(what, class, ROUTING_CACHE_MAX).to_string();
                let (head, len) = text.split_once(" len=").unwrap();
                assert_eq!(head, format!("p2p routing {what}={}", class.token()));
                assert!(len.parse::<usize>().is_ok() && !text.contains("refus") && !text.contains('.') && !text.contains(':'));
            }
        }
        assert_eq!(Path::new(ROOT).join(LIVE), Path::new("sd:/ultimate/smash-switch-connect/p2p-routing.bin"));
        let _ = fs::remove_dir_all(&root);
    }
}
