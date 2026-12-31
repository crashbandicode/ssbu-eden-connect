//! The disk credentials: the renewable OpenSmash session and the Pando account session.
//! Both use the same sealing, staged write, live/prior rotation and startup recovery, each
//! in its own folder, under its own key and with its own validator.
use super::{official::token, Scratch, HEAD_LIMIT};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    marker::PhantomData,
    path::Path,
    sync::atomic::{AtomicBool, Ordering},
};

/// Which provider's session a store holds: its key label and what a valid value is.
pub(crate) trait Kind {
    const LABEL: &'static [u8];
    /// A saved Pando session starts a new sign-in. OpenSmash refreshes continue the same sign-in.
    const NEW_GENERATION_ON_SAVE: bool = false;
    /// The service word that starts this store's log lines.
    const NAME: &'static str;
    fn check(value: &[u8]) -> io::Result<()>;
    #[cfg(any(target_os = "switch", test))]
    fn rejected(r: &super::Response) -> bool { r.status == 401 }
    /// Set once this kind's first device-key resolution of the boot has been reported.
    fn resolved() -> &'static AtomicBool;
}

/// The renewable OpenSmash credential.
#[derive(Default)]
pub(crate) struct OpenSmash;
impl Kind for OpenSmash {
    const LABEL: &'static [u8] = protection::OPENSMASH_LABEL;
    const NAME: &'static str = "opensmash";
    #[cfg(any(target_os = "switch", test))]
    fn rejected(r: &super::Response) -> bool { super::official::rejected_credential(r) }
    fn check(value: &[u8]) -> io::Result<()> { token(value) }
    fn resolved() -> &'static AtomicBool { static ONCE: AtomicBool = AtomicBool::new(false); &ONCE }
}

/// The Pando account session (`https::pando::Session`): format, origin and access bearer.
#[derive(Default)]
pub(crate) struct Pando;
impl Kind for Pando {
    const NEW_GENERATION_ON_SAVE: bool = true;
    const LABEL: &'static [u8] = protection::PANDO_LABEL;
    const NAME: &'static str = "pando";
    fn check(value: &[u8]) -> io::Result<()> { super::pando::Session::parse(value).map(drop) }
    fn resolved() -> &'static AtomicBool { static ONCE: AtomicBool = AtomicBool::new(false); &ONCE }
}

/// Why the store erased its record. Each is one class-only line: no record bytes, sizes,
/// keys or ids. The store runs on SSC's own threads only (editor, account helpers), never a
/// game hook, so the line goes through the plugin's event log directly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Cleared {
    /// An earlier erase stopped midway; `load` finishes it.
    ErasingRetry,
    /// The first builds' record: the credential in the clear.
    Plain,
    /// The player signed out.
    SignOut,
    /// The provider no longer takes the credential, or turned a new sign-in down.
    Rejected,
}

/// Why this start cannot use the record it found. The record stays: the right key may be back at
/// the next start (the identity call failed once, the card was in another console, another build
/// of SSC wrote it), and a new sign-in takes its place in any case. One class-only line a start.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unusable {
    /// The record read back is not a sealed record (header and length class).
    Envelope { header: bool, len: protection::Len },
    /// The record did not open; `fresh`: the device key was resolved by this load.
    Unopened { step: protection::Unopened, fresh: bool },
}

impl Unusable {
    fn line(self, service: &str) -> String {
        match self {
            Self::Envelope { header, len } => format!(
                "{service} store unopened reason=envelope header={} len={}",
                if header { "ok" } else { "bad" }, len.word()),
            Self::Unopened { step, fresh } => format!(
                "{service} store unopened reason={} key={}", step.word(), if fresh { "fresh" } else { "cached" }),
        }
    }
}

impl Cleared {
    fn line(self, service: &str) -> String {
        match self {
            Self::ErasingRetry => format!("{service} store cleared reason=erasing_retry"),
            Self::Plain => format!("{service} store cleared reason=plain"),
            Self::SignOut => format!("{service} store cleared reason=sign_out"),
            Self::Rejected => format!("{service} store cleared reason=rejected"),
        }
    }
}

#[inline(never)]
#[cold]
fn report(line: &str) {
    #[cfg(target_os = "switch")]
    crate::runtime::event(line);
    #[cfg(not(target_os = "switch"))]
    tests::LINES.with(|lines| lines.borrow_mut().push(line.to_owned()));
}

pub(crate) fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

// SDMC flushes the staged file before either rename. nn::fs::Commit is
// a save-data operation and aborts on this mount (0x327202).
pub(crate) fn sync_directory(_root: &Path) -> io::Result<()> {
    #[cfg(not(target_os = "switch"))]
    File::open(_root)?.sync_all()?;
    Ok(())
}

fn recover(root: &Path) -> io::Result<()> {
    let previous = root.join("session.prev");
    if previous.try_exists()? {
        let live = root.join("session.bin");
        if live.try_exists()? {
            remove(&previous)?;
        } else {
            fs::rename(&previous, &live)?;
        }
        sync_directory(root)?;
    }
    remove(&root.join("session.tmp"))
}

mod protection;
pub(crate) use protection::digest;
#[cfg(target_os = "switch")]
pub(crate) use protection::{set_host, Host};
use protection::{Binding, OVERHEAD};

/// SSC's own device id (Ruling 1307 B1), in SSC's folder beside the stores' folders: 16 random
/// bytes, made once and kept. Sign-out leaves it.
const OWN_ID: &str = "seal.id";
const OWN_ID_STAGED: &str = "seal.tmp";
/// One reader or maker at a time: both stores may resolve their key at once on two threads.
static OWN_ID_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// The folder that holds `OWN_ID`: the parent of a store's folder.
fn own_dir(root: &Path) -> &Path { root.parent().unwrap_or(root) }

/// SSC's own id from `dir`. A missing file, or one of the wrong length or all zero, gets a new
/// id (a record sealed under the old one then no longer opens, and the player signs in again).
/// A file that exists but cannot be read is an error: nothing is replaced, and the store keeps
/// the account in RAM for this boot. Never logged: only "made" or "replaced".
fn own_id(dir: &Path) -> io::Result<[u8; 16]> {
    let _one = OWN_ID_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let path = dir.join(OWN_ID);
    let mut id = [0u8; 16];
    // The Switch reports a missing read-only open as `Other`: absence is asked first.
    let replaced = if path.try_exists()? {
        let mut file = File::open(&path)?;
        if file.metadata()?.len() == id.len() as u64 {
            io::Read::read_exact(&mut file, &mut id)?;
            if id != [0; 16] { return Ok(id); }
        }
        drop(file);
        remove(&path)?;
        true
    } else { false };
    protection::random(&mut id)?;
    if id == [0; 16] { return Err(io::ErrorKind::InvalidData.into()); }
    fs::create_dir_all(dir)?;
    let staged = dir.join(OWN_ID_STAGED);
    remove(&staged)?;
    let written = reserve(&staged, id.len()).and_then(|mut file| { file.write_all(&id)?; file.sync_all() })
        .and_then(|()| fs::rename(&staged, &path)).and_then(|()| sync_directory(dir));
    if let Err(error) = written {
        crate::https::wipe(&mut id);
        let _ = remove(&staged);
        return Err(error);
    }
    report(if replaced { "store own id replaced" } else { "store own id made" });
    Ok(id)
}

// The Switch SD handle must be exclusive-created and sized before any write.
pub(crate) fn reserve(path: &Path, length: usize) -> io::Result<File> {
    let file = OpenOptions::new().create(true).create_new(true).truncate(false).write(true).open(path)?;
    file.set_len(length as u64)?;
    Ok(file)
}

// Only the CCM envelope reaches the filesystem, including intermediate generations.
fn save(root: &Path, key: &protection::Key, value: &[u8], check: fn(&[u8]) -> io::Result<()>) -> io::Result<()> {
    check(value)?;
    let record = protection::seal(key, value)?;
    fs::create_dir_all(root)?;
    recover(root)?;
    let tmp = root.join("session.tmp");
    let live = root.join("session.bin");
    let prev = root.join("session.prev");
    let mut file = reserve(&tmp, record.len())?;
    file.write_all(&record)?;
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

pub(crate) struct Store<K: Kind = OpenSmash> {
    generation: u64,
    binding: Binding,
    pending: Option<Scratch>,
    erasing: bool,
    /// This start has said why it cannot use the record.
    said: bool,
    kind: PhantomData<K>,
}

impl<K: Kind> Default for Store<K> {
    fn default() -> Self {
        Self { generation: 0, binding: Binding::default(), pending: None, erasing: false, said: false, kind: PhantomData }
    }
}

impl<K: Kind> Store<K> {
    /// The account in `root` is kept across boots: a device key exists.
    pub(crate) fn persistent(&mut self, root: &Path) -> bool { Self::key(&mut self.binding, root).0.is_some() }

    /// The device key, and whether this call resolved it (the store's first use this boot).
    /// The boot's first resolution of each kind is reported once, with its thread's class.
    fn key<'a>(binding: &'a mut Binding, root: &Path) -> (Option<&'a protection::Key>, bool) {
        let fresh = binding.unchecked();
        let key = binding.key(K::LABEL, || own_id(own_dir(root)));
        if fresh && key.is_some() && !K::resolved().swap(true, Ordering::AcqRel) {
            report(&format!("{} store key resolved thread={}", K::NAME, protection::thread()));
        }
        (key, fresh)
    }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    /// The player signed out: erase the saved record.
    pub(crate) fn clear(&mut self, root: &Path) -> io::Result<()> {
        self.erase(root, Cleared::SignOut)
    }

    /// Erase the saved record, after one reason line.
    fn erase(&mut self, root: &Path, reason: Cleared) -> io::Result<()> {
        report(&reason.line(K::NAME));
        self.generation = self.generation.wrapping_add(1);
        self.pending = None;
        self.erasing = true;
        if root.try_exists()? {
            for name in ["session.prev", "session.tmp", "session.bin"] {
                remove(&root.join(name))?;
            }
            sync_directory(root)?;
        }
        self.erasing = false;
        Ok(())
    }

    /// The record is of no use to this start: said once, and left where it is.
    fn unusable(&mut self, why: Unusable) -> Option<Scratch> {
        if !std::mem::replace(&mut self.said, true) { report(&why.line(K::NAME)); }
        None
    }

    /// The session, or None. Loading never erases a sign-in: a record that does not open now stays
    /// (`Unusable`). It only finishes an erase that was asked for, and removes the first builds'
    /// record, which has the credential in the clear.
    pub(crate) fn load(&mut self, root: &Path) -> io::Result<Option<Scratch>> {
        if self.erasing {
            self.erase(root, Cleared::ErasingRetry)?;
        }
        if let Some(value) = self.pending.as_ref() {
            if let Some(key) = Self::key(&mut self.binding, root).0 {
                save(root, key, value.bytes(), K::check)?;
                return Ok(self.pending.take());
            }
            return Ok(Some(Scratch::concat(&[value.bytes()])));
        }
        if !root.try_exists()? { return Ok(None); }
        recover(root)?;
        let live = root.join("session.bin");
        if !live.try_exists()? { return Ok(None); }
        let bytes = Scratch::read_limited(&mut File::open(live)?, HEAD_LIMIT + OVERHEAD + 1)?;
        let record = match protection::envelope(bytes.bytes()) {
            Ok(record) => record,
            Err(_) if bytes.bytes().starts_with(b"SSC1") => {
                self.erase(root, Cleared::Plain)?;
                return Ok(None);
            }
            Err(_) => {
                let (header, len) = protection::shape(bytes.bytes());
                return Ok(self.unusable(Unusable::Envelope { header, len }));
            }
        };
        // A transient inability to obtain the identity is not an authentication
        // failure. Preserve the protected record until the player signs in again.
        let (Some(key), fresh) = Self::key(&mut self.binding, root) else { return Ok(None); };
        match protection::open(key, record, K::check) {
            Ok(value) => Ok(Some(value)),
            Err(step) => Ok(self.unusable(Unusable::Unopened { step, fresh })),
        }
    }

    pub(crate) fn rotated(&mut self, root: &Path, generation: u64, value: &[u8]) -> io::Result<()> {
        if self.generation != generation || self.erasing {
            return Err(io::ErrorKind::Interrupted.into());
        }
        K::check(value)?;
        // From this point load() can return the new record even if saving it to
        // disk fails. A delayed rejection of the previous record must miss it.
        if K::NEW_GENERATION_ON_SAVE { self.generation = self.generation.wrapping_add(1); }
        self.pending = Some(Scratch::concat(&[value]));
        if let Some(key) = Self::key(&mut self.binding, root).0 {
            save(root, key, value, K::check)?;
            self.pending = None;
        }
        // Without a key this sign-in is for this boot; the saved one is there at the next start.
        Ok(())
    }

    pub(crate) fn refused(&mut self, root: &Path, generation: u64) -> io::Result<()> {
        if generation == self.generation {
            if self.pending.is_some() && Self::key(&mut self.binding, root).0.is_none() {
                // A sign-in for this boot: the record on the card is another one.
                report(&Cleared::Rejected.line(K::NAME));
                self.generation = self.generation.wrapping_add(1);
                self.pending = None;
                return Ok(());
            }
            self.erase(root, Cleared::Rejected)?;
        }
        Ok(())
    }

    /// Only a rejected credential clears the saved record, not a refusal to play.
    #[cfg(any(target_os = "switch", test))]
    pub(crate) fn answered(&mut self, root: &Path, generation: u64, answer: &io::Result<super::Response>) -> io::Result<()> {
        if answer.as_ref().is_ok_and(K::rejected) {
            self.refused(root, generation)?;
        }
        Ok(())
    }
}

#[cfg(any(target_os = "switch", test))]
impl Store<OpenSmash> {
    /// A browser handoff is not the saved credential. Only a successful rotation can
    /// replace a record this boot could not open.
    pub(crate) fn initial_answer(&mut self, root: &Path, generation: u64, resuming: bool,
        answer: &io::Result<super::Response>) -> io::Result<()> {
        if resuming { self.answered(root, generation, answer) } else { Ok(()) }
    }
}

/// A sign-in job owns the saved record from the moment it starts until it has
/// run its answer through `rotated` or `refused`. No second renewal starts
/// from the same record meanwhile. `ticket_renewal` is the lobby-ticket
/// renewal job, which rotates the same record.
#[cfg(any(target_os = "switch", test))]
pub(crate) fn renewal_blocked(sign_in_job: bool, ticket_renewal: bool) -> bool {
    sign_in_job || ticket_renewal
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cell::RefCell;
    type Store = super::Store<OpenSmash>;

    thread_local! {
        /// The store's reason lines on this test thread (the host's `report`).
        pub(super) static LINES: RefCell<Vec<String>> = const { RefCell::new(Vec::new()) };
    }

    /// This thread's reason lines since the last call. Each is checked class-only: words,
    /// `_`, `=` and spaces, so no record byte, size, key or id (no digit, no hex) is in it.
    fn lines() -> Vec<String> {
        let lines = LINES.with(|l| std::mem::take(&mut *l.borrow_mut()));
        for line in &lines {
            assert!(line.len() < 80 && line.bytes().all(|b| b.is_ascii_lowercase() || b"_= ".contains(&b)), "{line}");
            assert!(!line.contains("refus"), "{line}");
        }
        lines
    }
    fn cleared(lines: &[String]) -> Vec<&str> {
        lines.iter().map(String::as_str).filter(|l| l.contains(" cleared ")).collect()
    }
    fn unopened(lines: &[String]) -> Vec<&str> {
        lines.iter().map(String::as_str).filter(|l| l.contains(" unopened ")).collect()
    }
    fn root(name: &str) -> std::path::PathBuf {
        let root = std::env::temp_dir().join(format!("ssc-reason-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        root
    }

    /// Two kinds under one label: `Loose` seals what `Strict`'s validator then turns down.
    struct Loose;
    struct Strict;
    struct Resolve;
    impl Kind for Loose {
        const LABEL: &'static [u8] = b"Smash Switch Connect/test/session/v1";
        const NAME: &'static str = "test";
        fn check(_: &[u8]) -> io::Result<()> { Ok(()) }
        fn resolved() -> &'static AtomicBool { static ONCE: AtomicBool = AtomicBool::new(false); &ONCE }
    }
    impl Kind for Strict {
        const LABEL: &'static [u8] = Loose::LABEL;
        const NAME: &'static str = "test";
        fn check(_: &[u8]) -> io::Result<()> { Err(io::ErrorKind::InvalidData.into()) }
        fn resolved() -> &'static AtomicBool { Loose::resolved() }
    }
    impl Kind for Resolve {
        const LABEL: &'static [u8] = b"Smash Switch Connect/resolve/session/v1";
        const NAME: &'static str = "resolve";
        fn check(_: &[u8]) -> io::Result<()> { Ok(()) }
        fn resolved() -> &'static AtomicBool { static ONCE: AtomicBool = AtomicBool::new(false); &ONCE }
    }

    #[test]
    fn reason_erasing_retry() {
        let root = root("retry");
        let mut s = Store::default();
        s.rotated(&root, 0, b"synthetic-retry-secret").unwrap();
        lines();
        s.erasing = true;
        assert!(s.load(&root).unwrap().is_none() && !root.join("session.bin").exists());
        assert_eq!(cleared(&lines()), ["opensmash store cleared reason=erasing_retry"]);
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn unopened_envelope_header_and_length_classes() {
        let root = root("envelope");
        let live = root.join("session.bin");
        let long = [&b"SSC\x02"[..], &[7u8; OVERHEAD + crate::https::HEAD_LIMIT][..]].concat();
        for (bytes, line) in [
            (&b""[..], "pando store unopened reason=envelope header=bad len=empty"),
            (&b"SSC\x02short"[..], "pando store unopened reason=envelope header=ok len=short"),
            (&[b'X'; OVERHEAD + 9][..], "pando store unopened reason=envelope header=bad len=ok"),
            (&long[..], "pando store unopened reason=envelope header=ok len=long"),
        ] {
            fs::create_dir_all(&root).unwrap();
            fs::write(&live, bytes).unwrap();
            let mut s = super::Store::<Pando>::default();
            for _ in 0..3 { assert!(s.load(&root).unwrap().is_none() && fs::read(&live).unwrap() == bytes); }
            assert_eq!(lines(), [line], "once a start");
        }
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unopened_decrypt_tag_with_cached_and_fresh_key() {
        let root = root("tag");
        let live = root.join("session.bin");
        let mut s = Store::default();
        s.rotated(&root, 0, b"synthetic-tag-secret").unwrap();
        let mut bad = fs::read(&live).unwrap();
        let last = bad.len() - 1;
        bad[last] ^= 0x80;
        // The key was resolved by the sign-in's save: cached at this load.
        fs::write(&live, &bad).unwrap();
        assert!(s.load(&root).unwrap().is_none());
        // A store's first load after a reboot resolves it: fresh.
        assert!(Store::default().load(&root).unwrap().is_none());
        assert_eq!(fs::read(&live).unwrap(), bad);
        assert_eq!(unopened(&lines()), ["opensmash store unopened reason=decrypt_tag key=cached",
            "opensmash store unopened reason=decrypt_tag key=fresh"]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unopened_decrypt_count() {
        use protection::{decrypted, Unopened};
        // The CCM call's count is checked before its tag.
        assert_eq!(decrypted(false, true), Err(Unopened::Count));
        assert_eq!(decrypted(false, false), Err(Unopened::Count));
        assert_eq!(decrypted(true, false), Err(Unopened::Tag));
        assert_eq!(decrypted(true, true), Ok(()));
        // The host oracle cannot shorten the count.
        assert_eq!(Unusable::Unopened { step: Unopened::Count, fresh: false }.line("pando"), "pando store unopened reason=decrypt_count key=cached");
        assert_eq!(Unusable::Unopened { step: Unopened::Count, fresh: true }.line("pando"), "pando store unopened reason=decrypt_count key=fresh");
    }

    #[test]
    fn unopened_check() {
        let root = root("check");
        super::Store::<Loose>::default().rotated(&root, 0, b"synthetic-check-secret").unwrap();
        lines();
        assert!(super::Store::<Strict>::default().load(&root).unwrap().is_none());
        assert!(super::Store::<Loose>::default().load(&root).unwrap().is_some());
        assert_eq!(unopened(&lines()), ["test store unopened reason=check key=fresh"]);
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn reason_sign_out_rejected_and_plain() {
        let root = root("authority");
        let mut s = Store::default();
        s.rotated(&root, 0, b"synthetic-authority-secret").unwrap();
        s.clear(&root).unwrap();
        s.rotated(&root, s.generation(), b"synthetic-authority-secret").unwrap();
        // A stale generation erases nothing and says nothing.
        s.refused(&root, s.generation().wrapping_sub(1)).unwrap();
        s.refused(&root, s.generation()).unwrap();
        s.rotated(&root, s.generation(), b"synthetic-authority-secret").unwrap();
        fs::write(root.join("session.bin"), b"SSC1\0\x06legacy").unwrap();
        assert!(Store::default().load(&root).unwrap().is_none() && !root.join("session.bin").exists());
        assert_eq!(cleared(&lines()), ["opensmash store cleared reason=sign_out",
            "opensmash store cleared reason=rejected", "opensmash store cleared reason=plain"]);
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn key_resolved_once_per_boot_with_thread_class() {
        use protection::thread_class;
        assert_eq!(thread_class(Some(b"smash-switch-connect")), "editor");
        for name in [&b"ssc-pando-account"[..], b"ssc-account", b"ssc-ticket"] { assert_eq!(thread_class(Some(name)), "signin"); }
        assert_eq!(thread_class(Some(b"ssc-https-dns")), "other");
        assert_eq!(thread_class(None), "other");
        let seen = std::thread::Builder::new().name("ssc-pando-account".into()).spawn(|| {
            assert!(super::Store::<Resolve>::default().persistent(Path::new("/nonexistent-ssc-resolve")));
            assert!(super::Store::<Resolve>::default().persistent(Path::new("/nonexistent-ssc-resolve")));
            lines()
        }).unwrap().join().unwrap();
        assert_eq!(seen, ["resolve store key resolved thread=signin"]);
    }

    #[test]
    fn rotation_restart_and_interrupted_publish() {
        let root = std::env::temp_dir().join(format!("ssc-rotate-{}", std::process::id()));
        let mut s = Store::default();
        assert!(s.load(&root).unwrap().is_none());
        s.rotated(&root, 0, b"synthetic-one").unwrap();
        let live = root.join("session.bin");
        let tmp = root.join("session.tmp");
        fs::write(&tmp, b"partial").unwrap();
        assert_eq!(s.load(&root).unwrap().unwrap().bytes(), b"synthetic-one");
        fs::rename(&live, root.join("session.prev")).unwrap();
        fs::write(&tmp, b"SSC1").unwrap();
        assert_eq!(s.load(&root).unwrap().unwrap().bytes(), b"synthetic-one");
        s.rotated(&root, 0, b"two").unwrap();
        fs::write(root.join("session.prev"), b"previous").unwrap();
        assert_eq!(
            Store::default().load(&root).unwrap().unwrap().bytes(),
            b"two"
        );
        assert!(!root.join("session.prev").exists());
        fs::create_dir(&tmp).unwrap();
        assert!(s.rotated(&root, 0, b"synthetic-three").is_err());
        fs::remove_dir(&tmp).unwrap();
        assert_eq!(s.load(&root).unwrap().unwrap().bytes(), b"synthetic-three");
        s.clear(&root).unwrap();
        assert!(s.rotated(&root, 0, b"late").is_err());
        s.rotated(&root, s.generation(), b"other").unwrap();
        s.refused(&root, 0).unwrap();
        assert!(s.load(&root).unwrap().is_some());
        s.refused(&root, s.generation()).unwrap();
        assert!(Store::default().load(&root).unwrap().is_none());
        fs::write(&live, b"SSC1\0\x04xx").unwrap();
        assert!(s.load(&root).unwrap().is_none() && !live.exists());
        fs::remove_dir(root).unwrap();
    }
    #[test]
    fn foreign_and_tampered_records_do_not_open_and_a_plain_one_is_erased() {
        let root = std::env::temp_dir().join(format!("ssc-auth-{}", std::process::id()));
        let mut original = Store::default();
        original.rotated(&root, 0, b"synthetic-secret").unwrap();
        let file = root.join("session.bin");
        let data = fs::read(&file).unwrap();
        assert!(!data.windows(16).any(|w| w == b"synthetic-secret"));
        let mut foreign = Store { binding: Binding::from_id([2;16], OpenSmash::LABEL), ..Store::default() };
        assert!(foreign.load(&root).unwrap().is_none() && fs::read(&file).unwrap() == data);
        for i in [0,3,4, 16, data.len()-1] {
            let mut bad=data.clone(); bad[i]^=0x80; fs::write(&file,&bad).unwrap();
            assert!(original.load(&root).unwrap().is_none() && fs::read(&file).unwrap() == bad);
        }
        fs::write(&file,b"SSC1\0\x06legacy").unwrap();
        assert!(original.load(&root).unwrap().is_none() && !file.exists());
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn getter_failure_keeps_one_ram_session_and_creates_no_record() {
        let root=std::env::temp_dir().join(format!("ssc-no-id-{}",std::process::id()));
        let mut ram=Store {binding:Binding::Unavailable,..Store::default()};
        assert!(!ram.persistent(&root));
        assert!(ram.load(&root).unwrap().is_none());
        ram.rotated(&root,0,b"ram-only").unwrap();
        assert_eq!(ram.load(&root).unwrap().unwrap().bytes(),b"ram-only");
        assert_eq!(ram.load(&root).unwrap().unwrap().bytes(),b"ram-only");
        assert!(!root.exists());
        ram.clear(&root).unwrap();
        assert!(ram.load(&root).unwrap().is_none());
    }

    // Ruling 1307 B1: SSC's own id on an emulator whose pseudo-device ID is zero or missing.
    use protection::{set_host, source, Host, Source, IDENTITY};

    /// SSC's folder for one test, with the store's folder inside it (as on the card).
    fn ssc(name: &str) -> (std::path::PathBuf, std::path::PathBuf) {
        let dir = std::env::temp_dir().join(format!("ssc-own-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let root = dir.join("opensmash");
        (dir, root)
    }

    #[test]
    fn source_of_the_device_key() {
        let id = Some([7; 16]);
        for host in [Host::Unknown, Host::Console, Host::Emulator] {
            assert_eq!(source(id, host), Source::Title([7; 16]), "a usable ID is always used: {host:?}");
        }
        for missing in [None, Some([0; 16])] {
            assert_eq!(source(missing, Host::Emulator), Source::Own);
            assert_eq!(source(missing, Host::Console), Source::None, "a console keeps RAM only, as before");
            assert_eq!(source(missing, Host::Unknown), Source::None, "not certain: as before");
        }
        assert_eq!(Host::of(true, true), Host::Emulator, "Ruling 1000: Eden if any fact says emulator");
        assert_eq!(Host::of(false, true), Host::Console);
        assert_eq!(Host::of(false, false), Host::Unknown);
    }

    #[test]
    fn emulator_without_id_keeps_the_account_across_boots() {
        for missing in [Some([0; 16]), None] {
            let (dir, root) = ssc("boots");
            IDENTITY.with(|i| i.set(missing));
            set_host(Host::Emulator);
            let mut s = Store::default();
            s.rotated(&root, 0, b"synthetic-eden-secret").unwrap();
            assert!(s.persistent(&root));
            assert!(root.join("session.bin").exists());
            let own = fs::read(dir.join(OWN_ID)).unwrap();
            assert_eq!(own.len(), 16);
            assert!(own != [0; 16]);
            assert!(!fs::read(root.join("session.bin")).unwrap().windows(16).any(|w| w == own));
            // The next boot: a new store, the same folder.
            let mut next = Store::default();
            assert_eq!(next.load(&root).unwrap().unwrap().bytes(), b"synthetic-eden-secret");
            assert!(next.persistent(&root));
            assert_eq!(fs::read(dir.join(OWN_ID)).unwrap(), own, "made once and kept");
            // Sign-out removes the account, not the id.
            next.clear(&root).unwrap();
            assert!(dir.join(OWN_ID).exists());
            assert_eq!(own_lines(), ["store own id made", "opensmash store cleared reason=sign_out"]);
            fs::remove_dir_all(dir).unwrap();
        }
    }

    /// This thread's lines without the once-per-boot "key resolved" line (another test of the
    /// same kind may have reported it first).
    fn own_lines() -> Vec<String> { lines().into_iter().filter(|l| !l.contains(" key resolved ")).collect() }

    #[test]
    fn console_without_id_stays_in_ram_as_before() {
        let (dir, root) = ssc("console");
        IDENTITY.with(|i| i.set(Some([0; 16])));
        set_host(Host::Console);
        let mut s = Store::default();
        s.rotated(&root, 0, b"synthetic-console-secret").unwrap();
        assert!(!s.persistent(&root));
        assert_eq!(s.load(&root).unwrap().unwrap().bytes(), b"synthetic-console-secret");
        assert!(!dir.exists(), "no record and no own id");
        assert!(Store::default().load(&root).unwrap().is_none());
        assert!(own_lines().is_empty());
    }

    #[test]
    fn verdict_known_after_the_first_use_decides_then() {
        let (dir, root) = ssc("later");
        IDENTITY.with(|i| i.set(None));
        // The sign-in finishes before the plugin has a verdict, or while the kernel facts
        // alone said console (B does on Eden too) and nsd's fact was not read yet.
        set_host(Host::Console);
        let mut s = Store::default();
        assert!(!s.persistent(&root));
        s.rotated(&root, 0, b"synthetic-later-secret").unwrap();
        assert!(!root.join("session.bin").exists() && !dir.join(OWN_ID).exists());
        assert_eq!(s.load(&root).unwrap().unwrap().bytes(), b"synthetic-later-secret");
        // Then the verdict arrives: the next use saves the account sealed under SSC's own id.
        set_host(Host::Emulator);
        assert_eq!(s.load(&root).unwrap().unwrap().bytes(), b"synthetic-later-secret");
        assert!(s.persistent(&root) && root.join("session.bin").exists());
        assert_eq!(Store::default().load(&root).unwrap().unwrap().bytes(), b"synthetic-later-secret");
        // A later verdict never takes the emulator back.
        set_host(Host::Console);
        assert!(Store::default().persistent(&root));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn damaged_or_missing_own_id_means_a_new_id_and_choose_sign_in() {
        IDENTITY.with(|i| i.set(Some([0; 16])));
        set_host(Host::Emulator);
        for damage in ["short", "zero", "missing"] {
            let (dir, root) = ssc(damage);
            Store::default().rotated(&root, 0, b"synthetic-damage-secret").unwrap();
            let own = dir.join(OWN_ID);
            let before = fs::read(&own).unwrap();
            match damage {
                "short" => fs::write(&own, [9; 15]).unwrap(),
                "zero" => fs::write(&own, [0; 16]).unwrap(),
                _ => fs::remove_file(&own).unwrap(),
            }
            own_lines();
            // The next boot: no account ("Choose Sign in"), a new id, no error.
            let mut next = Store::default();
            assert!(next.load(&root).unwrap().is_none(), "{damage}");
            assert!(next.persistent(&root), "{damage}");
            let after = fs::read(&own).unwrap();
            assert!(after.len() == 16 && after != [0; 16] && after != before, "{damage}");
            let made = if damage == "missing" { "store own id made" } else { "store own id replaced" };
            assert_eq!(own_lines(), [made, "opensmash store unopened reason=decrypt_tag key=fresh"], "{damage}");
            // And the boot after that keeps the new id and erases nothing either.
            let mut third = Store::default();
            assert!(third.load(&root).unwrap().is_none() && third.persistent(&root));
            assert_eq!(fs::read(&own).unwrap(), after);
            assert_eq!(own_lines(), ["opensmash store unopened reason=decrypt_tag key=fresh"], "{damage}");
            // Signing in again saves under the new id.
            third.rotated(&root, third.generation(), b"synthetic-again").unwrap();
            assert_eq!(Store::default().load(&root).unwrap().unwrap().bytes(), b"synthetic-again");
            fs::remove_dir_all(dir).unwrap();
        }
    }

    /// A start that cannot open the record says "not signed in" and no more: the next start that
    /// can open it finds the player signed in. The console's identity call can fail once, and a
    /// card can spend a start in another console.
    #[test]
    fn one_start_without_the_right_key_does_not_sign_the_player_out() {
        for (other, host) in [(None, Host::Emulator), (Some([6; 16]), Host::Console), (Some([6; 16]), Host::Emulator)] {
            let (dir, root) = ssc("other-key");
            set_host(host);
            IDENTITY.with(|i| i.set(Some([5; 16])));
            Store::default().rotated(&root, 0, b"synthetic-kept-secret").unwrap();
            IDENTITY.with(|i| i.set(other));
            let mut elsewhere = Store::default();
            assert!(elsewhere.load(&root).unwrap().is_none(), "another key opens nothing");
            assert!(elsewhere.load(&root).unwrap().is_none());
            IDENTITY.with(|i| i.set(Some([5; 16])));
            let next = Store::default().load(&root).unwrap();
            assert_eq!(next.expect("signed out by one start").bytes(), b"synthetic-kept-secret");
            // Sign Out still leaves nothing behind, whatever could be read.
            IDENTITY.with(|i| i.set(other));
            Store::default().clear(&root).unwrap();
            assert!(!root.join("session.bin").exists());
            fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn review_kept_a_rejected_new_exchange_cannot_erase_an_unopened_account() {
        use std::process::Command;
        const PHASE: &str = "SSC_STORE_REVIEW_PHASE";
        const PARENT: &str = "SSC_STORE_REVIEW_PARENT";
        if let Some(step) = std::env::var_os(PHASE) {
            let parent = std::env::var(PARENT).unwrap().parse::<u32>().unwrap();
            let root = std::env::temp_dir().join(format!("ssc-reason-first-exchange-{parent}"));
            let rejected = |status| super::super::response(format!(
                "HTTP/1.1 {status} fixture\r\nContent-Type: application/json\r\nContent-Length: 2\r\n\r\n{{}}").as_bytes());
            let mut store = Store::default();
            if step == "save" {
                store.rotated(&root, 0, b"synthetic-preserved").unwrap();
            } else if step == "other" {
                store.binding = Binding::Unavailable;
                assert!(store.load(&root).unwrap().is_none());
                for status in [400, 401] {
                    let answer = rejected(status);
                    assert_eq!(answer.as_ref().unwrap().status, status);
                    store.initial_answer(&root, store.generation(), false, &answer).unwrap();
                }
            } else {
                assert_eq!(step, "restore");
                assert_eq!(store.load(&root).unwrap().expect("lost the older record").bytes(), b"synthetic-preserved");
                store.initial_answer(&root, store.generation(), true, &rejected(401)).unwrap();
                assert!(store.load(&root).unwrap().is_none(), "its own rejection must still clear it");
            }
            return;
        }
        let root = root("first-exchange");
        let test = format!("{}::review_kept_a_rejected_new_exchange_cannot_erase_an_unopened_account",
            module_path!().split_once("::").unwrap().1);
        let run = |phase| {
            let child = Command::new(std::env::current_exe().unwrap())
                .args(["--exact", &test]).env(PHASE, phase).env(PARENT, std::process::id().to_string()).output().unwrap();
            assert!(child.status.success() && String::from_utf8_lossy(&child.stdout).contains("1 passed"), "{phase}");
        };
        run("save");
        let path = root.join("session.bin");
        let original = fs::read(&path).unwrap();
        run("other");
        assert!(fs::read(&path).is_ok_and(|record| record == original), "new sign-in erased the unopened account");
        run("restore");
        assert!(!path.exists());
        fs::remove_dir(root).unwrap();
    }

    /// A record of another build of SSC, or a damaged one, is not this build's to erase. A new
    /// sign-in takes its place.
    #[test]
    fn a_record_this_build_does_not_know_waits_for_a_new_sign_in() {
        let root = root("unknown");
        let live = root.join("session.bin");
        for bytes in [&b"SSC\x03a newer build's record, long enough to be one"[..], b"SSC\x02short", b""] {
            fs::create_dir_all(&root).unwrap();
            fs::write(&live, bytes).unwrap();
            let mut s = Store::default();
            assert!(s.load(&root).unwrap().is_none());
            assert_eq!(fs::read(&live).unwrap(), bytes);
            s.rotated(&root, s.generation(), b"synthetic-next").unwrap();
            assert_eq!(Store::default().load(&root).unwrap().unwrap().bytes(), b"synthetic-next");
            assert!(!root.join("session.prev").exists());
        }
        // The first builds wrote the credential in the clear: that one goes.
        fs::write(&live, b"SSC1\0\x06legacy").unwrap();
        assert!(Store::default().load(&root).unwrap().is_none() && !live.exists());
        fs::remove_dir(root).unwrap();
    }

    /// Without a device key a sign-in is "for this boot", and the saved one is back at the next
    /// start: neither the new sign-in nor its end at the service touches it. Sign Out does.
    #[test]
    fn a_sign_in_for_this_boot_leaves_the_saved_one() {
        let root = root("this-boot");
        let live = root.join("session.bin");
        Store::default().rotated(&root, 0, b"synthetic-saved").unwrap();
        let boot = || Store { binding: Binding::Unavailable, ..Store::default() };
        let mut s = boot();
        assert!(s.load(&root).unwrap().is_none());
        s.rotated(&root, 0, b"synthetic-this-boot").unwrap();
        assert_eq!(s.load(&root).unwrap().unwrap().bytes(), b"synthetic-this-boot");
        assert_eq!(Store::default().load(&root).unwrap().expect("signed out").bytes(), b"synthetic-saved");
        s.refused(&root, s.generation()).unwrap();
        assert!(s.load(&root).unwrap().is_none(), "the refused one is gone");
        assert_eq!(Store::default().load(&root).unwrap().expect("signed out").bytes(), b"synthetic-saved");
        let mut s = boot();
        s.rotated(&root, 0, b"synthetic-this-boot").unwrap();
        s.clear(&root).unwrap();
        assert!(s.load(&root).unwrap().is_none() && !live.exists());
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn unreadable_own_id_keeps_the_account_in_ram_once() {
        IDENTITY.with(|i| i.set(Some([0; 16])));
        set_host(Host::Emulator);
        let (dir, root) = ssc("unreadable");
        // Something that is not a file stands where the id belongs: nothing is replaced.
        fs::create_dir_all(dir.join(OWN_ID).join("keep")).unwrap();
        let mut s = Store::default();
        s.rotated(&root, 0, b"synthetic-ram-secret").unwrap();
        assert!(!s.persistent(&root) && !root.join("session.bin").exists());
        assert_eq!(s.load(&root).unwrap().unwrap().bytes(), b"synthetic-ram-secret");
        assert!(dir.join(OWN_ID).join("keep").exists());
        assert!(own_lines().is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn an_account_saved_with_a_real_id_still_opens_on_an_emulator() {
        // Our Eden gives a real pseudo-device ID: that key is used, SSC's own id is not made.
        let (dir, root) = ssc("real");
        set_host(Host::Emulator);
        IDENTITY.with(|i| i.set(Some([5; 16])));
        Store::default().rotated(&root, 0, b"synthetic-real-secret").unwrap();
        let mut next = Store::default();
        assert_eq!(next.load(&root).unwrap().unwrap().bytes(), b"synthetic-real-secret");
        assert!(next.persistent(&root) && !dir.join(OWN_ID).exists());
        // Both services share the one id when they need it.
        IDENTITY.with(|i| i.set(None));
        let pando = dir.join("pando");
        let mut p = super::Store::<Pando>::default();
        assert!(p.persistent(&pando));
        let mut o = Store::default();
        assert!(o.persistent(&dir.join("opensmash-2")));
        assert_eq!(fs::read_dir(&dir).unwrap().filter(|e| e.as_ref().unwrap().file_name() == OWN_ID).count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }
}
