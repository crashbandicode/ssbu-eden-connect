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
    /// Set once this kind's first device-key resolution of the boot has been reported.
    fn resolved() -> &'static AtomicBool;
}

/// The renewable OpenSmash credential.
#[derive(Default)]
pub(crate) struct OpenSmash;
impl Kind for OpenSmash {
    const LABEL: &'static [u8] = protection::OPENSMASH_LABEL;
    const NAME: &'static str = "opensmash";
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
    /// The record read back is not a sealed record (header and length class).
    Envelope { header: bool, len: protection::Len },
    /// The record did not open; `fresh`: the device key was resolved by this load.
    Unopened { step: protection::Unopened, fresh: bool },
    /// The player signed out.
    SignOut,
    /// The provider answered 400 or 401.
    Rejected,
    /// A sign-in without a device key supersedes the saved record.
    RamOnly,
}

impl Cleared {
    fn line(self, service: &str) -> String {
        let key = |fresh: bool| if fresh { "fresh" } else { "cached" };
        match self {
            Self::ErasingRetry => format!("{service} store cleared reason=erasing_retry"),
            Self::Envelope { header, len } => format!(
                "{service} store cleared reason=envelope header={} len={}",
                if header { "ok" } else { "bad" }, len.word()),
            Self::Unopened { step, fresh } =>
                format!("{service} store cleared reason={} key={}", step.word(), key(fresh)),
            Self::SignOut => format!("{service} store cleared reason=sign_out"),
            Self::Rejected => format!("{service} store cleared reason=rejected"),
            Self::RamOnly => format!("{service} store cleared reason=ram_only"),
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
use protection::{Binding, OVERHEAD};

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
    kind: PhantomData<K>,
}

impl<K: Kind> Default for Store<K> {
    fn default() -> Self {
        Self { generation: 0, binding: Binding::default(), pending: None, erasing: false, kind: PhantomData }
    }
}

impl<K: Kind> Store<K> {
    pub(crate) fn persistent(&mut self) -> bool { Self::key(&mut self.binding).0.is_some() }

    /// The device key, and whether this call resolved it (the store's first use this boot).
    /// The boot's first resolution of each kind is reported once, with its thread's class.
    fn key(binding: &mut Binding) -> (Option<&protection::Key>, bool) {
        let fresh = binding.unchecked();
        let key = binding.key(K::LABEL);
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

    pub(crate) fn load(&mut self, root: &Path) -> io::Result<Option<Scratch>> {
        if self.erasing {
            self.erase(root, Cleared::ErasingRetry)?;
        }
        if let Some(value) = self.pending.as_ref() {
            if let Some(key) = Self::key(&mut self.binding).0 {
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
            Err(_) => {
                let (header, len) = protection::shape(bytes.bytes());
                self.erase(root, Cleared::Envelope { header, len })?;
                return Ok(None);
            }
        };
        // A transient inability to obtain the identity is not an authentication
        // failure. Preserve the protected record until the player signs in again.
        let (Some(key), fresh) = Self::key(&mut self.binding) else { return Ok(None); };
        match protection::open(key, record, K::check) {
            Ok(value) => Ok(Some(value)),
            Err(step) => {
                self.erase(root, Cleared::Unopened { step, fresh })?;
                Ok(None)
            }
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
        if let Some(key) = Self::key(&mut self.binding).0 {
            save(root, key, value, K::check)?;
            self.pending = None;
        } else if root.try_exists()? {
            // Successful RAM-only sign-in supersedes any prior saved account.
            report(&Cleared::RamOnly.line(K::NAME));
            for name in ["session.prev", "session.tmp", "session.bin"] { remove(&root.join(name))?; }
            sync_directory(root)?;
        }
        Ok(())
    }

    pub(crate) fn refused(&mut self, root: &Path, generation: u64) -> io::Result<()> {
        if generation == self.generation {
            self.erase(root, Cleared::Rejected)?;
        }
        Ok(())
    }

    /// The answer to a refresh request that has left. Only a 400 or 401 answer
    /// clears the saved record. A transport error or any other status keeps it.
    #[cfg(any(target_os = "switch", test))]
    pub(crate) fn answered(&mut self, root: &Path, generation: u64, answer: &io::Result<super::Response>) -> io::Result<()> {
        if answer.as_ref().is_ok_and(|r| matches!(r.status, 400 | 401)) {
            self.refused(root, generation)?;
        }
        Ok(())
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
    fn reason_envelope_header_and_length_classes() {
        let root = root("envelope");
        let live = root.join("session.bin");
        let long = [&b"SSC\x02"[..], &[7u8; OVERHEAD + crate::https::HEAD_LIMIT][..]].concat();
        for (bytes, line) in [
            (&b""[..], "pando store cleared reason=envelope header=bad len=empty"),
            (&b"SSC\x02short"[..], "pando store cleared reason=envelope header=ok len=short"),
            (&[b'X'; OVERHEAD + 9][..], "pando store cleared reason=envelope header=bad len=ok"),
            (&long[..], "pando store cleared reason=envelope header=ok len=long"),
        ] {
            fs::create_dir_all(&root).unwrap();
            fs::write(&live, bytes).unwrap();
            assert!(super::Store::<Pando>::default().load(&root).unwrap().is_none() && !live.exists());
            assert_eq!(cleared(&lines()), [line]);
        }
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn reason_decrypt_tag_with_cached_and_fresh_key() {
        let root = root("tag");
        let live = root.join("session.bin");
        let mut s = Store::default();
        s.rotated(&root, 0, b"synthetic-tag-secret").unwrap();
        let mut bad = fs::read(&live).unwrap();
        let last = bad.len() - 1;
        bad[last] ^= 0x80;
        // The key was resolved by the sign-in's save: cached at this load.
        fs::write(&live, &bad).unwrap();
        assert!(s.load(&root).unwrap().is_none() && !live.exists());
        // A store's first load after a reboot resolves it: fresh.
        fs::write(&live, &bad).unwrap();
        assert!(Store::default().load(&root).unwrap().is_none() && !live.exists());
        assert_eq!(cleared(&lines()), ["opensmash store cleared reason=decrypt_tag key=cached",
            "opensmash store cleared reason=decrypt_tag key=fresh"]);
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn reason_decrypt_count() {
        use protection::{decrypted, Unopened};
        // The CCM call's count is checked before its tag.
        assert_eq!(decrypted(false, true), Err(Unopened::Count));
        assert_eq!(decrypted(false, false), Err(Unopened::Count));
        assert_eq!(decrypted(true, false), Err(Unopened::Tag));
        assert_eq!(decrypted(true, true), Ok(()));
        // The host oracle cannot shorten the count, so the line is reported through `erase`.
        let root = root("count");
        let mut s = super::Store::<Pando>::default();
        s.erase(&root, Cleared::Unopened { step: Unopened::Count, fresh: false }).unwrap();
        s.erase(&root, Cleared::Unopened { step: Unopened::Count, fresh: true }).unwrap();
        assert_eq!(cleared(&lines()), ["pando store cleared reason=decrypt_count key=cached",
            "pando store cleared reason=decrypt_count key=fresh"]);
    }

    #[test]
    fn reason_check() {
        let root = root("check");
        super::Store::<Loose>::default().rotated(&root, 0, b"synthetic-check-secret").unwrap();
        lines();
        assert!(super::Store::<Strict>::default().load(&root).unwrap().is_none());
        assert!(!root.join("session.bin").exists());
        assert_eq!(cleared(&lines()), ["test store cleared reason=check key=fresh"]);
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn reason_sign_out_rejected_and_ram_only() {
        let root = root("authority");
        let mut s = Store::default();
        s.rotated(&root, 0, b"synthetic-authority-secret").unwrap();
        s.clear(&root).unwrap();
        s.rotated(&root, s.generation(), b"synthetic-authority-secret").unwrap();
        // A stale generation erases nothing and says nothing.
        s.refused(&root, s.generation().wrapping_sub(1)).unwrap();
        s.refused(&root, s.generation()).unwrap();
        s.rotated(&root, s.generation(), b"synthetic-authority-secret").unwrap();
        let mut ram = Store { binding: Binding::Unavailable, ..Store::default() };
        ram.rotated(&root, 0, b"synthetic-ram-secret").unwrap();
        assert!(!root.join("session.bin").exists());
        assert_eq!(cleared(&lines()), ["opensmash store cleared reason=sign_out",
            "opensmash store cleared reason=rejected", "opensmash store cleared reason=ram_only"]);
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
            assert!(super::Store::<Resolve>::default().persistent());
            assert!(super::Store::<Resolve>::default().persistent());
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
    fn foreign_tampered_and_unprotected_records_are_erased() {
        let root = std::env::temp_dir().join(format!("ssc-auth-{}", std::process::id()));
        let mut original = Store::default();
        original.rotated(&root, 0, b"synthetic-secret").unwrap();
        let file = root.join("session.bin");
        let data = fs::read(&file).unwrap();
        assert!(!data.windows(16).any(|w| w == b"synthetic-secret"));
        let mut foreign = Store { binding: Binding::from_id([2;16], OpenSmash::LABEL), ..Store::default() };
        assert!(foreign.load(&root).unwrap().is_none() && !file.exists());
        for i in [0,3,4, 16, data.len()-1] {
            let mut bad=data.clone(); bad[i]^=0x80; fs::write(&file,bad).unwrap();
            assert!(original.load(&root).unwrap().is_none() && !file.exists());
        }
        fs::write(&file,b"SSC1\0\x06legacy").unwrap();
        assert!(original.load(&root).unwrap().is_none() && !file.exists());
        fs::remove_dir(root).unwrap();
    }

    #[test]
    fn getter_failure_keeps_one_ram_session_and_creates_no_record() {
        let root=std::env::temp_dir().join(format!("ssc-no-id-{}",std::process::id()));
        let mut ram=Store {binding:Binding::Unavailable,..Store::default()};
        assert!(!ram.persistent());
        assert!(ram.load(&root).unwrap().is_none());
        ram.rotated(&root,0,b"ram-only").unwrap();
        assert_eq!(ram.load(&root).unwrap().unwrap().bytes(),b"ram-only");
        assert_eq!(ram.load(&root).unwrap().unwrap().bytes(),b"ram-only");
        assert!(!root.exists());
        ram.clear(&root).unwrap();
        assert!(ram.load(&root).unwrap().is_none());
    }
}
