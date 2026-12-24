//! The disk credentials: the renewable OpenSmash session and the Pando account session.
//! Both use the same sealing, staged write, live/prior rotation and startup recovery, each
//! in its own folder, under its own key and with its own validator.
use super::{official::token, Scratch, HEAD_LIMIT};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    marker::PhantomData,
    path::Path,
};

/// Which provider's session a store holds: its key label and what a valid value is.
pub(crate) trait Kind {
    const LABEL: &'static [u8];
    fn check(value: &[u8]) -> io::Result<()>;
}

/// The renewable OpenSmash credential.
#[derive(Default)]
pub(crate) struct OpenSmash;
impl Kind for OpenSmash {
    const LABEL: &'static [u8] = protection::OPENSMASH_LABEL;
    fn check(value: &[u8]) -> io::Result<()> { token(value) }
}

/// The Pando account session (`https::pando::Session`): format, origin and access bearer.
#[derive(Default)]
pub(crate) struct Pando;
impl Kind for Pando {
    const LABEL: &'static [u8] = protection::PANDO_LABEL;
    fn check(value: &[u8]) -> io::Result<()> { super::pando::Session::parse(value).map(drop) }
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
    pub(crate) fn persistent(&mut self) -> bool { self.binding.key(K::LABEL).is_some() }

    pub(crate) fn generation(&self) -> u64 {
        self.generation
    }

    pub(crate) fn clear(&mut self, root: &Path) -> io::Result<()> {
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
            self.clear(root)?;
        }
        if let Some(value) = self.pending.as_ref() {
            if let Some(key) = self.binding.key(K::LABEL) {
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
            Err(_) => { self.clear(root)?; return Ok(None); }
        };
        // A transient inability to obtain the identity is not an authentication
        // failure. Preserve the protected record until the player signs in again.
        let Some(key) = self.binding.key(K::LABEL) else { return Ok(None); };
        match protection::open(key, record, K::check) {
            Ok(value) => Ok(Some(value)),
            Err(_) => {
                self.clear(root)?;
                Ok(None)
            }
        }
    }

    pub(crate) fn rotated(&mut self, root: &Path, generation: u64, value: &[u8]) -> io::Result<()> {
        if self.generation != generation || self.erasing {
            return Err(io::ErrorKind::Interrupted.into());
        }
        K::check(value)?;
        self.pending = Some(Scratch::concat(&[value]));
        if let Some(key) = self.binding.key(K::LABEL) {
            save(root, key, value, K::check)?;
            self.pending = None;
        } else if root.try_exists()? {
            // Successful RAM-only sign-in supersedes any prior saved account.
            for name in ["session.prev", "session.tmp", "session.bin"] { remove(&root.join(name))?; }
            sync_directory(root)?;
        }
        Ok(())
    }

    pub(crate) fn refused(&mut self, root: &Path, generation: u64) -> io::Result<()> {
        if generation == self.generation {
            self.clear(root)?;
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
    type Store = super::Store<OpenSmash>;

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
