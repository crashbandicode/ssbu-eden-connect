//! The sole disk credential is the renewable OpenSmash session.
use super::{official::token, Scratch, HEAD_LIMIT};
use std::{
    fs::{self, File, OpenOptions},
    io::{self, Write},
    path::Path,
};

fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        result => result,
    }
}

fn commit_directory(root: &Path) -> io::Result<()> {
    #[cfg(not(target_os = "switch"))]
    {
        File::open(root)?.sync_all()
    }
    #[cfg(target_os = "switch")]
    {
        // The Switch std directory File has no fsync-able file handle.
        let _ = root;
        let rc = unsafe { skyline::nn::fs::Commit(c"sd".as_ptr().cast()) };
        if rc == 0 {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(rc as i32))
        }
    }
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
        commit_directory(root)?;
    }
    remove(&root.join("session.tmp"))
}

mod protection;
use protection::{Binding, OVERHEAD};

// Only the CCM envelope reaches the filesystem, including intermediate generations.
fn save(root: &Path, key: &protection::Key, value: &[u8]) -> io::Result<()> {
    token(value)?;
    let record = protection::seal(key, value)?;
    fs::create_dir_all(root)?;
    recover(root)?;
    let tmp = root.join("session.tmp");
    let live = root.join("session.bin");
    let prev = root.join("session.prev");
    // Switch std treats create and exclusive-create as independent flags and
    // a non-appending handle may write only within the file's declared size.
    let mut file = OpenOptions::new()
        .create(true)
        .create_new(true)
        .truncate(false)
        .write(true)
        .open(&tmp)?;
    file.set_len(record.len() as u64)?;
    file.write_all(&record)?;
    file.sync_all()?;
    drop(file);
    if live.try_exists()? {
        fs::rename(&live, &prev)?;
        commit_directory(root)?;
    }
    fs::rename(&tmp, &live)?;
    commit_directory(root)?;
    remove(&prev)?;
    commit_directory(root)
}

#[derive(Default)]
pub(crate) struct Store {
    generation: u64,
    binding: Binding,
    pending: Option<Scratch>,
    erasing: bool,
}

impl Store {
    pub(crate) fn persistent(&mut self) -> bool { self.binding.key().is_some() }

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
            commit_directory(root)?;
        }
        self.erasing = false;
        Ok(())
    }

    pub(crate) fn load(&mut self, root: &Path) -> io::Result<Option<Scratch>> {
        if self.erasing {
            self.clear(root)?;
        }
        if let Some(value) = self.pending.as_ref() {
            if let Some(key) = self.binding.key() {
                save(root, key, value.bytes())?;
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
        let Some(key) = self.binding.key() else { return Ok(None); };
        match protection::open(key, record) {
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
        token(value)?;
        self.pending = Some(Scratch::concat(&[value]));
        if let Some(key) = self.binding.key() {
            save(root, key, value)?;
            self.pending = None;
        } else if root.try_exists()? {
            // Successful RAM-only sign-in supersedes any prior saved account.
            for name in ["session.prev", "session.tmp", "session.bin"] { remove(&root.join(name))?; }
            commit_directory(root)?;
        }
        Ok(())
    }

    pub(crate) fn refused(&mut self, root: &Path, generation: u64) -> io::Result<()> {
        if generation == self.generation {
            self.clear(root)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
        let mut foreign = Store { binding: Binding::from_id([2;16]), ..Store::default() };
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
