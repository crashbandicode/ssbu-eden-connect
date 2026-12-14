//! The sole disk credential is the renewable OpenSmash session.
use super::Scratch;
use std::{
    fs,
    io,
    path::Path,
};

fn commit_directory(root: &Path) -> io::Result<()> {
    #[cfg(not(target_os = "switch"))]
    {
        fs::File::open(root)?.sync_all()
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

/// No authenticated, console-bound format has been approved. Never read an
/// SSC1 record as a credential or stage its replacement. This hold applies
/// before the account worker can issue a rotating grant.
#[derive(Default)]
pub(crate) struct Store {
    generation: u64,
}

impl Store {
    pub(crate) fn generation(&self) -> u64 { self.generation }

    pub(crate) fn clear(&mut self, root: &Path) -> io::Result<()> {
        self.generation = self.generation.wrapping_add(1);
        Self::discard_unprotected(root)
    }

    fn discard_unprotected(root: &Path) -> io::Result<()> {
        let mut changed = false;
        for name in ["session.prev", "session.tmp", "session.bin"] {
            match fs::remove_file(root.join(name)) {
                Ok(()) => changed = true,
                Err(e) if e.kind() == io::ErrorKind::NotFound => (),
                Err(e) => return Err(e),
            }
        }
        if changed { commit_directory(root)?; }
        Ok(())
    }

    pub(crate) fn load(&mut self, root: &Path) -> io::Result<Option<Scratch>> {
        Self::discard_unprotected(root)?;
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(crate) fn rotated(&mut self, _: &Path, _: u64, _: &[u8]) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub(crate) fn refused(&mut self, root: &Path, generation: u64) -> io::Result<()> {
        if generation == self.generation { self.clear(root)?; }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn refused_storage_never_reads_stages_or_restores_plaintext() {
        let root = std::env::temp_dir().join(format!("ssc-unprotected-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        for name in ["session.bin", "session.prev", "session.tmp"] {
            fs::write(root.join(name), b"SSC1-unprotected-test-record").unwrap();
        }
        let mut store = Store::default();
        assert!(matches!(store.load(&root), Err(e) if e.kind() == io::ErrorKind::Unsupported));
        assert!(store.rotated(&root, 0, b"synthetic-replacement").is_err());
        assert_eq!(fs::read_dir(&root).unwrap().count(), 0);
        let before = store.generation();
        store.clear(&root).unwrap();
        assert_ne!(before, store.generation());
        let staged = root.join("session.tmp");
        fs::write(&staged, b"unprotected").unwrap();
        store.refused(&root, before).unwrap();
        assert!(staged.exists());
        store.refused(&root, store.generation()).unwrap();
        assert!(!staged.exists());
        fs::remove_dir(root).unwrap();
    }
}
