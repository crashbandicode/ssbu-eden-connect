//! The sole disk credential is the renewable OpenSmash session.
use super::{invalid, official::token, Scratch, HEAD_LIMIT};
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

fn decode(bytes: &[u8]) -> io::Result<Scratch> {
    let body = bytes.get(6..).ok_or_else(invalid)?;
    if bytes[..4] != *b"SSC1" || usize::from(u16::from_be_bytes([bytes[4], bytes[5]])) != body.len()
    {
        return Err(invalid());
    }
    token(body)?;
    Ok(Scratch::concat(&[body]))
}

fn save(root: &Path, value: &[u8]) -> io::Result<()> {
    token(value)?;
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
    file.set_len(6 + value.len() as u64)?;
    file.write_all(b"SSC1")?;
    file.write_all(&(value.len() as u16).to_be_bytes())?;
    file.write_all(value)?;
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
    pending: Option<Scratch>,
    erasing: bool,
}

impl Store {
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
            save(root, value.bytes())?;
            return Ok(self.pending.take());
        }
        if !root.try_exists()? {
            return Ok(None);
        }
        recover(root)?;
        let live = root.join("session.bin");
        if !live.try_exists()? {
            return Ok(None);
        }
        let bytes = Scratch::read_limited(&mut File::open(live)?, HEAD_LIMIT + 7)?;
        match decode(bytes.bytes()) {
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
        save(root, value)?;
        self.pending = None;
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
    fn malformed_record_never_becomes_a_grant() {
        for bytes in [
            &b""[..],
            b"SSC1",
            b"SSC2\0\x01a",
            b"SSC1\0\0",
            b"SSC1\0\x01ab",
            b"SSC1\0\x01\n",
        ] {
            assert!(decode(bytes).is_err());
        }
    }
}
