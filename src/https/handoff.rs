//! Ephemeral files belonging to the explicit Eden emulator sign-in command.
use super::{Scratch, HEAD_LIMIT};
use std::{fs, io, path::Path};

pub(crate) fn remove(path: &Path) -> io::Result<()> {
    match fs::remove_file(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        other => other,
    }
}

/// The Pando sign-in's files: this attempt's code, written for the PC helper, and the
/// helper's import (staged as `.part`, then renamed).
pub(crate) const PANDO_CODE: &str = "pando-sign-in-code";
pub(crate) const PANDO_RETURN: &str = "pando-sign-in-return";

pub(crate) fn clear(dir: &Path) -> io::Result<()> {
    // Attempt every unlink even if one name is unavailable.
    let mut result = Ok(());
    for name in ["sign-in-link", "sign-in-return", "sign-in-return.part",
                 PANDO_CODE, PANDO_RETURN, "pando-sign-in-return.part"] {
        result = result.and(remove(&dir.join(name)));
    }
    result
}

pub(crate) fn consume(dir: &Path) -> io::Result<Option<Scratch>> { consume_named(dir, "sign-in-return") }

pub(crate) fn consume_named(dir: &Path, name: &str) -> io::Result<Option<Scratch>> {
    let path = dir.join(name);
    // On Switch, metadata classifies a missing path as NotFound. Open returns Other.
    if !path.try_exists()? { return Ok(None); }
    let mut file = match fs::File::open(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        other => other?,
    };
    // A return may include normal clipboard whitespace. Refuse a long file
    // as a whole even if only the unread tail contains non-whitespace.
    let cap = HEAD_LIMIT + 64;
    let bytes = Scratch::read_limited(&mut file, cap + 1);
    drop(file);
    remove(&path)?;
    let bytes = bytes?;
    if bytes.bytes().len() > cap { return Err(io::ErrorKind::InvalidData.into()); }
    Ok(Some(bytes))
}

#[cfg(test)]
#[test]
fn interrupted_attempt_is_wiped_and_input_is_consumed_once() {
    let dir = std::env::temp_dir().join(format!("ssc-handoff-{}", std::process::id()));
    fs::create_dir_all(&dir).unwrap();
    for name in ["sign-in-link", "sign-in-return", "sign-in-return.part", PANDO_CODE, PANDO_RETURN, "pando-sign-in-return.part"] {
        fs::write(dir.join(name), b"fixture").unwrap();
    }
    clear(&dir).unwrap();
    assert_eq!(fs::read_dir(&dir).unwrap().count(), 0);
    fs::write(dir.join("sign-in-return"), b"fixture\r\n").unwrap();
    assert_eq!(consume(&dir).unwrap().unwrap().bytes(), b"fixture\r\n");
    assert!(consume(&dir).unwrap().is_none());
    fs::write(dir.join("sign-in-return"), vec![32; HEAD_LIMIT+65]).unwrap();
    assert!(consume(&dir).is_err());
    assert!(consume(&dir).unwrap().is_none());
    clear(&dir).unwrap();
    fs::remove_dir(dir).unwrap();
}
