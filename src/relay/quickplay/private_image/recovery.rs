//! Process-start recovery. No native RAM, socket or job from the dead process can be resumed.
use super::{
    digest, image_header, invalid, read_header, scope_directory, sync_directory, verified_image,
    write_record, Header, IMAGE_SIZE, MAGIC,
};
use super::super::service::{Journal, ServiceId, MAX_TOKEN_BYTES};
use std::{
    fs::{self, File},
    io::{self, Read},
    path::Path,
};

pub(super) const RECORD_SIZE: usize = 105;
pub(super) const MAX_RECORD_SIZE: usize = 106;
/// `SSCVIS04`: magic 8, scope 32, fingerprint 32, fresh 1, token length 1, token field 24, then
/// the 32-byte digest of those 98 bytes. A file row's record, named by its token.
pub(super) const TOKEN_RECORD_SIZE: usize = 130;
const TOKEN_PAYLOAD: usize = 98;
const _: () = assert!(74 + MAX_TOKEN_BYTES == TOKEN_PAYLOAD && TOKEN_PAYLOAD + 32 == TOKEN_RECORD_SIZE);

/// The token a record names: 1 to 24 bytes of text, the rest of the field zero.
fn record_token(bytes: &[u8; TOKEN_RECORD_SIZE]) -> io::Result<&str> {
    let len = usize::from(bytes[73]);
    let field = &bytes[74..TOKEN_PAYLOAD];
    if len == 0 || len > MAX_TOKEN_BYTES || field[len..].iter().any(|byte| *byte != 0) {
        return Err(invalid());
    }
    std::str::from_utf8(&field[..len]).map_err(|_| invalid())
}

/// The journal record a visit publishes for `service`: a file row's token record, or the
/// built-in form exactly as `bound_record` writes it. The buffer is zeroed by the caller.
pub(super) fn visit_record<'a>(
    service: ServiceId,
    scope: &[u8; 32],
    fingerprint: &[u8; 32],
    fresh: bool,
    bytes: &'a mut [u8; TOKEN_RECORD_SIZE],
) -> io::Result<&'a [u8]> {
    record_for(service, service.token(), scope, fingerprint, fresh, bytes)
}

/// `visit_record` with the row's token given, so a test needs no boot table.
pub(super) fn record_for<'a>(
    service: ServiceId,
    token: &str,
    scope: &[u8; 32],
    fingerprint: &[u8; 32],
    fresh: bool,
    bytes: &'a mut [u8; TOKEN_RECORD_SIZE],
) -> io::Result<&'a [u8]> {
    if service.descriptor().journal == Journal::Token {
        return token_record(token, scope, fingerprint, fresh, bytes);
    }
    let head: &mut [u8; MAX_RECORD_SIZE] =
        (&mut bytes[..MAX_RECORD_SIZE]).try_into().map_err(|_| invalid())?;
    bound_record(service, scope, fingerprint, fresh, head)
}

/// Builds a token record: a file row, named by its token.
pub(super) fn token_record<'a>(
    token: &str,
    scope: &[u8; 32],
    fingerprint: &[u8; 32],
    fresh: bool,
    bytes: &'a mut [u8; TOKEN_RECORD_SIZE],
) -> io::Result<&'a [u8]> {
    let text = token.as_bytes();
    if text.is_empty() || text.len() > MAX_TOKEN_BYTES {
        return Err(invalid());
    }
    bytes.fill(0);
    bytes[..8].copy_from_slice(b"SSCVIS04");
    bytes[8..40].copy_from_slice(scope);
    bytes[40..72].copy_from_slice(fingerprint);
    bytes[72] = u8::from(fresh);
    bytes[73] = text.len() as u8;
    bytes[74..74 + text.len()].copy_from_slice(text);
    let checksum = digest(&bytes[..TOKEN_PAYLOAD]);
    bytes[TOKEN_PAYLOAD..].copy_from_slice(&checksum);
    Ok(&bytes[..])
}

#[cfg(test)]
pub(super) fn record(scope: &[u8; 32], fingerprint: &[u8; 32], fresh: bool) -> [u8; RECORD_SIZE] {
    let mut buffer = [0; MAX_RECORD_SIZE];
    bound_record(ServiceId::OpenSmash, scope, fingerprint, fresh, &mut buffer)
        .unwrap()
        .try_into()
        .unwrap()
}

pub(super) fn bound_record<'a>(
    service: ServiceId,
    scope: &[u8; 32],
    fingerprint: &[u8; 32],
    fresh: bool,
    bytes: &'a mut [u8; MAX_RECORD_SIZE],
) -> io::Result<&'a [u8]> {
    let payload = match service.descriptor().journal {
        Journal::Legacy => {
            bytes[..8].copy_from_slice(b"SSCVIS02");
            73
        }
        Journal::Tagged(tag) => {
            bytes[..8].copy_from_slice(b"SSCVIS03");
            bytes[73] = tag;
            74
        }
        // A token record needs the row's token, which this form does not carry; see `token_record`.
        Journal::Token | Journal::None => return Err(invalid()),
    };
    bytes[8..40].copy_from_slice(scope);
    bytes[40..72].copy_from_slice(fingerprint);
    bytes[72] = u8::from(fresh);
    let checksum = digest(&bytes[..payload]);
    let len = payload + checksum.len();
    bytes[payload..len].copy_from_slice(&checksum);
    Ok(&bytes[..len])
}

// The serialized writer can only start image work after the neutral record (or
// stage image.tmp after the job intent) has been flushed and published.
pub(super) fn publish_record(path: &Path, bytes: &[u8]) -> io::Result<()> {
    if path.try_exists()? {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    let preparing = path.with_extension("preparing");
    write_record(&preparing, bytes, &[])?;
    if path.try_exists()? {
        return Err(io::ErrorKind::AlreadyExists.into());
    }
    fs::rename(preparing, path)?;
    sync_parent(path)
}

fn sync_parent(path: &Path) -> io::Result<()> {
    sync_directory(path.parent().ok_or_else(invalid)?)
}

fn discard(path: &Path) -> io::Result<()> {
    if path.try_exists()? {
        fs::remove_file(path)?;
    }
    Ok(())
}

fn job_header(intent: &Path, scope: &[u8; 32]) -> io::Result<Header> {
    let mut file = File::open(intent)?;
    let mut header: Header = [0; 72];
    if file.metadata()?.len() != header.len() as u64 {
        return Err(invalid());
    }
    file.read_exact(&mut header)?;
    if &header[..8] != MAGIC || header[8..40] != *scope {
        return Err(invalid());
    }
    Ok(header)
}

pub(super) fn reconcile(
    base: &Path,
    scope: &[u8; 32],
    fresh: bool,
    scratch: &mut [u8],
) -> io::Result<()> {
    let root = scope_directory(scope, base);
    let live = root.join("image.bin");
    let next = root.join("image.tmp");
    let prev = root.join("image.prev");
    let intent = root.join("intent");
    let preparing = intent.with_extension("preparing");

    if !root.try_exists()? {
        return if fresh { Ok(()) } else { Err(invalid()) };
    }
    let published = verified_image(&live, scope, scratch)?.is_some();
    let mut empty = !published;
    if intent.try_exists()? {
        let target = job_header(&intent, scope)?;
        if !published {
            if verified_image(&prev, scope, scratch)?.is_some() {
                // The previous live was moved aside, but its replacement was never published.
                fs::rename(&prev, &live)?;
                empty = false;
            } else if next.try_exists()? {
                // A complete, recorded successor is sufficient on its own. An
                // incomplete stage can be discarded only for known first use.
                match read_header(&next) {
                    Ok(Some((mut f, h))) if h == target => {
                        f.read_exact(scratch)?;
                        drop(f);
                        if image_header(scope, scratch).is_ok_and(|actual| actual == target) {
                            fs::rename(&next, &live)?;
                            empty = false;
                        }
                    }
                    Ok(Some((_, h)))
                        if fresh
                            && h.iter()
                                .zip(&target)
                                .skip_while(|(a, b)| a == b)
                                .all(|(a, _)| *a == 0) => {}
                    Err(e) if fresh && e.kind() == io::ErrorKind::InvalidData => (),
                    Err(e) => return Err(e),
                    _ => return Err(invalid()),
                }
            }
            if empty && !fresh {
                return Err(invalid());
            }
        }
        sync_directory(&root)?;
        discard(&next)?;
        fs::remove_file(&intent)?;
    } else if next.try_exists()? || (!published && (prev.try_exists()? || !fresh)) {
        // A returning store without its committed image and without a job explaining it is damaged.
        return Err(invalid());
    }
    discard(&preparing)?;
    sync_directory(&root)?;
    if empty {
        fs::remove_dir(&root)?;
        sync_directory(base)?;
    }
    Ok(())
}

// V1 did not name an account. Preserve that original record and independently
// validate each account's own directory and envelope. Never infer the old
// account from its opaque fingerprint or move an image between accounts.
fn legacy(base: &Path, scratch: &mut [u8]) -> io::Result<()> {
    let mut found = false;
    for entry in fs::read_dir(base)? {
        let entry = entry?;
        let name = entry.file_name();
        let text = name
            .to_str()
            .filter(|s| {
                s.len() == 64
                    && s.bytes()
                        .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            })
            .ok_or_else(invalid)?;
        if !entry.file_type()?.is_dir() {
            return Err(invalid());
        }
        let mut scope = [0; 32];
        for (n, byte) in scope.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&text[2 * n..2 * n + 2], 16).map_err(|_| invalid())?;
        }
        let root = entry.path();
        let live = verified_image(&root.join("image.bin"), &scope, scratch)?;
        let intent = root.join("intent");
        if intent.try_exists()? {
            let expected = job_header(&intent, &scope)?;
            if live.is_none()
                && verified_image(&root.join("image.prev"), &scope, scratch)?.is_none()
                && verified_image(&root.join("image.tmp"), &scope, scratch)? != Some(expected)
            {
                return Err(invalid());
            }
        } else if live.is_none() || root.join("image.tmp").try_exists()? {
            return Err(invalid());
        }
        found = true;
    }
    if found {
        Ok(())
    } else {
        Err(invalid())
    }
}

pub(super) fn on_boot<'a>(
    pending: &Path,
    root: impl FnOnce(ServiceId) -> io::Result<&'a Path>,
) -> io::Result<()> {
    on_boot_with(pending, root, ServiceId::from_journal_token)
}

/// `on_boot` with the token lookup given, so a test can use its own boot table.
pub(super) fn on_boot_with<'a>(
    pending: &Path,
    root: impl FnOnce(ServiceId) -> io::Result<&'a Path>,
    by_token: impl FnOnce(&str) -> Option<ServiceId>,
) -> io::Result<()> {
    // A preparing record was never authoritative. It precedes every native copy and private write.
    let preparing = pending.with_extension("preparing");
    if !pending.try_exists()? {
        if preparing.try_exists()? {
            fs::remove_file(preparing)?;
            sync_parent(pending)?;
        }
        return Ok(());
    }
    let mut file = File::open(pending)?;
    let len = match file.metadata()?.len() {
        40 => 40,
        len if len == RECORD_SIZE as u64 => RECORD_SIZE,
        len if len == MAX_RECORD_SIZE as u64 => MAX_RECORD_SIZE,
        len if len == TOKEN_RECORD_SIZE as u64 => TOKEN_RECORD_SIZE,
        _ => return Err(invalid()),
    };
    let mut bytes = [0u8; TOKEN_RECORD_SIZE];
    file.read_exact(&mut bytes[..len])?;
    drop(file);
    let old = len == 40;
    let service = match (&bytes[..8], len) {
        (b"SSCVIS01", 40) if bytes[8..40] != [0; 32] => {
            ServiceId::from_legacy_journal().ok_or_else(invalid)?
        }
        (b"SSCVIS02", RECORD_SIZE)
            if bytes[72] <= 1 && digest(&bytes[..73]) == bytes[73..RECORD_SIZE] =>
        {
            ServiceId::from_legacy_journal().ok_or_else(invalid)?
        }
        (b"SSCVIS03", MAX_RECORD_SIZE)
            if bytes[72] <= 1 && digest(&bytes[..74]) == bytes[74..MAX_RECORD_SIZE] =>
        {
            ServiceId::from_journal_tag(bytes[73]).ok_or_else(invalid)?
        }
        (b"SSCVIS04", TOKEN_RECORD_SIZE)
            if bytes[72] <= 1 && digest(&bytes[..TOKEN_PAYLOAD]) == bytes[TOKEN_PAYLOAD..] =>
        {
            by_token(record_token(&bytes)?).ok_or_else(invalid)?
        }
        _ => return Err(invalid()),
    };
    let base = root(service)?;
    let mut scratch = Vec::new();
    scratch
        .try_reserve_exact(IMAGE_SIZE)
        .map_err(|_| io::ErrorKind::OutOfMemory)?;
    scratch.resize(IMAGE_SIZE, 0);
    if old {
        legacy(base, &mut scratch)?;
        let mut hex = [0; 64];
        crate::https::login::hex_state(&bytes[8..40], &mut hex);
        let archive =
            pending.with_extension(format!("recovered-{}", std::str::from_utf8(&hex).unwrap()));
        if archive.try_exists()? {
            if fs::metadata(&archive)?.len() != 40 || fs::read(&archive)? != bytes[..40] {
                return Err(invalid());
            }
            fs::remove_file(pending)?;
        } else {
            fs::rename(pending, archive)?;
        }
    } else {
        reconcile(
            base,
            bytes[8..40].try_into().unwrap(),
            bytes[72] == 1,
            &mut scratch,
        )?;
        fs::remove_file(pending)?;
    }
    discard(&preparing)?;
    sync_parent(pending)
}
