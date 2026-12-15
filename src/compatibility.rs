//! OpenSmash compatibility declarations from the enabled SSC profile.
use std::{fs, io, path::Path};

const PATCH_LABEL: &str = "ARCropolis code patches";
const PATCH_HASH: u32 = 0x9192_f87a;

fn invalid() -> io::Error { io::ErrorKind::InvalidData.into() }

fn loader_hash(path: &str) -> u64 {
    let mut crc = u32::MAX;
    for byte in path.bytes() {
        crc ^= u32::from(byte);
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xedb8_8320 & 0u32.wrapping_sub(crc & 1));
        }
    }
    ((path.len() as u64) << 32) | u64::from(!crc)
}

fn fingerprint(root: &Path, dir: &Path, depth: u8) -> io::Result<u64> {
    let mut sum = 0u64;
    for entry in fs::read_dir(dir)? {
        let entry = entry?;
        let path = entry.path();
        let name = entry.file_name().into_string().map_err(|_| invalid())?.to_ascii_lowercase();
        let kind = entry.file_type()?;
        if kind.is_dir() {
            if depth < 16 {
                sum = sum.wrapping_add(fingerprint(root, &path, depth+1)?);
            }
        } else if kind.is_file() && !name.starts_with('.') && name != "info.toml"
            && !name.starts_with("preview.") && !name.starts_with("readme.")
            && ![".dll",".so",".dylib"].iter().any(|ext| name.ends_with(ext)) {
            let relative = path.strip_prefix(root).map_err(|_| invalid())?.to_str().ok_or_else(invalid)?;
            let size = entry.metadata()?.len().to_le_bytes();
            let mut hash = 0xcbf2_9ce4_8422_2325u64;
            for b in relative.bytes().map(|b| b.to_ascii_lowercase()).chain(size) {
                hash = (hash ^ u64::from(b)).wrapping_mul(0x100_0000_01b3);
            }
            sum = sum.wrapping_add(hash);
        }
    }
    Ok(sum)
}

fn encode(root: &Path, enabled: Option<impl Fn(u64) -> bool>) -> io::Result<Vec<u8>> {
    let mut rows = vec![(PATCH_LABEL.to_owned(), PATCH_HASH)];
    if let Some(enabled) = enabled {
        let entries = match fs::read_dir(root) {
            Ok(entries) => Some(entries),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(e),
        };
        for entry in entries.into_iter().flatten() {
            let entry = entry?;
            if !entry.file_type()?.is_dir() { continue; }
            let label = entry.file_name().into_string().map_err(|_| invalid())?;
            let canonical = format!("sd:/ultimate/mods/{label}");
            if !enabled(loader_hash(&canonical)) { continue; }
            let path = entry.path();
            let sum = fingerprint(&path, &path, 0)?;
            rows.push((label, (sum ^ (sum>>32)) as u32));
        }
    }
    rows.sort_unstable_by(|(a,_),(b,_)| a.bytes().map(|x|x.to_ascii_lowercase()).cmp(b.bytes().map(|x|x.to_ascii_lowercase())));
    if rows.len()>32 { return Err(io::ErrorKind::InvalidData.into()); }
    let mut out = Vec::with_capacity(1+rows.iter().map(|(label,_)|5+label.len().min(31)).sum::<usize>());
    out.push(rows.len() as u8);
    for (label,hash) in rows {
        let len = label.floor_char_boundary(label.len().min(31));
        out.extend_from_slice(&hash.to_be_bytes());
        out.push(len as u8);
        out.extend_from_slice(&label.as_bytes()[..len]);
    }
    Ok(out)
}

/// Count-prefixed stock WS records. Called on an explicit OpenSmash entry
/// from its background worker. The admitted connection retains this snapshot.
#[cfg(target_os = "switch")]
pub fn active_mod_vector() -> io::Result<Vec<u8>> {
    type Enabled = unsafe extern "C" fn(u64) -> bool;
    let entry = crate::runtime::loader_symbol(c"arcrop_is_mod_enabled");
    let query = entry.map(|address| {
        let enabled = unsafe { std::mem::transmute::<usize, Enabled>(address) };
        move |hash| unsafe { enabled(hash) }
    });
    encode(Path::new("sd:/ultimate/mods"), query)
}

#[cfg(test)]
#[test]
fn vector_has_only_loader_enabled_folders_and_the_patch_record() {
    assert_eq!(loader_hash("sd:/ultimate/mods/Cosmic Kirby"),129904130623);
    let root = std::env::temp_dir().join(format!("ssc-vector-{}",std::process::id()));
    fs::create_dir_all(root.join("enabled/Dir")).unwrap();
    fs::create_dir_all(root.join("disabled")).unwrap();
    fs::write(root.join("enabled/Dir/MOVE.nro"), b"123").unwrap();
    fs::write(root.join("enabled/readme.md"), b"ignored").unwrap();
    fs::write(root.join("enabled/not-a-mod.DLL"), b"ignored").unwrap();
    let marker = encode(&root, None::<fn(u64)->bool>).unwrap();
    assert_eq!(marker[0],1);
    assert_eq!(&marker[1..5],&PATCH_HASH.to_be_bytes());
    assert_eq!(&marker[6..],PATCH_LABEL.as_bytes());
    let rows=encode(&root,Some(|h|h==loader_hash("sd:/ultimate/mods/enabled"))).unwrap();
    assert_eq!(rows[0],2);
    assert_eq!(&rows[1..marker.len()],&marker[1..]);
    assert_eq!(&rows[marker.len()..marker.len()+4], &0xdde44495u32.to_be_bytes());
    assert_eq!(&rows[marker.len()+5..],b"enabled");
    fs::remove_dir_all(root).unwrap();
}
