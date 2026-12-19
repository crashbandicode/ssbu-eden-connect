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

const FNV_BASIS: u64 = 0xcbf2_9ce4_8422_2325;

fn fnv_byte(hash: u64, byte: u8) -> u64 {
    (hash ^ u64::from(byte)).wrapping_mul(0x100_0000_01b3)
}

fn wire_name(label: &str) -> Vec<u8> {
    label.bytes().take(31).map(|b| if b < 0x20 || b == b',' { b' ' } else { b }).collect()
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
            let mut hash = FNV_BASIS;
            for b in relative.bytes().map(|b| b.to_ascii_lowercase()).chain(size) {
                hash = fnv_byte(hash,b);
            }
            sum = sum.wrapping_add(hash);
        }
    }
    Ok(sum)
}

fn encode(root: &Path, enabled: Option<impl Fn(u64) -> bool>) -> io::Result<Vec<u8>> {
    let mut rows = vec![(wire_name(PATCH_LABEL), PATCH_HASH)];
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
            rows.push((wire_name(&label), (sum ^ (sum>>32)) as u32));
        }
    }
    Ok(pack(rows))
}

fn pack(mut rows: Vec<(Vec<u8>, u32)>) -> Vec<u8> {
    rows.sort_by(|(a,_),(b,_)| a.iter().map(u8::to_ascii_lowercase).cmp(b.iter().map(u8::to_ascii_lowercase)));
    if rows.len() > 32 {
        let count = rows.len() - 31;
        let mut hash = FNV_BASIS;
        for (label, fingerprint) in rows.drain(31..) {
            for b in label.into_iter().chain([0]).chain(fingerprint.to_be_bytes()) {
                hash = fnv_byte(hash,b);
            }
        }
        rows.push((format!("and {count} more").into_bytes(), (hash ^ (hash>>32)) as u32));
    }
    let mut out = Vec::with_capacity(1+rows.iter().map(|(label,_)|5+label.len()).sum::<usize>());
    out.push(rows.len() as u8);
    for (label,hash) in rows {
        out.extend_from_slice(&hash.to_be_bytes());
        out.push(label.len() as u8);
        out.extend_from_slice(&label);
    }
    out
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

#[cfg(test)]
#[test]
fn overflow_aggregates_sorted_normalized_names_and_big_endian_fingerprints() {
    assert_eq!(wire_name("a,b\tZ"),b"a b Z");
    assert_eq!(wire_name(&"x".repeat(50)).len(),31);
    let rows = (0..34u32).rev().map(|i| (wire_name(&format!("{i:02}")),i)).collect();
    let wire = pack(rows);
    assert_eq!(wire[0],32);
    assert_eq!(&wire[1+31*7..1+31*7+4],&0xbece1458u32.to_be_bytes());
    assert!(wire.ends_with(b"\x0aand 3 more"));
}
