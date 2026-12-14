//! Temporary internal-profile source for the measured loader vector (primary, 2026-12-14).
//! At integration the Phase A active-loader provider replaces this file field.
use super::{invalid, InternalService, Name, NativeRelay, Nonce, OnlineMode};
use crate::https::{json, Scratch};
use std::io::{self, Read};

pub const SETTINGS: &std::ffi::CStr =
    c"sd:/ultimate/smash-switch-connect/opensmash/internal-qp.json";

fn measured_vector(config: &[u8]) -> io::Result<Vec<u8>> {
    let text = json::field(config, "mod_vector")?.ok_or_else(invalid)?;
    let hex = json::string(text.as_bytes())?;
    let (pairs, tail) = hex.bytes().as_chunks::<2>();
    if !tail.is_empty() || pairs.len() > 1 + 32 * (5 + 31) {
        return Err(invalid());
    }
    let vector = pairs
        .iter()
        .map(|p| {
            let byte = std::str::from_utf8(p).map_err(|_| invalid())?;
            if !byte.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(invalid());
            }
            u8::from_str_radix(byte, 16).map_err(|_| invalid())
        })
        .collect::<io::Result<Vec<_>>>()?;
    let (&count, mut body) = vector.split_first().ok_or_else(invalid)?;
    if count > 32 {
        return Err(invalid());
    }
    for _ in 0..count {
        let len = usize::from(*body.get(4).ok_or_else(invalid)?);
        if len > 31 || body.get(5..5 + len).is_none_or(|s| s.contains(&0)) {
            return Err(invalid());
        }
        body = &body[5 + len..];
    }
    if !body.is_empty() {
        return Err(invalid());
    }
    Ok(vector)
}

/// Only explicit selection opens the developer settings. Recheck after file I/O
/// before allowing a freshly loaded endpoint or declaration to own a visit.
pub fn select<S, R: Read>(
    mode: impl Fn() -> OnlineMode,
    open: impl FnOnce() -> io::Result<R>,
    nonce: Nonce,
    nick: Name,
) -> io::Result<NativeRelay<S>> {
    let OnlineMode::Internal(visit) = mode() else {
        return Err(io::ErrorKind::PermissionDenied.into());
    };
    let config = Scratch::read_limited(&mut open()?, 4097)?;
    if config.bytes().len() > 4096 {
        return Err(invalid());
    }
    let service = InternalService::parse(config.bytes())?;
    let vector = measured_vector(config.bytes())?;
    let identity = json::field(config.bytes(), "install_identity")?
        .map(|field| super::identity::Install::from_config(field.as_bytes(), &nick))
        .transpose()?;
    if mode() != OnlineMode::Internal(visit) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let mut relay = service.admit(visit, nonce, nick, &vector);
    relay.identity = identity;
    Ok(relay)
}
