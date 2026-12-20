//! Temporary internal-profile source for the measured loader vector (primary, 2026-12-14).
//! At integration the Phase A active-loader provider replaces this file field.
use super::{invalid, service::{Endpoint, ServiceId}, InternalService, Name, NativeRelay, Nonce, OnlineMode};
use crate::https::{json, Scratch};
use std::{io::{self, Read}, net::SocketAddrV4};
#[cfg(any(test, target_os = "switch"))]
use super::service::BoundService;

pub const SETTINGS: &std::ffi::CStr =
    super::profile::NativeProfile::OpenSmash.settings();

pub fn fixture_settings(service: ServiceId) -> Option<&'static std::ffi::CStr> {
    service.descriptor().fixture_settings.then_some(SETTINGS)
}

#[cfg(any(test, target_os = "switch"))]
pub(crate) fn select_fixture<S, R: Read>(
    bound: BoundService,
    current: impl Fn() -> Option<BoundService>,
    open: impl FnOnce(&std::ffi::CStr) -> io::Result<R>,
    nonce: Nonce,
    nick: Name,
    namespace: Option<&str>,
) -> io::Result<NativeRelay<S>> {
    select_fixture_at(bound, current, open, nonce, nick, namespace, bound.service.endpoint())
}

/// `select_fixture` with the file row's endpoint given. A file row has no endpoint of its own in
/// the settings file: its host, port and code come from the boot table, so a file row without
/// one cannot open. The settings file still supplies the loader vector and the installation
/// identity.
#[cfg(any(test, target_os = "switch"))]
pub(crate) fn select_fixture_at<S, R: Read>(
    bound: BoundService,
    current: impl Fn() -> Option<BoundService>,
    open: impl FnOnce(&std::ffi::CStr) -> io::Result<R>,
    nonce: Nonce,
    nick: Name,
    namespace: Option<&str>,
    endpoint: Option<Endpoint>,
) -> io::Result<NativeRelay<S>> {
    let settings = fixture_settings(bound.service).ok_or(io::ErrorKind::PermissionDenied)?;
    if bound.service.is_file_row() && endpoint.is_none() {
        return Err(io::ErrorKind::PermissionDenied.into());
    }
    let visit = super::profile::NativeProfile::visit(u64::from(bound.generation.get()))
        .ok_or(io::ErrorKind::PermissionDenied)?;
    select_settings(
        || if current() == Some(bound) { OnlineMode::Internal(visit) } else { OnlineMode::Closed },
        || open(settings),
        nonce,
        nick,
        true,
        namespace,
        endpoint,
    )
}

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
    select_settings(mode, open, nonce, nick, false, None, None)
}

fn select_settings<S, R: Read>(
    mode: impl Fn() -> OnlineMode,
    open: impl FnOnce() -> io::Result<R>,
    nonce: Nonce,
    nick: Name,
    require_identity: bool,
    namespace: Option<&str>,
    endpoint: Option<Endpoint>,
) -> io::Result<NativeRelay<S>> {
    let OnlineMode::Internal(visit) = mode() else {
        return Err(io::ErrorKind::PermissionDenied.into());
    };
    let config = Scratch::read_limited(&mut open()?, 4097)?;
    if config.bytes().len() > 4096 {
        return Err(invalid());
    }
    let mut service = InternalService::parse(config.bytes())?;
    if let Some(endpoint) = endpoint {
        // The boot file already passed the host rule; checked again here, whatever built the row.
        // Any unicast range is a host (operator order 2026-12-20, coordinator Ruling 502).
        if !crate::relay::unicast(endpoint.host) || endpoint.port == 0 || endpoint.code.is_empty() {
            return Err(io::ErrorKind::PermissionDenied.into());
        }
        service.endpoint = SocketAddrV4::new(endpoint.host, endpoint.port);
        service.code = Scratch::concat(&[endpoint.code.as_bytes()]);
    }
    if let Some(namespace) = namespace {
        service.code = Scratch::concat(&[namespace.as_bytes()]);
    }
    let vector = measured_vector(config.bytes())?;
    let identity = json::field(config.bytes(), "install_identity")?
        .map(|field| super::identity::Install::from_config(field.as_bytes(), &nick))
        .transpose()?;
    if require_identity && identity.is_none() {
        return Err(io::ErrorKind::NotFound.into());
    }
    if mode() != OnlineMode::Internal(visit) {
        return Err(io::ErrorKind::Interrupted.into());
    }
    #[cfg(any(test, target_os = "switch"))]
    let outside = !service.endpoint.ip().is_private();
    let mut relay = service.admit(visit, nonce, nick, &vector)?;
    #[cfg(any(test, target_os = "switch"))]
    if outside {
        crate::net_state::widened(crate::net_state::Wide::Host);
    }
    relay.identity = identity;
    Ok(relay)
}

#[cfg(test)]
#[test]
fn only_the_internal_service_takes_fixture_settings() {
    for id in [ServiceId::Nintendo, ServiceId::EdenNso, ServiceId::OpenSmash] {
        assert!(fixture_settings(id).is_none(), "{id:?}");
    }
    assert_eq!(fixture_settings(ServiceId::Internal), Some(SETTINGS));
}