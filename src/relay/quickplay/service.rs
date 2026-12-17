//! Stable destination and visit identity shared by the native Online adapters.
#[cfg(any(test, target_os = "switch"))]
pub(crate) mod switching;
use std::{fs::File, io::Read, num::NonZeroU32, path::Path};

#[repr(u8)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceId {
    Nintendo,
    EdenNso,
    Internal,
    OpenSmash,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BoundService {
    pub service: ServiceId,
    pub generation: NonZeroU32,
}

impl BoundService {
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn key(self) -> u64 {
        ((self.service as u64) << 32) | u64::from(self.generation.get())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceScope {
    Stock,
    Closed,
    Private(BoundService),
}

#[cfg(any(test, target_os = "switch"))]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PrivateWriter {
    OpenSmash,
    Companion,
}

#[cfg(any(test, target_os = "switch"))]
pub(crate) fn private_writer(service: ServiceId) -> Option<PrivateWriter> {
    match service {
        ServiceId::Internal | ServiceId::OpenSmash => Some(PrivateWriter::OpenSmash),
        ServiceId::EdenNso => Some(PrivateWriter::Companion),
        ServiceId::Nintendo => None,
    }
}

pub struct Descriptor {
    pub id: ServiceId,
    pub banner: &'static str,
    token: &'static str,
    pub solo: bool,
    pub battle_arenas: bool,
    pub rating: bool,
    pub local_rooms: bool,
}

impl Descriptor {
    const fn native(id: ServiceId, banner: &'static str, token: &'static str) -> Self {
        Self { id, banner, token, solo: true, battle_arenas: true, rating: true, local_rooms: false }
    }
}

// Credentials and settings are resolved by the selected service's worker only.
// This table contains no addresses or account material.
pub const SERVICES: [Descriptor; 4] = [
    Descriptor::native(ServiceId::Nintendo, "Nintendo Online", "nintendo"),
    // Host capabilities are documented. Advertise guest operations once the
    // service-specific admission and transport are qualified on the release.
    Descriptor { id: ServiceId::EdenNso, banner: "Eden NSO", token: "eden-nso", solo: false,
                 battle_arenas: false, rating: false, local_rooms: false },
    Descriptor::native(ServiceId::Internal, "Mock OpenSmash Online", "opensmash-mock"),
    Descriptor::native(ServiceId::OpenSmash, "OpenSmash Online", "opensmash-official"),
];

impl ServiceId {
    pub fn descriptor(self) -> &'static Descriptor { &SERVICES[self as usize] }

}

#[derive(Clone, Copy)]
pub struct EnabledServices(u8);

impl Default for EnabledServices {
    fn default() -> Self { Self(1 << ServiceId::Nintendo as u8) }
}

impl EnabledServices {
    pub fn load(path: &Path) -> Self {
        File::open(path).map(Self::read).unwrap_or_default()
    }

    fn read(reader: impl Read) -> Self {
        // A valid list has at most one ID and CRLF per descriptor.
        let maximum: usize = SERVICES.iter().map(|entry| entry.token.len() + 2).sum();
        let mut bytes = String::new();
        if reader.take(maximum as u64 + 1).read_to_string(&mut bytes).is_err()
            || bytes.len() > maximum {
            return Self::default();
        }
        let mut seen = 0;
        for line in bytes.lines() {
            let Some(entry) = SERVICES.iter().find(|entry| entry.token == line) else {
                return Self::default();
            };
            let bit = 1 << entry.id as u8;
            if seen & bit != 0 { return Self::default(); }
            seen |= bit;
        }
        Self(seen | Self::default().0)
    }

    fn includes(self, id: ServiceId) -> bool { self.0 & (1 << id as u8) != 0 }

    pub fn next(self, current: ServiceId) -> ServiceId {
        if self.includes(current) {
            for step in 1..SERVICES.len() {
                let entry = &SERVICES[(current as usize + step) % SERVICES.len()];
                if self.includes(entry.id) { return entry.id; }
            }
        }
        ServiceId::Nintendo
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn private_writer_and_peer_witness_belong_to_the_selected_service() {
        assert_eq!(private_writer(ServiceId::Nintendo), None);
        assert_eq!(private_writer(ServiceId::EdenNso), Some(PrivateWriter::Companion));
        for service in [ServiceId::Internal, ServiceId::OpenSmash] {
            assert_eq!(private_writer(service), Some(PrivateWriter::OpenSmash));
        }
    }

    #[test]
    fn the_private_service_set_is_the_set_with_a_writer() {
        use ServiceId::*;
        for id in [Nintendo, EdenNso, Internal, OpenSmash] {
            assert_eq!(private_writer(id).is_some(), id != Nintendo, "{id:?}");
        }
    }
    #[test]
    fn selecting_cycles_configured_native_services_only() {
        use ServiceId::*;
        let all = EnabledServices::read(&b"opensmash-official\r\nnintendo\r\nopensmash-mock\r\neden-nso"[..]);
        for pair in [Nintendo, EdenNso, Internal, OpenSmash, Nintendo].windows(2) {
            assert_eq!(all.next(pair[0]), pair[1]);
        }
        let private = EnabledServices::read(&b"opensmash-mock\n"[..]);
        assert_eq!(private.next(Nintendo), Internal);
        assert_eq!(private.next(Internal), Nintendo);
        assert_eq!(private.next(EdenNso), Nintendo);
        assert_eq!(EnabledServices::default().next(Nintendo), Nintendo);
        for entry in &SERVICES { assert_eq!(entry.id.descriptor().id, entry.id); }
    }

    #[test]
    fn the_next_press_reads_a_new_list_but_keeps_the_old_request_snapshot() {
        let path = std::env::temp_dir().join(format!("ssc-enabled-services-{}.txt", std::process::id()));
        std::fs::write(&path, b"opensmash-mock").unwrap();
        let first = EnabledServices::load(&path);
        std::fs::write(&path, b"eden-nso").unwrap();
        let second = EnabledServices::load(&path);
        std::fs::remove_file(&path).unwrap();
        assert_eq!(first.next(ServiceId::Nintendo), ServiceId::Internal);
        assert_eq!(second.next(ServiceId::Nintendo), ServiceId::EdenNso);
        assert_eq!(EnabledServices::load(&path).next(ServiceId::Nintendo), ServiceId::Nintendo);
    }

    #[test]
    fn invalid_service_list_discards_every_private_entry() {
        for bytes in [&b"opensmash-mock\nunknown"[..], b"eden-nso\neden-nso",
                      b"eden-nso\n\nopensmash-mock", b"eden-nso\n\xff", &[b'x'; 256], b""] {
            assert_eq!(EnabledServices::read(bytes).next(ServiceId::Nintendo), ServiceId::Nintendo);
        }
        struct InterruptedFile;
        impl Read for InterruptedFile {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::PermissionDenied.into())
            }
        }
        assert_eq!(EnabledServices::read(InterruptedFile).next(ServiceId::Nintendo), ServiceId::Nintendo);
    }

    #[test]
    fn a_private_completion_belongs_to_one_service_and_generation() {
        let bind = |service, key| ServiceScope::Private(BoundService {
            service, generation: NonZeroU32::new(key).unwrap(),
        });
        let old = bind(ServiceId::Internal, 7);
        for stale in [ServiceScope::Stock, ServiceScope::Closed,
                      bind(ServiceId::EdenNso, 7), bind(ServiceId::Internal, 8)] {
            assert_ne!(old, stale);
        }
    }
}
