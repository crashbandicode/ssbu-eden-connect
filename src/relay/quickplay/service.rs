//! Stable destination and visit identity shared by the native Online adapters.
#[cfg(any(test, target_os = "switch"))]
pub(crate) mod switching;
#[cfg(test)] mod config; // stage 1 of services-from-a-file: parser only, stage 2 wires it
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

/// Card folders owned by one private service.
pub struct Storage {
    /// Service folder; solo preferences live here.
    pub folder: &'static str,
    /// Durable private title image root.
    pub image_root: &'static str,
    /// Neutral retail default image used for a first image.
    pub default_image: &'static str,
}

macro_rules! storage {
    ($folder:literal) => {
        Some(Storage {
            folder: concat!("sd:/ultimate/smash-switch-connect/", $folder),
            image_root: concat!("sd:/ultimate/smash-switch-connect/", $folder, "/title"),
            default_image: concat!("sd:/ultimate/smash-switch-connect/", $folder, "/default-13.0.5.zst"),
        })
    };
}

/// How a service appears in the journal record of the private image store.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Journal {
    /// Never journaled.
    None,
    /// The original untagged form (`SSCVIS02`, and the 40-byte `SSCVIS01` read on recovery).
    Legacy,
    /// The tagged form (`SSCVIS03`) with this service byte.
    Tagged(u8),
}

/// Where a service's image scope comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ImageScope {
    /// No relay-derived scope.
    None,
    /// The scope the signed account supplies.
    Signed,
    /// A digest of this domain and the configured installation number.
    Fixture(&'static [u8]),
}

/// What code a service runs on. Only recorded for now; nothing branches on it yet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServiceKind {
    /// The retail service.
    Stock,
    OpenSmashCompatible,
    NsoStyle,
}

/// Where a row comes from. One field per row decides whether it is always in the L3 cycle.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Origin {
    /// Compiled in; always enabled, and the services file cannot remove or change it.
    BuiltIn,
    /// A development service; enabled only when an accepted services file names its token.
    Development,
}

pub struct Descriptor {
    pub id: ServiceId,
    pub banner: &'static str,
    token: &'static str,
    pub kind: ServiceKind,
    pub origin: Origin,
    pub solo: bool,
    pub battle_arenas: bool,
    pub rating: bool,
    pub local_rooms: bool,
    /// Runs inside the fenced private mode (everything except stock Nintendo).
    pub private: bool,
    pub storage: Option<Storage>,
    /// Keeps remembered Solo preferences under `storage.folder`.
    pub solo_preferences: bool,
    pub journal: Journal,
    /// Service byte appended to the save fingerprint; `None` keeps the untagged form.
    pub fingerprint_tag: Option<u8>,
    pub image_scope: ImageScope,
    /// Takes the measured loader vector from the fixture profile.
    pub fixture_settings: bool,
}

impl Descriptor {
    const fn native(id: ServiceId, banner: &'static str, token: &'static str) -> Self {
        Self { id, banner, token, kind: ServiceKind::OpenSmashCompatible, origin: Origin::BuiltIn, solo: true, battle_arenas: true, rating: true, local_rooms: false,
               private: true, storage: None, solo_preferences: true, journal: Journal::None,
               fingerprint_tag: None, image_scope: ImageScope::None, fixture_settings: false }
    }
}

// Credentials and settings are resolved by the selected service's worker only.
// This table contains no addresses or account material.
pub const SERVICES: [Descriptor; 4] = [
    Descriptor { private: false, solo_preferences: false, fingerprint_tag: Some(0), kind: ServiceKind::Stock,
                 ..Descriptor::native(ServiceId::Nintendo, "Nintendo Online", "nintendo") },
    // Host capabilities are documented. Advertise guest operations once the
    // service-specific admission and transport are qualified on the release.
    Descriptor { id: ServiceId::EdenNso, banner: "Eden NSO", token: "eden-nso",
                 kind: ServiceKind::NsoStyle, origin: Origin::Development, solo: false,
                 battle_arenas: false, rating: false, local_rooms: false,
                 private: true, storage: storage!("eden-nso"), solo_preferences: false,
                 journal: Journal::Tagged(2), fingerprint_tag: Some(1),
                 image_scope: ImageScope::None, fixture_settings: false },
    Descriptor { storage: storage!("opensmash-internal"), journal: Journal::Tagged(1),
                 fingerprint_tag: Some(2),
                 image_scope: ImageScope::Fixture(b"SSC/OpenSmash-Internal/title-image/v1"),
                 fixture_settings: true, origin: Origin::Development,
                 ..Descriptor::native(ServiceId::Internal, "Mock OpenSmash Online", "opensmash-mock") },
    Descriptor { storage: storage!("opensmash"), journal: Journal::Legacy,
                 image_scope: ImageScope::Signed,
                 ..Descriptor::native(ServiceId::OpenSmash, "OpenSmash Online", "opensmash-official") },
];

impl ServiceId {
    pub fn descriptor(self) -> &'static Descriptor { &SERVICES[self as usize] }

    /// The service whose journal records carry this tagged service byte.
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn from_journal_tag(tag: u8) -> Option<Self> {
        SERVICES.iter().find(|entry| entry.journal == Journal::Tagged(tag)).map(|entry| entry.id)
    }

    /// The service whose journal records use the original untagged form.
    #[cfg(any(test, target_os = "switch"))]
    pub(crate) fn from_legacy_journal() -> Option<Self> {
        SERVICES.iter().find(|entry| entry.journal == Journal::Legacy).map(|entry| entry.id)
    }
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
    fn builtin_rows_hold_the_values_the_code_used_before_the_table_owned_them() {
        use ServiceId::*;
        let base = "sd:/ultimate/smash-switch-connect/";
        // (id, private, storage folder, solo preferences, journal, fingerprint tag, fixture)
        let rows = [
            (Nintendo, false, None, false, Journal::None, Some(0), false),
            (EdenNso, true, Some("eden-nso"), false, Journal::Tagged(2), Some(1), false),
            (Internal, true, Some("opensmash-internal"), true, Journal::Tagged(1), Some(2), true),
            (OpenSmash, true, Some("opensmash"), true, Journal::Legacy, None, false),
        ];
        for (id, private, folder, solo, journal, tag, fixture) in rows {
            let d = id.descriptor();
            assert_eq!(d.id, id);
            assert_eq!(d.private, private, "{id:?}");
            assert_eq!(d.storage.as_ref().map(|s| s.folder.to_owned()), folder.map(|f| format!("{base}{f}")), "{id:?}");
            assert_eq!(d.storage.as_ref().map(|s| s.image_root.to_owned()), folder.map(|f| format!("{base}{f}/title")), "{id:?}");
            assert_eq!(d.storage.as_ref().map(|s| s.default_image.to_owned()),
                       folder.map(|f| format!("{base}{f}/default-13.0.5.zst")), "{id:?}");
            assert_eq!(d.solo_preferences, solo, "{id:?}");
            assert_eq!(d.journal, journal, "{id:?}");
            assert_eq!(d.fingerprint_tag, tag, "{id:?}");
            assert_eq!(d.fixture_settings, fixture, "{id:?}");
        }
        assert_eq!(Nintendo.descriptor().image_scope, ImageScope::None);
        assert_eq!(EdenNso.descriptor().image_scope, ImageScope::None);
        assert_eq!(Internal.descriptor().image_scope,
                   ImageScope::Fixture(b"SSC/OpenSmash-Internal/title-image/v1"));
        assert_eq!(OpenSmash.descriptor().image_scope, ImageScope::Signed);
        // The tagged fingerprint byte stays the old enum value; the journal byte is a separate value.
        for id in [Nintendo, EdenNso, Internal] {
            assert_eq!(id.descriptor().fingerprint_tag, Some(id as u8));
        }
    }

    #[test]
    fn kind_and_origin_are_pinned_for_the_four_rows() {
        use {Origin::*, ServiceId::*, ServiceKind::*};
        for (id, kind, origin) in [
            (Nintendo, Stock, BuiltIn),
            (EdenNso, NsoStyle, Development),
            (Internal, OpenSmashCompatible, Development),
            (OpenSmash, OpenSmashCompatible, BuiltIn),
        ] {
            assert_eq!((id.descriptor().kind, id.descriptor().origin), (kind, origin), "{id:?}");
        }
    }

    #[test]
    fn journal_forms_map_back_to_exactly_one_service() {
        use ServiceId::*;
        assert_eq!(ServiceId::from_legacy_journal(), Some(OpenSmash));
        assert_eq!(ServiceId::from_journal_tag(1), Some(Internal));
        assert_eq!(ServiceId::from_journal_tag(2), Some(EdenNso));
        for tag in [0, 3, 4, 255] { assert_eq!(ServiceId::from_journal_tag(tag), None); }
        for entry in &SERVICES {
            match entry.journal {
                Journal::Tagged(tag) => assert_eq!(ServiceId::from_journal_tag(tag), Some(entry.id)),
                Journal::Legacy => assert_eq!(ServiceId::from_legacy_journal(), Some(entry.id)),
                Journal::None => assert_eq!(entry.id, Nintendo),
            }
        }
    }
    #[test]
    fn the_private_service_set_is_the_set_with_a_writer() {
        use ServiceId::*;
        for id in [Nintendo, EdenNso, Internal, OpenSmash] {
            assert_eq!(private_writer(id).is_some(), id != Nintendo, "{id:?}");
            assert_eq!(id.descriptor().private, private_writer(id).is_some(), "{id:?}");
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
