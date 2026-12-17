//! Stable destination and visit identity shared by the native Online adapters.
#[cfg(any(test, target_os = "switch"))]
pub(crate) mod switching;
mod config;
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

/// Bit per row, in table order: every built-in row, plus each development row whose bit is in
/// `named`. The only place that turns `origin` into the enabled set.
fn enabled_mask(origins: impl Iterator<Item = Origin>, named: u8) -> u8 {
    origins.enumerate().fold(0, |mask, (index, origin)| {
        if origin == Origin::BuiltIn || named & (1 << index) != 0 { mask | 1 << index } else { mask }
    })
}

impl Default for EnabledServices {
    /// No file, or a rejected one: the built-in rows only.
    fn default() -> Self { Self(enabled_mask(SERVICES.iter().map(|entry| entry.origin), 0)) }
}

impl EnabledServices {
    pub fn load(path: &Path) -> Self {
        File::open(path).map(Self::read).unwrap_or_default()
    }

    fn read(reader: impl Read) -> Self {
        let maximum = config::max_file_bytes();
        let mut bytes = Vec::new();
        if reader.take(maximum as u64 + 1).read_to_end(&mut bytes).is_err() {
            return Self::default();
        }
        // Defining lines are validated with the file but add no row yet; only bare tokens count.
        match config::parse(&bytes) {
            Ok(accepted) => Self(enabled_mask(SERVICES.iter().map(|entry| entry.origin), accepted.named_mask())),
            Err(_) => Self::default(),
        }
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
    fn selecting_cycles_the_built_ins_and_the_named_development_services() {
        use ServiceId::*;
        let all = EnabledServices::read(&b"opensmash-official\r\nnintendo\r\nopensmash-mock\r\neden-nso"[..]);
        for pair in [Nintendo, EdenNso, Internal, OpenSmash, Nintendo].windows(2) {
            assert_eq!(all.next(pair[0]), pair[1]);
        }
        let private = EnabledServices::read(&b"opensmash-mock\n"[..]);
        assert_eq!(private.next(Nintendo), Internal);
        assert_eq!(private.next(Internal), OpenSmash); // was Nintendo before OpenSmash became a built-in
        assert_eq!(private.next(OpenSmash), Nintendo);
        assert_eq!(private.next(EdenNso), Nintendo);
        assert_eq!(EnabledServices::default().next(Nintendo), OpenSmash); // was Nintendo
        assert_eq!(EnabledServices::default().next(OpenSmash), Nintendo);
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
        // No file: the built-ins only (was Nintendo only).
        assert_eq!(EnabledServices::load(&path).next(ServiceId::Nintendo), ServiceId::OpenSmash);
    }

    #[test]
    fn invalid_service_list_discards_every_development_entry() {
        // Every one of these used to give Nintendo only and now gives the two built-ins.
        for bytes in [&b"opensmash-mock\nunknown"[..], b"eden-nso\neden-nso",
                      b"eden-nso\n\nopensmash-mock", b"eden-nso\n\xff", &[b'x'; 256], &[b'n'; 4096]] {
            let set = EnabledServices::read(bytes);
            assert_eq!(set.next(ServiceId::Nintendo), ServiceId::OpenSmash, "{bytes:?}");
            assert_eq!(set.0, EnabledServices::default().0, "{bytes:?}");
        }
        struct InterruptedFile;
        impl Read for InterruptedFile {
            fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::PermissionDenied.into())
            }
        }
        assert_eq!(EnabledServices::read(InterruptedFile).next(ServiceId::Nintendo), ServiceId::OpenSmash);
    }

    /// The cycle from Nintendo, following `next` until it returns.
    fn cycle(set: EnabledServices) -> Vec<ServiceId> {
        let mut order = vec![ServiceId::Nintendo];
        loop {
            let next = set.next(*order.last().unwrap());
            if next == ServiceId::Nintendo { return order; }
            order.push(next);
        }
    }

    #[test]
    fn the_enabled_set_is_the_built_ins_plus_the_named_development_rows_in_table_order() {
        use ServiceId::*;
        // No file, an empty file, a file of only built-in tokens, and defining lines.
        for bytes in [&b""[..], b"nintendo", b"opensmash-official", b"nintendo\nopensmash-official\n",
                      b"lab = opensmash, Lab, 10.0.0.7, 39421, LabCode",
                      b"lab = nso, Lab NSO\nopensmash-official", b"dev = nso, Dev\r\n"] {
            assert_eq!(cycle(EnabledServices::read(bytes)), [Nintendo, OpenSmash], "{bytes:?}");
        }
        assert_eq!(cycle(EnabledServices::default()), [Nintendo, OpenSmash]);
        // Every subset and order of the two development tokens, with and without a built-in line.
        let token = |id| if id == EdenNso { "eden-nso" } else { "opensmash-mock" };
        let named: [&[ServiceId]; 5] = [&[], &[EdenNso], &[Internal], &[EdenNso, Internal], &[Internal, EdenNso]];
        for ids in named {
            for built_in in ["", "nintendo\n", "opensmash-official\n"] {
                let lines: Vec<_> = ids.iter().map(|id| token(*id)).collect();
                let text = format!("{built_in}{}", lines.join("\n"));
                let mut want: Vec<_> = ids.to_vec();
                want.sort_by_key(|id| *id as u8);
                want.insert(0, Nintendo);
                want.push(OpenSmash);
                assert_eq!(cycle(EnabledServices::read(text.as_bytes())), want, "{text:?}");
            }
        }        assert_eq!(cycle(EnabledServices::read(&b"opensmash-mock"[..])), [Nintendo, Internal, OpenSmash]);
        assert_eq!(cycle(EnabledServices::read(&b"eden-nso"[..])), [Nintendo, EdenNso, OpenSmash]);
        assert_eq!(cycle(EnabledServices::read(&b"opensmash-mock\neden-nso"[..])),
                   [Nintendo, EdenNso, Internal, OpenSmash]);
        // A defining line does not add a row and does not stop a bare development token.
        assert_eq!(cycle(EnabledServices::read(&b"eden-nso\nlab = nso, Lab"[..])), [Nintendo, EdenNso, OpenSmash]);
    }

    #[test]
    fn a_service_not_in_the_set_returns_to_nintendo() {
        let set = EnabledServices::default();
        assert_eq!(set.next(ServiceId::Internal), ServiceId::Nintendo);
        assert_eq!(set.next(ServiceId::EdenNso), ServiceId::Nintendo);
    }

    #[test]
    fn the_enabled_set_follows_origin_so_one_field_flips_it() {
        use Origin::*;
        // Today's rows: Nintendo, Eden NSO, mock OpenSmash, OpenSmash.
        let today = [BuiltIn, Development, Development, BuiltIn];
        assert_eq!(enabled_mask(today.into_iter(), 0), 0b1001);
        assert_eq!(enabled_mask(today.into_iter(), 0b0110), 0b1111);
        assert_eq!(enabled_mask(SERVICES.iter().map(|entry| entry.origin), 0), EnabledServices::default().0);
        // OpenSmash no longer built in: with no file only Nintendo is left.
        assert_eq!(enabled_mask([BuiltIn, Development, Development, Development].into_iter(), 0), 0b0001);
        assert_eq!(enabled_mask([BuiltIn, Development, Development, Development].into_iter(), 0b1000), 0b1001);
        // Eden NSO built in: it is always enabled and the file changes nothing for it.
        assert_eq!(enabled_mask([BuiltIn, BuiltIn, Development, BuiltIn].into_iter(), 0), 0b1011);
        assert_eq!(enabled_mask([BuiltIn, BuiltIn, Development, BuiltIn].into_iter(), 0b0100), 0b1111);
        // The table itself: each row is in the default set exactly when its origin is BuiltIn.
        for entry in &SERVICES {
            assert_eq!(EnabledServices::default().includes(entry.id), entry.origin == BuiltIn, "{:?}", entry.id);
        }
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
